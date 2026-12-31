use crate::error::{KelsonError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObjectMeta {
    pub key: String,
    pub size: usize,
    pub etag: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoreStats {
    pub gets: u64,
    pub puts: u64,
    pub deletes: u64,
    pub cas_conflicts: u64,
    pub total_bytes_stored: u64,
}

/// Abstract S3/R2/GCS-compatible object storage trait with conditional write primitives
/// (`put_if_match`, `put_if_absent`) used for single-source-of-truth head CAS and byte-range reads.
pub trait ObjectStore: Send + Sync {
    fn put(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta>;
    fn get(&self, key: &str) -> Result<(Vec<u8>, ObjectMeta)>;

    /// Reads the half-open byte range `[range.start, range.end)` from `key`.
    ///
    /// Backends supporting native byte-range reads (`LocalFsObjectStore`, `S3ObjectStore`,
    /// `GcsObjectStore`, etc.) override this to avoid reading the entire object.
    fn get_range(&self, key: &str, range: Range<u64>) -> Result<Vec<u8>> {
        validate_key(key)?;
        if range.start > range.end {
            return Err(KelsonError::InvalidArgument(format!(
                "invalid byte range {}..{} for {key}",
                range.start, range.end
            )));
        }
        let (data, _) = self.get(key)?;
        let start = usize::try_from(range.start).map_err(|_| {
            KelsonError::InvalidArgument(format!(
                "range start {} out of bounds for {key}",
                range.start
            ))
        })?;
        let end = usize::try_from(range.end).map_err(|_| {
            KelsonError::InvalidArgument(format!("range end {} out of bounds for {key}", range.end))
        })?;
        if end > data.len() {
            return Err(KelsonError::InvalidArgument(format!(
                "byte range {}..{} exceeds object {key} length {}",
                range.start,
                range.end,
                data.len()
            )));
        }
        Ok(data[start..end].to_vec())
    }

    /// Reads multiple half-open byte ranges from `key`, returning one `Vec<u8>` per range in order.
    fn get_ranges(&self, key: &str, ranges: &[Range<u64>]) -> Result<Vec<Vec<u8>>> {
        validate_key(key)?;
        let mut out = Vec::with_capacity(ranges.len());
        for range in ranges {
            out.push(self.get_range(key, range.clone())?);
        }
        Ok(out)
    }

    fn put_if_absent(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta>;
    fn put_if_match(&self, key: &str, expected_etag: &str, data: Vec<u8>) -> Result<ObjectMeta>;
    fn delete(&self, key: &str) -> Result<bool>;
    fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>>;
    fn exists(&self, key: &str) -> Result<bool>;

    /// Checks whether `key` exists and ensures its GC freshness timestamp (`created_at` / mtime)
    /// is newer than `max_age`.
    ///
    /// Returns `Ok(true)` if the object exists and is fresh (either already newer than `max_age`,
    /// or refreshed in place). Returns `Ok(false)` if the object does not exist OR could not be
    /// refreshed in place (caller should write via `put` to guarantee a fresh timestamp).
    fn touch_if_stale(&self, key: &str, _max_age: std::time::Duration) -> Result<bool> {
        // Conservative default for external implementations without timestamp inspection:
        // force caller to rewrite via `put` so GC grace windows stay fresh.
        let _ = key;
        Ok(false)
    }

    /// Deletes `key` only if it still exists and its `created_at` / mtime is strictly older than
    /// `cutoff`. Prevents concurrent CAS dedup resurrection from racing with GC deletion.
    fn delete_if_older_than(&self, key: &str, _cutoff: DateTime<Utc>) -> Result<bool> {
        self.delete(key)
    }

    fn stats(&self) -> StoreStats;
    fn reset_stats(&self);
}

fn compute_etag(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

pub(crate) fn validate_key(key: &str) -> Result<()> {
    if key.is_empty() || key.starts_with('/') || key.ends_with('/') {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid object key: {key}"
        )));
    }
    if key.chars().any(|c| c == '\0' || c == '\\') {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid object key: {key}"
        )));
    }
    for seg in key.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg == LOCAL_FS_LOCK_FILE
            || seg.starts_with(".tmp-")
        {
            return Err(KelsonError::InvalidArgument(format!(
                "invalid object key: {key}"
            )));
        }
    }
    Ok(())
}

pub(crate) fn validate_prefix(prefix: &str) -> Result<()> {
    if prefix.is_empty() {
        return Ok(());
    }
    if prefix.starts_with('/') || prefix.chars().any(|c| c == '\0' || c == '\\') {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid object prefix: {prefix}"
        )));
    }
    for seg in prefix.trim_end_matches('/').split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg == LOCAL_FS_LOCK_FILE
            || seg.starts_with(".tmp-")
        {
            return Err(KelsonError::InvalidArgument(format!(
                "invalid object prefix: {prefix}"
            )));
        }
    }
    Ok(())
}

/// Validates an S3 or GCS bucket name against URL/host-injection characters (`?`, `#`, `@`,
/// `/`, `\`, `:`, `%`, whitespace, control chars, `..`, etc.).
pub(crate) fn validate_bucket_name(kind: &str, bucket: &str) -> Result<()> {
    if bucket.is_empty() || bucket.len() > 222 {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid {kind} bucket name: must be 1..=222 bytes"
        )));
    }
    let bytes = bucket.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid {kind} bucket name '{bucket}': must start and end with ASCII alphanumeric"
        )));
    }
    if bucket.contains("..") {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid {kind} bucket name '{bucket}': must not contain '..'"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'.' | b'_'))
    {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid {kind} bucket name '{bucket}': contains forbidden character"
        )));
    }
    Ok(())
}

/// Validates an S3 region identifier (e.g. `us-east-1`, `auto`) against URL/host injection.
pub(crate) fn validate_region(region: &str) -> Result<()> {
    if region.is_empty() || region.len() > 64 {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid S3 region '{region}': must be 1..=64 bytes"
        )));
    }
    let bytes = region.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid S3 region '{region}': must start and end with ASCII alphanumeric"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid S3 region '{region}': contains forbidden character"
        )));
    }
    Ok(())
}

#[derive(Debug)]
struct MemEntry {
    data: Vec<u8>,
    meta: ObjectMeta,
}

#[derive(Debug, Default)]
pub struct InMemoryObjectStore {
    entries: Mutex<BTreeMap<String, MemEntry>>,
    gets: AtomicU64,
    puts: AtomicU64,
    deletes: AtomicU64,
    cas_conflicts: AtomicU64,
}

impl InMemoryObjectStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the recorded `created_at` timestamp for an existing key (used for GC grace tests).
    pub fn set_created_at(&self, key: &str, created_at: DateTime<Utc>) -> Result<bool> {
        validate_key(key)?;
        let mut map = self
            .entries
            .lock()
            .map_err(|_| KelsonError::Internal("store mutex poisoned".to_string()))?;
        if let Some(entry) = map.get_mut(key) {
            entry.meta.created_at = created_at;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

impl ObjectStore for InMemoryObjectStore {
    fn put(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        validate_key(key)?;
        self.puts.fetch_add(1, Ordering::Relaxed);
        let meta = ObjectMeta {
            key: key.to_string(),
            size: data.len(),
            etag: compute_etag(&data),
            created_at: Utc::now(),
        };
        let mut map = self
            .entries
            .lock()
            .map_err(|_| KelsonError::Internal("store mutex poisoned".to_string()))?;
        map.insert(
            key.to_string(),
            MemEntry {
                data,
                meta: meta.clone(),
            },
        );
        Ok(meta)
    }

    fn get(&self, key: &str) -> Result<(Vec<u8>, ObjectMeta)> {
        validate_key(key)?;
        self.gets.fetch_add(1, Ordering::Relaxed);
        let map = self
            .entries
            .lock()
            .map_err(|_| KelsonError::Internal("store mutex poisoned".to_string()))?;
        let entry = map
            .get(key)
            .ok_or_else(|| KelsonError::NotFound(format!("object {key}")))?;
        Ok((entry.data.clone(), entry.meta.clone()))
    }

    fn get_range(&self, key: &str, range: Range<u64>) -> Result<Vec<u8>> {
        validate_key(key)?;
        if range.start > range.end {
            return Err(KelsonError::InvalidArgument(format!(
                "invalid byte range {}..{} for {key}",
                range.start, range.end
            )));
        }
        self.gets.fetch_add(1, Ordering::Relaxed);
        let map = self
            .entries
            .lock()
            .map_err(|_| KelsonError::Internal("store mutex poisoned".to_string()))?;
        let entry = map
            .get(key)
            .ok_or_else(|| KelsonError::NotFound(format!("object {key}")))?;
        let start = usize::try_from(range.start).map_err(|_| {
            KelsonError::InvalidArgument(format!(
                "range start {} out of bounds for {key}",
                range.start
            ))
        })?;
        let end = usize::try_from(range.end).map_err(|_| {
            KelsonError::InvalidArgument(format!("range end {} out of bounds for {key}", range.end))
        })?;
        if end > entry.data.len() {
            return Err(KelsonError::InvalidArgument(format!(
                "byte range {}..{} exceeds object {key} length {}",
                range.start,
                range.end,
                entry.data.len()
            )));
        }
        Ok(entry.data[start..end].to_vec())
    }

    fn put_if_absent(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        validate_key(key)?;
        let mut map = self
            .entries
            .lock()
            .map_err(|_| KelsonError::Internal("store mutex poisoned".to_string()))?;
        if map.contains_key(key) {
            self.cas_conflicts.fetch_add(1, Ordering::Relaxed);
            return Err(KelsonError::AlreadyExists(format!("object {key}")));
        }
        self.puts.fetch_add(1, Ordering::Relaxed);
        let meta = ObjectMeta {
            key: key.to_string(),
            size: data.len(),
            etag: compute_etag(&data),
            created_at: Utc::now(),
        };
        map.insert(
            key.to_string(),
            MemEntry {
                data,
                meta: meta.clone(),
            },
        );
        Ok(meta)
    }

    fn put_if_match(&self, key: &str, expected_etag: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        validate_key(key)?;
        let mut map = self
            .entries
            .lock()
            .map_err(|_| KelsonError::Internal("store mutex poisoned".to_string()))?;
        let entry = map
            .get(key)
            .ok_or_else(|| KelsonError::NotFound(format!("object {key}")))?;
        if entry.meta.etag != expected_etag {
            self.cas_conflicts.fetch_add(1, Ordering::Relaxed);
            return Err(KelsonError::Conflict(format!(
                "etag mismatch for {key}: expected {expected_etag}, actual {}",
                entry.meta.etag
            )));
        }
        self.puts.fetch_add(1, Ordering::Relaxed);
        let meta = ObjectMeta {
            key: key.to_string(),
            size: data.len(),
            etag: compute_etag(&data),
            created_at: Utc::now(),
        };
        map.insert(
            key.to_string(),
            MemEntry {
                data,
                meta: meta.clone(),
            },
        );
        Ok(meta)
    }

    fn delete(&self, key: &str) -> Result<bool> {
        validate_key(key)?;
        let mut map = self
            .entries
            .lock()
            .map_err(|_| KelsonError::Internal("store mutex poisoned".to_string()))?;
        let removed = map.remove(key).is_some();
        if removed {
            self.deletes.fetch_add(1, Ordering::Relaxed);
        }
        Ok(removed)
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        validate_prefix(prefix)?;
        let map = self
            .entries
            .lock()
            .map_err(|_| KelsonError::Internal("store mutex poisoned".to_string()))?;
        Ok(map
            .range(prefix.to_string()..)
            .take_while(|(k, _)| k.starts_with(prefix))
            .map(|(_, v)| v.meta.clone())
            .collect())
    }

    fn exists(&self, key: &str) -> Result<bool> {
        validate_key(key)?;
        let map = self
            .entries
            .lock()
            .map_err(|_| KelsonError::Internal("store mutex poisoned".to_string()))?;
        Ok(map.contains_key(key))
    }

    fn touch_if_stale(&self, key: &str, max_age: std::time::Duration) -> Result<bool> {
        validate_key(key)?;
        let mut map = self
            .entries
            .lock()
            .map_err(|_| KelsonError::Internal("store mutex poisoned".to_string()))?;
        let Some(entry) = map.get_mut(key) else {
            return Ok(false);
        };
        let now = Utc::now();
        let max_age_chrono = chrono::Duration::from_std(max_age).unwrap_or(chrono::Duration::MAX);
        if max_age.is_zero() || now.signed_duration_since(entry.meta.created_at) >= max_age_chrono {
            entry.meta.created_at = now;
        }
        Ok(true)
    }

    fn delete_if_older_than(&self, key: &str, cutoff: DateTime<Utc>) -> Result<bool> {
        validate_key(key)?;
        let mut map = self
            .entries
            .lock()
            .map_err(|_| KelsonError::Internal("store mutex poisoned".to_string()))?;
        let should_delete = map
            .get(key)
            .is_some_and(|entry| entry.meta.created_at < cutoff);
        if !should_delete {
            return Ok(false);
        }
        let removed = map.remove(key).is_some();
        if removed {
            self.deletes.fetch_add(1, Ordering::Relaxed);
        }
        Ok(removed)
    }

    fn stats(&self) -> StoreStats {
        let total_bytes_stored = self
            .entries
            .lock()
            .map(|m| m.values().map(|e| e.data.len() as u64).sum())
            .unwrap_or(0);
        StoreStats {
            gets: self.gets.load(Ordering::Relaxed),
            puts: self.puts.load(Ordering::Relaxed),
            deletes: self.deletes.load(Ordering::Relaxed),
            cas_conflicts: self.cas_conflicts.load(Ordering::Relaxed),
            total_bytes_stored,
        }
    }

    fn reset_stats(&self) {
        self.gets.store(0, Ordering::Relaxed);
        self.puts.store(0, Ordering::Relaxed);
        self.deletes.store(0, Ordering::Relaxed);
        self.cas_conflicts.store(0, Ordering::Relaxed);
    }
}

const LOCAL_FS_STATS_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug)]
struct CachedBytesState {
    bytes: u64,
    refreshed_at: std::time::Instant,
}

/// Local filesystem object store providing S3/R2-compatible conditional writes across threads
/// and OS processes:
/// - `put`: lock-free unique `create_new` temp file + `sync_all` + atomic `rename`.
/// - `put_if_absent`: lock-free cross-process atomic creation via `hard_link` (with advisory
///   `File::lock()` fallback only on filesystems without hard-link support).
/// - `put_if_match` / `delete`: serialized across threads and processes via `Mutex<File>` +
///   OS-level `File::lock()` on `.kelson-cas.lock`.
#[derive(Debug)]
pub struct LocalFsObjectStore {
    root: PathBuf,
    cas_lock: Mutex<fs::File>,
    tmp_seq: AtomicU64,
    gets: AtomicU64,
    puts: AtomicU64,
    deletes: AtomicU64,
    cas_conflicts: AtomicU64,
    cached_total_bytes: Mutex<Option<CachedBytesState>>,
}

const LOCAL_FS_LOCK_FILE: &str = ".kelson-cas.lock";

impl LocalFsObjectStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;
        let lock_path = root.join(LOCAL_FS_LOCK_FILE);
        let lock_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        tracing::debug!(root = %root.display(), "opened LocalFsObjectStore");
        Ok(Self {
            root,
            cas_lock: Mutex::new(lock_file),
            tmp_seq: AtomicU64::new(0),
            gets: AtomicU64::new(0),
            puts: AtomicU64::new(0),
            deletes: AtomicU64::new(0),
            cas_conflicts: AtomicU64::new(0),
            cached_total_bytes: Mutex::new(None),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn adjust_cached_bytes(&self, sub: u64, add: u64) {
        if let Ok(mut guard) = self.cached_total_bytes.lock()
            && let Some(ref mut st) = *guard
        {
            st.bytes = st.bytes.saturating_sub(sub).saturating_add(add);
        }
    }

    fn cached_total_bytes_stored(&self) -> u64 {
        if let Ok(guard) = self.cached_total_bytes.lock()
            && let Some(ref st) = *guard
            && st.refreshed_at.elapsed() < LOCAL_FS_STATS_CACHE_TTL
        {
            return st.bytes;
        }
        let mut total = 0u64;
        let _ = self.walk_dir_size(&self.root, &mut total);
        if let Ok(mut guard) = self.cached_total_bytes.lock() {
            *guard = Some(CachedBytesState {
                bytes: total,
                refreshed_at: std::time::Instant::now(),
            });
        }
        total
    }

    fn walk_dir_size(&self, dir: &Path, total: &mut u64) -> Result<()> {
        if !dir.exists() {
            return Ok(());
        }
        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(KelsonError::Io(e)),
        };
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(KelsonError::Io(e)),
            };
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(KelsonError::Io(e)),
            };
            if ft.is_symlink() {
                continue;
            }
            let file_name = entry.file_name().to_string_lossy().to_string();
            if file_name.starts_with(".tmp-") || file_name == LOCAL_FS_LOCK_FILE {
                continue;
            }
            if ft.is_dir() {
                self.walk_dir_size(&entry.path(), total)?;
            } else if ft.is_file()
                && let Ok(md) = entry.metadata()
            {
                *total = total.saturating_add(md.len());
            }
        }
        Ok(())
    }

    fn object_path(&self, key: &str) -> PathBuf {
        self.root.join(key)
    }

    fn with_cas_lock<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let file = self
            .cas_lock
            .lock()
            .map_err(|_| KelsonError::Internal("fs lock poisoned".to_string()))?;
        file.lock()?;
        let res = f();
        let _ = file.unlock();
        res
    }

    fn sync_parent_dir(parent: &Path) {
        if let Ok(dir_f) = fs::File::open(parent) {
            let _ = dir_f.sync_all();
        }
    }

    fn write_unique_temp(&self, parent: &Path, data: &[u8]) -> Result<PathBuf> {
        fs::create_dir_all(parent)?;
        let pid = std::process::id();
        let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let nonce = uuid::Uuid::new_v4().simple();
        let tmp_path = parent.join(format!(".tmp-{pid}-{seq}-{nonce}"));
        let res = (|| -> Result<()> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(data)?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        Ok(tmp_path)
    }

    fn atomic_write(&self, key: &str, data: &[u8]) -> Result<ObjectMeta> {
        let target = self.object_path(key);
        let parent = target
            .parent()
            .ok_or_else(|| KelsonError::InvalidArgument(format!("no parent for key {key}")))?;
        let tmp_path = self.write_unique_temp(parent, data)?;
        if let Err(e) = fs::rename(&tmp_path, &target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(KelsonError::Io(e));
        }
        Self::sync_parent_dir(parent);
        Ok(ObjectMeta {
            key: key.to_string(),
            size: data.len(),
            etag: compute_etag(data),
            created_at: Utc::now(),
        })
    }

    fn walk_dir(&self, dir: &Path, prefix: &str, out: &mut Vec<ObjectMeta>) -> Result<()> {
        if !dir.exists() {
            return Ok(());
        }
        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(KelsonError::Io(e)),
        };
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(KelsonError::Io(e)),
            };
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(KelsonError::Io(e)),
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            let file_name = entry.file_name().to_string_lossy().to_string();
            if file_name.starts_with(".tmp-") || file_name == LOCAL_FS_LOCK_FILE {
                continue;
            }
            if ft.is_dir() {
                self.walk_dir(&path, prefix, out)?;
            } else if ft.is_file() {
                let rel = path
                    .strip_prefix(&self.root)
                    .map_err(|e| KelsonError::Internal(e.to_string()))?
                    .to_string_lossy()
                    .replace('\\', "/");
                if rel.starts_with(prefix) {
                    let mut file = match fs::File::open(&path) {
                        Ok(f) => f,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(KelsonError::Io(e)),
                    };
                    let md = match file.metadata() {
                        Ok(md) => md,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(KelsonError::Io(e)),
                    };
                    let mut hasher = blake3::Hasher::new();
                    let mut buf = [0u8; 16384];
                    let mut total_read = 0usize;
                    loop {
                        let n = match file.read(&mut buf) {
                            Ok(n) => n,
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                total_read = usize::MAX;
                                break;
                            }
                            Err(e) => return Err(KelsonError::Io(e)),
                        };
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                        total_read = total_read.saturating_add(n);
                    }
                    if total_read == usize::MAX {
                        continue;
                    }
                    let created_at = md
                        .modified()
                        .ok()
                        .map(DateTime::<Utc>::from)
                        .unwrap_or_else(Utc::now);
                    out.push(ObjectMeta {
                        key: rel,
                        size: total_read,
                        etag: hasher.finalize().to_hex().to_string(),
                        created_at,
                    });
                }
            }
        }
        Ok(())
    }
}

impl ObjectStore for LocalFsObjectStore {
    fn put(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        validate_key(key)?;
        let target = self.object_path(key);
        let parent = target
            .parent()
            .ok_or_else(|| KelsonError::InvalidArgument(format!("no parent for key {key}")))?;
        let new_size = data.len() as u64;
        let etag = compute_etag(&data);
        // Write and fsync the temp file outside `cas_lock` so the lock hold is only the atomic rename.
        let tmp_path = self.write_unique_temp(parent, &data)?;
        let lock_res = self.with_cas_lock(|| {
            let old_size = fs::metadata(&target)
                .ok()
                .filter(|m| m.is_file())
                .map(|m| m.len())
                .unwrap_or(0);
            if let Err(e) = fs::rename(&tmp_path, &target) {
                return Err(KelsonError::Io(e));
            }
            Self::sync_parent_dir(parent);
            self.puts.fetch_add(1, Ordering::Relaxed);
            Ok((
                ObjectMeta {
                    key: key.to_string(),
                    size: data.len(),
                    etag,
                    created_at: Utc::now(),
                },
                old_size,
            ))
        });
        let (meta, old_size) = match lock_res {
            Ok(v) => v,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        };
        self.adjust_cached_bytes(old_size, new_size);
        Ok(meta)
    }

    fn get(&self, key: &str) -> Result<(Vec<u8>, ObjectMeta)> {
        validate_key(key)?;
        self.gets.fetch_add(1, Ordering::Relaxed);
        let path = self.object_path(key);
        let mut file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(KelsonError::NotFound(format!("object {key}")));
            }
            Err(e) => return Err(KelsonError::Io(e)),
        };
        let mut data = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut data)?;
        let md = file.metadata()?;
        let created_at = md
            .modified()
            .map(DateTime::<Utc>::from)
            .unwrap_or_else(|_| Utc::now());
        let meta = ObjectMeta {
            key: key.to_string(),
            size: data.len(),
            etag: compute_etag(&data),
            created_at,
        };
        Ok((data, meta))
    }

    fn get_range(&self, key: &str, range: Range<u64>) -> Result<Vec<u8>> {
        validate_key(key)?;
        if range.start > range.end {
            return Err(KelsonError::InvalidArgument(format!(
                "invalid byte range {}..{} for {key}",
                range.start, range.end
            )));
        }
        self.gets.fetch_add(1, Ordering::Relaxed);
        let path = self.object_path(key);
        let mut file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(KelsonError::NotFound(format!("object {key}")));
            }
            Err(e) => return Err(KelsonError::Io(e)),
        };
        let file_len = file.metadata()?.len();
        if range.end > file_len {
            return Err(KelsonError::InvalidArgument(format!(
                "byte range {}..{} exceeds object {key} length {file_len}",
                range.start, range.end
            )));
        }
        let len = usize::try_from(range.end - range.start).map_err(|_| {
            KelsonError::InvalidArgument(format!(
                "byte range {}..{} too large for {key}",
                range.start, range.end
            ))
        })?;
        if len == 0 {
            return Ok(Vec::new());
        }
        file.seek(SeekFrom::Start(range.start))?;
        let mut buf = vec![0u8; len];
        file.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn get_ranges(&self, key: &str, ranges: &[Range<u64>]) -> Result<Vec<Vec<u8>>> {
        validate_key(key)?;
        for r in ranges {
            if r.start > r.end {
                return Err(KelsonError::InvalidArgument(format!(
                    "invalid byte range {}..{} for {key}",
                    r.start, r.end
                )));
            }
        }
        if ranges.is_empty() {
            if !self.exists(key)? {
                return Err(KelsonError::NotFound(format!("object {key}")));
            }
            return Ok(Vec::new());
        }
        self.gets.fetch_add(1, Ordering::Relaxed);
        let path = self.object_path(key);
        let mut file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(KelsonError::NotFound(format!("object {key}")));
            }
            Err(e) => return Err(KelsonError::Io(e)),
        };
        let file_len = file.metadata()?.len();
        let mut out = Vec::with_capacity(ranges.len());
        for range in ranges {
            if range.end > file_len {
                return Err(KelsonError::InvalidArgument(format!(
                    "byte range {}..{} exceeds object {key} length {file_len}",
                    range.start, range.end
                )));
            }
            let len = usize::try_from(range.end - range.start).map_err(|_| {
                KelsonError::InvalidArgument(format!(
                    "byte range {}..{} too large for {key}",
                    range.start, range.end
                ))
            })?;
            if len == 0 {
                out.push(Vec::new());
                continue;
            }
            file.seek(SeekFrom::Start(range.start))?;
            let mut buf = vec![0u8; len];
            file.read_exact(&mut buf)?;
            out.push(buf);
        }
        Ok(out)
    }

    fn put_if_absent(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        validate_key(key)?;
        let target = self.object_path(key);
        let parent = target
            .parent()
            .ok_or_else(|| KelsonError::InvalidArgument(format!("no parent for key {key}")))?;
        let new_size = data.len() as u64;
        let etag = compute_etag(&data);
        // Write and fsync the temp file outside `cas_lock`, then serialize the atomic link/rename
        // under `cas_lock` so concurrent `delete_if_older_than` / `put_if_match` cannot race.
        let tmp_path = self.write_unique_temp(parent, &data)?;

        let lock_res = self.with_cas_lock(|| match fs::hard_link(&tmp_path, &target) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
                Self::sync_parent_dir(parent);
                self.puts.fetch_add(1, Ordering::Relaxed);
                Ok(ObjectMeta {
                    key: key.to_string(),
                    size: data.len(),
                    etag,
                    created_at: Utc::now(),
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp_path);
                self.cas_conflicts.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(key, "local_fs put_if_absent conflict");
                Err(KelsonError::AlreadyExists(format!("object {key}")))
            }
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                if target.is_file() {
                    let _ = fs::remove_file(&tmp_path);
                    self.cas_conflicts.fetch_add(1, Ordering::Relaxed);
                    return Err(KelsonError::AlreadyExists(format!("object {key}")));
                }
                if let Err(re) = fs::rename(&tmp_path, &target) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(KelsonError::Io(re));
                }
                Self::sync_parent_dir(parent);
                self.puts.fetch_add(1, Ordering::Relaxed);
                Ok(ObjectMeta {
                    key: key.to_string(),
                    size: data.len(),
                    etag,
                    created_at: Utc::now(),
                })
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                Err(KelsonError::Io(e))
            }
        });
        let meta = match lock_res {
            Ok(m) => m,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        };
        self.adjust_cached_bytes(0, new_size);
        Ok(meta)
    }

    fn put_if_match(&self, key: &str, expected_etag: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        validate_key(key)?;
        let new_size = data.len() as u64;
        let (meta, old_size) = self.with_cas_lock(|| {
            let path = self.object_path(key);
            let current = match fs::read(&path) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(KelsonError::NotFound(format!("object {key}")));
                }
                Err(e) => return Err(KelsonError::Io(e)),
            };
            let actual_etag = compute_etag(&current);
            if actual_etag != expected_etag {
                self.cas_conflicts.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    key,
                    expected_etag,
                    actual_etag,
                    "local_fs put_if_match etag mismatch"
                );
                return Err(KelsonError::Conflict(format!(
                    "etag mismatch for {key}: expected {expected_etag}, actual {actual_etag}"
                )));
            }
            let meta = self.atomic_write(key, &data)?;
            self.puts.fetch_add(1, Ordering::Relaxed);
            Ok((meta, current.len() as u64))
        })?;
        self.adjust_cached_bytes(old_size, new_size);
        Ok(meta)
    }

    fn delete(&self, key: &str) -> Result<bool> {
        validate_key(key)?;
        let removed_size = self.with_cas_lock(|| {
            let path = self.object_path(key);
            let old_size = fs::metadata(&path)
                .ok()
                .filter(|m| m.is_file())
                .map(|m| m.len())
                .unwrap_or(0);
            match fs::remove_file(&path) {
                Ok(()) => {
                    if let Some(parent) = path.parent() {
                        Self::sync_parent_dir(parent);
                    }
                    self.deletes.fetch_add(1, Ordering::Relaxed);
                    Ok(Some(old_size))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(KelsonError::Io(e)),
            }
        })?;
        if let Some(old_size) = removed_size {
            self.adjust_cached_bytes(old_size, 0);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        validate_prefix(prefix)?;
        let mut out = Vec::new();
        self.walk_dir(&self.root, prefix, &mut out)?;
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        validate_key(key)?;
        Ok(self.object_path(key).is_file())
    }

    fn touch_if_stale(&self, key: &str, max_age: std::time::Duration) -> Result<bool> {
        validate_key(key)?;
        let path = self.object_path(key);
        // Serialize existence + staleness + mtime refresh against concurrent
        // `delete_if_older_than` / `delete` / `put` so GC can never unlink an object
        // that was just observed fresh or resurrected by an in-flight writer.
        self.with_cas_lock(|| {
            let md = match fs::metadata(&path) {
                Ok(m) if m.is_file() => m,
                Ok(_) => return Ok(false),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(e) => return Err(KelsonError::Io(e)),
            };
            let needs_touch = if max_age.is_zero() {
                true
            } else {
                match md.modified() {
                    Ok(mtime) => std::time::SystemTime::now()
                        .duration_since(mtime)
                        .map(|age| age >= max_age)
                        .unwrap_or(false),
                    Err(_) => true,
                }
            };
            if !needs_touch {
                return Ok(true);
            }
            match fs::OpenOptions::new().write(true).open(&path) {
                Ok(f) => {
                    if f.set_modified(std::time::SystemTime::now()).is_ok() {
                        Ok(true)
                    } else {
                        Ok(false)
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(_) => Ok(false),
            }
        })
    }

    fn delete_if_older_than(&self, key: &str, cutoff: DateTime<Utc>) -> Result<bool> {
        validate_key(key)?;
        let removed_size = self.with_cas_lock(|| {
            let path = self.object_path(key);
            let md = match fs::metadata(&path) {
                Ok(m) if m.is_file() => m,
                Ok(_) => return Ok(None),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(KelsonError::Io(e)),
            };
            let current_created_at = md
                .modified()
                .map(DateTime::<Utc>::from)
                .unwrap_or_else(|_| Utc::now());
            if current_created_at >= cutoff {
                return Ok(None);
            }
            let old_size = md.len();
            match fs::remove_file(&path) {
                Ok(()) => {
                    if let Some(parent) = path.parent() {
                        Self::sync_parent_dir(parent);
                    }
                    self.deletes.fetch_add(1, Ordering::Relaxed);
                    Ok(Some(old_size))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(KelsonError::Io(e)),
            }
        })?;
        if let Some(old_size) = removed_size {
            self.adjust_cached_bytes(old_size, 0);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn stats(&self) -> StoreStats {
        let total_bytes_stored = self.cached_total_bytes_stored();
        StoreStats {
            gets: self.gets.load(Ordering::Relaxed),
            puts: self.puts.load(Ordering::Relaxed),
            deletes: self.deletes.load(Ordering::Relaxed),
            cas_conflicts: self.cas_conflicts.load(Ordering::Relaxed),
            total_bytes_stored,
        }
    }

    fn reset_stats(&self) {
        self.gets.store(0, Ordering::Relaxed);
        self.puts.store(0, Ordering::Relaxed);
        self.deletes.store(0, Ordering::Relaxed);
        self.cas_conflicts.store(0, Ordering::Relaxed);
    }
}

/// Namespaces all keys under a fixed slash-delimited prefix on top of any `ObjectStore`.
pub struct PrefixedObjectStore {
    inner: Arc<dyn ObjectStore>,
    prefix: String,
}

impl std::fmt::Debug for PrefixedObjectStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrefixedObjectStore")
            .field("prefix", &self.prefix)
            .finish()
    }
}

impl PrefixedObjectStore {
    pub fn new(inner: Arc<dyn ObjectStore>, prefix: impl Into<String>) -> Result<Self> {
        let trimmed = prefix.into().trim_matches('/').to_string();
        if !trimmed.is_empty() {
            validate_prefix(&trimmed)?;
        }
        Ok(Self {
            inner,
            prefix: trimmed,
        })
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    fn scoped_key(&self, key: &str) -> Result<String> {
        validate_key(key)?;
        if self.prefix.is_empty() {
            Ok(key.to_string())
        } else {
            Ok(format!("{}/{key}", self.prefix))
        }
    }

    fn scoped_prefix(&self, prefix: &str) -> Result<String> {
        validate_prefix(prefix)?;
        if self.prefix.is_empty() {
            Ok(prefix.to_string())
        } else if prefix.is_empty() {
            Ok(format!("{}/", self.prefix))
        } else {
            Ok(format!("{}/{prefix}", self.prefix))
        }
    }

    fn strip_prefix_meta(&self, mut meta: ObjectMeta) -> ObjectMeta {
        if !self.prefix.is_empty() {
            let needle = format!("{}/", self.prefix);
            if let Some(stripped) = meta.key.strip_prefix(&needle) {
                meta.key = stripped.to_string();
            }
        }
        meta
    }
}

impl ObjectStore for PrefixedObjectStore {
    fn put(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        let full = self.scoped_key(key)?;
        Ok(self.strip_prefix_meta(self.inner.put(&full, data)?))
    }

    fn get(&self, key: &str) -> Result<(Vec<u8>, ObjectMeta)> {
        let full = self.scoped_key(key)?;
        let (data, meta) = self.inner.get(&full)?;
        Ok((data, self.strip_prefix_meta(meta)))
    }

    fn get_range(&self, key: &str, range: Range<u64>) -> Result<Vec<u8>> {
        let full = self.scoped_key(key)?;
        self.inner.get_range(&full, range)
    }

    fn get_ranges(&self, key: &str, ranges: &[Range<u64>]) -> Result<Vec<Vec<u8>>> {
        let full = self.scoped_key(key)?;
        self.inner.get_ranges(&full, ranges)
    }

    fn put_if_absent(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        let full = self.scoped_key(key)?;
        Ok(self.strip_prefix_meta(self.inner.put_if_absent(&full, data)?))
    }

    fn put_if_match(&self, key: &str, expected_etag: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        let full = self.scoped_key(key)?;
        Ok(self.strip_prefix_meta(self.inner.put_if_match(&full, expected_etag, data)?))
    }

    fn delete(&self, key: &str) -> Result<bool> {
        let full = self.scoped_key(key)?;
        self.inner.delete(&full)
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        let full = self.scoped_prefix(prefix)?;
        let items = self.inner.list_prefix(&full)?;
        Ok(items
            .into_iter()
            .map(|m| self.strip_prefix_meta(m))
            .collect())
    }

    fn exists(&self, key: &str) -> Result<bool> {
        let full = self.scoped_key(key)?;
        self.inner.exists(&full)
    }

    fn touch_if_stale(&self, key: &str, max_age: std::time::Duration) -> Result<bool> {
        let full = self.scoped_key(key)?;
        self.inner.touch_if_stale(&full, max_age)
    }

    fn delete_if_older_than(&self, key: &str, cutoff: DateTime<Utc>) -> Result<bool> {
        let full = self.scoped_key(key)?;
        self.inner.delete_if_older_than(&full, cutoff)
    }

    fn stats(&self) -> StoreStats {
        self.inner.stats()
    }

    fn reset_stats(&self) {
        self.inner.reset_stats();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::thread;

    #[test]
    fn local_fs_concurrent_multi_handle_put_if_absent_has_exact_one_winner() {
        let dir = tempfile::tempdir().unwrap();
        let threads = 12usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);

        for i in 0..threads {
            let path = dir.path().to_path_buf();
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                // Separate store instances simulate independent OS processes sharing a directory.
                let store = LocalFsObjectStore::open(&path).unwrap();
                b.wait();
                store.put_if_absent("heads/race", format!("winner-{i}").into_bytes())
            }));
        }

        let mut winners = 0usize;
        let mut conflicts = 0usize;
        for h in handles {
            match h.join().unwrap() {
                Ok(_) => winners += 1,
                Err(KelsonError::AlreadyExists(_)) => conflicts += 1,
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }
        assert_eq!(winners, 1);
        assert_eq!(conflicts, threads - 1);

        let verify = LocalFsObjectStore::open(dir.path()).unwrap();
        let listed = verify.list_prefix("").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].key, "heads/race");
    }

    #[test]
    fn local_fs_concurrent_multi_handle_put_if_match_preserves_all_increments() {
        let dir = tempfile::tempdir().unwrap();
        let init = LocalFsObjectStore::open(dir.path()).unwrap();
        init.put_if_absent("counter", b"0".to_vec()).unwrap();

        let threads = 6usize;
        let increments_per_thread = 15usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);

        for _ in 0..threads {
            let path = dir.path().to_path_buf();
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let store = LocalFsObjectStore::open(&path).unwrap();
                b.wait();
                for _ in 0..increments_per_thread {
                    loop {
                        let (bytes, meta) = store.get("counter").unwrap();
                        let val: usize = std::str::from_utf8(&bytes).unwrap().parse().unwrap();
                        match store.put_if_match(
                            "counter",
                            &meta.etag,
                            (val + 1).to_string().into_bytes(),
                        ) {
                            Ok(_) => break,
                            Err(KelsonError::Conflict(_)) => continue,
                            Err(other) => panic!("unexpected error: {other:?}"),
                        }
                    }
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }
        let (bytes, _) = init.get("counter").unwrap();
        let final_val: usize = std::str::from_utf8(&bytes).unwrap().parse().unwrap();
        assert_eq!(final_val, threads * increments_per_thread);
    }

    #[test]
    fn local_fs_stats_caches_total_bytes_and_tracks_mutations() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalFsObjectStore::open(dir.path()).unwrap();
        assert_eq!(store.stats().total_bytes_stored, 0);

        store.put("a/one", vec![b'x'; 10]).unwrap();
        assert_eq!(store.stats().total_bytes_stored, 10);

        // Overwrite tracks exact byte delta.
        store.put("a/one", vec![b'y'; 25]).unwrap();
        assert_eq!(store.stats().total_bytes_stored, 25);

        // put_if_absent and put_if_match adjust cached total.
        let m = store.put_if_absent("b/two", vec![b'z'; 5]).unwrap();
        assert_eq!(store.stats().total_bytes_stored, 30);

        store.put_if_match("b/two", &m.etag, vec![b'w'; 8]).unwrap();
        assert_eq!(store.stats().total_bytes_stored, 33);

        // Delete subtracts exact removed size.
        assert!(store.delete("a/one").unwrap());
        assert_eq!(store.stats().total_bytes_stored, 8);
        assert!(!store.delete("a/one").unwrap());
        assert_eq!(store.stats().total_bytes_stored, 8);
    }

    #[test]
    fn local_fs_and_in_memory_get_range_and_get_ranges() {
        let dir = tempfile::tempdir().unwrap();
        let fs_store = LocalFsObjectStore::open(dir.path()).unwrap();
        let mem_store = InMemoryObjectStore::new();
        let payload: Vec<u8> = (0..1024usize).map(|i| (i % 251) as u8).collect();

        for store in [
            &fs_store as &dyn ObjectStore,
            &mem_store as &dyn ObjectStore,
        ] {
            store.put("seg/test01", payload.clone()).unwrap();
            assert_eq!(
                store.get_range("seg/test01", 0..16).unwrap(),
                payload[0..16]
            );
            assert_eq!(
                store.get_range("seg/test01", 500..628).unwrap(),
                payload[500..628]
            );
            assert_eq!(
                store.get_range("seg/test01", 1000..1024).unwrap(),
                payload[1000..1024]
            );
            assert!(store.get_range("seg/test01", 100..100).unwrap().is_empty());

            // Multi-range read preserves exact order.
            let ranges = vec![900..950, 10..42, 512..512, 0..8];
            let slices = store.get_ranges("seg/test01", &ranges).unwrap();
            assert_eq!(slices.len(), 4);
            assert_eq!(slices[0], payload[900..950]);
            assert_eq!(slices[1], payload[10..42]);
            assert!(slices[2].is_empty());
            assert_eq!(slices[3], payload[0..8]);

            // Error cases: inverted, OOB, missing key.
            let inverted = Range { start: 50, end: 10 };
            assert!(matches!(
                store.get_range("seg/test01", inverted),
                Err(KelsonError::InvalidArgument(_))
            ));
            assert!(matches!(
                store.get_range("seg/test01", 1000..1025),
                Err(KelsonError::InvalidArgument(_))
            ));
            assert!(matches!(
                store.get_range("seg/missing", 0..10),
                Err(KelsonError::NotFound(_))
            ));
        }

        // PrefixedObjectStore forwards get_range / list_prefix cleanly.
        let prefixed = PrefixedObjectStore::new(Arc::new(mem_store), "tenant/v2").unwrap();
        prefixed
            .put("seg/abc", b"0123456789abcdef".to_vec())
            .unwrap();
        assert_eq!(prefixed.get_range("seg/abc", 4..12).unwrap(), b"456789ab");
        let listed = prefixed.list_prefix("seg/").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].key, "seg/abc");
    }

    #[test]
    fn reserved_lock_and_tmp_keys_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalFsObjectStore::open(dir.path()).unwrap();
        for bad in [
            ".kelson-cas.lock",
            "sub/.kelson-cas.lock",
            ".tmp-123",
            "dir/.tmp-abc",
        ] {
            assert!(matches!(
                store.put(bad, b"x".to_vec()),
                Err(KelsonError::InvalidArgument(_))
            ));
            assert!(matches!(
                store.put_if_absent(bad, b"x".to_vec()),
                Err(KelsonError::InvalidArgument(_))
            ));
            assert!(matches!(
                store.delete(bad),
                Err(KelsonError::InvalidArgument(_))
            ));
            assert!(matches!(
                store.list_prefix(bad),
                Err(KelsonError::InvalidArgument(_))
            ));
        }
    }

    #[test]
    fn local_fs_list_prefix_etags_match_put_if_match() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalFsObjectStore::open(dir.path()).unwrap();
        let m1 = store.put("h/vol", b"v1".to_vec()).unwrap();
        let listed = store.list_prefix("h/").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].etag, m1.etag);
        assert!(!listed[0].etag.starts_with("meta:"));
        let m2 = store
            .put_if_match("h/vol", &listed[0].etag, b"v2".to_vec())
            .unwrap();
        assert_ne!(m2.etag, m1.etag);
    }

    #[test]
    fn bucket_region_validation_and_checked_fence_next() {
        for bad_bucket in [
            "",
            "bad?query=1",
            "bad#frag",
            "user@evil.com",
            "bad/path",
            "a..b",
            "-leading",
            "trailing-",
            "space bucket",
        ] {
            assert!(validate_bucket_name("S3", bad_bucket).is_err());
        }
        for ok_bucket in ["kelson-prod", "my.bucket_1", "bkt"] {
            assert!(validate_bucket_name("S3", ok_bucket).is_ok());
        }
        for bad_region in ["", "us-east-1?x=1", "us-east-1@evil", "US-EAST-1", "a/b"] {
            assert!(validate_region(bad_region).is_err());
        }
        for ok_region in ["us-east-1", "eu-west-1", "auto"] {
            assert!(validate_region(ok_region).is_ok());
        }
        assert_eq!(
            crate::FenceToken(0).checked_next().unwrap(),
            crate::FenceToken(1)
        );
        assert!(matches!(
            crate::FenceToken(u64::MAX).checked_next(),
            Err(KelsonError::Conflict(_))
        ));
    }
}
