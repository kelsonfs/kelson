use crate::error::Result;
use crate::object_store::{ObjectMeta, ObjectStore, StoreStats};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const CACHE_FILE_MAGIC: &[u8; 4] = b"AWC1";
const CACHE_HEADER_MIN_BYTES: u64 = 40;
const DEFAULT_MAX_DISK_BYTES: usize = 512 * 1024 * 1024;

/// Returns `true` only for content-addressed / versioned immutable object keys.
/// Mutable head pointers (`ws/*/branches/*`, `h/*`, `heads/*`, probes, etc.) always bypass cache.
pub fn is_immutable_key(key: &str) -> bool {
    if key.is_empty()
        || key.starts_with('/')
        || key.ends_with('/')
        || key.chars().any(|c| c == '\0' || c == '\\')
    {
        return false;
    }
    let parts: Vec<&str> = key.split('/').collect();
    if parts
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        return false;
    }
    match parts[0] {
        "p" | "trees" | "bp" | "blobs" | "tm" => parts.len() == 2,
        "m" => parts.len() == 3,
        "ws" => parts.len() == 4 && parts[2] == "commits",
        _ => false,
    }
}

#[derive(Debug, Clone)]
pub struct CacheConfig {
    pub disk_dir: Option<PathBuf>,
    pub max_mem_bytes: usize,
    pub max_disk_bytes: usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            disk_dir: None,
            max_mem_bytes: 64 * 1024 * 1024,
            max_disk_bytes: DEFAULT_MAX_DISK_BYTES,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheStats {
    pub ram_hits: u64,
    pub disk_hits: u64,
    pub exists_hits: u64,
    pub misses: u64,
    pub corrupt_evictions: u64,
    pub ram_entries: usize,
    pub ram_bytes: usize,
    pub disk_bytes: usize,
}

struct RamEntry {
    data: Arc<Vec<u8>>,
    meta: ObjectMeta,
    stamp: u64,
}

#[derive(Default)]
struct RamCache {
    entries: HashMap<Arc<str>, RamEntry>,
    lru: BTreeMap<u64, Arc<str>>,
    clock: u64,
    used_bytes: usize,
}

impl RamCache {
    fn next_stamp(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    fn touch(&mut self, key: &str) {
        let Some((arc_key, old_stamp)) = self
            .entries
            .get_key_value(key)
            .map(|(k, e)| (Arc::clone(k), e.stamp))
        else {
            return;
        };
        self.lru.remove(&old_stamp);
        let new_stamp = self.next_stamp();
        if let Some(entry) = self.entries.get_mut(&arc_key) {
            entry.stamp = new_stamp;
        }
        self.lru.insert(new_stamp, arc_key);
    }

    fn get(&mut self, key: &str) -> Option<(Vec<u8>, ObjectMeta)> {
        let (arc_key, old_stamp, out) = {
            let (k, entry) = self.entries.get_key_value(key)?;
            (
                Arc::clone(k),
                entry.stamp,
                (entry.data.as_ref().clone(), entry.meta.clone()),
            )
        };
        self.lru.remove(&old_stamp);
        let new_stamp = self.next_stamp();
        if let Some(entry) = self.entries.get_mut(&arc_key) {
            entry.stamp = new_stamp;
        }
        self.lru.insert(new_stamp, arc_key);
        Some(out)
    }

    fn get_arc(&mut self, key: &str) -> Option<Arc<Vec<u8>>> {
        let (arc_key, old_stamp, data) = {
            let (k, entry) = self.entries.get_key_value(key)?;
            (Arc::clone(k), entry.stamp, Arc::clone(&entry.data))
        };
        self.lru.remove(&old_stamp);
        let new_stamp = self.next_stamp();
        if let Some(entry) = self.entries.get_mut(&arc_key) {
            entry.stamp = new_stamp;
        }
        self.lru.insert(new_stamp, arc_key);
        Some(data)
    }

    fn contains(&self, key: &str) -> bool {
        self.entries.contains_key(key)
    }

    fn insert(&mut self, key: String, data: Vec<u8>, meta: ObjectMeta, max_bytes: usize) {
        if max_bytes == 0 || data.len() > max_bytes {
            return;
        }
        if let Some(old) = self.entries.remove(key.as_str()) {
            self.used_bytes = self.used_bytes.saturating_sub(old.data.len());
            self.lru.remove(&old.stamp);
        }
        while self.used_bytes + data.len() > max_bytes {
            let Some((_, evict_key)) = self.lru.pop_first() else {
                break;
            };
            if let Some(old) = self.entries.remove(&evict_key) {
                self.used_bytes = self.used_bytes.saturating_sub(old.data.len());
            }
        }
        let stamp = self.next_stamp();
        let arc_key: Arc<str> = Arc::from(key);
        self.used_bytes += data.len();
        self.lru.insert(stamp, Arc::clone(&arc_key));
        self.entries.insert(
            arc_key,
            RamEntry {
                data: Arc::new(data),
                meta,
                stamp,
            },
        );
    }

    fn remove(&mut self, key: &str) {
        if let Some(old) = self.entries.remove(key) {
            self.used_bytes = self.used_bytes.saturating_sub(old.data.len());
            self.lru.remove(&old.stamp);
        }
    }
}

#[derive(Default)]
struct DiskIndex {
    entries: HashMap<Arc<str>, (usize, u64)>,
    lru: BTreeMap<u64, Arc<str>>,
    clock: u64,
    used_bytes: usize,
}

impl DiskIndex {
    fn next_stamp(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    fn touch(&mut self, hash_name: &str) {
        let Some((arc_key, old_stamp)) = self
            .entries
            .get_key_value(hash_name)
            .map(|(k, &(_, s))| (Arc::clone(k), s))
        else {
            return;
        };
        self.lru.remove(&old_stamp);
        let new_stamp = self.next_stamp();
        if let Some((_, stamp)) = self.entries.get_mut(&arc_key) {
            *stamp = new_stamp;
        }
        self.lru.insert(new_stamp, arc_key);
    }

    fn record_and_evict(
        &mut self,
        dir: &Path,
        hash_name: String,
        file_size: usize,
        max_bytes: usize,
    ) {
        if let Some((old_size, old_stamp)) = self.entries.remove(hash_name.as_str()) {
            self.used_bytes = self.used_bytes.saturating_sub(old_size);
            self.lru.remove(&old_stamp);
        }
        let stamp = self.next_stamp();
        let arc_key: Arc<str> = Arc::from(hash_name);
        self.used_bytes = self.used_bytes.saturating_add(file_size);
        self.lru.insert(stamp, Arc::clone(&arc_key));
        self.entries.insert(arc_key, (file_size, stamp));

        while self.used_bytes > max_bytes {
            let Some((_, evict)) = self.lru.pop_first() else {
                break;
            };
            if let Some((sz, _)) = self.entries.remove(&evict) {
                self.used_bytes = self.used_bytes.saturating_sub(sz);
            }
            let _ = fs::remove_file(dir.join(evict.as_ref()));
        }
    }

    fn remove(&mut self, hash_name: &str) {
        if let Some((sz, old_stamp)) = self.entries.remove(hash_name) {
            self.used_bytes = self.used_bytes.saturating_sub(sz);
            self.lru.remove(&old_stamp);
        }
    }
}

/// Two-tier (bounded LRU RAM + optional bounded checksummed disk) read-through / write-through
/// cache wrapping any `ObjectStore`. Only exact immutable content-addressed keys are cached;
/// mutable heads and conditional CAS operations always go straight to upstream.
pub struct CachedObjectStore {
    inner: Arc<dyn ObjectStore>,
    disk_dir: Option<PathBuf>,
    max_mem_bytes: usize,
    max_disk_bytes: usize,
    ram: Mutex<RamCache>,
    disk: Mutex<DiskIndex>,
    delete_epoch: AtomicU64,
    ram_hits: AtomicU64,
    disk_hits: AtomicU64,
    exists_hits: AtomicU64,
    misses: AtomicU64,
    corrupt_evictions: AtomicU64,
}

impl std::fmt::Debug for CachedObjectStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedObjectStore")
            .field("disk_dir", &self.disk_dir)
            .field("max_mem_bytes", &self.max_mem_bytes)
            .field("max_disk_bytes", &self.max_disk_bytes)
            .finish()
    }
}

impl CachedObjectStore {
    pub fn new(inner: Arc<dyn ObjectStore>, cfg: CacheConfig) -> Result<Self> {
        let mut disk_idx = DiskIndex::default();
        if let Some(ref dir) = cfg.disk_dir {
            fs::create_dir_all(dir)?;
            let mut existing = Vec::new();
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().to_string();
                let path = entry.path();
                if name.starts_with('.') && name.ends_with(".tmp") {
                    let _ = fs::remove_file(&path);
                } else if name.ends_with(".cache") && entry.file_type()?.is_file() {
                    let md = entry.metadata()?;
                    let sz = usize::try_from(md.len()).unwrap_or(0);
                    let mtime = md.modified().ok();
                    existing.push((mtime, name, sz));
                }
            }
            existing.sort_by_key(|(m, _, _)| *m);
            for (_, name, sz) in existing {
                disk_idx.record_and_evict(dir, name, sz, cfg.max_disk_bytes);
            }
        }
        Ok(Self {
            inner,
            disk_dir: cfg.disk_dir,
            max_mem_bytes: cfg.max_mem_bytes,
            max_disk_bytes: cfg.max_disk_bytes,
            ram: Mutex::new(RamCache::default()),
            disk: Mutex::new(disk_idx),
            delete_epoch: AtomicU64::new(0),
            ram_hits: AtomicU64::new(0),
            disk_hits: AtomicU64::new(0),
            exists_hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            corrupt_evictions: AtomicU64::new(0),
        })
    }

    pub fn cache_stats(&self) -> CacheStats {
        let (ram_entries, ram_bytes) = self
            .ram
            .lock()
            .map(|r| (r.entries.len(), r.used_bytes))
            .unwrap_or((0, 0));
        let disk_bytes = self.disk.lock().map(|d| d.used_bytes).unwrap_or(0);
        CacheStats {
            ram_hits: self.ram_hits.load(Ordering::Relaxed),
            disk_hits: self.disk_hits.load(Ordering::Relaxed),
            exists_hits: self.exists_hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            corrupt_evictions: self.corrupt_evictions.load(Ordering::Relaxed),
            ram_entries,
            ram_bytes,
            disk_bytes,
        }
    }

    fn hash_file_name(key: &str) -> String {
        format!("{}.cache", blake3::hash(key.as_bytes()).to_hex())
    }

    fn disk_path(dir: &Path, key: &str) -> PathBuf {
        dir.join(Self::hash_file_name(key))
    }

    fn write_disk(&self, key: &str, data: &[u8], etag: &str, observed_epoch: u64) {
        let Some(ref dir) = self.disk_dir else {
            return;
        };
        if self.max_disk_bytes == 0 {
            return;
        }
        let etag_bytes = etag.as_bytes();
        let Ok(etag_len) = u32::try_from(etag_bytes.len()) else {
            return;
        };
        let total_size = 4usize + 32 + 4 + etag_bytes.len() + data.len();
        if total_size > self.max_disk_bytes {
            return;
        }

        let mut hasher = blake3::Hasher::new();
        hasher.update(key.as_bytes());
        hasher.update(&etag_len.to_le_bytes());
        hasher.update(etag_bytes);
        hasher.update(data);
        let digest = hasher.finalize();

        let hash_name = Self::hash_file_name(key);
        let target = dir.join(&hash_name);
        let tmp = dir.join(format!(
            ".{}-{}.tmp",
            blake3::hash(key.as_bytes()).to_hex(),
            uuid::Uuid::new_v4().simple()
        ));
        let write_tmp = (|| -> std::io::Result<()> {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(CACHE_FILE_MAGIC)?;
            f.write_all(digest.as_bytes())?;
            f.write_all(&etag_len.to_le_bytes())?;
            f.write_all(etag_bytes)?;
            f.write_all(data)?;
            f.sync_all()?;
            Ok(())
        })();
        if write_tmp.is_err() {
            let _ = fs::remove_file(&tmp);
            return;
        }
        if let Ok(mut disk) = self.disk.lock() {
            if self.delete_epoch.load(Ordering::Acquire) != observed_epoch {
                let _ = fs::remove_file(&tmp);
                return;
            }
            if fs::rename(&tmp, &target).is_ok() {
                disk.record_and_evict(dir, hash_name, total_size, self.max_disk_bytes);
            } else {
                let _ = fs::remove_file(&tmp);
            }
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }

    fn disk_exists_fast(&self, key: &str) -> bool {
        let Some(ref dir) = self.disk_dir else {
            return false;
        };
        let hash_name = Self::hash_file_name(key);
        let path = dir.join(&hash_name);
        match fs::metadata(&path) {
            Ok(md) if md.is_file() && md.len() >= CACHE_HEADER_MIN_BYTES => {
                if let Ok(mut disk) = self.disk.lock() {
                    disk.touch(&hash_name);
                }
                true
            }
            _ => {
                if let Ok(mut disk) = self.disk.lock() {
                    disk.remove(&hash_name);
                }
                false
            }
        }
    }

    fn read_disk(&self, key: &str) -> Option<(Vec<u8>, ObjectMeta)> {
        let dir = self.disk_dir.as_ref()?;
        let hash_name = Self::hash_file_name(key);
        let path = dir.join(&hash_name);
        let raw = fs::read(&path).ok()?;
        let invalid = || {
            tracing::warn!(key, path = %path.display(), "evicting corrupted disk cache entry");
            if let Ok(mut disk) = self.disk.lock() {
                let _ = fs::remove_file(&path);
                disk.remove(&hash_name);
            }
            self.corrupt_evictions.fetch_add(1, Ordering::Relaxed);
            None
        };
        if raw.len() < 40 || &raw[0..4] != CACHE_FILE_MAGIC {
            return invalid();
        }
        let stored_digest = &raw[4..36];
        let etag_len = u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]) as usize;
        let payload_start = 40usize.checked_add(etag_len)?;
        if raw.len() < payload_start {
            return invalid();
        }
        let etag_bytes = &raw[40..payload_start];
        let data_bytes = &raw[payload_start..];

        let mut hasher = blake3::Hasher::new();
        hasher.update(key.as_bytes());
        hasher.update(&raw[36..40]);
        hasher.update(etag_bytes);
        hasher.update(data_bytes);
        if hasher.finalize().as_bytes() != stored_digest {
            return invalid();
        }

        let Ok(etag) = String::from_utf8(etag_bytes.to_vec()) else {
            return invalid();
        };
        if let Ok(mut disk) = self.disk.lock() {
            disk.touch(&hash_name);
        }
        let meta = ObjectMeta {
            key: key.to_string(),
            size: data_bytes.len(),
            etag,
            // Disk cache files do not carry authoritative multi-node upstream timestamps;
            // never synthesize Utc::now() or GC dedup refresh checks could be bypassed.
            created_at: chrono::DateTime::<Utc>::UNIX_EPOCH,
        };
        Some((data_bytes.to_vec(), meta))
    }

    fn is_gc_eligible_key(key: &str) -> bool {
        if key.starts_with("p/")
            || key.starts_with("trees/")
            || key.starts_with("bp/")
            || key.starts_with("m/")
            || key.starts_with("tm/")
            || key.starts_with("seg/")
        {
            return true;
        }
        let mut parts = key.split('/');
        matches!(
            (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next()
            ),
            (Some("ws"), Some(ws), Some("commits"), Some(ver), None)
                if !ws.is_empty() && !ver.is_empty()
        )
    }

    fn store_cached(&self, key: &str, data: &[u8], meta: &ObjectMeta, observed_epoch: u64) {
        if !is_immutable_key(key) {
            return;
        }
        if let Ok(mut ram) = self.ram.lock() {
            if self.delete_epoch.load(Ordering::Acquire) != observed_epoch {
                return;
            }
            ram.insert(
                key.to_string(),
                data.to_vec(),
                meta.clone(),
                self.max_mem_bytes,
            );
            // Release RAM lock before fsyncing disk temp file, then re-verify epoch under disk lock.
        } else {
            return;
        }
        self.write_disk(key, data, &meta.etag, observed_epoch);
    }

    fn evict(&self, key: &str) {
        // Consistent lock order: ram -> disk. Increment epoch inside locks so no concurrent
        // store_cached or disk promotion can resurrect a deleted entry.
        let ram_guard = self.ram.lock();
        let disk_guard = self.disk.lock();
        self.delete_epoch.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut ram) = ram_guard {
            ram.remove(key);
        }
        if let Some(ref dir) = self.disk_dir {
            let hash_name = Self::hash_file_name(key);
            if let Ok(mut disk) = disk_guard {
                let _ = fs::remove_file(Self::disk_path(dir, key));
                disk.remove(&hash_name);
            }
        }
    }
}

impl ObjectStore for CachedObjectStore {
    fn put(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        let epoch_before = self.delete_epoch.load(Ordering::Acquire);
        let meta = self.inner.put(key, data.clone())?;
        self.store_cached(key, &data, &meta, epoch_before);
        Ok(meta)
    }

    fn get(&self, key: &str) -> Result<(Vec<u8>, ObjectMeta)> {
        if is_immutable_key(key) {
            let epoch_before = self.delete_epoch.load(Ordering::Acquire);
            if let Ok(mut ram) = self.ram.lock()
                && let Some(hit) = ram.get(key)
            {
                self.ram_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(hit);
            }
            if let Some((data, meta)) = self.read_disk(key) {
                self.disk_hits.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut ram) = self.ram.lock()
                    && self.delete_epoch.load(Ordering::Acquire) == epoch_before
                {
                    ram.insert(
                        key.to_string(),
                        data.clone(),
                        meta.clone(),
                        self.max_mem_bytes,
                    );
                }
                return Ok((data, meta));
            }
            self.misses.fetch_add(1, Ordering::Relaxed);
            let miss_epoch = self.delete_epoch.load(Ordering::Acquire);
            let (data, meta) = self.inner.get(key)?;
            // Do not resurrect an object if a delete ran concurrently with the upstream miss.
            self.store_cached(key, &data, &meta, miss_epoch);
            return Ok((data, meta));
        }
        self.inner.get(key)
    }

    fn get_range(&self, key: &str, range: std::ops::Range<u64>) -> Result<Vec<u8>> {
        if range.start > range.end {
            return Err(crate::error::KelsonError::InvalidArgument(format!(
                "invalid byte range {}..{} for {key}",
                range.start, range.end
            )));
        }
        if is_immutable_key(key)
            && let Ok(mut ram) = self.ram.lock()
            && let Some(arc) = ram.get_arc(key)
        {
            let start = usize::try_from(range.start).map_err(|_| {
                crate::error::KelsonError::InvalidArgument(format!(
                    "range start {} out of bounds for {key}",
                    range.start
                ))
            })?;
            let end = usize::try_from(range.end).map_err(|_| {
                crate::error::KelsonError::InvalidArgument(format!(
                    "range end {} out of bounds for {key}",
                    range.end
                ))
            })?;
            if end > arc.len() {
                return Err(crate::error::KelsonError::InvalidArgument(format!(
                    "byte range {}..{} exceeds object {key} length {}",
                    range.start,
                    range.end,
                    arc.len()
                )));
            }
            self.ram_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(arc[start..end].to_vec());
        }
        // Delegate range reads directly to inner store so large range-indexed segments
        // (`seg/*`) never trigger full-object download amplification.
        self.inner.get_range(key, range)
    }

    fn get_ranges(&self, key: &str, ranges: &[std::ops::Range<u64>]) -> Result<Vec<Vec<u8>>> {
        for r in ranges {
            if r.start > r.end {
                return Err(crate::error::KelsonError::InvalidArgument(format!(
                    "invalid byte range {}..{} for {key}",
                    r.start, r.end
                )));
            }
        }
        if is_immutable_key(key)
            && let Ok(mut ram) = self.ram.lock()
            && let Some(arc) = ram.get_arc(key)
        {
            let mut out = Vec::with_capacity(ranges.len());
            for range in ranges {
                let start = usize::try_from(range.start).map_err(|_| {
                    crate::error::KelsonError::InvalidArgument(format!(
                        "range start {} out of bounds for {key}",
                        range.start
                    ))
                })?;
                let end = usize::try_from(range.end).map_err(|_| {
                    crate::error::KelsonError::InvalidArgument(format!(
                        "range end {} out of bounds for {key}",
                        range.end
                    ))
                })?;
                if end > arc.len() {
                    return Err(crate::error::KelsonError::InvalidArgument(format!(
                        "byte range {}..{} exceeds object {key} length {}",
                        range.start,
                        range.end,
                        arc.len()
                    )));
                }
                out.push(arc[start..end].to_vec());
            }
            self.ram_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(out);
        }
        self.inner.get_ranges(key, ranges)
    }

    fn put_if_absent(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        let epoch_before = self.delete_epoch.load(Ordering::Acquire);
        let meta = self.inner.put_if_absent(key, data.clone())?;
        self.store_cached(key, &data, &meta, epoch_before);
        Ok(meta)
    }

    fn put_if_match(&self, key: &str, expected_etag: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        // Conditional writes are only meaningful for mutable keys; defensively evict and bypass.
        self.evict(key);
        let res = self.inner.put_if_match(key, expected_etag, data);
        self.evict(key);
        res
    }

    fn delete(&self, key: &str) -> Result<bool> {
        self.evict(key);
        let deleted = self.inner.delete(key)?;
        self.evict(key);
        Ok(deleted)
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        self.inner.list_prefix(prefix)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        // Always delegate GC-eligible prefixes (`p/`, `trees/`, `bp/`, `m/`, `tm/`, `seg/`)
        // to upstream so external GC deletions on other nodes are never masked by local cache.
        if is_immutable_key(key) && !Self::is_gc_eligible_key(key) {
            let in_ram = self.ram.lock().is_ok_and(|mut ram| {
                if ram.contains(key) {
                    ram.touch(key);
                    true
                } else {
                    false
                }
            });
            if in_ram || self.disk_exists_fast(key) {
                self.exists_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(true);
            }
        }
        let exists = self.inner.exists(key)?;
        if !exists {
            self.evict(key);
        }
        Ok(exists)
    }

    fn touch_if_stale(&self, key: &str, max_age: std::time::Duration) -> Result<bool> {
        // Always delegate GC dedup freshness checks to the authoritative upstream store:
        // local RAM/disk cache timestamps are neither multi-node authoritative nor guaranteed
        // to survive external GC deletion on another node.
        let fresh = self.inner.touch_if_stale(key, max_age)?;
        if fresh {
            if let Ok(mut ram) = self.ram.lock()
                && let Some(entry) = ram.entries.get_mut(key)
            {
                entry.meta.created_at = chrono::Utc::now();
            }
        } else {
            self.evict(key);
        }
        Ok(fresh)
    }

    fn delete_if_older_than(
        &self,
        key: &str,
        cutoff: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool> {
        self.evict(key);
        let deleted = self.inner.delete_if_older_than(key, cutoff)?;
        if deleted {
            self.evict(key);
        }
        Ok(deleted)
    }

    fn stats(&self) -> StoreStats {
        self.inner.stats()
    }

    fn reset_stats(&self) {
        self.inner.reset_stats();
        self.ram_hits.store(0, Ordering::Relaxed);
        self.disk_hits.store(0, Ordering::Relaxed);
        self.exists_hits.store(0, Ordering::Relaxed);
        self.misses.store(0, Ordering::Relaxed);
        self.corrupt_evictions.store(0, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InMemoryObjectStore, KelsonError};

    #[test]
    fn mutable_keys_bypass_cache_while_immutable_keys_hit_ram_and_disk() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Arc::new(InMemoryObjectStore::new());
        let cached = CachedObjectStore::new(
            inner.clone(),
            CacheConfig {
                disk_dir: Some(dir.path().to_path_buf()),
                max_mem_bytes: 16,
                max_disk_bytes: 1024 * 1024,
            },
        )
        .unwrap();

        // Mutable head keys always hit upstream.
        let m1 = cached
            .put_if_absent("heads/ws/main", b"v1".to_vec())
            .unwrap();
        assert_eq!(cached.get("heads/ws/main").unwrap().0, b"v1");
        assert_eq!(inner.stats().gets, 1);
        cached
            .put_if_match("heads/ws/main", &m1.etag, b"v2".to_vec())
            .unwrap();
        assert_eq!(cached.get("heads/ws/main").unwrap().0, b"v2");
        assert_eq!(inner.stats().gets, 2);
        assert!(matches!(
            cached.put_if_match("heads/ws/main", "bad-etag", b"v3".to_vec()),
            Err(KelsonError::Conflict(_))
        ));
        assert_eq!(cached.get("heads/ws/main").unwrap().0, b"v2");

        // Immutable write-through -> RAM hit + exists hit without touching upstream.
        inner.reset_stats();
        cached.put("blobs/aa", b"0123456789".to_vec()).unwrap();
        assert!(cached.exists("blobs/aa").unwrap());
        assert_eq!(cached.get("blobs/aa").unwrap().0, b"0123456789");
        assert_eq!(inner.stats().gets, 0);
        assert_eq!(cached.cache_stats().ram_hits, 1);
        assert_eq!(cached.cache_stats().exists_hits, 1);

        // Inserting a second entry evicts `blobs/aa` from 16-byte RAM cache; next get hits disk!
        cached.put("blobs/bb", b"abcdefghij".to_vec()).unwrap();
        assert_eq!(cached.get("blobs/aa").unwrap().0, b"0123456789");
        assert_eq!(inner.stats().gets, 0);
        assert_eq!(cached.cache_stats().disk_hits, 1);

        // Delete removes from upstream AND invalidates both RAM and disk cache.
        assert!(cached.delete("blobs/aa").unwrap());
        assert!(matches!(
            cached.get("blobs/aa"),
            Err(KelsonError::NotFound(_))
        ));
        assert!(!cached.exists("blobs/aa").unwrap());
    }

    #[test]
    fn branch_containing_commits_segment_is_not_immutable() {
        assert!(is_immutable_key("p/abc123"));
        assert!(is_immutable_key("trees/abc123"));
        assert!(is_immutable_key("bp/pack1"));
        assert!(is_immutable_key("m/vol1/v1"));
        assert!(is_immutable_key("ws/w1/commits/c1"));
        assert!(!is_immutable_key("ws/w1/branches/main"));
        assert!(!is_immutable_key("ws/w1/branches/feat/commits/v1"));
        assert!(!is_immutable_key("ws/w1/commits/a/b"));
        assert!(!is_immutable_key("p/a/b"));
    }

    #[test]
    fn corrupted_disk_cache_is_auto_evicted_and_refetched() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Arc::new(InMemoryObjectStore::new());
        let cached = CachedObjectStore::new(
            inner.clone(),
            CacheConfig {
                disk_dir: Some(dir.path().to_path_buf()),
                max_mem_bytes: 0,
                max_disk_bytes: 1024 * 1024,
            },
        )
        .unwrap();
        cached.put("p/abc", b"good-payload".to_vec()).unwrap();
        let path = CachedObjectStore::disk_path(dir.path(), "p/abc");
        fs::write(&path, b"corrupted").unwrap();

        inner.reset_stats();
        assert_eq!(cached.get("p/abc").unwrap().0, b"good-payload");
        assert_eq!(inner.stats().gets, 1);
        assert_eq!(cached.cache_stats().corrupt_evictions, 1);
    }

    #[test]
    fn disk_cache_evicts_oldest_entries_beyond_max_disk_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Arc::new(InMemoryObjectStore::new());
        // Each cache file has 40B header + etag (64B) + payload (~100B) = ~204B.
        let cached = CachedObjectStore::new(
            inner,
            CacheConfig {
                disk_dir: Some(dir.path().to_path_buf()),
                max_mem_bytes: 0,
                max_disk_bytes: 260,
            },
        )
        .unwrap();
        cached.put("p/one", vec![1u8; 100]).unwrap();
        cached.put("p/two", vec![2u8; 100]).unwrap();
        assert!(cached.cache_stats().disk_bytes <= 260);
        let p_one = CachedObjectStore::disk_path(dir.path(), "p/one");
        let p_two = CachedObjectStore::disk_path(dir.path(), "p/two");
        assert!(!p_one.exists());
        assert!(p_two.exists());
    }

    #[test]
    fn ram_and_disk_caches_evict_true_lru_and_exists_uses_metadata_only() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Arc::new(InMemoryObjectStore::new());
        // RAM holds 20 bytes (fits 2 x 10-byte entries).
        // Disk holds ~450 bytes (fits 2 x ~204-byte entries, evicts 1 on 3rd).
        let cached = CachedObjectStore::new(
            inner.clone(),
            CacheConfig {
                disk_dir: Some(dir.path().to_path_buf()),
                max_mem_bytes: 20,
                max_disk_bytes: 450,
            },
        )
        .unwrap();

        cached.put("p/a", vec![b'a'; 10]).unwrap();
        cached.put("p/b", vec![b'b'; 10]).unwrap();
        // Touch p/a in RAM so p/b becomes LRU.
        assert_eq!(cached.get("p/a").unwrap().0, vec![b'a'; 10]);
        // Insert p/c -> p/b must be evicted from RAM while p/a stays hot in RAM!
        cached.put("p/c", vec![b'c'; 10]).unwrap();
        inner.reset_stats();
        let ram_hits_before = cached.cache_stats().ram_hits;
        assert_eq!(cached.get("p/a").unwrap().0, vec![b'a'; 10]);
        assert_eq!(cached.cache_stats().ram_hits, ram_hits_before + 1);

        // Disk-only true LRU test (max_mem_bytes = 0, fits 2 x ~204B = 408B <= 460B).
        let dir2 = tempfile::tempdir().unwrap();
        let disk_only = CachedObjectStore::new(
            inner.clone(),
            CacheConfig {
                disk_dir: Some(dir2.path().to_path_buf()),
                max_mem_bytes: 0,
                max_disk_bytes: 460,
            },
        )
        .unwrap();
        disk_only.put("p/d1", vec![1u8; 100]).unwrap();
        disk_only.put("p/d2", vec![2u8; 100]).unwrap();
        // Read p/d1 from disk -> promotes p/d1 so p/d2 is now least-recently-used.
        assert_eq!(disk_only.get("p/d1").unwrap().0, vec![1u8; 100]);
        // Insert p/d3 -> evicts p/d2 (not p/d1!).
        disk_only.put("p/d3", vec![3u8; 100]).unwrap();
        assert!(CachedObjectStore::disk_path(dir2.path(), "p/d1").exists());
        assert!(!CachedObjectStore::disk_path(dir2.path(), "p/d2").exists());
        assert!(CachedObjectStore::disk_path(dir2.path(), "p/d3").exists());

        // Non-GC-eligible immutable keys (`blobs/*`) hit disk metadata on exists() without
        // reading/hashing, while truncated < 40B files fall back to upstream.
        disk_only.put("blobs/d1", vec![1u8; 100]).unwrap();
        disk_only.put("blobs/d2", vec![2u8; 100]).unwrap();
        let exists_before = disk_only.cache_stats().exists_hits;
        assert!(disk_only.exists("blobs/d1").unwrap());
        assert_eq!(disk_only.cache_stats().exists_hits, exists_before + 1);

        let b_d2 = CachedObjectStore::disk_path(dir2.path(), "blobs/d2");
        fs::write(&b_d2, b"short").unwrap();
        let exists_before2 = disk_only.cache_stats().exists_hits;
        assert!(disk_only.exists("blobs/d2").unwrap());
        // Truncated file did NOT count as a cache exists hit; fell back to upstream.
        assert_eq!(disk_only.cache_stats().exists_hits, exists_before2);
    }

    #[test]
    fn disk_cache_promotion_never_bypasses_gc_touch_or_external_deletes() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Arc::new(InMemoryObjectStore::new());
        let cached = CachedObjectStore::new(
            inner.clone(),
            CacheConfig {
                disk_dir: Some(dir.path().to_path_buf()),
                max_mem_bytes: 64,
                max_disk_bytes: 1024 * 1024,
            },
        )
        .unwrap();

        // Write p/blob1 and evict it from RAM so it lives only on disk cache.
        cached.put("p/blob1", vec![b'1'; 40]).unwrap();
        cached.put("p/blob2", vec![b'2'; 40]).unwrap();

        // Backdate upstream object to simulate an aged unreferenced blob eligible for GC.
        let stale_ts = Utc::now() - chrono::Duration::minutes(10);
        assert!(inner.set_created_at("p/blob1", stale_ts).unwrap());

        // Promote p/blob1 from disk back into RAM; its cached created_at must NOT be Utc::now().
        let (_, promoted_meta) = cached.get("p/blob1").unwrap();
        assert_eq!(
            promoted_meta.created_at,
            chrono::DateTime::<Utc>::UNIX_EPOCH
        );

        // touch_if_stale MUST delegate upstream and refresh the aged upstream object!
        assert!(
            cached
                .touch_if_stale("p/blob1", std::time::Duration::from_secs(60))
                .unwrap()
        );
        let (_, upstream_meta) = inner.get("p/blob1").unwrap();
        assert!(
            upstream_meta.created_at > stale_ts + chrono::Duration::minutes(5),
            "upstream created_at must be refreshed by delegated touch_if_stale, got {}",
            upstream_meta.created_at
        );

        // External GC deletes p/blob1, trees/t1, m/v/1, tm/1, ws/w1/commits/c1 directly on
        // upstream: exists() and touch_if_stale() must detect deletion and evict local cache.
        for key in ["p/blob1", "trees/t1", "m/v1/1", "tm/1", "ws/w1/commits/c1"] {
            if key != "p/blob1" {
                cached.put(key, b"payload".to_vec()).unwrap();
            }
            assert!(inner.delete(key).unwrap());
            assert!(
                !cached.exists(key).unwrap(),
                "GC-eligible key {key} must not report exists=true after external delete"
            );
            assert!(
                !cached
                    .touch_if_stale(key, std::time::Duration::from_secs(60))
                    .unwrap(),
                "touch_if_stale must return false for externally deleted {key}"
            );
            assert!(matches!(cached.get(key), Err(KelsonError::NotFound(_))));
        }
    }
}
