use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, RwLock};

use ext4_view::{Ext4, Ext4Error, Ext4Read, Metadata, PathBuf as Ext4PathBuf, Timestamp};
use globset::{Glob, GlobSetBuilder};
use kelson_core::{KelsonError, Result};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};

use crate::ext4_fast_diff::{
    EXT4_ROOT_INO, Ext4Layout, Ext4RegularFileReader, FileRawExt4Reader, InodePathType,
    MAX_CACHE_ENTRIES, RawExt4Read, raw_dir_record_budget,
};
use crate::tree::{
    normalize_dir_path, normalize_dir_path_for_resolve, normalize_rel_path_for_resolve,
};

/// Fixed 64 KiB (16 × 4 KiB ext4 blocks) chunk size for Kelson sparse block volumes.
pub const TIERED_CHUNK_SIZE: usize = 65_536;

/// Hard cap on ext4 symlink target size (`i_size`) before calling `ext4_view::Ext4::read_link`,
/// preventing a sparse multi-GiB symlink inode from triggering an unconditional OOM allocation.
pub(crate) const MAX_EXT4_SYMLINK_BYTES: u64 = 64 * 1024;

/// Maximum depth for Zero-VM directory traversal (guards against corrupted ext4 directory loops).
const MAX_TRAVERSAL_DEPTH: usize = 128;

/// Maximum total directory entries visited during a single Zero-VM traversal (`list_dir`/`glob`/`grep`).
const MAX_TRAVERSAL_ENTRIES: usize = 250_000;

/// Maximum worker threads spawned by parallel Zero-VM grep.
const MAX_GREP_THREADS: usize = 64;

/// Maximum symlink hops followed during Zero-VM path resolution.
const MAX_SYMLINK_HOPS: usize = 40;

/// Prefix bytes inspected for NUL bytes to detect binary files before full UTF-8 line scanning.
const BINARY_SNIFF_BYTES: usize = 8 * 1024;

/// Per-line cap for grep match snippets (matching `store.rs`).
const MAX_GREP_LINE_BYTES: usize = 4 * 1024;

/// Hard per-line read cap in `grep_single_file` so single-line / no-newline files cannot OOM.
const MAX_GREP_SCAN_LINE_BYTES: usize = 1024 * 1024;

/// Total output byte cap for grep match collections (matching `store.rs`).
const MAX_GREP_TOTAL_BYTES: usize = 4 * 1024 * 1024;

static ZERO_CHUNK_HASH_CELL: LazyLock<[u8; 32]> = LazyLock::new(|| {
    let zeros = vec![0u8; TIERED_CHUNK_SIZE];
    *blake3::hash(&zeros).as_bytes()
});

/// Returns the BLAKE3 digest of an all-zero [`TIERED_CHUNK_SIZE`] (64 KiB) chunk.
#[inline]
pub fn zero_chunk_hash() -> [u8; 32] {
    *ZERO_CHUNK_HASH_CELL
}

/// Returns `true` if every byte in a 64 KiB chunk is zero.
#[inline]
pub fn is_zero_chunk(chunk: &[u8; TIERED_CHUNK_SIZE]) -> bool {
    chunk
        .as_chunks::<8>()
        .0
        .iter()
        .all(|word| u64::from_ne_bytes(*word) == 0)
}

/// Sparse content-addressed map of a tiered block volume.
///
/// Absent `chunk_idx` entries represent all-zero 64 KiB chunks (0 bytes stored).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparseChunkMap {
    pub volume_size_bytes: u64,
    pub chunk_size: u32,
    pub chunks: BTreeMap<u32, [u8; 32]>,
}

impl SparseChunkMap {
    /// Creates an empty all-zero sparse chunk map of `volume_size_bytes` using [`TIERED_CHUNK_SIZE`].
    pub fn new(volume_size_bytes: u64) -> Self {
        Self {
            volume_size_bytes,
            chunk_size: TIERED_CHUNK_SIZE as u32,
            chunks: BTreeMap::new(),
        }
    }

    /// Total logical chunk slots in the volume (`ceil(volume_size_bytes / chunk_size)`).
    pub fn chunk_count(&self) -> u64 {
        let cs = u64::from(self.chunk_size.max(1));
        self.volume_size_bytes.div_ceil(cs)
    }

    /// Number of populated (non-zero) chunks in the map.
    pub fn non_zero_chunks(&self) -> usize {
        self.chunks.len()
    }

    /// Computes the exact sorted set of chunk indices whose content hash differs between `self`
    /// and `other` (including chunks added or zeroed/removed).
    pub fn diff_chunks(&self, other: &SparseChunkMap) -> BTreeSet<u32> {
        let mut changed = BTreeSet::new();
        let mut a_iter = self.chunks.iter().peekable();
        let mut b_iter = other.chunks.iter().peekable();

        loop {
            match (a_iter.peek().copied(), b_iter.peek().copied()) {
                (Some((&ak, ah)), Some((&bk, bh))) => match ak.cmp(&bk) {
                    std::cmp::Ordering::Less => {
                        changed.insert(ak);
                        a_iter.next();
                    }
                    std::cmp::Ordering::Greater => {
                        changed.insert(bk);
                        b_iter.next();
                    }
                    std::cmp::Ordering::Equal => {
                        if ah != bh {
                            changed.insert(ak);
                        }
                        a_iter.next();
                        b_iter.next();
                    }
                },
                (Some((&ak, _)), None) => {
                    changed.insert(ak);
                    a_iter.next();
                }
                (None, Some((&bk, _))) => {
                    changed.insert(bk);
                    b_iter.next();
                }
                (None, None) => break,
            }
        }
        changed
    }
}

/// Read-only provider of content-addressed 64 KiB volume chunks.
///
/// Decoupled from `kelson-block` so Wave 2 can trivially implement this trait for
/// `kelson_block::tiered::TieredChunkStore` while unit tests and offline tools use
/// [`MemChunkProvider`].
pub trait ChunkReadProvider: Send + Sync {
    fn read_chunk(&self, chunk_idx: u32, hash: &[u8; 32]) -> Result<Arc<[u8; TIERED_CHUNK_SIZE]>>;
}

/// Thread-safe in-memory [`ChunkReadProvider`] with read instrumentation for unit tests and local tools.
#[derive(Debug, Default)]
pub struct MemChunkProvider {
    chunks: RwLock<HashMap<[u8; 32], Arc<[u8; TIERED_CHUNK_SIZE]>>>,
    reads: AtomicU64,
}

impl MemChunkProvider {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a chunk under an explicit BLAKE3 hash (overwrites if already present).
    pub fn insert_chunk(&self, hash: [u8; 32], data: [u8; TIERED_CHUNK_SIZE]) {
        let mut guard = self.chunks.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(hash, Arc::new(data));
    }

    /// Inserts a pre-wrapped `Arc` chunk under an explicit BLAKE3 hash.
    pub fn insert_arc(&self, hash: [u8; 32], data: Arc<[u8; TIERED_CHUNK_SIZE]>) {
        let mut guard = self.chunks.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(hash, data);
    }

    /// Hashes `data` with BLAKE3, stores it in memory, and returns the digest.
    pub fn insert_bytes(&self, data: &[u8; TIERED_CHUNK_SIZE]) -> [u8; 32] {
        let hash = *blake3::hash(data.as_slice()).as_bytes();
        self.insert_chunk(hash, *data);
        hash
    }

    pub fn contains(&self, hash: &[u8; 32]) -> bool {
        let guard = self.chunks.read().unwrap_or_else(|e| e.into_inner());
        guard.contains_key(hash)
    }

    pub fn len(&self) -> usize {
        let guard = self.chunks.read().unwrap_or_else(|e| e.into_inner());
        guard.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total number of `read_chunk` calls served by this provider since creation or last reset.
    pub fn read_count(&self) -> u64 {
        self.reads.load(Ordering::Relaxed)
    }

    /// Resets the `read_chunk` instrumentation counter to zero.
    pub fn reset_read_count(&self) {
        self.reads.store(0, Ordering::Relaxed);
    }
}

impl ChunkReadProvider for MemChunkProvider {
    fn read_chunk(&self, chunk_idx: u32, hash: &[u8; 32]) -> Result<Arc<[u8; TIERED_CHUNK_SIZE]>> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let guard = self.chunks.read().unwrap_or_else(|e| e.into_inner());
        guard.get(hash).cloned().ok_or_else(|| {
            KelsonError::NotFound(format!(
                "chunk {chunk_idx} ({}) not found in MemChunkProvider",
                blake3::Hash::from_bytes(*hash).to_hex()
            ))
        })
    }
}

const HOT_CHUNK_CACHE_SLOTS: usize = 8;

/// [`ext4_view::Ext4Read`] adapter reading directly over a sparse 64 KiB [`SparseChunkMap`].
///
/// Maintains a small bounded hot-chunk MRU cache (`HOT_CHUNK_CACHE_SLOTS` `Arc` handles) so
/// interleaved reads across superblock, inode-table, and directory-block chunks never redundantly
/// re-hit the underlying provider, and zero-fills absent sparse chunks directly without I/O.
pub struct ChunkMapExt4Reader {
    map: Arc<SparseChunkMap>,
    provider: Arc<dyn ChunkReadProvider>,
    hot_chunks: Vec<(u32, Arc<[u8; TIERED_CHUNK_SIZE]>)>,
}

impl ChunkMapExt4Reader {
    pub fn new(map: Arc<SparseChunkMap>, provider: Arc<dyn ChunkReadProvider>) -> Self {
        Self {
            map,
            provider,
            hot_chunks: Vec::with_capacity(HOT_CHUNK_CACHE_SLOTS),
        }
    }

    pub fn map(&self) -> &Arc<SparseChunkMap> {
        &self.map
    }

    pub fn provider(&self) -> &Arc<dyn ChunkReadProvider> {
        &self.provider
    }

    /// Reads exact bytes starting at `start_byte` into `dst`, returning `KelsonError` on out-of-bounds
    /// or provider failures.
    pub fn read_exact_at(&mut self, start_byte: u64, dst: &mut [u8]) -> Result<()> {
        if dst.is_empty() {
            return Ok(());
        }
        if self.map.chunk_size as usize != TIERED_CHUNK_SIZE {
            return Err(KelsonError::InvalidArgument(format!(
                "unsupported SparseChunkMap chunk_size {} (expected {TIERED_CHUNK_SIZE})",
                self.map.chunk_size
            )));
        }
        let end_byte = start_byte.checked_add(dst.len() as u64).ok_or_else(|| {
            KelsonError::InvalidArgument("chunk read offset overflow".to_string())
        })?;
        if end_byte > self.map.volume_size_bytes {
            return Err(KelsonError::InvalidArgument(format!(
                "chunk read out of bounds: {start_byte}..{end_byte} > {}",
                self.map.volume_size_bytes
            )));
        }

        let mut pos = start_byte;
        let mut remaining = dst;
        while !remaining.is_empty() {
            let chunk_idx_u64 = pos / (TIERED_CHUNK_SIZE as u64);
            let chunk_idx = u32::try_from(chunk_idx_u64).map_err(|_| {
                KelsonError::InvalidArgument(format!(
                    "chunk index {chunk_idx_u64} exceeds u32::MAX"
                ))
            })?;
            let offset_in_chunk = (pos % (TIERED_CHUNK_SIZE as u64)) as usize;
            let take = (TIERED_CHUNK_SIZE - offset_in_chunk).min(remaining.len());

            if let Some(hit_pos) = self
                .hot_chunks
                .iter()
                .position(|(idx, _)| *idx == chunk_idx)
            {
                if hit_pos != 0 {
                    let entry = self.hot_chunks.remove(hit_pos);
                    self.hot_chunks.insert(0, entry);
                }
                let hot_buf = &self.hot_chunks[0].1;
                remaining[..take]
                    .copy_from_slice(&hot_buf[offset_in_chunk..offset_in_chunk + take]);
            } else if let Some(hash) = self.map.chunks.get(&chunk_idx) {
                let buf = self.provider.read_chunk(chunk_idx, hash)?;
                remaining[..take].copy_from_slice(&buf[offset_in_chunk..offset_in_chunk + take]);
                if self.hot_chunks.len() >= HOT_CHUNK_CACHE_SLOTS {
                    self.hot_chunks.pop();
                }
                self.hot_chunks.insert(0, (chunk_idx, buf));
            } else {
                // Sparse absent chunk: zero-fill directly with zero provider I/O.
                remaining[..take].fill(0);
            }

            pos += take as u64;
            remaining = &mut remaining[take..];
        }
        Ok(())
    }
}

impl Ext4Read for ChunkMapExt4Reader {
    fn read(
        &mut self,
        start_byte: u64,
        dst: &mut [u8],
    ) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
        self.read_exact_at(start_byte, dst)
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync + 'static>)
    }
}

/// Entry kind returned by Zero-VM ext4 inspection APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ZeroVmKind {
    File,
    Dir,
    Symlink,
}

/// Stat metadata returned by Zero-VM ext4 inspection APIs (does not follow the final symlink).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroVmStat {
    pub kind: ZeroVmKind,
    pub size: u64,
    pub mode: u32,
    pub mtime_ns: i64,
    pub symlink_target: Option<String>,
}

/// Directory listing entry returned by Zero-VM ext4 inspection APIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroVmEntry {
    pub path: String,
    pub name: String,
    pub kind: ZeroVmKind,
    pub size: u64,
    pub mode: u32,
    pub mtime_ns: i64,
    pub symlink_target: Option<String>,
}

/// Single grep match returned by Zero-VM parallel grep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroVmGrepMatch {
    pub path: String,
    pub line: usize,
    pub text: String,
}

pub(crate) fn timestamp_to_ns(ts: Timestamp) -> i64 {
    ts.seconds()
        .saturating_mul(1_000_000_000)
        .saturating_add(i64::from(ts.nanoseconds()))
}

fn kind_from_metadata(md: &Metadata) -> Option<ZeroVmKind> {
    if md.is_symlink() {
        Some(ZeroVmKind::Symlink)
    } else if md.is_dir() {
        Some(ZeroVmKind::Dir)
    } else if md.file_type().is_regular_file() {
        Some(ZeroVmKind::File)
    } else {
        None
    }
}

pub(crate) fn map_ext4_err(context: &str, err: Ext4Error) -> KelsonError {
    match err {
        Ext4Error::NotFound => KelsonError::NotFound(format!("{context}: not found")),
        Ext4Error::NotADirectory => {
            KelsonError::InvalidArgument(format!("{context}: not a directory"))
        }
        Ext4Error::IsADirectory => {
            KelsonError::InvalidArgument(format!("{context}: is a directory"))
        }
        Ext4Error::IsASpecialFile => {
            KelsonError::InvalidArgument(format!("{context}: is a special file"))
        }
        Ext4Error::NotASymlink => KelsonError::InvalidArgument(format!("{context}: not a symlink")),
        Ext4Error::MalformedPath => {
            KelsonError::InvalidArgument(format!("{context}: malformed path"))
        }
        Ext4Error::TooManySymlinks => {
            KelsonError::InvalidArgument(format!("{context}: too many levels of symbolic links"))
        }
        other => KelsonError::Storage(format!("{context}: {other}")),
    }
}

fn truncate_utf8_bounded(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let suffix = "...";
    let target = max_bytes.saturating_sub(suffix.len());
    let mut end = target;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + suffix.len());
    out.push_str(&s[..end]);
    out.push_str(suffix);
    out
}

enum SharedRawReaderInner {
    Chunk(ChunkMapExt4Reader),
    File(FileRawExt4Reader),
    Boxed(Box<dyn Ext4Read>),
}

/// Shared single-threaded raw ext4 reader allowing `Ext4Layout` pre-validation / directory-block
/// guards and `ext4_view::Ext4` to reuse the same underlying reader (preserving chunk hot-cursor
/// hits and a single FD / boxed reader ownership).
#[derive(Clone)]
pub(crate) struct SharedRawReader(Rc<RefCell<SharedRawReaderInner>>);

impl SharedRawReader {
    fn from_chunk(reader: ChunkMapExt4Reader) -> Self {
        Self(Rc::new(RefCell::new(SharedRawReaderInner::Chunk(reader))))
    }

    fn from_file(reader: FileRawExt4Reader) -> Self {
        Self(Rc::new(RefCell::new(SharedRawReaderInner::File(reader))))
    }

    fn from_boxed(reader: Box<dyn Ext4Read>) -> Self {
        Self(Rc::new(RefCell::new(SharedRawReaderInner::Boxed(reader))))
    }
}

impl RawExt4Read for SharedRawReader {
    fn volume_size_bytes(&self) -> Option<u64> {
        match &*self.0.borrow() {
            SharedRawReaderInner::Chunk(r) => Some(r.map().volume_size_bytes),
            SharedRawReaderInner::File(r) => Some(r.size()),
            SharedRawReaderInner::Boxed(_) => None,
        }
    }

    fn read_exact_at(&mut self, start_byte: u64, dst: &mut [u8]) -> Result<()> {
        match &mut *self.0.borrow_mut() {
            SharedRawReaderInner::Chunk(r) => r.read_exact_at(start_byte, dst),
            SharedRawReaderInner::File(r) => r.read_exact_at(start_byte, dst),
            SharedRawReaderInner::Boxed(r) => r
                .read(start_byte, dst)
                .map_err(|e| KelsonError::Storage(format!("ext4 read error at {start_byte}: {e}"))),
        }
    }
}

impl Ext4Read for SharedRawReader {
    fn read(
        &mut self,
        start_byte: u64,
        dst: &mut [u8],
    ) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
        match &mut *self.0.borrow_mut() {
            SharedRawReaderInner::Chunk(r) => r
                .read_exact_at(start_byte, dst)
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync + 'static>),
            SharedRawReaderInner::File(r) => r
                .read_exact_at(start_byte, dst)
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync + 'static>),
            SharedRawReaderInner::Boxed(r) => r.read(start_byte, dst),
        }
    }
}

struct Ext4PathDirGuard {
    layout: Arc<Ext4Layout>,
    reader: SharedRawReader,
    validated_dir_blocks: HashMap<u32, Vec<u64>>,
    dir_children_cache: HashMap<u32, HashMap<Vec<u8>, u32>>,
    visited_dir_meta_blocks: HashSet<u64>,
    visited_dir_data_blocks: HashSet<u64>,
    remaining_cached_entries: usize,
    remaining_raw_records: usize,
}

impl Ext4PathDirGuard {
    fn new(layout: Ext4Layout, reader: SharedRawReader) -> Self {
        Self {
            layout: Arc::new(layout),
            reader,
            validated_dir_blocks: HashMap::new(),
            dir_children_cache: HashMap::new(),
            visited_dir_meta_blocks: HashSet::new(),
            visited_dir_data_blocks: HashSet::new(),
            remaining_cached_entries: MAX_CACHE_ENTRIES,
            remaining_raw_records: raw_dir_record_budget(MAX_CACHE_ENTRIES),
        }
    }

    fn ensure_dir_validated(&mut self, dir_ino: u32) -> Result<bool> {
        if self.validated_dir_blocks.contains_key(&dir_ino) {
            return Ok(true);
        }
        let Some(blocks) = self.layout.validate_dir_blocks_for_lookup(
            &mut self.reader,
            dir_ino,
            &mut self.visited_dir_meta_blocks,
            &mut self.visited_dir_data_blocks,
        )?
        else {
            return Ok(false);
        };
        self.validated_dir_blocks.insert(dir_ino, blocks);
        Ok(true)
    }

    fn lookup_child(&mut self, dir_ino: u32, seg: &[u8]) -> Result<Option<u32>> {
        if let Some(entries) = self.dir_children_cache.get(&dir_ino) {
            return Ok(entries.get(seg).copied());
        }
        let Some(blocks) = self.validated_dir_blocks.get(&dir_ino) else {
            return Ok(None);
        };
        let entries = self.layout.read_children_in_dir_blocks(
            &mut self.reader,
            dir_ino,
            blocks,
            &mut self.remaining_cached_entries,
            &mut self.remaining_raw_records,
        )?;
        let found = entries.get(seg).copied();
        self.dir_children_cache.insert(dir_ino, entries);
        // Release the cached block-list backing memory once all entries are indexed, while
        // keeping `dir_ino` present in `validated_dir_blocks` so `ensure_dir_validated` stays O(1).
        if let Some(cached_blocks) = self.validated_dir_blocks.get_mut(&dir_ino) {
            cached_blocks.clear();
            cached_blocks.shrink_to_fit();
        }
        Ok(found)
    }

    /// Validates every directory inode along the parent chain of `norm_path` BEFORE `ext4-view`
    /// resolves `norm_path`, ensuring extent contiguity / no extents past `i_size` / indirect
    /// integrity and safe `dx_root`/`dx_node` `count`/`limit` bounds under `metadata_csum`.
    fn validate_path_ancestors(&mut self, norm_path: &str) -> Result<()> {
        self.validate_path_ancestors_bytes(norm_path.as_bytes())
    }

    fn validate_path_ancestors_bytes(&mut self, raw_path: &[u8]) -> Result<()> {
        let parts: Vec<&[u8]> = raw_path
            .split(|&b| b == b'/')
            .filter(|s| !s.is_empty())
            .collect();
        if parts.is_empty() {
            return Ok(());
        }
        let mut cur_ino = EXT4_ROOT_INO;
        let mut seen_ancestors = HashSet::new();
        seen_ancestors.insert(EXT4_ROOT_INO);

        for (idx, &seg) in parts.iter().enumerate() {
            if !self.ensure_dir_validated(cur_ino)? {
                return Ok(());
            }
            if seg == b"." {
                continue;
            }
            if seg == b".." {
                return Err(KelsonError::InvalidArgument(format!(
                    "unexpected '..' component in direct ext4 path lookup: {:?}",
                    String::from_utf8_lossy(raw_path)
                )));
            }
            if idx + 1 == parts.len() {
                break;
            }
            let Some(child_ino) = self.lookup_child(cur_ino, seg)? else {
                return Ok(());
            };
            let path_type = if self.validated_dir_blocks.contains_key(&child_ino) {
                InodePathType::Dir
            } else {
                self.layout.inode_path_type(&mut self.reader, child_ino)?
            };
            match path_type {
                InodePathType::Dir => {
                    if !seen_ancestors.insert(child_ino) {
                        return Err(KelsonError::InvalidArgument(format!(
                            "ext4 directory inode cycle detected (inode {child_ino}) while resolving {:?}",
                            String::from_utf8_lossy(raw_path)
                        )));
                    }
                    cur_ino = child_ino;
                }
                InodePathType::Symlink => {
                    return Err(KelsonError::InvalidArgument(format!(
                        "unexpected intermediate symlink component {:?} in direct ext4 path lookup {:?}",
                        String::from_utf8_lossy(seg),
                        String::from_utf8_lossy(raw_path)
                    )));
                }
                InodePathType::Other => return Ok(()),
            }
        }
        Ok(())
    }

    /// Validates every directory ancestor of `raw_path` and resolves its leaf inode number
    /// directly via `Ext4Layout` (rejecting `..`, intermediate symlinks, non-directory ancestors,
    /// and directory inode cycles).
    fn resolve_leaf_inode_bytes(&mut self, raw_path: &[u8]) -> Result<u32> {
        let parts: Vec<&[u8]> = raw_path
            .split(|&b| b == b'/')
            .filter(|s| !s.is_empty())
            .collect();
        if parts.is_empty() {
            return Ok(EXT4_ROOT_INO);
        }
        let mut cur_ino = EXT4_ROOT_INO;
        let mut seen_ancestors = HashSet::new();
        seen_ancestors.insert(EXT4_ROOT_INO);

        for (idx, &seg) in parts.iter().enumerate() {
            if !self.ensure_dir_validated(cur_ino)? {
                return Err(KelsonError::InvalidArgument(format!(
                    "{}: not a directory",
                    String::from_utf8_lossy(raw_path)
                )));
            }
            if seg == b"." {
                continue;
            }
            if seg == b".." {
                return Err(KelsonError::InvalidArgument(format!(
                    "unexpected '..' component in direct ext4 path lookup: {:?}",
                    String::from_utf8_lossy(raw_path)
                )));
            }
            let Some(child_ino) = self.lookup_child(cur_ino, seg)? else {
                return Err(KelsonError::NotFound(format!(
                    "{}: not found",
                    String::from_utf8_lossy(raw_path)
                )));
            };
            if idx + 1 == parts.len() {
                return Ok(child_ino);
            }
            let path_type = if self.validated_dir_blocks.contains_key(&child_ino) {
                InodePathType::Dir
            } else {
                self.layout.inode_path_type(&mut self.reader, child_ino)?
            };
            match path_type {
                InodePathType::Dir => {
                    if !seen_ancestors.insert(child_ino) {
                        return Err(KelsonError::InvalidArgument(format!(
                            "ext4 directory inode cycle detected (inode {child_ino}) while resolving {:?}",
                            String::from_utf8_lossy(raw_path)
                        )));
                    }
                    cur_ino = child_ino;
                }
                InodePathType::Symlink => {
                    return Err(KelsonError::InvalidArgument(format!(
                        "unexpected intermediate symlink component {:?} in direct ext4 path lookup {:?}",
                        String::from_utf8_lossy(seg),
                        String::from_utf8_lossy(raw_path)
                    )));
                }
                InodePathType::Other => {
                    return Err(KelsonError::InvalidArgument(format!(
                        "{}: not a directory",
                        String::from_utf8_lossy(raw_path)
                    )));
                }
            }
        }
        Ok(cur_ino)
    }
}

/// Pre-validated `ext4_view::Ext4` wrapper that validates superblock/BGD geometry via
/// `Ext4Layout::read` BEFORE calling `Ext4::load`, validates every ancestor directory's
/// block map and htree `dx_root`/`dx_node` headers BEFORE `ext4-view` resolves any path,
/// and serves ALL regular-file reads through our streaming `Ext4Layout`-backed
/// [`Ext4RegularFileReader`] (properly decoding unwritten extents `ee_len > 32_768`).
pub(crate) struct ValidatedExt4 {
    fs: Ext4,
    guard: RefCell<Ext4PathDirGuard>,
}

impl ValidatedExt4 {
    fn from_shared(shared: SharedRawReader) -> Result<Self> {
        let mut layout_reader = shared.clone();
        let layout = Ext4Layout::read(&mut layout_reader)?;
        let fs =
            Ext4::load(Box::new(shared.clone())).map_err(|e| map_ext4_err("ext4-view load", e))?;
        Ok(Self {
            fs,
            guard: RefCell::new(Ext4PathDirGuard::new(layout, shared)),
        })
    }

    pub(crate) fn from_chunk_volume(
        map: Arc<SparseChunkMap>,
        provider: Arc<dyn ChunkReadProvider>,
    ) -> Result<Self> {
        Self::from_shared(SharedRawReader::from_chunk(ChunkMapExt4Reader::new(
            map, provider,
        )))
    }

    pub(crate) fn load_from_path(path: &Path) -> Result<Self> {
        let file_reader = FileRawExt4Reader::open(path)?;
        Self::from_shared(SharedRawReader::from_file(file_reader))
    }

    pub(crate) fn load_from_reader(reader: Box<dyn Ext4Read>) -> Result<Self> {
        Self::from_shared(SharedRawReader::from_boxed(reader))
    }

    pub(crate) fn ext4(&self) -> &Ext4 {
        &self.fs
    }

    pub(crate) fn symlink_metadata(&self, norm_path: &str) -> Result<Metadata> {
        self.guard.borrow_mut().validate_path_ancestors(norm_path)?;
        let abs = if norm_path.is_empty() {
            "/".to_string()
        } else {
            format!("/{norm_path}")
        };
        self.fs
            .symlink_metadata(abs.as_str())
            .map_err(|e| map_ext4_err(&abs, e))
    }

    pub(crate) fn symlink_metadata_raw(&self, raw_path: &Ext4PathBuf) -> Result<Metadata> {
        self.guard
            .borrow_mut()
            .validate_path_ancestors_bytes(raw_path.as_ref())?;
        self.fs
            .symlink_metadata(raw_path.as_path())
            .map_err(|e| map_ext4_err(&raw_path.display().to_string(), e))
    }

    pub(crate) fn read_link_bounded(&self, norm_path: &str, md: &Metadata) -> Result<String> {
        let abs = if norm_path.is_empty() {
            "/".to_string()
        } else {
            format!("/{norm_path}")
        };
        if md.len() > MAX_EXT4_SYMLINK_BYTES {
            return Err(KelsonError::InvalidArgument(format!(
                "{abs}: symlink target length {} exceeds maximum ({MAX_EXT4_SYMLINK_BYTES})",
                md.len()
            )));
        }
        self.guard.borrow_mut().validate_path_ancestors(norm_path)?;
        Ok(self
            .fs
            .read_link(abs.as_str())
            .map_err(|e| map_ext4_err(&abs, e))?
            .display()
            .to_string())
    }

    pub(crate) fn open(&self, norm_rel: &str) -> Result<Ext4RegularFileReader<SharedRawReader>> {
        let abs = if norm_rel.is_empty() {
            "/".to_string()
        } else {
            format!("/{norm_rel}")
        };
        let (layout, reader, ino) = {
            let mut guard = self.guard.borrow_mut();
            let ino = guard.resolve_leaf_inode_bytes(norm_rel.as_bytes())?;
            (Arc::clone(&guard.layout), guard.reader.clone(), ino)
        };
        layout.open_regular_file_inode(reader, ino, &abs)
    }

    pub(crate) fn open_raw(
        &self,
        raw_path: &Ext4PathBuf,
    ) -> Result<Ext4RegularFileReader<SharedRawReader>> {
        let display = raw_path.display().to_string();
        let (layout, reader, ino) = {
            let mut guard = self.guard.borrow_mut();
            let ino = guard.resolve_leaf_inode_bytes(raw_path.as_ref())?;
            (Arc::clone(&guard.layout), guard.reader.clone(), ino)
        };
        layout.open_regular_file_inode(reader, ino, &display)
    }
}

fn open_ext4_from_parts(
    map: Arc<SparseChunkMap>,
    provider: Arc<dyn ChunkReadProvider>,
) -> Result<Ext4> {
    let mut reader = ChunkMapExt4Reader::new(map, provider);
    let _layout = Ext4Layout::read(&mut reader)?;
    Ext4::load(Box::new(reader)).map_err(|e| map_ext4_err("ext4-view load", e))
}

/// Thread-safe Zero-VM handle over a sparse chunk-backed ext4 volume.
///
/// `ext4_view::Ext4` is `!Send + !Sync` (`Rc<Ext4Inner>`), so this handle stores the shared
/// `Arc<SparseChunkMap>` and `Arc<dyn ChunkReadProvider>` and opens cheap per-operation / per-thread
/// `Ext4` readers on demand (cold open reads only 1–2 chunks for superblock + BGD!).
#[derive(Clone)]
pub struct ZeroVmExt4Volume {
    map: Arc<SparseChunkMap>,
    provider: Arc<dyn ChunkReadProvider>,
}

impl ZeroVmExt4Volume {
    pub fn new(map: Arc<SparseChunkMap>, provider: Arc<dyn ChunkReadProvider>) -> Self {
        Self { map, provider }
    }

    pub fn map(&self) -> &Arc<SparseChunkMap> {
        &self.map
    }

    pub fn provider(&self) -> &Arc<dyn ChunkReadProvider> {
        &self.provider
    }

    /// Opens a fresh `ext4_view::Ext4` handle backed by [`ChunkMapExt4Reader`], pre-validating
    /// ext4 superblock/BGD geometry via `Ext4Layout::read` before `Ext4::load`.
    pub fn open_ext4(&self) -> Result<Ext4> {
        open_ext4_from_parts(Arc::clone(&self.map), Arc::clone(&self.provider))
    }

    pub(crate) fn open_validated_ext4(&self) -> Result<ValidatedExt4> {
        ValidatedExt4::from_chunk_volume(Arc::clone(&self.map), Arc::clone(&self.provider))
    }

    /// Reads an entire regular file cleanly with NO hardcoded 64 MiB size cap.
    pub fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        self.read_file_with_limit(path, None)
    }

    /// Reads a regular file, enforcing an optional caller-specified `max_bytes` guard BEFORE
    /// allocating the output buffer. Resolves symlinks component-by-component with guest
    /// `/workspace` root semantics (never resolving external `/etc/...` against volume root).
    pub fn read_file_with_limit(&self, path: &str, max_bytes: Option<u64>) -> Result<Vec<u8>> {
        let (norm, resolve_path) = normalize_rel_path_for_resolve(path)?;
        let fs = self.open_validated_ext4()?;
        let (resolved, st) = resolve_path_in_ext4_instance(&fs, &resolve_path, true)?;
        match st.kind {
            ZeroVmKind::File => read_file_from_ext4_instance(&fs, &resolved, max_bytes),
            ZeroVmKind::Dir => Err(KelsonError::InvalidArgument(format!(
                "{norm}: is a directory"
            ))),
            ZeroVmKind::Symlink => Err(KelsonError::InvalidArgument(format!(
                "{norm}: unresolved symlink"
            ))),
        }
    }

    /// Stats a path without following a trailing symlink (unless a trailing `/` or `/.` requires
    /// directory resolution), so absolute symlinks such as `.venv/bin/python -> /usr/bin/python3`
    /// report `ZeroVmKind::Symlink` + `symlink_target`.
    pub fn stat(&self, path: &str) -> Result<ZeroVmStat> {
        let (_, resolve_path) = normalize_dir_path_for_resolve(path)?;
        let fs = self.open_validated_ext4()?;
        let (_, st) = resolve_path_in_ext4_instance(&fs, &resolve_path, false)?;
        Ok(st)
    }

    /// Stats a path literally without following ANY symlink (intermediate or final).
    ///
    /// Walks every strict ancestor with non-following `stat_in_ext4_instance` and returns
    /// `Ok(None)` whenever any strict ancestor is missing or not a directory (`File`/`Symlink`),
    /// or when `path` itself does not exist.
    pub fn literal_stat(&self, path: &str) -> Result<Option<ZeroVmStat>> {
        let norm = normalize_dir_path(path)?;
        let fs = self.open_validated_ext4()?;
        literal_stat_in_ext4_instance(&fs, &norm)
    }

    /// Returns `true` if `path` exists (including dangling/absolute symlinks).
    pub fn exists(&self, path: &str) -> Result<bool> {
        match self.stat(path) {
            Ok(_) => Ok(true),
            Err(KelsonError::NotFound(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Lists entries under `path` (`""`, `"/"`, or relative dir path), deterministically sorted
    /// by relative path. Skips `.`, `..`, and root `/lost+found`.
    pub fn list_dir(&self, path: &str, recursive: bool) -> Result<Vec<ZeroVmEntry>> {
        self.list_dir_with_budget(path, recursive, MAX_TRAVERSAL_ENTRIES)
    }

    fn list_dir_with_budget(
        &self,
        path: &str,
        recursive: bool,
        max_entries: usize,
    ) -> Result<Vec<ZeroVmEntry>> {
        let (norm, resolve_path) = normalize_dir_path_for_resolve(path)?;
        let fs = self.open_validated_ext4()?;
        let (resolved, st) = resolve_path_in_ext4_instance(&fs, &resolve_path, true)?;
        if st.kind != ZeroVmKind::Dir {
            return Err(KelsonError::InvalidArgument(format!(
                "{norm}: not a directory"
            )));
        }
        let abs = if resolved.is_empty() {
            Ext4PathBuf::new("/")
        } else {
            Ext4PathBuf::new(&format!("/{resolved}"))
        };

        let mut guard = Ext4WalkGuard::new(&self.map, &self.provider, &resolved, max_entries)?;
        let start_ino = guard.start_ino;
        let mut out = Vec::new();
        list_dir_inner(
            fs.ext4(),
            &abs,
            start_ino,
            0,
            recursive,
            &mut guard,
            &mut out,
        )?;
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    /// Matches all file, directory, and symlink paths in the volume against a glob `pattern`.
    pub fn glob(&self, pattern: &str) -> Result<Vec<String>> {
        self.glob_with_budget(pattern, MAX_TRAVERSAL_ENTRIES)
    }

    fn glob_with_budget(&self, pattern: &str, max_entries: usize) -> Result<Vec<String>> {
        let mut builder = GlobSetBuilder::new();
        builder.add(
            Glob::new(pattern).map_err(|e| {
                KelsonError::InvalidArgument(format!("invalid glob {pattern}: {e}"))
            })?,
        );
        let matcher = builder
            .build()
            .map_err(|e| KelsonError::InvalidArgument(format!("glob compile failed: {e}")))?;

        let fs = self.open_validated_ext4()?;
        let mut guard = Ext4WalkGuard::new(&self.map, &self.provider, "", max_entries)?;
        let start_ino = guard.start_ino;
        let root = Ext4PathBuf::new("/");
        let mut matched = Vec::new();
        collect_glob_paths(
            fs.ext4(),
            &root,
            start_ino,
            0,
            &matcher,
            &mut guard,
            &mut matched,
        )?;
        matched.sort();
        Ok(matched)
    }

    /// Parallel Zero-VM regex search across all text files in the volume using `std::thread::scope`.
    ///
    /// Each worker thread opens its own `Ext4::load(Box::new(ChunkMapExt4Reader::new(...)))`
    /// (respecting `Ext4: !Send`) while sharing the thread-safe `Arc<dyn ChunkReadProvider>`.
    /// Results are deterministically ordered by `(path, line)` and binary files are skipped via
    /// an 8 KiB streaming header sniff (so huge binary files are never loaded into RAM).
    pub fn grep(
        &self,
        pattern: &str,
        case_insensitive: bool,
        max_matches: Option<usize>,
        threads: usize,
    ) -> Result<Vec<ZeroVmGrepMatch>> {
        self.grep_filtered(pattern, case_insensitive, max_matches, threads, |_| true)
    }

    /// Internal parallel Zero-VM grep supporting a pre-scan path filter `include_path` so overlay
    /// deletions/overrides are skipped BEFORE scanning and counting against `MAX_GREP_TOTAL_BYTES`.
    pub(crate) fn grep_filtered<F>(
        &self,
        pattern: &str,
        case_insensitive: bool,
        max_matches: Option<usize>,
        threads: usize,
        mut include_path: F,
    ) -> Result<Vec<ZeroVmGrepMatch>>
    where
        F: FnMut(&str) -> bool,
    {
        let regex = RegexBuilder::new(pattern)
            .case_insensitive(case_insensitive)
            .build()
            .map_err(|e| KelsonError::InvalidArgument(format!("invalid regex {pattern}: {e}")))?;

        let limit = max_matches.unwrap_or(usize::MAX);
        if limit == 0 {
            return Ok(Vec::new());
        }

        // Step 1: Collect regular file paths from directory entries (never reads file data).
        let fs = self.open_validated_ext4()?;
        let mut guard = Ext4WalkGuard::new(&self.map, &self.provider, "", MAX_TRAVERSAL_ENTRIES)?;
        let start_ino = guard.start_ino;
        let root = Ext4PathBuf::new("/");
        let mut regular_files: Vec<(String, Ext4PathBuf)> = Vec::new();
        collect_regular_files(
            fs.ext4(),
            &root,
            start_ino,
            0,
            &mut guard,
            &mut regular_files,
        )?;
        drop(fs);
        drop(guard);

        // Exclude shadowed/deleted paths BEFORE sorting and scanning.
        regular_files.retain(|(rel, _)| include_path(rel));
        regular_files.sort_by(|a, b| a.0.cmp(&b.0));

        if regular_files.is_empty() {
            return Ok(Vec::new());
        }

        let max_workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(MAX_GREP_THREADS);
        let worker_count = threads.clamp(1, max_workers).min(regular_files.len());
        let chunk_len = regular_files.len().div_ceil(worker_count);
        let slices: Vec<&[(String, Ext4PathBuf)]> = regular_files.chunks(chunk_len).collect();

        // Step 2: Parallel scan with per-thread `Ext4` instances sharing `provider`.
        let regex_ref = &regex;
        let map_ref = &self.map;
        let provider_ref = &self.provider;

        let worker_results: Vec<Result<Vec<ZeroVmGrepMatch>>> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(slices.len());
            for file_slice in slices {
                handles.push(scope.spawn(move || -> Result<Vec<ZeroVmGrepMatch>> {
                    let ext4 = ValidatedExt4::from_chunk_volume(
                        Arc::clone(map_ref),
                        Arc::clone(provider_ref),
                    )?;
                    let mut local = Vec::new();
                    let mut local_bytes = 0usize;

                    for (rel, raw_path) in file_slice {
                        if local.len() >= limit || local_bytes >= MAX_GREP_TOTAL_BYTES {
                            break;
                        }
                        grep_single_file(
                            &ext4,
                            rel,
                            raw_path,
                            regex_ref,
                            limit,
                            &mut local,
                            &mut local_bytes,
                        )?;
                    }
                    Ok(local)
                }));
            }

            let mut collected = Vec::with_capacity(handles.len());
            for h in handles {
                let res = match h.join() {
                    Ok(worker_res) => worker_res,
                    Err(_) => Err(KelsonError::Internal(
                        "Zero-VM grep worker thread panicked".to_string(),
                    )),
                };
                collected.push(res);
            }
            collected
        });

        let mut merged = Vec::new();
        let mut total_bytes = 0usize;
        for part in worker_results {
            for m in part? {
                if merged.len() >= limit {
                    return Ok(merged);
                }
                let entry_bytes = m.path.len().saturating_add(m.text.len());
                if total_bytes.saturating_add(entry_bytes) > MAX_GREP_TOTAL_BYTES {
                    return Ok(merged);
                }
                total_bytes = total_bytes.saturating_add(entry_bytes);
                merged.push(m);
            }
        }
        Ok(merged)
    }
}

struct Ext4WalkGuard {
    layout: Ext4Layout,
    raw_reader: ChunkMapExt4Reader,
    start_ino: u32,
    visited_dir_inodes: HashSet<u32>,
    visited_dir_meta_blocks: HashSet<u64>,
    visited_dir_data_blocks: HashSet<u64>,
    remaining_child_entries: usize,
    remaining_raw_records: usize,
    entries_seen: usize,
    max_entries: usize,
}

impl Ext4WalkGuard {
    fn new(
        map: &Arc<SparseChunkMap>,
        provider: &Arc<dyn ChunkReadProvider>,
        start_norm_dir: &str,
        max_entries: usize,
    ) -> Result<Self> {
        let mut raw_reader = ChunkMapExt4Reader::new(Arc::clone(map), Arc::clone(provider));
        let layout = Ext4Layout::read(&mut raw_reader)?;
        let mut visited_dir_inodes = HashSet::new();
        let mut visited_dir_meta_blocks = HashSet::new();
        let mut visited_dir_data_blocks = HashSet::new();
        let start_ino = layout
            .lookup_dir_inode_recording_ancestors(
                &mut raw_reader,
                start_norm_dir,
                &mut visited_dir_inodes,
                &mut visited_dir_meta_blocks,
                &mut visited_dir_data_blocks,
            )?
            .ok_or_else(|| {
                KelsonError::NotFound(format!("{start_norm_dir}: directory inode not found"))
            })?;
        Ok(Self {
            layout,
            raw_reader,
            start_ino,
            visited_dir_inodes,
            visited_dir_meta_blocks,
            visited_dir_data_blocks,
            remaining_child_entries: max_entries,
            remaining_raw_records: raw_dir_record_budget(max_entries),
            entries_seen: 0,
            max_entries,
        })
    }

    fn count_entry(&mut self, path: &Ext4PathBuf) -> Result<()> {
        self.entries_seen = self.entries_seen.saturating_add(1);
        if self.entries_seen > self.max_entries {
            return Err(KelsonError::InvalidArgument(format!(
                "ext4 traversal exceeds MAX_TRAVERSAL_ENTRIES ({}) at {}",
                self.max_entries,
                path.display()
            )));
        }
        Ok(())
    }

    fn prepare_dir(
        &mut self,
        dir_ino: u32,
        dir_path: &Ext4PathBuf,
    ) -> Result<HashMap<Vec<u8>, u32>> {
        self.layout
            .read_dir_child_inodes(
                &mut self.raw_reader,
                dir_ino,
                true,
                &mut self.visited_dir_meta_blocks,
                &mut self.visited_dir_data_blocks,
                &mut self.remaining_child_entries,
                &mut self.remaining_raw_records,
            )
            .map_err(|e| match e {
                KelsonError::InvalidArgument(msg)
                    if msg.contains("exceeds entry budget")
                        || msg.contains("exceeds raw record budget") =>
                {
                    KelsonError::InvalidArgument(format!(
                        "ext4 traversal exceeds MAX_TRAVERSAL_ENTRIES ({}) at {}: {msg}",
                        self.max_entries,
                        dir_path.display()
                    ))
                }
                other => other,
            })
    }

    fn enter_child_dir(
        &mut self,
        child_dir_inodes: &HashMap<Vec<u8>, u32>,
        name_bytes: &[u8],
        path: &Ext4PathBuf,
    ) -> Result<u32> {
        let child_ino = child_dir_inodes.get(name_bytes).copied().ok_or_else(|| {
            KelsonError::Storage(format!(
                "ext4 directory inode lookup failed for {}",
                path.display()
            ))
        })?;
        if !self.visited_dir_inodes.insert(child_ino) {
            return Err(KelsonError::InvalidArgument(format!(
                "ext4 directory inode cycle or duplicate directory detected (inode {child_ino}) at {}",
                path.display()
            )));
        }
        Ok(child_ino)
    }
}

/// Resolves a normalized workspace-relative path component-by-component on `fs` using ONLY
/// non-following `symlink_metadata` lookups on verified non-symlink parent paths.
///
/// Enforces guest `/workspace` root semantics for symlinks: `/workspace` and `/workspace/...`
/// resolve inside the volume, whereas external absolute targets (e.g. `/etc/passwd`,
/// `/usr/bin/python3`) return `NotFound` instead of probing volume-internal paths.
pub(crate) fn resolve_path_in_ext4_instance(
    fs: &ValidatedExt4,
    raw_norm: &str,
    follow_final: bool,
) -> Result<(String, ZeroVmStat)> {
    let trimmed_norm = raw_norm.trim();
    if trimmed_norm.is_empty() {
        return Ok((String::new(), stat_in_ext4_instance(fs, "")?));
    }
    let require_dir = trimmed_norm.ends_with('/') && trimmed_norm != "/";
    let mut pending: VecDeque<String> = trimmed_norm
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if require_dir && !pending.is_empty() {
        pending.push_back(".".to_string());
    }
    let mut current: Vec<String> = Vec::new();
    let mut hops = 0usize;

    while let Some(seg) = pending.pop_front() {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if current.pop().is_none() {
                return Err(KelsonError::NotFound(format!(
                    "{raw_norm}: symlink target escapes volume root"
                )));
            }
            continue;
        }
        let is_final = pending.is_empty();
        let candidate = if current.is_empty() {
            seg.clone()
        } else {
            format!("{}/{seg}", current.join("/"))
        };
        let st = stat_in_ext4_instance(fs, &candidate)?;
        match st.kind {
            ZeroVmKind::Symlink => {
                if is_final && !follow_final {
                    return Ok((candidate, st));
                }
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return Err(KelsonError::InvalidArgument(format!(
                        "{raw_norm}: too many levels of symbolic links"
                    )));
                }
                let target = st.symlink_target.unwrap_or_default();
                if target.is_empty() {
                    return Err(KelsonError::NotFound(format!(
                        "{candidate}: empty symlink target"
                    )));
                }
                let target_requires_dir = target.ends_with('/') && target != "/";
                let rel_target = if target == "/workspace" {
                    current.clear();
                    ""
                } else if let Some(stripped) = target.strip_prefix("/workspace/") {
                    current.clear();
                    stripped
                } else if target.starts_with('/') {
                    return Err(KelsonError::NotFound(format!(
                        "{candidate}: external symlink target {target} does not exist inside volume"
                    )));
                } else {
                    target.as_str()
                };
                let mut parts: Vec<String> = rel_target
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                if target_requires_dir && !parts.is_empty() {
                    parts.push(".".to_string());
                }
                for p in parts.into_iter().rev() {
                    pending.push_front(p);
                }
            }
            ZeroVmKind::Dir => {
                current.push(seg);
                if is_final {
                    return Ok((candidate, st));
                }
            }
            ZeroVmKind::File => {
                if is_final {
                    return Ok((candidate, st));
                }
                if pending.iter().all(|s| s == ".") {
                    return Err(KelsonError::InvalidArgument(format!(
                        "{candidate}: not a directory"
                    )));
                }
                return Err(KelsonError::NotFound(format!(
                    "{candidate}: not a directory"
                )));
            }
        }
    }

    let resolved = current.join("/");
    let st = stat_in_ext4_instance(fs, &resolved)?;
    Ok((resolved, st))
}

pub(crate) fn read_file_from_ext4_instance(
    fs: &ValidatedExt4,
    norm_rel: &str,
    max_bytes: Option<u64>,
) -> Result<Vec<u8>> {
    let mut file = fs.open(norm_rel)?;
    let size = file.size();
    if let Some(limit) = max_bytes
        && size > limit
    {
        return Err(KelsonError::InvalidArgument(format!(
            "file {norm_rel} exceeds max_bytes ({size} > {limit})"
        )));
    }
    let cap = usize::try_from(size)
        .map_err(|_| KelsonError::InvalidArgument(format!("file {norm_rel} too large ({size})")))?;
    let mut out = vec![0u8; cap];
    let mut filled = 0usize;
    while filled < cap {
        let n = file.read_bytes(&mut out[filled..])?;
        if n == 0 {
            out.truncate(filled);
            break;
        }
        filled += n;
    }
    Ok(out)
}

pub(crate) fn stat_in_ext4_instance(
    fs: &ValidatedExt4,
    norm_dir_or_file: &str,
) -> Result<ZeroVmStat> {
    let abs = if norm_dir_or_file.is_empty() {
        "/".to_string()
    } else {
        format!("/{norm_dir_or_file}")
    };
    let md = fs.symlink_metadata(norm_dir_or_file)?;
    let kind = kind_from_metadata(&md).ok_or_else(|| {
        KelsonError::InvalidArgument(format!("{abs}: unsupported special file type"))
    })?;
    let symlink_target = if kind == ZeroVmKind::Symlink {
        Some(fs.read_link_bounded(norm_dir_or_file, &md)?)
    } else {
        None
    };
    Ok(ZeroVmStat {
        kind,
        size: md.len(),
        mode: u32::from(md.mode()) & 0o7777,
        mtime_ns: timestamp_to_ns(md.modified()),
        symlink_target,
    })
}

/// Non-following literal stat across every path component on `fs`.
///
/// Walks every strict ancestor of `norm` with non-following [`stat_in_ext4_instance`], returning
/// `Ok(None)` whenever any strict ancestor is missing or `kind != ZeroVmKind::Dir` (`File` or
/// `Symlink`), then performs a non-following stat on `norm` itself (`NotFound => Ok(None)`).
pub(crate) fn literal_stat_in_ext4_instance(
    fs: &ValidatedExt4,
    norm: &str,
) -> Result<Option<ZeroVmStat>> {
    let trimmed = norm.trim_matches('/');
    if trimmed.is_empty() {
        return match stat_in_ext4_instance(fs, "") {
            Ok(st) => Ok(Some(st)),
            Err(KelsonError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        };
    }
    let mut prefix = String::with_capacity(trimmed.len());
    let mut parts = trimmed.split('/').filter(|s| !s.is_empty()).peekable();
    while let Some(seg) = parts.next() {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        let is_final = parts.peek().is_none();
        match stat_in_ext4_instance(fs, &prefix) {
            Ok(st) => {
                if is_final {
                    return Ok(Some(st));
                }
                if st.kind != ZeroVmKind::Dir {
                    return Ok(None);
                }
            }
            Err(KelsonError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

fn list_dir_inner(
    fs: &Ext4,
    abs_dir: &Ext4PathBuf,
    dir_ino: u32,
    depth: usize,
    recursive: bool,
    guard: &mut Ext4WalkGuard,
    out: &mut Vec<ZeroVmEntry>,
) -> Result<()> {
    if depth > MAX_TRAVERSAL_DEPTH {
        return Err(KelsonError::InvalidArgument(format!(
            "ext4 directory nesting exceeds MAX_TRAVERSAL_DEPTH ({MAX_TRAVERSAL_DEPTH}) at {}",
            abs_dir.display()
        )));
    }
    let child_dir_inodes = guard.prepare_dir(dir_ino, abs_dir)?;
    let is_root = abs_dir.as_ref() == b"/";
    let rd = fs
        .read_dir(abs_dir.as_path())
        .map_err(|e| map_ext4_err(&abs_dir.display().to_string(), e))?;
    for entry_res in rd {
        let entry = entry_res.map_err(|e| map_ext4_err(&abs_dir.display().to_string(), e))?;
        let file_name = entry.file_name();
        let name_bytes: &[u8] = file_name.as_ref();
        if name_bytes == b"." || name_bytes == b".." || (is_root && name_bytes == b"lost+found") {
            continue;
        }
        let raw_path = entry.path();
        guard.count_entry(&raw_path)?;
        let full_display = raw_path.display().to_string();
        let name = entry.file_name().display().to_string();
        let rel = full_display.trim_start_matches('/').to_string();
        let md = entry
            .metadata()
            .map_err(|e| map_ext4_err(&full_display, e))?;
        let Some(kind) = kind_from_metadata(&md) else {
            continue;
        };
        let symlink_target = if kind == ZeroVmKind::Symlink {
            if md.len() > MAX_EXT4_SYMLINK_BYTES {
                return Err(KelsonError::InvalidArgument(format!(
                    "{full_display}: symlink target length {} exceeds maximum ({MAX_EXT4_SYMLINK_BYTES})",
                    md.len()
                )));
            }
            Some(
                fs.read_link(raw_path.as_path())
                    .map_err(|e| map_ext4_err(&full_display, e))?
                    .display()
                    .to_string(),
            )
        } else {
            None
        };
        out.push(ZeroVmEntry {
            path: rel,
            name,
            kind,
            size: md.len(),
            mode: u32::from(md.mode()) & 0o7777,
            mtime_ns: timestamp_to_ns(md.modified()),
            symlink_target,
        });
        if recursive && kind == ZeroVmKind::Dir {
            let child_ino = guard.enter_child_dir(&child_dir_inodes, name_bytes, &raw_path)?;
            list_dir_inner(fs, &raw_path, child_ino, depth + 1, true, guard, out)?;
        }
    }
    Ok(())
}

fn collect_glob_paths(
    fs: &Ext4,
    abs_dir: &Ext4PathBuf,
    dir_ino: u32,
    depth: usize,
    matcher: &globset::GlobSet,
    guard: &mut Ext4WalkGuard,
    out: &mut Vec<String>,
) -> Result<()> {
    if depth > MAX_TRAVERSAL_DEPTH {
        return Err(KelsonError::InvalidArgument(format!(
            "ext4 directory nesting exceeds MAX_TRAVERSAL_DEPTH ({MAX_TRAVERSAL_DEPTH}) at {}",
            abs_dir.display()
        )));
    }
    let child_dir_inodes = guard.prepare_dir(dir_ino, abs_dir)?;
    let is_root = abs_dir.as_ref() == b"/";
    let rd = fs
        .read_dir(abs_dir.as_path())
        .map_err(|e| map_ext4_err(&abs_dir.display().to_string(), e))?;
    for entry_res in rd {
        let entry = entry_res.map_err(|e| map_ext4_err(&abs_dir.display().to_string(), e))?;
        let file_name = entry.file_name();
        let name_bytes: &[u8] = file_name.as_ref();
        if name_bytes == b"." || name_bytes == b".." || (is_root && name_bytes == b"lost+found") {
            continue;
        }
        let raw_path = entry.path();
        guard.count_entry(&raw_path)?;
        let full_display = raw_path.display().to_string();
        let rel = full_display.trim_start_matches('/').to_string();
        let ft = entry
            .file_type()
            .map_err(|e| map_ext4_err(&full_display, e))?;
        if ft.is_dir() {
            let child_ino = guard.enter_child_dir(&child_dir_inodes, name_bytes, &raw_path)?;
            collect_glob_paths(fs, &raw_path, child_ino, depth + 1, matcher, guard, out)?;
        } else if (ft.is_regular_file() || ft.is_symlink()) && matcher.is_match(rel.as_str()) {
            out.push(rel);
        }
    }
    Ok(())
}

fn collect_regular_files(
    fs: &Ext4,
    abs_dir: &Ext4PathBuf,
    dir_ino: u32,
    depth: usize,
    guard: &mut Ext4WalkGuard,
    out: &mut Vec<(String, Ext4PathBuf)>,
) -> Result<()> {
    if depth > MAX_TRAVERSAL_DEPTH {
        return Err(KelsonError::InvalidArgument(format!(
            "ext4 directory nesting exceeds MAX_TRAVERSAL_DEPTH ({MAX_TRAVERSAL_DEPTH}) at {}",
            abs_dir.display()
        )));
    }
    let child_dir_inodes = guard.prepare_dir(dir_ino, abs_dir)?;
    let is_root = abs_dir.as_ref() == b"/";
    let rd = fs
        .read_dir(abs_dir.as_path())
        .map_err(|e| map_ext4_err(&abs_dir.display().to_string(), e))?;
    for entry_res in rd {
        let entry = entry_res.map_err(|e| map_ext4_err(&abs_dir.display().to_string(), e))?;
        let file_name = entry.file_name();
        let name_bytes: &[u8] = file_name.as_ref();
        if name_bytes == b"." || name_bytes == b".." || (is_root && name_bytes == b"lost+found") {
            continue;
        }
        let raw_path = entry.path();
        guard.count_entry(&raw_path)?;
        let full_display = raw_path.display().to_string();
        let ft = entry
            .file_type()
            .map_err(|e| map_ext4_err(&full_display, e))?;
        if ft.is_dir() {
            let child_ino = guard.enter_child_dir(&child_dir_inodes, name_bytes, &raw_path)?;
            collect_regular_files(fs, &raw_path, child_ino, depth + 1, guard, out)?;
        } else if ft.is_regular_file() {
            let rel = full_display.trim_start_matches('/').to_string();
            out.push((rel, raw_path));
        }
    }
    Ok(())
}

/// Reads up to `max_bytes` of a `\n`-delimited line into `out`, draining any excess bytes through
/// the next `\n` (or EOF) without allocating unbounded memory. Returns
/// `(total_bytes_consumed, was_truncated, saw_nul_in_drained)`.
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<(usize, bool, bool)> {
    out.clear();
    let mut total_read = 0usize;
    let mut truncated = false;
    let mut saw_nul_in_drained = false;

    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok((total_read, truncated, saw_nul_in_drained));
        }
        let (take, found_nl) = match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (buf.len(), false),
        };
        let slice = &buf[..take];
        if out.len() < max_bytes {
            let avail = max_bytes - out.len();
            let copy_len = slice.len().min(avail);
            out.extend_from_slice(&slice[..copy_len]);
            if copy_len < slice.len() {
                truncated = true;
                if slice[copy_len..].contains(&0) {
                    saw_nul_in_drained = true;
                }
            }
        } else {
            truncated = true;
            if slice.contains(&0) {
                saw_nul_in_drained = true;
            }
        }
        total_read = total_read.saturating_add(take);
        reader.consume(take);
        if found_nl {
            return Ok((total_read, truncated, saw_nul_in_drained));
        }
    }
}

/// Streams a single regular file from `ext4`, skipping binary files after inspecting only the
/// first 8 KiB prefix so large binary payloads are never pulled into RAM, and bounding per-line
/// buffering to `MAX_GREP_SCAN_LINE_BYTES` so single-line/no-newline files cannot OOM.
fn grep_single_file(
    ext4: &ValidatedExt4,
    rel_path: &str,
    raw_path: &Ext4PathBuf,
    regex: &regex::Regex,
    limit: usize,
    out: &mut Vec<ZeroVmGrepMatch>,
    total_bytes: &mut usize,
) -> Result<()> {
    let abs_display = raw_path.display().to_string();
    let md = ext4.symlink_metadata_raw(raw_path)?;
    if !md.file_type().is_regular_file() {
        return Err(KelsonError::InvalidArgument(format!(
            "{abs_display}: expected regular file for grep, got non-regular inode"
        )));
    }
    let mut file = ext4.open_raw(raw_path)?;
    let file_size = file.size();
    if file_size == 0 {
        return Ok(());
    }

    // Fast streaming binary header sniff (first 8 KiB).
    let sniff_len = (file_size as usize).min(BINARY_SNIFF_BYTES);
    let mut sniff = vec![0u8; sniff_len];
    let mut sniffed = 0usize;
    while sniffed < sniff_len {
        let n = file.read_bytes(&mut sniff[sniffed..])?;
        if n == 0 {
            sniff.truncate(sniffed);
            break;
        }
        sniffed += n;
    }
    if sniff.contains(&0) {
        return Ok(());
    }

    // Chain the sniffed prefix with the rest of the file for single-pass streaming line scan.
    let chained = std::io::Cursor::new(sniff).chain(file);
    let mut reader = BufReader::with_capacity(64 * 1024, chained);
    let mut raw_line = Vec::new();
    let mut line_no = 0usize;
    let initial_len = out.len();
    let initial_bytes = *total_bytes;

    loop {
        let (n, truncated, saw_nul_in_drained) =
            read_line_bounded(&mut reader, &mut raw_line, MAX_GREP_SCAN_LINE_BYTES)?;
        if n == 0 {
            break;
        }
        if saw_nul_in_drained || raw_line.contains(&0) {
            // Encountered NUL byte later in file -> binary file; roll back partial matches.
            out.truncate(initial_len);
            *total_bytes = initial_bytes;
            break;
        }
        line_no += 1;
        let line_str = match std::str::from_utf8(&raw_line) {
            Ok(s) => s,
            Err(err) if truncated && err.error_len().is_none() => {
                // Truncated mid-UTF-8 codepoint at MAX_GREP_SCAN_LINE_BYTES cap; keep valid prefix.
                std::str::from_utf8(&raw_line[..err.valid_up_to()]).unwrap_or("")
            }
            Err(_) => {
                // Non-UTF8 binary file -> roll back partial matches cleanly.
                out.truncate(initial_len);
                *total_bytes = initial_bytes;
                break;
            }
        };
        let trimmed = line_str.trim_end_matches(['\r', '\n']);
        if regex.is_match(trimmed) {
            let matched_text = truncate_utf8_bounded(trimmed, MAX_GREP_LINE_BYTES);
            let entry_bytes = rel_path.len().saturating_add(matched_text.len());
            if total_bytes.saturating_add(entry_bytes) > MAX_GREP_TOTAL_BYTES {
                return Ok(());
            }
            *total_bytes = total_bytes.saturating_add(entry_bytes);
            out.push(ZeroVmGrepMatch {
                path: rel_path.to_string(),
                line: line_no,
                text: matched_text,
            });
            if out.len() >= limit {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Top-level convenience wrapper: reads a file from a chunk-backed ext4 volume (no 64 MiB cap).
pub fn read_file(
    map: &Arc<SparseChunkMap>,
    provider: &Arc<dyn ChunkReadProvider>,
    path: &str,
    max_bytes: Option<u64>,
) -> Result<Vec<u8>> {
    ZeroVmExt4Volume::new(Arc::clone(map), Arc::clone(provider))
        .read_file_with_limit(path, max_bytes)
}

/// Top-level convenience wrapper: stats a path on a chunk-backed ext4 volume.
pub fn stat(
    map: &Arc<SparseChunkMap>,
    provider: &Arc<dyn ChunkReadProvider>,
    path: &str,
) -> Result<ZeroVmStat> {
    ZeroVmExt4Volume::new(Arc::clone(map), Arc::clone(provider)).stat(path)
}

/// Top-level convenience wrapper: lists entries under `path` on a chunk-backed ext4 volume.
pub fn list_dir(
    map: &Arc<SparseChunkMap>,
    provider: &Arc<dyn ChunkReadProvider>,
    path: &str,
    recursive: bool,
) -> Result<Vec<ZeroVmEntry>> {
    ZeroVmExt4Volume::new(Arc::clone(map), Arc::clone(provider)).list_dir(path, recursive)
}

/// Top-level convenience wrapper: globs paths on a chunk-backed ext4 volume.
pub fn glob(
    map: &Arc<SparseChunkMap>,
    provider: &Arc<dyn ChunkReadProvider>,
    pattern: &str,
) -> Result<Vec<String>> {
    ZeroVmExt4Volume::new(Arc::clone(map), Arc::clone(provider)).glob(pattern)
}

/// Top-level convenience wrapper: parallel grep across a chunk-backed ext4 volume.
pub fn grep(
    map: &Arc<SparseChunkMap>,
    provider: &Arc<dyn ChunkReadProvider>,
    pattern: &str,
    case_insensitive: bool,
    max_matches: Option<usize>,
    threads: usize,
) -> Result<Vec<ZeroVmGrepMatch>> {
    ZeroVmExt4Volume::new(Arc::clone(map), Arc::clone(provider)).grep(
        pattern,
        case_insensitive,
        max_matches,
        threads,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext4_bridge::{
        create_thin_ext4_from_dir, ingest_sparse_ext4_to_chunks, verify_ext4_fsck,
    };
    use std::fs;
    use std::io::{Seek, SeekFrom, Write};
    use std::time::{Duration, Instant, UNIX_EPOCH};

    fn ingest_into_mem(img: &std::path::Path) -> (Arc<SparseChunkMap>, Arc<MemChunkProvider>) {
        let provider = Arc::new(MemChunkProvider::new());
        let map = ingest_sparse_ext4_to_chunks(img, |_idx, hash, buf| {
            provider.insert_chunk(hash, *buf);
            Ok(())
        })
        .expect("ingest sparse ext4");
        (Arc::new(map), provider)
    }

    #[test]
    fn zero_chunk_hash_matches_blake3_of_64k_zeros() {
        let zeros = vec![0u8; TIERED_CHUNK_SIZE];
        assert_eq!(zero_chunk_hash(), *blake3::hash(&zeros).as_bytes());
        let arr = [0u8; TIERED_CHUNK_SIZE];
        assert!(is_zero_chunk(&arr));
        let mut non_zero = [0u8; TIERED_CHUNK_SIZE];
        non_zero[TIERED_CHUNK_SIZE - 1] = 1;
        assert!(!is_zero_chunk(&non_zero));
    }

    #[test]
    fn hot_cursor_and_sparse_zero_fill_skip_provider_io() {
        let provider = Arc::new(MemChunkProvider::new());
        let mut chunk0 = [0u8; TIERED_CHUNK_SIZE];
        chunk0[0..4].copy_from_slice(b"ABCD");
        chunk0[4096..4100].copy_from_slice(b"EFGH");
        let h0 = provider.insert_bytes(&chunk0);

        let mut map = SparseChunkMap::new((TIERED_CHUNK_SIZE as u64) * 4);
        map.chunks.insert(0, h0);
        // Chunks 1..3 are absent (sparse zeros).

        let mut reader = ChunkMapExt4Reader::new(Arc::new(map), provider.clone());
        let mut buf = [0u8; 4];

        // Two sequential reads inside chunk 0 -> only 1 provider read_chunk call (hot cursor hit).
        reader.read_exact_at(0, &mut buf).unwrap();
        assert_eq!(&buf, b"ABCD");
        reader.read_exact_at(4096, &mut buf).unwrap();
        assert_eq!(&buf, b"EFGH");
        assert_eq!(provider.read_count(), 1);

        // Reading across sparse chunk 2 fills 0u8 directly with ZERO provider calls.
        let mut sparse_buf = [0xAAu8; 1024];
        reader
            .read_exact_at((TIERED_CHUNK_SIZE as u64) * 2 + 512, &mut sparse_buf)
            .unwrap();
        assert!(sparse_buf.iter().all(|&b| b == 0));
        assert_eq!(provider.read_count(), 1);
    }

    #[test]
    fn empty_16gib_thin_ext4_chunk_count_and_fast_open() {
        let tmp = tempfile::tempdir().unwrap();
        let img = tmp.path().join("empty_16g.ext4");
        let sixteen_gib: u64 = 16 * 1024 * 1024 * 1024;

        let t_mk = Instant::now();
        create_thin_ext4_from_dir(None, &img, sixteen_gib, 1000, 1000).unwrap();
        let mk_ms = t_mk.elapsed().as_secs_f64() * 1000.0;
        verify_ext4_fsck(&img).unwrap();

        let t_ingest = Instant::now();
        let (map, provider) = ingest_into_mem(&img);
        let ingest_ms = t_ingest.elapsed().as_secs_f64() * 1000.0;

        assert_eq!(map.volume_size_bytes, sixteen_gib);
        assert_eq!(map.chunk_size, TIERED_CHUNK_SIZE as u32);
        assert!(
            map.non_zero_chunks() <= 120,
            "empty 16 GiB thin ext4 should have <= ~100 non-zero chunks, got {}",
            map.non_zero_chunks()
        );

        provider.reset_read_count();
        let t_open = Instant::now();
        let reader = ChunkMapExt4Reader::new(Arc::clone(&map), provider.clone());
        let ext4 = Ext4::load(Box::new(reader)).unwrap();
        let open_us = t_open.elapsed().as_micros();
        let open_reads = provider.read_count();
        drop(ext4);

        // Cold open reads only superblock + BGD (1-2 chunks) in well under 2 ms.
        assert!(
            open_reads <= 4,
            "cold Ext4::load should touch <= 4 chunks, touched {open_reads}"
        );
        assert!(
            open_us < 2_000,
            "cold Ext4::load on 16 GiB volume took {open_us} us (expected < 2000 us)"
        );

        let vol = ZeroVmExt4Volume::new(map, provider);
        let root_st = vol.stat("").unwrap();
        assert_eq!(root_st.kind, ZeroVmKind::Dir);
        assert!(vol.list_dir("", true).unwrap().is_empty());

        eprintln!(
            "[bench] empty 16 GiB thin ext4: mke2fs={mk_ms:.1}ms ingest={ingest_ms:.1}ms chunks={} open={open_us}us reads={open_reads}",
            vol.map().non_zero_chunks()
        );
    }

    #[test]
    fn real_1000_file_dir_zero_vm_read_list_glob_parallel_grep_symlink_and_mtime() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("repo");
        fs::create_dir_all(&src).unwrap();

        // Create 1,050 real files across 21 directories.
        let mut expected_matches = 0usize;
        for d in 0..21 {
            let sub = src.join(format!("pkg_{d:02}"));
            fs::create_dir_all(&sub).unwrap();
            for f in 0..50 {
                let idx = d * 50 + f;
                let file_path = sub.join(format!("mod_{f:02}.rs"));
                let content = if idx % 25 == 0 {
                    expected_matches += 1;
                    format!(
                        "// module {idx}\npub fn target_{idx}() {{ /* KELSON_SEARCH_NEEDLE */ }}\n"
                    )
                } else {
                    format!("// module {idx}\npub fn helper_{idx}() {{ let x = {idx}; }}\n")
                };
                fs::write(&file_path, content).unwrap();
            }
        }

        // Binary file with NUL bytes must be skipped cleanly by grep.
        let mut bin_data = vec![0u8; 4096];
        let needle = b"KELSON_SEARCH_NEEDLE\0\0\0\0";
        bin_data[..needle.len()].copy_from_slice(needle);
        fs::write(src.join("binary.dat"), &bin_data).unwrap();

        // Real absolute symlink (.venv/bin/python -> /usr/bin/python3) + internal relative symlink.
        #[cfg(unix)]
        {
            fs::create_dir_all(src.join(".venv/bin")).unwrap();
            std::os::unix::fs::symlink("/usr/bin/python3", src.join(".venv/bin/python")).unwrap();
            std::os::unix::fs::symlink("pkg_00/mod_00.rs", src.join("entry.rs")).unwrap();
        }

        // Specific historical real mtime (2024-06-15T08:30:45Z = 1718440245s) — must survive mke2fs!
        let expected_mtime_secs: u64 = 1_718_440_245;
        let mtime_path = src.join("mtime_probe.txt");
        {
            let mut f = fs::File::create(&mtime_path).unwrap();
            f.write_all(b"real mtime test\n").unwrap();
            f.set_modified(UNIX_EPOCH + Duration::from_secs(expected_mtime_secs))
                .unwrap();
        }

        let img = tmp.path().join("repo_1000.ext4");
        let volume_bytes = 256 * 1024 * 1024;
        create_thin_ext4_from_dir(Some(&src), &img, volume_bytes, 1000, 1000).unwrap();
        verify_ext4_fsck(&img).unwrap();

        let (map, provider) = ingest_into_mem(&img);
        let vol = ZeroVmExt4Volume::new(map, provider);

        // 1. Read file & internal symlink.
        let data = vol.read_file("pkg_00/mod_00.rs").unwrap();
        assert!(
            String::from_utf8(data.clone())
                .unwrap()
                .contains("KELSON_SEARCH_NEEDLE")
        );
        #[cfg(unix)]
        {
            assert_eq!(vol.read_file("entry.rs").unwrap(), data);

            // 2. Absolute symlink preserved intact!
            let py_stat = vol.stat(".venv/bin/python").unwrap();
            assert_eq!(py_stat.kind, ZeroVmKind::Symlink);
            assert_eq!(py_stat.symlink_target.as_deref(), Some("/usr/bin/python3"));
        }

        // 3. Real mtime preserved (NOT overwritten by fake time 1700000000).
        let mtime_stat = vol.stat("mtime_probe.txt").unwrap();
        assert_eq!(mtime_stat.kind, ZeroVmKind::File);
        assert_eq!(
            mtime_stat.mtime_ns / 1_000_000_000,
            expected_mtime_secs as i64,
            "real file mtime must be preserved without E2FSPROGS_FAKE_TIME"
        );

        // 4. Recursive list_dir includes all 1,050 files + dirs + symlinks.
        let entries = vol.list_dir("", true).unwrap();
        let file_count = entries
            .iter()
            .filter(|e| e.kind == ZeroVmKind::File)
            .count();
        assert_eq!(file_count, 1052); // 1050 .rs + binary.dat + mtime_probe.txt

        // 5. Glob matching.
        let pkg05_files = vol.glob("pkg_05/*.rs").unwrap();
        assert_eq!(pkg05_files.len(), 50);
        assert_eq!(pkg05_files[0], "pkg_05/mod_00.rs");

        // 6. Parallel grep (4 threads) matches single-threaded grep (1 thread) identically.
        let t_grep1 = Instant::now();
        let g1 = vol.grep("KELSON_SEARCH_NEEDLE", false, None, 1).unwrap();
        let grep1_ms = t_grep1.elapsed().as_secs_f64() * 1000.0;

        let t_grep4 = Instant::now();
        let g4 = vol.grep("KELSON_SEARCH_NEEDLE", false, None, 4).unwrap();
        let grep4_ms = t_grep4.elapsed().as_secs_f64() * 1000.0;

        assert_eq!(g1.len(), expected_matches);
        assert_eq!(g1, g4);
        assert!(!g4.iter().any(|m| m.path == "binary.dat"));

        // Case-sensitivity parity.
        let lower_sensitive = vol.grep("kelson_search_needle", false, None, 4).unwrap();
        assert!(lower_sensitive.is_empty());
        let lower_insensitive = vol.grep("kelson_search_needle", true, Some(5), 4).unwrap();
        assert_eq!(lower_insensitive.len(), 5);
        assert_eq!(&lower_insensitive[..], &g1[..5]);

        eprintln!(
            "[bench] 1,050-file Zero-VM grep: 1-thread={grep1_ms:.1}ms 4-thread={grep4_ms:.1}ms matches={}",
            g4.len()
        );
    }

    #[test]
    fn hundred_mib_file_reads_cleanly_without_64mib_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("big_src");
        fs::create_dir_all(&src).unwrap();

        let size_100m: u64 = 100 * 1024 * 1024;
        let big_path = src.join("model_weights.bin");
        {
            let mut f = fs::File::create(&big_path).unwrap();
            f.set_len(size_100m).unwrap();
            // Write distinct markers at offset 0, 50 MiB, 70 MiB (past 64 MiB!), and EOF-32.
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(b"HEADER_000_KELSON_BIG_FILE______").unwrap();
            f.seek(SeekFrom::Start(50 * 1024 * 1024)).unwrap();
            f.write_all(b"MIDDLE_50M_KELSON_MARKER________").unwrap();
            f.seek(SeekFrom::Start(70 * 1024 * 1024)).unwrap();
            f.write_all(b"PAST64_70M_KELSON_MARKER________").unwrap();
            f.seek(SeekFrom::Start(size_100m - 32)).unwrap();
            f.write_all(b"TAIL_100MB_KELSON_END_MARKER___!").unwrap();
        }

        let img = tmp.path().join("big_100m.ext4");
        create_thin_ext4_from_dir(Some(&src), &img, 256 * 1024 * 1024, 1000, 1000).unwrap();
        verify_ext4_fsck(&img).unwrap();

        let (map, provider) = ingest_into_mem(&img);
        let vol = ZeroVmExt4Volume::new(map, provider);

        let st = vol.stat("model_weights.bin").unwrap();
        assert_eq!(st.kind, ZeroVmKind::File);
        assert_eq!(st.size, size_100m);

        // Optional max_bytes guard rejects cleanly BEFORE allocating 100 MiB.
        let err = vol
            .read_file_with_limit("model_weights.bin", Some(64 * 1024 * 1024))
            .unwrap_err();
        assert!(matches!(err, KelsonError::InvalidArgument(_)));

        // Unbounded read_file reads all 100 MiB cleanly with exact bytes!
        let t_read = Instant::now();
        let bytes = vol.read_file("model_weights.bin").unwrap();
        let read_ms = t_read.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(bytes.len() as u64, size_100m);
        assert_eq!(&bytes[0..32], b"HEADER_000_KELSON_BIG_FILE______");
        assert_eq!(
            &bytes[50 * 1024 * 1024..50 * 1024 * 1024 + 32],
            b"MIDDLE_50M_KELSON_MARKER________"
        );
        assert_eq!(
            &bytes[70 * 1024 * 1024..70 * 1024 * 1024 + 32],
            b"PAST64_70M_KELSON_MARKER________"
        );
        assert_eq!(
            &bytes[(size_100m as usize) - 32..],
            b"TAIL_100MB_KELSON_END_MARKER___!"
        );
        // Spot-check interior sparse region is zero.
        assert!(
            bytes[1024 * 1024..1024 * 1024 + 4096]
                .iter()
                .all(|&b| b == 0)
        );

        eprintln!("[bench] 100 MiB file Zero-VM read: {read_ms:.1}ms");
    }

    #[test]
    fn grep_bounds_single_line_reads_and_caps_worker_threads() {
        // Direct unit test of read_line_bounded: drains beyond max_bytes without growing `out`,
        // preserves subsequent lines, and reports NUL bytes in drained tails.
        let mut payload = vec![b'a'; 128];
        payload.push(b'\n');
        payload.extend_from_slice(b"LINE_TWO_NEEDLE\n");
        let mut reader = BufReader::new(std::io::Cursor::new(payload));
        let mut buf = Vec::new();
        let (n1, trunc1, nul1) = read_line_bounded(&mut reader, &mut buf, 32).unwrap();
        assert_eq!(n1, 129);
        assert!(trunc1);
        assert!(!nul1);
        assert_eq!(buf.len(), 32);

        let (n2, trunc2, nul2) = read_line_bounded(&mut reader, &mut buf, 32).unwrap();
        assert_eq!(n2, 16);
        assert!(!trunc2);
        assert!(!nul2);
        assert_eq!(buf, b"LINE_TWO_NEEDLE\n");

        // Drained tail containing NUL byte is detected cleanly.
        let mut nul_tail = vec![b'x'; 64];
        nul_tail.push(0);
        nul_tail.push(b'\n');
        let mut reader2 = BufReader::new(std::io::Cursor::new(nul_tail));
        let (_, trunc_n, saw_nul) = read_line_bounded(&mut reader2, &mut buf, 16).unwrap();
        assert!(trunc_n);
        assert!(saw_nul);

        // End-to-end Zero-VM ext4 test: 3 MiB single line + line 2 match + huge threads arg.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        let mut big_line = vec![b'A'; 3 * 1024 * 1024];
        big_line.extend_from_slice(b"\nNEEDLE_AFTER_3M_LINE\n");
        fs::write(src.join("long.txt"), &big_line).unwrap();
        // File with NUL byte AFTER 2 MiB on a single line must be rejected as binary.
        let mut late_nul = b"NEEDLE_AFTER_3M_LINE_FAKE".to_vec();
        late_nul.resize(2 * 1024 * 1024, b'B');
        late_nul.push(0);
        late_nul.push(b'\n');
        fs::write(src.join("late_nul.bin"), &late_nul).unwrap();

        let img = tmp.path().join("grep_long.ext4");
        create_thin_ext4_from_dir(Some(&src), &img, 32 * 1024 * 1024, 1000, 1000).unwrap();
        let (map, provider) = ingest_into_mem(&img);
        let vol = ZeroVmExt4Volume::new(map, provider);

        // Huge threads count (100_000) must be capped cleanly without panicking.
        let hits = vol
            .grep("NEEDLE_AFTER_3M_LINE", false, None, 100_000)
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "long.txt");
        assert_eq!(hits[0].line, 2);
    }

    #[test]
    fn zero_vm_volume_enforces_workspace_symlink_root_traversal_budget_and_non_utf8_walk() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("etc")).unwrap();
        fs::create_dir_all(src.join("real")).unwrap();
        fs::write(src.join("etc/passwd"), b"internal decoy\n").unwrap();
        fs::write(src.join("real/hello.txt"), b"hello workspace\n").unwrap();
        for i in 0..10 {
            fs::write(src.join(format!("real/f{i}.txt")), b"content\n").unwrap();
        }

        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::fs::symlink;

            symlink("/workspace/real/hello.txt", src.join("ws_link")).unwrap();
            symlink("/etc/passwd", src.join("ext_link")).unwrap();
            symlink("/workspace", src.join("root_link")).unwrap();
            symlink("real", src.join("dir_link")).unwrap();
            symlink("real/hello.txt/", src.join("file_slash_link")).unwrap();

            // Non-UTF-8 directory & file must not abort list_dir / glob / grep with NotFound!
            let non_utf8_dir = src.join(OsStr::from_bytes(b"dir_\xff"));
            fs::create_dir_all(&non_utf8_dir).unwrap();
            fs::write(
                non_utf8_dir.join(OsStr::from_bytes(b"file_\xfe.txt")),
                b"NON_UTF8_NEEDLE\n",
            )
            .unwrap();
        }

        let img = tmp.path().join("sym_and_utf8.ext4");
        create_thin_ext4_from_dir(Some(&src), &img, 32 * 1024 * 1024, 1000, 1000).unwrap();
        let (map, provider) = ingest_into_mem(&img);
        let vol = ZeroVmExt4Volume::new(map, provider);

        #[cfg(unix)]
        {
            // `/workspace/...` symlink resolves cleanly inside volume!
            assert_eq!(vol.read_file("ws_link").unwrap(), b"hello workspace\n");
            // `/etc/passwd` symlink must NOT resolve to volume-internal `etc/passwd`!
            assert!(matches!(
                vol.read_file("ext_link"),
                Err(KelsonError::NotFound(_))
            ));
            // `/workspace` symlink resolves to root dir -> read_file returns is a directory.
            assert!(matches!(
                vol.read_file("root_link"),
                Err(KelsonError::InvalidArgument(_))
            ));
            // Directory symlinks (`dir_link -> real` and `root_link -> /workspace`) work in list_dir!
            let via_dir_link = vol.list_dir("dir_link", false).unwrap();
            assert_eq!(via_dir_link.len(), 11);
            assert!(via_dir_link.iter().any(|e| e.path == "real/hello.txt"));
            let via_root_link = vol.list_dir("root_link", false).unwrap();
            assert!(via_root_link.iter().any(|e| e.path == "real"));
            assert!(matches!(
                vol.list_dir("ws_link", false),
                Err(KelsonError::InvalidArgument(_))
            ));
            // Trailing `/` on a directory symlink follows it in stat() -> Dir.
            assert_eq!(vol.stat("dir_link").unwrap().kind, ZeroVmKind::Symlink);
            assert_eq!(vol.stat("dir_link/").unwrap().kind, ZeroVmKind::Dir);
            // Trailing `/` and `/.` on regular files or file symlinks return InvalidArgument (not a directory).
            for bad in [
                "real/hello.txt/",
                "real/hello.txt/.",
                "ws_link/",
                "ws_link/.",
                "file_slash_link",
            ] {
                assert!(
                    matches!(vol.read_file(bad), Err(KelsonError::InvalidArgument(_))),
                    "ZeroVmExt4Volume::read_file({bad:?}) must reject non-directory"
                );
                if bad != "file_slash_link" {
                    assert!(
                        matches!(vol.stat(bad), Err(KelsonError::InvalidArgument(_))),
                        "ZeroVmExt4Volume::stat({bad:?}) must reject non-directory"
                    );
                }
            }
            // Non-UTF-8 directory and file walk/glob/grep cleanly without NotFound.
            let entries = vol.list_dir("", true).unwrap();
            assert!(entries.iter().any(|e| e.path.contains("file_")));
            let hits = vol.grep("NON_UTF8_NEEDLE", false, None, 2).unwrap();
            assert_eq!(hits.len(), 1);
        }

        // Traversal entry budget fails closed cleanly.
        let err_list = vol.list_dir_with_budget("", true, 5).unwrap_err();
        assert!(
            matches!(err_list, KelsonError::InvalidArgument(_))
                && err_list.to_string().contains("MAX_TRAVERSAL_ENTRIES")
        );
        let err_glob = vol.glob_with_budget("**/*.txt", 5).unwrap_err();
        assert!(
            matches!(err_glob, KelsonError::InvalidArgument(_))
                && err_glob.to_string().contains("MAX_TRAVERSAL_ENTRIES")
        );
    }

    #[test]
    fn zero_vm_volume_exists_file_child_isomorphism_and_literal_stat() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src_iso");
        fs::create_dir_all(src.join("real")).unwrap();
        fs::write(src.join("regular.txt"), b"file-body\n").unwrap();
        fs::write(src.join("real/data.txt"), b"real-body\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink("regular.txt", src.join("sym_to_file")).unwrap();
            symlink("real", src.join("sym_to_dir")).unwrap();
            symlink("sym_loop", src.join("sym_loop")).unwrap();
        }

        let img = tmp.path().join("iso.ext4");
        create_thin_ext4_from_dir(Some(&src), &img, 16 * 1024 * 1024, 1000, 1000).unwrap();
        let (map, provider) = ingest_into_mem(&img);
        let vol = ZeroVmExt4Volume::new(map, provider);

        // Isomorphism with UnifiedVolumeView::exists: child paths beneath a regular file return
        // Ok(false) from exists() and Err(NotFound) from stat(), while trailing `/` & `/.` still
        // fail with Err(InvalidArgument).
        assert!(!vol.exists("regular.txt/child").unwrap());
        assert!(!vol.exists("regular.txt/nested/deep.txt").unwrap());
        assert!(matches!(
            vol.stat("regular.txt/child"),
            Err(KelsonError::NotFound(_))
        ));
        for bad in ["regular.txt/", "regular.txt/.", "regular.txt/./"] {
            assert!(
                matches!(vol.stat(bad), Err(KelsonError::InvalidArgument(_))),
                "stat({bad:?}) must reject non-directory trailing marker"
            );
            assert!(
                matches!(vol.exists(bad), Err(KelsonError::InvalidArgument(_))),
                "exists({bad:?}) must reject non-directory trailing marker"
            );
        }

        // literal_stat never follows intermediate or final symlinks and returns Ok(None) whenever
        // any strict ancestor is missing or non-Dir.
        assert_eq!(vol.literal_stat("").unwrap().unwrap().kind, ZeroVmKind::Dir);
        assert_eq!(
            vol.literal_stat("regular.txt").unwrap().unwrap().kind,
            ZeroVmKind::File
        );
        assert_eq!(
            vol.literal_stat("real/data.txt").unwrap().unwrap().kind,
            ZeroVmKind::File
        );
        assert!(vol.literal_stat("regular.txt/child").unwrap().is_none());
        assert!(vol.literal_stat("missing/child").unwrap().is_none());

        #[cfg(unix)]
        {
            assert!(!vol.exists("sym_to_file/child").unwrap());
            assert!(matches!(
                vol.stat("sym_to_file/"),
                Err(KelsonError::InvalidArgument(_))
            ));
            assert!(matches!(
                vol.stat("sym_to_file/."),
                Err(KelsonError::InvalidArgument(_))
            ));
            assert_eq!(
                vol.literal_stat("sym_to_dir").unwrap().unwrap().kind,
                ZeroVmKind::Symlink
            );
            assert!(
                vol.literal_stat("sym_to_dir/data.txt").unwrap().is_none(),
                "literal_stat must NOT follow intermediate symlink sym_to_dir -> real"
            );
            assert!(
                vol.literal_stat("sym_loop/child").unwrap().is_none(),
                "literal_stat must return Ok(None) on symlink loop ancestor without aborting"
            );
        }
    }

    #[test]
    fn zero_vm_volume_rejects_shared_dir_blocks_dummy_slot_storms_and_deep_chain_budget_overflow() {
        use crate::ext4_bridge::locate_tool;
        use std::process::Command;

        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };

        let build_nocsum_ext4 = |src: &std::path::Path, img: &std::path::Path| {
            let out = Command::new(&mke2fs)
                .args([
                    "-t",
                    "ext4",
                    "-O",
                    "^has_journal,^metadata_csum,^inline_data,^ea_inode,^large_dir,^meta_bg,^orphan_file,^encrypt,^casefold",
                    "-b",
                    "4096",
                    "-d",
                    &src.to_string_lossy(),
                    "-F",
                    "--",
                    &img.to_string_lossy(),
                    "16M",
                ])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "mke2fs failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };

        let read_u16 = |b: &[u8], off: usize| u16::from_le_bytes([b[off], b[off + 1]]);
        let read_u32 =
            |b: &[u8], off: usize| u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]);
        let inode_offset = |img: &[u8], ino: u32| -> usize {
            let inodes_per_group = read_u32(img, 1024 + 0x28);
            let inode_size = usize::from(read_u16(img, 1024 + 0x58));
            let is_64bit = (read_u32(img, 1024 + 0x60) & 0x80) != 0;
            let desc_size = if is_64bit {
                usize::from(read_u16(img, 1024 + 0xFE))
            } else {
                32
            };
            let g = ((ino - 1) / inodes_per_group) as usize;
            let idx = ((ino - 1) % inodes_per_group) as usize;
            let bgd_off = 4096 + g * desc_size;
            let it_lo = u64::from(read_u32(img, bgd_off + 0x08));
            let it_hi = if is_64bit {
                u64::from(read_u32(img, bgd_off + 0x28))
            } else {
                0
            };
            let it_blk = (it_hi << 32) | it_lo;
            (it_blk as usize) * 4096 + idx * inode_size
        };
        fn collect_extent_leaf_blocks(img: &[u8], node: &[u8], out: &mut Vec<usize>) {
            let read_u16 = |b: &[u8], off: usize| u16::from_le_bytes([b[off], b[off + 1]]);
            let read_u32 = |b: &[u8], off: usize| {
                u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
            };
            let eh_entries = usize::from(read_u16(node, 2));
            let eh_depth = read_u16(node, 6);
            if eh_depth == 0 {
                for i in 0..eh_entries {
                    let e = &node[(i + 1) * 12..(i + 2) * 12];
                    let ee_len = usize::from(read_u16(e, 4));
                    let start =
                        ((u64::from(read_u16(e, 6)) << 32) | u64::from(read_u32(e, 8))) as usize;
                    for d in 0..ee_len {
                        out.push(start + d);
                    }
                }
            } else {
                for i in 0..eh_entries {
                    let e = &node[(i + 1) * 12..(i + 2) * 12];
                    let child_blk =
                        ((u64::from(read_u16(e, 8)) << 32) | u64::from(read_u32(e, 4))) as usize;
                    collect_extent_leaf_blocks(
                        img,
                        &img[child_blk * 4096..(child_blk + 1) * 4096],
                        out,
                    );
                }
            }
        }
        let dir_extent_blocks = |img: &[u8], ino: u32| -> Vec<usize> {
            let off = inode_offset(img, ino);
            let mut blks = Vec::new();
            collect_extent_leaf_blocks(img, &img[off + 0x28..off + 0x28 + 60], &mut blks);
            blks
        };
        let lookup_child_ino = |img: &[u8], dir_ino: u32, target: &[u8]| -> u32 {
            for blk in dir_extent_blocks(img, dir_ino) {
                let base = blk * 4096;
                let mut off = 0usize;
                while off + 8 <= 4096 {
                    let e_ino = read_u32(img, base + off);
                    let rec_len = usize::from(read_u16(img, base + off + 4));
                    if rec_len < 8 || off + rec_len > 4096 {
                        break;
                    }
                    let nlen = usize::from(img[base + off + 6]);
                    if e_ino != 0
                        && 8 + nlen <= rec_len
                        && &img[base + off + 8..base + off + 8 + nlen] == target
                    {
                        return e_ino;
                    }
                    off += rec_len;
                }
            }
            panic!("child {:?} not found in dir inode {dir_ino}", target);
        };

        let tmp = tempfile::tempdir().unwrap();

        // 1. Cross-inode shared physical directory data block fails closed in list_dir/glob/grep.
        {
            let src = tmp.path().join("shared_src");
            fs::create_dir_all(src.join("d1")).unwrap();
            fs::create_dir_all(src.join("d2")).unwrap();
            fs::write(src.join("d1/hello.txt"), b"NEEDLE_SHARED\n").unwrap();
            fs::write(src.join("d2/world.txt"), b"other\n").unwrap();

            let img = tmp.path().join("shared.ext4");
            build_nocsum_ext4(&src, &img);
            let mut bytes = fs::read(&img).unwrap();
            let d1_ino = lookup_child_ino(&bytes, 2, b"d1");
            let d2_ino = lookup_child_ino(&bytes, 2, b"d2");
            let d1_off = inode_offset(&bytes, d1_ino);
            let d2_off = inode_offset(&bytes, d2_ino);
            // Copy d1's i_size, i_flags, and i_block[0..60] onto distinct dir inode d2.
            let d1_size = bytes[d1_off + 0x04..d1_off + 0x08].to_vec();
            let d1_flags = bytes[d1_off + 0x20..d1_off + 0x24].to_vec();
            let d1_iblock = bytes[d1_off + 0x28..d1_off + 0x28 + 60].to_vec();
            bytes[d2_off + 0x04..d2_off + 0x08].copy_from_slice(&d1_size);
            bytes[d2_off + 0x20..d2_off + 0x24].copy_from_slice(&d1_flags);
            bytes[d2_off + 0x28..d2_off + 0x28 + 60].copy_from_slice(&d1_iblock);
            fs::write(&img, &bytes).unwrap();

            let (map, provider) = ingest_into_mem(&img);
            let vol = ZeroVmExt4Volume::new(map, provider);

            let err_list = vol.list_dir("", true).unwrap_err();
            assert!(
                matches!(err_list, KelsonError::Storage(ref s) if s.contains("duplicate directory data block")),
                "list_dir must reject cross-inode shared dir block, got {err_list:?}"
            );
            let err_glob = vol.glob("**/*.txt").unwrap_err();
            assert!(
                matches!(err_glob, KelsonError::Storage(ref s) if s.contains("duplicate directory data block")),
                "glob must reject cross-inode shared dir block, got {err_glob:?}"
            );
            let err_grep = vol.grep("NEEDLE_SHARED", false, None, 1).unwrap_err();
            assert!(
                matches!(err_grep, KelsonError::Storage(ref s) if s.contains("duplicate directory data block")),
                "grep must reject cross-inode shared dir block, got {err_grep:?}"
            );
        }

        // 2. Dummy `(entry_ino == 0, rec_len == 8)` slot storm inside a leaf dir fails closed
        //    BEFORE `ext4-view` can spin over dummy slots.
        {
            let src = tmp.path().join("storm_src");
            fs::create_dir_all(src.join("storm")).unwrap();
            // Create 450 files with long names so `storm` allocates >= 4 distinct 4 KiB dir blocks.
            for i in 0..450 {
                fs::write(
                    src.join(format!("storm/padding_entry_long_name_{i:04}.txt")),
                    b"x",
                )
                .unwrap();
            }
            let img = tmp.path().join("storm.ext4");
            build_nocsum_ext4(&src, &img);
            let mut bytes = fs::read(&img).unwrap();
            let storm_ino = lookup_child_ino(&bytes, 2, b"storm");
            let blks = dir_extent_blocks(&bytes, storm_ino);
            assert!(
                blks.len() >= 3,
                "expected >=3 allocated dir blocks for storm, got {}",
                blks.len()
            );
            // Replace every allocated dir block of `storm` with 512 dummy `(ino=0, rec_len=8)` slots
            // (0 live entries, >= 1,536 raw records > raw_dir_record_budget(5) = 1,044).
            for blk in blks {
                let base = blk * 4096;
                for s in 0..512 {
                    let off = base + s * 8;
                    bytes[off..off + 4].copy_from_slice(&0u32.to_le_bytes());
                    bytes[off + 4..off + 6].copy_from_slice(&8u16.to_le_bytes());
                    bytes[off + 6] = 0;
                    bytes[off + 7] = 0;
                }
            }
            fs::write(&img, &bytes).unwrap();

            let (map, provider) = ingest_into_mem(&img);
            let vol = ZeroVmExt4Volume::new(map, provider);
            let err_storm = vol.list_dir_with_budget("", true, 5).unwrap_err();
            assert!(
                matches!(err_storm, KelsonError::InvalidArgument(ref s) if s.contains("raw record budget")),
                "dummy slot storm must fail closed on raw record budget, got {err_storm:?}"
            );
        }

        // 3. Deep directory chain with distinct blocks and large per-level file listings obeys
        //    the traversal-wide `remaining_child_entries` budget (no per-frame budget reset).
        {
            let src = tmp.path().join("chain_src");
            let mut cur = src.clone();
            for depth in 0..8 {
                fs::create_dir_all(&cur).unwrap();
                for f in 0..30 {
                    fs::write(cur.join(format!("f_{depth}_{f:02}.txt")), b"v").unwrap();
                }
                cur = cur.join("d");
            }
            let img = tmp.path().join("chain.ext4");
            build_nocsum_ext4(&src, &img);

            let (map, provider) = ingest_into_mem(&img);
            let vol = ZeroVmExt4Volume::new(map, provider);
            // Total entries = 8*30 + 7 = 247. Budget of 100 (> 31 per level, < 247 total) MUST
            // fail closed across the chain instead of granting 100 entries per DFS frame!
            let err_chain = vol.list_dir_with_budget("", true, 100).unwrap_err();
            assert!(
                matches!(err_chain, KelsonError::InvalidArgument(ref s) if s.contains("MAX_TRAVERSAL_ENTRIES")),
                "deep chain must obey traversal-wide entry budget, got {err_chain:?}"
            );
            // With an adequate budget, the full deep chain succeeds cleanly.
            let ok_entries = vol.list_dir_with_budget("", true, 300).unwrap();
            assert_eq!(ok_entries.len(), 247);
        }
    }

    #[cfg(unix)]
    #[test]
    fn round7g_spoofed_dir_entry_file_type_in_glob_grep_and_grep_single_file_fails_closed() {
        use crate::ext4_bridge::locate_tool;
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };

        let read_u16 = |b: &[u8], off: usize| u16::from_le_bytes([b[off], b[off + 1]]);
        let read_u32 =
            |b: &[u8], off: usize| u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]);
        let inode_offset = |img: &[u8], ino: u32| -> usize {
            let inodes_per_group = read_u32(img, 1024 + 0x28);
            let inode_size = usize::from(read_u16(img, 1024 + 0x58));
            let is_64bit = (read_u32(img, 1024 + 0x60) & 0x80) != 0;
            let desc_size = if is_64bit {
                usize::from(read_u16(img, 1024 + 0xFE))
            } else {
                32
            };
            let g = ((ino - 1) / inodes_per_group) as usize;
            let idx = ((ino - 1) % inodes_per_group) as usize;
            let bgd_off = 4096 + g * desc_size;
            let it_lo = u64::from(read_u32(img, bgd_off + 0x08));
            let it_hi = if is_64bit {
                u64::from(read_u32(img, bgd_off + 0x28))
            } else {
                0
            };
            let it_blk = (it_hi << 32) | it_lo;
            (it_blk as usize) * 4096 + idx * inode_size
        };
        fn collect_extent_leaf_blocks(img: &[u8], node: &[u8], out: &mut Vec<usize>) {
            let read_u16 = |b: &[u8], off: usize| u16::from_le_bytes([b[off], b[off + 1]]);
            let read_u32 = |b: &[u8], off: usize| {
                u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
            };
            let eh_entries = usize::from(read_u16(node, 2));
            let eh_depth = read_u16(node, 6);
            if eh_depth == 0 {
                for i in 0..eh_entries {
                    let e = &node[(i + 1) * 12..(i + 2) * 12];
                    let ee_len = usize::from(read_u16(e, 4));
                    let start =
                        ((u64::from(read_u16(e, 6)) << 32) | u64::from(read_u32(e, 8))) as usize;
                    for d in 0..ee_len {
                        out.push(start + d);
                    }
                }
            } else {
                for i in 0..eh_entries {
                    let e = &node[(i + 1) * 12..(i + 2) * 12];
                    let child_blk =
                        ((u64::from(read_u16(e, 8)) << 32) | u64::from(read_u32(e, 4))) as usize;
                    collect_extent_leaf_blocks(
                        img,
                        &img[child_blk * 4096..(child_blk + 1) * 4096],
                        out,
                    );
                }
            }
        }
        let dir_extent_blocks = |img: &[u8], ino: u32| -> Vec<usize> {
            let off = inode_offset(img, ino);
            let mut blks = Vec::new();
            collect_extent_leaf_blocks(img, &img[off + 0x28..off + 0x28 + 60], &mut blks);
            blks
        };
        let find_dir_entry = |img: &[u8], dir_ino: u32, target: &[u8]| -> (usize, u32) {
            for blk in dir_extent_blocks(img, dir_ino) {
                let base = blk * 4096;
                let mut off = 0usize;
                while off + 8 <= 4096 {
                    let e_ino = read_u32(img, base + off);
                    let rec_len = usize::from(read_u16(img, base + off + 4));
                    if rec_len < 8 || off + rec_len > 4096 {
                        break;
                    }
                    let nlen = usize::from(img[base + off + 6]);
                    if e_ino != 0
                        && 8 + nlen <= rec_len
                        && &img[base + off + 8..base + off + 8 + nlen] == target
                    {
                        return (base + off, e_ino);
                    }
                    off += rec_len;
                }
            }
            panic!("child {:?} not found in dir inode {dir_ino}", target);
        };
        let build_ext4 = |src: &std::path::Path, img: &std::path::Path, features: &str| {
            let out = Command::new(&mke2fs)
                .args([
                    "-t",
                    "ext4",
                    "-O",
                    features,
                    "-b",
                    "4096",
                    "-d",
                    &src.to_string_lossy(),
                    "-F",
                    "--",
                    &img.to_string_lossy(),
                    "16M",
                ])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "mke2fs failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };

        let tmp = tempfile::tempdir().unwrap();

        // Vector A1: `ft = 2` (Dir) pointing to a 16 GiB sparse `S_IFLNK` inode must fail closed
        // BEFORE `ext4-view` can recurse into `read_dir` and OOM-abort allocating 16 GiB.
        {
            let src = tmp.path().join("vec_a1_src");
            fs::create_dir_all(&src).unwrap();
            fs::write(src.join("ok.txt"), b"ok\n").unwrap();
            symlink(
                "slow_symlink_target_longer_than_60_bytes_aaaaaaaaaaaaaaaaaaaaaaaaaa",
                src.join("a"),
            )
            .unwrap();
            let img = tmp.path().join("vec_a1.ext4");
            build_ext4(
                &src,
                &img,
                "^has_journal,^metadata_csum,^inline_data,^ea_inode,^large_dir,^meta_bg,^orphan_file,^encrypt,^casefold",
            );
            let mut bytes = fs::read(&img).unwrap();
            let (entry_off, sym_ino) = find_dir_entry(&bytes, 2, b"a");
            // Spoof `ft = 2` (Dir) on symlink entry `"a"` and inflate symlink `i_size` to 16 GiB.
            bytes[entry_off + 7] = 2;
            let sym_off = inode_offset(&bytes, sym_ino);
            let sixteen_gib: u64 = 16 * 1024 * 1024 * 1024;
            bytes[sym_off + 0x04..sym_off + 0x08]
                .copy_from_slice(&(sixteen_gib as u32).to_le_bytes());
            bytes[sym_off + 0x6C..sym_off + 0x70]
                .copy_from_slice(&((sixteen_gib >> 32) as u32).to_le_bytes());
            fs::write(&img, &bytes).unwrap();

            let (map, provider) = ingest_into_mem(&img);
            let vol = ZeroVmExt4Volume::new(map, provider);

            let err_glob = vol.glob("**/*").unwrap_err();
            assert!(
                matches!(err_glob, KelsonError::InvalidArgument(ref s) if s.contains("contradicts target inode")),
                "Vector A1 glob must fail closed on spoofed ft=2->S_IFLNK, got {err_glob:?}"
            );
            let err_grep = vol.grep("ok", false, None, 1).unwrap_err();
            assert!(
                matches!(err_grep, KelsonError::InvalidArgument(ref s) if s.contains("contradicts target inode")),
                "Vector A1 grep must fail closed on spoofed ft=2->S_IFLNK, got {err_grep:?}"
            );
            let err_list = vol.list_dir("", true).unwrap_err();
            assert!(
                matches!(err_list, KelsonError::InvalidArgument(ref s) if s.contains("contradicts target inode")),
                "Vector A1 list_dir must fail closed on spoofed ft=2->S_IFLNK, got {err_list:?}"
            );
        }

        // Vector A2: `ft = 2` (Dir) -> inline `S_IFLNK` pointing to `"/evil_dir"` (linked in `/`
        // with spoofed `ft = 5` FIFO + `metadata_csum` + `EXT4_INDEX_FL` + `dx_root.count = 0xFFFF`)
        // must fail closed without panicking in `ext4-view` `DirBlock::calc_internal_checksum`.
        if let Ok(e2fsck) = locate_tool("e2fsck") {
            let src = tmp.path().join("vec_a2_src");
            let evil_dir = src.join("evil_dir");
            fs::create_dir_all(&evil_dir).unwrap();
            for i in 0..400 {
                fs::write(
                    evil_dir.join(format!("entry_{i:04}_padding_for_htree_index.txt")),
                    b"needle\n",
                )
                .unwrap();
            }
            symlink("/evil_dir", src.join("a")).unwrap();
            let img = tmp.path().join("vec_a2.ext4");
            build_ext4(&src, &img, "^has_journal,dir_index,metadata_csum");
            let fsck = Command::new(&e2fsck)
                .args(["-fyD", &img.to_string_lossy()])
                .output()
                .unwrap();
            let code = fsck.status.code().unwrap_or(-1);
            assert!(code == 0 || code == 1, "e2fsck -fyD failed ({code})");

            let mut bytes = fs::read(&img).unwrap();
            let (a_entry_off, _a_ino) = find_dir_entry(&bytes, 2, b"a");
            let (evil_entry_off, evil_ino) = find_dir_entry(&bytes, 2, b"evil_dir");
            // Corrupt `evil_dir`'s `dx_root.count` at block 0 offset 0x22 to 0xFFFF.
            let evil_blks = dir_extent_blocks(&bytes, evil_ino);
            assert!(!evil_blks.is_empty());
            let dx_off = evil_blks[0] * 4096;
            bytes[dx_off + 0x22..dx_off + 0x24].copy_from_slice(&0xFFFFu16.to_le_bytes());
            // Spoof `"evil_dir"` as `ft = 5` (FIFO) and `"a"` as `ft = 2` (Dir).
            bytes[evil_entry_off + 7] = 5;
            bytes[a_entry_off + 7] = 2;
            fs::write(&img, &bytes).unwrap();

            let (map, provider) = ingest_into_mem(&img);
            let vol = ZeroVmExt4Volume::new(map, provider);

            let err_glob = vol.glob("**/*").unwrap_err();
            assert!(
                matches!(err_glob, KelsonError::InvalidArgument(ref s) if s.contains("contradicts target inode")),
                "Vector A2 glob must fail closed without panic, got {err_glob:?}"
            );
            let err_grep = vol.grep("needle", false, None, 1).unwrap_err();
            assert!(
                matches!(err_grep, KelsonError::InvalidArgument(ref s) if s.contains("contradicts target inode")),
                "Vector A2 grep must fail closed without panic, got {err_grep:?}"
            );
        }

        // Vector B: `ft = 1` (Regular) -> `S_IFLNK` inode in `grep` (both symlink to secret file
        // and 16 GiB sparse symlink) must fail closed in `collect_regular_files`/`grep`.
        {
            let src = tmp.path().join("vec_b_src");
            fs::create_dir_all(&src).unwrap();
            fs::write(src.join("secret.txt"), b"SECRET_NEEDLE\n").unwrap();
            symlink("secret.txt", src.join("poison")).unwrap();
            let img = tmp.path().join("vec_b.ext4");
            build_ext4(
                &src,
                &img,
                "^has_journal,^metadata_csum,^inline_data,^ea_inode,^large_dir,^meta_bg,^orphan_file,^encrypt,^casefold",
            );
            let mut bytes = fs::read(&img).unwrap();
            let (entry_off, _sym_ino) = find_dir_entry(&bytes, 2, b"poison");
            // Spoof `ft = 1` (Regular file) on symlink entry `"poison"`.
            bytes[entry_off + 7] = 1;
            fs::write(&img, &bytes).unwrap();

            let (map, provider) = ingest_into_mem(&img);
            let vol = ZeroVmExt4Volume::new(map, provider);

            let err_grep = vol.grep("SECRET_NEEDLE", false, None, 2).unwrap_err();
            assert!(
                matches!(err_grep, KelsonError::InvalidArgument(ref s) if s.contains("contradicts target inode")),
                "Vector B grep must fail closed on spoofed ft=1->S_IFLNK, got {err_grep:?}"
            );
            let err_glob = vol.glob("**/*").unwrap_err();
            assert!(
                matches!(err_glob, KelsonError::InvalidArgument(ref s) if s.contains("contradicts target inode")),
                "Vector B glob must fail closed on spoofed ft=1->S_IFLNK, got {err_glob:?}"
            );
        }

        // Defense-in-depth: direct `grep_single_file` on `&ValidatedExt4` rejects symlinks (including
        // a 16 GiB sparse symlink) via `symlink_metadata_raw` BEFORE calling `open_raw`.
        {
            let src = tmp.path().join("vec_b_did_src");
            fs::create_dir_all(&src).unwrap();
            fs::write(src.join("real.txt"), b"REAL_NEEDLE\n").unwrap();
            symlink("real.txt", src.join("link_to_real")).unwrap();
            symlink(
                "slow_target_longer_than_60_bytes_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                src.join("giant_sym"),
            )
            .unwrap();
            let img = tmp.path().join("vec_b_did.ext4");
            build_ext4(
                &src,
                &img,
                "^has_journal,^metadata_csum,^inline_data,^ea_inode,^large_dir,^meta_bg,^orphan_file,^encrypt,^casefold",
            );
            let mut bytes = fs::read(&img).unwrap();
            let (_, giant_ino) = find_dir_entry(&bytes, 2, b"giant_sym");
            let giant_off = inode_offset(&bytes, giant_ino);
            let sixteen_gib: u64 = 16 * 1024 * 1024 * 1024;
            bytes[giant_off + 0x04..giant_off + 0x08]
                .copy_from_slice(&(sixteen_gib as u32).to_le_bytes());
            bytes[giant_off + 0x6C..giant_off + 0x70]
                .copy_from_slice(&((sixteen_gib >> 32) as u32).to_le_bytes());
            fs::write(&img, &bytes).unwrap();

            let (map, provider) = ingest_into_mem(&img);
            let validated = ValidatedExt4::from_chunk_volume(map, provider).unwrap();
            let re = RegexBuilder::new("REAL_NEEDLE").build().unwrap();
            let mut out = Vec::new();
            let mut total_bytes = 0usize;

            let err_link = grep_single_file(
                &validated,
                "link_to_real",
                &Ext4PathBuf::new("/link_to_real"),
                &re,
                100,
                &mut out,
                &mut total_bytes,
            )
            .unwrap_err();
            assert!(
                matches!(err_link, KelsonError::InvalidArgument(ref s) if s.contains("expected regular file")),
                "grep_single_file must reject symlink before open(), got {err_link:?}"
            );

            let err_giant = grep_single_file(
                &validated,
                "giant_sym",
                &Ext4PathBuf::new("/giant_sym"),
                &re,
                100,
                &mut out,
                &mut total_bytes,
            )
            .unwrap_err();
            assert!(
                matches!(err_giant, KelsonError::InvalidArgument(ref s) if s.contains("expected regular file")),
                "grep_single_file must reject 16 GiB sparse symlink without OOM, got {err_giant:?}"
            );

            // Legitimate regular file still greps cleanly via `ValidatedExt4`.
            grep_single_file(
                &validated,
                "real.txt",
                &Ext4PathBuf::new("/real.txt"),
                &re,
                100,
                &mut out,
                &mut total_bytes,
            )
            .unwrap();
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].path, "real.txt");
            assert_eq!(out[0].text, "REAL_NEEDLE");
        }
    }

    #[test]
    fn round10j_unwritten_extent_reads_zeros_and_preserves_written_extent_across_all_paths() {
        use crate::ext4_bridge::{
            locate_tool, read_file_from_ext4, read_file_from_ext4_reader, replay_ext4_delta_to_tx,
        };
        use crate::ext4_fast_diff::{ext4_crc32c_update, files_differ_streaming};
        use crate::overlay::{OverlayDelta, UnifiedVolumeView};
        use crate::store::WorkspaceStore;
        use crate::tree::FileTree;
        use kelson_core::{BranchName, CasStore, InMemoryObjectStore, Provenance, SubtreePolicy};
        use std::process::Command;

        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };

        let read_u16 = |b: &[u8], off: usize| u16::from_le_bytes([b[off], b[off + 1]]);
        let read_u32 =
            |b: &[u8], off: usize| u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]);
        let inode_offset = |img: &[u8], ino: u32| -> usize {
            let inodes_per_group = read_u32(img, 1024 + 0x28);
            let inode_size = usize::from(read_u16(img, 1024 + 0x58));
            let is_64bit = (read_u32(img, 1024 + 0x60) & 0x80) != 0;
            let desc_size = if is_64bit {
                usize::from(read_u16(img, 1024 + 0xFE))
            } else {
                32
            };
            let g = ((ino - 1) / inodes_per_group) as usize;
            let idx = ((ino - 1) % inodes_per_group) as usize;
            let bgd_off = 4096 + g * desc_size;
            let it_lo = u64::from(read_u32(img, bgd_off + 0x08));
            let it_hi = if is_64bit {
                u64::from(read_u32(img, bgd_off + 0x28))
            } else {
                0
            };
            (((it_hi << 32) | it_lo) as usize) * 4096 + idx * inode_size
        };
        let seal_inode_csum = |img: &mut [u8], ino: u32| {
            let has_csum = (read_u32(img, 1024 + 0x64) & 0x0400) != 0;
            if !has_csum {
                return;
            }
            let has_seed = (read_u32(img, 1024 + 0x60) & 0x2000) != 0;
            let seed = if has_seed {
                read_u32(img, 1024 + 0x270)
            } else {
                ext4_crc32c_update(0xFFFF_FFFF, &img[1024 + 0x68..1024 + 0x78])
            };
            let inode_size = usize::from(read_u16(img, 1024 + 0x58));
            let off = inode_offset(img, ino);
            let slot = &mut img[off..off + inode_size];
            slot[0x7C..0x7E].fill(0);
            let has_hi = inode_size >= 0x84 && usize::from(read_u16(slot, 0x80)) >= 4;
            if has_hi {
                slot[0x82..0x84].fill(0);
            }
            let i_gen = read_u32(slot, 0x64);
            let mut crc = ext4_crc32c_update(seed, &ino.to_le_bytes());
            crc = ext4_crc32c_update(crc, &i_gen.to_le_bytes());
            crc = ext4_crc32c_update(crc, slot);
            slot[0x7C..0x7E].copy_from_slice(&(crc as u16).to_le_bytes());
            if has_hi {
                slot[0x82..0x84].copy_from_slice(&((crc >> 16) as u16).to_le_bytes());
            }
        };
        let build_ext4 = |src: &std::path::Path, img: &std::path::Path| {
            let out = Command::new(&mke2fs)
                .args([
                    "-t",
                    "ext4",
                    "-O",
                    "^has_journal,^inline_data,^ea_inode,^large_dir,^meta_bg,^orphan_file,^encrypt,^casefold",
                    "-b",
                    "4096",
                    "-d",
                    &src.to_string_lossy(),
                    "-F",
                    "--",
                    &img.to_string_lossy(),
                    "16M",
                ])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "mke2fs failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src_unwritten");
        fs::create_dir_all(&src_dir).unwrap();

        // Construct 3-block payload for `unwritten.bin`:
        // - Physical blocks P, P+1 initially filled with non-zero stale ASCII + 0xAA/0xBB bytes.
        // - Physical block P+2 filled with 0xCC poison bytes (will be swapped with `anchor.bin`).
        let mut stale_unwritten_init = vec![0u8; 3 * 4096];
        stale_unwritten_init[..4096].fill(0xAA);
        stale_unwritten_init[..30].copy_from_slice(b"STALE_DISK_LEAK_BLOCK0_NEEDLE\n");
        stale_unwritten_init[4096..8192].fill(0xBB);
        stale_unwritten_init[4096..4096 + 30].copy_from_slice(b"STALE_DISK_LEAK_BLOCK1_NEEDLE\n");
        stale_unwritten_init[8192..12288].fill(0xCC);
        fs::write(src_dir.join("unwritten.bin"), &stale_unwritten_init).unwrap();

        // `anchor.bin` holds the real written block 2 payload at a distinct physical block Q != P+2.
        let mut block2_expected = vec![0x55u8; 4096];
        block2_expected[..28].copy_from_slice(b"BLOCK2_WRITTEN_REAL_PAYLOAD\n");
        fs::write(src_dir.join("anchor.bin"), &block2_expected).unwrap();

        // `keep_size.txt`: 3-block allocation whose block 0 is written text (`i_size = 22`) and
        // blocks 1..3 will be converted to a trailing `FALLOC_FL_KEEP_SIZE` unwritten extent
        // holding stale ASCII text `"STALE_KEEP_SIZE_LEAK_NEEDLE\n"`.
        let mut keep_size_init = vec![b' '; 3 * 4096];
        keep_size_init[..22].copy_from_slice(b"KEEP_SIZE_REAL_NEEDLE\n");
        keep_size_init[4096..4096 + 28].copy_from_slice(b"STALE_KEEP_SIZE_LEAK_NEEDLE\n");
        fs::write(src_dir.join("keep_size.txt"), &keep_size_init).unwrap();

        let img_unwritten = tmp.path().join("unwritten.ext4");
        build_ext4(&src_dir, &img_unwritten);

        // Locate inodes and patch extents so:
        // 1. `unwritten.bin` has:
        //    - Extent 0: ee_block=0, ee_len=32_768 + 2 (UNWRITTEN!), start=P (non-zero stale bytes!)
        //    - Extent 1: ee_block=2, ee_len=1 (WRITTEN!), start=Q (non-contiguous Q != P+2!)
        // 2. `anchor.bin` owns physical block P+2 (0xCC poison bytes) so `e2fsck -fn` passes cleanly!
        // 3. `keep_size.txt` has `i_size = 22`, extent 0 = (0, 1, K), extent 1 = (1, 32_768+2, K+1).
        let mut raw_img = fs::read(&img_unwritten).unwrap();
        let (unwritten_ino, anchor_ino, keep_ino) = {
            let mut fr = FileRawExt4Reader::open(&img_unwritten).unwrap();
            let layout = Ext4Layout::read(&mut fr).unwrap();
            (
                layout
                    .lookup_path_inode(&mut fr, "unwritten.bin")
                    .unwrap()
                    .unwrap(),
                layout
                    .lookup_path_inode(&mut fr, "anchor.bin")
                    .unwrap()
                    .unwrap(),
                layout
                    .lookup_path_inode(&mut fr, "keep_size.txt")
                    .unwrap()
                    .unwrap(),
            )
        };

        let get_single_extent = |img: &[u8], ino: u32| -> (u16, u64) {
            let off = inode_offset(img, ino);
            let eh_entries = read_u16(img, off + 0x28 + 2);
            let eh_depth = read_u16(img, off + 0x28 + 6);
            assert_eq!(eh_depth, 0);
            assert_eq!(eh_entries, 1);
            let ee_len = read_u16(img, off + 0x28 + 12 + 4);
            let start_hi = read_u16(img, off + 0x28 + 12 + 6);
            let start_lo = read_u32(img, off + 0x28 + 12 + 8);
            (ee_len, (u64::from(start_hi) << 32) | u64::from(start_lo))
        };

        let (u_len, p_start) = get_single_extent(&raw_img, unwritten_ino);
        assert_eq!(u_len, 3);
        let (a_len, q_block) = get_single_extent(&raw_img, anchor_ino);
        assert_eq!(a_len, 1);
        assert_ne!(q_block, p_start + 2);
        let (k_len, k_start) = get_single_extent(&raw_img, keep_ino);
        assert_eq!(k_len, 3);

        // Patch `unwritten.bin`: 2 extents -> (0, 32_768 + 2, P) and (2, 1, Q).
        {
            let off = inode_offset(&raw_img, unwritten_ino);
            let ib = &mut raw_img[off + 0x28..off + 0x28 + 60];
            ib[2..4].copy_from_slice(&2u16.to_le_bytes()); // eh_entries = 2
            // Extent 0: unwritten, ee_block=0, ee_len=32_768+2, start=P
            ib[12..16].copy_from_slice(&0u32.to_le_bytes());
            ib[16..18].copy_from_slice(&(32_768u16 + 2).to_le_bytes());
            ib[18..20].copy_from_slice(&((p_start >> 32) as u16).to_le_bytes());
            ib[20..24].copy_from_slice(&(p_start as u32).to_le_bytes());
            // Extent 1: written, ee_block=2, ee_len=1, start=Q
            ib[24..28].copy_from_slice(&2u32.to_le_bytes());
            ib[28..30].copy_from_slice(&1u16.to_le_bytes());
            ib[30..32].copy_from_slice(&((q_block >> 32) as u16).to_le_bytes());
            ib[32..36].copy_from_slice(&(q_block as u32).to_le_bytes());
        }
        seal_inode_csum(&mut raw_img, unwritten_ino);

        // Patch `anchor.bin`: point to P+2 (0xCC poison block) so block ownership stays 100% valid.
        {
            let off = inode_offset(&raw_img, anchor_ino);
            let p_plus_2 = p_start + 2;
            let ib = &mut raw_img[off + 0x28..off + 0x28 + 60];
            ib[18..20].copy_from_slice(&((p_plus_2 >> 32) as u16).to_le_bytes());
            ib[20..24].copy_from_slice(&(p_plus_2 as u32).to_le_bytes());
        }
        seal_inode_csum(&mut raw_img, anchor_ino);

        // Patch `keep_size.txt`: i_size = 22, extent 0 = (0, 1, K), extent 1 = (1, 32_768+2, K+1).
        {
            let off = inode_offset(&raw_img, keep_ino);
            raw_img[off + 0x04..off + 0x08].copy_from_slice(&22u32.to_le_bytes());
            let ib = &mut raw_img[off + 0x28..off + 0x28 + 60];
            ib[2..4].copy_from_slice(&2u16.to_le_bytes());
            ib[12..16].copy_from_slice(&0u32.to_le_bytes());
            ib[16..18].copy_from_slice(&1u16.to_le_bytes());
            ib[18..20].copy_from_slice(&((k_start >> 32) as u16).to_le_bytes());
            ib[20..24].copy_from_slice(&(k_start as u32).to_le_bytes());
            let k_next = k_start + 1;
            ib[24..28].copy_from_slice(&1u32.to_le_bytes());
            ib[28..30].copy_from_slice(&(32_768u16 + 2).to_le_bytes());
            ib[30..32].copy_from_slice(&((k_next >> 32) as u16).to_le_bytes());
            ib[32..36].copy_from_slice(&(k_next as u32).to_le_bytes());
        }
        seal_inode_csum(&mut raw_img, keep_ino);

        fs::write(&img_unwritten, &raw_img).unwrap();
        // Image is 100% valid Linux ext4 passing `e2fsck -fn`!
        verify_ext4_fsck(&img_unwritten).expect("patched unwritten-extent image must pass e2fsck");

        let mut expected_bytes = vec![0u8; 2 * 4096];
        expected_bytes.extend_from_slice(&block2_expected);

        let (map, provider) = ingest_into_mem(&img_unwritten);
        let dyn_provider: Arc<dyn ChunkReadProvider> = provider;
        let vol = ZeroVmExt4Volume::new(Arc::clone(&map), Arc::clone(&dyn_provider));

        // Prove raw `ext4-view 1.0.0` itself still corrupts this exact valid ext4 image (leaking
        // stale bytes in blocks 0..2 and reading P+2 poison 0xCC instead of Q at block 2!).
        let raw_ext4_view_bytes = vol.open_ext4().unwrap().read("/unwritten.bin").unwrap();
        assert_ne!(
            raw_ext4_view_bytes, expected_bytes,
            "sanity check: ext4-view 1.0.0 should reproduce the unwritten-extent bug"
        );
        assert_eq!(raw_ext4_view_bytes[8192], 0xCC);

        // 1. ZeroVmExt4Volume::read_file returns exact zeros for blocks 0..2 and Q for block 2!
        assert_eq!(vol.read_file("unwritten.bin").unwrap(), expected_bytes);
        assert_eq!(
            vol.read_file("keep_size.txt").unwrap(),
            b"KEEP_SIZE_REAL_NEEDLE\n"
        );

        // 2. UnifiedVolumeView::read_file returns the exact expected bytes!
        let cas = CasStore::new(Arc::new(InMemoryObjectStore::new()));
        let unified = UnifiedVolumeView::new(vol.clone(), OverlayDelta::new(), Some(cas.clone()));
        assert_eq!(unified.read_file("unwritten.bin").unwrap(), expected_bytes);
        assert_eq!(
            unified.read_file("keep_size.txt").unwrap(),
            b"KEEP_SIZE_REAL_NEEDLE\n"
        );

        // 3. ZeroVmExt4Volume::grep NEVER leaks stale disk strings from unwritten extents and
        //    accurately matches written text preceding a trailing FALLOC_FL_KEEP_SIZE extent.
        assert!(
            vol.grep("STALE_DISK_LEAK", false, None, 2)
                .unwrap()
                .is_empty(),
            "grep must never leak stale disk bytes from unwritten extents"
        );
        assert!(
            vol.grep("STALE_KEEP_SIZE_LEAK", false, None, 2)
                .unwrap()
                .is_empty(),
            "grep must never leak stale disk bytes from trailing unwritten extents"
        );
        let real_matches = vol.grep("KEEP_SIZE_REAL_NEEDLE", false, None, 2).unwrap();
        assert_eq!(real_matches.len(), 1);
        assert_eq!(real_matches[0].path, "keep_size.txt");
        assert_eq!(real_matches[0].text, "KEEP_SIZE_REAL_NEEDLE");

        // 4. files_differ_streaming compares logical zeros (not stale disk bytes) and block 2!
        let src_logical = tmp.path().join("src_logical");
        fs::create_dir_all(&src_logical).unwrap();
        fs::write(src_logical.join("unwritten.bin"), &expected_bytes).unwrap();
        let img_logical = tmp.path().join("logical.ext4");
        build_ext4(&src_logical, &img_logical);

        let src_stale = tmp.path().join("src_stale");
        fs::create_dir_all(&src_stale).unwrap();
        let mut stale_with_block2 = stale_unwritten_init.clone();
        stale_with_block2[8192..12288].copy_from_slice(&block2_expected);
        fs::write(src_stale.join("unwritten.bin"), &stale_with_block2).unwrap();
        let img_stale = tmp.path().join("stale.ext4");
        build_ext4(&src_stale, &img_stale);

        let (map_log, prov_log) = ingest_into_mem(&img_logical);
        let (map_stale, prov_stale) = ingest_into_mem(&img_stale);
        let ext4_unwritten = vol.open_validated_ext4().unwrap();
        let ext4_logical = ValidatedExt4::from_chunk_volume(map_log, prov_log).unwrap();
        let ext4_stale = ValidatedExt4::from_chunk_volume(map_stale, prov_stale).unwrap();
        assert!(
            !files_differ_streaming(&ext4_unwritten, &ext4_logical, "unwritten.bin").unwrap(),
            "unwritten extent must compare equal to zero-filled blocks + identical block 2"
        );
        assert!(
            files_differ_streaming(&ext4_unwritten, &ext4_stale, "unwritten.bin").unwrap(),
            "unwritten extent must differ from file containing the stale disk bytes"
        );

        // 5. read_file_from_ext4 & read_file_from_ext4_reader return exact expected bytes!
        assert_eq!(
            read_file_from_ext4(&img_unwritten, "unwritten.bin").unwrap(),
            expected_bytes
        );
        assert_eq!(
            read_file_from_ext4_reader(Box::new(raw_img.clone()), "unwritten.bin").unwrap(),
            expected_bytes
        );

        // 6. replay_ext4_delta_to_tx replays exact zero-filled + block 2 bytes into CAS!
        let store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let init = store.create_workspace(None).unwrap();
        let main = BranchName::main_branch();
        let mut tx = store
            .begin(&init.workspace_id, &main, Provenance::system())
            .unwrap();
        let deltas = replay_ext4_delta_to_tx(
            &FileTree::new(),
            &img_unwritten,
            &SubtreePolicy::default(),
            &mut tx,
        )
        .unwrap();
        assert!(deltas >= 3);
        let commit = tx.commit("replay unwritten extent").unwrap();
        let replayed_tree = store.load_tree_at(&init.workspace_id, &commit.id).unwrap();
        let replayed_entry = replayed_tree
            .get("unwritten.bin")
            .expect("unwritten.bin staged");
        let replayed_bytes = store.cas().get_bytes(&replayed_entry.blob_hash).unwrap();
        assert_eq!(replayed_bytes, expected_bytes);
        let keep_entry = replayed_tree
            .get("keep_size.txt")
            .expect("keep_size.txt staged");
        assert_eq!(
            store.cas().get_bytes(&keep_entry.blob_hash).unwrap(),
            b"KEEP_SIZE_REAL_NEEDLE\n"
        );

        // 7. End-of-disk regression: unwritten extent starting at `blocks_count - 2` followed by
        //    written extent at Q < start causes `ext4-view 1.0.0` to error with `BlockRead` (OOB),
        //    whereas our reader succeeds with exact zeros for blocks 0..2 and Q for block 2!
        let mut oob_img = raw_img.clone();
        let blocks_count = u64::from(read_u32(&oob_img, 1024 + 0x04));
        let tail_start = blocks_count - 2;
        oob_img[(tail_start as usize) * 4096..(blocks_count as usize) * 4096].fill(0xEE);
        {
            let off = inode_offset(&oob_img, unwritten_ino);
            let ib = &mut oob_img[off + 0x28..off + 0x28 + 60];
            ib[18..20].copy_from_slice(&((tail_start >> 32) as u16).to_le_bytes());
            ib[20..24].copy_from_slice(&(tail_start as u32).to_le_bytes());
        }
        seal_inode_csum(&mut oob_img, unwritten_ino);
        let img_oob = tmp.path().join("unwritten_tail.ext4");
        fs::write(&img_oob, &oob_img).unwrap();
        let (map_oob, prov_oob) = ingest_into_mem(&img_oob);
        let vol_oob = ZeroVmExt4Volume::new(map_oob, prov_oob);

        // Confirm raw `ext4-view 1.0.0` hits BlockRead/error on this end-of-disk unwritten extent.
        assert!(
            vol_oob.open_ext4().unwrap().read("/unwritten.bin").is_err(),
            "sanity check: ext4-view 1.0.0 should fail with BlockRead on end-of-disk unwritten extent"
        );
        // Our reader succeeds cleanly across all paths!
        assert_eq!(vol_oob.read_file("unwritten.bin").unwrap(), expected_bytes);
        assert_eq!(
            read_file_from_ext4(&img_oob, "unwritten.bin").unwrap(),
            expected_bytes
        );
    }
}
