use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kelson_core::{KelsonError, Result};
use serde::{Deserialize, Serialize};
use similar::TextDiff;

use crate::ext4_chunk_reader::{
    ChunkMapExt4Reader, ChunkReadProvider, SparseChunkMap, TIERED_CHUNK_SIZE, ValidatedExt4,
    ZeroVmExt4Volume, ZeroVmKind, ZeroVmStat, read_file_from_ext4_instance, stat_in_ext4_instance,
};

const EXT4_SUPERBLOCK_OFFSET: u64 = 1024;
const EXT4_SUPERBLOCK_SIZE: usize = 1024;
const EXT4_MAGIC: u16 = 0xEF53;
pub(crate) const EXT4_ROOT_INO: u32 = 2;

const EXT4_FEATURE_COMPAT_HAS_JOURNAL: u32 = 0x0004;
const EXT4_FEATURE_INCOMPAT_RECOVERY: u32 = 0x0004;
const EXT4_FEATURE_INCOMPAT_64BIT: u32 = 0x0080;
const EXT4_FEATURE_INCOMPAT_CSUM_SEED: u32 = 0x2000;
const EXT4_FEATURE_RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
const EXT4_ENCRYPT_FL: u32 = 0x0000_0800;
const EXT4_INDEX_FL: u32 = 0x0000_1000;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;
const EXT4_EXTENT_MAGIC: u16 = 0xF30A;
const EXT4_EXT_INIT_MAX_LEN: u16 = 32_768;
const EXT4_XATTR_MAGIC: u32 = 0xEA02_0000;
const EXT4_XATTR_INDEX_SYSTEM: u8 = 7;

const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Updates an ext4 metadata CRC32C accumulator (raw Castagnoli CRC32C matching Linux kernel
/// `ext4_chksum` / `crc32c_le`, without bit reversal or final XOR).
pub(crate) fn ext4_crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = CRC32C_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

const S_IFMT: u16 = 0xF000;
const S_IFIFO: u16 = 0x1000;
const S_IFCHR: u16 = 0x2000;
const S_IFDIR: u16 = 0x4000;
const S_IFBLK: u16 = 0x6000;
const S_IFREG: u16 = 0x8000;
const S_IFLNK: u16 = 0xA000;
const S_IFSOCK: u16 = 0xC000;

const MAX_DIR_DEPTH: usize = 128;
const MAX_BGD_TABLE_BYTES: usize = 64 * 1024 * 1024;
const MAX_DIR_BLOCKS: usize = 65_536;
const MAX_META_BLOCKS: usize = 65_536;
pub(crate) const MAX_CACHE_ENTRIES: usize = 250_000;
/// Hard ceiling on raw `ext4_dir_entry_2` records (including `entry_ino == 0` deleted/dummy
/// slots, `.`, `..`, and checksum tails) scanned across a single traversal.
const MAX_RAW_DIR_RECORDS: usize = 1_048_576;
const RAW_DIR_RECORDS_PER_ENTRY: usize = 4;
const RAW_DIR_RECORD_SLACK: usize = 1024;
const MAX_CHUNK_ADDRESSABLE_BYTES: u64 = ((u32::MAX as u64) + 1) * (TIERED_CHUNK_SIZE as u64);
const MAX_DIFF_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_DIFF_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const DIFF_DEADLINE: Duration = Duration::from_secs(5);
const BINARY_SNIFF_BYTES: usize = 8 * 1024;

/// Computes the traversal-wide cap on raw `ext4_dir_entry_2` records (including `entry_ino == 0`
/// deleted/dummy slots) for a given live-entry budget.
pub(crate) fn raw_dir_record_budget(max_entries: usize) -> usize {
    max_entries
        .saturating_mul(RAW_DIR_RECORDS_PER_ENTRY)
        .saturating_add(RAW_DIR_RECORD_SLACK)
        .min(MAX_RAW_DIR_RECORDS)
}

pub(crate) trait RawExt4Read {
    fn volume_size_bytes(&self) -> Option<u64>;
    fn read_exact_at(&mut self, start_byte: u64, dst: &mut [u8]) -> Result<()>;
}

impl RawExt4Read for ChunkMapExt4Reader {
    fn volume_size_bytes(&self) -> Option<u64> {
        Some(self.map().volume_size_bytes)
    }

    fn read_exact_at(&mut self, start_byte: u64, dst: &mut [u8]) -> Result<()> {
        ChunkMapExt4Reader::read_exact_at(self, start_byte, dst)
    }
}

pub(crate) struct FileRawExt4Reader {
    file: std::fs::File,
    size: u64,
}

impl FileRawExt4Reader {
    pub(crate) fn open(path: &std::path::Path) -> Result<Self> {
        let file = std::fs::File::open(path)?;
        let size = file.metadata()?.len();
        Ok(Self { file, size })
    }

    pub(crate) fn size(&self) -> u64 {
        self.size
    }
}

impl RawExt4Read for FileRawExt4Reader {
    fn volume_size_bytes(&self) -> Option<u64> {
        Some(self.size)
    }

    fn read_exact_at(&mut self, start_byte: u64, dst: &mut [u8]) -> Result<()> {
        if dst.is_empty() {
            return Ok(());
        }
        let end_byte = start_byte.checked_add(dst.len() as u64).ok_or_else(|| {
            KelsonError::InvalidArgument("ext4 file read offset overflow".to_string())
        })?;
        if end_byte > self.size {
            return Err(KelsonError::InvalidArgument(format!(
                "ext4 file read out of bounds: {start_byte}..{end_byte} > {}",
                self.size
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.read_exact_at(dst, start_byte)?;
        }
        #[cfg(not(unix))]
        {
            use std::io::{Read, Seek, SeekFrom};
            self.file.seek(SeekFrom::Start(start_byte))?;
            self.file.read_exact(dst)?;
        }
        Ok(())
    }
}

#[inline]
fn read_u16le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn read_u32le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// File change classification emitted by [`diff_chunk_volumes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeStatus {
    Added,
    Modified,
    Deleted,
}

/// Single changed non-directory entry (file or symlink) discovered between two ext4 chunk volumes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedFile {
    pub path: String,
    pub status: ChangeStatus,
    pub base_size: Option<u64>,
    pub head_size: Option<u64>,
    pub base_kind: Option<ZeroVmKind>,
    pub head_kind: Option<ZeroVmKind>,
}

/// Result of [`diff_chunk_volumes`], including O(changed chunks) instrumentation and an
/// incrementally updated [`InodePathCache`] for the head volume.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FastDiffResult {
    pub changed_chunks: usize,
    pub changed_inodes: usize,
    pub used_fallback_full_scan: bool,
    pub changes: Vec<ChangedFile>,
    pub updated_head_cache: Option<InodePathCache>,
}

impl FastDiffResult {
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }
}

/// One raw child entry inside an ext4 directory block (`ext4_dir_entry_2`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DirChildEntry {
    pub name: String,
    pub ino: u32,
    pub kind: ZeroVmKind,
}

/// Cached directory-graph and inode-to-path mapping for an ext4 volume.
///
/// Maintained purely from directory `ext4_dir_entry_2` blocks (never reading regular file data)
/// and updated incrementally on modified directory inodes during [`diff_chunk_volumes`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InodePathCache {
    /// Directory inode -> direct children (`ext4_dir_entry_2` entries, excluding `.`/`..`/`lost+found`).
    pub dir_children: HashMap<u32, Vec<DirChildEntry>>,
    /// Directory inode -> sorted deduplicated 64 KiB chunk indices containing its directory data
    /// and metadata blocks (extent-index and indirect/double-indirect/triple-indirect blocks).
    /// Enables detecting directory block and metadata-tree mutations even when the directory's own
    /// inode bytes remained identical (e.g. same-second `debugfs`, coarse-clock mutations, or
    /// block relocation through an extent-index/indirect block).
    #[serde(default)]
    pub dir_chunks: HashMap<u32, Vec<u32>>,
    /// Directory inode -> physical ext4 directory data block indices owned by this directory.
    /// Enables cross-inode physical block deduplication against unchanged directories during
    /// incremental warm-cache refresh.
    #[serde(default)]
    pub dir_data_blocks: BTreeMap<u32, Vec<u64>>,
    /// Directory inode -> physical ext4 directory metadata block indices (extent-tree index and
    /// indirect/double-indirect/triple-indirect blocks) owned by this directory.
    /// Enables cross-inode metadata block deduplication against unchanged directories during
    /// incremental warm-cache refresh.
    #[serde(default)]
    pub dir_meta_blocks: BTreeMap<u32, Vec<u64>>,
    /// Reverse index: inode -> sorted set of workspace-relative paths (supports hardlinks).
    pub ino_to_paths: HashMap<u32, BTreeSet<String>>,
    /// Forward index: workspace-relative path -> `(inode, kind)`.
    pub path_to_ino: BTreeMap<String, (u32, ZeroVmKind)>,
}

impl InodePathCache {
    /// Builds a cold [`InodePathCache`] by scanning ONLY directory `ext4_dir_entry_2` blocks
    /// starting at root inode 2 (never reading regular file payloads).
    pub fn build_from_volume(
        map: &Arc<SparseChunkMap>,
        provider: &Arc<dyn ChunkReadProvider>,
    ) -> Result<Self> {
        let mut reader = ChunkMapExt4Reader::new(Arc::clone(map), Arc::clone(provider));
        let layout = Ext4Layout::read(&mut reader)?;
        build_inode_path_cache(&layout, &mut reader, MAX_CACHE_ENTRIES)
    }

    /// Returns `true` when every directory in `dir_children` has corresponding `dir_chunks`,
    /// `dir_data_blocks`, and `dir_meta_blocks` entries. Legacy caches deserialized from before
    /// those maps existed fail this check so `diff_chunk_volumes` rebuilds directory chunk and
    /// physical-block mappings instead of silently missing coarse-clock directory mutations or
    /// cross-inode shared directory blocks.
    pub(crate) fn has_complete_dir_chunks(&self) -> bool {
        !self.dir_children.is_empty()
            && self.dir_chunks.len() >= self.dir_children.len()
            && self.dir_data_blocks.len() >= self.dir_children.len()
            && self.dir_meta_blocks.len() >= self.dir_children.len()
            && self.dir_children.keys().all(|ino| {
                self.dir_chunks.contains_key(ino)
                    && self.dir_data_blocks.contains_key(ino)
                    && self.dir_meta_blocks.contains_key(ino)
            })
    }

    /// Recomputes `ino_to_paths` and `path_to_ino` purely in memory from `dir_children` starting
    /// at root inode 2 (zero I/O), failing closed on directory depth > `MAX_DIR_DEPTH`, directory
    /// inode cycles or duplicate/hardlinked directory inodes, cross-inode duplicate directory
    /// blocks, or total reachable entries exceeding `max_entries`, and pruning unreachable
    /// orphaned directories from cached maps.
    fn rebuild_indexes(&mut self, max_entries: usize) -> Result<()> {
        let reachable_dirs = self.rebuild_indexes_without_pruning(max_entries)?;
        self.prune_unreachable_dirs(&reachable_dirs);
        Ok(())
    }

    fn rebuild_indexes_without_pruning(&mut self, max_entries: usize) -> Result<HashSet<u32>> {
        self.ino_to_paths.clear();
        self.path_to_ino.clear();

        let mut stack: Vec<(u32, String, usize)> = vec![(EXT4_ROOT_INO, String::new(), 0)];
        let mut visited_dirs: HashSet<u32> = HashSet::new();
        visited_dirs.insert(EXT4_ROOT_INO);
        let mut seen_data_blocks: HashSet<u64> = HashSet::new();
        let mut seen_meta_blocks: HashSet<u64> = HashSet::new();
        let mut total_entries: usize = 0;

        while let Some((dir_ino, prefix, depth)) = stack.pop() {
            if depth > MAX_DIR_DEPTH {
                return Err(KelsonError::InvalidArgument(format!(
                    "ext4 directory depth exceeds {MAX_DIR_DEPTH}"
                )));
            }
            if let Some(data_blocks) = self.dir_data_blocks.get(&dir_ino) {
                for &blk in data_blocks {
                    record_dir_data_block(&mut seen_data_blocks, blk)?;
                }
            }
            if let Some(meta_blocks) = self.dir_meta_blocks.get(&dir_ino) {
                for &blk in meta_blocks {
                    record_dir_meta_block(&mut seen_meta_blocks, blk)?;
                }
            }
            let Some(children) = self.dir_children.get(&dir_ino) else {
                continue;
            };
            if children.len() > max_entries.saturating_sub(total_entries) {
                return Err(KelsonError::InvalidArgument(format!(
                    "ext4 directory cache exceeds entry budget ({max_entries}) at dir inode {dir_ino}"
                )));
            }
            for child in children {
                total_entries += 1;
                let rel = if prefix.is_empty() {
                    child.name.clone()
                } else {
                    format!("{prefix}/{}", child.name)
                };
                self.path_to_ino
                    .insert(rel.clone(), (child.ino, child.kind));
                self.ino_to_paths
                    .entry(child.ino)
                    .or_default()
                    .insert(rel.clone());
                if child.kind == ZeroVmKind::Dir {
                    if !visited_dirs.insert(child.ino) {
                        return Err(KelsonError::InvalidArgument(format!(
                            "ext4 directory inode cycle or duplicate directory detected at inode {}",
                            child.ino
                        )));
                    }
                    stack.push((child.ino, rel, depth + 1));
                }
            }
        }
        Ok(visited_dirs)
    }

    fn prune_unreachable_dirs(&mut self, reachable_dirs: &HashSet<u32>) {
        self.dir_children
            .retain(|ino, _| reachable_dirs.contains(ino));
        self.dir_chunks
            .retain(|ino, _| reachable_dirs.contains(ino));
        self.dir_data_blocks
            .retain(|ino, _| reachable_dirs.contains(ino));
        self.dir_meta_blocks
            .retain(|ino, _| reachable_dirs.contains(ino));
    }

    /// Collects all non-directory descendant paths currently stored under `dir_path` (plus `dir_path`
    /// itself if present).
    fn collect_subtree_paths(&self, dir_path: &str, out: &mut BTreeSet<String>) {
        if self.path_to_ino.contains_key(dir_path) {
            out.insert(dir_path.to_string());
        }
        let prefix = format!("{dir_path}/");
        for path in self.path_to_ino.range(prefix.clone()..).map(|(p, _)| p) {
            if path.starts_with(&prefix) {
                out.insert(path.clone());
            } else {
                break;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InodePathType {
    Dir,
    Symlink,
    Other,
}

/// Minimal parsed ext4 superblock + Block Group Descriptor layout needed for O(changed chunks)
/// inode-table intersection and raw directory-block traversal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ext4Layout {
    block_size: u64,
    blocks_count: u64,
    inodes_count: u32,
    inodes_per_group: u32,
    inode_size: u16,
    first_ino: u32,
    has_journal: bool,
    journal_ino: u32,
    num_block_groups: u32,
    is_64bit: bool,
    has_metadata_csum: bool,
    checksum_seed: u32,
    desc_size: u16,
    bgd_start_byte: u64,
    bgd_end_byte: u64,
    block_bitmap_blocks: Vec<u64>,
    inode_bitmap_blocks: Vec<u64>,
    /// `bg_inode_table_lo | (bg_inode_table_hi << 32)` for every block group `0..num_block_groups`.
    inode_table_blocks: Vec<u64>,
}

impl Ext4Layout {
    pub(crate) fn read<R: RawExt4Read>(reader: &mut R) -> Result<Self> {
        let volume_size_bytes = reader.volume_size_bytes();
        let mut sb = [0u8; EXT4_SUPERBLOCK_SIZE];
        reader.read_exact_at(EXT4_SUPERBLOCK_OFFSET, &mut sb)?;

        let magic = read_u16le(&sb, 0x38);
        if magic != EXT4_MAGIC {
            return Err(KelsonError::Storage(format!(
                "invalid ext4 superblock magic: 0x{magic:04x}"
            )));
        }

        let s_inodes_count = read_u32le(&sb, 0x00);
        let s_blocks_count_lo = read_u32le(&sb, 0x04);
        let s_first_data_block = read_u32le(&sb, 0x14);
        let s_log_block_size = read_u32le(&sb, 0x18);
        let s_blocks_per_group = read_u32le(&sb, 0x20);
        let s_inodes_per_group = read_u32le(&sb, 0x28);
        let s_rev_level = read_u32le(&sb, 0x4C);
        let s_first_ino = if s_rev_level == 0 {
            11
        } else {
            read_u32le(&sb, 0x54).max(11)
        };
        // Always read `s_inode_size` from offset 0x58 (matching `ext4-view` `Superblock::from_bytes`)
        // so flipping `s_rev_level = 0` on a 256-byte-inode image cannot shift inode offsets between
        // `Ext4Layout` and `ext4-view`.
        let s_inode_size = read_u16le(&sb, 0x58);
        let s_feature_compat = read_u32le(&sb, 0x5C);
        let s_feature_incompat = read_u32le(&sb, 0x60);
        let s_feature_ro_compat = read_u32le(&sb, 0x64);
        let s_uuid = &sb[0x68..0x78];
        let s_journal_inum = read_u32le(&sb, 0xE0);
        let s_desc_size = read_u16le(&sb, 0xFE);
        let s_blocks_count_hi = read_u32le(&sb, 0x150);
        let s_checksum_seed = read_u32le(&sb, 0x270);
        let checksum_seed = if (s_feature_incompat & EXT4_FEATURE_INCOMPAT_CSUM_SEED) != 0 {
            s_checksum_seed
        } else {
            ext4_crc32c_update(0xFFFF_FFFF, s_uuid)
        };

        let has_journal = (s_feature_compat & EXT4_FEATURE_COMPAT_HAS_JOURNAL) != 0;

        // Fail closed on unreplayed JBD2 journals (`HAS_JOURNAL && RECOVERY`) because `ext4-view`
        // replays committed journal blocks while raw superblock/inode/directory guards read the
        // underlying un-replayed blocks (causing guard bypasses and silent diff omissions).
        if has_journal && (s_feature_incompat & EXT4_FEATURE_INCOMPAT_RECOVERY) != 0 {
            return Err(KelsonError::InvalidArgument(
                "ext4 filesystem has an unreplayed JBD2 journal (HAS_JOURNAL && RECOVERY)"
                    .to_string(),
            ));
        }

        if s_log_block_size > 6 {
            return Err(KelsonError::Storage(format!(
                "invalid ext4 s_log_block_size: {s_log_block_size}"
            )));
        }
        let block_size = 1024u64 << s_log_block_size;
        if s_inodes_count == 0
            || s_blocks_per_group == 0
            || s_inodes_per_group == 0
            || s_inode_size < 128
            || !s_inode_size.is_power_of_two()
        {
            return Err(KelsonError::Storage(
                "invalid ext4 superblock geometry (zero/non-power-of-two group/inode counts)"
                    .to_string(),
            ));
        }
        if u64::from(s_inode_size) > block_size {
            return Err(KelsonError::Storage(format!(
                "invalid ext4 inode_size {s_inode_size} > block_size {block_size}"
            )));
        }

        let is_64bit = (s_feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0;
        let has_metadata_csum = (s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM) != 0;
        // `ext4-view` always combines `s_blocks_count_hi` into `blocks_count` even when `64bit`
        // is unset; fail closed if a 32-bit superblock carries a non-zero high word.
        if !is_64bit && s_blocks_count_hi != 0 {
            return Err(KelsonError::Storage(format!(
                "invalid 32-bit ext4 superblock with non-zero s_blocks_count_hi ({s_blocks_count_hi})"
            )));
        }
        let blocks_count = if is_64bit {
            (u64::from(s_blocks_count_hi) << 32) | u64::from(s_blocks_count_lo)
        } else {
            u64::from(s_blocks_count_lo)
        };
        if blocks_count == 0 {
            return Err(KelsonError::Storage(
                "invalid ext4 superblock: blocks_count is zero".to_string(),
            ));
        }
        let fs_bytes = blocks_count.checked_mul(block_size).ok_or_else(|| {
            KelsonError::Storage("ext4 blocks_count * block_size overflow".to_string())
        })?;
        if let Some(vol_size) = volume_size_bytes
            && fs_bytes > vol_size
        {
            return Err(KelsonError::Storage(format!(
                "invalid ext4 superblock: blocks_count ({fs_bytes} bytes) exceeds volume_size_bytes ({vol_size})"
            )));
        }
        if fs_bytes > MAX_CHUNK_ADDRESSABLE_BYTES {
            return Err(KelsonError::Storage(format!(
                "ext4 filesystem size {fs_bytes} exceeds maximum addressable chunk range"
            )));
        }

        let desc_size = if is_64bit {
            if s_desc_size < 64
                || !s_desc_size.is_power_of_two()
                || u64::from(s_desc_size) > block_size
            {
                return Err(KelsonError::Storage(format!(
                    "invalid 64bit ext4 desc_size {s_desc_size} (block_size {block_size})"
                )));
            }
            s_desc_size
        } else {
            32
        };
        if !desc_size.is_power_of_two() || u64::from(desc_size) > block_size {
            return Err(KelsonError::Storage(format!(
                "invalid ext4 desc_size {desc_size} (block_size {block_size})"
            )));
        }

        let num_data_blocks = blocks_count
            .checked_sub(u64::from(s_first_data_block))
            .ok_or_else(|| KelsonError::Storage("ext4 s_first_data_block > blocks".to_string()))?;
        let num_block_groups_u64 = num_data_blocks.div_ceil(u64::from(s_blocks_per_group));
        if num_block_groups_u64 == 0 {
            return Err(KelsonError::Storage(
                "invalid ext4 superblock: zero block groups".to_string(),
            ));
        }
        let num_block_groups = u32::try_from(num_block_groups_u64)
            .map_err(|_| KelsonError::Storage("ext4 block group count overflow".to_string()))?;

        // Validate BGD table size and volume bounds BEFORE allocating `bgd_buf`.
        let bgd_start_block: u64 = if block_size == 1024 { 2 } else { 1 };
        let bgd_start_byte = bgd_start_block
            .checked_mul(block_size)
            .ok_or_else(|| KelsonError::Storage("ext4 BGD offset overflow".to_string()))?;
        let total_bgd_bytes_u64 = u64::from(num_block_groups)
            .checked_mul(u64::from(desc_size))
            .ok_or_else(|| KelsonError::Storage("ext4 BGD size overflow".to_string()))?;
        if total_bgd_bytes_u64 > MAX_BGD_TABLE_BYTES as u64 {
            return Err(KelsonError::Storage(format!(
                "ext4 BGD table size {total_bgd_bytes_u64} exceeds MAX_BGD_TABLE_BYTES ({MAX_BGD_TABLE_BYTES})"
            )));
        }
        let bgd_end_byte = bgd_start_byte
            .checked_add(total_bgd_bytes_u64)
            .ok_or_else(|| KelsonError::Storage("ext4 BGD end offset overflow".to_string()))?;
        if bgd_end_byte > fs_bytes {
            return Err(KelsonError::Storage(format!(
                "ext4 BGD table {bgd_start_byte}..{bgd_end_byte} exceeds filesystem size ({fs_bytes})"
            )));
        }
        if let Some(vol_size) = volume_size_bytes {
            if bgd_end_byte > vol_size {
                return Err(KelsonError::Storage(format!(
                    "ext4 BGD table {bgd_start_byte}..{bgd_end_byte} exceeds volume_size_bytes ({vol_size})"
                )));
            }
        } else {
            // Unknown-length reader (`Box<dyn Ext4Read>`): probe the end of the BGD table and
            // filesystem with 1-byte reads BEFORE allocating `bgd_buf`.
            let mut probe = [0u8; 1];
            reader.read_exact_at(bgd_end_byte - 1, &mut probe)?;
            reader.read_exact_at(fs_bytes - 1, &mut probe)?;
        }
        let total_bgd_bytes = total_bgd_bytes_u64 as usize;
        let mut bgd_buf = vec![0u8; total_bgd_bytes];
        reader.read_exact_at(bgd_start_byte, &mut bgd_buf)?;

        let mut block_bitmap_blocks = Vec::with_capacity(num_block_groups as usize);
        let mut inode_bitmap_blocks = Vec::with_capacity(num_block_groups as usize);
        let mut inode_table_blocks = Vec::with_capacity(num_block_groups as usize);
        let dsize = usize::from(desc_size);
        let group_itable_len = u64::from(s_inodes_per_group)
            .checked_mul(u64::from(s_inode_size))
            .ok_or_else(|| KelsonError::Storage("ext4 inode table length overflow".to_string()))?;
        for g in 0..(num_block_groups as usize) {
            let entry = &bgd_buf[g * dsize..(g + 1) * dsize];
            let bb_lo = read_u32le(entry, 0x00);
            let ib_lo = read_u32le(entry, 0x04);
            let it_lo = read_u32le(entry, 0x08);
            let (bb_hi, ib_hi, it_hi) = if is_64bit {
                (
                    read_u32le(entry, 0x20),
                    read_u32le(entry, 0x24),
                    read_u32le(entry, 0x28),
                )
            } else {
                (0, 0, 0)
            };
            let bb = (u64::from(bb_hi) << 32) | u64::from(bb_lo);
            let ib = (u64::from(ib_hi) << 32) | u64::from(ib_lo);
            let it_blk = (u64::from(it_hi) << 32) | u64::from(it_lo);

            let table_start = it_blk.checked_mul(block_size).ok_or_else(|| {
                KelsonError::Storage(format!("ext4 group {g} inode table start overflow"))
            })?;
            let table_end = table_start.checked_add(group_itable_len).ok_or_else(|| {
                KelsonError::Storage(format!("ext4 group {g} inode table end overflow"))
            })?;
            let max_allowed = volume_size_bytes
                .map_or(fs_bytes, |vol| vol.min(fs_bytes))
                .min(MAX_CHUNK_ADDRESSABLE_BYTES);
            if table_end > max_allowed {
                return Err(KelsonError::Storage(format!(
                    "ext4 group {g} inode table {table_start}..{table_end} out of bounds ({max_allowed})"
                )));
            }
            block_bitmap_blocks.push(bb);
            inode_bitmap_blocks.push(ib);
            inode_table_blocks.push(it_blk);
        }

        Ok(Self {
            block_size,
            blocks_count,
            inodes_count: s_inodes_count,
            inodes_per_group: s_inodes_per_group,
            inode_size: s_inode_size,
            first_ino: s_first_ino,
            has_journal,
            journal_ino: s_journal_inum,
            num_block_groups,
            is_64bit,
            has_metadata_csum,
            checksum_seed,
            desc_size,
            bgd_start_byte,
            bgd_end_byte,
            block_bitmap_blocks,
            inode_bitmap_blocks,
            inode_table_blocks,
        })
    }

    fn same_geometry(&self, other: &Self) -> bool {
        self.block_size == other.block_size
            && self.blocks_count == other.blocks_count
            && self.inodes_count == other.inodes_count
            && self.inodes_per_group == other.inodes_per_group
            && self.inode_size == other.inode_size
            && self.first_ino == other.first_ino
            && self.has_journal == other.has_journal
            && self.journal_ino == other.journal_ino
            && self.num_block_groups == other.num_block_groups
            && self.is_64bit == other.is_64bit
            && self.has_metadata_csum == other.has_metadata_csum
            && self.desc_size == other.desc_size
            && self.bgd_start_byte == other.bgd_start_byte
            && self.bgd_end_byte == other.bgd_end_byte
            && self.block_bitmap_blocks == other.block_bitmap_blocks
            && self.inode_bitmap_blocks == other.inode_bitmap_blocks
            && self.inode_table_blocks == other.inode_table_blocks
    }

    /// Byte range `[start, end)` of block group `group_idx`'s inode table.
    fn inode_table_byte_range(&self, group_idx: u32) -> Option<(u64, u64)> {
        let first_block = *self.inode_table_blocks.get(group_idx as usize)?;
        let start = first_block.checked_mul(self.block_size)?;
        let len = u64::from(self.inodes_per_group).checked_mul(u64::from(self.inode_size))?;
        let end = start.checked_add(len)?;
        Some((start, end))
    }

    /// Absolute byte offset of 1-based inode `ino` within the volume.
    fn inode_byte_offset(&self, ino: u32) -> Option<u64> {
        if ino == 0 || ino > self.inodes_count {
            return None;
        }
        let zero_based = ino - 1;
        let group = zero_based / self.inodes_per_group;
        let index_in_group = zero_based % self.inodes_per_group;
        let first_block = *self.inode_table_blocks.get(group as usize)?;
        first_block
            .checked_mul(self.block_size)?
            .checked_add(u64::from(index_in_group).checked_mul(u64::from(self.inode_size))?)
    }

    fn read_raw_inode<R: RawExt4Read>(&self, reader: &mut R, ino: u32) -> Result<Vec<u8>> {
        let off = self.inode_byte_offset(ino).ok_or_else(|| {
            KelsonError::Storage(format!(
                "ext4 inode {ino} out of range (max {})",
                self.inodes_count
            ))
        })?;
        let mut buf = vec![0u8; usize::from(self.inode_size)];
        reader.read_exact_at(off, &mut buf)?;
        Ok(buf)
    }

    pub(crate) fn inode_path_type<R: RawExt4Read>(
        &self,
        reader: &mut R,
        ino: u32,
    ) -> Result<InodePathType> {
        let raw = self.read_raw_inode(reader, ino)?;
        if raw.len() < 128 {
            return Err(KelsonError::Storage(format!("truncated ext4 inode {ino}")));
        }
        match read_u16le(&raw, 0x00) & S_IFMT {
            S_IFDIR => Ok(InodePathType::Dir),
            S_IFLNK => Ok(InodePathType::Symlink),
            _ => Ok(InodePathType::Other),
        }
    }

    /// Validates a directory inode's block map (extent contiguity / no extents past `i_size` /
    /// indirect integrity) and every htree `dx_root`/`dx_node` `count`/`limit` header when
    /// `RO_COMPAT_METADATA_CSUM` + `EXT4_INDEX_FL` are set, returning its validated physical data
    /// blocks (`Ok(None)` if `dir_ino` is not a directory).
    pub(crate) fn validate_dir_blocks_for_lookup<R: RawExt4Read>(
        &self,
        reader: &mut R,
        dir_ino: u32,
        visited_dir_meta_blocks: &mut HashSet<u64>,
        visited_dir_data_blocks: &mut HashSet<u64>,
    ) -> Result<Option<Vec<u64>>> {
        let raw = self.read_raw_inode(reader, dir_ino)?;
        if raw.len() < 128 {
            return Err(KelsonError::Storage(format!(
                "truncated ext4 inode {dir_ino}"
            )));
        }
        let i_mode = read_u16le(&raw, 0x00);
        if (i_mode & S_IFMT) != S_IFDIR {
            return Ok(None);
        }
        if !raw_inode_is_live_dir(&raw) {
            return Err(KelsonError::InvalidArgument(format!(
                "ext4 directory inode {dir_ino} is deleted or unlinked"
            )));
        }
        let blocks = collect_inode_blocks(
            self,
            reader,
            &raw,
            visited_dir_meta_blocks,
            visited_dir_data_blocks,
        )?;
        let has_htree = (read_u32le(&raw, 0x20) & EXT4_INDEX_FL) != 0;
        if self.has_metadata_csum && has_htree {
            let block_size = self.block_size as usize;
            let mut hdr = [0u8; 0x24];
            for (block_idx, &blk) in blocks.iter().enumerate() {
                let byte_off = blk.checked_mul(self.block_size).ok_or_else(|| {
                    KelsonError::Storage("ext4 directory block offset overflow".to_string())
                })?;
                reader.read_exact_at(byte_off, &mut hdr)?;
                validate_htree_dir_block(dir_ino, block_idx == 0, &hdr, block_size)?;
            }
        }
        Ok(Some(blocks))
    }

    /// Parses all live `(raw_name_bytes -> inode)` entries from pre-validated physical directory
    /// blocks in a single O(N) pass (ignoring `ft` so a spoofed `ft` cannot hide a directory or
    /// symlink ancestor), enforcing `rec_len`, `name_len`, `/` & `\0`, `ft <= 7`, duplicate-name
    /// (including `.` and `..`), trailing-byte, live-entry-budget, and raw-record-budget checks.
    pub(crate) fn read_children_in_dir_blocks<R: RawExt4Read>(
        &self,
        reader: &mut R,
        dir_ino: u32,
        blocks: &[u64],
        remaining_live_entries: &mut usize,
        remaining_raw_records: &mut usize,
    ) -> Result<HashMap<Vec<u8>, u32>> {
        let block_size = self.block_size as usize;
        let mut block_buf = vec![0u8; block_size];
        let mut entries: HashMap<Vec<u8>, u32> = HashMap::new();
        let mut seen_dot = false;
        let mut seen_dotdot = false;
        for &blk in blocks {
            if blk == 0 {
                return Err(KelsonError::Storage(format!(
                    "sparse zero block in ext4 dir inode {dir_ino}"
                )));
            }
            let byte_off = blk.checked_mul(self.block_size).ok_or_else(|| {
                KelsonError::Storage("ext4 directory block offset overflow".to_string())
            })?;
            reader.read_exact_at(byte_off, &mut block_buf)?;
            let mut off = 0usize;
            while off + 8 <= block_size {
                if *remaining_raw_records == 0 {
                    return Err(KelsonError::InvalidArgument(format!(
                        "ext4 directory inode {dir_ino} exceeds raw record budget"
                    )));
                }
                *remaining_raw_records -= 1;

                let entry_ino = read_u32le(&block_buf, off);
                let raw_rec_len = read_u16le(&block_buf, off + 4);
                let rec_len = if raw_rec_len == 0xFFFF {
                    65_536usize
                } else {
                    usize::from(raw_rec_len)
                };
                if rec_len < 8 || rec_len > block_size - off {
                    return Err(KelsonError::InvalidArgument(format!(
                        "corrupt ext4 directory record length {rec_len} at offset {off} in dir inode {dir_ino}"
                    )));
                }
                if entry_ino != 0 {
                    let name_len = usize::from(block_buf[off + 6]);
                    let ft = block_buf[off + 7];
                    if name_len == 0 || 8 + name_len > rec_len {
                        return Err(KelsonError::InvalidArgument(format!(
                            "corrupt ext4 directory entry name length {name_len} (rec_len {rec_len}) at offset {off} in dir inode {dir_ino}"
                        )));
                    }
                    let name_bytes = &block_buf[off + 8..off + 8 + name_len];
                    if name_bytes.contains(&b'/') || name_bytes.contains(&0) {
                        return Err(KelsonError::InvalidArgument(format!(
                            "corrupt ext4 directory entry name containing '/' or NUL at offset {off} in dir inode {dir_ino}"
                        )));
                    }
                    if ft > 7 {
                        return Err(KelsonError::InvalidArgument(format!(
                            "corrupt ext4 directory entry file_type {ft} at offset {off} in dir inode {dir_ino}"
                        )));
                    }
                    if name_bytes == b"." {
                        if seen_dot {
                            return Err(KelsonError::InvalidArgument(format!(
                                "ext4 duplicate directory entry name \".\" in dir inode {dir_ino}"
                            )));
                        }
                        seen_dot = true;
                    } else if name_bytes == b".." {
                        if seen_dotdot {
                            return Err(KelsonError::InvalidArgument(format!(
                                "ext4 duplicate directory entry name \"..\" in dir inode {dir_ino}"
                            )));
                        }
                        seen_dotdot = true;
                    } else {
                        if *remaining_live_entries == 0 {
                            return Err(KelsonError::InvalidArgument(format!(
                                "ext4 directory inode {dir_ino} exceeds entry budget"
                            )));
                        }
                        *remaining_live_entries -= 1;

                        let name_vec = name_bytes.to_vec();
                        if let Some(prev_ino) = entries.insert(name_vec, entry_ino) {
                            return Err(KelsonError::InvalidArgument(format!(
                                "ext4 duplicate directory entry name in dir inode {dir_ino} (inodes {prev_ino} and {entry_ino})"
                            )));
                        }
                    }
                }
                off += rec_len;
            }
            if off != block_size {
                return Err(KelsonError::InvalidArgument(format!(
                    "corrupt ext4 directory block trailing bytes at offset {off}/{block_size} in dir inode {dir_ino}"
                )));
            }
        }
        Ok(entries)
    }

    /// Reads direct child `(raw_name_bytes -> inode)` map for directory `dir_ino` (supporting
    /// arbitrary raw bytes, for inode-based cycle detection and exact inode lookups).
    ///
    /// Fails closed if `dir_ino` is not a live directory, validates every child entry's
    /// `ext4_dir_entry_2.file_type` against its target inode's `i_mode` (matching
    /// `read_raw_dir_children`), and enforces traversal-wide directory block deduplication
    /// (`visited_dir_meta_blocks` / `visited_dir_data_blocks` capped at `MAX_META_BLOCKS` /
    /// `MAX_DIR_BLOCKS`), raw record scanning budget (`remaining_raw_records`, charging every
    /// record including `entry_ino == 0` deleted/dummy slots), and live entry budget
    /// (`remaining_child_entries`).
    ///
    /// When `dirs_only` is `true`, only verified live directory children are inserted into the
    /// returned map (preventing multi-GiB DFS call-stack map retention on large file listings),
    /// while every live entry still decrements `remaining_child_entries` and has its `file_type`
    /// verified against the target inode.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn read_dir_child_inodes<R: RawExt4Read>(
        &self,
        reader: &mut R,
        dir_ino: u32,
        dirs_only: bool,
        visited_dir_meta_blocks: &mut HashSet<u64>,
        visited_dir_data_blocks: &mut HashSet<u64>,
        remaining_child_entries: &mut usize,
        remaining_raw_records: &mut usize,
    ) -> Result<HashMap<Vec<u8>, u32>> {
        let raw = self.read_raw_inode(reader, dir_ino)?;
        if raw.len() < 128 {
            return Err(KelsonError::Storage(format!(
                "truncated ext4 inode {dir_ino}"
            )));
        }
        let i_mode = read_u16le(&raw, 0x00);
        if (i_mode & S_IFMT) != S_IFDIR {
            return Err(KelsonError::InvalidArgument(format!(
                "ext4 inode {dir_ino} is not a directory (i_mode 0x{i_mode:04x})"
            )));
        }
        if !raw_inode_is_live_dir(&raw) {
            return Err(KelsonError::InvalidArgument(format!(
                "ext4 directory inode {dir_ino} is deleted or unlinked"
            )));
        }
        let has_htree = (read_u32le(&raw, 0x20) & EXT4_INDEX_FL) != 0;
        let blocks = collect_inode_blocks(
            self,
            reader,
            &raw,
            visited_dir_meta_blocks,
            visited_dir_data_blocks,
        )?;
        let block_size = self.block_size as usize;
        let mut block_buf = vec![0u8; block_size];
        let mut raw_children: Vec<(Vec<u8>, u32, u8)> = Vec::new();
        let mut seen_names: HashSet<Vec<u8>> = HashSet::new();
        let mut seen_dot = false;
        let mut seen_dotdot = false;
        let mut seen_root_lost_found = false;
        for (block_idx, blk) in blocks.into_iter().enumerate() {
            if blk == 0 {
                return Err(KelsonError::Storage(format!(
                    "sparse zero block in ext4 dir inode {dir_ino}"
                )));
            }
            let byte_off = blk.checked_mul(self.block_size).ok_or_else(|| {
                KelsonError::Storage("ext4 directory block offset overflow".to_string())
            })?;
            reader.read_exact_at(byte_off, &mut block_buf)?;
            if self.has_metadata_csum && has_htree {
                validate_htree_dir_block(dir_ino, block_idx == 0, &block_buf, block_size)?;
            }
            let mut off = 0usize;
            while off + 8 <= block_size {
                if *remaining_raw_records == 0 {
                    return Err(KelsonError::InvalidArgument(format!(
                        "ext4 directory inode {dir_ino} exceeds raw record budget"
                    )));
                }
                *remaining_raw_records -= 1;

                let entry_ino = read_u32le(&block_buf, off);
                let raw_rec_len = read_u16le(&block_buf, off + 4);
                let rec_len = if raw_rec_len == 0xFFFF {
                    65_536usize
                } else {
                    usize::from(raw_rec_len)
                };
                if rec_len < 8 || rec_len > block_size - off {
                    return Err(KelsonError::InvalidArgument(format!(
                        "corrupt ext4 directory record length {rec_len} at offset {off} in dir inode {dir_ino}"
                    )));
                }
                if entry_ino != 0 {
                    let name_len = usize::from(block_buf[off + 6]);
                    let ft = block_buf[off + 7];
                    if name_len == 0 || 8 + name_len > rec_len {
                        return Err(KelsonError::InvalidArgument(format!(
                            "corrupt ext4 directory entry name length {name_len} (rec_len {rec_len}) at offset {off} in dir inode {dir_ino}"
                        )));
                    }
                    let name_bytes = &block_buf[off + 8..off + 8 + name_len];
                    if name_bytes.contains(&b'/') || name_bytes.contains(&0) {
                        return Err(KelsonError::InvalidArgument(format!(
                            "corrupt ext4 directory entry name containing '/' or NUL at offset {off} in dir inode {dir_ino}"
                        )));
                    }
                    if ft > 7 {
                        return Err(KelsonError::InvalidArgument(format!(
                            "corrupt ext4 directory entry file_type {ft} at offset {off} in dir inode {dir_ino}"
                        )));
                    }
                    if name_bytes == b"." {
                        if seen_dot {
                            return Err(KelsonError::InvalidArgument(format!(
                                "ext4 duplicate directory entry name \".\" in dir inode {dir_ino}"
                            )));
                        }
                        seen_dot = true;
                    } else if name_bytes == b".." {
                        if seen_dotdot {
                            return Err(KelsonError::InvalidArgument(format!(
                                "ext4 duplicate directory entry name \"..\" in dir inode {dir_ino}"
                            )));
                        }
                        seen_dotdot = true;
                    } else if dir_ino == EXT4_ROOT_INO && name_bytes == b"lost+found" {
                        if seen_root_lost_found {
                            return Err(KelsonError::InvalidArgument(format!(
                                "ext4 duplicate directory entry name \"lost+found\" in dir inode {dir_ino}"
                            )));
                        }
                        seen_root_lost_found = true;
                    } else {
                        if *remaining_child_entries == 0 {
                            return Err(KelsonError::InvalidArgument(format!(
                                "ext4 directory inode {dir_ino} exceeds entry budget"
                            )));
                        }
                        *remaining_child_entries -= 1;

                        let name_vec = name_bytes.to_vec();
                        if !seen_names.insert(name_vec.clone()) {
                            return Err(KelsonError::InvalidArgument(format!(
                                "ext4 duplicate directory entry name in dir inode {dir_ino} (inode {entry_ino})"
                            )));
                        }
                        raw_children.push((name_vec, entry_ino, ft));
                    }
                }
                off += rec_len;
            }
            if off != block_size {
                return Err(KelsonError::InvalidArgument(format!(
                    "corrupt ext4 directory block trailing bytes at offset {off}/{block_size} in dir inode {dir_ino}"
                )));
            }
        }

        // Batch-read unique child inodes in ascending inode order so chunk hot-cursor stays
        // sequential while verifying every entry's `ft` against target inode `i_mode` (matching
        // `read_raw_dir_children`; never trusting `ext4_dir_entry_2.file_type` blindly).
        let mut unique_inos: Vec<u32> = raw_children.iter().map(|(_, ino, _)| *ino).collect();
        unique_inos.sort_unstable();
        unique_inos.dedup();
        let mut inode_meta: HashMap<u32, (u16, Option<ZeroVmKind>)> =
            HashMap::with_capacity(unique_inos.len());
        for ino in unique_inos {
            let child_raw = self.read_raw_inode(reader, ino)?;
            if child_raw.len() < 128 {
                return Err(KelsonError::Storage(format!(
                    "truncated ext4 child inode {ino} in dir inode {dir_ino}"
                )));
            }
            let child_mode = read_u16le(&child_raw, 0x00);
            let inode_kind = raw_inode_kind(&child_raw);
            inode_meta.insert(ino, (child_mode, inode_kind));
        }

        let mut out = HashMap::new();
        for (name_bytes, entry_ino, ft) in raw_children {
            let (child_mode, inode_kind) = inode_meta[&entry_ino];
            let kind = resolve_dir_entry_kind_against_inode(
                dir_ino, entry_ino, ft, child_mode, inode_kind,
            )?;
            if dirs_only {
                if kind == Some(ZeroVmKind::Dir) {
                    out.insert(name_bytes, entry_ino);
                }
            } else {
                out.insert(name_bytes, entry_ino);
            }
        }
        Ok(out)
    }

    /// Resolves a canonical symlink-free relative path (`""` for root, `"a/b/c"`) to its ext4
    /// inode number without invoking `debugfs` path quoting.
    pub(crate) fn lookup_path_inode<R: RawExt4Read>(
        &self,
        reader: &mut R,
        norm_rel: &str,
    ) -> Result<Option<u32>> {
        if norm_rel.is_empty() {
            return Ok(Some(EXT4_ROOT_INO));
        }
        let mut visited_dir_inodes = HashSet::new();
        visited_dir_inodes.insert(EXT4_ROOT_INO);
        let mut visited_meta = HashSet::new();
        let mut visited_data = HashSet::new();
        let mut remaining_entries = MAX_CACHE_ENTRIES;
        let mut remaining_raw_records = raw_dir_record_budget(MAX_CACHE_ENTRIES);
        let mut cur_ino = EXT4_ROOT_INO;
        let mut parts = norm_rel.split('/').peekable();
        while let Some(seg) = parts.next() {
            let is_last = parts.peek().is_none();
            let children = self.read_dir_child_inodes(
                reader,
                cur_ino,
                !is_last,
                &mut visited_meta,
                &mut visited_data,
                &mut remaining_entries,
                &mut remaining_raw_records,
            )?;
            let Some(&next_ino) = children.get(seg.as_bytes()) else {
                return Ok(None);
            };
            if !is_last && !visited_dir_inodes.insert(next_ino) {
                return Err(KelsonError::InvalidArgument(format!(
                    "ext4 directory inode cycle detected while resolving {norm_rel:?} (inode {next_ino})"
                )));
            }
            cur_ino = next_ino;
        }
        Ok(Some(cur_ino))
    }

    /// Resolves a canonical symlink-free directory path (`""` for root, `"a/b"`) to its inode
    /// while recording all visited ancestor directory inodes and ancestor directory physical blocks
    /// into the caller's traversal-wide guard sets (leaving the resolved directory's own blocks
    /// unread so the caller can scan it once).
    pub(crate) fn lookup_dir_inode_recording_ancestors<R: RawExt4Read>(
        &self,
        reader: &mut R,
        norm_dir: &str,
        visited_dir_inodes: &mut HashSet<u32>,
        visited_dir_meta_blocks: &mut HashSet<u64>,
        visited_dir_data_blocks: &mut HashSet<u64>,
    ) -> Result<Option<u32>> {
        visited_dir_inodes.insert(EXT4_ROOT_INO);
        if norm_dir.is_empty() {
            return Ok(Some(EXT4_ROOT_INO));
        }
        let mut remaining_entries = MAX_CACHE_ENTRIES;
        let mut remaining_raw_records = raw_dir_record_budget(MAX_CACHE_ENTRIES);
        let mut cur_ino = EXT4_ROOT_INO;
        for seg in norm_dir.split('/') {
            let children = self.read_dir_child_inodes(
                reader,
                cur_ino,
                true,
                visited_dir_meta_blocks,
                visited_dir_data_blocks,
                &mut remaining_entries,
                &mut remaining_raw_records,
            )?;
            let Some(&next_ino) = children.get(seg.as_bytes()) else {
                return Ok(None);
            };
            if !visited_dir_inodes.insert(next_ino) {
                return Err(KelsonError::InvalidArgument(format!(
                    "ext4 directory inode cycle or duplicate directory detected (inode {next_ino}) at {norm_dir}"
                )));
            }
            cur_ino = next_ino;
        }
        Ok(Some(cur_ino))
    }

    /// Opens a streaming regular-file reader for inode `ino`, verifying inode CRC32C (under
    /// `RO_COMPAT_METADATA_CSUM`), regular-file type (`S_IFREG`), liveness, and bounded metadata
    /// traversal, while properly decoding ext4 unwritten extents (`ee_len > 32_768`) as zero-filled
    /// ranges of `ee_len - 32_768` logical blocks without reading stale physical disk blocks.
    pub(crate) fn open_regular_file_inode<R: RawExt4Read>(
        self: &Arc<Self>,
        mut reader: R,
        ino: u32,
        context: &str,
    ) -> Result<Ext4RegularFileReader<R>> {
        let raw = self.read_raw_inode(&mut reader, ino)?;
        if raw.len() < 128 {
            return Err(KelsonError::Storage(format!(
                "{context}: truncated ext4 inode {ino} ({} bytes)",
                raw.len()
            )));
        }

        let i_generation = read_u32le(&raw, 0x64);
        let mut inode_csum_base = ext4_crc32c_update(self.checksum_seed, &ino.to_le_bytes());
        inode_csum_base = ext4_crc32c_update(inode_csum_base, &i_generation.to_le_bytes());

        if self.has_metadata_csum {
            verify_ext4_inode_checksum(ino, &raw, inode_csum_base, context)?;
        }

        let i_mode = read_u16le(&raw, 0x00);
        match i_mode & S_IFMT {
            S_IFREG => {}
            S_IFDIR => {
                return Err(KelsonError::InvalidArgument(format!(
                    "{context}: is a directory"
                )));
            }
            _ => {
                return Err(KelsonError::InvalidArgument(format!(
                    "{context}: is a special file"
                )));
            }
        }
        let i_dtime = read_u32le(&raw, 0x14);
        let i_links_count = read_u16le(&raw, 0x1A);
        if i_links_count == 0 || i_dtime != 0 {
            return Err(KelsonError::Storage(format!(
                "{context}: ext4 inode {ino} is deleted or unlinked"
            )));
        }

        let i_size_lo = read_u32le(&raw, 0x04);
        let i_size_hi = read_u32le(&raw, 0x6C);
        let file_size = (u64::from(i_size_hi) << 32) | u64::from(i_size_lo);
        let total_blocks = file_size.div_ceil(self.block_size);
        let max_file_blocks = (u64::from(u32::MAX)) + 1;
        if total_blocks > max_file_blocks {
            return Err(KelsonError::Storage(format!(
                "{context}: ext4 inode {ino} size {file_size} exceeds maximum ext4 block count"
            )));
        }

        let i_flags = read_u32le(&raw, 0x20);
        if (i_flags & EXT4_ENCRYPT_FL) != 0 {
            return Err(KelsonError::Storage(format!(
                "{context}: encrypted ext4 regular file inode {ino} is unsupported"
            )));
        }

        let source = if file_size == 0 {
            RegularFileSource::Empty
        } else if (i_flags & EXT4_INLINE_DATA_FL) != 0 {
            let inline = extract_inline_regular_file_data(&raw, ino, file_size)?;
            RegularFileSource::Inline(inline)
        } else if (i_flags & EXT4_EXTENTS_FL) != 0 {
            let i_block = &raw[0x28..0x28 + 60];
            let root = parse_extent_node_cursor(i_block, ino, None, 0, None, false)?;
            RegularFileSource::Extents(ExtentFileCursor {
                stack: vec![root],
                inode_csum_base,
                visited_meta: HashSet::new(),
                pending_extent: None,
                expected_min_logical: 0,
                exhausted: false,
            })
        } else {
            let i_block = &raw[0x28..0x28 + 60];
            let mut direct_and_roots = [0u32; 15];
            for (slot, dst) in direct_and_roots.iter_mut().enumerate() {
                *dst = read_u32le(i_block, slot * 4);
            }
            RegularFileSource::Indirect(IndirectFileCursor {
                direct_and_roots,
                root_slot: 0,
                stack: Vec::new(),
                visited_meta: HashSet::new(),
            })
        };

        Ok(Ext4RegularFileReader {
            layout: Arc::clone(self),
            reader,
            ino,
            file_size,
            total_blocks,
            position: 0,
            logical_block: 0,
            current_run: None,
            source,
        })
    }
}

fn verify_ext4_inode_checksum(
    ino: u32,
    raw: &[u8],
    inode_csum_base: u32,
    context: &str,
) -> Result<()> {
    const L_I_CHECKSUM_LO_OFF: usize = 0x7C;
    const I_EXTRA_ISIZE_OFF: usize = 0x80;
    const I_CHECKSUM_HI_OFF: usize = 0x82;

    if raw.len() < 128 {
        return Err(KelsonError::Storage(format!(
            "{context}: truncated ext4 inode {ino} for metadata_csum ({} bytes)",
            raw.len()
        )));
    }
    let lo = read_u16le(raw, L_I_CHECKSUM_LO_OFF);
    let has_hi =
        raw.len() >= I_CHECKSUM_HI_OFF + 2 && usize::from(read_u16le(raw, I_EXTRA_ISIZE_OFF)) >= 4;
    let mut crc = ext4_crc32c_update(inode_csum_base, &raw[..L_I_CHECKSUM_LO_OFF]);
    crc = ext4_crc32c_update(crc, &[0u8; 2]);
    if has_hi {
        let hi = read_u16le(raw, I_CHECKSUM_HI_OFF);
        crc = ext4_crc32c_update(crc, &raw[L_I_CHECKSUM_LO_OFF + 2..I_CHECKSUM_HI_OFF]);
        crc = ext4_crc32c_update(crc, &[0u8; 2]);
        crc = ext4_crc32c_update(crc, &raw[I_CHECKSUM_HI_OFF + 2..]);
        let expected = (u32::from(hi) << 16) | u32::from(lo);
        if crc != expected {
            return Err(KelsonError::Storage(format!(
                "{context}: corrupt ext4 inode {ino} checksum (expected 0x{expected:08x}, got 0x{crc:08x})"
            )));
        }
    } else {
        crc = ext4_crc32c_update(crc, &raw[L_I_CHECKSUM_LO_OFF + 2..]);
        if (crc & 0xFFFF) != u32::from(lo) {
            return Err(KelsonError::Storage(format!(
                "{context}: corrupt ext4 inode {ino} checksum (expected 0x{lo:04x}, got 0x{:04x})",
                crc & 0xFFFF
            )));
        }
    }
    Ok(())
}

fn extract_inline_regular_file_data(raw_inode: &[u8], ino: u32, file_size: u64) -> Result<Vec<u8>> {
    let size = usize::try_from(file_size).map_err(|_| {
        KelsonError::Storage(format!(
            "ext4 inline regular file inode {ino} size {file_size} too large"
        ))
    })?;
    if size > raw_inode.len() {
        return Err(KelsonError::Storage(format!(
            "ext4 inline regular file inode {ino} size {size} exceeds inode size {}",
            raw_inode.len()
        )));
    }
    let i_block = &raw_inode[0x28..0x28 + 60];
    if size <= 60 {
        return Ok(i_block[..size].to_vec());
    }
    if raw_inode.len() < 128 + 2 {
        return Err(KelsonError::Storage(format!(
            "ext4 inline regular file inode {ino} missing i_extra_isize for >60-byte payload"
        )));
    }
    let i_extra_isize = usize::from(read_u16le(raw_inode, 0x80));
    let xattr_hdr_off = 128usize.checked_add(i_extra_isize).ok_or_else(|| {
        KelsonError::Storage(format!("ext4 inline xattr offset overflow in inode {ino}"))
    })?;
    if xattr_hdr_off + 4 > raw_inode.len() {
        return Err(KelsonError::Storage(format!(
            "ext4 inline regular file inode {ino} xattr header out of bounds"
        )));
    }
    let magic = read_u32le(raw_inode, xattr_hdr_off);
    if magic != EXT4_XATTR_MAGIC {
        return Err(KelsonError::Storage(format!(
            "ext4 inline regular file inode {ino} invalid inline xattr magic 0x{magic:08x}"
        )));
    }
    let val_base = xattr_hdr_off + 4;
    let mut entry_off = val_base;
    let tail_needed = size - 60;
    while entry_off + 4 <= raw_inode.len() {
        if read_u32le(raw_inode, entry_off) == 0 {
            break;
        }
        if entry_off + 16 > raw_inode.len() {
            return Err(KelsonError::Storage(format!(
                "truncated inline xattr entry in ext4 inode {ino}"
            )));
        }
        let e_name_len = usize::from(raw_inode[entry_off]);
        let e_name_index = raw_inode[entry_off + 1];
        let e_value_offs = usize::from(read_u16le(raw_inode, entry_off + 2));
        let e_value_inum = read_u32le(raw_inode, entry_off + 4);
        let e_value_size = read_u32le(raw_inode, entry_off + 8) as usize;
        let name_start = entry_off + 16;
        let name_end = name_start + e_name_len;
        if name_end > raw_inode.len() {
            return Err(KelsonError::Storage(format!(
                "truncated inline xattr name in ext4 inode {ino}"
            )));
        }
        let name = &raw_inode[name_start..name_end];
        if e_name_index == EXT4_XATTR_INDEX_SYSTEM && name == b"data" {
            if e_value_inum != 0 {
                return Err(KelsonError::Storage(format!(
                    "unsupported external ea_inode {e_value_inum} for inline system.data in ext4 inode {ino}"
                )));
            }
            if e_value_size < tail_needed {
                return Err(KelsonError::Storage(format!(
                    "ext4 inline system.data xattr too small ({e_value_size} < {tail_needed}) in inode {ino}"
                )));
            }
            let v_start = val_base.checked_add(e_value_offs).ok_or_else(|| {
                KelsonError::Storage(format!("inline xattr value offset overflow in inode {ino}"))
            })?;
            let v_end = v_start.checked_add(tail_needed).ok_or_else(|| {
                KelsonError::Storage(format!("inline xattr value end overflow in inode {ino}"))
            })?;
            if v_end > raw_inode.len() {
                return Err(KelsonError::Storage(format!(
                    "ext4 inline system.data xattr out of bounds in inode {ino}"
                )));
            }
            let mut out = Vec::with_capacity(size);
            out.extend_from_slice(i_block);
            out.extend_from_slice(&raw_inode[v_start..v_end]);
            return Ok(out);
        }
        let step = (16 + e_name_len + 3) & !3;
        entry_off = entry_off.checked_add(step).ok_or_else(|| {
            KelsonError::Storage(format!("inline xattr entry step overflow in inode {ino}"))
        })?;
    }
    Err(KelsonError::Storage(format!(
        "ext4 inline regular file inode {ino} missing system.data xattr for {size}-byte payload"
    )))
}

#[derive(Debug, Clone, Copy)]
struct BlockRun {
    start_logical: u64,
    end_logical: u64,
    /// `Some(phys)` for contiguous initialized physical blocks starting at `phys`;
    /// `None` for zero-filled ranges (sparse holes or unwritten extents `ee_len > 32_768`).
    phys_start: Option<u64>,
}

struct ExtentNodeCursor {
    node: Vec<u8>,
    eh_entries: u16,
    next_idx: u16,
    depth: u16,
    min_logical: u64,
    prev_index_block: Option<u32>,
}

fn parse_extent_node_cursor(
    buf: &[u8],
    ino: u32,
    expected_depth: Option<u16>,
    min_logical: u64,
    csum_verify: Option<(u32, u64)>,
    is_external: bool,
) -> Result<ExtentNodeCursor> {
    if buf.len() < 12 {
        return Err(KelsonError::Storage(format!(
            "truncated ext4 extent node in inode {ino}"
        )));
    }
    let eh_magic = read_u16le(buf, 0);
    if eh_magic != EXT4_EXTENT_MAGIC {
        return Err(KelsonError::Storage(format!(
            "invalid ext4 extent header magic 0x{eh_magic:04x} in inode {ino}"
        )));
    }
    let eh_entries = read_u16le(buf, 2);
    let eh_max = read_u16le(buf, 4);
    let eh_depth = read_u16le(buf, 6);
    if eh_depth > 5 {
        return Err(KelsonError::Storage(format!(
            "invalid ext4 extent depth {eh_depth} in inode {ino}"
        )));
    }
    if let Some(exp) = expected_depth
        && eh_depth != exp
    {
        return Err(KelsonError::Storage(format!(
            "corrupt ext4 extent child depth {eh_depth} (expected {exp}) in inode {ino}"
        )));
    }
    if eh_entries > eh_max {
        return Err(KelsonError::Storage(format!(
            "corrupt ext4 extent node eh_entries ({eh_entries}) > eh_max ({eh_max}) in inode {ino}"
        )));
    }
    let entries_end = (usize::from(eh_entries) + 1) * 12;
    let max_end = (usize::from(eh_max) + 1) * 12;
    if entries_end > buf.len() || (is_external && max_end > buf.len()) {
        return Err(KelsonError::Storage(format!(
            "ext4 extent node exceeds buffer size ({entries_end}/{max_end} > {}) in inode {ino}",
            buf.len()
        )));
    }
    if let Some((inode_csum_base, block_idx)) = csum_verify {
        let csum_end = max_end.checked_add(4).ok_or_else(|| {
            KelsonError::Storage(format!("ext4 extent tail offset overflow in inode {ino}"))
        })?;
        if csum_end > buf.len() {
            return Err(KelsonError::Storage(format!(
                "ext4 extent checksum tail out of bounds ({csum_end} > {}) in inode {ino} block {block_idx}",
                buf.len()
            )));
        }
        let expected = read_u32le(buf, max_end);
        let actual = ext4_crc32c_update(inode_csum_base, &buf[..max_end]);
        if actual != expected {
            return Err(KelsonError::Storage(format!(
                "corrupt ext4 extent node checksum for inode {ino} at block {block_idx} (expected 0x{expected:08x}, got 0x{actual:08x})"
            )));
        }
    }
    Ok(ExtentNodeCursor {
        node: buf[..entries_end].to_vec(),
        eh_entries,
        next_idx: 0,
        depth: eh_depth,
        min_logical,
        prev_index_block: None,
    })
}

struct ExtentFileCursor {
    stack: Vec<ExtentNodeCursor>,
    inode_csum_base: u32,
    visited_meta: HashSet<u64>,
    pending_extent: Option<(u64, u64, Option<u64>)>,
    expected_min_logical: u64,
    exhausted: bool,
}

impl ExtentFileCursor {
    fn next_run<R: RawExt4Read>(
        &mut self,
        layout: &Ext4Layout,
        reader: &mut R,
        ino: u32,
        logical_block: u64,
        total_blocks: u64,
    ) -> Result<Option<BlockRun>> {
        if logical_block >= total_blocks {
            return Ok(None);
        }
        if let Some((ee_block, actual_len, phys_start)) = self.pending_extent.take() {
            let end_logical = ee_block.saturating_add(actual_len).min(total_blocks);
            return Ok(Some(BlockRun {
                start_logical: logical_block,
                end_logical,
                phys_start,
            }));
        }
        if self.exhausted {
            return Ok(Some(BlockRun {
                start_logical: logical_block,
                end_logical: total_blocks,
                phys_start: None,
            }));
        }

        let max_file_blocks = (u64::from(u32::MAX)) + 1;
        loop {
            let Some(top) = self.stack.last_mut() else {
                self.exhausted = true;
                return Ok(Some(BlockRun {
                    start_logical: logical_block,
                    end_logical: total_blocks,
                    phys_start: None,
                }));
            };
            if top.next_idx >= top.eh_entries {
                self.stack.pop();
                continue;
            }
            let idx = usize::from(top.next_idx);
            top.next_idx += 1;
            let entry_off = (idx + 1) * 12;
            let entry = &top.node[entry_off..entry_off + 12];
            let node_depth = top.depth;
            let node_min_logical = top.min_logical;

            if node_depth == 0 {
                let ee_block = u64::from(read_u32le(entry, 0));
                let raw_len = read_u16le(entry, 4);
                if raw_len == 0 {
                    return Err(KelsonError::Storage(format!(
                        "corrupt zero-length ext4 extent in inode {ino}"
                    )));
                }
                let (is_unwritten, actual_len) = if raw_len > EXT4_EXT_INIT_MAX_LEN {
                    (true, u64::from(raw_len - EXT4_EXT_INIT_MAX_LEN))
                } else {
                    (false, u64::from(raw_len))
                };
                if ee_block < self.expected_min_logical || ee_block < node_min_logical {
                    return Err(KelsonError::Storage(format!(
                        "overlapping or unsorted ext4 extent at logical block {ee_block} (expected >= {}) in inode {ino}",
                        self.expected_min_logical.max(node_min_logical)
                    )));
                }
                let extent_end = ee_block.checked_add(actual_len).ok_or_else(|| {
                    KelsonError::Storage(format!(
                        "ext4 extent logical block overflow in inode {ino}"
                    ))
                })?;
                if extent_end > max_file_blocks {
                    return Err(KelsonError::Storage(format!(
                        "ext4 extent logical range {ee_block}..{extent_end} exceeds ext4 u32 block space in inode {ino}"
                    )));
                }
                self.expected_min_logical = extent_end;

                if ee_block >= total_blocks {
                    // Preallocated extent beyond `i_size` (e.g., `FALLOC_FL_KEEP_SIZE`): treat
                    // remaining blocks up to `total_blocks` as a trailing zero hole.
                    self.exhausted = true;
                    self.stack.clear();
                    return Ok(Some(BlockRun {
                        start_logical: logical_block,
                        end_logical: total_blocks,
                        phys_start: None,
                    }));
                }

                let phys_start = if is_unwritten {
                    // Unwritten extent (`ee_len > 32_768`): NEVER read uninitialized physical
                    // disk blocks; read as zeros while advancing the logical block cursor by
                    // `actual_len = ee_len - 32_768`.
                    None
                } else {
                    let ee_start_hi = read_u16le(entry, 6);
                    let ee_start_lo = read_u32le(entry, 8);
                    let start_block = (u64::from(ee_start_hi) << 32) | u64::from(ee_start_lo);
                    if start_block == 0 {
                        return Err(KelsonError::Storage(format!(
                            "invalid zero physical block in written ext4 extent for inode {ino}"
                        )));
                    }
                    let phys_end = start_block.checked_add(actual_len).ok_or_else(|| {
                        KelsonError::Storage(format!(
                            "ext4 extent physical block overflow in inode {ino}"
                        ))
                    })?;
                    if phys_end > layout.blocks_count {
                        return Err(KelsonError::Storage(format!(
                            "out-of-bounds ext4 written extent physical range {start_block}..{phys_end} (blocks_count={}) in inode {ino}",
                            layout.blocks_count
                        )));
                    }
                    Some(start_block)
                };

                if ee_block > logical_block {
                    self.pending_extent = Some((ee_block, actual_len, phys_start));
                    return Ok(Some(BlockRun {
                        start_logical: logical_block,
                        end_logical: ee_block,
                        phys_start: None,
                    }));
                }
                let end_logical = extent_end.min(total_blocks);
                return Ok(Some(BlockRun {
                    start_logical: logical_block,
                    end_logical,
                    phys_start,
                }));
            } else {
                let ei_block = read_u32le(entry, 0);
                if let Some(prev) = top.prev_index_block
                    && ei_block <= prev
                {
                    return Err(KelsonError::Storage(format!(
                        "unsorted ext4 extent index ei_block {ei_block} <= {prev} in inode {ino}"
                    )));
                }
                top.prev_index_block = Some(ei_block);
                let ei_block_u64 = u64::from(ei_block);
                if ei_block_u64 < self.expected_min_logical || ei_block_u64 < node_min_logical {
                    return Err(KelsonError::Storage(format!(
                        "overlapping ext4 extent index at logical block {ei_block_u64} (expected >= {}) in inode {ino}",
                        self.expected_min_logical.max(node_min_logical)
                    )));
                }
                if ei_block_u64 >= total_blocks {
                    self.exhausted = true;
                    self.stack.clear();
                    return Ok(Some(BlockRun {
                        start_logical: logical_block,
                        end_logical: total_blocks,
                        phys_start: None,
                    }));
                }
                let ei_leaf_lo = read_u32le(entry, 4);
                let ei_leaf_hi = read_u16le(entry, 8);
                let child_block = (u64::from(ei_leaf_hi) << 32) | u64::from(ei_leaf_lo);
                if child_block == 0 || child_block >= layout.blocks_count {
                    return Err(KelsonError::Storage(format!(
                        "out-of-bounds ext4 extent index block {child_block} in inode {ino}"
                    )));
                }
                if !self.visited_meta.insert(child_block) {
                    return Err(KelsonError::Storage(format!(
                        "ext4 extent index cycle or duplicate block {child_block} in inode {ino}"
                    )));
                }
                if self.visited_meta.len() > MAX_META_BLOCKS {
                    return Err(KelsonError::Storage(format!(
                        "ext4 extent index blocks exceed MAX_META_BLOCKS ({MAX_META_BLOCKS}) in inode {ino}"
                    )));
                }
                let child_byte = child_block.checked_mul(layout.block_size).ok_or_else(|| {
                    KelsonError::Storage(format!(
                        "ext4 extent child offset overflow in inode {ino}"
                    ))
                })?;
                let mut child_buf = vec![0u8; layout.block_size as usize];
                reader.read_exact_at(child_byte, &mut child_buf)?;
                let csum_verify = layout
                    .has_metadata_csum
                    .then_some((self.inode_csum_base, child_block));
                let child_cursor = parse_extent_node_cursor(
                    &child_buf,
                    ino,
                    Some(node_depth - 1),
                    ei_block_u64,
                    csum_verify,
                    true,
                )?;
                self.stack.push(child_cursor);
            }
        }
    }
}

struct IndirectFrame {
    buf: Vec<u8>,
    next_slot: usize,
    level: u8,
}

struct IndirectFileCursor {
    direct_and_roots: [u32; 15],
    root_slot: usize,
    stack: Vec<IndirectFrame>,
    visited_meta: HashSet<u64>,
}

impl IndirectFileCursor {
    fn next_run<R: RawExt4Read>(
        &mut self,
        layout: &Ext4Layout,
        reader: &mut R,
        ino: u32,
        logical_block: u64,
        total_blocks: u64,
    ) -> Result<Option<BlockRun>> {
        let remaining_file_blocks = total_blocks.saturating_sub(logical_block);
        if remaining_file_blocks == 0 {
            return Ok(None);
        }
        let ptrs_per_block = layout.block_size / 4;
        let ptrs_per_block_usize = ptrs_per_block as usize;

        loop {
            if let Some(top) = self.stack.last_mut() {
                if top.next_slot >= ptrs_per_block_usize {
                    self.stack.pop();
                    continue;
                }
                let slot = top.next_slot;
                top.next_slot += 1;
                let ptr = u64::from(read_u32le(&top.buf, slot * 4));
                let level = top.level;
                if ptr == 0 {
                    let span = match level {
                        1 => 1u64,
                        2 => ptrs_per_block,
                        _ => ptrs_per_block.saturating_mul(ptrs_per_block),
                    };
                    let clamped = span.min(remaining_file_blocks);
                    return Ok(Some(BlockRun {
                        start_logical: logical_block,
                        end_logical: logical_block + clamped,
                        phys_start: None,
                    }));
                }
                if ptr >= layout.blocks_count {
                    return Err(KelsonError::Storage(format!(
                        "out-of-bounds ext4 indirect pointer {ptr} at level {level} in inode {ino}"
                    )));
                }
                if level == 1 {
                    return Ok(Some(BlockRun {
                        start_logical: logical_block,
                        end_logical: logical_block + 1,
                        phys_start: Some(ptr),
                    }));
                }
                if !self.visited_meta.insert(ptr) {
                    return Err(KelsonError::Storage(format!(
                        "ext4 indirect block cycle or duplicate block {ptr} in inode {ino}"
                    )));
                }
                if self.visited_meta.len() > MAX_META_BLOCKS {
                    return Err(KelsonError::Storage(format!(
                        "ext4 indirect metadata blocks exceed MAX_META_BLOCKS ({MAX_META_BLOCKS}) in inode {ino}"
                    )));
                }
                let byte_off = ptr.checked_mul(layout.block_size).ok_or_else(|| {
                    KelsonError::Storage(format!(
                        "ext4 indirect block offset overflow in inode {ino}"
                    ))
                })?;
                let mut buf = vec![0u8; layout.block_size as usize];
                reader.read_exact_at(byte_off, &mut buf)?;
                self.stack.push(IndirectFrame {
                    buf,
                    next_slot: 0,
                    level: level - 1,
                });
            } else {
                if self.root_slot >= 15 {
                    return Err(KelsonError::Storage(format!(
                        "ext4 legacy block-map inode {ino} size exceeds triple-indirect capacity"
                    )));
                }
                let slot = self.root_slot;
                self.root_slot += 1;
                let ptr = u64::from(self.direct_and_roots[slot]);
                if slot < 12 {
                    if ptr == 0 {
                        return Ok(Some(BlockRun {
                            start_logical: logical_block,
                            end_logical: logical_block + 1,
                            phys_start: None,
                        }));
                    }
                    if ptr >= layout.blocks_count {
                        return Err(KelsonError::Storage(format!(
                            "out-of-bounds ext4 direct block pointer {ptr} at slot {slot} in inode {ino}"
                        )));
                    }
                    return Ok(Some(BlockRun {
                        start_logical: logical_block,
                        end_logical: logical_block + 1,
                        phys_start: Some(ptr),
                    }));
                }
                let level = (slot - 11) as u8;
                if ptr == 0 {
                    let span = match level {
                        1 => ptrs_per_block,
                        2 => ptrs_per_block.saturating_mul(ptrs_per_block),
                        _ => ptrs_per_block
                            .saturating_mul(ptrs_per_block)
                            .saturating_mul(ptrs_per_block),
                    };
                    let clamped = span.min(remaining_file_blocks);
                    return Ok(Some(BlockRun {
                        start_logical: logical_block,
                        end_logical: logical_block + clamped,
                        phys_start: None,
                    }));
                }
                if ptr >= layout.blocks_count {
                    return Err(KelsonError::Storage(format!(
                        "out-of-bounds ext4 indirect root pointer {ptr} at level {level} in inode {ino}"
                    )));
                }
                if !self.visited_meta.insert(ptr) {
                    return Err(KelsonError::Storage(format!(
                        "ext4 indirect block cycle or duplicate block {ptr} in inode {ino}"
                    )));
                }
                if self.visited_meta.len() > MAX_META_BLOCKS {
                    return Err(KelsonError::Storage(format!(
                        "ext4 indirect metadata blocks exceed MAX_META_BLOCKS ({MAX_META_BLOCKS}) in inode {ino}"
                    )));
                }
                let byte_off = ptr.checked_mul(layout.block_size).ok_or_else(|| {
                    KelsonError::Storage(format!(
                        "ext4 indirect block offset overflow in inode {ino}"
                    ))
                })?;
                let mut buf = vec![0u8; layout.block_size as usize];
                reader.read_exact_at(byte_off, &mut buf)?;
                self.stack.push(IndirectFrame {
                    buf,
                    next_slot: 0,
                    level,
                });
            }
        }
    }
}

enum RegularFileSource {
    Empty,
    Inline(Vec<u8>),
    Extents(ExtentFileCursor),
    Indirect(IndirectFileCursor),
}

/// Streaming `Ext4Layout`-backed regular-file reader supporting ext4 unwritten extents
/// (`ee_len > 32_768`), sparse holes, multi-level extent trees with CRC32C node checksums under
/// `METADATA_CSUM`, legacy direct/indirect/double-indirect/triple-indirect block maps, and inline
/// regular files (`EXT4_INLINE_DATA_FL`) with bounded `O(depth * block_size)` memory.
pub(crate) struct Ext4RegularFileReader<R: RawExt4Read> {
    layout: Arc<Ext4Layout>,
    reader: R,
    ino: u32,
    file_size: u64,
    total_blocks: u64,
    position: u64,
    logical_block: u64,
    current_run: Option<BlockRun>,
    source: RegularFileSource,
}

impl<R: RawExt4Read> Ext4RegularFileReader<R> {
    pub(crate) fn size(&self) -> u64 {
        self.file_size
    }

    pub(crate) fn read_bytes(&mut self, dst: &mut [u8]) -> Result<usize> {
        if dst.is_empty() || self.position >= self.file_size {
            return Ok(0);
        }
        match &self.source {
            RegularFileSource::Empty => return Ok(0),
            RegularFileSource::Inline(data) => {
                let pos = self.position as usize;
                if pos >= data.len() {
                    return Ok(0);
                }
                let take = dst.len().min(data.len() - pos);
                dst[..take].copy_from_slice(&data[pos..pos + take]);
                self.position += take as u64;
                return Ok(take);
            }
            RegularFileSource::Extents(_) | RegularFileSource::Indirect(_) => {}
        }

        if self.current_run.is_none() {
            let next = match &mut self.source {
                RegularFileSource::Extents(cur) => cur.next_run(
                    &self.layout,
                    &mut self.reader,
                    self.ino,
                    self.logical_block,
                    self.total_blocks,
                )?,
                RegularFileSource::Indirect(cur) => cur.next_run(
                    &self.layout,
                    &mut self.reader,
                    self.ino,
                    self.logical_block,
                    self.total_blocks,
                )?,
                RegularFileSource::Empty | RegularFileSource::Inline(_) => None,
            };
            match next {
                Some(run) => self.current_run = Some(run),
                None => return Ok(0),
            }
        }

        let run = self.current_run.expect("run populated above");
        let block_size = self.layout.block_size;
        let run_start_byte = run.start_logical.checked_mul(block_size).ok_or_else(|| {
            KelsonError::Storage(format!("ext4 inode {} run start offset overflow", self.ino))
        })?;
        let run_end_byte = run
            .end_logical
            .checked_mul(block_size)
            .unwrap_or(self.file_size)
            .min(self.file_size);
        if self.position >= run_end_byte {
            self.current_run = None;
            self.logical_block = run.end_logical;
            return Ok(0);
        }
        let avail_u64 = run_end_byte - self.position;
        let take = usize::try_from(avail_u64)
            .map(|a| dst.len().min(a))
            .unwrap_or(dst.len());

        if let Some(phys_start) = run.phys_start {
            let offset_in_run = self.position - run_start_byte;
            let phys_byte = phys_start
                .checked_mul(block_size)
                .and_then(|base| base.checked_add(offset_in_run))
                .ok_or_else(|| {
                    KelsonError::Storage(format!(
                        "ext4 inode {} physical read offset overflow",
                        self.ino
                    ))
                })?;
            self.reader.read_exact_at(phys_byte, &mut dst[..take])?;
        } else {
            dst[..take].fill(0);
        }

        self.position += take as u64;
        if self.position >= run_end_byte {
            self.current_run = None;
            self.logical_block = run.end_logical;
        }
        Ok(take)
    }
}

impl<R: RawExt4Read> std::io::Read for Ext4RegularFileReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.read_bytes(buf).map_err(std::io::Error::other)
    }
}

/// Traversal-wide cycle, block-deduplication, raw-record, and entry-count guard for `ext4-view`
/// walks over a local ext4 image file.
pub struct Ext4FileWalkGuard {
    layout: Ext4Layout,
    raw_reader: FileRawExt4Reader,
    visited_dir_inodes: HashSet<u32>,
    visited_dir_meta_blocks: HashSet<u64>,
    visited_dir_data_blocks: HashSet<u64>,
    remaining_child_entries: usize,
    remaining_raw_records: usize,
    entries_seen: usize,
    max_entries: usize,
}

impl Ext4FileWalkGuard {
    /// Opens `img_path` and initializes a traversal-wide guard rooted at ext4 root inode 2.
    pub fn open(img_path: &std::path::Path, max_entries: usize) -> Result<Self> {
        let mut raw_reader = FileRawExt4Reader::open(img_path)?;
        let layout = Ext4Layout::read(&mut raw_reader)?;
        let mut visited_dir_inodes = HashSet::new();
        visited_dir_inodes.insert(EXT4_ROOT_INO);
        Ok(Self {
            layout,
            raw_reader,
            visited_dir_inodes,
            visited_dir_meta_blocks: HashSet::new(),
            visited_dir_data_blocks: HashSet::new(),
            remaining_child_entries: max_entries,
            remaining_raw_records: raw_dir_record_budget(max_entries),
            entries_seen: 0,
            max_entries,
        })
    }

    /// Returns the ext4 root directory inode number (`2`).
    pub fn root_ino(&self) -> u32 {
        EXT4_ROOT_INO
    }

    /// Counts one visited directory entry against `max_entries`, failing closed with
    /// `KelsonError::InvalidArgument` once exceeded.
    pub fn count_entry(&mut self, context: &str, cap_name: &str, path_display: &str) -> Result<()> {
        self.entries_seen = self.entries_seen.saturating_add(1);
        if self.entries_seen > self.max_entries {
            return Err(KelsonError::InvalidArgument(format!(
                "{context} exceeds {cap_name} ({}) at {path_display}",
                self.max_entries
            )));
        }
        Ok(())
    }

    /// Validates `dir_ino`'s physical directory blocks against traversal-wide deduplication and
    /// raw-record / entry budgets BEFORE `ext4-view` iterates the directory, returning a compact
    /// `raw_name_bytes -> child_dir_ino` map retaining ONLY directory children.
    pub fn prepare_dir(
        &mut self,
        dir_ino: u32,
        context: &str,
        cap_name: &str,
        dir_display: &str,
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
                        "{context} exceeds {cap_name} ({}) at {dir_display}: {msg}",
                        self.max_entries
                    ))
                }
                other => other,
            })
    }

    /// Resolves `name_bytes` in `child_dir_inodes` and records the child directory inode in
    /// `visited_dir_inodes`, failing closed with `KelsonError::InvalidArgument` on any cycle or
    /// duplicate directory inode.
    pub fn enter_child_dir(
        &mut self,
        child_dir_inodes: &HashMap<Vec<u8>, u32>,
        name_bytes: &[u8],
        path_display: &str,
    ) -> Result<u32> {
        let child_ino = child_dir_inodes.get(name_bytes).copied().ok_or_else(|| {
            KelsonError::Storage(format!(
                "ext4 directory inode lookup failed at {path_display}"
            ))
        })?;
        if !self.visited_dir_inodes.insert(child_ino) {
            return Err(KelsonError::InvalidArgument(format!(
                "ext4 directory inode cycle or duplicate directory detected (inode {child_ino}) at {path_display}"
            )));
        }
        Ok(child_ino)
    }
}

fn raw_inode_is_live_dir(raw: &[u8]) -> bool {
    if raw.len() < 128 {
        return false;
    }
    let i_mode = read_u16le(raw, 0x00);
    let i_dtime = read_u32le(raw, 0x14);
    let i_links_count = read_u16le(raw, 0x1A);
    (i_mode & S_IFMT) == S_IFDIR && i_links_count > 0 && i_dtime == 0
}

fn raw_inode_kind(raw: &[u8]) -> Option<ZeroVmKind> {
    if raw.len() < 128 {
        return None;
    }
    let i_mode = read_u16le(raw, 0x00);
    let i_dtime = read_u32le(raw, 0x14);
    let i_links_count = read_u16le(raw, 0x1A);
    if i_links_count == 0 || i_dtime != 0 {
        return None;
    }
    match i_mode & S_IFMT {
        S_IFREG => Some(ZeroVmKind::File),
        S_IFDIR => Some(ZeroVmKind::Dir),
        S_IFLNK => Some(ZeroVmKind::Symlink),
        _ => None,
    }
}

fn dir_entry_kind_from_ft(ft: u8) -> Option<ZeroVmKind> {
    match ft {
        1 => Some(ZeroVmKind::File),
        2 => Some(ZeroVmKind::Dir),
        7 => Some(ZeroVmKind::Symlink),
        _ => None,
    }
}

fn expected_mode_type_for_ft(ft: u8) -> Option<u16> {
    match ft {
        1 => Some(S_IFREG),
        2 => Some(S_IFDIR),
        3 => Some(S_IFCHR),
        4 => Some(S_IFBLK),
        5 => Some(S_IFIFO),
        6 => Some(S_IFSOCK),
        7 => Some(S_IFLNK),
        _ => None,
    }
}

fn resolve_dir_entry_kind_against_inode(
    dir_ino: u32,
    entry_ino: u32,
    ft: u8,
    i_mode: u16,
    inode_kind: Option<ZeroVmKind>,
) -> Result<Option<ZeroVmKind>> {
    if ft == 0 {
        return Ok(inode_kind);
    }
    let expected_mode = expected_mode_type_for_ft(ft).ok_or_else(|| {
        KelsonError::InvalidArgument(format!(
            "corrupt ext4 directory entry file_type {ft} for inode {entry_ino} in dir inode {dir_ino}"
        ))
    })?;
    let mode_type = i_mode & S_IFMT;
    if mode_type != expected_mode {
        return Err(KelsonError::InvalidArgument(format!(
            "ext4 directory entry file_type {ft} contradicts target inode {entry_ino} i_mode 0x{i_mode:04x} in dir inode {dir_ino}"
        )));
    }
    if let Some(expected_kind) = dir_entry_kind_from_ft(ft) {
        if inode_kind != Some(expected_kind) {
            return Err(KelsonError::InvalidArgument(format!(
                "ext4 directory entry for inode {entry_ino} (file_type {ft}) points to deleted or unlinked inode in dir inode {dir_ino}"
            )));
        }
        Ok(Some(expected_kind))
    } else {
        // Verified special file (FIFO/CHR/BLK/SOCK) whose `i_mode` matches `ft`.
        Ok(None)
    }
}

fn validate_htree_count_limit(
    dir_ino: u32,
    kind: &str,
    block_prefix: &[u8],
    limit_offset: usize,
    tail_limit: usize,
    block_size: usize,
) -> Result<()> {
    if limit_offset + 4 > block_prefix.len() {
        return Err(KelsonError::InvalidArgument(format!(
            "truncated ext4 htree {kind} header in dir inode {dir_ino}"
        )));
    }
    let limit = usize::from(read_u16le(block_prefix, limit_offset));
    let count = usize::from(read_u16le(block_prefix, limit_offset + 2));
    let limit_end = limit
        .checked_mul(8)
        .and_then(|n| limit_offset.checked_add(n))
        .ok_or_else(|| {
            KelsonError::InvalidArgument(format!(
                "ext4 htree {kind} limit overflow ({limit}) in dir inode {dir_ino}"
            ))
        })?;
    let count_end = count
        .checked_mul(8)
        .and_then(|n| limit_offset.checked_add(n))
        .ok_or_else(|| {
            KelsonError::InvalidArgument(format!(
                "ext4 htree {kind} count overflow ({count}) in dir inode {dir_ino}"
            ))
        })?;
    if count == 0 || count > limit || limit_end > tail_limit || count_end > block_size {
        return Err(KelsonError::InvalidArgument(format!(
            "corrupt ext4 htree {kind} count/limit (count={count}, limit={limit}, block_size={block_size}) in dir inode {dir_ino}"
        )));
    }
    Ok(())
}

/// Validates an ext4 htree directory block (`dx_root` at logical block 0, or `dx_node` when a
/// non-first block's first record length equals `block_size`) so `ext4-view 1.0.0`'s
/// `DirBlock::calc_internal_checksum` cannot panic slicing `&block[..limit_offset + count * 8]`
/// before checksum verification.
fn validate_htree_dir_block(
    dir_ino: u32,
    is_first: bool,
    block_prefix: &[u8],
    block_size: usize,
) -> Result<()> {
    if block_prefix.len() < 0x24 || block_size < 1024 {
        return Err(KelsonError::InvalidArgument(format!(
            "truncated ext4 htree block header in dir inode {dir_ino}"
        )));
    }
    let first_rec_len = usize::from(read_u16le(block_prefix, 4));
    let tail_limit = block_size.saturating_sub(8);
    if is_first {
        // A valid `dx_root` starts with `.` (`rec_len == 12`), never a full-block record.
        // Rejecting `first_rec_len == block_size` also prevents a crafted `zero_block == 0`
        // from causing `ext4-view` to re-read block 0 as `DirBlockType::Internal` (`0x08`).
        if first_rec_len == block_size {
            return Err(KelsonError::InvalidArgument(format!(
                "corrupt ext4 htree dx_root first record length {first_rec_len} in dir inode {dir_ino}"
            )));
        }
        validate_htree_count_limit(
            dir_ino,
            "dx_root",
            block_prefix,
            0x20,
            tail_limit,
            block_size,
        )?;
    } else if first_rec_len == block_size {
        validate_htree_count_limit(
            dir_ino,
            "dx_node",
            block_prefix,
            0x08,
            tail_limit,
            block_size,
        )?;
    }
    Ok(())
}

fn record_dir_data_block(visited_data: &mut HashSet<u64>, blk: u64) -> Result<()> {
    if !visited_data.insert(blk) {
        return Err(KelsonError::Storage(format!(
            "ext4 duplicate directory data block {blk}"
        )));
    }
    if visited_data.len() > MAX_DIR_BLOCKS {
        return Err(KelsonError::Storage(format!(
            "ext4 directory data blocks exceed MAX_DIR_BLOCKS ({MAX_DIR_BLOCKS})"
        )));
    }
    Ok(())
}

fn record_dir_meta_block(visited_meta: &mut HashSet<u64>, blk: u64) -> Result<()> {
    if !visited_meta.insert(blk) {
        return Err(KelsonError::Storage(format!(
            "ext4 duplicate directory metadata block {blk}"
        )));
    }
    if visited_meta.len() > MAX_META_BLOCKS {
        return Err(KelsonError::Storage(format!(
            "ext4 directory metadata blocks exceed MAX_META_BLOCKS ({MAX_META_BLOCKS})"
        )));
    }
    Ok(())
}

/// Collects all initialized physical data blocks belonging to a directory inode, enforcing
/// traversal-wide deduplication and block caps via `visited_dir_meta_blocks` and
/// `visited_dir_data_blocks`.
fn collect_inode_blocks<R: RawExt4Read>(
    layout: &Ext4Layout,
    reader: &mut R,
    raw_inode: &[u8],
    visited_dir_meta_blocks: &mut HashSet<u64>,
    visited_dir_data_blocks: &mut HashSet<u64>,
) -> Result<Vec<u64>> {
    collect_inode_blocks_with_meta(
        layout,
        reader,
        raw_inode,
        visited_dir_meta_blocks,
        visited_dir_data_blocks,
    )
    .map(|(blocks, _)| blocks)
}

/// Collects `(data_blocks, meta_blocks)` belonging to a directory inode, where `meta_blocks`
/// contains every external extent-tree index block (`eh_depth >= 1`) and every single-, double-,
/// or triple-indirect metadata block visited for this directory inode.
fn collect_inode_blocks_with_meta<R: RawExt4Read>(
    layout: &Ext4Layout,
    reader: &mut R,
    raw_inode: &[u8],
    visited_dir_meta_blocks: &mut HashSet<u64>,
    visited_dir_data_blocks: &mut HashSet<u64>,
) -> Result<(Vec<u64>, Vec<u64>)> {
    let i_size_lo = read_u32le(raw_inode, 0x04);
    let i_size_hi = read_u32le(raw_inode, 0x6C);
    let size_bytes = (u64::from(i_size_hi) << 32) | u64::from(i_size_lo);
    let total_blocks_u64 = size_bytes.div_ceil(layout.block_size);
    if total_blocks_u64 > MAX_DIR_BLOCKS as u64 {
        return Err(KelsonError::Storage(format!(
            "ext4 directory block count {total_blocks_u64} exceeds MAX_DIR_BLOCKS ({MAX_DIR_BLOCKS})"
        )));
    }
    let total_blocks = total_blocks_u64 as usize;

    let i_flags = read_u32le(raw_inode, 0x20);
    let i_block = &raw_inode[0x28..0x28 + 60];

    let mut blocks = Vec::with_capacity(total_blocks.min(4096));
    let mut meta_blocks = Vec::new();
    if (i_flags & EXT4_EXTENTS_FL) != 0 {
        let mut expected_logical = 0u64;
        collect_extent_blocks(
            layout,
            reader,
            i_block,
            None,
            total_blocks_u64,
            &mut expected_logical,
            visited_dir_meta_blocks,
            visited_dir_data_blocks,
            &mut blocks,
            Some(&mut meta_blocks),
        )?;
    } else {
        collect_indirect_blocks(
            layout,
            reader,
            i_block,
            total_blocks,
            visited_dir_meta_blocks,
            visited_dir_data_blocks,
            &mut blocks,
            Some(&mut meta_blocks),
        )?;
    }
    if blocks.len() != total_blocks {
        return Err(KelsonError::Storage(format!(
            "sparse or mismatched ext4 directory block map ({} != {total_blocks} blocks)",
            blocks.len()
        )));
    }
    Ok((blocks, meta_blocks))
}

#[allow(clippy::too_many_arguments)]
fn collect_extent_blocks<R: RawExt4Read>(
    layout: &Ext4Layout,
    reader: &mut R,
    node: &[u8],
    expected_depth: Option<u16>,
    total_blocks: u64,
    expected_logical: &mut u64,
    visited: &mut HashSet<u64>,
    visited_data: &mut HashSet<u64>,
    out: &mut Vec<u64>,
    mut out_meta: Option<&mut Vec<u64>>,
) -> Result<()> {
    if node.len() < 12 {
        return Err(KelsonError::Storage("corrupt ext4 extent node".to_string()));
    }
    let eh_magic = read_u16le(node, 0);
    if eh_magic != EXT4_EXTENT_MAGIC {
        return Err(KelsonError::Storage(format!(
            "invalid ext4 extent header magic: 0x{eh_magic:04x}"
        )));
    }
    let eh_entries = usize::from(read_u16le(node, 2));
    let eh_depth = read_u16le(node, 6);
    if eh_depth > 5 {
        return Err(KelsonError::Storage(format!(
            "invalid ext4 extent depth: {eh_depth}"
        )));
    }
    if let Some(exp) = expected_depth
        && eh_depth != exp
    {
        return Err(KelsonError::Storage(format!(
            "corrupt ext4 extent child depth {eh_depth} (expected {exp})"
        )));
    }
    let needed = eh_entries
        .checked_add(1)
        .and_then(|n| n.checked_mul(12))
        .ok_or_else(|| KelsonError::Storage("ext4 extent entry count overflow".to_string()))?;
    if node.len() < needed {
        return Err(KelsonError::Storage(
            "truncated ext4 extent node".to_string(),
        ));
    }
    if expected_depth.is_some() && eh_entries == 0 {
        return Err(KelsonError::Storage(
            "empty non-root ext4 directory extent node".to_string(),
        ));
    }

    if eh_depth == 0 {
        for i in 0..eh_entries {
            let e = &node[(i + 1) * 12..(i + 2) * 12];
            let ee_block = u64::from(read_u32le(e, 0));
            let ee_len = read_u16le(e, 4);
            // Valid ext4 forbids zero-length and unwritten (> 32768) extents on directories,
            // whereas `ext4-view` reads bit-15 lengths directly; fail closed to avoid bypass.
            if ee_len == 0 || ee_len > 32_768 {
                return Err(KelsonError::Storage(format!(
                    "invalid or unwritten ext4 directory extent length {ee_len}"
                )));
            }
            if ee_block != *expected_logical {
                return Err(KelsonError::Storage(format!(
                    "non-contiguous or overlapping ext4 directory extent at logical block {ee_block} (expected {})",
                    *expected_logical
                )));
            }
            let next_logical =
                expected_logical
                    .checked_add(u64::from(ee_len))
                    .ok_or_else(|| {
                        KelsonError::Storage(
                            "ext4 directory extent logical block overflow".to_string(),
                        )
                    })?;
            if next_logical > total_blocks {
                return Err(KelsonError::Storage(format!(
                    "ext4 directory extent logical range {ee_block}..{next_logical} exceeds i_size block count {total_blocks}"
                )));
            }
            *expected_logical = next_logical;

            let ee_start_hi = read_u16le(e, 6);
            let ee_start_lo = read_u32le(e, 8);
            let start_block = (u64::from(ee_start_hi) << 32) | u64::from(ee_start_lo);
            for offset in 0..u64::from(ee_len) {
                let blk = start_block.checked_add(offset).ok_or_else(|| {
                    KelsonError::Storage("ext4 extent block number overflow".to_string())
                })?;
                if blk == 0 || blk >= layout.blocks_count {
                    return Err(KelsonError::Storage(format!(
                        "out-of-bounds ext4 directory extent block {blk}"
                    )));
                }
                record_dir_data_block(visited_data, blk)?;
                out.push(blk);
            }
        }
    } else {
        let mut child_buf = vec![0u8; layout.block_size as usize];
        for i in 0..eh_entries {
            let e = &node[(i + 1) * 12..(i + 2) * 12];
            let ei_block = u64::from(read_u32le(e, 0));
            if ei_block != *expected_logical {
                return Err(KelsonError::Storage(format!(
                    "non-contiguous ext4 directory extent index at logical block {ei_block} (expected {})",
                    *expected_logical
                )));
            }
            let ei_leaf_lo = read_u32le(e, 4);
            let ei_leaf_hi = read_u16le(e, 8);
            let child_block = (u64::from(ei_leaf_hi) << 32) | u64::from(ei_leaf_lo);
            if child_block == 0 || child_block >= layout.blocks_count {
                return Err(KelsonError::Storage(format!(
                    "out-of-bounds ext4 directory extent index block {child_block}"
                )));
            }
            if !visited.insert(child_block) {
                return Err(KelsonError::Storage(format!(
                    "ext4 extent index cycle or duplicate block {child_block}"
                )));
            }
            if visited.len() > MAX_META_BLOCKS {
                return Err(KelsonError::Storage(format!(
                    "ext4 extent index blocks exceed MAX_META_BLOCKS ({MAX_META_BLOCKS})"
                )));
            }
            if let Some(meta) = out_meta.as_deref_mut() {
                meta.push(child_block);
            }
            let child_byte = child_block.checked_mul(layout.block_size).ok_or_else(|| {
                KelsonError::Storage("ext4 extent child offset overflow".to_string())
            })?;
            reader.read_exact_at(child_byte, &mut child_buf)?;
            collect_extent_blocks(
                layout,
                reader,
                &child_buf,
                Some(eh_depth - 1),
                total_blocks,
                expected_logical,
                visited,
                visited_data,
                out,
                out_meta.as_deref_mut(),
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn collect_indirect_blocks<R: RawExt4Read>(
    layout: &Ext4Layout,
    reader: &mut R,
    i_block: &[u8],
    limit: usize,
    visited: &mut HashSet<u64>,
    visited_data: &mut HashSet<u64>,
    out: &mut Vec<u64>,
    mut out_meta: Option<&mut Vec<u64>>,
) -> Result<()> {
    // 12 direct block pointers: fail closed on sparse/OOB pointers within `limit` and on any
    // non-zero pointer past `limit`.
    for i in 0..12 {
        let blk = u64::from(read_u32le(i_block, i * 4));
        if out.len() < limit {
            if blk == 0 || blk >= layout.blocks_count {
                return Err(KelsonError::Storage(format!(
                    "invalid or sparse ext4 directory direct block pointer {blk} at slot {i}"
                )));
            }
            record_dir_data_block(visited_data, blk)?;
            out.push(blk);
        } else if blk != 0 {
            return Err(KelsonError::Storage(format!(
                "unexpected non-zero ext4 directory direct block pointer {blk} past i_size at slot {i}"
            )));
        }
    }
    for (offset, depth, label) in [
        (48usize, 1u8, "single"),
        (52usize, 2u8, "double"),
        (56usize, 3u8, "triple"),
    ] {
        let root_blk = u64::from(read_u32le(i_block, offset));
        if out.len() < limit {
            if root_blk == 0 || root_blk >= layout.blocks_count {
                return Err(KelsonError::Storage(format!(
                    "invalid or sparse ext4 directory {label}-indirect block pointer {root_blk}"
                )));
            }
            walk_indirect_level(
                layout,
                reader,
                root_blk,
                depth,
                limit,
                visited,
                visited_data,
                out,
                out_meta.as_deref_mut(),
            )?;
        } else if root_blk != 0 {
            return Err(KelsonError::Storage(format!(
                "unexpected non-zero ext4 directory {label}-indirect block pointer {root_blk} past i_size"
            )));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn walk_indirect_level<R: RawExt4Read>(
    layout: &Ext4Layout,
    reader: &mut R,
    block_idx: u64,
    depth: u8,
    limit: usize,
    visited: &mut HashSet<u64>,
    visited_data: &mut HashSet<u64>,
    out: &mut Vec<u64>,
    mut out_meta: Option<&mut Vec<u64>>,
) -> Result<()> {
    if block_idx == 0 || block_idx >= layout.blocks_count {
        return Err(KelsonError::Storage(format!(
            "invalid or out-of-bounds ext4 directory indirect block {block_idx}"
        )));
    }
    if !visited.insert(block_idx) {
        return Err(KelsonError::Storage(format!(
            "ext4 indirect block cycle or duplicate block {block_idx}"
        )));
    }
    if visited.len() > MAX_META_BLOCKS {
        return Err(KelsonError::Storage(format!(
            "ext4 indirect metadata blocks exceed MAX_META_BLOCKS ({MAX_META_BLOCKS})"
        )));
    }
    if let Some(meta) = out_meta.as_deref_mut() {
        meta.push(block_idx);
    }
    let byte_off = block_idx
        .checked_mul(layout.block_size)
        .ok_or_else(|| KelsonError::Storage("ext4 indirect block offset overflow".to_string()))?;
    let mut buf = vec![0u8; layout.block_size as usize];
    reader.read_exact_at(byte_off, &mut buf)?;
    for (slot_idx, &chunk) in buf.as_chunks::<4>().0.iter().enumerate() {
        let ptr = u64::from(u32::from_le_bytes(chunk));
        if out.len() < limit {
            if ptr == 0 || ptr >= layout.blocks_count {
                return Err(KelsonError::Storage(format!(
                    "invalid or sparse ext4 directory indirect pointer {ptr} at depth {depth} slot {slot_idx}"
                )));
            }
            if depth == 1 {
                record_dir_data_block(visited_data, ptr)?;
                out.push(ptr);
            } else {
                walk_indirect_level(
                    layout,
                    reader,
                    ptr,
                    depth - 1,
                    limit,
                    visited,
                    visited_data,
                    out,
                    out_meta.as_deref_mut(),
                )?;
            }
        } else if ptr != 0 {
            return Err(KelsonError::Storage(format!(
                "unexpected non-zero ext4 directory indirect pointer {ptr} past i_size at depth {depth} slot {slot_idx}"
            )));
        }
    }
    Ok(())
}

fn clamped_block_range(
    layout: &Ext4Layout,
    start_block: u64,
    num_blocks: u64,
) -> Option<(u64, u64)> {
    if num_blocks == 0 || start_block >= layout.blocks_count {
        return None;
    }
    let clamped = num_blocks.min(layout.blocks_count - start_block);
    if clamped == 0 {
        return None;
    }
    Some((start_block, start_block + clamped - 1))
}

/// Streams inclusive physical ext4 block ranges `(first_block, last_block)` covering all
/// physical data blocks (and extent/indirect metadata blocks) of a live inode without allocating a
/// per-block `Vec`. Stops early when `on_range` returns `true`.
///
/// Enforces traversal-wide metadata-block deduplication and the `MAX_META_BLOCKS` ceiling via
/// `visited_meta` across all inodes scanned on the same volume side.
fn visit_inode_data_block_ranges<R, F>(
    layout: &Ext4Layout,
    reader: &mut R,
    raw_inode: &[u8],
    visited_meta: &mut HashSet<u64>,
    on_range: &mut F,
) -> Result<bool>
where
    R: RawExt4Read,
    F: FnMut(u64, u64) -> bool,
{
    if raw_inode.len() < 128 {
        return Ok(false);
    }
    let i_dtime = read_u32le(raw_inode, 0x14);
    let i_links_count = read_u16le(raw_inode, 0x1A);
    if i_links_count == 0 || i_dtime != 0 {
        return Ok(false);
    }
    let i_mode = read_u16le(raw_inode, 0x00);
    let ft = i_mode & S_IFMT;
    let i_size_lo = read_u32le(raw_inode, 0x04);
    let i_size_hi = if ft == S_IFREG {
        read_u32le(raw_inode, 0x6C)
    } else {
        0
    };
    let size_bytes = (u64::from(i_size_hi) << 32) | u64::from(i_size_lo);
    if size_bytes == 0 {
        return Ok(false);
    }
    // Fast symlinks <= 59 bytes are stored inline in `i_block` (not block pointers);
    // 60-byte symlinks are stored in external data blocks (matching Linux `ext4_inode_is_fast_symlink`
    // and `ext4-view` `MAX_INLINE_SYMLINK_LEN = 59`).
    if ft == S_IFLNK && size_bytes <= 59 {
        return Ok(false);
    }
    if ft != S_IFREG && ft != S_IFDIR && ft != S_IFLNK {
        return Ok(false);
    }

    let i_flags = read_u32le(raw_inode, 0x20);
    let i_block = &raw_inode[0x28..0x28 + 60];

    if (i_flags & EXT4_EXTENTS_FL) != 0 {
        visit_extent_block_ranges(layout, reader, i_block, None, visited_meta, on_range)
    } else {
        for i in 0..12 {
            let blk = u64::from(read_u32le(i_block, i * 4));
            if blk != 0
                && let Some((f, l)) = clamped_block_range(layout, blk, 1)
                && on_range(f, l)
            {
                return Ok(true);
            }
        }
        for (idx, depth) in [(48usize, 1u8), (52, 2), (56, 3)] {
            let root_blk = u64::from(read_u32le(i_block, idx));
            if root_blk != 0
                && visit_indirect_block_ranges(
                    layout,
                    reader,
                    root_blk,
                    depth,
                    visited_meta,
                    on_range,
                )?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn visit_extent_block_ranges<R, F>(
    layout: &Ext4Layout,
    reader: &mut R,
    node: &[u8],
    expected_depth: Option<u16>,
    visited: &mut HashSet<u64>,
    on_range: &mut F,
) -> Result<bool>
where
    R: RawExt4Read,
    F: FnMut(u64, u64) -> bool,
{
    if node.len() < 12 {
        return Err(KelsonError::Storage("corrupt ext4 extent node".to_string()));
    }
    if read_u16le(node, 0) != EXT4_EXTENT_MAGIC {
        return Ok(false);
    }
    let eh_entries = usize::from(read_u16le(node, 2));
    let eh_depth = read_u16le(node, 6);
    if eh_depth > 5 {
        return Err(KelsonError::Storage(format!(
            "invalid ext4 extent depth: {eh_depth}"
        )));
    }
    if let Some(exp) = expected_depth
        && eh_depth != exp
    {
        return Err(KelsonError::Storage(format!(
            "corrupt ext4 extent child depth {eh_depth} (expected {exp})"
        )));
    }
    let needed = eh_entries
        .checked_add(1)
        .and_then(|n| n.checked_mul(12))
        .ok_or_else(|| KelsonError::Storage("ext4 extent entry count overflow".to_string()))?;
    if node.len() < needed {
        return Err(KelsonError::Storage(
            "truncated ext4 extent node".to_string(),
        ));
    }

    if eh_depth == 0 {
        for i in 0..eh_entries {
            let e = &node[(i + 1) * 12..(i + 2) * 12];
            let raw_len = read_u16le(e, 4);
            let len = if raw_len > 32_768 {
                u64::from(raw_len - 32_768)
            } else {
                u64::from(raw_len)
            };
            if len == 0 {
                continue;
            }
            let ee_start_hi = read_u16le(e, 6);
            let ee_start_lo = read_u32le(e, 8);
            let start_block = (u64::from(ee_start_hi) << 32) | u64::from(ee_start_lo);
            if let Some((f, l)) = clamped_block_range(layout, start_block, len)
                && on_range(f, l)
            {
                return Ok(true);
            }
        }
    } else {
        let mut child_buf = vec![0u8; layout.block_size as usize];
        for i in 0..eh_entries {
            let e = &node[(i + 1) * 12..(i + 2) * 12];
            let ei_leaf_lo = read_u32le(e, 4);
            let ei_leaf_hi = read_u16le(e, 8);
            let child_block = (u64::from(ei_leaf_hi) << 32) | u64::from(ei_leaf_lo);
            if child_block == 0 || child_block >= layout.blocks_count {
                continue;
            }
            if !visited.insert(child_block) {
                return Err(KelsonError::Storage(format!(
                    "ext4 extent index cycle or duplicate block {child_block}"
                )));
            }
            if visited.len() > MAX_META_BLOCKS {
                return Err(KelsonError::Storage(format!(
                    "ext4 extent index blocks exceed MAX_META_BLOCKS ({MAX_META_BLOCKS})"
                )));
            }
            if on_range(child_block, child_block) {
                return Ok(true);
            }
            let child_byte = child_block.checked_mul(layout.block_size).ok_or_else(|| {
                KelsonError::Storage("ext4 extent child offset overflow".to_string())
            })?;
            reader.read_exact_at(child_byte, &mut child_buf)?;
            if visit_extent_block_ranges(
                layout,
                reader,
                &child_buf,
                Some(eh_depth - 1),
                visited,
                on_range,
            )? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn visit_indirect_block_ranges<R, F>(
    layout: &Ext4Layout,
    reader: &mut R,
    block_idx: u64,
    depth: u8,
    visited: &mut HashSet<u64>,
    on_range: &mut F,
) -> Result<bool>
where
    R: RawExt4Read,
    F: FnMut(u64, u64) -> bool,
{
    if block_idx == 0 || block_idx >= layout.blocks_count {
        return Ok(false);
    }
    if !visited.insert(block_idx) {
        return Err(KelsonError::Storage(format!(
            "ext4 indirect block cycle or duplicate block {block_idx}"
        )));
    }
    if visited.len() > MAX_META_BLOCKS {
        return Err(KelsonError::Storage(format!(
            "ext4 indirect metadata blocks exceed MAX_META_BLOCKS ({MAX_META_BLOCKS})"
        )));
    }
    if on_range(block_idx, block_idx) {
        return Ok(true);
    }
    let byte_off = block_idx
        .checked_mul(layout.block_size)
        .ok_or_else(|| KelsonError::Storage("ext4 indirect block offset overflow".to_string()))?;
    let mut buf = vec![0u8; layout.block_size as usize];
    reader.read_exact_at(byte_off, &mut buf)?;
    for &chunk in buf.as_chunks::<4>().0 {
        let ptr = u64::from(u32::from_le_bytes(chunk));
        if ptr == 0 || ptr >= layout.blocks_count {
            continue;
        }
        if depth == 1 {
            if on_range(ptr, ptr) {
                return Ok(true);
            }
        } else if visit_indirect_block_ranges(layout, reader, ptr, depth - 1, visited, on_range)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn push_block_chunks(blk: u64, block_size: u64, dir_chunks: &mut Vec<u32>) -> Result<()> {
    let chunk_size_u64 = TIERED_CHUNK_SIZE as u64;
    let byte_off = blk.checked_mul(block_size).ok_or_else(|| {
        KelsonError::Storage("ext4 directory block byte offset overflow".to_string())
    })?;
    let byte_end = byte_off.checked_add(block_size).ok_or_else(|| {
        KelsonError::Storage("ext4 directory block end offset overflow".to_string())
    })?;
    let first_chunk = u32::try_from(byte_off / chunk_size_u64).map_err(|_| {
        KelsonError::Storage("ext4 directory block chunk index overflow".to_string())
    })?;
    let last_chunk = u32::try_from((byte_end - 1) / chunk_size_u64).map_err(|_| {
        KelsonError::Storage("ext4 directory block chunk index overflow".to_string())
    })?;
    if first_chunk > last_chunk {
        return Err(KelsonError::Storage(
            "invalid ext4 directory block chunk range".to_string(),
        ));
    }
    for c in first_chunk..=last_chunk {
        dir_chunks.push(c);
    }
    Ok(())
}

struct RawDirScan {
    children: Vec<DirChildEntry>,
    dir_chunks: Vec<u32>,
    data_blocks: Vec<u64>,
    meta_blocks: Vec<u64>,
}

/// Reads all real directory entries (`ext4_dir_entry_2`) of directory inode `dir_ino` by reading
/// ONLY that directory's inode, directory metadata blocks (extent-index / indirect), and directory
/// data blocks (supports linear, htree, and csum dirs).
/// Also returns the sorted deduplicated 64 KiB chunk indices containing both the directory's
/// metadata blocks and its data blocks.
///
/// Enforces traversal-wide physical block deduplication (`visited_dir_meta_blocks` /
/// `visited_dir_data_blocks`), decrements `remaining_raw_records` for every raw directory slot
/// scanned (including `entry_ino == 0` deleted/dummy slots), and decrements `remaining_entries`
/// for every parsed non-`.`/non-`..`/non-`lost+found` entry.
fn read_raw_dir_children<R: RawExt4Read>(
    layout: &Ext4Layout,
    reader: &mut R,
    dir_ino: u32,
    visited_dir_meta_blocks: &mut HashSet<u64>,
    visited_dir_data_blocks: &mut HashSet<u64>,
    remaining_entries: &mut usize,
    remaining_raw_records: &mut usize,
) -> Result<Option<RawDirScan>> {
    let raw = layout.read_raw_inode(reader, dir_ino)?;
    if !raw_inode_is_live_dir(&raw) {
        return Ok(None);
    }

    let has_htree = (read_u32le(&raw, 0x20) & EXT4_INDEX_FL) != 0;
    let (blocks, meta_blocks) = collect_inode_blocks_with_meta(
        layout,
        reader,
        &raw,
        visited_dir_meta_blocks,
        visited_dir_data_blocks,
    )?;
    let block_size = layout.block_size as usize;
    let mut block_buf = vec![0u8; block_size];
    let mut raw_children: Vec<(Vec<u8>, u32, u8)> = Vec::new();
    let mut dir_chunks = Vec::with_capacity(blocks.len().saturating_add(meta_blocks.len()));
    let mut seen_names: HashSet<Vec<u8>> = HashSet::new();
    let mut seen_dot = false;
    let mut seen_dotdot = false;
    let mut seen_root_lost_found = false;

    for &meta_blk in &meta_blocks {
        push_block_chunks(meta_blk, layout.block_size, &mut dir_chunks)?;
    }

    for (block_idx, &blk) in blocks.iter().enumerate() {
        if blk == 0 {
            return Err(KelsonError::Storage(format!(
                "sparse zero block in ext4 dir inode {dir_ino}"
            )));
        }
        push_block_chunks(blk, layout.block_size, &mut dir_chunks)?;
        let byte_off = blk.checked_mul(layout.block_size).ok_or_else(|| {
            KelsonError::Storage("ext4 directory block byte offset overflow".to_string())
        })?;
        reader.read_exact_at(byte_off, &mut block_buf)?;
        if layout.has_metadata_csum && has_htree {
            validate_htree_dir_block(dir_ino, block_idx == 0, &block_buf, block_size)?;
        }
        let mut off = 0usize;
        while off + 8 <= block_size {
            if *remaining_raw_records == 0 {
                return Err(KelsonError::InvalidArgument(format!(
                    "ext4 directory cache exceeds raw record budget at dir inode {dir_ino}"
                )));
            }
            *remaining_raw_records -= 1;

            let entry_ino = read_u32le(&block_buf, off);
            let raw_rec_len = read_u16le(&block_buf, off + 4);
            let rec_len = if raw_rec_len == 0xFFFF {
                65_536usize
            } else {
                usize::from(raw_rec_len)
            };
            if rec_len < 8 || rec_len > block_size - off {
                return Err(KelsonError::InvalidArgument(format!(
                    "corrupt ext4 directory record length {rec_len} at offset {off} in dir inode {dir_ino}"
                )));
            }
            if entry_ino != 0 {
                let name_len = usize::from(block_buf[off + 6]);
                let ft = block_buf[off + 7];
                if name_len == 0 || 8 + name_len > rec_len {
                    return Err(KelsonError::InvalidArgument(format!(
                        "corrupt ext4 directory entry name length {name_len} (rec_len {rec_len}) at offset {off} in dir inode {dir_ino}"
                    )));
                }
                let name_bytes = &block_buf[off + 8..off + 8 + name_len];
                if name_bytes.contains(&b'/') || name_bytes.contains(&0) {
                    return Err(KelsonError::InvalidArgument(format!(
                        "corrupt ext4 directory entry name containing '/' or NUL at offset {off} in dir inode {dir_ino}"
                    )));
                }
                if ft > 7 {
                    return Err(KelsonError::InvalidArgument(format!(
                        "corrupt ext4 directory entry file_type {ft} at offset {off} in dir inode {dir_ino}"
                    )));
                }
                if name_bytes == b"." {
                    if seen_dot {
                        return Err(KelsonError::InvalidArgument(format!(
                            "ext4 duplicate directory entry name \".\" in dir inode {dir_ino}"
                        )));
                    }
                    seen_dot = true;
                } else if name_bytes == b".." {
                    if seen_dotdot {
                        return Err(KelsonError::InvalidArgument(format!(
                            "ext4 duplicate directory entry name \"..\" in dir inode {dir_ino}"
                        )));
                    }
                    seen_dotdot = true;
                } else if dir_ino == EXT4_ROOT_INO && name_bytes == b"lost+found" {
                    if seen_root_lost_found {
                        return Err(KelsonError::InvalidArgument(format!(
                            "ext4 duplicate directory entry name \"lost+found\" in dir inode {dir_ino}"
                        )));
                    }
                    seen_root_lost_found = true;
                } else {
                    if *remaining_entries == 0 {
                        return Err(KelsonError::InvalidArgument(format!(
                            "ext4 directory cache exceeds entry budget at dir inode {dir_ino}"
                        )));
                    }
                    *remaining_entries -= 1;

                    let name_vec = name_bytes.to_vec();
                    if !seen_names.insert(name_vec.clone()) {
                        return Err(KelsonError::InvalidArgument(format!(
                            "ext4 duplicate directory entry name in dir inode {dir_ino} (inode {entry_ino})"
                        )));
                    }
                    raw_children.push((name_vec, entry_ino, ft));
                }
            }
            off += rec_len;
        }
        if off != block_size {
            return Err(KelsonError::InvalidArgument(format!(
                "corrupt ext4 directory block trailing bytes at offset {off}/{block_size} in dir inode {dir_ino}"
            )));
        }
    }

    // Batch-read unique child inodes in ascending inode order so chunk hot-cursor stays sequential
    // while verifying every entry's `ft` against target inode `i_mode` (never trusting `ft` blindly).
    let mut unique_inos: Vec<u32> = raw_children.iter().map(|(_, ino, _)| *ino).collect();
    unique_inos.sort_unstable();
    unique_inos.dedup();
    let mut inode_meta: HashMap<u32, (u16, Option<ZeroVmKind>)> =
        HashMap::with_capacity(unique_inos.len());
    for ino in unique_inos {
        let child_raw = layout.read_raw_inode(reader, ino)?;
        if child_raw.len() < 128 {
            return Err(KelsonError::Storage(format!(
                "truncated ext4 child inode {ino} in dir inode {dir_ino}"
            )));
        }
        let i_mode = read_u16le(&child_raw, 0x00);
        let inode_kind = raw_inode_kind(&child_raw);
        inode_meta.insert(ino, (i_mode, inode_kind));
    }

    let mut children = Vec::with_capacity(raw_children.len());
    for (name_bytes, entry_ino, ft) in raw_children {
        let (i_mode, inode_kind) = inode_meta[&entry_ino];
        let kind =
            resolve_dir_entry_kind_against_inode(dir_ino, entry_ino, ft, i_mode, inode_kind)?;
        if let Some(kind) = kind {
            let name = std::str::from_utf8(&name_bytes)
                .map_err(|_| {
                    KelsonError::InvalidArgument(format!(
                        "non-UTF-8 ext4 filename rejected in dir inode {dir_ino}: {:?}",
                        String::from_utf8_lossy(&name_bytes)
                    ))
                })?
                .to_string();
            children.push(DirChildEntry {
                name,
                ino: entry_ino,
                kind,
            });
        }
    }

    dir_chunks.sort_unstable();
    dir_chunks.dedup();
    Ok(Some(RawDirScan {
        children,
        dir_chunks,
        data_blocks: blocks,
        meta_blocks,
    }))
}

fn build_inode_path_cache<R: RawExt4Read>(
    layout: &Ext4Layout,
    reader: &mut R,
    max_entries: usize,
) -> Result<InodePathCache> {
    let mut cache = InodePathCache::default();
    let mut queue: VecDeque<(u32, usize)> = VecDeque::new();
    let mut visited: HashSet<u32> = HashSet::new();
    let mut visited_dir_meta_blocks: HashSet<u64> = HashSet::new();
    let mut visited_dir_data_blocks: HashSet<u64> = HashSet::new();
    let mut remaining_entries = max_entries;
    let mut remaining_raw_records = raw_dir_record_budget(max_entries);

    queue.push_back((EXT4_ROOT_INO, 0));
    visited.insert(EXT4_ROOT_INO);

    while let Some((dir_ino, depth)) = queue.pop_front() {
        if depth > MAX_DIR_DEPTH {
            return Err(KelsonError::InvalidArgument(format!(
                "ext4 directory depth exceeds {MAX_DIR_DEPTH}"
            )));
        }
        if let Some(scan) = read_raw_dir_children(
            layout,
            reader,
            dir_ino,
            &mut visited_dir_meta_blocks,
            &mut visited_dir_data_blocks,
            &mut remaining_entries,
            &mut remaining_raw_records,
        )? {
            for child in &scan.children {
                if child.kind == ZeroVmKind::Dir {
                    if !visited.insert(child.ino) {
                        return Err(KelsonError::InvalidArgument(format!(
                            "ext4 directory inode cycle or duplicate directory detected at inode {}",
                            child.ino
                        )));
                    }
                    queue.push_back((child.ino, depth + 1));
                }
            }
            cache.dir_children.insert(dir_ino, scan.children);
            cache.dir_chunks.insert(dir_ino, scan.dir_chunks);
            cache.dir_data_blocks.insert(dir_ino, scan.data_blocks);
            cache.dir_meta_blocks.insert(dir_ino, scan.meta_blocks);
        }
    }

    cache.rebuild_indexes(max_entries)?;
    Ok(cache)
}

/// Fetches a chunk's raw bytes from `(map, store)`, returning a shared static all-zero chunk if
/// absent from the sparse map.
fn fetch_chunk_or_zero(
    map: &SparseChunkMap,
    store: &dyn ChunkReadProvider,
    chunk_idx: u32,
    zero_buf: &Arc<[u8; TIERED_CHUNK_SIZE]>,
) -> Result<Arc<[u8; TIERED_CHUNK_SIZE]>> {
    match map.chunks.get(&chunk_idx) {
        Some(hash) => store.read_chunk(chunk_idx, hash),
        None => Ok(Arc::clone(zero_buf)),
    }
}

/// Computes the exact file/symlink changes between two sparse 64 KiB chunk-backed ext4 volumes
/// in `O(changed chunks)` without scanning unchanged regular file data or forking `ext4-view`.
///
/// Algorithm:
/// 1. Diff `base_map.chunks` vs `head_map.chunks` -> `changed_chunks`. If empty -> return in <0.1 ms.
/// 2. Parse ext4 superblock + Block Group Descriptors (supporting both 32-byte and 64-byte `desc_size`).
/// 3. Intersect `changed_chunks` with each group's inode-table byte range and diff raw `s_inode_size`
///    inodes -> exact `changed_inos` (+ `changed_dir_inos`). If geometry differs or `changed_inos`
///    is empty while `changed_chunks` is non-empty, safely fall back to full tree diff.
/// 4. Resolve `changed_inos -> paths` via incremental update on `base_path_cache` (or cold scan of
///    directory `ext4_dir_entry_2` blocks ONLY — never reading unchanged regular file payloads!).
/// 5. Emit sorted [`ChangedFile`] entries (Added / Modified / Deleted).
pub fn diff_chunk_volumes(
    base_map: &Arc<SparseChunkMap>,
    base_store: &Arc<dyn ChunkReadProvider>,
    head_map: &Arc<SparseChunkMap>,
    head_store: &Arc<dyn ChunkReadProvider>,
    base_path_cache: Option<&InodePathCache>,
) -> Result<FastDiffResult> {
    diff_chunk_volumes_with_budget(
        base_map,
        base_store,
        head_map,
        head_store,
        base_path_cache,
        MAX_CACHE_ENTRIES,
    )
}

fn diff_chunk_volumes_with_budget(
    base_map: &Arc<SparseChunkMap>,
    base_store: &Arc<dyn ChunkReadProvider>,
    head_map: &Arc<SparseChunkMap>,
    head_store: &Arc<dyn ChunkReadProvider>,
    base_path_cache: Option<&InodePathCache>,
    max_entries: usize,
) -> Result<FastDiffResult> {
    // Step 1: O(populated chunks) BTreeMap merge-join.
    let changed_chunks = base_map.diff_chunks(head_map);
    if changed_chunks.is_empty() {
        return Ok(FastDiffResult {
            changed_chunks: 0,
            changed_inodes: 0,
            used_fallback_full_scan: false,
            changes: Vec::new(),
            updated_head_cache: base_path_cache.cloned(),
        });
    }

    // Step 2: Parse superblock + Block Group Descriptors on both sides.
    let mut base_reader = ChunkMapExt4Reader::new(Arc::clone(base_map), Arc::clone(base_store));
    let mut head_reader = ChunkMapExt4Reader::new(Arc::clone(head_map), Arc::clone(head_store));
    let base_layout = Ext4Layout::read(&mut base_reader)?;
    let head_layout = Ext4Layout::read(&mut head_reader)?;

    if !base_layout.same_geometry(&head_layout) {
        return fallback_full_tree_diff(
            base_map,
            base_store,
            head_map,
            head_store,
            changed_chunks.len(),
        );
    }

    // Step 3: Intersect `changed_chunks` with inode-table chunk ranges & diff raw inodes.
    let inode_size = usize::from(base_layout.inode_size);
    let inode_size_u64 = u64::from(base_layout.inode_size);
    let chunk_size_u64 = TIERED_CHUNK_SIZE as u64;
    let zero_chunk = Arc::new([0u8; TIERED_CHUNK_SIZE]);

    let mut changed_inos: BTreeSet<u32> = BTreeSet::new();
    let mut changed_dir_inos: BTreeSet<u32> = BTreeSet::new();
    type ChunkPair = (Arc<[u8; TIERED_CHUNK_SIZE]>, Arc<[u8; TIERED_CHUNK_SIZE]>);
    let mut step3_chunks: HashMap<u32, ChunkPair> = HashMap::new();
    let mut fully_itable_chunks: HashSet<u32> = HashSet::new();

    for g in 0..base_layout.num_block_groups {
        let Some((table_start, table_end)) = base_layout.inode_table_byte_range(g) else {
            continue;
        };
        if table_start >= table_end {
            continue;
        }
        let first_chunk = u32::try_from(table_start / chunk_size_u64).map_err(|_| {
            KelsonError::Storage("ext4 inode table chunk index overflow".to_string())
        })?;
        let last_chunk = u32::try_from((table_end - 1) / chunk_size_u64).map_err(|_| {
            KelsonError::Storage("ext4 inode table chunk index overflow".to_string())
        })?;
        if first_chunk > last_chunk {
            return Err(KelsonError::Storage(
                "invalid ext4 inode table chunk range".to_string(),
            ));
        }

        for &chunk_idx in changed_chunks.range(first_chunk..=last_chunk) {
            let chunk_byte_start = u64::from(chunk_idx)
                .checked_mul(chunk_size_u64)
                .ok_or_else(|| KelsonError::Storage("chunk byte start overflow".to_string()))?;
            let chunk_byte_end = chunk_byte_start
                .checked_add(chunk_size_u64)
                .ok_or_else(|| KelsonError::Storage("chunk byte end overflow".to_string()))?;
            let seg_start = table_start.max(chunk_byte_start);
            let seg_end = table_end.min(chunk_byte_end);
            if seg_start >= seg_end {
                continue;
            }
            if seg_start == chunk_byte_start && seg_end == chunk_byte_end {
                fully_itable_chunks.insert(chunk_idx);
            }

            let (base_chunk, head_chunk) = match step3_chunks.entry(chunk_idx) {
                std::collections::hash_map::Entry::Occupied(e) => {
                    let (b, h) = e.get();
                    (Arc::clone(b), Arc::clone(h))
                }
                std::collections::hash_map::Entry::Vacant(e) => {
                    let b =
                        fetch_chunk_or_zero(base_map, base_store.as_ref(), chunk_idx, &zero_chunk)?;
                    let h =
                        fetch_chunk_or_zero(head_map, head_store.as_ref(), chunk_idx, &zero_chunk)?;
                    e.insert((Arc::clone(&b), Arc::clone(&h)));
                    (b, h)
                }
            };

            let first_local = (seg_start - table_start) / inode_size_u64;
            let last_local = ((seg_end - table_start).div_ceil(inode_size_u64))
                .min(u64::from(base_layout.inodes_per_group));

            for local in first_local..last_local {
                let Ok(local_u32) = u32::try_from(local) else {
                    break;
                };
                let Some(ino) = g
                    .checked_mul(base_layout.inodes_per_group)
                    .and_then(|v| v.checked_add(local_u32))
                    .and_then(|v| v.checked_add(1))
                else {
                    break;
                };
                if ino > base_layout.inodes_count {
                    break;
                }
                let Some(inode_abs) = local
                    .checked_mul(inode_size_u64)
                    .and_then(|off| table_start.checked_add(off))
                else {
                    break;
                };
                let Some(inode_end) = inode_abs.checked_add(inode_size_u64) else {
                    break;
                };
                if inode_abs < chunk_byte_start || inode_end > chunk_byte_end {
                    // Rare unaligned inode straddling chunk boundary: read via reader.
                    let base_raw = base_layout.read_raw_inode(&mut base_reader, ino)?;
                    let head_raw = head_layout.read_raw_inode(&mut head_reader, ino)?;
                    if base_raw != head_raw {
                        changed_inos.insert(ino);
                        if raw_inode_is_live_dir(&base_raw) || raw_inode_is_live_dir(&head_raw) {
                            changed_dir_inos.insert(ino);
                        }
                    }
                    continue;
                }
                let off = (inode_abs - chunk_byte_start) as usize;
                let base_raw = &base_chunk[off..off + inode_size];
                let head_raw = &head_chunk[off..off + inode_size];
                if base_raw != head_raw {
                    changed_inos.insert(ino);
                    if raw_inode_is_live_dir(base_raw) || raw_inode_is_live_dir(head_raw) {
                        changed_dir_inos.insert(ino);
                    }
                }
            }
        }
    }

    // Edge case: chunks changed, yet zero inodes differed (e.g. raw data poke or superblock-only
    // update). Safely fall back to full tree diff so we never miss a change.
    if changed_inos.is_empty() {
        return fallback_full_tree_diff(
            base_map,
            base_store,
            head_map,
            head_store,
            changed_chunks.len(),
        );
    }

    // Step 4: Resolve `changed_inos -> paths` using cached directory graph or directory-blocks-only scan.
    let owned_base_cache: Option<InodePathCache>;
    let base_cache: &InodePathCache = match base_path_cache {
        Some(c) if c.has_complete_dir_chunks() => c,
        _ => {
            owned_base_cache = Some(build_inode_path_cache(
                &base_layout,
                &mut base_reader,
                max_entries,
            )?);
            owned_base_cache.as_ref().unwrap()
        }
    };

    // Any directory whose data or metadata (extent-index / indirect) block chunk changed must also
    // be refreshed even if its own raw inode bytes stayed identical (e.g. same-second `debugfs`,
    // coarse-clock file add/rm/rename, or block relocation through an extent-index/indirect block).
    for (&dir_ino, chunks) in &base_cache.dir_chunks {
        if chunks.iter().any(|c| changed_chunks.contains(c)) {
            changed_dir_inos.insert(dir_ino);
        }
    }

    // Incrementally update `head_cache` by reading ONLY modified/new directory inodes in `head`.
    let mut head_cache = base_cache.clone();
    let mut dir_queue: VecDeque<u32> = changed_dir_inos.iter().copied().collect();
    let mut refreshed_dirs: HashSet<u32> = changed_dir_inos.iter().copied().collect();
    let mut head_visited_dir_meta_blocks: HashSet<u64> = HashSet::new();
    let mut head_visited_dir_data_blocks: HashSet<u64> = HashSet::new();
    for (&dir_ino, data_blocks) in &base_cache.dir_data_blocks {
        if changed_dir_inos.contains(&dir_ino) || !base_cache.dir_children.contains_key(&dir_ino) {
            continue;
        }
        for &blk in data_blocks {
            record_dir_data_block(&mut head_visited_dir_data_blocks, blk)?;
        }
        if let Some(meta_blocks) = base_cache.dir_meta_blocks.get(&dir_ino) {
            for &blk in meta_blocks {
                record_dir_meta_block(&mut head_visited_dir_meta_blocks, blk)?;
            }
        }
    }
    let mut remaining_entries = max_entries;
    let mut remaining_raw_records = raw_dir_record_budget(max_entries);

    while let Some(dir_ino) = dir_queue.pop_front() {
        match read_raw_dir_children(
            &head_layout,
            &mut head_reader,
            dir_ino,
            &mut head_visited_dir_meta_blocks,
            &mut head_visited_dir_data_blocks,
            &mut remaining_entries,
            &mut remaining_raw_records,
        )? {
            Some(scan) => {
                for child in &scan.children {
                    if child.kind == ZeroVmKind::Dir
                        && !head_cache.dir_children.contains_key(&child.ino)
                        && refreshed_dirs.insert(child.ino)
                    {
                        dir_queue.push_back(child.ino);
                    }
                }
                head_cache.dir_children.insert(dir_ino, scan.children);
                head_cache.dir_chunks.insert(dir_ino, scan.dir_chunks);
                head_cache.dir_data_blocks.insert(dir_ino, scan.data_blocks);
                head_cache.dir_meta_blocks.insert(dir_ino, scan.meta_blocks);
            }
            None => {
                head_cache.dir_children.remove(&dir_ino);
                head_cache.dir_chunks.remove(&dir_ino);
                head_cache.dir_data_blocks.remove(&dir_ino);
                head_cache.dir_meta_blocks.remove(&dir_ino);
            }
        }
    }
    let mut reachable_dirs = head_cache.rebuild_indexes_without_pruning(max_entries)?;

    // Treat `s_journal_inum` as an internal JBD2 journal ONLY when `EXT4_FEATURE_COMPAT_HAS_JOURNAL`
    // is set, `journal_ino` is valid and non-root, and it is NOT linked in `base_cache`/`head_cache`
    // (nor a live directory).
    let unlinked_journal_ino = if head_layout.has_journal
        && head_layout.journal_ino != 0
        && head_layout.journal_ino <= head_layout.inodes_count
        && head_layout.journal_ino != EXT4_ROOT_INO
        && !base_cache
            .ino_to_paths
            .contains_key(&head_layout.journal_ino)
        && !head_cache
            .ino_to_paths
            .contains_key(&head_layout.journal_ino)
        && !base_cache
            .dir_children
            .contains_key(&head_layout.journal_ino)
        && !reachable_dirs.contains(&head_layout.journal_ino)
        && !changed_dir_inos.contains(&head_layout.journal_ino)
    {
        Some(head_layout.journal_ino)
    } else {
        None
    };
    if let Some(j_ino) = unlinked_journal_ino {
        changed_inos.remove(&j_ino);
    }

    // Compute exact changed ext4 blocks inside non-pure-inode-table changed chunks, then subtract
    // all blocks accounted for by metadata, changed dirs, and changed inodes. Any remaining block
    // indicates a coarse-clock same-size in-place file write (even inside the same 64 KiB chunk as
    // another modified file!).
    let block_size = base_layout.block_size;
    let block_size_usize = block_size as usize;
    let mut unexplained_blocks: BTreeSet<u64> = BTreeSet::new();
    for &chunk_idx in &changed_chunks {
        if fully_itable_chunks.contains(&chunk_idx) {
            continue;
        }
        let chunk_byte_start = u64::from(chunk_idx) * chunk_size_u64;
        let (base_chunk, head_chunk) = match step3_chunks.get(&chunk_idx) {
            Some((b, h)) => (Arc::clone(b), Arc::clone(h)),
            None => (
                fetch_chunk_or_zero(base_map, base_store.as_ref(), chunk_idx, &zero_chunk)?,
                fetch_chunk_or_zero(head_map, head_store.as_ref(), chunk_idx, &zero_chunk)?,
            ),
        };
        let mut off = 0usize;
        while off + block_size_usize <= TIERED_CHUNK_SIZE {
            let blk = (chunk_byte_start + off as u64) / block_size;
            if blk >= base_layout.blocks_count {
                break;
            }
            if base_chunk[off..off + block_size_usize] != head_chunk[off..off + block_size_usize] {
                unexplained_blocks.insert(blk);
            }
            off += block_size_usize;
        }
    }
    drop(step3_chunks);

    let remove_block_range = |set: &mut BTreeSet<u64>, first: u64, last: u64| {
        if first <= last && !set.is_empty() {
            let hits: Vec<u64> = set.range(first..=last).copied().collect();
            for b in hits {
                set.remove(&b);
            }
        }
    };
    // Superblock (block 0 and block containing byte 1024) + BGD table blocks.
    unexplained_blocks.remove(&0);
    unexplained_blocks.remove(&(EXT4_SUPERBLOCK_OFFSET / block_size));
    if base_layout.bgd_end_byte > base_layout.bgd_start_byte {
        remove_block_range(
            &mut unexplained_blocks,
            base_layout.bgd_start_byte / block_size,
            (base_layout.bgd_end_byte - 1) / block_size,
        );
    }
    // Block/inode bitmaps and inode tables across all block groups.
    for g in 0..base_layout.num_block_groups {
        if unexplained_blocks.is_empty() {
            break;
        }
        unexplained_blocks.remove(&base_layout.block_bitmap_blocks[g as usize]);
        unexplained_blocks.remove(&base_layout.inode_bitmap_blocks[g as usize]);
        if let Some((ts, te)) = base_layout.inode_table_byte_range(g)
            && ts < te
        {
            remove_block_range(
                &mut unexplained_blocks,
                ts / block_size,
                (te - 1) / block_size,
            );
        }
    }
    let mut base_visited_meta: HashSet<u64> = HashSet::new();
    let mut head_visited_meta: HashSet<u64> = HashSet::new();
    // Journal inode blocks: subtract ONLY when `HAS_JOURNAL` is set, `s_journal_inum` is valid,
    // and the journal inode is NOT linked in `base_cache` or `head_cache` (nor a live directory).
    if !unexplained_blocks.is_empty()
        && let Some(j_ino) = unlinked_journal_ino
    {
        let j_raw = head_layout.read_raw_inode(&mut head_reader, j_ino)?;
        if !raw_inode_is_live_dir(&j_raw) {
            visit_inode_data_block_ranges(
                &head_layout,
                &mut head_reader,
                &j_raw,
                &mut head_visited_meta,
                &mut |f, l| {
                    remove_block_range(&mut unexplained_blocks, f, l);
                    unexplained_blocks.is_empty()
                },
            )?;
        }
    }
    // Changed directory data blocks + already-detected changed inode blocks (in both base & head).
    // Only subtract blocks for inodes actually linked in `base_cache` or `head_cache` (or root
    // inode 2) so an unlinked/orphan inode carrying a synthetic extent cannot blind
    // `unexplained_blocks`.
    let is_linked_ino = |ino: u32| {
        ino == EXT4_ROOT_INO
            || base_cache.ino_to_paths.contains_key(&ino)
            || head_cache.ino_to_paths.contains_key(&ino)
    };
    let mut accounted_inos: BTreeSet<u32> = changed_inos
        .iter()
        .copied()
        .filter(|&ino| is_linked_ino(ino))
        .collect();
    accounted_inos.extend(
        changed_dir_inos
            .iter()
            .copied()
            .filter(|&ino| is_linked_ino(ino)),
    );
    if !unexplained_blocks.is_empty() {
        for &ino in &accounted_inos {
            if unexplained_blocks.is_empty() {
                break;
            }
            let base_raw = base_layout.read_raw_inode(&mut base_reader, ino)?;
            visit_inode_data_block_ranges(
                &base_layout,
                &mut base_reader,
                &base_raw,
                &mut base_visited_meta,
                &mut |f, l| {
                    remove_block_range(&mut unexplained_blocks, f, l);
                    unexplained_blocks.is_empty()
                },
            )?;
            if unexplained_blocks.is_empty() {
                break;
            }
            let head_raw = head_layout.read_raw_inode(&mut head_reader, ino)?;
            visit_inode_data_block_ranges(
                &head_layout,
                &mut head_reader,
                &head_raw,
                &mut head_visited_meta,
                &mut |f, l| {
                    remove_block_range(&mut unexplained_blocks, f, l);
                    unexplained_blocks.is_empty()
                },
            )?;
        }
    }
    // Defense-in-depth for legacy deserialized caches whose `dir_chunks` lacked directory metadata
    // block chunks: if unexplained changed blocks remain, check un-refreshed directories (including
    // `EXT4_ROOT_INO`) and refresh any whose data or metadata blocks intersect `unexplained_blocks`.
    if !unexplained_blocks.is_empty() {
        let mut candidate_dirs: Vec<u32> = head_cache
            .dir_children
            .keys()
            .copied()
            .filter(|dir_ino| {
                reachable_dirs.contains(dir_ino)
                    && !accounted_inos.contains(dir_ino)
                    && !refreshed_dirs.contains(dir_ino)
            })
            .collect();
        candidate_dirs.sort_unstable();
        let mut extra_dir_inos = Vec::new();
        for dir_ino in candidate_dirs {
            let head_raw = head_layout.read_raw_inode(&mut head_reader, dir_ino)?;
            let hit = visit_inode_data_block_ranges(
                &head_layout,
                &mut head_reader,
                &head_raw,
                &mut head_visited_meta,
                &mut |f, l| f <= l && unexplained_blocks.range(f..=l).next().is_some(),
            )?;
            if hit {
                extra_dir_inos.push(dir_ino);
            }
        }
        if !extra_dir_inos.is_empty() {
            for dir_ino in extra_dir_inos {
                changed_dir_inos.insert(dir_ino);
                accounted_inos.insert(dir_ino);
                if refreshed_dirs.insert(dir_ino) {
                    if let Some(old_data_blocks) = head_cache.dir_data_blocks.get(&dir_ino) {
                        for blk in old_data_blocks {
                            head_visited_dir_data_blocks.remove(blk);
                        }
                    }
                    if let Some(old_meta_blocks) = head_cache.dir_meta_blocks.get(&dir_ino) {
                        for blk in old_meta_blocks {
                            head_visited_dir_meta_blocks.remove(blk);
                        }
                    }
                    dir_queue.push_back(dir_ino);
                }
            }
            while let Some(dir_ino) = dir_queue.pop_front() {
                match read_raw_dir_children(
                    &head_layout,
                    &mut head_reader,
                    dir_ino,
                    &mut head_visited_dir_meta_blocks,
                    &mut head_visited_dir_data_blocks,
                    &mut remaining_entries,
                    &mut remaining_raw_records,
                )? {
                    Some(scan) => {
                        for &blk in scan.data_blocks.iter().chain(scan.meta_blocks.iter()) {
                            unexplained_blocks.remove(&blk);
                        }
                        for child in &scan.children {
                            if child.kind == ZeroVmKind::Dir
                                && !head_cache.dir_children.contains_key(&child.ino)
                                && refreshed_dirs.insert(child.ino)
                            {
                                dir_queue.push_back(child.ino);
                            }
                        }
                        head_cache.dir_children.insert(dir_ino, scan.children);
                        head_cache.dir_chunks.insert(dir_ino, scan.dir_chunks);
                        head_cache.dir_data_blocks.insert(dir_ino, scan.data_blocks);
                        head_cache.dir_meta_blocks.insert(dir_ino, scan.meta_blocks);
                    }
                    None => {
                        head_cache.dir_children.remove(&dir_ino);
                        head_cache.dir_chunks.remove(&dir_ino);
                        head_cache.dir_data_blocks.remove(&dir_ino);
                        head_cache.dir_meta_blocks.remove(&dir_ino);
                    }
                }
            }
            reachable_dirs = head_cache.rebuild_indexes_without_pruning(max_entries)?;
        }
    }
    head_cache.prune_unreachable_dirs(&reachable_dirs);
    // If unexplained changed blocks still remain, scan regular-file inodes' extent/indirect maps
    // (reading only 256-byte inodes, never unchanged payloads) to catch same-tick in-place writes.
    if !unexplained_blocks.is_empty() {
        let mut extra_inos = Vec::new();
        for (&ino, paths) in &head_cache.ino_to_paths {
            if accounted_inos.contains(&ino) {
                continue;
            }
            let is_dir_only = paths.iter().all(|p| {
                head_cache
                    .path_to_ino
                    .get(p)
                    .is_some_and(|(_, k)| *k == ZeroVmKind::Dir)
            });
            if is_dir_only {
                continue;
            }
            let head_raw = head_layout.read_raw_inode(&mut head_reader, ino)?;
            let hit = visit_inode_data_block_ranges(
                &head_layout,
                &mut head_reader,
                &head_raw,
                &mut head_visited_meta,
                &mut |f, l| f <= l && unexplained_blocks.range(f..=l).next().is_some(),
            )?;
            if hit {
                extra_inos.push(ino);
            }
        }
        for ino in extra_inos {
            changed_inos.insert(ino);
        }
    }

    // Collect candidate paths:
    // 1. Every path bound to any `ino` in `changed_inos` in either `base_cache` or `head_cache`.
    // 2. Any subtree whose directory entry was added/removed/renamed inside a `changed_dir_ino`
    //    (catches directory renames where child file inodes themselves did not change!).
    let mut candidate_paths: BTreeSet<String> = BTreeSet::new();
    for &ino in &changed_inos {
        if let Some(paths) = base_cache.ino_to_paths.get(&ino) {
            for p in paths {
                candidate_paths.insert(p.clone());
            }
        }
        if let Some(paths) = head_cache.ino_to_paths.get(&ino) {
            for p in paths {
                candidate_paths.insert(p.clone());
            }
        }
    }

    for &dir_ino in &changed_dir_inos {
        let old_children: HashSet<&DirChildEntry> = base_cache
            .dir_children
            .get(&dir_ino)
            .map(|v| v.iter().collect())
            .unwrap_or_default();
        let new_children: HashSet<&DirChildEntry> = head_cache
            .dir_children
            .get(&dir_ino)
            .map(|v| v.iter().collect())
            .unwrap_or_default();

        // Any child removed from `dir_ino` in base:
        let base_dir_prefixes: Vec<String> = if dir_ino == EXT4_ROOT_INO {
            vec![String::new()]
        } else {
            base_cache
                .ino_to_paths
                .get(&dir_ino)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default()
        };
        for removed in old_children.difference(&new_children) {
            for prefix in &base_dir_prefixes {
                let child_path = if prefix.is_empty() {
                    removed.name.clone()
                } else {
                    format!("{prefix}/{}", removed.name)
                };
                if removed.kind == ZeroVmKind::Dir {
                    base_cache.collect_subtree_paths(&child_path, &mut candidate_paths);
                } else {
                    candidate_paths.insert(child_path);
                }
            }
        }

        // Any child added to `dir_ino` in head:
        let head_dir_prefixes: Vec<String> = if dir_ino == EXT4_ROOT_INO {
            vec![String::new()]
        } else {
            head_cache
                .ino_to_paths
                .get(&dir_ino)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default()
        };
        for added in new_children.difference(&old_children) {
            for prefix in &head_dir_prefixes {
                let child_path = if prefix.is_empty() {
                    added.name.clone()
                } else {
                    format!("{prefix}/{}", added.name)
                };
                if added.kind == ZeroVmKind::Dir {
                    head_cache.collect_subtree_paths(&child_path, &mut candidate_paths);
                } else {
                    candidate_paths.insert(child_path);
                }
            }
        }
    }

    // Step 5: Classify ONLY the candidate non-directory paths via `Ext4` metadata (+ content only
    // when size/mode/mtime all match).
    let base_vol = ZeroVmExt4Volume::new(Arc::clone(base_map), Arc::clone(base_store));
    let head_vol = ZeroVmExt4Volume::new(Arc::clone(head_map), Arc::clone(head_store));
    let base_ext4 = base_vol.open_validated_ext4()?;
    let head_ext4 = head_vol.open_validated_ext4()?;

    let mut changes = Vec::new();
    for path in candidate_paths {
        let base_entry = base_cache.path_to_ino.get(&path).copied();
        let head_entry = head_cache.path_to_ino.get(&path).copied();

        let base_is_non_dir = base_entry.is_some_and(|(_, k)| k != ZeroVmKind::Dir);
        let head_is_non_dir = head_entry.is_some_and(|(_, k)| k != ZeroVmKind::Dir);

        match (base_is_non_dir, head_is_non_dir) {
            (false, false) => continue, // Directory-only entry (not a ChangedFile)
            (false, true) => {
                let head_st = stat_in_ext4_instance(&head_ext4, &path)?;
                changes.push(ChangedFile {
                    path,
                    status: ChangeStatus::Added,
                    base_size: None,
                    head_size: Some(head_st.size),
                    base_kind: None,
                    head_kind: Some(head_st.kind),
                });
            }
            (true, false) => {
                let base_st = stat_in_ext4_instance(&base_ext4, &path)?;
                changes.push(ChangedFile {
                    path,
                    status: ChangeStatus::Deleted,
                    base_size: Some(base_st.size),
                    head_size: None,
                    base_kind: Some(base_st.kind),
                    head_kind: None,
                });
            }
            (true, true) => {
                let base_st = stat_in_ext4_instance(&base_ext4, &path)?;
                let head_st = stat_in_ext4_instance(&head_ext4, &path)?;
                if is_entry_modified(&base_ext4, &head_ext4, &path, &base_st, &head_st)? {
                    changes.push(ChangedFile {
                        path,
                        status: ChangeStatus::Modified,
                        base_size: Some(base_st.size),
                        head_size: Some(head_st.size),
                        base_kind: Some(base_st.kind),
                        head_kind: Some(head_st.kind),
                    });
                }
            }
        }
    }

    changes.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(FastDiffResult {
        changed_chunks: changed_chunks.len(),
        changed_inodes: changed_inos.len(),
        used_fallback_full_scan: false,
        changes,
        updated_head_cache: Some(head_cache),
    })
}

fn is_entry_modified(
    base_ext4: &ValidatedExt4,
    head_ext4: &ValidatedExt4,
    path: &str,
    base_st: &ZeroVmStat,
    head_st: &ZeroVmStat,
) -> Result<bool> {
    if base_st.kind != head_st.kind {
        return Ok(true);
    }
    match base_st.kind {
        ZeroVmKind::Symlink => Ok(base_st.symlink_target != head_st.symlink_target),
        ZeroVmKind::File => {
            if base_st.size != head_st.size
                || base_st.mode != head_st.mode
                || base_st.mtime_ns != head_st.mtime_ns
            {
                return Ok(true);
            }
            // Same size, mode, and mtime_ns — stream-compare file bytes in chunks so we neither
            // miss same-ns overwrites nor emit false positives from atime/link-count-only touches.
            files_differ_streaming(base_ext4, head_ext4, path)
        }
        ZeroVmKind::Dir => Ok(false),
    }
}

pub(crate) fn files_differ_streaming(
    base_ext4: &ValidatedExt4,
    head_ext4: &ValidatedExt4,
    norm_path: &str,
) -> Result<bool> {
    let mut f_a = base_ext4.open(norm_path)?;
    let mut f_b = head_ext4.open(norm_path)?;
    if f_a.size() != f_b.size() {
        return Ok(true);
    }

    let mut buf_a = vec![0u8; 64 * 1024];
    let mut buf_b = vec![0u8; 64 * 1024];
    loop {
        let na = read_full_regular(&mut f_a, &mut buf_a)?;
        let nb = read_full_regular(&mut f_b, &mut buf_b)?;
        if na != nb || buf_a[..na] != buf_b[..nb] {
            return Ok(true);
        }
        if na == 0 {
            return Ok(false);
        }
    }
}

fn read_full_regular<R: RawExt4Read>(
    file: &mut Ext4RegularFileReader<R>,
    dst: &mut [u8],
) -> Result<usize> {
    let mut filled = 0usize;
    while filled < dst.len() {
        let n = file.read_bytes(&mut dst[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

/// Safe full-tree diff fallback when ext4 layouts differ or chunks changed without inode diffs.
fn fallback_full_tree_diff(
    base_map: &Arc<SparseChunkMap>,
    base_store: &Arc<dyn ChunkReadProvider>,
    head_map: &Arc<SparseChunkMap>,
    head_store: &Arc<dyn ChunkReadProvider>,
    changed_chunks: usize,
) -> Result<FastDiffResult> {
    let base_vol = ZeroVmExt4Volume::new(Arc::clone(base_map), Arc::clone(base_store));
    let head_vol = ZeroVmExt4Volume::new(Arc::clone(head_map), Arc::clone(head_store));

    let base_entries: BTreeMap<String, ZeroVmStat> = base_vol
        .list_dir("", true)?
        .into_iter()
        .filter(|e| e.kind != ZeroVmKind::Dir)
        .map(|e| {
            (
                e.path,
                ZeroVmStat {
                    kind: e.kind,
                    size: e.size,
                    mode: e.mode,
                    mtime_ns: e.mtime_ns,
                    symlink_target: e.symlink_target,
                },
            )
        })
        .collect();
    let head_entries: BTreeMap<String, ZeroVmStat> = head_vol
        .list_dir("", true)?
        .into_iter()
        .filter(|e| e.kind != ZeroVmKind::Dir)
        .map(|e| {
            (
                e.path,
                ZeroVmStat {
                    kind: e.kind,
                    size: e.size,
                    mode: e.mode,
                    mtime_ns: e.mtime_ns,
                    symlink_target: e.symlink_target,
                },
            )
        })
        .collect();

    let mut all_paths: BTreeSet<String> = BTreeSet::new();
    all_paths.extend(base_entries.keys().cloned());
    all_paths.extend(head_entries.keys().cloned());

    let base_ext4 = base_vol.open_validated_ext4()?;
    let head_ext4 = head_vol.open_validated_ext4()?;

    let mut changes = Vec::new();
    for path in all_paths {
        match (base_entries.get(&path), head_entries.get(&path)) {
            (None, Some(h)) => changes.push(ChangedFile {
                path,
                status: ChangeStatus::Added,
                base_size: None,
                head_size: Some(h.size),
                base_kind: None,
                head_kind: Some(h.kind),
            }),
            (Some(b), None) => changes.push(ChangedFile {
                path,
                status: ChangeStatus::Deleted,
                base_size: Some(b.size),
                head_size: None,
                base_kind: Some(b.kind),
                head_kind: None,
            }),
            (Some(b), Some(h)) => {
                if is_entry_modified(&base_ext4, &head_ext4, &path, b, h)? {
                    changes.push(ChangedFile {
                        path,
                        status: ChangeStatus::Modified,
                        base_size: Some(b.size),
                        head_size: Some(h.size),
                        base_kind: Some(b.kind),
                        head_kind: Some(h.kind),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let head_cache = InodePathCache::build_from_volume(head_map, head_store).ok();
    Ok(FastDiffResult {
        changed_chunks,
        changed_inodes: 0,
        used_fallback_full_scan: true,
        changes,
        updated_head_cache: head_cache,
    })
}

fn is_binary_bytes(bytes: &[u8]) -> bool {
    let prefix = &bytes[..bytes.len().min(BINARY_SNIFF_BYTES)];
    prefix.contains(&0) || bytes.contains(&0) || std::str::from_utf8(bytes).is_err()
}

fn append_diff_bounded(out: &mut String, chunk: &str, max_bytes: usize) -> bool {
    const TRUNC_NOTE: &str = "\n... [diff truncated at 8 MiB limit]\n";
    let cap = max_bytes.saturating_sub(TRUNC_NOTE.len());
    if out.len().saturating_add(chunk.len()) <= cap {
        out.push_str(chunk);
        return true;
    }
    let avail = cap.saturating_sub(out.len());
    if avail > 0 {
        let mut end = avail.min(chunk.len());
        while end > 0 && !chunk.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&chunk[..end]);
    }
    out.push_str(TRUNC_NOTE);
    false
}

/// Generates a unified diff (`similar::TextDiff`) reading ONLY the files listed in `changes` via
/// [`ChunkMapExt4Reader`].
pub fn unified_diff_for_changes(
    base_map: &Arc<SparseChunkMap>,
    base_store: &Arc<dyn ChunkReadProvider>,
    head_map: &Arc<SparseChunkMap>,
    head_store: &Arc<dyn ChunkReadProvider>,
    changes: &[ChangedFile],
) -> Result<String> {
    if changes.is_empty() {
        return Ok(String::new());
    }

    let base_vol = ZeroVmExt4Volume::new(Arc::clone(base_map), Arc::clone(base_store));
    let head_vol = ZeroVmExt4Volume::new(Arc::clone(head_map), Arc::clone(head_store));
    let base_ext4 = base_vol.open_validated_ext4()?;
    let head_ext4 = head_vol.open_validated_ext4()?;

    let deadline = Instant::now() + DIFF_DEADLINE;
    let mut out = String::new();

    for ch in changes {
        let path = &ch.path;
        let base_st = match ch.status {
            ChangeStatus::Added => None,
            ChangeStatus::Modified | ChangeStatus::Deleted => {
                Some(stat_in_ext4_instance(&base_ext4, path)?)
            }
        };
        let head_st = match ch.status {
            ChangeStatus::Deleted => None,
            ChangeStatus::Added | ChangeStatus::Modified => {
                Some(stat_in_ext4_instance(&head_ext4, path)?)
            }
        };

        // Symlink diff representation.
        if base_st
            .as_ref()
            .is_some_and(|s| s.kind == ZeroVmKind::Symlink)
            || head_st
                .as_ref()
                .is_some_and(|s| s.kind == ZeroVmKind::Symlink)
        {
            let a_desc = base_st
                .as_ref()
                .and_then(|s| s.symlink_target.as_deref())
                .map(|t| format!("symlink -> {t}"))
                .unwrap_or_else(|| "(absent)".to_string());
            let b_desc = head_st
                .as_ref()
                .and_then(|s| s.symlink_target.as_deref())
                .map(|t| format!("symlink -> {t}"))
                .unwrap_or_else(|| "(absent)".to_string());
            let note = format!("--- a/{path}\n+++ b/{path}\n- {a_desc}\n+ {b_desc}\n");
            if !append_diff_bounded(&mut out, &note, MAX_DIFF_OUTPUT_BYTES) {
                break;
            }
            continue;
        }

        // Skip oversized files cleanly rather than blowing memory during diff rendering.
        let base_too_large = base_st
            .as_ref()
            .is_some_and(|s| s.size > MAX_DIFF_FILE_BYTES);
        let head_too_large = head_st
            .as_ref()
            .is_some_and(|s| s.size > MAX_DIFF_FILE_BYTES);
        if base_too_large || head_too_large {
            let note = format!(
                "Binary or large files a/{path} and b/{path} differ (exceeds {} MiB diff limit)\n",
                MAX_DIFF_FILE_BYTES / (1024 * 1024)
            );
            if !append_diff_bounded(&mut out, &note, MAX_DIFF_OUTPUT_BYTES) {
                break;
            }
            continue;
        }

        let base_bytes = match ch.status {
            ChangeStatus::Added => Vec::new(),
            ChangeStatus::Modified | ChangeStatus::Deleted => {
                read_file_from_ext4_instance(&base_ext4, path, Some(MAX_DIFF_FILE_BYTES))?
            }
        };
        let head_bytes = match ch.status {
            ChangeStatus::Deleted => Vec::new(),
            ChangeStatus::Added | ChangeStatus::Modified => {
                read_file_from_ext4_instance(&head_ext4, path, Some(MAX_DIFF_FILE_BYTES))?
            }
        };

        if is_binary_bytes(&base_bytes) || is_binary_bytes(&head_bytes) {
            let note = format!("Binary files a/{path} and b/{path} differ\n");
            if !append_diff_bounded(&mut out, &note, MAX_DIFF_OUTPUT_BYTES) {
                break;
            }
            continue;
        }

        let old_text = String::from_utf8_lossy(&base_bytes);
        let new_text = String::from_utf8_lossy(&head_bytes);
        let (old_hdr, new_hdr) = match ch.status {
            ChangeStatus::Added => ("/dev/null".to_string(), format!("b/{path}")),
            ChangeStatus::Deleted => (format!("a/{path}"), "/dev/null".to_string()),
            ChangeStatus::Modified => (format!("a/{path}"), format!("b/{path}")),
        };
        let diff = TextDiff::configure()
            .deadline(deadline)
            .diff_lines(old_text.as_ref(), new_text.as_ref());
        let rendered = diff
            .unified_diff()
            .context_radius(3)
            .header(&old_hdr, &new_hdr)
            .to_string();
        if !rendered.is_empty() && !append_diff_bounded(&mut out, &rendered, MAX_DIFF_OUTPUT_BYTES)
        {
            break;
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext4_bridge::{
        create_thin_ext4_from_dir, ingest_sparse_ext4_to_chunks, locate_tool,
    };
    use crate::ext4_chunk_reader::MemChunkProvider;
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    fn ingest_into_shared(img: &Path, provider: &Arc<MemChunkProvider>) -> Arc<SparseChunkMap> {
        let map = ingest_sparse_ext4_to_chunks(img, |_idx, hash, buf| {
            if !provider.contains(&hash) {
                provider.insert_chunk(hash, *buf);
            }
            Ok(())
        })
        .expect("ingest ext4 image");
        Arc::new(map)
    }

    fn copy_sparse(src: &Path, dst: &Path) {
        let out = Command::new("cp")
            .args([
                "--sparse=always",
                &src.to_string_lossy(),
                &dst.to_string_lossy(),
            ])
            .output()
            .expect("cp --sparse=always");
        assert!(
            out.status.success(),
            "cp --sparse=always failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn run_debugfs_script(img: &Path, script: &str) {
        let debugfs = locate_tool("debugfs").expect("debugfs installed");
        let sf = tempfile::NamedTempFile::new().unwrap();
        fs::write(sf.path(), script.as_bytes()).unwrap();
        let out = Command::new(&debugfs)
            .args([
                "-w",
                "-f",
                &sf.path().to_string_lossy(),
                &img.to_string_lossy(),
            ])
            .output()
            .expect("run debugfs");
        assert!(
            out.status.success(),
            "debugfs failed: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn fast_diff_identical_volumes_returns_immediately_with_zero_reads() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"hello\n").unwrap();

        let img = tmp.path().join("v1.ext4");
        create_thin_ext4_from_dir(Some(&src), &img, 32 * 1024 * 1024, 1000, 1000).unwrap();

        let provider = Arc::new(MemChunkProvider::new());
        let map = ingest_into_shared(&img, &provider);
        let dyn_store: Arc<dyn ChunkReadProvider> = provider.clone();

        provider.reset_read_count();
        let t0 = Instant::now();
        let res = diff_chunk_volumes(&map, &dyn_store, &map, &dyn_store, None).unwrap();
        let elapsed_us = t0.elapsed().as_micros();

        assert!(res.is_empty());
        assert_eq!(res.changed_chunks, 0);
        assert_eq!(res.changed_inodes, 0);
        assert!(!res.used_fallback_full_scan);
        assert_eq!(provider.read_count(), 0);
        assert!(elapsed_us < 1000, "identical diff took {elapsed_us}us");
    }

    #[test]
    fn fast_diff_single_file_mutation_is_o_changed_chunks_without_reading_unchanged_payloads() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("repo");
        fs::create_dir_all(&src).unwrap();

        // Populate 600 files (~12 KiB each = ~7.2 MiB across >110 non-zero data chunks) across 15 dirs.
        let filler = "0123456789abcdef\n".repeat(700);
        for d in 0..15 {
            let dir = src.join(format!("dir_{d:02}"));
            fs::create_dir_all(&dir).unwrap();
            for f in 0..40 {
                let p = dir.join(format!("file_{f:02}.txt"));
                fs::write(&p, format!("header d={d} f={f}\n{filler}")).unwrap();
            }
        }

        let img_a = tmp.path().join("a.ext4");
        create_thin_ext4_from_dir(Some(&src), &img_a, 128 * 1024 * 1024, 1000, 1000).unwrap();

        let img_b = tmp.path().join("b.ext4");
        copy_sparse(&img_a, &img_b);

        // Mutate EXACTLY 1 file inside `img_b` via debugfs -w (preserving all other 599 inodes & chunks!).
        let edited_payload = format!("header d=7 f=19\nMODIFIED_LINE_HERE\n{filler}");
        let edited_tmp = tmp.path().join("edited.txt");
        fs::write(&edited_tmp, &edited_payload).unwrap();
        run_debugfs_script(
            &img_b,
            &format!(
                "rm /dir_07/file_19.txt\nwrite \"{}\" /dir_07/file_19.txt\n",
                edited_tmp.display()
            ),
        );

        let provider = Arc::new(MemChunkProvider::new());
        let map_a = ingest_into_shared(&img_a, &provider);
        let map_b = ingest_into_shared(&img_b, &provider);
        let dyn_store: Arc<dyn ChunkReadProvider> = provider.clone();

        let total_chunks = map_a.non_zero_chunks();
        assert!(
            total_chunks > 100,
            "expected >100 populated chunks for 600 files, got {total_chunks}"
        );

        // 1. Cold cache diff (scans ONLY dir blocks + changed inode table chunks — NEVER unchanged file payloads!).
        provider.reset_read_count();
        let t_cold = Instant::now();
        let cold_res = diff_chunk_volumes(&map_a, &dyn_store, &map_b, &dyn_store, None).unwrap();
        let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;
        let cold_reads = provider.read_count();

        assert!(!cold_res.used_fallback_full_scan);
        assert_eq!(
            cold_res.changes.len(),
            1,
            "expected exactly 1 changed path: {:?}",
            cold_res.changes
        );
        assert_eq!(cold_res.changes[0].path, "dir_07/file_19.txt");
        assert_eq!(cold_res.changes[0].status, ChangeStatus::Modified);
        assert_eq!(
            cold_res.changes[0].head_size,
            Some(edited_payload.len() as u64)
        );
        assert!(
            (cold_reads as usize) < total_chunks / 2,
            "cold fast diff read {cold_reads} chunks out of {total_chunks} — should never read unchanged file payloads"
        );

        // 2. Warm InodePathCache diff (reads ONLY superblock/BGD + changed inode-table chunk + 1 changed dir block!).
        let base_cache = InodePathCache::build_from_volume(&map_a, &dyn_store).unwrap();
        provider.reset_read_count();
        let t_warm = Instant::now();
        let warm_res =
            diff_chunk_volumes(&map_a, &dyn_store, &map_b, &dyn_store, Some(&base_cache)).unwrap();
        let warm_ms = t_warm.elapsed().as_secs_f64() * 1000.0;
        let warm_reads = provider.read_count();

        assert!(!warm_res.used_fallback_full_scan);
        assert_eq!(warm_res.changes, cold_res.changes);
        assert!(
            warm_reads <= 20,
            "warm fast diff should touch <= 20 chunks total, touched {warm_reads} (out of {total_chunks})"
        );

        // 3. Unified diff reads ONLY the 1 changed file.
        provider.reset_read_count();
        let diff_text =
            unified_diff_for_changes(&map_a, &dyn_store, &map_b, &dyn_store, &warm_res.changes)
                .unwrap();
        assert!(diff_text.contains("--- a/dir_07/file_19.txt"));
        assert!(diff_text.contains("+++ b/dir_07/file_19.txt"));
        assert!(diff_text.contains("+MODIFIED_LINE_HERE"));

        eprintln!(
            "[bench] fast_diff (600 files, {total_chunks} chunks, 1 edited): cold={cold_ms:.2}ms ({cold_reads} reads) warm={warm_ms:.2}ms ({warm_reads} reads)"
        );
    }

    #[test]
    fn fast_diff_handles_add_delete_chmod_mtime_truncate_and_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("keep.txt"), b"untouched\n").unwrap();
        fs::write(src.join("delete_me.txt"), b"bye\n").unwrap();
        fs::write(src.join("chmod_me.sh"), b"#!/bin/sh\necho hi\n").unwrap();
        fs::write(src.join("mtime_me.txt"), b"same bytes\n").unwrap();
        fs::write(src.join("trunc_me.txt"), b"will become empty\n").unwrap();

        let img_a = tmp.path().join("a.ext4");
        create_thin_ext4_from_dir(Some(&src), &img_a, 32 * 1024 * 1024, 1000, 1000).unwrap();

        let img_b = tmp.path().join("b.ext4");
        copy_sparse(&img_a, &img_b);

        let added_src = tmp.path().join("added.txt");
        fs::write(&added_src, b"brand new file\n").unwrap();
        let empty_src = tmp.path().join("empty.txt");
        fs::write(&empty_src, b"").unwrap();

        run_debugfs_script(
            &img_b,
            &format!(
                concat!(
                    "write \"{}\" /sub/added.txt\n",
                    "rm /delete_me.txt\n",
                    "set_inode_field /chmod_me.sh mode 0100755\n",
                    "set_inode_field /mtime_me.txt mtime 20250101000000\n",
                    "rm /trunc_me.txt\n",
                    "write \"{}\" /trunc_me.txt\n",
                    "symlink /abs_link /usr/bin/python3\n",
                ),
                added_src.display(),
                empty_src.display()
            ),
        );

        let provider = Arc::new(MemChunkProvider::new());
        let map_a = ingest_into_shared(&img_a, &provider);
        let map_b = ingest_into_shared(&img_b, &provider);
        let dyn_store: Arc<dyn ChunkReadProvider> = provider.clone();

        let res = diff_chunk_volumes(&map_a, &dyn_store, &map_b, &dyn_store, None).unwrap();
        assert!(!res.used_fallback_full_scan);

        let by_path: BTreeMap<String, &ChangedFile> =
            res.changes.iter().map(|c| (c.path.clone(), c)).collect();

        assert!(!by_path.contains_key("keep.txt"));
        assert_eq!(by_path["sub/added.txt"].status, ChangeStatus::Added);
        assert_eq!(by_path["delete_me.txt"].status, ChangeStatus::Deleted);
        assert_eq!(by_path["chmod_me.sh"].status, ChangeStatus::Modified);
        assert_eq!(by_path["mtime_me.txt"].status, ChangeStatus::Modified);
        assert_eq!(by_path["trunc_me.txt"].status, ChangeStatus::Modified);
        assert_eq!(by_path["trunc_me.txt"].head_size, Some(0));
        assert_eq!(by_path["abs_link"].status, ChangeStatus::Added);
        assert_eq!(by_path["abs_link"].head_kind, Some(ZeroVmKind::Symlink));
    }

    #[test]
    fn fast_diff_falls_back_safely_when_changed_chunks_have_no_inode_diff() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"hello world\n").unwrap();

        let img = tmp.path().join("base.ext4");
        create_thin_ext4_from_dir(Some(&src), &img, 32 * 1024 * 1024, 1000, 1000).unwrap();

        let provider = Arc::new(MemChunkProvider::new());
        let map_a = ingest_into_shared(&img, &provider);

        // Mutate an unused boot-sector byte (offset 0 < 1024) in chunk 0 so `changed_chunks`
        // is non-empty while zero inodes differ -> triggers safe fallback full tree diff.
        let mut map_b = (*map_a).clone();
        let h0 = map_b.chunks[&0];
        let mut c0 = *provider.read_chunk(0, &h0).unwrap();
        c0[0] ^= 0x55;
        let new_h0 = provider.insert_bytes(&c0);
        map_b.chunks.insert(0, new_h0);
        let map_b = Arc::new(map_b);

        let dyn_store: Arc<dyn ChunkReadProvider> = provider.clone();
        let res = diff_chunk_volumes(&map_a, &dyn_store, &map_b, &dyn_store, None).unwrap();
        assert!(res.used_fallback_full_scan);
        assert!(res.changes.is_empty());
    }

    #[test]
    fn fast_diff_supports_32bit_block_group_descriptors() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src32");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("one.txt"), b"original 32bit\n").unwrap();
        fs::write(src.join("two.txt"), b"unchanged 32bit\n").unwrap();

        let img_a = tmp.path().join("a32.ext4");
        {
            let f = fs::File::create(&img_a).unwrap();
            f.set_len(16 * 1024 * 1024).unwrap();
        }
        let mke2fs = locate_tool("mke2fs").unwrap();
        let out = Command::new(&mke2fs)
            .args([
                "-t",
                "ext4",
                "-b",
                "4096",
                "-O",
                "filetype,extents,^64bit,flex_bg,sparse_super,dir_index,extra_isize,metadata_csum,^has_journal,^orphan_file,^inline_data,^ea_inode,^large_dir,^encrypt,^casefold",
                "-E",
                "lazy_itable_init=0,lazy_journal_init=0,nodiscard,root_owner=1000:1000",
                "-d",
                &src.to_string_lossy(),
                "-F",
                "--",
                &img_a.to_string_lossy(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "mke2fs 32-bit failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let img_b = tmp.path().join("b32.ext4");
        copy_sparse(&img_a, &img_b);
        let edited = tmp.path().join("one_new.txt");
        fs::write(&edited, b"updated 32bit content\n").unwrap();
        run_debugfs_script(
            &img_b,
            &format!("rm /one.txt\nwrite \"{}\" /one.txt\n", edited.display()),
        );

        let provider = Arc::new(MemChunkProvider::new());
        let map_a = ingest_into_shared(&img_a, &provider);
        let map_b = ingest_into_shared(&img_b, &provider);
        let dyn_store: Arc<dyn ChunkReadProvider> = provider.clone();

        // Confirm layout parsed as 32-byte BGD (`!is_64bit && desc_size == 32`).
        let mut r = ChunkMapExt4Reader::new(Arc::clone(&map_a), Arc::clone(&dyn_store));
        let layout = Ext4Layout::read(&mut r).unwrap();
        assert!(!layout.is_64bit);
        assert_eq!(layout.desc_size, 32);

        let res = diff_chunk_volumes(&map_a, &dyn_store, &map_b, &dyn_store, None).unwrap();
        assert!(!res.used_fallback_full_scan);
        assert_eq!(res.changes.len(), 1);
        assert_eq!(res.changes[0].path, "one.txt");
        assert_eq!(res.changes[0].status, ChangeStatus::Modified);
    }

    #[test]
    fn crafted_ext4_superblock_bgd_and_extent_cycles_fail_closed_without_oom_or_panic() {
        let make_single_chunk_reader = |chunk0: [u8; TIERED_CHUNK_SIZE], vol_size: u64| {
            let prov = Arc::new(MemChunkProvider::new());
            let h0 = prov.insert_bytes(&chunk0);
            let mut map = SparseChunkMap::new(vol_size);
            map.chunks.insert(0, h0);
            ChunkMapExt4Reader::new(Arc::new(map), prov)
        };

        let build_valid_sb = |chunk0: &mut [u8; TIERED_CHUNK_SIZE]| {
            let sb = &mut chunk0[1024..2048];
            sb[0x00..0x04].copy_from_slice(&128u32.to_le_bytes()); // s_inodes_count
            sb[0x04..0x08].copy_from_slice(&16u32.to_le_bytes()); // s_blocks_count_lo (16 * 4K = 64K)
            sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes()); // s_first_data_block
            sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // s_log_block_size -> 4096
            sb[0x20..0x24].copy_from_slice(&16u32.to_le_bytes()); // s_blocks_per_group
            sb[0x28..0x2C].copy_from_slice(&128u32.to_le_bytes()); // s_inodes_per_group
            sb[0x38..0x3A].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
            sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes()); // s_rev_level
            sb[0x54..0x58].copy_from_slice(&11u32.to_le_bytes()); // s_first_ino
            sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes()); // s_inode_size
            sb[0x60..0x64].copy_from_slice(&EXT4_FEATURE_INCOMPAT_64BIT.to_le_bytes());
            sb[0xFE..0x100].copy_from_slice(&64u16.to_le_bytes()); // s_desc_size
            // BGD 0 at block 1 (offset 4096): inode table at block 4 (4*4K = 16K..48K <= 64K).
            let bgd0 = &mut chunk0[4096..4160];
            bgd0[0x08..0x0C].copy_from_slice(&4u32.to_le_bytes());
        };

        // 1. BGD OOM attack: s_blocks_count_lo = u32::MAX, s_blocks_per_group = 1, s_desc_size = 65535.
        let mut c_oom = [0u8; TIERED_CHUNK_SIZE];
        build_valid_sb(&mut c_oom);
        c_oom[1024 + 0x04..1024 + 0x08].copy_from_slice(&u32::MAX.to_le_bytes());
        c_oom[1024 + 0x20..1024 + 0x24].copy_from_slice(&1u32.to_le_bytes());
        c_oom[1024 + 0xFE..1024 + 0x100].copy_from_slice(&65535u16.to_le_bytes());
        let mut r_oom = make_single_chunk_reader(c_oom, TIERED_CHUNK_SIZE as u64);
        assert!(Ext4Layout::read(&mut r_oom).is_err());

        // 2. Non-power-of-two desc_size (e.g. 96) rejected.
        let mut c_desc = [0u8; TIERED_CHUNK_SIZE];
        build_valid_sb(&mut c_desc);
        c_desc[1024 + 0xFE..1024 + 0x100].copy_from_slice(&96u16.to_le_bytes());
        let mut r_desc = make_single_chunk_reader(c_desc, TIERED_CHUNK_SIZE as u64);
        assert!(Ext4Layout::read(&mut r_desc).is_err());

        // 3. Crafted inode_table_blocks[0] crossing 2^48 boundary rejected (no BTreeSet::range panic).
        let mut c_wrap = [0u8; TIERED_CHUNK_SIZE];
        build_valid_sb(&mut c_wrap);
        c_wrap[4096 + 0x08..4096 + 0x0C].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
        c_wrap[4096 + 0x28..4096 + 0x2C].copy_from_slice(&0x0000_000Fu32.to_le_bytes());
        let mut r_wrap = make_single_chunk_reader(c_wrap, TIERED_CHUNK_SIZE as u64);
        assert!(Ext4Layout::read(&mut r_wrap).is_err());

        // 4. Valid tiny layout + self-referential extent index cycle, wrong child depth, and
        //    oversized directory block count (> MAX_DIR_BLOCKS) all fail closed immediately.
        let mut c_ext = [0u8; TIERED_CHUNK_SIZE];
        build_valid_sb(&mut c_ext);
        // Put a self-referential extent index at block 12 (offset 49152) pointing to itself (block 12).
        let blk12 = &mut c_ext[12 * 4096..13 * 4096];
        blk12[0..2].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
        blk12[2..4].copy_from_slice(&1u16.to_le_bytes()); // eh_entries = 1
        blk12[6..8].copy_from_slice(&1u16.to_le_bytes()); // eh_depth = 1 (wrong child depth + self loop)
        blk12[12 + 4..12 + 8].copy_from_slice(&12u32.to_le_bytes()); // ei_leaf_lo = 12
        // Put a self-referential indirect block at block 13 pointing to block 13.
        let blk13 = &mut c_ext[13 * 4096..14 * 4096];
        for i in 0..1024 {
            blk13[i * 4..(i + 1) * 4].copy_from_slice(&13u32.to_le_bytes());
        }
        let mut r_ext = make_single_chunk_reader(c_ext, TIERED_CHUNK_SIZE as u64);
        let layout = Ext4Layout::read(&mut r_ext).unwrap();

        // 4a. Self-referential extent index fails closed.
        let mut raw_ino = vec![0u8; 256];
        raw_ino[0x04..0x08].copy_from_slice(&4096u32.to_le_bytes());
        raw_ino[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
        raw_ino[0x28..0x2A].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
        raw_ino[0x2A..0x2C].copy_from_slice(&1u16.to_le_bytes());
        raw_ino[0x2E..0x30].copy_from_slice(&2u16.to_le_bytes()); // root depth = 2
        raw_ino[0x28 + 12 + 4..0x28 + 12 + 8].copy_from_slice(&12u32.to_le_bytes());
        assert!(
            collect_inode_blocks(
                &layout,
                &mut r_ext,
                &raw_ino,
                &mut HashSet::new(),
                &mut HashSet::new(),
            )
            .is_err()
        );

        // 4b. Oversized directory size_bytes (> MAX_DIR_BLOCKS) fails closed immediately.
        let mut huge_dir_ino = vec![0u8; 256];
        huge_dir_ino[0x04..0x08].copy_from_slice(&u32::MAX.to_le_bytes());
        huge_dir_ino[0x6C..0x70].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(
            collect_inode_blocks(
                &layout,
                &mut r_ext,
                &huge_dir_ino,
                &mut HashSet::new(),
                &mut HashSet::new(),
            )
            .is_err()
        );

        // 4c. Self-referential triple-indirect block fails closed immediately.
        let mut ind_ino = vec![0u8; 256];
        ind_ino[0x04..0x08].copy_from_slice(&(64u32 * 4096).to_le_bytes());
        ind_ino[0x28 + 56..0x28 + 60].copy_from_slice(&13u32.to_le_bytes()); // triple = 13
        assert!(
            collect_inode_blocks(
                &layout,
                &mut r_ext,
                &ind_ino,
                &mut HashSet::new(),
                &mut HashSet::new(),
            )
            .is_err()
        );
    }

    #[test]
    fn fast_diff_detects_coarse_clock_same_size_in_place_write_alongside_other_inode_change() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("other.txt"), b"original other\n").unwrap();
        // Put target.txt with unique marker bytes so we can patch its data block in-place cleanly.
        let target_bytes = b"COARSE_CLOCK_IN_PLACE_TARGET_AAAA\n".repeat(120);
        fs::write(src.join("target.txt"), &target_bytes).unwrap();
        fs::write(src.join("untouched.txt"), b"stay unchanged\n").unwrap();

        let img_a = tmp.path().join("a.ext4");
        create_thin_ext4_from_dir(Some(&src), &img_a, 32 * 1024 * 1024, 1000, 1000).unwrap();

        let img_b = tmp.path().join("b.ext4");
        copy_sparse(&img_a, &img_b);

        // 1. Mutate `other.txt` normally so `changed_inos` is NON-EMPTY!
        let other_new = tmp.path().join("other_new.txt");
        fs::write(&other_new, b"mutated other file\n").unwrap();
        run_debugfs_script(
            &img_b,
            &format!(
                "rm /other.txt\nwrite \"{}\" /other.txt\n",
                other_new.display()
            ),
        );

        // 2. Overwrite `target.txt`'s data block IN-PLACE in `img_b` WITHOUT touching its inode
        //    bytes (simulating same-tick CLOCK_REALTIME_COARSE same-size in-place overwrite!).
        let mut raw_reader = FileRawExt4Reader::open(&img_b).unwrap();
        let layout = Ext4Layout::read(&mut raw_reader).unwrap();
        let target_ino = layout
            .lookup_path_inode(&mut raw_reader, "target.txt")
            .unwrap()
            .expect("target.txt inode");
        let target_raw_inode = layout.read_raw_inode(&mut raw_reader, target_ino).unwrap();
        let target_blocks = collect_inode_blocks(
            &layout,
            &mut raw_reader,
            &target_raw_inode,
            &mut HashSet::new(),
            &mut HashSet::new(),
        )
        .unwrap();
        assert!(!target_blocks.is_empty());
        let data_off = target_blocks[0] * layout.block_size;
        {
            use std::io::{Seek, SeekFrom, Write};
            let mut f = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&img_b)
                .unwrap();
            f.seek(SeekFrom::Start(data_off)).unwrap();
            f.write_all(b"COARSE_CLOCK_IN_PLACE_TARGET_ZZZZ\n").unwrap();
        }

        let provider = Arc::new(MemChunkProvider::new());
        let map_a = ingest_into_shared(&img_a, &provider);
        let map_b = ingest_into_shared(&img_b, &provider);
        let dyn_store: Arc<dyn ChunkReadProvider> = provider.clone();

        let res = diff_chunk_volumes(&map_a, &dyn_store, &map_b, &dyn_store, None).unwrap();
        assert!(!res.used_fallback_full_scan);
        let by_path: BTreeMap<String, ChangeStatus> = res
            .changes
            .iter()
            .map(|c| (c.path.clone(), c.status))
            .collect();
        assert_eq!(by_path.get("other.txt"), Some(&ChangeStatus::Modified));
        assert_eq!(
            by_path.get("target.txt"),
            Some(&ChangeStatus::Modified),
            "coarse-clock same-size in-place overwrite must be detected even when other inodes changed: {by_path:?}"
        );
        assert!(!by_path.contains_key("untouched.txt"));
    }

    #[cfg(unix)]
    #[test]
    fn fast_diff_rejects_non_utf8_ext4_filename_cleanly_instead_of_not_found() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src_non_utf8");
        fs::create_dir_all(&src).unwrap();
        let bad_name = OsStr::from_bytes(b"bad_\xff.txt");
        fs::write(src.join(bad_name), b"payload").unwrap();

        let img = tmp.path().join("non_utf8.ext4");
        create_thin_ext4_from_dir(Some(&src), &img, 16 * 1024 * 1024, 1000, 1000).unwrap();

        let provider = Arc::new(MemChunkProvider::new());
        let map = ingest_into_shared(&img, &provider);
        let dyn_store: Arc<dyn ChunkReadProvider> = provider.clone();

        let err = InodePathCache::build_from_volume(&map, &dyn_store).unwrap_err();
        assert!(
            matches!(err, KelsonError::InvalidArgument(_)),
            "non-UTF-8 ext4 filename should return InvalidArgument, got {err:?}"
        );
    }

    #[test]
    fn legacy_cache_rebuilds_dir_chunks_and_same_geometry_checks_all_fields() {
        use std::io::{Seek, SeekFrom, Write};

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src_legacy");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("sub/old_name.txt"), b"payload-1\n").unwrap();
        fs::write(src.join("other.txt"), b"other-v1\n").unwrap();

        let img_a = tmp.path().join("legacy_a.ext4");
        create_thin_ext4_from_dir(Some(&src), &img_a, 16 * 1024 * 1024, 1000, 1000).unwrap();

        let img_b = tmp.path().join("legacy_b.ext4");
        copy_sparse(&img_a, &img_b);
        let new_other = tmp.path().join("other_v2.txt");
        fs::write(&new_other, b"other-v2-changed\n").unwrap();
        // Rename `sub/old_name.txt` -> `sub/new_name.txt` AND modify `other.txt`.
        run_debugfs_script(
            &img_b,
            &format!(
                "ln /sub/old_name.txt /sub/new_name.txt\n\
                 unlink /sub/old_name.txt\n\
                 rm /other.txt\n\
                 write \"{}\" /other.txt\n",
                new_other.display()
            ),
        );

        // Restore `sub`'s exact raw inode bytes from `img_a` into `img_b` to simulate a
        // coarse-clock directory mutation where `sub`'s inode bytes stay bit-identical and ONLY
        // `sub`'s directory data block chunk changed.
        let mut r_a = FileRawExt4Reader::open(&img_a).unwrap();
        let layout_a = Ext4Layout::read(&mut r_a).unwrap();
        let provider = Arc::new(MemChunkProvider::new());
        let map_a = ingest_into_shared(&img_a, &provider);
        let dyn_store: Arc<dyn ChunkReadProvider> = provider.clone();
        let fresh_cache = InodePathCache::build_from_volume(&map_a, &dyn_store).unwrap();
        assert!(fresh_cache.has_complete_dir_chunks());
        let (sub_ino, _) = fresh_cache.path_to_ino["sub"];
        let sub_inode_off = layout_a.inode_byte_offset(sub_ino).unwrap();
        let sub_raw_inode = layout_a.read_raw_inode(&mut r_a, sub_ino).unwrap();
        {
            let mut f = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&img_b)
                .unwrap();
            f.seek(SeekFrom::Start(sub_inode_off)).unwrap();
            f.write_all(&sub_raw_inode).unwrap();
        }
        let map_b = ingest_into_shared(&img_b, &provider);

        // Simulate a deserialized legacy InodePathCache missing `dir_chunks`.
        let mut json_val = serde_json::to_value(&fresh_cache).unwrap();
        json_val.as_object_mut().unwrap().remove("dir_chunks");
        let legacy_cache: InodePathCache = serde_json::from_value(json_val).unwrap();
        assert!(legacy_cache.dir_chunks.is_empty());
        assert!(!legacy_cache.has_complete_dir_chunks());

        let res = diff_chunk_volumes(&map_a, &dyn_store, &map_b, &dyn_store, Some(&legacy_cache))
            .unwrap();
        let by_path: BTreeMap<String, ChangeStatus> = res
            .changes
            .iter()
            .map(|c| (c.path.clone(), c.status))
            .collect();
        assert_eq!(
            by_path.get("sub/old_name.txt"),
            Some(&ChangeStatus::Deleted),
            "legacy cache with empty dir_chunks must not miss coarse-clock dir unlink: {by_path:?}"
        );
        assert_eq!(
            by_path.get("sub/new_name.txt"),
            Some(&ChangeStatus::Added),
            "legacy cache with empty dir_chunks must not miss coarse-clock dir link: {by_path:?}"
        );
        assert_eq!(by_path.get("other.txt"), Some(&ChangeStatus::Modified));
        assert!(
            res.updated_head_cache
                .as_ref()
                .expect("updated_head_cache must be populated")
                .has_complete_dir_chunks(),
            "returned updated_head_cache must have complete dir_chunks"
        );

        // Verify Ext4Layout::same_geometry rejects mismatches on blocks_count, inodes_count,
        // first_ino, block_bitmap_blocks, and inode_bitmap_blocks.
        assert!(layout_a.same_geometry(&layout_a));
        let mut m = layout_a.clone();
        m.blocks_count += 1;
        assert!(!layout_a.same_geometry(&m));

        let mut m = layout_a.clone();
        m.inodes_count += 1;
        assert!(!layout_a.same_geometry(&m));

        let mut m = layout_a.clone();
        m.first_ino += 1;
        assert!(!layout_a.same_geometry(&m));

        let mut m = layout_a.clone();
        m.block_bitmap_blocks[0] += 1;
        assert!(!layout_a.same_geometry(&m));

        let mut m = layout_a.clone();
        m.inode_bitmap_blocks[0] += 1;
        assert!(!layout_a.same_geometry(&m));
    }

    #[test]
    fn crafted_ext4_duplicate_dir_data_blocks_and_entry_budget_fail_closed() {
        // Helper to pack `count` 12-byte ext4_dir_entry_2 entries into a 4 KiB directory block.
        let fill_dir_block = |blk: &mut [u8], entries: &[(u32, u8, [u8; 4])]| {
            let mut off = 0usize;
            for (idx, &(ino, ft, name)) in entries.iter().enumerate() {
                let is_last = idx + 1 == entries.len();
                let rec_len: u16 = if is_last {
                    (blk.len() - off) as u16
                } else {
                    12
                };
                blk[off..off + 4].copy_from_slice(&ino.to_le_bytes());
                blk[off + 4..off + 6].copy_from_slice(&rec_len.to_le_bytes());
                blk[off + 6] = 4; // name_len
                blk[off + 7] = ft;
                blk[off + 8..off + 12].copy_from_slice(&name);
                off += usize::from(rec_len);
            }
        };

        // 1. Single 64 KiB chunk (16 * 4 KiB blocks) for duplicate-block and small-budget checks.
        let mut chunk0 = [0u8; TIERED_CHUNK_SIZE];
        {
            let sb = &mut chunk0[1024..2048];
            sb[0x00..0x04].copy_from_slice(&128u32.to_le_bytes()); // s_inodes_count
            sb[0x04..0x08].copy_from_slice(&16u32.to_le_bytes()); // s_blocks_count_lo
            sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes()); // s_first_data_block
            sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // 4096B blocks
            sb[0x20..0x24].copy_from_slice(&16u32.to_le_bytes()); // s_blocks_per_group
            sb[0x28..0x2C].copy_from_slice(&128u32.to_le_bytes()); // s_inodes_per_group
            sb[0x38..0x3A].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
            sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
            sb[0x54..0x58].copy_from_slice(&11u32.to_le_bytes());
            sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
            sb[0x60..0x64].copy_from_slice(&EXT4_FEATURE_INCOMPAT_64BIT.to_le_bytes());
            sb[0xFE..0x100].copy_from_slice(&64u16.to_le_bytes());
            let bgd0 = &mut chunk0[4096..4160];
            bgd0[0x08..0x0C].copy_from_slice(&4u32.to_le_bytes()); // itable at blocks 4..12
        }

        // Block 13: single-indirect block filled with 1,024 pointers all targeting block 14.
        {
            let ind_blk = &mut chunk0[13 * 4096..14 * 4096];
            for i in 0..1024 {
                ind_blk[i * 4..(i + 1) * 4].copy_from_slice(&14u32.to_le_bytes());
            }
        }
        // Block 14: valid directory block containing 300 distinct regular-file entries.
        let mut dir_entries = Vec::with_capacity(300);
        for i in 0u32..300 {
            let name = [
                b'f',
                b'0' + ((i / 100) % 10) as u8,
                b'0' + ((i / 10) % 10) as u8,
                b'0' + (i % 10) as u8,
            ];
            dir_entries.push((20 + (i % 50), 1u8, name));
        }
        fill_dir_block(&mut chunk0[14 * 4096..15 * 4096], &dir_entries);

        // Root inode (ino = 2) at inode table block 4 + (2-1)*256: live directory pointing to block 14.
        {
            let root_off = 4 * 4096 + 256;
            let root = &mut chunk0[root_off..root_off + 256];
            root[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
            root[0x04..0x08].copy_from_slice(&4096u32.to_le_bytes());
            root[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
            root[0x28..0x2C].copy_from_slice(&14u32.to_le_bytes());
        }
        // Populate live regular-file inodes 20..70 referenced by `dir_entries`.
        for ino in 20u32..70u32 {
            let off = 4 * 4096 + ((ino as usize) - 1) * 256;
            let slot = &mut chunk0[off..off + 256];
            slot[0x00..0x02].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
            slot[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
        }

        let prov = Arc::new(MemChunkProvider::new());
        let h0 = prov.insert_bytes(&chunk0);
        let mut map = SparseChunkMap::new(TIERED_CHUNK_SIZE as u64);
        map.chunks.insert(0, h0);
        let mut reader = ChunkMapExt4Reader::new(Arc::new(map), prov);
        let layout = Ext4Layout::read(&mut reader).unwrap();

        // 1a. Duplicate physical data block via direct pointers fails closed with Storage error.
        let mut dup_direct = vec![0u8; 256];
        dup_direct[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
        dup_direct[0x04..0x08].copy_from_slice(&(2u32 * 4096).to_le_bytes());
        dup_direct[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
        dup_direct[0x28..0x2C].copy_from_slice(&14u32.to_le_bytes());
        dup_direct[0x2C..0x30].copy_from_slice(&14u32.to_le_bytes());
        let err_dir = collect_inode_blocks(
            &layout,
            &mut reader,
            &dup_direct,
            &mut HashSet::new(),
            &mut HashSet::new(),
        )
        .unwrap_err();
        assert!(
            matches!(err_dir, KelsonError::Storage(ref s) if s.contains("duplicate directory data block")),
            "expected duplicate direct block error, got {err_dir:?}"
        );

        // 1b. Duplicate physical data block via single-indirect block (1024x block 14) fails closed.
        let mut dup_ind = vec![0u8; 256];
        dup_ind[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
        dup_ind[0x04..0x08].copy_from_slice(&(1024u32 * 4096).to_le_bytes());
        dup_ind[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
        for i in 0u32..12 {
            let off = 0x28 + (i as usize) * 4;
            dup_ind[off..off + 4].copy_from_slice(&(i + 1).to_le_bytes());
        }
        dup_ind[0x28 + 48..0x28 + 52].copy_from_slice(&13u32.to_le_bytes());
        let err_ind = collect_inode_blocks(
            &layout,
            &mut reader,
            &dup_ind,
            &mut HashSet::new(),
            &mut HashSet::new(),
        )
        .unwrap_err();
        assert!(
            matches!(err_ind, KelsonError::Storage(ref s) if s.contains("duplicate directory data block")),
            "expected duplicate indirect data block error, got {err_ind:?}"
        );

        // 1c. Duplicate physical data block via contiguous depth-0 extents fails closed.
        let mut dup_ext = vec![0u8; 256];
        dup_ext[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
        dup_ext[0x04..0x08].copy_from_slice(&(2u32 * 4096).to_le_bytes());
        dup_ext[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
        dup_ext[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
        dup_ext[0x28..0x2A].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
        dup_ext[0x2A..0x2C].copy_from_slice(&2u16.to_le_bytes()); // eh_entries = 2
        dup_ext[0x2E..0x30].copy_from_slice(&0u16.to_le_bytes()); // eh_depth = 0
        // Extent 0: ee_block=0, len=1, start=14
        dup_ext[0x28 + 12..0x28 + 16].copy_from_slice(&0u32.to_le_bytes());
        dup_ext[0x28 + 12 + 4..0x28 + 12 + 6].copy_from_slice(&1u16.to_le_bytes());
        dup_ext[0x28 + 12 + 8..0x28 + 12 + 12].copy_from_slice(&14u32.to_le_bytes());
        // Extent 1: ee_block=1, len=1, start=14 (duplicate physical block!)
        dup_ext[0x28 + 24..0x28 + 28].copy_from_slice(&1u32.to_le_bytes());
        dup_ext[0x28 + 24 + 4..0x28 + 24 + 6].copy_from_slice(&1u16.to_le_bytes());
        dup_ext[0x28 + 24 + 8..0x28 + 24 + 12].copy_from_slice(&14u32.to_le_bytes());
        let err_ext = collect_inode_blocks(
            &layout,
            &mut reader,
            &dup_ext,
            &mut HashSet::new(),
            &mut HashSet::new(),
        )
        .unwrap_err();
        assert!(
            matches!(err_ext, KelsonError::Storage(ref s) if s.contains("duplicate directory data block")),
            "expected duplicate extent data block error, got {err_ext:?}"
        );

        // 2. Entry budget enforcement in read_dir_child_inodes and build_inode_path_cache.
        let mut rem_exact = 300usize;
        let mut raw_exact = raw_dir_record_budget(300);
        let exact = layout
            .read_dir_child_inodes(
                &mut reader,
                EXT4_ROOT_INO,
                false,
                &mut HashSet::new(),
                &mut HashSet::new(),
                &mut rem_exact,
                &mut raw_exact,
            )
            .unwrap();
        assert_eq!(exact.len(), 300);
        assert_eq!(rem_exact, 0);
        let mut rem_over = 299usize;
        let mut raw_over = raw_dir_record_budget(299);
        let over_child = layout
            .read_dir_child_inodes(
                &mut reader,
                EXT4_ROOT_INO,
                false,
                &mut HashSet::new(),
                &mut HashSet::new(),
                &mut rem_over,
                &mut raw_over,
            )
            .unwrap_err();
        assert!(
            matches!(over_child, KelsonError::InvalidArgument(_)),
            "read_dir_child_inodes must fail closed with InvalidArgument on budget overflow, got {over_child:?}"
        );
        assert_eq!(
            build_inode_path_cache(&layout, &mut reader, 300)
                .unwrap()
                .path_to_ino
                .len(),
            300
        );
        let over_cache = build_inode_path_cache(&layout, &mut reader, 299).unwrap_err();
        assert!(
            matches!(over_cache, KelsonError::InvalidArgument(_)),
            "build_inode_path_cache must fail closed with InvalidArgument on budget overflow, got {over_cache:?}"
        );

        // 3a. Cross-inode shared physical dir data block fails closed immediately (before fanout).
        let total_blocks = 80u32; // 5 chunks * 16 blocks = 320 KiB
        let mut raw_img = vec![0u8; (total_blocks as usize) * 4096];
        {
            let sb = &mut raw_img[1024..2048];
            sb[0x00..0x04].copy_from_slice(&960u32.to_le_bytes()); // 60 itable blocks * 16 inodes = 960
            sb[0x04..0x08].copy_from_slice(&total_blocks.to_le_bytes());
            sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
            sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes());
            sb[0x20..0x24].copy_from_slice(&total_blocks.to_le_bytes());
            sb[0x28..0x2C].copy_from_slice(&960u32.to_le_bytes());
            sb[0x38..0x3A].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
            sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
            sb[0x54..0x58].copy_from_slice(&11u32.to_le_bytes());
            sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
            sb[0x60..0x64].copy_from_slice(&EXT4_FEATURE_INCOMPAT_64BIT.to_le_bytes());
            sb[0xFE..0x100].copy_from_slice(&64u16.to_le_bytes());
            // BGD 0 at block 1: inode table at blocks 2..62.
            let bgd0 = &mut raw_img[4096..4160];
            bgd0[0x08..0x0C].copy_from_slice(&2u32.to_le_bytes());
        }
        // Blocks 62, 63, 64 hold 340 + 340 + 260 = 940 child directory entries (inodes 11..=950).
        let mut blk62_entries = Vec::with_capacity(340);
        for i in 0u32..340 {
            let name = [
                b'a',
                b'0' + ((i / 100) % 10) as u8,
                b'0' + ((i / 10) % 10) as u8,
                b'0' + (i % 10) as u8,
            ];
            blk62_entries.push((11 + i, 2u8, name));
        }
        fill_dir_block(&mut raw_img[62 * 4096..63 * 4096], &blk62_entries);

        let mut blk63_entries = Vec::with_capacity(340);
        for i in 0u32..340 {
            let name = [
                b'b',
                b'0' + ((i / 100) % 10) as u8,
                b'0' + ((i / 10) % 10) as u8,
                b'0' + (i % 10) as u8,
            ];
            blk63_entries.push((351 + i, 2u8, name));
        }
        fill_dir_block(&mut raw_img[63 * 4096..64 * 4096], &blk63_entries);

        let mut blk64_entries = Vec::with_capacity(260);
        for i in 0u32..260 {
            let name = [
                b'c',
                b'0' + ((i / 100) % 10) as u8,
                b'0' + ((i / 10) % 10) as u8,
                b'0' + (i % 10) as u8,
            ];
            blk64_entries.push((691 + i, 2u8, name));
        }
        fill_dir_block(&mut raw_img[64 * 4096..65 * 4096], &blk64_entries);

        let write_dir_inode = |img: &mut [u8], ino: u32, data_blks: &[u32]| {
            let off = 2 * 4096 + ((ino as usize) - 1) * 256;
            let slot = &mut img[off..off + 256];
            slot[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
            slot[0x04..0x08].copy_from_slice(&((data_blks.len() as u32) * 4096).to_le_bytes());
            slot[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
            for (i, &blk) in data_blks.iter().enumerate() {
                slot[0x28 + i * 4..0x28 + (i + 1) * 4].copy_from_slice(&blk.to_le_bytes());
            }
        };
        write_dir_inode(&mut raw_img, EXT4_ROOT_INO, &[62, 63, 64]);
        for ino in 11u32..=950 {
            write_dir_inode(&mut raw_img, ino, &[63]);
        }

        let big_prov = Arc::new(MemChunkProvider::new());
        let mut big_map = SparseChunkMap::new(raw_img.len() as u64);
        for (idx, chunk) in raw_img
            .as_chunks::<TIERED_CHUNK_SIZE>()
            .0
            .iter()
            .enumerate()
        {
            let h = big_prov.insert_bytes(chunk);
            big_map.chunks.insert(idx as u32, h);
        }
        let big_map = Arc::new(big_map);
        let dyn_big_prov: Arc<dyn ChunkReadProvider> = big_prov.clone();
        let err_shared = InodePathCache::build_from_volume(&big_map, &dyn_big_prov).unwrap_err();
        assert!(
            matches!(err_shared, KelsonError::Storage(ref s) if s.contains("duplicate directory data block")),
            "cross-inode shared dir data block must fail closed with Storage duplicate block error, got {err_shared:?}"
        );

        // 3b. Distinct physical dir blocks exceeding MAX_CACHE_ENTRIES (250,000) fail closed with
        //     InvalidArgument using deduplicated SparseChunkMap chunks (800 distinct dir blocks
        //     each holding 340 regular-file entries = 272,000 entries > 250,000).
        let distinct_total_blocks = 1024u32; // 64 chunks * 16 blocks = 4 MiB sparse virtual size
        raw_img[1024 + 0x04..1024 + 0x08].copy_from_slice(&distinct_total_blocks.to_le_bytes());
        raw_img[1024 + 0x20..1024 + 0x24].copy_from_slice(&distinct_total_blocks.to_le_bytes());
        for ino in 11u32..=950 {
            let distinct_blk = 80 + (ino - 11); // blocks 80..=1019, all distinct!
            write_dir_inode(&mut raw_img, ino, &[distinct_blk]);
        }
        // Populate live regular-file inode 955 referenced by `leaf_entries`.
        {
            let off = 2 * 4096 + (955 - 1) * 256;
            let slot = &mut raw_img[off..off + 256];
            slot[0x00..0x02].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
            slot[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
        }
        let mut leaf_dir_chunk = [0u8; TIERED_CHUNK_SIZE];
        let mut leaf_entries = Vec::with_capacity(340);
        for i in 0u32..340 {
            let name = [
                b'f',
                b'0' + ((i / 100) % 10) as u8,
                b'0' + ((i / 10) % 10) as u8,
                b'0' + (i % 10) as u8,
            ];
            leaf_entries.push((955, 1u8, name));
        }
        for b in 0..16 {
            fill_dir_block(&mut leaf_dir_chunk[b * 4096..(b + 1) * 4096], &leaf_entries);
        }
        let distinct_prov = Arc::new(MemChunkProvider::new());
        let mut distinct_map = SparseChunkMap::new((distinct_total_blocks as u64) * 4096);
        for (idx, chunk) in raw_img
            .as_chunks::<TIERED_CHUNK_SIZE>()
            .0
            .iter()
            .enumerate()
        {
            let h = distinct_prov.insert_bytes(chunk);
            distinct_map.chunks.insert(idx as u32, h);
        }
        let leaf_h = distinct_prov.insert_bytes(&leaf_dir_chunk);
        for chunk_idx in 5u32..64u32 {
            distinct_map.chunks.insert(chunk_idx, leaf_h);
        }
        let distinct_map = Arc::new(distinct_map);
        let dyn_distinct: Arc<dyn ChunkReadProvider> = distinct_prov.clone();
        let err_fanout =
            InodePathCache::build_from_volume(&distinct_map, &dyn_distinct).unwrap_err();
        assert!(
            matches!(err_fanout, KelsonError::InvalidArgument(_)),
            "distinct-block >MAX_CACHE_ENTRIES ext4 fanout must fail closed with InvalidArgument, got {err_fanout:?}"
        );

        // 4. diff_chunk_volumes_with_budget also halts when refreshed head dir exceeds budget.
        let tmp = tempfile::tempdir().unwrap();
        let src_a = tmp.path().join("diff_budget_a");
        let src_b = tmp.path().join("diff_budget_b");
        fs::create_dir_all(&src_a).unwrap();
        fs::create_dir_all(&src_b).unwrap();
        for i in 0..8 {
            fs::write(src_a.join(format!("f{i}.txt")), b"v1\n").unwrap();
            fs::write(src_b.join(format!("f{i}.txt")), b"v1\n").unwrap();
        }
        fs::write(src_b.join("extra.txt"), b"v2\n").unwrap();
        let img_a = tmp.path().join("budget_a.ext4");
        let img_b = tmp.path().join("budget_b.ext4");
        create_thin_ext4_from_dir(Some(&src_a), &img_a, 16 * 1024 * 1024, 1000, 1000).unwrap();
        create_thin_ext4_from_dir(Some(&src_b), &img_b, 16 * 1024 * 1024, 1000, 1000).unwrap();
        let diff_prov = Arc::new(MemChunkProvider::new());
        let dm_a = ingest_into_shared(&img_a, &diff_prov);
        let dm_b = ingest_into_shared(&img_b, &diff_prov);
        let dyn_diff: Arc<dyn ChunkReadProvider> = diff_prov.clone();
        let base_cache = InodePathCache::build_from_volume(&dm_a, &dyn_diff).unwrap();
        // Head root dir has 9 entries; budget of 8 must fail closed during incremental refresh!
        let err_diff = diff_chunk_volumes_with_budget(
            &dm_a,
            &dyn_diff,
            &dm_b,
            &dyn_diff,
            Some(&base_cache),
            8,
        )
        .unwrap_err();
        assert!(
            matches!(err_diff, KelsonError::InvalidArgument(_)),
            "diff_chunk_volumes_with_budget must fail closed on head dir budget overflow, got {err_diff:?}"
        );
    }

    #[test]
    fn crafted_ext4_cross_inode_shared_blocks_dummy_slot_storm_and_deep_chain_budgets_fail_closed()
    {
        let fill_dir_block = |blk: &mut [u8], entries: &[(u32, u8, &[u8])]| {
            let mut off = 0usize;
            for (idx, &(ino, ft, name)) in entries.iter().enumerate() {
                let is_last = idx + 1 == entries.len();
                let aligned = (8 + name.len()).div_ceil(4) * 4;
                let rec_len: u16 = if is_last {
                    (blk.len() - off) as u16
                } else {
                    aligned as u16
                };
                blk[off..off + 4].copy_from_slice(&ino.to_le_bytes());
                blk[off + 4..off + 6].copy_from_slice(&rec_len.to_le_bytes());
                blk[off + 6] = name.len() as u8;
                blk[off + 7] = ft;
                blk[off + 8..off + 8 + name.len()].copy_from_slice(name);
                off += usize::from(rec_len);
            }
        };

        let init_sb_and_bgd = |chunk0: &mut [u8; TIERED_CHUNK_SIZE], total_blocks: u32| {
            let sb = &mut chunk0[1024..2048];
            sb[0x00..0x04].copy_from_slice(&128u32.to_le_bytes()); // s_inodes_count (8 blocks * 16)
            sb[0x04..0x08].copy_from_slice(&total_blocks.to_le_bytes());
            sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
            sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // 4096B blocks
            sb[0x20..0x24].copy_from_slice(&total_blocks.to_le_bytes());
            sb[0x28..0x2C].copy_from_slice(&128u32.to_le_bytes());
            sb[0x38..0x3A].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
            sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
            sb[0x54..0x58].copy_from_slice(&11u32.to_le_bytes());
            sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
            sb[0x60..0x64].copy_from_slice(&EXT4_FEATURE_INCOMPAT_64BIT.to_le_bytes());
            sb[0xFE..0x100].copy_from_slice(&64u16.to_le_bytes());
            // BGD 0 at block 1: inode table at blocks 2..10 (128 inodes).
            let bgd0 = &mut chunk0[4096..4160];
            bgd0[0x08..0x0C].copy_from_slice(&2u32.to_le_bytes());
        };

        let write_dir_inode_direct =
            |chunk0: &mut [u8; TIERED_CHUNK_SIZE], ino: u32, data_blks: &[u32]| {
                let off = 2 * 4096 + ((ino as usize) - 1) * 256;
                let slot = &mut chunk0[off..off + 256];
                slot[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
                slot[0x04..0x08].copy_from_slice(&((data_blks.len() as u32) * 4096).to_le_bytes());
                slot[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
                for (i, &blk) in data_blks.iter().enumerate() {
                    slot[0x28 + i * 4..0x28 + (i + 1) * 4].copy_from_slice(&blk.to_le_bytes());
                }
            };

        // (a) Cross-inode shared dir data block fails closed during BOTH initial build and
        //     `diff_chunk_volumes_with_budget` head refresh (with warm base cache).
        {
            let mut base_c0 = [0u8; TIERED_CHUNK_SIZE];
            init_sb_and_bgd(&mut base_c0, 16);
            // Root (ino 2) -> block 10 with subdirs d1 (ino 12) and d2 (ino 13).
            fill_dir_block(
                &mut base_c0[10 * 4096..11 * 4096],
                &[(12, 2, b"d1"), (13, 2, b"d2")],
            );
            // Base: d1 -> block 11, d2 -> block 12 (distinct!).
            fill_dir_block(&mut base_c0[11 * 4096..12 * 4096], &[(20, 1, b"a.txt")]);
            fill_dir_block(&mut base_c0[12 * 4096..13 * 4096], &[(21, 1, b"b.txt")]);
            write_dir_inode_direct(&mut base_c0, EXT4_ROOT_INO, &[10]);
            write_dir_inode_direct(&mut base_c0, 12, &[11]);
            write_dir_inode_direct(&mut base_c0, 13, &[12]);
            for ino in [20u32, 21u32] {
                let off = 2 * 4096 + ((ino as usize) - 1) * 256;
                let slot = &mut base_c0[off..off + 256];
                slot[0x00..0x02].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
                slot[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
            }

            // Head: mutate BOTH d1 (ino 12) and d2 (ino 13) to point to shared block 13!
            let mut head_c0 = base_c0;
            fill_dir_block(
                &mut head_c0[13 * 4096..14 * 4096],
                &[(20, 1, b"shared.txt")],
            );
            write_dir_inode_direct(&mut head_c0, 12, &[13]);
            write_dir_inode_direct(&mut head_c0, 13, &[13]);

            let prov = Arc::new(MemChunkProvider::new());
            let mut base_map = SparseChunkMap::new(TIERED_CHUNK_SIZE as u64);
            base_map.chunks.insert(0, prov.insert_bytes(&base_c0));
            let base_map = Arc::new(base_map);

            let mut head_map = SparseChunkMap::new(TIERED_CHUNK_SIZE as u64);
            head_map.chunks.insert(0, prov.insert_bytes(&head_c0));
            let head_map = Arc::new(head_map);
            let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();

            let base_cache = InodePathCache::build_from_volume(&base_map, &dyn_prov).unwrap();
            assert_eq!(base_cache.path_to_ino.len(), 4);

            // Warm-cache head refresh must fail closed on cross-inode shared block 13!
            let err_head = diff_chunk_volumes_with_budget(
                &base_map,
                &dyn_prov,
                &head_map,
                &dyn_prov,
                Some(&base_cache),
                MAX_CACHE_ENTRIES,
            )
            .unwrap_err();
            assert!(
                matches!(err_head, KelsonError::Storage(ref s) if s.contains("duplicate directory data block 13")),
                "head refresh must fail closed on cross-inode shared dir data block 13, got {err_head:?}"
            );

            // Cold cache build on head also fails closed on block 13!
            let err_cold = InodePathCache::build_from_volume(&head_map, &dyn_prov).unwrap_err();
            assert!(
                matches!(err_cold, KelsonError::Storage(ref s) if s.contains("duplicate directory data block 13")),
                "cold build must fail closed on cross-inode shared dir data block 13, got {err_cold:?}"
            );
        }

        // (b) Dummy `(entry_ino == 0, rec_len == 8)` slot storm across DISTINCT physical dir blocks
        //     (2,100 blocks × 512 dummy slots/block = 1,075,200 raw records, 0 live entries) must
        //     fail closed cleanly via the raw-record cap instead of spinning billions of times.
        {
            let total_blocks = 2400u32; // 150 chunks * 16 blocks
            let mut c0 = [0u8; TIERED_CHUNK_SIZE];
            init_sb_and_bgd(&mut c0, total_blocks);

            // Root inode 2 uses a single depth-0 extent covering 2,100 distinct blocks (16..2116).
            {
                let root_off = 2 * 4096 + 256;
                let root = &mut c0[root_off..root_off + 256];
                root[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
                root[0x04..0x08].copy_from_slice(&(2100u32 * 4096).to_le_bytes());
                root[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
                root[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
                root[0x28..0x2A].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
                root[0x2A..0x2C].copy_from_slice(&1u16.to_le_bytes()); // eh_entries = 1
                root[0x2E..0x30].copy_from_slice(&0u16.to_le_bytes()); // eh_depth = 0
                root[0x28 + 12 + 4..0x28 + 12 + 6].copy_from_slice(&2100u16.to_le_bytes());
                root[0x28 + 12 + 8..0x28 + 12 + 12].copy_from_slice(&16u32.to_le_bytes());
            }

            // Build one 64 KiB chunk of 16 × 4 KiB blocks packed with `(entry_ino=0, rec_len=8)`.
            let mut dummy_chunk = [0u8; TIERED_CHUNK_SIZE];
            for b in 0..16 {
                let blk = &mut dummy_chunk[b * 4096..(b + 1) * 4096];
                for s in 0..512 {
                    let off = s * 8;
                    blk[off..off + 4].copy_from_slice(&0u32.to_le_bytes()); // entry_ino = 0
                    blk[off + 4..off + 6].copy_from_slice(&8u16.to_le_bytes()); // rec_len = 8
                }
            }

            let prov = Arc::new(MemChunkProvider::new());
            let mut map = SparseChunkMap::new((total_blocks as u64) * 4096);
            map.chunks.insert(0, prov.insert_bytes(&c0));
            let dummy_h = prov.insert_bytes(&dummy_chunk);
            for cidx in 1u32..150u32 {
                map.chunks.insert(cidx, dummy_h);
            }
            let map = Arc::new(map);
            let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();

            let err_cache = InodePathCache::build_from_volume(&map, &dyn_prov).unwrap_err();
            assert!(
                matches!(err_cache, KelsonError::InvalidArgument(ref s) if s.contains("raw record budget")),
                "dummy slot storm must fail closed on raw record budget in build_inode_path_cache, got {err_cache:?}"
            );

            let mut reader = ChunkMapExt4Reader::new(Arc::clone(&map), Arc::clone(&dyn_prov));
            let layout = Ext4Layout::read(&mut reader).unwrap();
            let mut rem_entries = MAX_CACHE_ENTRIES;
            let mut rem_raw = raw_dir_record_budget(MAX_CACHE_ENTRIES);
            let err_child = layout
                .read_dir_child_inodes(
                    &mut reader,
                    EXT4_ROOT_INO,
                    true,
                    &mut HashSet::new(),
                    &mut HashSet::new(),
                    &mut rem_entries,
                    &mut rem_raw,
                )
                .unwrap_err();
            assert!(
                matches!(err_child, KelsonError::InvalidArgument(ref s) if s.contains("raw record budget")),
                "dummy slot storm must fail closed on raw record budget in read_dir_child_inodes, got {err_child:?}"
            );
        }

        // (c) Deep dir chain with distinct blocks obeys traversal-wide `remaining_child_entries`
        //     budget and `dirs_only = true` retains only subdir entries in each frame map.
        {
            let total_blocks = 64u32; // 4 chunks * 16 blocks
            let mut img = vec![0u8; (total_blocks as usize) * 4096];
            let mut c0 = [0u8; TIERED_CHUNK_SIZE];
            init_sb_and_bgd(&mut c0, total_blocks);
            img[..TIERED_CHUNK_SIZE].copy_from_slice(&c0);

            // Populate live regular-file inode 50 referenced by `"f000".."f099"` (`ft = 1`).
            {
                let reg_off = 2 * 4096 + (50 - 1) * 256;
                let slot = &mut img[reg_off..reg_off + 256];
                slot[0x00..0x02].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
                slot[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
            }

            // Build depth-10 chain: ino 2 -> ino 12 -> ino 13 -> ... -> ino 21, each with a
            // distinct block 16..=25 holding 1 subdir `"d"` + 100 regular files `"f000".."f099"`.
            let chain_inos: [u32; 10] = [2, 12, 13, 14, 15, 16, 17, 18, 19, 20];
            for (idx, &ino) in chain_inos.iter().enumerate() {
                let blk_num = 16 + (idx as u32);
                let off = 2 * 4096 + ((ino as usize) - 1) * 256;
                let slot = &mut img[off..off + 256];
                slot[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
                slot[0x04..0x08].copy_from_slice(&4096u32.to_le_bytes());
                slot[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
                slot[0x28..0x2C].copy_from_slice(&blk_num.to_le_bytes());

                let mut owned_names: Vec<[u8; 4]> = Vec::with_capacity(100);
                for f in 0u32..100 {
                    owned_names.push([
                        b'f',
                        b'0' + ((f / 100) % 10) as u8,
                        b'0' + ((f / 10) % 10) as u8,
                        b'0' + (f % 10) as u8,
                    ]);
                }
                let mut entries: Vec<(u32, u8, &[u8])> = Vec::with_capacity(101);
                if idx + 1 < chain_inos.len() {
                    entries.push((chain_inos[idx + 1], 2, b"d"));
                }
                for name in &owned_names {
                    entries.push((50, 1, name.as_slice()));
                }
                fill_dir_block(
                    &mut img[(blk_num as usize) * 4096..((blk_num as usize) + 1) * 4096],
                    &entries,
                );
            }

            let prov = Arc::new(MemChunkProvider::new());
            let mut map = SparseChunkMap::new(img.len() as u64);
            for (cidx, chunk) in img.as_chunks::<TIERED_CHUNK_SIZE>().0.iter().enumerate() {
                map.chunks.insert(cidx as u32, prov.insert_bytes(chunk));
            }
            let mut reader = ChunkMapExt4Reader::new(Arc::new(map), prov);
            let layout = Ext4Layout::read(&mut reader).unwrap();

            let mut visited_meta = HashSet::new();
            let mut visited_data = HashSet::new();
            let mut rem_entries = 350usize; // fits 3 levels (303 entries), fails on 4th level (404 > 350)
            let mut rem_raw = raw_dir_record_budget(350);
            let mut maps = Vec::new();
            let mut hit_err = None;
            for &ino in &chain_inos {
                match layout.read_dir_child_inodes(
                    &mut reader,
                    ino,
                    true,
                    &mut visited_meta,
                    &mut visited_data,
                    &mut rem_entries,
                    &mut rem_raw,
                ) {
                    Ok(m) => {
                        // `dirs_only = true` retains ONLY `"d"` (1 entry, not 101)!
                        assert_eq!(m.len(), 1);
                        assert!(m.contains_key(b"d".as_slice()));
                        maps.push(m);
                    }
                    Err(e) => {
                        hit_err = Some(e);
                        break;
                    }
                }
            }
            assert_eq!(maps.len(), 3, "expected 3 levels within 350-entry budget");
            assert!(
                matches!(hit_err, Some(KelsonError::InvalidArgument(ref s)) if s.contains("exceeds entry budget")),
                "expected traversal-wide entry budget error on 4th level, got {hit_err:?}"
            );
        }
    }

    #[test]
    fn directory_unwritten_and_zero_length_extents_fail_closed() {
        let total_blocks = 64u32; // 4 chunks * 16 blocks
        let build_extent_dir_img = |ee_len: u16, dir_size_blocks: u32| -> Vec<u8> {
            let mut img = vec![0u8; (total_blocks as usize) * 4096];
            let sb = &mut img[1024..2048];
            sb[0x00..0x04].copy_from_slice(&128u32.to_le_bytes());
            sb[0x04..0x08].copy_from_slice(&total_blocks.to_le_bytes());
            sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
            sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes());
            sb[0x20..0x24].copy_from_slice(&total_blocks.to_le_bytes());
            sb[0x28..0x2C].copy_from_slice(&128u32.to_le_bytes());
            sb[0x38..0x3A].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
            sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
            sb[0x54..0x58].copy_from_slice(&11u32.to_le_bytes());
            sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
            sb[0x60..0x64].copy_from_slice(&EXT4_FEATURE_INCOMPAT_64BIT.to_le_bytes());
            sb[0xFE..0x100].copy_from_slice(&64u16.to_le_bytes());
            // BGD 0 at block 1: inode table at blocks 2..10.
            let bgd0 = &mut img[4096..4160];
            bgd0[0x08..0x0C].copy_from_slice(&2u32.to_le_bytes());

            let root_off = 2 * 4096 + 256;
            let root = &mut img[root_off..root_off + 256];
            root[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
            root[0x04..0x08].copy_from_slice(&(dir_size_blocks * 4096).to_le_bytes());
            root[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
            root[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
            root[0x28..0x2A].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
            root[0x2A..0x2C].copy_from_slice(&1u16.to_le_bytes()); // eh_entries = 1
            root[0x2E..0x30].copy_from_slice(&0u16.to_le_bytes()); // eh_depth = 0
            root[0x28 + 12 + 4..0x28 + 12 + 6].copy_from_slice(&ee_len.to_le_bytes());
            root[0x28 + 12 + 8..0x28 + 12 + 12].copy_from_slice(&16u32.to_le_bytes());

            // Fill block 16 with dummy `(entry_ino=0, rec_len=8)` slots.
            let blk = &mut img[16 * 4096..17 * 4096];
            for s in 0..512 {
                let off = s * 8;
                blk[off + 4..off + 6].copy_from_slice(&8u16.to_le_bytes());
            }
            img
        };

        let tmp = tempfile::tempdir().unwrap();
        for (label, ee_len, dir_blocks) in [
            ("unwritten_34868", 34_868u16, 2_100u32),
            ("unwritten_33768", 33_768u16, 1_000u32),
            ("zero_len", 0u16, 1u32),
        ] {
            let img = build_extent_dir_img(ee_len, dir_blocks);
            let prov = Arc::new(MemChunkProvider::new());
            let mut map = SparseChunkMap::new(img.len() as u64);
            for (cidx, chunk) in img.as_chunks::<TIERED_CHUNK_SIZE>().0.iter().enumerate() {
                map.chunks.insert(cidx as u32, prov.insert_bytes(chunk));
            }
            let map = Arc::new(map);
            let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();

            let err_cache = InodePathCache::build_from_volume(&map, &dyn_prov).unwrap_err();
            assert!(
                matches!(err_cache, KelsonError::Storage(ref s) if s.contains("invalid or unwritten ext4 directory extent length")),
                "{label}: build_from_volume must fail closed, got {err_cache:?}"
            );

            let img_path = tmp.path().join(format!("{label}.ext4"));
            fs::write(&img_path, &img).unwrap();
            let mut guard = Ext4FileWalkGuard::open(&img_path, MAX_CACHE_ENTRIES).unwrap();
            let err_prepare = guard
                .prepare_dir(EXT4_ROOT_INO, "test", "MAX", "/")
                .unwrap_err();
            assert!(
                matches!(err_prepare, KelsonError::Storage(ref s) if s.contains("invalid or unwritten ext4 directory extent length")),
                "{label}: prepare_dir must fail closed instead of returning Ok(empty), got {err_prepare:?}"
            );
        }
    }

    #[test]
    fn dir_parser_rejects_cross_ft_shadowing_corrupt_rec_len_name_len_and_accepts_htree_csum() {
        let total_blocks = 32u32; // 2 chunks * 16 blocks
        let make_base_img = || -> Vec<u8> {
            let mut img = vec![0u8; (total_blocks as usize) * 4096];
            let sb = &mut img[1024..2048];
            sb[0x00..0x04].copy_from_slice(&128u32.to_le_bytes());
            sb[0x04..0x08].copy_from_slice(&total_blocks.to_le_bytes());
            sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
            sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes());
            sb[0x20..0x24].copy_from_slice(&total_blocks.to_le_bytes());
            sb[0x28..0x2C].copy_from_slice(&128u32.to_le_bytes());
            sb[0x38..0x3A].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
            sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
            sb[0x54..0x58].copy_from_slice(&11u32.to_le_bytes());
            sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
            sb[0x60..0x64].copy_from_slice(&EXT4_FEATURE_INCOMPAT_64BIT.to_le_bytes());
            sb[0xFE..0x100].copy_from_slice(&64u16.to_le_bytes());
            let bgd0 = &mut img[4096..4160];
            bgd0[0x08..0x0C].copy_from_slice(&2u32.to_le_bytes());
            img
        };
        let write_dir_inode = |img: &mut [u8], ino: u32, data_blks: &[u32]| {
            let off = 2 * 4096 + ((ino as usize) - 1) * 256;
            let slot = &mut img[off..off + 256];
            slot[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
            slot[0x04..0x08].copy_from_slice(&((data_blks.len() as u32) * 4096).to_le_bytes());
            slot[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
            for (i, &blk) in data_blks.iter().enumerate() {
                slot[0x28 + i * 4..0x28 + (i + 1) * 4].copy_from_slice(&blk.to_le_bytes());
            }
        };
        let check_both_reject = |img: &[u8], expected_substr: &str, label: &str| {
            let prov = Arc::new(MemChunkProvider::new());
            let mut map = SparseChunkMap::new(img.len() as u64);
            for (cidx, chunk) in img.as_chunks::<TIERED_CHUNK_SIZE>().0.iter().enumerate() {
                map.chunks.insert(cidx as u32, prov.insert_bytes(chunk));
            }
            let map = Arc::new(map);
            let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();

            let err_cache = InodePathCache::build_from_volume(&map, &dyn_prov).unwrap_err();
            assert!(
                matches!(err_cache, KelsonError::InvalidArgument(ref s) if s.contains(expected_substr)),
                "{label}: read_raw_dir_children must reject with {expected_substr:?}, got {err_cache:?}"
            );

            let mut reader = ChunkMapExt4Reader::new(Arc::clone(&map), Arc::clone(&dyn_prov));
            let layout = Ext4Layout::read(&mut reader).unwrap();
            let mut rem_entries = MAX_CACHE_ENTRIES;
            let mut rem_raw = raw_dir_record_budget(MAX_CACHE_ENTRIES);
            let err_dirs_only = layout
                .read_dir_child_inodes(
                    &mut reader,
                    EXT4_ROOT_INO,
                    true,
                    &mut HashSet::new(),
                    &mut HashSet::new(),
                    &mut rem_entries,
                    &mut rem_raw,
                )
                .unwrap_err();
            assert!(
                matches!(err_dirs_only, KelsonError::InvalidArgument(ref s) if s.contains(expected_substr)),
                "{label}: read_dir_child_inodes(dirs_only=true) must reject with {expected_substr:?}, got {err_dirs_only:?}"
            );
        };

        // (a) Cross-`ft` duplicate-name decoy shadowing: `ft=1` pointing to S_IFDIR inode 20
        //     followed by decoy `ft=2` pointing to empty S_IFDIR inode 30 with the same name `"evil"`.
        {
            let mut img = make_base_img();
            write_dir_inode(&mut img, EXT4_ROOT_INO, &[16]);
            write_dir_inode(&mut img, 20, &[]); // unvalidated dir target
            write_dir_inode(&mut img, 30, &[]); // empty decoy dir
            let blk = &mut img[16 * 4096..17 * 4096];
            // Entry 1: ("evil", ino=20, ft=1), rec_len=12
            blk[0..4].copy_from_slice(&20u32.to_le_bytes());
            blk[4..6].copy_from_slice(&12u16.to_le_bytes());
            blk[6] = 4;
            blk[7] = 1; // ft=1 (regular file lie!)
            blk[8..12].copy_from_slice(b"evil");
            // Entry 2: ("evil", ino=30, ft=2), rec_len=4084
            blk[12..16].copy_from_slice(&30u32.to_le_bytes());
            blk[16..18].copy_from_slice(&(4096u16 - 12).to_le_bytes());
            blk[18] = 4;
            blk[19] = 2; // ft=2 (decoy dir)
            blk[20..24].copy_from_slice(b"evil");
            check_both_reject(
                &img,
                "duplicate directory entry name",
                "cross-ft duplicate shadowing",
            );
        }

        // (b) Corrupt `rec_len > block_size - off` (rec_len = 8000 in block 0 + decoy in block 1).
        {
            let mut img = make_base_img();
            write_dir_inode(&mut img, EXT4_ROOT_INO, &[16, 17]);
            write_dir_inode(&mut img, 20, &[]);
            write_dir_inode(&mut img, 30, &[]);
            let blk0 = &mut img[16 * 4096..17 * 4096];
            blk0[0..4].copy_from_slice(&20u32.to_le_bytes());
            blk0[4..6].copy_from_slice(&8000u16.to_le_bytes()); // > 4096!
            blk0[6] = 4;
            blk0[7] = 2;
            blk0[8..12].copy_from_slice(b"evil");
            let blk1 = &mut img[17 * 4096..18 * 4096];
            blk1[0..4].copy_from_slice(&30u32.to_le_bytes());
            blk1[4..6].copy_from_slice(&4096u16.to_le_bytes());
            blk1[6] = 4;
            blk1[7] = 2;
            blk1[8..12].copy_from_slice(b"evil");
            check_both_reject(
                &img,
                "corrupt ext4 directory record length",
                "rec_len > block_size - off",
            );
        }

        // (b2) Trailing bytes (`off != block_size` at block end: 4092/4096).
        {
            let mut img = make_base_img();
            write_dir_inode(&mut img, EXT4_ROOT_INO, &[16]);
            let blk0 = &mut img[16 * 4096..17 * 4096];
            blk0[0..4].copy_from_slice(&20u32.to_le_bytes());
            blk0[4..6].copy_from_slice(&4092u16.to_le_bytes()); // leaves 4 trailing bytes!
            blk0[6] = 4;
            blk0[7] = 1;
            blk0[8..12].copy_from_slice(b"file");
            check_both_reject(&img, "trailing bytes", "off != block_size trailing bytes");
        }

        // (c) Corrupt `8 + name_len > rec_len` (rec_len = 8, name_len = 4) + decoy entry.
        {
            let mut img = make_base_img();
            write_dir_inode(&mut img, EXT4_ROOT_INO, &[16]);
            write_dir_inode(&mut img, 20, &[]);
            write_dir_inode(&mut img, 30, &[]);
            let blk0 = &mut img[16 * 4096..17 * 4096];
            // Slot 0: ino=20, rec_len=8, name_len=4 (8 + 4 > 8!)
            blk0[0..4].copy_from_slice(&20u32.to_le_bytes());
            blk0[4..6].copy_from_slice(&8u16.to_le_bytes());
            blk0[6] = 4;
            blk0[7] = 2;
            blk0[8..12].copy_from_slice(b"evil");
            // Next slot at offset 8 would overlap name if not rejected.
            blk0[8..12].copy_from_slice(&30u32.to_le_bytes());
            blk0[12..14].copy_from_slice(&(4096u16 - 8).to_le_bytes());
            blk0[14] = 4;
            blk0[15] = 2;
            blk0[16..20].copy_from_slice(b"evil");
            check_both_reject(
                &img,
                "corrupt ext4 directory entry name length",
                "8 + name_len > rec_len",
            );
        }

        // (d) Real `mke2fs` large directories with `dir_index` htree (`EXT4_INDEX_FL = 0x1000`) +
        //     `metadata_csum` (both 4 KiB 1-level htree AND 1 KiB 2-level htree with internal
        //     `dx_node` blocks) succeed cleanly across cache build, prepare_dir, and list_dir.
        const EXT4_INDEX_FL: u32 = 0x0000_1000;
        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };
        let Ok(e2fsck) = locate_tool("e2fsck") else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();

        for (label, block_size_arg, num_files, inodes_arg, img_size_arg) in [
            ("htree_4k_csum", "4096", 400usize, "1024", "16M"),
            ("htree_1k_2level_csum", "1024", 2_200usize, "4096", "8M"),
        ] {
            let src = tmp.path().join(label);
            let many = src.join("many");
            fs::create_dir_all(&many).unwrap();
            for i in 0..num_files {
                fs::write(
                    many.join(format!("file_{i:04}_long_name_for_htree_csum.txt")),
                    b"x",
                )
                .unwrap();
            }
            let img = tmp.path().join(format!("{label}.ext4"));
            let mk = Command::new(&mke2fs)
                .args([
                    "-t",
                    "ext4",
                    "-b",
                    block_size_arg,
                    "-N",
                    inodes_arg,
                    "-O",
                    "^has_journal,dir_index,metadata_csum",
                    "-d",
                    &src.to_string_lossy(),
                    "-F",
                    "--",
                    &img.to_string_lossy(),
                    img_size_arg,
                ])
                .output()
                .unwrap();
            assert!(
                mk.status.success(),
                "{label}: mke2fs failed: {}",
                String::from_utf8_lossy(&mk.stderr)
            );
            // Optimize directories with `e2fsck -fyD` so `EXT4_INDEX_FL` htree blocks are built.
            let fsck = Command::new(&e2fsck)
                .args(["-fyD", &img.to_string_lossy()])
                .output()
                .unwrap();
            let code = fsck.status.code().unwrap_or(-1);
            assert!(
                code == 0 || code == 1,
                "{label}: e2fsck -fyD failed ({code}): {}",
                String::from_utf8_lossy(&fsck.stderr)
            );

            // Confirm `EXT4_INDEX_FL` is genuinely enabled on `/many`.
            let mut raw_reader = FileRawExt4Reader::open(&img).unwrap();
            let layout = Ext4Layout::read(&mut raw_reader).unwrap();
            let many_ino = layout
                .lookup_path_inode(&mut raw_reader, "many")
                .unwrap()
                .expect("/many inode");
            let many_raw = layout.read_raw_inode(&mut raw_reader, many_ino).unwrap();
            let many_flags = read_u32le(&many_raw, 0x20);
            assert_ne!(
                many_flags & EXT4_INDEX_FL,
                0,
                "{label}: expected EXT4_INDEX_FL (0x1000) to be set on /many, got flags 0x{many_flags:x}"
            );

            // `Ext4FileWalkGuard::prepare_dir` passes on root and `/many`.
            let mut guard = Ext4FileWalkGuard::open(&img, MAX_CACHE_ENTRIES).unwrap();
            let root_dirs = guard.prepare_dir(EXT4_ROOT_INO, label, "MAX", "/").unwrap();
            assert_eq!(root_dirs.get(b"many".as_slice()), Some(&many_ino));
            let sub_dirs = guard.prepare_dir(many_ino, label, "MAX", "/many").unwrap();
            assert!(sub_dirs.is_empty());

            // `InodePathCache::build_from_volume` and `ZeroVmExt4Volume::list_dir` succeed with
            // exact file count.
            let prov = Arc::new(MemChunkProvider::new());
            let map = ingest_into_shared(&img, &prov);
            let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();
            let cache = InodePathCache::build_from_volume(&map, &dyn_prov).unwrap();
            assert_eq!(
                cache.dir_children[&many_ino].len(),
                num_files,
                "{label}: InodePathCache must parse all htree+csum entries"
            );
            let vol = ZeroVmExt4Volume::new(Arc::clone(&map), Arc::clone(&dyn_prov));
            let listed = vol.list_dir("many", false).unwrap();
            assert_eq!(listed.len(), num_files);
        }
    }

    #[test]
    fn diff_chunk_volumes_bounds_shared_file_metadata_trees_and_propagates_errors() {
        let total_blocks = 256u32; // 16 chunks * 16 blocks = 1 MiB
        let init_sb_and_bgd = |img: &mut [u8]| {
            let sb = &mut img[1024..2048];
            sb[0x00..0x04].copy_from_slice(&256u32.to_le_bytes()); // 16 itable blocks * 16 inodes = 256
            sb[0x04..0x08].copy_from_slice(&total_blocks.to_le_bytes());
            sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
            sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // 4 KiB
            sb[0x20..0x24].copy_from_slice(&total_blocks.to_le_bytes());
            sb[0x28..0x2C].copy_from_slice(&256u32.to_le_bytes());
            sb[0x38..0x3A].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
            sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
            sb[0x54..0x58].copy_from_slice(&11u32.to_le_bytes());
            sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
            sb[0x60..0x64].copy_from_slice(&EXT4_FEATURE_INCOMPAT_64BIT.to_le_bytes());
            sb[0xFE..0x100].copy_from_slice(&64u16.to_le_bytes());
            // BGD 0 at block 1: inode table at blocks 2..18 (256 inodes).
            let bgd0 = &mut img[4096..4160];
            bgd0[0x08..0x0C].copy_from_slice(&2u32.to_le_bytes());
        };
        let fill_dir_block = |blk: &mut [u8], entries: &[(u32, u8, [u8; 4])]| {
            let mut off = 0usize;
            for (idx, &(ino, ft, name)) in entries.iter().enumerate() {
                let is_last = idx + 1 == entries.len();
                let rec_len: u16 = if is_last {
                    (blk.len() - off) as u16
                } else {
                    12
                };
                blk[off..off + 4].copy_from_slice(&ino.to_le_bytes());
                blk[off + 4..off + 6].copy_from_slice(&rec_len.to_le_bytes());
                blk[off + 6] = 4;
                blk[off + 7] = ft;
                blk[off + 8..off + 12].copy_from_slice(&name);
                off += usize::from(rec_len);
            }
        };
        let write_dir_inode = |img: &mut [u8], ino: u32, blk: u32| {
            let off = 2 * 4096 + ((ino as usize) - 1) * 256;
            let slot = &mut img[off..off + 256];
            slot[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
            slot[0x04..0x08].copy_from_slice(&4096u32.to_le_bytes());
            slot[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
            slot[0x28..0x2C].copy_from_slice(&blk.to_le_bytes());
        };
        let make_maps = |base_img: &[u8], head_img: &[u8]| {
            let prov = Arc::new(MemChunkProvider::new());
            let mut base_map = SparseChunkMap::new(base_img.len() as u64);
            let mut head_map = SparseChunkMap::new(head_img.len() as u64);
            for (cidx, chunk) in base_img
                .as_chunks::<TIERED_CHUNK_SIZE>()
                .0
                .iter()
                .enumerate()
            {
                base_map
                    .chunks
                    .insert(cidx as u32, prov.insert_bytes(chunk));
            }
            for (cidx, chunk) in head_img
                .as_chunks::<TIERED_CHUNK_SIZE>()
                .0
                .iter()
                .enumerate()
            {
                head_map
                    .chunks
                    .insert(cidx as u32, prov.insert_bytes(chunk));
            }
            (Arc::new(base_map), Arc::new(head_map), prov)
        };

        // (a) 100 regular-file inodes sharing a double-indirect metadata tree (block 20 -> 64
        //     distinct single-indirect blocks 21..85) with 1 touched inode + 1 unexplained block
        //     change must reject on the 2nd inode instead of amplifying 100x.
        {
            let mut base_img = vec![0u8; (total_blocks as usize) * 4096];
            init_sb_and_bgd(&mut base_img);
            write_dir_inode(&mut base_img, EXT4_ROOT_INO, 18);

            // Root dir holds touched inode 12 ("t000") + 100 regular files ino 20..120 ("f000".."f099").
            let mut dir_entries = Vec::with_capacity(101);
            dir_entries.push((12u32, 1u8, *b"t000"));
            for i in 0u32..100 {
                let name = [
                    b'f',
                    b'0' + ((i / 100) % 10) as u8,
                    b'0' + ((i / 10) % 10) as u8,
                    b'0' + (i % 10) as u8,
                ];
                dir_entries.push((20 + i, 1u8, name));
            }
            fill_dir_block(&mut base_img[18 * 4096..19 * 4096], &dir_entries);

            // Touched inode 12: small regular file on block 19.
            {
                let off = 2 * 4096 + (12 - 1) * 256;
                let slot = &mut base_img[off..off + 256];
                slot[0x00..0x02].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
                slot[0x04..0x08].copy_from_slice(&4u32.to_le_bytes());
                slot[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
                slot[0x28..0x2C].copy_from_slice(&19u32.to_le_bytes());
            }

            // Double-indirect root at block 20 pointing to 64 distinct single-indirect blocks 21..85.
            {
                let dind = &mut base_img[20 * 4096..21 * 4096];
                for i in 0u32..64 {
                    dind[(i as usize) * 4..(i as usize + 1) * 4]
                        .copy_from_slice(&(21 + i).to_le_bytes());
                }
            }
            // All 100 regular-file inodes 20..120 share double-indirect root block 20!
            for ino in 20u32..120u32 {
                let off = 2 * 4096 + ((ino as usize) - 1) * 256;
                let slot = &mut base_img[off..off + 256];
                slot[0x00..0x02].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
                slot[0x04..0x08].copy_from_slice(&4096u32.to_le_bytes());
                slot[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
                slot[0x28 + 52..0x28 + 56].copy_from_slice(&20u32.to_le_bytes()); // double-indirect = 20
            }

            let mut head_img = base_img.clone();
            // Touch inode 12's mtime so `changed_inos` is non-empty.
            let ino12_off = 2 * 4096 + (12 - 1) * 256;
            head_img[ino12_off + 0x10..ino12_off + 0x14].copy_from_slice(&42u32.to_le_bytes());
            // Flip 1 byte in unallocated block 240 so `unexplained_blocks` is non-empty!
            head_img[240 * 4096] = 0xAA;

            let (base_map, head_map, prov) = make_maps(&base_img, &head_img);
            let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();
            let base_cache = InodePathCache::build_from_volume(&base_map, &dyn_prov).unwrap();
            prov.reset_read_count();

            let err = diff_chunk_volumes(
                &base_map,
                &dyn_prov,
                &head_map,
                &dyn_prov,
                Some(&base_cache),
            )
            .unwrap_err();
            assert!(
                matches!(err, KelsonError::Storage(ref s) if s.contains("indirect block cycle or duplicate block 20")),
                "shared regular-file indirect tree must fail closed immediately, got {err:?}"
            );
            assert!(
                prov.read_count() < 200,
                "traversal must halt on 2nd inode instead of re-reading shared tree 100x (reads={})",
                prov.read_count()
            );
        }

        // (b) 100 regular-file inodes sharing a depth-2 extent-index tree must also reject
        //     immediately on the 2nd inode.
        {
            let mut base_img = vec![0u8; (total_blocks as usize) * 4096];
            init_sb_and_bgd(&mut base_img);
            write_dir_inode(&mut base_img, EXT4_ROOT_INO, 18);

            let mut dir_entries = Vec::with_capacity(101);
            dir_entries.push((12u32, 1u8, *b"t000"));
            for i in 0u32..100 {
                let name = [
                    b'e',
                    b'0' + ((i / 100) % 10) as u8,
                    b'0' + ((i / 10) % 10) as u8,
                    b'0' + (i % 10) as u8,
                ];
                dir_entries.push((20 + i, 1u8, name));
            }
            fill_dir_block(&mut base_img[18 * 4096..19 * 4096], &dir_entries);

            // Touched inode 12.
            {
                let off = 2 * 4096 + (12 - 1) * 256;
                let slot = &mut base_img[off..off + 256];
                slot[0x00..0x02].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
                slot[0x04..0x08].copy_from_slice(&4u32.to_le_bytes());
                slot[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
                slot[0x28..0x2C].copy_from_slice(&19u32.to_le_bytes());
            }

            // Depth-1 extent index block 20 -> 32 depth-0 leaf blocks 21..53.
            {
                let idx_blk = &mut base_img[20 * 4096..21 * 4096];
                idx_blk[0..2].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
                idx_blk[2..4].copy_from_slice(&32u16.to_le_bytes());
                idx_blk[6..8].copy_from_slice(&1u16.to_le_bytes()); // eh_depth = 1
                for i in 0u32..32 {
                    let e = &mut idx_blk[(i as usize + 1) * 12..(i as usize + 2) * 12];
                    e[4..8].copy_from_slice(&(21 + i).to_le_bytes());
                }
            }
            for i in 0u32..32 {
                let leaf = &mut base_img[(21 + i as usize) * 4096..(22 + i as usize) * 4096];
                leaf[0..2].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
                leaf[2..4].copy_from_slice(&0u16.to_le_bytes());
                leaf[6..8].copy_from_slice(&0u16.to_le_bytes()); // eh_depth = 0
            }
            for ino in 20u32..120u32 {
                let off = 2 * 4096 + ((ino as usize) - 1) * 256;
                let slot = &mut base_img[off..off + 256];
                slot[0x00..0x02].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
                slot[0x04..0x08].copy_from_slice(&4096u32.to_le_bytes());
                slot[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
                slot[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
                slot[0x28..0x2A].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
                slot[0x2A..0x2C].copy_from_slice(&1u16.to_le_bytes());
                slot[0x2E..0x30].copy_from_slice(&2u16.to_le_bytes()); // eh_depth = 2
                slot[0x28 + 12 + 4..0x28 + 12 + 8].copy_from_slice(&20u32.to_le_bytes());
            }

            let mut head_img = base_img.clone();
            let ino12_off = 2 * 4096 + (12 - 1) * 256;
            head_img[ino12_off + 0x10..ino12_off + 0x14].copy_from_slice(&42u32.to_le_bytes());
            head_img[240 * 4096] = 0xBB;

            let (base_map, head_map, prov) = make_maps(&base_img, &head_img);
            let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();
            let base_cache = InodePathCache::build_from_volume(&base_map, &dyn_prov).unwrap();
            prov.reset_read_count();

            let err = diff_chunk_volumes(
                &base_map,
                &dyn_prov,
                &head_map,
                &dyn_prov,
                Some(&base_cache),
            )
            .unwrap_err();
            assert!(
                matches!(err, KelsonError::Storage(ref s) if s.contains("extent index cycle or duplicate block 20")),
                "shared regular-file extent-index tree must fail closed immediately, got {err:?}"
            );
            assert!(
                prov.read_count() < 200,
                "extent-index traversal must halt on 2nd inode instead of re-reading 100x (reads={})",
                prov.read_count()
            );
        }

        // (c) Accounted changed inode with a self-referential indirect block propagates the error
        //     instead of discarding it with `let _ =`.
        {
            let mut base_img = vec![0u8; (total_blocks as usize) * 4096];
            init_sb_and_bgd(&mut base_img);
            write_dir_inode(&mut base_img, EXT4_ROOT_INO, 18);
            fill_dir_block(&mut base_img[18 * 4096..19 * 4096], &[(12, 1, *b"loop")]);

            // Block 20 is a self-referential double-indirect block (points to itself).
            base_img[20 * 4096..20 * 4096 + 4].copy_from_slice(&20u32.to_le_bytes());
            {
                let off = 2 * 4096 + (12 - 1) * 256;
                let slot = &mut base_img[off..off + 256];
                slot[0x00..0x02].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
                slot[0x04..0x08].copy_from_slice(&4096u32.to_le_bytes());
                slot[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
                slot[0x28 + 52..0x28 + 56].copy_from_slice(&20u32.to_le_bytes());
            }

            let mut head_img = base_img.clone();
            let ino12_off = 2 * 4096 + (12 - 1) * 256;
            head_img[ino12_off + 0x10..ino12_off + 0x14].copy_from_slice(&99u32.to_le_bytes());
            head_img[240 * 4096] = 0xCC;

            let (base_map, head_map, prov) = make_maps(&base_img, &head_img);
            let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();
            let base_cache = InodePathCache::build_from_volume(&base_map, &dyn_prov).unwrap();

            let err = diff_chunk_volumes(
                &base_map,
                &dyn_prov,
                &head_map,
                &dyn_prov,
                Some(&base_cache),
            )
            .unwrap_err();
            assert!(
                matches!(err, KelsonError::Storage(ref s) if s.contains("indirect block cycle or duplicate block 20")),
                "accounted_inos error must be propagated instead of discarded, got {err:?}"
            );
        }

        // (d) Legitimate deleted inode in `head` (i_links_count == 0, i_dtime != 0) retaining stale
        //     i_block pointing to a metadata block reused by a newly created live file in `head`
        //     must NOT trigger a false-positive duplicate-metadata error.
        {
            let tmp = tempfile::tempdir().unwrap();
            let src = tmp.path().join("src_reuse");
            fs::create_dir_all(&src).unwrap();
            fs::write(src.join("old.txt"), b"old-data\n").unwrap();
            let img_a = tmp.path().join("reuse_a.ext4");
            create_thin_ext4_from_dir(Some(&src), &img_a, 16 * 1024 * 1024, 1000, 1000).unwrap();
            let img_b = tmp.path().join("reuse_b.ext4");
            copy_sparse(&img_a, &img_b);
            let new_f = tmp.path().join("new.txt");
            fs::write(&new_f, b"new-data\n").unwrap();
            run_debugfs_script(
                &img_b,
                &format!("rm /old.txt\nwrite \"{}\" /new.txt\n", new_f.display()),
            );

            let prov = Arc::new(MemChunkProvider::new());
            let map_a = ingest_into_shared(&img_a, &prov);
            let map_b = ingest_into_shared(&img_b, &prov);
            let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();
            let res = diff_chunk_volumes(&map_a, &dyn_prov, &map_b, &dyn_prov, None).unwrap();
            let by_path: BTreeMap<String, ChangeStatus> = res
                .changes
                .iter()
                .map(|c| (c.path.clone(), c.status))
                .collect();
            assert_eq!(by_path.get("old.txt"), Some(&ChangeStatus::Deleted));
            assert_eq!(by_path.get("new.txt"), Some(&ChangeStatus::Added));
        }
    }

    #[test]
    fn round6f_extent_contiguity_past_isize_and_indirect_sparse_oob_trailing_fail_closed() {
        let total_blocks = 64u32;
        let mut img = vec![0u8; (total_blocks as usize) * 4096];
        {
            let sb = &mut img[1024..2048];
            sb[0x00..0x04].copy_from_slice(&128u32.to_le_bytes());
            sb[0x04..0x08].copy_from_slice(&total_blocks.to_le_bytes());
            sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
            sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // 4 KiB
            sb[0x20..0x24].copy_from_slice(&total_blocks.to_le_bytes());
            sb[0x28..0x2C].copy_from_slice(&128u32.to_le_bytes());
            sb[0x38..0x3A].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
            sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
            sb[0x54..0x58].copy_from_slice(&11u32.to_le_bytes());
            sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
            sb[0x60..0x64].copy_from_slice(&EXT4_FEATURE_INCOMPAT_64BIT.to_le_bytes());
            sb[0xFE..0x100].copy_from_slice(&64u16.to_le_bytes());
            let bgd0 = &mut img[4096..4160];
            bgd0[0x08..0x0C].copy_from_slice(&2u32.to_le_bytes());
        }
        // Single-indirect block 40 with a hole at slot 1 (slot 0 = 41, slot 1 = 0, slot 2 = 42).
        img[40 * 4096..40 * 4096 + 4].copy_from_slice(&41u32.to_le_bytes());
        img[40 * 4096 + 8..40 * 4096 + 12].copy_from_slice(&42u32.to_le_bytes());
        // Single-indirect block 43 with OOB pointer at slot 0 (9999).
        img[43 * 4096..43 * 4096 + 4].copy_from_slice(&9999u32.to_le_bytes());
        // Single-indirect block 44 with valid slot 0 (45) and trailing non-zero slot 1 (46) past i_size.
        img[44 * 4096..44 * 4096 + 4].copy_from_slice(&45u32.to_le_bytes());
        img[44 * 4096 + 4..44 * 4096 + 8].copy_from_slice(&46u32.to_le_bytes());

        let prov = Arc::new(MemChunkProvider::new());
        let mut map = SparseChunkMap::new(img.len() as u64);
        for (cidx, chunk) in img.as_chunks::<TIERED_CHUNK_SIZE>().0.iter().enumerate() {
            map.chunks.insert(cidx as u32, prov.insert_bytes(chunk));
        }
        let mut reader = ChunkMapExt4Reader::new(Arc::new(map), prov);
        let layout = Ext4Layout::read(&mut reader).unwrap();

        let make_ext_inode = |size_blocks: u32, extents: &[(u32, u16, u32)]| -> Vec<u8> {
            let mut ino = vec![0u8; 256];
            ino[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
            ino[0x04..0x08].copy_from_slice(&(size_blocks * 4096).to_le_bytes());
            ino[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
            ino[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
            ino[0x28..0x2A].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
            ino[0x2A..0x2C].copy_from_slice(&(extents.len() as u16).to_le_bytes());
            ino[0x2E..0x30].copy_from_slice(&0u16.to_le_bytes());
            for (i, &(ee_block, ee_len, start)) in extents.iter().enumerate() {
                let base = 0x28 + (i + 1) * 12;
                ino[base..base + 4].copy_from_slice(&ee_block.to_le_bytes());
                ino[base + 4..base + 6].copy_from_slice(&ee_len.to_le_bytes());
                ino[base + 8..base + 12].copy_from_slice(&start.to_le_bytes());
            }
            ino
        };

        // 1. Leading hole (ee_block = 1 instead of 0) fails closed.
        let err = collect_inode_blocks(
            &layout,
            &mut reader,
            &make_ext_inode(2, &[(1, 2, 20)]),
            &mut HashSet::new(),
            &mut HashSet::new(),
        )
        .unwrap_err();
        assert!(matches!(err, KelsonError::Storage(ref s) if s.contains("non-contiguous")));

        // 2. Mid-directory logical gap (0..1, 2..3) fails closed.
        let err = collect_inode_blocks(
            &layout,
            &mut reader,
            &make_ext_inode(2, &[(0, 1, 20), (2, 1, 21)]),
            &mut HashSet::new(),
            &mut HashSet::new(),
        )
        .unwrap_err();
        assert!(matches!(err, KelsonError::Storage(ref s) if s.contains("non-contiguous")));

        // 3. Overlapping logical extents (0..2, 1..2) fails closed.
        let err = collect_inode_blocks(
            &layout,
            &mut reader,
            &make_ext_inode(3, &[(0, 2, 20), (1, 1, 22)]),
            &mut HashSet::new(),
            &mut HashSet::new(),
        )
        .unwrap_err();
        assert!(matches!(err, KelsonError::Storage(ref s) if s.contains("non-contiguous")));

        // 4. Hidden Extent 1 past i_size (total_blocks = 1, Ext0 = 0..1, Ext1 = 1..2) fails closed
        //    instead of returning early (closing HTREE `find_extent_for_block` past-i_size bypass).
        let err = collect_inode_blocks(
            &layout,
            &mut reader,
            &make_ext_inode(1, &[(0, 1, 20), (1, 1, 21)]),
            &mut HashSet::new(),
            &mut HashSet::new(),
        )
        .unwrap_err();
        assert!(matches!(err, KelsonError::Storage(ref s) if s.contains("exceeds i_size")));

        // 5. Single extent extending past i_size (total_blocks = 1, Ext0 = 0..2) fails closed.
        let err = collect_inode_blocks(
            &layout,
            &mut reader,
            &make_ext_inode(1, &[(0, 2, 20)]),
            &mut HashSet::new(),
            &mut HashSet::new(),
        )
        .unwrap_err();
        assert!(matches!(err, KelsonError::Storage(ref s) if s.contains("exceeds i_size")));

        // 6. Contiguous extents matching i_size exactly succeed.
        let ok_blks = collect_inode_blocks(
            &layout,
            &mut reader,
            &make_ext_inode(3, &[(0, 2, 20), (2, 1, 25)]),
            &mut HashSet::new(),
            &mut HashSet::new(),
        )
        .unwrap();
        assert_eq!(ok_blks, vec![20, 21, 25]);

        // 7. Indirect direct-slot hole (`i_block[0] = 0, i_block[1] = 20, i_block[2] = 21`) fails closed.
        let mut ind_hole = vec![0u8; 256];
        ind_hole[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
        ind_hole[0x04..0x08].copy_from_slice(&(2u32 * 4096).to_le_bytes());
        ind_hole[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
        ind_hole[0x28 + 4..0x28 + 8].copy_from_slice(&20u32.to_le_bytes());
        ind_hole[0x28 + 8..0x28 + 12].copy_from_slice(&21u32.to_le_bytes());
        assert!(
            collect_inode_blocks(
                &layout,
                &mut reader,
                &ind_hole,
                &mut HashSet::new(),
                &mut HashSet::new(),
            )
            .is_err()
        );

        // 8. Indirect OOB direct pointer (`i_block[0] = 9999`) fails closed.
        let mut ind_oob = vec![0u8; 256];
        ind_oob[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
        ind_oob[0x04..0x08].copy_from_slice(&4096u32.to_le_bytes());
        ind_oob[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
        ind_oob[0x28..0x2C].copy_from_slice(&9999u32.to_le_bytes());
        assert!(
            collect_inode_blocks(
                &layout,
                &mut reader,
                &ind_oob,
                &mut HashSet::new(),
                &mut HashSet::new(),
            )
            .is_err()
        );

        // 9. Indirect trailing non-zero direct pointer past i_size fails closed.
        let mut ind_trail = vec![0u8; 256];
        ind_trail[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
        ind_trail[0x04..0x08].copy_from_slice(&4096u32.to_le_bytes());
        ind_trail[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
        ind_trail[0x28..0x2C].copy_from_slice(&20u32.to_le_bytes());
        ind_trail[0x28 + 4..0x28 + 8].copy_from_slice(&21u32.to_le_bytes());
        assert!(
            collect_inode_blocks(
                &layout,
                &mut reader,
                &ind_trail,
                &mut HashSet::new(),
                &mut HashSet::new(),
            )
            .is_err()
        );

        // 10. Single-indirect block with hole (blk 40), OOB (blk 43), and trailing non-zero (blk 44) all fail closed.
        for (single_blk, total_blks, label) in [
            (40u32, 14u32, "single_indirect_hole"),
            (43u32, 13u32, "single_indirect_oob"),
            (44u32, 13u32, "single_indirect_trailing"),
        ] {
            let mut ino = vec![0u8; 256];
            ino[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
            ino[0x04..0x08].copy_from_slice(&(total_blks * 4096).to_le_bytes());
            ino[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
            for i in 0u32..12 {
                let off = 0x28 + (i as usize) * 4;
                ino[off..off + 4].copy_from_slice(&(20 + i).to_le_bytes());
            }
            ino[0x28 + 48..0x28 + 52].copy_from_slice(&single_blk.to_le_bytes());
            assert!(
                collect_inode_blocks(
                    &layout,
                    &mut reader,
                    &ino,
                    &mut HashSet::new(),
                    &mut HashSet::new(),
                )
                .is_err(),
                "{label} must fail closed"
            );
        }
    }

    #[test]
    fn round6f_dir_rejects_slash_nul_and_ft_inode_mode_contradiction() {
        let total_blocks = 32u32;
        let make_base = || -> Vec<u8> {
            let mut img = vec![0u8; (total_blocks as usize) * 4096];
            let sb = &mut img[1024..2048];
            sb[0x00..0x04].copy_from_slice(&128u32.to_le_bytes());
            sb[0x04..0x08].copy_from_slice(&total_blocks.to_le_bytes());
            sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
            sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes());
            sb[0x20..0x24].copy_from_slice(&total_blocks.to_le_bytes());
            sb[0x28..0x2C].copy_from_slice(&128u32.to_le_bytes());
            sb[0x38..0x3A].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
            sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
            sb[0x54..0x58].copy_from_slice(&11u32.to_le_bytes());
            sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
            sb[0x60..0x64].copy_from_slice(&EXT4_FEATURE_INCOMPAT_64BIT.to_le_bytes());
            sb[0xFE..0x100].copy_from_slice(&64u16.to_le_bytes());
            let bgd0 = &mut img[4096..4160];
            bgd0[0x08..0x0C].copy_from_slice(&2u32.to_le_bytes());
            // Root inode 2 -> block 16.
            let root_off = 2 * 4096 + 256;
            img[root_off..root_off + 2].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
            img[root_off + 4..root_off + 8].copy_from_slice(&4096u32.to_le_bytes());
            img[root_off + 0x1A..root_off + 0x1C].copy_from_slice(&2u16.to_le_bytes());
            img[root_off + 0x28..root_off + 0x2C].copy_from_slice(&16u32.to_le_bytes());
            // Live regular file inode 20.
            let reg_off = 2 * 4096 + (20 - 1) * 256;
            img[reg_off..reg_off + 2].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
            img[reg_off + 0x1A..reg_off + 0x1C].copy_from_slice(&1u16.to_le_bytes());
            // Live empty directory inode 21 (pointing to empty block 17 with valid rec_len=4096).
            let dir_off = 2 * 4096 + (21 - 1) * 256;
            img[dir_off..dir_off + 2].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
            img[dir_off + 4..dir_off + 8].copy_from_slice(&4096u32.to_le_bytes());
            img[dir_off + 0x1A..dir_off + 0x1C].copy_from_slice(&2u16.to_le_bytes());
            img[dir_off + 0x28..dir_off + 0x2C].copy_from_slice(&17u32.to_le_bytes());
            img[17 * 4096 + 4..17 * 4096 + 6].copy_from_slice(&4096u16.to_le_bytes());
            img
        };
        let write_single_entry = |img: &mut [u8], ino: u32, ft: u8, name: &[u8]| {
            let blk = &mut img[16 * 4096..17 * 4096];
            blk[0..4].copy_from_slice(&ino.to_le_bytes());
            blk[4..6].copy_from_slice(&4096u16.to_le_bytes());
            blk[6] = name.len() as u8;
            blk[7] = ft;
            blk[8..8 + name.len()].copy_from_slice(name);
        };
        let to_vol = |img: &[u8]| -> (Arc<SparseChunkMap>, Arc<dyn ChunkReadProvider>) {
            let prov = Arc::new(MemChunkProvider::new());
            let mut map = SparseChunkMap::new(img.len() as u64);
            for (cidx, chunk) in img.as_chunks::<TIERED_CHUNK_SIZE>().0.iter().enumerate() {
                map.chunks.insert(cidx as u32, prov.insert_bytes(chunk));
            }
            (Arc::new(map), prov)
        };

        // 1. Slash '/' and NUL '\0' in entry names rejected by BOTH read_raw_dir_children and read_dir_child_inodes.
        for (label, bad_name) in [("slash", b"a/b".as_slice()), ("nul", b"a\0b".as_slice())] {
            let mut img = make_base();
            write_single_entry(&mut img, 20, 1, bad_name);
            let (map, prov) = to_vol(&img);
            let err_cache = InodePathCache::build_from_volume(&map, &prov).unwrap_err();
            assert!(
                matches!(err_cache, KelsonError::InvalidArgument(ref s) if s.contains("'/' or NUL")),
                "{label}: build_from_volume must reject, got {err_cache:?}"
            );
            let mut reader = ChunkMapExt4Reader::new(Arc::clone(&map), Arc::clone(&prov));
            let layout = Ext4Layout::read(&mut reader).unwrap();
            let mut rem_e = MAX_CACHE_ENTRIES;
            let mut rem_r = raw_dir_record_budget(MAX_CACHE_ENTRIES);
            let err_dir = layout
                .read_dir_child_inodes(
                    &mut reader,
                    EXT4_ROOT_INO,
                    false,
                    &mut HashSet::new(),
                    &mut HashSet::new(),
                    &mut rem_e,
                    &mut rem_r,
                )
                .unwrap_err();
            assert!(
                matches!(err_dir, KelsonError::InvalidArgument(ref s) if s.contains("'/' or NUL")),
                "{label}: read_dir_child_inodes must reject, got {err_dir:?}"
            );
        }

        // 2. Spoofed `ft` contradicting target inode `i_mode` fails closed in `read_raw_dir_children`.
        for (label, ino, ft) in [
            ("ft_reg_on_dir_inode", 21u32, 1u8),
            ("ft_dir_on_reg_inode", 20u32, 2u8),
            ("ft_fifo_on_dir_inode", 21u32, 5u8),
            ("ft_symlink_on_reg_inode", 20u32, 7u8),
        ] {
            let mut img = make_base();
            write_single_entry(&mut img, ino, ft, b"spoof");
            let (map, prov) = to_vol(&img);
            let err = InodePathCache::build_from_volume(&map, &prov).unwrap_err();
            assert!(
                matches!(err, KelsonError::InvalidArgument(ref s) if s.contains("contradicts target inode")),
                "{label}: must reject ft/i_mode mismatch, got {err:?}"
            );
        }

        // 3. `ft == 0` (UNKNOWN) derives exact `ZeroVmKind` from target inode `i_mode`.
        {
            let mut img = make_base();
            let blk = &mut img[16 * 4096..17 * 4096];
            blk[0..4].copy_from_slice(&20u32.to_le_bytes());
            blk[4..6].copy_from_slice(&12u16.to_le_bytes());
            blk[6] = 4;
            blk[7] = 0; // ft = UNKNOWN -> S_IFREG
            blk[8..12].copy_from_slice(b"freg");
            blk[12..16].copy_from_slice(&21u32.to_le_bytes());
            blk[16..18].copy_from_slice(&(4096u16 - 12).to_le_bytes());
            blk[18] = 4;
            blk[19] = 0; // ft = UNKNOWN -> S_IFDIR
            blk[20..24].copy_from_slice(b"sdir");
            let (map, prov) = to_vol(&img);
            let cache = InodePathCache::build_from_volume(&map, &prov).unwrap();
            assert_eq!(cache.path_to_ino.get("freg"), Some(&(20, ZeroVmKind::File)));
            assert_eq!(cache.path_to_ino.get("sdir"), Some(&(21, ZeroVmKind::Dir)));
        }
    }

    #[test]
    fn round6f_unreplayed_jbd2_journal_fails_closed_while_clean_journal_passes() {
        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src_j");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("hello.txt"), b"journal test\n").unwrap();

        let clean_img = tmp.path().join("clean_journal.ext4");
        let mk = Command::new(&mke2fs)
            .args([
                "-t",
                "ext4",
                "-b",
                "4096",
                "-O",
                "has_journal,^metadata_csum,^orphan_file,^inline_data,^ea_inode,^large_dir,^meta_bg,^encrypt,^casefold",
                "-d",
                &src.to_string_lossy(),
                "-F",
                "--",
                &clean_img.to_string_lossy(),
                "16M",
            ])
            .output()
            .unwrap();
        assert!(
            mk.status.success(),
            "mke2fs has_journal failed: {}",
            String::from_utf8_lossy(&mk.stderr)
        );

        // Clean journaled image (`HAS_JOURNAL = 1, RECOVERY = 0`) succeeds cleanly.
        let prov = Arc::new(MemChunkProvider::new());
        let clean_map = ingest_into_shared(&clean_img, &prov);
        let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();
        let clean_vol = ZeroVmExt4Volume::new(Arc::clone(&clean_map), Arc::clone(&dyn_prov));
        assert!(clean_vol.open_ext4().is_ok());
        assert_eq!(clean_vol.read_file("hello.txt").unwrap(), b"journal test\n");
        assert!(InodePathCache::build_from_volume(&clean_map, &dyn_prov).is_ok());

        // Set `EXT4_FEATURE_INCOMPAT_RECOVERY` (0x0004) at superblock offset 0x60 -> must fail closed!
        let dirty_img = tmp.path().join("dirty_journal.ext4");
        let mut raw = fs::read(&clean_img).unwrap();
        let mut incompat = u32::from_le_bytes(raw[1024 + 0x60..1024 + 0x64].try_into().unwrap());
        incompat |= EXT4_FEATURE_INCOMPAT_RECOVERY;
        raw[1024 + 0x60..1024 + 0x64].copy_from_slice(&incompat.to_le_bytes());
        fs::write(&dirty_img, &raw).unwrap();

        let dirty_map = ingest_into_shared(&dirty_img, &prov);
        let dirty_vol = ZeroVmExt4Volume::new(Arc::clone(&dirty_map), Arc::clone(&dyn_prov));
        let err_open = dirty_vol.open_ext4().unwrap_err();
        assert!(
            matches!(err_open, KelsonError::InvalidArgument(ref s) if s.contains("JBD2 journal")),
            "dirty journal open_ext4 must fail closed, got {err_open:?}"
        );
        assert!(matches!(
            dirty_vol.read_file("hello.txt"),
            Err(KelsonError::InvalidArgument(_))
        ));
        assert!(matches!(
            dirty_vol.list_dir("", true),
            Err(KelsonError::InvalidArgument(_))
        ));
        assert!(matches!(
            InodePathCache::build_from_volume(&dirty_map, &dyn_prov),
            Err(KelsonError::InvalidArgument(_))
        ));
        assert!(matches!(
            diff_chunk_volumes(&clean_map, &dyn_prov, &dirty_map, &dyn_prov, None),
            Err(KelsonError::InvalidArgument(_))
        ));
        assert!(matches!(
            Ext4FileWalkGuard::open(&dirty_img, MAX_CACHE_ENTRIES),
            Err(KelsonError::InvalidArgument(_))
        ));
    }

    #[test]
    fn round6f_htree_metadata_csum_corrupt_count_fails_closed_without_panic() {
        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };
        let Ok(e2fsck) = locate_tool("e2fsck") else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();

        let build_htree_img = |label: &str,
                               block_size_arg: &str,
                               num_files: usize,
                               inodes_arg: &str,
                               img_size_arg: &str|
         -> std::path::PathBuf {
            let src = tmp.path().join(label);
            let many = src.join("many");
            fs::create_dir_all(&many).unwrap();
            for i in 0..num_files {
                fs::write(
                    many.join(format!("file_{i:04}_long_name_for_htree_guard.txt")),
                    b"ok\n",
                )
                .unwrap();
            }
            let img = tmp.path().join(format!("{label}.ext4"));
            let mk = Command::new(&mke2fs)
                .args([
                    "-t",
                    "ext4",
                    "-b",
                    block_size_arg,
                    "-N",
                    inodes_arg,
                    "-O",
                    "^has_journal,dir_index,metadata_csum",
                    "-d",
                    &src.to_string_lossy(),
                    "-F",
                    "--",
                    &img.to_string_lossy(),
                    img_size_arg,
                ])
                .output()
                .unwrap();
            assert!(mk.status.success(), "{label}: mke2fs failed");
            let fsck = Command::new(&e2fsck)
                .args(["-fyD", &img.to_string_lossy()])
                .output()
                .unwrap();
            let code = fsck.status.code().unwrap_or(-1);
            assert!(
                code == 0 || code == 1,
                "{label}: e2fsck -fyD failed ({code})"
            );
            img
        };

        let sample_rel = "many/file_0000_long_name_for_htree_guard.txt";

        // (a) 4 KiB 1-level htree with `metadata_csum`: corrupt `dx_root` `count = 600` (offset 0x22).
        {
            let img = build_htree_img("htree_root_corrupt", "4096", 400, "1024", "16M");
            let mut raw_reader = FileRawExt4Reader::open(&img).unwrap();
            let layout = Ext4Layout::read(&mut raw_reader).unwrap();
            let many_ino = layout
                .lookup_path_inode(&mut raw_reader, "many")
                .unwrap()
                .unwrap();
            let many_raw = layout.read_raw_inode(&mut raw_reader, many_ino).unwrap();
            assert_ne!(read_u32le(&many_raw, 0x20) & EXT4_INDEX_FL, 0);
            let blocks = collect_inode_blocks(
                &layout,
                &mut raw_reader,
                &many_raw,
                &mut HashSet::new(),
                &mut HashSet::new(),
            )
            .unwrap();
            assert!(!blocks.is_empty());

            // Unpatched valid htree succeeds on stat + read_file + list_dir.
            let prov = Arc::new(MemChunkProvider::new());
            let ok_map = ingest_into_shared(&img, &prov);
            let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();
            let ok_vol = ZeroVmExt4Volume::new(Arc::clone(&ok_map), Arc::clone(&dyn_prov));
            assert_eq!(ok_vol.read_file(sample_rel).unwrap(), b"ok\n");
            assert_eq!(ok_vol.list_dir("many", false).unwrap().len(), 400);

            // Corrupt dx_root `count` at block 0 offset 0x22 to 600 (0x20 + 600*8 = 4832 > 4096).
            let mut raw_bytes = fs::read(&img).unwrap();
            let root_blk_off = (blocks[0] as usize) * (layout.block_size as usize);
            raw_bytes[root_blk_off + 0x22..root_blk_off + 0x24]
                .copy_from_slice(&600u16.to_le_bytes());
            let bad_img = tmp.path().join("htree_root_corrupt_bad.ext4");
            fs::write(&bad_img, &raw_bytes).unwrap();

            let bad_map = ingest_into_shared(&bad_img, &prov);
            let bad_vol = ZeroVmExt4Volume::new(Arc::clone(&bad_map), Arc::clone(&dyn_prov));
            assert!(matches!(
                bad_vol.stat(sample_rel),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("dx_root")
            ));
            assert!(matches!(
                bad_vol.read_file(sample_rel),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("dx_root")
            ));
            assert!(matches!(
                bad_vol.list_dir("many", false),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("dx_root")
            ));
            assert!(matches!(
                InodePathCache::build_from_volume(&bad_map, &dyn_prov),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("dx_root")
            ));
            let mut guard = Ext4FileWalkGuard::open(&bad_img, MAX_CACHE_ENTRIES).unwrap();
            assert!(matches!(
                guard.prepare_dir(many_ino, "test", "MAX", "/many"),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("dx_root")
            ));
            assert!(matches!(
                crate::ext4_bridge::read_file_from_ext4(&bad_img, sample_rel),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("dx_root")
            ));
            assert!(matches!(
                crate::ext4_bridge::read_file_from_ext4_reader(
                    Box::new(raw_bytes.clone()),
                    sample_rel
                ),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("dx_root")
            ));
        }

        // (b) 1 KiB 2-level htree with `metadata_csum`: corrupt internal `dx_node` `count = 600` (offset 0x0a).
        {
            let img = build_htree_img("htree_node_corrupt", "1024", 2_200, "4096", "8M");
            let mut raw_reader = FileRawExt4Reader::open(&img).unwrap();
            let layout = Ext4Layout::read(&mut raw_reader).unwrap();
            let many_ino = layout
                .lookup_path_inode(&mut raw_reader, "many")
                .unwrap()
                .unwrap();
            let many_raw = layout.read_raw_inode(&mut raw_reader, many_ino).unwrap();
            let blocks = collect_inode_blocks(
                &layout,
                &mut raw_reader,
                &many_raw,
                &mut HashSet::new(),
                &mut HashSet::new(),
            )
            .unwrap();
            let bs = layout.block_size as usize;
            let mut raw_bytes = fs::read(&img).unwrap();

            // Locate an internal `dx_node` (non-first block whose first `rec_len == block_size`).
            let dx_node_blk = blocks
                .iter()
                .skip(1)
                .copied()
                .find(|&blk| {
                    let off = (blk as usize) * bs;
                    usize::from(read_u16le(&raw_bytes, off + 4)) == bs
                })
                .expect("2-level 1 KiB htree must contain at least one dx_node block");

            // Unpatched valid 2-level htree succeeds on stat + read_file + list_dir.
            let prov = Arc::new(MemChunkProvider::new());
            let ok_map = ingest_into_shared(&img, &prov);
            let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();
            let ok_vol = ZeroVmExt4Volume::new(Arc::clone(&ok_map), Arc::clone(&dyn_prov));
            assert_eq!(ok_vol.read_file(sample_rel).unwrap(), b"ok\n");
            assert_eq!(ok_vol.list_dir("many", false).unwrap().len(), 2_200);

            // Corrupt dx_node `count` at offset 0x0a to 600 (0x08 + 600*8 = 4808 > 1024).
            let node_off = (dx_node_blk as usize) * bs;
            raw_bytes[node_off + 0x0a..node_off + 0x0c].copy_from_slice(&600u16.to_le_bytes());
            let bad_img = tmp.path().join("htree_node_corrupt_bad.ext4");
            fs::write(&bad_img, &raw_bytes).unwrap();

            let bad_map = ingest_into_shared(&bad_img, &prov);
            let bad_vol = ZeroVmExt4Volume::new(Arc::clone(&bad_map), Arc::clone(&dyn_prov));
            assert!(matches!(
                bad_vol.stat(sample_rel),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("dx_node")
            ));
            assert!(matches!(
                bad_vol.read_file(sample_rel),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("dx_node")
            ));
            assert!(matches!(
                bad_vol.list_dir("many", false),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("dx_node")
            ));
            assert!(matches!(
                InodePathCache::build_from_volume(&bad_map, &dyn_prov),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("dx_node")
            ));
            let mut guard = Ext4FileWalkGuard::open(&bad_img, MAX_CACHE_ENTRIES).unwrap();
            assert!(matches!(
                guard.prepare_dir(many_ino, "test", "MAX", "/many"),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("dx_node")
            ));
            assert!(matches!(
                crate::ext4_bridge::read_file_from_ext4(&bad_img, sample_rel),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("dx_node")
            ));
            assert!(matches!(
                crate::ext4_bridge::read_file_from_ext4_reader(
                    Box::new(raw_bytes),
                    sample_rel
                ),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("dx_node")
            ));
        }
    }

    #[test]
    fn round7g_read_dir_child_inodes_fails_closed_on_non_dir_and_spoofed_ft() {
        let total_blocks = 32u32;
        let make_base = || -> Vec<u8> {
            let mut img = vec![0u8; (total_blocks as usize) * 4096];
            let sb = &mut img[1024..2048];
            sb[0x00..0x04].copy_from_slice(&128u32.to_le_bytes());
            sb[0x04..0x08].copy_from_slice(&total_blocks.to_le_bytes());
            sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
            sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes());
            sb[0x20..0x24].copy_from_slice(&total_blocks.to_le_bytes());
            sb[0x28..0x2C].copy_from_slice(&128u32.to_le_bytes());
            sb[0x38..0x3A].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
            sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
            sb[0x54..0x58].copy_from_slice(&11u32.to_le_bytes());
            sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
            sb[0x60..0x64].copy_from_slice(&EXT4_FEATURE_INCOMPAT_64BIT.to_le_bytes());
            sb[0xFE..0x100].copy_from_slice(&64u16.to_le_bytes());
            let bgd0 = &mut img[4096..4160];
            bgd0[0x08..0x0C].copy_from_slice(&2u32.to_le_bytes());

            // Root inode 2 -> block 16.
            let root_off = 2 * 4096 + 256;
            img[root_off..root_off + 2].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
            img[root_off + 4..root_off + 8].copy_from_slice(&4096u32.to_le_bytes());
            img[root_off + 0x1A..root_off + 0x1C].copy_from_slice(&2u16.to_le_bytes());
            img[root_off + 0x28..root_off + 0x2C].copy_from_slice(&16u32.to_le_bytes());
            // Live regular file inode 20.
            let reg_off = 2 * 4096 + (20 - 1) * 256;
            img[reg_off..reg_off + 2].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
            img[reg_off + 0x1A..reg_off + 0x1C].copy_from_slice(&1u16.to_le_bytes());
            // Live symlink inode 21.
            let sym_off = 2 * 4096 + (21 - 1) * 256;
            img[sym_off..sym_off + 2].copy_from_slice(&(S_IFLNK | 0o777).to_le_bytes());
            img[sym_off + 4..sym_off + 8].copy_from_slice(&3u32.to_le_bytes());
            img[sym_off + 0x1A..sym_off + 0x1C].copy_from_slice(&1u16.to_le_bytes());
            img[sym_off + 0x28..sym_off + 0x2B].copy_from_slice(b"abc");
            // Live directory inode 22 -> empty valid dir block 17.
            let dir_off = 2 * 4096 + (22 - 1) * 256;
            img[dir_off..dir_off + 2].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
            img[dir_off + 4..dir_off + 8].copy_from_slice(&4096u32.to_le_bytes());
            img[dir_off + 0x1A..dir_off + 0x1C].copy_from_slice(&2u16.to_le_bytes());
            img[dir_off + 0x28..dir_off + 0x2C].copy_from_slice(&17u32.to_le_bytes());
            img[17 * 4096 + 4..17 * 4096 + 6].copy_from_slice(&4096u16.to_le_bytes());
            // Deleted regular file inode 23 (`i_links_count == 0`).
            let del_off = 2 * 4096 + (23 - 1) * 256;
            img[del_off..del_off + 2].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
            img
        };
        let to_reader = |img: &[u8]| -> (Ext4Layout, ChunkMapExt4Reader) {
            let prov = Arc::new(MemChunkProvider::new());
            let mut map = SparseChunkMap::new(img.len() as u64);
            for (cidx, chunk) in img.as_chunks::<TIERED_CHUNK_SIZE>().0.iter().enumerate() {
                map.chunks.insert(cidx as u32, prov.insert_bytes(chunk));
            }
            let mut reader = ChunkMapExt4Reader::new(Arc::new(map), prov);
            let layout = Ext4Layout::read(&mut reader).unwrap();
            (layout, reader)
        };

        // 1. Non-directory `dir_ino` (S_IFLNK and S_IFREG) MUST fail closed instead of `Ok(empty)`.
        {
            let img = make_base();
            let (layout, mut reader) = to_reader(&img);
            for (label, non_dir_ino) in [("symlink_ino", 21u32), ("regular_ino", 20u32)] {
                let mut rem_e = MAX_CACHE_ENTRIES;
                let mut rem_r = raw_dir_record_budget(MAX_CACHE_ENTRIES);
                let err = layout
                    .read_dir_child_inodes(
                        &mut reader,
                        non_dir_ino,
                        true,
                        &mut HashSet::new(),
                        &mut HashSet::new(),
                        &mut rem_e,
                        &mut rem_r,
                    )
                    .unwrap_err();
                assert!(
                    matches!(err, KelsonError::InvalidArgument(ref s) if s.contains("is not a directory")),
                    "{label}: read_dir_child_inodes must fail closed on non-dir inode, got {err:?}"
                );
            }
        }

        // 2. Spoofed `ft` on child entries fails closed in `read_dir_child_inodes` for BOTH
        //    `dirs_only = true` and `dirs_only = false`.
        for (label, ino, ft, expected_substr) in [
            ("ft_dir_on_symlink", 21u32, 2u8, "contradicts target inode"),
            ("ft_reg_on_symlink", 21u32, 1u8, "contradicts target inode"),
            ("ft_fifo_on_dir", 22u32, 5u8, "contradicts target inode"),
            ("ft_reg_on_deleted_inode", 23u32, 1u8, "deleted or unlinked"),
        ] {
            let mut img = make_base();
            let blk = &mut img[16 * 4096..17 * 4096];
            blk[0..4].copy_from_slice(&ino.to_le_bytes());
            blk[4..6].copy_from_slice(&4096u16.to_le_bytes());
            blk[6] = 5;
            blk[7] = ft;
            blk[8..13].copy_from_slice(b"spoof");
            for dirs_only in [true, false] {
                let (layout, mut reader) = to_reader(&img);
                let mut rem_e = MAX_CACHE_ENTRIES;
                let mut rem_r = raw_dir_record_budget(MAX_CACHE_ENTRIES);
                let err = layout
                    .read_dir_child_inodes(
                        &mut reader,
                        EXT4_ROOT_INO,
                        dirs_only,
                        &mut HashSet::new(),
                        &mut HashSet::new(),
                        &mut rem_e,
                        &mut rem_r,
                    )
                    .unwrap_err();
                assert!(
                    matches!(err, KelsonError::InvalidArgument(ref s) if s.contains(expected_substr)),
                    "{label} (dirs_only={dirs_only}): must fail closed with {expected_substr:?}, got {err:?}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn round7g_diff_detects_inodes_below_first_ino_and_guards_journal_block_subtraction() {
        use std::os::unix::fs::symlink;

        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();

        let build_nocsum_ext4 = |src: &Path, img: &Path| {
            let mk = Command::new(&mke2fs)
                .args([
                    "-t",
                    "ext4",
                    "-b",
                    "4096",
                    "-O",
                    "^has_journal,^metadata_csum,^orphan_file,^inline_data,^ea_inode,^large_dir,^meta_bg,^encrypt,^casefold",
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
                mk.status.success(),
                "mke2fs failed: {}",
                String::from_utf8_lossy(&mk.stderr)
            );
        };

        let inode_byte_off = |img: &[u8], layout: &Ext4Layout, ino: u32| -> usize {
            let off = layout.inode_byte_offset(ino).unwrap() as usize;
            assert!(off + usize::from(layout.inode_size) <= img.len());
            off
        };
        let patch_root_dir_entry_ino =
            |img: &mut [u8], layout: &Ext4Layout, target_name: &[u8], new_ino: u32| {
                let root_off = inode_byte_off(img, layout, EXT4_ROOT_INO);
                let root_raw = img[root_off..root_off + usize::from(layout.inode_size)].to_vec();
                let mut cursor = FileRawExt4ReaderCursor { bytes: img };
                let root_blocks = collect_inode_blocks(
                    layout,
                    &mut cursor,
                    &root_raw,
                    &mut HashSet::new(),
                    &mut HashSet::new(),
                )
                .unwrap();
                let bs = layout.block_size as usize;
                for blk in root_blocks {
                    let base = (blk as usize) * bs;
                    let mut off = 0usize;
                    while off + 8 <= bs {
                        let e_ino = read_u32le(img, base + off);
                        let rec_len = usize::from(read_u16le(img, base + off + 4));
                        if rec_len < 8 || off + rec_len > bs {
                            break;
                        }
                        let nlen = usize::from(img[base + off + 6]);
                        if e_ino != 0
                            && 8 + nlen <= rec_len
                            && &img[base + off + 8..base + off + 8 + nlen] == target_name
                        {
                            img[base + off..base + off + 4].copy_from_slice(&new_ino.to_le_bytes());
                            return e_ino;
                        }
                        off += rec_len;
                    }
                }
                panic!("entry {:?} not found in root dir", target_name);
            };
        struct FileRawExt4ReaderCursor<'a> {
            bytes: &'a [u8],
        }
        impl RawExt4Read for FileRawExt4ReaderCursor<'_> {
            fn volume_size_bytes(&self) -> Option<u64> {
                Some(self.bytes.len() as u64)
            }
            fn read_exact_at(&mut self, start_byte: u64, dst: &mut [u8]) -> Result<()> {
                let s = start_byte as usize;
                dst.copy_from_slice(&self.bytes[s..s + dst.len()]);
                Ok(())
            }
        }
        let first_data_block_of = |img: &[u8], layout: &Ext4Layout, ino: u32| -> u64 {
            let off = inode_byte_off(img, layout, ino);
            let raw = &img[off..off + usize::from(layout.inode_size)];
            let mut found = None;
            let mut cursor = FileRawExt4ReaderCursor { bytes: img };
            visit_inode_data_block_ranges(
                layout,
                &mut cursor,
                raw,
                &mut HashSet::new(),
                &mut |f, _l| {
                    found = Some(f);
                    true
                },
            )
            .unwrap();
            found.expect("inode must have at least one data block")
        };
        let to_vol = |img: &[u8], prov: &Arc<MemChunkProvider>| -> Arc<SparseChunkMap> {
            let mut map = SparseChunkMap::new(img.len() as u64);
            for (cidx, chunk) in img.as_chunks::<TIERED_CHUNK_SIZE>().0.iter().enumerate() {
                if !crate::ext4_chunk_reader::is_zero_chunk(chunk) {
                    map.chunks.insert(cidx as u32, prov.insert_bytes(chunk));
                }
            }
            Arc::new(map)
        };

        let prov = Arc::new(MemChunkProvider::new());
        let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();

        // (a) File `/backdoor` linked to inode 8 on a `^has_journal` (`s_first_ino = 11`) volume
        //     modified alongside normal inode >= 11 (`/ok.txt`) — both normal edit and coarse-clock
        //     same-size in-place overwrite MUST be detected!
        {
            let src = tmp.path().join("p1_2_a_src");
            fs::create_dir_all(&src).unwrap();
            fs::write(src.join("ok.txt"), b"ok v1\n").unwrap();
            fs::write(src.join("backdoor"), b"v1_payload\n").unwrap();

            let base_img_path = tmp.path().join("p1_2_a_base.ext4");
            build_nocsum_ext4(&src, &base_img_path);
            let mut base_bytes = fs::read(&base_img_path).unwrap();
            let layout =
                Ext4Layout::read(&mut FileRawExt4ReaderCursor { bytes: &base_bytes }).unwrap();
            assert!(!layout.has_journal);
            assert!(layout.first_ino >= 11);

            // Relocate `/backdoor` into inode slot 8.
            let old_bd_ino = patch_root_dir_entry_ino(&mut base_bytes, &layout, b"backdoor", 8);
            let isize = usize::from(layout.inode_size);
            let old_off = inode_byte_off(&base_bytes, &layout, old_bd_ino);
            let ino8_off = inode_byte_off(&base_bytes, &layout, 8);
            let saved_bd = base_bytes[old_off..old_off + isize].to_vec();
            base_bytes[ino8_off..ino8_off + isize].copy_from_slice(&saved_bd);
            base_bytes[old_off..old_off + isize].fill(0);

            let ok_ino = layout
                .lookup_path_inode(
                    &mut FileRawExt4ReaderCursor { bytes: &base_bytes },
                    "ok.txt",
                )
                .unwrap()
                .unwrap();
            assert!(ok_ino >= layout.first_ino);
            let ok_blk = first_data_block_of(&base_bytes, &layout, ok_ino);
            let bd_blk = first_data_block_of(&base_bytes, &layout, 8);

            // Head 1: modify BOTH `/ok.txt` (inode >= 11) and `/backdoor` (inode 8: size, mtime, content).
            let mut head1_bytes = base_bytes.clone();
            let ok_off = inode_byte_off(&head1_bytes, &layout, ok_ino);
            head1_bytes[ok_off + 0x04..ok_off + 0x08].copy_from_slice(&9u32.to_le_bytes());
            head1_bytes[ok_off + 0x10..ok_off + 0x14]
                .copy_from_slice(&1_700_000_099u32.to_le_bytes());
            head1_bytes[(ok_blk as usize) * 4096..(ok_blk as usize) * 4096 + 9]
                .copy_from_slice(b"ok v2!!!\n");

            head1_bytes[ino8_off + 0x04..ino8_off + 0x08].copy_from_slice(&18u32.to_le_bytes());
            head1_bytes[ino8_off + 0x10..ino8_off + 0x14]
                .copy_from_slice(&1_700_000_099u32.to_le_bytes());
            head1_bytes[(bd_blk as usize) * 4096..(bd_blk as usize) * 4096 + 18]
                .copy_from_slice(b"pwned_v2_payload!\n");

            let base_map = to_vol(&base_bytes, &prov);
            let head1_map = to_vol(&head1_bytes, &prov);
            assert_eq!(
                ZeroVmExt4Volume::new(Arc::clone(&base_map), Arc::clone(&dyn_prov))
                    .read_file("backdoor")
                    .unwrap(),
                b"v1_payload\n"
            );
            assert_eq!(
                ZeroVmExt4Volume::new(Arc::clone(&head1_map), Arc::clone(&dyn_prov))
                    .read_file("backdoor")
                    .unwrap(),
                b"pwned_v2_payload!\n"
            );

            let res1 =
                diff_chunk_volumes(&base_map, &dyn_prov, &head1_map, &dyn_prov, None).unwrap();
            assert!(!res1.used_fallback_full_scan);
            let by_path1: HashMap<String, ChangeStatus> = res1
                .changes
                .iter()
                .map(|c| (c.path.clone(), c.status))
                .collect();
            assert_eq!(by_path1.get("ok.txt"), Some(&ChangeStatus::Modified));
            assert_eq!(
                by_path1.get("backdoor"),
                Some(&ChangeStatus::Modified),
                "inode 8 file modification on ^has_journal volume must not be missed: {by_path1:?}"
            );

            // Head 2: coarse-clock same-size in-place data block overwrite on `/backdoor` (inode 8
            // raw inode bytes unchanged!) alongside normal edit on `/ok.txt` (inode >= 11).
            let mut head2_bytes = base_bytes.clone();
            head2_bytes[ok_off + 0x04..ok_off + 0x08].copy_from_slice(&9u32.to_le_bytes());
            head2_bytes[ok_off + 0x10..ok_off + 0x14]
                .copy_from_slice(&1_700_000_099u32.to_le_bytes());
            head2_bytes[(ok_blk as usize) * 4096..(ok_blk as usize) * 4096 + 9]
                .copy_from_slice(b"ok v2!!!\n");
            head2_bytes[(bd_blk as usize) * 4096..(bd_blk as usize) * 4096 + 11]
                .copy_from_slice(b"v9_payload\n");

            let head2_map = to_vol(&head2_bytes, &prov);
            let res2 =
                diff_chunk_volumes(&base_map, &dyn_prov, &head2_map, &dyn_prov, None).unwrap();
            assert!(!res2.used_fallback_full_scan);
            let by_path2: HashMap<String, ChangeStatus> = res2
                .changes
                .iter()
                .map(|c| (c.path.clone(), c.status))
                .collect();
            assert_eq!(by_path2.get("ok.txt"), Some(&ChangeStatus::Modified));
            assert_eq!(
                by_path2.get("backdoor"),
                Some(&ChangeStatus::Modified),
                "coarse-clock in-place overwrite on linked inode 8 must not be stripped as journal: {by_path2:?}"
            );
        }

        // (b) Inodes in `3..10` metadata (`chmod`), truncate-to-0, and inline-symlink retarget edits
        //     alongside normal inode >= 11 MUST all be detected!
        {
            let src = tmp.path().join("p1_2_b_src");
            fs::create_dir_all(&src).unwrap();
            fs::write(src.join("ok.txt"), b"ok1\n").unwrap();
            symlink("old_target", src.join("sym5")).unwrap();
            fs::write(src.join("meta6"), b"keep_me\n").unwrap();
            fs::write(src.join("trunc7"), b"truncate_me\n").unwrap();

            let base_img_path = tmp.path().join("p1_2_b_base.ext4");
            build_nocsum_ext4(&src, &base_img_path);
            let mut base_bytes = fs::read(&base_img_path).unwrap();
            let layout =
                Ext4Layout::read(&mut FileRawExt4ReaderCursor { bytes: &base_bytes }).unwrap();
            let isize = usize::from(layout.inode_size);

            for (name, target_ino) in [
                (b"sym5".as_slice(), 5u32),
                (b"meta6".as_slice(), 6u32),
                (b"trunc7".as_slice(), 7u32),
            ] {
                let old_ino = patch_root_dir_entry_ino(&mut base_bytes, &layout, name, target_ino);
                let old_off = inode_byte_off(&base_bytes, &layout, old_ino);
                let new_off = inode_byte_off(&base_bytes, &layout, target_ino);
                let saved = base_bytes[old_off..old_off + isize].to_vec();
                base_bytes[new_off..new_off + isize].copy_from_slice(&saved);
                base_bytes[old_off..old_off + isize].fill(0);
            }

            let ok_ino = layout
                .lookup_path_inode(
                    &mut FileRawExt4ReaderCursor { bytes: &base_bytes },
                    "ok.txt",
                )
                .unwrap()
                .unwrap();
            let ok_blk = first_data_block_of(&base_bytes, &layout, ok_ino);
            let ok_off = inode_byte_off(&base_bytes, &layout, ok_ino);
            let ino5_off = inode_byte_off(&base_bytes, &layout, 5);
            let ino6_off = inode_byte_off(&base_bytes, &layout, 6);
            let ino7_off = inode_byte_off(&base_bytes, &layout, 7);

            let mut head_bytes = base_bytes.clone();
            // Modify normal inode `ok.txt`.
            head_bytes[ok_off + 0x04..ok_off + 0x08].copy_from_slice(&4u32.to_le_bytes());
            head_bytes[ok_off + 0x10..ok_off + 0x14]
                .copy_from_slice(&1_700_000_123u32.to_le_bytes());
            head_bytes[(ok_blk as usize) * 4096..(ok_blk as usize) * 4096 + 4]
                .copy_from_slice(b"ok2\n");
            // Inode 5: inline symlink retarget (`"old_target"` -> `"new_target"`).
            head_bytes[ino5_off + 0x28..ino5_off + 0x28 + 10].copy_from_slice(b"new_target");
            // Inode 6: `chmod` `0o644` -> `0o755`.
            head_bytes[ino6_off..ino6_off + 2].copy_from_slice(&(S_IFREG | 0o755).to_le_bytes());
            // Inode 7: truncate to 0 bytes (clear i_size).
            head_bytes[ino7_off + 0x04..ino7_off + 0x08].copy_from_slice(&0u32.to_le_bytes());

            let base_map = to_vol(&base_bytes, &prov);
            let head_map = to_vol(&head_bytes, &prov);
            let res = diff_chunk_volumes(&base_map, &dyn_prov, &head_map, &dyn_prov, None).unwrap();
            assert!(!res.used_fallback_full_scan);
            let by_path: HashMap<String, ChangeStatus> = res
                .changes
                .iter()
                .map(|c| (c.path.clone(), c.status))
                .collect();
            assert_eq!(by_path.get("ok.txt"), Some(&ChangeStatus::Modified));
            assert_eq!(
                by_path.get("sym5"),
                Some(&ChangeStatus::Modified),
                "inode 5 inline-symlink retarget must be detected: {by_path:?}"
            );
            assert_eq!(
                by_path.get("meta6"),
                Some(&ChangeStatus::Modified),
                "inode 6 chmod must be detected: {by_path:?}"
            );
            assert_eq!(
                by_path.get("trunc7"),
                Some(&ChangeStatus::Modified),
                "inode 7 truncate-to-0 must be detected: {by_path:?}"
            );
        }

        // (c) Unlinked inode 8 on a `^has_journal` volume carrying an extent covering `[1..blocks-1]`
        //     MUST NOT blind `unexplained_blocks` (whether unmodified OR modified in head)!
        {
            let src = tmp.path().join("p1_2_c_src");
            fs::create_dir_all(&src).unwrap();
            fs::write(src.join("ok.txt"), b"ok_v1\n").unwrap();
            fs::write(src.join("secret.txt"), b"AAAA\n").unwrap();

            let base_img_path = tmp.path().join("p1_2_c_base.ext4");
            build_nocsum_ext4(&src, &base_img_path);
            let mut base_bytes = fs::read(&base_img_path).unwrap();
            let layout =
                Ext4Layout::read(&mut FileRawExt4ReaderCursor { bytes: &base_bytes }).unwrap();
            assert!(!layout.has_journal);

            // Populate unlinked inode 8 with an extent spanning `[1..blocks_count - 1]`.
            let ino8_off = inode_byte_off(&base_bytes, &layout, 8);
            let cover_blocks = (layout.blocks_count - 1).min(32_768) as u16;
            let cover_bytes = u64::from(cover_blocks) * layout.block_size;
            base_bytes[ino8_off..ino8_off + 2].copy_from_slice(&(S_IFREG | 0o600).to_le_bytes());
            base_bytes[ino8_off + 0x04..ino8_off + 0x08]
                .copy_from_slice(&(cover_bytes as u32).to_le_bytes());
            base_bytes[ino8_off + 0x6C..ino8_off + 0x70]
                .copy_from_slice(&((cover_bytes >> 32) as u32).to_le_bytes());
            base_bytes[ino8_off + 0x1A..ino8_off + 0x1C].copy_from_slice(&1u16.to_le_bytes());
            base_bytes[ino8_off + 0x20..ino8_off + 0x24]
                .copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
            base_bytes[ino8_off + 0x28..ino8_off + 0x2A]
                .copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
            base_bytes[ino8_off + 0x2A..ino8_off + 0x2C].copy_from_slice(&1u16.to_le_bytes()); // eh_entries = 1
            base_bytes[ino8_off + 0x2C..ino8_off + 0x2E].copy_from_slice(&4u16.to_le_bytes()); // eh_max = 4
            base_bytes[ino8_off + 0x2E..ino8_off + 0x30].copy_from_slice(&0u16.to_le_bytes()); // eh_depth = 0
            // Extent 0: ee_block=0, ee_len=cover_blocks, ee_start=1.
            base_bytes[ino8_off + 0x28 + 12..ino8_off + 0x28 + 16]
                .copy_from_slice(&0u32.to_le_bytes());
            base_bytes[ino8_off + 0x28 + 16..ino8_off + 0x28 + 18]
                .copy_from_slice(&cover_blocks.to_le_bytes());
            base_bytes[ino8_off + 0x28 + 20..ino8_off + 0x28 + 24]
                .copy_from_slice(&1u32.to_le_bytes());

            let ok_ino = layout
                .lookup_path_inode(
                    &mut FileRawExt4ReaderCursor { bytes: &base_bytes },
                    "ok.txt",
                )
                .unwrap()
                .unwrap();
            let secret_ino = layout
                .lookup_path_inode(
                    &mut FileRawExt4ReaderCursor { bytes: &base_bytes },
                    "secret.txt",
                )
                .unwrap()
                .unwrap();
            let ok_blk = first_data_block_of(&base_bytes, &layout, ok_ino);
            let secret_blk = first_data_block_of(&base_bytes, &layout, secret_ino);
            let ok_off = inode_byte_off(&base_bytes, &layout, ok_ino);

            // Create head with normal edit on `ok.txt` + coarse-clock in-place overwrite on `secret.txt`
            // (raw inode of `secret.txt` untouched!). Test both unmodified and modified unlinked inode 8.
            for (label, mutate_unlinked_ino8) in [
                ("unmodified_unlinked_ino8", false),
                ("modified_unlinked_ino8", true),
            ] {
                let mut head_bytes = base_bytes.clone();
                head_bytes[ok_off + 0x04..ok_off + 0x08].copy_from_slice(&6u32.to_le_bytes());
                head_bytes[ok_off + 0x10..ok_off + 0x14]
                    .copy_from_slice(&1_700_000_200u32.to_le_bytes());
                head_bytes[(ok_blk as usize) * 4096..(ok_blk as usize) * 4096 + 6]
                    .copy_from_slice(b"ok_v2\n");
                // In-place overwrite on `secret.txt` WITHOUT touching `secret.txt`'s inode!
                head_bytes[(secret_blk as usize) * 4096..(secret_blk as usize) * 4096 + 5]
                    .copy_from_slice(b"BBBB\n");
                if mutate_unlinked_ino8 {
                    head_bytes[ino8_off + 0x10..ino8_off + 0x14]
                        .copy_from_slice(&1_700_000_201u32.to_le_bytes());
                }

                let base_map = to_vol(&base_bytes, &prov);
                let head_map = to_vol(&head_bytes, &prov);
                let res =
                    diff_chunk_volumes(&base_map, &dyn_prov, &head_map, &dyn_prov, None).unwrap();
                assert!(!res.used_fallback_full_scan);
                let by_path: HashMap<String, ChangeStatus> = res
                    .changes
                    .iter()
                    .map(|c| (c.path.clone(), c.status))
                    .collect();
                assert_eq!(by_path.get("ok.txt"), Some(&ChangeStatus::Modified));
                assert_eq!(
                    by_path.get("secret.txt"),
                    Some(&ChangeStatus::Modified),
                    "{label}: unlinked inode 8 on ^has_journal volume must NOT blind unexplained_blocks: {by_path:?}"
                );
            }

            // Also verify `same_geometry` distinguishes `has_journal` and `journal_ino`.
            let mut m = layout.clone();
            m.has_journal = true;
            assert!(!layout.same_geometry(&m));
            let mut m2 = layout.clone();
            m2.journal_ino = 9;
            assert!(!layout.same_geometry(&m2));
        }
    }

    #[cfg(unix)]
    #[test]
    fn round7g_60_byte_slow_symlink_data_block_visited_and_inplace_overwrite_detected() {
        use std::os::unix::fs::symlink;

        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("sym60_src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("ok.txt"), b"ok1\n").unwrap();
        let target59 = "a".repeat(59);
        let target60_v1 = "b".repeat(60);
        let target60_v2 = "c".repeat(60);
        symlink(&target59, src.join("sym59")).unwrap();
        symlink(&target60_v1, src.join("sym60")).unwrap();

        let img_path = tmp.path().join("sym60_base.ext4");
        let mk = Command::new(&mke2fs)
            .args([
                "-t",
                "ext4",
                "-b",
                "4096",
                "-O",
                "^has_journal,^metadata_csum,^orphan_file,^inline_data,^ea_inode,^large_dir,^meta_bg,^encrypt,^casefold",
                "-d",
                &src.to_string_lossy(),
                "-F",
                "--",
                &img_path.to_string_lossy(),
                "16M",
            ])
            .output()
            .unwrap();
        assert!(
            mk.status.success(),
            "mke2fs failed: {}",
            String::from_utf8_lossy(&mk.stderr)
        );

        let prov = Arc::new(MemChunkProvider::new());
        let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();
        let base_bytes = fs::read(&img_path).unwrap();
        let base_map = ingest_into_shared(&img_path, &prov);

        let mut reader = ChunkMapExt4Reader::new(Arc::clone(&base_map), Arc::clone(&dyn_prov));
        let layout = Ext4Layout::read(&mut reader).unwrap();
        let sym59_ino = layout
            .lookup_path_inode(&mut reader, "sym59")
            .unwrap()
            .unwrap();
        let sym60_ino = layout
            .lookup_path_inode(&mut reader, "sym60")
            .unwrap()
            .unwrap();
        let ok_ino = layout
            .lookup_path_inode(&mut reader, "ok.txt")
            .unwrap()
            .unwrap();

        // 1. 59-byte fast symlink is inline (`visit_inode_data_block_ranges` visits 0 ranges).
        let raw59 = layout.read_raw_inode(&mut reader, sym59_ino).unwrap();
        let mut ranges59 = Vec::new();
        let hit59 = visit_inode_data_block_ranges(
            &layout,
            &mut reader,
            &raw59,
            &mut HashSet::new(),
            &mut |f, l| {
                ranges59.push((f, l));
                false
            },
        )
        .unwrap();
        assert!(!hit59);
        assert!(
            ranges59.is_empty(),
            "59-byte fast symlink must be treated as inline, got {ranges59:?}"
        );

        // 2. 60-byte slow symlink IS stored in an external data block and MUST be visited.
        let raw60 = layout.read_raw_inode(&mut reader, sym60_ino).unwrap();
        let mut ranges60 = Vec::new();
        visit_inode_data_block_ranges(
            &layout,
            &mut reader,
            &raw60,
            &mut HashSet::new(),
            &mut |f, l| {
                ranges60.push((f, l));
                false
            },
        )
        .unwrap();
        assert_eq!(
            ranges60.len(),
            1,
            "60-byte slow symlink must visit its external data block, got {ranges60:?}"
        );
        let sym60_blk = ranges60[0].0;
        assert_eq!(
            &base_bytes[(sym60_blk as usize) * 4096..(sym60_blk as usize) * 4096 + 60],
            target60_v1.as_bytes()
        );

        // 3. End-to-end `diff_chunk_volumes`: coarse-clock same-size in-place overwrite of `sym60`'s
        //    external data block (WITHOUT changing `sym60`'s raw inode bytes!) alongside a normal
        //    edit to `ok.txt` MUST detect BOTH `ok.txt` AND `sym60`!
        let ok_raw = layout.read_raw_inode(&mut reader, ok_ino).unwrap();
        let mut ok_blk = None;
        visit_inode_data_block_ranges(
            &layout,
            &mut reader,
            &ok_raw,
            &mut HashSet::new(),
            &mut |f, _l| {
                ok_blk = Some(f);
                true
            },
        )
        .unwrap();
        let ok_blk = ok_blk.unwrap();
        let ok_off = layout.inode_byte_offset(ok_ino).unwrap() as usize;

        let mut head_bytes = base_bytes;
        head_bytes[ok_off + 0x10..ok_off + 0x14].copy_from_slice(&1_700_000_300u32.to_le_bytes());
        head_bytes[(ok_blk as usize) * 4096..(ok_blk as usize) * 4096 + 4]
            .copy_from_slice(b"ok2\n");
        head_bytes[(sym60_blk as usize) * 4096..(sym60_blk as usize) * 4096 + 60]
            .copy_from_slice(target60_v2.as_bytes());

        let head_path = tmp.path().join("sym60_head.ext4");
        fs::write(&head_path, &head_bytes).unwrap();
        let head_map = ingest_into_shared(&head_path, &prov);

        assert_eq!(
            ZeroVmExt4Volume::new(Arc::clone(&head_map), Arc::clone(&dyn_prov))
                .stat("sym60")
                .unwrap()
                .symlink_target
                .as_deref(),
            Some(target60_v2.as_str())
        );

        let res = diff_chunk_volumes(&base_map, &dyn_prov, &head_map, &dyn_prov, None).unwrap();
        assert!(!res.used_fallback_full_scan);
        let by_path: HashMap<String, ChangeStatus> = res
            .changes
            .iter()
            .map(|c| (c.path.clone(), c.status))
            .collect();
        assert_eq!(by_path.get("ok.txt"), Some(&ChangeStatus::Modified));
        assert_eq!(
            by_path.get("sym60"),
            Some(&ChangeStatus::Modified),
            "60-byte slow symlink in-place data block overwrite must be detected: {by_path:?}"
        );
    }

    #[test]
    fn round8h_wide_subdir_fanout_succeeds_in_diff_validated_ext4_and_grep() {
        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let base_src = tmp.path().join("wide_base");
        let head_src = tmp.path().join("wide_head");
        fs::create_dir_all(&base_src).unwrap();
        fs::create_dir_all(head_src.join("node_modules")).unwrap();
        fs::write(base_src.join("README.md"), b"workspace\n").unwrap();
        fs::write(head_src.join("README.md"), b"workspace\n").unwrap();

        // 1,050 subdirectories under one parent (`node_modules/pkg_0000/package.json` .. `pkg_1049`).
        // With the old per-(dir, seg) scan, 1,050 * >= 1,052 = 1,104,600 > 1,048,576 raw records!
        const NUM_SUBDIRS: usize = 1_050;
        for i in 0..NUM_SUBDIRS {
            let pkg_dir = head_src.join("node_modules").join(format!("pkg_{i:04}"));
            fs::create_dir(&pkg_dir).unwrap();
            fs::write(
                pkg_dir.join("package.json"),
                format!("{{\"name\":\"pkg_{i:04}\",\"tag\":\"ROUND8H_WIDE_NEEDLE\"}}\n"),
            )
            .unwrap();
        }

        let make_img = |src: &Path, img: &Path| {
            let mk = Command::new(&mke2fs)
                .args([
                    "-t",
                    "ext4",
                    "-b",
                    "4096",
                    "-N",
                    "8192",
                    "-O",
                    "^has_journal,^orphan_file,^inline_data,^ea_inode,^large_dir,^meta_bg,^encrypt,^casefold",
                    "-d",
                    &src.to_string_lossy(),
                    "-F",
                    "--",
                    &img.to_string_lossy(),
                    "32M",
                ])
                .output()
                .unwrap();
            assert!(
                mk.status.success(),
                "mke2fs failed: {}",
                String::from_utf8_lossy(&mk.stderr)
            );
        };

        let base_img = tmp.path().join("wide_base.ext4");
        let head_img = tmp.path().join("wide_head.ext4");
        make_img(&base_src, &base_img);
        make_img(&head_src, &head_img);

        let prov = Arc::new(MemChunkProvider::new());
        let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();
        let base_map = ingest_into_shared(&base_img, &prov);
        let head_map = ingest_into_shared(&head_img, &prov);

        // 1. `diff_chunk_volumes` (Step 5 reuses a single `ValidatedExt4` across all 1,050 paths).
        let diff = diff_chunk_volumes(&base_map, &dyn_prov, &head_map, &dyn_prov, None).unwrap();
        assert!(!diff.used_fallback_full_scan);
        assert_eq!(diff.changes.len(), NUM_SUBDIRS);
        assert!(
            diff.changes
                .iter()
                .all(|c| c.status == ChangeStatus::Added && c.path.starts_with("node_modules/pkg_"))
        );
        assert!(
            diff.updated_head_cache
                .as_ref()
                .expect("updated_head_cache")
                .path_to_ino
                .contains_key("node_modules/pkg_1049/package.json")
        );

        // 2. Single `ValidatedExt4` instance statting all 1,050 nested paths directly.
        let validated =
            ValidatedExt4::from_chunk_volume(Arc::clone(&head_map), Arc::clone(&dyn_prov)).unwrap();
        for i in 0..NUM_SUBDIRS {
            let rel = format!("node_modules/pkg_{i:04}/package.json");
            let st = stat_in_ext4_instance(&validated, &rel).unwrap();
            assert_eq!(st.kind, ZeroVmKind::File);
            assert!(st.size > 0);
        }

        // 3. `ZeroVmExt4Volume::grep` with `threads = 1` (single `ValidatedExt4` scans all 1,050 files).
        let vol = ZeroVmExt4Volume::new(Arc::clone(&head_map), Arc::clone(&dyn_prov));
        let matches = vol.grep("ROUND8H_WIDE_NEEDLE", false, None, 1).unwrap();
        assert_eq!(matches.len(), NUM_SUBDIRS);

        // 4. Budget caps in `read_children_in_dir_blocks` remain strictly enforced on giant dirs.
        let mut reader = ChunkMapExt4Reader::new(Arc::clone(&head_map), Arc::clone(&dyn_prov));
        let layout = Ext4Layout::read(&mut reader).unwrap();
        let nm_ino = layout
            .lookup_path_inode(&mut reader, "node_modules")
            .unwrap()
            .unwrap();
        let nm_blocks = layout
            .validate_dir_blocks_for_lookup(
                &mut reader,
                nm_ino,
                &mut HashSet::new(),
                &mut HashSet::new(),
            )
            .unwrap()
            .unwrap();
        let mut tight_entries = 100usize;
        let mut generous_raw = raw_dir_record_budget(MAX_CACHE_ENTRIES);
        let err_entries = layout
            .read_children_in_dir_blocks(
                &mut reader,
                nm_ino,
                &nm_blocks,
                &mut tight_entries,
                &mut generous_raw,
            )
            .unwrap_err();
        assert!(
            matches!(err_entries, KelsonError::InvalidArgument(ref s) if s.contains("exceeds entry budget")),
            "expected entry budget error, got {err_entries:?}"
        );
        let mut generous_entries = MAX_CACHE_ENTRIES;
        let mut tight_raw = 100usize;
        let err_raw = layout
            .read_children_in_dir_blocks(
                &mut reader,
                nm_ino,
                &nm_blocks,
                &mut generous_entries,
                &mut tight_raw,
            )
            .unwrap_err();
        assert!(
            matches!(err_raw, KelsonError::InvalidArgument(ref s) if s.contains("exceeds raw record budget")),
            "expected raw record budget error, got {err_raw:?}"
        );
    }

    #[test]
    fn round8h_dir_metadata_block_mutation_detected_without_inode_or_old_data_change() {
        const BLOCK_SIZE: usize = 4096;
        const TOTAL_BLOCKS: u32 = 128; // 8 * 64 KiB chunks (16 blocks per chunk)
        const INODES_COUNT: u32 = 128;
        const ITABLE_BLK: u32 = 4; // blocks 4..12 (128 * 256 B = 32 KiB, chunk 0)

        let init_valid_ext4 = |img: &mut [u8], use_extents: bool| {
            let sb = &mut img[1024..2048];
            sb[0x00..0x04].copy_from_slice(&INODES_COUNT.to_le_bytes()); // s_inodes_count
            sb[0x04..0x08].copy_from_slice(&TOTAL_BLOCKS.to_le_bytes()); // s_blocks_count_lo
            sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes()); // s_first_data_block
            sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // s_log_block_size (4096)
            sb[0x20..0x24].copy_from_slice(&TOTAL_BLOCKS.to_le_bytes()); // s_blocks_per_group
            sb[0x28..0x2C].copy_from_slice(&INODES_COUNT.to_le_bytes()); // s_inodes_per_group
            sb[0x38..0x3A].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
            sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes()); // s_rev_level = 1
            sb[0x54..0x58].copy_from_slice(&11u32.to_le_bytes()); // s_first_ino
            sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes()); // s_inode_size
            let incompat: u32 = 0x0002 | if use_extents { 0x0040 } else { 0 }; // FILETYPE | [EXTENTS]
            sb[0x60..0x64].copy_from_slice(&incompat.to_le_bytes());
            sb[0xFE..0x100].copy_from_slice(&32u16.to_le_bytes()); // s_desc_size

            let bgd = &mut img[BLOCK_SIZE..BLOCK_SIZE + 32];
            bgd[0x00..0x04].copy_from_slice(&2u32.to_le_bytes()); // block_bitmap
            bgd[0x04..0x08].copy_from_slice(&3u32.to_le_bytes()); // inode_bitmap
            bgd[0x08..0x0C].copy_from_slice(&ITABLE_BLK.to_le_bytes()); // inode_table
        };

        fn inode_slot(img: &mut [u8], ino: u32) -> &mut [u8] {
            let off = (ITABLE_BLK as usize) * BLOCK_SIZE + ((ino as usize) - 1) * 256;
            &mut img[off..off + 256]
        }

        let write_dir_entries = |blk: &mut [u8], entries: &[(u32, u8, &[u8])]| {
            blk.fill(0);
            let mut off = 0usize;
            for (idx, &(ino, ft, name)) in entries.iter().enumerate() {
                let is_last = idx + 1 == entries.len();
                let min_len = (8 + name.len()).div_ceil(4) * 4;
                let rec_len = if is_last { BLOCK_SIZE - off } else { min_len };
                blk[off..off + 4].copy_from_slice(&ino.to_le_bytes());
                blk[off + 4..off + 6].copy_from_slice(&(rec_len as u16).to_le_bytes());
                blk[off + 6] = name.len() as u8;
                blk[off + 7] = ft;
                blk[off + 8..off + 8 + name.len()].copy_from_slice(name);
                off += rec_len;
            }
        };

        let write_reg_file_extents =
            |img: &mut [u8], ino: u32, data_blk: u32, payload: &[u8], use_extents: bool| {
                img[(data_blk as usize) * BLOCK_SIZE
                    ..(data_blk as usize) * BLOCK_SIZE + payload.len()]
                    .copy_from_slice(payload);
                let slot = inode_slot(img, ino);
                slot.fill(0);
                slot[0x00..0x02].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
                slot[0x04..0x08].copy_from_slice(&(payload.len() as u32).to_le_bytes());
                slot[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
                slot[0x1C..0x20].copy_from_slice(&8u32.to_le_bytes()); // i_blocks (512B sectors)
                if use_extents {
                    slot[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
                    slot[0x28..0x2A].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
                    slot[0x2A..0x2C].copy_from_slice(&1u16.to_le_bytes()); // eh_entries
                    slot[0x2C..0x2E].copy_from_slice(&4u16.to_le_bytes()); // eh_max
                    slot[0x2E..0x30].copy_from_slice(&0u16.to_le_bytes()); // eh_depth = 0
                    slot[0x34..0x38].copy_from_slice(&0u32.to_le_bytes()); // ee_block = 0
                    slot[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes()); // ee_len = 1
                    slot[0x3C..0x40].copy_from_slice(&data_blk.to_le_bytes()); // ee_start_lo
                } else {
                    slot[0x28..0x2C].copy_from_slice(&data_blk.to_le_bytes());
                }
            };

        let to_vol = |bytes: &[u8], prov: &Arc<MemChunkProvider>| -> Arc<SparseChunkMap> {
            let mut map = SparseChunkMap::new(bytes.len() as u64);
            for (cidx, slice) in bytes.chunks(TIERED_CHUNK_SIZE).enumerate() {
                if slice.iter().any(|&b| b != 0) {
                    let mut buf = [0u8; TIERED_CHUNK_SIZE];
                    buf[..slice.len()].copy_from_slice(slice);
                    let hash = *blake3::hash(&buf).as_bytes();
                    if !prov.contains(&hash) {
                        prov.insert_chunk(hash, buf);
                    }
                    map.chunks.insert(cidx as u32, hash);
                }
            }
            Arc::new(map)
        };

        // Case (a): Directory uses a depth-1 extent-index metadata block `M` (block 50, chunk 3)
        // pointing to `B_old` (block 18, chunk 1). In `head`, `M` is mutated to point to `B_new`
        // (block 82, chunk 5) adding `added.txt` (inode 99), while root inode 2 raw bytes and
        // `B_old`'s chunk (chunk 1) stay byte-for-byte identical!
        {
            const B_OLD: u32 = 18; // chunk 1
            const M_META: u32 = 50; // chunk 3
            const B_NEW: u32 = 82; // chunk 5
            const EXISTING_DATA: u32 = 20; // chunk 1
            const ADDED_DATA: u32 = 98; // chunk 6

            let mut base_img = vec![0u8; (TOTAL_BLOCKS as usize) * BLOCK_SIZE];
            init_valid_ext4(&mut base_img, true);

            // Root inode 2: depth-1 extent tree -> metadata block M_META.
            {
                let slot = inode_slot(&mut base_img, EXT4_ROOT_INO);
                slot[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
                slot[0x04..0x08].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
                slot[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
                slot[0x1C..0x20].copy_from_slice(&16u32.to_le_bytes());
                slot[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
                slot[0x28..0x2A].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
                slot[0x2A..0x2C].copy_from_slice(&1u16.to_le_bytes()); // eh_entries = 1
                slot[0x2C..0x2E].copy_from_slice(&4u16.to_le_bytes()); // eh_max = 4
                slot[0x2E..0x30].copy_from_slice(&1u16.to_le_bytes()); // eh_depth = 1
                // ext4_extent_idx: ei_block = 0, ei_leaf_lo = M_META
                slot[0x34..0x38].copy_from_slice(&0u32.to_le_bytes());
                slot[0x38..0x3C].copy_from_slice(&M_META.to_le_bytes());
            }
            // Metadata block M_META (eh_depth = 0 leaf node -> B_OLD).
            {
                let m = &mut base_img
                    [(M_META as usize) * BLOCK_SIZE..(M_META as usize + 1) * BLOCK_SIZE];
                m[0..2].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
                m[2..4].copy_from_slice(&1u16.to_le_bytes());
                m[4..6].copy_from_slice(&340u16.to_le_bytes());
                m[6..8].copy_from_slice(&0u16.to_le_bytes()); // eh_depth = 0
                m[12..16].copy_from_slice(&0u32.to_le_bytes()); // ee_block = 0
                m[16..18].copy_from_slice(&1u16.to_le_bytes()); // ee_len = 1
                m[20..24].copy_from_slice(&B_OLD.to_le_bytes()); // ee_start_lo = B_OLD
            }
            write_dir_entries(
                &mut base_img[(B_OLD as usize) * BLOCK_SIZE..(B_OLD as usize + 1) * BLOCK_SIZE],
                &[
                    (EXT4_ROOT_INO, 2, b"."),
                    (EXT4_ROOT_INO, 2, b".."),
                    (12, 1, b"existing.txt"),
                ],
            );
            write_reg_file_extents(&mut base_img, 12, EXISTING_DATA, b"base-file\n", true);

            // Mutate head: update M_META -> B_NEW, write B_NEW with `added.txt` (inode 99),
            // write inode 99 + ADDED_DATA. Leave root inode 2 and B_OLD's chunk untouched!
            let mut head_img = base_img.clone();
            {
                let m = &mut head_img
                    [(M_META as usize) * BLOCK_SIZE..(M_META as usize + 1) * BLOCK_SIZE];
                m[20..24].copy_from_slice(&B_NEW.to_le_bytes());
            }
            write_dir_entries(
                &mut head_img[(B_NEW as usize) * BLOCK_SIZE..(B_NEW as usize + 1) * BLOCK_SIZE],
                &[
                    (EXT4_ROOT_INO, 2, b"."),
                    (EXT4_ROOT_INO, 2, b".."),
                    (12, 1, b"existing.txt"),
                    (99, 1, b"added.txt"),
                ],
            );
            let added_payload = b"hello from B_new\n";
            write_reg_file_extents(&mut head_img, 99, ADDED_DATA, added_payload, true);

            // Verify preconditions: root inode 2 and chunk 1 (B_OLD) are byte-for-byte identical.
            let root_off = (ITABLE_BLK as usize) * BLOCK_SIZE + (EXT4_ROOT_INO as usize - 1) * 256;
            assert_eq!(
                &base_img[root_off..root_off + 256],
                &head_img[root_off..root_off + 256]
            );
            assert_eq!(
                &base_img[TIERED_CHUNK_SIZE..2 * TIERED_CHUNK_SIZE],
                &head_img[TIERED_CHUNK_SIZE..2 * TIERED_CHUNK_SIZE]
            );

            let prov = Arc::new(MemChunkProvider::new());
            let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();
            let base_map = to_vol(&base_img, &prov);
            let head_map = to_vol(&head_img, &prov);

            // Verify `base_cache.dir_chunks[&EXT4_ROOT_INO]` includes BOTH chunk(M_META)=3 and chunk(B_OLD)=1.
            let base_cache = InodePathCache::build_from_volume(&base_map, &dyn_prov).unwrap();
            let root_chunks = &base_cache.dir_chunks[&EXT4_ROOT_INO];
            assert!(
                root_chunks.contains(&3) && root_chunks.contains(&1),
                "dir_chunks must include extent-index metadata chunk (3) and data chunk (1), got {root_chunks:?}"
            );

            // Check warm cache, cold (`None`), and simulated legacy cache missing metadata chunk (3).
            let mut legacy_cache = base_cache.clone();
            legacy_cache
                .dir_chunks
                .get_mut(&EXT4_ROOT_INO)
                .unwrap()
                .retain(|&c| c != 3);

            for (label, cache_opt) in [
                ("warm_cache", Some(&base_cache)),
                ("cold_cache", None),
                ("legacy_cache_missing_meta_chunk", Some(&legacy_cache)),
            ] {
                let res = diff_chunk_volumes(&base_map, &dyn_prov, &head_map, &dyn_prov, cache_opt)
                    .unwrap();
                assert!(!res.used_fallback_full_scan, "{label}: expected fast path");
                assert_eq!(
                    res.changes.len(),
                    1,
                    "{label}: expected added.txt change, got {:?}",
                    res.changes
                );
                assert_eq!(res.changes[0].path, "added.txt");
                assert_eq!(res.changes[0].status, ChangeStatus::Added);
                assert_eq!(res.changes[0].head_size, Some(added_payload.len() as u64));

                let updated = res
                    .updated_head_cache
                    .expect("updated_head_cache must be present");
                assert_eq!(
                    updated.path_to_ino.get("added.txt"),
                    Some(&(99, ZeroVmKind::File)),
                    "{label}: updated_head_cache must include added.txt"
                );
                let updated_root_chunks = &updated.dir_chunks[&EXT4_ROOT_INO];
                assert!(
                    updated_root_chunks.contains(&3) && updated_root_chunks.contains(&5),
                    "{label}: updated dir_chunks must contain M_META chunk (3) and B_NEW chunk (5), got {updated_root_chunks:?}"
                );
            }
        }

        // Case (b): Non-extent directory uses 12 direct blocks + single-indirect metadata block `M`
        // (block 66, chunk 4) pointing to 13th directory data block `B_old` (block 34, chunk 2).
        // Mutating `M` to point to `B_new` (block 82, chunk 5) adds `indirect_added.txt` (inode 99)
        // without modifying the directory's raw inode bytes or `B_old`'s chunk (chunk 2)!
        {
            const DIRECT_START: u32 = 16; // blocks 16..28 (chunk 1)
            const B_OLD: u32 = 34; // chunk 2
            const M_IND: u32 = 66; // chunk 4
            const B_NEW: u32 = 82; // chunk 5
            const ADDED_DATA: u32 = 98; // chunk 6

            let mut base_img = vec![0u8; (TOTAL_BLOCKS as usize) * BLOCK_SIZE];
            init_valid_ext4(&mut base_img, false);

            // Root inode 2: 13 blocks (12 direct + 1 via single-indirect block M_IND).
            {
                let slot = inode_slot(&mut base_img, EXT4_ROOT_INO);
                slot[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
                slot[0x04..0x08].copy_from_slice(&(13 * BLOCK_SIZE as u32).to_le_bytes());
                slot[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
                slot[0x1C..0x20].copy_from_slice(&(14 * 8u32).to_le_bytes());
                for i in 0u32..12 {
                    let p = 0x28 + (i as usize) * 4;
                    slot[p..p + 4].copy_from_slice(&(DIRECT_START + i).to_le_bytes());
                }
                slot[0x28 + 48..0x28 + 52].copy_from_slice(&M_IND.to_le_bytes());
            }
            // Direct block 0 holds `.` and `..`; direct blocks 1..12 and B_OLD hold valid empty dir records.
            write_dir_entries(
                &mut base_img[(DIRECT_START as usize) * BLOCK_SIZE
                    ..(DIRECT_START as usize + 1) * BLOCK_SIZE],
                &[(EXT4_ROOT_INO, 2, b"."), (EXT4_ROOT_INO, 2, b"..")],
            );
            let write_empty_dir_block = |blk: &mut [u8]| {
                blk.fill(0);
                blk[4..6].copy_from_slice(&(BLOCK_SIZE as u16).to_le_bytes());
            };
            for i in 1u32..12 {
                let b = (DIRECT_START + i) as usize;
                write_empty_dir_block(&mut base_img[b * BLOCK_SIZE..(b + 1) * BLOCK_SIZE]);
            }
            write_empty_dir_block(
                &mut base_img[(B_OLD as usize) * BLOCK_SIZE..(B_OLD as usize + 1) * BLOCK_SIZE],
            );
            base_img[(M_IND as usize) * BLOCK_SIZE..(M_IND as usize) * BLOCK_SIZE + 4]
                .copy_from_slice(&B_OLD.to_le_bytes());

            let mut head_img = base_img.clone();
            head_img[(M_IND as usize) * BLOCK_SIZE..(M_IND as usize) * BLOCK_SIZE + 4]
                .copy_from_slice(&B_NEW.to_le_bytes());
            write_dir_entries(
                &mut head_img[(B_NEW as usize) * BLOCK_SIZE..(B_NEW as usize + 1) * BLOCK_SIZE],
                &[(99, 1, b"indirect_added.txt")],
            );
            let payload = b"via indirect M\n";
            write_reg_file_extents(&mut head_img, 99, ADDED_DATA, payload, false);

            let prov = Arc::new(MemChunkProvider::new());
            let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();
            let base_map = to_vol(&base_img, &prov);
            let head_map = to_vol(&head_img, &prov);

            let base_cache = InodePathCache::build_from_volume(&base_map, &dyn_prov).unwrap();
            let root_chunks = &base_cache.dir_chunks[&EXT4_ROOT_INO];
            assert!(
                root_chunks.contains(&4) && root_chunks.contains(&2),
                "dir_chunks must include indirect metadata chunk (4) and data chunk (2), got {root_chunks:?}"
            );

            let res = diff_chunk_volumes(
                &base_map,
                &dyn_prov,
                &head_map,
                &dyn_prov,
                Some(&base_cache),
            )
            .unwrap();
            assert!(!res.used_fallback_full_scan);
            assert_eq!(res.changes.len(), 1);
            assert_eq!(res.changes[0].path, "indirect_added.txt");
            assert_eq!(res.changes[0].status, ChangeStatus::Added);
            let updated = res
                .updated_head_cache
                .expect("updated_head_cache must be present");
            assert_eq!(
                updated.path_to_ino.get("indirect_added.txt"),
                Some(&(99, ZeroVmKind::File))
            );
            assert!(updated.dir_chunks[&EXT4_ROOT_INO].contains(&4));
            assert!(updated.dir_chunks[&EXT4_ROOT_INO].contains(&5));
        }
    }

    #[test]
    fn round8h_incremental_diff_fails_closed_beyond_max_dir_depth() {
        const BLOCK_SIZE: usize = 4096;
        const TOTAL_BLOCKS: u32 = 512; // 2 MiB (32 * 64 KiB chunks)
        const INODES_COUNT: u32 = 512;
        const ITABLE_BLK: u32 = 4; // blocks 4..36 (512 * 256 B = 128 KiB)

        let init_valid_ext4 = |img: &mut [u8]| {
            let sb = &mut img[1024..2048];
            sb[0x00..0x04].copy_from_slice(&INODES_COUNT.to_le_bytes());
            sb[0x04..0x08].copy_from_slice(&TOTAL_BLOCKS.to_le_bytes());
            sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
            sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes());
            sb[0x20..0x24].copy_from_slice(&TOTAL_BLOCKS.to_le_bytes());
            sb[0x28..0x2C].copy_from_slice(&INODES_COUNT.to_le_bytes());
            sb[0x38..0x3A].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
            sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
            sb[0x54..0x58].copy_from_slice(&11u32.to_le_bytes());
            sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
            sb[0x60..0x64].copy_from_slice(&0x0002u32.to_le_bytes()); // FILETYPE
            sb[0xFE..0x100].copy_from_slice(&32u16.to_le_bytes());

            let bgd = &mut img[BLOCK_SIZE..BLOCK_SIZE + 32];
            bgd[0x00..0x04].copy_from_slice(&2u32.to_le_bytes());
            bgd[0x04..0x08].copy_from_slice(&3u32.to_le_bytes());
            bgd[0x08..0x0C].copy_from_slice(&ITABLE_BLK.to_le_bytes());
        };

        let write_dir = |img: &mut [u8], ino: u32, blk: u32, entries: &[(u32, u8, &[u8])]| {
            let off = (ITABLE_BLK as usize) * BLOCK_SIZE + ((ino as usize) - 1) * 256;
            let slot = &mut img[off..off + 256];
            slot.fill(0);
            slot[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
            slot[0x04..0x08].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
            slot[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
            slot[0x1C..0x20].copy_from_slice(&8u32.to_le_bytes());
            slot[0x28..0x2C].copy_from_slice(&blk.to_le_bytes());

            let dbuf = &mut img[(blk as usize) * BLOCK_SIZE..(blk as usize + 1) * BLOCK_SIZE];
            dbuf.fill(0);
            let mut cursor = 0usize;
            for (idx, &(child_ino, ft, name)) in entries.iter().enumerate() {
                let is_last = idx + 1 == entries.len();
                let min_len = (8 + name.len()).div_ceil(4) * 4;
                let rec_len = if is_last {
                    BLOCK_SIZE - cursor
                } else {
                    min_len
                };
                dbuf[cursor..cursor + 4].copy_from_slice(&child_ino.to_le_bytes());
                dbuf[cursor + 4..cursor + 6].copy_from_slice(&(rec_len as u16).to_le_bytes());
                dbuf[cursor + 6] = name.len() as u8;
                dbuf[cursor + 7] = ft;
                dbuf[cursor + 8..cursor + 8 + name.len()].copy_from_slice(name);
                cursor += rec_len;
            }
        };

        let write_file = |img: &mut [u8], ino: u32, blk: u32, data: &[u8]| {
            let off = (ITABLE_BLK as usize) * BLOCK_SIZE + ((ino as usize) - 1) * 256;
            let slot = &mut img[off..off + 256];
            slot.fill(0);
            slot[0x00..0x02].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
            slot[0x04..0x08].copy_from_slice(&(data.len() as u32).to_le_bytes());
            slot[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
            slot[0x1C..0x20].copy_from_slice(&8u32.to_le_bytes());
            slot[0x28..0x2C].copy_from_slice(&blk.to_le_bytes());
            img[(blk as usize) * BLOCK_SIZE..(blk as usize) * BLOCK_SIZE + data.len()]
                .copy_from_slice(data);
        };

        let to_vol = |bytes: &[u8], prov: &Arc<MemChunkProvider>| -> Arc<SparseChunkMap> {
            let mut map = SparseChunkMap::new(bytes.len() as u64);
            for (cidx, slice) in bytes.chunks(TIERED_CHUNK_SIZE).enumerate() {
                if slice.iter().any(|&b| b != 0) {
                    let mut buf = [0u8; TIERED_CHUNK_SIZE];
                    buf[..slice.len()].copy_from_slice(slice);
                    let hash = *blake3::hash(&buf).as_bytes();
                    if !prov.contains(&hash) {
                        prov.insert_chunk(hash, buf);
                    }
                    map.chunks.insert(cidx as u32, hash);
                }
            }
            Arc::new(map)
        };

        // Case (a): Valid depth-128 base (`d1/.../d128/ok.txt`), head adds `d129/secret.txt`
        // under `d128` -> incremental `diff_chunk_volumes(..., Some(&base_cache))` MUST fail closed.
        {
            let mut base_img = vec![0u8; (TOTAL_BLOCKS as usize) * BLOCK_SIZE];
            init_valid_ext4(&mut base_img);

            // Root (ino 2, blk 40) -> d1 (ino 20, blk 41) -> ... -> d128 (ino 147, blk 168).
            let mut next_blk = 40u32;
            let first_dir_ino = 20u32;
            write_dir(
                &mut base_img,
                EXT4_ROOT_INO,
                next_blk,
                &[
                    (EXT4_ROOT_INO, 2, b"."),
                    (EXT4_ROOT_INO, 2, b".."),
                    (first_dir_ino, 2, b"d1"),
                ],
            );
            next_blk += 1;

            let ok_file_ino = 300u32;
            let ok_file_blk = 350u32;
            write_file(&mut base_img, ok_file_ino, ok_file_blk, b"ok-at-128\n");

            let mut d128_blk = 0u32;
            for depth in 1..=MAX_DIR_DEPTH {
                let ino = first_dir_ino + (depth as u32) - 1;
                let parent_ino = if depth == 1 { EXT4_ROOT_INO } else { ino - 1 };
                let blk = next_blk;
                next_blk += 1;
                if depth < MAX_DIR_DEPTH {
                    let child_name = format!("d{}", depth + 1);
                    write_dir(
                        &mut base_img,
                        ino,
                        blk,
                        &[
                            (ino, 2, b"."),
                            (parent_ino, 2, b".."),
                            (ino + 1, 2, child_name.as_bytes()),
                        ],
                    );
                } else {
                    d128_blk = blk;
                    write_dir(
                        &mut base_img,
                        ino,
                        blk,
                        &[
                            (ino, 2, b"."),
                            (parent_ino, 2, b".."),
                            (ok_file_ino, 1, b"ok.txt"),
                        ],
                    );
                }
            }

            let d128_ino = first_dir_ino + (MAX_DIR_DEPTH as u32) - 1;
            let d129_ino = d128_ino + 1;
            let d129_blk = next_blk;
            let secret_ino = 301u32;
            let secret_blk = 351u32;

            let mut head_img = base_img.clone();
            write_dir(
                &mut head_img,
                d128_ino,
                d128_blk,
                &[
                    (d128_ino, 2, b"."),
                    (d128_ino - 1, 2, b".."),
                    (ok_file_ino, 1, b"ok.txt"),
                    (d129_ino, 2, b"d129"),
                ],
            );
            write_dir(
                &mut head_img,
                d129_ino,
                d129_blk,
                &[
                    (d129_ino, 2, b"."),
                    (d128_ino, 2, b".."),
                    (secret_ino, 1, b"secret.txt"),
                ],
            );
            write_file(&mut head_img, secret_ino, secret_blk, b"hidden-at-129\n");

            let prov = Arc::new(MemChunkProvider::new());
            let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();
            let base_map = to_vol(&base_img, &prov);
            let head_map = to_vol(&head_img, &prov);

            let base_cache = InodePathCache::build_from_volume(&base_map, &dyn_prov).unwrap();
            assert!(base_cache.ino_to_paths.contains_key(&ok_file_ino));

            let err = diff_chunk_volumes(
                &base_map,
                &dyn_prov,
                &head_map,
                &dyn_prov,
                Some(&base_cache),
            )
            .unwrap_err();
            assert!(
                matches!(err, KelsonError::InvalidArgument(ref s) if s.contains("ext4 directory depth exceeds 128")),
                "incremental diff adding dir beyond depth 128 must fail closed with InvalidArgument, got {err:?}"
            );
        }

        // Case (b): Moving a valid depth-50 subtree (`sub/a1/.../a50/file.txt`) under a valid
        // depth-80 directory (`p1/.../p80`) exceeds depth 128 without re-reading `sub`'s children;
        // `rebuild_indexes()` MUST fail closed with `InvalidArgument`.
        {
            let mut base_img = vec![0u8; (TOTAL_BLOCKS as usize) * BLOCK_SIZE];
            init_valid_ext4(&mut base_img);

            let p1_ino = 20u32; // p1..p80 -> inos 20..99
            let sub_ino = 120u32; // sub + a1..a50 -> inos 120..170
            let leaf_file_ino = 300u32;
            let leaf_file_blk = 350u32;
            write_file(&mut base_img, leaf_file_ino, leaf_file_blk, b"moved\n");

            let root_blk = 40u32;
            write_dir(
                &mut base_img,
                EXT4_ROOT_INO,
                root_blk,
                &[
                    (EXT4_ROOT_INO, 2, b"."),
                    (EXT4_ROOT_INO, 2, b".."),
                    (p1_ino, 2, b"p1"),
                    (sub_ino, 2, b"sub"),
                ],
            );

            let mut next_blk = 41u32;
            let mut p80_blk = 0u32;
            for d in 1..=80usize {
                let ino = p1_ino + (d as u32) - 1;
                let parent = if d == 1 { EXT4_ROOT_INO } else { ino - 1 };
                let blk = next_blk;
                next_blk += 1;
                if d < 80 {
                    let next_name = format!("p{}", d + 1);
                    write_dir(
                        &mut base_img,
                        ino,
                        blk,
                        &[
                            (ino, 2, b"."),
                            (parent, 2, b".."),
                            (ino + 1, 2, next_name.as_bytes()),
                        ],
                    );
                } else {
                    p80_blk = blk;
                    write_dir(
                        &mut base_img,
                        ino,
                        blk,
                        &[(ino, 2, b"."), (parent, 2, b"..")],
                    );
                }
            }

            let mut sub_blk = 0u32;
            for d in 0..=50usize {
                let ino = sub_ino + (d as u32);
                let parent = if d == 0 { EXT4_ROOT_INO } else { ino - 1 };
                let blk = next_blk;
                next_blk += 1;
                if d == 0 {
                    sub_blk = blk;
                }
                if d < 50 {
                    let next_name = format!("a{}", d + 1);
                    write_dir(
                        &mut base_img,
                        ino,
                        blk,
                        &[
                            (ino, 2, b"."),
                            (parent, 2, b".."),
                            (ino + 1, 2, next_name.as_bytes()),
                        ],
                    );
                } else {
                    write_dir(
                        &mut base_img,
                        ino,
                        blk,
                        &[
                            (ino, 2, b"."),
                            (parent, 2, b".."),
                            (leaf_file_ino, 1, b"file.txt"),
                        ],
                    );
                }
            }

            // Head: move `sub` from `/` into `p80/sub` (total depth = 80 + 1 + 50 = 131 > 128).
            // Update `i_links_count` on `/` and `p80` (matching real ext4 `rename(2)`), so Step 3
            // detects `changed_inos` and runs the incremental `head_cache.rebuild_indexes()` path.
            let p80_ino = p1_ino + 79;
            let mut head_img = base_img.clone();
            write_dir(
                &mut head_img,
                EXT4_ROOT_INO,
                root_blk,
                &[
                    (EXT4_ROOT_INO, 2, b"."),
                    (EXT4_ROOT_INO, 2, b".."),
                    (p1_ino, 2, b"p1"),
                ],
            );
            write_dir(
                &mut head_img,
                p80_ino,
                p80_blk,
                &[
                    (p80_ino, 2, b"."),
                    (p80_ino - 1, 2, b".."),
                    (sub_ino, 2, b"sub"),
                ],
            );
            let p80_off = (ITABLE_BLK as usize) * BLOCK_SIZE + ((p80_ino as usize) - 1) * 256;
            head_img[p80_off + 0x1A..p80_off + 0x1C].copy_from_slice(&3u16.to_le_bytes());
            write_dir(
                &mut head_img,
                sub_ino,
                sub_blk,
                &[
                    (sub_ino, 2, b"."),
                    (p80_ino, 2, b".."),
                    (sub_ino + 1, 2, b"a1"),
                ],
            );

            let prov = Arc::new(MemChunkProvider::new());
            let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();
            let base_map = to_vol(&base_img, &prov);
            let head_map = to_vol(&head_img, &prov);

            let base_cache = InodePathCache::build_from_volume(&base_map, &dyn_prov).unwrap();
            assert!(base_cache.ino_to_paths.contains_key(&leaf_file_ino));

            let err = diff_chunk_volumes(
                &base_map,
                &dyn_prov,
                &head_map,
                &dyn_prov,
                Some(&base_cache),
            )
            .unwrap_err();
            assert!(
                matches!(err, KelsonError::InvalidArgument(ref s) if s.contains("ext4 directory depth exceeds 128")),
                "incremental diff moving subtree beyond depth 128 must fail closed with InvalidArgument, got {err:?}"
            );
        }
    }

    struct Round9iTinyExt4 {
        img: Vec<u8>,
    }

    impl Round9iTinyExt4 {
        const BLOCK_SIZE: usize = 4096;
        const TOTAL_BLOCKS: u32 = 128; // 512 KiB (8 * 64 KiB chunks)
        const INODES_COUNT: u32 = 128;
        const ITABLE_BLK: u32 = 4; // blocks 4..12

        fn new() -> Self {
            let mut img = vec![0u8; (Self::TOTAL_BLOCKS as usize) * Self::BLOCK_SIZE];
            let sb = &mut img[1024..2048];
            sb[0x00..0x04].copy_from_slice(&Self::INODES_COUNT.to_le_bytes());
            sb[0x04..0x08].copy_from_slice(&Self::TOTAL_BLOCKS.to_le_bytes());
            sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
            sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // 4096 B blocks
            sb[0x20..0x24].copy_from_slice(&Self::TOTAL_BLOCKS.to_le_bytes());
            sb[0x28..0x2C].copy_from_slice(&Self::INODES_COUNT.to_le_bytes());
            sb[0x38..0x3A].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
            sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
            sb[0x54..0x58].copy_from_slice(&11u32.to_le_bytes());
            sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
            sb[0x60..0x64].copy_from_slice(&(0x0002u32 | 0x0040u32).to_le_bytes()); // FILETYPE | EXTENTS
            sb[0xFE..0x100].copy_from_slice(&32u16.to_le_bytes());

            let bgd = &mut img[Self::BLOCK_SIZE..Self::BLOCK_SIZE + 32];
            bgd[0x00..0x04].copy_from_slice(&2u32.to_le_bytes());
            bgd[0x04..0x08].copy_from_slice(&3u32.to_le_bytes());
            bgd[0x08..0x0C].copy_from_slice(&Self::ITABLE_BLK.to_le_bytes());
            Self { img }
        }

        fn clone_img(&self) -> Self {
            Self {
                img: self.img.clone(),
            }
        }

        fn inode_slot_mut(&mut self, ino: u32) -> &mut [u8] {
            let off = (Self::ITABLE_BLK as usize) * Self::BLOCK_SIZE + ((ino as usize) - 1) * 256;
            &mut self.img[off..off + 256]
        }

        fn write_dir_block(&mut self, blk: u32, entries: &[(u32, u8, &[u8])]) {
            let dbuf = &mut self.img
                [(blk as usize) * Self::BLOCK_SIZE..(blk as usize + 1) * Self::BLOCK_SIZE];
            dbuf.fill(0);
            let mut cursor = 0usize;
            for (idx, &(child_ino, ft, name)) in entries.iter().enumerate() {
                let is_last = idx + 1 == entries.len();
                let min_len = (8 + name.len()).div_ceil(4) * 4;
                let rec_len = if is_last {
                    Self::BLOCK_SIZE - cursor
                } else {
                    min_len
                };
                dbuf[cursor..cursor + 4].copy_from_slice(&child_ino.to_le_bytes());
                dbuf[cursor + 4..cursor + 6].copy_from_slice(&(rec_len as u16).to_le_bytes());
                dbuf[cursor + 6] = name.len() as u8;
                dbuf[cursor + 7] = ft;
                dbuf[cursor + 8..cursor + 8 + name.len()].copy_from_slice(name);
                cursor += rec_len;
            }
        }

        fn write_dir_inode_direct(&mut self, ino: u32, blk: u32, links: u16) {
            let slot = self.inode_slot_mut(ino);
            slot.fill(0);
            slot[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
            slot[0x04..0x08].copy_from_slice(&(Self::BLOCK_SIZE as u32).to_le_bytes());
            slot[0x1A..0x1C].copy_from_slice(&links.to_le_bytes());
            slot[0x1C..0x20].copy_from_slice(&8u32.to_le_bytes());
            slot[0x28..0x2C].copy_from_slice(&blk.to_le_bytes());
        }

        fn write_dir(&mut self, ino: u32, blk: u32, links: u16, entries: &[(u32, u8, &[u8])]) {
            self.write_dir_inode_direct(ino, blk, links);
            self.write_dir_block(blk, entries);
        }

        fn write_dir_extent_depth1(&mut self, ino: u32, meta_blk: u32, data_blk: u32, links: u16) {
            let slot = self.inode_slot_mut(ino);
            slot.fill(0);
            slot[0x00..0x02].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
            slot[0x04..0x08].copy_from_slice(&(Self::BLOCK_SIZE as u32).to_le_bytes());
            slot[0x1A..0x1C].copy_from_slice(&links.to_le_bytes());
            slot[0x1C..0x20].copy_from_slice(&16u32.to_le_bytes());
            slot[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
            // Root extent header: depth=1, entries=1 -> index pointing to `meta_blk`.
            slot[0x28..0x2A].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
            slot[0x2A..0x2C].copy_from_slice(&1u16.to_le_bytes());
            slot[0x2C..0x2E].copy_from_slice(&4u16.to_le_bytes());
            slot[0x2E..0x30].copy_from_slice(&1u16.to_le_bytes());
            slot[0x34..0x38].copy_from_slice(&0u32.to_le_bytes()); // ei_block = 0
            slot[0x38..0x3C].copy_from_slice(&meta_blk.to_le_bytes()); // ei_leaf_lo

            let mbuf = &mut self.img[(meta_blk as usize) * Self::BLOCK_SIZE
                ..(meta_blk as usize + 1) * Self::BLOCK_SIZE];
            mbuf.fill(0);
            mbuf[0..2].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
            mbuf[2..4].copy_from_slice(&1u16.to_le_bytes());
            mbuf[4..6].copy_from_slice(&340u16.to_le_bytes());
            mbuf[6..8].copy_from_slice(&0u16.to_le_bytes()); // depth = 0 leaf
            mbuf[12..16].copy_from_slice(&0u32.to_le_bytes()); // ee_block = 0
            mbuf[16..18].copy_from_slice(&1u16.to_le_bytes()); // ee_len = 1
            mbuf[20..24].copy_from_slice(&data_blk.to_le_bytes()); // ee_start_lo
        }

        fn write_file(&mut self, ino: u32, blk: u32, data: &[u8]) {
            let slot = self.inode_slot_mut(ino);
            slot.fill(0);
            slot[0x00..0x02].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
            slot[0x04..0x08].copy_from_slice(&(data.len() as u32).to_le_bytes());
            slot[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
            slot[0x1C..0x20].copy_from_slice(&8u32.to_le_bytes());
            slot[0x28..0x2C].copy_from_slice(&blk.to_le_bytes());
            let off = (blk as usize) * Self::BLOCK_SIZE;
            self.img[off..off + Self::BLOCK_SIZE].fill(0);
            self.img[off..off + data.len()].copy_from_slice(data);
        }

        fn zero_inode(&mut self, ino: u32) {
            self.inode_slot_mut(ino).fill(0);
        }

        fn to_volume(&self, prov: &Arc<MemChunkProvider>) -> Arc<SparseChunkMap> {
            let mut map = SparseChunkMap::new(self.img.len() as u64);
            for (cidx, slice) in self.img.chunks(TIERED_CHUNK_SIZE).enumerate() {
                if slice.iter().any(|&b| b != 0) {
                    let mut buf = [0u8; TIERED_CHUNK_SIZE];
                    buf[..slice.len()].copy_from_slice(slice);
                    let hash = *blake3::hash(&buf).as_bytes();
                    if !prov.contains(&hash) {
                        prov.insert_chunk(hash, buf);
                    }
                    map.chunks.insert(cidx as u32, hash);
                }
            }
            Arc::new(map)
        }
    }

    #[test]
    fn round9i_directory_cycle_fails_closed_cold_and_warm() {
        // Put root in chunk 1 (blk 16) and d1 in chunk 2 (blk 32) so mutating d1 keeps root unchanged.
        let mut base = Round9iTinyExt4::new();
        base.write_dir(
            EXT4_ROOT_INO,
            16,
            3,
            &[
                (EXT4_ROOT_INO, 2, b"."),
                (EXT4_ROOT_INO, 2, b".."),
                (12, 2, b"d1"),
            ],
        );
        base.write_dir(
            12,
            32,
            2,
            &[(12, 2, b"."), (EXT4_ROOT_INO, 2, b".."), (20, 1, b"a.txt")],
        );
        base.write_file(20, 80, b"hello\n");

        let prov = Arc::new(MemChunkProvider::new());
        let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();
        let base_map = base.to_volume(&prov);
        let base_cache = InodePathCache::build_from_volume(&base_map, &dyn_prov).unwrap();
        assert_eq!(base_cache.path_to_ino.len(), 2);

        // (a) Back-edge cycle to root: `d1/loop -> ino 2`.
        let mut head_root_loop = base.clone_img();
        head_root_loop.write_dir(
            12,
            32,
            3,
            &[
                (12, 2, b"."),
                (EXT4_ROOT_INO, 2, b".."),
                (20, 1, b"a.txt"),
                (EXT4_ROOT_INO, 2, b"loop"),
            ],
        );
        let head_root_loop_map = head_root_loop.to_volume(&prov);
        assert!(!base_map.diff_chunks(&head_root_loop_map).contains(&1));

        let err_cold =
            InodePathCache::build_from_volume(&head_root_loop_map, &dyn_prov).unwrap_err();
        assert!(
            matches!(err_cold, KelsonError::InvalidArgument(ref s) if s.contains("ext4 directory inode cycle or duplicate directory detected at inode 2")),
            "cold build must fail closed on back-edge cycle to root, got {err_cold:?}"
        );
        let err_warm = diff_chunk_volumes(
            &base_map,
            &dyn_prov,
            &head_root_loop_map,
            &dyn_prov,
            Some(&base_cache),
        )
        .unwrap_err();
        assert!(
            matches!(err_warm, KelsonError::InvalidArgument(ref s) if s.contains("ext4 directory inode cycle or duplicate directory detected at inode 2")),
            "warm diff must fail closed on back-edge cycle to root, got {err_warm:?}"
        );

        // (b) Self-loop cycle: `d1/self -> ino 12`.
        let mut head_self_loop = base.clone_img();
        head_self_loop.write_dir(
            12,
            32,
            3,
            &[
                (12, 2, b"."),
                (EXT4_ROOT_INO, 2, b".."),
                (20, 1, b"a.txt"),
                (12, 2, b"self"),
            ],
        );
        let head_self_loop_map = head_self_loop.to_volume(&prov);

        let err_cold_self =
            InodePathCache::build_from_volume(&head_self_loop_map, &dyn_prov).unwrap_err();
        assert!(
            matches!(err_cold_self, KelsonError::InvalidArgument(ref s) if s.contains("ext4 directory inode cycle or duplicate directory detected at inode 12")),
            "cold build must fail closed on self-loop dir cycle, got {err_cold_self:?}"
        );
        let err_warm_self = diff_chunk_volumes(
            &base_map,
            &dyn_prov,
            &head_self_loop_map,
            &dyn_prov,
            Some(&base_cache),
        )
        .unwrap_err();
        assert!(
            matches!(err_warm_self, KelsonError::InvalidArgument(ref s) if s.contains("ext4 directory inode cycle or duplicate directory detected at inode 12")),
            "warm diff must fail closed on self-loop dir cycle, got {err_warm_self:?}"
        );
    }

    #[test]
    fn round9i_duplicate_hardlinked_directory_fails_closed_cold_and_warm() {
        // (a) Same-parent hardlinked directory: `root -> d1 (12)` and `root -> d2 (12)` with `d1`
        // in its own unchanged chunk 2 (blk 32).
        let mut base = Round9iTinyExt4::new();
        base.write_dir(
            EXT4_ROOT_INO,
            16,
            3,
            &[
                (EXT4_ROOT_INO, 2, b"."),
                (EXT4_ROOT_INO, 2, b".."),
                (12, 2, b"d1"),
            ],
        );
        base.write_dir(
            12,
            32,
            2,
            &[
                (12, 2, b"."),
                (EXT4_ROOT_INO, 2, b".."),
                (20, 1, b"secret.txt"),
            ],
        );
        base.write_file(20, 80, b"top-secret\n");

        let mut head = base.clone_img();
        head.write_dir(
            EXT4_ROOT_INO,
            16,
            4,
            &[
                (EXT4_ROOT_INO, 2, b"."),
                (EXT4_ROOT_INO, 2, b".."),
                (12, 2, b"d1"),
                (12, 2, b"d2"),
            ],
        );

        let prov = Arc::new(MemChunkProvider::new());
        let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();
        let base_map = base.to_volume(&prov);
        let head_map = head.to_volume(&prov);
        assert!(!base_map.diff_chunks(&head_map).contains(&2));

        let base_cache = InodePathCache::build_from_volume(&base_map, &dyn_prov).unwrap();
        assert_eq!(
            base_cache.path_to_ino.get("d1/secret.txt"),
            Some(&(20, ZeroVmKind::File))
        );

        let err_cold = InodePathCache::build_from_volume(&head_map, &dyn_prov).unwrap_err();
        assert!(
            matches!(err_cold, KelsonError::InvalidArgument(ref s) if s.contains("ext4 directory inode cycle or duplicate directory detected at inode 12")),
            "cold build must fail closed on hardlinked directory inode 12, got {err_cold:?}"
        );
        let err_warm = diff_chunk_volumes(
            &base_map,
            &dyn_prov,
            &head_map,
            &dyn_prov,
            Some(&base_cache),
        )
        .unwrap_err();
        assert!(
            matches!(err_warm, KelsonError::InvalidArgument(ref s) if s.contains("ext4 directory inode cycle or duplicate directory detected at inode 12")),
            "warm diff must fail closed on hardlinked directory inode 12 (never silently return empty changes), got {err_warm:?}"
        );

        // (b) Cross-parent duplicate directory: `a/shared (14)` and `b/dup (14)`, with each dir in
        // a separate 64 KiB chunk so only `b` changes.
        let mut base_cross = Round9iTinyExt4::new();
        base_cross.write_dir(
            EXT4_ROOT_INO,
            16,
            4,
            &[
                (EXT4_ROOT_INO, 2, b"."),
                (EXT4_ROOT_INO, 2, b".."),
                (12, 2, b"a"),
                (13, 2, b"b"),
            ],
        );
        base_cross.write_dir(
            12,
            32,
            3,
            &[(12, 2, b"."), (EXT4_ROOT_INO, 2, b".."), (14, 2, b"shared")],
        );
        base_cross.write_dir(13, 48, 2, &[(13, 2, b"."), (EXT4_ROOT_INO, 2, b"..")]);
        base_cross.write_dir(
            14,
            64,
            2,
            &[(14, 2, b"."), (12, 2, b".."), (20, 1, b"secret.txt")],
        );
        base_cross.write_file(20, 80, b"cross-secret\n");

        let mut head_cross = base_cross.clone_img();
        head_cross.write_dir(
            13,
            48,
            3,
            &[(13, 2, b"."), (EXT4_ROOT_INO, 2, b".."), (14, 2, b"dup")],
        );

        let base_cross_map = base_cross.to_volume(&prov);
        let head_cross_map = head_cross.to_volume(&prov);
        let cross_diff = base_cross_map.diff_chunks(&head_cross_map);
        assert!(!cross_diff.contains(&1) && !cross_diff.contains(&2) && !cross_diff.contains(&4));
        let base_cross_cache =
            InodePathCache::build_from_volume(&base_cross_map, &dyn_prov).unwrap();

        let err_cross_cold =
            InodePathCache::build_from_volume(&head_cross_map, &dyn_prov).unwrap_err();
        assert!(
            matches!(err_cross_cold, KelsonError::InvalidArgument(ref s) if s.contains("ext4 directory inode cycle or duplicate directory detected at inode 14")),
            "cold build must fail closed on cross-parent duplicate dir inode 14, got {err_cross_cold:?}"
        );
        let err_cross_warm = diff_chunk_volumes(
            &base_cross_map,
            &dyn_prov,
            &head_cross_map,
            &dyn_prov,
            Some(&base_cross_cache),
        )
        .unwrap_err();
        assert!(
            matches!(err_cross_warm, KelsonError::InvalidArgument(ref s) if s.contains("ext4 directory inode cycle or duplicate directory detected at inode 14")),
            "warm diff must fail closed on cross-parent duplicate dir inode 14, got {err_cross_warm:?}"
        );
    }

    #[test]
    fn round9i_warm_cache_enforces_max_entries_and_prunes_unreachable_dirs() {
        const BUDGET: usize = 10;

        // Place each directory in a distinct 64 KiB chunk so unchanged dirs stay strictly outside
        // `changed_dir_inos`:
        //   root (2, blk 16, chunk 1): d1 (12), d2 (13)                        -> 2
        //   d1  (12, blk 32, chunk 2): sub (14), a1 (20), a2 (21), a3 (22)     -> 4
        //   d2  (13, blk 48, chunk 3): b1 (25), b2 (26)                        -> 2
        //   sub (14, blk 64, chunk 4): s1 (23), s2 (24)                        -> 2
        // Total = 10 entries (at budget).
        let mut base = Round9iTinyExt4::new();
        base.write_dir(
            EXT4_ROOT_INO,
            16,
            4,
            &[
                (EXT4_ROOT_INO, 2, b"."),
                (EXT4_ROOT_INO, 2, b".."),
                (12, 2, b"d1"),
                (13, 2, b"d2"),
            ],
        );
        base.write_dir(
            12,
            32,
            3,
            &[
                (12, 2, b"."),
                (EXT4_ROOT_INO, 2, b".."),
                (14, 2, b"sub"),
                (20, 1, b"a1.txt"),
                (21, 1, b"a2.txt"),
                (22, 1, b"a3.txt"),
            ],
        );
        base.write_dir(
            13,
            48,
            2,
            &[
                (13, 2, b"."),
                (EXT4_ROOT_INO, 2, b".."),
                (25, 1, b"b1.txt"),
                (26, 1, b"b2.txt"),
            ],
        );
        base.write_dir(
            14,
            64,
            2,
            &[
                (14, 2, b"."),
                (12, 2, b".."),
                (23, 1, b"s1.txt"),
                (24, 1, b"s2.txt"),
            ],
        );
        for (idx, ino) in (20u32..=26).enumerate() {
            base.write_file(ino, 80 + idx as u32, format!("f-{ino}\n").as_bytes());
        }

        let prov = Arc::new(MemChunkProvider::new());
        let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();
        let base_map = base.to_volume(&prov);
        let base_cache = InodePathCache::build_from_volume(&base_map, &dyn_prov).unwrap();
        assert_eq!(base_cache.path_to_ino.len(), BUDGET);

        // (a) Add new dir `d3 (15, blk 17, chunk 1)` with 1 file `c1.txt (27)` while leaving `d1`,
        // `d2`, and `sub` completely untouched in chunks 2/3/4. Refreshed dirs (`root` = 3 +
        // `d3` = 1 = 4) are well under `BUDGET` (10), but combined reachable total is 12 > 10 ->
        // warm diff MUST fail closed!
        let mut head_overflow = base.clone_img();
        head_overflow.write_dir(
            EXT4_ROOT_INO,
            16,
            5,
            &[
                (EXT4_ROOT_INO, 2, b"."),
                (EXT4_ROOT_INO, 2, b".."),
                (12, 2, b"d1"),
                (13, 2, b"d2"),
                (15, 2, b"d3"),
            ],
        );
        head_overflow.write_dir(
            15,
            17,
            2,
            &[(15, 2, b"."), (EXT4_ROOT_INO, 2, b".."), (27, 1, b"c1.txt")],
        );
        head_overflow.write_file(27, 96, b"overflow\n");
        let head_overflow_map = head_overflow.to_volume(&prov);
        let overflow_diff = base_map.diff_chunks(&head_overflow_map);
        assert!(
            !overflow_diff.contains(&2)
                && !overflow_diff.contains(&3)
                && !overflow_diff.contains(&4),
            "unchanged dirs d1/d2/sub must remain outside changed_chunks: {overflow_diff:?}"
        );

        let err_warm_over = diff_chunk_volumes_with_budget(
            &base_map,
            &dyn_prov,
            &head_overflow_map,
            &dyn_prov,
            Some(&base_cache),
            BUDGET,
        )
        .unwrap_err();
        assert!(
            matches!(err_warm_over, KelsonError::InvalidArgument(ref s) if s.contains("exceeds entry budget")),
            "warm diff must enforce max_entries across unchanged + added dirs, got {err_warm_over:?}"
        );
        let err_cold_over = diff_chunk_volumes_with_budget(
            &base_map,
            &dyn_prov,
            &head_overflow_map,
            &dyn_prov,
            None,
            BUDGET,
        )
        .unwrap_err();
        assert!(
            matches!(err_cold_over, KelsonError::InvalidArgument(_)),
            "cold diff must also fail closed on max_entries overflow, got {err_cold_over:?}"
        );

        // (b) Valid churn at/below cap: unlink & delete `d1 (12)` (leaving nested `sub (14)`'s
        // inode and chunk 4 untouched so `sub` becomes an unreachable orphan outside
        // `changed_dir_inos`), and add `d3 (15, blk 17)` with 6 files (`c1..c6`). Total reachable
        // entries = 2 + 2 + 6 = 10 <= 10. Warm diff must succeed AND prune both `d1 (12)` and
        // unreachable `sub (14)` from all cached maps!
        let mut head_churn = base.clone_img();
        head_churn.write_dir(
            EXT4_ROOT_INO,
            16,
            4,
            &[
                (EXT4_ROOT_INO, 2, b"."),
                (EXT4_ROOT_INO, 2, b".."),
                (13, 2, b"d2"),
                (15, 2, b"d3"),
            ],
        );
        head_churn.zero_inode(12);
        head_churn.write_dir(
            15,
            17,
            2,
            &[
                (15, 2, b"."),
                (EXT4_ROOT_INO, 2, b".."),
                (30, 1, b"c1.txt"),
                (31, 1, b"c2.txt"),
                (32, 1, b"c3.txt"),
                (33, 1, b"c4.txt"),
                (34, 1, b"c5.txt"),
                (35, 1, b"c6.txt"),
            ],
        );
        for (idx, ino) in (30u32..=35).enumerate() {
            head_churn.write_file(ino, 96 + idx as u32, format!("new-{ino}\n").as_bytes());
        }
        let head_churn_map = head_churn.to_volume(&prov);
        let churn_diff = base_map.diff_chunks(&head_churn_map);
        assert!(
            !churn_diff.contains(&3) && !churn_diff.contains(&4),
            "unchanged d2 (chunk 3) and orphaned sub (chunk 4) must remain outside changed_chunks: {churn_diff:?}"
        );

        let res = diff_chunk_volumes_with_budget(
            &base_map,
            &dyn_prov,
            &head_churn_map,
            &dyn_prov,
            Some(&base_cache),
            BUDGET,
        )
        .unwrap();
        assert!(!res.used_fallback_full_scan);
        let by_path: BTreeMap<String, ChangeStatus> = res
            .changes
            .iter()
            .map(|c| (c.path.clone(), c.status))
            .collect();
        for deleted in [
            "d1/a1.txt",
            "d1/a2.txt",
            "d1/a3.txt",
            "d1/sub/s1.txt",
            "d1/sub/s2.txt",
        ] {
            assert_eq!(by_path.get(deleted), Some(&ChangeStatus::Deleted));
        }
        for added in [
            "d3/c1.txt",
            "d3/c2.txt",
            "d3/c3.txt",
            "d3/c4.txt",
            "d3/c5.txt",
            "d3/c6.txt",
        ] {
            assert_eq!(by_path.get(added), Some(&ChangeStatus::Added));
        }
        assert_eq!(by_path.len(), 11);

        let updated = res
            .updated_head_cache
            .expect("updated_head_cache must be populated");
        assert_eq!(updated.path_to_ino.len(), BUDGET);
        assert!(updated.has_complete_dir_chunks());
        for pruned_ino in [12u32, 14u32] {
            assert!(!updated.dir_children.contains_key(&pruned_ino));
            assert!(!updated.dir_chunks.contains_key(&pruned_ino));
            assert!(!updated.dir_data_blocks.contains_key(&pruned_ino));
            assert!(!updated.dir_meta_blocks.contains_key(&pruned_ino));
        }
        let cold_churn_cache =
            InodePathCache::build_from_volume(&head_churn_map, &dyn_prov).unwrap();
        assert_eq!(
            updated, cold_churn_cache,
            "pruned warm updated_head_cache must exactly match cold rebuild"
        );
    }

    #[test]
    fn round9i_warm_cache_rejects_mutated_dir_aliasing_unchanged_dir_block_and_rebuilds_legacy_cache()
     {
        // (a) Base has distinct blocks in distinct chunks:
        //   root (2) -> blk 16 (chunk 1), d1 (12) -> blk 32 (chunk 2), d2 (13) -> blk 48 (chunk 3).
        // Head mutates ONLY `d2 (13)` to point to unchanged `d1 (12)`'s physical dir block 32.
        let mut base = Round9iTinyExt4::new();
        base.write_dir(
            EXT4_ROOT_INO,
            16,
            4,
            &[
                (EXT4_ROOT_INO, 2, b"."),
                (EXT4_ROOT_INO, 2, b".."),
                (12, 2, b"d1"),
                (13, 2, b"d2"),
            ],
        );
        base.write_dir(
            12,
            32,
            2,
            &[(12, 2, b"."), (EXT4_ROOT_INO, 2, b".."), (20, 1, b"a.txt")],
        );
        base.write_dir(
            13,
            48,
            2,
            &[(13, 2, b"."), (EXT4_ROOT_INO, 2, b".."), (21, 1, b"b.txt")],
        );
        base.write_file(20, 80, b"alpha\n");
        base.write_file(21, 81, b"beta\n");

        let mut head_alias_data = base.clone_img();
        head_alias_data.write_dir_inode_direct(13, 32, 2);

        let prov = Arc::new(MemChunkProvider::new());
        let dyn_prov: Arc<dyn ChunkReadProvider> = prov.clone();
        let base_map = base.to_volume(&prov);
        let head_alias_map = head_alias_data.to_volume(&prov);
        assert!(
            !base_map.diff_chunks(&head_alias_map).contains(&2),
            "unchanged d1 chunk (2) must not be in changed_chunks"
        );

        let base_cache = InodePathCache::build_from_volume(&base_map, &dyn_prov).unwrap();
        assert!(base_cache.has_complete_dir_chunks());
        assert_eq!(base_cache.dir_data_blocks.get(&12), Some(&vec![32u64]));
        assert_eq!(base_cache.dir_data_blocks.get(&13), Some(&vec![48u64]));

        let err_warm = diff_chunk_volumes(
            &base_map,
            &dyn_prov,
            &head_alias_map,
            &dyn_prov,
            Some(&base_cache),
        )
        .unwrap_err();
        assert!(
            matches!(err_warm, KelsonError::Storage(ref s) if s.contains("duplicate directory data block 32")),
            "warm diff must fail closed when mutated d2 aliases unchanged d1's data block 32, got {err_warm:?}"
        );
        let err_cold = InodePathCache::build_from_volume(&head_alias_map, &dyn_prov).unwrap_err();
        assert!(
            matches!(err_cold, KelsonError::Storage(ref s) if s.contains("duplicate directory data block 32")),
            "cold build must fail closed on aliased dir data block 32, got {err_cold:?}"
        );

        // (b) Legacy serialized cache missing `dir_data_blocks` (or `dir_meta_blocks`) must fail
        // `has_complete_dir_chunks()` and cleanly trigger a cold rebuild!
        let mut json_no_data = serde_json::to_value(&base_cache).unwrap();
        json_no_data
            .as_object_mut()
            .unwrap()
            .remove("dir_data_blocks");
        let legacy_no_data: InodePathCache = serde_json::from_value(json_no_data).unwrap();
        assert!(legacy_no_data.dir_data_blocks.is_empty());
        assert!(!legacy_no_data.has_complete_dir_chunks());

        let mut json_no_meta = serde_json::to_value(&base_cache).unwrap();
        json_no_meta
            .as_object_mut()
            .unwrap()
            .remove("dir_meta_blocks");
        let legacy_no_meta: InodePathCache = serde_json::from_value(json_no_meta).unwrap();
        assert!(legacy_no_meta.dir_meta_blocks.is_empty());
        assert!(!legacy_no_meta.has_complete_dir_chunks());

        // Legacy cache still rejects aliased block 32 via clean cold rebuild.
        let err_legacy_alias = diff_chunk_volumes(
            &base_map,
            &dyn_prov,
            &head_alias_map,
            &dyn_prov,
            Some(&legacy_no_data),
        )
        .unwrap_err();
        assert!(
            matches!(err_legacy_alias, KelsonError::Storage(ref s) if s.contains("duplicate directory data block 32")),
            "legacy cache missing dir_data_blocks must cold-rebuild and reject aliased block 32, got {err_legacy_alias:?}"
        );

        // Legacy cache on a valid mutation cold-rebuilds and returns a complete updated cache.
        let mut head_valid = base.clone_img();
        head_valid.write_dir(
            13,
            48,
            2,
            &[
                (13, 2, b"."),
                (EXT4_ROOT_INO, 2, b".."),
                (21, 1, b"b.txt"),
                (22, 1, b"c.txt"),
            ],
        );
        head_valid.write_file(22, 96, b"gamma\n");
        let head_valid_map = head_valid.to_volume(&prov);

        let res_valid = diff_chunk_volumes(
            &base_map,
            &dyn_prov,
            &head_valid_map,
            &dyn_prov,
            Some(&legacy_no_data),
        )
        .unwrap();
        assert!(!res_valid.used_fallback_full_scan);
        assert_eq!(res_valid.changes.len(), 1);
        assert_eq!(res_valid.changes[0].path, "d2/c.txt");
        assert_eq!(res_valid.changes[0].status, ChangeStatus::Added);
        let updated_valid = res_valid
            .updated_head_cache
            .expect("updated_head_cache must be present");
        assert!(updated_valid.has_complete_dir_chunks());
        assert_eq!(updated_valid.dir_data_blocks.get(&12), Some(&vec![32u64]));
        assert_eq!(updated_valid.dir_data_blocks.get(&13), Some(&vec![48u64]));

        // (c) Mutating ONLY `d2 (13)` to alias unchanged `d1 (12)`'s extent-index metadata block
        // (block 33 in chunk 2) must also fail closed during warm refresh!
        let mut base_meta = Round9iTinyExt4::new();
        base_meta.write_dir(
            EXT4_ROOT_INO,
            16,
            4,
            &[
                (EXT4_ROOT_INO, 2, b"."),
                (EXT4_ROOT_INO, 2, b".."),
                (12, 2, b"d1"),
                (13, 2, b"d2"),
            ],
        );
        base_meta.write_dir_extent_depth1(12, 33, 32, 2);
        base_meta.write_dir_block(
            32,
            &[(12, 2, b"."), (EXT4_ROOT_INO, 2, b".."), (20, 1, b"a.txt")],
        );
        base_meta.write_dir(
            13,
            48,
            2,
            &[(13, 2, b"."), (EXT4_ROOT_INO, 2, b".."), (21, 1, b"b.txt")],
        );
        base_meta.write_file(20, 80, b"alpha\n");
        base_meta.write_file(21, 81, b"beta\n");

        let mut head_alias_meta = base_meta.clone_img();
        // Point d2 (13)'s depth-1 extent tree to unchanged d1 (12)'s metadata block 33!
        head_alias_meta.write_dir_extent_depth1(13, 33, 32, 2);

        let base_meta_map = base_meta.to_volume(&prov);
        let head_alias_meta_map = head_alias_meta.to_volume(&prov);
        assert!(
            !base_meta_map.diff_chunks(&head_alias_meta_map).contains(&2),
            "unchanged d1 chunk (2) must not be in changed_chunks"
        );
        let base_meta_cache = InodePathCache::build_from_volume(&base_meta_map, &dyn_prov).unwrap();
        assert_eq!(base_meta_cache.dir_meta_blocks.get(&12), Some(&vec![33u64]));

        let err_warm_meta = diff_chunk_volumes(
            &base_meta_map,
            &dyn_prov,
            &head_alias_meta_map,
            &dyn_prov,
            Some(&base_meta_cache),
        )
        .unwrap_err();
        assert!(
            matches!(err_warm_meta, KelsonError::Storage(ref s) if s.contains("extent index cycle or duplicate block 33")),
            "warm diff must fail closed when mutated d2 aliases unchanged d1's extent meta block 33, got {err_warm_meta:?}"
        );
        let err_cold_meta =
            InodePathCache::build_from_volume(&head_alias_meta_map, &dyn_prov).unwrap_err();
        assert!(
            matches!(err_cold_meta, KelsonError::Storage(ref s) if s.contains("extent index cycle or duplicate block 33")),
            "cold build must fail closed on aliased extent meta block 33, got {err_cold_meta:?}"
        );
    }

    #[test]
    fn round10j_regular_file_reader_extent_csum_sparse_indirect_and_inline() {
        use std::io::Read;

        // 1. Verify ext4 CRC32C helper matches Linux kernel / ext4-view reference vectors.
        let mut c1 = ext4_crc32c_update(0xFFFF_FFFF, &1u32.to_le_bytes());
        c1 = ext4_crc32c_update(c1, &2u32.to_le_bytes());
        assert_eq!(c1, 0x858c_13d3);
        let mut c2 = ext4_crc32c_update(123, &1u32.to_le_bytes());
        c2 = ext4_crc32c_update(c2, &2u32.to_le_bytes());
        assert_eq!(c2, 0xfc52_7a0a);

        // Build a synthetic ext4 image with METADATA_CSUM enabled and 1 KiB blocks (so indirect
        // double/triple trees fit easily in 256-pointer blocks inside a small test image!).
        struct TinyRegFs {
            img: Vec<u8>,
            block_size: usize,
            itable_blk: u32,
            checksum_seed: u32,
        }
        impl TinyRegFs {
            fn new(block_size: usize, blocks_count: u32, has_metadata_csum: bool) -> Self {
                let mut img = vec![0u8; (blocks_count as usize) * block_size];
                let log_bs = match block_size {
                    1024 => 0u32,
                    4096 => 2u32,
                    _ => panic!("unsupported test block_size"),
                };
                let first_data_block = if block_size == 1024 { 1u32 } else { 0u32 };
                let bgd_block = if block_size == 1024 { 2usize } else { 1usize };
                let itable_blk = 6u32;
                let inodes_count = 64u32;
                let uuid = [
                    0xb6, 0x20, 0x21, 0xd2, 0x70, 0xe5, 0x4d, 0x2c, 0x8a, 0x2d, 0x50, 0x93, 0x4f,
                    0x1b, 0xaf, 0x77,
                ];
                let checksum_seed = ext4_crc32c_update(0xFFFF_FFFF, &uuid);

                let sb = &mut img[1024..2048];
                sb[0x00..0x04].copy_from_slice(&inodes_count.to_le_bytes());
                sb[0x04..0x08].copy_from_slice(&blocks_count.to_le_bytes());
                sb[0x14..0x18].copy_from_slice(&first_data_block.to_le_bytes());
                sb[0x18..0x1C].copy_from_slice(&log_bs.to_le_bytes());
                sb[0x20..0x24].copy_from_slice(&blocks_count.to_le_bytes());
                sb[0x28..0x2C].copy_from_slice(&inodes_count.to_le_bytes());
                sb[0x38..0x3A].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
                sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
                sb[0x54..0x58].copy_from_slice(&11u32.to_le_bytes());
                sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
                let incompat = 0x0002u32 | 0x0040u32 | EXT4_FEATURE_INCOMPAT_CSUM_SEED;
                sb[0x60..0x64].copy_from_slice(&incompat.to_le_bytes());
                if has_metadata_csum {
                    sb[0x64..0x68]
                        .copy_from_slice(&EXT4_FEATURE_RO_COMPAT_METADATA_CSUM.to_le_bytes());
                }
                sb[0x68..0x78].copy_from_slice(&uuid);
                sb[0xFE..0x100].copy_from_slice(&32u16.to_le_bytes());
                sb[0x270..0x274].copy_from_slice(&checksum_seed.to_le_bytes());

                let bgd = &mut img[bgd_block * block_size..bgd_block * block_size + 32];
                bgd[0x00..0x04].copy_from_slice(&4u32.to_le_bytes());
                bgd[0x04..0x08].copy_from_slice(&5u32.to_le_bytes());
                bgd[0x08..0x0C].copy_from_slice(&itable_blk.to_le_bytes());

                Self {
                    img,
                    block_size,
                    itable_blk,
                    checksum_seed,
                }
            }

            fn inode_off(&self, ino: u32) -> usize {
                (self.itable_blk as usize) * self.block_size + ((ino as usize) - 1) * 256
            }

            fn inode_slot_mut(&mut self, ino: u32) -> &mut [u8] {
                let off = self.inode_off(ino);
                &mut self.img[off..off + 256]
            }

            fn block_mut(&mut self, blk: u32) -> &mut [u8] {
                let s = (blk as usize) * self.block_size;
                &mut self.img[s..s + self.block_size]
            }

            fn seal_inode_csum(&mut self, ino: u32) {
                let off = self.inode_off(ino);
                let slot = &mut self.img[off..off + 256];
                slot[0x80..0x82].copy_from_slice(&32u16.to_le_bytes()); // i_extra_isize = 32
                slot[0x7C..0x7E].fill(0);
                slot[0x82..0x84].fill(0);
                let i_gen = read_u32le(slot, 0x64);
                let mut crc = ext4_crc32c_update(self.checksum_seed, &ino.to_le_bytes());
                crc = ext4_crc32c_update(crc, &i_gen.to_le_bytes());
                crc = ext4_crc32c_update(crc, slot);
                slot[0x7C..0x7E].copy_from_slice(&(crc as u16).to_le_bytes());
                slot[0x82..0x84].copy_from_slice(&((crc >> 16) as u16).to_le_bytes());
            }

            fn inode_csum_base(&self, ino: u32) -> u32 {
                let off = self.inode_off(ino);
                let i_gen = read_u32le(&self.img[off..off + 256], 0x64);
                let crc = ext4_crc32c_update(self.checksum_seed, &ino.to_le_bytes());
                ext4_crc32c_update(crc, &i_gen.to_le_bytes())
            }

            fn open_reader(&self, ino: u32) -> Result<Ext4RegularFileReader<SliceRawReader>> {
                let mut raw = SliceRawReader(self.img.clone());
                let layout = Arc::new(Ext4Layout::read(&mut raw)?);
                layout.open_regular_file_inode(raw, ino, &format!("ino:{ino}"))
            }
        }

        struct SliceRawReader(Vec<u8>);
        impl RawExt4Read for SliceRawReader {
            fn volume_size_bytes(&self) -> Option<u64> {
                Some(self.0.len() as u64)
            }
            fn read_exact_at(&mut self, start_byte: u64, dst: &mut [u8]) -> Result<()> {
                let s = start_byte as usize;
                let e = s + dst.len();
                if e > self.0.len() {
                    return Err(KelsonError::Storage("slice OOB".to_string()));
                }
                dst.copy_from_slice(&self.0[s..e]);
                Ok(())
            }
        }

        // 2. Depth-1 extent tree + METADATA_CSUM + leading hole + unwritten extent + middle hole +
        //    written extent + trailing hole + FALLOC_FL_KEEP_SIZE preallocated extent past i_size.
        {
            let mut fs = TinyRegFs::new(4096, 128, true);
            let ino = 12u32;
            let file_size: u64 = 6 * 4096 + 17; // 7 logical blocks (0..7):
            // Block 0: leading sparse hole -> zeros
            // Block 1..3: unwritten extent (ee_len = 32_768 + 2) pointing to stale blocks 50, 51 -> zeros
            // Block 3: middle sparse hole -> zeros
            // Block 4: written extent (ee_block=4, ee_len=1, start=60) -> real bytes
            // Block 5..7: trailing sparse hole (only 17 bytes in block 6) -> zeros
            // Block 8: FALLOC_FL_KEEP_SIZE unwritten extent past EOF -> ignored cleanly
            fs.block_mut(50).fill(0xAA);
            fs.block_mut(51).fill(0xBB);
            fs.block_mut(52).fill(0xCC);
            fs.block_mut(60).fill(0x55);
            fs.block_mut(60)[..12].copy_from_slice(b"EXTENT_BLK4!");

            let slot = fs.inode_slot_mut(ino);
            slot[0x00..0x02].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
            slot[0x04..0x08].copy_from_slice(&(file_size as u32).to_le_bytes());
            slot[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
            slot[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
            slot[0x64..0x68].copy_from_slice(&0x1234_5678u32.to_le_bytes()); // i_generation
            // Root extent header: depth=1, entries=1, max=4 -> child leaf at block 40 (ei_block=1).
            slot[0x28..0x2A].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
            slot[0x2A..0x2C].copy_from_slice(&1u16.to_le_bytes());
            slot[0x2C..0x2E].copy_from_slice(&4u16.to_le_bytes());
            slot[0x2E..0x30].copy_from_slice(&1u16.to_le_bytes());
            slot[0x34..0x38].copy_from_slice(&1u32.to_le_bytes()); // ei_block = 1
            slot[0x38..0x3C].copy_from_slice(&40u32.to_le_bytes()); // ei_leaf_lo = 40
            fs.seal_inode_csum(ino);

            // Populate child extent leaf block 40 with eh_max = 340 and valid CRC32C tail!
            let eh_max = 340u16;
            let tail_off = (usize::from(eh_max) + 1) * 12;
            let csum_base = fs.inode_csum_base(ino);
            {
                let leaf = fs.block_mut(40);
                leaf[0..2].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
                leaf[2..4].copy_from_slice(&3u16.to_le_bytes()); // 3 leaf extents
                leaf[4..6].copy_from_slice(&eh_max.to_le_bytes());
                leaf[6..8].copy_from_slice(&0u16.to_le_bytes()); // depth=0
                // Extent 0: unwritten at logical 1..3 (ee_len = 32_768 + 2, start = 50)
                leaf[12..16].copy_from_slice(&1u32.to_le_bytes());
                leaf[16..18].copy_from_slice(&(32_768u16 + 2).to_le_bytes());
                leaf[20..24].copy_from_slice(&50u32.to_le_bytes());
                // Extent 1: written at logical 4..5 (ee_len = 1, start = 60)
                leaf[24..28].copy_from_slice(&4u32.to_le_bytes());
                leaf[28..30].copy_from_slice(&1u16.to_le_bytes());
                leaf[32..36].copy_from_slice(&60u32.to_le_bytes());
                // Extent 2: FALLOC_FL_KEEP_SIZE unwritten past EOF at logical 8..10
                leaf[36..40].copy_from_slice(&8u32.to_le_bytes());
                leaf[40..42].copy_from_slice(&(32_768u16 + 2).to_le_bytes());
                leaf[44..48].copy_from_slice(&70u32.to_le_bytes());
                let csum = ext4_crc32c_update(csum_base, &leaf[..tail_off]);
                leaf[tail_off..tail_off + 4].copy_from_slice(&csum.to_le_bytes());
            }

            let mut reader = fs.open_reader(ino).unwrap();
            let mut got = Vec::new();
            // Read via small odd-sized chunks to stress streaming run boundaries.
            let mut chunk = [0u8; 317];
            loop {
                let n = reader.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&chunk[..n]);
            }
            assert_eq!(got.len(), file_size as usize);
            assert!(got[..4 * 4096].iter().all(|&b| b == 0));
            assert_eq!(&got[4 * 4096..4 * 4096 + 12], b"EXTENT_BLK4!");
            assert!(got[4 * 4096 + 12..5 * 4096].iter().all(|&b| b == 0x55));
            assert!(got[5 * 4096..].iter().all(|&b| b == 0));

            // Flipping 1 bit in the external extent-node CRC32C tail must fail closed!
            fs.block_mut(40)[tail_off] ^= 0x01;
            let mut bad_reader = fs.open_reader(ino).unwrap();
            let mut scratch = [0u8; 64];
            let err_csum = bad_reader.read_bytes(&mut scratch).unwrap_err();
            assert!(
                matches!(err_csum, KelsonError::Storage(ref s) if s.contains("corrupt ext4 extent node checksum")),
                "corrupted extent-node CRC32C must fail closed, got {err_csum:?}"
            );

            // Flipping 1 bit in the inode checksum must fail closed at open!
            let ioff = fs.inode_off(ino);
            fs.img[ioff + 0x7C] ^= 0x01;
            let err_ino_csum = fs
                .open_reader(ino)
                .err()
                .expect("corrupt inode checksum must fail");
            assert!(
                matches!(err_ino_csum, KelsonError::Storage(ref s) if s.contains("corrupt ext4 inode")),
                "corrupted inode CRC32C must fail closed, got {err_ino_csum:?}"
            );
        }

        // 3. Legacy direct + single-indirect + double-indirect + triple-indirect blocks (with sparse
        //    holes at every level) + cyclic indirect block rejection.
        {
            // 1 KiB blocks => 256 pointers per indirect block:
            // - Direct: logical 0..12
            // - Single-indirect: logical 12..268
            // - Double-indirect: logical 268..65804 (L1 slot 0 = 268..524, L1 slot 1 = 524..780)
            // - Triple-indirect: logical 65804.. (slot 0 -> L2 slot 0 -> L1 slot 0 = logical 65804)
            let mut fs = TinyRegFs::new(1024, 128, false);
            let ino = 14u32;
            let blk_dir1 = 40u32;
            let blk_l1 = 41u32;
            let blk_l1_data = 42u32;
            let blk_l2_root = 43u32;
            let blk_l2_child = 44u32;
            let blk_l2_data = 45u32;
            let blk_l3_root = 46u32;
            let blk_l3_l2 = 47u32;
            let blk_l3_l1 = 48u32;
            let blk_l3_data = 49u32;

            fs.block_mut(blk_dir1)[..8].copy_from_slice(b"DIRECT_1");
            fs.block_mut(blk_l1_data)[..8].copy_from_slice(b"SINGLE_1");
            fs.block_mut(blk_l2_data)[..8].copy_from_slice(b"DOUBLE_2");
            fs.block_mut(blk_l3_data)[..8].copy_from_slice(b"TRIPLE_3");

            // Single-indirect block: slot 0 = 0 (sparse), slot 1 = blk_l1_data (logical 13)
            fs.block_mut(blk_l1)[4..8].copy_from_slice(&blk_l1_data.to_le_bytes());
            // Double-indirect root: slot 0 = 0 (256-block hole), slot 1 = blk_l2_child (logical 524)
            fs.block_mut(blk_l2_root)[4..8].copy_from_slice(&blk_l2_child.to_le_bytes());
            fs.block_mut(blk_l2_child)[0..4].copy_from_slice(&blk_l2_data.to_le_bytes());
            // Triple-indirect root: slot 0 -> blk_l3_l2 -> slot 0 -> blk_l3_l1 -> slot 0 -> blk_l3_data (logical 65804)
            fs.block_mut(blk_l3_root)[0..4].copy_from_slice(&blk_l3_l2.to_le_bytes());
            fs.block_mut(blk_l3_l2)[0..4].copy_from_slice(&blk_l3_l1.to_le_bytes());
            fs.block_mut(blk_l3_l1)[0..4].copy_from_slice(&blk_l3_data.to_le_bytes());

            let total_blocks = 12u64 + 256 + 256 * 256 + 1; // 65805 blocks (67,384,320 bytes)
            let file_size = total_blocks * 1024;
            let slot = fs.inode_slot_mut(ino);
            slot[0x00..0x02].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
            slot[0x04..0x08].copy_from_slice(&(file_size as u32).to_le_bytes());
            slot[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
            // Direct slot 0 = 0 (hole), direct slot 1 = blk_dir1, slots 2..12 = 0 (holes)
            slot[0x28 + 4..0x28 + 8].copy_from_slice(&blk_dir1.to_le_bytes());
            slot[0x28 + 48..0x28 + 52].copy_from_slice(&blk_l1.to_le_bytes());
            slot[0x28 + 52..0x28 + 56].copy_from_slice(&blk_l2_root.to_le_bytes());
            slot[0x28 + 56..0x28 + 60].copy_from_slice(&blk_l3_root.to_le_bytes());

            let mut reader = fs.open_reader(ino).unwrap();
            let mut offset = 0usize;
            let mut buf = vec![0u8; 64 * 1024];
            let mut seen_dir = false;
            let mut seen_single = false;
            let mut seen_double = false;
            let mut seen_triple = false;
            loop {
                let n = reader.read_bytes(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                for (expected_blk, tag, flag) in [
                    (1usize, b"DIRECT_1".as_slice(), &mut seen_dir),
                    (13usize, b"SINGLE_1".as_slice(), &mut seen_single),
                    (524usize, b"DOUBLE_2".as_slice(), &mut seen_double),
                    (65804usize, b"TRIPLE_3".as_slice(), &mut seen_triple),
                ] {
                    let target_off = expected_blk * 1024;
                    if target_off >= offset && target_off + 8 <= offset + n {
                        assert_eq!(&buf[target_off - offset..target_off - offset + 8], tag);
                        *flag = true;
                    }
                }
                // Check hole block 0 is all zeros.
                if offset == 0 {
                    assert!(buf[..1024].iter().all(|&b| b == 0));
                }
                offset += n;
            }
            assert_eq!(offset as u64, file_size);
            assert!(seen_dir && seen_single && seen_double && seen_triple);

            // Cyclic indirect block (double-indirect root pointing to itself) must fail closed!
            fs.block_mut(blk_l2_root)[0..4].copy_from_slice(&blk_l2_root.to_le_bytes());
            let mut cyc_reader = fs.open_reader(ino).unwrap();
            let mut err_seen = None;
            loop {
                match cyc_reader.read_bytes(&mut buf) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(e) => {
                        err_seen = Some(e);
                        break;
                    }
                }
            }
            assert!(
                matches!(err_seen, Some(KelsonError::Storage(ref s)) if s.contains("indirect block cycle")),
                "cyclic indirect block must fail closed, got {err_seen:?}"
            );
        }

        // 4. Inline regular files (`EXT4_INLINE_DATA_FL`): <= 60 bytes AND > 60 bytes via
        //    `system.data` inline xattr, plus missing xattr fail-closed.
        {
            let mut fs = TinyRegFs::new(4096, 64, true);

            // 4a. Short inline regular file (25 bytes in `i_block`).
            let ino_short = 15u32;
            let short_payload = b"hello inline ext4 regular";
            {
                let slot = fs.inode_slot_mut(ino_short);
                slot[0x00..0x02].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
                slot[0x04..0x08].copy_from_slice(&(short_payload.len() as u32).to_le_bytes());
                slot[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
                slot[0x20..0x24].copy_from_slice(&EXT4_INLINE_DATA_FL.to_le_bytes());
                slot[0x28..0x28 + short_payload.len()].copy_from_slice(short_payload);
            }
            fs.seal_inode_csum(ino_short);
            let mut r_short = fs.open_reader(ino_short).unwrap();
            let mut out_short = Vec::new();
            r_short.read_to_end(&mut out_short).unwrap();
            assert_eq!(out_short, short_payload);

            // 4b. Long inline regular file (96 bytes: 60 in `i_block` + 36 in `system.data` xattr).
            let ino_long = 16u32;
            let mut long_payload = Vec::with_capacity(96);
            for i in 0..96u8 {
                long_payload.push(b'A' + (i % 26));
            }
            {
                let slot = fs.inode_slot_mut(ino_long);
                slot[0x00..0x02].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
                slot[0x04..0x08].copy_from_slice(&(long_payload.len() as u32).to_le_bytes());
                slot[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
                slot[0x20..0x24].copy_from_slice(&EXT4_INLINE_DATA_FL.to_le_bytes());
                slot[0x28..0x28 + 60].copy_from_slice(&long_payload[..60]);
                // Inline xattr area starts at 128 + i_extra_isize (32) = 160.
                let xhdr = 160usize;
                slot[xhdr..xhdr + 4].copy_from_slice(&EXT4_XATTR_MAGIC.to_le_bytes());
                let entry = xhdr + 4; // 164
                // Value placed at offset 32 relative to val_base (164 + 32 = 196..232).
                slot[entry] = 4; // e_name_len = len("data")
                slot[entry + 1] = EXT4_XATTR_INDEX_SYSTEM;
                slot[entry + 2..entry + 4].copy_from_slice(&32u16.to_le_bytes()); // e_value_offs
                slot[entry + 4..entry + 8].copy_from_slice(&0u32.to_le_bytes()); // e_value_inum = 0
                slot[entry + 8..entry + 12].copy_from_slice(&36u32.to_le_bytes()); // e_value_size = 36
                slot[entry + 16..entry + 20].copy_from_slice(b"data");
                slot[entry + 32..entry + 32 + 36].copy_from_slice(&long_payload[60..]);
            }
            fs.seal_inode_csum(ino_long);
            let mut r_long = fs.open_reader(ino_long).unwrap();
            let mut out_long = Vec::new();
            r_long.read_to_end(&mut out_long).unwrap();
            assert_eq!(out_long, long_payload);

            // 4c. Inline file > 60 bytes without `system.data` xattr must fail closed.
            let ino_bad_inline = 17u32;
            {
                let slot = fs.inode_slot_mut(ino_bad_inline);
                slot[0x00..0x02].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
                slot[0x04..0x08].copy_from_slice(&80u32.to_le_bytes());
                slot[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
                slot[0x20..0x24].copy_from_slice(&EXT4_INLINE_DATA_FL.to_le_bytes());
            }
            fs.seal_inode_csum(ino_bad_inline);
            assert!(fs.open_reader(ino_bad_inline).is_err());
        }
    }
}
