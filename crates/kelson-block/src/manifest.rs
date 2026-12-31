use chrono::{DateTime, Utc};
use kelson_core::{FenceToken, VersionId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockConfig {
    /// Block granularity in bytes (default: 128 KiB).
    pub block_size: usize,
    /// Number of blocks per chunk (default: 1024 => 128 MiB chunk).
    pub chunk_blocks: usize,
    /// Trigger per-chunk compaction once a chunk holds strictly more than this many packs.
    pub max_packs_per_chunk: usize,
    /// Trigger per-chunk compaction once dead-entry ratio exceeds this fraction.
    pub max_dead_ratio: f64,
    /// Zstd compression level for packs.
    pub zstd_level: i32,
}

impl Default for BlockConfig {
    fn default() -> Self {
        Self {
            block_size: 128 * 1024,
            chunk_blocks: 1024,
            max_packs_per_chunk: 16,
            max_dead_ratio: 0.50,
            zstd_level: 3,
        }
    }
}

impl BlockConfig {
    /// Compact config tuned for fast unit tests and local microbenchmarks.
    pub fn small_for_bench() -> Self {
        Self {
            block_size: 4096,
            chunk_blocks: 16,
            max_packs_per_chunk: 16,
            max_dead_ratio: 0.50,
            zstd_level: 1,
        }
    }

    pub fn validate(&self) -> kelson_core::Result<()> {
        if self.block_size == 0 || self.block_size > u32::MAX as usize {
            return Err(kelson_core::KelsonError::InvalidArgument(format!(
                "invalid block_size: {}",
                self.block_size
            )));
        }
        if self.chunk_blocks == 0 || self.chunk_blocks > u32::MAX as usize {
            return Err(kelson_core::KelsonError::InvalidArgument(format!(
                "invalid chunk_blocks: {}",
                self.chunk_blocks
            )));
        }
        let _ = self
            .block_size
            .checked_mul(self.chunk_blocks)
            .ok_or_else(|| {
                kelson_core::KelsonError::InvalidArgument(
                    "block_size * chunk_blocks overflows usize".into(),
                )
            })?;
        Ok(())
    }

    pub fn chunk_size(&self) -> usize {
        self.block_size.saturating_mul(self.chunk_blocks)
    }

    pub fn split_block(&self, global_block: u64) -> (u64, u32) {
        let cb = self.chunk_blocks as u64;
        (global_block / cb, (global_block % cb) as u32)
    }
}

/// Content-addressed compressed pack holding modified blocks for a single chunk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockPack {
    pub chunk_idx: u64,
    pub block_size: usize,
    /// Maps local block index inside chunk (`0..chunk_blocks`) to raw block bytes.
    pub blocks: BTreeMap<u32, Vec<u8>>,
}

/// Metadata entry inside a flat `VolumeManifest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackEntry {
    pub pack_id: VersionId,
    /// Sorted local block indices present in this pack (used for fast lookup & dead accounting).
    pub block_indices: Vec<u32>,
    pub compressed_bytes: usize,
    pub created_at: DateTime<Utc>,
}

/// Flat volume manifest mapping every modified chunk directly to its ordered pack list
/// (oldest -> newest). Forking copies this manifest without referencing a parent chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeManifest {
    pub volume_id: String,
    pub version_id: VersionId,
    pub volume_size_bytes: u64,
    pub block_size: usize,
    pub chunk_blocks: usize,
    pub generation: u64,
    pub fence_token: FenceToken,
    pub created_at: DateTime<Utc>,
    /// Ordered oldest -> newest packs per chunk.
    pub chunks: BTreeMap<u64, Vec<PackEntry>>,
}

impl VolumeManifest {
    pub fn total_packs(&self) -> usize {
        self.chunks.values().map(Vec::len).sum()
    }

    pub fn max_chunk_packs(&self) -> usize {
        self.chunks.values().map(Vec::len).max().unwrap_or(0)
    }

    pub fn referenced_pack_ids(&self) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        for entries in self.chunks.values() {
            for e in entries {
                set.insert(e.pack_id.0.clone());
            }
        }
        set
    }

    /// Computes `(total_entries, dead_entries, dead_ratio)` for a single chunk by counting
    /// block entries shadowed by newer packs in the same chunk.
    pub fn chunk_dead_stats(&self, chunk_idx: u64) -> (usize, usize, f64) {
        let Some(entries) = self.chunks.get(&chunk_idx) else {
            return (0, 0, 0.0);
        };
        let mut seen = BTreeSet::new();
        let mut total = 0usize;
        let mut dead = 0usize;
        for entry in entries.iter().rev() {
            for &idx in &entry.block_indices {
                total += 1;
                if !seen.insert(idx) {
                    dead += 1;
                }
            }
        }
        let ratio = if total == 0 {
            0.0
        } else {
            dead as f64 / total as f64
        };
        (total, dead, ratio)
    }

    pub fn split_block(&self, global_block: u64) -> kelson_core::Result<(u64, u32)> {
        if self.block_size == 0 || self.chunk_blocks == 0 || self.chunk_blocks > u32::MAX as usize {
            return Err(kelson_core::KelsonError::InvalidArgument(format!(
                "invalid manifest geometry: block_size={}, chunk_blocks={}",
                self.block_size, self.chunk_blocks
            )));
        }
        let start = global_block
            .checked_mul(self.block_size as u64)
            .ok_or_else(|| {
                kelson_core::KelsonError::InvalidArgument("block offset overflow".into())
            })?;
        if start >= self.volume_size_bytes {
            return Err(kelson_core::KelsonError::InvalidArgument(format!(
                "block {global_block} out of bounds for volume size {}",
                self.volume_size_bytes
            )));
        }
        let cb = self.chunk_blocks as u64;
        Ok((global_block / cb, (global_block % cb) as u32))
    }

    /// Canonical digest used as manifest `VersionId` (excluding `version_id` itself).
    pub fn compute_version_id(&self) -> kelson_core::Result<VersionId> {
        let mut copy = self.clone();
        copy.version_id = VersionId::new("");
        let bytes = serde_json::to_vec(&copy)?;
        Ok(VersionId::from_bytes(&bytes))
    }
}

/// Head pointer stored at `h/{volume_id}`. Guards single-writer mutations with CAS etag
/// and monotonic `fence_token`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeadObject {
    pub volume_id: String,
    pub manifest_version: VersionId,
    pub generation: u64,
    pub fence_token: FenceToken,
    pub updated_at: DateTime<Utc>,
}
