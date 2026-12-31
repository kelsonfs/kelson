//! Flat-manifest copy-on-write block volume engine (MIT OR Apache-2.0).
//!
//! Design highlights:
//! - Fixed-size blocks grouped into chunks (default 128 KiB block × 1024 = 128 MiB/chunk).
//! - Flat `VolumeManifest` mapping `chunk_idx -> Vec<PackEntry>` directly — zero parent
//!   backing chains, so `fork` is strictly O(1) (2 object-store ops: GET parent + PUT child).
//! - Per-chunk compaction when `pack_count > max_packs_per_chunk` (default 16) or
//!   `dead_ratio > max_dead_ratio` (default 0.50).
//! - Single-writer fencing via `FenceToken` inside head object `h/{vol}` with CAS `put_if_match`.
//! - Data-before-metadata write ordering (packs PUT before manifest PUT before head CAS).
//! - Grace-period mark-and-sweep garbage collector.

pub mod engine;
pub mod manifest;
pub mod tiered;

pub use engine::{
    BlockVolumeEngine, CompactionReport, DEFAULT_KEEP_MANIFESTS, GcReport, WriteResult,
};
pub use manifest::{BlockConfig, BlockPack, HeadObject, PackEntry, VolumeManifest};
pub use tiered::{
    CHUNK_SIZE, ChunkLoc, ChunkStore, ChunkStoreStats, DEFAULT_SCRATCH_VOLUME_BYTES,
    DEFAULT_SOURCE_VOLUME_BYTES, MAX_SEGMENT_PACK_BYTES, SegmentWriteStats, TieredChunkStore,
    TieredChunkStoreConfig, TieredHeadObject, TieredVolumeManifest, ZERO_CHUNK_HASH, cas_head,
    diff_chunk_maps, fork_manifest, load_head, load_manifest, save_manifest,
};
