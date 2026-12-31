//! Versioned workspace filesystem (object-backed commit DAG + deterministic `ext4` synthesis).
//!
//! - Offline API (`read`, `list`, `glob`, `grep`, `stat`, `diff`, `fork`, `merge`, `begin` tx)
//!   runs directly against CAS + commit DAG with zero VM startup.
//! - `head_store` decouples branch head CAS behind `HeadStore` (`ObjectStoreHeadStore` default,
//!   or pooled Tokio-safe `PostgresHeadStore`).
//! - `grep` defaults to strict case-sensitive matching to match native `ripgrep` (ensuring offline search and in-VM grep return identical results).
//! - `ext4_bridge` deterministically synthesizes an `ext4` image (fixed FSID derived from
//!   tree hash + `E2FSPROGS_FAKE_TIME`), verifies it with `e2fsck -fn`, and parses it offline
//!   using pure-Rust `ext4-view`.

pub mod ext4_bridge;
pub mod ext4_chunk_reader;
pub mod ext4_fast_diff;
pub mod head_store;
pub mod merge;
pub mod overlay;
pub mod store;
pub mod tree;

pub use ext4_bridge::{
    Ext4ExportReport, SidecarFileEntry, SidecarFileIndex, THIN_EXT4_FEATURES,
    apply_ext4_mode_fixups, build_sidecar_index, configured_ext4_root_owner,
    create_thin_ext4_from_dir, deterministic_uuid_from_hash, ingest_sparse_ext4_to_chunks,
    lchown_tree_if_root, locate_tool, read_file_from_ext4, replay_dir_delta_to_tx,
    replay_ext4_delta_to_tx, resolve_ext4_root_owner_values, synthesize_ext4,
    synthesize_ext4_fixed_size, verify_ext4_fsck,
};
pub use ext4_chunk_reader::{
    ChunkMapExt4Reader, ChunkReadProvider, MemChunkProvider, SparseChunkMap, TIERED_CHUNK_SIZE,
    ZeroVmEntry, ZeroVmExt4Volume, ZeroVmGrepMatch, ZeroVmKind, ZeroVmStat, is_zero_chunk,
    zero_chunk_hash,
};
pub use ext4_fast_diff::{
    ChangeStatus, ChangedFile, DirChildEntry, Ext4FileWalkGuard, FastDiffResult, InodePathCache,
    diff_chunk_volumes, unified_diff_for_changes,
};
pub use head_store::{
    HeadStore, MakeRustlsConnect, ObjectStoreHeadStore, PostgresHeadStore, connect_postgres,
};
pub use merge::{MergeConflict, MergeOutcome, merge_three_way, merge_three_way_has_conflicts};
pub use overlay::{
    OverlayDelta, OverlayUpsert, PendingOverlay, UnifiedVolumeView, VolumeMergeOutcome, VolumeRef,
    is_path_under_deleted_subtrees, three_way_merge_volumes,
};
pub use store::{
    BranchCompareSummary, BranchRef, Commit, DEFAULT_GC_GRACE_PERIOD, GcReport, GrepMatch,
    GrepOptions, MAX_FILE_BYTES, RollbackBranchResult, StagedChange, TextEdit, WorkspaceStore,
    WorkspaceTx, extract_scratch_prefixes, subtree_policy_from_prefixes, validate_scratch_prefix,
    validate_symlink_target,
};
pub use tree::{
    FileEntry, FileTree, FsResolveError, ResolvedEntry, ResolvedKind, normalize_dir_path,
    normalize_rel_path, trace_symlink_chain_in_map, validate_all_symlink_chains,
    validate_symlink_chain_in_map,
};
