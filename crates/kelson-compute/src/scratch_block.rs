//! Dual-layer `SubtreePolicy` <-> `kelson-block` scratch volume persistence.
//!
//! Snapshots workspace subtrees classified as [`SubtreeClass::ScratchBlock`] (such as
//! `node_modules/`, `target/`, `.venv/`, including nested monorepo paths) into flat-manifest
//! copy-on-write [`kelson_block::BlockVolumeEngine`] volumes stored in the workspace's
//! [`kelson_core::ObjectStore`], and records the resulting `"{vol_id}@{manifest_version}"`
//! reference on [`kelson_fs::Commit::block_manifest_ref`].
//!
//! On subsequent attachments — including across separate nodes or after O(1) workspace/branch
//! forks (`fork_workspace` / `fork_branch`) — scratch subtrees are restored directly from
//! `kelson-block`, performing an O(1) `fork_from_manifest` (2 PUTs, 0 pack copies) whenever a
//! forked workspace or branch materializes its own volume head.

#[cfg(unix)]
use crate::local::read_dir_entry_names_bounded;
use crate::local::{
    canonical_child_rel, canonical_rel_pathbuf, collect_symlinks_on_disk, extract_tree_symlinks,
    find_scratch_dirs_with_limits, remove_dir_best_effort,
};
use chrono::Utc;
use ext4_view::{Ext4, PathBuf as Ext4PathBuf};
use kelson_block::{BlockConfig, BlockVolumeEngine, HeadObject, VolumeManifest};
use kelson_core::{
    BranchName, KelsonError, Result, SubtreeClass, SubtreePolicy, VersionId, WorkspaceId,
    validate_identifier,
};
use kelson_fs::{
    Ext4FileWalkGuard, FileTree, MAX_FILE_BYTES, WorkspaceStore, apply_ext4_mode_fixups,
    deterministic_uuid_from_hash, locate_tool, normalize_rel_path, synthesize_ext4_fixed_size,
    trace_symlink_chain_in_map, validate_all_symlink_chains, validate_symlink_target,
    verify_ext4_fsck,
};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(unix)]
use std::ffi::{CStr, CString, OsString};
use std::fs;
use std::io::Read;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(unix)]
use std::os::unix::ffi::{OsStrExt, OsStringExt};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const ARCHIVE_MAGIC: &[u8; 8] = b"KBLKSC01";
const ARCHIVE_HEADER_LEN: usize = 64;
/// Virtual sparse capacity for per-(workspace, branch) scratch block volumes (4 GiB sparse).
/// Unwritten blocks consume zero object-store space.
const SCRATCH_VOL_SIZE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_SCRATCH_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;
/// Per-entry fixed wire framing overhead in `encode_scratch_archive`:
/// `kind (1) + mode (4) + path_len (4) + data_len (8) = 17` bytes, plus `rel_path.len()`.
const SCRATCH_ENTRY_HEADER_BYTES: usize = 1 + 4 + 4 + 8;
const MAX_SCRATCH_SCAN_DEPTH: usize = 128;
const MAX_SCRATCH_SCAN_ENTRIES: usize = 100_000;
const MAX_SYMLINK_TARGET_BYTES: usize = 64 * 1024;
const MAX_STATE_SYMLINK_BYTES: usize = 16 * 1024 * 1024;
const MAX_FENCE_RETRIES: usize = 4;

/// Feature exclusions for `synthesize_ext4_fixed_size_with_scratch` (journal disabled +
/// `ext4-view 1.0.0` compatibility on modern e2fsprogs 1.47+ builds; mirrors `ext4_bridge.rs`).
const SYNTH_FIXED_EXT4_FEATURES: &str =
    "^has_journal,^inline_data,^ea_inode,^large_dir,^meta_bg,^orphan_file,^encrypt,^casefold";

/// Structured prefix identifying scratch size-cap overflow errors so callers can degrade
/// gracefully (committing source files and retaining host scratch cache) while still
/// propagating real I/O or security failures.
pub const SCRATCH_OVERFLOW_ERR_PREFIX: &str = "scratch_overflow:";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum ScratchEntryKind {
    File = 1,
    Dir = 2,
    Symlink = 3,
}

impl ScratchEntryKind {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::File),
            2 => Some(Self::Dir),
            3 => Some(Self::Symlink),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct ScratchEntry {
    rel_path: String,
    kind: ScratchEntryKind,
    mode: u32,
    data: Vec<u8>,
}

/// Outcome of snapshotting a workspace's `ScratchBlock` subtrees into `kelson-block`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScratchSnapshotOutcome {
    /// Scratch content matches the existing `block_manifest_ref` / digest; no write needed.
    Unchanged,
    /// Previously persisted scratch directories were removed; clear `block_manifest_ref`.
    Cleared,
    /// Scratch subtrees were persisted to `kelson-block` under `manifest_ref`.
    Updated {
        manifest_ref: String,
        digest: [u8; 32],
    },
}

/// Graceful outcome wrapper for scratch block snapshotting that distinguishes size-limit
/// overflow from real I/O or security errors without altering [`ScratchSnapshotOutcome`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScratchBlockOutcome {
    Snapshot(ScratchSnapshotOutcome),
    SkippedOverflow { reason: String },
}

fn scratch_archive_overflow_error(context: &str) -> KelsonError {
    KelsonError::InvalidArgument(format!(
        "{SCRATCH_OVERFLOW_ERR_PREFIX} {context} exceeds MAX_SCRATCH_ARCHIVE_BYTES ({MAX_SCRATCH_ARCHIVE_BYTES})"
    ))
}

fn scratch_file_overflow_error(context: &str, rel: &str, size_bytes: u64) -> KelsonError {
    KelsonError::InvalidArgument(format!(
        "{SCRATCH_OVERFLOW_ERR_PREFIX} {context} {rel} exceeds MAX_FILE_BYTES ({size_bytes} > {MAX_FILE_BYTES})"
    ))
}

fn charge_scratch_entry_budget(
    total_bytes: &mut usize,
    rel_len: usize,
    data_len: usize,
    max_archive_bytes: usize,
    context: &str,
) -> Result<()> {
    let record_len = SCRATCH_ENTRY_HEADER_BYTES
        .saturating_add(rel_len)
        .saturating_add(data_len);
    let next = total_bytes.saturating_add(record_len);
    if next > max_archive_bytes {
        return Err(scratch_archive_overflow_error(context));
    }
    *total_bytes = next;
    Ok(())
}

/// Returns `true` when `err` represents a scratch-size limit overflow (`MAX_SCRATCH_ARCHIVE_BYTES`
/// or `MAX_FILE_BYTES`), allowing callers to commit source files cleanly while preserving the
/// local host scratch cache and emitting a warning.
pub fn is_scratch_overflow_error(err: &KelsonError) -> bool {
    matches!(err, KelsonError::InvalidArgument(msg) if msg.starts_with(SCRATCH_OVERFLOW_ERR_PREFIX))
}

/// Deterministic `kelson-block` volume ID for a `(workspace_id, branch)` scratch volume.
pub fn scratch_vol_id(ws_id: &WorkspaceId, branch: &BranchName) -> String {
    let key = VersionId::from_bytes(
        format!("kelson-scratch-v1:{}:{}", ws_id.as_str(), branch.as_str()).as_bytes(),
    );
    format!("scratch-{}", &key.as_str()[..24])
}

/// Formats a `Commit::block_manifest_ref` value (`"{vol_id}@{manifest_version}"`).
pub fn format_block_manifest_ref(vol_id: &str, version: &VersionId) -> String {
    format!("{vol_id}@{}", version.as_str())
}

/// Parses a `Commit::block_manifest_ref` value into `(vol_id, manifest_version)`.
pub fn parse_block_manifest_ref(manifest_ref: &str) -> Option<(&str, VersionId)> {
    let (vol_id, ver_str) = manifest_ref.split_once('@')?;
    if validate_identifier("vol_id", vol_id, false).is_err()
        || validate_identifier("manifest_version", ver_str, false).is_err()
    {
        return None;
    }
    Some((vol_id, VersionId::new(ver_str.to_string())))
}

fn engine_for(ws_store: &WorkspaceStore) -> BlockVolumeEngine {
    BlockVolumeEngine::new(ws_store.object_store(), BlockConfig::default())
}

fn encode_scratch_archive(entries: &[ScratchEntry]) -> Result<(Vec<u8>, [u8; 32])> {
    let mut sorted: Vec<&ScratchEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    sorted.dedup_by(|a, b| a.rel_path == b.rel_path);

    let mut out = vec![0u8; ARCHIVE_HEADER_LEN];
    for entry in &sorted {
        let path_bytes = entry.rel_path.as_bytes();
        let path_len = u32::try_from(path_bytes.len())
            .map_err(|_| KelsonError::InvalidArgument("scratch path too long".into()))?;
        let data_len = entry.data.len() as u64;
        let record_len = 1usize
            .saturating_add(4)
            .saturating_add(4)
            .saturating_add(path_bytes.len())
            .saturating_add(8)
            .saturating_add(entry.data.len());
        let payload_so_far = out.len().saturating_sub(ARCHIVE_HEADER_LEN);
        if payload_so_far.saturating_add(record_len) > MAX_SCRATCH_ARCHIVE_BYTES {
            return Err(scratch_archive_overflow_error("scratch archive"));
        }
        out.push(entry.kind as u8);
        out.extend_from_slice(&(entry.mode & 0o777).to_le_bytes());
        out.extend_from_slice(&path_len.to_le_bytes());
        out.extend_from_slice(path_bytes);
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&entry.data);
    }

    let payload_len = out.len() - ARCHIVE_HEADER_LEN;
    let digest = *blake3::hash(&out[ARCHIVE_HEADER_LEN..]).as_bytes();
    out[0..8].copy_from_slice(ARCHIVE_MAGIC);
    out[8..16].copy_from_slice(&(payload_len as u64).to_le_bytes());
    out[16..48].copy_from_slice(&digest);
    out[48..56].copy_from_slice(&(sorted.len() as u64).to_le_bytes());
    out[56..64].copy_from_slice(&0u64.to_le_bytes());
    Ok((out, digest))
}

fn parse_archive_header(block0: &[u8]) -> Result<(usize, [u8; 32], usize)> {
    if block0.len() < ARCHIVE_HEADER_LEN || &block0[..8] != ARCHIVE_MAGIC {
        return Err(KelsonError::Storage(
            "invalid scratch block archive magic/header".to_string(),
        ));
    }
    let payload_len = u64::from_le_bytes(block0[8..16].try_into().unwrap()) as usize;
    if payload_len > MAX_SCRATCH_ARCHIVE_BYTES {
        return Err(KelsonError::Storage(format!(
            "scratch archive payload_len {payload_len} exceeds max {MAX_SCRATCH_ARCHIVE_BYTES}"
        )));
    }
    let mut expected_digest = [0u8; 32];
    expected_digest.copy_from_slice(&block0[16..48]);
    let entry_count = u64::from_le_bytes(block0[48..56].try_into().unwrap()) as usize;
    Ok((payload_len, expected_digest, entry_count))
}

fn decode_scratch_archive(raw: &[u8]) -> Result<(Vec<ScratchEntry>, [u8; 32])> {
    let (payload_len, expected_digest, entry_count) = parse_archive_header(raw)?;
    let end = ARCHIVE_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| KelsonError::Storage("scratch archive length overflow".into()))?;
    if raw.len() < end {
        return Err(KelsonError::Storage(format!(
            "truncated scratch archive: have {}, need {end}",
            raw.len()
        )));
    }
    let payload = &raw[ARCHIVE_HEADER_LEN..end];
    let actual_digest = *blake3::hash(payload).as_bytes();
    if actual_digest != expected_digest {
        return Err(KelsonError::ChecksumMismatch {
            id: "scratch-block-archive".to_string(),
            expected: blake3::Hash::from(expected_digest).to_hex().to_string(),
            actual: blake3::Hash::from(actual_digest).to_hex().to_string(),
        });
    }

    let mut off = 0usize;
    let mut entries = Vec::with_capacity(entry_count.min(65_536));
    for _ in 0..entry_count {
        if off + 9 > payload.len() {
            return Err(KelsonError::Storage(
                "truncated scratch entry header".into(),
            ));
        }
        let kind = ScratchEntryKind::from_u8(payload[off]).ok_or_else(|| {
            KelsonError::Storage(format!("unknown scratch entry kind {}", payload[off]))
        })?;
        off += 1;
        let mode = u32::from_le_bytes(payload[off..off + 4].try_into().unwrap());
        off += 4;
        let path_len = u32::from_le_bytes(payload[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if off.saturating_add(path_len).saturating_add(8) > payload.len() {
            return Err(KelsonError::Storage("truncated scratch entry path".into()));
        }
        let rel_path = std::str::from_utf8(&payload[off..off + path_len])
            .map_err(|e| KelsonError::Storage(format!("invalid UTF-8 scratch path: {e}")))?
            .to_string();
        off += path_len;
        let data_len = u64::from_le_bytes(payload[off..off + 8].try_into().unwrap()) as usize;
        off += 8;
        if off.saturating_add(data_len) > payload.len() {
            return Err(KelsonError::Storage("truncated scratch entry data".into()));
        }
        let data = payload[off..off + data_len].to_vec();
        off += data_len;
        entries.push(ScratchEntry {
            rel_path,
            kind,
            mode,
            data,
        });
    }
    if off != payload.len() {
        return Err(KelsonError::Storage(format!(
            "trailing bytes in scratch archive: {off} != {}",
            payload.len()
        )));
    }
    Ok((entries, expected_digest))
}

fn read_archive_from_manifest(
    engine: &BlockVolumeEngine,
    manifest: &VolumeManifest,
) -> Result<(Vec<ScratchEntry>, [u8; 32])> {
    let block_size = manifest.block_size.max(1);
    let chunk_blocks = manifest.chunk_blocks.max(1) as u64;
    let chunk0 = engine.read_chunk_blocks(manifest, 0)?;
    let zero_block = vec![0u8; block_size];
    let block0 = chunk0.get(&0).map(Vec::as_slice).unwrap_or(&zero_block);
    let (payload_len, _, _) = parse_archive_header(block0)?;
    let total_bytes = ARCHIVE_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| KelsonError::Storage("scratch archive total_bytes overflow".into()))?;
    let num_blocks = total_bytes.div_ceil(block_size).max(1) as u64;
    let (last_chunk, _) = manifest.split_block(num_blocks - 1)?;

    let mut raw = Vec::with_capacity(total_bytes);
    let chunk0_end = num_blocks.min(chunk_blocks);
    for local_idx in 0..chunk0_end {
        let blk = chunk0
            .get(&(local_idx as u32))
            .map(Vec::as_slice)
            .unwrap_or(&zero_block);
        let need = total_bytes - raw.len();
        let take = need.min(blk.len());
        raw.extend_from_slice(&blk[..take]);
    }

    for chunk_idx in 1..=last_chunk {
        let start_blk = chunk_idx.saturating_mul(chunk_blocks);
        let end_blk = (chunk_idx + 1).saturating_mul(chunk_blocks).min(num_blocks);
        let indices: Vec<u64> = (start_blk..end_blk).collect();
        let blocks = engine.read_blocks_batched(manifest, &indices)?;
        for blk_opt in blocks {
            let blk = blk_opt.as_deref().unwrap_or(&zero_block);
            let need = total_bytes - raw.len();
            let take = need.min(blk.len());
            raw.extend_from_slice(&blk[..take]);
        }
    }
    decode_scratch_archive(&raw)
}

fn ensure_no_symlink_ancestors(root: &Path, norm_rel: &str) -> Result<()> {
    let mut cur = root.to_path_buf();
    let parts: Vec<&str> = norm_rel.split('/').collect();
    for seg in &parts[..parts.len().saturating_sub(1)] {
        cur.push(seg);
        if let Ok(md) = fs::symlink_metadata(&cur)
            && md.file_type().is_symlink()
        {
            return Err(KelsonError::InvalidArgument(format!(
                "refusing to traverse symlink ancestor while restoring scratch path {norm_rel}"
            )));
        }
    }
    Ok(())
}

fn materialize_scratch_entries(
    entries: &[ScratchEntry],
    dest_dir: &Path,
    policy: &SubtreePolicy,
    known_state_symlinks: Option<&BTreeMap<String, String>>,
    mode_fixups: Option<&mut Vec<(String, u32)>>,
) -> Result<usize> {
    #[cfg(unix)]
    let running_as_root = unsafe { libc::geteuid() == 0 };
    let mut materialized = 0usize;
    let mut fixups = mode_fixups;

    // Validate all symlinks in the scratch archive together with any symlinks already present in
    // `dest_dir` AND any authoritative `FileTree` symlinks BEFORE creating any files or links so
    // chained symlink escapes are always rejected (fail closed).
    let mut combined_symlinks = collect_symlinks_on_disk(dest_dir)?;
    if let Some(known) = known_state_symlinks {
        for (rel, target) in known {
            if let Ok(norm) = normalize_rel_path(rel) {
                combined_symlinks
                    .entry(norm)
                    .or_insert_with(|| target.clone());
            }
        }
    }
    for entry in entries {
        if entry.kind != ScratchEntryKind::Symlink {
            continue;
        }
        let Ok(norm) = normalize_rel_path(&entry.rel_path) else {
            continue;
        };
        if policy.classify(&norm) != SubtreeClass::ScratchBlock {
            continue;
        }
        let target = std::str::from_utf8(&entry.data).map_err(|e| {
            KelsonError::InvalidArgument(format!("invalid UTF-8 symlink target for {norm}: {e}"))
        })?;
        validate_symlink_target(&norm, target)?;
        combined_symlinks.insert(norm, target.to_string());
    }
    validate_all_symlink_chains(&combined_symlinks)?;

    // Create directories first so parent directories exist with deterministic structure.
    for entry in entries {
        if entry.kind != ScratchEntryKind::Dir {
            continue;
        }
        let Ok(norm) = normalize_rel_path(&entry.rel_path) else {
            continue;
        };
        if policy.classify(&norm) != SubtreeClass::ScratchBlock {
            continue;
        }
        ensure_no_symlink_ancestors(dest_dir, &norm)?;
        let full = dest_dir.join(&norm);
        if let Ok(md) = fs::symlink_metadata(&full)
            && !md.file_type().is_dir()
        {
            let _ = fs::remove_file(&full);
        }
        if let Some(ref mut list) = fixups {
            list.retain(|(p, _)| p != &norm);
        }
        fs::create_dir_all(&full)?;
        materialized += 1;
    }

    for entry in entries {
        if entry.kind == ScratchEntryKind::Dir {
            continue;
        }
        let Ok(norm) = normalize_rel_path(&entry.rel_path) else {
            continue;
        };
        if policy.classify(&norm) != SubtreeClass::ScratchBlock {
            continue;
        }
        ensure_no_symlink_ancestors(dest_dir, &norm)?;
        let full = dest_dir.join(&norm);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Ok(md) = fs::symlink_metadata(&full) {
            if md.file_type().is_dir() {
                remove_dir_best_effort(&full);
            } else {
                let _ = fs::remove_file(&full);
            }
        }
        if let Some(ref mut list) = fixups {
            let prefix = format!("{norm}/");
            list.retain(|(p, _)| p != &norm && !p.starts_with(&prefix));
        }
        match entry.kind {
            ScratchEntryKind::File => {
                fs::write(&full, &entry.data)?;
                #[cfg(unix)]
                {
                    let exact_mode = entry.mode & 0o777;
                    if fixups.is_some() && !running_as_root && (exact_mode & 0o400) == 0 {
                        fs::set_permissions(&full, fs::Permissions::from_mode(exact_mode | 0o400))?;
                        if let Some(ref mut list) = fixups {
                            list.push((norm, exact_mode));
                        }
                    } else {
                        fs::set_permissions(&full, fs::Permissions::from_mode(exact_mode))?;
                    }
                }
                materialized += 1;
            }
            ScratchEntryKind::Symlink => {
                let target = std::str::from_utf8(&entry.data).map_err(|e| {
                    KelsonError::InvalidArgument(format!(
                        "invalid UTF-8 symlink target for {norm}: {e}"
                    ))
                })?;
                validate_symlink_target(&norm, target)?;
                #[cfg(unix)]
                std::os::unix::fs::symlink(target, &full)?;
                #[cfg(not(unix))]
                fs::write(&full, target.as_bytes())?;
                materialized += 1;
            }
            ScratchEntryKind::Dir => {}
        }
    }
    Ok(materialized)
}

/// Restores persisted `SubtreeClass::ScratchBlock` subtrees referenced by `block_manifest_ref`
/// from `kelson-block` into `dest_dir`.
///
/// When attaching to a forked workspace or branch whose `scratch_vol_id` differs from the
/// referenced source volume, performs an O(1) `BlockVolumeEngine::fork_from_manifest` (2 PUTs,
/// 0 pack copies) so the child owns an independent block volume head sharing the parent's packs.
///
/// Falls back gracefully (returning `Ok(None)`) if `block_manifest_ref` is absent, malformed, or
/// references a missing manifest/pack so attachments are never blocked by missing scratch caches.
pub fn restore_scratch_from_block(
    ws_store: &WorkspaceStore,
    ws_id: &WorkspaceId,
    branch: &BranchName,
    block_manifest_ref: Option<&str>,
    dest_dir: &Path,
) -> Result<Option<[u8; 32]>> {
    restore_scratch_from_block_with_state_symlinks(
        ws_store,
        ws_id,
        branch,
        block_manifest_ref,
        dest_dir,
        None,
    )
}

/// Like [`restore_scratch_from_block`], merging authoritative in-memory `State` symlinks from
/// `FileTree` into restore-time cross-subtree chained symlink validation.
pub(crate) fn restore_scratch_from_block_with_state_symlinks(
    ws_store: &WorkspaceStore,
    ws_id: &WorkspaceId,
    branch: &BranchName,
    block_manifest_ref: Option<&str>,
    dest_dir: &Path,
    known_state_symlinks: Option<&BTreeMap<String, String>>,
) -> Result<Option<[u8; 32]>> {
    let Some(ref_str) = block_manifest_ref else {
        return Ok(None);
    };
    let (digest, _) = restore_scratch_from_block_inner(
        ws_store,
        ws_id,
        branch,
        ref_str,
        dest_dir,
        known_state_symlinks,
        None,
    )?;
    Ok(digest)
}

fn restore_scratch_from_block_inner(
    ws_store: &WorkspaceStore,
    ws_id: &WorkspaceId,
    branch: &BranchName,
    ref_str: &str,
    dest_dir: &Path,
    known_state_symlinks: Option<&BTreeMap<String, String>>,
    mode_fixups: Option<&mut Vec<(String, u32)>>,
) -> Result<(Option<[u8; 32]>, usize)> {
    let Some((src_vol_id, src_ver)) = parse_block_manifest_ref(ref_str) else {
        tracing::warn!(
            ws = %ws_id,
            branch = %branch,
            block_manifest_ref = ref_str,
            "ignoring malformed block_manifest_ref"
        );
        return Ok((None, 0));
    };

    let engine = engine_for(ws_store);
    let src_manifest = match engine.load_manifest(src_vol_id, &src_ver) {
        Ok(m) => m,
        Err(KelsonError::NotFound(_)) => {
            tracing::warn!(
                ws = %ws_id,
                branch = %branch,
                block_manifest_ref = ref_str,
                "scratch block manifest not found; continuing with empty scratch"
            );
            return Ok((None, 0));
        }
        Err(e) => return Err(e),
    };

    // O(1) flat-manifest fork whenever a forked workspace or branch attaches for the first time.
    let dst_vol_id = scratch_vol_id(ws_id, branch);
    if dst_vol_id != src_vol_id
        && matches!(engine.load_head(&dst_vol_id), Err(KelsonError::NotFound(_)))
    {
        match engine.fork_from_manifest(&src_manifest, &dst_vol_id) {
            Ok(_) => {
                tracing::debug!(
                    src_vol = src_vol_id,
                    dst_vol = %dst_vol_id,
                    "forked scratch block volume in O(1)"
                );
            }
            Err(KelsonError::AlreadyExists(_)) => {}
            Err(e) => {
                tracing::warn!(
                    src_vol = src_vol_id,
                    dst_vol = %dst_vol_id,
                    error = %e,
                    "best-effort O(1) scratch block fork skipped"
                );
            }
        }
    }

    let (entries, digest) = match read_archive_from_manifest(&engine, &src_manifest) {
        Ok(res) => res,
        Err(KelsonError::NotFound(_)) => {
            tracing::warn!(
                ws = %ws_id,
                branch = %branch,
                block_manifest_ref = ref_str,
                "scratch block pack missing; falling back cleanly"
            );
            return Ok((None, 0));
        }
        Err(e) => return Err(e),
    };

    let policy = ws_store.get_subtree_policy(ws_id)?;
    let count = materialize_scratch_entries(
        &entries,
        dest_dir,
        &policy,
        known_state_symlinks,
        mode_fixups,
    )?;
    Ok((Some(digest), count))
}

fn collect_dir_scratch_entries(root: &Path, policy: &SubtreePolicy) -> Result<Vec<ScratchEntry>> {
    collect_dir_scratch_entries_with_limit(root, policy, MAX_SCRATCH_ARCHIVE_BYTES)
}

fn collect_dir_scratch_entries_with_limit(
    root: &Path,
    policy: &SubtreePolicy,
    max_archive_bytes: usize,
) -> Result<Vec<ScratchEntry>> {
    collect_dir_scratch_entries_with_limits(
        root,
        policy,
        max_archive_bytes,
        MAX_SCRATCH_SCAN_ENTRIES,
    )
}

fn collect_dir_scratch_entries_with_limits(
    root: &Path,
    policy: &SubtreePolicy,
    max_archive_bytes: usize,
    max_entries: usize,
) -> Result<Vec<ScratchEntry>> {
    let mut entries_seen = 0usize;
    collect_dir_scratch_entries_with_limits_counted(
        root,
        policy,
        max_archive_bytes,
        max_entries,
        &mut entries_seen,
    )
}

fn collect_dir_scratch_entries_with_limits_counted(
    root: &Path,
    policy: &SubtreePolicy,
    max_archive_bytes: usize,
    max_entries: usize,
    entries_seen: &mut usize,
) -> Result<Vec<ScratchEntry>> {
    let mut entries = Vec::new();
    let mut total_bytes = 0usize;
    let scratch_roots = find_scratch_dirs_with_limits(root, policy, entries_seen, max_entries)?;

    #[cfg(unix)]
    let root_fd = open_dir_root_fd(root)?;

    for rel_root in scratch_roots {
        #[cfg(unix)]
        {
            let norm = canonical_rel_pathbuf(&rel_root)?;
            let Some(scratch_fd) = open_existing_dir_nosymlink_rel(root_fd.as_raw_fd(), &norm)?
            else {
                continue;
            };
            let initial_depth = norm.split('/').count();
            if initial_depth > MAX_SCRATCH_SCAN_DEPTH {
                return Err(KelsonError::InvalidArgument(format!(
                    "scratch subtree scan exceeded MAX_SCRATCH_SCAN_DEPTH ({MAX_SCRATCH_SCAN_DEPTH}) at {norm}"
                )));
            }
            // Note: `rel_root` itself was already charged to `entries_seen` during
            // `find_scratch_dirs_with_limits` above; do not double-count it here.
            charge_scratch_entry_budget(
                &mut total_bytes,
                norm.len(),
                0,
                max_archive_bytes,
                "scratch subtree",
            )?;
            entries.push(ScratchEntry {
                rel_path: norm.clone(),
                kind: ScratchEntryKind::Dir,
                mode: 0o755,
                data: Vec::new(),
            });
            collect_dir_subtree_fd(
                scratch_fd,
                &norm,
                initial_depth,
                max_archive_bytes,
                max_entries,
                entries_seen,
                &mut total_bytes,
                &mut entries,
            )?;
        }
        #[cfg(not(unix))]
        {
            let norm = canonical_rel_pathbuf(&rel_root)?;
            let full_root = root.join(&norm);
            if !fs::symlink_metadata(&full_root).is_ok_and(|m| m.file_type().is_dir()) {
                continue;
            }
            let initial_depth = norm.split('/').count();
            if initial_depth > MAX_SCRATCH_SCAN_DEPTH {
                return Err(KelsonError::InvalidArgument(format!(
                    "scratch subtree scan exceeded MAX_SCRATCH_SCAN_DEPTH ({MAX_SCRATCH_SCAN_DEPTH}) at {norm}"
                )));
            }
            // Note: `rel_root` itself was already charged to `entries_seen` during
            // `find_scratch_dirs_with_limits` above; do not double-count it here.
            charge_scratch_entry_budget(
                &mut total_bytes,
                norm.len(),
                0,
                max_archive_bytes,
                "scratch subtree",
            )?;
            entries.push(ScratchEntry {
                rel_path: norm.clone(),
                kind: ScratchEntryKind::Dir,
                mode: 0o755,
                data: Vec::new(),
            });
            collect_dir_subtree(
                root,
                &full_root,
                &norm,
                initial_depth,
                max_archive_bytes,
                max_entries,
                entries_seen,
                &mut total_bytes,
                &mut entries,
            )?;
        }
    }

    Ok(entries)
}

#[cfg(unix)]
fn open_dir_root_fd(root: &Path) -> Result<OwnedFd> {
    let c_root = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| KelsonError::InvalidArgument("root path contains NUL byte".into()))?;
    let root_fd = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(root_fd) })
}

#[cfg(unix)]
fn open_existing_dir_nosymlink_rel(root_fd: RawFd, norm_rel: &str) -> Result<Option<OwnedFd>> {
    let parts: Vec<&str> = norm_rel.split('/').collect();
    if parts.is_empty()
        || parts
            .iter()
            .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
    {
        return Ok(None);
    }
    let mut cur_raw = root_fd;
    let mut owned_cur: Option<OwnedFd> = None;
    for seg in parts {
        let c_seg = CString::new(seg.as_bytes()).map_err(|_| {
            KelsonError::InvalidArgument(format!("path segment contains NUL: {norm_rel}"))
        })?;
        let next_raw = unsafe {
            libc::openat(
                cur_raw,
                c_seg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 {
            let err = std::io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOENT | libc::ELOOP | libc::ENOTDIR)
            ) {
                return Ok(None);
            }
            return Err(err.into());
        }
        let next_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
        cur_raw = next_fd.as_raw_fd();
        owned_cur = Some(next_fd);
    }
    Ok(owned_cur)
}

#[cfg(unix)]
fn readlinkat_fd(dir_fd: RawFd, c_name: &CStr) -> Result<OsString> {
    let mut cap = 256usize;
    loop {
        let mut buf = vec![0u8; cap];
        let n = unsafe {
            libc::readlinkat(
                dir_fd,
                c_name.as_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let n = n as usize;
        if n < buf.len() {
            buf.truncate(n);
            return Ok(OsString::from_vec(buf));
        }
        if cap >= MAX_SYMLINK_TARGET_BYTES {
            return Err(KelsonError::InvalidArgument(
                "symlink target exceeds 64 KiB limit".into(),
            ));
        }
        cap = (cap * 2).min(MAX_SYMLINK_TARGET_BYTES);
    }
}

#[cfg(unix)]
fn read_file_at_fd(
    dir_fd: RawFd,
    c_leaf: &CStr,
    norm_rel: &str,
    max_bytes: usize,
) -> Result<(Vec<u8>, u32)> {
    let file_fd = unsafe {
        libc::openat(
            dir_fd,
            c_leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if file_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(KelsonError::InvalidArgument(format!(
                "refusing to follow symlink while reading scratch file {norm_rel}"
            )));
        }
        return Err(err.into());
    }
    let file = fs::File::from(unsafe { OwnedFd::from_raw_fd(file_fd) });
    let md = file.metadata()?;
    if !md.file_type().is_file() {
        return Err(KelsonError::InvalidArgument(format!(
            "refusing to read non-regular scratch file {norm_rel}"
        )));
    }
    if md.len() > max_bytes as u64 {
        return Err(scratch_file_overflow_error(
            "scratch file",
            norm_rel,
            md.len(),
        ));
    }
    let cap = usize::try_from(md.len())
        .unwrap_or(0)
        .min(max_bytes)
        .min(1024 * 1024);
    let mut buf = Vec::with_capacity(cap);
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(scratch_file_overflow_error(
            "scratch file",
            norm_rel,
            buf.len() as u64,
        ));
    }
    let mode = md.permissions().mode() & 0o777;
    Ok((buf, mode))
}

#[cfg(all(unix, test))]
fn read_file_component_safe(
    root: &Path,
    norm_rel: &str,
    max_bytes: usize,
) -> Result<(Vec<u8>, u32)> {
    let mut dir_fd = open_dir_root_fd(root)?;

    let parts: Vec<&str> = norm_rel.split('/').collect();
    if parts.is_empty()
        || parts
            .iter()
            .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
    {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid relative path for component-safe read: {norm_rel}"
        )));
    }

    for seg in &parts[..parts.len() - 1] {
        let c_seg = CString::new(seg.as_bytes()).map_err(|_| {
            KelsonError::InvalidArgument(format!("path segment contains NUL: {norm_rel}"))
        })?;
        let next_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_seg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
                return Err(KelsonError::InvalidArgument(format!(
                    "refusing to traverse symlink/non-directory ancestor while reading scratch path {norm_rel}"
                )));
            }
            return Err(err.into());
        }
        dir_fd = unsafe { OwnedFd::from_raw_fd(next_fd) };
    }

    let leaf = parts[parts.len() - 1];
    let c_leaf = CString::new(leaf.as_bytes())
        .map_err(|_| KelsonError::InvalidArgument(format!("path leaf contains NUL: {norm_rel}")))?;
    read_file_at_fd(dir_fd.as_raw_fd(), &c_leaf, norm_rel, max_bytes)
}

#[cfg(not(unix))]
fn read_file_component_safe(
    root: &Path,
    norm_rel: &str,
    max_bytes: usize,
) -> Result<(Vec<u8>, u32)> {
    ensure_no_symlink_ancestors(root, norm_rel)?;
    let full = root.join(norm_rel);
    let lmd = fs::symlink_metadata(&full)?;
    if lmd.file_type().is_symlink() || !lmd.file_type().is_file() {
        return Err(KelsonError::InvalidArgument(format!(
            "refusing to read symlink or non-regular scratch file {norm_rel}"
        )));
    }
    let file = fs::File::open(&full)?;
    let md = file.metadata()?;
    if !md.file_type().is_file() {
        return Err(KelsonError::InvalidArgument(format!(
            "refusing to read non-regular scratch file {norm_rel}"
        )));
    }
    if md.len() > max_bytes as u64 {
        return Err(scratch_file_overflow_error(
            "scratch file",
            norm_rel,
            md.len(),
        ));
    }
    let cap = usize::try_from(md.len())
        .unwrap_or(0)
        .min(max_bytes)
        .min(1024 * 1024);
    let mut buf = Vec::with_capacity(cap);
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(scratch_file_overflow_error(
            "scratch file",
            norm_rel,
            buf.len() as u64,
        ));
    }
    Ok((buf, 0o644))
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn collect_dir_subtree_fd(
    dir_fd: OwnedFd,
    rel_prefix: &str,
    depth: usize,
    max_archive_bytes: usize,
    max_entries: usize,
    entries_seen: &mut usize,
    total_bytes: &mut usize,
    out: &mut Vec<ScratchEntry>,
) -> Result<()> {
    if depth > MAX_SCRATCH_SCAN_DEPTH {
        return Err(KelsonError::InvalidArgument(format!(
            "scratch subtree scan exceeded MAX_SCRATCH_SCAN_DEPTH ({MAX_SCRATCH_SCAN_DEPTH}) at {rel_prefix}"
        )));
    }
    let mut children = read_dir_entry_names_bounded(
        dir_fd.as_raw_fd(),
        entries_seen,
        max_entries,
        "scratch subtree scan",
    )?;
    children.sort();

    for name in children {
        let c_name = CString::new(name.as_bytes()).map_err(|_| {
            KelsonError::InvalidArgument(format!(
                "directory entry contains NUL under {rel_prefix:?}"
            ))
        })?;
        let rel = canonical_child_rel(rel_prefix, &name)?;

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                c_name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().into());
        }

        match st.st_mode & libc::S_IFMT {
            libc::S_IFLNK => {
                let target_os = readlinkat_fd(dir_fd.as_raw_fd(), &c_name)?;
                let target = target_os.into_string().map_err(|_| {
                    KelsonError::InvalidArgument(format!(
                        "non-UTF-8 symlink target rejected at {rel}"
                    ))
                })?;
                if validate_symlink_target(&rel, &target).is_err() {
                    tracing::debug!(
                        path = %rel,
                        target = %target,
                        "skipping external/absolute symlink inside scratch subtree"
                    );
                    continue;
                }
                let data = target.into_bytes();
                charge_scratch_entry_budget(
                    total_bytes,
                    rel.len(),
                    data.len(),
                    max_archive_bytes,
                    "scratch subtree",
                )?;
                out.push(ScratchEntry {
                    rel_path: rel,
                    kind: ScratchEntryKind::Symlink,
                    mode: 0o777,
                    data,
                });
            }
            libc::S_IFDIR => {
                let child_raw = unsafe {
                    libc::openat(
                        dir_fd.as_raw_fd(),
                        c_name.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if child_raw < 0 {
                    let err = std::io::Error::last_os_error();
                    if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
                        return Err(KelsonError::InvalidArgument(format!(
                            "refusing to traverse symlink/non-directory while scanning scratch path {rel}"
                        )));
                    }
                    return Err(err.into());
                }
                let child_fd = unsafe { OwnedFd::from_raw_fd(child_raw) };
                let mut child_st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(child_fd.as_raw_fd(), &mut child_st) } != 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                let mode = (child_st.st_mode as u32) & 0o777;
                charge_scratch_entry_budget(
                    total_bytes,
                    rel.len(),
                    0,
                    max_archive_bytes,
                    "scratch subtree",
                )?;
                out.push(ScratchEntry {
                    rel_path: rel.clone(),
                    kind: ScratchEntryKind::Dir,
                    mode,
                    data: Vec::new(),
                });
                collect_dir_subtree_fd(
                    child_fd,
                    &rel,
                    depth + 1,
                    max_archive_bytes,
                    max_entries,
                    entries_seen,
                    total_bytes,
                    out,
                )?;
            }
            libc::S_IFREG => {
                let file_size = u64::try_from(st.st_size).unwrap_or(0);
                if file_size > MAX_FILE_BYTES as u64 {
                    return Err(scratch_file_overflow_error("scratch file", &rel, file_size));
                }
                let projected_record = SCRATCH_ENTRY_HEADER_BYTES
                    .saturating_add(rel.len())
                    .saturating_add(usize::try_from(file_size).unwrap_or(usize::MAX));
                if total_bytes.saturating_add(projected_record) > max_archive_bytes {
                    return Err(scratch_archive_overflow_error("scratch subtree"));
                }
                let (bytes, mode) =
                    read_file_at_fd(dir_fd.as_raw_fd(), &c_name, &rel, MAX_FILE_BYTES)?;
                charge_scratch_entry_budget(
                    total_bytes,
                    rel.len(),
                    bytes.len(),
                    max_archive_bytes,
                    "scratch subtree",
                )?;
                out.push(ScratchEntry {
                    rel_path: rel,
                    kind: ScratchEntryKind::File,
                    mode,
                    data: bytes,
                });
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::too_many_arguments)]
fn collect_dir_subtree(
    root: &Path,
    dir: &Path,
    rel_prefix: &str,
    depth: usize,
    max_archive_bytes: usize,
    max_entries: usize,
    entries_seen: &mut usize,
    total_bytes: &mut usize,
    out: &mut Vec<ScratchEntry>,
) -> Result<()> {
    if depth > MAX_SCRATCH_SCAN_DEPTH {
        return Err(KelsonError::InvalidArgument(format!(
            "scratch subtree scan exceeded MAX_SCRATCH_SCAN_DEPTH ({MAX_SCRATCH_SCAN_DEPTH}) at {rel_prefix}"
        )));
    }
    let mut children: Vec<(std::ffi::OsString, PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        *entries_seen = entries_seen.saturating_add(1);
        if *entries_seen > max_entries {
            return Err(KelsonError::InvalidArgument(format!(
                "scratch subtree scan exceeded MAX_SCRATCH_SCAN_ENTRIES ({max_entries}) at {rel_prefix}"
            )));
        }
        children.push((entry.file_name(), entry.path()));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path) in children {
        let rel = canonical_child_rel(rel_prefix, &name)?;
        let md = fs::symlink_metadata(&path)?;
        let ft = md.file_type();

        if ft.is_symlink() {
            // Symlinks are preserved only on Unix targets.
        } else if ft.is_dir() {
            let mode = 0o755;
            charge_scratch_entry_budget(
                total_bytes,
                rel.len(),
                0,
                max_archive_bytes,
                "scratch subtree",
            )?;
            out.push(ScratchEntry {
                rel_path: rel.clone(),
                kind: ScratchEntryKind::Dir,
                mode,
                data: Vec::new(),
            });
            collect_dir_subtree(
                root,
                &path,
                &rel,
                depth + 1,
                max_archive_bytes,
                max_entries,
                entries_seen,
                total_bytes,
                out,
            )?;
        } else if ft.is_file() {
            if md.len() > MAX_FILE_BYTES as u64 {
                return Err(scratch_file_overflow_error("scratch file", &rel, md.len()));
            }
            let projected_record = SCRATCH_ENTRY_HEADER_BYTES
                .saturating_add(rel.len())
                .saturating_add(usize::try_from(md.len()).unwrap_or(usize::MAX));
            if total_bytes.saturating_add(projected_record) > max_archive_bytes {
                return Err(scratch_archive_overflow_error("scratch subtree"));
            }
            let (bytes, mode) = read_file_component_safe(root, &rel, MAX_FILE_BYTES)?;
            charge_scratch_entry_budget(
                total_bytes,
                rel.len(),
                bytes.len(),
                max_archive_bytes,
                "scratch subtree",
            )?;
            out.push(ScratchEntry {
                rel_path: rel,
                kind: ScratchEntryKind::File,
                mode,
                data: bytes,
            });
        }
    }
    Ok(())
}

#[cfg(unix)]
fn collect_non_scratch_symlinks_on_disk(
    root: &Path,
    policy: &SubtreePolicy,
) -> Result<BTreeMap<String, String>> {
    collect_non_scratch_symlinks_on_disk_with_limits(
        root,
        policy,
        MAX_SCRATCH_SCAN_DEPTH,
        MAX_SCRATCH_SCAN_ENTRIES,
        MAX_STATE_SYMLINK_BYTES,
    )
}

#[cfg(unix)]
fn collect_non_scratch_symlinks_on_disk_with_limits(
    root: &Path,
    policy: &SubtreePolicy,
    max_depth: usize,
    max_entries: usize,
    max_bytes: usize,
) -> Result<BTreeMap<String, String>> {
    let mut entries_seen = 0usize;
    collect_non_scratch_symlinks_on_disk_with_limits_counted(
        root,
        policy,
        max_depth,
        max_entries,
        max_bytes,
        &mut entries_seen,
    )
}

#[cfg(unix)]
fn collect_non_scratch_symlinks_on_disk_with_limits_counted(
    root: &Path,
    policy: &SubtreePolicy,
    max_depth: usize,
    max_entries: usize,
    max_bytes: usize,
    entries_seen: &mut usize,
) -> Result<BTreeMap<String, String>> {
    #[allow(clippy::too_many_arguments)]
    fn walk_fd(
        dir_fd: RawFd,
        rel_prefix: &str,
        depth: usize,
        max_depth: usize,
        max_entries: usize,
        max_bytes: usize,
        policy: &SubtreePolicy,
        entries_seen: &mut usize,
        total_bytes: &mut usize,
        out: &mut BTreeMap<String, String>,
    ) -> Result<()> {
        if depth > max_depth {
            return Err(KelsonError::InvalidArgument(format!(
                "state symlink scan exceeded MAX_SCRATCH_SCAN_DEPTH ({max_depth}) at {rel_prefix}"
            )));
        }
        let names =
            read_dir_entry_names_bounded(dir_fd, entries_seen, max_entries, "state symlink scan")?;
        for name in names {
            let c_name = CString::new(name.as_bytes()).map_err(|_| {
                KelsonError::InvalidArgument("directory entry contains NUL byte".into())
            })?;
            let rel = canonical_child_rel(rel_prefix, &name)?;
            if policy.classify(&rel) == SubtreeClass::ScratchBlock {
                continue;
            }
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstatat(dir_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
                != 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            match st.st_mode & libc::S_IFMT {
                libc::S_IFLNK => {
                    let target_os = readlinkat_fd(dir_fd, &c_name)?;
                    let target = target_os.into_string().map_err(|_| {
                        KelsonError::InvalidArgument(format!(
                            "non-UTF-8 symlink target rejected at {rel}"
                        ))
                    })?;
                    let entry_bytes = rel.len().saturating_add(target.len());
                    if total_bytes.saturating_add(entry_bytes) > max_bytes {
                        return Err(KelsonError::InvalidArgument(format!(
                            "state symlink metadata exceeds MAX_STATE_SYMLINK_BYTES ({max_bytes})"
                        )));
                    }
                    *total_bytes = total_bytes.saturating_add(entry_bytes);
                    out.insert(rel, target);
                }
                libc::S_IFDIR => {
                    let child_raw = unsafe {
                        libc::openat(
                            dir_fd,
                            c_name.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if child_raw < 0 {
                        return Err(std::io::Error::last_os_error().into());
                    }
                    let child_fd = unsafe { OwnedFd::from_raw_fd(child_raw) };
                    walk_fd(
                        child_fd.as_raw_fd(),
                        &rel,
                        depth + 1,
                        max_depth,
                        max_entries,
                        max_bytes,
                        policy,
                        entries_seen,
                        total_bytes,
                        out,
                    )?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    let mut out = BTreeMap::new();
    let root_fd = match open_dir_root_fd(root) {
        Ok(fd) => fd,
        Err(KelsonError::Io(ref e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    let mut total_bytes = 0usize;
    walk_fd(
        root_fd.as_raw_fd(),
        "",
        0,
        max_depth,
        max_entries,
        max_bytes,
        policy,
        entries_seen,
        &mut total_bytes,
        &mut out,
    )?;
    Ok(out)
}

#[cfg(not(unix))]
fn collect_non_scratch_symlinks_on_disk(
    root: &Path,
    policy: &SubtreePolicy,
) -> Result<BTreeMap<String, String>> {
    Ok(collect_symlinks_on_disk(root)?
        .into_iter()
        .filter(|(rel, _)| policy.classify(rel) != SubtreeClass::ScratchBlock)
        .collect())
}

fn collect_ext4_scratch_entries_and_state_symlinks(
    ext4_img: &Path,
    policy: &SubtreePolicy,
) -> Result<(Vec<ScratchEntry>, BTreeMap<String, String>)> {
    collect_ext4_scratch_entries_and_state_symlinks_with_limits(
        ext4_img,
        policy,
        MAX_SCRATCH_ARCHIVE_BYTES,
        MAX_SCRATCH_SCAN_ENTRIES,
    )
}

#[cfg(test)]
fn collect_ext4_scratch_entries_with_limit(
    ext4_img: &Path,
    policy: &SubtreePolicy,
    max_archive_bytes: usize,
) -> Result<Vec<ScratchEntry>> {
    collect_ext4_scratch_entries_with_limits(
        ext4_img,
        policy,
        max_archive_bytes,
        MAX_SCRATCH_SCAN_ENTRIES,
    )
}

#[cfg(test)]
fn collect_ext4_scratch_entries_with_limits(
    ext4_img: &Path,
    policy: &SubtreePolicy,
    max_archive_bytes: usize,
    max_entries: usize,
) -> Result<Vec<ScratchEntry>> {
    let (entries, _) = collect_ext4_scratch_entries_and_state_symlinks_with_limits(
        ext4_img,
        policy,
        max_archive_bytes,
        max_entries,
    )?;
    Ok(entries)
}

fn collect_ext4_scratch_entries_and_state_symlinks_with_limits(
    ext4_img: &Path,
    policy: &SubtreePolicy,
    max_archive_bytes: usize,
    max_entries: usize,
) -> Result<(Vec<ScratchEntry>, BTreeMap<String, String>)> {
    // Pre-validate ext4 superblock & BGD geometry via `Ext4Layout::read` (inside
    // `Ext4FileWalkGuard::open`) BEFORE calling `Ext4::load_from_path` so crafted
    // superblocks cannot trigger unbounded `ext4-view` BlockCache/BGD allocations.
    let mut walk_guard = Ext4FileWalkGuard::open(ext4_img, max_entries)?;
    let fs = Ext4::load_from_path(ext4_img)
        .map_err(|e| KelsonError::Storage(format!("ext4-view load failed: {e}")))?;
    let root_ino = walk_guard.root_ino();
    let root = Ext4PathBuf::new("/");
    let mut entries = Vec::new();
    let mut state_symlinks = BTreeMap::new();
    let mut total_bytes = 0usize;
    let mut state_symlink_bytes = 0usize;
    scan_ext4_for_scratch(
        &fs,
        &root,
        root_ino,
        0,
        false,
        policy,
        max_archive_bytes,
        &mut walk_guard,
        &mut total_bytes,
        &mut state_symlink_bytes,
        &mut entries,
        &mut state_symlinks,
    )?;
    Ok((entries, state_symlinks))
}

#[allow(clippy::too_many_arguments)]
fn scan_ext4_for_scratch(
    fs: &Ext4,
    dir: &Ext4PathBuf,
    dir_ino: u32,
    depth: usize,
    inside_scratch: bool,
    policy: &SubtreePolicy,
    max_archive_bytes: usize,
    walk_guard: &mut Ext4FileWalkGuard,
    total_bytes: &mut usize,
    state_symlink_bytes: &mut usize,
    out: &mut Vec<ScratchEntry>,
    state_symlinks: &mut BTreeMap<String, String>,
) -> Result<()> {
    let dir_display = dir.display().to_string();
    if depth > MAX_SCRATCH_SCAN_DEPTH {
        return Err(KelsonError::InvalidArgument(format!(
            "ext4 scratch scan exceeded MAX_SCRATCH_SCAN_DEPTH ({MAX_SCRATCH_SCAN_DEPTH}) at {dir_display}"
        )));
    }
    let child_dir_inodes = walk_guard
        .prepare_dir(
            dir_ino,
            "ext4 scratch scan",
            "MAX_SCRATCH_SCAN_ENTRIES",
            &dir_display,
        )
        .map_err(|e| match e {
            KelsonError::Storage(msg)
                if msg.contains("duplicate directory data block")
                    || msg.contains("MAX_DIR_BLOCKS")
                    || msg.contains("MAX_META_BLOCKS")
                    || msg.contains("cycle or duplicate block")
                    || msg.contains("invalid or unwritten ext4 directory extent")
                    || msg.contains("out-of-bounds ext4 directory extent")
                    || msg.contains("sparse or truncated ext4 directory block map") =>
            {
                KelsonError::InvalidArgument(msg)
            }
            other => other,
        })?;
    let is_root = dir.as_ref() == b"/";
    let rd = fs.read_dir(dir.as_path()).map_err(|e| {
        KelsonError::Storage(format!("ext4-view read_dir({dir_display}) failed: {e}"))
    })?;
    for entry_res in rd {
        let entry = entry_res
            .map_err(|e| KelsonError::Storage(format!("ext4-view dir entry error: {e}")))?;
        let file_name = entry.file_name();
        let name_bytes: &[u8] = file_name.as_ref();
        if name_bytes == b"." || name_bytes == b".." || (is_root && name_bytes == b"lost+found") {
            continue;
        }
        let raw_path = entry.path();
        let full_path = raw_path.display().to_string();
        walk_guard.count_entry("ext4 scratch scan", "MAX_SCRATCH_SCAN_ENTRIES", &full_path)?;
        let name_str = std::str::from_utf8(name_bytes).map_err(|_| {
            KelsonError::InvalidArgument(format!(
                "non-UTF-8 ext4 filename rejected under {dir_display:?}"
            ))
        })?;
        if name_str.contains('/') || name_str.contains('\\') || name_str.contains('\0') {
            return Err(KelsonError::InvalidArgument(format!(
                "ext4 filename contains forbidden separator/NUL character: {name_str:?}"
            )));
        }
        let raw_path_bytes: &[u8] = raw_path.as_ref();
        let raw_path_str = std::str::from_utf8(raw_path_bytes).map_err(|_| {
            KelsonError::InvalidArgument(format!(
                "non-UTF-8 ext4 path rejected under {dir_display:?}"
            ))
        })?;
        let rel_raw = raw_path_str.strip_prefix('/').ok_or_else(|| {
            KelsonError::InvalidArgument(format!(
                "unexpected non-rooted ext4 path: {raw_path_str:?}"
            ))
        })?;
        let rel = normalize_rel_path(rel_raw)?;
        if rel != rel_raw {
            return Err(KelsonError::InvalidArgument(format!(
                "non-canonical ext4 filename rejected: {rel_raw:?}"
            )));
        }
        let md = fs.symlink_metadata(raw_path.as_path()).map_err(|e| {
            KelsonError::Storage(format!(
                "ext4-view symlink_metadata({full_path}) failed: {e}"
            ))
        })?;
        let is_scratch = inside_scratch || policy.classify(&rel) == SubtreeClass::ScratchBlock;

        if md.is_symlink() {
            // Enforce symlink length ceiling BEFORE calling `ext4_view::Ext4::read_link`
            // because ext4-view unconditionally allocates `vec![0; i_size]` for non-fast symlinks.
            if md.len() > MAX_SYMLINK_TARGET_BYTES as u64 {
                return Err(KelsonError::InvalidArgument(format!(
                    "ext4 symlink {rel} target length {} exceeds 64 KiB limit",
                    md.len()
                )));
            }
            if !is_scratch {
                let projected_state = rel
                    .len()
                    .saturating_add(usize::try_from(md.len()).unwrap_or(usize::MAX));
                if state_symlink_bytes.saturating_add(projected_state) > MAX_STATE_SYMLINK_BYTES {
                    return Err(KelsonError::InvalidArgument(format!(
                        "ext4 state symlink metadata exceeds MAX_STATE_SYMLINK_BYTES ({MAX_STATE_SYMLINK_BYTES})"
                    )));
                }
                let target_path = fs.read_link(raw_path.as_path()).map_err(|e| {
                    KelsonError::Storage(format!("ext4-view read_link({full_path}) failed: {e}"))
                })?;
                let target_bytes: &[u8] = target_path.as_ref();
                let target = std::str::from_utf8(target_bytes)
                    .map_err(|_| {
                        KelsonError::InvalidArgument(format!(
                            "non-UTF-8 ext4 symlink target rejected at {rel}"
                        ))
                    })?
                    .to_string();
                let actual_state = rel.len().saturating_add(target.len());
                *state_symlink_bytes = state_symlink_bytes.saturating_add(actual_state);
                state_symlinks.insert(rel, target);
                continue;
            }
            let projected_record = SCRATCH_ENTRY_HEADER_BYTES
                .saturating_add(rel.len())
                .saturating_add(usize::try_from(md.len()).unwrap_or(usize::MAX));
            if total_bytes.saturating_add(projected_record) > max_archive_bytes {
                return Err(scratch_archive_overflow_error("ext4 scratch subtree"));
            }
            let target_path = fs.read_link(raw_path.as_path()).map_err(|e| {
                KelsonError::Storage(format!("ext4-view read_link({full_path}) failed: {e}"))
            })?;
            let target_bytes: &[u8] = target_path.as_ref();
            let target = std::str::from_utf8(target_bytes)
                .map_err(|_| {
                    KelsonError::InvalidArgument(format!(
                        "non-UTF-8 ext4 symlink target rejected at {rel}"
                    ))
                })?
                .to_string();
            if validate_symlink_target(&rel, &target).is_err() {
                tracing::debug!(
                    path = %rel,
                    target = %target,
                    "skipping external/absolute symlink in ext4 scratch subtree"
                );
                continue;
            }
            let data = target.into_bytes();
            charge_scratch_entry_budget(
                total_bytes,
                rel.len(),
                data.len(),
                max_archive_bytes,
                "ext4 scratch subtree",
            )?;
            out.push(ScratchEntry {
                rel_path: rel,
                kind: ScratchEntryKind::Symlink,
                mode: 0o777,
                data,
            });
        } else if md.is_dir() {
            let child_ino =
                walk_guard.enter_child_dir(&child_dir_inodes, name_bytes, &full_path)?;
            if is_scratch {
                charge_scratch_entry_budget(
                    total_bytes,
                    rel.len(),
                    0,
                    max_archive_bytes,
                    "ext4 scratch subtree",
                )?;
                out.push(ScratchEntry {
                    rel_path: rel,
                    kind: ScratchEntryKind::Dir,
                    mode: u32::from(md.mode()) & 0o777,
                    data: Vec::new(),
                });
            }
            scan_ext4_for_scratch(
                fs,
                &raw_path,
                child_ino,
                depth + 1,
                is_scratch,
                policy,
                max_archive_bytes,
                walk_guard,
                total_bytes,
                state_symlink_bytes,
                out,
                state_symlinks,
            )?;
        } else if md.file_type().is_regular_file() {
            if !is_scratch {
                continue;
            }
            if md.len() > MAX_FILE_BYTES as u64 {
                return Err(scratch_file_overflow_error(
                    "ext4 scratch file",
                    &rel,
                    md.len(),
                ));
            }
            let projected_record = SCRATCH_ENTRY_HEADER_BYTES
                .saturating_add(rel.len())
                .saturating_add(usize::try_from(md.len()).unwrap_or(usize::MAX));
            if total_bytes.saturating_add(projected_record) > max_archive_bytes {
                return Err(scratch_archive_overflow_error("ext4 scratch subtree"));
            }
            let bytes = fs.read(raw_path.as_path()).map_err(|e| {
                KelsonError::Storage(format!("ext4-view read({full_path}) failed: {e}"))
            })?;
            charge_scratch_entry_budget(
                total_bytes,
                rel.len(),
                bytes.len(),
                max_archive_bytes,
                "ext4 scratch subtree",
            )?;
            out.push(ScratchEntry {
                rel_path: rel,
                kind: ScratchEntryKind::File,
                mode: u32::from(md.mode()) & 0o777,
                data: bytes,
            });
        }
    }
    Ok(())
}

/// Drops any scratch symlink participating in an unsafe chained escape or loop—including
/// cross-subtree chains traversing between `State` symlinks (`state_symlinks`) and `ScratchBlock`
/// symlinks (`entries`) in either direction—via a fixpoint stripping loop so committed scratch
/// archives can never permanently brick subsequent `attach`/`resume`/`synthesize_ext4` calls.
fn filter_unsafe_chained_symlinks(
    entries: &mut Vec<ScratchEntry>,
    state_symlinks: &BTreeMap<String, String>,
) {
    let mut state_canon = BTreeMap::new();
    for (path, target) in state_symlinks {
        if let Ok(norm) = normalize_rel_path(path) {
            state_canon.insert(norm, target.clone());
        }
    }

    let mut combined = state_canon.clone();
    let mut scratch_links = BTreeSet::new();
    let mut unsafe_paths = BTreeSet::new();
    for entry in entries.iter() {
        if entry.kind != ScratchEntryKind::Symlink {
            continue;
        }
        let Ok(target) = std::str::from_utf8(&entry.data) else {
            unsafe_paths.insert(entry.rel_path.clone());
            continue;
        };
        let Ok(norm) = normalize_rel_path(&entry.rel_path) else {
            unsafe_paths.insert(entry.rel_path.clone());
            continue;
        };
        if validate_symlink_target(&norm, target).is_err() {
            unsafe_paths.insert(entry.rel_path.clone());
            continue;
        }
        combined.insert(norm.clone(), target.to_string());
        scratch_links.insert(norm);
    }

    if !scratch_links.is_empty() {
        loop {
            let mut rejected = BTreeSet::new();
            for link_rel in combined.keys() {
                if let Err((_, visited)) = trace_symlink_chain_in_map(&combined, link_rel) {
                    for hop in visited {
                        if scratch_links.contains(&hop) {
                            rejected.insert(hop);
                        }
                    }
                    if scratch_links.contains(link_rel) {
                        rejected.insert(link_rel.clone());
                    }
                }
            }
            if rejected.is_empty() {
                break;
            }
            for bad in rejected {
                tracing::debug!(
                    path = %bad,
                    "stripping scratch symlink participating in unsafe symlink chain"
                );
                scratch_links.remove(&bad);
                unsafe_paths.insert(bad.clone());
                if let Some(orig) = state_canon.get(&bad) {
                    combined.insert(bad, orig.clone());
                } else {
                    combined.remove(&bad);
                }
            }
        }
    }

    if !unsafe_paths.is_empty() {
        entries.retain(|e| {
            if e.kind != ScratchEntryKind::Symlink {
                return true;
            }
            if unsafe_paths.contains(&e.rel_path) {
                return false;
            }
            normalize_rel_path(&e.rel_path).is_ok_and(|norm| !unsafe_paths.contains(&norm))
        });
    }
}

/// Prunes any chunks strictly after `last_active_chunk` from `vol_id`'s manifest atomically via
/// head CAS so shrinking scratch volumes drop stale trailing block pack references cleanly.
///
/// Requires the current head's `manifest_version` to match `expected_manifest_ver`; otherwise
/// returns [`KelsonError::Conflict`] so a concurrent writer's larger multi-chunk archive can
/// never be truncated.
fn truncate_trailing_manifest_chunks(
    engine: &BlockVolumeEngine,
    vol_id: &str,
    expected_manifest_ver: &VersionId,
    last_active_chunk: u64,
) -> Result<VersionId> {
    let (head, head_etag) = engine.load_head(vol_id)?;
    if head.manifest_version != *expected_manifest_ver {
        return Err(KelsonError::Conflict(format!(
            "scratch block volume {vol_id} head changed concurrently before truncation (expected {}, found {})",
            expected_manifest_ver.as_str(),
            head.manifest_version.as_str(),
        )));
    }
    let mut manifest = engine.load_manifest(vol_id, &head.manifest_version)?;
    let before = manifest.chunks.len();
    manifest.chunks.retain(|&c, _| c <= last_active_chunk);
    if manifest.chunks.len() == before {
        return Ok(manifest.version_id);
    }

    let next_gen = head.generation.saturating_add(1);
    let next_fence = head.fence_token.next();
    manifest.generation = next_gen;
    manifest.fence_token = next_fence;
    manifest.created_at = Utc::now();
    manifest.version_id = manifest.compute_version_id()?;

    let store = engine.store();
    let manifest_key = format!("m/{vol_id}/{}", manifest.version_id.as_str());
    store.put(&manifest_key, serde_json::to_vec(&manifest)?)?;

    let new_head = HeadObject {
        volume_id: vol_id.to_string(),
        manifest_version: manifest.version_id.clone(),
        generation: next_gen,
        fence_token: next_fence,
        updated_at: Utc::now(),
    };
    let head_key = format!("h/{vol_id}");
    store.put_if_match(&head_key, &head_etag, serde_json::to_vec(&new_head)?)?;
    Ok(manifest.version_id)
}

fn persist_scratch_entries_to_block(
    ws_store: &WorkspaceStore,
    ws_id: &WorkspaceId,
    branch: &BranchName,
    base_manifest_ref: Option<&str>,
    base_digest: Option<[u8; 32]>,
    entries: &[ScratchEntry],
) -> Result<ScratchSnapshotOutcome> {
    if entries.is_empty() {
        return if base_manifest_ref.is_some() {
            Ok(ScratchSnapshotOutcome::Cleared)
        } else {
            Ok(ScratchSnapshotOutcome::Unchanged)
        };
    }

    let (encoded, digest) = encode_scratch_archive(entries)?;
    if base_digest == Some(digest) && base_manifest_ref.is_some() {
        return Ok(ScratchSnapshotOutcome::Unchanged);
    }

    let engine = engine_for(ws_store);
    let vol_id = scratch_vol_id(ws_id, branch);

    // Ensure target volume exists (preferring O(1) fork_from_manifest when inheriting from a
    // parent workspace or branch commit).
    if matches!(engine.load_head(&vol_id), Err(KelsonError::NotFound(_))) {
        let mut forked = false;
        if let Some(src_ref) = base_manifest_ref
            && let Some((src_vol, src_ver)) = parse_block_manifest_ref(src_ref)
            && let Ok(src_manifest) = engine.load_manifest(src_vol, &src_ver)
        {
            match engine.fork_from_manifest(&src_manifest, &vol_id) {
                Ok(_) | Err(KelsonError::AlreadyExists(_)) => {
                    forked = true;
                }
                Err(e) => return Err(e),
            }
        }
        if !forked {
            match engine.create_volume(&vol_id, SCRATCH_VOL_SIZE_BYTES) {
                Ok(_) | Err(KelsonError::AlreadyExists(_)) => {}
                Err(e) => return Err(e),
            }
        }
    }

    for attempt in 0..MAX_FENCE_RETRIES {
        let (head, _) = engine.load_head(&vol_id)?;
        let prev_manifest = engine.load_manifest(&vol_id, &head.manifest_version)?;
        let block_size = prev_manifest.block_size;
        let num_blocks = encoded.len().div_ceil(block_size).max(1);
        let (last_active_chunk, _) = prev_manifest.split_block((num_blocks - 1) as u64)?;
        let chunk_blocks = prev_manifest.chunk_blocks as u64;

        // When a scratch volume shrinks, collect stale trailing blocks inside `last_active_chunk`
        // (to zero any previously written blocks >= `num_blocks`) and detect trailing chunks
        // strictly after `last_active_chunk` up front so each chunk is read at most once.
        let mut stale_in_active_chunk: BTreeSet<u64> = BTreeSet::new();
        let mut has_trailing_chunks = false;
        for (&chunk_idx, packs) in &prev_manifest.chunks {
            if chunk_idx > last_active_chunk {
                has_trailing_chunks = true;
                continue;
            }
            if chunk_idx == last_active_chunk {
                for pack in packs {
                    for &local_idx in &pack.block_indices {
                        let global_block = chunk_idx
                            .saturating_mul(chunk_blocks)
                            .saturating_add(u64::from(local_idx));
                        if global_block >= num_blocks as u64 {
                            stale_in_active_chunk.insert(global_block);
                        }
                    }
                }
            }
        }

        let mut dirty_blocks: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let zero_block = vec![0u8; block_size];
        for chunk_idx in 0..=last_active_chunk {
            let start_blk = chunk_idx.saturating_mul(chunk_blocks);
            let end_blk = (chunk_idx + 1)
                .saturating_mul(chunk_blocks)
                .min(num_blocks as u64);
            let active_count = (end_blk - start_blk) as usize;

            if !prev_manifest.chunks.contains_key(&chunk_idx) {
                for global_block in start_blk..end_blk {
                    let idx = global_block as usize;
                    let start = idx * block_size;
                    let end = (start + block_size).min(encoded.len());
                    let mut blk = vec![0u8; block_size];
                    blk[..(end - start)].copy_from_slice(&encoded[start..end]);
                    dirty_blocks.insert(global_block, blk);
                }
                continue;
            }

            let mut query_indices: Vec<u64> = (start_blk..end_blk).collect();
            let stale_list: Vec<u64> = if chunk_idx == last_active_chunk {
                stale_in_active_chunk.iter().copied().collect()
            } else {
                Vec::new()
            };
            query_indices.extend_from_slice(&stale_list);

            let existing_opt = engine
                .read_blocks_batched(&prev_manifest, &query_indices)
                .ok();

            for (slot, global_block) in (start_blk..end_blk).enumerate() {
                let idx = global_block as usize;
                let start = idx * block_size;
                let end = (start + block_size).min(encoded.len());
                let mut blk = vec![0u8; block_size];
                blk[..(end - start)].copy_from_slice(&encoded[start..end]);

                let unchanged = match existing_opt.as_ref().and_then(|v| v.get(slot)) {
                    Some(Some(existing)) => existing.as_slice() == blk.as_slice(),
                    Some(None) => blk.iter().all(|&b| b == 0),
                    None => false,
                };
                if !unchanged {
                    dirty_blocks.insert(global_block, blk);
                }
            }

            for (offset, global_block) in stale_list.into_iter().enumerate() {
                let slot = active_count + offset;
                let already_zero = match existing_opt.as_ref().and_then(|v| v.get(slot)) {
                    Some(Some(existing)) => existing.iter().all(|&b| b == 0),
                    Some(None) => true,
                    None => false,
                };
                if !already_zero {
                    dirty_blocks.insert(global_block, zero_block.clone());
                }
            }
        }

        if dirty_blocks.is_empty() && !has_trailing_chunks {
            return Ok(ScratchSnapshotOutcome::Updated {
                manifest_ref: format_block_manifest_ref(&vol_id, &prev_manifest.version_id),
                digest,
            });
        }

        let mut latest_ver = prev_manifest.version_id.clone();
        if !dirty_blocks.is_empty() {
            match engine.write_blocks(&vol_id, head.fence_token, dirty_blocks, true) {
                Ok(write_res) => {
                    latest_ver = write_res.manifest_version;
                }
                Err(KelsonError::Conflict(_) | KelsonError::StaleFenceToken { .. })
                    if attempt + 1 < MAX_FENCE_RETRIES =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }

        if has_trailing_chunks {
            match truncate_trailing_manifest_chunks(
                &engine,
                &vol_id,
                &latest_ver,
                last_active_chunk,
            ) {
                Ok(ver) => {
                    latest_ver = ver;
                }
                Err(KelsonError::Conflict(_) | KelsonError::StaleFenceToken { .. })
                    if attempt + 1 < MAX_FENCE_RETRIES =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }

        return Ok(ScratchSnapshotOutcome::Updated {
            manifest_ref: format_block_manifest_ref(&vol_id, &latest_ver),
            digest,
        });
    }

    Err(KelsonError::Conflict(format!(
        "scratch block volume {vol_id} write contention exceeded retries"
    )))
}

/// Snapshots `SubtreeClass::ScratchBlock` subtrees from a host working directory (`local` / `docker`)
/// into `kelson-block`, passing an explicit map of workspace `State` symlinks for cross-subtree
/// chained symlink filtering.
pub fn snapshot_dir_scratch_to_block_with_state_symlinks(
    ws_store: &WorkspaceStore,
    ws_id: &WorkspaceId,
    branch: &BranchName,
    base_manifest_ref: Option<&str>,
    base_digest: Option<[u8; 32]>,
    workdir: &Path,
    state_symlinks: &BTreeMap<String, String>,
) -> Result<ScratchSnapshotOutcome> {
    let policy = ws_store.get_subtree_policy(ws_id)?;
    let mut entries = collect_dir_scratch_entries(workdir, &policy)?;
    filter_unsafe_chained_symlinks(&mut entries, state_symlinks);
    persist_scratch_entries_to_block(
        ws_store,
        ws_id,
        branch,
        base_manifest_ref,
        base_digest,
        &entries,
    )
}

/// Like [`snapshot_dir_scratch_to_block_with_state_symlinks`], converting scratch size-limit
/// overflows (`MAX_FILE_BYTES` / `MAX_SCRATCH_ARCHIVE_BYTES`) into
/// [`ScratchBlockOutcome::SkippedOverflow`] while propagating real I/O and security errors.
pub fn snapshot_dir_scratch_to_block_with_state_symlinks_graceful(
    ws_store: &WorkspaceStore,
    ws_id: &WorkspaceId,
    branch: &BranchName,
    base_manifest_ref: Option<&str>,
    base_digest: Option<[u8; 32]>,
    workdir: &Path,
    state_symlinks: &BTreeMap<String, String>,
) -> Result<ScratchBlockOutcome> {
    match snapshot_dir_scratch_to_block_with_state_symlinks(
        ws_store,
        ws_id,
        branch,
        base_manifest_ref,
        base_digest,
        workdir,
        state_symlinks,
    ) {
        Ok(outcome) => Ok(ScratchBlockOutcome::Snapshot(outcome)),
        Err(err) if is_scratch_overflow_error(&err) => Ok(ScratchBlockOutcome::SkippedOverflow {
            reason: err.to_string(),
        }),
        Err(err) => Err(err),
    }
}

/// Snapshots `SubtreeClass::ScratchBlock` subtrees from a host working directory (`local` / `docker`)
/// into `kelson-block`.
pub fn snapshot_dir_scratch_to_block(
    ws_store: &WorkspaceStore,
    ws_id: &WorkspaceId,
    branch: &BranchName,
    base_manifest_ref: Option<&str>,
    base_digest: Option<[u8; 32]>,
    workdir: &Path,
) -> Result<ScratchSnapshotOutcome> {
    let policy = ws_store.get_subtree_policy(ws_id)?;
    let mut entries = collect_dir_scratch_entries(workdir, &policy)?;
    if entries.iter().any(|e| e.kind == ScratchEntryKind::Symlink) {
        let state_symlinks = collect_non_scratch_symlinks_on_disk(workdir, &policy)?;
        filter_unsafe_chained_symlinks(&mut entries, &state_symlinks);
    }
    persist_scratch_entries_to_block(
        ws_store,
        ws_id,
        branch,
        base_manifest_ref,
        base_digest,
        &entries,
    )
}

/// Like [`snapshot_dir_scratch_to_block`], but converts scratch size-limit overflows
/// (`MAX_FILE_BYTES` / `MAX_SCRATCH_ARCHIVE_BYTES`) into [`ScratchBlockOutcome::SkippedOverflow`]
/// while still propagating real I/O and security errors.
pub fn snapshot_dir_scratch_to_block_graceful(
    ws_store: &WorkspaceStore,
    ws_id: &WorkspaceId,
    branch: &BranchName,
    base_manifest_ref: Option<&str>,
    base_digest: Option<[u8; 32]>,
    workdir: &Path,
) -> Result<ScratchBlockOutcome> {
    match snapshot_dir_scratch_to_block(
        ws_store,
        ws_id,
        branch,
        base_manifest_ref,
        base_digest,
        workdir,
    ) {
        Ok(outcome) => Ok(ScratchBlockOutcome::Snapshot(outcome)),
        Err(err) if is_scratch_overflow_error(&err) => Ok(ScratchBlockOutcome::SkippedOverflow {
            reason: err.to_string(),
        }),
        Err(err) => Err(err),
    }
}

/// Snapshots `SubtreeClass::ScratchBlock` subtrees directly from a quiescent `ext4` image
/// (`firecracker-ublk`) into `kelson-block` using pure-Rust `ext4-view` (zero mount, zero root),
/// merging an explicit authoritative map of `State` symlinks (e.g. from `FileTree`) into
/// cross-subtree chained symlink filtering.
pub fn snapshot_ext4_scratch_to_block_with_state_symlinks(
    ws_store: &WorkspaceStore,
    ws_id: &WorkspaceId,
    branch: &BranchName,
    base_manifest_ref: Option<&str>,
    base_digest: Option<[u8; 32]>,
    ext4_img: &Path,
    extra_state_symlinks: &BTreeMap<String, String>,
) -> Result<ScratchSnapshotOutcome> {
    let policy = ws_store.get_subtree_policy(ws_id)?;
    let (mut entries, mut state_symlinks) =
        collect_ext4_scratch_entries_and_state_symlinks(ext4_img, &policy)?;
    for (rel, target) in extra_state_symlinks {
        if let Ok(norm) = normalize_rel_path(rel) {
            state_symlinks.entry(norm).or_insert_with(|| target.clone());
        }
    }
    filter_unsafe_chained_symlinks(&mut entries, &state_symlinks);
    persist_scratch_entries_to_block(
        ws_store,
        ws_id,
        branch,
        base_manifest_ref,
        base_digest,
        &entries,
    )
}

/// Like [`snapshot_ext4_scratch_to_block_with_state_symlinks`], converting scratch size-limit
/// overflows (`MAX_FILE_BYTES` / `MAX_SCRATCH_ARCHIVE_BYTES`) into
/// [`ScratchBlockOutcome::SkippedOverflow`] while propagating real I/O and security errors.
pub fn snapshot_ext4_scratch_to_block_with_state_symlinks_graceful(
    ws_store: &WorkspaceStore,
    ws_id: &WorkspaceId,
    branch: &BranchName,
    base_manifest_ref: Option<&str>,
    base_digest: Option<[u8; 32]>,
    ext4_img: &Path,
    extra_state_symlinks: &BTreeMap<String, String>,
) -> Result<ScratchBlockOutcome> {
    match snapshot_ext4_scratch_to_block_with_state_symlinks(
        ws_store,
        ws_id,
        branch,
        base_manifest_ref,
        base_digest,
        ext4_img,
        extra_state_symlinks,
    ) {
        Ok(outcome) => Ok(ScratchBlockOutcome::Snapshot(outcome)),
        Err(err) if is_scratch_overflow_error(&err) => Ok(ScratchBlockOutcome::SkippedOverflow {
            reason: err.to_string(),
        }),
        Err(err) => Err(err),
    }
}

/// Snapshots `SubtreeClass::ScratchBlock` subtrees directly from a quiescent `ext4` image
/// (`firecracker-ublk`) into `kelson-block` using pure-Rust `ext4-view` (zero mount, zero root).
pub fn snapshot_ext4_scratch_to_block(
    ws_store: &WorkspaceStore,
    ws_id: &WorkspaceId,
    branch: &BranchName,
    base_manifest_ref: Option<&str>,
    base_digest: Option<[u8; 32]>,
    ext4_img: &Path,
) -> Result<ScratchSnapshotOutcome> {
    snapshot_ext4_scratch_to_block_with_state_symlinks(
        ws_store,
        ws_id,
        branch,
        base_manifest_ref,
        base_digest,
        ext4_img,
        &BTreeMap::new(),
    )
}

/// Like [`snapshot_ext4_scratch_to_block`], but converts scratch size-limit overflows
/// (`MAX_FILE_BYTES` / `MAX_SCRATCH_ARCHIVE_BYTES`) into [`ScratchBlockOutcome::SkippedOverflow`]
/// while still propagating real I/O and security errors.
pub fn snapshot_ext4_scratch_to_block_graceful(
    ws_store: &WorkspaceStore,
    ws_id: &WorkspaceId,
    branch: &BranchName,
    base_manifest_ref: Option<&str>,
    base_digest: Option<[u8; 32]>,
    ext4_img: &Path,
) -> Result<ScratchBlockOutcome> {
    match snapshot_ext4_scratch_to_block(
        ws_store,
        ws_id,
        branch,
        base_manifest_ref,
        base_digest,
        ext4_img,
    ) {
        Ok(outcome) => Ok(ScratchBlockOutcome::Snapshot(outcome)),
        Err(err) if is_scratch_overflow_error(&err) => Ok(ScratchBlockOutcome::SkippedOverflow {
            reason: err.to_string(),
        }),
        Err(err) => Err(err),
    }
}

/// Synthesizes a fixed-size no-journal `ext4` image containing both `base_tree` and any persisted
/// `kelson-block` scratch subtrees referenced by `block_manifest_ref` (zero host mount).
///
/// Falls back directly to [`kelson_fs::synthesize_ext4_fixed_size`] when `block_manifest_ref` is
/// `None`. Returns the restored scratch archive digest (`Some([u8; 32])`) if scratch entries were
/// materialized from `kelson-block`.
pub fn synthesize_ext4_fixed_size_with_scratch(
    ws_store: &WorkspaceStore,
    ws_id: &WorkspaceId,
    branch: &BranchName,
    base_tree: &FileTree,
    block_manifest_ref: Option<&str>,
    out_img_path: impl AsRef<Path>,
    fixed_bytes: u64,
) -> Result<Option<[u8; 32]>> {
    base_tree.validate_structure()?;
    let out_img_path = out_img_path.as_ref();
    let Some(ref_str) = block_manifest_ref else {
        synthesize_ext4_fixed_size(ws_store.cas(), base_tree, out_img_path, fixed_bytes)?;
        return Ok(None);
    };

    if fixed_bytes == 0 || !fixed_bytes.is_multiple_of(4096) {
        return Err(KelsonError::InvalidArgument(format!(
            "fixed ext4 size must be a positive multiple of 4096, got {fixed_bytes}"
        )));
    }
    if let Some(parent) = out_img_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let tmp_dir = tempfile::tempdir()?;
    let mut mode_fixups: Vec<(String, u32)> = Vec::new();
    #[cfg(unix)]
    let running_as_root = unsafe { libc::geteuid() == 0 };

    // 1. Stage versioned `State` tree entries.
    for dir in &base_tree.dirs {
        let norm = normalize_rel_path(dir)?;
        fs::create_dir_all(tmp_dir.path().join(&norm))?;
    }
    let mut files_materialized = 0usize;
    for (rel, entry) in &base_tree.files {
        let norm = normalize_rel_path(rel)?;
        let dest = tmp_dir.path().join(&norm);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Some(ref target) = entry.symlink_target {
            validate_symlink_target(&norm, target)?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(target, &dest)?;
            #[cfg(not(unix))]
            fs::write(&dest, target.as_bytes())?;
        } else {
            let bytes = ws_store.cas().get_bytes(&entry.blob_hash)?;
            fs::write(&dest, &bytes)?;
            #[cfg(unix)]
            {
                let exact_mode = entry.mode & 0o777;
                if running_as_root || (exact_mode & 0o400) != 0 {
                    fs::set_permissions(&dest, fs::Permissions::from_mode(exact_mode))?;
                } else {
                    fs::set_permissions(&dest, fs::Permissions::from_mode(exact_mode | 0o400))?;
                    mode_fixups.push((norm, exact_mode));
                }
            }
        }
        files_materialized += 1;
    }

    // 2. Overlay persisted `ScratchBlock` subtrees from `kelson-block`, passing authoritative
    //    `base_tree` symlinks so deep `State` symlinks are always included in chain validation.
    let base_state_symlinks = extract_tree_symlinks(base_tree);
    let (restored_digest, scratch_entries) = restore_scratch_from_block_inner(
        ws_store,
        ws_id,
        branch,
        ref_str,
        tmp_dir.path(),
        Some(&base_state_symlinks),
        Some(&mut mode_fixups),
    )?;

    // 3. Align staged inode ownership before `mke2fs -d` so non-root guest exec (`1000:1000`)
    //    owns all staged files and subdirectories when the host process runs as root.
    let (root_uid, root_gid) = kelson_fs::configured_ext4_root_owner();
    kelson_fs::lchown_tree_if_root(tmp_dir.path(), root_uid, root_gid);

    // 4. Build fixed-size no-journal ext4 image with deterministic UUID and strict fsck.
    let uuid = deterministic_uuid_from_hash(&base_tree.root_hash());
    let size_arg = format!("{}K", fixed_bytes / 1024);
    let inodes = ((files_materialized + base_tree.dirs.len() + scratch_entries) * 4)
        .max((fixed_bytes / 16_384) as usize)
        .max(8_192);
    let inodes_arg = inodes.to_string();
    let ext_opts = format!(
        "lazy_itable_init=0,lazy_journal_init=0,nodiscard,root_owner={root_uid}:{root_gid},hash_seed={uuid}"
    );

    let fname = out_img_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "image.ext4".to_string());
    let tmp_name = format!(".{fname}.{}.tmp.ext4", uuid::Uuid::now_v7().simple());
    let tmp_img = match out_img_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let build_res = (|| -> Result<()> {
        let mke2fs = locate_tool("mke2fs")?;
        let output = Command::new(&mke2fs)
            .env("E2FSPROGS_FAKE_TIME", "1700000000")
            .args([
                "-t",
                "ext4",
                "-O",
                SYNTH_FIXED_EXT4_FEATURES,
                "-N",
                &inodes_arg,
                "-E",
                &ext_opts,
                "-d",
                &tmp_dir.path().to_string_lossy(),
                "-U",
                &uuid,
                "-L",
                "workspace",
                "-b",
                "4096",
                "-F",
                "--",
                &tmp_img.to_string_lossy(),
                &size_arg,
            ])
            .output()?;
        if !output.status.success() {
            return Err(KelsonError::ExternalTool(format!(
                "mke2fs failed ({}): {}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        let actual_size = fs::metadata(&tmp_img)?.len();
        if actual_size != fixed_bytes {
            return Err(KelsonError::ExternalTool(format!(
                "fixed ext4 size mismatch: expected {fixed_bytes}, got {actual_size}"
            )));
        }
        if !mode_fixups.is_empty() {
            let mut latest_by_path: BTreeMap<String, u32> = BTreeMap::new();
            for (rel, mode) in &mode_fixups {
                latest_by_path.insert(rel.clone(), *mode & 0o777);
            }
            let deduped_fixups: Vec<(String, u32)> = latest_by_path.into_iter().collect();
            apply_ext4_mode_fixups(&tmp_img, &deduped_fixups)?;
        }
        verify_ext4_fsck(&tmp_img)?;
        fs::rename(&tmp_img, out_img_path)?;
        Ok(())
    })();

    if let Err(e) = build_res {
        let _ = fs::remove_file(&tmp_img);
        return Err(e);
    }
    Ok(restored_digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kelson_core::{InMemoryObjectStore, ObjectStore, Provenance};
    use kelson_fs::{read_file_from_ext4, replay_ext4_delta_to_tx};
    use std::sync::Arc;

    #[test]
    fn ext4_scratch_roundtrip_persists_to_kelson_block_and_forks_in_o1() {
        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store.clone());
        let init = ws_store.create_workspace(None).unwrap();
        let ws1 = init.workspace_id;
        let main = BranchName::main_branch();

        // Initial workspace state commit.
        let mut tx = ws_store.begin(&ws1, &main, Provenance::system()).unwrap();
        tx.write("src/app.ts", b"export const v = 1;\n", false)
            .unwrap();
        let c1 = tx.commit("init").unwrap();

        // Simulate a Firecracker attachment directory containing both State and ScratchBlock trees
        // materialized into an ext4 image.
        let dir = tempfile::tempdir().unwrap();
        let stage = dir.path().join("stage1");
        fs::create_dir_all(stage.join("src")).unwrap();
        fs::create_dir_all(stage.join("node_modules/pkg")).unwrap();
        fs::create_dir_all(stage.join("apps/web/node_modules/react")).unwrap();
        fs::write(stage.join("src/app.ts"), b"export const v = 2;\n").unwrap();
        fs::write(
            stage.join("node_modules/pkg/index.js"),
            b"module.exports = 'dep-v1';\n",
        )
        .unwrap();
        fs::write(
            stage.join("apps/web/node_modules/react/index.js"),
            b"export const REACT = 19;\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            fs::create_dir_all(stage.join("node_modules/.bin")).unwrap();
            std::os::unix::fs::symlink("../pkg/index.js", stage.join("node_modules/.bin/pkg-cli"))
                .unwrap();
        }

        let img1 = dir.path().join("att1.ext4");
        let mke2fs = locate_tool("mke2fs").unwrap();
        let out = Command::new(&mke2fs)
            .args([
                "-t",
                "ext4",
                "-O",
                "^has_journal",
                "-d",
                &stage.to_string_lossy(),
                "-b",
                "4096",
                "-F",
                "--",
                &img1.to_string_lossy(),
                "16384K",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "mke2fs failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        // Commit flow: replay state deltas AND snapshot ext4 scratch subtrees into kelson-block!
        let base_tree = ws_store.load_tree(&c1.tree_hash).unwrap();
        let mut tx2 = ws_store
            .begin_at_version(&ws1, &main, &c1.id, Provenance::system())
            .unwrap();
        let state_deltas =
            replay_ext4_delta_to_tx(&base_tree, &img1, ws_store.policy(), &mut tx2).unwrap();
        // Modified `src/app.ts` + new non-scratch parent dirs `apps` and `apps/web` (0 node_modules entries).
        assert_eq!(state_deltas, 3);
        assert!(
            tx2.staged_changes()
                .iter()
                .all(|c| !c.path.contains("node_modules")),
            "scratch paths must not be staged in FileTree: {:?}",
            tx2.staged_changes()
        );

        let snap =
            snapshot_ext4_scratch_to_block(&ws_store, &ws1, &main, None, None, &img1).unwrap();
        let (manifest_ref, digest1) = match snap {
            ScratchSnapshotOutcome::Updated {
                manifest_ref,
                digest,
            } => (manifest_ref, digest),
            other => panic!("expected Updated scratch snapshot, got {other:?}"),
        };
        tx2.set_block_manifest_ref(manifest_ref.clone());
        let c2 = tx2.commit("state + scratch").unwrap();
        assert_eq!(
            c2.block_manifest_ref.as_deref(),
            Some(manifest_ref.as_str())
        );

        // Verify scratch paths did NOT pollute versioned FileTree.
        let t2 = ws_store.load_tree(&c2.tree_hash).unwrap();
        assert!(t2.get("src/app.ts").is_some());
        assert!(t2.get("node_modules/pkg/index.js").is_none());

        // Fork workspace in O(1): inherits block_manifest_ref!
        let (ws2, fork_commit) = ws_store.fork_workspace(&ws1, &c2.id, None).unwrap();
        assert_eq!(
            fork_commit.block_manifest_ref.as_deref(),
            Some(manifest_ref.as_str())
        );

        // Synthesize ext4 image for forked workspace ws2 (simulating Firecracker cold attach on ws2).
        obj_store.reset_stats();
        let img2 = dir.path().join("att2_fork.ext4");
        let fork_tree = ws_store.load_tree(&fork_commit.tree_hash).unwrap();
        let restored_digest = synthesize_ext4_fixed_size_with_scratch(
            &ws_store,
            &ws2,
            &main,
            &fork_tree,
            fork_commit.block_manifest_ref.as_deref(),
            &img2,
            16 * 1024 * 1024,
        )
        .unwrap();
        assert_eq!(restored_digest, Some(digest1));
        // Forking the block volume for ws2 issued exactly 2 PUTs (manifest + head) with 0 pack copies!
        assert_eq!(
            obj_store.stats().puts,
            2,
            "expected strictly O(1) 2-PUT fork_from_manifest for ws2"
        );

        // Verify both State and Scratch files exist inside the synthesized ext4 image for ws2!
        assert_eq!(
            read_file_from_ext4(&img2, "src/app.ts").unwrap(),
            b"export const v = 2;\n"
        );
        assert_eq!(
            read_file_from_ext4(&img2, "node_modules/pkg/index.js").unwrap(),
            b"module.exports = 'dep-v1';\n"
        );
        assert_eq!(
            read_file_from_ext4(&img2, "apps/web/node_modules/react/index.js").unwrap(),
            b"export const REACT = 19;\n"
        );

        // Unchanged re-snapshot returns Unchanged with zero writes.
        let resnap = snapshot_ext4_scratch_to_block(
            &ws_store,
            &ws2,
            &main,
            fork_commit.block_manifest_ref.as_deref(),
            restored_digest,
            &img2,
        )
        .unwrap();
        assert_eq!(resnap, ScratchSnapshotOutcome::Unchanged);
    }

    #[test]
    fn scratch_archive_restore_rejects_chained_symlink_escape() {
        let policy = SubtreePolicy::default();
        let dest = tempfile::tempdir().unwrap();

        // Two individually valid symlinks inside node_modules/ forming a chained escape out of workspace root.
        let entries = vec![
            ScratchEntry {
                rel_path: "node_modules/a/b/c/up".to_string(),
                kind: ScratchEntryKind::Symlink,
                mode: 0o777,
                data: b"../../../..".to_vec(),
            },
            ScratchEntry {
                rel_path: "node_modules/escape".to_string(),
                kind: ScratchEntryKind::Symlink,
                mode: 0o777,
                data: b"a/b/c/up/../../../../etc/passwd".to_vec(),
            },
        ];
        let err = materialize_scratch_entries(&entries, dest.path(), &policy, None, None)
            .expect_err("scratch archive restore MUST reject chained symlink escape");
        assert!(err.to_string().contains("unsafe symlink chain"));
        assert!(fs::symlink_metadata(dest.path().join("node_modules/escape")).is_err());

        // Also test chaining a scratch symlink onto an existing workspace symlink on disk.
        #[cfg(unix)]
        {
            let dest2 = tempfile::tempdir().unwrap();
            fs::create_dir_all(dest2.path().join("x/y/z")).unwrap();
            std::os::unix::fs::symlink("../../..", dest2.path().join("x/y/z/up")).unwrap();
            let cross_entries = vec![ScratchEntry {
                rel_path: "node_modules/escape".to_string(),
                kind: ScratchEntryKind::Symlink,
                mode: 0o777,
                data: b"../x/y/z/up/../../../etc/passwd".to_vec(),
            }];
            let cross_err =
                materialize_scratch_entries(&cross_entries, dest2.path(), &policy, None, None)
                    .expect_err("scratch restore MUST reject chains through workspace symlinks");
            assert!(cross_err.to_string().contains("unsafe symlink chain"));
        }
    }

    #[test]
    fn scratch_volume_shrink_clears_and_truncates_trailing_manifest_blocks() {
        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        // 1. Persist a multi-block (> 3 * 128 KiB) scratch archive.
        let wd = tempfile::tempdir().unwrap();
        fs::create_dir_all(wd.path().join("node_modules/big")).unwrap();
        let big_payload = vec![0xABu8; 400 * 1024];
        fs::write(wd.path().join("node_modules/big/blob.bin"), &big_payload).unwrap();

        let snap1 =
            snapshot_dir_scratch_to_block(&ws_store, &ws, &main, None, None, wd.path()).unwrap();
        let (ref1, dig1) = match snap1 {
            ScratchSnapshotOutcome::Updated {
                manifest_ref,
                digest,
            } => (manifest_ref, digest),
            other => panic!("expected Updated, got {other:?}"),
        };

        let engine = engine_for(&ws_store);
        let vol_id = scratch_vol_id(&ws, &main);
        let (_, ver1) = parse_block_manifest_ref(&ref1).unwrap();
        let m1 = engine.load_manifest(&vol_id, &ver1).unwrap();
        assert!(
            engine.read_block_at(&m1, 2).unwrap().contains(&0xAB),
            "block 2 should contain non-zero payload before shrink"
        );

        // Also seed a stale trailing chunk (chunk 2) directly into the volume so we verify
        // chunk-level truncation as well as intra-chunk trailing block zeroing.
        let (head_pre, _) = engine.load_head(&vol_id).unwrap();
        let trailing_chunk_block = (m1.chunk_blocks as u64) * 2;
        let mut extra = BTreeMap::new();
        extra.insert(trailing_chunk_block, vec![0xCDu8; m1.block_size]);
        let seeded = engine
            .write_blocks(&vol_id, head_pre.fence_token, extra, false)
            .unwrap();
        let seeded_ref = format_block_manifest_ref(&vol_id, &seeded.manifest_version);
        let m_seeded = engine
            .load_manifest(&vol_id, &seeded.manifest_version)
            .unwrap();
        assert!(
            m_seeded.chunks.contains_key(&2),
            "seeded trailing chunk 2 must exist prior to shrink"
        );

        // 2. Shrink scratch subtree down to a tiny 1-block payload.
        fs::remove_file(wd.path().join("node_modules/big/blob.bin")).unwrap();
        fs::write(wd.path().join("node_modules/big/small.txt"), b"tiny\n").unwrap();

        let snap2 = snapshot_dir_scratch_to_block(
            &ws_store,
            &ws,
            &main,
            Some(&seeded_ref),
            Some(dig1),
            wd.path(),
        )
        .unwrap();
        let (ref2, _) = match snap2 {
            ScratchSnapshotOutcome::Updated {
                manifest_ref,
                digest,
            } => (manifest_ref, digest),
            other => panic!("expected Updated after shrink, got {other:?}"),
        };
        let (_, ver2) = parse_block_manifest_ref(&ref2).unwrap();
        let m2 = engine.load_manifest(&vol_id, &ver2).unwrap();

        // Trailing blocks in chunk 0 (blocks 1, 2, 3) MUST be cleared to all-zeros!
        for stale_idx in 1..=3 {
            assert!(
                engine
                    .read_block_at(&m2, stale_idx)
                    .unwrap()
                    .iter()
                    .all(|&b| b == 0),
                "stale trailing block {stale_idx} was not cleared on shrink"
            );
        }
        // Trailing chunk 2 MUST be completely removed from the manifest!
        assert!(
            !m2.chunks.contains_key(&2) && m2.chunks.keys().all(|&c| c == 0),
            "stale trailing chunks were not truncated from manifest: {:?}",
            m2.chunks.keys().collect::<Vec<_>>()
        );

        // Restoring from the shrunk manifest still yields the exact small file cleanly.
        let restored_dir = tempfile::tempdir().unwrap();
        restore_scratch_from_block(&ws_store, &ws, &main, Some(&ref2), restored_dir.path())
            .unwrap();
        assert_eq!(
            fs::read(restored_dir.path().join("node_modules/big/small.txt")).unwrap(),
            b"tiny\n"
        );
        assert!(
            !restored_dir
                .path()
                .join("node_modules/big/blob.bin")
                .exists()
        );
    }

    #[test]
    fn multi_block_scratch_restore_and_update_fetch_pack_once() {
        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store.clone());
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        // Build a 20-block (~2.5 MiB) scratch payload inside chunk 0 (block_size = 128 KiB).
        let wd = tempfile::tempdir().unwrap();
        fs::create_dir_all(wd.path().join("node_modules/pkg")).unwrap();
        let mut payload = vec![0u8; 20 * 128 * 1024];
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte = (i.wrapping_mul(31) ^ (i >> 8)) as u8;
        }
        fs::write(wd.path().join("node_modules/pkg/bundle.bin"), &payload).unwrap();

        let snap1 =
            snapshot_dir_scratch_to_block(&ws_store, &ws, &main, None, None, wd.path()).unwrap();
        let (ref1, dig1) = match snap1 {
            ScratchSnapshotOutcome::Updated {
                manifest_ref,
                digest,
            } => (manifest_ref, digest),
            other => panic!("expected Updated, got {other:?}"),
        };

        // Restoring a 20-block archive from 1 pack must fetch the pack ONCE (not 20×!):
        // Exact GETs: 1 manifest + 1 pack + 1 optional policy lookup = 3 GETs.
        obj_store.reset_stats();
        let restored = tempfile::tempdir().unwrap();
        let restored_dig =
            restore_scratch_from_block(&ws_store, &ws, &main, Some(&ref1), restored.path())
                .unwrap();
        assert_eq!(restored_dig, Some(dig1));
        assert_eq!(
            fs::read(restored.path().join("node_modules/pkg/bundle.bin")).unwrap(),
            payload
        );
        let restore_gets = obj_store.stats().gets;
        assert!(
            restore_gets <= 4,
            "expected batched restore of 20 blocks to fetch chunk 0 pack once (<=4 total GETs), got {restore_gets}"
        );

        // Mutating 1 file and re-snapshotting 20 blocks must also batch-read chunk 0 pack ONCE!
        // Exact GETs: 1 policy + 3 head + 2 manifest + 1 pack = 7 GETs (vs 26+ without batching).
        fs::write(wd.path().join("node_modules/pkg/extra.txt"), b"delta\n").unwrap();
        obj_store.reset_stats();
        let snap2 = snapshot_dir_scratch_to_block(
            &ws_store,
            &ws,
            &main,
            Some(&ref1),
            Some(dig1),
            wd.path(),
        )
        .unwrap();
        let ref2 = match snap2 {
            ScratchSnapshotOutcome::Updated { manifest_ref, .. } => manifest_ref,
            other => panic!("expected Updated on delta, got {other:?}"),
        };
        let update_gets = obj_store.stats().gets;
        assert!(
            update_gets <= 8,
            "expected batched persist of 20 blocks to fetch chunk 0 pack once (<=8 total GETs), got {update_gets}"
        );

        // Verify roundtrip of updated multi-block archive is byte-identical.
        let restored2 = tempfile::tempdir().unwrap();
        restore_scratch_from_block(&ws_store, &ws, &main, Some(&ref2), restored2.path()).unwrap();
        assert_eq!(
            fs::read(restored2.path().join("node_modules/pkg/bundle.bin")).unwrap(),
            payload
        );
        assert_eq!(
            fs::read(restored2.path().join("node_modules/pkg/extra.txt")).unwrap(),
            b"delta\n"
        );
    }

    #[test]
    fn custom_workspace_subtree_policy_drives_scratch_block_snapshots() {
        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let custom_policy =
            kelson_fs::subtree_policy_from_prefixes(&[".next".to_string(), "dist".to_string()])
                .unwrap();
        ws_store.set_subtree_policy(&ws, &custom_policy).unwrap();

        let wd = tempfile::tempdir().unwrap();
        fs::create_dir_all(wd.path().join(".next/cache")).unwrap();
        fs::write(wd.path().join(".next/cache/build.bin"), b"next-artifact").unwrap();
        fs::create_dir_all(wd.path().join("node_modules/pkg")).unwrap();
        fs::write(
            wd.path().join("node_modules/pkg/index.js"),
            b"kept-in-state",
        )
        .unwrap();

        let snap =
            snapshot_dir_scratch_to_block(&ws_store, &ws, &main, None, None, wd.path()).unwrap();
        let manifest_ref = match snap {
            ScratchSnapshotOutcome::Updated { manifest_ref, .. } => manifest_ref,
            other => panic!("expected Updated, got {other:?}"),
        };

        let out = tempfile::tempdir().unwrap();
        restore_scratch_from_block(&ws_store, &ws, &main, Some(&manifest_ref), out.path()).unwrap();
        assert_eq!(
            fs::read(out.path().join(".next/cache/build.bin")).unwrap(),
            b"next-artifact"
        );
        assert!(!out.path().join("node_modules/pkg/index.js").exists());
    }

    #[cfg(unix)]
    #[test]
    fn read_file_component_safe_rejects_symlinks_symlink_ancestors_and_fifos() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret.txt"), b"host-secret").unwrap();

        fs::create_dir_all(dir.path().join("node_modules/real")).unwrap();
        fs::write(dir.path().join("node_modules/real/ok.txt"), b"hello").unwrap();
        let (bytes, _) =
            read_file_component_safe(dir.path(), "node_modules/real/ok.txt", MAX_FILE_BYTES)
                .unwrap();
        assert_eq!(bytes, b"hello");

        // Direct symlink leaf must be rejected (O_NOFOLLOW).
        std::os::unix::fs::symlink(
            outside.path().join("secret.txt"),
            dir.path().join("node_modules/real/link.txt"),
        )
        .unwrap();
        let err =
            read_file_component_safe(dir.path(), "node_modules/real/link.txt", MAX_FILE_BYTES)
                .expect_err("must reject direct symlink leaf");
        assert!(!is_scratch_overflow_error(&err));

        // Symlink ancestor directory must be rejected (O_DIRECTORY | O_NOFOLLOW per component).
        std::os::unix::fs::symlink(outside.path(), dir.path().join("node_modules/dir_link"))
            .unwrap();
        let err2 = read_file_component_safe(
            dir.path(),
            "node_modules/dir_link/secret.txt",
            MAX_FILE_BYTES,
        )
        .expect_err("must reject symlink directory ancestor");
        assert!(!is_scratch_overflow_error(&err2));

        // FIFO must NOT block (O_NONBLOCK) and must be rejected by fstat().is_file().
        let fifo_path = dir.path().join("node_modules/real/pipe.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed");
        let err3 =
            read_file_component_safe(dir.path(), "node_modules/real/pipe.fifo", MAX_FILE_BYTES)
                .expect_err("must reject FIFO without hanging");
        assert!(!is_scratch_overflow_error(&err3));
    }

    #[test]
    fn scratch_snapshot_graceful_handles_single_file_and_archive_overflow() {
        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        // 1. Single file > MAX_FILE_BYTES (64 MiB) -> SkippedOverflow (using sparse file).
        let wd1 = tempfile::tempdir().unwrap();
        fs::create_dir_all(wd1.path().join("node_modules/torch")).unwrap();
        let big_file = fs::File::create(wd1.path().join("node_modules/torch/lib.so")).unwrap();
        big_file.set_len((MAX_FILE_BYTES as u64) + 1024).unwrap();
        drop(big_file);

        let err = snapshot_dir_scratch_to_block(&ws_store, &ws, &main, None, None, wd1.path())
            .expect_err("direct snapshot must return overflow error");
        assert!(is_scratch_overflow_error(&err), "unexpected error: {err}");
        let graceful =
            snapshot_dir_scratch_to_block_graceful(&ws_store, &ws, &main, None, None, wd1.path())
                .unwrap();
        assert!(
            matches!(graceful, ScratchBlockOutcome::SkippedOverflow { .. }),
            "expected SkippedOverflow, got {graceful:?}"
        );

        // 2. Multiple valid <=64 MiB files whose cumulative size exceeds MAX_SCRATCH_ARCHIVE_BYTES (256 MiB).
        let wd2 = tempfile::tempdir().unwrap();
        fs::create_dir_all(wd2.path().join("node_modules/weights")).unwrap();
        for idx in 0..5 {
            let f = fs::File::create(
                wd2.path()
                    .join(format!("node_modules/weights/shard_{idx}.bin")),
            )
            .unwrap();
            f.set_len(60 * 1024 * 1024).unwrap();
        }
        let graceful2 =
            snapshot_dir_scratch_to_block_graceful(&ws_store, &ws, &main, None, None, wd2.path())
                .unwrap();
        assert!(
            matches!(graceful2, ScratchBlockOutcome::SkippedOverflow { .. }),
            "expected SkippedOverflow for >256 MiB scratch, got {graceful2:?}"
        );

        // Non-overflow errors must NOT be misclassified as overflow.
        assert!(!is_scratch_overflow_error(&KelsonError::InvalidArgument(
            "unrelated error".into()
        )));
        assert!(!is_scratch_overflow_error(&KelsonError::Storage(
            "disk full".into()
        )));
    }

    #[test]
    fn ext4_scratch_snapshot_graceful_handles_overflow_without_aborting() {
        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };
        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        // Build an ext4 image containing a sparse >MAX_FILE_BYTES (64 MiB) file under node_modules/.
        let stage = tempfile::tempdir().unwrap();
        fs::create_dir_all(stage.path().join("node_modules/big")).unwrap();
        let big = fs::File::create(stage.path().join("node_modules/big/weights.bin")).unwrap();
        big.set_len((MAX_FILE_BYTES as u64) + 4096).unwrap();
        drop(big);

        let img_dir = tempfile::tempdir().unwrap();
        let img = img_dir.path().join("overflow.ext4");
        let status = Command::new(&mke2fs)
            .args([
                "-t",
                "ext4",
                "-O",
                "^has_journal",
                "-d",
                &stage.path().to_string_lossy(),
                "-b",
                "4096",
                "-F",
                "--",
                &img.to_string_lossy(),
                "80M",
            ])
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "mke2fs failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );

        let err = snapshot_ext4_scratch_to_block(&ws_store, &ws, &main, None, None, &img)
            .expect_err("direct ext4 scratch snapshot must return overflow error");
        assert!(is_scratch_overflow_error(&err), "unexpected error: {err}");

        let graceful =
            snapshot_ext4_scratch_to_block_graceful(&ws_store, &ws, &main, None, None, &img)
                .unwrap();
        assert!(
            matches!(graceful, ScratchBlockOutcome::SkippedOverflow { .. }),
            "expected SkippedOverflow for oversized ext4 scratch file, got {graceful:?}"
        );
    }

    #[test]
    fn truncate_trailing_manifest_chunks_rejects_stale_expected_version_without_corrupting_head() {
        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store);
        let engine = engine_for(&ws_store);
        let vol_id = "scratch-cas-race-vol";
        let m0 = engine
            .create_volume(vol_id, SCRATCH_VOL_SIZE_BYTES)
            .unwrap();
        let chunk_blocks = m0.chunk_blocks as u64;
        let blk_sz = m0.block_size;

        // Writer A writes chunk 0 + chunk 1 (simulating initial multi-chunk snapshot).
        let mut dirty_a = BTreeMap::new();
        dirty_a.insert(0, vec![0xAA; blk_sz]);
        dirty_a.insert(chunk_blocks, vec![0xBB; blk_sz]);
        let res_a = engine
            .write_blocks(vol_id, m0.fence_token, dirty_a, true)
            .unwrap();

        // Writer B concurrently writes a LARGER snapshot extending into chunk 2.
        let (head_after_a, _) = engine.load_head(vol_id).unwrap();
        let mut dirty_b = BTreeMap::new();
        dirty_b.insert(chunk_blocks * 2, vec![0xCC; blk_sz]);
        let res_b = engine
            .write_blocks(vol_id, head_after_a.fence_token, dirty_b, true)
            .unwrap();

        // Stale Writer A now attempts to truncate trailing chunks after chunk 0 using its old
        // `res_a.manifest_version` — MUST fail with Conflict and leave Writer B's chunk 2 intact!
        let err = truncate_trailing_manifest_chunks(&engine, vol_id, &res_a.manifest_version, 0)
            .expect_err("stale manifest_version must return Conflict");
        assert!(
            matches!(err, KelsonError::Conflict(_)),
            "expected Conflict, got {err:?}"
        );

        let (head_now, _) = engine.load_head(vol_id).unwrap();
        assert_eq!(head_now.manifest_version, res_b.manifest_version);
        let manifest_now = engine
            .load_manifest(vol_id, &head_now.manifest_version)
            .unwrap();
        assert!(
            manifest_now.chunks.contains_key(&2),
            "Writer B's chunk 2 must remain intact after stale truncation attempt"
        );

        // Matching expected_manifest_ver succeeds and prunes trailing chunks > 0 cleanly.
        let truncated_ver =
            truncate_trailing_manifest_chunks(&engine, vol_id, &res_b.manifest_version, 0).unwrap();
        let manifest_trunc = engine.load_manifest(vol_id, &truncated_ver).unwrap();
        assert_eq!(
            manifest_trunc.chunks.keys().copied().collect::<Vec<_>>(),
            vec![0]
        );
    }

    #[test]
    fn zero_byte_entry_flood_respects_entry_overhead_budget_in_dir_and_ext4_scans() {
        let policy = SubtreePolicy::default();
        let wd = tempfile::tempdir().unwrap();
        fs::create_dir_all(wd.path().join("node_modules/empty_dirs")).unwrap();

        // Create 40 zero-byte files + 10 empty dirs under node_modules/.
        // Each entry carries `17 + rel.len()` overhead (~45+ bytes each => > 2,000 bytes total),
        // even though total file data bytes == 0!
        for i in 0..40 {
            fs::write(
                wd.path()
                    .join(format!("node_modules/empty_dirs/zero_{i:03}.txt")),
                b"",
            )
            .unwrap();
        }
        for i in 0..10 {
            fs::create_dir_all(
                wd.path()
                    .join(format!("node_modules/empty_dirs/dir_{i:03}")),
            )
            .unwrap();
        }

        // With a tight archive budget (512 bytes), directory scan MUST fail early with overflow
        // instead of collecting unbounded 0-byte entries in RAM.
        let err = collect_dir_scratch_entries_with_limit(wd.path(), &policy, 512)
            .expect_err("0-byte entry flood must trigger scratch_overflow");
        assert!(is_scratch_overflow_error(&err), "unexpected error: {err}");

        // With an adequate budget, the exact same tree succeeds and encodes within that budget.
        let entries = collect_dir_scratch_entries_with_limit(wd.path(), &policy, 16 * 1024)
            .expect("entries should fit within 16 KiB budget");
        assert!(entries.len() >= 50);

        // Also verify ext4 scan enforces the same 17 + rel.len() overhead budget if mke2fs exists.
        if let Ok(mke2fs) = locate_tool("mke2fs") {
            let img_dir = tempfile::tempdir().unwrap();
            let img = img_dir.path().join("zero_flood.ext4");
            let status = Command::new(&mke2fs)
                .args([
                    "-t",
                    "ext4",
                    "-O",
                    "^has_journal",
                    "-d",
                    &wd.path().to_string_lossy(),
                    "-b",
                    "4096",
                    "-F",
                    "--",
                    &img.to_string_lossy(),
                    "8M",
                ])
                .output()
                .unwrap();
            assert!(
                status.status.success(),
                "mke2fs failed: {}",
                String::from_utf8_lossy(&status.stderr)
            );
            let ext4_err = collect_ext4_scratch_entries_with_limit(&img, &policy, 512)
                .expect_err("ext4 0-byte entry flood must trigger scratch_overflow");
            assert!(
                is_scratch_overflow_error(&ext4_err),
                "unexpected ext4 error: {ext4_err}"
            );
            let ext4_entries =
                collect_ext4_scratch_entries_with_limit(&img, &policy, 16 * 1024).unwrap();
            assert!(ext4_entries.len() >= 50);
        }
    }

    #[cfg(unix)]
    #[test]
    fn collect_dir_subtree_fd_pins_inodes_and_never_follows_symlinks() {
        let policy = SubtreePolicy::default();
        let wd = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret.txt"), b"outside-host-secret").unwrap();

        let pkg_dir = wd.path().join("node_modules/pkg");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(pkg_dir.join("index.js"), b"module.exports = 1;\n").unwrap();
        std::os::unix::fs::symlink("index.js", pkg_dir.join("main.js")).unwrap();
        // External symlink pointing at a host directory must NEVER be descended into.
        std::os::unix::fs::symlink(outside.path(), wd.path().join("node_modules/escape_dir"))
            .unwrap();
        // Symlinked scratch root itself must also be skipped cleanly.
        std::os::unix::fs::symlink(outside.path(), wd.path().join("target")).unwrap();

        let entries = collect_dir_scratch_entries_with_limit(wd.path(), &policy, 64 * 1024)
            .expect("FD-pinned scratch scan should succeed");
        let paths: Vec<&str> = entries.iter().map(|e| e.rel_path.as_str()).collect();
        assert!(paths.contains(&"node_modules/pkg/index.js"));
        assert!(paths.contains(&"node_modules/pkg/main.js"));
        assert!(
            !paths.iter().any(|p| p.contains("secret.txt")
                || p.contains("escape_dir")
                || p.starts_with("target")),
            "external symlinks and symlinked scratch roots must never be traversed or archived: {paths:?}"
        );

        // Pin `node_modules/pkg` FD, then swap the path on disk with a symlink to `outside`.
        // FD-pinned traversal must read ONLY the originally pinned directory inode!
        let root_fd = open_dir_root_fd(wd.path()).unwrap();
        let pinned_pkg = open_existing_dir_nosymlink_rel(root_fd.as_raw_fd(), "node_modules/pkg")
            .unwrap()
            .expect("pinned pkg dir");
        let moved_aside = wd.path().join("pkg_moved");
        fs::rename(&pkg_dir, &moved_aside).unwrap();
        std::os::unix::fs::symlink(outside.path(), &pkg_dir).unwrap();

        let mut pinned_entries = Vec::new();
        let mut total_bytes = 0usize;
        let mut entries_seen = 0usize;
        collect_dir_subtree_fd(
            pinned_pkg,
            "node_modules/pkg",
            2,
            64 * 1024,
            MAX_SCRATCH_SCAN_ENTRIES,
            &mut entries_seen,
            &mut total_bytes,
            &mut pinned_entries,
        )
        .unwrap();
        let pinned_paths: Vec<&str> = pinned_entries.iter().map(|e| e.rel_path.as_str()).collect();
        assert!(pinned_paths.contains(&"node_modules/pkg/index.js"));
        assert!(
            !pinned_paths.iter().any(|p| p.contains("secret.txt")),
            "FD-pinned scan must never follow post-open symlink swap: {pinned_paths:?}"
        );
    }

    #[test]
    fn ext4_scratch_scan_rejects_dir_inode_cycles_shared_blocks_and_entry_budget_overflow() {
        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };
        let build_nocsum_ext4 = |src: &Path, img: &Path| {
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
        let find_child_entry = |img: &[u8], dir_ino: u32, target: &[u8]| -> (usize, u32) {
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

        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let policy = SubtreePolicy::default();
        let tmp = tempfile::tempdir().unwrap();

        // 1. 2-way directory inode cycle INSIDE `node_modules/` (`node_modules/a/{x,y} -> a`)
        //    must fail closed immediately with InvalidArgument (and NOT downgrade to SkippedOverflow).
        {
            let stage = tmp.path().join("cycle_in_scratch");
            fs::create_dir_all(stage.join("node_modules/a/x")).unwrap();
            fs::create_dir_all(stage.join("node_modules/a/y")).unwrap();
            let img = tmp.path().join("cycle_in_scratch.ext4");
            build_nocsum_ext4(&stage, &img);

            let mut bytes = fs::read(&img).unwrap();
            let (_, nm_ino) = find_child_entry(&bytes, 2, b"node_modules");
            let (_, a_ino) = find_child_entry(&bytes, nm_ino, b"a");
            let (x_off, _) = find_child_entry(&bytes, a_ino, b"x");
            let (y_off, _) = find_child_entry(&bytes, a_ino, b"y");
            // Patch both `x` and `y` inside `node_modules/a` to point back to `a_ino`!
            bytes[x_off..x_off + 4].copy_from_slice(&a_ino.to_le_bytes());
            bytes[y_off..y_off + 4].copy_from_slice(&a_ino.to_le_bytes());
            fs::write(&img, &bytes).unwrap();

            let err = snapshot_ext4_scratch_to_block(&ws_store, &ws, &main, None, None, &img)
                .expect_err("2-way dir cycle inside node_modules must fail closed");
            assert!(
                matches!(err, KelsonError::InvalidArgument(ref s) if s.contains("cycle")),
                "expected InvalidArgument cycle error inside node_modules, got {err:?}"
            );
            assert!(!is_scratch_overflow_error(&err));

            let err_graceful =
                snapshot_ext4_scratch_to_block_graceful(&ws_store, &ws, &main, None, None, &img)
                    .expect_err(
                        "graceful snapshot must NOT downgrade dir cycle to SkippedOverflow",
                    );
            assert!(
                matches!(err_graceful, KelsonError::InvalidArgument(ref s) if s.contains("cycle")),
                "expected InvalidArgument cycle error from graceful snapshot, got {err_graceful:?}"
            );
        }

        // 2. 2-way directory inode cycle OUTSIDE `ScratchBlock` (`src/loopdir/{x,y} -> loopdir`)
        //    must fail closed immediately with InvalidArgument instead of hanging for 2^65 visits!
        {
            let stage = tmp.path().join("cycle_outside_scratch");
            fs::create_dir_all(stage.join("src/loopdir/x")).unwrap();
            fs::create_dir_all(stage.join("src/loopdir/y")).unwrap();
            let img = tmp.path().join("cycle_outside_scratch.ext4");
            build_nocsum_ext4(&stage, &img);

            let mut bytes = fs::read(&img).unwrap();
            let (_, src_ino) = find_child_entry(&bytes, 2, b"src");
            let (_, loop_ino) = find_child_entry(&bytes, src_ino, b"loopdir");
            let (x_off, _) = find_child_entry(&bytes, loop_ino, b"x");
            let (y_off, _) = find_child_entry(&bytes, loop_ino, b"y");
            bytes[x_off..x_off + 4].copy_from_slice(&loop_ino.to_le_bytes());
            bytes[y_off..y_off + 4].copy_from_slice(&loop_ino.to_le_bytes());
            fs::write(&img, &bytes).unwrap();

            let err = snapshot_ext4_scratch_to_block(&ws_store, &ws, &main, None, None, &img)
                .expect_err("2-way dir cycle outside ScratchBlock must fail closed");
            assert!(
                matches!(err, KelsonError::InvalidArgument(ref s) if s.contains("cycle")),
                "expected InvalidArgument cycle error outside ScratchBlock, got {err:?}"
            );
            assert!(!is_scratch_overflow_error(&err));
        }

        // 3. Cross-inode shared dir data block fails closed with InvalidArgument.
        {
            let stage = tmp.path().join("shared_scratch");
            fs::create_dir_all(stage.join("node_modules/d1")).unwrap();
            fs::create_dir_all(stage.join("node_modules/d2")).unwrap();
            fs::write(stage.join("node_modules/d1/a.js"), b"1").unwrap();
            fs::write(stage.join("node_modules/d2/b.js"), b"2").unwrap();
            let img = tmp.path().join("shared_scratch.ext4");
            build_nocsum_ext4(&stage, &img);

            let mut bytes = fs::read(&img).unwrap();
            let (_, nm_ino) = find_child_entry(&bytes, 2, b"node_modules");
            let (_, d1_ino) = find_child_entry(&bytes, nm_ino, b"d1");
            let (_, d2_ino) = find_child_entry(&bytes, nm_ino, b"d2");
            let d1_off = inode_offset(&bytes, d1_ino);
            let d2_off = inode_offset(&bytes, d2_ino);
            let d1_size = bytes[d1_off + 0x04..d1_off + 0x08].to_vec();
            let d1_flags = bytes[d1_off + 0x20..d1_off + 0x24].to_vec();
            let d1_iblock = bytes[d1_off + 0x28..d1_off + 0x28 + 60].to_vec();
            bytes[d2_off + 0x04..d2_off + 0x08].copy_from_slice(&d1_size);
            bytes[d2_off + 0x20..d2_off + 0x24].copy_from_slice(&d1_flags);
            bytes[d2_off + 0x28..d2_off + 0x28 + 60].copy_from_slice(&d1_iblock);
            fs::write(&img, &bytes).unwrap();

            let err = snapshot_ext4_scratch_to_block(&ws_store, &ws, &main, None, None, &img)
                .expect_err("shared dir data block must fail closed");
            assert!(
                matches!(err, KelsonError::InvalidArgument(ref s) if s.contains("duplicate directory data block")),
                "expected InvalidArgument duplicate directory data block error, got {err:?}"
            );
            assert!(!is_scratch_overflow_error(&err));
        }

        // 4. Entry-count budget is enforced across ALL visited entries including non-scratch dirs.
        {
            let stage = tmp.path().join("non_scratch_flood");
            fs::create_dir_all(stage.join("src")).unwrap();
            for i in 0..25 {
                fs::write(stage.join(format!("src/file_{i:02}.rs")), b"fn f() {}\n").unwrap();
            }
            let img = tmp.path().join("non_scratch_flood.ext4");
            build_nocsum_ext4(&stage, &img);

            let err = collect_ext4_scratch_entries_with_limits(
                &img,
                &policy,
                MAX_SCRATCH_ARCHIVE_BYTES,
                10,
            )
            .expect_err("non-scratch entries exceeding max_entries must fail closed");
            assert!(
                matches!(err, KelsonError::InvalidArgument(ref s) if s.contains("MAX_SCRATCH_SCAN_ENTRIES")),
                "expected MAX_SCRATCH_SCAN_ENTRIES InvalidArgument, got {err:?}"
            );
            assert!(!is_scratch_overflow_error(&err));

            let ok = collect_ext4_scratch_entries_with_limits(
                &img,
                &policy,
                MAX_SCRATCH_ARCHIVE_BYTES,
                100,
            )
            .unwrap();
            assert!(ok.is_empty());
        }

        // 5. Unwritten directory extent (`ee_len > 32_768`, bit 15 set) is rejected by BOTH
        //    `prepare_dir` and `scan_ext4_for_scratch` with `InvalidArgument` instead of `Ok(empty)`.
        {
            let stage = tmp.path().join("unwritten_dir_extent");
            fs::create_dir_all(stage.join("node_modules/pkg")).unwrap();
            fs::write(
                stage.join("node_modules/pkg/index.js"),
                b"module.exports = 1;\n",
            )
            .unwrap();
            let img = tmp.path().join("unwritten_dir_extent.ext4");
            build_nocsum_ext4(&stage, &img);

            let mut bytes = fs::read(&img).unwrap();
            let (_, nm_ino) = find_child_entry(&bytes, 2, b"node_modules");
            let nm_off = inode_offset(&bytes, nm_ino);
            // Set bit 15 on depth-0 extent `ee_len` (e.g. `1 | 0x8000 = 32_769`, or `33_768`).
            let orig_len = read_u16(&bytes, nm_off + 0x28 + 12 + 4);
            assert!(orig_len > 0 && orig_len <= 32_768);
            let bad_len = 33_768u16;
            bytes[nm_off + 0x28 + 12 + 4..nm_off + 0x28 + 12 + 6]
                .copy_from_slice(&bad_len.to_le_bytes());
            fs::write(&img, &bytes).unwrap();

            let mut guard = Ext4FileWalkGuard::open(&img, MAX_SCRATCH_SCAN_ENTRIES).unwrap();
            let err_prepare = guard
                .prepare_dir(
                    nm_ino,
                    "ext4 scratch scan",
                    "MAX_SCRATCH_SCAN_ENTRIES",
                    "/node_modules",
                )
                .expect_err("unwritten directory extent must fail closed in prepare_dir");
            assert!(
                matches!(err_prepare, KelsonError::Storage(ref s) if s.contains("invalid or unwritten ext4 directory extent length")),
                "expected unwritten extent Storage error from prepare_dir, got {err_prepare:?}"
            );

            let err_scan = snapshot_ext4_scratch_to_block(&ws_store, &ws, &main, None, None, &img)
                .expect_err("unwritten directory extent must fail closed in scan_ext4_for_scratch");
            assert!(
                matches!(err_scan, KelsonError::InvalidArgument(ref s) if s.contains("invalid or unwritten ext4 directory extent length")),
                "expected InvalidArgument unwritten extent error from scan_ext4_for_scratch, got {err_scan:?}"
            );
            assert!(!is_scratch_overflow_error(&err_scan));

            let err_graceful =
                snapshot_ext4_scratch_to_block_graceful(&ws_store, &ws, &main, None, None, &img)
                    .expect_err("graceful snapshot must NOT downgrade unwritten dir extent");
            assert!(
                matches!(err_graceful, KelsonError::InvalidArgument(ref s) if s.contains("invalid or unwritten ext4 directory extent length")),
                "expected InvalidArgument unwritten extent error from graceful snapshot, got {err_graceful:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn synthesize_ext4_with_scratch_restores_quoted_filename_modes_via_apply_ext4_mode_fixups() {
        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };
        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        // 1. Commit a versioned `State` file whose name contains `"` with mode `0o000`.
        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write_with_mode("src/state\"locked.bin", b"state-secret", 0o000)
            .unwrap();
        let c1 = tx.commit("state quoted mode 000").unwrap();
        let base_tree = ws_store.load_tree(&c1.tree_hash).unwrap();

        // 2. Snapshot a `ScratchBlock` subtree containing a `"`-named file with mode `0o200`.
        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path().join("scratch_stage");
        fs::create_dir_all(stage.join("node_modules/pkg")).unwrap();
        let scratch_quoted = stage.join("node_modules/pkg/scratch\"writeonly.bin");
        fs::write(&scratch_quoted, b"scratch-secret").unwrap();
        let src_img = tmp.path().join("scratch_src.ext4");
        let mk = Command::new(&mke2fs)
            .args([
                "-t",
                "ext4",
                "-O",
                "^has_journal",
                "-d",
                &stage.to_string_lossy(),
                "-b",
                "4096",
                "-F",
                "--",
                &src_img.to_string_lossy(),
                "16M",
            ])
            .output()
            .unwrap();
        assert!(
            mk.status.success(),
            "mke2fs failed: {}",
            String::from_utf8_lossy(&mk.stderr)
        );
        // Set mode 0o200 on the scratch `"`-named file via exported `apply_ext4_mode_fixups`,
        // also exercising latest-wins deduplication (`0o000` overridden by `0o200`).
        apply_ext4_mode_fixups(
            &src_img,
            &[
                ("node_modules/pkg/scratch\"writeonly.bin".to_string(), 0o000),
                ("node_modules/pkg/scratch\"writeonly.bin".to_string(), 0o200),
            ],
        )
        .unwrap();

        let snap =
            snapshot_ext4_scratch_to_block(&ws_store, &ws, &main, None, None, &src_img).unwrap();
        let manifest_ref = match snap {
            ScratchSnapshotOutcome::Updated { manifest_ref, .. } => manifest_ref,
            other => panic!("expected Updated scratch snapshot, got {other:?}"),
        };

        // 3. Synthesize fixed-size ext4 WITH scratch overlay (`block_manifest_ref.is_some()`).
        let out_img = tmp.path().join("out_with_scratch.ext4");
        let restored = synthesize_ext4_fixed_size_with_scratch(
            &ws_store,
            &ws,
            &main,
            &base_tree,
            Some(&manifest_ref),
            &out_img,
            32 * 1024 * 1024,
        )
        .unwrap();
        assert!(restored.is_some());

        // 4. Verify BOTH quoted filenames kept their exact modes (`0o000` and `0o200`) and payloads!
        let fs = Ext4::load_from_path(&out_img).unwrap();
        let state_md = fs.symlink_metadata("/src/state\"locked.bin").unwrap();
        assert_eq!(
            u32::from(state_md.mode()) & 0o777,
            0o000,
            "state quoted filename must retain exact mode 0o000"
        );
        assert_eq!(
            read_file_from_ext4(&out_img, "src/state\"locked.bin").unwrap(),
            b"state-secret"
        );

        let scratch_md = fs
            .symlink_metadata("/node_modules/pkg/scratch\"writeonly.bin")
            .unwrap();
        assert_eq!(
            u32::from(scratch_md.mode()) & 0o777,
            0o200,
            "scratch quoted filename must retain exact mode 0o200"
        );
        assert_eq!(
            read_file_from_ext4(&out_img, "node_modules/pkg/scratch\"writeonly.bin").unwrap(),
            b"scratch-secret"
        );
    }

    #[cfg(unix)]
    #[test]
    fn ext4_scratch_scan_prevalidates_superblock_and_caps_symlink_read_link() {
        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let policy = SubtreePolicy::default();
        let tmp = tempfile::tempdir().unwrap();

        // 1. Crafted superblock with `s_log_block_size = 21` (2 GiB block -> would allocate 18 GiB
        //    in ext4-view BlockCache if Ext4::load_from_path ran before Ext4Layout::read) MUST
        //    be rejected cleanly and immediately.
        let crafted_sb_img = tmp.path().join("crafted_sb.ext4");
        let mut raw = vec![0u8; 8192];
        // EXT4_MAGIC at offset 1024 + 0x38
        raw[1024 + 0x38..1024 + 0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
        // s_inodes_count = 128, s_blocks_count_lo = 2, s_blocks_per_group = 1, s_inodes_per_group = 128
        raw[1024..1024 + 4].copy_from_slice(&128u32.to_le_bytes());
        raw[1024 + 0x04..1024 + 0x08].copy_from_slice(&2u32.to_le_bytes());
        raw[1024 + 0x18..1024 + 0x1C].copy_from_slice(&21u32.to_le_bytes()); // s_log_block_size = 21
        raw[1024 + 0x20..1024 + 0x24].copy_from_slice(&1u32.to_le_bytes());
        raw[1024 + 0x28..1024 + 0x2C].copy_from_slice(&128u32.to_le_bytes());
        fs::write(&crafted_sb_img, &raw).unwrap();

        let sb_err =
            snapshot_ext4_scratch_to_block(&ws_store, &ws, &main, None, None, &crafted_sb_img)
                .expect_err(
                    "crafted s_log_block_size=21 superblock must fail closed before ext4-view",
                );
        assert!(
            matches!(sb_err, KelsonError::Storage(ref s) if s.contains("s_log_block_size")),
            "expected Ext4Layout s_log_block_size error, got {sb_err:?}"
        );

        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };

        let build_nocsum = |stage: &Path, img: &Path| {
            let out = Command::new(&mke2fs)
                .args([
                    "-t",
                    "ext4",
                    "-O",
                    "^has_journal,^metadata_csum",
                    "-d",
                    &stage.to_string_lossy(),
                    "-b",
                    "4096",
                    "-F",
                    "--",
                    &img.to_string_lossy(),
                    "8M",
                ])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "mke2fs failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let read_u16 = |b: &[u8], o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        let read_u32 =
            |b: &[u8], o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let inode_offset = |bytes: &[u8], ino: u32| -> usize {
            let block_size = 1024usize << read_u32(bytes, 1024 + 0x18);
            let inodes_per_group = read_u32(bytes, 1024 + 0x28);
            let inode_size = read_u16(bytes, 1024 + 0x58) as usize;
            let incompat = read_u32(bytes, 1024 + 0x60);
            let is_64bit = (incompat & 0x0080) != 0;
            let desc_size = if is_64bit {
                read_u16(bytes, 1024 + 0xFE) as usize
            } else {
                32
            };
            let bgd_base = if block_size == 1024 { 2048 } else { block_size };
            let group = ((ino - 1) / inodes_per_group) as usize;
            let index = ((ino - 1) % inodes_per_group) as usize;
            let g_off = bgd_base + group * desc_size;
            let itable_lo = read_u32(bytes, g_off + 8) as usize;
            itable_lo * block_size + index * inode_size
        };
        let find_child_ino = |bytes: &[u8], dir_ino: u32, needle: &[u8]| -> u32 {
            let block_size = 1024usize << read_u32(bytes, 1024 + 0x18);
            let off = inode_offset(bytes, dir_ino);
            let data_blk = read_u32(bytes, off + 0x28 + 12 + 8) as usize;
            let blk_off = data_blk * block_size;
            let mut cursor = 0usize;
            while cursor + 8 <= block_size {
                let ino = read_u32(bytes, blk_off + cursor);
                let rec_len = read_u16(bytes, blk_off + cursor + 4) as usize;
                let name_len = bytes[blk_off + cursor + 6] as usize;
                if rec_len == 0 {
                    break;
                }
                if ino != 0
                    && &bytes[blk_off + cursor + 8..blk_off + cursor + 8 + name_len] == needle
                {
                    return ino;
                }
                cursor += rec_len;
            }
            panic!("entry {:?} not found in dir ino {dir_ino}", needle);
        };

        // 2. Patch a symlink inside `node_modules/` to have sparse `i_size = 2 GiB` (0 data blocks).
        //    `scan_ext4_for_scratch` MUST reject `md.len() > 64 KiB` BEFORE calling `fs.read_link`.
        let stage_scratch = tmp.path().join("biglink_scratch");
        fs::create_dir_all(stage_scratch.join("node_modules")).unwrap();
        std::os::unix::fs::symlink("ok.js", stage_scratch.join("node_modules/biglink")).unwrap();
        let img_scratch = tmp.path().join("biglink_scratch.ext4");
        build_nocsum(&stage_scratch, &img_scratch);
        {
            let mut bytes = fs::read(&img_scratch).unwrap();
            let nm_ino = find_child_ino(&bytes, 2, b"node_modules");
            let link_ino = find_child_ino(&bytes, nm_ino, b"biglink");
            let off = inode_offset(&bytes, link_ino);
            let two_gib: u32 = 2 * 1024 * 1024 * 1024;
            bytes[off + 0x04..off + 0x08].copy_from_slice(&two_gib.to_le_bytes());
            fs::write(&img_scratch, &bytes).unwrap();
        }
        let link_err =
            snapshot_ext4_scratch_to_block(&ws_store, &ws, &main, None, None, &img_scratch)
                .expect_err("2 GiB symlink inode must fail closed before read_link");
        assert!(
            matches!(link_err, KelsonError::InvalidArgument(ref s) if s.contains("64 KiB")),
            "expected 64 KiB symlink InvalidArgument, got {link_err:?}"
        );
        assert!(!is_scratch_overflow_error(&link_err));

        // 3. Patch a non-scratch (`State`) symlink to have `i_size = 2 GiB` — must also fail closed
        //    before `fs.read_link`.
        let stage_state = tmp.path().join("biglink_state");
        fs::create_dir_all(&stage_state).unwrap();
        std::os::unix::fs::symlink("ok.txt", stage_state.join("state_biglink")).unwrap();
        let img_state = tmp.path().join("biglink_state.ext4");
        build_nocsum(&stage_state, &img_state);
        {
            let mut bytes = fs::read(&img_state).unwrap();
            let link_ino = find_child_ino(&bytes, 2, b"state_biglink");
            let off = inode_offset(&bytes, link_ino);
            let two_gib: u32 = 2 * 1024 * 1024 * 1024;
            bytes[off + 0x04..off + 0x08].copy_from_slice(&two_gib.to_le_bytes());
            fs::write(&img_state, &bytes).unwrap();
        }
        let state_link_err =
            snapshot_ext4_scratch_to_block(&ws_store, &ws, &main, None, None, &img_state)
                .expect_err("2 GiB state symlink inode must fail closed before read_link");
        assert!(
            matches!(state_link_err, KelsonError::InvalidArgument(ref s) if s.contains("64 KiB")),
            "expected 64 KiB symlink InvalidArgument, got {state_link_err:?}"
        );

        // 4. Scratch symlink whose `projected_record` exceeds `max_archive_bytes` fails with
        //    `scratch_overflow:` BEFORE `fs.read_link`.
        let stage_tight = tmp.path().join("tight_symlink");
        fs::create_dir_all(stage_tight.join("node_modules")).unwrap();
        let long_target = "a".repeat(200);
        std::os::unix::fs::symlink(&long_target, stage_tight.join("node_modules/longlink"))
            .unwrap();
        let img_tight = tmp.path().join("tight_symlink.ext4");
        build_nocsum(&stage_tight, &img_tight);
        let tight_err = collect_ext4_scratch_entries_with_limit(&img_tight, &policy, 100)
            .expect_err("symlink exceeding max_archive_bytes must fail with scratch_overflow");
        assert!(
            is_scratch_overflow_error(&tight_err),
            "expected scratch_overflow error, got {tight_err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cross_subtree_chained_symlinks_are_stripped_on_dir_and_ext4_snapshot_both_directions() {
        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let tmp = tempfile::tempdir().unwrap();

        // Populate a workspace dir containing:
        //  - Direction A (Scratch -> State escape):
        //      State: `x/y/z/up -> ../../..`
        //      Scratch: `node_modules/escape -> ../x/y/z/up/..`
        //  - Direction B (State -> Scratch escape):
        //      State: `src/escape -> ../node_modules/a/b/up/..`
        //      Scratch: `node_modules/a/b/up -> ../../..`
        //  - Direction C (Cross-subtree loop):
        //      State: `src/loop_a -> ../node_modules/loop_b`
        //      Scratch: `node_modules/loop_b -> ../src/loop_a`
        //  - Benign scratch symlink & file (MUST be preserved):
        //      Scratch: `node_modules/pkg/cli.js` and `node_modules/.bin/tool -> ../pkg/cli.js`
        let wd = tmp.path().join("wd");
        fs::create_dir_all(wd.join("x/y/z")).unwrap();
        fs::create_dir_all(wd.join("src")).unwrap();
        fs::create_dir_all(wd.join("node_modules/a/b")).unwrap();
        fs::create_dir_all(wd.join("node_modules/pkg")).unwrap();
        fs::create_dir_all(wd.join("node_modules/.bin")).unwrap();

        fs::write(wd.join("node_modules/pkg/cli.js"), b"console.log('ok');\n").unwrap();
        std::os::unix::fs::symlink("../../..", wd.join("x/y/z/up")).unwrap();
        std::os::unix::fs::symlink("../x/y/z/up/..", wd.join("node_modules/escape")).unwrap();
        std::os::unix::fs::symlink("../node_modules/a/b/up/..", wd.join("src/escape")).unwrap();
        std::os::unix::fs::symlink("../../..", wd.join("node_modules/a/b/up")).unwrap();
        std::os::unix::fs::symlink("../node_modules/loop_b", wd.join("src/loop_a")).unwrap();
        std::os::unix::fs::symlink("../src/loop_a", wd.join("node_modules/loop_b")).unwrap();
        std::os::unix::fs::symlink("../pkg/cli.js", wd.join("node_modules/.bin/tool")).unwrap();

        // Commit the three individually valid State symlinks into `base_tree`.
        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write_symlink("x/y/z/up", "../../..").unwrap();
        tx.write_symlink("src/escape", "../node_modules/a/b/up/..")
            .unwrap();
        tx.write_symlink("src/loop_a", "../node_modules/loop_b")
            .unwrap();
        let c1 = tx.commit("state symlinks").unwrap();
        let base_tree = ws_store.load_tree(&c1.tree_hash).unwrap();

        // 1. Directory-based snapshot (`local` / `docker`) strips all 3 cross-subtree offenders
        //    while keeping benign scratch entries, and subsequent restore succeeds cleanly!
        let dir_snap = snapshot_dir_scratch_to_block(&ws_store, &ws, &main, None, None, &wd)
            .expect("dir snapshot with cross-subtree symlinks must succeed");
        let dir_manifest_ref = match dir_snap {
            ScratchSnapshotOutcome::Updated { manifest_ref, .. } => manifest_ref,
            other => panic!("expected Updated dir snapshot, got {other:?}"),
        };

        let restore_dir = tmp.path().join("restore_dir");
        fs::create_dir_all(restore_dir.join("x/y/z")).unwrap();
        fs::create_dir_all(restore_dir.join("src")).unwrap();
        std::os::unix::fs::symlink("../../..", restore_dir.join("x/y/z/up")).unwrap();
        std::os::unix::fs::symlink("../node_modules/a/b/up/..", restore_dir.join("src/escape"))
            .unwrap();
        std::os::unix::fs::symlink("../node_modules/loop_b", restore_dir.join("src/loop_a"))
            .unwrap();

        restore_scratch_from_block(&ws_store, &ws, &main, Some(&dir_manifest_ref), &restore_dir)
            .expect(
                "restore_scratch_from_block must succeed after commit-time cross-subtree stripping",
            );

        assert!(fs::symlink_metadata(restore_dir.join("node_modules/escape")).is_err());
        assert!(fs::symlink_metadata(restore_dir.join("node_modules/a/b/up")).is_err());
        assert!(fs::symlink_metadata(restore_dir.join("node_modules/loop_b")).is_err());
        assert!(restore_dir.join("node_modules/pkg/cli.js").is_file());
        assert_eq!(
            fs::read_link(restore_dir.join("node_modules/.bin/tool")).unwrap(),
            Path::new("../pkg/cli.js")
        );

        // 2. Ext4-based snapshot (`firecracker-ublk`) + `synthesize_ext4_fixed_size_with_scratch`
        //    also strips all 3 cross-subtree offenders cleanly!
        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };
        let src_img = tmp.path().join("cross_subtree_src.ext4");
        let mk = Command::new(&mke2fs)
            .args([
                "-t",
                "ext4",
                "-O",
                SYNTH_FIXED_EXT4_FEATURES,
                "-d",
                &wd.to_string_lossy(),
                "-b",
                "4096",
                "-F",
                "--",
                &src_img.to_string_lossy(),
                "16M",
            ])
            .output()
            .unwrap();
        assert!(
            mk.status.success(),
            "mke2fs failed: {}",
            String::from_utf8_lossy(&mk.stderr)
        );

        let ext4_branch = BranchName::new("ext4-cross-chain".to_string());
        ws_store.fork_branch(&ws, &c1.id, &ext4_branch).unwrap();
        let ext4_snap =
            snapshot_ext4_scratch_to_block(&ws_store, &ws, &ext4_branch, None, None, &src_img)
                .expect("ext4 snapshot with cross-subtree symlinks must succeed");
        let ext4_manifest_ref = match ext4_snap {
            ScratchSnapshotOutcome::Updated { manifest_ref, .. } => manifest_ref,
            other => panic!("expected Updated ext4 snapshot, got {other:?}"),
        };

        let out_img = tmp.path().join("cross_subtree_out.ext4");
        let digest = synthesize_ext4_fixed_size_with_scratch(
            &ws_store,
            &ws,
            &ext4_branch,
            &base_tree,
            Some(&ext4_manifest_ref),
            &out_img,
            32 * 1024 * 1024,
        )
        .expect(
            "synthesize_ext4_fixed_size_with_scratch must succeed after cross-subtree stripping",
        );
        assert!(digest.is_some());

        let fs_out = Ext4::load_from_path(&out_img).unwrap();
        assert!(fs_out.symlink_metadata("/node_modules/escape").is_err());
        assert!(fs_out.symlink_metadata("/node_modules/a/b/up").is_err());
        assert!(fs_out.symlink_metadata("/node_modules/loop_b").is_err());
        assert!(fs_out.symlink_metadata("/node_modules/pkg/cli.js").is_ok());
        assert_eq!(
            fs_out
                .read_link("/node_modules/.bin/tool")
                .unwrap()
                .display()
                .to_string(),
            "../pkg/cli.js"
        );
    }

    #[cfg(unix)]
    #[test]
    fn synthesize_ext4_with_scratch_validates_base_tree_structure_and_prunes_descendant_mode_fixups()
     {
        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let tmp = tempfile::tempdir().unwrap();

        // 1. Malformed `base_tree` with symlink ancestor `a -> sub` AND child `a/x.txt` MUST be
        //    rejected by `base_tree.validate_structure()` in `synthesize_ext4_fixed_size_with_scratch`.
        let mut corrupt_tree = FileTree::default();
        let sym_hash = ws_store.cas().put_bytes(b"sub").unwrap();
        let file_hash = ws_store.cas().put_bytes(b"hello").unwrap();
        corrupt_tree.files.insert(
            "a".to_string(),
            kelson_fs::FileEntry {
                path: "a".to_string(),
                blob_hash: sym_hash,
                size: 3,
                mode: 0o777,
                executable: false,
                symlink_target: Some("sub".to_string()),
                mtime_ms: 0,
            },
        );
        corrupt_tree.files.insert(
            "a/x.txt".to_string(),
            kelson_fs::FileEntry {
                path: "a/x.txt".to_string(),
                blob_hash: file_hash,
                size: 5,
                mode: 0o644,
                executable: false,
                symlink_target: None,
                mtime_ms: 0,
            },
        );
        let bad_img = tmp.path().join("bad_structure.ext4");
        let struct_err = synthesize_ext4_fixed_size_with_scratch(
            &ws_store,
            &ws,
            &main,
            &corrupt_tree,
            Some("fakevol@fakever"),
            &bad_img,
            16 * 1024 * 1024,
        )
        .expect_err("malformed base_tree with symlink ancestor must fail validate_structure");
        assert!(
            matches!(struct_err, KelsonError::InvalidArgument(ref s) if s.contains("corrupt tree")),
            "expected corrupt tree InvalidArgument, got {struct_err:?}"
        );

        let Ok(_) = locate_tool("mke2fs") else {
            return;
        };

        // 2. When `base_tree` has a `0o000` file `node_modules/pkg/locked` and the scratch archive
        //    replaces directory `node_modules/pkg` with a regular file (or symlink), descendant
        //    `mode_fixups` entries (`node_modules/pkg/locked`) MUST be pruned so
        //    `apply_ext4_mode_fixups` succeeds cleanly!
        let locked_hash = ws_store.cas().put_bytes(b"locked-data").unwrap();
        let state_locked_hash = ws_store.cas().put_bytes(b"keep-locked").unwrap();
        let mut base_tree = FileTree::default();
        base_tree.dirs.insert("node_modules".to_string());
        base_tree.dirs.insert("node_modules/pkg".to_string());
        base_tree.files.insert(
            "node_modules/pkg/locked".to_string(),
            kelson_fs::FileEntry {
                path: "node_modules/pkg/locked".to_string(),
                blob_hash: locked_hash,
                size: 11,
                mode: 0o000,
                executable: false,
                symlink_target: None,
                mtime_ms: 0,
            },
        );
        base_tree.files.insert(
            "src/keep_locked".to_string(),
            kelson_fs::FileEntry {
                path: "src/keep_locked".to_string(),
                blob_hash: state_locked_hash,
                size: 11,
                mode: 0o000,
                executable: false,
                symlink_target: None,
                mtime_ms: 0,
            },
        );

        // 2a. Replace `node_modules/pkg` directory with a scratch regular file.
        let scratch_file_wd = tmp.path().join("scratch_file_replace");
        fs::create_dir_all(scratch_file_wd.join("node_modules")).unwrap();
        fs::write(scratch_file_wd.join("node_modules/pkg"), b"now-a-file\n").unwrap();
        let snap_file =
            snapshot_dir_scratch_to_block(&ws_store, &ws, &main, None, None, &scratch_file_wd)
                .unwrap();
        let ref_file = match snap_file {
            ScratchSnapshotOutcome::Updated { manifest_ref, .. } => manifest_ref,
            other => panic!("expected Updated snapshot, got {other:?}"),
        };

        let out_file_img = tmp.path().join("replaced_with_file.ext4");
        synthesize_ext4_fixed_size_with_scratch(
            &ws_store,
            &ws,
            &main,
            &base_tree,
            Some(&ref_file),
            &out_file_img,
            32 * 1024 * 1024,
        )
        .expect(
            "replacing base_tree dir containing 0o000 file with scratch regular file must succeed",
        );

        let fs_file = Ext4::load_from_path(&out_file_img).unwrap();
        assert!(
            fs_file
                .symlink_metadata("/node_modules/pkg")
                .unwrap()
                .file_type()
                .is_regular_file()
        );
        assert_eq!(
            read_file_from_ext4(&out_file_img, "node_modules/pkg").unwrap(),
            b"now-a-file\n"
        );
        assert_eq!(
            u32::from(fs_file.symlink_metadata("/src/keep_locked").unwrap().mode()) & 0o777,
            0o000,
            "unrelated state 0o000 mode fixup must still be applied"
        );

        // 2b. Replace `node_modules/pkg` directory with a scratch symlink.
        let scratch_sym_wd = tmp.path().join("scratch_sym_replace");
        fs::create_dir_all(scratch_sym_wd.join("node_modules")).unwrap();
        fs::write(scratch_sym_wd.join("node_modules/target.txt"), b"symtarget").unwrap();
        std::os::unix::fs::symlink("target.txt", scratch_sym_wd.join("node_modules/pkg")).unwrap();
        let snap_sym =
            snapshot_dir_scratch_to_block(&ws_store, &ws, &main, None, None, &scratch_sym_wd)
                .unwrap();
        let ref_sym = match snap_sym {
            ScratchSnapshotOutcome::Updated { manifest_ref, .. } => manifest_ref,
            other => panic!("expected Updated symlink snapshot, got {other:?}"),
        };

        let out_sym_img = tmp.path().join("replaced_with_symlink.ext4");
        synthesize_ext4_fixed_size_with_scratch(
            &ws_store,
            &ws,
            &main,
            &base_tree,
            Some(&ref_sym),
            &out_sym_img,
            32 * 1024 * 1024,
        )
        .expect("replacing base_tree dir containing 0o000 file with scratch symlink must succeed");

        let fs_sym = Ext4::load_from_path(&out_sym_img).unwrap();
        assert!(
            fs_sym
                .symlink_metadata("/node_modules/pkg")
                .unwrap()
                .is_symlink()
        );
    }

    #[cfg(unix)]
    #[test]
    fn depth_65_cross_subtree_symlink_escapes_blocked_both_directions_dir_ext4_and_restore() {
        use std::os::unix::fs::symlink;

        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store);
        let ws = ws_store.create_workspace(None).unwrap().workspace_id;
        let depth65_prefix = vec!["a"; 65].join("/");
        let up65 = vec![".."; 65].join("/");
        let mke2fs = locate_tool("mke2fs").unwrap();

        let build_ext4 = |stage: &Path, img: &Path| {
            let out = Command::new(&mke2fs)
                .args([
                    "-t",
                    "ext4",
                    "-O",
                    SYNTH_FIXED_EXT4_FEATURES,
                    "-d",
                    &stage.to_string_lossy(),
                    "-b",
                    "4096",
                    "-F",
                    "--",
                    &img.to_string_lossy(),
                    "16384K",
                ])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "mke2fs failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };

        // --- Direction 1: ScratchBlock -> State at depth 65 ---
        {
            let tmp = tempfile::tempdir().unwrap();
            let wd = tmp.path().join("dir-s2st");
            fs::create_dir_all(wd.join(&depth65_prefix)).unwrap();
            fs::create_dir_all(wd.join("node_modules")).unwrap();
            symlink(&up65, wd.join(&depth65_prefix).join("up")).unwrap();
            symlink(
                format!("../{depth65_prefix}/up/../../../../etc/passwd"),
                wd.join("node_modules/escape"),
            )
            .unwrap();
            fs::write(wd.join("node_modules/ok.js"), b"ok\n").unwrap();
            symlink("ok.js", wd.join("node_modules/safe_link")).unwrap();

            // 1a. Commit-time dir snapshot strips `node_modules/escape` while preserving `safe_link`.
            let b_dir = BranchName::new("depth65-s2st-dir");
            let snap =
                snapshot_dir_scratch_to_block(&ws_store, &ws, &b_dir, None, None, &wd).unwrap();
            let manifest_ref = match snap {
                ScratchSnapshotOutcome::Updated { manifest_ref, .. } => manifest_ref,
                other => panic!("expected Updated, got {other:?}"),
            };
            let restore_dir = tmp.path().join("restore-s2st-dir");
            fs::create_dir_all(restore_dir.join(&depth65_prefix)).unwrap();
            symlink(&up65, restore_dir.join(&depth65_prefix).join("up")).unwrap();
            restore_scratch_from_block(&ws_store, &ws, &b_dir, Some(&manifest_ref), &restore_dir)
                .unwrap();
            assert!(
                fs::symlink_metadata(restore_dir.join("node_modules/escape")).is_err(),
                "depth-65 ScratchBlock -> State escape symlink must be stripped at dir commit"
            );
            assert!(
                fs::symlink_metadata(restore_dir.join("node_modules/safe_link")).is_ok(),
                "safe scratch symlink must be preserved"
            );

            // 1b. Commit-time ext4 snapshot strips `node_modules/escape` too.
            let img = tmp.path().join("s2st.ext4");
            build_ext4(&wd, &img);
            let b_ext4 = BranchName::new("depth65-s2st-ext4");
            let snap_ext4 =
                snapshot_ext4_scratch_to_block(&ws_store, &ws, &b_ext4, None, None, &img).unwrap();
            let ref_ext4 = match snap_ext4 {
                ScratchSnapshotOutcome::Updated { manifest_ref, .. } => manifest_ref,
                other => panic!("expected Updated ext4 snapshot, got {other:?}"),
            };
            let mut tx = ws_store
                .begin(&ws, &BranchName::main_branch(), Provenance::system())
                .unwrap();
            tx.write_symlink(&format!("{depth65_prefix}/up"), &up65)
                .unwrap();
            let base_tree = tx.working_tree().clone();
            let out_img = tmp.path().join("s2st-synth.ext4");
            synthesize_ext4_fixed_size_with_scratch(
                &ws_store,
                &ws,
                &b_ext4,
                &base_tree,
                Some(&ref_ext4),
                &out_img,
                16 * 1024 * 1024,
            )
            .unwrap();
            let fs_out = Ext4::load_from_path(&out_img).unwrap();
            assert!(
                fs_out.symlink_metadata("/node_modules/escape").is_err(),
                "depth-65 ScratchBlock -> State escape symlink must be stripped in ext4 snapshot"
            );
            assert!(fs_out.symlink_metadata("/node_modules/safe_link").is_ok());

            // 1c. Restore-time defense-in-depth: craft an unfiltered scratch archive containing
            //     `node_modules/escape` and verify BOTH `restore_scratch_from_block` AND
            //     `synthesize_ext4_fixed_size_with_scratch` REJECT it!
            let b_raw = BranchName::new("depth65-s2st-raw");
            let raw_entries = vec![
                ScratchEntry {
                    rel_path: "node_modules".to_string(),
                    kind: ScratchEntryKind::Dir,
                    mode: 0o755,
                    data: Vec::new(),
                },
                ScratchEntry {
                    rel_path: "node_modules/escape".to_string(),
                    kind: ScratchEntryKind::Symlink,
                    mode: 0o777,
                    data: format!("../{depth65_prefix}/up/../../../../etc/passwd").into_bytes(),
                },
            ];
            let raw_ref = match persist_scratch_entries_to_block(
                &ws_store,
                &ws,
                &b_raw,
                None,
                None,
                &raw_entries,
            )
            .unwrap()
            {
                ScratchSnapshotOutcome::Updated { manifest_ref, .. } => manifest_ref,
                other => panic!("expected Updated raw archive, got {other:?}"),
            };
            let err_dir = restore_scratch_from_block(
                &ws_store,
                &ws,
                &b_raw,
                Some(&raw_ref),
                &restore_dir,
            )
            .expect_err(
                "restore_scratch_from_block must reject depth-65 ScratchBlock -> State escape",
            );
            assert!(matches!(err_dir, KelsonError::InvalidArgument(_)));

            let bad_synth = tmp.path().join("s2st-bad-synth.ext4");
            let err_synth = synthesize_ext4_fixed_size_with_scratch(
                &ws_store,
                &ws,
                &b_raw,
                &base_tree,
                Some(&raw_ref),
                &bad_synth,
                16 * 1024 * 1024,
            )
            .expect_err("synthesize_ext4_fixed_size_with_scratch must reject depth-65 ScratchBlock -> State escape");
            assert!(matches!(err_synth, KelsonError::InvalidArgument(_)));
        }

        // --- Direction 2: State -> ScratchBlock at depth 65 ---
        {
            let tmp = tempfile::tempdir().unwrap();
            let wd = tmp.path().join("dir-st2s");
            fs::create_dir_all(wd.join(&depth65_prefix)).unwrap();
            fs::create_dir_all(wd.join("node_modules/b/b/b/b")).unwrap();
            let state_escape_target =
                format!("{up65}/node_modules/b/b/b/b/up/../../../../../etc/passwd");
            symlink(
                &state_escape_target,
                wd.join(&depth65_prefix).join("escape"),
            )
            .unwrap();
            symlink("../../../../..", wd.join("node_modules/b/b/b/b/up")).unwrap();
            fs::write(wd.join("node_modules/ok.js"), b"ok\n").unwrap();
            symlink("ok.js", wd.join("node_modules/safe_link")).unwrap();

            // 2a. Commit-time dir snapshot strips `node_modules/b/b/b/b/up`.
            let b_dir = BranchName::new("depth65-st2s-dir");
            let snap =
                snapshot_dir_scratch_to_block(&ws_store, &ws, &b_dir, None, None, &wd).unwrap();
            let manifest_ref = match snap {
                ScratchSnapshotOutcome::Updated { manifest_ref, .. } => manifest_ref,
                other => panic!("expected Updated, got {other:?}"),
            };
            let restore_dir = tmp.path().join("restore-st2s-dir");
            fs::create_dir_all(restore_dir.join(&depth65_prefix)).unwrap();
            symlink(
                &state_escape_target,
                restore_dir.join(&depth65_prefix).join("escape"),
            )
            .unwrap();
            restore_scratch_from_block(&ws_store, &ws, &b_dir, Some(&manifest_ref), &restore_dir)
                .unwrap();
            assert!(
                fs::symlink_metadata(restore_dir.join("node_modules/b/b/b/b/up")).is_err(),
                "depth-65 State -> ScratchBlock escape symlink must be stripped at dir commit"
            );
            assert!(fs::symlink_metadata(restore_dir.join("node_modules/safe_link")).is_ok());

            // 2b. Commit-time ext4 snapshot strips `node_modules/b/b/b/b/up`.
            let img = tmp.path().join("st2s.ext4");
            build_ext4(&wd, &img);
            let b_ext4 = BranchName::new("depth65-st2s-ext4");
            let snap_ext4 =
                snapshot_ext4_scratch_to_block(&ws_store, &ws, &b_ext4, None, None, &img).unwrap();
            let ref_ext4 = match snap_ext4 {
                ScratchSnapshotOutcome::Updated { manifest_ref, .. } => manifest_ref,
                other => panic!("expected Updated ext4 snapshot, got {other:?}"),
            };
            let mut tx = ws_store
                .begin(&ws, &BranchName::main_branch(), Provenance::system())
                .unwrap();
            tx.write_symlink(&format!("{depth65_prefix}/escape"), &state_escape_target)
                .unwrap();
            let base_tree = tx.working_tree().clone();
            let out_img = tmp.path().join("st2s-synth.ext4");
            synthesize_ext4_fixed_size_with_scratch(
                &ws_store,
                &ws,
                &b_ext4,
                &base_tree,
                Some(&ref_ext4),
                &out_img,
                16 * 1024 * 1024,
            )
            .unwrap();
            let fs_out = Ext4::load_from_path(&out_img).unwrap();
            assert!(
                fs_out.symlink_metadata("/node_modules/b/b/b/b/up").is_err(),
                "depth-65 State -> ScratchBlock escape symlink must be stripped in ext4 snapshot"
            );

            // 2c. Restore-time defense-in-depth rejects unfiltered archive containing `up`.
            let b_raw = BranchName::new("depth65-st2s-raw");
            let raw_entries = vec![
                ScratchEntry {
                    rel_path: "node_modules/b/b/b/b".to_string(),
                    kind: ScratchEntryKind::Dir,
                    mode: 0o755,
                    data: Vec::new(),
                },
                ScratchEntry {
                    rel_path: "node_modules/b/b/b/b/up".to_string(),
                    kind: ScratchEntryKind::Symlink,
                    mode: 0o777,
                    data: b"../../../../..".to_vec(),
                },
            ];
            let raw_ref = match persist_scratch_entries_to_block(
                &ws_store,
                &ws,
                &b_raw,
                None,
                None,
                &raw_entries,
            )
            .unwrap()
            {
                ScratchSnapshotOutcome::Updated { manifest_ref, .. } => manifest_ref,
                other => panic!("expected Updated raw archive, got {other:?}"),
            };
            let err_dir = restore_scratch_from_block(
                &ws_store,
                &ws,
                &b_raw,
                Some(&raw_ref),
                &restore_dir,
            )
            .expect_err(
                "restore_scratch_from_block must reject depth-65 State -> ScratchBlock escape",
            );
            assert!(matches!(err_dir, KelsonError::InvalidArgument(_)));

            let bad_synth = tmp.path().join("st2s-bad-synth.ext4");
            let err_synth = synthesize_ext4_fixed_size_with_scratch(
                &ws_store,
                &ws,
                &b_raw,
                &base_tree,
                Some(&raw_ref),
                &bad_synth,
                16 * 1024 * 1024,
            )
            .expect_err("synthesize_ext4_fixed_size_with_scratch must reject depth-65 State -> ScratchBlock escape");
            assert!(matches!(err_synth, KelsonError::InvalidArgument(_)));
        }
    }

    #[cfg(unix)]
    #[test]
    fn state_symlink_scanners_fail_closed_when_depth_entry_or_byte_caps_hit() {
        use std::os::unix::fs::symlink;

        let policy = SubtreePolicy::default();
        let tmp = tempfile::tempdir().unwrap();
        let wd = tmp.path().join("caps-wd");
        let deep129 = wd.join(vec!["d"; 129].join("/"));
        fs::create_dir_all(&deep129).unwrap();
        fs::create_dir_all(wd.join("node_modules")).unwrap();
        symlink("target.txt", wd.join("node_modules/link")).unwrap();
        symlink("leaf.txt", deep129.join("deep_sym")).unwrap();

        // 1. Disk scanner (`collect_non_scratch_symlinks_on_disk` and `snapshot_dir_scratch_to_block`)
        //    MUST fail closed (Err) on depth > 128, entry cap, and byte cap.
        let err_depth = collect_non_scratch_symlinks_on_disk(&wd, &policy)
            .expect_err("depth 129 on disk must fail closed");
        assert!(
            matches!(err_depth, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_DEPTH")),
            "expected MAX_SCRATCH_SCAN_DEPTH error, got {err_depth:?}"
        );

        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store);
        let ws = ws_store.create_workspace(None).unwrap().workspace_id;
        let main = BranchName::main_branch();
        let err_snap_dir = snapshot_dir_scratch_to_block_graceful(
            &ws_store, &ws, &main, None, None, &wd,
        )
        .expect_err(
            "snapshot_dir_scratch_to_block_graceful must propagate depth-cap security error",
        );
        assert!(matches!(err_snap_dir, KelsonError::InvalidArgument(_)));

        let small_wd = tmp.path().join("small-caps");
        fs::create_dir_all(small_wd.join("src")).unwrap();
        symlink("a.txt", small_wd.join("src/s1")).unwrap();
        symlink("b.txt", small_wd.join("src/s2")).unwrap();
        let err_entries =
            collect_non_scratch_symlinks_on_disk_with_limits(&small_wd, &policy, 128, 1, 1024)
                .expect_err("entry cap exceeded must fail closed");
        assert!(
            matches!(err_entries, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_ENTRIES")),
            "expected MAX_SCRATCH_SCAN_ENTRIES error, got {err_entries:?}"
        );
        let err_bytes =
            collect_non_scratch_symlinks_on_disk_with_limits(&small_wd, &policy, 128, 1000, 4)
                .expect_err("state symlink byte cap exceeded must fail closed");
        assert!(
            matches!(err_bytes, KelsonError::InvalidArgument(ref m) if m.contains("MAX_STATE_SYMLINK_BYTES")),
            "expected MAX_STATE_SYMLINK_BYTES error, got {err_bytes:?}"
        );

        // 2. Ext4 scanner (`scan_ext4_for_scratch` / `snapshot_ext4_scratch_to_block_graceful`)
        //    MUST fail closed (Err) on depth > 128 instead of silently truncating.
        let img = tmp.path().join("deep129.ext4");
        let mke2fs = locate_tool("mke2fs").unwrap();
        let out = Command::new(&mke2fs)
            .args([
                "-t",
                "ext4",
                "-O",
                SYNTH_FIXED_EXT4_FEATURES,
                "-d",
                &wd.to_string_lossy(),
                "-b",
                "4096",
                "-F",
                "--",
                &img.to_string_lossy(),
                "16384K",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "mke2fs failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err_ext4 =
            snapshot_ext4_scratch_to_block_graceful(&ws_store, &ws, &main, None, None, &img)
                .expect_err("depth 129 in ext4 must fail closed");
        assert!(
            matches!(err_ext4, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_DEPTH")),
            "expected MAX_SCRATCH_SCAN_DEPTH error from ext4 scan, got {err_ext4:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn collect_dir_scratch_entries_enforces_workspace_relative_depth_128_cap() {
        let policy = SubtreePolicy::default();
        let tmp = tempfile::tempdir().unwrap();

        // 1. Depth 128 relative to workspace root (`node_modules` [1] + 127 subdirs [128])
        //    MUST succeed.
        let wd_ok = tmp.path().join("depth128-ok");
        let mut dir_ok = wd_ok.join("node_modules");
        for i in 0..127 {
            dir_ok = dir_ok.join(format!("d{i}"));
        }
        fs::create_dir_all(&dir_ok).unwrap();
        fs::write(dir_ok.join("leaf.txt"), b"ok").unwrap();
        let entries_ok =
            collect_dir_scratch_entries_with_limit(&wd_ok, &policy, MAX_SCRATCH_ARCHIVE_BYTES)
                .expect("workspace-relative depth 128 inside node_modules must succeed");
        assert!(
            entries_ok
                .iter()
                .any(|e| e.rel_path.ends_with("/d126/leaf.txt"))
        );

        // 2. Depth 129 relative to workspace root (`node_modules` [1] + 128 subdirs [129])
        //    MUST fail closed (non-overflow InvalidArgument) instead of resetting depth to 0!
        let wd_deep = tmp.path().join("depth129-fail");
        let mut dir_deep = wd_deep.join("node_modules");
        for i in 0..128 {
            dir_deep = dir_deep.join(format!("d{i}"));
        }
        fs::create_dir_all(&dir_deep).unwrap();
        fs::write(dir_deep.join("file.txt"), b"too-deep").unwrap();

        let err_depth =
            collect_dir_scratch_entries_with_limit(&wd_deep, &policy, MAX_SCRATCH_ARCHIVE_BYTES)
                .expect_err("workspace-relative depth 129 inside node_modules must fail closed");
        assert!(
            matches!(err_depth, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_DEPTH")),
            "expected MAX_SCRATCH_SCAN_DEPTH InvalidArgument, got {err_depth:?}"
        );
        assert!(
            !is_scratch_overflow_error(&err_depth),
            "depth cap violation must fail closed and NOT be downgraded as SkippedOverflow"
        );

        // Graceful snapshot wrapper must propagate the depth cap error (never swallow as overflow).
        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store);
        let ws = ws_store.create_workspace(None).unwrap().workspace_id;
        let main = BranchName::main_branch();
        let err_graceful =
            snapshot_dir_scratch_to_block_graceful(&ws_store, &ws, &main, None, None, &wd_deep)
                .expect_err(
                    "snapshot_dir_scratch_to_block_graceful must propagate depth-129 error",
                );
        assert!(
            matches!(err_graceful, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_DEPTH")),
            "expected MAX_SCRATCH_SCAN_DEPTH error, got {err_graceful:?}"
        );

        // 3. Nested scratch root `apps/web/node_modules` starts at depth 3, so +126 subdirs = 129
        //    MUST also fail closed.
        let wd_nested = tmp.path().join("nested-depth129-fail");
        let mut dir_nested = wd_nested.join("apps/web/node_modules");
        for i in 0..126 {
            dir_nested = dir_nested.join(format!("n{i}"));
        }
        fs::create_dir_all(&dir_nested).unwrap();
        fs::write(dir_nested.join("file.txt"), b"too-deep-nested").unwrap();
        let err_nested =
            collect_dir_scratch_entries_with_limit(&wd_nested, &policy, MAX_SCRATCH_ARCHIVE_BYTES)
                .expect_err("apps/web/node_modules + 126 subdirs (depth 129) must fail closed");
        assert!(
            matches!(err_nested, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_DEPTH")),
            "expected MAX_SCRATCH_SCAN_DEPTH error for nested scratch root, got {err_nested:?}"
        );
        assert!(!is_scratch_overflow_error(&err_nested));
    }

    #[cfg(unix)]
    #[test]
    fn collect_dir_scratch_entries_enforces_shared_entry_cap_including_skipped_entries() {
        use std::os::unix::fs::symlink;

        let policy = SubtreePolicy::default();
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("host.txt"), b"host").unwrap();

        // 1. Skipped entries (external symlinks + FIFOs) charge 0 archive bytes but MUST still
        //    count against `MAX_SCRATCH_SCAN_ENTRIES` prior to `fstatat`.
        let wd_skipped = tmp.path().join("skipped-entries");
        let nm = wd_skipped.join("node_modules");
        fs::create_dir_all(&nm).unwrap();
        for i in 0..4 {
            symlink(outside.path().join("host.txt"), nm.join(format!("ext_{i}"))).unwrap();
        }
        let fifo_path = nm.join("trap.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        // Total entries = 1 (`node_modules` root) + 5 children = 6.
        // Cap of 5 must fail closed; cap of 6 must succeed (returning only the root dir).
        let err_cap = collect_dir_scratch_entries_with_limits(
            &wd_skipped,
            &policy,
            MAX_SCRATCH_ARCHIVE_BYTES,
            5,
        )
        .expect_err("skipped external symlinks and FIFOs must not bypass entry budget");
        assert!(
            matches!(err_cap, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_ENTRIES")),
            "expected MAX_SCRATCH_SCAN_ENTRIES InvalidArgument, got {err_cap:?}"
        );
        assert!(
            !is_scratch_overflow_error(&err_cap),
            "entry cap violation must fail closed and NOT be downgraded as SkippedOverflow"
        );
        let ok_exact = collect_dir_scratch_entries_with_limits(
            &wd_skipped,
            &policy,
            MAX_SCRATCH_ARCHIVE_BYTES,
            6,
        )
        .expect("exact entry cap of 6 should succeed");
        assert_eq!(ok_exact.len(), 1);
        assert_eq!(ok_exact[0].rel_path, "node_modules");

        // 2. Entry budget MUST be shared across multiple scratch roots (`node_modules` + `target`).
        let wd_multi = tmp.path().join("multi-root-entries");
        fs::create_dir_all(wd_multi.join("node_modules")).unwrap();
        fs::create_dir_all(wd_multi.join("target")).unwrap();
        fs::write(wd_multi.join("node_modules/a"), b"").unwrap();
        fs::write(wd_multi.join("node_modules/b"), b"").unwrap();
        fs::write(wd_multi.join("target/c"), b"").unwrap();
        fs::write(wd_multi.join("target/d"), b"").unwrap();
        // Total = 2 roots + 4 empty files = 6 entries.
        let err_shared = collect_dir_scratch_entries_with_limits(
            &wd_multi,
            &policy,
            MAX_SCRATCH_ARCHIVE_BYTES,
            5,
        )
        .expect_err("shared entry budget across multiple scratch roots must fail closed");
        assert!(
            matches!(err_shared, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_ENTRIES")),
            "expected MAX_SCRATCH_SCAN_ENTRIES across roots, got {err_shared:?}"
        );
        assert!(!is_scratch_overflow_error(&err_shared));
        let ok_shared = collect_dir_scratch_entries_with_limits(
            &wd_multi,
            &policy,
            MAX_SCRATCH_ARCHIVE_BYTES,
            6,
        )
        .expect("exact shared budget of 6 across two roots should succeed");
        assert_eq!(ok_shared.len(), 6);
    }

    #[cfg(unix)]
    #[test]
    fn collect_dir_scratch_entries_bounds_non_scratch_discovery_discovers_depth_40_and_fails_closed_at_depth_129()
     {
        let policy = SubtreePolicy::default();
        let tmp = tempfile::tempdir().unwrap();

        // 1. Non-scratch entry flood + tiny `node_modules` MUST fail closed on `max_entries`
        //    during discovery rather than scanning all non-scratch entries unboundedly.
        let wd_flood = tmp.path().join("non-scratch-flood");
        fs::create_dir_all(wd_flood.join("node_modules")).unwrap();
        fs::write(wd_flood.join("node_modules/tiny.js"), b"1").unwrap();
        for i in 0..40 {
            fs::write(wd_flood.join(format!("src_{i:02}.txt")), b"x").unwrap();
        }
        let err_flood = collect_dir_scratch_entries_with_limits(
            &wd_flood,
            &policy,
            MAX_SCRATCH_ARCHIVE_BYTES,
            10,
        )
        .expect_err("non-scratch files exceeding max_entries must fail closed");
        assert!(
            matches!(err_flood, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_ENTRIES")),
            "expected MAX_SCRATCH_SCAN_ENTRIES error, got {err_flood:?}"
        );
        assert!(
            !is_scratch_overflow_error(&err_flood),
            "discovery entry cap violation must fail closed, not downgrade as SkippedOverflow"
        );

        // 2. Valid scratch root at depth 40 (> old depth-32 silent truncation) MUST be discovered
        //    and collected cleanly.
        let wd_d40 = tmp.path().join("depth40-scratch");
        let p39 = (0..39)
            .map(|i| format!("d{i}"))
            .collect::<Vec<_>>()
            .join("/");
        let nm40 = wd_d40.join(&p39).join("node_modules");
        fs::create_dir_all(&nm40).unwrap();
        fs::write(nm40.join("deep.js"), b"module.exports = 40;\n").unwrap();
        let entries40 =
            collect_dir_scratch_entries_with_limit(&wd_d40, &policy, MAX_SCRATCH_ARCHIVE_BYTES)
                .expect("depth-40 scratch root must be discovered and collected");
        let expected_dir = format!("{p39}/node_modules");
        let expected_file = format!("{p39}/node_modules/deep.js");
        assert!(
            entries40.iter().any(|e| e.rel_path == expected_dir),
            "missing depth-40 scratch root dir {expected_dir}"
        );
        assert!(
            entries40.iter().any(|e| e.rel_path == expected_file),
            "missing depth-40 scratch file {expected_file}"
        );

        // 3. Depth > 128 MUST fail closed (non-overflow InvalidArgument) for both non-scratch and
        //    scratch paths during discovery.
        let wd_d129_ns = tmp.path().join("depth129-non-scratch");
        fs::create_dir_all(wd_d129_ns.join(vec!["a"; 129].join("/"))).unwrap();
        let err_d129_ns =
            collect_dir_scratch_entries_with_limit(&wd_d129_ns, &policy, MAX_SCRATCH_ARCHIVE_BYTES)
                .expect_err("depth-129 non-scratch dir must fail closed");
        assert!(
            matches!(err_d129_ns, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_DEPTH")),
            "expected MAX_SCRATCH_SCAN_DEPTH error, got {err_d129_ns:?}"
        );
        assert!(!is_scratch_overflow_error(&err_d129_ns));

        let wd_d129_sc = tmp.path().join("depth129-scratch-root");
        fs::create_dir_all(
            wd_d129_sc
                .join(vec!["a"; 128].join("/"))
                .join("node_modules"),
        )
        .unwrap();
        let err_d129_sc =
            collect_dir_scratch_entries_with_limit(&wd_d129_sc, &policy, MAX_SCRATCH_ARCHIVE_BYTES)
                .expect_err("depth-129 scratch root must fail closed");
        assert!(
            matches!(err_d129_sc, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_DEPTH")),
            "expected MAX_SCRATCH_SCAN_DEPTH error, got {err_d129_sc:?}"
        );
        assert!(!is_scratch_overflow_error(&err_d129_sc));
    }

    #[cfg(unix)]
    #[test]
    fn non_canonical_whitespace_backslash_and_non_utf8_paths_fail_closed_on_disk_and_ext4() {
        use std::ffi::OsStr;
        use std::os::unix::fs::symlink;

        let policy = SubtreePolicy::default();
        let tmp = tempfile::tempdir().unwrap();

        // 1. `collect_dir_scratch_entries_with_limits` must fail closed on trailing-whitespace
        //    symlink chains, Unix backslash dirs, leading-whitespace dirs, and non-UTF-8 files.
        let wd_ws = tmp.path().join("wd_ws");
        fs::create_dir_all(wd_ws.join("node_modules")).unwrap();
        symlink("..", wd_ws.join("node_modules/up ")).unwrap();
        symlink("up /../outside", wd_ws.join("node_modules/escape")).unwrap();
        let err_disk_ws = collect_dir_scratch_entries_with_limits(
            &wd_ws,
            &policy,
            MAX_SCRATCH_ARCHIVE_BYTES,
            MAX_SCRATCH_SCAN_ENTRIES,
        )
        .expect_err("collect_dir_scratch_entries_with_limits must reject trailing-space symlink");
        assert!(
            matches!(err_disk_ws, KelsonError::InvalidArgument(ref m) if m.contains("non-canonical")),
            "expected non-canonical InvalidArgument, got {err_disk_ws:?}"
        );
        assert!(!is_scratch_overflow_error(&err_disk_ws));

        let wd_bs = tmp.path().join("wd_bs");
        fs::create_dir_all(wd_bs.join(r"a\node_modules")).unwrap();
        let err_disk_bs = collect_dir_scratch_entries_with_limits(
            &wd_bs,
            &policy,
            MAX_SCRATCH_ARCHIVE_BYTES,
            MAX_SCRATCH_SCAN_ENTRIES,
        )
        .expect_err("collect_dir_scratch_entries_with_limits must reject Unix backslash dir");
        assert!(
            matches!(err_disk_bs, KelsonError::InvalidArgument(ref m) if m.contains("forbidden separator")),
            "expected forbidden separator InvalidArgument, got {err_disk_bs:?}"
        );
        assert!(!is_scratch_overflow_error(&err_disk_bs));

        let wd_lead = tmp.path().join("wd_lead");
        fs::create_dir_all(wd_lead.join(" apps/node_modules")).unwrap();
        let err_disk_lead = collect_dir_scratch_entries_with_limits(
            &wd_lead,
            &policy,
            MAX_SCRATCH_ARCHIVE_BYTES,
            MAX_SCRATCH_SCAN_ENTRIES,
        )
        .expect_err("collect_dir_scratch_entries_with_limits must reject leading-whitespace dir");
        assert!(
            matches!(err_disk_lead, KelsonError::InvalidArgument(ref m) if m.contains("non-canonical")),
            "expected non-canonical InvalidArgument, got {err_disk_lead:?}"
        );
        assert!(!is_scratch_overflow_error(&err_disk_lead));

        let wd_utf8 = tmp.path().join("wd_utf8");
        fs::create_dir_all(wd_utf8.join("node_modules")).unwrap();
        fs::write(
            wd_utf8
                .join("node_modules")
                .join(OsStr::from_bytes(b"bad\xfffile")),
            b"x",
        )
        .unwrap();
        let err_disk_utf8 = collect_dir_scratch_entries_with_limits(
            &wd_utf8,
            &policy,
            MAX_SCRATCH_ARCHIVE_BYTES,
            MAX_SCRATCH_SCAN_ENTRIES,
        )
        .expect_err("collect_dir_scratch_entries_with_limits must reject non-UTF-8 entry");
        assert!(
            matches!(err_disk_utf8, KelsonError::InvalidArgument(ref m) if m.contains("non-UTF-8")),
            "expected non-UTF-8 InvalidArgument, got {err_disk_utf8:?}"
        );
        assert!(!is_scratch_overflow_error(&err_disk_utf8));

        // 2. `collect_non_scratch_symlinks_on_disk_with_limits` must reject leading/trailing
        //    whitespace and Unix backslash non-scratch symlinks/dirs.
        let wd_ns_trail = tmp.path().join("wd_ns_trail");
        fs::create_dir_all(wd_ns_trail.join("sub")).unwrap();
        symlink("..", wd_ns_trail.join("sub/up ")).unwrap();
        let err_ns_trail = collect_non_scratch_symlinks_on_disk_with_limits(
            &wd_ns_trail,
            &policy,
            MAX_SCRATCH_SCAN_DEPTH,
            MAX_SCRATCH_SCAN_ENTRIES,
            MAX_STATE_SYMLINK_BYTES,
        )
        .expect_err("state symlink scan must reject trailing-whitespace symlink");
        assert!(
            matches!(err_ns_trail, KelsonError::InvalidArgument(ref m) if m.contains("non-canonical")),
            "expected non-canonical InvalidArgument, got {err_ns_trail:?}"
        );

        let wd_ns_lead = tmp.path().join("wd_ns_lead");
        fs::create_dir_all(wd_ns_lead.join(" sub")).unwrap();
        symlink("..", wd_ns_lead.join(" sub/up")).unwrap();
        let err_ns_lead = collect_non_scratch_symlinks_on_disk_with_limits(
            &wd_ns_lead,
            &policy,
            MAX_SCRATCH_SCAN_DEPTH,
            MAX_SCRATCH_SCAN_ENTRIES,
            MAX_STATE_SYMLINK_BYTES,
        )
        .expect_err("state symlink scan must reject leading-whitespace directory");
        assert!(
            matches!(err_ns_lead, KelsonError::InvalidArgument(ref m) if m.contains("non-canonical")),
            "expected non-canonical InvalidArgument, got {err_ns_lead:?}"
        );

        let wd_ns_bs = tmp.path().join("wd_ns_bs");
        fs::create_dir_all(&wd_ns_bs).unwrap();
        symlink("..", wd_ns_bs.join(r"bad\link")).unwrap();
        let err_ns_bs = collect_non_scratch_symlinks_on_disk_with_limits(
            &wd_ns_bs,
            &policy,
            MAX_SCRATCH_SCAN_DEPTH,
            MAX_SCRATCH_SCAN_ENTRIES,
            MAX_STATE_SYMLINK_BYTES,
        )
        .expect_err("state symlink scan must reject Unix backslash symlink");
        assert!(
            matches!(err_ns_bs, KelsonError::InvalidArgument(ref m) if m.contains("forbidden separator")),
            "expected forbidden separator InvalidArgument, got {err_ns_bs:?}"
        );

        // 3. `scan_ext4_for_scratch` must fail closed on trailing-whitespace symlink chains,
        //    non-scratch whitespace symlinks, and Unix backslash directories inside ext4 images.
        let mke2fs = locate_tool("mke2fs").unwrap();
        let build_ext4 = |src_dir: &Path, name: &str| {
            let img = tmp.path().join(name);
            let out = Command::new(&mke2fs)
                .args([
                    "-t",
                    "ext4",
                    "-O",
                    SYNTH_FIXED_EXT4_FEATURES,
                    "-d",
                    &src_dir.to_string_lossy(),
                    "-b",
                    "4096",
                    "-F",
                    "--",
                    &img.to_string_lossy(),
                    "16384K",
                ])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "mke2fs failed for {name}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            img
        };

        let img_ws = build_ext4(&wd_ws, "ws_chain.ext4");
        let err_ext4_ws = collect_ext4_scratch_entries_and_state_symlinks(&img_ws, &policy)
            .expect_err("scan_ext4_for_scratch must reject trailing-whitespace symlink chain");
        assert!(
            matches!(err_ext4_ws, KelsonError::InvalidArgument(ref m) if m.contains("non-canonical")),
            "expected non-canonical InvalidArgument from ext4, got {err_ext4_ws:?}"
        );
        assert!(!is_scratch_overflow_error(&err_ext4_ws));

        let img_ns_trail = build_ext4(&wd_ns_trail, "ns_trail.ext4");
        let err_ext4_ns = collect_ext4_scratch_entries_and_state_symlinks(&img_ns_trail, &policy)
            .expect_err("scan_ext4_for_scratch must reject non-scratch trailing-space symlink");
        assert!(
            matches!(err_ext4_ns, KelsonError::InvalidArgument(ref m) if m.contains("non-canonical")),
            "expected non-canonical InvalidArgument from ext4, got {err_ext4_ns:?}"
        );
        assert!(!is_scratch_overflow_error(&err_ext4_ns));

        let img_bs = build_ext4(&wd_bs, "backslash.ext4");
        let err_ext4_bs = collect_ext4_scratch_entries_and_state_symlinks(&img_bs, &policy)
            .expect_err("scan_ext4_for_scratch must reject Unix backslash dir");
        assert!(
            matches!(err_ext4_bs, KelsonError::InvalidArgument(ref m) if m.contains("forbidden separator")),
            "expected forbidden separator InvalidArgument from ext4, got {err_ext4_bs:?}"
        );
        assert!(!is_scratch_overflow_error(&err_ext4_bs));
    }

    #[cfg(unix)]
    #[test]
    fn nested_dirs_charge_entries_seen_inside_readdir_without_depth_amplification() {
        let policy = SubtreePolicy::default();
        let tmp = tempfile::tempdir().unwrap();

        // Build a 9-level nested chain `node_modules/a/.../a` where each directory has subdir `a`
        // plus 8 sibling files (9 entries per level; 81 entries total + 1 `node_modules` root).
        // With `max_entries = 10`, immediate charging inside `readdir` MUST fail on entry 11
        // (1 `node_modules` + 9 children at depth 1 + 1st child at depth 2) rather than reading
        // `9 + 8 + ... + 1 = 45` entries across depth levels.
        let wd_scratch = tmp.path().join("nested_scratch_amp");
        let mut cur = wd_scratch.join("node_modules");
        fs::create_dir_all(&cur).unwrap();
        for level in 0..9 {
            for sib in 0..8 {
                fs::write(cur.join(format!("z_sib_{level}_{sib}")), b"").unwrap();
            }
            cur = cur.join("a");
            fs::create_dir(&cur).unwrap();
        }

        let mut entries_seen = 0usize;
        let err_scratch = collect_dir_scratch_entries_with_limits_counted(
            &wd_scratch,
            &policy,
            MAX_SCRATCH_ARCHIVE_BYTES,
            10,
            &mut entries_seen,
        )
        .expect_err("nested scratch dirs exceeding max_entries across depth must fail closed");
        assert!(
            matches!(err_scratch, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_ENTRIES")),
            "expected MAX_SCRATCH_SCAN_ENTRIES error, got {err_scratch:?}"
        );
        assert!(!is_scratch_overflow_error(&err_scratch));
        assert_eq!(
            entries_seen, 11,
            "readdir must charge entries_seen immediately and stop on entry 11 (not amplify to 45)"
        );

        // Verify the same immediate fail-closed bound for `collect_non_scratch_symlinks_on_disk_with_limits`.
        let wd_state = tmp.path().join("nested_state_amp");
        let mut cur_state = wd_state.clone();
        fs::create_dir_all(&cur_state).unwrap();
        for level in 0..9 {
            for sib in 0..8 {
                fs::write(cur_state.join(format!("z_sib_{level}_{sib}")), b"").unwrap();
            }
            cur_state = cur_state.join("a");
            fs::create_dir(&cur_state).unwrap();
        }

        let mut state_entries_seen = 0usize;
        let err_state = collect_non_scratch_symlinks_on_disk_with_limits_counted(
            &wd_state,
            &policy,
            MAX_SCRATCH_SCAN_DEPTH,
            10,
            MAX_STATE_SYMLINK_BYTES,
            &mut state_entries_seen,
        )
        .expect_err("nested state dirs exceeding max_entries across depth must fail closed");
        assert!(
            matches!(err_state, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_ENTRIES")),
            "expected MAX_SCRATCH_SCAN_ENTRIES error, got {err_state:?}"
        );
        assert_eq!(
            state_entries_seen, 11,
            "state symlink readdir must charge entries_seen immediately and stop on entry 11"
        );
    }
}
