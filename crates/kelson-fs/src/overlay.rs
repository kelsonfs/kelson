use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use globset::{Glob, GlobSetBuilder};
use kelson_core::{CasStore, KelsonError, MAX_CAS_BLOB_BYTES, Result, VersionId};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};

use crate::ext4_chunk_reader::{
    ChunkReadProvider, SparseChunkMap, ValidatedExt4, ZeroVmEntry, ZeroVmExt4Volume,
    ZeroVmGrepMatch, ZeroVmKind, ZeroVmStat, read_file_from_ext4_instance, stat_in_ext4_instance,
};
use crate::ext4_fast_diff::{
    ChangeStatus, ChangedFile, InodePathCache, diff_chunk_volumes, files_differ_streaming,
};
use crate::merge::{MergeConflict, merge_three_way};
use crate::store::MAX_FILE_BYTES;
use crate::tree::{
    FileEntry, FileTree, normalize_dir_path_for_resolve, normalize_rel_path,
    normalize_rel_path_for_resolve,
};

const MAX_SYMLINK_HOPS: usize = 40;
const MAX_GREP_LINE_BYTES: usize = 4 * 1024;
const MAX_GREP_TOTAL_BYTES: usize = 4 * 1024 * 1024;
const BINARY_SNIFF_BYTES: usize = 8 * 1024;

/// A single upserted entry inside a [`PendingOverlay`] / [`OverlayDelta`].
///
/// File payloads are stored content-addressed in [`CasStore`] (zstd-compressed and capped
/// symmetrically at [`MAX_CAS_BLOB_BYTES`] = 64 MiB on both write and read); symlinks explicitly
/// permit absolute targets (e.g. `.venv/bin/python -> /usr/bin/python3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OverlayUpsert {
    File {
        blob_hash: VersionId,
        size: u64,
        mode: u32,
        mtime_ns: i64,
    },
    Dir {
        mode: u32,
    },
    Symlink {
        target: String,
    },
}

impl OverlayUpsert {
    pub fn kind(&self) -> ZeroVmKind {
        match self {
            Self::File { .. } => ZeroVmKind::File,
            Self::Dir { .. } => ZeroVmKind::Dir,
            Self::Symlink { .. } => ZeroVmKind::Symlink,
        }
    }

    pub fn to_stat(&self) -> ZeroVmStat {
        match self {
            Self::File {
                size,
                mode,
                mtime_ns,
                ..
            } => ZeroVmStat {
                kind: ZeroVmKind::File,
                size: *size,
                mode: *mode & 0o7777,
                mtime_ns: *mtime_ns,
                symlink_target: None,
            },
            Self::Dir { mode } => ZeroVmStat {
                kind: ZeroVmKind::Dir,
                size: 0,
                mode: *mode & 0o7777,
                mtime_ns: 0,
                symlink_target: None,
            },
            Self::Symlink { target } => ZeroVmStat {
                kind: ZeroVmKind::Symlink,
                size: target.len() as u64,
                mode: 0o777,
                mtime_ns: 0,
                symlink_target: Some(target.clone()),
            },
        }
    }
}

/// Alias highlighting its role in `TieredCommit` (`pending_overlay: Option<VersionId>`).
pub type PendingOverlay = OverlayDelta;

/// Compact, normalized Zero-VM write delta layered on top of an immutable sparse ext4 volume.
///
/// Provably isomorphic between [`UnifiedVolumeView`] (Zero-VM reads) and guest Linux kernel ext4
/// after `ApplyOverlay` (`rm -rf deleted_subtrees` followed by creating `upserts` parent-first):
/// - Lookup invariant for path `p`:
///   1. `upserts.get(p)` -> `Some(entry)` wins;
///   2. `deleted_subtrees` contains `p` or any ancestor of `p` -> `NotFound`;
///   3. Otherwise -> read from base `ChunkMapExt4Reader` (`ext4-view`).
/// - Mutation normalization:
///   - Deleting `d` prunes all `upserts` at/under `d` and inserts `d` into `deleted_subtrees`
///     (unless an ancestor of `d` is already in `deleted_subtrees`).
///   - Replacing `file <-> dir` records `p` in `deleted_subtrees` AND inserts the new kind in
///     `upserts`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayDelta {
    pub deleted_subtrees: BTreeSet<String>,
    pub upserts: BTreeMap<String, OverlayUpsert>,
}

fn ancestor_paths(norm: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut prefix = String::new();
    let parts: Vec<&str> = norm.split('/').collect();
    for part in &parts[..parts.len().saturating_sub(1)] {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(part);
        out.push(prefix.clone());
    }
    out
}

fn validate_overlay_symlink_target(target: &str) -> Result<()> {
    if target.is_empty() {
        return Err(KelsonError::InvalidArgument(
            "symlink target must not be empty".to_string(),
        ));
    }
    if target.contains('\0') {
        return Err(KelsonError::InvalidArgument(
            "symlink target must not contain NUL bytes".to_string(),
        ));
    }
    Ok(())
}

fn is_descendant_of(path: &str, ancestor: &str) -> bool {
    path.strip_prefix(ancestor)
        .is_some_and(|rest| rest.starts_with('/'))
}

impl OverlayDelta {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.deleted_subtrees.is_empty() && self.upserts.is_empty()
    }

    /// Returns `true` if `norm_path` itself or any strict ancestor is in `deleted_subtrees`.
    pub fn is_deleted(&self, norm_path: &str) -> bool {
        if self.deleted_subtrees.contains(norm_path) {
            return true;
        }
        self.has_deleted_ancestor(norm_path)
    }

    /// Returns `true` if any strict ancestor of `norm_path` is in `deleted_subtrees`.
    pub fn has_deleted_ancestor(&self, norm_path: &str) -> bool {
        for anc in ancestor_paths(norm_path) {
            if self.deleted_subtrees.contains(&anc) {
                return true;
            }
        }
        false
    }

    /// Returns `true` if any strict ancestor of `norm_path` is a non-directory (`File` or `Symlink`)
    /// in `upserts`.
    fn has_non_dir_upsert_ancestor(&self, norm_path: &str) -> Option<String> {
        for anc in ancestor_paths(norm_path) {
            if let Some(u) = self.upserts.get(&anc)
                && u.kind() != ZeroVmKind::Dir
            {
                return Some(anc);
            }
        }
        None
    }

    /// Returns `true` if `upserts` contains any strict descendant of `norm_path`.
    fn has_upsert_children(&self, norm_path: &str) -> bool {
        let prefix = format!("{norm_path}/");
        self.upserts
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(&prefix))
    }

    /// Removes `norm_path` and all strict descendants of `norm_path` from `upserts`.
    fn prune_upserts_under(&mut self, norm_path: &str) {
        self.upserts.remove(norm_path);
        let prefix = format!("{norm_path}/");
        let to_remove: Vec<String> = self
            .upserts
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .map(|(k, _)| k.clone())
            .collect();
        for k in to_remove {
            self.upserts.remove(&k);
        }
    }

    /// Inserts `norm_path` into `deleted_subtrees`, pruning any redundant child deletions and
    /// skipping insertion if an ancestor is already deleted.
    fn mark_deleted_normalized(&mut self, norm_path: &str) {
        if self.has_deleted_ancestor(norm_path) {
            return;
        }
        let prefix = format!("{norm_path}/");
        let child_dels: Vec<String> = self
            .deleted_subtrees
            .range(prefix.clone()..)
            .take_while(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        for k in child_dels {
            self.deleted_subtrees.remove(&k);
        }
        self.deleted_subtrees.insert(norm_path.to_string());
    }

    /// Ensures parent directories of `norm_path` are valid: rejects non-directory upsert ancestors
    /// and materializes explicit `Dir` upserts for any ancestor covered by `deleted_subtrees` so
    /// guest `ApplyOverlay` creates parent directories cleanly after `rm -rf`.
    fn prepare_parents_for_upsert(&mut self, norm_path: &str) -> Result<()> {
        if let Some(anc) = self.has_non_dir_upsert_ancestor(norm_path) {
            return Err(KelsonError::InvalidArgument(format!(
                "cannot upsert {norm_path}: ancestor {anc} is not a directory in overlay"
            )));
        }
        for anc in ancestor_paths(norm_path) {
            if self.is_deleted(&anc) && !self.upserts.contains_key(&anc) {
                self.upserts.insert(anc, OverlayUpsert::Dir { mode: 0o755 });
            }
        }
        Ok(())
    }

    /// Deletes a file, symlink, or entire directory subtree `path`.
    ///
    /// Prunes all child upserts under `path` and records `path` in `deleted_subtrees` (unless an
    /// ancestor is already deleted).
    pub fn delete(&mut self, path: &str) -> Result<()> {
        let norm = normalize_rel_path(path)?;
        self.prune_upserts_under(&norm);
        self.mark_deleted_normalized(&norm);
        Ok(())
    }

    /// Upserts a regular file entry at `path`.
    ///
    /// If `path` was previously a directory in `upserts` or had child upserts, automatically
    /// normalizes as a `dir -> file` replacement (pruning children and marking `path` in
    /// `deleted_subtrees`).
    pub fn upsert_file(
        &mut self,
        path: &str,
        blob_hash: VersionId,
        size: u64,
        mode: u32,
        mtime_ns: i64,
    ) -> Result<()> {
        let norm = normalize_rel_path(path)?;
        self.prepare_parents_for_upsert(&norm)?;
        let was_dir = self
            .upserts
            .get(&norm)
            .is_some_and(|u| u.kind() == ZeroVmKind::Dir)
            || self.has_upsert_children(&norm);
        if was_dir {
            self.prune_upserts_under(&norm);
            self.mark_deleted_normalized(&norm);
        }
        self.upserts.insert(
            norm,
            OverlayUpsert::File {
                blob_hash,
                size,
                mode: mode & 0o7777,
                mtime_ns,
            },
        );
        Ok(())
    }

    /// Explicitly replaces an existing path (such as a base ext4 directory) with a regular file,
    /// recording `path` in `deleted_subtrees` AND inserting the file in `upserts`.
    pub fn replace_with_file(
        &mut self,
        path: &str,
        blob_hash: VersionId,
        size: u64,
        mode: u32,
        mtime_ns: i64,
    ) -> Result<()> {
        let norm = normalize_rel_path(path)?;
        self.prepare_parents_for_upsert(&norm)?;
        self.prune_upserts_under(&norm);
        self.mark_deleted_normalized(&norm);
        self.upserts.insert(
            norm,
            OverlayUpsert::File {
                blob_hash,
                size,
                mode: mode & 0o7777,
                mtime_ns,
            },
        );
        Ok(())
    }

    /// Upserts a directory entry at `path`.
    ///
    /// If `path` was previously a file or symlink in `upserts`, automatically normalizes as a
    /// `file -> dir` replacement (marking `path` in `deleted_subtrees` and inserting `Dir`).
    pub fn upsert_dir(&mut self, path: &str, mode: u32) -> Result<()> {
        let norm = normalize_rel_path(path)?;
        self.prepare_parents_for_upsert(&norm)?;
        if let Some(prev) = self.upserts.get(&norm)
            && prev.kind() != ZeroVmKind::Dir
        {
            self.mark_deleted_normalized(&norm);
        }
        self.upserts.insert(
            norm,
            OverlayUpsert::Dir {
                mode: mode & 0o7777,
            },
        );
        Ok(())
    }

    /// Explicitly replaces an existing path (such as a base ext4 file/symlink) with a directory,
    /// recording `path` in `deleted_subtrees` AND inserting `Dir` in `upserts`.
    pub fn replace_with_dir(&mut self, path: &str, mode: u32) -> Result<()> {
        let norm = normalize_rel_path(path)?;
        self.prepare_parents_for_upsert(&norm)?;
        self.prune_upserts_under(&norm);
        self.mark_deleted_normalized(&norm);
        self.upserts.insert(
            norm,
            OverlayUpsert::Dir {
                mode: mode & 0o7777,
            },
        );
        Ok(())
    }

    /// Upserts a symlink at `path` pointing to `target` (absolute targets such as
    /// `/usr/bin/python3` are permitted).
    pub fn upsert_symlink(&mut self, path: &str, target: impl Into<String>) -> Result<()> {
        let norm = normalize_rel_path(path)?;
        let target = target.into();
        validate_overlay_symlink_target(&target)?;
        self.prepare_parents_for_upsert(&norm)?;
        let was_dir = self
            .upserts
            .get(&norm)
            .is_some_and(|u| u.kind() == ZeroVmKind::Dir)
            || self.has_upsert_children(&norm);
        if was_dir {
            self.prune_upserts_under(&norm);
            self.mark_deleted_normalized(&norm);
        }
        self.upserts.insert(norm, OverlayUpsert::Symlink { target });
        Ok(())
    }

    /// Explicitly replaces an existing path (such as a base ext4 directory) with a symlink,
    /// recording `path` in `deleted_subtrees` AND inserting `Symlink` in `upserts`.
    pub fn replace_with_symlink(&mut self, path: &str, target: impl Into<String>) -> Result<()> {
        let norm = normalize_rel_path(path)?;
        let target = target.into();
        validate_overlay_symlink_target(&target)?;
        self.prepare_parents_for_upsert(&norm)?;
        self.prune_upserts_under(&norm);
        self.mark_deleted_normalized(&norm);
        self.upserts.insert(norm, OverlayUpsert::Symlink { target });
        Ok(())
    }

    /// Composes another normalized [`OverlayDelta`] (`next`) sequentially on top of `self`.
    pub fn compose(&mut self, next: &OverlayDelta) -> Result<()> {
        for del in &next.deleted_subtrees {
            self.delete(del)?;
        }
        // Apply directories before files/symlinks so parent directories are always created first.
        for (path, upsert) in &next.upserts {
            if let OverlayUpsert::Dir { mode } = upsert {
                self.upsert_dir(path, *mode)?;
            }
        }
        for (path, upsert) in &next.upserts {
            match upsert {
                OverlayUpsert::File {
                    blob_hash,
                    size,
                    mode,
                    mtime_ns,
                } => self.upsert_file(path, blob_hash.clone(), *size, *mode, *mtime_ns)?,
                OverlayUpsert::Symlink { target } => self.upsert_symlink(path, target.clone())?,
                OverlayUpsert::Dir { .. } => {}
            }
        }
        Ok(())
    }
}

/// Zero-VM unified read/write view layering a [`PendingOverlay`] ([`OverlayDelta`]) directly on
/// top of an immutable sparse ext4 volume ([`ZeroVmExt4Volume`]).
///
/// Matches guest Linux kernel ext4 state after `ApplyOverlay` with exact isomorphism.
#[derive(Clone)]
pub struct UnifiedVolumeView {
    base: ZeroVmExt4Volume,
    overlay: OverlayDelta,
    cas: Option<CasStore>,
}

impl UnifiedVolumeView {
    pub fn new(base: ZeroVmExt4Volume, overlay: OverlayDelta, cas: Option<CasStore>) -> Self {
        Self { base, overlay, cas }
    }

    pub fn base(&self) -> &ZeroVmExt4Volume {
        &self.base
    }

    pub fn overlay(&self) -> &OverlayDelta {
        &self.overlay
    }

    pub fn overlay_mut(&mut self) -> &mut OverlayDelta {
        &mut self.overlay
    }

    pub fn into_overlay(self) -> OverlayDelta {
        self.overlay
    }

    pub fn cas(&self) -> Option<&CasStore> {
        self.cas.as_ref()
    }

    /// Writes a regular file into the overlay (persisting bytes to `CasStore`, capped symmetrically
    /// at [`MAX_CAS_BLOB_BYTES`] = 64 MiB), automatically normalizing `dir -> file` replacement
    /// against the base ext4 volume.
    pub fn write_file(
        &mut self,
        path: &str,
        bytes: &[u8],
        mode: u32,
        mtime_ns: i64,
    ) -> Result<VersionId> {
        let cas = self.cas.as_ref().ok_or_else(|| {
            KelsonError::InvalidArgument(
                "UnifiedVolumeView requires CasStore to write overlay file bytes".to_string(),
            )
        })?;
        let norm = normalize_rel_path(path)?;
        if bytes.len() > MAX_CAS_BLOB_BYTES {
            return Err(KelsonError::InvalidArgument(format!(
                "overlay file {norm} size {} exceeds maximum CAS blob size ({MAX_CAS_BLOB_BYTES} bytes)",
                bytes.len()
            )));
        }
        self.ensure_ancestors_are_dirs(&norm)?;
        let replacing_base_dir = self.base_entry_is_kind(&norm, ZeroVmKind::Dir)?;
        let blob_hash = cas.put_bytes(bytes)?;
        if replacing_base_dir {
            self.overlay.replace_with_file(
                &norm,
                blob_hash.clone(),
                bytes.len() as u64,
                mode,
                mtime_ns,
            )?;
        } else {
            self.overlay.upsert_file(
                &norm,
                blob_hash.clone(),
                bytes.len() as u64,
                mode,
                mtime_ns,
            )?;
        }
        Ok(blob_hash)
    }

    /// Creates a directory in the overlay, automatically normalizing `file/symlink -> dir`
    /// replacement against the base ext4 volume.
    pub fn mkdir(&mut self, path: &str, mode: u32) -> Result<()> {
        let norm = normalize_rel_path(path)?;
        self.ensure_ancestors_are_dirs(&norm)?;
        let replacing_base_non_dir = self.base_entry_is_non_dir(&norm)?;
        if replacing_base_non_dir {
            self.overlay.replace_with_dir(&norm, mode)
        } else {
            self.overlay.upsert_dir(&norm, mode)
        }
    }

    /// Writes a symlink into the overlay (absolute targets allowed), automatically normalizing
    /// `dir -> symlink` replacement against the base ext4 volume.
    pub fn write_symlink(&mut self, path: &str, target: impl Into<String>) -> Result<()> {
        let norm = normalize_rel_path(path)?;
        self.ensure_ancestors_are_dirs(&norm)?;
        let replacing_base_dir = self.base_entry_is_kind(&norm, ZeroVmKind::Dir)?;
        if replacing_base_dir {
            self.overlay.replace_with_symlink(&norm, target)
        } else {
            self.overlay.upsert_symlink(&norm, target)
        }
    }

    /// Deletes a file, symlink, or directory subtree in the overlay.
    pub fn remove(&mut self, path: &str) -> Result<()> {
        self.overlay.delete(path)
    }

    fn ensure_ancestors_are_dirs(&self, norm: &str) -> Result<()> {
        for anc in ancestor_paths(norm) {
            match self.stat(&anc) {
                Ok(st) if st.kind == ZeroVmKind::Dir => {}
                Ok(_) => {
                    return Err(KelsonError::InvalidArgument(format!(
                        "cannot create {norm}: ancestor {anc} is not a directory"
                    )));
                }
                Err(KelsonError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn base_entry_is_kind(&self, norm: &str, kind: ZeroVmKind) -> Result<bool> {
        if self.overlay.is_deleted(norm) {
            return Ok(false);
        }
        let base_fs = self.base.open_validated_ext4()?;
        // Verify strict ancestors are real non-deleted base dirs so ext4-view never follows a base symlink.
        if let Some((parent, _)) = norm.rsplit_once('/') {
            let parent_res = match self.resolve_unified_path(&base_fs, parent, false) {
                Ok(r) => r,
                Err(KelsonError::NotFound(_)) => return Ok(false),
                Err(e) => return Err(e),
            };
            if !parent_res.in_base || parent_res.path != parent {
                return Ok(false);
            }
        }
        match stat_in_ext4_instance(&base_fs, norm) {
            Ok(st) => Ok(st.kind == kind),
            Err(KelsonError::NotFound(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn base_entry_is_non_dir(&self, norm: &str) -> Result<bool> {
        if self.overlay.is_deleted(norm) {
            return Ok(false);
        }
        let base_fs = self.base.open_validated_ext4()?;
        if let Some((parent, _)) = norm.rsplit_once('/') {
            let parent_res = match self.resolve_unified_path(&base_fs, parent, false) {
                Ok(r) => r,
                Err(KelsonError::NotFound(_)) => return Ok(false),
                Err(e) => return Err(e),
            };
            if !parent_res.in_base || parent_res.path != parent {
                return Ok(false);
            }
        }
        match stat_in_ext4_instance(&base_fs, norm) {
            Ok(st) => Ok(st.kind != ZeroVmKind::Dir),
            Err(KelsonError::NotFound(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Resolves `norm` component-by-component across the unified view (overlay-first, base
    /// `symlink_metadata` only on verified real non-symlink base directories), following
    /// intermediate symlinks (and optionally the final symlink) in the unified view up to
    /// `MAX_SYMLINK_HOPS` with guest `/workspace` root semantics.
    fn resolve_unified_path<'a>(
        &'a self,
        base_fs: &ValidatedExt4,
        norm: &str,
        follow_final: bool,
    ) -> Result<ResolvedUnified<'a>> {
        if norm.is_empty() {
            let root_st = stat_in_ext4_instance(base_fs, "")?;
            return Ok(ResolvedUnified {
                path: String::new(),
                stat: root_st.clone(),
                source: UnifiedSource::Base(root_st),
                in_base: true,
            });
        }

        let trimmed_norm = norm.trim();
        let require_dir = trimmed_norm.ends_with('/') && trimmed_norm != "/";
        let mut pending: VecDeque<String> = trimmed_norm
            .split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if require_dir && !pending.is_empty() {
            pending.push_back(".".to_string());
        }
        // Stack of `(segment, is_real_non_deleted_dir_in_base)` for verified parent components.
        let mut current: Vec<(String, bool)> = Vec::new();
        let mut hops = 0usize;

        while let Some(seg) = pending.pop_front() {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                if current.pop().is_none() {
                    return Err(KelsonError::NotFound(format!(
                        "{norm}: symlink target escapes volume root"
                    )));
                }
                continue;
            }
            let is_final = pending.is_empty();
            let parent_in_base = current.last().is_none_or(|(_, ib)| *ib);
            let candidate = join_segments_with(&current, &seg);

            // Helper closure to splice a symlink target onto `pending` under `/workspace` root semantics.
            let splice_symlink = |target: &str,
                                  candidate: &str,
                                  current: &mut Vec<(String, bool)>,
                                  pending: &mut VecDeque<String>,
                                  hops: &mut usize|
             -> Result<()> {
                *hops += 1;
                if *hops > MAX_SYMLINK_HOPS {
                    return Err(KelsonError::InvalidArgument(format!(
                        "{norm}: too many levels of symbolic links"
                    )));
                }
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
                    target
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
                Ok(())
            };

            // 1. Explicit overlay upsert wins.
            if let Some(upsert) = self.overlay.upserts.get(&candidate) {
                match upsert {
                    OverlayUpsert::Symlink { target } => {
                        if is_final && !follow_final {
                            return Ok(ResolvedUnified {
                                path: candidate,
                                stat: upsert.to_stat(),
                                source: UnifiedSource::Overlay(upsert),
                                in_base: false,
                            });
                        }
                        splice_symlink(target, &candidate, &mut current, &mut pending, &mut hops)?;
                        continue;
                    }
                    OverlayUpsert::Dir { .. } => {
                        let child_in_base =
                            if parent_in_base && !self.overlay.is_deleted(&candidate) {
                                match stat_in_ext4_instance(base_fs, &candidate) {
                                    Ok(bst) => bst.kind == ZeroVmKind::Dir,
                                    Err(KelsonError::NotFound(_)) => false,
                                    Err(e) => return Err(e),
                                }
                            } else {
                                false
                            };
                        current.push((seg, child_in_base));
                        if is_final {
                            return Ok(ResolvedUnified {
                                path: candidate,
                                stat: upsert.to_stat(),
                                source: UnifiedSource::Overlay(upsert),
                                in_base: child_in_base,
                            });
                        }
                        continue;
                    }
                    OverlayUpsert::File { .. } => {
                        if is_final {
                            return Ok(ResolvedUnified {
                                path: candidate,
                                stat: upsert.to_stat(),
                                source: UnifiedSource::Overlay(upsert),
                                in_base: false,
                            });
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

            // 2. Implicit directory created by overlay child upserts.
            if self.overlay.has_upsert_children(&candidate) {
                let (child_in_base, dir_stat) =
                    if parent_in_base && !self.overlay.is_deleted(&candidate) {
                        match stat_in_ext4_instance(base_fs, &candidate) {
                            Ok(bst) if bst.kind == ZeroVmKind::Dir => (true, bst),
                            Ok(_) | Err(KelsonError::NotFound(_)) => (
                                false,
                                ZeroVmStat {
                                    kind: ZeroVmKind::Dir,
                                    size: 0,
                                    mode: 0o755,
                                    mtime_ns: 0,
                                    symlink_target: None,
                                },
                            ),
                            Err(e) => return Err(e),
                        }
                    } else {
                        (
                            false,
                            ZeroVmStat {
                                kind: ZeroVmKind::Dir,
                                size: 0,
                                mode: 0o755,
                                mtime_ns: 0,
                                symlink_target: None,
                            },
                        )
                    };
                current.push((seg, child_in_base));
                if is_final {
                    return Ok(ResolvedUnified {
                        path: candidate,
                        stat: dir_stat,
                        source: UnifiedSource::OverlayImplicitDir,
                        in_base: child_in_base,
                    });
                }
                continue;
            }

            // 3. Deleted in overlay or parent not backed by a real base directory -> NotFound.
            if !parent_in_base || self.overlay.is_deleted(&candidate) {
                return Err(KelsonError::NotFound(format!("{candidate}: not found")));
            }

            // 4. Parent is verified real non-symlink base dir -> safe `symlink_metadata` lookup.
            let bst = stat_in_ext4_instance(base_fs, &candidate)?;
            match bst.kind {
                ZeroVmKind::Symlink => {
                    if is_final && !follow_final {
                        return Ok(ResolvedUnified {
                            path: candidate,
                            stat: bst.clone(),
                            source: UnifiedSource::Base(bst),
                            in_base: false,
                        });
                    }
                    let target = bst.symlink_target.unwrap_or_default();
                    splice_symlink(&target, &candidate, &mut current, &mut pending, &mut hops)?;
                }
                ZeroVmKind::Dir => {
                    current.push((seg, true));
                    if is_final {
                        return Ok(ResolvedUnified {
                            path: candidate,
                            stat: bst.clone(),
                            source: UnifiedSource::Base(bst),
                            in_base: true,
                        });
                    }
                }
                ZeroVmKind::File => {
                    if is_final {
                        return Ok(ResolvedUnified {
                            path: candidate,
                            stat: bst.clone(),
                            source: UnifiedSource::Base(bst),
                            in_base: true,
                        });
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

        // Loop finished on root `""` or after resolving trailing `.`/`..` into a verified directory.
        let resolved_path = join_segments(&current);
        let in_base = current.last().is_none_or(|(_, ib)| *ib);
        if resolved_path.is_empty() {
            let root_st = stat_in_ext4_instance(base_fs, "")?;
            return Ok(ResolvedUnified {
                path: String::new(),
                stat: root_st.clone(),
                source: UnifiedSource::Base(root_st),
                in_base: true,
            });
        }
        if let Some(upsert) = self.overlay.upserts.get(&resolved_path) {
            return Ok(ResolvedUnified {
                path: resolved_path,
                stat: upsert.to_stat(),
                source: UnifiedSource::Overlay(upsert),
                in_base,
            });
        }
        if in_base {
            let bst = stat_in_ext4_instance(base_fs, &resolved_path)?;
            return Ok(ResolvedUnified {
                path: resolved_path,
                stat: bst.clone(),
                source: UnifiedSource::Base(bst),
                in_base: true,
            });
        }
        Ok(ResolvedUnified {
            path: resolved_path,
            stat: ZeroVmStat {
                kind: ZeroVmKind::Dir,
                size: 0,
                mode: 0o755,
                mtime_ns: 0,
                symlink_target: None,
            },
            source: UnifiedSource::OverlayImplicitDir,
            in_base: false,
        })
    }

    /// Stats a path through the overlay first, falling back to the base sparse ext4 volume.
    pub fn stat(&self, path: &str) -> Result<ZeroVmStat> {
        let (_, resolve_path) = normalize_dir_path_for_resolve(path)?;
        let base_fs = self.base.open_validated_ext4()?;
        Ok(self
            .resolve_unified_path(&base_fs, &resolve_path, false)?
            .stat)
    }

    pub fn exists(&self, path: &str) -> Result<bool> {
        match self.stat(path) {
            Ok(_) => Ok(true),
            Err(KelsonError::NotFound(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Reads a file through the overlay first, falling back to the base sparse ext4 volume.
    ///
    /// Overlay-upserted files are backed by [`CasStore`] and capped symmetrically at
    /// [`MAX_CAS_BLOB_BYTES`] (64 MiB) on both write and read; base ext4 files have no hardcoded
    /// 64 MiB read cap unless a caller specifies `max_bytes` via [`Self::read_file_with_limit`].
    pub fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        self.read_file_with_limit(path, None)
    }

    /// Reads a file with an optional `max_bytes` guard enforced before allocation.
    pub fn read_file_with_limit(&self, path: &str, max_bytes: Option<u64>) -> Result<Vec<u8>> {
        let (norm, resolve_path) = normalize_rel_path_for_resolve(path)?;
        let base_fs = self.base.open_validated_ext4()?;
        let resolved = self.resolve_unified_path(&base_fs, &resolve_path, true)?;
        match resolved.source {
            UnifiedSource::Overlay(OverlayUpsert::File {
                blob_hash, size, ..
            }) => {
                if let Some(limit) = max_bytes
                    && *size > limit
                {
                    return Err(KelsonError::InvalidArgument(format!(
                        "file {} exceeds max_bytes ({size} > {limit})",
                        resolved.path
                    )));
                }
                let cas = self.cas.as_ref().ok_or_else(|| {
                    KelsonError::Storage(format!(
                        "overlay file {} requires CasStore to read blob {blob_hash}",
                        resolved.path
                    ))
                })?;
                let bytes = cas.get_bytes(blob_hash)?;
                if let Some(limit) = max_bytes
                    && bytes.len() as u64 > limit
                {
                    return Err(KelsonError::InvalidArgument(format!(
                        "file {} exceeds max_bytes ({} > {limit})",
                        resolved.path,
                        bytes.len()
                    )));
                }
                Ok(bytes)
            }
            UnifiedSource::Base(st) if st.kind == ZeroVmKind::File => {
                read_file_from_ext4_instance(&base_fs, &resolved.path, max_bytes)
            }
            UnifiedSource::Overlay(OverlayUpsert::Dir { .. })
            | UnifiedSource::OverlayImplicitDir
            | UnifiedSource::Base(_) => Err(KelsonError::InvalidArgument(format!(
                "{norm}: is a directory"
            ))),
            UnifiedSource::Overlay(OverlayUpsert::Symlink { .. }) => Err(
                KelsonError::InvalidArgument(format!("{norm}: unresolved symlink")),
            ),
        }
    }

    /// Lists entries under `path` (`""`, `"/"`, or relative dir path), merging base ext4 and
    /// overlay mutations deterministically sorted by relative path.
    pub fn list_dir(&self, path: &str, recursive: bool) -> Result<Vec<ZeroVmEntry>> {
        let (dir, resolve_path) = normalize_dir_path_for_resolve(path)?;
        let base_fs = self.base.open_validated_ext4()?;
        let resolved = self.resolve_unified_path(&base_fs, &resolve_path, true)?;
        if resolved.stat.kind != ZeroVmKind::Dir {
            return Err(KelsonError::InvalidArgument(format!(
                "{dir}: not a directory"
            )));
        }
        let resolved_dir = resolved.path;

        let mut entries: BTreeMap<String, ZeroVmEntry> = BTreeMap::new();

        // 1. Pull non-hidden entries from base ext4 (propagating non-NotFound base errors).
        if resolved.in_base {
            match self.base.list_dir(&resolved_dir, recursive) {
                Ok(base_list) => {
                    for e in base_list {
                        if !self.overlay.is_deleted(&e.path)
                            && self.overlay.has_non_dir_upsert_ancestor(&e.path).is_none()
                        {
                            entries.insert(e.path.clone(), e);
                        }
                    }
                }
                Err(KelsonError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }

        // 2. Overlay upserts (and any implicit intermediate parent dirs of upserts) override base.
        let dir_prefix = if resolved_dir.is_empty() {
            String::new()
        } else {
            format!("{resolved_dir}/")
        };

        for (upsert_path, upsert) in &self.overlay.upserts {
            let rest = if dir_prefix.is_empty() {
                upsert_path.as_str()
            } else if let Some(r) = upsert_path.strip_prefix(&dir_prefix) {
                r
            } else {
                continue;
            };
            if rest.is_empty() {
                continue;
            }

            if recursive {
                // Ensure implicit parent dirs between `resolved_dir` and `upsert_path` appear.
                let mut rel_anc = String::new();
                let parts: Vec<&str> = rest.split('/').collect();
                for part in &parts[..parts.len().saturating_sub(1)] {
                    if !rel_anc.is_empty() {
                        rel_anc.push('/');
                    }
                    rel_anc.push_str(part);
                    let full_anc = format!("{dir_prefix}{rel_anc}");
                    entries
                        .entry(full_anc.clone())
                        .or_insert_with(|| ZeroVmEntry {
                            path: full_anc,
                            name: (*part).to_string(),
                            kind: ZeroVmKind::Dir,
                            size: 0,
                            mode: 0o755,
                            mtime_ns: 0,
                            symlink_target: None,
                        });
                }

                let name = rest.rsplit('/').next().unwrap_or(rest).to_string();
                let st = upsert.to_stat();
                entries.insert(
                    upsert_path.clone(),
                    ZeroVmEntry {
                        path: upsert_path.clone(),
                        name,
                        kind: st.kind,
                        size: st.size,
                        mode: st.mode,
                        mtime_ns: st.mtime_ns,
                        symlink_target: st.symlink_target,
                    },
                );
            } else if let Some((first, _)) = rest.split_once('/') {
                let child_path = format!("{dir_prefix}{first}");
                entries
                    .entry(child_path.clone())
                    .or_insert_with(|| ZeroVmEntry {
                        path: child_path,
                        name: first.to_string(),
                        kind: ZeroVmKind::Dir,
                        size: 0,
                        mode: 0o755,
                        mtime_ns: 0,
                        symlink_target: None,
                    });
            } else {
                let st = upsert.to_stat();
                entries.insert(
                    upsert_path.clone(),
                    ZeroVmEntry {
                        path: upsert_path.clone(),
                        name: rest.to_string(),
                        kind: st.kind,
                        size: st.size,
                        mode: st.mode,
                        mtime_ns: st.mtime_ns,
                        symlink_target: st.symlink_target,
                    },
                );
            }
        }

        Ok(entries.into_values().collect())
    }

    /// Matches all file and symlink paths in the unified view against a glob `pattern`.
    pub fn glob(&self, pattern: &str) -> Result<Vec<String>> {
        if self.overlay.is_empty() {
            return self.base.glob(pattern);
        }
        let mut builder = GlobSetBuilder::new();
        builder.add(
            Glob::new(pattern).map_err(|e| {
                KelsonError::InvalidArgument(format!("invalid glob {pattern}: {e}"))
            })?,
        );
        let matcher = builder
            .build()
            .map_err(|e| KelsonError::InvalidArgument(format!("glob compile failed: {e}")))?;

        let entries = self.list_dir("", true)?;
        Ok(entries
            .into_iter()
            .filter(|e| e.kind != ZeroVmKind::Dir && matcher.is_match(e.path.as_str()))
            .map(|e| e.path)
            .collect())
    }

    /// Parallel Zero-VM regex search across the unified view (base ext4 + overlay mutations).
    pub fn grep(
        &self,
        pattern: &str,
        case_insensitive: bool,
        max_matches: Option<usize>,
        threads: usize,
    ) -> Result<Vec<ZeroVmGrepMatch>> {
        if self.overlay.is_empty() {
            return self
                .base
                .grep(pattern, case_insensitive, max_matches, threads);
        }
        let regex = RegexBuilder::new(pattern)
            .case_insensitive(case_insensitive)
            .build()
            .map_err(|e| KelsonError::InvalidArgument(format!("invalid regex {pattern}: {e}")))?;

        let limit = max_matches.unwrap_or(usize::MAX);
        if limit == 0 {
            return Ok(Vec::new());
        }

        // Gather base matches while excluding overlay-deleted/shadowed paths BEFORE scanning
        // so deleted base files can never exhaust `MAX_GREP_TOTAL_BYTES` or `limit`.
        let base_matches =
            self.base
                .grep_filtered(pattern, case_insensitive, Some(limit), threads, |rel| {
                    !self.overlay.upserts.contains_key(rel)
                        && !self.overlay.is_deleted(rel)
                        && self.overlay.has_non_dir_upsert_ancestor(rel).is_none()
                })?;

        // Scan overlay File upserts in sorted order with strict size, match-count, and output-byte bounds.
        let mut overlay_matches: Vec<ZeroVmGrepMatch> = Vec::new();
        let mut overlay_bytes = 0usize;
        for (path, upsert) in &self.overlay.upserts {
            if overlay_matches.len() >= limit || overlay_bytes >= MAX_GREP_TOTAL_BYTES {
                break;
            }
            let OverlayUpsert::File {
                blob_hash, size, ..
            } = upsert
            else {
                continue;
            };
            if *size == 0 || *size > MAX_FILE_BYTES as u64 {
                continue;
            }
            let cas = self.cas.as_ref().ok_or_else(|| {
                KelsonError::Storage(format!(
                    "overlay file {path} requires CasStore to grep blob {blob_hash}"
                ))
            })?;
            let bytes = cas.get_bytes(blob_hash)?;
            if bytes.len() > MAX_FILE_BYTES {
                continue;
            }
            let prefix_len = bytes.len().min(BINARY_SNIFF_BYTES);
            if bytes[..prefix_len].contains(&0) || bytes.contains(&0) {
                continue;
            }
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            for (idx, line) in text.lines().enumerate() {
                if overlay_matches.len() >= limit || overlay_bytes >= MAX_GREP_TOTAL_BYTES {
                    break;
                }
                if regex.is_match(line) {
                    let snippet = if line.len() <= MAX_GREP_LINE_BYTES {
                        line.to_string()
                    } else {
                        let mut end = MAX_GREP_LINE_BYTES.saturating_sub(3);
                        while end > 0 && !line.is_char_boundary(end) {
                            end -= 1;
                        }
                        format!("{}...", &line[..end])
                    };
                    let entry_bytes = path.len().saturating_add(snippet.len());
                    if overlay_bytes.saturating_add(entry_bytes) > MAX_GREP_TOTAL_BYTES {
                        break;
                    }
                    overlay_bytes = overlay_bytes.saturating_add(entry_bytes);
                    overlay_matches.push(ZeroVmGrepMatch {
                        path: path.clone(),
                        line: idx + 1,
                        text: snippet,
                    });
                }
            }
        }

        let mut all_matches = base_matches;
        all_matches.extend(overlay_matches);
        all_matches.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.line.cmp(&b.line)));
        let mut bounded = Vec::new();
        let mut total_bytes = 0usize;
        for m in all_matches {
            if bounded.len() >= limit {
                break;
            }
            let b = m.path.len().saturating_add(m.text.len());
            if total_bytes.saturating_add(b) > MAX_GREP_TOTAL_BYTES {
                break;
            }
            total_bytes += b;
            bounded.push(m);
        }
        Ok(bounded)
    }
}

enum UnifiedSource<'a> {
    Overlay(&'a OverlayUpsert),
    OverlayImplicitDir,
    Base(ZeroVmStat),
}

struct ResolvedUnified<'a> {
    path: String,
    stat: ZeroVmStat,
    source: UnifiedSource<'a>,
    in_base: bool,
}

fn join_segments(current: &[(String, bool)]) -> String {
    let mut out = String::new();
    for (i, (seg, _)) in current.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(seg);
    }
    out
}

fn join_segments_with(current: &[(String, bool)], tail: &str) -> String {
    if current.is_empty() {
        return tail.to_string();
    }
    let mut out = join_segments(current);
    out.push('/');
    out.push_str(tail);
    out
}

/// Lightweight `(map, provider)` reference to a sparse chunk-backed ext4 volume for 3-way merging.
#[derive(Clone)]
pub struct VolumeRef {
    pub map: Arc<SparseChunkMap>,
    pub store: Arc<dyn ChunkReadProvider>,
}

impl VolumeRef {
    pub fn new(map: Arc<SparseChunkMap>, store: Arc<dyn ChunkReadProvider>) -> Self {
        Self { map, store }
    }

    pub fn volume(&self) -> ZeroVmExt4Volume {
        ZeroVmExt4Volume::new(Arc::clone(&self.map), Arc::clone(&self.store))
    }
}

/// Outcome of [`three_way_merge_volumes`]: a compact [`OverlayDelta`] applied on top of `ours_a`
/// plus any merge conflicts (zero VM boot, zero full-tree scan!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeMergeOutcome {
    pub overlay_on_a: OverlayDelta,
    pub conflicts: Vec<MergeConflict>,
    pub a_changed_count: usize,
    pub b_changed_count: usize,
    pub overlap_count: usize,
}

impl VolumeMergeOutcome {
    pub fn is_clean(&self) -> bool {
        self.conflicts.is_empty()
    }
}

/// Performs an `O(changed chunks)` Zero-VM 3-way merge of sparse ext4 volumes `(LCA, A, B)`.
///
/// Runs [`diff_chunk_volumes`] on `(LCA -> A)` and `(LCA -> B)`, 3-way merges ONLY overlapping
/// modified files (reusing [`crate::merge::merge_three_way`]), and emits a minimal
/// [`OverlayDelta`] layered directly on top of `A` — zero VM boot, zero full-tree scan!
pub fn three_way_merge_volumes(
    cas: &CasStore,
    lca: &VolumeRef,
    ours_a: &VolumeRef,
    theirs_b: &VolumeRef,
    lca_path_cache: Option<&InodePathCache>,
) -> Result<VolumeMergeOutcome> {
    // Reuse one shared `InodePathCache` for LCA across both diffs when not supplied by caller.
    let owned_lca_cache;
    let lca_cache_ref = match lca_path_cache {
        Some(c) => Some(c),
        None => {
            owned_lca_cache = InodePathCache::build_from_volume(&lca.map, &lca.store).ok();
            owned_lca_cache.as_ref()
        }
    };

    let diff_a = diff_chunk_volumes(
        &lca.map,
        &lca.store,
        &ours_a.map,
        &ours_a.store,
        lca_cache_ref,
    )?;
    let diff_b = diff_chunk_volumes(
        &lca.map,
        &lca.store,
        &theirs_b.map,
        &theirs_b.store,
        lca_cache_ref,
    )?;

    let a_map: BTreeMap<String, &ChangedFile> =
        diff_a.changes.iter().map(|c| (c.path.clone(), c)).collect();
    let b_map: BTreeMap<String, &ChangedFile> =
        diff_b.changes.iter().map(|c| (c.path.clone(), c)).collect();

    let lca_vol = lca.volume();
    let a_vol = ours_a.volume();
    let b_vol = theirs_b.volume();

    let mut overlay_on_a = OverlayDelta::new();
    let mut conflicts: Vec<MergeConflict> = Vec::new();
    let mut overlap_count = 0usize;

    // Pass 1: Pure B-only deletions (order-independent before upserts so file<->dir swaps work!).
    for (path, b_ch) in &b_map {
        if a_map.contains_key(path) {
            continue;
        }
        if b_ch.status == ChangeStatus::Deleted {
            overlay_on_a.delete(path)?;
        }
    }

    // Pass 2: Pure B-only additions & modifications (check for file/directory collisions with A).
    for (path, b_ch) in &b_map {
        if a_map.contains_key(path) || b_ch.status == ChangeStatus::Deleted {
            continue;
        }
        try_apply_from_b_checking_collisions(
            cas,
            &lca_vol,
            &a_vol,
            &b_vol,
            &mut overlay_on_a,
            &mut conflicts,
            path,
            true,
        )?;
    }

    // Pass 3: Overlapping changes present in BOTH `LCA -> A` and `LCA -> B`.
    for (path, b_ch) in &b_map {
        let Some(a_ch) = a_map.get(path) else {
            continue;
        };
        overlap_count += 1;

        match (a_ch.status, b_ch.status) {
            (ChangeStatus::Deleted, ChangeStatus::Deleted) => {
                // Both deleted — already deleted in A.
            }
            (ChangeStatus::Added | ChangeStatus::Modified, ChangeStatus::Deleted) => {
                // Modify/delete conflict: keep ours (already in A).
                conflicts.push(MergeConflict {
                    path: path.clone(),
                    reason: "modify/delete conflict".to_string(),
                });
            }
            (ChangeStatus::Deleted, ChangeStatus::Added | ChangeStatus::Modified) => {
                // Delete/modify conflict: enforce the exact same file/dir collision checks as Pass 2
                // before applying theirs (e.g. A replaced file `foo` with dir `foo/` or replaced
                // dir `dir/` with file `dir` while B modified `foo` or `dir/f.txt`).
                let applied = try_apply_from_b_checking_collisions(
                    cas,
                    &lca_vol,
                    &a_vol,
                    &b_vol,
                    &mut overlay_on_a,
                    &mut conflicts,
                    path,
                    false,
                )?;
                if applied {
                    conflicts.push(MergeConflict {
                        path: path.clone(),
                        reason: "modify/delete conflict".to_string(),
                    });
                }
            }
            (
                ChangeStatus::Added | ChangeStatus::Modified,
                ChangeStatus::Added | ChangeStatus::Modified,
            ) => {
                merge_overlapping_entry(
                    cas,
                    &lca_vol,
                    &a_vol,
                    &b_vol,
                    path,
                    &mut overlay_on_a,
                    &mut conflicts,
                )?;
            }
        }
    }

    // Deduplicate identical conflict entries if multiple children hit the same file/dir ancestor.
    let mut seen_conflicts: BTreeSet<(String, String)> = BTreeSet::new();
    conflicts.retain(|c| seen_conflicts.insert((c.path.clone(), c.reason.clone())));

    Ok(VolumeMergeOutcome {
        overlay_on_a,
        conflicts,
        a_changed_count: diff_a.changes.len(),
        b_changed_count: diff_b.changes.len(),
        overlap_count,
    })
}

#[allow(clippy::too_many_arguments)]
fn try_apply_from_b_checking_collisions(
    cas: &CasStore,
    lca_vol: &ZeroVmExt4Volume,
    a_vol: &ZeroVmExt4Volume,
    b_vol: &ZeroVmExt4Volume,
    overlay_on_a: &mut OverlayDelta,
    conflicts: &mut Vec<MergeConflict>,
    path: &str,
    allow_empty_dir_replace: bool,
) -> Result<bool> {
    // Check if any ancestor of `path` is a non-dir in A (e.g. A has file `foo`, B has `foo/bar`).
    if let Some(colliding_anc) = find_non_dir_ancestor_in_volume(a_vol, overlay_on_a, path)? {
        conflicts.push(MergeConflict {
            path: colliding_anc,
            reason: "file/directory collision (kept ours)".to_string(),
        });
        return Ok(false);
    }
    // Check if `path` itself is an existing directory in A (and not deleted in overlay).
    if !overlay_on_a.is_deleted(path) && is_existing_dir_in_volume(a_vol, path)? {
        if !allow_empty_dir_replace
            || dir_has_non_deleted_or_added_children(lca_vol, a_vol, overlay_on_a, path)?
        {
            conflicts.push(MergeConflict {
                path: path.to_string(),
                reason: "file/directory collision (kept ours)".to_string(),
            });
            return Ok(false);
        }
        apply_entry_from_volume(cas, b_vol, overlay_on_a, path, true)?;
        return Ok(true);
    }
    apply_entry_from_volume(cas, b_vol, overlay_on_a, path, false)?;
    Ok(true)
}

fn find_non_dir_ancestor_in_volume(
    vol: &ZeroVmExt4Volume,
    overlay: &OverlayDelta,
    path: &str,
) -> Result<Option<String>> {
    for anc in ancestor_paths(path) {
        if let Some(u) = overlay.upserts.get(&anc) {
            if u.kind() != ZeroVmKind::Dir {
                return Ok(Some(anc));
            }
            continue;
        }
        if overlay.is_deleted(&anc) {
            continue;
        }
        if let Some(st) = vol.literal_stat(&anc)?
            && st.kind != ZeroVmKind::Dir
        {
            return Ok(Some(anc));
        }
    }
    Ok(None)
}

fn is_existing_dir_in_volume(vol: &ZeroVmExt4Volume, path: &str) -> Result<bool> {
    Ok(vol
        .literal_stat(path)?
        .is_some_and(|st| st.kind == ZeroVmKind::Dir))
}

/// Returns `true` if `dir` in `a_vol` cannot be cleanly replaced by a file from `B`:
/// - `dir` did NOT exist as a directory in LCA (meaning `A` added this directory, even if empty),
/// - `dir` still contains any non-deleted file/symlink in `A`, or
/// - `dir` contains any non-deleted subdirectory newly added on `A` (absent from LCA).
fn dir_has_non_deleted_or_added_children(
    lca_vol: &ZeroVmExt4Volume,
    a_vol: &ZeroVmExt4Volume,
    overlay: &OverlayDelta,
    dir: &str,
) -> Result<bool> {
    if !is_existing_dir_in_volume(lca_vol, dir)? {
        return Ok(true);
    }
    let entries = a_vol.list_dir(dir, true)?;
    for e in entries {
        if overlay.is_deleted(&e.path) {
            continue;
        }
        if e.kind != ZeroVmKind::Dir {
            return Ok(true);
        }
        if !is_existing_dir_in_volume(lca_vol, &e.path)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn apply_entry_from_volume(
    cas: &CasStore,
    src_vol: &ZeroVmExt4Volume,
    overlay: &mut OverlayDelta,
    path: &str,
    replace: bool,
) -> Result<()> {
    let st = src_vol.stat(path)?;
    match st.kind {
        ZeroVmKind::File => {
            let max_bytes = MAX_FILE_BYTES as u64;
            if st.size > max_bytes {
                return Err(KelsonError::InvalidArgument(format!(
                    "file {path} exceeds MAX_FILE_BYTES ({} > {max_bytes})",
                    st.size
                )));
            }
            let bytes = src_vol.read_file_with_limit(path, Some(max_bytes))?;
            let hash = cas.put_bytes(&bytes)?;
            if replace {
                overlay.replace_with_file(path, hash, bytes.len() as u64, st.mode, st.mtime_ns)
            } else {
                overlay.upsert_file(path, hash, bytes.len() as u64, st.mode, st.mtime_ns)
            }
        }
        ZeroVmKind::Symlink => {
            let target = st.symlink_target.ok_or_else(|| {
                KelsonError::Storage(format!("symlink {path} missing target in volume"))
            })?;
            if replace {
                overlay.replace_with_symlink(path, target)
            } else {
                overlay.upsert_symlink(path, target)
            }
        }
        ZeroVmKind::Dir => {
            if replace {
                overlay.replace_with_dir(path, st.mode)
            } else {
                overlay.upsert_dir(path, st.mode)
            }
        }
    }
}

fn merge_overlapping_entry(
    cas: &CasStore,
    lca_vol: &ZeroVmExt4Volume,
    a_vol: &ZeroVmExt4Volume,
    b_vol: &ZeroVmExt4Volume,
    path: &str,
    overlay_on_a: &mut OverlayDelta,
    conflicts: &mut Vec<MergeConflict>,
) -> Result<()> {
    let lca_st = lca_vol
        .literal_stat(path)?
        .filter(|st| st.kind != ZeroVmKind::Dir);
    let a_st = a_vol.stat(path)?;
    let b_st = b_vol.stat(path)?;

    // Symlink or type mismatch handling.
    if a_st.kind == ZeroVmKind::Symlink
        || b_st.kind == ZeroVmKind::Symlink
        || lca_st
            .as_ref()
            .is_some_and(|s| s.kind == ZeroVmKind::Symlink)
    {
        if a_st.kind == ZeroVmKind::Symlink
            && b_st.kind == ZeroVmKind::Symlink
            && a_st.symlink_target == b_st.symlink_target
        {
            return Ok(()); // Converged identically; already in A.
        }
        let reason = if a_st.kind == ZeroVmKind::Symlink && b_st.kind == ZeroVmKind::Symlink {
            "symlink target conflict (kept ours)"
        } else {
            "file/symlink type conflict (kept ours)"
        };
        conflicts.push(MergeConflict {
            path: path.to_string(),
            reason: reason.to_string(),
        });
        return Ok(());
    }

    // Both A and B have regular files. Check sizes BEFORE allocating/reading full file payloads!
    let max_text_u64 = MAX_FILE_BYTES as u64;
    let a_mode = a_st.mode & 0o777;
    let b_mode = b_st.mode & 0o777;
    let lca_file = lca_st.as_ref().filter(|s| s.kind == ZeroVmKind::File);
    let lca_mode = lca_file.map(|s| s.mode & 0o777);
    let merge_mode = |conflicts: &mut Vec<MergeConflict>| -> u32 {
        if a_mode == b_mode {
            a_mode
        } else if lca_mode == Some(a_mode) {
            b_mode
        } else if lca_mode == Some(b_mode) {
            a_mode
        } else {
            conflicts.push(MergeConflict {
                path: path.to_string(),
                reason: "file mode conflict (kept ours)".to_string(),
            });
            a_mode
        }
    };

    let a_oversized = a_st.size > max_text_u64;
    let b_oversized = b_st.size > max_text_u64;
    let lca_oversized = lca_file.is_some_and(|s| s.size > max_text_u64);

    if a_oversized || b_oversized || lca_oversized {
        let mut a_ext4_opt: Option<ValidatedExt4> = None;
        let mut b_ext4_opt: Option<ValidatedExt4> = None;
        if a_st.size == b_st.size {
            let a_ext4 = a_ext4_opt.insert(a_vol.open_validated_ext4()?);
            let b_ext4 = b_ext4_opt.insert(b_vol.open_validated_ext4()?);
            if !files_differ_streaming(a_ext4, b_ext4, path)? {
                let merged_mode = merge_mode(conflicts);
                if merged_mode != a_mode {
                    if b_oversized {
                        return Err(KelsonError::InvalidArgument(format!(
                            "file {path} exceeds MAX_FILE_BYTES ({} > {max_text_u64})",
                            b_st.size
                        )));
                    }
                    let b_bytes = b_vol.read_file_with_limit(path, Some(max_text_u64))?;
                    let hash = cas.put_bytes(&b_bytes)?;
                    overlay_on_a.upsert_file(
                        path,
                        hash,
                        b_bytes.len() as u64,
                        merged_mode,
                        a_st.mtime_ns.max(b_st.mtime_ns),
                    )?;
                }
                return Ok(());
            }
        }
        if let Some(ls) = lca_file
            && (a_st.size == ls.size || b_st.size == ls.size)
        {
            let lca_ext4 = lca_vol.open_validated_ext4()?;
            if a_st.size == ls.size {
                let a_ext4 = match a_ext4_opt.as_ref() {
                    Some(fs) => fs,
                    None => a_ext4_opt.insert(a_vol.open_validated_ext4()?),
                };
                if !files_differ_streaming(a_ext4, &lca_ext4, path)? {
                    if b_oversized {
                        return Err(KelsonError::InvalidArgument(format!(
                            "file {path} exceeds MAX_FILE_BYTES ({} > {max_text_u64})",
                            b_st.size
                        )));
                    }
                    let merged_mode = merge_mode(conflicts);
                    let b_bytes = b_vol.read_file_with_limit(path, Some(max_text_u64))?;
                    let hash = cas.put_bytes(&b_bytes)?;
                    overlay_on_a.upsert_file(
                        path,
                        hash,
                        b_bytes.len() as u64,
                        merged_mode,
                        a_st.mtime_ns.max(b_st.mtime_ns),
                    )?;
                    return Ok(());
                }
            }
            if b_st.size == ls.size {
                let b_ext4 = match b_ext4_opt.as_ref() {
                    Some(fs) => fs,
                    None => b_ext4_opt.insert(b_vol.open_validated_ext4()?),
                };
                if !files_differ_streaming(b_ext4, &lca_ext4, path)? {
                    let merged_mode = merge_mode(conflicts);
                    if merged_mode != a_mode {
                        if a_oversized {
                            return Err(KelsonError::InvalidArgument(format!(
                                "file {path} exceeds MAX_FILE_BYTES ({} > {max_text_u64})",
                                a_st.size
                            )));
                        }
                        let a_bytes = a_vol.read_file_with_limit(path, Some(max_text_u64))?;
                        let hash = cas.put_bytes(&a_bytes)?;
                        overlay_on_a.upsert_file(
                            path,
                            hash,
                            a_bytes.len() as u64,
                            merged_mode,
                            a_st.mtime_ns.max(b_st.mtime_ns),
                        )?;
                    }
                    return Ok(());
                }
            }
        }
        conflicts.push(MergeConflict {
            path: path.to_string(),
            reason: "binary content conflict (kept ours)".to_string(),
        });
        return Ok(());
    }

    let a_bytes = a_vol.read_file_with_limit(path, Some(max_text_u64))?;
    let b_bytes = b_vol.read_file_with_limit(path, Some(max_text_u64))?;

    // Converged content check.
    if a_bytes == b_bytes {
        let merged_mode = merge_mode(conflicts);
        if merged_mode != a_mode {
            let hash = cas.put_bytes(&b_bytes)?;
            overlay_on_a.upsert_file(
                path,
                hash,
                b_bytes.len() as u64,
                merged_mode,
                a_st.mtime_ns.max(b_st.mtime_ns),
            )?;
        }
        return Ok(());
    }

    let lca_bytes = match lca_file {
        Some(_) => {
            let lca_ext4 = lca_vol.open_validated_ext4()?;
            Some(read_file_from_ext4_instance(
                &lca_ext4,
                path,
                Some(max_text_u64),
            )?)
        }
        None => None,
    };

    // Check single-side content edits against LCA BEFORE binary/text classification so a
    // metadata-only mtime/mode change on one branch never drops the other branch's binary edit.
    if let Some(ref lb) = lca_bytes {
        if a_bytes == *lb {
            let merged_mode = merge_mode(conflicts);
            let hash = cas.put_bytes(&b_bytes)?;
            overlay_on_a.upsert_file(
                path,
                hash,
                b_bytes.len() as u64,
                merged_mode,
                a_st.mtime_ns.max(b_st.mtime_ns),
            )?;
            return Ok(());
        }
        if b_bytes == *lb {
            let merged_mode = merge_mode(conflicts);
            if merged_mode != a_mode {
                let hash = cas.put_bytes(&a_bytes)?;
                overlay_on_a.upsert_file(
                    path,
                    hash,
                    a_bytes.len() as u64,
                    merged_mode,
                    a_st.mtime_ns.max(b_st.mtime_ns),
                )?;
            }
            return Ok(());
        }
    }

    let lca_slice = lca_bytes.as_deref().unwrap_or(&[]);

    // Binary or > MAX_FILE_BYTES conflict: keep ours (already in A) cleanly.
    let max_text = MAX_FILE_BYTES;
    let is_text = lca_slice.len() <= max_text
        && a_bytes.len() <= max_text
        && b_bytes.len() <= max_text
        && !lca_slice.contains(&0)
        && !a_bytes.contains(&0)
        && !b_bytes.contains(&0)
        && std::str::from_utf8(lca_slice).is_ok()
        && std::str::from_utf8(&a_bytes).is_ok()
        && std::str::from_utf8(&b_bytes).is_ok();

    if !is_text {
        conflicts.push(MergeConflict {
            path: path.to_string(),
            reason: "binary content conflict (kept ours)".to_string(),
        });
        return Ok(());
    }

    // Reuse `crate::merge::merge_three_way` on tiny 1-entry FileTrees for this single overlapping file.
    let mut base_tree = FileTree::new();
    if let Some(ls) = lca_file {
        let lh = cas.put_bytes(lca_slice)?;
        base_tree.insert(FileEntry {
            path: path.to_string(),
            blob_hash: lh,
            size: lca_slice.len() as u64,
            mode: ls.mode & 0o777,
            executable: (ls.mode & 0o111) != 0,
            symlink_target: None,
            mtime_ms: ls.mtime_ns / 1_000_000,
        });
    }
    let ah = cas.put_bytes(&a_bytes)?;
    let mut ours_tree = FileTree::new();
    ours_tree.insert(FileEntry {
        path: path.to_string(),
        blob_hash: ah.clone(),
        size: a_bytes.len() as u64,
        mode: a_st.mode & 0o777,
        executable: (a_st.mode & 0o111) != 0,
        symlink_target: None,
        mtime_ms: a_st.mtime_ns / 1_000_000,
    });
    let bh = cas.put_bytes(&b_bytes)?;
    let mut theirs_tree = FileTree::new();
    theirs_tree.insert(FileEntry {
        path: path.to_string(),
        blob_hash: bh,
        size: b_bytes.len() as u64,
        mode: b_st.mode & 0o777,
        executable: (b_st.mode & 0o111) != 0,
        symlink_target: None,
        mtime_ms: b_st.mtime_ns / 1_000_000,
    });

    let outcome = merge_three_way(cas, &base_tree, &ours_tree, &theirs_tree)?;
    conflicts.extend(outcome.conflicts);
    if let Some(merged_entry) = outcome.merged_tree.get(path)
        && (merged_entry.blob_hash != ah || merged_entry.mode != (a_st.mode & 0o777))
    {
        overlay_on_a.upsert_file(
            path,
            merged_entry.blob_hash.clone(),
            merged_entry.size,
            merged_entry.mode,
            a_st.mtime_ns.max(b_st.mtime_ns),
        )?;
    }

    Ok(())
}

/// Helper for checking whether a path is inside `deleted_subtrees` (re-exported for callers/tests).
pub fn is_path_under_deleted_subtrees(deleted_subtrees: &BTreeSet<String>, path: &str) -> bool {
    if deleted_subtrees.contains(path) {
        return true;
    }
    deleted_subtrees.iter().any(|d| is_descendant_of(path, d))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext4_bridge::{
        create_thin_ext4_from_dir, ingest_sparse_ext4_to_chunks, locate_tool,
    };
    use crate::ext4_chunk_reader::MemChunkProvider;
    use kelson_core::InMemoryObjectStore;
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
        .expect("ingest ext4");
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
        assert!(out.status.success());
    }

    fn run_debugfs(img: &Path, script: &str) {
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
            .expect("debugfs");
        assert!(
            out.status.success(),
            "debugfs failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn overlay_delta_normalization_delete_and_file_dir_replacements() {
        let mut d = OverlayDelta::new();
        let h = VersionId::from_bytes(b"abc");

        // Upserting children under `dir`, then deleting `dir`, prunes all children & records `dir`.
        d.upsert_dir("dir", 0o755).unwrap();
        d.upsert_file("dir/a.txt", h.clone(), 3, 0o644, 100)
            .unwrap();
        d.upsert_file("dir/sub/b.txt", h.clone(), 3, 0o644, 100)
            .unwrap();
        d.delete("dir").unwrap();
        assert!(d.deleted_subtrees.contains("dir"));
        assert!(d.upserts.is_empty());

        // Creating `dir/new.txt` after deleting `dir` keeps `dir` in `deleted_subtrees` (to hide
        // old base ext4 entries) and materializes `dir` as Dir + `dir/new.txt` in `upserts`.
        d.upsert_file("dir/new.txt", h.clone(), 3, 0o644, 200)
            .unwrap();
        assert!(d.deleted_subtrees.contains("dir"));
        assert_eq!(
            d.upserts.get("dir"),
            Some(&OverlayUpsert::Dir { mode: 0o755 })
        );
        assert!(matches!(
            d.upserts.get("dir/new.txt"),
            Some(OverlayUpsert::File { .. })
        ));

        // Replacing `dir` (Dir with children) with a File prunes children and keeps `dir` deleted.
        d.upsert_file("dir", h.clone(), 3, 0o644, 300).unwrap();
        assert!(d.deleted_subtrees.contains("dir"));
        assert!(!d.upserts.contains_key("dir/new.txt"));
        assert!(matches!(
            d.upserts.get("dir"),
            Some(OverlayUpsert::File { .. })
        ));

        // Replacing `dir` (File) back with a Dir keeps `dir` in `deleted_subtrees` and sets Dir.
        d.upsert_dir("dir", 0o755).unwrap();
        assert!(d.deleted_subtrees.contains("dir"));
        assert_eq!(
            d.upserts.get("dir"),
            Some(&OverlayUpsert::Dir { mode: 0o755 })
        );

        // Absolute symlinks are explicitly permitted in overlays.
        d.upsert_symlink(".venv/bin/python", "/usr/bin/python3")
            .unwrap();
        assert_eq!(
            d.upserts.get(".venv/bin/python"),
            Some(&OverlayUpsert::Symlink {
                target: "/usr/bin/python3".to_string()
            })
        );
    }

    #[test]
    fn unified_volume_view_layers_overlay_over_sparse_ext4_isomorphically() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("base");
        fs::create_dir_all(src.join("old_dir/nested")).unwrap();
        fs::write(src.join("keep.txt"), b"from base ext4\nFIND_ME base\n").unwrap();
        fs::write(src.join("edit.txt"), b"old content\nFIND_ME stale\n").unwrap();
        fs::write(src.join("old_dir/nested/deep.txt"), b"FIND_ME hidden\n").unwrap();
        fs::write(src.join("file_to_dir"), b"was a file\n").unwrap();

        let img = tmp.path().join("base.ext4");
        create_thin_ext4_from_dir(Some(&src), &img, 32 * 1024 * 1024, 1000, 1000).unwrap();

        let provider = Arc::new(MemChunkProvider::new());
        let map = ingest_into_shared(&img, &provider);
        let vol = ZeroVmExt4Volume::new(map, provider);

        let cas = CasStore::new(Arc::new(InMemoryObjectStore::new()));
        let mut view = UnifiedVolumeView::new(vol, OverlayDelta::new(), Some(cas));

        // 1. Modify existing file in overlay.
        view.write_file(
            "edit.txt",
            b"new overlay content\nFIND_ME fresh\n",
            0o644,
            999,
        )
        .unwrap();
        assert_eq!(
            view.read_file("edit.txt").unwrap(),
            b"new overlay content\nFIND_ME fresh\n"
        );
        // Unchanged base file falls through cleanly.
        assert_eq!(
            view.read_file("keep.txt").unwrap(),
            b"from base ext4\nFIND_ME base\n"
        );

        // 2. Replace base directory `old_dir` with a regular file -> old children vanish!
        view.write_file("old_dir", b"now a regular file\n", 0o644, 1000)
            .unwrap();
        assert_eq!(view.stat("old_dir").unwrap().kind, ZeroVmKind::File);
        assert!(matches!(
            view.stat("old_dir/nested/deep.txt"),
            Err(KelsonError::NotFound(_))
        ));
        assert!(!view.exists("old_dir/nested/deep.txt").unwrap());

        // 3. Replace base file `file_to_dir` with a directory + child file.
        view.mkdir("file_to_dir", 0o755).unwrap();
        view.write_file("file_to_dir/child.txt", b"hello child\n", 0o644, 1001)
            .unwrap();
        assert_eq!(view.stat("file_to_dir").unwrap().kind, ZeroVmKind::Dir);
        assert_eq!(
            view.read_file("file_to_dir/child.txt").unwrap(),
            b"hello child\n"
        );

        // 4. Add absolute symlink in overlay.
        view.write_symlink(".venv/bin/python", "/usr/bin/python3")
            .unwrap();
        let sym_st = view.stat(".venv/bin/python").unwrap();
        assert_eq!(sym_st.kind, ZeroVmKind::Symlink);
        assert_eq!(sym_st.symlink_target.as_deref(), Some("/usr/bin/python3"));

        // 5. Verify list_dir, glob, and grep reflect exact unified view (zero stale base leakage!).
        let listed: BTreeSet<String> = view
            .list_dir("", true)
            .unwrap()
            .into_iter()
            .map(|e| e.path)
            .collect();
        assert!(listed.contains("keep.txt"));
        assert!(listed.contains("edit.txt"));
        assert!(listed.contains("old_dir"));
        assert!(!listed.contains("old_dir/nested/deep.txt"));
        assert!(listed.contains("file_to_dir/child.txt"));
        assert!(listed.contains(".venv/bin/python"));

        let txt_glob = view.glob("**/*.txt").unwrap();
        assert_eq!(
            txt_glob,
            vec![
                "edit.txt".to_string(),
                "file_to_dir/child.txt".to_string(),
                "keep.txt".to_string()
            ]
        );

        let grep_hits = view.grep("FIND_ME", false, None, 2).unwrap();
        assert_eq!(grep_hits.len(), 2);
        assert_eq!(grep_hits[0].path, "edit.txt");
        assert!(grep_hits[0].text.contains("fresh"));
        assert_eq!(grep_hits[1].path, "keep.txt");
        assert!(grep_hits[1].text.contains("base"));
    }

    #[test]
    fn three_way_merge_volumes_merges_cleanly_and_flags_conflicts_via_tiny_overlay() {
        let tmp = tempfile::tempdir().unwrap();
        let lca_dir = tmp.path().join("lca");
        fs::create_dir_all(lca_dir.join("unchanged")).unwrap();
        for i in 0..100 {
            fs::write(
                lca_dir.join(format!("unchanged/f_{i:03}.txt")),
                format!("unchanged payload {i}\n").repeat(20),
            )
            .unwrap();
        }
        fs::write(
            lca_dir.join("shared.txt"),
            "line1\nline2\nline3\nline4\nline5\n",
        )
        .unwrap();
        fs::write(lca_dir.join("conflict.txt"), "top\nmiddle\nbottom\n").unwrap();
        fs::write(lca_dir.join("del_a.txt"), b"remove on A\n").unwrap();
        fs::write(lca_dir.join("del_b.txt"), b"remove on B\n").unwrap();

        let img_lca = tmp.path().join("lca.ext4");
        create_thin_ext4_from_dir(Some(&lca_dir), &img_lca, 64 * 1024 * 1024, 1000, 1000).unwrap();

        // Branch A: edits top of shared.txt, edits middle of conflict.txt, adds only_a.txt, deletes del_a.txt.
        let img_a = tmp.path().join("a.ext4");
        copy_sparse(&img_lca, &img_a);
        let shared_a = tmp.path().join("shared_a.txt");
        fs::write(&shared_a, "LINE1_FROM_A\nline2\nline3\nline4\nline5\n").unwrap();
        let conflict_a = tmp.path().join("conflict_a.txt");
        fs::write(&conflict_a, "top\nMIDDLE_FROM_A\nbottom\n").unwrap();
        let only_a = tmp.path().join("only_a.txt");
        fs::write(&only_a, b"exclusive to branch A\n").unwrap();
        run_debugfs(
            &img_a,
            &format!(
                concat!(
                    "rm /shared.txt\nwrite \"{}\" /shared.txt\n",
                    "rm /conflict.txt\nwrite \"{}\" /conflict.txt\n",
                    "write \"{}\" /only_a.txt\n",
                    "rm /del_a.txt\n",
                ),
                shared_a.display(),
                conflict_a.display(),
                only_a.display()
            ),
        );

        // Branch B: edits bottom of shared.txt (disjoint -> clean merge!), edits middle of conflict.txt
        // (same line -> conflict!), adds only_b.txt, deletes del_b.txt, adds absolute symlink.
        let img_b = tmp.path().join("b.ext4");
        copy_sparse(&img_lca, &img_b);
        let shared_b = tmp.path().join("shared_b.txt");
        fs::write(&shared_b, "line1\nline2\nline3\nline4\nLINE5_FROM_B\n").unwrap();
        let conflict_b = tmp.path().join("conflict_b.txt");
        fs::write(&conflict_b, "top\nMIDDLE_FROM_B\nbottom\n").unwrap();
        let only_b = tmp.path().join("only_b.txt");
        fs::write(&only_b, b"exclusive to branch B\n").unwrap();
        run_debugfs(
            &img_b,
            &format!(
                concat!(
                    "rm /shared.txt\nwrite \"{}\" /shared.txt\n",
                    "rm /conflict.txt\nwrite \"{}\" /conflict.txt\n",
                    "write \"{}\" /only_b.txt\n",
                    "rm /del_b.txt\n",
                    "symlink /py_link /usr/bin/python3\n",
                ),
                shared_b.display(),
                conflict_b.display(),
                only_b.display()
            ),
        );

        let provider = Arc::new(MemChunkProvider::new());
        let map_lca = ingest_into_shared(&img_lca, &provider);
        let map_a = ingest_into_shared(&img_a, &provider);
        let map_b = ingest_into_shared(&img_b, &provider);
        let dyn_store: Arc<dyn ChunkReadProvider> = provider.clone();

        let lca_cache = InodePathCache::build_from_volume(&map_lca, &dyn_store).unwrap();
        let cas = CasStore::new(Arc::new(InMemoryObjectStore::new()));

        let outcome = three_way_merge_volumes(
            &cas,
            &VolumeRef::new(Arc::clone(&map_lca), Arc::clone(&dyn_store)),
            &VolumeRef::new(Arc::clone(&map_a), Arc::clone(&dyn_store)),
            &VolumeRef::new(Arc::clone(&map_b), Arc::clone(&dyn_store)),
            Some(&lca_cache),
        )
        .unwrap();

        assert_eq!(outcome.overlap_count, 2); // shared.txt + conflict.txt
        assert_eq!(outcome.conflicts.len(), 1);
        assert_eq!(outcome.conflicts[0].path, "conflict.txt");

        // Overlay on A is tiny: does NOT contain `only_a.txt` or any of the 100 unchanged files!
        assert!(!outcome.overlay_on_a.upserts.contains_key("only_a.txt"));
        assert!(
            !outcome
                .overlay_on_a
                .upserts
                .contains_key("unchanged/f_000.txt")
        );
        assert!(outcome.overlay_on_a.deleted_subtrees.contains("del_b.txt"));
        assert!(outcome.overlay_on_a.upserts.len() <= 4);

        // Layer `overlay_on_a` on top of `A` and verify full merged filesystem view!
        let merged_view = UnifiedVolumeView::new(
            ZeroVmExt4Volume::new(map_a, dyn_store),
            outcome.overlay_on_a,
            Some(cas),
        );
        assert_eq!(
            String::from_utf8(merged_view.read_file("shared.txt").unwrap()).unwrap(),
            "LINE1_FROM_A\nline2\nline3\nline4\nLINE5_FROM_B\n"
        );
        let conflict_text =
            String::from_utf8(merged_view.read_file("conflict.txt").unwrap()).unwrap();
        assert!(
            conflict_text
                .contains("<<<<<<< ours\nMIDDLE_FROM_A\n=======\nMIDDLE_FROM_B\n>>>>>>> theirs")
        );
        assert_eq!(
            merged_view.read_file("only_a.txt").unwrap(),
            b"exclusive to branch A\n"
        );
        assert_eq!(
            merged_view.read_file("only_b.txt").unwrap(),
            b"exclusive to branch B\n"
        );
        assert!(!merged_view.exists("del_a.txt").unwrap());
        assert!(!merged_view.exists("del_b.txt").unwrap());
        assert_eq!(
            merged_view
                .stat("py_link")
                .unwrap()
                .symlink_target
                .as_deref(),
            Some("/usr/bin/python3")
        );
        assert!(merged_view.exists("unchanged/f_099.txt").unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn unified_volume_view_resolves_intermediate_symlinks_through_overlay_without_stale_leak() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("base");
        fs::create_dir_all(src.join("real/sub")).unwrap();
        fs::write(src.join("real/secret.txt"), b"OLD_SECRET\n").unwrap();
        fs::write(src.join("real/sub/keep.txt"), b"KEEP_ME\n").unwrap();
        std::os::unix::fs::symlink("real", src.join("alias")).unwrap();

        let img = tmp.path().join("sym_base.ext4");
        create_thin_ext4_from_dir(Some(&src), &img, 32 * 1024 * 1024, 1000, 1000).unwrap();

        let provider = Arc::new(MemChunkProvider::new());
        let map = ingest_into_shared(&img, &provider);
        let vol = ZeroVmExt4Volume::new(map, provider);
        let cas = CasStore::new(Arc::new(InMemoryObjectStore::new()));
        let mut view = UnifiedVolumeView::new(vol, OverlayDelta::new(), Some(cas));

        // 1. Delete `real/secret.txt` in overlay -> `alias/secret.txt` MUST be NotFound!
        view.remove("real/secret.txt").unwrap();
        assert!(matches!(
            view.read_file("alias/secret.txt"),
            Err(KelsonError::NotFound(_))
        ));
        assert!(matches!(
            view.stat("alias/secret.txt"),
            Err(KelsonError::NotFound(_))
        ));
        assert!(!view.exists("alias/secret.txt").unwrap());

        // 2. Overwrite `real/secret.txt` in overlay -> `alias/secret.txt` MUST return NEW bytes!
        view.write_file("real/secret.txt", b"NEW_SECRET\n", 0o644, 500)
            .unwrap();
        assert_eq!(view.read_file("alias/secret.txt").unwrap(), b"NEW_SECRET\n");
        assert_eq!(view.stat("alias/secret.txt").unwrap().size, 11);

        // 3. List through intermediate base symlink `alias/sub` reflects overlay mutations!
        view.remove("real/sub/keep.txt").unwrap();
        view.write_file("real/sub/fresh.txt", b"fresh\n", 0o644, 501)
            .unwrap();
        let sub_entries: Vec<String> = view
            .list_dir("alias/sub", false)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(sub_entries, vec!["fresh.txt"]);

        // 4. Overlay-added symlink `ov_alias -> real` resolves into base & overlay isomorphically!
        view.write_symlink("ov_alias", "real").unwrap();
        assert_eq!(
            view.read_file("ov_alias/secret.txt").unwrap(),
            b"NEW_SECRET\n"
        );
        assert_eq!(
            view.read_file("ov_alias/sub/fresh.txt").unwrap(),
            b"fresh\n"
        );

        // 5. Overlay symlink to `/workspace` resolves cleanly to root without error on intermediate path!
        view.write_symlink("ws_root", "/workspace").unwrap();
        assert_eq!(
            view.read_file("ws_root/real/secret.txt").unwrap(),
            b"NEW_SECRET\n"
        );
        assert!(matches!(
            view.read_file("ws_root"),
            Err(KelsonError::InvalidArgument(_))
        ));
    }

    #[test]
    fn three_way_merge_volumes_handles_pass3_file_dir_swaps_and_empty_dir_collisions() {
        let tmp = tempfile::tempdir().unwrap();
        let lca_dir = tmp.path().join("lca");
        fs::create_dir_all(lca_dir.join("dir_a")).unwrap();
        fs::write(lca_dir.join("dir_a/f.txt"), b"original in dir_a\n").unwrap();
        fs::write(lca_dir.join("swap_b"), b"original file swap_b\n").unwrap();

        let img_lca = tmp.path().join("lca.ext4");
        create_thin_ext4_from_dir(Some(&lca_dir), &img_lca, 32 * 1024 * 1024, 1000, 1000).unwrap();

        // Branch A:
        // - Replaces `dir_a` (containing `dir_a/f.txt`) with regular file `dir_a`
        // - Replaces regular file `swap_b` with dir `swap_b/inside.txt`
        // - Adds brand-new EMPTY directory `new_empty_dir/`
        let img_a = tmp.path().join("a.ext4");
        copy_sparse(&img_lca, &img_a);
        let f_dir_a = tmp.path().join("dir_a_file");
        fs::write(&f_dir_a, b"dir_a is now a file\n").unwrap();
        let f_inside = tmp.path().join("inside.txt");
        fs::write(&f_inside, b"inside swap_b dir\n").unwrap();
        run_debugfs(
            &img_a,
            &format!(
                concat!(
                    "rm /dir_a/f.txt\nrmdir /dir_a\nwrite \"{}\" /dir_a\n",
                    "rm /swap_b\nmkdir /swap_b\nwrite \"{}\" /swap_b/inside.txt\n",
                    "mkdir /new_empty_dir\n",
                ),
                f_dir_a.display(),
                f_inside.display()
            ),
        );

        // Branch B:
        // - Modifies `dir_a/f.txt` (Pass 3: A deleted `dir_a/f.txt`, B modified `dir_a/f.txt`, ancestor `dir_a` is file in A!)
        // - Modifies `swap_b` (Pass 3: A deleted file `swap_b` & made dir `swap_b/`, B modified `swap_b`!)
        // - Adds regular file `new_empty_dir` (Pass 2: collides with A's brand-new empty directory!)
        let img_b = tmp.path().join("b.ext4");
        copy_sparse(&img_lca, &img_b);
        let f_edit_a = tmp.path().join("edit_f.txt");
        fs::write(&f_edit_a, b"B modified dir_a/f.txt\n").unwrap();
        let f_edit_swap = tmp.path().join("edit_swap");
        fs::write(&f_edit_swap, b"B modified swap_b\n").unwrap();
        let f_coll_empty = tmp.path().join("coll_empty");
        fs::write(&f_coll_empty, b"B file colliding with empty dir\n").unwrap();
        run_debugfs(
            &img_b,
            &format!(
                concat!(
                    "rm /dir_a/f.txt\nwrite \"{}\" /dir_a/f.txt\n",
                    "rm /swap_b\nwrite \"{}\" /swap_b\n",
                    "write \"{}\" /new_empty_dir\n",
                ),
                f_edit_a.display(),
                f_edit_swap.display(),
                f_coll_empty.display()
            ),
        );

        let provider = Arc::new(MemChunkProvider::new());
        let map_lca = ingest_into_shared(&img_lca, &provider);
        let map_a = ingest_into_shared(&img_a, &provider);
        let map_b = ingest_into_shared(&img_b, &provider);
        let dyn_store: Arc<dyn ChunkReadProvider> = provider.clone();
        let cas = CasStore::new(Arc::new(InMemoryObjectStore::new()));

        let outcome = three_way_merge_volumes(
            &cas,
            &VolumeRef::new(Arc::clone(&map_lca), Arc::clone(&dyn_store)),
            &VolumeRef::new(Arc::clone(&map_a), Arc::clone(&dyn_store)),
            &VolumeRef::new(Arc::clone(&map_b), Arc::clone(&dyn_store)),
            None,
        )
        .unwrap();

        // All three collisions must be reported cleanly without producing a corrupt overlay!
        assert!(
            outcome
                .conflicts
                .iter()
                .any(|c| c.path == "dir_a" && c.reason.contains("file/directory collision")),
            "conflicts: {:?}",
            outcome.conflicts
        );
        assert!(
            outcome
                .conflicts
                .iter()
                .any(|c| c.path == "swap_b" && c.reason.contains("file/directory collision")),
            "conflicts: {:?}",
            outcome.conflicts
        );
        assert!(
            outcome
                .conflicts
                .iter()
                .any(|c| c.path == "new_empty_dir" && c.reason.contains("file/directory collision")),
            "conflicts: {:?}",
            outcome.conflicts
        );
        // Overlay MUST NOT contain any corrupt colliding upserts.
        assert!(!outcome.overlay_on_a.upserts.contains_key("dir_a/f.txt"));
        assert!(!outcome.overlay_on_a.upserts.contains_key("swap_b"));
        assert!(!outcome.overlay_on_a.upserts.contains_key("new_empty_dir"));

        // Unified view over A + overlay_on_a keeps ours intact cleanly!
        let merged = UnifiedVolumeView::new(
            ZeroVmExt4Volume::new(map_a, dyn_store),
            outcome.overlay_on_a,
            Some(cas),
        );
        assert_eq!(merged.read_file("dir_a").unwrap(), b"dir_a is now a file\n");
        assert_eq!(
            merged.read_file("swap_b/inside.txt").unwrap(),
            b"inside swap_b dir\n"
        );
        assert_eq!(merged.stat("new_empty_dir").unwrap().kind, ZeroVmKind::Dir);
    }

    #[test]
    fn unified_grep_skips_deleted_base_files_before_cap_and_list_dir_propagates_storage_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        // Create `a_deleted.txt` with > 4 MiB of matching lines (> MAX_GREP_TOTAL_BYTES)
        // sorted lexicographically BEFORE `z_live.txt`.
        let noisy_line = format!("GREP_TARGET {}\n", "x".repeat(1000));
        let noisy_blob = noisy_line.repeat(4500); // ~4.5 MiB
        fs::write(src.join("a_deleted.txt"), &noisy_blob).unwrap();
        fs::write(src.join("z_live.txt"), b"GREP_TARGET live_survives\n").unwrap();
        fs::write(src.join("sub/entry.txt"), b"in sub\n").unwrap();

        let img = tmp.path().join("grep_cap.ext4");
        create_thin_ext4_from_dir(Some(&src), &img, 32 * 1024 * 1024, 1000, 1000).unwrap();

        let provider = Arc::new(MemChunkProvider::new());
        let map = ingest_into_shared(&img, &provider);
        let vol = ZeroVmExt4Volume::new(Arc::clone(&map), provider.clone());
        let cas = CasStore::new(Arc::new(InMemoryObjectStore::new()));
        let mut view = UnifiedVolumeView::new(vol, OverlayDelta::new(), Some(cas.clone()));

        // Delete `a_deleted.txt` in overlay -> `z_live.txt` MUST still be found!
        view.remove("a_deleted.txt").unwrap();
        let hits = view.grep("GREP_TARGET", false, Some(10), 2).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "z_live.txt");
        assert!(hits[0].text.contains("live_survives"));

        // Propagate storage errors in UnifiedVolumeView::list_dir instead of silently returning empty!
        struct FailAfterN {
            inner: Arc<MemChunkProvider>,
            fail_on_sub: std::sync::atomic::AtomicBool,
        }
        impl ChunkReadProvider for FailAfterN {
            fn read_chunk(
                &self,
                chunk_idx: u32,
                hash: &[u8; 32],
            ) -> Result<Arc<[u8; crate::ext4_chunk_reader::TIERED_CHUNK_SIZE]>> {
                if self.fail_on_sub.load(std::sync::atomic::Ordering::SeqCst) && chunk_idx > 0 {
                    return Err(KelsonError::Storage(
                        "injected chunk io failure".to_string(),
                    ));
                }
                self.inner.read_chunk(chunk_idx, hash)
            }
        }
        let flaky = Arc::new(FailAfterN {
            inner: provider,
            fail_on_sub: std::sync::atomic::AtomicBool::new(false),
        });
        let flaky_view = UnifiedVolumeView::new(
            ZeroVmExt4Volume::new(map, flaky.clone()),
            OverlayDelta::new(),
            Some(cas),
        );
        // Flip failure on for non-chunk-0 reads, then list_dir("") recursive -> must propagate Storage error!
        flaky
            .fail_on_sub
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let err = flaky_view.list_dir("", true).unwrap_err();
        assert!(
            matches!(err, KelsonError::Storage(_)),
            "list_dir must propagate base Storage error, got {err:?}"
        );
    }

    #[test]
    fn three_way_merge_volumes_handles_oversized_files_via_streaming_without_full_read() {
        use std::io::{Seek, SeekFrom, Write};

        let tmp = tempfile::tempdir().unwrap();
        let lca_dir = tmp.path().join("lca_big");
        fs::create_dir_all(&lca_dir).unwrap();
        let size_70m: u64 = 70 * 1024 * 1024;
        {
            let mut f = fs::File::create(lca_dir.join("weights.bin")).unwrap();
            f.set_len(size_70m).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(b"BASE_WEIGHTS_70M").unwrap();
        }

        let img_lca = tmp.path().join("lca_70m.ext4");
        create_thin_ext4_from_dir(Some(&lca_dir), &img_lca, 128 * 1024 * 1024, 1000, 1000).unwrap();

        // Both A and B modify weights.bin differently (both > 64 MiB MAX_FILE_BYTES!).
        let img_a = tmp.path().join("a_70m.ext4");
        let img_b = tmp.path().join("b_70m.ext4");
        copy_sparse(&img_lca, &img_a);
        copy_sparse(&img_lca, &img_b);

        let a_file = tmp.path().join("a_weights.bin");
        {
            let mut f = fs::File::create(&a_file).unwrap();
            f.set_len(size_70m).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(b"OURS_WEIGHTS_70M").unwrap();
        }
        let b_file = tmp.path().join("b_weights.bin");
        {
            let mut f = fs::File::create(&b_file).unwrap();
            f.set_len(size_70m).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(b"THEIRS_WEIGHTS_70M").unwrap();
        }
        run_debugfs(
            &img_a,
            &format!(
                "rm /weights.bin\nwrite \"{}\" /weights.bin\n",
                a_file.display()
            ),
        );
        run_debugfs(
            &img_b,
            &format!(
                "rm /weights.bin\nwrite \"{}\" /weights.bin\n",
                b_file.display()
            ),
        );

        let provider = Arc::new(MemChunkProvider::new());
        let map_lca = ingest_into_shared(&img_lca, &provider);
        let map_a = ingest_into_shared(&img_a, &provider);
        let map_b = ingest_into_shared(&img_b, &provider);
        let dyn_store: Arc<dyn ChunkReadProvider> = provider.clone();
        let cas = CasStore::new(Arc::new(InMemoryObjectStore::new()));

        provider.reset_read_count();
        let outcome = three_way_merge_volumes(
            &cas,
            &VolumeRef::new(Arc::clone(&map_lca), Arc::clone(&dyn_store)),
            &VolumeRef::new(Arc::clone(&map_a), Arc::clone(&dyn_store)),
            &VolumeRef::new(Arc::clone(&map_b), Arc::clone(&dyn_store)),
            None,
        )
        .unwrap();
        assert_eq!(outcome.conflicts.len(), 1);
        assert_eq!(outcome.conflicts[0].path, "weights.bin");
        assert!(
            outcome.conflicts[0]
                .reason
                .contains("binary content conflict")
        );
        // Streaming comparison stops on the VERY FIRST 64 KiB block where bytes differ (never reads 70 MiB!).
        assert!(
            provider.read_count() < 100,
            "oversized merge conflict should short-circuit on block 0, did {} chunk reads",
            provider.read_count()
        );
    }

    #[test]
    fn three_way_binary_and_oversized_single_side_edits_preserve_changes_without_false_conflict() {
        use std::io::{Seek, SeekFrom, Write};

        let tmp = tempfile::tempdir().unwrap();
        let lca_dir = tmp.path().join("lca_bin");
        fs::create_dir_all(&lca_dir).unwrap();
        // Normal binary file (< 64 MiB) containing NUL bytes.
        let orig_bin = b"\x00\x01ORIG_BINARY\xff\x00".to_vec();
        fs::write(lca_dir.join("a_meta_b_edit.bin"), &orig_bin).unwrap();
        fs::write(lca_dir.join("a_edit_b_meta.bin"), &orig_bin).unwrap();
        // Oversized (> 64 MiB) file on LCA + small file that A grows to > 64 MiB.
        let size_70m: u64 = 70 * 1024 * 1024;
        {
            let mut f = fs::File::create(lca_dir.join("shrink.bin")).unwrap();
            f.set_len(size_70m).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(b"\x00LCA_BIG_70M").unwrap();
        }
        fs::write(lca_dir.join("grow.bin"), b"\x00LCA_SMALL").unwrap();

        let img_lca = tmp.path().join("lca.ext4");
        create_thin_ext4_from_dir(Some(&lca_dir), &img_lca, 192 * 1024 * 1024, 1000, 1000).unwrap();

        let img_a = tmp.path().join("a.ext4");
        let img_b = tmp.path().join("b.ext4");
        copy_sparse(&img_lca, &img_a);
        copy_sparse(&img_lca, &img_b);

        let b_new_bin = tmp.path().join("b_new.bin");
        fs::write(&b_new_bin, b"\x00\x02THEIRS_BINARY\xfe").unwrap();
        let a_new_bin = tmp.path().join("a_new.bin");
        fs::write(&a_new_bin, b"\x00\x03OURS_BINARY\xfd").unwrap();
        let b_small = tmp.path().join("b_small.bin");
        fs::write(&b_small, b"\x00SHRUNK_BY_B").unwrap();
        let a_big = tmp.path().join("a_big.bin");
        {
            let mut f = fs::File::create(&a_big).unwrap();
            f.set_len(size_70m).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(b"\x00GROWN_BY_A_70M").unwrap();
        }

        // Branch A:
        // - a_meta_b_edit.bin: ONLY mode changed (0o755), bytes identical to LCA!
        // - a_edit_b_meta.bin: content changed by A!
        // - shrink.bin: ONLY mtime/mode changed (0o755), bytes identical to 70 MiB LCA!
        // - grow.bin: grown to 70 MiB by A!
        run_debugfs(
            &img_a,
            &format!(
                "set_inode_field /a_meta_b_edit.bin mode 0100755\n\
                 rm /a_edit_b_meta.bin\n\
                 write \"{}\" /a_edit_b_meta.bin\n\
                 set_inode_field /shrink.bin mode 0100755\n\
                 rm /grow.bin\n\
                 write \"{}\" /grow.bin\n",
                a_new_bin.display(),
                a_big.display()
            ),
        );

        // Branch B:
        // - a_meta_b_edit.bin: content changed by B!
        // - a_edit_b_meta.bin: ONLY mode changed (0o755), bytes identical to LCA!
        // - shrink.bin: shrunk to 12 bytes by B!
        // - grow.bin: ONLY mtime touched (mode unchanged), bytes identical to LCA!
        run_debugfs(
            &img_b,
            &format!(
                "rm /a_meta_b_edit.bin\n\
                 write \"{}\" /a_meta_b_edit.bin\n\
                 set_inode_field /a_edit_b_meta.bin mode 0100755\n\
                 rm /shrink.bin\n\
                 write \"{}\" /shrink.bin\n\
                 set_inode_field /grow.bin mtime 20261230120000\n",
                b_new_bin.display(),
                b_small.display()
            ),
        );

        let provider = Arc::new(MemChunkProvider::new());
        let map_lca = ingest_into_shared(&img_lca, &provider);
        let map_a = ingest_into_shared(&img_a, &provider);
        let map_b = ingest_into_shared(&img_b, &provider);
        let dyn_store: Arc<dyn ChunkReadProvider> = provider.clone();
        let cas = CasStore::new(Arc::new(InMemoryObjectStore::new()));

        let outcome = three_way_merge_volumes(
            &cas,
            &VolumeRef::new(Arc::clone(&map_lca), Arc::clone(&dyn_store)),
            &VolumeRef::new(Arc::clone(&map_a), Arc::clone(&dyn_store)),
            &VolumeRef::new(Arc::clone(&map_b), Arc::clone(&dyn_store)),
            None,
        )
        .unwrap();
        assert!(
            outcome.conflicts.is_empty(),
            "single-side binary/oversized edits with metadata-only changes on the other branch must merge cleanly, got conflicts: {:?}",
            outcome.conflicts
        );

        let merged = UnifiedVolumeView::new(
            ZeroVmExt4Volume::new(Arc::clone(&map_a), Arc::clone(&dyn_store)),
            outcome.overlay_on_a,
            Some(cas),
        );
        // B's binary edit adopted + A's 0o755 mode preserved!
        assert_eq!(
            merged.read_file("a_meta_b_edit.bin").unwrap(),
            b"\x00\x02THEIRS_BINARY\xfe"
        );
        assert_eq!(
            merged.stat("a_meta_b_edit.bin").unwrap().mode & 0o777,
            0o755
        );
        // A's binary edit kept + B's 0o755 mode merged!
        assert_eq!(
            merged.read_file("a_edit_b_meta.bin").unwrap(),
            b"\x00\x03OURS_BINARY\xfd"
        );
        assert_eq!(
            merged.stat("a_edit_b_meta.bin").unwrap().mode & 0o777,
            0o755
        );
        // Oversized LCA shrunk by B adopted + A's 0o755 mode preserved!
        assert_eq!(merged.read_file("shrink.bin").unwrap(), b"\x00SHRUNK_BY_B");
        assert_eq!(merged.stat("shrink.bin").unwrap().mode & 0o777, 0o755);
        // Oversized file grown by A kept cleanly!
        assert_eq!(merged.stat("grow.bin").unwrap().size, size_70m);
    }

    #[cfg(unix)]
    #[test]
    fn unified_view_list_dir_follows_dir_symlinks_and_enforces_trailing_slash() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src_unified");
        fs::create_dir_all(src.join("base_dir")).unwrap();
        fs::write(src.join("base_dir/f.txt"), b"base-file").unwrap();
        fs::write(src.join("plain.txt"), b"plain-bytes").unwrap();
        symlink("base_dir", src.join("base_dir_link")).unwrap();
        symlink("plain.txt", src.join("base_file_link")).unwrap();

        let img = tmp.path().join("unified_sym.ext4");
        create_thin_ext4_from_dir(Some(&src), &img, 16 * 1024 * 1024, 1000, 1000).unwrap();
        let provider = Arc::new(MemChunkProvider::new());
        let map = ingest_into_shared(&img, &provider);
        let cas = CasStore::new(Arc::new(InMemoryObjectStore::new()));
        let mut view = UnifiedVolumeView::new(
            ZeroVmExt4Volume::new(map, provider),
            OverlayDelta::new(),
            Some(cas),
        );
        view.write_file("ov_file.txt", b"overlay-bytes", 0o644, 1000)
            .unwrap();
        view.write_file("base_dir/ov_child.txt", b"child", 0o644, 1001)
            .unwrap();
        view.write_symlink("ov_dir_link", "base_dir").unwrap();
        view.write_symlink("ov_file_link", "ov_file.txt").unwrap();
        view.write_symlink("ov_slash_file_link", "ov_file.txt/")
            .unwrap();

        // list_dir works on both base and overlay directory symlinks!
        for link in ["base_dir_link", "ov_dir_link"] {
            let paths: BTreeSet<String> = view
                .list_dir(link, false)
                .unwrap()
                .into_iter()
                .map(|e| e.path)
                .collect();
            assert!(paths.contains("base_dir/f.txt"), "{link}: {paths:?}");
            assert!(paths.contains("base_dir/ov_child.txt"), "{link}: {paths:?}");
        }
        assert_eq!(view.stat("ov_dir_link").unwrap().kind, ZeroVmKind::Symlink);
        assert_eq!(view.stat("ov_dir_link/").unwrap().kind, ZeroVmKind::Dir);

        // Trailing `/` and `/.` on regular files (base + overlay) and file symlinks rejected!
        for bad in [
            "plain.txt/",
            "plain.txt/.",
            "ov_file.txt/",
            "ov_file.txt/.",
            "base_file_link/",
            "base_file_link/.",
            "ov_file_link/",
            "ov_file_link/.",
            "ov_slash_file_link",
        ] {
            assert!(
                matches!(view.read_file(bad), Err(KelsonError::InvalidArgument(_))),
                "UnifiedVolumeView::read_file({bad:?}) must reject non-directory"
            );
            if bad != "ov_slash_file_link" {
                assert!(
                    matches!(view.stat(bad), Err(KelsonError::InvalidArgument(_))),
                    "UnifiedVolumeView::stat({bad:?}) must reject non-directory"
                );
            }
        }
    }

    #[test]
    fn three_way_merge_volumes_handles_file_to_dir_replacement_without_abort() {
        let tmp = tempfile::tempdir().unwrap();
        let lca_dir = tmp.path().join("lca");
        fs::create_dir_all(&lca_dir).unwrap();
        fs::write(lca_dir.join("foo"), b"legacy file\n").unwrap();
        fs::write(lca_dir.join("keep.txt"), b"keep\n").unwrap();

        let a_dir = tmp.path().join("a");
        fs::create_dir_all(a_dir.join("foo/sub")).unwrap();
        fs::write(a_dir.join("foo/same.txt"), b"converged\n").unwrap();
        fs::write(a_dir.join("foo/diff.txt"), b"from A\n").unwrap();
        fs::write(a_dir.join("keep.txt"), b"keep\n").unwrap();

        let b_dir = tmp.path().join("b");
        fs::create_dir_all(b_dir.join("foo")).unwrap();
        fs::write(b_dir.join("foo/same.txt"), b"converged\n").unwrap();
        fs::write(b_dir.join("foo/diff.txt"), b"from B\n").unwrap();
        fs::write(b_dir.join("foo/sub"), b"b file colliding with a new dir\n").unwrap();
        fs::write(b_dir.join("keep.txt"), b"keep\n").unwrap();

        let img_lca = tmp.path().join("lca.ext4");
        let img_a = tmp.path().join("a.ext4");
        let img_b = tmp.path().join("b.ext4");
        create_thin_ext4_from_dir(Some(&lca_dir), &img_lca, 16 * 1024 * 1024, 1000, 1000).unwrap();
        create_thin_ext4_from_dir(Some(&a_dir), &img_a, 16 * 1024 * 1024, 1000, 1000).unwrap();
        create_thin_ext4_from_dir(Some(&b_dir), &img_b, 16 * 1024 * 1024, 1000, 1000).unwrap();

        let provider = Arc::new(MemChunkProvider::new());
        let map_lca = ingest_into_shared(&img_lca, &provider);
        let map_a = ingest_into_shared(&img_a, &provider);
        let map_b = ingest_into_shared(&img_b, &provider);
        let dyn_store: Arc<dyn ChunkReadProvider> = provider.clone();

        let cas = CasStore::new(Arc::new(InMemoryObjectStore::new()));
        let outcome = three_way_merge_volumes(
            &cas,
            &VolumeRef::new(map_lca, dyn_store.clone()),
            &VolumeRef::new(map_a.clone(), dyn_store.clone()),
            &VolumeRef::new(map_b, dyn_store.clone()),
            None,
        )
        .expect("file->dir replacement across both branches must not abort merge");

        let conflict_paths: BTreeSet<String> =
            outcome.conflicts.iter().map(|c| c.path.clone()).collect();
        assert!(
            !conflict_paths.contains("foo/same.txt"),
            "identical replacement files must converge cleanly: {:?}",
            outcome.conflicts
        );
        assert!(
            conflict_paths.contains("foo/diff.txt"),
            "divergent replacement files must conflict cleanly: {:?}",
            outcome.conflicts
        );
        assert!(
            conflict_paths.contains("foo/sub"),
            "B file colliding with A brand-new subdir under replaced file must conflict: {:?}",
            outcome.conflicts
        );

        let merged = UnifiedVolumeView::new(
            ZeroVmExt4Volume::new(map_a, dyn_store),
            outcome.overlay_on_a,
            Some(cas),
        );
        assert_eq!(merged.read_file("foo/same.txt").unwrap(), b"converged\n");
        assert_eq!(merged.stat("foo/sub").unwrap().kind, ZeroVmKind::Dir);
    }

    #[cfg(unix)]
    #[test]
    fn three_way_merge_volumes_does_not_follow_lca_intermediate_symlink() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let lca_dir = tmp.path().join("lca_sym");
        fs::create_dir_all(lca_dir.join("real/sub")).unwrap();
        fs::write(lca_dir.join("real/data.txt"), b"hello\n").unwrap();
        fs::write(lca_dir.join("real/sub/inner.txt"), b"inner\n").unwrap();
        symlink("real", lca_dir.join("dir")).unwrap();

        // Both A and B replace symlink `dir` with a real directory `dir/` and create brand-new
        // `dir/data.txt` (A writes "hello\n" which happens to equal `real/data.txt`, B writes "world\n").
        // Additionally, A creates empty brand-new dir `dir/sub/` while B creates file `dir/sub`.
        let a_dir = tmp.path().join("a_sym");
        fs::create_dir_all(a_dir.join("real/sub")).unwrap();
        fs::write(a_dir.join("real/data.txt"), b"hello\n").unwrap();
        fs::write(a_dir.join("real/sub/inner.txt"), b"inner\n").unwrap();
        fs::create_dir_all(a_dir.join("dir/sub")).unwrap();
        fs::write(a_dir.join("dir/data.txt"), b"hello\n").unwrap();

        let b_dir = tmp.path().join("b_sym");
        fs::create_dir_all(b_dir.join("real/sub")).unwrap();
        fs::write(b_dir.join("real/data.txt"), b"hello\n").unwrap();
        fs::write(b_dir.join("real/sub/inner.txt"), b"inner\n").unwrap();
        fs::create_dir_all(b_dir.join("dir")).unwrap();
        fs::write(b_dir.join("dir/data.txt"), b"world\n").unwrap();
        fs::write(b_dir.join("dir/sub"), b"b file over new dir\n").unwrap();

        let img_lca = tmp.path().join("lca_sym.ext4");
        let img_a = tmp.path().join("a_sym.ext4");
        let img_b = tmp.path().join("b_sym.ext4");
        create_thin_ext4_from_dir(Some(&lca_dir), &img_lca, 16 * 1024 * 1024, 1000, 1000).unwrap();
        create_thin_ext4_from_dir(Some(&a_dir), &img_a, 16 * 1024 * 1024, 1000, 1000).unwrap();
        create_thin_ext4_from_dir(Some(&b_dir), &img_b, 16 * 1024 * 1024, 1000, 1000).unwrap();

        let provider = Arc::new(MemChunkProvider::new());
        let map_lca = ingest_into_shared(&img_lca, &provider);
        let map_a = ingest_into_shared(&img_a, &provider);
        let map_b = ingest_into_shared(&img_b, &provider);
        let dyn_store: Arc<dyn ChunkReadProvider> = provider.clone();

        let cas = CasStore::new(Arc::new(InMemoryObjectStore::new()));
        let outcome = three_way_merge_volumes(
            &cas,
            &VolumeRef::new(map_lca, dyn_store.clone()),
            &VolumeRef::new(map_a.clone(), dyn_store.clone()),
            &VolumeRef::new(map_b, dyn_store.clone()),
            None,
        )
        .expect("LCA intermediate symlink replacement must merge without abort");

        let conflict_paths: BTreeSet<String> =
            outcome.conflicts.iter().map(|c| c.path.clone()).collect();
        assert!(
            conflict_paths.contains("dir/data.txt"),
            "must NOT follow LCA symlink dir->real to silently overwrite A with B: {:?}",
            outcome.conflicts
        );
        assert!(
            conflict_paths.contains("dir/sub"),
            "must NOT follow LCA symlink dir->real to let B clobber A brand-new dir: {:?}",
            outcome.conflicts
        );

        let merged = UnifiedVolumeView::new(
            ZeroVmExt4Volume::new(map_a, dyn_store),
            outcome.overlay_on_a,
            Some(cas),
        );
        // A's "hello\n" must NOT have been silently overwritten with plain "world\n".
        let merged_data = String::from_utf8(merged.read_file("dir/data.txt").unwrap()).unwrap();
        assert_ne!(
            merged_data, "world\n",
            "A's dir/data.txt was silently overwritten by B via LCA symlink!"
        );
        assert!(
            merged_data.contains("hello"),
            "A's content must remain preserved in conflict output: {merged_data:?}"
        );
        // A's brand-new dir `dir/sub` must remain a directory (not clobbered by B's file).
        assert_eq!(merged.stat("dir/sub").unwrap().kind, ZeroVmKind::Dir);
    }

    #[test]
    fn unified_volume_view_write_file_rejects_oversized_blob_without_poisoning_overlay() {
        use kelson_core::ObjectStore;

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src_limit");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("base.txt"), b"original base\n").unwrap();

        let img = tmp.path().join("limit.ext4");
        create_thin_ext4_from_dir(Some(&src), &img, 16 * 1024 * 1024, 1000, 1000).unwrap();

        let provider = Arc::new(MemChunkProvider::new());
        let map = ingest_into_shared(&img, &provider);
        let dyn_store: Arc<dyn ChunkReadProvider> = provider;
        let base_vol = ZeroVmExt4Volume::new(map, dyn_store);

        let mem_store = Arc::new(InMemoryObjectStore::new());
        let cas = CasStore::new(mem_store.clone());
        let mut view = UnifiedVolumeView::new(base_vol, OverlayDelta::new(), Some(cas));

        // Writing MAX_CAS_BLOB_BYTES + 1 bytes must fail closed with InvalidArgument,
        // write nothing to CAS, and leave the overlay completely unpoisoned.
        let oversized = vec![0u8; MAX_CAS_BLOB_BYTES + 1];
        let err = view
            .write_file("poison.bin", &oversized, 0o644, 100)
            .expect_err("write_file must reject > MAX_CAS_BLOB_BYTES");
        assert!(
            matches!(err, KelsonError::InvalidArgument(ref msg) if msg.contains("maximum CAS blob size")),
            "expected InvalidArgument for oversized overlay write, got {err:?}"
        );
        assert!(
            view.overlay().is_empty(),
            "rejected oversized write must not persist OverlayUpsert::File or poison overlay"
        );
        assert_eq!(
            mem_store.stats().puts,
            0,
            "rejected oversized write must not write blob to CAS"
        );

        // Existing base file and subsequent valid writes remain readable and healthy.
        assert_eq!(view.read_file("base.txt").unwrap(), b"original base\n");
        assert!(matches!(
            view.read_file("poison.bin"),
            Err(KelsonError::NotFound(_))
        ));

        // Overwriting an existing base file with > MAX_CAS_BLOB_BYTES also leaves base intact.
        let err_overwrite = view
            .write_file("base.txt", &oversized, 0o644, 200)
            .expect_err("oversized overwrite must fail closed");
        assert!(matches!(err_overwrite, KelsonError::InvalidArgument(_)));
        assert!(view.overlay().is_empty());
        assert_eq!(view.read_file("base.txt").unwrap(), b"original base\n");

        // Valid write up to MAX_CAS_BLOB_BYTES succeeds and reads back cleanly.
        let exact = vec![0u8; MAX_CAS_BLOB_BYTES];
        view.write_file("exact_64m.bin", &exact, 0o644, 300)
            .expect("exact MAX_CAS_BLOB_BYTES write_file must succeed");
        let back = view
            .read_file("exact_64m.bin")
            .expect("exact 64 MiB overlay file must read back cleanly");
        assert_eq!(back.len(), MAX_CAS_BLOB_BYTES);
    }
}
