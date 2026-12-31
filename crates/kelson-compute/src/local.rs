use crate::{
    AttachmentHandle, BoxFuture, CommitAttachmentResult, ComputeBackend, ExecChunk, ExecCommand,
    ExecDetailedResult, ExecResult, ExecSpec, ExecStatus, ExecStream, HandoffMetrics, StagedReport,
};
use chrono::Utc;
use kelson_core::{
    Actor, AttachmentId, BranchName, ComputeSpec, KelsonError, NetworkMode, Provenance, Result,
    SnapshotId, SubtreeClass, SubtreePolicy, VersionId, WorkspaceId, validate_identifier,
};
use kelson_fs::{
    FileTree, WorkspaceStore, normalize_dir_path, normalize_rel_path, replay_dir_delta_to_tx,
    trace_symlink_chain_in_map, validate_all_symlink_chains, validate_symlink_target,
};
use kelson_tx::{MachineCheckpoint, TxStore};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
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
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

pub(crate) const MAX_SCRATCH_SCAN_DEPTH: usize = 128;
pub(crate) const MAX_SYMLINK_SCAN_DEPTH: usize = 128;
const MAX_SYMLINK_SCAN_ENTRIES: usize = 200_000;
const MAX_SYMLINK_SCAN_BYTES: usize = 16 * 1024 * 1024;
const MAX_SYMLINK_TARGET_BYTES: usize = 64 * 1024;
const MAX_COPY_DEPTH: usize = MAX_SCRATCH_SCAN_DEPTH;
const MAX_COPY_ENTRIES: usize = 200_000;
const MAX_COPY_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const SCRATCH_STAGE_PREFIX: &str = ".kelson-scratch-stage-";
const SCRATCH_OLD_PREFIX: &str = ".kelson-scratch-old-";
pub(crate) const DEFAULT_MAX_SANDBOX_DURATION_SEC: u64 = 7 * 24 * 3600;
const HARD_MAX_SANDBOX_DURATION_SEC: u64 = 365 * 24 * 3600;

/// Validates a single directory entry name and joins it onto an already-canonical `rel_prefix`,
/// failing closed on non-UTF-8 names, forbidden separators (`/` or `\`, NUL), or any
/// non-canonical relative path (such as leading/trailing whitespace stripped by
/// `normalize_rel_path`).
pub(crate) fn canonical_child_rel(rel_prefix: &str, name: &std::ffi::OsStr) -> Result<String> {
    let name_str = name.to_str().ok_or_else(|| {
        KelsonError::InvalidArgument(format!("non-UTF-8 filename rejected under {rel_prefix:?}"))
    })?;
    if name_str.contains('/') || name_str.contains('\\') || name_str.contains('\0') {
        return Err(KelsonError::InvalidArgument(format!(
            "filename contains forbidden separator/NUL character: {name_str:?}"
        )));
    }
    let raw_rel = if rel_prefix.is_empty() {
        name_str.to_string()
    } else {
        format!("{rel_prefix}/{name_str}")
    };
    let norm = normalize_rel_path(&raw_rel)?;
    if norm != raw_rel {
        return Err(KelsonError::InvalidArgument(format!(
            "non-canonical filename rejected: {raw_rel:?}"
        )));
    }
    Ok(norm)
}

/// Validates that a workspace-relative `Path` is valid UTF-8, free of forbidden characters
/// (including literal `\` on Unix), and already canonical under `normalize_rel_path`.
pub(crate) fn canonical_rel_pathbuf(rel: &Path) -> Result<String> {
    let raw = rel.to_str().ok_or_else(|| {
        KelsonError::InvalidArgument(format!("non-UTF-8 relative path rejected: {rel:?}"))
    })?;
    #[cfg(unix)]
    let candidate = {
        if raw.contains('\\') || raw.contains('\0') {
            return Err(KelsonError::InvalidArgument(format!(
                "relative path contains forbidden separator/NUL character: {raw:?}"
            )));
        }
        raw.to_string()
    };
    #[cfg(not(unix))]
    let candidate = raw.replace('\\', "/");
    let norm = normalize_rel_path(&candidate)?;
    if norm != candidate {
        return Err(KelsonError::InvalidArgument(format!(
            "non-canonical relative path rejected: {candidate:?}"
        )));
    }
    Ok(norm)
}

/// Extracts all normalized symlink `(rel_path, target)` entries directly from an authoritative
/// in-memory [`FileTree`] so deep `State` symlinks are never missed during cross-subtree chain checks.
pub(crate) fn extract_tree_symlinks(tree: &FileTree) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (rel, entry) in &tree.files {
        if let Some(ref target) = entry.symlink_target
            && let Ok(norm) = normalize_rel_path(rel)
        {
            out.insert(norm, target.clone());
        }
    }
    out
}

pub(crate) fn configured_max_duration_sec() -> u64 {
    std::env::var("KELSON_MAX_DURATION_SEC")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(HARD_MAX_SANDBOX_DURATION_SEC))
        .unwrap_or(DEFAULT_MAX_SANDBOX_DURATION_SEC)
}

pub(crate) fn validate_max_duration_sec(max_duration_sec: u64) -> Result<()> {
    let limit = configured_max_duration_sec();
    if max_duration_sec > limit {
        return Err(KelsonError::InvalidArgument(format!(
            "requested max_duration_sec {max_duration_sec} exceeds maximum allowed ({limit})"
        )));
    }
    Ok(())
}

pub(crate) fn create_dir_all_private(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn ws_scratch_bucket(ws_id: &WorkspaceId) -> String {
    let key = VersionId::from_bytes(format!("ws:{}", ws_id.as_str()).as_bytes());
    format!("ws-{}", &key.0[..32])
}

pub(crate) fn scratch_dir_for(
    scratch_root: &Path,
    ws_id: &WorkspaceId,
    branch: &BranchName,
) -> PathBuf {
    let key = VersionId::from_bytes(format!("{}:{branch}", ws_id.as_str()).as_bytes());
    scratch_root
        .join(ws_scratch_bucket(ws_id))
        .join(&key.0[..32])
}

/// Removes all host-cached scratch directories for `ws_id` under `scratch_root`.
/// Called when a workspace's `SubtreePolicy` changes (`PATCH /workspaces/{ws}/policy`) or when
/// a workspace is deleted so stale scratch entries cannot persist across policy transitions.
pub fn prune_workspace_scratch_dir(scratch_root: &Path, ws_id: &WorkspaceId) -> Result<()> {
    validate_identifier("workspace_id", ws_id.as_str(), false)?;
    let Ok(root_md) = fs::symlink_metadata(scratch_root) else {
        return Ok(());
    };
    if root_md.file_type().is_symlink() || !root_md.file_type().is_dir() {
        return Err(KelsonError::InvalidArgument(format!(
            "refusing to prune non-directory or symlink scratch_root {}",
            scratch_root.display()
        )));
    }
    let canonical_root = fs::canonicalize(scratch_root)?;

    let remove_contained = |candidate: PathBuf| -> Result<()> {
        let Ok(md) = fs::symlink_metadata(&candidate) else {
            return Ok(());
        };
        if md.file_type().is_symlink() {
            return Err(KelsonError::InvalidArgument(format!(
                "refusing to remove symlink scratch entry {}",
                candidate.display()
            )));
        }
        let canonical = fs::canonicalize(&candidate)?;
        if !canonical.starts_with(&canonical_root) || canonical == canonical_root {
            return Err(KelsonError::InvalidArgument(format!(
                "scratch entry {} escapes scratch_root {}",
                candidate.display(),
                scratch_root.display()
            )));
        }
        remove_dir_best_effort(&candidate);
        Ok(())
    };

    remove_contained(scratch_root.join(ws_scratch_bucket(ws_id)))?;

    // Also prune legacy flat layout for the default `main` branch if upgrading from older data_dir.
    let legacy_main = VersionId::from_bytes(format!("{}:main", ws_id.as_str()).as_bytes());
    remove_contained(scratch_root.join(&legacy_main.0[..32]))?;
    Ok(())
}

/// Recursively discovers all directories under `root` classified as `SubtreeClass::ScratchBlock`
/// by `policy` (including nested directories such as `apps/web/node_modules`) using an
/// FD-pinned (`O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`) iterative walk bounded by a shared
/// `entries_seen <= max_entries` counter and fail-closed `MAX_SCRATCH_SCAN_DEPTH` (128).
/// Stops descending into matched scratch roots and never follows symlinks.
pub(crate) fn find_scratch_dirs_with_limits(
    root: &Path,
    policy: &SubtreePolicy,
    entries_seen: &mut usize,
    max_entries: usize,
) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    #[cfg(unix)]
    {
        let root_fd = match open_dir_nofollow_readonly(root) {
            Ok(fd) => fd,
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::ENOENT | libc::ELOOP | libc::ENOTDIR)
                ) =>
            {
                return Ok(found);
            }
            Err(err) => return Err(err.into()),
        };
        let root_dev_ino = stat_dev_ino(root_fd.as_raw_fd())?;
        let root_pending = read_dir_entry_names_bounded(
            root_fd.as_raw_fd(),
            entries_seen,
            max_entries,
            "scratch directory scan",
        )?;
        let mut active_ancestors = HashSet::new();
        active_ancestors.insert(root_dev_ino);
        let mut stack = vec![DirWalkFrame {
            name: None,
            fd: Some(root_fd),
            pending: root_pending,
            dev_ino: root_dev_ino,
        }];
        let mut rel_prefixes = vec![String::new()];
        let mut open_fds = 1usize;

        while !stack.is_empty() {
            let Some(next_name) = stack.last_mut().and_then(|f| f.pending.pop()) else {
                let finished = stack.pop().expect("non-empty stack");
                rel_prefixes.pop();
                if finished.fd.is_some() {
                    open_fds -= 1;
                }
                active_ancestors.remove(&finished.dev_ino);
                continue;
            };
            if let Some(s) = next_name.to_str()
                && (s.starts_with(SCRATCH_STAGE_PREFIX) || s.starts_with(SCRATCH_OLD_PREFIX))
            {
                continue;
            }
            let c_name = CString::new(next_name.as_bytes()).map_err(|_| {
                KelsonError::InvalidArgument("directory entry name contains interior NUL".into())
            })?;
            let parent_fd = ensure_top_walk_fd_readonly(&mut stack, &mut open_fds)?;
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    parent_fd,
                    c_name.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOENT) {
                    continue;
                }
                return Err(err.into());
            }
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                continue;
            }

            let parent_rel = rel_prefixes.last().expect("non-empty rel_prefixes");
            let rel = canonical_child_rel(parent_rel, &next_name)?;
            // Frame 0 is root (depth 0); direct children of frame k are at depth k + 1 == stack.len().
            let child_depth = stack.len();
            if child_depth > MAX_SCRATCH_SCAN_DEPTH {
                return Err(KelsonError::InvalidArgument(format!(
                    "scratch directory scan exceeded MAX_SCRATCH_SCAN_DEPTH ({MAX_SCRATCH_SCAN_DEPTH}) at {rel}"
                )));
            }

            if policy.classify(&rel) == SubtreeClass::ScratchBlock {
                found.push(PathBuf::from(&rel));
                continue;
            }

            let child_fd = match open_dir_at_nofollow_readonly(parent_fd, &c_name) {
                Ok(fd) => fd,
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::ENOENT | libc::ELOOP | libc::ENOTDIR)
                    ) =>
                {
                    continue;
                }
                Err(err) => return Err(err.into()),
            };
            let child_dev_ino = stat_dev_ino(child_fd.as_raw_fd())?;
            if !active_ancestors.insert(child_dev_ino) {
                return Err(KelsonError::InvalidArgument(format!(
                    "directory inode cycle detected during scratch directory scan at {rel}"
                )));
            }
            let child_pending = read_dir_entry_names_bounded(
                child_fd.as_raw_fd(),
                entries_seen,
                max_entries,
                "scratch directory scan",
            )?;
            if child_pending.is_empty() {
                active_ancestors.remove(&child_dev_ino);
            } else {
                evict_walk_fds(
                    &mut stack,
                    &mut open_fds,
                    MAX_OPEN_WALK_FDS.saturating_sub(1),
                );
                stack.push(DirWalkFrame {
                    name: Some(c_name),
                    fd: Some(child_fd),
                    pending: child_pending,
                    dev_ino: child_dev_ino,
                });
                rel_prefixes.push(rel);
                open_fds += 1;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let Ok(md) = fs::symlink_metadata(root) else {
            return Ok(found);
        };
        if md.file_type().is_symlink() || !md.file_type().is_dir() {
            return Ok(found);
        }
        let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
        while let Some((dir, parent_rel, depth)) = stack.pop() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                *entries_seen = entries_seen.saturating_add(1);
                if *entries_seen > max_entries {
                    return Err(KelsonError::InvalidArgument(format!(
                        "scratch directory scan exceeded MAX_SCRATCH_SCAN_ENTRIES ({max_entries})"
                    )));
                }
                let name = entry.file_name();
                if let Some(s) = name.to_str()
                    && (s.starts_with(SCRATCH_STAGE_PREFIX) || s.starts_with(SCRATCH_OLD_PREFIX))
                {
                    continue;
                }
                let ft = entry.file_type()?;
                if !ft.is_dir() || ft.is_symlink() {
                    continue;
                }
                let rel = canonical_child_rel(&parent_rel, &name)?;
                let child_depth = depth + 1;
                if child_depth > MAX_SCRATCH_SCAN_DEPTH {
                    return Err(KelsonError::InvalidArgument(format!(
                        "scratch directory scan exceeded MAX_SCRATCH_SCAN_DEPTH ({MAX_SCRATCH_SCAN_DEPTH}) at {rel}"
                    )));
                }
                if policy.classify(&rel) == SubtreeClass::ScratchBlock {
                    found.push(PathBuf::from(&rel));
                } else {
                    stack.push((entry.path(), rel, child_depth));
                }
            }
        }
    }
    found.sort();
    Ok(found)
}

#[cfg(test)]
pub(crate) fn find_scratch_dirs(root: &Path, policy: &SubtreePolicy) -> Result<Vec<PathBuf>> {
    let mut entries_seen = 0usize;
    find_scratch_dirs_with_limits(root, policy, &mut entries_seen, MAX_COPY_ENTRIES)
}

struct CopyBudget {
    entries: usize,
    bytes: u64,
    max_entries: usize,
    max_bytes: u64,
}

impl CopyBudget {
    fn new(max_entries: usize, max_bytes: u64) -> Self {
        Self {
            entries: 0,
            bytes: 0,
            max_entries,
            max_bytes,
        }
    }
}

#[cfg(test)]
impl Default for CopyBudget {
    fn default() -> Self {
        Self::new(MAX_COPY_ENTRIES, MAX_COPY_TOTAL_BYTES)
    }
}

struct SharedScratchCopyState<'a> {
    scan_entries: &'a mut usize,
    budget: &'a mut CopyBudget,
    known_symlinks: &'a mut BTreeMap<String, String>,
    known_symlinks_validated: &'a mut bool,
}

fn collect_copy_symlinks(
    dir: &Path,
    rel_prefix: &str,
    depth: usize,
    entries_seen: &mut usize,
    max_entries: usize,
    symlinks: &mut BTreeMap<String, String>,
) -> Result<()> {
    if depth > MAX_COPY_DEPTH {
        return Err(KelsonError::InvalidArgument(format!(
            "scratch directory nesting exceeds MAX_SCRATCH_SCAN_DEPTH / MAX_COPY_DEPTH ({MAX_COPY_DEPTH})"
        )));
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        *entries_seen = entries_seen.saturating_add(1);
        if *entries_seen > max_entries {
            return Err(KelsonError::InvalidArgument(format!(
                "scratch directory entry count exceeds MAX_COPY_ENTRIES ({max_entries})"
            )));
        }
        let ft = entry.file_type()?;
        let child_rel = canonical_child_rel(rel_prefix, &entry.file_name())?;
        let path = entry.path();
        if ft.is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&path)?.into_string().map_err(|_| {
                    KelsonError::InvalidArgument(format!(
                        "non-UTF-8 symlink target rejected at {child_rel}"
                    ))
                })?;
                symlinks.insert(child_rel, target);
            }
        } else if ft.is_dir() {
            collect_copy_symlinks(
                &path,
                &child_rel,
                depth + 1,
                entries_seen,
                max_entries,
                symlinks,
            )?;
        }
    }
    Ok(())
}

fn copy_regular_file_safe(from: &Path, to: &Path, budget: &mut CopyBudget) -> Result<()> {
    #[cfg(unix)]
    {
        let c_from = CString::new(from.as_os_str().as_bytes())
            .map_err(|_| KelsonError::InvalidArgument("source path contains NUL".into()))?;
        let fd = unsafe {
            libc::open(
                c_from.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Ok(());
            }
            return Err(err.into());
        }
        let mut src_file = fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let md = src_file.metadata()?;
        if !md.file_type().is_file() {
            return Ok(());
        }
        let remaining = budget.max_bytes.saturating_sub(budget.bytes);
        if md.len() > remaining {
            return Err(KelsonError::InvalidArgument(format!(
                "scratch directory size exceeds MAX_COPY_TOTAL_BYTES ({})",
                budget.max_bytes
            )));
        }
        if fs::symlink_metadata(to).is_ok() {
            let _ = fs::remove_file(to);
        }
        let mut dst_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(to)?;
        let mut limited = (&mut src_file).take(remaining.saturating_add(1));
        let copied = std::io::copy(&mut limited, &mut dst_file)?;
        if copied > remaining {
            drop(dst_file);
            let _ = fs::remove_file(to);
            return Err(KelsonError::InvalidArgument(format!(
                "scratch directory size exceeds MAX_COPY_TOTAL_BYTES ({})",
                budget.max_bytes
            )));
        }
        budget.bytes = budget.bytes.saturating_add(copied);
        let mode = md.permissions().mode() & 0o777;
        let _ = dst_file.set_permissions(fs::Permissions::from_mode(mode));
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let md = fs::symlink_metadata(from)?;
        if md.file_type().is_symlink() || !md.file_type().is_file() {
            return Ok(());
        }
        let remaining = budget.max_bytes.saturating_sub(budget.bytes);
        if md.len() > remaining {
            return Err(KelsonError::InvalidArgument(format!(
                "scratch directory size exceeds MAX_COPY_TOTAL_BYTES ({})",
                budget.max_bytes
            )));
        }
        if fs::symlink_metadata(to).is_ok() {
            let _ = fs::remove_file(to);
        }
        let copied = fs::copy(from, to)?;
        budget.bytes = budget.bytes.saturating_add(copied);
        Ok(())
    }
}

/// Non-destructive, bounded recursive directory copy that validates every symlink against
/// `validate_symlink_target` and chained containment checks (stripping any absolute, escaping,
/// or chained-escaping symlinks instead of copying them verbatim), enforces workspace-relative
/// `MAX_SCRATCH_SCAN_DEPTH` / `MAX_COPY_DEPTH` (128), `MAX_COPY_ENTRIES`, and
/// `MAX_COPY_TOTAL_BYTES`, and refuses to follow symlinks or FIFOs.
#[cfg(test)]
pub(crate) fn copy_dir_recursive_validated(
    src: &Path,
    dst: &Path,
    rel_prefix: &str,
    existing_dest_ws_root: Option<&Path>,
) -> Result<()> {
    copy_dir_recursive_validated_with_known_symlinks(
        src,
        dst,
        rel_prefix,
        existing_dest_ws_root,
        None,
    )
}

#[cfg(test)]
pub(crate) fn copy_dir_recursive_validated_with_known_symlinks(
    src: &Path,
    dst: &Path,
    rel_prefix: &str,
    existing_dest_ws_root: Option<&Path>,
    known_existing_symlinks: Option<&BTreeMap<String, String>>,
) -> Result<()> {
    let mut existing_symlinks = match existing_dest_ws_root {
        Some(root) => collect_symlinks_on_disk(root)?,
        None => BTreeMap::new(),
    };
    if let Some(known) = known_existing_symlinks {
        for (rel, target) in known {
            if let Ok(norm) = normalize_rel_path(rel) {
                existing_symlinks
                    .entry(norm)
                    .or_insert_with(|| target.clone());
            }
        }
    }
    let mut scan_entries = 0usize;
    let mut budget = CopyBudget::default();
    let mut known_symlinks_validated = false;
    let mut state = SharedScratchCopyState {
        scan_entries: &mut scan_entries,
        budget: &mut budget,
        known_symlinks: &mut existing_symlinks,
        known_symlinks_validated: &mut known_symlinks_validated,
    };
    copy_dir_recursive_validated_shared(src, dst, rel_prefix, &mut state)
}

/// Copies one scratch root `src` -> `dst` while charging a caller-owned shared `CopyBudget`
/// and `scan_entries` counter across multiple scratch roots, validating symlinks against
/// `state.known_symlinks` without rescanning the destination workspace, and incrementally
/// merging accepted symlinks created in `dst` back into `state.known_symlinks`.
fn copy_dir_recursive_validated_shared(
    src: &Path,
    dst: &Path,
    rel_prefix: &str,
    state: &mut SharedScratchCopyState<'_>,
) -> Result<()> {
    if !rel_prefix.is_empty() {
        let norm_prefix = normalize_rel_path(rel_prefix)?;
        if norm_prefix != rel_prefix {
            return Err(KelsonError::InvalidArgument(format!(
                "non-canonical scratch prefix rejected: {rel_prefix:?}"
            )));
        }
    }
    let initial_depth = if rel_prefix.is_empty() {
        0
    } else {
        rel_prefix.split('/').count()
    };
    if initial_depth > MAX_COPY_DEPTH {
        return Err(KelsonError::InvalidArgument(format!(
            "scratch directory nesting exceeds MAX_SCRATCH_SCAN_DEPTH / MAX_COPY_DEPTH ({MAX_COPY_DEPTH})"
        )));
    }
    *state.scan_entries = state.scan_entries.saturating_add(1);
    if *state.scan_entries > state.budget.max_entries {
        return Err(KelsonError::InvalidArgument(format!(
            "scratch directory entry count exceeds MAX_COPY_ENTRIES ({})",
            state.budget.max_entries
        )));
    }
    let mut src_symlinks = BTreeMap::new();
    collect_copy_symlinks(
        src,
        rel_prefix,
        initial_depth,
        state.scan_entries,
        state.budget.max_entries,
        &mut src_symlinks,
    )?;

    // Build combined symlink map (existing destination workspace symlinks + authoritative
    // FileTree symlinks + previously restored roots + validated source symlinks) and strip any
    // incoming symlink that fails direct target validation OR causes ANY chain in `combined`
    // (including chains originating from existing destination workspace symlinks!) to escape
    // workspace root or loop.
    let mut allowed_symlinks: BTreeMap<String, String> = BTreeMap::new();
    if src_symlinks.is_empty() {
        if !*state.known_symlinks_validated {
            validate_all_symlink_chains(state.known_symlinks)?;
            *state.known_symlinks_validated = true;
        }
    } else {
        let mut combined = state.known_symlinks.clone();
        for (link_rel, target) in &src_symlinks {
            if validate_symlink_target(link_rel, target).is_ok() {
                combined.insert(link_rel.clone(), target.clone());
                allowed_symlinks.insert(link_rel.clone(), target.clone());
            } else {
                tracing::warn!(
                    path = %link_rel,
                    target = %target,
                    "rejecting external/escaping symlink during scratch directory copy"
                );
            }
        }
        loop {
            let mut rejected_chains = BTreeSet::new();
            for link_rel in combined.keys() {
                if let Err((_, visited)) = trace_symlink_chain_in_map(&combined, link_rel) {
                    for hop in visited {
                        if allowed_symlinks.contains_key(&hop) {
                            rejected_chains.insert(hop);
                        }
                    }
                    if allowed_symlinks.contains_key(link_rel) {
                        rejected_chains.insert(link_rel.clone());
                    }
                }
            }
            if rejected_chains.is_empty() {
                break;
            }
            for bad in rejected_chains {
                tracing::warn!(
                    path = %bad,
                    "rejecting chained escaping/looping symlink during scratch directory copy"
                );
                allowed_symlinks.remove(&bad);
                if let Some(orig) = state.known_symlinks.get(&bad) {
                    combined.insert(bad, orig.clone());
                } else {
                    combined.remove(&bad);
                }
            }
        }
        validate_all_symlink_chains(&combined)?;
        *state.known_symlinks_validated = true;
    }

    state.budget.entries = state.budget.entries.saturating_add(1);
    if state.budget.entries > state.budget.max_entries {
        return Err(KelsonError::InvalidArgument(format!(
            "scratch directory entry count exceeds MAX_COPY_ENTRIES ({})",
            state.budget.max_entries
        )));
    }
    let mut created_symlinks = BTreeMap::new();
    copy_dir_recursive_inner(
        src,
        dst,
        rel_prefix,
        initial_depth,
        &allowed_symlinks,
        state.budget,
        &mut created_symlinks,
    )?;
    if !created_symlinks.is_empty() {
        let created_len = created_symlinks.len();
        state.known_symlinks.extend(created_symlinks);
        if created_len != allowed_symlinks.len() {
            *state.known_symlinks_validated = false;
        }
    } else if !allowed_symlinks.is_empty() {
        *state.known_symlinks_validated = false;
    }
    Ok(())
}

fn copy_dir_recursive_inner(
    src: &Path,
    dst: &Path,
    rel_prefix: &str,
    depth: usize,
    allowed_symlinks: &BTreeMap<String, String>,
    budget: &mut CopyBudget,
    created_symlinks: &mut BTreeMap<String, String>,
) -> Result<()> {
    if depth > MAX_COPY_DEPTH {
        return Err(KelsonError::InvalidArgument(format!(
            "scratch directory nesting exceeds MAX_SCRATCH_SCAN_DEPTH / MAX_COPY_DEPTH ({MAX_COPY_DEPTH})"
        )));
    }
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        budget.entries = budget.entries.saturating_add(1);
        if budget.entries > budget.max_entries {
            return Err(KelsonError::InvalidArgument(format!(
                "scratch directory entry count exceeds MAX_COPY_ENTRIES ({})",
                budget.max_entries
            )));
        }
        let ft = entry.file_type()?;
        let from = entry.path();
        let name = entry.file_name();
        let child_rel = canonical_child_rel(rel_prefix, &name)?;
        let to = dst.join(&name);
        if ft.is_symlink() {
            #[cfg(unix)]
            {
                let Some(expected_target) = allowed_symlinks.get(&child_rel) else {
                    continue;
                };
                let target_str = fs::read_link(&from)?.into_string().map_err(|_| {
                    KelsonError::InvalidArgument(format!(
                        "non-UTF-8 symlink target rejected at {child_rel}"
                    ))
                })?;
                if target_str != *expected_target
                    || validate_symlink_target(&child_rel, &target_str).is_err()
                {
                    continue;
                }
                if fs::symlink_metadata(&to).is_ok() {
                    let _ = fs::remove_file(&to);
                }
                std::os::unix::fs::symlink(&target_str, &to)?;
                created_symlinks.insert(child_rel, expected_target.clone());
            }
            #[cfg(not(unix))]
            {
                let _ = (allowed_symlinks, &child_rel, &mut *created_symlinks);
            }
        } else if ft.is_dir() {
            copy_dir_recursive_inner(
                &from,
                &to,
                &child_rel,
                depth + 1,
                allowed_symlinks,
                budget,
                created_symlinks,
            )?;
        } else if ft.is_file() {
            copy_regular_file_safe(&from, &to, budget)?;
        }
    }
    Ok(())
}

/// Safe helper creating intermediate ancestor directories under `root` for `norm_rel` without ever
/// traversing a symlink, and verifying that the resulting canonical parent stays within `root`.
fn ensure_safe_parent_in_root(root: &Path, norm_rel: &str) -> Result<PathBuf> {
    let root_md = fs::symlink_metadata(root)?;
    if root_md.file_type().is_symlink() || !root_md.file_type().is_dir() {
        return Err(KelsonError::InvalidArgument(format!(
            "refusing to use symlink or non-directory root {}",
            root.display()
        )));
    }
    let canonical_root = fs::canonicalize(root)?;
    let mut cur = root.to_path_buf();
    let parts: Vec<&str> = norm_rel.split('/').collect();
    for seg in &parts[..parts.len().saturating_sub(1)] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(md) => {
                if md.file_type().is_symlink() || !md.file_type().is_dir() {
                    return Err(KelsonError::InvalidArgument(format!(
                        "refusing to traverse symlink/non-dir ancestor while handling scratch path {norm_rel}"
                    )));
                }
            }
            Err(_) => {
                fs::create_dir(&cur)?;
            }
        }
    }
    let canonical_parent = fs::canonicalize(&cur)?;
    if !canonical_parent.starts_with(&canonical_root) {
        return Err(KelsonError::InvalidArgument(format!(
            "scratch parent {} escapes root {}",
            cur.display(),
            root.display()
        )));
    }
    Ok(cur)
}

#[cfg(unix)]
fn clear_errno() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        *libc::__errno_location() = 0;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    unsafe {
        *libc::__error() = 0;
    }
}

#[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
fn chmod_inode_via_opath_fd(
    opath_fd: RawFd,
    expected_ifmt: libc::mode_t,
    add_bits: libc::mode_t,
) -> bool {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(opath_fd, &mut st) } != 0 {
        return false;
    }
    if (st.st_mode & libc::S_IFMT) != expected_ifmt {
        return false;
    }
    let mode = st.st_mode & 0o7777;
    if (mode & add_bits) == add_bits {
        return false;
    }
    let Ok(proc_path) = CString::new(format!("/proc/self/fd/{opath_fd}")) else {
        return false;
    };
    unsafe { libc::chmod(proc_path.as_ptr(), mode | add_bits) == 0 }
}

#[cfg(unix)]
pub(crate) fn open_dir_nofollow_readonly(path: &Path) -> std::io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let raw = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw >= 0 {
        // SAFETY: `raw` is a newly opened valid file descriptor owned exclusively here.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(unix)]
pub(crate) fn open_dir_at_nofollow_readonly(
    dir_fd: RawFd,
    c_name: &CStr,
) -> std::io::Result<OwnedFd> {
    let raw = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw >= 0 {
        // SAFETY: `raw` is a newly opened valid file descriptor owned exclusively here.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(unix)]
pub(crate) fn open_dir_nofollow(path: &Path) -> std::io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw = unsafe { libc::open(c_path.as_ptr(), flags) };
    if raw >= 0 {
        // SAFETY: `raw` is a newly opened valid file descriptor owned exclusively here.
        return Ok(unsafe { OwnedFd::from_raw_fd(raw) });
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EACCES) {
        let recovered = {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                let opath_raw = unsafe {
                    libc::open(
                        c_path.as_ptr(),
                        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if opath_raw >= 0 {
                    // SAFETY: `opath_raw` is a valid O_PATH descriptor owned exclusively here.
                    let opath_fd = unsafe { OwnedFd::from_raw_fd(opath_raw) };
                    chmod_inode_via_opath_fd(opath_fd.as_raw_fd(), libc::S_IFDIR, 0o700)
                } else {
                    false
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(
                        libc::AT_FDCWD,
                        c_path.as_ptr(),
                        &mut st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } == 0
                    && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
                {
                    let mode = st.st_mode & 0o7777;
                    (mode & 0o700) != 0o700
                        && unsafe {
                            libc::fchmodat(
                                libc::AT_FDCWD,
                                c_path.as_ptr(),
                                mode | 0o700,
                                libc::AT_SYMLINK_NOFOLLOW,
                            ) == 0
                        }
                } else {
                    false
                }
            }
        };
        if recovered {
            let retry_raw = unsafe { libc::open(c_path.as_ptr(), flags) };
            if retry_raw >= 0 {
                // SAFETY: `retry_raw` is a newly opened valid file descriptor owned exclusively here.
                return Ok(unsafe { OwnedFd::from_raw_fd(retry_raw) });
            }
            return Err(std::io::Error::last_os_error());
        }
    }
    Err(err)
}

#[cfg(unix)]
fn open_dir_at_nofollow(dir_fd: RawFd, c_name: &CStr) -> std::io::Result<OwnedFd> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw = unsafe { libc::openat(dir_fd, c_name.as_ptr(), flags) };
    if raw >= 0 {
        // SAFETY: `raw` is a newly opened valid file descriptor owned exclusively here.
        return Ok(unsafe { OwnedFd::from_raw_fd(raw) });
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EACCES) {
        let recovered = {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                let opath_raw = unsafe {
                    libc::openat(
                        dir_fd,
                        c_name.as_ptr(),
                        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if opath_raw >= 0 {
                    // SAFETY: `opath_raw` is a valid O_PATH descriptor owned exclusively here.
                    let opath_fd = unsafe { OwnedFd::from_raw_fd(opath_raw) };
                    chmod_inode_via_opath_fd(opath_fd.as_raw_fd(), libc::S_IFDIR, 0o700)
                } else {
                    false
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(dir_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
                } == 0
                    && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
                {
                    let mode = st.st_mode & 0o7777;
                    (mode & 0o700) != 0o700
                        && unsafe {
                            libc::fchmodat(
                                dir_fd,
                                c_name.as_ptr(),
                                mode | 0o700,
                                libc::AT_SYMLINK_NOFOLLOW,
                            ) == 0
                        }
                } else {
                    false
                }
            }
        };
        if recovered {
            let retry_raw = unsafe { libc::openat(dir_fd, c_name.as_ptr(), flags) };
            if retry_raw >= 0 {
                // SAFETY: `retry_raw` is a newly opened valid file descriptor owned exclusively here.
                return Ok(unsafe { OwnedFd::from_raw_fd(retry_raw) });
            }
            return Err(std::io::Error::last_os_error());
        }
    }
    Err(err)
}

#[cfg(unix)]
pub(crate) fn read_dir_entry_names(dir_fd: RawFd) -> std::io::Result<Vec<OsString>> {
    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(dup_fd);
        }
        return Err(err);
    }
    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let _guard = DirGuard(dirp);
    unsafe {
        libc::rewinddir(dirp);
    }

    let mut names = Vec::new();
    loop {
        clear_errno();
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error().unwrap_or(0) != 0 {
                return Err(err);
            }
            break;
        }
        let d_name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = d_name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(OsString::from_vec(bytes.to_vec()));
    }
    Ok(names)
}

#[cfg(unix)]
pub(crate) fn read_dir_entry_names_bounded(
    dir_fd: RawFd,
    entries_seen: &mut usize,
    max_entries: usize,
    context: &str,
) -> Result<Vec<OsString>> {
    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(dup_fd);
        }
        return Err(err.into());
    }
    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let _guard = DirGuard(dirp);
    unsafe {
        libc::rewinddir(dirp);
    }

    let mut names = Vec::new();
    loop {
        clear_errno();
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error().unwrap_or(0) != 0 {
                return Err(err.into());
            }
            break;
        }
        let d_name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = d_name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        *entries_seen = entries_seen.saturating_add(1);
        if *entries_seen > max_entries {
            return Err(KelsonError::InvalidArgument(format!(
                "{context} exceeded MAX_SCRATCH_SCAN_ENTRIES ({max_entries})"
            )));
        }
        names.push(OsString::from_vec(bytes.to_vec()));
    }
    Ok(names)
}

#[cfg(unix)]
fn unlink_entry_at(dir_fd: RawFd, c_name: &CStr, flags: libc::c_int) -> std::io::Result<()> {
    if unsafe { libc::unlinkat(dir_fd, c_name.as_ptr(), flags) } == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOENT) {
        return Ok(());
    }
    Err(err)
}

/// Maximum number of simultaneously pinned directory FDs held by iterative FD-pinned
/// cleanup/chmod/chown/scan walks. Keeps open FDs strictly bounded even for arbitrarily deep
/// trees (hundreds or thousands of nested directories) without ever following symlinks.
#[cfg(unix)]
pub(crate) const MAX_OPEN_WALK_FDS: usize = 64;

#[cfg(unix)]
pub(crate) struct DirWalkFrame {
    pub(crate) name: Option<CString>,
    pub(crate) fd: Option<OwnedFd>,
    pub(crate) pending: Vec<OsString>,
    pub(crate) dev_ino: (u64, u64),
}

#[cfg(unix)]
pub(crate) fn dup_dir_fd(fd: RawFd) -> std::io::Result<OwnedFd> {
    let raw = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly duplicated valid file descriptor owned exclusively here.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub(crate) fn stat_dev_ino(fd: RawFd) -> std::io::Result<(u64, u64)> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((st.st_dev as u64, st.st_ino as u64))
}

#[cfg(unix)]
pub(crate) fn evict_walk_fds(stack: &mut [DirWalkFrame], open_fds: &mut usize, max_keep: usize) {
    let target = max_keep.max(1);
    while *open_fds > target {
        if let Some(pos) = stack.iter().skip(1).position(|f| f.fd.is_some()) {
            stack[1 + pos].fd = None;
            *open_fds -= 1;
        } else {
            break;
        }
    }
}

/// Ensures the top frame on `stack` holds an open directory FD, reopening from the deepest
/// still-open ancestor (frame 0 = root is never evicted) while verifying `(st_dev, st_ino)` at
/// every step to guard against concurrent symlink/directory swaps.
#[cfg(unix)]
fn ensure_top_walk_fd_mode(
    stack: &mut [DirWalkFrame],
    open_fds: &mut usize,
    recover_writable: bool,
) -> std::io::Result<RawFd> {
    let top_idx = stack.len() - 1;
    if let Some(ref fd) = stack[top_idx].fd {
        return Ok(fd.as_raw_fd());
    }

    let keep_window = (MAX_OPEN_WALK_FDS / 2).max(1);
    evict_walk_fds(
        &mut stack[..top_idx],
        open_fds,
        MAX_OPEN_WALK_FDS.saturating_sub(keep_window),
    );

    let anchor_idx = (0..top_idx)
        .rev()
        .find(|&i| stack[i].fd.is_some())
        .expect("root frame 0 always retains an open fd");
    let window_start = top_idx
        .saturating_add(1)
        .saturating_sub(keep_window)
        .max(anchor_idx + 1);

    let mut cur_raw = stack[anchor_idx]
        .fd
        .as_ref()
        .expect("anchor frame has open fd")
        .as_raw_fd();
    let mut transient: Option<OwnedFd> = None;

    for (idx, frame) in stack
        .iter_mut()
        .enumerate()
        .take(top_idx + 1)
        .skip(anchor_idx + 1)
    {
        let c_name = frame
            .name
            .as_ref()
            .expect("non-root walk frame has entry name");
        let next_fd = if recover_writable {
            open_dir_at_nofollow(cur_raw, c_name)?
        } else {
            open_dir_at_nofollow_readonly(cur_raw, c_name)?
        };
        let dev_ino = stat_dev_ino(next_fd.as_raw_fd())?;
        if dev_ino != frame.dev_ino {
            return Err(std::io::Error::from_raw_os_error(libc::ESTALE));
        }
        if recover_writable {
            ensure_dir_writable_no_follow(next_fd.as_raw_fd());
        }
        cur_raw = next_fd.as_raw_fd();
        if idx >= window_start {
            frame.fd = Some(next_fd);
            *open_fds += 1;
            transient = None;
        } else {
            transient = Some(next_fd);
        }
    }
    drop(transient);
    Ok(stack[top_idx]
        .fd
        .as_ref()
        .expect("top frame reopened")
        .as_raw_fd())
}

#[cfg(unix)]
fn ensure_top_walk_fd(stack: &mut [DirWalkFrame], open_fds: &mut usize) -> std::io::Result<RawFd> {
    ensure_top_walk_fd_mode(stack, open_fds, true)
}

#[cfg(unix)]
pub(crate) fn ensure_top_walk_fd_readonly(
    stack: &mut [DirWalkFrame],
    open_fds: &mut usize,
) -> std::io::Result<RawFd> {
    ensure_top_walk_fd_mode(stack, open_fds, false)
}

#[cfg(unix)]
fn chmod_regular_file_writable_no_follow(dir_fd: RawFd, c_name: &CStr) {
    let file_raw = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if file_raw >= 0 {
        let file_fd = unsafe { OwnedFd::from_raw_fd(file_raw) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(file_fd.as_raw_fd(), &mut st) } == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
        {
            let mode = st.st_mode & 0o7777;
            if (mode & 0o600) != 0o600 {
                unsafe {
                    libc::fchmod(file_fd.as_raw_fd(), mode | 0o600);
                }
            }
        }
    } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::EACCES) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let opath_raw = unsafe {
                libc::openat(
                    dir_fd,
                    c_name.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if opath_raw >= 0 {
                let opath_fd = unsafe { OwnedFd::from_raw_fd(opath_raw) };
                let _ = chmod_inode_via_opath_fd(opath_fd.as_raw_fd(), libc::S_IFREG, 0o600);
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstatat(dir_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
                == 0
                && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
            {
                let mode = st.st_mode & 0o7777;
                if (mode & 0o600) != 0o600 {
                    unsafe {
                        libc::fchmodat(
                            dir_fd,
                            c_name.as_ptr(),
                            mode | 0o600,
                            libc::AT_SYMLINK_NOFOLLOW,
                        );
                    }
                }
            }
        }
    }
}

/// Iteratively removes all contents of `dir_fd` using FD-pinned `O_NOFOLLOW | O_DIRECTORY`
/// traversal with `EACCES` `0o700` recovery and a strictly bounded open-FD window so arbitrarily
/// deep directory trees (beyond depth 64/128 or `RLIMIT_NOFILE`) are cleaned cleanly without
/// leaking workdirs or breaking `discard_staged()`.
#[cfg(unix)]
fn remove_dir_contents_fd(dir_fd: RawFd, _depth: usize) -> Result<()> {
    let root_fd = dup_dir_fd(dir_fd)?;
    ensure_dir_writable_no_follow(root_fd.as_raw_fd());
    let root_dev_ino = stat_dev_ino(root_fd.as_raw_fd())?;
    let root_pending = read_dir_entry_names(root_fd.as_raw_fd())?;

    let mut active_ancestors = HashSet::new();
    active_ancestors.insert(root_dev_ino);
    let mut stack = vec![DirWalkFrame {
        name: None,
        fd: Some(root_fd),
        pending: root_pending,
        dev_ino: root_dev_ino,
    }];
    let mut open_fds = 1usize;

    while let Some(next_name) = stack.last_mut().and_then(|f| f.pending.pop()) {
        let c_name = CString::new(next_name.as_bytes()).map_err(|_| {
            KelsonError::InvalidArgument("directory entry name contains interior NUL".into())
        })?;
        let parent_fd = ensure_top_walk_fd(&mut stack, &mut open_fds)?;
        match open_dir_at_nofollow(parent_fd, &c_name) {
            Ok(child_fd) => {
                let child_dev_ino = stat_dev_ino(child_fd.as_raw_fd())?;
                if !active_ancestors.insert(child_dev_ino) {
                    return Err(KelsonError::InvalidArgument(
                        "directory inode cycle detected during removal".into(),
                    ));
                }
                ensure_dir_writable_no_follow(child_fd.as_raw_fd());
                let child_pending = read_dir_entry_names(child_fd.as_raw_fd())?;
                if child_pending.is_empty() {
                    drop(child_fd);
                    active_ancestors.remove(&child_dev_ino);
                    if let Err(err) = unlink_entry_at(parent_fd, &c_name, libc::AT_REMOVEDIR) {
                        if err.raw_os_error() == Some(libc::ENOTDIR) {
                            unlink_entry_at(parent_fd, &c_name, 0)?;
                        } else {
                            return Err(err.into());
                        }
                    }
                } else {
                    evict_walk_fds(
                        &mut stack,
                        &mut open_fds,
                        MAX_OPEN_WALK_FDS.saturating_sub(1),
                    );
                    stack.push(DirWalkFrame {
                        name: Some(c_name),
                        fd: Some(child_fd),
                        pending: child_pending,
                        dev_ino: child_dev_ino,
                    });
                    open_fds += 1;
                }
            }
            Err(err) => match err.raw_os_error() {
                Some(libc::ENOENT) => {}
                Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                    unlink_entry_at(parent_fd, &c_name, 0)?;
                }
                Some(libc::EACCES) => {
                    let mut st: libc::stat = unsafe { std::mem::zeroed() };
                    if unsafe {
                        libc::fstatat(
                            parent_fd,
                            c_name.as_ptr(),
                            &mut st,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    } == 0
                    {
                        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                            unlink_entry_at(parent_fd, &c_name, 0)?;
                        } else {
                            unlink_entry_at(parent_fd, &c_name, libc::AT_REMOVEDIR)?;
                        }
                    } else {
                        return Err(err.into());
                    }
                }
                _ => return Err(err.into()),
            },
        }

        // Unwind any completed child directories bottom-up so each emptied dir is removed
        // immediately after its last child is unlinked.
        while stack.last().is_some_and(|f| f.pending.is_empty()) {
            let finished = stack.pop().expect("non-empty stack");
            if finished.fd.is_some() {
                open_fds -= 1;
                drop(finished.fd);
            }
            active_ancestors.remove(&finished.dev_ino);
            if let Some(c_name) = finished.name {
                let parent_fd = ensure_top_walk_fd(&mut stack, &mut open_fds)?;
                if let Err(err) = unlink_entry_at(parent_fd, &c_name, libc::AT_REMOVEDIR) {
                    if err.raw_os_error() == Some(libc::ENOTDIR) {
                        unlink_entry_at(parent_fd, &c_name, 0)?;
                    } else {
                        return Err(err.into());
                    }
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn remove_dir_best_effort(path: &Path) {
    #[cfg(unix)]
    {
        make_tree_writable_best_effort(path, 0);
        if let Ok(fd) = open_dir_nofollow(path) {
            let _ = remove_dir_contents_fd(fd.as_raw_fd(), 0);
            drop(fd);
            let _ = fs::remove_dir(path);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = fs::remove_dir_all(path);
    }
}

/// Iteratively restores owner-writable permissions across a directory tree rooted at `dir_fd`
/// without following symlinks and with a strictly bounded open-FD window (no fixed depth cap).
#[cfg(unix)]
fn make_tree_writable_iterative_fd(dir_fd: RawFd, include_files: bool) {
    let Ok(root_fd) = dup_dir_fd(dir_fd) else {
        return;
    };
    ensure_dir_writable_no_follow(root_fd.as_raw_fd());
    let Ok(root_dev_ino) = stat_dev_ino(root_fd.as_raw_fd()) else {
        return;
    };
    let Ok(root_pending) = read_dir_entry_names(root_fd.as_raw_fd()) else {
        return;
    };

    let mut visited_dirs = HashSet::new();
    visited_dirs.insert(root_dev_ino);
    let mut stack = vec![DirWalkFrame {
        name: None,
        fd: Some(root_fd),
        pending: root_pending,
        dev_ino: root_dev_ino,
    }];
    let mut open_fds = 1usize;

    while !stack.is_empty() {
        let Some(next_name) = stack.last_mut().and_then(|f| f.pending.pop()) else {
            let finished = stack.pop().expect("non-empty stack");
            if finished.fd.is_some() {
                open_fds -= 1;
            }
            continue;
        };
        let Ok(c_name) = CString::new(next_name.as_bytes()) else {
            continue;
        };
        let Ok(parent_fd) = ensure_top_walk_fd(&mut stack, &mut open_fds) else {
            let aborted = stack.pop().expect("non-empty stack");
            if aborted.fd.is_some() {
                open_fds -= 1;
            }
            continue;
        };
        match open_dir_at_nofollow(parent_fd, &c_name) {
            Ok(child_fd) => {
                let Ok(child_dev_ino) = stat_dev_ino(child_fd.as_raw_fd()) else {
                    continue;
                };
                if !visited_dirs.insert(child_dev_ino) {
                    continue;
                }
                ensure_dir_writable_no_follow(child_fd.as_raw_fd());
                let Ok(child_pending) = read_dir_entry_names(child_fd.as_raw_fd()) else {
                    continue;
                };
                if !child_pending.is_empty() {
                    evict_walk_fds(
                        &mut stack,
                        &mut open_fds,
                        MAX_OPEN_WALK_FDS.saturating_sub(1),
                    );
                    stack.push(DirWalkFrame {
                        name: Some(c_name),
                        fd: Some(child_fd),
                        pending: child_pending,
                        dev_ino: child_dev_ino,
                    });
                    open_fds += 1;
                }
            }
            Err(err)
                if include_files
                    && matches!(err.raw_os_error(), Some(libc::ENOTDIR) | Some(libc::EACCES)) =>
            {
                chmod_regular_file_writable_no_follow(parent_fd, &c_name);
            }
            Err(_) => {}
        }
    }
}

#[cfg(unix)]
fn make_tree_writable_best_effort_fd(dir_fd: RawFd, _depth: usize) {
    make_tree_writable_iterative_fd(dir_fd, true);
}

#[cfg(unix)]
fn make_tree_writable_best_effort(dir: &Path, depth: usize) {
    if let Ok(fd) = open_dir_nofollow(dir) {
        make_tree_writable_best_effort_fd(fd.as_raw_fd(), depth);
    }
}

/// Restores all cached scratch directories (top-level and nested per `policy`) into `workdir`
/// via non-destructive copy so concurrent attachments on the same workspace remain fully isolated.
#[cfg(test)]
pub(crate) fn restore_scratch_dirs(
    scratch_dir: &Path,
    workdir: &Path,
    policy: &SubtreePolicy,
) -> Result<()> {
    restore_scratch_dirs_with_known_symlinks(scratch_dir, workdir, policy, None)
}

pub(crate) fn restore_scratch_dirs_with_known_symlinks(
    scratch_dir: &Path,
    workdir: &Path,
    policy: &SubtreePolicy,
    known_state_symlinks: Option<&BTreeMap<String, String>>,
) -> Result<()> {
    restore_scratch_dirs_with_limits(
        scratch_dir,
        workdir,
        policy,
        known_state_symlinks,
        MAX_COPY_ENTRIES,
        MAX_COPY_ENTRIES,
        MAX_COPY_TOTAL_BYTES,
        MAX_SYMLINK_SCAN_ENTRIES,
    )
}

#[allow(clippy::too_many_arguments)]
fn restore_scratch_dirs_with_limits(
    scratch_dir: &Path,
    workdir: &Path,
    policy: &SubtreePolicy,
    known_state_symlinks: Option<&BTreeMap<String, String>>,
    max_scan_entries: usize,
    max_copy_entries: usize,
    max_copy_bytes: u64,
    max_symlink_scan_entries: usize,
) -> Result<()> {
    let Ok(s_md) = fs::symlink_metadata(scratch_dir) else {
        return Ok(());
    };
    if s_md.file_type().is_symlink() || !s_md.file_type().is_dir() {
        return Err(KelsonError::InvalidArgument(format!(
            "refusing to restore from symlink or non-directory scratch_dir {}",
            scratch_dir.display()
        )));
    }
    let canonical_scratch = fs::canonicalize(scratch_dir)?;
    let canonical_workdir = fs::canonicalize(workdir)?;
    let mut discover_entries = 0usize;
    let dirs = find_scratch_dirs_with_limits(
        scratch_dir,
        policy,
        &mut discover_entries,
        max_scan_entries,
    )?;
    if dirs.is_empty() {
        return Ok(());
    }

    // Share a SINGLE `CopyBudget` and `scan_entries` counter across all restored scratch roots,
    // and lazily scan `workdir` symlinks AT MOST ONCE before copying the first missing root
    // (incrementally merging accepted symlinks from each restored root so multi-root restores
    // neither suffer O(K^2 * M) lstat amplification nor brick `attach()` on `MAX_SYMLINK_SCAN_ENTRIES`).
    let mut scan_entries = 0usize;
    let mut budget = CopyBudget::new(max_copy_entries, max_copy_bytes);
    let mut known_symlinks: Option<BTreeMap<String, String>> = None;
    let mut known_symlinks_validated = false;

    for rel in dirs {
        let norm_rel = canonical_rel_pathbuf(&rel)?;
        ensure_no_symlink_ancestors_in_dir(scratch_dir, &norm_rel)?;
        ensure_no_symlink_ancestors_in_dir(workdir, &norm_rel)?;

        let src = scratch_dir.join(&norm_rel);
        let dst = workdir.join(&norm_rel);
        let Ok(src_md) = fs::symlink_metadata(&src) else {
            continue;
        };
        if src_md.file_type().is_symlink() || !src_md.file_type().is_dir() {
            continue;
        }
        let canonical_src = fs::canonicalize(&src)?;
        if !canonical_src.starts_with(&canonical_scratch) {
            return Err(KelsonError::InvalidArgument(format!(
                "scratch source {norm_rel} escapes scratch_dir"
            )));
        }
        if let Ok(dst_md) = fs::symlink_metadata(&dst) {
            if dst_md.file_type().is_symlink() {
                return Err(KelsonError::InvalidArgument(format!(
                    "refusing to restore scratch over symlink destination {norm_rel}"
                )));
            }
            continue;
        }
        let parent = ensure_safe_parent_in_root(workdir, &norm_rel)?;
        if !fs::canonicalize(&parent)?.starts_with(&canonical_workdir) {
            return Err(KelsonError::InvalidArgument(format!(
                "scratch restore parent escapes workdir for {norm_rel}"
            )));
        }

        let known_map = match known_symlinks {
            Some(ref mut map) => map,
            None => {
                let mut map = collect_symlinks_on_disk_with_limits(
                    workdir,
                    MAX_SYMLINK_SCAN_DEPTH,
                    max_symlink_scan_entries,
                    MAX_SYMLINK_SCAN_BYTES,
                )?;
                if let Some(known) = known_state_symlinks {
                    for (k_rel, target) in known {
                        if let Ok(norm) = normalize_rel_path(k_rel) {
                            map.entry(norm).or_insert_with(|| target.clone());
                        }
                    }
                }
                known_symlinks.insert(map)
            }
        };

        let mut state = SharedScratchCopyState {
            scan_entries: &mut scan_entries,
            budget: &mut budget,
            known_symlinks: known_map,
            known_symlinks_validated: &mut known_symlinks_validated,
        };
        copy_dir_recursive_validated_shared(&src, &dst, &norm_rel, &mut state)?;
    }
    Ok(())
}

/// Persists all scratch directories (top-level and nested per `policy`) from `workdir` into
/// `scratch_dir` using atomic stage-then-swap so `scratch_dir` is never left partially written.
pub(crate) fn save_scratch_dirs(
    workdir: &Path,
    scratch_dir: &Path,
    policy: &SubtreePolicy,
) -> Result<()> {
    save_scratch_dirs_with_limits(
        workdir,
        scratch_dir,
        policy,
        MAX_COPY_ENTRIES,
        MAX_COPY_ENTRIES,
        MAX_COPY_TOTAL_BYTES,
    )
}

fn save_scratch_dirs_with_limits(
    workdir: &Path,
    scratch_dir: &Path,
    policy: &SubtreePolicy,
    max_scan_entries: usize,
    max_copy_entries: usize,
    max_copy_bytes: u64,
) -> Result<()> {
    let mut discover_entries = 0usize;
    let dirs =
        find_scratch_dirs_with_limits(workdir, policy, &mut discover_entries, max_scan_entries)?;
    if dirs.is_empty() {
        if let Ok(s_md) = fs::symlink_metadata(scratch_dir) {
            if s_md.file_type().is_symlink() || !s_md.file_type().is_dir() {
                return Err(KelsonError::InvalidArgument(format!(
                    "refusing to clear symlink or non-directory scratch_dir {}",
                    scratch_dir.display()
                )));
            }
            remove_dir_best_effort(scratch_dir);
        }
        return Ok(());
    }
    create_dir_all_private(scratch_dir)?;
    let s_md = fs::symlink_metadata(scratch_dir)?;
    if s_md.file_type().is_symlink() || !s_md.file_type().is_dir() {
        return Err(KelsonError::InvalidArgument(format!(
            "refusing to save into symlink or non-directory scratch_dir {}",
            scratch_dir.display()
        )));
    }
    let canonical_scratch = fs::canonicalize(scratch_dir)?;
    let canonical_workdir = fs::canonicalize(workdir)?;

    struct StagedRoot {
        norm_rel: String,
        parent: PathBuf,
        nonce: String,
        stage: PathBuf,
        dst: PathBuf,
        committed: bool,
    }
    impl Drop for StagedRoot {
        fn drop(&mut self) {
            if !self.committed && fs::symlink_metadata(&self.stage).is_ok() {
                remove_dir_best_effort(&self.stage);
            }
        }
    }

    // Stage all scratch roots under a SINGLE shared `CopyBudget`, `scan_entries`, and cross-root
    // `known_symlinks` set BEFORE swapping any root into `scratch_dir`, so a cap or validation
    // error on a later root cleans up all staged directories and leaves existing cached roots intact.
    let mut scan_entries = 0usize;
    let mut budget = CopyBudget::new(max_copy_entries, max_copy_bytes);
    let mut known_symlinks = BTreeMap::new();
    let mut known_symlinks_validated = true;
    let mut staged: Vec<StagedRoot> = Vec::new();

    for rel in dirs {
        let norm_rel = canonical_rel_pathbuf(&rel)?;
        ensure_no_symlink_ancestors_in_dir(workdir, &norm_rel)?;
        ensure_no_symlink_ancestors_in_dir(scratch_dir, &norm_rel)?;

        let src = workdir.join(&norm_rel);
        let Ok(src_md) = fs::symlink_metadata(&src) else {
            continue;
        };
        if src_md.file_type().is_symlink() || !src_md.file_type().is_dir() {
            continue;
        }
        if !fs::canonicalize(&src)?.starts_with(&canonical_workdir) {
            return Err(KelsonError::InvalidArgument(format!(
                "scratch source {norm_rel} escapes workdir"
            )));
        }

        let parent = ensure_safe_parent_in_root(scratch_dir, &norm_rel)?;
        if !fs::canonicalize(&parent)?.starts_with(&canonical_scratch) {
            return Err(KelsonError::InvalidArgument(format!(
                "scratch destination parent escapes scratch_dir for {norm_rel}"
            )));
        }
        let dst = scratch_dir.join(&norm_rel);
        if let Ok(dst_md) = fs::symlink_metadata(&dst)
            && dst_md.file_type().is_symlink()
        {
            return Err(KelsonError::InvalidArgument(format!(
                "refusing to overwrite symlink scratch destination {norm_rel}"
            )));
        }

        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let stage = parent.join(format!("{SCRATCH_STAGE_PREFIX}{nonce}"));
        let mut state = SharedScratchCopyState {
            scan_entries: &mut scan_entries,
            budget: &mut budget,
            known_symlinks: &mut known_symlinks,
            known_symlinks_validated: &mut known_symlinks_validated,
        };
        if let Err(e) = copy_dir_recursive_validated_shared(&src, &stage, &norm_rel, &mut state) {
            remove_dir_best_effort(&stage);
            return Err(e);
        }
        staged.push(StagedRoot {
            norm_rel,
            parent,
            nonce,
            stage,
            dst,
            committed: false,
        });
    }

    let mut saved_rels: BTreeSet<String> = BTreeSet::new();
    for item in &mut staged {
        let backup = item
            .parent
            .join(format!("{SCRATCH_OLD_PREFIX}{}", item.nonce));
        let had_existing = fs::symlink_metadata(&item.dst).is_ok();
        if had_existing && fs::rename(&item.dst, &backup).is_err() {
            remove_dir_best_effort(&item.dst);
        }
        if let Err(e) = fs::rename(&item.stage, &item.dst) {
            if fs::symlink_metadata(&backup).is_ok() {
                let _ = fs::rename(&backup, &item.dst);
            }
            return Err(e.into());
        }
        item.committed = true;
        if fs::symlink_metadata(&backup).is_ok() {
            remove_dir_best_effort(&backup);
        }
        saved_rels.insert(item.norm_rel.clone());
    }

    // Prune any previously cached scratch directories that were deleted in `workdir`.
    let mut prune_entries = 0usize;
    if let Ok(cached_dirs) =
        find_scratch_dirs_with_limits(scratch_dir, policy, &mut prune_entries, max_scan_entries)
    {
        for cached in cached_dirs {
            let Ok(norm_rel) = canonical_rel_pathbuf(&cached) else {
                continue;
            };
            if saved_rels.contains(&norm_rel) {
                continue;
            }
            if ensure_no_symlink_ancestors_in_dir(scratch_dir, &norm_rel).is_err() {
                continue;
            }
            let stale = scratch_dir.join(&norm_rel);
            if let Ok(md) = fs::symlink_metadata(&stale)
                && !md.file_type().is_symlink()
                && md.file_type().is_dir()
            {
                remove_dir_best_effort(&stale);
            }
        }
    }
    Ok(())
}

pub(crate) fn prepare_scratch_dir_private(
    scratch_root: &Path,
    ws_id: &WorkspaceId,
    branch: &BranchName,
) -> Result<PathBuf> {
    create_dir_all_private(scratch_root)?;
    let bucket = scratch_root.join(ws_scratch_bucket(ws_id));
    create_dir_all_private(&bucket)?;
    let sdir = scratch_dir_for(scratch_root, ws_id, branch);
    if fs::symlink_metadata(&sdir).is_ok() {
        #[cfg(unix)]
        let _ = fs::set_permissions(&sdir, fs::Permissions::from_mode(0o700));
    }
    Ok(sdir)
}

/// Ensures a real (non-symlink) directory has `u+rwx` (`0o700`) permission bits so read-only
/// directories (e.g. `0o555` Go module caches or user-chmodded directories) can be enumerated,
/// have children unlinked, and be removed cleanly during `discard_staged`.
#[cfg(unix)]
fn ensure_dir_writable_no_follow(dir_fd: RawFd) {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(dir_fd, &mut st) } == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
    {
        let mode = st.st_mode & 0o7777;
        if (mode & 0o700) != 0o700 {
            unsafe {
                libc::fchmod(dir_fd, mode | 0o700);
            }
        }
    }
}

#[cfg(not(unix))]
fn ensure_dir_writable_no_follow(_dir: &Path) {}

#[cfg(unix)]
fn make_tree_dirs_writable_no_follow(dir_fd: RawFd, _depth: usize) {
    make_tree_writable_iterative_fd(dir_fd, false);
}

#[cfg(not(unix))]
fn make_tree_dirs_writable_no_follow(_dir: &Path, _depth: usize) {}

/// RAII guard that deletes a newly forked `resume/*` branch if checkpoint resume fails or is
/// cancelled before `attach_inner` completes.
pub(crate) struct ResumeBranchGuard<'a> {
    ws_store: &'a WorkspaceStore,
    ws_id: &'a WorkspaceId,
    branch: &'a BranchName,
    armed: bool,
}

impl<'a> ResumeBranchGuard<'a> {
    pub(crate) fn new(
        ws_store: &'a WorkspaceStore,
        ws_id: &'a WorkspaceId,
        branch: &'a BranchName,
    ) -> Self {
        Self {
            ws_store,
            ws_id,
            branch,
            armed: true,
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ResumeBranchGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.ws_store.delete_branch(self.ws_id, self.branch);
        }
    }
}

/// Removes all non-scratch files/symlinks/directories under `root` while preserving both
/// top-level and nested scratch directories matched by `policy` (e.g. `apps/web/node_modules`).
pub(crate) fn wipe_non_scratch_tree(root: &Path, policy: &SubtreePolicy) -> Result<()> {
    #[cfg(unix)]
    {
        let root_fd = open_dir_nofollow(root).map_err(|err| {
            if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
                KelsonError::InvalidArgument(format!(
                    "refusing to wipe symlink or non-directory root {}",
                    root.display()
                ))
            } else {
                err.into()
            }
        })?;
        let _ = wipe_non_scratch_inner(root_fd.as_raw_fd(), "", 0, policy)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = wipe_non_scratch_inner(root, root, 0, policy)?;
        Ok(())
    }
}

#[cfg(unix)]
fn wipe_non_scratch_inner(
    dir_fd: RawFd,
    rel_prefix: &str,
    depth: usize,
    policy: &SubtreePolicy,
) -> Result<bool> {
    if depth > MAX_SCRATCH_SCAN_DEPTH {
        return Ok(false);
    }
    ensure_dir_writable_no_follow(dir_fd);
    let mut has_scratch = false;
    for name in read_dir_entry_names(dir_fd)? {
        let name_str = name.to_string_lossy();
        let rel = if rel_prefix.is_empty() {
            name_str.into_owned()
        } else {
            format!("{rel_prefix}/{name_str}")
        };
        let c_name = CString::new(name.as_bytes()).map_err(|_| {
            KelsonError::InvalidArgument("directory entry name contains interior NUL".into())
        })?;
        if policy.classify(&rel) == SubtreeClass::ScratchBlock {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstatat(dir_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
                == 0
                && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
            {
                has_scratch = true;
                continue;
            }
        }
        match open_dir_at_nofollow(dir_fd, &c_name) {
            Ok(child_fd) => {
                let child_has_scratch = if depth + 1 > MAX_SCRATCH_SCAN_DEPTH {
                    make_tree_dirs_writable_no_follow(child_fd.as_raw_fd(), 0);
                    remove_dir_contents_fd(child_fd.as_raw_fd(), 0)?;
                    false
                } else {
                    wipe_non_scratch_inner(child_fd.as_raw_fd(), &rel, depth + 1, policy)?
                };
                if child_has_scratch {
                    has_scratch = true;
                } else {
                    ensure_dir_writable_no_follow(child_fd.as_raw_fd());
                    drop(child_fd);
                    if let Err(err) = unlink_entry_at(dir_fd, &c_name, libc::AT_REMOVEDIR) {
                        if err.raw_os_error() == Some(libc::ENOTDIR) {
                            unlink_entry_at(dir_fd, &c_name, 0)?;
                        } else if matches!(
                            err.raw_os_error(),
                            Some(libc::ENOTEMPTY) | Some(libc::EEXIST) | Some(libc::EACCES)
                        ) {
                            match open_dir_at_nofollow(dir_fd, &c_name) {
                                Ok(retry_fd) => {
                                    make_tree_dirs_writable_no_follow(retry_fd.as_raw_fd(), 0);
                                    remove_dir_contents_fd(retry_fd.as_raw_fd(), 0)?;
                                    drop(retry_fd);
                                    unlink_entry_at(dir_fd, &c_name, libc::AT_REMOVEDIR)?;
                                }
                                Err(open_err) => match open_err.raw_os_error() {
                                    Some(libc::ENOENT) => {}
                                    Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                                        unlink_entry_at(dir_fd, &c_name, 0)?;
                                    }
                                    _ => return Err(err.into()),
                                },
                            }
                        } else {
                            return Err(err.into());
                        }
                    }
                }
            }
            Err(err) => match err.raw_os_error() {
                Some(libc::ENOENT) => {}
                Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                    unlink_entry_at(dir_fd, &c_name, 0)?;
                }
                Some(libc::EACCES) => {
                    let mut st: libc::stat = unsafe { std::mem::zeroed() };
                    if unsafe {
                        libc::fstatat(dir_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
                    } == 0
                    {
                        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                            unlink_entry_at(dir_fd, &c_name, 0)?;
                        } else {
                            unlink_entry_at(dir_fd, &c_name, libc::AT_REMOVEDIR)?;
                        }
                    } else {
                        return Err(err.into());
                    }
                }
                _ => return Err(err.into()),
            },
        }
    }
    Ok(has_scratch)
}

#[cfg(not(unix))]
fn wipe_non_scratch_inner(
    root: &Path,
    dir: &Path,
    depth: usize,
    policy: &SubtreePolicy,
) -> Result<bool> {
    if depth > MAX_SCRATCH_SCAN_DEPTH {
        return Ok(false);
    }
    ensure_dir_writable_no_follow(dir);
    let mut has_scratch = false;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .map_err(|e| KelsonError::Internal(e.to_string()))?
            .to_string_lossy()
            .replace('\\', "/");
        let ft = entry.file_type()?;
        if policy.classify(&rel) == SubtreeClass::ScratchBlock && ft.is_dir() && !ft.is_symlink() {
            has_scratch = true;
            continue;
        }
        if ft.is_dir() && !ft.is_symlink() {
            if wipe_non_scratch_inner(root, &path, depth + 1, policy)? {
                has_scratch = true;
            } else {
                ensure_dir_writable_no_follow(&path);
                if let Err(err) = fs::remove_dir_all(&path) {
                    if err.kind() == std::io::ErrorKind::PermissionDenied {
                        make_tree_dirs_writable_no_follow(&path, 0);
                        fs::remove_dir_all(&path)?;
                    } else {
                        return Err(err.into());
                    }
                }
            }
        } else {
            fs::remove_file(&path)?;
        }
    }
    Ok(has_scratch)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CheckpointOverlayManifest {
    pub version: u32,
    pub checkpoint_id: String,
    pub snapshot_uri: String,
    pub workspace_id: String,
    pub base_version: String,
    pub added_or_modified_files: Vec<String>,
    pub deleted_files: Vec<String>,
    pub added_dirs: Vec<String>,
    pub deleted_dirs: Vec<String>,
    pub symlinks: BTreeMap<String, String>,
    pub file_modes: BTreeMap<String, u32>,
}

pub(crate) struct CheckpointOverlayParams<'a> {
    pub ws_store: &'a WorkspaceStore,
    pub checkpoints_dir: &'a Path,
    pub cp_id: &'a SnapshotId,
    pub snapshot_uri: &'a str,
    pub ws_id: &'a WorkspaceId,
    pub base_version: &'a VersionId,
    pub base_tree: &'a FileTree,
    pub working_tree: &'a FileTree,
}

fn all_tree_dirs(tree: &FileTree) -> BTreeSet<String> {
    let mut dirs = BTreeSet::new();
    for d in &tree.dirs {
        dirs.insert(d.clone());
        let mut cur = d.as_str();
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if !parent.is_empty() {
                dirs.insert(parent.to_string());
            }
            cur = parent;
        }
    }
    for rel in tree.files.keys() {
        let mut cur = rel.as_str();
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if !parent.is_empty() {
                dirs.insert(parent.to_string());
            }
            cur = parent;
        }
    }
    dirs
}

/// Archives uncommitted overlay deltas relative to `base_tree` into a deterministic
/// `<checkpoints_dir>/<cp_id>.tar.gz` file and returns `(archive_path, recorded_snapshot_uri)`.
pub(crate) async fn archive_checkpoint_overlay(
    params: CheckpointOverlayParams<'_>,
) -> Result<(PathBuf, String)> {
    let CheckpointOverlayParams {
        ws_store,
        checkpoints_dir,
        cp_id,
        snapshot_uri,
        ws_id,
        base_version,
        base_tree,
        working_tree,
    } = params;
    create_dir_all_private(checkpoints_dir)?;
    let stage = tempfile::tempdir_in(checkpoints_dir)?;
    let files_root = stage.path().join("files");

    let mut added_or_modified_files = Vec::new();
    let mut symlinks = BTreeMap::new();
    let mut file_modes = BTreeMap::new();
    for (rel, entry) in &working_tree.files {
        if base_tree.files.get(rel) == Some(entry) {
            continue;
        }
        added_or_modified_files.push(rel.clone());
        if let Some(ref target) = entry.symlink_target {
            symlinks.insert(rel.clone(), target.clone());
        } else {
            let dest = files_root.join(rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            let bytes = ws_store.cas().get_bytes(&entry.blob_hash)?;
            fs::write(&dest, bytes)?;
            file_modes.insert(rel.clone(), entry.mode);
            #[cfg(unix)]
            fs::set_permissions(&dest, fs::Permissions::from_mode(entry.mode & 0o777))?;
        }
    }

    let deleted_files: Vec<String> = base_tree
        .files
        .keys()
        .filter(|rel| !working_tree.files.contains_key(*rel))
        .cloned()
        .collect();
    let added_dirs: Vec<String> = working_tree
        .dirs
        .iter()
        .filter(|d| !base_tree.dirs.contains(*d))
        .cloned()
        .collect();
    let base_all_dirs = all_tree_dirs(base_tree);
    let working_all_dirs = all_tree_dirs(working_tree);
    let deleted_dirs: Vec<String> = base_all_dirs
        .difference(&working_all_dirs)
        .cloned()
        .collect();

    let manifest = CheckpointOverlayManifest {
        version: 1,
        checkpoint_id: cp_id.as_str().to_string(),
        snapshot_uri: snapshot_uri.to_string(),
        workspace_id: ws_id.as_str().to_string(),
        base_version: base_version.as_str().to_string(),
        added_or_modified_files,
        deleted_files,
        added_dirs,
        deleted_dirs,
        symlinks,
        file_modes,
    };
    fs::write(
        stage.path().join("manifest.json"),
        serde_json::to_vec_pretty(&manifest)?,
    )?;

    let archive_path = checkpoints_dir.join(format!("{}.tar.gz", cp_id.as_str()));
    let tmp_archive = checkpoints_dir.join(format!(
        ".{}.{}.tar.gz.tmp",
        cp_id.as_str(),
        uuid::Uuid::new_v4().simple()
    ));

    // Prefer deterministic GNU tar flags; fall back cleanly on BSD tar.
    let gnu_out = Command::new("tar")
        .env("GZIP", "-n")
        .args([
            "--sort=name",
            "--mtime=@0",
            "--owner=0",
            "--group=0",
            "--numeric-owner",
            "-czf",
        ])
        .arg(&tmp_archive)
        .arg("-C")
        .arg(stage.path())
        .arg(".")
        .output()
        .await?;
    if !gnu_out.status.success() {
        let _ = fs::remove_file(&tmp_archive);
        let fallback_out = Command::new("tar")
            .env("GZIP", "-n")
            .arg("-czf")
            .arg(&tmp_archive)
            .arg("-C")
            .arg(stage.path())
            .arg(".")
            .output()
            .await?;
        if !fallback_out.status.success() {
            let _ = fs::remove_file(&tmp_archive);
            return Err(KelsonError::ExternalTool(format!(
                "tar checkpoint archive failed: {}",
                String::from_utf8_lossy(&fallback_out.stderr)
            )));
        }
    }
    #[cfg(unix)]
    fs::set_permissions(&tmp_archive, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp_archive, &archive_path)?;

    let recorded_uri = if snapshot_uri.trim().is_empty() {
        format!("file://{}", archive_path.display())
    } else {
        format!("{snapshot_uri}#overlay={}", archive_path.display())
    };
    Ok((archive_path, recorded_uri))
}

pub(crate) fn resolve_checkpoint_archive_path(
    checkpoints_dir: &Path,
    cp_id: &SnapshotId,
    snapshot_uri: &str,
) -> Option<PathBuf> {
    let canonical_root = fs::canonicalize(checkpoints_dir).ok()?;
    let validate = |candidate: PathBuf| -> Option<PathBuf> {
        let canonical = fs::canonicalize(&candidate).ok()?;
        if canonical.starts_with(&canonical_root)
            && canonical != canonical_root
            && canonical.is_file()
        {
            Some(canonical)
        } else {
            None
        }
    };

    let deterministic = checkpoints_dir.join(format!("{}.tar.gz", cp_id.as_str()));
    if let Some(p) = validate(deterministic) {
        return Some(p);
    }
    if let Some(rest) = snapshot_uri.strip_prefix("file://")
        && let Some(p) = validate(PathBuf::from(rest))
    {
        return Some(p);
    }
    if let Some((_, overlay)) = snapshot_uri.rsplit_once("#overlay=")
        && let Some(p) = validate(PathBuf::from(overlay))
    {
        return Some(p);
    }
    None
}

/// Extracts and applies a checkpoint overlay archive onto `workdir`, restoring uncommitted file
/// additions, modifications, deletions, directories, symlinks, and permissions.
#[cfg(test)]
pub(crate) async fn restore_checkpoint_overlay(archive_path: &Path, workdir: &Path) -> Result<()> {
    restore_checkpoint_overlay_with_known_symlinks(archive_path, workdir, None).await
}

/// Extracts and applies a checkpoint overlay archive onto `workdir`, merging any authoritative
/// `known_state_symlinks` from `FileTree` into chained-symlink validation and keeping the map
/// updated with overlay deletions and symlink replacements.
pub(crate) async fn restore_checkpoint_overlay_with_known_symlinks(
    archive_path: &Path,
    workdir: &Path,
    mut known_state_symlinks: Option<&mut BTreeMap<String, String>>,
) -> Result<()> {
    let extract = tempfile::tempdir()?;
    let out = Command::new("tar")
        .arg("-xzf")
        .arg(archive_path)
        .arg("-C")
        .arg(extract.path())
        .output()
        .await?;
    if !out.status.success() {
        return Err(KelsonError::ExternalTool(format!(
            "tar checkpoint extract failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    let manifest_bytes = fs::read(extract.path().join("manifest.json"))?;
    let manifest: CheckpointOverlayManifest = serde_json::from_slice(&manifest_bytes)?;
    if manifest.version != 1 {
        return Err(KelsonError::InvalidArgument(format!(
            "unsupported checkpoint overlay manifest version: {}",
            manifest.version
        )));
    }

    for raw in &manifest.deleted_files {
        let rel = normalize_rel_path(raw)?;
        ensure_no_symlink_ancestors_in_dir(workdir, &rel)?;
        let target = workdir.join(&rel);
        if let Ok(md) = fs::symlink_metadata(&target) {
            if md.file_type().is_dir() && !md.file_type().is_symlink() {
                remove_dir_best_effort(&target);
            } else {
                let _ = fs::remove_file(&target);
            }
        }
        if let Some(ref mut known) = known_state_symlinks {
            let prefix = format!("{rel}/");
            known.retain(|k, _| k != &rel && !k.starts_with(&prefix));
        }
    }

    let mut del_dirs: Vec<String> = Vec::with_capacity(manifest.deleted_dirs.len());
    for raw in &manifest.deleted_dirs {
        let norm = normalize_dir_path(raw)?;
        if !norm.is_empty() {
            del_dirs.push(norm);
        }
    }
    del_dirs.sort_by_key(|d| std::cmp::Reverse(d.len()));
    for dir in del_dirs {
        ensure_no_symlink_ancestors_in_dir(workdir, &dir)?;
        let target = workdir.join(&dir);
        if let Ok(md) = fs::symlink_metadata(&target)
            && md.file_type().is_dir()
            && !md.file_type().is_symlink()
        {
            let _ = fs::remove_dir(&target);
        }
        if let Some(ref mut known) = known_state_symlinks {
            let prefix = format!("{dir}/");
            known.retain(|k, _| k != &dir && !k.starts_with(&prefix));
        }
    }

    for raw in &manifest.added_dirs {
        let norm = normalize_dir_path(raw)?;
        if !norm.is_empty() {
            ensure_no_symlink_ancestors_in_dir(workdir, &norm)?;
            let target = workdir.join(&norm);
            if let Ok(md) = fs::symlink_metadata(&target)
                && md.file_type().is_symlink()
            {
                return Err(KelsonError::InvalidArgument(format!(
                    "refusing to create directory over symlink while restoring checkpoint {norm}"
                )));
            }
            fs::create_dir_all(&target)?;
        }
    }

    // Validate chained symlinks across existing workdir symlinks + authoritative FileTree
    // symlinks + overlay symlinks before writing anything onto disk so multi-link escapes can
    // never be materialized.
    let mut combined_symlinks = collect_symlinks_on_disk(workdir)?;
    if let Some(ref known) = known_state_symlinks {
        for (rel, target) in known.iter() {
            if let Ok(norm) = normalize_rel_path(rel) {
                combined_symlinks
                    .entry(norm)
                    .or_insert_with(|| target.clone());
            }
        }
    }
    for raw in &manifest.added_or_modified_files {
        let rel = normalize_rel_path(raw)?;
        if !manifest.symlinks.contains_key(raw) {
            combined_symlinks.remove(&rel);
        }
    }
    for (raw, link_target) in &manifest.symlinks {
        let rel = normalize_rel_path(raw)?;
        validate_symlink_target(&rel, link_target)?;
        combined_symlinks.insert(rel, link_target.clone());
    }
    validate_all_symlink_chains(&combined_symlinks)?;

    let files_root = extract.path().join("files");
    for raw in &manifest.added_or_modified_files {
        let rel = normalize_rel_path(raw)?;
        ensure_no_symlink_ancestors_in_dir(workdir, &rel)?;
        let dst = workdir.join(&rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Some(link_target) = manifest.symlinks.get(raw) {
            validate_symlink_target(&rel, link_target)?;
            if let Ok(md) = fs::symlink_metadata(&dst) {
                if md.file_type().is_dir() && !md.file_type().is_symlink() {
                    remove_dir_best_effort(&dst);
                } else {
                    let _ = fs::remove_file(&dst);
                }
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink(link_target, &dst)?;
            #[cfg(not(unix))]
            fs::write(&dst, link_target.as_bytes())?;
            if let Some(ref mut known) = known_state_symlinks {
                known.insert(rel, link_target.clone());
            }
        } else {
            let src = files_root.join(&rel);
            if let Ok(md) = fs::symlink_metadata(&dst) {
                if md.file_type().is_dir() && !md.file_type().is_symlink() {
                    remove_dir_best_effort(&dst);
                } else {
                    let _ = fs::remove_file(&dst);
                }
            }
            fs::copy(&src, &dst)?;
            #[cfg(unix)]
            if let Some(&mode) = manifest.file_modes.get(raw) {
                fs::set_permissions(&dst, fs::Permissions::from_mode(mode & 0o777))?;
            }
            if let Some(ref mut known) = known_state_symlinks {
                known.remove(&rel);
            }
        }
    }
    Ok(())
}

pub(crate) fn collect_symlinks_on_disk(root: &Path) -> Result<BTreeMap<String, String>> {
    collect_symlinks_on_disk_with_limits(
        root,
        MAX_SYMLINK_SCAN_DEPTH,
        MAX_SYMLINK_SCAN_ENTRIES,
        MAX_SYMLINK_SCAN_BYTES,
    )
}

pub(crate) fn collect_symlinks_on_disk_with_limits(
    root: &Path,
    max_depth: usize,
    max_entries: usize,
    max_bytes: usize,
) -> Result<BTreeMap<String, String>> {
    #[allow(clippy::too_many_arguments)]
    fn walk(
        dir: &Path,
        rel_prefix: &str,
        depth: usize,
        max_depth: usize,
        max_entries: usize,
        max_bytes: usize,
        entries_seen: &mut usize,
        total_bytes: &mut usize,
        out: &mut BTreeMap<String, String>,
    ) -> Result<()> {
        if depth > max_depth {
            return Err(KelsonError::InvalidArgument(format!(
                "symlink scan exceeded MAX_SYMLINK_SCAN_DEPTH ({max_depth}) at {}",
                dir.display()
            )));
        }
        let rd = fs::read_dir(dir)?;
        for entry_res in rd {
            let entry = entry_res?;
            *entries_seen = entries_seen.saturating_add(1);
            if *entries_seen > max_entries {
                return Err(KelsonError::InvalidArgument(format!(
                    "symlink scan exceeded MAX_SYMLINK_SCAN_ENTRIES ({max_entries})"
                )));
            }
            let child_rel = canonical_child_rel(rel_prefix, &entry.file_name())?;
            let path = entry.path();
            let md = fs::symlink_metadata(&path)?;
            let ft = md.file_type();
            if ft.is_symlink() {
                if md.len() > MAX_SYMLINK_TARGET_BYTES as u64 {
                    return Err(KelsonError::InvalidArgument(format!(
                        "symlink target length {} exceeds {} byte limit at {}",
                        md.len(),
                        MAX_SYMLINK_TARGET_BYTES,
                        path.display()
                    )));
                }
                let target = fs::read_link(&path)?.into_string().map_err(|_| {
                    KelsonError::InvalidArgument(format!(
                        "non-UTF-8 symlink target rejected at {child_rel}"
                    ))
                })?;
                if target.len() > MAX_SYMLINK_TARGET_BYTES {
                    return Err(KelsonError::InvalidArgument(format!(
                        "symlink target length {} exceeds {} byte limit at {child_rel}",
                        target.len(),
                        MAX_SYMLINK_TARGET_BYTES
                    )));
                }
                let entry_bytes = child_rel.len().saturating_add(target.len());
                if total_bytes.saturating_add(entry_bytes) > max_bytes {
                    return Err(KelsonError::InvalidArgument(format!(
                        "symlink scan metadata exceeded MAX_SYMLINK_SCAN_BYTES ({max_bytes})"
                    )));
                }
                *total_bytes = total_bytes.saturating_add(entry_bytes);
                out.insert(child_rel, target);
            } else if ft.is_dir() {
                walk(
                    &path,
                    &child_rel,
                    depth + 1,
                    max_depth,
                    max_entries,
                    max_bytes,
                    entries_seen,
                    total_bytes,
                    out,
                )?;
            }
        }
        Ok(())
    }

    let mut out = BTreeMap::new();
    match fs::symlink_metadata(root) {
        Ok(md) if md.file_type().is_dir() => {}
        Ok(_) => return Ok(out),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e.into()),
    }
    let mut entries_seen = 0usize;
    let mut total_bytes = 0usize;
    walk(
        root,
        "",
        0,
        max_depth,
        max_entries,
        max_bytes,
        &mut entries_seen,
        &mut total_bytes,
        &mut out,
    )?;
    Ok(out)
}

pub(crate) fn ensure_no_symlink_ancestors_in_dir(root: &Path, norm_rel: &str) -> Result<()> {
    let mut cur = root.to_path_buf();
    let parts: Vec<&str> = norm_rel.split('/').collect();
    for seg in &parts[..parts.len().saturating_sub(1)] {
        cur.push(seg);
        if let Ok(md) = fs::symlink_metadata(&cur)
            && md.file_type().is_symlink()
        {
            return Err(KelsonError::InvalidArgument(format!(
                "refusing to traverse symlink ancestor while materializing {norm_rel}"
            )));
        }
    }
    Ok(())
}

/// Sends an `ExecChunk` to an optional bounded `mpsc::Sender` (applying backpressure while
/// respecting `deadline`), or appends to `chunks` when no streaming sink is supplied.
/// Returns `false` if `deadline` expired OR if the streaming receiver disconnected (`SendError`).
pub(crate) async fn emit_exec_chunk(
    chunk: ExecChunk,
    sink: &Option<tokio::sync::mpsc::Sender<ExecChunk>>,
    chunks: &mut Vec<ExecChunk>,
    deadline: Option<tokio::time::Instant>,
) -> bool {
    if let Some(tx) = sink {
        if let Some(d) = deadline {
            match tokio::time::timeout_at(d, tx.send(chunk)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) | Err(_) => return false,
            }
        } else if tx.send(chunk).await.is_err() {
            return false;
        }
    } else {
        chunks.push(chunk);
    }
    true
}

pub(crate) fn make_workdir(run_root: Option<&Path>) -> Result<TempDir> {
    if let Some(root) = run_root {
        create_dir_all_private(root)?;
        Ok(tempfile::tempdir_in(root)?)
    } else {
        Ok(tempfile::tempdir()?)
    }
}

pub fn is_server_secret_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("KELSON_")
        || upper.starts_with("AWS_")
        || upper.starts_with("GCP_")
        || upper.starts_with("CLOUDSDK_")
        || upper.starts_with("AZURE_")
        || upper.starts_with("STRIPE_")
        || upper.ends_with("_TOKEN")
        || upper.ends_with("_SECRET")
        || upper.ends_with("_PASSWORD")
        || upper.ends_with("_API_KEY")
        || upper.ends_with("_PRIVATE_KEY")
        || matches!(
            upper.as_str(),
            "GOOGLE_APPLICATION_CREDENTIALS"
                | "OPENAI_API_KEY"
                | "ANTHROPIC_API_KEY"
                | "GEMINI_API_KEY"
                | "GOOGLE_API_KEY"
                | "GITHUB_TOKEN"
                | "GH_TOKEN"
                | "SSH_AUTH_SOCK"
                | "PGPASSWORD"
                | "DATABASE_URL"
                | "KUBECONFIG"
                | "REDIS_URL"
                | "MYSQL_PWD"
        )
}

pub(crate) fn default_safe_path_for_os(target_os: &str) -> &'static str {
    match target_os {
        "macos" => {
            "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        }
        "windows" => "",
        _ => "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    }
}

pub fn default_safe_path() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        default_safe_path_for_os("macos")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        default_safe_path_for_os("linux")
    }
    #[cfg(not(unix))]
    {
        default_safe_path_for_os("windows")
    }
}

type ScratchLockTable = Mutex<BTreeMap<(WorkspaceId, BranchName), Weak<Mutex<()>>>>;
type ScratchLockMap = Arc<ScratchLockTable>;
type ScratchLockMapWeak = Weak<ScratchLockTable>;

struct ActiveAttachment {
    handle: AttachmentHandle,
    workdir: TempDir,
    base_tree: FileTree,
    base_block_manifest_ref: Option<String>,
    base_scratch_digest: Option<[u8; 32]>,
    policy: SubtreePolicy,
    scratch_dir: Option<PathBuf>,
    ws_lock: Option<Arc<Mutex<()>>>,
    scratch_locks: ScratchLockMapWeak,
    expires_at: Option<Instant>,
    watchdog_abort: Option<tokio::task::AbortHandle>,
    cancel_tx: tokio::sync::watch::Sender<bool>,
    exec_drain_tx: Option<tokio::sync::mpsc::Sender<()>>,
    exec_drain_rx: Option<tokio::sync::mpsc::Receiver<()>>,
    op_drain: Arc<tokio::sync::RwLock<()>>,
    releasing: Arc<AtomicBool>,
    last_scratch_warning: Option<String>,
    released: bool,
}

impl Drop for ActiveAttachment {
    fn drop(&mut self) {
        self.releasing.store(true, Ordering::Release);
        let _ = self.cancel_tx.send(true);
        self.exec_drain_tx.take();
        if let Some(abort) = self.watchdog_abort.take() {
            abort.abort();
        }
        if !self.released {
            if let (Some(scratch_dir), Some(lock)) = (&self.scratch_dir, &self.ws_lock) {
                let _g = lock.lock();
                let _ = save_scratch_dirs(self.workdir.path(), scratch_dir, &self.policy);
            }
            remove_dir_best_effort(self.workdir.path());
        }
        // Release our strong lock handle BEFORE pruning dead weak entries from `scratch_locks`.
        self.ws_lock.take();
        if let Some(locks) = self.scratch_locks.upgrade()
            && let Ok(mut map) = locks.lock()
        {
            map.retain(|_, weak| weak.strong_count() > 0);
        }
    }
}

/// Ensures a spawned process group is SIGKILLed if the enclosing async future is dropped
/// (e.g., when an HTTP client aborts the request mid-command).
struct ProcessGroupGuard {
    pgid: Option<i32>,
}

impl ProcessGroupGuard {
    fn new(pid: Option<u32>) -> Self {
        Self {
            pgid: pid.and_then(|p| i32::try_from(p).ok()),
        }
    }

    fn kill_now(&self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid {
            // Negative pgid kills the entire detached process group (command + descendants).
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = self.pgid;
        }
    }

    fn disarm(&mut self) {
        self.pgid = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_now();
    }
}

pub(crate) async fn wait_for_cancel(rx: &mut tokio::sync::watch::Receiver<bool>) {
    if *rx.borrow_and_update() {
        return;
    }
    loop {
        if rx.changed().await.is_err() {
            return;
        }
        if *rx.borrow_and_update() {
            return;
        }
    }
}

pub(crate) async fn emit_exec_chunk_cancellable(
    chunk: ExecChunk,
    sink: &Option<tokio::sync::mpsc::Sender<ExecChunk>>,
    chunks: &mut Vec<ExecChunk>,
    deadline: Option<tokio::time::Instant>,
    cancel_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> bool {
    tokio::select! {
        ok = emit_exec_chunk(chunk, sink, chunks, deadline) => ok,
        _ = wait_for_cancel(cancel_rx) => false,
    }
}

#[derive(Default)]
struct ResumeContext {
    main_diverged: bool,
    isolated_from_checkpoint: Option<SnapshotId>,
    overlay_archive: Option<PathBuf>,
}

/// Host-process local execution backend for environments without `/dev/kvm`.
/// Executes real shell/argv commands in an isolated temp workdir while faithfully enforcing
/// staged diff commits, H1/H2 handoff timing, persistent scratch dirs, and divergent checkpoint isolation.
#[derive(Clone)]
pub struct LocalSandboxBackend {
    ws_store: WorkspaceStore,
    tx_store: Arc<TxStore>,
    scratch_root: Option<PathBuf>,
    run_root: Option<PathBuf>,
    checkpoint_root: Option<PathBuf>,
    fallback_checkpoint_dir: Arc<Mutex<Option<TempDir>>>,
    scratch_locks: ScratchLockMap,
    active: Arc<Mutex<BTreeMap<AttachmentId, ActiveAttachment>>>,
}

impl LocalSandboxBackend {
    pub fn new(ws_store: WorkspaceStore, tx_store: Arc<TxStore>) -> Self {
        Self {
            ws_store,
            tx_store,
            scratch_root: None,
            run_root: None,
            checkpoint_root: None,
            fallback_checkpoint_dir: Arc::new(Mutex::new(None)),
            scratch_locks: Arc::new(Mutex::new(BTreeMap::new())),
            active: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub fn with_scratch_root(
        mut self,
        scratch_root: impl Into<PathBuf>,
        run_root: impl Into<PathBuf>,
    ) -> Self {
        self.scratch_root = Some(scratch_root.into());
        self.run_root = Some(run_root.into());
        self
    }

    pub fn with_checkpoint_root(mut self, checkpoint_root: impl Into<PathBuf>) -> Self {
        self.checkpoint_root = Some(checkpoint_root.into());
        self
    }

    pub fn checkpoints_dir(&self) -> Result<PathBuf> {
        if let Some(ref root) = self.checkpoint_root {
            return Ok(root.clone());
        }
        if let Some(ref run_root) = self.run_root {
            return Ok(run_root.join("checkpoints"));
        }
        if let Some(ref scratch_root) = self.scratch_root {
            return Ok(scratch_root.join("checkpoints"));
        }
        let mut guard = self
            .fallback_checkpoint_dir
            .lock()
            .map_err(|_| KelsonError::Internal("checkpoint_dir mutex poisoned".to_string()))?;
        if guard.is_none() {
            *guard = Some(tempfile::tempdir()?);
        }
        Ok(guard
            .as_ref()
            .expect("initialized")
            .path()
            .join("checkpoints"))
    }

    fn ws_scratch_lock(&self, ws_id: &WorkspaceId, branch: &BranchName) -> Result<Arc<Mutex<()>>> {
        let mut map = self
            .scratch_locks
            .lock()
            .map_err(|_| KelsonError::Internal("scratch_locks mutex poisoned".to_string()))?;
        map.retain(|_, weak| weak.strong_count() > 0);
        let key = (ws_id.clone(), branch.clone());
        if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
            return Ok(existing);
        }
        let lock = Arc::new(Mutex::new(()));
        map.insert(key, Arc::downgrade(&lock));
        Ok(lock)
    }

    fn materialize_tree(&self, tree: &FileTree, dest: &Path) -> Result<()> {
        tree.validate_all_symlinks()?;
        for dir in &tree.dirs {
            let norm = normalize_rel_path(dir)?;
            ensure_no_symlink_ancestors_in_dir(dest, &norm)?;
            fs::create_dir_all(dest.join(&norm))?;
        }
        for (rel, entry) in &tree.files {
            let norm = normalize_rel_path(rel)?;
            ensure_no_symlink_ancestors_in_dir(dest, &norm)?;
            let full = dest.join(&norm);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent)?;
            }
            if let Some(ref target) = entry.symlink_target {
                validate_symlink_target(&norm, target)?;
                let _ = fs::remove_file(&full);
                #[cfg(unix)]
                std::os::unix::fs::symlink(target, &full)?;
                #[cfg(not(unix))]
                fs::write(&full, target.as_bytes())?;
            } else {
                // Remove any existing symlink/file first so we never follow a stale symlink.
                if fs::symlink_metadata(&full).is_ok() {
                    let _ = fs::remove_file(&full);
                }
                let bytes = self.ws_store.cas().get_bytes(&entry.blob_hash)?;
                fs::write(&full, bytes)?;
                #[cfg(unix)]
                fs::set_permissions(&full, fs::Permissions::from_mode(entry.mode & 0o777))?;
            }
        }
        Ok(())
    }

    async fn attach_inner(
        &self,
        ws_id: &WorkspaceId,
        branch: &BranchName,
        base_version: VersionId,
        spec: ComputeSpec,
        resume_ctx: ResumeContext,
    ) -> Result<AttachmentHandle> {
        if spec.network == NetworkMode::EgressAllowlist {
            return Err(KelsonError::InvalidArgument(
                "local compute backend cannot enforce NetworkMode::EgressAllowlist (host processes have no isolated network namespace or egress proxy); use `--compute-backend docker` or `--compute-backend firecracker-ublk`".to_string(),
            ));
        }
        validate_max_duration_sec(spec.max_duration_sec)?;
        let start = Instant::now();
        let base_commit = self.ws_store.load_commit(ws_id, &base_version)?;
        let base_tree = self.ws_store.load_tree(&base_commit.tree_hash)?;
        let base_block_manifest_ref = base_commit.block_manifest_ref;
        let workdir = make_workdir(self.run_root.as_deref())?;
        self.materialize_tree(&base_tree, workdir.path())?;
        let mut known_state_symlinks = extract_tree_symlinks(&base_tree);

        if let Some(ref archive_path) = resume_ctx.overlay_archive {
            restore_checkpoint_overlay_with_known_symlinks(
                archive_path,
                workdir.path(),
                Some(&mut known_state_symlinks),
            )
            .await?;
        }

        let base_scratch_digest =
            crate::scratch_block::restore_scratch_from_block_with_state_symlinks(
                &self.ws_store,
                ws_id,
                branch,
                base_block_manifest_ref.as_deref(),
                workdir.path(),
                Some(&known_state_symlinks),
            )?;

        let policy = self.ws_store.get_subtree_policy(ws_id)?;
        let (scratch_dir, ws_lock) = if let Some(ref root) = self.scratch_root {
            let sdir = prepare_scratch_dir_private(root, ws_id, branch)?;
            let lock = self.ws_scratch_lock(ws_id, branch)?;
            let sdir_bg = sdir.clone();
            let wd_bg = workdir.path().to_path_buf();
            let policy_bg = policy.clone();
            let known_bg = known_state_symlinks.clone();
            let lock_bg = Arc::clone(&lock);
            tokio::task::spawn_blocking(move || -> Result<()> {
                let _g = lock_bg
                    .lock()
                    .map_err(|_| KelsonError::Internal("scratch ws lock poisoned".to_string()))?;
                restore_scratch_dirs_with_known_symlinks(
                    &sdir_bg,
                    &wd_bg,
                    &policy_bg,
                    Some(&known_bg),
                )
            })
            .await
            .map_err(|e| KelsonError::Internal(format!("scratch restore join error: {e}")))??;
            (Some(sdir), Some(lock))
        } else {
            (None, None)
        };
        let attach_ms = start.elapsed().as_secs_f64() * 1000.0;
        let max_duration_sec = spec.max_duration_sec;
        let expires_at = if max_duration_sec > 0 {
            Some(
                Instant::now()
                    .checked_add(Duration::from_secs(max_duration_sec))
                    .ok_or_else(|| {
                        KelsonError::InvalidArgument(format!(
                            "requested max_duration_sec {max_duration_sec} overflows monotonic clock"
                        ))
                    })?,
            )
        } else {
            None
        };

        let handle = AttachmentHandle {
            attachment_id: AttachmentId::generate(),
            workspace_id: ws_id.clone(),
            branch: branch.clone(),
            base_version,
            spec,
            attach_ms,
            main_diverged: resume_ctx.main_diverged,
            isolated_from_checkpoint: resume_ctx.isolated_from_checkpoint,
        };
        let watchdog_abort = if max_duration_sec > 0
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            let active_w = Arc::downgrade(&self.active);
            let att_id_w = handle.attachment_id.clone();
            let jh = rt.spawn(async move {
                tokio::time::sleep(Duration::from_secs(max_duration_sec)).await;
                if let Some(active) = active_w.upgrade() {
                    tracing::warn!(
                        attachment_id = %att_id_w,
                        max_duration_sec,
                        "local attachment exceeded max_duration_sec; releasing"
                    );
                    let _ =
                        LocalSandboxBackend::release_from_active(&active, &att_id_w, false).await;
                }
            });
            Some(jh.abort_handle())
        } else {
            None
        };
        let (cancel_tx, _) = tokio::sync::watch::channel(false);
        let (exec_drain_tx, exec_drain_rx) = tokio::sync::mpsc::channel(1);
        let op_drain = Arc::new(tokio::sync::RwLock::new(()));
        let releasing = Arc::new(AtomicBool::new(false));
        let mut map = self
            .active
            .lock()
            .map_err(|_| KelsonError::Internal("attachment mutex poisoned".to_string()))?;
        map.insert(
            handle.attachment_id.clone(),
            ActiveAttachment {
                handle: handle.clone(),
                workdir,
                base_tree,
                base_block_manifest_ref,
                base_scratch_digest,
                policy,
                scratch_dir,
                ws_lock,
                scratch_locks: Arc::downgrade(&self.scratch_locks),
                expires_at,
                watchdog_abort,
                cancel_tx,
                exec_drain_tx: Some(exec_drain_tx),
                exec_drain_rx: Some(exec_drain_rx),
                op_drain,
                releasing,
                last_scratch_warning: None,
                released: false,
            },
        );
        Ok(handle)
    }

    fn build_staged_tx_from(
        &self,
        att_id: &AttachmentId,
        ws_id: &WorkspaceId,
        branch: &BranchName,
        base_version: &VersionId,
        base_tree: &FileTree,
        workdir_path: &Path,
    ) -> Result<(kelson_fs::WorkspaceTx, usize)> {
        let prov = Provenance {
            session_id: None,
            entry_id: None,
            tool_call_id: None,
            compute_id: Some(att_id.clone()),
            actor: Actor::Harness,
            timestamp: Utc::now(),
        };
        let mut tx = self
            .ws_store
            .begin_at_version(ws_id, branch, base_version, prov)?;
        let policy = tx.policy().clone();
        let delta_count = replay_dir_delta_to_tx(base_tree, workdir_path, &policy, &mut tx)?;
        Ok((tx, delta_count))
    }

    fn build_staged_tx(&self, att_id: &AttachmentId) -> Result<(kelson_fs::WorkspaceTx, usize)> {
        let (ws_id, branch, base_version, base_tree, workdir_path, _op_guard, releasing) = {
            let map = self
                .active
                .lock()
                .map_err(|_| KelsonError::Internal("attachment mutex poisoned".to_string()))?;
            let att = map
                .get(att_id)
                .ok_or_else(|| KelsonError::NotFound(format!("attachment {att_id}")))?;
            if att.releasing.load(Ordering::Acquire) {
                return Err(KelsonError::NotFound(format!(
                    "attachment {att_id} is releasing"
                )));
            }
            let op_guard = Arc::clone(&att.op_drain)
                .try_read_owned()
                .map_err(|_| KelsonError::NotFound(format!("attachment {att_id} is releasing")))?;
            (
                att.handle.workspace_id.clone(),
                att.handle.branch.clone(),
                att.handle.base_version.clone(),
                att.base_tree.clone(),
                att.workdir.path().to_path_buf(),
                op_guard,
                Arc::clone(&att.releasing),
            )
        };
        let res = self.build_staged_tx_from(
            att_id,
            &ws_id,
            &branch,
            &base_version,
            &base_tree,
            &workdir_path,
        )?;
        if releasing.load(Ordering::Acquire) {
            return Err(KelsonError::NotFound(format!(
                "attachment {att_id} was released during staged_diff"
            )));
        }
        Ok(res)
    }

    fn commit_staged_inner(
        &self,
        attachment_id: &AttachmentId,
        message: &str,
        only_if_dirty: bool,
    ) -> Result<Option<CommitAttachmentResult>> {
        self.commit_staged_inner_with_hook(attachment_id, message, only_if_dirty, || {})
    }

    fn commit_staged_inner_with_hook<F>(
        &self,
        attachment_id: &AttachmentId,
        message: &str,
        only_if_dirty: bool,
        before_replay_hook: F,
    ) -> Result<Option<CommitAttachmentResult>>
    where
        F: FnOnce(),
    {
        let h1_start = Instant::now();
        let (
            ws_id,
            branch,
            base_version,
            base_tree,
            base_ref,
            base_digest,
            workdir_path,
            _op_guard,
            releasing,
        ) = {
            let map = self
                .active
                .lock()
                .map_err(|_| KelsonError::Internal("attachment mutex poisoned".to_string()))?;
            let att = map
                .get(attachment_id)
                .ok_or_else(|| KelsonError::NotFound(format!("attachment {attachment_id}")))?;
            if att.releasing.load(Ordering::Acquire) {
                return Err(KelsonError::NotFound(format!(
                    "attachment {attachment_id} is releasing"
                )));
            }
            let op_guard = Arc::clone(&att.op_drain).try_read_owned().map_err(|_| {
                KelsonError::NotFound(format!("attachment {attachment_id} is releasing"))
            })?;
            (
                att.handle.workspace_id.clone(),
                att.handle.branch.clone(),
                att.handle.base_version.clone(),
                att.base_tree.clone(),
                att.base_block_manifest_ref.clone(),
                att.base_scratch_digest,
                att.workdir.path().to_path_buf(),
                op_guard,
                Arc::clone(&att.releasing),
            )
        };
        before_replay_hook();
        let prov = Provenance {
            session_id: None,
            entry_id: None,
            tool_call_id: None,
            compute_id: Some(attachment_id.clone()),
            actor: Actor::Harness,
            timestamp: Utc::now(),
        };
        let mut tx = self
            .ws_store
            .begin_at_version(&ws_id, &branch, &base_version, prov)?;
        let policy = tx.policy().clone();
        let changed_files = replay_dir_delta_to_tx(&base_tree, &workdir_path, &policy, &mut tx)?;
        let handoff_h1_ms = h1_start.elapsed().as_secs_f64() * 1000.0;

        let h2_start = Instant::now();
        let state_symlinks = extract_tree_symlinks(tx.working_tree());
        let scratch_outcome =
            crate::scratch_block::snapshot_dir_scratch_to_block_with_state_symlinks_graceful(
                &self.ws_store,
                &ws_id,
                &branch,
                base_ref.as_deref(),
                base_digest,
                &workdir_path,
                &state_symlinks,
            )?;
        let mut scratch_warning: Option<String> = None;
        let (scratch_changed, next_ref, next_digest) = match scratch_outcome {
            crate::scratch_block::ScratchBlockOutcome::Snapshot(
                crate::scratch_block::ScratchSnapshotOutcome::Unchanged,
            ) => (false, base_ref, base_digest),
            crate::scratch_block::ScratchBlockOutcome::Snapshot(
                crate::scratch_block::ScratchSnapshotOutcome::Cleared,
            ) => {
                tx.clear_block_manifest_ref();
                (true, None, None)
            }
            crate::scratch_block::ScratchBlockOutcome::Snapshot(
                crate::scratch_block::ScratchSnapshotOutcome::Updated {
                    manifest_ref,
                    digest,
                },
            ) => {
                tx.set_block_manifest_ref(manifest_ref.clone());
                (true, Some(manifest_ref), Some(digest))
            }
            crate::scratch_block::ScratchBlockOutcome::SkippedOverflow { reason } => {
                tracing::warn!(
                    ws = %ws_id,
                    branch = %branch,
                    attachment_id = %attachment_id,
                    error = %reason,
                    "scratch subtree exceeds kelson-block limit; committing source FileTree and preserving host scratch cache"
                );
                scratch_warning = Some(format!(
                    "scratch snapshot skipped ({reason}); source files committed and host scratch cache retained"
                ));
                (false, base_ref, base_digest)
            }
        };

        if releasing.load(Ordering::Acquire)
            || !self
                .active
                .lock()
                .map_err(|_| KelsonError::Internal("attachment mutex poisoned".to_string()))?
                .contains_key(attachment_id)
        {
            return Err(KelsonError::NotFound(format!(
                "attachment {attachment_id} was released before commit"
            )));
        }

        if only_if_dirty && tx.staged_changes().is_empty() && !scratch_changed {
            if let Ok(mut map) = self.active.lock()
                && let Some(att) = map.get_mut(attachment_id)
            {
                att.last_scratch_warning = scratch_warning;
            }
            return Ok(None);
        }

        let new_tree = tx.working_tree().clone();
        let commit = tx.commit(message)?;
        let handoff_h2_ms = handoff_h1_ms + h2_start.elapsed().as_secs_f64() * 1000.0;

        // Advance base_tree, base_version, and scratch tracking so subsequent execs diff cleanly.
        let mut map = self
            .active
            .lock()
            .map_err(|_| KelsonError::Internal("attachment mutex poisoned".to_string()))?;
        if let Some(att) = map.get_mut(attachment_id) {
            att.base_tree = new_tree;
            att.handle.base_version = commit.id.clone();
            att.base_block_manifest_ref = next_ref;
            att.base_scratch_digest = next_digest;
            att.last_scratch_warning = scratch_warning;
        }

        Ok(Some(CommitAttachmentResult {
            commit,
            metrics: HandoffMetrics {
                handoff_h1_ms,
                handoff_h2_ms,
                changed_files,
            },
        }))
    }

    /// Executes a command (either shell string or unparsed argv vector) with arrival-order
    /// stdout/stderr chunks, isolated process group, optional cwd/env overrides, and timeout kill.
    pub async fn exec_detailed(
        &self,
        attachment_id: &AttachmentId,
        spec: ExecSpec,
    ) -> Result<ExecDetailedResult> {
        self.exec_detailed_with_sink(attachment_id, spec, None)
            .await
    }

    async fn exec_detailed_with_sink(
        &self,
        attachment_id: &AttachmentId,
        spec: ExecSpec,
        sink: Option<tokio::sync::mpsc::Sender<ExecChunk>>,
    ) -> Result<ExecDetailedResult> {
        const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
        let (workdir_path, expires_at, mut cancel_rx, _exec_drain_guard) = {
            let map = self
                .active
                .lock()
                .map_err(|_| KelsonError::Internal("attachment mutex poisoned".to_string()))?;
            let att = map
                .get(attachment_id)
                .ok_or_else(|| KelsonError::NotFound(format!("attachment {attachment_id}")))?;
            if att.releasing.load(Ordering::Acquire) {
                return Err(KelsonError::NotFound(format!(
                    "attachment {attachment_id} is releasing"
                )));
            }
            (
                att.workdir.path().to_path_buf(),
                att.expires_at,
                att.cancel_tx.subscribe(),
                att.exec_drain_tx.clone(),
            )
        };
        if *cancel_rx.borrow() {
            return Ok(ExecDetailedResult {
                status: ExecStatus::Timeout,
                chunks: Vec::new(),
                duration_ms: 0.0,
            });
        }
        if let Some(exp) = expires_at
            && Instant::now() >= exp
        {
            return Ok(ExecDetailedResult {
                status: ExecStatus::Timeout,
                chunks: Vec::new(),
                duration_ms: 0.0,
            });
        }
        let canonical_root = workdir_path.canonicalize()?;

        let run_cwd = match spec.cwd.as_deref() {
            None | Some("") | Some(".") | Some("/") => canonical_root.clone(),
            Some(rel) => {
                let norm = normalize_dir_path(rel)?;
                let target = if norm.is_empty() {
                    canonical_root.clone()
                } else {
                    canonical_root.join(norm)
                };
                let Ok(canonical_target) = target.canonicalize() else {
                    return Ok(ExecDetailedResult {
                        status: ExecStatus::SpawnError(format!(
                            "working directory not found: {rel}"
                        )),
                        chunks: Vec::new(),
                        duration_ms: 0.0,
                    });
                };
                let strip_verbatim = |p: &Path| -> PathBuf {
                    #[cfg(windows)]
                    {
                        let s = p.to_string_lossy();
                        if let Some(rest) = s.strip_prefix(r"\\?\") {
                            return PathBuf::from(rest);
                        }
                    }
                    p.to_path_buf()
                };
                let norm_root = strip_verbatim(&canonical_root);
                let norm_target = strip_verbatim(&canonical_target);
                if !norm_target.starts_with(&norm_root) {
                    return Ok(ExecDetailedResult {
                        status: ExecStatus::SpawnError(format!(
                            "working directory escapes workspace: {rel}"
                        )),
                        chunks: Vec::new(),
                        duration_ms: 0.0,
                    });
                }
                if !norm_target.is_dir() {
                    return Ok(ExecDetailedResult {
                        status: ExecStatus::SpawnError(format!(
                            "working directory not found: {rel}"
                        )),
                        chunks: Vec::new(),
                        duration_ms: 0.0,
                    });
                }
                norm_target
            }
        };

        let mut cmd = match &spec.command {
            ExecCommand::Shell(script) => {
                #[cfg(unix)]
                {
                    let mut c = Command::new("/bin/sh");
                    c.arg("-c").arg(script);
                    c
                }
                #[cfg(not(unix))]
                {
                    let mut c = Command::new("cmd");
                    c.arg("/C").arg(script);
                    c
                }
            }
            ExecCommand::Argv(argv) => {
                let Some((prog, args)) = argv.split_first() else {
                    return Ok(ExecDetailedResult {
                        status: ExecStatus::SpawnError("empty argv".to_string()),
                        chunks: Vec::new(),
                        duration_ms: 0.0,
                    });
                };
                let mut c = Command::new(prog);
                c.args(args);
                c
            }
        };

        if !spec.inherit_env {
            cmd.env_clear();
            let safe_path = default_safe_path();
            if !safe_path.is_empty() {
                cmd.env("PATH", safe_path);
            } else if let Some(path) = std::env::var_os("PATH") {
                cmd.env("PATH", path);
            }
            #[cfg(windows)]
            for key in ["SYSTEMROOT", "COMSPEC", "PATHEXT", "WINDIR", "TEMP", "TMP"] {
                if let Some(val) = std::env::var_os(key) {
                    cmd.env(key, val);
                }
            }
        } else {
            for (k, _) in std::env::vars_os() {
                if let Some(ks) = k.to_str()
                    && is_server_secret_env_key(ks)
                {
                    cmd.env_remove(&k);
                }
            }
        }
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }
        cmd.current_dir(&run_cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // Spawn child into its own process group so timeout/abort kills descendant processes too.
        #[cfg(unix)]
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        if *cancel_rx.borrow() {
            return Ok(ExecDetailedResult {
                status: ExecStatus::Timeout,
                chunks: Vec::new(),
                duration_ms: 0.0,
            });
        }
        let start = Instant::now();
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return Ok(ExecDetailedResult {
                    status: ExecStatus::SpawnError(e.to_string()),
                    chunks: Vec::new(),
                    duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                });
            }
        };
        let mut pg_guard = ProcessGroupGuard::new(child.id());
        if *cancel_rx.borrow() {
            pg_guard.kill_now();
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            pg_guard.disarm();
            return Ok(ExecDetailedResult {
                status: ExecStatus::Timeout,
                chunks: Vec::new(),
                duration_ms: start.elapsed().as_secs_f64() * 1000.0,
            });
        }

        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();
        let mut out_buf = [0u8; 4096];
        let mut err_buf = [0u8; 4096];
        let mut chunks = Vec::new();
        let mut output_bytes = 0usize;
        let mut truncated_emitted = false;
        let mut timed_out = false;

        let timeout_deadline = spec.timeout_ms.and_then(|ms| {
            tokio::time::Instant::now().checked_add(Duration::from_millis(ms.min(600_000)))
        });
        let expiry_deadline = expires_at.and_then(|exp| {
            let rem = exp.saturating_duration_since(Instant::now());
            tokio::time::Instant::now().checked_add(rem)
        });
        let deadline = match (timeout_deadline, expiry_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };

        loop {
            if stdout.is_none() && stderr.is_none() {
                break;
            }
            tokio::select! {
                res = async {
                    match stdout.as_mut() {
                        Some(s) => s.read(&mut out_buf).await,
                        None => std::future::pending().await,
                    }
                }, if stdout.is_some() => {
                    match res {
                        Ok(0) | Err(_) => stdout = None,
                        Ok(n) => {
                            if output_bytes < MAX_OUTPUT_BYTES {
                                let take = n.min(MAX_OUTPUT_BYTES - output_bytes);
                                output_bytes += take;
                                let chunk = ExecChunk {
                                    stream: ExecStream::Stdout,
                                    data: out_buf[..take].to_vec(),
                                };
                                if !emit_exec_chunk_cancellable(
                                    chunk,
                                    &sink,
                                    &mut chunks,
                                    deadline,
                                    &mut cancel_rx,
                                )
                                .await
                                {
                                    timed_out = true;
                                    pg_guard.kill_now();
                                    let _ = child.start_kill();
                                    break;
                                }
                                if take < n && !truncated_emitted {
                                    truncated_emitted = true;
                                    let notice = ExecChunk {
                                        stream: ExecStream::Stderr,
                                        data: b"\n[output truncated at 8 MiB]\n".to_vec(),
                                    };
                                    if !emit_exec_chunk_cancellable(
                                        notice,
                                        &sink,
                                        &mut chunks,
                                        deadline,
                                        &mut cancel_rx,
                                    )
                                    .await
                                    {
                                        timed_out = true;
                                        pg_guard.kill_now();
                                        let _ = child.start_kill();
                                        break;
                                    }
                                }
                            } else if !truncated_emitted {
                                truncated_emitted = true;
                                let notice = ExecChunk {
                                    stream: ExecStream::Stderr,
                                    data: b"\n[output truncated at 8 MiB]\n".to_vec(),
                                };
                                if !emit_exec_chunk_cancellable(
                                    notice,
                                    &sink,
                                    &mut chunks,
                                    deadline,
                                    &mut cancel_rx,
                                )
                                .await
                                {
                                    timed_out = true;
                                    pg_guard.kill_now();
                                    let _ = child.start_kill();
                                    break;
                                }
                            }
                        }
                    }
                }
                res = async {
                    match stderr.as_mut() {
                        Some(s) => s.read(&mut err_buf).await,
                        None => std::future::pending().await,
                    }
                }, if stderr.is_some() => {
                    match res {
                        Ok(0) | Err(_) => stderr = None,
                        Ok(n) => {
                            if output_bytes < MAX_OUTPUT_BYTES {
                                let take = n.min(MAX_OUTPUT_BYTES - output_bytes);
                                output_bytes += take;
                                let chunk = ExecChunk {
                                    stream: ExecStream::Stderr,
                                    data: err_buf[..take].to_vec(),
                                };
                                if !emit_exec_chunk_cancellable(
                                    chunk,
                                    &sink,
                                    &mut chunks,
                                    deadline,
                                    &mut cancel_rx,
                                )
                                .await
                                {
                                    timed_out = true;
                                    pg_guard.kill_now();
                                    let _ = child.start_kill();
                                    break;
                                }
                                if take < n && !truncated_emitted {
                                    truncated_emitted = true;
                                    let notice = ExecChunk {
                                        stream: ExecStream::Stderr,
                                        data: b"\n[output truncated at 8 MiB]\n".to_vec(),
                                    };
                                    if !emit_exec_chunk_cancellable(
                                        notice,
                                        &sink,
                                        &mut chunks,
                                        deadline,
                                        &mut cancel_rx,
                                    )
                                    .await
                                    {
                                        timed_out = true;
                                        pg_guard.kill_now();
                                        let _ = child.start_kill();
                                        break;
                                    }
                                }
                            } else if !truncated_emitted {
                                truncated_emitted = true;
                                let notice = ExecChunk {
                                    stream: ExecStream::Stderr,
                                    data: b"\n[output truncated at 8 MiB]\n".to_vec(),
                                };
                                if !emit_exec_chunk_cancellable(
                                    notice,
                                    &sink,
                                    &mut chunks,
                                    deadline,
                                    &mut cancel_rx,
                                )
                                .await
                                {
                                    timed_out = true;
                                    pg_guard.kill_now();
                                    let _ = child.start_kill();
                                    break;
                                }
                            }
                        }
                    }
                }
                _ = async {
                    match deadline {
                        Some(d) => tokio::time::sleep_until(d).await,
                        None => std::future::pending().await,
                    }
                }, if deadline.is_some() => {
                    timed_out = true;
                    pg_guard.kill_now();
                    let _ = child.start_kill();
                    break;
                }
                _ = async {
                    match sink.as_ref() {
                        Some(tx) => tx.closed().await,
                        None => std::future::pending().await,
                    }
                }, if sink.is_some() => {
                    timed_out = true;
                    pg_guard.kill_now();
                    let _ = child.start_kill();
                    break;
                }
                _ = wait_for_cancel(&mut cancel_rx) => {
                    timed_out = true;
                    pg_guard.kill_now();
                    let _ = child.start_kill();
                    break;
                }
            }
        }

        let status = if timed_out {
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            pg_guard.disarm();
            ExecStatus::Timeout
        } else {
            let exit_status = tokio::select! {
                res = child.wait() => res?,
                _ = async {
                    match deadline {
                        Some(d) => tokio::time::sleep_until(d).await,
                        None => std::future::pending().await,
                    }
                }, if deadline.is_some() => {
                    pg_guard.kill_now();
                    let _ = child.start_kill();
                    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                    pg_guard.disarm();
                    return Ok(ExecDetailedResult {
                        status: ExecStatus::Timeout,
                        chunks,
                        duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                    });
                }
                _ = async {
                    match sink.as_ref() {
                        Some(tx) => tx.closed().await,
                        None => std::future::pending().await,
                    }
                }, if sink.is_some() => {
                    pg_guard.kill_now();
                    let _ = child.start_kill();
                    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                    pg_guard.disarm();
                    return Ok(ExecDetailedResult {
                        status: ExecStatus::Timeout,
                        chunks,
                        duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                    });
                }
                _ = wait_for_cancel(&mut cancel_rx) => {
                    pg_guard.kill_now();
                    let _ = child.start_kill();
                    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                    pg_guard.disarm();
                    return Ok(ExecDetailedResult {
                        status: ExecStatus::Timeout,
                        chunks,
                        duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                    });
                }
            };
            pg_guard.kill_now();
            pg_guard.disarm();
            #[cfg(unix)]
            let code = exit_status
                .code()
                .or_else(|| exit_status.signal().map(|sig| 128 + sig))
                .unwrap_or(1);
            #[cfg(not(unix))]
            let code = exit_status.code().unwrap_or(1);
            ExecStatus::Exited(code)
        };

        Ok(ExecDetailedResult {
            status,
            chunks,
            duration_ms: start.elapsed().as_secs_f64() * 1000.0,
        })
    }

    async fn release_from_active(
        active: &Mutex<BTreeMap<AttachmentId, ActiveAttachment>>,
        attachment_id: &AttachmentId,
        abort_watchdog: bool,
    ) -> Result<()> {
        let removed = {
            let mut map = active
                .lock()
                .map_err(|_| KelsonError::Internal("attachment mutex poisoned".to_string()))?;
            if let Some(att) = map.get(attachment_id) {
                att.releasing.store(true, Ordering::Release);
            }
            map.remove(attachment_id)
        };
        if let Some(mut att) = removed {
            let watchdog_abort = att.watchdog_abort.take();
            if abort_watchdog && let Some(abort) = watchdog_abort {
                abort.abort();
            }
            // Signal all active `exec_detailed_with_sink` tasks to SIGKILL their process groups
            // and wait for them to reap children BEFORE saving scratch dirs and wiping `workdir`.
            let _ = att.cancel_tx.send(true);
            att.exec_drain_tx.take();
            if let Some(mut drain_rx) = att.exec_drain_rx.take() {
                let _ = tokio::time::timeout(Duration::from_secs(3), drain_rx.recv()).await;
            }
            // Wait for any in-flight host filesystem ops (`commit_staged`, `staged_diff`,
            // `checkpoint`, `discard_staged`) to finish BEFORE saving scratch dirs and wiping
            // `workdir`.
            let op_drain = Arc::clone(&att.op_drain);
            let _op_drain_guard = op_drain.write().await;
            let _ = tokio::task::spawn_blocking(move || {
                if let (Some(scratch_dir), Some(lock)) = (&att.scratch_dir, &att.ws_lock)
                    && let Ok(_g) = lock.lock()
                {
                    let _ = save_scratch_dirs(att.workdir.path(), scratch_dir, &att.policy);
                }
                remove_dir_best_effort(att.workdir.path());
                att.released = true;
                drop(att);
            })
            .await;
        }
        Ok(())
    }
}

impl ComputeBackend for LocalSandboxBackend {
    fn backend_name(&self) -> &'static str {
        "local"
    }

    fn attach<'a>(
        &'a self,
        ws_id: &'a WorkspaceId,
        branch: &'a BranchName,
        spec: ComputeSpec,
        approved: bool,
    ) -> BoxFuture<'a, Result<AttachmentHandle>> {
        Box::pin(async move {
            if spec.approval_required && !approved {
                return Err(KelsonError::ApprovalRequired(format!(
                    "spec requires explicit approval (gpu={:?}, vcpu={}, mem={}MiB)",
                    spec.gpu, spec.vcpu, spec.memory_mib
                )));
            }
            let head = self.ws_store.head(ws_id, branch)?;
            self.attach_inner(ws_id, branch, head, spec, ResumeContext::default())
                .await
        })
    }

    fn checkpoint_requires_gpu(&self, checkpoint_id: &SnapshotId) -> Result<Option<bool>> {
        Ok(Some(
            self.tx_store
                .get_checkpoint(checkpoint_id)?
                .spec
                .gpu
                .is_some(),
        ))
    }

    /// Strict Divergent Checkpoint Isolation semantics:
    /// Always mounts an isolated CoW branch rooted at the checkpoint's immutable `W@v1`
    /// and restores any uncommitted overlay changes archived at checkpoint time.
    /// Even if `main` has moved on to `W@v2`, `main` is never silently overwritten.
    fn resume<'a>(
        &'a self,
        checkpoint_id: &'a SnapshotId,
    ) -> BoxFuture<'a, Result<AttachmentHandle>> {
        Box::pin(async move {
            let cp = self.tx_store.get_checkpoint(checkpoint_id)?;
            if cp.spec.gpu.is_some() {
                return Err(KelsonError::InvalidArgument(format!(
                    "checkpoint {checkpoint_id} requires GPU ({:?}), which is not supported by local CPU sandbox backend",
                    cp.spec.gpu
                )));
            }
            let main = BranchName::main_branch();
            let current_main = self.ws_store.head(&cp.bound_workspace_id, &main)?;
            let main_diverged = current_main != cp.bound_version_id;

            let suffix_id = AttachmentId::generate();
            let suffix = &suffix_id.as_str()[suffix_id.as_str().len() - 12..];
            let isolated_branch =
                BranchName::new(format!("resume/{}-{suffix}", checkpoint_id.as_str()));
            self.ws_store.fork_branch(
                &cp.bound_workspace_id,
                &cp.bound_version_id,
                &isolated_branch,
            )?;
            let mut branch_guard =
                ResumeBranchGuard::new(&self.ws_store, &cp.bound_workspace_id, &isolated_branch);

            let checkpoints_dir = self.checkpoints_dir()?;
            let overlay_archive =
                resolve_checkpoint_archive_path(&checkpoints_dir, checkpoint_id, &cp.snapshot_uri);

            let handle = self
                .attach_inner(
                    &cp.bound_workspace_id,
                    &isolated_branch,
                    cp.bound_version_id,
                    cp.spec,
                    ResumeContext {
                        main_diverged,
                        isolated_from_checkpoint: Some(checkpoint_id.clone()),
                        overlay_archive,
                    },
                )
                .await?;
            branch_guard.disarm();
            Ok(handle)
        })
    }

    fn exec<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        cmd: &'a str,
    ) -> BoxFuture<'a, Result<ExecResult>> {
        Box::pin(async move {
            let detailed = LocalSandboxBackend::exec_detailed(
                self,
                attachment_id,
                ExecSpec {
                    command: ExecCommand::Shell(cmd.to_string()),
                    cwd: None,
                    env: BTreeMap::new(),
                    inherit_env: false,
                    timeout_ms: Some(120_000),
                },
            )
            .await?;
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            for c in detailed.chunks {
                match c.stream {
                    ExecStream::Stdout => stdout.extend_from_slice(&c.data),
                    ExecStream::Stderr => stderr.extend_from_slice(&c.data),
                }
            }
            let exit_code = match detailed.status {
                ExecStatus::Exited(code) => code,
                ExecStatus::Timeout => {
                    stderr.extend_from_slice(b"\n[command timed out]\n");
                    124
                }
                ExecStatus::SpawnError(msg) => {
                    stderr.extend_from_slice(msg.as_bytes());
                    127
                }
            };
            Ok(ExecResult {
                exit_code,
                stdout: String::from_utf8_lossy(&stdout).into_owned(),
                stderr: String::from_utf8_lossy(&stderr).into_owned(),
                duration_ms: detailed.duration_ms,
            })
        })
    }

    fn exec_detailed<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        spec: ExecSpec,
    ) -> BoxFuture<'a, Result<ExecDetailedResult>> {
        Box::pin(async move { LocalSandboxBackend::exec_detailed(self, attachment_id, spec).await })
    }

    fn exec_stream<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        spec: ExecSpec,
        tx: tokio::sync::mpsc::Sender<ExecChunk>,
    ) -> BoxFuture<'a, Result<ExecDetailedResult>> {
        Box::pin(async move {
            LocalSandboxBackend::exec_detailed_with_sink(self, attachment_id, spec, Some(tx)).await
        })
    }

    fn workdir_path(&self, attachment_id: &AttachmentId) -> Option<PathBuf> {
        self.active
            .lock()
            .ok()
            .and_then(|m| m.get(attachment_id).map(|a| a.workdir.path().to_path_buf()))
    }

    fn supports_interactive_pty(&self) -> bool {
        true
    }

    fn take_scratch_warning(&self, attachment_id: &AttachmentId) -> Option<String> {
        self.active.lock().ok().and_then(|mut m| {
            m.get_mut(attachment_id)
                .and_then(|a| a.last_scratch_warning.take())
        })
    }

    fn staged_diff<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
    ) -> BoxFuture<'a, Result<StagedReport>> {
        Box::pin(async move {
            let (tx, _) = self.build_staged_tx(attachment_id)?;
            Ok(StagedReport {
                changes: tx.staged_changes(),
                unified_diff: tx.staged_diff()?,
            })
        })
    }

    fn commit_staged<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        message: &'a str,
    ) -> BoxFuture<'a, Result<CommitAttachmentResult>> {
        Box::pin(async move {
            let this = self.clone();
            let att_id = attachment_id.clone();
            let msg = message.to_string();
            let res =
                tokio::task::spawn_blocking(move || this.commit_staged_inner(&att_id, &msg, false))
                    .await
                    .map_err(|e| {
                        KelsonError::Internal(format!("commit_staged join error: {e}"))
                    })??;
            res.ok_or_else(|| {
                KelsonError::Internal("commit_staged unexpectedly returned None".to_string())
            })
        })
    }

    fn commit_staged_if_dirty<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        message: &'a str,
    ) -> BoxFuture<'a, Result<Option<CommitAttachmentResult>>> {
        Box::pin(async move {
            let this = self.clone();
            let att_id = attachment_id.clone();
            let msg = message.to_string();
            tokio::task::spawn_blocking(move || this.commit_staged_inner(&att_id, &msg, true))
                .await
                .map_err(|e| {
                    KelsonError::Internal(format!("commit_staged_if_dirty join error: {e}"))
                })?
        })
    }

    fn discard_staged<'a>(&'a self, attachment_id: &'a AttachmentId) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let (ws_id, base_tree, workdir_path, _op_guard) = {
                let map = self
                    .active
                    .lock()
                    .map_err(|_| KelsonError::Internal("attachment mutex poisoned".to_string()))?;
                let att = map
                    .get(attachment_id)
                    .ok_or_else(|| KelsonError::NotFound(format!("attachment {attachment_id}")))?;
                if att.releasing.load(Ordering::Acquire) {
                    return Err(KelsonError::NotFound(format!(
                        "attachment {attachment_id} is releasing"
                    )));
                }
                let op_guard = Arc::clone(&att.op_drain).try_read_owned().map_err(|_| {
                    KelsonError::NotFound(format!("attachment {attachment_id} is releasing"))
                })?;
                (
                    att.handle.workspace_id.clone(),
                    att.base_tree.clone(),
                    att.workdir.path().to_path_buf(),
                    op_guard,
                )
            };
            // Wipe mutated files/symlinks/dirs using lstat while preserving top-level and nested
            // scratch cache directories configured in the workspace's SubtreePolicy.
            let policy = self.ws_store.get_subtree_policy(&ws_id)?;
            wipe_non_scratch_tree(&workdir_path, &policy)?;
            self.materialize_tree(&base_tree, &workdir_path)?;
            Ok(())
        })
    }

    fn checkpoint<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        snapshot_uri: &'a str,
    ) -> BoxFuture<'a, Result<SnapshotId>> {
        Box::pin(async move {
            let (ws_id, branch, base_version, base_tree, spec, workdir_path, _op_guard, releasing) = {
                let map = self
                    .active
                    .lock()
                    .map_err(|_| KelsonError::Internal("attachment mutex poisoned".to_string()))?;
                let att = map
                    .get(attachment_id)
                    .ok_or_else(|| KelsonError::NotFound(format!("attachment {attachment_id}")))?;
                if att.releasing.load(Ordering::Acquire) {
                    return Err(KelsonError::NotFound(format!(
                        "attachment {attachment_id} is releasing"
                    )));
                }
                let op_guard = Arc::clone(&att.op_drain).try_read_owned().map_err(|_| {
                    KelsonError::NotFound(format!("attachment {attachment_id} is releasing"))
                })?;
                (
                    att.handle.workspace_id.clone(),
                    att.handle.branch.clone(),
                    att.handle.base_version.clone(),
                    att.base_tree.clone(),
                    att.handle.spec.clone(),
                    att.workdir.path().to_path_buf(),
                    op_guard,
                    Arc::clone(&att.releasing),
                )
            };
            let (tx, _) = self.build_staged_tx_from(
                attachment_id,
                &ws_id,
                &branch,
                &base_version,
                &base_tree,
                &workdir_path,
            )?;
            let working_tree = tx.working_tree().clone();
            if releasing.load(Ordering::Acquire) {
                return Err(KelsonError::NotFound(format!(
                    "attachment {attachment_id} was released during checkpoint"
                )));
            }
            let cp_id = SnapshotId::generate();
            let checkpoints_dir = self.checkpoints_dir()?;
            let (_archive_path, recorded_uri) =
                archive_checkpoint_overlay(CheckpointOverlayParams {
                    ws_store: &self.ws_store,
                    checkpoints_dir: &checkpoints_dir,
                    cp_id: &cp_id,
                    snapshot_uri,
                    ws_id: &ws_id,
                    base_version: &base_version,
                    base_tree: &base_tree,
                    working_tree: &working_tree,
                })
                .await?;
            if releasing.load(Ordering::Acquire) {
                return Err(KelsonError::NotFound(format!(
                    "attachment {attachment_id} was released before checkpoint registration"
                )));
            }

            let cp = MachineCheckpoint {
                checkpoint_id: cp_id.clone(),
                attachment_id: attachment_id.clone(),
                snapshot_uri: recorded_uri,
                bound_workspace_id: ws_id,
                bound_version_id: base_version,
                spec,
                created_at: Utc::now(),
            };
            self.tx_store.register_checkpoint(&cp)?;
            Ok(cp_id)
        })
    }

    fn release<'a>(&'a self, attachment_id: &'a AttachmentId) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { Self::release_from_active(&self.active, attachment_id, true).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kelson_core::InMemoryObjectStore;

    #[tokio::test]
    async fn checkpoint_and_resume_restores_uncommitted_overlay_files_and_deletions() {
        let dir = tempfile::tempdir().unwrap();
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = LocalSandboxBackend::new(ws_store.clone(), Arc::clone(&tx_store))
            .with_scratch_root(dir.path().join("scratch"), dir.path().join("run"));

        assert!(backend.supports_interactive_pty());

        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("keep.txt", b"original\n", false).unwrap();
        tx.write("delete_me.txt", b"gone soon\n", false).unwrap();
        let v1 = tx.commit("v1").unwrap();

        let att = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        assert!(backend.container_ref(&att.attachment_id).is_none());

        // Make uncommitted mutations (modify, add nested file, executable bit, delete, symlink).
        let res = backend
            .exec(
                &att.attachment_id,
                "echo modified > keep.txt && mkdir -p nested/sub && echo hello > nested/sub/new.txt && chmod 755 nested/sub/new.txt && rm delete_me.txt && ln -s keep.txt link_to_keep",
            )
            .await
            .unwrap();
        assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);

        // Checkpoint without committing!
        let cp_id = backend
            .checkpoint(&att.attachment_id, "s3://mem/cp-dirty.mem")
            .await
            .unwrap();

        let archive_path = dir
            .path()
            .join("run/checkpoints")
            .join(format!("{}.tar.gz", cp_id.as_str()));
        assert!(
            archive_path.is_file(),
            "expected deterministic archive at {}",
            archive_path.display()
        );
        let cp_rec = tx_store.get_checkpoint(&cp_id).unwrap();
        assert!(
            cp_rec
                .snapshot_uri
                .starts_with("s3://mem/cp-dirty.mem#overlay="),
            "expected recorded snapshot_uri + overlay, got: {}",
            cp_rec.snapshot_uri
        );
        backend.release(&att.attachment_id).await.unwrap();

        // Advance main to v2 so resume also tests divergent checkpoint isolation.
        let mut tx2 = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx2.write("keep.txt", b"main-v2\n", false).unwrap();
        let _v2 = tx2.commit("v2").unwrap();

        // Resume from checkpoint -> MUST restore uncommitted overlay onto isolated branch!
        let resumed = backend.resume(&cp_id).await.unwrap();
        assert!(resumed.main_diverged);
        assert_eq!(resumed.base_version, v1.id);
        assert_ne!(resumed.branch, main);

        let check = backend
            .exec(
                &resumed.attachment_id,
                "cat keep.txt && cat nested/sub/new.txt && test ! -e delete_me.txt && readlink link_to_keep && test -x nested/sub/new.txt",
            )
            .await
            .unwrap();
        assert_eq!(check.exit_code, 0, "stderr: {}", check.stderr);
        assert!(
            check.stdout.contains("modified"),
            "stdout: {}",
            check.stdout
        );
        assert!(check.stdout.contains("hello"), "stdout: {}", check.stdout);
        assert!(
            check.stdout.contains("keep.txt"),
            "expected symlink target in stdout: {}",
            check.stdout
        );

        // Uncommitted changes should show up in staged_diff and be committable to the isolated branch.
        let staged = backend.staged_diff(&resumed.attachment_id).await.unwrap();
        assert!(
            staged.changes.len() >= 3,
            "expected restored uncommitted changes in staged_diff, got: {:?}",
            staged.changes
        );
        backend
            .commit_staged(&resumed.attachment_id, "commit resumed overlay")
            .await
            .unwrap();

        // Main branch must still be completely untouched (v2).
        let main_head = ws_store.head(&ws, &main).unwrap();
        assert_eq!(
            ws_store.read_text(&ws, &main_head, "keep.txt").unwrap(),
            "main-v2\n"
        );
        backend.release(&resumed.attachment_id).await.unwrap();
    }

    #[tokio::test]
    async fn nested_scratch_dirs_persist_across_concurrent_attachments_and_discard_staged() {
        let dir = tempfile::tempdir().unwrap();
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = LocalSandboxBackend::new(ws_store.clone(), Arc::clone(&tx_store))
            .with_scratch_root(dir.path().join("scratch"), dir.path().join("run"));

        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("apps/web/index.ts", b"export const v = 1;\n", false)
            .unwrap();
        tx.commit("init monorepo").unwrap();

        // Attachment 1 populates nested scratch `apps/web/node_modules` and `services/api/.venv`.
        let att1 = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let r1 = backend
            .exec(
                &att1.attachment_id,
                "mkdir -p apps/web/node_modules/react services/api/.venv/bin && echo react-19 > apps/web/node_modules/react/pkg.txt && echo py312 > services/api/.venv/bin/py.txt && echo dirty > apps/web/index.ts",
            )
            .await
            .unwrap();
        assert_eq!(r1.exit_code, 0);

        // discard_staged must wipe uncommitted apps/web/index.ts edit while preserving nested scratch!
        backend.discard_staged(&att1.attachment_id).await.unwrap();
        let after_discard = backend
            .exec(
                &att1.attachment_id,
                "cat apps/web/index.ts && cat apps/web/node_modules/react/pkg.txt && cat services/api/.venv/bin/py.txt",
            )
            .await
            .unwrap();
        assert_eq!(
            after_discard.exit_code, 0,
            "stderr: {}",
            after_discard.stderr
        );
        assert!(after_discard.stdout.contains("export const v = 1;"));
        assert!(after_discard.stdout.contains("react-19"));
        assert!(after_discard.stdout.contains("py312"));

        // Release att1 -> persists nested scratch into scratch_root.
        backend.release(&att1.attachment_id).await.unwrap();

        // Open TWO concurrent attachments on the same (ws, branch) -> BOTH must get full nested
        // scratch copies, and mutating att2's scratch must NOT corrupt att3's scratch!
        let att2 = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let att3 = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();

        let c2 = backend
            .exec(
                &att2.attachment_id,
                "cat apps/web/node_modules/react/pkg.txt && echo mutated-in-2 > apps/web/node_modules/react/pkg.txt",
            )
            .await
            .unwrap();
        assert_eq!(c2.exit_code, 0, "stderr: {}", c2.stderr);
        assert!(c2.stdout.contains("react-19"));

        let c3 = backend
            .exec(
                &att3.attachment_id,
                "cat apps/web/node_modules/react/pkg.txt && cat services/api/.venv/bin/py.txt",
            )
            .await
            .unwrap();
        assert_eq!(c3.exit_code, 0, "stderr: {}", c3.stderr);
        assert!(
            c3.stdout.contains("react-19"),
            "concurrent attachment scratch was stolen or mutated: {}",
            c3.stdout
        );
        assert!(c3.stdout.contains("py312"));

        backend.release(&att2.attachment_id).await.unwrap();
        backend.release(&att3.attachment_id).await.unwrap();
    }

    #[tokio::test]
    async fn scratch_subtree_persists_via_kelson_block_restores_across_nodes_and_inherits_on_fork()
    {
        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store.clone());
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());

        // Backend 1 with NO local scratch_root (simulating pure object-store / cross-node persistence).
        let backend_node1 = LocalSandboxBackend::new(ws_store.clone(), Arc::clone(&tx_store));

        let init = ws_store.create_workspace(None).unwrap();
        let ws1 = init.workspace_id;
        let main = BranchName::main_branch();

        let mut tx = ws_store.begin(&ws1, &main, Provenance::system()).unwrap();
        tx.write("src/index.js", b"console.log('v1');\n", false)
            .unwrap();
        tx.commit("initial state").unwrap();

        // Attachment 1 on Node 1: populate ONLY scratch subtrees (node_modules, target, nested .venv)
        // plus a relative symlink inside node_modules/.bin.
        let att1 = backend_node1
            .attach(&ws1, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let exec1 = backend_node1
            .exec(
                &att1.attachment_id,
                "mkdir -p node_modules/lodash node_modules/.bin target/debug apps/api/.venv/lib && \
                 echo 'lodash-4.17' > node_modules/lodash/ver.txt && \
                 ln -s ../lodash/ver.txt node_modules/.bin/lodash-ver && \
                 echo 'compiled-bin' > target/debug/app.bin && \
                 echo 'py-pkg' > apps/api/.venv/lib/mod.py",
            )
            .await
            .unwrap();
        assert_eq!(exec1.exit_code, 0, "stderr: {}", exec1.stderr);

        // commit_staged_if_dirty MUST commit when scratch changed (even though State files did not!)
        // and persist a kelson-block manifest ref on the commit.
        let committed = backend_node1
            .commit_staged_if_dirty(&att1.attachment_id, "install deps")
            .await
            .unwrap()
            .expect("scratch-only mutation should produce a commit with block_manifest_ref");
        let manifest_ref = committed
            .commit
            .block_manifest_ref
            .clone()
            .expect("commit must record kelson-block block_manifest_ref");
        assert!(
            manifest_ref.contains('@'),
            "unexpected block_manifest_ref format: {manifest_ref}"
        );
        // Verify a read-only second commit_staged_if_dirty is a no-op (no duplicate empty commit).
        assert!(
            backend_node1
                .commit_staged_if_dirty(&att1.attachment_id, "noop")
                .await
                .unwrap()
                .is_none(),
            "unchanged scratch + state must not emit a duplicate commit"
        );
        // Verify versioned FileTree stays clean (zero scratch paths leaked into FileTree).
        let tree_after = ws_store.load_tree(&committed.commit.tree_hash).unwrap();
        assert!(tree_after.get("node_modules/lodash/ver.txt").is_none());
        assert!(tree_after.get("target/debug/app.bin").is_none());

        backend_node1.release(&att1.attachment_id).await.unwrap();

        // Brand-new Backend on Node 2 (zero local disk shared with Node 1!) attaches to ws1:
        // MUST restore all persisted scratch subtrees from kelson-block!
        let backend_node2 = LocalSandboxBackend::new(ws_store.clone(), Arc::clone(&tx_store));
        let att2 = backend_node2
            .attach(&ws1, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let check2 = backend_node2
            .exec(
                &att2.attachment_id,
                "cat node_modules/lodash/ver.txt && cat target/debug/app.bin && cat apps/api/.venv/lib/mod.py && readlink node_modules/.bin/lodash-ver",
            )
            .await
            .unwrap();
        assert_eq!(check2.exit_code, 0, "stderr: {}", check2.stderr);
        assert!(
            check2.stdout.contains("lodash-4.17"),
            "out: {}",
            check2.stdout
        );
        assert!(
            check2.stdout.contains("compiled-bin"),
            "out: {}",
            check2.stdout
        );
        assert!(check2.stdout.contains("py-pkg"), "out: {}", check2.stdout);
        assert!(
            check2.stdout.contains("../lodash/ver.txt"),
            "symlink not restored: {}",
            check2.stdout
        );
        backend_node2.release(&att2.attachment_id).await.unwrap();

        // Workspace fork MUST inherit block_manifest_ref, O(1)-fork the kelson-block volume,
        // restore scratch in the forked workspace, and keep forked scratch writes isolated!
        let (ws_fork, fork_commit) = ws_store
            .fork_workspace(&ws1, &committed.commit.id, None)
            .unwrap();
        assert_eq!(
            fork_commit.block_manifest_ref.as_deref(),
            Some(manifest_ref.as_str())
        );

        let att_fork = backend_node2
            .attach(&ws_fork, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let check_fork = backend_node2
            .exec(
                &att_fork.attachment_id,
                "cat node_modules/lodash/ver.txt && echo 'fork-only-dep' > node_modules/lodash/ver.txt",
            )
            .await
            .unwrap();
        assert_eq!(check_fork.exit_code, 0, "stderr: {}", check_fork.stderr);
        assert!(check_fork.stdout.contains("lodash-4.17"));

        let fork_committed = backend_node2
            .commit_staged(&att_fork.attachment_id, "mutate forked scratch")
            .await
            .unwrap();
        let fork_ref = fork_committed
            .commit
            .block_manifest_ref
            .clone()
            .expect("forked commit must carry its own block_manifest_ref");
        assert_ne!(
            fork_ref, manifest_ref,
            "forked scratch commit must reference the forked workspace's independent volume"
        );
        backend_node2
            .release(&att_fork.attachment_id)
            .await
            .unwrap();

        // Re-attaching parent ws1 MUST still see the original `lodash-4.17` (zero cross-fork pollution)!
        let att_parent = backend_node2
            .attach(&ws1, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let check_parent = backend_node2
            .exec(&att_parent.attachment_id, "cat node_modules/lodash/ver.txt")
            .await
            .unwrap();
        assert_eq!(check_parent.stdout.trim(), "lodash-4.17");
        backend_node2
            .release(&att_parent.attachment_id)
            .await
            .unwrap();

        // Re-attaching forked ws_fork MUST see `fork-only-dep`!
        let att_fork2 = backend_node2
            .attach(&ws_fork, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let check_fork2 = backend_node2
            .exec(&att_fork2.attachment_id, "cat node_modules/lodash/ver.txt")
            .await
            .unwrap();
        assert_eq!(check_fork2.stdout.trim(), "fork-only-dep");
        backend_node2
            .release(&att_fork2.attachment_id)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn local_materialize_and_checkpoint_overlay_reject_chained_symlink_escape() {
        let ws_store = WorkspaceStore::new(Arc::new(kelson_core::InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = LocalSandboxBackend::new(ws_store, tx_store);

        // 1. Hand-crafted FileTree with two individually-valid symlinks forming an escape chain.
        let mut evil_tree = FileTree::new();
        evil_tree.insert(kelson_fs::FileEntry {
            path: "a/b/c/d/e/up".to_string(),
            blob_hash: VersionId::from_bytes(b"../../../../.."),
            size: 14,
            mode: 0o777,
            executable: false,
            symlink_target: Some("../../../../..".to_string()),
            mtime_ms: 0,
        });
        evil_tree.insert(kelson_fs::FileEntry {
            path: "escape".to_string(),
            blob_hash: VersionId::from_bytes(b"a/b/c/d/e/up/../../../../../../etc/passwd"),
            size: 41,
            mode: 0o777,
            executable: false,
            symlink_target: Some("a/b/c/d/e/up/../../../../../../etc/passwd".to_string()),
            mtime_ms: 0,
        });
        let dest = tempfile::tempdir().unwrap();
        let err = backend
            .materialize_tree(&evil_tree, dest.path())
            .expect_err("materialize_tree must reject chained symlink escape");
        assert!(err.to_string().contains("unsafe symlink chain"));
        assert!(!dest.path().join("escape").exists());

        // 2. Checkpoint overlay adding the second link on top of an existing on-disk link -> rejected!
        #[cfg(unix)]
        {
            let wd = tempfile::tempdir().unwrap();
            fs::create_dir_all(wd.path().join("a/b/c/d/e")).unwrap();
            std::os::unix::fs::symlink("../../../../..", wd.path().join("a/b/c/d/e/up")).unwrap();

            let stage = tempfile::tempdir().unwrap();
            let mut symlinks = BTreeMap::new();
            symlinks.insert(
                "escape".to_string(),
                "a/b/c/d/e/up/../../../../../../etc/passwd".to_string(),
            );
            let manifest = CheckpointOverlayManifest {
                version: 1,
                checkpoint_id: "snap_test".to_string(),
                snapshot_uri: "file:///tmp/snap_test".to_string(),
                workspace_id: "ws_test".to_string(),
                base_version: "ver_1".to_string(),
                added_or_modified_files: vec!["escape".to_string()],
                deleted_files: Vec::new(),
                added_dirs: Vec::new(),
                deleted_dirs: Vec::new(),
                file_modes: BTreeMap::new(),
                symlinks,
            };
            fs::write(
                stage.path().join("manifest.json"),
                serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();
            fs::create_dir_all(stage.path().join("files")).unwrap();

            let archive_path = stage.path().join("evil-overlay.tar.gz");
            let tar_out = std::process::Command::new("tar")
                .args(["-czf"])
                .arg(&archive_path)
                .arg("-C")
                .arg(stage.path())
                .args(["manifest.json", "files"])
                .output()
                .unwrap();
            assert!(tar_out.status.success());

            let overlay_err = restore_checkpoint_overlay(&archive_path, wd.path())
                .await
                .expect_err("restore_checkpoint_overlay must reject chained symlink escape");
            assert!(overlay_err.to_string().contains("unsafe symlink chain"));
            assert!(fs::symlink_metadata(wd.path().join("escape")).is_err());
        }
    }

    #[tokio::test]
    async fn local_backend_honors_per_workspace_subtree_policy() {
        let obj_store = Arc::new(kelson_core::InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store);
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        // Configure custom scratch prefixes (`.next`, `dist`), overriding defaults.
        let custom =
            kelson_fs::subtree_policy_from_prefixes(&[".next".to_string(), "dist".to_string()])
                .unwrap();
        ws_store.set_subtree_policy(&ws, &custom).unwrap();

        let backend = LocalSandboxBackend::new(ws_store.clone(), Arc::clone(&tx_store));
        let att = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();

        let run = backend
            .exec(
                &att.attachment_id,
                "mkdir -p src .next/cache dist && echo 'app=1' > src/index.ts && echo 'next-cache' > .next/cache/chunk.js && echo 'bundle' > dist/out.js",
            )
            .await
            .unwrap();
        assert_eq!(run.exit_code, 0, "stderr: {}", run.stderr);

        let committed = backend
            .commit_staged(&att.attachment_id, "custom policy commit")
            .await
            .unwrap();
        let tree = ws_store.load_tree(&committed.commit.tree_hash).unwrap();
        assert!(tree.get("src/index.ts").is_some());
        assert!(tree.get(".next/cache/chunk.js").is_none());
        assert!(tree.get("dist/out.js").is_none());
        assert!(committed.commit.block_manifest_ref.is_some());

        // Modify a state file and verify discard_staged reverts state while preserving `.next/`.
        let mutate = backend
            .exec(&att.attachment_id, "echo 'broken' > src/index.ts")
            .await
            .unwrap();
        assert_eq!(mutate.exit_code, 0);
        backend.discard_staged(&att.attachment_id).await.unwrap();
        let after_discard = backend
            .exec(
                &att.attachment_id,
                "cat src/index.ts && cat .next/cache/chunk.js && cat dist/out.js",
            )
            .await
            .unwrap();
        assert_eq!(
            after_discard.exit_code, 0,
            "stderr: {}",
            after_discard.stderr
        );
        assert!(after_discard.stdout.contains("app=1"));
        assert!(after_discard.stdout.contains("next-cache"));
        assert!(after_discard.stdout.contains("bundle"));

        backend.release(&att.attachment_id).await.unwrap();
    }

    #[test]
    fn resolve_checkpoint_archive_path_rejects_traversal_and_outside_paths() {
        let dir = tempfile::tempdir().unwrap();
        let checkpoints_dir = dir.path().join("checkpoints");
        let sibling_prefix_dir = dir.path().join("checkpoints-evil");
        let outside_dir = dir.path().join("outside");
        fs::create_dir_all(&checkpoints_dir).unwrap();
        fs::create_dir_all(&sibling_prefix_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        let valid_id = SnapshotId::new("snap_valid_01");
        let valid_archive = checkpoints_dir.join("snap_valid_01.tar.gz");
        fs::write(&valid_archive, b"valid-tar").unwrap();
        let canonical_valid = fs::canonicalize(&valid_archive).unwrap();

        let alt_archive = checkpoints_dir.join("alt_overlay.tar.gz");
        fs::write(&alt_archive, b"alt-tar").unwrap();
        let canonical_alt = fs::canonicalize(&alt_archive).unwrap();

        let outside_archive = outside_dir.join("secret.tar.gz");
        fs::write(&outside_archive, b"outside-secret").unwrap();

        let sibling_archive = sibling_prefix_dir.join("evil.tar.gz");
        fs::write(&sibling_archive, b"sibling-secret").unwrap();

        // 1. Valid deterministic checkpoint archive resolves to canonical path.
        assert_eq!(
            resolve_checkpoint_archive_path(&checkpoints_dir, &valid_id, ""),
            Some(canonical_valid)
        );

        // 2. Valid file:// and #overlay= URIs inside checkpoints_dir resolve cleanly.
        let missing_id = SnapshotId::new("snap_missing");
        let valid_file_uri = format!("file://{}", alt_archive.display());
        assert_eq!(
            resolve_checkpoint_archive_path(&checkpoints_dir, &missing_id, &valid_file_uri),
            Some(canonical_alt.clone())
        );
        let valid_overlay_uri = format!("s3://bucket/snap#overlay={}", alt_archive.display());
        assert_eq!(
            resolve_checkpoint_archive_path(&checkpoints_dir, &missing_id, &valid_overlay_uri),
            Some(canonical_alt)
        );

        // 3. Traversal via cp_id must be rejected.
        let traversal_id = SnapshotId::new("../outside/secret");
        assert_eq!(
            resolve_checkpoint_archive_path(&checkpoints_dir, &traversal_id, ""),
            None
        );

        // 4. Direct outside file:// and #overlay= paths must be rejected.
        let outside_file_uri = format!("file://{}", outside_archive.display());
        assert_eq!(
            resolve_checkpoint_archive_path(&checkpoints_dir, &missing_id, &outside_file_uri),
            None
        );
        let outside_overlay_uri = format!("s3://bucket/snap#overlay={}", outside_archive.display());
        assert_eq!(
            resolve_checkpoint_archive_path(&checkpoints_dir, &missing_id, &outside_overlay_uri),
            None
        );

        // 5. Dot-dot traversal embedded under checkpoints_dir must be rejected.
        let dotdot_uri = format!(
            "file://{}/../outside/secret.tar.gz",
            checkpoints_dir.display()
        );
        assert_eq!(
            resolve_checkpoint_archive_path(&checkpoints_dir, &missing_id, &dotdot_uri),
            None
        );

        // 6. Sibling directory sharing the `checkpoints` string prefix must be rejected.
        let sibling_uri = format!("file://{}", sibling_archive.display());
        assert_eq!(
            resolve_checkpoint_archive_path(&checkpoints_dir, &missing_id, &sibling_uri),
            None
        );

        // 7. Symlink inside checkpoints_dir pointing outside must be rejected.
        #[cfg(unix)]
        {
            let link_id = SnapshotId::new("snap_symlink_escape");
            let link_path = checkpoints_dir.join("snap_symlink_escape.tar.gz");
            std::os::unix::fs::symlink(&outside_archive, &link_path).unwrap();
            assert_eq!(
                resolve_checkpoint_archive_path(&checkpoints_dir, &link_id, ""),
                None
            );
            let link_uri = format!("s3://bucket/snap#overlay={}", link_path.display());
            assert_eq!(
                resolve_checkpoint_archive_path(&checkpoints_dir, &missing_id, &link_uri),
                None
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn c1_scratch_copy_and_save_blocks_symlink_escape_and_deep_nesting() {
        let dir = tempfile::tempdir().unwrap();
        let victim_parent = dir.path().join("host_victim_parent");
        let victim_dir = victim_parent.join("victim");
        fs::create_dir_all(&victim_dir).unwrap();
        fs::write(victim_dir.join("precious.txt"), b"do-not-overwrite").unwrap();

        let scratch_root = dir.path().join("scratch");
        let ws = WorkspaceId::new("ws_c1_test");
        let main = BranchName::main_branch();
        let sdir = prepare_scratch_dir_private(&scratch_root, &ws, &main).unwrap();

        // Phase 1: Container creates an absolute symlink inside node_modules/ plus a safe relative symlink
        // AND a chained escaping symlink.
        let wd1 = dir.path().join("wd1");
        fs::create_dir_all(wd1.join("node_modules/pkg")).unwrap();
        fs::create_dir_all(wd1.join("node_modules/.bin")).unwrap();
        fs::create_dir_all(wd1.join("node_modules/a/b/c")).unwrap();
        fs::write(wd1.join("node_modules/pkg/index.js"), b"ok").unwrap();
        std::os::unix::fs::symlink(&victim_parent, wd1.join("node_modules/pwn")).unwrap();
        std::os::unix::fs::symlink("../pkg/index.js", wd1.join("node_modules/.bin/cli")).unwrap();
        std::os::unix::fs::symlink("../../../..", wd1.join("node_modules/a/b/c/up")).unwrap();
        std::os::unix::fs::symlink(
            "a/b/c/up/../../../../etc/passwd",
            wd1.join("node_modules/chained_escape"),
        )
        .unwrap();

        let default_policy = SubtreePolicy::default();
        save_scratch_dirs(&wd1, &sdir, &default_policy).unwrap();

        // Escaping & chained-escaping symlinks MUST NOT be copied into scratch_dir, while safe relative symlink IS preserved.
        assert!(
            fs::symlink_metadata(sdir.join("node_modules/pwn")).is_err(),
            "absolute escaping symlink must be stripped by copy_dir_recursive_validated"
        );
        assert!(
            fs::symlink_metadata(sdir.join("node_modules/chained_escape")).is_err(),
            "chained escaping symlink must be stripped by copy_dir_recursive_validated"
        );
        assert!(
            fs::symlink_metadata(sdir.join("node_modules/.bin/cli"))
                .unwrap()
                .file_type()
                .is_symlink(),
            "safe workspace-contained relative symlink should still be preserved"
        );

        // Phase 2: Defense-in-depth — even if a symlink exists in scratch_dir AND policy changes to
        // `scratch_prefixes: ["node_modules/pwn/victim"]`, save_scratch_dirs MUST fail closed and
        // leave the host victim directory completely untouched!
        std::os::unix::fs::symlink(&victim_parent, sdir.join("node_modules/pwn")).unwrap();
        let evil_policy =
            kelson_fs::subtree_policy_from_prefixes(&["node_modules/pwn/victim".to_string()])
                .unwrap();
        let wd2 = dir.path().join("wd2");
        fs::create_dir_all(wd2.join("node_modules/pwn/victim")).unwrap();
        fs::write(wd2.join("node_modules/pwn/victim/evil.txt"), b"pwned").unwrap();

        let err = save_scratch_dirs(&wd2, &sdir, &evil_policy)
            .expect_err("save_scratch_dirs MUST reject symlink ancestor traversal in scratch_dir");
        assert!(
            err.to_string().contains("symlink"),
            "unexpected error: {err}"
        );
        assert_eq!(
            fs::read(victim_dir.join("precious.txt")).unwrap(),
            b"do-not-overwrite"
        );
        assert!(!victim_dir.join("evil.txt").exists());

        // Phase 3: prune_workspace_scratch_dir clears all branches for `ws` without touching other workspaces.
        let other_ws = WorkspaceId::new("ws_other_keep");
        let other_sdir = prepare_scratch_dir_private(&scratch_root, &other_ws, &main).unwrap();
        fs::create_dir_all(other_sdir.join("node_modules")).unwrap();
        fs::write(other_sdir.join("node_modules/keep.txt"), b"keep").unwrap();

        prune_workspace_scratch_dir(&scratch_root, &ws).unwrap();
        assert!(
            !sdir.exists(),
            "pruned workspace scratch dir must be removed"
        );
        assert!(
            other_sdir.join("node_modules/keep.txt").is_file(),
            "other workspace scratch dir must remain intact"
        );

        // Phase 4: Deep directory nesting > MAX_COPY_DEPTH is rejected cleanly without stack overflow.
        let deep_src = dir.path().join("deep_src");
        let mut cur = deep_src.clone();
        for i in 0..=(MAX_COPY_DEPTH + 4) {
            cur = cur.join(format!("d{i}"));
        }
        fs::create_dir_all(&cur).unwrap();
        let deep_dst = dir.path().join("deep_dst");
        let depth_err = copy_dir_recursive_validated(&deep_src, &deep_dst, "node_modules", None)
            .expect_err("deep nesting > MAX_COPY_DEPTH must fail cleanly");
        assert!(depth_err.to_string().contains("MAX_COPY_DEPTH"));
    }

    #[test]
    fn mac_homebrew_path_and_broadened_secret_env_filter() {
        let mac_path = default_safe_path_for_os("macos");
        assert!(
            mac_path.contains("/opt/homebrew/bin") && mac_path.contains("/opt/homebrew/sbin"),
            "macOS safe PATH must include Homebrew Apple Silicon dirs: {mac_path}"
        );
        let linux_path = default_safe_path_for_os("linux");
        assert!(linux_path.contains("/usr/bin") && !linux_path.contains("/opt/homebrew/bin"));

        for secret in [
            "KELSON_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "GCP_PROJECT_KEY",
            "CLOUDSDK_AUTH_ACCESS_TOKEN",
            "AZURE_CLIENT_SECRET",
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "STRIPE_SECRET_KEY",
            "KUBECONFIG",
            "REDIS_URL",
            "MYSQL_PWD",
            "CUSTOM_OAUTH_TOKEN",
            "APP_SIGNING_SECRET",
            "DB_ADMIN_PASSWORD",
            "VENDOR_API_KEY",
            "TLS_PRIVATE_KEY",
        ] {
            assert!(
                is_server_secret_env_key(secret),
                "expected secret key {secret} to be filtered"
            );
        }
        for safe in ["PATH", "HOME", "LANG", "TERM", "RUST_LOG", "CARGO_HOME"] {
            assert!(
                !is_server_secret_env_key(safe),
                "safe key {safe} should not be filtered"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn local_exec_kills_background_descendants_defaults_clean_env_and_enforces_perms() {
        let dir = tempfile::tempdir().unwrap();
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let scratch_root = dir.path().join("scratch");
        let run_root = dir.path().join("run");
        let backend = LocalSandboxBackend::new(ws_store.clone(), Arc::clone(&tx_store))
            .with_scratch_root(&scratch_root, &run_root);

        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let att = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();

        // Spawn a background descendant (closing stdout/stderr so parent exits immediately) and
        // record its PID; pg_guard.kill_now() at normal exit MUST terminate the descendant!
        let bg = backend
            .exec(
                &att.attachment_id,
                "sleep 30 >/dev/null 2>&1 & echo $!; exit 0",
            )
            .await
            .unwrap();
        assert_eq!(bg.exit_code, 0);
        let child_pid: i32 = bg
            .stdout
            .trim()
            .parse()
            .expect("expected numeric child pid");
        // Wait briefly for SIGKILL reaping.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let alive = unsafe { libc::kill(child_pid, 0) == 0 };
        assert!(
            !alive,
            "background descendant pid {child_pid} leaked after normal exec exit!"
        );

        // L3: verify 0o700 on scratch_root & checkpoints_dir and 0o600 on checkpoint tar.gz.
        let cp_id = backend
            .checkpoint(&att.attachment_id, "file:///cp-l3")
            .await
            .unwrap();
        let cp_dir = backend.checkpoints_dir().unwrap();
        let archive = cp_dir.join(format!("{}.tar.gz", cp_id.as_str()));
        assert_eq!(
            fs::metadata(&scratch_root).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&cp_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&archive).unwrap().permissions().mode() & 0o777,
            0o600
        );

        backend.release(&att.attachment_id).await.unwrap();
    }

    #[tokio::test]
    async fn local_commit_degrades_gracefully_when_scratch_exceeds_block_limit() {
        let dir = tempfile::tempdir().unwrap();
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let scratch_root = dir.path().join("scratch");
        let run_root = dir.path().join("run");
        let backend = LocalSandboxBackend::new(ws_store.clone(), Arc::clone(&tx_store))
            .with_scratch_root(&scratch_root, &run_root);

        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let att = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let wd = backend.workdir_path(&att.attachment_id).unwrap();
        fs::create_dir_all(wd.join("src")).unwrap();
        fs::write(wd.join("src/train.py"), b"print('trained')\n").unwrap();
        fs::create_dir_all(wd.join("node_modules/cuda")).unwrap();
        let big = fs::File::create(wd.join("node_modules/cuda/libtorch.so")).unwrap();
        big.set_len((kelson_fs::MAX_FILE_BYTES as u64) + 4096)
            .unwrap();
        drop(big);

        // Commit MUST succeed (committing src/train.py) and record a scratch warning instead of aborting!
        let committed = backend
            .commit_staged(&att.attachment_id, "source edit with oversized scratch")
            .await
            .expect("commit_staged must degrade gracefully on scratch overflow");
        let tree = ws_store.load_tree(&committed.commit.tree_hash).unwrap();
        assert!(tree.get("src/train.py").is_some());
        assert!(tree.get("node_modules/cuda/libtorch.so").is_none());
        let warn = backend
            .take_scratch_warning(&att.attachment_id)
            .expect("expected structured scratch warning on overflow");
        assert!(
            warn.contains("scratch_overflow") || warn.contains("MAX_FILE_BYTES"),
            "unexpected warning: {warn}"
        );
        // Subsequent take returns None (consumed).
        assert!(backend.take_scratch_warning(&att.attachment_id).is_none());

        backend.release(&att.attachment_id).await.unwrap();
    }

    #[tokio::test]
    async fn local_max_duration_sec_watchdog_releases_expired_attachment() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = LocalSandboxBackend::new(ws_store.clone(), tx_store);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let spec = ComputeSpec {
            max_duration_sec: 1,
            ..Default::default()
        };
        let att = backend.attach(&ws, &main, spec, false).await.unwrap();
        assert!(backend.workdir_path(&att.attachment_id).is_some());
        tokio::time::sleep(Duration::from_millis(1250)).await;
        assert!(
            backend.workdir_path(&att.attachment_id).is_none(),
            "watchdog must release attachment after max_duration_sec"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn checkpoint_overlay_rejects_symlink_ancestors_in_deleted_files_and_added_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), b"host-intact").unwrap();

        let wd = dir.path().join("wd");
        fs::create_dir_all(&wd).unwrap();
        std::os::unix::fs::symlink(&outside, wd.join("esc")).unwrap();

        let stage = dir.path().join("stage");
        fs::create_dir_all(stage.join("files")).unwrap();
        let manifest = CheckpointOverlayManifest {
            version: 1,
            checkpoint_id: "snap_l3_del".to_string(),
            snapshot_uri: "file:///tmp/snap_l3_del".to_string(),
            workspace_id: "ws_l3".to_string(),
            base_version: "ver_1".to_string(),
            added_or_modified_files: Vec::new(),
            deleted_files: vec!["esc/keep.txt".to_string()],
            added_dirs: Vec::new(),
            deleted_dirs: Vec::new(),
            file_modes: BTreeMap::new(),
            symlinks: BTreeMap::new(),
        };
        fs::write(
            stage.join("manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let archive = dir.path().join("del_esc.tar.gz");
        let tar = std::process::Command::new("tar")
            .args(["-czf"])
            .arg(&archive)
            .arg("-C")
            .arg(&stage)
            .args(["manifest.json", "files"])
            .output()
            .unwrap();
        assert!(tar.status.success());

        let err = restore_checkpoint_overlay(&archive, &wd)
            .await
            .expect_err("restore_checkpoint_overlay must reject symlink ancestor in deleted_files");
        assert!(err.to_string().contains("symlink"), "err: {err}");
        assert!(
            outside.join("keep.txt").is_file(),
            "outside file must NOT be deleted through symlink ancestor!"
        );
    }

    #[cfg(unix)]
    #[test]
    fn copy_dir_recursive_validated_blocks_reverse_direction_chained_symlink_escape() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let workdir = dir.path().join("workdir");
        let scratch = dir.path().join("scratch");
        fs::create_dir_all(workdir.join("sub")).unwrap();
        fs::create_dir_all(scratch.join("node_modules")).unwrap();

        // Existing committed symlink in workdir: `sub/escape -> ../node_modules/hop/..` (valid alone).
        symlink("../node_modules/hop/..", workdir.join("sub/escape")).unwrap();
        // Incoming scratch symlink: `node_modules/hop -> ..` (valid alone, but causes `sub/escape`
        // to escape workdir root when merged!). Also include a benign sibling symlink to verify
        // only the offending scratch symlink is stripped.
        symlink("..", scratch.join("node_modules/hop")).unwrap();
        symlink("pkg.js", scratch.join("node_modules/safe_link")).unwrap();
        fs::write(
            scratch.join("node_modules/pkg.js"),
            b"module.exports = 1;\n",
        )
        .unwrap();

        let policy = SubtreePolicy::default();
        restore_scratch_dirs(&scratch, &workdir, &policy).unwrap();

        assert!(
            fs::symlink_metadata(workdir.join("node_modules/hop")).is_err(),
            "scratch symlink causing reverse-direction chained escape MUST be rejected"
        );
        assert!(
            fs::symlink_metadata(workdir.join("node_modules/safe_link"))
                .unwrap()
                .file_type()
                .is_symlink(),
            "unrelated safe scratch symlink should still be restored"
        );
        // Combined symlink map on disk must satisfy full chain validation.
        let on_disk = collect_symlinks_on_disk(&workdir).unwrap();
        validate_all_symlink_chains(&on_disk).unwrap();
    }

    #[test]
    fn save_scratch_dirs_clears_stale_cache_when_scratch_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let workdir = dir.path().join("workdir");
        let scratch = dir.path().join("scratch");
        let policy = SubtreePolicy::default();

        fs::create_dir_all(workdir.join("node_modules/pkg")).unwrap();
        fs::write(workdir.join("node_modules/pkg/index.js"), b"v1").unwrap();
        fs::create_dir_all(workdir.join(".venv/bin")).unwrap();
        fs::write(workdir.join(".venv/bin/python"), b"py").unwrap();

        save_scratch_dirs(&workdir, &scratch, &policy).unwrap();
        assert!(scratch.join("node_modules/pkg/index.js").is_file());
        assert!(scratch.join(".venv/bin/python").is_file());

        // Delete one scratch dir (`.venv`) while keeping `node_modules`.
        fs::remove_dir_all(workdir.join(".venv")).unwrap();
        save_scratch_dirs(&workdir, &scratch, &policy).unwrap();
        assert!(scratch.join("node_modules/pkg/index.js").is_file());
        assert!(
            !scratch.join(".venv").exists(),
            "deleted .venv scratch dir must be pruned from host cache"
        );

        // Delete all remaining scratch dirs (`dirs.is_empty()`): entire stale cache must be cleared.
        fs::remove_dir_all(workdir.join("node_modules")).unwrap();
        save_scratch_dirs(&workdir, &scratch, &policy).unwrap();
        assert!(
            !scratch.exists(),
            "empty scratch dirs must clear stale host scratch cache instead of resurrecting it"
        );
    }

    #[tokio::test]
    async fn emit_exec_chunk_and_exec_stream_cancel_on_receiver_disconnect() {
        // 1. emit_exec_chunk returns false on SendError both WITH and WITHOUT a deadline.
        let (tx1, rx1) = tokio::sync::mpsc::channel::<ExecChunk>(1);
        drop(rx1);
        let mut chunks = Vec::new();
        assert!(
            !emit_exec_chunk(
                ExecChunk {
                    stream: ExecStream::Stdout,
                    data: b"x".to_vec(),
                },
                &Some(tx1.clone()),
                &mut chunks,
                None,
            )
            .await,
            "emit_exec_chunk without deadline must return false on SendError"
        );
        assert!(
            !emit_exec_chunk(
                ExecChunk {
                    stream: ExecStream::Stdout,
                    data: b"x".to_vec(),
                },
                &Some(tx1),
                &mut chunks,
                Some(tokio::time::Instant::now() + Duration::from_secs(10)),
            )
            .await,
            "emit_exec_chunk with deadline must return false on SendError"
        );

        // 2. Dropping exec_stream receiver kills a long-running local command immediately
        //    (both noisy and silent!).
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = LocalSandboxBackend::new(ws_store.clone(), tx_store);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let att = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel::<ExecChunk>(4);
        let backend_c = backend.clone();
        let att_id = att.attachment_id.clone();
        let exec_handle = tokio::spawn(async move {
            backend_c
                .exec_stream(
                    &att_id,
                    ExecSpec {
                        command: ExecCommand::Shell("echo ready; sleep 30".to_string()),
                        cwd: None,
                        env: BTreeMap::new(),
                        inherit_env: false,
                        timeout_ms: Some(30_000),
                    },
                    tx,
                )
                .await
        });
        let first = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&first.data).contains("ready"));
        // Drop receiver while command is silently sleeping 30s.
        drop(rx);
        let res = tokio::time::timeout(Duration::from_secs(3), exec_handle)
            .await
            .expect("exec_stream must cancel promptly when receiver drops")
            .unwrap()
            .unwrap();
        assert!(matches!(res.status, ExecStatus::Timeout));
        backend.release(&att.attachment_id).await.unwrap();
    }

    #[tokio::test]
    async fn local_resume_rejects_gpu_checkpoint_without_forking_branch() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = LocalSandboxBackend::new(ws_store.clone(), Arc::clone(&tx_store));
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let head = ws_store.head(&ws, &main).unwrap();

        let cp_id = SnapshotId::generate();
        tx_store
            .register_checkpoint(&MachineCheckpoint {
                checkpoint_id: cp_id.clone(),
                attachment_id: AttachmentId::generate(),
                bound_workspace_id: ws.clone(),
                bound_version_id: head,
                snapshot_uri: "file:///gpu-cp".to_string(),
                spec: ComputeSpec::gpu("H100", 1),
                created_at: Utc::now(),
            })
            .unwrap();

        assert_eq!(backend.checkpoint_requires_gpu(&cp_id).unwrap(), Some(true));
        let branches_before = ws_store.list_branches(&ws).unwrap().len();
        let err = backend
            .resume(&cp_id)
            .await
            .expect_err("LocalSandboxBackend must reject resuming GPU checkpoints");
        assert!(matches!(err, KelsonError::InvalidArgument(_)));
        assert_eq!(
            ws_store.list_branches(&ws).unwrap().len(),
            branches_before,
            "rejected GPU resume must not fork an orphaned resume/... branch"
        );
    }

    #[tokio::test]
    async fn local_attach_rejects_egress_allowlist_fail_closed() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = LocalSandboxBackend::new(ws_store.clone(), tx_store);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let mut spec = ComputeSpec::small_cpu();
        spec.network = NetworkMode::EgressAllowlist;
        spec.allowed_hosts = vec!["pypi.org".to_string()];

        let err = backend.attach(&ws, &main, spec, false).await.expect_err(
            "LocalSandboxBackend must unconditionally reject NetworkMode::EgressAllowlist",
        );
        assert!(matches!(err, KelsonError::InvalidArgument(_)));
        let msg = err.to_string();
        assert!(
            msg.contains("docker") && msg.contains("firecracker-ublk"),
            "error should direct users to docker or firecracker-ublk: {msg}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn wipe_non_scratch_tree_removes_read_only_0o555_dirs_and_preserves_scratch() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_ro = outside.path().join("external_ro");
        fs::create_dir(&outside_ro).unwrap();
        fs::write(outside_ro.join("keep.txt"), b"keep").unwrap();
        fs::set_permissions(&outside_ro, fs::Permissions::from_mode(0o555)).unwrap();

        let root = tmp.path();
        // Nested 0o555 non-scratch directory with read-only file.
        let ro_nested = root.join("go-mod-cache/pkg/v1");
        fs::create_dir_all(&ro_nested).unwrap();
        let ro_file = ro_nested.join("mod.go");
        fs::write(&ro_file, b"package v1\n").unwrap();
        fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&ro_nested, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(
            root.join("go-mod-cache/pkg"),
            fs::Permissions::from_mode(0o555),
        )
        .unwrap();
        fs::set_permissions(root.join("go-mod-cache"), fs::Permissions::from_mode(0o555)).unwrap();

        // 0o555 parent directory containing BOTH a non-scratch file and a scratch `node_modules` dir.
        let mixed_parent = root.join("apps/web");
        fs::create_dir_all(mixed_parent.join("node_modules/pkg")).unwrap();
        fs::write(
            mixed_parent.join("node_modules/pkg/index.js"),
            b"module.exports=1;\n",
        )
        .unwrap();
        fs::write(mixed_parent.join("stale.txt"), b"delete me").unwrap();
        fs::set_permissions(&mixed_parent, fs::Permissions::from_mode(0o555)).unwrap();

        // Symlink pointing to an external 0o555 dir must be unlinked without touching target mode/files.
        std::os::unix::fs::symlink(&outside_ro, root.join("ext_link")).unwrap();

        let policy = SubtreePolicy::default();
        wipe_non_scratch_tree(root, &policy).unwrap();

        assert!(!root.join("go-mod-cache").exists());
        assert!(!root.join("ext_link").exists());
        assert!(!mixed_parent.join("stale.txt").exists());
        assert!(mixed_parent.join("node_modules/pkg/index.js").exists());

        // External target directory must be untouched and still 0o555.
        assert!(outside_ro.join("keep.txt").exists());
        assert_eq!(
            fs::symlink_metadata(&outside_ro)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o555
        );

        // Restore mode so tempfile::TempDir cleanup can remove `outside_ro`.
        fs::set_permissions(&outside_ro, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[tokio::test]
    async fn local_resume_cleans_up_resume_branch_when_attach_inner_fails() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = LocalSandboxBackend::new(ws_store.clone(), Arc::clone(&tx_store));
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let head = ws_store.head(&ws, &main).unwrap();

        // EgressAllowlist passes the GPU pre-check in `resume` but fails inside `attach_inner`,
        // exercising the post-fork_branch cleanup path deterministically.
        let mut spec = ComputeSpec::small_cpu();
        spec.network = NetworkMode::EgressAllowlist;
        spec.allowed_hosts = vec!["pypi.org".to_string()];

        let cp_id = SnapshotId::generate();
        tx_store
            .register_checkpoint(&MachineCheckpoint {
                checkpoint_id: cp_id.clone(),
                attachment_id: AttachmentId::generate(),
                bound_workspace_id: ws.clone(),
                bound_version_id: head,
                snapshot_uri: "file:///nonexistent".to_string(),
                spec,
                created_at: Utc::now(),
            })
            .unwrap();

        let branches_before: Vec<String> = ws_store
            .list_branches(&ws)
            .unwrap()
            .into_iter()
            .map(|b| b.branch.as_str().to_string())
            .collect();
        let err = backend
            .resume(&cp_id)
            .await
            .expect_err("attach_inner must fail on EgressAllowlist");
        assert!(matches!(err, KelsonError::InvalidArgument(_)));
        let branches_after: Vec<String> = ws_store
            .list_branches(&ws)
            .unwrap()
            .into_iter()
            .map(|b| b.branch.as_str().to_string())
            .collect();
        assert_eq!(
            branches_after, branches_before,
            "failed attach_inner must delete the newly forked resume/* branch"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fd_pinned_traversal_never_chmods_traverses_or_deletes_symlink_targets() {
        let outside = tempfile::tempdir().unwrap();
        let ext_file = outside.path().join("secret.txt");
        fs::write(&ext_file, b"top-secret").unwrap();
        fs::set_permissions(&ext_file, fs::Permissions::from_mode(0o400)).unwrap();

        let ext_dir = outside.path().join("ext_ro_dir");
        fs::create_dir(&ext_dir).unwrap();
        let ext_nested_file = ext_dir.join("keep.txt");
        fs::write(&ext_nested_file, b"do-not-delete").unwrap();
        fs::set_permissions(&ext_nested_file, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(&ext_dir, fs::Permissions::from_mode(0o555)).unwrap();

        // 1. wipe_non_scratch_tree refuses a symlink root without touching target dir/files/modes.
        let sym_root_parent = tempfile::tempdir().unwrap();
        let sym_root = sym_root_parent.path().join("root_link");
        std::os::unix::fs::symlink(&ext_dir, &sym_root).unwrap();
        assert!(wipe_non_scratch_tree(&sym_root, &SubtreePolicy::default()).is_err());
        assert_eq!(
            fs::symlink_metadata(&ext_dir).unwrap().permissions().mode() & 0o777,
            0o555
        );
        assert!(ext_nested_file.exists());

        // 2. make_tree_writable_best_effort and make_tree_dirs_writable_no_follow never touch
        //    symlink-to-file or symlink-to-dir targets (even nested inside 0o555 subdirs).
        let tree_tmp = tempfile::tempdir().unwrap();
        let ro_sub = tree_tmp.path().join("ro_sub");
        fs::create_dir(&ro_sub).unwrap();
        let real_ro_file = ro_sub.join("real.txt");
        fs::write(&real_ro_file, b"real").unwrap();
        fs::set_permissions(&real_ro_file, fs::Permissions::from_mode(0o400)).unwrap();
        std::os::unix::fs::symlink(&ext_file, ro_sub.join("link_to_file")).unwrap();
        std::os::unix::fs::symlink(&ext_dir, ro_sub.join("link_to_dir")).unwrap();
        std::os::unix::fs::symlink(&ext_file, tree_tmp.path().join("top_file_link")).unwrap();
        std::os::unix::fs::symlink(&ext_dir, tree_tmp.path().join("top_dir_link")).unwrap();
        fs::set_permissions(&ro_sub, fs::Permissions::from_mode(0o555)).unwrap();

        // Passing a symlink directly to make_tree_writable_best_effort must be a no-op.
        make_tree_writable_best_effort(&tree_tmp.path().join("top_dir_link"), 0);
        make_tree_writable_best_effort(&tree_tmp.path().join("top_file_link"), 0);
        assert_eq!(
            fs::symlink_metadata(&ext_dir).unwrap().permissions().mode() & 0o777,
            0o555
        );
        assert_eq!(
            fs::symlink_metadata(&ext_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o400
        );

        // make_tree_dirs_writable_no_follow updates real 0o555 subdirs, leaving symlink targets untouched.
        let root_fd = open_dir_nofollow(tree_tmp.path()).unwrap();
        make_tree_dirs_writable_no_follow(root_fd.as_raw_fd(), 0);
        drop(root_fd);
        assert_eq!(
            fs::symlink_metadata(&ro_sub).unwrap().permissions().mode() & 0o700,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&ext_dir).unwrap().permissions().mode() & 0o777,
            0o555
        );
        assert_eq!(
            fs::symlink_metadata(&ext_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o400
        );

        // Re-lock ro_sub to 0o555, run make_tree_writable_best_effort on tree_tmp:
        // real subdirs & files become writable; external symlink targets stay 0o555 / 0o400.
        fs::set_permissions(&ro_sub, fs::Permissions::from_mode(0o555)).unwrap();
        make_tree_writable_best_effort(tree_tmp.path(), 0);
        assert_eq!(
            fs::symlink_metadata(&ro_sub).unwrap().permissions().mode() & 0o700,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&real_ro_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o600,
            0o600
        );
        assert_eq!(
            fs::symlink_metadata(&ext_dir).unwrap().permissions().mode() & 0o777,
            0o555
        );
        assert_eq!(
            fs::symlink_metadata(&ext_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o400
        );

        // 3. wipe_non_scratch_tree deletes 0o555 subdirs (including nested symlinks and subtrees
        //    deeper than MAX_SCRATCH_SCAN_DEPTH) without ever chmodding or deleting external targets.
        let wipe_tmp = tempfile::tempdir().unwrap();
        let nested_ro = wipe_tmp.path().join("ro_dir/inner");
        fs::create_dir_all(&nested_ro).unwrap();
        fs::write(nested_ro.join("drop.txt"), b"x").unwrap();
        std::os::unix::fs::symlink(&ext_file, nested_ro.join("nested_file_sym")).unwrap();
        std::os::unix::fs::symlink(&ext_dir, nested_ro.join("nested_dir_sym")).unwrap();
        fs::set_permissions(&nested_ro, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(
            wipe_tmp.path().join("ro_dir"),
            fs::Permissions::from_mode(0o555),
        )
        .unwrap();

        let mut deep = wipe_tmp.path().to_path_buf();
        for i in 0..(MAX_SCRATCH_SCAN_DEPTH + 3) {
            deep.push(format!("d{i}"));
        }
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("deep.txt"), b"deep").unwrap();
        std::os::unix::fs::symlink(&ext_dir, deep.join("deep_dir_sym")).unwrap();
        std::os::unix::fs::symlink(&ext_file, deep.join("deep_file_sym")).unwrap();
        fs::set_permissions(&deep, fs::Permissions::from_mode(0o555)).unwrap();

        wipe_non_scratch_tree(wipe_tmp.path(), &SubtreePolicy::default()).unwrap();
        assert!(!wipe_tmp.path().join("ro_dir").exists());
        assert!(!wipe_tmp.path().join("d0").exists());

        // External file and directory MUST remain intact with original modes.
        assert_eq!(fs::read(&ext_file).unwrap(), b"top-secret");
        assert_eq!(
            fs::symlink_metadata(&ext_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o400
        );
        assert_eq!(fs::read(&ext_nested_file).unwrap(), b"do-not-delete");
        assert_eq!(
            fs::symlink_metadata(&ext_nested_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o400
        );
        assert_eq!(
            fs::symlink_metadata(&ext_dir).unwrap().permissions().mode() & 0o777,
            0o555
        );

        // Restore modes for tempdir cleanup.
        fs::set_permissions(&ext_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&ext_nested_file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&ext_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn eacces_000_111_300_dirs_recover_on_discard_staged_and_remove_dir_best_effort() {
        let dir = tempfile::tempdir().unwrap();
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = LocalSandboxBackend::new(ws_store.clone(), Arc::clone(&tx_store))
            .with_scratch_root(dir.path().join("scratch"), dir.path().join("run"));

        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("base.txt", b"clean\n", false).unwrap();
        tx.commit("v1").unwrap();

        let att = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let workdir = backend.workdir_path(&att.attachment_id).unwrap();

        // Create 0o000, 0o111, and 0o300 nested non-empty dirs plus an external 0o000 symlink target.
        let ext_dir = dir.path().join("external_locked");
        fs::create_dir_all(ext_dir.join("inner")).unwrap();
        fs::write(ext_dir.join("inner/secret.txt"), b"keep").unwrap();
        fs::set_permissions(&ext_dir, fs::Permissions::from_mode(0o000)).unwrap();

        let res = backend
            .exec(
                &att.attachment_id,
                "mkdir -p d000/sub d111/sub d300/sub && echo x > d000/sub/f && echo y > d111/sub/f && echo z > d300/sub/f && chmod 000 d000/sub d000 && chmod 111 d111 && chmod 300 d300",
            )
            .await
            .unwrap();
        assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
        std::os::unix::fs::symlink(&ext_dir, workdir.join("sym_ext")).unwrap();

        // Also lock the workdir root itself to 0o000 to verify open_dir_nofollow EACCES recovery.
        fs::set_permissions(&workdir, fs::Permissions::from_mode(0o000)).unwrap();

        backend
            .discard_staged(&att.attachment_id)
            .await
            .expect("discard_staged must recover from 0o000/0o111/0o300 dirs");

        assert!(!workdir.join("d000").exists());
        assert!(!workdir.join("d111").exists());
        assert!(!workdir.join("d300").exists());
        assert!(!workdir.join("sym_ext").exists());
        assert_eq!(
            fs::read_to_string(workdir.join("base.txt")).unwrap(),
            "clean\n"
        );

        // External 0o000 symlink target must NEVER be chmodded or deleted.
        assert_eq!(
            fs::symlink_metadata(&ext_dir).unwrap().permissions().mode() & 0o777,
            0o000
        );
        fs::set_permissions(&ext_dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(fs::read(ext_dir.join("inner/secret.txt")).unwrap(), b"keep");

        // Verify remove_dir_best_effort cleanly deletes a standalone 0o000 root containing 0o000 subdirs.
        let rm_target = dir.path().join("rm_locked");
        fs::create_dir_all(rm_target.join("nested/leaf")).unwrap();
        fs::write(rm_target.join("nested/leaf/file.txt"), b"bye").unwrap();
        fs::set_permissions(
            rm_target.join("nested/leaf/file.txt"),
            fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        fs::set_permissions(
            rm_target.join("nested/leaf"),
            fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        fs::set_permissions(rm_target.join("nested"), fs::Permissions::from_mode(0o111)).unwrap();
        fs::set_permissions(&rm_target, fs::Permissions::from_mode(0o000)).unwrap();

        remove_dir_best_effort(&rm_target);
        assert!(
            !rm_target.exists(),
            "remove_dir_best_effort must remove 0o000/0o111 trees completely"
        );

        backend.release(&att.attachment_id).await.unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn wipe_non_scratch_wipes_scratch_symlinks_files_and_backslash_names_but_keeps_real_dirs() {
        let outside = tempfile::tempdir().unwrap();
        let ext_dir = outside.path().join("etc_like");
        fs::create_dir(&ext_dir).unwrap();
        fs::write(ext_dir.join("passwd"), b"root").unwrap();

        let root = tempfile::tempdir().unwrap();
        let policy = SubtreePolicy::default();

        // 1. Real top-level and nested scratch dirs MUST be preserved.
        fs::create_dir_all(root.path().join("apps/web/node_modules/pkg")).unwrap();
        fs::write(
            root.path().join("apps/web/node_modules/pkg/index.js"),
            b"ok",
        )
        .unwrap();

        // 2. Host-escaping symlink at ScratchBlock path (top-level & nested) MUST be wiped.
        std::os::unix::fs::symlink(&ext_dir, root.path().join("node_modules")).unwrap();
        fs::create_dir_all(root.path().join("untracked")).unwrap();
        std::os::unix::fs::symlink(&ext_dir, root.path().join("untracked/node_modules")).unwrap();

        // 3. Regular file at ScratchBlock path MUST be wiped.
        fs::create_dir_all(root.path().join("fake_pkg")).unwrap();
        fs::write(root.path().join("fake_pkg/target"), b"not a dir").unwrap();

        // 4. Literal backslash filename `foo\node_modules` MUST NOT match ScratchBlock on Unix.
        fs::write(root.path().join(r"foo\node_modules"), b"literal backslash").unwrap();
        fs::create_dir_all(root.path().join(r"bar\node_modules")).unwrap();
        fs::write(root.path().join(r"bar\node_modules/f.txt"), b"x").unwrap();

        wipe_non_scratch_tree(root.path(), &policy).unwrap();

        assert!(
            root.path()
                .join("apps/web/node_modules/pkg/index.js")
                .exists(),
            "real ScratchBlock dir must be preserved"
        );
        assert!(
            fs::symlink_metadata(root.path().join("node_modules")).is_err(),
            "symlink at ScratchBlock path must be wiped"
        );
        assert!(
            !root.path().join("untracked").exists(),
            "untracked parent holding only ScratchBlock symlink must be wiped"
        );
        assert!(
            !root.path().join("fake_pkg").exists(),
            "regular file at ScratchBlock path and its untracked parent must be wiped"
        );
        assert!(
            !root.path().join(r"foo\node_modules").exists(),
            "literal backslash file must be wiped on Unix"
        );
        assert!(
            !root.path().join(r"bar\node_modules").exists(),
            "literal backslash dir must be wiped on Unix"
        );
        assert!(
            ext_dir.join("passwd").exists(),
            "external symlink target must remain untouched"
        );
    }

    #[tokio::test]
    async fn local_attach_rejects_excessive_max_duration_sec_without_overflow_panic() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = LocalSandboxBackend::new(ws_store.clone(), tx_store);

        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        for bad_dur in [u64::MAX, DEFAULT_MAX_SANDBOX_DURATION_SEC + 1] {
            let mut spec = ComputeSpec::small_cpu();
            spec.max_duration_sec = bad_dur;
            let err = backend
                .attach(&ws, &main, spec, false)
                .await
                .expect_err("excessive max_duration_sec must return InvalidArgument");
            assert!(
                matches!(err, KelsonError::InvalidArgument(_)),
                "expected InvalidArgument for max_duration_sec={bad_dur}, got {err:?}"
            );
        }

        // Valid boundary values (0 = disabled, and DEFAULT_MAX_SANDBOX_DURATION_SEC) must succeed.
        for ok_dur in [0, DEFAULT_MAX_SANDBOX_DURATION_SEC] {
            let mut spec = ComputeSpec::small_cpu();
            spec.max_duration_sec = ok_dur;
            let att = backend.attach(&ws, &main, spec, false).await.unwrap();
            backend.release(&att.attachment_id).await.unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn local_release_and_drop_remove_0o555_and_0o000_workdirs_without_leaking() {
        let dir = tempfile::tempdir().unwrap();
        let run_root = dir.path().join("run");
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = LocalSandboxBackend::new(ws_store.clone(), Arc::clone(&tx_store))
            .with_scratch_root(dir.path().join("scratch"), &run_root);

        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        // 1. Explicit release() cleans 0o555 (Go mod cache style) and 0o000 subdirs.
        let att1 = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let wd1 = backend.workdir_path(&att1.attachment_id).unwrap();
        let res = backend
            .exec(
                &att1.attachment_id,
                "mkdir -p mod/cache locked && echo a > mod/cache/a && echo b > locked/b && chmod 555 mod/cache mod && chmod 000 locked",
            )
            .await
            .unwrap();
        assert_eq!(res.exit_code, 0);
        backend.release(&att1.attachment_id).await.unwrap();
        assert!(
            !wd1.exists(),
            "release() must remove workdir containing 0o555/0o000 subdirs: {}",
            wd1.display()
        );

        // 2. Dropping backend without release() triggers ActiveAttachment::drop cleanup too.
        let att2 = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let wd2 = backend.workdir_path(&att2.attachment_id).unwrap();
        let res2 = backend
            .exec(
                &att2.attachment_id,
                "mkdir -p mod && echo x > mod/a && chmod 555 mod",
            )
            .await
            .unwrap();
        assert_eq!(res2.exit_code, 0);
        drop(backend);
        assert!(
            !wd2.exists(),
            "Drop of ActiveAttachment must remove workdir containing 0o555 subdir: {}",
            wd2.display()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn checkpoint_and_resume_handles_implicit_parent_dir_replaced_by_file_symlink_or_deleted()
    {
        let dir = tempfile::tempdir().unwrap();
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = LocalSandboxBackend::new(ws_store.clone(), Arc::clone(&tx_store))
            .with_scratch_root(dir.path().join("scratch"), dir.path().join("run"));

        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        // WorkspaceTx::write creates implicit parent dir `foo` (not in base_tree.dirs).
        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("foo/bar.txt", b"original\n", false).unwrap();
        tx.write("keep.txt", b"target\n", false).unwrap();
        tx.commit("v1").unwrap();

        // Case 1: Replace implicit-parent dir `foo` with a regular file.
        let att1 = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let r1 = backend
            .exec(&att1.attachment_id, "rm -rf foo && echo hi > foo")
            .await
            .unwrap();
        assert_eq!(r1.exit_code, 0);
        let cp1 = backend
            .checkpoint(&att1.attachment_id, "snap://replace-file")
            .await
            .unwrap();
        let res1 = backend.resume(&cp1).await.unwrap();
        let wd1 = backend.workdir_path(&res1.attachment_id).unwrap();
        assert!(wd1.join("foo").is_file());
        assert_eq!(fs::read_to_string(wd1.join("foo")).unwrap(), "hi\n");
        backend.release(&att1.attachment_id).await.unwrap();
        backend.release(&res1.attachment_id).await.unwrap();

        // Case 2: Replace implicit-parent dir `foo` with a symlink.
        let att2 = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let r2 = backend
            .exec(&att2.attachment_id, "rm -rf foo && ln -s keep.txt foo")
            .await
            .unwrap();
        assert_eq!(r2.exit_code, 0);
        let cp2 = backend
            .checkpoint(&att2.attachment_id, "snap://replace-symlink")
            .await
            .unwrap();
        let res2 = backend.resume(&cp2).await.unwrap();
        let wd2 = backend.workdir_path(&res2.attachment_id).unwrap();
        let md2 = fs::symlink_metadata(wd2.join("foo")).unwrap();
        assert!(md2.file_type().is_symlink());
        assert_eq!(
            fs::read_link(wd2.join("foo")).unwrap(),
            Path::new("keep.txt")
        );
        backend.release(&att2.attachment_id).await.unwrap();
        backend.release(&res2.attachment_id).await.unwrap();

        // Case 3: Delete implicit-parent dir `foo` entirely (must not resurrect empty `foo/`).
        let att3 = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let r3 = backend
            .exec(&att3.attachment_id, "rm -rf foo")
            .await
            .unwrap();
        assert_eq!(r3.exit_code, 0);
        let cp3 = backend
            .checkpoint(&att3.attachment_id, "snap://delete-dir")
            .await
            .unwrap();
        let res3 = backend.resume(&cp3).await.unwrap();
        let wd3 = backend.workdir_path(&res3.attachment_id).unwrap();
        assert!(
            fs::symlink_metadata(wd3.join("foo")).is_err(),
            "deleted implicit-parent dir must not be resurrected on resume"
        );
        backend.release(&att3.attachment_id).await.unwrap();
        backend.release(&res3.attachment_id).await.unwrap();

        // Case 4: Legacy overlay archive (empty deleted_dirs) restoring file over existing 0o555 dir.
        let checkpoints_dir = backend.checkpoints_dir().unwrap();
        let archive1 = resolve_checkpoint_archive_path(&checkpoints_dir, &cp1, "").unwrap();
        let target_wd = tempfile::tempdir().unwrap();
        fs::create_dir_all(target_wd.path().join("foo/leftover")).unwrap();
        fs::write(target_wd.path().join("foo/leftover/x.txt"), b"old").unwrap();
        fs::set_permissions(
            target_wd.path().join("foo/leftover"),
            fs::Permissions::from_mode(0o555),
        )
        .unwrap();
        fs::set_permissions(
            target_wd.path().join("foo"),
            fs::Permissions::from_mode(0o555),
        )
        .unwrap();
        restore_checkpoint_overlay(&archive1, target_wd.path())
            .await
            .expect("restore_checkpoint_overlay must remove existing non-symlink dir before copy");
        assert!(target_wd.path().join("foo").is_file());
        assert_eq!(
            fs::read_to_string(target_wd.path().join("foo")).unwrap(),
            "hi\n"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn local_shell_exec_uses_absolute_bin_sh_under_empty_and_hijacked_path() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = LocalSandboxBackend::new(ws_store.clone(), tx_store);

        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let att = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let wd = backend.workdir_path(&att.attachment_id).unwrap();

        // 1. Empty PATH must still spawn /bin/sh cleanly.
        let mut empty_env = BTreeMap::new();
        empty_env.insert("PATH".to_string(), String::new());
        let res = backend
            .exec_detailed(
                &att.attachment_id,
                ExecSpec {
                    command: ExecCommand::Shell("echo ok".to_string()),
                    cwd: None,
                    env: empty_env,
                    inherit_env: false,
                    timeout_ms: Some(10_000),
                },
            )
            .await
            .unwrap();
        assert!(
            matches!(res.status, ExecStatus::Exited(0)),
            "expected Exited(0), got {:?}",
            res.status
        );
        let stdout: String = res
            .chunks
            .iter()
            .filter(|c| c.stream == ExecStream::Stdout)
            .map(|c| String::from_utf8_lossy(&c.data).into_owned())
            .collect();
        assert_eq!(stdout, "ok\n");

        // 2. A malicious `sh` placed first in PATH must NEVER hijack ExecCommand::Shell.
        let hijack_dir = wd.join("hijack_bin");
        fs::create_dir_all(&hijack_dir).unwrap();
        let fake_sh = hijack_dir.join("sh");
        fs::write(&fake_sh, b"#!/bin/sh\necho HIJACKED\n").unwrap();
        fs::set_permissions(&fake_sh, fs::Permissions::from_mode(0o755)).unwrap();

        let mut hijack_env = BTreeMap::new();
        hijack_env.insert(
            "PATH".to_string(),
            hijack_dir.to_string_lossy().into_owned(),
        );
        let res2 = backend
            .exec_detailed(
                &att.attachment_id,
                ExecSpec {
                    command: ExecCommand::Shell("echo safe".to_string()),
                    cwd: None,
                    env: hijack_env,
                    inherit_env: false,
                    timeout_ms: Some(10_000),
                },
            )
            .await
            .unwrap();
        assert!(
            matches!(res2.status, ExecStatus::Exited(0)),
            "expected Exited(0), got {:?}",
            res2.status
        );
        let stdout2: String = res2
            .chunks
            .iter()
            .filter(|c| c.stream == ExecStream::Stdout)
            .map(|c| String::from_utf8_lossy(&c.data).into_owned())
            .collect();
        assert_eq!(stdout2, "safe\n");

        backend.release(&att.attachment_id).await.unwrap();
    }

    #[tokio::test]
    async fn local_watchdog_release_completes_without_self_abort_and_explicit_release_aborts_watchdog()
     {
        use tokio::sync::Notify;

        let dir = tempfile::tempdir().unwrap();
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = LocalSandboxBackend::new(ws_store.clone(), tx_store)
            .with_scratch_root(dir.path().join("scratch"), dir.path().join("run"));

        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let head = ws_store.head(&ws, &main).unwrap();

        let make_att = |att_id: AttachmentId, watchdog_abort: Option<tokio::task::AbortHandle>| {
            let wd = tempfile::tempdir_in(dir.path()).unwrap();
            let wd_path = wd.path().to_path_buf();
            fs::write(wd_path.join("marker.txt"), b"ok").unwrap();
            let (cancel_tx, _) = tokio::sync::watch::channel(false);
            let (exec_drain_tx, exec_drain_rx) = tokio::sync::mpsc::channel(1);
            let att = ActiveAttachment {
                handle: AttachmentHandle {
                    attachment_id: att_id,
                    workspace_id: ws.clone(),
                    branch: main.clone(),
                    base_version: head.clone(),
                    spec: ComputeSpec::small_cpu(),
                    attach_ms: 0.0,
                    main_diverged: false,
                    isolated_from_checkpoint: None,
                },
                workdir: wd,
                base_tree: FileTree::default(),
                base_block_manifest_ref: None,
                base_scratch_digest: None,
                policy: SubtreePolicy::default(),
                scratch_dir: None,
                ws_lock: None,
                scratch_locks: Arc::downgrade(&backend.scratch_locks),
                expires_at: None,
                watchdog_abort,
                cancel_tx,
                exec_drain_tx: Some(exec_drain_tx),
                exec_drain_rx: Some(exec_drain_rx),
                op_drain: Arc::new(tokio::sync::RwLock::new(())),
                releasing: Arc::new(AtomicBool::new(false)),
                last_scratch_warning: None,
                released: false,
            };
            (att, wd_path)
        };

        // 1. Watchdog-triggered expiry (`abort_watchdog = false`) must complete `release_from_active`
        //    through `spawn_blocking(...).await` WITHOUT self-cancelling the watchdog task.
        let att_id = AttachmentId::generate();
        let trigger = Arc::new(Notify::new());
        let completed = Arc::new(AtomicBool::new(false));
        let active_w = Arc::downgrade(&backend.active);
        let att_id_w = att_id.clone();
        let trigger_w = Arc::clone(&trigger);
        let completed_w = Arc::clone(&completed);
        let watchdog_jh = tokio::spawn(async move {
            trigger_w.notified().await;
            let active = active_w.upgrade().expect("backend active map alive");
            LocalSandboxBackend::release_from_active(&active, &att_id_w, false)
                .await
                .expect("watchdog release_from_active must succeed");
            completed_w.store(true, Ordering::SeqCst);
        });
        let (att, wd_path) = make_att(att_id.clone(), Some(watchdog_jh.abort_handle()));
        backend.active.lock().unwrap().insert(att_id.clone(), att);

        trigger.notify_one();
        watchdog_jh
            .await
            .expect("watchdog task must NOT self-cancel during release_from_active");
        assert!(
            completed.load(Ordering::SeqCst),
            "code after release_from_active(...).await inside watchdog must run"
        );
        assert!(backend.workdir_path(&att_id).is_none());
        assert!(
            !wd_path.exists(),
            "watchdog release must remove workdir {}",
            wd_path.display()
        );

        // 2. Explicit `release()` (`abort_watchdog = true`) must cancel a sleeping watchdog task.
        let att_id2 = AttachmentId::generate();
        let sleeping_jh = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        });
        let (att2, wd_path2) = make_att(att_id2.clone(), Some(sleeping_jh.abort_handle()));
        backend.active.lock().unwrap().insert(att_id2.clone(), att2);

        backend.release(&att_id2).await.unwrap();
        let join_err = sleeping_jh
            .await
            .expect_err("explicit release() must abort sleeping watchdog task");
        assert!(join_err.is_cancelled());
        assert!(!wd_path2.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn deep_nested_160_dirs_with_chmod_000_leaf_cleaned_by_discard_staged_release_and_best_effort()
     {
        let build_deep_locked_tree = |root: &Path, depth: usize| {
            let mut cur = root.to_path_buf();
            let mut mid_path = None;
            for i in 0..depth {
                cur = cur.join("a");
                fs::create_dir(&cur).unwrap();
                if i == 100 {
                    mid_path = Some(cur.clone());
                }
            }
            let payload = cur.join("payload.bin");
            fs::write(&payload, vec![b'Z'; 4096]).unwrap();
            fs::set_permissions(&payload, fs::Permissions::from_mode(0o000)).unwrap();
            fs::set_permissions(&cur, fs::Permissions::from_mode(0o000)).unwrap();
            if let Some(mid) = mid_path {
                fs::set_permissions(&mid, fs::Permissions::from_mode(0o000)).unwrap();
            }
        };

        let dir = tempfile::tempdir().unwrap();
        let run_root = dir.path().join("run");
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = LocalSandboxBackend::new(ws_store.clone(), Arc::clone(&tx_store))
            .with_scratch_root(dir.path().join("scratch"), &run_root);

        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("keep.txt", b"base\n", false).unwrap();
        tx.commit("base").unwrap();

        // 1. `discard_staged()` MUST cleanly wipe 165 nested 1-char dirs with `chmod 000`
        //    at depth 100 and depth 165 (past both old 64 and 128 caps) while preserving `keep.txt`.
        let att = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let wd = backend.workdir_path(&att.attachment_id).unwrap();
        let deep_root = wd.join("deep");
        fs::create_dir(&deep_root).unwrap();
        build_deep_locked_tree(&deep_root, 165);

        backend
            .discard_staged(&att.attachment_id)
            .await
            .expect("discard_staged must succeed on 165-deep chmod 000 directory tree");
        assert!(
            fs::symlink_metadata(&deep_root).is_err(),
            "discard_staged must remove entire 165-deep tree without leaking"
        );
        assert_eq!(fs::read_to_string(wd.join("keep.txt")).unwrap(), "base\n");

        // 2. `release()` MUST cleanly wipe 165 nested 1-char dirs with `chmod 000` leaf + payload
        //    and leave zero leaked host `workdir` directories.
        let deep_root2 = wd.join("deep_release");
        fs::create_dir(&deep_root2).unwrap();
        build_deep_locked_tree(&deep_root2, 165);
        backend.release(&att.attachment_id).await.unwrap();
        assert!(
            !wd.exists(),
            "release() leaked workdir with 165-deep chmod 000 tree: {}",
            wd.display()
        );

        // 3. Direct `remove_dir_best_effort()` MUST cleanly remove a 180-deep `chmod 000` tree.
        let standalone = dir.path().join("standalone_deep");
        fs::create_dir(&standalone).unwrap();
        build_deep_locked_tree(&standalone, 180);
        remove_dir_best_effort(&standalone);
        assert!(
            !standalone.exists(),
            "remove_dir_best_effort leaked 180-deep chmod 000 tree: {}",
            standalone.display()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn local_release_terminates_active_exec_process_group_and_removes_workdir() {
        let dir = tempfile::tempdir().unwrap();
        let run_root = dir.path().join("run");
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = LocalSandboxBackend::new(ws_store.clone(), tx_store)
            .with_scratch_root(dir.path().join("scratch"), &run_root);

        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let att = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let wd = backend.workdir_path(&att.attachment_id).unwrap();
        let pid_dir = tempfile::tempdir().unwrap();
        let sh_pid_file = pid_dir.path().join("sh.pid");
        let child_pid_file = pid_dir.path().join("child.pid");

        let script = format!(
            "echo $$ > '{sh}'; sleep 60 & echo $! > '{ch}'; wait",
            sh = sh_pid_file.display(),
            ch = child_pid_file.display(),
        );

        let backend_exec = backend.clone();
        let att_id_exec = att.attachment_id.clone();
        let exec_task = tokio::spawn(async move {
            backend_exec
                .exec_detailed(
                    &att_id_exec,
                    ExecSpec {
                        command: ExecCommand::Shell(script),
                        cwd: None,
                        env: BTreeMap::new(),
                        inherit_env: false,
                        timeout_ms: None,
                    },
                )
                .await
        });

        // Wait until both the shell and its descendant `sleep 60` have recorded their PIDs.
        let mut sh_pid: Option<i32> = None;
        let mut child_pid: Option<i32> = None;
        for _ in 0..200 {
            if let (Ok(s1), Ok(s2)) = (
                fs::read_to_string(&sh_pid_file),
                fs::read_to_string(&child_pid_file),
            ) && let (Ok(p1), Ok(p2)) = (s1.trim().parse::<i32>(), s2.trim().parse::<i32>())
            {
                sh_pid = Some(p1);
                child_pid = Some(p2);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let sh_pid = sh_pid.expect("exec shell did not start in time");
        let child_pid = child_pid.expect("exec descendant sleep did not start in time");

        let t0 = Instant::now();
        backend.release(&att.attachment_id).await.unwrap();

        let exec_res = tokio::time::timeout(Duration::from_secs(3), exec_task)
            .await
            .expect("exec_detailed must terminate promptly on release()")
            .expect("exec task must not panic")
            .expect("exec_detailed should return Ok(Timeout)");
        assert!(
            matches!(exec_res.status, ExecStatus::Timeout),
            "expected Timeout status on release cancellation, got {:?}",
            exec_res.status
        );
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "release() + exec termination took too long: {:?}",
            t0.elapsed()
        );
        assert!(
            !wd.exists(),
            "workdir must be removed cleanly after release(): {}",
            wd.display()
        );

        // Verify both the shell process and its descendant `sleep 60` are dead (ESRCH).
        for (label, pid) in [("shell", sh_pid), ("descendant", child_pid)] {
            let mut dead = false;
            for _ in 0..50 {
                let rc = unsafe { libc::kill(pid, 0) };
                if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                    dead = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(
                dead,
                "{label} process {pid} survived LocalSandboxBackend::release()"
            );
        }
    }

    #[tokio::test]
    async fn local_scratch_locks_reclaims_dead_ephemeral_branch_entries() {
        let dir = tempfile::tempdir().unwrap();
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = LocalSandboxBackend::new(ws_store.clone(), tx_store)
            .with_scratch_root(dir.path().join("scratch"), dir.path().join("run"));

        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        // 1. Concurrent attachments on the same branch share the exact same Arc<Mutex<()>>.
        let lock_a = backend.ws_scratch_lock(&ws, &main).unwrap();
        let lock_b = backend.ws_scratch_lock(&ws, &main).unwrap();
        assert!(Arc::ptr_eq(&lock_a, &lock_b));
        assert_eq!(backend.scratch_locks.lock().unwrap().len(), 1);

        // 2. Dropping ephemeral `resume/*` branch locks allows subsequent lookups to prune them.
        for i in 0..32 {
            let branch = BranchName::new(format!("resume/cp-{i:04}"));
            let l = backend.ws_scratch_lock(&ws, &branch).unwrap();
            drop(l);
        }
        let _lock_c = backend.ws_scratch_lock(&ws, &main).unwrap();
        assert_eq!(
            backend.scratch_locks.lock().unwrap().len(),
            1,
            "dead ephemeral resume/* entries must be reclaimed on insert"
        );
        drop(_lock_c);
        drop(lock_a);
        drop(lock_b);

        // 3. Full attach -> checkpoint -> repeated resume() + release() leaves zero leaked entries.
        let att = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let cp = backend
            .checkpoint(&att.attachment_id, "snap://lock-leak-test")
            .await
            .unwrap();
        backend.release(&att.attachment_id).await.unwrap();
        assert_eq!(backend.scratch_locks.lock().unwrap().len(), 0);

        for _ in 0..8 {
            let resumed = backend.resume(&cp).await.unwrap();
            assert_eq!(backend.scratch_locks.lock().unwrap().len(), 1);
            backend.release(&resumed.attachment_id).await.unwrap();
            assert_eq!(
                backend.scratch_locks.lock().unwrap().len(),
                0,
                "releasing resumed ephemeral branch must prune its dead scratch_locks entry"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn collect_symlinks_on_disk_scans_depth_128_and_fails_closed_on_caps() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let deep65 = dir.path().join(vec!["a"; 65].join("/"));
        fs::create_dir_all(&deep65).unwrap();
        symlink("../".repeat(65).trim_end_matches('/'), deep65.join("up")).unwrap();

        let found = collect_symlinks_on_disk(dir.path()).unwrap();
        let expected_rel = format!("{}/up", vec!["a"; 65].join("/"));
        assert!(
            found.contains_key(&expected_rel),
            "depth-65 symlink must be discovered by collect_symlinks_on_disk"
        );

        // Exceeding depth cap MUST fail closed (Err), never silently drop deeper symlinks.
        let depth_err = collect_symlinks_on_disk_with_limits(dir.path(), 64, 10_000, 1024 * 1024)
            .expect_err("depth > max_depth must fail closed");
        assert!(
            matches!(depth_err, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SYMLINK_SCAN_DEPTH")),
            "expected MAX_SYMLINK_SCAN_DEPTH error, got {depth_err:?}"
        );

        // Exceeding entry cap MUST fail closed.
        let entry_err = collect_symlinks_on_disk_with_limits(dir.path(), 128, 10, 1024 * 1024)
            .expect_err("entries > max_entries must fail closed");
        assert!(
            matches!(entry_err, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SYMLINK_SCAN_ENTRIES")),
            "expected MAX_SYMLINK_SCAN_ENTRIES error, got {entry_err:?}"
        );

        // Exceeding byte cap MUST fail closed.
        let bytes_err = collect_symlinks_on_disk_with_limits(dir.path(), 128, 10_000, 16)
            .expect_err("symlink metadata > max_bytes must fail closed");
        assert!(
            matches!(bytes_err, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SYMLINK_SCAN_BYTES")),
            "expected MAX_SYMLINK_SCAN_BYTES error, got {bytes_err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn restore_scratch_dirs_blocks_depth_65_cross_subtree_symlink_escapes_both_directions() {
        use std::os::unix::fs::symlink;

        let policy = SubtreePolicy::default();
        let depth65_prefix = vec!["a"; 65].join("/");
        let up65 = vec![".."; 65].join("/");

        // Direction 1: ScratchBlock -> State (depth-65 State symlink `a/...(65x).../up -> ../...(65x)`).
        {
            let dir = tempfile::tempdir().unwrap();
            let workdir = dir.path().join("workdir");
            let scratch = dir.path().join("scratch");
            fs::create_dir_all(workdir.join(&depth65_prefix)).unwrap();
            fs::create_dir_all(scratch.join("node_modules")).unwrap();
            symlink(&up65, workdir.join(&depth65_prefix).join("up")).unwrap();
            symlink(
                format!("../{depth65_prefix}/up/../../../../etc/passwd"),
                scratch.join("node_modules/escape"),
            )
            .unwrap();
            symlink("ok.js", scratch.join("node_modules/safe_link")).unwrap();
            fs::write(scratch.join("node_modules/ok.js"), b"ok\n").unwrap();

            restore_scratch_dirs(&scratch, &workdir, &policy).unwrap();
            assert!(
                fs::symlink_metadata(workdir.join("node_modules/escape")).is_err(),
                "depth-65 ScratchBlock -> State chained escape MUST be rejected"
            );
            assert!(
                fs::symlink_metadata(workdir.join("node_modules/safe_link")).is_ok(),
                "unrelated safe scratch symlink should still be restored"
            );
            let on_disk = collect_symlinks_on_disk(&workdir).unwrap();
            validate_all_symlink_chains(&on_disk).unwrap();
        }

        // Direction 2: State -> ScratchBlock (depth-65 State symlink jumping into scratch `up`).
        {
            let dir = tempfile::tempdir().unwrap();
            let workdir = dir.path().join("workdir");
            let scratch = dir.path().join("scratch");
            fs::create_dir_all(workdir.join(&depth65_prefix)).unwrap();
            fs::create_dir_all(scratch.join("node_modules/b/b/b/b")).unwrap();
            symlink(
                format!("{up65}/node_modules/b/b/b/b/up/../../../../../etc/passwd"),
                workdir.join(&depth65_prefix).join("escape"),
            )
            .unwrap();
            symlink("../../../../..", scratch.join("node_modules/b/b/b/b/up")).unwrap();
            symlink("ok.js", scratch.join("node_modules/safe_link")).unwrap();
            fs::write(scratch.join("node_modules/ok.js"), b"ok\n").unwrap();

            restore_scratch_dirs(&scratch, &workdir, &policy).unwrap();
            assert!(
                fs::symlink_metadata(workdir.join("node_modules/b/b/b/b/up")).is_err(),
                "depth-65 State -> ScratchBlock chained escape MUST be rejected"
            );
            assert!(
                fs::symlink_metadata(workdir.join("node_modules/safe_link")).is_ok(),
                "unrelated safe scratch symlink should still be restored"
            );
            let on_disk = collect_symlinks_on_disk(&workdir).unwrap();
            validate_all_symlink_chains(&on_disk).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn multi_root_scratch_save_and_restore_share_copy_budget_and_avoid_per_root_symlink_rescan() {
        use std::os::unix::fs::symlink;

        let policy = SubtreePolicy::default();

        // 1. Shared entry cap across multiple scratch roots (`.cache` + `node_modules`):
        //    each root alone is 4 entries (1 root + 3 files <= 6), combined is 8 > 6.
        {
            let dir = tempfile::tempdir().unwrap();
            let wd = dir.path().join("wd");
            let scratch = dir.path().join("scratch");
            fs::create_dir_all(wd.join(".cache")).unwrap();
            fs::create_dir_all(wd.join("node_modules")).unwrap();
            for i in 0..3 {
                fs::write(wd.join(format!(".cache/c{i}.txt")), b"x").unwrap();
                fs::write(wd.join(format!("node_modules/n{i}.txt")), b"y").unwrap();
            }

            // Seed a valid prior cache first so we also verify failed multi-root save never
            // leaves partial swaps or leaked `.kelson-scratch-stage-*` directories behind.
            let seed_wd = dir.path().join("seed_wd");
            fs::create_dir_all(seed_wd.join("target")).unwrap();
            fs::write(seed_wd.join("target/keep.txt"), b"prior").unwrap();
            save_scratch_dirs_with_limits(&seed_wd, &scratch, &policy, 100, 6, 1024).unwrap();
            assert_eq!(fs::read(scratch.join("target/keep.txt")).unwrap(), b"prior");

            let err_save = save_scratch_dirs_with_limits(&wd, &scratch, &policy, 100, 6, 1024)
                .expect_err("multi-root save exceeding shared MAX_COPY_ENTRIES must fail closed");
            assert!(
                matches!(err_save, KelsonError::InvalidArgument(ref m) if m.contains("MAX_COPY_ENTRIES")),
                "expected MAX_COPY_ENTRIES error, got {err_save:?}"
            );
            // Prior cache must remain intact and no partial `.cache` or staging dir may remain.
            assert_eq!(fs::read(scratch.join("target/keep.txt")).unwrap(), b"prior");
            assert!(!scratch.join(".cache").exists());
            for ent in fs::read_dir(&scratch).unwrap() {
                let name = ent.unwrap().file_name().to_string_lossy().into_owned();
                assert!(
                    !name.starts_with(SCRATCH_STAGE_PREFIX),
                    "leaked staging directory after failed save: {name}"
                );
            }

            // Saving with cap 8 succeeds, then restoring with cap 6 MUST fail closed on shared entries.
            save_scratch_dirs_with_limits(&wd, &scratch, &policy, 100, 8, 1024).unwrap();
            let restore_wd = dir.path().join("restore_wd");
            fs::create_dir_all(&restore_wd).unwrap();
            let err_restore = restore_scratch_dirs_with_limits(
                &scratch,
                &restore_wd,
                &policy,
                None,
                100,
                6,
                1024,
                100,
            )
            .expect_err("multi-root restore exceeding shared MAX_COPY_ENTRIES must fail closed");
            assert!(
                matches!(err_restore, KelsonError::InvalidArgument(ref m) if m.contains("MAX_COPY_ENTRIES")),
                "expected MAX_COPY_ENTRIES on restore, got {err_restore:?}"
            );
        }

        // 2. Shared byte cap across multiple scratch roots (`.cache` 60B + `node_modules` 60B = 120B > 100B).
        {
            let dir = tempfile::tempdir().unwrap();
            let wd = dir.path().join("wd_bytes");
            let scratch = dir.path().join("scratch_bytes");
            fs::create_dir_all(wd.join(".cache")).unwrap();
            fs::create_dir_all(wd.join("node_modules")).unwrap();
            fs::write(wd.join(".cache/a.bin"), vec![b'A'; 60]).unwrap();
            fs::write(wd.join("node_modules/b.bin"), vec![b'B'; 60]).unwrap();

            let err_save = save_scratch_dirs_with_limits(&wd, &scratch, &policy, 100, 100, 100)
                .expect_err(
                    "multi-root save exceeding shared MAX_COPY_TOTAL_BYTES must fail closed",
                );
            assert!(
                matches!(err_save, KelsonError::InvalidArgument(ref m) if m.contains("MAX_COPY_TOTAL_BYTES")),
                "expected MAX_COPY_TOTAL_BYTES error, got {err_save:?}"
            );
            assert!(!scratch.join(".cache").exists());

            save_scratch_dirs_with_limits(&wd, &scratch, &policy, 100, 100, 120).unwrap();
            let restore_wd = dir.path().join("restore_wd_bytes");
            fs::create_dir_all(&restore_wd).unwrap();
            let err_restore = restore_scratch_dirs_with_limits(
                &scratch,
                &restore_wd,
                &policy,
                None,
                100,
                100,
                100,
                100,
            )
            .expect_err(
                "multi-root restore exceeding shared MAX_COPY_TOTAL_BYTES must fail closed",
            );
            assert!(
                matches!(err_restore, KelsonError::InvalidArgument(ref m) if m.contains("MAX_COPY_TOTAL_BYTES")),
                "expected MAX_COPY_TOTAL_BYTES on restore, got {err_restore:?}"
            );
        }

        // 3. Multi-root restore scans `workdir` symlinks ONCE (not per root) so growing `workdir`
        //    beyond `max_symlink_scan_entries` during restore does NOT brick `attach()`, while
        //    incremental symlink merging STILL catches cross-root chained escaping symlinks.
        {
            let dir = tempfile::tempdir().unwrap();
            let workdir = dir.path().join("workdir");
            let scratch = dir.path().join("scratch");
            fs::create_dir_all(workdir.join("src")).unwrap();
            fs::write(workdir.join("src/main.rs"), b"fn main() {}\n").unwrap();

            // 3 roots totaling 17 entries (> max_symlink_scan_entries = 10), while initial
            // `workdir` has only 2 entries (`src` and `src/main.rs` <= 10).
            fs::create_dir_all(scratch.join(".cache")).unwrap();
            fs::create_dir_all(scratch.join(".venv")).unwrap();
            fs::create_dir_all(scratch.join("node_modules")).unwrap();
            for i in 0..5 {
                fs::write(scratch.join(format!(".cache/f{i}.dat")), b"c").unwrap();
                fs::write(scratch.join(format!(".venv/v{i}.dat")), b"v").unwrap();
            }
            // Cross-root chained escape: `.cache/chain_entry -> ../node_modules/hop/..` (valid
            // alone when `.cache` restores first), paired with `node_modules/hop -> ..` (valid
            // alone, but causes `.cache/chain_entry` to escape workspace root when merged!).
            symlink("../node_modules/hop/..", scratch.join(".cache/chain_entry")).unwrap();
            symlink("..", scratch.join("node_modules/hop")).unwrap();
            symlink("pkg.js", scratch.join("node_modules/safe_link")).unwrap();
            fs::write(scratch.join("node_modules/pkg.js"), b"module.exports=1;").unwrap();

            restore_scratch_dirs_with_limits(
                &scratch,
                &workdir,
                &policy,
                None,
                100,
                50,
                1024 * 1024,
                10, // strictly below final workdir entry count (~20), above initial count (2)
            )
            .expect(
                "multi-root restore must scan workdir symlinks once and not brick on growing workdir",
            );

            assert!(workdir.join(".cache/f4.dat").is_file());
            assert!(workdir.join(".venv/v4.dat").is_file());
            assert!(workdir.join("node_modules/pkg.js").is_file());
            assert!(
                fs::symlink_metadata(workdir.join("node_modules/safe_link"))
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "benign sibling symlink must still be restored"
            );
            assert!(
                fs::symlink_metadata(workdir.join("node_modules/hop")).is_err(),
                "cross-root chained escaping hop must be stripped via incremental known_symlinks"
            );
            let on_disk = collect_symlinks_on_disk(&workdir).unwrap();
            validate_all_symlink_chains(&on_disk).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn find_scratch_dirs_enforces_entry_cap_depth_128_and_discovers_depth_40_roots() {
        use std::os::unix::fs::symlink;

        let policy = SubtreePolicy::default();
        let tmp = tempfile::tempdir().unwrap();

        // 1. Non-scratch entry flood must fail closed as soon as `entries_seen > max_entries`
        //    instead of scanning all entries unboundedly.
        let wd_flood = tmp.path().join("flood");
        fs::create_dir_all(wd_flood.join("node_modules")).unwrap();
        fs::write(wd_flood.join("node_modules/a.js"), b"1").unwrap();
        for i in 0..40 {
            fs::write(wd_flood.join(format!("non_scratch_{i:02}.txt")), b"x").unwrap();
        }
        let mut entries_seen = 0usize;
        let err_entries = find_scratch_dirs_with_limits(&wd_flood, &policy, &mut entries_seen, 10)
            .expect_err("non-scratch entries > max_entries must fail closed");
        assert!(
            matches!(err_entries, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_ENTRIES")),
            "expected MAX_SCRATCH_SCAN_ENTRIES error, got {err_entries:?}"
        );
        assert_eq!(
            entries_seen, 11,
            "bounded readdir must stop immediately on entry 11 instead of scanning all 41 entries"
        );
        let scratch_out = tmp.path().join("flood_scratch");
        let err_save =
            save_scratch_dirs_with_limits(&wd_flood, &scratch_out, &policy, 10, 100, 1024)
                .expect_err("save_scratch_dirs must fail closed when discovery exceeds entry cap");
        assert!(
            matches!(err_save, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_ENTRIES")),
            "expected MAX_SCRATCH_SCAN_ENTRIES from save_scratch_dirs, got {err_save:?}"
        );

        // 2. Valid scratch root at depth 40 (> old silent depth-32 cutoff) MUST be discovered,
        //    and symlinks to external directories at depth 40 must never be followed.
        let outside = tmp.path().join("outside_nm");
        fs::create_dir_all(outside.join("node_modules")).unwrap();
        let wd_d40 = tmp.path().join("depth40");
        let mut cur = wd_d40.clone();
        for i in 0..39 {
            cur = cur.join(format!("d{i}"));
        }
        let nm40 = cur.join("node_modules");
        fs::create_dir_all(&nm40).unwrap();
        fs::write(nm40.join("ok.js"), b"deep40").unwrap();
        symlink(&outside, cur.join("sym_dir")).unwrap();
        symlink(outside.join("node_modules"), cur.join(".cache")).unwrap();

        let found40 = find_scratch_dirs(&wd_d40, &policy).expect("depth-40 scan must succeed");
        let expected40 = PathBuf::from(format!(
            "{}/node_modules",
            (0..39)
                .map(|i| format!("d{i}"))
                .collect::<Vec<_>>()
                .join("/")
        ));
        assert_eq!(
            found40,
            vec![expected40],
            "depth-40 scratch root must be discovered and symlinked dirs ignored"
        );

        // 3. Exact boundary: depth-128 scratch root (`a/...(127x).../node_modules`) MUST succeed.
        let wd_d128 = tmp.path().join("depth128");
        let p127 = vec!["a"; 127].join("/");
        fs::create_dir_all(wd_d128.join(&p127).join("node_modules")).unwrap();
        let found128 = find_scratch_dirs(&wd_d128, &policy).expect("depth-128 root must succeed");
        assert_eq!(
            found128,
            vec![PathBuf::from(format!("{p127}/node_modules"))]
        );

        // 4. Depth > 128 MUST fail closed (never silently truncate) for both non-scratch and
        //    scratch directories at depth 129.
        let wd_d129_non_scratch = tmp.path().join("depth129_non_scratch");
        fs::create_dir_all(wd_d129_non_scratch.join(vec!["a"; 129].join("/"))).unwrap();
        let err_d129_ns = find_scratch_dirs(&wd_d129_non_scratch, &policy)
            .expect_err("depth-129 non-scratch dir must fail closed");
        assert!(
            matches!(err_d129_ns, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_DEPTH")),
            "expected MAX_SCRATCH_SCAN_DEPTH error, got {err_d129_ns:?}"
        );

        let wd_d129_scratch = tmp.path().join("depth129_scratch");
        fs::create_dir_all(
            wd_d129_scratch
                .join(vec!["a"; 128].join("/"))
                .join("node_modules"),
        )
        .unwrap();
        let err_d129_sc = find_scratch_dirs(&wd_d129_scratch, &policy)
            .expect_err("depth-129 scratch root must fail closed");
        assert!(
            matches!(err_d129_sc, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_DEPTH")),
            "expected MAX_SCRATCH_SCAN_DEPTH error, got {err_d129_sc:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_canonical_whitespace_backslash_and_non_utf8_paths_fail_closed() {
        use std::ffi::OsStr;
        use std::os::unix::fs::symlink;

        let policy = SubtreePolicy::default();
        let tmp = tempfile::tempdir().unwrap();

        // 1. Intra-scratch trailing-whitespace symlink escape chain MUST fail closed across
        //    both `save_scratch_dirs` and `restore_scratch_dirs`.
        let wd_ws = tmp.path().join("wd_ws");
        fs::create_dir_all(wd_ws.join("node_modules")).unwrap();
        symlink("..", wd_ws.join("node_modules/up ")).unwrap();
        symlink("up /../outside", wd_ws.join("node_modules/escape")).unwrap();

        let scratch_ws = tmp.path().join("scratch_ws");
        let err_save_ws = save_scratch_dirs(&wd_ws, &scratch_ws, &policy)
            .expect_err("save_scratch_dirs must fail closed on trailing-whitespace symlink name");
        assert!(
            matches!(err_save_ws, KelsonError::InvalidArgument(ref m) if m.contains("non-canonical")),
            "expected non-canonical InvalidArgument, got {err_save_ws:?}"
        );
        assert!(
            !scratch_ws.join("node_modules/escape").exists(),
            "escape symlink must never be materialized in scratch_dir"
        );

        let scratch_planted = tmp.path().join("scratch_planted");
        fs::create_dir_all(scratch_planted.join("node_modules")).unwrap();
        symlink("..", scratch_planted.join("node_modules/up ")).unwrap();
        symlink(
            "up /../outside",
            scratch_planted.join("node_modules/escape"),
        )
        .unwrap();
        let wd_restore = tmp.path().join("wd_restore");
        fs::create_dir_all(&wd_restore).unwrap();
        let err_restore_ws = restore_scratch_dirs(&scratch_planted, &wd_restore, &policy)
            .expect_err(
                "restore_scratch_dirs must fail closed on trailing-whitespace symlink name",
            );
        assert!(
            matches!(err_restore_ws, KelsonError::InvalidArgument(ref m) if m.contains("non-canonical")),
            "expected non-canonical InvalidArgument, got {err_restore_ws:?}"
        );
        assert!(
            fs::symlink_metadata(wd_restore.join("node_modules/escape")).is_err(),
            "escape symlink must never be restored into workdir"
        );

        // 2. Non-scratch leading/trailing whitespace symlinks MUST fail closed in
        //    `collect_symlinks_on_disk` and `restore_scratch_dirs`.
        let wd_trail_ns = tmp.path().join("wd_trail_ns");
        fs::create_dir_all(wd_trail_ns.join("sub")).unwrap();
        symlink("..", wd_trail_ns.join("sub/up ")).unwrap();
        let err_collect_trail = collect_symlinks_on_disk(&wd_trail_ns)
            .expect_err("collect_symlinks_on_disk must reject trailing-whitespace symlink");
        assert!(
            matches!(err_collect_trail, KelsonError::InvalidArgument(ref m) if m.contains("non-canonical")),
            "expected non-canonical InvalidArgument, got {err_collect_trail:?}"
        );

        let scratch_cross = tmp.path().join("scratch_cross");
        fs::create_dir_all(scratch_cross.join("node_modules")).unwrap();
        symlink(
            "../sub/up /../outside",
            scratch_cross.join("node_modules/escape"),
        )
        .unwrap();
        let err_restore_cross = restore_scratch_dirs(&scratch_cross, &wd_trail_ns, &policy)
            .expect_err(
                "restore_scratch_dirs must fail closed when workdir has trailing-whitespace symlink",
            );
        assert!(
            matches!(err_restore_cross, KelsonError::InvalidArgument(_)),
            "expected InvalidArgument, got {err_restore_cross:?}"
        );

        let wd_lead_ns = tmp.path().join("wd_lead_ns");
        fs::create_dir_all(wd_lead_ns.join(" sub")).unwrap();
        symlink("..", wd_lead_ns.join(" sub/up")).unwrap();
        let err_collect_lead = collect_symlinks_on_disk(&wd_lead_ns)
            .expect_err("collect_symlinks_on_disk must reject leading-whitespace directory");
        assert!(
            matches!(err_collect_lead, KelsonError::InvalidArgument(ref m) if m.contains("non-canonical")),
            "expected non-canonical InvalidArgument, got {err_collect_lead:?}"
        );

        // 3. Unix backslash-named dirs and leading-whitespace dirs MUST fail closed across
        //    `find_scratch_dirs`, `save_scratch_dirs`, and `restore_scratch_dirs`.
        let wd_bs = tmp.path().join("wd_backslash");
        fs::create_dir_all(wd_bs.join(r"a\node_modules")).unwrap();
        let err_find_bs = find_scratch_dirs(&wd_bs, &policy)
            .expect_err("find_scratch_dirs must reject Unix backslash directory");
        assert!(
            matches!(err_find_bs, KelsonError::InvalidArgument(ref m) if m.contains("forbidden separator")),
            "expected forbidden separator InvalidArgument, got {err_find_bs:?}"
        );
        let err_save_bs = save_scratch_dirs(&wd_bs, &tmp.path().join("scratch_bs_out"), &policy)
            .expect_err("save_scratch_dirs must reject Unix backslash directory");
        assert!(matches!(err_save_bs, KelsonError::InvalidArgument(_)));
        let wd_bs_dst = tmp.path().join("wd_bs_dst");
        fs::create_dir_all(&wd_bs_dst).unwrap();
        let err_restore_bs = restore_scratch_dirs(&wd_bs, &wd_bs_dst, &policy)
            .expect_err("restore_scratch_dirs must reject Unix backslash directory");
        assert!(matches!(err_restore_bs, KelsonError::InvalidArgument(_)));

        let wd_lead_dir = tmp.path().join("wd_lead_dir");
        fs::create_dir_all(wd_lead_dir.join(" apps/node_modules")).unwrap();
        let err_find_lead_dir = find_scratch_dirs(&wd_lead_dir, &policy)
            .expect_err("find_scratch_dirs must reject leading-whitespace directory");
        assert!(
            matches!(err_find_lead_dir, KelsonError::InvalidArgument(ref m) if m.contains("non-canonical")),
            "expected non-canonical InvalidArgument, got {err_find_lead_dir:?}"
        );

        // 4. Non-UTF-8 filenames MUST fail closed across discovery and symlink collection.
        let wd_non_utf8 = tmp.path().join("wd_non_utf8");
        fs::create_dir_all(wd_non_utf8.join("node_modules")).unwrap();
        let bad_name = OsStr::from_bytes(b"bad\xffname");
        fs::write(wd_non_utf8.join("node_modules").join(bad_name), b"x").unwrap();
        let err_utf8_collect = collect_symlinks_on_disk(&wd_non_utf8)
            .expect_err("collect_symlinks_on_disk must reject non-UTF-8 filename");
        assert!(
            matches!(err_utf8_collect, KelsonError::InvalidArgument(ref m) if m.contains("non-UTF-8")),
            "expected non-UTF-8 InvalidArgument, got {err_utf8_collect:?}"
        );
        let err_utf8_save =
            save_scratch_dirs(&wd_non_utf8, &tmp.path().join("scratch_utf8_out"), &policy)
                .expect_err("save_scratch_dirs must reject non-UTF-8 scratch filename");
        assert!(
            matches!(err_utf8_save, KelsonError::InvalidArgument(ref m) if m.contains("non-UTF-8")),
            "expected non-UTF-8 InvalidArgument, got {err_utf8_save:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn scratch_copy_uses_workspace_relative_depth_accepts_depth_70_and_rejects_depth_131() {
        let policy = SubtreePolicy::default();
        let tmp = tempfile::tempdir().unwrap();

        // 1. Valid depth-70 tree under `node_modules/` (`node_modules` [1] + 69 subdirs = 70)
        //    MUST succeed in both `save_scratch_dirs` and `restore_scratch_dirs`.
        let wd70 = tmp.path().join("wd70");
        let sub69 = (1..=69)
            .map(|i| format!("d{i}"))
            .collect::<Vec<_>>()
            .join("/");
        let leaf70_dir = wd70.join("node_modules").join(&sub69);
        fs::create_dir_all(&leaf70_dir).unwrap();
        fs::write(leaf70_dir.join("ok.js"), b"depth70\n").unwrap();

        let scratch70 = tmp.path().join("scratch70");
        save_scratch_dirs(&wd70, &scratch70, &policy)
            .expect("depth-70 tree under node_modules must succeed in save_scratch_dirs");
        let wd70_dst = tmp.path().join("wd70_dst");
        fs::create_dir_all(&wd70_dst).unwrap();
        restore_scratch_dirs(&scratch70, &wd70_dst, &policy)
            .expect("depth-70 tree under node_modules must succeed in restore_scratch_dirs");
        assert_eq!(
            fs::read(wd70_dst.join("node_modules").join(&sub69).join("ok.js")).unwrap(),
            b"depth70\n"
        );

        // 2. Exact boundary: nested scratch root at depth 101 + 27 subdirs = workspace depth 128
        //    MUST succeed cleanly.
        let p100 = vec!["a"; 100].join("/");
        let sub27 = (1..=27)
            .map(|i| format!("s{i}"))
            .collect::<Vec<_>>()
            .join("/");
        let wd128 = tmp.path().join("wd128");
        let leaf128_dir = wd128.join(&p100).join("node_modules").join(&sub27);
        fs::create_dir_all(&leaf128_dir).unwrap();
        fs::write(leaf128_dir.join("ok128.js"), b"ok128\n").unwrap();
        let scratch128 = tmp.path().join("scratch128");
        save_scratch_dirs(&wd128, &scratch128, &policy)
            .expect("workspace-relative depth 128 scratch tree must succeed");
        let wd128_dst = tmp.path().join("wd128_dst");
        fs::create_dir_all(&wd128_dst).unwrap();
        restore_scratch_dirs(&scratch128, &wd128_dst, &policy)
            .expect("workspace-relative depth 128 scratch tree must restore");
        assert_eq!(
            fs::read(
                wd128_dst
                    .join(&p100)
                    .join("node_modules")
                    .join(&sub27)
                    .join("ok128.js")
            )
            .unwrap(),
            b"ok128\n"
        );

        // 3. Nested scratch root at depth 101 + 30 subdirs = workspace depth 131 (> 128)
        //    MUST fail closed in BOTH `save_scratch_dirs` and `restore_scratch_dirs` so the host
        //    scratch cache can never be poisoned beyond `MAX_SCRATCH_SCAN_DEPTH` (128).
        let sub30 = (1..=30)
            .map(|i| format!("s{i}"))
            .collect::<Vec<_>>()
            .join("/");
        let wd131 = tmp.path().join("wd131");
        let leaf131_dir = wd131.join(&p100).join("node_modules").join(&sub30);
        fs::create_dir_all(&leaf131_dir).unwrap();
        fs::write(leaf131_dir.join("poison.js"), b"poison\n").unwrap();

        let scratch131 = tmp.path().join("scratch131");
        let err_save131 = save_scratch_dirs(&wd131, &scratch131, &policy)
            .expect_err("workspace-relative depth-131 scratch tree must fail closed on save");
        assert!(
            matches!(err_save131, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_DEPTH")),
            "expected MAX_SCRATCH_SCAN_DEPTH error, got {err_save131:?}"
        );
        assert!(
            !scratch131.join(&p100).join("node_modules").exists(),
            "depth-131 tree must never be committed into host scratch cache"
        );

        let wd131_dst = tmp.path().join("wd131_dst");
        fs::create_dir_all(&wd131_dst).unwrap();
        let err_restore131 = restore_scratch_dirs(&wd131, &wd131_dst, &policy)
            .expect_err("workspace-relative depth-131 scratch tree must fail closed on restore");
        assert!(
            matches!(err_restore131, KelsonError::InvalidArgument(ref m) if m.contains("MAX_SCRATCH_SCAN_DEPTH")),
            "expected MAX_SCRATCH_SCAN_DEPTH error, got {err_restore131:?}"
        );
    }

    #[tokio::test]
    async fn release_from_active_drains_in_flight_commit_staged_and_prevents_wiped_commit() {
        let dir = tempfile::tempdir().unwrap();
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = LocalSandboxBackend::new(ws_store.clone(), Arc::clone(&tx_store))
            .with_scratch_root(dir.path().join("scratch"), dir.path().join("run"));

        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("keep.txt", b"precious\n", false).unwrap();
        let v1 = tx.commit("v1").unwrap();

        // Part 1: Deterministic barrier proving `release_from_active` waits on `op_drain` BEFORE
        // removing `workdir`, and `commit_staged` fails closed before `tx.commit` once teardown begins.
        let att = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let wd_path = backend.workdir_path(&att.attachment_id).unwrap();
        fs::write(wd_path.join("staged.txt"), b"hello\n").unwrap();

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (proceed_tx, proceed_rx) = std::sync::mpsc::channel::<()>();

        let backend_commit = backend.clone();
        let att_id_commit = att.attachment_id.clone();
        let commit_jh = tokio::task::spawn_blocking(move || {
            backend_commit.commit_staged_inner_with_hook(
                &att_id_commit,
                "raced commit",
                false,
                move || {
                    let _ = entered_tx.send(());
                    let _ = proceed_rx.recv();
                },
            )
        });

        entered_rx
            .await
            .expect("commit_staged must enter critical section");

        let active_rel = Arc::clone(&backend.active);
        let att_id_rel = att.attachment_id.clone();
        let release_jh = tokio::spawn(async move {
            LocalSandboxBackend::release_from_active(&active_rel, &att_id_rel, false).await
        });

        // Wait until `release_from_active` has marked `releasing = true` and removed the attachment.
        tokio::time::timeout(Duration::from_secs(2), async {
            while backend
                .active
                .lock()
                .unwrap()
                .contains_key(&att.attachment_id)
            {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("release_from_active must remove attachment from active map promptly");

        // Give `release_from_active` time to prove it stays parked on `op_drain.write().await`
        // and does NOT wipe `workdir` mid-commit!
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !release_jh.is_finished(),
            "release_from_active must block on op_drain while commit_staged is in-flight"
        );
        assert!(
            wd_path.join("keep.txt").is_file() && wd_path.join("staged.txt").is_file(),
            "workdir files must remain intact while commit_staged is in-flight"
        );

        // Allow `commit_staged` to resume: it must detect teardown before `tx.commit` and fail closed!
        proceed_tx.send(()).unwrap();
        let commit_res = commit_jh.await.unwrap();
        assert!(
            matches!(commit_res, Err(KelsonError::NotFound(_))),
            "commit_staged racing with release_from_active must fail closed with NotFound, got {commit_res:?}"
        );

        // Now that `commit_staged` dropped `_op_guard`, `release_from_active` must finish and wipe workdir.
        tokio::time::timeout(Duration::from_secs(5), release_jh)
            .await
            .expect("release_from_active must unblock after commit_staged exits")
            .unwrap()
            .unwrap();
        assert!(
            !wd_path.exists(),
            "release_from_active must remove workdir after drain"
        );

        // Branch head MUST still be `v1` with `keep.txt` intact (NEVER a wiped commit!).
        assert_eq!(ws_store.head(&ws, &main).unwrap(), v1.id);
        let head_tree = ws_store
            .load_tree(&ws_store.load_commit(&ws, &v1.id).unwrap().tree_hash)
            .unwrap();
        assert!(
            head_tree.files.contains_key("keep.txt"),
            "branch head must retain keep.txt"
        );

        // Part 2: Concurrent stress race using public `commit_staged` vs `release_from_active`.
        for i in 0..16 {
            let att_i = backend
                .attach(&ws, &main, ComputeSpec::small_cpu(), false)
                .await
                .unwrap();
            let wd_i = backend.workdir_path(&att_i.attachment_id).unwrap();
            let added_name = format!("added_{i}.txt");
            fs::write(wd_i.join(&added_name), format!("v{i}\n").as_bytes()).unwrap();

            let b_c = backend.clone();
            let id_c = att_i.attachment_id.clone();
            let c_jh = tokio::spawn(async move { b_c.commit_staged(&id_c, "race").await });

            let active_r = Arc::clone(&backend.active);
            let id_r = att_i.attachment_id.clone();
            let r_jh = tokio::spawn(async move {
                LocalSandboxBackend::release_from_active(&active_r, &id_r, false).await
            });

            let (c_res, r_res) = tokio::join!(c_jh, r_jh);
            r_res.unwrap().unwrap();
            let head_after = ws_store.head(&ws, &main).unwrap();
            let tree_after = ws_store
                .load_tree(&ws_store.load_commit(&ws, &head_after).unwrap().tree_hash)
                .unwrap();
            assert!(
                tree_after.files.contains_key("keep.txt"),
                "iteration {i}: keep.txt must NEVER be wiped by a raced commit"
            );
            match c_res.unwrap() {
                Ok(_) => {
                    assert!(
                        tree_after.files.contains_key(&added_name),
                        "iteration {i}: winning commit must include {added_name}"
                    );
                }
                Err(KelsonError::NotFound(_)) => {}
                Err(other) => panic!("iteration {i}: unexpected commit error: {other:?}"),
            }
        }
    }
}
