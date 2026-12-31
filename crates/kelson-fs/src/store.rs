use chrono::{DateTime, Utc};
use globset::{Glob, GlobSetBuilder};
use kelson_core::{
    Actor, BranchName, CasStore, KelsonError, ObjectStore, Provenance, Result, SubtreeClass,
    SubtreePolicy, VersionId, WorkspaceId,
};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use similar::TextDiff;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::head_store::{HeadStore, ObjectStoreHeadStore};
use crate::merge::{MergeOutcome, merge_three_way, merge_three_way_has_conflicts};
use crate::tree::{
    FileEntry, FileTree, FsResolveError, ResolvedKind, normalize_dir_path, normalize_rel_path,
    normalize_rel_path_for_resolve, validate_all_symlink_chains,
};

pub const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_GC_GRACE_PERIOD: Duration = Duration::from_secs(300);
const DIFF_DEADLINE: Duration = Duration::from_secs(5);
const MAX_DIFF_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_DIFF_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_GREP_LINE_BYTES: usize = 4 * 1024;
const MAX_GREP_TOTAL_BYTES: usize = 4 * 1024 * 1024;
const BINARY_SNIFF_BYTES: usize = 8192;
const MAX_FANOUT_BRANCHES: usize = 64;
const MAX_SUBTREE_PREFIXES: usize = 128;
const MAX_SUBTREE_PATTERNS: usize = 512;
const MAX_SUBTREE_PATTERN_LEN: usize = 256;

fn is_binary_prefix(bytes: &[u8]) -> bool {
    let n = bytes.len().min(BINARY_SNIFF_BYTES);
    bytes[..n].contains(&0)
}

fn is_binary_blob(bytes: &[u8]) -> bool {
    is_binary_prefix(bytes) || bytes.contains(&0) || std::str::from_utf8(bytes).is_err()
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

fn default_fence_token() -> u64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Commit {
    pub id: VersionId,
    pub workspace_id: WorkspaceId,
    pub parents: Vec<VersionId>,
    pub tree_hash: VersionId,
    /// Optional reference to companion block-backed scratch volume manifest (`node_modules/`, etc.).
    pub block_manifest_ref: Option<String>,
    pub message: String,
    pub provenance: Provenance,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchRef {
    pub workspace_id: WorkspaceId,
    pub branch: BranchName,
    pub head: VersionId,
    pub generation: u64,
    #[serde(default = "default_fence_token")]
    pub fence_token: u64,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TextEdit {
    pub old_text: String,
    pub new_text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrepOptions {
    /// Default is `false` (strictly case-sensitive) to match native `ripgrep`.
    pub case_insensitive: bool,
    /// Explicitly opt into smart-case (matches `rg -S`). Never enabled implicitly.
    pub smart_case: bool,
    pub paths: Option<Vec<String>>,
    pub max_matches: Option<usize>,
}

impl Default for GrepOptions {
    fn default() -> Self {
        Self {
            case_insensitive: false,
            smart_case: false,
            paths: None,
            max_matches: Some(200),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrepMatch {
    pub path: String,
    pub line: usize,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedChange {
    pub path: String,
    pub kind: String,
}

/// Summary returned by [`WorkspaceStore::gc_sweep`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcReport {
    pub commits_kept: usize,
    pub trees_deleted: usize,
    pub blobs_deleted: usize,
    pub bytes_reclaimed: u64,
}

/// Summary returned by [`WorkspaceStore::compare_branches`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchCompareSummary {
    pub base_branch: String,
    pub head_branch: String,
    pub base_version_id: VersionId,
    pub head_version_id: VersionId,
    pub lca_version_id: Option<VersionId>,
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
    pub unified_diff: String,
    pub has_conflicts_preview: bool,
}

impl BranchCompareSummary {
    /// Returns the total number of added, modified, and deleted files.
    pub fn total_changed_files(&self) -> usize {
        self.added.len() + self.modified.len() + self.deleted.len()
    }

    /// Returns `true` when `base_branch` is an ancestor of (or identical to) `head_branch`.
    pub fn can_fast_forward(&self) -> bool {
        self.lca_version_id.as_ref() == Some(&self.base_version_id)
    }
}

/// Summary returned by [`WorkspaceStore::rollback_branch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackBranchResult {
    pub previous_head: VersionId,
    pub new_head: VersionId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSubtreePolicy {
    patterns: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scratch_prefixes: Option<Vec<String>>,
}

/// Validates and normalizes a single workspace scratch prefix (e.g. `"node_modules"`, `".next"`,
/// `"apps/web/dist"`), rejecting empty values, absolute paths, `..`/`.` segments, glob
/// metacharacters (`*`, `?`, `[`, `]`, `{`, `}`), and control chars.
pub fn validate_scratch_prefix(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_start_matches("./").trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(KelsonError::InvalidArgument(
            "scratch prefix must not be empty".to_string(),
        ));
    }
    if trimmed.starts_with('/') {
        return Err(KelsonError::InvalidArgument(format!(
            "scratch prefix must be relative (no leading '/'): {raw:?}"
        )));
    }
    if trimmed.len() > MAX_SUBTREE_PATTERN_LEN {
        return Err(KelsonError::InvalidArgument(format!(
            "scratch prefix exceeds {MAX_SUBTREE_PATTERN_LEN} characters: {raw:?}"
        )));
    }
    if trimmed
        .chars()
        .any(|c| c == '\0' || c == '\\' || c.is_control())
    {
        return Err(KelsonError::InvalidArgument(format!(
            "scratch prefix contains forbidden characters: {raw:?}"
        )));
    }
    if trimmed
        .chars()
        .any(|c| matches!(c, '*' | '?' | '[' | ']' | '{' | '}'))
    {
        return Err(KelsonError::InvalidArgument(format!(
            "scratch policies take plain directory/file prefixes, not glob patterns (*, ?, [, ], {{, }} are disallowed): {raw:?}"
        )));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(KelsonError::InvalidArgument(format!(
                "scratch prefix contains invalid path segment ({seg:?}): {raw:?}"
            )));
        }
    }
    Ok(trimmed.to_string())
}

/// Builds a compiled [`SubtreePolicy`] from clean workspace scratch prefixes.
///
/// Single-segment directory names (e.g. `"dist"`, `".next"`, `"node_modules"`) expand to match
/// both root and nested occurrences (`"{p}"`, `"{p}/**"`, `"**/{p}"`, `"**/{p}/**"`), matching
/// [`SubtreePolicy::default`]. Multi-segment subpaths (e.g. `"apps/web/dist"`) match that subtree
/// (`"{p}"`, `"{p}/**"`).
pub fn subtree_policy_from_prefixes(prefixes: &[String]) -> Result<SubtreePolicy> {
    if prefixes.is_empty() {
        return Err(KelsonError::InvalidArgument(
            "scratch_prefixes must contain at least one prefix".to_string(),
        ));
    }
    if prefixes.len() > MAX_SUBTREE_PREFIXES {
        return Err(KelsonError::InvalidArgument(format!(
            "scratch_prefixes exceeds maximum of {MAX_SUBTREE_PREFIXES} entries"
        )));
    }
    let mut patterns = Vec::new();
    let mut seen = HashSet::new();
    let mut push_unique = |pat: String| {
        if seen.insert(pat.clone()) {
            patterns.push(pat);
        }
    };
    for raw in prefixes {
        let clean = validate_scratch_prefix(raw)?;
        if clean.contains('/') {
            push_unique(clean.clone());
            push_unique(format!("{clean}/**"));
        } else {
            push_unique(clean.clone());
            push_unique(format!("{clean}/**"));
            push_unique(format!("**/{clean}"));
            push_unique(format!("**/{clean}/**"));
        }
    }
    SubtreePolicy::from_patterns(patterns)
}

/// Extracts deduplicated clean scratch prefixes from a [`SubtreePolicy`]'s glob patterns.
pub fn extract_scratch_prefixes(policy: &SubtreePolicy) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for pat in policy.patterns() {
        let mut s = pat.trim();
        while let Some(rest) = s.strip_prefix("**/") {
            s = rest;
        }
        while let Some(rest) = s.strip_suffix("/**") {
            s = rest;
        }
        s = s.trim_start_matches("./").trim_end_matches('/');
        if !s.is_empty() && seen.insert(s.to_string()) {
            out.push(s.to_string());
        }
    }
    out
}

fn validate_subtree_policy(policy: &SubtreePolicy) -> Result<()> {
    let patterns = policy.patterns();
    if patterns.is_empty() {
        return Err(KelsonError::InvalidArgument(
            "subtree policy must contain at least one pattern".to_string(),
        ));
    }
    if patterns.len() > MAX_SUBTREE_PATTERNS {
        return Err(KelsonError::InvalidArgument(format!(
            "subtree policy exceeds maximum of {MAX_SUBTREE_PATTERNS} patterns"
        )));
    }
    for pat in patterns {
        let trimmed = pat.trim();
        if trimmed.is_empty() {
            return Err(KelsonError::InvalidArgument(
                "subtree policy pattern must not be empty".to_string(),
            ));
        }
        if trimmed.starts_with('/') {
            return Err(KelsonError::InvalidArgument(format!(
                "subtree policy pattern must be relative: {pat:?}"
            )));
        }
        if trimmed.len() > MAX_SUBTREE_PATTERN_LEN {
            return Err(KelsonError::InvalidArgument(format!(
                "subtree policy pattern exceeds {MAX_SUBTREE_PATTERN_LEN} characters: {pat:?}"
            )));
        }
        if trimmed
            .chars()
            .any(|c| c == '\0' || c == '\\' || c.is_control())
        {
            return Err(KelsonError::InvalidArgument(format!(
                "subtree policy pattern contains forbidden characters: {pat:?}"
            )));
        }
        for seg in trimmed.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(KelsonError::InvalidArgument(format!(
                    "subtree policy pattern contains invalid path segment ({seg:?}): {pat:?}"
                )));
            }
        }
    }
    let _ = SubtreePolicy::from_patterns(patterns.to_vec())?;
    Ok(())
}

/// Persistent versioned workspace repository backed by `ObjectStore` + `CasStore` + `HeadStore`.
#[derive(Clone)]
pub struct WorkspaceStore {
    store: Arc<dyn ObjectStore>,
    head_store: Arc<dyn HeadStore>,
    cas: CasStore,
    policy: SubtreePolicy,
}

impl WorkspaceStore {
    pub fn new(store: Arc<dyn ObjectStore>) -> Self {
        let head_store: Arc<dyn HeadStore> =
            Arc::new(ObjectStoreHeadStore::new(Arc::clone(&store)));
        Self::with_head_store(store, head_store)
    }

    pub fn with_head_store(store: Arc<dyn ObjectStore>, head_store: Arc<dyn HeadStore>) -> Self {
        let cas = CasStore::new(Arc::clone(&store));
        Self {
            store,
            head_store,
            cas,
            policy: SubtreePolicy::default(),
        }
    }

    pub fn head_store_name(&self) -> &'static str {
        self.head_store.backend_name()
    }

    pub fn with_policy(mut self, policy: SubtreePolicy) -> Self {
        self.policy = policy;
        self
    }

    pub fn cas(&self) -> &CasStore {
        &self.cas
    }

    pub fn policy(&self) -> &SubtreePolicy {
        &self.policy
    }

    pub fn object_store(&self) -> Arc<dyn ObjectStore> {
        Arc::clone(&self.store)
    }

    fn policy_key(ws: &WorkspaceId) -> String {
        format!("ws/{ws}/policy.json")
    }

    /// Loads the workspace's persisted [`SubtreePolicy`] from `ws/{ws_id}/policy.json`,
    /// returning `(policy, is_default)` where `is_default == true` when falling back to the
    /// store default policy because no per-workspace override has been saved.
    pub fn get_subtree_policy_with_status(
        &self,
        ws: &WorkspaceId,
    ) -> Result<(SubtreePolicy, bool)> {
        kelson_core::validate_identifier("workspace_id", ws.as_str(), false)?;
        match self.store.get(&Self::policy_key(ws)) {
            Ok((bytes, _)) => {
                let stored: StoredSubtreePolicy = serde_json::from_slice(&bytes)?;
                let policy = SubtreePolicy::from_patterns(stored.patterns)?;
                Ok((policy, false))
            }
            Err(KelsonError::NotFound(_)) => Ok((self.policy.clone(), true)),
            Err(e) => Err(e),
        }
    }

    /// Loads the effective [`SubtreePolicy`] for workspace `ws` (`ws/{ws_id}/policy.json`),
    /// falling back to the default [`SubtreePolicy`] when absent.
    pub fn get_subtree_policy(&self, ws: &WorkspaceId) -> Result<SubtreePolicy> {
        self.get_subtree_policy_with_status(ws)
            .map(|(policy, _)| policy)
    }

    /// Validates and persists a per-workspace [`SubtreePolicy`] to `ws/{ws_id}/policy.json`.
    pub fn set_subtree_policy(&self, ws: &WorkspaceId, policy: &SubtreePolicy) -> Result<()> {
        kelson_core::validate_identifier("workspace_id", ws.as_str(), false)?;
        validate_subtree_policy(policy)?;
        let stored = StoredSubtreePolicy {
            patterns: policy.patterns().to_vec(),
            scratch_prefixes: Some(extract_scratch_prefixes(policy)),
        };
        self.store
            .put(&Self::policy_key(ws), serde_json::to_vec(&stored)?)?;
        tracing::info!(
            ws = %ws,
            patterns = stored.patterns.len(),
            "updated workspace subtree policy"
        );
        Ok(())
    }

    fn commit_key(ws: &WorkspaceId, ver: &VersionId) -> String {
        format!("ws/{ws}/commits/{ver}")
    }

    fn tree_key(tree_hash: &VersionId) -> String {
        format!("trees/{tree_hash}")
    }

    pub fn put_tree(&self, tree: &FileTree) -> Result<VersionId> {
        tree.validate_structure()?;
        // Content-address the exact canonical JSON representation so `trees/{hash}` is strictly
        // immutable: any metadata change (such as `mtime_ms` or `scratch_paths_ignored`) produces
        // a distinct immutable key and never mutates a cached tree entry on another node, while
        // `FileTree::root_hash()` stays deterministic across identical content trees.
        let bytes = serde_json::to_vec(tree)?;
        let storage_hash = VersionId::from_bytes(&bytes);
        let key = Self::tree_key(&storage_hash);
        if !self
            .store
            .touch_if_stale(&key, kelson_core::CAS_DEDUP_REFRESH_AGE)?
        {
            self.store.put(&key, bytes)?;
        }
        Ok(storage_hash)
    }

    pub fn load_tree(&self, tree_hash: &VersionId) -> Result<FileTree> {
        kelson_core::validate_identifier("tree_hash", tree_hash.as_str(), false)?;
        let (bytes, _) = self.store.get(&Self::tree_key(tree_hash))?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn load_commit(&self, ws: &WorkspaceId, ver: &VersionId) -> Result<Commit> {
        kelson_core::validate_identifier("workspace_id", ws.as_str(), false)?;
        kelson_core::validate_identifier("version_id", ver.as_str(), false)?;
        let (bytes, _) = self.store.get(&Self::commit_key(ws, ver))?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn load_tree_at(&self, ws: &WorkspaceId, ver: &VersionId) -> Result<FileTree> {
        let commit = self.load_commit(ws, ver)?;
        self.load_tree(&commit.tree_hash)
    }

    pub fn get_branch(&self, ws: &WorkspaceId, branch: &BranchName) -> Result<(BranchRef, String)> {
        kelson_core::validate_identifier("workspace_id", ws.as_str(), false)?;
        kelson_core::validate_identifier("branch", branch.as_str(), true)?;
        self.head_store.get_branch(ws, branch)
    }

    pub fn head(&self, ws: &WorkspaceId, branch: &BranchName) -> Result<VersionId> {
        Ok(self.get_branch(ws, branch)?.0.head)
    }

    pub fn list_branches(&self, ws: &WorkspaceId) -> Result<Vec<BranchRef>> {
        kelson_core::validate_identifier("workspace_id", ws.as_str(), false)?;
        self.head_store.list_branches(ws)
    }

    pub fn list_workspaces(&self) -> Result<Vec<WorkspaceId>> {
        self.head_store.list_workspaces()
    }

    pub fn delete_branch(&self, ws: &WorkspaceId, branch: &BranchName) -> Result<bool> {
        kelson_core::validate_identifier("workspace_id", ws.as_str(), false)?;
        kelson_core::validate_identifier("branch", branch.as_str(), true)?;
        if branch.as_str() == BranchName::main_branch().as_str() {
            return Err(KelsonError::InvalidArgument(
                "cannot delete protected branch 'main'".to_string(),
            ));
        }
        let deleted = self.head_store.delete_branch(ws, branch)?;
        tracing::info!(ws = %ws, branch = %branch, deleted, "deleted branch");
        Ok(deleted)
    }

    pub fn delete_workspace(&self, ws: &WorkspaceId) -> Result<usize> {
        kelson_core::validate_identifier("workspace_id", ws.as_str(), false)?;
        let branches_removed = self.head_store.delete_workspace(ws)?;
        if branches_removed == 0 {
            return Err(KelsonError::NotFound(format!("workspace {ws}")));
        }
        // Best-effort remove commit metadata objects belonging to this workspace.
        // Shared CAS blobs and trees stay intact so forked workspaces remain unaffected;
        // `gc_sweep` reclaims unreferenced trees and blobs safely.
        let commit_prefix = format!("ws/{ws}/commits/");
        let mut commits_removed = 0usize;
        match self.store.list_prefix(&commit_prefix) {
            Ok(metas) => {
                for m in metas {
                    match self.store.delete(&m.key) {
                        Ok(true) => commits_removed += 1,
                        Ok(false) => {}
                        Err(e) => {
                            tracing::warn!(ws = %ws, key = %m.key, error = %e, "failed to delete workspace commit object");
                        }
                    }
                }
            }
            Err(e) => {
                tracing::warn!(ws = %ws, error = %e, "failed to list workspace commits during delete_workspace");
            }
        }
        if let Err(e) = self.store.delete(&Self::policy_key(ws)) {
            tracing::warn!(ws = %ws, error = %e, "failed to delete workspace subtree policy during delete_workspace");
        }
        tracing::info!(
            ws = %ws,
            branches_removed,
            commits_removed,
            "deleted workspace"
        );
        Ok(branches_removed)
    }

    /// Safe mark-and-sweep garbage collector across all live workspaces and branches,
    /// preserving unreferenced objects newer than [`DEFAULT_GC_GRACE_PERIOD`] (5 minutes)
    /// so concurrent in-flight commits are never corrupted before head CAS completes.
    pub fn gc_sweep(&self) -> Result<GcReport> {
        self.gc_sweep_with_grace(DEFAULT_GC_GRACE_PERIOD)
    }

    /// Safe mark-and-sweep garbage collector with an explicit object age `grace` window.
    ///
    /// Walks every live workspace branch head -> reachable commit DAG -> reachable `trees/*`
    /// and `p/*` CAS blobs, then deletes unreachable `trees/*`, `p/*`, and orphaned
    /// `ws/*/commits/*` objects whose `created_at` is older than `grace`.
    ///
    /// Any non-zero `grace` must be at least `2 * CAS_DEDUP_REFRESH_AGE` (120s) so CAS dedup
    /// hits that skip mtime refresh within `CAS_DEDUP_REFRESH_AGE` can never be swept while a
    /// transaction is in flight. Pass `Duration::ZERO` only when writers are quiesced.
    pub fn gc_sweep_with_grace(&self, grace: Duration) -> Result<GcReport> {
        let min_grace = kelson_core::CAS_DEDUP_REFRESH_AGE.saturating_mul(2);
        if !grace.is_zero() && grace < min_grace {
            return Err(KelsonError::InvalidArgument(format!(
                "non-zero GC grace period ({}s) must be at least {}s (2x CAS_DEDUP_REFRESH_AGE) to preserve resurrected CAS objects; pass Duration::ZERO only for quiesced sweeps",
                grace.as_secs(),
                min_grace.as_secs()
            )));
        }

        // Capture `now` BEFORE marking roots so any object created after sweep starts has
        // age <= 0 and is strictly preserved whenever `grace > Duration::ZERO`.
        let now = Utc::now();
        let grace_chrono = chrono::Duration::from_std(grace).unwrap_or(chrono::Duration::MAX);
        let cutoff = if grace.is_zero() {
            None
        } else {
            now.checked_sub_signed(grace_chrono)
        };
        let is_within_grace = |created_at: DateTime<Utc>| -> bool {
            !grace.is_zero() && now.signed_duration_since(created_at) < grace_chrono
        };
        let delete_reclaimable = |key: &str| -> Result<bool> {
            if let Some(c) = cutoff {
                self.store.delete_if_older_than(key, c)
            } else {
                self.store.delete(key)
            }
        };

        let mut live_commits: HashSet<(String, String)> = HashSet::new();
        let mut live_trees: HashSet<String> = HashSet::new();
        let mut live_blobs: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<(WorkspaceId, Option<BranchName>, VersionId, bool)> =
            VecDeque::new();

        for ws in self.head_store.list_workspaces()? {
            for bref in self.head_store.list_branches(&ws)? {
                queue.push_back((ws.clone(), Some(bref.branch), bref.head, false));
            }
        }

        while let Some((ws, root_branch, ver, is_parent)) = queue.pop_front() {
            let key = (ws.0.clone(), ver.0.clone());
            if live_commits.contains(&key) {
                continue;
            }
            let commit = match self.load_commit(&ws, &ver) {
                Ok(c) => c,
                // Cross-workspace fork parents reside in their source workspace (or were deleted
                // after the child copied `tree_hash`), so missing parents are safe to skip.
                Err(KelsonError::NotFound(_)) if is_parent => continue,
                // If a branch or workspace was concurrently deleted between `list_branches` and
                // `load_commit`, re-verify against `head_store` instead of aborting the whole sweep.
                Err(KelsonError::NotFound(msg)) => {
                    if let Some(ref branch) = root_branch {
                        match self.head_store.get_branch(&ws, branch) {
                            Err(KelsonError::NotFound(_)) => continue,
                            Ok((curr_ref, _)) if curr_ref.head != ver => {
                                queue.push_back((
                                    ws.clone(),
                                    Some(branch.clone()),
                                    curr_ref.head,
                                    false,
                                ));
                                continue;
                            }
                            Ok(_) => return Err(KelsonError::NotFound(msg)),
                            Err(e) => return Err(e),
                        }
                    }
                    return Err(KelsonError::NotFound(msg));
                }
                Err(e) => return Err(e),
            };
            live_commits.insert(key);
            live_trees.insert(commit.tree_hash.0.clone());
            for parent in commit.parents {
                queue.push_back((ws.clone(), None, parent, true));
            }
        }

        for tree_hash in &live_trees {
            let tree = self.load_tree(&VersionId::new(tree_hash.clone()))?;
            for entry in tree.files.values() {
                if !entry.is_symlink() {
                    live_blobs.insert(entry.blob_hash.0.clone());
                }
            }
        }

        let mut trees_deleted = 0usize;
        let mut blobs_deleted = 0usize;
        let mut bytes_reclaimed = 0u64;

        for meta in self.store.list_prefix("trees/")? {
            let hash = meta.key.strip_prefix("trees/").unwrap_or(&meta.key);
            if !live_trees.contains(hash)
                && !is_within_grace(meta.created_at)
                && delete_reclaimable(&meta.key)?
            {
                trees_deleted += 1;
                bytes_reclaimed = bytes_reclaimed.saturating_add(meta.size as u64);
            }
        }

        for meta in self.store.list_prefix("p/")? {
            let hash = meta.key.strip_prefix("p/").unwrap_or(&meta.key);
            if !live_blobs.contains(hash)
                && !is_within_grace(meta.created_at)
                && delete_reclaimable(&meta.key)?
            {
                blobs_deleted += 1;
                bytes_reclaimed = bytes_reclaimed.saturating_add(meta.size as u64);
            }
        }

        for meta in self.store.list_prefix("ws/")? {
            if let Some(rest) = meta.key.strip_prefix("ws/")
                && let Some((ws_id, tail)) = rest.split_once('/')
                && let Some(ver_id) = tail.strip_prefix("commits/")
                && !ver_id.contains('/')
                && !live_commits.contains(&(ws_id.to_string(), ver_id.to_string()))
                && !is_within_grace(meta.created_at)
                && delete_reclaimable(&meta.key)?
            {
                bytes_reclaimed = bytes_reclaimed.saturating_add(meta.size as u64);
            }
        }

        let report = GcReport {
            commits_kept: live_commits.len(),
            trees_deleted,
            blobs_deleted,
            bytes_reclaimed,
        };
        tracing::info!(
            commits_kept = report.commits_kept,
            trees_deleted = report.trees_deleted,
            blobs_deleted = report.blobs_deleted,
            bytes_reclaimed = report.bytes_reclaimed,
            grace_secs = grace.as_secs(),
            "workspace gc_sweep completed"
        );
        Ok(report)
    }

    /// Walks first-parent commit history starting at `start_version` up to `limit` commits.
    pub fn commit_log(
        &self,
        ws: &WorkspaceId,
        start_version: &VersionId,
        limit: usize,
    ) -> Result<Vec<Commit>> {
        let cap = limit.clamp(1, 500);
        let mut out = Vec::new();
        let mut cur = Some(start_version.clone());
        let mut seen = BTreeSet::new();
        while let Some(vid) = cur {
            if out.len() >= cap || !seen.insert(vid.0.clone()) {
                break;
            }
            let commit = match self.load_commit(ws, &vid) {
                Ok(c) => c,
                // Stop gracefully if a forked commit's parent belongs to another workspace.
                Err(KelsonError::NotFound(_)) if !out.is_empty() => break,
                Err(e) => return Err(e),
            };
            cur = commit.parents.first().cloned();
            out.push(commit);
        }
        Ok(out)
    }

    fn compute_commit_id(
        ws: &WorkspaceId,
        parents: &[VersionId],
        tree_hash: &VersionId,
        block_manifest_ref: Option<&str>,
        message: &str,
        provenance: &Provenance,
        created_at: DateTime<Utc>,
    ) -> VersionId {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"kelson-commit-v1\0");
        let push = |h: &mut blake3::Hasher, s: &str| {
            h.update(&(s.len() as u64).to_le_bytes());
            h.update(s.as_bytes());
        };
        push(&mut hasher, ws.as_str());
        hasher.update(&(parents.len() as u64).to_le_bytes());
        for p in parents {
            push(&mut hasher, p.as_str());
        }
        push(&mut hasher, tree_hash.as_str());
        push(&mut hasher, block_manifest_ref.unwrap_or(""));
        push(&mut hasher, message);
        let actor_s = serde_json::to_string(&provenance.actor).unwrap_or_default();
        push(&mut hasher, &actor_s);
        push(
            &mut hasher,
            provenance
                .compute_id
                .as_ref()
                .map(|c| c.as_str())
                .unwrap_or(""),
        );
        hasher.update(&created_at.timestamp_nanos_opt().unwrap_or(0).to_le_bytes());
        VersionId::new(hasher.finalize().to_hex().to_string())
    }

    pub fn create_workspace(&self, ws_id: Option<WorkspaceId>) -> Result<Commit> {
        let ws = ws_id.unwrap_or_else(WorkspaceId::generate);
        kelson_core::validate_identifier("workspace_id", ws.as_str(), false)?;
        let main = BranchName::main_branch();
        if self.head_store.branch_exists(&ws, &main)? {
            return Err(KelsonError::AlreadyExists(format!("workspace {ws}")));
        }

        let empty_tree = FileTree::new();
        let tree_hash = self.put_tree(&empty_tree)?;
        let now = Utc::now();
        let prov = Provenance::system();
        let id = Self::compute_commit_id(&ws, &[], &tree_hash, None, "initial commit", &prov, now);
        let commit = Commit {
            id: id.clone(),
            workspace_id: ws.clone(),
            parents: Vec::new(),
            tree_hash,
            block_manifest_ref: None,
            message: "initial commit".to_string(),
            provenance: prov,
            created_at: now,
        };
        self.store
            .put(&Self::commit_key(&ws, &id), serde_json::to_vec(&commit)?)?;
        let bref = BranchRef {
            workspace_id: ws.clone(),
            branch: main,
            head: id,
            generation: 0,
            fence_token: 1,
            updated_at: now,
        };
        self.head_store.create_branch(&bref)?;
        tracing::info!(ws = %ws, commit = %commit.id.short(), "created workspace");
        Ok(commit)
    }

    // ---------- Offline VM-Free Read API ----------

    pub fn read(&self, ws: &WorkspaceId, ver: &VersionId, path: &str) -> Result<Vec<u8>> {
        let (norm, resolve_input) = normalize_rel_path_for_resolve(path)?;
        let tree = self.load_tree_at(ws, ver)?;
        let resolved = tree
            .resolve_path(&resolve_input, true, false)
            .map_err(|e| match e {
                FsResolveError::NotFound(_) => {
                    KelsonError::NotFound(format!("{ws}@{}:{norm}", ver.short()))
                }
                FsResolveError::IsDirectory(m) => {
                    KelsonError::InvalidArgument(format!("is_directory: {m}"))
                }
                FsResolveError::NotDirectory(m) => {
                    KelsonError::InvalidArgument(format!("not_directory: {m}"))
                }
                FsResolveError::Invalid(m) => KelsonError::InvalidArgument(m),
            })?;
        match resolved.kind {
            ResolvedKind::File => {
                let entry = resolved
                    .entry
                    .ok_or_else(|| KelsonError::NotFound(format!("{ws}@{}:{norm}", ver.short())))?;
                self.cas.get_bytes(&entry.blob_hash)
            }
            ResolvedKind::Directory => Err(KelsonError::InvalidArgument(format!(
                "is_directory: {norm}"
            ))),
            ResolvedKind::Symlink => Err(KelsonError::InvalidArgument(format!(
                "cannot read unresolved symlink: {norm}"
            ))),
        }
    }

    pub fn read_text(&self, ws: &WorkspaceId, ver: &VersionId, path: &str) -> Result<String> {
        let bytes = self.read(ws, ver, path)?;
        String::from_utf8(bytes).map_err(|e| {
            KelsonError::InvalidArgument(format!("file {path} is not valid utf-8: {e}"))
        })
    }

    pub fn stat(&self, ws: &WorkspaceId, ver: &VersionId, path: &str) -> Result<FileEntry> {
        let (norm, resolve_input) = normalize_rel_path_for_resolve(path)?;
        let tree = self.load_tree_at(ws, ver)?;
        let resolved = tree
            .resolve_path(&resolve_input, false, false)
            .map_err(|e| match e {
                FsResolveError::NotFound(_) => {
                    KelsonError::NotFound(format!("{ws}@{}:{norm}", ver.short()))
                }
                FsResolveError::IsDirectory(m) => {
                    KelsonError::InvalidArgument(format!("is_directory: {m}"))
                }
                FsResolveError::NotDirectory(m) => {
                    KelsonError::InvalidArgument(format!("not_directory: {m}"))
                }
                FsResolveError::Invalid(m) => KelsonError::InvalidArgument(m),
            })?;
        match resolved.kind {
            ResolvedKind::File | ResolvedKind::Symlink => resolved
                .entry
                .ok_or_else(|| KelsonError::NotFound(format!("{ws}@{}:{norm}", ver.short()))),
            ResolvedKind::Directory => Err(KelsonError::NotFound(format!(
                "{ws}@{}:{norm}",
                ver.short()
            ))),
        }
    }

    pub fn list(
        &self,
        ws: &WorkspaceId,
        ver: &VersionId,
        dir: &str,
        recursive: bool,
    ) -> Result<Vec<String>> {
        let norm_dir = normalize_dir_path(dir)?;
        let tree = self.load_tree_at(ws, ver)?;
        Ok(tree.list_dir(&norm_dir, recursive))
    }

    pub fn glob(&self, ws: &WorkspaceId, ver: &VersionId, pattern: &str) -> Result<Vec<String>> {
        let mut builder = GlobSetBuilder::new();
        builder.add(
            Glob::new(pattern).map_err(|e| {
                KelsonError::InvalidArgument(format!("invalid glob {pattern}: {e}"))
            })?,
        );
        let matcher = builder
            .build()
            .map_err(|e| KelsonError::InvalidArgument(format!("glob compile failed: {e}")))?;
        let tree = self.load_tree_at(ws, ver)?;
        Ok(tree
            .files
            .keys()
            .filter(|p| matcher.is_match(p.as_str()))
            .cloned()
            .collect())
    }

    /// Searches workspace text files without starting a VM.
    ///
    /// Semantic parity note: strictly case-sensitive by default (matches native `ripgrep`),
    /// matching native `ripgrep`'s case-sensitive default.
    pub fn grep(
        &self,
        ws: &WorkspaceId,
        ver: &VersionId,
        pattern: &str,
        opts: GrepOptions,
    ) -> Result<Vec<GrepMatch>> {
        let has_upper = pattern.chars().any(|c| c.is_uppercase());
        let insensitive = opts.case_insensitive || (opts.smart_case && !has_upper);
        let regex = RegexBuilder::new(pattern)
            .case_insensitive(insensitive)
            .build()
            .map_err(|e| KelsonError::InvalidArgument(format!("invalid regex {pattern}: {e}")))?;

        let tree = self.load_tree_at(ws, ver)?;
        let limit = opts.max_matches.unwrap_or(usize::MAX);
        if limit == 0 {
            return Ok(Vec::new());
        }
        let filter_set: Option<BTreeSet<String>> = opts.paths.map(|ps| {
            ps.into_iter()
                .filter_map(|p| normalize_rel_path(&p).ok())
                .collect()
        });

        let mut matches = Vec::new();
        let mut total_bytes = 0usize;
        for (path, entry) in &tree.files {
            if entry.is_symlink() {
                continue;
            }
            if let Some(ref set) = filter_set
                && !set.contains(path)
            {
                continue;
            }
            let bytes = self.cas.get_bytes(&entry.blob_hash)?;
            // Fast binary header sniff before full UTF-8 validation and line scanning.
            if is_binary_prefix(&bytes) {
                continue;
            }
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            if text.as_bytes().contains(&0) {
                continue;
            }
            for (idx, line) in text.lines().enumerate() {
                if regex.is_match(line) {
                    let matched_text = truncate_utf8_bounded(line, MAX_GREP_LINE_BYTES);
                    let entry_bytes = path.len().saturating_add(matched_text.len());
                    if total_bytes.saturating_add(entry_bytes) > MAX_GREP_TOTAL_BYTES {
                        return Ok(matches);
                    }
                    total_bytes = total_bytes.saturating_add(entry_bytes);
                    matches.push(GrepMatch {
                        path: path.clone(),
                        line: idx + 1,
                        text: matched_text,
                    });
                    if matches.len() >= limit {
                        return Ok(matches);
                    }
                }
            }
        }
        Ok(matches)
    }

    pub fn diff(&self, ws: &WorkspaceId, from: &VersionId, to: &VersionId) -> Result<String> {
        let a = self.load_tree_at(ws, from)?;
        let b = self.load_tree_at(ws, to)?;
        self.diff_trees(&a, &b)
    }

    pub fn diff_trees(&self, from: &FileTree, to: &FileTree) -> Result<String> {
        let mut paths = BTreeSet::new();
        paths.extend(from.files.keys().cloned());
        paths.extend(to.files.keys().cloned());

        let deadline = Instant::now() + DIFF_DEADLINE;
        let mut out = String::new();
        for path in paths {
            match (from.get(&path), to.get(&path)) {
                (Some(a), Some(b))
                    if a.blob_hash == b.blob_hash && a.symlink_target == b.symlink_target =>
                {
                    continue;
                }
                (a_opt, b_opt) => {
                    let a_too_large = a_opt.is_some_and(|e| {
                        e.symlink_target.is_none() && e.size > MAX_DIFF_FILE_BYTES
                    });
                    let b_too_large = b_opt.is_some_and(|e| {
                        e.symlink_target.is_none() && e.size > MAX_DIFF_FILE_BYTES
                    });
                    if a_too_large || b_too_large {
                        let note = format!(
                            "--- a/{path}\n+++ b/{path}\n@@ -0,0 +0,0 @@\n[diff omitted: file exceeds {} MiB diff limit]\n",
                            MAX_DIFF_FILE_BYTES / (1024 * 1024)
                        );
                        if !append_diff_bounded(&mut out, &note, MAX_DIFF_OUTPUT_BYTES) {
                            break;
                        }
                        continue;
                    }

                    let a_bytes = match a_opt {
                        Some(e) if e.symlink_target.is_some() => {
                            format!("symlink -> {}\n", e.symlink_target.as_deref().unwrap_or(""))
                                .into_bytes()
                        }
                        Some(e) => self.cas.get_bytes(&e.blob_hash)?,
                        None => Vec::new(),
                    };
                    let b_bytes = match b_opt {
                        Some(e) if e.symlink_target.is_some() => {
                            format!("symlink -> {}\n", e.symlink_target.as_deref().unwrap_or(""))
                                .into_bytes()
                        }
                        Some(e) => self.cas.get_bytes(&e.blob_hash)?,
                        None => Vec::new(),
                    };

                    if a_bytes.len() as u64 > MAX_DIFF_FILE_BYTES
                        || b_bytes.len() as u64 > MAX_DIFF_FILE_BYTES
                    {
                        let note = format!(
                            "--- a/{path}\n+++ b/{path}\n@@ -0,0 +0,0 @@\n[diff omitted: file exceeds {} MiB diff limit]\n",
                            MAX_DIFF_FILE_BYTES / (1024 * 1024)
                        );
                        if !append_diff_bounded(&mut out, &note, MAX_DIFF_OUTPUT_BYTES) {
                            break;
                        }
                        continue;
                    }

                    if is_binary_blob(&a_bytes) || is_binary_blob(&b_bytes) {
                        let note = format!("Binary files a/{path} and b/{path} differ\n");
                        if !append_diff_bounded(&mut out, &note, MAX_DIFF_OUTPUT_BYTES) {
                            break;
                        }
                        continue;
                    }

                    let a_str = String::from_utf8(a_bytes).unwrap_or_default();
                    let b_str = String::from_utf8(b_bytes).unwrap_or_default();
                    let udiff = TextDiff::configure()
                        .deadline(deadline)
                        .diff_lines(&a_str, &b_str)
                        .unified_diff()
                        .context_radius(3)
                        .header(&format!("a/{path}"), &format!("b/{path}"))
                        .to_string();
                    if !append_diff_bounded(&mut out, &udiff, MAX_DIFF_OUTPUT_BYTES) {
                        break;
                    }
                }
            }
        }
        Ok(out)
    }

    /// Generates a patch compatible with `git apply` (includes `diff --git` headers, modes,
    /// `/dev/null` for added/deleted files, symlinks `120000`, and binary file markers).
    pub fn diff_git_patch(
        &self,
        ws: &WorkspaceId,
        from: &VersionId,
        to: &VersionId,
    ) -> Result<String> {
        let a = self.load_tree_at(ws, from)?;
        let b = self.load_tree_at(ws, to)?;
        self.diff_trees_git_patch(&a, &b)
    }

    pub fn diff_trees_git_patch(&self, from: &FileTree, to: &FileTree) -> Result<String> {
        let mut paths = BTreeSet::new();
        paths.extend(from.files.keys().cloned());
        paths.extend(to.files.keys().cloned());

        let git_mode = |e: &FileEntry| -> &'static str {
            if e.symlink_target.is_some() {
                "120000"
            } else if e.executable || (e.mode & 0o111 != 0) {
                "100755"
            } else {
                "100644"
            }
        };

        let deadline = Instant::now() + DIFF_DEADLINE;
        let mut out = String::new();
        for path in paths {
            match (from.get(&path), to.get(&path)) {
                (Some(a), Some(b))
                    if a.blob_hash == b.blob_hash
                        && a.symlink_target == b.symlink_target
                        && git_mode(a) == git_mode(b) =>
                {
                    continue;
                }
                (a_opt, b_opt) => {
                    let mut section = format!("diff --git a/{path} b/{path}\n");
                    let a_header = match a_opt {
                        Some(_) => format!("a/{path}"),
                        None => "/dev/null".to_string(),
                    };
                    let b_header = match b_opt {
                        Some(_) => format!("b/{path}"),
                        None => "/dev/null".to_string(),
                    };
                    match (a_opt, b_opt) {
                        (None, Some(b)) => {
                            section.push_str(&format!("new file mode {}\n", git_mode(b)));
                        }
                        (Some(a), None) => {
                            section.push_str(&format!("deleted file mode {}\n", git_mode(a)));
                        }
                        (Some(a), Some(b)) if git_mode(a) != git_mode(b) => {
                            section.push_str(&format!("old mode {}\n", git_mode(a)));
                            section.push_str(&format!("new mode {}\n", git_mode(b)));
                        }
                        _ => {}
                    }
                    let a_idx = a_opt.map(|e| e.blob_hash.short()).unwrap_or("000000000000");
                    let b_idx = b_opt.map(|e| e.blob_hash.short()).unwrap_or("000000000000");

                    let a_too_large = a_opt.is_some_and(|e| {
                        e.symlink_target.is_none() && e.size > MAX_DIFF_FILE_BYTES
                    });
                    let b_too_large = b_opt.is_some_and(|e| {
                        e.symlink_target.is_none() && e.size > MAX_DIFF_FILE_BYTES
                    });
                    if a_too_large || b_too_large {
                        section.push_str(&format!("index {a_idx}..{b_idx}\n"));
                        section.push_str(&format!(
                            "Binary files {a_header} and {b_header} differ (diff omitted: exceeds {} MiB limit)\n",
                            MAX_DIFF_FILE_BYTES / (1024 * 1024)
                        ));
                        if !append_diff_bounded(&mut out, &section, MAX_DIFF_OUTPUT_BYTES) {
                            break;
                        }
                        continue;
                    }

                    let a_bytes = match a_opt {
                        Some(e) if e.symlink_target.is_some() => e
                            .symlink_target
                            .as_deref()
                            .unwrap_or("")
                            .as_bytes()
                            .to_vec(),
                        Some(e) => self.cas.get_bytes(&e.blob_hash)?,
                        None => Vec::new(),
                    };
                    let b_bytes = match b_opt {
                        Some(e) if e.symlink_target.is_some() => e
                            .symlink_target
                            .as_deref()
                            .unwrap_or("")
                            .as_bytes()
                            .to_vec(),
                        Some(e) => self.cas.get_bytes(&e.blob_hash)?,
                        None => Vec::new(),
                    };

                    if a_bytes.len() as u64 > MAX_DIFF_FILE_BYTES
                        || b_bytes.len() as u64 > MAX_DIFF_FILE_BYTES
                    {
                        section.push_str(&format!("index {a_idx}..{b_idx}\n"));
                        section.push_str(&format!(
                            "Binary files {a_header} and {b_header} differ (diff omitted: exceeds {} MiB limit)\n",
                            MAX_DIFF_FILE_BYTES / (1024 * 1024)
                        ));
                        if !append_diff_bounded(&mut out, &section, MAX_DIFF_OUTPUT_BYTES) {
                            break;
                        }
                        continue;
                    }

                    if is_binary_blob(&a_bytes) || is_binary_blob(&b_bytes) {
                        section.push_str(&format!("index {a_idx}..{b_idx}\n"));
                        section
                            .push_str(&format!("Binary files {a_header} and {b_header} differ\n"));
                        if !append_diff_bounded(&mut out, &section, MAX_DIFF_OUTPUT_BYTES) {
                            break;
                        }
                        continue;
                    }
                    let mode_suffix = match (a_opt, b_opt) {
                        (Some(a), Some(b)) if git_mode(a) == git_mode(b) => {
                            format!(" {}", git_mode(a))
                        }
                        _ => String::new(),
                    };
                    section.push_str(&format!("index {a_idx}..{b_idx}{mode_suffix}\n"));
                    let a_str = String::from_utf8(a_bytes).unwrap_or_default();
                    let b_str = String::from_utf8(b_bytes).unwrap_or_default();
                    if a_str == b_str {
                        if !append_diff_bounded(&mut out, &section, MAX_DIFF_OUTPUT_BYTES) {
                            break;
                        }
                        continue;
                    }
                    let udiff = TextDiff::configure()
                        .deadline(deadline)
                        .diff_lines(&a_str, &b_str)
                        .unified_diff()
                        .context_radius(3)
                        .header(&a_header, &b_header)
                        .to_string();
                    section.push_str(&udiff);
                    if !append_diff_bounded(&mut out, &section, MAX_DIFF_OUTPUT_BYTES) {
                        break;
                    }
                }
            }
        }
        Ok(out)
    }

    // ---------- Staged Write Transactions ----------

    pub fn begin(
        &self,
        ws: &WorkspaceId,
        branch: &BranchName,
        provenance: Provenance,
    ) -> Result<WorkspaceTx> {
        let (bref, etag) = self.get_branch(ws, branch)?;
        let commit = self.load_commit(ws, &bref.head)?;
        let base_tree = self.load_tree(&commit.tree_hash)?;
        let policy = self.get_subtree_policy(ws)?;
        Ok(WorkspaceTx {
            store: self.clone(),
            workspace_id: ws.clone(),
            branch: branch.clone(),
            base_commit: bref.head,
            base_generation: bref.generation,
            base_fence_token: bref.fence_token,
            expected_etag: etag,
            base_tree: base_tree.clone(),
            working_tree: base_tree,
            block_manifest_ref: commit.block_manifest_ref,
            provenance,
            policy,
        })
    }

    pub fn begin_at_version(
        &self,
        ws: &WorkspaceId,
        target_branch: &BranchName,
        base_version: &VersionId,
        provenance: Provenance,
    ) -> Result<WorkspaceTx> {
        let commit = self.load_commit(ws, base_version)?;
        let base_tree = self.load_tree(&commit.tree_hash)?;
        let (base_generation, base_fence_token, expected_etag) =
            match self.get_branch(ws, target_branch) {
                Ok((b, etag)) => {
                    if b.head != *base_version {
                        return Err(KelsonError::Conflict(format!(
                            "branch {ws}:{target_branch} head {} does not match base_version {}",
                            b.head.short(),
                            base_version.short()
                        )));
                    }
                    (b.generation, b.fence_token, etag)
                }
                Err(e) => return Err(e),
            };
        let policy = self.get_subtree_policy(ws)?;
        Ok(WorkspaceTx {
            store: self.clone(),
            workspace_id: ws.clone(),
            branch: target_branch.clone(),
            base_commit: base_version.clone(),
            base_generation,
            base_fence_token,
            expected_etag,
            base_tree: base_tree.clone(),
            working_tree: base_tree,
            block_manifest_ref: commit.block_manifest_ref,
            provenance,
            policy,
        })
    }

    /// Creates a new branch at an arbitrary historical commit (`asOf`) in O(1).
    pub fn fork_branch(
        &self,
        ws: &WorkspaceId,
        as_of: &VersionId,
        new_branch: &BranchName,
    ) -> Result<BranchRef> {
        kelson_core::validate_identifier("workspace_id", ws.as_str(), false)?;
        kelson_core::validate_identifier("version_id", as_of.as_str(), false)?;
        kelson_core::validate_identifier("branch", new_branch.as_str(), true)?;
        // Verify commit exists and belongs to `ws` before creating branch pointer.
        let commit = self.load_commit(ws, as_of)?;
        if commit.workspace_id != *ws || commit.id != *as_of {
            return Err(KelsonError::InvalidArgument(format!(
                "commit {} does not belong to workspace {ws}",
                as_of.short()
            )));
        }
        let bref = BranchRef {
            workspace_id: ws.clone(),
            branch: new_branch.clone(),
            head: as_of.clone(),
            generation: 0,
            fence_token: 1,
            updated_at: Utc::now(),
        };
        self.head_store.create_branch(&bref)?;
        Ok(bref)
    }

    /// Atomically rolls back `branch` in `ws_id` to a verified historical `target_commit`
    /// belonging to `ws_id`, using optimistic CAS against `expected_head` (or the current
    /// branch head when `expected_head` is `None`).
    pub fn rollback_branch(
        &self,
        ws_id: &WorkspaceId,
        branch: &BranchName,
        target_commit: &VersionId,
        expected_head: Option<&VersionId>,
    ) -> Result<RollbackBranchResult> {
        kelson_core::validate_identifier("workspace_id", ws_id.as_str(), false)?;
        kelson_core::validate_identifier("branch", branch.as_str(), true)?;
        kelson_core::validate_identifier("target_commit", target_commit.as_str(), false)?;

        // Verify `target_commit` is a valid commit object belonging to `ws_id` with a readable tree.
        let commit = self.load_commit(ws_id, target_commit)?;
        if commit.workspace_id != *ws_id || commit.id != *target_commit {
            return Err(KelsonError::InvalidArgument(format!(
                "commit {} does not belong to workspace {ws_id}",
                target_commit.short()
            )));
        }
        let _ = self.load_tree(&commit.tree_hash)?;

        let (current_ref, current_etag) = self.get_branch(ws_id, branch)?;
        if let Some(exp) = expected_head
            && current_ref.head != *exp
        {
            return Err(KelsonError::Conflict(format!(
                "branch {ws_id}:{branch} head {} does not match expected_head {}",
                current_ref.head.short(),
                exp.short()
            )));
        }

        let previous_head = current_ref.head.clone();
        let new_ref = BranchRef {
            workspace_id: ws_id.clone(),
            branch: branch.clone(),
            head: target_commit.clone(),
            generation: current_ref.generation.saturating_add(1),
            fence_token: current_ref.fence_token.saturating_add(1),
            updated_at: Utc::now(),
        };
        self.head_store.cas_branch(&current_etag, &new_ref)?;

        tracing::info!(
            ws = %ws_id,
            branch = %branch,
            previous_head = %previous_head.short(),
            new_head = %target_commit.short(),
            generation = new_ref.generation,
            "rolled back branch head"
        );
        Ok(RollbackBranchResult {
            previous_head,
            new_head: target_commit.clone(),
        })
    }

    /// Atomically fans out `count` (`1..=64`) O(1) branches named `{prefix}-1`..`{prefix}-{count}`
    /// pointing to a single resolved `source_version` (from `as_of` or `source_branch`'s head)
    /// without copying any workspace files.
    ///
    /// Pre-checks all target branch names for collisions before writing, and rolls back any
    /// branches created during the call if a concurrent conflict occurs mid-fanout.
    pub fn fanout_branches(
        &self,
        ws: &WorkspaceId,
        source_branch: &BranchName,
        count: usize,
        prefix: &str,
        as_of: Option<&VersionId>,
        actor: Actor,
    ) -> Result<Vec<(BranchName, VersionId)>> {
        kelson_core::validate_identifier("workspace_id", ws.as_str(), false)?;
        kelson_core::validate_identifier("branch", source_branch.as_str(), true)?;
        if count == 0 || count > MAX_FANOUT_BRANCHES {
            return Err(KelsonError::InvalidArgument(format!(
                "fanout count must be between 1 and {MAX_FANOUT_BRANCHES}, got {count}"
            )));
        }
        kelson_core::validate_identifier("branch", prefix, true)?;

        let mut targets = Vec::with_capacity(count);
        for i in 1..=count {
            let candidate = format!("{prefix}-{i}");
            kelson_core::validate_identifier("branch", &candidate, true)?;
            targets.push(BranchName::new(candidate));
        }

        let source_version = match as_of {
            Some(ver) => {
                kelson_core::validate_identifier("version_id", ver.as_str(), false)?;
                let commit = self.load_commit(ws, ver)?;
                if commit.workspace_id != *ws || commit.id != *ver {
                    return Err(KelsonError::InvalidArgument(format!(
                        "commit {} does not belong to workspace {ws}",
                        ver.short()
                    )));
                }
                ver.clone()
            }
            None => self.head(ws, source_branch)?,
        };

        for target in &targets {
            if self.head_store.branch_exists(ws, target)? {
                return Err(KelsonError::AlreadyExists(format!(
                    "branch {ws}:{target} already exists"
                )));
            }
        }

        let now = Utc::now();
        let mut created: Vec<(BranchName, VersionId)> = Vec::with_capacity(count);
        for target in targets {
            let bref = BranchRef {
                workspace_id: ws.clone(),
                branch: target.clone(),
                head: source_version.clone(),
                generation: 0,
                fence_token: 1,
                updated_at: now,
            };
            if let Err(err) = self.head_store.create_branch(&bref) {
                for (prev_branch, _) in &created {
                    let _ = self.head_store.delete_branch(ws, prev_branch);
                }
                return Err(err);
            }
            created.push((target, source_version.clone()));
        }

        tracing::info!(
            ws = %ws,
            source_branch = %source_branch,
            source_version = %source_version.short(),
            count,
            prefix,
            actor = ?actor,
            "fanned out workspace branches"
        );
        Ok(created)
    }

    /// Directly compares two branches (`base` vs `head`) in `ws`, computing changed file lists
    /// (`added`, `modified`, `deleted`), a git-compatible unified diff, their lowest common
    /// ancestor (`lca_version_id`), and a zero-write 3-way merge conflict preview.
    pub fn compare_branches(
        &self,
        ws: &WorkspaceId,
        base: &BranchName,
        head: &BranchName,
    ) -> Result<BranchCompareSummary> {
        kelson_core::validate_identifier("workspace_id", ws.as_str(), false)?;
        kelson_core::validate_identifier("branch", base.as_str(), true)?;
        kelson_core::validate_identifier("branch", head.as_str(), true)?;

        let base_version_id = self.head(ws, base)?;
        let head_version_id = self.head(ws, head)?;
        let base_tree = self.load_tree_at(ws, &base_version_id)?;
        let head_tree = self.load_tree_at(ws, &head_version_id)?;

        let lca_version_id = match self.find_lca(ws, &base_version_id, &head_version_id) {
            Ok(v) => Some(v),
            Err(KelsonError::NotFound(_)) => None,
            Err(e) => return Err(e),
        };

        let mut all_paths = BTreeSet::new();
        all_paths.extend(base_tree.files.keys().cloned());
        all_paths.extend(head_tree.files.keys().cloned());

        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut deleted = Vec::new();
        for path in all_paths {
            match (base_tree.get(&path), head_tree.get(&path)) {
                (None, Some(_)) => added.push(path),
                (Some(_), None) => deleted.push(path),
                (Some(a), Some(b))
                    if a.blob_hash != b.blob_hash
                        || a.symlink_target != b.symlink_target
                        || a.mode != b.mode
                        || a.executable != b.executable =>
                {
                    modified.push(path);
                }
                _ => {}
            }
        }

        let unified_diff = self.diff_trees_git_patch(&base_tree, &head_tree)?;

        let has_conflicts_preview = if base_version_id == head_version_id
            || lca_version_id.as_ref() == Some(&base_version_id)
            || lca_version_id.as_ref() == Some(&head_version_id)
        {
            false
        } else if let Some(ref lca_ver) = lca_version_id {
            let lca_tree = self.load_tree_at(ws, lca_ver)?;
            merge_three_way_has_conflicts(&self.cas, &lca_tree, &base_tree, &head_tree)?
        } else {
            merge_three_way_has_conflicts(&self.cas, &FileTree::new(), &base_tree, &head_tree)?
        };

        Ok(BranchCompareSummary {
            base_branch: base.as_str().to_string(),
            head_branch: head.as_str().to_string(),
            base_version_id,
            head_version_id,
            lca_version_id,
            added,
            modified,
            deleted,
            unified_diff,
            has_conflicts_preview,
        })
    }

    /// Forks a workspace commit into a brand-new independent workspace ID (O(1) pointer copy).
    pub fn fork_workspace(
        &self,
        src_ws: &WorkspaceId,
        as_of: &VersionId,
        dst_ws: Option<WorkspaceId>,
    ) -> Result<(WorkspaceId, Commit)> {
        let dst = dst_ws.unwrap_or_else(WorkspaceId::generate);
        kelson_core::validate_identifier("workspace_id", src_ws.as_str(), false)?;
        kelson_core::validate_identifier("workspace_id", dst.as_str(), false)?;
        kelson_core::validate_identifier("version_id", as_of.as_str(), false)?;

        let main = BranchName::main_branch();
        if self.head_store.branch_exists(&dst, &main)? {
            return Err(KelsonError::AlreadyExists(format!("workspace {dst}")));
        }

        let src_commit = self.load_commit(src_ws, as_of)?;
        if src_commit.workspace_id != *src_ws || src_commit.id != *as_of {
            return Err(KelsonError::InvalidArgument(format!(
                "commit {} does not belong to workspace {src_ws}",
                as_of.short()
            )));
        }

        // Load source custom SubtreePolicy before writing anything to `dst`.
        let src_policy_bytes = match self.store.get(&Self::policy_key(src_ws)) {
            Ok((policy_bytes, _)) => Some(policy_bytes),
            Err(KelsonError::NotFound(_)) => None,
            Err(e) => return Err(e),
        };

        self.fork_workspace_with_timestamp(
            src_ws,
            as_of,
            dst,
            src_commit,
            src_policy_bytes,
            Utc::now(),
        )
    }

    fn fork_workspace_with_timestamp(
        &self,
        src_ws: &WorkspaceId,
        as_of: &VersionId,
        dst: WorkspaceId,
        src_commit: Commit,
        src_policy_bytes: Option<Vec<u8>>,
        initial_now: DateTime<Utc>,
    ) -> Result<(WorkspaceId, Commit)> {
        let main = BranchName::main_branch();
        let mut now = initial_now;
        let prov = Provenance::system();
        let msg = format!("fork from {src_ws}@{}", as_of.short());
        let mut attempts = 0usize;
        let (new_id, commit, commit_key) = loop {
            let new_id = Self::compute_commit_id(
                &dst,
                std::slice::from_ref(as_of),
                &src_commit.tree_hash,
                src_commit.block_manifest_ref.as_deref(),
                &msg,
                &prov,
                now,
            );
            let commit = Commit {
                id: new_id.clone(),
                workspace_id: dst.clone(),
                parents: vec![as_of.clone()],
                tree_hash: src_commit.tree_hash.clone(),
                block_manifest_ref: src_commit.block_manifest_ref.clone(),
                message: msg.clone(),
                provenance: prov.clone(),
                created_at: now,
            };
            let commit_key = Self::commit_key(&dst, &new_id);
            match self
                .store
                .put_if_absent(&commit_key, serde_json::to_vec(&commit)?)
            {
                Ok(_) => break (new_id, commit, commit_key),
                Err(KelsonError::AlreadyExists(_)) | Err(KelsonError::Conflict(_)) => {
                    attempts += 1;
                    if attempts >= 1024 {
                        return Err(KelsonError::Conflict(format!(
                            "fork_workspace({dst}) exceeded commit key collision retry limit"
                        )));
                    }
                    now += chrono::Duration::nanoseconds(1);
                }
                Err(e) => return Err(e),
            }
        };

        let bref = BranchRef {
            workspace_id: dst.clone(),
            branch: main,
            head: new_id,
            generation: 0,
            fence_token: 1,
            updated_at: now,
        };
        if let Err(err) = self.head_store.create_branch(&bref) {
            let _ = self.store.delete(&commit_key);
            return Err(err);
        }

        // Write inherited policy ONLY after `create_branch` atomically claimed `dst`, using
        // `put_if_absent` so an existing or concurrently updated workspace policy is never clobbered.
        if let Some(policy_bytes) = src_policy_bytes {
            match self
                .store
                .put_if_absent(&Self::policy_key(&dst), policy_bytes)
            {
                Ok(_) | Err(KelsonError::AlreadyExists(_)) | Err(KelsonError::Conflict(_)) => {}
                Err(e) => return Err(e),
            }
        }

        tracing::debug!(
            src_ws = %src_ws,
            dst_ws = %dst,
            as_of = %as_of.short(),
            commit = %commit.id.short(),
            "forked workspace"
        );
        Ok((dst, commit))
    }

    /// Computes the lowest common ancestor (LCA / merge-base) of commits `a` and `b` inside
    /// workspace `ws` by traversing the commit-parents DAG via BFS and filtering to maximal
    /// (non-dominated) common ancestors.
    pub fn find_lca(&self, ws: &WorkspaceId, a: &VersionId, b: &VersionId) -> Result<VersionId> {
        let _ = self.load_commit(ws, a)?;
        let _ = self.load_commit(ws, b)?;
        if a == b {
            return Ok(a.clone());
        }

        let mut parents_map: HashMap<VersionId, Vec<VersionId>> = HashMap::new();
        let mut collect_ancestors = |start: &VersionId| -> Result<HashMap<VersionId, usize>> {
            let mut dist: HashMap<VersionId, usize> = HashMap::new();
            let mut q: VecDeque<(VersionId, usize)> = VecDeque::new();
            dist.insert(start.clone(), 0);
            q.push_back((start.clone(), 0));
            while let Some((cur, d)) = q.pop_front() {
                let parents = if let Some(cached) = parents_map.get(&cur) {
                    cached.clone()
                } else {
                    match self.load_commit(ws, &cur) {
                        Ok(c) => {
                            parents_map.insert(cur.clone(), c.parents.clone());
                            c.parents
                        }
                        // Gracefully stop at cross-workspace fork boundaries.
                        Err(KelsonError::NotFound(_)) if d > 0 => {
                            parents_map.insert(cur.clone(), Vec::new());
                            Vec::new()
                        }
                        Err(e) => return Err(e),
                    }
                };
                for p in parents {
                    if !dist.contains_key(&p) {
                        dist.insert(p.clone(), d + 1);
                        q.push_back((p, d + 1));
                    }
                }
            }
            Ok(dist)
        };

        let dist_a = collect_ancestors(a)?;
        let dist_b = collect_ancestors(b)?;

        let common: Vec<VersionId> = dist_a
            .keys()
            .filter(|v| dist_b.contains_key(*v))
            .cloned()
            .collect();
        if common.is_empty() {
            return Err(KelsonError::NotFound(format!(
                "no common ancestor between {} and {} in workspace {ws}",
                a.short(),
                b.short()
            )));
        }

        // Every proper ancestor `y` of a common ancestor `x` lies on a parent path whose nodes
        // are all common ancestors, so `y` is necessarily a direct parent of some node in `common`.
        // Marking direct parents of every node in `common` computes all dominated ancestors in O(N).
        let mut dominated: HashSet<&VersionId> = HashSet::new();
        for c in &common {
            if let Some(parents) = parents_map.get(c) {
                for p in parents {
                    dominated.insert(p);
                }
            }
        }

        let mut candidates: Vec<VersionId> = common
            .into_iter()
            .filter(|c| !dominated.contains(c))
            .collect();
        candidates.sort_by(|x, y| {
            let dx = dist_a[x] + dist_b[x];
            let dy = dist_a[y] + dist_b[y];
            dx.cmp(&dy).then_with(|| x.as_str().cmp(y.as_str()))
        });

        let lca = candidates.into_iter().next().ok_or_else(|| {
            KelsonError::NotFound(format!(
                "no common ancestor between {} and {} in workspace {ws}",
                a.short(),
                b.short()
            ))
        })?;
        tracing::debug!(
            ws = %ws,
            a = %a.short(),
            b = %b.short(),
            lca = %lca.short(),
            "resolved merge LCA"
        );
        Ok(lca)
    }

    /// Three-way merges `theirs_branch` into `ours_branch` given their common `base_ver`.
    pub fn merge_branches(
        &self,
        ws: &WorkspaceId,
        base_ver: &VersionId,
        ours_branch: &BranchName,
        theirs_branch: &BranchName,
        provenance: Provenance,
    ) -> Result<(Commit, MergeOutcome)> {
        self.merge_branches_auto(ws, Some(base_ver), ours_branch, theirs_branch, provenance)
    }

    /// Three-way merges `theirs_branch` into `ours_branch`, automatically resolving their lowest
    /// common ancestor via [`Self::find_lca`] whenever `base` is `None`.
    pub fn merge_branches_auto(
        &self,
        ws: &WorkspaceId,
        base: Option<&VersionId>,
        ours: &BranchName,
        theirs: &BranchName,
        provenance: Provenance,
    ) -> Result<(Commit, MergeOutcome)> {
        let (commit, _, outcome) =
            self.merge_branches_auto_with_generation(ws, base, ours, theirs, provenance)?;
        Ok((commit, outcome))
    }

    /// Three-way merge returning the exact committed branch `generation` atomically.
    pub fn merge_branches_with_generation(
        &self,
        ws: &WorkspaceId,
        base_ver: &VersionId,
        ours_branch: &BranchName,
        theirs_branch: &BranchName,
        provenance: Provenance,
    ) -> Result<(Commit, u64, MergeOutcome)> {
        self.merge_branches_auto_with_generation(
            ws,
            Some(base_ver),
            ours_branch,
            theirs_branch,
            provenance,
        )
    }

    /// Three-way merge with optional auto-LCA (`base == None`) returning the exact committed
    /// branch `generation` atomically.
    pub fn merge_branches_auto_with_generation(
        &self,
        ws: &WorkspaceId,
        base: Option<&VersionId>,
        ours_branch: &BranchName,
        theirs_branch: &BranchName,
        provenance: Provenance,
    ) -> Result<(Commit, u64, MergeOutcome)> {
        let (ours_ref, ours_etag) = self.get_branch(ws, ours_branch)?;
        let (theirs_ref, _) = self.get_branch(ws, theirs_branch)?;
        let resolved_base = match base {
            Some(v) => v.clone(),
            None => self.find_lca(ws, &ours_ref.head, &theirs_ref.head)?,
        };
        let base_tree = self.load_tree_at(ws, &resolved_base)?;
        let ours_commit = self.load_commit(ws, &ours_ref.head)?;
        let ours_tree = self.load_tree(&ours_commit.tree_hash)?;
        let theirs_commit = self.load_commit(ws, &theirs_ref.head)?;
        let theirs_tree = self.load_tree(&theirs_commit.tree_hash)?;

        let outcome = merge_three_way(&self.cas, &base_tree, &ours_tree, &theirs_tree)?;
        let tree_hash = self.put_tree(&outcome.merged_tree)?;
        let now = Utc::now();
        let msg = if outcome.is_clean() {
            format!("merge {theirs_branch} into {ours_branch}")
        } else {
            format!(
                "merge {theirs_branch} into {ours_branch} ({} conflict(s) marked)",
                outcome.conflicts.len()
            )
        };
        let parents = vec![ours_ref.head.clone(), theirs_ref.head.clone()];
        let block_manifest_ref = ours_commit
            .block_manifest_ref
            .or(theirs_commit.block_manifest_ref);
        let id = Self::compute_commit_id(
            ws,
            &parents,
            &tree_hash,
            block_manifest_ref.as_deref(),
            &msg,
            &provenance,
            now,
        );
        let commit = Commit {
            id: id.clone(),
            workspace_id: ws.clone(),
            parents,
            tree_hash,
            block_manifest_ref,
            message: msg,
            provenance,
            created_at: now,
        };
        self.store
            .put(&Self::commit_key(ws, &id), serde_json::to_vec(&commit)?)?;
        let new_generation = ours_ref.generation.saturating_add(1);
        let new_ref = BranchRef {
            workspace_id: ws.clone(),
            branch: ours_branch.clone(),
            head: id,
            generation: new_generation,
            fence_token: ours_ref.fence_token.saturating_add(1),
            updated_at: now,
        };
        self.head_store.cas_branch(&ours_etag, &new_ref)?;
        tracing::info!(
            ws = %ws,
            ours = %ours_branch,
            theirs = %theirs_branch,
            base = %resolved_base.short(),
            auto_lca = base.is_none(),
            commit = %commit.id.short(),
            generation = new_generation,
            conflicts = outcome.conflicts.len(),
            "merged branches"
        );
        Ok((commit, new_generation, outcome))
    }

    pub(crate) fn commit_tree_with_generation(
        &self,
        params: CommitTreeParams<'_>,
    ) -> Result<(Commit, u64)> {
        params.tree.validate_structure()?;
        let tree_hash = self.put_tree(params.tree)?;
        let now = Utc::now();
        let id = Self::compute_commit_id(
            params.ws,
            std::slice::from_ref(params.parent),
            &tree_hash,
            params.block_manifest_ref.as_deref(),
            params.message,
            &params.provenance,
            now,
        );
        let commit = Commit {
            id: id.clone(),
            workspace_id: params.ws.clone(),
            parents: vec![params.parent.clone()],
            tree_hash,
            block_manifest_ref: params.block_manifest_ref,
            message: params.message.to_string(),
            provenance: params.provenance,
            created_at: now,
        };
        self.store.put(
            &Self::commit_key(params.ws, &id),
            serde_json::to_vec(&commit)?,
        )?;

        let new_generation = params.expected_generation.saturating_add(1);
        let new_ref = BranchRef {
            workspace_id: params.ws.clone(),
            branch: params.branch.clone(),
            head: id,
            generation: new_generation,
            fence_token: params.expected_fence_token.saturating_add(1),
            updated_at: now,
        };
        if params.expected_etag.is_empty() {
            self.head_store.create_branch(&new_ref)?;
        } else {
            self.head_store.cas_branch(params.expected_etag, &new_ref)?;
        }
        tracing::debug!(
            ws = %params.ws,
            branch = %params.branch,
            commit = %commit.id.short(),
            generation = new_generation,
            "committed workspace tree"
        );
        Ok((commit, new_generation))
    }
}

pub(crate) struct CommitTreeParams<'a> {
    pub ws: &'a WorkspaceId,
    pub branch: &'a BranchName,
    pub parent: &'a VersionId,
    pub expected_etag: &'a str,
    pub expected_generation: u64,
    pub expected_fence_token: u64,
    pub tree: &'a FileTree,
    pub block_manifest_ref: Option<String>,
    pub message: &'a str,
    pub provenance: Provenance,
}

/// Staged write transaction separating edits from branch commits.
/// Nothing becomes visible on the branch until `commit()` succeeds via CAS.
pub struct WorkspaceTx {
    store: WorkspaceStore,
    pub workspace_id: WorkspaceId,
    pub branch: BranchName,
    pub base_commit: VersionId,
    base_generation: u64,
    base_fence_token: u64,
    expected_etag: String,
    base_tree: FileTree,
    working_tree: FileTree,
    block_manifest_ref: Option<String>,
    provenance: Provenance,
    policy: SubtreePolicy,
}

/// Validates that a symlink target stays within the workspace root.
/// Allows relative, dangling, and internal loop targets (e.g. `../data/real.md`, `missing`, `..`
/// inside a subdirectory) while rejecting empty strings, NUL/backslash/control chars, leading `/`,
/// and `..` segments that escape above the workspace root.
pub fn validate_symlink_target(link_rel: &str, target: &str) -> Result<()> {
    if target.is_empty() {
        return Err(KelsonError::InvalidArgument(format!(
            "empty symlink target for {link_rel}"
        )));
    }
    if target.starts_with('/') {
        return Err(KelsonError::InvalidArgument(format!(
            "absolute symlink target is forbidden for {link_rel}: {target:?}"
        )));
    }
    if target
        .chars()
        .any(|c| c == '\0' || c == '\\' || c.is_control())
    {
        return Err(KelsonError::InvalidArgument(format!(
            "symlink target contains forbidden characters for {link_rel}: {target:?}"
        )));
    }
    let mut depth: isize = link_rel
        .rsplit_once('/')
        .map(|(dir, _)| dir.split('/').filter(|s| !s.is_empty()).count() as isize)
        .unwrap_or(0);
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return Err(KelsonError::InvalidArgument(format!(
                        "symlink target escapes workspace root for {link_rel}: {target:?}"
                    )));
                }
            }
            _ => depth += 1,
        }
    }
    Ok(())
}

impl WorkspaceTx {
    pub fn cas(&self) -> &CasStore {
        self.store.cas()
    }

    pub fn stage_blob_entry(
        &mut self,
        path: &str,
        blob_hash: VersionId,
        size: u64,
        mode: u32,
    ) -> Result<()> {
        if size > MAX_FILE_BYTES as u64 {
            return Err(KelsonError::InvalidArgument(format!(
                "file exceeds MAX_FILE_BYTES ({size} > {MAX_FILE_BYTES})"
            )));
        }
        let norm = normalize_rel_path(path)?;
        if self.policy.classify(&norm) == SubtreeClass::ScratchBlock {
            self.record_scratch_ignored(&norm);
            return Ok(());
        }
        self.check_ancestors_not_files(&norm)?;
        if self.working_tree.is_dir(&norm) {
            return Err(KelsonError::InvalidArgument(format!(
                "is_directory: cannot write file over directory {norm}"
            )));
        }
        let clean_mode = mode & 0o777;
        let executable = clean_mode & 0o111 != 0;
        self.working_tree.insert(FileEntry {
            path: norm,
            blob_hash,
            size,
            mode: clean_mode,
            executable,
            symlink_target: None,
            mtime_ms: Utc::now().timestamp_millis(),
        });
        Ok(())
    }

    fn check_ancestors_not_files(&self, norm: &str) -> Result<()> {
        let mut prefix = String::new();
        let parts: Vec<&str> = norm.split('/').collect();
        if parts.len() <= 1 {
            return Ok(());
        }
        for part in &parts[..parts.len() - 1] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            if let Some(existing) = self.working_tree.get(&prefix) {
                let kind = if existing.is_symlink() {
                    "symlink"
                } else {
                    "regular file"
                };
                return Err(KelsonError::InvalidArgument(format!(
                    "not_directory: ancestor {prefix} is a {kind}"
                )));
            }
        }
        Ok(())
    }

    pub fn record_scratch_ignored(&mut self, rel: &str) {
        const MAX_SCRATCH_IGNORED: usize = 1024;
        if self.working_tree.scratch_paths_ignored.len() < MAX_SCRATCH_IGNORED
            && !self
                .working_tree
                .scratch_paths_ignored
                .iter()
                .any(|p| p == rel)
        {
            self.working_tree
                .scratch_paths_ignored
                .push(rel.to_string());
        }
    }

    pub fn write(&mut self, path: &str, data: &[u8], executable: bool) -> Result<()> {
        let mode = if executable { 0o755 } else { 0o644 };
        self.write_with_mode(path, data, mode)
    }

    pub fn write_with_mode(&mut self, path: &str, data: &[u8], mode: u32) -> Result<()> {
        if data.len() > MAX_FILE_BYTES {
            return Err(KelsonError::InvalidArgument(format!(
                "file exceeds MAX_FILE_BYTES ({} > {MAX_FILE_BYTES})",
                data.len()
            )));
        }
        let norm = normalize_rel_path(path)?;
        if self.policy.classify(&norm) == SubtreeClass::ScratchBlock {
            self.record_scratch_ignored(&norm);
            return Ok(());
        }
        self.check_ancestors_not_files(&norm)?;
        if self.working_tree.is_dir(&norm) {
            return Err(KelsonError::InvalidArgument(format!(
                "is_directory: cannot write file over directory {norm}"
            )));
        }
        let hash = self.store.cas().put_bytes(data)?;
        let clean_mode = mode & 0o777;
        let executable = clean_mode & 0o111 != 0;
        self.working_tree.insert(FileEntry {
            path: norm,
            blob_hash: hash,
            size: data.len() as u64,
            mode: clean_mode,
            executable,
            symlink_target: None,
            mtime_ms: Utc::now().timestamp_millis(),
        });
        Ok(())
    }

    pub fn write_symlink(&mut self, path: &str, target: &str) -> Result<()> {
        let norm = normalize_rel_path(path)?;
        if self.policy.classify(&norm) == SubtreeClass::ScratchBlock {
            self.record_scratch_ignored(&norm);
            return Ok(());
        }
        validate_symlink_target(&norm, target)?;
        self.check_ancestors_not_files(&norm)?;
        if self.working_tree.is_dir(&norm) {
            return Err(KelsonError::InvalidArgument(format!(
                "is_directory: cannot write symlink over directory {norm}"
            )));
        }
        // Validate multi-link chains against existing + proposed symlinks before mutating the tree
        // (catches both forward- and reverse-order chained escapes and symlink loops).
        let mut symlinks = BTreeMap::new();
        for (existing_path, entry) in &self.working_tree.files {
            if let Some(ref existing_target) = entry.symlink_target {
                symlinks.insert(existing_path.clone(), existing_target.clone());
            }
        }
        symlinks.insert(norm.clone(), target.to_string());
        validate_all_symlink_chains(&symlinks)?;

        let hash = VersionId::from_bytes(target.as_bytes());
        self.working_tree.insert(FileEntry {
            path: norm,
            blob_hash: hash,
            size: target.len() as u64,
            mode: 0o777,
            executable: false,
            symlink_target: Some(target.to_string()),
            mtime_ms: Utc::now().timestamp_millis(),
        });
        Ok(())
    }

    /// Atomically applies a batch of symlink upserts and validates all symlink chains ONCE on the
    /// combined final tree state (avoiding false loop rejections when swapping symlink targets such
    /// as `a->b, b->real` to `a->real, b->a`). Rolls back `working_tree` completely on any error.
    pub(crate) fn stage_symlinks_batch(&mut self, symlinks: &[(String, String)]) -> Result<usize> {
        if symlinks.is_empty() {
            return Ok(0);
        }
        let prev_tree = self.working_tree.clone();
        let mut applied = 0usize;
        let res = (|| -> Result<()> {
            for (path, target) in symlinks {
                let norm = normalize_rel_path(path)?;
                if self.policy.classify(&norm) == SubtreeClass::ScratchBlock {
                    self.record_scratch_ignored(&norm);
                    continue;
                }
                validate_symlink_target(&norm, target)?;
                self.check_ancestors_not_files(&norm)?;
                if self.working_tree.is_dir(&norm) {
                    return Err(KelsonError::InvalidArgument(format!(
                        "is_directory: cannot write symlink over directory {norm}"
                    )));
                }
                let hash = VersionId::from_bytes(target.as_bytes());
                self.working_tree.insert(FileEntry {
                    path: norm,
                    blob_hash: hash,
                    size: target.len() as u64,
                    mode: 0o777,
                    executable: false,
                    symlink_target: Some(target.clone()),
                    mtime_ms: Utc::now().timestamp_millis(),
                });
                applied += 1;
            }
            self.working_tree.validate_structure()?;
            Ok(())
        })();
        if let Err(err) = res {
            self.working_tree = prev_tree;
            return Err(err);
        }
        Ok(applied)
    }

    pub fn append(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let norm = normalize_rel_path(path)?;
        if self.policy.classify(&norm) == SubtreeClass::ScratchBlock {
            self.record_scratch_ignored(&norm);
            return Ok(());
        }
        self.check_ancestors_not_files(&norm)?;
        if self.working_tree.is_dir(&norm) {
            return Err(KelsonError::InvalidArgument(format!(
                "is_directory: cannot append to directory {norm}"
            )));
        }
        let (mut existing, mode) = match self.working_tree.get(&norm) {
            Some(entry) if !entry.is_symlink() => {
                (self.store.cas().get_bytes(&entry.blob_hash)?, entry.mode)
            }
            Some(_) => {
                return Err(KelsonError::InvalidArgument(format!(
                    "cannot append directly to symlink {norm}"
                )));
            }
            None => (Vec::new(), 0o644),
        };
        let new_len = existing
            .len()
            .checked_add(data.len())
            .ok_or_else(|| KelsonError::InvalidArgument("append length overflow".to_string()))?;
        if new_len > MAX_FILE_BYTES {
            return Err(KelsonError::InvalidArgument(format!(
                "file exceeds MAX_FILE_BYTES ({new_len} > {MAX_FILE_BYTES})"
            )));
        }
        existing.extend_from_slice(data);
        self.write_with_mode(&norm, &existing, mode)
    }

    pub fn truncate(&mut self, path: &str, size: usize) -> Result<()> {
        if size > MAX_FILE_BYTES {
            return Err(KelsonError::InvalidArgument(format!(
                "truncate size exceeds MAX_FILE_BYTES ({size} > {MAX_FILE_BYTES})"
            )));
        }
        let norm = normalize_rel_path(path)?;
        if self.working_tree.is_dir(&norm) {
            return Err(KelsonError::InvalidArgument(format!(
                "is_directory: cannot truncate directory {norm}"
            )));
        }
        let entry = self
            .working_tree
            .get(&norm)
            .cloned()
            .ok_or_else(|| KelsonError::NotFound(format!("file {norm}")))?;
        if entry.is_symlink() {
            return Err(KelsonError::InvalidArgument(format!(
                "cannot truncate symlink {norm}"
            )));
        }
        let mut bytes = self.store.cas().get_bytes(&entry.blob_hash)?;
        bytes.resize(size, 0);
        self.write_with_mode(&norm, &bytes, entry.mode)
    }

    pub fn mkdir(&mut self, path: &str, recursive: bool) -> Result<()> {
        let norm = normalize_dir_path(path)?;
        if norm.is_empty() {
            return Ok(());
        }
        if self.policy.classify(&norm) == SubtreeClass::ScratchBlock {
            self.record_scratch_ignored(&norm);
            return Ok(());
        }
        self.check_ancestors_not_files(&norm)?;
        if self.working_tree.has_file_or_symlink(&norm) {
            return Err(KelsonError::AlreadyExists(format!(
                "path already exists as file: {norm}"
            )));
        }
        if self.working_tree.is_dir(&norm) {
            if recursive {
                self.working_tree.dirs.insert(norm);
                return Ok(());
            }
            return Err(KelsonError::AlreadyExists(format!(
                "directory already exists: {norm}"
            )));
        }
        if !recursive {
            if let Some((parent, _)) = norm.rsplit_once('/')
                && !self.working_tree.is_dir(parent)
            {
                return Err(KelsonError::NotFound(format!(
                    "parent directory does not exist: {parent}"
                )));
            }
            self.working_tree.dirs.insert(norm);
        } else {
            self.working_tree.ensure_parent_dirs(&norm);
            self.working_tree.dirs.insert(norm);
        }
        Ok(())
    }

    pub fn edit(&mut self, path: &str, edits: &[TextEdit]) -> Result<()> {
        let norm = normalize_rel_path(path)?;
        let entry = self
            .working_tree
            .get(&norm)
            .cloned()
            .ok_or_else(|| KelsonError::NotFound(format!("staged file {norm}")))?;
        if entry.is_symlink() {
            return Err(KelsonError::InvalidArgument(format!(
                "cannot edit symlink {norm}"
            )));
        }
        let raw = self.store.cas().get_bytes(&entry.blob_hash)?;
        let mut content = String::from_utf8(raw)
            .map_err(|e| KelsonError::InvalidArgument(format!("file {norm} not utf-8: {e}")))?;
        for e in edits {
            if e.old_text.is_empty() {
                return Err(KelsonError::InvalidArgument(format!(
                    "edit old_text must not be empty in {norm}"
                )));
            }
            if !content.contains(&e.old_text) {
                return Err(KelsonError::InvalidArgument(format!(
                    "edit target not found in {norm}: {:?}",
                    e.old_text
                )));
            }
            content = content.replacen(&e.old_text, &e.new_text, 1);
        }
        self.write_with_mode(&norm, content.as_bytes(), entry.mode)
    }

    pub fn rm(&mut self, path: &str) -> Result<bool> {
        let norm = normalize_rel_path(path)?;
        Ok(self.working_tree.remove(&norm).is_some())
    }

    pub fn rm_opts(&mut self, path: &str, recursive: bool, force: bool) -> Result<bool> {
        let norm = normalize_rel_path(path)?;
        if self.working_tree.remove(&norm).is_some() {
            return Ok(true);
        }
        if self.working_tree.is_dir(&norm) {
            let prefix = format!("{norm}/");
            let has_children = self.working_tree.dir_has_children(&norm);
            if has_children && !recursive {
                return Err(KelsonError::InvalidArgument(format!(
                    "is_directory: directory not empty: {norm}"
                )));
            }
            self.working_tree.dirs.remove(&norm);
            if recursive {
                self.working_tree
                    .files
                    .retain(|k, _| !k.starts_with(&prefix));
                self.working_tree.dirs.retain(|d| !d.starts_with(&prefix));
            }
            return Ok(true);
        }
        if force {
            Ok(false)
        } else {
            Err(KelsonError::NotFound(format!("path not found: {norm}")))
        }
    }

    pub fn rmdir_if_empty(&mut self, path: &str) -> bool {
        if let Ok(norm) = normalize_rel_path(path)
            && !self.working_tree.dir_has_children(&norm)
        {
            return self.working_tree.dirs.remove(&norm);
        }
        false
    }

    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        let norm_from = normalize_rel_path(from)?;
        let norm_to = normalize_rel_path(to)?;
        if norm_from == norm_to {
            if self.working_tree.has_file_or_symlink(&norm_from)
                || self.working_tree.is_dir(&norm_from)
            {
                return Ok(());
            }
            return Err(KelsonError::NotFound(format!("staged path {norm_from}")));
        }

        // File / symlink rename: validate target & symlink chains BEFORE committing mutation.
        if self.working_tree.has_file_or_symlink(&norm_from) {
            let has_symlinks = self.working_tree.files.values().any(FileEntry::is_symlink);
            if self.policy.classify(&norm_to) == SubtreeClass::ScratchBlock {
                let prev_tree = has_symlinks.then(|| self.working_tree.clone());
                self.working_tree.remove(&norm_from);
                if let Some(prev) = prev_tree
                    && let Err(err) = self.working_tree.validate_all_symlinks()
                {
                    self.working_tree = prev;
                    return Err(err);
                }
                self.record_scratch_ignored(&norm_to);
                return Ok(());
            }
            self.check_ancestors_not_files(&norm_to)?;
            if self.working_tree.is_dir(&norm_to) {
                return Err(KelsonError::InvalidArgument(format!(
                    "is_directory: cannot rename file onto directory {norm_to}"
                )));
            }
            if let Some(target) = self
                .working_tree
                .get(&norm_from)
                .and_then(|e| e.symlink_target.as_ref())
            {
                validate_symlink_target(&norm_to, target)?;
            }
            let prev_tree = has_symlinks.then(|| self.working_tree.clone());
            let mut entry = self
                .working_tree
                .remove(&norm_from)
                .ok_or_else(|| KelsonError::NotFound(format!("staged path {norm_from}")))?;
            entry.path = norm_to;
            entry.mtime_ms = Utc::now().timestamp_millis();
            self.working_tree.insert(entry);
            if let Some(prev) = prev_tree
                && let Err(err) = self.working_tree.validate_all_symlinks()
            {
                self.working_tree = prev;
                return Err(err);
            }
            return Ok(());
        }

        // Directory rename
        if self.working_tree.is_dir(&norm_from) {
            let from_prefix = format!("{norm_from}/");
            if norm_to.starts_with(&from_prefix) {
                return Err(KelsonError::InvalidArgument(format!(
                    "cannot rename directory {norm_from} into itself ({norm_to})"
                )));
            }
            let has_symlinks = self.working_tree.files.values().any(FileEntry::is_symlink);
            if self.policy.classify(&norm_to) == SubtreeClass::ScratchBlock {
                let prev_tree = has_symlinks.then(|| self.working_tree.clone());
                self.working_tree
                    .files
                    .retain(|k, _| !k.starts_with(&from_prefix));
                self.working_tree
                    .dirs
                    .retain(|d| d != &norm_from && !d.starts_with(&from_prefix));
                if let Some(prev) = prev_tree
                    && let Err(err) = self.working_tree.validate_all_symlinks()
                {
                    self.working_tree = prev;
                    return Err(err);
                }
                self.record_scratch_ignored(&norm_to);
                return Ok(());
            }
            self.check_ancestors_not_files(&norm_to)?;
            if self.working_tree.has_file_or_symlink(&norm_to) {
                return Err(KelsonError::InvalidArgument(format!(
                    "not_directory: cannot rename directory onto file {norm_to}"
                )));
            }
            if self.working_tree.is_dir(&norm_to) && self.working_tree.dir_has_children(&norm_to) {
                return Err(KelsonError::Conflict(format!(
                    "destination directory not empty: {norm_to}"
                )));
            }

            let moved_files: Vec<(String, FileEntry)> = self
                .working_tree
                .files
                .iter()
                .filter(|(k, _)| k.starts_with(&from_prefix))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for (k, entry) in &moved_files {
                if let Some(ref target) = entry.symlink_target {
                    let rest = k.strip_prefix(&from_prefix).unwrap_or(k);
                    let new_path = format!("{norm_to}/{rest}");
                    if self.policy.classify(&new_path) != SubtreeClass::ScratchBlock {
                        validate_symlink_target(&new_path, target)?;
                    }
                }
            }
            let prev_tree = has_symlinks.then(|| self.working_tree.clone());
            for (k, _) in &moved_files {
                self.working_tree.files.remove(k);
            }

            let moved_dirs: Vec<String> = self
                .working_tree
                .dirs
                .iter()
                .filter(|d| *d == &norm_from || d.starts_with(&from_prefix))
                .cloned()
                .collect();
            for d in &moved_dirs {
                self.working_tree.dirs.remove(d);
            }

            self.working_tree.ensure_parent_dirs(&norm_to);
            self.working_tree.dirs.insert(norm_to.clone());
            for d in moved_dirs {
                if let Some(rest) = d.strip_prefix(&from_prefix) {
                    let new_dir = format!("{norm_to}/{rest}");
                    if self.policy.classify(&new_dir) == SubtreeClass::ScratchBlock {
                        self.record_scratch_ignored(&new_dir);
                    } else {
                        self.working_tree.dirs.insert(new_dir);
                    }
                }
            }
            for (k, mut entry) in moved_files {
                let rest = k.strip_prefix(&from_prefix).unwrap_or(&k);
                let new_path = format!("{norm_to}/{rest}");
                if self.policy.classify(&new_path) == SubtreeClass::ScratchBlock {
                    self.record_scratch_ignored(&new_path);
                    continue;
                }
                entry.path = new_path;
                entry.mtime_ms = Utc::now().timestamp_millis();
                self.working_tree.insert(entry);
            }
            if let Some(prev) = prev_tree
                && let Err(err) = self.working_tree.validate_all_symlinks()
            {
                self.working_tree = prev;
                return Err(err);
            }
            return Ok(());
        }

        Err(KelsonError::NotFound(format!("staged file {norm_from}")))
    }

    pub fn set_block_manifest_ref(&mut self, manifest_ref: impl Into<String>) {
        self.block_manifest_ref = Some(manifest_ref.into());
    }

    pub fn block_manifest_ref(&self) -> Option<&str> {
        self.block_manifest_ref.as_deref()
    }

    pub fn clear_block_manifest_ref(&mut self) {
        self.block_manifest_ref = None;
    }

    pub fn working_tree(&self) -> &FileTree {
        &self.working_tree
    }

    pub fn staged_changes(&self) -> Vec<StagedChange> {
        let mut paths = BTreeSet::new();
        paths.extend(self.base_tree.files.keys().cloned());
        paths.extend(self.working_tree.files.keys().cloned());
        let mut out = Vec::new();
        for p in paths {
            match (self.base_tree.get(&p), self.working_tree.get(&p)) {
                (None, Some(_)) => out.push(StagedChange {
                    path: p,
                    kind: "added".to_string(),
                }),
                (Some(_), None) => out.push(StagedChange {
                    path: p,
                    kind: "deleted".to_string(),
                }),
                (Some(a), Some(b))
                    if a.blob_hash != b.blob_hash
                        || a.mode != b.mode
                        || a.symlink_target != b.symlink_target =>
                {
                    out.push(StagedChange {
                        path: p,
                        kind: "modified".to_string(),
                    })
                }
                _ => {}
            }
        }
        let mut dir_paths = BTreeSet::new();
        dir_paths.extend(self.base_tree.dirs.iter().cloned());
        dir_paths.extend(self.working_tree.dirs.iter().cloned());
        for d in dir_paths {
            match (
                self.base_tree.dirs.contains(&d),
                self.working_tree.dirs.contains(&d),
            ) {
                (false, true) => out.push(StagedChange {
                    path: format!("{d}/"),
                    kind: "added".to_string(),
                }),
                (true, false) => out.push(StagedChange {
                    path: format!("{d}/"),
                    kind: "deleted".to_string(),
                }),
                _ => {}
            }
        }
        out
    }

    pub fn staged_diff(&self) -> Result<String> {
        self.store.diff_trees(&self.base_tree, &self.working_tree)
    }

    pub fn commit(self, message: impl Into<String>) -> Result<Commit> {
        let (commit, _) = self.commit_with_generation(message)?;
        Ok(commit)
    }

    pub fn commit_with_generation(self, message: impl Into<String>) -> Result<(Commit, u64)> {
        let msg = message.into();
        self.store.commit_tree_with_generation(CommitTreeParams {
            ws: &self.workspace_id,
            branch: &self.branch,
            parent: &self.base_commit,
            expected_etag: &self.expected_etag,
            expected_generation: self.base_generation,
            expected_fence_token: self.base_fence_token,
            tree: &self.working_tree,
            block_manifest_ref: self.block_manifest_ref,
            message: &msg,
            provenance: self.provenance,
        })
    }

    pub fn policy(&self) -> &SubtreePolicy {
        &self.policy
    }

    pub fn discard(self) {
        // Explicit no-op: staged blobs remain unreferenced for GC, branch head untouched.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kelson_core::InMemoryObjectStore;

    #[test]
    fn block_manifest_ref_persists_across_commit_fork_merge_and_clear() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        assert_eq!(init.block_manifest_ref, None);

        // Set block_manifest_ref on a feature branch commit, then merge into main.
        let feat = BranchName::new("feat");
        ws_store.fork_branch(&ws, &init.id, &feat).unwrap();

        let mut tx_feat = ws_store.begin(&ws, &feat, Provenance::system()).unwrap();
        tx_feat.write("app.rs", b"fn main() {}\n", false).unwrap();
        tx_feat.set_block_manifest_ref("scratch-abc@ver1");
        assert_eq!(tx_feat.block_manifest_ref(), Some("scratch-abc@ver1"));
        let c_feat = tx_feat.commit("feat with scratch").unwrap();
        assert_eq!(
            c_feat.block_manifest_ref.as_deref(),
            Some("scratch-abc@ver1")
        );

        let (merged, outcome) = ws_store
            .merge_branches_auto(&ws, None, &main, &feat, Provenance::system())
            .unwrap();
        assert!(outcome.is_clean());
        assert_eq!(
            merged.block_manifest_ref.as_deref(),
            Some("scratch-abc@ver1")
        );

        // Subsequent commit on main inherits block_manifest_ref automatically.
        let mut tx_next = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        assert_eq!(tx_next.block_manifest_ref(), Some("scratch-abc@ver1"));
        tx_next.write("readme.md", b"hi\n", false).unwrap();
        let c_next = tx_next.commit("edit readme").unwrap();
        assert_eq!(
            c_next.block_manifest_ref.as_deref(),
            Some("scratch-abc@ver1")
        );

        // Workspace fork inherits block_manifest_ref in O(1).
        let (forked_ws, forked_commit) = ws_store.fork_workspace(&ws, &c_next.id, None).unwrap();
        assert_eq!(
            forked_commit.block_manifest_ref.as_deref(),
            Some("scratch-abc@ver1")
        );

        // Clearing block_manifest_ref removes it on commit without affecting parent workspace.
        let mut tx_clear = ws_store
            .begin(&forked_ws, &main, Provenance::system())
            .unwrap();
        tx_clear.clear_block_manifest_ref();
        assert_eq!(tx_clear.block_manifest_ref(), None);
        let c_cleared = tx_clear.commit("clear scratch").unwrap();
        assert_eq!(c_cleared.block_manifest_ref, None);
        assert_eq!(
            ws_store
                .load_commit(&ws, &c_next.id)
                .unwrap()
                .block_manifest_ref
                .as_deref(),
            Some("scratch-abc@ver1")
        );
    }

    #[test]
    fn fanout_branches_creates_n_o1_branches_and_validates_bounds_and_collisions() {
        let obj = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj.clone());
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("src/lib.rs", b"pub fn hi() -> u32 { 1 }\n", false)
            .unwrap();
        let c1 = tx.commit("seed").unwrap();

        // Validation: count must be in 1..=64 and prefix must be valid.
        assert!(matches!(
            ws_store.fanout_branches(&ws, &main, 0, "exp", None, Actor::Harness),
            Err(KelsonError::InvalidArgument(_))
        ));
        assert!(matches!(
            ws_store.fanout_branches(&ws, &main, 65, "exp", None, Actor::Harness),
            Err(KelsonError::InvalidArgument(_))
        ));
        assert!(matches!(
            ws_store.fanout_branches(&ws, &main, 2, "../bad", None, Actor::Harness),
            Err(KelsonError::InvalidArgument(_))
        ));
        assert!(matches!(
            ws_store.fanout_branches(&ws, &main, 2, "", None, Actor::Harness),
            Err(KelsonError::InvalidArgument(_))
        ));

        // Fan out 4 branches from main in O(1): only branch head objects written, zero blob copies.
        obj.reset_stats();
        let created = ws_store
            .fanout_branches(&ws, &main, 4, "agent/exp", None, Actor::Model)
            .unwrap();
        assert_eq!(created.len(), 4);
        for (idx, (branch, ver)) in created.iter().enumerate() {
            assert_eq!(branch.as_str(), format!("agent/exp-{}", idx + 1));
            assert_eq!(*ver, c1.id);
            assert_eq!(ws_store.head(&ws, branch).unwrap(), c1.id);
        }
        assert_eq!(obj.stats().puts, 4);

        // Collision on ANY branch aborts atomically without creating partial branches.
        ws_store
            .fork_branch(&ws, &c1.id, &BranchName::new("batch-2"))
            .unwrap();
        let err = ws_store
            .fanout_branches(&ws, &main, 3, "batch", None, Actor::Human)
            .unwrap_err();
        assert!(matches!(err, KelsonError::AlreadyExists(_)));
        assert!(ws_store.head(&ws, &BranchName::new("batch-1")).is_err());
        assert!(ws_store.head(&ws, &BranchName::new("batch-3")).is_err());

        // Historical `as_of` pin works cleanly.
        let hist = ws_store
            .fanout_branches(&ws, &main, 2, "hist", Some(&init.id), Actor::System)
            .unwrap();
        assert_eq!(hist[0].1, init.id);
        assert_eq!(hist[1].1, init.id);
    }

    #[test]
    fn compare_branches_reports_changes_lca_fast_forward_and_zero_write_conflict_preview() {
        let obj = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj.clone());
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("a.txt", b"line1\nline2\n", false).unwrap();
        tx.write("keep.txt", b"same\n", false).unwrap();
        tx.write("remove.txt", b"bye\n", false).unwrap();
        let base_c = tx.commit("base").unwrap();

        let feat = BranchName::new("feat");
        ws_store.fork_branch(&ws, &base_c.id, &feat).unwrap();

        let mut tx_f = ws_store.begin(&ws, &feat, Provenance::system()).unwrap();
        tx_f.write("a.txt", b"line1\nfeat-line2\n", false).unwrap();
        tx_f.write("added.txt", b"hello\n", false).unwrap();
        tx_f.rm("remove.txt").unwrap();
        let feat_c = tx_f.commit("feat edits").unwrap();

        // Fast-forward case: main has not moved since feat branched off.
        obj.reset_stats();
        let cmp_ff = ws_store.compare_branches(&ws, &main, &feat).unwrap();
        assert_eq!(cmp_ff.base_branch, "main");
        assert_eq!(cmp_ff.head_branch, "feat");
        assert_eq!(cmp_ff.base_version_id, base_c.id);
        assert_eq!(cmp_ff.head_version_id, feat_c.id);
        assert_eq!(cmp_ff.lca_version_id, Some(base_c.id.clone()));
        assert_eq!(cmp_ff.added, vec!["added.txt"]);
        assert_eq!(cmp_ff.modified, vec!["a.txt"]);
        assert_eq!(cmp_ff.deleted, vec!["remove.txt"]);
        assert_eq!(cmp_ff.total_changed_files(), 3);
        assert!(cmp_ff.can_fast_forward());
        assert!(!cmp_ff.has_conflicts_preview);
        assert!(cmp_ff.unified_diff.contains("diff --git a/a.txt b/a.txt"));
        assert!(cmp_ff.unified_diff.contains("+feat-line2"));
        assert_eq!(obj.stats().puts, 0);

        // Diverged conflicting case: main modifies same line of a.txt -> conflict preview true, 0 PUTs!
        let mut tx_m = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx_m.write("a.txt", b"line1\nmain-line2\n", false).unwrap();
        let main_c2 = tx_m.commit("main edit").unwrap();

        obj.reset_stats();
        let cmp_conflict = ws_store.compare_branches(&ws, &main, &feat).unwrap();
        assert_eq!(cmp_conflict.base_version_id, main_c2.id);
        assert_eq!(cmp_conflict.lca_version_id, Some(base_c.id));
        assert!(!cmp_conflict.can_fast_forward());
        assert!(cmp_conflict.has_conflicts_preview);
        assert_eq!(
            obj.stats().puts,
            0,
            "compare_branches must never mutate CAS during conflict preview"
        );
    }

    #[test]
    fn per_workspace_subtree_policy_persists_validates_and_applies_to_tx_and_fork() {
        let obj = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        // Default fallback when ws/{ws}/policy.json is absent.
        let (default_policy, is_default) = ws_store.get_subtree_policy_with_status(&ws).unwrap();
        assert!(is_default);
        assert_eq!(
            default_policy.classify("node_modules/pkg/index.js"),
            SubtreeClass::ScratchBlock
        );
        assert_eq!(
            default_policy.classify(".next/cache/a.json"),
            SubtreeClass::State
        );
        assert_eq!(
            extract_scratch_prefixes(&default_policy),
            vec!["node_modules", ".venv", "target", ".cache", "__pycache__"]
        );

        // Invalid prefixes / policies are rejected.
        assert!(subtree_policy_from_prefixes(&[]).is_err());
        assert!(subtree_policy_from_prefixes(&["../escape".to_string()]).is_err());
        assert!(subtree_policy_from_prefixes(&["/abs/path".to_string()]).is_err());
        assert!(subtree_policy_from_prefixes(&["a/../b".to_string()]).is_err());
        assert!(
            ws_store
                .set_subtree_policy(&ws, &SubtreePolicy::from_patterns(vec![]).unwrap())
                .is_err()
        );
        assert!(
            ws_store
                .set_subtree_policy(
                    &ws,
                    &SubtreePolicy::from_patterns(vec!["foo/../bar".to_string()]).unwrap(),
                )
                .is_err()
        );

        // Persist custom per-workspace policy (`dist/`, `.next/`, `apps/web/out/`).
        let custom = subtree_policy_from_prefixes(&[
            "dist/".to_string(),
            ".next".to_string(),
            "apps/web/out".to_string(),
        ])
        .unwrap();
        ws_store.set_subtree_policy(&ws, &custom).unwrap();

        let (loaded, is_default_after) = ws_store.get_subtree_policy_with_status(&ws).unwrap();
        assert!(!is_default_after);
        assert_eq!(
            extract_scratch_prefixes(&loaded),
            vec!["dist", ".next", "apps/web/out"]
        );
        assert_eq!(
            loaded.classify("packages/ui/dist/bundle.js"),
            SubtreeClass::ScratchBlock
        );
        assert_eq!(loaded.classify(".next/trace"), SubtreeClass::ScratchBlock);
        assert_eq!(
            loaded.classify("apps/web/out/index.html"),
            SubtreeClass::ScratchBlock
        );
        assert_eq!(
            loaded.classify("node_modules/keep/index.js"),
            SubtreeClass::State
        );

        // WorkspaceTx honors per-workspace policy automatically.
        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("src/app.ts", b"ok\n", false).unwrap();
        tx.write(".next/build-manifest.json", b"{}", false).unwrap();
        tx.write("node_modules/keep/index.js", b"tracked\n", false)
            .unwrap();
        let c1 = tx.commit("custom policy tx").unwrap();
        let t1 = ws_store.load_tree(&c1.tree_hash).unwrap();
        assert!(t1.get("src/app.ts").is_some());
        assert!(t1.get(".next/build-manifest.json").is_none());
        assert!(t1.get("node_modules/keep/index.js").is_some());

        // Forked workspace inherits custom SubtreePolicy.
        let (forked_ws, _) = ws_store.fork_workspace(&ws, &c1.id, None).unwrap();
        let (fork_policy, fork_is_default) =
            ws_store.get_subtree_policy_with_status(&forked_ws).unwrap();
        assert!(!fork_is_default);
        assert_eq!(
            extract_scratch_prefixes(&fork_policy),
            vec!["dist", ".next", "apps/web/out"]
        );

        // Deleting workspace removes ws/{ws}/policy.json too.
        ws_store.delete_workspace(&forked_ws).unwrap();
        let (_, deleted_is_default) = ws_store.get_subtree_policy_with_status(&forked_ws).unwrap();
        assert!(deleted_is_default);
    }

    #[test]
    fn validate_scratch_prefix_rejects_glob_metacharacters() {
        for bad in ["*", "**", "src/*", "build?", "dir[0]", "{dist,out}", "a/b*"] {
            let err = validate_scratch_prefix(bad).unwrap_err();
            let msg = err.to_string();
            assert!(
                matches!(err, KelsonError::InvalidArgument(_)),
                "expected InvalidArgument for {bad:?}, got {err:?}"
            );
            assert!(
                msg.contains("plain directory/file prefixes") && msg.contains("glob"),
                "expected descriptive glob rejection error for {bad:?}, got: {msg}"
            );
            assert!(
                subtree_policy_from_prefixes(&[bad.to_string()]).is_err(),
                "subtree_policy_from_prefixes should reject {bad:?}"
            );
        }
        // Valid plain prefixes still succeed.
        assert_eq!(validate_scratch_prefix("./dist/").unwrap(), "dist");
        assert_eq!(
            validate_scratch_prefix("apps/web/.next/").unwrap(),
            "apps/web/.next"
        );
    }

    #[test]
    fn directory_rename_drops_nested_scratch_prefixes_and_records_ignored() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let custom = subtree_policy_from_prefixes(&["apps/web/dist".to_string()]).unwrap();
        ws_store.set_subtree_policy(&ws, &custom).unwrap();

        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("staging/keep.ts", b"export const ok = true;\n", false)
            .unwrap();
        tx.write("staging/dist/bundle.js", b"compiled-scratch", false)
            .unwrap();
        tx.mkdir("staging/dist/empty_sub", true).unwrap();

        tx.rename("staging", "apps/web").unwrap();
        let c = tx.commit("rename staging into apps/web").unwrap();
        let tree = ws_store.load_tree(&c.tree_hash).unwrap();

        assert!(tree.get("apps/web/keep.ts").is_some());
        assert!(
            tree.get("apps/web/dist/bundle.js").is_none(),
            "nested scratch file must not enter FileTree via parent dir rename"
        );
        assert!(
            !tree.dirs.contains("apps/web/dist"),
            "nested scratch dir must not enter FileTree via parent dir rename"
        );
        assert!(
            !tree.dirs.contains("apps/web/dist/empty_sub"),
            "nested scratch subdir must not enter FileTree via parent dir rename"
        );
        assert!(
            tree.scratch_paths_ignored
                .iter()
                .any(|p| p == "apps/web/dist/bundle.js"),
            "ignored scratch file should be recorded: {:?}",
            tree.scratch_paths_ignored
        );
    }

    #[test]
    fn gc_sweep_default_grace_preserves_fresh_unreferenced_objects_and_zero_grace_reclaims() {
        let obj = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj.clone());
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        // Simulate an in-flight/abandoned write whose CAS blob is freshly written (< 5m old).
        let mut tx_discard = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx_discard
            .write("inflight.txt", b"fresh-uncommitted-payload", false)
            .unwrap();
        tx_discard.discard();
        assert_eq!(obj.list_prefix("p/").unwrap().len(), 1);

        // Default gc_sweep (300s grace) MUST preserve the freshly written unreferenced blob.
        let report_grace = ws_store.gc_sweep().unwrap();
        assert_eq!(report_grace.blobs_deleted, 0);
        assert_eq!(report_grace.trees_deleted, 0);
        assert_eq!(obj.list_prefix("p/").unwrap().len(), 1);

        // Explicit zero-grace sweep reclaims it immediately.
        let report_zero = ws_store.gc_sweep_with_grace(Duration::ZERO).unwrap();
        assert_eq!(report_zero.blobs_deleted, 1);
        assert!(report_zero.bytes_reclaimed > 0);
        assert_eq!(obj.list_prefix("p/").unwrap().len(), 0);
    }

    #[test]
    fn find_lca_linear_and_diamond_history_is_exact_and_fast() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        // Build a 150-commit linear history on main.
        let mut mid_commit = init.id.clone();
        for i in 0..150 {
            let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
            tx.write("counter.txt", format!("{i}\n").as_bytes(), false)
                .unwrap();
            let c = tx.commit(format!("step {i}")).unwrap();
            if i == 100 {
                mid_commit = c.id;
            }
        }
        let main_head = ws_store.head(&ws, &main).unwrap();

        let feat = BranchName::new("feat");
        ws_store.fork_branch(&ws, &mid_commit, &feat).unwrap();
        let mut tx_f = ws_store.begin(&ws, &feat, Provenance::system()).unwrap();
        tx_f.write("feat.txt", b"hi\n", false).unwrap();
        let feat_head = tx_f.commit("feat commit").unwrap().id;

        assert_eq!(
            ws_store.find_lca(&ws, &main_head, &feat_head).unwrap(),
            mid_commit
        );

        // Merge feat into main, then diverge both branches again -> new LCA is feat_head!
        let (merge_c, outcome) = ws_store
            .merge_branches_auto(&ws, None, &main, &feat, Provenance::system())
            .unwrap();
        assert!(outcome.is_clean());
        let mut tx_m2 = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx_m2.write("m2.txt", b"m2\n", false).unwrap();
        let main_head2 = tx_m2.commit("main post-merge").unwrap().id;
        let mut tx_f2 = ws_store.begin(&ws, &feat, Provenance::system()).unwrap();
        tx_f2.write("f2.txt", b"f2\n", false).unwrap();
        let feat_head2 = tx_f2.commit("feat post-merge").unwrap().id;

        assert_eq!(
            ws_store.find_lca(&ws, &main_head2, &feat_head2).unwrap(),
            feat_head
        );
        assert_eq!(
            ws_store.find_lca(&ws, &main_head2, &merge_c.id).unwrap(),
            merge_c.id
        );
    }

    #[test]
    fn grep_and_diff_guard_binary_large_files_and_cap_output() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let mut tx1 = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        let long_line = format!("needle_{}\n", "x".repeat(8192));
        tx1.write("long.txt", long_line.as_bytes(), false).unwrap();
        tx1.write("bin.dat", b"\x00\x01\x02needle_in_binary\x00", false)
            .unwrap();
        let big_text = vec![b'a'; (MAX_DIFF_FILE_BYTES as usize) + 1024];
        tx1.write("huge.txt", &big_text, false).unwrap();
        let c1 = tx1.commit("seed").unwrap();

        // grep skips binary files and caps matched line length to 4 KiB.
        let matches = ws_store
            .grep(&ws, &c1.id, "needle", GrepOptions::default())
            .unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].path, "long.txt");
        assert!(
            matches[0].text.len() <= MAX_GREP_LINE_BYTES,
            "matched line exceeded 4 KiB cap: {}",
            matches[0].text.len()
        );
        assert!(matches[0].text.ends_with("..."));

        // diff_trees and diff_trees_git_patch guard binary & oversized files cleanly.
        let mut tx2 = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx2.write("bin.dat", b"\x00\xff\xfechanged", false).unwrap();
        let mut big_text2 = vec![b'b'; (MAX_DIFF_FILE_BYTES as usize) + 1024];
        big_text2[0] = b'z';
        tx2.write("huge.txt", &big_text2, false).unwrap();
        let c2 = tx2.commit("modify").unwrap();

        let d = ws_store.diff(&ws, &c1.id, &c2.id).unwrap();
        assert!(d.contains("Binary files a/bin.dat and b/bin.dat differ"));
        assert!(d.contains("diff omitted: file exceeds"));
        assert!(d.len() <= MAX_DIFF_OUTPUT_BYTES);

        let gp = ws_store.diff_git_patch(&ws, &c1.id, &c2.id).unwrap();
        assert!(gp.contains("Binary files a/bin.dat and b/bin.dat differ"));
        assert!(gp.contains("diff omitted: exceeds"));
        assert!(gp.len() <= MAX_DIFF_OUTPUT_BYTES);
    }

    #[test]
    fn rollback_branch_validates_target_enforces_cas_and_updates_head() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let mut tx1 = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx1.write("app.txt", b"v1\n", false).unwrap();
        let c1 = tx1.commit("v1").unwrap();

        let mut tx2 = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx2.write("app.txt", b"v2-broken\n", false).unwrap();
        let c2 = tx2.commit("v2").unwrap();

        // Stale expected_head fails with Conflict and leaves branch untouched.
        let err = ws_store
            .rollback_branch(&ws, &main, &c1.id, Some(&init.id))
            .unwrap_err();
        assert!(matches!(err, KelsonError::Conflict(_)));
        assert_eq!(ws_store.head(&ws, &main).unwrap(), c2.id);

        // Cross-workspace commit is rejected (NotFound in ws).
        let other = ws_store.create_workspace(None).unwrap();
        let err_other = ws_store
            .rollback_branch(&ws, &main, &other.id, None)
            .unwrap_err();
        assert!(matches!(err_other, KelsonError::NotFound(_)));

        // Invalid commit identifier is rejected.
        let err_bad = ws_store
            .rollback_branch(&ws, &main, &VersionId::new("../escape"), None)
            .unwrap_err();
        assert!(matches!(err_bad, KelsonError::InvalidArgument(_)));

        // Valid rollback with matching expected_head succeeds atomically.
        let res = ws_store
            .rollback_branch(&ws, &main, &c1.id, Some(&c2.id))
            .unwrap();
        assert_eq!(res.previous_head, c2.id);
        assert_eq!(res.new_head, c1.id);
        assert_eq!(ws_store.head(&ws, &main).unwrap(), c1.id);
        assert_eq!(ws_store.read_text(&ws, &c1.id, "app.txt").unwrap(), "v1\n");

        // Roll forward again without expected_head works too.
        let res2 = ws_store.rollback_branch(&ws, &main, &c2.id, None).unwrap();
        assert_eq!(res2.previous_head, c1.id);
        assert_eq!(res2.new_head, c2.id);
        assert_eq!(ws_store.head(&ws, &main).unwrap(), c2.id);
    }

    #[test]
    fn gc_sweep_with_grace_preserves_resurrected_aged_blob_on_cas_dedup() {
        // 1. InMemoryObjectStore regression test.
        let mem = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(mem.clone());
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        // Create an unreferenced blob (e.g. from an abandoned tx) and backdate it > grace.
        let resurrected_payload = b"aged unreferenced payload resurrected mid-tx";
        let blob_hash = ws_store.cas().put_bytes(resurrected_payload).unwrap();
        let blob_key = CasStore::key_for(&blob_hash);
        let aged_ts = Utc::now() - chrono::Duration::minutes(10);
        assert!(mem.set_created_at(&blob_key, aged_ts).unwrap());

        // Start an in-flight WorkspaceTx that writes the exact same bytes (CAS dedup hit!).
        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("revived.txt", resurrected_payload, false).unwrap();

        // Run gc_sweep_with_grace BEFORE tx commits! The resurrected blob MUST survive.
        let report = ws_store
            .gc_sweep_with_grace(DEFAULT_GC_GRACE_PERIOD)
            .unwrap();
        assert_eq!(
            report.blobs_deleted, 0,
            "resurrected blob must not be swept by GC before tx commits"
        );

        let committed = tx.commit("commit resurrected blob").unwrap();
        assert_eq!(
            ws_store.read(&ws, &committed.id, "revived.txt").unwrap(),
            resurrected_payload
        );

        // 2. LocalFsObjectStore regression test (real filesystem mtime backdating).
        let dir = tempfile::tempdir().unwrap();
        let fs_obj = Arc::new(kelson_core::LocalFsObjectStore::open(dir.path()).unwrap());
        let fs_ws = WorkspaceStore::new(fs_obj);
        let fs_init = fs_ws.create_workspace(None).unwrap();
        let fs_blob_hash = fs_ws.cas().put_bytes(resurrected_payload).unwrap();
        let fs_blob_path = dir.path().join(CasStore::key_for(&fs_blob_hash));
        let old_mtime = std::time::SystemTime::now() - Duration::from_secs(600);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&fs_blob_path)
            .unwrap()
            .set_modified(old_mtime)
            .unwrap();

        let mut fs_tx = fs_ws
            .begin(&fs_init.workspace_id, &main, Provenance::system())
            .unwrap();
        fs_tx
            .write("revived_fs.txt", resurrected_payload, false)
            .unwrap();

        let fs_report = fs_ws.gc_sweep_with_grace(DEFAULT_GC_GRACE_PERIOD).unwrap();
        assert_eq!(
            fs_report.blobs_deleted, 0,
            "LocalFsObjectStore resurrected blob must survive GC"
        );

        let fs_commit = fs_tx.commit("commit resurrected fs blob").unwrap();
        assert_eq!(
            fs_ws
                .read(&fs_init.workspace_id, &fs_commit.id, "revived_fs.txt")
                .unwrap(),
            resurrected_payload
        );
    }

    #[test]
    fn rename_revalidates_moved_symlinks_and_chains_atomically() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("ok.txt", b"ok", false).unwrap();
        // Valid symlink at depth 1 (`sub/link -> ../ok.txt`).
        tx.write_symlink("sub/link", "../ok.txt").unwrap();
        // Valid symlink inside nested dir (`a/b/sub2/deep -> ../../ok.txt`).
        tx.write_symlink("a/b/sub2/deep", "../../ok.txt").unwrap();

        // 1. Moving `sub/link` to root `link` would escape workspace root -> MUST fail atomically.
        let err = tx.rename("sub/link", "link").unwrap_err();
        assert!(matches!(err, KelsonError::InvalidArgument(_)));
        assert!(tx.working_tree().get("sub/link").is_some());
        assert!(tx.working_tree().get("link").is_none());

        // 2. Moving directory `a/b/sub2` to root `sub2` would make `sub2/deep -> ../../ok.txt` escape!
        let err_dir = tx.rename("a/b/sub2", "sub2").unwrap_err();
        assert!(matches!(err_dir, KelsonError::InvalidArgument(_)));
        assert!(tx.working_tree().get("a/b/sub2/deep").is_some());
        assert!(tx.working_tree().get("sub2/deep").is_none());

        // 3. Chained symlink escape formed by renaming a valid symlink onto a hop target.
        tx.write_symlink("c/escape", "../d/hop/..").unwrap();
        tx.write_symlink("d/safe_hop", "..").unwrap();
        let err_chain = tx.rename("d/safe_hop", "d/hop").unwrap_err();
        assert!(matches!(err_chain, KelsonError::InvalidArgument(_)));
        assert!(tx.working_tree().get("d/safe_hop").is_some());
        assert!(tx.working_tree().get("d/hop").is_none());

        // Valid rename preserving containment still succeeds and commits cleanly.
        tx.rename("sub/link", "other/link").unwrap();
        tx.commit("valid symlink rename").unwrap();
    }

    #[test]
    fn compare_branches_flags_chained_symlink_escape_conflict_preview() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let feat = BranchName::new("feat-sym");

        let mut tx0 = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx0.write("seed.txt", b"seed\n", false).unwrap();
        let base = tx0.commit("seed").unwrap();
        ws_store.fork_branch(&ws, &base.id, &feat).unwrap();

        let mut tx_main = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx_main.write_symlink("sub/escape", "../d/hop/..").unwrap();
        tx_main.commit("add main symlink").unwrap();

        let mut tx_feat = ws_store.begin(&ws, &feat, Provenance::system()).unwrap();
        tx_feat.write_symlink("d/hop", "..").unwrap();
        tx_feat.commit("add feat symlink").unwrap();

        let cmp = ws_store.compare_branches(&ws, &main, &feat).unwrap();
        assert!(
            cmp.has_conflicts_preview,
            "compare_branches preview must flag chained symlink escape between branches"
        );
    }

    #[test]
    fn fork_workspace_does_not_overwrite_existing_victim_policy_and_validates_as_of() {
        let obj = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj);

        let src = ws_store.create_workspace(None).unwrap();
        let victim = ws_store.create_workspace(None).unwrap();

        let src_policy = subtree_policy_from_prefixes(&["attacker_scratch".to_string()]).unwrap();
        ws_store
            .set_subtree_policy(&src.workspace_id, &src_policy)
            .unwrap();

        let victim_policy = subtree_policy_from_prefixes(&["victim_precious".to_string()]).unwrap();
        ws_store
            .set_subtree_policy(&victim.workspace_id, &victim_policy)
            .unwrap();

        // Attempting to fork onto an existing workspace MUST fail with AlreadyExists AND leave
        // the victim's policy completely untouched!
        let err = ws_store
            .fork_workspace(
                &src.workspace_id,
                &src.id,
                Some(victim.workspace_id.clone()),
            )
            .unwrap_err();
        assert!(matches!(err, KelsonError::AlreadyExists(_)));
        let loaded_victim = ws_store.get_subtree_policy(&victim.workspace_id).unwrap();
        assert_eq!(
            extract_scratch_prefixes(&loaded_victim),
            vec!["victim_precious"]
        );

        // Invalid `as_of` traversal identifier is rejected with InvalidArgument.
        let bad_as_of = VersionId::new("../bad");
        assert!(matches!(
            ws_store.fork_workspace(&src.workspace_id, &bad_as_of, None),
            Err(KelsonError::InvalidArgument(_))
        ));
    }

    #[test]
    fn gc_sweep_rejects_short_non_zero_grace_and_tolerates_concurrent_branch_deletion() {
        let obj = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj.clone());
        let init = ws_store.create_workspace(None).unwrap();

        // Short non-zero grace (< 2 * CAS_DEDUP_REFRESH_AGE = 120s) MUST fail closed.
        for bad_secs in [1u64, 30, 60, 119] {
            let err = ws_store
                .gc_sweep_with_grace(Duration::from_secs(bad_secs))
                .unwrap_err();
            assert!(
                matches!(err, KelsonError::InvalidArgument(_)),
                "expected InvalidArgument for {bad_secs}s grace, got {err:?}"
            );
        }
        // 120s and Duration::ZERO remain valid.
        assert!(
            ws_store
                .gc_sweep_with_grace(Duration::from_secs(120))
                .is_ok()
        );
        assert!(ws_store.gc_sweep_with_grace(Duration::ZERO).is_ok());

        // Simulate a concurrent workspace/branch deletion occurring between `list_branches` and
        // `load_commit` using a custom HeadStore wrapper.
        struct DeleteOnSecondReadHeadStore {
            inner: ObjectStoreHeadStore,
            obj: Arc<InMemoryObjectStore>,
            doomed_ws: WorkspaceId,
            doomed_commit: VersionId,
            deleted_once: std::sync::atomic::AtomicBool,
        }
        impl HeadStore for DeleteOnSecondReadHeadStore {
            fn backend_name(&self) -> &'static str {
                "racing-mock"
            }
            fn get_branch(
                &self,
                ws: &WorkspaceId,
                branch: &BranchName,
            ) -> Result<(BranchRef, String)> {
                self.inner.get_branch(ws, branch)
            }
            fn branch_exists(&self, ws: &WorkspaceId, branch: &BranchName) -> Result<bool> {
                self.inner.branch_exists(ws, branch)
            }
            fn list_branches(&self, ws: &WorkspaceId) -> Result<Vec<BranchRef>> {
                let list = self.inner.list_branches(ws)?;
                if *ws == self.doomed_ws
                    && !self
                        .deleted_once
                        .swap(true, std::sync::atomic::Ordering::SeqCst)
                {
                    // Concurrently delete the workspace & its commit right after `list_branches`!
                    let _ = self.inner.delete_workspace(ws);
                    let _ = self
                        .obj
                        .delete(&format!("ws/{ws}/commits/{}", self.doomed_commit));
                }
                Ok(list)
            }
            fn list_workspaces(&self) -> Result<Vec<WorkspaceId>> {
                self.inner.list_workspaces()
            }
            fn delete_branch(&self, ws: &WorkspaceId, branch: &BranchName) -> Result<bool> {
                self.inner.delete_branch(ws, branch)
            }
            fn delete_workspace(&self, ws: &WorkspaceId) -> Result<usize> {
                self.inner.delete_workspace(ws)
            }
            fn create_branch(&self, bref: &BranchRef) -> Result<String> {
                self.inner.create_branch(bref)
            }
            fn cas_branch(&self, expected: &str, new_ref: &BranchRef) -> Result<String> {
                self.inner.cas_branch(expected, new_ref)
            }
        }

        let doomed = ws_store.create_workspace(None).unwrap();
        let racing_hs = Arc::new(DeleteOnSecondReadHeadStore {
            inner: ObjectStoreHeadStore::new(obj.clone()),
            obj: obj.clone(),
            doomed_ws: doomed.workspace_id,
            doomed_commit: doomed.id,
            deleted_once: std::sync::atomic::AtomicBool::new(false),
        });
        let racing_store = WorkspaceStore::with_head_store(obj, racing_hs);
        let rep = racing_store.gc_sweep_with_grace(Duration::ZERO).unwrap();
        assert_eq!(rep.commits_kept, 1);
        assert!(
            racing_store
                .load_commit(&init.workspace_id, &init.id)
                .is_ok()
        );
    }

    #[test]
    fn list_grep_zero_limit_non_ascii_blob_hash_patch_and_put_tree_structure() {
        let obj = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = &init.workspace_id;
        let main = BranchName::main_branch();

        let mut tx = ws_store.begin(ws, &main, Provenance::system()).unwrap();
        tx.write("a/b/c.txt", b"needle line\n", false).unwrap();
        let c1 = tx.commit("seed").unwrap();

        // list validates dir path and normalizes "." and "a//b".
        assert!(matches!(
            ws_store.list(ws, &c1.id, "../escape", false),
            Err(KelsonError::InvalidArgument(_))
        ));
        assert_eq!(ws_store.list(ws, &c1.id, ".", false).unwrap(), vec!["a/"]);
        assert_eq!(
            ws_store.list(ws, &c1.id, "a//b", false).unwrap(),
            vec!["a/b/c.txt"]
        );

        // grep with max_matches == Some(0) returns empty Vec immediately.
        let zero = ws_store
            .grep(
                ws,
                &c1.id,
                "needle",
                GrepOptions {
                    max_matches: Some(0),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(zero.is_empty());

        // diff_trees_git_patch handles non-ASCII blob_hash without panicking on byte slice 12.
        let mut t1 = FileTree::new();
        t1.files.insert(
            "sym".to_string(),
            FileEntry {
                path: "sym".to_string(),
                blob_hash: VersionId::new("€€€€€€€€€€"),
                size: 1,
                mode: 0o777,
                executable: false,
                symlink_target: Some("a".to_string()),
                mtime_ms: 0,
            },
        );
        let t2 = FileTree::new();
        let patch = ws_store.diff_trees_git_patch(&t1, &t2).unwrap();
        assert!(patch.contains("diff --git a/sym b/sym"));

        // put_tree rejects non-canonical keys and file/symlink ancestors.
        let mut bad_tree = FileTree::new();
        bad_tree.files.insert(
            "a/".to_string(),
            FileEntry {
                path: "a/".to_string(),
                blob_hash: VersionId::from_bytes(b"x"),
                size: 1,
                mode: 0o777,
                executable: false,
                symlink_target: Some("/etc".to_string()),
                mtime_ms: 0,
            },
        );
        assert!(matches!(
            ws_store.put_tree(&bad_tree),
            Err(KelsonError::InvalidArgument(_))
        ));

        // Identifier validation on read/fork helpers rejects traversal identifiers.
        let bad_ws = WorkspaceId::new("../evil");
        assert!(matches!(
            ws_store.load_commit(&bad_ws, &c1.id),
            Err(KelsonError::InvalidArgument(_))
        ));
        assert!(matches!(
            ws_store.get_branch(&bad_ws, &main),
            Err(KelsonError::InvalidArgument(_))
        ));
    }

    #[test]
    fn workspace_read_enforces_trailing_slash_and_dot_on_files_and_symlinks() {
        let obj = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("regular.txt", b"secret-bytes", false).unwrap();
        tx.write_symlink("sym_to_file", "regular.txt").unwrap();
        tx.write_symlink("sym_to_file_slash", "regular.txt/")
            .unwrap();
        tx.mkdir("adir", false).unwrap();
        tx.write("adir/nested.txt", b"nested", false).unwrap();
        tx.write_symlink("sym_to_dir", "adir").unwrap();
        let c1 = tx.commit("seed").unwrap();

        assert_eq!(
            ws_store.read(&ws, &c1.id, "regular.txt").unwrap(),
            b"secret-bytes"
        );
        assert_eq!(
            ws_store.read(&ws, &c1.id, "sym_to_file").unwrap(),
            b"secret-bytes"
        );
        assert_eq!(
            ws_store.read(&ws, &c1.id, "sym_to_dir/nested.txt").unwrap(),
            b"nested"
        );

        for bad in [
            "regular.txt/",
            "regular.txt/.",
            "regular.txt/./",
            "sym_to_file/",
            "sym_to_file/.",
            "sym_to_file_slash",
        ] {
            let err = ws_store.read(&ws, &c1.id, bad).unwrap_err();
            assert!(
                matches!(err, KelsonError::InvalidArgument(ref m) if m.contains("not_directory")),
                "read({bad:?}) must fail with not_directory, got {err:?}"
            );
        }
    }

    #[test]
    fn fork_workspace_same_tick_collision_does_not_delete_winners_commit() {
        let obj = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj);
        let init = ws_store.create_workspace(None).unwrap();
        let src_ws = init.workspace_id;
        let main = BranchName::main_branch();

        let mut tx = ws_store
            .begin(&src_ws, &main, Provenance::system())
            .unwrap();
        tx.write("hello.txt", b"hello", false).unwrap();
        let c1 = tx.commit("seed").unwrap();
        let src_commit = ws_store.load_commit(&src_ws, &c1.id).unwrap();

        let dst_ws = WorkspaceId::new("ws_same_tick_dst");
        let fixed_now = Utc::now();

        // Winner forks at `fixed_now`.
        let (won_ws, won_commit) = ws_store
            .fork_workspace_with_timestamp(
                &src_ws,
                &c1.id,
                dst_ws.clone(),
                src_commit.clone(),
                None,
                fixed_now,
            )
            .unwrap();
        assert_eq!(won_ws, dst_ws);

        // Simulated concurrent loser enters with the EXACT same `fixed_now` tick!
        // `put_if_absent` must bump `now += 1ns`, write to a distinct commit key, fail
        // `create_branch` with AlreadyExists, and delete ONLY its own loser commit key.
        let lose_err = ws_store
            .fork_workspace_with_timestamp(
                &src_ws,
                &c1.id,
                dst_ws.clone(),
                src_commit,
                None,
                fixed_now,
            )
            .unwrap_err();
        assert!(
            matches!(lose_err, KelsonError::AlreadyExists(_)),
            "expected AlreadyExists for losing fork, got {lose_err:?}"
        );

        // Winner's commit and readable workspace state MUST remain intact!
        let loaded = ws_store.load_commit(&dst_ws, &won_commit.id).unwrap();
        assert_eq!(loaded.id, won_commit.id);
        assert_eq!(
            ws_store.read(&dst_ws, &won_commit.id, "hello.txt").unwrap(),
            b"hello"
        );
    }

    #[test]
    fn workspace_stat_enforces_trailing_slash_dot_and_symlink_resolution() {
        let obj = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("regular.txt", b"secret-bytes", false).unwrap();
        tx.write_symlink("sym_to_file", "regular.txt").unwrap();
        tx.write_symlink("sym_to_file_slash", "regular.txt/")
            .unwrap();
        tx.mkdir("adir", false).unwrap();
        tx.write("adir/nested.txt", b"nested", false).unwrap();
        tx.write_symlink("adir/inner_link", "nested.txt").unwrap();
        tx.write_symlink("sym_to_dir", "adir").unwrap();
        let c1 = tx.commit("seed").unwrap();

        // Regular file and lstat (non-following final) symlink lookups succeed.
        let reg = ws_store.stat(&ws, &c1.id, "regular.txt").unwrap();
        assert_eq!(reg.path, "regular.txt");
        assert!(!reg.is_symlink());

        let sym_file = ws_store.stat(&ws, &c1.id, "sym_to_file").unwrap();
        assert_eq!(sym_file.path, "sym_to_file");
        assert_eq!(sym_file.symlink_target.as_deref(), Some("regular.txt"));

        let sym_dir = ws_store.stat(&ws, &c1.id, "sym_to_dir").unwrap();
        assert_eq!(sym_dir.path, "sym_to_dir");
        assert_eq!(sym_dir.symlink_target.as_deref(), Some("adir"));

        // Final symlink with trailing `/` target is NOT followed by lstat when queried bare.
        let sym_slash = ws_store.stat(&ws, &c1.id, "sym_to_file_slash").unwrap();
        assert_eq!(sym_slash.symlink_target.as_deref(), Some("regular.txt/"));

        // Intermediate directory symlinks ARE followed, while final symlinks stay unfollowed.
        let via_sym = ws_store.stat(&ws, &c1.id, "sym_to_dir/nested.txt").unwrap();
        assert_eq!(via_sym.path, "adir/nested.txt");
        assert!(!via_sym.is_symlink());
        let via_sym_link = ws_store.stat(&ws, &c1.id, "sym_to_dir/inner_link").unwrap();
        assert_eq!(via_sym_link.path, "adir/inner_link");
        assert_eq!(via_sym_link.symlink_target.as_deref(), Some("nested.txt"));

        // Directories (including directory symlinks followed via trailing `/` or `/.`) return NotFound.
        for dir_path in [
            "adir",
            "adir/",
            "sym_to_dir/",
            "sym_to_dir/.",
            "missing.txt",
        ] {
            assert!(
                matches!(
                    ws_store.stat(&ws, &c1.id, dir_path),
                    Err(KelsonError::NotFound(_))
                ),
                "stat({dir_path:?}) must return NotFound"
            );
        }

        // Trailing `/` or `/.` (or child traversal) through a regular file or file symlink fails with not_directory.
        for bad in [
            "regular.txt/",
            "regular.txt/.",
            "regular.txt/./",
            "regular.txt/child",
            "sym_to_file/",
            "sym_to_file/.",
            "sym_to_file_slash/",
            "sym_to_file_slash/.",
        ] {
            let err = ws_store.stat(&ws, &c1.id, bad).unwrap_err();
            assert!(
                matches!(err, KelsonError::InvalidArgument(ref m) if m.contains("not_directory")),
                "stat({bad:?}) must fail with not_directory, got {err:?}"
            );
        }
    }
}
