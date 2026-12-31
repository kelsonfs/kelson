use kelson_core::{KelsonError, Result, VersionId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

fn check_path_chars(path: &str) -> Result<()> {
    if path
        .chars()
        .any(|c| c == '\0' || c == '\\' || c.is_control())
    {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid path character rejected: {path:?}"
        )));
    }
    Ok(())
}

/// Normalizes a workspace-relative path using POSIX forward slashes and rejects traversal.
pub fn normalize_rel_path(path: &str) -> Result<String> {
    check_path_chars(path)?;
    let trimmed = path.trim().trim_start_matches("./").trim_start_matches('/');
    if trimmed.is_empty() {
        return Err(KelsonError::InvalidArgument(
            "path must not be empty".to_string(),
        ));
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(KelsonError::InvalidArgument(format!(
                "path traversal rejected: {path}"
            )));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid path: {path}"
        )));
    }
    Ok(parts.join("/"))
}

/// Normalizes a path allowing root (`""`, `"."`, `"/"`) to return `""`.
pub fn normalize_dir_path(path: &str) -> Result<String> {
    check_path_chars(path)?;
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == "/" {
        return Ok(String::new());
    }
    let stripped = trimmed.trim_start_matches("./").trim_start_matches('/');
    if stripped.is_empty() || stripped == "." {
        return Ok(String::new());
    }
    let mut parts = Vec::new();
    for seg in stripped.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(KelsonError::InvalidArgument(format!(
                "path traversal rejected: {path}"
            )));
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

/// Returns `true` when `raw` carries a trailing `/` or `/.` on a non-root path, which in POSIX
/// requires the resolved target to be a directory (and forces following a trailing symlink).
pub(crate) fn path_requires_dir(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" || trimmed == "." {
        return false;
    }
    trimmed.ends_with('/') || trimmed.ends_with("/.")
}

/// Normalizes a non-root relative path while preserving trailing `/` or `/.` directory semantics
/// in the returned `(canonical_norm, resolve_input)` pair.
pub(crate) fn normalize_rel_path_for_resolve(path: &str) -> Result<(String, String)> {
    let norm = normalize_rel_path(path)?;
    let resolve_input = if path_requires_dir(path) {
        format!("{norm}/.")
    } else {
        norm.clone()
    };
    Ok((norm, resolve_input))
}

/// Normalizes a directory-or-root path while preserving trailing `/` or `/.` directory semantics
/// on non-root paths in the returned `(canonical_norm, resolve_input)` pair.
pub(crate) fn normalize_dir_path_for_resolve(path: &str) -> Result<(String, String)> {
    let norm = normalize_dir_path(path)?;
    let resolve_input = if !norm.is_empty() && path_requires_dir(path) {
        format!("{norm}/.")
    } else {
        norm.clone()
    };
    Ok((norm, resolve_input))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResolvedKind {
    File,
    Directory,
    Symlink,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEntry {
    pub path: String,
    pub kind: ResolvedKind,
    pub entry: Option<FileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsResolveError {
    NotFound(String),
    NotDirectory(String),
    IsDirectory(String),
    Invalid(String),
}

impl std::fmt::Display for FsResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::NotDirectory(m) => write!(f, "not a directory: {m}"),
            Self::IsDirectory(m) => write!(f, "is a directory: {m}"),
            Self::Invalid(m) => write!(f, "invalid path: {m}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub blob_hash: VersionId,
    pub size: u64,
    pub mode: u32,
    pub executable: bool,
    #[serde(default)]
    pub symlink_target: Option<String>,
    #[serde(default)]
    pub mtime_ms: i64,
}

impl FileEntry {
    pub fn is_symlink(&self) -> bool {
        self.symlink_target.is_some()
    }
}

/// Deterministic canonical file tree representing the `State` subtree of a commit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTree {
    pub files: BTreeMap<String, FileEntry>,
    /// Explicit directories (including empty directories), normalized POSIX paths without slashes.
    #[serde(default)]
    pub dirs: BTreeSet<String>,
    /// Count of regenerable `ScratchBlock` entries separated out by `SubtreePolicy`.
    pub scratch_paths_ignored: Vec<String>,
}

const MAX_SYMLINK_HOPS: usize = 40;

impl FileTree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Deterministic BLAKE3 root digest across sorted paths, hashes, modes, symlinks, and dirs.
    /// Excludes `mtime_ms` so identical content trees always hash identically.
    pub fn root_hash(&self) -> VersionId {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"kelson-file-tree-v1\0");
        let push_bytes = |h: &mut blake3::Hasher, b: &[u8]| {
            h.update(&(b.len() as u64).to_le_bytes());
            h.update(b);
        };
        hasher.update(&(self.files.len() as u64).to_le_bytes());
        for (path, entry) in &self.files {
            push_bytes(&mut hasher, path.as_bytes());
            push_bytes(&mut hasher, entry.blob_hash.as_str().as_bytes());
            hasher.update(&entry.size.to_le_bytes());
            hasher.update(&entry.mode.to_le_bytes());
            hasher.update(&[u8::from(entry.executable)]);
            match entry.symlink_target {
                Some(ref target) => {
                    hasher.update(&[1u8]);
                    push_bytes(&mut hasher, target.as_bytes());
                }
                None => {
                    hasher.update(&[0u8]);
                }
            }
        }
        hasher.update(&(self.dirs.len() as u64).to_le_bytes());
        for dir in &self.dirs {
            push_bytes(&mut hasher, dir.as_bytes());
        }
        VersionId::new(hasher.finalize().to_hex().to_string())
    }

    pub fn total_bytes(&self) -> u64 {
        self.files.values().map(|e| e.size).sum()
    }

    pub fn insert(&mut self, entry: FileEntry) {
        self.ensure_parent_dirs(&entry.path);
        self.files.insert(entry.path.clone(), entry);
    }

    pub fn remove(&mut self, path: &str) -> Option<FileEntry> {
        self.files.remove(path)
    }

    pub fn get(&self, path: &str) -> Option<&FileEntry> {
        self.files.get(path)
    }

    pub fn ensure_parent_dirs(&mut self, norm_path: &str) {
        let mut prefix = String::new();
        let parts: Vec<&str> = norm_path.split('/').collect();
        if parts.len() <= 1 {
            return;
        }
        for part in &parts[..parts.len() - 1] {
            if part.is_empty() {
                continue;
            }
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            self.dirs.insert(prefix.clone());
        }
    }

    pub fn has_file_or_symlink(&self, norm_path: &str) -> bool {
        self.files.contains_key(norm_path)
    }

    pub fn is_dir(&self, norm_path: &str) -> bool {
        if norm_path.is_empty() {
            return true;
        }
        if self.dirs.contains(norm_path) {
            return true;
        }
        let prefix = format!("{norm_path}/");
        self.files.keys().any(|k| k.starts_with(&prefix))
            || self.dirs.iter().any(|d| d.starts_with(&prefix))
    }

    pub fn dir_has_children(&self, norm_path: &str) -> bool {
        if norm_path.is_empty() {
            return !self.files.is_empty() || !self.dirs.is_empty();
        }
        let prefix = format!("{norm_path}/");
        self.files.keys().any(|k| k.starts_with(&prefix))
            || self.dirs.iter().any(|d| d.starts_with(&prefix))
    }

    /// Returns direct children of `dir_path` as `(name, full_rel_path, is_dir)` sorted by name.
    pub fn direct_children(&self, dir_path: &str) -> Vec<(String, String, bool)> {
        let prefix = if dir_path.is_empty() {
            String::new()
        } else {
            format!("{}/", dir_path.trim_end_matches('/'))
        };
        let mut children: BTreeMap<String, (String, bool)> = BTreeMap::new();
        for path in self.files.keys() {
            let rest = if prefix.is_empty() {
                path.as_str()
            } else if let Some(r) = path.strip_prefix(&prefix) {
                r
            } else {
                continue;
            };
            if rest.is_empty() {
                continue;
            }
            if let Some((first, _)) = rest.split_once('/') {
                children
                    .entry(first.to_string())
                    .or_insert_with(|| (format!("{prefix}{first}"), true));
            } else {
                children.insert(rest.to_string(), (path.clone(), false));
            }
        }
        for d in &self.dirs {
            let rest = if prefix.is_empty() {
                d.as_str()
            } else if let Some(r) = d.strip_prefix(&prefix) {
                r
            } else {
                continue;
            };
            if rest.is_empty() {
                continue;
            }
            let first = rest.split_once('/').map_or(rest, |(h, _)| h);
            children
                .entry(first.to_string())
                .or_insert_with(|| (format!("{prefix}{first}"), true));
        }
        children
            .into_iter()
            .map(|(name, (full, is_dir))| (name, full, is_dir))
            .collect()
    }

    /// Resolves a workspace-relative path, following intermediate symlinks (and optionally
    /// the final symlink). Rejects paths escaping workspace root and symlink loops.
    pub fn resolve_path(
        &self,
        raw: &str,
        follow_final: bool,
        no_follow_final: bool,
    ) -> std::result::Result<ResolvedEntry, FsResolveError> {
        check_path_chars(raw).map_err(|e| FsResolveError::Invalid(e.to_string()))?;
        let trimmed = raw.trim();
        let require_dir = trimmed.ends_with('/') && trimmed != "/";
        let mut pending: VecDeque<String> = trimmed
            .split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if pending.is_empty() {
            return Ok(ResolvedEntry {
                path: String::new(),
                kind: ResolvedKind::Directory,
                entry: None,
            });
        }

        let mut current: Vec<String> = Vec::new();
        let mut hops = 0usize;

        while let Some(seg) = pending.pop_front() {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                if current.pop().is_none() {
                    return Err(FsResolveError::Invalid(format!(
                        "path escapes workspace root: {raw}"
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

            if let Some(entry) = self.files.get(&candidate) {
                if let Some(ref target) = entry.symlink_target {
                    if is_final && no_follow_final {
                        return Err(FsResolveError::Invalid(format!(
                            "symbolic link refused by noFollow: {candidate}"
                        )));
                    }
                    if is_final && !follow_final && !require_dir {
                        return Ok(ResolvedEntry {
                            path: candidate,
                            kind: ResolvedKind::Symlink,
                            entry: Some(entry.clone()),
                        });
                    }
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Err(FsResolveError::Invalid(format!(
                            "too many levels of symbolic links: {raw}"
                        )));
                    }
                    if target.is_empty() {
                        return Err(FsResolveError::NotFound(candidate));
                    }
                    check_path_chars(target).map_err(|e| FsResolveError::Invalid(e.to_string()))?;
                    let target_requires_dir = target.ends_with('/') && target != "/";
                    let rel_target = if target == "/workspace" {
                        current.clear();
                        ""
                    } else if let Some(stripped) = target.strip_prefix("/workspace/") {
                        current.clear();
                        stripped
                    } else if target.starts_with('/') {
                        return Err(FsResolveError::Invalid(format!(
                            "symlink escapes workspace root: {target}"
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
                    continue;
                }
                if is_final {
                    if require_dir {
                        return Err(FsResolveError::NotDirectory(format!(
                            "{candidate} is not a directory"
                        )));
                    }
                    return Ok(ResolvedEntry {
                        path: candidate,
                        kind: ResolvedKind::File,
                        entry: Some(entry.clone()),
                    });
                }
                return Err(FsResolveError::NotDirectory(format!(
                    "{candidate} is not a directory"
                )));
            }

            if self.is_dir(&candidate) {
                current.push(seg);
                if is_final {
                    return Ok(ResolvedEntry {
                        path: candidate,
                        kind: ResolvedKind::Directory,
                        entry: None,
                    });
                }
            } else {
                return Err(FsResolveError::NotFound(candidate));
            }
        }

        let resolved = current.join("/");
        Ok(ResolvedEntry {
            path: resolved,
            kind: ResolvedKind::Directory,
            entry: None,
        })
    }

    /// Resolves parent directory components through existing symlinks while allowing missing
    /// intermediate or final components (for `writeFile`, `mkdir -p`, `rename`, etc.).
    /// Fails with `NotDirectory` if an existing ancestor is a regular file.
    pub fn resolve_target_allow_missing(
        &self,
        raw: &str,
    ) -> std::result::Result<String, FsResolveError> {
        check_path_chars(raw).map_err(|e| FsResolveError::Invalid(e.to_string()))?;
        let trimmed = raw.trim();
        let require_dir = trimmed.ends_with('/') && trimmed != "/";
        let mut pending: VecDeque<String> = trimmed
            .split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let mut current: Vec<String> = Vec::new();
        let mut hops = 0usize;

        while let Some(seg) = pending.pop_front() {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                if current.pop().is_none() {
                    return Err(FsResolveError::Invalid(format!(
                        "path escapes workspace root: {raw}"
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

            if let Some(entry) = self.files.get(&candidate) {
                if let Some(ref target) = entry.symlink_target {
                    if !is_final || require_dir {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(FsResolveError::Invalid(format!(
                                "too many levels of symbolic links: {raw}"
                            )));
                        }
                        if target.is_empty() {
                            return Err(FsResolveError::NotFound(candidate));
                        }
                        check_path_chars(target)
                            .map_err(|e| FsResolveError::Invalid(e.to_string()))?;
                        let target_requires_dir = target.ends_with('/') && target != "/";
                        let rel_target = if target == "/workspace" {
                            current.clear();
                            ""
                        } else if let Some(stripped) = target.strip_prefix("/workspace/") {
                            current.clear();
                            stripped
                        } else if target.starts_with('/') {
                            return Err(FsResolveError::Invalid(format!(
                                "symlink escapes workspace root: {target}"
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
                        continue;
                    }
                    // Final component is a symlink: keep path as-is unless caller follows it.
                    current.push(seg);
                    continue;
                }
                if !is_final || require_dir {
                    return Err(FsResolveError::NotDirectory(format!(
                        "{candidate} is not a directory"
                    )));
                }
            }
            current.push(seg);
        }

        Ok(current.join("/"))
    }

    pub fn list_dir(&self, prefix: &str, recursive: bool) -> Vec<String> {
        let Ok(norm_prefix) = normalize_dir_path(prefix) else {
            return Vec::new();
        };
        let dir_prefix = if norm_prefix.is_empty() {
            String::new()
        } else {
            format!("{norm_prefix}/")
        };

        let mut out = BTreeSet::new();
        for path in self.files.keys() {
            let rest = if dir_prefix.is_empty() {
                path.as_str()
            } else if let Some(r) = path.strip_prefix(&dir_prefix) {
                r
            } else {
                continue;
            };
            if recursive {
                out.insert(path.clone());
            } else if let Some((first, _)) = rest.split_once('/') {
                out.insert(format!("{dir_prefix}{first}/"));
            } else {
                out.insert(path.clone());
            }
        }
        for dir in &self.dirs {
            let rest = if dir_prefix.is_empty() {
                dir.as_str()
            } else if let Some(r) = dir.strip_prefix(&dir_prefix) {
                r
            } else {
                continue;
            };
            if rest.is_empty() {
                continue;
            }
            if recursive {
                out.insert(format!("{dir}/"));
            } else if let Some((first, _)) = rest.split_once('/') {
                out.insert(format!("{dir_prefix}{first}/"));
            } else {
                out.insert(format!("{dir}/"));
            }
        }
        out.into_iter().collect()
    }

    /// Validates that every file/directory key in the tree is canonical, matches `entry.path`,
    /// contains no file/directory or non-directory-ancestor collisions, and passes full symlink
    /// chain containment validation.
    pub fn validate_structure(&self) -> Result<()> {
        let mut seen_dirs = BTreeSet::new();
        for dir in &self.dirs {
            let norm = normalize_rel_path(dir)?;
            if norm != *dir {
                return Err(KelsonError::InvalidArgument(format!(
                    "corrupt tree: non-canonical directory key rejected: {dir:?}"
                )));
            }
            if !seen_dirs.insert(norm) {
                return Err(KelsonError::InvalidArgument(format!(
                    "corrupt tree: duplicate normalized directory path: {dir:?}"
                )));
            }
        }

        let mut seen_files = BTreeSet::new();
        for (key, entry) in &self.files {
            let norm = normalize_rel_path(key)?;
            if norm != *key {
                return Err(KelsonError::InvalidArgument(format!(
                    "corrupt tree: non-canonical file key rejected: {key:?}"
                )));
            }
            if entry.path != *key {
                return Err(KelsonError::InvalidArgument(format!(
                    "corrupt tree: entry.path {:?} does not match map key {:?}",
                    entry.path, key
                )));
            }
            if !seen_files.insert(norm) {
                return Err(KelsonError::InvalidArgument(format!(
                    "corrupt tree: duplicate normalized file path: {key:?}"
                )));
            }
            if self.dirs.contains(key) {
                return Err(KelsonError::InvalidArgument(format!(
                    "corrupt tree: path {key:?} is both directory and file/symlink"
                )));
            }
        }

        for path in self.files.keys().chain(self.dirs.iter()) {
            let mut prefix = String::new();
            let mut parts = path.split('/').peekable();
            while let Some(part) = parts.next() {
                if parts.peek().is_none() {
                    break;
                }
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(part);
                if self.files.contains_key(&prefix) {
                    return Err(KelsonError::InvalidArgument(format!(
                        "corrupt tree: path {path:?} has file/symlink ancestor {prefix:?}"
                    )));
                }
            }
        }

        self.validate_all_symlinks()
    }

    /// Validates that no symlink in the tree escapes the workspace root (directly or via
    /// multi-link chains) or forms an infinite symlink loop.
    pub fn validate_all_symlinks(&self) -> Result<()> {
        let mut symlinks = BTreeMap::new();
        for (path, entry) in &self.files {
            if let Some(ref target) = entry.symlink_target {
                let norm = normalize_rel_path(path)?;
                if norm != *path {
                    return Err(KelsonError::InvalidArgument(format!(
                        "non-canonical symlink key rejected: {path:?}"
                    )));
                }
                if entry.path != *path {
                    return Err(KelsonError::InvalidArgument(format!(
                        "symlink entry.path {:?} does not match map key {:?}",
                        entry.path, path
                    )));
                }
                symlinks.insert(path.clone(), target.clone());
            }
        }
        validate_all_symlink_chains(&symlinks)
    }
}

fn validate_canonical_symlink_keys(symlinks: &BTreeMap<String, String>) -> Result<()> {
    for k in symlinks.keys() {
        let norm = normalize_rel_path(k)?;
        if norm != *k {
            return Err(KelsonError::InvalidArgument(format!(
                "non-canonical symlink key rejected: {k:?}"
            )));
        }
    }
    Ok(())
}

fn trace_symlink_chain_in_map_canonical(
    symlinks: &BTreeMap<String, String>,
    link_path: &str,
) -> std::result::Result<(), (KelsonError, Vec<String>)> {
    let norm_link = normalize_rel_path(link_path).map_err(|e| (e, Vec::new()))?;
    if norm_link != link_path {
        return Err((
            KelsonError::InvalidArgument(format!(
                "non-canonical symlink path rejected: {link_path:?}"
            )),
            Vec::new(),
        ));
    }

    let mut pending: VecDeque<String> = link_path.split('/').map(str::to_string).collect();
    if pending.is_empty() {
        return Ok(());
    }

    let mut current: Vec<String> = Vec::new();
    let mut visited: Vec<String> = Vec::new();
    let mut hops = 0usize;

    while let Some(seg) = pending.pop_front() {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if current.pop().is_none() {
                return Err((
                    KelsonError::InvalidArgument(format!(
                        "unsafe symlink chain at {link_path}: path escapes workspace root"
                    )),
                    visited,
                ));
            }
            continue;
        }
        let candidate = if current.is_empty() {
            seg.clone()
        } else {
            format!("{}/{seg}", current.join("/"))
        };
        if let Some(target) = symlinks.get(&candidate) {
            visited.push(candidate.clone());
            hops += 1;
            if hops > MAX_SYMLINK_HOPS {
                return Err((
                    KelsonError::InvalidArgument(format!(
                        "unsafe symlink chain at {link_path}: too many levels of symbolic links"
                    )),
                    visited,
                ));
            }
            if target.is_empty() {
                return Err((
                    KelsonError::InvalidArgument(format!(
                        "unsafe symlink chain at {link_path}: empty symlink target at {candidate}"
                    )),
                    visited,
                ));
            }
            if target
                .chars()
                .any(|c| c == '\0' || c == '\\' || c.is_control())
            {
                return Err((
                    KelsonError::InvalidArgument(format!(
                        "unsafe symlink chain at {link_path}: forbidden target characters at {candidate}"
                    )),
                    visited,
                ));
            }
            if target.starts_with('/') {
                return Err((
                    KelsonError::InvalidArgument(format!(
                        "unsafe symlink chain at {link_path}: symlink {candidate} escapes workspace root ({target:?})"
                    )),
                    visited,
                ));
            }
            let parts: Vec<String> = target
                .split('/')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            for p in parts.into_iter().rev() {
                pending.push_front(p);
            }
            continue;
        }
        current.push(seg);
    }
    Ok(())
}

/// Validates a single symlink's target chain against a map of known workspace-relative
/// symlinks (`normalized_rel_path -> target`), returning the list of symlink paths traversed
/// alongside the error when a chain escapes workspace root, targets an absolute path, or loops.
pub fn trace_symlink_chain_in_map(
    symlinks: &BTreeMap<String, String>,
    link_path: &str,
) -> std::result::Result<(), (KelsonError, Vec<String>)> {
    validate_canonical_symlink_keys(symlinks).map_err(|e| (e, Vec::new()))?;
    trace_symlink_chain_in_map_canonical(symlinks, link_path)
}

/// Validates a single symlink's target chain against a map of known workspace-relative
/// symlinks (`normalized_rel_path -> target`). Rejects any chain that escapes above the
/// workspace root, targets an absolute path, or loops beyond `MAX_SYMLINK_HOPS`.
///
/// Unlike [`FileTree::resolve_path`], missing non-symlink segments are treated as virtual
/// directories rather than short-circuiting with `NotFound`, ensuring escaping chains such as
/// `a/b/up/missing/../../etc/passwd` are caught even before `missing` is created.
pub fn validate_symlink_chain_in_map(
    symlinks: &BTreeMap<String, String>,
    link_path: &str,
) -> Result<()> {
    trace_symlink_chain_in_map(symlinks, link_path).map_err(|(err, _)| err)
}

/// Validates every symlink in `symlinks` against chained workspace escapes and symlink loops.
pub fn validate_all_symlink_chains(symlinks: &BTreeMap<String, String>) -> Result<()> {
    validate_canonical_symlink_keys(symlinks)?;
    for link_path in symlinks.keys() {
        trace_symlink_chain_in_map_canonical(symlinks, link_path).map_err(|(err, _)| err)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_entry(path: &str) -> FileEntry {
        FileEntry {
            path: path.to_string(),
            blob_hash: VersionId::from_bytes(path.as_bytes()),
            size: path.len() as u64,
            mode: 0o644,
            executable: false,
            symlink_target: None,
            mtime_ms: 0,
        }
    }

    fn symlink_entry(path: &str, target: &str) -> FileEntry {
        FileEntry {
            path: path.to_string(),
            blob_hash: VersionId::from_bytes(target.as_bytes()),
            size: target.len() as u64,
            mode: 0o777,
            executable: false,
            symlink_target: Some(target.to_string()),
            mtime_ms: 0,
        }
    }

    #[test]
    fn non_canonical_symlink_keys_and_corrupt_tree_ancestors_are_rejected() {
        for bad_key in ["a/", "./a", "/a", "a//b", "a/./b", " a"] {
            let mut symlinks = BTreeMap::new();
            symlinks.insert(bad_key.to_string(), "/etc".to_string());
            assert!(
                validate_all_symlink_chains(&symlinks).is_err(),
                "non-canonical key {bad_key:?} must be rejected"
            );
            assert!(
                trace_symlink_chain_in_map(&symlinks, bad_key).is_err(),
                "trace_symlink_chain_in_map must reject {bad_key:?}"
            );

            let mut tree = FileTree::new();
            tree.files
                .insert(bad_key.to_string(), symlink_entry(bad_key, "/etc"));
            assert!(tree.validate_all_symlinks().is_err());
            assert!(tree.validate_structure().is_err());
        }

        // Mismatched entry.path != map key rejected.
        let mut mismatch = FileTree::new();
        mismatch
            .files
            .insert("a.txt".to_string(), file_entry("b.txt"));
        assert!(mismatch.validate_structure().is_err());

        // Symlink ancestor of another file rejected.
        let mut sym_anc = FileTree::new();
        sym_anc
            .files
            .insert("a".to_string(), symlink_entry("a", "sub"));
        sym_anc
            .files
            .insert("a/x.txt".to_string(), file_entry("a/x.txt"));
        assert!(sym_anc.validate_structure().is_err());

        // Regular file ancestor of another file or dir rejected.
        let mut file_anc = FileTree::new();
        file_anc.files.insert("f".to_string(), file_entry("f"));
        file_anc.dirs.insert("f/sub".to_string());
        assert!(file_anc.validate_structure().is_err());
    }

    #[test]
    fn resolve_and_list_dir_handle_dot_slash_and_forbidden_chars() {
        let mut tree = FileTree::new();
        tree.insert(file_entry("regular.txt"));
        tree.insert(file_entry("a/b/file.txt"));
        tree.insert(symlink_entry("link_file", "regular.txt"));
        tree.dirs.insert("empty_dir".to_string());

        // list_dir(".") and list_dir("a//b") normalize cleanly.
        let root_list = tree.list_dir(".", false);
        assert!(root_list.contains(&"regular.txt".to_string()));
        assert!(root_list.contains(&"a/".to_string()));
        assert_eq!(tree.list_dir("a//b", false), vec!["a/b/file.txt"]);
        assert!(tree.list_dir("../escape", false).is_empty());

        // resolve_path rejects regular_file/. as NotDirectory and rejects forbidden chars.
        assert!(matches!(
            tree.resolve_path("regular.txt/.", true, false),
            Err(FsResolveError::NotDirectory(_))
        ));
        assert!(matches!(
            tree.resolve_path("link_file/.", false, false),
            Err(FsResolveError::NotDirectory(_))
        ));
        assert!(matches!(
            tree.resolve_path("a\0b", true, false),
            Err(FsResolveError::Invalid(_))
        ));
        assert!(matches!(
            tree.resolve_path(r"a\b", true, false),
            Err(FsResolveError::Invalid(_))
        ));
        assert!(matches!(
            tree.resolve_target_allow_missing("regular.txt/."),
            Err(FsResolveError::NotDirectory(_))
        ));
        assert!(matches!(
            tree.resolve_target_allow_missing("regular.txt/"),
            Err(FsResolveError::NotDirectory(_))
        ));
        assert!(matches!(
            tree.resolve_target_allow_missing("a\x07b"),
            Err(FsResolveError::Invalid(_))
        ));

        // Valid "." on directory and root still succeeds.
        assert_eq!(
            tree.resolve_path(".", true, false).unwrap().kind,
            ResolvedKind::Directory
        );
        assert_eq!(tree.resolve_path("a/b/.", true, false).unwrap().path, "a/b");
        assert_eq!(
            tree.resolve_path("./regular.txt", true, false)
                .unwrap()
                .path,
            "regular.txt"
        );
    }
}
