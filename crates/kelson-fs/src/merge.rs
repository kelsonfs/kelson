use kelson_core::{CasStore, KelsonError, Result, VersionId};
use serde::{Deserialize, Serialize};
use similar::{DiffOp, TextDiff};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use crate::store::MAX_FILE_BYTES;
use crate::tree::{FileEntry, FileTree};

const MERGE_DIFF_DEADLINE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeConflict {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeOutcome {
    pub merged_tree: FileTree,
    pub conflicts: Vec<MergeConflict>,
}

impl MergeOutcome {
    pub fn is_clean(&self) -> bool {
        self.conflicts.is_empty()
    }
}

#[derive(Debug, Clone)]
struct EditHunk {
    base_start: usize,
    base_end: usize,
    replacement: Vec<String>,
}

fn diff_hunks(base: &[&str], target: &[&str], deadline: Instant) -> Vec<EditHunk> {
    let diff = TextDiff::configure()
        .deadline(deadline)
        .diff_slices(base, target);
    let mut hunks = Vec::new();
    for op in diff.ops() {
        match *op {
            DiffOp::Equal { .. } => {}
            DiffOp::Delete {
                old_index, old_len, ..
            } => hunks.push(EditHunk {
                base_start: old_index,
                base_end: old_index + old_len,
                replacement: Vec::new(),
            }),
            DiffOp::Insert {
                old_index,
                new_index,
                new_len,
            } => hunks.push(EditHunk {
                base_start: old_index,
                base_end: old_index,
                replacement: target[new_index..new_index + new_len]
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            }),
            DiffOp::Replace {
                old_index,
                old_len,
                new_index,
                new_len,
            } => hunks.push(EditHunk {
                base_start: old_index,
                base_end: old_index + old_len,
                replacement: target[new_index..new_index + new_len]
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            }),
        }
    }
    hunks
}

fn hunks_overlap(a: &EditHunk, b: &EditHunk) -> bool {
    if a.base_start == a.base_end && b.base_start == b.base_end {
        return a.base_start == b.base_start;
    }
    if a.base_start == a.base_end {
        return a.base_start >= b.base_start && a.base_start <= b.base_end;
    }
    if b.base_start == b.base_end {
        return b.base_start >= a.base_start && b.base_start <= a.base_end;
    }
    a.base_start < b.base_end && b.base_start < a.base_end
}

fn hunk_overlaps_span(h: &EditHunk, start: usize, end: usize) -> bool {
    if h.base_start == h.base_end {
        h.base_start >= start && h.base_start <= end
    } else {
        h.base_start < end && start < h.base_end
    }
}

fn push_str_bounded(out: &mut String, s: &str, max_bytes: usize) -> Result<()> {
    let next_len = out.len().saturating_add(s.len());
    if next_len > max_bytes {
        return Err(KelsonError::InvalidArgument(format!(
            "merged file exceeds MAX_FILE_BYTES ({next_len} > {max_bytes})"
        )));
    }
    out.push_str(s);
    Ok(())
}

fn reconstruct_region(
    base: &[&str],
    start: usize,
    end: usize,
    hunks: &[EditHunk],
    max_bytes: usize,
) -> Result<String> {
    let mut out = String::new();
    let mut cur = start;
    for h in hunks {
        for line in &base[cur..h.base_start] {
            push_str_bounded(&mut out, line, max_bytes)?;
        }
        for line in &h.replacement {
            push_str_bounded(&mut out, line, max_bytes)?;
        }
        cur = h.base_end;
    }
    for line in &base[cur..end] {
        push_str_bounded(&mut out, line, max_bytes)?;
    }
    Ok(out)
}

fn push_conflict_region(
    out: &mut String,
    ours_region: &str,
    theirs_region: &str,
    max_bytes: usize,
) -> Result<()> {
    if !out.is_empty() && !out.ends_with('\n') {
        push_str_bounded(out, "\n", max_bytes)?;
    }
    push_str_bounded(out, "<<<<<<< ours\n", max_bytes)?;
    push_str_bounded(out, ours_region, max_bytes)?;
    if !ours_region.is_empty() && !ours_region.ends_with('\n') {
        push_str_bounded(out, "\n", max_bytes)?;
    }
    push_str_bounded(out, "=======\n", max_bytes)?;
    push_str_bounded(out, theirs_region, max_bytes)?;
    if !theirs_region.is_empty() && !theirs_region.ends_with('\n') {
        push_str_bounded(out, "\n", max_bytes)?;
    }
    push_str_bounded(out, ">>>>>>> theirs\n", max_bytes)?;
    Ok(())
}

fn merge_text_lines_bounded(
    base_s: &str,
    ours_s: &str,
    theirs_s: &str,
    max_bytes: usize,
    deadline: Instant,
) -> Result<(String, bool)> {
    let base: Vec<&str> = base_s.split_inclusive('\n').collect();
    let ours: Vec<&str> = ours_s.split_inclusive('\n').collect();
    let theirs: Vec<&str> = theirs_s.split_inclusive('\n').collect();

    let oh = diff_hunks(&base, &ours, deadline);
    let th = diff_hunks(&base, &theirs, deadline);

    let mut out = String::new();
    let mut had_conflict = false;
    let mut cursor = 0usize;
    let mut i = 0usize;
    let mut j = 0usize;

    while i < oh.len() || j < th.len() {
        match (oh.get(i), th.get(j)) {
            (Some(a), Some(b)) if hunks_overlap(a, b) => {
                // Expand conflict cluster transitively across both sides so multi-hunk overlaps
                // never panic or silently drop context lines.
                let cluster_start = a.base_start.min(b.base_start);
                let mut cluster_end = a.base_end.max(b.base_end);
                let mut i_end = i + 1;
                let mut j_end = j + 1;

                loop {
                    let mut grew = false;
                    while let Some(next_o) = oh.get(i_end) {
                        if hunk_overlaps_span(next_o, cluster_start, cluster_end) {
                            cluster_end = cluster_end.max(next_o.base_end);
                            i_end += 1;
                            grew = true;
                        } else {
                            break;
                        }
                    }
                    while let Some(next_t) = th.get(j_end) {
                        if hunk_overlaps_span(next_t, cluster_start, cluster_end) {
                            cluster_end = cluster_end.max(next_t.base_end);
                            j_end += 1;
                            grew = true;
                        } else {
                            break;
                        }
                    }
                    if !grew {
                        break;
                    }
                }

                for line in &base[cursor..cluster_start] {
                    push_str_bounded(&mut out, line, max_bytes)?;
                }
                let ours_region = reconstruct_region(
                    &base,
                    cluster_start,
                    cluster_end,
                    &oh[i..i_end],
                    max_bytes,
                )?;
                let theirs_region = reconstruct_region(
                    &base,
                    cluster_start,
                    cluster_end,
                    &th[j..j_end],
                    max_bytes,
                )?;
                if ours_region == theirs_region {
                    push_str_bounded(&mut out, &ours_region, max_bytes)?;
                } else {
                    had_conflict = true;
                    push_conflict_region(&mut out, &ours_region, &theirs_region, max_bytes)?;
                }
                cursor = cluster_end;
                i = i_end;
                j = j_end;
            }
            (Some(a), Some(b)) => {
                let take_ours = (a.base_start, a.base_end) <= (b.base_start, b.base_end);
                let h = if take_ours {
                    i += 1;
                    a
                } else {
                    j += 1;
                    b
                };
                for line in &base[cursor..h.base_start] {
                    push_str_bounded(&mut out, line, max_bytes)?;
                }
                for line in &h.replacement {
                    push_str_bounded(&mut out, line, max_bytes)?;
                }
                cursor = h.base_end;
            }
            (Some(a), None) => {
                for line in &base[cursor..a.base_start] {
                    push_str_bounded(&mut out, line, max_bytes)?;
                }
                for line in &a.replacement {
                    push_str_bounded(&mut out, line, max_bytes)?;
                }
                cursor = a.base_end;
                i += 1;
            }
            (None, Some(b)) => {
                for line in &base[cursor..b.base_start] {
                    push_str_bounded(&mut out, line, max_bytes)?;
                }
                for line in &b.replacement {
                    push_str_bounded(&mut out, line, max_bytes)?;
                }
                cursor = b.base_end;
                j += 1;
            }
            (None, None) => break,
        }
    }
    for line in &base[cursor..] {
        push_str_bounded(&mut out, line, max_bytes)?;
    }
    Ok((out, had_conflict))
}

#[cfg(test)]
fn merge_text_lines(base_s: &str, ours_s: &str, theirs_s: &str) -> (String, bool) {
    merge_text_lines_bounded(
        base_s,
        ours_s,
        theirs_s,
        MAX_FILE_BYTES,
        Instant::now() + MERGE_DIFF_DEADLINE,
    )
    .expect("test merge within MAX_FILE_BYTES")
}

fn entries_equal(a: &FileEntry, b: &FileEntry) -> bool {
    a.blob_hash == b.blob_hash
        && a.mode == b.mode
        && a.executable == b.executable
        && a.symlink_target == b.symlink_target
}

fn has_file_ancestor(tree: &FileTree, path: &str) -> Option<String> {
    let mut prefix = String::new();
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() <= 1 {
        return None;
    }
    for part in &parts[..parts.len() - 1] {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(part);
        if tree.files.contains_key(&prefix) {
            return Some(prefix);
        }
    }
    None
}

/// Three-way merge between `base`, `ours` (e.g. main branch after offline edit),
/// and `theirs` (e.g. resumed compute branch). Never silently drops data:
/// conflicting text files receive standard git conflict markers, symlink/mode/directory
/// collisions are preserved cleanly and recorded in `conflicts`.
pub fn merge_three_way(
    cas: &CasStore,
    base: &FileTree,
    ours: &FileTree,
    theirs: &FileTree,
) -> Result<MergeOutcome> {
    merge_three_way_inner(cas, base, ours, theirs, true)
}

/// Read-only three-way merge conflict preview that performs zero CAS writes.
/// Reports conflicts when textual/structural conflicts exist OR when combining symlinks from
/// both sides violates chained workspace containment (matching `put_tree` enforcement).
pub fn merge_three_way_has_conflicts(
    cas: &CasStore,
    base: &FileTree,
    ours: &FileTree,
    theirs: &FileTree,
) -> Result<bool> {
    let outcome = merge_three_way_inner(cas, base, ours, theirs, false)?;
    Ok(!outcome.is_clean() || outcome.merged_tree.validate_all_symlinks().is_err())
}

fn merge_three_way_inner(
    cas: &CasStore,
    base: &FileTree,
    ours: &FileTree,
    theirs: &FileTree,
    persist_blobs: bool,
) -> Result<MergeOutcome> {
    let mut all_paths = BTreeSet::new();
    all_paths.extend(base.files.keys().cloned());
    all_paths.extend(ours.files.keys().cloned());
    all_paths.extend(theirs.files.keys().cloned());

    let mut merged = FileTree::new();
    let mut conflicts = Vec::new();
    let mut from_theirs_only: BTreeSet<String> = BTreeSet::new();
    let deadline = Instant::now() + MERGE_DIFF_DEADLINE;

    for path in all_paths {
        let b = base.get(&path);
        let o = ours.get(&path);
        let t = theirs.get(&path);

        match (b, o, t) {
            (_, Some(oe), Some(te)) if entries_equal(oe, te) => {
                merged.insert(oe.clone());
            }
            (_, None, None) => {}
            (Some(be), Some(oe), Some(te)) if entries_equal(be, te) => {
                merged.insert(oe.clone());
            }
            (Some(be), None, Some(te)) if entries_equal(be, te) => {}
            (None, Some(oe), None) => {
                merged.insert(oe.clone());
            }
            (Some(be), Some(oe), Some(te)) if entries_equal(be, oe) => {
                merged.insert(te.clone());
                from_theirs_only.insert(path);
            }
            (Some(be), Some(oe), None) if entries_equal(be, oe) => {}
            (None, None, Some(te)) => {
                merged.insert(te.clone());
                from_theirs_only.insert(path);
            }
            (_, Some(oe), None) => {
                merged.insert(oe.clone());
                conflicts.push(MergeConflict {
                    path: path.clone(),
                    reason: "modify/delete conflict".to_string(),
                });
            }
            (_, None, Some(te)) => {
                merged.insert(te.clone());
                from_theirs_only.insert(path.clone());
                conflicts.push(MergeConflict {
                    path: path.clone(),
                    reason: "modify/delete conflict".to_string(),
                });
            }
            (base_opt, Some(oe), Some(te)) => {
                // Handle symlinks explicitly without looking up symlink target hashes in CAS.
                if oe.is_symlink() || te.is_symlink() || base_opt.is_some_and(FileEntry::is_symlink)
                {
                    merged.insert(oe.clone());
                    let reason = if oe.is_symlink() && te.is_symlink() {
                        "symlink target conflict (kept ours)"
                    } else {
                        "file/symlink type conflict (kept ours)"
                    };
                    conflicts.push(MergeConflict {
                        path: path.clone(),
                        reason: reason.to_string(),
                    });
                    continue;
                }

                let merge_file_modes = |conflicts: &mut Vec<MergeConflict>| -> (u32, bool) {
                    if oe.mode == te.mode && oe.executable == te.executable {
                        return (oe.mode, oe.executable);
                    }
                    let ours_mode_unchanged = base_opt
                        .is_some_and(|be| be.mode == oe.mode && be.executable == oe.executable);
                    let theirs_mode_unchanged = base_opt
                        .is_some_and(|be| be.mode == te.mode && be.executable == te.executable);
                    if ours_mode_unchanged {
                        (te.mode, te.executable)
                    } else {
                        if !theirs_mode_unchanged {
                            conflicts.push(MergeConflict {
                                path: path.clone(),
                                reason: "file mode conflict (kept ours)".to_string(),
                            });
                        }
                        (oe.mode, oe.executable)
                    }
                };

                // Identical content on both sides (mode/executable differs).
                if oe.blob_hash == te.blob_hash {
                    let (mode, executable) = merge_file_modes(&mut conflicts);
                    let mut entry = oe.clone();
                    entry.mode = mode;
                    entry.executable = executable;
                    merged.insert(entry);
                    continue;
                }

                // Single-side content edit + other-side mode-only edit (works for binary and text
                // files cleanly without false binary conflicts or redundant CAS reads).
                if base_opt.is_some_and(|be| be.blob_hash == te.blob_hash) {
                    let (mode, executable) = merge_file_modes(&mut conflicts);
                    let mut entry = oe.clone();
                    entry.mode = mode;
                    entry.executable = executable;
                    merged.insert(entry);
                    continue;
                }
                if base_opt.is_some_and(|be| be.blob_hash == oe.blob_hash) {
                    let (mode, executable) = merge_file_modes(&mut conflicts);
                    let mut entry = te.clone();
                    entry.mode = mode;
                    entry.executable = executable;
                    merged.insert(entry);
                    continue;
                }

                let b_bytes = match base_opt {
                    Some(be) => cas.get_bytes(&be.blob_hash)?,
                    None => Vec::new(),
                };
                let o_bytes = cas.get_bytes(&oe.blob_hash)?;
                let t_bytes = cas.get_bytes(&te.blob_hash)?;

                let has_nul = b_bytes.contains(&0) || o_bytes.contains(&0) || t_bytes.contains(&0);

                if !has_nul
                    && let (Ok(bs), Ok(os), Ok(ts)) = (
                        String::from_utf8(b_bytes),
                        String::from_utf8(o_bytes),
                        String::from_utf8(t_bytes),
                    )
                {
                    let (rendered, had_conflict) =
                        merge_text_lines_bounded(&bs, &os, &ts, MAX_FILE_BYTES, deadline)?;
                    let new_bytes = rendered.into_bytes();
                    if new_bytes.len() > MAX_FILE_BYTES {
                        return Err(KelsonError::InvalidArgument(format!(
                            "merged file {path} exceeds MAX_FILE_BYTES ({} > {MAX_FILE_BYTES})",
                            new_bytes.len()
                        )));
                    }
                    let hash: VersionId = if persist_blobs {
                        cas.put_bytes(&new_bytes)?
                    } else {
                        VersionId::from_bytes(&new_bytes)
                    };
                    let (mode, executable) = merge_file_modes(&mut conflicts);
                    merged.insert(FileEntry {
                        path: path.clone(),
                        blob_hash: hash,
                        size: new_bytes.len() as u64,
                        mode,
                        executable,
                        symlink_target: None,
                        mtime_ms: oe.mtime_ms,
                    });
                    if had_conflict {
                        conflicts.push(MergeConflict {
                            path: path.clone(),
                            reason: "overlapping text edits".to_string(),
                        });
                    }
                } else {
                    merged.insert(oe.clone());
                    conflicts.push(MergeConflict {
                        path: path.clone(),
                        reason: "binary content conflict (kept ours)".to_string(),
                    });
                }
            }
        }
    }

    // Detect and resolve file/directory collisions so the merged FileTree is always valid.
    let file_paths: Vec<String> = merged.files.keys().cloned().collect();
    let mut remove_files: BTreeSet<String> = BTreeSet::new();
    let mut conflict_paths: BTreeSet<String> = BTreeSet::new();
    for path in &file_paths {
        if let Some(anc) = has_file_ancestor(&merged, path) {
            if ours.files.contains_key(&anc) || !from_theirs_only.contains(&anc) {
                remove_files.insert(path.clone());
            } else {
                remove_files.insert(anc.clone());
            }
            conflict_paths.insert(anc);
        }
    }
    for rm in remove_files {
        merged.files.remove(&rm);
    }
    for cp in &conflict_paths {
        conflicts.push(MergeConflict {
            path: cp.clone(),
            reason: "file/directory collision (kept ours)".to_string(),
        });
    }

    // Rebuild dirs strictly consistent with merged files + non-colliding explicit dirs.
    let mut clean_dirs = BTreeSet::new();
    for path in merged.files.keys() {
        let mut prefix = String::new();
        let parts: Vec<&str> = path.split('/').collect();
        for part in &parts[..parts.len().saturating_sub(1)] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            clean_dirs.insert(prefix.clone());
        }
    }
    let mut all_dirs = BTreeSet::new();
    all_dirs.extend(base.dirs.iter().cloned());
    all_dirs.extend(ours.dirs.iter().cloned());
    all_dirs.extend(theirs.dirs.iter().cloned());
    for d in all_dirs {
        let in_b = base.dirs.contains(&d);
        let in_o = ours.dirs.contains(&d);
        let in_t = theirs.dirs.contains(&d);
        let keep = matches!(
            (in_b, in_o, in_t),
            (_, true, true) | (false, true, false) | (false, false, true)
        );
        if keep && !merged.has_file_or_symlink(&d) && has_file_ancestor(&merged, &d).is_none() {
            let mut prefix = String::new();
            for part in d.split('/') {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(part);
                clean_dirs.insert(prefix.clone());
            }
        } else if keep {
            if merged.has_file_or_symlink(&d) {
                if conflict_paths.insert(d.clone()) {
                    conflicts.push(MergeConflict {
                        path: d,
                        reason: "file/directory collision (kept file)".to_string(),
                    });
                }
            } else if let Some(anc) = has_file_ancestor(&merged, &d)
                && conflict_paths.insert(anc.clone())
            {
                conflicts.push(MergeConflict {
                    path: anc,
                    reason: "file/directory collision (kept file)".to_string(),
                });
            }
        }
    }
    merged.dirs = clean_dirs;

    Ok(MergeOutcome {
        merged_tree: merged,
        conflicts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kelson_core::InMemoryObjectStore;
    use std::sync::Arc;

    #[test]
    fn multi_hunk_overlap_does_not_panic_and_preserves_lines() {
        let base = "L0\nL1\nL2\nL3\nL4\n";
        let ours = "O0\nO1\nO2\nO3\nL4\n";
        let theirs = "T0\nL1\nT2\nL3\nL4\n";
        let (out, conflict) = merge_text_lines(base, ours, theirs);
        assert!(conflict);
        assert!(out.contains("O0\nO1\nO2\nO3\n"));
        assert!(out.contains("T0\nL1\nT2\nL3\n"));
        assert!(out.ends_with("L4\n"));
    }

    #[test]
    fn partial_overlap_preserves_context_lines_on_both_sides() {
        let base = "A\nB\nC\n";
        let ours = "A'\nB'\nC\n";
        let theirs = "A\nB''\nC''\n";
        let (out, conflict) = merge_text_lines(base, ours, theirs);
        assert!(conflict);
        assert!(out.contains("<<<<<<< ours\nA'\nB'\nC\n======="));
        assert!(out.contains("=======\nA\nB''\nC''\n>>>>>>> theirs"));
    }

    #[test]
    fn merge_handles_symlinks_modes_and_file_dir_collisions() {
        let cas = CasStore::new(Arc::new(InMemoryObjectStore::new()));
        let base_h = cas.put_bytes(b"#!/bin/sh\necho hi\n").unwrap();

        let mut base = FileTree::new();
        base.insert(FileEntry {
            path: "run.sh".into(),
            blob_hash: base_h.clone(),
            size: 18,
            mode: 0o644,
            executable: false,
            symlink_target: None,
            mtime_ms: 0,
        });
        base.insert(FileEntry {
            path: "link".into(),
            blob_hash: VersionId::from_bytes(b"t0"),
            size: 2,
            mode: 0o777,
            executable: false,
            symlink_target: Some("t0".into()),
            mtime_ms: 0,
        });

        let mut ours = base.clone();
        ours.insert(FileEntry {
            path: "link".into(),
            blob_hash: VersionId::from_bytes(b"t1"),
            size: 2,
            mode: 0o777,
            executable: false,
            symlink_target: Some("t1".into()),
            mtime_ms: 1,
        });
        let foo_h = cas.put_bytes(b"file").unwrap();
        ours.insert(FileEntry {
            path: "foo".into(),
            blob_hash: foo_h,
            size: 4,
            mode: 0o644,
            executable: false,
            symlink_target: None,
            mtime_ms: 1,
        });

        let mut theirs = base.clone();
        theirs.insert(FileEntry {
            path: "run.sh".into(),
            blob_hash: base_h,
            size: 18,
            mode: 0o755,
            executable: true,
            symlink_target: None,
            mtime_ms: 2,
        });
        theirs.insert(FileEntry {
            path: "link".into(),
            blob_hash: VersionId::from_bytes(b"t2"),
            size: 2,
            mode: 0o777,
            executable: false,
            symlink_target: Some("t2".into()),
            mtime_ms: 2,
        });
        let bar_h = cas.put_bytes(b"bar").unwrap();
        theirs.insert(FileEntry {
            path: "foo/bar.txt".into(),
            blob_hash: bar_h,
            size: 3,
            mode: 0o644,
            executable: false,
            symlink_target: None,
            mtime_ms: 2,
        });

        let outcome = merge_three_way(&cas, &base, &ours, &theirs).unwrap();
        assert!(!outcome.is_clean());
        // Executable bit change from theirs preserved.
        assert_eq!(outcome.merged_tree.get("run.sh").unwrap().mode, 0o755);
        assert!(outcome.merged_tree.get("run.sh").unwrap().executable);
        // No file/directory collision in merged tree.
        assert!(outcome.merged_tree.files.contains_key("foo"));
        assert!(!outcome.merged_tree.files.contains_key("foo/bar.txt"));
        assert!(!outcome.merged_tree.dirs.contains("foo"));
        assert!(outcome.conflicts.iter().any(|c| c.path == "link"));
        assert!(outcome.conflicts.iter().any(|c| c.path == "foo"));
    }

    #[test]
    fn merge_bounded_rejects_oversized_conflict_output_before_cas_write() {
        // Fast unit test of bounded merge helper.
        let err = merge_text_lines_bounded(
            "base\n",
            "ours-long-content\n",
            "theirs-long-content\n",
            32,
            Instant::now() + MERGE_DIFF_DEADLINE,
        )
        .unwrap_err();
        assert!(matches!(err, KelsonError::InvalidArgument(_)));

        // End-to-end test: two 33 MiB conflicting files would produce >66 MiB (> MAX_FILE_BYTES).
        use kelson_core::ObjectStore;
        let obj = Arc::new(InMemoryObjectStore::new());
        let cas = CasStore::new(obj.clone());

        let base_h = cas.put_bytes(b"seed\n").unwrap();
        let mut ours_blob = vec![b'a'; 33 * 1024 * 1024];
        ours_blob.push(b'\n');
        let ours_h = cas.put_bytes(&ours_blob).unwrap();
        let mut theirs_blob = vec![b'b'; 33 * 1024 * 1024];
        theirs_blob.push(b'\n');
        let theirs_h = cas.put_bytes(&theirs_blob).unwrap();

        let make_tree = |h: VersionId, size: u64| {
            let mut t = FileTree::new();
            t.insert(FileEntry {
                path: "big.txt".into(),
                blob_hash: h,
                size,
                mode: 0o644,
                executable: false,
                symlink_target: None,
                mtime_ms: 0,
            });
            t
        };

        let base = make_tree(base_h, 5);
        let ours = make_tree(ours_h, ours_blob.len() as u64);
        let theirs = make_tree(theirs_h, theirs_blob.len() as u64);

        obj.reset_stats();
        let err = merge_three_way(&cas, &base, &ours, &theirs).unwrap_err();
        assert!(
            matches!(err, KelsonError::InvalidArgument(_)),
            "expected InvalidArgument for >MAX_FILE_BYTES merged conflict blob, got {err:?}"
        );
        assert_eq!(
            obj.stats().puts,
            0,
            "oversized merged blob must be rejected BEFORE writing to CAS"
        );
    }

    #[test]
    fn merge_preview_reports_conflict_when_combined_symlinks_escape_root() {
        let cas = CasStore::new(Arc::new(InMemoryObjectStore::new()));
        let base = FileTree::new();

        // Branch A adds `sub/escape -> ../d/hop/..` (valid in isolation).
        let mut ours = FileTree::new();
        ours.insert(FileEntry {
            path: "sub/escape".into(),
            blob_hash: VersionId::from_bytes(b"../d/hop/.."),
            size: 11,
            mode: 0o777,
            executable: false,
            symlink_target: Some("../d/hop/..".into()),
            mtime_ms: 1,
        });
        assert!(ours.validate_all_symlinks().is_ok());

        // Branch B adds `d/hop -> ..` (valid in isolation, escapes root when merged with `ours`).
        let mut theirs = FileTree::new();
        theirs.insert(FileEntry {
            path: "d/hop".into(),
            blob_hash: VersionId::from_bytes(b".."),
            size: 2,
            mode: 0o777,
            executable: false,
            symlink_target: Some("..".into()),
            mtime_ms: 2,
        });
        assert!(theirs.validate_all_symlinks().is_ok());

        assert!(
            merge_three_way_has_conflicts(&cas, &base, &ours, &theirs).unwrap(),
            "merge preview must flag chained symlink escape that put_tree would reject"
        );
    }

    #[test]
    fn merge_rejects_nul_bytes_from_text_merge_and_merges_single_side_binary_mode() {
        let cas = CasStore::new(Arc::new(InMemoryObjectStore::new()));
        let base_nul = b"header\0body\n";
        let ours_nul = b"header\0ours\n";
        let theirs_nul = b"header\0theirs\n";
        let bh = cas.put_bytes(base_nul).unwrap();
        let oh = cas.put_bytes(ours_nul).unwrap();
        let th = cas.put_bytes(theirs_nul).unwrap();

        let bin_base = b"\x89PNG\r\n\x1a\nbase";
        let bin_ours = b"\x89PNG\r\n\x1a\nours-v2";
        let bbh = cas.put_bytes(bin_base).unwrap();
        let boh = cas.put_bytes(bin_ours).unwrap();

        let entry = |path: &str, h: &VersionId, sz: usize, mode: u32| FileEntry {
            path: path.to_string(),
            blob_hash: h.clone(),
            size: sz as u64,
            mode,
            executable: (mode & 0o111) != 0,
            symlink_target: None,
            mtime_ms: 0,
        };

        let mut base = FileTree::new();
        base.insert(entry("nul.dat", &bh, base_nul.len(), 0o644));
        base.insert(entry("bin.png", &bbh, bin_base.len(), 0o644));
        base.insert(entry("bin2.png", &bbh, bin_base.len(), 0o644));

        let mut ours = FileTree::new();
        ours.insert(entry("nul.dat", &oh, ours_nul.len(), 0o644));
        // Ours edits binary content; theirs only flips executable bit.
        ours.insert(entry("bin.png", &boh, bin_ours.len(), 0o644));
        // Ours flips executable bit; theirs edits binary content.
        ours.insert(entry("bin2.png", &bbh, bin_base.len(), 0o755));

        let mut theirs = FileTree::new();
        theirs.insert(entry("nul.dat", &th, theirs_nul.len(), 0o644));
        theirs.insert(entry("bin.png", &bbh, bin_base.len(), 0o755));
        theirs.insert(entry("bin2.png", &boh, bin_ours.len(), 0o644));

        let outcome = merge_three_way(&cas, &base, &ours, &theirs).unwrap();
        // NUL-bearing UTF-8 file MUST be treated as binary conflict, NOT corrupted with markers!
        assert_eq!(
            cas.get_bytes(&outcome.merged_tree.get("nul.dat").unwrap().blob_hash)
                .unwrap(),
            ours_nul
        );
        assert!(
            outcome
                .conflicts
                .iter()
                .any(|c| c.path == "nul.dat" && c.reason.contains("binary"))
        );

        // Single-side binary content + single-side mode changes merge cleanly in BOTH directions!
        assert!(!outcome.conflicts.iter().any(|c| c.path == "bin.png"));
        assert!(!outcome.conflicts.iter().any(|c| c.path == "bin2.png"));
        let b1 = outcome.merged_tree.get("bin.png").unwrap();
        assert_eq!(b1.blob_hash, boh);
        assert_eq!(b1.mode, 0o755);
        assert!(b1.executable);

        let b2 = outcome.merged_tree.get("bin2.png").unwrap();
        assert_eq!(b2.blob_hash, boh);
        assert_eq!(b2.mode, 0o755);
        assert!(b2.executable);
    }

    #[test]
    fn merge_flags_collision_when_empty_subdir_collides_with_file_ancestor() {
        let cas = CasStore::new(Arc::new(InMemoryObjectStore::new()));
        let mut base = FileTree::new();
        base.dirs.insert("a".to_string());

        let mut ours = base.clone();
        ours.dirs.insert("a/b".to_string());

        let mut theirs = FileTree::new();
        let fh = cas.put_bytes(b"now a file").unwrap();
        theirs.insert(FileEntry {
            path: "a".to_string(),
            blob_hash: fh,
            size: 10,
            mode: 0o644,
            executable: false,
            symlink_target: None,
            mtime_ms: 1,
        });

        let outcome = merge_three_way(&cas, &base, &ours, &theirs).unwrap();
        assert!(
            !outcome.is_clean(),
            "empty subdir colliding with file ancestor must record a conflict"
        );
        assert!(
            outcome
                .conflicts
                .iter()
                .any(|c| c.path == "a" && c.reason.contains("file/directory collision")),
            "conflicts: {:?}",
            outcome.conflicts
        );
        assert!(outcome.merged_tree.files.contains_key("a"));
        assert!(!outcome.merged_tree.dirs.contains("a/b"));
    }

    #[test]
    fn merge_preserves_parent_dir_when_empty_subdir_added_on_other_branch() {
        let cas = CasStore::new(Arc::new(InMemoryObjectStore::new()));
        let mut base = FileTree::new();
        base.dirs.insert("a".to_string());

        // `ours` deletes directory `a`.
        let ours = FileTree::new();

        // `theirs` keeps `a` and adds nested empty directory `a/b/c`.
        let mut theirs = base.clone();
        theirs.dirs.insert("a/b".to_string());
        theirs.dirs.insert("a/b/c".to_string());

        let outcome = merge_three_way(&cas, &base, &ours, &theirs).unwrap();
        assert!(outcome.is_clean(), "conflicts: {:?}", outcome.conflicts);
        assert!(
            outcome.merged_tree.dirs.contains("a/b/c"),
            "merged.dirs should keep added subdir a/b/c: {:?}",
            outcome.merged_tree.dirs
        );
        assert!(
            outcome.merged_tree.dirs.contains("a/b"),
            "merged.dirs should preserve intermediate parent a/b: {:?}",
            outcome.merged_tree.dirs
        );
        assert!(
            outcome.merged_tree.dirs.contains("a"),
            "merged.dirs must preserve parent dir 'a' when empty subdir 'a/b/c' is kept: {:?}",
            outcome.merged_tree.dirs
        );
        outcome.merged_tree.validate_structure().unwrap();
    }
}
