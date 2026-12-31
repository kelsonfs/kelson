use kelson_core::{BranchName, InMemoryObjectStore, Provenance};
use kelson_fs::{
    GrepOptions, TextEdit, WorkspaceStore, build_sidecar_index, deterministic_uuid_from_hash,
    read_file_from_ext4, synthesize_ext4, verify_ext4_fsck,
};
use std::sync::Arc;

#[test]
fn offline_api_grep_matches_native_ripgrep_case_semantics() {
    let store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
    let init = store.create_workspace(None).unwrap();
    let ws = &init.workspace_id;
    let main = BranchName::main_branch();

    let mut tx = store.begin(ws, &main, Provenance::system()).unwrap();
    tx.write("plan.md", b"Hello World\nhello world\n", false)
        .unwrap();
    tx.write("node_modules/pkg/index.js", b"ignored", false)
        .unwrap();
    let c1 = tx.commit("seed files").unwrap();

    // Default grep is strictly case-sensitive.
    let cs = store
        .grep(ws, &c1.id, "hello", GrepOptions::default())
        .unwrap();
    assert_eq!(cs.len(), 1);
    assert_eq!(cs[0].line, 2);

    // Explicit smart-case opts into case-insensitive match when query is lowercase.
    let sc = store
        .grep(
            ws,
            &c1.id,
            "hello",
            GrepOptions {
                smart_case: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(sc.len(), 2);

    // Regenerable node_modules/ stayed out of the versioned file tree.
    assert!(store.read(ws, &c1.id, "node_modules/pkg/index.js").is_err());
    let tree = store.load_tree_at(ws, &c1.id).unwrap();
    assert_eq!(
        tree.scratch_paths_ignored,
        vec!["node_modules/pkg/index.js".to_string()]
    );
}

#[test]
fn three_way_merge_handles_clean_and_conflict() {
    let store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
    let init = store.create_workspace(None).unwrap();
    let ws = &init.workspace_id;
    let main = BranchName::main_branch();

    let mut tx0 = store.begin(ws, &main, Provenance::system()).unwrap();
    tx0.write(
        "config.json",
        b"{\n  \"a\": 1,\n  \"b\": 2,\n  \"c\": 3\n}\n",
        false,
    )
    .unwrap();
    let base = tx0.commit("base").unwrap();

    let feat = BranchName::new("resume/A");
    store.fork_branch(ws, &base.id, &feat).unwrap();

    // Clean merge on distinct files.
    let mut tx_m = store.begin(ws, &main, Provenance::system()).unwrap();
    tx_m.write("main_only.txt", b"main", false).unwrap();
    let _cm = tx_m.commit("main edit").unwrap();

    let mut tx_f = store.begin(ws, &feat, Provenance::system()).unwrap();
    tx_f.write("feat_only.txt", b"feat", false).unwrap();
    let _cf = tx_f.commit("feat edit").unwrap();

    let (merged, outcome) = store
        .merge_branches(ws, &base.id, &main, &feat, Provenance::system())
        .unwrap();
    assert!(outcome.is_clean());
    assert_eq!(
        store.read_text(ws, &merged.id, "main_only.txt").unwrap(),
        "main"
    );
    assert_eq!(
        store.read_text(ws, &merged.id, "feat_only.txt").unwrap(),
        "feat"
    );

    // Overlapping edit produces explicit conflict markers instead of silent overwrite.
    let base2 = merged.id;
    let feat2 = BranchName::new("resume/B");
    store.fork_branch(ws, &base2, &feat2).unwrap();

    let mut t1 = store.begin(ws, &main, Provenance::system()).unwrap();
    t1.edit(
        "config.json",
        &[TextEdit {
            old_text: "\"a\": 1".to_string(),
            new_text: "\"a\": 10".to_string(),
        }],
    )
    .unwrap();
    let _ = t1.commit("main a=10").unwrap();

    let mut t2 = store.begin(ws, &feat2, Provenance::system()).unwrap();
    t2.edit(
        "config.json",
        &[TextEdit {
            old_text: "\"a\": 1".to_string(),
            new_text: "\"a\": 99".to_string(),
        }],
    )
    .unwrap();
    let _ = t2.commit("feat a=99").unwrap();

    let (c_merged, c_out) = store
        .merge_branches(ws, &base2, &main, &feat2, Provenance::system())
        .unwrap();
    assert!(!c_out.is_clean());
    assert_eq!(c_out.conflicts.len(), 1);
    let conflicted = store.read_text(ws, &c_merged.id, "config.json").unwrap();
    assert!(conflicted.contains("<<<<<<< ours"));
    assert!(conflicted.contains(">>>>>>> theirs"));
}

#[test]
fn synthesize_ext4_passes_fsck_and_reads_via_ext4_view() {
    let store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
    let init = store.create_workspace(None).unwrap();
    let ws = &init.workspace_id;
    let main = BranchName::main_branch();

    let mut tx = store.begin(ws, &main, Provenance::system()).unwrap();
    tx.write("plan.md", b"# Agent Plan\n- step 1\n", false)
        .unwrap();
    tx.write("src/worker.py", b"print('worker ready')\n", true)
        .unwrap();
    let c = tx.commit("add project files").unwrap();
    let tree = store.load_tree_at(ws, &c.id).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("workspace.ext4");
    let report = synthesize_ext4(store.cas(), &tree, &img_path).unwrap();
    assert!(report.fsck_passed);
    verify_ext4_fsck(&img_path).unwrap();

    let expected_uuid = deterministic_uuid_from_hash(&tree.root_hash());
    assert_eq!(report.uuid, expected_uuid);

    let index = build_sidecar_index(&img_path).unwrap();
    assert_eq!(index.uuid, expected_uuid);
    assert_eq!(index.label, "workspace");
    assert!(index.entries.contains_key("plan.md"));
    assert!(index.entries.contains_key("src/worker.py"));
    assert_eq!(index.entries["src/worker.py"].mode & 0o111, 0o111);

    let plan_bytes = read_file_from_ext4(&img_path, "plan.md").unwrap();
    assert_eq!(plan_bytes, b"# Agent Plan\n- step 1\n");
    let py_bytes = read_file_from_ext4(&img_path, "src/worker.py").unwrap();
    assert_eq!(py_bytes, b"print('worker ready')\n");
}

#[test]
fn replay_ext4_delta_round_trips_dirs_files_and_symlinks() {
    use kelson_fs::{replay_ext4_delta_to_tx, synthesize_ext4_fixed_size};

    let store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
    let init = store.create_workspace(None).unwrap();
    let ws = &init.workspace_id;
    let main = BranchName::main_branch();

    let mut tx0 = store.begin(ws, &main, Provenance::system()).unwrap();
    tx0.write("keep.txt", b"v1", false).unwrap();
    tx0.write("delete_me.txt", b"gone", false).unwrap();
    tx0.mkdir("empty_dir", true).unwrap();
    let base_commit = tx0.commit("base").unwrap();
    let base_tree = store.load_tree_at(ws, &base_commit.id).unwrap();

    // Build mutated tree containing modified file, removed file, empty dir, regular/relative/dangling/loop symlinks.
    let mut tx_mut = store.begin(ws, &main, Provenance::system()).unwrap();
    tx_mut.write("keep.txt", b"v2-updated", false).unwrap();
    tx_mut.rm("delete_me.txt").unwrap();
    tx_mut.mkdir("new_empty", true).unwrap();
    tx_mut.write("data/real.md", b"hello-real", false).unwrap();
    tx_mut.write_symlink("link.txt", "keep.txt").unwrap();
    tx_mut
        .write_symlink("config/AGENTS.md", "../data/real.md")
        .unwrap();
    tx_mut.write_symlink("dangling", "missing").unwrap();
    tx_mut.write_symlink("dir/loop", "..").unwrap();
    tx_mut
        .write("bin/run.sh", b"#!/bin/sh\necho ok\n", true)
        .unwrap();
    let mut_commit = tx_mut.commit("mutated").unwrap();
    let mut_tree = store.load_tree_at(ws, &mut_commit.id).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("fixed.ext4");
    let fixed_size = 16 * 1024 * 1024;
    let report = synthesize_ext4_fixed_size(store.cas(), &mut_tree, &img_path, fixed_size).unwrap();
    assert_eq!(report.image_bytes, fixed_size);
    assert!(report.fsck_passed);

    // Replay ext4 image delta onto a fresh tx rooted at base_tree.
    let replay_branch = BranchName::new("replayed");
    store
        .fork_branch(ws, &base_commit.id, &replay_branch)
        .unwrap();
    let mut replay_tx = store
        .begin(ws, &replay_branch, Provenance::system())
        .unwrap();
    let deltas =
        replay_ext4_delta_to_tx(&base_tree, &img_path, store.policy(), &mut replay_tx).unwrap();
    assert!(deltas > 0);
    let replayed = replay_tx.commit("replayed from ext4").unwrap();
    let rtree = store.load_tree_at(ws, &replayed.id).unwrap();

    assert_eq!(
        store.read_text(ws, &replayed.id, "keep.txt").unwrap(),
        "v2-updated"
    );
    assert!(store.read(ws, &replayed.id, "delete_me.txt").is_err());
    assert!(rtree.dirs.contains("empty_dir"));
    assert!(rtree.dirs.contains("new_empty"));
    assert_eq!(
        rtree
            .get("link.txt")
            .and_then(|e| e.symlink_target.as_deref()),
        Some("keep.txt")
    );
    assert_eq!(
        rtree
            .get("config/AGENTS.md")
            .and_then(|e| e.symlink_target.as_deref()),
        Some("../data/real.md")
    );
    assert_eq!(
        rtree
            .get("dangling")
            .and_then(|e| e.symlink_target.as_deref()),
        Some("missing")
    );
    assert_eq!(
        rtree
            .get("dir/loop")
            .and_then(|e| e.symlink_target.as_deref()),
        Some("..")
    );
    assert!(rtree.get("bin/run.sh").unwrap().executable);
}

#[test]
fn synthesize_ext4_handles_400_small_files_with_sufficient_inodes() {
    let store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
    let init = store.create_workspace(None).unwrap();
    let ws = &init.workspace_id;
    let main = BranchName::main_branch();

    let mut tx = store.begin(ws, &main, Provenance::system()).unwrap();
    for i in 0..400 {
        tx.write(
            &format!("files/f_{i:03}.txt"),
            format!("payload-{i}\n").as_bytes(),
            false,
        )
        .unwrap();
    }
    let commit = tx.commit("400 small files").unwrap();
    let tree = store.load_tree_at(ws, &commit.id).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("many.ext4");
    let report = synthesize_ext4(store.cas(), &tree, &img_path).unwrap();
    assert!(report.fsck_passed);
    verify_ext4_fsck(&img_path).unwrap();

    let index = build_sidecar_index(&img_path).unwrap();
    assert!(index.entries.contains_key("files/f_000.txt"));
    assert!(index.entries.contains_key("files/f_399.txt"));
}

#[test]
fn replay_ext4_delta_preserves_0600_mode_and_nested_lost_found() {
    use kelson_fs::{replay_ext4_delta_to_tx, synthesize_ext4_fixed_size};

    let store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
    let init = store.create_workspace(None).unwrap();
    let ws = &init.workspace_id;
    let main = BranchName::main_branch();

    let tx0 = store.begin(ws, &main, Provenance::system()).unwrap();
    let base_commit = tx0.commit("empty base").unwrap();
    let base_tree = store.load_tree_at(ws, &base_commit.id).unwrap();

    let mut tx_mut = store.begin(ws, &main, Provenance::system()).unwrap();
    tx_mut
        .write_with_mode("secrets/token.txt", b"s3cr3t\n", 0o600)
        .unwrap();
    tx_mut
        .write("docs/lost+found/note.txt", b"keep me\n", false)
        .unwrap();
    let mut_commit = tx_mut.commit("secret and nested lost+found").unwrap();
    let mut_tree = store.load_tree_at(ws, &mut_commit.id).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("modes.ext4");
    synthesize_ext4_fixed_size(store.cas(), &mut_tree, &img_path, 16 * 1024 * 1024).unwrap();

    let replay_branch = BranchName::new("replay-modes");
    store
        .fork_branch(ws, &base_commit.id, &replay_branch)
        .unwrap();
    let mut replay_tx = store
        .begin(ws, &replay_branch, Provenance::system())
        .unwrap();
    let deltas =
        replay_ext4_delta_to_tx(&base_tree, &img_path, store.policy(), &mut replay_tx).unwrap();
    assert!(deltas >= 2);
    let replayed = replay_tx.commit("replayed modes").unwrap();
    let rtree = store.load_tree_at(ws, &replayed.id).unwrap();

    assert_eq!(rtree.get("secrets/token.txt").unwrap().mode & 0o777, 0o600);
    assert_eq!(
        store
            .read_text(ws, &replayed.id, "docs/lost+found/note.txt")
            .unwrap(),
        "keep me\n"
    );
}

#[test]
fn replay_handles_file_to_dir_and_dir_to_file_replacements() {
    use kelson_fs::{replay_dir_delta_to_tx, replay_ext4_delta_to_tx, synthesize_ext4_fixed_size};

    let store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
    let init = store.create_workspace(None).unwrap();
    let ws = &init.workspace_id;
    let main = BranchName::main_branch();

    let mut tx0 = store.begin(ws, &main, Provenance::system()).unwrap();
    tx0.write("become_dir", b"i was a file", false).unwrap();
    tx0.write("become_file/inner.txt", b"nested", false)
        .unwrap();
    let base_commit = tx0.commit("base").unwrap();
    let base_tree = store.load_tree_at(ws, &base_commit.id).unwrap();

    // Directory replay: file -> dir and dir -> file in a single scan.
    let work = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(work.path().join("become_dir")).unwrap();
    std::fs::write(work.path().join("become_dir/child.txt"), b"now child").unwrap();
    std::fs::write(work.path().join("become_file"), b"now a file").unwrap();

    let b_dir = BranchName::new("replay-dir-swap");
    store.fork_branch(ws, &base_commit.id, &b_dir).unwrap();
    let mut tx_d = store.begin(ws, &b_dir, Provenance::system()).unwrap();
    replay_dir_delta_to_tx(&base_tree, work.path(), store.policy(), &mut tx_d).unwrap();
    let c_d = tx_d.commit("dir swap").unwrap();
    assert_eq!(
        store
            .read_text(ws, &c_d.id, "become_dir/child.txt")
            .unwrap(),
        "now child"
    );
    assert_eq!(
        store.read_text(ws, &c_d.id, "become_file").unwrap(),
        "now a file"
    );
    assert!(store.read(ws, &c_d.id, "become_file/inner.txt").is_err());

    // Ext4 replay: synthesize swapped tree and replay onto base_tree.
    let swapped_tree = store.load_tree_at(ws, &c_d.id).unwrap();
    let img_dir = tempfile::tempdir().unwrap();
    let img_path = img_dir.path().join("swapped.ext4");
    synthesize_ext4_fixed_size(store.cas(), &swapped_tree, &img_path, 16 * 1024 * 1024).unwrap();

    let b_ext = BranchName::new("replay-ext4-swap");
    store.fork_branch(ws, &base_commit.id, &b_ext).unwrap();
    let mut tx_e = store.begin(ws, &b_ext, Provenance::system()).unwrap();
    replay_ext4_delta_to_tx(&base_tree, &img_path, store.policy(), &mut tx_e).unwrap();
    let c_e = tx_e.commit("ext4 swap").unwrap();
    assert_eq!(
        store
            .read_text(ws, &c_e.id, "become_dir/child.txt")
            .unwrap(),
        "now child"
    );
    assert_eq!(
        store.read_text(ws, &c_e.id, "become_file").unwrap(),
        "now a file"
    );
}

#[test]
fn write_symlink_rejects_escaping_and_unsafe_targets() {
    let store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
    let init = store.create_workspace(None).unwrap();
    let ws = &init.workspace_id;
    let main = BranchName::main_branch();
    let mut tx = store.begin(ws, &main, Provenance::system()).unwrap();

    for (link, bad_target) in [
        ("escape", "../secret"),
        ("sub/escape", "../../etc/passwd"),
        ("abs", "/etc/passwd"),
        ("empty", ""),
        ("bs", r"sub\file"),
        ("nul", "a\0b"),
    ] {
        assert!(
            tx.write_symlink(link, bad_target).is_err(),
            "expected symlink {link} -> {bad_target:?} to fail"
        );
    }

    // Internal relative, dangling, and loop symlinks remain valid.
    tx.write_symlink("sub/ok", "../keep.txt").unwrap();
    tx.write_symlink("dangling", "missing").unwrap();
    tx.write_symlink("sub/loop", "..").unwrap();
}

#[test]
fn edit_rejects_empty_old_text_and_begin_at_version_rejects_missing_branch() {
    let store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
    let init = store.create_workspace(None).unwrap();
    let ws = &init.workspace_id;
    let main = BranchName::main_branch();

    let mut tx = store.begin(ws, &main, Provenance::system()).unwrap();
    tx.write("a.txt", b"hello", false).unwrap();
    let err = tx.edit(
        "a.txt",
        &[TextEdit {
            old_text: String::new(),
            new_text: "x".to_string(),
        }],
    );
    assert!(err.is_err());
    let c1 = tx.commit("seed").unwrap();

    let missing = BranchName::new("deleted-branch");
    assert!(
        store
            .begin_at_version(ws, &missing, &c1.id, Provenance::system())
            .is_err()
    );
}

#[test]
fn merge_reports_mode_conflict_and_preserves_theirs_file_dir_collision() {
    let store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
    let init = store.create_workspace(None).unwrap();
    let ws = &init.workspace_id;
    let main = BranchName::main_branch();

    let mut tx0 = store.begin(ws, &main, Provenance::system()).unwrap();
    tx0.write_with_mode("script.sh", b"line1\nline2\nline3\n", 0o644)
        .unwrap();
    let base = tx0.commit("base").unwrap();

    let feat = BranchName::new("feat");
    store.fork_branch(ws, &base.id, &feat).unwrap();

    // Ours edits mode to 0755 & changes line1; theirs edits mode to 0600 & changes line3 + adds file at `coll`.
    let mut tm = store.begin(ws, &main, Provenance::system()).unwrap();
    tm.write_with_mode("script.sh", b"LINE1\nline2\nline3\n", 0o755)
        .unwrap();
    tm.write("coll/nested.txt", b"ours dir", false).unwrap();
    tm.commit("ours").unwrap();

    let mut tf = store.begin(ws, &feat, Provenance::system()).unwrap();
    tf.write_with_mode("script.sh", b"line1\nline2\nLINE3\n", 0o600)
        .unwrap();
    tf.write("coll", b"theirs file", false).unwrap();
    tf.commit("theirs").unwrap();

    let (_merged, out) = store
        .merge_branches(ws, &base.id, &main, &feat, Provenance::system())
        .unwrap();
    assert!(
        out.conflicts
            .iter()
            .any(|c| c.path == "script.sh" && c.reason.contains("mode conflict")),
        "conflicts: {:?}",
        out.conflicts
    );
    assert!(
        out.conflicts.iter().any(|c| c.path == "coll"),
        "expected file/dir collision conflict, got {:?}",
        out.conflicts
    );
    // Theirs file `coll` must NOT overwrite ours dir `coll/nested.txt`.
    assert!(out.merged_tree.files.contains_key("coll/nested.txt"));
    assert!(!out.merged_tree.files.contains_key("coll"));
}

#[test]
fn auto_lca_merge_handles_linear_diamond_and_diverged_histories() {
    use kelson_core::{ObjectStore, VersionId};
    use kelson_fs::{Commit, FileTree};

    let raw_store = Arc::new(InMemoryObjectStore::new());
    let store = WorkspaceStore::new(raw_store.clone());
    let init = store.create_workspace(None).unwrap();
    let ws = &init.workspace_id;
    let main = BranchName::main_branch();

    // Linear history: init -> c1 -> c2; feat at c1.
    let mut tx1 = store.begin(ws, &main, Provenance::system()).unwrap();
    tx1.write("shared.txt", b"line1\nline2\nline3\n", false)
        .unwrap();
    let c1 = tx1.commit("c1").unwrap();

    let feat = BranchName::new("feat");
    store.fork_branch(ws, &c1.id, &feat).unwrap();

    let mut tx2 = store.begin(ws, &main, Provenance::system()).unwrap();
    tx2.write("main_a.txt", b"from-main", false).unwrap();
    let c2 = tx2.commit("c2").unwrap();

    // Linear LCA(c2, c1) == c1
    assert_eq!(store.find_lca(ws, &c2.id, &c1.id).unwrap(), c1.id);
    assert_eq!(store.find_lca(ws, &c1.id, &c2.id).unwrap(), c1.id);
    assert_eq!(store.find_lca(ws, &c2.id, &c2.id).unwrap(), c2.id);

    // Diverge feat -> c3, then auto-LCA merge feat into main (forms first diamond merge m1).
    let mut tx3 = store.begin(ws, &feat, Provenance::system()).unwrap();
    tx3.write("feat_a.txt", b"from-feat", false).unwrap();
    let c3 = tx3.commit("c3").unwrap();
    assert_eq!(store.find_lca(ws, &c2.id, &c3.id).unwrap(), c1.id);

    let (m1, out1) = store
        .merge_branches_auto(ws, None, &main, &feat, Provenance::system())
        .unwrap();
    assert!(out1.is_clean());
    assert_eq!(
        store.read_text(ws, &m1.id, "main_a.txt").unwrap(),
        "from-main"
    );
    assert_eq!(
        store.read_text(ws, &m1.id, "feat_a.txt").unwrap(),
        "from-feat"
    );

    // Diamond DAG second merge: main advances m1 -> c4, feat advances c3 -> c5.
    // True LCA(c4, c5) MUST be c3 (NOT c1, which is dominated by c3!).
    let mut tx4 = store.begin(ws, &main, Provenance::system()).unwrap();
    tx4.write("main_b.txt", b"main-2", false).unwrap();
    let c4 = tx4.commit("c4").unwrap();

    let mut tx5 = store.begin(ws, &feat, Provenance::system()).unwrap();
    tx5.write("feat_a.txt", b"from-feat-v2", false).unwrap();
    tx5.write("feat_b.txt", b"feat-2", false).unwrap();
    let c5 = tx5.commit("c5").unwrap();

    assert_eq!(store.find_lca(ws, &c4.id, &c5.id).unwrap(), c3.id);

    let (m2, out2) = store
        .merge_branches_auto(ws, None, &main, &feat, Provenance::system())
        .unwrap();
    assert!(out2.is_clean());
    assert_eq!(
        store.read_text(ws, &m2.id, "feat_a.txt").unwrap(),
        "from-feat-v2"
    );
    assert_eq!(store.read_text(ws, &m2.id, "feat_b.txt").unwrap(), "feat-2");
    assert_eq!(store.read_text(ws, &m2.id, "main_b.txt").unwrap(), "main-2");

    // Disconnected (orphan) commit with no shared ancestor fails cleanly with NotFound.
    let orphan_tree_hash = store.put_tree(&FileTree::new()).unwrap();
    let orphan_id = VersionId::new("orphan_root_commit_no_parent");
    let orphan = Commit {
        id: orphan_id.clone(),
        workspace_id: ws.clone(),
        parents: Vec::new(),
        tree_hash: orphan_tree_hash,
        block_manifest_ref: None,
        message: "orphan".to_string(),
        provenance: Provenance::system(),
        created_at: chrono::Utc::now(),
    };
    raw_store
        .put(
            &format!("ws/{ws}/commits/{orphan_id}"),
            serde_json::to_vec(&orphan).unwrap(),
        )
        .unwrap();
    assert!(matches!(
        store.find_lca(ws, &m2.id, &orphan_id),
        Err(kelson_core::KelsonError::NotFound(_))
    ));
}

#[test]
fn workspace_gc_sweep_reclaims_unreachable_trees_and_blobs_while_preserving_live_and_forked() {
    use kelson_core::ObjectStore;

    let raw = Arc::new(InMemoryObjectStore::new());
    let store = WorkspaceStore::new(raw.clone());
    let main = BranchName::main_branch();

    // Create ws1 with shared and unique files.
    let ws1 = store.create_workspace(None).unwrap().workspace_id;
    let mut tx1 = store.begin(&ws1, &main, Provenance::system()).unwrap();
    tx1.write("shared.txt", b"shared-payload", false).unwrap();
    let c_shared = tx1.commit("shared").unwrap();

    // Fork ws2 at c_shared so ws2 keeps `shared.txt` alive even after ws1 is deleted!
    let (ws2, ws2_init) = store.fork_workspace(&ws1, &c_shared.id, None).unwrap();

    // Add a ws1-only commit + a discarded tx blob + a deleted branch commit.
    let mut tx_ws1_only = store.begin(&ws1, &main, Provenance::system()).unwrap();
    tx_ws1_only
        .write("ws1_only.txt", b"only-in-ws1", false)
        .unwrap();
    tx_ws1_only.commit("ws1 unique").unwrap();

    let mut tx_discard = store.begin(&ws2, &main, Provenance::system()).unwrap();
    tx_discard
        .write("abandoned.txt", b"discarded-unreferenced-blob", false)
        .unwrap();
    tx_discard.discard();

    let temp_branch = BranchName::new("temp-dead");
    store.fork_branch(&ws2, &ws2_init.id, &temp_branch).unwrap();
    let mut tx_dead_br = store
        .begin(&ws2, &temp_branch, Provenance::system())
        .unwrap();
    tx_dead_br
        .write("dead_branch.txt", b"dead-branch-blob", false)
        .unwrap();
    tx_dead_br.commit("dead branch commit").unwrap();
    assert!(store.delete_branch(&ws2, &temp_branch).unwrap());

    // Delete ws1 completely.
    assert_eq!(store.delete_workspace(&ws1).unwrap(), 1);

    // Default gc_sweep() applies a 5-minute grace window so freshly written objects survive.
    let grace_report = store.gc_sweep().unwrap();
    assert_eq!(grace_report.commits_kept, 1);
    assert_eq!(grace_report.trees_deleted, 0);
    assert_eq!(grace_report.blobs_deleted, 0);

    let report = store
        .gc_sweep_with_grace(std::time::Duration::ZERO)
        .unwrap();
    assert_eq!(report.commits_kept, 1);
    assert!(
        report.trees_deleted >= 2,
        "expected >=2 dead trees, got {report:?}"
    );
    assert!(
        report.blobs_deleted >= 3,
        "expected >=3 dead blobs (ws1_only + abandoned + dead_branch), got {report:?}"
    );
    assert!(report.bytes_reclaimed > 0);

    // ws2's shared file remains completely intact and readable!
    assert_eq!(
        store.read_text(&ws2, &ws2_init.id, "shared.txt").unwrap(),
        "shared-payload"
    );
    // Only ws2's single shared blob remains under `p/`.
    assert_eq!(raw.list_prefix("p/").unwrap().len(), 1);
}

#[test]
fn multi_node_cached_object_store_preserves_distinct_mtime_ms_without_stale_cache() {
    use kelson_core::{CacheConfig, CachedObjectStore};

    let shared_upstream = Arc::new(InMemoryObjectStore::new());
    let node_a_cache =
        Arc::new(CachedObjectStore::new(shared_upstream.clone(), CacheConfig::default()).unwrap());
    let node_b_cache =
        Arc::new(CachedObjectStore::new(shared_upstream.clone(), CacheConfig::default()).unwrap());
    let store_a = WorkspaceStore::new(node_a_cache);
    let store_b = WorkspaceStore::new(node_b_cache);
    let main = BranchName::main_branch();

    let ws = store_a.create_workspace(None).unwrap().workspace_id;

    // Node A writes `hello.txt` at t1 and caches its tree.
    let mut tx_a = store_a.begin(&ws, &main, Provenance::system()).unwrap();
    tx_a.write("hello.txt", b"identical-content", false)
        .unwrap();
    let c1 = tx_a.commit("node-a write").unwrap();
    let tree1_a = store_a.load_tree_at(&ws, &c1.id).unwrap();
    let mtime1 = tree1_a.get("hello.txt").unwrap().mtime_ms;

    // Ensure timestamp advances by >= 2ms before Node B rewrites identical content.
    std::thread::sleep(std::time::Duration::from_millis(5));

    // Node B writes identical bytes to `hello.txt` -> newer mtime_ms.
    let mut tx_b = store_b.begin(&ws, &main, Provenance::system()).unwrap();
    tx_b.write("hello.txt", b"identical-content", false)
        .unwrap();
    let c2 = tx_b.commit("node-b rewrite").unwrap();
    let tree2_b = store_b.load_tree_at(&ws, &c2.id).unwrap();
    let mtime2 = tree2_b.get("hello.txt").unwrap().mtime_ms;
    assert!(
        mtime2 > mtime1,
        "expected mtime2 ({mtime2}) > mtime1 ({mtime1})"
    );

    // Deterministic content root_hash stays identical across both trees!
    assert_eq!(tree1_a.root_hash(), tree2_b.root_hash());
    // Storage keys (`commit.tree_hash`) MUST differ so `trees/*` stays strictly immutable.
    assert_ne!(c1.tree_hash, c2.tree_hash);

    // Node A reads c2 through its own CachedObjectStore -> sees fresh mtime2 (NOT stale mtime1!),
    // while historical c1 still reports mtime1 accurately.
    let tree2_from_a = store_a.load_tree_at(&ws, &c2.id).unwrap();
    assert_eq!(tree2_from_a.get("hello.txt").unwrap().mtime_ms, mtime2);
    let tree1_again = store_a.load_tree_at(&ws, &c1.id).unwrap();
    assert_eq!(tree1_again.get("hello.txt").unwrap().mtime_ms, mtime1);
}

#[test]
fn ext4_preserves_mode_000_and_0200_non_root_via_debugfs_fixup() {
    use kelson_fs::{replay_ext4_delta_to_tx, synthesize_ext4_fixed_size};

    let store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
    let init = store.create_workspace(None).unwrap();
    let ws = &init.workspace_id;
    let main = BranchName::main_branch();
    let base_tree = store.load_tree_at(ws, &init.id).unwrap();

    let mut tx = store.begin(ws, &main, Provenance::system()).unwrap();
    tx.write_with_mode("locked.bin", b"zero-mode-payload", 0o000)
        .unwrap();
    tx.write_with_mode("writeonly.bin", b"write-only", 0o200)
        .unwrap();
    let c1 = tx.commit("mode 000 and 0200 files").unwrap();
    let tree = store.load_tree_at(ws, &c1.id).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("mode000.ext4");
    let report =
        synthesize_ext4_fixed_size(store.cas(), &tree, &img_path, 8 * 1024 * 1024).unwrap();
    assert!(report.fsck_passed);

    // Sidecar index and offline replay preserve exact 0o000 and 0o200 modes when debugfs is present.
    if kelson_fs::locate_tool("debugfs").is_ok() {
        let index = build_sidecar_index(&img_path).unwrap();
        assert_eq!(index.entries["locked.bin"].mode & 0o777, 0o000);
        assert_eq!(index.entries["writeonly.bin"].mode & 0o777, 0o200);
        assert_eq!(
            read_file_from_ext4(&img_path, "locked.bin").unwrap(),
            b"zero-mode-payload"
        );

        let replay_b = BranchName::new("replay-000");
        store.fork_branch(ws, &init.id, &replay_b).unwrap();
        let mut rtx = store.begin(ws, &replay_b, Provenance::system()).unwrap();
        replay_ext4_delta_to_tx(&base_tree, &img_path, store.policy(), &mut rtx).unwrap();
        let rc = rtx.commit("replayed 000").unwrap();
        let rtree = store.load_tree_at(ws, &rc.id).unwrap();
        assert_eq!(rtree.get("locked.bin").unwrap().mode & 0o777, 0o000);
        assert_eq!(rtree.get("writeonly.bin").unwrap().mode & 0o777, 0o200);
    }
}

#[test]
fn write_symlink_and_merge_reject_chained_symlink_escapes_in_any_order() {
    let store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
    let init = store.create_workspace(None).unwrap();
    let ws = &init.workspace_id;
    let main = BranchName::main_branch();

    // 1. Forward order: deep link to root, then escape link through it -> rejected atomically.
    let mut tx_fwd = store.begin(ws, &main, Provenance::system()).unwrap();
    tx_fwd
        .write_symlink("a/b/c/d/e/up", "../../../../..")
        .unwrap();
    let err_fwd = tx_fwd
        .write_symlink("escape", "a/b/c/d/e/up/../../../../../../etc/passwd")
        .expect_err("forward chained symlink escape must be rejected");
    assert!(
        err_fwd.to_string().contains("unsafe symlink chain"),
        "unexpected error: {err_fwd}"
    );
    assert!(
        tx_fwd.working_tree().get("escape").is_none(),
        "rejected symlink must not remain staged in working_tree"
    );

    // 2. Missing intermediate segment followed by .. escape through a symlink -> rejected.
    let err_missing = tx_fwd
        .write_symlink(
            "escape_missing",
            "a/b/c/d/e/up/nonexistent/../../etc/passwd",
        )
        .expect_err("chained symlink escape via missing segment must be rejected");
    assert!(err_missing.to_string().contains("unsafe symlink chain"));

    // 3. Reverse order: escape link written first, then deep root link written second -> rejected.
    let mut tx_rev = store.begin(ws, &main, Provenance::system()).unwrap();
    tx_rev
        .write_symlink("escape", "a/b/c/d/e/up/../../../../../../etc/passwd")
        .unwrap();
    let err_rev = tx_rev
        .write_symlink("a/b/c/d/e/up", "../../../../..")
        .expect_err("reverse-order chained symlink escape must be rejected");
    assert!(err_rev.to_string().contains("unsafe symlink chain"));
    assert!(
        tx_rev.working_tree().get("a/b/c/d/e/up").is_none(),
        "rejected second symlink must not remain staged"
    );

    // 4. Mutual symlink loop -> rejected.
    let mut tx_loop = store.begin(ws, &main, Provenance::system()).unwrap();
    tx_loop.write_symlink("l1", "l2").unwrap();
    let err_loop = tx_loop
        .write_symlink("l2", "l1")
        .expect_err("mutual symlink loop must be rejected");
    assert!(err_loop.to_string().contains("too many levels"));

    // 5. Cross-branch merge combining two individually-safe symlinks into an escaping chain -> rejected.
    let br_a = BranchName::new("br-a");
    let br_b = BranchName::new("br-b");
    store.fork_branch(ws, &init.id, &br_a).unwrap();
    store.fork_branch(ws, &init.id, &br_b).unwrap();

    let mut tx_a = store.begin(ws, &br_a, Provenance::system()).unwrap();
    tx_a.write_symlink("a/b/c/d/e/up", "../../../../..")
        .unwrap();
    tx_a.commit("add root link").unwrap();

    let mut tx_b = store.begin(ws, &br_b, Provenance::system()).unwrap();
    tx_b.write_symlink("escape", "a/b/c/d/e/up/../../../../../../etc/passwd")
        .unwrap();
    tx_b.commit("add target link").unwrap();

    let merge_err = store
        .merge_branches_auto(ws, None, &br_a, &br_b, Provenance::system())
        .expect_err("merging two branches into a chained symlink escape must be rejected");
    assert!(merge_err.to_string().contains("unsafe symlink chain"));
}
