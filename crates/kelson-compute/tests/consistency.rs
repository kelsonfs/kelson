use kelson_compute::{
    ComputeBackend, FirecrackerUblkBackend, GpuLeaseAdvisor, LocalSandboxBackend,
};
use kelson_core::InMemoryObjectStore;
use kelson_core::{BranchName, ComputeSpec, Provenance};
use kelson_fs::{TextEdit, WorkspaceStore};
use kelson_tx::TxStore;
use std::sync::Arc;

#[tokio::test]
async fn divergent_checkpoint_resume_isolates_from_main_and_bash_rollback_works() {
    let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
    let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
    let backend = LocalSandboxBackend::new(ws_store.clone(), Arc::clone(&tx_store));

    let init = ws_store.create_workspace(None).unwrap();
    let ws = init.workspace_id;
    let main = BranchName::main_branch();

    let mut tx0 = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
    tx0.write(
        "config.json",
        b"{\"services\": [\"indexer\", \"api\"]}\n",
        false,
    )
    .unwrap();
    let v1 = tx0.commit("v1 config").unwrap();

    // Attach A at v1, checkpoint A (immutable binding to v1).
    let att_a = backend
        .attach(&ws, &main, ComputeSpec::small_cpu(), false)
        .await
        .unwrap();
    let cp_a = backend
        .checkpoint(&att_a.attachment_id, "s3://mem/att_a.mem")
        .await
        .unwrap();
    backend.release(&att_a.attachment_id).await.unwrap();

    // Offline API edits main from v1 -> v2 (no VM started!).
    let mut tx_off = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
    tx_off
        .edit(
            "config.json",
            &[TextEdit {
                old_text: "\"indexer\", ".to_string(),
                new_text: String::new(),
            }],
        )
        .unwrap();
    let v2 = tx_off.commit("offline remove indexer").unwrap();

    // Resume(A) MUST mount isolated branch rooted at v1 and flag main_diverged=true.
    let resumed = backend.resume(&cp_a).await.unwrap();
    assert!(resumed.main_diverged);
    assert_eq!(resumed.base_version, v1.id);
    assert_ne!(resumed.branch, main);

    let out = backend
        .exec(&resumed.attachment_id, "cat config.json")
        .await
        .unwrap();
    assert!(out.stdout.contains("indexer"));

    // Bash sed -i edit inside resumed VM can be discarded cleanly (fixes rewindFiles blind spot).
    backend
        .exec(
            &resumed.attachment_id,
            "sed 's/api/broken/' config.json > config.json.tmp && mv config.json.tmp config.json",
        )
        .await
        .unwrap();
    let staged = backend.staged_diff(&resumed.attachment_id).await.unwrap();
    assert_eq!(staged.changes.len(), 1);
    backend
        .discard_staged(&resumed.attachment_id)
        .await
        .unwrap();
    let staged_after = backend.staged_diff(&resumed.attachment_id).await.unwrap();
    assert!(staged_after.changes.is_empty());

    // Write result on resumed branch and commit -> main (v2) MUST stay untouched!
    backend
        .exec(&resumed.attachment_id, "echo built > out.txt")
        .await
        .unwrap();
    let res_commit = backend
        .commit_staged(&resumed.attachment_id, "resumed output")
        .await
        .unwrap();
    assert_ne!(res_commit.commit.id, v2.id);
    assert_eq!(
        ws_store
            .read_text(&ws, &ws_store.head(&ws, &main).unwrap(), "config.json")
            .unwrap(),
        "{\"services\": [\"api\"]}\n"
    );
    assert!(
        ws_store
            .read(&ws, &ws_store.head(&ws, &main).unwrap(), "out.txt")
            .is_err()
    );
    backend.release(&resumed.attachment_id).await.unwrap();

    // Attach(W@v2) sees the latest main state cleanly.
    let att_b = backend
        .attach(&ws, &main, ComputeSpec::small_cpu(), false)
        .await
        .unwrap();
    assert!(!att_b.main_diverged);
    let out_b = backend
        .exec(&att_b.attachment_id, "cat config.json")
        .await
        .unwrap();
    assert!(!out_b.stdout.contains("indexer"));
    backend.release(&att_b.attachment_id).await.unwrap();

    // Firecracker plan & GPU approval guard sanity checks.
    let gpu_err = backend
        .attach(&ws, &main, ComputeSpec::gpu("L40S", 1), false)
        .await
        .unwrap_err();
    assert!(gpu_err.to_string().contains("approval"));

    let fc = FirecrackerUblkBackend::default();
    let plan = fc
        .build_launch_plan(
            &ws,
            &v2.id,
            &ComputeSpec::small_cpu(),
            "/dev/ublkb0",
            "ns0",
            "/tmp/vs.sock",
        )
        .unwrap();
    assert_eq!(plan.workspace_drive_override.cache_type, "Writeback");
    assert_eq!(plan.rootfs_drive.cache_type, "Writeback");
    assert!(GpuLeaseAdvisor::should_release(30.0, 4.0, 0.0005, 0.0005));
    assert!(!GpuLeaseAdvisor::should_release(6.0, 4.0, 0.0005, 0.0005));
}
