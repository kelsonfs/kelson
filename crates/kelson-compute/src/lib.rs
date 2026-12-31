//! On-demand Compute layer implementing:
//! - Explicit distinction between `resume(checkpoint_id)` (mounts isolated branch rooted at
//!   bound `W@v1`, never silently overwriting evolved `W@v2`) and `attach(W@head, spec)`.
//! - `LocalSandboxBackend`: runnable host-process sandbox with real shell/argv execution,
//!   process-group kill on timeout/abort, staged diffing (shell mutations including `sed -i`
//!   can be committed or rolled back cleanly), and precise attach / H1 / H2 handoff timing.
//! - `FirecrackerUblkBackend`: production KVM adapter generating compliant Firecracker
//!   configs (`cache_type: "Writeback"`, placeholder `/dev/vdb` + `drive_overrides` bound
//!   to a host `ublk` device at snapshot restore time) plus
//!   `GpuLeaseAdvisor` for Cloud Hypervisor + VFIO 1G hugepage GPU lease pools.

pub mod checkpoint;
pub mod docker;
pub mod egress_proxy;
pub mod firecracker;
pub mod firecracker_runtime;
pub mod local;
pub mod router;
pub mod scratch_block;
pub mod ublk_tiered;

pub use checkpoint::{
    MemRestoreStats, MemUploadStats, VmCheckpointManifest, blake3_file_hex,
    checkpoint_manifest_key, checkpoint_vmstate_key, chunk_and_upload_vm_mem, download_vmstate,
    load_checkpoint_manifest, materialize_vm_mem_from_manifest, save_checkpoint_manifest,
    upload_vmstate,
};
pub use docker::{DockerSandboxBackend, GpuAllocationGuard, GpuDevice, GpuDevicePool, has_docker};
pub use egress_proxy::{
    BodyInspectionMode, EgressDeny, EgressHttpHeaders, EgressHttpRequest, EgressProxy,
    EgressProxyConfig, EgressRequestHook, build_ca_bundle_with_extra_pem, expand_allowlist,
    is_blocked_ip, is_host_allowed,
};
pub use firecracker::{
    CloudHypervisorGpuPlan, FirecrackerApiClient, FirecrackerDriveConfig, FirecrackerLaunchPlan,
    FirecrackerUblkBackend, GpuLeaseAdvisor, VsockHostClient, VsockSession, has_kvm,
    spawn_firecracker_in_mount_ns,
};
pub use firecracker_runtime::{
    CheckpointResult, CommitTieredResult, FirecrackerComputeBackend, FirecrackerRuntimeConfig,
    FirecrackerTieredConfig, FirecrackerTieredEngine, FirecrackerTieredSession,
    PendingChunkOverlay, VsockEgressConfig, build_dual_drive_overrides, build_dual_machine_config,
    compute_tiered_template_key,
};
pub use local::{
    LocalSandboxBackend, default_safe_path, is_server_secret_env_key, prune_workspace_scratch_dir,
};
pub use router::RouterComputeBackend;
pub use scratch_block::{
    SCRATCH_OVERFLOW_ERR_PREFIX, ScratchBlockOutcome, ScratchSnapshotOutcome,
    format_block_manifest_ref, is_scratch_overflow_error, parse_block_manifest_ref,
    restore_scratch_from_block, scratch_vol_id, snapshot_dir_scratch_to_block,
    snapshot_dir_scratch_to_block_graceful, snapshot_dir_scratch_to_block_with_state_symlinks,
    snapshot_dir_scratch_to_block_with_state_symlinks_graceful, snapshot_ext4_scratch_to_block,
    snapshot_ext4_scratch_to_block_graceful, snapshot_ext4_scratch_to_block_with_state_symlinks,
    snapshot_ext4_scratch_to_block_with_state_symlinks_graceful,
    synthesize_ext4_fixed_size_with_scratch,
};
pub use ublk_tiered::{
    BindTieredRequest, BindTieredResult, CommitCowResult, PairedBindResult,
    TieredChunkReadProvider, UblkSlotStatus, UblkTieredDaemonConfig, UblkTieredDaemonHandle,
    UblkTieredPoolClient, UblkTieredSlotStats, UblkTieredStatsResponse, UblkTieredStatusResponse,
    build_ublkd_tiered_args, create_empty_tiered_manifest, ingest_dir_to_tiered_manifest,
    ingest_dir_to_tiered_manifest_with_owner, manifest_to_sparse_chunk_map, open_zero_vm_volume,
    scratch_slot_index, source_slot_index, spawn_ublkd_tiered,
};

use kelson_core::{
    AttachmentId, BranchName, ComputeSpec, Result, SnapshotId, VersionId, WorkspaceId,
};
use kelson_fs::{Commit, StagedChange};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: f64,
}

#[derive(Debug, Clone)]
pub enum ExecCommand {
    Shell(String),
    Argv(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct ExecSpec {
    pub command: ExecCommand,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub inherit_env: bool,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecStream {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone)]
pub struct ExecChunk {
    pub stream: ExecStream,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum ExecStatus {
    Exited(i32),
    Timeout,
    SpawnError(String),
}

#[derive(Debug, Clone)]
pub struct ExecDetailedResult {
    pub status: ExecStatus,
    pub chunks: Vec<ExecChunk>,
    pub duration_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentHandle {
    pub attachment_id: AttachmentId,
    pub workspace_id: WorkspaceId,
    pub branch: BranchName,
    pub base_version: VersionId,
    pub spec: ComputeSpec,
    pub attach_ms: f64,
    /// True when resumed from a checkpoint whose bound version `v1` lagged behind `main`.
    pub main_diverged: bool,
    pub isolated_from_checkpoint: Option<SnapshotId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffMetrics {
    /// Local visibility & staging completion (VM ready to destroy).
    pub handoff_h1_ms: f64,
    /// Persistent commit completed into object store / commit DAG.
    pub handoff_h2_ms: f64,
    pub changed_files: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitAttachmentResult {
    pub commit: Commit,
    pub metrics: HandoffMetrics,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedReport {
    pub changes: Vec<StagedChange>,
    pub unified_diff: String,
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait ComputeBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;

    fn attach<'a>(
        &'a self,
        ws_id: &'a WorkspaceId,
        branch: &'a BranchName,
        spec: ComputeSpec,
        approved: bool,
    ) -> BoxFuture<'a, Result<AttachmentHandle>>;

    fn resume<'a>(
        &'a self,
        checkpoint_id: &'a SnapshotId,
    ) -> BoxFuture<'a, Result<AttachmentHandle>>;

    /// Inspects checkpoint metadata to determine whether `checkpoint_id` requires a GPU backend
    /// (`Ok(Some(true))` = GPU, `Ok(Some(false))` = CPU, `Ok(None)` = backend cannot inspect).
    fn checkpoint_requires_gpu(&self, _checkpoint_id: &SnapshotId) -> Result<Option<bool>> {
        Ok(None)
    }

    fn exec<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        cmd: &'a str,
    ) -> BoxFuture<'a, Result<ExecResult>>;

    fn exec_detailed<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        spec: ExecSpec,
    ) -> BoxFuture<'a, Result<ExecDetailedResult>>;

    fn exec_stream<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        spec: ExecSpec,
        tx: tokio::sync::mpsc::Sender<ExecChunk>,
    ) -> BoxFuture<'a, Result<ExecDetailedResult>> {
        Box::pin(async move {
            let mut res = self.exec_detailed(attachment_id, spec).await?;
            for chunk in res.chunks.drain(..) {
                if tx.send(chunk).await.is_err() {
                    break;
                }
            }
            Ok(res)
        })
    }

    fn workdir_path(&self, _attachment_id: &AttachmentId) -> Option<std::path::PathBuf> {
        None
    }

    /// Returns the backing container name or ID for container-based backends (e.g. Docker),
    /// enabling `docker exec -it` PTYs and in-container background processes without exposing
    /// host bind-mount paths.
    fn container_ref(&self, _attachment_id: &AttachmentId) -> Option<String> {
        None
    }

    /// Returns true if this backend supports interactive PTY sessions (either host PTYs via
    /// `workdir_path` or container PTYs via `container_ref`).
    fn supports_interactive_pty(&self) -> bool {
        false
    }

    /// Returns true when this attachment experienced an exec timeout or other taint and should
    /// be recycled rather than reused via a warm lease.
    fn is_attachment_dirty(&self, _attachment_id: &AttachmentId) -> bool {
        false
    }

    /// Returns and clears the most recent scratch snapshot warning recorded for `attachment_id`
    /// (e.g., when a scratch subtree exceeded the 256 MiB / 64 MiB block snapshot cap and degraded
    /// gracefully to host-cached scratch).
    fn take_scratch_warning(&self, _attachment_id: &AttachmentId) -> Option<String> {
        None
    }

    /// Registers or clears an optional [`EgressRequestHook`] applied to `EgressAllowlist`
    /// proxies managed by this compute backend.
    fn set_egress_hook(&self, _hook: Option<Arc<dyn EgressRequestHook>>) {}

    fn staged_diff<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
    ) -> BoxFuture<'a, Result<StagedReport>>;

    fn commit_staged<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        message: &'a str,
    ) -> BoxFuture<'a, Result<CommitAttachmentResult>>;

    /// Commits staged mutations only if changes exist, returning `Ok(None)` when clean.
    /// Avoids double full-tree read/hash passes (`staged_diff()` followed by `commit_staged()`).
    fn commit_staged_if_dirty<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        message: &'a str,
    ) -> BoxFuture<'a, Result<Option<CommitAttachmentResult>>>;

    fn discard_staged<'a>(&'a self, attachment_id: &'a AttachmentId) -> BoxFuture<'a, Result<()>>;

    fn checkpoint<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        snapshot_uri: &'a str,
    ) -> BoxFuture<'a, Result<SnapshotId>>;

    fn release<'a>(&'a self, attachment_id: &'a AttachmentId) -> BoxFuture<'a, Result<()>>;
}
