//! Shared REST API request/response DTOs with OpenAPI 3.1 (`utoipa`) schema derivation.
//!
//! Used by `kelson-server` to generate `/openapi.json` (`docs/openapi.json`) and as the
//! canonical wire contract for Rust, Python, TypeScript, and Go SDKs.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use utoipa::ToSchema;

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ErrorResponse {
    pub error: String,
    pub code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HealthResponse {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kvm_available: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_store: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_store: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute_backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_lease_ms: Option<u64>,
    pub auth_enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct CreateWorkspaceRequest {
    pub workspace_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WorkspaceCreatedResponse {
    pub workspace_id: String,
    pub branch: String,
    pub head: String,
    pub generation: u64,
    pub fence_token: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WorkspaceSummaryDto {
    pub workspace_id: String,
    pub branches: Vec<BranchRefDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BranchRefDto {
    pub workspace_id: String,
    pub branch: String,
    pub head: String,
    pub generation: u64,
    pub fence_token: u64,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeleteResponse {
    pub deleted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branches_removed: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CommitSummaryDto {
    pub id: String,
    pub workspace_id: String,
    pub parents: Vec<String>,
    pub tree_hash: String,
    pub message: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReadFileResponse {
    pub workspace_id: String,
    pub version: String,
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WriteFileRequest {
    pub path: String,
    pub content: String,
    pub branch: Option<String>,
    pub message: Option<String>,
    pub executable: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CommitWriteResponse {
    pub workspace_id: String,
    pub branch: String,
    pub commit: String,
    pub tree_hash: String,
    pub generation: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TextEditDto {
    pub old_text: String,
    pub new_text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EditFileRequest {
    pub path: String,
    pub edits: Vec<TextEditDto>,
    pub branch: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GlobResponse {
    pub workspace_id: String,
    pub version: String,
    pub pattern: String,
    pub matches: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GrepRequest {
    pub pattern: String,
    pub branch: Option<String>,
    pub at: Option<String>,
    pub paths: Option<Vec<String>>,
    pub max_matches: Option<usize>,
    pub smart_case: Option<bool>,
    pub case_insensitive: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GrepMatchDto {
    pub path: String,
    pub line: usize,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GrepResponse {
    pub matches: Vec<GrepMatchDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DiffResponse {
    pub unified_diff: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ForkRequest {
    pub branch: Option<String>,
    pub as_of: Option<String>,
    pub new_branch: Option<String>,
    pub dst_workspace_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MergeRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    pub ours: String,
    pub theirs: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MergeConflictDto {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MergeResponse {
    pub commit: String,
    pub clean: bool,
    pub conflicts: Vec<MergeConflictDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BatchOp {
    Write {
        path: String,
        #[serde(default)]
        content: Option<String>,
        #[serde(default)]
        content_b64: Option<String>,
        #[serde(default)]
        executable: Option<bool>,
    },
    Delete {
        path: String,
        #[serde(default)]
        recursive: Option<bool>,
        #[serde(default)]
        force: Option<bool>,
    },
    Mkdir {
        path: String,
        #[serde(default)]
        recursive: Option<bool>,
    },
    Rename {
        source: String,
        destination: String,
    },
    Symlink {
        path: String,
        target: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FsBatchRequest {
    pub branch: Option<String>,
    pub message: Option<String>,
    pub ops: Vec<BatchOp>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FsBatchResponse {
    pub workspace_id: String,
    pub branch: String,
    pub version: String,
    pub generation: u64,
    pub ops_applied: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ArchiveImportResponse {
    pub workspace_id: String,
    pub branch: String,
    pub version: String,
    pub generation: u64,
    pub files_imported: usize,
    pub symlinks_imported: usize,
    pub dirs_imported: usize,
    pub scratch_skipped: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FsWriteRequest {
    pub path: String,
    pub branch: Option<String>,
    pub content_b64: String,
    pub mode: Option<String>,
    pub executable: Option<bool>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FsWriteResponse {
    pub version: String,
    pub generation: u64,
    pub resolved_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FsTruncateRequest {
    pub path: String,
    pub branch: Option<String>,
    pub size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FsMkdirRequest {
    pub path: String,
    pub branch: Option<String>,
    pub recursive: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FsRenameRequest {
    pub source: String,
    pub destination: String,
    pub branch: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FsRemoveRequest {
    pub path: String,
    pub branch: Option<String>,
    pub recursive: Option<bool>,
    pub force: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FsFlushRequest {
    pub path: String,
    pub branch: Option<String>,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ReadOnlyMount {
    pub host_path: String,
    pub guest_path: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct ComputeAttachRequest {
    pub workspace_id: String,
    pub branch: Option<String>,
    pub image: Option<String>,
    pub vcpu: Option<u32>,
    pub memory_mib: Option<u32>,
    pub network: Option<String>,
    pub allowed_hosts: Option<Vec<String>>,
    pub spec_hint: Option<String>,
    pub approved: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shm_size_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_mounts: Option<Vec<ReadOnlyMount>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct ComputeExecRequest {
    pub workspace_id: String,
    pub branch: Option<String>,
    pub command: Option<String>,
    pub argv: Option<Vec<String>>,
    pub cwd: Option<String>,
    pub env: Option<BTreeMap<String, String>>,
    pub inherit_env: Option<bool>,
    pub timeout_ms: Option<u64>,
    pub commit: Option<bool>,
    pub approved: Option<bool>,
    pub warm_lease_ms: Option<u64>,
    pub image: Option<String>,
    pub vcpu: Option<u32>,
    pub memory_mib: Option<u32>,
    pub network: Option<String>,
    pub allowed_hosts: Option<Vec<String>>,
    pub spec_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shm_size_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_mounts: Option<Vec<ReadOnlyMount>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExecChunkDto {
    pub stream: String,
    pub data_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ComputeExecResponse {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub chunks: Vec<ExecChunkDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub committed_version: Option<String>,
    pub duration_ms: f64,
    pub attach_ms: f64,
    pub warm_lease_hit: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handoff_h1_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handoff_h2_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unified_diff: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_warning: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct ComputeRunRequest {
    pub workspace_id: String,
    pub branch: Option<String>,
    #[serde(alias = "command")]
    pub cmd: String,
    pub commit: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_staged: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_hosts: Option<Vec<String>>,
    pub gpu_type: Option<String>,
    pub approved: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shm_size_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_mounts: Option<Vec<ReadOnlyMount>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ComputeRunResponse {
    pub attachment_id: String,
    pub attach_ms: f64,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub staged_changes: usize,
    pub unified_diff: String,
    pub committed_version: Option<String>,
    pub handoff_h1_ms: Option<f64>,
    pub handoff_h2_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ComputeCheckpointRequest {
    pub attachment_id: String,
    pub snapshot_uri: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ComputeCheckpointResponse {
    pub checkpoint_id: String,
    pub attachment_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ComputeResumeRequest {
    pub checkpoint_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ComputeReleaseRequest {
    pub attachment_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StagedCommitRequest {
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StagedCommitObjectDto {
    pub id: String,
    pub workspace_id: String,
    #[serde(default)]
    pub parents: Vec<String>,
    pub tree_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_manifest_ref: Option<String>,
    pub message: String,
    #[serde(default)]
    pub provenance: serde_json::Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StagedCommitMetricsDto {
    pub handoff_h1_ms: f64,
    pub handoff_h2_ms: f64,
    pub changed_files: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CommitStagedResponse {
    pub commit: StagedCommitObjectDto,
    pub metrics: StagedCommitMetricsDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StagedChangeDto {
    pub path: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StagedReportDto {
    pub changes: Vec<StagedChangeDto>,
    pub unified_diff: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SessionCommitRequestDto {
    pub session_id: String,
    pub entry_id: String,
    pub role: String,
    pub content: String,
    pub documents: Option<BTreeMap<String, serde_json::Value>>,
    pub workspace_id: Option<String>,
    pub version_id: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SessionForkRequestDto {
    pub session_id: String,
    pub as_of_entry: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SessionSummaryDto {
    pub session_id: String,
    pub parent_session_id: Option<String>,
    pub forked_at_entry_id: Option<String>,
    pub entry_count: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditRecordDto {
    pub seq: i64,
    pub session_id: Option<String>,
    pub entry_id: Option<String>,
    pub action: String,
    pub workspace_id: Option<String>,
    pub version_id: Option<String>,
    pub actor: String,
    pub detail_json: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct StartProcessRequest {
    pub workspace_id: String,
    pub branch: Option<String>,
    pub command: Option<String>,
    pub argv: Option<Vec<String>>,
    pub cwd: Option<String>,
    pub env: Option<BTreeMap<String, String>>,
    pub inherit_env: Option<bool>,
    pub expose_ports: Option<Vec<u16>>,
    pub network: Option<String>,
    pub allowed_hosts: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcpu: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shm_size_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProcessSummaryDto {
    pub proc_id: String,
    pub workspace_id: String,
    pub branch: String,
    pub attachment_id: String,
    pub command: String,
    pub pid: Option<u32>,
    pub status: String,
    pub exit_code: Option<i32>,
    pub expose_ports: Vec<u16>,
    #[schema(value_type = BTreeMap<String, String>)]
    pub preview_urls: BTreeMap<u16, String>,
    pub started_at: String,
    pub ended_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProcessListResponse {
    pub processes: Vec<ProcessSummaryDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProcessLogEntryDto {
    pub seq: u64,
    pub stream: String,
    pub data_b64: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProcessLogsResponse {
    pub proc_id: String,
    pub status: String,
    pub exit_code: Option<i32>,
    pub truncated: bool,
    pub entries: Vec<ProcessLogEntryDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StopProcessResponse {
    pub proc_id: String,
    pub stopped: bool,
    pub exit_code: Option<i32>,
    pub committed_version: Option<String>,
    pub handoff_h1_ms: Option<f64>,
    pub handoff_h2_ms: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct PtyTicketRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PtyTicketResponse {
    pub ticket: String,
    pub subprotocol: String,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PreviewSessionRequest {
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PreviewSessionResponse {
    pub proc_id: String,
    pub port: u16,
    pub preview_url: String,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditVerifyResponse {
    pub valid: bool,
    pub count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditListResponse {
    pub records: Vec<AuditRecordDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_before_seq: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct BlockGcSummaryDto {
    pub live_packs_kept: usize,
    pub grace_period_kept: usize,
    pub deleted_packs: usize,
    pub deleted_manifests: usize,
    pub reclaimed_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct GcSweepResponse {
    pub commits_kept: usize,
    pub trees_deleted: usize,
    pub blobs_deleted: usize,
    pub bytes_reclaimed: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_gc: Option<BlockGcSummaryDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ComputeLeaseDto {
    pub workspace_id: String,
    pub branch: String,
    pub attachment_id: String,
    pub base_version: String,
    pub idle_ms: u64,
    pub exec_count: u64,
    pub ttl_ms: u64,
    pub remaining_ttl_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ManualAttachmentDto {
    pub attachment_id: String,
    pub workspace_id: String,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    pub idle_ms: u64,
    pub ttl_ms: u64,
    pub remaining_ttl_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ComputeLeasesResponse {
    pub leases: Vec<ComputeLeaseDto>,
    pub manual_attachments: Vec<ManualAttachmentDto>,
    pub default_ttl_ms: u64,
    pub manual_attach_ttl_ms: u64,
    pub active_count: usize,
    pub backend: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FanoutBranchesRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_branch: Option<String>,
    pub count: usize,
    pub prefix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FanoutBranchItem {
    pub branch: String,
    pub head_version_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FanoutBranchesResponse {
    pub workspace_id: String,
    pub source_branch: String,
    pub source_version_id: String,
    pub branches: Vec<FanoutBranchItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CompareBranchesResponse {
    pub workspace_id: String,
    pub base_branch: String,
    pub head_branch: String,
    pub base_version_id: String,
    pub head_version_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lca_version_id: Option<String>,
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
    pub unified_diff: String,
    pub total_changed_files: usize,
    pub can_fast_forward: bool,
    #[serde(default)]
    pub has_conflicts_preview: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WorkspacePolicyResponse {
    pub workspace_id: String,
    pub scratch_prefixes: Vec<String>,
    pub is_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateWorkspacePolicyRequest {
    pub scratch_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct WorkspaceRollbackRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    pub target_commit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_head: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WorkspaceRollbackResponse {
    pub workspace_id: String,
    pub branch: String,
    pub previous_head: String,
    pub new_head: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpu_and_rollback_dtos_preserve_backward_compatible_serde() {
        let attach: ComputeAttachRequest =
            serde_json::from_str(r#"{"workspace_id":"ws_1"}"#).unwrap();
        assert_eq!(attach.gpu_count, None);
        assert_eq!(attach.shm_size_mib, None);
        assert_eq!(attach.cache_mounts, None);

        let exec_req: ComputeExecRequest =
            serde_json::from_str(r#"{"workspace_id":"ws_1","command":"echo hi"}"#).unwrap();
        assert_eq!(exec_req.gpu_count, None);
        assert_eq!(exec_req.shm_size_mib, None);
        assert_eq!(exec_req.cache_mounts, None);

        let run_req: ComputeRunRequest =
            serde_json::from_str(r#"{"workspace_id":"ws_1","cmd":"pytest"}"#).unwrap();
        assert_eq!(run_req.keep_staged, None);
        assert_eq!(run_req.image, None);
        assert_eq!(run_req.network, None);
        assert_eq!(run_req.allowed_hosts, None);
        assert_eq!(run_req.gpu_count, None);
        assert_eq!(run_req.shm_size_mib, None);
        assert_eq!(run_req.cache_mounts, None);

        let proc_req: StartProcessRequest =
            serde_json::from_str(r#"{"workspace_id":"ws_1","command":"vllm serve"}"#).unwrap();
        assert_eq!(proc_req.spec_hint, None);
        assert_eq!(proc_req.gpu_type, None);
        assert_eq!(proc_req.gpu_count, None);
        assert_eq!(proc_req.shm_size_mib, None);
        assert_eq!(proc_req.approved, None);

        let exec_resp: ComputeExecResponse = serde_json::from_str(
            r#"{"status":"exited","chunks":[],"duration_ms":1.0,"attach_ms":2.0,"warm_lease_hit":false}"#,
        )
        .unwrap();
        assert_eq!(exec_resp.unified_diff, None);
        assert_eq!(exec_resp.scratch_warning, None);

        let rb_req: WorkspaceRollbackRequest =
            serde_json::from_str(r#"{"target_commit":"abc123"}"#).unwrap();
        assert_eq!(rb_req.branch, None);
        assert_eq!(rb_req.target_commit, "abc123");
        assert_eq!(rb_req.expected_head, None);

        let rb_resp = WorkspaceRollbackResponse {
            workspace_id: "ws_1".into(),
            branch: "main".into(),
            previous_head: "v2".into(),
            new_head: "v1".into(),
        };
        let encoded = serde_json::to_string(&rb_resp).unwrap();
        let decoded: WorkspaceRollbackResponse = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.new_head, "v1");

        let staged = CommitStagedResponse {
            commit: StagedCommitObjectDto {
                id: "v3".into(),
                workspace_id: "ws_1".into(),
                parents: vec!["v2".into()],
                tree_hash: "t3".into(),
                block_manifest_ref: None,
                message: "commit staged".into(),
                provenance: serde_json::json!({}),
                created_at: "2026-12-30T00:00:00Z".into(),
            },
            metrics: StagedCommitMetricsDto {
                handoff_h1_ms: 1.5,
                handoff_h2_ms: 3.0,
                changed_files: 2,
            },
            scratch_warning: Some("overflow".into()),
        };
        let staged_json = serde_json::to_string(&staged).unwrap();
        assert!(staged_json.contains("\"scratch_warning\":\"overflow\""));
        let decoded_staged: CommitStagedResponse = serde_json::from_str(&staged_json).unwrap();
        assert_eq!(decoded_staged.commit.id, "v3");
        assert_eq!(decoded_staged.metrics.changed_files, 2);
    }
}
