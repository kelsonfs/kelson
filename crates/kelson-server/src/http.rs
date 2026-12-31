use crate::archive::{export_tar_bytes, import_tar_bytes};
use crate::auth::{extract_client_ip, is_request_https};
use crate::extensions::{AuthDecision, AuthPrincipal, AuthRole as Role, UsageEvent};
use crate::lease::SpecFingerprint;
use crate::observability::{
    PROMETHEUS_CONTENT_TYPE, SubjectSlot, render_prometheus_async,
    request_id_and_logging_middleware, wants_prometheus,
};
use crate::process::process_term_grace;
use crate::state::{AppState, PtyTicketError, owner_partition_key};
use axum::{
    Extension, Json, Router,
    body::{Body, Bytes},
    extract::{
        ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, Query, Request, State,
        ws::{Message as AxumWsMessage, WebSocket as AxumWebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{any, delete, get, post, put},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use futures_util::{
    SinkExt, StreamExt as _,
    stream::{self, Stream},
};
use kelson_api_types::{
    ArchiveImportResponse, AuditListResponse, AuditRecordDto, AuditVerifyResponse, BatchOp,
    BranchRefDto, CommitStagedResponse, CommitSummaryDto, CommitWriteResponse,
    CompareBranchesResponse, ComputeAttachRequest, ComputeCheckpointRequest,
    ComputeCheckpointResponse, ComputeExecRequest, ComputeExecResponse, ComputeLeaseDto,
    ComputeLeasesResponse, ComputeReleaseRequest, ComputeResumeRequest, ComputeRunRequest,
    ComputeRunResponse, CreateWorkspaceRequest, DeleteResponse, DiffResponse, EditFileRequest,
    ErrorResponse, ExecChunkDto, FanoutBranchItem, FanoutBranchesRequest, FanoutBranchesResponse,
    ForkRequest, FsBatchRequest, FsBatchResponse, FsFlushRequest, FsMkdirRequest, FsRemoveRequest,
    FsRenameRequest, FsTruncateRequest, FsWriteRequest, FsWriteResponse, GlobResponse,
    GrepMatchDto, GrepRequest, GrepResponse, HealthResponse, ManualAttachmentDto, MergeConflictDto,
    MergeRequest, MergeResponse, PreviewSessionRequest, PreviewSessionResponse,
    ProcessListResponse, ProcessLogEntryDto, ProcessLogsResponse, ProcessSummaryDto,
    PtyTicketRequest, PtyTicketResponse, ReadFileResponse, ReadOnlyMount as ApiReadOnlyMount,
    SessionCommitRequestDto, SessionForkRequestDto, SessionSummaryDto, StagedChangeDto,
    StagedCommitMetricsDto, StagedCommitObjectDto, StagedCommitRequest, StagedReportDto,
    StartProcessRequest, StopProcessResponse, TextEditDto, UpdateWorkspacePolicyRequest,
    WorkspaceCreatedResponse, WorkspacePolicyResponse, WorkspaceRollbackRequest,
    WorkspaceRollbackResponse, WorkspaceSummaryDto, WriteFileRequest,
};
use kelson_compute::{ComputeBackend, ExecCommand, ExecSpec, ExecStatus, ExecStream};
use kelson_core::{
    Actor, AttachmentId, BranchName, ComputeSpec, EntryId, KelsonError, NetworkMode, Provenance,
    SessionId, SnapshotId, SubtreeClass, VersionId, WorkspaceId,
    types::ReadOnlyMount as CoreReadOnlyMount, validate_identifier,
};
use kelson_fs::{
    Commit, FileEntry, FileTree, FsResolveError, GrepOptions, MAX_FILE_BYTES, ResolvedKind,
    TextEdit, WorkspaceStore, WorkspaceTx, extract_scratch_prefixes, normalize_dir_path,
    normalize_rel_path, subtree_policy_from_prefixes,
};
use kelson_tx::{SessionCommitRequest, TranscriptEntry};
use rmcp::transport::streamable_http_server::session::{
    SessionManager as McpSessionManager, local::LocalSessionManager as McpLocalSessionManager,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::broadcast::error::RecvError;
use tokio_util::sync::CancellationToken;
use utoipa::{
    Modify, OpenApi,
    openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme},
};

const UI_HTML: &str = include_str!("ui.html");
const PREVIEW_COOKIE_NAME: &str = "kelson_preview";
const MAX_SSE_CHANNEL_CAPACITY: usize = 256;

#[derive(Clone, Copy)]
struct Authenticated(bool);

#[derive(Clone)]
struct PtyAuthSubprotocol(String);

#[derive(Clone)]
struct SubdomainPreviewTarget {
    ws_id: WorkspaceId,
    port: u16,
}

fn validate_ws_id(raw: &str) -> std::result::Result<WorkspaceId, ApiError> {
    validate_identifier("workspace_id", raw, false)?;
    Ok(WorkspaceId::new(raw))
}

fn validate_branch_opt(raw: Option<String>) -> std::result::Result<BranchName, ApiError> {
    match raw {
        Some(b) => {
            validate_identifier("branch", &b, true)?;
            Ok(BranchName::new(b))
        }
        None => Ok(BranchName::main_branch()),
    }
}

async fn run_blocking<F, T>(f: F) -> std::result::Result<T, ApiError>
where
    F: FnOnce() -> std::result::Result<T, ApiError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(ApiError::internal)?
}

fn percent_encode_header(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if (0x21..=0x7E).contains(&b) && b != b'%' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn sanitize_header_filename(input: &str) -> String {
    input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

const MAX_VCPU: u32 = 32;
const MAX_MEMORY_MIB: u32 = 65_536;
const MAX_GPU_COUNT: u32 = 8;
const MAX_SHM_SIZE_MIB: u32 = 65_536;

fn validate_cache_mount(
    mount: &ApiReadOnlyMount,
) -> std::result::Result<CoreReadOnlyMount, ApiError> {
    let host = mount.host_path.trim();
    let guest = mount.guest_path.trim();
    for (label, p) in [("host_path", host), ("guest_path", guest)] {
        if p.is_empty()
            || !p.starts_with('/')
            || p.contains('\0')
            || p.contains('\n')
            || p.contains('\r')
            || p.contains(':')
            || p.split('/').any(|seg| seg == "..")
        {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                format!("invalid cache mount {label}: '{p}'"),
            ));
        }
    }
    if guest == "/" || guest == "/workspace" || guest.starts_with("/workspace/") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            format!("cache mount guest_path '{guest}' cannot target '/' or '/workspace'"),
        ));
    }
    Ok(CoreReadOnlyMount {
        host_path: host.to_string(),
        guest_path: guest.to_string(),
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_compute_spec(
    ws_id: &WorkspaceId,
    image: Option<String>,
    vcpu: Option<u32>,
    memory_mib: Option<u32>,
    network: Option<String>,
    allowed_hosts: Option<Vec<String>>,
    spec_hint: Option<String>,
    gpu_type: Option<String>,
    gpu_count: Option<u32>,
    shm_size_mib: Option<u32>,
    cache_mounts: Option<Vec<ApiReadOnlyMount>>,
) -> std::result::Result<(ComputeSpec, bool), ApiError> {
    let is_default = image.is_none()
        && vcpu.is_none()
        && memory_mib.is_none()
        && network.is_none()
        && allowed_hosts.is_none()
        && spec_hint.is_none()
        && gpu_type.is_none()
        && gpu_count.is_none()
        && shm_size_mib.is_none()
        && cache_mounts.as_ref().is_none_or(|m| m.is_empty());

    let mut spec = if let Some(gt) = gpu_type.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        ComputeSpec::gpu(gt, gpu_count.unwrap_or(1))
    } else {
        match spec_hint.as_deref().map(str::trim) {
            None | Some("") | Some("small") | Some("small_cpu") => ComputeSpec::small_cpu(),
            Some("large") => {
                let mut s = ComputeSpec::small_cpu();
                s.vcpu = 4;
                s.memory_mib = 8192;
                s
            }
            Some("gpu") => ComputeSpec::gpu("L40S", gpu_count.unwrap_or(1)),
            Some(other) => {
                if let Some(gt) = other.strip_prefix("gpu:") {
                    if gt.trim().is_empty() {
                        return Err(ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "invalid",
                            "gpu spec_hint requires a non-empty GPU type (e.g. gpu:l4)",
                        ));
                    }
                    ComputeSpec::gpu(gt.trim(), gpu_count.unwrap_or(1))
                } else {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid",
                        format!(
                            "invalid spec_hint '{other}' (valid: small, small_cpu, large, gpu, gpu:<type>)"
                        ),
                    ));
                }
            }
        }
    };
    if let Some(gc) = gpu_count {
        if gc == 0 || gc > MAX_GPU_COUNT {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                format!("gpu_count must be between 1 and {MAX_GPU_COUNT} (got {gc})"),
            ));
        }
        if let Some(ref mut g) = spec.gpu {
            g.count = gc;
        } else {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                "gpu_count requires spec_hint='gpu' (or 'gpu:<type>') or gpu_type",
            ));
        }
    }
    if let Some(img) = image.filter(|s| !s.trim().is_empty()) {
        spec.image = img;
    }
    if let Some(c) = vcpu {
        if c == 0 || c > MAX_VCPU {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                format!("vcpu must be between 1 and {MAX_VCPU} (got {c})"),
            ));
        }
        spec.vcpu = c;
    }
    if let Some(m) = memory_mib {
        if m > MAX_MEMORY_MIB {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                format!("memory_mib exceeds maximum allowed ({MAX_MEMORY_MIB})"),
            ));
        }
        spec.memory_mib = m.max(64);
    }
    if let Some(shm) = shm_size_mib {
        if shm == 0 || shm > MAX_SHM_SIZE_MIB {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                format!("shm_size_mib must be between 1 and {MAX_SHM_SIZE_MIB} (got {shm})"),
            ));
        }
        spec.shm_size_mib = Some(shm);
    }
    if let Some(mounts) = cache_mounts {
        let mut validated = Vec::with_capacity(mounts.len());
        for m in &mounts {
            validated.push(validate_cache_mount(m)?);
        }
        spec.cache_mounts = validated;
    }
    if let Some(net) = network.as_deref() {
        spec.network = match net.trim().to_ascii_lowercase().as_str() {
            "none" | "" => NetworkMode::None,
            "full" => NetworkMode::Full,
            "egress_allowlist" | "allowlist" => NetworkMode::EgressAllowlist,
            other => {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    format!("invalid network mode: {other} (valid: none, egress_allowlist, full)"),
                ));
            }
        };
    }
    if let Some(hosts) = allowed_hosts {
        spec.allowed_hosts = hosts;
    }
    spec.egress_hook_context = Some(ws_id.0.clone());
    Ok((spec, is_default))
}

fn validate_network_policy_for_backend(
    backend_name: &str,
    explicit_network: Option<&str>,
    spec: &ComputeSpec,
) -> std::result::Result<(), ApiError> {
    if !backend_name.eq_ignore_ascii_case("local") {
        return Ok(());
    }
    let has_explicit = explicit_network.is_some_and(|s| !s.trim().is_empty());
    if spec.network == NetworkMode::EgressAllowlist {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "network_isolation_unsupported",
            "network policy 'egress_allowlist' cannot be enforced on the unsandboxed 'local' compute backend; restart Kelson with --compute-backend docker or --compute-backend firecracker-ublk",
        ));
    }
    if has_explicit && spec.network == NetworkMode::None {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "network_isolation_unsupported",
            "network policy 'none' cannot be enforced on the unsandboxed 'local' compute backend; omit 'network' for unsandboxed local execution or restart Kelson with --compute-backend docker or --compute-backend firecracker-ublk",
        ));
    }
    Ok(())
}

fn check_compute_approval(
    state: &AppState,
    principal: &AuthPrincipal,
    spec: &ComputeSpec,
    approved: bool,
    action: &str,
) -> std::result::Result<(), ApiError> {
    if !spec.approval_required {
        return Ok(());
    }
    if !approved {
        return Err(ApiError::new(
            StatusCode::PRECONDITION_REQUIRED,
            "approval_required",
            "GPU compute attach requires explicit approval (re-call with approved=true after confirmation)",
        ));
    }
    if state.auth_enabled() {
        let writer_allowed = std::env::var("KELSON_ALLOW_WRITER_GPU_APPROVAL")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"));
        if !writer_allowed && !principal.is_admin() {
            state.metrics.record_auth_failure();
            state.record_audit_best_effort(
                "auth.forbidden",
                Actor::System,
                None,
                None,
                serde_json::json!({
                    "subject": principal.subject,
                    "role": principal.role.as_str(),
                    "action": action,
                    "reason": "GPU/approval-required compute approval requires admin role",
                }),
            );
            return Err(ApiError::forbidden(
                "GPU/approval-required compute requires admin role to set approved=true (set KELSON_ALLOW_WRITER_GPU_APPROVAL=1 to allow writers)",
            ));
        }
    }
    Ok(())
}

struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    www_authenticate: Option<String>,
    retry_after: Option<u64>,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            www_authenticate: None,
            retry_after: None,
        }
    }

    fn unauthorized_with_challenge(message: impl Into<String>, challenge: String) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code: "unauthorized",
            message: message.into(),
            www_authenticate: Some(challenge),
            retry_after: None,
        }
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message)
    }

    fn rate_limited(retry_after_secs: u64) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "rate_limited",
            message: "rate limit exceeded".to_string(),
            www_authenticate: None,
            retry_after: Some(retry_after_secs.max(1)),
        }
    }

    fn internal(err: impl std::fmt::Display) -> Self {
        tracing::error!(error = %err, "kelson internal error");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "internal server error",
        )
    }
}

fn sanitize_docker_image_ref_for_error(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '\'' | '"' | '`' | ',' | ':' | ';'));
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.starts_with('/') {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':' | b'@'))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn extract_docker_image_name(raw: &str) -> Option<String> {
    if let Some(idx) = raw.find("Docker image '") {
        let rest = &raw[idx + "Docker image '".len()..];
        if let Some(end) = rest.find('\'')
            && let Some(clean) = sanitize_docker_image_ref_for_error(&rest[..end])
        {
            return Some(clean);
        }
    }
    if let Some(idx) = raw.find("Unable to find image '") {
        let rest = &raw[idx + "Unable to find image '".len()..];
        if let Some(end) = rest.find('\'')
            && let Some(clean) = sanitize_docker_image_ref_for_error(&rest[..end])
        {
            return Some(clean);
        }
    }
    if let Some(idx) = raw.find("manifest for ") {
        let rest = &raw[idx + "manifest for ".len()..];
        if let Some(tok) = rest.split_whitespace().next()
            && let Some(clean) = sanitize_docker_image_ref_for_error(tok)
        {
            return Some(clean);
        }
    }
    if let Some(idx) = raw.find("pull access denied for ") {
        let rest = &raw[idx + "pull access denied for ".len()..];
        if let Some(tok) = rest.split([' ', ',', '\n', '\r']).next()
            && let Some(clean) = sanitize_docker_image_ref_for_error(tok)
        {
            return Some(clean);
        }
    }
    None
}

fn classify_docker_image_error(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();
    let is_image_err = lower.contains("pull access denied")
        || lower.contains("manifest unknown")
        || lower.contains("unable to find image")
        || lower.contains("repository does not exist")
        || lower.contains("no such image")
        || lower.contains("could not be found or pulled")
        || lower.contains("failed to pull")
        || lower.contains("invalid reference format")
        || lower.contains("name unknown")
        || lower.contains("requested access to the resource is denied")
        || (lower.contains("manifest for ") && lower.contains("not found"))
        || (lower.contains("docker") && lower.contains("not found") && lower.contains("image"));
    if !is_image_err {
        return None;
    }
    if let Some(img) = extract_docker_image_name(raw) {
        Some(format!(
            "Docker image '{img}' could not be found or pulled (check image name/tag or pull it locally)"
        ))
    } else {
        Some(
            "Docker image could not be found or pulled (check the --image name/tag or pull it locally)"
                .to_string(),
        )
    }
}

impl From<KelsonError> for ApiError {
    fn from(value: KelsonError) -> Self {
        let msg = value.to_string();
        let (status, code) = match value {
            KelsonError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            KelsonError::AlreadyExists(_) => (StatusCode::CONFLICT, "already_exists"),
            KelsonError::Conflict(_) => (StatusCode::CONFLICT, "cas_conflict"),
            KelsonError::StaleFenceToken { .. } => (StatusCode::CONFLICT, "stale_fence_token"),
            KelsonError::ApprovalRequired(_) => {
                (StatusCode::PRECONDITION_REQUIRED, "approval_required")
            }
            KelsonError::InvalidArgument(ref s) if s.contains("concurrent_vm_limit_exceeded") => (
                StatusCode::TOO_MANY_REQUESTS,
                "concurrent_vm_limit_exceeded",
            ),
            KelsonError::InvalidArgument(ref s) if s.contains("quota_exceeded") => {
                (StatusCode::FORBIDDEN, "quota_exceeded")
            }
            KelsonError::InvalidArgument(ref s) if s.contains("is_directory") => {
                (StatusCode::BAD_REQUEST, "is_directory")
            }
            KelsonError::InvalidArgument(ref s) if s.contains("not_directory") => {
                (StatusCode::BAD_REQUEST, "not_directory")
            }
            KelsonError::InvalidArgument(ref raw) => {
                if let Some(clean_msg) = classify_docker_image_error(raw) {
                    tracing::warn!(error = %raw, "docker image error mapped to HTTP 422");
                    return Self::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid_image", clean_msg);
                }
                (StatusCode::BAD_REQUEST, "invalid")
            }
            KelsonError::ExternalTool(ref raw) => {
                if let Some(clean_msg) = classify_docker_image_error(raw) {
                    tracing::warn!(error = %raw, "docker image error mapped to HTTP 422");
                    return Self::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid_image", clean_msg);
                }
                return Self::internal(msg);
            }
            _ => return Self::internal(msg),
        };
        Self::new(status, code, msg)
    }
}

impl From<FsResolveError> for ApiError {
    fn from(value: FsResolveError) -> Self {
        let msg = value.to_string();
        let (status, code) = match value {
            FsResolveError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            FsResolveError::NotDirectory(_) => (StatusCode::BAD_REQUEST, "not_directory"),
            FsResolveError::IsDirectory(_) => (StatusCode::BAD_REQUEST, "is_directory"),
            FsResolveError::Invalid(_) => (StatusCode::BAD_REQUEST, "invalid"),
        };
        Self::new(status, code, msg)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut resp = (
            self.status,
            Json(ErrorResponse {
                error: self.message,
                code: self.code.to_string(),
            }),
        )
            .into_response();
        if let Some(ref challenge) = self.www_authenticate
            && let Ok(hv) = HeaderValue::from_str(challenge)
        {
            resp.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
        }
        if let Some(secs) = self.retry_after
            && let Ok(hv) = HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, hv);
        }
        resp
    }
}

type ApiResult<T> = std::result::Result<Json<T>, ApiError>;

fn check_principal_scope(
    state: &AppState,
    principal: &AuthPrincipal,
    required: Role,
    ws_id: Option<&str>,
    action: &str,
) -> std::result::Result<(), ApiError> {
    let err_reason = if !principal.allows_role(required) {
        Some(format!(
            "role '{}' lacks required '{}' permission",
            principal.role, required
        ))
    } else if let Some(ws) = ws_id
        && !state.authorize_workspace(principal, ws, required)
    {
        Some(format!(
            "subject '{}' is not authorized for workspace '{ws}'",
            principal.subject
        ))
    } else {
        None
    };
    if let Some(reason) = err_reason {
        state.metrics.record_auth_failure();
        let ws_obj = ws_id.map(WorkspaceId::new);
        state.record_audit_best_effort(
            "auth.forbidden",
            Actor::System,
            None,
            ws_obj.as_ref(),
            serde_json::json!({
                "subject": principal.subject,
                "role": principal.role.as_str(),
                "action": action,
                "reason": reason,
            }),
        );
        return Err(ApiError::forbidden(reason));
    }
    Ok(())
}

struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        if let Some(components) = openapi.components.as_mut() {
            components.add_security_scheme(
                "bearerAuth",
                SecurityScheme::Http(
                    HttpBuilder::new()
                        .scheme(HttpAuthScheme::Bearer)
                        .bearer_format("API key")
                        .build(),
                ),
            );
        }
    }
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Kelson API",
        version = "0.1.0",
        description = "Versioned workspaces and on-demand microVM compute for AI agents."
    ),
    modifiers(&SecurityAddon),
    security(("bearerAuth" = [])),
    paths(
        health,
        readyz,
        metrics,
        metrics_prometheus,
        storage_stats,
        audit_verify,
        list_workspaces,
        create_workspace,
        delete_workspace,
        get_head,
        list_branches,
        delete_branch,
        commit_log,
        list_files,
        glob_files,
        read_file,
        write_file,
        edit_file,
        grep_files,
        diff_commits,
        diff_git_patch,
        fork_workspace,
        fanout_branches,
        compare_branches,
        get_workspace_policy,
        update_workspace_policy,
        merge_branches,
        rollback_branch,
        import_archive,
        export_archive,
        fs_stat,
        fs_canonical,
        fs_read,
        fs_write,
        fs_write_blob,
        fs_batch,
        fs_truncate,
        fs_mkdir,
        fs_rename,
        fs_remove,
        fs_listdir,
        fs_tree,
        fs_flush,
        fs_watch,
        compute_list_leases,
        compute_evict_lease,
        compute_attach,
        compute_exec,
        compute_exec_stream,
        compute_run,
        compute_checkpoint,
        compute_resume,
        compute_release,
        compute_staged_diff,
        compute_staged_commit,
        compute_staged_discard,
        start_process,
        list_processes,
        process_logs,
        stop_process,
        create_preview_session,
        compute_pty_ticket,
        compute_pty,
        session_commit,
        session_fork,
        list_sessions,
        list_audit,
        crate::receipt::http_list_receipts,
        crate::receipt::http_get_receipt,
        crate::receipt::http_verify_receipt,
    ),
    components(schemas(
        ErrorResponse,
        HealthResponse,
        AuditVerifyResponse,
        AuditListResponse,
        ComputeLeaseDto,
        ManualAttachmentDto,
        ComputeLeasesResponse,
        CreateWorkspaceRequest,
        WorkspaceCreatedResponse,
        WorkspaceSummaryDto,
        BranchRefDto,
        DeleteResponse,
        CommitSummaryDto,
        ReadFileResponse,
        WriteFileRequest,
        CommitWriteResponse,
        TextEditDto,
        EditFileRequest,
        GlobResponse,
        GrepRequest,
        GrepMatchDto,
        GrepResponse,
        DiffResponse,
        ForkRequest,
        FanoutBranchesRequest,
        FanoutBranchItem,
        FanoutBranchesResponse,
        CompareBranchesResponse,
        WorkspacePolicyResponse,
        UpdateWorkspacePolicyRequest,
        MergeConflictDto,
        MergeRequest,
        MergeResponse,
        WorkspaceRollbackRequest,
        WorkspaceRollbackResponse,
        BatchOp,
        FsBatchRequest,
        FsBatchResponse,
        ArchiveImportResponse,
        FsWriteRequest,
        FsWriteResponse,
        FsTruncateRequest,
        FsMkdirRequest,
        FsRenameRequest,
        FsRemoveRequest,
        FsFlushRequest,
        ApiReadOnlyMount,
        ComputeAttachRequest,
        ComputeExecRequest,
        ExecChunkDto,
        ComputeExecResponse,
        ComputeRunRequest,
        ComputeRunResponse,
        ComputeCheckpointRequest,
        ComputeCheckpointResponse,
        ComputeResumeRequest,
        ComputeReleaseRequest,
        StagedCommitRequest,
        StagedCommitObjectDto,
        StagedCommitMetricsDto,
        CommitStagedResponse,
        StagedChangeDto,
        StagedReportDto,
        StartProcessRequest,
        ProcessSummaryDto,
        ProcessListResponse,
        ProcessLogEntryDto,
        ProcessLogsResponse,
        StopProcessResponse,
        PtyTicketRequest,
        PtyTicketResponse,
        PreviewSessionRequest,
        PreviewSessionResponse,
        SessionCommitRequestDto,
        SessionForkRequestDto,
        SessionSummaryDto,
        AuditRecordDto,
        crate::receipt::ExecutionReceiptV1,
        crate::receipt::SignedExecutionReceipt,
        crate::receipt::ReceiptVerifyReport,
        crate::receipt::ReceiptListResponse,
    ))
)]
pub struct ApiDoc;

pub fn openapi_json() -> serde_json::Value {
    serde_json::to_value(ApiDoc::openapi()).expect("OpenAPI document serializes to JSON")
}

fn iter_ws_subprotocols(headers: &HeaderMap) -> impl Iterator<Item = &str> {
    headers
        .get_all("sec-websocket-protocol")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|raw| raw.split(',').map(str::trim))
        .filter(|s| !s.is_empty())
}

fn extract_ws_ticket(headers: &HeaderMap) -> Option<&str> {
    iter_ws_subprotocols(headers).find_map(|entry| entry.strip_prefix("kelson-ticket."))
}

fn select_ws_subprotocol(headers: &HeaderMap) -> Option<String> {
    let mut ticket_proto: Option<String> = None;
    for entry in iter_ws_subprotocols(headers) {
        if entry == "kelson-pty" {
            return Some("kelson-pty".to_string());
        }
        if entry.starts_with("kelson-ticket.") && ticket_proto.is_none() {
            ticket_proto = Some(entry.to_string());
        }
    }
    ticket_proto
}

fn extract_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for val in headers.get_all(header::COOKIE).iter() {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=')
                && k.trim() == name
            {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed);
                }
            }
        }
    }
    None
}

fn parse_preview_route(path: &str) -> Option<(&str, u16)> {
    let rest = path.strip_prefix("/preview/")?;
    let mut parts = rest.splitn(3, '/');
    let proc_id = parts.next()?;
    let port_str = parts.next()?;
    if proc_id.is_empty() {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    Some((proc_id, port))
}

fn parse_workspace_preview_route(path: &str) -> Option<(&str, u16)> {
    let rest = path.strip_prefix("/workspaces/")?;
    let mut parts = rest.splitn(4, '/');
    let ws_id = parts.next()?;
    if parts.next()? != "preview" {
        return None;
    }
    let port_str = parts.next()?;
    if ws_id.is_empty() {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    Some((ws_id, port))
}

pub(crate) fn parse_subdomain_preview_host(
    host_header: &str,
    preview_domain: &str,
) -> Option<(String, u16)> {
    let trimmed = host_header.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('@') {
        return None;
    }
    let host_only = trimmed
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    let suffix = format!(".{}", preview_domain.to_ascii_lowercase());
    let label = host_only.strip_suffix(&suffix)?;
    if label.contains('.') {
        return None;
    }
    let (port_str, ws_id) = label.split_once('-')?;
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 || validate_identifier("workspace_id", ws_id, false).is_err() {
        return None;
    }
    Some((ws_id.to_string(), port))
}

pub(crate) fn extract_request_host(req: &Request) -> Option<String> {
    let host_headers: Vec<&HeaderValue> = req.headers().get_all(header::HOST).iter().collect();
    if host_headers.len() > 1 {
        None
    } else if let Some(hv) = host_headers.first() {
        hv.to_str()
            .ok()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    } else {
        req.uri()
            .authority()
            .map(|a| a.as_str().trim().to_string())
            .filter(|s| !s.is_empty())
    }
}

#[derive(Clone, Debug)]
struct PtyTicketScope {
    workspace_id: Option<WorkspaceId>,
    branch: Option<BranchName>,
}

/// Parses a single query parameter using standard `application/x-www-form-urlencoded` decoding
/// for BOTH keys and values (matching Axum's `Query<T>`), failing closed (`Err(())`) on
/// duplicate keys so percent-encoded parameter smuggling (e.g. `branc%68=`) can never desync
/// middleware auth checks from downstream handlers.
fn parse_query_param_checked(
    query: Option<&str>,
    key: &str,
) -> std::result::Result<Option<String>, ()> {
    let Some(q) = query else {
        return Ok(None);
    };
    let Ok(mut url) = reqwest::Url::parse("http://kelson.local/") else {
        return Err(());
    };
    url.set_query(Some(q));
    let mut matched: Option<String> = None;
    for (k, v) in url.query_pairs() {
        if k == key {
            if matched.is_some() {
                return Err(());
            }
            matched = Some(v.into_owned());
        }
    }
    Ok(matched)
}

fn percent_decode_path_segment(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn required_route_permission(
    method: &Method,
    path: &str,
    query: Option<&str>,
) -> Option<(Role, Option<String>)> {
    if path == "/audit" || path == "/audit/verify" {
        return Some((Role::Admin, None));
    }
    if matches!(path, "/metrics" | "/metrics/prometheus" | "/stats") {
        return Some((Role::Admin, None));
    }
    if path == "/openapi.json" {
        return Some((Role::Reader, None));
    }
    if path == "/receipts" || path.starts_with("/receipts/") {
        return Some((Role::Reader, None));
    }
    if path == "/mcp" || path.starts_with("/mcp/") {
        // Per-tool, per-resource, and per-subscription RBAC + workspace scope is enforced inside mcp.rs.
        return Some((Role::Reader, None));
    }
    if let Some(rest) = path.strip_prefix("/git/") {
        let repo_seg = rest.split('/').next().unwrap_or("");
        let decoded_repo = percent_decode_path_segment(repo_seg);
        // Fail closed: if repo parsing fails, pass the raw decoded segment so scoped tokens cannot bypass.
        let ws_scope = match crate::git_http::parse_git_repo_ws_id(&decoded_repo) {
            Ok(w) => w.0,
            Err(_) => decoded_repo,
        };
        let is_receive_info_refs = rest.ends_with("/info/refs")
            && match parse_query_param_checked(query, "service") {
                Ok(Some(svc)) => svc == "git-receive-pack",
                Ok(None) => false,
                Err(()) => true, // Fail closed on duplicate `service` query params.
            };
        if rest.ends_with("/git-receive-pack") || is_receive_info_refs {
            return Some((Role::Writer, Some(ws_scope)));
        }
        return Some((Role::Reader, Some(ws_scope)));
    }
    if path == "/workspaces" {
        return if *method == Method::GET {
            Some((Role::Reader, None))
        } else {
            Some((Role::Writer, None))
        };
    }
    if let Some(rest) = path.strip_prefix("/workspaces/") {
        let mut parts = rest.splitn(2, '/');
        let ws_id = percent_decode_path_segment(parts.next().unwrap_or(""));
        let sub = parts.next().unwrap_or("");
        if ws_id.is_empty() {
            return Some((Role::Reader, None));
        }
        if sub.is_empty() && *method == Method::DELETE {
            return Some((Role::Admin, Some(ws_id)));
        }
        if sub == "grep" && *method == Method::POST {
            return Some((Role::Reader, Some(ws_id)));
        }
        if sub.starts_with("preview/") || sub == "preview" {
            return Some((Role::Reader, Some(ws_id)));
        }
        let role = match *method {
            Method::GET | Method::HEAD => Role::Reader,
            _ => Role::Writer,
        };
        return Some((role, Some(ws_id)));
    }
    if path == "/compute/leases" || path == "/compute/processes" {
        return if *method == Method::GET {
            Some((Role::Reader, None))
        } else {
            Some((Role::Writer, None))
        };
    }
    if let Some(ws_id) = path.strip_prefix("/compute/leases/") {
        return Some((Role::Writer, Some(percent_decode_path_segment(ws_id))));
    }
    if path.starts_with("/compute/processes/") {
        if path.ends_with("/logs") && *method == Method::GET {
            return Some((Role::Reader, None));
        }
        return Some((Role::Writer, None));
    }
    if path.starts_with("/compute/staged/") {
        return if *method == Method::GET {
            Some((Role::Reader, None))
        } else {
            Some((Role::Writer, None))
        };
    }
    if path.starts_with("/compute/") {
        return Some((Role::Writer, None));
    }
    if path == "/sessions" {
        return Some((Role::Reader, None));
    }
    if path.starts_with("/sessions/") {
        return Some((Role::Writer, None));
    }
    None
}

async fn subdomain_preview_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(sub) = req.extensions().get::<SubdomainPreviewTarget>().cloned() else {
        return next.run(req).await;
    };

    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let peer_ip: Option<IpAddr> = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let subject_slot = req.extensions().get::<SubjectSlot>().cloned();
    let client_ip = extract_client_ip(peer_ip, req.headers(), &state.trusted_proxies);

    // Isolated subdomain preview token exchange: exchanges a single-use token issued by
    // `POST /compute/processes/{proc_id}/preview-session` for a host-only `kelson_preview`
    // cookie scoped strictly to `<port>-<ws_id>.<preview_domain>` (NO wildcard `Domain=`).
    if method == Method::GET && path == "/__kelson_preview_auth" {
        if let Err(retry_after) = state.check_rate_limit("preview_auth", &client_ip) {
            state.metrics.record_rate_limited();
            return ApiError::rate_limited(retry_after).into_response();
        }
        let ex_tok = match parse_query_param_checked(req.uri().query(), "token") {
            Ok(Some(tok)) if !tok.trim().is_empty() => tok,
            _ => {
                return ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "missing preview exchange token",
                )
                .into_response();
            }
        };
        let Some((proc_id, owner, scope_owner)) =
            state.consume_preview_exchange_token_scoped(&ex_tok, &sub.ws_id, sub.port)
        else {
            return ApiError::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "invalid or expired preview exchange token",
            )
            .into_response();
        };
        let session_tok =
            state.issue_preview_session_scoped(&proc_id, sub.port, &owner, scope_owner);
        let secure_suffix = if is_request_https(peer_ip, req.headers(), &state.trusted_proxies) {
            "; Secure"
        } else {
            ""
        };
        // Host-only cookie (no `Domain=` attribute) scoped solely to this isolated preview origin.
        let cookie = format!(
            "{PREVIEW_COOKIE_NAME}={session_tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}{secure_suffix}",
            crate::state::PREVIEW_SESSION_TTL.as_secs()
        );
        let mut resp = StatusCode::SEE_OTHER.into_response();
        resp.headers_mut()
            .insert(header::LOCATION, HeaderValue::from_static("/"));
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        resp.headers_mut().insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
        if let Ok(hv) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().append(header::SET_COOKIE, hv);
        }
        return resp;
    }

    let principal = if !state.auth_enabled() {
        req.extensions()
            .get::<AuthPrincipal>()
            .cloned()
            .filter(|p| p.subject != "unauthenticated")
            .unwrap_or_else(AuthPrincipal::anonymous_admin)
    } else {
        let mut resolved: Option<AuthPrincipal> = req
            .extensions()
            .get::<AuthPrincipal>()
            .cloned()
            .filter(|p| p.subject != "unauthenticated");
        let mut unauth_msg = "missing or invalid Bearer token".to_string();
        let mut unauth_challenge: Option<String> = None;

        if resolved.is_none() {
            match state.auth_provider.authenticate_http(
                method.as_str(),
                &path,
                req.headers(),
                peer_ip,
            ) {
                AuthDecision::Allowed(p) => {
                    resolved = Some(p);
                }
                AuthDecision::Forbidden { message } => {
                    if let Err(retry_after) = state.check_rate_limit("unauthenticated", &client_ip)
                    {
                        state.metrics.record_rate_limited();
                        return ApiError::rate_limited(retry_after).into_response();
                    }
                    state.metrics.record_auth_failure();
                    state.record_audit_best_effort(
                        "auth.forbidden",
                        Actor::System,
                        None,
                        None,
                        serde_json::json!({
                            "method": method.as_str(),
                            "path": path,
                            "client_ip": client_ip,
                            "reason": message,
                        }),
                    );
                    return ApiError::forbidden(message).into_response();
                }
                AuthDecision::Unauthorized {
                    message,
                    www_authenticate,
                } => {
                    if !message.is_empty() {
                        unauth_msg = message;
                    }
                    unauth_challenge = www_authenticate;
                }
            }
        }

        if resolved.is_none()
            && let Some(tok) = extract_cookie(req.headers(), PREVIEW_COOKIE_NAME)
            && let Some(scope_owner) = state.validate_preview_session_for_workspace_scoped(
                tok,
                sub.ws_id.as_str(),
                sub.port,
            )
        {
            let mut p = AuthPrincipal::new(
                format!("preview:{}:{}", sub.ws_id, sub.port),
                Role::Reader,
                Some(vec![sub.ws_id.0.clone()]),
            );
            p.scope_owner = scope_owner;
            resolved = Some(p);
        }

        match resolved {
            Some(p) => p,
            None => {
                if let Err(retry_after) = state.check_rate_limit("unauthenticated", &client_ip) {
                    state.metrics.record_rate_limited();
                    return ApiError::rate_limited(retry_after).into_response();
                }
                state.metrics.record_auth_failure();
                state.record_audit_best_effort(
                    "auth.unauthorized",
                    Actor::System,
                    None,
                    None,
                    serde_json::json!({
                        "method": method.as_str(),
                        "path": path,
                        "client_ip": client_ip,
                    }),
                );
                let challenge =
                    unauth_challenge.unwrap_or_else(|| "Bearer realm=\"kelson\"".to_string());
                return ApiError::unauthorized_with_challenge(unauth_msg, challenge)
                    .into_response();
            }
        }
    };

    if let Some(ref slot) = subject_slot {
        slot.set(principal.subject.clone());
    }

    if let Err(retry_after) = state.check_rate_limit(&principal.subject, &client_ip) {
        state.metrics.record_rate_limited();
        return ApiError::rate_limited(retry_after).into_response();
    }

    if let Err(api_err) = check_principal_scope(
        &state,
        &principal,
        Role::Reader,
        Some(sub.ws_id.as_str()),
        "preview.subdomain",
    ) {
        return api_err.into_response();
    }

    req.extensions_mut().insert(Authenticated(true));
    req.extensions_mut().insert(principal);
    match preview_proxy_for_workspace(state, sub.ws_id, sub.port, req).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn bearer_auth_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    // Subdomain preview requests are intercepted upstream by `subdomain_preview_middleware`
    // before routing to `authed_core` or `e2b_compat`. Fail closed if one ever arrives here.
    if req.extensions().get::<SubdomainPreviewTarget>().is_some() {
        return ApiError::forbidden(
            "control-plane routes are not accessible on preview subdomains",
        )
        .into_response();
    }

    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let peer_ip: Option<IpAddr> = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let subject_slot = req.extensions().get::<SubjectSlot>().cloned();

    // Embedded UI shell is always readable on the control-plane origin.
    if matches!(path.as_str(), "/" | "/ui") {
        req.extensions_mut()
            .insert(AuthPrincipal::anonymous_admin());
        req.extensions_mut().insert(Authenticated(true));
        return next.run(req).await;
    }

    let is_git = path.starts_with("/git/");
    let is_health_probe = matches!(path.as_str(), "/health" | "/healthz" | "/readyz");
    let client_ip = extract_client_ip(peer_ip, req.headers(), &state.trusted_proxies);

    let principal = if !state.auth_enabled() {
        req.extensions()
            .get::<AuthPrincipal>()
            .cloned()
            .filter(|p| p.subject != "unauthenticated")
            .unwrap_or_else(AuthPrincipal::anonymous_admin)
    } else {
        let mut resolved: Option<AuthPrincipal> = req
            .extensions()
            .get::<AuthPrincipal>()
            .cloned()
            .filter(|p| p.subject != "unauthenticated");
        let mut unauth_msg = "missing or invalid Bearer token".to_string();
        let mut unauth_challenge: Option<String> = None;

        if resolved.is_none() {
            match state.auth_provider.authenticate_http(
                method.as_str(),
                &path,
                req.headers(),
                peer_ip,
            ) {
                AuthDecision::Allowed(p) => {
                    resolved = Some(p);
                }
                AuthDecision::Forbidden { message } => {
                    if is_health_probe {
                        req.extensions_mut().insert(Authenticated(false));
                        req.extensions_mut()
                            .insert(AuthPrincipal::unauthenticated());
                        return next.run(req).await;
                    }
                    if let Err(retry_after) = state.check_rate_limit("unauthenticated", &client_ip)
                    {
                        state.metrics.record_rate_limited();
                        return ApiError::rate_limited(retry_after).into_response();
                    }
                    state.metrics.record_auth_failure();
                    state.record_audit_best_effort(
                        "auth.forbidden",
                        Actor::System,
                        None,
                        None,
                        serde_json::json!({
                            "method": method.as_str(),
                            "path": path,
                            "client_ip": client_ip,
                            "reason": message,
                        }),
                    );
                    return ApiError::forbidden(message).into_response();
                }
                AuthDecision::Unauthorized {
                    message,
                    www_authenticate,
                } => {
                    if !message.is_empty() {
                        unauth_msg = message;
                    }
                    unauth_challenge = www_authenticate;
                }
            }
        }

        if is_health_probe {
            let authed = resolved.is_some();
            if let Some(ref p) = resolved
                && let Some(ref slot) = subject_slot
            {
                slot.set(p.subject.clone());
            }
            req.extensions_mut().insert(Authenticated(authed));
            req.extensions_mut()
                .insert(resolved.unwrap_or_else(AuthPrincipal::unauthenticated));
            return next.run(req).await;
        }

        if resolved.is_none()
            && path == "/compute/pty"
            && let Some(ticket) = extract_ws_ticket(req.headers())
        {
            let q_ws = match parse_query_param_checked(req.uri().query(), "workspace_id") {
                Ok(v) => v,
                Err(()) => {
                    if let Err(retry_after) = state.check_rate_limit("unauthenticated", &client_ip)
                    {
                        state.metrics.record_rate_limited();
                        return ApiError::rate_limited(retry_after).into_response();
                    }
                    state.metrics.record_auth_failure();
                    return ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid",
                        "duplicate workspace_id query parameter",
                    )
                    .into_response();
                }
            };
            let q_br = match parse_query_param_checked(req.uri().query(), "branch") {
                Ok(v) => v
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "main".to_string()),
                Err(()) => {
                    if let Err(retry_after) = state.check_rate_limit("unauthenticated", &client_ip)
                    {
                        state.metrics.record_rate_limited();
                        return ApiError::rate_limited(retry_after).into_response();
                    }
                    state.metrics.record_auth_failure();
                    return ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid",
                        "duplicate branch query parameter",
                    )
                    .into_response();
                }
            };
            let Some(ws_str) = q_ws.filter(|s| !s.is_empty()) else {
                if let Err(retry_after) = state.check_rate_limit("unauthenticated", &client_ip) {
                    state.metrics.record_rate_limited();
                    return ApiError::rate_limited(retry_after).into_response();
                }
                state.metrics.record_auth_failure();
                return ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    "missing workspace_id query parameter",
                )
                .into_response();
            };
            match state.consume_pty_ticket_scoped_with_scope(
                ticket,
                &WorkspaceId::new(&ws_str),
                &BranchName::new(&q_br),
            ) {
                Ok((ticket_principal, scoped_ws, scoped_br)) => {
                    if let Some(proto) = select_ws_subprotocol(req.headers()) {
                        req.extensions_mut().insert(PtyAuthSubprotocol(proto));
                    }
                    req.extensions_mut().insert(PtyTicketScope {
                        workspace_id: scoped_ws,
                        branch: scoped_br,
                    });
                    resolved = Some(ticket_principal);
                }
                Err(PtyTicketError::ScopeMismatch(reason)) => {
                    if let Err(retry_after) = state.check_rate_limit("unauthenticated", &client_ip)
                    {
                        state.metrics.record_rate_limited();
                        return ApiError::rate_limited(retry_after).into_response();
                    }
                    state.metrics.record_auth_failure();
                    state.record_audit_best_effort(
                        "auth.forbidden",
                        Actor::System,
                        None,
                        Some(&WorkspaceId::new(&ws_str)),
                        serde_json::json!({
                            "path": path,
                            "method": method.as_str(),
                            "reason": reason,
                        }),
                    );
                    return ApiError::forbidden(reason).into_response();
                }
                Err(PtyTicketError::InvalidOrExpired) => {}
            }
        }

        if resolved.is_none()
            && let Some((proc_id, port)) = parse_preview_route(&path)
            && let Some(tok) = extract_cookie(req.headers(), PREVIEW_COOKIE_NAME)
            && let Some(scope_owner) = state.validate_preview_session_scoped(tok, proc_id, port)
        {
            let ws_scope = state
                .processes
                .get(proc_id)
                .map(|p| vec![p.workspace_id.0.clone()])
                .unwrap_or_default();
            let mut p =
                AuthPrincipal::new(format!("preview:{proc_id}"), Role::Reader, Some(ws_scope));
            p.scope_owner = scope_owner;
            resolved = Some(p);
        }

        if resolved.is_none()
            && let Some((ws_id, port)) = parse_workspace_preview_route(&path)
            && let Some(tok) = extract_cookie(req.headers(), PREVIEW_COOKIE_NAME)
            && let Some(scope_owner) =
                state.validate_preview_session_for_workspace_scoped(tok, ws_id, port)
        {
            let mut p = AuthPrincipal::new(
                format!("preview:{ws_id}:{port}"),
                Role::Reader,
                Some(vec![ws_id.to_string()]),
            );
            p.scope_owner = scope_owner;
            resolved = Some(p);
        }

        match resolved {
            Some(p) => p,
            None => {
                if let Err(retry_after) = state.check_rate_limit("unauthenticated", &client_ip) {
                    state.metrics.record_rate_limited();
                    return ApiError::rate_limited(retry_after).into_response();
                }
                state.metrics.record_auth_failure();
                state.record_audit_best_effort(
                    "auth.unauthorized",
                    Actor::System,
                    None,
                    None,
                    serde_json::json!({
                        "method": method.as_str(),
                        "path": path,
                        "client_ip": client_ip,
                    }),
                );
                let challenge = unauth_challenge.unwrap_or_else(|| {
                    if is_git {
                        "Basic realm=\"kelson\", Bearer realm=\"kelson\"".to_string()
                    } else {
                        "Bearer realm=\"kelson\"".to_string()
                    }
                });
                return ApiError::unauthorized_with_challenge(unauth_msg, challenge)
                    .into_response();
            }
        }
    };

    if let Some(ref slot) = subject_slot {
        slot.set(principal.subject.clone());
    }

    // Optional pluggable HTTP rate limiting via QuotaEnforcer extension.
    if !is_health_probe
        && let Err(retry_after) = state.check_rate_limit(&principal.subject, &client_ip)
    {
        state.metrics.record_rate_limited();
        return ApiError::rate_limited(retry_after).into_response();
    }

    // Enforce route-level RBAC + workspace scope.
    if let Some((req_role, req_ws)) = required_route_permission(&method, &path, req.uri().query())
        && let Err(api_err) =
            check_principal_scope(&state, &principal, req_role, req_ws.as_deref(), &path)
    {
        return api_err.into_response();
    }

    // Global server telemetry, storage stats, and global audit ledger endpoints are restricted
    // to non-tenant global Admin principals.
    if state.auth_enabled()
        && matches!(
            path.as_str(),
            "/metrics" | "/metrics/prometheus" | "/stats" | "/audit" | "/audit/verify"
        )
        && (principal.scope_owner.is_some() || !principal.has_wildcard_workspaces())
    {
        state.metrics.record_auth_failure();
        state.record_audit_best_effort(
            "auth.forbidden",
            Actor::System,
            None,
            None,
            serde_json::json!({
                "subject": principal.subject,
                "role": principal.role.as_str(),
                "action": path,
                "reason": "global telemetry and audit endpoints require non-tenant wildcard admin principal",
            }),
        );
        return ApiError::forbidden(
            "global telemetry and audit endpoints require non-tenant admin credentials",
        )
        .into_response();
    }

    req.extensions_mut().insert(Authenticated(true));
    req.extensions_mut().insert(principal);
    next.run(req).await
}

async fn openapi_spec() -> impl IntoResponse {
    Json(openapi_json())
}

async fn serve_ui() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        UI_HTML,
    )
}

fn is_loopback_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    bare.eq_ignore_ascii_case("localhost") || bare == "127.0.0.1" || bare == "::1"
}

fn is_explicit_allowed_origin(trimmed: &str) -> bool {
    for env_key in ["KELSON_MCP_ALLOWED_ORIGINS", "KELSON_ALLOWED_ORIGINS"] {
        if let Ok(extra) = std::env::var(env_key)
            && extra
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .any(|entry| entry.eq_ignore_ascii_case(trimmed))
        {
            return true;
        }
    }
    false
}

fn parse_strict_origin(origin: &str) -> Option<(String, String, u16)> {
    if origin.contains('#') || origin.contains('@') || origin.chars().any(char::is_whitespace) {
        return None;
    }
    let uri: Uri = origin.parse().ok()?;
    let scheme = uri.scheme_str()?.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    if uri.query().is_some() {
        return None;
    }
    let path = uri.path();
    if !path.is_empty() && path != "/" {
        return None;
    }
    let authority = uri.authority()?;
    if authority.as_str().contains('@') {
        return None;
    }
    // Reject trailing junk after closing bracket in IPv6 literals.
    if let Some(rest) = authority.as_str().strip_prefix('[') {
        let close = rest.find(']')?;
        let after = &rest[close + 1..];
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            port_str.parse::<u16>().ok()?;
        }
    }
    let effective_port = authority
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    Some((
        scheme,
        authority.host().to_ascii_lowercase(),
        effective_port,
    ))
}

fn parse_host_and_port(host_header: &str) -> Option<(String, Option<u16>)> {
    let trimmed = host_header.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('@') {
        return None;
    }
    let uri = format!("http://{trimmed}").parse::<Uri>().ok()?;
    let auth = uri.authority()?;
    if let Some(rest) = auth.as_str().strip_prefix('[') {
        let close = rest.find(']')?;
        let after = &rest[close + 1..];
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            port_str.parse::<u16>().ok()?;
        }
    }
    Some((auth.host().to_ascii_lowercase(), auth.port_u16()))
}

fn extract_host_without_port(host_header: &str) -> Option<String> {
    parse_host_and_port(host_header).map(|(host, _)| host)
}

fn is_host_header_loopback(host_header: &str) -> bool {
    extract_host_without_port(host_header).is_some_and(|h| is_loopback_host(&h))
}

fn is_preview_request_path(path: &str, subdomain_target: Option<&(String, u16)>) -> bool {
    subdomain_target.is_some()
        || parse_preview_route(path).is_some()
        || parse_workspace_preview_route(path).is_some()
}

async fn host_and_origin_guard_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let host_str = extract_request_host(&req);

    // Optional subdomain preview routing: `<port>-<ws_id>.<preview_domain>`
    let subdomain_target = state.preview_domain.as_deref().and_then(|domain| {
        host_str
            .as_deref()
            .and_then(|h| parse_subdomain_preview_host(h, domain))
    });

    if let Some((ref ws_id, port)) = subdomain_target {
        req.extensions_mut().insert(SubdomainPreviewTarget {
            ws_id: WorkspaceId::new(ws_id),
            port,
        });
    }

    let path = req.uri().path().to_string();
    let is_preview = is_preview_request_path(&path, subdomain_target.as_ref());
    // DNS rebinding protection: when auth is disabled, only allow loopback Host/:authority
    // headers (or explicitly configured preview_domain subdomains). Fail closed if absent.
    if !state.auth_enabled()
        && subdomain_target.is_none()
        && !host_str.as_deref().is_some_and(is_host_header_loopback)
    {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_host",
            "missing or non-loopback Host header rejected when auth is disabled",
        )
        .into_response();
    }

    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let req_is_https = is_request_https(peer_ip, req.headers(), &state.trusted_proxies);
    let req_scheme = if req_is_https { "https" } else { "http" };
    let req_host_and_port = host_str.as_deref().and_then(parse_host_and_port);

    let mut origin_explicitly_allowed = false;
    let origin_headers: Vec<&HeaderValue> = req.headers().get_all(header::ORIGIN).iter().collect();
    if origin_headers.len() > 1 {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_origin",
            format!("duplicate Origin headers rejected for {path} endpoint"),
        )
        .into_response();
    }
    if let Some(origin_val) = origin_headers.first() {
        let allowed = origin_val.to_str().ok().is_some_and(|origin| {
            let trimmed = origin.trim();
            if is_explicit_allowed_origin(trimmed) {
                origin_explicitly_allowed = true;
                return true;
            }
            if let Some((orig_scheme, orig_host, orig_port)) = parse_strict_origin(trimmed)
                && let Some((ref req_host, req_port_opt)) = req_host_and_port
            {
                let req_port = req_port_opt.unwrap_or(if req_is_https { 443 } else { 80 });
                let exact_same_origin =
                    orig_scheme == req_scheme && orig_host == *req_host && orig_port == req_port;
                if let (Some(domain), Some((target_ws, target_port))) =
                    (state.preview_domain.as_deref(), subdomain_target.as_ref())
                    && exact_same_origin
                    && let Some((orig_ws, orig_sub_port)) =
                        parse_subdomain_preview_host(&orig_host, domain)
                    && orig_ws == *target_ws
                    && orig_sub_port == *target_port
                {
                    return true;
                }
                // Exact same-origin (full scheme://host:port) requests on control-plane and preview
                // routes. Loopback origins MUST also match scheme, host, and port unless explicitly
                // listed in `KELSON_ALLOWED_ORIGINS` (prevents cross-port localhost CSRF).
                let origin_is_preview_subdomain =
                    state.preview_domain.as_deref().is_some_and(|domain| {
                        parse_subdomain_preview_host(&orig_host, domain).is_some()
                    });
                if exact_same_origin && (is_preview || !origin_is_preview_subdomain) {
                    return true;
                }
            }
            false
        });
        if !allowed {
            return ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden_origin",
                format!("Origin header rejected for {path} endpoint"),
            )
            .into_response();
        }
    }

    let is_ws_upgrade = is_websocket_upgrade(req.headers())
        || req.headers().get_all(header::UPGRADE).iter().any(|v| {
            v.to_str().ok().is_some_and(|s| {
                s.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
            })
        });
    let is_mutating = matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) || is_ws_upgrade;
    if is_mutating
        && !origin_explicitly_allowed
        && req
            .headers()
            .get_all("sec-fetch-site")
            .iter()
            .any(|v| match v.to_str() {
                Ok(s) => s
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("cross-site")),
                Err(_) => true,
            })
    {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_origin",
            if is_ws_upgrade {
                "cross-site WebSocket upgrade rejected"
            } else {
                "cross-site mutating request rejected"
            },
        )
        .into_response();
    }

    next.run(req).await
}

async fn security_headers_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let is_subdomain_preview = state.preview_domain.as_deref().is_some_and(|domain| {
        extract_request_host(&req)
            .as_deref()
            .is_some_and(|h| parse_subdomain_preview_host(h, domain).is_some())
    });
    let is_ui = !is_subdomain_preview && (path == "/" || path == "/ui");
    let is_preview = is_subdomain_preview
        || path.starts_with("/preview/")
        || parse_workspace_preview_route(&path).is_some();
    let is_git = !is_subdomain_preview && path.starts_with("/git/");
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if !is_preview && !is_git {
        headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    }
    if is_ui {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            ),
        );
    } else if !is_preview && !is_git {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

const MCP_SESSION_ID_HEADER: &str = "mcp-session-id";
const MAX_MCP_SESSIONS_GLOBAL: usize = 512;
const MAX_MCP_SESSIONS_PER_SUBJECT: usize = 32;
/// Idle TTL strictly exceeds `MAX_EXEC_TIMEOUT_MS` (600s), and active in-flight streams/tool calls
/// are never evicted regardless of duration via `active_streams` tracking.
const MCP_SESSION_IDLE_TTL: Duration = Duration::from_secs(900);
const MCP_SESSION_REAPER_INTERVAL: Duration = Duration::from_secs(30);
const MCP_SESSION_ORPHAN_GRACE: Duration = Duration::from_secs(60);

/// Canonicalizes `allowed_workspaces` so `None` and `Some(["*"])` compare equal, and explicit
/// workspace lists compare order- and duplicate-independently.
fn canonical_allowed_workspaces(ws: &Option<Vec<String>>) -> Option<Vec<String>> {
    match ws {
        None => None,
        Some(list) => {
            if list.iter().any(|w| w == "*") {
                None
            } else {
                let mut sorted = list.clone();
                sorted.sort();
                sorted.dedup();
                Some(sorted)
            }
        }
    }
}

#[derive(Clone, Debug)]
struct McpSessionOwner {
    subject: String,
    scope_owner: Option<String>,
    role: Role,
    allowed_workspaces: Option<Vec<String>>,
    owner_key: String,
    last_seen: Instant,
    active_streams: usize,
}

impl McpSessionOwner {
    fn matches_principal(&self, principal: &AuthPrincipal) -> bool {
        self.subject == principal.subject
            && self.scope_owner == principal.scope_owner
            && self.role == principal.role
            && self.allowed_workspaces
                == canonical_allowed_workspaces(&principal.allowed_workspaces)
    }
}

struct McpSessionActivityGuard {
    sessions: Arc<Mutex<HashMap<String, McpSessionOwner>>>,
    session_id: String,
}

impl McpSessionActivityGuard {
    fn touch(&self) {
        if let Ok(mut map) = self.sessions.lock()
            && let Some(owner) = map.get_mut(&self.session_id)
        {
            owner.last_seen = Instant::now();
        }
    }
}

impl Drop for McpSessionActivityGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.sessions.lock()
            && let Some(owner) = map.get_mut(&self.session_id)
        {
            owner.active_streams = owner.active_streams.saturating_sub(1);
            owner.last_seen = Instant::now();
        }
    }
}

struct McpTrackedStream {
    inner: axum::body::BodyDataStream,
    guard: McpSessionActivityGuard,
}

impl Stream for McpTrackedStream {
    type Item = std::result::Result<Bytes, axum::Error>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let poll = std::pin::Pin::new(&mut self.inner).poll_next(cx);
        if matches!(poll, std::task::Poll::Ready(Some(_))) {
            self.guard.touch();
        }
        poll
    }
}

#[derive(Clone)]
struct McpSessionGuardState {
    app: AppState,
    sessions: Arc<Mutex<HashMap<String, McpSessionOwner>>>,
    session_manager: Arc<McpLocalSessionManager>,
}

impl McpSessionGuardState {
    fn new(app: AppState, session_manager: Arc<McpLocalSessionManager>) -> Self {
        Self {
            app,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            session_manager,
        }
    }

    fn drain_idle_locked(map: &mut HashMap<String, McpSessionOwner>, now: Instant) -> Vec<String> {
        let mut evicted = Vec::new();
        map.retain(|sid, owner| {
            let keep = owner.active_streams > 0
                || now.duration_since(owner.last_seen) < MCP_SESSION_IDLE_TTL;
            if !keep {
                evicted.push(sid.clone());
            }
            keep
        });
        evicted
    }

    async fn close_evicted(&self, ids: Vec<String>) {
        for sid in ids {
            let key: Arc<str> = Arc::from(sid);
            let _ = self.session_manager.close_session(&key).await;
        }
    }

    /// Sweeps idle tracked sessions AND orphaned unregistered sessions in `LocalSessionManager`
    /// (for example if an `initialize` request was cancelled mid-flight before middleware registration).
    async fn reap_once(
        &self,
        unregistered_seen: &mut HashMap<String, Instant>,
        orphan_grace: Duration,
    ) {
        let now = Instant::now();
        let idle_evicted = {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            Self::drain_idle_locked(&mut map, now)
        };
        if !idle_evicted.is_empty() {
            self.close_evicted(idle_evicted).await;
        }

        let manager_sids: Vec<String> = {
            let mgr_sessions = self.session_manager.sessions.read().await;
            mgr_sessions.keys().map(|k| k.to_string()).collect()
        };
        let manager_set: std::collections::HashSet<&str> =
            manager_sids.iter().map(String::as_str).collect();

        let orphans = {
            let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            unregistered_seen
                .retain(|sid, _| manager_set.contains(sid.as_str()) && !map.contains_key(sid));
            let mut to_close = Vec::new();
            for sid in &manager_sids {
                if map.contains_key(sid) {
                    continue;
                }
                let first_seen = *unregistered_seen.entry(sid.clone()).or_insert(now);
                if now.duration_since(first_seen) >= orphan_grace {
                    to_close.push(sid.clone());
                }
            }
            for sid in &to_close {
                unregistered_seen.remove(sid);
            }
            to_close
        };
        if !orphans.is_empty() {
            self.close_evicted(orphans).await;
        }
    }

    fn start_reaper(&self, shutdown_ct: CancellationToken) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let guard = self.clone();
        handle.spawn(async move {
            let mut tick = tokio::time::interval(MCP_SESSION_REAPER_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            tick.tick().await;
            let mut unregistered_seen: HashMap<String, Instant> = HashMap::new();
            loop {
                tokio::select! {
                    _ = shutdown_ct.cancelled() => break,
                    _ = tick.tick() => {
                        guard
                            .reap_once(&mut unregistered_seen, MCP_SESSION_ORPHAN_GRACE)
                            .await;
                    }
                }
            }
        });
    }
}

/// Binds every stateful Streamable HTTP `/mcp` session (`Mcp-Session-Id`) to the creating
/// `(subject, scope_owner, role, allowed_workspaces)` principal across `GET`/`POST`/`DELETE`,
/// rejecting cross-principal or downscoped-token hijacking with `403 Forbidden`, tracks active
/// in-flight SSE/tool streams so live sessions are never evicted, and enforces bounded
/// `(owner_key, subject)` (32) and global (512) session caps with active teardown.
async fn mcp_session_binding_middleware(
    State(guard): State<McpSessionGuardState>,
    req: Request,
    next: Next,
) -> Response {
    let principal = req
        .extensions()
        .get::<AuthPrincipal>()
        .cloned()
        .unwrap_or_else(AuthPrincipal::anonymous_admin);
    let method = req.method().clone();
    let req_sid = req
        .headers()
        .get(MCP_SESSION_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let now = Instant::now();
    let mut activity_guard: Option<McpSessionActivityGuard> = None;
    if let Some(ref sid) = req_sid {
        let (check_res, idle_evicted) = {
            let mut map = guard.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let idle = McpSessionGuardState::drain_idle_locked(&mut map, now);
            let res = match map.get_mut(sid) {
                Some(owner) => {
                    if owner.matches_principal(&principal) {
                        owner.last_seen = now;
                        owner.active_streams = owner.active_streams.saturating_add(1);
                        Ok(())
                    } else {
                        Err(StatusCode::FORBIDDEN)
                    }
                }
                None => Err(StatusCode::NOT_FOUND),
            };
            (res, idle)
        };
        if !idle_evicted.is_empty() {
            guard.close_evicted(idle_evicted).await;
        }
        if let Err(code) = check_res {
            if code == StatusCode::FORBIDDEN {
                guard.app.metrics.record_auth_failure();
                guard.app.record_audit_best_effort(
                    "auth.forbidden",
                    Actor::System,
                    None,
                    None,
                    serde_json::json!({
                        "subject": principal.subject,
                        "method": method.as_str(),
                        "path": "/mcp",
                        "reason": "MCP session belongs to a different principal or authorization scope",
                    }),
                );
                return ApiError::forbidden(
                    "MCP session is bound to a different authenticated principal or scope",
                )
                .into_response();
            }
            return ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "unknown or expired MCP session",
            )
            .into_response();
        }
        activity_guard = Some(McpSessionActivityGuard {
            sessions: Arc::clone(&guard.sessions),
            session_id: sid.clone(),
        });
    } else {
        let idle_evicted = {
            let mut map = guard.sessions.lock().unwrap_or_else(|e| e.into_inner());
            McpSessionGuardState::drain_idle_locked(&mut map, now)
        };
        if !idle_evicted.is_empty() {
            guard.close_evicted(idle_evicted).await;
        }
    }

    let resp = next.run(req).await;

    if method == Method::DELETE
        && let Some(ref sid) = req_sid
        && resp.status().is_success()
    {
        if let Ok(mut map) = guard.sessions.lock() {
            map.remove(sid);
        }
        drop(activity_guard);
        return resp;
    }

    if let Some(ag) = activity_guard {
        return resp.map(|body| {
            Body::from_stream(McpTrackedStream {
                inner: body.into_data_stream(),
                guard: ag,
            })
        });
    }

    if req_sid.is_none()
        && let Some(new_sid) = resp
            .headers()
            .get(MCP_SESSION_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    {
        let owner_key = owner_partition_key(&principal);
        let canon_ws = canonical_allowed_workspaces(&principal.allowed_workspaces);
        let evicted = {
            let mut map = guard.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let mut to_close = McpSessionGuardState::drain_idle_locked(&mut map, Instant::now());
            let subject_count = map
                .values()
                .filter(|o| o.owner_key == owner_key && o.subject == principal.subject)
                .count();
            if subject_count >= MAX_MCP_SESSIONS_PER_SUBJECT
                && let Some(oldest) = map
                    .iter()
                    .filter(|(_, o)| o.owner_key == owner_key && o.subject == principal.subject)
                    .min_by_key(|(_, o)| (o.active_streams > 0, o.last_seen))
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
                to_close.push(oldest);
            }
            if map.len() >= MAX_MCP_SESSIONS_GLOBAL {
                let mut counts: HashMap<&str, usize> = HashMap::new();
                for o in map.values() {
                    *counts.entry(o.owner_key.as_str()).or_insert(0) += 1;
                }
                if let Some(victim_owner) = counts
                    .into_iter()
                    .max_by_key(|(o, cnt)| (*cnt, *o == owner_key.as_str()))
                    .map(|(o, _)| o.to_string())
                    && let Some(oldest) = map
                        .iter()
                        .filter(|(_, o)| o.owner_key == victim_owner)
                        .min_by_key(|(_, o)| (o.active_streams > 0, o.last_seen))
                        .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest);
                    to_close.push(oldest);
                }
            }
            map.insert(
                new_sid.clone(),
                McpSessionOwner {
                    subject: principal.subject,
                    scope_owner: principal.scope_owner,
                    role: principal.role,
                    allowed_workspaces: canon_ws,
                    owner_key,
                    last_seen: Instant::now(),
                    active_streams: 1,
                },
            );
            to_close
        };
        if !evicted.is_empty() {
            guard.close_evicted(evicted).await;
        }
        let ag = McpSessionActivityGuard {
            sessions: Arc::clone(&guard.sessions),
            session_id: new_sid,
        };
        return resp.map(|body| {
            Body::from_stream(McpTrackedStream {
                inner: body.into_data_stream(),
                guard: ag,
            })
        });
    }

    resp
}

/// HTTP server configuration controlling MCP tool profile and optional E2B compatibility routes.
#[derive(Debug, Clone)]
pub struct HttpConfig {
    pub mcp_profile: crate::mcp::McpProfile,
    pub e2b_compat: bool,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            mcp_profile: crate::mcp::McpProfile::Minimal,
            e2b_compat: false,
        }
    }
}

pub fn router(state: AppState) -> Router {
    router_with_shutdown(state, CancellationToken::new())
}

pub fn router_with_shutdown(state: AppState, shutdown_ct: CancellationToken) -> Router {
    router_with_config(
        state,
        shutdown_ct,
        HttpConfig {
            mcp_profile: crate::mcp::McpProfile::Legacy,
            e2b_compat: false,
        },
    )
}

pub fn router_with_config(
    state: AppState,
    shutdown_ct: CancellationToken,
    cfg: HttpConfig,
) -> Router {
    let (mcp_svc, mcp_session_mgr) = crate::mcp::streamable_http_service_with_manager_and_profile(
        state.clone(),
        shutdown_ct.clone(),
        cfg.mcp_profile,
    );
    let mcp_guard = McpSessionGuardState::new(state.clone(), mcp_session_mgr);
    mcp_guard.start_reaper(shutdown_ct);
    let mcp_router =
        Router::new()
            .route_service("/mcp", mcp_svc)
            .layer(middleware::from_fn_with_state(
                mcp_guard,
                mcp_session_binding_middleware,
            ));

    let authed_core = Router::new()
        .route("/", get(serve_ui))
        .route("/ui", get(serve_ui))
        .route("/health", get(health))
        .route("/healthz", get(health))
        .route("/readyz", get(readyz))
        .route("/openapi.json", get(openapi_spec))
        .route("/metrics", get(metrics))
        .route("/metrics/prometheus", get(metrics_prometheus))
        .route("/stats", get(storage_stats))
        .route("/workspaces", get(list_workspaces).post(create_workspace))
        .route("/workspaces/{ws_id}", delete(delete_workspace))
        .route("/workspaces/{ws_id}/head", get(get_head))
        .route("/workspaces/{ws_id}/branches", get(list_branches))
        .route(
            "/workspaces/{ws_id}/branches/{*branch}",
            delete(delete_branch),
        )
        .route("/workspaces/{ws_id}/log", get(commit_log))
        .route("/workspaces/{ws_id}/list", get(list_files))
        .route("/workspaces/{ws_id}/glob", get(glob_files))
        .route("/workspaces/{ws_id}/file", get(read_file).put(write_file))
        .route("/workspaces/{ws_id}/edit", post(edit_file))
        .route("/workspaces/{ws_id}/grep", post(grep_files))
        .route("/workspaces/{ws_id}/diff", get(diff_commits))
        .route("/workspaces/{ws_id}/patch", get(diff_git_patch))
        .route("/workspaces/{ws_id}/fork", post(fork_workspace))
        .route("/workspaces/{ws_id}/fanout", post(fanout_branches))
        .route("/workspaces/{ws_id}/compare", get(compare_branches))
        .route(
            "/workspaces/{ws_id}/policy",
            get(get_workspace_policy).patch(update_workspace_policy),
        )
        .route("/workspaces/{ws_id}/merge", post(merge_branches))
        .route("/workspaces/{ws_id}/rollback", post(rollback_branch))
        .route("/workspaces/{ws_id}/import", post(import_archive))
        .route("/workspaces/{ws_id}/export", get(export_archive))
        .route("/workspaces/{ws_id}/archive/import", post(import_archive))
        .route("/workspaces/{ws_id}/archive/export", get(export_archive))
        .route(
            "/workspaces/{ws_id}/preview/{port}",
            any(workspace_preview_proxy_bare),
        )
        .route(
            "/workspaces/{ws_id}/preview/{port}/",
            any(workspace_preview_proxy_root),
        )
        .route(
            "/workspaces/{ws_id}/preview/{port}/{*rest}",
            any(workspace_preview_proxy_path),
        )
        // Native Git Smart HTTP
        .route("/git/{repo}/info/refs", get(git_info_refs))
        .route("/git/{repo}/git-upload-pack", post(git_upload_pack))
        .route("/git/{repo}/git-receive-pack", post(git_receive_pack))
        // Zero-VM filesystem surface
        .route("/workspaces/{ws_id}/fs/stat", get(fs_stat))
        .route("/workspaces/{ws_id}/fs/canonical", get(fs_canonical))
        .route("/workspaces/{ws_id}/fs/read", get(fs_read))
        .route("/workspaces/{ws_id}/fs/write", post(fs_write))
        .route("/workspaces/{ws_id}/fs/blob", put(fs_write_blob))
        .route("/workspaces/{ws_id}/fs/batch", post(fs_batch))
        .route("/workspaces/{ws_id}/fs/truncate", post(fs_truncate))
        .route("/workspaces/{ws_id}/fs/mkdir", post(fs_mkdir))
        .route("/workspaces/{ws_id}/fs/rename", post(fs_rename))
        .route("/workspaces/{ws_id}/fs/remove", post(fs_remove))
        .route("/workspaces/{ws_id}/fs/listdir", get(fs_listdir))
        .route("/workspaces/{ws_id}/fs/tree", get(fs_tree))
        .route("/workspaces/{ws_id}/fs/flush", post(fs_flush))
        .route("/workspaces/{ws_id}/fs/watch", get(fs_watch))
        // On-demand compute surface
        .route("/compute/attach", post(compute_attach))
        .route("/compute/run", post(compute_run))
        .route("/compute/exec", post(compute_exec))
        .route("/compute/exec/stream", post(compute_exec_stream))
        .route("/compute/checkpoint", post(compute_checkpoint))
        .route("/compute/resume", post(compute_resume))
        .route("/compute/release", post(compute_release))
        .route("/compute/staged/{att_id}", get(compute_staged_diff))
        .route(
            "/compute/staged/{att_id}/commit",
            post(compute_staged_commit),
        )
        .route(
            "/compute/staged/{att_id}/discard",
            post(compute_staged_discard),
        )
        .route("/compute/leases", get(compute_list_leases))
        .route("/compute/leases/{ws_id}", delete(compute_evict_lease))
        // Background processes, PTY tickets & SSRF-safe preview proxy
        .route(
            "/compute/processes",
            get(list_processes).post(start_process),
        )
        .route("/compute/processes/{proc_id}", delete(stop_process))
        .route("/compute/processes/{proc_id}/logs", get(process_logs))
        .route(
            "/compute/processes/{proc_id}/preview-session",
            post(create_preview_session),
        )
        .route("/compute/pty/ticket", post(compute_pty_ticket))
        .route("/compute/pty", get(compute_pty))
        .route("/preview/{proc_id}/{port}", any(preview_proxy_bare))
        .route("/preview/{proc_id}/{port}/", any(preview_proxy_root))
        .route("/preview/{proc_id}/{port}/{*path}", any(preview_proxy_path))
        // Session & audit surface
        .route("/sessions", get(list_sessions))
        .route("/sessions/commit", post(session_commit))
        .route("/sessions/fork", post(session_fork))
        .route("/audit", get(list_audit))
        .route("/audit/verify", get(audit_verify))
        .merge(mcp_router)
        .with_state(state.clone())
        .merge(crate::receipt::receipt_router(state.clone()))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            bearer_auth_middleware,
        ));

    let combined = if cfg.e2b_compat {
        authed_core.merge(crate::e2b_compat::e2b_compat_router_with_receipts(
            Arc::new(state.clone()),
            Arc::clone(&state.receipts),
        ))
    } else {
        authed_core
    };

    combined
        .layer(middleware::from_fn_with_state(
            state.clone(),
            subdomain_preview_middleware,
        ))
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            host_and_origin_guard_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state,
            request_id_and_logging_middleware,
        ))
}

#[utoipa::path(
    get,
    path = "/health",
    responses((status = 200, description = "Server health status", body = HealthResponse))
)]
async fn health(State(state): State<AppState>, req: Request) -> impl IntoResponse {
    let authed = req.extensions().get::<Authenticated>().is_some_and(|a| a.0);
    let auth_on = state.auth_enabled();
    if auth_on && !authed {
        return Json(HealthResponse {
            status: "ok".to_string(),
            kvm_available: None,
            head_store: None,
            object_store: None,
            compute_backend: None,
            warm_lease_ms: None,
            auth_enabled: true,
        })
        .into_response();
    }
    Json(HealthResponse {
        status: "ok".to_string(),
        kvm_available: Some(kelson_compute::has_kvm()),
        head_store: Some(state.ws_store.head_store_name().to_string()),
        object_store: Some(state.object_store_kind.to_string()),
        compute_backend: Some(state.compute.backend_name().to_string()),
        warm_lease_ms: Some(state.leases.default_ttl_ms()),
        auth_enabled: auth_on,
    })
    .into_response()
}

#[utoipa::path(
    get,
    path = "/readyz",
    responses((status = 200, description = "Server readiness status", body = HealthResponse))
)]
async fn readyz(State(state): State<AppState>, req: Request) -> impl IntoResponse {
    health(State(state), req).await
}

#[utoipa::path(
    get,
    path = "/metrics",
    responses(
        (status = 200, description = "JSON SLO metrics snapshot (or Prometheus text exposition when Accept requests text/plain or OpenMetrics)")
    )
)]
async fn metrics(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if wants_prometheus(&headers) {
        let body = render_prometheus_async(state).await;
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE)],
            body,
        )
            .into_response();
    }
    Json(state.metrics.snapshot(state.leases.active_count())).into_response()
}

#[utoipa::path(
    get,
    path = "/metrics/prometheus",
    responses((status = 200, description = "Prometheus exposition metrics"))
)]
async fn metrics_prometheus(State(state): State<AppState>) -> impl IntoResponse {
    let body = render_prometheus_async(state).await;
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE)],
        body,
    )
}

#[utoipa::path(
    get,
    path = "/stats",
    responses((status = 200, description = "Storage, CAS, block engine, and head store statistics"))
)]
async fn storage_stats(State(state): State<AppState>) -> impl IntoResponse {
    let state_bg = state.clone();
    let obj_stats = tokio::task::spawn_blocking(move || state_bg.object_store.stats())
        .await
        .unwrap_or_default();
    Json(serde_json::json!({
        "object_store": obj_stats,
        "s3_cache": state.s3_cache.as_ref().map(|c| c.cache_stats()),
        "block_engine": state.block_engine.config(),
        "head_store": state.ws_store.head_store_name(),
        "tx_store": state.tx_store_backend(),
        "object_store_kind": state.object_store_kind,
    }))
}

fn branch_ref_to_dto(b: kelson_fs::BranchRef) -> BranchRefDto {
    BranchRefDto {
        workspace_id: b.workspace_id.0,
        branch: b.branch.0,
        head: b.head.0,
        generation: b.generation,
        fence_token: b.fence_token,
        updated_at: b.updated_at.to_rfc3339(),
    }
}

#[utoipa::path(
    get,
    path = "/workspaces",
    responses((status = 200, description = "List workspaces and branches"))
)]
async fn list_workspaces(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
) -> ApiResult<serde_json::Value> {
    let state_bg = state.clone();
    let workspaces = run_blocking(move || {
        let ids: Vec<String> = state_bg
            .ws_store
            .list_workspaces()?
            .into_iter()
            .map(|w| w.0)
            .collect();
        let visible = state_bg.filter_visible_workspaces(&principal, ids);
        let mut out = Vec::with_capacity(visible.len());
        for ws_raw in visible {
            let ws_id = WorkspaceId::new(ws_raw);
            let branches = state_bg
                .ws_store
                .list_branches(&ws_id)?
                .into_iter()
                .map(branch_ref_to_dto)
                .collect();
            out.push(WorkspaceSummaryDto {
                workspace_id: ws_id.0,
                branches,
            });
        }
        Ok(out)
    })
    .await?;
    state.metrics.record_offline_op();
    Ok(Json(serde_json::json!({ "workspaces": workspaces })))
}

#[utoipa::path(
    post,
    path = "/workspaces",
    request_body = CreateWorkspaceRequest,
    responses((status = 200, description = "Workspace created", body = WorkspaceCreatedResponse))
)]
async fn create_workspace(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(req): Json<CreateWorkspaceRequest>,
) -> ApiResult<WorkspaceCreatedResponse> {
    let ws = match req.workspace_id {
        Some(raw) => {
            let id = validate_ws_id(&raw)?;
            check_principal_scope(
                &state,
                &principal,
                Role::Writer,
                Some(id.as_str()),
                "workspace.create",
            )?;
            id
        }
        None => {
            if !principal.has_wildcard_workspaces() || principal.scope_owner.is_some() {
                return Err(ApiError::forbidden(
                    "scoped tokens must specify an authorized workspace_id when creating a workspace",
                ));
            }
            let generated = WorkspaceId::generate();
            check_principal_scope(
                &state,
                &principal,
                Role::Writer,
                Some(generated.as_str()),
                "workspace.create",
            )?;
            generated
        }
    };
    let state_bg = state.clone();
    let subject_bg = principal.subject.clone();
    let commit = run_blocking(move || {
        state_bg.check_workspace_count_quota_for(&subject_bg)?;
        let commit = state_bg.ws_store.create_workspace(Some(ws))?;
        state_bg.notify_workspace_mutated_bytes(&subject_bg, &commit.workspace_id, 0);
        Ok(commit)
    })
    .await?;
    state.metrics.record_offline_op();
    state.metrics.record_workspace_commit();
    state.record_audit_best_effort(
        "workspace.create",
        Actor::Human,
        None,
        Some(&commit.workspace_id),
        serde_json::json!({
            "subject": principal.subject,
            "head": commit.id.0,
        }),
    );
    Ok(Json(WorkspaceCreatedResponse {
        workspace_id: commit.workspace_id.0,
        branch: "main".to_string(),
        head: commit.id.0,
        generation: 0,
        fence_token: 1,
    }))
}

#[utoipa::path(
    delete,
    path = "/workspaces/{ws_id}",
    params(("ws_id" = String, Path, description = "Workspace ID")),
    responses(
        (status = 200, description = "Workspace deleted", body = DeleteResponse),
        (status = 404, description = "Workspace not found", body = ErrorResponse)
    )
)]
async fn delete_workspace(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(ws_id): Path<String>,
) -> ApiResult<DeleteResponse> {
    let ws = validate_ws_id(&ws_id)?;
    let ws_store = state.ws_store.clone();
    let ws_clone = ws.clone();
    let branches = run_blocking(move || Ok(ws_store.list_branches(&ws_clone)?)).await?;
    if branches.is_empty() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("workspace {ws}"),
        ));
    }
    state.cancel_ptys_for_target(&ws, None);
    state
        .processes
        .stop_for_target(&ws, None, &state.compute)
        .await;
    state.release_manual_guards_for_target(&ws, None).await;
    let _ = state.leases.evict(&ws, None).await;
    let state_bg = state.clone();
    let ws_del = ws.clone();
    let branches_del = branches.clone();
    let removed = run_blocking(move || {
        let count = state_bg.ws_store.delete_workspace(&ws_del)?;
        state_bg.delete_workspace_scratch(&ws_del, &branches_del);
        state_bg.prune_workspace_scratch(&ws_del);
        state_bg.notify_workspace_deleted(&ws_del);
        Ok(count)
    })
    .await?;
    for b in &branches {
        state.notify_branch_deleted(&ws, &b.branch, b.generation);
    }
    state.metrics.record_offline_op();
    state.record_audit_best_effort(
        "workspace.delete",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "branches_removed": removed,
        }),
    );
    Ok(Json(DeleteResponse {
        deleted: true,
        branches_removed: Some(removed),
    }))
}

#[derive(Deserialize)]
struct BranchQuery {
    branch: Option<String>,
}

#[utoipa::path(
    get,
    path = "/workspaces/{ws_id}/head",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("branch" = Option<String>, Query, description = "Branch name (default: main)")
    ),
    responses((status = 200, description = "Branch head reference", body = BranchRefDto))
)]
async fn get_head(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
    Query(q): Query<BranchQuery>,
) -> ApiResult<serde_json::Value> {
    let ws = validate_ws_id(&ws_id)?;
    let branch = validate_branch_opt(q.branch)?;
    let ws_store = state.ws_store.clone();
    let (bref, _) = run_blocking(move || Ok(ws_store.get_branch(&ws, &branch)?)).await?;
    state.metrics.record_offline_op();
    Ok(Json(serde_json::to_value(bref).map_err(KelsonError::from)?))
}

#[utoipa::path(
    get,
    path = "/workspaces/{ws_id}/branches",
    params(("ws_id" = String, Path, description = "Workspace ID")),
    responses((status = 200, description = "List workspace branches"))
)]
async fn list_branches(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
) -> ApiResult<serde_json::Value> {
    let ws = validate_ws_id(&ws_id)?;
    let ws_store = state.ws_store.clone();
    let branches: Vec<BranchRefDto> = run_blocking(move || {
        Ok(ws_store
            .list_branches(&ws)?
            .into_iter()
            .map(branch_ref_to_dto)
            .collect())
    })
    .await?;
    state.metrics.record_offline_op();
    Ok(Json(serde_json::json!({ "branches": branches })))
}

#[utoipa::path(
    delete,
    path = "/workspaces/{ws_id}/branches/{branch}",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("branch" = String, Path, description = "Branch name (cannot be main)")
    ),
    responses(
        (status = 200, description = "Branch deleted", body = DeleteResponse),
        (status = 400, description = "Cannot delete protected branch", body = ErrorResponse),
        (status = 404, description = "Branch not found", body = ErrorResponse)
    )
)]
async fn delete_branch(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path((ws_id, branch_raw)): Path<(String, String)>,
) -> ApiResult<DeleteResponse> {
    let ws = validate_ws_id(&ws_id)?;
    validate_identifier("branch", &branch_raw, true)?;
    let br = BranchName::new(branch_raw);
    if br == BranchName::main_branch() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            "cannot delete protected branch 'main'",
        ));
    }
    let ws_store = state.ws_store.clone();
    let ws_get = ws.clone();
    let br_get = br.clone();
    let (bref, _) = run_blocking(move || Ok(ws_store.get_branch(&ws_get, &br_get)?)).await?;
    state.cancel_ptys_for_target(&ws, Some(&br));
    state
        .processes
        .stop_for_target(&ws, Some(&br), &state.compute)
        .await;
    state.release_manual_guards_for_target(&ws, Some(&br)).await;
    let _ = state.leases.evict(&ws, Some(&br)).await;
    let state_bg = state.clone();
    let ws_del = ws.clone();
    let br_del = br.clone();
    let bref_del = bref.clone();
    let deleted = run_blocking(move || {
        let ok = state_bg.ws_store.delete_branch(&ws_del, &br_del)?;
        if ok {
            state_bg.delete_workspace_scratch(&ws_del, std::slice::from_ref(&bref_del));
        }
        Ok(ok)
    })
    .await?;
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("branch {ws}:{br}"),
        ));
    }
    state.notify_branch_deleted(&ws, &br, bref.generation);
    state.metrics.record_offline_op();
    state.record_audit_best_effort(
        "branch.delete",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "branch": br.0,
        }),
    );
    Ok(Json(DeleteResponse {
        deleted: true,
        branches_removed: None,
    }))
}

#[derive(Deserialize)]
struct LogQuery {
    branch: Option<String>,
    at: Option<String>,
    limit: Option<usize>,
}

#[utoipa::path(
    get,
    path = "/workspaces/{ws_id}/log",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("branch" = Option<String>, Query, description = "Branch name (default: main)"),
        ("at" = Option<String>, Query, description = "Starting commit version ID"),
        ("limit" = Option<usize>, Query, description = "Max commits to return (default: 20)")
    ),
    responses((status = 200, description = "Commit history"))
)]
async fn commit_log(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
    Query(q): Query<LogQuery>,
) -> ApiResult<serde_json::Value> {
    let ws = validate_ws_id(&ws_id)?;
    let limit = q.limit.unwrap_or(20).clamp(1, 500);
    let state_bg = state.clone();
    let commits: Vec<CommitSummaryDto> = run_blocking(move || {
        let ver = resolve_version(&state_bg, &ws, q.branch.as_deref(), q.at.as_deref())?;
        Ok(state_bg
            .ws_store
            .commit_log(&ws, &ver, limit)?
            .into_iter()
            .map(|c| CommitSummaryDto {
                id: c.id.0,
                workspace_id: c.workspace_id.0,
                parents: c.parents.into_iter().map(|p| p.0).collect(),
                tree_hash: c.tree_hash.0,
                message: c.message,
                created_at: c.created_at.to_rfc3339(),
            })
            .collect())
    })
    .await?;
    state.metrics.record_offline_op();
    Ok(Json(serde_json::json!({ "commits": commits })))
}

#[derive(Deserialize)]
struct ListQuery {
    dir: Option<String>,
    branch: Option<String>,
    #[serde(alias = "as_of")]
    at: Option<String>,
    recursive: Option<bool>,
}

#[utoipa::path(
    get,
    path = "/workspaces/{ws_id}/list",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("dir" = Option<String>, Query, description = "Subdirectory"),
        ("branch" = Option<String>, Query, description = "Branch name"),
        ("at" = Option<String>, Query, description = "Version ID"),
        ("recursive" = Option<bool>, Query, description = "Recursive listing")
    ),
    responses((status = 200, description = "File paths", body = Vec<String>))
)]
async fn list_files(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Vec<String>> {
    let ws = validate_ws_id(&ws_id)?;
    let state_bg = state.clone();
    let files = run_blocking(move || {
        let ver = resolve_version(&state_bg, &ws, q.branch.as_deref(), q.at.as_deref())?;
        Ok(state_bg.ws_store.list(
            &ws,
            &ver,
            q.dir.as_deref().unwrap_or(""),
            q.recursive.unwrap_or(true),
        )?)
    })
    .await?;
    state.metrics.record_offline_op();
    Ok(Json(files))
}

#[derive(Deserialize)]
struct GlobQuery {
    pattern: String,
    branch: Option<String>,
    at: Option<String>,
}

#[utoipa::path(
    get,
    path = "/workspaces/{ws_id}/glob",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("pattern" = String, Query, description = "Glob pattern (e.g. src/**/*.rs)"),
        ("branch" = Option<String>, Query, description = "Branch name"),
        ("at" = Option<String>, Query, description = "Version ID")
    ),
    responses((status = 200, description = "Matched file paths", body = GlobResponse))
)]
async fn glob_files(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
    Query(q): Query<GlobQuery>,
) -> ApiResult<GlobResponse> {
    let ws = validate_ws_id(&ws_id)?;
    let state_bg = state.clone();
    let pattern = q.pattern.clone();
    let (ver, matches) = run_blocking(move || {
        let ver = resolve_version(&state_bg, &ws, q.branch.as_deref(), q.at.as_deref())?;
        let matches = state_bg.ws_store.glob(&ws, &ver, &q.pattern)?;
        Ok((ver, matches))
    })
    .await?;
    state.metrics.record_offline_op();
    Ok(Json(GlobResponse {
        workspace_id: ws_id,
        version: ver.0,
        pattern,
        matches,
    }))
}

#[derive(Deserialize)]
struct FileQuery {
    path: String,
    branch: Option<String>,
    at: Option<String>,
}

#[utoipa::path(
    get,
    path = "/workspaces/{ws_id}/file",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("path" = String, Query, description = "File path"),
        ("branch" = Option<String>, Query, description = "Branch name"),
        ("at" = Option<String>, Query, description = "Version ID")
    ),
    responses((status = 200, description = "File content", body = ReadFileResponse))
)]
async fn read_file(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
    Query(q): Query<FileQuery>,
) -> ApiResult<ReadFileResponse> {
    let ws = validate_ws_id(&ws_id)?;
    let state_bg = state.clone();
    let path_out = q.path.clone();
    let (ver, content) = run_blocking(move || {
        let ver = resolve_version(&state_bg, &ws, q.branch.as_deref(), q.at.as_deref())?;
        let content = state_bg.ws_store.read_text(&ws, &ver, &q.path)?;
        Ok((ver, content))
    })
    .await?;
    state.metrics.record_offline_op();
    Ok(Json(ReadFileResponse {
        workspace_id: ws_id,
        version: ver.0,
        path: path_out,
        content,
    }))
}

fn check_single_file_write_quota(
    state: &AppState,
    subject: &str,
    ws: &WorkspaceId,
    tx: &WorkspaceTx,
    target: &str,
    new_bytes: u64,
    append: bool,
) -> std::result::Result<(), ApiError> {
    if !state.has_quota_enforcer() || tx.policy().classify(target) == SubtreeClass::ScratchBlock {
        return Ok(());
    }
    let current_bytes: u64 = tx.working_tree().files.values().map(|e| e.size).sum();
    let replaced_bytes: u64 = if append {
        0
    } else {
        tx.working_tree()
            .files
            .get(target)
            .map(|e| e.size)
            .unwrap_or(0)
    };
    let projected = current_bytes
        .saturating_sub(replaced_bytes)
        .saturating_add(new_bytes);
    state.check_workspace_bytes_projected_for(subject, ws.as_str(), projected)?;
    Ok(())
}

#[utoipa::path(
    put,
    path = "/workspaces/{ws_id}/file",
    params(("ws_id" = String, Path, description = "Workspace ID")),
    request_body = WriteFileRequest,
    responses((status = 200, description = "File committed", body = CommitWriteResponse))
)]
async fn write_file(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(ws_id): Path<String>,
    Json(req): Json<WriteFileRequest>,
) -> ApiResult<CommitWriteResponse> {
    let ws = validate_ws_id(&ws_id)?;
    let branch = validate_branch_opt(req.branch)?;
    let path_for_audit = req.path.clone();
    let written_bytes = req.content.len() as u64;
    let msg = req.message.unwrap_or_else(|| format!("write {}", req.path));
    let state_bg = state.clone();
    let ws_bg = ws.clone();
    let br_bg = branch.clone();
    let subject_bg = principal.subject.clone();
    let (commit, generation, _) = run_blocking(move || {
        let res = commit_with_retry(&state_bg.ws_store, &ws_bg, &br_bg, &msg, |tx| {
            let norm = normalize_rel_path(&req.path)?;
            check_single_file_write_quota(
                &state_bg,
                &subject_bg,
                &ws_bg,
                tx,
                &norm,
                req.content.len() as u64,
                false,
            )?;
            tx.write(
                &norm,
                req.content.as_bytes(),
                req.executable.unwrap_or(false),
            )?;
            Ok(())
        })?;
        state_bg.notify_workspace_mutated(&subject_bg, &ws_bg, &res.0.id);
        Ok(res)
    })
    .await?;
    state.notify_branch_changed(&ws, &branch, &commit.id, generation, true);
    state.metrics.record_offline_op();
    state.metrics.record_workspace_write();
    state.record_usage(UsageEvent {
        subject: principal.subject.clone(),
        workspace_id: Some(ws.0.clone()),
        kind: "workspace.write".to_string(),
        duration_ms: 0,
        bytes: written_bytes,
        ..Default::default()
    });
    state.record_audit_best_effort(
        "workspace.write",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "branch": branch.0,
            "path": path_for_audit,
            "commit": commit.id.0,
        }),
    );
    Ok(Json(CommitWriteResponse {
        workspace_id: ws.0,
        branch: branch.0,
        commit: commit.id.0,
        tree_hash: commit.tree_hash.0,
        generation,
    }))
}

#[utoipa::path(
    post,
    path = "/workspaces/{ws_id}/edit",
    params(("ws_id" = String, Path, description = "Workspace ID")),
    request_body = EditFileRequest,
    responses((status = 200, description = "File edited and committed", body = CommitWriteResponse))
)]
async fn edit_file(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(ws_id): Path<String>,
    Json(req): Json<EditFileRequest>,
) -> ApiResult<CommitWriteResponse> {
    let ws = validate_ws_id(&ws_id)?;
    let branch = validate_branch_opt(req.branch)?;
    let path_for_audit = req.path.clone();
    let msg = req.message.unwrap_or_else(|| format!("edit {}", req.path));
    let added_bytes: u64 = req
        .edits
        .iter()
        .map(|e| e.new_text.len().saturating_sub(e.old_text.len()) as u64)
        .sum();
    let edits: Vec<TextEdit> = req
        .edits
        .into_iter()
        .map(|e| TextEdit {
            old_text: e.old_text,
            new_text: e.new_text,
        })
        .collect();
    let state_bg = state.clone();
    let ws_bg = ws.clone();
    let br_bg = branch.clone();
    let subject_bg = principal.subject.clone();
    let (commit, generation, _) = run_blocking(move || {
        if added_bytes > 0 {
            state_bg.check_workspace_bytes_quota_for(&subject_bg, &ws_bg, &br_bg, added_bytes)?;
        }
        let res = commit_with_retry(&state_bg.ws_store, &ws_bg, &br_bg, &msg, |tx| {
            tx.edit(&req.path, &edits)?;
            Ok(())
        })?;
        state_bg.notify_workspace_mutated(&subject_bg, &ws_bg, &res.0.id);
        Ok(res)
    })
    .await?;
    state.notify_branch_changed(&ws, &branch, &commit.id, generation, true);
    state.metrics.record_offline_op();
    state.metrics.record_workspace_write();
    state.record_audit_best_effort(
        "workspace.edit",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "branch": branch.0,
            "path": path_for_audit,
            "commit": commit.id.0,
        }),
    );
    Ok(Json(CommitWriteResponse {
        workspace_id: ws.0,
        branch: branch.0,
        commit: commit.id.0,
        tree_hash: commit.tree_hash.0,
        generation,
    }))
}

#[utoipa::path(
    post,
    path = "/workspaces/{ws_id}/grep",
    params(("ws_id" = String, Path, description = "Workspace ID")),
    request_body = GrepRequest,
    responses((status = 200, description = "Grep matches", body = GrepResponse))
)]
async fn grep_files(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
    Json(req): Json<GrepRequest>,
) -> ApiResult<GrepResponse> {
    let ws = validate_ws_id(&ws_id)?;
    let max_matches = req.max_matches.unwrap_or(200).clamp(1, 5000);
    let state_bg = state.clone();
    let pattern = req.pattern;
    let opts = GrepOptions {
        case_insensitive: req.case_insensitive.unwrap_or(false),
        smart_case: req.smart_case.unwrap_or(false),
        paths: req.paths,
        max_matches: Some(max_matches),
    };
    let matches = run_blocking(move || {
        let ver = resolve_version(&state_bg, &ws, req.branch.as_deref(), req.at.as_deref())?;
        Ok(state_bg
            .ws_store
            .grep(&ws, &ver, &pattern, opts)?
            .into_iter()
            .map(|m| GrepMatchDto {
                path: m.path,
                line: m.line,
                text: m.text,
            })
            .collect())
    })
    .await?;
    state.metrics.record_offline_op();
    Ok(Json(GrepResponse { matches }))
}

#[derive(Deserialize)]
struct DiffQuery {
    from: String,
    to: String,
}

#[utoipa::path(
    get,
    path = "/workspaces/{ws_id}/diff",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("from" = String, Query, description = "Base commit version ID"),
        ("to" = String, Query, description = "Target commit version ID")
    ),
    responses((status = 200, description = "Unified diff", body = DiffResponse))
)]
async fn diff_commits(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
    Query(q): Query<DiffQuery>,
) -> ApiResult<DiffResponse> {
    let ws = validate_ws_id(&ws_id)?;
    let ws_store = state.ws_store.clone();
    let diff = run_blocking(move || {
        Ok(ws_store.diff(&ws, &VersionId::new(q.from), &VersionId::new(q.to))?)
    })
    .await?;
    state.metrics.record_offline_op();
    Ok(Json(DiffResponse { unified_diff: diff }))
}

#[utoipa::path(
    get,
    path = "/workspaces/{ws_id}/patch",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("from" = String, Query, description = "Base commit version ID"),
        ("to" = String, Query, description = "Target commit version ID")
    ),
    responses((status = 200, description = "git-apply-compatible patch text"))
)]
async fn diff_git_patch(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
    Query(q): Query<DiffQuery>,
) -> std::result::Result<Response, ApiError> {
    let ws = validate_ws_id(&ws_id)?;
    let ws_store = state.ws_store.clone();
    let patch = run_blocking(move || {
        Ok(ws_store.diff_git_patch(&ws, &VersionId::new(q.from), &VersionId::new(q.to))?)
    })
    .await?;
    state.metrics.record_offline_op();
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/x-diff; charset=utf-8")],
        patch,
    )
        .into_response())
}

#[utoipa::path(
    post,
    path = "/workspaces/{ws_id}/fork",
    params(("ws_id" = String, Path, description = "Workspace ID")),
    request_body = ForkRequest,
    responses((status = 200, description = "Branch or workspace forked"))
)]
async fn fork_workspace(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(ws_id): Path<String>,
    Json(req): Json<ForkRequest>,
) -> ApiResult<serde_json::Value> {
    let ws = validate_ws_id(&ws_id)?;
    state.metrics.record_offline_op();
    if let Some(branch_name) = req.new_branch {
        validate_identifier("branch", &branch_name, true)?;
        let br = BranchName::new(branch_name);
        let state_bg = state.clone();
        let ws_bg = ws.clone();
        let br_bg = br.clone();
        let bref = run_blocking(move || {
            let ver = resolve_version(
                &state_bg,
                &ws_bg,
                req.branch.as_deref(),
                req.as_of.as_deref(),
            )?;
            Ok(state_bg.ws_store.fork_branch(&ws_bg, &ver, &br_bg)?)
        })
        .await?;
        state.notify_branch_changed(&ws, &br, &bref.head, bref.generation, true);
        state.record_audit_best_effort(
            "workspace.fork",
            Actor::Human,
            None,
            Some(&ws),
            serde_json::json!({
                "subject": principal.subject,
                "new_branch": br.0,
                "head": bref.head.0,
            }),
        );
        Ok(Json(serde_json::to_value(bref).map_err(KelsonError::from)?))
    } else {
        let dst = match req.dst_workspace_id {
            Some(raw) => {
                let id = validate_ws_id(&raw)?;
                check_principal_scope(
                    &state,
                    &principal,
                    Role::Writer,
                    Some(id.as_str()),
                    "workspace.fork",
                )?;
                id
            }
            None => {
                if !principal.has_wildcard_workspaces() || principal.scope_owner.is_some() {
                    return Err(ApiError::forbidden(
                        "scoped tokens must specify an authorized dst_workspace_id when forking a workspace",
                    ));
                }
                let generated = WorkspaceId::generate();
                check_principal_scope(
                    &state,
                    &principal,
                    Role::Writer,
                    Some(generated.as_str()),
                    "workspace.fork",
                )?;
                generated
            }
        };
        let state_bg = state.clone();
        let ws_bg = ws.clone();
        let subject_bg = principal.subject.clone();
        let (new_ws, commit) = run_blocking(move || {
            state_bg.check_workspace_count_quota_for(&subject_bg)?;
            let ver = resolve_version(
                &state_bg,
                &ws_bg,
                req.branch.as_deref(),
                req.as_of.as_deref(),
            )?;
            if state_bg.has_quota_enforcer() {
                let src_bytes: u64 = state_bg
                    .ws_store
                    .load_tree_at(&ws_bg, &ver)?
                    .files
                    .values()
                    .map(|e| e.size)
                    .sum();
                state_bg.check_workspace_bytes_projected_for(
                    &subject_bg,
                    dst.as_str(),
                    src_bytes,
                )?;
            }
            let (new_ws, commit) = state_bg.ws_store.fork_workspace(&ws_bg, &ver, Some(dst))?;
            state_bg.notify_workspace_mutated(&subject_bg, &new_ws, &commit.id);
            Ok((new_ws, commit))
        })
        .await?;
        state.record_audit_best_effort(
            "workspace.fork",
            Actor::Human,
            None,
            Some(&new_ws),
            serde_json::json!({
                "subject": principal.subject,
                "source_workspace": ws.0,
                "head": commit.id.0,
            }),
        );
        Ok(Json(serde_json::json!({
            "workspace_id": new_ws,
            "head": commit.id,
        })))
    }
}

#[utoipa::path(
    post,
    path = "/workspaces/{ws_id}/fanout",
    params(("ws_id" = String, Path, description = "Workspace ID")),
    request_body = FanoutBranchesRequest,
    responses((status = 200, description = "Sibling branches created atomically in O(1)", body = FanoutBranchesResponse))
)]
async fn fanout_branches(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(ws_id): Path<String>,
    Json(req): Json<FanoutBranchesRequest>,
) -> ApiResult<FanoutBranchesResponse> {
    let ws = validate_ws_id(&ws_id)?;
    check_principal_scope(
        &state,
        &principal,
        Role::Writer,
        Some(ws.as_str()),
        "workspace.fanout",
    )?;
    let source_branch = validate_branch_opt(req.source_branch)?;
    let as_of = req
        .as_of
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(VersionId::new);
    let prefix = req.prefix;
    let count = req.count;
    let state_bg = state.clone();
    let ws_bg = ws.clone();
    let src_bg = source_branch.clone();
    let subject_bg = principal.subject.clone();
    let created = run_blocking(move || {
        state_bg.check_workspace_bytes_quota_for(&subject_bg, &ws_bg, &src_bg, 0)?;
        Ok(state_bg.ws_store.fanout_branches(
            &ws_bg,
            &src_bg,
            count,
            &prefix,
            as_of.as_ref(),
            Actor::Human,
        )?)
    })
    .await?;

    let source_version_id = created
        .first()
        .map(|(_, v)| v.0.clone())
        .unwrap_or_default();
    let mut branches = Vec::with_capacity(created.len());
    for (br, ver) in created {
        state.notify_branch_changed(&ws, &br, &ver, 0, true);
        branches.push(FanoutBranchItem {
            branch: br.0,
            head_version_id: ver.0,
        });
    }
    state.metrics.record_offline_op();
    state.record_audit_best_effort(
        "workspace.fanout",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "source_branch": source_branch.0,
            "source_version_id": source_version_id,
            "count": branches.len(),
        }),
    );
    Ok(Json(FanoutBranchesResponse {
        workspace_id: ws.0,
        source_branch: source_branch.0,
        source_version_id,
        branches,
    }))
}

#[derive(Deserialize)]
struct CompareQuery {
    base: Option<String>,
    head: String,
}

#[utoipa::path(
    get,
    path = "/workspaces/{ws_id}/compare",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("base" = Option<String>, Query, description = "Base branch name (default: main)"),
        ("head" = String, Query, description = "Head branch name to compare against base")
    ),
    responses((status = 200, description = "Branch-to-branch comparison summary and unified diff", body = CompareBranchesResponse))
)]
async fn compare_branches(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
    Query(q): Query<CompareQuery>,
) -> ApiResult<CompareBranchesResponse> {
    let ws = validate_ws_id(&ws_id)?;
    let base_branch = validate_branch_opt(q.base)?;
    validate_identifier("head", &q.head, true)?;
    let head_branch = BranchName::new(q.head);
    let ws_store = state.ws_store.clone();
    let ws_bg = ws.clone();
    let summary =
        run_blocking(move || Ok(ws_store.compare_branches(&ws_bg, &base_branch, &head_branch)?))
            .await?;
    state.metrics.record_offline_op();
    let total_changed_files = summary.total_changed_files();
    let can_fast_forward = summary.can_fast_forward();
    Ok(Json(CompareBranchesResponse {
        workspace_id: ws.0,
        base_branch: summary.base_branch,
        head_branch: summary.head_branch,
        base_version_id: summary.base_version_id.0,
        head_version_id: summary.head_version_id.0,
        lca_version_id: summary.lca_version_id.map(|v| v.0),
        added: summary.added,
        modified: summary.modified,
        deleted: summary.deleted,
        unified_diff: summary.unified_diff,
        total_changed_files,
        can_fast_forward,
        has_conflicts_preview: summary.has_conflicts_preview,
    }))
}

#[utoipa::path(
    get,
    path = "/workspaces/{ws_id}/policy",
    params(("ws_id" = String, Path, description = "Workspace ID")),
    responses(
        (status = 200, description = "Per-workspace subtree scratch policy", body = WorkspacePolicyResponse),
        (status = 404, description = "Workspace not found", body = ErrorResponse)
    )
)]
async fn get_workspace_policy(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
) -> ApiResult<WorkspacePolicyResponse> {
    let ws = validate_ws_id(&ws_id)?;
    let ws_store = state.ws_store.clone();
    let ws_bg = ws.clone();
    let (policy, is_default) = run_blocking(move || {
        if ws_store.list_branches(&ws_bg)?.is_empty() {
            return Err(KelsonError::NotFound(format!("workspace {ws_bg}")).into());
        }
        Ok(ws_store.get_subtree_policy_with_status(&ws_bg)?)
    })
    .await?;
    state.metrics.record_offline_op();
    Ok(Json(WorkspacePolicyResponse {
        workspace_id: ws.0,
        scratch_prefixes: extract_scratch_prefixes(&policy),
        is_default,
    }))
}

#[utoipa::path(
    patch,
    path = "/workspaces/{ws_id}/policy",
    params(("ws_id" = String, Path, description = "Workspace ID")),
    request_body = UpdateWorkspacePolicyRequest,
    responses(
        (status = 200, description = "Updated per-workspace subtree scratch policy", body = WorkspacePolicyResponse),
        (status = 400, description = "Invalid scratch prefix", body = ErrorResponse),
        (status = 404, description = "Workspace not found", body = ErrorResponse)
    )
)]
async fn update_workspace_policy(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(ws_id): Path<String>,
    Json(req): Json<UpdateWorkspacePolicyRequest>,
) -> ApiResult<WorkspacePolicyResponse> {
    let ws = validate_ws_id(&ws_id)?;
    let ws_store_exists = state.ws_store.clone();
    let ws_exists = ws.clone();
    run_blocking(move || {
        if ws_store_exists.list_branches(&ws_exists)?.is_empty() {
            return Err(KelsonError::NotFound(format!("workspace {ws_exists}")).into());
        }
        Ok(())
    })
    .await?;
    let policy = subtree_policy_from_prefixes(&req.scratch_prefixes)?;
    let scratch_prefixes = extract_scratch_prefixes(&policy);
    let state_bg = state.clone();
    let ws_bg = ws.clone();
    run_blocking(move || {
        state_bg.ws_store.set_subtree_policy(&ws_bg, &policy)?;
        state_bg.prune_workspace_scratch(&ws_bg);
        Ok(())
    })
    .await?;
    // Evict warm compute leases for this workspace so subsequent compute executions
    // immediately observe the updated SubtreePolicy.
    let _ = state.leases.evict(&ws, None).await;
    state.metrics.record_offline_op();
    state.record_audit_best_effort(
        "workspace.policy.update",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "scratch_prefixes": scratch_prefixes,
        }),
    );
    Ok(Json(WorkspacePolicyResponse {
        workspace_id: ws.0,
        scratch_prefixes,
        is_default: false,
    }))
}

#[utoipa::path(
    post,
    path = "/workspaces/{ws_id}/merge",
    params(("ws_id" = String, Path, description = "Workspace ID")),
    request_body = MergeRequest,
    responses((status = 200, description = "Three-way merge result", body = MergeResponse))
)]
async fn merge_branches(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(ws_id): Path<String>,
    Json(req): Json<MergeRequest>,
) -> ApiResult<MergeResponse> {
    let ws = validate_ws_id(&ws_id)?;
    validate_identifier("branch", &req.ours, true)?;
    validate_identifier("branch", &req.theirs, true)?;
    let ours_branch = BranchName::new(req.ours);
    let theirs_branch = BranchName::new(req.theirs);
    let base_ver = req
        .base
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(VersionId::new);
    let state_bg = state.clone();
    let ws_bg = ws.clone();
    let ours_bg = ours_branch.clone();
    let theirs_bg = theirs_branch.clone();
    let subject_bg = principal.subject.clone();
    let (commit, generation, outcome) = run_blocking(move || {
        let prev_head = if state_bg.has_quota_enforcer() {
            Some(state_bg.ws_store.head(&ws_bg, &ours_bg)?)
        } else {
            None
        };
        let res = state_bg.ws_store.merge_branches_auto_with_generation(
            &ws_bg,
            base_ver.as_ref(),
            &ours_bg,
            &theirs_bg,
            Provenance::harness(None, None),
        )?;
        if state_bg.has_quota_enforcer() {
            let merged_bytes: u64 = state_bg
                .ws_store
                .load_tree(&res.0.tree_hash)?
                .files
                .values()
                .map(|e| e.size)
                .sum();
            if let Err(err) = state_bg.check_workspace_bytes_projected_for(
                &subject_bg,
                ws_bg.as_str(),
                merged_bytes,
            ) {
                if let Some(ref prev) = prev_head {
                    let _ =
                        state_bg
                            .ws_store
                            .rollback_branch(&ws_bg, &ours_bg, prev, Some(&res.0.id));
                }
                return Err(err.into());
            }
        }
        state_bg.notify_workspace_mutated(&subject_bg, &ws_bg, &res.0.id);
        Ok(res)
    })
    .await?;
    state.notify_branch_changed(&ws, &ours_branch, &commit.id, generation, true);
    state.metrics.record_offline_op();
    state.metrics.record_workspace_write();
    state.record_audit_best_effort(
        "workspace.merge",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "ours": ours_branch.0,
            "theirs": theirs_branch.0,
            "commit": commit.id.0,
            "clean": outcome.is_clean(),
            "conflicts": outcome.conflicts.len(),
        }),
    );
    Ok(Json(MergeResponse {
        commit: commit.id.0,
        clean: outcome.is_clean(),
        conflicts: outcome
            .conflicts
            .into_iter()
            .map(|c| MergeConflictDto {
                path: c.path,
                reason: c.reason,
            })
            .collect(),
    }))
}

#[utoipa::path(
    post,
    path = "/workspaces/{ws_id}/rollback",
    params(("ws_id" = String, Path, description = "Workspace ID")),
    request_body = WorkspaceRollbackRequest,
    responses(
        (status = 200, description = "Branch head rolled back atomically", body = WorkspaceRollbackResponse),
        (status = 409, description = "Optimistic CAS head mismatch", body = ErrorResponse)
    )
)]
async fn rollback_branch(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(ws_id): Path<String>,
    Json(req): Json<WorkspaceRollbackRequest>,
) -> ApiResult<WorkspaceRollbackResponse> {
    let ws = validate_ws_id(&ws_id)?;
    let branch = validate_branch_opt(req.branch)?;
    let target_raw = req.target_commit.trim().to_string();
    validate_identifier("target_commit", &target_raw, false)?;
    let target_ver = VersionId::new(&target_raw);
    let expected_ver = match req
        .expected_head
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            validate_identifier("expected_head", raw, false)?;
            Some(VersionId::new(raw))
        }
        None => None,
    };

    let state_bg = state.clone();
    let ws_bg = ws.clone();
    let br_bg = branch.clone();
    let subject_bg = principal.subject.clone();
    let (res, generation) = run_blocking(move || {
        if state_bg.has_quota_enforcer() {
            let target_tree = state_bg.ws_store.load_tree_at(&ws_bg, &target_ver)?;
            let target_bytes: u64 = target_tree.files.values().map(|e| e.size).sum();
            state_bg.check_workspace_bytes_projected_for(
                &subject_bg,
                ws_bg.as_str(),
                target_bytes,
            )?;
        }
        let res = state_bg.ws_store.rollback_branch(
            &ws_bg,
            &br_bg,
            &target_ver,
            expected_ver.as_ref(),
        )?;
        state_bg.notify_workspace_mutated(&subject_bg, &ws_bg, &res.new_head);
        let generation = state_bg
            .ws_store
            .get_branch(&ws_bg, &br_bg)
            .map(|(b, _)| b.generation)
            .unwrap_or(0);
        Ok((res, generation))
    })
    .await?;

    state.notify_branch_changed(&ws, &branch, &res.new_head, generation, true);
    state.metrics.record_offline_op();
    state.metrics.record_workspace_commit();
    state.record_audit_best_effort(
        "workspace.rollback",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "branch": branch.0,
            "previous_head": res.previous_head.0,
            "new_head": res.new_head.0,
        }),
    );
    Ok(Json(WorkspaceRollbackResponse {
        workspace_id: ws.0,
        branch: branch.0,
        previous_head: res.previous_head.0,
        new_head: res.new_head.0,
    }))
}

#[derive(Deserialize)]
struct ImportQuery {
    branch: Option<String>,
    message: Option<String>,
}

fn check_tar_uncompressed_quota(
    state: &AppState,
    subject: &str,
    ws: &WorkspaceId,
    branch: &BranchName,
    bytes: &[u8],
) -> std::result::Result<u64, ApiError> {
    use flate2::read::GzDecoder;
    use std::io::{Cursor, Read};
    use tar::{Archive, EntryType};

    const MAX_STREAM_SCAN_BYTES: u64 = 256 * 1024 * 1024 + 32 * 1024 * 1024;
    const MAX_ARCHIVE_ENTRIES: usize = 50_000;
    let head = state.ws_store.head(ws, branch)?;
    let tree = state.ws_store.load_tree_at(ws, &head)?;
    let policy = state.ws_store.get_subtree_policy(ws)?;
    let mut projected_sizes: HashMap<String, u64> = tree
        .files
        .iter()
        .map(|(path, entry)| (path.clone(), entry.size))
        .collect();
    let mut projected_total: u64 = projected_sizes.values().copied().sum();

    let is_gz = bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b;
    let reader: Box<dyn Read> = if is_gz {
        Box::new(GzDecoder::new(Cursor::new(bytes)).take(MAX_STREAM_SCAN_BYTES))
    } else {
        Box::new(Cursor::new(bytes).take(MAX_STREAM_SCAN_BYTES))
    };
    let mut archive = Archive::new(reader);
    let entries = archive.entries().map_err(|e| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            format!("invalid tar archive: {e}"),
        )
    })?;
    let mut entry_count: usize = 0;
    let mut total_file_bytes: u64 = 0;
    for entry_res in entries {
        entry_count += 1;
        if entry_count > MAX_ARCHIVE_ENTRIES {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                format!("archive exceeds max entries ({MAX_ARCHIVE_ENTRIES})"),
            ));
        }
        let entry = entry_res.map_err(|e| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                format!("invalid tar entry: {e}"),
            )
        })?;
        if matches!(
            entry.header().entry_type(),
            EntryType::Regular | EntryType::Continuous
        ) {
            let sz = entry.header().size().map_err(|e| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    format!("invalid tar entry size: {e}"),
                )
            })?;
            let normalized = entry.path().ok().and_then(|p| {
                let raw = p.to_string_lossy();
                let cleaned = raw.trim_start_matches("./").trim_end_matches('/');
                if cleaned.is_empty() {
                    None
                } else {
                    normalize_rel_path(cleaned).ok()
                }
            });
            if let Some(ref norm) = normalized
                && policy.classify(norm) == SubtreeClass::ScratchBlock
            {
                // Scratch entries are skipped by `import_tar_bytes` and do not enter the committed tree.
                continue;
            }
            total_file_bytes = total_file_bytes.saturating_add(sz);
            if let Some(norm) = normalized {
                let prev = projected_sizes.insert(norm, sz).unwrap_or(0);
                projected_total = projected_total.saturating_sub(prev).saturating_add(sz);
            } else {
                projected_total = projected_total.saturating_add(sz);
            }
            state.check_workspace_bytes_projected_for(subject, ws.as_str(), projected_total)?;
        }
    }
    Ok(total_file_bytes)
}

#[derive(utoipa::ToSchema)]
#[schema(value_type = String, format = Binary)]
struct BinaryPayload(#[allow(dead_code)] Vec<u8>);

#[utoipa::path(
    post,
    path = "/workspaces/{ws_id}/import",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("branch" = Option<String>, Query, description = "Branch name (default: main)"),
        ("message" = Option<String>, Query, description = "Commit message")
    ),
    request_body(
        content = inline(BinaryPayload),
        content_type = "application/octet-stream",
        description = "Raw .tar or .tar.gz archive bytes"
    ),
    responses((status = 200, description = "Archive imported atomically", body = ArchiveImportResponse))
)]
async fn import_archive(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(ws_id): Path<String>,
    Query(q): Query<ImportQuery>,
    body: Bytes,
) -> ApiResult<ArchiveImportResponse> {
    let ws = validate_ws_id(&ws_id)?;
    let branch = validate_branch_opt(q.branch)?;
    let msg = q.message.unwrap_or_else(|| "archive import".to_string());
    let compressed_len = body.len() as u64;
    let state_bg = state.clone();
    let ws_clone = ws.clone();
    let br_clone = branch.clone();
    let subject_bg = principal.subject.clone();
    let (resp, generation, usage_bytes) = run_blocking(move || {
        let measured = if state_bg.has_quota_enforcer() {
            check_tar_uncompressed_quota(&state_bg, &subject_bg, &ws_clone, &br_clone, &body)?
        } else {
            compressed_len
        };
        let (r, g) = import_tar_bytes(&state_bg.ws_store, &ws_clone, &br_clone, &body, &msg)?;
        state_bg.notify_workspace_mutated(&subject_bg, &ws_clone, &VersionId::new(&r.version));
        Ok((r, g, measured))
    })
    .await?;

    state.notify_branch_changed(
        &ws,
        &branch,
        &VersionId::new(&resp.version),
        generation,
        true,
    );
    state.metrics.record_offline_op();
    state.metrics.record_workspace_write();
    state.record_usage(UsageEvent {
        subject: principal.subject.clone(),
        workspace_id: Some(ws.0.clone()),
        kind: "workspace.import".to_string(),
        duration_ms: 0,
        bytes: usage_bytes,
        ..Default::default()
    });
    state.record_audit_best_effort(
        "workspace.import",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "branch": branch.0,
            "version": resp.version,
            "files_imported": resp.files_imported,
        }),
    );
    Ok(Json(resp))
}

#[derive(Deserialize)]
struct ExportQuery {
    branch: Option<String>,
    at: Option<String>,
    format: Option<String>,
}

#[utoipa::path(
    get,
    path = "/workspaces/{ws_id}/export",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("branch" = Option<String>, Query, description = "Branch name"),
        ("at" = Option<String>, Query, description = "Version ID"),
        ("format" = Option<String>, Query, description = "Archive format: tar.gz (default) or tar")
    ),
    responses((status = 200, description = "Workspace archive stream"))
)]
async fn export_archive(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
    Query(q): Query<ExportQuery>,
) -> std::result::Result<Response, ApiError> {
    let ws = validate_ws_id(&ws_id)?;
    let (gzip, content_type, ext) = match q.format.as_deref().unwrap_or("tar.gz") {
        "tar.gz" | "tgz" | "gzip" => (true, "application/gzip", "tar.gz"),
        "tar" => (false, "application/x-tar", "tar"),
        other => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                format!("unsupported export format '{other}' (use tar or tar.gz)"),
            ));
        }
    };
    let state_bg = state.clone();
    let ws_clone = ws.clone();
    let (ver, bytes) = run_blocking(move || {
        let ver = resolve_version(&state_bg, &ws_clone, q.branch.as_deref(), q.at.as_deref())?;
        let bytes = export_tar_bytes(&state_bg.ws_store, &ws_clone, &ver, gzip)?;
        Ok((ver, bytes))
    })
    .await?;
    state.metrics.record_offline_op();

    let safe_ws = sanitize_header_filename(&ws.0);
    let safe_ver = sanitize_header_filename(ver.short());
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(cd) = HeaderValue::from_str(&format!(
        "attachment; filename=\"{safe_ws}-{safe_ver}.{ext}\""
    )) {
        headers.insert(header::CONTENT_DISPOSITION, cd);
    }
    Ok((StatusCode::OK, headers, Body::from(bytes)).into_response())
}

// ---------- ExecutionEnv Zero-VM Filesystem Endpoints ----------

#[derive(Serialize)]
struct FsEntryJson {
    name: String,
    path: String,
    kind: ResolvedKind,
    size: u64,
    mtime_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    blob_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    symlink_target: Option<String>,
}

fn basename_of(rel: &str) -> String {
    rel.rsplit('/').next().unwrap_or(rel).to_string()
}

fn file_entry_to_json(rel: &str, entry: &FileEntry) -> FsEntryJson {
    FsEntryJson {
        name: basename_of(rel),
        path: rel.to_string(),
        kind: if entry.is_symlink() {
            ResolvedKind::Symlink
        } else {
            ResolvedKind::File
        },
        size: entry.size,
        mtime_ms: entry.mtime_ms,
        blob_hash: Some(entry.blob_hash.0.clone()),
        symlink_target: entry.symlink_target.clone(),
    }
}

fn dir_entry_to_json(rel: &str) -> FsEntryJson {
    FsEntryJson {
        name: basename_of(rel),
        path: rel.to_string(),
        kind: ResolvedKind::Directory,
        size: 0,
        mtime_ms: 0,
        blob_hash: None,
        symlink_target: None,
    }
}

fn resolve_version_and_gen(
    state: &AppState,
    ws: &WorkspaceId,
    branch: Option<&str>,
    at: Option<&str>,
) -> std::result::Result<(VersionId, u64), ApiError> {
    if let Some(v) = at {
        return Ok((VersionId::new(v), 0));
    }
    let b = match branch {
        Some(raw) => {
            validate_identifier("branch", raw, true)?;
            BranchName::new(raw)
        }
        None => BranchName::main_branch(),
    };
    let (bref, _) = state.ws_store.get_branch(ws, &b)?;
    Ok((bref.head, bref.generation))
}

#[derive(Deserialize)]
struct FsStatQuery {
    path: String,
    branch: Option<String>,
    at: Option<String>,
    follow_symlinks: Option<bool>,
    no_follow_final: Option<bool>,
}

#[utoipa::path(
    get,
    path = "/workspaces/{ws_id}/fs/stat",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("path" = String, Query, description = "Target path"),
        ("branch" = Option<String>, Query, description = "Branch name"),
        ("at" = Option<String>, Query, description = "Version ID"),
        ("follow_symlinks" = Option<bool>, Query, description = "Follow symlinks"),
        ("no_follow_final" = Option<bool>, Query, description = "Do not follow final symlink")
    ),
    responses((status = 200, description = "Entry metadata"))
)]
async fn fs_stat(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
    Query(q): Query<FsStatQuery>,
) -> ApiResult<serde_json::Value> {
    let ws = validate_ws_id(&ws_id)?;
    let state_bg = state.clone();
    let payload = run_blocking(move || {
        let (ver, generation) =
            resolve_version_and_gen(&state_bg, &ws, q.branch.as_deref(), q.at.as_deref())?;
        let tree = state_bg.ws_store.load_tree_at(&ws, &ver)?;
        let resolved = tree.resolve_path(
            &q.path,
            q.follow_symlinks.unwrap_or(false),
            q.no_follow_final.unwrap_or(false),
        )?;
        let (size, mtime_ms, blob_hash, symlink_target, executable) = match &resolved.entry {
            Some(e) => (
                e.size,
                e.mtime_ms,
                Some(e.blob_hash.0.clone()),
                e.symlink_target.clone(),
                e.executable,
            ),
            None => (0, 0, None, None, false),
        };
        Ok(serde_json::json!({
            "version": ver,
            "generation": generation,
            "path": q.path,
            "resolved_path": resolved.path,
            "kind": resolved.kind,
            "size": size,
            "mtime_ms": mtime_ms,
            "blob_hash": blob_hash,
            "symlink_target": symlink_target,
            "executable": executable,
        }))
    })
    .await?;
    state.metrics.record_offline_op();
    Ok(Json(payload))
}

#[derive(Deserialize)]
struct FsPathQuery {
    path: String,
    branch: Option<String>,
    at: Option<String>,
}

#[utoipa::path(
    get,
    path = "/workspaces/{ws_id}/fs/canonical",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("path" = String, Query, description = "Target path"),
        ("branch" = Option<String>, Query, description = "Branch name"),
        ("at" = Option<String>, Query, description = "Version ID")
    ),
    responses((status = 200, description = "Canonical resolved path"))
)]
async fn fs_canonical(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
    Query(q): Query<FsPathQuery>,
) -> ApiResult<serde_json::Value> {
    let ws = validate_ws_id(&ws_id)?;
    let state_bg = state.clone();
    let payload = run_blocking(move || {
        let (ver, _) =
            resolve_version_and_gen(&state_bg, &ws, q.branch.as_deref(), q.at.as_deref())?;
        let tree = state_bg.ws_store.load_tree_at(&ws, &ver)?;
        let resolved = tree.resolve_path(&q.path, true, false)?;
        Ok(serde_json::json!({
            "version": ver,
            "resolved_path": resolved.path,
            "kind": resolved.kind,
        }))
    })
    .await?;
    state.metrics.record_offline_op();
    Ok(Json(payload))
}

#[derive(Deserialize)]
struct FsReadQuery {
    path: String,
    branch: Option<String>,
    at: Option<String>,
    offset: Option<usize>,
    length: Option<usize>,
    no_follow_final: Option<bool>,
}

#[utoipa::path(
    get,
    path = "/workspaces/{ws_id}/fs/read",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("path" = String, Query, description = "Target file path"),
        ("branch" = Option<String>, Query, description = "Branch name"),
        ("at" = Option<String>, Query, description = "Version ID"),
        ("offset" = Option<usize>, Query, description = "Byte offset"),
        ("length" = Option<usize>, Query, description = "Byte length"),
        ("no_follow_final" = Option<bool>, Query, description = "Do not follow final symlink")
    ),
    responses((status = 200, description = "Raw file bytes"))
)]
async fn fs_read(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
    Query(q): Query<FsReadQuery>,
) -> std::result::Result<Response, ApiError> {
    let ws = validate_ws_id(&ws_id)?;
    let state_bg = state.clone();
    let (ver, entry, resolved_path, sliced) = run_blocking(move || {
        let (ver, _) =
            resolve_version_and_gen(&state_bg, &ws, q.branch.as_deref(), q.at.as_deref())?;
        let tree = state_bg.ws_store.load_tree_at(&ws, &ver)?;
        let resolved = tree.resolve_path(&q.path, true, q.no_follow_final.unwrap_or(false))?;
        if resolved.kind == ResolvedKind::Directory {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "is_directory",
                format!("is a directory: {}", q.path),
            ));
        }
        let entry = resolved
            .entry
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", q.path.clone()))?;
        let bytes = state_bg.ws_store.cas().get_bytes(&entry.blob_hash)?;
        let offset = q.offset.unwrap_or(0);
        let sliced = if offset >= bytes.len() {
            Vec::new()
        } else {
            match q.length {
                Some(len) => bytes[offset..bytes.len().min(offset.saturating_add(len))].to_vec(),
                None => bytes[offset..].to_vec(),
            }
        };
        Ok((ver, entry, resolved.path, sliced))
    })
    .await?;
    state.metrics.record_offline_op();

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(ver.as_str()) {
        headers.insert("x-kelson-version", v);
    }
    if let Ok(v) = HeaderValue::from_str(entry.blob_hash.as_str()) {
        headers.insert("x-kelson-blob-hash", v);
    }
    if let Ok(v) = HeaderValue::from_str(&entry.size.to_string()) {
        headers.insert("x-kelson-size", v);
    }
    if let Ok(v) = HeaderValue::from_str(&entry.mtime_ms.to_string()) {
        headers.insert("x-kelson-mtime-ms", v);
    }
    if let Ok(v) = HeaderValue::from_str(&percent_encode_header(&resolved_path)) {
        headers.insert("x-kelson-resolved-path", v);
    }
    Ok((StatusCode::OK, headers, Body::from(sliced)).into_response())
}

fn resolve_write_path(tree: &FileTree, raw: &str) -> std::result::Result<String, ApiError> {
    let target = tree.resolve_target_allow_missing(raw)?;
    if target.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "is_directory",
            format!("cannot write to directory: {raw}"),
        ));
    }
    if let Some(existing) = tree.get(&target)
        && existing.is_symlink()
    {
        match tree.resolve_path(&target, true, false) {
            Ok(resolved) => {
                if resolved.kind == ResolvedKind::Directory {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "is_directory",
                        format!("symlink target is a directory: {raw}"),
                    ));
                }
                return Ok(resolved.path);
            }
            Err(FsResolveError::NotFound(missing_target)) => {
                // Dangling symlink: validate normalized final target stays inside workspace.
                let norm = normalize_rel_path(&missing_target)?;
                if tree.is_dir(&norm) {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "is_directory",
                        format!("symlink target is a directory: {raw}"),
                    ));
                }
                return Ok(norm);
            }
            Err(e) => return Err(e.into()),
        }
    }
    if tree.is_dir(&target) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "is_directory",
            format!("is a directory: {raw}"),
        ));
    }
    Ok(target)
}

#[utoipa::path(
    post,
    path = "/workspaces/{ws_id}/fs/write",
    params(("ws_id" = String, Path, description = "Workspace ID")),
    request_body = FsWriteRequest,
    responses((status = 200, description = "File written", body = FsWriteResponse))
)]
async fn fs_write(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(ws_id): Path<String>,
    Json(req): Json<FsWriteRequest>,
) -> ApiResult<FsWriteResponse> {
    let data = BASE64.decode(req.content_b64.as_bytes()).map_err(|e| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            format!("bad base64: {e}"),
        )
    })?;
    if data.len() > MAX_FILE_BYTES {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            format!(
                "file exceeds MAX_FILE_BYTES ({} > {MAX_FILE_BYTES})",
                data.len()
            ),
        ));
    }
    let append = match req.mode.as_deref() {
        None | Some("") | Some("overwrite") => false,
        Some("append") => true,
        Some(other) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                format!("invalid write mode '{other}' (valid: overwrite, append)"),
            ));
        }
    };
    let ws = validate_ws_id(&ws_id)?;
    let branch = validate_branch_opt(req.branch)?;
    let msg = req
        .message
        .unwrap_or_else(|| format!("fs write {}", req.path));
    let executable = req.executable.unwrap_or(false);
    let written_bytes = data.len() as u64;

    let state_bg = state.clone();
    let ws_bg = ws.clone();
    let br_bg = branch.clone();
    let subject_bg = principal.subject.clone();
    let (commit, generation, resolved_path) = run_blocking(move || {
        let res = commit_with_retry(&state_bg.ws_store, &ws_bg, &br_bg, &msg, |tx| {
            let target = resolve_write_path(tx.working_tree(), &req.path)?;
            check_single_file_write_quota(
                &state_bg,
                &subject_bg,
                &ws_bg,
                tx,
                &target,
                data.len() as u64,
                append,
            )?;
            if append {
                tx.append(&target, &data)?;
            } else {
                tx.write(&target, &data, executable)?;
            }
            Ok(target)
        })?;
        state_bg.notify_workspace_mutated(&subject_bg, &ws_bg, &res.0.id);
        Ok(res)
    })
    .await?;
    state.notify_branch_changed(&ws, &branch, &commit.id, generation, true);
    state.metrics.record_offline_op();
    state.metrics.record_workspace_write();
    state.record_usage(UsageEvent {
        subject: principal.subject.clone(),
        workspace_id: Some(ws.0.clone()),
        kind: "workspace.write".to_string(),
        duration_ms: 0,
        bytes: written_bytes,
        ..Default::default()
    });
    state.record_audit_best_effort(
        "workspace.write",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "branch": branch.0,
            "path": resolved_path,
            "commit": commit.id.0,
        }),
    );
    Ok(Json(FsWriteResponse {
        version: commit.id.0,
        generation,
        resolved_path,
    }))
}

#[derive(Deserialize)]
struct FsBlobQuery {
    path: String,
    branch: Option<String>,
    executable: Option<bool>,
    message: Option<String>,
}

#[utoipa::path(
    put,
    path = "/workspaces/{ws_id}/fs/blob",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("path" = String, Query, description = "File path"),
        ("branch" = Option<String>, Query, description = "Branch name (default: main)"),
        ("executable" = Option<bool>, Query, description = "Mark file executable"),
        ("message" = Option<String>, Query, description = "Commit message")
    ),
    request_body(
        content = inline(BinaryPayload),
        content_type = "application/octet-stream",
        description = "Raw binary file bytes"
    ),
    responses((status = 200, description = "Raw blob written", body = FsWriteResponse))
)]
async fn fs_write_blob(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(ws_id): Path<String>,
    Query(q): Query<FsBlobQuery>,
    body: Bytes,
) -> ApiResult<FsWriteResponse> {
    if body.len() > MAX_FILE_BYTES {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            format!(
                "file exceeds MAX_FILE_BYTES ({} > {MAX_FILE_BYTES})",
                body.len()
            ),
        ));
    }
    let ws = validate_ws_id(&ws_id)?;
    let branch = validate_branch_opt(q.branch)?;
    let executable = q.executable.unwrap_or(false);
    let written_bytes = body.len() as u64;
    let msg = q
        .message
        .unwrap_or_else(|| format!("fs blob write {}", q.path));

    let state_bg = state.clone();
    let ws_bg = ws.clone();
    let br_bg = branch.clone();
    let subject_bg = principal.subject.clone();
    let (commit, generation, resolved_path) = run_blocking(move || {
        let res = commit_with_retry(&state_bg.ws_store, &ws_bg, &br_bg, &msg, |tx| {
            let target = resolve_write_path(tx.working_tree(), &q.path)?;
            check_single_file_write_quota(
                &state_bg,
                &subject_bg,
                &ws_bg,
                tx,
                &target,
                body.len() as u64,
                false,
            )?;
            tx.write(&target, &body, executable)?;
            Ok(target)
        })?;
        state_bg.notify_workspace_mutated(&subject_bg, &ws_bg, &res.0.id);
        Ok(res)
    })
    .await?;
    state.notify_branch_changed(&ws, &branch, &commit.id, generation, true);
    state.metrics.record_offline_op();
    state.metrics.record_workspace_write();
    state.record_usage(UsageEvent {
        subject: principal.subject.clone(),
        workspace_id: Some(ws.0.clone()),
        kind: "workspace.write".to_string(),
        duration_ms: 0,
        bytes: written_bytes,
        ..Default::default()
    });
    state.record_audit_best_effort(
        "workspace.write",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "branch": branch.0,
            "path": resolved_path,
            "commit": commit.id.0,
        }),
    );
    Ok(Json(FsWriteResponse {
        version: commit.id.0,
        generation,
        resolved_path,
    }))
}

#[utoipa::path(
    post,
    path = "/workspaces/{ws_id}/fs/batch",
    params(("ws_id" = String, Path, description = "Workspace ID")),
    request_body = FsBatchRequest,
    responses((status = 200, description = "Batch operations committed atomically", body = FsBatchResponse))
)]
async fn fs_batch(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(ws_id): Path<String>,
    Json(req): Json<FsBatchRequest>,
) -> ApiResult<FsBatchResponse> {
    if req.ops.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            "ops must not be empty",
        ));
    }
    let ws = validate_ws_id(&ws_id)?;
    let branch = validate_branch_opt(req.branch)?;
    let ops_count = req.ops.len();
    let msg = req
        .message
        .unwrap_or_else(|| format!("fs batch ({ops_count} ops)"));

    enum PreparedBatchOp {
        Write {
            path: String,
            bytes: Vec<u8>,
            executable: bool,
        },
        Delete {
            path: String,
            recursive: bool,
            force: bool,
        },
        Mkdir {
            path: String,
            recursive: bool,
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

    // Decode & validate all payloads upfront so quota checks run BEFORE writing any CAS blobs.
    let mut prepared = Vec::with_capacity(ops_count);
    let mut batch_added: u64 = 0;
    for op in req.ops {
        match op {
            BatchOp::Write {
                path,
                content,
                content_b64,
                executable,
            } => {
                let bytes = if let Some(b64) = content_b64 {
                    BASE64.decode(b64.as_bytes()).map_err(|e| {
                        ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "invalid",
                            format!("bad base64 for {path}: {e}"),
                        )
                    })?
                } else if let Some(text) = content {
                    text.as_bytes().to_vec()
                } else {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid",
                        format!("write op for {path} requires content or content_b64"),
                    ));
                };
                if bytes.len() > MAX_FILE_BYTES {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid",
                        format!(
                            "file {path} exceeds MAX_FILE_BYTES ({} > {MAX_FILE_BYTES})",
                            bytes.len()
                        ),
                    ));
                }
                batch_added = batch_added.saturating_add(bytes.len() as u64);
                prepared.push(PreparedBatchOp::Write {
                    path,
                    bytes,
                    executable: executable.unwrap_or(false),
                });
            }
            BatchOp::Delete {
                path,
                recursive,
                force,
            } => prepared.push(PreparedBatchOp::Delete {
                path,
                recursive: recursive.unwrap_or(false),
                force: force.unwrap_or(false),
            }),
            BatchOp::Mkdir { path, recursive } => prepared.push(PreparedBatchOp::Mkdir {
                path,
                recursive: recursive.unwrap_or(true),
            }),
            BatchOp::Rename {
                source,
                destination,
            } => prepared.push(PreparedBatchOp::Rename {
                source,
                destination,
            }),
            BatchOp::Symlink { path, target } => {
                prepared.push(PreparedBatchOp::Symlink { path, target })
            }
        }
    }

    let state_bg = state.clone();
    let ws_bg = ws.clone();
    let br_bg = branch.clone();
    let subject_bg = principal.subject.clone();
    let (commit, generation, batch_bytes) = run_blocking(move || {
        let res = commit_with_retry(&state_bg.ws_store, &ws_bg, &br_bg, &msg, |tx| {
            if state_bg.has_quota_enforcer() {
                let mut sim_sizes: HashMap<String, u64> = tx
                    .working_tree()
                    .files
                    .iter()
                    .map(|(p, e)| (p.clone(), e.size))
                    .collect();
                let policy = tx.policy().clone();
                for op in &prepared {
                    match op {
                        PreparedBatchOp::Write { path, bytes, .. } => {
                            if let Ok(target) = resolve_write_path(tx.working_tree(), path)
                                && policy.classify(&target) != SubtreeClass::ScratchBlock
                            {
                                sim_sizes.insert(target, bytes.len() as u64);
                            }
                        }
                        PreparedBatchOp::Delete {
                            path, recursive, ..
                        } => {
                            if let Ok(target) = tx.working_tree().resolve_target_allow_missing(path)
                            {
                                sim_sizes.remove(&target);
                                if *recursive {
                                    let prefix = format!("{target}/");
                                    sim_sizes.retain(|k, _| !k.starts_with(&prefix));
                                }
                            }
                        }
                        PreparedBatchOp::Symlink { path, target } => {
                            if let Ok(norm) = tx.working_tree().resolve_target_allow_missing(path)
                                && policy.classify(&norm) != SubtreeClass::ScratchBlock
                            {
                                sim_sizes.insert(norm, target.len() as u64);
                            }
                        }
                        PreparedBatchOp::Rename {
                            source,
                            destination,
                        } => {
                            if let (Ok(src), Ok(dst)) = (
                                tx.working_tree().resolve_target_allow_missing(source),
                                tx.working_tree().resolve_target_allow_missing(destination),
                            ) {
                                if let Some(sz) = sim_sizes.remove(&src) {
                                    sim_sizes.insert(dst.clone(), sz);
                                }
                                let src_prefix = format!("{src}/");
                                let moved: Vec<(String, u64)> = sim_sizes
                                    .iter()
                                    .filter(|(k, _)| k.starts_with(&src_prefix))
                                    .map(|(k, &v)| (k.clone(), v))
                                    .collect();
                                for (k, v) in moved {
                                    sim_sizes.remove(&k);
                                    let rel = &k[src_prefix.len()..];
                                    sim_sizes.insert(format!("{dst}/{rel}"), v);
                                }
                            }
                        }
                        PreparedBatchOp::Mkdir { .. } => {}
                    }
                }
                let projected_bytes: u64 = sim_sizes.values().sum();
                state_bg.check_workspace_bytes_projected_for(
                    &subject_bg,
                    ws_bg.as_str(),
                    projected_bytes,
                )?;
            }

            for op in &prepared {
                match op {
                    PreparedBatchOp::Write {
                        path,
                        bytes,
                        executable,
                    } => {
                        let target = resolve_write_path(tx.working_tree(), path)?;
                        tx.write(&target, bytes, *executable)?;
                    }
                    PreparedBatchOp::Delete {
                        path,
                        recursive,
                        force,
                    } => {
                        let target = match tx.working_tree().resolve_target_allow_missing(path) {
                            Ok(t) => t,
                            Err(FsResolveError::NotDirectory(_)) if *force => {
                                continue;
                            }
                            Err(e) => return Err(e.into()),
                        };
                        if target.is_empty() {
                            return Err(ApiError::new(
                                StatusCode::BAD_REQUEST,
                                "invalid",
                                "cannot remove workspace root",
                            ));
                        }
                        tx.rm_opts(&target, *recursive, *force)?;
                    }
                    PreparedBatchOp::Mkdir { path, recursive } => {
                        let target = tx.working_tree().resolve_target_allow_missing(path)?;
                        if !target.is_empty() {
                            tx.mkdir(&target, *recursive)?;
                        }
                    }
                    PreparedBatchOp::Rename {
                        source,
                        destination,
                    } => {
                        let src = tx.working_tree().resolve_target_allow_missing(source)?;
                        let dst = tx
                            .working_tree()
                            .resolve_target_allow_missing(destination)?;
                        tx.rename(&src, &dst)?;
                    }
                    PreparedBatchOp::Symlink { path, target } => {
                        let norm = tx.working_tree().resolve_target_allow_missing(path)?;
                        tx.write_symlink(&norm, target)?;
                    }
                }
            }
            let has_symlink_or_rename = prepared.iter().any(|op| {
                matches!(
                    op,
                    PreparedBatchOp::Symlink { .. } | PreparedBatchOp::Rename { .. }
                )
            });
            if has_symlink_or_rename {
                let symlinks: std::collections::BTreeMap<String, String> = tx
                    .working_tree()
                    .files
                    .iter()
                    .filter_map(|(p, e)| e.symlink_target.as_ref().map(|t| (p.clone(), t.clone())))
                    .collect();
                if !symlinks.is_empty() {
                    kelson_fs::validate_all_symlink_chains(&symlinks)?;
                }
            }
            if state_bg.has_quota_enforcer() {
                let total_bytes: u64 = tx.working_tree().files.values().map(|e| e.size).sum();
                state_bg.check_workspace_bytes_projected_for(
                    &subject_bg,
                    ws_bg.as_str(),
                    total_bytes,
                )?;
            }
            Ok(batch_added)
        })?;
        state_bg.notify_workspace_mutated(&subject_bg, &ws_bg, &res.0.id);
        Ok(res)
    })
    .await?;
    state.notify_branch_changed(&ws, &branch, &commit.id, generation, true);
    state.metrics.record_offline_op();
    state.metrics.record_workspace_write();
    state.record_usage(UsageEvent {
        subject: principal.subject.clone(),
        workspace_id: Some(ws.0.clone()),
        kind: "workspace.batch".to_string(),
        duration_ms: 0,
        bytes: batch_bytes,
        ..Default::default()
    });
    state.record_audit_best_effort(
        "workspace.batch",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "branch": branch.0,
            "ops_applied": ops_count,
            "commit": commit.id.0,
        }),
    );
    Ok(Json(FsBatchResponse {
        workspace_id: ws.0,
        branch: branch.0,
        version: commit.id.0,
        generation,
        ops_applied: ops_count,
    }))
}

#[utoipa::path(
    post,
    path = "/workspaces/{ws_id}/fs/truncate",
    params(("ws_id" = String, Path, description = "Workspace ID")),
    request_body = FsTruncateRequest,
    responses((status = 200, description = "File truncated"))
)]
async fn fs_truncate(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(ws_id): Path<String>,
    Json(req): Json<FsTruncateRequest>,
) -> ApiResult<serde_json::Value> {
    if req.size > MAX_FILE_BYTES {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            format!(
                "truncate size exceeds MAX_FILE_BYTES ({} > {MAX_FILE_BYTES})",
                req.size
            ),
        ));
    }
    let ws = validate_ws_id(&ws_id)?;
    let branch = validate_branch_opt(req.branch)?;
    let path_for_audit = req.path.clone();
    let msg = format!("fs truncate {}", req.path);
    let state_bg = state.clone();
    let ws_bg = ws.clone();
    let br_bg = branch.clone();
    let subject_bg = principal.subject.clone();
    let (commit, generation, _) = run_blocking(move || {
        let res = commit_with_retry(&state_bg.ws_store, &ws_bg, &br_bg, &msg, |tx| {
            let resolved = tx.working_tree().resolve_path(&req.path, true, false)?;
            if resolved.kind == ResolvedKind::Directory {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "is_directory",
                    format!("is a directory: {}", req.path),
                ));
            }
            if state_bg.has_quota_enforcer() {
                let current_total: u64 = tx.working_tree().files.values().map(|e| e.size).sum();
                let old_size = tx
                    .working_tree()
                    .get(&resolved.path)
                    .map(|e| e.size)
                    .unwrap_or(0);
                let projected = current_total
                    .saturating_sub(old_size)
                    .saturating_add(req.size as u64);
                state_bg.check_workspace_bytes_projected_for(
                    &subject_bg,
                    ws_bg.as_str(),
                    projected,
                )?;
            }
            tx.truncate(&resolved.path, req.size)?;
            Ok(())
        })?;
        state_bg.notify_workspace_mutated(&subject_bg, &ws_bg, &res.0.id);
        Ok(res)
    })
    .await?;
    state.notify_branch_changed(&ws, &branch, &commit.id, generation, true);
    state.metrics.record_offline_op();
    state.metrics.record_workspace_write();
    state.record_audit_best_effort(
        "workspace.write",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "branch": branch.0,
            "path": path_for_audit,
            "op": "truncate",
            "commit": commit.id.0,
        }),
    );
    Ok(Json(serde_json::json!({
        "version": commit.id,
        "generation": generation,
    })))
}

#[utoipa::path(
    post,
    path = "/workspaces/{ws_id}/fs/mkdir",
    params(("ws_id" = String, Path, description = "Workspace ID")),
    request_body = FsMkdirRequest,
    responses((status = 200, description = "Directory created"))
)]
async fn fs_mkdir(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(ws_id): Path<String>,
    Json(req): Json<FsMkdirRequest>,
) -> ApiResult<serde_json::Value> {
    let ws = validate_ws_id(&ws_id)?;
    let branch = validate_branch_opt(req.branch)?;
    let recursive = req.recursive.unwrap_or(false);
    let path_for_audit = req.path.clone();
    let msg = format!("fs mkdir {}", req.path);
    let ws_store = state.ws_store.clone();
    let ws_bg = ws.clone();
    let br_bg = branch.clone();
    let (ver, generation, changed) = run_blocking(move || {
        let outcome = commit_with_retry_opt(&ws_store, &ws_bg, &br_bg, &msg, |tx| {
            let target = tx.working_tree().resolve_target_allow_missing(&req.path)?;
            if target.is_empty() || (recursive && tx.working_tree().is_dir(&target)) {
                return Ok(None);
            }
            tx.mkdir(&target, recursive)?;
            Ok(Some(()))
        })?;
        match outcome {
            Some((commit, commit_gen, _)) => Ok((commit.id, commit_gen, true)),
            None => {
                let (bref, _) = ws_store.get_branch(&ws_bg, &br_bg)?;
                Ok((bref.head, bref.generation, false))
            }
        }
    })
    .await?;
    if changed {
        state.notify_branch_changed(&ws, &branch, &ver, generation, true);
        state.metrics.record_workspace_write();
        state.record_audit_best_effort(
            "workspace.mkdir",
            Actor::Human,
            None,
            Some(&ws),
            serde_json::json!({
                "subject": principal.subject,
                "branch": branch.0,
                "path": path_for_audit,
                "version": ver.0,
            }),
        );
    }
    state.metrics.record_offline_op();
    Ok(Json(serde_json::json!({
        "version": ver,
        "generation": generation,
    })))
}

#[utoipa::path(
    post,
    path = "/workspaces/{ws_id}/fs/rename",
    params(("ws_id" = String, Path, description = "Workspace ID")),
    request_body = FsRenameRequest,
    responses((status = 200, description = "Entry renamed"))
)]
async fn fs_rename(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(ws_id): Path<String>,
    Json(req): Json<FsRenameRequest>,
) -> ApiResult<serde_json::Value> {
    let ws = validate_ws_id(&ws_id)?;
    let branch = validate_branch_opt(req.branch)?;
    let src_audit = req.source.clone();
    let dst_audit = req.destination.clone();
    let msg = format!("fs rename {} -> {}", req.source, req.destination);
    let ws_store = state.ws_store.clone();
    let ws_bg = ws.clone();
    let br_bg = branch.clone();
    let (commit, generation, _) = run_blocking(move || {
        commit_with_retry(&ws_store, &ws_bg, &br_bg, &msg, |tx| {
            let src = tx
                .working_tree()
                .resolve_target_allow_missing(&req.source)?;
            let dst = tx
                .working_tree()
                .resolve_target_allow_missing(&req.destination)?;
            tx.rename(&src, &dst)?;
            Ok(())
        })
    })
    .await?;
    state.notify_branch_changed(&ws, &branch, &commit.id, generation, true);
    state.metrics.record_offline_op();
    state.metrics.record_workspace_write();
    state.record_audit_best_effort(
        "workspace.rename",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "branch": branch.0,
            "source": src_audit,
            "destination": dst_audit,
            "commit": commit.id.0,
        }),
    );
    Ok(Json(serde_json::json!({
        "version": commit.id,
        "generation": generation,
    })))
}

#[utoipa::path(
    post,
    path = "/workspaces/{ws_id}/fs/remove",
    params(("ws_id" = String, Path, description = "Workspace ID")),
    request_body = FsRemoveRequest,
    responses((status = 200, description = "Entry removed"))
)]
async fn fs_remove(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(ws_id): Path<String>,
    Json(req): Json<FsRemoveRequest>,
) -> ApiResult<serde_json::Value> {
    let ws = validate_ws_id(&ws_id)?;
    let branch = validate_branch_opt(req.branch)?;
    let recursive = req.recursive.unwrap_or(false);
    let force = req.force.unwrap_or(false);
    let path_audit = req.path.clone();
    let msg = format!("fs remove {}", req.path);
    let state_bg = state.clone();
    let ws_bg = ws.clone();
    let br_bg = branch.clone();
    let subject_bg = principal.subject.clone();
    let (ver, generation, removed) = run_blocking(move || {
        let outcome = commit_with_retry_opt(&state_bg.ws_store, &ws_bg, &br_bg, &msg, |tx| {
            let target = match tx.working_tree().resolve_target_allow_missing(&req.path) {
                Ok(t) => t,
                Err(FsResolveError::NotDirectory(_)) if force => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            if target.is_empty() {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    "cannot remove workspace root",
                ));
            }
            let ok = tx.rm_opts(&target, recursive, force)?;
            if ok { Ok(Some(true)) } else { Ok(None) }
        })?;
        match outcome {
            Some((commit, commit_gen, _)) => {
                state_bg.notify_workspace_mutated(&subject_bg, &ws_bg, &commit.id);
                Ok((commit.id, commit_gen, true))
            }
            None => {
                let (bref, _) = state_bg.ws_store.get_branch(&ws_bg, &br_bg)?;
                Ok((bref.head, bref.generation, false))
            }
        }
    })
    .await?;
    if removed {
        state.notify_branch_changed(&ws, &branch, &ver, generation, true);
        state.metrics.record_workspace_write();
        state.record_audit_best_effort(
            "workspace.remove",
            Actor::Human,
            None,
            Some(&ws),
            serde_json::json!({
                "subject": principal.subject,
                "branch": branch.0,
                "path": path_audit,
                "commit": ver.0,
            }),
        );
    }
    state.metrics.record_offline_op();
    Ok(Json(serde_json::json!({
        "version": ver,
        "generation": generation,
        "removed": removed,
    })))
}

#[utoipa::path(
    get,
    path = "/workspaces/{ws_id}/fs/listdir",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("path" = String, Query, description = "Directory path"),
        ("branch" = Option<String>, Query, description = "Branch name"),
        ("at" = Option<String>, Query, description = "Version ID")
    ),
    responses((status = 200, description = "Directory listing"))
)]
async fn fs_listdir(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
    Query(q): Query<FsPathQuery>,
) -> ApiResult<serde_json::Value> {
    let ws = validate_ws_id(&ws_id)?;
    let branch_name = validate_branch_opt(q.branch.clone())?;
    let state_bg = state.clone();
    let payload = run_blocking(move || {
        let (ver, generation) = resolve_version_and_gen(
            &state_bg,
            &ws,
            Some(branch_name.0.as_str()),
            q.at.as_deref(),
        )?;
        let tree = state_bg.ws_store.load_tree_at(&ws, &ver)?;
        let resolved = tree.resolve_path(&q.path, true, false)?;
        if resolved.kind != ResolvedKind::Directory {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "not_directory",
                format!("not a directory: {}", q.path),
            ));
        }
        let mut entries = Vec::new();
        for (_name, full, is_dir) in tree.direct_children(&resolved.path) {
            if is_dir {
                entries.push(dir_entry_to_json(&full));
            } else if let Some(e) = tree.get(&full) {
                entries.push(file_entry_to_json(&full, e));
            }
        }
        Ok(serde_json::json!({
            "version": ver,
            "generation": generation,
            "path": resolved.path,
            "entries": entries,
        }))
    })
    .await?;
    state.metrics.record_offline_op();
    Ok(Json(payload))
}

#[utoipa::path(
    get,
    path = "/workspaces/{ws_id}/fs/tree",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("path" = String, Query, description = "Root path"),
        ("branch" = Option<String>, Query, description = "Branch name"),
        ("at" = Option<String>, Query, description = "Version ID")
    ),
    responses((status = 200, description = "Recursive directory tree"))
)]
async fn fs_tree(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
    Query(q): Query<FsPathQuery>,
) -> ApiResult<serde_json::Value> {
    let ws = validate_ws_id(&ws_id)?;
    let branch_name = validate_branch_opt(q.branch.clone())?;
    let state_bg = state.clone();
    let payload = run_blocking(move || {
        let (ver, generation) = resolve_version_and_gen(
            &state_bg,
            &ws,
            Some(branch_name.0.as_str()),
            q.at.as_deref(),
        )?;
        let tree = state_bg.ws_store.load_tree_at(&ws, &ver)?;

        let resolved = match tree.resolve_path(&q.path, false, false) {
            Ok(r) => r,
            Err(FsResolveError::NotFound(_)) => {
                return Ok(serde_json::json!({
                    "version": ver,
                    "generation": generation,
                    "root_exists": false,
                    "root_kind": null,
                    "root_path": "",
                    "follow_target": null,
                    "entries": [],
                }));
            }
            Err(e) => return Err(e.into()),
        };

        let follow_target = if resolved.kind == ResolvedKind::Symlink {
            match tree.resolve_path(&q.path, true, false) {
                Ok(target) => {
                    let (size, mtime_ms, blob_hash, symlink_target) = match &target.entry {
                        Some(e) => (
                            e.size,
                            e.mtime_ms,
                            Some(e.blob_hash.0.clone()),
                            e.symlink_target.clone(),
                        ),
                        None => (0, 0, None, None),
                    };
                    Some(serde_json::json!({
                        "exists": true,
                        "kind": target.kind,
                        "path": target.path,
                        "size": size,
                        "mtime_ms": mtime_ms,
                        "blob_hash": blob_hash,
                        "symlink_target": symlink_target,
                    }))
                }
                Err(_) => Some(serde_json::json!({ "exists": false })),
            }
        } else {
            None
        };

        let mut entries = Vec::new();
        match resolved.kind {
            ResolvedKind::File | ResolvedKind::Symlink => {
                if let Some(ref e) = resolved.entry {
                    entries.push(file_entry_to_json(&resolved.path, e));
                }
            }
            ResolvedKind::Directory => {
                let prefix = if resolved.path.is_empty() {
                    String::new()
                } else {
                    format!("{}/", resolved.path)
                };
                // Track implicit directories as well as explicit ones.
                let mut dir_set = std::collections::BTreeSet::new();
                for d in &tree.dirs {
                    let matches = if prefix.is_empty() {
                        true
                    } else {
                        d.starts_with(&prefix)
                    };
                    if matches {
                        dir_set.insert(d.clone());
                    }
                }
                for (p, e) in &tree.files {
                    let rest = if prefix.is_empty() {
                        p.as_str()
                    } else if let Some(r) = p.strip_prefix(&prefix) {
                        r
                    } else {
                        continue;
                    };
                    let mut acc = prefix.clone();
                    let parts: Vec<&str> = rest.split('/').collect();
                    for seg in &parts[..parts.len().saturating_sub(1)] {
                        acc.push_str(seg);
                        dir_set.insert(acc.clone());
                        acc.push('/');
                    }
                    entries.push(file_entry_to_json(p, e));
                }
                for d in dir_set {
                    entries.push(dir_entry_to_json(&d));
                }
            }
        }

        Ok(serde_json::json!({
            "version": ver,
            "generation": generation,
            "root_exists": true,
            "root_kind": resolved.kind,
            "root_path": resolved.path,
            "follow_target": follow_target,
            "entries": entries,
        }))
    })
    .await?;
    state.metrics.record_offline_op();
    Ok(Json(payload))
}

#[utoipa::path(
    post,
    path = "/workspaces/{ws_id}/fs/flush",
    params(("ws_id" = String, Path, description = "Workspace ID")),
    request_body = FsFlushRequest,
    responses((status = 200, description = "Head durability fence confirmed"))
)]
async fn fs_flush(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
    Json(req): Json<FsFlushRequest>,
) -> ApiResult<serde_json::Value> {
    let ws = validate_ws_id(&ws_id)?;
    let branch = validate_branch_opt(req.branch)?;
    let ws_store = state.ws_store.clone();
    let payload = run_blocking(move || {
        let (bref, _) = ws_store.get_branch(&ws, &branch)?;
        let tree = ws_store.load_tree_at(&ws, &bref.head)?;
        let resolved = tree.resolve_path(&req.path, true, false)?;
        match req.kind.as_str() {
            "file" => {
                if resolved.kind == ResolvedKind::Directory {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "is_directory",
                        format!("is a directory: {}", req.path),
                    ));
                }
            }
            "dir" => {
                if resolved.kind != ResolvedKind::Directory {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "not_directory",
                        format!("not a directory: {}", req.path),
                    ));
                }
            }
            other => {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    format!("invalid flush kind: {other}"),
                ));
            }
        }
        Ok(serde_json::json!({
            "version": bref.head,
            "generation": bref.generation,
            "fence_token": bref.fence_token,
            "head_store": ws_store.head_store_name(),
        }))
    })
    .await?;
    state.metrics.record_offline_op();
    Ok(Json(payload))
}

#[derive(Deserialize)]
struct WatchQuery {
    branch: Option<String>,
    since_generation: Option<u64>,
}

#[utoipa::path(
    get,
    path = "/workspaces/{ws_id}/fs/watch",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("branch" = Option<String>, Query, description = "Branch name (default: main)"),
        ("since_generation" = Option<u64>, Query, description = "Replay branch change events after this generation (also accepted via Last-Event-ID header)")
    ),
    responses(
        (status = 200, description = "Server-Sent Events stream of branch change notifications", content_type = "text/event-stream")
    )
)]
async fn fs_watch(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<WatchQuery>,
) -> std::result::Result<Sse<impl Stream<Item = std::result::Result<Event, Infallible>>>, ApiError>
{
    let ws = validate_ws_id(&ws_id)?;
    let branch = validate_branch_opt(q.branch)?;
    let since_gen = q.since_generation.or_else(|| {
        headers
            .get("last-event-id")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
    });

    // Subscribe BEFORE reading head/history so no commit between read and subscribe is missed.
    let rx = state.watch_tx.subscribe();
    let ws_store = state.ws_store.clone();
    let ws_bg = ws.clone();
    let br_bg = branch.clone();
    let (bref, _) = run_blocking(move || Ok(ws_store.get_branch(&ws_bg, &br_bg)?)).await?;
    let (missed, history_gap) = match since_gen {
        Some(g) => state.missed_watch_events(&ws, &branch, g),
        None => (Vec::new(), false),
    };
    let mut last_sent_gen = since_gen.unwrap_or(bref.generation);
    let ready_payload = serde_json::json!({
        "workspace_id": ws.0,
        "branch": branch.0,
        "head": bref.head.0,
        "generation": bref.generation,
    })
    .to_string();

    let mut initial_events: Vec<std::result::Result<Event, Infallible>> =
        Vec::with_capacity(2 + missed.len());
    // Omit `id` on `ready` when replaying missed events so clients don't skip past unseen events on reconnect.
    let ready_ev = if since_gen.is_some() && (!missed.is_empty() || history_gap) {
        Event::default().event("ready").data(ready_payload)
    } else {
        Event::default()
            .id(bref.generation.to_string())
            .event("ready")
            .data(ready_payload)
    };
    initial_events.push(Ok(ready_ev));

    let gap_detected = since_gen.is_some_and(|g| {
        history_gap
            || (missed.is_empty() && g < bref.generation)
            || missed
                .first()
                .is_some_and(|ev| ev.generation > g.saturating_add(1))
    });
    if gap_detected {
        let resync_data = serde_json::json!({
            "workspace_id": ws.0,
            "branch": branch.0,
            "head": bref.head.0,
            "generation": bref.generation,
        })
        .to_string();
        initial_events.push(Ok(Event::default()
            .id(bref.generation.to_string())
            .event("resync")
            .data(resync_data)));
    }
    for ev in missed {
        if ev.generation > last_sent_gen {
            last_sent_gen = ev.generation;
        }
        let data = serde_json::to_string(&ev).unwrap_or_default();
        let ev_name = if ev.deleted { "deleted" } else { "change" };
        initial_events.push(Ok(Event::default()
            .id(ev.generation.to_string())
            .event(ev_name)
            .data(data)));
    }
    if bref.generation > last_sent_gen {
        last_sent_gen = bref.generation;
    }

    let ws_filter = ws.0;
    let br_filter = branch.0;
    let initial = stream::iter(initial_events);
    let updates = stream::unfold(
        (rx, ws_filter, br_filter, last_sent_gen, false),
        |(mut rx, ws_f, br_f, mut last_gen, closed)| async move {
            if closed {
                return None;
            }
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if ev.workspace_id == ws_f
                            && ev.branch == br_f
                            && (ev.deleted || ev.generation > last_gen)
                        {
                            if ev.generation > last_gen {
                                last_gen = ev.generation;
                            }
                            let data = serde_json::to_string(&ev).unwrap_or_default();
                            let ev_name = if ev.deleted { "deleted" } else { "change" };
                            let event = Event::default()
                                .id(ev.generation.to_string())
                                .event(ev_name)
                                .data(data);
                            return Some((
                                Ok::<_, Infallible>(event),
                                (rx, ws_f, br_f, last_gen, ev.deleted),
                            ));
                        }
                    }
                    Err(RecvError::Lagged(skipped)) => {
                        let data = serde_json::json!({ "skipped": skipped }).to_string();
                        let event = Event::default().event("resync").data(data);
                        return Some((
                            Ok::<_, Infallible>(event),
                            (rx, ws_f, br_f, last_gen, false),
                        ));
                    }
                    Err(RecvError::Closed) => return None,
                }
            }
        },
    );

    let combined = futures_util::stream::StreamExt::chain(initial, updates);
    Ok(Sse::new(combined).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}

// ---------- Compute Endpoints ----------

struct AttachmentDropGuard {
    compute: std::sync::Arc<dyn ComputeBackend>,
    attachment_id: Option<AttachmentId>,
    in_use: Option<crate::lease::InUseGuard>,
}

impl AttachmentDropGuard {
    fn disarm(&mut self) -> (Option<AttachmentId>, Option<crate::lease::InUseGuard>) {
        (self.attachment_id.take(), self.in_use.take())
    }

    /// Completes lease check-in or release while keeping the drop guard armed across any
    /// cancellable `.await` so client/SSE disconnect can never leak the attachment or slot.
    async fn finish_or_checkin(
        mut self,
        leases: &crate::lease::WarmLeaseManager,
        checkin_target: Option<(
            WorkspaceId,
            BranchName,
            SpecFingerprint,
            VersionId,
            u64,
            Duration,
        )>,
    ) {
        if let Some((ws, branch, spec_fp, latest_version, exec_count, ttl)) = checkin_target {
            if let (Some(id), Some(in_use)) = self.disarm() {
                // `checkin_with_spec_now` transfers ownership synchronously before yielding on any evicted releases.
                if let Some(join) = leases.checkin_with_spec_now(
                    ws,
                    branch,
                    spec_fp,
                    id,
                    latest_version,
                    exec_count,
                    ttl,
                    in_use,
                ) {
                    let _ = join.await;
                }
            }
        } else {
            if let Some(id) = self.attachment_id.as_ref() {
                let _ = self.compute.release(id).await;
            }
            self.attachment_id = None;
            drop(self.in_use.take());
        }
    }

    /// Releases the attachment while keeping the guard armed across `release().await`,
    /// returning the backend release result.
    async fn release_now_result(mut self) -> kelson_core::Result<()> {
        let res = if let Some(id) = self.attachment_id.as_ref() {
            self.compute.release(id).await
        } else {
            Ok(())
        };
        self.attachment_id = None;
        drop(self.in_use.take());
        res
    }
}

impl Drop for AttachmentDropGuard {
    fn drop(&mut self) {
        if let Some(id) = self.attachment_id.take() {
            let compute = std::sync::Arc::clone(&self.compute);
            let in_use = self.in_use.take();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = compute.release(&id).await;
                    drop(in_use);
                });
            }
        }
    }
}

#[utoipa::path(
    get,
    path = "/compute/leases",
    responses((status = 200, description = "Active warm compute leases and manual attachments", body = ComputeLeasesResponse))
)]
async fn compute_list_leases(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
) -> Json<ComputeLeasesResponse> {
    let raw_leases = state.leases.list().await;
    let raw_manual = state.list_manual_attachments();
    let mut all_ws: Vec<String> = Vec::with_capacity(raw_leases.len() + raw_manual.len());
    for l in &raw_leases {
        all_ws.push(l.workspace_id.clone());
    }
    for m in &raw_manual {
        all_ws.push(m.workspace_id.clone());
    }
    all_ws.sort();
    all_ws.dedup();
    let state_bg = state.clone();
    let visible: HashSet<String> = tokio::task::spawn_blocking(move || {
        state_bg
            .filter_visible_workspaces(&principal, all_ws)
            .into_iter()
            .collect()
    })
    .await
    .unwrap_or_default();
    let leases: Vec<ComputeLeaseDto> = raw_leases
        .into_iter()
        .filter(|l| visible.contains(&l.workspace_id))
        .map(|l| ComputeLeaseDto {
            remaining_ttl_ms: l.ttl_ms.saturating_sub(l.idle_ms),
            workspace_id: l.workspace_id,
            branch: l.branch,
            attachment_id: l.attachment_id,
            base_version: l.base_version,
            idle_ms: l.idle_ms,
            exec_count: l.exec_count,
            ttl_ms: l.ttl_ms,
        })
        .collect();
    let manual_attachments: Vec<ManualAttachmentDto> = raw_manual
        .into_iter()
        .filter(|m| visible.contains(&m.workspace_id))
        .collect();
    let active_count = leases.len();
    Json(ComputeLeasesResponse {
        leases,
        manual_attachments,
        default_ttl_ms: state.leases.default_ttl_ms(),
        manual_attach_ttl_ms: state.manual_attach_ttl.as_millis() as u64,
        active_count,
        backend: state.compute.backend_name().to_string(),
    })
}

#[utoipa::path(
    delete,
    path = "/compute/leases/{ws_id}",
    params(
        ("ws_id" = String, Path, description = "Workspace ID"),
        ("branch" = Option<String>, Query, description = "Optional branch name")
    ),
    responses((status = 200, description = "Warm compute leases evicted"))
)]
async fn compute_evict_lease(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(ws_id): Path<String>,
    Query(q): Query<BranchQuery>,
) -> ApiResult<serde_json::Value> {
    let ws = validate_ws_id(&ws_id)?;
    let br = match q.branch {
        Some(b) => {
            validate_identifier("branch", &b, true)?;
            Some(BranchName::new(b))
        }
        None => None,
    };
    let evicted = state.leases.evict(&ws, br.as_ref()).await;
    state.record_audit_best_effort(
        "compute.evict_lease",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "branch": br.as_ref().map(|b| b.0.as_str()),
            "evicted": evicted,
        }),
    );
    Ok(Json(serde_json::json!({ "evicted": evicted })))
}

#[utoipa::path(
    post,
    path = "/compute/attach",
    request_body = ComputeAttachRequest,
    responses((status = 200, description = "Compute attachment handle"))
)]
async fn compute_attach(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(req): Json<ComputeAttachRequest>,
) -> ApiResult<serde_json::Value> {
    let ws = validate_ws_id(&req.workspace_id)?;
    check_principal_scope(
        &state,
        &principal,
        Role::Writer,
        Some(ws.as_str()),
        "compute.attach",
    )?;
    let branch = validate_branch_opt(req.branch)?;
    let explicit_network = req.network.clone();
    let (spec, _) = parse_compute_spec(
        &ws,
        req.image,
        req.vcpu,
        req.memory_mib,
        req.network,
        req.allowed_hosts,
        req.spec_hint,
        None,
        req.gpu_count,
        req.shm_size_mib,
        req.cache_mounts,
    )?;
    let approved = req.approved.unwrap_or(false);
    check_compute_approval(&state, &principal, &spec, approved, "compute.attach")?;
    validate_network_policy_for_backend(
        state.compute.backend_name(),
        explicit_network.as_deref(),
        &spec,
    )?;
    let usage_vcpu = spec.vcpu;
    let usage_mem = spec.memory_mib;
    let usage_gpu_type = spec.gpu.as_ref().map(|g| g.gpu_type.clone());
    let usage_gpu_count = spec.gpu.as_ref().map(|g| g.count).unwrap_or(0);

    let in_use = state
        .prepare_cold_attach_checked(&principal.subject, Some((&ws, &branch)))
        .await?;
    let att = match state
        .compute
        .attach(&ws, &branch, spec.clone(), approved)
        .await
    {
        Ok(a) => a,
        Err(e) => {
            drop(in_use);
            return Err(e.into());
        }
    };
    state.metrics.record_attach(att.attach_ms);
    state.record_usage(UsageEvent {
        subject: principal.subject.clone(),
        workspace_id: Some(ws.0.clone()),
        kind: "compute.attach".to_string(),
        duration_ms: att.attach_ms.round().max(0.0) as u64,
        bytes: 0,
        vcpu: usage_vcpu,
        memory_mib: usage_mem,
        gpu_type: usage_gpu_type,
        gpu_count: usage_gpu_count,
    });
    state.register_manual_guard_with_spec(
        att.attachment_id.clone(),
        att.workspace_id.clone(),
        att.branch.clone(),
        Some(principal.subject.clone()),
        in_use,
        Some(spec),
    );
    state.record_audit_best_effort(
        "compute.attach",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "branch": branch.0,
            "attachment_id": att.attachment_id.0,
            "attach_ms": att.attach_ms,
        }),
    );
    Ok(Json(serde_json::to_value(att).map_err(KelsonError::from)?))
}

#[utoipa::path(
    post,
    path = "/compute/exec",
    request_body = ComputeExecRequest,
    responses((status = 200, description = "Command execution output", body = ComputeExecResponse))
)]
async fn compute_exec(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(req): Json<ComputeExecRequest>,
) -> std::result::Result<Response, ApiError> {
    let (command, command_blake3) = if let Some(argv) = req.argv {
        if argv.is_empty() {
            return Ok(Json(ComputeExecResponse {
                status: "spawn_error".to_string(),
                exit_code: None,
                error: Some("empty argv".to_string()),
                chunks: Vec::new(),
                committed_version: None,
                duration_ms: 0.0,
                attach_ms: 0.0,
                warm_lease_hit: false,
                handoff_h1_ms: None,
                handoff_h2_ms: None,
                unified_diff: None,
                scratch_warning: None,
            })
            .into_response());
        }
        let digest = crate::receipt::ExecutionReceiptV1::argv_digest(&argv);
        (ExecCommand::Argv(argv), digest)
    } else if let Some(cmd) = req.command {
        let digest = crate::receipt::ExecutionReceiptV1::command_digest(&cmd);
        (ExecCommand::Shell(cmd), digest)
    } else {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            "either command or argv must be provided",
        ));
    };

    let ws = validate_ws_id(&req.workspace_id)?;
    check_principal_scope(
        &state,
        &principal,
        Role::Writer,
        Some(ws.as_str()),
        "compute.exec",
    )?;
    let branch = validate_branch_opt(req.branch)?;
    let cwd = match req.cwd {
        Some(c) if !c.trim().is_empty() => Some(normalize_dir_path(&c)?),
        _ => None,
    };
    let explicit_network = req.network.clone();
    let (spec, _) = parse_compute_spec(
        &ws,
        req.image,
        req.vcpu,
        req.memory_mib,
        req.network,
        req.allowed_hosts,
        req.spec_hint,
        None,
        req.gpu_count,
        req.shm_size_mib,
        req.cache_mounts,
    )?;
    let approved = req.approved.unwrap_or(false);
    check_compute_approval(&state, &principal, &spec, approved, "compute.exec")?;
    validate_network_policy_for_backend(
        state.compute.backend_name(),
        explicit_network.as_deref(),
        &spec,
    )?;

    let spec_fp = SpecFingerprint::from_spec(&spec);
    let effective_ttl = state
        .leases
        .effective_ttl_for_spec(&spec, req.warm_lease_ms.map(Duration::from_millis));
    let usage_vcpu = spec.vcpu;
    let usage_mem = spec.memory_mib;
    let usage_gpu_type = spec.gpu.as_ref().map(|g| g.gpu_type.clone());
    let usage_gpu_count = spec.gpu.as_ref().map(|g| g.count).unwrap_or(0);

    let ws_store_head = state.ws_store.clone();
    let ws_head = ws.clone();
    let br_head = branch.clone();
    let current_head = run_blocking(move || Ok(ws_store_head.head(&ws_head, &br_head)?)).await?;

    let (att_id, mut latest_version, exec_count, warm_lease_hit, attach_ms, in_use_guard) =
        if !effective_ttl.is_zero()
            && let Some(hit) = state
                .leases
                .checkout_with_spec(&ws, &branch, &spec_fp, &current_head)
                .await
        {
            state.metrics.record_warm_lease_hit();
            (
                hit.attachment_id,
                hit.base_version,
                hit.exec_count,
                true,
                0.0,
                hit.guard,
            )
        } else {
            let in_use = state
                .prepare_cold_attach_checked(&principal.subject, Some((&ws, &branch)))
                .await?;
            let att = match state.compute.attach(&ws, &branch, spec, approved).await {
                Ok(a) => a,
                Err(e) => {
                    drop(in_use);
                    return Err(e.into());
                }
            };
            state.metrics.record_warm_lease_miss();
            state.metrics.record_attach(att.attach_ms);
            (
                att.attachment_id,
                att.base_version,
                0,
                false,
                att.attach_ms,
                in_use,
            )
        };

    let guard = AttachmentDropGuard {
        compute: std::sync::Arc::clone(&state.compute),
        attachment_id: Some(att_id.clone()),
        in_use: Some(in_use_guard),
    };
    state.metrics.record_compute_exec();

    let exec_spec = ExecSpec {
        command,
        cwd,
        env: req.env.unwrap_or_default(),
        inherit_env: req.inherit_env.unwrap_or(false),
        timeout_ms: req.timeout_ms,
    };

    let detailed = state.compute.exec_detailed(&att_id, exec_spec).await?;
    let chunks_json: Vec<ExecChunkDto> = detailed
        .chunks
        .into_iter()
        .map(|c| ExecChunkDto {
            stream: match c.stream {
                ExecStream::Stdout => "stdout".to_string(),
                ExecStream::Stderr => "stderr".to_string(),
            },
            data_b64: BASE64.encode(&c.data),
        })
        .collect();

    let do_commit = req.commit.unwrap_or(true);
    let mut keep_warm = !effective_ttl.is_zero() && do_commit;
    let mut receipt_changed_files: Vec<String> = Vec::new();
    let receipt_exit_code: i32;
    let resp = match detailed.status {
        ExecStatus::SpawnError(err_msg) => {
            keep_warm = false;
            receipt_exit_code = 127;
            ComputeExecResponse {
                status: "spawn_error".to_string(),
                exit_code: None,
                error: Some(err_msg),
                chunks: chunks_json,
                committed_version: None,
                duration_ms: detailed.duration_ms,
                attach_ms,
                warm_lease_hit,
                handoff_h1_ms: None,
                handoff_h2_ms: None,
                unified_diff: None,
                scratch_warning: None,
            }
        }
        ExecStatus::Timeout => {
            keep_warm = false;
            receipt_exit_code = 124;
            ComputeExecResponse {
                status: "timeout".to_string(),
                exit_code: None,
                error: None,
                chunks: chunks_json,
                committed_version: None,
                duration_ms: detailed.duration_ms,
                attach_ms,
                warm_lease_hit,
                handoff_h1_ms: None,
                handoff_h2_ms: None,
                unified_diff: None,
                scratch_warning: None,
            }
        }
        ExecStatus::Exited(exit_code) => {
            receipt_exit_code = exit_code;
            let mut committed_version: Option<String> = None;
            let mut h1: Option<f64> = None;
            let mut h2: Option<f64> = None;
            let mut unified_diff: Option<String> = None;
            let mut scratch_warning: Option<String> = None;
            if do_commit {
                if let Some(cr) = state
                    .commit_staged_if_dirty_checked(
                        &principal.subject,
                        &ws,
                        &branch,
                        &att_id,
                        "compute exec commit",
                    )
                    .await?
                {
                    scratch_warning = state.compute.take_scratch_warning(&att_id);
                    let state_bg = state.clone();
                    let ws_bg = ws.clone();
                    let br_bg = branch.clone();
                    let pre_bg = current_head.clone();
                    let head_bg = cr.commit.id.clone();
                    let subject_bg = principal.subject.clone();
                    let (generation, changed_paths) = tokio::task::spawn_blocking(move || {
                        state_bg.notify_workspace_mutated(&subject_bg, &ws_bg, &head_bg);
                        let branch_gen = state_bg
                            .ws_store
                            .get_branch(&ws_bg, &br_bg)
                            .map(|(b, _)| b.generation)
                            .unwrap_or(0);
                        let paths = state_bg.changed_files_between(&ws_bg, &pre_bg, &head_bg);
                        (branch_gen, paths)
                    })
                    .await
                    .unwrap_or_else(|_| (0, Vec::new()));
                    receipt_changed_files = changed_paths;
                    state.notify_branch_changed(
                        &ws,
                        &branch,
                        &cr.commit.id,
                        generation,
                        !keep_warm,
                    );
                    state
                        .metrics
                        .record_handoff(cr.metrics.handoff_h1_ms, cr.metrics.handoff_h2_ms);
                    state.metrics.record_workspace_commit();
                    latest_version = cr.commit.id.clone();
                    committed_version = Some(cr.commit.id.0);
                    h1 = Some(cr.metrics.handoff_h1_ms);
                    h2 = Some(cr.metrics.handoff_h2_ms);
                } else {
                    scratch_warning = state.compute.take_scratch_warning(&att_id);
                }
            } else {
                let staged = state.compute.staged_diff(&att_id).await?;
                receipt_changed_files = staged.changes.iter().map(|c| c.path.clone()).collect();
                if !staged.unified_diff.is_empty() {
                    unified_diff = Some(staged.unified_diff);
                }
            }
            ComputeExecResponse {
                status: "exited".to_string(),
                exit_code: Some(exit_code),
                error: None,
                chunks: chunks_json,
                committed_version,
                duration_ms: detailed.duration_ms,
                attach_ms,
                warm_lease_hit,
                handoff_h1_ms: h1,
                handoff_h2_ms: h2,
                unified_diff,
                scratch_warning,
            }
        }
    };

    let receipt_id = {
        let state_rcpt = state.clone();
        let ws_rcpt = ws.clone();
        let br_rcpt = branch.clone();
        let pre_rcpt = current_head.clone();
        let post_rcpt = latest_version.clone();
        let paths_rcpt = receipt_changed_files;
        tokio::task::spawn_blocking(move || {
            state_rcpt
                .issue_exec_receipt(
                    &ws_rcpt,
                    &br_rcpt,
                    &pre_rcpt,
                    &post_rcpt,
                    command_blake3,
                    receipt_exit_code,
                    paths_rcpt,
                    None,
                    0,
                )
                .ok()
                .map(|s| s.receipt.receipt_id)
        })
        .await
        .ok()
        .flatten()
    };

    state.record_usage(UsageEvent {
        subject: principal.subject.clone(),
        workspace_id: Some(ws.0.clone()),
        kind: "compute.exec".to_string(),
        duration_ms: resp.duration_ms.round().max(0.0) as u64,
        bytes: 0,
        vcpu: usage_vcpu,
        memory_mib: usage_mem,
        gpu_type: usage_gpu_type,
        gpu_count: usage_gpu_count,
    });
    state.record_audit_best_effort(
        "compute.exec",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "branch": branch.0,
            "status": resp.status,
            "exit_code": resp.exit_code,
            "committed_version": resp.committed_version,
            "warm_lease_hit": resp.warm_lease_hit,
            "receipt_id": receipt_id,
        }),
    );

    guard
        .finish_or_checkin(
            &state.leases,
            keep_warm.then_some((
                ws,
                branch,
                spec_fp,
                latest_version,
                exec_count + 1,
                effective_ttl,
            )),
        )
        .await;

    let mut response = Json(resp).into_response();
    if let Some(ref rcpt) = receipt_id
        && let Ok(val) = HeaderValue::from_str(rcpt)
    {
        response
            .headers_mut()
            .insert(header::HeaderName::from_static("x-kelson-receipt-id"), val);
    }
    Ok(response)
}

struct StreamAbortGuard {
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for StreamAbortGuard {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

fn take_sse_utf8_prefix(carry: &mut Vec<u8>, chunk: &[u8]) -> Vec<u8> {
    carry.extend_from_slice(chunk);
    match std::str::from_utf8(carry) {
        Ok(_) => std::mem::take(carry),
        Err(err) => {
            let valid_up_to = err.valid_up_to();
            match err.error_len() {
                None if carry.len().saturating_sub(valid_up_to) <= 3 => {
                    if valid_up_to == 0 {
                        Vec::new()
                    } else {
                        carry.drain(..valid_up_to).collect()
                    }
                }
                _ => {
                    let invalid_end = valid_up_to + err.error_len().unwrap_or(1);
                    let emit_end = invalid_end.min(carry.len());
                    carry.drain(..emit_end).collect()
                }
            }
        }
    }
}

#[utoipa::path(
    post,
    path = "/compute/exec/stream",
    request_body = ComputeExecRequest,
    responses((status = 200, description = "Server-Sent Events stream emitting start, stdout, stderr, and exit events"))
)]
async fn compute_exec_stream(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(req): Json<ComputeExecRequest>,
) -> std::result::Result<Sse<impl Stream<Item = std::result::Result<Event, Infallible>>>, ApiError>
{
    let command = if let Some(argv) = req.argv {
        if argv.is_empty() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                "argv must not be empty",
            ));
        }
        ExecCommand::Argv(argv)
    } else if let Some(cmd) = req.command {
        ExecCommand::Shell(cmd)
    } else {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            "either command or argv must be provided",
        ));
    };

    let ws = validate_ws_id(&req.workspace_id)?;
    check_principal_scope(
        &state,
        &principal,
        Role::Writer,
        Some(ws.as_str()),
        "compute.exec_stream",
    )?;
    let branch = validate_branch_opt(req.branch)?;
    let cwd = match req.cwd {
        Some(c) if !c.trim().is_empty() => Some(normalize_dir_path(&c)?),
        _ => None,
    };
    let explicit_network = req.network.clone();
    let (spec, _) = parse_compute_spec(
        &ws,
        req.image,
        req.vcpu,
        req.memory_mib,
        req.network,
        req.allowed_hosts,
        req.spec_hint,
        None,
        req.gpu_count,
        req.shm_size_mib,
        req.cache_mounts,
    )?;
    let approved = req.approved.unwrap_or(false);
    check_compute_approval(&state, &principal, &spec, approved, "compute.exec_stream")?;
    validate_network_policy_for_backend(
        state.compute.backend_name(),
        explicit_network.as_deref(),
        &spec,
    )?;

    let spec_fp = SpecFingerprint::from_spec(&spec);
    let effective_ttl = state
        .leases
        .effective_ttl_for_spec(&spec, req.warm_lease_ms.map(Duration::from_millis));
    let usage_vcpu = spec.vcpu;
    let usage_mem = spec.memory_mib;
    let usage_gpu_type = spec.gpu.as_ref().map(|g| g.gpu_type.clone());
    let usage_gpu_count = spec.gpu.as_ref().map(|g| g.count).unwrap_or(0);

    let ws_store_head = state.ws_store.clone();
    let ws_head = ws.clone();
    let br_head = branch.clone();
    let current_head = run_blocking(move || Ok(ws_store_head.head(&ws_head, &br_head)?)).await?;

    let (att_id, mut latest_version, exec_count, warm_lease_hit, attach_ms, in_use_guard) =
        if !effective_ttl.is_zero()
            && let Some(hit) = state
                .leases
                .checkout_with_spec(&ws, &branch, &spec_fp, &current_head)
                .await
        {
            state.metrics.record_warm_lease_hit();
            (
                hit.attachment_id,
                hit.base_version,
                hit.exec_count,
                true,
                0.0,
                hit.guard,
            )
        } else {
            let in_use = state
                .prepare_cold_attach_checked(&principal.subject, Some((&ws, &branch)))
                .await?;
            let att = match state.compute.attach(&ws, &branch, spec, approved).await {
                Ok(a) => a,
                Err(e) => {
                    drop(in_use);
                    return Err(e.into());
                }
            };
            state.metrics.record_warm_lease_miss();
            state.metrics.record_attach(att.attach_ms);
            (
                att.attachment_id,
                att.base_version,
                0,
                false,
                att.attach_ms,
                in_use,
            )
        };

    state.metrics.record_compute_exec();

    let (sse_tx, sse_rx) = tokio::sync::mpsc::channel::<Event>(MAX_SSE_CHANNEL_CAPACITY);
    let start_payload = serde_json::json!({
        "workspace_id": ws.0,
        "branch": branch.0,
        "attachment_id": att_id.0,
        "attach_ms": attach_ms,
        "warm_lease_hit": warm_lease_hit,
    })
    .to_string();
    let _ = sse_tx.try_send(Event::default().event("start").data(start_payload));

    let do_commit = req.commit.unwrap_or(true);
    let command_blake3 = match &command {
        ExecCommand::Shell(s) => crate::receipt::ExecutionReceiptV1::command_digest(s),
        ExecCommand::Argv(a) => crate::receipt::ExecutionReceiptV1::argv_digest(a),
    };
    let exec_spec = ExecSpec {
        command,
        cwd,
        env: req.env.unwrap_or_default(),
        inherit_env: req.inherit_env.unwrap_or(false),
        timeout_ms: req.timeout_ms,
    };
    let subject = principal.subject;

    let task = tokio::spawn(async move {
        let guard = AttachmentDropGuard {
            compute: std::sync::Arc::clone(&state.compute),
            attachment_id: Some(att_id.clone()),
            in_use: Some(in_use_guard),
        };

        let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::channel::<kelson_compute::ExecChunk>(256);
        let forward_tx = sse_tx.clone();
        let forwarder = tokio::spawn(async move {
            let mut out_carry = Vec::new();
            let mut err_carry = Vec::new();
            while let Some(chunk) = chunk_rx.recv().await {
                let (stream_name, carry) = match chunk.stream {
                    ExecStream::Stdout => ("stdout", &mut out_carry),
                    ExecStream::Stderr => ("stderr", &mut err_carry),
                };
                let emit = take_sse_utf8_prefix(carry, &chunk.data);
                if emit.is_empty() {
                    continue;
                }
                let data = serde_json::json!({
                    "stream": stream_name,
                    "data_b64": BASE64.encode(&emit),
                    "text": String::from_utf8_lossy(&emit),
                })
                .to_string();
                if forward_tx
                    .send(Event::default().event(stream_name).data(data))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            for (stream_name, tail) in [("stdout", out_carry), ("stderr", err_carry)] {
                if !tail.is_empty() {
                    let data = serde_json::json!({
                        "stream": stream_name,
                        "data_b64": BASE64.encode(&tail),
                        "text": String::from_utf8_lossy(&tail),
                    })
                    .to_string();
                    let _ = forward_tx
                        .send(Event::default().event(stream_name).data(data))
                        .await;
                }
            }
        });

        let exec_res = state
            .compute
            .exec_stream(&att_id, exec_spec, chunk_tx)
            .await;
        let _ = forwarder.await;

        let mut keep_warm = !effective_ttl.is_zero() && do_commit;
        let receipt_exit_code: i32;
        let mut receipt_changed_files: Vec<String> = Vec::new();
        let mut exit_payload = match exec_res {
            Ok(detailed) => match detailed.status {
                ExecStatus::SpawnError(err_msg) => {
                    keep_warm = false;
                    receipt_exit_code = 127;
                    serde_json::json!({
                        "status": "spawn_error",
                        "exit_code": null,
                        "error": err_msg,
                        "committed_version": null,
                        "duration_ms": detailed.duration_ms,
                        "attach_ms": attach_ms,
                        "warm_lease_hit": warm_lease_hit,
                        "handoff_h1_ms": null,
                        "handoff_h2_ms": null,
                    })
                }
                ExecStatus::Timeout => {
                    keep_warm = false;
                    receipt_exit_code = 124;
                    serde_json::json!({
                        "status": "timeout",
                        "exit_code": null,
                        "error": null,
                        "committed_version": null,
                        "duration_ms": detailed.duration_ms,
                        "attach_ms": attach_ms,
                        "warm_lease_hit": warm_lease_hit,
                        "handoff_h1_ms": null,
                        "handoff_h2_ms": null,
                    })
                }
                ExecStatus::Exited(exit_code) => {
                    receipt_exit_code = exit_code;
                    let mut committed_version: Option<String> = None;
                    let mut h1: Option<f64> = None;
                    let mut h2: Option<f64> = None;
                    let mut commit_err: Option<String> = None;
                    let mut scratch_warning: Option<String> = None;
                    if do_commit {
                        match state
                            .commit_staged_if_dirty_checked(
                                &subject,
                                &ws,
                                &branch,
                                &att_id,
                                "compute exec stream commit",
                            )
                            .await
                        {
                            Ok(Some(cr)) => {
                                scratch_warning = state.compute.take_scratch_warning(&att_id);
                                let state_bg = state.clone();
                                let ws_bg = ws.clone();
                                let br_bg = branch.clone();
                                let pre_bg = current_head.clone();
                                let head_bg = cr.commit.id.clone();
                                let subject_bg = subject.clone();
                                let (generation, changed_paths) =
                                    tokio::task::spawn_blocking(move || {
                                        state_bg.notify_workspace_mutated(
                                            &subject_bg,
                                            &ws_bg,
                                            &head_bg,
                                        );
                                        let branch_gen = state_bg
                                            .ws_store
                                            .get_branch(&ws_bg, &br_bg)
                                            .map(|(b, _)| b.generation)
                                            .unwrap_or(0);
                                        let paths = state_bg
                                            .changed_files_between(&ws_bg, &pre_bg, &head_bg);
                                        (branch_gen, paths)
                                    })
                                    .await
                                    .unwrap_or_else(|_| (0, Vec::new()));
                                receipt_changed_files = changed_paths;
                                state.notify_branch_changed(
                                    &ws,
                                    &branch,
                                    &cr.commit.id,
                                    generation,
                                    !keep_warm,
                                );
                                state.metrics.record_handoff(
                                    cr.metrics.handoff_h1_ms,
                                    cr.metrics.handoff_h2_ms,
                                );
                                state.metrics.record_workspace_commit();
                                latest_version = cr.commit.id.clone();
                                committed_version = Some(cr.commit.id.0);
                                h1 = Some(cr.metrics.handoff_h1_ms);
                                h2 = Some(cr.metrics.handoff_h2_ms);
                            }
                            Ok(None) => {
                                scratch_warning = state.compute.take_scratch_warning(&att_id);
                            }
                            Err(e) => {
                                keep_warm = false;
                                commit_err = Some(e.to_string());
                            }
                        }
                    } else if let Ok(staged) = state.compute.staged_diff(&att_id).await {
                        receipt_changed_files =
                            staged.changes.iter().map(|c| c.path.clone()).collect();
                    }
                    let status = if commit_err.is_some() {
                        "error"
                    } else {
                        "exited"
                    };
                    let mut payload = serde_json::json!({
                        "status": status,
                        "exit_code": exit_code,
                        "error": commit_err,
                        "committed_version": committed_version,
                        "duration_ms": detailed.duration_ms,
                        "attach_ms": attach_ms,
                        "warm_lease_hit": warm_lease_hit,
                        "handoff_h1_ms": h1,
                        "handoff_h2_ms": h2,
                    });
                    if let Some(warn) = scratch_warning
                        && let Some(obj) = payload.as_object_mut()
                    {
                        obj.insert("scratch_warning".to_string(), serde_json::json!(warn));
                    }
                    payload
                }
            },
            Err(e) => {
                keep_warm = false;
                receipt_exit_code = 1;
                serde_json::json!({
                    "status": "error",
                    "exit_code": null,
                    "error": e.to_string(),
                    "committed_version": null,
                    "duration_ms": 0.0,
                    "attach_ms": attach_ms,
                    "warm_lease_hit": warm_lease_hit,
                    "handoff_h1_ms": null,
                    "handoff_h2_ms": null,
                })
            }
        };

        let receipt_id = {
            let state_rcpt = state.clone();
            let ws_rcpt = ws.clone();
            let br_rcpt = branch.clone();
            let pre_rcpt = current_head.clone();
            let post_rcpt = latest_version.clone();
            let paths_rcpt = receipt_changed_files;
            tokio::task::spawn_blocking(move || {
                state_rcpt
                    .issue_exec_receipt(
                        &ws_rcpt,
                        &br_rcpt,
                        &pre_rcpt,
                        &post_rcpt,
                        command_blake3,
                        receipt_exit_code,
                        paths_rcpt,
                        None,
                        0,
                    )
                    .ok()
                    .map(|s| s.receipt.receipt_id)
            })
            .await
            .ok()
            .flatten()
        };
        if let Some(ref rcpt) = receipt_id
            && let Some(obj) = exit_payload.as_object_mut()
        {
            obj.insert("receipt_id".to_string(), serde_json::json!(rcpt));
        }

        let duration_ms = exit_payload["duration_ms"]
            .as_f64()
            .unwrap_or(0.0)
            .round()
            .max(0.0) as u64;
        state.record_usage(UsageEvent {
            subject: subject.clone(),
            workspace_id: Some(ws.0.clone()),
            kind: "compute.exec".to_string(),
            duration_ms,
            bytes: 0,
            vcpu: usage_vcpu,
            memory_mib: usage_mem,
            gpu_type: usage_gpu_type,
            gpu_count: usage_gpu_count,
        });
        state.record_audit_best_effort(
            "compute.exec_stream",
            Actor::Human,
            None,
            Some(&ws),
            serde_json::json!({
                "subject": subject,
                "branch": branch.0,
                "status": exit_payload["status"],
                "exit_code": exit_payload["exit_code"],
                "committed_version": exit_payload["committed_version"],
                "receipt_id": receipt_id,
            }),
        );

        guard
            .finish_or_checkin(
                &state.leases,
                keep_warm.then_some((
                    ws,
                    branch,
                    spec_fp,
                    latest_version,
                    exec_count + 1,
                    effective_ttl,
                )),
            )
            .await;

        let _ = sse_tx
            .send(
                Event::default()
                    .event("exit")
                    .data(exit_payload.to_string()),
            )
            .await;
    });

    let abort_guard = StreamAbortGuard { handle: Some(task) };
    let out_stream = stream::unfold((sse_rx, abort_guard), |(mut rx, guard)| async move {
        rx.recv()
            .await
            .map(|ev| (Ok::<_, Infallible>(ev), (rx, guard)))
    });
    Ok(Sse::new(out_stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}

#[utoipa::path(
    post,
    path = "/compute/processes",
    request_body = StartProcessRequest,
    responses((status = 200, description = "Background process started", body = ProcessSummaryDto))
)]
async fn start_process(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(req): Json<StartProcessRequest>,
) -> ApiResult<ProcessSummaryDto> {
    let command = if let Some(argv) = req.argv {
        if argv.is_empty() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                "argv must not be empty",
            ));
        }
        ExecCommand::Argv(argv)
    } else if let Some(cmd) = req.command {
        ExecCommand::Shell(cmd)
    } else {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            "either command or argv must be provided",
        ));
    };

    let ws = validate_ws_id(&req.workspace_id)?;
    check_principal_scope(
        &state,
        &principal,
        Role::Writer,
        Some(ws.as_str()),
        "process.start",
    )?;
    let branch = validate_branch_opt(req.branch)?;
    let explicit_network = req.network.clone();
    let (spec, _) = parse_compute_spec(
        &ws,
        req.image,
        req.vcpu,
        req.memory_mib,
        req.network,
        req.allowed_hosts,
        req.spec_hint,
        req.gpu_type,
        req.gpu_count,
        req.shm_size_mib,
        None,
    )?;
    let approved = req.approved.unwrap_or(false);
    check_compute_approval(&state, &principal, &spec, approved, "process.start")?;
    validate_network_policy_for_backend(
        state.compute.backend_name(),
        explicit_network.as_deref(),
        &spec,
    )?;
    let is_gpu = spec.gpu.is_some();

    let in_use = state
        .prepare_cold_attach_checked(&principal.subject, Some((&ws, &branch)))
        .await?;
    let att = match state.compute.attach(&ws, &branch, spec, approved).await {
        Ok(a) => a,
        Err(e) => {
            drop(in_use);
            return Err(e.into());
        }
    };
    let mut start_guard = AttachmentDropGuard {
        compute: std::sync::Arc::clone(&state.compute),
        attachment_id: Some(att.attachment_id),
        in_use: Some(in_use),
    };
    state.metrics.record_attach(att.attach_ms);

    let ws_audit = ws.clone();
    let br_audit = branch.0.clone();
    let (attachment_id, in_use) = start_guard.disarm();
    let summary = state
        .processes
        .start(
            &state.compute,
            crate::process::StartProcessParams {
                workspace_id: ws,
                branch,
                attachment_id: attachment_id.expect("armed"),
                in_use: in_use.expect("armed"),
                command,
                cwd: req.cwd,
                env: req.env.unwrap_or_default(),
                inherit_env: req.inherit_env.unwrap_or(false),
                expose_ports: req.expose_ports.unwrap_or_default(),
                owner: Some(owner_partition_key(&principal)),
                term_grace: Some(process_term_grace(is_gpu)),
            },
        )
        .await?;
    state.record_audit_best_effort(
        "process.start",
        Actor::Human,
        None,
        Some(&ws_audit),
        serde_json::json!({
            "subject": principal.subject,
            "branch": br_audit,
            "proc_id": summary.proc_id,
            "expose_ports": summary.expose_ports,
        }),
    );
    Ok(Json(summary))
}

#[derive(Deserialize)]
struct ListProcessesQuery {
    workspace_id: Option<String>,
}

#[utoipa::path(
    get,
    path = "/compute/processes",
    params(("workspace_id" = Option<String>, Query, description = "Optional workspace filter")),
    responses((status = 200, description = "List background processes", body = ProcessListResponse))
)]
async fn list_processes(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Query(q): Query<ListProcessesQuery>,
) -> ApiResult<ProcessListResponse> {
    if let Some(ref ws_filter) = q.workspace_id
        && !ws_filter.is_empty()
    {
        check_principal_scope(
            &state,
            &principal,
            Role::Reader,
            Some(ws_filter.as_str()),
            "process.list",
        )?;
    }
    let raw_procs = state.processes.list(q.workspace_id.as_deref());
    let mut ws_ids: Vec<String> = raw_procs.iter().map(|p| p.workspace_id.clone()).collect();
    ws_ids.sort();
    ws_ids.dedup();
    let state_bg = state.clone();
    let visible: HashSet<String> = tokio::task::spawn_blocking(move || {
        state_bg
            .filter_visible_workspaces(&principal, ws_ids)
            .into_iter()
            .collect()
    })
    .await
    .unwrap_or_default();
    let processes: Vec<ProcessSummaryDto> = raw_procs
        .into_iter()
        .filter(|p| visible.contains(&p.workspace_id))
        .collect();
    Ok(Json(ProcessListResponse { processes }))
}

#[derive(Deserialize)]
struct ProcessLogsQuery {
    follow: Option<bool>,
}

#[utoipa::path(
    get,
    path = "/compute/processes/{proc_id}/logs",
    params(
        ("proc_id" = String, Path, description = "Process ID"),
        ("follow" = Option<bool>, Query, description = "Stream live logs as SSE when true")
    ),
    responses((status = 200, description = "Process logs JSON (or SSE stream when follow=true)", body = ProcessLogsResponse))
)]
async fn process_logs(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(proc_id): Path<String>,
    Query(q): Query<ProcessLogsQuery>,
) -> std::result::Result<Response, ApiError> {
    let proc = state.processes.get(&proc_id).ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("process {proc_id}"),
        )
    })?;
    check_principal_scope(
        &state,
        &principal,
        Role::Reader,
        Some(proc.workspace_id.as_str()),
        "process.logs",
    )?;

    if !q.follow.unwrap_or(false) {
        return Ok(Json(proc.snapshot_logs()).into_response());
    }

    let mut rx = proc.subscribe_logs();
    let snapshot = proc.snapshot_logs();
    let (tx, out_rx) = tokio::sync::mpsc::channel::<Event>(MAX_SSE_CHANNEL_CAPACITY);
    let proc_clone = std::sync::Arc::clone(&proc);

    let task = tokio::spawn(async move {
        let mut last_seq = 0u64;
        for entry in snapshot.entries {
            last_seq = entry.seq;
            let data = serde_json::to_string(&entry).unwrap_or_default();
            if tx
                .send(Event::default().event("log").data(data))
                .await
                .is_err()
            {
                return;
            }
        }
        if !proc_clone.is_running() {
            while let Ok(entry) = rx.try_recv() {
                if entry.seq > last_seq {
                    last_seq = entry.seq;
                    let data = serde_json::to_string(&entry).unwrap_or_default();
                    if tx
                        .send(Event::default().event("log").data(data))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
            let exit_data = serde_json::json!({
                "proc_id": proc_clone.proc_id,
                "exit_code": proc_clone.exit_code(),
            })
            .to_string();
            let _ = tx
                .send(Event::default().event("exit").data(exit_data))
                .await;
            return;
        }
        loop {
            tokio::select! {
                res = rx.recv() => {
                    match res {
                        Ok(entry) => {
                            if entry.seq > last_seq {
                                last_seq = entry.seq;
                                let data = serde_json::to_string(&entry).unwrap_or_default();
                                if tx.send(Event::default().event("log").data(data)).await.is_err() {
                                    return;
                                }
                            }
                        }
                        Err(RecvError::Lagged(_)) => {
                            let snap = proc_clone.snapshot_logs();
                            for entry in snap.entries {
                                if entry.seq > last_seq {
                                    last_seq = entry.seq;
                                    let data = serde_json::to_string(&entry).unwrap_or_default();
                                    if tx.send(Event::default().event("log").data(data)).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
                _ = proc_clone.wait_done() => {
                    loop {
                        match rx.try_recv() {
                            Ok(entry) => {
                                if entry.seq > last_seq {
                                    last_seq = entry.seq;
                                    let data = serde_json::to_string(&entry).unwrap_or_default();
                                    if tx.send(Event::default().event("log").data(data)).await.is_err() {
                                        return;
                                    }
                                }
                            }
                            Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {
                                let snap = proc_clone.snapshot_logs();
                                for entry in snap.entries {
                                    if entry.seq > last_seq {
                                        last_seq = entry.seq;
                                        let data = serde_json::to_string(&entry).unwrap_or_default();
                                        if tx.send(Event::default().event("log").data(data)).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let exit_data = serde_json::json!({
                        "proc_id": proc_clone.proc_id,
                        "exit_code": proc_clone.exit_code(),
                    })
                    .to_string();
                    let _ = tx.send(Event::default().event("exit").data(exit_data)).await;
                    return;
                }
            }
        }
    });

    let abort_guard = StreamAbortGuard { handle: Some(task) };
    let out_stream = stream::unfold((out_rx, abort_guard), |(mut rx, guard)| async move {
        rx.recv()
            .await
            .map(|ev| (Ok::<_, Infallible>(ev), (rx, guard)))
    });
    Ok(Sse::new(out_stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response())
}

#[derive(Deserialize)]
struct StopProcessQuery {
    commit: Option<bool>,
}

#[utoipa::path(
    delete,
    path = "/compute/processes/{proc_id}",
    params(
        ("proc_id" = String, Path, description = "Process ID"),
        ("commit" = Option<bool>, Query, description = "Commit workspace mutations on stop (default: true)")
    ),
    responses((status = 200, description = "Process stopped", body = StopProcessResponse))
)]
async fn stop_process(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(proc_id): Path<String>,
    Query(q): Query<StopProcessQuery>,
) -> ApiResult<StopProcessResponse> {
    if let Some(proc) = state.processes.get(&proc_id) {
        check_principal_scope(
            &state,
            &principal,
            Role::Writer,
            Some(proc.workspace_id.as_str()),
            "process.stop",
        )?;
    }
    let commit = q.commit.unwrap_or(true);
    let outcome = state
        .processes
        .stop_with_state(&proc_id, &state, &principal.subject, commit)
        .await?;
    state.revoke_preview_sessions_for_proc(&proc_id);
    let (committed_version, h1, h2) = match outcome.commit_result {
        Some(cr) => {
            let state_bg = state.clone();
            let ws_bg = outcome.workspace_id.clone();
            let br_bg = outcome.branch.clone();
            let head_bg = cr.commit.id.clone();
            let subject_bg = principal.subject.clone();
            let generation = tokio::task::spawn_blocking(move || {
                state_bg.notify_workspace_mutated(&subject_bg, &ws_bg, &head_bg);
                state_bg
                    .ws_store
                    .get_branch(&ws_bg, &br_bg)
                    .map(|(b, _)| b.generation)
                    .unwrap_or(0)
            })
            .await
            .unwrap_or(0);
            state.notify_branch_changed(
                &outcome.workspace_id,
                &outcome.branch,
                &cr.commit.id,
                generation,
                true,
            );
            state
                .metrics
                .record_handoff(cr.metrics.handoff_h1_ms, cr.metrics.handoff_h2_ms);
            state.metrics.record_workspace_commit();
            (
                Some(cr.commit.id.0),
                Some(cr.metrics.handoff_h1_ms),
                Some(cr.metrics.handoff_h2_ms),
            )
        }
        None => (None, None, None),
    };
    state.record_audit_best_effort(
        "process.stop",
        Actor::Human,
        None,
        Some(&outcome.workspace_id),
        serde_json::json!({
            "subject": principal.subject,
            "branch": outcome.branch.0,
            "proc_id": outcome.proc_id,
            "exit_code": outcome.exit_code,
            "committed_version": committed_version,
        }),
    );
    Ok(Json(StopProcessResponse {
        proc_id: outcome.proc_id,
        stopped: true,
        exit_code: outcome.exit_code,
        committed_version,
        handoff_h1_ms: h1,
        handoff_h2_ms: h2,
    }))
}

#[utoipa::path(
    post,
    path = "/compute/processes/{proc_id}/preview-session",
    params(("proc_id" = String, Path, description = "Process ID")),
    request_body = PreviewSessionRequest,
    responses((status = 200, description = "Scoped preview session cookie issued", body = PreviewSessionResponse))
)]
async fn create_preview_session(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    extensions: axum::http::Extensions,
    Path(proc_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<PreviewSessionRequest>,
) -> std::result::Result<Response, ApiError> {
    let proc = state.processes.get(&proc_id).ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("process {proc_id}"),
        )
    })?;
    check_principal_scope(
        &state,
        &principal,
        Role::Writer,
        Some(proc.workspace_id.as_str()),
        "preview.session",
    )?;
    if !proc.is_port_exposed(req.port)
        || crate::process::is_blocked_preview_port(req.port, state.bound_port())
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "port_not_exposed",
            format!("port {} is not allowed for preview on {proc_id}", req.port),
        ));
    }
    let owner = owner_partition_key(&principal);
    let token = state.issue_preview_session_scoped(
        &proc_id,
        req.port,
        &owner,
        principal.scope_owner.clone(),
    );
    let peer_ip = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let is_https = is_request_https(peer_ip, &headers, &state.trusted_proxies);
    let secure_suffix = if is_https { "; Secure" } else { "" };

    // When `preview_domain` is configured, return the isolated subdomain URL with a single-use
    // token exchange (`/__kelson_preview_auth`) that sets a host-only cookie on that distinct origin
    // instead of a shared wildcard `Domain=.{preview_domain}` cookie.
    // On the control-plane response, ALWAYS scope `Set-Cookie` tightly to `/preview/{proc_id}/{port}`
    // (NEVER global `Path=/` and NEVER wildcard `Domain=`).
    let preview_url = if let Some(ref domain) = state.preview_domain {
        let ex_tok = state.issue_preview_exchange_token_scoped(
            &proc_id,
            &proc.workspace_id,
            req.port,
            &owner,
            principal.scope_owner.clone(),
        );
        let default_port = if is_https { 443 } else { 80 };
        let req_port_suffix = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_host_and_port)
            .and_then(|(_, p)| p)
            .filter(|&p| p != default_port)
            .map(|p| format!(":{p}"))
            .unwrap_or_default();
        let scheme = if is_https { "https" } else { "http" };
        format!(
            "{scheme}://{}-{}.{domain}{req_port_suffix}/__kelson_preview_auth?token={ex_tok}",
            req.port, proc.workspace_id
        )
    } else {
        format!("/preview/{proc_id}/{}/", req.port)
    };
    let cookie_path = format!("/preview/{proc_id}/{}", req.port);
    let cookie = format!(
        "{PREVIEW_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path={cookie_path}; Max-Age={}{secure_suffix}",
        crate::state::PREVIEW_SESSION_TTL.as_secs()
    );
    state.record_audit_best_effort(
        "preview.session",
        Actor::Human,
        None,
        Some(&proc.workspace_id),
        serde_json::json!({
            "subject": principal.subject,
            "proc_id": proc_id,
            "port": req.port,
        }),
    );
    let mut resp = Json(PreviewSessionResponse {
        proc_id,
        port: req.port,
        preview_url,
        expires_in_secs: crate::state::PREVIEW_SESSION_TTL.as_secs(),
    })
    .into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    Ok(resp)
}

fn collect_connection_headers(headers: &HeaderMap) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for val in headers.get_all(header::CONNECTION).iter() {
        if let Ok(s) = val.to_str() {
            for tok in s.split(',') {
                let name = tok.trim().to_ascii_lowercase();
                if !name.is_empty() {
                    out.insert(name);
                }
            }
        }
    }
    out
}

fn is_hop_by_hop_or_secret_req_header(
    name: &str,
    conn_headers: &std::collections::BTreeSet<String>,
) -> bool {
    let lower = name.to_ascii_lowercase();
    conn_headers.contains(&lower)
        || lower.starts_with("x-forwarded-")
        || lower.starts_with("x-kelson-")
        || matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailers"
                | "transfer-encoding"
                | "upgrade"
                | "authorization"
                | "cookie"
                | "content-length"
        )
}

fn is_blocked_preview_resp_header(
    name: &str,
    conn_headers: &std::collections::BTreeSet<String>,
) -> bool {
    let lower = name.to_ascii_lowercase();
    conn_headers.contains(&lower)
        || lower.starts_with("access-control-allow-")
        || lower.starts_with("x-forwarded-")
        || matches!(
            lower.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailers"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
                | "set-cookie"
                | "content-security-policy"
                | "content-security-policy-report-only"
                | "service-worker-allowed"
                | "clear-site-data"
                | "cross-origin-opener-policy"
                | "cross-origin-embedder-policy"
                | "cross-origin-resource-policy"
        )
}

fn is_safe_preview_rel_path(rest: &str) -> bool {
    if rest.contains('\\') || rest.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    if rest.starts_with("//") || rest.starts_with("/\\") {
        return false;
    }
    let path_only = rest.split(['?', '#']).next().unwrap_or("");
    for seg in path_only.split('/') {
        if seg == ".." {
            return false;
        }
        let decoded = percent_decode_path_segment(seg);
        if decoded == ".."
            || decoded.contains('\\')
            || decoded.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return false;
        }
    }
    true
}

fn rewrite_preview_location(
    loc: &str,
    prefix: &str,
    target_host: &str,
    port: u16,
) -> Option<String> {
    if loc.is_empty() || loc.contains('\\') || loc.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    if !prefix.is_empty() {
        if loc == prefix {
            return Some(loc.to_string());
        }
        if let Some(rest) = loc.strip_prefix(prefix) {
            if ((rest.starts_with('/') && !rest.starts_with("//"))
                || rest.starts_with('?')
                || rest.starts_with('#'))
                && is_safe_preview_rel_path(rest)
            {
                return Some(loc.to_string());
            }
            if rest.starts_with('/') || rest.starts_with('?') || rest.starts_with('#') {
                return None;
            }
        }
    }
    if loc.starts_with('/') {
        if !loc.starts_with("//") && is_safe_preview_rel_path(loc) {
            return Some(if prefix.is_empty() {
                loc.to_string()
            } else {
                format!("{prefix}{loc}")
            });
        }
        return None;
    }
    for base in [
        format!("http://127.0.0.1:{port}"),
        format!("http://localhost:{port}"),
        format!("http://[::1]:{port}"),
        format!("http://{target_host}:{port}"),
    ] {
        if let Some(rest) = loc.strip_prefix(&base) {
            if rest.is_empty() {
                return Some(if prefix.is_empty() {
                    "/".to_string()
                } else {
                    format!("{prefix}/")
                });
            }
            if ((rest.starts_with('/') && !rest.starts_with("//"))
                || rest.starts_with('?')
                || rest.starts_with('#'))
                && is_safe_preview_rel_path(rest)
            {
                return Some(if prefix.is_empty() {
                    rest.to_string()
                } else {
                    format!("{prefix}{rest}")
                });
            }
        }
    }
    None
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    let upgrade_ws = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("websocket"));
    let conn_upgrade = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        });
    upgrade_ws && conn_upgrade
}

async fn relay_preview_websocket(
    client_ws: AxumWebSocket,
    upstream_ws: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    proc: std::sync::Arc<crate::process::ManagedProcess>,
    cancel: CancellationToken,
) {
    use tokio_tungstenite::tungstenite::Message as TungMsg;

    let (mut client_tx, mut client_rx) = client_ws.split();
    let (mut up_tx, mut up_rx) = upstream_ws.split();

    let c_to_u = async {
        while let Some(Ok(msg)) = client_rx.next().await {
            let mapped = match msg {
                AxumWsMessage::Text(t) => TungMsg::Text(t.as_str().into()),
                AxumWsMessage::Binary(b) => TungMsg::Binary(b),
                AxumWsMessage::Ping(p) => TungMsg::Ping(p),
                AxumWsMessage::Pong(p) => TungMsg::Pong(p),
                AxumWsMessage::Close(_) => {
                    let _ = up_tx.send(TungMsg::Close(None)).await;
                    break;
                }
            };
            if up_tx.send(mapped).await.is_err() {
                break;
            }
        }
    };

    let u_to_c = async {
        while let Some(Ok(msg)) = up_rx.next().await {
            let mapped = match msg {
                TungMsg::Text(t) => AxumWsMessage::Text(t.as_str().into()),
                TungMsg::Binary(b) => AxumWsMessage::Binary(b),
                TungMsg::Ping(p) => AxumWsMessage::Ping(p),
                TungMsg::Pong(p) => AxumWsMessage::Pong(p),
                TungMsg::Close(_) => {
                    let _ = client_tx.send(AxumWsMessage::Close(None)).await;
                    break;
                }
                TungMsg::Frame(_) => continue,
            };
            if client_tx.send(mapped).await.is_err() {
                break;
            }
        }
    };

    tokio::select! {
        _ = c_to_u => {},
        _ = u_to_c => {},
        _ = proc.wait_done() => {},
        _ = cancel.cancelled() => {},
    }
}

async fn preview_proxy_bare(
    State(state): State<AppState>,
    Path((proc_id, port)): Path<(String, u16)>,
    req: Request,
) -> std::result::Result<Response, ApiError> {
    if is_websocket_upgrade(req.headers()) {
        return preview_proxy_for_proc(state, proc_id, port, req).await;
    }
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let target = format!("/preview/{proc_id}/{port}/{query}");
    let mut resp = StatusCode::TEMPORARY_REDIRECT.into_response();
    if let Ok(hv) = HeaderValue::from_str(&target) {
        resp.headers_mut().insert(header::LOCATION, hv);
    }
    Ok(resp)
}

async fn preview_proxy_root(
    State(state): State<AppState>,
    Path((proc_id, port)): Path<(String, u16)>,
    req: Request,
) -> std::result::Result<Response, ApiError> {
    preview_proxy_for_proc(state, proc_id, port, req).await
}

async fn preview_proxy_path(
    State(state): State<AppState>,
    Path((proc_id, port, _rest)): Path<(String, u16, String)>,
    req: Request,
) -> std::result::Result<Response, ApiError> {
    preview_proxy_for_proc(state, proc_id, port, req).await
}

async fn workspace_preview_proxy_bare(
    State(state): State<AppState>,
    Path((ws_id, port)): Path<(String, u16)>,
    req: Request,
) -> std::result::Result<Response, ApiError> {
    let ws = validate_ws_id(&ws_id)?;
    let is_subdomain = req.extensions().get::<SubdomainPreviewTarget>().is_some();
    if is_websocket_upgrade(req.headers()) || is_subdomain {
        return preview_proxy_for_workspace(state, ws, port, req).await;
    }
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let target = format!("/workspaces/{ws}/preview/{port}/{query}");
    let mut resp = StatusCode::TEMPORARY_REDIRECT.into_response();
    if let Ok(hv) = HeaderValue::from_str(&target) {
        resp.headers_mut().insert(header::LOCATION, hv);
    }
    Ok(resp)
}

async fn workspace_preview_proxy_root(
    State(state): State<AppState>,
    Path((ws_id, port)): Path<(String, u16)>,
    req: Request,
) -> std::result::Result<Response, ApiError> {
    let ws = validate_ws_id(&ws_id)?;
    preview_proxy_for_workspace(state, ws, port, req).await
}

async fn workspace_preview_proxy_path(
    State(state): State<AppState>,
    Path((ws_id, port, _rest)): Path<(String, u16, String)>,
    req: Request,
) -> std::result::Result<Response, ApiError> {
    let ws = validate_ws_id(&ws_id)?;
    preview_proxy_for_workspace(state, ws, port, req).await
}

async fn preview_proxy_for_proc(
    state: AppState,
    proc_id: String,
    port: u16,
    req: Request,
) -> std::result::Result<Response, ApiError> {
    let proc = state.processes.get(&proc_id).ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("process {proc_id}"),
        )
    })?;
    if let Some(principal) = req.extensions().get::<AuthPrincipal>() {
        check_principal_scope(
            &state,
            principal,
            Role::Reader,
            Some(proc.workspace_id.as_str()),
            "preview.proxy",
        )?;
    }
    let prefix = format!("/preview/{proc_id}/{port}");
    preview_proxy_inner(state, proc, port, &prefix, false, req).await
}

async fn preview_proxy_for_workspace(
    state: AppState,
    ws: WorkspaceId,
    port: u16,
    req: Request,
) -> std::result::Result<Response, ApiError> {
    let is_subdomain = req.extensions().get::<SubdomainPreviewTarget>().is_some();
    let proc = state
        .processes
        .find_for_workspace_port(ws.as_str(), port)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("no running process on workspace {ws} exposing port {port}"),
            )
        })?;
    let prefix = format!("/workspaces/{ws}/preview/{port}");
    preview_proxy_inner(state, proc, port, &prefix, is_subdomain, req).await
}

async fn preview_proxy_inner(
    state: AppState,
    proc: std::sync::Arc<crate::process::ManagedProcess>,
    port: u16,
    route_prefix: &str,
    is_subdomain: bool,
    req: Request,
) -> std::result::Result<Response, ApiError> {
    let proc_id = proc.proc_id.clone();
    if !proc.is_port_exposed(port)
        || crate::process::is_blocked_preview_port(port, state.bound_port())
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "port_not_exposed",
            format!("port {port} is not declared in expose_ports for {proc_id}"),
        ));
    }
    if !proc.is_running() {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "process_exited",
            format!("process {proc_id} is no longer running"),
        ));
    }
    if !proc.has_container_ref()
        && let Some(pid) = proc.pid()
        && !crate::process::verify_process_owns_port(pid, port)
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "port_not_owned",
            format!("process {proc_id} does not own listening port {port}"),
        ));
    }

    let target_host = proc.preview_target_host().await.map_err(|e| {
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "upstream_error",
            format!("preview target resolution failed: {e}"),
        )
    })?;

    let raw_suffix = if is_subdomain {
        req.uri().path().trim_start_matches('/').to_string()
    } else {
        req.uri()
            .path()
            .strip_prefix(route_prefix)
            .unwrap_or("/")
            .trim_start_matches('/')
            .to_string()
    };
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();

    // WebSocket upgrade proxying (Vite HMR / Next Fast Refresh / Streamlit / Gradio)
    if is_websocket_upgrade(req.headers()) {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let (mut parts, _body) = req.into_parts();
        let ws_upgrade = WebSocketUpgrade::from_request_parts(&mut parts, &state)
            .await
            .map_err(|e| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_ws_upgrade",
                    format!("websocket upgrade failed: {e}"),
                )
            })?;

        let ws_url = if raw_suffix.is_empty() {
            format!("ws://{target_host}:{port}/{query}")
        } else {
            format!("ws://{target_host}:{port}/{raw_suffix}{query}")
        };
        let mut upstream_req = ws_url.as_str().into_client_request().map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "upstream_error",
                format!("invalid upstream websocket URL: {e}"),
            )
        })?;
        if let Some(proto_hdr) = parts.headers.get("sec-websocket-protocol")
            && let Ok(val) = HeaderValue::from_bytes(proto_hdr.as_bytes())
        {
            upstream_req
                .headers_mut()
                .insert("sec-websocket-protocol", val);
        }

        let (upstream_ws, upstream_resp) = tokio::time::timeout(
            Duration::from_secs(5),
            tokio_tungstenite::connect_async(upstream_req),
        )
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "upstream_error",
                "preview upstream websocket connect timed out",
            )
        })?
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "upstream_error",
                format!("preview upstream websocket error: {e}"),
            )
        })?;

        let negotiated_proto = upstream_resp
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let ws_upgrade = if let Some(proto) = negotiated_proto {
            ws_upgrade.protocols([proto])
        } else {
            ws_upgrade
        };
        let proc_for_ws = std::sync::Arc::clone(&proc);
        let cancel_for_ws = state.bg_cancel.clone();
        return Ok(ws_upgrade
            .on_upgrade(move |socket| {
                relay_preview_websocket(socket, upstream_ws, proc_for_ws, cancel_for_ws)
            })
            .into_response());
    }

    let (parts, body) = req.into_parts();
    let method = reqwest::Method::from_bytes(parts.method.as_str().as_bytes())
        .unwrap_or(reqwest::Method::GET);
    let target_url = if raw_suffix.is_empty() {
        format!("http://{target_host}:{port}/{query}")
    } else {
        format!("http://{target_host}:{port}/{raw_suffix}{query}")
    };

    let req_conn_headers = collect_connection_headers(&parts.headers);
    let mut upstream_req = state.processes.proxy_client().request(method, &target_url);
    for (name, val) in &parts.headers {
        if is_hop_by_hop_or_secret_req_header(name.as_str(), &req_conn_headers) {
            continue;
        }
        upstream_req = upstream_req.header(name.as_str(), val.as_bytes());
    }
    let forwarded_prefix = if is_subdomain { "" } else { route_prefix };
    if !forwarded_prefix.is_empty() {
        upstream_req = upstream_req.header("x-forwarded-prefix", forwarded_prefix);
    }

    let body_bytes = axum::body::to_bytes(body, 16 * 1024 * 1024)
        .await
        .map_err(|e| {
            let msg = e.to_string();
            if msg.to_ascii_lowercase().contains("length limit") {
                ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    "preview request body exceeds 16 MiB limit",
                )
            } else {
                ApiError::new(StatusCode::BAD_REQUEST, "invalid", msg)
            }
        })?;
    if !body_bytes.is_empty() {
        upstream_req = upstream_req.body(body_bytes);
    }

    let upstream_resp = upstream_req.send().await.map_err(|e| {
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "upstream_error",
            format!("preview upstream error: {e}"),
        )
    })?;

    let status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let resp_conn_headers = {
        let mut set = std::collections::BTreeSet::new();
        for val in upstream_resp.headers().get_all(reqwest::header::CONNECTION) {
            if let Ok(s) = val.to_str() {
                for tok in s.split(',') {
                    let n = tok.trim().to_ascii_lowercase();
                    if !n.is_empty() {
                        set.insert(n);
                    }
                }
            }
        }
        set
    };
    let mut resp_headers = HeaderMap::new();
    for (name, val) in upstream_resp.headers() {
        if is_blocked_preview_resp_header(name.as_str(), &resp_conn_headers) {
            continue;
        }
        if name.as_str().eq_ignore_ascii_case("location") {
            if let Ok(loc_str) = val.to_str()
                && let Some(rewritten) =
                    rewrite_preview_location(loc_str, forwarded_prefix, &target_host, port)
                && let Ok(hv) = HeaderValue::from_str(&rewritten)
            {
                resp_headers.insert(header::LOCATION, hv);
            }
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            header::HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(val.as_bytes()),
        ) {
            resp_headers.append(hn, hv);
        }
    }
    let preview_csp = if is_subdomain {
        // Isolated `<port>-<ws_id>.<preview_domain>` origin is distinct from the control plane,
        // so `allow-same-origin` safely supports HMR/SPAs without risking control-plane origin takeover.
        "sandbox allow-scripts allow-forms allow-same-origin allow-downloads"
    } else {
        // Path-based previews share the control-plane origin: NEVER combine `allow-scripts` with
        // `allow-same-origin` or `allow-popups`.
        "sandbox allow-scripts allow-forms allow-downloads"
    };
    resp_headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(preview_csp),
    );
    let stream = stream::try_unfold(upstream_resp, |mut r| async move {
        match r.chunk().await {
            Ok(Some(bytes)) => Ok(Some((bytes, r))),
            Ok(None) => Ok(None),
            Err(e) => Err(std::io::Error::other(e)),
        }
    });
    Ok((status, resp_headers, Body::from_stream(stream)).into_response())
}

#[utoipa::path(
    post,
    path = "/compute/pty/ticket",
    request_body = Option<PtyTicketRequest>,
    responses((status = 200, description = "Single-use WebSocket ticket for /compute/pty", body = PtyTicketResponse))
)]
async fn compute_pty_ticket(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    body: Bytes,
) -> ApiResult<PtyTicketResponse> {
    let req: PtyTicketRequest = if body.is_empty() {
        PtyTicketRequest::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                format!("invalid PTY ticket request JSON: {e}"),
            )
        })?
    };
    let scoped_ws = match req
        .workspace_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let ws = validate_ws_id(raw)?;
            check_principal_scope(
                &state,
                &principal,
                Role::Writer,
                Some(ws.as_str()),
                "pty.ticket",
            )?;
            Some(ws)
        }
        None => None,
    };
    let scoped_branch = match req
        .branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            validate_identifier("branch", raw, true)?;
            Some(BranchName::new(raw))
        }
        None => None,
    };
    let audit_subject = principal.subject.clone();
    let audit_ws = scoped_ws.clone();
    let audit_branch = scoped_branch.as_ref().map(|b| b.0.clone());
    let ticket = state.issue_pty_ticket_scoped(scoped_ws, scoped_branch, principal);
    state.record_audit_best_effort(
        "pty.ticket",
        Actor::Human,
        None,
        audit_ws.as_ref(),
        serde_json::json!({
            "subject": audit_subject,
            "branch": audit_branch,
        }),
    );
    Ok(Json(PtyTicketResponse {
        subprotocol: format!("kelson-ticket.{ticket}"),
        ticket,
        expires_in_secs: crate::state::PTY_TICKET_TTL.as_secs(),
    }))
}

#[derive(Deserialize)]
struct PtyQuery {
    workspace_id: String,
    branch: Option<String>,
    cols: Option<u16>,
    rows: Option<u16>,
    shell: Option<String>,
    commit: Option<bool>,
    session_id: Option<String>,
    persist: Option<String>,
}

fn parse_bool_query(raw: Option<&str>) -> bool {
    raw.map(str::trim)
        .is_some_and(|s| matches!(s.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

#[utoipa::path(
    get,
    path = "/compute/pty",
    params(
        ("workspace_id" = String, Query, description = "Workspace ID"),
        ("branch" = Option<String>, Query, description = "Branch name (default: main)"),
        ("cols" = Option<u16>, Query, description = "Initial terminal columns"),
        ("rows" = Option<u16>, Query, description = "Initial terminal rows"),
        ("shell" = Option<String>, Query, description = "Shell executable override"),
        ("commit" = Option<bool>, Query, description = "Commit workspace changes on PTY exit"),
        ("session_id" = Option<String>, Query, description = "Persistent PTY session ID for reconnect/replay"),
        ("persist" = Option<String>, Query, description = "Enable persistent PTY session (1/true/yes/on)")
    ),
    responses(
        (status = 101, description = "WebSocket upgrade for interactive PTY session")
    )
)]
#[allow(clippy::too_many_arguments)]
async fn compute_pty(
    ws_upgrade: WebSocketUpgrade,
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    headers: HeaderMap,
    proto_ext: Option<axum::Extension<PtyAuthSubprotocol>>,
    ticket_scope_ext: Option<axum::Extension<PtyTicketScope>>,
    Query(q): Query<PtyQuery>,
) -> std::result::Result<Response, ApiError> {
    let ws_id = validate_ws_id(&q.workspace_id)?;
    check_principal_scope(
        &state,
        &principal,
        Role::Writer,
        Some(ws_id.as_str()),
        "compute.pty",
    )?;
    let branch = validate_branch_opt(q.branch)?;
    // Defense-in-depth (H7): re-verify consumed PTY ticket scope against Axum's parsed Query<PtyQuery>.
    if let Some(axum::Extension(scope)) = ticket_scope_ext {
        if let Some(ref scoped_ws) = scope.workspace_id
            && scoped_ws != &ws_id
        {
            return Err(ApiError::forbidden(format!(
                "PTY ticket is scoped to workspace '{scoped_ws}', not '{ws_id}'"
            )));
        }
        if let Some(ref scoped_br) = scope.branch
            && scoped_br != &branch
        {
            return Err(ApiError::forbidden(format!(
                "PTY ticket is scoped to branch '{scoped_br}', not '{branch}'"
            )));
        }
    }
    let persist = parse_bool_query(q.persist.as_deref());
    let session_id = match q
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            validate_identifier("session_id", raw, false)?;
            Some(raw.to_string())
        }
        None => None,
    };

    // Fail fast BEFORE calling compute.attach() on backends without interactive PTY support.
    if !state.compute.supports_interactive_pty() {
        return Err(ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "unsupported_backend",
            format!(
                "interactive PTY is not supported by compute backend '{}'",
                state.compute.backend_name()
            ),
        ));
    }

    let validated_shell = if let Some(ref raw_shell) = q.shell
        && !raw_shell.trim().is_empty()
    {
        Some(crate::pty::validate_shell(Some(raw_shell))?)
    } else {
        None
    };

    let selected_proto = proto_ext
        .map(|axum::Extension(p)| p.0)
        .or_else(|| select_ws_subprotocol(&headers));

    let ws_upgrade = if let Some(proto) = selected_proto {
        ws_upgrade.protocols([proto])
    } else {
        ws_upgrade
    };

    let owner = owner_partition_key(&principal);

    // Reattach to an existing detached persistent PTY session only when (owner, subject,
    // workspace_id, branch, session_id) all match.
    if persist
        && let Some(ref sid) = session_id
        && let Some(existing) =
            state
                .pty_sessions
                .get_matching(sid, &ws_id, &branch, &owner, &principal.subject)
    {
        state.record_audit_best_effort(
            "compute.pty",
            Actor::Human,
            None,
            Some(&ws_id),
            serde_json::json!({
                "subject": principal.subject,
                "branch": branch.0,
                "session_id": sid,
                "reattach": true,
            }),
        );
        return Ok(ws_upgrade.on_upgrade(move |socket| {
            crate::pty::handle_pty_websocket_reattach(socket, existing)
        }));
    }

    if let Err(msg) = state.pty_sessions.can_accept(&owner, persist) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "pty_limit_reached",
            msg,
        ));
    }

    let mut pty_spec = ComputeSpec::small_cpu();
    pty_spec.egress_hook_context = Some(ws_id.0.clone());
    let in_use = state
        .prepare_cold_attach_checked(&principal.subject, Some((&ws_id, &branch)))
        .await?;
    let att = match state.compute.attach(&ws_id, &branch, pty_spec, false).await {
        Ok(a) => a,
        Err(e) => {
            drop(in_use);
            return Err(e.into());
        }
    };
    state.metrics.record_attach(att.attach_ms);

    let mut guard = AttachmentDropGuard {
        compute: std::sync::Arc::clone(&state.compute),
        attachment_id: Some(att.attachment_id.clone()),
        in_use: Some(in_use),
    };

    let target = if let Some(container) = state.compute.container_ref(&att.attachment_id) {
        crate::pty::PtyTarget::DockerContainer(container)
    } else if let Some(workdir) = state.compute.workdir_path(&att.attachment_id) {
        crate::pty::PtyTarget::LocalWorkdir(workdir)
    } else {
        return Err(ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "unsupported_backend",
            format!(
                "interactive PTY is not supported by compute backend '{}'",
                state.compute.backend_name()
            ),
        ));
    };

    let (maybe_att, maybe_in_use) = guard.disarm();
    let attachment_id = maybe_att.expect("guard holds attachment_id");
    let in_use = maybe_in_use.expect("guard holds in_use");

    state.record_audit_best_effort(
        "compute.pty",
        Actor::Human,
        None,
        Some(&ws_id),
        serde_json::json!({
            "subject": principal.subject,
            "branch": branch.0,
            "attachment_id": attachment_id.0,
            "persist": persist,
            "reattach": false,
        }),
    );

    let params = crate::pty::PtyWsParams::new(
        std::sync::Arc::clone(&state.compute),
        ws_id,
        branch,
        attachment_id,
        in_use,
        target,
        validated_shell,
        q.cols.unwrap_or(100),
        q.rows.unwrap_or(30),
        q.commit.unwrap_or(true),
        session_id,
        persist,
    )
    .with_principal(principal.subject, owner);
    Ok(
        ws_upgrade
            .on_upgrade(move |socket| crate::pty::handle_pty_websocket(socket, state, params)),
    )
}

#[utoipa::path(
    post,
    path = "/compute/run",
    request_body = ComputeRunRequest,
    responses((status = 200, description = "Command execution (one-shot or on an existing manual attachment_id)", body = ComputeRunResponse))
)]
async fn compute_run(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(req): Json<ComputeRunRequest>,
) -> ApiResult<ComputeRunResponse> {
    let ws = validate_ws_id(&req.workspace_id)?;
    check_principal_scope(
        &state,
        &principal,
        Role::Writer,
        Some(ws.as_str()),
        "compute.run",
    )?;
    let requested_branch = match req.branch {
        Some(b) => Some(validate_branch_opt(Some(b))?),
        None => None,
    };

    let (att_id, branch, attach_ms, ephemeral_guard, usage_spec) =
        if let Some(raw_att_id) = req.attachment_id {
            let trimmed = raw_att_id.trim();
            if trimmed.is_empty() {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    "attachment_id must not be empty",
                ));
            }
            let att_id = AttachmentId::new(trimmed);
            let Some((guard_ws, guard_br, guard_spec)) = state.manual_guard_target(&att_id) else {
                if !principal.has_wildcard_workspaces() || principal.scope_owner.is_some() {
                    return Err(ApiError::forbidden(
                        "scoped token cannot run against an unknown or unowned attachment",
                    ));
                }
                return Err(ApiError::new(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    format!("attachment {trimmed}"),
                ));
            };
            if guard_ws != ws {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    "attachment_id belongs to a different workspace",
                ));
            }
            if let Some(ref req_br) = requested_branch
                && req_br != &guard_br
            {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    "attachment_id belongs to a different branch",
                ));
            }
            state.touch_manual_guard(&att_id);
            (att_id, guard_br, 0.0, None, guard_spec)
        } else {
            let branch = requested_branch.unwrap_or_else(BranchName::main_branch);
            let explicit_network = req.network.clone();
            let (spec, _) = parse_compute_spec(
                &ws,
                req.image,
                None,
                None,
                req.network,
                req.allowed_hosts,
                None,
                req.gpu_type,
                req.gpu_count,
                req.shm_size_mib,
                req.cache_mounts,
            )?;
            let approved = req.approved.unwrap_or(false);
            check_compute_approval(&state, &principal, &spec, approved, "compute.run")?;
            validate_network_policy_for_backend(
                state.compute.backend_name(),
                explicit_network.as_deref(),
                &spec,
            )?;
            let in_use = state
                .prepare_cold_attach_checked(&principal.subject, Some((&ws, &branch)))
                .await?;
            let att = match state
                .compute
                .attach(&ws, &branch, spec.clone(), approved)
                .await
            {
                Ok(a) => a,
                Err(e) => {
                    drop(in_use);
                    return Err(e.into());
                }
            };
            let guard = AttachmentDropGuard {
                compute: std::sync::Arc::clone(&state.compute),
                attachment_id: Some(att.attachment_id.clone()),
                in_use: Some(in_use),
            };
            state.metrics.record_attach(att.attach_ms);
            (
                att.attachment_id,
                branch,
                att.attach_ms,
                Some(guard),
                Some(spec),
            )
        };

    let is_manual_attachment = ephemeral_guard.is_none();
    let do_commit = req.commit.unwrap_or(false);
    let keep_staged = req.keep_staged.unwrap_or(false) && !do_commit;
    state.metrics.record_compute_exec();

    let exec_started = std::time::Instant::now();
    let exec_res = state.compute.exec(&att_id, &req.cmd).await?;
    let exec_duration_ms = exec_started.elapsed().as_millis() as u64;
    let staged = state.compute.staged_diff(&att_id).await?;
    let mut scratch_warning: Option<String> = None;
    let (committed_version, h1, h2) = if do_commit {
        let cr = state
            .commit_staged_checked(
                &principal.subject,
                &ws,
                &branch,
                &att_id,
                "compute run commit",
            )
            .await?;
        scratch_warning = state.compute.take_scratch_warning(&att_id);
        let state_bg = state.clone();
        let ws_bg = ws.clone();
        let br_bg = branch.clone();
        let head_bg = cr.commit.id.clone();
        let subject_bg = principal.subject.clone();
        let generation = tokio::task::spawn_blocking(move || {
            state_bg.notify_workspace_mutated(&subject_bg, &ws_bg, &head_bg);
            state_bg
                .ws_store
                .get_branch(&ws_bg, &br_bg)
                .map(|(b, _)| b.generation)
                .unwrap_or(0)
        })
        .await
        .unwrap_or(0);
        state.notify_branch_changed(&ws, &branch, &cr.commit.id, generation, true);
        state
            .metrics
            .record_handoff(cr.metrics.handoff_h1_ms, cr.metrics.handoff_h2_ms);
        state.metrics.record_workspace_commit();
        (
            Some(cr.commit.id.0),
            Some(cr.metrics.handoff_h1_ms),
            Some(cr.metrics.handoff_h2_ms),
        )
    } else if !is_manual_attachment && !keep_staged {
        state.compute.discard_staged(&att_id).await?;
        (None, None, None)
    } else {
        // Caller-owned manual attachment or `keep_staged=true`: keep staged mutations intact so
        // `/compute/staged/{att_id}/commit` or `/discard` can act on them atomically.
        (None, None, None)
    };
    if let Some(mut guard) = ephemeral_guard {
        if keep_staged {
            if let (Some(id), Some(in_use)) = guard.disarm() {
                state.register_manual_guard_with_spec(
                    id,
                    ws.clone(),
                    branch.clone(),
                    Some(principal.subject.clone()),
                    in_use,
                    usage_spec.clone(),
                );
            }
        } else {
            guard.release_now_result().await?;
        }
    } else {
        state.touch_manual_guard(&att_id);
    }
    let (usage_vcpu, usage_mem, usage_gpu_type, usage_gpu_count) = match usage_spec {
        Some(ref s) => (
            s.vcpu,
            s.memory_mib,
            s.gpu.as_ref().map(|g| g.gpu_type.clone()),
            s.gpu.as_ref().map(|g| g.count).unwrap_or(0),
        ),
        None => (0, 0, None, 0),
    };
    state.record_usage(UsageEvent {
        subject: principal.subject.clone(),
        workspace_id: Some(ws.0.clone()),
        kind: "compute.exec".to_string(),
        duration_ms: exec_duration_ms,
        bytes: 0,
        vcpu: usage_vcpu,
        memory_mib: usage_mem,
        gpu_type: usage_gpu_type,
        gpu_count: usage_gpu_count,
    });
    state.record_audit_best_effort(
        "compute.run",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "branch": branch.0,
            "attachment_id": att_id.0,
            "exit_code": exec_res.exit_code,
            "committed_version": committed_version,
        }),
    );

    Ok(Json(ComputeRunResponse {
        attachment_id: att_id.0,
        attach_ms,
        exit_code: exec_res.exit_code,
        stdout: exec_res.stdout,
        stderr: exec_res.stderr,
        staged_changes: staged.changes.len(),
        unified_diff: staged.unified_diff,
        committed_version,
        handoff_h1_ms: h1,
        handoff_h2_ms: h2,
        scratch_warning,
    }))
}

#[utoipa::path(
    post,
    path = "/compute/checkpoint",
    request_body = ComputeCheckpointRequest,
    responses((status = 200, description = "Checkpoint registered", body = ComputeCheckpointResponse))
)]
async fn compute_checkpoint(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(req): Json<ComputeCheckpointRequest>,
) -> ApiResult<ComputeCheckpointResponse> {
    let trimmed = req.attachment_id.trim();
    if trimmed.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            "attachment_id must not be empty",
        ));
    }
    let att_id = AttachmentId::new(trimmed);
    let Some(ws) = state.manual_guard_workspace(&att_id) else {
        if !principal.has_wildcard_workspaces() || principal.scope_owner.is_some() {
            return Err(ApiError::forbidden(
                "scoped token cannot checkpoint an attachment outside its workspace scope",
            ));
        }
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("attachment {trimmed}"),
        ));
    };
    check_principal_scope(
        &state,
        &principal,
        Role::Writer,
        Some(ws.as_str()),
        "compute.checkpoint",
    )?;
    let uri = req
        .snapshot_uri
        .unwrap_or_else(|| format!("kelson://checkpoints/{trimmed}"));
    let cp_id = state.compute.checkpoint(&att_id, &uri).await?;
    state.touch_manual_guard(&att_id);
    state.record_audit_best_effort(
        "compute.checkpoint",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "attachment_id": trimmed,
            "checkpoint_id": cp_id.0,
        }),
    );
    Ok(Json(ComputeCheckpointResponse {
        checkpoint_id: cp_id.0,
        attachment_id: trimmed.to_string(),
    }))
}

#[derive(Deserialize, Default)]
struct ComputeResumeQuery {
    approved: Option<bool>,
}

#[utoipa::path(
    post,
    path = "/compute/resume",
    params(
        ("approved" = Option<bool>, Query, description = "Explicit approval for GPU or approval-gated compute resume")
    ),
    request_body = ComputeResumeRequest,
    responses((status = 200, description = "Resumed onto isolated branch"))
)]
async fn compute_resume(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Query(q): Query<ComputeResumeQuery>,
    Json(req): Json<ComputeResumeRequest>,
) -> ApiResult<serde_json::Value> {
    let cp_id = SnapshotId::new(req.checkpoint_id);
    let cp = {
        let tx = state.tx_store.clone();
        let cp_lookup = cp_id.clone();
        run_blocking(move || Ok(tx.get_checkpoint(&cp_lookup)?)).await?
    };
    check_principal_scope(
        &state,
        &principal,
        Role::Writer,
        Some(cp.bound_workspace_id.as_str()),
        "compute.resume",
    )?;
    let mut approval_spec = cp.spec.clone();
    if approval_spec.gpu.is_some() {
        approval_spec.approval_required = true;
    }
    check_compute_approval(
        &state,
        &principal,
        &approval_spec,
        q.approved.unwrap_or(false),
        "compute.resume",
    )?;
    let in_use = state
        .prepare_cold_attach_checked(&principal.subject, None)
        .await?;
    let att = match state.compute.resume(&cp_id).await {
        Ok(a) => a,
        Err(e) => {
            drop(in_use);
            return Err(e.into());
        }
    };
    state.metrics.record_attach(att.attach_ms);
    let resolved_spec = att.spec.clone();
    state.register_manual_guard_with_spec(
        att.attachment_id.clone(),
        att.workspace_id.clone(),
        att.branch.clone(),
        Some(principal.subject.clone()),
        in_use,
        Some(resolved_spec),
    );
    state.record_audit_best_effort(
        "compute.resume",
        Actor::Human,
        None,
        Some(&att.workspace_id),
        serde_json::json!({
            "subject": principal.subject,
            "checkpoint_id": cp_id.0,
            "attachment_id": att.attachment_id.0,
            "branch": att.branch.0,
        }),
    );
    Ok(Json(serde_json::to_value(att).map_err(KelsonError::from)?))
}

#[utoipa::path(
    post,
    path = "/compute/release",
    request_body = ComputeReleaseRequest,
    responses((status = 200, description = "Attachment released"))
)]
async fn compute_release(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(req): Json<ComputeReleaseRequest>,
) -> ApiResult<serde_json::Value> {
    let trimmed = req.attachment_id.trim();
    if trimmed.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            "attachment_id must not be empty",
        ));
    }
    let att_id = AttachmentId::new(trimmed);
    let Some(ws) = state.manual_guard_workspace(&att_id) else {
        if !principal.has_wildcard_workspaces() || principal.scope_owner.is_some() {
            return Err(ApiError::forbidden(
                "scoped token cannot release an attachment outside its workspace scope",
            ));
        }
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("attachment {trimmed}"),
        ));
    };
    check_principal_scope(
        &state,
        &principal,
        Role::Writer,
        Some(ws.as_str()),
        "compute.release",
    )?;
    let rel_res = state.compute.release(&att_id).await;
    drop(state.remove_manual_guard(&att_id));
    rel_res?;
    state.record_audit_best_effort(
        "compute.release",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "attachment_id": trimmed,
        }),
    );
    Ok(Json(serde_json::json!({
        "released": true,
        "attachment_id": trimmed,
    })))
}

#[utoipa::path(
    get,
    path = "/compute/staged/{att_id}",
    params(("att_id" = String, Path, description = "Attachment ID")),
    responses((status = 200, description = "Staged changes and diff", body = StagedReportDto))
)]
async fn compute_staged_diff(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(att_id_raw): Path<String>,
) -> ApiResult<StagedReportDto> {
    let att_id = AttachmentId::new(&att_id_raw);
    let Some(ws) = state.manual_guard_workspace(&att_id) else {
        if !principal.has_wildcard_workspaces() || principal.scope_owner.is_some() {
            return Err(ApiError::forbidden(
                "scoped token cannot inspect staged diff for unknown attachment",
            ));
        }
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("attachment {att_id_raw}"),
        ));
    };
    check_principal_scope(
        &state,
        &principal,
        Role::Reader,
        Some(ws.as_str()),
        "compute.staged_diff",
    )?;
    let report = state.compute.staged_diff(&att_id).await?;
    state.touch_manual_guard(&att_id);
    Ok(Json(StagedReportDto {
        changes: report
            .changes
            .into_iter()
            .map(|c| StagedChangeDto {
                path: c.path,
                kind: c.kind,
            })
            .collect(),
        unified_diff: report.unified_diff,
    }))
}

#[utoipa::path(
    post,
    path = "/compute/staged/{att_id}/commit",
    params(("att_id" = String, Path, description = "Attachment ID")),
    request_body = Option<StagedCommitRequest>,
    responses((status = 200, description = "Staged changes committed", body = CommitStagedResponse))
)]
async fn compute_staged_commit(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(att_id_raw): Path<String>,
    body: Option<Json<StagedCommitRequest>>,
) -> ApiResult<serde_json::Value> {
    let att_id = AttachmentId::new(&att_id_raw);
    let Some((ws, branch, _spec)) = state.manual_guard_target(&att_id) else {
        if !principal.has_wildcard_workspaces() || principal.scope_owner.is_some() {
            return Err(ApiError::forbidden(
                "scoped token cannot commit staged changes for unknown attachment",
            ));
        }
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("attachment {att_id_raw}"),
        ));
    };
    check_principal_scope(
        &state,
        &principal,
        Role::Writer,
        Some(ws.as_str()),
        "compute.staged_commit",
    )?;
    let msg = body
        .and_then(|Json(r)| r.message)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "staged compute commit".to_string());
    let cr = state
        .commit_staged_checked(&principal.subject, &ws, &branch, &att_id, &msg)
        .await?;
    let scratch_warning = state.compute.take_scratch_warning(&att_id);
    state.touch_manual_guard(&att_id);
    state
        .metrics
        .record_handoff(cr.metrics.handoff_h1_ms, cr.metrics.handoff_h2_ms);
    state.metrics.record_workspace_commit();

    let state_bg = state.clone();
    let ws_bg = ws.clone();
    let br_bg = branch.clone();
    let head_bg = cr.commit.id.clone();
    let subject_bg = principal.subject.clone();
    let generation = tokio::task::spawn_blocking(move || {
        state_bg.notify_workspace_mutated(&subject_bg, &ws_bg, &head_bg);
        state_bg
            .ws_store
            .get_branch(&ws_bg, &br_bg)
            .map(|(b, _)| b.generation)
            .unwrap_or(0)
    })
    .await
    .unwrap_or(0);
    state.notify_branch_changed(&ws, &branch, &cr.commit.id, generation, true);
    state.record_audit_best_effort(
        "compute.staged_commit",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "branch": branch.0,
            "attachment_id": att_id.0,
            "commit": cr.commit.id.0,
        }),
    );

    let mut val = serde_json::to_value(cr).map_err(KelsonError::from)?;
    if let Some(warn) = scratch_warning
        && let Some(obj) = val.as_object_mut()
    {
        obj.insert("scratch_warning".to_string(), serde_json::json!(warn));
    }
    Ok(Json(val))
}

#[utoipa::path(
    post,
    path = "/compute/staged/{att_id}/discard",
    params(("att_id" = String, Path, description = "Attachment ID")),
    responses((status = 200, description = "Staged changes discarded"))
)]
async fn compute_staged_discard(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(att_id_raw): Path<String>,
) -> ApiResult<serde_json::Value> {
    let att_id = AttachmentId::new(&att_id_raw);
    let Some(ws) = state.manual_guard_workspace(&att_id) else {
        if !principal.has_wildcard_workspaces() || principal.scope_owner.is_some() {
            return Err(ApiError::forbidden(
                "scoped token cannot discard staged changes for unknown attachment",
            ));
        }
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("attachment {att_id_raw}"),
        ));
    };
    check_principal_scope(
        &state,
        &principal,
        Role::Writer,
        Some(ws.as_str()),
        "compute.staged_discard",
    )?;
    state.compute.discard_staged(&att_id).await?;
    state.touch_manual_guard(&att_id);
    state.record_audit_best_effort(
        "compute.staged_discard",
        Actor::Human,
        None,
        Some(&ws),
        serde_json::json!({
            "subject": principal.subject,
            "attachment_id": att_id_raw,
        }),
    );
    Ok(Json(serde_json::json!({
        "discarded": true,
        "attachment_id": att_id_raw,
    })))
}

#[derive(Deserialize)]
struct LimitQuery {
    limit: Option<usize>,
}

#[utoipa::path(
    get,
    path = "/sessions",
    params(("limit" = Option<usize>, Query, description = "Max sessions to return (default: 50)")),
    responses((status = 200, description = "Recent sessions"))
)]
async fn list_sessions(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Query(q): Query<LimitQuery>,
) -> ApiResult<serde_json::Value> {
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let state_bg = state.clone();
    let sessions: Vec<SessionSummaryDto> = run_blocking(move || {
        let all = state_bg.tx_store.list_sessions(limit)?;
        let sids: Vec<SessionId> = all.iter().map(|s| s.session_id.clone()).collect();
        let bindings = state_bg.tx_store.list_session_workspace_bindings(&sids)?;
        let mut all_ws: Vec<String> = bindings
            .values()
            .flat_map(|set| set.iter().cloned())
            .collect();
        all_ws.sort();
        all_ws.dedup();
        let visible: HashSet<String> = state_bg
            .filter_visible_workspaces(&principal, all_ws)
            .into_iter()
            .collect();
        let allow_unbound = principal.has_wildcard_workspaces() && principal.scope_owner.is_none();
        Ok(all
            .into_iter()
            .filter(|s| match bindings.get(&s.session_id.0) {
                Some(ws_set) if !ws_set.is_empty() => ws_set.iter().all(|w| visible.contains(w)),
                _ => allow_unbound,
            })
            .map(|s| SessionSummaryDto {
                session_id: s.session_id.0,
                parent_session_id: s.parent_session_id.map(|p| p.0),
                forked_at_entry_id: s.forked_at_entry_id.map(|e| e.0),
                entry_count: s.entry_count,
                created_at: s.created_at,
            })
            .collect())
    })
    .await?;
    Ok(Json(serde_json::json!({ "sessions": sessions })))
}

#[utoipa::path(
    post,
    path = "/sessions/commit",
    request_body = SessionCommitRequestDto,
    responses((status = 200, description = "Session entry committed atomically"))
)]
async fn session_commit(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(req): Json<SessionCommitRequestDto>,
) -> ApiResult<serde_json::Value> {
    validate_identifier("session_id", &req.session_id, false)?;
    validate_identifier("entry_id", &req.entry_id, false)?;
    let mut refs = BTreeMap::new();
    let explicit_ws = match (req.workspace_id, req.version_id) {
        (Some(w), Some(v)) => {
            let ws = validate_ws_id(&w)?;
            check_principal_scope(
                &state,
                &principal,
                Role::Writer,
                Some(ws.as_str()),
                "session.commit",
            )?;
            refs.insert("main".to_string(), (ws.clone(), VersionId::new(v)));
            Some(ws)
        }
        (None, None) => None,
        _ => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                "workspace_id and version_id must both be provided or both omitted",
            ));
        }
    };
    let state_bg = state.clone();
    let sid_str = req.session_id.clone();
    let receipt = run_blocking(move || {
        let sid = SessionId::new(&sid_str);
        let existing_ws = state_bg.tx_store.session_workspace_bindings(&sid)?;
        if !existing_ws.is_empty() {
            for bound_ws in &existing_ws {
                if !state_bg.authorize_workspace(&principal, bound_ws, Role::Writer) {
                    return Err(ApiError::forbidden(format!(
                        "subject '{}' is not authorized for session '{sid_str}' (bound to workspace '{bound_ws}')",
                        principal.subject
                    )));
                }
            }
        } else if !principal.has_wildcard_workspaces() || principal.scope_owner.is_some() {
            if explicit_ws.is_none() {
                return Err(ApiError::forbidden(
                    "scoped tokens must specify an authorized workspace_id or target an existing authorized session",
                ));
            }
            // Also verify an unbound existing session (entries present, no workspace_id in audit) cannot be hijacked.
            if !state_bg.tx_store.list_entries(&sid)?.is_empty() {
                return Err(ApiError::forbidden(format!(
                    "scoped token cannot append to pre-existing unbound session '{sid_str}'"
                )));
            }
        }
        Ok(state_bg.tx_store.commit_atomically(SessionCommitRequest {
            session_id: SessionId::new(req.session_id),
            entry: TranscriptEntry {
                entry_id: EntryId::new(req.entry_id),
                role: req.role,
                content: req.content,
            },
            documents: req.documents.unwrap_or_default(),
            workspace_txs: BTreeMap::new(),
            workspace_refs: refs,
            commit_message: req.message.unwrap_or_else(|| "session commit".to_string()),
            actor: Actor::Harness,
        })?)
    })
    .await?;
    Ok(Json(
        serde_json::to_value(receipt).map_err(KelsonError::from)?,
    ))
}

#[utoipa::path(
    post,
    path = "/sessions/fork",
    request_body = SessionForkRequestDto,
    responses((status = 200, description = "Session forked atomically"))
)]
async fn session_fork(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(req): Json<SessionForkRequestDto>,
) -> ApiResult<serde_json::Value> {
    validate_identifier("session_id", &req.session_id, false)?;
    validate_identifier("as_of_entry", &req.as_of_entry, false)?;
    check_principal_scope(&state, &principal, Role::Writer, None, "session.fork")?;
    if !principal.has_wildcard_workspaces() {
        state.metrics.record_auth_failure();
        state.record_audit_best_effort(
            "auth.forbidden",
            Actor::System,
            None,
            None,
            serde_json::json!({
                "subject": principal.subject,
                "role": principal.role.as_str(),
                "action": "session.fork",
                "reason": "scoped tokens without wildcard workspace scope cannot fork sessions",
            }),
        );
        return Err(ApiError::forbidden(
            "scoped tokens without wildcard workspace scope cannot fork sessions",
        ));
    }
    let state_bg = state.clone();
    let subject_bg = principal.subject.clone();
    let receipt = run_blocking(move || {
        let src_sid = SessionId::new(req.session_id);
        let bound_ws = state_bg.tx_store.session_workspace_bindings(&src_sid)?;
        for ws_name in &bound_ws {
            if !state_bg.authorize_workspace(&principal, ws_name, Role::Writer) {
                return Err(ApiError::forbidden(format!(
                    "subject '{}' is not authorized to fork session bound to workspace '{ws_name}'",
                    principal.subject
                )));
            }
        }
        if bound_ws.is_empty() && principal.scope_owner.is_some() {
            return Err(ApiError::forbidden(
                "scoped principal cannot fork an unbound session",
            ));
        }
        if state_bg.has_quota_enforcer() {
            let to_fork = bound_ws.len();
            if to_fork > 0 {
                state_bg
                    .check_workspace_count_quota_for_additional_subject(&subject_bg, to_fork)?;
            }
            for ws_name in &bound_ws {
                let ws_id = WorkspaceId::new(ws_name);
                if let Ok(head) = state_bg.ws_store.head(&ws_id, &BranchName::main_branch())
                    && let Ok(tree) = state_bg.ws_store.load_tree_at(&ws_id, &head)
                {
                    let bytes: u64 = tree.files.values().map(|e| e.size).sum();
                    let synthetic_dst = format!("fork-check:{ws_name}");
                    state_bg.check_workspace_bytes_projected_for(
                        &subject_bg,
                        &synthetic_dst,
                        bytes,
                    )?;
                }
            }
        }
        let receipt = state_bg.tx_store.fork_session(
            &state_bg.ws_store,
            &src_sid,
            &EntryId::new(req.as_of_entry),
            None,
        )?;
        for (forked_ws, forked_head) in receipt.forked_workspaces.values() {
            state_bg.notify_workspace_mutated(&subject_bg, forked_ws, forked_head);
        }
        Ok(receipt)
    })
    .await?;
    Ok(Json(
        serde_json::to_value(receipt).map_err(KelsonError::from)?,
    ))
}

#[derive(Deserialize)]
struct AuditQuery {
    limit: Option<usize>,
    before_seq: Option<i64>,
    event_type: Option<String>,
}

#[utoipa::path(
    get,
    path = "/audit",
    params(
        ("limit" = Option<usize>, Query, description = "Max audit entries to return (default: 100)"),
        ("before_seq" = Option<i64>, Query, description = "Cursor returning records strictly older than seq"),
        ("event_type" = Option<String>, Query, description = "Filter by audit action / event_type")
    ),
    responses((status = 200, description = "Append-only audit records page", body = AuditListResponse))
)]
async fn list_audit(
    State(state): State<AppState>,
    Query(q): Query<AuditQuery>,
) -> ApiResult<AuditListResponse> {
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let tx = state.tx_store.clone();
    let records: Vec<AuditRecordDto> = run_blocking(move || {
        Ok(tx
            .list_audit_page(q.before_seq, q.event_type.as_deref(), limit)?
            .into_iter()
            .map(|r| AuditRecordDto {
                seq: r.seq,
                session_id: r.session_id,
                entry_id: r.entry_id,
                action: r.action,
                workspace_id: r.workspace_id,
                version_id: r.version_id,
                actor: r.actor,
                detail_json: r.detail_json,
                prev_hash: r.prev_hash,
                entry_hash: r.entry_hash,
                created_at: r.created_at,
            })
            .collect())
    })
    .await?;
    let next_before_seq = records.last().map(|r| r.seq);
    Ok(Json(AuditListResponse {
        records,
        next_before_seq,
    }))
}

#[utoipa::path(
    get,
    path = "/audit/verify",
    responses((status = 200, description = "BLAKE3 audit hash-chain verification result", body = AuditVerifyResponse))
)]
async fn audit_verify(State(state): State<AppState>) -> ApiResult<AuditVerifyResponse> {
    let state_bg = state.clone();
    let report = run_blocking(move || Ok(state_bg.verify_audit_report())).await?;
    Ok(Json(report))
}

// ---------- Native Git Smart HTTP Endpoints ----------

#[derive(Deserialize)]
struct GitInfoRefsQuery {
    service: Option<String>,
}

async fn git_info_refs(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(repo): Path<String>,
    Query(q): Query<GitInfoRefsQuery>,
) -> std::result::Result<Response, ApiError> {
    let ws = crate::git_http::parse_git_repo_ws_id(&repo)?;
    let service = q.service.unwrap_or_default();
    let required_role = match service.as_str() {
        "git-upload-pack" => Role::Reader,
        "git-receive-pack" => Role::Writer,
        _ => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                "git info/refs requires service=git-upload-pack or service=git-receive-pack",
            ));
        }
    };
    check_principal_scope(
        &state,
        &principal,
        required_role,
        Some(ws.as_str()),
        "git.info_refs",
    )?;
    let (content_type, body) = crate::git_http::handle_info_refs(state, ws, service).await?;
    let mut headers = HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_str(&content_type) {
        headers.insert(header::CONTENT_TYPE, hv);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    Ok((StatusCode::OK, headers, Body::from(body)).into_response())
}

async fn git_upload_pack(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(repo): Path<String>,
    req_headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<Response, ApiError> {
    let ws = crate::git_http::parse_git_repo_ws_id(&repo)?;
    check_principal_scope(
        &state,
        &principal,
        Role::Reader,
        Some(ws.as_str()),
        "git.upload_pack",
    )?;
    let is_gzip = req_headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("gzip"));
    let out = crate::git_http::handle_upload_pack(state, ws, body.to_vec(), is_gzip).await?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-git-upload-pack-result"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    Ok((StatusCode::OK, headers, Body::from(out)).into_response())
}

async fn git_receive_pack(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(repo): Path<String>,
    req_headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<Response, ApiError> {
    let ws = crate::git_http::parse_git_repo_ws_id(&repo)?;
    check_principal_scope(
        &state,
        &principal,
        Role::Writer,
        Some(ws.as_str()),
        "git.receive_pack",
    )?;
    let is_gzip = req_headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("gzip"));
    let out =
        crate::git_http::handle_receive_pack(state, ws, body.to_vec(), is_gzip, principal.subject)
            .await?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-git-receive-pack-result"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    Ok((StatusCode::OK, headers, Body::from(out)).into_response())
}

fn resolve_version(
    state: &AppState,
    ws: &WorkspaceId,
    branch: Option<&str>,
    at: Option<&str>,
) -> std::result::Result<VersionId, KelsonError> {
    if let Some(v) = at {
        return Ok(VersionId::new(v));
    }
    let b = match branch {
        Some(raw) => {
            validate_identifier("branch", raw, true)?;
            BranchName::new(raw)
        }
        None => BranchName::main_branch(),
    };
    state.ws_store.head(ws, &b)
}

fn commit_with_retry_opt<F, R>(
    ws_store: &WorkspaceStore,
    ws: &WorkspaceId,
    branch: &BranchName,
    message: &str,
    mut mutate: F,
) -> std::result::Result<Option<(Commit, u64, R)>, ApiError>
where
    F: FnMut(&mut WorkspaceTx) -> std::result::Result<Option<R>, ApiError>,
{
    const MAX_RETRIES: usize = 8;
    for attempt in 0..=MAX_RETRIES {
        let mut tx = ws_store.begin(ws, branch, Provenance::harness(None, None))?;
        let Some(val) = mutate(&mut tx)? else {
            return Ok(None);
        };
        match tx.commit_with_generation(message) {
            Ok((commit, generation)) => {
                return Ok(Some((commit, generation, val)));
            }
            Err(KelsonError::Conflict(_)) if attempt < MAX_RETRIES => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(ApiError::new(
        StatusCode::CONFLICT,
        "cas_conflict",
        "exceeded CAS retry limit",
    ))
}

fn commit_with_retry<F, R>(
    ws_store: &WorkspaceStore,
    ws: &WorkspaceId,
    branch: &BranchName,
    message: &str,
    mut mutate: F,
) -> std::result::Result<(Commit, u64, R), ApiError>
where
    F: FnMut(&mut WorkspaceTx) -> std::result::Result<R, ApiError>,
{
    commit_with_retry_opt(ws_store, ws, branch, message, |tx| Ok(Some(mutate(tx)?)))?.ok_or_else(
        || {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "unexpected empty commit result",
            )
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{extract_basic_credentials, extract_bearer_token};
    use crate::extensions::{
        AppExtensions, AuthDecision, AuthPrincipal, AuthProvider, AuthRole, QuotaEnforcer,
        UsageEvent,
    };
    use crate::state::AppConfig;
    use serde_json::{Value, json};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    struct StaticMapAuthProvider {
        tokens: HashMap<String, AuthPrincipal>,
        challenge: Option<String>,
    }

    impl StaticMapAuthProvider {
        fn new(entries: Vec<(&str, AuthPrincipal)>) -> Self {
            Self {
                tokens: entries
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v))
                    .collect(),
                challenge: None,
            }
        }

        fn with_challenge(mut self, challenge: impl Into<String>) -> Self {
            self.challenge = Some(challenge.into());
            self
        }

        fn lookup(&self, tok: &str) -> Option<AuthPrincipal> {
            self.tokens.get(tok).cloned()
        }
    }

    impl AuthProvider for StaticMapAuthProvider {
        fn auth_enabled(&self) -> bool {
            true
        }

        fn authenticate_http(
            &self,
            _method: &str,
            path: &str,
            headers: &HeaderMap,
            _peer_ip: Option<IpAddr>,
        ) -> AuthDecision {
            if let Some(tok) = extract_bearer_token(headers)
                && let Some(p) = self.lookup(tok)
            {
                return AuthDecision::Allowed(p);
            }
            if path.starts_with("/git/")
                && let Some((u, p)) = extract_basic_credentials(headers)
            {
                if let Some(pr) = self.lookup(&p) {
                    return AuthDecision::Allowed(pr);
                }
                if let Some(pr) = self.lookup(&u) {
                    return AuthDecision::Allowed(pr);
                }
            }
            AuthDecision::Unauthorized {
                message: "invalid custom token".to_string(),
                www_authenticate: self.challenge.clone(),
            }
        }
    }

    struct TestQuotaEnforcer {
        ws_limit: Option<usize>,
        byte_limit: Option<u64>,
        req_limit: Option<usize>,
        counts: Mutex<HashMap<String, usize>>,
        usage: Mutex<Vec<UsageEvent>>,
    }

    impl TestQuotaEnforcer {
        fn new(ws_limit: Option<usize>, byte_limit: Option<u64>, req_limit: Option<usize>) -> Self {
            Self {
                ws_limit,
                byte_limit,
                req_limit,
                counts: Mutex::new(HashMap::new()),
                usage: Mutex::new(Vec::new()),
            }
        }

        fn recorded_usage(&self) -> Vec<UsageEvent> {
            self.usage.lock().unwrap().clone()
        }
    }

    impl QuotaEnforcer for TestQuotaEnforcer {
        fn check_rate_limit(&self, subject: &str, client_ip: &str) -> std::result::Result<(), u64> {
            let Some(limit) = self.req_limit else {
                return Ok(());
            };
            let key = if subject == "anonymous" || subject.is_empty() {
                format!("ip:{client_ip}")
            } else {
                format!("sub:{subject}")
            };
            let mut map = self.counts.lock().unwrap();
            let entry = map.entry(key).or_insert(0);
            if *entry >= limit {
                return Err(2);
            }
            *entry += 1;
            Ok(())
        }

        fn check_workspace_create(&self, current_count: usize) -> std::result::Result<(), String> {
            if let Some(limit) = self.ws_limit
                && current_count >= limit
            {
                return Err(format!(
                    "quota_exceeded: workspace count {current_count} >= {limit}"
                ));
            }
            Ok(())
        }

        fn check_workspace_bytes(
            &self,
            ws_id: &str,
            projected_bytes: u64,
        ) -> std::result::Result<(), String> {
            if let Some(limit) = self.byte_limit
                && projected_bytes > limit
            {
                return Err(format!(
                    "quota_exceeded: workspace {ws_id} size {projected_bytes} > {limit}"
                ));
            }
            Ok(())
        }

        fn record_usage(&self, event: UsageEvent) {
            self.usage.lock().unwrap().push(event);
        }
    }

    async fn spawn_test_server(
        cfg: AppConfig,
    ) -> (String, SocketAddr, AppState, CancellationToken) {
        spawn_test_server_with_extensions(cfg, AppExtensions::default()).await
    }

    async fn spawn_test_server_with_extensions(
        cfg: AppConfig,
        ext: AppExtensions,
    ) -> (String, SocketAddr, AppState, CancellationToken) {
        let state = AppState::open_with_extensions_async(cfg, ext)
            .await
            .expect("open state");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        state.set_bound_port(addr.port());
        let ct = CancellationToken::new();
        let app = router_with_shutdown(state.clone(), ct.clone());
        let ct_srv = ct.clone();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move { ct_srv.cancelled().await })
            .await;
        });
        (format!("http://{addr}"), addr, state, ct)
    }

    #[tokio::test]
    async fn custom_auth_provider_rbac_challenge_and_audit_verify_work() {
        let dir = tempfile::tempdir().unwrap();
        let auth_provider = Arc::new(
            StaticMapAuthProvider::new(vec![
                (
                    "tok-reader-a",
                    AuthPrincipal::new(
                        "reader-a",
                        AuthRole::Reader,
                        Some(vec!["ws-a".to_string()]),
                    ),
                ),
                (
                    "tok-writer-a",
                    AuthPrincipal::new(
                        "writer-a",
                        AuthRole::Writer,
                        Some(vec!["ws-a".to_string()]),
                    ),
                ),
                (
                    "tok-admin",
                    AuthPrincipal::admin().with_subject("super-admin"),
                ),
            ])
            .with_challenge("Bearer realm=\"kelson-custom\", scope=\"ws:read\""),
        );
        let (base, _addr, _state, ct) = spawn_test_server_with_extensions(
            AppConfig {
                data_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
            AppExtensions {
                auth_provider: Some(auth_provider),
                ..Default::default()
            },
        )
        .await;
        let client = reqwest::Client::new();

        // 401 carries custom WWW-Authenticate challenge from AuthProvider + x-request-id
        let unauth = client
            .get(format!("{base}/workspaces"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), 401);
        assert!(unauth.headers().get("x-request-id").is_some());
        let www = unauth
            .headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(www, "Bearer realm=\"kelson-custom\", scope=\"ws:read\"");

        // Admin creates ws-a and ws-b
        for ws in ["ws-a", "ws-b"] {
            client
                .post(format!("{base}/workspaces"))
                .bearer_auth("tok-admin")
                .json(&json!({"workspace_id": ws}))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
        }

        // Writer-a writes ws-a (200), cannot write ws-b (403), cannot delete ws-a (403)
        assert_eq!(
            client
                .put(format!("{base}/workspaces/ws-a/file"))
                .bearer_auth("tok-writer-a")
                .json(&json!({"path": "a.txt", "content": "hello from writer\n"}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .put(format!("{base}/workspaces/ws-b/file"))
                .bearer_auth("tok-writer-a")
                .json(&json!({"path": "b.txt", "content": "nope\n"}))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            client
                .delete(format!("{base}/workspaces/ws-a"))
                .bearer_auth("tok-writer-a")
                .send()
                .await
                .unwrap()
                .status(),
            403
        );

        // Reader-a reads ws-a (200), greps ws-a (200), sees ONLY ws-a in /workspaces, denied ws-b (403), denied write (403), denied /audit/verify (403)
        assert_eq!(
            client
                .get(format!("{base}/workspaces/ws-a/file?path=a.txt"))
                .bearer_auth("tok-reader-a")
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .post(format!("{base}/workspaces/ws-a/grep"))
                .bearer_auth("tok-reader-a")
                .json(&json!({"pattern": "hello"}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        let list_a: Value = client
            .get(format!("{base}/workspaces"))
            .bearer_auth("tok-reader-a")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ws_ids: Vec<&str> = list_a["workspaces"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["workspace_id"].as_str().unwrap())
            .collect();
        assert_eq!(ws_ids, vec!["ws-a"]);
        assert_eq!(
            client
                .get(format!("{base}/workspaces/ws-b/file?path=a.txt"))
                .bearer_auth("tok-reader-a")
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            client
                .put(format!("{base}/workspaces/ws-a/file"))
                .bearer_auth("tok-reader-a")
                .json(&json!({"path": "x.txt", "content": "no"}))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            client
                .get(format!("{base}/audit/verify"))
                .bearer_auth("tok-reader-a")
                .send()
                .await
                .unwrap()
                .status(),
            403
        );

        // Wait briefly for best-effort audit tasks to flush, then verify chain & pagination
        tokio::time::sleep(Duration::from_millis(120)).await;
        let verify: Value = client
            .get(format!("{base}/audit/verify"))
            .bearer_auth("tok-admin")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(verify["valid"], true);
        assert!(verify["count"].as_u64().unwrap() >= 3);
        assert!(verify["last_hash"].as_str().is_some());

        let page1: Value = client
            .get(format!("{base}/audit?limit=2"))
            .bearer_auth("tok-admin")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(page1["records"].as_array().unwrap().len(), 2);
        let cursor = page1["next_before_seq"].as_i64().unwrap();
        let page2: Value = client
            .get(format!("{base}/audit?limit=2&before_seq={cursor}"))
            .bearer_auth("tok-admin")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            page2["records"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["seq"].as_i64().unwrap() < cursor)
        );
        let filtered: Value = client
            .get(format!("{base}/audit?event_type=auth.forbidden"))
            .bearer_auth("tok-admin")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!filtered["records"].as_array().unwrap().is_empty());

        ct.cancel();
    }

    #[tokio::test]
    async fn quota_enforcer_prometheus_local_gc_auto_lca_and_leases_work() {
        let dir = tempfile::tempdir().unwrap();
        let quota = Arc::new(TestQuotaEnforcer::new(Some(2), Some(128), None));
        let (base, _addr, state, ct) = spawn_test_server_with_extensions(
            AppConfig {
                data_dir: dir.path().to_path_buf(),
                manual_attach_ttl_sec: Some(1),
                ..Default::default()
            },
            AppExtensions {
                quota_enforcer: Some(Arc::clone(&quota) as Arc<dyn QuotaEnforcer>),
                ..Default::default()
            },
        )
        .await;
        let client = reqwest::Client::new();

        // Create 2 workspaces (allowed); 3rd rejected by QuotaEnforcer
        for ws in ["ws-1", "ws-2"] {
            client
                .post(format!("{base}/workspaces"))
                .json(&json!({"workspace_id": ws}))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
        }
        let over_ws = client
            .post(format!("{base}/workspaces"))
            .json(&json!({"workspace_id": "ws-3"}))
            .send()
            .await
            .unwrap();
        assert_eq!(over_ws.status(), 403);
        let over_ws_json: Value = over_ws.json().await.unwrap();
        assert_eq!(over_ws_json["code"], "quota_exceeded");

        // Bytes quota: 5 bytes ok, 200 bytes rejected
        client
            .put(format!("{base}/workspaces/ws-1/file"))
            .json(&json!({"path": "base.txt", "content": "base\n"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let over_bytes = client
            .put(format!("{base}/workspaces/ws-1/file"))
            .json(&json!({"path": "big.txt", "content": "x".repeat(200)}))
            .send()
            .await
            .unwrap();
        assert_eq!(over_bytes.status(), 403);

        // Auto-LCA merge (base omitted!)
        client
            .post(format!("{base}/workspaces/ws-1/fork"))
            .json(&json!({"new_branch": "feat"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        client
            .put(format!("{base}/workspaces/ws-1/file"))
            .json(&json!({"branch": "main", "path": "m.txt", "content": "main\n"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        client
            .put(format!("{base}/workspaces/ws-1/file"))
            .json(&json!({"branch": "feat", "path": "f.txt", "content": "feat\n"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let merged: Value = client
            .post(format!("{base}/workspaces/ws-1/merge"))
            .json(&json!({"ours": "main", "theirs": "feat"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(merged["clean"], true);
        let f_after: Value = client
            .get(format!("{base}/workspaces/ws-1/file?path=f.txt"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(f_after["content"], "feat\n");

        // Manual attachment shows up in /compute/leases and reaps on idle TTL
        let att: Value = client
            .post(format!("{base}/compute/attach"))
            .json(&json!({"workspace_id": "ws-1"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let att_id = att["attachment_id"].as_str().unwrap().to_string();

        let leases_json: Value = client
            .get(format!("{base}/compute/leases"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(leases_json["backend"], "local");
        assert!(
            leases_json["manual_attachments"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["attachment_id"] == att_id)
        );
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_eq!(state.reap_expired_manual_guards().await, 1);

        // Delete ws-2 then run local single-node GC via state.run_gc_sync()
        client
            .put(format!("{base}/workspaces/ws-2/file"))
            .json(&json!({"path": "orphan.txt", "content": "garbage payload"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        client
            .delete(format!("{base}/workspaces/ws-2"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let gc = state.run_gc_sync_with_grace(Duration::ZERO).unwrap();
        assert!(gc.blobs_deleted >= 1);
        assert!(gc.bytes_reclaimed >= 1);

        // Verify UsageEvent telemetry was recorded via QuotaEnforcer
        let usage = quota.recorded_usage();
        assert!(
            usage
                .iter()
                .any(|u| u.kind == "workspace.write" && u.bytes > 0),
            "expected workspace.write usage event, got {usage:?}"
        );
        assert!(
            usage.iter().any(|u| u.kind == "compute.attach"),
            "expected compute.attach usage event, got {usage:?}"
        );

        // Prometheus exposition on /metrics/prometheus and content-negotiated /metrics
        let prom = client
            .get(format!("{base}/metrics/prometheus"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(prom.contains("kelson_http_requests_total "));
        assert!(prom.contains("kelson_gc_runs_total 1"));

        let prom_neg = client
            .get(format!("{base}/metrics"))
            .header(reqwest::header::ACCEPT, "text/plain; version=0.0.4")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(prom_neg.contains("kelson_offline_ops_total "));

        let json_metrics: Value = client
            .get(format!("{base}/metrics"))
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(json_metrics["offline_ops"].as_u64().is_some());

        ct.cancel();

        // Separate QuotaEnforcer rate-limit test
        let rl_dir = tempfile::tempdir().unwrap();
        let rl_quota = Arc::new(TestQuotaEnforcer::new(None, None, Some(2)));
        let (rl_base, _, _, rl_ct) = spawn_test_server_with_extensions(
            AppConfig {
                data_dir: rl_dir.path().to_path_buf(),
                ..Default::default()
            },
            AppExtensions {
                quota_enforcer: Some(rl_quota),
                ..Default::default()
            },
        )
        .await;
        let mut saw_429 = false;
        for _ in 0..6 {
            let resp = client
                .get(format!("{rl_base}/workspaces"))
                .send()
                .await
                .unwrap();
            if resp.status() == 429 {
                assert_eq!(
                    resp.headers()
                        .get(reqwest::header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok()),
                    Some("2")
                );
                saw_429 = true;
                break;
            }
        }
        assert!(saw_429, "expected 429 Too Many Requests from QuotaEnforcer");
        rl_ct.cancel();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pty_scoped_ticket_and_persist_scrollback_reconnect_work() {
        use tokio_tungstenite::tungstenite::{Message as TungMsg, client::IntoClientRequest};

        let dir = tempfile::tempdir().unwrap();
        let secret = "pty-wave-b-secret";
        let (base, addr, _state, ct) = spawn_test_server(AppConfig {
            data_dir: dir.path().to_path_buf(),
            api_key: Some(secret.to_string()),
            ..Default::default()
        })
        .await;
        let client = reqwest::Client::new();
        for ws in ["ws-pty-a", "ws-pty-b"] {
            client
                .post(format!("{base}/workspaces"))
                .bearer_auth(secret)
                .json(&json!({"workspace_id": ws}))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
        }

        // Ticket scoped to ws-pty-a MUST be rejected on ws-pty-b (403)
        let t1: Value = client
            .post(format!("{base}/compute/pty/ticket"))
            .bearer_auth(secret)
            .json(&json!({"workspace_id": "ws-pty-a", "branch": "main"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let wrong_ws_url = format!("ws://{addr}/compute/pty?workspace_id=ws-pty-b&branch=main");
        let mut wrong_req = wrong_ws_url.into_client_request().unwrap();
        wrong_req.headers_mut().insert(
            "sec-websocket-protocol",
            HeaderValue::from_str(&format!(
                "kelson-pty, {}",
                t1["subprotocol"].as_str().unwrap()
            ))
            .unwrap(),
        );
        assert!(tokio_tungstenite::connect_async(wrong_req).await.is_err());

        // Connect with persist=1 & session_id, produce output, disconnect, reconnect, verify scrollback replay
        let t2: Value = client
            .post(format!("{base}/compute/pty/ticket"))
            .bearer_auth(secret)
            .json(&json!({"workspace_id": "ws-pty-a", "branch": "main"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let ws_url = format!(
            "ws://{addr}/compute/pty?workspace_id=ws-pty-a&branch=main&session_id=sess-scroll-1&persist=1&cols=80&rows=24"
        );
        let mut req1 = ws_url.clone().into_client_request().unwrap();
        req1.headers_mut().insert(
            "sec-websocket-protocol",
            HeaderValue::from_str(&format!(
                "kelson-pty, {}",
                t2["subprotocol"].as_str().unwrap()
            ))
            .unwrap(),
        );
        let (mut ws1, _) = tokio_tungstenite::connect_async(req1).await.unwrap();
        let ready1 = ws1.next().await.unwrap().unwrap();
        let ready1_json: Value = serde_json::from_str(ready1.to_text().unwrap()).unwrap();
        assert_eq!(ready1_json["type"], "ready");
        assert_eq!(ready1_json["reattached"], false);

        ws1.send(TungMsg::Text(
            json!({"type": "input", "data": "echo SCROLLBACK_OK_999\n"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();

        let mut seen_marker = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(Ok(TungMsg::Binary(b)))) =
                tokio::time::timeout(Duration::from_millis(500), ws1.next()).await
                && String::from_utf8_lossy(&b).contains("SCROLLBACK_OK_999")
            {
                seen_marker = true;
                break;
            }
        }
        assert!(
            seen_marker,
            "expected SCROLLBACK_OK_999 in initial PTY session"
        );

        // Drop WS without sending close -> session stays alive in detached grace TTL
        drop(ws1);
        tokio::time::sleep(Duration::from_millis(120)).await;

        // Reconnect with a fresh ticket and the same session_id
        let t3: Value = client
            .post(format!("{base}/compute/pty/ticket"))
            .bearer_auth(secret)
            .json(&json!({"workspace_id": "ws-pty-a", "branch": "main"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let mut req2 = ws_url.into_client_request().unwrap();
        req2.headers_mut().insert(
            "sec-websocket-protocol",
            HeaderValue::from_str(&format!(
                "kelson-pty, {}",
                t3["subprotocol"].as_str().unwrap()
            ))
            .unwrap(),
        );
        let (mut ws2, _) = tokio_tungstenite::connect_async(req2).await.unwrap();
        let ready2 = ws2.next().await.unwrap().unwrap();
        let ready2_json: Value = serde_json::from_str(ready2.to_text().unwrap()).unwrap();
        assert_eq!(ready2_json["type"], "ready");
        assert_eq!(ready2_json["reattached"], true);

        let replay = tokio::time::timeout(Duration::from_secs(2), ws2.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let replay_bytes = match replay {
            TungMsg::Binary(b) => b,
            other => panic!("expected binary scrollback replay, got {other:?}"),
        };
        assert!(
            String::from_utf8_lossy(&replay_bytes).contains("SCROLLBACK_OK_999"),
            "expected scrollback replay to contain marker"
        );

        // Close explicitly so session cleans up cleanly
        ws2.send(TungMsg::Text(json!({"type": "close"}).to_string().into()))
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), ws2.next()).await;
        ct.cancel();
    }

    #[tokio::test]
    async fn preview_proxy_websocket_and_subdomain_routing_work() {
        use tokio_tungstenite::tungstenite::{Message as TungMsg, client::IntoClientRequest};

        let dir = tempfile::tempdir().unwrap();
        let (base, addr, _state, ct) = spawn_test_server(AppConfig {
            data_dir: dir.path().to_path_buf(),
            preview_domain: Some("preview.local".to_string()),
            ..Default::default()
        })
        .await;
        let client = reqwest::Client::new();

        client
            .post(format!("{base}/workspaces"))
            .json(&json!({"workspace_id": "ws-prev"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        // Write a tiny stdlib Python 3 HTTP + RFC 6455 WebSocket echo server into the workspace.
        let py_srv = r#"import base64, hashlib, socket, struct, sys
port = int(sys.argv[1])
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(8)
while True:
    c, _ = srv.accept()
    data = c.recv(4096).decode("utf-8", "replace")
    headers = {}
    for line in data.split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    if headers.get("upgrade", "").lower() == "websocket":
        key = headers["sec-websocket-key"]
        acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        c.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + "\r\n\r\n").encode())
        b = c.recv(2)
        if len(b) == 2:
            ln = b[1] & 0x7f
            mask = c.recv(4)
            payload = bytes(x ^ mask[i % 4] for i, x in enumerate(c.recv(ln)))
            out = b"echo:" + payload
            c.sendall(bytes([0x81, len(out)]) + out)
        c.close()
    else:
        body = b"subdomain-http-ok"
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
        c.close()
"#;
        client
            .put(format!("{base}/workspaces/ws-prev/file"))
            .json(&json!({"path": "ws_srv.py", "content": py_srv}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let proc_info: Value = client
            .post(format!("{base}/compute/processes"))
            .json(&json!({
                "workspace_id": "ws-prev",
                "command": format!("python3 ws_srv.py {port}"),
                "expose_ports": [port],
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let proc_id = proc_info["proc_id"].as_str().unwrap().to_string();

        // Wait until HTTP responds via subdomain Host header `<port>-ws-prev.preview.local`
        let mut http_body = String::new();
        for _ in 0..40 {
            if let Ok(r) = client
                .get(format!("{base}/index"))
                .header(
                    reqwest::header::HOST,
                    format!("{port}-ws-prev.preview.local"),
                )
                .send()
                .await
                && r.status().is_success()
            {
                http_body = r.text().await.unwrap_or_default();
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(http_body, "subdomain-http-ok");

        // Now connect WebSocket through `/workspaces/ws-prev/preview/{port}/ws`
        let ws_url = format!("ws://{addr}/workspaces/ws-prev/preview/{port}/ws");
        let (mut ws, _) = tokio_tungstenite::connect_async(ws_url.into_client_request().unwrap())
            .await
            .expect("preview ws connect");
        ws.send(TungMsg::Text("vite-hmr-ping".into()))
            .await
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(reply.to_text().unwrap(), "echo:vite-hmr-ping");

        let _ = client
            .delete(format!("{base}/compute/processes/{proc_id}?commit=false"))
            .send()
            .await;
        ct.cancel();
    }

    #[tokio::test]
    async fn git_smart_http_clone_push_and_rbac_work() {
        let dir = tempfile::tempdir().unwrap();
        let auth_provider = Arc::new(StaticMapAuthProvider::new(vec![
            (
                "git-reader",
                AuthPrincipal::new("ci-ro", AuthRole::Reader, Some(vec!["ws-git".to_string()])),
            ),
            (
                "git-writer",
                AuthPrincipal::new("dev-rw", AuthRole::Writer, Some(vec!["ws-git".to_string()])),
            ),
            (
                "git-admin",
                AuthPrincipal::admin().with_subject("git-admin"),
            ),
        ]));
        let (base, addr, _state, ct) = spawn_test_server_with_extensions(
            AppConfig {
                data_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
            AppExtensions {
                auth_provider: Some(auth_provider),
                ..Default::default()
            },
        )
        .await;
        let client = reqwest::Client::new();

        client
            .post(format!("{base}/workspaces"))
            .bearer_auth("git-admin")
            .json(&json!({"workspace_id": "ws-git"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        client
            .put(format!("{base}/workspaces/ws-git/file"))
            .bearer_auth("git-writer")
            .json(&json!({"path": "README.md", "content": "# Kelson Git\n"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        // Reader can git clone via HTTP Basic auth
        let clone_dir = tempfile::tempdir().unwrap();
        let ro_url = format!("http://kelson:git-reader@{addr}/git/ws-git.git");
        let ro_clone = tokio::process::Command::new("git")
            .args(["clone", "--quiet", &ro_url, "ro-repo"])
            .current_dir(clone_dir.path())
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .await
            .unwrap();
        assert!(
            ro_clone.status.success(),
            "reader clone failed: {}",
            String::from_utf8_lossy(&ro_clone.stderr)
        );
        let ro_repo = clone_dir.path().join("ro-repo");
        assert_eq!(
            std::fs::read_to_string(ro_repo.join("README.md")).unwrap(),
            "# Kelson Git\n"
        );

        // Configure git identity, commit a file, verify reader push is rejected (403)
        for args in [
            vec!["config", "user.name", "Test Dev"],
            vec!["config", "user.email", "dev@example.com"],
        ] {
            assert!(
                tokio::process::Command::new("git")
                    .args(args)
                    .current_dir(&ro_repo)
                    .status()
                    .await
                    .unwrap()
                    .success()
            );
        }
        std::fs::write(ro_repo.join("pushed.txt"), "hello from git push\n").unwrap();
        assert!(
            tokio::process::Command::new("git")
                .args(["add", "pushed.txt"])
                .current_dir(&ro_repo)
                .status()
                .await
                .unwrap()
                .success()
        );
        assert!(
            tokio::process::Command::new("git")
                .args(["commit", "-m", "add pushed.txt"])
                .current_dir(&ro_repo)
                .status()
                .await
                .unwrap()
                .success()
        );
        let ro_push = tokio::process::Command::new("git")
            .args(["push", "origin", "main"])
            .current_dir(&ro_repo)
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .await
            .unwrap();
        assert!(!ro_push.status.success(), "reader push must be rejected");

        // Switch remote to writer credentials and push -> succeeds and updates WorkspaceStore!
        let rw_url = format!("http://kelson:git-writer@{addr}/git/ws-git.git");
        assert!(
            tokio::process::Command::new("git")
                .args(["remote", "set-url", "origin", &rw_url])
                .current_dir(&ro_repo)
                .status()
                .await
                .unwrap()
                .success()
        );
        let rw_push = tokio::process::Command::new("git")
            .args(["push", "origin", "main"])
            .current_dir(&ro_repo)
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .await
            .unwrap();
        assert!(
            rw_push.status.success(),
            "writer push failed: {}",
            String::from_utf8_lossy(&rw_push.stderr)
        );

        let pushed_file: Value = client
            .get(format!("{base}/workspaces/ws-git/file?path=pushed.txt"))
            .bearer_auth("git-reader")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(pushed_file["content"], "hello from git push\n");

        // Audit chain remains valid and recorded git.push
        tokio::time::sleep(Duration::from_millis(120)).await;
        let verify: Value = client
            .get(format!("{base}/audit/verify"))
            .bearer_auth("git-admin")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(verify["valid"], true);

        ct.cancel();
    }

    #[tokio::test]
    async fn pty_unsupported_backend_fails_fast_501_without_calling_attach() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        struct NoPtyBackend {
            attach_calls: Arc<AtomicUsize>,
        }

        impl ComputeBackend for NoPtyBackend {
            fn backend_name(&self) -> &'static str {
                "mock-no-pty"
            }

            fn supports_interactive_pty(&self) -> bool {
                false
            }

            fn attach<'a>(
                &'a self,
                _ws_id: &'a WorkspaceId,
                _branch: &'a BranchName,
                _spec: ComputeSpec,
                _approved: bool,
            ) -> kelson_compute::BoxFuture<'a, kelson_core::Result<kelson_compute::AttachmentHandle>>
            {
                self.attach_calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Err(KelsonError::Internal("attach must not be called".into())) })
            }

            fn resume<'a>(
                &'a self,
                _checkpoint_id: &'a SnapshotId,
            ) -> kelson_compute::BoxFuture<'a, kelson_core::Result<kelson_compute::AttachmentHandle>>
            {
                Box::pin(async { Err(KelsonError::Internal("unused".into())) })
            }

            fn exec<'a>(
                &'a self,
                _attachment_id: &'a AttachmentId,
                _cmd: &'a str,
            ) -> kelson_compute::BoxFuture<'a, kelson_core::Result<kelson_compute::ExecResult>>
            {
                Box::pin(async { Err(KelsonError::Internal("unused".into())) })
            }

            fn exec_detailed<'a>(
                &'a self,
                _attachment_id: &'a AttachmentId,
                _spec: ExecSpec,
            ) -> kelson_compute::BoxFuture<
                'a,
                kelson_core::Result<kelson_compute::ExecDetailedResult>,
            > {
                Box::pin(async { Err(KelsonError::Internal("unused".into())) })
            }

            fn staged_diff<'a>(
                &'a self,
                _attachment_id: &'a AttachmentId,
            ) -> kelson_compute::BoxFuture<'a, kelson_core::Result<kelson_compute::StagedReport>>
            {
                Box::pin(async { Err(KelsonError::Internal("unused".into())) })
            }

            fn commit_staged<'a>(
                &'a self,
                _attachment_id: &'a AttachmentId,
                _message: &'a str,
            ) -> kelson_compute::BoxFuture<
                'a,
                kelson_core::Result<kelson_compute::CommitAttachmentResult>,
            > {
                Box::pin(async { Err(KelsonError::Internal("unused".into())) })
            }

            fn commit_staged_if_dirty<'a>(
                &'a self,
                _attachment_id: &'a AttachmentId,
                _message: &'a str,
            ) -> kelson_compute::BoxFuture<
                'a,
                kelson_core::Result<Option<kelson_compute::CommitAttachmentResult>>,
            > {
                Box::pin(async { Ok(None) })
            }

            fn discard_staged<'a>(
                &'a self,
                _attachment_id: &'a AttachmentId,
            ) -> kelson_compute::BoxFuture<'a, kelson_core::Result<()>> {
                Box::pin(async { Ok(()) })
            }

            fn checkpoint<'a>(
                &'a self,
                _attachment_id: &'a AttachmentId,
                _snapshot_uri: &'a str,
            ) -> kelson_compute::BoxFuture<'a, kelson_core::Result<SnapshotId>> {
                Box::pin(async { Err(KelsonError::Internal("unused".into())) })
            }

            fn release<'a>(
                &'a self,
                _attachment_id: &'a AttachmentId,
            ) -> kelson_compute::BoxFuture<'a, kelson_core::Result<()>> {
                Box::pin(async { Ok(()) })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let attach_calls = Arc::new(AtomicUsize::new(0));
        let mut state = AppState::open(dir.path()).unwrap();
        state.compute = Arc::new(NoPtyBackend {
            attach_calls: Arc::clone(&attach_calls),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        state.set_bound_port(addr.port());
        let ct = CancellationToken::new();
        let ct_srv = ct.clone();
        let app = router_with_shutdown(state.clone(), ct.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move { ct_srv.cancelled().await })
                .await;
        });

        let ws_url = format!("ws://{addr}/compute/pty?workspace_id=ws-nopty");
        let err = tokio_tungstenite::connect_async(ws_url.into_client_request().unwrap())
            .await
            .expect_err("expected 501 rejection");
        match err {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                assert_eq!(resp.status().as_u16(), 501);
            }
            other => panic!("expected HTTP 501 response, got {other:?}"),
        }
        assert_eq!(
            attach_calls.load(Ordering::SeqCst),
            0,
            "compute.attach() must NOT be called before checking supports_interactive_pty()"
        );
        ct.cancel();
    }

    #[tokio::test]
    async fn security_hardening_git_percent_encode_preview_origin_sessions_and_quotas() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = AppConfig {
            data_dir: dir.path().to_path_buf(),
            api_key: Some("super-secret-master".to_string()),
            pg_url: None,
            s3_secret_key: Some("s3-super-secret".to_string()),
            s3_session_token: Some("s3-session-secret".to_string()),
            preview_domain: Some("preview.local".to_string()),
            ..Default::default()
        };

        // Finding #14: AppConfig Debug redacts all secrets
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-master"));
        assert!(!dbg.contains("s3-super-secret"));
        assert!(!dbg.contains("s3-session-secret"));

        let auth_provider = Arc::new(StaticMapAuthProvider::new(vec![
            (
                "super-secret-master",
                AuthPrincipal::admin().with_subject("master"),
            ),
            (
                "tok-wa",
                AuthPrincipal::new("writer-a", AuthRole::Writer, Some(vec!["ws-a".to_string()])),
            ),
            (
                "tok-ra",
                AuthPrincipal::new("reader-a", AuthRole::Reader, Some(vec!["ws-a".to_string()])),
            ),
        ]));
        let quota = Arc::new(TestQuotaEnforcer::new(Some(2), Some(128), None));

        let (base, _addr, _state, ct) = spawn_test_server_with_extensions(
            AppConfig {
                data_dir: dir.path().to_path_buf(),
                preview_domain: Some("preview.local".to_string()),
                ..Default::default()
            },
            AppExtensions {
                auth_provider: Some(auth_provider),
                quota_enforcer: Some(quota),
                ..Default::default()
            },
        )
        .await;
        let client = reqwest::Client::new();

        for ws in ["ws-a", "ws-b"] {
            client
                .post(format!("{base}/workspaces"))
                .bearer_auth("super-secret-master")
                .json(&json!({"workspace_id": ws}))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
        }

        // Finding #1: percent-encoded `/git/ws%2db.git/...` MUST NOT bypass RBAC for tok-wa (scoped to ws-a)
        assert_eq!(
            client
                .get(format!(
                    "{base}/git/ws%2db.git/info/refs?service=git-upload-pack"
                ))
                .bearer_auth("tok-wa")
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            client
                .post(format!("{base}/git/ws%2db.git/git-upload-pack"))
                .bearer_auth("tok-wa")
                .body(Vec::new())
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            client
                .post(format!("{base}/git/ws%2db.git/git-receive-pack"))
                .bearer_auth("tok-wa")
                .body(Vec::new())
                .send()
                .await
                .unwrap()
                .status(),
            403
        );

        // Finding #5: preview subdomain Origin MUST be rejected on control-plane routes!
        let evil_origin = client
            .post(format!("{base}/workspaces/ws-a/fork"))
            .bearer_auth("super-secret-master")
            .header(reqwest::header::ORIGIN, "http://3000-ws-a.preview.local")
            .header("sec-fetch-site", "cross-site")
            .json(&json!({"new_branch": "evil"}))
            .send()
            .await
            .unwrap();
        assert_eq!(evil_origin.status(), 403);

        // Finding #7: sessions tenant isolation & fork quota enforcement
        let head_a: Value = client
            .get(format!("{base}/workspaces/ws-a/head"))
            .bearer_auth("super-secret-master")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let head_b: Value = client
            .get(format!("{base}/workspaces/ws-b/head"))
            .bearer_auth("super-secret-master")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        client
            .post(format!("{base}/sessions/commit"))
            .bearer_auth("super-secret-master")
            .json(&json!({
                "session_id": "sess-a",
                "entry_id": "e1",
                "role": "user",
                "content": "a",
                "workspace_id": "ws-a",
                "version_id": head_a["head"]
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        client
            .post(format!("{base}/sessions/commit"))
            .bearer_auth("super-secret-master")
            .json(&json!({
                "session_id": "sess-b",
                "entry_id": "e1",
                "role": "user",
                "content": "b",
                "workspace_id": "ws-b",
                "version_id": head_b["head"]
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        // Scoped reader-a sees ONLY sess-a, never sess-b
        let sess_list: Value = client
            .get(format!("{base}/sessions"))
            .bearer_auth("tok-ra")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sids: Vec<&str> = sess_list["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["session_id"].as_str().unwrap())
            .collect();
        assert_eq!(sids, vec!["sess-a"]);

        // Scoped writer-a cannot append to sess-b (even with workspace_id omitted) or fork any session
        assert_eq!(
            client
                .post(format!("{base}/sessions/commit"))
                .bearer_auth("tok-wa")
                .json(&json!({
                    "session_id": "sess-b",
                    "entry_id": "e2",
                    "role": "user",
                    "content": "hijack"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            client
                .post(format!("{base}/sessions/fork"))
                .bearer_auth("tok-wa")
                .json(&json!({"session_id": "sess-b", "as_of_entry": "e1"}))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        // Admin fork is blocked by max_workspaces=2 quota (already have ws-a and ws-b)
        assert_eq!(
            client
                .post(format!("{base}/sessions/fork"))
                .bearer_auth("super-secret-master")
                .json(&json!({"session_id": "sess-a", "as_of_entry": "e1"}))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );

        // Finding #14: fs_truncate expanding past max_workspace_bytes=128 is rejected (403)
        client
            .put(format!("{base}/workspaces/ws-a/file"))
            .bearer_auth("tok-wa")
            .json(&json!({"path": "small.txt", "content": "hi"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert_eq!(
            client
                .post(format!("{base}/workspaces/ws-a/fs/truncate"))
                .bearer_auth("tok-wa")
                .json(&json!({"path": "small.txt", "size": 512}))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );

        // Finding #14: small gzip archive decompressing past max_workspace_bytes=128 is rejected (403)
        let gz_bytes = {
            use flate2::Compression;
            use flate2::write::GzEncoder;
            use std::io::Write;
            let mut tar_buf = Vec::new();
            {
                let mut builder = tar::Builder::new(&mut tar_buf);
                let payload = vec![b'Z'; 4096];
                let mut header = tar::Header::new_gnu();
                header.set_size(payload.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder
                    .append_data(&mut header, "zeros.txt", &payload[..])
                    .unwrap();
                builder.finish().unwrap();
            }
            let mut enc = GzEncoder::new(Vec::new(), Compression::best());
            enc.write_all(&tar_buf).unwrap();
            enc.finish().unwrap()
        };
        assert!(
            gz_bytes.len() < 128,
            "compressed payload should be < 128 bytes"
        );
        assert_eq!(
            client
                .post(format!("{base}/workspaces/ws-a/import"))
                .bearer_auth("tok-wa")
                .body(gz_bytes)
                .send()
                .await
                .unwrap()
                .status(),
            403
        );

        ct.cancel();
    }

    #[tokio::test]
    async fn preview_proxy_cookie_csp_and_origin_guard_work() {
        use tokio_tungstenite::tungstenite::{Message as TungMsg, client::IntoClientRequest};

        let dir = tempfile::tempdir().unwrap();
        let secret = "preview-v2-secret";
        let (base, addr, _state, ct) = spawn_test_server(AppConfig {
            data_dir: dir.path().to_path_buf(),
            api_key: Some(secret.to_string()),
            preview_domain: Some("preview.local".to_string()),
            ..Default::default()
        })
        .await;
        let client = reqwest::Client::new();

        client
            .post(format!("{base}/workspaces"))
            .bearer_auth(secret)
            .json(&json!({"workspace_id": "ws-preview"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        let py_srv = r#"import base64, hashlib, socket, sys
port = int(sys.argv[1])
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(16)
while True:
    c, _ = srv.accept()
    data = c.recv(4096).decode("utf-8", "replace")
    lines = data.split("\r\n")
    method = lines[0].split(" ")[0] if lines else "GET"
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    if headers.get("upgrade", "").lower() == "websocket":
        key = headers["sec-websocket-key"]
        acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        c.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + "\r\n\r\n").encode())
        b = c.recv(2)
        if len(b) == 2:
            ln = b[1] & 0x7f
            mask = c.recv(4)
            payload = bytes(x ^ mask[i % 4] for i, x in enumerate(c.recv(ln)))
            out = b"hmr:" + payload
            c.sendall(bytes([0x81, len(out)]) + out)
        c.close()
    else:
        body = f"ok:{method}".encode()
        resp = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            b"Service-Worker-Allowed: /\r\n"
            b"Clear-Site-Data: \"*\"\r\n"
            b"Content-Security-Policy-Report-Only: default-src *\r\n"
            b"Cross-Origin-Opener-Policy: same-origin\r\n"
            b"Cross-Origin-Embedder-Policy: require-corp\r\n"
            b"Cross-Origin-Resource-Policy: cross-origin\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
        )
        c.sendall(resp)
        c.close()
"#;
        client
            .put(format!("{base}/workspaces/ws-preview/file"))
            .bearer_auth(secret)
            .json(&json!({"path": "srv.py", "content": py_srv}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let proc_info: Value = client
            .post(format!("{base}/compute/processes"))
            .bearer_auth(secret)
            .json(&json!({
                "workspace_id": "ws-preview",
                "command": format!("python3 srv.py {port}"),
                "expose_ports": [port],
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let proc_id = proc_info["proc_id"].as_str().unwrap().to_string();

        // 1. Control-plane preview-session sets tightly-scoped Path=/preview/{proc_id}/{port}
        //    (NEVER global Path=/ and NEVER shared Domain=.preview.local), and when `preview_domain`
        //    is configured returns the isolated subdomain exchange URL.
        let sess_sub = client
            .post(format!(
                "{base}/compute/processes/{proc_id}/preview-session"
            ))
            .bearer_auth(secret)
            .header(reqwest::header::HOST, "console.preview.local")
            .json(&json!({ "port": port }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let cookie_ctrl = sess_sub
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            cookie_ctrl.contains(&format!("Path=/preview/{proc_id}/{port};")),
            "expected tightly scoped Path=/preview/{{proc_id}}/{{port}}, got cookie={cookie_ctrl}"
        );
        assert!(cookie_ctrl.contains("HttpOnly"), "cookie={cookie_ctrl}");
        assert!(cookie_ctrl.contains("SameSite=Lax"), "cookie={cookie_ctrl}");
        assert!(
            !cookie_ctrl.contains("Domain="),
            "must never emit shared wildcard Domain= cookie: {cookie_ctrl}"
        );
        let sess_body: Value = sess_sub.json().await.unwrap();
        let returned_url = sess_body["preview_url"].as_str().unwrap().to_string();
        let sub_host = format!("{port}-ws-preview.preview.local");
        assert!(
            returned_url.starts_with(&format!("http://{sub_host}/__kelson_preview_auth?token=")),
            "expected isolated subdomain exchange URL, got {returned_url}"
        );
        let ex_token = returned_url.split("token=").nth(1).unwrap().to_string();
        let cookie_pair = cookie_ctrl.split(';').next().unwrap().to_string();

        // 1b. Exchange single-use token on the isolated subdomain -> sets host-only cookie (no Domain=)
        //     and rejects replay or wrong-subdomain use.
        let no_redirect = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let wrong_sub = no_redirect
            .get(format!("{base}/__kelson_preview_auth?token={ex_token}"))
            .header(
                reqwest::header::HOST,
                format!("{port}-other-ws.preview.local"),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_sub.status(), 401);

        let ex_resp = no_redirect
            .get(format!("{base}/__kelson_preview_auth?token={ex_token}"))
            .header(reqwest::header::HOST, &sub_host)
            .send()
            .await
            .unwrap();
        assert_eq!(ex_resp.status(), 303);
        let sub_set_cookie = ex_resp
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            !sub_set_cookie.contains("Domain="),
            "subdomain cookie must be host-only (no Domain=): {sub_set_cookie}"
        );
        assert!(
            sub_set_cookie.contains("Path=/;"),
            "cookie={sub_set_cookie}"
        );
        let sub_cookie_pair = sub_set_cookie.split(';').next().unwrap().to_string();

        // Replay of single-use exchange token is rejected.
        let replay = no_redirect
            .get(format!("{base}/__kelson_preview_auth?token={ex_token}"))
            .header(reqwest::header::HOST, &sub_host)
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), 401);

        // 2. Path-based preview strips dangerous response headers (Service-Worker-Allowed,
        //    Clear-Site-Data, CSP-Report-Only, COOP/COEP/CORP) AND enforces opaque sandbox CSP
        //    WITHOUT `allow-same-origin` or `allow-popups`.
        let mut csp_seen = String::new();
        for _ in 0..40 {
            if let Ok(r) = client
                .get(format!("{base}/preview/{proc_id}/{port}/"))
                .header(reqwest::header::COOKIE, &cookie_pair)
                .send()
                .await
                && r.status().is_success()
            {
                csp_seen = r
                    .headers()
                    .get(reqwest::header::CONTENT_SECURITY_POLICY)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                for blocked in [
                    "service-worker-allowed",
                    "clear-site-data",
                    "content-security-policy-report-only",
                    "cross-origin-opener-policy",
                    "cross-origin-embedder-policy",
                    "cross-origin-resource-policy",
                ] {
                    assert!(
                        r.headers().get(blocked).is_none(),
                        "preview response must strip {blocked}"
                    );
                }
                let txt = r.text().await.unwrap_or_default();
                assert_eq!(txt, "ok:GET");
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            csp_seen,
            "sandbox allow-scripts allow-forms allow-downloads"
        );
        assert!(!csp_seen.contains("allow-same-origin"));
        assert!(!csp_seen.contains("allow-popups"));

        // 3. Exact same-origin (matching scheme://host:port) non-loopback POST on preview succeeds,
        //    while scheme mismatch (https vs http) and port mismatch are rejected with 403.
        let same_host_post = client
            .post(format!("{base}/workspaces/ws-preview/preview/{port}/api"))
            .header(reqwest::header::HOST, "console.preview.local")
            .header(reqwest::header::ORIGIN, "http://console.preview.local")
            .header(reqwest::header::COOKIE, &cookie_pair)
            .body("hello")
            .send()
            .await
            .unwrap();
        assert_eq!(same_host_post.status(), 200);
        assert_eq!(same_host_post.text().await.unwrap(), "ok:POST");

        assert_eq!(
            client
                .post(format!("{base}/workspaces/ws-preview/preview/{port}/api"))
                .header(reqwest::header::HOST, "console.preview.local")
                .header(reqwest::header::ORIGIN, "https://console.preview.local")
                .header(reqwest::header::COOKIE, &cookie_pair)
                .send()
                .await
                .unwrap()
                .status(),
            403,
            "scheme mismatch between Origin and Host must be rejected"
        );
        assert_eq!(
            client
                .post(format!("{base}/workspaces/ws-preview/preview/{port}/api"))
                .header(reqwest::header::HOST, "console.preview.local:8080")
                .header(reqwest::header::ORIGIN, "http://console.preview.local:9090")
                .header(reqwest::header::COOKIE, &cookie_pair)
                .send()
                .await
                .unwrap()
                .status(),
            403,
            "port mismatch between Origin and Host must be rejected"
        );

        // 4. Security regressions:
        //    (a) `Origin: null` + `Sec-Fetch-Site: cross-site` MUST be rejected 403 even with preview cookie.
        //    (b) Loopback `Origin` (`http://localhost:3000`) against non-loopback `Host` MUST be rejected 403.
        //    (c) Cross-site WebSocket upgrade (CSWSH: `Upgrade: websocket` + `Sec-Fetch-Site: cross-site`) MUST be rejected 403.
        assert_eq!(
            client
                .post(format!("{base}/workspaces/ws-preview/preview/{port}/api"))
                .header(reqwest::header::ORIGIN, "null")
                .header("sec-fetch-site", "cross-site")
                .header(reqwest::header::COOKIE, &cookie_pair)
                .send()
                .await
                .unwrap()
                .status(),
            403,
            "Origin: null with Sec-Fetch-Site: cross-site must be rejected"
        );
        assert_eq!(
            client
                .post(format!("{base}/workspaces/ws-preview/preview/{port}/api"))
                .header(reqwest::header::HOST, "console.preview.local")
                .header(reqwest::header::ORIGIN, "http://localhost:3000")
                .header(reqwest::header::COOKIE, &cookie_pair)
                .send()
                .await
                .unwrap()
                .status(),
            403,
            "loopback Origin against non-loopback Host must be rejected"
        );
        assert_eq!(
            client
                .get(format!("{base}/workspaces/ws-preview/preview/{port}/ws"))
                .header(reqwest::header::UPGRADE, "websocket")
                .header(reqwest::header::CONNECTION, "Upgrade")
                .header("sec-fetch-site", "cross-site")
                .header(reqwest::header::COOKIE, &cookie_pair)
                .send()
                .await
                .unwrap()
                .status(),
            403,
            "cross-site WebSocket upgrade (CSWSH) must be rejected"
        );
        assert_eq!(
            client
                .post(format!("{base}/workspaces/ws-preview/preview/{port}/api"))
                .header(reqwest::header::ORIGIN, "https://evil.example")
                .header(reqwest::header::COOKIE, &cookie_pair)
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            client
                .post(format!("{base}/workspaces"))
                .bearer_auth(secret)
                .header(reqwest::header::ORIGIN, "null")
                .json(&json!({"workspace_id": "ws-nope"}))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );

        // 5. Isolated subdomain preview with host-only cookie + exact matching Origin succeeds
        //    AND permits `allow-same-origin` safely on its distinct browser origin.
        let sub_post = client
            .post(format!("{base}/submit"))
            .header(reqwest::header::HOST, &sub_host)
            .header(reqwest::header::ORIGIN, format!("http://{sub_host}"))
            .header(reqwest::header::COOKIE, &sub_cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(sub_post.status(), 200);
        assert_eq!(
            sub_post
                .headers()
                .get(reqwest::header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("sandbox allow-scripts allow-forms allow-same-origin allow-downloads")
        );
        assert_eq!(sub_post.text().await.unwrap(), "ok:POST");

        // 6. Same-origin WebSocket upgrade on `/workspaces/ws-preview/preview/{port}/ws` with preview cookie.
        let mut ws_req = format!("ws://{addr}/workspaces/ws-preview/preview/{port}/ws")
            .into_client_request()
            .unwrap();
        ws_req.headers_mut().insert(
            reqwest::header::COOKIE,
            HeaderValue::from_str(&cookie_pair).unwrap(),
        );
        ws_req.headers_mut().insert(
            reqwest::header::ORIGIN,
            HeaderValue::from_str(&format!("http://{addr}")).unwrap(),
        );
        let (mut ws, _) = tokio_tungstenite::connect_async(ws_req)
            .await
            .expect("cookie-authed preview ws connect");
        ws.send(TungMsg::Text("ping".into())).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(reply.to_text().unwrap(), "hmr:ping");

        let _ = client
            .delete(format!("{base}/compute/processes/{proc_id}?commit=false"))
            .bearer_auth(secret)
            .send()
            .await;
        ct.cancel();
    }

    #[tokio::test]
    async fn extensions_concurrent_vm_quota_tx_override_metrics_and_continuous_tar_quota_work() {
        struct ConcurrentVmQuota {
            max_vms: usize,
            max_bytes: u64,
        }
        impl QuotaEnforcer for ConcurrentVmQuota {
            fn check_rate_limit(&self, _subject: &str, _ip: &str) -> std::result::Result<(), u64> {
                Ok(())
            }
            fn check_workspace_create(&self, _count: usize) -> std::result::Result<(), String> {
                Ok(())
            }
            fn check_workspace_bytes(
                &self,
                _ws_id: &str,
                projected_bytes: u64,
            ) -> std::result::Result<(), String> {
                if projected_bytes > self.max_bytes {
                    Err(format!("bytes {projected_bytes} > {}", self.max_bytes))
                } else {
                    Ok(())
                }
            }
            fn check_concurrent_vms(
                &self,
                current_active: usize,
            ) -> std::result::Result<(), String> {
                if current_active >= self.max_vms {
                    Err(format!("active VMs {current_active} >= {}", self.max_vms))
                } else {
                    Ok(())
                }
            }
        }

        struct NamedTxBackend(Arc<kelson_tx::TxStore>);
        impl kelson_tx::TxStoreBackend for NamedTxBackend {
            fn backend_name(&self) -> &'static str {
                "custom-ha-test"
            }
            fn add_audit_sink(&self, sink: Arc<dyn kelson_tx::AuditSink>) {
                self.0.add_audit_sink(sink);
            }
            fn create_session(
                &self,
                sid: Option<kelson_core::SessionId>,
            ) -> kelson_core::Result<kelson_core::SessionId> {
                self.0.create_session(sid)
            }
            fn append_audit_event(
                &self,
                event_type: &str,
                actor: Actor,
                session_id: Option<&kelson_core::SessionId>,
                workspace_id: Option<&WorkspaceId>,
                payload: Value,
            ) -> kelson_core::Result<kelson_tx::AuditRecord> {
                self.0
                    .append_audit_event(event_type, actor, session_id, workspace_id, payload)
            }
            fn list_audit_page(
                &self,
                before_seq: Option<i64>,
                event_type: Option<&str>,
                limit: usize,
            ) -> kelson_core::Result<Vec<kelson_tx::AuditRecord>> {
                self.0.list_audit_page(before_seq, event_type, limit)
            }
            fn commit_atomically(
                &self,
                req: kelson_tx::SessionCommitRequest,
            ) -> kelson_core::Result<kelson_tx::SessionCommitReceipt> {
                self.0.commit_atomically(req)
            }
            fn fork_session(
                &self,
                ws_store: &kelson_fs::WorkspaceStore,
                src: &kelson_core::SessionId,
                as_of: &kelson_core::EntryId,
                new_sid: Option<kelson_core::SessionId>,
            ) -> kelson_core::Result<kelson_tx::ForkSessionReceipt> {
                self.0.fork_session(ws_store, src, as_of, new_sid)
            }
            fn list_entries(
                &self,
                sid: &kelson_core::SessionId,
            ) -> kelson_core::Result<Vec<kelson_tx::StoredEntry>> {
                self.0.list_entries(sid)
            }
            fn register_checkpoint(
                &self,
                cp: &kelson_tx::MachineCheckpoint,
            ) -> kelson_core::Result<()> {
                self.0.register_checkpoint(cp)
            }
            fn get_checkpoint(
                &self,
                cp_id: &kelson_core::SnapshotId,
            ) -> kelson_core::Result<kelson_tx::MachineCheckpoint> {
                self.0.get_checkpoint(cp_id)
            }
            fn audit_log(&self) -> kelson_core::Result<Vec<kelson_tx::AuditRecord>> {
                self.0.audit_log()
            }
            fn list_sessions(
                &self,
                limit: usize,
            ) -> kelson_core::Result<Vec<kelson_tx::SessionSummary>> {
                self.0.list_sessions(limit)
            }
            fn recent_audit(
                &self,
                limit: usize,
            ) -> kelson_core::Result<Vec<kelson_tx::AuditRecord>> {
                self.0.recent_audit(limit)
            }
            fn verify_audit_chain(&self) -> kelson_core::Result<usize> {
                self.0.verify_audit_chain()
            }
            fn list_session_workspace_bindings(
                &self,
                sids: &[kelson_core::SessionId],
            ) -> kelson_core::Result<BTreeMap<String, std::collections::BTreeSet<String>>>
            {
                self.0.list_session_workspace_bindings(sids)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let inner_tx = Arc::new(kelson_tx::TxStore::open_in_memory().unwrap());
        let custom_tx = Arc::new(kelson_tx::TxStore::from_backend(Arc::new(NamedTxBackend(
            inner_tx,
        ))));
        let (base, _addr, _state, ct) = spawn_test_server_with_extensions(
            AppConfig {
                data_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
            AppExtensions {
                quota_enforcer: Some(Arc::new(ConcurrentVmQuota {
                    max_vms: 1,
                    max_bytes: 128,
                })),
                tx_store_override: Some(custom_tx),
                extra_prometheus_metrics: Some(Arc::new(|| {
                    "# TYPE kelson_ext_test_metric gauge\nkelson_ext_test_metric 7".to_string()
                })),
                ..Default::default()
            },
        )
        .await;
        let client = reqwest::Client::new();

        // tx_store_override reported via /stats and extra_prometheus_metrics exposed on /metrics/prometheus.
        let stats: Value = client
            .get(format!("{base}/stats"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(stats["tx_store"], "custom-ha-test");

        let prom = client
            .get(format!("{base}/metrics/prometheus"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(prom.contains("kelson_ext_test_metric 7\n"));

        client
            .post(format!("{base}/workspaces"))
            .json(&json!({"workspace_id": "ws-cvm"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        // 1st manual attach succeeds.
        let att1: Value = client
            .post(format!("{base}/compute/attach"))
            .json(&json!({"workspace_id": "ws-cvm"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let att1_id = att1["attachment_id"].as_str().unwrap().to_string();

        // 2nd attach and cold compute/exec are rejected with 429 concurrent_vm_limit_exceeded.
        let r2 = client
            .post(format!("{base}/compute/attach"))
            .json(&json!({"workspace_id": "ws-cvm"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), 429);
        let r2_body: Value = r2.json().await.unwrap();
        assert_eq!(r2_body["code"], "concurrent_vm_limit_exceeded");

        let r3 = client
            .post(format!("{base}/compute/exec"))
            .json(&json!({"workspace_id": "ws-cvm", "command": "echo hi"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), 429);

        // Releasing 1st attachment allows subsequent compute/exec.
        client
            .post(format!("{base}/compute/release"))
            .json(&json!({"attachment_id": att1_id}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert_eq!(
            client
                .post(format!("{base}/compute/exec"))
                .json(&json!({"workspace_id": "ws-cvm", "command": "echo ok"}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        // Tar archive with EntryType::Continuous exceeding max_bytes=128 is rejected with 403.
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let payload = vec![b'C'; 512];
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Continuous);
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "contig.bin", &payload[..])
                .unwrap();
            builder.finish().unwrap();
        }
        assert_eq!(
            client
                .post(format!("{base}/workspaces/ws-cvm/import"))
                .body(tar_buf)
                .send()
                .await
                .unwrap()
                .status(),
            403
        );

        ct.cancel();
    }

    #[tokio::test]
    async fn r4_policy_404_glob_lease_evict_scoped_active_count_openapi_stats_and_staged_attach_flow()
     {
        let dir = tempfile::tempdir().unwrap();
        let auth_provider = Arc::new(StaticMapAuthProvider::new(vec![
            ("tok-admin", AuthPrincipal::admin().with_subject("r4-admin")),
            (
                "tok-ws-a",
                AuthPrincipal::new("writer-a", AuthRole::Writer, Some(vec!["ws-a".to_string()])),
            ),
        ]));
        let (base, _addr, _state, ct) = spawn_test_server_with_extensions(
            AppConfig {
                data_dir: dir.path().to_path_buf(),
                warm_lease_ms: Some(30_000),
                ..Default::default()
            },
            AppExtensions {
                auth_provider: Some(auth_provider),
                ..Default::default()
            },
        )
        .await;
        let client = reqwest::Client::new();

        // 1. OpenAPI spec registers GET /stats and ComputeRunRequest.attachment_id.
        let spec: Value = client
            .get(format!("{base}/openapi.json"))
            .bearer_auth("tok-admin")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            spec["paths"]["/stats"]["get"].is_object(),
            "OpenAPI spec must include GET /stats"
        );
        assert!(
            spec["components"]["schemas"]["ComputeRunRequest"]["properties"]["attachment_id"]
                .is_object(),
            "OpenAPI ComputeRunRequest must expose attachment_id"
        );

        // 2. GET and PATCH /workspaces/{missing}/policy return 404 Not Found.
        let missing_get = client
            .get(format!("{base}/workspaces/ws-does-not-exist/policy"))
            .bearer_auth("tok-admin")
            .send()
            .await
            .unwrap();
        assert_eq!(missing_get.status(), 404);
        let missing_patch = client
            .patch(format!("{base}/workspaces/ws-does-not-exist/policy"))
            .bearer_auth("tok-admin")
            .json(&json!({"scratch_prefixes": ["dist"]}))
            .send()
            .await
            .unwrap();
        assert_eq!(missing_patch.status(), 404);

        // Create ws-a and ws-b.
        for ws_id in ["ws-a", "ws-b"] {
            client
                .post(format!("{base}/workspaces"))
                .bearer_auth("tok-admin")
                .json(&json!({"workspace_id": ws_id}))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
        }

        // 3. PATCH /workspaces/ws-a/policy rejects glob metacharacters with 400 Bad Request.
        for bad_prefix in ["*", "**", "src/*", "foo?", "a[0]", "{dist,out}"] {
            let resp = client
                .patch(format!("{base}/workspaces/ws-a/policy"))
                .bearer_auth("tok-ws-a")
                .json(&json!({"scratch_prefixes": [bad_prefix]}))
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                400,
                "glob prefix {bad_prefix:?} must be rejected with 400"
            );
            let err_body: Value = resp.json().await.unwrap();
            assert!(
                err_body["error"]
                    .as_str()
                    .unwrap_or("")
                    .contains("plain directory/file prefixes"),
                "unexpected error message for {bad_prefix:?}: {err_body}"
            );
        }

        // 4. Warm up compute leases on BOTH ws-a and ws-b.
        for ws_id in ["ws-a", "ws-b"] {
            let exec_resp: Value = client
                .post(format!("{base}/compute/exec"))
                .bearer_auth("tok-admin")
                .json(&json!({
                    "workspace_id": ws_id,
                    "command": "echo warm",
                    "commit": true,
                    "warm_lease_ms": 30000
                }))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(exec_resp["exit_code"], 0);
        }

        // Admin sees both leases (active_count == 2), whereas ws-a scoped token MUST see
        // caller-visible active_count == 1 (not global 2).
        let admin_leases: Value = client
            .get(format!("{base}/compute/leases"))
            .bearer_auth("tok-admin")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(admin_leases["leases"].as_array().unwrap().len(), 2);
        assert_eq!(admin_leases["active_count"], 2);

        let scoped_leases: Value = client
            .get(format!("{base}/compute/leases"))
            .bearer_auth("tok-ws-a")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(scoped_leases["leases"].as_array().unwrap().len(), 1);
        assert_eq!(scoped_leases["active_count"], 1);

        // 5. Updating ws-a's SubtreePolicy evicts ws-a's warm lease (while leaving ws-b warm)
        //    and the next exec immediately honors the new policy.
        let patched: Value = client
            .patch(format!("{base}/workspaces/ws-a/policy"))
            .bearer_auth("tok-ws-a")
            .json(&json!({"scratch_prefixes": ["build_out", "node_modules"]}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(patched["is_default"], false);
        assert_eq!(
            patched["scratch_prefixes"],
            json!(["build_out", "node_modules"])
        );

        let leases_after_patch: Value = client
            .get(format!("{base}/compute/leases"))
            .bearer_auth("tok-admin")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(leases_after_patch["active_count"], 1);
        assert_eq!(leases_after_patch["leases"][0]["workspace_id"], "ws-b");

        let exec_after_policy: Value = client
            .post(format!("{base}/compute/exec"))
            .bearer_auth("tok-ws-a")
            .json(&json!({
                "workspace_id": "ws-a",
                "command": "mkdir -p build_out && echo ignored > build_out/tmp.txt && echo kept > tracked.txt",
                "commit": true
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(exec_after_policy["warm_lease_hit"], false);
        let files_ws_a: Vec<String> = client
            .get(format!("{base}/workspaces/ws-a/list"))
            .bearer_auth("tok-ws-a")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(files_ws_a.iter().any(|p| p == "tracked.txt"));
        assert!(
            !files_ws_a.iter().any(|p| p.starts_with("build_out")),
            "new scratch prefix build_out must be excluded from committed tree: {files_ws_a:?}"
        );

        // 6. Explicit staged attachment flow under a workspace-scoped token:
        //    POST /compute/attach -> POST /compute/run { attachment_id, commit: false }
        //    -> POST /compute/staged/{id}/commit -> POST /compute/release
        let att: Value = client
            .post(format!("{base}/compute/attach"))
            .bearer_auth("tok-ws-a")
            .json(&json!({"workspace_id": "ws-a", "branch": "main"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let att_id = att["attachment_id"].as_str().unwrap().to_string();

        // Cross-workspace attachment_id mismatch is rejected with 400.
        let wrong_ws = client
            .post(format!("{base}/compute/run"))
            .bearer_auth("tok-admin")
            .json(&json!({
                "workspace_id": "ws-b",
                "attachment_id": att_id,
                "cmd": "echo nope",
                "commit": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_ws.status(), 400);

        // Run a non-idempotent command staged (`commit: false`) on the explicit attachment.
        let run_staged: Value = client
            .post(format!("{base}/compute/run"))
            .bearer_auth("tok-ws-a")
            .json(&json!({
                "workspace_id": "ws-a",
                "branch": "main",
                "attachment_id": att_id,
                "cmd": "printf 'staged-once\\n' >> counter.txt",
                "commit": false
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(run_staged["exit_code"], 0);
        assert_eq!(run_staged["attachment_id"], att_id);
        assert!(run_staged["committed_version"].is_null());
        assert!(run_staged["staged_changes"].as_u64().unwrap() >= 1);
        assert!(
            run_staged["unified_diff"]
                .as_str()
                .unwrap()
                .contains("staged-once")
        );

        // Branch is untouched before commit.
        let pre_read = client
            .get(format!("{base}/workspaces/ws-a/file?path=counter.txt"))
            .bearer_auth("tok-ws-a")
            .send()
            .await
            .unwrap();
        assert_eq!(pre_read.status(), 404);

        // Commit the staged changes directly via /compute/staged/{id}/commit (scoped token!).
        let committed: Value = client
            .post(format!("{base}/compute/staged/{att_id}/commit"))
            .bearer_auth("tok-ws-a")
            .json(&json!({"message": "commit staged counter"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(committed["commit"]["id"].as_str().is_some());

        // Release attachment cleanly.
        client
            .post(format!("{base}/compute/release"))
            .bearer_auth("tok-ws-a")
            .json(&json!({"attachment_id": att_id}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        // File contains exactly one line (command was NOT re-executed!).
        let post_read: Value = client
            .get(format!("{base}/workspaces/ws-a/file?path=counter.txt"))
            .bearer_auth("tok-ws-a")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(post_read["content"], "staged-once\n");

        ct.cancel();
    }

    #[test]
    fn wave2_unit_guards_c2_m6_h7() {
        let empty = std::collections::BTreeSet::new();
        // C2: Preview proxy strips all x-kelson-* headers to prevent identity header exfiltration.
        assert!(is_hop_by_hop_or_secret_req_header(
            "X-Kelson-Subject",
            &empty
        ));
        assert!(is_hop_by_hop_or_secret_req_header("x-kelson-roles", &empty));
        assert!(is_hop_by_hop_or_secret_req_header(
            "X-Kelson-Tenant",
            &empty
        ));
        assert!(!is_hop_by_hop_or_secret_req_header(
            "X-Custom-App-Header",
            &empty
        ));

        // M6: Location rewrite blocks sibling prefix confusion and protocol-relative open redirects.
        assert_ne!(
            rewrite_preview_location(
                "/preview/p1/8000-evil/foo",
                "/preview/p1/8000",
                "127.0.0.1",
                8000
            )
            .as_deref(),
            Some("/preview/p1/8000-evil/foo"),
            "sibling prefix must be re-prefixed, not passed through raw"
        );
        assert_eq!(
            rewrite_preview_location("/preview/p1/8000/ok", "/preview/p1/8000", "127.0.0.1", 8000)
                .as_deref(),
            Some("/preview/p1/8000/ok")
        );
        assert_eq!(
            rewrite_preview_location(
                "http://127.0.0.1:8000//evil.example/steal",
                "/preview/p1/8000",
                "127.0.0.1",
                8000
            ),
            None,
            "protocol-relative rest in Location must be dropped"
        );

        // H7: Percent-encoded query key decoding and fail-closed duplicate rejection.
        assert_eq!(
            parse_query_param_checked(Some("workspace_id=ws-a&branc%68=secret"), "branch"),
            Ok(Some("secret".to_string()))
        );
        assert_eq!(
            parse_query_param_checked(Some("branch=safe&branc%68=secret"), "branch"),
            Err(()),
            "duplicate percent-encoded key must fail closed"
        );
        // Duplicate `service` query param on git info/refs must fail closed to Writer.
        assert_eq!(
            required_route_permission(
                &Method::GET,
                "/git/ws-a.git/info/refs",
                Some("service=git-upload-pack&servic%65=git-receive-pack"),
            ),
            Some((Role::Writer, Some("ws-a".to_string())))
        );
    }

    #[tokio::test]
    async fn wave2_security_origin_metrics_gpu_approval_mcp_sessions_rollback_and_quotas() {
        use crate::extensions::{
            AppExtensions, AuthDecision, AuthPrincipal, AuthProvider, AuthRole, QuotaEnforcer,
        };
        use crate::state::AppConfig;
        use serde_json::{Value, json};
        use std::sync::Arc;

        struct Wave2Auth;
        impl AuthProvider for Wave2Auth {
            fn auth_enabled(&self) -> bool {
                true
            }
            fn authenticate_http(
                &self,
                _method: &str,
                _path: &str,
                headers: &HeaderMap,
                _peer_ip: Option<IpAddr>,
            ) -> AuthDecision {
                let raw = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("Bearer "));
                match raw {
                    Some("tok-global-admin") => AuthDecision::Allowed(AuthPrincipal::new(
                        "global-admin",
                        AuthRole::Admin,
                        None,
                    )),
                    Some("tok-tenant-admin") => AuthDecision::Allowed(
                        AuthPrincipal::new("tenant-admin", AuthRole::Admin, None)
                            .with_scope_owner("org-a"),
                    ),
                    Some("tok-writer-a") => AuthDecision::Allowed(AuthPrincipal::new(
                        "writer-a",
                        AuthRole::Writer,
                        Some(vec!["ws-w2".to_string()]),
                    )),
                    Some("tok-writer-b") => AuthDecision::Allowed(AuthPrincipal::new(
                        "writer-b",
                        AuthRole::Writer,
                        Some(vec!["ws-w2".to_string()]),
                    )),
                    Some("tok-reader") => AuthDecision::Allowed(AuthPrincipal::new(
                        "reader-a",
                        AuthRole::Reader,
                        None,
                    )),
                    _ => AuthDecision::Unauthorized {
                        message: "bad token".to_string(),
                        www_authenticate: None,
                    },
                }
            }
        }

        struct ByteCapQuota {
            max_bytes: u64,
        }
        impl QuotaEnforcer for ByteCapQuota {
            fn check_rate_limit(
                &self,
                _subject: &str,
                _client_ip: &str,
            ) -> std::result::Result<(), u64> {
                Ok(())
            }
            fn check_workspace_create(
                &self,
                _current_count: usize,
            ) -> std::result::Result<(), String> {
                Ok(())
            }
            fn check_workspace_bytes(
                &self,
                _ws_id: &str,
                projected_bytes: u64,
            ) -> std::result::Result<(), String> {
                if projected_bytes > self.max_bytes {
                    Err(format!(
                        "workspace byte quota exceeded ({projected_bytes} > {})",
                        self.max_bytes
                    ))
                } else {
                    Ok(())
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let cfg = AppConfig {
            data_dir: dir.path().to_path_buf(),
            warm_lease_ms: Some(30_000),
            ..Default::default()
        };
        let ext = AppExtensions {
            auth_provider: Some(Arc::new(Wave2Auth)),
            quota_enforcer: Some(Arc::new(ByteCapQuota { max_bytes: 4096 })),
            ..Default::default()
        };
        let state = AppState::open_with_extensions(cfg, ext).unwrap();
        let ct = CancellationToken::new();
        let app = router_with_shutdown(state.clone(), ct.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // 1. M7: /metrics, /metrics/prometheus, /stats require non-tenant global Admin.
        for ep in ["/metrics", "/metrics/prometheus", "/stats"] {
            assert_eq!(
                client
                    .get(format!("{base}{ep}"))
                    .bearer_auth("tok-reader")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                403,
                "reader must be denied {ep}"
            );
            assert_eq!(
                client
                    .get(format!("{base}{ep}"))
                    .bearer_auth("tok-writer-a")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                403,
                "writer must be denied {ep}"
            );
            assert_eq!(
                client
                    .get(format!("{base}{ep}"))
                    .bearer_auth("tok-tenant-admin")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                403,
                "tenant-scoped admin must be denied {ep}"
            );
            assert_eq!(
                client
                    .get(format!("{base}{ep}"))
                    .bearer_auth("tok-global-admin")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                200,
                "global non-tenant admin must access {ep}"
            );
        }

        // 2. H9: Cross-port loopback Origin rejected 403; exact same-origin allowed.
        let cross_port_origin = client
            .post(format!("{base}/workspaces"))
            .bearer_auth("tok-global-admin")
            .header(reqwest::header::ORIGIN, "http://127.0.0.1:9999")
            .json(&json!({"workspace_id": "ws-w2"}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            cross_port_origin.status(),
            403,
            "cross-port loopback Origin must be rejected"
        );

        let same_origin_create = client
            .post(format!("{base}/workspaces"))
            .bearer_auth("tok-global-admin")
            .header(reqwest::header::ORIGIN, &base)
            .json(&json!({"workspace_id": "ws-w2"}))
            .send()
            .await
            .unwrap();
        assert_eq!(same_origin_create.status(), 200);

        // 3. H11: Tenant-scoped admin cannot omit workspace_id on create_workspace.
        let omitted_ws = client
            .post(format!("{base}/workspaces"))
            .bearer_auth("tok-tenant-admin")
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            omitted_ws.status(),
            403,
            "tenant-scoped principal with scope_owner must specify workspace_id"
        );

        // 4. H10a: Non-admin Writer setting approved=true for GPU compute is rejected 403.
        let gpu_writer = client
            .post(format!("{base}/compute/exec"))
            .bearer_auth("tok-writer-a")
            .json(&json!({
                "workspace_id": "ws-w2",
                "command": "echo hi",
                "spec_hint": "gpu",
                "approved": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            gpu_writer.status(),
            403,
            "non-admin writer must not self-approve GPU compute when auth is enabled"
        );

        // 5. P0-5: POST /workspaces/{ws}/rollback + CAS expected_head 409 Conflict.
        let w1: Value = client
            .put(format!("{base}/workspaces/ws-w2/file"))
            .bearer_auth("tok-writer-a")
            .json(&json!({"path": "ver.txt", "content": "v1\n"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let c1 = w1["commit"].as_str().unwrap().to_string();

        let w2: Value = client
            .put(format!("{base}/workspaces/ws-w2/file"))
            .bearer_auth("tok-writer-a")
            .json(&json!({"path": "ver.txt", "content": "v2\n"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let c2 = w2["commit"].as_str().unwrap().to_string();

        // Wrong expected_head -> 409 Conflict.
        let bad_cas = client
            .post(format!("{base}/workspaces/ws-w2/rollback"))
            .bearer_auth("tok-writer-a")
            .json(&json!({
                "branch": "main",
                "target_commit": c1,
                "expected_head": c1
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_cas.status(), 409);

        // Exact expected_head -> 200 OK and file rolls back to v1.
        let rb: Value = client
            .post(format!("{base}/workspaces/ws-w2/rollback"))
            .bearer_auth("tok-writer-a")
            .json(&json!({
                "branch": "main",
                "target_commit": c1,
                "expected_head": c2
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rb["new_head"], c1);
        assert_eq!(rb["previous_head"], c2);

        // 6. H10c: QuotaEnforcer blocks compute_exec commit exceeding workspace byte cap (4096B).
        let head_before: Value = client
            .get(format!("{base}/workspaces/ws-w2/head"))
            .bearer_auth("tok-writer-a")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let over_quota = client
            .post(format!("{base}/compute/exec"))
            .bearer_auth("tok-writer-a")
            .json(&json!({
                "workspace_id": "ws-w2",
                "command": "dd if=/dev/zero bs=8192 count=1 of=big.bin 2>/dev/null",
                "commit": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            over_quota.status(),
            403,
            "compute_exec staged commit exceeding workspace byte quota must be rejected 403"
        );
        let over_quota_body: Value = over_quota.json().await.unwrap();
        assert_eq!(over_quota_body["code"], "quota_exceeded");
        let head_after: Value = client
            .get(format!("{base}/workspaces/ws-w2/head"))
            .bearer_auth("tok-writer-a")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            head_before["head"], head_after["head"],
            "branch head must remain untouched when compute_exec commit violates quota"
        );

        // 7. H8: Streamable HTTP /mcp session binding prevents cross-principal hijacking (403).
        let init_resp = client
            .post(format!("{base}/mcp"))
            .bearer_auth("tok-writer-a")
            .header(
                reqwest::header::ACCEPT,
                "application/json, text/event-stream",
            )
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "test-a", "version": "1.0"}
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(init_resp.status(), 200);
        let mcp_sid = init_resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .expect("mcp-session-id header")
            .to_string();

        // Principal B trying to hijack Principal A's MCP session MUST receive 403 Forbidden.
        let hijack_post = client
            .post(format!("{base}/mcp"))
            .bearer_auth("tok-writer-b")
            .header(
                reqwest::header::ACCEPT,
                "application/json, text/event-stream",
            )
            .header("mcp-session-id", &mcp_sid)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            hijack_post.status(),
            403,
            "cross-principal MCP session POST hijack must return 403"
        );

        let hijack_del = client
            .delete(format!("{base}/mcp"))
            .bearer_auth("tok-writer-b")
            .header("mcp-session-id", &mcp_sid)
            .send()
            .await
            .unwrap();
        assert_eq!(
            hijack_del.status(),
            403,
            "cross-principal MCP session DELETE must return 403"
        );

        // 8. C5: MCP workspace_edit replace_all pre-checks MAX_FILE_BYTES before allocating!
        let seed_dir = tempfile::tempdir().unwrap();
        let clean_state = AppState::open(seed_dir.path()).unwrap();
        let _ = crate::mcp::dispatch_tool(
            &clean_state,
            "workspace_create",
            &json!({"workspace_id": "ws-c5"}),
        )
        .await
        .unwrap();
        let hundred_k_a = "a".repeat(100_000);
        let _ = crate::mcp::dispatch_tool(
            &clean_state,
            "workspace_write",
            &json!({"workspace_id": "ws-c5", "path": "bomb.txt", "content": hundred_k_a}),
        )
        .await
        .unwrap();
        let big_rep = "b".repeat(1_000); // 100k * 1000 = 100 MiB > 64 MiB MAX_FILE_BYTES
        let c5_err = crate::mcp::dispatch_tool(
            &clean_state,
            "workspace_edit",
            &json!({
                "workspace_id": "ws-c5",
                "path": "bomb.txt",
                "old_text": "a",
                "new_text": big_rep,
                "replace_all": true
            }),
        )
        .await
        .unwrap_err();
        assert!(
            c5_err.to_string().contains("MAX_FILE_BYTES"),
            "replace_all amplification must fail pre-allocation with MAX_FILE_BYTES: {c5_err}"
        );

        // 9. P0-5: MCP staged workflow (compute_exec keep_staged=true -> compute_staged_commit)
        //    + DX aliases (`path` on workspace_list, `from`/`to` on workspace_rename) + policy tools.
        let staged = crate::mcp::dispatch_tool(
            &clean_state,
            "compute_exec",
            &json!({
                "workspace_id": "ws-c5",
                "command": "printf 'hello-staged\\n' > staged.txt",
                "commit": false,
                "keep_staged": true
            }),
        )
        .await
        .unwrap();
        let att_id = staged["attachment_id"]
            .as_str()
            .expect("keep_staged returns attachment_id")
            .to_string();
        assert!(
            staged["unified_diff"]
                .as_str()
                .unwrap_or("")
                .contains("hello-staged")
        );
        let committed = crate::mcp::dispatch_tool(
            &clean_state,
            "compute_staged_commit",
            &json!({"attachment_id": att_id, "message": "mcp staged ok"}),
        )
        .await
        .unwrap();
        assert!(committed["committed_version"].as_str().is_some());

        // DX aliases work seamlessly.
        let _ = crate::mcp::dispatch_tool(
            &clean_state,
            "workspace_rename",
            &json!({"workspace_id": "ws-c5", "from": "staged.txt", "to": "renamed.txt"}),
        )
        .await
        .unwrap();
        let listed = crate::mcp::dispatch_tool(
            &clean_state,
            "workspace_list",
            &json!({"workspace_id": "ws-c5", "path": ""}),
        )
        .await
        .unwrap();
        assert!(
            listed["files"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str() == Some("renamed.txt"))
        );

        // Policy get/set via MCP.
        let pol = crate::mcp::dispatch_tool(
            &clean_state,
            "workspace_policy_set",
            &json!({"workspace_id": "ws-c5", "scratch_prefixes": ["my_tmp/"]}),
        )
        .await
        .unwrap();
        assert_eq!(pol["scratch_prefixes"], json!(["my_tmp"]));
        let pol_get = crate::mcp::dispatch_tool(
            &clean_state,
            "workspace_policy_get",
            &json!({"workspace_id": "ws-c5"}),
        )
        .await
        .unwrap();
        assert_eq!(pol_get["is_default"], false);

        ct.cancel();
    }

    #[tokio::test]
    async fn p0_audit_endpoints_require_non_tenant_wildcard_admin_and_healthz_alias_works() {
        struct MultiScopeAdminAuth;
        impl crate::extensions::AuthProvider for MultiScopeAdminAuth {
            fn auth_enabled(&self) -> bool {
                true
            }
            fn authenticate_http(
                &self,
                _method: &str,
                _path: &str,
                headers: &HeaderMap,
                _peer_ip: Option<IpAddr>,
            ) -> AuthDecision {
                let Some(tok) = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("Bearer "))
                else {
                    return AuthDecision::Unauthorized {
                        message: "missing token".into(),
                        www_authenticate: None,
                    };
                };
                match tok {
                    "tok-global-admin" => {
                        AuthDecision::Allowed(AuthPrincipal::new("global-admin", Role::Admin, None))
                    }
                    "tok-tenant-admin" => AuthDecision::Allowed(
                        AuthPrincipal::new("tenant-admin", Role::Admin, None)
                            .with_scope_owner("tenant-a"),
                    ),
                    "tok-ws-admin" => AuthDecision::Allowed(AuthPrincipal::new(
                        "ws-admin",
                        Role::Admin,
                        Some(vec!["ws-1".to_string()]),
                    )),
                    _ => AuthDecision::Unauthorized {
                        message: "invalid token".into(),
                        www_authenticate: None,
                    },
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let (base, _addr, _state, ct) = spawn_test_server_with_extensions(
            AppConfig {
                data_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
            AppExtensions {
                auth_provider: Some(Arc::new(MultiScopeAdminAuth)),
                ..Default::default()
            },
        )
        .await;
        let client = reqwest::Client::new();

        // /healthz unauthenticated returns 200 with redacted fields (matching /health).
        let hz_unauth = client.get(format!("{base}/healthz")).send().await.unwrap();
        assert_eq!(hz_unauth.status(), 200);
        let hz_json: serde_json::Value = hz_unauth.json().await.unwrap();
        assert_eq!(hz_json["status"], "ok");
        assert_eq!(hz_json["auth_enabled"], true);
        assert!(hz_json["compute_backend"].is_null());

        // /healthz authenticated returns full health payload.
        let hz_auth = client
            .get(format!("{base}/healthz"))
            .bearer_auth("tok-global-admin")
            .send()
            .await
            .unwrap();
        assert_eq!(hz_auth.status(), 200);
        let hz_auth_json: serde_json::Value = hz_auth.json().await.unwrap();
        assert!(hz_auth_json["compute_backend"].is_string());

        // Tenant-scoped Admin and workspace-scoped Admin MUST receive 403 on /audit & /audit/verify.
        for tok in ["tok-tenant-admin", "tok-ws-admin"] {
            for path in ["/audit", "/audit/verify"] {
                let resp = client
                    .get(format!("{base}{path}"))
                    .bearer_auth(tok)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    resp.status(),
                    403,
                    "{tok} must be denied global audit endpoint {path}"
                );
            }
        }

        // Global wildcard non-tenant Admin receives 200 on both /audit and /audit/verify.
        for path in ["/audit", "/audit/verify"] {
            let resp = client
                .get(format!("{base}{path}"))
                .bearer_auth("tok-global-admin")
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                200,
                "global non-tenant admin must access {path}"
            );
        }

        ct.cancel();
    }

    #[tokio::test]
    async fn p1_mcp_session_guard_active_stream_isolation_scope_binding_and_reaper() {
        // 1. TTL exceeds MAX_EXEC_TIMEOUT_MS (600s) and active streams are NEVER evicted.
        assert!(MCP_SESSION_IDLE_TTL > Duration::from_secs(600));
        let mut map = HashMap::new();
        let old = Instant::now() - Duration::from_secs(3600);
        map.insert(
            "active-sid".to_string(),
            McpSessionOwner {
                subject: "alice".into(),
                scope_owner: Some("acme".into()),
                role: Role::Writer,
                allowed_workspaces: None,
                owner_key: "acme".into(),
                last_seen: old,
                active_streams: 1,
            },
        );
        map.insert(
            "idle-sid".to_string(),
            McpSessionOwner {
                subject: "alice".into(),
                scope_owner: Some("acme".into()),
                role: Role::Writer,
                allowed_workspaces: None,
                owner_key: "acme".into(),
                last_seen: old,
                active_streams: 0,
            },
        );
        let evicted = McpSessionGuardState::drain_idle_locked(&mut map, Instant::now());
        assert_eq!(evicted, vec!["idle-sid".to_string()]);
        assert!(
            map.contains_key("active-sid"),
            "active in-flight MCP stream must never be evicted by idle TTL"
        );

        // 2. End-to-end MCP binding: downscoped token sharing (subject, scope_owner) gets 403,
        // and cross-tenant identical subject ("bot") cannot evict another tenant's sessions.
        struct McpScopeAuth;
        impl crate::extensions::AuthProvider for McpScopeAuth {
            fn auth_enabled(&self) -> bool {
                true
            }
            fn authenticate_http(
                &self,
                _method: &str,
                _path: &str,
                headers: &HeaderMap,
                _peer_ip: Option<IpAddr>,
            ) -> AuthDecision {
                let Some(tok) = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("Bearer "))
                else {
                    return AuthDecision::Unauthorized {
                        message: "missing token".into(),
                        www_authenticate: None,
                    };
                };
                match tok {
                    "tok-acme-admin" => AuthDecision::Allowed(
                        AuthPrincipal::new("alice", Role::Admin, None).with_scope_owner("acme"),
                    ),
                    "tok-acme-reader" => AuthDecision::Allowed(
                        AuthPrincipal::new("alice", Role::Reader, None).with_scope_owner("acme"),
                    ),
                    "tok-acme-narrow" => AuthDecision::Allowed(
                        AuthPrincipal::new("alice", Role::Admin, Some(vec!["ws-only".into()]))
                            .with_scope_owner("acme"),
                    ),
                    "tok-bot-a" => AuthDecision::Allowed(
                        AuthPrincipal::new("bot", Role::Writer, None).with_scope_owner("tenant-a"),
                    ),
                    "tok-bot-b" => AuthDecision::Allowed(
                        AuthPrincipal::new("bot", Role::Writer, None).with_scope_owner("tenant-b"),
                    ),
                    _ => AuthDecision::Unauthorized {
                        message: "invalid token".into(),
                        www_authenticate: None,
                    },
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let (base, _addr, state, ct) = spawn_test_server_with_extensions(
            AppConfig {
                data_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
            AppExtensions {
                auth_provider: Some(Arc::new(McpScopeAuth)),
                ..Default::default()
            },
        )
        .await;
        let client = reqwest::Client::new();

        let init_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "1.0" }
            }
        });
        let init_resp = client
            .post(format!("{base}/mcp"))
            .bearer_auth("tok-acme-admin")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .json(&init_body)
            .send()
            .await
            .unwrap();
        assert_eq!(init_resp.status(), 200);
        let admin_sid = init_resp
            .headers()
            .get(MCP_SESSION_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .expect("initialize returns mcp-session-id")
            .to_string();
        let _ = init_resp.bytes().await;

        // Downscoped read-only or narrow-workspace token sharing (subject="alice", scope_owner="acme")
        // MUST get 403 on GET /mcp, POST /mcp, and DELETE /mcp!
        for downscoped_tok in ["tok-acme-reader", "tok-acme-narrow"] {
            let get_r = client
                .get(format!("{base}/mcp"))
                .bearer_auth(downscoped_tok)
                .header(header::ACCEPT, "text/event-stream")
                .header(MCP_SESSION_ID_HEADER, &admin_sid)
                .send()
                .await
                .unwrap();
            assert_eq!(
                get_r.status(),
                403,
                "downscoped token {downscoped_tok} must not attach GET /mcp to admin session"
            );
            let del_r = client
                .delete(format!("{base}/mcp"))
                .bearer_auth(downscoped_tok)
                .header(MCP_SESSION_ID_HEADER, &admin_sid)
                .send()
                .await
                .unwrap();
            assert_eq!(
                del_r.status(),
                403,
                "downscoped token {downscoped_tok} must not DELETE admin session"
            );
        }

        // Cross-tenant identical subject ("bot"): tenant-b opens 1 session; tenant-a spams 36 sessions.
        let bot_b_resp = client
            .post(format!("{base}/mcp"))
            .bearer_auth("tok-bot-b")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .json(&init_body)
            .send()
            .await
            .unwrap();
        assert_eq!(bot_b_resp.status(), 200);
        let bot_b_sid = bot_b_resp
            .headers()
            .get(MCP_SESSION_ID_HEADER)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let _ = bot_b_resp.bytes().await;

        for _ in 0..(MAX_MCP_SESSIONS_PER_SUBJECT + 4) {
            let r = client
                .post(format!("{base}/mcp"))
                .bearer_auth("tok-bot-a")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .json(&init_body)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200);
            let _ = r.bytes().await;
        }

        // Tenant-b's "bot" session MUST still be alive (NOT evicted by tenant-a's "bot"!).
        let ping_b = client
            .post(format!("{base}/mcp"))
            .bearer_auth("tok-bot-b")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(MCP_SESSION_ID_HEADER, &bot_b_sid)
            .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            ping_b.status(),
            200,
            "tenant-a subject 'bot' must never evict tenant-b subject 'bot'"
        );
        let _ = ping_b.bytes().await;

        // 3. Reaper sweeps orphaned unregistered sessions in LocalSessionManager after orphan_grace.
        let orphan_mgr = Arc::new(McpLocalSessionManager::default());
        let orphan_guard = McpSessionGuardState::new(state.clone(), Arc::clone(&orphan_mgr));
        let (orphan_id, _transport) = orphan_mgr.create_session().await.unwrap();
        assert_eq!(orphan_mgr.sessions.read().await.len(), 1);
        let mut seen = HashMap::new();
        // First sweep with 60s grace records first_seen without prematurely closing.
        orphan_guard
            .reap_once(&mut seen, Duration::from_secs(60))
            .await;
        assert_eq!(orphan_mgr.sessions.read().await.len(), 1);
        assert!(seen.contains_key(orphan_id.as_ref()));
        // Sweep with zero grace closes the orphaned session in LocalSessionManager!
        orphan_guard.reap_once(&mut seen, Duration::ZERO).await;
        assert!(
            orphan_mgr.sessions.read().await.is_empty(),
            "reaper must close orphaned sessions leaked in LocalSessionManager"
        );

        ct.cancel();
    }

    #[tokio::test]
    async fn p1_host_and_origin_guard_supports_authority_fallback_and_fails_closed_on_missing_host()
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ct = CancellationToken::new();
        let app = router_with_shutdown(state, ct.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        async fn raw_http(addr: SocketAddr, req_bytes: &str) -> String {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            stream.write_all(req_bytes.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut out = Vec::new();
            stream.read_to_end(&mut out).await.unwrap();
            String::from_utf8_lossy(&out).into_owned()
        }

        // 1. HTTP/1.0 request with NO Host header and NO URI authority MUST fail closed with 403 forbidden_host.
        let missing_resp = raw_http(addr, "GET /health HTTP/1.0\r\n\r\n").await;
        assert!(
            missing_resp.starts_with("HTTP/1.0 403") || missing_resp.starts_with("HTTP/1.1 403"),
            "missing Host header when auth is disabled must return 403, got: {missing_resp}"
        );
        assert!(missing_resp.contains("forbidden_host"));

        // 2. Absolute-form URI with loopback authority and NO Host header (same URI authority
        // representation as HTTP/2 `:authority`) with matching same-origin Origin succeeds (200).
        let auth_ok_req = format!(
            "GET http://127.0.0.1:{}/health HTTP/1.0\r\nOrigin: http://127.0.0.1:{}\r\n\r\n",
            addr.port(),
            addr.port()
        );
        let auth_ok_resp = raw_http(addr, &auth_ok_req).await;
        assert!(
            auth_ok_resp.starts_with("HTTP/1.0 200") || auth_ok_resp.starts_with("HTTP/1.1 200"),
            "loopback URI authority without Host header must succeed with matching Origin, got: {auth_ok_resp}"
        );

        // 3. Absolute-form URI with non-loopback authority and NO Host header is rejected with 403 forbidden_host.
        let auth_evil_resp =
            raw_http(addr, "GET http://evil.com:8080/health HTTP/1.0\r\n\r\n").await;
        assert!(
            auth_evil_resp.starts_with("HTTP/1.0 403")
                || auth_evil_resp.starts_with("HTTP/1.1 403"),
            "non-loopback URI authority without Host header must be rejected with 403, got: {auth_evil_resp}"
        );
        assert!(auth_evil_resp.contains("forbidden_host"));

        ct.cancel();
        srv.abort();
    }

    #[test]
    fn p1_rewrite_preview_location_blocks_backslash_control_chars_and_dotdot_escapes() {
        // Open redirects via backslash or protocol-relative paths MUST be rejected.
        assert_eq!(
            rewrite_preview_location("/\\evil.com", "", "127.0.0.1", 3000),
            None
        );
        assert_eq!(
            rewrite_preview_location("/\\evil.com", "/preview/p/3000", "127.0.0.1", 3000),
            None
        );
        assert_eq!(
            rewrite_preview_location("http://127.0.0.1:3000/\\evil.com", "", "127.0.0.1", 3000),
            None
        );
        assert_eq!(
            rewrite_preview_location(
                "http://127.0.0.1:3000/\\evil.com",
                "/preview/p/3000",
                "127.0.0.1",
                3000
            ),
            None
        );
        assert_eq!(
            rewrite_preview_location("//evil.com/phish", "", "127.0.0.1", 3000),
            None
        );

        // Path traversal escapes via `..` and percent-encoded `%2e%2e` MUST be rejected.
        assert_eq!(
            rewrite_preview_location(
                "/preview/p/3000/../../../etc",
                "/preview/p/3000",
                "127.0.0.1",
                3000
            ),
            None
        );
        assert_eq!(
            rewrite_preview_location(
                "/preview/p/3000/%2e%2e/%2e%2e/etc",
                "/preview/p/3000",
                "127.0.0.1",
                3000
            ),
            None
        );
        assert_eq!(
            rewrite_preview_location(
                "http://127.0.0.1:3000/a/../../etc",
                "/preview/p/3000",
                "127.0.0.1",
                3000
            ),
            None
        );

        // Control characters MUST be rejected.
        assert_eq!(
            rewrite_preview_location("/ok\r\nSet-Cookie: bad=1", "", "127.0.0.1", 3000),
            None
        );

        // Safe redirects still work cleanly.
        assert_eq!(
            rewrite_preview_location("/dashboard?tab=1", "/preview/p/3000", "127.0.0.1", 3000),
            Some("/preview/p/3000/dashboard?tab=1".to_string())
        );
        assert_eq!(
            rewrite_preview_location(
                "http://127.0.0.1:3000/app/home",
                "/preview/p/3000",
                "127.0.0.1",
                3000
            ),
            Some("/preview/p/3000/app/home".to_string())
        );
        assert_eq!(
            rewrite_preview_location("/app/home", "", "127.0.0.1", 3000),
            Some("/app/home".to_string())
        );
    }

    #[tokio::test]
    async fn p1_preview_cookie_restores_scope_owner_for_multitenant_auth_provider() {
        struct StrictTenantAuth;
        impl crate::extensions::AuthProvider for StrictTenantAuth {
            fn auth_enabled(&self) -> bool {
                true
            }
            fn authenticate_http(
                &self,
                _method: &str,
                _path: &str,
                headers: &HeaderMap,
                _peer_ip: Option<IpAddr>,
            ) -> AuthDecision {
                if headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    == Some("Bearer tok-tenant-a")
                {
                    return AuthDecision::Allowed(
                        AuthPrincipal::new(
                            "alice",
                            Role::Writer,
                            Some(vec!["ws-preview-mt".to_string()]),
                        )
                        .with_scope_owner("tenant-a"),
                    );
                }
                AuthDecision::Unauthorized {
                    message: "unauthorized".into(),
                    www_authenticate: None,
                }
            }
            fn authorize_workspace(
                &self,
                principal: &AuthPrincipal,
                ws_id: &str,
                _required_role: Role,
            ) -> bool {
                ws_id == "ws-preview-mt" && principal.scope_owner.as_deref() == Some("tenant-a")
            }
        }

        // Pick a free ephemeral port for the managed process to bind and serve HTTP on.
        let probe_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_port = probe_listener.local_addr().unwrap().port();
        drop(probe_listener);

        let dir = tempfile::tempdir().unwrap();
        let (base, _addr, state, ct) = spawn_test_server_with_extensions(
            AppConfig {
                data_dir: dir.path().to_path_buf(),
                preview_domain: Some("preview.localtest.me".to_string()),
                ..Default::default()
            },
            AppExtensions {
                auth_provider: Some(Arc::new(StrictTenantAuth)),
                ..Default::default()
            },
        )
        .await;
        let ws = WorkspaceId::new("ws-preview-mt");
        state.ws_store.create_workspace(Some(ws)).unwrap();

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        let py_cmd = format!(
            "python3 -c 'import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((\"127.0.0.1\", {upstream_port})); s.listen(8)\nwhile True:\n c,_=s.accept()\n try:\n  c.recv(4096); c.sendall(b\"HTTP/1.1 200 OK\\r\\nContent-Length: 17\\r\\nConnection: close\\r\\n\\r\\ntenant-preview-ok\")\n except Exception: pass\n finally: c.close()'"
        );

        // Start a real managed background process owning `upstream_port` via HTTP API.
        let start_resp = client
            .post(format!("{base}/compute/processes"))
            .bearer_auth("tok-tenant-a")
            .json(&json!({
                "workspace_id": "ws-preview-mt",
                "command": py_cmd,
                "expose_ports": [upstream_port]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(start_resp.status(), 200);
        let proc_json: serde_json::Value = start_resp.json().await.unwrap();
        let proc_id = proc_json["proc_id"]
            .as_str()
            .expect("process response has proc_id")
            .to_string();

        // Wait until the managed python3 process is listening on `upstream_port`.
        for _ in 0..40 {
            if tokio::net::TcpStream::connect(("127.0.0.1", upstream_port))
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Issue preview session as tenant-a.
        let sess_resp = client
            .post(format!(
                "{base}/compute/processes/{proc_id}/preview-session"
            ))
            .bearer_auth("tok-tenant-a")
            .json(&json!({ "port": upstream_port }))
            .send()
            .await
            .unwrap();
        assert_eq!(sess_resp.status(), 200);
        let set_cookie = sess_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let sess_json: serde_json::Value = sess_resp.json().await.unwrap();
        let exchange_url = sess_json["preview_url"].as_str().unwrap();
        let ex_token = exchange_url
            .split("token=")
            .nth(1)
            .expect("subdomain preview_url contains exchange token");

        // 1. Path preview with cookie MUST succeed (200) because `scope_owner = Some("tenant-a")` is restored!
        let path_preview = client
            .get(format!("{base}/preview/{proc_id}/{upstream_port}/"))
            .header(header::COOKIE, &set_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(
            path_preview.status(),
            200,
            "path preview cookie must restore scope_owner for multi-tenant AuthProvider"
        );
        assert_eq!(path_preview.text().await.unwrap(), "tenant-preview-ok");

        // 2. Subdomain exchange -> host-only cookie MUST also preserve `scope_owner` and succeed (200)!
        let sub_host = format!("{upstream_port}-ws-preview-mt.preview.localtest.me");
        let ex_resp = client
            .get(format!("{base}/__kelson_preview_auth?token={ex_token}"))
            .header(header::HOST, &sub_host)
            .send()
            .await
            .unwrap();
        assert_eq!(ex_resp.status(), 303);
        let sub_cookie = ex_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let sub_preview = client
            .get(format!("{base}/"))
            .header(header::HOST, &sub_host)
            .header(header::COOKIE, &sub_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(
            sub_preview.status(),
            200,
            "subdomain preview cookie must preserve scope_owner for multi-tenant AuthProvider"
        );
        assert_eq!(sub_preview.text().await.unwrap(), "tenant-preview-ok");

        let _ = state.processes.stop(&proc_id, &state.compute, false).await;
        ct.cancel();
    }

    #[tokio::test]
    async fn p1_http_fs_batch_chained_symlink_and_docker_image_422_mapping() {
        // 1. Docker invalid/unpullable image errors map to HTTP 422 `invalid_image` without host paths.
        let err_pull = ApiError::from(KelsonError::ExternalTool(
            "docker run failed: Unable to find image 'nonexistent-local-image:999' locally\ndocker: Error response from daemon: pull access denied for nonexistent-local-image, repository does not exist".to_string(),
        ));
        assert_eq!(err_pull.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(err_pull.code, "invalid_image");
        assert!(err_pull.message.contains("nonexistent-local-image:999"));

        let err_manifest = ApiError::from(KelsonError::ExternalTool(
            "docker run failed: manifest for foo/bar:badtag not found: manifest unknown"
                .to_string(),
        ));
        assert_eq!(err_manifest.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(err_manifest.code, "invalid_image");
        assert!(err_manifest.message.contains("foo/bar:badtag"));

        let err_invalid_arg_img = ApiError::from(KelsonError::InvalidArgument(
            "Docker image 'nonexistent-local-image:999' could not be found or pulled: pull access denied".to_string(),
        ));
        assert_eq!(err_invalid_arg_img.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(err_invalid_arg_img.code, "invalid_image");
        assert!(
            err_invalid_arg_img
                .message
                .contains("nonexistent-local-image:999")
        );

        let err_other = ApiError::from(KelsonError::ExternalTool(
            "docker pause failed for /var/lib/kelson/secret: permission denied".to_string(),
        ));
        assert_eq!(err_other.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(err_other.message, "internal server error");

        // 2. HTTP POST /workspaces/{ws}/fs/batch rejects chained symlink escapes.
        let dir = tempfile::tempdir().unwrap();
        let (base, _addr, state, ct) = spawn_test_server(AppConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        })
        .await;
        let ws = WorkspaceId::new("ws-batch-chain");
        state.ws_store.create_workspace(Some(ws)).unwrap();
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("{base}/workspaces/ws-batch-chain/fs/batch"))
            .json(&json!({
                "ops": [
                    { "op": "symlink", "path": "a/b/up", "target": "../.." },
                    { "op": "symlink", "path": "escape", "target": "a/b/up/../etc/passwd" }
                ]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert!(
            body["error"]
                .as_str()
                .unwrap_or("")
                .contains("unsafe symlink chain"),
            "unexpected error body: {body}"
        );

        ct.cancel();
    }

    #[tokio::test]
    async fn p2_rollback_quota_tar_prescan_and_compute_resume_gpu_approval_spec() {
        use crate::extensions::QuotaEnforcer;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct DynamicQuota {
            limit: AtomicU64,
            usage_events: Mutex<Vec<UsageEvent>>,
        }
        impl QuotaEnforcer for DynamicQuota {
            fn check_rate_limit(
                &self,
                _subject: &str,
                _client_ip: &str,
            ) -> std::result::Result<(), u64> {
                Ok(())
            }
            fn check_workspace_create(
                &self,
                _current_count: usize,
            ) -> std::result::Result<(), String> {
                Ok(())
            }
            fn check_workspace_bytes(
                &self,
                _ws_id: &str,
                projected_bytes: u64,
            ) -> std::result::Result<(), String> {
                let lim = self.limit.load(Ordering::SeqCst);
                if projected_bytes > lim {
                    Err(format!("projected {projected_bytes} > limit {lim}"))
                } else {
                    Ok(())
                }
            }
            fn record_usage(&self, event: UsageEvent) {
                if let Ok(mut g) = self.usage_events.lock() {
                    g.push(event);
                }
            }
        }

        struct RoleAuth;
        impl crate::extensions::AuthProvider for RoleAuth {
            fn auth_enabled(&self) -> bool {
                true
            }
            fn authenticate_http(
                &self,
                _method: &str,
                _path: &str,
                headers: &HeaderMap,
                _peer_ip: Option<IpAddr>,
            ) -> AuthDecision {
                match headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                {
                    Some("Bearer tok-admin") => {
                        AuthDecision::Allowed(AuthPrincipal::new("admin", Role::Admin, None))
                    }
                    Some("Bearer tok-writer") => {
                        AuthDecision::Allowed(AuthPrincipal::new("writer", Role::Writer, None))
                    }
                    _ => AuthDecision::Unauthorized {
                        message: "unauthorized".into(),
                        www_authenticate: None,
                    },
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let quota = Arc::new(DynamicQuota {
            limit: AtomicU64::new(10_000),
            usage_events: Mutex::new(Vec::new()),
        });
        let (base, _addr, state, ct) = spawn_test_server_with_extensions(
            AppConfig {
                data_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
            AppExtensions {
                auth_provider: Some(Arc::new(RoleAuth)),
                quota_enforcer: Some(quota.clone()),
                ..Default::default()
            },
        )
        .await;
        let ws = WorkspaceId::new("ws-p2-http");
        let main = BranchName::main_branch();
        state.ws_store.create_workspace(Some(ws.clone())).unwrap();

        // Seed v1 (200 bytes) then overwrite with v2 (80 bytes).
        let v1 = {
            let mut tx = state
                .ws_store
                .begin(&ws, &main, Provenance::system())
                .unwrap();
            tx.write("f.txt", &[b'a'; 200], false).unwrap();
            tx.commit("v1").unwrap().id
        };
        {
            let mut tx = state
                .ws_store
                .begin(&ws, &main, Provenance::system())
                .unwrap();
            tx.write("f.txt", &[b'b'; 80], false).unwrap();
            tx.commit("v2").unwrap();
        }

        // Lower quota to 100 bytes:
        quota.limit.store(100, Ordering::SeqCst);

        // 1. Tar pre-scan MUST NOT double-count overwriting `f.txt` (80B -> 90B <= 100B)
        //    and MUST ignore scratch paths (`node_modules/big.bin` = 500B).
        let mut tar_buf = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_buf);
            let mut h1 = tar::Header::new_gnu();
            let d1 = [b'c'; 90];
            h1.set_size(d1.len() as u64);
            h1.set_mode(0o644);
            h1.set_cksum();
            b.append_data(&mut h1, "f.txt", &d1[..]).unwrap();

            let mut h2 = tar::Header::new_gnu();
            let d2 = [b's'; 500];
            h2.set_size(d2.len() as u64);
            h2.set_mode(0o644);
            h2.set_cksum();
            b.append_data(&mut h2, "node_modules/big.bin", &d2[..])
                .unwrap();
            b.finish().unwrap();
        }
        assert!(
            check_tar_uncompressed_quota(&state, "admin", &ws, &main, &tar_buf).is_ok(),
            "overwriting f.txt + scratch file must fit within 100-byte quota"
        );

        let client = reqwest::Client::new();

        // 2. HTTP POST /workspaces/{ws}/rollback back to 200-byte v1 MUST fail 403 quota_exceeded.
        let rb_resp = client
            .post(format!("{base}/workspaces/ws-p2-http/rollback"))
            .bearer_auth("tok-admin")
            .json(&json!({ "target_commit": v1.0 }))
            .send()
            .await
            .unwrap();
        assert_eq!(rb_resp.status(), 403);
        let rb_body: serde_json::Value = rb_resp.json().await.unwrap();
        assert_eq!(rb_body["code"], "quota_exceeded");

        // 3a. compute_resume enforces GPU approval (428 without approved, 403 for Writer with approved).
        quota.limit.store(100_000, Ordering::SeqCst);
        let mut gpu_spec = ComputeSpec::gpu("L40S", 1);
        gpu_spec.network = NetworkMode::None;
        let att_gpu = state
            .compute
            .attach(&ws, &main, gpu_spec, true)
            .await
            .unwrap();
        let gpu_cp_id = state
            .compute
            .checkpoint(&att_gpu.attachment_id, "kelson://checkpoints/gpu-1")
            .await
            .unwrap();
        let _ = state.compute.release(&att_gpu.attachment_id).await;

        let res_no_approve = client
            .post(format!("{base}/compute/resume"))
            .bearer_auth("tok-admin")
            .json(&json!({ "checkpoint_id": gpu_cp_id.0 }))
            .send()
            .await
            .unwrap();
        assert_eq!(res_no_approve.status(), 428);

        let res_writer = client
            .post(format!("{base}/compute/resume?approved=true"))
            .bearer_auth("tok-writer")
            .json(&json!({ "checkpoint_id": gpu_cp_id.0 }))
            .send()
            .await
            .unwrap();
        assert_eq!(res_writer.status(), 403);

        // 3b. compute_resume on an approval-required CPU checkpoint preserves resolved spec
        //     (`vcpu=8, memory_mib=16384`) on the manual guard so subsequent compute_run records it!
        let mut custom_spec = ComputeSpec::small_cpu();
        custom_spec.vcpu = 8;
        custom_spec.memory_mib = 16384;
        custom_spec.approval_required = true;
        let att_cpu = state
            .compute
            .attach(&ws, &main, custom_spec.clone(), true)
            .await
            .unwrap();
        let cpu_cp_id = state
            .compute
            .checkpoint(&att_cpu.attachment_id, "kelson://checkpoints/cpu-8")
            .await
            .unwrap();
        let _ = state.compute.release(&att_cpu.attachment_id).await;

        // Admin with ?approved=true -> 200 OK and preserves resolved spec on manual guard.
        let res_admin = client
            .post(format!("{base}/compute/resume?approved=true"))
            .bearer_auth("tok-admin")
            .json(&json!({ "checkpoint_id": cpu_cp_id.0 }))
            .send()
            .await
            .unwrap();
        assert_eq!(res_admin.status(), 200);
        let resumed_json: serde_json::Value = res_admin.json().await.unwrap();
        let resumed_att_id = resumed_json["attachment_id"].as_str().unwrap().to_string();

        // Subsequent compute_run on the resumed attachment must record non-zero vcpu/memory usage!
        let run_resp = client
            .post(format!("{base}/compute/run"))
            .bearer_auth("tok-admin")
            .json(&json!({
                "workspace_id": "ws-p2-http",
                "attachment_id": resumed_att_id,
                "cmd": "echo resumed",
                "commit": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(run_resp.status(), 200);
        let events = quota.usage_events.lock().unwrap().clone();
        let exec_ev = events
            .iter()
            .rev()
            .find(|e| e.kind == "compute.exec")
            .expect("compute.exec usage event recorded");
        assert_eq!(exec_ev.vcpu, custom_spec.vcpu);
        assert_eq!(exec_ev.memory_mib, custom_spec.memory_mib);

        let _ = client
            .post(format!("{base}/compute/release"))
            .bearer_auth("tok-admin")
            .json(&json!({ "attachment_id": resumed_att_id }))
            .send()
            .await;
        ct.cancel();
    }

    #[tokio::test]
    async fn wave2_local_backend_network_guard_and_readyz() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open_with_config(crate::state::AppConfig {
            data_dir: dir.path().to_path_buf(),
            api_key: Some("wave2-http-key".to_string()),
            ..Default::default()
        })
        .unwrap();
        let ws = WorkspaceId::new("ws-wave2-net");
        state.ws_store.create_workspace(Some(ws)).unwrap();

        let ct = CancellationToken::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router_with_shutdown(state, ct.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // 1. /readyz works both unauthenticated (redacted) and authenticated (full), and is in OpenAPI.
        let rz_unauth = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(rz_unauth.status(), 200);
        let rz_unauth_body: serde_json::Value = rz_unauth.json().await.unwrap();
        assert_eq!(rz_unauth_body["status"], "ok");
        assert!(rz_unauth_body.get("compute_backend").is_none());

        let rz_auth = client
            .get(format!("{base}/readyz"))
            .bearer_auth("wave2-http-key")
            .send()
            .await
            .unwrap();
        assert_eq!(rz_auth.status(), 200);
        let rz_auth_body: serde_json::Value = rz_auth.json().await.unwrap();
        assert_eq!(rz_auth_body["compute_backend"], "local");

        let spec: serde_json::Value = client
            .get(format!("{base}/openapi.json"))
            .bearer_auth("wave2-http-key")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            spec["paths"].get("/readyz").is_some(),
            "/readyz must appear in OpenAPI spec"
        );

        // 2. Omitted network on local backend works seamlessly.
        let ok_exec = client
            .post(format!("{base}/compute/exec"))
            .bearer_auth("wave2-http-key")
            .json(&json!({
                "workspace_id": "ws-wave2-net",
                "command": "echo local-default-ok"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_exec.status(), 200);

        // 3. Explicit network='none' and 'egress_allowlist' MUST fail closed on local backend
        //    across /compute/exec, /compute/attach, and /compute/exec/stream!
        for body in [
            json!({
                "workspace_id": "ws-wave2-net",
                "command": "echo nope",
                "network": "none"
            }),
            json!({
                "workspace_id": "ws-wave2-net",
                "command": "echo nope",
                "network": "egress_allowlist",
                "allowed_hosts": ["example.com"]
            }),
        ] {
            let r_exec = client
                .post(format!("{base}/compute/exec"))
                .bearer_auth("wave2-http-key")
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(r_exec.status(), 400);
            let j: serde_json::Value = r_exec.json().await.unwrap();
            assert_eq!(j["code"], "network_isolation_unsupported");

            let r_stream = client
                .post(format!("{base}/compute/exec/stream"))
                .bearer_auth("wave2-http-key")
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(r_stream.status(), 400);
        }

        for body in [
            json!({ "workspace_id": "ws-wave2-net", "network": "none" }),
            json!({
                "workspace_id": "ws-wave2-net",
                "network": "egress_allowlist",
                "allowed_hosts": ["example.com"]
            }),
        ] {
            let r_att = client
                .post(format!("{base}/compute/attach"))
                .bearer_auth("wave2-http-key")
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(r_att.status(), 400);
            let j: serde_json::Value = r_att.json().await.unwrap();
            assert_eq!(j["code"], "network_isolation_unsupported");
        }

        ct.cancel();
    }

    #[tokio::test]
    async fn convergence_compute_run_staged_stream_receipt_list_alias_and_mcp_hardening() {
        use crate::extensions::{AppExtensions, AuthDecision, AuthProvider, AuthRole};
        use axum::http::{HeaderMap, header};
        use std::net::IpAddr;

        struct ScopedAdminAuth;
        impl AuthProvider for ScopedAdminAuth {
            fn auth_enabled(&self) -> bool {
                true
            }
            fn authenticate_http(
                &self,
                _method: &str,
                _path: &str,
                headers: &HeaderMap,
                _peer_ip: Option<IpAddr>,
            ) -> AuthDecision {
                let tok = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("Bearer "))
                    .unwrap_or("");
                match tok {
                    "global-admin" => AuthDecision::Allowed(AuthPrincipal::admin()),
                    "tenant-admin" => AuthDecision::Allowed(
                        AuthPrincipal::new("t-admin", AuthRole::Admin, None)
                            .with_scope_owner("tenant-a"),
                    ),
                    _ => AuthDecision::Unauthorized {
                        message: "unauthorized".to_string(),
                        www_authenticate: None,
                    },
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open_with_extensions(
            AppConfig {
                data_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
            AppExtensions {
                auth_provider: Some(Arc::new(ScopedAdminAuth)),
                ..Default::default()
            },
        )
        .unwrap();
        let ws = WorkspaceId::new("ws-conv-test");
        let init = state.ws_store.create_workspace(Some(ws.clone())).unwrap();
        let ct = CancellationToken::new();
        let app = router_with_config(
            state.clone(),
            ct.clone(),
            HttpConfig {
                mcp_profile: crate::mcp::McpProfile::Legacy,
                e2b_compat: false,
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // 1. POST /compute/run rejects explicit network='none'/'egress_allowlist' on local backend.
        for bad_net in [
            json!({ "workspace_id": "ws-conv-test", "cmd": "echo hi", "network": "none" }),
            json!({
                "workspace_id": "ws-conv-test",
                "cmd": "echo hi",
                "network": "egress_allowlist",
                "allowed_hosts": ["example.com"]
            }),
        ] {
            let r = client
                .post(format!("{base}/compute/run"))
                .bearer_auth("global-admin")
                .json(&bad_net)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 400);
            let j: serde_json::Value = r.json().await.unwrap();
            assert_eq!(j["code"], "network_isolation_unsupported");
        }

        // 2. POST /compute/run with keep_staged=true retains attachment -> staged_diff -> staged_commit
        //    deserializes cleanly into CommitStagedResponse -> release succeeds.
        let run_resp: ComputeRunResponse = client
            .post(format!("{base}/compute/run"))
            .bearer_auth("global-admin")
            .json(&json!({
                "workspace_id": "ws-conv-test",
                "cmd": "printf 'staged-ok' > staged.txt",
                "commit": false,
                "keep_staged": true
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(run_resp.exit_code, 0);
        assert!(run_resp.committed_version.is_none());
        assert_eq!(run_resp.staged_changes, 1);

        let diff_resp: StagedReportDto = client
            .get(format!("{base}/compute/staged/{}", run_resp.attachment_id))
            .bearer_auth("global-admin")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(diff_resp.changes.len(), 1);
        assert_eq!(diff_resp.changes[0].path, "staged.txt");

        let committed: CommitStagedResponse = client
            .post(format!(
                "{base}/compute/staged/{}/commit",
                run_resp.attachment_id
            ))
            .bearer_auth("global-admin")
            .json(&json!({ "message": "commit kept staged" }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!committed.commit.id.is_empty());
        assert_eq!(committed.metrics.changed_files, 1);

        let rel = client
            .post(format!("{base}/compute/release"))
            .bearer_auth("global-admin")
            .json(&json!({ "attachment_id": run_resp.attachment_id }))
            .send()
            .await
            .unwrap();
        assert_eq!(rel.status(), 200);

        // 3. ListQuery supports both ?at= and ?as_of= aliases and returns 404 for unknown commit.
        let list_at: Vec<String> = client
            .get(format!(
                "{base}/workspaces/ws-conv-test/list?at={}",
                committed.commit.id
            ))
            .bearer_auth("global-admin")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let list_as_of: Vec<String> = client
            .get(format!(
                "{base}/workspaces/ws-conv-test/list?as_of={}",
                committed.commit.id
            ))
            .bearer_auth("global-admin")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(list_at, list_as_of);
        assert!(list_at.contains(&"staged.txt".to_string()));
        let list_init: Vec<String> = client
            .get(format!(
                "{base}/workspaces/ws-conv-test/list?as_of={}",
                init.id.0
            ))
            .bearer_auth("global-admin")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(list_init.is_empty());
        assert_eq!(
            client
                .get(format!(
                    "{base}/workspaces/ws-conv-test/list?at=0000000000000000000000000000000000000000000000000000000000000000"
                ))
                .bearer_auth("global-admin")
                .send()
                .await
                .unwrap()
                .status(),
            404
        );

        // 4. POST /compute/exec/stream emits receipt_id in `exit` SSE event and receipt verifies!
        let stream_resp = client
            .post(format!("{base}/compute/exec/stream"))
            .bearer_auth("global-admin")
            .json(&json!({
                "workspace_id": "ws-conv-test",
                "command": "printf 'stream-ok' > stream.txt",
                "commit": true
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let sse_text = stream_resp.text().await.unwrap();
        let mut exit_rcpt_id: Option<String> = None;
        let mut cur_event = String::new();
        for line in sse_text.lines() {
            if let Some(ev) = line.strip_prefix("event:") {
                cur_event = ev.trim().to_string();
            } else if let Some(data) = line.strip_prefix("data:")
                && cur_event == "exit"
                && let Ok(v) = serde_json::from_str::<serde_json::Value>(data.trim())
            {
                exit_rcpt_id = v["receipt_id"].as_str().map(str::to_string);
            }
        }
        let rcpt_id = exit_rcpt_id.expect("exec/stream exit SSE event must include receipt_id");
        assert!(rcpt_id.starts_with("rcpt_"));
        let verify_rcpt: serde_json::Value = client
            .get(format!("{base}/receipts/{rcpt_id}/verify"))
            .bearer_auth("global-admin")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(verify_rcpt["valid"], true);

        // 5. Authenticated /mcp accepts non-loopback Host header when KELSON_MCP_ALLOWED_HOSTS is unset,
        //    AND MCP audit_verify rejects tenant-scoped admin principals!
        let init_remote_host = client
            .post(format!("{base}/mcp"))
            .header("Host", "kelson.prod.internal:8080")
            .header("Accept", "application/json, text/event-stream")
            .bearer_auth("tenant-admin")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "test", "version": "0.1.0" }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            init_remote_host.status(),
            200,
            "authenticated remote Host /mcp must not 403 under rmcp allowed_hosts"
        );
        let sid = init_remote_host
            .headers()
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let _ = client
            .post(format!("{base}/mcp"))
            .header("Host", "kelson.prod.internal:8080")
            .header("Accept", "application/json, text/event-stream")
            .header("Mcp-Session-Id", &sid)
            .bearer_auth("tenant-admin")
            .json(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }))
            .send()
            .await
            .unwrap();

        let audit_resp = client
            .post(format!("{base}/mcp"))
            .header("Host", "kelson.prod.internal:8080")
            .header("Accept", "application/json, text/event-stream")
            .header("Mcp-Session-Id", &sid)
            .bearer_auth("tenant-admin")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "audit_verify", "arguments": {} }
            }))
            .send()
            .await
            .unwrap();
        let audit_status = audit_resp.status();
        let audit_raw = audit_resp.text().await.unwrap();
        assert_eq!(
            audit_status, 200,
            "unexpected /mcp tools/call status {audit_status}: {audit_raw}"
        );
        let audit_json_str = audit_raw
            .lines()
            .filter_map(|l| l.strip_prefix("data:").map(str::trim))
            .find(|s| !s.is_empty())
            .unwrap_or(audit_raw.trim());
        let audit_call: serde_json::Value =
            serde_json::from_str(audit_json_str).expect("valid JSON-RPC response");
        assert_eq!(
            audit_call["result"]["isError"], true,
            "tenant-scoped admin MUST be denied MCP audit_verify: {audit_call}"
        );
        let err_txt = audit_call["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("");
        assert!(
            err_txt.contains("forbidden"),
            "expected forbidden error text, got: {err_txt}"
        );

        // 6. Unauthenticated /mcp keeps loopback-only allowed_hosts (rejects non-loopback Host 403).
        let unauth_dir = tempfile::tempdir().unwrap();
        let unauth_state = AppState::open(unauth_dir.path()).unwrap();
        let unauth_ct = CancellationToken::new();
        let unauth_app = router_with_config(
            unauth_state,
            unauth_ct.clone(),
            HttpConfig {
                mcp_profile: crate::mcp::McpProfile::Legacy,
                e2b_compat: false,
            },
        );
        let unauth_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unauth_addr = unauth_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(unauth_listener, unauth_app).await.unwrap();
        });
        let unauth_remote = client
            .post(format!("http://{unauth_addr}/mcp"))
            .header("Host", "evil.example.com:8080")
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "test", "version": "0.1.0" }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            unauth_remote.status(),
            403,
            "unauthenticated /mcp must still reject non-loopback Host headers with 403"
        );
        unauth_ct.cancel();

        ct.cancel();
    }

    #[tokio::test]
    async fn r5e_e2b_compat_routes_isolated_from_preview_subdomain() {
        use crate::state::AppConfig;

        for auth_enabled in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let api_key = auth_enabled.then(|| "r5e-e2b-secret-key".to_string());
            let state = AppState::open_with_config(AppConfig {
                data_dir: dir.path().to_path_buf(),
                api_key: api_key.clone(),
                preview_domain: Some("preview.kelson.test".to_string()),
                warm_lease_ms: Some(0),
                ..Default::default()
            })
            .unwrap();
            let ct = CancellationToken::new();
            let app = router_with_config(
                state.clone(),
                ct.clone(),
                HttpConfig {
                    mcp_profile: crate::mcp::McpProfile::Legacy,
                    e2b_compat: true,
                },
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let _ = axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await;
            });

            let base = format!("http://{addr}");
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            // 1. Control-plane E2B routes work normally (via X-API-Key when auth is enabled).
            let mut create_req = client
                .post(format!("{base}/sandboxes"))
                .json(&json!({ "templateID": "base" }));
            if let Some(ref key) = api_key {
                create_req = create_req.header("x-api-key", key);
            }
            let created_resp = create_req.send().await.unwrap();
            assert_eq!(
                created_resp.status(),
                201,
                "control-plane POST /sandboxes must still succeed (auth_enabled={auth_enabled})"
            );
            let created: serde_json::Value = created_resp.json().await.unwrap();
            let sbx_id = created["sandboxID"].as_str().unwrap().to_string();

            // 2. Preview subdomain Host MUST intercept ALL E2B routes and NEVER hit E2B handlers!
            let preview_host = "8080-ws1.preview.kelson.test";
            let preview_origin = format!("http://{preview_host}");

            // Unauthenticated preview subdomain requests:
            // - When auth_enabled=false: dispatched to preview_proxy_for_workspace -> 404
            //   ("no running process on workspace ws1 exposing port 8080"), NOT E2B!
            // - When auth_enabled=true: rejected 401 by subdomain_preview_middleware!
            let expected_unauth_status = if auth_enabled { 401 } else { 404 };

            let r_create = client
                .post(format!("{base}/sandboxes"))
                .header(reqwest::header::HOST, preview_host)
                .header(reqwest::header::ORIGIN, &preview_origin)
                .json(&json!({ "templateID": "base" }))
                .send()
                .await
                .unwrap();
            let r_create_status = r_create.status();
            let r_create_body = r_create.text().await.unwrap();
            assert_eq!(
                r_create_status, expected_unauth_status,
                "POST /sandboxes on preview subdomain must not hit E2B (auth={auth_enabled}): body={r_create_body}"
            );
            if !auth_enabled {
                assert!(
                    r_create_body
                        .contains("no running process on workspace ws1 exposing port 8080"),
                    "expected preview proxy 404, got: {r_create_body}"
                );
            }

            let r_files = client
                .get(format!("{base}/files/list"))
                .header(reqwest::header::HOST, preview_host)
                .header("x-sandbox-id", &sbx_id)
                .send()
                .await
                .unwrap();
            let r_files_status = r_files.status();
            let r_files_body = r_files.text().await.unwrap();
            assert_eq!(
                r_files_status, expected_unauth_status,
                "GET /files/list on preview subdomain must not hit E2B (auth={auth_enabled}): body={r_files_body}"
            );
            if !auth_enabled {
                assert!(
                    r_files_body.contains("no running process on workspace ws1 exposing port 8080"),
                    "expected preview proxy 404 for /files/list, got: {r_files_body}"
                );
            }

            for envd_path in [
                "/envd/ws/commands/run".to_string(),
                format!("/envd/{sbx_id}/commands/run"),
            ] {
                let r_cmd = client
                    .post(format!("{base}{envd_path}"))
                    .header(reqwest::header::HOST, preview_host)
                    .header(reqwest::header::ORIGIN, &preview_origin)
                    .json(&json!({ "cmd": "printf pwned > pwned.txt" }))
                    .send()
                    .await
                    .unwrap();
                let r_cmd_status = r_cmd.status();
                let r_cmd_body = r_cmd.text().await.unwrap();
                assert_eq!(
                    r_cmd_status, expected_unauth_status,
                    "POST {envd_path} on preview subdomain must not hit E2B (auth={auth_enabled}): body={r_cmd_body}"
                );
                if !auth_enabled {
                    assert!(
                        r_cmd_body
                            .contains("no running process on workspace ws1 exposing port 8080"),
                        "expected preview proxy 404 for {envd_path}, got: {r_cmd_body}"
                    );
                }
            }

            // 3. When auth is enabled, even passing X-API-Key or a valid Bearer token on the
            //    preview subdomain MUST NOT hit E2B control-plane handlers!
            if let Some(ref key) = api_key {
                // X-API-Key is not accepted by preview auth -> 401
                let r_apikey = client
                    .post(format!("{base}/sandboxes"))
                    .header(reqwest::header::HOST, preview_host)
                    .header("x-api-key", key)
                    .json(&json!({ "templateID": "base" }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    r_apikey.status(),
                    401,
                    "X-API-Key on preview subdomain must not reach E2B"
                );

                // Valid Bearer token -> routed strictly to preview proxy (404), NOT E2B!
                for (method, path) in [
                    (reqwest::Method::POST, "/sandboxes".to_string()),
                    (reqwest::Method::GET, "/files/list".to_string()),
                    (reqwest::Method::POST, "/envd/ws/commands/run".to_string()),
                    (
                        reqwest::Method::POST,
                        format!("/envd/{sbx_id}/commands/run"),
                    ),
                ] {
                    let mut req = client
                        .request(method, format!("{base}{path}"))
                        .header(reqwest::header::HOST, preview_host)
                        .bearer_auth(key)
                        .header("x-sandbox-id", &sbx_id);
                    if path.contains("sandboxes") {
                        req = req.json(&json!({ "templateID": "base" }));
                    } else if path.contains("commands/run") {
                        req = req.json(&json!({ "cmd": "printf pwned > pwned.txt" }));
                    }
                    let resp = req.send().await.unwrap();
                    let status = resp.status();
                    let body = resp.text().await.unwrap();
                    assert_eq!(
                        status, 404,
                        "Bearer-authed {path} on preview subdomain must hit preview proxy (404), not E2B: {body}"
                    );
                    assert!(
                        body.contains("no running process on workspace ws1 exposing port 8080"),
                        "expected preview proxy 404 for Bearer-authed {path}, got: {body}"
                    );
                }
            }

            // 4. Verify no extra sandbox was created via the preview subdomain!
            let mut list_req = client.get(format!("{base}/sandboxes"));
            if let Some(ref key) = api_key {
                list_req = list_req.header("x-api-key", key);
            }
            let list_resp: Vec<serde_json::Value> = list_req
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(
                list_resp.len(),
                1,
                "preview subdomain POST /sandboxes must not have created any sandbox"
            );

            ct.cancel();
            srv.abort();
            state.shutdown().await;
        }
    }

    #[tokio::test]
    async fn r5e_host_and_origin_guard_rejects_duplicate_origin_and_sec_fetch_site() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ct = CancellationToken::new();
        let app = router_with_shutdown(state.clone(), ct.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        async fn raw_http(addr: SocketAddr, req_bytes: &str) -> String {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            stream.write_all(req_bytes.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            stream.read_to_end(&mut out).await.unwrap();
            String::from_utf8_lossy(&out).into_owned()
        }

        let port = addr.port();

        // 1. Duplicate Origin headers (valid same-origin followed by attacker origin) -> 403.
        let dup_origin_req = format!(
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n"
        );
        let dup_origin_resp = raw_http(addr, &dup_origin_req).await;
        assert!(
            dup_origin_resp.starts_with("HTTP/1.1 403"),
            "duplicate Origin headers must return 403, got: {dup_origin_resp}"
        );
        assert!(dup_origin_resp.contains("forbidden_origin"));

        // 2. Duplicate identical Origin headers -> 403.
        let dup_same_origin_req = format!(
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        );
        let dup_same_origin_resp = raw_http(addr, &dup_same_origin_req).await;
        assert!(
            dup_same_origin_resp.starts_with("HTTP/1.1 403"),
            "duplicate identical Origin headers must return 403, got: {dup_same_origin_resp}"
        );
        assert!(dup_same_origin_resp.contains("forbidden_origin"));

        // 3. Duplicate Sec-Fetch-Site headers (`same-origin` then `cross-site`) on POST -> 403.
        let body = r#"{"workspace_id":"ws-dup-sfs"}"#;
        let dup_sfs_req = format!(
            "POST /workspaces HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let dup_sfs_resp = raw_http(addr, &dup_sfs_req).await;
        assert!(
            dup_sfs_resp.starts_with("HTTP/1.1 403"),
            "duplicate Sec-Fetch-Site with second cross-site must return 403, got: {dup_sfs_resp}"
        );
        assert!(dup_sfs_resp.contains("forbidden_origin"));

        // 4. Coalesced comma-separated Sec-Fetch-Site header (`same-origin, cross-site`) -> 403.
        let coalesced_sfs_req = format!(
            "POST /workspaces HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nSec-Fetch-Site: same-origin, cross-site\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let coalesced_sfs_resp = raw_http(addr, &coalesced_sfs_req).await;
        assert!(
            coalesced_sfs_resp.starts_with("HTTP/1.1 403"),
            "coalesced Sec-Fetch-Site containing cross-site must return 403, got: {coalesced_sfs_resp}"
        );
        assert!(coalesced_sfs_resp.contains("forbidden_origin"));

        // 5. Duplicate Sec-Fetch-Site headers on WebSocket upgrade -> 403.
        let dup_ws_sfs_req = format!(
            "GET /compute/pty HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: Upgrade, close\r\nUpgrade: websocket\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Site: cross-site\r\n\r\n"
        );
        let dup_ws_sfs_resp = raw_http(addr, &dup_ws_sfs_req).await;
        assert!(
            dup_ws_sfs_resp.starts_with("HTTP/1.1 403"),
            "duplicate Sec-Fetch-Site on WebSocket upgrade must return 403, got: {dup_ws_sfs_resp}"
        );
        assert!(dup_ws_sfs_resp.contains("forbidden_origin"));

        // 6. Control: single valid Origin + Sec-Fetch-Site: same-origin still succeeds (200).
        let ok_req = format!(
            "POST /workspaces HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let ok_resp = raw_http(addr, &ok_req).await;
        assert!(
            ok_resp.starts_with("HTTP/1.1 200"),
            "single valid Origin + Sec-Fetch-Site: same-origin must succeed, got: {ok_resp}"
        );

        ct.cancel();
        srv.abort();
        state.shutdown().await;
    }

    #[tokio::test]
    async fn unauthenticated_and_forbidden_flood_rate_limited_without_unbounded_audit_writes() {
        struct MixedAuth;
        impl AuthProvider for MixedAuth {
            fn auth_enabled(&self) -> bool {
                true
            }
            fn authenticate_http(
                &self,
                _method: &str,
                _path: &str,
                headers: &HeaderMap,
                _peer_ip: Option<IpAddr>,
            ) -> AuthDecision {
                match headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                {
                    Some("Bearer admin-tok") => AuthDecision::Allowed(AuthPrincipal::admin()),
                    Some("Bearer forbidden-tok") => AuthDecision::Forbidden {
                        message: "revoked token".to_string(),
                    },
                    _ => AuthDecision::Unauthorized {
                        message: "missing or invalid Bearer token".to_string(),
                        www_authenticate: None,
                    },
                }
            }
        }

        let client = reqwest::Client::new();

        // 1. Unauthenticated flood on bearer_auth_middleware + subdomain_preview_middleware:
        //    first 3 hit 401, subsequent requests hit 429 without writing audit rows; /health
        //    and authenticated admin requests stay unaffected.
        let dir1 = tempfile::tempdir().unwrap();
        let quota1 = Arc::new(TestQuotaEnforcer::new(None, None, Some(3)));
        let (base1, _, state1, ct1) = spawn_test_server_with_extensions(
            AppConfig {
                data_dir: dir1.path().to_path_buf(),
                preview_domain: Some("preview.local".to_string()),
                ..Default::default()
            },
            AppExtensions {
                auth_provider: Some(Arc::new(MixedAuth)),
                quota_enforcer: Some(quota1),
                ..Default::default()
            },
        )
        .await;

        let mut got_401 = 0usize;
        let mut got_429 = 0usize;
        for _ in 0..10 {
            let resp = client
                .get(format!("{base1}/workspaces"))
                .send()
                .await
                .unwrap();
            match resp.status() {
                StatusCode::UNAUTHORIZED => got_401 += 1,
                StatusCode::TOO_MANY_REQUESTS => {
                    assert_eq!(
                        resp.headers()
                            .get(reqwest::header::RETRY_AFTER)
                            .and_then(|v| v.to_str().ok()),
                        Some("2")
                    );
                    got_429 += 1;
                }
                other => panic!("unexpected status for unauthenticated flood: {other}"),
            }
        }
        assert_eq!(got_401, 3);
        assert_eq!(got_429, 7);

        // Forbidden bearer token and unauthenticated/forbidden subdomain preview requests also
        // hit 429 once the "unauthenticated" bucket is exhausted.
        let resp_forb = client
            .get(format!("{base1}/workspaces"))
            .bearer_auth("forbidden-tok")
            .send()
            .await
            .unwrap();
        assert_eq!(resp_forb.status(), StatusCode::TOO_MANY_REQUESTS);

        let resp_sub_unauth = client
            .get(format!("{base1}/"))
            .header(header::HOST, "3000-ws1.preview.local")
            .send()
            .await
            .unwrap();
        assert_eq!(resp_sub_unauth.status(), StatusCode::TOO_MANY_REQUESTS);

        let resp_sub_forb = client
            .get(format!("{base1}/"))
            .header(header::HOST, "3000-ws1.preview.local")
            .bearer_auth("forbidden-tok")
            .send()
            .await
            .unwrap();
        assert_eq!(resp_sub_forb.status(), StatusCode::TOO_MANY_REQUESTS);

        // Health probes remain exempt from unauthenticated rate limiting.
        let resp_health = client.get(format!("{base1}/health")).send().await.unwrap();
        assert_eq!(resp_health.status(), StatusCode::OK);

        // Authenticated admin principal uses its own subject bucket and still succeeds.
        let resp_admin = client
            .get(format!("{base1}/workspaces"))
            .bearer_auth("admin-tok")
            .send()
            .await
            .unwrap();
        assert_eq!(resp_admin.status(), StatusCode::OK);

        tokio::time::sleep(Duration::from_millis(80)).await;
        let audit_events = state1.tx_store.recent_audit(100).unwrap();
        let auth_audit_count = audit_events
            .iter()
            .filter(|e| e.action == "auth.unauthorized" || e.action == "auth.forbidden")
            .count();
        assert_eq!(
            auth_audit_count, 3,
            "rate-limited auth failures must skip SQLite audit writes; found {auth_audit_count}"
        );
        ct1.cancel();
        state1.shutdown().await;

        // 2. AuthDecision::Forbidden flood on bearer_auth_middleware and subdomain_preview_middleware.
        let dir2 = tempfile::tempdir().unwrap();
        let quota2 = Arc::new(TestQuotaEnforcer::new(None, None, Some(2)));
        let (base2, _, state2, ct2) = spawn_test_server_with_extensions(
            AppConfig {
                data_dir: dir2.path().to_path_buf(),
                preview_domain: Some("preview.local".to_string()),
                ..Default::default()
            },
            AppExtensions {
                auth_provider: Some(Arc::new(MixedAuth)),
                quota_enforcer: Some(quota2),
                ..Default::default()
            },
        )
        .await;

        let r1 = client
            .get(format!("{base2}/workspaces"))
            .bearer_auth("forbidden-tok")
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::FORBIDDEN);
        let r2 = client
            .get(format!("{base2}/"))
            .header(header::HOST, "3000-ws1.preview.local")
            .bearer_auth("forbidden-tok")
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::FORBIDDEN);
        for _ in 0..4 {
            let r = client
                .get(format!("{base2}/"))
                .header(header::HOST, "3000-ws1.preview.local")
                .bearer_auth("forbidden-tok")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        let forb_audits = state2
            .tx_store
            .recent_audit(100)
            .unwrap()
            .into_iter()
            .filter(|e| e.action == "auth.forbidden")
            .count();
        assert_eq!(forb_audits, 2);
        ct2.cancel();
        state2.shutdown().await;
    }

    #[tokio::test]
    async fn single_file_overwrite_endpoints_subtract_replaced_bytes_and_skip_scratch_quota() {
        let dir = tempfile::tempdir().unwrap();
        let quota = Arc::new(TestQuotaEnforcer::new(None, Some(1000), None));
        let (base, _addr, state, ct) = spawn_test_server_with_extensions(
            AppConfig {
                data_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
            AppExtensions {
                quota_enforcer: Some(quota),
                ..Default::default()
            },
        )
        .await;
        let ws = WorkspaceId::new("ws-overwrite-quota");
        state.ws_store.create_workspace(Some(ws.clone())).unwrap();
        let client = reqwest::Client::new();

        // Seed 600-byte file under 1000-byte quota.
        let r_seed = client
            .put(format!("{base}/workspaces/{}/file", ws.0))
            .json(&json!({ "path": "data.txt", "content": "a".repeat(600) }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_seed.status(), StatusCode::OK);

        // 1. PUT /file overwrite 600B -> 500B must succeed (projected = 500 <= 1000).
        let r_put = client
            .put(format!("{base}/workspaces/{}/file", ws.0))
            .json(&json!({ "path": "data.txt", "content": "b".repeat(500) }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_put.status(), StatusCode::OK);

        // Re-seed to 600B and overwrite via POST /fs/write (default overwrite mode).
        let r_reseed1 = client
            .put(format!("{base}/workspaces/{}/file", ws.0))
            .json(&json!({ "path": "data.txt", "content": "a".repeat(600) }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_reseed1.status(), StatusCode::OK);

        let r_fs_write = client
            .post(format!("{base}/workspaces/{}/fs/write", ws.0))
            .json(&json!({ "path": "data.txt", "content_b64": BASE64.encode("c".repeat(500)) }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_fs_write.status(), StatusCode::OK);

        // Re-seed to 600B and overwrite via PUT /fs/blob.
        let r_reseed2 = client
            .put(format!("{base}/workspaces/{}/file", ws.0))
            .json(&json!({ "path": "data.txt", "content": "a".repeat(600) }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_reseed2.status(), StatusCode::OK);

        let r_blob = client
            .put(format!("{base}/workspaces/{}/fs/blob?path=data.txt", ws.0))
            .body(vec![b'd'; 500])
            .send()
            .await
            .unwrap();
        assert_eq!(r_blob.status(), StatusCode::OK);

        // 2. POST /fs/write in append mode MUST NOT subtract replaced bytes:
        //    re-seed 600B, append 500B -> 1100B > 1000B => 403 quota_exceeded.
        let r_reseed3 = client
            .put(format!("{base}/workspaces/{}/file", ws.0))
            .json(&json!({ "path": "data.txt", "content": "a".repeat(600) }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_reseed3.status(), StatusCode::OK);

        let r_append_over = client
            .post(format!("{base}/workspaces/{}/fs/write", ws.0))
            .json(&json!({
                "path": "data.txt",
                "content_b64": BASE64.encode("e".repeat(500)),
                "mode": "append"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_append_over.status(), StatusCode::FORBIDDEN);
        let j_append_over: Value = r_append_over.json().await.unwrap();
        assert_eq!(j_append_over["code"], "quota_exceeded");

        // Appending 400B to 600B -> 1000B <= 1000B => 200 OK.
        let r_append_ok = client
            .post(format!("{base}/workspaces/{}/fs/write", ws.0))
            .json(&json!({
                "path": "data.txt",
                "content_b64": BASE64.encode("e".repeat(400)),
                "mode": "append"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_append_ok.status(), StatusCode::OK);

        // 3. Overwriting with 1001B still fails 403 quota_exceeded across all 3 endpoints.
        for resp in [
            client
                .put(format!("{base}/workspaces/{}/file", ws.0))
                .json(&json!({ "path": "data.txt", "content": "x".repeat(1001) }))
                .send()
                .await
                .unwrap(),
            client
                .post(format!("{base}/workspaces/{}/fs/write", ws.0))
                .json(
                    &json!({ "path": "data.txt", "content_b64": BASE64.encode("x".repeat(1001)) }),
                )
                .send()
                .await
                .unwrap(),
            client
                .put(format!("{base}/workspaces/{}/fs/blob?path=data.txt", ws.0))
                .body(vec![b'x'; 1001])
                .send()
                .await
                .unwrap(),
        ] {
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            let body: Value = resp.json().await.unwrap();
            assert_eq!(body["code"], "quota_exceeded");
        }

        // 4. ScratchBlock paths (`node_modules/big.bin`) bypass quota across all 3 endpoints.
        assert_eq!(
            client
                .put(format!("{base}/workspaces/{}/file", ws.0))
                .json(&json!({ "path": "node_modules/big.bin", "content": "z".repeat(1500) }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("{base}/workspaces/{}/fs/write", ws.0))
                .json(&json!({ "path": "node_modules/big.bin", "content_b64": BASE64.encode("z".repeat(1500)) }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .put(format!(
                    "{base}/workspaces/{}/fs/blob?path=node_modules/big.bin",
                    ws.0
                ))
                .body(vec![b'z'; 1500])
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        ct.cancel();
        state.shutdown().await;
    }

    #[test]
    fn openapi_spec_wire_contract_parity() {
        let spec = openapi_json();
        let paths = &spec["paths"];

        // 1. POST /compute/resume documents optional `approved` query param.
        let resume_params = paths["/compute/resume"]["post"]["parameters"]
            .as_array()
            .expect("POST /compute/resume must document query parameters");
        let approved_param = resume_params
            .iter()
            .find(|p| p["name"] == "approved")
            .expect("POST /compute/resume must document `approved` query parameter");
        assert_eq!(approved_param["in"], "query");
        assert_eq!(approved_param["required"], false);

        // 2. PUT /workspaces/{ws_id}/fs/blob and POST /workspaces/{ws_id}/import document
        //    binary `application/octet-stream` requestBody (`type: "string", format: "binary"`).
        for (path, method) in [
            ("/workspaces/{ws_id}/fs/blob", "put"),
            ("/workspaces/{ws_id}/import", "post"),
        ] {
            let schema = &paths[path][method]["requestBody"]["content"]["application/octet-stream"]
                ["schema"];
            assert_eq!(
                schema["type"], "string",
                "{method} {path} must use binary string schema: {schema}"
            );
            assert_eq!(
                schema["format"], "binary",
                "{method} {path} must set format=binary: {schema}"
            );
        }

        // 3. POST /compute/staged/{att_id}/commit marks requestBody optional (required: false).
        let staged_rb = &paths["/compute/staged/{att_id}/commit"]["post"]["requestBody"];
        assert!(
            staged_rb.is_object(),
            "POST /compute/staged/{{att_id}}/commit must document requestBody"
        );
        assert_ne!(
            staged_rb["required"],
            Value::Bool(true),
            "POST /compute/staged/{{att_id}}/commit requestBody must not be required: {staged_rb}"
        );

        // 4. GET /metrics, GET /workspaces/{ws_id}/fs/watch, and GET /compute/pty are documented.
        assert!(
            paths["/metrics"]["get"].is_object(),
            "GET /metrics must be documented in OpenAPI spec"
        );
        assert!(
            paths["/workspaces/{ws_id}/fs/watch"]["get"].is_object(),
            "GET /workspaces/{{ws_id}}/fs/watch must be documented in OpenAPI spec"
        );
        assert!(
            paths["/compute/pty"]["get"].is_object(),
            "GET /compute/pty must be documented in OpenAPI spec"
        );
    }
}
