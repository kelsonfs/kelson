//! Official Model Context Protocol (MCP) server built on `rmcp` 3.17.
//!
//! Exposes Kelson's versioned zero-VM workspace tools, on-demand compute execution,
//! MCP resources/resource templates, and workflow prompts over both:
//! - stdio transport (`kelson mcp`)
//! - Streamable HTTP transport (`POST`/`GET`/`DELETE /mcp` inside `kelson serve`)
//!
//! Supports MCP `2026-07-28` (stateless per-request model) as well as legacy
//! session-based protocol versions (`2025-11-25`, `2025-03-26`, `2024-11-05`).

use crate::extensions::{AuthPrincipal, AuthRole, UsageEvent};
use crate::lease::{InUseGuard, SpecFingerprint};
use crate::process::{StartProcessParams, process_term_grace};
use crate::receipt::{ExecutionReceiptV1, SignedExecutionReceipt};
use crate::state::{AppState, WatchEvent, owner_partition_key};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use kelson_api_types::{
    BranchRefDto, CommitSummaryDto, CompareBranchesResponse, FanoutBranchItem,
    FanoutBranchesResponse, MergeConflictDto, WorkspacePolicyResponse, WorkspaceRollbackResponse,
    WorkspaceSummaryDto,
};
use kelson_compute::{ComputeBackend, ExecCommand, ExecSpec, ExecStatus, ExecStream};
use kelson_core::{
    Actor, AttachmentId, BranchName, ComputeSpec, KelsonError, NetworkMode, Provenance,
    Result as KelsonResult, SubtreeClass, VersionId, WorkspaceId, validate_identifier,
};
use kelson_fs::{
    BranchRef, Commit, FileTree, FsResolveError, GrepOptions, MAX_FILE_BYTES, ResolvedKind,
    WorkspaceStore, WorkspaceTx, extract_scratch_prefixes, normalize_dir_path, normalize_rel_path,
    subtree_policy_from_prefixes, validate_all_symlink_chains,
};
use rmcp::{
    ErrorData as McpError, Peer, RoleServer, ServerHandler, ServiceExt,
    handler::server::{
        router::{prompt::PromptRouter, tool::ToolRouter},
        wrapper::Parameters,
    },
    model::{
        CallToolResult, ContentBlock, GetPromptResult, Implementation, ListResourceTemplatesResult,
        ListResourcesResult, PaginatedRequestParams, ProgressNotificationParam, ProgressToken,
        PromptMessage, ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult,
        Resource, ResourceContents, ResourceTemplate, ResourceUpdatedNotificationParam, Role,
        ServerCapabilities, ServerConfig, SubscribeRequestParams, SubscriptionFilter,
        UnsubscribeRequestParams,
    },
    prompt, prompt_handler, prompt_router, schemars,
    service::{RequestContext, SubscriptionContext},
    tool, tool_handler, tool_router,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;

const DEFAULT_LOG_LIMIT: usize = 20;
const MAX_LOG_LIMIT: usize = 200;
const MAX_LISTED_WORKSPACE_RESOURCES: usize = 50;
const MAX_VCPU: u32 = 32;
const MAX_MEMORY_MIB: u32 = 65_536;
const MAX_GPU_COUNT: u32 = 8;
const MAX_SHM_SIZE_MIB: u32 = 65_536;

/// MCP tool profile exposed on `tools/list` and `tools/call`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum McpProfile {
    /// Default Kelson 4-tool Code-Mode / orchestrator profile (~650 tokens):
    /// `sandbox_exec`, `workspace_branch`, `workspace_diff`, `workspace_policy`.
    #[default]
    Minimal,
    /// Full backward-compatible 34-tool Kelson v1 MCP profile.
    Legacy,
}

impl McpProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Legacy => "legacy",
        }
    }

    pub fn parse(raw: &str) -> KelsonResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "minimal" | "code-mode" | "codemode" => Ok(Self::Minimal),
            "legacy" | "full" | "v1" => Ok(Self::Legacy),
            other => Err(KelsonError::InvalidArgument(format!(
                "invalid MCP profile '{other}' (expected 'minimal' or 'legacy')"
            ))),
        }
    }

    /// Resolves MCP profile from an explicit CLI flag, then `KELSON_MCP_PROFILE`,
    /// defaulting to [`McpProfile::Minimal`].
    pub fn resolve(flag: Option<&str>) -> KelsonResult<Self> {
        if let Some(raw) = flag.map(str::trim).filter(|s| !s.is_empty()) {
            return Self::parse(raw);
        }
        if let Ok(raw) = std::env::var("KELSON_MCP_PROFILE") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Self::parse(trimmed);
            }
        }
        Ok(Self::Minimal)
    }
}

#[allow(clippy::too_many_arguments)]
fn build_mcp_compute_spec(
    ws: &WorkspaceId,
    spec_hint: Option<&str>,
    image: Option<String>,
    vcpu: Option<u32>,
    memory_mib: Option<u32>,
    gpu_type: Option<String>,
    gpu_count: Option<u32>,
    shm_size_mib: Option<u32>,
    network: Option<&str>,
    allowed_hosts: Option<Vec<String>>,
) -> KelsonResult<ComputeSpec> {
    let hint = spec_hint.map(str::trim).unwrap_or("");
    let mut spec = if let Some(gt) = gpu_type.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        ComputeSpec::gpu(gt, gpu_count.unwrap_or(1))
    } else {
        match hint {
            "gpu" => ComputeSpec::gpu("L40S", gpu_count.unwrap_or(1)),
            "large" => ComputeSpec {
                vcpu: 4,
                memory_mib: 8192,
                ..ComputeSpec::small_cpu()
            },
            "small" | "small_cpu" | "" => ComputeSpec::small_cpu(),
            other => {
                if let Some(gt) = other.strip_prefix("gpu:") {
                    if gt.trim().is_empty() {
                        return Err(KelsonError::InvalidArgument(
                            "gpu spec_hint requires a non-empty GPU type (e.g. gpu:l4)".to_string(),
                        ));
                    }
                    ComputeSpec::gpu(gt.trim(), gpu_count.unwrap_or(1))
                } else {
                    return Err(KelsonError::InvalidArgument(format!(
                        "invalid spec_hint '{other}' (valid: small, small_cpu, large, gpu, gpu:<type>)"
                    )));
                }
            }
        }
    };
    if let Some(gc) = gpu_count {
        if gc == 0 || gc > MAX_GPU_COUNT {
            return Err(KelsonError::InvalidArgument(format!(
                "gpu_count must be between 1 and {MAX_GPU_COUNT} (got {gc})"
            )));
        }
        if let Some(ref mut g) = spec.gpu {
            g.count = gc;
        } else {
            return Err(KelsonError::InvalidArgument(
                "gpu_count requires spec_hint='gpu' (or 'gpu:<type>') or gpu_type".to_string(),
            ));
        }
    }
    if let Some(img) = image.filter(|s| !s.trim().is_empty()) {
        spec.image = img;
    }
    if let Some(c) = vcpu {
        if c == 0 || c > MAX_VCPU {
            return Err(KelsonError::InvalidArgument(format!(
                "vcpu must be between 1 and {MAX_VCPU} (got {c})"
            )));
        }
        spec.vcpu = c;
    }
    if let Some(m) = memory_mib {
        if m > MAX_MEMORY_MIB {
            return Err(KelsonError::InvalidArgument(format!(
                "memory_mib exceeds maximum allowed ({MAX_MEMORY_MIB})"
            )));
        }
        spec.memory_mib = m.max(64);
    }
    if let Some(shm) = shm_size_mib {
        if shm == 0 || shm > MAX_SHM_SIZE_MIB {
            return Err(KelsonError::InvalidArgument(format!(
                "shm_size_mib must be between 1 and {MAX_SHM_SIZE_MIB} (got {shm})"
            )));
        }
        spec.shm_size_mib = Some(shm);
    }
    if let Some(net) = network {
        spec.network = match net.trim().to_ascii_lowercase().as_str() {
            "none" | "" => NetworkMode::None,
            "full" => NetworkMode::Full,
            "egress_allowlist" | "allowlist" => NetworkMode::EgressAllowlist,
            other => {
                return Err(KelsonError::InvalidArgument(format!(
                    "invalid network mode '{other}' (valid: none, egress_allowlist, full)"
                )));
            }
        };
    }
    if let Some(hosts) = allowed_hosts {
        spec.allowed_hosts = hosts;
    }
    spec.egress_hook_context = Some(ws.0.clone());
    Ok(spec)
}

fn validate_network_policy_for_backend_mcp(
    backend_name: &str,
    explicit_network: Option<&str>,
    spec: &ComputeSpec,
) -> KelsonResult<()> {
    if !backend_name.eq_ignore_ascii_case("local") {
        return Ok(());
    }
    let has_explicit = explicit_network.is_some_and(|s| !s.trim().is_empty());
    if spec.network == NetworkMode::EgressAllowlist {
        return Err(KelsonError::InvalidArgument(
            "network policy 'egress_allowlist' ('allow:...') cannot be enforced on the unsandboxed 'local' compute backend; start Kelson with --compute-backend docker or --compute-backend firecracker-ublk".to_string(),
        ));
    }
    if has_explicit && spec.network == NetworkMode::None {
        return Err(KelsonError::InvalidArgument(
            "network policy 'none' cannot be enforced on the unsandboxed 'local' compute backend; omit net_policy/network for unsandboxed local execution or start Kelson with --compute-backend docker or --compute-backend firecracker-ublk".to_string(),
        ));
    }
    Ok(())
}

fn check_compute_approval_mcp(
    state: &AppState,
    principal: &AuthPrincipal,
    spec: &ComputeSpec,
    approved: bool,
    action: &str,
) -> KelsonResult<()> {
    if !spec.approval_required {
        return Ok(());
    }
    if !approved {
        return Err(KelsonError::ApprovalRequired(
            "GPU compute attach requires explicit approval (re-call with approved=true after user confirmation).".to_string(),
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
                json!({
                    "subject": principal.subject,
                    "role": principal.role.as_str(),
                    "action": action,
                    "reason": "GPU/approval-required compute approval requires admin role",
                }),
            );
            return Err(KelsonError::InvalidArgument(
                "forbidden: GPU/approval-required compute requires admin role to set approved=true (set KELSON_ALLOW_WRITER_GPU_APPROVAL=1 to allow writers)".to_string(),
            ));
        }
    }
    Ok(())
}

async fn run_blocking_mcp<T, F>(f: F) -> KelsonResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> KelsonResult<T> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| KelsonError::Internal(format!("blocking mcp task failed: {e}")))?
}

fn resolve_write_path_mcp(tree: &FileTree, raw: &str) -> KelsonResult<String> {
    let target = tree
        .resolve_target_allow_missing(raw)
        .map_err(|e| KelsonError::InvalidArgument(e.to_string()))?;
    if target.is_empty() {
        return Err(KelsonError::InvalidArgument(format!(
            "is_directory: cannot write to directory: {raw}"
        )));
    }
    if let Some(existing) = tree.get(&target)
        && existing.is_symlink()
    {
        match tree.resolve_path(&target, true, false) {
            Ok(resolved) => {
                if resolved.kind == ResolvedKind::Directory {
                    return Err(KelsonError::InvalidArgument(format!(
                        "is_directory: symlink target is a directory: {raw}"
                    )));
                }
                return Ok(resolved.path);
            }
            Err(FsResolveError::NotFound(missing_target)) => {
                let norm = normalize_rel_path(&missing_target)?;
                if tree.is_dir(&norm) {
                    return Err(KelsonError::InvalidArgument(format!(
                        "is_directory: symlink target is a directory: {raw}"
                    )));
                }
                return Ok(norm);
            }
            Err(e) => return Err(KelsonError::InvalidArgument(e.to_string())),
        }
    }
    if tree.is_dir(&target) {
        return Err(KelsonError::InvalidArgument(format!(
            "is_directory: is a directory: {raw}"
        )));
    }
    Ok(target)
}
const DEFAULT_EXEC_TIMEOUT_MS: u64 = 120_000;
const MIN_EXEC_TIMEOUT_MS: u64 = 1_000;
const MAX_EXEC_TIMEOUT_MS: u64 = 600_000;
const MAX_MCP_EXEC_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const MCP_OUTPUT_TRUNCATED_MARKER: &[u8] = b"\n...[output truncated at 4 MiB]...\n";
const MAX_SUBSCRIPTIONS_PER_SESSION: usize = 64;
const SUBSCRIPTION_LIVENESS_POLL: Duration = Duration::from_secs(5);

fn append_bounded_output(buf: &mut Vec<u8>, truncated: &mut bool, chunk: &[u8]) {
    if *truncated || chunk.is_empty() {
        return;
    }
    let remaining = MAX_MCP_EXEC_OUTPUT_BYTES.saturating_sub(buf.len());
    if chunk.len() <= remaining {
        buf.extend_from_slice(chunk);
    } else {
        if remaining > 0 {
            buf.extend_from_slice(&chunk[..remaining]);
        }
        buf.extend_from_slice(MCP_OUTPUT_TRUNCATED_MARKER);
        *truncated = true;
    }
}

struct McpAttachmentDropGuard {
    compute: Arc<dyn ComputeBackend>,
    attachment_id: Option<AttachmentId>,
    _in_use: Option<InUseGuard>,
}

impl McpAttachmentDropGuard {
    fn disarm(&mut self) -> (Option<AttachmentId>, Option<InUseGuard>) {
        (self.attachment_id.take(), self._in_use.take())
    }

    /// Completes lease check-in or release while keeping the drop guard armed across any
    /// cancellable `.await` so client/task cancellation can never leak the attachment or slot.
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
                // `checkin_with_spec_now` transfers ownership synchronously (either into `idle`
                // or into an uncancelled spawned release task) before we yield at `.await`.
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
            // Keep `self` armed until `compute.release().await` completes so cancellation mid-release
            // still runs Drop cleanup.
            if let Some(id) = self.attachment_id.as_ref() {
                let _ = self.compute.release(id).await;
            }
            self.attachment_id = None;
            drop(self._in_use.take());
        }
    }
}

impl Drop for McpAttachmentDropGuard {
    fn drop(&mut self) {
        if let Some(id) = self.attachment_id.take() {
            let compute = Arc::clone(&self.compute);
            let in_use = self._in_use.take();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = compute.release(&id).await;
                    drop(in_use);
                });
            }
        }
    }
}

fn branch_ref_to_dto(b: BranchRef) -> BranchRefDto {
    BranchRefDto {
        workspace_id: b.workspace_id.0,
        branch: b.branch.0,
        head: b.head.0,
        generation: b.generation,
        fence_token: b.fence_token,
        updated_at: b.updated_at.to_rfc3339(),
    }
}

fn commit_to_dto(c: Commit) -> CommitSummaryDto {
    CommitSummaryDto {
        id: c.id.0,
        workspace_id: c.workspace_id.0,
        parents: c.parents.into_iter().map(|p| p.0).collect(),
        tree_hash: c.tree_hash.0,
        message: c.message,
        created_at: c.created_at.to_rfc3339(),
    }
}

fn commit_with_retry_mcp<F>(
    ws_store: &WorkspaceStore,
    ws: &WorkspaceId,
    branch: &BranchName,
    message: &str,
    mut mutate: F,
) -> KelsonResult<(Commit, u64)>
where
    F: FnMut(&mut WorkspaceTx) -> KelsonResult<()>,
{
    const MAX_RETRIES: usize = 8;
    for attempt in 0..=MAX_RETRIES {
        let mut tx = ws_store.begin(ws, branch, Provenance::model(None, None))?;
        mutate(&mut tx)?;
        match tx.commit_with_generation(message) {
            Ok((commit, generation)) => {
                return Ok((commit, generation));
            }
            Err(KelsonError::Conflict(_)) if attempt < MAX_RETRIES => continue,
            Err(e) => return Err(e),
        }
    }
    Err(KelsonError::Conflict(
        "exceeded CAS retry limit".to_string(),
    ))
}

fn parse_ws_and_branch(
    ws_raw: &str,
    branch_raw: Option<&str>,
) -> KelsonResult<(WorkspaceId, BranchName)> {
    validate_identifier("workspace_id", ws_raw, false)?;
    let ws = WorkspaceId::new(ws_raw);
    let branch = match branch_raw {
        Some(b) if !b.is_empty() => {
            validate_identifier("branch", b, true)?;
            BranchName::new(b)
        }
        _ => BranchName::main_branch(),
    };
    Ok((ws, branch))
}

fn resolve_version(
    state: &AppState,
    ws: &WorkspaceId,
    branch: &BranchName,
    at: Option<&str>,
) -> KelsonResult<VersionId> {
    match at {
        Some(v) if !v.is_empty() => Ok(VersionId::new(v)),
        _ => state.ws_store.head(ws, branch),
    }
}

fn percent_decode_utf8(input: &str) -> std::result::Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent-escape in resource URI".to_string());
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or_else(|| "invalid hex digit in resource URI".to_string())?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or_else(|| "invalid hex digit in resource URI".to_string())?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|e| format!("invalid UTF-8 in resource URI: {e}"))
}

fn format_mcp_error_with_hint_for_profile(err: &KelsonError, profile: McpProfile) -> String {
    let base = err.to_string();
    let lower = base.to_ascii_lowercase();
    let hint = match (profile, err) {
        (McpProfile::Minimal, KelsonError::NotFound(_)) => {
            if lower.contains("attachment") {
                Some(
                    "Hint: re-run sandbox_exec on the target branch to execute and commit changes.",
                )
            } else if lower.contains("branch") {
                Some(
                    "Hint: call workspace_branch with action='list' to list existing branches in this workspace.",
                )
            } else if lower.contains("workspace") {
                Some(
                    "Hint: call sandbox_exec on a workspace_id (it auto-creates the workspace if missing) or workspace_branch with action='list' to inspect existing workspaces.",
                )
            } else {
                None
            }
        }
        (McpProfile::Legacy, KelsonError::NotFound(_)) => {
            if lower.contains("attachment") {
                Some(
                    "Hint: re-run compute_exec with commit=false and keep_staged=true to obtain an active staged attachment_id.",
                )
            } else if lower.contains("branch") {
                Some("Hint: call workspace_branches to list existing branches in this workspace.")
            } else if lower.contains("workspace") {
                Some(
                    "Hint: call workspace_list_all to list workspaces or workspace_create to create one.",
                )
            } else {
                None
            }
        }
        (_, KelsonError::ApprovalRequired(_)) => Some(
            "Hint: GPU compute requires explicit human confirmation; re-call with approved=true after confirmation.",
        ),
        (McpProfile::Minimal, _)
            if lower.contains("egress")
                || lower.contains("allowed_hosts")
                || lower.contains("net_policy") =>
        {
            Some(
                "Hint: pass net_policy='allow:host1,host2' (or presets like 'allow:pypi', 'allow:npm', 'allow:crates', 'allow:github') to sandbox_exec.",
            )
        }
        (McpProfile::Legacy, _) if lower.contains("egress") || lower.contains("allowed_hosts") => {
            Some(
                "Hint: pass network='egress_allowlist' with allowed_hosts presets (['pypi'], ['npm'], ['crates'], ['github'], ['huggingface']) or explicit hostnames.",
            )
        }
        _ => None,
    };
    match hint {
        Some(h) => format!("{base}\n{h}"),
        None => base,
    }
}

fn to_tool_result_for_profile(profile: McpProfile, res: KelsonResult<Value>) -> CallToolResult {
    match res {
        Ok(value) => CallToolResult::success(vec![ContentBlock::text(
            serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string()),
        )]),
        Err(err) => CallToolResult::error(vec![ContentBlock::text(
            format_mcp_error_with_hint_for_profile(&err, profile),
        )]),
    }
}

fn record_mcp_tool_audit(
    state: &AppState,
    tool_name: &str,
    workspace_id: Option<&str>,
    res: &KelsonResult<Value>,
) {
    let ws = workspace_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(WorkspaceId::new);
    let payload = match res {
        Ok(_) => json!({ "tool": tool_name, "ok": true }),
        Err(err) => json!({ "tool": tool_name, "ok": false, "error": err.to_string() }),
    };
    state.record_audit_best_effort(
        &format!("mcp.{tool_name}"),
        Actor::Model,
        None,
        ws.as_ref(),
        payload,
    );
}

fn audit_tool_result_for_profile(
    state: &AppState,
    profile: McpProfile,
    tool_name: &str,
    workspace_id: Option<&str>,
    res: KelsonResult<Value>,
) -> CallToolResult {
    record_mcp_tool_audit(state, tool_name, workspace_id, &res);
    to_tool_result_for_profile(profile, res)
}

fn audit_tool_result(
    state: &AppState,
    tool_name: &str,
    workspace_id: Option<&str>,
    res: KelsonResult<Value>,
) -> CallToolResult {
    audit_tool_result_for_profile(state, McpProfile::Legacy, tool_name, workspace_id, res)
}

fn extract_principal(
    state: &AppState,
    is_http: bool,
    context: &RequestContext<RoleServer>,
) -> KelsonResult<AuthPrincipal> {
    if let Some(parts) = context.extensions.get::<axum::http::request::Parts>() {
        if let Some(principal) = parts.extensions.get::<AuthPrincipal>() {
            return Ok(principal.clone());
        }
        if state.auth_enabled() {
            return Err(KelsonError::InvalidArgument(
                "forbidden: missing authenticated principal on HTTP /mcp request".to_string(),
            ));
        }
        return Ok(AuthPrincipal::anonymous_admin());
    }
    if is_http && state.auth_enabled() {
        return Err(KelsonError::InvalidArgument(
            "forbidden: missing HTTP request context on authenticated /mcp server".to_string(),
        ));
    }
    // Local stdio transport or unauthenticated local dev mode.
    Ok(AuthPrincipal::anonymous_admin())
}

fn authorize_principal(
    state: &AppState,
    principal: &AuthPrincipal,
    required: AuthRole,
    ws_id: Option<&str>,
    action: &str,
) -> KelsonResult<()> {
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
        let ws = ws_id.map(WorkspaceId::new);
        state.record_audit_best_effort(
            "auth.forbidden",
            Actor::System,
            None,
            ws.as_ref(),
            json!({
                "subject": principal.subject,
                "role": principal.role.as_str(),
                "required_role": required.as_str(),
                "action": action,
                "reason": reason,
            }),
        );
        return Err(KelsonError::InvalidArgument(format!("forbidden: {reason}")));
    }
    Ok(())
}

/// Extracts the target workspace identifier from a `kelson://` resource URI, if scoped to one.
fn extract_uri_workspace(uri: &str) -> Option<&str> {
    if uri == "kelson://workspaces" {
        return None;
    }
    if let Some(rest) = uri.strip_prefix("kelson://workspace/") {
        return Some(rest.split('/').next().unwrap_or(rest));
    }
    if let Some(rest) = uri.strip_prefix("kelson://") {
        return Some(rest.split('/').next().unwrap_or(rest));
    }
    None
}

// ---------------------------------------------------------------------------
// Tool parameter schemas
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceCreateArgs {
    /// Optional workspace identifier (`[a-zA-Z0-9._-]`). Auto-generated if omitted.
    pub workspace_id: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceBranchesArgs {
    /// Workspace identifier.
    pub workspace_id: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceLogArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Branch name (defaults to `main`).
    pub branch: Option<String>,
    /// Maximum number of commits to return (default 20, max 200).
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceReadArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Relative path inside the workspace.
    pub path: String,
    /// Branch name (defaults to `main`).
    pub branch: Option<String>,
    /// Optional immutable commit version ID to read instead of branch head.
    pub at: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceListArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Branch name (defaults to `main`).
    pub branch: Option<String>,
    /// Optional immutable commit version ID to inspect instead of branch head.
    pub at: Option<String>,
    /// Relative directory path (empty string lists workspace root).
    #[serde(alias = "path")]
    pub dir: Option<String>,
    /// List files recursively (defaults to `true`).
    pub recursive: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceGlobArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Glob pattern (e.g. `src/**/*.rs`).
    pub pattern: String,
    /// Branch name (defaults to `main`).
    pub branch: Option<String>,
    /// Optional immutable commit version ID to inspect instead of branch head.
    pub at: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceGrepArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Regular expression pattern.
    pub pattern: String,
    /// Branch name (defaults to `main`).
    pub branch: Option<String>,
    /// Optional immutable commit version ID to inspect instead of branch head.
    pub at: Option<String>,
    /// Optional list of path prefixes or files to scope the search.
    pub paths: Option<Vec<String>>,
    /// Enable smart-case matching (defaults to `false`, strict case-sensitive like ripgrep).
    pub smart_case: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceWriteArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Relative destination file path.
    pub path: String,
    /// UTF-8 file contents to write.
    pub content: String,
    /// Branch name (defaults to `main`).
    pub branch: Option<String>,
    /// Mark file as executable (`0o755`).
    pub executable: Option<bool>,
    /// Optional commit message.
    pub message: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceEditArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Relative path of the file to edit.
    pub path: String,
    /// Exact text fragment to replace.
    pub old_text: String,
    /// Replacement text.
    pub new_text: String,
    /// Replace all occurrences instead of failing on multiple matches (defaults to `false`).
    pub replace_all: Option<bool>,
    /// Branch name (defaults to `main`).
    pub branch: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceRemoveArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Relative path to delete.
    pub path: String,
    /// Branch name (defaults to `main`).
    pub branch: Option<String>,
    /// Delete directories recursively (defaults to `false`).
    pub recursive: Option<bool>,
    /// Ignore missing target path (defaults to `false`).
    pub force: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceRenameArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Existing relative path.
    #[serde(alias = "from")]
    pub source: String,
    /// New relative path.
    #[serde(alias = "to")]
    pub destination: String,
    /// Branch name (defaults to `main`).
    pub branch: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceMkdirArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Relative directory path to create.
    pub path: String,
    /// Branch name (defaults to `main`).
    pub branch: Option<String>,
    /// Create missing parent directories (defaults to `true`).
    pub recursive: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceDeleteBranchArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Non-main branch name to delete.
    pub branch: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceDiffArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Source commit version ID.
    pub from: String,
    /// Target commit version ID.
    pub to: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceForkArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Source branch name (defaults to `main`).
    #[serde(alias = "source_branch")]
    pub branch: Option<String>,
    /// Optional immutable commit version ID to fork from.
    pub as_of: Option<String>,
    /// If provided, forks a new branch inside the same workspace; otherwise forks a new workspace.
    pub new_branch: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceMergeArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Optional common ancestor commit version ID (auto-detects LCA when omitted or empty).
    #[serde(default)]
    pub base: Option<String>,
    /// Target branch name that receives the merge commit.
    pub ours: String,
    /// Source branch name to merge into `ours`.
    pub theirs: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceFanoutArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Source branch name (defaults to `main`).
    #[serde(default, alias = "branch")]
    pub source_branch: Option<String>,
    /// Number of O(1) sibling branches to create (`1..=64`).
    pub count: usize,
    /// Prefix for created branch names (`{prefix}-1`..`{prefix}-{count}`).
    pub prefix: String,
    /// Optional immutable commit version ID to branch from instead of `source_branch` head.
    #[serde(default)]
    pub as_of: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceCompareArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Base branch name (e.g. `main`).
    #[serde(alias = "base")]
    pub base_branch: String,
    /// Head branch name to compare against base (e.g. `exp-1`).
    #[serde(alias = "head")]
    pub head_branch: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceDeleteArgs {
    /// Workspace identifier to delete permanently.
    pub workspace_id: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceRollbackArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Branch name to roll back (defaults to `main`).
    pub branch: Option<String>,
    /// Verified historical commit version ID belonging to `workspace_id`.
    pub target_commit: String,
    /// Optional optimistic CAS guard: rollback fails with conflict if current head differs.
    pub expected_head: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspacePolicyGetArgs {
    /// Workspace identifier.
    pub workspace_id: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspacePolicySetArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// List of scratch directory prefixes excluded from commits (e.g. `["node_modules/", "target/", ".venv/"]`).
    pub scratch_prefixes: Vec<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum McpBatchOp {
    /// Write or overwrite a file (provide UTF-8 `content` or base64 `content_b64`).
    Write {
        /// Relative file path.
        path: String,
        /// UTF-8 content (mutually exclusive with `content_b64`).
        #[serde(default)]
        content: Option<String>,
        /// Base64-encoded binary content.
        #[serde(default)]
        content_b64: Option<String>,
        /// Mark file executable (`0o755`).
        #[serde(default)]
        executable: Option<bool>,
    },
    /// Delete a file or directory.
    Delete {
        /// Relative path to delete.
        path: String,
        /// Delete directories recursively (defaults to `false`).
        #[serde(default)]
        recursive: Option<bool>,
        /// Ignore missing paths (defaults to `false`).
        #[serde(default)]
        force: Option<bool>,
    },
    /// Create a directory.
    Mkdir {
        /// Relative directory path.
        path: String,
        /// Create parent directories (defaults to `true`).
        #[serde(default)]
        recursive: Option<bool>,
    },
    /// Rename or move a file or directory.
    Rename {
        /// Existing relative path.
        #[serde(alias = "from")]
        source: String,
        /// New relative path.
        #[serde(alias = "to")]
        destination: String,
    },
    /// Create a relative symlink inside the workspace.
    Symlink {
        /// Relative symlink path.
        path: String,
        /// Relative link target.
        target: String,
    },
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct FsBatchArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Branch name (defaults to `main`).
    pub branch: Option<String>,
    /// Optional commit message.
    pub message: Option<String>,
    /// Ordered list of filesystem operations to apply atomically in one commit.
    pub ops: Vec<McpBatchOp>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct FsStatArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Relative path inside the workspace.
    pub path: String,
    /// Branch name (defaults to `main`).
    pub branch: Option<String>,
    /// Optional immutable commit version ID to inspect instead of branch head.
    pub at: Option<String>,
    /// Follow symlinks during resolution (defaults to `false`).
    pub follow_symlinks: Option<bool>,
    /// Do not follow the final symlink component (defaults to `false`).
    pub no_follow_final: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ProcessStartArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Branch name (defaults to `main`).
    pub branch: Option<String>,
    /// Shell command to launch in the background (required if `argv` is omitted).
    #[serde(alias = "cmd")]
    pub command: Option<String>,
    /// Direct executable argv array (alternative to `command`).
    pub argv: Option<Vec<String>>,
    /// Relative working directory inside the workspace.
    pub cwd: Option<String>,
    /// Extra environment variables passed to the process.
    pub env: Option<BTreeMap<String, String>>,
    /// Inherit non-secret host environment variables (defaults to `false`).
    pub inherit_env: Option<bool>,
    /// TCP ports to expose via Kelson's preview proxy.
    pub expose_ports: Option<Vec<u16>>,
    /// Compute tier hint: `small` (default), `large`, or `gpu` / `gpu:<type>` (requires `approved=true`).
    pub spec_hint: Option<String>,
    /// Optional container image override (Docker backend).
    pub image: Option<String>,
    /// Optional vCPU override (`1..=32`).
    pub vcpu: Option<u32>,
    /// Optional RAM override in MiB (`64..=65536`).
    pub memory_mib: Option<u32>,
    /// Optional GPU type (e.g. `L40S`, `H100`).
    pub gpu_type: Option<String>,
    /// Optional GPU count (`1..=8`).
    pub gpu_count: Option<u32>,
    /// Optional `/dev/shm` size in MiB (`1..=65536`).
    pub shm_size_mib: Option<u32>,
    /// Explicit approval flag required for GPU compute.
    pub approved: Option<bool>,
    /// Network policy: `none` (default), `egress_allowlist`, or `full`.
    pub network: Option<String>,
    /// Host allowlist used when `network` is `egress_allowlist`.
    pub allowed_hosts: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct ProcessListArgs {
    /// Optional workspace identifier filter.
    pub workspace_id: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ProcessLogsArgs {
    /// Background process identifier returned by `process_start`.
    pub proc_id: String,
    /// Only return log entries with `seq > since_seq`.
    pub since_seq: Option<u64>,
    /// Optional maximum number of most-recent entries to return.
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ProcessStopArgs {
    /// Background process identifier returned by `process_start`.
    pub proc_id: String,
    /// Commit filesystem mutations back to the branch on stop (defaults to `true`).
    pub commit: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ComputeExecArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Shell command to execute inside the attached compute sandbox (required if `argv` is omitted).
    #[serde(alias = "command")]
    pub cmd: Option<String>,
    /// Direct executable argv array (alternative to `cmd`).
    pub argv: Option<Vec<String>>,
    /// Branch name (defaults to `main`).
    pub branch: Option<String>,
    /// Relative working directory inside the workspace.
    pub cwd: Option<String>,
    /// Extra environment variables passed to the command.
    pub env: Option<BTreeMap<String, String>>,
    /// Inherit non-secret host environment variables (defaults to `false`).
    pub inherit_env: Option<bool>,
    /// Compute tier hint: `small` (default), `large`, or `gpu` / `gpu:<type>` (requires `approved=true`).
    pub spec_hint: Option<String>,
    /// Optional container image override (Docker backend).
    pub image: Option<String>,
    /// Optional vCPU override (`1..=32`).
    pub vcpu: Option<u32>,
    /// Optional RAM override in MiB (`64..=65536`).
    pub memory_mib: Option<u32>,
    /// Optional GPU type (e.g. `L40S`, `H100`).
    pub gpu_type: Option<String>,
    /// Optional GPU count (`1..=8`).
    pub gpu_count: Option<u32>,
    /// Optional `/dev/shm` size in MiB (`1..=65536`).
    pub shm_size_mib: Option<u32>,
    /// Network policy: `none` (default), `egress_allowlist`, or `full`.
    pub network: Option<String>,
    /// Host allowlist used when `network` is `egress_allowlist`.
    pub allowed_hosts: Option<Vec<String>>,
    /// Execution timeout in milliseconds (default 120000, clamped to 1000..=600000).
    pub timeout_ms: Option<u64>,
    /// Explicit human approval flag required for `spec_hint = "gpu"`.
    pub approved: Option<bool>,
    /// Commit filesystem mutations back to the branch on exit (defaults to `true`).
    pub commit: Option<bool>,
    /// When `commit=false`, retain the staged attachment and return `attachment_id` so it can be
    /// committed later with `compute_staged_commit` or discarded with `compute_staged_discard`.
    pub keep_staged: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ComputeStagedCommitArgs {
    /// Staged compute attachment ID returned by `compute_exec(commit=false, keep_staged=true)`.
    pub attachment_id: String,
    /// Optional commit message.
    pub message: Option<String>,
    /// Release the compute attachment after committing (defaults to `true`).
    pub release: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ComputeStagedDiscardArgs {
    /// Staged compute attachment ID returned by `compute_exec(commit=false, keep_staged=true)`.
    pub attachment_id: String,
    /// Release the compute attachment after discarding (defaults to `true`).
    pub release: Option<bool>,
}

// ---------------------------------------------------------------------------
// Kelson Minimal 4-Tool Code-Mode schemas
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SandboxExecArgs {
    /// Workspace identifier (auto-created if missing).
    pub workspace_id: String,
    /// Branch name (default: `main`).
    pub branch: Option<String>,
    /// POSIX shell command to execute (alternative to `argv`).
    #[serde(alias = "command")]
    pub cmd: Option<String>,
    /// Direct argv array (alternative to `cmd`).
    pub argv: Option<Vec<String>>,
    /// Relative working directory inside the workspace.
    pub cwd: Option<String>,
    /// Environment variables passed to the command.
    pub env: Option<BTreeMap<String, String>>,
    /// Network policy: `none`, `full`, or `allow:host1,host2`.
    pub net_policy: Option<String>,
    /// Optional container image override.
    pub image: Option<String>,
    /// Timeout in milliseconds (1000..=600000).
    pub timeout_ms: Option<u64>,
    /// Optional number of GPUs to request (requires `approved: true`).
    pub gpu_count: Option<u32>,
    /// Explicitly approve GPU or approval-gated compute specs.
    pub approved: Option<bool>,
    /// If true, preview diff without committing.
    pub staged: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceBranchArgs {
    /// Action: `fork`, `fanout`, `rollback`, `merge`, `list`, or `delete`.
    pub action: String,
    /// Workspace identifier (optional for `list` to list all workspaces).
    pub workspace_id: Option<String>,
    /// Source branch (or branch to rollback/delete; default: `main`).
    pub branch: Option<String>,
    /// Target branch name (for `fork`/`merge`), prefix (for `fanout`), or commit/receipt ID (for `rollback`).
    pub target: Option<String>,
    /// Number of branches to create for `fanout` (1..=64).
    pub count: Option<usize>,
    /// Optional historical commit ID for `fork` or `rollback`.
    pub as_of: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct MinimalWorkspaceDiffArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Inspection mode: `stat` (default), `patch`, `read`, or `grep`.
    pub mode: Option<String>,
    /// Target branch (default: `main`).
    pub branch: Option<String>,
    /// Base commit, branch, or receipt ID (optional).
    pub from_ref: Option<String>,
    /// Head commit, branch, or receipt ID (optional).
    pub to_ref: Option<String>,
    /// File path (for `read`) or path prefix filter.
    pub path: Option<String>,
    /// Optional list of path filters.
    pub paths: Option<Vec<String>>,
    /// Regex query (required for `grep`).
    pub query: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WorkspacePolicyToolArgs {
    /// Action: `get`, `set`, or `verify_receipt`.
    pub action: String,
    /// Workspace identifier (required for `get` and `set`).
    pub workspace_id: Option<String>,
    /// Scratch directory prefixes excluded from commits (for `set`).
    #[serde(alias = "scratch_dirs")]
    pub scratch_prefixes: Option<Vec<String>>,
    /// Receipt ID (`rcpt_...`) to verify (for `verify_receipt`).
    pub receipt_id: Option<String>,
    /// Inline signed receipt JSON to verify offline (for `verify_receipt`).
    pub receipt_json: Option<Value>,
}

// ---------------------------------------------------------------------------
// Prompt parameter schemas
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SafeRefactorPromptArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Refactoring goal to accomplish safely.
    pub goal: String,
    /// Base branch name (defaults to `main`).
    pub branch: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ParallelExplorePromptArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Comma-separated or descriptive list of candidate approaches to evaluate in parallel.
    pub approaches: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ReviewPatchPromptArgs {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Base commit version ID.
    pub from_version: String,
    /// Target commit version ID.
    pub to_version: String,
}

// ---------------------------------------------------------------------------
// Core shared operations
// ---------------------------------------------------------------------------

fn exec_list_all(state: &AppState, principal: &AuthPrincipal) -> KelsonResult<Value> {
    authorize_principal(
        state,
        principal,
        AuthRole::Reader,
        None,
        "mcp.workspace_list_all",
    )?;
    let raw_ids: Vec<String> = state
        .ws_store
        .list_workspaces()?
        .into_iter()
        .map(|w| w.0)
        .collect();
    let visible = state.filter_visible_workspaces(principal, raw_ids);
    let mut workspaces = Vec::with_capacity(visible.len());
    for ws_raw in visible {
        let ws_id = WorkspaceId::new(ws_raw);
        let branches = state
            .ws_store
            .list_branches(&ws_id)?
            .into_iter()
            .map(branch_ref_to_dto)
            .collect();
        workspaces.push(WorkspaceSummaryDto {
            workspace_id: ws_id.0,
            branches,
        });
    }
    state.metrics.record_offline_op();
    Ok(json!({ "workspaces": workspaces }))
}

fn exec_create(
    state: &AppState,
    args: WorkspaceCreateArgs,
    principal: &AuthPrincipal,
) -> KelsonResult<Value> {
    let ws = match args.workspace_id.as_deref() {
        Some(s) if !s.is_empty() => {
            validate_identifier("workspace_id", s, false)?;
            authorize_principal(
                state,
                principal,
                AuthRole::Writer,
                Some(s),
                "mcp.workspace_create",
            )?;
            WorkspaceId::new(s)
        }
        _ => {
            authorize_principal(
                state,
                principal,
                AuthRole::Writer,
                None,
                "mcp.workspace_create",
            )?;
            if !principal.has_wildcard_workspaces() || principal.scope_owner.is_some() {
                return Err(KelsonError::InvalidArgument(
                    "forbidden: scoped principal must specify an authorized workspace_id"
                        .to_string(),
                ));
            }
            let generated = WorkspaceId::generate();
            authorize_principal(
                state,
                principal,
                AuthRole::Writer,
                Some(generated.as_str()),
                "mcp.workspace_create",
            )?;
            generated
        }
    };
    state.check_workspace_count_quota_for(&principal.subject)?;
    let commit = state.ws_store.create_workspace(Some(ws))?;
    state.notify_workspace_mutated_bytes(&principal.subject, &commit.workspace_id, 0);
    state.metrics.record_offline_op();
    state.metrics.record_workspace_commit();
    Ok(json!({
        "workspace_id": commit.workspace_id,
        "branch": "main",
        "head": commit.id,
    }))
}

fn exec_branches(state: &AppState, args: WorkspaceBranchesArgs) -> KelsonResult<Value> {
    let (ws, _) = parse_ws_and_branch(&args.workspace_id, None)?;
    let branches: Vec<BranchRefDto> = state
        .ws_store
        .list_branches(&ws)?
        .into_iter()
        .map(branch_ref_to_dto)
        .collect();
    state.metrics.record_offline_op();
    Ok(json!({ "workspace_id": ws, "branches": branches }))
}

fn exec_log(state: &AppState, args: WorkspaceLogArgs) -> KelsonResult<Value> {
    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, args.branch.as_deref())?;
    let limit = args
        .limit
        .unwrap_or(DEFAULT_LOG_LIMIT)
        .clamp(1, MAX_LOG_LIMIT);
    let head = state.ws_store.head(&ws, &branch)?;
    let commits: Vec<CommitSummaryDto> = state
        .ws_store
        .commit_log(&ws, &head, limit)?
        .into_iter()
        .map(commit_to_dto)
        .collect();
    state.metrics.record_offline_op();
    Ok(json!({ "workspace_id": ws, "branch": branch, "commits": commits }))
}

fn exec_read(state: &AppState, args: WorkspaceReadArgs) -> KelsonResult<Value> {
    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, args.branch.as_deref())?;
    let ver = resolve_version(state, &ws, &branch, args.at.as_deref())?;
    let content = state.ws_store.read_text(&ws, &ver, &args.path)?;
    state.metrics.record_offline_op();
    Ok(json!({ "version": ver, "branch": branch, "path": args.path, "content": content }))
}

fn exec_list(state: &AppState, args: WorkspaceListArgs) -> KelsonResult<Value> {
    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, args.branch.as_deref())?;
    let dir = args.dir.as_deref().unwrap_or("");
    let rec = args.recursive.unwrap_or(true);
    let ver = resolve_version(state, &ws, &branch, args.at.as_deref())?;
    let files = state.ws_store.list(&ws, &ver, dir, rec)?;
    state.metrics.record_offline_op();
    Ok(json!({ "version": ver, "branch": branch, "files": files }))
}

fn exec_glob(state: &AppState, args: WorkspaceGlobArgs) -> KelsonResult<Value> {
    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, args.branch.as_deref())?;
    let ver = resolve_version(state, &ws, &branch, args.at.as_deref())?;
    let files = state.ws_store.glob(&ws, &ver, &args.pattern)?;
    state.metrics.record_offline_op();
    Ok(json!({ "version": ver, "branch": branch, "files": files }))
}

fn exec_grep(state: &AppState, args: WorkspaceGrepArgs) -> KelsonResult<Value> {
    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, args.branch.as_deref())?;
    let smart_case = args.smart_case.unwrap_or(false);
    let ver = resolve_version(state, &ws, &branch, args.at.as_deref())?;
    let matches = state.ws_store.grep(
        &ws,
        &ver,
        &args.pattern,
        GrepOptions {
            smart_case,
            paths: args.paths,
            max_matches: Some(500),
            ..Default::default()
        },
    )?;
    state.metrics.record_offline_op();
    Ok(json!({ "version": ver, "branch": branch, "matches": matches }))
}

fn exec_write(state: &AppState, args: WorkspaceWriteArgs, subject: &str) -> KelsonResult<Value> {
    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, args.branch.as_deref())?;
    let written_bytes = args.content.len() as u64;
    let msg = args.message.as_deref().unwrap_or("mcp write");
    let executable = args.executable.unwrap_or(false);
    let (c, generation) = commit_with_retry_mcp(&state.ws_store, &ws, &branch, msg, |tx| {
        let norm = normalize_rel_path(&args.path)?;
        if state.has_quota_enforcer() && tx.policy().classify(&norm) != SubtreeClass::ScratchBlock {
            let current_bytes: u64 = tx.working_tree().files.values().map(|e| e.size).sum();
            let existing_bytes: u64 = tx
                .working_tree()
                .files
                .get(&norm)
                .map(|e| e.size)
                .unwrap_or(0);
            let projected = current_bytes
                .saturating_sub(existing_bytes)
                .saturating_add(written_bytes);
            state.check_workspace_bytes_projected_for(subject, ws.as_str(), projected)?;
        }
        tx.write(&norm, args.content.as_bytes(), executable)
    })?;
    state.notify_workspace_mutated(subject, &ws, &c.id);
    state.notify_branch_changed(&ws, &branch, &c.id, generation, true);
    state.metrics.record_offline_op();
    state.metrics.record_workspace_write();
    state.record_usage(UsageEvent {
        subject: subject.to_string(),
        workspace_id: Some(ws.0.clone()),
        kind: "workspace.write".to_string(),
        duration_ms: 0,
        bytes: written_bytes,
        ..Default::default()
    });
    Ok(json!({ "branch": branch, "commit": c.id, "tree_hash": c.tree_hash }))
}

fn exec_edit(state: &AppState, args: WorkspaceEditArgs, subject: &str) -> KelsonResult<Value> {
    if args.old_text.is_empty() {
        return Err(KelsonError::InvalidArgument(
            "old_text must not be empty".to_string(),
        ));
    }
    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, args.branch.as_deref())?;
    let delta = args.new_text.len().saturating_sub(args.old_text.len()) as u64;
    if delta > 0 {
        state.check_workspace_bytes_quota_for(subject, &ws, &branch, delta)?;
    }
    let replace_all = args.replace_all.unwrap_or(false);
    let (c, generation) = commit_with_retry_mcp(&state.ws_store, &ws, &branch, "mcp edit", |tx| {
        let resolved = tx
            .working_tree()
            .resolve_path(&args.path, false, false)
            .map_err(|e| match e {
                FsResolveError::NotFound(m) => KelsonError::NotFound(m),
                other => KelsonError::InvalidArgument(other.to_string()),
            })?;
        if resolved.kind == ResolvedKind::Directory {
            return Err(KelsonError::InvalidArgument(format!(
                "is_directory: {}",
                args.path
            )));
        }
        if resolved.kind == ResolvedKind::Symlink {
            return Err(KelsonError::InvalidArgument(format!(
                "cannot edit symlink: {}",
                resolved.path
            )));
        }
        let entry = resolved
            .entry
            .ok_or_else(|| KelsonError::NotFound(args.path.clone()))?;
        if entry.is_symlink() {
            return Err(KelsonError::InvalidArgument(format!(
                "cannot edit symlink: {}",
                resolved.path
            )));
        }
        let bytes = tx.cas().get_bytes(&entry.blob_hash)?;
        let text = String::from_utf8(bytes)
            .map_err(|e| KelsonError::InvalidArgument(format!("file is not valid UTF-8: {e}")))?;
        let matches = text.matches(&args.old_text).count();
        if matches == 0 {
            return Err(KelsonError::InvalidArgument(format!(
                "old_text not found in {}",
                args.path
            )));
        }
        if !replace_all && matches > 1 {
            return Err(KelsonError::InvalidArgument(format!(
                "old_text matched {matches} times in {}; pass replace_all=true or provide more context",
                args.path
            )));
        }
        let replace_count = if replace_all { matches } else { 1 };
        let removed_bytes = replace_count
            .checked_mul(args.old_text.len())
            .ok_or_else(|| {
                KelsonError::InvalidArgument("edit replacement size overflow".to_string())
            })?;
        let added_bytes = replace_count
            .checked_mul(args.new_text.len())
            .ok_or_else(|| {
                KelsonError::InvalidArgument(format!(
                    "edited file {} exceeds MAX_FILE_BYTES ({MAX_FILE_BYTES})",
                    args.path
                ))
            })?;
        let final_len = text
            .len()
            .checked_sub(removed_bytes)
            .and_then(|base| base.checked_add(added_bytes))
            .ok_or_else(|| {
                KelsonError::InvalidArgument(format!(
                    "edited file {} exceeds MAX_FILE_BYTES ({MAX_FILE_BYTES})",
                    args.path
                ))
            })?;
        if final_len > MAX_FILE_BYTES {
            return Err(KelsonError::InvalidArgument(format!(
                "edited file {} exceeds MAX_FILE_BYTES ({final_len} > {MAX_FILE_BYTES})",
                args.path
            )));
        }
        if state.has_quota_enforcer() {
            let current_total: u64 = tx.working_tree().files.values().map(|e| e.size).sum();
            let projected_total = current_total
                .saturating_sub(entry.size)
                .saturating_add(final_len as u64);
            state.check_workspace_bytes_projected_for(subject, ws.as_str(), projected_total)?;
        }
        let updated = if replace_all {
            text.replace(&args.old_text, &args.new_text)
        } else {
            text.replacen(&args.old_text, &args.new_text, 1)
        };
        tx.write_with_mode(&resolved.path, updated.as_bytes(), entry.mode)
    })?;
    state.notify_workspace_mutated(subject, &ws, &c.id);
    state.notify_branch_changed(&ws, &branch, &c.id, generation, true);
    state.metrics.record_offline_op();
    state.metrics.record_workspace_write();
    Ok(json!({ "branch": branch, "commit": c.id }))
}

fn exec_remove(state: &AppState, args: WorkspaceRemoveArgs, subject: &str) -> KelsonResult<Value> {
    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, args.branch.as_deref())?;
    let recursive = args.recursive.unwrap_or(false);
    let force = args.force.unwrap_or(false);
    let mut removed = false;
    let (c, generation) =
        commit_with_retry_mcp(&state.ws_store, &ws, &branch, "mcp remove", |tx| {
            removed = tx.rm_opts(&args.path, recursive, force)?;
            Ok(())
        })?;
    if removed {
        state.notify_workspace_mutated(subject, &ws, &c.id);
    }
    state.notify_branch_changed(&ws, &branch, &c.id, generation, true);
    state.metrics.record_offline_op();
    state.metrics.record_workspace_write();
    Ok(json!({ "branch": branch, "commit": c.id, "removed": removed }))
}

fn exec_rename(state: &AppState, args: WorkspaceRenameArgs) -> KelsonResult<Value> {
    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, args.branch.as_deref())?;
    let (c, generation) =
        commit_with_retry_mcp(&state.ws_store, &ws, &branch, "mcp rename", |tx| {
            tx.rename(&args.source, &args.destination)
        })?;
    state.notify_branch_changed(&ws, &branch, &c.id, generation, true);
    state.metrics.record_offline_op();
    state.metrics.record_workspace_write();
    Ok(json!({ "branch": branch, "commit": c.id }))
}

fn exec_mkdir(state: &AppState, args: WorkspaceMkdirArgs) -> KelsonResult<Value> {
    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, args.branch.as_deref())?;
    let recursive = args.recursive.unwrap_or(true);
    let (c, generation) =
        commit_with_retry_mcp(&state.ws_store, &ws, &branch, "mcp mkdir", |tx| {
            tx.mkdir(&args.path, recursive)
        })?;
    state.notify_branch_changed(&ws, &branch, &c.id, generation, true);
    state.metrics.record_offline_op();
    state.metrics.record_workspace_write();
    Ok(json!({ "branch": branch, "commit": c.id }))
}

async fn exec_delete_branch(
    state: &AppState,
    args: WorkspaceDeleteBranchArgs,
) -> KelsonResult<Value> {
    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, Some(&args.branch))?;
    if branch == BranchName::main_branch() {
        return Err(KelsonError::InvalidArgument(
            "cannot delete protected branch 'main'".to_string(),
        ));
    }
    let state_bg = state.clone();
    let ws_bg = ws.clone();
    let br_bg = branch.clone();
    let (bref, _) = run_blocking_mcp(move || state_bg.ws_store.get_branch(&ws_bg, &br_bg)).await?;
    state.cancel_ptys_for_target(&ws, Some(&branch));
    state
        .processes
        .stop_for_target(&ws, Some(&branch), &state.compute)
        .await;
    state
        .release_manual_guards_for_target(&ws, Some(&branch))
        .await;
    let _ = state.leases.evict(&ws, Some(&branch)).await;
    let state_bg = state.clone();
    let ws_bg = ws.clone();
    let br_bg = branch.clone();
    let bref_bg = bref.clone();
    let deleted = run_blocking_mcp(move || {
        let deleted = state_bg.ws_store.delete_branch(&ws_bg, &br_bg)?;
        if deleted {
            state_bg.delete_workspace_scratch(&ws_bg, std::slice::from_ref(&bref_bg));
        }
        Ok(deleted)
    })
    .await?;
    if !deleted {
        return Err(KelsonError::NotFound(format!("branch {ws}:{branch}")));
    }
    state.notify_branch_deleted(&ws, &branch, bref.generation);
    state.metrics.record_offline_op();
    Ok(json!({ "workspace_id": ws, "branch": branch, "deleted": true }))
}

fn exec_diff(state: &AppState, args: WorkspaceDiffArgs) -> KelsonResult<Value> {
    let (ws, _) = parse_ws_and_branch(&args.workspace_id, None)?;
    let diff = state
        .ws_store
        .diff(&ws, &VersionId::new(args.from), &VersionId::new(args.to))?;
    state.metrics.record_offline_op();
    Ok(json!({ "unified_diff": diff }))
}

fn exec_patch(state: &AppState, args: WorkspaceDiffArgs) -> KelsonResult<Value> {
    let (ws, _) = parse_ws_and_branch(&args.workspace_id, None)?;
    let patch =
        state
            .ws_store
            .diff_git_patch(&ws, &VersionId::new(args.from), &VersionId::new(args.to))?;
    state.metrics.record_offline_op();
    Ok(json!({ "patch": patch }))
}

fn exec_fork(
    state: &AppState,
    args: WorkspaceForkArgs,
    principal: &AuthPrincipal,
) -> KelsonResult<Value> {
    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, args.branch.as_deref())?;
    authorize_principal(
        state,
        principal,
        AuthRole::Writer,
        Some(&ws.0),
        "mcp.workspace_fork",
    )?;
    let ver = resolve_version(state, &ws, &branch, args.as_of.as_deref())?;
    state.metrics.record_offline_op();
    if let Some(new_branch_s) = args.new_branch.as_deref().filter(|s| !s.is_empty()) {
        validate_identifier("branch", new_branch_s, true)?;
        let new_branch = BranchName::new(new_branch_s);
        let bref = state.ws_store.fork_branch(&ws, &ver, &new_branch)?;
        state.notify_branch_changed(&ws, &new_branch, &bref.head, bref.generation, true);
        Ok(json!({ "branch": bref.branch, "head": bref.head }))
    } else {
        if !principal.has_wildcard_workspaces() || principal.scope_owner.is_some() {
            return Err(KelsonError::InvalidArgument(
                "forbidden: scoped principal cannot fork into an arbitrary new workspace"
                    .to_string(),
            ));
        }
        let dst_id = WorkspaceId::generate();
        authorize_principal(
            state,
            principal,
            AuthRole::Writer,
            Some(dst_id.as_str()),
            "mcp.workspace_fork",
        )?;
        state.check_workspace_count_quota_for(&principal.subject)?;
        if state.has_quota_enforcer() {
            let src_bytes: u64 = state
                .ws_store
                .load_tree_at(&ws, &ver)?
                .files
                .values()
                .map(|e| e.size)
                .sum();
            state.check_workspace_bytes_projected_for(
                &principal.subject,
                dst_id.as_str(),
                src_bytes,
            )?;
        }
        let (dst, commit) = state.ws_store.fork_workspace(&ws, &ver, Some(dst_id))?;
        state.notify_workspace_mutated(&principal.subject, &dst, &commit.id);
        Ok(json!({ "workspace_id": dst, "head": commit.id }))
    }
}

fn exec_fanout(state: &AppState, args: WorkspaceFanoutArgs, subject: &str) -> KelsonResult<Value> {
    let (ws, source_branch) =
        parse_ws_and_branch(&args.workspace_id, args.source_branch.as_deref())?;
    state.check_workspace_bytes_quota_for(subject, &ws, &source_branch, 0)?;
    let as_of_ver = args
        .as_of
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(VersionId::new);
    let created = state.ws_store.fanout_branches(
        &ws,
        &source_branch,
        args.count,
        &args.prefix,
        as_of_ver.as_ref(),
        Actor::Model,
    )?;
    let source_version_id = created
        .first()
        .map(|(_, v)| v.0.clone())
        .unwrap_or_default();
    let mut items = Vec::with_capacity(created.len());
    for (br, ver) in created {
        state.notify_branch_changed(&ws, &br, &ver, 0, true);
        items.push(FanoutBranchItem {
            branch: br.0,
            head_version_id: ver.0,
        });
    }
    state.metrics.record_offline_op();
    let resp = FanoutBranchesResponse {
        workspace_id: ws.0,
        source_branch: source_branch.0,
        source_version_id,
        branches: items,
    };
    serde_json::to_value(resp).map_err(|e| KelsonError::Internal(e.to_string()))
}

fn exec_compare(state: &AppState, args: WorkspaceCompareArgs) -> KelsonResult<Value> {
    let (ws, base_branch) = parse_ws_and_branch(&args.workspace_id, Some(&args.base_branch))?;
    validate_identifier("head_branch", &args.head_branch, true)?;
    let head_branch = BranchName::new(args.head_branch);
    let summary = state
        .ws_store
        .compare_branches(&ws, &base_branch, &head_branch)?;
    state.metrics.record_offline_op();
    let total_changed_files = summary.total_changed_files();
    let can_fast_forward = summary.can_fast_forward();
    let resp = CompareBranchesResponse {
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
    };
    serde_json::to_value(resp).map_err(|e| KelsonError::Internal(e.to_string()))
}

fn exec_merge(state: &AppState, args: WorkspaceMergeArgs, subject: &str) -> KelsonResult<Value> {
    let (ws, _) = parse_ws_and_branch(&args.workspace_id, None)?;
    validate_identifier("branch", &args.ours, true)?;
    validate_identifier("branch", &args.theirs, true)?;
    let ours_branch = BranchName::new(args.ours);
    let theirs_branch = BranchName::new(args.theirs);
    let base_ver = args
        .base
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(VersionId::new);
    let prev_head = if state.has_quota_enforcer() {
        Some(state.ws_store.head(&ws, &ours_branch)?)
    } else {
        None
    };
    let (commit, generation, outcome) = state.ws_store.merge_branches_auto_with_generation(
        &ws,
        base_ver.as_ref(),
        &ours_branch,
        &theirs_branch,
        Provenance::model(None, None),
    )?;
    if state.has_quota_enforcer() {
        let merged_bytes: u64 = state
            .ws_store
            .load_tree(&commit.tree_hash)?
            .files
            .values()
            .map(|e| e.size)
            .sum();
        if let Err(err) =
            state.check_workspace_bytes_projected_for(subject, ws.as_str(), merged_bytes)
        {
            if let Some(ref prev) = prev_head {
                let _ = state
                    .ws_store
                    .rollback_branch(&ws, &ours_branch, prev, Some(&commit.id));
            }
            return Err(err);
        }
    }
    state.notify_workspace_mutated(subject, &ws, &commit.id);
    state.notify_branch_changed(&ws, &ours_branch, &commit.id, generation, true);
    state.metrics.record_offline_op();
    state.metrics.record_workspace_commit();
    let conflicts: Vec<MergeConflictDto> = outcome
        .conflicts
        .into_iter()
        .map(|c| MergeConflictDto {
            path: c.path,
            reason: c.reason,
        })
        .collect();
    Ok(json!({
        "commit": commit.id,
        "clean": conflicts.is_empty(),
        "conflicts": conflicts,
    }))
}

fn exec_rollback(
    state: &AppState,
    args: WorkspaceRollbackArgs,
    subject: &str,
) -> KelsonResult<Value> {
    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, args.branch.as_deref())?;
    let target_raw = args.target_commit.trim();
    validate_identifier("target_commit", target_raw, false)?;
    let target_ver = VersionId::new(target_raw);
    let expected_ver = match args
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
    if state.has_quota_enforcer() {
        let target_tree = state.ws_store.load_tree_at(&ws, &target_ver)?;
        let target_bytes: u64 = target_tree.files.values().map(|e| e.size).sum();
        state.check_workspace_bytes_projected_for(subject, ws.as_str(), target_bytes)?;
    }
    let res = state
        .ws_store
        .rollback_branch(&ws, &branch, &target_ver, expected_ver.as_ref())?;
    state.notify_workspace_mutated(subject, &ws, &res.new_head);
    let generation = state
        .ws_store
        .get_branch(&ws, &branch)
        .map(|(b, _)| b.generation)
        .unwrap_or(0);
    state.notify_branch_changed(&ws, &branch, &res.new_head, generation, true);
    state.metrics.record_offline_op();
    state.metrics.record_workspace_commit();
    state.record_audit_best_effort(
        "workspace.rollback",
        Actor::Model,
        None,
        Some(&ws),
        json!({
            "subject": subject,
            "branch": branch.0,
            "previous_head": res.previous_head.0,
            "new_head": res.new_head.0,
        }),
    );
    let resp = WorkspaceRollbackResponse {
        workspace_id: ws.0,
        branch: branch.0,
        previous_head: res.previous_head.0,
        new_head: res.new_head.0,
    };
    serde_json::to_value(resp).map_err(|e| KelsonError::Internal(e.to_string()))
}

fn exec_policy_get(state: &AppState, args: WorkspacePolicyGetArgs) -> KelsonResult<Value> {
    let (ws, _) = parse_ws_and_branch(&args.workspace_id, None)?;
    if state.ws_store.list_branches(&ws)?.is_empty() {
        return Err(KelsonError::NotFound(format!("workspace {ws}")));
    }
    let (policy, is_default) = state.ws_store.get_subtree_policy_with_status(&ws)?;
    state.metrics.record_offline_op();
    let resp = WorkspacePolicyResponse {
        workspace_id: ws.0,
        scratch_prefixes: extract_scratch_prefixes(&policy),
        is_default,
    };
    serde_json::to_value(resp).map_err(|e| KelsonError::Internal(e.to_string()))
}

async fn exec_policy_set(
    state: &AppState,
    args: WorkspacePolicySetArgs,
    subject: &str,
) -> KelsonResult<Value> {
    let (ws, _) = parse_ws_and_branch(&args.workspace_id, None)?;
    let policy = subtree_policy_from_prefixes(&args.scratch_prefixes)?;
    let scratch_prefixes = extract_scratch_prefixes(&policy);
    let state_bg = state.clone();
    let ws_bg = ws.clone();
    run_blocking_mcp(move || {
        if state_bg.ws_store.list_branches(&ws_bg)?.is_empty() {
            return Err(KelsonError::NotFound(format!("workspace {ws_bg}")));
        }
        state_bg.ws_store.set_subtree_policy(&ws_bg, &policy)?;
        state_bg.prune_workspace_scratch(&ws_bg);
        Ok(())
    })
    .await?;
    let _ = state.leases.evict(&ws, None).await;
    state.metrics.record_offline_op();
    state.record_audit_best_effort(
        "workspace.policy.update",
        Actor::Model,
        None,
        Some(&ws),
        json!({
            "subject": subject,
            "scratch_prefixes": scratch_prefixes,
        }),
    );
    let resp = WorkspacePolicyResponse {
        workspace_id: ws.0,
        scratch_prefixes,
        is_default: false,
    };
    serde_json::to_value(resp).map_err(|e| KelsonError::Internal(e.to_string()))
}

async fn exec_workspace_delete(state: &AppState, args: WorkspaceDeleteArgs) -> KelsonResult<Value> {
    let (ws, _) = parse_ws_and_branch(&args.workspace_id, None)?;
    let state_bg = state.clone();
    let ws_bg = ws.clone();
    let branches = run_blocking_mcp(move || state_bg.ws_store.list_branches(&ws_bg)).await?;
    if branches.is_empty() {
        return Err(KelsonError::NotFound(format!("workspace {ws}")));
    }
    state.cancel_ptys_for_target(&ws, None);
    state
        .processes
        .stop_for_target(&ws, None, &state.compute)
        .await;
    state.release_manual_guards_for_target(&ws, None).await;
    let _ = state.leases.evict(&ws, None).await;
    let state_bg = state.clone();
    let ws_bg = ws.clone();
    let branches_bg = branches.clone();
    let removed = run_blocking_mcp(move || {
        let removed = state_bg.ws_store.delete_workspace(&ws_bg)?;
        state_bg.delete_workspace_scratch(&ws_bg, &branches_bg);
        state_bg.prune_workspace_scratch(&ws_bg);
        state_bg.notify_workspace_deleted(&ws_bg);
        Ok(removed)
    })
    .await?;
    for b in &branches {
        state.notify_branch_deleted(&ws, &b.branch, b.generation);
    }
    state.metrics.record_offline_op();
    Ok(json!({
        "workspace_id": ws,
        "deleted": true,
        "branches_removed": removed,
    }))
}

fn exec_fs_batch(state: &AppState, args: FsBatchArgs, subject: &str) -> KelsonResult<Value> {
    if args.ops.is_empty() {
        return Err(KelsonError::InvalidArgument(
            "ops must not be empty".to_string(),
        ));
    }
    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, args.branch.as_deref())?;
    let ops_count = args.ops.len();
    let msg = args
        .message
        .unwrap_or_else(|| format!("mcp fs_batch ({ops_count} ops)"));

    enum PreparedMcpBatchOp {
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

    // Decode and validate all payloads upfront so quota checks run BEFORE writing any CAS blobs.
    let mut prepared = Vec::with_capacity(ops_count);
    let mut batch_added: u64 = 0;
    for op in args.ops {
        match op {
            McpBatchOp::Write {
                path,
                content,
                content_b64,
                executable,
            } => {
                let bytes = if let Some(b64) = content_b64 {
                    BASE64.decode(b64.as_bytes()).map_err(|e| {
                        KelsonError::InvalidArgument(format!("bad base64 for {path}: {e}"))
                    })?
                } else if let Some(text) = content {
                    text.as_bytes().to_vec()
                } else {
                    return Err(KelsonError::InvalidArgument(format!(
                        "write op for {path} requires content or content_b64"
                    )));
                };
                if bytes.len() > MAX_FILE_BYTES {
                    return Err(KelsonError::InvalidArgument(format!(
                        "file {path} exceeds MAX_FILE_BYTES ({} > {MAX_FILE_BYTES})",
                        bytes.len()
                    )));
                }
                batch_added = batch_added.saturating_add(bytes.len() as u64);
                prepared.push(PreparedMcpBatchOp::Write {
                    path,
                    bytes,
                    executable: executable.unwrap_or(false),
                });
            }
            McpBatchOp::Delete {
                path,
                recursive,
                force,
            } => prepared.push(PreparedMcpBatchOp::Delete {
                path,
                recursive: recursive.unwrap_or(false),
                force: force.unwrap_or(false),
            }),
            McpBatchOp::Mkdir { path, recursive } => prepared.push(PreparedMcpBatchOp::Mkdir {
                path,
                recursive: recursive.unwrap_or(true),
            }),
            McpBatchOp::Rename {
                source,
                destination,
            } => prepared.push(PreparedMcpBatchOp::Rename {
                source,
                destination,
            }),
            McpBatchOp::Symlink { path, target } => {
                prepared.push(PreparedMcpBatchOp::Symlink { path, target })
            }
        }
    }

    let (commit, generation) = commit_with_retry_mcp(&state.ws_store, &ws, &branch, &msg, |tx| {
        if state.has_quota_enforcer() {
            // Simulate projected workspace bytes BEFORE invoking `tx.write` so quota violations
            // write zero orphaned blobs into CAS.
            let mut sim_sizes: HashMap<String, u64> = tx
                .working_tree()
                .files
                .iter()
                .map(|(p, e)| (p.clone(), e.size))
                .collect();
            let policy = tx.policy().clone();
            for op in &prepared {
                match op {
                    PreparedMcpBatchOp::Write { path, bytes, .. } => {
                        if let Ok(target) = resolve_write_path_mcp(tx.working_tree(), path)
                            && policy.classify(&target) != SubtreeClass::ScratchBlock
                        {
                            sim_sizes.insert(target, bytes.len() as u64);
                        }
                    }
                    PreparedMcpBatchOp::Delete {
                        path, recursive, ..
                    } => {
                        if let Ok(target) = tx.working_tree().resolve_target_allow_missing(path) {
                            sim_sizes.remove(&target);
                            if *recursive {
                                let prefix = format!("{target}/");
                                sim_sizes.retain(|k, _| !k.starts_with(&prefix));
                            }
                        }
                    }
                    PreparedMcpBatchOp::Symlink { path, target } => {
                        if let Ok(norm) = tx.working_tree().resolve_target_allow_missing(path)
                            && policy.classify(&norm) != SubtreeClass::ScratchBlock
                        {
                            sim_sizes.insert(norm, target.len() as u64);
                        }
                    }
                    PreparedMcpBatchOp::Rename {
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
                    PreparedMcpBatchOp::Mkdir { .. } => {}
                }
            }
            let projected_bytes: u64 = sim_sizes.values().sum();
            state.check_workspace_bytes_projected_for(subject, ws.as_str(), projected_bytes)?;
        }

        for op in &prepared {
            match op {
                PreparedMcpBatchOp::Write {
                    path,
                    bytes,
                    executable,
                } => {
                    let target = resolve_write_path_mcp(tx.working_tree(), path)?;
                    tx.write(&target, bytes, *executable)?;
                }
                PreparedMcpBatchOp::Delete {
                    path,
                    recursive,
                    force,
                } => {
                    let target = match tx.working_tree().resolve_target_allow_missing(path) {
                        Ok(t) => t,
                        Err(FsResolveError::NotDirectory(_)) if *force => {
                            continue;
                        }
                        Err(e) => return Err(KelsonError::InvalidArgument(e.to_string())),
                    };
                    if target.is_empty() {
                        return Err(KelsonError::InvalidArgument(
                            "cannot remove workspace root".to_string(),
                        ));
                    }
                    tx.rm_opts(&target, *recursive, *force)?;
                }
                PreparedMcpBatchOp::Mkdir { path, recursive } => {
                    let target = tx
                        .working_tree()
                        .resolve_target_allow_missing(path)
                        .map_err(|e| KelsonError::InvalidArgument(e.to_string()))?;
                    if !target.is_empty() {
                        tx.mkdir(&target, *recursive)?;
                    }
                }
                PreparedMcpBatchOp::Rename {
                    source,
                    destination,
                } => {
                    let src = tx
                        .working_tree()
                        .resolve_target_allow_missing(source)
                        .map_err(|e| KelsonError::InvalidArgument(e.to_string()))?;
                    let dst = tx
                        .working_tree()
                        .resolve_target_allow_missing(destination)
                        .map_err(|e| KelsonError::InvalidArgument(e.to_string()))?;
                    tx.rename(&src, &dst)?;
                }
                PreparedMcpBatchOp::Symlink { path, target } => {
                    let norm = tx
                        .working_tree()
                        .resolve_target_allow_missing(path)
                        .map_err(|e| KelsonError::InvalidArgument(e.to_string()))?;
                    tx.write_symlink(&norm, target)?;
                }
            }
        }
        let has_symlink_or_rename = prepared.iter().any(|op| {
            matches!(
                op,
                PreparedMcpBatchOp::Symlink { .. } | PreparedMcpBatchOp::Rename { .. }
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
                validate_all_symlink_chains(&symlinks)?;
            }
        }
        if state.has_quota_enforcer() {
            let total_bytes: u64 = tx.working_tree().files.values().map(|e| e.size).sum();
            state.check_workspace_bytes_projected_for(subject, ws.as_str(), total_bytes)?;
        }
        Ok(())
    })?;
    state.notify_workspace_mutated(subject, &ws, &commit.id);
    state.notify_branch_changed(&ws, &branch, &commit.id, generation, true);
    state.metrics.record_offline_op();
    state.metrics.record_workspace_write();
    state.record_usage(UsageEvent {
        subject: subject.to_string(),
        workspace_id: Some(ws.0.clone()),
        kind: "workspace.batch".to_string(),
        duration_ms: 0,
        bytes: batch_added,
        ..Default::default()
    });
    Ok(json!({
        "workspace_id": ws,
        "branch": branch,
        "version": commit.id,
        "generation": generation,
        "ops_applied": ops_count,
    }))
}

fn exec_fs_stat(state: &AppState, args: FsStatArgs) -> KelsonResult<Value> {
    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, args.branch.as_deref())?;
    let ver = resolve_version(state, &ws, &branch, args.at.as_deref())?;
    let tree = state.ws_store.load_tree_at(&ws, &ver)?;
    state.metrics.record_offline_op();
    match tree.resolve_path(
        &args.path,
        args.follow_symlinks.unwrap_or(false),
        args.no_follow_final.unwrap_or(false),
    ) {
        Ok(resolved) => {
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
            Ok(json!({
                "exists": true,
                "version": ver,
                "branch": branch,
                "path": args.path,
                "resolved_path": resolved.path,
                "kind": resolved.kind,
                "size": size,
                "hash": blob_hash,
                "blob_hash": blob_hash,
                "mtime_ms": mtime_ms,
                "executable": executable,
                "symlink_target": symlink_target,
            }))
        }
        Err(kelson_fs::FsResolveError::NotFound(_)) => Ok(json!({
            "exists": false,
            "version": ver,
            "branch": branch,
            "path": args.path,
            "kind": Value::Null,
            "size": 0,
            "hash": Value::Null,
        })),
        Err(e) => Err(KelsonError::InvalidArgument(e.to_string())),
    }
}

async fn exec_process_start(
    state: &AppState,
    args: ProcessStartArgs,
    principal: &AuthPrincipal,
) -> KelsonResult<Value> {
    let command = if let Some(argv) = args.argv {
        if argv.is_empty() {
            return Err(KelsonError::InvalidArgument(
                "argv must not be empty".to_string(),
            ));
        }
        ExecCommand::Argv(argv)
    } else if let Some(cmd) = args.command {
        ExecCommand::Shell(cmd)
    } else {
        return Err(KelsonError::InvalidArgument(
            "either command or argv must be provided".to_string(),
        ));
    };

    let cwd = match args.cwd {
        Some(c) if !c.trim().is_empty() => Some(normalize_dir_path(&c)?),
        _ => None,
    };

    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, args.branch.as_deref())?;
    let explicit_network = args.network.clone();
    let spec = build_mcp_compute_spec(
        &ws,
        args.spec_hint.as_deref(),
        args.image,
        args.vcpu,
        args.memory_mib,
        args.gpu_type,
        args.gpu_count,
        args.shm_size_mib,
        args.network.as_deref(),
        args.allowed_hosts,
    )?;
    let approved = args.approved.unwrap_or(false);
    check_compute_approval_mcp(state, principal, &spec, approved, "mcp.process_start")?;
    validate_network_policy_for_backend_mcp(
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
            return Err(e);
        }
    };
    let mut start_guard = McpAttachmentDropGuard {
        compute: Arc::clone(&state.compute),
        attachment_id: Some(att.attachment_id),
        _in_use: Some(in_use),
    };
    state.metrics.record_attach(att.attach_ms);

    let (attachment_id, in_use) = start_guard.disarm();
    let summary = state
        .processes
        .start(
            &state.compute,
            StartProcessParams {
                workspace_id: ws,
                branch,
                attachment_id: attachment_id.expect("armed"),
                in_use: in_use.expect("armed"),
                command,
                cwd,
                env: args.env.unwrap_or_default(),
                inherit_env: args.inherit_env.unwrap_or(false),
                expose_ports: args.expose_ports.unwrap_or_default(),
                owner: Some(owner_partition_key(principal)),
                term_grace: Some(process_term_grace(is_gpu)),
            },
        )
        .await?;
    serde_json::to_value(&summary).map_err(|e| KelsonError::Internal(e.to_string()))
}

fn exec_process_list(
    state: &AppState,
    args: ProcessListArgs,
    principal: &AuthPrincipal,
) -> KelsonResult<Value> {
    let ws_filter = args
        .workspace_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    authorize_principal(
        state,
        principal,
        AuthRole::Reader,
        ws_filter,
        "mcp.process_list",
    )?;
    let raw = state.processes.list(ws_filter);
    let mut ws_ids: Vec<String> = raw.iter().map(|p| p.workspace_id.clone()).collect();
    ws_ids.sort();
    ws_ids.dedup();
    let visible: HashSet<String> = state
        .filter_visible_workspaces(principal, ws_ids)
        .into_iter()
        .collect();
    let processes: Vec<_> = raw
        .into_iter()
        .filter(|p| visible.contains(&p.workspace_id))
        .collect();
    Ok(json!({ "processes": processes }))
}

fn exec_process_logs(
    state: &AppState,
    args: ProcessLogsArgs,
    principal: &AuthPrincipal,
) -> KelsonResult<Value> {
    let proc = state
        .processes
        .get(&args.proc_id)
        .ok_or_else(|| KelsonError::NotFound(format!("process {}", args.proc_id)))?;
    authorize_principal(
        state,
        principal,
        AuthRole::Reader,
        Some(proc.workspace_id.as_str()),
        "mcp.process_logs",
    )?;
    let mut snapshot = proc.snapshot_logs();
    if let Some(since) = args.since_seq {
        snapshot.entries.retain(|e| e.seq > since);
    }
    if let Some(limit) = args.limit
        && snapshot.entries.len() > limit
    {
        let drop_n = snapshot.entries.len() - limit;
        snapshot.entries.drain(..drop_n);
    }
    serde_json::to_value(&snapshot).map_err(|e| KelsonError::Internal(e.to_string()))
}

async fn exec_process_stop(
    state: &AppState,
    args: ProcessStopArgs,
    principal: &AuthPrincipal,
) -> KelsonResult<Value> {
    let proc = state
        .processes
        .get(&args.proc_id)
        .ok_or_else(|| KelsonError::NotFound(format!("process {}", args.proc_id)))?;
    authorize_principal(
        state,
        principal,
        AuthRole::Writer,
        Some(proc.workspace_id.as_str()),
        "mcp.process_stop",
    )?;
    let commit = args.commit.unwrap_or(true);
    let outcome = state
        .processes
        .stop_with_state(&args.proc_id, state, &principal.subject, commit)
        .await?;
    state.revoke_preview_sessions_for_proc(&args.proc_id);
    let (committed_version, h1, h2) = match outcome.commit_result {
        Some(cr) => {
            let state_bg = state.clone();
            let ws_bg = outcome.workspace_id.clone();
            let br_bg = outcome.branch.clone();
            let head_bg = cr.commit.id.clone();
            let subject_bg = principal.subject.clone();
            let generation = run_blocking_mcp(move || {
                state_bg.notify_workspace_mutated(&subject_bg, &ws_bg, &head_bg);
                Ok(state_bg
                    .ws_store
                    .get_branch(&ws_bg, &br_bg)
                    .map(|(b, _)| b.generation)
                    .unwrap_or(0))
            })
            .await?;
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
    Ok(json!({
        "proc_id": outcome.proc_id,
        "stopped": true,
        "exit_code": outcome.exit_code,
        "committed_version": committed_version,
        "handoff_h1_ms": h1,
        "handoff_h2_ms": h2,
    }))
}

fn exec_audit_verify(state: &AppState) -> KelsonResult<Value> {
    let report = state.verify_audit_report();
    serde_json::to_value(&report).map_err(|e| KelsonError::Internal(e.to_string()))
}

async fn exec_compute(
    state: &AppState,
    args: ComputeExecArgs,
    progress: Option<(Peer<RoleServer>, ProgressToken)>,
    principal: &AuthPrincipal,
) -> KelsonResult<Value> {
    let (command, command_blake3) = if let Some(argv) = args.argv {
        if argv.is_empty() {
            return Err(KelsonError::InvalidArgument(
                "argv must not be empty".to_string(),
            ));
        }
        let digest = ExecutionReceiptV1::argv_digest(&argv);
        (ExecCommand::Argv(argv), digest)
    } else if let Some(cmd) = args.cmd {
        let digest = ExecutionReceiptV1::command_digest(&cmd);
        (ExecCommand::Shell(cmd), digest)
    } else {
        return Err(KelsonError::InvalidArgument(
            "either cmd or argv must be provided".to_string(),
        ));
    };

    let cwd = match args.cwd {
        Some(c) if !c.trim().is_empty() => Some(normalize_dir_path(&c)?),
        _ => None,
    };

    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, args.branch.as_deref())?;
    let approved = args.approved.unwrap_or(false);
    // Persist command mutations by default unless the caller explicitly opts out (`commit: false`).
    let do_commit = args.commit.unwrap_or(true);
    let keep_staged = !do_commit && args.keep_staged.unwrap_or(false);
    let timeout_ms = args
        .timeout_ms
        .unwrap_or(DEFAULT_EXEC_TIMEOUT_MS)
        .clamp(MIN_EXEC_TIMEOUT_MS, MAX_EXEC_TIMEOUT_MS);

    let explicit_network = args.network.clone();
    let spec = build_mcp_compute_spec(
        &ws,
        args.spec_hint.as_deref(),
        args.image,
        args.vcpu,
        args.memory_mib,
        args.gpu_type,
        args.gpu_count,
        args.shm_size_mib,
        args.network.as_deref(),
        args.allowed_hosts,
    )?;
    check_compute_approval_mcp(state, principal, &spec, approved, "mcp.compute_exec")?;
    validate_network_policy_for_backend_mcp(
        state.compute.backend_name(),
        explicit_network.as_deref(),
        &spec,
    )?;

    let spec_fp = SpecFingerprint::from_spec(&spec);
    let effective_ttl = state.leases.effective_ttl_for_spec(&spec, None);
    let usage_vcpu = spec.vcpu;
    let usage_mem = spec.memory_mib;
    let usage_gpu_type = spec.gpu.as_ref().map(|g| g.gpu_type.clone());
    let usage_gpu_count = spec.gpu.as_ref().map(|g| g.count).unwrap_or(0);

    let state_head = state.clone();
    let ws_head = ws.clone();
    let br_head = branch.clone();
    let current_head =
        run_blocking_mcp(move || state_head.ws_store.head(&ws_head, &br_head)).await?;

    let (att_id, mut latest_version, exec_count, warm_lease_hit, attach_ms, in_use_guard) =
        if !keep_staged
            && !effective_ttl.is_zero()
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
            let g = state
                .prepare_cold_attach_checked(&principal.subject, Some((&ws, &branch)))
                .await?;
            let att = match state
                .compute
                .attach(&ws, &branch, spec.clone(), approved)
                .await
            {
                Ok(a) => a,
                Err(e) => {
                    drop(g);
                    return Err(e);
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
                g,
            )
        };

    let mut drop_guard = McpAttachmentDropGuard {
        compute: Arc::clone(&state.compute),
        attachment_id: Some(att_id.clone()),
        _in_use: Some(in_use_guard),
    };
    state.metrics.record_compute_exec();

    let exec_spec = ExecSpec {
        command,
        cwd,
        env: args.env.unwrap_or_default(),
        inherit_env: args.inherit_env.unwrap_or(false),
        timeout_ms: Some(timeout_ms),
    };

    let (detailed, stdout, mut stderr, progress_steps) = if let Some((peer, token)) =
        progress.clone()
    {
        let _ = peer
            .notify_progress(
                ProgressNotificationParam::new(token.clone(), 0.0)
                    .with_message("compute sandbox attached; starting execution"),
            )
            .await;
        let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::channel::<kelson_compute::ExecChunk>(256);
        let collector = tokio::spawn(async move {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let mut out_truncated = false;
            let mut err_truncated = false;
            let mut step: u64 = 0;
            while let Some(chunk) = chunk_rx.recv().await {
                let stream_label = match chunk.stream {
                    ExecStream::Stdout => {
                        append_bounded_output(&mut out, &mut out_truncated, &chunk.data);
                        "stdout"
                    }
                    ExecStream::Stderr => {
                        append_bounded_output(&mut err, &mut err_truncated, &chunk.data);
                        "stderr"
                    }
                };
                step += 1;
                let text = String::from_utf8_lossy(&chunk.data);
                let snippet: String = text.chars().take(200).collect();
                let _ = peer
                    .notify_progress(
                        ProgressNotificationParam::new(token.clone(), step as f64)
                            .with_message(format!("[{stream_label}] {snippet}")),
                    )
                    .await;
            }
            (out, err, step)
        });

        let detailed = state
            .compute
            .exec_stream(&att_id, exec_spec, chunk_tx)
            .await?;
        let (mut out, mut err, steps) = collector.await.unwrap_or_default();
        if out.is_empty() && err.is_empty() && !detailed.chunks.is_empty() {
            let mut out_truncated = false;
            let mut err_truncated = false;
            for c in &detailed.chunks {
                match c.stream {
                    ExecStream::Stdout => {
                        append_bounded_output(&mut out, &mut out_truncated, &c.data)
                    }
                    ExecStream::Stderr => {
                        append_bounded_output(&mut err, &mut err_truncated, &c.data)
                    }
                }
            }
        }
        (detailed, out, err, steps)
    } else {
        let detailed = state.compute.exec_detailed(&att_id, exec_spec).await?;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut out_truncated = false;
        let mut err_truncated = false;
        for c in &detailed.chunks {
            match c.stream {
                ExecStream::Stdout => append_bounded_output(&mut out, &mut out_truncated, &c.data),
                ExecStream::Stderr => append_bounded_output(&mut err, &mut err_truncated, &c.data),
            }
        }
        (detailed, out, err, 0u64)
    };

    let exit_code = match detailed.status {
        ExecStatus::Exited(code) => code,
        ExecStatus::Timeout => {
            stderr.extend_from_slice(b"\n[command timed out]\n");
            124
        }
        ExecStatus::SpawnError(ref msg) => {
            stderr.extend_from_slice(msg.as_bytes());
            127
        }
    };

    if let Some((peer, token)) = progress {
        let _ = peer
            .notify_progress(
                ProgressNotificationParam::new(token, (progress_steps + 1) as f64)
                    .with_message(format!("execution finished (exit_code={exit_code})")),
            )
            .await;
    }

    let mut keep_warm = !keep_staged
        && !effective_ttl.is_zero()
        && do_commit
        && matches!(detailed.status, ExecStatus::Exited(_));
    let mut scratch_warning: Option<String> = None;
    let mut unified_diff_out: Option<String> = None;
    let mut retained_att_id: Option<String> = None;

    let (committed, committed_changed_files, staged_changes_json, changed_file_paths) =
        if do_commit && matches!(detailed.status, ExecStatus::Exited(_)) {
            if let Some(cr) = state
                .commit_staged_if_dirty_checked(
                    &principal.subject,
                    &ws,
                    &branch,
                    &att_id,
                    "mcp compute commit",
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
                let (generation, changed_paths) = run_blocking_mcp(move || {
                    state_bg.notify_workspace_mutated(&subject_bg, &ws_bg, &head_bg);
                    let branch_gen = state_bg
                        .ws_store
                        .get_branch(&ws_bg, &br_bg)
                        .map(|(b, _)| b.generation)
                        .unwrap_or(0);
                    let paths = state_bg.changed_files_between(&ws_bg, &pre_bg, &head_bg);
                    Ok((branch_gen, paths))
                })
                .await?;
                state.notify_branch_changed(&ws, &branch, &cr.commit.id, generation, !keep_warm);
                state
                    .metrics
                    .record_handoff(cr.metrics.handoff_h1_ms, cr.metrics.handoff_h2_ms);
                state.metrics.record_workspace_commit();
                latest_version = cr.commit.id.clone();
                (
                    Some(cr.commit.id.0),
                    cr.metrics.changed_files,
                    Vec::new(),
                    changed_paths,
                )
            } else {
                scratch_warning = state.compute.take_scratch_warning(&att_id);
                (None, 0, Vec::new(), Vec::new())
            }
        } else {
            keep_warm = false;
            let staged = state.compute.staged_diff(&att_id).await?;
            let paths: Vec<String> = staged.changes.iter().map(|c| c.path.clone()).collect();
            unified_diff_out = Some(staged.unified_diff);
            (None, 0, staged.changes, paths)
        };

    let receipt_id = {
        let state_rcpt = state.clone();
        let ws_rcpt = ws.clone();
        let br_rcpt = branch.clone();
        let pre_rcpt = current_head.clone();
        let post_rcpt = latest_version.clone();
        let paths_rcpt = changed_file_paths.clone();
        let cmd_digest = command_blake3;
        tokio::task::spawn_blocking(move || {
            state_rcpt
                .issue_exec_receipt(
                    &ws_rcpt, &br_rcpt, &pre_rcpt, &post_rcpt, cmd_digest, exit_code, paths_rcpt,
                    None, 0,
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
        duration_ms: detailed.duration_ms.round().max(0.0) as u64,
        bytes: 0,
        vcpu: usage_vcpu,
        memory_mib: usage_mem,
        gpu_type: usage_gpu_type,
        gpu_count: usage_gpu_count,
    });

    let final_commit_id = latest_version.0.clone();

    if keep_staged && matches!(detailed.status, ExecStatus::Exited(_)) {
        if let (Some(id), Some(in_use)) = drop_guard.disarm() {
            retained_att_id = Some(id.0.clone());
            state.register_manual_guard_with_spec(
                id,
                ws,
                branch,
                Some(principal.subject.clone()),
                in_use,
                Some(spec),
            );
        }
    } else {
        drop_guard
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
    }

    let mut result = json!({
        "attach_ms": attach_ms,
        "duration_ms": detailed.duration_ms,
        "warm_lease_hit": warm_lease_hit,
        "exit_code": exit_code,
        "stdout": String::from_utf8_lossy(&stdout),
        "stderr": String::from_utf8_lossy(&stderr),
        "staged_changes": staged_changes_json,
        "changed_files": changed_file_paths,
        "committed_changed_files": committed_changed_files,
        "committed_version": committed,
        "commit_id": final_commit_id,
        "receipt_id": receipt_id,
    });
    if let Some(obj) = result.as_object_mut() {
        if let Some(diff) = unified_diff_out {
            obj.insert("unified_diff".to_string(), json!(diff));
        }
        if let Some(aid) = retained_att_id {
            obj.insert("attachment_id".to_string(), json!(aid));
        }
        if let Some(warn) = scratch_warning {
            obj.insert("scratch_warning".to_string(), json!(warn));
        }
        if exit_code == 127 && matches!(state.compute.backend_name(), "docker" | "router") {
            obj.insert(
                "hint".to_string(),
                json!("Command not found (exit 127) in default image. Pass image='python:3.12-slim', 'node:22-slim', or 'rust:1-bookworm' to compute_exec."),
            );
        }
    }
    Ok(result)
}

async fn exec_compute_staged_commit(
    state: &AppState,
    args: ComputeStagedCommitArgs,
    principal: &AuthPrincipal,
) -> KelsonResult<Value> {
    let trimmed = args.attachment_id.trim();
    if trimmed.is_empty() {
        return Err(KelsonError::InvalidArgument(
            "attachment_id must not be empty".to_string(),
        ));
    }
    let att_id = AttachmentId::new(trimmed);
    let Some((ws, branch, _spec)) = state.manual_guard_target(&att_id) else {
        if !principal.has_wildcard_workspaces() || principal.scope_owner.is_some() {
            return Err(KelsonError::InvalidArgument(
                "forbidden: scoped principal cannot commit staged changes for unknown attachment"
                    .to_string(),
            ));
        }
        return Err(KelsonError::NotFound(format!("attachment {trimmed}")));
    };
    authorize_principal(
        state,
        principal,
        AuthRole::Writer,
        Some(ws.as_str()),
        "mcp.compute_staged_commit",
    )?;
    let msg = args
        .message
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "mcp staged compute commit".to_string());
    let cr = state
        .commit_staged_checked(&principal.subject, &ws, &branch, &att_id, &msg)
        .await?;
    let scratch_warning = state.compute.take_scratch_warning(&att_id);
    state
        .metrics
        .record_handoff(cr.metrics.handoff_h1_ms, cr.metrics.handoff_h2_ms);
    state.metrics.record_workspace_commit();

    let state_bg = state.clone();
    let ws_bg = ws.clone();
    let br_bg = branch.clone();
    let head_bg = cr.commit.id.clone();
    let subject_bg = principal.subject.clone();
    let generation = run_blocking_mcp(move || {
        state_bg.notify_workspace_mutated(&subject_bg, &ws_bg, &head_bg);
        Ok(state_bg
            .ws_store
            .get_branch(&ws_bg, &br_bg)
            .map(|(b, _)| b.generation)
            .unwrap_or(0))
    })
    .await?;
    state.notify_branch_changed(&ws, &branch, &cr.commit.id, generation, true);

    let released = args.release.unwrap_or(true);
    if released {
        let _ = state.compute.release(&att_id).await;
        drop(state.remove_manual_guard(&att_id));
    } else {
        state.touch_manual_guard(&att_id);
    }

    let mut out = json!({
        "attachment_id": trimmed,
        "workspace_id": ws.0,
        "branch": branch.0,
        "commit": cr.commit.id.0,
        "committed_version": cr.commit.id.0,
        "tree_hash": cr.commit.tree_hash.0,
        "changed_files": cr.metrics.changed_files,
        "handoff_h1_ms": cr.metrics.handoff_h1_ms,
        "handoff_h2_ms": cr.metrics.handoff_h2_ms,
        "released": released,
    });
    if let Some(warn) = scratch_warning
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("scratch_warning".to_string(), json!(warn));
    }
    Ok(out)
}

async fn exec_compute_staged_discard(
    state: &AppState,
    args: ComputeStagedDiscardArgs,
    principal: &AuthPrincipal,
) -> KelsonResult<Value> {
    let trimmed = args.attachment_id.trim();
    if trimmed.is_empty() {
        return Err(KelsonError::InvalidArgument(
            "attachment_id must not be empty".to_string(),
        ));
    }
    let att_id = AttachmentId::new(trimmed);
    let Some((ws, _branch, _spec)) = state.manual_guard_target(&att_id) else {
        if !principal.has_wildcard_workspaces() || principal.scope_owner.is_some() {
            return Err(KelsonError::InvalidArgument(
                "forbidden: scoped principal cannot discard staged changes for unknown attachment"
                    .to_string(),
            ));
        }
        return Err(KelsonError::NotFound(format!("attachment {trimmed}")));
    };
    authorize_principal(
        state,
        principal,
        AuthRole::Writer,
        Some(ws.as_str()),
        "mcp.compute_staged_discard",
    )?;
    state.compute.discard_staged(&att_id).await?;
    let released = args.release.unwrap_or(true);
    if released {
        let _ = state.compute.release(&att_id).await;
        drop(state.remove_manual_guard(&att_id));
    } else {
        state.touch_manual_guard(&att_id);
    }
    Ok(json!({
        "attachment_id": trimmed,
        "discarded": true,
        "released": released,
    }))
}

fn parse_net_policy_opt(
    net_policy: Option<&str>,
) -> KelsonResult<(Option<String>, Option<Vec<String>>)> {
    let Some(raw) = net_policy.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((None, None));
    };
    if let Some(rest) = raw
        .strip_prefix("allow:")
        .or_else(|| raw.strip_prefix("allowlist:"))
    {
        let hosts: Vec<String> = rest
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if hosts.is_empty() {
            return Err(KelsonError::InvalidArgument(
                "net_policy 'allow:...' requires at least one domain".to_string(),
            ));
        }
        return Ok((Some("egress_allowlist".to_string()), Some(hosts)));
    }
    match raw.to_ascii_lowercase().as_str() {
        "none" | "offline" => Ok((Some("none".to_string()), None)),
        "full" | "all" => Ok((Some("full".to_string()), None)),
        other => Err(KelsonError::InvalidArgument(format!(
            "invalid net_policy '{other}' (expected 'none', 'full', or 'allow:host1,host2')"
        ))),
    }
}

fn resolve_ref_to_commit(
    state: &AppState,
    ws: &WorkspaceId,
    raw_ref: &str,
) -> KelsonResult<VersionId> {
    let trimmed = raw_ref.trim();
    if trimmed.is_empty() {
        return Err(KelsonError::InvalidArgument(
            "reference must not be empty".to_string(),
        ));
    }
    if trimmed.starts_with("rcpt_") {
        let Some(signed) = state.receipts.get(trimmed)? else {
            return Err(KelsonError::NotFound(format!("receipt {trimmed}")));
        };
        if signed.receipt.workspace_id != ws.0 {
            return Err(KelsonError::InvalidArgument(format!(
                "receipt '{trimmed}' does not belong to workspace '{ws}'"
            )));
        }
        return Ok(VersionId::new(signed.receipt.post_commit_id));
    }
    if validate_identifier("branch", trimmed, true).is_ok()
        && let Ok(head) = state.ws_store.head(ws, &BranchName::new(trimmed))
    {
        return Ok(head);
    }
    let ver = VersionId::new(trimmed);
    // Validate the commit exists in this workspace before returning.
    let _ = state.ws_store.load_tree_at(ws, &ver)?;
    Ok(ver)
}

async fn exec_sandbox_code_mode(
    state: &AppState,
    args: SandboxExecArgs,
    progress: Option<(Peer<RoleServer>, ProgressToken)>,
    principal: &AuthPrincipal,
) -> KelsonResult<Value> {
    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, args.branch.as_deref())?;
    let (network, allowed_hosts) = parse_net_policy_opt(args.net_policy.as_deref())?;
    if state.compute.backend_name().eq_ignore_ascii_case("local")
        && let Some(ref net_mode) = network
        && matches!(net_mode.as_str(), "none" | "egress_allowlist")
    {
        return Err(KelsonError::InvalidArgument(format!(
            "net_policy '{}' cannot be enforced on the unsandboxed 'local' compute backend; omit net_policy for unsandboxed local execution or start Kelson with --compute-backend docker or --compute-backend firecracker-ublk",
            args.net_policy.as_deref().unwrap_or(net_mode)
        )));
    }

    // Auto-create workspace & branch on first sandbox_exec in Minimal mode (caller already
    // passed Writer RBAC + workspace scope checks).
    {
        let st = state.clone();
        let ws_bg = ws.clone();
        let br_bg = branch.clone();
        let subject = principal.subject.clone();
        run_blocking_mcp(move || {
            let main_br = BranchName::main_branch();
            let main_head = match st.ws_store.head(&ws_bg, &main_br) {
                Ok(h) => h,
                Err(KelsonError::NotFound(_)) => {
                    st.check_workspace_count_quota_for(&subject)?;
                    let c = st.ws_store.create_workspace(Some(ws_bg.clone()))?;
                    st.notify_workspace_mutated(&subject, &ws_bg, &c.id);
                    c.id
                }
                Err(e) => return Err(e),
            };
            if br_bg != main_br && st.ws_store.head(&ws_bg, &br_bg).is_err() {
                let bref = st.ws_store.fork_branch(&ws_bg, &main_head, &br_bg)?;
                st.notify_branch_changed(&ws_bg, &br_bg, &bref.head, bref.generation, true);
            }
            Ok(())
        })
        .await?;
    }

    let staged = args.staged.unwrap_or(false);
    let spec_hint = args.gpu_count.map(|_| "gpu".to_string());
    let compute_args = ComputeExecArgs {
        workspace_id: ws.0.clone(),
        cmd: args.cmd,
        argv: args.argv,
        branch: Some(branch.0.clone()),
        cwd: args.cwd,
        env: args.env,
        inherit_env: Some(false),
        spec_hint,
        image: args.image,
        vcpu: None,
        memory_mib: None,
        gpu_type: None,
        gpu_count: args.gpu_count,
        shm_size_mib: None,
        network,
        allowed_hosts,
        timeout_ms: args.timeout_ms,
        approved: args.approved.or(Some(false)),
        commit: Some(!staged),
        keep_staged: Some(false),
    };

    let raw = exec_compute(state, compute_args, progress, principal).await?;
    let mut out = json!({
        "workspace_id": ws.0,
        "branch": branch.0,
        "exit_code": raw["exit_code"],
        "stdout": raw["stdout"],
        "stderr": raw["stderr"],
        "changed_files": raw["changed_files"],
        "receipt_id": raw["receipt_id"],
        "commit_id": raw["commit_id"],
        "duration_ms": raw["duration_ms"],
        "warm_lease_hit": raw["warm_lease_hit"],
    });
    if let Some(diff) = raw.get("unified_diff")
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("unified_diff".to_string(), diff.clone());
    }
    if let Some(hint) = raw.get("hint")
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("hint".to_string(), hint.clone());
    }
    if let Some(warn) = raw.get("scratch_warning")
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("scratch_warning".to_string(), warn.clone());
    }
    Ok(out)
}

async fn exec_workspace_branch_code_mode(
    state: &AppState,
    args: WorkspaceBranchArgs,
    principal: &AuthPrincipal,
) -> KelsonResult<Value> {
    let action = args.action.trim().to_ascii_lowercase();
    match action.as_str() {
        "list" => {
            let ws_opt = args
                .workspace_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "*");
            if let Some(ws_id) = ws_opt {
                authorize_principal(
                    state,
                    principal,
                    AuthRole::Reader,
                    Some(ws_id),
                    "mcp.workspace_branch",
                )?;
                let st = state.clone();
                let ws_owned = ws_id.to_string();
                run_blocking_mcp(move || {
                    exec_branches(
                        &st,
                        WorkspaceBranchesArgs {
                            workspace_id: ws_owned,
                        },
                    )
                })
                .await
            } else {
                authorize_principal(
                    state,
                    principal,
                    AuthRole::Reader,
                    None,
                    "mcp.workspace_branch",
                )?;
                let st = state.clone();
                let p = principal.clone();
                run_blocking_mcp(move || exec_list_all(&st, &p)).await
            }
        }
        "fork" => {
            let ws_id = args
                .workspace_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    KelsonError::InvalidArgument(
                        "workspace_id is required for action='fork'".to_string(),
                    )
                })?
                .to_string();
            authorize_principal(
                state,
                principal,
                AuthRole::Writer,
                Some(&ws_id),
                "mcp.workspace_branch",
            )?;
            let st = state.clone();
            let p = principal.clone();
            let fork_args = WorkspaceForkArgs {
                workspace_id: ws_id,
                branch: args.branch,
                as_of: args.as_of,
                new_branch: args.target,
            };
            run_blocking_mcp(move || exec_fork(&st, fork_args, &p)).await
        }
        "fanout" => {
            let ws_id = args
                .workspace_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    KelsonError::InvalidArgument(
                        "workspace_id is required for action='fanout'".to_string(),
                    )
                })?
                .to_string();
            authorize_principal(
                state,
                principal,
                AuthRole::Writer,
                Some(&ws_id),
                "mcp.workspace_branch",
            )?;
            let count = args.count.unwrap_or(2);
            let prefix = args
                .target
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "fork".to_string());
            let st = state.clone();
            let subject = principal.subject.clone();
            let fanout_args = WorkspaceFanoutArgs {
                workspace_id: ws_id,
                source_branch: args.branch,
                count,
                prefix,
                as_of: args.as_of,
            };
            run_blocking_mcp(move || exec_fanout(&st, fanout_args, &subject)).await
        }
        "rollback" => {
            let ws_id = args
                .workspace_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    KelsonError::InvalidArgument(
                        "workspace_id is required for action='rollback'".to_string(),
                    )
                })?
                .to_string();
            authorize_principal(
                state,
                principal,
                AuthRole::Writer,
                Some(&ws_id),
                "mcp.workspace_branch",
            )?;
            let raw_target = args
                .target
                .or(args.as_of)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    KelsonError::InvalidArgument(
                        "target (or as_of) commit or receipt ID is required for action='rollback'"
                            .to_string(),
                    )
                })?;
            let st = state.clone();
            let subject = principal.subject.clone();
            let branch_opt = args.branch;
            run_blocking_mcp(move || {
                let (target_commit, resolved_branch) = if raw_target.starts_with("rcpt_") {
                    let Some(signed) = st.receipts.get(&raw_target)? else {
                        return Err(KelsonError::NotFound(format!("receipt {raw_target}")));
                    };
                    if signed.receipt.workspace_id != ws_id {
                        return Err(KelsonError::InvalidArgument(format!(
                            "receipt '{raw_target}' does not belong to workspace '{ws_id}'"
                        )));
                    }
                    (
                        signed.receipt.pre_commit_id,
                        branch_opt.or(Some(signed.receipt.branch)),
                    )
                } else {
                    (raw_target, branch_opt)
                };
                exec_rollback(
                    &st,
                    WorkspaceRollbackArgs {
                        workspace_id: ws_id,
                        branch: resolved_branch,
                        target_commit,
                        expected_head: None,
                    },
                    &subject,
                )
            })
            .await
        }
        "merge" => {
            let ws_id = args
                .workspace_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    KelsonError::InvalidArgument(
                        "workspace_id is required for action='merge'".to_string(),
                    )
                })?
                .to_string();
            authorize_principal(
                state,
                principal,
                AuthRole::Writer,
                Some(&ws_id),
                "mcp.workspace_branch",
            )?;
            let theirs = args
                .branch
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    KelsonError::InvalidArgument(
                        "branch (source branch to merge) is required for action='merge'"
                            .to_string(),
                    )
                })?;
            let ours = args
                .target
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "main".to_string());
            let st = state.clone();
            let subject = principal.subject.clone();
            run_blocking_mcp(move || {
                exec_merge(
                    &st,
                    WorkspaceMergeArgs {
                        workspace_id: ws_id,
                        base: args.as_of,
                        ours,
                        theirs,
                    },
                    &subject,
                )
            })
            .await
        }
        "delete" => {
            let ws_id = args
                .workspace_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    KelsonError::InvalidArgument(
                        "workspace_id is required for action='delete'".to_string(),
                    )
                })?
                .to_string();
            authorize_principal(
                state,
                principal,
                AuthRole::Writer,
                Some(&ws_id),
                "mcp.workspace_branch",
            )?;
            let branch = args
                .branch
                .or(args.target)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    KelsonError::InvalidArgument(
                        "branch is required for action='delete'".to_string(),
                    )
                })?;
            exec_delete_branch(
                state,
                WorkspaceDeleteBranchArgs {
                    workspace_id: ws_id,
                    branch,
                },
            )
            .await
        }
        other => Err(KelsonError::InvalidArgument(format!(
            "unsupported workspace_branch action '{other}' (expected fork|fanout|rollback|merge|list|delete)"
        ))),
    }
}

fn path_matches_filters(path: &str, filters: &[String]) -> bool {
    if filters.is_empty() {
        return true;
    }
    filters.iter().any(|f| {
        let trimmed = f.trim().trim_start_matches("./").trim_end_matches('/');
        !trimmed.is_empty() && (path == trimmed || path.starts_with(&format!("{trimmed}/")))
    })
}

fn exec_workspace_diff_code_mode(
    state: &AppState,
    args: MinimalWorkspaceDiffArgs,
) -> KelsonResult<Value> {
    let mode = args
        .mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("stat")
        .to_ascii_lowercase();
    let (ws, branch) = parse_ws_and_branch(&args.workspace_id, args.branch.as_deref())?;

    let mut filters: Vec<String> = args.paths.unwrap_or_default();
    if let Some(ref p) = args.path
        && !p.trim().is_empty()
        && !filters.iter().any(|existing| existing == p)
    {
        filters.push(p.clone());
    }

    match mode.as_str() {
        "read" => {
            let path = args
                .path
                .or_else(|| filters.first().cloned())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    KelsonError::InvalidArgument(
                        "path is required for workspace_diff mode='read'".to_string(),
                    )
                })?;
            let at = match args
                .to_ref
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(r) => Some(resolve_ref_to_commit(state, &ws, r)?.0),
                None => None,
            };
            exec_read(
                state,
                WorkspaceReadArgs {
                    workspace_id: ws.0,
                    path,
                    branch: Some(branch.0),
                    at,
                },
            )
        }
        "grep" => {
            let query = args.query.filter(|s| !s.is_empty()).ok_or_else(|| {
                KelsonError::InvalidArgument(
                    "query is required for workspace_diff mode='grep'".to_string(),
                )
            })?;
            let at = match args
                .to_ref
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(r) => Some(resolve_ref_to_commit(state, &ws, r)?.0),
                None => None,
            };
            exec_grep(
                state,
                WorkspaceGrepArgs {
                    workspace_id: ws.0,
                    pattern: query,
                    branch: Some(branch.0),
                    at,
                    paths: if filters.is_empty() {
                        None
                    } else {
                        Some(filters)
                    },
                    smart_case: Some(false),
                },
            )
        }
        "stat" | "patch" => {
            // If to_ref is a receipt ID and from_ref is omitted, automatically use receipt's pre->post commits.
            let (from_ver, to_ver) = if args.from_ref.as_deref().is_none_or(|s| s.trim().is_empty())
                && let Some(rcpt_ref) = args
                    .to_ref
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| s.starts_with("rcpt_"))
            {
                let Some(signed) = state.receipts.get(rcpt_ref)? else {
                    return Err(KelsonError::NotFound(format!("receipt {rcpt_ref}")));
                };
                if signed.receipt.workspace_id != ws.0 {
                    return Err(KelsonError::InvalidArgument(format!(
                        "receipt '{rcpt_ref}' does not belong to workspace '{ws}'"
                    )));
                }
                (
                    VersionId::new(signed.receipt.pre_commit_id),
                    VersionId::new(signed.receipt.post_commit_id),
                )
            } else {
                let to_v = match args
                    .to_ref
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(r) => resolve_ref_to_commit(state, &ws, r)?,
                    None => state.ws_store.head(&ws, &branch)?,
                };
                let from_v = match args
                    .from_ref
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(r) => resolve_ref_to_commit(state, &ws, r)?,
                    None => {
                        if branch != BranchName::main_branch()
                            && let Ok(main_head) =
                                state.ws_store.head(&ws, &BranchName::main_branch())
                        {
                            main_head
                        } else {
                            let log = state.ws_store.commit_log(&ws, &to_v, 2)?;
                            log.get(1)
                                .map(|c| c.id.clone())
                                .unwrap_or_else(|| to_v.clone())
                        }
                    }
                };
                (from_v, to_v)
            };

            let pre_tree = state.ws_store.load_tree_at(&ws, &from_ver)?;
            let post_tree = state.ws_store.load_tree_at(&ws, &to_ver)?;
            let mut added = Vec::new();
            let mut modified = Vec::new();
            let mut deleted = Vec::new();
            for (p, post_e) in &post_tree.files {
                if !path_matches_filters(p, &filters) {
                    continue;
                }
                match pre_tree.files.get(p) {
                    None => added.push(p.clone()),
                    Some(pre_e) if pre_e != post_e => modified.push(p.clone()),
                    _ => {}
                }
            }
            for p in pre_tree.files.keys() {
                if !path_matches_filters(p, &filters) {
                    continue;
                }
                if !post_tree.files.contains_key(p) {
                    deleted.push(p.clone());
                }
            }
            added.sort();
            modified.sort();
            deleted.sort();
            let mut changed_files: Vec<String> = added
                .iter()
                .chain(modified.iter())
                .chain(deleted.iter())
                .cloned()
                .collect();
            changed_files.sort();
            changed_files.dedup();
            state.metrics.record_offline_op();

            if mode == "stat" {
                Ok(json!({
                    "workspace_id": ws.0,
                    "from": from_ver.0,
                    "to": to_ver.0,
                    "added": added,
                    "modified": modified,
                    "deleted": deleted,
                    "total_changed": changed_files.len(),
                    "changed_files": changed_files,
                }))
            } else {
                let patch = if filters.is_empty() {
                    state.ws_store.diff_trees_git_patch(&pre_tree, &post_tree)?
                } else {
                    let mut filtered_pre = FileTree::new();
                    for (p, e) in &pre_tree.files {
                        if path_matches_filters(p, &filters) {
                            filtered_pre.files.insert(p.clone(), e.clone());
                        }
                    }
                    let mut filtered_post = FileTree::new();
                    for (p, e) in &post_tree.files {
                        if path_matches_filters(p, &filters) {
                            filtered_post.files.insert(p.clone(), e.clone());
                        }
                    }
                    state
                        .ws_store
                        .diff_trees_git_patch(&filtered_pre, &filtered_post)?
                };
                Ok(json!({
                    "workspace_id": ws.0,
                    "from": from_ver.0,
                    "to": to_ver.0,
                    "changed_files": changed_files,
                    "patch": patch,
                }))
            }
        }
        other => Err(KelsonError::InvalidArgument(format!(
            "unsupported workspace_diff mode '{other}' (expected stat|patch|read|grep)"
        ))),
    }
}

async fn exec_workspace_policy_code_mode(
    state: &AppState,
    args: WorkspacePolicyToolArgs,
    principal: &AuthPrincipal,
) -> KelsonResult<Value> {
    let action = args.action.trim().to_ascii_lowercase();
    match action.as_str() {
        "get" => {
            let ws_id = args
                .workspace_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    KelsonError::InvalidArgument(
                        "workspace_id is required for action='get'".to_string(),
                    )
                })?
                .to_string();
            authorize_principal(
                state,
                principal,
                AuthRole::Reader,
                Some(&ws_id),
                "mcp.workspace_policy",
            )?;
            let st = state.clone();
            let mut val = run_blocking_mcp(move || {
                exec_policy_get(
                    &st,
                    WorkspacePolicyGetArgs {
                        workspace_id: ws_id,
                    },
                )
            })
            .await?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "receipt_public_key_b64".to_string(),
                    json!(state.receipts.public_key_b64()),
                );
            }
            Ok(val)
        }
        "set" => {
            let ws_id = args
                .workspace_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    KelsonError::InvalidArgument(
                        "workspace_id is required for action='set'".to_string(),
                    )
                })?
                .to_string();
            authorize_principal(
                state,
                principal,
                AuthRole::Writer,
                Some(&ws_id),
                "mcp.workspace_policy",
            )?;
            let scratch_prefixes = args.scratch_prefixes.ok_or_else(|| {
                KelsonError::InvalidArgument(
                    "scratch_prefixes is required for action='set'".to_string(),
                )
            })?;
            exec_policy_set(
                state,
                WorkspacePolicySetArgs {
                    workspace_id: ws_id,
                    scratch_prefixes,
                },
                &principal.subject,
            )
            .await
        }
        "verify_receipt" => {
            authorize_principal(
                state,
                principal,
                AuthRole::Reader,
                args.workspace_id.as_deref(),
                "mcp.workspace_policy",
            )?;
            if let Some(raw_json) = args.receipt_json {
                let signed: SignedExecutionReceipt =
                    serde_json::from_value(raw_json).map_err(|e| {
                        KelsonError::InvalidArgument(format!("invalid receipt_json: {e}"))
                    })?;
                authorize_principal(
                    state,
                    principal,
                    AuthRole::Reader,
                    Some(&signed.receipt.workspace_id),
                    "mcp.workspace_policy",
                )?;
                let report = state.receipts.verify_loaded(signed);
                return serde_json::to_value(report)
                    .map_err(|e| KelsonError::Internal(e.to_string()));
            }
            let receipt_id = args
                .receipt_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    KelsonError::InvalidArgument(
                        "receipt_id or receipt_json is required for action='verify_receipt'"
                            .to_string(),
                    )
                })?
                .to_string();
            let st = state.clone();
            let rid = receipt_id.clone();
            let Some(signed) = run_blocking_mcp(move || st.receipts.get(&rid)).await? else {
                return Err(KelsonError::NotFound(format!("receipt {receipt_id}")));
            };
            if !principal.allows_role(AuthRole::Reader)
                || !state.authorize_workspace(
                    principal,
                    &signed.receipt.workspace_id,
                    AuthRole::Reader,
                )
            {
                let ws = WorkspaceId::new(&signed.receipt.workspace_id);
                state.record_audit_best_effort(
                    "auth.forbidden",
                    Actor::System,
                    None,
                    Some(&ws),
                    json!({
                        "subject": principal.subject,
                        "role": principal.role.as_str(),
                        "required_role": AuthRole::Reader.as_str(),
                        "action": "mcp.workspace_policy",
                        "receipt_id": receipt_id,
                        "reason": "principal is not authorized to access receipt workspace",
                    }),
                );
                return Err(KelsonError::InvalidArgument(format!(
                    "forbidden: subject '{}' is not authorized to access receipt '{receipt_id}'",
                    principal.subject
                )));
            }
            let st_verify = state.clone();
            let report =
                run_blocking_mcp(move || Ok(st_verify.receipts.verify_loaded(signed))).await?;
            serde_json::to_value(report).map_err(|e| KelsonError::Internal(e.to_string()))
        }
        other => Err(KelsonError::InvalidArgument(format!(
            "unsupported workspace_policy action '{other}' (expected get|set|verify_receipt)"
        ))),
    }
}

fn watch_event_matches_uri(ev: &WatchEvent, uri: &str) -> bool {
    if uri == "kelson://workspaces" {
        return true;
    }
    if let Some(rest) = uri.strip_prefix("kelson://workspace/") {
        let Some((ws_raw, after_ws)) = rest.split_once('/') else {
            return rest == ev.workspace_id;
        };
        if ws_raw != ev.workspace_id {
            return false;
        }
        if after_ws == "branches" {
            return true;
        }
        if let Some(encoded_branch) = after_ws.strip_suffix("/log") {
            return percent_decode_utf8(encoded_branch)
                .map(|b| b == ev.branch)
                .unwrap_or(false);
        }
        if let Some((encoded_branch, _)) = after_ws.split_once("/file/") {
            return percent_decode_utf8(encoded_branch)
                .map(|b| b == ev.branch)
                .unwrap_or(false);
        }
        let encoded_branch = after_ws.split('/').next().unwrap_or(after_ws);
        return percent_decode_utf8(encoded_branch)
            .map(|b| b == ev.branch)
            .unwrap_or(false);
    }
    if let Some(rest) = uri.strip_prefix("kelson://") {
        let Some((ws_raw, after_ws)) = rest.split_once('/') else {
            return rest == ev.workspace_id;
        };
        if ws_raw != ev.workspace_id {
            return false;
        }
        if after_ws == "branches" {
            return true;
        }
        let encoded_branch = after_ws.split('/').next().unwrap_or(after_ws);
        return percent_decode_utf8(encoded_branch)
            .map(|b| b == ev.branch)
            .unwrap_or(false);
    }
    false
}

// ---------------------------------------------------------------------------
// rmcp Server implementation
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct KelsonMcpServer {
    state: AppState,
    is_http: bool,
    profile: McpProfile,
    tool_router: ToolRouter<Self>,
    prompt_router: PromptRouter<Self>,
    subscriptions: Arc<AsyncMutex<HashMap<String, (u64, CancellationToken)>>>,
    next_sub_id: Arc<AtomicU64>,
}

impl KelsonMcpServer {
    pub fn new(state: AppState) -> Self {
        Self::new_with_profile(state, false, McpProfile::Legacy)
    }

    pub fn new_http(state: AppState) -> Self {
        Self::new_with_profile(state, true, McpProfile::Legacy)
    }

    pub fn new_minimal(state: AppState, is_http: bool) -> Self {
        Self::new_with_profile(state, is_http, McpProfile::Minimal)
    }

    pub fn new_with_profile(state: AppState, is_http: bool, profile: McpProfile) -> Self {
        let tool_router = match profile {
            McpProfile::Minimal => Self::minimal_tool_router(),
            McpProfile::Legacy => Self::tool_router(),
        };
        Self {
            state,
            is_http,
            profile,
            tool_router,
            prompt_router: Self::prompt_router(),
            subscriptions: Arc::new(AsyncMutex::new(HashMap::new())),
            next_sub_id: Arc::new(AtomicU64::new(1)),
        }
    }

    pub fn profile(&self) -> McpProfile {
        self.profile
    }

    fn principal_from_ctx(&self, ctx: &RequestContext<RoleServer>) -> KelsonResult<AuthPrincipal> {
        extract_principal(&self.state, self.is_http, ctx)
    }

    fn authorize_tool(
        &self,
        ctx: &RequestContext<RoleServer>,
        required: AuthRole,
        ws_id: Option<&str>,
        tool_name: &str,
    ) -> KelsonResult<AuthPrincipal> {
        let principal = self.principal_from_ctx(ctx)?;
        authorize_principal(
            &self.state,
            &principal,
            required,
            ws_id,
            &format!("mcp.{tool_name}"),
        )?;
        Ok(principal)
    }
}

#[tool_router(router = minimal_tool_router)]
impl KelsonMcpServer {
    #[tool(
        name = "sandbox_exec",
        description = "Execute a native POSIX command inside an isolated workspace branch. Auto-commits source changes and returns stdout, stderr, exit_code, changed_files, commit_id, and a signed Ed25519 receipt_id.",
        annotations(
            title = "Sandbox Exec",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn minimal_sandbox_exec(
        &self,
        Parameters(args): Parameters<SandboxExecArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let progress = context
            .meta
            .get_progress_token()
            .map(|token| (context.peer.clone(), token));
        let res = match self.authorize_tool(&context, AuthRole::Writer, Some(&ws), "sandbox_exec") {
            Ok(p) => exec_sandbox_code_mode(&self.state, args, progress, &p).await,
            Err(e) => Err(e),
        };
        audit_tool_result_for_profile(&self.state, self.profile, "sandbox_exec", Some(&ws), res)
    }

    #[tool(
        name = "workspace_branch",
        description = "O(1) CoW branch lifecycle without booting a VM: fork, fanout, rollback (by commit or receipt ID), merge, list, or delete branches.",
        annotations(
            title = "Workspace Branch",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn minimal_workspace_branch(
        &self,
        Parameters(args): Parameters<WorkspaceBranchArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws_audit = args.workspace_id.clone();
        let res = match self.principal_from_ctx(&context) {
            Ok(p) => exec_workspace_branch_code_mode(&self.state, args, &p).await,
            Err(e) => Err(e),
        };
        audit_tool_result_for_profile(
            &self.state,
            self.profile,
            "workspace_branch",
            ws_audit.as_deref(),
            res,
        )
    }

    #[tool(
        name = "workspace_diff",
        description = "Zero-VM host-side workspace inspection: mode='stat' (changed files), 'patch' (unified diff), 'read' (file content), or 'grep' (regex search).",
        annotations(
            title = "Workspace Diff",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn minimal_workspace_diff(
        &self,
        Parameters(args): Parameters<MinimalWorkspaceDiffArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.authorize_tool(&context, AuthRole::Reader, Some(&ws), "workspace_diff")
        {
            Ok(_) => {
                let state = self.state.clone();
                run_blocking_mcp(move || exec_workspace_diff_code_mode(&state, args)).await
            }
            Err(e) => Err(e),
        };
        audit_tool_result_for_profile(&self.state, self.profile, "workspace_diff", Some(&ws), res)
    }

    #[tool(
        name = "workspace_policy",
        description = "Get or update workspace scratch policy, or cryptographically verify an Ed25519+BLAKE3 execution receipt (action: get|set|verify_receipt).",
        annotations(
            title = "Workspace Policy",
            read_only_hint = false,
            open_world_hint = false
        )
    )]
    async fn minimal_workspace_policy(
        &self,
        Parameters(args): Parameters<WorkspacePolicyToolArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws_audit = args.workspace_id.clone();
        let res = match self.principal_from_ctx(&context) {
            Ok(p) => exec_workspace_policy_code_mode(&self.state, args, &p).await,
            Err(e) => Err(e),
        };
        audit_tool_result_for_profile(
            &self.state,
            self.profile,
            "workspace_policy",
            ws_audit.as_deref(),
            res,
        )
    }
}

#[tool_router]
impl KelsonMcpServer {
    #[tool(
        name = "workspace_list_all",
        description = "List all workspaces along with their branches and current head versions without booting a VM.",
        annotations(
            title = "List Workspaces",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_list_all(&self, context: RequestContext<RoleServer>) -> CallToolResult {
        let res = match self.principal_from_ctx(&context) {
            Ok(p) => {
                let state = self.state.clone();
                run_blocking_mcp(move || exec_list_all(&state, &p)).await
            }
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "workspace_list_all", None, res)
    }

    #[tool(
        name = "workspace_create",
        description = "Create a new versioned workspace without booting a VM.",
        annotations(
            title = "Create Workspace",
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn workspace_create(
        &self,
        Parameters(args): Parameters<WorkspaceCreateArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.principal_from_ctx(&context) {
            Ok(p) => {
                let state = self.state.clone();
                run_blocking_mcp(move || exec_create(&state, args, &p)).await
            }
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "workspace_create", ws.as_deref(), res)
    }

    #[tool(
        name = "workspace_delete",
        description = "Permanently delete a workspace, all of its branches, and stop any compute attached to it.",
        annotations(
            title = "Delete Workspace",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_delete(
        &self,
        Parameters(args): Parameters<WorkspaceDeleteArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res =
            match self.authorize_tool(&context, AuthRole::Admin, Some(&ws), "workspace_delete") {
                Ok(_) => exec_workspace_delete(&self.state, args).await,
                Err(e) => Err(e),
            };
        audit_tool_result(&self.state, "workspace_delete", Some(&ws), res)
    }

    #[tool(
        name = "workspace_branches",
        description = "List all branches in a workspace without booting a VM.",
        annotations(
            title = "List Branches",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_branches(
        &self,
        Parameters(args): Parameters<WorkspaceBranchesArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.authorize_tool(
            &context,
            AuthRole::Reader,
            Some(&ws),
            "workspace_branches",
        ) {
            Ok(_) => {
                let state = self.state.clone();
                run_blocking_mcp(move || exec_branches(&state, args)).await
            }
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "workspace_branches", Some(&ws), res)
    }

    #[tool(
        name = "workspace_log",
        description = "Return commit history for a workspace branch without booting a VM.",
        annotations(
            title = "Commit Log",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_log(
        &self,
        Parameters(args): Parameters<WorkspaceLogArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.authorize_tool(&context, AuthRole::Reader, Some(&ws), "workspace_log")
        {
            Ok(_) => {
                let state = self.state.clone();
                run_blocking_mcp(move || exec_log(&state, args)).await
            }
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "workspace_log", Some(&ws), res)
    }

    #[tool(
        name = "workspace_read",
        description = "Read a file from a workspace directly without booting a VM.",
        annotations(
            title = "Read File",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_read(
        &self,
        Parameters(args): Parameters<WorkspaceReadArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.authorize_tool(&context, AuthRole::Reader, Some(&ws), "workspace_read")
        {
            Ok(_) => {
                let state = self.state.clone();
                run_blocking_mcp(move || exec_read(&state, args)).await
            }
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "workspace_read", Some(&ws), res)
    }

    #[tool(
        name = "workspace_list",
        description = "List files inside a workspace directory without booting a VM.",
        annotations(
            title = "List Files",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_list(
        &self,
        Parameters(args): Parameters<WorkspaceListArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.authorize_tool(&context, AuthRole::Reader, Some(&ws), "workspace_list")
        {
            Ok(_) => {
                let state = self.state.clone();
                run_blocking_mcp(move || exec_list(&state, args)).await
            }
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "workspace_list", Some(&ws), res)
    }

    #[tool(
        name = "workspace_glob",
        description = "Match workspace paths with glob syntax without booting a VM.",
        annotations(
            title = "Glob Files",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_glob(
        &self,
        Parameters(args): Parameters<WorkspaceGlobArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.authorize_tool(&context, AuthRole::Reader, Some(&ws), "workspace_glob")
        {
            Ok(_) => {
                let state = self.state.clone();
                run_blocking_mcp(move || exec_glob(&state, args)).await
            }
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "workspace_glob", Some(&ws), res)
    }

    #[tool(
        name = "workspace_grep",
        description = "Regex search matching native ripgrep defaults (case-sensitive unless smart_case=true) without booting a VM.",
        annotations(
            title = "Grep Files",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_grep(
        &self,
        Parameters(args): Parameters<WorkspaceGrepArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.authorize_tool(&context, AuthRole::Reader, Some(&ws), "workspace_grep")
        {
            Ok(_) => {
                let state = self.state.clone();
                run_blocking_mcp(move || exec_grep(&state, args)).await
            }
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "workspace_grep", Some(&ws), res)
    }

    #[tool(
        name = "workspace_write",
        description = "Write and commit a file directly to the workspace without booting a VM.",
        annotations(
            title = "Write File",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_write(
        &self,
        Parameters(args): Parameters<WorkspaceWriteArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res =
            match self.authorize_tool(&context, AuthRole::Writer, Some(&ws), "workspace_write") {
                Ok(p) => {
                    let state = self.state.clone();
                    run_blocking_mcp(move || exec_write(&state, args, &p.subject)).await
                }
                Err(e) => Err(e),
            };
        audit_tool_result(&self.state, "workspace_write", Some(&ws), res)
    }

    #[tool(
        name = "workspace_edit",
        description = "Apply an exact text replacement commit without booting a VM.",
        annotations(
            title = "Edit File",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_edit(
        &self,
        Parameters(args): Parameters<WorkspaceEditArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.authorize_tool(&context, AuthRole::Writer, Some(&ws), "workspace_edit")
        {
            Ok(p) => {
                let state = self.state.clone();
                run_blocking_mcp(move || exec_edit(&state, args, &p.subject)).await
            }
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "workspace_edit", Some(&ws), res)
    }

    #[tool(
        name = "workspace_remove",
        description = "Delete a file or directory directly from a workspace without booting a VM.",
        annotations(
            title = "Remove Path",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_remove(
        &self,
        Parameters(args): Parameters<WorkspaceRemoveArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res =
            match self.authorize_tool(&context, AuthRole::Writer, Some(&ws), "workspace_remove") {
                Ok(p) => {
                    let state = self.state.clone();
                    run_blocking_mcp(move || exec_remove(&state, args, &p.subject)).await
                }
                Err(e) => Err(e),
            };
        audit_tool_result(&self.state, "workspace_remove", Some(&ws), res)
    }

    #[tool(
        name = "workspace_rename",
        description = "Rename or move a file or directory inside a workspace without booting a VM.",
        annotations(
            title = "Rename Path",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_rename(
        &self,
        Parameters(args): Parameters<WorkspaceRenameArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res =
            match self.authorize_tool(&context, AuthRole::Writer, Some(&ws), "workspace_rename") {
                Ok(_) => {
                    let state = self.state.clone();
                    run_blocking_mcp(move || exec_rename(&state, args)).await
                }
                Err(e) => Err(e),
            };
        audit_tool_result(&self.state, "workspace_rename", Some(&ws), res)
    }

    #[tool(
        name = "workspace_mkdir",
        description = "Create a directory inside a workspace without booting a VM.",
        annotations(
            title = "Make Directory",
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn workspace_mkdir(
        &self,
        Parameters(args): Parameters<WorkspaceMkdirArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res =
            match self.authorize_tool(&context, AuthRole::Writer, Some(&ws), "workspace_mkdir") {
                Ok(_) => {
                    let state = self.state.clone();
                    run_blocking_mcp(move || exec_mkdir(&state, args)).await
                }
                Err(e) => Err(e),
            };
        audit_tool_result(&self.state, "workspace_mkdir", Some(&ws), res)
    }

    #[tool(
        name = "fs_batch",
        description = "Atomically apply multiple file writes, deletes, mkdirs, renames, or symlinks in a single workspace commit without booting a VM.",
        annotations(
            title = "Batch Filesystem Operations",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn fs_batch(
        &self,
        Parameters(args): Parameters<FsBatchArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.authorize_tool(&context, AuthRole::Writer, Some(&ws), "fs_batch") {
            Ok(p) => {
                let state = self.state.clone();
                run_blocking_mcp(move || exec_fs_batch(&state, args, &p.subject)).await
            }
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "fs_batch", Some(&ws), res)
    }

    #[tool(
        name = "fs_stat",
        description = "Inspect metadata (exists, kind, size, blob hash, executable bit) for a path inside a workspace without booting a VM.",
        annotations(
            title = "Stat Path",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn fs_stat(
        &self,
        Parameters(args): Parameters<FsStatArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.authorize_tool(&context, AuthRole::Reader, Some(&ws), "fs_stat") {
            Ok(_) => {
                let state = self.state.clone();
                run_blocking_mcp(move || exec_fs_stat(&state, args)).await
            }
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "fs_stat", Some(&ws), res)
    }

    #[tool(
        name = "workspace_delete_branch",
        description = "Delete a non-main branch from a workspace and stop any compute attached to it.",
        annotations(
            title = "Delete Branch",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_delete_branch(
        &self,
        Parameters(args): Parameters<WorkspaceDeleteBranchArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.authorize_tool(
            &context,
            AuthRole::Writer,
            Some(&ws),
            "workspace_delete_branch",
        ) {
            Ok(_) => exec_delete_branch(&self.state, args).await,
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "workspace_delete_branch", Some(&ws), res)
    }

    #[tool(
        name = "workspace_diff",
        description = "Compute a unified diff between two commits without booting a VM.",
        annotations(
            title = "Diff Commits",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_diff(
        &self,
        Parameters(args): Parameters<WorkspaceDiffArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.authorize_tool(&context, AuthRole::Reader, Some(&ws), "workspace_diff")
        {
            Ok(_) => {
                let state = self.state.clone();
                run_blocking_mcp(move || exec_diff(&state, args)).await
            }
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "workspace_diff", Some(&ws), res)
    }

    #[tool(
        name = "workspace_patch",
        description = "Generate a git-apply compatible patch between two commits without booting a VM.",
        annotations(
            title = "Export Git Patch",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_patch(
        &self,
        Parameters(args): Parameters<WorkspaceDiffArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res =
            match self.authorize_tool(&context, AuthRole::Reader, Some(&ws), "workspace_patch") {
                Ok(_) => {
                    let state = self.state.clone();
                    run_blocking_mcp(move || exec_patch(&state, args)).await
                }
                Err(e) => Err(e),
            };
        audit_tool_result(&self.state, "workspace_patch", Some(&ws), res)
    }

    #[tool(
        name = "workspace_fork",
        description = "O(1) fork of a workspace commit into a new branch or a new workspace.",
        annotations(
            title = "Fork Workspace",
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn workspace_fork(
        &self,
        Parameters(args): Parameters<WorkspaceForkArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.principal_from_ctx(&context) {
            Ok(p) => {
                let state = self.state.clone();
                run_blocking_mcp(move || exec_fork(&state, args, &p)).await
            }
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "workspace_fork", Some(&ws), res)
    }

    #[tool(
        name = "workspace_fanout",
        description = "Atomically fan out N O(1) sibling branches ({prefix}-1..{prefix}-{count}) from a workspace branch or commit without copying files or booting a VM.",
        annotations(
            title = "Fan-Out Parallel Branches",
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn workspace_fanout(
        &self,
        Parameters(args): Parameters<WorkspaceFanoutArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res =
            match self.authorize_tool(&context, AuthRole::Writer, Some(&ws), "workspace_fanout") {
                Ok(p) => {
                    let state = self.state.clone();
                    run_blocking_mcp(move || exec_fanout(&state, args, &p.subject)).await
                }
                Err(e) => Err(e),
            };
        audit_tool_result(&self.state, "workspace_fanout", Some(&ws), res)
    }

    #[tool(
        name = "workspace_compare",
        description = "Compare two branches in a workspace directly without booting a VM, returning added/modified/deleted files, LCA, fast-forward/conflict preview, and unified diff.",
        annotations(
            title = "Compare Branches",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_compare(
        &self,
        Parameters(args): Parameters<WorkspaceCompareArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res =
            match self.authorize_tool(&context, AuthRole::Reader, Some(&ws), "workspace_compare") {
                Ok(_) => {
                    let state = self.state.clone();
                    run_blocking_mcp(move || exec_compare(&state, args)).await
                }
                Err(e) => Err(e),
            };
        audit_tool_result(&self.state, "workspace_compare", Some(&ws), res)
    }

    #[tool(
        name = "workspace_merge",
        description = "Perform a three-way merge between branches inside a workspace without booting a VM (omit `base` to auto-detect lowest common ancestor).",
        annotations(
            title = "Merge Branches",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_merge(
        &self,
        Parameters(args): Parameters<WorkspaceMergeArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res =
            match self.authorize_tool(&context, AuthRole::Writer, Some(&ws), "workspace_merge") {
                Ok(p) => {
                    let state = self.state.clone();
                    run_blocking_mcp(move || exec_merge(&state, args, &p.subject)).await
                }
                Err(e) => Err(e),
            };
        audit_tool_result(&self.state, "workspace_merge", Some(&ws), res)
    }

    #[tool(
        name = "workspace_rollback",
        description = "Atomically roll back a workspace branch head to a verified historical commit version ID without booting a VM.",
        annotations(
            title = "Rollback Branch",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_rollback(
        &self,
        Parameters(args): Parameters<WorkspaceRollbackArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.authorize_tool(
            &context,
            AuthRole::Writer,
            Some(&ws),
            "workspace_rollback",
        ) {
            Ok(p) => {
                let state = self.state.clone();
                run_blocking_mcp(move || exec_rollback(&state, args, &p.subject)).await
            }
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "workspace_rollback", Some(&ws), res)
    }

    #[tool(
        name = "workspace_policy_get",
        description = "Inspect a workspace's subtree scratch policy (scratch_prefixes excluded from versioned commits).",
        annotations(
            title = "Get Workspace Policy",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_policy_get(
        &self,
        Parameters(args): Parameters<WorkspacePolicyGetArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.authorize_tool(
            &context,
            AuthRole::Reader,
            Some(&ws),
            "workspace_policy_get",
        ) {
            Ok(_) => {
                let state = self.state.clone();
                run_blocking_mcp(move || exec_policy_get(&state, args)).await
            }
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "workspace_policy_get", Some(&ws), res)
    }

    #[tool(
        name = "workspace_policy_set",
        description = "Update a workspace's subtree scratch policy (scratch_prefixes), evicting warm leases and pruning host scratch directories.",
        annotations(
            title = "Set Workspace Policy",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn workspace_policy_set(
        &self,
        Parameters(args): Parameters<WorkspacePolicySetArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.authorize_tool(
            &context,
            AuthRole::Writer,
            Some(&ws),
            "workspace_policy_set",
        ) {
            Ok(p) => exec_policy_set(&self.state, args, &p.subject).await,
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "workspace_policy_set", Some(&ws), res)
    }

    #[tool(
        name = "compute_exec",
        description = "Attach on-demand compute to execute a shell command or argv. Mutations commit back by default (set commit=false to preview staged changes + unified_diff, and keep_staged=true to retain an attachment_id for compute_staged_commit/discard). Emits progress notifications when a progressToken is supplied. spec_hint=gpu requires approved=true.",
        annotations(
            title = "Execute Shell Command",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn compute_exec(
        &self,
        Parameters(args): Parameters<ComputeExecArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let progress = context
            .meta
            .get_progress_token()
            .map(|token| (context.peer.clone(), token));
        let res = match self.authorize_tool(&context, AuthRole::Writer, Some(&ws), "compute_exec") {
            Ok(p) => exec_compute(&self.state, args, progress, &p).await,
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "compute_exec", Some(&ws), res)
    }

    #[tool(
        name = "compute_staged_commit",
        description = "Atomically commit staged filesystem mutations from an active attachment_id retained via compute_exec(commit=false, keep_staged=true), releasing the attachment by default.",
        annotations(
            title = "Commit Staged Compute Changes",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn compute_staged_commit(
        &self,
        Parameters(args): Parameters<ComputeStagedCommitArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let res = match self.principal_from_ctx(&context) {
            Ok(p) => exec_compute_staged_commit(&self.state, args, &p).await,
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "compute_staged_commit", None, res)
    }

    #[tool(
        name = "compute_staged_discard",
        description = "Discard staged filesystem mutations from an active attachment_id retained via compute_exec(commit=false, keep_staged=true), releasing the attachment by default.",
        annotations(
            title = "Discard Staged Compute Changes",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn compute_staged_discard(
        &self,
        Parameters(args): Parameters<ComputeStagedDiscardArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let res = match self.principal_from_ctx(&context) {
            Ok(p) => exec_compute_staged_discard(&self.state, args, &p).await,
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "compute_staged_discard", None, res)
    }

    #[tool(
        name = "process_start",
        description = "Launch a long-running background process (e.g. dev server, GPU inference server, or test watcher) attached to a workspace branch.",
        annotations(
            title = "Start Background Process",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn process_start(
        &self,
        Parameters(args): Parameters<ProcessStartArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.authorize_tool(&context, AuthRole::Writer, Some(&ws), "process_start")
        {
            Ok(p) => exec_process_start(&self.state, args, &p).await,
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "process_start", Some(&ws), res)
    }

    #[tool(
        name = "process_list",
        description = "List active and recently exited background processes, optionally filtered by workspace_id.",
        annotations(
            title = "List Background Processes",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn process_list(
        &self,
        Parameters(args): Parameters<ProcessListArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let ws = args.workspace_id.clone();
        let res = match self.principal_from_ctx(&context) {
            Ok(p) => {
                let state = self.state.clone();
                run_blocking_mcp(move || exec_process_list(&state, args, &p)).await
            }
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "process_list", ws.as_deref(), res)
    }

    #[tool(
        name = "process_logs",
        description = "Fetch buffered stdout/stderr log entries from a managed background process.",
        annotations(
            title = "Read Process Logs",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn process_logs(
        &self,
        Parameters(args): Parameters<ProcessLogsArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let res = match self.principal_from_ctx(&context) {
            Ok(p) => {
                let state = self.state.clone();
                run_blocking_mcp(move || exec_process_logs(&state, args, &p)).await
            }
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "process_logs", None, res)
    }

    #[tool(
        name = "process_stop",
        description = "Stop a managed background process and optionally commit its filesystem mutations back to the workspace branch (defaults to commit=true).",
        annotations(
            title = "Stop Background Process",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn process_stop(
        &self,
        Parameters(args): Parameters<ProcessStopArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let res = match self.principal_from_ctx(&context) {
            Ok(p) => exec_process_stop(&self.state, args, &p).await,
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "process_stop", None, res)
    }

    #[tool(
        name = "audit_verify",
        description = "Verify the integrity of Kelson's tamper-evident append-only audit hash chain.",
        annotations(
            title = "Verify Audit Chain",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn audit_verify(&self, context: RequestContext<RoleServer>) -> CallToolResult {
        let res = match self.authorize_tool(&context, AuthRole::Admin, None, "audit_verify") {
            Ok(principal) => {
                if self.state.auth_enabled()
                    && (principal.scope_owner.is_some() || !principal.has_wildcard_workspaces())
                {
                    self.state.metrics.record_auth_failure();
                    self.state.record_audit_best_effort(
                        "auth.forbidden",
                        Actor::System,
                        None,
                        None,
                        json!({
                            "subject": principal.subject,
                            "role": principal.role.as_str(),
                            "action": "mcp.audit_verify",
                            "reason": "global audit verification requires non-tenant wildcard admin principal",
                        }),
                    );
                    Err(KelsonError::InvalidArgument(
                        "forbidden: global audit verification requires non-tenant wildcard admin credentials"
                            .to_string(),
                    ))
                } else {
                    let state = self.state.clone();
                    run_blocking_mcp(move || exec_audit_verify(&state)).await
                }
            }
            Err(e) => Err(e),
        };
        audit_tool_result(&self.state, "audit_verify", None, res)
    }
}

#[prompt_router]
impl KelsonMcpServer {
    /// Step-by-step isolated branch refactoring workflow.
    #[prompt(name = "safe_refactor")]
    async fn safe_refactor(
        &self,
        Parameters(args): Parameters<SafeRefactorPromptArgs>,
        context: RequestContext<RoleServer>,
    ) -> std::result::Result<GetPromptResult, McpError> {
        self.authorize_tool(
            &context,
            AuthRole::Reader,
            Some(&args.workspace_id),
            "prompt.safe_refactor",
        )
        .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
        let base_branch = args.branch.unwrap_or_else(|| "main".to_string());
        let text = match self.profile {
            McpProfile::Minimal => format!(
                "Refactor workspace `{ws}` (base branch `{branch}`) to achieve:\n\
                 {goal}\n\n\
                 Follow this Kelson workflow:\n\
                 1. Call `workspace_branch` (`action: \"list\"`, `workspace_id: \"{ws}\"`) and record the current head of `{branch}`.\n\
                 2. Call `workspace_branch` (`action: \"fork\"`, `workspace_id: \"{ws}\"`, `branch: \"{branch}\"`, `target: \"refactor/trial\"`) to isolate changes in O(1).\n\
                 3. Inspect files without booting a VM using `workspace_diff` (`mode: \"read\"` or `mode: \"grep\"` on `branch: \"refactor/trial\"`).\n\
                 4. Edit files and run builds/tests with `sandbox_exec` (`workspace_id: \"{ws}\"`, `branch: \"refactor/trial\"`; mutations auto-commit by default and return a signed `receipt_id`; pass `staged: true` for dry runs).\n\
                 5. Inspect changes via `workspace_diff` (`mode: \"stat\"` or `mode: \"patch\"`, `from_ref: \"{branch}\"`, `to_ref: \"refactor/trial\"`), and verify receipts via `workspace_policy` (`action: \"verify_receipt\"`).\n\
                 6. Once green, merge back into `{branch}` using `workspace_branch` (`action: \"merge\"`, `branch: \"refactor/trial\"`, `target: \"{branch}\"`).",
                ws = args.workspace_id,
                branch = base_branch,
                goal = args.goal,
            ),
            McpProfile::Legacy => format!(
                "Refactor workspace `{ws}` (base branch `{branch}`) to achieve:\n\
                 {goal}\n\n\
                 Follow this Kelson workflow:\n\
                 1. Call `workspace_branches` on `{ws}` and record the current head of `{branch}`.\n\
                 2. Call `workspace_fork` with `new_branch` (e.g. `refactor/trial`) to isolate changes in O(1).\n\
                 3. Use zero-VM tools (`workspace_list`, `workspace_glob`, `workspace_grep`, `workspace_read`, `workspace_edit`) on the trial branch.\n\
                 4. Run build/tests with `compute_exec` on the trial branch (mutations auto-commit by default; pass `commit: false` for dry runs).\n\
                 5. Inspect the result via `workspace_compare` or `workspace_patch` against `{branch}`.\n\
                 6. Once green, merge back into `{branch}` using `workspace_merge`.",
                ws = args.workspace_id,
                branch = base_branch,
                goal = args.goal,
            ),
        };
        Ok(
            GetPromptResult::new(vec![PromptMessage::new_text(Role::User, text)])
                .with_description("Isolated fork-edit-test-merge refactoring workflow"),
        )
    }

    /// Evaluate multiple implementation approaches in parallel sibling branches.
    #[prompt(name = "parallel_explore")]
    async fn parallel_explore(
        &self,
        Parameters(args): Parameters<ParallelExplorePromptArgs>,
        context: RequestContext<RoleServer>,
    ) -> std::result::Result<GetPromptResult, McpError> {
        self.authorize_tool(
            &context,
            AuthRole::Reader,
            Some(&args.workspace_id),
            "prompt.parallel_explore",
        )
        .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
        let text = match self.profile {
            McpProfile::Minimal => format!(
                "Explore multiple candidate approaches in workspace `{ws}`:\n\
                 {approaches}\n\n\
                 Workflow:\n\
                 1. Call `workspace_branch` (`action: \"fanout\"`, `workspace_id: \"{ws}\"`, `count: 2`, `target: \"exp\"`) to create sibling branches (`exp-1`, `exp-2`, ...) in O(1) without copying files.\n\
                 2. Implement and validate each branch independently with `sandbox_exec` (each execution auto-commits and returns a signed `receipt_id`).\n\
                 3. Compare each candidate against `main` using `workspace_diff` (`mode: \"stat\"` or `mode: \"patch\"`, `from_ref: \"main\"`, `to_ref: \"exp-1\"`), and verify receipts with `workspace_policy` (`action: \"verify_receipt\"`).\n\
                 4. Merge only the winning branch into `main` using `workspace_branch` (`action: \"merge\"`, `branch: \"<winner>\"`, `target: \"main\"`).",
                ws = args.workspace_id,
                approaches = args.approaches,
            ),
            McpProfile::Legacy => format!(
                "Explore multiple candidate approaches in workspace `{ws}`:\n\
                 {approaches}\n\n\
                 Workflow:\n\
                 1. Call `workspace_fanout` on `{ws}` to create sibling branches (`exp-1`, `exp-2`, ...) in O(1) without copying files.\n\
                 2. Implement and validate each branch independently with zero-VM edits and `compute_exec`.\n\
                 3. Compare each candidate against `main` using `workspace_compare`.\n\
                 4. Merge only the winning branch into `main` with `workspace_merge`.",
                ws = args.workspace_id,
                approaches = args.approaches,
            ),
        };
        Ok(
            GetPromptResult::new(vec![PromptMessage::new_text(Role::User, text)])
                .with_description("Parallel O(1) branch exploration and winner selection"),
        )
    }

    /// Review a git-apply compatible patch between two workspace commits.
    #[prompt(name = "review_patch")]
    async fn review_patch(
        &self,
        Parameters(args): Parameters<ReviewPatchPromptArgs>,
        context: RequestContext<RoleServer>,
    ) -> std::result::Result<GetPromptResult, McpError> {
        self.authorize_tool(
            &context,
            AuthRole::Reader,
            Some(&args.workspace_id),
            "prompt.review_patch",
        )
        .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
        let state_bg = self.state.clone();
        let ws_raw = args.workspace_id.clone();
        let from_ver = args.from_version.clone();
        let to_ver = args.to_version.clone();
        let patch_res = run_blocking_mcp(move || {
            let (ws, _) = parse_ws_and_branch(&ws_raw, None)?;
            state_bg.ws_store.diff_git_patch(
                &ws,
                &VersionId::new(&from_ver),
                &VersionId::new(&to_ver),
            )
        })
        .await;
        let patch_body = match patch_res {
            Ok(p) if !p.trim().is_empty() => p,
            Ok(_) => "(no differences between the specified commits)".to_string(),
            Err(e) => format!("(could not load patch directly: {e})"),
        };
        let text = format!(
            "Review the following patch in workspace `{ws}` (`{from}` -> `{to}`):\n\n\
             ```diff\n{patch}\n```\n\n\
             Check correctness, edge cases, error handling, tests, and any unintended changes.",
            ws = args.workspace_id,
            from = args.from_version,
            to = args.to_version,
            patch = patch_body,
        );
        Ok(
            GetPromptResult::new(vec![PromptMessage::new_text(Role::User, text)])
                .with_description("Code review prompt with embedded workspace patch"),
        )
    }
}

#[tool_handler(router = self.tool_router)]
#[prompt_handler(router = self.prompt_router)]
impl ServerHandler for KelsonMcpServer {
    fn get_info(&self) -> ServerConfig {
        let instructions = match self.profile {
            McpProfile::Minimal => {
                "Kelson Code-Mode workspace runtime: run native POSIX commands via sandbox_exec (auto-commits source changes with signed Ed25519 receipts), fork/fanout/merge/rollback in O(1) via workspace_branch, inspect diffs/files/grep without booting a VM via workspace_diff, and manage scratch policy or verify receipts via workspace_policy."
            }
            McpProfile::Legacy => {
                "Kelson provides versioned zero-VM workspaces and on-demand sandbox compute. Prefer zero-VM workspace_* and fs_* tools for reading, stat, searching, editing, batching, diffing, forking, fanning out, comparing, and merging; invoke compute_exec or process_* when shell/compiler/test/server execution is needed (mutations commit by default)."
            }
        };
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .enable_resources_subscribe()
                .enable_prompts()
                .build(),
        )
        .with_server_info(Implementation::new("kelson", env!("CARGO_PKG_VERSION")))
        .with_instructions(instructions.to_string())
    }

    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        let uris: Vec<String> = requested
            .resource_subscriptions
            .as_ref()
            .map(|list| {
                list.iter()
                    .filter(|u| u.starts_with("kelson://"))
                    .take(MAX_SUBSCRIPTIONS_PER_SESSION)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        if uris.is_empty() {
            return None;
        }
        let mut filter = SubscriptionFilter::default();
        filter.resource_subscriptions = Some(uris);
        Some(filter)
    }

    async fn listen(&self, context: SubscriptionContext) -> std::result::Result<(), McpError> {
        let principal = self
            .principal_from_ctx(context.request_context())
            .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
        authorize_principal(
            &self.state,
            &principal,
            AuthRole::Reader,
            None,
            "mcp.subscriptions.listen",
        )
        .map_err(|e| McpError::invalid_params(e.to_string(), None))?;

        let raw_uris = context
            .accepted()
            .resource_subscriptions
            .clone()
            .unwrap_or_default();
        let state_filter = self.state.clone();
        let p_filter = principal.clone();
        let uris: Vec<String> = tokio::task::spawn_blocking(move || {
            raw_uris
                .into_iter()
                .filter(|uri| {
                    extract_uri_workspace(uri).is_none_or(|ws_id| {
                        state_filter.authorize_workspace(&p_filter, ws_id, AuthRole::Reader)
                    })
                })
                .collect()
        })
        .await
        .unwrap_or_default();
        if uris.is_empty() {
            context.cancelled().await;
            return Ok(());
        }
        let mut rx = self.state.watch_tx.subscribe();
        let sink = context.sink().clone();
        loop {
            tokio::select! {
                _ = context.cancelled() => break,
                res = rx.recv() => {
                    match res {
                        Ok(ev) => {
                            let state_ev = self.state.clone();
                            let p_ev = principal.clone();
                            let ws_ev = ev.workspace_id.clone();
                            let allowed = tokio::task::spawn_blocking(move || {
                                state_ev.authorize_workspace(&p_ev, &ws_ev, AuthRole::Reader)
                            })
                            .await
                            .unwrap_or(false);
                            if !allowed {
                                continue;
                            }
                            for uri in &uris {
                                if watch_event_matches_uri(&ev, uri)
                                    && sink.notify_resource_updated(uri.clone()).await.is_err()
                                {
                                    return Ok(());
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
        Ok(())
    }

    #[allow(deprecated)]
    async fn subscribe(
        &self,
        request: SubscribeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> std::result::Result<(), McpError> {
        let uri = request.uri;
        if !uri.starts_with("kelson://") {
            return Err(McpError::invalid_params(
                format!("unsupported resource URI scheme for subscribe: {uri}"),
                Some(json!({ "uri": uri })),
            ));
        }
        let target_ws = extract_uri_workspace(&uri);
        let principal = self
            .authorize_tool(&context, AuthRole::Reader, target_ws, "resources.subscribe")
            .map_err(|e| McpError::invalid_params(e.to_string(), Some(json!({ "uri": uri }))))?;

        let sub_id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        let cancel = CancellationToken::new();
        {
            let mut subs = self.subscriptions.lock().await;
            if !subs.contains_key(&uri) && subs.len() >= MAX_SUBSCRIPTIONS_PER_SESSION {
                return Err(McpError::invalid_params(
                    format!(
                        "subscription limit exceeded (max {MAX_SUBSCRIPTIONS_PER_SESSION} per session)"
                    ),
                    Some(json!({ "uri": uri })),
                ));
            }
            if let Some((_, prev)) = subs.insert(uri.clone(), (sub_id, cancel.clone())) {
                prev.cancel();
            }
        }
        let mut rx = self.state.watch_tx.subscribe();
        let peer = context.peer.clone();
        let subs_map = Arc::clone(&self.subscriptions);
        let state_sub = self.state.clone();
        let uri_clone = uri.clone();
        tokio::spawn(async move {
            let mut liveness = tokio::time::interval(SUBSCRIPTION_LIVENESS_POLL);
            liveness.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            liveness.tick().await;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = liveness.tick() => {
                        if peer.is_transport_closed() {
                            break;
                        }
                    }
                    res = rx.recv() => {
                        match res {
                            Ok(ev) => {
                                let st = state_sub.clone();
                                let p_ev = principal.clone();
                                let ws_ev = ev.workspace_id.clone();
                                let allowed = tokio::task::spawn_blocking(move || {
                                    st.authorize_workspace(&p_ev, &ws_ev, AuthRole::Reader)
                                })
                                .await
                                .unwrap_or(false);
                                if !allowed {
                                    continue;
                                }
                                if watch_event_matches_uri(&ev, &uri_clone)
                                    && (peer.is_transport_closed()
                                        || peer
                                            .notify_resource_updated(
                                                ResourceUpdatedNotificationParam::new(uri_clone.clone()),
                                            )
                                            .await
                                            .is_err())
                                {
                                    break;
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
            cancel.cancel();
            let mut subs = subs_map.lock().await;
            if subs
                .get(&uri_clone)
                .is_some_and(|(cur_id, _)| *cur_id == sub_id)
            {
                subs.remove(&uri_clone);
            }
        });
        Ok(())
    }

    #[allow(deprecated)]
    async fn unsubscribe(
        &self,
        request: UnsubscribeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> std::result::Result<(), McpError> {
        let target_ws = extract_uri_workspace(&request.uri);
        let _ = self
            .authorize_tool(
                &context,
                AuthRole::Reader,
                target_ws,
                "resources.unsubscribe",
            )
            .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
        let mut subs = self.subscriptions.lock().await;
        if let Some((_, cancel)) = subs.remove(&request.uri) {
            cancel.cancel();
        }
        Ok(())
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> std::result::Result<ListResourcesResult, McpError> {
        let principal = self
            .authorize_tool(&context, AuthRole::Reader, None, "resources.list")
            .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
        let state = self.state.clone();
        let resources = tokio::task::spawn_blocking(move || {
            let mut resources = vec![
                Resource::new("kelson://workspaces", "workspaces")
                    .with_title("All Kelson Workspaces")
                    .with_description("JSON list of workspaces with branch heads and generations")
                    .with_mime_type("application/json"),
            ];
            if let Ok(ids) = state.ws_store.list_workspaces() {
                let raw_ids: Vec<String> = ids.into_iter().map(|id| id.0).collect();
                let visible = state.filter_visible_workspaces(&principal, raw_ids);
                for ws_id in visible.into_iter().take(MAX_LISTED_WORKSPACE_RESOURCES) {
                    let uri = format!("kelson://workspace/{ws_id}/branches");
                    resources.push(
                        Resource::new(uri, format!("{ws_id}-branches"))
                            .with_title(format!("Branches for {ws_id}"))
                            .with_description("Branch heads and generations")
                            .with_mime_type("application/json"),
                    );
                }
            }
            resources
        })
        .await
        .map_err(|e| McpError::internal_error(format!("list_resources task failed: {e}"), None))?;
        Ok(ListResourcesResult {
            resources,
            ..Default::default()
        })
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> std::result::Result<ListResourceTemplatesResult, McpError> {
        Ok(ListResourceTemplatesResult {
            resource_templates: vec![
                ResourceTemplate::new(
                    "kelson://workspace/{ws_id}/{branch}/file/{path}",
                    "workspace_file",
                )
                .with_title("Workspace File")
                .with_description("Read a file from a workspace branch without booting a VM")
                .with_mime_type("text/plain"),
                ResourceTemplate::new(
                    "kelson://workspace/{ws_id}/{branch}/log",
                    "workspace_branch_log",
                )
                .with_title("Branch Commit Log")
                .with_description("Recent commits on a workspace branch as JSON")
                .with_mime_type("application/json"),
                ResourceTemplate::new("kelson://workspace/{ws_id}/branches", "workspace_branches")
                    .with_title("Workspace Branches")
                    .with_description("All branches in a workspace as JSON")
                    .with_mime_type("application/json"),
            ],
            ..Default::default()
        })
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        context: RequestContext<RoleServer>,
    ) -> std::result::Result<ReadResourceResponse, McpError> {
        let uri_owned = request.uri.clone();
        let principal = self.principal_from_ctx(&context).map_err(|e| {
            McpError::invalid_params(e.to_string(), Some(json!({ "uri": uri_owned })))
        })?;
        if uri_owned == "kelson://workspaces" {
            let state = self.state.clone();
            let body = run_blocking_mcp(move || exec_list_all(&state, &principal))
                .await
                .map_err(|e| {
                    McpError::invalid_params(format!("failed to list workspaces: {e}"), None)
                })?;
            let text = serde_json::to_string_pretty(&body).unwrap_or_else(|_| body.to_string());
            return Ok(ReadResourceResult::new(vec![
                ResourceContents::text(text, request.uri).with_mime_type("application/json"),
            ])
            .into());
        }

        let Some(rest) = uri_owned
            .strip_prefix("kelson://workspace/")
            .or_else(|| uri_owned.strip_prefix("kelson://"))
        else {
            return Err(McpError::resource_not_found(
                "resource_not_found",
                Some(json!({ "uri": uri_owned })),
            ));
        };

        let Some((ws_raw, after_ws)) = rest.split_once('/') else {
            return Err(McpError::resource_not_found(
                "resource_not_found",
                Some(json!({ "uri": uri_owned })),
            ));
        };
        if validate_identifier("workspace_id", ws_raw, false).is_err() {
            return Err(McpError::invalid_params(
                format!("invalid workspace_id '{ws_raw}'"),
                Some(json!({ "uri": uri_owned })),
            ));
        }
        authorize_principal(
            &self.state,
            &principal,
            AuthRole::Reader,
            Some(ws_raw),
            "mcp.resources.read",
        )
        .map_err(|e| McpError::invalid_params(e.to_string(), Some(json!({ "uri": uri_owned }))))?;
        let ws = WorkspaceId::new(ws_raw);
        let after_ws = after_ws.to_string();

        if after_ws == "branches" {
            let state = self.state.clone();
            let ws_bg = ws.clone();
            let uri_err = uri_owned.clone();
            let branches: Vec<BranchRefDto> = tokio::task::spawn_blocking(move || {
                state
                    .ws_store
                    .list_branches(&ws_bg)
                    .map_err(|e| {
                        McpError::resource_not_found(e.to_string(), Some(json!({ "uri": uri_err })))
                    })
                    .map(|v| v.into_iter().map(branch_ref_to_dto).collect())
            })
            .await
            .map_err(|e| {
                McpError::internal_error(format!("read_resource task failed: {e}"), None)
            })??;
            if branches.is_empty() {
                return Err(McpError::resource_not_found(
                    format!("workspace {ws} not found"),
                    Some(json!({ "uri": uri_owned })),
                ));
            }
            self.state.metrics.record_offline_op();
            let text =
                serde_json::to_string_pretty(&json!({ "workspace_id": ws, "branches": branches }))
                    .unwrap_or_default();
            return Ok(ReadResourceResult::new(vec![
                ResourceContents::text(text, request.uri).with_mime_type("application/json"),
            ])
            .into());
        }

        if let Some(encoded_branch) = after_ws.strip_suffix("/log") {
            let decoded_branch = percent_decode_utf8(encoded_branch)
                .map_err(|msg| McpError::invalid_params(msg, Some(json!({ "uri": uri_owned }))))?;
            if validate_identifier("branch", &decoded_branch, true).is_err() {
                return Err(McpError::invalid_params(
                    format!("invalid branch '{decoded_branch}'"),
                    Some(json!({ "uri": uri_owned })),
                ));
            }
            let branch = BranchName::new(decoded_branch);
            let state = self.state.clone();
            let ws_bg = ws.clone();
            let br_bg = branch.clone();
            let uri_err = uri_owned.clone();
            let commits: Vec<CommitSummaryDto> = tokio::task::spawn_blocking(move || {
                let head = state.ws_store.head(&ws_bg, &br_bg).map_err(|e| {
                    McpError::resource_not_found(e.to_string(), Some(json!({ "uri": uri_err })))
                })?;
                state
                    .ws_store
                    .commit_log(&ws_bg, &head, DEFAULT_LOG_LIMIT)
                    .map_err(|e| {
                        McpError::resource_not_found(e.to_string(), Some(json!({ "uri": uri_err })))
                    })
                    .map(|v| v.into_iter().map(commit_to_dto).collect())
            })
            .await
            .map_err(|e| {
                McpError::internal_error(format!("read_resource task failed: {e}"), None)
            })??;
            self.state.metrics.record_offline_op();
            let text = serde_json::to_string_pretty(&json!({
                "workspace_id": ws,
                "branch": branch,
                "commits": commits,
            }))
            .unwrap_or_default();
            return Ok(ReadResourceResult::new(vec![
                ResourceContents::text(text, request.uri).with_mime_type("application/json"),
            ])
            .into());
        }

        if let Some((encoded_branch, encoded_path)) = after_ws.split_once("/file/") {
            let decoded_branch = percent_decode_utf8(encoded_branch)
                .map_err(|msg| McpError::invalid_params(msg, Some(json!({ "uri": uri_owned }))))?;
            if validate_identifier("branch", &decoded_branch, true).is_err() {
                return Err(McpError::invalid_params(
                    format!("invalid branch '{decoded_branch}'"),
                    Some(json!({ "uri": uri_owned })),
                ));
            }
            let decoded_path = percent_decode_utf8(encoded_path)
                .map_err(|msg| McpError::invalid_params(msg, Some(json!({ "uri": uri_owned }))))?;
            let branch = BranchName::new(decoded_branch);
            let state = self.state.clone();
            let ws_bg = ws.clone();
            let uri_err = uri_owned.clone();
            let bytes = tokio::task::spawn_blocking(move || {
                let head = state.ws_store.head(&ws_bg, &branch).map_err(|e| {
                    McpError::resource_not_found(e.to_string(), Some(json!({ "uri": uri_err })))
                })?;
                let tree = state.ws_store.load_tree_at(&ws_bg, &head).map_err(|e| {
                    McpError::resource_not_found(e.to_string(), Some(json!({ "uri": uri_err })))
                })?;
                let resolved = tree.resolve_path(&decoded_path, true, false).map_err(|e| {
                    McpError::resource_not_found(e.to_string(), Some(json!({ "uri": uri_err })))
                })?;
                if resolved.kind == ResolvedKind::Directory {
                    return Err(McpError::invalid_params(
                        format!("path is a directory: {decoded_path}"),
                        Some(json!({ "uri": uri_err })),
                    ));
                }
                let entry = resolved.entry.ok_or_else(|| {
                    McpError::resource_not_found(
                        format!("file not found: {decoded_path}"),
                        Some(json!({ "uri": uri_err })),
                    )
                })?;
                state
                    .ws_store
                    .cas()
                    .get_bytes(&entry.blob_hash)
                    .map_err(|e| {
                        McpError::resource_not_found(e.to_string(), Some(json!({ "uri": uri_err })))
                    })
            })
            .await
            .map_err(|e| {
                McpError::internal_error(format!("read_resource task failed: {e}"), None)
            })??;
            self.state.metrics.record_offline_op();
            let contents = match String::from_utf8(bytes) {
                Ok(text) => ResourceContents::text(text, request.uri).with_mime_type("text/plain"),
                Err(err) => ResourceContents::blob(BASE64.encode(err.into_bytes()), request.uri)
                    .with_mime_type("application/octet-stream"),
            };
            return Ok(ReadResourceResult::new(vec![contents]).into());
        }

        Err(McpError::resource_not_found(
            "resource_not_found",
            Some(json!({ "uri": uri_owned })),
        ))
    }
}

// ---------------------------------------------------------------------------
// Public entry points (stdio, Streamable HTTP, direct helpers)
// ---------------------------------------------------------------------------

/// Runs the official `rmcp` stdio MCP server with active warm-lease reaping using the
/// default Kelson `Minimal` 4-tool profile (respecting `KELSON_MCP_PROFILE`).
pub async fn serve_mcp_stdio(state: AppState) -> KelsonResult<()> {
    let profile = McpProfile::resolve(None)?;
    serve_mcp_stdio_with_profile(state, profile).await
}

/// Runs the official `rmcp` stdio MCP server with an explicit [`McpProfile`].
pub async fn serve_mcp_stdio_with_profile(
    state: AppState,
    profile: McpProfile,
) -> KelsonResult<()> {
    state.leases.start_reaper();
    let res = async {
        let service = KelsonMcpServer::new_with_profile(state.clone(), false, profile)
            .serve(rmcp::transport::stdio())
            .await
            .map_err(|e| {
                KelsonError::Io(std::io::Error::other(format!(
                    "failed to start MCP stdio server: {e}"
                )))
            })?;
        service.waiting().await.map_err(|e| {
            KelsonError::Io(std::io::Error::other(format!(
                "MCP stdio server error: {e}"
            )))
        })?;
        Ok(())
    }
    .await;
    state.shutdown().await;
    res
}

/// Builds the Streamable HTTP `/mcp` Tower/Axum service backed by `KelsonMcpServer`
/// with an explicit [`McpProfile`], returning both the service and its `LocalSessionManager`.
pub fn streamable_http_service_with_manager_and_profile(
    state: AppState,
    ct: CancellationToken,
    profile: McpProfile,
) -> (
    StreamableHttpService<KelsonMcpServer, LocalSessionManager>,
    Arc<LocalSessionManager>,
) {
    let mut config = StreamableHttpServerConfig::default()
        .with_cancellation_token(ct)
        .with_json_response(true)
        .with_max_request_body_bytes(64 * 1024 * 1024);
    let mut explicit_allowed_hosts = false;
    if let Ok(extra_hosts) = std::env::var("KELSON_MCP_ALLOWED_HOSTS") {
        for host in extra_hosts
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            explicit_allowed_hosts = true;
            if !config
                .allowed_hosts
                .iter()
                .any(|h| h.eq_ignore_ascii_case(host))
            {
                config.allowed_hosts.push(host.to_string());
            }
        }
    }
    if state.auth_enabled() && !explicit_allowed_hosts {
        // When authentication is enabled and no explicit `KELSON_MCP_ALLOWED_HOSTS` allowlist
        // is set, Kelson's outer `host_and_origin_guard_middleware` already enforces Host/Origin
        // DNS-rebinding protection; disabling rmcp's default loopback-only `allowed_hosts` allows
        // authenticated remote, Ingress, and Docker `/mcp` deployments without spurious 403s.
        config = config.disable_allowed_hosts();
    }
    let session_manager = Arc::new(LocalSessionManager::default());
    let svc = StreamableHttpService::new(
        move || {
            Ok(KelsonMcpServer::new_with_profile(
                state.clone(),
                true,
                profile,
            ))
        },
        Arc::clone(&session_manager),
        config,
    );
    (svc, session_manager)
}

/// Builds the Streamable HTTP `/mcp` Tower/Axum service backed by `KelsonMcpServer`,
/// returning both the service and its `LocalSessionManager` handle so middleware can
/// actively close evicted or idle sessions (uses Legacy profile for programmatic backward compat).
pub fn streamable_http_service_with_manager(
    state: AppState,
    ct: CancellationToken,
) -> (
    StreamableHttpService<KelsonMcpServer, LocalSessionManager>,
    Arc<LocalSessionManager>,
) {
    streamable_http_service_with_manager_and_profile(state, ct, McpProfile::Legacy)
}

/// Builds the Streamable HTTP `/mcp` Tower/Axum service backed by `KelsonMcpServer`.
/// Each HTTP session receives its own isolated `KelsonMcpServer` and subscription table.
pub fn streamable_http_service(
    state: AppState,
    ct: CancellationToken,
) -> StreamableHttpService<KelsonMcpServer, LocalSessionManager> {
    streamable_http_service_with_manager(state, ct).0
}

/// Returns the JSON list of MCP tool definitions for the given [`McpProfile`].
pub fn tool_definitions_for_profile(profile: McpProfile) -> Value {
    let tools = match profile {
        McpProfile::Minimal => KelsonMcpServer::minimal_tool_router().list_all(),
        McpProfile::Legacy => KelsonMcpServer::tool_router().list_all(),
    };
    serde_json::to_value(tools).unwrap_or_else(|_| Value::Array(Vec::new()))
}

/// Returns the JSON list of Legacy (34-tool) MCP tool definitions generated from `KelsonMcpServer`.
pub fn tool_definitions() -> Value {
    tool_definitions_for_profile(McpProfile::Legacy)
}

/// Directly dispatches a named MCP tool using JSON arguments (supports both Minimal & Legacy tools).
pub async fn dispatch_tool(state: &AppState, name: &str, args: &Value) -> KelsonResult<Value> {
    fn parse_args<T: for<'de> Deserialize<'de>>(name: &str, args: &Value) -> KelsonResult<T> {
        serde_json::from_value(args.clone()).map_err(|e| {
            KelsonError::InvalidArgument(format!("invalid arguments for MCP tool '{name}': {e}"))
        })
    }

    let principal = AuthPrincipal::anonymous_admin();
    let ws_id = args.get("workspace_id").and_then(Value::as_str);
    let res = match name {
        "sandbox_exec" => {
            exec_sandbox_code_mode(state, parse_args(name, args)?, None, &principal).await
        }
        "workspace_branch" => {
            exec_workspace_branch_code_mode(state, parse_args(name, args)?, &principal).await
        }
        "workspace_policy" => {
            exec_workspace_policy_code_mode(state, parse_args(name, args)?, &principal).await
        }
        "workspace_list_all" => exec_list_all(state, &principal),
        "workspace_create" => exec_create(state, parse_args(name, args)?, &principal),
        "workspace_delete" => exec_workspace_delete(state, parse_args(name, args)?).await,
        "workspace_branches" => exec_branches(state, parse_args(name, args)?),
        "workspace_log" => exec_log(state, parse_args(name, args)?),
        "workspace_read" => exec_read(state, parse_args(name, args)?),
        "workspace_list" => exec_list(state, parse_args(name, args)?),
        "workspace_glob" => exec_glob(state, parse_args(name, args)?),
        "workspace_grep" => exec_grep(state, parse_args(name, args)?),
        "workspace_write" => exec_write(state, parse_args(name, args)?, &principal.subject),
        "workspace_edit" => exec_edit(state, parse_args(name, args)?, &principal.subject),
        "workspace_remove" => exec_remove(state, parse_args(name, args)?, &principal.subject),
        "workspace_rename" => exec_rename(state, parse_args(name, args)?),
        "workspace_mkdir" => exec_mkdir(state, parse_args(name, args)?),
        "fs_batch" => exec_fs_batch(state, parse_args(name, args)?, &principal.subject),
        "fs_stat" => exec_fs_stat(state, parse_args(name, args)?),
        "workspace_delete_branch" => exec_delete_branch(state, parse_args(name, args)?).await,
        "workspace_diff" => {
            if args.get("from").is_some() && args.get("to").is_some() && args.get("mode").is_none()
            {
                exec_diff(state, parse_args(name, args)?)
            } else {
                exec_workspace_diff_code_mode(state, parse_args(name, args)?)
            }
        }
        "workspace_patch" => exec_patch(state, parse_args(name, args)?),
        "workspace_fork" => exec_fork(state, parse_args(name, args)?, &principal),
        "workspace_fanout" => exec_fanout(state, parse_args(name, args)?, &principal.subject),
        "workspace_compare" => exec_compare(state, parse_args(name, args)?),
        "workspace_merge" => exec_merge(state, parse_args(name, args)?, &principal.subject),
        "workspace_rollback" => exec_rollback(state, parse_args(name, args)?, &principal.subject),
        "workspace_policy_get" => exec_policy_get(state, parse_args(name, args)?),
        "workspace_policy_set" => {
            exec_policy_set(state, parse_args(name, args)?, &principal.subject).await
        }
        "compute_exec" => exec_compute(state, parse_args(name, args)?, None, &principal).await,
        "compute_staged_commit" => {
            exec_compute_staged_commit(state, parse_args(name, args)?, &principal).await
        }
        "compute_staged_discard" => {
            exec_compute_staged_discard(state, parse_args(name, args)?, &principal).await
        }
        "process_start" => exec_process_start(state, parse_args(name, args)?, &principal).await,
        "process_list" => exec_process_list(state, parse_args(name, args)?, &principal),
        "process_logs" => exec_process_logs(state, parse_args(name, args)?, &principal),
        "process_stop" => exec_process_stop(state, parse_args(name, args)?, &principal).await,
        "audit_verify" => exec_audit_verify(state),
        other => Err(KelsonError::InvalidArgument(format!(
            "unknown MCP tool: {other}"
        ))),
    };
    record_mcp_tool_audit(state, name, ws_id, &res);
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_advertises_34_tools_and_subscribe_capability() {
        let defs = tool_definitions();
        let arr = defs.as_array().expect("tools array");
        assert_eq!(arr.len(), 34, "expected 34 MCP tools, got {}", arr.len());

        let expected = [
            "workspace_list_all",
            "workspace_create",
            "workspace_delete",
            "workspace_branches",
            "workspace_log",
            "workspace_read",
            "workspace_list",
            "workspace_glob",
            "workspace_grep",
            "workspace_write",
            "workspace_edit",
            "workspace_remove",
            "workspace_rename",
            "workspace_mkdir",
            "fs_batch",
            "fs_stat",
            "workspace_delete_branch",
            "workspace_diff",
            "workspace_patch",
            "workspace_fork",
            "workspace_fanout",
            "workspace_compare",
            "workspace_merge",
            "workspace_rollback",
            "workspace_policy_get",
            "workspace_policy_set",
            "compute_exec",
            "compute_staged_commit",
            "compute_staged_discard",
            "process_start",
            "process_list",
            "process_logs",
            "process_stop",
            "audit_verify",
        ];
        for name in expected {
            assert!(
                arr.iter().any(|t| t["name"] == name),
                "missing expected MCP tool: {name}"
            );
        }

        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path()).unwrap();
        let server = KelsonMcpServer::new(state);
        let info = server.get_info();
        assert_eq!(
            info.capabilities
                .resources
                .as_ref()
                .and_then(|r| r.subscribe),
            Some(true)
        );
    }

    #[test]
    fn watch_event_uri_matching_handles_standard_and_short_uris() {
        let ev = WatchEvent {
            workspace_id: "ws1".into(),
            branch: "feat/a".into(),
            head: "abc".into(),
            generation: 2,
            deleted: false,
        };
        assert!(watch_event_matches_uri(&ev, "kelson://workspaces"));
        assert!(watch_event_matches_uri(
            &ev,
            "kelson://workspace/ws1/branches"
        ));
        assert!(watch_event_matches_uri(
            &ev,
            "kelson://workspace/ws1/feat%2Fa/file/src/main.rs"
        ));
        assert!(watch_event_matches_uri(
            &ev,
            "kelson://workspace/ws1/feat%2Fa/log"
        ));
        assert!(watch_event_matches_uri(
            &ev,
            "kelson://ws1/feat%2Fa/src/main.rs"
        ));
        assert!(!watch_event_matches_uri(
            &ev,
            "kelson://workspace/ws1/main/file/src/main.rs"
        ));
        assert!(!watch_event_matches_uri(
            &ev,
            "kelson://workspace/other/feat%2Fa/file/src/main.rs"
        ));
    }

    #[tokio::test]
    async fn mcp_new_tools_auto_merge_batch_stat_process_delete_and_audit() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path()).unwrap();

        dispatch_tool(
            &state,
            "workspace_create",
            &json!({ "workspace_id": "mcp-new" }),
        )
        .await
        .unwrap();

        // fs_batch atomic multi-file write + mkdir
        let batch = dispatch_tool(
            &state,
            "fs_batch",
            &json!({
                "workspace_id": "mcp-new",
                "ops": [
                    { "op": "write", "path": "a.txt", "content": "alpha\n" },
                    { "op": "write", "path": "b.txt", "content": "beta\n", "executable": true },
                    { "op": "mkdir", "path": "sub" }
                ]
            }),
        )
        .await
        .unwrap();
        assert_eq!(batch["ops_applied"], 3);

        // fs_stat on existing file + missing file
        let stat_a = dispatch_tool(
            &state,
            "fs_stat",
            &json!({ "workspace_id": "mcp-new", "path": "a.txt" }),
        )
        .await
        .unwrap();
        assert_eq!(stat_a["exists"], true);
        assert_eq!(stat_a["size"], 6);
        assert!(stat_a["hash"].is_string());

        let stat_missing = dispatch_tool(
            &state,
            "fs_stat",
            &json!({ "workspace_id": "mcp-new", "path": "nope.txt" }),
        )
        .await
        .unwrap();
        assert_eq!(stat_missing["exists"], false);

        // workspace_merge with omitted `base` (auto-LCA)
        dispatch_tool(
            &state,
            "workspace_fork",
            &json!({ "workspace_id": "mcp-new", "new_branch": "feature" }),
        )
        .await
        .unwrap();
        dispatch_tool(
            &state,
            "workspace_write",
            &json!({
                "workspace_id": "mcp-new",
                "branch": "feature",
                "path": "feat.txt",
                "content": "from feature\n"
            }),
        )
        .await
        .unwrap();
        let merged = dispatch_tool(
            &state,
            "workspace_merge",
            &json!({
                "workspace_id": "mcp-new",
                "ours": "main",
                "theirs": "feature"
            }),
        )
        .await
        .unwrap();
        assert_eq!(merged["clean"], true);
        let read_feat = dispatch_tool(
            &state,
            "workspace_read",
            &json!({ "workspace_id": "mcp-new", "path": "feat.txt" }),
        )
        .await
        .unwrap();
        assert_eq!(read_feat["content"], "from feature\n");

        // process_start -> process_list -> process_logs -> process_stop
        let proc_info = dispatch_tool(
            &state,
            "process_start",
            &json!({
                "workspace_id": "mcp-new",
                "command": "echo hello-proc && echo done > proc.out && sleep 5"
            }),
        )
        .await
        .unwrap();
        let proc_id = proc_info["proc_id"].as_str().unwrap().to_string();

        let plist = dispatch_tool(
            &state,
            "process_list",
            &json!({ "workspace_id": "mcp-new" }),
        )
        .await
        .unwrap();
        assert!(
            plist["processes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["proc_id"] == proc_id)
        );

        // Wait briefly for echo output to land in buffer.
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        let logs = dispatch_tool(&state, "process_logs", &json!({ "proc_id": proc_id }))
            .await
            .unwrap();
        let joined: String = logs["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["text"].as_str())
            .collect();
        assert!(joined.contains("hello-proc"), "got logs: {joined:?}");

        let stopped = dispatch_tool(
            &state,
            "process_stop",
            &json!({ "proc_id": proc_id, "commit": true }),
        )
        .await
        .unwrap();
        assert_eq!(stopped["stopped"], true);

        // audit_verify confirms audit chain is valid and contains MCP tool records.
        let audit = dispatch_tool(&state, "audit_verify", &json!({}))
            .await
            .unwrap();
        assert_eq!(audit["valid"], true);
        assert!(audit["count"].as_u64().unwrap_or(0) >= 5);

        // workspace_delete removes the workspace cleanly.
        let del = dispatch_tool(
            &state,
            "workspace_delete",
            &json!({ "workspace_id": "mcp-new" }),
        )
        .await
        .unwrap();
        assert_eq!(del["deleted"], true);
        let after_del = dispatch_tool(
            &state,
            "workspace_branches",
            &json!({ "workspace_id": "mcp-new" }),
        )
        .await
        .unwrap();
        assert!(after_del["branches"].as_array().unwrap().is_empty());
        assert!(
            dispatch_tool(
                &state,
                "workspace_read",
                &json!({ "workspace_id": "mcp-new", "path": "a.txt" }),
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn live_http_mcp_enforces_extension_rbac_quotas_and_subscription_scope() {
        use crate::auth::extract_bearer_token;
        use crate::extensions::{AppExtensions, AuthDecision, AuthProvider, QuotaEnforcer};
        use axum::http::HeaderMap;
        use std::net::IpAddr;

        struct McpTestAuth;
        impl AuthProvider for McpTestAuth {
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
                match extract_bearer_token(headers) {
                    Some("tok-admin") => {
                        AuthDecision::Allowed(AuthPrincipal::admin().with_subject("admin-1"))
                    }
                    Some("tok-writer-1") => AuthDecision::Allowed(AuthPrincipal::new(
                        "writer-1",
                        AuthRole::Writer,
                        Some(vec!["ws-1".to_string()]),
                    )),
                    Some("tok-reader-1") => AuthDecision::Allowed(AuthPrincipal::new(
                        "reader-1",
                        AuthRole::Reader,
                        Some(vec!["ws-1".to_string()]),
                    )),
                    _ => AuthDecision::Unauthorized {
                        message: "invalid token".to_string(),
                        www_authenticate: None,
                    },
                }
            }
        }

        struct McpTestQuota;
        impl QuotaEnforcer for McpTestQuota {
            fn check_rate_limit(
                &self,
                _subject: &str,
                _client_ip: &str,
            ) -> std::result::Result<(), u64> {
                Ok(())
            }

            fn check_workspace_create(
                &self,
                current_count: usize,
            ) -> std::result::Result<(), String> {
                if current_count >= 2 {
                    return Err("quota_exceeded: workspace limit reached".to_string());
                }
                Ok(())
            }

            fn check_workspace_bytes(
                &self,
                ws_id: &str,
                projected_bytes: u64,
            ) -> std::result::Result<(), String> {
                if projected_bytes > 64 {
                    return Err(format!(
                        "quota_exceeded: {ws_id} exceeds 64 byte limit ({projected_bytes})"
                    ));
                }
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open_with_extensions_async(
            crate::state::AppConfig {
                data_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
            AppExtensions {
                auth_provider: Some(Arc::new(McpTestAuth)),
                quota_enforcer: Some(Arc::new(McpTestQuota)),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // Seed ws-1 and ws-2.
        let ws1 = WorkspaceId::new("ws-1");
        let ws2 = WorkspaceId::new("ws-2");
        let main = BranchName::main_branch();
        state.ws_store.create_workspace(Some(ws1.clone())).unwrap();
        state.ws_store.create_workspace(Some(ws2.clone())).unwrap();
        {
            let mut tx = state
                .ws_store
                .begin(&ws1, &main, Provenance::system())
                .unwrap();
            tx.write("a.txt", b"hello\n", false).unwrap();
            tx.commit("seed ws-1").unwrap();
        }
        {
            let mut tx = state
                .ws_store
                .begin(&ws2, &main, Provenance::system())
                .unwrap();
            tx.write("secret.txt", b"top-secret\n", false).unwrap();
            tx.commit("seed ws-2").unwrap();
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let app = crate::http::router_with_shutdown(state.clone(), shutdown.clone());
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let client = reqwest::Client::new();
        let url = format!("http://{addr}/mcp");

        async fn mcp_call(
            client: &reqwest::Client,
            url: &str,
            token: &str,
            sid: Option<&str>,
            body: Value,
        ) -> (reqwest::StatusCode, Option<String>, Value) {
            let mut req = client
                .post(url)
                .bearer_auth(token)
                .header("accept", "application/json, text/event-stream")
                .header("content-type", "application/json")
                .json(&body);
            if let Some(s) = sid {
                req = req.header("mcp-session-id", s);
                req = req.header("mcp-protocol-version", "2025-11-25");
            }
            let resp = req.send().await.unwrap();
            let status = resp.status();
            let new_sid = resp
                .headers()
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok())
                .map(String::from);
            let text = resp.text().await.unwrap_or_default();
            let parsed = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| {
                text.lines()
                    .filter_map(|l| l.strip_prefix("data:").map(str::trim))
                    .filter(|l| !l.is_empty())
                    .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                    .next_back()
                    .unwrap_or_else(|| json!({ "raw": text }))
            });
            (status, new_sid, parsed)
        }

        async fn init_session(client: &reqwest::Client, url: &str, token: &str) -> String {
            let (st, sid, _) = mcp_call(
                client,
                url,
                token,
                None,
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": { "name": "rbac-test", "version": "1.0" }
                    }
                }),
            )
            .await;
            assert_eq!(st, reqwest::StatusCode::OK);
            let sid = sid.expect("mcp-session-id");
            let (nst, _, _) = mcp_call(
                client,
                url,
                token,
                Some(&sid),
                json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            )
            .await;
            assert!(nst.is_success());
            sid
        }

        let writer_sid = init_session(&client, &url, "tok-writer-1").await;
        let reader_sid = init_session(&client, &url, "tok-reader-1").await;
        let admin_sid = init_session(&client, &url, "tok-admin").await;

        // 1. Scoped writer sees ONLY ws-1 in workspace_list_all & resources/list.
        let (_, _, list_res) = mcp_call(
            &client,
            &url,
            "tok-writer-1",
            Some(&writer_sid),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "workspace_list_all", "arguments": {} }
            }),
        )
        .await;
        let list_text = list_res["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("unexpected list_res: {list_res}"));
        assert!(list_text.contains("ws-1"), "got: {list_text}");
        assert!(!list_text.contains("ws-2"), "leaked ws-2: {list_text}");

        let (_, _, res_list) = mcp_call(
            &client,
            &url,
            "tok-writer-1",
            Some(&writer_sid),
            json!({ "jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {} }),
        )
        .await;
        let res_list_s = res_list.to_string();
        assert!(res_list_s.contains("ws-1"));
        assert!(
            !res_list_s.contains("ws-2"),
            "leaked ws-2 resource: {res_list_s}"
        );

        // 2. Scoped writer CANNOT read/write/exec ws-2, CANNOT call admin-only workspace_delete or audit_verify,
        //    and CANNOT subscribe to ws-2 resource.
        for (id, name, args) in [
            (
                4,
                "workspace_read",
                json!({ "workspace_id": "ws-2", "path": "secret.txt" }),
            ),
            (
                5,
                "workspace_write",
                json!({ "workspace_id": "ws-2", "path": "pwn.txt", "content": "x" }),
            ),
            (
                6,
                "compute_exec",
                json!({ "workspace_id": "ws-2", "cmd": "ls" }),
            ),
            (7, "workspace_delete", json!({ "workspace_id": "ws-1" })),
            (8, "audit_verify", json!({})),
        ] {
            let (_, _, r) = mcp_call(
                &client,
                &url,
                "tok-writer-1",
                Some(&writer_sid),
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": args }
                }),
            )
            .await;
            assert_eq!(
                r["result"]["isError"], true,
                "expected forbidden error for {name}, got: {r}"
            );
            let txt = r["result"]["content"][0]["text"].as_str().unwrap_or("");
            assert!(
                txt.contains("forbidden"),
                "expected 'forbidden' for {name}, got: {txt}"
            );
        }

        let (_, _, sub_err) = mcp_call(
            &client,
            &url,
            "tok-writer-1",
            Some(&writer_sid),
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "resources/subscribe",
                "params": { "uri": "kelson://workspace/ws-2/main/file/secret.txt" }
            }),
        )
        .await;
        assert!(
            sub_err.get("error").is_some(),
            "expected subscribe error for ws-2, got: {sub_err}"
        );

        // 3. Scoped writer enforces max_workspace_bytes quota on ws-1.
        let (_, _, quota_res) = mcp_call(
            &client,
            &url,
            "tok-writer-1",
            Some(&writer_sid),
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "workspace_write",
                    "arguments": {
                        "workspace_id": "ws-1",
                        "path": "big.txt",
                        "content": "x".repeat(128)
                    }
                }
            }),
        )
        .await;
        assert_eq!(quota_res["result"]["isError"], true);
        assert!(
            quota_res["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("")
                .contains("quota_exceeded")
        );

        // 4. Scoped reader CAN read ws-1, CANNOT write ws-1.
        let (_, _, r_read) = mcp_call(
            &client,
            &url,
            "tok-reader-1",
            Some(&reader_sid),
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": { "name": "workspace_read", "arguments": { "workspace_id": "ws-1", "path": "a.txt" } }
            }),
        )
        .await;
        assert_ne!(
            r_read["result"]["isError"], true,
            "reader read failed: {r_read}"
        );

        let (_, _, r_write) = mcp_call(
            &client,
            &url,
            "tok-reader-1",
            Some(&reader_sid),
            json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": { "name": "workspace_write", "arguments": { "workspace_id": "ws-1", "path": "x.txt", "content": "no" } }
            }),
        )
        .await;
        assert_eq!(r_write["result"]["isError"], true);

        // 5. Admin CAN call audit_verify and workspace_delete.
        let (_, _, adm_audit) = mcp_call(
            &client,
            &url,
            "tok-admin",
            Some(&admin_sid),
            json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": { "name": "audit_verify", "arguments": {} }
            }),
        )
        .await;
        assert_ne!(
            adm_audit["result"]["isError"], true,
            "admin audit failed: {adm_audit}"
        );

        shutdown.cancel();
        server_task.abort();
    }

    #[tokio::test]
    async fn mcp_parity_batch_metrics_spec_hint_and_concurrent_vm_quota() {
        use crate::extensions::{AppExtensions, QuotaEnforcer};
        use crate::state::AppConfig;

        struct TightQuota;
        impl QuotaEnforcer for TightQuota {
            fn check_rate_limit(&self, _s: &str, _ip: &str) -> std::result::Result<(), u64> {
                Ok(())
            }
            fn check_workspace_create(&self, _c: usize) -> std::result::Result<(), String> {
                Ok(())
            }
            fn check_workspace_bytes(
                &self,
                _ws: &str,
                projected: u64,
            ) -> std::result::Result<(), String> {
                if projected > 100 {
                    Err(format!("bytes {projected} > 100"))
                } else {
                    Ok(())
                }
            }
            fn check_concurrent_vms(&self, active: usize) -> std::result::Result<(), String> {
                if active >= 1 {
                    Err(format!("active {active} >= 1"))
                } else {
                    Ok(())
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
                quota_enforcer: Some(Arc::new(TightQuota)),
                ..Default::default()
            },
        )
        .unwrap();

        dispatch_tool(
            &state,
            "workspace_create",
            &json!({"workspace_id": "ws-mcp-par"}),
        )
        .await
        .unwrap();
        // Write 80-byte file + verify workspace_writes metric incremented.
        let before_writes = state.metrics.extended_snapshot().workspace_writes;
        dispatch_tool(
            &state,
            "workspace_write",
            &json!({
                "workspace_id": "ws-mcp-par",
                "path": "big.txt",
                "content": "a".repeat(80),
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            state.metrics.extended_snapshot().workspace_writes,
            before_writes + 1
        );

        // fs_batch deletes 80-byte file and writes 60-byte file through a symlink in one commit:
        // post-delete total is 60 <= 100, so it MUST succeed!
        dispatch_tool(
            &state,
            "fs_batch",
            &json!({
                "workspace_id": "ws-mcp-par",
                "ops": [
                    { "op": "delete", "path": "big.txt" },
                    { "op": "symlink", "path": "link.txt", "target": "real.txt" },
                    { "op": "write", "path": "link.txt", "content": "b".repeat(60) }
                ]
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            state.metrics.extended_snapshot().workspace_writes,
            before_writes + 2
        );
        let read_real = dispatch_tool(
            &state,
            "workspace_read",
            &json!({"workspace_id": "ws-mcp-par", "path": "real.txt"}),
        )
        .await
        .unwrap();
        assert_eq!(read_real["content"], "b".repeat(60));

        // spec_hint "gpu:l4" is accepted and requires approval (matching HTTP).
        let gpu_err = dispatch_tool(
            &state,
            "compute_exec",
            &json!({"workspace_id": "ws-mcp-par", "cmd": "true", "spec_hint": "gpu:l4"}),
        )
        .await
        .unwrap_err();
        assert!(matches!(gpu_err, KelsonError::ApprovalRequired(_)));

        // Active VM hits concurrent_vm_limit_exceeded on MCP compute_exec.
        let g = state.leases.prepare_for_cold_attach().await;
        let cvm_err = dispatch_tool(
            &state,
            "compute_exec",
            &json!({"workspace_id": "ws-mcp-par", "cmd": "echo hi"}),
        )
        .await
        .unwrap_err();
        assert!(
            cvm_err.to_string().contains("concurrent_vm_limit_exceeded"),
            "unexpected error: {cvm_err}"
        );
        drop(g);
    }

    #[tokio::test]
    async fn mcp_workspace_edit_rejects_symlinks_and_ambiguous_single_replace() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path()).unwrap();
        let ws = WorkspaceId::new("ws-edit-rules");
        state.ws_store.create_workspace(Some(ws.clone())).unwrap();

        let mut tx = state
            .ws_store
            .begin(&ws, &BranchName::main_branch(), Provenance::system())
            .unwrap();
        tx.write("target.txt", b"foo bar foo\n", false).unwrap();
        tx.write_symlink("link.txt", "target.txt").unwrap();
        tx.commit("seed target and symlink").unwrap();

        // Editing a symlink must fail for BOTH replace_all=false and replace_all=true.
        for replace_all in [false, true] {
            let err = dispatch_tool(
                &state,
                "workspace_edit",
                &json!({
                    "workspace_id": "ws-edit-rules",
                    "path": "link.txt",
                    "old_text": "bar",
                    "new_text": "baz",
                    "replace_all": replace_all,
                }),
            )
            .await
            .expect_err("workspace_edit must reject symlinks");
            assert!(
                err.to_string().contains("symlink"),
                "expected symlink error for replace_all={replace_all}, got: {err}"
            );
        }

        // replace_all=false must fail cleanly when old_text matches multiple times.
        let multi_err = dispatch_tool(
            &state,
            "workspace_edit",
            &json!({
                "workspace_id": "ws-edit-rules",
                "path": "target.txt",
                "old_text": "foo",
                "new_text": "qux",
                "replace_all": false,
            }),
        )
        .await
        .expect_err("replace_all=false must fail on multiple matches");
        assert!(
            multi_err.to_string().contains("matched 2 times"),
            "unexpected error: {multi_err}"
        );

        // replace_all=true succeeds and replaces all occurrences.
        dispatch_tool(
            &state,
            "workspace_edit",
            &json!({
                "workspace_id": "ws-edit-rules",
                "path": "target.txt",
                "old_text": "foo",
                "new_text": "qux",
                "replace_all": true,
            }),
        )
        .await
        .unwrap();
        let read = dispatch_tool(
            &state,
            "workspace_read",
            &json!({"workspace_id": "ws-edit-rules", "path": "target.txt"}),
        )
        .await
        .unwrap();
        assert_eq!(read["content"], "qux bar qux\n");
    }

    #[tokio::test]
    async fn mcp_workspace_rollback_enforces_byte_quota_and_fs_batch_blocks_chained_symlinks() {
        use crate::extensions::{AppExtensions, QuotaEnforcer};
        use std::sync::atomic::{AtomicU64, Ordering};

        struct DynamicByteQuota {
            limit: AtomicU64,
        }
        impl QuotaEnforcer for DynamicByteQuota {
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
        }

        let dir = tempfile::tempdir().unwrap();
        let quota = Arc::new(DynamicByteQuota {
            limit: AtomicU64::new(10_000),
        });
        let state = AppState::open_with_extensions(
            crate::state::AppConfig {
                data_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
            AppExtensions {
                quota_enforcer: Some(quota.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        let ws = WorkspaceId::new("ws-rb-quota");
        state.ws_store.create_workspace(Some(ws.clone())).unwrap();

        // Commit large v1 (200 bytes) then smaller v2 (5 bytes).
        let v1 = dispatch_tool(
            &state,
            "workspace_write",
            &json!({
                "workspace_id": "ws-rb-quota",
                "path": "big.txt",
                "content": "x".repeat(200),
            }),
        )
        .await
        .unwrap()["commit"]
            .as_str()
            .unwrap()
            .to_string();
        dispatch_tool(
            &state,
            "workspace_write",
            &json!({
                "workspace_id": "ws-rb-quota",
                "path": "big.txt",
                "content": "small",
            }),
        )
        .await
        .unwrap();

        // Lower quota to 50 bytes; rolling back to 200-byte v1 must be rejected!
        quota.limit.store(50, Ordering::SeqCst);
        let rb_err = dispatch_tool(
            &state,
            "workspace_rollback",
            &json!({
                "workspace_id": "ws-rb-quota",
                "target_commit": v1,
            }),
        )
        .await
        .expect_err("workspace_rollback to over-quota commit must be rejected");
        assert!(
            rb_err.to_string().contains("quota_exceeded"),
            "unexpected error: {rb_err}"
        );

        // Chained symlink escape in MCP fs_batch must be rejected.
        quota.limit.store(10_000, Ordering::SeqCst);
        let chain_err = dispatch_tool(
            &state,
            "fs_batch",
            &json!({
                "workspace_id": "ws-rb-quota",
                "ops": [
                    { "op": "symlink", "path": "a/b/up", "target": "../.." },
                    { "op": "symlink", "path": "escape", "target": "a/b/up/../etc/passwd" }
                ]
            }),
        )
        .await
        .expect_err("chained symlink escape in MCP fs_batch must be rejected");
        assert!(
            chain_err.to_string().contains("unsafe symlink chain"),
            "unexpected error: {chain_err}"
        );
    }

    #[tokio::test]
    async fn wave2_code_mode_sandbox_exec_local_net_policy_and_gpu_params() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path()).unwrap();
        let admin = AuthPrincipal::anonymous_admin();

        // 1. Default omitted net_policy works seamlessly on local backend.
        let ok_res = exec_sandbox_code_mode(
            &state,
            SandboxExecArgs {
                workspace_id: "ws-cm-local".to_string(),
                branch: None,
                cmd: Some("echo local-ok".to_string()),
                argv: None,
                cwd: None,
                env: None,
                net_policy: None,
                image: None,
                timeout_ms: None,
                gpu_count: None,
                approved: None,
                staged: None,
            },
            None,
            &admin,
        )
        .await
        .expect("omitted net_policy must work on local backend");
        assert_eq!(ok_res["exit_code"], 0);
        assert!(ok_res["stdout"].as_str().unwrap().contains("local-ok"));

        // 2. Explicit net_policy="none" and "allow:pypi.org" MUST fail closed on local backend!
        for bad_pol in ["none", "offline", "allow:pypi.org"] {
            let err = exec_sandbox_code_mode(
                &state,
                SandboxExecArgs {
                    workspace_id: "ws-cm-never-created".to_string(),
                    branch: None,
                    cmd: Some("echo nope".to_string()),
                    argv: None,
                    cwd: None,
                    env: None,
                    net_policy: Some(bad_pol.to_string()),
                    image: None,
                    timeout_ms: None,
                    gpu_count: None,
                    approved: None,
                    staged: None,
                },
                None,
                &admin,
            )
            .await
            .expect_err(&format!(
                "explicit net_policy='{bad_pol}' must fail closed on local backend"
            ));
            assert!(
                matches!(err, KelsonError::InvalidArgument(_)),
                "expected InvalidArgument for net_policy='{bad_pol}', got: {err:?}"
            );
        }
        assert!(
            state
                .ws_store
                .head(
                    &WorkspaceId::new("ws-cm-never-created"),
                    &BranchName::main_branch()
                )
                .is_err(),
            "rejected net_policy must fail before auto-creating workspace"
        );

        // 3. Code-Mode sandbox_exec gpu_count requires explicit approved=true.
        let gpu_unapproved = exec_sandbox_code_mode(
            &state,
            SandboxExecArgs {
                workspace_id: "ws-cm-local".to_string(),
                branch: None,
                cmd: Some("echo gpu".to_string()),
                argv: None,
                cwd: None,
                env: None,
                net_policy: Some("full".to_string()),
                image: None,
                timeout_ms: None,
                gpu_count: Some(1),
                approved: None,
                staged: None,
            },
            None,
            &admin,
        )
        .await
        .expect_err("gpu_count without approved=true must require approval");
        assert!(
            matches!(gpu_unapproved, KelsonError::ApprovalRequired(_)),
            "expected ApprovalRequired, got: {gpu_unapproved:?}"
        );

        // 4. Code-Mode sandbox_exec with gpu_count=1 and approved=true passes approval gate.
        let gpu_approved = exec_sandbox_code_mode(
            &state,
            SandboxExecArgs {
                workspace_id: "ws-cm-local".to_string(),
                branch: None,
                cmd: Some("echo gpu-approved".to_string()),
                argv: None,
                cwd: None,
                env: None,
                net_policy: Some("full".to_string()),
                image: None,
                timeout_ms: None,
                gpu_count: Some(1),
                approved: Some(true),
                staged: None,
            },
            None,
            &admin,
        )
        .await
        .expect("gpu_count=1 with approved=true must succeed");
        assert_eq!(gpu_approved["exit_code"], 0);
        assert!(
            gpu_approved["stdout"]
                .as_str()
                .unwrap()
                .contains("gpu-approved")
        );
    }

    #[tokio::test]
    async fn mcp_receipt_errors_do_not_disclose_foreign_workspace_id() {
        use crate::receipt::{ExecutionReceiptV1, RECEIPT_SCHEMA_VERSION};

        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path()).unwrap();

        let ws_a = WorkspaceId::new("ws-tenant-a");
        let ws_b = WorkspaceId::new("ws-secret-tenant-b");
        let c_a = state.ws_store.create_workspace(Some(ws_a.clone())).unwrap();
        let c_b = state.ws_store.create_workspace(Some(ws_b.clone())).unwrap();
        let _ = c_a;

        let signed_b = state
            .receipts
            .issue_and_store(ExecutionReceiptV1 {
                receipt_id: ExecutionReceiptV1::generate_receipt_id(),
                schema_version: RECEIPT_SCHEMA_VERSION.to_string(),
                timestamp_utc: "2026-12-31T00:00:00Z".to_string(),
                workspace_id: ws_b.0.clone(),
                branch: "main".to_string(),
                pre_commit_id: c_b.id.0.clone(),
                post_commit_id: c_b.id.0.clone(),
                pre_volume_manifest: None,
                post_volume_manifest: None,
                command_blake3: ExecutionReceiptV1::command_digest("true"),
                exit_code: 0,
                changed_files: Vec::new(),
                egress_audit_root: None,
                egress_blocked_count: 0,
                backend: "local".to_string(),
            })
            .unwrap();
        let foreign_rcpt = signed_b.receipt.receipt_id;

        let alice = AuthPrincipal::new("alice", AuthRole::Writer, Some(vec![ws_a.0.clone()]));

        // 1. resolve_ref_to_commit
        let err_ref = resolve_ref_to_commit(&state, &ws_a, &foreign_rcpt)
            .expect_err("foreign receipt ref must be rejected")
            .to_string();
        assert!(
            err_ref.contains(&format!(
                "receipt '{foreign_rcpt}' does not belong to workspace '{}'",
                ws_a
            )),
            "unexpected error: {err_ref}"
        );
        assert!(
            !err_ref.contains(&ws_b.0),
            "resolve_ref_to_commit must not disclose foreign workspace_id: {err_ref}"
        );

        // 2. exec_workspace_branch_code_mode (rollback)
        let err_rb = exec_workspace_branch_code_mode(
            &state,
            WorkspaceBranchArgs {
                action: "rollback".to_string(),
                workspace_id: Some(ws_a.0.clone()),
                branch: None,
                target: Some(foreign_rcpt.clone()),
                count: None,
                as_of: None,
            },
            &alice,
        )
        .await
        .expect_err("foreign receipt rollback must be rejected")
        .to_string();
        assert!(
            err_rb.contains(&format!(
                "receipt '{foreign_rcpt}' does not belong to workspace '{}'",
                ws_a
            )),
            "unexpected error: {err_rb}"
        );
        assert!(
            !err_rb.contains(&ws_b.0),
            "rollback must not disclose foreign workspace_id: {err_rb}"
        );

        // 3. exec_workspace_diff_code_mode (stat with to_ref=rcpt_...)
        let err_diff = exec_workspace_diff_code_mode(
            &state,
            MinimalWorkspaceDiffArgs {
                workspace_id: ws_a.0.clone(),
                mode: Some("stat".to_string()),
                branch: None,
                from_ref: None,
                to_ref: Some(foreign_rcpt.clone()),
                path: None,
                paths: None,
                query: None,
            },
        )
        .expect_err("foreign receipt diff must be rejected")
        .to_string();
        assert!(
            err_diff.contains(&format!(
                "receipt '{foreign_rcpt}' does not belong to workspace '{}'",
                ws_a
            )),
            "unexpected error: {err_diff}"
        );
        assert!(
            !err_diff.contains(&ws_b.0),
            "diff must not disclose foreign workspace_id: {err_diff}"
        );

        // 4. exec_workspace_policy_code_mode (verify_receipt by foreign receipt_id)
        let err_verify = exec_workspace_policy_code_mode(
            &state,
            WorkspacePolicyToolArgs {
                action: "verify_receipt".to_string(),
                workspace_id: None,
                scratch_prefixes: None,
                receipt_id: Some(foreign_rcpt.clone()),
                receipt_json: None,
            },
            &alice,
        )
        .await
        .expect_err("foreign receipt verify_receipt must be rejected")
        .to_string();
        assert!(
            err_verify.contains("forbidden") && !err_verify.contains(&ws_b.0),
            "verify_receipt must not disclose foreign workspace_id: {err_verify}"
        );
    }

    #[tokio::test]
    async fn mcp_workspace_write_overwrite_subtracts_replaced_bytes_and_skips_scratch_quota() {
        struct FixedByteQuota(u64);
        impl crate::extensions::QuotaEnforcer for FixedByteQuota {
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
                if projected_bytes > self.0 {
                    Err(format!("projected {projected_bytes} > limit {}", self.0))
                } else {
                    Ok(())
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open_with_extensions(
            crate::state::AppConfig {
                data_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
            crate::extensions::AppExtensions {
                quota_enforcer: Some(Arc::new(FixedByteQuota(1000))),
                ..Default::default()
            },
        )
        .unwrap();
        let ws = WorkspaceId::new("ws-mcp-overwrite-quota");
        state.ws_store.create_workspace(Some(ws.clone())).unwrap();

        // Seed 600-byte file under 1000-byte quota.
        dispatch_tool(
            &state,
            "workspace_write",
            &json!({
                "workspace_id": "ws-mcp-overwrite-quota",
                "path": "data.txt",
                "content": "a".repeat(600),
            }),
        )
        .await
        .expect("initial 600B write under 1000B quota must succeed");

        // Overwriting 600B file with 500B must NOT double-count (net projected = 500B <= 1000B).
        dispatch_tool(
            &state,
            "workspace_write",
            &json!({
                "workspace_id": "ws-mcp-overwrite-quota",
                "path": "data.txt",
                "content": "b".repeat(500),
            }),
        )
        .await
        .expect("overwriting 600B file with 500B under 1000B quota must succeed");

        // Overwriting with 1001B must still fail with quota_exceeded.
        let err = dispatch_tool(
            &state,
            "workspace_write",
            &json!({
                "workspace_id": "ws-mcp-overwrite-quota",
                "path": "data.txt",
                "content": "c".repeat(1001),
            }),
        )
        .await
        .expect_err("overwriting with 1001B under 1000B quota must fail")
        .to_string();
        assert!(
            err.contains("quota_exceeded"),
            "expected quota_exceeded, got: {err}"
        );

        // ScratchBlock path (`node_modules/big.bin`) must skip quota projection.
        dispatch_tool(
            &state,
            "workspace_write",
            &json!({
                "workspace_id": "ws-mcp-overwrite-quota",
                "path": "node_modules/big.bin",
                "content": "z".repeat(1500),
            }),
        )
        .await
        .expect("ScratchBlock write must bypass workspace bytes quota");
    }
}
