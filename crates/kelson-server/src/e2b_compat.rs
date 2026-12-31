//! E2B-compatible REST JSON HTTP control plane and embedded `/envd` shim for Kelson.
//!
//! This module implements a REST JSON compatibility layer covering E2B sandbox lifecycle routes
//! (`/sandboxes`, `/v2/sandboxes`, `/sandboxes/{id}/{timeout,pause,resume,fork,connect,snapshots,network}`,
//! `/snapshots`) and REST JSON `/envd` command/file endpoints (`/envd/{id}/commands/run`,
//! `/envd/{id}/files`, `/envd/{id}/files/list`, plus header-addressed `/commands/run`, `/files`,
//! and `/files/list` with `X-Sandbox-Id`). It does **not** implement the ConnectRPC / gRPC-Web
//! wire protocol served on `49983-<id>` by stock `e2b` Python/TypeScript SDKs.
//!
//! Mount with `crate::e2b_compat::e2b_compat_router(Arc::new(state.clone()))` or
//! `crate::e2b_compat::e2b_compat_router_with_receipts(...)` to share a [`ReceiptStore`].
//!
//! Every sandbox ID (`sbx_<16hex>`) maps 1:1 to a Kelson `(WorkspaceId, BranchName)` pair,
//! so `POST /sandboxes/{id}/fork` performs an O(1) Kelson branch fork, `POST /sandboxes/{id}/pause`
//! commits dirty disk-CoW state and releases compute, and `GET /files` / `GET /files/list` read
//! directly from Kelson's zero-VM state plane. Unsupported E2B parameters return explicit
//! `{ "code": 400, "message": "unsupported_parameter: ..." }` errors rather than silent fakes.

use crate::auth::{constant_time_secret_eq, extract_client_ip};
use crate::extensions::{AuthDecision, AuthPrincipal, AuthRole, UsageEvent};
use crate::lease::{InUseGuard, SpecFingerprint};
use crate::receipt::{ExecutionReceiptV1, RECEIPT_ID_HEADER, RECEIPT_SCHEMA_VERSION, ReceiptStore};
use crate::state::AppState;
use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{ConnectInfo, Path, Query, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use kelson_compute::{ComputeBackend, ExecCommand, ExecSpec, ExecStatus, ExecStream};
use kelson_core::{
    Actor, AttachmentId, BranchName, ComputeSpec, KelsonError, NetworkMode, Provenance, VersionId,
    WorkspaceId, validate_identifier,
};
use kelson_fs::{normalize_dir_path, normalize_rel_path};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

const DEFAULT_SANDBOX_TIMEOUT_SECS: u64 = 300;
const MIN_SANDBOX_TIMEOUT_SECS: u64 = 1;
const MAX_SANDBOX_TIMEOUT_SECS: u64 = 86_400;
pub const MAX_E2B_SANDBOXES: usize = 2048;
pub const MAX_E2B_SNAPSHOTS: usize = 1024;
const E2B_REAP_INTERVAL: Duration = Duration::from_secs(30);
const ENVD_VERSION: &str = "0.1.0-kelson";
const DEFAULT_TEMPLATE_ID: &str = "base";
const CLIENT_ID: &str = "kelson";
const DUMMY_ENVD_TOKEN: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum SandboxLifecycleState {
    Running,
    Paused,
}

#[derive(Debug, Clone)]
struct SandboxRecord {
    sandbox_id: String,
    template_id: String,
    client_id: String,
    workspace_id: WorkspaceId,
    branch: BranchName,
    /// Owning subject (including any Enterprise `{tenant}::{subject}` encoding) captured at
    /// sandbox creation/fork time so per-sandbox `X-Access-Token` envd calls bill/enforce
    /// quotas against the sandbox's true tenant rather than collapsing to `"default"`.
    owner_subject: String,
    /// Creator's principal scoped strictly to this sandbox's workspace and capped at Writer
    /// role so per-sandbox `X-Access-Token` envd auth never escalates to wildcard Admin.
    envd_principal: AuthPrincipal,
    state: SandboxLifecycleState,
    started_at: DateTime<Utc>,
    end_at: DateTime<Utc>,
    timeout_secs: u64,
    envd_version: String,
    envd_access_token: String,
    domain: Option<String>,
    metadata: BTreeMap<String, String>,
    env_vars: BTreeMap<String, String>,
    spec: ComputeSpec,
    last_commit_id: VersionId,
    last_receipt_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotRecord {
    #[serde(rename = "snapshotID")]
    snapshot_id: String,
    #[serde(rename = "sandboxID")]
    sandbox_id: String,
    #[serde(rename = "templateID")]
    template_id: String,
    #[serde(rename = "commitID")]
    commit_id: String,
    workspace_id: String,
    branch: String,
    created_at: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct E2bRequestContext {
    peer_ip: Option<IpAddr>,
    client_ip: String,
}

impl E2bRequestContext {
    fn from_opt_and_headers(
        ext: Option<Extension<Self>>,
        headers: &HeaderMap,
        trusted_proxies: &[String],
    ) -> Self {
        match ext {
            Some(Extension(ctx)) => ctx,
            None => Self {
                peer_ip: None,
                client_ip: extract_client_ip(None, headers, trusted_proxies),
            },
        }
    }
}

async fn e2b_request_context_middleware(
    State(state): State<E2bCompatState>,
    mut req: Request,
    next: Next,
) -> Response {
    // Defense-in-depth: E2B control-plane routes must never serve requests targeting an isolated
    // `<port>-<ws_id>.<preview_domain>` origin, even if mounted outside `http::router_with_config`.
    if let Some(ref domain) = state.app.preview_domain
        && crate::http::extract_request_host(&req)
            .as_deref()
            .is_some_and(|h| crate::http::parse_subdomain_preview_host(h, domain).is_some())
    {
        return E2bError::forbidden(
            "E2B control-plane routes are not accessible on preview subdomains",
        )
        .into_response();
    }
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let client_ip = extract_client_ip(peer_ip, req.headers(), &state.app.trusted_proxies);
    req.extensions_mut()
        .insert(E2bRequestContext { peer_ip, client_ip });
    next.run(req).await
}

async fn cleanup_sandbox_resources(
    app: Arc<AppState>,
    sandboxes: Arc<Mutex<HashMap<String, SandboxRecord>>>,
    snapshots: Arc<Mutex<HashMap<String, SnapshotRecord>>>,
    rec: SandboxRecord,
) {
    let others_in_ws = {
        let guard = sandboxes.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .any(|other| other.workspace_id == rec.workspace_id)
    };
    let has_snapshots = {
        let guard = snapshots.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .any(|snap| snap.workspace_id == rec.workspace_id.as_str())
    };
    let delete_whole_ws =
        !others_in_ws && !has_snapshots && rec.workspace_id.as_str().starts_with("e2b-");
    let target_branch = if delete_whole_ws {
        None
    } else {
        Some(&rec.branch)
    };

    app.cancel_ptys_for_target(&rec.workspace_id, target_branch);
    app.processes
        .stop_for_target(&rec.workspace_id, target_branch, &app.compute)
        .await;
    app.release_manual_guards_for_target(&rec.workspace_id, target_branch)
        .await;
    let _ = app.leases.evict(&rec.workspace_id, target_branch).await;

    let app_bg = Arc::clone(&app);
    let ws_bg = rec.workspace_id.clone();
    let br_bg = rec.branch.clone();
    let (deleted_branches, workspace_deleted) = tokio::task::spawn_blocking(move || {
        if delete_whole_ws {
            let branches = app_bg.ws_store.list_branches(&ws_bg).unwrap_or_default();
            if app_bg.ws_store.delete_workspace(&ws_bg).is_ok() {
                app_bg.delete_workspace_scratch(&ws_bg, &branches);
                app_bg.prune_workspace_scratch(&ws_bg);
                (branches, true)
            } else {
                (Vec::new(), false)
            }
        } else if br_bg != BranchName::main_branch() {
            let bref = app_bg
                .ws_store
                .get_branch(&ws_bg, &br_bg)
                .ok()
                .map(|(b, _)| b);
            if matches!(app_bg.ws_store.delete_branch(&ws_bg, &br_bg), Ok(true)) {
                if let Some(ref b) = bref {
                    app_bg.delete_workspace_scratch(&ws_bg, std::slice::from_ref(b));
                }
                (bref.into_iter().collect(), false)
            } else {
                (Vec::new(), false)
            }
        } else {
            (Vec::new(), false)
        }
    })
    .await
    .unwrap_or_default();

    for b in &deleted_branches {
        app.notify_branch_deleted(&rec.workspace_id, &b.branch, b.generation);
    }

    if workspace_deleted {
        app.notify_workspace_deleted(&rec.workspace_id);
    }
}

#[derive(Clone)]
struct E2bCompatState {
    app: Arc<AppState>,
    receipts: Arc<ReceiptStore>,
    sandboxes: Arc<Mutex<HashMap<String, SandboxRecord>>>,
    snapshots: Arc<Mutex<HashMap<String, SnapshotRecord>>>,
    max_sandboxes: usize,
    max_snapshots: usize,
}

impl E2bCompatState {
    fn new(app: Arc<AppState>, receipts: Arc<ReceiptStore>) -> Self {
        Self::with_limits(app, receipts, MAX_E2B_SANDBOXES, MAX_E2B_SNAPSHOTS)
    }

    fn with_limits(
        app: Arc<AppState>,
        receipts: Arc<ReceiptStore>,
        max_sandboxes: usize,
        max_snapshots: usize,
    ) -> Self {
        Self {
            app,
            receipts,
            sandboxes: Arc::new(Mutex::new(HashMap::new())),
            snapshots: Arc::new(Mutex::new(HashMap::new())),
            max_sandboxes,
            max_snapshots,
        }
    }

    fn take_expired_sandboxes(&self) -> Vec<SandboxRecord> {
        let now = Utc::now();
        let mut guard = self.sandboxes.lock().unwrap_or_else(|e| e.into_inner());
        let expired_ids: Vec<String> = guard
            .iter()
            .filter(|(_, rec)| rec.end_at <= now)
            .map(|(id, _)| id.clone())
            .collect();
        let mut expired = Vec::with_capacity(expired_ids.len());
        for id in expired_ids {
            if let Some(rec) = guard.remove(&id) {
                expired.push(rec);
            }
        }
        expired
    }

    async fn reap_expired_sandboxes_async(&self) -> usize {
        let expired = self.take_expired_sandboxes();
        let count = expired.len();
        for rec in expired {
            cleanup_sandbox_resources(
                Arc::clone(&self.app),
                Arc::clone(&self.sandboxes),
                Arc::clone(&self.snapshots),
                rec,
            )
            .await;
        }
        count
    }

    fn get_sandbox_if_live(&self, id: &str) -> Option<SandboxRecord> {
        let now = Utc::now();
        let mut expired_rec: Option<SandboxRecord> = None;
        let live = {
            let mut guard = self.sandboxes.lock().unwrap_or_else(|e| e.into_inner());
            match guard.get(id) {
                Some(rec) if rec.end_at <= now => {
                    expired_rec = guard.remove(id);
                    None
                }
                Some(rec) => Some(rec.clone()),
                None => None,
            }
        };
        if let Some(rec) = expired_rec
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let app = Arc::clone(&self.app);
            let sandboxes = Arc::clone(&self.sandboxes);
            let snapshots = Arc::clone(&self.snapshots);
            handle.spawn(cleanup_sandbox_resources(app, sandboxes, snapshots, rec));
        }
        live
    }

    fn get_sandbox(&self, id: &str) -> Result<SandboxRecord, E2bError> {
        self.get_sandbox_if_live(id)
            .ok_or_else(|| E2bError::not_found(format!("sandbox '{id}' not found")))
    }

    fn derive_domain(&self, headers: &HeaderMap) -> Option<String> {
        if let Some(ref d) = self.app.preview_domain {
            return Some(d.clone());
        }
        headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }
}

/// E2B-compatible HTTP error response serialized as `{ "code": <u16>, "message": "<str>" }`.
#[derive(Debug)]
struct E2bError {
    status: StatusCode,
    message: String,
    retry_after: Option<u64>,
}

impl E2bError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
            retry_after: None,
        }
    }

    fn rate_limited(retry_after: u64) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: format!("rate limit exceeded; retry after {retry_after}s"),
            retry_after: Some(retry_after),
        }
    }

    fn unsupported_parameter(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            format!("unsupported_parameter: {}", detail.into()),
        )
    }

    fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, msg)
    }

    fn unauthorized(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, msg)
    }

    fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, msg)
    }

    fn not_found(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, msg)
    }

    fn internal(err: impl std::fmt::Display) -> Self {
        tracing::error!(error = %err, "kelson e2b_compat internal error");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
    }
}

impl From<KelsonError> for E2bError {
    fn from(err: KelsonError) -> Self {
        match err {
            KelsonError::NotFound(m) => Self::not_found(m),
            KelsonError::InvalidArgument(ref m) if m.contains("concurrent_vm_limit_exceeded") => {
                Self::new(StatusCode::TOO_MANY_REQUESTS, m.clone())
            }
            KelsonError::InvalidArgument(ref m) if m.contains("quota_exceeded") => {
                Self::forbidden(m.clone())
            }
            KelsonError::InvalidArgument(m) => Self::bad_request(m),
            KelsonError::AlreadyExists(m) | KelsonError::Conflict(m) => {
                Self::new(StatusCode::CONFLICT, m)
            }
            KelsonError::ApprovalRequired(m) => Self::forbidden(m),
            other => Self::internal(other),
        }
    }
}

impl IntoResponse for E2bError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({
            "code": self.status.as_u16(),
            "message": self.message,
        });
        let mut resp = (self.status, Json(body)).into_response();
        if let Some(secs) = self.retry_after
            && let Ok(hv) = HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, hv);
        }
        resp
    }
}

type E2bResult<T> = std::result::Result<T, E2bError>;

fn with_receipt_header<T: Serialize>(
    status: StatusCode,
    body: T,
    receipt_id: Option<&str>,
) -> Response {
    let mut resp = (status, Json(body)).into_response();
    if let Some(rcpt) = receipt_id
        && let Ok(val) = HeaderValue::from_str(rcpt)
    {
        resp.headers_mut()
            .insert(HeaderName::from_static("x-kelson-receipt-id"), val);
    }
    resp
}

fn generate_sandbox_id() -> String {
    let hex = Uuid::now_v7().simple().to_string();
    format!("sbx_{}", &hex[..16])
}

fn generate_snapshot_id() -> String {
    let hex = Uuid::now_v7().simple().to_string();
    format!("snap_{}", &hex[..16])
}

fn generate_envd_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn clamp_timeout(raw: Option<u64>) -> E2bResult<u64> {
    let t = raw.unwrap_or(DEFAULT_SANDBOX_TIMEOUT_SECS);
    if !(MIN_SANDBOX_TIMEOUT_SECS..=MAX_SANDBOX_TIMEOUT_SECS).contains(&t) {
        return Err(E2bError::bad_request(format!(
            "timeout must be between {MIN_SANDBOX_TIMEOUT_SECS} and {MAX_SANDBOX_TIMEOUT_SECS} seconds"
        )));
    }
    Ok(t)
}

fn check_e2b_rate_limit(state: &E2bCompatState, subject: &str, client_ip: &str) -> E2bResult<()> {
    if let Err(retry_after) = state.app.check_rate_limit(subject, client_ip) {
        state.app.metrics.record_rate_limited();
        return Err(E2bError::rate_limited(retry_after));
    }
    Ok(())
}

fn effective_quota_subject<'a>(principal: &'a AuthPrincipal, rec: &'a SandboxRecord) -> &'a str {
    if principal.subject == "e2b-envd" && !rec.owner_subject.is_empty() {
        rec.owner_subject.as_str()
    } else {
        principal.subject.as_str()
    }
}

fn extract_existing_principal(ext: Option<Extension<AuthPrincipal>>) -> Option<AuthPrincipal> {
    ext.map(|Extension(p)| p)
        .filter(|p| p.subject != "unauthenticated")
}

fn authenticate_e2b_bearer_or_api_key(
    state: &E2bCompatState,
    headers: &HeaderMap,
    path: &str,
    method: &str,
    peer_ip: Option<IpAddr>,
) -> E2bResult<AuthPrincipal> {
    // Forward E2B X-API-KEY header as Authorization: Bearer to the configured AuthProvider
    // so custom AuthProviders (RBAC/OIDC/IP allowlists/etc.) are never bypassed.
    let mut forwarded = headers.clone();
    if forwarded.get(header::AUTHORIZATION).is_none()
        && let Some(api_key) = headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        && let Ok(hv) = HeaderValue::from_str(&format!("Bearer {api_key}"))
    {
        forwarded.insert(header::AUTHORIZATION, hv);
    }

    match state
        .app
        .auth_provider
        .authenticate_http(method, path, &forwarded, peer_ip)
    {
        AuthDecision::Allowed(principal) => Ok(principal),
        AuthDecision::Unauthorized { message, .. } => Err(E2bError::unauthorized(message)),
        AuthDecision::Forbidden { message } => Err(E2bError::forbidden(message)),
    }
}

fn authenticate_e2b(
    state: &E2bCompatState,
    existing_principal: Option<AuthPrincipal>,
    req_ctx: &E2bRequestContext,
    headers: &HeaderMap,
    path: &str,
    method: &str,
) -> E2bResult<AuthPrincipal> {
    let principal = if let Some(p) = existing_principal {
        p
    } else if !state.app.auth_enabled() {
        AuthPrincipal::anonymous_admin()
    } else {
        match authenticate_e2b_bearer_or_api_key(state, headers, path, method, req_ctx.peer_ip) {
            Ok(p) => p,
            Err(err) => {
                check_e2b_rate_limit(state, "unauthenticated", &req_ctx.client_ip)?;
                return Err(err);
            }
        }
    };
    check_e2b_rate_limit(state, &principal.subject, &req_ctx.client_ip)?;
    Ok(principal)
}

fn build_envd_principal(creator: &AuthPrincipal, ws_id: &WorkspaceId) -> AuthPrincipal {
    let role = if creator.allows_role(AuthRole::Writer) {
        AuthRole::Writer
    } else {
        creator.role
    };
    let subject = if creator.subject.is_empty() {
        "e2b-envd".to_string()
    } else {
        creator.subject.clone()
    };
    let mut scoped = AuthPrincipal::new(subject, role, Some(vec![ws_id.0.clone()]));
    scoped.scope_owner = creator.scope_owner.clone();
    scoped.metadata = creator.metadata.clone();
    // Never carry over cluster_admin or creating_workspace="*": per-sandbox envd tokens are
    // strictly scoped to this single sandbox workspace.
    scoped.metadata.remove("cluster_admin");
    scoped.metadata.remove("creating_workspace");
    scoped
}

/// Authenticates an `/envd/*` (or header-addressed `/commands/run`, `/files`, `/files/list`)
/// request **before** revealing whether `sandbox_id` exists so unauthenticated callers always
/// receive a uniform `401 Unauthorized` (eliminating sandbox-ID existence oracles).
fn authenticate_e2b_envd(
    state: &E2bCompatState,
    existing_principal: Option<AuthPrincipal>,
    req_ctx: &E2bRequestContext,
    headers: &HeaderMap,
    path: &str,
    method: &str,
    sandbox_id_opt: Option<&str>,
) -> E2bResult<(AuthPrincipal, SandboxRecord)> {
    // 1. Reuse principal attached by outer Enterprise middleware when present.
    if let Some(p) = existing_principal {
        let sbx_id = match sandbox_id_opt {
            Some(id) => id,
            None => {
                check_e2b_rate_limit(state, &p.subject, &req_ctx.client_ip)?;
                return Err(missing_sandbox_id_error());
            }
        };
        check_e2b_rate_limit(state, &p.subject, &req_ctx.client_ip)?;
        let rec = state.get_sandbox(sbx_id)?;
        return Ok((p, rec));
    }

    // 2. Auth disabled (OSS local no-auth mode).
    if !state.app.auth_enabled() {
        let p = AuthPrincipal::anonymous_admin();
        let sbx_id = match sandbox_id_opt {
            Some(id) => id,
            None => {
                check_e2b_rate_limit(state, &p.subject, &req_ctx.client_ip)?;
                return Err(missing_sandbox_id_error());
            }
        };
        let rec = state.get_sandbox(sbx_id)?;
        check_e2b_rate_limit(state, effective_quota_subject(&p, &rec), &req_ctx.client_ip)?;
        return Ok((p, rec));
    }

    // 3. Auth enabled: check per-sandbox `X-Access-Token` / `E2B-Access-Token` first without
    //    leaking whether the sandbox ID exists when the token does not match.
    if let Some(provided) = headers
        .get("x-access-token")
        .or_else(|| headers.get("e2b-access-token"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(rec) = sandbox_id_opt.and_then(|id| state.get_sandbox_if_live(id)) {
            if constant_time_secret_eq(&rec.envd_access_token, provided) {
                let p = rec.envd_principal.clone();
                check_e2b_rate_limit(state, effective_quota_subject(&p, &rec), &req_ctx.client_ip)?;
                return Ok((p, rec));
            }
        } else {
            let _ = constant_time_secret_eq(DUMMY_ENVD_TOKEN, provided);
        }
    }

    // 4. Otherwise authenticate via `Authorization` / `X-API-KEY` BEFORE looking up sandbox_id.
    let has_bearer_or_key = headers
        .get(header::AUTHORIZATION)
        .or_else(|| headers.get("x-api-key"))
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| !s.trim().is_empty());
    if !has_bearer_or_key {
        check_e2b_rate_limit(state, "unauthenticated", &req_ctx.client_ip)?;
        return Err(E2bError::unauthorized("missing or invalid E2B credentials"));
    }

    let principal =
        match authenticate_e2b_bearer_or_api_key(state, headers, path, method, req_ctx.peer_ip) {
            Ok(p) => p,
            Err(err) => {
                check_e2b_rate_limit(state, "unauthenticated", &req_ctx.client_ip)?;
                return Err(err);
            }
        };
    check_e2b_rate_limit(state, &principal.subject, &req_ctx.client_ip)?;
    let sbx_id = sandbox_id_opt.ok_or_else(missing_sandbox_id_error)?;
    let rec = state.get_sandbox(sbx_id)?;
    Ok((principal, rec))
}

fn missing_sandbox_id_error() -> E2bError {
    E2bError::bad_request(
        "missing sandbox identifier: pass /envd/{sandbox_id}/... or X-Sandbox-Id header",
    )
}

fn check_principal_workspace(
    state: &E2bCompatState,
    principal: &AuthPrincipal,
    ws: &WorkspaceId,
    role: AuthRole,
) -> E2bResult<()> {
    if !principal.allows_role(role) || !state.app.authorize_workspace(principal, ws.as_str(), role)
    {
        return Err(E2bError::forbidden(format!(
            "subject '{}' is not authorized for workspace '{}'",
            principal.subject, ws
        )));
    }
    Ok(())
}

// ---------- Request / Response DTOs ----------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct E2bNetworkConfig {
    #[serde(default, alias = "allow_out")]
    allow_out: Option<Vec<String>>,
    #[serde(default, alias = "deny_out")]
    deny_out: Option<Vec<String>>,
    #[serde(default, alias = "allow_public_traffic")]
    allow_public_traffic: Option<bool>,
    #[serde(default, alias = "egress_proxy")]
    egress_proxy: Option<String>,
    #[serde(default, alias = "mask_request_host")]
    mask_request_host: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateSandboxRequest {
    #[serde(
        default,
        rename = "templateID",
        alias = "template_id",
        alias = "template"
    )]
    template_id: Option<String>,
    #[serde(default)]
    image: Option<String>,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default, alias = "env_vars")]
    env_vars: Option<BTreeMap<String, String>>,
    #[serde(default)]
    metadata: Option<BTreeMap<String, String>>,
    #[serde(default, alias = "allow_internet_access")]
    allow_internet_access: Option<bool>,
    #[serde(default)]
    network: Option<E2bNetworkConfig>,
    #[serde(default, alias = "auto_pause")]
    auto_pause: Option<bool>,
    #[serde(default)]
    secure: Option<bool>,
    #[serde(default)]
    mcp: Option<serde_json::Value>,
    #[serde(default, rename = "snapshotID", alias = "snapshot_id")]
    snapshot_id: Option<String>,
    #[serde(default)]
    vcpu: Option<u32>,
    #[serde(default, alias = "memory_mib", alias = "memoryMB")]
    memory_mib: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SandboxResponse {
    #[serde(rename = "sandboxID")]
    sandbox_id: String,
    #[serde(rename = "templateID")]
    template_id: String,
    #[serde(rename = "clientID")]
    client_id: String,
    started_at: String,
    end_at: String,
    envd_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    envd_access_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain: Option<String>,
    state: SandboxLifecycleState,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    metadata: BTreeMap<String, String>,
    #[serde(rename = "kelsonWorkspaceId")]
    kelson_workspace_id: String,
    #[serde(rename = "kelsonBranch")]
    kelson_branch: String,
    #[serde(rename = "commitID")]
    commit_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt_id: Option<String>,
}

impl SandboxResponse {
    fn from_record(r: &SandboxRecord, include_envd_token: bool) -> Self {
        Self {
            sandbox_id: r.sandbox_id.clone(),
            template_id: r.template_id.clone(),
            client_id: r.client_id.clone(),
            started_at: r.started_at.to_rfc3339(),
            end_at: r.end_at.to_rfc3339(),
            envd_version: r.envd_version.clone(),
            envd_access_token: include_envd_token.then(|| r.envd_access_token.clone()),
            domain: r.domain.clone(),
            state: r.state,
            metadata: r.metadata.clone(),
            kelson_workspace_id: r.workspace_id.0.clone(),
            kelson_branch: r.branch.0.clone(),
            commit_id: r.last_commit_id.0.clone(),
            receipt_id: r.last_receipt_id.clone(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TimeoutRequest {
    timeout: u64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PauseRequest {
    #[serde(default)]
    memory: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResumeOrConnectRequest {
    #[serde(default)]
    timeout: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ForkSandboxRequest {
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    memory: Option<bool>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    metadata: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateSnapshotRequest {
    #[serde(default)]
    metadata: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListSandboxesQuery {
    #[serde(default)]
    state: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnvdCommandRequest {
    #[serde(default, alias = "command")]
    cmd: Option<String>,
    #[serde(default, alias = "args")]
    argv: Option<Vec<String>>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default, alias = "env")]
    envs: Option<BTreeMap<String, String>>,
    #[serde(default, alias = "timeout_ms")]
    timeout_ms: Option<u64>,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    commit: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct EnvdFileQuery {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    list: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnvdFileWriteJson {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default, alias = "content_b64")]
    content_b64: Option<String>,
    #[serde(default)]
    executable: Option<bool>,
}

#[derive(Debug, Serialize)]
struct EnvdFileEntry {
    name: String,
    path: String,
    #[serde(rename = "type")]
    kind: &'static str,
    size: u64,
}

// ---------- Helpers ----------

fn apply_network_config(
    spec: &mut ComputeSpec,
    allow_internet: Option<bool>,
    net: Option<&E2bNetworkConfig>,
) -> E2bResult<()> {
    if let Some(cfg) = net {
        if let Some(ref deny) = cfg.deny_out
            && !deny.is_empty()
        {
            return Err(E2bError::unsupported_parameter(
                "network.denyOut is not supported; configure an explicit network.allowOut allowlist instead",
            ));
        }
        if cfg
            .mask_request_host
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            return Err(E2bError::unsupported_parameter(
                "network.maskRequestHost is not supported",
            ));
        }
        if cfg.allow_public_traffic == Some(true) {
            return Err(E2bError::unsupported_parameter(
                "network.allowPublicTraffic=true is not supported on Kelson E2B shim; use Kelson preview proxy",
            ));
        }
        if cfg
            .egress_proxy
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            return Err(E2bError::unsupported_parameter(
                "network.egressProxy is not supported on Kelson E2B shim; use network.allowOut for egress allowlisting",
            ));
        }
        if let Some(ref allow) = cfg.allow_out {
            spec.allowed_hosts = allow
                .iter()
                .map(|h| h.trim().to_string())
                .filter(|h| !h.is_empty())
                .collect();
            spec.network = if spec.allowed_hosts.is_empty() {
                NetworkMode::None
            } else {
                NetworkMode::EgressAllowlist
            };
            return Ok(());
        }
    }

    match allow_internet {
        Some(false) => {
            spec.network = NetworkMode::None;
            spec.allowed_hosts.clear();
        }
        Some(true) => {
            spec.network = NetworkMode::Full;
        }
        None => {}
    }
    Ok(())
}

fn validate_e2b_network_policy_for_backend(
    backend_name: &str,
    explicit_none: bool,
    spec: &ComputeSpec,
) -> E2bResult<()> {
    if !backend_name.eq_ignore_ascii_case("local") {
        return Ok(());
    }
    if spec.network == NetworkMode::EgressAllowlist {
        return Err(E2bError::bad_request(
            "network_isolation_unsupported: network allowlist/egress proxy cannot be enforced on the unsandboxed 'local' compute backend; restart Kelson with --compute-backend docker or --compute-backend firecracker-ublk",
        ));
    }
    if explicit_none && spec.network == NetworkMode::None {
        return Err(E2bError::bad_request(
            "network_isolation_unsupported: network isolation (allowInternetAccess=false / empty allowOut) cannot be enforced on the unsandboxed 'local' compute backend; omit network isolation settings for unsandboxed local execution or restart Kelson with --compute-backend docker or --compute-backend firecracker-ublk",
        ));
    }
    Ok(())
}

fn normalize_e2b_path(raw: &str, allow_root: bool) -> E2bResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" || trimmed == "/workspace" || trimmed == "/workspace/" {
        if allow_root {
            return Ok(String::new());
        }
        return Err(E2bError::bad_request("path must specify a file path"));
    }
    let stripped = trimmed
        .strip_prefix("/workspace/")
        .or_else(|| trimmed.strip_prefix('/'))
        .unwrap_or(trimmed);
    if allow_root {
        normalize_dir_path(stripped).map_err(E2bError::from)
    } else {
        normalize_rel_path(stripped).map_err(E2bError::from)
    }
}

fn extract_sandbox_id_from_headers(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-sandbox-id")
        .or_else(|| headers.get("e2b-sandbox-id"))
        .or_else(|| headers.get("x-e2b-sandbox-id"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn diff_changed_file_paths(
    ws_store: &kelson_fs::WorkspaceStore,
    ws: &WorkspaceId,
    pre: &VersionId,
    post: &VersionId,
) -> Vec<String> {
    if pre == post {
        return Vec::new();
    }
    let Ok(pre_tree) = ws_store.load_tree_at(ws, pre) else {
        return Vec::new();
    };
    let Ok(post_tree) = ws_store.load_tree_at(ws, post) else {
        return Vec::new();
    };
    let mut changed = Vec::new();
    for (path, entry) in &post_tree.files {
        match pre_tree.files.get(path) {
            Some(prev) if prev.blob_hash == entry.blob_hash && prev.mode == entry.mode => {}
            _ => changed.push(path.clone()),
        }
    }
    for path in pre_tree.files.keys() {
        if !post_tree.files.contains_key(path) {
            changed.push(path.clone());
        }
    }
    changed.sort();
    changed.dedup();
    changed
}

fn emit_lifecycle_receipt(
    state: &E2bCompatState,
    ws: &WorkspaceId,
    branch: &BranchName,
    pre_commit: &VersionId,
    post_commit: &VersionId,
    action: &str,
    changed_files: Vec<String>,
) -> Option<String> {
    let receipt = ExecutionReceiptV1 {
        receipt_id: ExecutionReceiptV1::generate_receipt_id(),
        schema_version: RECEIPT_SCHEMA_VERSION.to_string(),
        timestamp_utc: Utc::now().to_rfc3339(),
        workspace_id: ws.0.clone(),
        branch: branch.0.clone(),
        pre_commit_id: pre_commit.0.clone(),
        post_commit_id: post_commit.0.clone(),
        pre_volume_manifest: None,
        post_volume_manifest: None,
        command_blake3: ExecutionReceiptV1::command_digest(action),
        exit_code: 0,
        changed_files,
        egress_audit_root: None,
        egress_blocked_count: 0,
        backend: state.app.compute.backend_name().to_string(),
    };
    state
        .receipts
        .issue_and_store(receipt)
        .ok()
        .map(|s| s.receipt.receipt_id)
}

// ---------- Public Router Entrypoints ----------

/// Builds the E2B-compatible REST JSON HTTP + embedded `/envd` router, opening a persistent
/// [`ReceiptStore`] under `state.data_dir` (falling back to an ephemeral store on I/O error).
pub fn e2b_compat_router(state: Arc<AppState>) -> Router {
    let receipts = ReceiptStore::open(&state.data_dir)
        .or_else(|_| ReceiptStore::ephemeral(crate::receipt::DEFAULT_RECEIPT_CACHE_CAP))
        .expect("ephemeral ReceiptStore initialization cannot fail");
    e2b_compat_router_with_receipts(state, Arc::new(receipts))
}

/// Builds the E2B-compatible REST JSON HTTP + embedded `/envd` router sharing an existing
/// [`ReceiptStore`], enforcing sandbox/snapshot capacity caps, rate limiting, and periodic
/// expiry reaping tied to `state.bg_cancel`.
pub fn e2b_compat_router_with_receipts(
    state: Arc<AppState>,
    receipts: Arc<ReceiptStore>,
) -> Router {
    let compat_state = E2bCompatState::new(state, receipts);
    build_e2b_router_with_state(compat_state, E2B_REAP_INTERVAL)
}

fn build_e2b_router_with_state(compat_state: E2bCompatState, reap_interval: Duration) -> Router {
    if !reap_interval.is_zero()
        && let Ok(handle) = tokio::runtime::Handle::try_current()
    {
        let reaper_state = compat_state.clone();
        let cancel = compat_state.app.bg_cancel.clone();
        handle.spawn(async move {
            let mut interval = tokio::time::interval(reap_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = interval.tick() => {
                        let _ = reaper_state.reap_expired_sandboxes_async().await;
                    }
                }
            }
        });
    }

    Router::new()
        // Sandbox lifecycle routes (E2B REST JSON v1 & v2 paths)
        .route("/sandboxes", post(create_sandbox).get(list_sandboxes))
        .route("/v2/sandboxes", post(create_sandbox).get(list_sandboxes))
        .route("/sandboxes/{id}", get(get_sandbox).delete(delete_sandbox))
        .route("/sandboxes/{id}/timeout", post(set_sandbox_timeout))
        .route("/sandboxes/{id}/pause", post(pause_sandbox))
        .route("/sandboxes/{id}/resume", post(resume_sandbox))
        .route("/sandboxes/{id}/fork", post(fork_sandbox))
        .route("/sandboxes/{id}/connect", post(connect_sandbox))
        .route("/v2/sandboxes/{id}/connect", post(connect_sandbox))
        .route("/sandboxes/{id}/snapshots", post(create_snapshot))
        .route("/snapshots", get(list_snapshots))
        .route("/sandboxes/{id}/network", put(update_sandbox_network))
        // Embedded REST JSON envd shim routes (path-scoped & header-scoped)
        .route(
            "/envd/{sandbox_id}/commands/run",
            post(envd_run_command_path),
        )
        .route("/commands/run", post(envd_run_command_header))
        .route(
            "/envd/{sandbox_id}/files",
            get(envd_get_file_path)
                .post(envd_write_file_path)
                .put(envd_write_file_path)
                .delete(envd_delete_file_path),
        )
        .route(
            "/files",
            get(envd_get_file_header)
                .post(envd_write_file_header)
                .put(envd_write_file_header)
                .delete(envd_delete_file_header),
        )
        .route("/envd/{sandbox_id}/files/list", get(envd_list_files_path))
        .route("/files/list", get(envd_list_files_header))
        .layer(middleware::from_fn_with_state(
            compat_state.clone(),
            e2b_request_context_middleware,
        ))
        .with_state(compat_state)
}

// ---------- Sandbox Control-Plane Handlers ----------

async fn create_sandbox(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Json(req): Json<CreateSandboxRequest>,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    let principal = authenticate_e2b(
        &state,
        extract_existing_principal(existing_principal),
        &ctx,
        &headers,
        "/sandboxes",
        "POST",
    )?;
    if !principal.allows_role(AuthRole::Writer) {
        return Err(E2bError::forbidden(
            "writer role required to create sandboxes",
        ));
    }

    // Reject genuinely unsupported E2B cloud-only parameters explicitly (no silent fakes).
    if req.mcp.is_some() {
        return Err(E2bError::unsupported_parameter(
            "mcp gateway config is not supported on Kelson E2B shim; connect directly to Kelson /mcp",
        ));
    }
    if req.secure == Some(false) {
        return Err(E2bError::unsupported_parameter(
            "secure=false is not supported; Kelson sandboxes always require authenticated tokens when auth is enabled",
        ));
    }
    let _ = req.auto_pause; // Honored natively via Kelson disk-CoW commit on pause/idle.

    let timeout_secs = clamp_timeout(req.timeout)?;
    let template_id = req
        .template_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_TEMPLATE_ID)
        .to_string();

    let mut spec = ComputeSpec::small_cpu();
    if let Some(ref img) = req.image {
        let trimmed = img.trim();
        if !trimmed.is_empty() {
            spec.image = trimmed.to_string();
        }
    } else if template_id != DEFAULT_TEMPLATE_ID
        && (template_id.contains(':') || template_id.contains('/'))
    {
        spec.image = template_id.clone();
    }
    if let Some(vcpu) = req.vcpu {
        if vcpu == 0 || vcpu > 32 {
            return Err(E2bError::bad_request("vcpu must be between 1 and 32"));
        }
        spec.vcpu = vcpu;
    }
    if let Some(mem) = req.memory_mib {
        if !(128..=65_536).contains(&mem) {
            return Err(E2bError::bad_request(
                "memory_mib must be between 128 and 65536",
            ));
        }
        spec.memory_mib = mem;
    }
    let explicit_none = req.allow_internet_access == Some(false)
        || req
            .network
            .as_ref()
            .and_then(|n| n.allow_out.as_ref())
            .is_some();
    apply_network_config(&mut spec, req.allow_internet_access, req.network.as_ref())?;
    validate_e2b_network_policy_for_backend(
        state.app.compute.backend_name(),
        explicit_none,
        &spec,
    )?;

    // Lazily reap expired sandboxes before checking capacity cap so expired entries never block
    // new creations or leak workspaces.
    let _ = state.reap_expired_sandboxes_async().await;
    {
        let guard = state.sandboxes.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= state.max_sandboxes {
            return Err(E2bError::new(
                StatusCode::TOO_MANY_REQUESTS,
                format!("e2b sandbox limit reached (max {})", state.max_sandboxes),
            ));
        }
    }

    let sandbox_id = generate_sandbox_id();

    // If snapshotID was supplied, fork from that snapshot's workspace & commit in O(1);
    // otherwise create a fresh Kelson workspace on branch `main`.
    let (ws_id, branch, initial_commit) = if let Some(ref snap_id) = req.snapshot_id {
        let snap = {
            let snaps = state.snapshots.lock().unwrap_or_else(|e| e.into_inner());
            snaps
                .get(snap_id)
                .cloned()
                .ok_or_else(|| E2bError::not_found(format!("snapshot '{snap_id}' not found")))?
        };
        let ws = WorkspaceId::new(snap.workspace_id);
        check_principal_workspace(&state, &principal, &ws, AuthRole::Writer)?;
        let commit_id = VersionId::new(snap.commit_id);
        let new_branch = BranchName::new(format!("e2b/{sandbox_id}"));
        let ws_store = state.app.ws_store.clone();
        let ws_bg = ws.clone();
        let cid_bg = commit_id.clone();
        let br_bg = new_branch.clone();
        let bref =
            tokio::task::spawn_blocking(move || ws_store.fork_branch(&ws_bg, &cid_bg, &br_bg))
                .await
                .map_err(E2bError::internal)??;
        state
            .app
            .notify_branch_changed(&ws, &new_branch, &bref.head, bref.generation, false);
        (ws, new_branch, bref.head)
    } else {
        let ws = WorkspaceId::new(format!("e2b-{sandbox_id}"));
        check_principal_workspace(&state, &principal, &ws, AuthRole::Writer)?;
        let app_bg = Arc::clone(&state.app);
        let ws_bg = ws.clone();
        let subject_bg = principal.subject.clone();
        let commit = tokio::task::spawn_blocking(move || -> kelson_core::Result<_> {
            app_bg.check_workspace_count_quota_for(&subject_bg)?;
            let commit = app_bg.ws_store.create_workspace(Some(ws_bg.clone()))?;
            app_bg.notify_workspace_mutated_bytes(&subject_bg, &ws_bg, 0);
            Ok(commit)
        })
        .await
        .map_err(E2bError::internal)??;
        (ws, BranchName::main_branch(), commit.id)
    };

    spec.egress_hook_context = Some(ws_id.0.clone());

    let now = Utc::now();
    let end_at = now + ChronoDuration::seconds(timeout_secs as i64);
    let receipt_id = emit_lifecycle_receipt(
        &state,
        &ws_id,
        &branch,
        &initial_commit,
        &initial_commit,
        "e2b:sandbox.create",
        Vec::new(),
    );

    let envd_principal = build_envd_principal(&principal, &ws_id);
    let record = SandboxRecord {
        sandbox_id: sandbox_id.clone(),
        template_id,
        client_id: CLIENT_ID.to_string(),
        workspace_id: ws_id.clone(),
        branch: branch.clone(),
        owner_subject: principal.subject.clone(),
        envd_principal,
        state: SandboxLifecycleState::Running,
        started_at: now,
        end_at,
        timeout_secs,
        envd_version: ENVD_VERSION.to_string(),
        envd_access_token: generate_envd_token(),
        domain: state.derive_domain(&headers),
        metadata: req.metadata.unwrap_or_default(),
        env_vars: req.env_vars.unwrap_or_default(),
        spec,
        last_commit_id: initial_commit,
        last_receipt_id: receipt_id.clone(),
    };

    let resp_dto = SandboxResponse::from_record(&record, true);
    let inserted = {
        let mut guard = state.sandboxes.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= state.max_sandboxes {
            false
        } else {
            guard.insert(sandbox_id.clone(), record.clone());
            true
        }
    };
    if !inserted {
        cleanup_sandbox_resources(
            Arc::clone(&state.app),
            Arc::clone(&state.sandboxes),
            Arc::clone(&state.snapshots),
            record,
        )
        .await;
        return Err(E2bError::new(
            StatusCode::TOO_MANY_REQUESTS,
            format!("e2b sandbox limit reached (max {})", state.max_sandboxes),
        ));
    }

    state.app.record_audit_best_effort(
        "e2b.sandbox.create",
        Actor::Harness,
        None,
        Some(&ws_id),
        serde_json::json!({
            "subject": principal.subject,
            "sandbox_id": sandbox_id,
            "branch": branch.0,
            "receipt_id": receipt_id,
        }),
    );

    Ok(with_receipt_header(
        StatusCode::CREATED,
        resp_dto,
        receipt_id.as_deref(),
    ))
}

async fn list_sandboxes(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Query(q): Query<ListSandboxesQuery>,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    let principal = authenticate_e2b(
        &state,
        extract_existing_principal(existing_principal),
        &ctx,
        &headers,
        "/sandboxes",
        "GET",
    )?;
    let filter_state = match q.state.as_deref().map(str::trim) {
        None | Some("") => None,
        Some("running") => Some(SandboxLifecycleState::Running),
        Some("paused") => Some(SandboxLifecycleState::Paused),
        Some(other) => {
            return Err(E2bError::bad_request(format!(
                "invalid state filter '{other}' (expected 'running' or 'paused')"
            )));
        }
    };

    let _ = state.reap_expired_sandboxes_async().await;

    let mut items: Vec<SandboxResponse> = {
        let guard = state.sandboxes.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .filter(|rec| {
                filter_state.is_none_or(|st| rec.state == st)
                    && state.app.authorize_workspace(
                        &principal,
                        rec.workspace_id.as_str(),
                        AuthRole::Reader,
                    )
            })
            .map(|rec| {
                let can_write = principal.allows_role(AuthRole::Writer)
                    && state.app.authorize_workspace(
                        &principal,
                        rec.workspace_id.as_str(),
                        AuthRole::Writer,
                    );
                SandboxResponse::from_record(rec, can_write)
            })
            .collect()
    };
    items.sort_by(|a, b| b.started_at.cmp(&a.started_at));
    Ok((StatusCode::OK, Json(items)).into_response())
}

async fn get_sandbox(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    let principal = authenticate_e2b(
        &state,
        extract_existing_principal(existing_principal),
        &ctx,
        &headers,
        &format!("/sandboxes/{id}"),
        "GET",
    )?;
    let rec = state.get_sandbox(&id)?;
    check_principal_workspace(&state, &principal, &rec.workspace_id, AuthRole::Reader)?;
    let can_write = principal.allows_role(AuthRole::Writer)
        && state
            .app
            .authorize_workspace(&principal, rec.workspace_id.as_str(), AuthRole::Writer);
    let receipt_id = rec.last_receipt_id.clone();
    Ok(with_receipt_header(
        StatusCode::OK,
        SandboxResponse::from_record(&rec, can_write),
        receipt_id.as_deref(),
    ))
}

async fn delete_sandbox(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    let principal = authenticate_e2b(
        &state,
        extract_existing_principal(existing_principal),
        &ctx,
        &headers,
        &format!("/sandboxes/{id}"),
        "DELETE",
    )?;
    let rec = state.get_sandbox(&id)?;
    check_principal_workspace(&state, &principal, &rec.workspace_id, AuthRole::Writer)?;

    {
        let mut guard = state.sandboxes.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&id);
    }

    cleanup_sandbox_resources(
        Arc::clone(&state.app),
        Arc::clone(&state.sandboxes),
        Arc::clone(&state.snapshots),
        rec,
    )
    .await;

    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn set_sandbox_timeout(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<TimeoutRequest>,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    let principal = authenticate_e2b(
        &state,
        extract_existing_principal(existing_principal),
        &ctx,
        &headers,
        &format!("/sandboxes/{id}/timeout"),
        "POST",
    )?;
    let timeout_secs = clamp_timeout(Some(req.timeout))?;
    let rec = state.get_sandbox(&id)?;
    check_principal_workspace(&state, &principal, &rec.workspace_id, AuthRole::Writer)?;

    let new_end_at = Utc::now() + ChronoDuration::seconds(timeout_secs as i64);
    let end_at = {
        let mut guard = state.sandboxes.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard
            .get_mut(&id)
            .ok_or_else(|| E2bError::not_found(format!("sandbox '{id}' not found")))?;
        entry.timeout_secs = timeout_secs;
        entry.end_at = new_end_at;
        entry.end_at.to_rfc3339()
    };

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "sandboxID": id,
            "timeout": timeout_secs,
            "endAt": end_at,
        })),
    )
        .into_response())
}

async fn pause_sandbox(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    let principal = authenticate_e2b(
        &state,
        extract_existing_principal(existing_principal),
        &ctx,
        &headers,
        &format!("/sandboxes/{id}/pause"),
        "POST",
    )?;
    if !body.is_empty() {
        let req: PauseRequest = serde_json::from_slice(&body)
            .map_err(|e| E2bError::bad_request(format!("invalid JSON body: {e}")))?;
        if req.memory == Some(true) {
            return Err(E2bError::unsupported_parameter(
                "memory=true live RAM snapshotting is not supported; pass memory=false or omit for instant disk-CoW pause",
            ));
        }
    }

    let rec = state.get_sandbox(&id)?;
    check_principal_workspace(&state, &principal, &rec.workspace_id, AuthRole::Writer)?;

    // Flush warm compute leases so any idle microVM/container is cleanly released while
    // Kelson's immutable CoW commit DAG preserves 100% of disk state.
    let _ = state
        .app
        .leases
        .evict(&rec.workspace_id, Some(&rec.branch))
        .await;

    let ws_store = state.app.ws_store.clone();
    let ws_bg = rec.workspace_id.clone();
    let br_bg = rec.branch.clone();
    let head = tokio::task::spawn_blocking(move || ws_store.head(&ws_bg, &br_bg))
        .await
        .map_err(E2bError::internal)??;

    let pre = rec.last_commit_id.clone();
    let receipt_id = emit_lifecycle_receipt(
        &state,
        &rec.workspace_id,
        &rec.branch,
        &pre,
        &head,
        "e2b:sandbox.pause",
        Vec::new(),
    );

    let resp = {
        let mut guard = state.sandboxes.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard
            .get_mut(&id)
            .ok_or_else(|| E2bError::not_found(format!("sandbox '{id}' not found")))?;
        entry.state = SandboxLifecycleState::Paused;
        entry.last_commit_id = head;
        entry.last_receipt_id = receipt_id.clone();
        SandboxResponse::from_record(entry, true)
    };

    Ok(with_receipt_header(
        StatusCode::OK,
        resp,
        receipt_id.as_deref(),
    ))
}

async fn resume_sandbox(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    let principal = authenticate_e2b(
        &state,
        extract_existing_principal(existing_principal),
        &ctx,
        &headers,
        &format!("/sandboxes/{id}/resume"),
        "POST",
    )?;
    let req: ResumeOrConnectRequest = if body.is_empty() {
        ResumeOrConnectRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| E2bError::bad_request(format!("invalid JSON body: {e}")))?
    };

    let rec = state.get_sandbox(&id)?;
    check_principal_workspace(&state, &principal, &rec.workspace_id, AuthRole::Writer)?;

    let requested_timeout = req.timeout.map(|t| clamp_timeout(Some(t))).transpose()?;

    let ws_store = state.app.ws_store.clone();
    let ws_bg = rec.workspace_id.clone();
    let br_bg = rec.branch.clone();
    let head = tokio::task::spawn_blocking(move || ws_store.head(&ws_bg, &br_bg))
        .await
        .map_err(E2bError::internal)??;

    let (resp, receipt_id) = {
        let mut guard = state.sandboxes.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard
            .get_mut(&id)
            .ok_or_else(|| E2bError::not_found(format!("sandbox '{id}' not found")))?;
        if let Some(t) = requested_timeout {
            entry.timeout_secs = t;
        }
        entry.state = SandboxLifecycleState::Running;
        entry.end_at = Utc::now() + ChronoDuration::seconds(entry.timeout_secs as i64);
        entry.last_commit_id = head;
        let receipt_id = entry.last_receipt_id.clone();
        (SandboxResponse::from_record(entry, true), receipt_id)
    };

    Ok(with_receipt_header(
        StatusCode::OK,
        resp,
        receipt_id.as_deref(),
    ))
}

async fn connect_sandbox(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> E2bResult<Response> {
    resume_sandbox(
        State(state),
        existing_principal,
        req_ctx,
        headers,
        Path(id),
        body,
    )
    .await
}

async fn fork_sandbox(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    let principal = authenticate_e2b(
        &state,
        extract_existing_principal(existing_principal),
        &ctx,
        &headers,
        &format!("/sandboxes/{id}/fork"),
        "POST",
    )?;
    let req: ForkSandboxRequest = if body.is_empty() {
        ForkSandboxRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| E2bError::bad_request(format!("invalid JSON body: {e}")))?
    };
    if req.memory == Some(true) {
        return Err(E2bError::unsupported_parameter(
            "memory=true live RAM fork is not supported; pass memory=false or omit for O(1) Kelson disk-CoW branch fork",
        ));
    }

    let _ = state.reap_expired_sandboxes_async().await;
    {
        let guard = state.sandboxes.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= state.max_sandboxes {
            return Err(E2bError::new(
                StatusCode::TOO_MANY_REQUESTS,
                format!("e2b sandbox limit reached (max {})", state.max_sandboxes),
            ));
        }
    }

    let src = state.get_sandbox(&id)?;
    check_principal_workspace(&state, &principal, &src.workspace_id, AuthRole::Writer)?;

    let new_sandbox_id = generate_sandbox_id();
    let new_branch = match req
        .branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(b) => {
            validate_identifier("branch", b, true).map_err(E2bError::from)?;
            BranchName::new(b)
        }
        None => BranchName::new(format!("e2b/{new_sandbox_id}")),
    };
    let timeout_secs = clamp_timeout(req.timeout.or(Some(src.timeout_secs)))?;

    // O(1) Kelson CoW branch fork at the current committed head of `src`.
    let ws_store = state.app.ws_store.clone();
    let ws_bg = src.workspace_id.clone();
    let src_br = src.branch.clone();
    let dst_br = new_branch.clone();
    let (forked_head, forked_gen) =
        tokio::task::spawn_blocking(move || -> kelson_core::Result<(VersionId, u64)> {
            let head = ws_store.head(&ws_bg, &src_br)?;
            let bref = ws_store.fork_branch(&ws_bg, &head, &dst_br)?;
            Ok((bref.head, bref.generation))
        })
        .await
        .map_err(E2bError::internal)??;
    state.app.notify_branch_changed(
        &src.workspace_id,
        &new_branch,
        &forked_head,
        forked_gen,
        false,
    );

    let now = Utc::now();
    let end_at = now + ChronoDuration::seconds(timeout_secs as i64);
    let receipt_id = emit_lifecycle_receipt(
        &state,
        &src.workspace_id,
        &new_branch,
        &forked_head,
        &forked_head,
        &format!("e2b:sandbox.fork:{id}"),
        Vec::new(),
    );

    let mut metadata = src.metadata.clone();
    if let Some(extra) = req.metadata {
        metadata.extend(extra);
    }
    metadata.insert("forked_from".to_string(), id);

    let owner_subject = if !principal.subject.is_empty() && principal.subject != "e2b-envd" {
        principal.subject.clone()
    } else {
        src.owner_subject.clone()
    };
    let envd_principal = build_envd_principal(&principal, &src.workspace_id);

    let forked = SandboxRecord {
        sandbox_id: new_sandbox_id.clone(),
        template_id: src.template_id.clone(),
        client_id: src.client_id.clone(),
        workspace_id: src.workspace_id.clone(),
        branch: new_branch,
        owner_subject,
        envd_principal,
        state: SandboxLifecycleState::Running,
        started_at: now,
        end_at,
        timeout_secs,
        envd_version: ENVD_VERSION.to_string(),
        envd_access_token: generate_envd_token(),
        domain: state.derive_domain(&headers).or(src.domain),
        metadata,
        env_vars: src.env_vars.clone(),
        spec: src.spec.clone(),
        last_commit_id: forked_head,
        last_receipt_id: receipt_id.clone(),
    };

    let resp = SandboxResponse::from_record(&forked, true);
    let inserted = {
        let mut guard = state.sandboxes.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= state.max_sandboxes {
            false
        } else {
            guard.insert(new_sandbox_id, forked.clone());
            true
        }
    };
    if !inserted {
        cleanup_sandbox_resources(
            Arc::clone(&state.app),
            Arc::clone(&state.sandboxes),
            Arc::clone(&state.snapshots),
            forked,
        )
        .await;
        return Err(E2bError::new(
            StatusCode::TOO_MANY_REQUESTS,
            format!("e2b sandbox limit reached (max {})", state.max_sandboxes),
        ));
    }

    Ok(with_receipt_header(
        StatusCode::CREATED,
        resp,
        receipt_id.as_deref(),
    ))
}

async fn create_snapshot(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    let principal = authenticate_e2b(
        &state,
        extract_existing_principal(existing_principal),
        &ctx,
        &headers,
        &format!("/sandboxes/{id}/snapshots"),
        "POST",
    )?;
    let req: CreateSnapshotRequest = if body.is_empty() {
        CreateSnapshotRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| E2bError::bad_request(format!("invalid JSON body: {e}")))?
    };

    let rec = state.get_sandbox(&id)?;
    check_principal_workspace(&state, &principal, &rec.workspace_id, AuthRole::Writer)?;

    {
        let guard = state.snapshots.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= state.max_snapshots {
            return Err(E2bError::new(
                StatusCode::TOO_MANY_REQUESTS,
                format!("e2b snapshot limit reached (max {})", state.max_snapshots),
            ));
        }
    }

    let ws_store = state.app.ws_store.clone();
    let ws_bg = rec.workspace_id.clone();
    let br_bg = rec.branch.clone();
    let head = tokio::task::spawn_blocking(move || ws_store.head(&ws_bg, &br_bg))
        .await
        .map_err(E2bError::internal)??;

    let snap_id = generate_snapshot_id();
    let receipt_id = emit_lifecycle_receipt(
        &state,
        &rec.workspace_id,
        &rec.branch,
        &head,
        &head,
        &format!("e2b:sandbox.snapshot:{snap_id}"),
        Vec::new(),
    );

    let snap = SnapshotRecord {
        snapshot_id: snap_id.clone(),
        sandbox_id: id,
        template_id: rec.template_id.clone(),
        commit_id: head.0,
        workspace_id: rec.workspace_id.0.clone(),
        branch: rec.branch.0.clone(),
        created_at: Utc::now().to_rfc3339(),
        metadata: req.metadata.unwrap_or_default(),
    };
    {
        let mut guard = state.snapshots.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= state.max_snapshots {
            return Err(E2bError::new(
                StatusCode::TOO_MANY_REQUESTS,
                format!("e2b snapshot limit reached (max {})", state.max_snapshots),
            ));
        }
        guard.insert(snap_id, snap.clone());
    }

    Ok(with_receipt_header(
        StatusCode::CREATED,
        snap,
        receipt_id.as_deref(),
    ))
}

async fn list_snapshots(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    let principal = authenticate_e2b(
        &state,
        extract_existing_principal(existing_principal),
        &ctx,
        &headers,
        "/snapshots",
        "GET",
    )?;
    let mut items: Vec<SnapshotRecord> = {
        let guard = state.snapshots.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .filter(|s| {
                state
                    .app
                    .authorize_workspace(&principal, &s.workspace_id, AuthRole::Reader)
            })
            .cloned()
            .collect()
    };
    items.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    Ok((StatusCode::OK, Json(items)).into_response())
}

async fn update_sandbox_network(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(cfg): Json<E2bNetworkConfig>,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    let principal = authenticate_e2b(
        &state,
        extract_existing_principal(existing_principal),
        &ctx,
        &headers,
        &format!("/sandboxes/{id}/network"),
        "PUT",
    )?;
    let rec = state.get_sandbox(&id)?;
    check_principal_workspace(&state, &principal, &rec.workspace_id, AuthRole::Writer)?;

    let explicit_none = cfg.allow_out.is_some();
    let (workspace_id, branch, response_body) = {
        let mut guard = state.sandboxes.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard
            .get_mut(&id)
            .ok_or_else(|| E2bError::not_found(format!("sandbox '{id}' not found")))?;
        let mut updated_spec = entry.spec.clone();
        apply_network_config(&mut updated_spec, None, Some(&cfg))?;
        validate_e2b_network_policy_for_backend(
            state.app.compute.backend_name(),
            explicit_none,
            &updated_spec,
        )?;
        entry.spec = updated_spec;
        let body = serde_json::json!({
            "sandboxID": id,
            "network": entry.spec.network,
            "allowOut": entry.spec.allowed_hosts,
        });
        (entry.workspace_id.clone(), entry.branch.clone(), body)
    };

    // Invalidate warm leases so subsequent execs immediately enforce the updated network policy.
    state
        .app
        .leases
        .invalidate_nonblocking(&workspace_id, &branch, None);

    Ok((StatusCode::OK, Json(response_body)).into_response())
}

// ---------- Embedded `envd` Shim Handlers ----------

async fn envd_run_command_path(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
    Json(req): Json<EnvdCommandRequest>,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    envd_run_command_inner(
        state,
        extract_existing_principal(existing_principal),
        ctx,
        headers,
        Some(sandbox_id),
        req,
    )
    .await
}

async fn envd_run_command_header(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Json(req): Json<EnvdCommandRequest>,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    let sandbox_id = extract_sandbox_id_from_headers(&headers);
    envd_run_command_inner(
        state,
        extract_existing_principal(existing_principal),
        ctx,
        headers,
        sandbox_id,
        req,
    )
    .await
}

struct E2bAttachmentDropGuard {
    compute: Arc<dyn ComputeBackend>,
    attachment_id: Option<AttachmentId>,
    in_use: Option<InUseGuard>,
}

impl E2bAttachmentDropGuard {
    fn disarm(&mut self) -> (Option<AttachmentId>, Option<InUseGuard>) {
        (self.attachment_id.take(), self.in_use.take())
    }

    /// Completes lease check-in or release while keeping the drop guard armed across any
    /// cancellable `.await` so client disconnect can never leak the attachment or slot.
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
            if let (Some(id), Some(in_use)) = self.disarm()
                && let Some(join) = leases.checkin_with_spec_now(
                    ws,
                    branch,
                    spec_fp,
                    id,
                    latest_version,
                    exec_count,
                    ttl,
                    in_use,
                )
            {
                let _ = join.await;
            }
        } else {
            if let Some(id) = self.attachment_id.as_ref() {
                let _ = self.compute.release(id).await;
            }
            self.attachment_id = None;
            drop(self.in_use.take());
        }
    }
}

impl Drop for E2bAttachmentDropGuard {
    fn drop(&mut self) {
        if let Some(id) = self.attachment_id.take() {
            let compute = Arc::clone(&self.compute);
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

async fn envd_run_command_inner(
    state: E2bCompatState,
    existing_principal: Option<AuthPrincipal>,
    req_ctx: E2bRequestContext,
    headers: HeaderMap,
    sandbox_id_opt: Option<String>,
    req: EnvdCommandRequest,
) -> E2bResult<Response> {
    let path = match sandbox_id_opt.as_deref() {
        Some(id) => format!("/envd/{id}/commands/run"),
        None => "/commands/run".to_string(),
    };
    let (principal, rec) = authenticate_e2b_envd(
        &state,
        existing_principal,
        &req_ctx,
        &headers,
        &path,
        "POST",
        sandbox_id_opt.as_deref(),
    )?;
    let sandbox_id = rec.sandbox_id.clone();
    check_principal_workspace(&state, &principal, &rec.workspace_id, AuthRole::Writer)?;
    let quota_subject = effective_quota_subject(&principal, &rec).to_string();

    if rec.state == SandboxLifecycleState::Paused {
        return Err(E2bError::new(
            StatusCode::CONFLICT,
            format!(
                "sandbox '{sandbox_id}' is paused; call POST /sandboxes/{sandbox_id}/resume first"
            ),
        ));
    }

    if let Some(ref user) = req.user {
        let u = user.trim();
        if !u.is_empty() && u != "root" && u != "user" {
            return Err(E2bError::unsupported_parameter(format!(
                "user='{u}' is not supported on Kelson E2B shim (supported: default, 'root', 'user')"
            )));
        }
    }

    let (command, command_digest) = if let Some(argv) = req.argv {
        if argv.is_empty() {
            return Err(E2bError::bad_request("argv must not be empty"));
        }
        let d = ExecutionReceiptV1::argv_digest(&argv);
        (ExecCommand::Argv(argv), d)
    } else if let Some(cmd) = req.cmd {
        let d = ExecutionReceiptV1::command_digest(&cmd);
        (ExecCommand::Shell(cmd), d)
    } else {
        return Err(E2bError::bad_request(
            "either 'cmd'/'command' or 'argv'/'args' must be provided",
        ));
    };

    let cwd = match req.cwd.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let norm = normalize_e2b_path(raw, true)?;
            if norm.is_empty() { None } else { Some(norm) }
        }
        _ => None,
    };

    let mut env = rec.env_vars.clone();
    if let Some(call_env) = req.envs {
        env.extend(call_env);
    }
    let timeout_ms = req
        .timeout_ms
        .or_else(|| req.timeout.map(|s| s.saturating_mul(1000)));

    let ws = rec.workspace_id.clone();
    let branch = rec.branch.clone();
    let spec = rec.spec.clone();
    let usage_vcpu = spec.vcpu;
    let usage_mem = spec.memory_mib;
    let usage_gpu_type = spec.gpu.as_ref().map(|g| g.gpu_type.clone());
    let usage_gpu_count = spec.gpu.as_ref().map(|g| g.count).unwrap_or(0);
    let spec_fp = SpecFingerprint::from_spec(&spec);
    let effective_ttl = state.app.leases.effective_ttl_for_spec(&spec, None);

    let ws_store_head = state.app.ws_store.clone();
    let ws_h = ws.clone();
    let br_h = branch.clone();
    let pre_commit = tokio::task::spawn_blocking(move || ws_store_head.head(&ws_h, &br_h))
        .await
        .map_err(E2bError::internal)??;

    let (att_id, mut latest_version, exec_count, in_use_guard) = if !effective_ttl.is_zero()
        && let Some(hit) = state
            .app
            .leases
            .checkout_with_spec(&ws, &branch, &spec_fp, &pre_commit)
            .await
    {
        state.app.metrics.record_warm_lease_hit();
        (
            hit.attachment_id,
            hit.base_version,
            hit.exec_count,
            hit.guard,
        )
    } else {
        let in_use = state
            .app
            .prepare_cold_attach_checked(&quota_subject, Some((&ws, &branch)))
            .await?;
        let att = match state.app.compute.attach(&ws, &branch, spec, false).await {
            Ok(a) => a,
            Err(e) => {
                drop(in_use);
                return Err(e.into());
            }
        };
        state.app.metrics.record_warm_lease_miss();
        state.app.metrics.record_attach(att.attach_ms);
        (att.attachment_id, att.base_version, 0, in_use)
    };

    let att_guard = E2bAttachmentDropGuard {
        compute: Arc::clone(&state.app.compute),
        attachment_id: Some(att_id.clone()),
        in_use: Some(in_use_guard),
    };

    state.app.metrics.record_compute_exec();

    let exec_spec = ExecSpec {
        command,
        cwd,
        env,
        inherit_env: false,
        timeout_ms,
    };

    let detailed = match state.app.compute.exec_detailed(&att_id, exec_spec).await {
        Ok(d) => d,
        Err(e) => {
            att_guard.finish_or_checkin(&state.app.leases, None).await;
            return Err(e.into());
        }
    };

    state.app.record_usage(UsageEvent {
        subject: quota_subject.clone(),
        workspace_id: Some(ws.0.clone()),
        kind: "compute.exec".to_string(),
        duration_ms: detailed.duration_ms.round().max(0.0) as u64,
        bytes: 0,
        vcpu: usage_vcpu,
        memory_mib: usage_mem,
        gpu_type: usage_gpu_type,
        gpu_count: usage_gpu_count,
    });

    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    for chunk in detailed.chunks {
        match chunk.stream {
            ExecStream::Stdout => stdout_bytes.extend_from_slice(&chunk.data),
            ExecStream::Stderr => stderr_bytes.extend_from_slice(&chunk.data),
        }
    }
    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();

    let do_commit = req.commit.unwrap_or(true);
    let mut keep_warm = !effective_ttl.is_zero() && do_commit;

    let (exit_code, error_msg): (i32, Option<String>) = match detailed.status {
        ExecStatus::Exited(code) => {
            if do_commit {
                match state
                    .app
                    .commit_staged_if_dirty_checked(
                        &quota_subject,
                        &ws,
                        &branch,
                        &att_id,
                        "e2b envd command",
                    )
                    .await
                {
                    Ok(Some(cr)) => {
                        let app_bg = Arc::clone(&state.app);
                        let ws_bg = ws.clone();
                        let br_bg = branch.clone();
                        let head_bg = cr.commit.id.clone();
                        let subject_bg = quota_subject.clone();
                        let generation = tokio::task::spawn_blocking(move || {
                            app_bg.notify_workspace_mutated(&subject_bg, &ws_bg, &head_bg);
                            app_bg
                                .ws_store
                                .get_branch(&ws_bg, &br_bg)
                                .map(|(b, _)| b.generation)
                                .unwrap_or(0)
                        })
                        .await
                        .unwrap_or(0);
                        state.app.notify_branch_changed(
                            &ws,
                            &branch,
                            &cr.commit.id,
                            generation,
                            !keep_warm,
                        );
                        latest_version = cr.commit.id.clone();
                        state
                            .app
                            .metrics
                            .record_handoff(cr.metrics.handoff_h1_ms, cr.metrics.handoff_h2_ms);
                        state.app.metrics.record_workspace_commit();
                    }
                    Ok(None) => {}
                    Err(e) => {
                        att_guard.finish_or_checkin(&state.app.leases, None).await;
                        return Err(e.into());
                    }
                }
            }
            (code, None)
        }
        ExecStatus::Timeout => {
            keep_warm = false;
            (124, Some("command timed out".to_string()))
        }
        ExecStatus::SpawnError(msg) => {
            keep_warm = false;
            (127, Some(msg))
        }
    };

    let checkin_target = if keep_warm && !state.app.compute.is_attachment_dirty(&att_id) {
        Some((
            ws.clone(),
            branch.clone(),
            spec_fp,
            latest_version.clone(),
            exec_count.saturating_add(1),
            effective_ttl,
        ))
    } else {
        None
    };
    att_guard
        .finish_or_checkin(&state.app.leases, checkin_target)
        .await;

    let ws_store_diff = state.app.ws_store.clone();
    let ws_d = ws.clone();
    let pre_d = pre_commit.clone();
    let post_d = latest_version.clone();
    let changed_files = tokio::task::spawn_blocking(move || {
        diff_changed_file_paths(&ws_store_diff, &ws_d, &pre_d, &post_d)
    })
    .await
    .map_err(E2bError::internal)?;

    let receipt = ExecutionReceiptV1 {
        receipt_id: ExecutionReceiptV1::generate_receipt_id(),
        schema_version: RECEIPT_SCHEMA_VERSION.to_string(),
        timestamp_utc: Utc::now().to_rfc3339(),
        workspace_id: ws.0.clone(),
        branch: branch.0.clone(),
        pre_commit_id: pre_commit.0.clone(),
        post_commit_id: latest_version.0.clone(),
        pre_volume_manifest: None,
        post_volume_manifest: None,
        command_blake3: command_digest,
        exit_code,
        changed_files: changed_files.clone(),
        egress_audit_root: None,
        egress_blocked_count: 0,
        backend: state.app.compute.backend_name().to_string(),
    };
    let signed = state.receipts.issue_and_store(receipt)?;
    let receipt_id = signed.receipt.receipt_id.clone();

    if let Ok(mut guard) = state.sandboxes.lock()
        && let Some(entry) = guard.get_mut(&sandbox_id)
    {
        entry.last_commit_id = latest_version.clone();
        entry.last_receipt_id = Some(receipt_id.clone());
    }

    let payload = serde_json::json!({
        "exitCode": exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "error": error_msg,
        "durationMs": detailed.duration_ms,
        "commitID": latest_version.0,
        "changedFiles": changed_files,
        "receiptId": receipt_id,
    });

    Ok(with_receipt_header(
        StatusCode::OK,
        payload,
        Some(receipt_id.as_str()),
    ))
}

async fn envd_get_file_path(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
    Query(q): Query<EnvdFileQuery>,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    envd_get_file_inner(
        state,
        extract_existing_principal(existing_principal),
        ctx,
        headers,
        Some(sandbox_id),
        q,
    )
    .await
}

async fn envd_get_file_header(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Query(q): Query<EnvdFileQuery>,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    let sandbox_id = extract_sandbox_id_from_headers(&headers);
    envd_get_file_inner(
        state,
        extract_existing_principal(existing_principal),
        ctx,
        headers,
        sandbox_id,
        q,
    )
    .await
}

async fn envd_get_file_inner(
    state: E2bCompatState,
    existing_principal: Option<AuthPrincipal>,
    req_ctx: E2bRequestContext,
    headers: HeaderMap,
    sandbox_id_opt: Option<String>,
    q: EnvdFileQuery,
) -> E2bResult<Response> {
    let path = match sandbox_id_opt.as_deref() {
        Some(id) => format!("/envd/{id}/files"),
        None => "/files".to_string(),
    };
    let (principal, rec) = authenticate_e2b_envd(
        &state,
        existing_principal,
        &req_ctx,
        &headers,
        &path,
        "GET",
        sandbox_id_opt.as_deref(),
    )?;
    check_principal_workspace(&state, &principal, &rec.workspace_id, AuthRole::Reader)?;

    let raw_path = q.path.as_deref().unwrap_or("");
    if q.list == Some(true) || raw_path.trim().is_empty() || raw_path.trim() == "/" {
        return envd_list_files_with_rec(&state, &rec, q).await;
    }

    let rel = normalize_e2b_path(raw_path, false)?;
    let ws_store = state.app.ws_store.clone();
    let ws = rec.workspace_id.clone();
    let br = rec.branch.clone();
    state.app.metrics.record_offline_op();

    let bytes = tokio::task::spawn_blocking(move || -> kelson_core::Result<Vec<u8>> {
        let head = ws_store.head(&ws, &br)?;
        ws_store.read(&ws, &head, &rel)
    })
    .await
    .map_err(E2bError::internal)??;

    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        bytes,
    )
        .into_response())
}

async fn envd_list_files_path(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
    Query(q): Query<EnvdFileQuery>,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    envd_list_files_inner(
        state,
        extract_existing_principal(existing_principal),
        ctx,
        headers,
        Some(sandbox_id),
        q,
    )
    .await
}

async fn envd_list_files_header(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Query(q): Query<EnvdFileQuery>,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    let sandbox_id = extract_sandbox_id_from_headers(&headers);
    envd_list_files_inner(
        state,
        extract_existing_principal(existing_principal),
        ctx,
        headers,
        sandbox_id,
        q,
    )
    .await
}

async fn envd_list_files_inner(
    state: E2bCompatState,
    existing_principal: Option<AuthPrincipal>,
    req_ctx: E2bRequestContext,
    headers: HeaderMap,
    sandbox_id_opt: Option<String>,
    q: EnvdFileQuery,
) -> E2bResult<Response> {
    let path = match sandbox_id_opt.as_deref() {
        Some(id) => format!("/envd/{id}/files/list"),
        None => "/files/list".to_string(),
    };
    let (principal, rec) = authenticate_e2b_envd(
        &state,
        existing_principal,
        &req_ctx,
        &headers,
        &path,
        "GET",
        sandbox_id_opt.as_deref(),
    )?;
    check_principal_workspace(&state, &principal, &rec.workspace_id, AuthRole::Reader)?;
    envd_list_files_with_rec(&state, &rec, q).await
}

async fn envd_list_files_with_rec(
    state: &E2bCompatState,
    rec: &SandboxRecord,
    q: EnvdFileQuery,
) -> E2bResult<Response> {
    let dir = normalize_e2b_path(q.path.as_deref().unwrap_or(""), true)?;
    let ws_store = state.app.ws_store.clone();
    let ws = rec.workspace_id.clone();
    let br = rec.branch.clone();
    state.app.metrics.record_offline_op();

    let entries =
        tokio::task::spawn_blocking(move || -> kelson_core::Result<Vec<EnvdFileEntry>> {
            let head = ws_store.head(&ws, &br)?;
            let tree = ws_store.load_tree_at(&ws, &head)?;
            let children = tree.direct_children(&dir);
            Ok(children
                .into_iter()
                .map(|(name, full_rel, is_dir)| {
                    let size = if is_dir {
                        0
                    } else {
                        tree.get(&full_rel).map(|e| e.size).unwrap_or(0)
                    };
                    EnvdFileEntry {
                        name,
                        path: format!("/workspace/{full_rel}"),
                        kind: if is_dir { "dir" } else { "file" },
                        size,
                    }
                })
                .collect())
        })
        .await
        .map_err(E2bError::internal)??;

    Ok((StatusCode::OK, Json(entries)).into_response())
}

async fn envd_write_file_path(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
    Query(q): Query<EnvdFileQuery>,
    body: Bytes,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    envd_write_file_inner(
        state,
        extract_existing_principal(existing_principal),
        ctx,
        headers,
        Some(sandbox_id),
        q,
        body,
    )
    .await
}

async fn envd_write_file_header(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Query(q): Query<EnvdFileQuery>,
    body: Bytes,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    let sandbox_id = extract_sandbox_id_from_headers(&headers);
    envd_write_file_inner(
        state,
        extract_existing_principal(existing_principal),
        ctx,
        headers,
        sandbox_id,
        q,
        body,
    )
    .await
}

async fn envd_write_file_inner(
    state: E2bCompatState,
    existing_principal: Option<AuthPrincipal>,
    req_ctx: E2bRequestContext,
    headers: HeaderMap,
    sandbox_id_opt: Option<String>,
    q: EnvdFileQuery,
    body: Bytes,
) -> E2bResult<Response> {
    let path = match sandbox_id_opt.as_deref() {
        Some(id) => format!("/envd/{id}/files"),
        None => "/files".to_string(),
    };
    let (principal, rec) = authenticate_e2b_envd(
        &state,
        existing_principal,
        &req_ctx,
        &headers,
        &path,
        "POST",
        sandbox_id_opt.as_deref(),
    )?;
    let sandbox_id = rec.sandbox_id.clone();
    check_principal_workspace(&state, &principal, &rec.workspace_id, AuthRole::Writer)?;
    let quota_subject = effective_quota_subject(&principal, &rec).to_string();

    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/json"));

    let (raw_path, data, executable): (String, Vec<u8>, bool) = if is_json && q.path.is_none() {
        let parsed: EnvdFileWriteJson = serde_json::from_slice(&body)
            .map_err(|e| E2bError::bad_request(format!("invalid JSON file payload: {e}")))?;
        let p = parsed
            .path
            .ok_or_else(|| E2bError::bad_request("missing 'path' field in JSON body"))?;
        let bytes = if let Some(b64) = parsed.content_b64 {
            BASE64
                .decode(b64.as_bytes())
                .map_err(|e| E2bError::bad_request(format!("invalid content_b64: {e}")))?
        } else {
            parsed.content.unwrap_or_default().into_bytes()
        };
        (p, bytes, parsed.executable.unwrap_or(false))
    } else {
        let p = q.path.ok_or_else(|| {
            E2bError::bad_request("missing 'path' query parameter for raw file upload")
        })?;
        (p, body.to_vec(), false)
    };

    let rel = normalize_e2b_path(&raw_path, false)?;
    let size = data.len();
    let app_bg = Arc::clone(&state.app);
    let ws = rec.workspace_id.clone();
    let br = rec.branch.clone();
    let rel_bg = rel.clone();
    let (commit, generation) =
        tokio::task::spawn_blocking(move || -> kelson_core::Result<(kelson_fs::Commit, u64)> {
            let mut tx = app_bg
                .ws_store
                .begin(&ws, &br, Provenance::harness(None, None))?;
            if app_bg.has_quota_enforcer() {
                let current_bytes: u64 = tx.working_tree().files.values().map(|e| e.size).sum();
                let prev_file_bytes: u64 = tx
                    .working_tree()
                    .files
                    .get(&rel_bg)
                    .map(|e| e.size)
                    .unwrap_or(0);
                let projected_bytes = current_bytes
                    .saturating_sub(prev_file_bytes)
                    .saturating_add(data.len() as u64);
                app_bg.check_workspace_bytes_projected_for(
                    &quota_subject,
                    ws.as_str(),
                    projected_bytes,
                )?;
            }
            tx.write(&rel_bg, &data, executable)?;
            let (commit, generation) =
                tx.commit_with_generation(format!("e2b envd write {rel_bg}"))?;
            app_bg.notify_workspace_mutated(&quota_subject, &ws, &commit.id);
            Ok((commit, generation))
        })
        .await
        .map_err(E2bError::internal)??;

    state
        .app
        .notify_branch_changed(&rec.workspace_id, &rec.branch, &commit.id, generation, true);
    state.app.metrics.record_workspace_write();

    if let Ok(mut guard) = state.sandboxes.lock()
        && let Some(entry) = guard.get_mut(&sandbox_id)
    {
        entry.last_commit_id = commit.id.clone();
    }

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "path": format!("/workspace/{rel}"),
            "size": size,
            "commitID": commit.id.0,
        })),
    )
        .into_response())
}

async fn envd_delete_file_path(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Path(sandbox_id): Path<String>,
    Query(q): Query<EnvdFileQuery>,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    envd_delete_file_inner(
        state,
        extract_existing_principal(existing_principal),
        ctx,
        headers,
        Some(sandbox_id),
        q,
    )
    .await
}

async fn envd_delete_file_header(
    State(state): State<E2bCompatState>,
    existing_principal: Option<Extension<AuthPrincipal>>,
    req_ctx: Option<Extension<E2bRequestContext>>,
    headers: HeaderMap,
    Query(q): Query<EnvdFileQuery>,
) -> E2bResult<Response> {
    let ctx =
        E2bRequestContext::from_opt_and_headers(req_ctx, &headers, &state.app.trusted_proxies);
    let sandbox_id = extract_sandbox_id_from_headers(&headers);
    envd_delete_file_inner(
        state,
        extract_existing_principal(existing_principal),
        ctx,
        headers,
        sandbox_id,
        q,
    )
    .await
}

async fn envd_delete_file_inner(
    state: E2bCompatState,
    existing_principal: Option<AuthPrincipal>,
    req_ctx: E2bRequestContext,
    headers: HeaderMap,
    sandbox_id_opt: Option<String>,
    q: EnvdFileQuery,
) -> E2bResult<Response> {
    let path = match sandbox_id_opt.as_deref() {
        Some(id) => format!("/envd/{id}/files"),
        None => "/files".to_string(),
    };
    let (principal, rec) = authenticate_e2b_envd(
        &state,
        existing_principal,
        &req_ctx,
        &headers,
        &path,
        "DELETE",
        sandbox_id_opt.as_deref(),
    )?;
    let sandbox_id = rec.sandbox_id.clone();
    check_principal_workspace(&state, &principal, &rec.workspace_id, AuthRole::Writer)?;
    let quota_subject = effective_quota_subject(&principal, &rec).to_string();

    let raw_path = q
        .path
        .ok_or_else(|| E2bError::bad_request("missing 'path' query parameter"))?;
    let rel = normalize_e2b_path(&raw_path, false)?;
    let app_bg = Arc::clone(&state.app);
    let ws = rec.workspace_id.clone();
    let br = rec.branch.clone();
    let rel_bg = rel.clone();
    let (deleted, commit, generation) = tokio::task::spawn_blocking(
        move || -> kelson_core::Result<(bool, kelson_fs::Commit, u64)> {
            let mut tx = app_bg
                .ws_store
                .begin(&ws, &br, Provenance::harness(None, None))?;
            let removed = tx.rm_opts(&rel_bg, true, true)?;
            let (c, g) = tx.commit_with_generation(format!("e2b envd delete {rel_bg}"))?;
            app_bg.notify_workspace_mutated(&quota_subject, &ws, &c.id);
            Ok((removed, c, g))
        },
    )
    .await
    .map_err(E2bError::internal)??;

    state
        .app
        .notify_branch_changed(&rec.workspace_id, &rec.branch, &commit.id, generation, true);

    if let Ok(mut guard) = state.sandboxes.lock()
        && let Some(entry) = guard.get_mut(&sandbox_id)
    {
        entry.last_commit_id = commit.id.clone();
    }

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "deleted": deleted,
            "path": format!("/workspace/{rel}"),
            "commitID": commit.id.0,
        })),
    )
        .into_response())
}

// Re-export header name constant for callers inspecting E2B responses.
pub const E2B_RECEIPT_HEADER: &str = RECEIPT_ID_HEADER;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt::verify_signed_receipt;
    use tokio::net::TcpListener;

    async fn spawn_test_server(router: Router) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn e2b_sandbox_lifecycle_fork_files_exec_and_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let app = Arc::new(AppState::open(dir.path()).unwrap());
        let receipts = Arc::new(ReceiptStore::open(dir.path()).unwrap());
        let router = e2b_compat_router_with_receipts(Arc::clone(&app), Arc::clone(&receipts));
        let base = spawn_test_server(router).await;
        let client = reqwest::Client::new();

        // 1. Create sandbox via POST /v2/sandboxes
        let create_resp = client
            .post(format!("{base}/v2/sandboxes"))
            .json(&serde_json::json!({
                "templateID": "base",
                "timeout": 600,
                "envVars": { "GREETING": "kelson-compat" },
                "metadata": { "suite": "smoke" }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_resp.status(), reqwest::StatusCode::CREATED);
        assert!(create_resp.headers().get("x-kelson-receipt-id").is_some());
        let created: serde_json::Value = create_resp.json().await.unwrap();
        let sbx_id = created["sandboxID"].as_str().unwrap().to_string();
        assert!(sbx_id.starts_with("sbx_"));

        // 2. Write file via envd POST /envd/{id}/files
        let write_resp = client
            .post(format!(
                "{base}/envd/{sbx_id}/files?path=/workspace/hello.txt"
            ))
            .body("hello world")
            .send()
            .await
            .unwrap();
        assert_eq!(write_resp.status(), reqwest::StatusCode::OK);

        // 3. Read file back via zero-VM GET /files with X-Sandbox-Id header
        let read_resp = client
            .get(format!("{base}/files?path=/workspace/hello.txt"))
            .header("x-sandbox-id", &sbx_id)
            .send()
            .await
            .unwrap();
        assert_eq!(read_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(read_resp.text().await.unwrap(), "hello world");

        // 4. Execute command via envd POST /envd/{id}/commands/run and verify signed receipt
        let exec_resp = client
            .post(format!("{base}/envd/{sbx_id}/commands/run"))
            .json(&serde_json::json!({
                "cmd": "printf '%s' \"$GREETING\" > out.txt && cat out.txt"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(exec_resp.status(), reqwest::StatusCode::OK);
        let rcpt_id = exec_resp
            .headers()
            .get("x-kelson-receipt-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let exec_json: serde_json::Value = exec_resp.json().await.unwrap();
        assert_eq!(exec_json["exitCode"], 0);
        assert_eq!(exec_json["stdout"], "kelson-compat");

        let stored_rcpt = receipts.get(&rcpt_id).unwrap().unwrap();
        assert!(verify_signed_receipt(&stored_rcpt).unwrap());
        assert!(
            stored_rcpt
                .receipt
                .changed_files
                .contains(&"out.txt".to_string())
        );

        // 5. Reject unsupported memory=true on fork (no silent fakes!)
        let bad_fork = client
            .post(format!("{base}/sandboxes/{sbx_id}/fork"))
            .json(&serde_json::json!({ "memory": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_fork.status(), reqwest::StatusCode::BAD_REQUEST);
        let bad_json: serde_json::Value = bad_fork.json().await.unwrap();
        assert!(
            bad_json["message"]
                .as_str()
                .unwrap()
                .starts_with("unsupported_parameter:")
        );

        // 6. O(1) disk-CoW fork succeeds and preserves out.txt
        let fork_resp = client
            .post(format!("{base}/sandboxes/{sbx_id}/fork"))
            .json(&serde_json::json!({ "memory": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(fork_resp.status(), reqwest::StatusCode::CREATED);
        let forked: serde_json::Value = fork_resp.json().await.unwrap();
        let forked_id = forked["sandboxID"].as_str().unwrap().to_string();
        assert_ne!(forked_id, sbx_id);

        let read_fork = client
            .get(format!("{base}/envd/{forked_id}/files?path=out.txt"))
            .send()
            .await
            .unwrap();
        assert_eq!(read_fork.status(), reqwest::StatusCode::OK);
        assert_eq!(read_fork.text().await.unwrap(), "kelson-compat");

        // 7. Pause -> Resume -> Snapshot -> Network update -> Delete
        let pause_resp = client
            .post(format!("{base}/sandboxes/{sbx_id}/pause"))
            .json(&serde_json::json!({ "memory": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(pause_resp.status(), reqwest::StatusCode::OK);

        let resume_resp = client
            .post(format!("{base}/sandboxes/{sbx_id}/resume"))
            .json(&serde_json::json!({ "timeout": 900 }))
            .send()
            .await
            .unwrap();
        assert_eq!(resume_resp.status(), reqwest::StatusCode::OK);

        let snap_resp = client
            .post(format!("{base}/sandboxes/{sbx_id}/snapshots"))
            .send()
            .await
            .unwrap();
        assert_eq!(snap_resp.status(), reqwest::StatusCode::CREATED);

        let snaps: serde_json::Value = client
            .get(format!("{base}/snapshots"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(snaps.as_array().unwrap().len(), 1);

        let bad_net = client
            .put(format!("{base}/sandboxes/{sbx_id}/network"))
            .json(&serde_json::json!({ "denyOut": ["10.0.0.0/8"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_net.status(), reqwest::StatusCode::BAD_REQUEST);

        let del_resp = client
            .delete(format!("{base}/sandboxes/{forked_id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(del_resp.status(), reqwest::StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn e2b_envd_unauthenticated_returns_uniform_401_zero_oracle() {
        let dir = tempfile::tempdir().unwrap();
        let app = Arc::new(
            AppState::open_with_config(crate::state::AppConfig {
                data_dir: dir.path().to_path_buf(),
                api_key: Some("e2b-secret-key".to_string()),
                ..Default::default()
            })
            .unwrap(),
        );
        let receipts = Arc::new(ReceiptStore::open(dir.path()).unwrap());
        let router = e2b_compat_router_with_receipts(Arc::clone(&app), Arc::clone(&receipts));
        let base = spawn_test_server(router).await;
        let client = reqwest::Client::new();

        // Create one real sandbox using X-API-KEY.
        let created: serde_json::Value = client
            .post(format!("{base}/sandboxes"))
            .header("x-api-key", "e2b-secret-key")
            .json(&serde_json::json!({ "templateID": "base" }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let real_id = created["sandboxID"].as_str().unwrap().to_string();
        let fake_id = "sbx_0000000000000000";

        // Unauthenticated requests with NO headers, bad X-Access-Token, or bad X-API-KEY
        // MUST return uniform 401 for BOTH real_id and fake_id across all envd routes.
        for sbx_id in [real_id.as_str(), fake_id] {
            for (hdr_name, hdr_val) in [
                (None, None),
                (Some("x-access-token"), Some("wrong-token")),
                (Some("x-api-key"), Some("wrong-key")),
            ] {
                let mut r_cmd = client
                    .post(format!("{base}/envd/{sbx_id}/commands/run"))
                    .json(&serde_json::json!({ "cmd": "echo hi" }));
                let mut r_get = client.get(format!("{base}/envd/{sbx_id}/files?path=a.txt"));
                let mut r_list = client.get(format!("{base}/envd/{sbx_id}/files/list"));
                let mut r_write = client
                    .post(format!("{base}/envd/{sbx_id}/files?path=a.txt"))
                    .body("abc");
                let mut r_del = client.delete(format!("{base}/envd/{sbx_id}/files?path=a.txt"));
                let mut r_hdr_get = client
                    .get(format!("{base}/files?path=a.txt"))
                    .header("x-sandbox-id", sbx_id);
                if let (Some(k), Some(v)) = (hdr_name, hdr_val) {
                    r_cmd = r_cmd.header(k, v);
                    r_get = r_get.header(k, v);
                    r_list = r_list.header(k, v);
                    r_write = r_write.header(k, v);
                    r_del = r_del.header(k, v);
                    r_hdr_get = r_hdr_get.header(k, v);
                }
                assert_eq!(
                    r_cmd.send().await.unwrap().status(),
                    reqwest::StatusCode::UNAUTHORIZED
                );
                assert_eq!(
                    r_get.send().await.unwrap().status(),
                    reqwest::StatusCode::UNAUTHORIZED
                );
                assert_eq!(
                    r_list.send().await.unwrap().status(),
                    reqwest::StatusCode::UNAUTHORIZED
                );
                assert_eq!(
                    r_write.send().await.unwrap().status(),
                    reqwest::StatusCode::UNAUTHORIZED
                );
                assert_eq!(
                    r_del.send().await.unwrap().status(),
                    reqwest::StatusCode::UNAUTHORIZED
                );
                assert_eq!(
                    r_hdr_get.send().await.unwrap().status(),
                    reqwest::StatusCode::UNAUTHORIZED
                );
            }
        }

        // Unauthenticated header-addressed route missing X-Sandbox-Id also returns 401 (not 400).
        let no_hdr = client
            .get(format!("{base}/files?path=a.txt"))
            .send()
            .await
            .unwrap();
        assert_eq!(no_hdr.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Authenticated caller probing fake_id gets 404 Not Found.
        let authed_missing = client
            .get(format!("{base}/envd/{fake_id}/files/list"))
            .header("x-api-key", "e2b-secret-key")
            .send()
            .await
            .unwrap();
        assert_eq!(authed_missing.status(), reqwest::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn e2b_reuses_extension_principal_preserves_tenant_quota_storage_quota_and_rate_limit() {
        use crate::extensions::{AppExtensions, QuotaEnforcer};
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        struct RecordingQuota {
            byte_limit: AtomicU64,
            rate_limited: AtomicBool,
            byte_subjects: Mutex<Vec<String>>,
            vm_subjects: Mutex<Vec<String>>,
            mutated_workspaces: Mutex<Vec<String>>,
        }

        impl QuotaEnforcer for RecordingQuota {
            fn check_rate_limit(&self, _subject: &str, _ip: &str) -> std::result::Result<(), u64> {
                if self.rate_limited.load(Ordering::SeqCst) {
                    Err(7)
                } else {
                    Ok(())
                }
            }

            fn check_workspace_create(&self, _current: usize) -> std::result::Result<(), String> {
                Ok(())
            }

            fn check_workspace_bytes(
                &self,
                _ws_id: &str,
                projected_bytes: u64,
            ) -> std::result::Result<(), String> {
                let lim = self.byte_limit.load(Ordering::SeqCst);
                if projected_bytes > lim {
                    Err(format!("quota_exceeded: {projected_bytes} > {lim}"))
                } else {
                    Ok(())
                }
            }

            fn check_workspace_bytes_for(
                &self,
                subject: &str,
                ws_id: &str,
                projected_bytes: u64,
            ) -> std::result::Result<(), String> {
                self.byte_subjects.lock().unwrap().push(subject.to_string());
                self.check_workspace_bytes(ws_id, projected_bytes)
            }

            fn check_concurrent_vms(&self, _current: usize) -> std::result::Result<(), String> {
                Ok(())
            }

            fn check_concurrent_vms_for(
                &self,
                subject: &str,
                _current: usize,
            ) -> std::result::Result<(), String> {
                self.vm_subjects.lock().unwrap().push(subject.to_string());
                Ok(())
            }

            fn on_workspace_mutated(&self, subject: &str, ws_id: &str, _bytes: u64) {
                self.mutated_workspaces
                    .lock()
                    .unwrap()
                    .push(format!("{subject}|{ws_id}"));
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let quota = Arc::new(RecordingQuota {
            byte_limit: AtomicU64::new(64),
            rate_limited: AtomicBool::new(false),
            byte_subjects: Mutex::new(Vec::new()),
            vm_subjects: Mutex::new(Vec::new()),
            mutated_workspaces: Mutex::new(Vec::new()),
        });
        let app = Arc::new(
            AppState::open_with_extensions(
                crate::state::AppConfig {
                    data_dir: dir.path().to_path_buf(),
                    api_key: Some("server-api-key".to_string()),
                    ..Default::default()
                },
                AppExtensions {
                    quota_enforcer: Some(quota.clone()),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let receipts = Arc::new(ReceiptStore::open(dir.path()).unwrap());

        // Simulate Enterprise middleware attaching Extension<AuthPrincipal> with `{tenant}::{user}`.
        async fn sim_ent_auth(mut req: Request, next: Next) -> Response {
            if req.headers().get("x-ent-sim").is_some() {
                req.extensions_mut()
                    .insert(AuthPrincipal::admin().with_subject("tenant-acme::alice"));
            }
            next.run(req).await
        }

        let router = e2b_compat_router_with_receipts(Arc::clone(&app), Arc::clone(&receipts))
            .layer(middleware::from_fn(sim_ent_auth));
        let base = spawn_test_server(router).await;
        let client = reqwest::Client::new();

        // 1. Create sandbox authenticated ONLY via Extension<AuthPrincipal> (no X-API-KEY/Bearer).
        let created_resp = client
            .post(format!("{base}/sandboxes"))
            .header("x-ent-sim", "1")
            .json(&serde_json::json!({ "templateID": "base" }))
            .send()
            .await
            .unwrap();
        assert_eq!(created_resp.status(), reqwest::StatusCode::CREATED);
        let created: serde_json::Value = created_resp.json().await.unwrap();
        let sbx_id = created["sandboxID"].as_str().unwrap().to_string();
        let envd_tok = created["envdAccessToken"].as_str().unwrap().to_string();
        let ws_id = created["kelsonWorkspaceId"].as_str().unwrap().to_string();

        // 2. Small envd file write via X-Access-Token succeeds, checks quota under owner_subject,
        //    and calls on_workspace_mutated.
        let ok_write = client
            .post(format!("{base}/envd/{sbx_id}/files?path=small.txt"))
            .header("x-access-token", &envd_tok)
            .body("hello")
            .send()
            .await
            .unwrap();
        assert_eq!(ok_write.status(), reqwest::StatusCode::OK);
        assert!(
            quota
                .byte_subjects
                .lock()
                .unwrap()
                .iter()
                .any(|s| s == "tenant-acme::alice"),
            "envd write must attribute storage quota to owner tenant subject"
        );
        assert!(
            quota
                .mutated_workspaces
                .lock()
                .unwrap()
                .iter()
                .any(|w| w == &format!("tenant-acme::alice|{ws_id}")),
            "envd write must notify workspace mutation with owning tenant subject"
        );

        // 3. Oversized envd file write (> 64 bytes) is rejected 403 quota_exceeded!
        let big_write = client
            .post(format!("{base}/envd/{sbx_id}/files?path=big.txt"))
            .header("x-access-token", &envd_tok)
            .body("x".repeat(200))
            .send()
            .await
            .unwrap();
        assert_eq!(big_write.status(), reqwest::StatusCode::FORBIDDEN);
        let read_big = client
            .get(format!("{base}/envd/{sbx_id}/files?path=big.txt"))
            .header("x-access-token", &envd_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(read_big.status(), reqwest::StatusCode::NOT_FOUND);

        // 4. /envd/{id}/commands/run via X-Access-Token attributes concurrent VM quota to
        //    "tenant-acme::alice" rather than collapsing to bare "e2b-envd"!
        let exec_resp = client
            .post(format!("{base}/envd/{sbx_id}/commands/run"))
            .header("x-access-token", &envd_tok)
            .json(&serde_json::json!({ "cmd": "echo ok" }))
            .send()
            .await
            .unwrap();
        assert_eq!(exec_resp.status(), reqwest::StatusCode::OK);
        let vm_subs = quota.vm_subjects.lock().unwrap().clone();
        assert!(
            vm_subs.iter().any(|s| s == "tenant-acme::alice"),
            "envd commands/run must preserve tenant owner subject, got: {vm_subs:?}"
        );
        assert!(
            !vm_subs.iter().any(|s| s == "e2b-envd"),
            "envd commands/run must not collapse quota subject to bare 'e2b-envd': {vm_subs:?}"
        );

        // 5. Rate limiter triggers 429 + Retry-After on E2B routes.
        quota.rate_limited.store(true, Ordering::SeqCst);
        let rl_resp = client
            .get(format!("{base}/sandboxes"))
            .header("x-ent-sim", "1")
            .send()
            .await
            .unwrap();
        assert_eq!(rl_resp.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            rl_resp
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("7")
        );
    }

    #[tokio::test]
    async fn e2b_enforces_caps_and_reaps_expired_sandboxes() {
        let dir = tempfile::tempdir().unwrap();
        let app = Arc::new(AppState::open(dir.path()).unwrap());
        let receipts = Arc::new(ReceiptStore::open(dir.path()).unwrap());
        let compat_state =
            E2bCompatState::with_limits(Arc::clone(&app), Arc::clone(&receipts), 2, 2);
        let router = build_e2b_router_with_state(compat_state.clone(), Duration::from_millis(40));
        let base = spawn_test_server(router).await;
        let client = reqwest::Client::new();

        // Create 2 sandboxes -> succeeds; 3rd -> 429.
        let s1: serde_json::Value = client
            .post(format!("{base}/sandboxes"))
            .json(&serde_json::json!({ "timeout": 300 }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let s1_id = s1["sandboxID"].as_str().unwrap().to_string();

        let s2: serde_json::Value = client
            .post(format!("{base}/sandboxes"))
            .json(&serde_json::json!({ "timeout": 300 }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let s2_id = s2["sandboxID"].as_str().unwrap().to_string();

        let s3 = client
            .post(format!("{base}/sandboxes"))
            .json(&serde_json::json!({ "timeout": 300 }))
            .send()
            .await
            .unwrap();
        assert_eq!(s3.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

        // Create 2 snapshots -> succeeds; 3rd -> 429.
        assert_eq!(
            client
                .post(format!("{base}/sandboxes/{s1_id}/snapshots"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::CREATED
        );
        assert_eq!(
            client
                .post(format!("{base}/sandboxes/{s1_id}/snapshots"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::CREATED
        );
        assert_eq!(
            client
                .post(format!("{base}/sandboxes/{s1_id}/snapshots"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::TOO_MANY_REQUESTS
        );

        // Expire s1 -> lazy reaping returns 404 and frees capacity for a new sandbox!
        {
            let mut g = compat_state.sandboxes.lock().unwrap();
            g.get_mut(&s1_id).unwrap().end_at = Utc::now() - ChronoDuration::seconds(5);
        }
        assert_eq!(
            client
                .get(format!("{base}/sandboxes/{s1_id}"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::NOT_FOUND
        );
        let s3_ok = client
            .post(format!("{base}/sandboxes"))
            .json(&serde_json::json!({ "timeout": 300 }))
            .send()
            .await
            .unwrap();
        assert_eq!(s3_ok.status(), reqwest::StatusCode::CREATED);

        // Expire s2 -> periodic reaper automatically removes it without any request!
        {
            let mut g = compat_state.sandboxes.lock().unwrap();
            g.get_mut(&s2_id).unwrap().end_at = Utc::now() - ChronoDuration::seconds(5);
        }
        tokio::time::sleep(Duration::from_millis(180)).await;
        assert!(
            !compat_state.sandboxes.lock().unwrap().contains_key(&s2_id),
            "periodic reaper must remove expired sandbox"
        );
        app.bg_cancel.cancel();
    }

    #[tokio::test]
    async fn e2b_reader_token_redaction_scoped_principal_v2_connect_and_local_net_guard() {
        use crate::extensions::{AppExtensions, AuthProvider, QuotaEnforcer};

        struct MultiRoleAuth;
        impl AuthProvider for MultiRoleAuth {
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
                    "writer-wild" => AuthDecision::Allowed(AuthPrincipal::new(
                        "alice-writer",
                        AuthRole::Writer,
                        None,
                    )),
                    "reader-wild" => AuthDecision::Allowed(AuthPrincipal::new(
                        "bob-reader",
                        AuthRole::Reader,
                        None,
                    )),
                    "writer-scoped" => AuthDecision::Allowed(AuthPrincipal::new(
                        "scoped-dev",
                        AuthRole::Writer,
                        Some(vec!["only-this-ws".to_string()]),
                    )),
                    _ => AuthDecision::Unauthorized {
                        message: "invalid token".to_string(),
                        www_authenticate: None,
                    },
                }
            }
        }

        struct MutTrackQuota {
            mutated: Mutex<Vec<String>>,
        }
        impl QuotaEnforcer for MutTrackQuota {
            fn check_rate_limit(&self, _s: &str, _ip: &str) -> std::result::Result<(), u64> {
                Ok(())
            }
            fn check_workspace_create(&self, _c: usize) -> std::result::Result<(), String> {
                Ok(())
            }
            fn check_workspace_bytes(&self, _w: &str, _b: u64) -> std::result::Result<(), String> {
                Ok(())
            }
            fn check_concurrent_vms(&self, _c: usize) -> std::result::Result<(), String> {
                Ok(())
            }
            fn on_workspace_mutated(&self, subject: &str, ws_id: &str, _bytes: u64) {
                self.mutated
                    .lock()
                    .unwrap()
                    .push(format!("{subject}|{ws_id}"));
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let quota = Arc::new(MutTrackQuota {
            mutated: Mutex::new(Vec::new()),
        });
        let app = Arc::new(
            AppState::open_with_extensions(
                crate::state::AppConfig {
                    data_dir: dir.path().to_path_buf(),
                    ..Default::default()
                },
                AppExtensions {
                    auth_provider: Some(Arc::new(MultiRoleAuth)),
                    quota_enforcer: Some(quota.clone()),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let receipts = Arc::new(ReceiptStore::open(dir.path()).unwrap());
        let compat_state = E2bCompatState::new(Arc::clone(&app), Arc::clone(&receipts));
        let router = build_e2b_router_with_state(compat_state.clone(), Duration::ZERO);
        let base = spawn_test_server(router).await;
        let client = reqwest::Client::new();

        // 1. Scoped writer CANNOT escape scope to create an arbitrary e2b-* sandbox.
        let scoped_create = client
            .post(format!("{base}/sandboxes"))
            .header("x-api-key", "writer-scoped")
            .json(&serde_json::json!({ "templateID": "base" }))
            .send()
            .await
            .unwrap();
        assert_eq!(scoped_create.status(), reqwest::StatusCode::FORBIDDEN);

        // 2. Explicit network isolation on unsandboxed local backend MUST be rejected (400).
        for bad_body in [
            serde_json::json!({ "templateID": "base", "allowInternetAccess": false }),
            serde_json::json!({ "templateID": "base", "network": { "allowOut": ["example.com"] } }),
            serde_json::json!({ "templateID": "base", "network": { "allowOut": [] } }),
        ] {
            let r = client
                .post(format!("{base}/sandboxes"))
                .header("x-api-key", "writer-wild")
                .json(&bad_body)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), reqwest::StatusCode::BAD_REQUEST);
            let j: serde_json::Value = r.json().await.unwrap();
            assert!(
                j["message"]
                    .as_str()
                    .unwrap()
                    .contains("network_isolation_unsupported"),
                "unexpected error: {j}"
            );
        }

        // 3. Wildcard writer creates sandbox -> returns envdAccessToken & records workspace mutation.
        let created: serde_json::Value = client
            .post(format!("{base}/sandboxes"))
            .header("x-api-key", "writer-wild")
            .json(&serde_json::json!({ "templateID": "base" }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let sbx_id = created["sandboxID"].as_str().unwrap().to_string();
        let ws_id = created["kelsonWorkspaceId"].as_str().unwrap().to_string();
        let envd_tok = created["envdAccessToken"].as_str().unwrap().to_string();
        assert!(!envd_tok.is_empty());
        assert!(
            quota
                .mutated
                .lock()
                .unwrap()
                .iter()
                .any(|m| m == &format!("alice-writer|{ws_id}")),
            "POST /sandboxes must notify_workspace_mutated_bytes on create"
        );

        // 4. Verify stored envd_principal is Writer-scoped to ONLY this workspace (NOT wildcard Admin!).
        {
            let guard = compat_state.sandboxes.lock().unwrap();
            let rec = guard.get(&sbx_id).unwrap();
            assert_eq!(rec.envd_principal.role, AuthRole::Writer);
            assert_eq!(
                rec.envd_principal.allowed_workspaces.as_deref(),
                Some(&[ws_id.clone()][..])
            );
            assert_eq!(rec.envd_principal.subject, "alice-writer");
        }

        // 5. Reader MUST NOT receive envdAccessToken from GET /sandboxes or GET /sandboxes/{id}!
        let reader_get: serde_json::Value = client
            .get(format!("{base}/sandboxes/{sbx_id}"))
            .header("x-api-key", "reader-wild")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            reader_get.get("envdAccessToken").is_none(),
            "Reader must never receive envdAccessToken: {reader_get}"
        );
        let reader_list: serde_json::Value = client
            .get(format!("{base}/sandboxes"))
            .header("x-api-key", "reader-wild")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            reader_list[0].get("envdAccessToken").is_none(),
            "Reader list must never leak envdAccessToken: {reader_list}"
        );

        // 6. Writer DOES receive envdAccessToken from GET /sandboxes/{id}.
        let writer_get: serde_json::Value = client
            .get(format!("{base}/sandboxes/{sbx_id}"))
            .header("x-api-key", "writer-wild")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            writer_get["envdAccessToken"].as_str(),
            Some(envd_tok.as_str())
        );

        // 7. POST /v2/sandboxes/{id}/connect succeeds.
        let v2_conn = client
            .post(format!("{base}/v2/sandboxes/{sbx_id}/connect"))
            .header("x-api-key", "writer-wild")
            .json(&serde_json::json!({ "timeout": 600 }))
            .send()
            .await
            .unwrap();
        assert_eq!(v2_conn.status(), reqwest::StatusCode::OK);

        // 8. fork_sandbox rejects invalid branch name with 400.
        let bad_fork = client
            .post(format!("{base}/sandboxes/{sbx_id}/fork"))
            .header("x-api-key", "writer-wild")
            .json(&serde_json::json!({ "branch": "../escape" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_fork.status(), reqwest::StatusCode::BAD_REQUEST);

        // 9. PUT /sandboxes/{id}/network rejects allowOut on local backend with 400.
        let bad_put = client
            .put(format!("{base}/sandboxes/{sbx_id}/network"))
            .header("x-api-key", "writer-wild")
            .json(&serde_json::json!({ "allowOut": ["pypi.org"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_put.status(), reqwest::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn e2b_rejects_unsupported_egress_proxy_on_create_and_update() {
        let dir = tempfile::tempdir().unwrap();
        let app = Arc::new(AppState::open(dir.path()).unwrap());
        let receipts = Arc::new(ReceiptStore::open(dir.path()).unwrap());
        let router = e2b_compat_router_with_receipts(Arc::clone(&app), Arc::clone(&receipts));
        let base = spawn_test_server(router).await;
        let client = reqwest::Client::new();

        // 1. POST /sandboxes with network.egressProxy must fail with 400 unsupported_parameter.
        for body in [
            serde_json::json!({
                "templateID": "base",
                "network": { "egressProxy": "http://proxy.internal:3128" }
            }),
            serde_json::json!({
                "templateID": "base",
                "network": {
                    "egressProxy": "http://proxy.internal:3128",
                    "allowOut": ["pypi.org"]
                }
            }),
        ] {
            let resp = client
                .post(format!("{base}/sandboxes"))
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
            let err: serde_json::Value = resp.json().await.unwrap();
            let msg = err["message"].as_str().unwrap_or("");
            assert!(
                msg.contains("unsupported_parameter") && msg.contains("egressProxy"),
                "expected unsupported_parameter for egressProxy, got: {err}"
            );
        }

        // 2. Create a valid sandbox (blank whitespace egressProxy is ignored) and verify
        //    PUT /sandboxes/{id}/network rejects non-empty egressProxy with 400 unsupported_parameter.
        let created: serde_json::Value = client
            .post(format!("{base}/sandboxes"))
            .json(&serde_json::json!({
                "templateID": "base",
                "network": { "egressProxy": "   " }
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let sbx_id = created["sandboxID"].as_str().unwrap();

        let bad_update = client
            .put(format!("{base}/sandboxes/{sbx_id}/network"))
            .json(&serde_json::json!({ "egressProxy": "http://proxy.internal:3128" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_update.status(), reqwest::StatusCode::BAD_REQUEST);
        let err: serde_json::Value = bad_update.json().await.unwrap();
        let msg = err["message"].as_str().unwrap_or("");
        assert!(
            msg.contains("unsupported_parameter") && msg.contains("egressProxy"),
            "expected unsupported_parameter on PUT /network, got: {err}"
        );
    }

    #[tokio::test]
    async fn e2b_envd_cancellation_releases_attachment_and_in_use_guard() {
        use kelson_compute::{
            AttachmentHandle, BoxFuture, CommitAttachmentResult, ExecDetailedResult, ExecResult,
            StagedReport,
        };
        use kelson_core::SnapshotId;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        struct BlockingCancelCompute {
            inner: Arc<dyn ComputeBackend>,
            attach_count: Arc<AtomicUsize>,
            release_count: Arc<AtomicUsize>,
            exec_entered: Arc<Notify>,
            release_done: Arc<Notify>,
        }

        impl ComputeBackend for BlockingCancelCompute {
            fn backend_name(&self) -> &'static str {
                self.inner.backend_name()
            }

            fn attach<'a>(
                &'a self,
                ws_id: &'a WorkspaceId,
                branch: &'a BranchName,
                spec: ComputeSpec,
                approved: bool,
            ) -> BoxFuture<'a, kelson_core::Result<AttachmentHandle>> {
                self.attach_count.fetch_add(1, Ordering::SeqCst);
                self.inner.attach(ws_id, branch, spec, approved)
            }

            fn resume<'a>(
                &'a self,
                checkpoint_id: &'a SnapshotId,
            ) -> BoxFuture<'a, kelson_core::Result<AttachmentHandle>> {
                self.inner.resume(checkpoint_id)
            }

            fn exec<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
                cmd: &'a str,
            ) -> BoxFuture<'a, kelson_core::Result<ExecResult>> {
                self.inner.exec(attachment_id, cmd)
            }

            fn exec_detailed<'a>(
                &'a self,
                _attachment_id: &'a AttachmentId,
                _spec: ExecSpec,
            ) -> BoxFuture<'a, kelson_core::Result<ExecDetailedResult>> {
                let entered = Arc::clone(&self.exec_entered);
                Box::pin(async move {
                    entered.notify_one();
                    std::future::pending::<kelson_core::Result<ExecDetailedResult>>().await
                })
            }

            fn staged_diff<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
            ) -> BoxFuture<'a, kelson_core::Result<StagedReport>> {
                self.inner.staged_diff(attachment_id)
            }

            fn commit_staged<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
                message: &'a str,
            ) -> BoxFuture<'a, kelson_core::Result<CommitAttachmentResult>> {
                self.inner.commit_staged(attachment_id, message)
            }

            fn commit_staged_if_dirty<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
                message: &'a str,
            ) -> BoxFuture<'a, kelson_core::Result<Option<CommitAttachmentResult>>> {
                self.inner.commit_staged_if_dirty(attachment_id, message)
            }

            fn discard_staged<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
            ) -> BoxFuture<'a, kelson_core::Result<()>> {
                self.inner.discard_staged(attachment_id)
            }

            fn checkpoint<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
                snapshot_uri: &'a str,
            ) -> BoxFuture<'a, kelson_core::Result<SnapshotId>> {
                self.inner.checkpoint(attachment_id, snapshot_uri)
            }

            fn release<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
            ) -> BoxFuture<'a, kelson_core::Result<()>> {
                let count = Arc::clone(&self.release_count);
                let done = Arc::clone(&self.release_done);
                Box::pin(async move {
                    let res = self.inner.release(attachment_id).await;
                    count.fetch_add(1, Ordering::SeqCst);
                    done.notify_one();
                    res
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mut app_val = AppState::open(dir.path()).unwrap();
        let attach_count = Arc::new(AtomicUsize::new(0));
        let release_count = Arc::new(AtomicUsize::new(0));
        let exec_entered = Arc::new(Notify::new());
        let release_done = Arc::new(Notify::new());
        app_val.compute = Arc::new(BlockingCancelCompute {
            inner: Arc::clone(&app_val.compute),
            attach_count: Arc::clone(&attach_count),
            release_count: Arc::clone(&release_count),
            exec_entered: Arc::clone(&exec_entered),
            release_done: Arc::clone(&release_done),
        });
        let app = Arc::new(app_val);
        let receipts = Arc::new(ReceiptStore::open(dir.path()).unwrap());
        let compat_state = E2bCompatState::new(Arc::clone(&app), Arc::clone(&receipts));
        let router = build_e2b_router_with_state(compat_state.clone(), Duration::ZERO);
        let base = spawn_test_server(router).await;
        let client = reqwest::Client::new();

        let created: serde_json::Value = client
            .post(format!("{base}/sandboxes"))
            .json(&serde_json::json!({ "templateID": "base" }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let sbx_id = created["sandboxID"].as_str().unwrap().to_string();
        let envd_tok = created["envdAccessToken"].as_str().unwrap().to_string();

        let mut req_headers = HeaderMap::new();
        req_headers.insert(
            HeaderName::from_static("x-access-token"),
            HeaderValue::from_str(&envd_tok).unwrap(),
        );
        let cmd_req = EnvdCommandRequest {
            cmd: Some("sleep 60".to_string()),
            argv: None,
            cwd: None,
            envs: None,
            timeout: None,
            timeout_ms: None,
            user: None,
            commit: Some(false),
        };
        let state_for_task = compat_state.clone();
        let handle = tokio::spawn(async move {
            let _ = envd_run_command_inner(
                state_for_task,
                None,
                E2bRequestContext {
                    peer_ip: None,
                    client_ip: "127.0.0.1".to_string(),
                },
                req_headers,
                Some(sbx_id),
                cmd_req,
            )
            .await;
        });

        tokio::time::timeout(Duration::from_secs(2), exec_entered.notified())
            .await
            .expect("envd command should enter exec_detailed");
        assert_eq!(attach_count.load(Ordering::SeqCst), 1);
        assert_eq!(app.leases.active_count(), 1);

        // Cancel the in-flight request mid-exec and verify Drop guard releases compute & in-use slot.
        handle.abort();
        let _ = handle.await;

        tokio::time::timeout(Duration::from_secs(2), release_done.notified())
            .await
            .expect("E2bAttachmentDropGuard must release compute attachment on cancel");
        assert_eq!(release_count.load(Ordering::SeqCst), 1);

        // Allow spawned Drop cleanup task to finish dropping `in_use`.
        let mut active = app.leases.active_count();
        for _ in 0..50 {
            if active == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            active = app.leases.active_count();
        }
        assert_eq!(
            active, 0,
            "in-use attachment count must return to 0 after client cancellation"
        );
    }

    #[tokio::test]
    async fn e2b_envd_command_records_usage_with_effective_quota_subject() {
        use crate::extensions::{AppExtensions, AuthProvider, QuotaEnforcer};

        struct TenantAuth;
        impl AuthProvider for TenantAuth {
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
                    "acme-key" => AuthDecision::Allowed(AuthPrincipal::new(
                        "tenant-acme::alice",
                        AuthRole::Writer,
                        None,
                    )),
                    _ => AuthDecision::Unauthorized {
                        message: "invalid key".to_string(),
                        www_authenticate: None,
                    },
                }
            }
        }

        struct RecordingQuota {
            events: Mutex<Vec<UsageEvent>>,
        }
        impl QuotaEnforcer for RecordingQuota {
            fn check_rate_limit(&self, _s: &str, _ip: &str) -> std::result::Result<(), u64> {
                Ok(())
            }
            fn check_workspace_create(&self, _c: usize) -> std::result::Result<(), String> {
                Ok(())
            }
            fn check_workspace_bytes(&self, _w: &str, _b: u64) -> std::result::Result<(), String> {
                Ok(())
            }
            fn check_concurrent_vms(&self, _c: usize) -> std::result::Result<(), String> {
                Ok(())
            }
            fn record_usage(&self, event: UsageEvent) {
                self.events.lock().unwrap().push(event);
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let quota = Arc::new(RecordingQuota {
            events: Mutex::new(Vec::new()),
        });
        let app = Arc::new(
            AppState::open_with_extensions(
                crate::state::AppConfig {
                    data_dir: dir.path().to_path_buf(),
                    ..Default::default()
                },
                AppExtensions {
                    auth_provider: Some(Arc::new(TenantAuth)),
                    quota_enforcer: Some(quota.clone()),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let receipts = Arc::new(ReceiptStore::open(dir.path()).unwrap());
        let router = e2b_compat_router_with_receipts(Arc::clone(&app), Arc::clone(&receipts));
        let base = spawn_test_server(router).await;
        let client = reqwest::Client::new();

        let created: serde_json::Value = client
            .post(format!("{base}/sandboxes"))
            .header("x-api-key", "acme-key")
            .json(&serde_json::json!({
                "templateID": "base",
                "cpuCount": 2,
                "memoryMB": 1024
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let sbx_id = created["sandboxID"].as_str().unwrap();
        let ws_id = created["kelsonWorkspaceId"].as_str().unwrap().to_string();
        let envd_tok = created["envdAccessToken"].as_str().unwrap();

        // Execute using ONLY per-sandbox `X-Access-Token` so `effective_quota_subject`
        // must resolve to the sandbox's owning subject (`tenant-acme::alice`).
        let run_resp: serde_json::Value = client
            .post(format!("{base}/envd/{sbx_id}/commands/run"))
            .header("x-access-token", envd_tok)
            .json(&serde_json::json!({ "cmd": "echo metered" }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(run_resp["exitCode"], 0);
        assert!(run_resp["stdout"].as_str().unwrap().contains("metered"));

        let recorded = quota.events.lock().unwrap();
        let exec_ev = recorded
            .iter()
            .find(|e| e.kind == "compute.exec")
            .expect("envd command execution must record a compute.exec UsageEvent");
        assert_eq!(exec_ev.subject, "tenant-acme::alice");
        assert_eq!(exec_ev.workspace_id.as_deref(), Some(ws_id.as_str()));
        assert_eq!(exec_ev.vcpu, 2);
        assert_eq!(exec_ev.memory_mib, 1024);
    }

    #[tokio::test]
    async fn e2b_in_place_mutations_never_resurrect_deleted_or_clobber_concurrent_updates() {
        use crate::lease::WarmLeaseManager;
        use kelson_compute::{
            AttachmentHandle, BoxFuture, CommitAttachmentResult, ExecDetailedResult, ExecResult,
            StagedReport,
        };
        use kelson_core::SnapshotId;
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::sync::Notify;

        struct GatedReleaseCompute {
            inner: Arc<dyn ComputeBackend>,
            arm_gate: Arc<AtomicBool>,
            release_entered: Arc<Notify>,
            release_proceed: Arc<Notify>,
        }

        impl ComputeBackend for GatedReleaseCompute {
            fn backend_name(&self) -> &'static str {
                // Report an isolated backend so PUT /sandboxes/{id}/network allowOut succeeds.
                "docker"
            }

            fn attach<'a>(
                &'a self,
                ws_id: &'a WorkspaceId,
                branch: &'a BranchName,
                spec: ComputeSpec,
                approved: bool,
            ) -> BoxFuture<'a, kelson_core::Result<AttachmentHandle>> {
                self.inner.attach(ws_id, branch, spec, approved)
            }

            fn resume<'a>(
                &'a self,
                checkpoint_id: &'a SnapshotId,
            ) -> BoxFuture<'a, kelson_core::Result<AttachmentHandle>> {
                self.inner.resume(checkpoint_id)
            }

            fn exec<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
                cmd: &'a str,
            ) -> BoxFuture<'a, kelson_core::Result<ExecResult>> {
                self.inner.exec(attachment_id, cmd)
            }

            fn exec_detailed<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
                spec: ExecSpec,
            ) -> BoxFuture<'a, kelson_core::Result<ExecDetailedResult>> {
                self.inner.exec_detailed(attachment_id, spec)
            }

            fn staged_diff<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
            ) -> BoxFuture<'a, kelson_core::Result<StagedReport>> {
                self.inner.staged_diff(attachment_id)
            }

            fn commit_staged<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
                message: &'a str,
            ) -> BoxFuture<'a, kelson_core::Result<CommitAttachmentResult>> {
                self.inner.commit_staged(attachment_id, message)
            }

            fn commit_staged_if_dirty<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
                message: &'a str,
            ) -> BoxFuture<'a, kelson_core::Result<Option<CommitAttachmentResult>>> {
                self.inner.commit_staged_if_dirty(attachment_id, message)
            }

            fn discard_staged<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
            ) -> BoxFuture<'a, kelson_core::Result<()>> {
                self.inner.discard_staged(attachment_id)
            }

            fn checkpoint<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
                snapshot_uri: &'a str,
            ) -> BoxFuture<'a, kelson_core::Result<SnapshotId>> {
                self.inner.checkpoint(attachment_id, snapshot_uri)
            }

            fn release<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
            ) -> BoxFuture<'a, kelson_core::Result<()>> {
                let should_gate = self.arm_gate.swap(false, Ordering::SeqCst);
                let entered = Arc::clone(&self.release_entered);
                let proceed = Arc::clone(&self.release_proceed);
                Box::pin(async move {
                    if should_gate {
                        entered.notify_one();
                        proceed.notified().await;
                    }
                    self.inner.release(attachment_id).await
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mut app_val = AppState::open_with_config(crate::state::AppConfig {
            data_dir: dir.path().to_path_buf(),
            warm_lease_ms: Some(60_000),
            ..Default::default()
        })
        .unwrap();
        let arm_gate = Arc::new(AtomicBool::new(false));
        let release_entered = Arc::new(Notify::new());
        let release_proceed = Arc::new(Notify::new());
        let gated_compute: Arc<dyn ComputeBackend> = Arc::new(GatedReleaseCompute {
            inner: Arc::clone(&app_val.compute),
            arm_gate: Arc::clone(&arm_gate),
            release_entered: Arc::clone(&release_entered),
            release_proceed: Arc::clone(&release_proceed),
        });
        app_val.compute = Arc::clone(&gated_compute);
        app_val.leases = Arc::new(WarmLeaseManager::new(
            gated_compute,
            Duration::from_secs(60),
            16,
            None,
        ));
        let app = Arc::new(app_val);
        let receipts = Arc::new(ReceiptStore::open(dir.path()).unwrap());
        let compat_state = E2bCompatState::new(Arc::clone(&app), Arc::clone(&receipts));
        let router = build_e2b_router_with_state(compat_state.clone(), Duration::from_secs(60));
        let base = spawn_test_server(router).await;
        let client = reqwest::Client::new();

        // Case 1: Deleting a sandbox while `pause_sandbox` is suspended across `.await` must NOT
        // resurrect the deleted sandbox; `pause_sandbox` must return 404.
        let s1: serde_json::Value = client
            .post(format!("{base}/sandboxes"))
            .json(&serde_json::json!({ "timeout": 300 }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let s1_id = s1["sandboxID"].as_str().unwrap().to_string();
        let s1_tok = s1["envdAccessToken"].as_str().unwrap().to_string();

        // Populate warm lease for s1 so `pause_sandbox` calls `compute.release()`.
        let run1 = client
            .post(format!("{base}/envd/{s1_id}/commands/run"))
            .header("x-access-token", &s1_tok)
            .json(&serde_json::json!({ "cmd": "echo warm" }))
            .send()
            .await
            .unwrap();
        assert_eq!(run1.status(), reqwest::StatusCode::OK);

        arm_gate.store(true, Ordering::SeqCst);
        let pause_client = client.clone();
        let pause_url = format!("{base}/sandboxes/{s1_id}/pause");
        let pause_task = tokio::spawn(async move { pause_client.post(pause_url).send().await });

        release_entered.notified().await;
        // Delete s1 while `pause_sandbox` is mid-flight.
        let del_resp = client
            .delete(format!("{base}/sandboxes/{s1_id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(del_resp.status(), reqwest::StatusCode::NO_CONTENT);

        release_proceed.notify_one();
        let pause_resp = pause_task.await.unwrap().unwrap();
        assert_eq!(
            pause_resp.status(),
            reqwest::StatusCode::NOT_FOUND,
            "pause_sandbox must return 404 when sandbox was deleted mid-flight"
        );
        assert!(
            !compat_state.sandboxes.lock().unwrap().contains_key(&s1_id),
            "deleted sandbox must never be resurrected"
        );
        assert_eq!(
            client
                .get(format!("{base}/sandboxes/{s1_id}"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::NOT_FOUND
        );

        // Case 2: Concurrent `PUT /network` and `POST /timeout` while `pause_sandbox` is mid-flight
        // must NOT be clobbered when `pause_sandbox` finishes, and subsequent `resume_sandbox` must
        // preserve both the tightened egress policy and updated timeout.
        let s2: serde_json::Value = client
            .post(format!("{base}/sandboxes"))
            .json(&serde_json::json!({ "timeout": 300 }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let s2_id = s2["sandboxID"].as_str().unwrap().to_string();
        let s2_tok = s2["envdAccessToken"].as_str().unwrap().to_string();

        let run2 = client
            .post(format!("{base}/envd/{s2_id}/commands/run"))
            .header("x-access-token", &s2_tok)
            .json(&serde_json::json!({ "cmd": "echo warm2" }))
            .send()
            .await
            .unwrap();
        assert_eq!(run2.status(), reqwest::StatusCode::OK);

        arm_gate.store(true, Ordering::SeqCst);
        let pause2_client = client.clone();
        let pause2_url = format!("{base}/sandboxes/{s2_id}/pause");
        let pause2_task = tokio::spawn(async move { pause2_client.post(pause2_url).send().await });

        release_entered.notified().await;
        // Tighten egress policy and update timeout while `pause_sandbox` is awaiting eviction.
        let net_resp = client
            .put(format!("{base}/sandboxes/{s2_id}/network"))
            .json(&serde_json::json!({ "allowOut": ["pypi.org"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(net_resp.status(), reqwest::StatusCode::OK);

        let to_resp = client
            .post(format!("{base}/sandboxes/{s2_id}/timeout"))
            .json(&serde_json::json!({ "timeout": 900 }))
            .send()
            .await
            .unwrap();
        assert_eq!(to_resp.status(), reqwest::StatusCode::OK);

        release_proceed.notify_one();
        let pause2_resp = pause2_task.await.unwrap().unwrap();
        assert_eq!(pause2_resp.status(), reqwest::StatusCode::OK);
        let pause2_json: serde_json::Value = pause2_resp.json().await.unwrap();
        assert_eq!(pause2_json["state"], "paused");

        {
            let guard = compat_state.sandboxes.lock().unwrap();
            let rec = guard.get(&s2_id).expect("s2 must remain present");
            assert_eq!(rec.state, SandboxLifecycleState::Paused);
            assert_eq!(rec.spec.network, NetworkMode::EgressAllowlist);
            assert_eq!(rec.spec.allowed_hosts, vec!["pypi.org".to_string()]);
            assert_eq!(rec.timeout_secs, 900);
        }

        // Resuming without an explicit timeout must preserve the tightened policy & timeout_secs.
        let resume_resp = client
            .post(format!("{base}/sandboxes/{s2_id}/resume"))
            .send()
            .await
            .unwrap();
        assert_eq!(resume_resp.status(), reqwest::StatusCode::OK);
        {
            let guard = compat_state.sandboxes.lock().unwrap();
            let rec = guard.get(&s2_id).expect("s2 must remain present");
            assert_eq!(rec.state, SandboxLifecycleState::Running);
            assert_eq!(rec.spec.network, NetworkMode::EgressAllowlist);
            assert_eq!(rec.spec.allowed_hosts, vec!["pypi.org".to_string()]);
            assert_eq!(rec.timeout_secs, 900);
        }
    }

    #[tokio::test]
    async fn e2b_x_api_key_routes_through_custom_auth_provider_without_bypass() {
        use crate::extensions::{AppExtensions, AuthProvider};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CustomAuth {
            calls: Arc<AtomicUsize>,
        }

        impl AuthProvider for CustomAuth {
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
                self.calls.fetch_add(1, Ordering::SeqCst);
                let tok = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("Bearer "))
                    .unwrap_or("");
                match tok {
                    "scoped-bootstrap" => AuthDecision::Allowed(AuthPrincipal::new(
                        "tenant-a::reader",
                        AuthRole::Reader,
                        Some(vec!["only-this-ws".to_string()]),
                    )),
                    "tenant-writer" => AuthDecision::Allowed(AuthPrincipal::new(
                        "tenant-a::writer",
                        AuthRole::Writer,
                        None,
                    )),
                    // Explicitly rejects `bootstrap-secret` even though cfg.api_key matches it.
                    _ => AuthDecision::Unauthorized {
                        message: "rejected by custom auth provider".to_string(),
                        www_authenticate: None,
                    },
                }
            }
        }

        // Case 1: Custom AuthProvider rejects cfg.api_key ("bootstrap-secret") -> X-API-KEY MUST NOT bypass.
        let dir1 = tempfile::tempdir().unwrap();
        let auth_calls = Arc::new(AtomicUsize::new(0));
        let app1 = Arc::new(
            AppState::open_with_extensions(
                crate::state::AppConfig {
                    data_dir: dir1.path().to_path_buf(),
                    api_key: Some("bootstrap-secret".to_string()),
                    ..Default::default()
                },
                AppExtensions {
                    auth_provider: Some(Arc::new(CustomAuth {
                        calls: Arc::clone(&auth_calls),
                    })),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        assert!(
            app1.api_key.is_none(),
            "AppState.api_key must be cleared when a custom AuthProvider is installed"
        );
        assert!(app1.auth_enabled());

        let receipts1 = Arc::new(ReceiptStore::open(dir1.path()).unwrap());
        let router1 = e2b_compat_router_with_receipts(Arc::clone(&app1), Arc::clone(&receipts1));
        let base1 = spawn_test_server(router1).await;
        let client = reqwest::Client::new();

        // Legitimate tenant writer key works via X-API-KEY -> create one sandbox for envd checks.
        let created: serde_json::Value = client
            .post(format!("{base1}/sandboxes"))
            .header("x-api-key", "tenant-writer")
            .json(&serde_json::json!({ "templateID": "base" }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let sbx_id = created["sandboxID"].as_str().unwrap().to_string();

        // Sending cfg.api_key via X-API-KEY MUST go through CustomAuth and fail with 401 on all E2B routes.
        let before = auth_calls.load(Ordering::SeqCst);
        let r_create = client
            .post(format!("{base1}/sandboxes"))
            .header("x-api-key", "bootstrap-secret")
            .json(&serde_json::json!({ "templateID": "base" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_create.status(), reqwest::StatusCode::UNAUTHORIZED);

        let r_v2 = client
            .get(format!("{base1}/v2/sandboxes"))
            .header("x-api-key", "bootstrap-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(r_v2.status(), reqwest::StatusCode::UNAUTHORIZED);

        let r_snaps = client
            .get(format!("{base1}/snapshots"))
            .header("x-api-key", "bootstrap-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(r_snaps.status(), reqwest::StatusCode::UNAUTHORIZED);

        let r_envd = client
            .get(format!("{base1}/envd/{sbx_id}/files/list"))
            .header("x-api-key", "bootstrap-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(r_envd.status(), reqwest::StatusCode::UNAUTHORIZED);

        let r_hdr_files = client
            .get(format!("{base1}/files/list"))
            .header("x-sandbox-id", &sbx_id)
            .header("x-api-key", "bootstrap-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(r_hdr_files.status(), reqwest::StatusCode::UNAUTHORIZED);
        assert!(
            auth_calls.load(Ordering::SeqCst) >= before + 5,
            "all 5 X-API-KEY probes must invoke custom AuthProvider"
        );

        // Case 2: Custom AuthProvider scopes cfg.api_key ("scoped-bootstrap") to Reader -> NEVER escalates to Admin.
        let dir2 = tempfile::tempdir().unwrap();
        let app2 = Arc::new(
            AppState::open_with_extensions(
                crate::state::AppConfig {
                    data_dir: dir2.path().to_path_buf(),
                    api_key: Some("scoped-bootstrap".to_string()),
                    ..Default::default()
                },
                AppExtensions {
                    auth_provider: Some(Arc::new(CustomAuth {
                        calls: Arc::new(AtomicUsize::new(0)),
                    })),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        assert!(app2.api_key.is_none());
        let receipts2 = Arc::new(ReceiptStore::open(dir2.path()).unwrap());
        let router2 = e2b_compat_router_with_receipts(Arc::clone(&app2), Arc::clone(&receipts2));
        let base2 = spawn_test_server(router2).await;

        let scoped_create = client
            .post(format!("{base2}/sandboxes"))
            .header("x-api-key", "scoped-bootstrap")
            .json(&serde_json::json!({ "templateID": "base" }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            scoped_create.status(),
            reqwest::StatusCode::FORBIDDEN,
            "X-API-KEY matching cfg.api_key must honor CustomAuth's Reader scope and never escalate to wildcard Admin"
        );

        // Case 3: Standard OSS SingleKeyAuthProvider continues to accept X-API-KEY cleanly.
        let dir3 = tempfile::tempdir().unwrap();
        let app3 = Arc::new(
            AppState::open_with_config(crate::state::AppConfig {
                data_dir: dir3.path().to_path_buf(),
                api_key: Some("oss-secret".to_string()),
                ..Default::default()
            })
            .unwrap(),
        );
        assert_eq!(app3.api_key.as_deref(), Some("oss-secret"));
        assert!(app3.auth_enabled());
        let receipts3 = Arc::new(ReceiptStore::open(dir3.path()).unwrap());
        let router3 = e2b_compat_router_with_receipts(Arc::clone(&app3), Arc::clone(&receipts3));
        let base3 = spawn_test_server(router3).await;

        let oss_ok = client
            .post(format!("{base3}/sandboxes"))
            .header("x-api-key", "oss-secret")
            .json(&serde_json::json!({ "templateID": "base" }))
            .send()
            .await
            .unwrap();
        assert_eq!(oss_ok.status(), reqwest::StatusCode::CREATED);
        let oss_sbx: serde_json::Value = oss_ok.json().await.unwrap();
        let oss_id = oss_sbx["sandboxID"].as_str().unwrap();

        let oss_envd = client
            .get(format!("{base3}/envd/{oss_id}/files/list"))
            .header("x-api-key", "oss-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(oss_envd.status(), reqwest::StatusCode::OK);

        let oss_bad = client
            .get(format!("{base3}/sandboxes"))
            .header("x-api-key", "wrong-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(oss_bad.status(), reqwest::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn e2b_deleting_parent_before_forked_child_cleans_workspace_and_preserves_snapshots() {
        use crate::extensions::{AppExtensions, QuotaEnforcer};

        struct DeleteRecordingQuota {
            deleted_workspaces: Mutex<Vec<String>>,
        }

        impl QuotaEnforcer for DeleteRecordingQuota {
            fn check_rate_limit(&self, _s: &str, _ip: &str) -> std::result::Result<(), u64> {
                Ok(())
            }
            fn check_workspace_create(&self, _c: usize) -> std::result::Result<(), String> {
                Ok(())
            }
            fn check_workspace_bytes(&self, _w: &str, _b: u64) -> std::result::Result<(), String> {
                Ok(())
            }
            fn check_concurrent_vms(&self, _c: usize) -> std::result::Result<(), String> {
                Ok(())
            }
            fn on_workspace_deleted(&self, ws_id: &str) {
                self.deleted_workspaces
                    .lock()
                    .unwrap()
                    .push(ws_id.to_string());
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let quota = Arc::new(DeleteRecordingQuota {
            deleted_workspaces: Mutex::new(Vec::new()),
        });
        let app = Arc::new(
            AppState::open_with_extensions(
                crate::state::AppConfig {
                    data_dir: dir.path().to_path_buf(),
                    ..Default::default()
                },
                AppExtensions {
                    quota_enforcer: Some(quota.clone()),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let mut watch_rx = app.watch_tx.subscribe();
        let receipts = Arc::new(ReceiptStore::open(dir.path()).unwrap());
        let router = e2b_compat_router_with_receipts(Arc::clone(&app), Arc::clone(&receipts));
        let base = spawn_test_server(router).await;
        let client = reqwest::Client::new();

        // Part A: Create parent s1, fork child s2, delete s1 first, then delete s2.
        let s1: serde_json::Value = client
            .post(format!("{base}/sandboxes"))
            .json(&serde_json::json!({ "templateID": "base" }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let s1_id = s1["sandboxID"].as_str().unwrap().to_string();
        let ws_id = s1["kelsonWorkspaceId"].as_str().unwrap().to_string();

        let s2: serde_json::Value = client
            .post(format!("{base}/sandboxes/{s1_id}/fork"))
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let s2_id = s2["sandboxID"].as_str().unwrap().to_string();
        let s2_branch = s2["kelsonBranch"].as_str().unwrap().to_string();
        assert_eq!(s2["kelsonWorkspaceId"].as_str(), Some(ws_id.as_str()));

        // Delete parent s1 first: workspace must stay alive while forked child s2 is active.
        let del1 = client
            .delete(format!("{base}/sandboxes/{s1_id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(del1.status(), reqwest::StatusCode::NO_CONTENT);
        assert!(
            app.ws_store
                .list_workspaces()
                .unwrap()
                .iter()
                .any(|w| w.as_str() == ws_id),
            "workspace must remain alive while forked child s2 is still active"
        );
        assert!(quota.deleted_workspaces.lock().unwrap().is_empty());

        // Delete forked child s2: orphaned e2b-* workspace must now be deleted and notifications fired.
        let del2 = client
            .delete(format!("{base}/sandboxes/{s2_id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(del2.status(), reqwest::StatusCode::NO_CONTENT);
        assert!(
            !app.ws_store
                .list_workspaces()
                .unwrap()
                .iter()
                .any(|w| w.as_str() == ws_id),
            "deleting last forked child must delete orphaned workspace '{ws_id}' from ws_store"
        );
        assert_eq!(
            quota.deleted_workspaces.lock().unwrap().as_slice(),
            std::slice::from_ref(&ws_id),
            "notify_workspace_deleted must fire when last forked child removes orphaned workspace"
        );

        let mut deleted_branches = Vec::new();
        while let Ok(ev) = watch_rx.try_recv() {
            if ev.workspace_id == ws_id && ev.deleted {
                deleted_branches.push(ev.branch);
            }
        }
        assert!(
            deleted_branches.iter().any(|b| b == "main"),
            "notify_branch_deleted must fire for 'main', got: {deleted_branches:?}"
        );
        assert!(
            deleted_branches.iter().any(|b| b == &s2_branch),
            "notify_branch_deleted must fire for '{s2_branch}', got: {deleted_branches:?}"
        );

        // Part B: Snapshot referencing an e2b-* workspace must preserve it across sandbox deletion
        // so creating a new sandbox from `snapshotID` still succeeds.
        let s3: serde_json::Value = client
            .post(format!("{base}/sandboxes"))
            .json(&serde_json::json!({ "templateID": "base" }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let s3_id = s3["sandboxID"].as_str().unwrap().to_string();
        let snap_ws_id = s3["kelsonWorkspaceId"].as_str().unwrap().to_string();

        let write_resp = client
            .post(format!("{base}/envd/{s3_id}/files?path=snap.txt"))
            .body("persisted-snapshot-data")
            .send()
            .await
            .unwrap();
        assert_eq!(write_resp.status(), reqwest::StatusCode::OK);

        let snap: serde_json::Value = client
            .post(format!("{base}/sandboxes/{s3_id}/snapshots"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let snap_id = snap["snapshotID"].as_str().unwrap().to_string();

        let del3 = client
            .delete(format!("{base}/sandboxes/{s3_id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(del3.status(), reqwest::StatusCode::NO_CONTENT);
        assert!(
            app.ws_store
                .list_workspaces()
                .unwrap()
                .iter()
                .any(|w| w.as_str() == snap_ws_id),
            "workspace referenced by snapshot must be preserved when sandbox is deleted"
        );
        assert!(
            !quota
                .deleted_workspaces
                .lock()
                .unwrap()
                .iter()
                .any(|w| w == &snap_ws_id),
            "notify_workspace_deleted must not fire while a snapshot owns the workspace"
        );

        let s4: serde_json::Value = client
            .post(format!("{base}/sandboxes"))
            .json(&serde_json::json!({ "snapshotID": snap_id }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let s4_id = s4["sandboxID"].as_str().unwrap().to_string();
        let read_snap = client
            .get(format!("{base}/envd/{s4_id}/files?path=snap.txt"))
            .send()
            .await
            .unwrap();
        assert_eq!(read_snap.status(), reqwest::StatusCode::OK);
        assert_eq!(read_snap.text().await.unwrap(), "persisted-snapshot-data");

        let del4 = client
            .delete(format!("{base}/sandboxes/{s4_id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(del4.status(), reqwest::StatusCode::NO_CONTENT);
        assert!(
            app.ws_store
                .list_workspaces()
                .unwrap()
                .iter()
                .any(|w| w.as_str() == snap_ws_id),
            "workspace must remain preserved for future restores while snapshot exists"
        );
    }

    #[tokio::test]
    async fn e2b_sandbox_cleanup_removes_scratch_ptys_processes_and_sibling_branch_resources() {
        use crate::process::StartProcessParams;

        fn scratch_branch_dir(
            data_dir: &std::path::Path,
            ws: &WorkspaceId,
            br: &BranchName,
        ) -> std::path::PathBuf {
            let ws_key = VersionId::from_bytes(format!("ws:{}", ws.as_str()).as_bytes());
            let br_key =
                VersionId::from_bytes(format!("{}:{}", ws.as_str(), br.as_str()).as_bytes());
            data_dir
                .join("scratch")
                .join(format!("ws-{}", &ws_key.0[..32]))
                .join(&br_key.0[..32])
        }

        let dir = tempfile::tempdir().unwrap();
        let app = Arc::new(
            AppState::open_with_config(crate::state::AppConfig {
                data_dir: dir.path().to_path_buf(),
                warm_lease_ms: Some(60_000),
                ..Default::default()
            })
            .unwrap(),
        );
        let receipts = Arc::new(ReceiptStore::open(dir.path()).unwrap());
        let e2b_state = E2bCompatState::new(Arc::clone(&app), Arc::clone(&receipts));

        // 1. Branch-only deletion via DELETE /sandboxes/{fork} while main sandbox stays alive:
        //    must clean up fork's scratch dir, PTY, process, lease, and manual guard while leaving
        //    sibling `main` resources untouched.
        let router = Router::new()
            .route("/sandboxes", post(create_sandbox))
            .route("/sandboxes/{id}", axum::routing::delete(delete_sandbox))
            .route("/sandboxes/{id}/fork", post(fork_sandbox))
            .layer(middleware::from_fn_with_state(
                e2b_state.clone(),
                e2b_request_context_middleware,
            ))
            .with_state(e2b_state.clone());
        let base = spawn_test_server(router).await;
        let client = reqwest::Client::new();

        let s_main: serde_json::Value = client
            .post(format!("{base}/sandboxes"))
            .json(&serde_json::json!({ "templateID": "base" }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let s_main_id = s_main["sandboxID"].as_str().unwrap().to_string();
        let ws = WorkspaceId::new(s_main["kelsonWorkspaceId"].as_str().unwrap());
        let main_br = BranchName::main_branch();

        let s_fork: serde_json::Value = client
            .post(format!("{base}/sandboxes/{s_main_id}/fork"))
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let s_fork_id = s_fork["sandboxID"].as_str().unwrap().to_string();
        let fork_br = BranchName::new(s_fork["kelsonBranch"].as_str().unwrap());

        let main_scratch = scratch_branch_dir(dir.path(), &ws, &main_br);
        let fork_scratch = scratch_branch_dir(dir.path(), &ws, &fork_br);
        std::fs::create_dir_all(&main_scratch).unwrap();
        std::fs::create_dir_all(&fork_scratch).unwrap();
        std::fs::write(main_scratch.join("keep.bin"), b"main-scratch").unwrap();
        std::fs::write(fork_scratch.join("drop.bin"), b"fork-scratch").unwrap();

        let (_main_pty_guard, main_pty_cancel) = app.register_pty(&ws, &main_br);
        let (_fork_pty_guard, fork_pty_cancel) = app.register_pty(&ws, &fork_br);

        let g_proc_main = app.leases.prepare_for_cold_attach_for(&ws, &main_br).await;
        let att_proc_main = app
            .compute
            .attach(&ws, &main_br, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let proc_main = app
            .processes
            .start(
                &app.compute,
                StartProcessParams {
                    workspace_id: ws.clone(),
                    branch: main_br.clone(),
                    attachment_id: att_proc_main.attachment_id,
                    in_use: g_proc_main,
                    command: ExecCommand::Shell("sleep 30".to_string()),
                    cwd: None,
                    env: BTreeMap::new(),
                    inherit_env: false,
                    expose_ports: Vec::new(),
                    owner: Some("e2b-test".to_string()),
                    term_grace: Some(Duration::from_millis(200)),
                },
            )
            .await
            .unwrap();

        let g_proc_fork = app.leases.prepare_for_cold_attach_for(&ws, &fork_br).await;
        let att_proc_fork = app
            .compute
            .attach(&ws, &fork_br, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let proc_fork = app
            .processes
            .start(
                &app.compute,
                StartProcessParams {
                    workspace_id: ws.clone(),
                    branch: fork_br.clone(),
                    attachment_id: att_proc_fork.attachment_id,
                    in_use: g_proc_fork,
                    command: ExecCommand::Shell("sleep 30".to_string()),
                    cwd: None,
                    env: BTreeMap::new(),
                    inherit_env: false,
                    expose_ports: Vec::new(),
                    owner: Some("e2b-test".to_string()),
                    term_grace: Some(Duration::from_millis(200)),
                },
            )
            .await
            .unwrap();

        let main_head = app.ws_store.head(&ws, &main_br).unwrap();
        let fork_head = app.ws_store.head(&ws, &fork_br).unwrap();
        let g_lease_main = app.leases.prepare_for_cold_attach_for(&ws, &main_br).await;
        let att_lease_main = app
            .compute
            .attach(&ws, &main_br, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        app.leases
            .checkin(
                ws.clone(),
                main_br.clone(),
                att_lease_main.attachment_id,
                main_head.clone(),
                1,
                Duration::from_secs(60),
                g_lease_main,
            )
            .await;

        let g_lease_fork = app.leases.prepare_for_cold_attach_for(&ws, &fork_br).await;
        let att_lease_fork = app
            .compute
            .attach(&ws, &fork_br, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        app.leases
            .checkin(
                ws.clone(),
                fork_br.clone(),
                att_lease_fork.attachment_id,
                fork_head,
                1,
                Duration::from_secs(60),
                g_lease_fork,
            )
            .await;

        let del_fork = client
            .delete(format!("{base}/sandboxes/{s_fork_id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(del_fork.status(), reqwest::StatusCode::NO_CONTENT);
        assert!(fork_pty_cancel.is_cancelled(), "fork PTY must be cancelled");
        assert!(
            !main_pty_cancel.is_cancelled(),
            "sibling main PTY must stay alive when only fork is deleted"
        );
        assert!(
            app.processes.get(&proc_fork.proc_id).is_none(),
            "fork process must be stopped"
        );
        assert!(
            app.processes.get(&proc_main.proc_id).is_some(),
            "sibling main process must stay alive"
        );
        assert!(!fork_scratch.exists(), "fork scratch dir must be deleted");
        assert!(
            main_scratch.exists(),
            "sibling main scratch dir must be preserved on branch-only delete"
        );
        assert_eq!(
            app.leases
                .list()
                .await
                .into_iter()
                .filter(|l| l.workspace_id == ws.as_str())
                .count(),
            1,
            "only sibling main lease should remain"
        );

        // 2. Whole-workspace teardown via expiry reaping of a forked child after parent `main`
        //    sandbox is already gone: must tear down sibling `main` PTY, process, warm lease,
        //    manual attachment guard, AND remove `<data_dir>/scratch/ws-<hash>/`.
        let s_fork2: serde_json::Value = client
            .post(format!("{base}/sandboxes/{s_main_id}/fork"))
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let s_fork2_id = s_fork2["sandboxID"].as_str().unwrap().to_string();
        let fork2_br = BranchName::new(s_fork2["kelsonBranch"].as_str().unwrap());
        let fork2_scratch = scratch_branch_dir(dir.path(), &ws, &fork2_br);
        std::fs::create_dir_all(&fork2_scratch).unwrap();
        std::fs::write(fork2_scratch.join("tmp.bin"), b"fork2-scratch").unwrap();

        // Remove parent sandbox record while sibling `main` still holds active PTY/process/lease/manual guard.
        let del_main = client
            .delete(format!("{base}/sandboxes/{s_main_id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(del_main.status(), reqwest::StatusCode::NO_CONTENT);

        // Re-attach sibling resources on `main` (simulating leftover sibling-branch activity
        // before the last sandbox `s_fork2` expires and deletes the whole workspace).
        let (_sib_pty_guard, sib_pty_cancel) = app.register_pty(&ws, &main_br);
        let (_f2_pty_guard, f2_pty_cancel) = app.register_pty(&ws, &fork2_br);

        let g_sib_proc = app.leases.prepare_for_cold_attach_for(&ws, &main_br).await;
        let att_sib_proc = app
            .compute
            .attach(&ws, &main_br, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let sib_proc = app
            .processes
            .start(
                &app.compute,
                StartProcessParams {
                    workspace_id: ws.clone(),
                    branch: main_br.clone(),
                    attachment_id: att_sib_proc.attachment_id,
                    in_use: g_sib_proc,
                    command: ExecCommand::Shell("sleep 30".to_string()),
                    cwd: None,
                    env: BTreeMap::new(),
                    inherit_env: false,
                    expose_ports: Vec::new(),
                    owner: Some("e2b-test".to_string()),
                    term_grace: Some(Duration::from_millis(200)),
                },
            )
            .await
            .unwrap();

        let g_sib_lease = app.leases.prepare_for_cold_attach_for(&ws, &main_br).await;
        let att_sib_lease = app
            .compute
            .attach(&ws, &main_br, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        app.leases
            .checkin(
                ws.clone(),
                main_br.clone(),
                att_sib_lease.attachment_id,
                main_head,
                1,
                Duration::from_secs(60),
                g_sib_lease,
            )
            .await;

        let g_sib_manual = app.leases.prepare_for_cold_attach_for(&ws, &main_br).await;
        let att_sib_manual = app
            .compute
            .attach(&ws, &main_br, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        app.register_manual_guard(
            att_sib_manual.attachment_id,
            ws.clone(),
            main_br.clone(),
            Some("e2b-test".to_string()),
            g_sib_manual,
        );
        assert_eq!(app.manual_guards.lock().unwrap().len(), 1);

        // Expire `s_fork2` and reap it — this is the last sandbox in `ws`, so `delete_whole_ws == true`.
        {
            let mut guard = e2b_state.sandboxes.lock().unwrap();
            let rec = guard.get_mut(&s_fork2_id).unwrap();
            rec.end_at = Utc::now() - ChronoDuration::seconds(10);
        }
        assert_eq!(e2b_state.reap_expired_sandboxes_async().await, 1);

        assert!(
            sib_pty_cancel.is_cancelled() && f2_pty_cancel.is_cancelled(),
            "whole-workspace cleanup must cancel PTYs on both active and sibling branches"
        );
        assert!(
            app.processes.get(&sib_proc.proc_id).is_none()
                && app.processes.list(Some(ws.as_str())).is_empty(),
            "whole-workspace cleanup must stop processes across all branches"
        );
        assert!(
            app.leases
                .list()
                .await
                .into_iter()
                .all(|l| l.workspace_id != ws.as_str()),
            "whole-workspace cleanup must evict sibling-branch warm leases"
        );
        assert_eq!(
            app.manual_guards.lock().unwrap().len(),
            0,
            "whole-workspace cleanup must release sibling-branch manual guards"
        );
        let ws_key = VersionId::from_bytes(format!("ws:{}", ws.as_str()).as_bytes());
        let ws_scratch_bucket = dir
            .path()
            .join("scratch")
            .join(format!("ws-{}", &ws_key.0[..32]));
        assert!(
            !ws_scratch_bucket.exists() && !main_scratch.exists() && !fork2_scratch.exists(),
            "whole-workspace cleanup must remove <data_dir>/scratch/ws-<hash>/"
        );
        assert!(
            app.ws_store
                .list_workspaces()
                .unwrap()
                .iter()
                .all(|w| w != &ws),
            "workspace should be deleted from ws_store"
        );
    }
}
