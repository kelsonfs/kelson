//! Async Rust HTTP + SSE client SDK for `kelson serve`.
//!
//! Provides typed wrappers over Kelson's REST API (`kelson-api-types`) covering
//! zero-VM workspace operations, atomic batches, binary blobs, archive import/export,
//! git-apply patches, O(1) forks, three-way merges, on-demand compute execution,
//! Bearer authentication, and SSE change streams with `Last-Event-ID` catch-up.

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use kelson_api_types::{
    ArchiveImportResponse, AuditRecordDto, AuditVerifyResponse, BatchOp, BranchRefDto,
    CommitSummaryDto, CommitWriteResponse, CompareBranchesResponse, ComputeAttachRequest,
    ComputeExecRequest, ComputeExecResponse, ComputeLeasesResponse, ComputeReleaseRequest,
    ComputeRunRequest, ComputeRunResponse, DeleteResponse, DiffResponse, EditFileRequest,
    ErrorResponse, ExecChunkDto, FanoutBranchesRequest, FanoutBranchesResponse, ForkRequest,
    FsBatchRequest, FsBatchResponse, FsMkdirRequest, FsRemoveRequest, FsRenameRequest,
    FsWriteResponse, GlobResponse, GrepRequest, GrepResponse, HealthResponse, MergeResponse,
    PreviewSessionRequest, PreviewSessionResponse, ProcessListResponse, ProcessLogsResponse,
    ProcessSummaryDto, PtyTicketRequest, PtyTicketResponse, ReadFileResponse, ReadOnlyMount,
    SessionSummaryDto, StagedCommitRequest, StagedReportDto, StartProcessRequest,
    StopProcessResponse, TextEditDto, UpdateWorkspacePolicyRequest, WorkspaceCreatedResponse,
    WorkspacePolicyResponse, WorkspaceRollbackRequest, WorkspaceRollbackResponse,
    WorkspaceSummaryDto, WriteFileRequest,
};
use reqwest::{Client, Method, RequestBuilder, Response, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::Duration;

/// Error returned by [`KelsonClient`] and [`WorkspaceHandle`].
#[derive(Debug, thiserror::Error)]
pub enum KelsonClientError {
    #[error("HTTP {status} ({code}): {message}")]
    Http {
        status: u16,
        code: String,
        message: String,
    },
    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

pub type Result<T> = std::result::Result<T, KelsonClientError>;

/// Validates a Kelson identifier (workspace ID, branch name, or resource ID) before building URLs.
pub fn validate_identifier(field: &str, raw: &str, allow_slash: bool) -> Result<()> {
    if raw.is_empty() {
        return Err(KelsonClientError::InvalidArgument(format!(
            "{field} cannot be empty"
        )));
    }
    if raw == "." || raw == ".." {
        return Err(KelsonClientError::InvalidArgument(format!(
            "{field} cannot be '.' or '..'"
        )));
    }
    if raw
        .chars()
        .any(|c| c == '\0' || c == '\\' || c.is_control())
    {
        return Err(KelsonClientError::InvalidArgument(format!(
            "{field} contains forbidden characters"
        )));
    }
    if raw.starts_with('/') || raw.ends_with('/') {
        return Err(KelsonClientError::InvalidArgument(format!(
            "{field} cannot start or end with '/'"
        )));
    }
    if allow_slash {
        for seg in raw.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(KelsonClientError::InvalidArgument(format!(
                    "{field} contains an invalid path segment"
                )));
            }
        }
    } else if raw.contains('/') {
        return Err(KelsonClientError::InvalidArgument(format!(
            "{field} cannot contain '/'"
        )));
    }
    Ok(())
}

/// Options for [`WorkspaceHandle::exec`] and [`WorkspaceHandle::exec_stream`].
#[derive(Debug, Clone, Default)]
pub struct ExecOptions {
    pub command: Option<String>,
    pub argv: Option<Vec<String>>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub inherit_env: bool,
    pub timeout_ms: Option<u64>,
    pub commit: bool,
    pub approved: bool,
    pub warm_lease_ms: Option<u64>,
    pub image: Option<String>,
    pub vcpu: Option<u32>,
    pub memory_mib: Option<u32>,
    pub network: Option<String>,
    pub allowed_hosts: Option<Vec<String>>,
    pub spec_hint: Option<String>,
    pub gpu_count: Option<u32>,
    pub shm_size_mib: Option<u32>,
    pub cache_mounts: Option<Vec<ReadOnlyMount>>,
}

impl ExecOptions {
    pub fn shell(command: impl Into<String>) -> Self {
        Self {
            command: Some(command.into()),
            inherit_env: false,
            commit: true,
            ..Default::default()
        }
    }

    pub fn argv(args: Vec<String>) -> Self {
        Self {
            argv: Some(args),
            inherit_env: false,
            commit: true,
            ..Default::default()
        }
    }
}

/// Decoded output returned by [`WorkspaceHandle::exec`].
#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub response: ComputeExecResponse,
    pub stdout: String,
    pub stderr: String,
}

impl ExecOutput {
    pub fn ok(&self) -> bool {
        self.response.status == "exited" && self.response.exit_code == Some(0)
    }

    pub fn exit_code(&self) -> Option<i32> {
        self.response.exit_code
    }
}

/// Options for [`WorkspaceHandle::watch`].
#[derive(Debug, Clone, Default)]
pub struct WatchOptions {
    pub last_event_id: Option<String>,
    pub since_generation: Option<u64>,
}

/// Raw Server-Sent Event frame emitted by [`SseStream`].
#[derive(Debug, Clone)]
pub struct SseEvent {
    pub event: String,
    pub id: Option<String>,
    pub data: String,
}

/// Single event emitted by `GET /workspaces/{ws_id}/fs/watch`.
#[derive(Debug, Clone)]
pub struct WatchEvent {
    pub event: String,
    pub id: Option<String>,
    pub workspace_id: Option<String>,
    pub branch: Option<String>,
    pub head: Option<String>,
    pub generation: Option<u64>,
    pub deleted: Option<bool>,
    pub raw: Value,
}

/// Finds the earliest `\n\n` or `\r\n\r\n` SSE frame delimiter in `buf`.
fn find_sse_separator(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, 2));
        }
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some((i, 4));
        }
        i += 1;
    }
    None
}

fn parse_sse_frame(frame_bytes: &[u8]) -> Option<SseEvent> {
    let text = String::from_utf8_lossy(frame_bytes);
    let mut event = "message".to_string();
    let mut id: Option<String> = None;
    let mut data_lines: Vec<String> = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() || line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("event:") {
            event = rest.trim().to_string();
        } else if let Some(rest) = line.strip_prefix("id:") {
            id = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.strip_prefix(' ').unwrap_or(rest).to_string());
        }
    }
    if data_lines.is_empty() {
        return None;
    }
    Some(SseEvent {
        event,
        id,
        data: data_lines.join("\n"),
    })
}

/// Raw-byte-buffered SSE reader that preserves multi-byte UTF-8 sequences split across chunks.
pub struct SseStream {
    resp: Response,
    buf: Vec<u8>,
}

impl SseStream {
    fn new(resp: Response) -> Self {
        Self {
            resp,
            buf: Vec::new(),
        }
    }

    pub async fn next_frame(&mut self) -> Result<Option<SseEvent>> {
        loop {
            while let Some((pos, sep_len)) = find_sse_separator(&self.buf) {
                let frame = self.buf[..pos].to_vec();
                self.buf.drain(..pos + sep_len);
                if let Some(ev) = parse_sse_frame(&frame) {
                    return Ok(Some(ev));
                }
            }
            match self.resp.chunk().await? {
                Some(bytes) => {
                    self.buf.extend_from_slice(&bytes);
                }
                None => {
                    if !self.buf.is_empty() {
                        let tail = std::mem::take(&mut self.buf);
                        return Ok(parse_sse_frame(&tail));
                    }
                    return Ok(None);
                }
            }
        }
    }
}

/// Async SSE reader yielding [`WatchEvent`] items from a running Kelson server.
pub struct WatchStream {
    inner: SseStream,
}

impl WatchStream {
    fn new(resp: Response) -> Self {
        Self {
            inner: SseStream::new(resp),
        }
    }

    /// Reads the next SSE event, or returns `Ok(None)` when the stream closes.
    pub async fn next_event(&mut self) -> Result<Option<WatchEvent>> {
        let Some(frame) = self.inner.next_frame().await? else {
            return Ok(None);
        };
        let raw: Value = serde_json::from_str(&frame.data).unwrap_or(Value::String(frame.data));
        Ok(Some(WatchEvent {
            event: frame.event,
            id: frame.id,
            workspace_id: raw
                .get("workspace_id")
                .and_then(Value::as_str)
                .map(str::to_string),
            branch: raw
                .get("branch")
                .and_then(Value::as_str)
                .map(str::to_string),
            head: raw.get("head").and_then(Value::as_str).map(str::to_string),
            generation: raw.get("generation").and_then(Value::as_u64),
            deleted: raw.get("deleted").and_then(Value::as_bool),
            raw,
        }))
    }
}

fn decode_chunks(chunks: &[ExecChunkDto]) -> (String, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    for c in chunks {
        if let Ok(decoded) = BASE64.decode(&c.data_b64) {
            if c.stream == "stderr" {
                stderr.extend_from_slice(&decoded);
            } else {
                stdout.extend_from_slice(&decoded);
            }
        }
    }
    (
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
    )
}

async fn check_status(resp: Response) -> Result<Response> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let body = resp.text().await.unwrap_or_default();
    let (code, message) = match serde_json::from_str::<ErrorResponse>(&body) {
        Ok(parsed) => (parsed.code, parsed.error),
        Err(_) => ("http_error".to_string(), body),
    };
    Err(KelsonClientError::Http {
        status: status.as_u16(),
        code,
        message,
    })
}

fn encode_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn build_url_with_query(base: &str, path: &str, query: &[(&str, String)]) -> String {
    let mut url = format!("{base}{path}");
    if !query.is_empty() {
        url.push('?');
        for (i, (k, v)) in query.iter().enumerate() {
            if i > 0 {
                url.push('&');
            }
            url.push_str(&encode_segment(k));
            url.push('=');
            url.push_str(&encode_segment(v));
        }
    }
    url
}

/// Async client for a running `kelson serve` server.
#[derive(Clone)]
pub struct KelsonClient {
    http: Client,
    base_url: String,
    api_key: Option<String>,
    timeout: Duration,
}

const DEFAULT_BASE_URL: &str = "http://127.0.0.1:8080";
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_EXEC_HTTP_TIMEOUT: Duration = Duration::from_secs(135);

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

impl Default for KelsonClient {
    fn default() -> Self {
        Self::from_env()
    }
}

impl KelsonClient {
    /// Fallible constructor targeting `base_url` (or `KELSON_URL` / `http://127.0.0.1:8080` if
    /// empty), auto-discovering `KELSON_API_KEY` from the environment (override with
    /// [`Self::with_api_key`]). Configures a 10-second TCP/TLS connect timeout.
    pub fn try_new(base_url: impl Into<String>) -> Result<Self> {
        let timeout = Duration::from_secs(30);
        let http = Client::builder()
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let raw_url = base_url.into();
        let resolved_url = if raw_url.trim().is_empty() {
            env_non_empty("KELSON_URL").unwrap_or_else(|| DEFAULT_BASE_URL.to_string())
        } else {
            raw_url
        };
        Ok(Self {
            http,
            base_url: resolved_url.trim_end_matches('/').to_string(),
            api_key: env_non_empty("KELSON_API_KEY"),
            timeout,
        })
    }

    /// Fallible constructor using `KELSON_URL` (fallback `http://127.0.0.1:8080`)
    /// and `KELSON_API_KEY` (if set and non-empty).
    pub fn try_from_env() -> Result<Self> {
        Self::try_new("")
    }

    /// Creates a client targeting `base_url` (or `KELSON_URL` / `http://127.0.0.1:8080` if empty),
    /// auto-discovering `KELSON_API_KEY` from the environment (override with [`Self::with_api_key`]).
    ///
    /// Prefer [`Self::try_new`] in fallible library code.
    pub fn new(base_url: impl Into<String>) -> Self {
        Self::try_new(base_url).expect("build reqwest client")
    }

    /// Creates a client using `KELSON_URL` (fallback `http://127.0.0.1:8080`)
    /// and `KELSON_API_KEY` (if set and non-empty).
    pub fn from_env() -> Self {
        Self::new("")
    }

    pub fn with_api_key(mut self, token: impl Into<String>) -> Self {
        let t = token.into();
        let trimmed = t.trim();
        self.api_key = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn api_key(&self) -> Option<&str> {
        self.api_key.as_deref()
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        timeout: Option<Duration>,
    ) -> RequestBuilder {
        let url = build_url_with_query(&self.base_url, path, query);
        let mut req = self.http.request(method, url);
        if let Some(t) = timeout.or(Some(self.timeout)) {
            req = req.timeout(t);
        }
        if let Some(ref key) = self.api_key {
            req = req.bearer_auth(key);
        }
        req
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<T> {
        let req = self.request(Method::GET, path, query, None);
        let resp = check_status(req.send().await?).await?;
        Ok(resp.json::<T>().await?)
    }

    async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        timeout: Option<Duration>,
    ) -> Result<T> {
        let req = self.request(Method::POST, path, &[], timeout).json(body);
        let resp = check_status(req.send().await?).await?;
        Ok(resp.json::<T>().await?)
    }

    async fn put_json<B: Serialize, T: DeserializeOwned>(&self, path: &str, body: &B) -> Result<T> {
        let req = self.request(Method::PUT, path, &[], None).json(body);
        let resp = check_status(req.send().await?).await?;
        Ok(resp.json::<T>().await?)
    }

    async fn patch_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let req = self.request(Method::PATCH, path, &[], None).json(body);
        let resp = check_status(req.send().await?).await?;
        Ok(resp.json::<T>().await?)
    }

    async fn delete_json<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<T> {
        let req = self.request(Method::DELETE, path, query, None);
        let resp = check_status(req.send().await?).await?;
        Ok(resp.json::<T>().await?)
    }

    pub async fn health(&self) -> Result<HealthResponse> {
        self.get_json("/health", &[]).await
    }

    pub async fn metrics(&self) -> Result<Value> {
        self.get_json("/metrics", &[]).await
    }

    /// Returns storage and workspace statistics (`GET /stats`).
    pub async fn stats(&self) -> Result<Value> {
        self.get_json("/stats", &[]).await
    }

    pub async fn openapi(&self) -> Result<Value> {
        self.get_json("/openapi.json", &[]).await
    }

    pub async fn list_workspaces(&self) -> Result<Vec<WorkspaceSummaryDto>> {
        let val: Value = self.get_json("/workspaces", &[]).await?;
        let arr = val
            .get("workspaces")
            .cloned()
            .unwrap_or(Value::Array(vec![]));
        Ok(serde_json::from_value(arr)?)
    }

    pub async fn create_workspace(&self, workspace_id: Option<&str>) -> Result<WorkspaceHandle> {
        if let Some(id) = workspace_id {
            validate_identifier("workspace_id", id, false)?;
        }
        let body = serde_json::json!({ "workspace_id": workspace_id });
        let created: WorkspaceCreatedResponse = self.post_json("/workspaces", &body, None).await?;
        Ok(self.workspace(created.workspace_id, created.branch))
    }

    pub async fn delete_workspace(&self, workspace_id: &str) -> Result<DeleteResponse> {
        validate_identifier("workspace_id", workspace_id, false)?;
        let path = format!("/workspaces/{}", encode_segment(workspace_id));
        self.delete_json(&path, &[]).await
    }

    pub fn workspace(
        &self,
        workspace_id: impl Into<String>,
        branch: impl Into<String>,
    ) -> WorkspaceHandle {
        WorkspaceHandle {
            client: self.clone(),
            workspace_id: workspace_id.into(),
            branch: branch.into(),
        }
    }

    pub async fn list_sessions(&self, limit: Option<usize>) -> Result<Vec<SessionSummaryDto>> {
        let mut q = Vec::new();
        if let Some(l) = limit {
            q.push(("limit", l.to_string()));
        }
        let val: Value = self.get_json("/sessions", &q).await?;
        let arr = val.get("sessions").cloned().unwrap_or(Value::Array(vec![]));
        Ok(serde_json::from_value(arr)?)
    }

    pub async fn list_audit(&self, limit: Option<usize>) -> Result<Vec<AuditRecordDto>> {
        let mut q = Vec::new();
        if let Some(l) = limit {
            q.push(("limit", l.to_string()));
        }
        let val: Value = self.get_json("/audit", &q).await?;
        let arr = val.get("records").cloned().unwrap_or(Value::Array(vec![]));
        Ok(serde_json::from_value(arr)?)
    }

    /// Verifies the server's append-only BLAKE3 audit hash chain (`GET /audit/verify`).
    pub async fn audit_verify(&self) -> Result<AuditVerifyResponse> {
        self.get_json("/audit/verify", &[]).await
    }

    /// Lists active warm compute leases and manual attachments (`GET /compute/leases`).
    pub async fn list_leases(&self) -> Result<ComputeLeasesResponse> {
        self.get_json("/compute/leases", &[]).await
    }

    /// Evicts warm compute leases for a workspace and optional branch (`DELETE /compute/leases/{ws_id}`).
    pub async fn evict_lease(&self, workspace_id: &str, branch: Option<&str>) -> Result<usize> {
        validate_identifier("workspace_id", workspace_id, false)?;
        let mut q = Vec::new();
        if let Some(br) = branch {
            validate_identifier("branch", br, true)?;
            q.push(("branch", br.to_string()));
        }
        let path = format!("/compute/leases/{}", encode_segment(workspace_id));
        let val: Value = self.delete_json(&path, &q).await?;
        Ok(val.get("evicted").and_then(Value::as_u64).unwrap_or(0) as usize)
    }

    pub async fn list_processes(
        &self,
        workspace_id: Option<&str>,
    ) -> Result<Vec<ProcessSummaryDto>> {
        let mut q = Vec::new();
        if let Some(ws_id) = workspace_id {
            validate_identifier("workspace_id", ws_id, false)?;
            q.push(("workspace_id", ws_id.to_string()));
        }
        let resp: ProcessListResponse = self.get_json("/compute/processes", &q).await?;
        Ok(resp.processes)
    }

    pub async fn process_logs(&self, proc_id: &str) -> Result<ProcessLogsResponse> {
        validate_identifier("proc_id", proc_id, false)?;
        let path = format!("/compute/processes/{}/logs", encode_segment(proc_id));
        self.get_json(&path, &[]).await
    }

    pub async fn follow_process_logs(&self, proc_id: &str) -> Result<SseStream> {
        validate_identifier("proc_id", proc_id, false)?;
        let path = format!("/compute/processes/{}/logs", encode_segment(proc_id));
        let url = build_url_with_query(&self.base_url, &path, &[("follow", "true".to_string())]);
        let mut req = self
            .http
            .get(url)
            .header(reqwest::header::ACCEPT, "text/event-stream");
        if let Some(ref key) = self.api_key {
            req = req.bearer_auth(key);
        }
        let resp = check_status(req.send().await?).await?;
        Ok(SseStream::new(resp))
    }

    pub async fn stop_process(&self, proc_id: &str, commit: bool) -> Result<StopProcessResponse> {
        validate_identifier("proc_id", proc_id, false)?;
        let path = format!("/compute/processes/{}", encode_segment(proc_id));
        self.delete_json(&path, &[("commit", commit.to_string())])
            .await
    }

    pub async fn create_preview_session(
        &self,
        proc_id: &str,
        port: u16,
    ) -> Result<PreviewSessionResponse> {
        validate_identifier("proc_id", proc_id, false)?;
        let path = format!(
            "/compute/processes/{}/preview-session",
            encode_segment(proc_id)
        );
        self.post_json(&path, &PreviewSessionRequest { port }, None)
            .await
    }

    /// Issues a single-use WebSocket ticket for `/compute/pty` optionally scoped
    /// to `(workspace_id, branch)` for least-privilege access and multi-node routing.
    pub async fn create_pty_ticket_for(
        &self,
        workspace_id: Option<&str>,
        branch: Option<&str>,
    ) -> Result<PtyTicketResponse> {
        let ws = workspace_id.map(str::trim).filter(|s| !s.is_empty());
        if let Some(id) = ws {
            validate_identifier("workspace_id", id, false)?;
        }
        let br = branch.map(str::trim).filter(|s| !s.is_empty());
        if let Some(name) = br {
            validate_identifier("branch", name, true)?;
        }
        let req = PtyTicketRequest {
            workspace_id: ws.map(str::to_string),
            branch: br.map(str::to_string),
        };
        self.post_json("/compute/pty/ticket", &req, None).await
    }

    pub async fn create_pty_ticket(&self) -> Result<PtyTicketResponse> {
        self.create_pty_ticket_for(None, None).await
    }

    /// Atomically rolls back a branch head to `target_commit` (`POST /workspaces/{ws_id}/rollback`).
    /// When `expected_head` is supplied, the server enforces CAS safety against concurrent writes.
    pub async fn rollback_branch(
        &self,
        ws_id: &str,
        branch: Option<&str>,
        target_commit: &str,
        expected_head: Option<&str>,
    ) -> Result<WorkspaceRollbackResponse> {
        validate_identifier("workspace_id", ws_id, false)?;
        if let Some(br) = branch {
            validate_identifier("branch", br, true)?;
        }
        if target_commit.trim().is_empty() {
            return Err(KelsonClientError::InvalidArgument(
                "target_commit cannot be empty".to_string(),
            ));
        }
        let req = WorkspaceRollbackRequest {
            branch: branch.map(str::to_string),
            target_commit: target_commit.to_string(),
            expected_head: expected_head.map(str::to_string),
        };
        let path = format!("/workspaces/{}/rollback", encode_segment(ws_id));
        self.post_json(&path, &req, None).await
    }

    /// Attaches on-demand compute for a workspace/branch (`POST /compute/attach`).
    pub async fn attach(&self, req: ComputeAttachRequest) -> Result<Value> {
        validate_identifier("workspace_id", &req.workspace_id, false)?;
        if let Some(ref br) = req.branch {
            validate_identifier("branch", br, true)?;
        }
        let timeout = Some(DEFAULT_EXEC_HTTP_TIMEOUT.max(self.timeout));
        self.post_json("/compute/attach", &req, timeout).await
    }

    /// Releases a manual compute attachment (`POST /compute/release`).
    pub async fn release(&self, attachment_id: &str) -> Result<Value> {
        validate_identifier("attachment_id", attachment_id, false)?;
        let req = ComputeReleaseRequest {
            attachment_id: attachment_id.to_string(),
        };
        self.post_json("/compute/release", &req, None).await
    }

    /// Inspects staged changes and unified diff for a compute attachment (`GET /compute/staged/{att_id}`).
    pub async fn staged_diff(&self, attachment_id: &str) -> Result<StagedReportDto> {
        validate_identifier("attachment_id", attachment_id, false)?;
        let path = format!("/compute/staged/{}", encode_segment(attachment_id));
        self.get_json(&path, &[]).await
    }

    /// Commits staged changes for a compute attachment (`POST /compute/staged/{att_id}/commit`).
    pub async fn staged_commit(&self, attachment_id: &str, message: Option<&str>) -> Result<Value> {
        validate_identifier("attachment_id", attachment_id, false)?;
        let path = format!("/compute/staged/{}/commit", encode_segment(attachment_id));
        let req = StagedCommitRequest {
            message: message.map(str::to_string),
        };
        self.post_json(&path, &req, None).await
    }

    /// Discards staged changes for a compute attachment (`POST /compute/staged/{att_id}/discard`).
    pub async fn staged_discard(&self, attachment_id: &str) -> Result<Value> {
        validate_identifier("attachment_id", attachment_id, false)?;
        let path = format!("/compute/staged/{}/discard", encode_segment(attachment_id));
        self.post_json(&path, &serde_json::json!({}), None).await
    }
}

/// Handle bound to a single `(workspace_id, branch)` versioned workspace.
#[derive(Clone)]
pub struct WorkspaceHandle {
    client: KelsonClient,
    workspace_id: String,
    branch: String,
}

impl WorkspaceHandle {
    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    pub fn branch(&self) -> &str {
        &self.branch
    }

    fn ws_path(&self, suffix: &str) -> String {
        format!("/workspaces/{}{suffix}", encode_segment(&self.workspace_id))
    }

    fn validate_self(&self) -> Result<()> {
        validate_identifier("workspace_id", &self.workspace_id, false)?;
        validate_identifier("branch", &self.branch, true)?;
        Ok(())
    }

    pub async fn head(&self) -> Result<BranchRefDto> {
        self.validate_self()?;
        self.client
            .get_json(&self.ws_path("/head"), &[("branch", self.branch.clone())])
            .await
    }

    pub async fn branches(&self) -> Result<Vec<BranchRefDto>> {
        self.validate_self()?;
        let val: Value = self
            .client
            .get_json(&self.ws_path("/branches"), &[])
            .await?;
        let arr = val.get("branches").cloned().unwrap_or(Value::Array(vec![]));
        Ok(serde_json::from_value(arr)?)
    }

    pub async fn delete_branch(&self, branch: &str) -> Result<DeleteResponse> {
        self.validate_self()?;
        validate_identifier("branch", branch, true)?;
        let encoded_branch = branch
            .split('/')
            .map(encode_segment)
            .collect::<Vec<_>>()
            .join("/");
        self.client
            .delete_json(&self.ws_path(&format!("/branches/{encoded_branch}")), &[])
            .await
    }

    pub async fn log(&self, limit: Option<usize>) -> Result<Vec<CommitSummaryDto>> {
        self.validate_self()?;
        let mut q = vec![("branch", self.branch.clone())];
        if let Some(l) = limit {
            q.push(("limit", l.to_string()));
        }
        let val: Value = self.client.get_json(&self.ws_path("/log"), &q).await?;
        let arr = val.get("commits").cloned().unwrap_or(Value::Array(vec![]));
        Ok(serde_json::from_value(arr)?)
    }

    pub async fn list(&self, dir: &str, recursive: bool) -> Result<Vec<String>> {
        self.validate_self()?;
        self.client
            .get_json(
                &self.ws_path("/list"),
                &[
                    ("dir", dir.to_string()),
                    ("branch", self.branch.clone()),
                    ("recursive", recursive.to_string()),
                ],
            )
            .await
    }

    pub async fn glob(&self, pattern: &str) -> Result<GlobResponse> {
        self.validate_self()?;
        self.client
            .get_json(
                &self.ws_path("/glob"),
                &[
                    ("pattern", pattern.to_string()),
                    ("branch", self.branch.clone()),
                ],
            )
            .await
    }

    pub async fn read(&self, path: &str, at: Option<&str>) -> Result<ReadFileResponse> {
        self.validate_self()?;
        let mut q = vec![("path", path.to_string())];
        if let Some(ver) = at {
            q.push(("at", ver.to_string()));
        } else {
            q.push(("branch", self.branch.clone()));
        }
        self.client.get_json(&self.ws_path("/file"), &q).await
    }

    pub async fn read_bytes(&self, path: &str, at: Option<&str>) -> Result<Vec<u8>> {
        self.validate_self()?;
        let mut q = vec![("path", path.to_string())];
        if let Some(ver) = at {
            q.push(("at", ver.to_string()));
        } else {
            q.push(("branch", self.branch.clone()));
        }
        let req = self
            .client
            .request(Method::GET, &self.ws_path("/fs/read"), &q, None);
        let resp = check_status(req.send().await?).await?;
        Ok(resp.bytes().await?.to_vec())
    }

    pub async fn write(
        &self,
        path: &str,
        content: &str,
        message: Option<&str>,
        executable: bool,
    ) -> Result<CommitWriteResponse> {
        self.validate_self()?;
        let req = WriteFileRequest {
            path: path.to_string(),
            content: content.to_string(),
            branch: Some(self.branch.clone()),
            message: message.map(str::to_string),
            executable: Some(executable),
        };
        self.client.put_json(&self.ws_path("/file"), &req).await
    }

    pub async fn write_bytes(
        &self,
        path: &str,
        bytes: &[u8],
        executable: bool,
        message: Option<&str>,
    ) -> Result<FsWriteResponse> {
        self.validate_self()?;
        let mut q = vec![
            ("path", path.to_string()),
            ("branch", self.branch.clone()),
            ("executable", executable.to_string()),
        ];
        if let Some(msg) = message {
            q.push(("message", msg.to_string()));
        }
        let req = self
            .client
            .request(Method::PUT, &self.ws_path("/fs/blob"), &q, None)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(bytes.to_vec());
        let resp = check_status(req.send().await?).await?;
        Ok(resp.json::<FsWriteResponse>().await?)
    }

    pub async fn edit(
        &self,
        path: &str,
        edits: Vec<TextEditDto>,
        message: Option<&str>,
    ) -> Result<CommitWriteResponse> {
        self.validate_self()?;
        let req = EditFileRequest {
            path: path.to_string(),
            edits,
            branch: Some(self.branch.clone()),
            message: message.map(str::to_string),
        };
        self.client
            .post_json(&self.ws_path("/edit"), &req, None)
            .await
    }

    pub async fn grep(&self, mut req: GrepRequest) -> Result<GrepResponse> {
        self.validate_self()?;
        if req.branch.is_none() && req.at.is_none() {
            req.branch = Some(self.branch.clone());
        }
        self.client
            .post_json(&self.ws_path("/grep"), &req, None)
            .await
    }

    pub async fn stat(&self, path: &str) -> Result<Value> {
        self.validate_self()?;
        self.client
            .get_json(
                &self.ws_path("/fs/stat"),
                &[("path", path.to_string()), ("branch", self.branch.clone())],
            )
            .await
    }

    /// Lists direct children of a directory (`GET /workspaces/{ws}/fs/listdir`).
    pub async fn listdir(&self, path: &str, at: Option<&str>) -> Result<Vec<Value>> {
        self.validate_self()?;
        let mut q = vec![("path", path.to_string())];
        if let Some(ver) = at {
            q.push(("at", ver.to_string()));
        } else {
            q.push(("branch", self.branch.clone()));
        }
        let val: Value = self
            .client
            .get_json(&self.ws_path("/fs/listdir"), &q)
            .await?;
        let arr = val.get("entries").cloned().unwrap_or(Value::Array(vec![]));
        Ok(serde_json::from_value(arr)?)
    }

    pub async fn mkdir(&self, path: &str, recursive: bool) -> Result<Value> {
        self.validate_self()?;
        let req = FsMkdirRequest {
            path: path.to_string(),
            branch: Some(self.branch.clone()),
            recursive: Some(recursive),
        };
        self.client
            .post_json(&self.ws_path("/fs/mkdir"), &req, None)
            .await
    }

    pub async fn rename(&self, source: &str, destination: &str) -> Result<Value> {
        self.validate_self()?;
        let req = FsRenameRequest {
            source: source.to_string(),
            destination: destination.to_string(),
            branch: Some(self.branch.clone()),
        };
        self.client
            .post_json(&self.ws_path("/fs/rename"), &req, None)
            .await
    }

    pub async fn remove(&self, path: &str, recursive: bool, force: bool) -> Result<Value> {
        self.validate_self()?;
        let req = FsRemoveRequest {
            path: path.to_string(),
            branch: Some(self.branch.clone()),
            recursive: Some(recursive),
            force: Some(force),
        };
        self.client
            .post_json(&self.ws_path("/fs/remove"), &req, None)
            .await
    }

    pub async fn batch(&self, ops: Vec<BatchOp>, message: Option<&str>) -> Result<FsBatchResponse> {
        self.validate_self()?;
        let req = FsBatchRequest {
            branch: Some(self.branch.clone()),
            message: message.map(str::to_string),
            ops,
        };
        self.client
            .post_json(&self.ws_path("/fs/batch"), &req, None)
            .await
    }

    pub async fn diff(&self, from: &str, to: &str) -> Result<DiffResponse> {
        self.validate_self()?;
        self.client
            .get_json(
                &self.ws_path("/diff"),
                &[("from", from.to_string()), ("to", to.to_string())],
            )
            .await
    }

    pub async fn patch(&self, from: &str, to: &str) -> Result<String> {
        self.validate_self()?;
        let req = self.client.request(
            Method::GET,
            &self.ws_path("/patch"),
            &[("from", from.to_string()), ("to", to.to_string())],
            None,
        );
        let resp = check_status(req.send().await?).await?;
        Ok(resp.text().await?)
    }

    pub async fn fork_branch(&self, new_branch: &str, as_of: Option<&str>) -> Result<Self> {
        self.validate_self()?;
        validate_identifier("new_branch", new_branch, true)?;
        let version = match as_of {
            Some(v) => v.to_string(),
            None => self.head().await?.head,
        };
        let req = ForkRequest {
            branch: Some(self.branch.clone()),
            as_of: Some(version),
            new_branch: Some(new_branch.to_string()),
            dst_workspace_id: None,
        };
        let _: Value = self
            .client
            .post_json(&self.ws_path("/fork"), &req, None)
            .await?;
        Ok(self
            .client
            .workspace(self.workspace_id.clone(), new_branch.to_string()))
    }

    pub async fn fork_workspace(
        &self,
        dst_workspace_id: Option<&str>,
        as_of: Option<&str>,
    ) -> Result<Self> {
        self.validate_self()?;
        if let Some(dst) = dst_workspace_id {
            validate_identifier("dst_workspace_id", dst, false)?;
        }
        let version = match as_of {
            Some(v) => v.to_string(),
            None => self.head().await?.head,
        };
        let req = ForkRequest {
            branch: Some(self.branch.clone()),
            as_of: Some(version),
            new_branch: None,
            dst_workspace_id: dst_workspace_id.map(str::to_string),
        };
        let val: Value = self
            .client
            .post_json(&self.ws_path("/fork"), &req, None)
            .await?;
        let id = val
            .get("workspace_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                KelsonClientError::InvalidArgument("fork response missing workspace_id".into())
            })?
            .to_string();
        Ok(self.client.workspace(id, "main"))
    }

    /// Atomically fans out `count` O(1) branches (`{prefix}-1`..`{prefix}-{count}`).
    pub async fn fanout(
        &self,
        count: usize,
        prefix: &str,
        source_branch: Option<&str>,
        as_of: Option<&str>,
    ) -> Result<FanoutBranchesResponse> {
        self.validate_self()?;
        if count == 0 {
            return Err(KelsonClientError::InvalidArgument(
                "count must be >= 1".to_string(),
            ));
        }
        validate_identifier("prefix", prefix, true)?;
        let src = match source_branch {
            Some(br) => {
                validate_identifier("source_branch", br, true)?;
                br.to_string()
            }
            None => self.branch.clone(),
        };
        let req = FanoutBranchesRequest {
            source_branch: Some(src),
            count,
            prefix: prefix.to_string(),
            as_of: as_of.map(str::to_string),
        };
        self.client
            .post_json(&self.ws_path("/fanout"), &req, None)
            .await
    }

    /// Compares `head` against `base` (defaults to this handle's branch when `base` is `None`).
    pub async fn compare(&self, head: &str, base: Option<&str>) -> Result<CompareBranchesResponse> {
        self.validate_self()?;
        validate_identifier("head", head, true)?;
        let base_branch = match base {
            Some(b) => {
                validate_identifier("base", b, true)?;
                b.to_string()
            }
            None => self.branch.clone(),
        };
        self.client
            .get_json(
                &self.ws_path("/compare"),
                &[("base", base_branch), ("head", head.to_string())],
            )
            .await
    }

    /// Reads the effective per-workspace `SubtreePolicy` (`GET /workspaces/{ws}/policy`).
    pub async fn get_policy(&self) -> Result<WorkspacePolicyResponse> {
        self.validate_self()?;
        self.client.get_json(&self.ws_path("/policy"), &[]).await
    }

    /// Updates per-workspace scratch subtree prefixes (`PATCH /workspaces/{ws}/policy`).
    pub async fn set_policy(
        &self,
        scratch_prefixes: Vec<String>,
    ) -> Result<WorkspacePolicyResponse> {
        self.validate_self()?;
        let req = UpdateWorkspacePolicyRequest { scratch_prefixes };
        self.client.patch_json(&self.ws_path("/policy"), &req).await
    }

    /// Atomically rolls back this handle's branch head to `target_commit`.
    pub async fn rollback(
        &self,
        target_commit: &str,
        expected_head: Option<&str>,
    ) -> Result<WorkspaceRollbackResponse> {
        self.validate_self()?;
        self.client
            .rollback_branch(
                &self.workspace_id,
                Some(&self.branch),
                target_commit,
                expected_head,
            )
            .await
    }

    /// Three-way merges `theirs` into this branch.
    ///
    /// Pass an explicit base commit (`&str`, `&String`, `Some(...)`) or omit it (`""`,
    /// `None::<&str>`, or call [`Self::merge_auto`]) so the server auto-computes the LCA.
    pub async fn merge(&self, base: impl IntoMergeBase, theirs: &str) -> Result<MergeResponse> {
        self.validate_self()?;
        validate_identifier("theirs", theirs, true)?;
        let req = MergePayload {
            base: base.into_merge_base(),
            ours: &self.branch,
            theirs,
        };
        self.client
            .post_json(&self.ws_path("/merge"), &req, None)
            .await
    }

    /// Three-way merges `theirs` into this branch using server-computed LCA (omits `base`).
    pub async fn merge_auto(&self, theirs: &str) -> Result<MergeResponse> {
        self.merge(None::<&str>, theirs).await
    }

    fn archive_timeout(&self) -> Duration {
        Duration::from_secs(120).max(self.client.timeout)
    }

    pub async fn import_archive(
        &self,
        tar_bytes: &[u8],
        message: Option<&str>,
    ) -> Result<ArchiveImportResponse> {
        self.validate_self()?;
        let mut q = vec![("branch", self.branch.clone())];
        if let Some(msg) = message {
            q.push(("message", msg.to_string()));
        }
        let req = self
            .client
            .request(
                Method::POST,
                &self.ws_path("/import"),
                &q,
                Some(self.archive_timeout()),
            )
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(tar_bytes.to_vec());
        let resp = check_status(req.send().await?).await?;
        Ok(resp.json::<ArchiveImportResponse>().await?)
    }

    pub async fn export_archive(&self, format: &str, at: Option<&str>) -> Result<Vec<u8>> {
        self.validate_self()?;
        let mut q = vec![("format", format.to_string())];
        if let Some(ver) = at {
            q.push(("at", ver.to_string()));
        } else {
            q.push(("branch", self.branch.clone()));
        }
        let req = self.client.request(
            Method::GET,
            &self.ws_path("/export"),
            &q,
            Some(self.archive_timeout()),
        );
        let resp = check_status(req.send().await?).await?;
        Ok(resp.bytes().await?.to_vec())
    }

    fn build_exec_request(
        &self,
        opts: ExecOptions,
    ) -> Result<(ComputeExecRequest, Option<Duration>)> {
        self.validate_self()?;
        if opts.command.is_none() && opts.argv.is_none() {
            return Err(KelsonClientError::InvalidArgument(
                "either command or argv must be provided".to_string(),
            ));
        }
        let min_timeout = opts
            .timeout_ms
            .map(|ms| Duration::from_millis(ms.saturating_add(15_000)))
            .unwrap_or(DEFAULT_EXEC_HTTP_TIMEOUT)
            .max(DEFAULT_EXEC_HTTP_TIMEOUT);
        let timeout = Some(min_timeout.max(self.client.timeout));
        let req = ComputeExecRequest {
            workspace_id: self.workspace_id.clone(),
            branch: Some(self.branch.clone()),
            command: opts.command,
            argv: opts.argv,
            cwd: opts.cwd,
            env: if opts.env.is_empty() {
                None
            } else {
                Some(opts.env)
            },
            inherit_env: Some(opts.inherit_env),
            timeout_ms: opts.timeout_ms,
            commit: Some(opts.commit),
            approved: Some(opts.approved),
            warm_lease_ms: opts.warm_lease_ms,
            image: opts.image,
            vcpu: opts.vcpu,
            memory_mib: opts.memory_mib,
            network: opts.network,
            allowed_hosts: opts.allowed_hosts,
            spec_hint: opts.spec_hint,
            gpu_count: opts.gpu_count,
            shm_size_mib: opts.shm_size_mib,
            cache_mounts: opts.cache_mounts,
        };
        Ok((req, timeout))
    }

    pub async fn exec(&self, opts: ExecOptions) -> Result<ExecOutput> {
        let (req, timeout) = self.build_exec_request(opts)?;
        let response: ComputeExecResponse = self
            .client
            .post_json("/compute/exec", &req, timeout)
            .await?;
        let (stdout, stderr) = decode_chunks(&response.chunks);
        Ok(ExecOutput {
            response,
            stdout,
            stderr,
        })
    }

    /// Streams `POST /compute/exec/stream` SSE events (`start`, `stdout`, `stderr`, `exit`).
    pub async fn exec_stream(&self, opts: ExecOptions) -> Result<SseStream> {
        let (body, _timeout) = self.build_exec_request(opts)?;
        let url = build_url_with_query(&self.client.base_url, "/compute/exec/stream", &[]);
        let mut req = self
            .client
            .http
            .post(url)
            .header(reqwest::header::ACCEPT, "text/event-stream")
            .json(&body);
        if let Some(ref key) = self.client.api_key {
            req = req.bearer_auth(key);
        }
        let resp = check_status(req.send().await?).await?;
        Ok(SseStream::new(resp))
    }

    /// Attaches on-demand compute for this workspace/branch (`POST /compute/attach`).
    pub async fn attach(&self, mut req: ComputeAttachRequest) -> Result<Value> {
        self.validate_self()?;
        req.workspace_id = self.workspace_id.clone();
        if req.branch.is_none() {
            req.branch = Some(self.branch.clone());
        } else if let Some(ref br) = req.branch {
            validate_identifier("branch", br, true)?;
        }
        self.client.attach(req).await
    }

    /// Releases a manual compute attachment (`POST /compute/release`).
    pub async fn release(&self, attachment_id: &str) -> Result<Value> {
        self.client.release(attachment_id).await
    }

    /// Executes a command in staged mode (`POST /compute/run`), returning the attachment ID,
    /// unified diff, and optional scratch warning.
    pub async fn run_staged(&self, mut req: ComputeRunRequest) -> Result<ComputeRunResponse> {
        self.validate_self()?;
        req.workspace_id = self.workspace_id.clone();
        if req.branch.is_none() {
            req.branch = Some(self.branch.clone());
        } else if let Some(ref br) = req.branch {
            validate_identifier("branch", br, true)?;
        }
        let timeout = Some(DEFAULT_EXEC_HTTP_TIMEOUT.max(self.client.timeout));
        self.client.post_json("/compute/run", &req, timeout).await
    }

    pub async fn start_process(&self, mut req: StartProcessRequest) -> Result<ProcessSummaryDto> {
        self.validate_self()?;
        req.workspace_id = self.workspace_id.clone();
        if req.branch.is_none() {
            req.branch = Some(self.branch.clone());
        } else if let Some(ref br) = req.branch {
            validate_identifier("branch", br, true)?;
        }
        self.client
            .post_json("/compute/processes", &req, None)
            .await
    }

    /// Issues a single-use PTY ticket scoped to this workspace and branch.
    pub async fn create_pty_ticket(&self) -> Result<PtyTicketResponse> {
        self.validate_self()?;
        self.client
            .create_pty_ticket_for(Some(&self.workspace_id), Some(&self.branch))
            .await
    }

    pub fn pty_ws_url(
        &self,
        cols: u16,
        rows: u16,
        shell: Option<&str>,
        commit: bool,
    ) -> Result<String> {
        self.validate_self()?;
        let base = &self.client.base_url;
        let ws_base = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else if base.starts_with("ws://") || base.starts_with("wss://") {
            base.clone()
        } else {
            return Err(KelsonClientError::InvalidArgument(format!(
                "unsupported base URL scheme: {base}"
            )));
        };
        let mut q = vec![
            ("workspace_id", self.workspace_id.clone()),
            ("branch", self.branch.clone()),
            ("cols", cols.to_string()),
            ("rows", rows.to_string()),
            ("commit", commit.to_string()),
        ];
        if let Some(sh) = shell.filter(|s| !s.is_empty()) {
            q.push(("shell", sh.to_string()));
        }
        Ok(build_url_with_query(&ws_base, "/compute/pty", &q))
    }

    /// Opens an SSE stream on `/workspaces/{ws_id}/fs/watch` with optional `Last-Event-ID` catch-up.
    pub async fn watch(&self, opts: WatchOptions) -> Result<WatchStream> {
        self.validate_self()?;
        let mut q = vec![("branch", self.branch.clone())];
        if let Some(g) = opts.since_generation {
            q.push(("since_generation", g.to_string()));
        }
        let url = build_url_with_query(&self.client.base_url, &self.ws_path("/fs/watch"), &q);
        let mut req = self
            .client
            .http
            .get(url)
            .header(reqwest::header::ACCEPT, "text/event-stream");
        if let Some(ref key) = self.client.api_key {
            req = req.bearer_auth(key);
        }
        if let Some(ref id) = opts.last_event_id {
            req = req.header("last-event-id", id);
        }
        let resp = check_status(req.send().await?).await?;
        if resp.status() == StatusCode::OK {
            Ok(WatchStream::new(resp))
        } else {
            Err(KelsonClientError::Http {
                status: resp.status().as_u16(),
                code: "watch_error".to_string(),
                message: "unexpected status opening watch stream".to_string(),
            })
        }
    }
}

/// Converts an optional merge base into `Option<String>` (empty strings become `None`,
/// letting `kelson serve` auto-compute the lowest common ancestor).
pub trait IntoMergeBase {
    fn into_merge_base(self) -> Option<String>;
}

impl IntoMergeBase for &str {
    fn into_merge_base(self) -> Option<String> {
        if self.is_empty() {
            None
        } else {
            Some(self.to_string())
        }
    }
}

impl IntoMergeBase for &String {
    fn into_merge_base(self) -> Option<String> {
        if self.is_empty() {
            None
        } else {
            Some(self.clone())
        }
    }
}

impl IntoMergeBase for String {
    fn into_merge_base(self) -> Option<String> {
        if self.is_empty() { None } else { Some(self) }
    }
}

impl<T: IntoMergeBase> IntoMergeBase for Option<T> {
    fn into_merge_base(self) -> Option<String> {
        self.and_then(IntoMergeBase::into_merge_base)
    }
}

#[derive(Serialize)]
struct MergePayload<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    base: Option<String>,
    ours: &'a str,
    theirs: &'a str,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn validate_identifier_rejects_unsafe_values() {
        assert!(validate_identifier("workspace_id", "ws-ok_1.2", false).is_ok());
        assert!(validate_identifier("branch", "feat/sub-1", true).is_ok());
        assert!(validate_identifier("workspace_id", "", false).is_err());
        assert!(validate_identifier("workspace_id", "../evil", false).is_err());
        assert!(validate_identifier("workspace_id", "a/b", false).is_err());
        assert!(validate_identifier("branch", "feat/../main", true).is_err());
        assert!(validate_identifier("branch", "/leading", true).is_err());
        assert!(validate_identifier("branch", "trailing/", true).is_err());
        assert!(validate_identifier("branch", "bad\nctrl", true).is_err());
    }

    #[test]
    fn sse_frame_parser_preserves_multibyte_utf8_and_single_space() {
        let raw = b"event: change\r\nid: 7\r\ndata: {\"msg\":\"\xF0\x9F\x9A\x80 hello\"}\r\n";
        let ev = parse_sse_frame(raw).expect("sse event");
        assert_eq!(ev.event, "change");
        assert_eq!(ev.id.as_deref(), Some("7"));
        assert_eq!(ev.data, "{\"msg\":\"🚀 hello\"}");
        // Verify leading double-space only strips one space.
        let ev2 = parse_sse_frame(b"data:  keep-one").expect("sse event 2");
        assert_eq!(ev2.data, " keep-one");
    }

    #[test]
    fn merge_payload_omits_unset_or_empty_base() {
        let explicit_str = String::from("c-base");
        let p_explicit = MergePayload {
            base: (&explicit_str).into_merge_base(),
            ours: "main",
            theirs: "feat",
        };
        let v_explicit = serde_json::to_value(&p_explicit).expect("serialize explicit");
        assert_eq!(
            v_explicit,
            serde_json::json!({"base": "c-base", "ours": "main", "theirs": "feat"})
        );

        let p_empty = MergePayload {
            base: "".into_merge_base(),
            ours: "main",
            theirs: "feat",
        };
        let v_empty = serde_json::to_value(&p_empty).expect("serialize empty");
        assert_eq!(
            v_empty,
            serde_json::json!({"ours": "main", "theirs": "feat"})
        );
        assert!(v_empty.get("base").is_none());

        let p_none = MergePayload {
            base: None::<&str>.into_merge_base(),
            ours: "main",
            theirs: "feat",
        };
        let v_none = serde_json::to_value(&p_none).expect("serialize none");
        assert_eq!(
            v_none,
            serde_json::json!({"ours": "main", "theirs": "feat"})
        );
        assert!(v_none.get("base").is_none());
    }

    #[test]
    fn exec_request_timeout_never_drops_below_server_default() {
        let client = KelsonClient::new("http://127.0.0.1:8080");
        assert_eq!(client.timeout(), Duration::from_secs(30));
        let ws = client.workspace("demo", "main");

        let (_, default_timeout) = ws
            .build_exec_request(ExecOptions::shell("cargo test"))
            .expect("build default exec");
        assert_eq!(default_timeout, Some(Duration::from_secs(135)));

        let mut short_opts = ExecOptions::shell("echo hi");
        short_opts.timeout_ms = Some(5_000);
        let (_, short_timeout) = ws.build_exec_request(short_opts).expect("build short exec");
        assert!(short_timeout.expect("timeout") >= Duration::from_secs(135));

        let mut long_opts = ExecOptions::shell("sleep 180");
        long_opts.timeout_ms = Some(180_000);
        let (_, long_timeout) = ws.build_exec_request(long_opts).expect("build long exec");
        assert_eq!(long_timeout, Some(Duration::from_secs(195)));

        let slow_client = client.with_timeout(Duration::from_secs(240));
        let (_, inherited_higher) = slow_client
            .workspace("demo", "main")
            .build_exec_request(ExecOptions::shell("echo hi"))
            .expect("build with higher client timeout");
        assert_eq!(inherited_higher, Some(Duration::from_secs(240)));
    }

    #[test]
    fn from_env_discovers_kelson_url_and_api_key() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev_url = std::env::var_os("KELSON_URL");
        let prev_key = std::env::var_os("KELSON_API_KEY");

        // SAFETY: serialized via ENV_LOCK within unit tests.
        unsafe {
            std::env::remove_var("KELSON_URL");
            std::env::remove_var("KELSON_API_KEY");
        }
        let fallback = KelsonClient::from_env();
        assert_eq!(fallback.base_url(), "http://127.0.0.1:8080");
        assert_eq!(fallback.api_key(), None);

        // SAFETY: serialized via ENV_LOCK within unit tests.
        unsafe {
            std::env::set_var("KELSON_URL", "http://10.0.0.5:9090/");
            std::env::set_var("KELSON_API_KEY", "env-secret-token");
        }
        let discovered = KelsonClient::from_env();
        assert_eq!(discovered.base_url(), "http://10.0.0.5:9090");
        assert_eq!(discovered.api_key(), Some("env-secret-token"));
        let via_new = KelsonClient::new("http://127.0.0.1:9999/");
        assert_eq!(via_new.base_url(), "http://127.0.0.1:9999");
        assert_eq!(via_new.api_key(), Some("env-secret-token"));
        let overridden = KelsonClient::new("http://127.0.0.1:9999").with_api_key("explicit-key");
        assert_eq!(overridden.api_key(), Some("explicit-key"));
        let cleared = KelsonClient::new("http://127.0.0.1:9999").with_api_key("");
        assert_eq!(cleared.api_key(), None);
        let via_default = KelsonClient::default();
        assert_eq!(via_default.base_url(), "http://10.0.0.5:9090");
        assert_eq!(via_default.api_key(), Some("env-secret-token"));

        // Restore prior environment.
        // SAFETY: serialized via ENV_LOCK within unit tests.
        unsafe {
            match prev_url {
                Some(v) => std::env::set_var("KELSON_URL", v),
                None => std::env::remove_var("KELSON_URL"),
            }
            match prev_key {
                Some(v) => std::env::set_var("KELSON_API_KEY", v),
                None => std::env::remove_var("KELSON_API_KEY"),
            }
        }
    }

    #[tokio::test]
    async fn workspace_handle_validates_self_across_methods() {
        let client = KelsonClient::new("http://127.0.0.1:1").with_api_key("");
        let bad_ws = client.workspace("../evil", "main");
        assert!(matches!(
            bad_ws.read("a.txt", None).await,
            Err(KelsonClientError::InvalidArgument(_))
        ));
        assert!(matches!(
            bad_ws.list("", true).await,
            Err(KelsonClientError::InvalidArgument(_))
        ));
        assert!(matches!(
            bad_ws.listdir("", None).await,
            Err(KelsonClientError::InvalidArgument(_))
        ));
        assert!(matches!(
            bad_ws.write("a.txt", "hi", None, false).await,
            Err(KelsonClientError::InvalidArgument(_))
        ));
        assert!(matches!(
            bad_ws.fanout(2, "exp", None, None).await,
            Err(KelsonClientError::InvalidArgument(_))
        ));
        assert!(matches!(
            bad_ws.compare("exp-1", None).await,
            Err(KelsonClientError::InvalidArgument(_))
        ));
        assert!(matches!(
            bad_ws.get_policy().await,
            Err(KelsonClientError::InvalidArgument(_))
        ));
        assert!(matches!(
            bad_ws.set_policy(vec!["dist".into()]).await,
            Err(KelsonClientError::InvalidArgument(_))
        ));

        let bad_br = client.workspace("ok-ws", "feat/../bad");
        assert!(matches!(
            bad_br.log(Some(5)).await,
            Err(KelsonClientError::InvalidArgument(_))
        ));
        assert!(matches!(
            bad_br.stat("a.txt").await,
            Err(KelsonClientError::InvalidArgument(_))
        ));
        assert!(matches!(
            bad_br.diff("v1", "v2").await,
            Err(KelsonClientError::InvalidArgument(_))
        ));
    }

    #[tokio::test]
    async fn round2_parity_wire_format() {
        use axum::{
            Json, Router,
            extract::{Query, State},
            routing::{delete, get, post},
        };
        use kelson_api_types::FanoutBranchItem;

        type CapturedLog = Arc<Mutex<Vec<(String, Value)>>>;

        let captured: CapturedLog = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new()
            .route(
                "/stats",
                get(|| async { Json(serde_json::json!({"workspaces": 3, "blobs": 11})) }),
            )
            .route(
                "/compute/leases",
                get(|| async {
                    Json(ComputeLeasesResponse {
                        leases: vec![],
                        manual_attachments: vec![],
                        default_ttl_ms: 10_000,
                        manual_attach_ttl_ms: 60_000,
                        active_count: 0,
                        backend: "local".to_string(),
                    })
                }),
            )
            .route(
                "/compute/leases/{ws_id}",
                delete(
                    |State(log): State<CapturedLog>,
                     Query(q): Query<BTreeMap<String, String>>| async move {
                        log.lock()
                            .unwrap()
                            .push(("evict_lease".into(), serde_json::to_value(&q).unwrap()));
                        Json(serde_json::json!({"evicted": 2}))
                    },
                ),
            )
            .route(
                "/workspaces/{ws_id}/fs/listdir",
                get(|| async {
                    Json(serde_json::json!({
                        "version": "v1",
                        "generation": 1,
                        "path": "src",
                        "entries": [{"name": "lib.rs", "path": "src/lib.rs", "kind": "file", "size": 42}]
                    }))
                }),
            )
            .route(
                "/workspaces/{ws_id}/fanout",
                post(
                    |State(log): State<CapturedLog>,
                     Json(body): Json<FanoutBranchesRequest>| async move {
                        log.lock()
                            .unwrap()
                            .push(("fanout".into(), serde_json::to_value(&body).unwrap()));
                        Json(FanoutBranchesResponse {
                            workspace_id: "ws-r2".to_string(),
                            source_branch: body.source_branch.unwrap_or_else(|| "main".to_string()),
                            source_version_id: body.as_of.unwrap_or_else(|| "v1".to_string()),
                            branches: (1..=body.count)
                                .map(|i| FanoutBranchItem {
                                    branch: format!("{}-{i}", body.prefix),
                                    head_version_id: "v1".to_string(),
                                })
                                .collect(),
                        })
                    },
                ),
            )
            .route(
                "/workspaces/{ws_id}/compare",
                get(|Query(q): Query<BTreeMap<String, String>>| async move {
                    Json(CompareBranchesResponse {
                        workspace_id: "ws-r2".to_string(),
                        base_branch: q.get("base").cloned().unwrap_or_default(),
                        head_branch: q.get("head").cloned().unwrap_or_default(),
                        base_version_id: "v1".to_string(),
                        head_version_id: "v2".to_string(),
                        lca_version_id: Some("v1".to_string()),
                        added: vec!["new.rs".to_string()],
                        modified: vec!["lib.rs".to_string()],
                        deleted: vec![],
                        unified_diff: "--- a/lib.rs\n+++ b/lib.rs\n".to_string(),
                        total_changed_files: 2,
                        can_fast_forward: true,
                        has_conflicts_preview: false,
                    })
                }),
            )
            .route(
                "/workspaces/{ws_id}/policy",
                get(|| async {
                    Json(WorkspacePolicyResponse {
                        workspace_id: "ws-r2".to_string(),
                        scratch_prefixes: vec!["node_modules".into(), "target".into()],
                        is_default: true,
                    })
                })
                .patch(
                    |State(log): State<CapturedLog>,
                     Json(body): Json<UpdateWorkspacePolicyRequest>| async move {
                        log.lock()
                            .unwrap()
                            .push(("set_policy".into(), serde_json::to_value(&body).unwrap()));
                        Json(WorkspacePolicyResponse {
                            workspace_id: "ws-r2".to_string(),
                            scratch_prefixes: body.scratch_prefixes,
                            is_default: false,
                        })
                    },
                ),
            )
            .with_state(captured.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = KelsonClient::new(format!("http://{addr}")).with_api_key("");
        let st = client.stats().await.unwrap();
        assert_eq!(st["workspaces"], 3);

        let leases = client.list_leases().await.unwrap();
        assert_eq!(leases.backend, "local");
        assert_eq!(leases.active_count, 0);

        let evicted = client.evict_lease("ws-r2", Some("main")).await.unwrap();
        assert_eq!(evicted, 2);

        let ws = client.workspace("ws-r2", "main");
        let entries = ws.listdir("src", None).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["name"], "lib.rs");

        assert!(matches!(
            ws.fanout(0, "exp", None, None).await,
            Err(KelsonClientError::InvalidArgument(_))
        ));
        let fan = ws.fanout(3, "exp", None, Some("v0")).await.unwrap();
        assert_eq!(fan.branches.len(), 3);
        assert_eq!(fan.branches[2].branch, "exp-3");

        let cmp = ws.compare("exp-1", None).await.unwrap();
        assert_eq!(cmp.base_branch, "main");
        assert_eq!(cmp.head_branch, "exp-1");
        assert_eq!(cmp.total_changed_files, 2);
        assert!(cmp.can_fast_forward);

        let pol = ws.get_policy().await.unwrap();
        assert!(pol.is_default);

        let updated = ws
            .set_policy(vec!["node_modules".into(), ".next".into()])
            .await
            .unwrap();
        assert!(!updated.is_default);
        assert_eq!(updated.scratch_prefixes, vec!["node_modules", ".next"]);

        let log = captured.lock().unwrap().clone();
        assert_eq!(log.len(), 3);
        assert_eq!(log[0].0, "evict_lease");
        assert_eq!(log[0].1, serde_json::json!({"branch": "main"}));
        assert_eq!(log[1].0, "fanout");
        assert_eq!(
            log[1].1,
            serde_json::json!({"source_branch": "main", "count": 3, "prefix": "exp", "as_of": "v0"})
        );
        assert_eq!(log[2].0, "set_policy");
        assert_eq!(
            log[2].1,
            serde_json::json!({"scratch_prefixes": ["node_modules", ".next"]})
        );

        srv.abort();
    }

    #[tokio::test]
    async fn pty_ticket_and_audit_verify_wire_format() {
        use axum::{
            Json, Router,
            extract::State,
            routing::{get, post},
        };

        let captured: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new()
            .route(
                "/compute/pty/ticket",
                post(
                    |State(log): State<Arc<Mutex<Vec<Value>>>>, Json(body): Json<Value>| async move {
                        log.lock().unwrap().push(body);
                        Json(PtyTicketResponse {
                            ticket: "t-123".to_string(),
                            subprotocol: "kelson-ticket.t-123".to_string(),
                            expires_in_secs: 60,
                        })
                    },
                ),
            )
            .route(
                "/audit/verify",
                get(|| async {
                    Json(AuditVerifyResponse {
                        valid: true,
                        count: 7,
                        last_hash: Some("blake3-abc".to_string()),
                        error: None,
                    })
                }),
            )
            .with_state(captured.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = KelsonClient::new(format!("http://{addr}"));
        let t_unscoped = client.create_pty_ticket().await.unwrap();
        assert_eq!(t_unscoped.ticket, "t-123");

        let t_for = client
            .create_pty_ticket_for(Some("ws-1"), Some("feat/pty"))
            .await
            .unwrap();
        assert_eq!(t_for.subprotocol, "kelson-ticket.t-123");

        let ws = client.workspace("ws-2", "dev/main");
        let t_ws = ws.create_pty_ticket().await.unwrap();
        assert_eq!(t_ws.ticket, "t-123");

        let verify = client.audit_verify().await.unwrap();
        assert!(verify.valid);
        assert_eq!(verify.count, 7);
        assert_eq!(verify.last_hash.as_deref(), Some("blake3-abc"));
        assert!(verify.error.is_none());

        let bodies = captured.lock().unwrap().clone();
        assert_eq!(bodies.len(), 3);
        assert_eq!(bodies[0], serde_json::json!({}));
        assert_eq!(
            bodies[1],
            serde_json::json!({"workspace_id": "ws-1", "branch": "feat/pty"})
        );
        assert_eq!(
            bodies[2],
            serde_json::json!({"workspace_id": "ws-2", "branch": "dev/main"})
        );

        srv.abort();
    }

    #[tokio::test]
    async fn wave2_rollback_staged_and_gpu_wire_format() {
        use axum::{
            Json, Router,
            extract::State,
            routing::{get, post},
        };

        type Captured = Arc<Mutex<Vec<(String, Value)>>>;
        let captured: Captured = Arc::new(Mutex::new(Vec::new()));
        let app =
            Router::new()
                .route(
                    "/workspaces/{ws_id}/rollback",
                    post(
                        |State(log): State<Captured>,
                         Json(body): Json<WorkspaceRollbackRequest>| async move {
                            log.lock()
                                .unwrap()
                                .push(("rollback".into(), serde_json::to_value(&body).unwrap()));
                            Json(WorkspaceRollbackResponse {
                                workspace_id: "ws-w2".to_string(),
                                branch: body.branch.unwrap_or_else(|| "main".to_string()),
                                previous_head: body
                                    .expected_head
                                    .unwrap_or_else(|| "v2".to_string()),
                                new_head: body.target_commit,
                            })
                        },
                    ),
                )
                .route(
                    "/compute/run",
                    post(
                        |State(log): State<Captured>, Json(body): Json<Value>| async move {
                            log.lock().unwrap().push(("run_staged".into(), body));
                            Json(ComputeRunResponse {
                                attachment_id: "att-1".to_string(),
                                attach_ms: 12.0,
                                exit_code: 0,
                                stdout: "ok\n".to_string(),
                                stderr: String::new(),
                                staged_changes: 1,
                                unified_diff: "--- a/x\n+++ b/x\n".to_string(),
                                committed_version: None,
                                handoff_h1_ms: Some(1.0),
                                handoff_h2_ms: None,
                                scratch_warning: Some("scratch cap reached".to_string()),
                            })
                        },
                    ),
                )
                .route(
                    "/compute/staged/{att_id}",
                    get(|| async {
                        Json(StagedReportDto {
                            changes: vec![kelson_api_types::StagedChangeDto {
                                path: "src/train.py".to_string(),
                                kind: "modified".to_string(),
                            }],
                            unified_diff: "--- a/src/train.py\n+++ b/src/train.py\n".to_string(),
                        })
                    }),
                )
                .route(
                    "/compute/attach",
                    post(
                        |State(log): State<Captured>, Json(body): Json<Value>| async move {
                            log.lock().unwrap().push(("attach".into(), body));
                            Json(serde_json::json!({
                                "attachment_id": "att-manual-1",
                                "workspace_id": "ws-w2",
                                "branch": "main",
                                "base_version": "v1",
                                "attach_ms": 1.2
                            }))
                        },
                    ),
                )
                .route(
                    "/compute/release",
                    post(
                        |State(log): State<Captured>, Json(body): Json<Value>| async move {
                            log.lock().unwrap().push(("release".into(), body));
                            Json(serde_json::json!({
                                "released": true,
                                "attachment_id": "att-manual-1"
                            }))
                        },
                    ),
                )
                .route(
                    "/compute/staged/{att_id}/commit",
                    post(
                        |State(log): State<Captured>, Json(body): Json<Value>| async move {
                            log.lock().unwrap().push(("staged_commit".into(), body));
                            Json(serde_json::json!({
                                "commit": {
                                    "id": "c-staged-1",
                                    "workspace_id": "ws-w2",
                                    "parents": ["v1"],
                                    "tree_hash": "t-1",
                                    "message": "keep training edit",
                                    "provenance": {},
                                    "created_at": "2026-12-30T00:00:00Z"
                                },
                                "metrics": {
                                    "handoff_h1_ms": 0.4,
                                    "handoff_h2_ms": 1.1,
                                    "changed_files": 1
                                }
                            }))
                        },
                    ),
                )
                .route(
                    "/compute/staged/{att_id}/discard",
                    post(
                        |State(log): State<Captured>, Json(body): Json<Value>| async move {
                            log.lock().unwrap().push(("staged_discard".into(), body));
                            Json(serde_json::json!({"discarded": true, "attachment_id": "att-1"}))
                        },
                    ),
                )
                .route(
                    "/compute/exec",
                    post(
                        |State(log): State<Captured>, Json(body): Json<Value>| async move {
                            log.lock().unwrap().push(("exec".into(), body));
                            Json(serde_json::json!({
                                "status": "exited",
                                "exit_code": 0,
                                "chunks": [],
                                "duration_ms": 5.0,
                                "attach_ms": 2.0,
                                "warm_lease_hit": false,
                                "unified_diff": "--- a/a.py\n+++ b/a.py\n",
                                "scratch_warning": "scratch overflow"
                            }))
                        },
                    ),
                )
                .with_state(captured.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = KelsonClient::new(format!("http://{addr}")).with_api_key("");
        let rb = client
            .rollback_branch("ws-w2", Some("main"), "v1", Some("v2"))
            .await
            .unwrap();
        assert_eq!(rb.previous_head, "v2");
        assert_eq!(rb.new_head, "v1");

        let ws = client.workspace("ws-w2", "main");
        let rb_ws = ws.rollback("v0", None).await.unwrap();
        assert_eq!(rb_ws.new_head, "v0");

        let att = ws
            .attach(ComputeAttachRequest {
                image: Some("python:3.12-slim".to_string()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(att["attachment_id"], "att-manual-1");

        let run = ws
            .run_staged(ComputeRunRequest {
                cmd: "python3 train.py".to_string(),
                commit: Some(false),
                keep_staged: Some(true),
                image: Some("python:3.12-slim".to_string()),
                network: Some("egress_allowlist".to_string()),
                allowed_hosts: Some(vec!["pypi.org".to_string()]),
                gpu_type: Some("L40S".to_string()),
                gpu_count: Some(2),
                shm_size_mib: Some(8192),
                approved: Some(true),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(run.attachment_id, "att-1");
        assert_eq!(run.scratch_warning.as_deref(), Some("scratch cap reached"));

        let diff = client.staged_diff("att-1").await.unwrap();
        assert_eq!(diff.changes.len(), 1);
        assert!(diff.unified_diff.contains("src/train.py"));

        let committed = client
            .staged_commit("att-1", Some("keep training edit"))
            .await
            .unwrap();
        assert_eq!(committed["commit"]["id"], "c-staged-1");
        assert_eq!(committed["metrics"]["changed_files"], 1);

        let discarded = client.staged_discard("att-1").await.unwrap();
        assert_eq!(discarded["discarded"], true);

        let released = ws.release("att-manual-1").await.unwrap();
        assert_eq!(released["released"], true);

        let mut opts = ExecOptions::shell("nvidia-smi");
        opts.spec_hint = Some("gpu".to_string());
        opts.approved = true;
        opts.gpu_count = Some(1);
        opts.shm_size_mib = Some(4096);
        opts.cache_mounts = Some(vec![ReadOnlyMount {
            host_path: "/models/hf".to_string(),
            guest_path: "/cache/hf".to_string(),
        }]);
        let exec_out = ws.exec(opts).await.unwrap();
        assert_eq!(
            exec_out.response.unified_diff.as_deref(),
            Some("--- a/a.py\n+++ b/a.py\n")
        );
        assert_eq!(
            exec_out.response.scratch_warning.as_deref(),
            Some("scratch overflow")
        );

        let log = captured.lock().unwrap().clone();
        assert_eq!(log[0].0, "rollback");
        assert_eq!(
            log[0].1,
            serde_json::json!({"branch": "main", "target_commit": "v1", "expected_head": "v2"})
        );
        assert_eq!(log[1].0, "rollback");
        assert_eq!(
            log[1].1,
            serde_json::json!({"branch": "main", "target_commit": "v0"})
        );
        assert_eq!(log[2].0, "attach");
        assert_eq!(log[2].1["workspace_id"], "ws-w2");
        assert_eq!(log[2].1["image"], "python:3.12-slim");
        assert_eq!(log[3].0, "run_staged");
        assert_eq!(log[3].1["keep_staged"], true);
        assert_eq!(log[3].1["network"], "egress_allowlist");
        assert_eq!(log[3].1["gpu_count"], 2);
        assert_eq!(log[3].1["shm_size_mib"], 8192);
        assert_eq!(log[4].0, "staged_commit");
        assert_eq!(
            log[4].1,
            serde_json::json!({"message": "keep training edit"})
        );
        assert_eq!(log[5].0, "staged_discard");
        assert_eq!(log[6].0, "release");
        assert_eq!(log[6].1["attachment_id"], "att-manual-1");
        assert_eq!(log[7].0, "exec");
        assert_eq!(log[7].1["gpu_count"], 1);
        assert_eq!(log[7].1["shm_size_mib"], 4096);
        assert_eq!(
            log[7].1["cache_mounts"],
            serde_json::json!([{"host_path": "/models/hf", "guest_path": "/cache/hf"}])
        );

        assert!(
            client
                .rollback_branch("../bad", None, "v1", None)
                .await
                .is_err()
        );
        assert!(
            client
                .rollback_branch("ws-w2", None, " ", None)
                .await
                .is_err()
        );
        assert!(client.staged_diff("../bad").await.is_err());

        srv.abort();
    }

    #[test]
    fn try_new_and_try_from_env_construct_client_without_panicking() {
        let c = KelsonClient::try_new("http://127.0.0.1:18080/").expect("try_new should succeed");
        assert_eq!(c.base_url(), "http://127.0.0.1:18080");
        assert_eq!(c.timeout(), Duration::from_secs(30));

        let env_c = KelsonClient::try_from_env().expect("try_from_env should succeed");
        assert!(!env_c.base_url().is_empty());
    }

    #[tokio::test]
    async fn does_not_follow_307_redirect_and_returns_error() {
        use axum::{
            Router,
            http::{HeaderValue, StatusCode, header},
            response::IntoResponse,
            routing::get,
        };
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_get = Arc::clone(&target_hits);
        let target_hits_post = Arc::clone(&target_hits);
        let target_app = Router::new().route(
            "/workspaces",
            get(move || {
                let hits = Arc::clone(&target_hits_get);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, r#"{"workspaces":[]}"#)
                }
            })
            .post(move || {
                let hits = Arc::clone(&target_hits_post);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, r#"{"workspace_id":"ws","head":"abc"}"#)
                }
            }),
        );
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_srv = tokio::spawn(async move {
            let _ = axum::serve(target_listener, target_app).await;
        });

        let loc_get = format!("http://{target_addr}/workspaces");
        let loc_post = loc_get.clone();
        let redirect_app = Router::new().route(
            "/workspaces",
            get(move || {
                let loc = loc_get.clone();
                async move {
                    let mut resp = StatusCode::TEMPORARY_REDIRECT.into_response();
                    resp.headers_mut()
                        .insert(header::LOCATION, HeaderValue::from_str(&loc).unwrap());
                    resp
                }
            })
            .post(move || {
                let loc = loc_post.clone();
                async move {
                    let mut resp = StatusCode::TEMPORARY_REDIRECT.into_response();
                    resp.headers_mut()
                        .insert(header::LOCATION, HeaderValue::from_str(&loc).unwrap());
                    resp
                }
            }),
        );
        let redir_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_addr = redir_listener.local_addr().unwrap();
        let redir_srv = tokio::spawn(async move {
            let _ = axum::serve(redir_listener, redirect_app).await;
        });

        let client = KelsonClient::new(format!("http://{redir_addr}"))
            .with_api_key("super-secret-bearer-token");

        let get_err = client
            .list_workspaces()
            .await
            .expect_err("307 redirect on GET must return an error instead of following");
        assert!(
            matches!(get_err, KelsonClientError::Http { status: 307, .. }),
            "expected HTTP 307 error, got: {get_err:?}"
        );

        let post_err = match client.create_workspace(Some("ws-redir")).await {
            Err(err) => err,
            Ok(_) => {
                panic!("307 redirect on POST must return an error instead of replaying body/auth")
            }
        };
        assert!(
            matches!(post_err, KelsonClientError::Http { status: 307, .. }),
            "expected HTTP 307 error on POST, got: {post_err:?}"
        );

        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "redirect target must never receive replayed requests or Authorization headers"
        );

        redir_srv.abort();
        target_srv.abort();
    }

    #[tokio::test]
    async fn archive_timeout_respects_larger_client_timeout() {
        use axum::{Router, routing::get, routing::post};

        let short_client =
            KelsonClient::new("http://127.0.0.1:1").with_timeout(Duration::from_secs(30));
        assert_eq!(
            short_client.workspace("ws", "main").archive_timeout(),
            Duration::from_secs(120)
        );

        let exact_client =
            KelsonClient::new("http://127.0.0.1:1").with_timeout(Duration::from_secs(120));
        assert_eq!(
            exact_client.workspace("ws", "main").archive_timeout(),
            Duration::from_secs(120)
        );

        let long_client =
            KelsonClient::new("http://127.0.0.1:1").with_timeout(Duration::from_secs(300));
        assert_eq!(
            long_client.workspace("ws", "main").archive_timeout(),
            Duration::from_secs(300)
        );

        let app = Router::new()
            .route(
                "/workspaces/{ws_id}/import",
                post(|| async {
                    axum::Json(ArchiveImportResponse {
                        workspace_id: "ws-arch".to_string(),
                        branch: "main".to_string(),
                        version: "c-imp-1".to_string(),
                        generation: 1,
                        files_imported: 1,
                        symlinks_imported: 0,
                        dirs_imported: 0,
                        scratch_skipped: 0,
                    })
                }),
            )
            .route(
                "/workspaces/{ws_id}/export",
                get(|| async { b"tar-bytes".to_vec() }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let ws = KelsonClient::new(format!("http://{addr}"))
            .with_api_key("")
            .with_timeout(Duration::from_secs(300))
            .workspace("ws-arch", "main");
        let imp = ws.import_archive(b"data", Some("msg")).await.unwrap();
        assert_eq!(imp.version, "c-imp-1");
        let exp = ws.export_archive("tar.gz", None).await.unwrap();
        assert_eq!(exp, b"tar-bytes");

        srv.abort();
    }
}
