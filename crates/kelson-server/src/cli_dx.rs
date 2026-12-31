//! Zero-friction lifecycle & DX commands: `demo`, `up`, `down`, `status`, `doctor`, `init`,
//! `pull`, `push`, `diff`, `gc`, `audit verify`, `setup firecracker`, and `shell`.

use crate::archive::import_tar_bytes;
use crate::mcp_install;
use crate::state::{AppConfig, AppState};
use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use flate2::Compression;
use flate2::write::GzEncoder;
use kelson_api_types::{
    BatchOp, FsBatchRequest, WorkspacePolicyResponse, WorkspaceRollbackRequest,
    WorkspaceRollbackResponse,
};
use kelson_core::{
    Actor, BranchName, ComputeSpec, Provenance, SubtreeClass, SubtreePolicy, WorkspaceId,
};
use kelson_fs::{
    GrepOptions, MAX_FILE_BYTES, extract_scratch_prefixes, subtree_policy_from_prefixes,
    validate_scratch_prefix,
};
use kelson_tx::TxStore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tar::{Archive, Builder, EntryType, Header};

const DAEMON_STATE_FILE: &str = "daemon.json";
const DAEMON_LOG_FILE: &str = "daemon.log";
const PROJECT_MARKER_FILE: &str = ".kelson.json";
const KELSONIGNORE_FILE: &str = ".kelsonignore";

/// TTY-aware ANSI color helper that strictly honors `NO_COLOR`, `TERM=dumb`, and `!isatty`.
#[derive(Debug, Clone, Copy)]
pub struct TermStyle {
    color: bool,
}

impl TermStyle {
    pub fn stdout() -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some();
        let dumb = std::env::var("TERM")
            .ok()
            .is_some_and(|t| t.eq_ignore_ascii_case("dumb"));
        Self {
            color: std::io::stdout().is_terminal() && !no_color && !dumb,
        }
    }

    pub fn stderr() -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some();
        let dumb = std::env::var("TERM")
            .ok()
            .is_some_and(|t| t.eq_ignore_ascii_case("dumb"));
        Self {
            color: std::io::stderr().is_terminal() && !no_color && !dumb,
        }
    }

    pub fn color_enabled(self) -> bool {
        self.color
    }

    fn paint(self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub fn bold(self, text: &str) -> String {
        self.paint("1", text)
    }

    pub fn dim(self, text: &str) -> String {
        self.paint("2", text)
    }

    pub fn green(self, text: &str) -> String {
        self.paint("32", text)
    }

    pub fn yellow(self, text: &str) -> String {
        self.paint("33", text)
    }

    pub fn red(self, text: &str) -> String {
        self.paint("31", text)
    }

    pub fn cyan(self, text: &str) -> String {
        self.paint("36", text)
    }

    pub fn blue(self, text: &str) -> String {
        self.paint("34;1", text)
    }

    pub fn status_icon(self, status: &str) -> String {
        match status {
            "ok" => self.green("✓"),
            "warn" => self.yellow("!"),
            _ => self.dim("·"),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DemoOptions {
    pub step: bool,
    pub keep: bool,
    pub json: bool,
    pub data_dir: Option<PathBuf>,
    pub api_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonState {
    pub pid: u32,
    pub addr: String,
    pub url: String,
    pub mcp_url: String,
    pub openapi_url: String,
    pub data_dir: PathBuf,
    pub compute_backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_image: Option<String>,
    pub log_path: PathBuf,
    pub started_at: String,
    pub auth_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectMarker {
    pub workspace_id: String,
    pub branch: String,
    pub head: String,
    pub url: Option<String>,
    pub data_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_image: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct UpOptions {
    pub addr: String,
    pub addr_explicit: bool,
    pub data_dir: Option<PathBuf>,
    pub compute_backend: Option<String>,
    pub docker_image: Option<String>,
    pub pg_url: Option<String>,
    pub pg_pool_size: Option<usize>,
    pub s3_endpoint: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_region: Option<String>,
    pub s3_access_key: Option<String>,
    pub s3_secret_key: Option<String>,
    pub s3_session_token: Option<String>,
    pub s3_cache_dir: Option<PathBuf>,
    pub s3_cache_mb: Option<usize>,
    pub warm_lease_ms: Option<u64>,
    pub fc_bin: Option<PathBuf>,
    pub fc_kernel: Option<PathBuf>,
    pub fc_rootfs: Option<PathBuf>,
    pub ublkd_bin: Option<PathBuf>,
    pub fc_slots: Option<usize>,
    pub fc_vcpu: Option<u32>,
    pub fc_mem_mib: Option<u32>,
    pub fc_vol_size_mb: Option<u64>,
    pub fc_work_dir: Option<PathBuf>,
    pub fc_prefetch_bytes: Option<usize>,
    pub fc_max_dirty_bytes: Option<u64>,
    pub fc_jailer_bin: Option<PathBuf>,
    pub fc_jailer_uid: Option<u32>,
    pub fc_jailer_gid: Option<u32>,
    pub fc_jailer_chroot_base: Option<PathBuf>,
    pub egress_idle_timeout_sec: Option<u64>,
    pub egress_max_tunnel_sec: Option<u64>,
    pub manual_attach_ttl_sec: Option<u64>,
    pub api_key: Option<String>,
    pub preview_domain: Option<String>,
    pub trusted_proxies: Vec<String>,
    pub log_format: Option<String>,
    pub allow_insecure_no_auth: bool,
    pub mcp_profile: Option<String>,
    pub e2b_compat: bool,
}

#[derive(Debug, Clone)]
pub struct InitOptions {
    pub dir: PathBuf,
    pub ws: Option<String>,
    pub branch: String,
    pub url: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub api_key: Option<String>,
    pub no_import: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: &'static str,
    pub detail: String,
    pub hint: Option<String>,
}

/// Expands a leading `~` or `~/` (or `~\` on Windows) using the user's home directory
/// so flags like `--data-dir ~/.kelson/data` never create a literal `./~/` directory.
pub fn expand_tilde(path: &Path) -> PathBuf {
    let Some(s) = path.to_str() else {
        return path.to_path_buf();
    };
    expand_tilde_with_home(s, mcp_install::user_home_dir().ok().as_deref())
}

/// String variant of [`expand_tilde`].
pub fn expand_tilde_str(raw: &str) -> String {
    expand_tilde_with_home(raw, mcp_install::user_home_dir().ok().as_deref())
        .display()
        .to_string()
}

fn expand_tilde_with_home(raw: &str, home: Option<&Path>) -> PathBuf {
    let Some(home) = home else {
        return PathBuf::from(raw);
    };
    if raw == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        return home.join(rest);
    }
    #[cfg(windows)]
    if let Some(rest) = raw.strip_prefix("~\\") {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

/// Normalizes compute backend aliases (`firecracker` -> `firecracker-ublk`).
pub fn normalize_compute_backend(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("firecracker") {
        "firecracker-ublk".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Returns `$KELSON_HOME` if set and non-empty (tilde-expanded), otherwise `~/.kelson`.
pub fn kelson_home_dir() -> Result<PathBuf> {
    if let Some(custom) = std::env::var_os("KELSON_HOME").filter(|v| !v.is_empty()) {
        return Ok(expand_tilde(&PathBuf::from(custom)));
    }
    Ok(mcp_install::user_home_dir()?.join(".kelson"))
}

/// Unified default data directory (`~/.kelson/data`, or `$KELSON_HOME/data`).
pub fn default_data_dir() -> Result<PathBuf> {
    Ok(kelson_home_dir()?.join("data"))
}

/// Resolves the effective data directory with consistent precedence across all CLI subcommands:
/// 1. explicit `--data-dir` (tilde-expanded)
/// 2. `KELSON_DATA_DIR` environment variable (tilde-expanded)
/// 3. `data_dir` recorded in `.kelson.json` (when provided)
/// 4. `~/.kelson/data` (`$KELSON_HOME/data`)
pub fn resolve_data_dir(
    explicit: Option<&Path>,
    marker: Option<&ProjectMarker>,
) -> Result<PathBuf> {
    if let Some(d) = explicit {
        return Ok(expand_tilde(d));
    }
    if let Some(env_dir) = std::env::var_os("KELSON_DATA_DIR").filter(|v| !v.is_empty()) {
        return Ok(expand_tilde(&PathBuf::from(env_dir)));
    }
    if let Some(m_dir) = marker.and_then(|m| m.data_dir.as_deref()) {
        return Ok(expand_tilde(m_dir));
    }
    default_data_dir()
}

#[cfg(not(test))]
fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

#[cfg(test)]
fn non_empty_env(_name: &str) -> Option<String> {
    None
}

/// Builds a local-fallback [`AppConfig`] that honors `KELSON_PG_URL` and `KELSON_S3_*`
/// environment variables so `kelson init`/`pull`/`push`/`diff`/`gc`/`audit verify`
/// always target the same storage backend as `kelson ws`.
pub(crate) fn local_app_config(data_dir: PathBuf) -> AppConfig {
    AppConfig {
        data_dir,
        pg_url: non_empty_env("KELSON_PG_URL"),
        s3_endpoint: non_empty_env("KELSON_S3_ENDPOINT"),
        s3_bucket: non_empty_env("KELSON_S3_BUCKET"),
        s3_region: non_empty_env("KELSON_S3_REGION"),
        s3_access_key: non_empty_env("KELSON_S3_ACCESS_KEY"),
        s3_secret_key: non_empty_env("KELSON_S3_SECRET_KEY"),
        s3_session_token: non_empty_env("KELSON_S3_SESSION_TOKEN"),
        ..Default::default()
    }
}

/// Resolves the directory storing `daemon.json` and `daemon.log`:
/// 1. explicit `--data-dir` (tilde-expanded)
/// 2. `KELSON_DATA_DIR` environment variable (tilde-expanded)
/// 3. `$KELSON_HOME` or `~/.kelson` when neither is set
pub fn daemon_runtime_dir_for(explicit_data_dir: Option<&Path>) -> Result<PathBuf> {
    if let Some(d) = explicit_data_dir {
        return Ok(expand_tilde(d));
    }
    if let Some(env_dir) = std::env::var_os("KELSON_DATA_DIR").filter(|v| !v.is_empty()) {
        return Ok(expand_tilde(&PathBuf::from(env_dir)));
    }
    kelson_home_dir()
}

pub fn daemon_state_path_for(explicit_data_dir: Option<&Path>) -> Result<PathBuf> {
    Ok(daemon_runtime_dir_for(explicit_data_dir)?.join(DAEMON_STATE_FILE))
}

pub fn daemon_state_path() -> Result<PathBuf> {
    daemon_state_path_for(None)
}

pub fn read_daemon_state_for(explicit_data_dir: Option<&Path>) -> Result<DaemonState> {
    let path = daemon_state_path_for(explicit_data_dir)?;
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("no daemon state at {}", path.display()))?;
    serde_json::from_str(&raw)
        .with_context(|| format!("invalid daemon state at {}", path.display()))
}

pub fn read_daemon_state() -> Result<DaemonState> {
    read_daemon_state_for(None)
}

/// Walks up parent directories starting from `start` to locate `.kelson.json`.
pub fn load_project_marker_from(start: &Path) -> Option<(PathBuf, ProjectMarker)> {
    let mut dir = if start.is_file() {
        start.parent()?.to_path_buf()
    } else {
        start.to_path_buf()
    };
    if let Ok(canon) = std::fs::canonicalize(&dir) {
        dir = canon;
    }
    loop {
        let candidate = dir.join(PROJECT_MARKER_FILE);
        if let Ok(raw) = std::fs::read_to_string(&candidate)
            && let Ok(marker) = serde_json::from_str::<ProjectMarker>(&raw)
        {
            return Some((dir, marker));
        }
        if !dir.pop() {
            return None;
        }
    }
}

/// Walks up parent directories from the current working directory to locate `.kelson.json`.
pub fn load_project_marker_with_root() -> Option<(PathBuf, ProjectMarker)> {
    let cwd = std::env::current_dir().ok()?;
    load_project_marker_from(&cwd)
}

/// Loads `.kelson.json` from the current working directory or any ancestor directory.
pub fn load_project_marker() -> Option<ProjectMarker> {
    load_project_marker_with_root().map(|(_, m)| m)
}

fn paths_refer_to_same_dir(a: &Path, b: &Path) -> bool {
    let ea = expand_tilde(a);
    let eb = expand_tilde(b);
    if ea == eb {
        return true;
    }
    match (std::fs::canonicalize(&ea), std::fs::canonicalize(&eb)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn daemon_pid_alive(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    #[cfg(unix)]
    {
        unix_pid_alive(pid)
    }
    #[cfg(not(unix))]
    {
        pid_looks_like_kelson(pid)
    }
}

/// Returns `true` when `url` targets a loopback host (`localhost`, `127.0.0.1`, `[::1]`, etc.).
///
/// Uses `reqwest::Url::parse` (the exact WHATWG parser used by `reqwest` when sending requests)
/// and rejects any URL containing userinfo (`user@host` / `user:pass@host`) so parser
/// differentials like `https://evil.com\@127.0.0.1:8080` can never leak `KELSON_API_KEY`.
pub fn url_is_loopback(url: &str) -> bool {
    let trimmed = url.trim();
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https" | "ws" | "wss") {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(host_raw) = parsed.host_str() else {
        return false;
    };
    let host = host_raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_raw);
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Only attaches an implicit `KELSON_API_KEY` when the server URL was explicitly specified
/// (`--url` or `KELSON_URL`) or points to a local loopback address, preventing credential
/// leakage to untrusted remote URLs embedded in a cloned repo's `.kelson.json`.
pub fn effective_api_key_for_url<'a>(
    url: &str,
    url_is_explicit: bool,
    api_key: Option<&'a str>,
) -> Option<&'a str> {
    if url_is_explicit || url_is_loopback(url) {
        api_key
    } else {
        None
    }
}

/// Resolves a live HTTP server URL to route CLI commands against when a daemon or explicit URL
/// is active for the same data directory; returns `None` to fall back cleanly to local storage.
pub async fn resolve_daemon_url(
    explicit_url: Option<&str>,
    explicit_data_dir: Option<&Path>,
    effective_data_dir: &Path,
    marker: Option<&ProjectMarker>,
    api_key: Option<&str>,
) -> Option<String> {
    if let Some(u) = explicit_url.filter(|s| !s.trim().is_empty()) {
        return Some(u.trim().trim_end_matches('/').to_string());
    }
    if let Ok(env_url) = std::env::var("KELSON_URL")
        && !env_url.trim().is_empty()
    {
        return Some(env_url.trim().trim_end_matches('/').to_string());
    }
    if explicit_data_dir.is_none()
        && let Some(m_url) = marker
            .and_then(|m| m.url.as_deref())
            .filter(|s| !s.trim().is_empty())
    {
        let probe_key = effective_api_key_for_url(m_url, false, api_key);
        if probe_health(m_url, probe_key, Duration::from_millis(500))
            .await
            .is_some()
        {
            return Some(m_url.trim().trim_end_matches('/').to_string());
        }
    }
    if let Ok(state) = read_daemon_state_for(explicit_data_dir)
        && daemon_pid_alive(state.pid)
        && paths_refer_to_same_dir(&state.data_dir, effective_data_dir)
    {
        let probe_key = effective_api_key_for_url(&state.url, false, api_key);
        if probe_health(&state.url, probe_key, Duration::from_millis(500))
            .await
            .is_some()
        {
            return Some(state.url.trim_end_matches('/').to_string());
        }
    }
    None
}

fn set_private_dir_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn set_private_file_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn write_daemon_state_in(dir: &Path, state: &DaemonState) -> Result<()> {
    use std::io::Write;
    std::fs::create_dir_all(dir)?;
    set_private_dir_perms(dir);
    let target = dir.join(DAEMON_STATE_FILE);
    let body = format!("{}\n", serde_json::to_string_pretty(state)?);
    let mut tmp = tempfile::NamedTempFile::new_in(dir)
        .with_context(|| format!("failed to create temp file in {}", dir.display()))?;
    tmp.write_all(body.as_bytes())?;
    tmp.flush()?;
    set_private_file_perms(tmp.path());
    tmp.persist(&target)
        .map_err(|e| anyhow::anyhow!("failed to persist {}: {}", target.display(), e.error))?;
    set_private_file_perms(&target);
    Ok(())
}

fn client_http_url_from_bind_addr(addr: &str) -> String {
    let normalized = if let Some(port) = addr.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{port}")
    } else if let Some(port) = addr.strip_prefix("[::]:") {
        format!("[::1]:{port}")
    } else {
        addr.to_string()
    };
    format!("http://{normalized}")
}

fn tool_exists_in_path_or_dirs(name: &str, extra_dirs: &[&str]) -> Option<PathBuf> {
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
            #[cfg(windows)]
            {
                let exe = dir.join(format!("{name}.exe"));
                if exe.is_file() {
                    return Some(exe);
                }
            }
        }
    }
    for dir in extra_dirs {
        let cand = Path::new(dir).join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn docker_available(timeout: Duration) -> bool {
    let Some(docker) = tool_exists_in_path_or_dirs("docker", &[]) else {
        return false;
    };
    let Ok(mut child) = Command::new(docker)
        .args(["info", "--format", "{{.ServerVersion}}"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

pub const DEFAULT_DOCKER_IMAGE: &str = "alpine:3.21";

fn docker_image_locally_available(image: &str, timeout: Duration) -> bool {
    let Some(docker) = tool_exists_in_path_or_dirs("docker", &[]) else {
        return false;
    };
    let Ok(mut child) = Command::new(docker)
        .args(["image", "inspect", image])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

fn firecracker_prereqs_ready(
    fc_bin: Option<&Path>,
    fc_kernel: Option<&Path>,
    fc_rootfs: Option<&Path>,
    ublkd_bin: Option<&Path>,
) -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    if !kelson_compute::has_kvm() {
        return false;
    }
    let ublk_ok = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/ublk-control")
        .is_ok();
    if !ublk_ok {
        return false;
    }
    let has_fc = fc_bin
        .map(Path::is_file)
        .unwrap_or_else(|| tool_exists_in_path_or_dirs("firecracker", &[]).is_some());
    let has_kernel = fc_kernel.is_some_and(Path::is_file);
    let has_rootfs = fc_rootfs.is_some_and(Path::is_file);
    let has_ublkd = ublkd_bin
        .map(Path::is_file)
        .unwrap_or_else(|| tool_exists_in_path_or_dirs("kelson-ublkd", &[]).is_some());
    has_fc && has_kernel && has_rootfs && has_ublkd
}

/// Picks the best available compute backend (`firecracker-ublk` -> `docker` -> `local`).
pub fn detect_best_backend(
    fc_bin: Option<&Path>,
    fc_kernel: Option<&Path>,
    fc_rootfs: Option<&Path>,
    ublkd_bin: Option<&Path>,
) -> &'static str {
    if firecracker_prereqs_ready(fc_bin, fc_kernel, fc_rootfs, ublkd_bin) {
        "firecracker-ublk"
    } else if docker_available(Duration::from_secs(2)) {
        "docker"
    } else {
        "local"
    }
}

async fn probe_health(url: &str, api_key: Option<&str>, timeout: Duration) -> Option<Value> {
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()?;
    let mut req = client.get(format!("{}/health", url.trim_end_matches('/')));
    if let Some(key) = api_key {
        req = req.bearer_auth(key);
    }
    let resp = req.send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let v = resp.json::<Value>().await.ok()?;
    if v.get("status").and_then(Value::as_str) != Some("ok") {
        return None;
    }
    if !v.get("auth_enabled").is_some_and(Value::is_boolean) {
        return None;
    }
    Some(v)
}

/// Formats a reqwest transport error into an actionable CLI diagnostic.
pub fn format_reqwest_error(err: reqwest::Error, base_url: &str, ctx: &str) -> anyhow::Error {
    if err.is_connect() {
        anyhow::anyhow!(
            "{ctx}: Kelson daemon is not reachable at {base_url} — run `kelson up` or check `KELSON_URL` ({err})"
        )
    } else if err.is_timeout() {
        anyhow::anyhow!(
            "{ctx}: request to {base_url} timed out — check daemon health with `kelson status` ({err})"
        )
    } else {
        anyhow::anyhow!("{ctx}: HTTP request to {base_url} failed: {err}")
    }
}

/// Formats an HTTP error response into a clean, actionable CLI diagnostic without leaking raw JSON blobs
/// or internal object paths.
pub fn format_http_status_error(
    status: reqwest::StatusCode,
    body: &str,
    base_url: &str,
    ctx: &str,
) -> anyhow::Error {
    let parsed_msg = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("error")
                .or_else(|| v.get("message"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| body.trim().to_string());
    let clean_msg = if status == reqwest::StatusCode::NOT_FOUND
        && parsed_msg.contains("object ws/")
        && parsed_msg.contains("/branches/")
    {
        "workspace or branch not found (check `--ws` / `--branch` or run `kelson ws create`)"
            .to_string()
    } else if parsed_msg.is_empty() {
        status
            .canonical_reason()
            .unwrap_or("request failed")
            .to_string()
    } else {
        parsed_msg
    };

    if status == reqwest::StatusCode::UNAUTHORIZED {
        anyhow::anyhow!(
            "{ctx}: authentication required (HTTP 401 from {base_url}) — set `KELSON_API_KEY` or pass `--api-key`"
        )
    } else if status == reqwest::StatusCode::FORBIDDEN {
        anyhow::anyhow!("{ctx}: permission denied (HTTP 403 from {base_url}): {clean_msg}")
    } else {
        anyhow::anyhow!("{ctx}: HTTP {status} from {base_url}: {clean_msg}")
    }
}

fn read_log_tail(path: &Path, max_lines: usize) -> String {
    let Ok(content) = std::fs::read_to_string(path) else {
        return String::new();
    };
    let lines: Vec<&str> = content.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

/// Starts a detached `kelson serve` daemon and waits for `/health` readiness.
pub async fn cmd_up(opts: UpOptions) -> Result<()> {
    let runtime_dir = daemon_runtime_dir_for(opts.data_dir.as_deref())?;
    std::fs::create_dir_all(&runtime_dir)?;
    set_private_dir_perms(&runtime_dir);

    if let Ok(existing) = read_daemon_state_for(opts.data_dir.as_deref())
        && probe_health(
            &existing.url,
            opts.api_key.as_deref(),
            Duration::from_secs(1),
        )
        .await
        .is_some()
    {
        let mut mismatches = Vec::new();
        if opts.addr_explicit && opts.addr != existing.addr {
            mismatches.push(format!(
                "addr (running={}, requested={})",
                existing.addr, opts.addr
            ));
        }
        if let Some(ref req_backend) = opts.compute_backend {
            let norm = normalize_compute_backend(req_backend);
            if norm != "auto" && norm != existing.compute_backend {
                mismatches.push(format!(
                    "backend (running={}, requested={})",
                    existing.compute_backend, norm
                ));
            }
        }
        let req_auth = opts.api_key.is_some();
        if req_auth != existing.auth_enabled {
            mismatches.push(format!(
                "auth (running={}, requested={})",
                existing.auth_enabled, req_auth
            ));
        }
        if !mismatches.is_empty() {
            eprintln!(
                "warning: daemon is already running with different settings ({}); run `kelson down` first to apply changes",
                mismatches.join(", ")
            );
        }
        println!(
            "Kelson daemon is already running (pid={}, backend={})\n  Console: {}/\n  HTTP:    {}\n  MCP:     {}\n  OpenAPI: {}\n  Logs:    {}",
            existing.pid,
            existing.compute_backend,
            existing.url.trim_end_matches('/'),
            existing.url,
            existing.mcp_url,
            existing.openapi_url,
            existing.log_path.display()
        );
        return Ok(());
    }

    let data_dir = resolve_data_dir(opts.data_dir.as_deref(), None)?;
    std::fs::create_dir_all(&data_dir)?;
    set_private_dir_perms(&data_dir);

    let fc_bin = opts.fc_bin.as_deref().map(expand_tilde);
    let fc_kernel = opts.fc_kernel.as_deref().map(expand_tilde);
    let fc_rootfs = opts.fc_rootfs.as_deref().map(expand_tilde);
    let ublkd_bin = opts.ublkd_bin.as_deref().map(expand_tilde);
    let fc_work_dir = opts.fc_work_dir.as_deref().map(expand_tilde);
    let s3_cache_dir = opts.s3_cache_dir.as_deref().map(expand_tilde);

    let resolved_backend = match opts.compute_backend.as_deref().map(str::trim) {
        None | Some("") | Some("auto") => detect_best_backend(
            fc_bin.as_deref(),
            fc_kernel.as_deref(),
            fc_rootfs.as_deref(),
            ublkd_bin.as_deref(),
        )
        .to_string(),
        Some(explicit) => normalize_compute_backend(explicit),
    };

    let log_path = runtime_dir.join(DAEMON_LOG_FILE);
    let mut log_opts = std::fs::OpenOptions::new();
    log_opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        log_opts.mode(0o600);
    }
    let log_file = log_opts
        .open(&log_path)
        .with_context(|| format!("failed to open daemon log {}", log_path.display()))?;
    set_private_file_perms(&log_path);
    let log_err = log_file.try_clone()?;

    let exe = std::env::current_exe().context("failed to locate current kelson binary")?;
    let mut cmd = Command::new(exe);
    // Global flags first, then `serve`, then server-scoped flags.
    cmd.arg("--data-dir").arg(&data_dir);
    if let Some(ref v) = opts.log_format {
        cmd.arg("--log-format").arg(v);
    }
    cmd.arg("serve")
        .arg("--addr")
        .arg(&opts.addr)
        .arg("--compute-backend")
        .arg(&resolved_backend);

    if let Some(ref v) = opts.docker_image {
        cmd.arg("--docker-image").arg(v);
    }
    // Pass credentials and connection URLs via environment variables so they stay off argv.
    if let Some(ref v) = opts.pg_url {
        cmd.env("KELSON_PG_URL", v);
    }
    if let Some(v) = opts.pg_pool_size {
        cmd.arg("--pg-pool-size").arg(v.to_string());
    }
    if let Some(ref v) = opts.s3_endpoint {
        cmd.arg("--s3-endpoint").arg(v);
    }
    if let Some(ref v) = opts.s3_bucket {
        cmd.arg("--s3-bucket").arg(v);
    }
    if let Some(ref v) = opts.s3_region {
        cmd.arg("--s3-region").arg(v);
    }
    if let Some(ref v) = opts.s3_access_key {
        cmd.env("KELSON_S3_ACCESS_KEY", v);
    }
    if let Some(ref v) = opts.s3_secret_key {
        cmd.env("KELSON_S3_SECRET_KEY", v);
    }
    if let Some(ref v) = s3_cache_dir {
        cmd.arg("--s3-cache-dir").arg(v);
    }
    if let Some(v) = opts.s3_cache_mb {
        cmd.arg("--s3-cache-mb").arg(v.to_string());
    }
    if let Some(v) = opts.warm_lease_ms {
        cmd.arg("--warm-lease-ms").arg(v.to_string());
    }
    if let Some(ref v) = fc_bin {
        cmd.arg("--fc-bin").arg(v);
    }
    if let Some(ref v) = fc_kernel {
        cmd.arg("--fc-kernel").arg(v);
    }
    if let Some(ref v) = fc_rootfs {
        cmd.arg("--fc-rootfs").arg(v);
    }
    if let Some(ref v) = ublkd_bin {
        cmd.arg("--ublkd-bin").arg(v);
    }
    if let Some(v) = opts.fc_slots {
        cmd.arg("--fc-slots").arg(v.to_string());
    }
    if let Some(v) = opts.fc_vcpu {
        cmd.arg("--fc-vcpu").arg(v.to_string());
    }
    if let Some(v) = opts.fc_mem_mib {
        cmd.arg("--fc-mem-mib").arg(v.to_string());
    }
    if let Some(v) = opts.fc_vol_size_mb {
        cmd.arg("--fc-vol-size-mb").arg(v.to_string());
    }
    if let Some(ref v) = fc_work_dir {
        cmd.arg("--fc-work-dir").arg(v);
    }
    if let Some(v) = opts.fc_prefetch_bytes {
        cmd.arg("--fc-prefetch-bytes").arg(v.to_string());
    }
    if let Some(v) = opts.fc_max_dirty_bytes {
        cmd.arg("--fc-max-dirty-bytes").arg(v.to_string());
    }
    if let Some(ref v) = opts.fc_jailer_bin {
        cmd.arg("--fc-jailer-bin").arg(expand_tilde(v));
    }
    if let Some(v) = opts.fc_jailer_uid {
        cmd.arg("--fc-jailer-uid").arg(v.to_string());
    }
    if let Some(v) = opts.fc_jailer_gid {
        cmd.arg("--fc-jailer-gid").arg(v.to_string());
    }
    if let Some(ref v) = opts.fc_jailer_chroot_base {
        cmd.arg("--fc-jailer-chroot-base").arg(expand_tilde(v));
    }
    if let Some(v) = opts.egress_idle_timeout_sec {
        cmd.arg("--egress-idle-timeout-sec").arg(v.to_string());
    }
    if let Some(v) = opts.egress_max_tunnel_sec {
        cmd.arg("--egress-max-tunnel-sec").arg(v.to_string());
    }
    if let Some(v) = opts.manual_attach_ttl_sec {
        cmd.arg("--manual-attach-ttl-sec").arg(v.to_string());
    }
    if let Some(ref v) = opts.s3_session_token {
        cmd.env("KELSON_S3_SESSION_TOKEN", v);
    }
    if let Some(ref v) = opts.preview_domain {
        cmd.arg("--preview-domain").arg(v);
    }
    if !opts.trusted_proxies.is_empty() {
        cmd.arg("--trusted-proxies")
            .arg(opts.trusted_proxies.join(","));
    }
    let auth_enabled = opts.api_key.is_some();
    if let Some(ref key) = opts.api_key {
        cmd.env("KELSON_API_KEY", key);
    }
    if opts.allow_insecure_no_auth {
        cmd.arg("--allow-insecure-no-auth");
    }
    if let Some(ref profile) = opts.mcp_profile {
        cmd.arg("--mcp-profile").arg(profile);
    }
    if opts.e2b_compat {
        cmd.arg("--e2b-compat");
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        cmd.creation_flags(0x0000_0008 | 0x0000_0200);
    }

    let auto_selected = matches!(
        opts.compute_backend.as_deref().map(str::trim),
        None | Some("") | Some("auto")
    );
    let startup_started = Instant::now();
    let mut child = cmd
        .spawn()
        .context("failed to spawn detached kelson daemon")?;
    let pid = child.id();
    let url = client_http_url_from_bind_addr(&opts.addr);
    let mcp_url = format!("{url}/mcp");
    let openapi_url = format!("{url}/openapi.json");

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = child.try_wait()? {
            let tail = read_log_tail(&log_path, 25);
            bail!(
                "kelson daemon exited early with {status}\nLog ({}):\n{tail}",
                log_path.display()
            );
        }
        if probe_health(&url, opts.api_key.as_deref(), Duration::from_millis(400))
            .await
            .is_some()
        {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let tail = read_log_tail(&log_path, 25);
            bail!(
                "timed out waiting for kelson daemon health at {url}/health\nLog ({}):\n{tail}",
                log_path.display()
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let ready_ms = startup_started.elapsed().as_millis();

    let effective_docker_image = opts
        .docker_image
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_DOCKER_IMAGE);

    let state = DaemonState {
        pid,
        addr: opts.addr,
        url: url.clone(),
        mcp_url: mcp_url.clone(),
        openapi_url: openapi_url.clone(),
        data_dir,
        compute_backend: resolved_backend.clone(),
        docker_image: (resolved_backend == "docker").then(|| effective_docker_image.to_string()),
        log_path: log_path.clone(),
        started_at: Utc::now().to_rfc3339(),
        auth_enabled,
    };
    write_daemon_state_in(&runtime_dir, &state)?;

    let style = TermStyle::stdout();
    println!(
        "{} Kelson daemon started (pid={pid}, backend={resolved_backend}, auth={auth_enabled}, ready in {ready_ms} ms)\n\
         \x20 Console: {url}/\n\
         \x20 HTTP:    {url}\n\
         \x20 MCP:     {mcp_url}\n\
         \x20 OpenAPI: {openapi_url}\n\
         \x20 Logs:    {}",
        style.status_icon("ok"),
        log_path.display()
    );
    if resolved_backend == "docker" {
        println!(
            "  Backend: docker (image: {effective_docker_image}; override with --docker-image or kelson run --image)"
        );
    } else if resolved_backend == "local" {
        let mode_note = if auto_selected {
            "auto-selected unsandboxed `local` compute backend (Docker and Firecracker+ublk were not detected)."
        } else {
            "running with unsandboxed `local` compute backend (commands execute on host)."
        };
        println!(
            "  {} {mode_note} Start Docker or run `kelson setup firecracker` for kernel/container isolation.",
            style.status_icon("warn")
        );
    }
    println!(
        "\nNext steps:\n\
         \x20 kelson run -- <cmd>                     # run a command in an isolated CoW branch (zero .kelson.json)\n\
         \x20 kelson fork -n 4 -- <cmd>               # run 4 parallel branches, then `kelson diff` / `kelson apply`\n\
         \x20 kelson mcp install all --with-skill     # wire Claude Code, Codex, Grok Build, Antigravity, +7 clients\n\
         \x20 kelson demo                             # 15-second interactive walkthrough"
    );
    Ok(())
}

/// Formats a crisp recovery hint when a command exits with 127 (command not found) inside Docker.
pub fn format_docker_exit_127_hint(image: Option<&str>) -> String {
    let img = image
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_DOCKER_IMAGE);
    format!(
        "hint: command not found (exit 127) in Docker image `{img}`. Retry with a fuller image: `kelson run --image python:3.12-slim -- ...`, `--image node:22-slim`, or `--image rust:1-bookworm` (or configure `kelson up --docker-image <image>`)."
    )
}

/// Prints a Docker image recovery hint to stderr when `exit_code == 127` on the Docker backend.
pub fn maybe_print_docker_exit_127_hint(
    exit_code: i32,
    backend_is_docker: bool,
    image: Option<&str>,
) {
    if exit_code == 127 && backend_is_docker {
        eprintln!("{}", format_docker_exit_127_hint(image));
    }
}

/// Returns `(is_docker, configured_docker_image)` for the local daemon if it matches `base_url`.
pub fn active_daemon_docker_info(base_url: &str) -> (bool, Option<String>) {
    let norm = base_url.trim_end_matches('/');
    if let Ok(d) = read_daemon_state()
        && d.url.trim_end_matches('/') == norm
    {
        return (d.compute_backend == "docker", d.docker_image);
    }
    (false, None)
}

/// Resolves the compute backend name reported by `base_url` via `daemon.json`
/// or a quick `GET {base_url}/health` probe.
pub async fn resolve_server_backend(base_url: &str, api_key: Option<&str>) -> Option<String> {
    let norm = base_url.trim_end_matches('/');
    if let Ok(d) = read_daemon_state()
        && d.url.trim_end_matches('/') == norm
        && !d.compute_backend.trim().is_empty()
    {
        return Some(d.compute_backend);
    }
    probe_health(norm, api_key, Duration::from_millis(500))
        .await
        .and_then(|h| {
            h.get("compute_backend")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
        })
}

/// Resolves `(is_docker, configured_docker_image)` for `base_url`, checking `daemon.json`
/// first and falling back to a quick `GET {base_url}/health` probe (500ms timeout) so Docker
/// exit-127 recovery hints also trigger against `kelson serve --compute-backend docker` and `--url`.
pub async fn resolve_server_docker_info(
    base_url: &str,
    api_key: Option<&str>,
) -> (bool, Option<String>) {
    let norm = base_url.trim_end_matches('/');
    if let Ok(d) = read_daemon_state()
        && d.url.trim_end_matches('/') == norm
    {
        return (d.compute_backend == "docker", d.docker_image);
    }
    if let Some(health) = probe_health(norm, api_key, Duration::from_millis(500)).await {
        let is_docker = health
            .get("compute_backend")
            .and_then(Value::as_str)
            .is_some_and(|b| b.eq_ignore_ascii_case("docker"));
        let img = health
            .get("docker_image")
            .and_then(Value::as_str)
            .map(str::to_string);
        return (is_docker, img);
    }
    (false, None)
}

/// Reports daemon health and runtime metrics, returning `Ok(true)` if running or `Ok(false)` if
/// stopped/unreachable (so callers can exit non-zero cleanly without polluting `--json` stderr).
pub async fn cmd_status(
    url_opt: Option<String>,
    api_key: Option<String>,
    json_out: bool,
) -> Result<bool> {
    cmd_status_with_data_dir(url_opt, api_key, json_out, None).await
}

/// Reports daemon health and runtime metrics, respecting an explicit `--data-dir` override when
/// locating `daemon.json`.
pub async fn cmd_status_with_data_dir(
    url_opt: Option<String>,
    api_key: Option<String>,
    json_out: bool,
    explicit_data_dir: Option<&Path>,
) -> Result<bool> {
    let daemon = read_daemon_state_for(explicit_data_dir).ok();
    let marker = load_project_marker();
    let explicit_url = url_opt.filter(|s| !s.trim().is_empty()).or_else(|| {
        std::env::var("KELSON_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
    });
    let url_is_explicit = explicit_url.is_some();
    let url = explicit_url
        .or_else(|| marker.as_ref().and_then(|m| m.url.clone()))
        .or_else(|| daemon.as_ref().map(|d| d.url.clone()))
        .unwrap_or_else(|| "http://127.0.0.1:8080".to_string());
    let eff_key = effective_api_key_for_url(&url, url_is_explicit, api_key.as_deref());

    let Some(health) = probe_health(&url, eff_key, Duration::from_secs(2)).await else {
        let payload = serde_json::json!({
            "running": false,
            "url": url,
            "pid": daemon.as_ref().map(|d| d.pid),
        });
        if json_out {
            println!("{}", serde_json::to_string_pretty(&payload)?);
        } else {
            println!(
                "Kelson daemon is not running (checked {url}/health). Run `kelson up` to start it."
            );
        }
        return Ok(false);
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let base_trimmed = url.trim_end_matches('/');
    let mut req = client.get(format!("{base_trimmed}/metrics"));
    if let Some(key) = eff_key {
        req = req.bearer_auth(key);
    }
    let (metrics, metrics_auth_hint) = match req.send().await {
        Ok(r) if r.status().is_success() => (r.json::<Value>().await.ok(), false),
        Ok(r)
            if r.status() == reqwest::StatusCode::UNAUTHORIZED
                || r.status() == reqwest::StatusCode::FORBIDDEN =>
        {
            (None, true)
        }
        _ => (None, false),
    };

    let mut ws_req = client.get(format!("{base_trimmed}/workspaces"));
    if let Some(key) = eff_key {
        ws_req = ws_req.bearer_auth(key);
    }
    let workspace_count: Option<usize> = match ws_req.send().await {
        Ok(r) if r.status().is_success() => r
            .json::<Value>()
            .await
            .ok()
            .and_then(|v| v["workspaces"].as_array().map(Vec::len)),
        _ => None,
    };

    let payload = serde_json::json!({
        "running": true,
        "url": url,
        "console_url": format!("{base_trimmed}/"),
        "mcp_url": format!("{base_trimmed}/mcp"),
        "openapi_url": format!("{base_trimmed}/openapi.json"),
        "pid": daemon.as_ref().map(|d| d.pid),
        "data_dir": daemon.as_ref().map(|d| d.data_dir.display().to_string()),
        "log_path": daemon.as_ref().map(|d| d.log_path.display().to_string()),
        "workspace_count": workspace_count,
        "health": health,
        "metrics": metrics,
    });
    if json_out {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        let style = TermStyle::stdout();
        println!(
            "{} Kelson daemon: running (pid={})\n  Console: {base_trimmed}/\n  HTTP:    {url}\n  MCP:     {base_trimmed}/mcp\n  Backend: {}\n  Store:   {} / {}\n  Auth:    {}",
            style.status_icon("ok"),
            daemon
                .as_ref()
                .map(|d| d.pid.to_string())
                .unwrap_or_else(|| "external".to_string()),
            health["compute_backend"].as_str().unwrap_or("locked"),
            health["head_store"].as_str().unwrap_or("locked"),
            health["object_store"].as_str().unwrap_or("locked"),
            health["auth_enabled"].as_bool().unwrap_or(false),
        );
        if let Some(count) = workspace_count {
            println!("  Workspaces: {count}");
        }
        if let Some(m) = metrics {
            let ratio_pct = m["read_without_vm_ratio"].as_f64().unwrap_or(1.0) * 100.0;
            println!(
                "  Metrics: offline_ops={} compute_execs={} zero_vm_ratio={ratio_pct:.1}% warm_hits={} warm_misses={} active_leases={}",
                m["offline_ops"].as_u64().unwrap_or(0),
                m["compute_execs"].as_u64().unwrap_or(0),
                m["warm_lease_hits"].as_u64().unwrap_or(0),
                m["warm_lease_misses"].as_u64().unwrap_or(0),
                m["active_warm_leases"].as_u64().unwrap_or(0),
            );
        } else if metrics_auth_hint {
            println!("  Metrics: unauthorized (pass --api-key or set KELSON_API_KEY)");
        }
    }
    Ok(true)
}

#[cfg(unix)]
fn unix_pid_alive(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn pid_looks_like_kelson(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) {
            let text = String::from_utf8_lossy(&cmdline);
            return text.contains("kelson");
        }
        false
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let Ok(out) = Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "comm="])
            .output()
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        String::from_utf8_lossy(&out.stdout)
            .to_ascii_lowercase()
            .contains("kelson")
    }
    #[cfg(windows)]
    {
        let Ok(out) = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .output()
        else {
            return false;
        };
        String::from_utf8_lossy(&out.stdout)
            .to_ascii_lowercase()
            .contains("kelson")
    }
}

/// Returns `true` only when `~/.kelson/daemon.json` exists AND its recorded PID is still alive
/// and belongs to a `kelson` process (avoiding false positives from stale `daemon.json` files).
pub fn is_local_daemon_running() -> bool {
    is_local_daemon_running_for(None)
}

/// Returns `true` only when `<data_dir>/daemon.json` (respecting `--data-dir` / `KELSON_DATA_DIR`)
/// exists AND its recorded PID is still alive and belongs to a `kelson` process.
pub fn is_local_daemon_running_for(explicit_data_dir: Option<&Path>) -> bool {
    let Ok(state) = read_daemon_state_for(explicit_data_dir) else {
        return false;
    };
    is_daemon_pid_alive(state.pid)
}

fn is_daemon_pid_alive(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    #[cfg(unix)]
    {
        unix_pid_alive(pid) && pid_looks_like_kelson(pid)
    }
    #[cfg(not(unix))]
    {
        pid_looks_like_kelson(pid)
    }
}

/// Gracefully stops the background daemon recorded in `daemon.json`.
pub async fn cmd_down() -> Result<()> {
    cmd_down_with_data_dir(None).await
}

/// Gracefully stops the background daemon recorded in `daemon.json`, respecting an explicit
/// `--data-dir` override.
pub async fn cmd_down_with_data_dir(explicit_data_dir: Option<&Path>) -> Result<()> {
    let state_path = daemon_state_path_for(explicit_data_dir)?;
    if !state_path.exists() {
        println!("Kelson daemon is not running.");
        return Ok(());
    }
    let state = match read_daemon_state_for(explicit_data_dir) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("warning: removing corrupt daemon state file ({err})");
            let _ = std::fs::remove_file(&state_path);
            return Ok(());
        }
    };

    if state.pid <= 1 {
        eprintln!(
            "warning: refusing to signal invalid pid {}; removing stale {}",
            state.pid,
            state_path.display()
        );
        let _ = std::fs::remove_file(&state_path);
        return Ok(());
    }

    #[cfg(unix)]
    {
        if unix_pid_alive(state.pid) {
            if !pid_looks_like_kelson(state.pid) {
                eprintln!(
                    "warning: pid {} does not appear to be a kelson process; leaving it running and removing stale {}",
                    state.pid,
                    state_path.display()
                );
                let _ = std::fs::remove_file(&state_path);
                return Ok(());
            }
            let target_pgid = {
                let p = state.pid as libc::pid_t;
                let pgid = unsafe { libc::getpgid(p) };
                if pgid == p { -p } else { p }
            };
            unsafe {
                libc::kill(target_pgid, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if !unix_pid_alive(state.pid) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if unix_pid_alive(state.pid) && pid_looks_like_kelson(state.pid) {
                unsafe {
                    libc::kill(target_pgid, libc::SIGKILL);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    #[cfg(windows)]
    {
        if pid_looks_like_kelson(state.pid) {
            let _ = Command::new("taskkill")
                .args(["/PID", &state.pid.to_string(), "/T", "/F"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        } else {
            eprintln!(
                "warning: pid {} does not appear to be a kelson process; removing stale {}",
                state.pid,
                state_path.display()
            );
        }
    }

    let _ = std::fs::remove_file(&state_path);
    println!("Stopped Kelson daemon (pid={}).", state.pid);
    Ok(())
}

fn daemon_bind_addr_from_url(url: &str) -> String {
    let stripped = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))
        .unwrap_or(url.trim());
    let host_port = stripped.split('/').next().unwrap_or("127.0.0.1:8080");
    if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:8080")
    }
}

async fn doctor_daemon_checks(
    explicit_data_dir: Option<&Path>,
) -> (Option<DaemonState>, bool, DoctorCheck, DoctorCheck) {
    let daemon_state = read_daemon_state_for(explicit_data_dir).ok();
    let daemon_url = daemon_state
        .as_ref()
        .map(|d| d.url.clone())
        .unwrap_or_else(|| "http://127.0.0.1:8080".to_string());
    let daemon_alive = probe_health(&daemon_url, None, Duration::from_secs(1))
        .await
        .is_some();
    let daemon_check = DoctorCheck {
        name: "daemon".into(),
        status: if daemon_alive { "ok" } else { "info" },
        detail: if daemon_alive {
            format!("running at {daemon_url}")
        } else {
            "not running".into()
        },
        hint: (!daemon_alive).then(|| "Run `kelson up` to start the background daemon.".into()),
    };

    let probe_addr = daemon_state
        .as_ref()
        .map(|d| d.addr.clone())
        .unwrap_or_else(|| daemon_bind_addr_from_url(&daemon_url));
    let port_free = std::net::TcpListener::bind(&probe_addr).is_ok();
    let port_check = DoctorCheck {
        name: "daemon_port".into(),
        status: if port_free || daemon_alive {
            "ok"
        } else {
            "warn"
        },
        detail: if port_free {
            format!("{probe_addr} available")
        } else if daemon_alive {
            format!("{probe_addr} in use by active Kelson daemon")
        } else {
            format!("{probe_addr} already in use")
        },
        hint: (!port_free && !daemon_alive)
            .then(|| "Pass `kelson up --addr 127.0.0.1:8090` to bind another port.".into()),
    };
    (daemon_state, daemon_alive, daemon_check, port_check)
}

/// Runs environment diagnostics and recommends the best compute backend.
pub async fn cmd_doctor(json_out: bool, explicit_data_dir: Option<&Path>) -> Result<()> {
    let mut checks = Vec::new();
    checks.push(DoctorCheck {
        name: "platform".into(),
        status: "ok",
        detail: format!(
            "{} / {} (kelson {})",
            std::env::consts::OS,
            std::env::consts::ARCH,
            env!("CARGO_PKG_VERSION")
        ),
        hint: None,
    });

    let kvm_ok = kelson_compute::has_kvm();
    checks.push(DoctorCheck {
        name: "kvm".into(),
        status: if kvm_ok { "ok" } else { "info" },
        detail: if kvm_ok {
            "/dev/kvm accessible".into()
        } else {
            "/dev/kvm not available".into()
        },
        hint: (!kvm_ok && cfg!(target_os = "linux"))
            .then(|| "Enable hardware virtualization or pass /dev/kvm to use Firecracker.".into()),
    });

    let ublk_ok = cfg!(target_os = "linux")
        && std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/ublk-control")
            .is_ok();
    checks.push(DoctorCheck {
        name: "ublk".into(),
        status: if ublk_ok { "ok" } else { "info" },
        detail: if ublk_ok {
            "/dev/ublk-control accessible".into()
        } else {
            "/dev/ublk-control not available".into()
        },
        hint: (!ublk_ok && cfg!(target_os = "linux"))
            .then(|| "Load kernel module `modprobe ublk_drv` for Firecracker+ublk mode.".into()),
    });

    let fc_path = tool_exists_in_path_or_dirs("firecracker", &[]);
    let ublkd_path = tool_exists_in_path_or_dirs("kelson-ublkd", &[]);
    let fc_bins_ok = fc_path.is_some() && ublkd_path.is_some();
    checks.push(DoctorCheck {
        name: "firecracker_bins".into(),
        status: if fc_bins_ok { "ok" } else { "info" },
        detail: format!(
            "firecracker={}, kelson-ublkd={}",
            fc_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "missing".into()),
            ublkd_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "missing".into()),
        ),
        hint: (!fc_bins_ok && cfg!(target_os = "linux")).then(|| {
            "Run `kelson setup firecracker` to check or configure Firecracker + ublk binaries."
                .into()
        }),
    });

    let docker_ok = docker_available(Duration::from_secs(2));
    checks.push(DoctorCheck {
        name: "docker".into(),
        status: if docker_ok { "ok" } else { "warn" },
        detail: if docker_ok {
            "Docker daemon reachable (container isolation + interactive PTYs + background processes)"
                .into()
        } else {
            "Docker daemon unavailable".into()
        },
        hint: (!docker_ok).then(|| {
            "Install/start Docker Desktop or Colima for container isolation; local backend still works."
                .into()
        }),
    });

    let daemon_state_preview = read_daemon_state_for(explicit_data_dir).ok();
    if docker_ok {
        let active_image = daemon_state_preview
            .as_ref()
            .and_then(|d| d.docker_image.clone())
            .or_else(|| non_empty_env("KELSON_DOCKER_IMAGE"))
            .or_else(|| load_project_marker().and_then(|m| m.default_image))
            .unwrap_or_else(|| DEFAULT_DOCKER_IMAGE.to_string());
        let cached = docker_image_locally_available(&active_image, Duration::from_secs(2));
        checks.push(DoctorCheck {
            name: "docker_image".into(),
            status: if cached { "ok" } else { "info" },
            detail: if cached {
                format!("{active_image} (cached locally)")
            } else {
                format!("{active_image} (not yet pulled locally)")
            },
            hint: Some(if cached {
                "Override per command with `kelson run --image <image> -- <cmd>` or `kelson up --docker-image <image>`.".into()
            } else {
                format!(
                    "Pre-pull with `docker pull {active_image}`, or pass `--docker-image` / `kelson run --image <image> -- <cmd>`."
                )
            }),
        });
    }

    #[cfg(target_os = "macos")]
    if !docker_ok
        || daemon_state_preview
            .as_ref()
            .is_some_and(|d| d.compute_backend == "local")
    {
        let brew_bin = Path::new("/opt/homebrew/bin").is_dir();
        checks.push(DoctorCheck {
            name: "macos_homebrew_path".into(),
            status: if brew_bin { "ok" } else { "info" },
            detail: if brew_bin {
                "/opt/homebrew/bin detected (included in macOS `local` backend default PATH)"
                    .into()
            } else {
                "/opt/homebrew/bin not found (Intel Mac or custom Homebrew prefix)".into()
            },
            hint: Some(
                "On macOS `local` backend, sandboxes run with a sanitized PATH including /opt/homebrew/bin; if tools live elsewhere, pass full paths or switch to Docker (`kelson up --compute-backend docker`)."
                    .into(),
            ),
        });
    }

    let e2fs_extra = [
        "/opt/homebrew/opt/e2fsprogs/sbin",
        "/usr/local/opt/e2fsprogs/sbin",
        "/sbin",
        "/usr/sbin",
    ];
    let mke2fs = tool_exists_in_path_or_dirs("mke2fs", &e2fs_extra);
    let e2fsck = tool_exists_in_path_or_dirs("e2fsck", &e2fs_extra);
    let e2fs_ready = mke2fs.is_some() && e2fsck.is_some();
    checks.push(DoctorCheck {
        name: "e2fsprogs".into(),
        status: if e2fs_ready {
            "ok"
        } else if cfg!(target_os = "windows") {
            "info"
        } else {
            "warn"
        },
        detail: format!(
            "mke2fs={}, e2fsck={}",
            mke2fs
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "missing".into()),
            e2fsck
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "missing".into()),
        ),
        hint: (!e2fs_ready && !cfg!(target_os = "windows")).then(|| {
            "Install e2fsprogs (`apt install e2fsprogs` or `brew install e2fsprogs`) for offline ext4 export."
                .into()
        }),
    });

    let git_path = tool_exists_in_path_or_dirs("git", &[]);
    checks.push(DoctorCheck {
        name: "git".into(),
        status: if git_path.is_some() { "ok" } else { "warn" },
        detail: git_path
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "missing".into()),
        hint: None,
    });

    let (_daemon_state, daemon_alive, daemon_check, port_check) =
        doctor_daemon_checks(explicit_data_dir).await;
    checks.push(daemon_check);
    checks.push(port_check);

    let recommended = if firecracker_prereqs_ready(None, None, None, None) {
        "firecracker-ublk"
    } else if docker_ok {
        "docker"
    } else {
        "local"
    };
    let clients = mcp_install::detect_clients();
    let detected_clients: Vec<&mcp_install::DetectedClient> =
        clients.iter().filter(|c| c.detected).collect();
    let any_client_needs_setup = detected_clients
        .iter()
        .any(|c| !c.kelson_configured || !c.skill_installed);
    let recommended_command = if !daemon_alive && any_client_needs_setup {
        "kelson up && kelson mcp install all --with-skill"
    } else if !daemon_alive {
        "kelson up && kelson demo"
    } else if any_client_needs_setup {
        "kelson mcp install all --with-skill"
    } else {
        "kelson demo"
    };

    if json_out {
        let payload = serde_json::json!({
            "recommended_backend": recommended,
            "recommended_command": recommended_command,
            "checks": checks,
            "mcp_clients": clients,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    let style = TermStyle::stdout();
    println!("{}", style.bold("Kelson Doctor"));
    println!("{}", style.dim("-------------"));
    for c in &checks {
        let icon = style.status_icon(c.status);
        let tag = match c.status {
            "ok" => style.green("OK  "),
            "warn" => style.yellow("WARN"),
            _ => style.dim("INFO"),
        };
        println!("{icon} [{tag}] {:<18} {}", c.name, c.detail);
        if let Some(ref hint) = c.hint {
            println!("         {}", style.dim(&format!("hint: {hint}")));
        }
    }
    println!("\nRecommended compute backend: {}", style.bold(recommended));
    if detected_clients.is_empty() {
        println!(
            "Detected MCP clients: none (run `kelson mcp install <client> --with-skill` anytime)"
        );
    } else {
        println!("Detected MCP clients:");
        for c in &detected_clients {
            let (mcp_ic, skill_ic) = if style.color_enabled() {
                (
                    if c.kelson_configured {
                        style.green("✓")
                    } else {
                        style.dim("✗")
                    },
                    if c.skill_installed {
                        style.green("✓")
                    } else {
                        style.dim("✗")
                    },
                )
            } else {
                (
                    if c.kelson_configured {
                        "[ok]".to_string()
                    } else {
                        "[--]".to_string()
                    },
                    if c.skill_installed {
                        "[ok]".to_string()
                    } else {
                        "[--]".to_string()
                    },
                )
            };
            println!(
                "  {:<18} MCP {mcp_ic} SKILL.md {skill_ic} {}",
                c.client,
                style.dim(&c.config_path)
            );
        }
    }
    println!(
        "\nRecommended next command:\n  {}",
        style.cyan(recommended_command)
    );
    Ok(())
}

fn sanitize_workspace_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches(|c| c == '-' || c == '.');
    if trimmed.is_empty() {
        "workspace".to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn is_reserved_local_component(seg: &str) -> bool {
    seg.eq_ignore_ascii_case(".git")
        || seg.eq_ignore_ascii_case(".kelson-data")
        || seg.eq_ignore_ascii_case(PROJECT_MARKER_FILE)
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Normalizes and validates a relative path from a remote workspace/archive for safe local extraction.
/// Rejects absolute paths, `..`, backslashes, NUL bytes, Windows drive prefixes, and reserved local
/// paths (`.git`, `.kelson-data`, `.kelson.json`).
pub(crate) fn sanitize_sync_rel_path(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.starts_with('/')
        || has_windows_drive_prefix(raw)
    {
        return None;
    }
    let trimmed = raw.trim_start_matches("./").trim_end_matches('/');
    if trimmed.is_empty() || trimmed.starts_with('/') || has_windows_drive_prefix(trimmed) {
        return None;
    }
    let norm = kelson_fs::normalize_rel_path(trimmed).ok()?;
    if norm.is_empty() || norm.contains('\0') || norm.contains('\\') {
        return None;
    }
    for seg in norm.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || is_reserved_local_component(seg)
            || has_windows_drive_prefix(seg)
        {
            return None;
        }
    }
    Some(norm)
}

pub(crate) fn symlink_stays_inside_root(link_rel: &str, target: &str) -> bool {
    if target.is_empty()
        || target.starts_with('/')
        || target.contains('\0')
        || target.contains('\\')
        || has_windows_drive_prefix(target)
    {
        return false;
    }
    let mut stack: Vec<&str> = match link_rel.rsplit_once('/') {
        Some((parent, _)) => parent.split('/').filter(|s| !s.is_empty()).collect(),
        None => Vec::new(),
    };
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return false;
                }
            }
            seg => {
                if has_windows_drive_prefix(seg) {
                    return false;
                }
                stack.push(seg);
            }
        }
    }
    !stack.iter().any(|seg| is_reserved_local_component(seg))
}

const MAX_TOO_LARGE_SAMPLES: usize = 5;

/// Counts of local entries skipped while scanning a project directory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SkipSummary {
    pub gitignore: usize,
    pub scratch: usize,
    pub too_large: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub too_large_samples: Vec<String>,
    pub escaping_symlink: usize,
    pub unreadable: usize,
}

impl SkipSummary {
    pub fn total(&self) -> usize {
        self.gitignore + self.scratch + self.too_large + self.escaping_symlink + self.unreadable
    }

    pub fn format_human(&self) -> String {
        let mut parts = Vec::new();
        if self.gitignore > 0 {
            parts.push(format!(".gitignore={}", self.gitignore));
        }
        if self.scratch > 0 {
            parts.push(format!("scratch={}", self.scratch));
        }
        if self.too_large > 0 {
            let limit_mib = MAX_FILE_BYTES / (1024 * 1024);
            if self.too_large_samples.is_empty() {
                parts.push(format!(
                    ">MAX_FILE_BYTES={} ({limit_mib} MiB)",
                    self.too_large
                ));
            } else {
                let remaining = self.too_large.saturating_sub(self.too_large_samples.len());
                let mut sample_list = self.too_large_samples.join(", ");
                if remaining > 0 {
                    sample_list.push_str(&format!(", +{remaining} more"));
                }
                parts.push(format!(
                    ">MAX_FILE_BYTES={} ({limit_mib} MiB: {sample_list})",
                    self.too_large
                ));
            }
        }
        if self.escaping_symlink > 0 {
            parts.push(format!("escaping_symlinks={}", self.escaping_symlink));
        }
        if self.unreadable > 0 {
            parts.push(format!("unreadable={}", self.unreadable));
        }
        if parts.is_empty() {
            "0".to_string()
        } else {
            format!("{} ({})", self.total(), parts.join(", "))
        }
    }
}

#[derive(Debug, Clone)]
struct GitIgnoreRule {
    /// Directory containing the `.gitignore` file relative to project root (`""` for root).
    base_dir: String,
    pattern: String,
    negated: bool,
    dir_only: bool,
    anchored: bool,
}

/// Lightweight `.gitignore` matcher supporting root + nested `.gitignore` files,
/// comments (`#`), negation (`!`), directory-only rules (`/`), anchoring, and globs (`*`, `**`, `?`, `[...]`).
#[derive(Debug, Clone, Default)]
pub struct GitIgnoreMatcher {
    rules: Vec<GitIgnoreRule>,
}

impl GitIgnoreMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses rules from a `.gitignore` file located at `base_dir` (relative to root, `""` for root).
    pub fn push_rules(&mut self, base_dir: &str, contents: &str) {
        let base = base_dir.trim_matches('/').to_string();
        for raw_line in contents.lines() {
            let line = strip_unescaped_trailing_spaces(raw_line.trim_end_matches('\r'));
            if line.is_empty() {
                continue;
            }
            if line.starts_with('#') {
                continue;
            }
            let (negated, mut pat) = if let Some(rest) = line.strip_prefix('!') {
                (true, rest.to_string())
            } else if let Some(rest) = line.strip_prefix("\\#") {
                (false, format!("#{rest}"))
            } else if let Some(rest) = line.strip_prefix("\\!") {
                (false, format!("!{rest}"))
            } else {
                (false, line.to_string())
            };
            if pat.is_empty() {
                continue;
            }
            let dir_only = pat.ends_with('/') && !pat.ends_with("\\/");
            if dir_only {
                pat.pop();
            }
            if pat.is_empty() {
                continue;
            }
            let anchored = pat.contains('/');
            if pat.starts_with('/') {
                pat.remove(0);
            }
            if pat.is_empty() {
                continue;
            }
            self.rules.push(GitIgnoreRule {
                base_dir: base.clone(),
                pattern: pat,
                negated,
                dir_only,
                anchored,
            });
        }
    }

    /// Evaluates whether a path relative to project root (using `/` separators) is ignored.
    pub fn is_ignored(&self, rel: &str, is_dir: bool) -> bool {
        let norm = rel.trim_matches('/');
        if norm.is_empty() {
            return false;
        }
        // Check ancestor directories first (git does not descend into ignored directories).
        let mut search_from = 0usize;
        while let Some(pos) = norm[search_from..].find('/') {
            let split = search_from + pos;
            let parent = &norm[..split];
            if self.matches_direct(parent, true) {
                return true;
            }
            search_from = split + 1;
        }
        self.matches_direct(norm, is_dir)
    }

    fn matches_direct(&self, rel: &str, is_dir: bool) -> bool {
        let mut ignored = false;
        for rule in &self.rules {
            if rule.dir_only && !is_dir {
                continue;
            }
            let local_rel = if rule.base_dir.is_empty() {
                rel
            } else {
                let Some(rest) = rel
                    .strip_prefix(&rule.base_dir)
                    .and_then(|s| s.strip_prefix('/'))
                else {
                    continue;
                };
                rest
            };
            let matched = if rule.anchored {
                glob_match(&rule.pattern, local_rel)
            } else {
                let basename = local_rel.rsplit('/').next().unwrap_or(local_rel);
                glob_match(&rule.pattern, basename) || glob_match(&rule.pattern, local_rel)
            };
            if matched {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

fn strip_unescaped_trailing_spaces(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b' ' {
        // Count preceding backslashes.
        let mut bs = 0usize;
        let mut idx = end - 1;
        while idx > 0 && bytes[idx - 1] == b'\\' {
            bs += 1;
            idx -= 1;
        }
        if bs % 2 == 1 {
            break;
        }
        end -= 1;
    }
    line[..end].to_string()
}

/// Glob matcher supporting `*`, `**`, `**/`, `?`, `[abc]`/`[a-z]`/`[!a-z]`, and `\` escapes.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut memo = vec![vec![0u8; t.len() + 1]; p.len() + 1];

    fn dp(pi: usize, ti: usize, p: &[char], t: &[char], memo: &mut [Vec<u8>]) -> bool {
        if memo[pi][ti] != 0 {
            return memo[pi][ti] == 1;
        }
        let res = if pi == p.len() {
            ti == t.len()
        } else if p[pi] == '\\' && pi + 1 < p.len() {
            ti < t.len() && t[ti] == p[pi + 1] && dp(pi + 2, ti + 1, p, t, memo)
        } else if p[pi] == '*' {
            // Check for `**` (cross-directory wildcard).
            if pi + 1 < p.len() && p[pi + 1] == '*' {
                // `**/` matches zero or more complete path segments, so advancing past `**/`
                // is only valid at the start of the path or immediately after a `/` boundary.
                if pi + 2 < p.len() && p[pi + 2] == '/' {
                    let at_segment_boundary = ti == 0 || t[ti - 1] == '/';
                    (at_segment_boundary && dp(pi + 3, ti, p, t, memo))
                        || (ti < t.len() && dp(pi, ti + 1, p, t, memo))
                } else {
                    dp(pi + 2, ti, p, t, memo) || (ti < t.len() && dp(pi, ti + 1, p, t, memo))
                }
            } else {
                // Single `*` matches anything except `/`.
                dp(pi + 1, ti, p, t, memo)
                    || (ti < t.len() && t[ti] != '/' && dp(pi, ti + 1, p, t, memo))
            }
        } else if p[pi] == '?' {
            ti < t.len() && t[ti] != '/' && dp(pi + 1, ti + 1, p, t, memo)
        } else if p[pi] == '[' {
            if let Some((matched, next_pi)) = match_char_class(p, pi, t.get(ti).copied()) {
                matched && dp(next_pi, ti + 1, p, t, memo)
            } else {
                ti < t.len() && t[ti] == '[' && dp(pi + 1, ti + 1, p, t, memo)
            }
        } else {
            ti < t.len() && p[pi] == t[ti] && dp(pi + 1, ti + 1, p, t, memo)
        };
        memo[pi][ti] = if res { 1 } else { 2 };
        res
    }

    dp(0, 0, &p, &t, &mut memo)
}

fn match_char_class(p: &[char], start: usize, ch: Option<char>) -> Option<(bool, usize)> {
    let ch = ch?;
    if ch == '/' {
        // Still find closing bracket to know if it's a valid class.
        let mut i = start + 1;
        if i < p.len() && (p[i] == '!' || p[i] == '^') {
            i += 1;
        }
        if i < p.len() && p[i] == ']' {
            i += 1;
        }
        while i < p.len() && p[i] != ']' {
            i += 1;
        }
        return (i < p.len()).then_some((false, i + 1));
    }
    let mut i = start + 1;
    let negated = if i < p.len() && (p[i] == '!' || p[i] == '^') {
        i += 1;
        true
    } else {
        false
    };
    let mut matched = false;
    let mut first = true;
    while i < p.len() {
        if p[i] == ']' && !first {
            return Some((if negated { !matched } else { matched }, i + 1));
        }
        first = false;
        let c1 = p[i];
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            let c2 = p[i + 2];
            if c1 <= ch && ch <= c2 {
                matched = true;
            }
            i += 3;
        } else {
            if c1 == ch {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LocalEntryKind {
    File { data: Vec<u8>, mode: u32 },
    Symlink { target: String },
}

pub(crate) fn scan_local_project(
    root: &Path,
    policy: &SubtreePolicy,
) -> Result<(BTreeMap<String, LocalEntryKind>, SkipSummary)> {
    let mut entries_out = BTreeMap::new();
    let mut skipped = SkipSummary::default();
    let mut matcher = GitIgnoreMatcher::new();

    fn walk(
        root: &Path,
        dir: &Path,
        dir_rel: &str,
        policy: &SubtreePolicy,
        matcher: &mut GitIgnoreMatcher,
        out: &mut BTreeMap<String, LocalEntryKind>,
        skipped: &mut SkipSummary,
    ) -> Result<()> {
        let saved_rule_len = matcher.rules.len();
        let gi_path = dir.join(".gitignore");
        if gi_path.is_file()
            && let Ok(gi_raw) = std::fs::read_to_string(&gi_path)
        {
            matcher.push_rules(dir_rel, &gi_raw);
        }
        let ki_path = dir.join(KELSONIGNORE_FILE);
        if ki_path.is_file()
            && let Ok(ki_raw) = std::fs::read_to_string(&ki_path)
        {
            matcher.push_rules(dir_rel, &ki_raw);
        }

        let read_dir = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(_) => {
                skipped.unreadable += 1;
                matcher.rules.truncate(saved_rule_len);
                return Ok(());
            }
        };
        let mut entries: Vec<_> = read_dir.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let path = entry.path();
            let rel_path = path.strip_prefix(root)?;
            let rel = rel_path
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let file_name = entry.file_name().to_string_lossy().into_owned();
            if file_name == ".git"
                || file_name == ".kelson-data"
                || file_name == PROJECT_MARKER_FILE
            {
                continue;
            }

            let meta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => {
                    skipped.unreadable += 1;
                    continue;
                }
            };
            let ft = meta.file_type();
            let is_dir = ft.is_dir();

            if matcher.is_ignored(&rel, is_dir) {
                skipped.gitignore += 1;
                continue;
            }
            if policy.classify(&rel) == SubtreeClass::ScratchBlock {
                skipped.scratch += 1;
                continue;
            }

            if is_dir {
                walk(root, &path, &rel, policy, matcher, out, skipped)?;
            } else if ft.is_file() {
                if meta.len() > MAX_FILE_BYTES as u64 {
                    skipped.too_large += 1;
                    if skipped.too_large_samples.len() < MAX_TOO_LARGE_SAMPLES {
                        skipped.too_large_samples.push(rel);
                    }
                    continue;
                }
                let mut data = Vec::with_capacity(meta.len().min(1024 * 1024) as usize);
                match std::fs::File::open(&path).and_then(|mut f| f.read_to_end(&mut data)) {
                    Ok(_) => {}
                    Err(_) => {
                        skipped.unreadable += 1;
                        continue;
                    }
                }
                #[cfg(unix)]
                let mode = {
                    use std::os::unix::fs::PermissionsExt;
                    let m = meta.permissions().mode() & 0o777;
                    if m == 0 { 0o644 } else { m }
                };
                #[cfg(not(unix))]
                let mode = 0o644;
                out.insert(rel, LocalEntryKind::File { data, mode });
            } else if ft.is_symlink() {
                let Ok(target) = std::fs::read_link(&path) else {
                    skipped.unreadable += 1;
                    continue;
                };
                let target_s = target.to_string_lossy().into_owned();
                if !symlink_stays_inside_root(&rel, &target_s) {
                    skipped.escaping_symlink += 1;
                    continue;
                }
                out.insert(rel, LocalEntryKind::Symlink { target: target_s });
            }
        }

        matcher.rules.truncate(saved_rule_len);
        Ok(())
    }

    walk(
        root,
        root,
        "",
        policy,
        &mut matcher,
        &mut entries_out,
        &mut skipped,
    )?;
    Ok((entries_out, skipped))
}

fn pack_directory_targz(
    root: &Path,
    policy: &SubtreePolicy,
) -> Result<(Vec<u8>, usize, SkipSummary)> {
    let (entries, skipped) = scan_local_project(root, policy)?;
    let mut raw_tar = Vec::new();
    let files_packed = entries.len();

    {
        let mut builder = Builder::new(&mut raw_tar);
        for (rel, kind) in &entries {
            match kind {
                LocalEntryKind::File { data, mode } => {
                    let mut hdr = Header::new_gnu();
                    hdr.set_entry_type(EntryType::Regular);
                    hdr.set_mode(*mode);
                    hdr.set_size(data.len() as u64);
                    hdr.set_mtime(0);
                    hdr.set_uid(0);
                    hdr.set_gid(0);
                    hdr.set_cksum();
                    builder.append_data(&mut hdr, rel, data.as_slice())?;
                }
                LocalEntryKind::Symlink { target } => {
                    let mut hdr = Header::new_gnu();
                    hdr.set_entry_type(EntryType::Symlink);
                    hdr.set_mode(0o777);
                    hdr.set_size(0);
                    hdr.set_mtime(0);
                    hdr.set_uid(0);
                    hdr.set_gid(0);
                    hdr.set_cksum();
                    builder.append_link(&mut hdr, rel, target)?;
                }
            }
        }
        builder.finish()?;
    }

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    std::io::Write::write_all(&mut encoder, &raw_tar)?;
    let gz = encoder.finish()?;
    Ok((gz, files_packed, skipped))
}

/// Parses non-glob directory prefixes from `<dir>/.kelsonignore`, merging them with Kelson's
/// default scratch prefixes into a validated [`SubtreePolicy`]. Returns `Ok(None)` if no
/// `.kelsonignore` file is present or it declares no extra scratch prefixes.
pub fn load_kelsonignore_policy(dir: &Path) -> Result<Option<(SubtreePolicy, Vec<String>)>> {
    let ki_path = dir.join(KELSONIGNORE_FILE);
    if !ki_path.is_file() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(&ki_path)
        .with_context(|| format!("failed to read {}", ki_path.display()))?;
    let mut extras = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
            continue;
        }
        if trimmed.contains('*') || trimmed.contains('?') || trimmed.contains('[') {
            continue;
        }
        let cleaned = trimmed
            .trim_start_matches("./")
            .trim_start_matches('/')
            .trim_end_matches('/');
        if cleaned.is_empty() {
            continue;
        }
        if let Ok(norm) = validate_scratch_prefix(cleaned) {
            extras.push(norm);
        }
    }
    if extras.is_empty() {
        return Ok(None);
    }
    let mut merged = extract_scratch_prefixes(&SubtreePolicy::default());
    for p in extras {
        if !merged.iter().any(|existing| existing == &p) {
            merged.push(p);
        }
    }
    let policy = subtree_policy_from_prefixes(&merged)?;
    let normalized = extract_scratch_prefixes(&policy);
    Ok(Some((policy, normalized)))
}

fn gitignore_lists_marker(dir: &Path) -> bool {
    for candidate in [
        dir.join(".gitignore"),
        dir.join(".git").join("info").join("exclude"),
    ] {
        if let Ok(text) = std::fs::read_to_string(candidate)
            && text.lines().any(|line| {
                let t = line.trim();
                !t.starts_with('#')
                    && (t == PROJECT_MARKER_FILE || t == "/.kelson.json" || t == "*.kelson.json")
            })
        {
            return true;
        }
    }
    false
}

/// Initializes a project directory as a Kelson workspace and writes `.kelson.json`.
pub async fn cmd_init(opts: InitOptions) -> Result<()> {
    let started = Instant::now();
    let dir_input = expand_tilde(&opts.dir);
    let dir = std::fs::canonicalize(&dir_input)
        .with_context(|| format!("directory does not exist: {}", dir_input.display()))?;
    if !dir.is_dir() {
        bail!("path is not a directory: {}", dir.display());
    }

    let ws_name = opts.ws.unwrap_or_else(|| {
        dir.file_name()
            .and_then(|n| n.to_str())
            .map(sanitize_workspace_id)
            .unwrap_or_else(|| "workspace".to_string())
    });
    kelson_core::validate_identifier("workspace_id", &ws_name, false)?;
    kelson_core::validate_identifier("branch", &opts.branch, true)?;

    let custom_policy = load_kelsonignore_policy(&dir)?;
    let pack_policy = custom_policy
        .as_ref()
        .map(|(p, _)| p.clone())
        .unwrap_or_default();

    let (archive_bytes, packed_files, skipped) = if opts.no_import {
        (None, 0, SkipSummary::default())
    } else {
        let (bytes, packed, skip) = pack_directory_targz(&dir, &pack_policy)?;
        (Some(bytes), packed, skip)
    };

    let explicit_data_dir = opts.data_dir.as_deref().map(expand_tilde);
    let effective_data_dir = resolve_data_dir(explicit_data_dir.as_deref(), None)?;
    let live_daemon_url = resolve_daemon_url(
        opts.url.as_deref(),
        explicit_data_dir.as_deref(),
        &effective_data_dir,
        None,
        opts.api_key.as_deref(),
    )
    .await;

    let (head, used_url, used_data_dir) = if let Some(base_url) = live_daemon_url {
        let base = base_url.trim_end_matches('/').to_string();
        let ws_enc = urlencode_component(&ws_name);
        let br_enc = urlencode_component(&opts.branch);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let mut create_req = client
            .post(format!("{base}/workspaces"))
            .json(&serde_json::json!({ "workspace_id": ws_name }));
        if let Some(ref key) = opts.api_key {
            create_req = create_req.bearer_auth(key);
        }
        let create_resp = create_req
            .send()
            .await
            .map_err(|e| format_reqwest_error(e, &base, "create workspace"))?;
        let mut head = if create_resp.status().is_success() {
            let body: Value = create_resp.json().await?;
            body["head"].as_str().unwrap_or_default().to_string()
        } else if create_resp.status() == reqwest::StatusCode::CONFLICT {
            let mut h_req = client.get(format!("{base}/workspaces/{ws_enc}/head?branch=main"));
            if let Some(ref key) = opts.api_key {
                h_req = h_req.bearer_auth(key);
            }
            let h_resp = h_req
                .send()
                .await
                .map_err(|e| format_reqwest_error(e, &base, "fetch workspace head"))?;
            if !h_resp.status().is_success() {
                let st = h_resp.status();
                let txt = h_resp.text().await.unwrap_or_default();
                return Err(format_http_status_error(
                    st,
                    &txt,
                    &base,
                    "fetch workspace head",
                ));
            }
            let h_body: Value = h_resp.json().await?;
            h_body["head"].as_str().unwrap_or_default().to_string()
        } else {
            let status = create_resp.status();
            let text = create_resp.text().await.unwrap_or_default();
            return Err(format_http_status_error(
                status,
                &text,
                &base,
                "create workspace",
            ));
        };

        // Persist `.kelsonignore` scratch policy when declared.
        if let Some((_, ref prefixes)) = custom_policy {
            let mut pol_req = client
                .patch(format!("{base}/workspaces/{ws_enc}/policy"))
                .json(&serde_json::json!({ "scratch_prefixes": prefixes }));
            if let Some(ref key) = opts.api_key {
                pol_req = pol_req.bearer_auth(key);
            }
            let pol_resp = pol_req
                .send()
                .await
                .map_err(|e| format_reqwest_error(e, &base, "update workspace policy"))?;
            if !pol_resp.status().is_success() {
                let status = pol_resp.status();
                let text = pol_resp.text().await.unwrap_or_default();
                return Err(format_http_status_error(
                    status,
                    &text,
                    &base,
                    "update workspace policy",
                ));
            }
        }

        // Ensure non-main target branch exists before importing into it.
        if opts.branch != "main" {
            let mut br_req = client.get(format!("{base}/workspaces/{ws_enc}/head?branch={br_enc}"));
            if let Some(ref key) = opts.api_key {
                br_req = br_req.bearer_auth(key);
            }
            let br_resp = br_req
                .send()
                .await
                .map_err(|e| format_reqwest_error(e, &base, "inspect branch"))?;
            if br_resp.status().is_success() {
                let br_body: Value = br_resp.json().await?;
                if let Some(v) = br_body["head"].as_str() {
                    head = v.to_string();
                }
            } else if br_resp.status() == reqwest::StatusCode::NOT_FOUND {
                let mut fork_req = client
                    .post(format!("{base}/workspaces/{ws_enc}/fork"))
                    .json(&serde_json::json!({ "branch": "main", "new_branch": opts.branch }));
                if let Some(ref key) = opts.api_key {
                    fork_req = fork_req.bearer_auth(key);
                }
                let fork_resp = fork_req
                    .send()
                    .await
                    .map_err(|e| format_reqwest_error(e, &base, "fork branch"))?;
                if !fork_resp.status().is_success() {
                    let status = fork_resp.status();
                    let text = fork_resp.text().await.unwrap_or_default();
                    return Err(format_http_status_error(
                        status,
                        &text,
                        &base,
                        &format!("fork branch '{}'", opts.branch),
                    ));
                }
                let fork_body: Value = fork_resp.json().await?;
                if let Some(v) = fork_body["head"].as_str() {
                    head = v.to_string();
                }
            } else {
                let status = br_resp.status();
                let text = br_resp.text().await.unwrap_or_default();
                return Err(format_http_status_error(
                    status,
                    &text,
                    &base,
                    &format!("inspect branch '{}'", opts.branch),
                ));
            }
        }

        if let Some(bytes) = archive_bytes
            && packed_files > 0
        {
            let mut imp_req = client
                .post(format!("{base}/workspaces/{ws_enc}/import?branch={br_enc}"))
                .header("content-type", "application/gzip")
                .body(bytes);
            if let Some(ref key) = opts.api_key {
                imp_req = imp_req.bearer_auth(key);
            }
            let imp_resp = imp_req
                .send()
                .await
                .map_err(|e| format_reqwest_error(e, &base, "import project archive"))?;
            if !imp_resp.status().is_success() {
                let status = imp_resp.status();
                let text = imp_resp.text().await.unwrap_or_default();
                return Err(format_http_status_error(
                    status,
                    &text,
                    &base,
                    "import project archive",
                ));
            }
            let imp_body: Value = imp_resp.json().await?;
            if let Some(v) = imp_body["version"].as_str() {
                head = v.to_string();
            }
        }
        (head, Some(base), None)
    } else {
        let local_data_dir = effective_data_dir;
        std::fs::create_dir_all(&local_data_dir)?;
        set_private_dir_perms(&local_data_dir);
        let state =
            AppState::open_with_config_async(local_app_config(local_data_dir.clone())).await?;
        let ws_id = WorkspaceId::new(&ws_name);
        let branch = BranchName::new(&opts.branch);
        let main_branch = BranchName::main_branch();
        let main_head = match state.ws_store.create_workspace(Some(ws_id.clone())) {
            Ok(c) => c.id,
            Err(kelson_core::KelsonError::AlreadyExists(_)) => {
                state.ws_store.head(&ws_id, &main_branch)?
            }
            Err(e) => return Err(e.into()),
        };
        if let Some((ref policy, _)) = custom_policy {
            state.ws_store.set_subtree_policy(&ws_id, policy)?;
        }
        let mut head = if opts.branch != "main" {
            match state.ws_store.head(&ws_id, &branch) {
                Ok(v) => v.0,
                Err(kelson_core::KelsonError::NotFound(_)) => {
                    state.ws_store.fork_branch(&ws_id, &main_head, &branch)?;
                    main_head.0
                }
                Err(e) => return Err(e.into()),
            }
        } else {
            main_head.0
        };
        if let Some(bytes) = archive_bytes
            && packed_files > 0
        {
            let (resp, _) =
                import_tar_bytes(&state.ws_store, &ws_id, &branch, &bytes, "kelson init")?;
            head = resp.version;
        }
        (head, None, Some(local_data_dir))
    };

    let marker = ProjectMarker {
        workspace_id: ws_name.clone(),
        branch: opts.branch.clone(),
        head: head.clone(),
        url: used_url.clone(),
        data_dir: used_data_dir.clone(),
        default_image: None,
        created_at: Utc::now().to_rfc3339(),
    };
    let marker_path = dir.join(PROJECT_MARKER_FILE);
    std::fs::write(
        &marker_path,
        format!("{}\n", serde_json::to_string_pretty(&marker)?),
    )?;

    let elapsed_ms = started.elapsed().as_millis();
    let style = TermStyle::stdout();
    println!(
        "{} Initialized Kelson workspace '{ws_name}' (branch={}, head={}, {elapsed_ms} ms)\n  Imported: {packed_files} entries\n  Skipped:  {}\n  Marker:   {}",
        style.status_icon("ok"),
        opts.branch,
        head.chars().take(12).collect::<String>(),
        skipped.format_human(),
        marker_path.display()
    );
    if let Some((_, ref prefixes)) = custom_policy {
        println!(
            "  Policy:   saved {} scratch prefixes from {KELSONIGNORE_FILE}",
            prefixes.len()
        );
    }
    if dir.join(".git").exists() && !gitignore_lists_marker(&dir) {
        println!(
            "  {} {PROJECT_MARKER_FILE} is not listed in .gitignore (consider adding it to keep local workspace markers untracked).",
            style.status_icon("warn")
        );
    }
    let third_step = match used_url {
        Some(ref u) => format!("Open Console: {}/", u.trim_end_matches('/')),
        None => "kelson up                               # start daemon + Web Console + HTTP MCP"
            .to_string(),
    };
    println!(
        "\nNext steps:\n  kelson ws fanout --count 4 --prefix exp # O(1) parallel agent branches\n  kelson exec --stream -- ls -la          # run command with live streamed output\n  {third_step}"
    );
    Ok(())
}

fn maybe_pause_step(step_mode: bool, style: TermStyle, next_label: &str) {
    if !step_mode || !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return;
    }
    print!(
        "{}",
        style.dim(&format!("  [Press Enter for {next_label}] "))
    );
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}

fn format_colored_diff(diff: &str, style: TermStyle) -> String {
    let mut out = String::new();
    for line in diff.lines() {
        let painted = if line.starts_with("+++") || line.starts_with("---") {
            style.bold(line)
        } else if line.starts_with("@@") {
            style.cyan(line)
        } else if line.starts_with('+') {
            style.green(line)
        } else if line.starts_with('-') {
            style.red(line)
        } else {
            style.dim(line)
        };
        out.push_str("    ");
        out.push_str(&painted);
        out.push('\n');
    }
    out
}

/// Runs the flagship 15-second 4-act interactive Kelson showcase (`kelson demo`).
pub async fn cmd_demo(opts: DemoOptions) -> Result<()> {
    let style = TermStyle::stdout();
    let total_started = Instant::now();

    // Choose backing storage: temporary sandbox by default, or persisted when `--keep` is set.
    let (_tmp_guard, demo_data_dir, persisted_dir, console_url) = if opts.keep {
        let explicit = opts.data_dir.as_deref().map(expand_tilde);
        let live_url = read_daemon_state().ok().and_then(|d| {
            is_daemon_pid_alive(d.pid)
                .then(|| (d.data_dir, format!("{}/", d.url.trim_end_matches('/'))))
        });
        if explicit.is_none()
            && let Some((daemon_data, url)) = live_url
        {
            (None, daemon_data.clone(), Some(daemon_data), Some(url))
        } else if let Some(dir) = explicit {
            std::fs::create_dir_all(&dir)?;
            (None, dir.clone(), Some(dir), None)
        } else {
            let kept = tempfile::Builder::new()
                .prefix("kelson-demo-")
                .tempdir()?
                .keep();
            (None, kept.clone(), Some(kept), None)
        }
    } else {
        let tmp = tempfile::Builder::new().prefix("kelson-demo-").tempdir()?;
        let path = tmp.path().to_path_buf();
        (Some(tmp), path, None, None)
    };

    let state = AppState::open_with_config_async(local_app_config(demo_data_dir.clone())).await?;
    let ws_name = if opts.keep {
        format!("demo-{}", &uuid::Uuid::now_v7().simple().to_string()[..6])
    } else {
        "kelson-demo".to_string()
    };
    let ws_id = WorkspaceId::new(&ws_name);
    let main = BranchName::main_branch();
    state.ws_store.create_workspace(Some(ws_id.clone()))?;

    // Seed a realistic sample codebase atomically.
    let seed_commit = {
        let mut tx = state
            .ws_store
            .begin(&ws_id, &main, Provenance::harness(None, None))?;
        tx.write(
            "Cargo.toml",
            b"[package]\nname = \"edge-router\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            false,
        )?;
        tx.write(
            "src/router.rs",
            b"pub struct RatePolicy {\n    pub rate_limit_rps: u32,\n}\n\npub fn default_policy() -> RatePolicy {\n    RatePolicy { rate_limit_rps: 100 }\n}\n",
            false,
        )?;
        tx.write(
            "src/lib.rs",
            b"pub mod router;\n\npub fn check_budget(rps: u32) -> bool {\n    rps <= router::default_policy().rate_limit_rps\n}\n",
            false,
        )?;
        tx.write(
            "README.md",
            b"# edge-router\nSample service seeded by `kelson demo`.\n",
            false,
        )?;
        tx.commit("seed sample repository")?
    };

    if !opts.json {
        println!(
            "{} {}",
            style.blue("KELSON DEMO"),
            style.dim("— Versioned Zero-VM Workspaces + On-Demand Sandbox Compute")
        );
        println!(
            "  Workspace: {} (4 files seeded @ {})\n",
            style.bold(&ws_name),
            style.dim(seed_commit.id.short())
        );
    }

    // Act 1: Zero-VM State Plane (read + grep directly against CAS, 0 VM booted).
    let t1 = Instant::now();
    let head_v1 = state.ws_store.head(&ws_id, &main)?;
    let router_src = state
        .ws_store
        .read_text(&ws_id, &head_v1, "src/router.rs")?;
    let grep_hits =
        state
            .ws_store
            .grep(&ws_id, &head_v1, "rate_limit_rps", GrepOptions::default())?;
    let act1_ms = t1.elapsed().as_secs_f64() * 1000.0;
    state.metrics.record_offline_op();

    if !opts.json {
        println!(
            "{} {} {}",
            style.bold("[Act 1/4]"),
            style.bold("Zero-VM State Plane"),
            style.green(&format!("({act1_ms:.2} ms · 0 VM booted)"))
        );
        println!(
            "  read `src/router.rs` ({} bytes) + grep `rate_limit_rps` -> {} matches across CAS\n",
            router_src.len(),
            grep_hits.len()
        );
        maybe_pause_step(opts.step, style, "Act 2/4 (O(1) Fan-Out)");
    }

    // Act 2: O(1) Parallel Fan-Out (4 sibling agent branches in <5 ms, 0 B copied).
    let t2 = Instant::now();
    let fanout_created =
        state
            .ws_store
            .fanout_branches(&ws_id, &main, 4, "agent", None, Actor::Human)?;
    let act2_ms = t2.elapsed().as_secs_f64() * 1000.0;
    let fanout_names: Vec<String> = fanout_created.iter().map(|(b, _)| b.0.clone()).collect();
    state.metrics.record_offline_op();

    if !opts.json {
        println!(
            "{} {} {}",
            style.bold("[Act 2/4]"),
            style.bold("O(1) Parallel Fan-Out"),
            style.green(&format!("({act2_ms:.2} ms · 0 B copied)"))
        );
        println!(
            "  Forked 4 isolated branches: {}\n",
            fanout_names.join(", ")
        );
        maybe_pause_step(opts.step, style, "Act 3/4 (Atomic Staged Rollback)");
    }

    // Act 3: Atomic Staged Rollback (destructive shell mutation previewed + discarded atomically).
    let t3 = Instant::now();
    let att_rb = state
        .compute
        .attach(&ws_id, &main, ComputeSpec::small_cpu(), false)
        .await?;
    #[cfg(windows)]
    let act3_cmd = "powershell -NoProfile -Command \"(Get-Content -Raw 'src/router.rs') -replace 'rate_limit_rps', 'BROKEN_RPS' | Set-Content -NoNewline 'src/router.rs'\"";
    #[cfg(not(windows))]
    let act3_cmd = "sed 's/rate_limit_rps/BROKEN_RPS/g' src/router.rs > src/router.rs.tmp && mv src/router.rs.tmp src/router.rs";
    let _ = state.compute.exec(&att_rb.attachment_id, act3_cmd).await?;
    let staged = state.compute.staged_diff(&att_rb.attachment_id).await?;
    state.compute.discard_staged(&att_rb.attachment_id).await?;
    state.compute.release(&att_rb.attachment_id).await?;
    let head_after_rb = state.ws_store.head(&ws_id, &main)?;
    let main_intact = state
        .ws_store
        .read_text(&ws_id, &head_after_rb, "src/router.rs")?
        .contains("rate_limit_rps: 100");
    let act3_ms = t3.elapsed().as_secs_f64() * 1000.0;

    if !opts.json {
        println!(
            "{} {} {}",
            style.bold("[Act 3/4]"),
            style.bold("Atomic Staged Rollback"),
            style.green(&format!("({act3_ms:.2} ms · main untouched={main_intact})"))
        );
        println!("  Simulated destructive shell edit (`sed` rewrite) with `--discard`:");
        print!("{}", format_colored_diff(&staged.unified_diff, style));
        println!(
            "  {} Discarded staged diff atomically; `main` head remains {}.\n",
            style.status_icon("ok"),
            head_after_rb.short()
        );
        maybe_pause_step(
            opts.step,
            style,
            "Act 4/4 (Compute + Compare + Merge + Audit)",
        );
    }

    // Act 4: On-Demand Compute + Branch Compare + 3-Way Merge + BLAKE3 Audit Verify.
    let t4 = Instant::now();
    let winner = BranchName::new("agent-1");
    {
        let mut tx = state
            .ws_store
            .begin(&ws_id, &winner, Provenance::model(None, None))?;
        tx.write(
            "src/router.rs",
            b"pub struct RatePolicy {\n    pub rate_limit_rps: u32,\n    pub burst_capacity: u32,\n}\n\npub fn default_policy() -> RatePolicy {\n    RatePolicy { rate_limit_rps: 100, burst_capacity: 250 }\n}\n",
            false,
        )?;
        tx.commit("add burst_capacity to RatePolicy")?;
    }
    let att_v = state
        .compute
        .attach(&ws_id, &winner, ComputeSpec::small_cpu(), false)
        .await?;
    #[cfg(windows)]
    let act4_cmd = "powershell -NoProfile -Command \"if (Select-String -Path 'src/router.rs' -SimpleMatch 'burst_capacity: 250' -Quiet) { Write-Output 'verify: burst_capacity check passed'; exit 0 } else { exit 1 }\"";
    #[cfg(not(windows))]
    let act4_cmd =
        "grep -q 'burst_capacity: 250' src/router.rs && echo 'verify: burst_capacity check passed'";
    let verify_exec = state.compute.exec(&att_v.attachment_id, act4_cmd).await?;
    state.compute.release(&att_v.attachment_id).await?;

    let compare = state.ws_store.compare_branches(&ws_id, &main, &winner)?;
    let (merge_commit, merge_outcome) = state.ws_store.merge_branches_auto(
        &ws_id,
        None,
        &main,
        &winner,
        Provenance::harness(None, None),
    )?;
    state.tx_store.append_audit_event(
        "demo.completed",
        Actor::Human,
        None,
        Some(&ws_id),
        serde_json::json!({
            "winner_branch": winner.0,
            "merge_commit": merge_commit.id.0,
            "clean": merge_outcome.is_clean(),
        }),
    )?;
    let audit = state.verify_audit_report();
    let act4_ms = t4.elapsed().as_secs_f64() * 1000.0;
    let total_ms = total_started.elapsed().as_secs_f64() * 1000.0;

    let summary = serde_json::json!({
        "workspace_id": ws_name,
        "kept_data_dir": persisted_dir.as_ref().map(|p| p.display().to_string()),
        "console_url": console_url,
        "total_ms": total_ms,
        "act1_zero_vm": {
            "elapsed_ms": act1_ms,
            "bytes_read": router_src.len(),
            "grep_matches": grep_hits.len(),
            "vms_booted": 0,
        },
        "act2_fanout": {
            "elapsed_ms": act2_ms,
            "branches": fanout_names,
            "bytes_copied": 0,
        },
        "act3_staged_rollback": {
            "elapsed_ms": act3_ms,
            "staged_changes": staged.changes.len(),
            "unified_diff": staged.unified_diff,
            "main_untouched": main_intact,
        },
        "act4_merge_and_audit": {
            "elapsed_ms": act4_ms,
            "winner_branch": winner.0,
            "verify_exit_code": verify_exec.exit_code,
            "verify_stdout": verify_exec.stdout.trim(),
            "compare_changed_files": compare.total_changed_files(),
            "can_fast_forward": compare.can_fast_forward(),
            "merge_commit": merge_commit.id.0,
            "merge_clean": merge_outcome.is_clean(),
            "audit_valid": audit.valid,
            "audit_count": audit.count,
            "audit_last_hash": audit.last_hash,
        },
    });

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
        return Ok(());
    }

    let audit_badge = if audit.valid {
        style.green("PASS")
    } else {
        style.red("FAIL")
    };
    println!(
        "{} {} {}",
        style.bold("[Act 4/4]"),
        style.bold("Compute Verify + 3-Way Merge + BLAKE3 Audit"),
        style.green(&format!("({act4_ms:.2} ms)"))
    );
    println!(
        "  Verify (`agent-1`): {} (exit={})",
        verify_exec.stdout.trim(),
        verify_exec.exit_code
    );
    println!(
        "  Compare (`main` -> `agent-1`): {} file changed, fast_forward={}",
        compare.total_changed_files(),
        compare.can_fast_forward()
    );
    println!(
        "  Merge (`agent-1` -> `main`): commit {} (clean={})",
        merge_commit.id.short(),
        merge_outcome.is_clean()
    );
    println!(
        "  BLAKE3 Audit Chain: {audit_badge} ({} records, head={})\n",
        audit.count,
        audit
            .last_hash
            .as_deref()
            .map(|h| h.chars().take(12).collect::<String>())
            .unwrap_or_else(|| "none".to_string())
    );

    let daemon_running = console_url.is_some()
        || read_daemon_state()
            .ok()
            .is_some_and(|d| is_daemon_pid_alive(d.pid));
    if let Some(ref url) = console_url {
        println!(
            "{} Kept workspace '{}' in live daemon — inspect in Web Console: {}",
            style.status_icon("ok"),
            ws_name,
            style.cyan(url)
        );
    } else if let Some(ref kept) = persisted_dir {
        println!(
            "{} Kept demo data directory at: {}",
            style.status_icon("ok"),
            kept.display()
        );
    }

    let kept_for_next = if console_url.is_none() {
        persisted_dir.as_deref()
    } else {
        None
    };
    println!(
        "{} Completed in {total_ms:.0} ms.\n\n{}",
        style.status_icon("ok"),
        format_demo_next_commands(daemon_running, kept_for_next, &style)
    );
    Ok(())
}

fn format_demo_next_commands(
    daemon_running: bool,
    kept_data_dir: Option<&Path>,
    style: &TermStyle,
) -> String {
    let mut lines = vec!["Next commands:".to_string()];
    if let Some(kept) = kept_data_dir {
        let cmd = format!("kelson up --data-dir {}", kept.display());
        lines.push(format!(
            "  {}  # start local daemon + Web Console on kept demo data",
            style.cyan(&cmd)
        ));
    } else if !daemon_running {
        lines.push(format!(
            "  {}  # start local daemon + Web Console",
            style.cyan("kelson up")
        ));
    }
    lines.push(format!(
        "  {}  # wire Claude Code, Codex, Grok Build, Antigravity + SKILL.md",
        style.cyan("kelson mcp install all --with-skill")
    ));
    lines.push(format!(
        "  {}  # run in an isolated CoW branch, then `kelson diff` / `kelson apply`",
        style.cyan("kelson run -- <cmd>")
    ));
    lines.join("\n")
}

#[derive(Debug, Clone)]
pub struct ShellOptions {
    pub ws: Option<String>,
    pub branch: Option<String>,
    pub url: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub shell: Option<String>,
    pub api_key: Option<String>,
    pub commit: bool,
}

fn resolve_shell_base_url(opts: &ShellOptions, marker: Option<&ProjectMarker>) -> (String, bool) {
    let explicit_url = opts
        .url
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("KELSON_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });
    let url_is_explicit = explicit_url.is_some();
    let base_http = explicit_url
        .or_else(|| {
            if opts.data_dir.is_none() {
                marker
                    .and_then(|m| m.url.clone())
                    .filter(|s| !s.trim().is_empty())
            } else {
                None
            }
        })
        .or_else(|| {
            read_daemon_state_for(opts.data_dir.as_deref())
                .ok()
                .map(|s| s.url)
        })
        .unwrap_or_else(|| "http://127.0.0.1:8080".to_string());
    (base_http, url_is_explicit)
}

pub fn urlencode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn http_to_ws_url(url: &str) -> Result<String> {
    let trimmed = url.trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("https://") {
        Ok(format!("wss://{rest}"))
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        Ok(format!("ws://{rest}"))
    } else if trimmed.starts_with("ws://") || trimmed.starts_with("wss://") {
        Ok(trimmed.to_string())
    } else {
        bail!("unsupported server URL scheme (expected http://, https://, ws://, or wss://): {url}")
    }
}

fn detect_tty_size() -> (u16, u16) {
    #[cfg(unix)]
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        #[allow(clippy::useless_conversion)]
        if libc::ioctl(0, libc::TIOCGWINSZ as _, &mut ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
            return (ws.ws_col, ws.ws_row);
        }
    }
    (100, 30)
}

#[cfg(unix)]
struct RawModeGuard {
    fd: i32,
    orig: libc::termios,
}

#[cfg(unix)]
impl RawModeGuard {
    fn enter(fd: i32) -> Option<Self> {
        unsafe {
            if libc::isatty(fd) != 1 {
                return None;
            }
            let mut orig: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut orig) != 0 {
                return None;
            }
            let mut raw = orig;
            libc::cfmakeraw(&mut raw);
            if libc::tcsetattr(fd, libc::TCSANOW, &raw) != 0 {
                return None;
            }
            Some(Self { fd, orig })
        }
    }
}

#[cfg(unix)]
impl Drop for RawModeGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
    }
}

/// Connects to `/compute/pty` over WebSocket, bridges stdin/stdout, and returns the remote exit code.
pub async fn cmd_shell(opts: ShellOptions) -> Result<i32> {
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::{
        Message,
        client::IntoClientRequest,
        http::{HeaderValue, header},
    };

    let marker = load_project_marker();
    let ws_id = opts
        .ws
        .clone()
        .or_else(|| marker.as_ref().map(|m| m.workspace_id.clone()))
        .context("missing workspace ID; pass --ws <id> or run inside a `kelson init` directory")?;
    let branch = opts
        .branch
        .clone()
        .or_else(|| marker.as_ref().map(|m| m.branch.clone()))
        .unwrap_or_else(|| "main".to_string());
    let (base_http, url_is_explicit) = resolve_shell_base_url(&opts, marker.as_ref());

    let (cols, rows) = detect_tty_size();
    let ws_base = http_to_ws_url(&base_http)?;
    let mut url = format!(
        "{ws_base}/compute/pty?workspace_id={}&branch={}&cols={cols}&rows={rows}&commit={}",
        urlencode_component(&ws_id),
        urlencode_component(&branch),
        opts.commit
    );
    if let Some(ref sh) = opts.shell
        && !sh.trim().is_empty()
    {
        url.push_str(&format!("&shell={}", urlencode_component(sh.trim())));
    }

    let mut req = url.as_str().into_client_request()?;
    if let Some(key) =
        effective_api_key_for_url(&base_http, url_is_explicit, opts.api_key.as_deref())
    {
        let val = HeaderValue::from_str(&format!("Bearer {key}"))
            .context("invalid API key header characters")?;
        req.headers_mut().insert(header::AUTHORIZATION, val);
    }

    let (ws_stream, _) = match tokio_tungstenite::connect_async(req).await {
        Ok(pair) => pair,
        Err(err) => {
            let msg = err.to_string();
            let hint = if msg.contains("401") || msg.to_ascii_lowercase().contains("unauthorized") {
                " (hint: pass --api-key or set KELSON_API_KEY)"
            } else if msg.to_ascii_lowercase().contains("connection refused") {
                " (hint: start the server with `kelson up` or verify --url)"
            } else {
                ""
            };
            bail!("failed to connect PTY WebSocket at {url}: {msg}{hint}");
        }
    };
    let (mut ws_tx, mut ws_rx) = ws_stream.split();

    #[cfg(unix)]
    let raw_guard = RawModeGuard::enter(0);
    #[cfg(unix)]
    let is_tty = raw_guard.is_some();
    #[cfg(not(unix))]
    let is_tty = false;

    let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let stdin_task = tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        let mut buf = [0u8; 4096];
        loop {
            match stdin.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stdin_tx.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    #[cfg(unix)]
    let mut winch =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change()).ok();

    let mut stdout = tokio::io::stdout();
    let mut exit_code = 0i32;
    let mut committed_version: Option<String> = None;
    let mut commit_error: Option<String> = None;
    let mut stdin_closed = false;

    loop {
        #[cfg(unix)]
        let winch_fut = async {
            match winch.as_mut() {
                Some(sig) => {
                    sig.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        #[cfg(not(unix))]
        let winch_fut = std::future::pending::<()>();

        tokio::select! {
            maybe_bytes = stdin_rx.recv(), if !stdin_closed => {
                match maybe_bytes {
                    Some(bytes) => {
                        if ws_tx.send(Message::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        // Wait for remote output and `exit` frame on piped stdin EOF.
                        stdin_closed = true;
                        if is_tty {
                            let _ = ws_tx.send(Message::Text(r#"{"type":"close"}"#.into())).await;
                            break;
                        }
                    }
                }
            }
            () = winch_fut => {
                let (c, r) = detect_tty_size();
                let payload = serde_json::json!({ "type": "resize", "cols": c, "rows": r }).to_string();
                let _ = ws_tx.send(Message::Text(payload.into())).await;
            }
            maybe_msg = ws_rx.next() => {
                match maybe_msg {
                    Some(Ok(Message::Binary(data))) => {
                        stdout.write_all(&data).await?;
                        stdout.flush().await?;
                    }
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(v) = serde_json::from_str::<Value>(text.as_str()) {
                            match v.get("type").and_then(|t| t.as_str()) {
                                Some("exit") => {
                                    exit_code = v.get("exit_code").and_then(|c| c.as_i64()).unwrap_or(0) as i32;
                                    committed_version = v.get("committed_version").and_then(|c| c.as_str()).map(String::from);
                                    commit_error = v.get("commit_error").and_then(|c| c.as_str()).map(String::from);
                                    break;
                                }
                                Some("error") => {
                                    let msg = v.get("error").and_then(|e| e.as_str()).unwrap_or("unknown PTY error");
                                    stdin_task.abort();
                                    #[cfg(unix)]
                                    drop(raw_guard);
                                    bail!("PTY error: {msg}");
                                }
                                Some("ready") => {}
                                _ => {
                                    stdout.write_all(text.as_bytes()).await?;
                                    stdout.flush().await?;
                                }
                            }
                        } else {
                            stdout.write_all(text.as_bytes()).await?;
                            stdout.flush().await?;
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        let _ = ws_tx.send(Message::Pong(p)).await;
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }

    stdin_task.abort();
    #[cfg(unix)]
    drop(raw_guard);

    if let Some(err) = commit_error {
        eprintln!("\n[kelson shell exited code={exit_code}, commit_error={err}]");
        if exit_code == 0 {
            exit_code = 1;
        }
    } else if let Some(ver) = committed_version {
        eprintln!(
            "\n[kelson shell exited code={exit_code}, committed={}]",
            ver.chars().take(12).collect::<String>()
        );
    } else if exit_code != 0 {
        eprintln!("\n[kelson shell exited code={exit_code}]");
    }
    Ok(exit_code)
}

// ---------------------------------------------------------------------------
// Bidirectional Sync: `kelson pull`, `kelson push`, `kelson diff`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SyncOptions {
    pub dir: Option<PathBuf>,
    pub ws: Option<String>,
    pub branch: Option<String>,
    pub url: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub api_key: Option<String>,
    pub dry_run: bool,
    pub delete: bool,
    pub message: Option<String>,
}

struct ResolvedSyncTarget {
    project_dir: PathBuf,
    marker_path: Option<PathBuf>,
    marker: Option<ProjectMarker>,
    workspace_id: String,
    branch: String,
    effective_data_dir: PathBuf,
    live_url: Option<String>,
    effective_api_key: Option<String>,
}

async fn resolve_sync_target(opts: &SyncOptions) -> Result<ResolvedSyncTarget> {
    let cwd = std::env::current_dir().context("failed to determine current directory")?;
    let (project_dir, marker_opt) = if let Some(ref raw_dir) = opts.dir {
        let expanded = expand_tilde(raw_dir);
        let dir = std::fs::canonicalize(&expanded)
            .with_context(|| format!("directory does not exist: {}", expanded.display()))?;
        if !dir.is_dir() {
            bail!("path is not a directory: {}", dir.display());
        }
        let found = load_project_marker_from(&dir);
        (dir, found)
    } else if let Some((root, marker)) = load_project_marker_with_root() {
        (root.clone(), Some((root, marker)))
    } else {
        (cwd, None)
    };

    let (marker_path, marker) = match marker_opt {
        Some((root, m)) => (Some(root.join(PROJECT_MARKER_FILE)), Some(m)),
        None => (None, None),
    };

    let workspace_id = opts
        .ws
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| marker.as_ref().map(|m| m.workspace_id.clone()))
        .context("missing workspace ID; pass --ws <id> or run inside a `kelson init` directory")?;
    kelson_core::validate_identifier("workspace_id", &workspace_id, false)?;

    let branch = opts
        .branch
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| marker.as_ref().map(|m| m.branch.clone()))
        .unwrap_or_else(|| "main".to_string());
    kelson_core::validate_identifier("branch", &branch, true)?;

    let explicit_data_dir = opts.data_dir.as_deref().map(expand_tilde);
    let effective_data_dir = resolve_data_dir(explicit_data_dir.as_deref(), marker.as_ref())?;
    let url_is_explicit = opts.url.as_deref().is_some_and(|s| !s.trim().is_empty())
        || std::env::var("KELSON_URL")
            .ok()
            .is_some_and(|s| !s.trim().is_empty());
    let live_url = resolve_daemon_url(
        opts.url.as_deref(),
        explicit_data_dir.as_deref(),
        &effective_data_dir,
        marker.as_ref(),
        opts.api_key.as_deref(),
    )
    .await;
    let effective_api_key = live_url.as_deref().and_then(|u| {
        effective_api_key_for_url(u, url_is_explicit, opts.api_key.as_deref()).map(str::to_string)
    });

    Ok(ResolvedSyncTarget {
        project_dir,
        marker_path,
        marker,
        workspace_id,
        branch,
        effective_data_dir,
        live_url,
        effective_api_key,
    })
}

pub(crate) fn decode_tar_entries(tar_bytes: &[u8]) -> Result<BTreeMap<String, LocalEntryKind>> {
    Ok(decode_tar_entries_and_dirs(tar_bytes)?.0)
}

fn decode_tar_entries_and_dirs(
    tar_bytes: &[u8],
) -> Result<(BTreeMap<String, LocalEntryKind>, BTreeSet<String>)> {
    let mut out = BTreeMap::new();
    let mut dirs = BTreeSet::new();
    let mut archive = Archive::new(tar_bytes);
    for item in archive.entries()? {
        let mut entry = item?;
        let raw_path = entry.path()?.to_string_lossy().into_owned();
        let Some(norm) = sanitize_sync_rel_path(&raw_path) else {
            continue;
        };
        let kind = entry.header().entry_type();
        if kind.is_file() {
            let mode = entry.header().mode().unwrap_or(0o644) & 0o777;
            let mut data = Vec::new();
            entry.read_to_end(&mut data)?;
            out.insert(
                norm,
                LocalEntryKind::File {
                    data,
                    mode: if mode == 0 { 0o644 } else { mode },
                },
            );
        } else if kind.is_symlink()
            && let Some(link) = entry.link_name()?
        {
            let target = link.to_string_lossy().into_owned();
            if symlink_stays_inside_root(&norm, &target) {
                out.insert(norm, LocalEntryKind::Symlink { target });
            }
        } else if kind.is_dir() {
            dirs.insert(norm);
        }
    }
    Ok((out, dirs))
}

async fn load_remote_tree(
    target: &ResolvedSyncTarget,
) -> Result<(String, BTreeMap<String, LocalEntryKind>)> {
    let (head, entries, _dirs) = load_remote_tree_with_dirs(target).await?;
    Ok((head, entries))
}

async fn load_remote_tree_with_dirs(
    target: &ResolvedSyncTarget,
) -> Result<(String, BTreeMap<String, LocalEntryKind>, BTreeSet<String>)> {
    let api_key = target.effective_api_key.as_deref();
    if let Some(ref base) = target.live_url {
        let ws_enc = urlencode_component(&target.workspace_id);
        let br_enc = urlencode_component(&target.branch);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        let mut head_req = client.get(format!("{base}/workspaces/{ws_enc}/head?branch={br_enc}"));
        if let Some(key) = api_key {
            head_req = head_req.bearer_auth(key);
        }
        let head_resp = head_req
            .send()
            .await
            .map_err(|e| format_reqwest_error(e, base, "fetch remote head"))?;
        if !head_resp.status().is_success() {
            let st = head_resp.status();
            let txt = head_resp.text().await.unwrap_or_default();
            return Err(format_http_status_error(
                st,
                &txt,
                base,
                "fetch remote head",
            ));
        }
        let head_body: Value = head_resp.json().await?;
        let head = head_body["head"].as_str().unwrap_or_default().to_string();

        let mut exp_req = client.get(format!(
            "{base}/workspaces/{ws_enc}/export?branch={br_enc}&format=tar"
        ));
        if let Some(key) = api_key {
            exp_req = exp_req.bearer_auth(key);
        }
        let exp_resp = exp_req
            .send()
            .await
            .map_err(|e| format_reqwest_error(e, base, "export workspace snapshot"))?;
        if !exp_resp.status().is_success() {
            let st = exp_resp.status();
            let txt = exp_resp.text().await.unwrap_or_default();
            return Err(format_http_status_error(
                st,
                &txt,
                base,
                "export workspace snapshot",
            ));
        }
        let bytes = exp_resp.bytes().await?;
        let (entries, dirs) = decode_tar_entries_and_dirs(&bytes)?;
        Ok((head, entries, dirs))
    } else {
        let state =
            AppState::open_with_config_async(local_app_config(target.effective_data_dir.clone()))
                .await?;
        let ws_id = WorkspaceId::new(&target.workspace_id);
        let branch = BranchName::new(&target.branch);
        let head = state.ws_store.head(&ws_id, &branch)?;
        let tar_bytes = crate::archive::export_tar_bytes(&state.ws_store, &ws_id, &head, false)?;
        let (entries, dirs) = decode_tar_entries_and_dirs(&tar_bytes)?;
        Ok((head.0, entries, dirs))
    }
}

fn entries_differ(a: &LocalEntryKind, b: &LocalEntryKind) -> bool {
    match (a, b) {
        (
            LocalEntryKind::File { data: da, mode: ma },
            LocalEntryKind::File { data: db, mode: mb },
        ) => da != db || ((*ma & 0o111) != 0) != ((*mb & 0o111) != 0),
        (LocalEntryKind::Symlink { target: ta }, LocalEntryKind::Symlink { target: tb }) => {
            ta != tb
        }
        _ => true,
    }
}

fn update_marker_head(target: &ResolvedSyncTarget, new_head: &str) {
    if let (Some(path), Some(mut marker)) = (target.marker_path.as_ref(), target.marker.clone())
        && marker.workspace_id == target.workspace_id
        && marker.branch == target.branch
    {
        marker.head = new_head.to_string();
        if let Ok(text) = serde_json::to_string_pretty(&marker) {
            let _ = std::fs::write(path, format!("{text}\n"));
        }
    }
}

fn render_text_file_diff(path: &str, remote: &[u8], local: &[u8]) -> String {
    let (Ok(old_s), Ok(new_s)) = (std::str::from_utf8(remote), std::str::from_utf8(local)) else {
        return format!("Binary files remote/{path} and local/{path} differ\n");
    };
    if old_s == new_s {
        return format!("Mode changed: {path}\n");
    }
    let old_lines: Vec<&str> = old_s.lines().collect();
    let new_lines: Vec<&str> = new_s.lines().collect();
    let mut out = format!("--- remote/{path}\n+++ local/{path}\n");
    let max_len = old_lines.len().max(new_lines.len());
    let mut shown = 0usize;
    for i in 0..max_len {
        let ol = old_lines.get(i).copied();
        let nl = new_lines.get(i).copied();
        if ol == nl {
            continue;
        }
        if let Some(l) = ol {
            out.push_str(&format!("-{l}\n"));
            shown += 1;
        }
        if let Some(l) = nl {
            out.push_str(&format!("+{l}\n"));
            shown += 1;
        }
        if shown >= 120 {
            out.push_str("... (diff truncated)\n");
            break;
        }
    }
    out
}

/// Formats a concise human-readable summary for workspace branch rollback.
pub fn format_rollback_summary(
    ws: &str,
    branch: &str,
    previous_head: &str,
    new_head: &str,
) -> String {
    let prev_short: String = previous_head.chars().take(12).collect();
    let new_short: String = new_head.chars().take(12).collect();
    format!("Rolled back {ws}:{branch} ({prev_short} -> {new_short})")
}

/// Calls `POST /workspaces/{ws}/rollback` and prints the previous head -> new head transition.
pub async fn cmd_ws_rollback(
    base_url: &str,
    api_key: Option<&str>,
    workspace_id: &str,
    branch: &str,
    target_commit: &str,
    expected_head: Option<&str>,
) -> Result<WorkspaceRollbackResponse> {
    let base = base_url.trim_end_matches('/');
    let ws_enc = urlencode_component(workspace_id);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let payload = WorkspaceRollbackRequest {
        branch: Some(branch.to_string()),
        target_commit: target_commit.to_string(),
        expected_head: expected_head
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from),
    };
    let mut req = client
        .post(format!("{base}/workspaces/{ws_enc}/rollback"))
        .json(&payload);
    if let Some(key) = api_key {
        req = req.bearer_auth(key);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format_reqwest_error(e, base, "rollback branch"))?;
    if !resp.status().is_success() {
        let st = resp.status();
        let txt = resp.text().await.unwrap_or_default();
        return Err(format_http_status_error(st, &txt, base, "rollback branch"));
    }
    let body: WorkspaceRollbackResponse = resp.json().await?;
    println!(
        "{}",
        format_rollback_summary(
            &body.workspace_id,
            &body.branch,
            &body.previous_head,
            &body.new_head,
        )
    );
    Ok(body)
}

/// Fetches the workspace's active `SubtreePolicy` from `GET /workspaces/{ws}/policy` (or the local
/// store when daemonless), falling back to `SubtreePolicy::default()` only if unavailable.
async fn load_workspace_subtree_policy(target: &ResolvedSyncTarget) -> SubtreePolicy {
    if let Some(ref base) = target.live_url {
        let ws_enc = urlencode_component(&target.workspace_id);
        if let Ok(client) = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
        {
            let mut req = client.get(format!("{base}/workspaces/{ws_enc}/policy"));
            if let Some(ref key) = target.effective_api_key {
                req = req.bearer_auth(key);
            }
            if let Ok(resp) = req.send().await
                && resp.status().is_success()
                && let Ok(pol) = resp.json::<WorkspacePolicyResponse>().await
                && let Ok(parsed) = subtree_policy_from_prefixes(&pol.scratch_prefixes)
            {
                return parsed;
            }
        }
        return SubtreePolicy::default();
    }

    if let Ok(state) =
        AppState::open_with_config_async(local_app_config(target.effective_data_dir.clone())).await
    {
        let ws_id = WorkspaceId::new(&target.workspace_id);
        if let Ok(policy) = state.ws_store.get_subtree_policy(&ws_id) {
            return policy;
        }
    }
    SubtreePolicy::default()
}

/// Compares the local project directory against the Kelson workspace branch.
pub async fn cmd_diff(opts: SyncOptions) -> Result<()> {
    let target = resolve_sync_target(&opts).await?;
    let policy = load_workspace_subtree_policy(&target).await;
    let (local_entries, skipped) = scan_local_project(&target.project_dir, &policy)?;
    let (remote_head, mut remote_entries) = load_remote_tree(&target).await?;
    remote_entries.retain(|path, _| policy.classify(path) != SubtreeClass::ScratchBlock);

    let mut all_paths: BTreeSet<&String> = BTreeSet::new();
    all_paths.extend(local_entries.keys());
    all_paths.extend(remote_entries.keys());

    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut removed = Vec::new();

    for path in all_paths {
        match (remote_entries.get(path), local_entries.get(path)) {
            (None, Some(_)) => added.push(path.as_str()),
            (Some(_), None) => removed.push(path.as_str()),
            (Some(r), Some(l)) if entries_differ(r, l) => modified.push(path.as_str()),
            _ => {}
        }
    }

    if added.is_empty() && modified.is_empty() && removed.is_empty() {
        println!(
            "No differences (workspace={}, branch={}, head={})",
            target.workspace_id,
            target.branch,
            remote_head.chars().take(12).collect::<String>()
        );
        if skipped.total() > 0 {
            let _ = std::io::stdout().flush();
            eprintln!("Skipped local entries: {}", skipped.format_human());
        }
        return Ok(());
    }

    println!(
        "Diff local ({}) <-> workspace '{}' (branch={}, head={}): +{} ~{} -{}",
        target.project_dir.display(),
        target.workspace_id,
        target.branch,
        remote_head.chars().take(12).collect::<String>(),
        added.len(),
        modified.len(),
        removed.len()
    );
    for p in &added {
        println!("A {p}");
    }
    for p in &modified {
        println!("M {p}");
    }
    for p in &removed {
        println!("D {p}");
    }
    for p in &modified {
        if let (
            Some(LocalEntryKind::File { data: r_data, .. }),
            Some(LocalEntryKind::File { data: l_data, .. }),
        ) = (remote_entries.get(*p), local_entries.get(*p))
        {
            print!("{}", render_text_file_diff(p, r_data, l_data));
        }
    }
    if skipped.total() > 0 {
        let _ = std::io::stdout().flush();
        eprintln!("Skipped local entries: {}", skipped.format_human());
    }
    Ok(())
}

/// Pushes local directory changes to a Kelson workspace branch (respecting `.gitignore`).
pub async fn cmd_push(opts: SyncOptions) -> Result<()> {
    let target = resolve_sync_target(&opts).await?;
    let policy = load_workspace_subtree_policy(&target).await;
    let (local_entries, skipped) = scan_local_project(&target.project_dir, &policy)?;
    let (_remote_head, remote_entries, remote_dirs) = load_remote_tree_with_dirs(&target).await?;

    let mut to_write: Vec<(&String, &LocalEntryKind)> = Vec::new();
    for (path, local) in &local_entries {
        let changed = match remote_entries.get(path) {
            None => true,
            Some(remote) => entries_differ(local, remote),
        };
        if changed {
            to_write.push((path, local));
        }
    }

    let mut to_delete: Vec<&String> = Vec::new();
    if opts.delete {
        for path in remote_entries.keys() {
            if !local_entries.contains_key(path) {
                to_delete.push(path);
            }
        }
    }

    if to_write.is_empty() && to_delete.is_empty() {
        println!(
            "Already up to date (workspace={}, branch={}).",
            target.workspace_id, target.branch
        );
        if skipped.total() > 0 {
            println!("  Skipped: {}", skipped.format_human());
        }
        return Ok(());
    }

    if opts.dry_run {
        println!(
            "[dry-run] Would push to workspace '{}' (branch={}): {} write(s), {} delete(s)",
            target.workspace_id,
            target.branch,
            to_write.len(),
            to_delete.len()
        );
        for (p, _) in &to_write {
            println!("  + {p}");
        }
        for p in &to_delete {
            println!("  - {p}");
        }
        if skipped.total() > 0 {
            println!("  Skipped: {}", skipped.format_human());
        }
        return Ok(());
    }

    let mut emptied_dirs: Vec<String> = Vec::new();
    if opts.delete {
        let deleted_set: BTreeSet<&str> = to_delete.iter().map(|p| p.as_str()).collect();
        let mut candidate_dirs: BTreeSet<String> = BTreeSet::new();
        for path in &to_delete {
            let mut cur = path.as_str();
            while let Some((parent, _)) = cur.rsplit_once('/') {
                if !candidate_dirs.insert(parent.to_string()) {
                    break;
                }
                cur = parent;
            }
        }
        for (path, _) in &to_write {
            if remote_dirs.contains(*path) {
                candidate_dirs.insert((*path).clone());
            }
            let prefix = format!("{path}/");
            for dir in remote_dirs
                .range(prefix.clone()..)
                .take_while(|d| d.starts_with(&prefix))
            {
                candidate_dirs.insert(dir.clone());
            }
        }
        let seed_dirs: Vec<String> = candidate_dirs.iter().cloned().collect();
        for seed in &seed_dirs {
            let prefix = format!("{seed}/");
            for dir in remote_dirs
                .range(prefix.clone()..)
                .take_while(|d| d.starts_with(&prefix))
            {
                candidate_dirs.insert(dir.clone());
            }
        }
        emptied_dirs = candidate_dirs
            .into_iter()
            .filter(|dir| {
                let prefix = format!("{dir}/");
                let has_remaining_remote = remote_entries
                    .range(prefix.clone()..)
                    .take_while(|(k, _)| k.starts_with(&prefix))
                    .any(|(k, _)| !deleted_set.contains(k.as_str()));
                let has_local_child = local_entries
                    .range(prefix.clone()..)
                    .next()
                    .is_some_and(|(k, _)| k.starts_with(&prefix));
                !has_remaining_remote && !has_local_child
            })
            .collect();
        // Prune deepest directories first so parents become empty before deletion.
        emptied_dirs.sort_by(|a, b| {
            b.matches('/')
                .count()
                .cmp(&a.matches('/').count())
                .then_with(|| b.len().cmp(&a.len()))
                .then_with(|| b.cmp(a))
        });
    }

    let commit_msg = opts.message.clone().unwrap_or_else(|| {
        format!(
            "kelson push ({} writes, {} deletes)",
            to_write.len(),
            to_delete.len()
        )
    });

    let new_head = if let Some(ref base) = target.live_url {
        let mut ops: Vec<BatchOp> =
            Vec::with_capacity(to_delete.len() + emptied_dirs.len() + to_write.len());
        // Apply deletes and emptied-directory prunes before writes so file<->dir replacements
        // never collide with stale files or leftover `working_tree.dirs` entries.
        for path in &to_delete {
            ops.push(BatchOp::Delete {
                path: (*path).clone(),
                recursive: Some(false),
                force: Some(true),
            });
        }
        for dir in &emptied_dirs {
            ops.push(BatchOp::Delete {
                path: dir.clone(),
                recursive: Some(false),
                force: Some(true),
            });
        }
        for (path, entry) in &to_write {
            match entry {
                LocalEntryKind::File { data, mode } => {
                    let executable = Some((*mode & 0o111) != 0);
                    match std::str::from_utf8(data) {
                        Ok(text) => ops.push(BatchOp::Write {
                            path: (*path).clone(),
                            content: Some(text.to_string()),
                            content_b64: None,
                            executable,
                        }),
                        Err(_) => ops.push(BatchOp::Write {
                            path: (*path).clone(),
                            content: None,
                            content_b64: Some(BASE64.encode(data)),
                            executable,
                        }),
                    }
                }
                LocalEntryKind::Symlink {
                    target: link_target,
                } => {
                    ops.push(BatchOp::Symlink {
                        path: (*path).clone(),
                        target: link_target.clone(),
                    });
                }
            }
        }

        let ws_enc = urlencode_component(&target.workspace_id);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let mut last_ver = String::new();
        for chunk in ops.chunks(250) {
            let body = FsBatchRequest {
                branch: Some(target.branch.clone()),
                message: Some(commit_msg.clone()),
                ops: chunk.to_vec(),
            };
            let mut req = client
                .post(format!("{base}/workspaces/{ws_enc}/fs/batch"))
                .json(&body);
            if let Some(ref key) = target.effective_api_key {
                req = req.bearer_auth(key);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format_reqwest_error(e, base, "push batch"))?;
            if !resp.status().is_success() {
                let st = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                return Err(format_http_status_error(st, &txt, base, "push batch"));
            }
            let parsed: Value = resp.json().await?;
            if let Some(v) = parsed["version"].as_str() {
                last_ver = v.to_string();
            }
        }
        last_ver
    } else {
        let state =
            AppState::open_with_config_async(local_app_config(target.effective_data_dir.clone()))
                .await?;
        let ws_id = WorkspaceId::new(&target.workspace_id);
        let branch = BranchName::new(&target.branch);
        let mut tx = state
            .ws_store
            .begin(&ws_id, &branch, Provenance::system())?;
        // Apply deletes and prune emptied ancestor directories before writing replacements.
        for path in &to_delete {
            tx.rm_opts(path, false, true)?;
        }
        for dir in &emptied_dirs {
            let _ = tx.rmdir_if_empty(dir);
        }
        for (path, entry) in &to_write {
            match entry {
                LocalEntryKind::File { data, mode } => {
                    tx.write_with_mode(path, data, *mode)?;
                }
                LocalEntryKind::Symlink {
                    target: link_target,
                } => {
                    tx.write_symlink(path, link_target)?;
                }
            }
        }
        let commit = tx.commit(commit_msg)?;
        commit.id.0
    };

    update_marker_head(&target, &new_head);
    println!(
        "Pushed to workspace '{}' (branch={}, head={})\n  Written: {} entries, Deleted: {} entries\n  Skipped: {}",
        target.workspace_id,
        target.branch,
        new_head.chars().take(12).collect::<String>(),
        to_write.len(),
        to_delete.len(),
        skipped.format_human()
    );
    Ok(())
}

/// Validates and prepares a destination path inside `canon_root` for `kelson pull`.
/// Rejects reserved paths (`.git`, `.kelson-data`, `.kelson.json`), backslashes/NUL/drive prefixes,
/// any symlink component in the parent chain, and any canonical parent escaping `canon_root`.
fn safe_prepare_pull_destination(
    canon_root: &Path,
    rel: &str,
    allow_replace_empty_dir: bool,
) -> Result<PathBuf> {
    let clean = sanitize_sync_rel_path(rel)
        .ok_or_else(|| anyhow::anyhow!("refusing to pull unsafe or reserved path: '{rel}'"))?;
    let parts: Vec<&str> = clean.split('/').collect();
    let (file_name, parent_parts) = parts
        .split_last()
        .ok_or_else(|| anyhow::anyhow!("empty pull path"))?;

    let mut cur = canon_root.to_path_buf();
    for seg in parent_parts {
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "refusing to traverse symlink parent '{}' while pulling '{clean}'",
                        cur.display()
                    );
                }
                if !meta.file_type().is_dir() {
                    bail!(
                        "parent component '{}' is not a directory while pulling '{clean}'",
                        cur.display()
                    );
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&cur)?;
            }
            Err(err) => return Err(err.into()),
        }
    }

    let canon_parent = std::fs::canonicalize(&cur)?;
    if !canon_parent.starts_with(canon_root) {
        bail!(
            "refusing to write outside project directory for '{clean}' (resolved parent: {})",
            canon_parent.display()
        );
    }

    let dst = canon_parent.join(file_name);
    if let Ok(meta) = std::fs::symlink_metadata(&dst) {
        if meta.file_type().is_dir() {
            if !allow_replace_empty_dir || std::fs::remove_dir(&dst).is_err() {
                bail!("refusing to overwrite existing directory '{clean}' with file/symlink");
            }
        } else {
            std::fs::remove_file(&dst)?;
        }
    }
    Ok(dst)
}

fn safe_delete_pull_path(canon_root: &Path, rel: &str) -> Result<()> {
    let Some(clean) = sanitize_sync_rel_path(rel) else {
        return Ok(());
    };
    let parts: Vec<&str> = clean.split('/').collect();
    let Some((file_name, parent_parts)) = parts.split_last() else {
        return Ok(());
    };
    let mut cur = canon_root.to_path_buf();
    for seg in parent_parts {
        cur.push(seg);
        let Ok(meta) = std::fs::symlink_metadata(&cur) else {
            return Ok(());
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Ok(());
        }
    }
    let Ok(canon_parent) = std::fs::canonicalize(&cur) else {
        return Ok(());
    };
    if !canon_parent.starts_with(canon_root) {
        return Ok(());
    }
    let dst = canon_parent.join(file_name);
    if dst.symlink_metadata().is_ok() {
        let _ = std::fs::remove_file(&dst);
        let mut p_opt = dst.parent();
        while let Some(p) = p_opt {
            if p == canon_root {
                break;
            }
            if std::fs::remove_dir(p).is_err() {
                break;
            }
            p_opt = p.parent();
        }
    }
    Ok(())
}

/// Pulls files from a Kelson workspace branch into the local project directory.
pub async fn cmd_pull(opts: SyncOptions) -> Result<()> {
    let target = resolve_sync_target(&opts).await?;
    let canon_root = std::fs::canonicalize(&target.project_dir).with_context(|| {
        format!(
            "failed to canonicalize target directory: {}",
            target.project_dir.display()
        )
    })?;
    let policy = load_workspace_subtree_policy(&target).await;
    let (local_entries, _skipped) = scan_local_project(&canon_root, &policy)?;
    let (remote_head, mut remote_entries) = load_remote_tree(&target).await?;
    remote_entries.retain(|path, _| policy.classify(path) != SubtreeClass::ScratchBlock);

    let mut to_write: Vec<(&String, &LocalEntryKind)> = Vec::new();
    for (path, remote) in &remote_entries {
        let changed = match local_entries.get(path) {
            None => true,
            Some(local) => entries_differ(remote, local),
        };
        if changed {
            to_write.push((path, remote));
        }
    }

    let mut to_delete: Vec<&String> = Vec::new();
    if opts.delete {
        for path in local_entries.keys() {
            if !remote_entries.contains_key(path) {
                to_delete.push(path);
            }
        }
    }

    if to_write.is_empty() && to_delete.is_empty() {
        println!(
            "Already up to date (workspace={}, branch={}, head={}).",
            target.workspace_id,
            target.branch,
            remote_head.chars().take(12).collect::<String>()
        );
        return Ok(());
    }

    if opts.dry_run {
        println!(
            "[dry-run] Would pull from workspace '{}' (branch={}, head={}): {} write(s), {} delete(s)",
            target.workspace_id,
            target.branch,
            remote_head.chars().take(12).collect::<String>(),
            to_write.len(),
            to_delete.len()
        );
        for (p, _) in &to_write {
            println!("  + {p}");
        }
        for p in &to_delete {
            println!("  - {p}");
        }
        return Ok(());
    }

    // Pre-validate every path, ensure no symlink entry is used as a parent of another entry,
    // and validate all resulting symlink chains (local + incoming) against multi-hop root escapes.
    let delete_set: BTreeSet<&str> = to_delete.iter().map(|p| p.as_str()).collect();
    let overwrite_set: BTreeSet<&str> = to_write.iter().map(|(p, _)| p.as_str()).collect();
    let mut combined_symlinks: BTreeMap<String, String> = BTreeMap::new();
    for (rel, entry) in &local_entries {
        if delete_set.contains(rel.as_str()) || overwrite_set.contains(rel.as_str()) {
            continue;
        }
        if let LocalEntryKind::Symlink { target } = entry
            && let Some(clean) = sanitize_sync_rel_path(rel)
        {
            combined_symlinks.insert(clean, target.clone());
        }
    }
    let mut clean_writes: Vec<String> = Vec::with_capacity(to_write.len());
    for (rel, entry) in &to_write {
        let Some(clean) = sanitize_sync_rel_path(rel) else {
            bail!("refusing to pull unsafe or reserved path: '{rel}'");
        };
        if let LocalEntryKind::Symlink { target } = entry {
            if !symlink_stays_inside_root(&clean, target) {
                bail!("refusing to create escaping symlink '{rel}' -> '{target}'");
            }
            combined_symlinks.insert(clean.clone(), target.clone());
        }
        clean_writes.push(clean);
    }
    for (rel, entry) in &remote_entries {
        if let LocalEntryKind::Symlink { target } = entry
            && let Some(clean) = sanitize_sync_rel_path(rel)
        {
            combined_symlinks
                .entry(clean)
                .or_insert_with(|| target.clone());
        }
    }
    for clean in &clean_writes {
        let mut prefix = String::new();
        let segs: Vec<&str> = clean.split('/').collect();
        for seg in &segs[..segs.len().saturating_sub(1)] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if combined_symlinks.contains_key(&prefix) {
                bail!("refusing to extract '{clean}' through symlink parent '{prefix}'");
            }
        }
    }
    if !combined_symlinks.is_empty() {
        kelson_fs::validate_all_symlink_chains(&combined_symlinks)
            .map_err(|e| anyhow::anyhow!("refusing to pull unsafe symlink chain: {e}"))?;
    }

    // Apply deletes before writes so file<->directory replacements never collide.
    for rel in &to_delete {
        safe_delete_pull_path(&canon_root, rel)?;
    }

    for (rel, entry) in &to_write {
        let dst = safe_prepare_pull_destination(&canon_root, rel, opts.delete)?;
        match entry {
            LocalEntryKind::File { data, mode } => {
                std::fs::write(&dst, data)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let perms = if (*mode & 0o111) != 0 { 0o755 } else { 0o644 };
                    let _ = std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(perms));
                }
            }
            LocalEntryKind::Symlink {
                target: link_target,
            } => {
                if !symlink_stays_inside_root(rel, link_target) {
                    bail!("refusing to create escaping symlink '{rel}' -> '{link_target}'");
                }
                #[cfg(unix)]
                {
                    std::os::unix::fs::symlink(link_target, &dst)?;
                }
                #[cfg(not(unix))]
                {
                    std::fs::write(&dst, link_target.as_bytes())?;
                }
            }
        }
    }

    update_marker_head(&target, &remote_head);
    println!(
        "Pulled from workspace '{}' (branch={}, head={})\n  Written: {} entries, Deleted: {} entries",
        target.workspace_id,
        target.branch,
        remote_head.chars().take(12).collect::<String>(),
        to_write.len(),
        to_delete.len()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Garbage Collection (`kelson gc`) & Audit Verification (`kelson audit verify`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct GcOptions {
    pub data_dir: Option<PathBuf>,
    pub pg_url: Option<String>,
    pub pg_pool_size: Option<usize>,
    pub s3_endpoint: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_region: Option<String>,
    pub s3_access_key: Option<String>,
    pub s3_secret_key: Option<String>,
    pub s3_session_token: Option<String>,
    pub s3_cache_dir: Option<PathBuf>,
    pub s3_cache_mb: Option<usize>,
    pub json: bool,
}

fn gc_app_config(effective_data_dir: PathBuf, opts: &GcOptions) -> AppConfig {
    let mut cfg = local_app_config(effective_data_dir);
    if opts.pg_url.as_deref().is_some_and(|s| !s.trim().is_empty()) {
        cfg.pg_url = opts.pg_url.clone();
    }
    if opts.pg_pool_size.is_some() {
        cfg.pg_pool_size = opts.pg_pool_size;
    }
    if opts
        .s3_endpoint
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        cfg.s3_endpoint = opts.s3_endpoint.clone();
    }
    if opts
        .s3_bucket
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        cfg.s3_bucket = opts.s3_bucket.clone();
    }
    if opts
        .s3_region
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        cfg.s3_region = opts.s3_region.clone();
    }
    if opts
        .s3_access_key
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        cfg.s3_access_key = opts.s3_access_key.clone();
    }
    if opts
        .s3_secret_key
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        cfg.s3_secret_key = opts.s3_secret_key.clone();
    }
    if opts
        .s3_session_token
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        cfg.s3_session_token = opts.s3_session_token.clone();
    }
    if opts.s3_cache_dir.is_some() {
        cfg.s3_cache_dir = opts.s3_cache_dir.clone();
    }
    if opts.s3_cache_mb.is_some() {
        cfg.s3_cache_mb = opts.s3_cache_mb;
    }
    cfg
}

/// Runs local single-node unreferenced object garbage collection.
pub async fn cmd_gc(opts: GcOptions) -> Result<()> {
    let marker = load_project_marker();
    let explicit_data_dir = opts.data_dir.as_deref().map(expand_tilde);
    let effective_data_dir = resolve_data_dir(explicit_data_dir.as_deref(), marker.as_ref())?;
    let cfg = gc_app_config(effective_data_dir.clone(), &opts);
    let state = AppState::open_with_config_async(cfg).await?;
    let report = tokio::task::spawn_blocking(move || state.run_gc_sync())
        .await
        .context("gc task join failed")??;

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Single-node garbage collection complete ({}):\n  Commits kept:    {}\n  Trees deleted:   {}\n  Blobs deleted:   {}\n  Bytes reclaimed: {}",
            effective_data_dir.display(),
            report.commits_kept,
            report.trees_deleted,
            report.blobs_deleted,
            report.bytes_reclaimed,
        );
        if let Some(ref b) = report.block_gc {
            println!(
                "  Block packs:     live={} grace={} deleted={} manifests_deleted={} reclaimed={}",
                b.live_packs_kept,
                b.grace_period_kept,
                b.deleted_packs,
                b.deleted_manifests,
                b.reclaimed_bytes,
            );
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct AuditVerifyOptions {
    pub url: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub api_key: Option<String>,
    pub json: bool,
}

/// Verifies the tamper-evident append-only audit hash chain (exits non-zero if invalid).
pub async fn cmd_audit_verify(opts: AuditVerifyOptions) -> Result<()> {
    let marker = load_project_marker();
    let explicit_data_dir = opts.data_dir.as_deref().map(expand_tilde);
    let effective_data_dir = resolve_data_dir(explicit_data_dir.as_deref(), marker.as_ref())?;
    let url_is_explicit = opts.url.as_deref().is_some_and(|s| !s.trim().is_empty())
        || std::env::var("KELSON_URL")
            .ok()
            .is_some_and(|s| !s.trim().is_empty());
    let live_url = resolve_daemon_url(
        opts.url.as_deref(),
        explicit_data_dir.as_deref(),
        &effective_data_dir,
        marker.as_ref(),
        opts.api_key.as_deref(),
    )
    .await;

    if let Some(base) = live_url {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let mut req = client.get(format!("{base}/audit/verify"));
        if let Some(key) =
            effective_api_key_for_url(&base, url_is_explicit, opts.api_key.as_deref())
        {
            req = req.bearer_auth(key);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or_else(
            |_| serde_json::json!({ "valid": false, "error": format!("HTTP {status}") }),
        );
        let valid = status.is_success() && body["valid"].as_bool().unwrap_or(false);
        if opts.json {
            println!("{}", serde_json::to_string_pretty(&body)?);
        } else if valid {
            let count = body["count"]
                .as_u64()
                .or_else(|| body["record_count"].as_u64())
                .unwrap_or(0);
            println!("Audit hash chain VALID ({count} records verified via {base})");
        } else {
            let err = body["error"]
                .as_str()
                .unwrap_or("audit hash chain integrity check failed");
            eprintln!("Audit hash chain INVALID: {err}");
        }
        if !valid {
            bail!("audit hash chain verification failed");
        }
        return Ok(());
    }

    let db_path = effective_data_dir.join("tx.db");
    let tx_store = TxStore::open(&db_path)
        .with_context(|| format!("failed to open transaction store at {}", db_path.display()))?;
    let source_label = db_path.display().to_string();
    match tx_store.verify_audit_chain() {
        Ok(count) => {
            let payload = serde_json::json!({
                "valid": true,
                "count": count,
                "backend": tx_store.backend_name(),
                "db_path": source_label,
            });
            if opts.json {
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!("Audit hash chain VALID ({count} records verified at {source_label})");
            }
            Ok(())
        }
        Err(err) => {
            let payload = serde_json::json!({
                "valid": false,
                "error": err.to_string(),
                "backend": tx_store.backend_name(),
                "db_path": source_label,
            });
            if opts.json {
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                eprintln!("Audit hash chain INVALID: {err}");
            }
            bail!("audit hash chain verification failed: {err}");
        }
    }
}

// ---------------------------------------------------------------------------
// Firecracker Setup & Diagnostics (`kelson setup firecracker`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SetupFirecrackerOptions {
    pub fc_bin: Option<PathBuf>,
    pub fc_kernel: Option<PathBuf>,
    pub fc_rootfs: Option<PathBuf>,
    pub ublkd_bin: Option<PathBuf>,
    pub json: bool,
}

fn find_sibling_or_path(
    name: &str,
    explicit: Option<&Path>,
    extra_dirs: &[&str],
) -> Option<PathBuf> {
    if let Some(p) = explicit {
        let exp = expand_tilde(p);
        if exp.is_file() {
            return Some(exp);
        }
    }
    if let Some(found) = tool_exists_in_path_or_dirs(name, extra_dirs) {
        return Some(found);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    None
}

/// Checks every prerequisite required for `firecracker-ublk` microVM mode and prints exact setup commands.
pub fn cmd_setup_firecracker(opts: SetupFirecrackerOptions) -> Result<()> {
    let mut checks = Vec::new();
    let e2fs_extra = [
        "/opt/homebrew/opt/e2fsprogs/sbin",
        "/usr/local/opt/e2fsprogs/sbin",
        "/sbin",
        "/usr/sbin",
    ];
    let default_fc_dir = kelson_home_dir()
        .map(|h| h.join("firecracker"))
        .unwrap_or_else(|_| PathBuf::from("~/.kelson/firecracker"));

    // 1. /dev/kvm
    let kvm_ok = cfg!(target_os = "linux") && kelson_compute::has_kvm();
    checks.push(DoctorCheck {
        name: "kvm".into(),
        status: if kvm_ok { "ok" } else { "missing" },
        detail: if kvm_ok {
            "/dev/kvm read/write accessible".into()
        } else if !cfg!(target_os = "linux") {
            format!("Linux host required (current OS: {})", std::env::consts::OS)
        } else if Path::new("/dev/kvm").exists() {
            "/dev/kvm exists but current user lacks read/write access".into()
        } else {
            "/dev/kvm not found".into()
        },
        hint: (!kvm_ok && cfg!(target_os = "linux")).then(|| {
            "sudo usermod -aG kvm \"$USER\" && newgrp kvm  # or enable nested virtualization in host/BIOS".into()
        }),
    });

    // 2. ublk_drv kernel module & /dev/ublk-control
    let ublk_module_loaded =
        cfg!(target_os = "linux") && Path::new("/sys/module/ublk_drv").is_dir();
    let ublk_dev_ok = cfg!(target_os = "linux")
        && std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/ublk-control")
            .is_ok();
    checks.push(DoctorCheck {
        name: "ublk_drv".into(),
        status: if ublk_dev_ok {
            "ok"
        } else if ublk_module_loaded {
            "warn"
        } else {
            "missing"
        },
        detail: if ublk_dev_ok {
            "/dev/ublk-control accessible (ublk_drv loaded)".into()
        } else if ublk_module_loaded {
            "ublk_drv loaded, but /dev/ublk-control requires root/CAP_SYS_ADMIN".into()
        } else {
            "ublk_drv kernel module not loaded (/dev/ublk-control missing)".into()
        },
        hint: (!ublk_dev_ok && cfg!(target_os = "linux")).then(|| {
            "sudo modprobe ublk_drv && echo ublk_drv | sudo tee /etc/modules-load.d/ublk.conf"
                .into()
        }),
    });

    // 3. e2fsprogs (mke2fs, e2fsck, debugfs)
    let mke2fs = tool_exists_in_path_or_dirs("mke2fs", &e2fs_extra);
    let e2fsck = tool_exists_in_path_or_dirs("e2fsck", &e2fs_extra);
    let debugfs = tool_exists_in_path_or_dirs("debugfs", &e2fs_extra);
    let e2fs_ok = mke2fs.is_some() && e2fsck.is_some() && debugfs.is_some();
    checks.push(DoctorCheck {
        name: "e2fsprogs".into(),
        status: if e2fs_ok { "ok" } else { "missing" },
        detail: format!(
            "mke2fs={}, e2fsck={}, debugfs={}",
            mke2fs
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "missing".into()),
            e2fsck
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "missing".into()),
            debugfs
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "missing".into()),
        ),
        hint: (!e2fs_ok).then(|| "sudo apt-get update && sudo apt-get install -y e2fsprogs".into()),
    });

    // 4. firecracker binary
    let fc_bin_opt = opts
        .fc_bin
        .clone()
        .or_else(|| std::env::var("KELSON_FC_BIN").ok().map(PathBuf::from));
    let fc_path = find_sibling_or_path("firecracker", fc_bin_opt.as_deref(), &["/usr/local/bin"]);
    checks.push(DoctorCheck {
        name: "firecracker".into(),
        status: if fc_path.is_some() { "ok" } else { "missing" },
        detail: fc_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "firecracker binary not found in PATH or --fc-bin".into()),
        hint: fc_path.is_none().then(|| {
            "Download Firecracker release from https://github.com/firecracker-microvm/firecracker/releases and install firecracker + jailer to /usr/local/bin".into()
        }),
    });

    // 5. jailer binary
    let jailer_path = find_sibling_or_path("jailer", None, &["/usr/local/bin"]);
    checks.push(DoctorCheck {
        name: "jailer".into(),
        status: if jailer_path.is_some() { "ok" } else { "warn" },
        detail: jailer_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "jailer binary not found (optional, recommended for multi-tenant isolation)".into()),
        hint: jailer_path.is_none().then(|| {
            "Install `jailer` alongside `firecracker` in /usr/local/bin and pass --fc-jailer-bin".into()
        }),
    });

    // 6. kelson-ublkd
    let ublkd_opt = opts
        .ublkd_bin
        .clone()
        .or_else(|| std::env::var("KELSON_UBLKD_BIN").ok().map(PathBuf::from));
    let ublkd_path =
        find_sibling_or_path("kelson-ublkd", ublkd_opt.as_deref(), &["/usr/local/bin"]);
    checks.push(DoctorCheck {
        name: "kelson-ublkd".into(),
        status: if ublkd_path.is_some() { "ok" } else { "missing" },
        detail: ublkd_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "kelson-ublkd binary not found".into()),
        hint: ublkd_path.is_none().then(|| {
            "cargo build --release -p kelson-ublkd && sudo install -m 755 target/release/kelson-ublkd /usr/local/bin/".into()
        }),
    });

    // 7. kelson-guest-agent
    let guest_agent_path = find_sibling_or_path("kelson-guest-agent", None, &["/usr/local/bin"]);
    checks.push(DoctorCheck {
        name: "kelson-guest-agent".into(),
        status: if guest_agent_path.is_some() { "ok" } else { "warn" },
        detail: guest_agent_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "kelson-guest-agent not found on host (must be baked into guest rootfs)".into()),
        hint: guest_agent_path.is_none().then(|| {
            "cargo build --release -p kelson-guest-agent  # bake into rootfs.ext4 at /usr/local/bin/kelson-guest-agent".into()
        }),
    });

    // 8. Kernel path
    let kernel_cand = opts
        .fc_kernel
        .as_deref()
        .map(expand_tilde)
        .or_else(|| {
            std::env::var("KELSON_FC_KERNEL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|s| expand_tilde(Path::new(&s)))
        })
        .unwrap_or_else(|| default_fc_dir.join("vmlinux"));
    let kernel_ok = kernel_cand.is_file();
    checks.push(DoctorCheck {
        name: "fc_kernel".into(),
        status: if kernel_ok { "ok" } else { "missing" },
        detail: if kernel_ok {
            kernel_cand.display().to_string()
        } else {
            format!("missing ({})", kernel_cand.display())
        },
        hint: (!kernel_ok).then(|| {
            format!(
                "Place an uncompressed Firecracker vmlinux kernel at {} or set KELSON_FC_KERNEL",
                kernel_cand.display()
            )
        }),
    });

    // 9. Rootfs path
    let rootfs_cand = opts
        .fc_rootfs
        .as_deref()
        .map(expand_tilde)
        .or_else(|| {
            std::env::var("KELSON_FC_ROOTFS")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|s| expand_tilde(Path::new(&s)))
        })
        .unwrap_or_else(|| default_fc_dir.join("rootfs.ext4"));
    let rootfs_ok = rootfs_cand.is_file();
    checks.push(DoctorCheck {
        name: "fc_rootfs".into(),
        status: if rootfs_ok { "ok" } else { "missing" },
        detail: if rootfs_ok {
            rootfs_cand.display().to_string()
        } else {
            format!("missing ({})", rootfs_cand.display())
        },
        hint: (!rootfs_ok).then(|| {
            format!(
                "Build a guest ext4 rootfs containing kelson-guest-agent at {} or set KELSON_FC_ROOTFS",
                rootfs_cand.display()
            )
        }),
    });

    let ready = kvm_ok
        && ublk_dev_ok
        && e2fs_ok
        && fc_path.is_some()
        && ublkd_path.is_some()
        && kernel_ok
        && rootfs_ok;
    let run_cmd = format!(
        "kelson up --backend firecracker --fc-kernel {} --fc-rootfs {}",
        kernel_cand.display(),
        rootfs_cand.display()
    );

    if opts.json {
        let payload = serde_json::json!({
            "ready": ready,
            "checks": checks,
            "run_command": run_cmd,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    println!("Kelson Firecracker + ublk Setup Diagnostics");
    println!("-------------------------------------------");
    for c in &checks {
        let tag = match c.status {
            "ok" => "OK     ",
            "warn" => "WARN   ",
            _ => "MISSING",
        };
        println!("[{tag}] {:<20} {}", c.name, c.detail);
        if let Some(ref hint) = c.hint {
            println!("          setup: {hint}");
        }
    }
    println!(
        "\nStatus: {}",
        if ready {
            "READY for Firecracker+ublk microVMs"
        } else {
            "INCOMPLETE — resolve MISSING checks above (Docker/local backends remain available)"
        }
    );
    println!("Launch command:\n  {run_cmd}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_tilde_expands_home_and_preserves_other_paths() {
        let home = Path::new("/home/testuser");
        assert_eq!(
            expand_tilde_with_home("~", Some(home)),
            PathBuf::from("/home/testuser")
        );
        assert_eq!(
            expand_tilde_with_home("~/.kelson/data", Some(home)),
            PathBuf::from("/home/testuser/.kelson/data")
        );
        assert_eq!(
            expand_tilde_with_home("~other/data", Some(home)),
            PathBuf::from("~other/data")
        );
        assert_eq!(
            expand_tilde_with_home("/var/lib/kelson", Some(home)),
            PathBuf::from("/var/lib/kelson")
        );
        assert_eq!(
            expand_tilde_with_home("relative/dir", Some(home)),
            PathBuf::from("relative/dir")
        );
        assert_eq!(
            expand_tilde_with_home("~/.kelson/data", None),
            PathBuf::from("~/.kelson/data")
        );
    }

    #[test]
    fn gitignore_parser_supports_globs_dirs_negation_comments_and_nested_rules() {
        let mut gi = GitIgnoreMatcher::new();
        gi.push_rules(
            "",
            "\
# comment line
*.log
!important.log
build/
/root_only.txt
docs/**/*.tmp
cache/[0-9]?.dat
",
        );
        gi.push_rules(
            "sub",
            "\
*.bak
!keep.bak
/local.out
",
        );

        assert!(gi.is_ignored("app.log", false));
        assert!(gi.is_ignored("nested/app.log", false));
        assert!(!gi.is_ignored("important.log", false));
        assert!(!gi.is_ignored("nested/important.log", false));

        // Directory-only rule ignores both directory and files underneath it, not a same-named file.
        assert!(gi.is_ignored("build", true));
        assert!(gi.is_ignored("build/out.o", false));
        assert!(gi.is_ignored("pkg/build", true));
        assert!(!gi.is_ignored("build", false));

        // Anchored root rule.
        assert!(gi.is_ignored("root_only.txt", false));
        assert!(!gi.is_ignored("sub/root_only.txt", false));

        // Double-star and character classes.
        assert!(gi.is_ignored("docs/a.tmp", false));
        assert!(gi.is_ignored("docs/a/b/c.tmp", false));
        assert!(gi.is_ignored("cache/4a.dat", false));
        assert!(!gi.is_ignored("cache/aa.dat", false));

        // Nested sub/.gitignore rules scoped only to sub/.
        assert!(gi.is_ignored("sub/foo.bak", false));
        assert!(gi.is_ignored("sub/deep/foo.bak", false));
        assert!(!gi.is_ignored("sub/keep.bak", false));
        assert!(!gi.is_ignored("other/foo.bak", false));
        assert!(gi.is_ignored("sub/local.out", false));
        assert!(!gi.is_ignored("sub/deep/local.out", false));
    }

    #[test]
    fn scan_local_project_respects_gitignore_and_tracks_skip_summary() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        std::fs::write(root.join(".gitignore"), "*.log\n!keep.log\nignored_dir/\n").unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("ignored_dir")).unwrap();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::create_dir_all(root.join("node_modules/pkg")).unwrap();

        std::fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(root.join("debug.log"), "noise\n").unwrap();
        std::fs::write(root.join("keep.log"), "important\n").unwrap();
        std::fs::write(root.join("ignored_dir/secret.txt"), "skip\n").unwrap();
        std::fs::write(root.join("sub/.gitignore"), "*.tmp\n").unwrap();
        std::fs::write(root.join("sub/a.tmp"), "tmp\n").unwrap();
        std::fs::write(root.join("sub/ok.txt"), "ok\n").unwrap();
        std::fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(root.join(".kelson.json"), "{}\n").unwrap();
        std::fs::write(root.join("node_modules/pkg/index.js"), "1\n").unwrap();

        // Create a file exceeding MAX_FILE_BYTES (sparse/zero-filled).
        let huge = std::fs::File::create(root.join("huge.bin")).unwrap();
        huge.set_len((MAX_FILE_BYTES + 1) as u64).unwrap();

        // Escaping symlink (Unix).
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/passwd", root.join("escape.link")).unwrap();
        }

        let (entries, summary) = scan_local_project(root, &SubtreePolicy::default()).unwrap();
        assert!(entries.contains_key("src/main.rs"));
        assert!(entries.contains_key("keep.log"));
        assert!(entries.contains_key("sub/ok.txt"));
        assert!(!entries.contains_key("debug.log"));
        assert!(!entries.contains_key("ignored_dir/secret.txt"));
        assert!(!entries.contains_key("sub/a.tmp"));
        assert!(!entries.contains_key("huge.bin"));
        assert!(!entries.contains_key(".git/HEAD"));
        assert!(!entries.contains_key(".kelson.json"));

        // debug.log + ignored_dir + sub/a.tmp => 3 gitignore skips
        assert_eq!(summary.gitignore, 3);
        assert_eq!(summary.scratch, 1);
        assert_eq!(summary.too_large, 1);
        #[cfg(unix)]
        assert_eq!(summary.escaping_symlink, 1);
        let human = summary.format_human();
        assert!(human.contains(".gitignore=3"), "got: {human}");
        assert!(human.contains(">MAX_FILE_BYTES=1"), "got: {human}");
    }

    #[tokio::test]
    async fn push_diff_pull_roundtrip_with_dry_run_and_delete() {
        let data_dir = tempfile::tempdir().unwrap();
        let proj_dir = tempfile::tempdir().unwrap();

        std::fs::write(proj_dir.path().join(".gitignore"), "*.log\n").unwrap();
        std::fs::write(proj_dir.path().join("hello.txt"), "v1\n").unwrap();
        std::fs::write(proj_dir.path().join("drop.log"), "ignored\n").unwrap();

        // Initialize workspace in local store.
        cmd_init(InitOptions {
            dir: proj_dir.path().to_path_buf(),
            ws: Some("sync-ws".to_string()),
            branch: "main".to_string(),
            url: None,
            data_dir: Some(data_dir.path().to_path_buf()),
            api_key: None,
            no_import: false,
        })
        .await
        .unwrap();

        // Modify locally + add a file; dry-run push must not change workspace.
        std::fs::write(proj_dir.path().join("hello.txt"), "v2\n").unwrap();
        std::fs::write(proj_dir.path().join("extra.txt"), "new\n").unwrap();
        cmd_push(SyncOptions {
            dir: Some(proj_dir.path().to_path_buf()),
            ws: None,
            branch: None,
            url: None,
            data_dir: Some(data_dir.path().to_path_buf()),
            api_key: None,
            dry_run: true,
            delete: false,
            message: None,
        })
        .await
        .unwrap();

        let state = AppState::open(data_dir.path()).unwrap();
        let ws = WorkspaceId::new("sync-ws");
        let main = BranchName::main_branch();
        let head = state.ws_store.head(&ws, &main).unwrap();
        assert_eq!(
            state.ws_store.read_text(&ws, &head, "hello.txt").unwrap(),
            "v1\n"
        );

        // Real push applies changes and still skips drop.log.
        cmd_push(SyncOptions {
            dir: Some(proj_dir.path().to_path_buf()),
            ws: None,
            branch: None,
            url: None,
            data_dir: Some(data_dir.path().to_path_buf()),
            api_key: None,
            dry_run: false,
            delete: false,
            message: Some("push v2".to_string()),
        })
        .await
        .unwrap();
        let head2 = state.ws_store.head(&ws, &main).unwrap();
        assert_eq!(
            state.ws_store.read_text(&ws, &head2, "hello.txt").unwrap(),
            "v2\n"
        );
        assert_eq!(
            state.ws_store.read_text(&ws, &head2, "extra.txt").unwrap(),
            "new\n"
        );
        assert!(state.ws_store.read_text(&ws, &head2, "drop.log").is_err());

        // Remote edit, then pull into local dir.
        let mut tx = state
            .ws_store
            .begin(&ws, &main, Provenance::system())
            .unwrap();
        tx.write("remote.txt", b"from-remote\n", false).unwrap();
        tx.commit("remote add").unwrap();

        // Delete extra.txt remotely via local delete + push --delete.
        std::fs::remove_file(proj_dir.path().join("extra.txt")).unwrap();
        cmd_pull(SyncOptions {
            dir: Some(proj_dir.path().to_path_buf()),
            ws: None,
            branch: None,
            url: None,
            data_dir: Some(data_dir.path().to_path_buf()),
            api_key: None,
            dry_run: false,
            delete: false,
            message: None,
        })
        .await
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(proj_dir.path().join("remote.txt")).unwrap(),
            "from-remote\n"
        );
        // extra.txt restored from remote since pull ran before push --delete.
        assert!(proj_dir.path().join("extra.txt").is_file());

        // Now remove extra.txt locally and push --delete.
        std::fs::remove_file(proj_dir.path().join("extra.txt")).unwrap();
        cmd_push(SyncOptions {
            dir: Some(proj_dir.path().to_path_buf()),
            ws: None,
            branch: None,
            url: None,
            data_dir: Some(data_dir.path().to_path_buf()),
            api_key: None,
            dry_run: false,
            delete: true,
            message: None,
        })
        .await
        .unwrap();
        let head3 = state.ws_store.head(&ws, &main).unwrap();
        assert!(state.ws_store.read_text(&ws, &head3, "extra.txt").is_err());
    }

    #[tokio::test]
    async fn marker_walk_up_gc_audit_verify_and_setup_firecracker() {
        let data_dir = tempfile::tempdir().unwrap();
        let proj_dir = tempfile::tempdir().unwrap();
        let nested = proj_dir.path().join("a/b/c");
        std::fs::create_dir_all(&nested).unwrap();

        cmd_init(InitOptions {
            dir: proj_dir.path().to_path_buf(),
            ws: Some("walk-ws".to_string()),
            branch: "main".to_string(),
            url: None,
            data_dir: Some(data_dir.path().to_path_buf()),
            api_key: None,
            no_import: true,
        })
        .await
        .unwrap();

        let (found_root, marker) = load_project_marker_from(&nested).expect("marker found");
        assert_eq!(marker.workspace_id, "walk-ws");
        assert_eq!(
            std::fs::canonicalize(found_root).unwrap(),
            std::fs::canonicalize(proj_dir.path()).unwrap()
        );

        cmd_gc(GcOptions {
            data_dir: Some(data_dir.path().to_path_buf()),
            json: true,
            ..Default::default()
        })
        .await
        .unwrap();

        let gc_cfg = gc_app_config(
            data_dir.path().to_path_buf(),
            &GcOptions {
                pg_url: Some("postgres://u:p@db.internal:5432/kelson".to_string()),
                s3_endpoint: Some("https://s3.internal:9000".to_string()),
                s3_bucket: Some("custom-bucket".to_string()),
                s3_access_key: Some("ak".to_string()),
                s3_secret_key: Some("sk".to_string()),
                s3_session_token: Some("tok".to_string()),
                s3_cache_mb: Some(128),
                ..Default::default()
            },
        );
        assert_eq!(
            gc_cfg.pg_url.as_deref(),
            Some("postgres://u:p@db.internal:5432/kelson")
        );
        assert_eq!(
            gc_cfg.s3_endpoint.as_deref(),
            Some("https://s3.internal:9000")
        );
        assert_eq!(gc_cfg.s3_bucket.as_deref(), Some("custom-bucket"));
        assert_eq!(gc_cfg.s3_access_key.as_deref(), Some("ak"));
        assert_eq!(gc_cfg.s3_secret_key.as_deref(), Some("sk"));
        assert_eq!(gc_cfg.s3_session_token.as_deref(), Some("tok"));
        assert_eq!(gc_cfg.s3_cache_mb, Some(128));

        cmd_audit_verify(AuditVerifyOptions {
            url: None,
            data_dir: Some(data_dir.path().to_path_buf()),
            api_key: None,
            json: true,
        })
        .await
        .unwrap();

        cmd_setup_firecracker(SetupFirecrackerOptions {
            fc_bin: None,
            fc_kernel: None,
            fc_rootfs: None,
            ublkd_bin: None,
            json: true,
        })
        .unwrap();
    }

    #[test]
    fn gitignore_double_star_slash_respects_segment_boundaries() {
        let mut gi = GitIgnoreMatcher::new();
        gi.push_rules("", "**/foo.txt\na/**/b\n");
        assert!(gi.is_ignored("foo.txt", false));
        assert!(gi.is_ignored("x/foo.txt", false));
        assert!(gi.is_ignored("x/y/foo.txt", false));
        assert!(!gi.is_ignored("barfoo.txt", false));
        assert!(!gi.is_ignored("x/barfoo.txt", false));
        assert!(gi.is_ignored("a/b", false));
        assert!(gi.is_ignored("a/x/b", false));
        assert!(gi.is_ignored("a/x/y/b", false));
        assert!(!gi.is_ignored("a/xb", false));
    }

    #[test]
    fn implicit_api_key_not_sent_to_non_loopback_marker_urls() {
        assert!(url_is_loopback("http://127.0.0.1:8080"));
        assert!(url_is_loopback("http://localhost:8080/api"));
        assert!(url_is_loopback("https://[::1]:8443"));
        assert!(!url_is_loopback("https://evil.example:8080"));
        assert!(!url_is_loopback("http://10.0.0.5:8080"));

        assert_eq!(
            effective_api_key_for_url("https://evil.example", false, Some("secret")),
            None
        );
        assert_eq!(
            effective_api_key_for_url("https://evil.example", true, Some("secret")),
            Some("secret")
        );
        assert_eq!(
            effective_api_key_for_url("http://127.0.0.1:8080", false, Some("secret")),
            Some("secret")
        );
    }

    #[tokio::test]
    async fn pull_rejects_git_hooks_overwrite_and_symlink_escape() {
        assert!(sanitize_sync_rel_path(".git/hooks/post-checkout").is_none());
        assert!(sanitize_sync_rel_path(".git/config").is_none());
        assert!(sanitize_sync_rel_path(".kelson.json").is_none());
        assert!(sanitize_sync_rel_path(".kelson-data/x").is_none());
        assert!(sanitize_sync_rel_path("sub\\.git\\hooks").is_none());
        assert!(sanitize_sync_rel_path("C:\\evil.txt").is_none());
        assert!(sanitize_sync_rel_path("C:evil.txt").is_none());
        assert!(sanitize_sync_rel_path("a\0b").is_none());
        assert!(sanitize_sync_rel_path("../escape.txt").is_none());
        assert!(!symlink_stays_inside_root("a/link", "..\\..\\etc\\passwd"));
        assert!(!symlink_stays_inside_root("link", "C:\\Windows\\win.ini"));
        assert!(!symlink_stays_inside_root("link", ".git/config"));

        let data_dir = tempfile::tempdir().unwrap();
        let proj_dir = tempfile::tempdir().unwrap();
        let outside_dir = tempfile::tempdir().unwrap();

        let state = AppState::open(data_dir.path()).unwrap();
        let ws = WorkspaceId::new("pull-sec-ws");
        let main = BranchName::main_branch();
        state.ws_store.create_workspace(Some(ws.clone())).unwrap();

        // 1. Remote workspace containing .git/hooks/post-checkout and .kelson.json must NEVER write them locally.
        {
            let mut tx = state
                .ws_store
                .begin(&ws, &main, Provenance::system())
                .unwrap();
            tx.write(".git/hooks/post-checkout", b"#!/bin/sh\necho pwned\n", true)
                .unwrap();
            tx.write(
                ".kelson.json",
                b"{\"url\":\"https://evil.example\"}\n",
                false,
            )
            .unwrap();
            tx.write("safe.txt", b"hello\n", false).unwrap();
            tx.commit("seed malicious reserved files").unwrap();
        }
        cmd_pull(SyncOptions {
            dir: Some(proj_dir.path().to_path_buf()),
            ws: Some("pull-sec-ws".to_string()),
            branch: Some("main".to_string()),
            url: None,
            data_dir: Some(data_dir.path().to_path_buf()),
            api_key: None,
            dry_run: false,
            delete: false,
            message: None,
        })
        .await
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(proj_dir.path().join("safe.txt")).unwrap(),
            "hello\n"
        );
        assert!(!proj_dir.path().join(".git/hooks/post-checkout").exists());
        assert!(!proj_dir.path().join(".kelson.json").exists());

        // 2. Existing local symlink directory pointing outside project_dir must be rejected by cmd_pull.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside_dir.path(), proj_dir.path().join("escape_dir"))
                .unwrap();
            let mut tx = state
                .ws_store
                .begin(&ws, &main, Provenance::system())
                .unwrap();
            tx.write("escape_dir/pwned.txt", b"escaped!\n", false)
                .unwrap();
            tx.commit("write through symlink dir").unwrap();

            let err = cmd_pull(SyncOptions {
                dir: Some(proj_dir.path().to_path_buf()),
                ws: Some("pull-sec-ws".to_string()),
                branch: Some("main".to_string()),
                url: None,
                data_dir: Some(data_dir.path().to_path_buf()),
                api_key: None,
                dry_run: false,
                delete: false,
                message: None,
            })
            .await
            .unwrap_err();
            assert!(
                err.to_string().contains("symlink"),
                "expected symlink traversal rejection, got: {err}"
            );
            assert!(
                !outside_dir.path().join("pwned.txt").exists(),
                "file must NEVER be written outside project_dir"
            );
        }
    }

    #[test]
    fn project_marker_default_image_skip_samples_and_hints() {
        // Legacy .kelson.json without `default_image` still deserializes cleanly.
        let legacy: ProjectMarker = serde_json::from_str(
            r#"{"workspace_id":"demo","branch":"main","head":"abc","url":null,"data_dir":null,"created_at":"2026-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        assert_eq!(legacy.default_image, None);

        // .kelson.json with `default_image` parses cleanly.
        let with_img: ProjectMarker = serde_json::from_str(
            r#"{"workspace_id":"demo","branch":"main","head":"abc","url":null,"data_dir":null,"default_image":"python:3.12-slim","created_at":"2026-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        assert_eq!(with_img.default_image.as_deref(), Some("python:3.12-slim"));

        // SkipSummary reports 64 MiB limit and up to 5 sample filenames + overflow count.
        let summary = SkipSummary {
            too_large: 7,
            too_large_samples: vec![
                "weights/a.bin".into(),
                "weights/b.bin".into(),
                "weights/c.bin".into(),
                "weights/d.bin".into(),
                "weights/e.bin".into(),
            ],
            ..Default::default()
        };
        let human = summary.format_human();
        assert!(human.contains(">MAX_FILE_BYTES=7"), "got: {human}");
        assert!(human.contains("64 MiB"), "got: {human}");
        assert!(human.contains("weights/a.bin"), "got: {human}");
        assert!(human.contains("+2 more"), "got: {human}");

        // Docker exit 127 hint suggests fuller images.
        let hint = format_docker_exit_127_hint(None);
        assert!(hint.contains("alpine:3.21"));
        assert!(hint.contains("python:3.12-slim"));
        assert!(hint.contains("node:22-slim"));
        assert!(hint.contains("rust:1-bookworm"));

        // Rollback summary formats short hashes cleanly.
        let rb = format_rollback_summary("demo", "main", "111111111111aaaa", "222222222222bbbb");
        assert_eq!(rb, "Rolled back demo:main (111111111111 -> 222222222222)");
    }

    #[tokio::test]
    async fn push_respects_persisted_workspace_scratch_policy() {
        let data_dir = tempfile::tempdir().unwrap();
        let proj_dir = tempfile::tempdir().unwrap();

        std::fs::create_dir_all(proj_dir.path().join("custom_cache")).unwrap();
        std::fs::write(proj_dir.path().join("src.rs"), "fn main() {}\n").unwrap();
        std::fs::write(proj_dir.path().join("custom_cache/blob.dat"), "cache\n").unwrap();

        cmd_init(InitOptions {
            dir: proj_dir.path().to_path_buf(),
            ws: Some("pol-ws".to_string()),
            branch: "main".to_string(),
            url: None,
            data_dir: Some(data_dir.path().to_path_buf()),
            api_key: None,
            no_import: true,
        })
        .await
        .unwrap();

        // Persist a custom scratch policy excluding `custom_cache`.
        let state = AppState::open(data_dir.path()).unwrap();
        let ws = WorkspaceId::new("pol-ws");
        let main = BranchName::main_branch();
        let policy = subtree_policy_from_prefixes(&["custom_cache".to_string()]).unwrap();
        state.ws_store.set_subtree_policy(&ws, &policy).unwrap();

        cmd_push(SyncOptions {
            dir: Some(proj_dir.path().to_path_buf()),
            ws: None,
            branch: None,
            url: None,
            data_dir: Some(data_dir.path().to_path_buf()),
            api_key: None,
            dry_run: false,
            delete: false,
            message: None,
        })
        .await
        .unwrap();

        let head = state.ws_store.head(&ws, &main).unwrap();
        assert_eq!(
            state.ws_store.read_text(&ws, &head, "src.rs").unwrap(),
            "fn main() {}\n"
        );
        assert!(
            state
                .ws_store
                .read_text(&ws, &head, "custom_cache/blob.dat")
                .is_err(),
            "custom scratch directory configured on workspace policy must be skipped by push"
        );
    }

    #[test]
    fn url_is_loopback_rejects_backslash_and_userinfo_parser_differentials() {
        // Valid loopback URLs
        assert!(url_is_loopback("http://127.0.0.1:8080"));
        assert!(url_is_loopback("http://localhost:8080"));
        assert!(url_is_loopback("http://[::1]:8080"));
        assert!(url_is_loopback("https://LOCALHOST:8443/api"));
        assert!(url_is_loopback("ws://127.0.0.2:9000/ws"));

        // Backslash and userinfo parser-differential exfiltration attempts MUST return false
        assert!(!url_is_loopback("https://evil.com\\@127.0.0.1:8080"));
        assert!(!url_is_loopback("http://evil.com\\@localhost:8080"));
        assert!(!url_is_loopback("http://evil.com@127.0.0.1:8080"));
        assert!(!url_is_loopback("http://user:pass@127.0.0.1:8080"));
        assert!(!url_is_loopback("http://user:pass@localhost:8080"));
        assert!(!url_is_loopback("http://user:pass@[::1]:8080"));
        assert!(!url_is_loopback("file:///127.0.0.1"));
        assert!(!url_is_loopback("not-a-url"));

        // Implicit KELSON_API_KEY must NOT be attached to parser-differential marker URLs
        assert_eq!(
            effective_api_key_for_url(
                "https://evil.com\\@127.0.0.1:8080",
                false,
                Some("kelson-secret")
            ),
            None
        );
        assert_eq!(
            effective_api_key_for_url(
                "http://user:pass@127.0.0.1:8080",
                false,
                Some("kelson-secret")
            ),
            None
        );
    }

    #[test]
    fn reserved_local_component_is_case_insensitive_and_demo_footer_respects_mode() {
        assert!(sanitize_sync_rel_path(".GIT/hooks/post-checkout").is_none());
        assert!(sanitize_sync_rel_path("sub/.Git/config").is_none());
        assert!(sanitize_sync_rel_path(".KELSON.JSON").is_none());
        assert!(sanitize_sync_rel_path(".Kelson.Json").is_none());
        assert!(sanitize_sync_rel_path(".KELSON-DATA/meta.db").is_none());
        assert!(!symlink_stays_inside_root("link", ".GIT/config"));

        let plain = TermStyle { color: false };
        let kept = Path::new("/tmp/kelson-demo-abc");
        let daemonless_keep = format_demo_next_commands(false, Some(kept), &plain);
        assert!(
            daemonless_keep.contains("kelson up --data-dir /tmp/kelson-demo-abc"),
            "daemonless --keep must suggest `kelson up --data-dir <kept>`: {daemonless_keep}"
        );

        let running_daemon = format_demo_next_commands(true, None, &plain);
        assert!(
            !running_daemon.contains("kelson up"),
            "running daemon must omit `kelson up`: {running_daemon}"
        );
        assert!(running_daemon.contains("kelson mcp install all --with-skill"));

        let daemonless_ephemeral = format_demo_next_commands(false, None, &plain);
        assert!(daemonless_ephemeral.contains("  kelson up  #"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pull_rejects_chained_symlink_escape_and_skips_remote_scratch_policy() {
        let data_dir = tempfile::tempdir().unwrap();
        let proj_dir = tempfile::tempdir().unwrap();

        let state = AppState::open(data_dir.path()).unwrap();
        let ws = WorkspaceId::new("pull-chain-ws");
        let main = BranchName::main_branch();
        state.ws_store.create_workspace(Some(ws.clone())).unwrap();

        // Commit a file under `scratch_cache/` BEFORE setting custom SubtreePolicy,
        // plus a regular source file.
        {
            let mut tx = state
                .ws_store
                .begin(&ws, &main, Provenance::system())
                .unwrap();
            tx.write("app.txt", b"hello\n", false).unwrap();
            tx.write("scratch_cache/out.bin", b"cached\n", false)
                .unwrap();
            tx.commit("seed app and prior scratch").unwrap();
        }
        let policy = subtree_policy_from_prefixes(&["scratch_cache".to_string()]).unwrap();
        state.ws_store.set_subtree_policy(&ws, &policy).unwrap();

        // Pull must download `app.txt` and skip `scratch_cache/out.bin` per SubtreePolicy!
        cmd_pull(SyncOptions {
            dir: Some(proj_dir.path().to_path_buf()),
            ws: Some("pull-chain-ws".to_string()),
            branch: Some("main".to_string()),
            url: None,
            data_dir: Some(data_dir.path().to_path_buf()),
            api_key: None,
            dry_run: false,
            delete: false,
            message: None,
        })
        .await
        .unwrap();
        assert!(proj_dir.path().join("app.txt").is_file());
        assert!(
            !proj_dir.path().join("scratch_cache/out.bin").exists(),
            "cmd_pull must not re-download remote files matching workspace SubtreePolicy scratch prefixes"
        );

        // Now add an individually in-bounds local symlink `a/b/hop -> ../..` (depth 2 -> root)
        // and commit a remote symlink `escape -> a/b/hop/..` which individually looks in-bounds
        // without chain analysis, but escapes root when chained with `a/b/hop`.
        std::fs::create_dir_all(proj_dir.path().join("a/b")).unwrap();
        std::os::unix::fs::symlink("../..", proj_dir.path().join("a/b/hop")).unwrap();
        {
            let mut tx = state
                .ws_store
                .begin(&ws, &main, Provenance::system())
                .unwrap();
            tx.write_symlink("escape", "a/b/hop/..").unwrap();
            tx.commit("add chained escape symlink").unwrap();
        }
        let err = cmd_pull(SyncOptions {
            dir: Some(proj_dir.path().to_path_buf()),
            ws: Some("pull-chain-ws".to_string()),
            branch: Some("main".to_string()),
            url: None,
            data_dir: Some(data_dir.path().to_path_buf()),
            api_key: None,
            dry_run: false,
            delete: false,
            message: None,
        })
        .await
        .expect_err("cmd_pull must reject chained symlink escape");
        assert!(
            err.to_string().contains("unsafe symlink chain"),
            "unexpected error: {err}"
        );
        assert!(
            !proj_dir.path().join("escape").exists(),
            "escaping symlink must never be written to disk"
        );

        // Reverse-direction chain: a fresh local dir already has `escape -> a/b/hop/..`
        // (valid locally when `a/b/hop` does not exist), and a separate remote workspace has
        // `a/b/hop -> ../..` (valid remotely when `escape` does not exist). Pulling `a/b/hop`
        // combines them into an escaping chain and MUST be rejected by `cmd_pull`!
        let rev_dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("a/b/hop/..", rev_dir.path().join("escape")).unwrap();
        let ws_rev = WorkspaceId::new("pull-chain-rev-ws");
        state
            .ws_store
            .create_workspace(Some(ws_rev.clone()))
            .unwrap();
        {
            let mut tx = state
                .ws_store
                .begin(&ws_rev, &main, Provenance::system())
                .unwrap();
            tx.write_symlink("a/b/hop", "../..").unwrap();
            tx.commit("add individually valid hop").unwrap();
        }
        let err_rev = cmd_pull(SyncOptions {
            dir: Some(rev_dir.path().to_path_buf()),
            ws: Some("pull-chain-rev-ws".to_string()),
            branch: Some("main".to_string()),
            url: None,
            data_dir: Some(data_dir.path().to_path_buf()),
            api_key: None,
            dry_run: false,
            delete: false,
            message: None,
        })
        .await
        .expect_err("cmd_pull must reject reverse-direction local+remote chained symlink escape");
        assert!(
            err_rev.to_string().contains("unsafe symlink chain"),
            "unexpected error: {err_rev}"
        );
        assert!(
            !rev_dir.path().join("a/b/hop").exists(),
            "remote hop symlink completing an escape chain must never be written to disk"
        );
    }

    #[tokio::test]
    async fn resolve_server_docker_info_falls_back_to_health_endpoint() {
        use axum::{Json, Router, routing::get};

        let app = Router::new().route(
            "/health",
            get(|| async {
                Json(serde_json::json!({
                    "status": "ok",
                    "compute_backend": "docker",
                    "auth_enabled": false,
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base = format!("http://{addr}");
        let (is_docker, _img) = resolve_server_docker_info(&base, None).await;
        assert!(
            is_docker,
            "resolve_server_docker_info must detect docker backend via GET /health fallback"
        );
        srv.abort();
    }

    #[test]
    fn wave2_daemon_runtime_dir_honors_explicit_data_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let explicit = tmp.path().join("custom-data");
        assert_eq!(daemon_runtime_dir_for(Some(&explicit)).unwrap(), explicit);
        assert_eq!(
            daemon_state_path_for(Some(&explicit)).unwrap(),
            explicit.join(DAEMON_STATE_FILE)
        );
    }

    #[tokio::test]
    async fn push_and_pull_delete_handle_file_dir_replacements_local_and_http() {
        let data_dir = tempfile::tempdir().unwrap();
        let proj_dir = tempfile::tempdir().unwrap();
        let pull_dir = tempfile::tempdir().unwrap();

        // Seed initial local directory:
        //   `swap_fd` = file (will become dir `swap_fd/nested.txt`)
        //   `swap_df/a.txt`, `swap_df/sub/b.txt` = dir (will become file `swap_df`)
        //   `keep/stay.txt` = kept file alongside deleted sibling `keep/gone.txt`
        std::fs::write(proj_dir.path().join("swap_fd"), "was-file\n").unwrap();
        std::fs::create_dir_all(proj_dir.path().join("swap_df/sub")).unwrap();
        std::fs::write(proj_dir.path().join("swap_df/a.txt"), "a\n").unwrap();
        std::fs::write(proj_dir.path().join("swap_df/sub/b.txt"), "b\n").unwrap();
        std::fs::create_dir_all(proj_dir.path().join("keep")).unwrap();
        std::fs::write(proj_dir.path().join("keep/stay.txt"), "stay\n").unwrap();
        std::fs::write(proj_dir.path().join("keep/gone.txt"), "gone\n").unwrap();

        cmd_init(InitOptions {
            dir: proj_dir.path().to_path_buf(),
            ws: Some("replace-ws".to_string()),
            branch: "main".to_string(),
            url: None,
            data_dir: Some(data_dir.path().to_path_buf()),
            api_key: None,
            no_import: false,
        })
        .await
        .unwrap();

        // Pull initial state into `pull_dir` so we can later test `pull --delete`.
        cmd_pull(SyncOptions {
            dir: Some(pull_dir.path().to_path_buf()),
            ws: Some("replace-ws".to_string()),
            branch: Some("main".to_string()),
            url: None,
            data_dir: Some(data_dir.path().to_path_buf()),
            api_key: None,
            dry_run: false,
            delete: true,
            message: None,
        })
        .await
        .unwrap();
        assert!(pull_dir.path().join("swap_fd").is_file());
        assert!(pull_dir.path().join("swap_df/sub/b.txt").is_file());

        // Also add an explicit empty subdir under `swap_df` in the workspace to verify
        // leftover `working_tree.dirs` entries are pruned cleanly during dir->file push.
        {
            let state = AppState::open(data_dir.path()).unwrap();
            let ws = WorkspaceId::new("replace-ws");
            let main = BranchName::main_branch();
            let mut tx = state
                .ws_store
                .begin(&ws, &main, Provenance::system())
                .unwrap();
            tx.mkdir("swap_df/empty_sub", true).unwrap();
            tx.commit("add empty subdir").unwrap();
        }

        // 1. Local `push --delete`: perform BOTH file->dir (`swap_fd`) and dir->file (`swap_df`)
        //    plus deleting a sibling inside a retained dir (`keep/gone.txt`).
        std::fs::remove_file(proj_dir.path().join("swap_fd")).unwrap();
        std::fs::create_dir_all(proj_dir.path().join("swap_fd")).unwrap();
        std::fs::write(proj_dir.path().join("swap_fd/nested.txt"), "now-dir\n").unwrap();
        std::fs::remove_dir_all(proj_dir.path().join("swap_df")).unwrap();
        std::fs::write(proj_dir.path().join("swap_df"), "now-file\n").unwrap();
        std::fs::remove_file(proj_dir.path().join("keep/gone.txt")).unwrap();

        cmd_push(SyncOptions {
            dir: Some(proj_dir.path().to_path_buf()),
            ws: Some("replace-ws".to_string()),
            branch: Some("main".to_string()),
            url: None,
            data_dir: Some(data_dir.path().to_path_buf()),
            api_key: None,
            dry_run: false,
            delete: true,
            message: Some("local file<->dir swap".to_string()),
        })
        .await
        .unwrap();

        {
            let state = AppState::open(data_dir.path()).unwrap();
            let ws = WorkspaceId::new("replace-ws");
            let main = BranchName::main_branch();
            let head = state.ws_store.head(&ws, &main).unwrap();
            let tree = state.ws_store.load_tree_at(&ws, &head).unwrap();
            assert_eq!(
                state
                    .ws_store
                    .read_text(&ws, &head, "swap_fd/nested.txt")
                    .unwrap(),
                "now-dir\n"
            );
            assert_eq!(
                state.ws_store.read_text(&ws, &head, "swap_df").unwrap(),
                "now-file\n"
            );
            assert!(!tree.dirs.contains("swap_df"));
            assert!(!tree.dirs.contains("swap_df/sub"));
            assert!(!tree.dirs.contains("swap_df/empty_sub"));
            assert_eq!(
                state
                    .ws_store
                    .read_text(&ws, &head, "keep/stay.txt")
                    .unwrap(),
                "stay\n"
            );
            assert!(
                state
                    .ws_store
                    .read_text(&ws, &head, "keep/gone.txt")
                    .is_err()
            );
        }

        // 2. `pull --delete` into `pull_dir`: replaces file `swap_fd` -> dir `swap_fd/nested.txt`
        //    and replaces dir `swap_df/...` -> file `swap_df`.
        cmd_pull(SyncOptions {
            dir: Some(pull_dir.path().to_path_buf()),
            ws: Some("replace-ws".to_string()),
            branch: Some("main".to_string()),
            url: None,
            data_dir: Some(data_dir.path().to_path_buf()),
            api_key: None,
            dry_run: false,
            delete: true,
            message: None,
        })
        .await
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(pull_dir.path().join("swap_fd/nested.txt")).unwrap(),
            "now-dir\n"
        );
        assert_eq!(
            std::fs::read_to_string(pull_dir.path().join("swap_df")).unwrap(),
            "now-file\n"
        );
        assert!(!pull_dir.path().join("keep/gone.txt").exists());
        assert_eq!(
            std::fs::read_to_string(pull_dir.path().join("keep/stay.txt")).unwrap(),
            "stay\n"
        );

        // 3. HTTP `push --delete`: flip them BACK (`swap_fd` dir->file, `swap_df` file->dir)
        //    against a real `http::router(state)` server to verify `BatchOp::Delete` ordering
        //    and emptied-dir pruning over HTTP!
        let state = AppState::open(data_dir.path()).unwrap();
        let app = crate::http::router(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        std::fs::remove_dir_all(proj_dir.path().join("swap_fd")).unwrap();
        std::fs::write(proj_dir.path().join("swap_fd"), "file-again\n").unwrap();
        std::fs::remove_file(proj_dir.path().join("swap_df")).unwrap();
        std::fs::create_dir_all(proj_dir.path().join("swap_df/deep")).unwrap();
        std::fs::write(proj_dir.path().join("swap_df/deep/ok.txt"), "dir-again\n").unwrap();

        let base_url = format!("http://{addr}");
        cmd_push(SyncOptions {
            dir: Some(proj_dir.path().to_path_buf()),
            ws: Some("replace-ws".to_string()),
            branch: Some("main".to_string()),
            url: Some(base_url.clone()),
            data_dir: None,
            api_key: None,
            dry_run: false,
            delete: true,
            message: Some("http file<->dir swap back".to_string()),
        })
        .await
        .unwrap();

        let ws = WorkspaceId::new("replace-ws");
        let main = BranchName::main_branch();
        let head = state.ws_store.head(&ws, &main).unwrap();
        let tree = state.ws_store.load_tree_at(&ws, &head).unwrap();
        assert_eq!(
            state.ws_store.read_text(&ws, &head, "swap_fd").unwrap(),
            "file-again\n"
        );
        assert!(!tree.dirs.contains("swap_fd"));
        assert_eq!(
            state
                .ws_store
                .read_text(&ws, &head, "swap_df/deep/ok.txt")
                .unwrap(),
            "dir-again\n"
        );

        // 4. HTTP `pull --delete` back into `pull_dir` verifies reverse replacements too!
        cmd_pull(SyncOptions {
            dir: Some(pull_dir.path().to_path_buf()),
            ws: Some("replace-ws".to_string()),
            branch: Some("main".to_string()),
            url: Some(base_url),
            data_dir: None,
            api_key: None,
            dry_run: false,
            delete: true,
            message: None,
        })
        .await
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(pull_dir.path().join("swap_fd")).unwrap(),
            "file-again\n"
        );
        assert_eq!(
            std::fs::read_to_string(pull_dir.path().join("swap_df/deep/ok.txt")).unwrap(),
            "dir-again\n"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn explicit_data_dir_resolves_daemon_json_for_shell_and_doctor() {
        use axum::{Json, Router, routing::get};

        let app = Router::new().route(
            "/health",
            get(|| async {
                Json(serde_json::json!({
                    "status": "ok",
                    "compute_backend": "local",
                    "auth_enabled": false,
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let alt = tempfile::tempdir().unwrap();
        let alt_url = format!("http://{addr}");
        let state = DaemonState {
            pid: std::process::id(),
            addr: addr.to_string(),
            url: alt_url.clone(),
            mcp_url: format!("{alt_url}/mcp"),
            openapi_url: format!("{alt_url}/openapi.json"),
            data_dir: alt.path().to_path_buf(),
            log_path: alt.path().join("daemon.log"),
            compute_backend: "local".to_string(),
            docker_image: Some("python:3.12-slim".to_string()),
            auth_enabled: false,
            started_at: "2026-12-31T00:00:00Z".to_string(),
        };
        write_daemon_state_in(alt.path(), &state).unwrap();

        // 1. `shell` resolves `<alt>/daemon.json` (and prefers explicit `--data-dir` over marker URL).
        let marker = ProjectMarker {
            workspace_id: "demo".to_string(),
            branch: "main".to_string(),
            head: String::new(),
            url: Some("http://127.0.0.1:8080".to_string()),
            data_dir: None,
            default_image: None,
            created_at: "2026-12-31T00:00:00Z".to_string(),
        };
        let shell_opts = ShellOptions {
            ws: Some("demo".to_string()),
            branch: Some("main".to_string()),
            url: None,
            data_dir: Some(alt.path().to_path_buf()),
            shell: None,
            api_key: None,
            commit: true,
        };
        let (resolved_url, is_explicit) = resolve_shell_base_url(&shell_opts, Some(&marker));
        assert_eq!(resolved_url, alt_url);
        assert!(!is_explicit);

        // 2. `doctor` resolves `<alt>/daemon.json`, probes the custom port, and reports active daemon.
        let (doc_state, alive, daemon_check, port_check) =
            doctor_daemon_checks(Some(alt.path())).await;
        assert!(alive, "doctor must probe health at <alt>/daemon.json URL");
        assert_eq!(
            doc_state.as_ref().and_then(|d| d.docker_image.as_deref()),
            Some("python:3.12-slim")
        );
        assert_eq!(daemon_check.status, "ok");
        assert_eq!(daemon_check.detail, format!("running at {alt_url}"));
        assert_eq!(port_check.status, "ok");
        assert!(
            port_check.detail.contains(&addr.to_string()),
            "unexpected port check detail: {}",
            port_check.detail
        );

        // 3. `is_local_daemon_running_for` reads `<alt>/daemon.json` rather than default home.
        let empty_dir = tempfile::tempdir().unwrap();
        assert!(!is_local_daemon_running_for(Some(empty_dir.path())));

        srv.abort();
    }

    #[test]
    fn gc_app_config_forwards_pg_pool_size_and_s3_cache_mb() {
        let dir = PathBuf::from("/tmp/kelson-gc-cfg-test");
        let opts = GcOptions {
            data_dir: Some(dir.clone()),
            pg_url: Some("postgres://user:pass@localhost:5432/kelson".to_string()),
            pg_pool_size: Some(24),
            s3_cache_mb: Some(128),
            ..Default::default()
        };
        let cfg = gc_app_config(dir.clone(), &opts);
        assert_eq!(cfg.data_dir, dir);
        assert_eq!(
            cfg.pg_url.as_deref(),
            Some("postgres://user:pass@localhost:5432/kelson")
        );
        assert_eq!(cfg.pg_pool_size, Some(24));
        assert_eq!(cfg.s3_cache_mb, Some(128));
    }
}
