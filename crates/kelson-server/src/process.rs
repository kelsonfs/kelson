//! Background process manager with bounded log ring buffers, live SSE tailing,
//! workspace commit-on-stop semantics, and SSRF-safe preview port proxying.

use crate::lease::InUseGuard;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use kelson_api_types::{ProcessLogEntryDto, ProcessLogsResponse, ProcessSummaryDto};
use kelson_compute::{
    CommitAttachmentResult, ComputeBackend, ExecCommand, default_safe_path,
    is_server_secret_env_key,
};
use kelson_core::{AttachmentId, BranchName, KelsonError, Result, WorkspaceId};
use kelson_fs::normalize_dir_path;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::Stdio;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::{broadcast, oneshot, watch};

const MAX_LOG_BYTES: usize = 512 * 1024;
const MAX_LOG_ENTRIES: usize = 4096;
const MAX_PROCESSES: usize = 64;
pub const MAX_PROCESSES_PER_OWNER: usize = 16;
const LOG_BROADCAST_CAPACITY: usize = 512;
const EXITED_ATTACHMENT_GRACE: Duration = Duration::from_secs(15);
const DEFAULT_CPU_TERM_GRACE_MS: u64 = 1_500;
const DEFAULT_GPU_TERM_GRACE_MS: u64 = 15_000;
const MAX_TERM_GRACE_MS: u64 = 120_000;
const SENSITIVE_PREVIEW_PORTS: &[u16] = &[22, 5432, 6379, 9000, 2375, 2376];

/// Returns the `SIGTERM` -> `SIGKILL` shutdown grace period for a background process.
/// Respects `KELSON_PROCESS_TERM_GRACE_MS` when set; otherwise defaults to `15s` for GPU
/// workloads (giving training/checkpoint flushes time to finish) and `1.5s` for CPU workloads.
pub fn process_term_grace(is_gpu: bool) -> Duration {
    let default_ms = if is_gpu {
        DEFAULT_GPU_TERM_GRACE_MS
    } else {
        DEFAULT_CPU_TERM_GRACE_MS
    };
    let ms = std::env::var("KELSON_PROCESS_TERM_GRACE_MS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(default_ms)
        .clamp(100, MAX_TERM_GRACE_MS);
    Duration::from_millis(ms)
}

pub struct StartProcessParams {
    pub workspace_id: WorkspaceId,
    pub branch: BranchName,
    pub attachment_id: AttachmentId,
    pub in_use: InUseGuard,
    pub command: ExecCommand,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub inherit_env: bool,
    pub expose_ports: Vec<u16>,
    pub owner: Option<String>,
    pub term_grace: Option<Duration>,
}

pub struct StopProcessOutcome {
    pub proc_id: String,
    pub workspace_id: WorkspaceId,
    pub branch: BranchName,
    pub exit_code: Option<i32>,
    pub commit_result: Option<CommitAttachmentResult>,
}

struct ProcessRuntimeState {
    running: bool,
    exit_code: Option<i32>,
    ended_at: Option<String>,
    logs: VecDeque<(usize, ProcessLogEntryDto)>,
    log_bytes: usize,
    truncated: bool,
    next_seq: u64,
}

impl ProcessRuntimeState {
    fn push_log(&mut self, stream: &str, bytes: &[u8]) -> ProcessLogEntryDto {
        self.next_seq += 1;
        let raw_len = bytes.len();
        let entry = ProcessLogEntryDto {
            seq: self.next_seq,
            stream: stream.to_string(),
            data_b64: BASE64.encode(bytes),
            text: String::from_utf8_lossy(bytes).into_owned(),
        };
        self.log_bytes = self.log_bytes.saturating_add(raw_len);
        self.logs.push_back((raw_len, entry.clone()));
        while (self.log_bytes > MAX_LOG_BYTES || self.logs.len() > MAX_LOG_ENTRIES)
            && !self.logs.is_empty()
        {
            if let Some((evicted_len, _)) = self.logs.pop_front() {
                self.log_bytes = self.log_bytes.saturating_sub(evicted_len);
                self.truncated = true;
            }
        }
        entry
    }
}

/// Appends `chunk` to `carry` and splits off the longest prefix ending on a UTF-8 boundary,
/// holding back at most 3 trailing incomplete-sequence bytes.
fn take_utf8_prefix(carry: &mut Vec<u8>, chunk: &[u8]) -> Vec<u8> {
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

pub fn is_blocked_preview_port(port: u16, kelson_bound_port: u16) -> bool {
    port == 0
        || (kelson_bound_port != 0 && port == kelson_bound_port)
        || SENSITIVE_PREVIEW_PORTS.contains(&port)
}

#[cfg(target_os = "linux")]
fn parse_listening_inodes(proc_tcp: &str, target_port: u16, out: &mut BTreeSet<String>) {
    let loopback_v4 = u32::from_ne_bytes([127, 0, 0, 1]);
    let mut loopback_inodes = BTreeSet::new();
    let mut wildcard_inodes = BTreeSet::new();

    for line in proc_tcp.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        // State 0A is TCP_LISTEN.
        if cols[3] != "0A" {
            continue;
        }
        let Some((ip_hex, port_hex)) = cols[1].rsplit_once(':') else {
            continue;
        };
        // Only accept IPv4 /proc/net/tcp entries (8 hex chars) matching our 127.0.0.1 connect target.
        if ip_hex.len() != 8 {
            continue;
        }
        let Ok(ip_raw) = u32::from_str_radix(ip_hex, 16) else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        if port != target_port {
            continue;
        }
        if ip_raw == loopback_v4 {
            loopback_inodes.insert(format!("socket:[{}]", cols[9]));
        } else if ip_raw == 0 {
            wildcard_inodes.insert(format!("socket:[{}]", cols[9]));
        }
    }

    // A specific `127.0.0.1:<port>` listener takes precedence over `0.0.0.0:<port>` when connecting
    // to `127.0.0.1:<port>`, so only accept wildcard `0.0.0.0` sockets if no loopback socket exists.
    if !loopback_inodes.is_empty() {
        out.extend(loopback_inodes);
    } else {
        out.extend(wildcard_inodes);
    }
}

#[cfg(target_os = "linux")]
fn pid_matches_pgid(pid_dir: &Path, pgid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(pid_dir.join("stat")) else {
        return false;
    };
    let Some(close_idx) = stat.rfind(')') else {
        return false;
    };
    // After ") ", fields are: state (0), ppid (1), pgrp (2).
    let mut after = stat[close_idx + 1..].split_whitespace();
    let Some(pgrp_str) = after.nth(2) else {
        return false;
    };
    pgrp_str.parse::<u32>().ok() == Some(pgid)
}

#[cfg(target_os = "linux")]
pub fn verify_process_owns_port(pgid: u32, port: u16) -> bool {
    if pgid == 0 || port == 0 {
        return false;
    }
    let mut listening_inodes = BTreeSet::new();
    // Inspect `/proc/net/tcp` ONLY to match the IPv4 `127.0.0.1` upstream connect target
    // (prevents an unprivileged process binding `[::1]:port` or `127.0.0.2:port` from hijacking
    // a host service bound to `127.0.0.1:port`).
    if let Ok(contents) = std::fs::read_to_string("/proc/net/tcp") {
        parse_listening_inodes(&contents, port, &mut listening_inodes);
    }
    if listening_inodes.is_empty() {
        return false;
    }
    let Ok(proc_entries) = std::fs::read_dir("/proc") else {
        return false;
    };
    for entry in proc_entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let pid_dir = entry.path();
        if pid != pgid && !pid_matches_pgid(&pid_dir, pgid) {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(pid_dir.join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path())
                && let Some(t) = target.to_str()
                && listening_inodes.contains(t)
            {
                return true;
            }
        }
    }
    false
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
fn parse_lsof_listener_pids(stdout: &str) -> Vec<u32> {
    let mut pids = Vec::new();
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix('p')
            && let Ok(pid) = rest.trim().parse::<u32>()
            && pid > 0
            && !pids.contains(&pid)
        {
            pids.push(pid);
        }
    }
    pids
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
fn parse_ps_pgid_ppid(stdout: &str) -> Option<(u32, u32)> {
    let mut parts = stdout.split_whitespace();
    let pgid = parts.next()?.parse::<u32>().ok()?;
    let ppid = parts.next()?.parse::<u32>().ok()?;
    Some((pgid, ppid))
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
fn pid_belongs_to_pgid_or_ancestor(
    candidate_pid: u32,
    target_pgid: u32,
    mut lookup_pgid_ppid: impl FnMut(u32) -> Option<(u32, u32)>,
) -> bool {
    if candidate_pid == 0 || target_pgid == 0 {
        return false;
    }
    if candidate_pid == target_pgid {
        return true;
    }
    let mut cur = candidate_pid;
    for _ in 0..32 {
        let Some((pgid, ppid)) = lookup_pgid_ppid(cur) else {
            return false;
        };
        if pgid == target_pgid || ppid == target_pgid {
            return true;
        }
        if ppid <= 1 || ppid == cur {
            return false;
        }
        cur = ppid;
    }
    false
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
pub fn verify_process_owns_port(pgid: u32, port: u16) -> bool {
    if pgid == 0 || port == 0 {
        return false;
    }
    let Ok(out) = std::process::Command::new("lsof")
        .args(["-nP", &format!("-iTCP:{port}"), "-sTCP:LISTEN", "-Fp"])
        .stdin(Stdio::null())
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let pids = parse_lsof_listener_pids(&String::from_utf8_lossy(&out.stdout));
    for pid in pids {
        if pid_belongs_to_pgid_or_ancestor(pid, pgid, |p| {
            let ps_out = std::process::Command::new("ps")
                .args(["-o", "pgid=,ppid=", "-p", &p.to_string()])
                .stdin(Stdio::null())
                .output()
                .ok()?;
            if !ps_out.status.success() {
                return None;
            }
            parse_ps_pgid_ppid(&String::from_utf8_lossy(&ps_out.stdout))
        }) {
            return true;
        }
    }
    false
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
)))]
pub fn verify_process_owns_port(_pgid: u32, _port: u16) -> bool {
    // Fail closed when host OS port-to-process ownership verification is unavailable.
    false
}

pub struct ManagedProcess {
    pub proc_id: String,
    pub workspace_id: WorkspaceId,
    pub branch: BranchName,
    pub attachment_id: AttachmentId,
    pub owner: String,
    term_grace: Duration,
    container_ref: Option<String>,
    container_ip: Mutex<Option<String>>,
    command_display: String,
    expose_ports: Vec<u16>,
    expose_port_set: BTreeSet<u16>,
    started_at: String,
    pid: Option<u32>,
    in_use: Mutex<Option<InUseGuard>>,
    attachment_released: AtomicBool,
    /// Serializes `commit_staged_if_dirty()` + `compute.release()` between `stop()` and
    /// the post-exit auto-reaper so `release()` can never remove the workdir mid-commit.
    lifecycle_lock: tokio::sync::Mutex<()>,
    cancel_reap_tx: Mutex<Option<oneshot::Sender<()>>>,
    runtime: Arc<Mutex<ProcessRuntimeState>>,
    log_tx: broadcast::Sender<ProcessLogEntryDto>,
    kill_tx: Mutex<Option<oneshot::Sender<()>>>,
    done_rx: watch::Receiver<bool>,
}

fn parse_docker_inspect_ip(stdout: &str) -> Option<String> {
    for tok in stdout.split_whitespace() {
        let trimmed = tok.trim();
        if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
            return Some(match ip {
                std::net::IpAddr::V4(v4) => v4.to_string(),
                std::net::IpAddr::V6(v6) => format!("[{v6}]"),
            });
        }
    }
    None
}

async fn resolve_docker_container_ip(container: &str) -> Result<String> {
    let out = Command::new("docker")
        .args([
            "inspect",
            "-f",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
            container,
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|e| KelsonError::Storage(format!("docker inspect failed: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(KelsonError::Storage(format!(
            "docker inspect {container} failed: {}",
            err.trim()
        )));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_docker_inspect_ip(&stdout).ok_or_else(|| {
        KelsonError::Storage(format!(
            "docker container {container} has no resolvable IP address"
        ))
    })
}

fn resolve_container_cwd(cwd: Option<&str>) -> Result<String> {
    match cwd {
        None | Some("") | Some(".") | Some("/") => Ok("/workspace".to_string()),
        Some(rel) => {
            let norm = normalize_dir_path(rel)?;
            if norm.is_empty() {
                Ok("/workspace".to_string())
            } else {
                Ok(format!("/workspace/{norm}"))
            }
        }
    }
}

const DOCKER_SIGNAL_HELPER_TIMEOUT: Duration = Duration::from_secs(3);

fn docker_signal_script_for_pid_file(
    pid_file: &str,
    signal: &str,
    cleanup_pid_file: bool,
) -> String {
    // Reject symlinks (`! -L`) and non-regular files (`-f`), bound reads to 32 bytes via
    // POSIX `dd` (never `cat`ing unbounded data; host-side timeout kills the helper if a
    // TOCTOU race swaps the path to a FIFO between `[ -f ]` and `open`), validate strictly
    // positive ASCII digits > 1 so a container cannot spoof PID 1 or inject `kill` flags,
    // and remove the pidfile outside the regular-file branch on cleanup so symlink/FIFO
    // traps are always unlinked.
    let cleanup_part = if cleanup_pid_file {
        format!("; rm -f '{pid_file}' 2>/dev/null || true")
    } else {
        "; true".to_string()
    };
    format!(
        "if [ ! -L '{pid_file}' ] && [ -f '{pid_file}' ]; then p=$(dd if='{pid_file}' bs=32 count=1 2>/dev/null); case \"$p\" in ''|*[!0-9]*) ;; *) if [ \"$p\" -gt 1 ] 2>/dev/null; then kill -{signal} -\"$p\" \"$p\" 2>/dev/null || true; fi ;; esac; fi{cleanup_part}"
    )
}

fn docker_signal_script(proc_id: &str, signal: &str) -> String {
    let pid_file = format!("/tmp/.kelson-proc-{proc_id}.pid");
    docker_signal_script_for_pid_file(&pid_file, signal, signal == "KILL")
}

async fn run_bounded_docker_helper(mut cmd: Command, timeout: Duration) -> bool {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let Ok(mut child) = cmd.spawn() else {
        return false;
    };
    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => status.success(),
        Ok(Err(_)) => false,
        Err(_) => {
            let _ = tokio::time::timeout(Duration::from_secs(1), async {
                let _ = child.kill().await;
                let _ = child.wait().await;
            })
            .await;
            false
        }
    }
}

async fn docker_signal_process(container: &str, proc_id: &str, signal: &str) {
    let script = docker_signal_script(proc_id, signal);
    let mut cmd = Command::new("docker");
    cmd.args(["exec", container, "sh", "-c", &script]);
    let _ = run_bounded_docker_helper(cmd, DOCKER_SIGNAL_HELPER_TIMEOUT).await;
}

impl ManagedProcess {
    pub fn summary(&self) -> ProcessSummaryDto {
        let (status, exit_code, ended_at) = match self.runtime.lock() {
            Ok(rt) => (
                if rt.running { "running" } else { "exited" }.to_string(),
                rt.exit_code,
                rt.ended_at.clone(),
            ),
            Err(_) => ("unknown".to_string(), None, None),
        };
        let preview_urls = self
            .expose_ports
            .iter()
            .map(|p| (*p, format!("/preview/{}/{}/", self.proc_id, p)))
            .collect();
        ProcessSummaryDto {
            proc_id: self.proc_id.clone(),
            workspace_id: self.workspace_id.0.clone(),
            branch: self.branch.0.clone(),
            attachment_id: self.attachment_id.0.clone(),
            command: self.command_display.clone(),
            pid: self.pid,
            status,
            exit_code,
            expose_ports: self.expose_ports.clone(),
            preview_urls,
            started_at: self.started_at.clone(),
            ended_at,
        }
    }

    pub fn snapshot_logs(&self) -> ProcessLogsResponse {
        match self.runtime.lock() {
            Ok(rt) => ProcessLogsResponse {
                proc_id: self.proc_id.clone(),
                status: if rt.running { "running" } else { "exited" }.to_string(),
                exit_code: rt.exit_code,
                truncated: rt.truncated,
                entries: rt.logs.iter().map(|(_, e)| e.clone()).collect(),
            },
            Err(_) => ProcessLogsResponse {
                proc_id: self.proc_id.clone(),
                status: "unknown".to_string(),
                exit_code: None,
                truncated: false,
                entries: Vec::new(),
            },
        }
    }

    pub fn subscribe_logs(&self) -> broadcast::Receiver<ProcessLogEntryDto> {
        self.log_tx.subscribe()
    }

    pub fn is_port_exposed(&self, port: u16) -> bool {
        self.expose_port_set.contains(&port)
    }

    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    pub fn has_container_ref(&self) -> bool {
        self.container_ref.is_some()
    }

    pub fn container_ref(&self) -> Option<&str> {
        self.container_ref.as_deref()
    }

    /// Resolves the upstream host for preview proxying: `127.0.0.1` for local processes or the
    /// cached container IP (`docker inspect`) for Docker attachments.
    pub async fn preview_target_host(&self) -> Result<String> {
        let Some(ref container) = self.container_ref else {
            return Ok("127.0.0.1".to_string());
        };
        if let Ok(guard) = self.container_ip.lock()
            && let Some(ref ip) = *guard
        {
            return Ok(ip.clone());
        }
        let resolved = resolve_docker_container_ip(container).await?;
        if let Ok(mut guard) = self.container_ip.lock() {
            *guard = Some(resolved.clone());
        }
        Ok(resolved)
    }

    pub fn is_running(&self) -> bool {
        self.runtime.lock().is_ok_and(|rt| rt.running)
    }

    pub fn exit_code(&self) -> Option<i32> {
        self.runtime.lock().ok().and_then(|rt| rt.exit_code)
    }

    pub async fn wait_done(&self) {
        let mut rx = self.done_rx.clone();
        while !*rx.borrow_and_update() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }

    fn cancel_reaper(&self) {
        if let Ok(mut guard) = self.cancel_reap_tx.lock()
            && let Some(tx) = guard.take()
        {
            let _ = tx.send(());
        }
    }

    fn signal_kill(&self) {
        self.cancel_reaper();
        if let Ok(mut guard) = self.kill_tx.lock()
            && let Some(tx) = guard.take()
        {
            let _ = tx.send(());
        }
    }

    fn force_kill_pgid(&self) {
        if !self.is_running() {
            return;
        }
        if let Some(ref container) = self.container_ref {
            let c = container.clone();
            let pid = self.proc_id.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    docker_signal_process(&c, &pid, "KILL").await;
                });
            }
        }
        send_kill_to_group(self.pid);
    }

    fn take_in_use_guard(&self) -> Option<InUseGuard> {
        self.in_use.lock().ok().and_then(|mut g| g.take())
    }

    async fn release_attachment_locked(&self, compute: &Arc<dyn ComputeBackend>) {
        if !self.attachment_released.swap(true, Ordering::AcqRel) {
            let _ = compute.release(&self.attachment_id).await;
            drop(self.take_in_use_guard());
        }
    }

    async fn release_attachment_once(&self, compute: &Arc<dyn ComputeBackend>) {
        let _guard = self.lifecycle_lock.lock().await;
        self.release_attachment_locked(compute).await;
    }

    async fn commit_and_release(
        &self,
        compute: &Arc<dyn ComputeBackend>,
        commit: bool,
    ) -> Result<Option<CommitAttachmentResult>> {
        let _guard = self.lifecycle_lock.lock().await;
        let already_released = self.attachment_released.load(Ordering::Acquire);
        let commit_res = if commit && !already_released {
            compute
                .commit_staged_if_dirty(&self.attachment_id, "background process commit")
                .await
        } else {
            Ok(None)
        };
        self.release_attachment_locked(compute).await;
        commit_res
    }

    async fn commit_and_release_checked(
        &self,
        state: &crate::state::AppState,
        subject: &str,
        commit: bool,
    ) -> Result<Option<CommitAttachmentResult>> {
        let _guard = self.lifecycle_lock.lock().await;
        let already_released = self.attachment_released.load(Ordering::Acquire);
        let commit_res = if commit && !already_released {
            state
                .commit_staged_if_dirty_checked(
                    subject,
                    &self.workspace_id,
                    &self.branch,
                    &self.attachment_id,
                    "background process commit",
                )
                .await
        } else {
            Ok(None)
        };
        self.release_attachment_locked(&state.compute).await;
        commit_res
    }
}

fn send_term_to_group(pid: Option<u32>) {
    #[cfg(unix)]
    if let Some(p) = pid
        && let Ok(pgid) = i32::try_from(p)
        && pgid > 1
    {
        unsafe {
            libc::kill(-pgid, libc::SIGTERM);
        }
    }
    #[cfg(not(unix))]
    let _ = pid;
}

fn send_kill_to_group(pid: Option<u32>) {
    #[cfg(unix)]
    if let Some(p) = pid
        && let Ok(pgid) = i32::try_from(p)
        && pgid > 1
    {
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    let _ = pid;
}

fn exit_status_code(status: std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        status
            .code()
            .or_else(|| status.signal().map(|sig| 128 + sig))
            .unwrap_or(1)
    }
    #[cfg(not(unix))]
    {
        status.code().unwrap_or(1)
    }
}

fn resolve_workdir_cwd(workdir: &Path, cwd: Option<&str>) -> Result<std::path::PathBuf> {
    let canonical_root = workdir.canonicalize()?;
    match cwd {
        None | Some("") | Some(".") | Some("/") => Ok(canonical_root),
        Some(rel) => {
            let norm = normalize_dir_path(rel)?;
            let target = if norm.is_empty() {
                canonical_root.clone()
            } else {
                canonical_root.join(norm)
            };
            let canonical_target = target.canonicalize().map_err(|_| {
                KelsonError::InvalidArgument(format!("working directory not found: {rel}"))
            })?;
            if !canonical_target.starts_with(&canonical_root) {
                return Err(KelsonError::InvalidArgument(format!(
                    "working directory escapes workspace: {rel}"
                )));
            }
            if !canonical_target.is_dir() {
                return Err(KelsonError::InvalidArgument(format!(
                    "working directory not found: {rel}"
                )));
            }
            Ok(canonical_target)
        }
    }
}

struct PreparedDockerExec {
    args: Vec<String>,
    display: String,
    env_file: Option<tempfile::NamedTempFile>,
}

fn prepare_docker_exec_command(
    container: &str,
    container_cwd: &str,
    proc_id: &str,
    command: &ExecCommand,
    env: &BTreeMap<String, String>,
    inherit_env: bool,
) -> Result<PreparedDockerExec> {
    let mut allowed_keys: Vec<String> = Vec::new();
    let mut multiline_decode = String::new();
    let mut env_file: Option<tempfile::NamedTempFile> = None;

    if !env.is_empty() {
        let mut tf = tempfile::NamedTempFile::new()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(tf.path(), std::fs::Permissions::from_mode(0o600))?;
        }
        use std::io::Write;
        let mut ml_idx = 0usize;
        for (k, v) in env {
            let mut chars = k.chars();
            let valid_first = chars
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
            let valid_rest = chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
            if !valid_first || !valid_rest {
                return Err(KelsonError::InvalidArgument(format!(
                    "invalid env key: {k:?}"
                )));
            }
            if v.contains('\0') {
                return Err(KelsonError::InvalidArgument(format!(
                    "env value for {k} contains NUL byte"
                )));
            }
            if v.contains('\n') || v.contains('\r') {
                let b64 = BASE64.encode(v.as_bytes());
                let holder = format!("__KELSON_ML_ENV_{ml_idx}");
                ml_idx += 1;
                writeln!(tf, "{holder}={b64}")?;
                multiline_decode.push_str(&format!(
                    "export {k}=\"$(printf '%s' \"${holder}\" | base64 -d; printf x)\"; {k}=\"${{{k}%x}}\"; unset {holder}; "
                ));
                allowed_keys.push(holder);
            } else {
                writeln!(tf, "{k}={v}")?;
            }
            allowed_keys.push(k.clone());
        }
        tf.flush()?;
        env_file = Some(tf);
    }

    let (inner_args, display): (Vec<String>, String) = match command {
        ExecCommand::Shell(script) => (
            vec!["sh".to_string(), "-c".to_string(), script.clone()],
            script.clone(),
        ),
        ExecCommand::Argv(argv) => {
            if argv.is_empty() {
                return Err(KelsonError::InvalidArgument("empty argv".to_string()));
            }
            (argv.clone(), argv.join(" "))
        }
    };

    let pid_file = format!("/tmp/.kelson-proc-{proc_id}.pid");
    let mut args = vec![
        "exec".to_string(),
        "-w".to_string(),
        container_cwd.to_string(),
    ];
    if let Some(ref tf) = env_file {
        args.push("--env-file".to_string());
        args.push(tf.path().to_string_lossy().into_owned());
    }
    args.push(container.to_string());

    // Mirror docker.rs: run under `setsid` inside a non-tail-exec outer `sh` so
    // `docker_signal_process` kills the entire process group without hitting PID 1,
    // and scrub non-allowlisted container env vars when `inherit_env == false`.
    if !inherit_env {
        for keep in [
            "PATH",
            "HOME",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "no_proxy",
        ] {
            if !allowed_keys.iter().any(|k| k == keep) {
                allowed_keys.push(keep.to_string());
            }
        }
        let allow_list = allowed_keys.join(" ");
        let scrub_script = format!(
            "echo $$ > \"$1\"; shift; for __k in $(env | sed -n 's/=.*//p'); do case \" {allow_list} \" in *\" $__k \"*) ;; *) unset \"$__k\" 2>/dev/null || true ;; esac; done; unset __k; {multiline_decode}exec \"$@\""
        );
        args.extend(
            [
                "sh",
                "-c",
                "setsid \"$@\"; exit $?",
                "_",
                "sh",
                "-c",
                &scrub_script,
                "_",
                &pid_file,
            ]
            .into_iter()
            .map(String::from),
        );
    } else {
        let wrapper = format!("echo $$ > \"$1\"; shift; {multiline_decode}exec \"$@\"");
        args.extend(
            [
                "sh",
                "-c",
                "setsid \"$@\"; exit $?",
                "_",
                "sh",
                "-c",
                &wrapper,
                "_",
                &pid_file,
            ]
            .into_iter()
            .map(String::from),
        );
    }
    args.extend(inner_args);

    Ok(PreparedDockerExec {
        args,
        display,
        env_file,
    })
}

struct ProcessRegistry {
    map: HashMap<String, Arc<ManagedProcess>>,
    reserved: usize,
    reserved_by_owner: HashMap<String, usize>,
}

impl ProcessRegistry {
    fn reserve_for(&mut self, owner: &str) {
        self.reserved = self.reserved.saturating_add(1);
        *self.reserved_by_owner.entry(owner.to_string()).or_insert(0) += 1;
    }

    fn release_reservation_for(&mut self, owner: &str) {
        self.reserved = self.reserved.saturating_sub(1);
        if let Some(cnt) = self.reserved_by_owner.get_mut(owner) {
            if *cnt <= 1 {
                self.reserved_by_owner.remove(owner);
            } else {
                *cnt -= 1;
            }
        }
    }

    fn owner_used(&self, owner: &str) -> usize {
        let active = self.map.values().filter(|p| p.owner == owner).count();
        let res = self.reserved_by_owner.get(owner).copied().unwrap_or(0);
        active.saturating_add(res)
    }
}

struct SlotReservationGuard {
    registry: Arc<Mutex<ProcessRegistry>>,
    owner: String,
    armed: bool,
}

impl SlotReservationGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for SlotReservationGuard {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            if let Ok(mut reg) = self.registry.lock() {
                reg.release_reservation_for(&self.owner);
            }
        }
    }
}

struct StartAttachmentDropGuard {
    compute: Arc<dyn ComputeBackend>,
    attachment_id: Option<AttachmentId>,
    in_use: Option<InUseGuard>,
}

impl StartAttachmentDropGuard {
    fn take(mut self) -> (AttachmentId, InUseGuard) {
        let id = self
            .attachment_id
            .take()
            .expect("attachment_id still armed");
        let in_use = self.in_use.take().expect("in_use guard still armed");
        (id, in_use)
    }

    async fn release_now(mut self) {
        if let Some(id) = self.attachment_id.as_ref() {
            let _ = self.compute.release(id).await;
        }
        self.attachment_id = None;
        drop(self.in_use.take());
    }
}

impl Drop for StartAttachmentDropGuard {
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

pub struct ProcessManager {
    processes: Arc<Mutex<ProcessRegistry>>,
    proxy_client: reqwest::Client,
}

impl Default for ProcessManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessManager {
    pub fn try_new() -> Result<Self> {
        let proxy_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .read_timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| {
                KelsonError::Internal(format!("failed to build preview proxy HTTP client: {e}"))
            })?;
        Ok(Self {
            processes: Arc::new(Mutex::new(ProcessRegistry {
                map: HashMap::new(),
                reserved: 0,
                reserved_by_owner: HashMap::new(),
            })),
            proxy_client,
        })
    }

    pub fn new() -> Self {
        Self::try_new().expect("preview proxy HTTP client builder must succeed")
    }

    pub fn proxy_client(&self) -> &reqwest::Client {
        &self.proxy_client
    }

    pub async fn start(
        &self,
        compute: &Arc<dyn ComputeBackend>,
        params: StartProcessParams,
    ) -> Result<ProcessSummaryDto> {
        let StartProcessParams {
            workspace_id,
            branch,
            attachment_id,
            in_use,
            command,
            cwd,
            env,
            inherit_env,
            expose_ports: raw_expose_ports,
            owner,
            term_grace,
        } = params;
        let owner_key = owner
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "anonymous".to_string());
        let term_grace = term_grace.unwrap_or_else(|| process_term_grace(false));

        // Immediately arm a cancellation-safe guard covering EVERY `.await` and error path in `start()`.
        let att_guard = StartAttachmentDropGuard {
            compute: Arc::clone(compute),
            attachment_id: Some(attachment_id),
            in_use: Some(in_use),
        };
        let att_id_ref = att_guard.attachment_id.as_ref().expect("armed").clone();

        let workdir = compute.workdir_path(&att_id_ref);
        let container_ref = compute.container_ref(&att_id_ref);
        if workdir.is_none() && container_ref.is_none() {
            att_guard.release_now().await;
            return Err(KelsonError::InvalidArgument(
                "background processes require a local or Docker compute backend".to_string(),
            ));
        }

        let mut expose_ports = Vec::new();
        let mut expose_port_set = BTreeSet::new();
        for port in raw_expose_ports {
            if port == 0 {
                att_guard.release_now().await;
                return Err(KelsonError::InvalidArgument(
                    "expose_ports cannot contain port 0".to_string(),
                ));
            }
            if expose_port_set.insert(port) {
                expose_ports.push(port);
            }
        }

        // Atomically enforce per-owner (`MAX_PROCESSES_PER_OWNER`) and global (`MAX_PROCESSES`)
        // caps + reserve a slot while holding the registry lock so one tenant can never starve
        // another tenant's background process slots or overshoot limits concurrently.
        enum LimitDecision {
            Reserved(SlotReservationGuard),
            EvictAndReserved(Arc<ManagedProcess>, SlotReservationGuard),
            OwnerFull,
            Full,
        }
        let decision = {
            let mut reg = self
                .processes
                .lock()
                .map_err(|_| KelsonError::Internal("process manager mutex poisoned".to_string()))?;
            if reg.owner_used(&owner_key) >= MAX_PROCESSES_PER_OWNER {
                let oldest_owner_exited = reg
                    .map
                    .iter()
                    .filter(|(_, p)| p.owner == owner_key && !p.is_running())
                    .min_by(|a, b| a.1.started_at.cmp(&b.1.started_at))
                    .map(|(k, _)| k.clone());
                if let Some(key) = oldest_owner_exited {
                    if let Some(old) = reg.map.remove(&key) {
                        reg.reserve_for(&owner_key);
                        LimitDecision::EvictAndReserved(
                            old,
                            SlotReservationGuard {
                                registry: Arc::clone(&self.processes),
                                owner: owner_key.clone(),
                                armed: true,
                            },
                        )
                    } else {
                        reg.reserve_for(&owner_key);
                        LimitDecision::Reserved(SlotReservationGuard {
                            registry: Arc::clone(&self.processes),
                            owner: owner_key.clone(),
                            armed: true,
                        })
                    }
                } else {
                    LimitDecision::OwnerFull
                }
            } else if reg.map.len().saturating_add(reg.reserved) >= MAX_PROCESSES {
                // Prefer evicting an exited process from the same owner, or from the owner
                // currently holding the most process slots (fair-share eviction).
                let oldest_exited = reg
                    .map
                    .iter()
                    .filter(|(_, p)| p.owner == owner_key && !p.is_running())
                    .min_by(|a, b| a.1.started_at.cmp(&b.1.started_at))
                    .map(|(k, _)| k.clone())
                    .or_else(|| {
                        let mut counts: HashMap<&str, usize> = HashMap::new();
                        for p in reg.map.values() {
                            *counts.entry(p.owner.as_str()).or_insert(0) += 1;
                        }
                        reg.map
                            .iter()
                            .filter(|(_, p)| !p.is_running())
                            .max_by(|a, b| {
                                let ca = counts.get(a.1.owner.as_str()).copied().unwrap_or(0);
                                let cb = counts.get(b.1.owner.as_str()).copied().unwrap_or(0);
                                ca.cmp(&cb)
                                    .then_with(|| b.1.started_at.cmp(&a.1.started_at))
                            })
                            .map(|(k, _)| k.clone())
                    });
                if let Some(key) = oldest_exited {
                    if let Some(old) = reg.map.remove(&key) {
                        reg.reserve_for(&owner_key);
                        LimitDecision::EvictAndReserved(
                            old,
                            SlotReservationGuard {
                                registry: Arc::clone(&self.processes),
                                owner: owner_key.clone(),
                                armed: true,
                            },
                        )
                    } else {
                        reg.reserve_for(&owner_key);
                        LimitDecision::Reserved(SlotReservationGuard {
                            registry: Arc::clone(&self.processes),
                            owner: owner_key.clone(),
                            armed: true,
                        })
                    }
                } else {
                    LimitDecision::Full
                }
            } else {
                reg.reserve_for(&owner_key);
                LimitDecision::Reserved(SlotReservationGuard {
                    registry: Arc::clone(&self.processes),
                    owner: owner_key.clone(),
                    armed: true,
                })
            }
        };
        let mut slot_guard = match decision {
            LimitDecision::Reserved(g) => g,
            LimitDecision::EvictAndReserved(old, g) => {
                old.cancel_reaper();
                old.release_attachment_once(compute).await;
                g
            }
            LimitDecision::OwnerFull => {
                att_guard.release_now().await;
                return Err(KelsonError::InvalidArgument(format!(
                    "maximum per-principal running process limit reached ({MAX_PROCESSES_PER_OWNER})"
                )));
            }
            LimitDecision::Full => {
                att_guard.release_now().await;
                return Err(KelsonError::InvalidArgument(format!(
                    "maximum running process limit reached ({MAX_PROCESSES})"
                )));
            }
        };

        let proc_id = format!("proc_{}", uuid::Uuid::now_v7().simple());

        let (mut cmd, command_display, mut docker_env_file) =
            if let Some(ref container) = container_ref {
                let container_cwd = match resolve_container_cwd(cwd.as_deref()) {
                    Ok(c) => c,
                    Err(e) => {
                        att_guard.release_now().await;
                        return Err(e);
                    }
                };
                let prepared = match prepare_docker_exec_command(
                    container,
                    &container_cwd,
                    &proc_id,
                    &command,
                    &env,
                    inherit_env,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        att_guard.release_now().await;
                        return Err(e);
                    }
                };
                let mut c = Command::new("docker");
                c.args(&prepared.args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true);
                (c, prepared.display, prepared.env_file)
            } else {
                let workdir = workdir.expect("checked above");
                let run_cwd = match resolve_workdir_cwd(&workdir, cwd.as_deref()) {
                    Ok(p) => p,
                    Err(e) => {
                        att_guard.release_now().await;
                        return Err(e);
                    }
                };

                let (mut c, display) = match &command {
                    ExecCommand::Shell(script) => {
                        #[cfg(unix)]
                        let c = {
                            let mut c = Command::new("sh");
                            c.arg("-c").arg(script);
                            c
                        };
                        #[cfg(not(unix))]
                        let c = {
                            let mut c = Command::new("cmd");
                            c.arg("/C").arg(script);
                            c
                        };
                        (c, script.clone())
                    }
                    ExecCommand::Argv(argv) => {
                        let Some((prog, args)) = argv.split_first() else {
                            att_guard.release_now().await;
                            return Err(KelsonError::InvalidArgument("empty argv".to_string()));
                        };
                        let mut c = Command::new(prog);
                        c.args(args);
                        (c, argv.join(" "))
                    }
                };

                if !inherit_env {
                    c.env_clear();
                    let safe_path = default_safe_path();
                    if !safe_path.is_empty() {
                        c.env("PATH", safe_path);
                    } else if let Some(path) = std::env::var_os("PATH") {
                        c.env("PATH", path);
                    }
                } else {
                    for (k, _) in std::env::vars_os() {
                        if let Some(ks) = k.to_str()
                            && is_server_secret_env_key(ks)
                        {
                            c.env_remove(&k);
                        }
                    }
                }
                for (k, v) in &env {
                    c.env(k, v);
                }
                c.current_dir(&run_cwd)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true);
                (c, display, None)
            };

        #[cfg(unix)]
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                drop(docker_env_file);
                att_guard.release_now().await;
                return Err(KelsonError::Io(e));
            }
        };

        let pid = child.id();
        let started_at = Utc::now().to_rfc3339();
        let runtime = Arc::new(Mutex::new(ProcessRuntimeState {
            running: true,
            exit_code: None,
            ended_at: None,
            logs: VecDeque::new(),
            log_bytes: 0,
            truncated: false,
            next_seq: 0,
        }));
        let (log_tx, _) = broadcast::channel(LOG_BROADCAST_CAPACITY);
        let (kill_tx, mut kill_rx) = oneshot::channel::<()>();
        let (cancel_reap_tx, mut cancel_reap_rx) = oneshot::channel::<()>();
        let (done_tx, done_rx) = watch::channel(false);

        let (attachment_id, in_use) = att_guard.take();
        let managed = Arc::new(ManagedProcess {
            proc_id: proc_id.clone(),
            workspace_id,
            branch,
            attachment_id,
            owner: owner_key.clone(),
            term_grace,
            container_ref: container_ref.clone(),
            container_ip: Mutex::new(None),
            command_display,
            expose_ports,
            expose_port_set,
            started_at,
            pid,
            in_use: Mutex::new(Some(in_use)),
            attachment_released: AtomicBool::new(false),
            lifecycle_lock: tokio::sync::Mutex::new(()),
            cancel_reap_tx: Mutex::new(Some(cancel_reap_tx)),
            runtime: Arc::clone(&runtime),
            log_tx: log_tx.clone(),
            kill_tx: Mutex::new(Some(kill_tx)),
            done_rx,
        });

        let summary = managed.summary();
        {
            let mut reg = self
                .processes
                .lock()
                .map_err(|_| KelsonError::Internal("process manager mutex poisoned".to_string()))?;
            reg.map.insert(proc_id.clone(), Arc::clone(&managed));
            reg.release_reservation_for(&owner_key);
            slot_guard.disarm();
        }

        let managed_for_task = Arc::clone(&managed);
        let compute_for_task = Arc::clone(compute);
        let container_for_task = container_ref;
        let proc_id_for_task = proc_id;
        tokio::spawn(async move {
            let mut stdout = child.stdout.take();
            let mut stderr = child.stderr.take();
            let mut out_buf = [0u8; 4096];
            let mut err_buf = [0u8; 4096];
            let mut out_carry = Vec::new();
            let mut err_carry = Vec::new();
            let mut term_deadline: Option<tokio::time::Instant> = None;
            let mut kill_escalated = false;
            // Clean up the 0600 Docker --env-file as soon as the container emits output,
            // after 5s post-spawn (long after docker CLI parses --env-file), or on exit.
            let env_file_cleanup_at = docker_env_file
                .as_ref()
                .map(|_| tokio::time::Instant::now() + Duration::from_secs(5));

            loop {
                if stdout.is_none() && stderr.is_none() {
                    break;
                }
                if term_deadline.is_some_and(|d| tokio::time::Instant::now() >= d)
                    && !kill_escalated
                {
                    kill_escalated = true;
                    if let Some(ref c) = container_for_task {
                        docker_signal_process(c, &proc_id_for_task, "KILL").await;
                    }
                    if matches!(child.try_wait(), Ok(None)) {
                        send_kill_to_group(pid);
                        let _ = child.start_kill();
                    }
                    break;
                }
                tokio::select! {
                    _ = async {
                        match env_file_cleanup_at {
                            Some(d) => tokio::time::sleep_until(d).await,
                            None => std::future::pending().await,
                        }
                    }, if docker_env_file.is_some() => {
                        let _ = docker_env_file.take();
                    }
                    res = async {
                        match stdout.as_mut() {
                            Some(s) => s.read(&mut out_buf).await,
                            None => std::future::pending().await,
                        }
                    }, if stdout.is_some() => {
                        let _ = docker_env_file.take();
                        match res {
                            Ok(0) | Err(_) => {
                                if !out_carry.is_empty()
                                    && let Ok(mut rt) = runtime.lock()
                                {
                                    let tail = std::mem::take(&mut out_carry);
                                    let entry = rt.push_log("stdout", &tail);
                                    let _ = log_tx.send(entry);
                                }
                                stdout = None;
                            }
                            Ok(n) => {
                                let emit = take_utf8_prefix(&mut out_carry, &out_buf[..n]);
                                if !emit.is_empty()
                                    && let Ok(mut rt) = runtime.lock()
                                {
                                    let entry = rt.push_log("stdout", &emit);
                                    let _ = log_tx.send(entry);
                                }
                            }
                        }
                    }
                    res = async {
                        match stderr.as_mut() {
                            Some(s) => s.read(&mut err_buf).await,
                            None => std::future::pending().await,
                        }
                    }, if stderr.is_some() => {
                        let _ = docker_env_file.take();
                        match res {
                            Ok(0) | Err(_) => {
                                if !err_carry.is_empty()
                                    && let Ok(mut rt) = runtime.lock()
                                {
                                    let tail = std::mem::take(&mut err_carry);
                                    let entry = rt.push_log("stderr", &tail);
                                    let _ = log_tx.send(entry);
                                }
                                stderr = None;
                            }
                            Ok(n) => {
                                let emit = take_utf8_prefix(&mut err_carry, &err_buf[..n]);
                                if !emit.is_empty()
                                    && let Ok(mut rt) = runtime.lock()
                                {
                                    let entry = rt.push_log("stderr", &emit);
                                    let _ = log_tx.send(entry);
                                }
                            }
                        }
                    }
                    _ = &mut kill_rx, if term_deadline.is_none() => {
                        if let Some(ref c) = container_for_task {
                            let c_cl = c.clone();
                            let p_cl = proc_id_for_task.clone();
                            tokio::spawn(async move {
                                docker_signal_process(&c_cl, &p_cl, "TERM").await;
                            });
                        }
                        // Send SIGTERM while child has not been reaped, and keep draining pipes until deadline.
                        if matches!(child.try_wait(), Ok(None)) {
                            send_term_to_group(pid);
                            #[cfg(not(unix))]
                            let _ = child.start_kill();
                        }
                        term_deadline = Some(tokio::time::Instant::now() + term_grace);
                    }
                    _ = async {
                        match term_deadline {
                            Some(d) => tokio::time::sleep_until(d).await,
                            None => std::future::pending().await,
                        }
                    }, if term_deadline.is_some() => {
                        kill_escalated = true;
                        if let Some(ref c) = container_for_task {
                            docker_signal_process(c, &proc_id_for_task, "KILL").await;
                        }
                        if matches!(child.try_wait(), Ok(None)) {
                            send_kill_to_group(pid);
                            let _ = child.start_kill();
                        }
                        break;
                    }
                }
            }
            let _ = docker_env_file.take();

            if !out_carry.is_empty()
                && let Ok(mut rt) = runtime.lock()
            {
                let entry = rt.push_log("stdout", &out_carry);
                let _ = log_tx.send(entry);
            }
            if !err_carry.is_empty()
                && let Ok(mut rt) = runtime.lock()
            {
                let entry = rt.push_log("stderr", &err_carry);
                let _ = log_tx.send(entry);
            }

            // Never call send_kill_to_group(pid) after child.wait() has reaped the leader.
            let exit_code = if kill_escalated {
                tokio::time::timeout(Duration::from_secs(2), child.wait())
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .map(exit_status_code)
            } else if let Some(deadline) = term_deadline {
                match tokio::time::timeout_at(deadline, child.wait()).await {
                    Ok(res) => res.ok().map(exit_status_code),
                    Err(_) => {
                        if let Some(ref c) = container_for_task {
                            docker_signal_process(c, &proc_id_for_task, "KILL").await;
                        }
                        if matches!(child.try_wait(), Ok(None)) {
                            send_kill_to_group(pid);
                            let _ = child.start_kill();
                        }
                        tokio::time::timeout(Duration::from_secs(2), child.wait())
                            .await
                            .ok()
                            .and_then(|r| r.ok())
                            .map(exit_status_code)
                    }
                }
            } else {
                tokio::select! {
                    res = child.wait() => res.ok().map(exit_status_code),
                    _ = &mut kill_rx => {
                        if let Some(ref c) = container_for_task {
                            docker_signal_process(c, &proc_id_for_task, "TERM").await;
                        }
                        if matches!(child.try_wait(), Ok(None)) {
                            send_term_to_group(pid);
                            #[cfg(not(unix))]
                            let _ = child.start_kill();
                        }
                        match tokio::time::timeout(term_grace, child.wait()).await {
                            Ok(res) => res.ok().map(exit_status_code),
                            Err(_) => {
                                if let Some(ref c) = container_for_task {
                                    docker_signal_process(c, &proc_id_for_task, "KILL").await;
                                }
                                if matches!(child.try_wait(), Ok(None)) {
                                    send_kill_to_group(pid);
                                    let _ = child.start_kill();
                                }
                                tokio::time::timeout(Duration::from_secs(2), child.wait())
                                    .await
                                    .ok()
                                    .and_then(|r| r.ok())
                                    .map(exit_status_code)
                            }
                        }
                    }
                }
            };

            if let Ok(mut rt) = runtime.lock() {
                rt.running = false;
                rt.exit_code = exit_code;
                rt.ended_at = Some(Utc::now().to_rfc3339());
            }
            let _ = done_tx.send(true);

            // Auto-release abandoned exited attachments after a short grace period while keeping log snapshots.
            if term_deadline.is_none() {
                tokio::select! {
                    _ = tokio::time::sleep(EXITED_ATTACHMENT_GRACE) => {
                        managed_for_task.release_attachment_once(&compute_for_task).await;
                    }
                    _ = &mut cancel_reap_rx => {}
                }
            }
        });

        Ok(summary)
    }

    pub fn list(&self, workspace_filter: Option<&str>) -> Vec<ProcessSummaryDto> {
        let procs: Vec<Arc<ManagedProcess>> = match self.processes.lock() {
            Ok(reg) => reg.map.values().cloned().collect(),
            Err(_) => return Vec::new(),
        };
        let mut out: Vec<ProcessSummaryDto> = procs
            .into_iter()
            .filter(|p| {
                workspace_filter.is_none_or(|ws| ws.is_empty() || p.workspace_id.as_str() == ws)
            })
            .map(|p| p.summary())
            .collect();
        out.sort_by(|a, b| a.started_at.cmp(&b.started_at));
        out
    }

    pub fn find_for_workspace_port(&self, ws_id: &str, port: u16) -> Option<Arc<ManagedProcess>> {
        let reg = self.processes.lock().ok()?;
        reg.map
            .values()
            .filter(|p| {
                p.workspace_id.as_str() == ws_id && p.is_port_exposed(port) && p.is_running()
            })
            .max_by(|a, b| a.started_at.cmp(&b.started_at))
            .cloned()
    }

    pub fn get(&self, proc_id: &str) -> Option<Arc<ManagedProcess>> {
        self.processes
            .lock()
            .ok()
            .and_then(|reg| reg.map.get(proc_id).cloned())
    }

    pub fn running_count(&self) -> usize {
        self.processes
            .lock()
            .map(|reg| reg.map.values().filter(|p| p.is_running()).count())
            .unwrap_or(0)
    }

    pub async fn stop(
        &self,
        proc_id: &str,
        compute: &Arc<dyn ComputeBackend>,
        commit: bool,
    ) -> Result<StopProcessOutcome> {
        let proc = {
            let mut reg = self
                .processes
                .lock()
                .map_err(|_| KelsonError::Internal("process manager mutex poisoned".to_string()))?;
            reg.map
                .remove(proc_id)
                .ok_or_else(|| KelsonError::NotFound(format!("process {proc_id}")))?
        };

        let wait_budget = proc.term_grace.saturating_add(Duration::from_millis(1500));
        proc.signal_kill();
        if tokio::time::timeout(wait_budget, proc.wait_done())
            .await
            .is_err()
        {
            proc.force_kill_pgid();
            let _ = tokio::time::timeout(Duration::from_secs(2), proc.wait_done()).await;
        }
        let exit_code = proc.exit_code();

        let commit_result = proc.commit_and_release(compute, commit).await?;
        Ok(StopProcessOutcome {
            proc_id: proc.proc_id.clone(),
            workspace_id: proc.workspace_id.clone(),
            branch: proc.branch.clone(),
            exit_code,
            commit_result,
        })
    }

    /// Stops `proc_id`, enforces `QuotaEnforcer` workspace byte caps before/on commit when
    /// `commit == true`, and releases the backing attachment cleanly.
    pub async fn stop_with_state(
        &self,
        proc_id: &str,
        state: &crate::state::AppState,
        subject: &str,
        commit: bool,
    ) -> Result<StopProcessOutcome> {
        let proc = {
            let mut reg = self
                .processes
                .lock()
                .map_err(|_| KelsonError::Internal("process manager mutex poisoned".to_string()))?;
            reg.map
                .remove(proc_id)
                .ok_or_else(|| KelsonError::NotFound(format!("process {proc_id}")))?
        };

        let wait_budget = proc.term_grace.saturating_add(Duration::from_millis(1500));
        proc.signal_kill();
        if tokio::time::timeout(wait_budget, proc.wait_done())
            .await
            .is_err()
        {
            proc.force_kill_pgid();
            let _ = tokio::time::timeout(Duration::from_secs(2), proc.wait_done()).await;
        }
        let exit_code = proc.exit_code();

        let commit_result = proc
            .commit_and_release_checked(state, subject, commit)
            .await?;
        Ok(StopProcessOutcome {
            proc_id: proc.proc_id.clone(),
            workspace_id: proc.workspace_id.clone(),
            branch: proc.branch.clone(),
            exit_code,
            commit_result,
        })
    }

    pub async fn stop_for_target(
        &self,
        ws: &WorkspaceId,
        branch: Option<&BranchName>,
        compute: &Arc<dyn ComputeBackend>,
    ) {
        let matched: Vec<Arc<ManagedProcess>> = match self.processes.lock() {
            Ok(mut reg) => {
                let ids: Vec<String> = reg
                    .map
                    .iter()
                    .filter(|(_, p)| p.workspace_id == *ws && branch.is_none_or(|b| p.branch == *b))
                    .map(|(id, _)| id.clone())
                    .collect();
                ids.into_iter()
                    .filter_map(|id| reg.map.remove(&id))
                    .collect()
            }
            Err(_) => return,
        };
        for p in &matched {
            p.signal_kill();
        }
        futures_util::future::join_all(matched.into_iter().map(|p| {
            let compute = Arc::clone(compute);
            async move {
                if tokio::time::timeout(Duration::from_secs(2), p.wait_done())
                    .await
                    .is_err()
                {
                    p.force_kill_pgid();
                    let _ = tokio::time::timeout(Duration::from_secs(1), p.wait_done()).await;
                }
                p.release_attachment_once(&compute).await;
            }
        }))
        .await;
    }

    pub async fn shutdown_all(&self, compute: &Arc<dyn ComputeBackend>) {
        let procs: Vec<Arc<ManagedProcess>> = match self.processes.lock() {
            Ok(mut reg) => reg.map.drain().map(|(_, p)| p).collect(),
            Err(_) => return,
        };
        for p in &procs {
            p.signal_kill();
        }
        futures_util::future::join_all(procs.into_iter().map(|p| {
            let compute = Arc::clone(compute);
            async move {
                if tokio::time::timeout(Duration::from_secs(2), p.wait_done())
                    .await
                    .is_err()
                {
                    p.force_kill_pgid();
                    let _ = tokio::time::timeout(Duration::from_secs(1), p.wait_done()).await;
                }
                p.release_attachment_once(&compute).await;
            }
        }))
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_carry_splits_multibyte_char() {
        let full = "你好world".as_bytes();
        let mut carry = Vec::new();
        let part1 = take_utf8_prefix(&mut carry, &full[..2]);
        assert!(part1.is_empty());
        assert_eq!(carry.len(), 2);
        let part2 = take_utf8_prefix(&mut carry, &full[2..]);
        assert_eq!(std::str::from_utf8(&part2).unwrap(), "你好world");
        assert!(carry.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_listening_inodes_extracts_tcp_listen_and_enforces_bind_ip() {
        // 1. Accepts 127.0.0.1 (`0100007F`), ignores non-LISTEN state `01` and rejects `127.0.0.2` (`0200007F`).
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 424242 1 0000\n\
   1: 0100007F:1F90 0100007F:9999 01 00000000:00000000 00:00000000 00000000  1000        0 999999 1 0000\n\
   2: 0200007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 777777 1 0000\n";
        let mut set = BTreeSet::new();
        parse_listening_inodes(sample, 8080, &mut set);
        assert!(set.contains("socket:[424242]"));
        assert!(!set.contains("socket:[999999]"));
        assert!(
            !set.contains("socket:[777777]"),
            "127.0.0.2 listener must be rejected"
        );

        // 2. Wildcard 0.0.0.0 (`00000000`) is accepted ONLY when no 127.0.0.1 listener exists.
        let wildcard_only = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 111111 1 0000\n";
        let mut wc_set = BTreeSet::new();
        parse_listening_inodes(wildcard_only, 8080, &mut wc_set);
        assert!(wc_set.contains("socket:[111111]"));

        // 3. When BOTH 127.0.0.1 and 0.0.0.0 listen on the same port, ONLY 127.0.0.1 is accepted.
        let shadowed = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 222222 1 0000\n\
   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 333333 1 0000\n";
        let mut sh_set = BTreeSet::new();
        parse_listening_inodes(shadowed, 8080, &mut sh_set);
        assert!(sh_set.contains("socket:[222222]"));
        assert!(
            !sh_set.contains("socket:[333333]"),
            "0.0.0.0 listener must be rejected when 127.0.0.1 listener is present"
        );

        // 4. IPv6 32-hex address lines are rejected.
        let ipv6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 555555 1 0000\n";
        let mut v6_set = BTreeSet::new();
        parse_listening_inodes(ipv6, 8080, &mut v6_set);
        assert!(v6_set.is_empty());
    }

    #[test]
    fn docker_signal_script_guards_pid_gt_1() {
        let term = docker_signal_script("proc_abc", "TERM");
        assert!(term.contains("! -L"), "expected symlink guard in {term}");
        assert!(term.contains("bs=32 count=1"), "expected dd cap in {term}");
        assert!(term.contains("-gt 1"), "expected pid > 1 guard in {term}");
        let kill = docker_signal_script("proc_abc", "KILL");
        assert!(kill.contains("! -L"), "expected symlink guard in {kill}");
        assert!(kill.contains("bs=32 count=1"), "expected dd cap in {kill}");
        assert!(kill.contains("-gt 1"), "expected pid > 1 guard in {kill}");
        assert!(
            kill.contains("fi; rm -f"),
            "expected pidfile cleanup outside regular-file branch in {kill}"
        );
    }

    #[test]
    fn docker_inspect_ip_and_container_cwd_helpers_work() {
        assert_eq!(
            parse_docker_inspect_ip("172.18.0.2 \n"),
            Some("172.18.0.2".to_string())
        );
        assert_eq!(
            parse_docker_inspect_ip("  fd00::2 172.18.0.3 "),
            Some("[fd00::2]".to_string())
        );
        assert_eq!(parse_docker_inspect_ip("   "), None);

        assert_eq!(resolve_container_cwd(None).unwrap(), "/workspace");
        assert_eq!(resolve_container_cwd(Some(".")).unwrap(), "/workspace");
        assert_eq!(
            resolve_container_cwd(Some("apps/web")).unwrap(),
            "/workspace/apps/web"
        );
        assert!(resolve_container_cwd(Some("../escape")).is_err());
    }

    #[test]
    fn docker_background_process_uses_0600_env_file_setsid_and_scrubs_env() {
        let mut env = BTreeMap::new();
        env.insert("API_SECRET".to_string(), "super-secret-value".to_string());
        env.insert("MULTI".to_string(), "line1\nline2".to_string());

        let prepared = prepare_docker_exec_command(
            "kelson-c1",
            "/workspace",
            "proc_123",
            &ExecCommand::Shell("npm run dev".to_string()),
            &env,
            false,
        )
        .unwrap();

        // Secret values must NEVER appear on docker argv (`-e` is forbidden).
        assert!(!prepared.args.iter().any(|a| a == "-e"));
        assert!(
            !prepared
                .args
                .iter()
                .any(|a| a.contains("super-secret-value") || a.contains("line1\nline2"))
        );
        assert!(prepared.args.iter().any(|a| a == "--env-file"));
        assert!(
            prepared.args.iter().any(|a| a.contains("setsid")),
            "expected setsid wrapper in {:?}",
            prepared.args
        );
        assert!(
            prepared
                .args
                .iter()
                .any(|a| a.contains("unset \"$__k\"") && a.contains("API_SECRET")),
            "expected inherit_env=false scrub loop in {:?}",
            prepared.args
        );

        let tf = prepared.env_file.as_ref().expect("env_file created");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(tf.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let body = std::fs::read_to_string(tf.path()).unwrap();
        assert!(body.contains("API_SECRET=super-secret-value"));
        assert!(body.contains("__KELSON_ML_ENV_0="));

        // Invalid env key and NUL byte value are rejected.
        let mut bad_key = BTreeMap::new();
        bad_key.insert("BAD-KEY".to_string(), "x".to_string());
        assert!(
            prepare_docker_exec_command(
                "kelson-c1",
                "/workspace",
                "proc_123",
                &ExecCommand::Shell("true".to_string()),
                &bad_key,
                true,
            )
            .is_err()
        );
        let mut bad_val = BTreeMap::new();
        bad_val.insert("GOOD_KEY".to_string(), "a\0b".to_string());
        assert!(
            prepare_docker_exec_command(
                "kelson-c1",
                "/workspace",
                "proc_123",
                &ExecCommand::Shell("true".to_string()),
                &bad_val,
                true,
            )
            .is_err()
        );
    }

    #[test]
    fn non_linux_lsof_and_pgid_ancestry_helpers_verify_ownership_strictly() {
        let pids = parse_lsof_listener_pids("p4200\nf5\np4201\np4200\n");
        assert_eq!(pids, vec![4200, 4201]);

        assert_eq!(parse_ps_pgid_ppid("  4200   4100\n"), Some((4200, 4100)));
        assert_eq!(parse_ps_pgid_ppid(""), None);

        // Grandchild (5002 -> parent 5001 -> target pgid 5000) matches; unrelated pid 9000 fails.
        let lookup = |pid: u32| -> Option<(u32, u32)> {
            match pid {
                5002 => Some((5002, 5001)),
                5001 => Some((5000, 5000)),
                9000 => Some((9000, 1)),
                _ => None,
            }
        };
        assert!(pid_belongs_to_pgid_or_ancestor(5000, 5000, lookup));
        assert!(pid_belongs_to_pgid_or_ancestor(5002, 5000, lookup));
        assert!(!pid_belongs_to_pgid_or_ancestor(9000, 5000, lookup));
        assert!(!pid_belongs_to_pgid_or_ancestor(0, 5000, lookup));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn docker_signal_script_rejects_symlinks_fifos_and_invalid_pids_under_sh() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;
        use std::time::Instant;

        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("proc.pid");
        let kill_log = dir.path().join("kill.log");
        let pwn_marker = dir.path().join("pwned");
        let pidfile_str = pidfile.to_string_lossy().into_owned();
        let kill_log_str = kill_log.to_string_lossy().into_owned();

        let term_script = docker_signal_script_for_pid_file(&pidfile_str, "TERM", false);
        let kill_script = docker_signal_script_for_pid_file(&pidfile_str, "KILL", true);
        for s in [&term_script, &kill_script] {
            assert!(s.contains("! -L"), "script must reject symlinks: {s}");
            assert!(s.contains("-f '"), "script must require regular file: {s}");
            assert!(
                s.contains("bs=32 count=1"),
                "script must bound reads via dd: {s}"
            );
            assert!(s.contains("-gt 1"), "script must guard p > 1: {s}");
        }
        assert!(
            kill_script.contains("fi; rm -f"),
            "KILL script must run rm -f outside the regular-file branch: {kill_script}"
        );

        // 1. Invalid PIDs and command injections must never invoke kill; KILL must still unlink.
        let injection = format!("1; touch '{}'", pwn_marker.display());
        for bad in [
            "",
            "0",
            "1",
            "0001",
            "-1",
            "-42",
            "abc",
            "12 34",
            "12\n34",
            injection.as_str(),
        ] {
            std::fs::write(&pidfile, bad).unwrap();
            let _ = std::fs::remove_file(&kill_log);
            let wrapped_term =
                format!("kill() {{ printf '%s\\n' \"$*\" >> '{kill_log_str}'; }}; {term_script}");
            let mut cmd_t = Command::new("sh");
            cmd_t.args(["-c", &wrapped_term]);
            assert!(run_bounded_docker_helper(cmd_t, Duration::from_secs(2)).await);
            assert!(
                !kill_log.exists(),
                "TERM must not call kill for bad pid={bad:?}"
            );
            assert!(!pwn_marker.exists());
            assert!(pidfile.exists(), "TERM must not remove pidfile");

            let wrapped_kill =
                format!("kill() {{ printf '%s\\n' \"$*\" >> '{kill_log_str}'; }}; {kill_script}");
            let mut cmd_k = Command::new("sh");
            cmd_k.args(["-c", &wrapped_kill]);
            assert!(run_bounded_docker_helper(cmd_k, Duration::from_secs(2)).await);
            assert!(
                !kill_log.exists(),
                "KILL must not call kill for bad pid={bad:?}"
            );
            assert!(
                std::fs::symlink_metadata(&pidfile).is_err(),
                "KILL must remove pidfile for bad pid={bad:?}"
            );
        }

        // 2. Valid regular pidfile invokes kill with process group + PID.
        std::fs::write(&pidfile, "4242\n").unwrap();
        let _ = std::fs::remove_file(&kill_log);
        let wrapped_valid_term =
            format!("kill() {{ printf '%s\\n' \"$*\" >> '{kill_log_str}'; }}; {term_script}");
        let mut cmd_vt = Command::new("sh");
        cmd_vt.args(["-c", &wrapped_valid_term]);
        assert!(run_bounded_docker_helper(cmd_vt, Duration::from_secs(2)).await);
        assert_eq!(
            std::fs::read_to_string(&kill_log).unwrap().trim(),
            "-TERM -4242 4242"
        );
        assert!(pidfile.exists());

        let _ = std::fs::remove_file(&kill_log);
        let wrapped_valid_kill =
            format!("kill() {{ printf '%s\\n' \"$*\" >> '{kill_log_str}'; }}; {kill_script}");
        let mut cmd_vk = Command::new("sh");
        cmd_vk.args(["-c", &wrapped_valid_kill]);
        assert!(run_bounded_docker_helper(cmd_vk, Duration::from_secs(2)).await);
        assert_eq!(
            std::fs::read_to_string(&kill_log).unwrap().trim(),
            "-KILL -4242 4242"
        );
        assert!(std::fs::symlink_metadata(&pidfile).is_err());

        // 3. Unopened FIFO: symlink -> FIFO and direct FIFO must return immediately without blocking.
        let fifo_path = dir.path().join("trap.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        symlink(&fifo_path, &pidfile).unwrap();
        let t0 = Instant::now();
        let mut cmd_sym_term = Command::new("sh");
        cmd_sym_term.args(["-c", &term_script]);
        assert!(run_bounded_docker_helper(cmd_sym_term, Duration::from_secs(2)).await);
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "TERM must reject symlink->FIFO immediately"
        );
        assert!(std::fs::symlink_metadata(&pidfile).is_ok());

        let t1 = Instant::now();
        let mut cmd_sym_kill = Command::new("sh");
        cmd_sym_kill.args(["-c", &kill_script]);
        assert!(run_bounded_docker_helper(cmd_sym_kill, Duration::from_secs(2)).await);
        assert!(
            t1.elapsed() < Duration::from_secs(1),
            "KILL must reject symlink->FIFO immediately"
        );
        assert!(
            std::fs::symlink_metadata(&pidfile).is_err(),
            "KILL must unlink symlink->FIFO"
        );
        assert!(
            std::fs::symlink_metadata(&fifo_path).is_ok(),
            "KILL must not remove symlink target FIFO"
        );

        let c_pid_fifo = CString::new(pidfile.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_pid_fifo.as_ptr(), 0o600) }, 0);
        let t2 = Instant::now();
        let mut cmd_dir_term = Command::new("sh");
        cmd_dir_term.args(["-c", &term_script]);
        assert!(run_bounded_docker_helper(cmd_dir_term, Duration::from_secs(2)).await);
        assert!(
            t2.elapsed() < Duration::from_secs(1),
            "TERM must reject direct FIFO immediately"
        );
        assert!(std::fs::symlink_metadata(&pidfile).is_ok());

        let t3 = Instant::now();
        let mut cmd_dir_kill = Command::new("sh");
        cmd_dir_kill.args(["-c", &kill_script]);
        assert!(run_bounded_docker_helper(cmd_dir_kill, Duration::from_secs(2)).await);
        assert!(
            t3.elapsed() < Duration::from_secs(1),
            "KILL must reject direct FIFO immediately"
        );
        assert!(
            std::fs::symlink_metadata(&pidfile).is_err(),
            "KILL must unlink direct FIFO"
        );

        // 4. Symlink -> regular file with valid PID must NOT signal target and KILL unlinks only symlink.
        let victim = dir.path().join("victim.pid");
        std::fs::write(&victim, "4242\n").unwrap();
        symlink(&victim, &pidfile).unwrap();
        let _ = std::fs::remove_file(&kill_log);
        let wrapped_sym_reg =
            format!("kill() {{ printf '%s\\n' \"$*\" >> '{kill_log_str}'; }}; {kill_script}");
        let mut cmd_sr = Command::new("sh");
        cmd_sr.args(["-c", &wrapped_sym_reg]);
        assert!(run_bounded_docker_helper(cmd_sr, Duration::from_secs(2)).await);
        assert!(
            !kill_log.exists(),
            "symlink to regular file must never be read or signalled"
        );
        assert!(std::fs::symlink_metadata(&pidfile).is_err());
        assert!(victim.exists(), "symlink target file must remain intact");

        // 5. Symlink -> /dev/zero must return immediately without reading and be unlinked on KILL.
        symlink("/dev/zero", &pidfile).unwrap();
        let t4 = Instant::now();
        let mut cmd_zero = Command::new("sh");
        cmd_zero.args(["-c", &kill_script]);
        assert!(run_bounded_docker_helper(cmd_zero, Duration::from_secs(2)).await);
        assert!(t4.elapsed() < Duration::from_secs(1));
        assert!(std::fs::symlink_metadata(&pidfile).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn docker_signal_helper_timeout_kills_and_reaps_child() {
        use std::time::Instant;

        let dir = tempfile::tempdir().unwrap();
        let pid_marker = dir.path().join("child.pid");
        let cmd_script = format!("echo $$ > '{}'; exec sleep 60", pid_marker.display());
        let mut cmd = Command::new("sh");
        cmd.args(["-c", &cmd_script]);

        let t0 = Instant::now();
        let ok = run_bounded_docker_helper(cmd, Duration::from_millis(300)).await;
        assert!(!ok, "hanging helper must time out and return false");
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "helper must terminate promptly on timeout, took {:?}",
            t0.elapsed()
        );

        let pid: i32 = std::fs::read_to_string(&pid_marker)
            .expect("child should have written its PID before timeout")
            .trim()
            .parse()
            .expect("valid child PID");
        assert!(pid > 1);
        let rc = unsafe { libc::kill(pid, 0) };
        let err = std::io::Error::last_os_error();
        assert_eq!(
            rc, -1,
            "timed-out child pid {pid} must not remain alive or zombie"
        );
        assert_eq!(
            err.raw_os_error(),
            Some(libc::ESRCH),
            "timed-out child pid {pid} must be reaped (ESRCH), got {err:?}"
        );
    }
}
