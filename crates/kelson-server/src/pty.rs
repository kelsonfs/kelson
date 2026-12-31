//! Interactive PTY session runtime supporting both host (`LocalSandboxBackend`) and
//! container (`DockerSandboxBackend` via `docker exec -i -t`) backends, signal frames,
//! 64 KiB scrollback ring buffering, and `?session_id=<id>&persist=1` detach-and-reconnect.

use crate::lease::InUseGuard;
use crate::state::AppState;
use axum::extract::ws::{Message, WebSocket};
use kelson_compute::{ComputeBackend, is_server_secret_env_key};
use kelson_core::{Actor, AttachmentId, BranchName, KelsonError, Result, WorkspaceId};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU16, Ordering},
};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

const PTY_CHANNEL_CAPACITY: usize = 256;
pub const PTY_SCROLLBACK_BYTES: usize = 64 * 1024;
pub const PTY_DETACH_GRACE_TTL: Duration = Duration::from_secs(60);
pub const MAX_PERSISTENT_PTY_SESSIONS: usize = 64;
pub const MAX_TOTAL_PTY_SESSIONS: usize = 128;
pub const MAX_PTY_SESSIONS_PER_PRINCIPAL: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtySignal {
    SigInt,
    SigTerm,
    SigKill,
    SigHup,
    SigQuit,
    SigTstp,
}

pub fn parse_pty_signal(name: &str) -> Option<PtySignal> {
    match name.trim().to_ascii_uppercase().as_str() {
        "SIGINT" | "INT" => Some(PtySignal::SigInt),
        "SIGTERM" | "TERM" => Some(PtySignal::SigTerm),
        "SIGKILL" | "KILL" => Some(PtySignal::SigKill),
        "SIGHUP" | "HUP" => Some(PtySignal::SigHup),
        "SIGQUIT" | "QUIT" => Some(PtySignal::SigQuit),
        "SIGTSTP" | "TSTP" => Some(PtySignal::SigTstp),
        _ => None,
    }
}

#[cfg(unix)]
fn pty_signal_to_libc(sig: PtySignal) -> libc::c_int {
    match sig {
        PtySignal::SigInt => libc::SIGINT,
        PtySignal::SigTerm => libc::SIGTERM,
        PtySignal::SigKill => libc::SIGKILL,
        PtySignal::SigHup => libc::SIGHUP,
        PtySignal::SigQuit => libc::SIGQUIT,
        PtySignal::SigTstp => libc::SIGTSTP,
    }
}

#[cfg(unix)]
fn pty_signal_name(sig: PtySignal) -> &'static str {
    match sig {
        PtySignal::SigInt => "INT",
        PtySignal::SigTerm => "TERM",
        PtySignal::SigKill => "KILL",
        PtySignal::SigHup => "HUP",
        PtySignal::SigQuit => "QUIT",
        PtySignal::SigTstp => "TSTP",
    }
}

#[cfg(unix)]
const DOCKER_PTY_SIGNAL_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(unix)]
const DOCKER_PTY_SIGNAL_MAX_CONCURRENT: usize = 4;

#[cfg(unix)]
fn docker_pty_signal_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    static SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    SEM.get_or_init(|| {
        Arc::new(tokio::sync::Semaphore::new(
            DOCKER_PTY_SIGNAL_MAX_CONCURRENT,
        ))
    })
}

#[cfg(unix)]
#[derive(Clone)]
struct DockerPtySignalTarget {
    container: String,
    pid_file: String,
    /// Per-session single-flight semaphore for non-cleanup signals (`TERM`/`HUP`) so one
    /// flooding session can consume at most 1 global permit at a time.
    non_kill_sem: Arc<tokio::sync::Semaphore>,
    /// Per-session single-flight semaphore for fatal `KILL` + pidfile cleanup so teardown
    /// is never blocked by an in-flight `TERM`/`HUP` on the same session.
    kill_sem: Arc<tokio::sync::Semaphore>,
    /// Tokio runtime handle captured at session spawn so signals dispatched from the PTY
    /// writer OS thread or off-runtime drops run on the bounded async path whenever possible.
    rt_handle: Option<tokio::runtime::Handle>,
}

#[cfg(unix)]
fn docker_pty_signal_script(pid_file: &str, sig_name: &str, cleanup_pid_file: bool) -> String {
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
        "if [ ! -L '{pid_file}' ] && [ -f '{pid_file}' ]; then p=$(dd if='{pid_file}' bs=32 count=1 2>/dev/null); case \"$p\" in ''|*[!0-9]*) ;; *) if [ \"$p\" -gt 1 ] 2>/dev/null; then kill -{sig_name} -\"$p\" \"$p\" 2>/dev/null || true; fi ;; esac; fi{cleanup_part}"
    )
}

#[cfg(unix)]
async fn run_bounded_tokio_command(mut cmd: tokio::process::Command, timeout: Duration) -> bool {
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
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

#[cfg(unix)]
fn run_bounded_std_command(mut cmd: std::process::Command, timeout: Duration) -> bool {
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let Ok(mut child) = cmd.spawn() else {
        return false;
    };
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(remaining.min(Duration::from_millis(20)));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

#[cfg(unix)]
fn dispatch_bounded_command(
    program: String,
    args: Vec<String>,
    timeout: Duration,
    global_sem: &Arc<tokio::sync::Semaphore>,
    session_sem: Option<&Arc<tokio::sync::Semaphore>>,
    rt_handle: Option<&tokio::runtime::Handle>,
) -> bool {
    let session_permit = match session_sem {
        Some(sem) => match Arc::clone(sem).try_acquire_owned() {
            Ok(p) => Some(p),
            Err(_) => return false,
        },
        None => None,
    };
    let Ok(global_permit) = Arc::clone(global_sem).try_acquire_owned() else {
        return false;
    };

    if let Some(handle) = rt_handle
        .cloned()
        .or_else(|| tokio::runtime::Handle::try_current().ok())
    {
        handle.spawn(async move {
            let _session_permit = session_permit;
            let _global_permit = global_permit;
            let mut cmd = tokio::process::Command::new(&program);
            cmd.args(&args);
            let _ = run_bounded_tokio_command(cmd, timeout).await;
        });
        return true;
    }

    // Non-Tokio fallback: still bounded by both concurrency semaphores and a hard timeout.
    std::thread::Builder::new()
        .name("kelson-docker-pty-sig".to_string())
        .spawn(move || {
            let _session_permit = session_permit;
            let _global_permit = global_permit;
            let mut cmd = std::process::Command::new(&program);
            cmd.args(&args);
            let _ = run_bounded_std_command(cmd, timeout);
        })
        .is_ok()
}

#[cfg(unix)]
fn signal_docker_pty_pid(
    target: &DockerPtySignalTarget,
    sig_name: &str,
    cleanup_pid_file: bool,
) -> bool {
    let script = docker_pty_signal_script(&target.pid_file, sig_name, cleanup_pid_file);
    let session_sem = if cleanup_pid_file {
        &target.kill_sem
    } else {
        &target.non_kill_sem
    };
    dispatch_bounded_command(
        "docker".to_string(),
        vec![
            "exec".to_string(),
            target.container.clone(),
            "sh".to_string(),
            "-c".to_string(),
            script,
        ],
        DOCKER_PTY_SIGNAL_TIMEOUT,
        docker_pty_signal_semaphore(),
        Some(session_sem),
        target.rt_handle.as_ref(),
    )
}

pub enum PtyControl {
    Input(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Signal(PtySignal),
    Terminate,
}

pub struct PtySession {
    pub out_rx: mpsc::Receiver<Vec<u8>>,
    pub in_tx: mpsc::Sender<PtyControl>,
    pub exit_rx: oneshot::Receiver<i32>,
    exited: Arc<AtomicBool>,
    kill_once: Arc<AtomicBool>,
    child_pid: u32,
    #[cfg(unix)]
    docker_pid_target: Option<DockerPtySignalTarget>,
    #[cfg(unix)]
    rt_handle: Option<tokio::runtime::Handle>,
}

impl PtySession {
    pub fn terminate(&self) {
        let _ = self.in_tx.try_send(PtyControl::Terminate);
        #[cfg(unix)]
        {
            if self.exited.load(Ordering::Acquire) {
                return;
            }
            if self.kill_once.swap(true, Ordering::AcqRel) {
                return;
            }
            if let Some(ref target) = self.docker_pid_target {
                let _ = signal_docker_pty_pid(target, "HUP", false);
            }
            let pgid_opt = i32::try_from(self.child_pid).ok().filter(|&p| p > 1);
            if let Some(pgid) = pgid_opt
                && !self.exited.load(Ordering::Acquire)
            {
                unsafe {
                    libc::kill(-pgid, libc::SIGHUP);
                }
            }
            if self.docker_pid_target.is_some() || pgid_opt.is_some() {
                let docker_target = self.docker_pid_target.clone();
                let exited = Arc::clone(&self.exited);
                let rt_handle = self
                    .rt_handle
                    .clone()
                    .or_else(|| tokio::runtime::Handle::try_current().ok());
                if let Some(handle) = rt_handle {
                    handle.spawn(async move {
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        if !exited.load(Ordering::Acquire) {
                            if let Some(ref target) = docker_target {
                                let _ = signal_docker_pty_pid(target, "KILL", true);
                            }
                            if let Some(pgid) = pgid_opt {
                                unsafe {
                                    libc::kill(-pgid, libc::SIGKILL);
                                }
                            }
                        }
                    });
                } else {
                    let _ = std::thread::Builder::new()
                        .name("kelson-pty-term".to_string())
                        .spawn(move || {
                            std::thread::sleep(Duration::from_millis(150));
                            if !exited.load(Ordering::Acquire) {
                                if let Some(ref target) = docker_target {
                                    let _ = signal_docker_pty_pid(target, "KILL", true);
                                }
                                if let Some(pgid) = pgid_opt {
                                    unsafe {
                                        libc::kill(-pgid, libc::SIGKILL);
                                    }
                                }
                            }
                        });
                }
            }
        }
        #[cfg(not(unix))]
        let _ = (&self.exited, &self.kill_once, self.child_pid);
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        self.terminate();
    }
}

fn clamp_cols(cols: u16) -> u16 {
    cols.clamp(10, 500)
}

fn clamp_rows(rows: u16) -> u16 {
    rows.clamp(4, 200)
}

#[cfg(unix)]
fn is_allowed_unix_shell(candidate: &str) -> bool {
    const DEFAULTS: &[&str] = &[
        "/bin/sh",
        "/bin/bash",
        "/bin/zsh",
        "/bin/dash",
        "/bin/ash",
        "/usr/bin/sh",
        "/usr/bin/bash",
        "/usr/bin/zsh",
        "/usr/local/bin/bash",
        "/usr/local/bin/zsh",
        "/opt/homebrew/bin/bash",
        "/opt/homebrew/bin/zsh",
    ];
    if DEFAULTS.contains(&candidate) {
        return true;
    }
    if let Ok(etc_shells) = std::fs::read_to_string("/etc/shells") {
        for line in etc_shells.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') && trimmed == candidate {
                return true;
            }
        }
    }
    false
}

/// Validates and resolves a PTY shell against a strict system allowlist.
pub fn validate_shell(shell: Option<&str>) -> Result<String> {
    #[cfg(unix)]
    {
        if let Some(raw) = shell
            && !raw.trim().is_empty()
        {
            let s = raw.trim();
            if s.contains('\0')
                || s.contains('\'')
                || !s.starts_with('/')
                || !is_allowed_unix_shell(s)
            {
                return Err(KelsonError::InvalidArgument(format!(
                    "shell '{s}' is not in the allowed shell list"
                )));
            }
            return Ok(s.to_string());
        }
        if let Ok(env_shell) = std::env::var("SHELL") {
            let s = env_shell.trim();
            if !s.is_empty() && !s.contains('\'') && is_allowed_unix_shell(s) {
                return Ok(s.to_string());
            }
        }
        Ok("/bin/sh".to_string())
    }
    #[cfg(not(unix))]
    {
        const ALLOWED: &[&str] = &["cmd.exe", "powershell.exe", "pwsh.exe"];
        if let Some(raw) = shell
            && !raw.trim().is_empty()
        {
            let s = raw.trim();
            if s.contains('\0') {
                return Err(KelsonError::InvalidArgument(
                    "shell path must not contain NUL".to_string(),
                ));
            }
            let base = Path::new(s)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(s)
                .to_ascii_lowercase();
            if !ALLOWED.contains(&base.as_str()) {
                return Err(KelsonError::InvalidArgument(format!(
                    "shell '{s}' is not in the allowed shell list"
                )));
            }
            return Ok(s.to_string());
        }
        Ok("cmd.exe".to_string())
    }
}

/// Resolves the shell for a container PTY: honors explicit validated shell or defaults to `/bin/sh`.
pub fn validate_container_shell(shell: Option<&str>) -> Result<String> {
    match shell.map(str::trim).filter(|s| !s.is_empty()) {
        Some(explicit) => validate_shell(Some(explicit)),
        None => Ok("/bin/sh".to_string()),
    }
}

#[cfg(unix)]
fn spawn_unix_pty_cmd(
    mut cmd: std::process::Command,
    cols: u16,
    rows: u16,
    docker_pid_target: Option<(String, String)>,
) -> Result<PtySession> {
    use std::ffi::c_int;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::Stdio;

    let cols = clamp_cols(cols);
    let rows = clamp_rows(rows);

    let mut master_fd: c_int = -1;
    let mut slave_fd: c_int = -1;
    let mut ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };

    // macOS libc::openpty requires *mut winsize while Linux takes *const winsize.
    #[allow(clippy::unnecessary_mut_passed)]
    let rc = unsafe {
        libc::openpty(
            &mut master_fd,
            &mut slave_fd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut ws,
        )
    };
    if rc != 0 {
        return Err(KelsonError::Io(std::io::Error::last_os_error()));
    }

    unsafe {
        let _ = libc::fcntl(master_fd, libc::F_SETFD, libc::FD_CLOEXEC);
        let _ = libc::fcntl(slave_fd, libc::F_SETFD, libc::FD_CLOEXEC);
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let slave_for_child = slave_fd;
    let master_for_child = master_fd;
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            #[allow(clippy::useless_conversion)]
            if libc::ioctl(slave_for_child, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::dup2(slave_for_child, 0) < 0
                || libc::dup2(slave_for_child, 1) < 0
                || libc::dup2(slave_for_child, 2) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if slave_for_child > 2 {
                libc::close(slave_for_child);
            }
            if master_for_child > 2 {
                libc::close(master_for_child);
            }
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            unsafe {
                libc::close(slave_fd);
                libc::close(master_fd);
            }
            return Err(KelsonError::Io(e));
        }
    };
    unsafe {
        libc::close(slave_fd);
    }

    let dup_fd = unsafe { libc::dup(master_fd) };
    if dup_fd < 0 {
        let err = std::io::Error::last_os_error();
        let pid = child.id();
        if let Ok(pgid) = i32::try_from(pid)
            && pgid > 1
        {
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
        unsafe {
            libc::close(master_fd);
        }
        let _ = child.wait();
        return Err(KelsonError::Io(err));
    }
    unsafe {
        let _ = libc::fcntl(dup_fd, libc::F_SETFD, libc::FD_CLOEXEC);
    }

    let child_pid = child.id();
    let exited = Arc::new(AtomicBool::new(false));
    let kill_once = Arc::new(AtomicBool::new(false));
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(PTY_CHANNEL_CAPACITY);
    let (in_tx, mut in_rx) = mpsc::channel::<PtyControl>(PTY_CHANNEL_CAPACITY);
    let (exit_tx, exit_rx) = oneshot::channel::<i32>();

    std::thread::spawn(move || {
        let mut reader = unsafe { File::from_raw_fd(master_fd) };
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let rt_handle = tokio::runtime::Handle::try_current().ok();
    let docker_pid_target = docker_pid_target.map(|(container, pid_file)| DockerPtySignalTarget {
        container,
        pid_file,
        non_kill_sem: Arc::new(tokio::sync::Semaphore::new(1)),
        kill_sem: Arc::new(tokio::sync::Semaphore::new(1)),
        rt_handle: rt_handle.clone(),
    });

    let exited_for_writer = Arc::clone(&exited);
    let kill_once_for_writer = Arc::clone(&kill_once);
    let docker_target_for_writer = docker_pid_target.clone();
    std::thread::spawn(move || {
        let mut writer = unsafe { File::from_raw_fd(dup_fd) };
        while let Some(ctrl) = in_rx.blocking_recv() {
            match ctrl {
                PtyControl::Input(bytes) => {
                    if writer.write_all(&bytes).is_err() {
                        break;
                    }
                    let _ = writer.flush();
                }
                PtyControl::Resize { cols, rows } => {
                    let ws = libc::winsize {
                        ws_row: clamp_rows(rows),
                        ws_col: clamp_cols(cols),
                        ws_xpixel: 0,
                        ws_ypixel: 0,
                    };
                    #[allow(clippy::useless_conversion)]
                    unsafe {
                        let _ = libc::ioctl(writer.as_raw_fd(), libc::TIOCSWINSZ as _, &ws);
                    }
                }
                PtyControl::Signal(sig) => {
                    if exited_for_writer.load(Ordering::Acquire) {
                        continue;
                    }
                    if let Some(ref target) = docker_target_for_writer {
                        match sig {
                            PtySignal::SigInt => {
                                let _ = writer.write_all(&[0x03]);
                                let _ = writer.flush();
                            }
                            PtySignal::SigQuit => {
                                let _ = writer.write_all(&[0x1c]);
                                let _ = writer.flush();
                            }
                            PtySignal::SigTstp => {
                                let _ = writer.write_all(&[0x1a]);
                                let _ = writer.flush();
                            }
                            PtySignal::SigTerm | PtySignal::SigKill | PtySignal::SigHup => {
                                let _ = signal_docker_pty_pid(
                                    target,
                                    pty_signal_name(sig),
                                    sig == PtySignal::SigKill,
                                );
                                if sig == PtySignal::SigKill
                                    && let Ok(pgid) = i32::try_from(child_pid)
                                    && pgid > 1
                                {
                                    unsafe {
                                        libc::kill(-pgid, libc::SIGKILL);
                                    }
                                }
                            }
                        }
                    } else if let Ok(pgid) = i32::try_from(child_pid)
                        && pgid > 1
                    {
                        let target_pgid = match sig {
                            PtySignal::SigInt | PtySignal::SigQuit | PtySignal::SigTstp => {
                                let fg = unsafe { libc::tcgetpgrp(writer.as_raw_fd()) };
                                if fg > 1 { fg } else { pgid }
                            }
                            PtySignal::SigTerm | PtySignal::SigKill | PtySignal::SigHup => pgid,
                        };
                        unsafe {
                            libc::kill(-target_pgid, pty_signal_to_libc(sig));
                        }
                    }
                }
                PtyControl::Terminate => {
                    if !exited_for_writer.load(Ordering::Acquire)
                        && !kill_once_for_writer.swap(true, Ordering::AcqRel)
                    {
                        if let Some(ref target) = docker_target_for_writer {
                            let _ = signal_docker_pty_pid(target, "HUP", false);
                        }
                        if let Ok(pgid) = i32::try_from(child_pid)
                            && pgid > 1
                        {
                            unsafe {
                                libc::kill(-pgid, libc::SIGHUP);
                            }
                            std::thread::sleep(Duration::from_millis(150));
                            if !exited_for_writer.load(Ordering::Acquire) {
                                if let Some(ref target) = docker_target_for_writer {
                                    let _ = signal_docker_pty_pid(target, "KILL", true);
                                }
                                unsafe {
                                    libc::kill(-pgid, libc::SIGKILL);
                                }
                            }
                        }
                    }
                    break;
                }
            }
        }
    });

    let exited_for_waiter = Arc::clone(&exited);
    std::thread::spawn(move || {
        let code = match child.wait() {
            Ok(status) => status
                .code()
                .or_else(|| status.signal().map(|sig| 128 + sig))
                .unwrap_or(1),
            Err(_) => 1,
        };
        exited_for_waiter.store(true, Ordering::Release);
        let _ = exit_tx.send(code);
    });

    Ok(PtySession {
        out_rx,
        in_tx,
        exit_rx,
        exited,
        kill_once,
        child_pid,
        docker_pid_target,
        rt_handle,
    })
}

#[cfg(unix)]
pub fn spawn_pty(workdir: &Path, shell: Option<&str>, cols: u16, rows: u16) -> Result<PtySession> {
    let shell_bin = validate_shell(shell)?;
    let mut cmd = std::process::Command::new(&shell_bin);
    cmd.current_dir(workdir)
        .env("TERM", "xterm-256color")
        .env("COLORTERM", "truecolor");
    for (k, _) in std::env::vars_os() {
        if let Some(ks) = k.to_str()
            && is_server_secret_env_key(ks)
        {
            cmd.env_remove(&k);
        }
    }
    spawn_unix_pty_cmd(cmd, cols, rows, None)
}

#[cfg(unix)]
pub fn spawn_docker_pty(
    container: &str,
    shell: Option<&str>,
    cols: u16,
    rows: u16,
) -> Result<PtySession> {
    let shell_bin = validate_container_shell(shell)?;
    let pid_file = format!("/tmp/.kelson-pty-{}.pid", uuid::Uuid::now_v7().simple());
    let wrapper = format!("echo $$ > '{pid_file}'; exec '{shell_bin}'");
    let mut cmd = std::process::Command::new("docker");
    cmd.args([
        "exec",
        "-i",
        "-t",
        "-e",
        "TERM=xterm-256color",
        "-e",
        "COLORTERM=truecolor",
        "-w",
        "/workspace",
        container,
        "sh",
        "-c",
        &wrapper,
    ]);
    spawn_unix_pty_cmd(cmd, cols, rows, Some((container.to_string(), pid_file)))
}

#[cfg(not(unix))]
pub fn spawn_pty(
    workdir: &Path,
    shell: Option<&str>,
    _cols: u16,
    _rows: u16,
) -> Result<PtySession> {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};

    let shell_bin = validate_shell(shell)?;
    let mut cmd = Command::new(&shell_bin);
    cmd.current_dir(workdir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    for (k, _) in std::env::vars_os() {
        if let Some(ks) = k.to_str()
            && is_server_secret_env_key(ks)
        {
            cmd.env_remove(&k);
        }
    }

    let mut child = cmd.spawn()?;
    let child_pid = child.id();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let mut stdin = child.stdin.take();

    let exited = Arc::new(AtomicBool::new(false));
    let kill_once = Arc::new(AtomicBool::new(false));
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(PTY_CHANNEL_CAPACITY);
    let (in_tx, mut in_rx) = mpsc::channel::<PtyControl>(PTY_CHANNEL_CAPACITY);
    let (exit_tx, exit_rx) = oneshot::channel::<i32>();

    if let Some(mut s) = stdout {
        let tx = out_tx.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }
    if let Some(mut s) = stderr {
        let tx = out_tx;
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }

    let (kill_tx, kill_rx) = oneshot::channel::<()>();
    std::thread::spawn(move || {
        while let Some(ctrl) = in_rx.blocking_recv() {
            match ctrl {
                PtyControl::Input(bytes) => {
                    if let Some(ref mut w) = stdin {
                        if w.write_all(&bytes).is_err() {
                            break;
                        }
                        let _ = w.flush();
                    }
                }
                PtyControl::Resize { .. } => {}
                PtyControl::Signal(PtySignal::SigInt) => {
                    if let Some(ref mut w) = stdin {
                        let _ = w.write_all(&[0x03]);
                        let _ = w.flush();
                    }
                }
                PtyControl::Signal(_) | PtyControl::Terminate => {
                    let _ = kill_tx.send(());
                    break;
                }
            }
        }
    });

    let exited_for_waiter = Arc::clone(&exited);
    std::thread::spawn(move || {
        let mut kill_rx = kill_rx;
        let code = loop {
            if kill_rx.try_recv().is_ok() {
                let _ = child.kill();
                break child.wait().ok().and_then(|s| s.code()).unwrap_or(1);
            }
            match child.try_wait() {
                Ok(Some(status)) => break status.code().unwrap_or(1),
                Ok(None) => std::thread::sleep(Duration::from_millis(25)),
                Err(_) => break 1,
            }
        };
        exited_for_waiter.store(true, Ordering::Release);
        let _ = exit_tx.send(code);
    });

    Ok(PtySession {
        out_rx,
        in_tx,
        exit_rx,
        exited,
        kill_once,
        child_pid,
    })
}

#[cfg(not(unix))]
pub fn spawn_docker_pty(
    _container: &str,
    _shell: Option<&str>,
    _cols: u16,
    _rows: u16,
) -> Result<PtySession> {
    Err(KelsonError::InvalidArgument(
        "Docker interactive PTY is only supported on Unix hosts".to_string(),
    ))
}

/// Target execution backend for an interactive PTY session.
#[derive(Clone, Debug)]
pub enum PtyTarget {
    LocalWorkdir(PathBuf),
    DockerContainer(String),
}

#[derive(Clone, Debug)]
pub struct PtyExitInfo {
    pub exit_code: i32,
    pub committed_version: Option<String>,
    pub commit_error: Option<String>,
}

struct ManagedPtyInner {
    scrollback: VecDeque<u8>,
    attached_tx: Option<mpsc::Sender<Vec<u8>>>,
    attach_token: u64,
    detached_at: Option<Instant>,
}

impl ManagedPtyInner {
    fn push_scrollback(&mut self, bytes: &[u8]) {
        if bytes.len() >= PTY_SCROLLBACK_BYTES {
            self.scrollback.clear();
            let start = bytes.len() - PTY_SCROLLBACK_BYTES;
            self.scrollback.extend(&bytes[start..]);
            return;
        }
        let overflow = (self.scrollback.len() + bytes.len()).saturating_sub(PTY_SCROLLBACK_BYTES);
        if overflow > 0 {
            self.scrollback.drain(..overflow);
        }
        self.scrollback.extend(bytes);
    }

    fn snapshot_scrollback(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.scrollback.len());
        let (a, b) = self.scrollback.as_slices();
        out.extend_from_slice(a);
        out.extend_from_slice(b);
        out
    }
}

pub struct ManagedPtySession {
    pub session_id: String,
    pub workspace_id: WorkspaceId,
    pub branch: BranchName,
    pub attachment_id: AttachmentId,
    pub owner: String,
    pub subject: String,
    pub persist: bool,
    cols: AtomicU16,
    rows: AtomicU16,
    in_tx: mpsc::Sender<PtyControl>,
    cancel: CancellationToken,
    inner: Mutex<ManagedPtyInner>,
    exit_rx: watch::Receiver<Option<PtyExitInfo>>,
}

impl ManagedPtySession {
    pub fn cols(&self) -> u16 {
        self.cols.load(Ordering::Relaxed)
    }

    pub fn rows(&self) -> u16 {
        self.rows.load(Ordering::Relaxed)
    }

    fn set_dimensions(&self, cols: u16, rows: u16) {
        self.cols.store(cols, Ordering::Relaxed);
        self.rows.store(rows, Ordering::Relaxed);
    }

    fn attach_client(&self) -> (u64, Vec<u8>, mpsc::Receiver<Vec<u8>>) {
        let (tx, rx) = mpsc::channel(PTY_CHANNEL_CAPACITY);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.attach_token = guard.attach_token.saturating_add(1);
        let token = guard.attach_token;
        guard.detached_at = None;
        guard.attached_tx = Some(tx);
        let replay = guard.snapshot_scrollback();
        (token, replay, rx)
    }

    fn detach_client(&self, token: u64) {
        if let Ok(mut guard) = self.inner.lock()
            && guard.attach_token == token
        {
            guard.attached_tx = None;
            guard.detached_at = Some(Instant::now());
        }
    }

    fn is_detach_expired(&self, grace: Duration) -> bool {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.detached_at)
            .is_some_and(|t| t.elapsed() >= grace)
    }

    pub fn terminate(&self) {
        self.cancel.cancel();
        let _ = self.in_tx.try_send(PtyControl::Terminate);
    }

    pub fn request_close(&self) {
        let _ = self.in_tx.try_send(PtyControl::Terminate);
    }

    pub async fn wait_exit(&self) -> PtyExitInfo {
        let mut rx = self.exit_rx.clone();
        loop {
            if let Some(info) = rx.borrow_and_update().clone() {
                return info;
            }
            if rx.changed().await.is_err() {
                return PtyExitInfo {
                    exit_code: 1,
                    committed_version: None,
                    commit_error: None,
                };
            }
        }
    }
}

/// Composite principal- and tenant-scoped key preventing cross-workspace and cross-user
/// `session_id` hijacking on shared workspaces.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PtySessionKey {
    pub workspace_id: WorkspaceId,
    pub branch: BranchName,
    pub owner: String,
    pub subject: String,
    pub session_id: String,
}

#[derive(Default)]
pub struct PtySessionRegistry {
    sessions: Mutex<HashMap<PtySessionKey, Arc<ManagedPtySession>>>,
    reaper_cancel: Mutex<Option<CancellationToken>>,
}

impl PtySessionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_count(&self) -> usize {
        self.sessions.lock().map(|m| m.len()).unwrap_or(0)
    }

    pub fn persistent_count(&self) -> usize {
        self.sessions
            .lock()
            .map(|m| m.values().filter(|s| s.persist).count())
            .unwrap_or(0)
    }

    pub fn can_accept_persistent(&self) -> bool {
        self.persistent_count() < MAX_PERSISTENT_PTY_SESSIONS
    }

    pub fn can_accept(&self, owner: &str, persist: bool) -> std::result::Result<(), String> {
        let Ok(map) = self.sessions.lock() else {
            return Err("pty registry mutex poisoned".to_string());
        };
        if map.len() >= MAX_TOTAL_PTY_SESSIONS {
            return Err(format!(
                "maximum active PTY session limit reached ({MAX_TOTAL_PTY_SESSIONS})"
            ));
        }
        let owner_count = map.values().filter(|s| s.owner == owner).count();
        if owner_count >= MAX_PTY_SESSIONS_PER_PRINCIPAL {
            return Err(format!(
                "maximum per-principal active PTY session limit reached ({MAX_PTY_SESSIONS_PER_PRINCIPAL})"
            ));
        }
        if persist && map.values().filter(|s| s.persist).count() >= MAX_PERSISTENT_PTY_SESSIONS {
            return Err(format!(
                "maximum persistent PTY session limit reached ({MAX_PERSISTENT_PTY_SESSIONS})"
            ));
        }
        Ok(())
    }

    pub fn get_matching(
        &self,
        session_id: &str,
        ws: &WorkspaceId,
        branch: &BranchName,
        owner: &str,
        subject: &str,
    ) -> Option<Arc<ManagedPtySession>> {
        let key = PtySessionKey {
            workspace_id: ws.clone(),
            branch: branch.clone(),
            owner: owner.to_string(),
            subject: subject.to_string(),
            session_id: session_id.to_string(),
        };
        let map = self.sessions.lock().ok()?;
        let sess = map.get(&key)?;
        if sess.persist
            && sess.owner == owner
            && sess.subject == subject
            && sess.exit_rx.borrow().is_none()
        {
            Some(Arc::clone(sess))
        } else {
            None
        }
    }

    fn insert_checked(&self, sess: Arc<ManagedPtySession>) -> Result<()> {
        let key = PtySessionKey {
            workspace_id: sess.workspace_id.clone(),
            branch: sess.branch.clone(),
            owner: sess.owner.clone(),
            subject: sess.subject.clone(),
            session_id: sess.session_id.clone(),
        };
        let mut map = self
            .sessions
            .lock()
            .map_err(|_| KelsonError::Internal("pty registry mutex poisoned".to_string()))?;
        let replacing_same = map.get(&key).is_some_and(|existing| {
            existing.owner == sess.owner && existing.subject == sess.subject
        });
        if !replacing_same {
            if map.len() >= MAX_TOTAL_PTY_SESSIONS {
                return Err(KelsonError::InvalidArgument(format!(
                    "maximum active PTY session limit reached ({MAX_TOTAL_PTY_SESSIONS})"
                )));
            }
            let owner_count = map.values().filter(|s| s.owner == sess.owner).count();
            if owner_count >= MAX_PTY_SESSIONS_PER_PRINCIPAL {
                return Err(KelsonError::InvalidArgument(format!(
                    "maximum per-principal active PTY session limit reached ({MAX_PTY_SESSIONS_PER_PRINCIPAL})"
                )));
            }
            if sess.persist
                && map.values().filter(|s| s.persist).count() >= MAX_PERSISTENT_PTY_SESSIONS
            {
                return Err(KelsonError::InvalidArgument(format!(
                    "maximum persistent PTY session limit reached ({MAX_PERSISTENT_PTY_SESSIONS})"
                )));
            }
        }
        if let Some(prev) = map.insert(key, sess) {
            prev.terminate();
        }
        Ok(())
    }

    fn remove_if_same(&self, sess: &Arc<ManagedPtySession>) {
        let key = PtySessionKey {
            workspace_id: sess.workspace_id.clone(),
            branch: sess.branch.clone(),
            owner: sess.owner.clone(),
            subject: sess.subject.clone(),
            session_id: sess.session_id.clone(),
        };
        if let Ok(mut map) = self.sessions.lock()
            && map
                .get(&key)
                .is_some_and(|existing| Arc::ptr_eq(existing, sess))
        {
            map.remove(&key);
        }
    }

    pub fn cancel_for_target(&self, ws: &WorkspaceId, branch: Option<&BranchName>) {
        let matched: Vec<Arc<ManagedPtySession>> = self
            .sessions
            .lock()
            .map(|m| {
                m.values()
                    .filter(|s| s.workspace_id == *ws && branch.is_none_or(|b| s.branch == *b))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        for s in matched {
            s.terminate();
        }
    }

    pub async fn reap_expired(&self, grace: Duration) {
        let expired: Vec<Arc<ManagedPtySession>> = self
            .sessions
            .lock()
            .map(|m| {
                m.values()
                    .filter(|s| s.is_detach_expired(grace))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        for s in expired {
            tracing::info!(
                session_id = %s.session_id,
                workspace_id = %s.workspace_id,
                "reaping expired detached PTY session"
            );
            s.request_close();
        }
    }

    pub fn stop_reaper(&self) {
        if let Ok(mut guard) = self.reaper_cancel.lock()
            && let Some(ct) = guard.take()
        {
            ct.cancel();
        }
    }

    pub async fn shutdown_all(&self) {
        self.stop_reaper();
        let all: Vec<Arc<ManagedPtySession>> = self
            .sessions
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        for s in &all {
            s.terminate();
        }
        futures_util::future::join_all(all.into_iter().map(|s| async move {
            let _ = tokio::time::timeout(Duration::from_secs(3), s.wait_exit()).await;
        }))
        .await;
    }

    pub fn start_reaper(self: &Arc<Self>) {
        let cancel = CancellationToken::new();
        if let Ok(mut guard) = self.reaper_cancel.lock()
            && let Some(prev) = guard.replace(cancel.clone())
        {
            prev.cancel();
        }
        let reg = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = interval.tick() => {
                        reg.reap_expired(PTY_DETACH_GRACE_TTL).await;
                    }
                }
            }
        });
    }
}

pub struct PtyWsParams {
    pub compute: Arc<dyn ComputeBackend>,
    pub workspace_id: WorkspaceId,
    pub branch: BranchName,
    pub attachment_id: Option<AttachmentId>,
    pub in_use: Option<InUseGuard>,
    pub target: PtyTarget,
    pub shell: Option<String>,
    pub cols: u16,
    pub rows: u16,
    pub commit: bool,
    pub session_id: Option<String>,
    pub persist: bool,
    pub subject: String,
    pub owner: String,
}

impl PtyWsParams {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        compute: Arc<dyn ComputeBackend>,
        workspace_id: WorkspaceId,
        branch: BranchName,
        attachment_id: AttachmentId,
        in_use: InUseGuard,
        target: PtyTarget,
        shell: Option<String>,
        cols: u16,
        rows: u16,
        commit: bool,
        session_id: Option<String>,
        persist: bool,
    ) -> Self {
        Self {
            compute,
            workspace_id,
            branch,
            attachment_id: Some(attachment_id),
            in_use: Some(in_use),
            target,
            shell,
            cols,
            rows,
            commit,
            session_id,
            persist,
            subject: "anonymous".to_string(),
            owner: "anonymous".to_string(),
        }
    }

    pub fn with_principal(mut self, subject: String, owner: String) -> Self {
        self.subject = subject;
        self.owner = owner;
        self
    }

    pub async fn release_now(&mut self) {
        if let Some(att_id) = self.attachment_id.take() {
            let _ = self.compute.release(&att_id).await;
        }
        drop(self.in_use.take());
    }
}

impl Drop for PtyWsParams {
    fn drop(&mut self) {
        if let Some(att_id) = self.attachment_id.take() {
            let compute = Arc::clone(&self.compute);
            let in_use = self.in_use.take();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = compute.release(&att_id).await;
                    drop(in_use);
                });
            }
        }
    }
}

fn spawn_managed_session(
    state: AppState,
    mut params: PtyWsParams,
) -> Result<Arc<ManagedPtySession>> {
    let cols = clamp_cols(params.cols);
    let rows = clamp_rows(params.rows);
    let attachment_id = params
        .attachment_id
        .take()
        .ok_or_else(|| KelsonError::Internal("missing attachment_id".to_string()))?;
    let in_use = params.in_use.take();
    let ws_id = params.workspace_id.clone();
    let branch = params.branch.clone();
    let commit = params.commit;
    let persist = params.persist;
    let subject = params.subject.clone();
    let owner = params.owner.clone();
    let session_id = params
        .session_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("pty_{}", uuid::Uuid::now_v7().simple()));

    let release_early =
        |compute: Arc<dyn ComputeBackend>, att: AttachmentId, guard: Option<InUseGuard>| {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = compute.release(&att).await;
                    drop(guard);
                });
            }
        };

    if let Err(msg) = state.pty_sessions.can_accept(&owner, persist) {
        release_early(Arc::clone(&params.compute), attachment_id, in_use);
        return Err(KelsonError::InvalidArgument(msg));
    }

    let pty_res = match &params.target {
        PtyTarget::LocalWorkdir(dir) => spawn_pty(dir, params.shell.as_deref(), cols, rows),
        PtyTarget::DockerContainer(container) => {
            spawn_docker_pty(container, params.shell.as_deref(), cols, rows)
        }
    };
    let mut pty = match pty_res {
        Ok(s) => s,
        Err(e) => {
            release_early(Arc::clone(&params.compute), attachment_id, in_use);
            return Err(e);
        }
    };

    let cancel = CancellationToken::new();
    let (exit_tx, exit_rx) = watch::channel(None);
    let managed = Arc::new(ManagedPtySession {
        session_id: session_id.clone(),
        workspace_id: ws_id.clone(),
        branch: branch.clone(),
        attachment_id: attachment_id.clone(),
        owner,
        subject: subject.clone(),
        persist,
        cols: AtomicU16::new(cols),
        rows: AtomicU16::new(rows),
        in_tx: pty.in_tx.clone(),
        cancel: cancel.clone(),
        inner: Mutex::new(ManagedPtyInner {
            scrollback: VecDeque::new(),
            attached_tx: None,
            attach_token: 0,
            detached_at: None,
        }),
        exit_rx,
    });
    if let Err(e) = state.pty_sessions.insert_checked(Arc::clone(&managed)) {
        pty.terminate();
        drop(pty);
        release_early(Arc::clone(&params.compute), attachment_id, in_use);
        return Err(e);
    }

    let managed_bg = Arc::clone(&managed);
    let state_bg = state.clone();
    tokio::spawn(async move {
        let mut exit_code_opt: Option<i32> = None;
        let mut grace_tick = tokio::time::interval(Duration::from_secs(1));
        grace_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    pty.terminate();
                    break;
                }
                _ = grace_tick.tick(), if persist => {
                    if managed_bg.is_detach_expired(PTY_DETACH_GRACE_TTL) {
                        pty.terminate();
                        break;
                    }
                }
                exit_res = &mut pty.exit_rx, if exit_code_opt.is_none() => {
                    exit_code_opt = Some(exit_res.unwrap_or(1));
                    let drain_deadline = tokio::time::Instant::now() + Duration::from_millis(200);
                    while let Ok(Some(bytes)) = tokio::time::timeout_at(drain_deadline, pty.out_rx.recv()).await {
                        let tx_opt = {
                            let mut g = managed_bg.inner.lock().unwrap_or_else(|e| e.into_inner());
                            g.push_scrollback(&bytes);
                            g.attached_tx.clone()
                        };
                        if let Some(tx) = tx_opt {
                            let _ = tx.send(bytes).await;
                        }
                    }
                    break;
                }
                maybe_out = pty.out_rx.recv() => {
                    match maybe_out {
                        Some(bytes) => {
                            let tx_opt = {
                                let mut g = managed_bg.inner.lock().unwrap_or_else(|e| e.into_inner());
                                g.push_scrollback(&bytes);
                                g.attached_tx.clone()
                            };
                            if let Some(tx) = tx_opt {
                                let _ = tx.try_send(bytes);
                            }
                        }
                        None => break,
                    }
                }
            }
        }

        let exit_code = match exit_code_opt {
            Some(code) => code,
            None => match tokio::time::timeout(Duration::from_secs(2), &mut pty.exit_rx).await {
                Ok(Ok(code)) => code,
                _ => {
                    pty.terminate();
                    tokio::time::timeout(Duration::from_secs(1), &mut pty.exit_rx)
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .unwrap_or(1)
                }
            },
        };

        let mut committed_version: Option<String> = None;
        let mut commit_error: Option<String> = None;
        if commit && !cancel.is_cancelled() {
            match state_bg
                .commit_staged_if_dirty_checked(
                    &subject,
                    &ws_id,
                    &branch,
                    &attachment_id,
                    "pty session commit",
                )
                .await
            {
                Ok(Some(cr)) => {
                    let st_notify = state_bg.clone();
                    let ws_notify = ws_id.clone();
                    let br_notify = branch.clone();
                    let head_notify = cr.commit.id.clone();
                    let sub_notify = subject.clone();
                    let generation = tokio::task::spawn_blocking(move || {
                        st_notify.notify_workspace_mutated(&sub_notify, &ws_notify, &head_notify);
                        st_notify
                            .ws_store
                            .get_branch(&ws_notify, &br_notify)
                            .map(|(b, _)| b.generation)
                            .unwrap_or(0)
                    })
                    .await
                    .unwrap_or(0);
                    state_bg.notify_branch_changed(
                        &ws_id,
                        &branch,
                        &cr.commit.id,
                        generation,
                        true,
                    );
                    state_bg
                        .metrics
                        .record_handoff(cr.metrics.handoff_h1_ms, cr.metrics.handoff_h2_ms);
                    state_bg.metrics.record_workspace_commit();
                    state_bg.record_audit_best_effort(
                        "compute.pty_commit",
                        Actor::Harness,
                        None,
                        Some(&ws_id),
                        serde_json::json!({
                            "subject": subject,
                            "branch": branch.0,
                            "attachment_id": attachment_id.0,
                            "commit": cr.commit.id.0,
                        }),
                    );
                    committed_version = Some(cr.commit.id.0);
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "pty session commit failed");
                    commit_error = Some(e.to_string());
                }
            }
        }

        drop(pty);
        let _ = state_bg.compute.release(&attachment_id).await;
        drop(in_use);
        state_bg.pty_sessions.remove_if_same(&managed_bg);
        let _ = exit_tx.send(Some(PtyExitInfo {
            exit_code,
            committed_version,
            commit_error,
        }));
    });

    Ok(managed)
}

async fn drive_pty_websocket(
    mut socket: WebSocket,
    session: Arc<ManagedPtySession>,
    reattached: bool,
) {
    let (attach_token, replay, mut client_rx) = session.attach_client();
    let cols = session.cols();
    let rows = session.rows();

    let ready_json = serde_json::json!({
        "type": "ready",
        "workspace_id": session.workspace_id.0,
        "branch": session.branch.0,
        "attachment_id": session.attachment_id.0,
        "session_id": session.session_id,
        "reattached": reattached,
        "persist": session.persist,
        "cols": cols,
        "rows": rows,
    })
    .to_string();
    if socket.send(Message::Text(ready_json.into())).await.is_err() {
        if session.persist {
            session.detach_client(attach_token);
        } else {
            session.request_close();
            let _ = session.wait_exit().await;
        }
        return;
    }

    if !replay.is_empty() && socket.send(Message::Binary(replay.into())).await.is_err() {
        if session.persist {
            session.detach_client(attach_token);
        } else {
            session.request_close();
            let _ = session.wait_exit().await;
        }
        return;
    }

    let mut exit_watch = session.exit_rx.clone();
    let mut socket_disconnected = false;
    let mut explicit_close = false;
    let mut exit_info: Option<PtyExitInfo> = exit_watch.borrow().clone();

    if exit_info.is_none() {
        loop {
            tokio::select! {
                _ = exit_watch.changed() => {
                    exit_info = exit_watch.borrow_and_update().clone();
                    // Flush any already-queued output chunks before sending exit.
                    while let Ok(bytes) = client_rx.try_recv() {
                        if socket.send(Message::Binary(bytes.into())).await.is_err() {
                            socket_disconnected = true;
                            break;
                        }
                    }
                    if exit_info.is_some() {
                        break;
                    }
                }
                maybe_out = client_rx.recv() => {
                    match maybe_out {
                        Some(bytes) => {
                            if socket.send(Message::Binary(bytes.into())).await.is_err() {
                                socket_disconnected = true;
                                break;
                            }
                        }
                        None => {
                            // Superseded by another client reattaching or session exiting.
                            socket_disconnected = true;
                            break;
                        }
                    }
                }
                maybe_msg = socket.recv() => {
                    match maybe_msg {
                        Some(Ok(Message::Binary(bytes))) => {
                            if session.in_tx.send(PtyControl::Input(bytes.to_vec())).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(Message::Text(text))) => {
                            let raw = text.as_str();
                            let handled = if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw)
                                && let Some(kind) = val.get("type").and_then(|v| v.as_str())
                            {
                                match kind {
                                    "input" => {
                                        if let Some(data) = val.get("data").and_then(|v| v.as_str())
                                            && session.in_tx.send(PtyControl::Input(data.as_bytes().to_vec())).await.is_err()
                                        {
                                            break;
                                        }
                                        true
                                    }
                                    "resize" => {
                                        let c = val
                                            .get("cols")
                                            .and_then(|v| v.as_u64())
                                            .map(|v| u16::try_from(v).unwrap_or(u16::MAX))
                                            .unwrap_or(cols);
                                        let r = val
                                            .get("rows")
                                            .and_then(|v| v.as_u64())
                                            .map(|v| u16::try_from(v).unwrap_or(u16::MAX))
                                            .unwrap_or(rows);
                                        let cc = clamp_cols(c);
                                        let cr = clamp_rows(r);
                                        session.set_dimensions(cc, cr);
                                        let _ = session.in_tx.send(PtyControl::Resize {
                                            cols: cc,
                                            rows: cr,
                                        }).await;
                                        true
                                    }
                                    "signal" => {
                                        if let Some(sig_name) = val.get("sig").and_then(|v| v.as_str())
                                            && let Some(sig) = parse_pty_signal(sig_name)
                                        {
                                            let _ = session.in_tx.send(PtyControl::Signal(sig)).await;
                                        }
                                        true
                                    }
                                    "close" => {
                                        explicit_close = true;
                                        session.request_close();
                                        break;
                                    }
                                    _ => false,
                                }
                            } else {
                                false
                            };
                            if !handled
                                && session.in_tx.send(PtyControl::Input(raw.as_bytes().to_vec())).await.is_err()
                            {
                                break;
                            }
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            let _ = socket.send(Message::Pong(payload)).await;
                        }
                        Some(Ok(Message::Pong(_))) => {}
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                            socket_disconnected = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    if exit_info.is_none() {
        if session.persist && !explicit_close {
            session.detach_client(attach_token);
            return;
        }
        session.request_close();
        exit_info = Some(session.wait_exit().await);
    }

    if !socket_disconnected && let Some(info) = exit_info {
        let exit_json = serde_json::json!({
            "type": "exit",
            "exit_code": info.exit_code,
            "committed_version": info.committed_version,
            "commit_error": info.commit_error,
        })
        .to_string();
        let _ = socket.send(Message::Text(exit_json.into())).await;
        let _ = socket.send(Message::Close(None)).await;
    }
}

pub async fn handle_pty_websocket(mut socket: WebSocket, state: AppState, params: PtyWsParams) {
    let session = match spawn_managed_session(state, params) {
        Ok(s) => s,
        Err(e) => {
            let err_json = serde_json::json!({
                "type": "error",
                "error": e.to_string(),
            })
            .to_string();
            let _ = socket.send(Message::Text(err_json.into())).await;
            let _ = socket.send(Message::Close(None)).await;
            return;
        }
    };
    drive_pty_websocket(socket, session, false).await;
}

pub async fn handle_pty_websocket_reattach(socket: WebSocket, session: Arc<ManagedPtySession>) {
    drive_pty_websocket(socket, session, true).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_managed_session_with_principal(
        ws: &str,
        branch: &str,
        sid: &str,
        owner: &str,
        subject: &str,
        persist: bool,
    ) -> Arc<ManagedPtySession> {
        let (in_tx, _in_rx) = mpsc::channel(4);
        let (_exit_tx, exit_rx) = watch::channel(None);
        Arc::new(ManagedPtySession {
            session_id: sid.to_string(),
            workspace_id: WorkspaceId::new(ws),
            branch: BranchName::new(branch),
            attachment_id: AttachmentId::new(format!("att-{ws}-{owner}-{subject}-{sid}")),
            owner: owner.to_string(),
            subject: subject.to_string(),
            persist,
            cols: AtomicU16::new(80),
            rows: AtomicU16::new(24),
            in_tx,
            cancel: CancellationToken::new(),
            inner: Mutex::new(ManagedPtyInner {
                scrollback: VecDeque::new(),
                attached_tx: None,
                attach_token: 0,
                detached_at: None,
            }),
            exit_rx,
        })
    }

    fn dummy_managed_session_with_owner(
        ws: &str,
        branch: &str,
        sid: &str,
        owner: &str,
        persist: bool,
    ) -> Arc<ManagedPtySession> {
        dummy_managed_session_with_principal(ws, branch, sid, owner, owner, persist)
    }

    fn dummy_managed_session(
        ws: &str,
        branch: &str,
        sid: &str,
        persist: bool,
    ) -> Arc<ManagedPtySession> {
        dummy_managed_session_with_owner(ws, branch, sid, "owner-default", persist)
    }

    #[test]
    fn parse_pty_signal_supports_all_allowed_signals() {
        assert_eq!(parse_pty_signal("SIGINT"), Some(PtySignal::SigInt));
        assert_eq!(parse_pty_signal("sigterm"), Some(PtySignal::SigTerm));
        assert_eq!(parse_pty_signal("SIGKILL"), Some(PtySignal::SigKill));
        assert_eq!(parse_pty_signal("SIGHUP"), Some(PtySignal::SigHup));
        assert_eq!(parse_pty_signal("SIGQUIT"), Some(PtySignal::SigQuit));
        assert_eq!(parse_pty_signal("SIGTSTP"), Some(PtySignal::SigTstp));
        assert_eq!(parse_pty_signal("SIGUSR1"), None);
    }

    #[test]
    fn scrollback_ring_buffer_caps_at_64kib() {
        let mut inner = ManagedPtyInner {
            scrollback: VecDeque::new(),
            attached_tx: None,
            attach_token: 0,
            detached_at: None,
        };
        let chunk_a = vec![b'A'; 40 * 1024];
        let chunk_b = vec![b'B'; 40 * 1024];
        inner.push_scrollback(&chunk_a);
        inner.push_scrollback(&chunk_b);
        let snap = inner.snapshot_scrollback();
        assert_eq!(snap.len(), PTY_SCROLLBACK_BYTES);
        assert!(snap[..24 * 1024].iter().all(|&b| b == b'A'));
        assert!(snap[24 * 1024..].iter().all(|&b| b == b'B'));
    }

    #[test]
    fn registry_isolates_workspaces_rejects_non_persistent_reattach_and_enforces_cap() {
        let reg = PtySessionRegistry::new();
        let s1 = dummy_managed_session("ws-1", "main", "shared-sid", true);
        let s2 = dummy_managed_session("ws-2", "main", "shared-sid", true);
        let s_ephem = dummy_managed_session("ws-1", "main", "ephem-sid", false);

        reg.insert_checked(Arc::clone(&s1)).unwrap();
        reg.insert_checked(Arc::clone(&s2)).unwrap();
        reg.insert_checked(Arc::clone(&s_ephem)).unwrap();

        // Same session_id across ws-1 and ws-2 never collides or overwrites!
        let got1 = reg
            .get_matching(
                "shared-sid",
                &WorkspaceId::new("ws-1"),
                &BranchName::new("main"),
                "owner-default",
                "owner-default",
            )
            .unwrap();
        let got2 = reg
            .get_matching(
                "shared-sid",
                &WorkspaceId::new("ws-2"),
                &BranchName::new("main"),
                "owner-default",
                "owner-default",
            )
            .unwrap();
        assert_eq!(
            got1.attachment_id.0,
            "att-ws-1-owner-default-owner-default-shared-sid"
        );
        assert_eq!(
            got2.attachment_id.0,
            "att-ws-2-owner-default-owner-default-shared-sid"
        );

        // Non-persistent session cannot be hijacked via get_matching
        assert!(
            reg.get_matching(
                "ephem-sid",
                &WorkspaceId::new("ws-1"),
                &BranchName::new("main"),
                "owner-default",
                "owner-default",
            )
            .is_none()
        );

        // Enforce MAX_PERSISTENT_PTY_SESSIONS cap across multiple owners
        for i in 2..MAX_PERSISTENT_PTY_SESSIONS {
            let owner = format!("owner-{}", i / 8);
            let s =
                dummy_managed_session_with_owner("ws-cap", "main", &format!("s-{i}"), &owner, true);
            reg.insert_checked(s).unwrap();
        }
        assert!(!reg.can_accept_persistent());
        let overflow =
            dummy_managed_session_with_owner("ws-cap", "main", "s-overflow", "owner-fresh", true);
        assert!(reg.insert_checked(overflow).is_err());

        // Enforce per-principal cap (16) even on ephemeral PTYs, while another principal still succeeds.
        let reg2 = PtySessionRegistry::new();
        for i in 0..MAX_PTY_SESSIONS_PER_PRINCIPAL {
            let s = dummy_managed_session_with_owner(
                "ws-p",
                "main",
                &format!("ep-{i}"),
                "tenant-a",
                false,
            );
            reg2.insert_checked(s).unwrap();
        }
        assert!(reg2.can_accept("tenant-a", false).is_err());
        let over_owner =
            dummy_managed_session_with_owner("ws-p", "main", "ep-over", "tenant-a", false);
        assert!(reg2.insert_checked(over_owner).is_err());
        assert!(reg2.can_accept("tenant-b", false).is_ok());

        // Enforce global MAX_TOTAL_PTY_SESSIONS cap (128) across ephemeral + persistent sessions.
        for o in 1..8 {
            for i in 0..MAX_PTY_SESSIONS_PER_PRINCIPAL {
                let s = dummy_managed_session_with_owner(
                    "ws-g",
                    "main",
                    &format!("g-{o}-{i}"),
                    &format!("tenant-{o}"),
                    false,
                );
                reg2.insert_checked(s).unwrap();
            }
        }
        assert_eq!(reg2.active_count(), MAX_TOTAL_PTY_SESSIONS);
        assert!(reg2.can_accept("tenant-new", false).is_err());
        let over_global =
            dummy_managed_session_with_owner("ws-g", "main", "g-over", "tenant-new", false);
        assert!(reg2.insert_checked(over_global).is_err());
    }

    #[test]
    fn persistent_pty_prevents_cross_user_and_cross_tenant_hijacking_and_scrollback_replay() {
        let reg = PtySessionRegistry::new();
        let ws = WorkspaceId::new("shared-ws");
        let main = BranchName::main_branch();

        // Alice (writer in tenant `acme`) starts a persistent PTY with sensitive scrollback.
        let alice = dummy_managed_session_with_principal(
            "shared-ws",
            "main",
            "dev-shell",
            "acme",
            "alice",
            true,
        );
        alice
            .inner
            .lock()
            .unwrap()
            .push_scrollback(b"SECRET_TOKEN=alice-only-secret\n");
        reg.insert_checked(Arc::clone(&alice)).unwrap();

        // Bob (another writer in the SAME tenant `acme` on the SAME workspace/branch)
        // must NOT reattach to Alice's session or receive her scrollback.
        assert!(
            reg.get_matching("dev-shell", &ws, &main, "acme", "bob")
                .is_none(),
            "different subject in same tenant must not hijack persistent PTY"
        );

        // Same subject name `"alice"` in a DIFFERENT tenant (`beta`) must ALSO be rejected.
        assert!(
            reg.get_matching("dev-shell", &ws, &main, "beta", "alice")
                .is_none(),
            "same subject in different tenant must not hijack persistent PTY"
        );

        // Bob creating his own session with the identical `session_id` must NOT terminate
        // or overwrite Alice's live session.
        let bob = dummy_managed_session_with_principal(
            "shared-ws",
            "main",
            "dev-shell",
            "acme",
            "bob",
            true,
        );
        bob.inner
            .lock()
            .unwrap()
            .push_scrollback(b"bob-scrollback\n");
        reg.insert_checked(Arc::clone(&bob)).unwrap();

        assert!(
            !alice.cancel.is_cancelled(),
            "Bob's insert_checked with same session_id must not terminate Alice's session"
        );
        let got_alice = reg
            .get_matching("dev-shell", &ws, &main, "acme", "alice")
            .expect("Alice must still reattach to her own session");
        let (_, alice_replay, _) = got_alice.attach_client();
        assert_eq!(alice_replay, b"SECRET_TOKEN=alice-only-secret\n");

        let got_bob = reg
            .get_matching("dev-shell", &ws, &main, "acme", "bob")
            .expect("Bob must reattach to his own session");
        let (_, bob_replay, _) = got_bob.attach_client();
        assert_eq!(bob_replay, b"bob-scrollback\n");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pty_signal_sigint_terminates_sleeping_child() {
        let dir = tempfile::tempdir().unwrap();
        let mut pty = spawn_pty(dir.path(), Some("/bin/sh"), 80, 24).unwrap();
        pty.in_tx
            .send(PtyControl::Input(b"sleep 30; echo AFTER_INT\n".to_vec()))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        pty.in_tx
            .send(PtyControl::Signal(PtySignal::SigInt))
            .await
            .unwrap();
        pty.in_tx
            .send(PtyControl::Input(b"exit 0\n".to_vec()))
            .await
            .unwrap();
        let code = tokio::time::timeout(Duration::from_secs(3), &mut pty.exit_rx)
            .await
            .expect("shell should exit promptly after SIGINT + exit")
            .unwrap();
        assert_eq!(code, 0);
    }

    #[cfg(unix)]
    #[test]
    fn docker_pty_signal_script_rejects_pid1_and_invalid_pidfiles() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pty.pid");
        let kill_log = dir.path().join("kill.log");
        let pwn_marker = dir.path().join("pwned");
        let pidfile_str = pidfile.to_string_lossy().into_owned();
        let kill_log_str = kill_log.to_string_lossy().into_owned();

        let script_keep = docker_pty_signal_script(&pidfile_str, "TERM", false);
        let script_cleanup = docker_pty_signal_script(&pidfile_str, "KILL", true);
        assert!(
            script_keep.contains("-gt 1"),
            "script must guard p > 1: {script_keep}"
        );
        assert!(
            script_cleanup.contains("rm -f"),
            "cleanup script must remove pidfile: {script_cleanup}"
        );

        let injection = format!("1; touch '{}'", pwn_marker.display());
        let invalid_cases = [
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
        ];
        for bad in invalid_cases {
            std::fs::write(&pidfile, bad).unwrap();
            let _ = std::fs::remove_file(&kill_log);
            let wrapped =
                format!("kill() {{ printf '%s\\n' \"$*\" >> '{kill_log_str}'; }}; {script_keep}");
            let status = std::process::Command::new("sh")
                .args(["-c", &wrapped])
                .status()
                .unwrap();
            assert!(status.success(), "script failed for bad pid={bad:?}");
            assert!(
                !kill_log.exists(),
                "kill must NOT be invoked for bad pid={bad:?}"
            );
            assert!(
                !pwn_marker.exists(),
                "command injection must not execute for bad pid={bad:?}"
            );
            assert!(pidfile.exists(), "non-cleanup script should keep pidfile");

            // Cleanup variant must also avoid kill and remove the pidfile cleanly.
            let wrapped_cleanup = format!(
                "kill() {{ printf '%s\\n' \"$*\" >> '{kill_log_str}'; }}; {script_cleanup}"
            );
            let status_cleanup = std::process::Command::new("sh")
                .args(["-c", &wrapped_cleanup])
                .status()
                .unwrap();
            assert!(
                status_cleanup.success(),
                "cleanup script failed for bad pid={bad:?}"
            );
            assert!(
                !kill_log.exists(),
                "cleanup script must NOT call kill for bad pid={bad:?}"
            );
            assert!(
                !pidfile.exists(),
                "cleanup script must remove pidfile for bad pid={bad:?}"
            );
        }

        // Valid PID > 1 must signal both process group and PID.
        std::fs::write(&pidfile, "4242\n").unwrap();
        let _ = std::fs::remove_file(&kill_log);
        let wrapped_valid =
            format!("kill() {{ printf '%s\\n' \"$*\" >> '{kill_log_str}'; }}; {script_keep}");
        let status = std::process::Command::new("sh")
            .args(["-c", &wrapped_valid])
            .status()
            .unwrap();
        assert!(status.success());
        let logged = std::fs::read_to_string(&kill_log).unwrap();
        assert_eq!(logged.trim(), "-TERM -4242 4242");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn docker_pty_signal_script_rejects_symlinks_and_fifos_and_cleans_up() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pty.pid");
        let kill_log = dir.path().join("kill.log");
        let pidfile_str = pidfile.to_string_lossy().into_owned();
        let kill_log_str = kill_log.to_string_lossy().into_owned();

        let script_keep = docker_pty_signal_script(&pidfile_str, "TERM", false);
        let script_cleanup = docker_pty_signal_script(&pidfile_str, "KILL", true);
        for s in [&script_keep, &script_cleanup] {
            assert!(s.contains("! -L"), "script must reject symlinks: {s}");
            assert!(s.contains("-f '"), "script must require regular file: {s}");
            assert!(
                s.contains("bs=32 count=1"),
                "script must bound reads via dd: {s}"
            );
            assert!(s.contains("-gt 1"), "script must guard p > 1: {s}");
        }
        assert!(
            script_cleanup.contains("fi; rm -f"),
            "cleanup script must place rm -f outside the regular-file branch: {script_cleanup}"
        );

        // 1. Real unopened FIFO: opening it for read would block forever.
        let fifo_path = dir.path().join("trap.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        // 1a. Symlink -> FIFO: both non-cleanup and cleanup return immediately; cleanup unlinks symlink only.
        symlink(&fifo_path, &pidfile).unwrap();
        let t0 = Instant::now();
        let mut cmd_keep = tokio::process::Command::new("sh");
        cmd_keep.args(["-c", &script_keep]);
        assert!(run_bounded_tokio_command(cmd_keep, Duration::from_secs(2)).await);
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "symlink->FIFO must be rejected immediately without blocking"
        );
        assert!(std::fs::symlink_metadata(&pidfile).is_ok());

        let t1 = Instant::now();
        let mut cmd_clean = tokio::process::Command::new("sh");
        cmd_clean.args(["-c", &script_cleanup]);
        assert!(run_bounded_tokio_command(cmd_clean, Duration::from_secs(2)).await);
        assert!(t1.elapsed() < Duration::from_secs(1));
        assert!(
            std::fs::symlink_metadata(&pidfile).is_err(),
            "cleanup script must unlink symlink->FIFO"
        );
        assert!(
            std::fs::symlink_metadata(&fifo_path).is_ok(),
            "cleanup must not delete target FIFO through symlink"
        );

        // 1b. Direct FIFO at pidfile: rejected immediately; cleanup unlinks FIFO.
        let c_pid_fifo = CString::new(pidfile.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_pid_fifo.as_ptr(), 0o600) }, 0);
        let t2 = Instant::now();
        let mut cmd_fifo_keep = tokio::process::Command::new("sh");
        cmd_fifo_keep.args(["-c", &script_keep]);
        assert!(run_bounded_tokio_command(cmd_fifo_keep, Duration::from_secs(2)).await);
        assert!(t2.elapsed() < Duration::from_secs(1));
        assert!(std::fs::symlink_metadata(&pidfile).is_ok());

        let t3 = Instant::now();
        let mut cmd_fifo_clean = tokio::process::Command::new("sh");
        cmd_fifo_clean.args(["-c", &script_cleanup]);
        assert!(run_bounded_tokio_command(cmd_fifo_clean, Duration::from_secs(2)).await);
        assert!(t3.elapsed() < Duration::from_secs(1));
        assert!(
            std::fs::symlink_metadata(&pidfile).is_err(),
            "cleanup script must unlink direct FIFO"
        );

        // 1c. Symlink -> regular file containing a valid PID must never signal it.
        let victim = dir.path().join("victim.pid");
        std::fs::write(&victim, "4242\n").unwrap();
        symlink(&victim, &pidfile).unwrap();
        let _ = std::fs::remove_file(&kill_log);
        let wrapped =
            format!("kill() {{ printf '%s\\n' \"$*\" >> '{kill_log_str}'; }}; {script_cleanup}");
        let mut cmd_sym_reg = tokio::process::Command::new("sh");
        cmd_sym_reg.args(["-c", &wrapped]);
        assert!(run_bounded_tokio_command(cmd_sym_reg, Duration::from_secs(2)).await);
        assert!(
            !kill_log.exists(),
            "symlink to regular file must never be read or signalled"
        );
        assert!(std::fs::symlink_metadata(&pidfile).is_err());
        assert!(victim.exists(), "symlink target file must remain intact");

        // 1d. Symlink -> /dev/zero must never be read and must be unlinked on cleanup.
        symlink("/dev/zero", &pidfile).unwrap();
        let t4 = Instant::now();
        let mut cmd_zero = tokio::process::Command::new("sh");
        cmd_zero.args(["-c", &script_cleanup]);
        assert!(run_bounded_tokio_command(cmd_zero, Duration::from_secs(2)).await);
        assert!(t4.elapsed() < Duration::from_secs(1));
        assert!(std::fs::symlink_metadata(&pidfile).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn docker_pty_signal_bounded_timeout_and_concurrency_cap() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Async helper kills and reaps hanging child on timeout.
        let async_marker = dir.path().join("async_child.pid");
        let async_script = format!("echo $$ > '{}'; exec sleep 60", async_marker.display());
        let mut cmd_async = tokio::process::Command::new("sh");
        cmd_async.args(["-c", &async_script]);
        let t0 = Instant::now();
        let ok_async = run_bounded_tokio_command(cmd_async, Duration::from_millis(300)).await;
        assert!(!ok_async, "hanging async helper must time out");
        assert!(t0.elapsed() < Duration::from_secs(2));
        let async_pid: i32 = std::fs::read_to_string(&async_marker)
            .expect("async child should have written PID")
            .trim()
            .parse()
            .unwrap();
        assert!(async_pid > 1);
        assert_eq!(unsafe { libc::kill(async_pid, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH),
            "timed-out async child must be reaped"
        );

        // 2. Bounded concurrency: per-session single-flight + global semaphore cap drop floods.
        let global_sem = Arc::new(tokio::sync::Semaphore::new(2));
        let sess_a = Arc::new(tokio::sync::Semaphore::new(1));
        let sess_b = Arc::new(tokio::sync::Semaphore::new(1));
        let sess_c = Arc::new(tokio::sync::Semaphore::new(1));
        let handle = tokio::runtime::Handle::current();

        // Rapid flood on session A: only the first acquires permit; subsequent 4 are dropped immediately.
        let first_a = dispatch_bounded_command(
            "sh".to_string(),
            vec!["-c".to_string(), "sleep 0.35".to_string()],
            Duration::from_secs(2),
            &global_sem,
            Some(&sess_a),
            Some(&handle),
        );
        assert!(first_a, "first signal for session A must be dispatched");
        for _ in 0..4 {
            let dup_a = dispatch_bounded_command(
                "sh".to_string(),
                vec!["-c".to_string(), "sleep 0.35".to_string()],
                Duration::from_secs(2),
                &global_sem,
                Some(&sess_a),
                Some(&handle),
            );
            assert!(
                !dup_a,
                "flooded duplicate signals for session A must be dropped by per-session single-flight"
            );
        }
        assert_eq!(
            global_sem.available_permits(),
            1,
            "single flooding session must consume at most 1 global permit"
        );

        // Session B takes the 2nd global permit; session C is rejected at the global cap.
        assert!(dispatch_bounded_command(
            "sh".to_string(),
            vec!["-c".to_string(), "sleep 0.35".to_string()],
            Duration::from_secs(2),
            &global_sem,
            Some(&sess_b),
            Some(&handle),
        ));
        assert!(!dispatch_bounded_command(
            "sh".to_string(),
            vec!["-c".to_string(), "sleep 0.35".to_string()],
            Duration::from_secs(2),
            &global_sem,
            Some(&sess_c),
            Some(&handle),
        ));
        assert_eq!(global_sem.available_permits(), 0);

        // Wait for both in-flight tasks to finish and release their permits.
        let wait_start = Instant::now();
        while global_sem.available_permits() < 2 && wait_start.elapsed() < Duration::from_secs(3) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            global_sem.available_permits(),
            2,
            "global permits must be released after bounded helpers exit"
        );
        assert_eq!(sess_a.available_permits(), 1);
        assert_eq!(sess_b.available_permits(), 1);

        // 3. Non-Tokio caller/drop fallback enforces both concurrency cap and hard timeout + reap.
        let sync_marker = dir.path().join("sync_child.pid");
        let sync_marker_cl = sync_marker.clone();
        let non_tokio_ok = std::thread::spawn(move || {
            let sync_sem = Arc::new(tokio::sync::Semaphore::new(1));
            let script = format!("echo $$ > '{}'; exec sleep 60", sync_marker_cl.display());
            let first = dispatch_bounded_command(
                "sh".to_string(),
                vec!["-c".to_string(), script],
                Duration::from_millis(300),
                &sync_sem,
                None,
                None,
            );
            let second = dispatch_bounded_command(
                "sh".to_string(),
                vec!["-c".to_string(), "sleep 60".to_string()],
                Duration::from_millis(300),
                &sync_sem,
                None,
                None,
            );
            let wait_t0 = Instant::now();
            while sync_sem.available_permits() < 1 && wait_t0.elapsed() < Duration::from_secs(3) {
                std::thread::sleep(Duration::from_millis(25));
            }
            first && !second && sync_sem.available_permits() == 1
        })
        .join()
        .unwrap();
        assert!(
            non_tokio_ok,
            "non-Tokio fallback must enforce concurrency cap, bound timeout, and release permit"
        );
        let sync_pid: i32 = std::fs::read_to_string(&sync_marker)
            .expect("sync fallback child should have written PID")
            .trim()
            .parse()
            .unwrap();
        assert!(sync_pid > 1);
        assert_eq!(unsafe { libc::kill(sync_pid, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH),
            "timed-out sync fallback child must be reaped"
        );
    }
}
