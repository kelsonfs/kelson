use crate::protocol::{
    GuestExecChunk, GuestOverlayUpsert, GuestOverlayUpsertKind, GuestRequest, GuestResponse,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::process::ExitStatusExt;
use std::path::{Component, Path};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::unix::AsyncFd;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::process::Command;
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;

const BLKFLSBUF: libc::Ioctl = 0x1261;
const FIFREEZE: libc::Ioctl = 0xC004_5877u32 as libc::Ioctl;
const FITHAW: libc::Ioctl = 0xC004_5878u32 as libc::Ioctl;
const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;
const MAX_READ_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_EXEC_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_BRIDGE_CONNS: usize = 64;
const MAX_AGENT_CONNS: usize = 64;
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(10);
const MAX_REMOVE_DEPTH: usize = 512;
const DEFAULT_WORKSPACE_MOUNT_POINT: &str = "/workspace";
const DEFAULT_HANDOFF_GRACE_MS: u64 = 150;
const UMOUNT_EBUSY_RETRIES: usize = 5;
const UMOUNT_EBUSY_RETRY_DELAY: Duration = Duration::from_millis(20);

const SCRATCH_ENV_REDIRECTS: &[(&str, &str)] = &[
    ("CARGO_HOME", "cargo"),
    ("UV_CACHE_DIR", "uv"),
    ("PIP_CACHE_DIR", "pip"),
    ("NPM_CONFIG_CACHE", "npm"),
    ("PNPM_STORE_DIR", "pnpm"),
    ("GOMODCACHE", "gomod"),
    ("GOCACHE", "gocache"),
    ("PYTHONPYCACHEPREFIX", "pycache"),
    ("XDG_CACHE_HOME", "xdg"),
];

#[derive(Debug, Default, Clone)]
struct DualWorkspaceState {
    active_mount_point: Option<String>,
    active_scratch_mount_point: Option<String>,
    active_bind_mounts: Vec<Vec<u8>>,
    env_redirects: BTreeMap<String, String>,
    last_handed_off_mount_point: Option<String>,
}

/// Active managed `tokio::process::Child` PIDs (refcounted to remain immune to instant PID
/// wraparound between `waitpid` and unregister). Locked briefly around `cmd.spawn()` + insert
/// and around each selective orphan `waitpid(pid, ..., WNOHANG)`.
static MANAGED_CHILD_PIDS: std::sync::Mutex<BTreeMap<i32, usize>> =
    std::sync::Mutex::new(BTreeMap::new());
/// Serializes guest `FIFREEZE` and `FITHAW` operations across concurrent connections.
static FS_FREEZE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// Monotonically incremented by `ThawWorkspace` BEFORE acquiring `FS_FREEZE_LOCK` so any
/// in-flight or queued `FreezeWorkspace` detects preemption and rolls back immediately.
static FS_FREEZE_EPOCH: AtomicU64 = AtomicU64::new(0);
static ACTIVE_EGRESS_BRIDGE: AsyncMutex<Option<EgressBridgeHandle>> = AsyncMutex::const_new(None);
/// Tracks the last single-drive mount point cleanly unmounted by `Handoff` (or stale-unmounted
/// during `PrepareWorkspace`) so idempotent `Handoff` retries after cancellation recover cleanly
/// instead of dead-ending on `ensure_separate_mount`.
static SINGLE_WORKSPACE_LAST_HANDED_OFF: std::sync::Mutex<Option<String>> =
    std::sync::Mutex::new(None);
static DUAL_WORKSPACE_STATE: std::sync::Mutex<DualWorkspaceState> =
    std::sync::Mutex::new(DualWorkspaceState {
        active_mount_point: None,
        active_scratch_mount_point: None,
        active_bind_mounts: Vec::new(),
        env_redirects: BTreeMap::new(),
        last_handed_off_mount_point: None,
    });

const DEFAULT_SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const MAX_EXEC_TIMEOUT_MS: u64 = 600_000;
const MAX_COALESCED_CHUNK_BYTES: usize = 64 * 1024;
const MAX_EXEC_CHUNKS: usize = 32_768;
const MAX_EXEC_SERIALIZED_BYTES: usize = 16 * 1024 * 1024;
const EXEC_CHUNK_FRAMING_OVERHEAD: usize = 48;
const EXEC_ENVELOPE_OVERHEAD: usize = 256;

/// Async Linux `AF_VSOCK` stream backed by `tokio::io::unix::AsyncFd` for zero-thread
/// guest-to-host proxying (e.g. guest `127.0.0.1` HTTP proxy -> host `EgressProxy` on CID 2).
struct VsockStream {
    inner: AsyncFd<OwnedFd>,
}

impl VsockStream {
    async fn connect(cid: u32, port: u32) -> std::io::Result<Self> {
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_VSOCK,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        addr.svm_family = libc::AF_VSOCK as _;
        addr.svm_cid = cid;
        addr.svm_port = port;

        let rc = unsafe {
            libc::connect(
                owned.as_raw_fd(),
                (&addr as *const libc::sockaddr_vm).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            // SAFETY: `owned` is an exclusively owned `OwnedFd` created with `SOCK_NONBLOCK`.
            let inner = unsafe { AsyncFd::register(owned) }?;
            return Ok(Self { inner });
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(err);
        }

        // SAFETY: `owned` is an exclusively owned `OwnedFd` created with `SOCK_NONBLOCK`.
        let inner = unsafe { AsyncFd::register(owned) }?;
        let mut guard = inner.writable().await?;
        let mut so_err: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let gso = unsafe {
            libc::getsockopt(
                inner.get_ref().as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut so_err as *mut libc::c_int).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if gso < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if so_err != 0 {
            return Err(std::io::Error::from_raw_os_error(so_err));
        }
        guard.retain_ready();
        Ok(Self { inner })
    }
}

impl AsyncRead for VsockStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            let mut guard = match self.inner.poll_read_ready(cx) {
                Poll::Ready(Ok(g)) => g,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            match guard.try_io(|inner| {
                let fd = inner.get_ref().as_raw_fd();
                let unfilled = buf.initialize_unfilled();
                let n = unsafe { libc::read(fd, unfilled.as_mut_ptr().cast(), unfilled.len()) };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(n)) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                Err(_would_block) => continue,
            }
        }
    }
}

impl AsyncWrite for VsockStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        loop {
            let mut guard = match self.inner.poll_write_ready(cx) {
                Poll::Ready(Ok(g)) => g,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            match guard.try_io(|inner| {
                let fd = inner.get_ref().as_raw_fd();
                let n =
                    unsafe { libc::send(fd, buf.as_ptr().cast(), buf.len(), libc::MSG_NOSIGNAL) };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(res) => return Poll::Ready(res),
                Err(_would_block) => continue,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let rc = unsafe { libc::shutdown(self.inner.get_ref().as_raw_fd(), libc::SHUT_WR) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOTCONN) {
                return Poll::Ready(Err(err));
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// Handle to a running guest-side `127.0.0.1:<port>` TCP proxy bridge forwarding to the host
/// egress proxy over `AF_VSOCK` (or an injected upstream connector in tests).
pub struct EgressBridgeHandle {
    listen_addr: SocketAddr,
    vsock_port: u32,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl EgressBridgeHandle {
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn vsock_port(&self) -> u32 {
        self.vsock_port
    }
}

impl Drop for EgressBridgeHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Starts a loopback TCP bridge on `127.0.0.1:<listen_port>` forwarding each connection to an
/// upstream stream produced by `connector` (production uses `VsockStream::connect(CID_HOST, port)`;
/// unit tests can inject a Unix domain socket or TCP upstream).
pub async fn start_egress_proxy_bridge_with_connector<F, Fut, S>(
    listen_port: Option<u16>,
    vsock_port: u32,
    connector: F,
) -> std::io::Result<EgressBridgeHandle>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = std::io::Result<S>> + Send + 'static,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let bind_addr = SocketAddr::from(([127, 0, 0, 1], listen_port.unwrap_or(0)));
    let listener = TcpListener::bind(bind_addr).await?;
    let listen_addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    let sem = Arc::new(Semaphore::new(MAX_BRIDGE_CONNS));
    let connector = Arc::new(connector);

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let mut client = match accepted {
                        Ok((stream, _)) => stream,
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                            continue;
                        }
                    };
                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        drop(client);
                        continue;
                    };
                    let conn = Arc::clone(&connector);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let Ok(Ok(mut upstream)) = tokio::time::timeout(
                            Duration::from_secs(10),
                            conn(),
                        ).await else {
                            let _ = client
                                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                                .await;
                            return;
                        };
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    });
                }
            }
        }
    });

    Ok(EgressBridgeHandle {
        listen_addr,
        vsock_port,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    })
}

/// Starts a loopback TCP bridge forwarding `127.0.0.1:<port>` connections over Linux `AF_VSOCK`
/// to the hypervisor host (`VMADDR_CID_HOST`, `vsock_port`).
pub async fn start_egress_proxy_bridge(
    vsock_port: u32,
    listen_port: Option<u16>,
) -> std::io::Result<EgressBridgeHandle> {
    start_egress_proxy_bridge_with_connector(listen_port, vsock_port, move || {
        VsockStream::connect(libc::VMADDR_CID_HOST, vsock_port)
    })
    .await
}

/// Configures (or stops, when `vsock_port == 0`) the singleton guest loopback egress proxy bridge.
pub async fn configure_egress_proxy_bridge(
    vsock_port: u32,
    listen_port: Option<u16>,
) -> std::io::Result<Option<SocketAddr>> {
    let mut guard = ACTIVE_EGRESS_BRIDGE.lock().await;
    if vsock_port == 0 {
        *guard = None;
        return Ok(None);
    }
    if let Some(existing) = guard.as_ref()
        && existing.vsock_port() == vsock_port
        && listen_port.is_none_or(|p| p == 0 || p == existing.listen_addr().port())
    {
        return Ok(Some(existing.listen_addr()));
    }
    *guard = None;
    let handle = start_egress_proxy_bridge(vsock_port, listen_port).await?;
    let addr = handle.listen_addr();
    *guard = Some(handle);
    Ok(Some(addr))
}

struct ManagedChild {
    child: Option<tokio::process::Child>,
    pid: Option<i32>,
}

fn unregister_managed_pid(pid: i32) {
    let mut managed = MANAGED_CHILD_PIDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(count) = managed.get_mut(&pid) {
        if *count <= 1 {
            managed.remove(&pid);
        } else {
            *count -= 1;
        }
    }
}

struct PidUnregisterGuard(Option<i32>);

impl Drop for PidUnregisterGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.0.take() {
            unregister_managed_pid(pid);
        }
    }
}

impl ManagedChild {
    /// Spawns `cmd` while holding `MANAGED_CHILD_PIDS` so the child PID is recorded before the
    /// PID 1 selective reaper can ever observe and `waitpid` it.
    fn spawn(cmd: &mut Command) -> std::io::Result<Self> {
        let mut managed = MANAGED_CHILD_PIDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let child = cmd.spawn()?;
        let pid = child.id().and_then(|p| i32::try_from(p).ok());
        if let Some(p) = pid {
            *managed.entry(p).or_insert(0) += 1;
        }
        Ok(Self {
            child: Some(child),
            pid,
        })
    }

    fn id(&self) -> Option<u32> {
        self.child.as_ref().and_then(tokio::process::Child::id)
    }

    fn child_mut(&mut self) -> &mut tokio::process::Child {
        self.child
            .as_mut()
            .expect("ManagedChild::child is present until dropped")
    }

    async fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        let res = self.child_mut().wait().await;
        if res.is_ok() {
            self.unregister_pid();
        }
        res
    }

    fn unregister_pid(&mut self) {
        if let Some(pid) = self.pid.take() {
            unregister_managed_pid(pid);
        }
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        let Some(pid) = self.pid.take() else {
            drop(self.child.take());
            return;
        };
        let Some(mut child) = self.child.take() else {
            unregister_managed_pid(pid);
            return;
        };
        // Fast path: if the child has already exited, reap it synchronously right now so it
        // never enters Tokio's OrphanQueue and its PID is freed immediately.
        if matches!(child.try_wait(), Ok(Some(_))) {
            unregister_managed_pid(pid);
            return;
        }
        // Keep `pid` protected in `MANAGED_CHILD_PIDS` until Tokio finishes reaping `child`,
        // preventing `reap_orphan_zombies()` from reaping it behind Tokio's `OrphanQueue` back
        // (which could otherwise trigger a PID-reuse `ECHILD` race).
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _pid_guard = PidUnregisterGuard(Some(pid));
                let mut child = child;
                let _ = child.wait().await;
                drop(child);
            });
        } else {
            drop(child);
            unregister_managed_pid(pid);
        }
    }
}

/// Parses `/proc/<pid>/status` content and returns `true` iff the process is a zombie (`State: Z`)
/// whose parent PID (`PPid:`) equals `expected_ppid`.
fn proc_status_is_zombie_child_of(status_text: &str, expected_ppid: u32) -> bool {
    let mut is_zombie: Option<bool> = None;
    let mut ppid: Option<u32> = None;
    for line in status_text.lines() {
        if is_zombie.is_none()
            && let Some(rest) = line.strip_prefix("State:")
        {
            let trimmed = rest.trim_start();
            let mut chars = trimmed.chars();
            let z = matches!(chars.next(), Some('Z'))
                && matches!(chars.next(), None | Some(' ' | '\t' | '('));
            is_zombie = Some(z);
        } else if ppid.is_none()
            && let Some(rest) = line.strip_prefix("PPid:")
        {
            ppid = rest.trim().parse::<u32>().ok();
        }
        if is_zombie.is_some() && ppid.is_some() {
            break;
        }
    }
    is_zombie == Some(true) && ppid == Some(expected_ppid)
}

/// Scans `proc_root` (`/proc`) for zombie child processes (`State: Z`) whose `PPid` equals
/// `parent_pid`, excluding PID `<= 1` and `parent_pid` itself.
fn find_zombie_children_in_proc(proc_root: &Path, parent_pid: u32) -> Vec<i32> {
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut zombies = Vec::new();
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid_u32) = name_str.parse::<u32>() else {
            continue;
        };
        if pid_u32 <= 1 || pid_u32 == parent_pid {
            continue;
        }
        let Ok(pid_i32) = i32::try_from(pid_u32) else {
            continue;
        };
        let Ok(status_text) = std::fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        if proc_status_is_zombie_child_of(&status_text, parent_pid) {
            zombies.push(pid_i32);
        }
    }
    zombies.sort_unstable();
    zombies
}

fn waitpid_nohang_reap(pid: i32) -> bool {
    let mut status: libc::c_int = 0;
    loop {
        let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if rc == pid {
            return true;
        }
        if rc < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return false;
    }
}

/// Scans `proc_root` for zombie children of `parent_pid` and selectively reaps each PID NOT
/// tracked in `managed_pids`. Holding `managed_pids` across the membership check and non-blocking
/// `waitpid(pid, ..., WNOHANG)` prevents both stealing a newly spawned `tokio::process::Child`
/// and PID-reuse races.
fn reap_orphan_zombies_with<FReap>(
    proc_root: &Path,
    parent_pid: u32,
    managed_pids: &std::sync::Mutex<BTreeMap<i32, usize>>,
    mut reap_pid_fn: FReap,
) -> usize
where
    FReap: FnMut(i32) -> bool,
{
    let candidates = find_zombie_children_in_proc(proc_root, parent_pid);
    let mut reaped = 0usize;
    for pid in candidates {
        let guard = managed_pids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.contains_key(&pid) {
            continue;
        }
        if reap_pid_fn(pid) {
            reaped += 1;
        }
    }
    reaped
}

/// Selectively reaps orphaned zombie children when running as PID 1 without disturbing any active
/// managed `tokio::process::Child` tracked in `MANAGED_CHILD_PIDS` (even while long-running
/// `Exec*` commands are in flight).
pub fn reap_orphan_zombies() {
    if std::process::id() != 1 {
        return;
    }
    let _ = reap_orphan_zombies_with(
        Path::new("/proc"),
        1,
        &MANAGED_CHILD_PIDS,
        waitpid_nohang_reap,
    );
}

/// Backwards-compatible entry point delegating to [`reap_orphan_zombies`].
pub fn reap_zombies_if_idle() {
    reap_orphan_zombies();
}

fn push_coalesced_chunk(
    raw_chunks: &mut Vec<(&'static str, Vec<u8>)>,
    stream: &'static str,
    data: &[u8],
) {
    if let Some((last_stream, last_buf)) = raw_chunks.last_mut()
        && *last_stream == stream
        && last_buf.len() < MAX_COALESCED_CHUNK_BYTES
    {
        let fit = data.len().min(MAX_COALESCED_CHUNK_BYTES - last_buf.len());
        last_buf.extend_from_slice(&data[..fit]);
        if fit < data.len() {
            raw_chunks.push((stream, data[fit..].to_vec()));
        }
        return;
    }
    raw_chunks.push((stream, data.to_vec()));
}

fn finalize_chunks(raw_chunks: Vec<(&'static str, Vec<u8>)>) -> Vec<GuestExecChunk> {
    raw_chunks
        .into_iter()
        .map(|(stream, bytes)| GuestExecChunk {
            stream: stream.to_string(),
            data_b64: BASE64.encode(bytes),
        })
        .collect()
}

/// Accumulates coalesced stdout/stderr output for `run_exec_detailed` while enforcing:
/// 1. `MAX_EXEC_OUTPUT_BYTES` (8 MiB raw payload),
/// 2. `MAX_EXEC_CHUNKS` (bounded chunk count preventing alternating 1-byte amplification), and
/// 3. `MAX_EXEC_SERIALIZED_BYTES` (<= 16 MiB JSON response budget, charging per-chunk framing
///    overhead + base64 expansion so responses stay well below host `MAX_VSOCK_FRAME_BYTES`).
struct ExecOutputAccumulator {
    raw_chunks: Vec<(&'static str, Vec<u8>)>,
    output_bytes: usize,
    estimated_json_bytes: usize,
    truncated: bool,
}

impl ExecOutputAccumulator {
    fn new() -> Self {
        Self {
            raw_chunks: Vec::new(),
            output_bytes: 0,
            estimated_json_bytes: EXEC_ENVELOPE_OVERHEAD,
            truncated: false,
        }
    }

    fn emit_truncation(&mut self, banner: &'static [u8]) {
        if !self.truncated {
            self.truncated = true;
            push_coalesced_chunk(&mut self.raw_chunks, "stderr", banner);
        }
    }

    fn push(&mut self, stream: &'static str, mut data: &[u8]) {
        while !data.is_empty() {
            if self.truncated {
                return;
            }
            let rem_raw = MAX_EXEC_OUTPUT_BYTES.saturating_sub(self.output_bytes);
            if rem_raw == 0 {
                self.emit_truncation(b"\n[output truncated at 8 MiB]\n");
                return;
            }
            let can_coalesce = self
                .raw_chunks
                .last()
                .is_some_and(|(s, buf)| *s == stream && buf.len() < MAX_COALESCED_CHUNK_BYTES);
            if can_coalesce {
                let (_, last_buf) = self.raw_chunks.last_mut().expect("checked non-empty");
                let old_len = last_buf.len();
                let max_by_chunk = MAX_COALESCED_CHUNK_BYTES - old_len;
                let old_b64 = old_len.div_ceil(3) * 4;
                let rem_json = MAX_EXEC_SERIALIZED_BYTES.saturating_sub(self.estimated_json_bytes);
                let max_new_len = (old_b64.saturating_add(rem_json) / 4).saturating_mul(3);
                let max_by_json = max_new_len.saturating_sub(old_len);
                let take = data.len().min(rem_raw).min(max_by_chunk).min(max_by_json);
                if take == 0 {
                    self.emit_truncation(b"\n[output truncated: frame size limit reached]\n");
                    return;
                }
                last_buf.extend_from_slice(&data[..take]);
                let new_b64 = last_buf.len().div_ceil(3) * 4;
                self.output_bytes += take;
                self.estimated_json_bytes += new_b64.saturating_sub(old_b64);
                data = &data[take..];
            } else {
                if self.raw_chunks.len() >= MAX_EXEC_CHUNKS {
                    self.emit_truncation(b"\n[output truncated: chunk limit reached]\n");
                    return;
                }
                let rem_json = MAX_EXEC_SERIALIZED_BYTES.saturating_sub(self.estimated_json_bytes);
                let Some(avail_b64) = rem_json.checked_sub(EXEC_CHUNK_FRAMING_OVERHEAD) else {
                    self.emit_truncation(b"\n[output truncated: frame size limit reached]\n");
                    return;
                };
                let max_by_json = (avail_b64 / 4).saturating_mul(3);
                let take = data
                    .len()
                    .min(rem_raw)
                    .min(MAX_COALESCED_CHUNK_BYTES)
                    .min(max_by_json);
                if take == 0 {
                    self.emit_truncation(b"\n[output truncated: frame size limit reached]\n");
                    return;
                }
                self.raw_chunks.push((stream, data[..take].to_vec()));
                self.output_bytes += take;
                self.estimated_json_bytes += EXEC_CHUNK_FRAMING_OVERHEAD + take.div_ceil(3) * 4;
                data = &data[take..];
            }
        }
    }

    fn into_chunks(self) -> Vec<GuestExecChunk> {
        finalize_chunks(self.raw_chunks)
    }
}

struct ProcessGroupGuard {
    pgid: Option<i32>,
}

impl ProcessGroupGuard {
    fn new(pid: Option<u32>) -> Self {
        Self {
            pgid: pid.and_then(|p| i32::try_from(p).ok()),
        }
    }

    fn kill_now(&self) {
        if let Some(pgid) = self.pgid {
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }

    fn disarm(&mut self) {
        self.pgid = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_now();
    }
}

struct ExecParams {
    command: Option<String>,
    argv: Option<Vec<String>>,
    cwd: String,
    env: BTreeMap<String, String>,
    inherit_env: bool,
    timeout_ms: Option<u64>,
    exec_uid: Option<u32>,
    exec_gid: Option<u32>,
}

fn resolve_exec_uid_gid(
    exec_uid: Option<u32>,
    exec_gid: Option<u32>,
) -> (Option<u32>, Option<u32>) {
    (exec_uid, exec_gid.or(exec_uid))
}

fn sanitize_inherited_home(
    inherited_home: Option<&str>,
    non_root_exec: bool,
) -> Option<&'static str> {
    if non_root_exec && inherited_home.is_some_and(|h| h == "/root" || h.starts_with("/root/")) {
        Some("/tmp")
    } else {
        None
    }
}

fn prepare_exec_command(params: &ExecParams) -> Result<Command, String> {
    let mut cmd = if let Some(ref args) = params.argv {
        let Some((prog, rest)) = args.split_first() else {
            return Err("empty argv".to_string());
        };
        let mut c = Command::new(prog);
        c.args(rest);
        c
    } else if let Some(ref script) = params.command {
        let mut c = Command::new("sh");
        c.arg("-c").arg(script);
        c
    } else {
        return Err("either command or argv must be provided".to_string());
    };

    if !Path::new(&params.cwd).is_dir() {
        return Err(format!("working directory not found: {}", params.cwd));
    }

    let is_root = unsafe { libc::geteuid() == 0 };
    let (exec_uid, exec_gid) = resolve_exec_uid_gid(params.exec_uid, params.exec_gid);
    let dropping_privs = exec_uid.is_some() || exec_gid.is_some();
    let non_root_exec = exec_uid.is_some_and(|u| u != 0)
        || exec_gid.is_some_and(|g| g != 0)
        || (exec_uid.is_none() && !is_root);

    if !params.inherit_env {
        cmd.env_clear();
        cmd.env("PATH", DEFAULT_SAFE_PATH);
    } else if let Some(safe_home) =
        sanitize_inherited_home(std::env::var("HOME").ok().as_deref(), non_root_exec)
    {
        // When dropping privileges to a non-root UID/GID with `inherit_env = true`, never
        // inherit the root guest-agent's unwritable `HOME=/root`.
        cmd.env("HOME", safe_home);
    }
    if let Ok(state) = DUAL_WORKSPACE_STATE.lock() {
        for (k, v) in &state.env_redirects {
            if !params.env.contains_key(k) {
                cmd.env(k, v);
            }
        }
    }
    for (k, v) in &params.env {
        cmd.env(k, v);
    }
    cmd.current_dir(&params.cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // Perform privilege drop in strict kernel order: clear supplementary groups while
            // still privileged, then drop GID, then UID, then lock with PR_SET_NO_NEW_PRIVS.
            if is_root && dropping_privs && libc::setgroups(0, std::ptr::null()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(gid) = exec_gid
                && libc::setgid(gid) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(uid) = exec_uid
                && libc::setuid(uid) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if non_root_exec && libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(cmd)
}

const WORKSPACE_MOUNT_FLAGS: libc::c_ulong =
    libc::MS_NOATIME | libc::MS_NODIRATIME | libc::MS_NOSUID | libc::MS_NODEV;

fn normalize_mount_point_str(mount_point: &str) -> &str {
    if mount_point.len() > 1 {
        mount_point.trim_end_matches('/')
    } else {
        mount_point
    }
}

fn prepare_workspace_native(device: &str, mount_point: &str) -> std::io::Result<()> {
    use std::ffi::CString;

    let dev_c = CString::new(device)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid device"))?;
    let norm_mnt_str = normalize_mount_point_str(mount_point);
    if norm_mnt_str.is_empty() || norm_mnt_str.contains('\0') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid mount_point",
        ));
    }
    let mnt_c = CString::new(norm_mnt_str).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid mount_point")
    })?;

    // Unmount stale mountpoint if present; tolerate only EINVAL (not mounted) and ENOENT,
    // retrying transient EBUSY cleanly.
    umount2_with_retry(norm_mnt_str.as_bytes(), true)?;
    if let Ok(mut last) = SINGLE_WORKSPACE_LAST_HANDED_OFF.lock() {
        *last = Some(norm_mnt_str.to_string());
    }
    // Avoid EROFS on read-only rootfs when `/workspace` is already pre-created.
    if !Path::new(norm_mnt_str).is_dir() {
        std::fs::create_dir_all(norm_mnt_str)?;
    }

    let dev_file = std::fs::File::open(device)?;
    let flush_rc = unsafe { libc::ioctl(dev_file.as_raw_fd(), BLKFLSBUF) };
    if flush_rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    drop(dev_file);

    let mount_rc = unsafe {
        libc::mount(
            dev_c.as_ptr(),
            mnt_c.as_ptr(),
            c"ext4".as_ptr(),
            WORKSPACE_MOUNT_FLAGS,
            std::ptr::null(),
        )
    };
    if mount_rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if let Ok(mut last) = SINGLE_WORKSPACE_LAST_HANDED_OFF.lock() {
        *last = None;
    }
    Ok(())
}

fn ensure_separate_mount(mount_point: &str) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let p = Path::new(mount_point);
    let mnt_meta = std::fs::metadata(p)?;
    if let Some(parent) = p.parent()
        && parent != p
    {
        let parent_meta = std::fs::metadata(parent)?;
        if mnt_meta.dev() == parent_meta.dev() {
            return Err(std::io::Error::other(format!(
                "mount point {mount_point} is not mounted on a separate device"
            )));
        }
    }
    Ok(())
}

fn is_separate_mount(mount_point: &str) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let trimmed = normalize_mount_point_str(mount_point);
    let p = Path::new(trimmed);
    let mnt_meta = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if let Some(parent) = p.parent()
        && parent != p
    {
        let parent_meta = std::fs::metadata(parent)?;
        return Ok(mnt_meta.dev() != parent_meta.dev());
    }
    Ok(false)
}

fn sync_workspace_native(mount_point: &str) -> std::io::Result<()> {
    use std::ffi::CString;

    ensure_separate_mount(mount_point)?;
    let mnt_c = CString::new(mount_point).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid mount_point")
    })?;
    let raw_fd = unsafe {
        libc::open(
            mnt_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let rc = unsafe { libc::syncfs(dir_fd.as_raw_fd()) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn handoff_unmount_with<FMounted, FSync, FUmount>(
    mount_point: &str,
    mut is_mounted_fn: FMounted,
    mut sync_fn: FSync,
    mut umount_fn: FUmount,
) -> std::io::Result<()>
where
    FMounted: FnMut(&str) -> std::io::Result<bool>,
    FSync: FnMut(&str) -> std::io::Result<()>,
    FUmount: FnMut(&[u8], bool) -> std::io::Result<()>,
{
    let norm_mnt = normalize_mount_point_str(mount_point);
    if norm_mnt.is_empty() || norm_mnt.contains('\0') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid mount_point",
        ));
    }
    let already_handed_off = SINGLE_WORKSPACE_LAST_HANDED_OFF
        .lock()
        .ok()
        .is_some_and(|last| last.as_deref() == Some(norm_mnt));
    if already_handed_off && !is_mounted_fn(norm_mnt)? {
        return Ok(());
    }
    // syncfs and drop OwnedFd BEFORE `umount2` (otherwise `umount2` fails with EBUSY).
    sync_fn(norm_mnt)?;
    umount_fn(norm_mnt.as_bytes(), false)?;
    if let Ok(mut last) = SINGLE_WORKSPACE_LAST_HANDED_OFF.lock() {
        *last = Some(norm_mnt.to_string());
    }
    Ok(())
}

fn handoff_unmount_native(mount_point: &str) -> std::io::Result<()> {
    handoff_unmount_with(
        mount_point,
        is_separate_mount,
        sync_workspace_native,
        umount2_with_retry,
    )
}

/// Validates and normalizes a workspace-relative path, rejecting empty paths, NUL bytes,
/// absolute paths, and `..` traversal components.
fn sanitize_relative_subpath(raw: &str) -> std::io::Result<String> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "relative path must be non-empty and NUL-free",
        ));
    }
    if raw.starts_with('/') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("absolute path rejected: {raw}"),
        ));
    }
    let mut parts: Vec<&str> = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("non-UTF-8 path component in: {raw}"),
                    )
                })?;
                if !s.is_empty() {
                    parts.push(s);
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("unsafe path traversal rejected: {raw}"),
                ));
            }
        }
    }
    if parts.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("path resolves to workspace root: {raw}"),
        ));
    }
    Ok(parts.join("/"))
}

fn is_bindable_dir_or_absent(workspace_root: &Path, rel: &str) -> bool {
    match std::fs::symlink_metadata(workspace_root.join(rel)) {
        Ok(md) => md.file_type().is_dir(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

/// Inspects workspace project markers to select in-tree scratch bind-mount subdirectories,
/// skipping candidates that already exist as non-directory entries (regular files or symlinks).
fn detect_project_bind_dirs(workspace_root: &Path) -> Vec<String> {
    let mut detected = BTreeSet::new();
    let mut maybe_insert = |rel: &str| {
        if is_bindable_dir_or_absent(workspace_root, rel) {
            detected.insert(rel.to_string());
        }
    };
    if workspace_root.join("package.json").exists() {
        maybe_insert("node_modules");
        maybe_insert(".next");
    }
    if workspace_root.join("Cargo.toml").exists() {
        maybe_insert("target");
    }
    if workspace_root.join("pyproject.toml").exists()
        || workspace_root.join("requirements.txt").exists()
        || std::fs::symlink_metadata(workspace_root.join(".venv"))
            .is_ok_and(|md| md.file_type().is_dir())
    {
        maybe_insert(".venv");
    }
    detected.into_iter().collect()
}

/// Merges explicit `bind_dirs` with optional auto-detected project bind dirs, sanitizing every
/// relative path and sorting parents before nested descendants.
fn resolve_bind_dirs(
    workspace_root: &Path,
    explicit_bind_dirs: &[String],
    auto_detect: bool,
) -> std::io::Result<Vec<String>> {
    let mut merged = BTreeSet::new();
    for raw in explicit_bind_dirs {
        merged.insert(sanitize_relative_subpath(raw)?);
    }
    if auto_detect {
        for detected in detect_project_bind_dirs(workspace_root) {
            merged.insert(detected);
        }
    }
    let mut ordered: Vec<String> = merged.into_iter().collect();
    ordered.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    Ok(ordered)
}

/// Returns the map of active scratch cache env-redirect defaults rooted at `scratch_mount_point`.
fn build_scratch_env_redirects(scratch_mount_point: &str) -> BTreeMap<String, String> {
    let trimmed = scratch_mount_point.trim_end_matches('/');
    let mut map = BTreeMap::new();
    for (env_var, subdir) in SCRATCH_ENV_REDIRECTS {
        map.insert((*env_var).to_string(), format!("{trimmed}/env/{subdir}"));
    }
    map
}

fn fchownat_nofollow(
    parent_fd: RawFd,
    name: &std::ffi::CStr,
    uid: Option<u32>,
    gid: Option<u32>,
    strict: bool,
) -> std::io::Result<()> {
    if uid.is_none() && gid.is_none() {
        return Ok(());
    }
    let raw_uid: libc::uid_t = uid.unwrap_or(u32::MAX) as libc::uid_t;
    let raw_gid: libc::gid_t = gid.unwrap_or(u32::MAX) as libc::gid_t;
    let rc = unsafe {
        libc::fchownat(
            parent_fd,
            name.as_ptr(),
            raw_uid,
            raw_gid,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if !strict && err.raw_os_error() == Some(libc::EPERM) {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

fn fchown_fd(fd: RawFd, uid: Option<u32>, gid: Option<u32>, strict: bool) -> std::io::Result<()> {
    if uid.is_none() && gid.is_none() {
        return Ok(());
    }
    let raw_uid: libc::uid_t = uid.unwrap_or(u32::MAX) as libc::uid_t;
    let raw_gid: libc::gid_t = gid.unwrap_or(u32::MAX) as libc::gid_t;
    let rc = unsafe { libc::fchown(fd, raw_uid, raw_gid) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if !strict && err.raw_os_error() == Some(libc::EPERM) {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

fn fchmod_fd(fd: RawFd, mode: libc::mode_t) -> std::io::Result<()> {
    let rc = unsafe { libc::fchmod(fd, mode) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn dup_fd_cloexec(fd: RawFd) -> std::io::Result<OwnedFd> {
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

fn cstr_component(name: &str) -> std::io::Result<std::ffi::CString> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid single path component: {name:?}"),
        ));
    }
    std::ffi::CString::new(name).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "component contains NUL")
    })
}

fn split_rel_parent_leaf(rel: &str) -> (&str, &str) {
    match rel.rsplit_once('/') {
        Some((parent, leaf)) => (parent, leaf),
        None => ("", rel),
    }
}

fn open_dir_nosymlink(path: &Path) -> std::io::Result<OwnedFd> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing symlink or non-directory at '{}': {err}",
                    path.display()
                ),
            ));
        }
        return Err(err);
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

fn fstat_fd(fd: RawFd) -> std::io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, &mut st) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st)
}

fn open_existing_dir_nosymlink_at(
    root_fd: RawFd,
    rel_dir: &str,
    expected_dev: Option<libc::dev_t>,
) -> std::io::Result<Option<OwnedFd>> {
    if rel_dir.is_empty() {
        return dup_fd_cloexec(root_fd).map(Some);
    }
    let mut cur_fd: Option<OwnedFd> = None;
    for part in rel_dir.split('/') {
        let c_name = cstr_component(part)?;
        let parent_raw = cur_fd.as_ref().map_or(root_fd, AsRawFd::as_raw_fd);
        let raw_fd = unsafe {
            libc::openat(
                parent_raw,
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ENOENT) => return Ok(None),
                Some(libc::ELOOP | libc::ENOTDIR) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("refusing symlink or non-directory component '{part}': {err}"),
                    ));
                }
                _ => return Err(err),
            }
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        if let Some(dev) = expected_dev {
            let st = fstat_fd(owned.as_raw_fd())?;
            if st.st_dev != dev {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to cross mountpoint boundary at component '{part}' (expected st_dev={dev}, got st_dev={})",
                        st.st_dev
                    ),
                ));
            }
        }
        cur_fd = Some(owned);
    }
    Ok(cur_fd)
}

fn fstatat_nofollow(
    parent_fd: RawFd,
    name: &std::ffi::CStr,
) -> std::io::Result<Option<libc::stat>> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatat(parent_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(err);
    }
    Ok(Some(st))
}

fn unlinkat_ignore_enoent(
    parent_fd: RawFd,
    name: &std::ffi::CStr,
    flags: libc::c_int,
) -> std::io::Result<bool> {
    let rc = unsafe { libc::unlinkat(parent_fd, name.as_ptr(), flags) };
    if rc == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOENT) {
        return Ok(false);
    }
    Err(err)
}

fn renameat_fd(
    old_dirfd: RawFd,
    old_name: &std::ffi::CStr,
    new_dirfd: RawFd,
    new_name: &std::ffi::CStr,
) -> std::io::Result<()> {
    let rc = unsafe { libc::renameat(old_dirfd, old_name.as_ptr(), new_dirfd, new_name.as_ptr()) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn symlinkat_fd(
    target: &std::ffi::CStr,
    parent_fd: RawFd,
    link_name: &std::ffi::CStr,
) -> std::io::Result<()> {
    let rc = unsafe { libc::symlinkat(target.as_ptr(), parent_fd, link_name.as_ptr()) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn openat_create_new_file(
    parent_fd: RawFd,
    name: &std::ffi::CStr,
    mode: libc::mode_t,
) -> std::io::Result<std::fs::File> {
    let raw_fd = unsafe {
        libc::openat(
            parent_fd,
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::fs::File::from_raw_fd(raw_fd) })
}

struct DirStream(*mut libc::DIR);

impl Drop for DirStream {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
}

/// FD-pinned recursive removal of `c_name` (file, symlink, or directory subtree) inside
/// `parent_fd`. Never follows symlinks and never crosses a mountpoint boundary (`st_dev != root_dev`)
/// at any level. Returns `Ok(true)` if an entry was removed, or `Ok(false)` if `ENOENT`.
fn remove_entry_at_cstr(
    parent_fd: RawFd,
    c_name: &std::ffi::CStr,
    root_dev: libc::dev_t,
    depth: usize,
) -> std::io::Result<bool> {
    if depth >= MAX_REMOVE_DEPTH {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "directory nesting depth exceeded during removal",
        ));
    }

    let rc = unsafe { libc::unlinkat(parent_fd, c_name.as_ptr(), 0) };
    if rc == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ENOENT) => return Ok(false),
        Some(libc::EISDIR | libc::EPERM) => {}
        _ => return Err(err),
    }

    // Refuse to unlink or descend into a directory on a different mount (`st_dev != root_dev`),
    // such as a persistent Scratch bind mount beneath `/workspace`.
    if let Some(st) = fstatat_nofollow(parent_fd, c_name)?
        && st.st_dev != root_dev
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to cross mountpoint boundary during removal (root_dev={root_dev}, entry_dev={})",
                st.st_dev
            ),
        ));
    }

    // Fast path for an empty directory.
    let rmdir_rc = unsafe { libc::unlinkat(parent_fd, c_name.as_ptr(), libc::AT_REMOVEDIR) };
    if rmdir_rc == 0 {
        return Ok(true);
    }
    let rmdir_err = std::io::Error::last_os_error();
    match rmdir_err.raw_os_error() {
        Some(libc::ENOENT) => return Ok(false),
        Some(libc::ENOTDIR) => return Err(err),
        Some(libc::ENOTEMPTY | libc::EEXIST) => {}
        _ => return Err(rmdir_err),
    }

    // Open the non-empty directory strictly with O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC.
    let child_raw = unsafe {
        libc::openat(
            parent_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if child_raw < 0 {
        let open_err = std::io::Error::last_os_error();
        return match open_err.raw_os_error() {
            Some(libc::ENOENT) => Ok(false),
            Some(libc::ELOOP | libc::ENOTDIR) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing symlink or non-directory during removal: {open_err}"),
            )),
            _ => Err(open_err),
        };
    }
    let child_fd = unsafe { OwnedFd::from_raw_fd(child_raw) };

    // Defense-in-depth: re-verify `fstat(child_fd).st_dev == root_dev` on the pinned FD BEFORE
    // reading entries or recursing so `ApplyOverlay` can NEVER cross a mountpoint boundary.
    let child_st = fstat_fd(child_fd.as_raw_fd())?;
    if child_st.st_dev != root_dev {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to recurse across mountpoint boundary during removal (root_dev={root_dev}, child_dev={})",
                child_st.st_dev
            ),
        ));
    }

    let dup_fd = dup_fd_cloexec(child_fd.as_raw_fd())?;
    let raw_dup = dup_fd.into_raw_fd();
    let dirp = unsafe { libc::fdopendir(raw_dup) };
    if dirp.is_null() {
        let fd_err = std::io::Error::last_os_error();
        unsafe {
            libc::close(raw_dup);
        }
        return Err(fd_err);
    }
    let dir_stream = DirStream(dirp);
    let mut children = Vec::new();
    loop {
        unsafe {
            *libc::__errno_location() = 0;
        }
        let entry = unsafe { libc::readdir(dir_stream.0) };
        if entry.is_null() {
            let err_code = unsafe { *libc::__errno_location() };
            if err_code != 0 {
                return Err(std::io::Error::from_raw_os_error(err_code));
            }
            break;
        }
        let name_cstr = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
        if name_cstr.to_bytes() == b"." || name_cstr.to_bytes() == b".." {
            continue;
        }
        children.push(name_cstr.to_owned());
    }
    drop(dir_stream);

    for child_name in &children {
        remove_entry_at_cstr(child_fd.as_raw_fd(), child_name, root_dev, depth + 1)?;
    }
    drop(child_fd);

    unlinkat_ignore_enoent(parent_fd, c_name, libc::AT_REMOVEDIR)
}

fn remove_entry_at(parent_fd: RawFd, name: &str, root_dev: libc::dev_t) -> std::io::Result<bool> {
    let c_name = cstr_component(name)?;
    remove_entry_at_cstr(parent_fd, &c_name, root_dev, 0)
}

#[allow(clippy::too_many_arguments)]
fn ensure_subdir_nosymlink(
    parent_fd: RawFd,
    name: &str,
    uid: Option<u32>,
    gid: Option<u32>,
    mode: Option<libc::mode_t>,
    strict_chown: bool,
    enforce_existing_attrs: bool,
    expected_dev: Option<libc::dev_t>,
) -> std::io::Result<OwnedFd> {
    let c_name = cstr_component(name)?;
    let mk_rc = unsafe { libc::mkdirat(parent_fd, c_name.as_ptr(), 0o755) };
    let created = if mk_rc == 0 {
        true
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EEXIST) {
            false
        } else {
            return Err(err);
        }
    };
    let raw_fd = unsafe {
        libc::openat(
            parent_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing symlink or non-directory component '{name}': {err}"),
            ));
        }
        return Err(err);
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    if let Some(dev) = expected_dev {
        let st = fstat_fd(fd.as_raw_fd())?;
        if st.st_dev != dev {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing to cross mountpoint boundary at component '{name}' (expected st_dev={dev}, got st_dev={})",
                    st.st_dev
                ),
            ));
        }
    }
    if created || enforce_existing_attrs {
        fchown_fd(fd.as_raw_fd(), uid, gid, strict_chown)?;
        if let Some(m) = mode {
            fchmod_fd(fd.as_raw_fd(), m)?;
        }
    }
    Ok(fd)
}

/// Validates and creates `<rel>` beneath pinned `tree_fd` component-by-component with
/// `O_DIRECTORY | O_NOFOLLOW` so unprivileged guest processes can never swap any
/// component of a bind-mount source with a symlink. Intermediate structural directories
/// (unless themselves explicitly bound in `bound_set`) are enforced root-owned `0o755`;
/// only the leaf bind-mount directory is chowned to `owner_uid:owner_gid`.
fn prepare_scratch_bind_src_dir_at(
    tree_fd: RawFd,
    rel: &str,
    bound_set: &BTreeSet<String>,
    owner_uid: u32,
    owner_gid: u32,
    strict_chown: bool,
) -> std::io::Result<OwnedFd> {
    let clean = sanitize_relative_subpath(rel)?;
    let parts: Vec<&str> = clean.split('/').collect();
    let mut cur_fd: Option<OwnedFd> = None;
    let mut prefix = String::new();
    for (idx, part) in parts.iter().enumerate() {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(part);
        let parent_raw = cur_fd.as_ref().map_or(tree_fd, AsRawFd::as_raw_fd);
        let is_leaf = idx + 1 == parts.len();
        if is_leaf {
            cur_fd = Some(ensure_subdir_nosymlink(
                parent_raw,
                part,
                Some(owner_uid),
                Some(owner_gid),
                None,
                strict_chown,
                true,
                None,
            )?);
        } else if bound_set.contains(&prefix) {
            // An ancestor is itself an explicitly bound leaf directory; walk and pin via
            // O_DIRECTORY | O_NOFOLLOW without clobbering its leaf ownership.
            cur_fd = Some(ensure_subdir_nosymlink(
                parent_raw,
                part,
                Some(owner_uid),
                Some(owner_gid),
                None,
                strict_chown,
                false,
                None,
            )?);
        } else {
            let root_id = if strict_chown { Some(0) } else { None };
            cur_fd = Some(ensure_subdir_nosymlink(
                parent_raw,
                part,
                root_id,
                root_id,
                Some(0o755),
                strict_chown,
                true,
                None,
            )?);
        }
    }
    cur_fd.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "relative bind path resolved to empty components",
        )
    })
}

#[cfg(test)]
fn prepare_scratch_bind_src_dir(
    scratch_tree_root: &Path,
    rel: &str,
    bound_set: &BTreeSet<String>,
    owner_uid: u32,
    owner_gid: u32,
    strict_chown: bool,
) -> std::io::Result<OwnedFd> {
    let tree_fd = open_dir_nosymlink(scratch_tree_root)?;
    prepare_scratch_bind_src_dir_at(
        tree_fd.as_raw_fd(),
        rel,
        bound_set,
        owner_uid,
        owner_gid,
        strict_chown,
    )
}

/// Creates relative path `rel` and any missing ancestors below pinned `root_fd`
/// component-by-component using `mkdirat` + `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`,
/// returning an `OwnedFd` pinned to the final verified directory.
fn create_dir_all_owned_at(
    root_fd: RawFd,
    rel: &Path,
    uid: Option<u32>,
    gid: Option<u32>,
    strict_chown: bool,
    expected_dev: Option<libc::dev_t>,
) -> std::io::Result<OwnedFd> {
    let mut cur_fd: Option<OwnedFd> = None;
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(os) => {
                let name = os.to_str().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "non-UTF-8 directory component",
                    )
                })?;
                let parent_raw = cur_fd.as_ref().map_or(root_fd, AsRawFd::as_raw_fd);
                cur_fd = Some(ensure_subdir_nosymlink(
                    parent_raw,
                    name,
                    uid,
                    gid,
                    None,
                    strict_chown,
                    false,
                    expected_dev,
                )?);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("unsafe path component in '{}'", rel.display()),
                ));
            }
        }
    }
    match cur_fd {
        Some(fd) => Ok(fd),
        None => dup_fd_cloexec(root_fd),
    }
}

/// Creates directory `target` and any missing ancestors below `root` component-by-component
/// using `mkdirat` + `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`, rejecting any symlink or
/// non-dir component, chowning newly created directories to `uid:gid`, and returning an
/// `OwnedFd` pinned to the final verified directory.
#[cfg(test)]
fn create_dir_all_owned(
    target: &Path,
    root: &Path,
    uid: Option<u32>,
    gid: Option<u32>,
    strict_chown: bool,
) -> std::io::Result<OwnedFd> {
    let rel = target.strip_prefix(root).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "directory '{}' is outside expected root '{}'",
                target.display(),
                root.display()
            ),
        )
    })?;
    let root_fd = open_dir_nosymlink(root)?;
    create_dir_all_owned_at(root_fd.as_raw_fd(), rel, uid, gid, strict_chown, None)
}

fn set_fd_mtime_ns(fd: RawFd, mtime_ns: i64) -> std::io::Result<()> {
    let tv_sec = mtime_ns.div_euclid(1_000_000_000) as libc::time_t;
    let tv_nsec = mtime_ns.rem_euclid(1_000_000_000) as libc::c_long;
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec { tv_sec, tv_nsec },
    ];
    let rc = unsafe { libc::futimens(fd, times.as_ptr()) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn flush_block_device_native(device: &str) -> std::io::Result<()> {
    let dev_file = std::fs::File::open(device)?;
    let flush_rc = unsafe { libc::ioctl(dev_file.as_raw_fd(), BLKFLSBUF) };
    if flush_rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn mount_ext4_native(device: &str, mount_point: &str) -> std::io::Result<()> {
    use std::ffi::CString;

    let dev_c = CString::new(device)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid device"))?;
    let mnt_c = CString::new(mount_point).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid mount_point")
    })?;
    if !Path::new(mount_point).is_dir() {
        std::fs::create_dir_all(mount_point)?;
    }
    let mount_rc = unsafe {
        libc::mount(
            dev_c.as_ptr(),
            mnt_c.as_ptr(),
            c"ext4".as_ptr(),
            WORKSPACE_MOUNT_FLAGS,
            std::ptr::null(),
        )
    };
    if mount_rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn proc_self_fd_path(fd: RawFd) -> String {
    format!("/proc/self/fd/{fd}")
}

/// Performs a TOCTOU-free bind mount directly between two pinned directory file descriptors
/// via `/proc/self/fd/{fd}`, preventing any symlink-swap race after `openat(O_DIRECTORY|O_NOFOLLOW)`.
fn bind_mount_fds(src_fd: BorrowedFd<'_>, dst_fd: BorrowedFd<'_>) -> std::io::Result<()> {
    use std::ffi::CString;

    let src_c = CString::new(proc_self_fd_path(src_fd.as_raw_fd())).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid bind src fd")
    })?;
    let dst_c = CString::new(proc_self_fd_path(dst_fd.as_raw_fd())).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid bind dst fd")
    })?;
    let rc = unsafe {
        libc::mount(
            src_c.as_ptr(),
            dst_c.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Unmounts `target` (raw OS path bytes) with `umount2(target, UMOUNT_NOFOLLOW)` (NEVER
/// `MNT_DETACH`), trimming trailing slashes on non-root paths so the kernel never follows a leaf
/// symlink via `LOOKUP_FOLLOW`, and retrying `EBUSY` up to `UMOUNT_EBUSY_RETRIES` times with
/// `UMOUNT_EBUSY_RETRY_DELAY` between attempts.
fn umount2_with_retry(target: &[u8], tolerate_not_mounted: bool) -> std::io::Result<()> {
    use std::ffi::CString;

    if target.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid mount_point",
        ));
    }
    let norm_target = trim_trailing_slashes_bytes(target);
    let mnt_c = CString::new(norm_target).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid mount_point")
    })?;
    for attempt in 0..UMOUNT_EBUSY_RETRIES {
        let rc = unsafe { libc::umount2(mnt_c.as_ptr(), libc::UMOUNT_NOFOLLOW) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINVAL) | Some(libc::ENOENT) if tolerate_not_mounted => return Ok(()),
            Some(libc::EBUSY) if attempt + 1 < UMOUNT_EBUSY_RETRIES => {
                std::thread::sleep(UMOUNT_EBUSY_RETRY_DELAY);
                continue;
            }
            _ => return Err(err),
        }
    }
    Ok(())
}

fn open_dir_nosymlink_bytes(path: &[u8]) -> std::io::Result<OwnedFd> {
    use std::ffi::CString;

    if path.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "directory path must be non-empty",
        ));
    }
    let c_path = CString::new(path)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing symlink or non-directory mount root: {err}"),
            ));
        }
        return Err(err);
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

/// Validates that a submount leaf component is non-empty, not `.` or `..`, and contains neither
/// `/` nor NUL bytes. Works directly on raw OS path bytes.
fn validate_submount_leaf(leaf: &[u8]) -> std::io::Result<()> {
    if leaf.is_empty() || leaf == b"." || leaf == b".." || leaf.contains(&b'/') || leaf.contains(&0)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "unsafe or empty submount leaf component",
        ));
    }
    Ok(())
}

/// Constructs raw OS bytes for `/proc/self/fd/<parent_fd>/<leaf>` without lossy UTF-8 conversion.
fn build_proc_fd_leaf_path(parent_fd: RawFd, leaf: &[u8]) -> Vec<u8> {
    let prefix = format!("/proc/self/fd/{parent_fd}/");
    let mut out = Vec::with_capacity(prefix.len() + leaf.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(leaf);
    out
}

/// Verified parent directory FD and leaf component for a submount strictly beneath a workspace
/// mount point. Keeping `parent_fd` open across `umount2(..., UMOUNT_NOFOLLOW)` via
/// `/proc/self/fd/<parent_fd>/<leaf>` prevents intermediate-directory rename + symlink-swap
/// TOCTOU races without holding an open FD on the child mount itself (avoiding self-`EBUSY`).
struct PinnedSubmountTarget {
    parent_fd: OwnedFd,
    leaf: Vec<u8>,
}

impl PinnedSubmountTarget {
    fn proc_fd_umount_target(&self) -> Vec<u8> {
        build_proc_fd_leaf_path(self.parent_fd.as_raw_fd(), &self.leaf)
    }
}

/// Handle returned by a submount verifier/pinner to keep the pinned parent directory FD open
/// across all `EBUSY` retries in `umount2_with_retry`, then drop it immediately afterward.
enum SubmountUmountTarget {
    Pinned(PinnedSubmountTarget),
    #[cfg(test)]
    SyntheticPath(Vec<u8>),
}

impl SubmountUmountTarget {
    fn umount_path_bytes(&self) -> Vec<u8> {
        match self {
            Self::Pinned(p) => p.proc_fd_umount_target(),
            #[cfg(test)]
            Self::SyntheticPath(p) => p.clone(),
        }
    }
}

/// Verifies that `submount` is strictly beneath `mount_point`, pins the immediate parent
/// directory FD by walking `mount_point` and all intermediate components (EXCEPT the final
/// `<leaf>`) via `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` (closing ancestor
/// FDs as it advances), and verifies `<leaf>` is a real directory (`S_ISDIR`) via
/// `fstatat(parent_fd, leaf, AT_SYMLINK_NOFOLLOW)` without opening `<leaf>` itself.
///
/// Works directly on raw OS path bytes (`&[u8]`) so non-UTF-8, `\r`, and `\x0c` bytes are
/// preserved while empty, `.`, `..`, `/`, and NUL-containing components are rejected.
fn pin_submount_parent_nosymlink(
    mount_point: &[u8],
    submount: &[u8],
) -> std::io::Result<PinnedSubmountTarget> {
    use std::ffi::CString;

    if mount_point.is_empty()
        || submount.is_empty()
        || mount_point.contains(&0)
        || submount.contains(&0)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "mount_point and submount must be non-empty and NUL-free",
        ));
    }

    let norm_root = trim_trailing_slashes_bytes(mount_point);
    let norm_sub = trim_trailing_slashes_bytes(submount);
    if norm_root.is_empty() || norm_sub.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "mount_point and submount must be non-empty",
        ));
    }

    let rel = if norm_root == b"/" {
        norm_sub.strip_prefix(b"/").ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "submount is not strictly beneath mount_point",
            )
        })?
    } else {
        let rest = norm_sub.strip_prefix(norm_root).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "submount is not strictly beneath mount_point",
            )
        })?;
        rest.strip_prefix(b"/").ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "submount is not strictly beneath mount_point",
            )
        })?
    };

    if rel.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "submount must be strictly beneath mount_point",
        ));
    }

    let mut components = Vec::new();
    for comp in rel.split(|&b| b == b'/') {
        validate_submount_leaf(comp)?;
        let c_comp = CString::new(comp).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "submount component contains NUL",
            )
        })?;
        components.push(c_comp);
    }

    let (leaf_c, intermediate_parents) = components.split_last().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "submount must be strictly beneath mount_point",
        )
    })?;
    validate_submount_leaf(leaf_c.as_bytes())?;

    let mut parent_fd = open_dir_nosymlink_bytes(norm_root)?;
    for c_comp in intermediate_parents {
        let raw_fd = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                c_comp.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing symlink or non-directory submount component: {err}"),
                ));
            }
            return Err(err);
        }
        // Replacing `parent_fd` immediately closes the previous ancestor FD so only the
        // immediate parent of `<leaf>` remains pinned.
        parent_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    }

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let stat_rc = unsafe {
        libc::fstatat(
            parent_fd.as_raw_fd(),
            leaf_c.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if stat_rc < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing symlink or non-directory submount leaf: {err}"),
            ));
        }
        return Err(err);
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing symlink or non-directory submount leaf",
        ));
    }

    Ok(PinnedSubmountTarget {
        parent_fd,
        leaf: leaf_c.as_bytes().to_vec(),
    })
}

fn verify_submount_path_nosymlink(
    mount_point: &[u8],
    submount: &[u8],
) -> std::io::Result<SubmountUmountTarget> {
    pin_submount_parent_nosymlink(mount_point, submount).map(SubmountUmountTarget::Pinned)
}

/// Pins `submount`'s verified parent directory FD beneath `mount_point` via `verify_fn`, invokes
/// `umount_fn` on `/proc/self/fd/<parent_fd>/<leaf>` while keeping `parent_fd` open across all
/// `EBUSY` retries, and drops `parent_fd` immediately afterward (before primary `/workspace` unmount).
fn umount_submount_under_with_verifier<FVerify, FUmount>(
    mount_point: &[u8],
    submount: &[u8],
    tolerate_not_mounted: bool,
    mut verify_fn: FVerify,
    mut umount_fn: FUmount,
) -> std::io::Result<()>
where
    FVerify: FnMut(&[u8], &[u8]) -> std::io::Result<SubmountUmountTarget>,
    FUmount: FnMut(&[u8], bool) -> std::io::Result<()>,
{
    match verify_fn(mount_point, submount) {
        Ok(pinned) => {
            let target = pinned.umount_path_bytes();
            let res = umount_fn(&target, tolerate_not_mounted);
            // Explicitly drop `pinned` (closing `parent_fd`) immediately after `umount2` completes
            // so a subsequent primary `/workspace` unmount never encounters `EBUSY`.
            drop(pinned);
            res
        }
        Err(e) if tolerate_not_mounted && e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        Err(e) => Err(e),
    }
}

fn umount_submount_under_with_retry(
    mount_point: &[u8],
    submount: &[u8],
    tolerate_not_mounted: bool,
) -> std::io::Result<()> {
    umount_submount_under_with_verifier(
        mount_point,
        submount,
        tolerate_not_mounted,
        verify_submount_path_nosymlink,
        umount2_with_retry,
    )
}

/// Deduplicates and sorts raw bind-mount path bytes in strict descending byte-length order so
/// nested child mounts are always unmounted before parent mounts.
fn sort_bind_mounts_for_unmount_bytes(bind_mounts: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let unique: BTreeSet<&[u8]> = bind_mounts.iter().map(Vec::as_slice).collect();
    let mut ordered: Vec<Vec<u8>> = unique.into_iter().map(|p| p.to_vec()).collect();
    ordered.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));
    ordered
}

#[cfg(test)]
fn sort_bind_mounts_for_unmount(bind_mounts: &[String]) -> Vec<String> {
    let raw: Vec<Vec<u8>> = bind_mounts.iter().map(|s| s.as_bytes().to_vec()).collect();
    sort_bind_mounts_for_unmount_bytes(&raw)
        .into_iter()
        .map(|b| String::from_utf8(b).expect("test bind mount paths are valid UTF-8"))
        .collect()
}

fn trim_trailing_slashes_bytes(path: &[u8]) -> &[u8] {
    let mut end = path.len();
    while end > 1 && path[end - 1] == b'/' {
        end -= 1;
    }
    &path[..end]
}

/// Decodes kernel octal escape sequences (such as `\040`, `\011`, `\012`, `\134`) in mount point
/// paths from `/proc/self/mountinfo` directly into raw OS path bytes without lossy UTF-8 decoding.
pub fn unescape_mountinfo_path_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\'
            && i + 3 < raw.len()
            && (b'0'..=b'3').contains(&raw[i + 1])
            && (b'0'..=b'7').contains(&raw[i + 2])
            && (b'0'..=b'7').contains(&raw[i + 3])
        {
            let val = ((raw[i + 1] - b'0') << 6) | ((raw[i + 2] - b'0') << 3) | (raw[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

/// Decodes kernel octal escape sequences in mount point paths from `/proc/self/mountinfo`.
pub fn unescape_mountinfo_path(raw: &str) -> String {
    String::from_utf8_lossy(&unescape_mountinfo_path_bytes(raw.as_bytes())).into_owned()
}

/// Extracts and octal-unescapes the mount-point path (field index 4) from a single
/// `/proc/self/mountinfo` line.
///
/// Linux `show_mountinfo` separates fields strictly with ASCII space (`b' '`) and octal-escapes
/// `' '`, `'\t'`, `'\n'`, and `'\\'`, leaving `\r`, `\x0c`, and non-UTF-8 bytes (`0x80..=0xff`)
/// verbatim. Splitting strictly on `b' '` preserves those raw bytes without truncation.
pub fn parse_mountinfo_line_mount_point_bytes(line: &[u8]) -> Option<Vec<u8>> {
    let mp_raw = line.split(|&b| b == b' ').nth(4)?;
    if mp_raw.is_empty() {
        return None;
    }
    Some(unescape_mountinfo_path_bytes(mp_raw))
}

/// Returns `true` if raw `/proc/self/mountinfo` bytes contain a mount entry matching `target`
/// (ignoring trailing slashes except for `/`), safely handling raw `\r`, `\x0c`, and non-UTF-8
/// bytes anywhere in the mountinfo table.
pub fn mountinfo_contains_mount_point_bytes(mountinfo: &[u8], target: &[u8]) -> bool {
    let norm_target = trim_trailing_slashes_bytes(target);
    if norm_target.is_empty() {
        return false;
    }
    for line in mountinfo.split(|&b| b == b'\n') {
        if let Some(unescaped) = parse_mountinfo_line_mount_point_bytes(line) {
            let norm_mp = trim_trailing_slashes_bytes(&unescaped);
            if norm_mp == norm_target {
                return true;
            }
        }
    }
    false
}

/// Discovers all live submounts strictly beneath `mount_point` from raw `/proc/self/mountinfo`
/// bytes, returning deduplicated raw OS path bytes in strict descending byte-length order (most
/// nested first).
fn discover_submounts_under_from_mountinfo_bytes(
    mountinfo: &[u8],
    mount_point: &[u8],
) -> Vec<Vec<u8>> {
    let norm_root = trim_trailing_slashes_bytes(mount_point);
    if norm_root.is_empty() {
        return Vec::new();
    }
    let mut prefix = Vec::with_capacity(norm_root.len() + 1);
    prefix.extend_from_slice(norm_root);
    if norm_root != b"/" {
        prefix.push(b'/');
    }
    let mut found: BTreeSet<Vec<u8>> = BTreeSet::new();
    for line in mountinfo.split(|&b| b == b'\n') {
        if let Some(unescaped) = parse_mountinfo_line_mount_point_bytes(line) {
            let norm_mp = trim_trailing_slashes_bytes(&unescaped);
            if norm_mp != norm_root && norm_mp.starts_with(&prefix) {
                found.insert(norm_mp.to_vec());
            }
        }
    }
    let mut ordered: Vec<Vec<u8>> = found.into_iter().collect();
    ordered.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));
    ordered
}

/// Reads `/proc/self/mountinfo` and returns `Some(live_submounts)` strictly beneath `mount_point`
/// whenever mountinfo is readable, or `None` only when `/proc/self/mountinfo` is unreadable.
fn discover_live_submounts_under(mount_point: &str) -> Option<Vec<Vec<u8>>> {
    let content = std::fs::read("/proc/self/mountinfo").ok()?;
    Some(discover_submounts_under_from_mountinfo_bytes(
        &content,
        mount_point.as_bytes(),
    ))
}

/// Selects bind-mount paths to unmount in strict descending byte-length order.
///
/// When `/proc/self/mountinfo` is readable (`Some(live)`), returns ONLY those live submounts so
/// stale `tracked` paths (which an unprivileged guest could have replaced with symlinks after
/// relocating a bind mount) are never passed to `umount2`. Falls back to `tracked` ONLY when
/// `/proc/self/mountinfo` is unavailable (`None`).
fn select_bind_mounts_for_unmount_bytes(
    tracked: &[Vec<u8>],
    live_submounts: Option<&[Vec<u8>]>,
) -> Vec<Vec<u8>> {
    match live_submounts {
        Some(live) => sort_bind_mounts_for_unmount_bytes(live),
        None => sort_bind_mounts_for_unmount_bytes(tracked),
    }
}

/// Unmounts any partial mounts created during `PrepareDualWorkspace` rollback and updates
/// `DUAL_WORKSPACE_STATE` so a subsequent `HandoffDualWorkspace` never dead-ends against an
/// already-unmounted `/workspace`.
fn rollback_dual_workspace_mounts_with<FVerify, FUmount>(
    mount_point: &str,
    scratch_mount_point: Option<&str>,
    bind_mounts: &[Vec<u8>],
    live_submounts: Option<&[Vec<u8>]>,
    mut verify_submount_fn: FVerify,
    mut umount_fn: FUmount,
) where
    FVerify: FnMut(&[u8], &[u8]) -> std::io::Result<SubmountUmountTarget>,
    FUmount: FnMut(&[u8], bool) -> std::io::Result<()>,
{
    let mut failed_binds = Vec::new();
    for b in select_bind_mounts_for_unmount_bytes(bind_mounts, live_submounts) {
        if umount_submount_under_with_verifier(
            mount_point.as_bytes(),
            &b,
            true,
            &mut verify_submount_fn,
            &mut umount_fn,
        )
        .is_err()
        {
            failed_binds.push(b);
        }
    }
    let scratch_still_mounted = match scratch_mount_point {
        Some(s) => umount_fn(s.as_bytes(), true).is_err(),
        None => false,
    };
    let primary_unmounted = umount_fn(mount_point.as_bytes(), true).is_ok();
    if let Ok(mut state) = DUAL_WORKSPACE_STATE.lock() {
        state.active_bind_mounts = failed_binds;
        state.env_redirects.clear();
        state.active_scratch_mount_point = if scratch_still_mounted {
            scratch_mount_point.map(str::to_string)
        } else {
            None
        };
        if primary_unmounted {
            state.active_mount_point = None;
            state.last_handed_off_mount_point = Some(mount_point.to_string());
        } else {
            state.active_mount_point = Some(mount_point.to_string());
            state.last_handed_off_mount_point = None;
        }
    }
}

fn create_scratch_env_dirs_pinned(
    scratch_mount_point: &str,
    uid: u32,
    gid: u32,
    strict_chown: bool,
) -> std::io::Result<(BTreeMap<String, String>, OwnedFd)> {
    let scratch_root = Path::new(scratch_mount_point);
    // Keep `scratch_root`, `env`, and `tree` root-owned 0o755 so unprivileged guest
    // processes cannot replace `env`, `tree`, or their direct children with symlinks.
    // Only the leaf cache directories under `env/` are chowned to `uid:gid`.
    let scratch_fd = open_dir_nosymlink(scratch_root)?;
    let root_id = if strict_chown { Some(0) } else { None };
    fchown_fd(scratch_fd.as_raw_fd(), root_id, root_id, strict_chown)?;
    fchmod_fd(scratch_fd.as_raw_fd(), 0o755)?;

    let env_fd = ensure_subdir_nosymlink(
        scratch_fd.as_raw_fd(),
        "env",
        root_id,
        root_id,
        Some(0o755),
        strict_chown,
        true,
        None,
    )?;
    let tree_fd = ensure_subdir_nosymlink(
        scratch_fd.as_raw_fd(),
        "tree",
        root_id,
        root_id,
        Some(0o755),
        strict_chown,
        true,
        None,
    )?;

    let env_redirects = build_scratch_env_redirects(scratch_mount_point);
    for &(_env_var, subdir) in SCRATCH_ENV_REDIRECTS {
        let _leaf_fd = ensure_subdir_nosymlink(
            env_fd.as_raw_fd(),
            subdir,
            Some(uid),
            Some(gid),
            None,
            strict_chown,
            true,
            None,
        )?;
    }
    Ok((env_redirects, tree_fd))
}

#[cfg(test)]
fn create_scratch_env_dirs(
    scratch_mount_point: &str,
    uid: u32,
    gid: u32,
    strict_chown: bool,
) -> std::io::Result<BTreeMap<String, String>> {
    create_scratch_env_dirs_pinned(scratch_mount_point, uid, gid, strict_chown)
        .map(|(env_redirects, _tree_fd)| env_redirects)
}

#[allow(clippy::too_many_arguments)]
fn prepare_dual_workspace_binds_with<FBind>(
    workspace_fd: RawFd,
    scratch_tree_fd: RawFd,
    workspace_root: &Path,
    resolved_binds: &[String],
    owner_uid: u32,
    owner_gid: u32,
    strict_chown: bool,
    active_bind_mounts: &mut Vec<String>,
    mut bind_fn: FBind,
) -> std::io::Result<()>
where
    FBind: FnMut(BorrowedFd<'_>, BorrowedFd<'_>) -> std::io::Result<()>,
{
    let bound_set: BTreeSet<String> = resolved_binds.iter().cloned().collect();
    for rel in resolved_binds {
        let src_fd = prepare_scratch_bind_src_dir_at(
            scratch_tree_fd,
            rel,
            &bound_set,
            owner_uid,
            owner_gid,
            strict_chown,
        )?;
        let dst_fd = create_dir_all_owned_at(
            workspace_fd,
            Path::new(rel),
            Some(owner_uid),
            Some(owner_gid),
            strict_chown,
            None,
        )?;
        fchown_fd(
            dst_fd.as_raw_fd(),
            Some(owner_uid),
            Some(owner_gid),
            strict_chown,
        )?;
        bind_fn(src_fd.as_fd(), dst_fd.as_fd())?;
        drop(dst_fd);
        drop(src_fd);
        active_bind_mounts.push(workspace_root.join(rel).to_string_lossy().into_owned());
    }
    Ok(())
}

/// Steps the guest kernel wallclock (`CLOCK_REALTIME`) to match host UTC nanoseconds when
/// restoring a Firecracker snapshot template or cross-node checkpoint. Without this, restored
/// VMs inherit the frozen wallclock from snapshot creation time, causing incremental build
/// systems (`cargo`, `make`, `tsc`) to see newly edited files as older than cached artifacts.
fn sync_guest_clock_realtime(host_unix_time_ns: Option<i64>) {
    let Some(ns) = host_unix_time_ns else {
        return;
    };
    if ns <= 0 {
        return;
    }
    let ts = libc::timespec {
        tv_sec: (ns / 1_000_000_000) as libc::time_t,
        tv_nsec: (ns % 1_000_000_000) as libc::c_long,
    };
    // SAFETY: `ts` is a valid initialized `libc::timespec` pointer; failure (e.g. non-root) is non-fatal.
    unsafe {
        let _ = libc::clock_settime(libc::CLOCK_REALTIME, &ts);
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_dual_workspace_native(
    source_device: &str,
    scratch_device: Option<&str>,
    mount_point: &str,
    scratch_mount_point: &str,
    bind_dirs: &[String],
    auto_detect_bind_dirs: bool,
    flush_block_cache: bool,
    uid: Option<u32>,
    gid: Option<u32>,
) -> std::io::Result<(Vec<String>, BTreeMap<String, String>)> {
    if source_device.is_empty() || source_device.contains('\0') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid source_device",
        ));
    }
    if mount_point.is_empty() || mount_point.contains('\0') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid mount_point",
        ));
    }

    // Validate all explicit bind_dirs up front before touching kernel mounts.
    for raw in bind_dirs {
        sanitize_relative_subpath(raw)?;
    }

    // Clean up any stale mounts (including relocated bind mounts discovered from
    // `/proc/self/mountinfo`) left over from a prior attach on this VM slot, or a
    // pre-overlay Source mount performed before `PrepareDualWorkspace`.
    let prev_binds = DUAL_WORKSPACE_STATE
        .lock()
        .map(|s| s.active_bind_mounts.clone())
        .unwrap_or_default();
    let live_stale_submounts = discover_live_submounts_under(mount_point);
    for stale_bind in
        select_bind_mounts_for_unmount_bytes(&prev_binds, live_stale_submounts.as_deref())
    {
        umount_submount_under_with_retry(mount_point.as_bytes(), &stale_bind, true)?;
    }
    if scratch_device.is_some() {
        umount2_with_retry(scratch_mount_point.as_bytes(), true)?;
    }
    if is_separate_mount(mount_point).unwrap_or(false) {
        // Flush any dirty pages (e.g. from pre-bind `ApplyOverlay` writes on `/dev/vdb`)
        // before cleanly unmounting and flushing block caches so zero writes are lost and
        // `/workspace` is never double-mounted.
        sync_workspace_native(mount_point)?;
    }
    umount2_with_retry(mount_point.as_bytes(), true)?;
    if let Ok(mut state) = DUAL_WORKSPACE_STATE.lock() {
        state.active_mount_point = None;
        state.active_scratch_mount_point = None;
        state.active_bind_mounts.clear();
        state.env_redirects.clear();
        state.last_handed_off_mount_point = Some(mount_point.to_string());
    }

    if flush_block_cache {
        flush_block_device_native(source_device)?;
        if let Some(sdev) = scratch_device {
            flush_block_device_native(sdev)?;
        }
    }

    mount_ext4_native(source_device, mount_point)?;
    if let Ok(mut last) = SINGLE_WORKSPACE_LAST_HANDED_OFF.lock()
        && last.as_deref() == Some(normalize_mount_point_str(mount_point))
    {
        *last = None;
    }

    let owner_uid = uid.unwrap_or(1000);
    let owner_gid = gid.unwrap_or(owner_uid);
    let mut active_bind_mounts = Vec::new();
    let mut env_redirects = BTreeMap::new();

    if let Some(sdev) = scratch_device {
        if let Err(err) = mount_ext4_native(sdev, scratch_mount_point) {
            rollback_dual_workspace_mounts_with(
                mount_point,
                None,
                &[],
                Some(&[]),
                verify_submount_path_nosymlink,
                umount2_with_retry,
            );
            return Err(err);
        }
        let setup_res = (|| -> std::io::Result<()> {
            let (redirects, tree_fd) =
                create_scratch_env_dirs_pinned(scratch_mount_point, owner_uid, owner_gid, true)?;
            env_redirects = redirects;
            let workspace_root = Path::new(mount_point);
            let workspace_fd = open_dir_nosymlink(workspace_root)?;
            let resolved_binds =
                resolve_bind_dirs(workspace_root, bind_dirs, auto_detect_bind_dirs)?;
            prepare_dual_workspace_binds_with(
                workspace_fd.as_raw_fd(),
                tree_fd.as_raw_fd(),
                workspace_root,
                &resolved_binds,
                owner_uid,
                owner_gid,
                true,
                &mut active_bind_mounts,
                bind_mount_fds,
            )
        })();
        if let Err(err) = setup_res {
            let live_rollback = discover_live_submounts_under(mount_point);
            let active_bind_bytes: Vec<Vec<u8>> = active_bind_mounts
                .iter()
                .map(|s| s.as_bytes().to_vec())
                .collect();
            rollback_dual_workspace_mounts_with(
                mount_point,
                Some(scratch_mount_point),
                &active_bind_bytes,
                live_rollback.as_deref(),
                verify_submount_path_nosymlink,
                umount2_with_retry,
            );
            return Err(err);
        }
    }

    if let Ok(mut state) = DUAL_WORKSPACE_STATE.lock() {
        state.active_mount_point = Some(mount_point.to_string());
        state.active_scratch_mount_point = scratch_device.map(|_| scratch_mount_point.to_string());
        state.active_bind_mounts = active_bind_mounts
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect();
        state.env_redirects = env_redirects.clone();
        state.last_handed_off_mount_point = None;
    }

    Ok((active_bind_mounts, env_redirects))
}

const MAX_OVERLAY_TMP_RETRIES: usize = 64;

fn overlay_tmp_nonce(seq: u64) -> u64 {
    let mut bytes = [0u8; 8];
    let rc = unsafe {
        libc::getrandom(
            bytes.as_mut_ptr().cast::<libc::c_void>(),
            bytes.len(),
            libc::GRND_NONBLOCK,
        )
    };
    if rc == bytes.len() as isize {
        return u64::from_ne_bytes(bytes);
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    nanos ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

fn create_unique_overlay_tmp<T, FName, FCreate>(
    mut next_name: FName,
    mut create: FCreate,
) -> std::io::Result<(std::ffi::CString, T)>
where
    FName: FnMut(usize) -> String,
    FCreate: FnMut(&std::ffi::CStr) -> std::io::Result<T>,
{
    for attempt in 0..MAX_OVERLAY_TMP_RETRIES {
        let c_tmp = std::ffi::CString::new(next_name(attempt)).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid tmp filename")
        })?;
        match create(&c_tmp) {
            Ok(val) => return Ok((c_tmp, val)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!(
            "failed to allocate unique overlay temp entry after {MAX_OVERLAY_TMP_RETRIES} attempts"
        ),
    ))
}

fn apply_overlay_native(
    root: &Path,
    deleted_subtrees: &[String],
    upserts: &[GuestOverlayUpsert],
    uid: Option<u32>,
    gid: Option<u32>,
    strict_chown: bool,
) -> std::io::Result<(usize, usize)> {
    use std::ffi::CString;
    use std::io::Write;

    static OVERLAY_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    let root_fd = open_dir_nosymlink(root)?;
    let root_dev = fstat_fd(root_fd.as_raw_fd())?.st_dev;

    // Validate all paths up front before mutating the filesystem.
    let mut sanitized_deletes = Vec::with_capacity(deleted_subtrees.len());
    for raw in deleted_subtrees {
        sanitized_deletes.push(sanitize_relative_subpath(raw)?);
    }
    let mut sanitized_upserts: Vec<(String, &GuestOverlayUpsertKind)> =
        Vec::with_capacity(upserts.len());
    for item in upserts {
        let rel = sanitize_relative_subpath(&item.path)?;
        if let GuestOverlayUpsertKind::Symlink { ref target } = item.kind
            && (target.is_empty() || target.contains('\0'))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid symlink target for '{}'", item.path),
            ));
        }
        sanitized_upserts.push((rel, &item.kind));
    }

    // Step 1: Execute deleted_subtrees first via FD-pinned traversal and unlinkat, refusing to
    // cross any mountpoint boundary (`st_dev != root_dev`).
    let mut deleted_count = 0usize;
    for rel in &sanitized_deletes {
        let (parent_rel, leaf) = split_rel_parent_leaf(rel);
        if let Some(parent_fd) =
            open_existing_dir_nosymlink_at(root_fd.as_raw_fd(), parent_rel, Some(root_dev))?
            && remove_entry_at(parent_fd.as_raw_fd(), leaf, root_dev)?
        {
            deleted_count += 1;
        }
    }

    // Step 2: Apply upserts with directories strictly before children, pinning every parent FD
    // and using exclusively *at / FD-based syscalls so symlink swaps cannot escape `root_fd`
    // and mountpoint boundaries (`st_dev != root_dev`) are never crossed.
    sanitized_upserts.sort_by(|(pa, ka), (pb, kb)| {
        let rank_a = match ka {
            GuestOverlayUpsertKind::Dir { .. } => 0u8,
            GuestOverlayUpsertKind::File { .. } | GuestOverlayUpsertKind::Symlink { .. } => 1u8,
        };
        let rank_b = match kb {
            GuestOverlayUpsertKind::Dir { .. } => 0u8,
            GuestOverlayUpsertKind::File { .. } | GuestOverlayUpsertKind::Symlink { .. } => 1u8,
        };
        rank_a
            .cmp(&rank_b)
            .then_with(|| pa.len().cmp(&pb.len()))
            .then_with(|| pa.cmp(pb))
    });

    let pid = std::process::id();
    let mut upserted_count = 0usize;
    for (rel, kind) in sanitized_upserts {
        let (parent_rel, leaf) = split_rel_parent_leaf(&rel);
        let parent_fd = create_dir_all_owned_at(
            root_fd.as_raw_fd(),
            Path::new(parent_rel),
            uid,
            gid,
            strict_chown,
            Some(root_dev),
        )?;
        let c_leaf = cstr_component(leaf)?;
        match kind {
            GuestOverlayUpsertKind::Dir { mode } => {
                if let Some(st) = fstatat_nofollow(parent_fd.as_raw_fd(), &c_leaf)?
                    && (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
                {
                    unlinkat_ignore_enoent(parent_fd.as_raw_fd(), &c_leaf, 0)?;
                }
                let _dir_fd = ensure_subdir_nosymlink(
                    parent_fd.as_raw_fd(),
                    leaf,
                    uid,
                    gid,
                    mode.map(|m| (m & 0o777) as libc::mode_t),
                    strict_chown,
                    true,
                    Some(root_dev),
                )?;
                upserted_count += 1;
            }
            GuestOverlayUpsertKind::File {
                data_b64,
                mode,
                mtime_ns,
            } => {
                let bytes = BASE64.decode(data_b64).map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("invalid base64 payload for '{rel}': {e}"),
                    )
                })?;
                if let Some(st) = fstatat_nofollow(parent_fd.as_raw_fd(), &c_leaf)?
                    && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
                {
                    remove_entry_at_cstr(parent_fd.as_raw_fd(), &c_leaf, root_dev, 0)?;
                }
                let create_mode: libc::mode_t = if mode.is_some() { 0o600 } else { 0o666 };
                let (c_tmp, mut file) = create_unique_overlay_tmp(
                    |_| {
                        let seq = OVERLAY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                        let nonce = overlay_tmp_nonce(seq);
                        format!(".kelson-ovl-{pid}-{seq}-{nonce:016x}.tmp")
                    },
                    |c_name| openat_create_new_file(parent_fd.as_raw_fd(), c_name, create_mode),
                )?;
                let write_res = (|| -> std::io::Result<()> {
                    file.write_all(&bytes)?;
                    fchown_fd(file.as_raw_fd(), uid, gid, strict_chown)?;
                    if let Some(m) = mode {
                        fchmod_fd(file.as_raw_fd(), (*m & 0o777) as libc::mode_t)?;
                    }
                    if let Some(ns) = mtime_ns {
                        set_fd_mtime_ns(file.as_raw_fd(), *ns)?;
                    }
                    drop(file);
                    renameat_fd(
                        parent_fd.as_raw_fd(),
                        &c_tmp,
                        parent_fd.as_raw_fd(),
                        &c_leaf,
                    )?;
                    Ok(())
                })();
                if let Err(err) = write_res {
                    let _ = unlinkat_ignore_enoent(parent_fd.as_raw_fd(), &c_tmp, 0);
                    return Err(err);
                }
                upserted_count += 1;
            }
            GuestOverlayUpsertKind::Symlink {
                target: link_target,
            } => {
                let c_link_target = CString::new(link_target.as_str()).map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid symlink target for '{rel}'"),
                    )
                })?;
                if let Some(st) = fstatat_nofollow(parent_fd.as_raw_fd(), &c_leaf)?
                    && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
                {
                    remove_entry_at_cstr(parent_fd.as_raw_fd(), &c_leaf, root_dev, 0)?;
                }
                let (c_tmp, ()) = create_unique_overlay_tmp(
                    |_| {
                        let seq = OVERLAY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                        let nonce = overlay_tmp_nonce(seq);
                        format!(".kelson-ovl-{pid}-{seq}-{nonce:016x}.tmp")
                    },
                    |c_name| symlinkat_fd(&c_link_target, parent_fd.as_raw_fd(), c_name),
                )?;
                let link_res = (|| -> std::io::Result<()> {
                    fchownat_nofollow(parent_fd.as_raw_fd(), &c_tmp, uid, gid, strict_chown)?;
                    renameat_fd(
                        parent_fd.as_raw_fd(),
                        &c_tmp,
                        parent_fd.as_raw_fd(),
                        &c_leaf,
                    )?;
                    Ok(())
                })();
                if let Err(err) = link_res {
                    let _ = unlinkat_ignore_enoent(parent_fd.as_raw_fd(), &c_tmp, 0);
                    return Err(err);
                }
                upserted_count += 1;
            }
        }
    }

    Ok((deleted_count, upserted_count))
}

fn path_references_mount(path_str: &str, mount_prefixes: &[String]) -> bool {
    let trimmed = path_str.trim();
    if trimmed.is_empty() {
        return false;
    }
    let clean = trimmed.strip_suffix(" (deleted)").unwrap_or(trimmed);
    for raw_prefix in mount_prefixes {
        let prefix = raw_prefix.trim_end_matches('/');
        if prefix.is_empty() {
            continue;
        }
        if clean == prefix {
            return true;
        }
        if let Some(rest) = clean.strip_prefix(prefix)
            && rest.starts_with('/')
        {
            return true;
        }
    }
    false
}

fn extract_maps_pathname(line: &str) -> Option<&str> {
    let mut rest = line.trim_start_matches([' ', '\t']);
    for _ in 0..5 {
        let end = rest.find([' ', '\t'])?;
        rest = rest[end..].trim_start_matches([' ', '\t']);
    }
    let trimmed = rest.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn maps_line_references_mount(line: &str, mount_prefixes: &[String]) -> bool {
    extract_maps_pathname(line).is_some_and(|p| path_references_mount(p, mount_prefixes))
}

/// Scans `proc_root` (`/proc`) for PIDs (`pid > 1`, excluding `self_pid`) holding references
/// to any prefix in `mount_prefixes` via `cwd`, `root`, `fd/*`, or `maps`.
fn find_straggler_pids_in_proc(
    proc_root: &Path,
    self_pid: u32,
    mount_prefixes: &[String],
) -> Vec<i32> {
    if mount_prefixes.is_empty() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut pids = BTreeSet::new();
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid_u32) = name_str.parse::<u32>() else {
            continue;
        };
        if pid_u32 <= 1 || pid_u32 == self_pid {
            continue;
        }
        let Ok(pid_i32) = i32::try_from(pid_u32) else {
            continue;
        };
        let pdir = entry.path();
        let mut matched = false;
        for link_name in ["cwd", "root"] {
            if let Ok(target) = std::fs::read_link(pdir.join(link_name))
                && path_references_mount(&target.to_string_lossy(), mount_prefixes)
            {
                matched = true;
                break;
            }
        }
        if !matched && let Ok(fds) = std::fs::read_dir(pdir.join("fd")) {
            for fd_entry in fds.flatten() {
                if let Ok(target) = std::fs::read_link(fd_entry.path())
                    && path_references_mount(&target.to_string_lossy(), mount_prefixes)
                {
                    matched = true;
                    break;
                }
            }
        }
        if !matched && let Ok(maps_raw) = std::fs::read(pdir.join("maps")) {
            let maps = String::from_utf8_lossy(&maps_raw);
            for line in maps.lines() {
                if maps_line_references_mount(line, mount_prefixes) {
                    matched = true;
                    break;
                }
            }
        }
        if matched {
            pids.insert(pid_i32);
        }
    }
    pids.into_iter().collect()
}

fn reap_zombies_nonblocking() {
    reap_zombies_if_idle();
}

fn kill_stragglers_for_mounts(mount_prefixes: &[String], grace_ms: u64) -> usize {
    let self_pid = std::process::id();
    let proc_root = Path::new("/proc");
    let initial = find_straggler_pids_in_proc(proc_root, self_pid, mount_prefixes);
    let mut signaled: BTreeSet<i32> = BTreeSet::new();

    if !initial.is_empty() {
        for &pid in &initial {
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            signaled.insert(pid);
        }

        let deadline = Instant::now() + Duration::from_millis(grace_ms);
        while Instant::now() < deadline {
            reap_zombies_nonblocking();
            let remaining = find_straggler_pids_in_proc(proc_root, self_pid, mount_prefixes);
            if remaining.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        let survivors = find_straggler_pids_in_proc(proc_root, self_pid, mount_prefixes);
        for &pid in &survivors {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
            signaled.insert(pid);
        }
        if !survivors.is_empty() {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    reap_zombies_nonblocking();
    signaled.len()
}

#[cfg(test)]
fn handoff_dual_workspace_unmount_with<FMounted, FSync, FUmount>(
    mount_point: &str,
    effective_scratch: Option<&str>,
    tracked_binds: &[String],
    is_mounted_fn: FMounted,
    sync_fn: FSync,
    mut umount_fn: FUmount,
) -> std::io::Result<usize>
where
    FMounted: FnMut(&str) -> std::io::Result<bool>,
    FSync: FnMut(&str) -> std::io::Result<()>,
    FUmount: FnMut(&str, bool) -> std::io::Result<()>,
{
    let tracked_bytes: Vec<Vec<u8>> = tracked_binds
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
    handoff_dual_workspace_unmount_with_submounts(
        mount_point,
        effective_scratch,
        &tracked_bytes,
        None,
        is_mounted_fn,
        sync_fn,
        |_, sub| {
            Ok(SubmountUmountTarget::SyntheticPath(
                trim_trailing_slashes_bytes(sub).to_vec(),
            ))
        },
        |mp_bytes, tol| {
            let mp_str = std::str::from_utf8(mp_bytes).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "non-utf8 path in test")
            })?;
            umount_fn(mp_str, tol)
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn handoff_dual_workspace_unmount_with_submounts<FMounted, FSync, FVerify, FUmount>(
    mount_point: &str,
    effective_scratch: Option<&str>,
    tracked_binds: &[Vec<u8>],
    live_submounts: Option<&[Vec<u8>]>,
    mut is_mounted_fn: FMounted,
    mut sync_fn: FSync,
    mut verify_submount_fn: FVerify,
    mut umount_fn: FUmount,
) -> std::io::Result<usize>
where
    FMounted: FnMut(&str) -> std::io::Result<bool>,
    FSync: FnMut(&str) -> std::io::Result<()>,
    FVerify: FnMut(&[u8], &[u8]) -> std::io::Result<SubmountUmountTarget>,
    FUmount: FnMut(&[u8], bool) -> std::io::Result<()>,
{
    // When `/proc/self/mountinfo` is readable (`Some(live)`), unmount ONLY live submounts strictly
    // beneath `mount_point` (never stale `tracked_binds` paths that an unprivileged guest may have
    // replaced with symlinks); fall back to `tracked_binds` ONLY when mountinfo is unavailable
    // (`None`). Verify every submount path component via `verify_submount_fn` before `umount2`
    // (NEVER MNT_DETACH) and update `DUAL_WORKSPACE_STATE` incrementally.
    let sorted_binds = select_bind_mounts_for_unmount_bytes(tracked_binds, live_submounts);
    if live_submounts.is_some()
        && let Ok(mut state) = DUAL_WORKSPACE_STATE.lock()
    {
        state.active_bind_mounts = sorted_binds.clone();
    }
    let mut unmounted_binds = 0usize;
    for bind_mp in &sorted_binds {
        umount_submount_under_with_verifier(
            mount_point.as_bytes(),
            bind_mp,
            true,
            &mut verify_submount_fn,
            &mut umount_fn,
        )?;
        unmounted_binds += 1;
        if let Ok(mut state) = DUAL_WORKSPACE_STATE.lock() {
            state.active_bind_mounts.retain(|p| p != bind_mp);
        }
    }

    if let Some(scratch_mp) = effective_scratch {
        if is_mounted_fn(scratch_mp)? {
            sync_fn(scratch_mp)?;
            umount_fn(scratch_mp.as_bytes(), false)?;
        }
        if let Ok(mut state) = DUAL_WORKSPACE_STATE.lock() {
            state.active_scratch_mount_point = None;
            state.env_redirects.clear();
        }
    }

    let already_handed_off_primary = DUAL_WORKSPACE_STATE
        .lock()
        .ok()
        .is_some_and(|s| s.last_handed_off_mount_point.as_deref() == Some(mount_point));
    if already_handed_off_primary && !is_mounted_fn(mount_point)? {
        if let Ok(mut state) = DUAL_WORKSPACE_STATE.lock() {
            state.active_mount_point = None;
            state.active_scratch_mount_point = None;
            state.active_bind_mounts.clear();
            state.env_redirects.clear();
        }
        return Ok(unmounted_binds);
    }

    sync_fn(mount_point)?;
    umount_fn(mount_point.as_bytes(), false)?;

    if let Ok(mut state) = DUAL_WORKSPACE_STATE.lock() {
        state.active_mount_point = None;
        state.active_scratch_mount_point = None;
        state.active_bind_mounts.clear();
        state.env_redirects.clear();
        state.last_handed_off_mount_point = Some(mount_point.to_string());
    }

    Ok(unmounted_binds)
}

fn handoff_dual_workspace_native(
    mount_point: &str,
    scratch_mount_point: Option<&str>,
    kill_stragglers: bool,
    grace_ms: Option<u64>,
) -> std::io::Result<(usize, usize)> {
    let (tracked_binds, tracked_scratch) = DUAL_WORKSPACE_STATE
        .lock()
        .map(|s| {
            (
                s.active_bind_mounts.clone(),
                s.active_scratch_mount_point.clone(),
            )
        })
        .unwrap_or_default();

    let effective_scratch = scratch_mount_point.map(str::to_string).or(tracked_scratch);

    let mut mount_prefixes = vec![mount_point.to_string()];
    if let Some(ref s) = effective_scratch {
        mount_prefixes.push(s.clone());
    }

    let killed = if kill_stragglers {
        kill_stragglers_for_mounts(
            &mount_prefixes,
            grace_ms.unwrap_or(DEFAULT_HANDOFF_GRACE_MS),
        )
    } else {
        reap_zombies_nonblocking();
        0
    };

    let live_submounts = discover_live_submounts_under(mount_point);
    let unmounted_binds = handoff_dual_workspace_unmount_with_submounts(
        mount_point,
        effective_scratch.as_deref(),
        &tracked_binds,
        live_submounts.as_deref(),
        is_separate_mount,
        sync_workspace_native,
        verify_submount_path_nosymlink,
        umount2_with_retry,
    )?;

    Ok((killed, unmounted_binds))
}

fn freeze_mount_point_native(mount_point: &str) -> std::io::Result<()> {
    use std::ffi::CString;

    ensure_separate_mount(mount_point)?;
    let mnt_c = CString::new(mount_point).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid mount_point")
    })?;
    let raw_fd = unsafe {
        libc::open(
            mnt_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let rc = unsafe { libc::ioctl(dir_fd.as_raw_fd(), FIFREEZE, 0 as libc::c_int) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn thaw_mount_point_native(mount_point: &str) -> std::io::Result<()> {
    use std::ffi::CString;

    // Never issue `FITHAW` on the parent rootfs/tmpfs when an optional mount point (e.g.
    // `/run/kelson-scratch` in `MountState::Partial`) is already unmounted; return `EINVAL`
    // so `thaw_workspace_with` treats it identically to an already-unfrozen filesystem.
    if !is_separate_mount(mount_point)? {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }

    let mnt_c = CString::new(mount_point).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid mount_point")
    })?;
    let raw_fd = unsafe {
        libc::open(
            mnt_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let rc = unsafe { libc::ioctl(dir_fd.as_raw_fd(), FITHAW, 0 as libc::c_int) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
fn freeze_workspace_coordinated_with<FFreeze, FThaw>(
    lock: &std::sync::Mutex<()>,
    epoch_counter: &AtomicU64,
    start_epoch: u64,
    mount_points: &[String],
    freeze_fn: FFreeze,
    thaw_fn: FThaw,
) -> std::io::Result<usize>
where
    FFreeze: FnMut(&str) -> std::io::Result<()>,
    FThaw: FnMut(&str) -> std::io::Result<()>,
{
    freeze_workspace_coordinated_with_mount_check(
        lock,
        epoch_counter,
        start_epoch,
        mount_points,
        |_mp| Ok(true),
        freeze_fn,
        thaw_fn,
    )
}

fn freeze_workspace_coordinated_with_mount_check<FMounted, FFreeze, FThaw>(
    lock: &std::sync::Mutex<()>,
    epoch_counter: &AtomicU64,
    start_epoch: u64,
    mount_points: &[String],
    mut is_mounted_fn: FMounted,
    mut freeze_fn: FFreeze,
    mut thaw_fn: FThaw,
) -> std::io::Result<usize>
where
    FMounted: FnMut(&str) -> std::io::Result<bool>,
    FFreeze: FnMut(&str) -> std::io::Result<()>,
    FThaw: FnMut(&str) -> std::io::Result<()>,
{
    if mount_points.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "mount_points must not be empty",
        ));
    }
    let _guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut frozen: Vec<&str> = Vec::with_capacity(mount_points.len());
    let rollback = |frozen: Vec<&str>, thaw_fn: &mut FThaw| {
        for prev in frozen.into_iter().rev() {
            let _ = thaw_fn(prev);
        }
    };
    for mp in mount_points {
        if epoch_counter.load(Ordering::SeqCst) != start_epoch {
            rollback(frozen, &mut thaw_fn);
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "freeze preempted by concurrent thaw",
            ));
        }
        let mounted = match is_mounted_fn(mp) {
            Ok(v) => v,
            Err(err) => {
                rollback(frozen, &mut thaw_fn);
                return Err(err);
            }
        };
        if !mounted {
            // In `MountState::Partial` (e.g. `/run/kelson-scratch` already unmounted while
            // `/workspace` stayed mounted after `EBUSY`), skip already-unmounted paths rather
            // than rolling back and unfreezing `/workspace`.
            continue;
        }
        if let Err(err) = freeze_fn(mp) {
            rollback(frozen, &mut thaw_fn);
            return Err(err);
        }
        frozen.push(mp.as_str());
        if epoch_counter.load(Ordering::SeqCst) != start_epoch {
            rollback(frozen, &mut thaw_fn);
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "freeze preempted by concurrent thaw",
            ));
        }
    }
    if epoch_counter.load(Ordering::SeqCst) != start_epoch {
        rollback(frozen, &mut thaw_fn);
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "freeze preempted by concurrent thaw",
        ));
    }
    if frozen.is_empty() {
        return Err(std::io::Error::other(format!(
            "none of the requested mount points are mounted on a separate device: {mount_points:?}"
        )));
    }
    Ok(frozen.len())
}

fn freeze_workspace_native_at_epoch(
    mount_points: &[String],
    start_epoch: u64,
) -> std::io::Result<usize> {
    freeze_workspace_coordinated_with_mount_check(
        &FS_FREEZE_LOCK,
        &FS_FREEZE_EPOCH,
        start_epoch,
        mount_points,
        is_separate_mount,
        freeze_mount_point_native,
        thaw_mount_point_native,
    )
}

fn thaw_workspace_with<F>(mount_points: &[String], mut thaw_fn: F) -> std::io::Result<usize>
where
    F: FnMut(&str) -> std::io::Result<()>,
{
    if mount_points.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "mount_points must not be empty",
        ));
    }
    // Always attempt `FITHAW` on EVERY mount point before surfacing any error so a
    // failure on mount #1 never leaves mount #2 permanently frozen in kernel D-state.
    // `EINVAL` from `FITHAW` means the superblock is already unfrozen and is tolerated.
    let mut thawed = 0usize;
    let mut first_err: Option<std::io::Error> = None;
    for mp in mount_points {
        match thaw_fn(mp) {
            Ok(()) => thawed += 1,
            Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {}
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(thawed)
}

fn thaw_workspace_coordinated_with<FThaw>(
    lock: &std::sync::Mutex<()>,
    epoch_counter: &AtomicU64,
    bump_epoch: bool,
    mount_points: &[String],
    thaw_fn: FThaw,
) -> std::io::Result<usize>
where
    FThaw: FnMut(&str) -> std::io::Result<()>,
{
    if bump_epoch {
        epoch_counter.fetch_add(1, Ordering::SeqCst);
    }
    let _guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    thaw_workspace_with(mount_points, thaw_fn)
}

fn thaw_workspace_native_after_bump(mount_points: &[String]) -> std::io::Result<usize> {
    thaw_workspace_coordinated_with(
        &FS_FREEZE_LOCK,
        &FS_FREEZE_EPOCH,
        false,
        mount_points,
        thaw_mount_point_native,
    )
}

fn read_file_bounded(path: &str) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    // Open with `O_NONBLOCK | O_CLOEXEC` so a guest-created FIFO never hangs a blocking
    // thread waiting for a writer before we verify `meta.is_file()` (`S_ISREG`).
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    if meta.len() > MAX_READ_FILE_BYTES as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file exceeds max size ({MAX_READ_FILE_BYTES} bytes)"),
        ));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_READ_FILE_BYTES));
    file.take(MAX_READ_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_READ_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file exceeds max size ({MAX_READ_FILE_BYTES} bytes)"),
        ));
    }
    Ok(buf)
}

pub async fn handle_request(req: GuestRequest, privileged_guest: bool) -> GuestResponse {
    match req {
        GuestRequest::Health => GuestResponse::Ok {
            message: "alive".to_string(),
            dry_run: !privileged_guest,
        },
        GuestRequest::PrepareWorkspace {
            device,
            mount_point,
            host_unix_time_ns,
        } => {
            if !privileged_guest {
                return GuestResponse::Ok {
                    message: format!(
                        "would run: blockdev --flushbufs {device} && mount -t ext4 {device} {mount_point}"
                    ),
                    dry_run: true,
                };
            }
            match tokio::task::spawn_blocking(move || {
                sync_guest_clock_realtime(host_unix_time_ns);
                prepare_workspace_native(&device, &mount_point)
            })
            .await
            {
                Ok(Ok(())) => GuestResponse::ExecOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                },
                Ok(Err(e)) => GuestResponse::ExecOutput {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: e.to_string(),
                },
                Err(e) => GuestResponse::Error {
                    message: format!("prepare task join error: {e}"),
                },
            }
        }
        GuestRequest::SyncClock { host_unix_time_ns } => {
            if !privileged_guest {
                return GuestResponse::Ok {
                    message: format!("would sync CLOCK_REALTIME to {host_unix_time_ns}"),
                    dry_run: true,
                };
            }
            match tokio::task::spawn_blocking(move || {
                sync_guest_clock_realtime(Some(host_unix_time_ns));
            })
            .await
            {
                Ok(()) => GuestResponse::Ok {
                    message: format!("synced CLOCK_REALTIME to {host_unix_time_ns}"),
                    dry_run: false,
                },
                Err(e) => GuestResponse::Error {
                    message: format!("sync_clock task join error: {e}"),
                },
            }
        }
        GuestRequest::PrepareDualWorkspace {
            source_device,
            scratch_device,
            mount_point,
            scratch_mount_point,
            bind_dirs,
            auto_detect_bind_dirs,
            flush_block_cache,
            uid,
            gid,
            host_unix_time_ns,
        } => {
            if !privileged_guest {
                for raw in &bind_dirs {
                    if let Err(e) = sanitize_relative_subpath(raw) {
                        return GuestResponse::Error {
                            message: format!("prepare_dual_workspace invalid bind_dir: {e}"),
                        };
                    }
                }
                return GuestResponse::Ok {
                    message: format!(
                        "would prepare dual workspace source={source_device}@{mount_point} scratch={scratch_device:?}@{scratch_mount_point} auto_detect={auto_detect_bind_dirs} flush={flush_block_cache}"
                    ),
                    dry_run: true,
                };
            }
            match tokio::task::spawn_blocking(move || {
                sync_guest_clock_realtime(host_unix_time_ns);
                prepare_dual_workspace_native(
                    &source_device,
                    scratch_device.as_deref(),
                    &mount_point,
                    &scratch_mount_point,
                    &bind_dirs,
                    auto_detect_bind_dirs,
                    flush_block_cache,
                    uid,
                    gid,
                )
            })
            .await
            {
                Ok(Ok((active_binds, env_redirects))) => GuestResponse::Ok {
                    message: format!(
                        "prepared dual workspace (bind_mounts={}, env_redirects={})",
                        active_binds.len(),
                        env_redirects.len()
                    ),
                    dry_run: false,
                },
                Ok(Err(e)) => GuestResponse::Error {
                    message: format!("prepare_dual_workspace failed: {e}"),
                },
                Err(e) => GuestResponse::Error {
                    message: format!("prepare_dual_workspace task join error: {e}"),
                },
            }
        }
        GuestRequest::ApplyOverlay {
            mount_point,
            deleted_subtrees,
            upserts,
            uid,
            gid,
        } => {
            let root_str = mount_point
                .or_else(|| {
                    DUAL_WORKSPACE_STATE
                        .lock()
                        .ok()
                        .and_then(|s| s.active_mount_point.clone())
                })
                .unwrap_or_else(|| DEFAULT_WORKSPACE_MOUNT_POINT.to_string());
            let strict_chown = privileged_guest;
            match tokio::task::spawn_blocking(move || {
                apply_overlay_native(
                    Path::new(&root_str),
                    &deleted_subtrees,
                    &upserts,
                    uid,
                    gid,
                    strict_chown,
                )
            })
            .await
            {
                Ok(Ok((deleted, upserted))) => GuestResponse::Ok {
                    message: format!("applied overlay (deleted={deleted}, upserted={upserted})"),
                    dry_run: false,
                },
                Ok(Err(e)) => GuestResponse::Error {
                    message: format!("apply_overlay failed: {e}"),
                },
                Err(e) => GuestResponse::Error {
                    message: format!("apply_overlay task join error: {e}"),
                },
            }
        }
        GuestRequest::ReadFile { path } => {
            match tokio::task::spawn_blocking(move || read_file_bounded(&path)).await {
                Ok(Ok(bytes)) => GuestResponse::FileBytes {
                    data_b64: BASE64.encode(bytes),
                },
                Ok(Err(e)) => GuestResponse::Error {
                    message: format!("read_file failed: {e}"),
                },
                Err(e) => GuestResponse::Error {
                    message: format!("read_file task join error: {e}"),
                },
            }
        }
        GuestRequest::Exec { cmd, cwd } => run_shell(&cmd, &cwd).await,
        GuestRequest::ExecDetailed {
            command,
            argv,
            cwd,
            env,
            inherit_env,
            timeout_ms,
            exec_uid,
            exec_gid,
        } => {
            run_exec_detailed(ExecParams {
                command,
                argv,
                cwd,
                env,
                inherit_env,
                timeout_ms,
                exec_uid,
                exec_gid,
            })
            .await
        }
        GuestRequest::ExecStream {
            command,
            argv,
            cwd,
            env,
            inherit_env,
            timeout_ms,
            exec_uid,
            exec_gid,
        } => {
            // Single-response fallback when invoked via `handle_request` directly; transport
            // loops (`handle_client` / `serve_vsock`) intercept `ExecStream` for true live NDJSON.
            run_exec_detailed(ExecParams {
                command,
                argv,
                cwd,
                env,
                inherit_env,
                timeout_ms,
                exec_uid,
                exec_gid,
            })
            .await
        }
        GuestRequest::ConfigureEgressProxy {
            vsock_port,
            listen_port,
        } => match configure_egress_proxy_bridge(vsock_port, listen_port).await {
            Ok(Some(addr)) => GuestResponse::ProxyReady {
                listen_addr: addr.to_string(),
            },
            Ok(None) => GuestResponse::Ok {
                message: "egress proxy bridge stopped".to_string(),
                dry_run: false,
            },
            Err(e) => GuestResponse::Error {
                message: format!("configure egress proxy bridge failed: {e}"),
            },
        },
        GuestRequest::Handoff {
            mount_point,
            freeze_only,
        } => {
            if !privileged_guest {
                let action = if freeze_only { "FIFREEZE" } else { "umount" };
                return GuestResponse::Ok {
                    message: format!("would run: sync && {action} {mount_point}"),
                    dry_run: true,
                };
            }
            if freeze_only {
                let start_epoch = FS_FREEZE_EPOCH.load(Ordering::SeqCst);
                match tokio::task::spawn_blocking(move || {
                    sync_workspace_native(&mount_point)?;
                    freeze_workspace_native_at_epoch(&[mount_point], start_epoch).map(|_| ())
                })
                .await
                {
                    Ok(Ok(())) => GuestResponse::ExecOutput {
                        exit_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    },
                    Ok(Err(e)) => GuestResponse::ExecOutput {
                        exit_code: 1,
                        stdout: String::new(),
                        stderr: e.to_string(),
                    },
                    Err(e) => GuestResponse::Error {
                        message: format!("freeze task join error: {e}"),
                    },
                }
            } else {
                match tokio::task::spawn_blocking(move || handoff_unmount_native(&mount_point))
                    .await
                {
                    Ok(Ok(())) => GuestResponse::ExecOutput {
                        exit_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    },
                    Ok(Err(e)) => GuestResponse::ExecOutput {
                        exit_code: 1,
                        stdout: String::new(),
                        stderr: e.to_string(),
                    },
                    Err(e) => GuestResponse::Error {
                        message: format!("handoff task join error: {e}"),
                    },
                }
            }
        }
        GuestRequest::HandoffDualWorkspace {
            mount_point,
            scratch_mount_point,
            kill_stragglers,
            grace_ms,
        } => {
            if !privileged_guest {
                return GuestResponse::Ok {
                    message: format!(
                        "would run handoff_dual_workspace mount={mount_point} scratch={scratch_mount_point:?} kill_stragglers={kill_stragglers} grace_ms={}",
                        grace_ms.unwrap_or(DEFAULT_HANDOFF_GRACE_MS)
                    ),
                    dry_run: true,
                };
            }
            match tokio::task::spawn_blocking(move || {
                handoff_dual_workspace_native(
                    &mount_point,
                    scratch_mount_point.as_deref(),
                    kill_stragglers,
                    grace_ms,
                )
            })
            .await
            {
                Ok(Ok((killed, unmounted_binds))) => GuestResponse::Ok {
                    message: format!(
                        "handoff_dual_workspace complete (killed_stragglers={killed}, unmounted_binds={unmounted_binds})"
                    ),
                    dry_run: false,
                },
                Ok(Err(e)) => GuestResponse::Error {
                    message: format!("handoff_dual_workspace failed: {e}"),
                },
                Err(e) => GuestResponse::Error {
                    message: format!("handoff_dual_workspace task join error: {e}"),
                },
            }
        }
        GuestRequest::FreezeWorkspace { mount_points } => {
            if !privileged_guest {
                return GuestResponse::Ok {
                    message: format!("would FIFREEZE {mount_points:?}"),
                    dry_run: true,
                };
            }
            let start_epoch = FS_FREEZE_EPOCH.load(Ordering::SeqCst);
            match tokio::task::spawn_blocking(move || {
                freeze_workspace_native_at_epoch(&mount_points, start_epoch)
            })
            .await
            {
                Ok(Ok(count)) => GuestResponse::Ok {
                    message: format!("froze {count} mount point(s) via FIFREEZE"),
                    dry_run: false,
                },
                Ok(Err(e)) => GuestResponse::Error {
                    message: format!("freeze_workspace failed: {e}"),
                },
                Err(e) => GuestResponse::Error {
                    message: format!("freeze_workspace task join error: {e}"),
                },
            }
        }
        GuestRequest::ThawWorkspace {
            mount_points,
            host_unix_time_ns,
        } => {
            if !privileged_guest {
                return GuestResponse::Ok {
                    message: format!("would FITHAW {mount_points:?}"),
                    dry_run: true,
                };
            }
            // Bump epoch BEFORE spawning/locking so any in-flight or queued FreezeWorkspace
            // observes preemption immediately and rolls back instead of freezing after thaw.
            FS_FREEZE_EPOCH.fetch_add(1, Ordering::SeqCst);
            match tokio::task::spawn_blocking(move || {
                sync_guest_clock_realtime(host_unix_time_ns);
                thaw_workspace_native_after_bump(&mount_points)
            })
            .await
            {
                Ok(Ok(count)) => GuestResponse::Ok {
                    message: format!("thawed {count} mount point(s) via FITHAW"),
                    dry_run: false,
                },
                Ok(Err(e)) => GuestResponse::Error {
                    message: format!("thaw_workspace failed: {e}"),
                },
                Err(e) => GuestResponse::Error {
                    message: format!("thaw_workspace task join error: {e}"),
                },
            }
        }
        GuestRequest::SyncWorkspace { mount_point } => {
            if !privileged_guest {
                return GuestResponse::Ok {
                    message: format!("would syncfs {mount_point}"),
                    dry_run: true,
                };
            }
            match tokio::task::spawn_blocking(move || sync_workspace_native(&mount_point)).await {
                Ok(Ok(())) => GuestResponse::ExecOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                },
                Ok(Err(e)) => GuestResponse::ExecOutput {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: e.to_string(),
                },
                Err(e) => GuestResponse::Error {
                    message: format!("sync_workspace task join error: {e}"),
                },
            }
        }
    }
}

async fn run_shell(cmd: &str, cwd: &str) -> GuestResponse {
    match run_exec_detailed(ExecParams {
        command: Some(cmd.to_string()),
        argv: None,
        cwd: cwd.to_string(),
        env: BTreeMap::new(),
        inherit_env: true,
        timeout_ms: Some(120_000),
        exec_uid: None,
        exec_gid: None,
    })
    .await
    {
        GuestResponse::ExecDetailedOutput {
            outcome,
            exit_code,
            error,
            chunks,
        } => {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            for c in chunks {
                if let Ok(bytes) = BASE64.decode(c.data_b64) {
                    if c.stream == "stderr" {
                        stderr.extend_from_slice(&bytes);
                    } else {
                        stdout.extend_from_slice(&bytes);
                    }
                }
            }
            if outcome == "spawn_error" {
                return GuestResponse::Error {
                    message: error.unwrap_or_else(|| "spawn error".to_string()),
                };
            }
            let code = if outcome == "timeout" {
                124
            } else {
                exit_code.unwrap_or(-1)
            };
            if outcome == "timeout" {
                stderr.extend_from_slice(b"\n[command timed out]\n");
            }
            GuestResponse::ExecOutput {
                exit_code: code,
                stdout: String::from_utf8_lossy(&stdout).into_owned(),
                stderr: String::from_utf8_lossy(&stderr).into_owned(),
            }
        }
        other => other,
    }
}

async fn run_exec_detailed(params: ExecParams) -> GuestResponse {
    let mut cmd = match prepare_exec_command(&params) {
        Ok(c) => c,
        Err(err) => {
            return GuestResponse::ExecDetailedOutput {
                outcome: "spawn_error".to_string(),
                exit_code: None,
                error: Some(err),
                chunks: Vec::new(),
            };
        }
    };

    let mut child = match ManagedChild::spawn(&mut cmd) {
        Ok(c) => c,
        Err(e) => {
            return GuestResponse::ExecDetailedOutput {
                outcome: "spawn_error".to_string(),
                exit_code: None,
                error: Some(e.to_string()),
                chunks: Vec::new(),
            };
        }
    };
    let mut pg_guard = ProcessGroupGuard::new(child.id());

    let mut stdout = child.child_mut().stdout.take();
    let mut stderr = child.child_mut().stderr.take();
    let mut out_buf = [0u8; 4096];
    let mut err_buf = [0u8; 4096];
    let mut output_acc = ExecOutputAccumulator::new();
    let mut timed_out = false;

    let deadline = params.timeout_ms.and_then(|ms| {
        tokio::time::Instant::now().checked_add(Duration::from_millis(ms.min(MAX_EXEC_TIMEOUT_MS)))
    });

    loop {
        if stdout.is_none() && stderr.is_none() {
            break;
        }
        tokio::select! {
            res = async {
                match stdout.as_mut() {
                    Some(s) => s.read(&mut out_buf).await,
                    None => std::future::pending().await,
                }
            }, if stdout.is_some() => {
                match res {
                    Ok(0) | Err(_) => stdout = None,
                    Ok(n) => {
                        output_acc.push("stdout", &out_buf[..n]);
                    }
                }
            }
            res = async {
                match stderr.as_mut() {
                    Some(s) => s.read(&mut err_buf).await,
                    None => std::future::pending().await,
                }
            }, if stderr.is_some() => {
                match res {
                    Ok(0) | Err(_) => stderr = None,
                    Ok(n) => {
                        output_acc.push("stderr", &err_buf[..n]);
                    }
                }
            }
            _ = async {
                match deadline {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending().await,
                }
            }, if deadline.is_some() => {
                timed_out = true;
                pg_guard.kill_now();
                let _ = child.child_mut().start_kill();
                break;
            }
        }
    }

    if timed_out {
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        pg_guard.disarm();
        return GuestResponse::ExecDetailedOutput {
            outcome: "timeout".to_string(),
            exit_code: None,
            error: None,
            chunks: output_acc.into_chunks(),
        };
    }

    let exit_status = if let Some(d) = deadline {
        match tokio::time::timeout_at(d, child.wait()).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                pg_guard.kill_now();
                pg_guard.disarm();
                return GuestResponse::Error {
                    message: format!("wait failed: {e}"),
                };
            }
            Err(_) => {
                pg_guard.kill_now();
                let _ = child.child_mut().start_kill();
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                pg_guard.disarm();
                return GuestResponse::ExecDetailedOutput {
                    outcome: "timeout".to_string(),
                    exit_code: None,
                    error: None,
                    chunks: output_acc.into_chunks(),
                };
            }
        }
    } else {
        match child.wait().await {
            Ok(s) => s,
            Err(e) => {
                pg_guard.kill_now();
                pg_guard.disarm();
                return GuestResponse::Error {
                    message: format!("wait failed: {e}"),
                };
            }
        }
    };
    // Reap any lingering background grandchildren in the command's process group.
    pg_guard.kill_now();
    pg_guard.disarm();

    let code = exit_status
        .code()
        .or_else(|| exit_status.signal().map(|sig| 128 + sig))
        .unwrap_or(1);

    GuestResponse::ExecDetailedOutput {
        outcome: "exited".to_string(),
        exit_code: Some(code),
        error: None,
        chunks: output_acc.into_chunks(),
    }
}

/// Executes a command while streaming `GuestResponse::StreamChunk` frames incrementally over `tx`
/// without buffering output in memory, terminating with a single `GuestResponse::StreamEnd`.
async fn run_exec_stream(params: ExecParams, tx: mpsc::Sender<GuestResponse>) {
    let mut cmd = match prepare_exec_command(&params) {
        Ok(c) => c,
        Err(err) => {
            let _ = tx
                .send(GuestResponse::StreamEnd {
                    outcome: "spawn_error".to_string(),
                    exit_code: None,
                    error: Some(err),
                })
                .await;
            return;
        }
    };

    let mut child = match ManagedChild::spawn(&mut cmd) {
        Ok(c) => c,
        Err(e) => {
            let _ = tx
                .send(GuestResponse::StreamEnd {
                    outcome: "spawn_error".to_string(),
                    exit_code: None,
                    error: Some(e.to_string()),
                })
                .await;
            return;
        }
    };
    let mut pg_guard = ProcessGroupGuard::new(child.id());

    let mut stdout = child.child_mut().stdout.take();
    let mut stderr = child.child_mut().stderr.take();
    let mut out_buf = [0u8; 8192];
    let mut err_buf = [0u8; 8192];
    let mut output_bytes = 0usize;
    let mut truncated_emitted = false;
    let mut timed_out = false;
    let mut disconnected = false;

    let deadline = params.timeout_ms.and_then(|ms| {
        tokio::time::Instant::now().checked_add(Duration::from_millis(ms.min(MAX_EXEC_TIMEOUT_MS)))
    });

    loop {
        if stdout.is_none() && stderr.is_none() {
            break;
        }
        tokio::select! {
            _ = tx.closed() => {
                disconnected = true;
                pg_guard.kill_now();
                let _ = child.child_mut().start_kill();
                break;
            }
            res = async {
                match stdout.as_mut() {
                    Some(s) => s.read(&mut out_buf).await,
                    None => std::future::pending().await,
                }
            }, if stdout.is_some() => {
                match res {
                    Ok(0) | Err(_) => stdout = None,
                    Ok(n) => {
                        if output_bytes < MAX_EXEC_OUTPUT_BYTES {
                            let take = n.min(MAX_EXEC_OUTPUT_BYTES - output_bytes);
                            output_bytes += take;
                            let chunk = GuestResponse::StreamChunk {
                                stream: "stdout".to_string(),
                                data_b64: BASE64.encode(&out_buf[..take]),
                            };
                            if tx.send(chunk).await.is_err() {
                                disconnected = true;
                                pg_guard.kill_now();
                                let _ = child.child_mut().start_kill();
                                break;
                            }
                            if take < n && !truncated_emitted {
                                truncated_emitted = true;
                                let notice = GuestResponse::StreamChunk {
                                    stream: "stderr".to_string(),
                                    data_b64: BASE64.encode(b"\n[output truncated at 8 MiB]\n"),
                                };
                                if tx.send(notice).await.is_err() {
                                    disconnected = true;
                                    pg_guard.kill_now();
                                    let _ = child.child_mut().start_kill();
                                    break;
                                }
                            }
                        } else if !truncated_emitted {
                            truncated_emitted = true;
                            let notice = GuestResponse::StreamChunk {
                                stream: "stderr".to_string(),
                                data_b64: BASE64.encode(b"\n[output truncated at 8 MiB]\n"),
                            };
                            if tx.send(notice).await.is_err() {
                                disconnected = true;
                                pg_guard.kill_now();
                                let _ = child.child_mut().start_kill();
                                break;
                            }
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
                match res {
                    Ok(0) | Err(_) => stderr = None,
                    Ok(n) => {
                        if output_bytes < MAX_EXEC_OUTPUT_BYTES {
                            let take = n.min(MAX_EXEC_OUTPUT_BYTES - output_bytes);
                            output_bytes += take;
                            let chunk = GuestResponse::StreamChunk {
                                stream: "stderr".to_string(),
                                data_b64: BASE64.encode(&err_buf[..take]),
                            };
                            if tx.send(chunk).await.is_err() {
                                disconnected = true;
                                pg_guard.kill_now();
                                let _ = child.child_mut().start_kill();
                                break;
                            }
                            if take < n && !truncated_emitted {
                                truncated_emitted = true;
                                let notice = GuestResponse::StreamChunk {
                                    stream: "stderr".to_string(),
                                    data_b64: BASE64.encode(b"\n[output truncated at 8 MiB]\n"),
                                };
                                if tx.send(notice).await.is_err() {
                                    disconnected = true;
                                    pg_guard.kill_now();
                                    let _ = child.child_mut().start_kill();
                                    break;
                                }
                            }
                        } else if !truncated_emitted {
                            truncated_emitted = true;
                            let notice = GuestResponse::StreamChunk {
                                stream: "stderr".to_string(),
                                data_b64: BASE64.encode(b"\n[output truncated at 8 MiB]\n"),
                            };
                            if tx.send(notice).await.is_err() {
                                disconnected = true;
                                pg_guard.kill_now();
                                let _ = child.child_mut().start_kill();
                                break;
                            }
                        }
                    }
                }
            }
            _ = async {
                match deadline {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending().await,
                }
            }, if deadline.is_some() => {
                timed_out = true;
                pg_guard.kill_now();
                let _ = child.child_mut().start_kill();
                break;
            }
        }
    }

    if disconnected {
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        pg_guard.disarm();
        drop(child);
        return;
    }

    if timed_out {
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        pg_guard.disarm();
        drop(child);
        let _ = tx
            .send(GuestResponse::StreamEnd {
                outcome: "timeout".to_string(),
                exit_code: None,
                error: None,
            })
            .await;
        return;
    }

    let exit_status = tokio::select! {
        _ = tx.closed() => {
            pg_guard.kill_now();
            let _ = child.child_mut().start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            pg_guard.disarm();
            drop(child);
            return;
        }
        _ = async {
            match deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending().await,
            }
        }, if deadline.is_some() => {
            pg_guard.kill_now();
            let _ = child.child_mut().start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            pg_guard.disarm();
            drop(child);
            let _ = tx
                .send(GuestResponse::StreamEnd {
                    outcome: "timeout".to_string(),
                    exit_code: None,
                    error: None,
                })
                .await;
            return;
        }
        res = child.wait() => {
            match res {
                Ok(s) => s,
                Err(e) => {
                    pg_guard.kill_now();
                    pg_guard.disarm();
                    drop(child);
                    let _ = tx
                        .send(GuestResponse::Error {
                            message: format!("wait failed: {e}"),
                        })
                        .await;
                    return;
                }
            }
        }
    };

    pg_guard.kill_now();
    pg_guard.disarm();
    drop(child);

    let code = exit_status
        .code()
        .or_else(|| exit_status.signal().map(|sig| 128 + sig))
        .unwrap_or(1);

    let _ = tx
        .send(GuestResponse::StreamEnd {
            outcome: "exited".to_string(),
            exit_code: Some(code),
            error: None,
        })
        .await;
}

async fn read_bounded_line_async<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if buf.len() + take > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "frame exceeds max allowed size",
                ));
            }
            buf.extend_from_slice(&avail[..nl]);
            reader.consume(take);
            break;
        }
        let len = avail.len();
        if buf.len() + len > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "frame exceeds max allowed size",
            ));
        }
        buf.extend_from_slice(avail);
        reader.consume(len);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

fn read_bounded_line_sync<R: std::io::BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if buf.len() + take > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "frame exceeds max allowed size",
                ));
            }
            buf.extend_from_slice(&avail[..nl]);
            reader.consume(take);
            break;
        }
        let len = avail.len();
        if buf.len() + len > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "frame exceeds max allowed size",
            ));
        }
        buf.extend_from_slice(avail);
        reader.consume(len);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Non-blocking check for whether the peer on a connected stream socket (`AF_UNIX` or `AF_VSOCK`)
/// has closed/disconnected, without consuming any unread pipelined bytes.
fn peer_fd_disconnected(fd: std::os::unix::io::RawFd, has_buffered: bool) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN | libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    if rc < 0 {
        return std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted;
    }
    if rc == 0 {
        return false;
    }
    if (pfd.revents & (libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
        return true;
    }
    if !has_buffered && (pfd.revents & libc::POLLIN) != 0 {
        // Peek 1 byte without consuming it: `recv == 0` proves EOF (peer closed).
        let mut byte = 0u8;
        let n = unsafe {
            libc::recv(
                fd,
                (&mut byte as *mut u8).cast::<libc::c_void>(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if n == 0 {
            return true;
        }
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::WouldBlock
                && err.kind() != std::io::ErrorKind::Interrupted
            {
                return true;
            }
        }
    }
    false
}

async fn handle_client(stream: UnixStream, privileged_guest: bool) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    loop {
        let line = match read_bounded_line_async(&mut reader, MAX_FRAME_BYTES).await {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                let resp = GuestResponse::Error {
                    message: format!("frame read error: {e}"),
                };
                if let Ok(mut encoded) = serde_json::to_vec(&resp) {
                    encoded.push(b'\n');
                    let _ = write_half.write_all(&encoded).await;
                }
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<GuestRequest>(&line) {
            Ok(GuestRequest::ExecStream {
                command,
                argv,
                cwd,
                env,
                inherit_env,
                timeout_ms,
                exec_uid,
                exec_gid,
            }) => {
                let params = ExecParams {
                    command,
                    argv,
                    cwd,
                    env,
                    inherit_env,
                    timeout_ms,
                    exec_uid,
                    exec_gid,
                };
                let (tx, mut rx) = mpsc::channel::<GuestResponse>(64);
                let exec_task = tokio::spawn(run_exec_stream(params, tx));
                let conn_fd = reader.get_ref().as_ref().as_raw_fd();
                let mut reader_has_unread = !reader.buffer().is_empty();
                let mut write_failed = false;
                loop {
                    tokio::select! {
                        frame = rx.recv() => {
                            let Some(frame) = frame else {
                                break;
                            };
                            if let Ok(mut encoded) = serde_json::to_vec(&frame) {
                                encoded.push(b'\n');
                                if write_half.write_all(&encoded).await.is_err()
                                    || write_half.flush().await.is_err()
                                {
                                    write_failed = true;
                                    break;
                                }
                            }
                        }
                        res = reader.fill_buf(), if !reader_has_unread => {
                            match res {
                                Ok([]) => {
                                    write_failed = true;
                                    break;
                                }
                                Ok(_) => {
                                    // Keep any pipelined bytes buffered for the next request and
                                    // monitor HUP/RDHUP via non-blocking poll below.
                                    reader_has_unread = true;
                                }
                                Err(_) => {
                                    write_failed = true;
                                    break;
                                }
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_millis(25)), if reader_has_unread => {
                            if peer_fd_disconnected(conn_fd, true) {
                                write_failed = true;
                                break;
                            }
                        }
                    }
                }
                drop(rx);
                let _ = exec_task.await;
                if write_failed {
                    break;
                }
                continue;
            }
            Ok(req) => handle_request(req, privileged_guest).await,
            Err(e) => GuestResponse::Error {
                message: format!("invalid request: {e}"),
            },
        };
        if let Ok(mut encoded) = serde_json::to_vec(&resp) {
            encoded.push(b'\n');
            if write_half.write_all(&encoded).await.is_err() || write_half.flush().await.is_err() {
                break;
            }
        }
    }
}

fn is_shared_system_dir(path: &Path) -> bool {
    matches!(
        path.to_str(),
        Some("/" | "/tmp" | "/var/tmp" | "/run" | "/dev/shm")
    )
}

pub async fn serve_unix(sock_path: &Path, privileged_guest: bool) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    static BIND_SEQ: AtomicU64 = AtomicU64::new(0);

    let parent = sock_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    if !is_shared_system_dir(parent) {
        let is_sticky = std::fs::metadata(parent)
            .map(|m| (m.permissions().mode() & 0o1000) != 0)
            .unwrap_or(false);
        if !is_sticky {
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
    }

    // Bind inside a private 0o700 staging directory, set socket mode to 0o600, then atomically
    // rename into `sock_path` so there is zero bind-before-chmod race window.
    let pid = std::process::id();
    let stage_dir = loop {
        let seq = BIND_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".k-{pid}-{seq}"));
        match std::fs::DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => break candidate,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    struct StageCleanup(std::path::PathBuf);
    impl Drop for StageCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let stage_cleanup = StageCleanup(stage_dir.clone());

    let stage_sock = stage_dir.join("s");
    let listener = UnixListener::bind(&stage_sock)?;
    std::fs::set_permissions(&stage_sock, std::fs::Permissions::from_mode(0o600))?;
    std::fs::rename(&stage_sock, sock_path)?;
    drop(stage_cleanup);

    let active_conns = Arc::new(AtomicUsize::new(0));
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(err) => match classify_accept_error(&err) {
                AcceptErrorAction::Fatal => return Err(err),
                AcceptErrorAction::RetryImmediate => {
                    if err.raw_os_error() != Some(libc::EINTR) {
                        eprintln!("kelson-guest-agent: transient unix accept error: {err}");
                    }
                    continue;
                }
                AcceptErrorAction::BackoffAndRetry => {
                    eprintln!(
                        "kelson-guest-agent: resource unix accept error (backing off {}ms): {err}",
                        ACCEPT_ERROR_BACKOFF.as_millis()
                    );
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                    continue;
                }
            },
        };
        let Some(conn_guard) = ActiveConnGuard::try_acquire(&active_conns, MAX_AGENT_CONNS) else {
            eprintln!(
                "kelson-guest-agent: unix connection cap ({MAX_AGENT_CONNS}) reached; dropping connection"
            );
            drop(stream);
            continue;
        };
        tokio::spawn(async move {
            let _conn_guard = conn_guard;
            handle_client(stream, privileged_guest).await;
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcceptErrorAction {
    /// Retry immediately (`EINTR`, `EAGAIN`/`EWOULDBLOCK`, `ECONNABORTED`, `ECONNRESET`, `EPROTO`).
    RetryImmediate,
    /// Log and sleep briefly (`ACCEPT_ERROR_BACKOFF`) before retrying (`EMFILE`, `ENFILE`,
    /// `ENOMEM`, `ENOBUFS`, or other non-fatal errors so PID 1 never exits unexpectedly).
    BackoffAndRetry,
    /// Fatal listener socket error (`EBADF`, `EINVAL`, `ENOTSOCK`): return `Err` to caller.
    Fatal,
}

fn classify_accept_error(err: &std::io::Error) -> AcceptErrorAction {
    match err.raw_os_error() {
        Some(libc::EINTR | libc::EAGAIN | libc::ECONNABORTED | libc::ECONNRESET | libc::EPROTO) => {
            AcceptErrorAction::RetryImmediate
        }
        Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::ENOBUFS) => {
            AcceptErrorAction::BackoffAndRetry
        }
        Some(libc::EBADF | libc::EINVAL | libc::ENOTSOCK) => AcceptErrorAction::Fatal,
        _ => match err.kind() {
            std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset => AcceptErrorAction::RetryImmediate,
            _ => AcceptErrorAction::BackoffAndRetry,
        },
    }
}

/// Lock-free RAII concurrency cap guard for `serve_vsock` / `serve_unix` connection handlers so a
/// connection storm cannot exhaust guest threads/RAM or panic PID 1.
struct ActiveConnGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveConnGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>, max_conns: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= max_conns {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Some(Self {
                        counter: Arc::clone(counter),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Release);
    }
}

fn handle_sync_connection(
    conn_fd: OwnedFd,
    privileged_guest: bool,
    rt_handle: tokio::runtime::Handle,
) {
    use std::io::Write;

    let reader_file = std::fs::File::from(conn_fd);
    let Ok(mut writer_file) = reader_file.try_clone() else {
        return;
    };
    let mut reader = std::io::BufReader::new(reader_file);
    loop {
        let line = match read_bounded_line_sync(&mut reader, MAX_FRAME_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                let resp = GuestResponse::Error {
                    message: format!("frame read error: {e}"),
                };
                if let Ok(mut encoded) = serde_json::to_vec(&resp) {
                    encoded.push(b'\n');
                    let _ = writer_file.write_all(&encoded);
                    let _ = writer_file.flush();
                }
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<GuestRequest>(&line) {
            Ok(GuestRequest::ExecStream {
                command,
                argv,
                cwd,
                env,
                inherit_env,
                timeout_ms,
                exec_uid,
                exec_gid,
            }) => {
                let params = ExecParams {
                    command,
                    argv,
                    cwd,
                    env,
                    inherit_env,
                    timeout_ms,
                    exec_uid,
                    exec_gid,
                };
                let (tx, mut rx) = mpsc::channel::<GuestResponse>(64);
                let exec_task = rt_handle.spawn(run_exec_stream(params, tx));
                let fd = writer_file.as_raw_fd();
                let has_buffered = !reader.buffer().is_empty();
                let mut write_failed = false;
                loop {
                    match rt_handle
                        .block_on(tokio::time::timeout(Duration::from_millis(25), rx.recv()))
                    {
                        Ok(Some(frame)) => {
                            if let Ok(mut encoded) = serde_json::to_vec(&frame) {
                                encoded.push(b'\n');
                                if writer_file.write_all(&encoded).is_err()
                                    || writer_file.flush().is_err()
                                {
                                    write_failed = true;
                                    break;
                                }
                            }
                        }
                        Ok(None) => break,
                        Err(_) => {
                            if peer_fd_disconnected(fd, has_buffered) {
                                write_failed = true;
                                break;
                            }
                        }
                    }
                }
                drop(rx);
                let _ = rt_handle.block_on(exec_task);
                if write_failed {
                    break;
                }
                continue;
            }
            Ok(req) => rt_handle.block_on(handle_request(req, privileged_guest)),
            Err(e) => GuestResponse::Error {
                message: format!("invalid request: {e}"),
            },
        };
        let Ok(mut encoded) = serde_json::to_vec(&resp) else {
            break;
        };
        encoded.push(b'\n');
        if writer_file.write_all(&encoded).is_err() || writer_file.flush().is_err() {
            break;
        }
    }
}

/// Serves newline-delimited JSON `GuestRequest` / `GuestResponse` frames over Linux `AF_VSOCK`
/// (used inside Firecracker / Cloud Hypervisor microVMs).
pub async fn serve_vsock(port: u32, privileged_guest: bool) -> std::io::Result<()> {
    let raw_fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let listener_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as _;
    addr.svm_port = port;
    addr.svm_cid = libc::VMADDR_CID_ANY;

    let bind_rc = unsafe {
        libc::bind(
            listener_fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_vm).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    };
    if bind_rc < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let listen_rc = unsafe { libc::listen(listener_fd.as_raw_fd(), 64) };
    if listen_rc < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let active_conns = Arc::new(AtomicUsize::new(0));
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        loop {
            let mut peer: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
            let mut peer_len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
            let conn_raw = unsafe {
                libc::accept4(
                    listener_fd.as_raw_fd(),
                    (&mut peer as *mut libc::sockaddr_vm).cast::<libc::sockaddr>(),
                    &mut peer_len,
                    libc::SOCK_CLOEXEC,
                )
            };
            if conn_raw < 0 {
                let err = std::io::Error::last_os_error();
                match classify_accept_error(&err) {
                    AcceptErrorAction::Fatal => return Err(err),
                    AcceptErrorAction::RetryImmediate => {
                        if err.raw_os_error() != Some(libc::EINTR) {
                            eprintln!("kelson-guest-agent: transient vsock accept4 error: {err}");
                        }
                        continue;
                    }
                    AcceptErrorAction::BackoffAndRetry => {
                        eprintln!(
                            "kelson-guest-agent: resource vsock accept4 error (backing off {}ms): {err}",
                            ACCEPT_ERROR_BACKOFF.as_millis()
                        );
                        std::thread::sleep(ACCEPT_ERROR_BACKOFF);
                        continue;
                    }
                }
            }
            let conn_fd = unsafe { OwnedFd::from_raw_fd(conn_raw) };
            // Only accept connections originating from the hypervisor host (CID 2).
            if peer.svm_cid != libc::VMADDR_CID_HOST {
                drop(conn_fd);
                continue;
            }
            let Some(conn_guard) = ActiveConnGuard::try_acquire(&active_conns, MAX_AGENT_CONNS)
            else {
                eprintln!(
                    "kelson-guest-agent: vsock connection cap ({MAX_AGENT_CONNS}) reached; dropping connection"
                );
                drop(conn_fd);
                continue;
            };
            let rt_handle = handle.clone();
            if let Err(err) = std::thread::Builder::new()
                .name("kelson-vsock".to_string())
                .spawn(move || {
                    let _conn_guard = conn_guard;
                    handle_sync_connection(conn_fd, privileged_guest, rt_handle);
                })
            {
                eprintln!(
                    "kelson-guest-agent: failed to spawn vsock handler thread (backing off {}ms): {err}",
                    ACCEPT_ERROR_BACKOFF.as_millis()
                );
                std::thread::sleep(ACCEPT_ERROR_BACKOFF);
            }
        }
    })
    .await
    .map_err(|e| std::io::Error::other(format!("vsock accept task failed: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn unix_socket_protocol_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("agent.sock");
        let sample_file = dir.path().join("sample.txt");
        std::fs::write(&sample_file, b"fast-native-read").unwrap();

        let sock_clone = sock.clone();
        let srv = tokio::spawn(async move {
            let _ = serve_unix(&sock_clone, false).await;
        });

        for _ in 0..20 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let stream = UnixStream::connect(&sock).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut lines = BufReader::new(r).lines();

        let req = serde_json::to_string(&GuestRequest::PrepareWorkspace {
            device: "/dev/vdb".to_string(),
            mount_point: "/workspace".to_string(),
            host_unix_time_ns: None,
        })
        .unwrap();
        w.write_all(format!("{req}\n").as_bytes()).await.unwrap();
        let reply: GuestResponse =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert!(matches!(reply, GuestResponse::Ok { dry_run: true, .. }));

        // Native ReadFile RPC
        let rf = serde_json::to_string(&GuestRequest::ReadFile {
            path: sample_file.to_string_lossy().into_owned(),
        })
        .unwrap();
        w.write_all(format!("{rf}\n").as_bytes()).await.unwrap();
        let rf_reply: GuestResponse =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        match rf_reply {
            GuestResponse::FileBytes { data_b64 } => {
                assert_eq!(BASE64.decode(data_b64).unwrap(), b"fast-native-read");
            }
            other => panic!("unexpected read_file response: {other:?}"),
        }

        // Legacy Exec
        let exec = serde_json::to_string(&GuestRequest::Exec {
            cmd: "echo guest-ok".to_string(),
            cwd: "/tmp".to_string(),
        })
        .unwrap();
        w.write_all(format!("{exec}\n").as_bytes()).await.unwrap();
        let exec_reply: GuestResponse =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        match exec_reply {
            GuestResponse::ExecOutput {
                exit_code, stdout, ..
            } => {
                assert_eq!(exit_code, 0);
                assert_eq!(stdout.trim(), "guest-ok");
            }
            _ => panic!("unexpected response"),
        }

        // ExecDetailed argv without shell parsing + separated stdout/stderr
        let hostile = "$(touch should_not_exist)";
        let det = serde_json::to_string(&GuestRequest::ExecDetailed {
            command: None,
            argv: Some(vec![
                "sh".to_string(),
                "-c".to_string(),
                "printf '%s' \"$1\"; printf err >&2".to_string(),
                "argv0".to_string(),
                hostile.to_string(),
            ]),
            cwd: dir.path().to_string_lossy().into_owned(),
            env: BTreeMap::new(),
            inherit_env: true,
            timeout_ms: Some(5000),
            exec_uid: None,
            exec_gid: None,
        })
        .unwrap();
        w.write_all(format!("{det}\n").as_bytes()).await.unwrap();
        let det_reply: GuestResponse =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        match det_reply {
            GuestResponse::ExecDetailedOutput {
                outcome,
                exit_code,
                chunks,
                ..
            } => {
                assert_eq!(outcome, "exited");
                assert_eq!(exit_code, Some(0));
                let mut out_s = String::new();
                let mut err_s = String::new();
                for c in chunks {
                    let bytes = BASE64.decode(c.data_b64).unwrap();
                    if c.stream == "stdout" {
                        out_s.push_str(&String::from_utf8_lossy(&bytes));
                    } else {
                        err_s.push_str(&String::from_utf8_lossy(&bytes));
                    }
                }
                assert_eq!(out_s, hostile);
                assert_eq!(err_s, "err");
                assert!(!dir.path().join("should_not_exist").exists());
            }
            other => panic!("unexpected exec_detailed reply: {other:?}"),
        }

        // ExecDetailed spawn_error on empty argv
        let empty = serde_json::to_string(&GuestRequest::ExecDetailed {
            command: None,
            argv: Some(vec![]),
            cwd: "/tmp".to_string(),
            env: BTreeMap::new(),
            inherit_env: true,
            timeout_ms: None,
            exec_uid: None,
            exec_gid: None,
        })
        .unwrap();
        w.write_all(format!("{empty}\n").as_bytes()).await.unwrap();
        let empty_reply: GuestResponse =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert!(matches!(
            empty_reply,
            GuestResponse::ExecDetailedOutput { outcome, .. } if outcome == "spawn_error"
        ));

        // Native SyncWorkspace RPC (dry-run mode)
        let sw = serde_json::to_string(&GuestRequest::SyncWorkspace {
            mount_point: "/workspace".to_string(),
        })
        .unwrap();
        w.write_all(format!("{sw}\n").as_bytes()).await.unwrap();
        let sw_reply: GuestResponse =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert!(matches!(sw_reply, GuestResponse::Ok { dry_run: true, .. }));

        // ExecDetailed timeout kills process group cleanly
        let to = serde_json::to_string(&GuestRequest::ExecDetailed {
            command: None,
            argv: Some(vec![
                "sh".to_string(),
                "-c".to_string(),
                "sleep 5".to_string(),
            ]),
            cwd: "/tmp".to_string(),
            env: BTreeMap::new(),
            inherit_env: true,
            timeout_ms: Some(100),
            exec_uid: None,
            exec_gid: None,
        })
        .unwrap();
        w.write_all(format!("{to}\n").as_bytes()).await.unwrap();
        let to_reply: GuestResponse =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert!(matches!(
            to_reply,
            GuestResponse::ExecDetailedOutput { outcome, .. } if outcome == "timeout"
        ));

        srv.abort();
    }

    #[tokio::test]
    async fn exec_stream_emits_live_ndjson_chunks_before_exit_and_reuses_connection() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("stream.sock");

        let sock_clone = sock.clone();
        let srv = tokio::spawn(async move {
            let _ = serve_unix(&sock_clone, false).await;
        });
        for _ in 0..30 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let stream = UnixStream::connect(&sock).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut lines = BufReader::new(r).lines();

        // Command emits first chunk immediately, sleeps 250ms, emits stderr + second stdout.
        let req = serde_json::to_string(&GuestRequest::ExecStream {
            command: Some(
                "printf 'chunk1\\n'; sleep 0.25; printf 'err1\\n' >&2; printf 'chunk2\\n'"
                    .to_string(),
            ),
            argv: None,
            cwd: "/tmp".to_string(),
            env: BTreeMap::new(),
            inherit_env: true,
            timeout_ms: Some(5000),
            exec_uid: None,
            exec_gid: None,
        })
        .unwrap();
        let t0 = tokio::time::Instant::now();
        w.write_all(format!("{req}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();

        let first_line = lines.next_line().await.unwrap().unwrap();
        let first_elapsed = t0.elapsed();
        let first_frame: GuestResponse = serde_json::from_str(&first_line).unwrap();
        match first_frame {
            GuestResponse::StreamChunk { stream, data_b64 } => {
                assert_eq!(stream, "stdout");
                assert_eq!(BASE64.decode(data_b64).unwrap(), b"chunk1\n");
                // Must arrive BEFORE the 250ms sleep completes (proves live streaming).
                assert!(
                    first_elapsed < Duration::from_millis(220),
                    "first chunk arrived too late ({first_elapsed:?}), expected live streaming"
                );
            }
            other => panic!("expected first StreamChunk, got {other:?}"),
        }

        let mut stdout_all = String::from("chunk1\n");
        let mut stderr_all = String::new();
        let mut ended = false;
        while let Some(line) = lines.next_line().await.unwrap() {
            let frame: GuestResponse = serde_json::from_str(&line).unwrap();
            match frame {
                GuestResponse::StreamChunk { stream, data_b64 } => {
                    let text = String::from_utf8(BASE64.decode(data_b64).unwrap()).unwrap();
                    if stream == "stderr" {
                        stderr_all.push_str(&text);
                    } else {
                        stdout_all.push_str(&text);
                    }
                }
                GuestResponse::StreamEnd {
                    outcome,
                    exit_code,
                    error,
                } => {
                    assert_eq!(outcome, "exited");
                    assert_eq!(exit_code, Some(0));
                    assert!(error.is_none());
                    ended = true;
                    break;
                }
                other => panic!("unexpected frame during stream: {other:?}"),
            }
        }
        assert!(ended);
        assert_eq!(stdout_all, "chunk1\nchunk2\n");
        assert_eq!(stderr_all, "err1\n");

        // Same persistent connection still serves subsequent requests cleanly.
        let health = serde_json::to_string(&GuestRequest::Health).unwrap();
        w.write_all(format!("{health}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let reply: GuestResponse =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert!(matches!(reply, GuestResponse::Ok { message, .. } if message == "alive"));

        // Timeout in ExecStream terminates cleanly with StreamEnd { outcome: "timeout" }.
        let to_req = serde_json::to_string(&GuestRequest::ExecStream {
            command: Some("sleep 5".to_string()),
            argv: None,
            cwd: "/tmp".to_string(),
            env: BTreeMap::new(),
            inherit_env: true,
            timeout_ms: Some(100),
            exec_uid: None,
            exec_gid: None,
        })
        .unwrap();
        w.write_all(format!("{to_req}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let to_reply: GuestResponse =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert!(matches!(
            to_reply,
            GuestResponse::StreamEnd { outcome, .. } if outcome == "timeout"
        ));

        srv.abort();
    }

    #[tokio::test]
    async fn exec_uid_gid_defaults_compatibly_and_applies_privilege_drop() {
        // Backward compatibility: legacy JSON without exec_uid / exec_gid parses cleanly.
        let legacy_json = r#"{"op":"exec_detailed","command":"echo ok","argv":null,"cwd":"/tmp"}"#;
        let parsed: GuestRequest = serde_json::from_str(legacy_json).unwrap();
        match parsed {
            GuestRequest::ExecDetailed {
                exec_uid, exec_gid, ..
            } => {
                assert!(exec_uid.is_none());
                assert!(exec_gid.is_none());
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        let cur_uid = unsafe { libc::geteuid() };
        let cur_gid = unsafe { libc::getegid() };
        let resp = handle_request(
            GuestRequest::ExecDetailed {
                command: Some("id -u".to_string()),
                argv: None,
                cwd: "/tmp".to_string(),
                env: BTreeMap::new(),
                inherit_env: true,
                timeout_ms: Some(5000),
                exec_uid: Some(cur_uid),
                exec_gid: Some(cur_gid),
            },
            false,
        )
        .await;
        match resp {
            GuestResponse::ExecDetailedOutput {
                outcome,
                exit_code,
                chunks,
                ..
            } => {
                assert_eq!(outcome, "exited");
                assert_eq!(exit_code, Some(0));
                let out: Vec<u8> = chunks
                    .into_iter()
                    .filter(|c| c.stream == "stdout")
                    .flat_map(|c| BASE64.decode(c.data_b64).unwrap())
                    .collect();
                assert_eq!(String::from_utf8_lossy(&out).trim(), cur_uid.to_string());
            }
            other => panic!("unexpected reply: {other:?}"),
        }

        // When running unprivileged, requesting a different UID must fail cleanly as spawn_error.
        if cur_uid != 0 {
            let denied = handle_request(
                GuestRequest::ExecDetailed {
                    command: Some("id -u".to_string()),
                    argv: None,
                    cwd: "/tmp".to_string(),
                    env: BTreeMap::new(),
                    inherit_env: true,
                    timeout_ms: Some(5000),
                    exec_uid: Some(0),
                    exec_gid: Some(0),
                },
                false,
            )
            .await;
            assert!(matches!(
                denied,
                GuestResponse::ExecDetailedOutput { outcome, .. } if outcome == "spawn_error"
            ));
        }
    }

    #[tokio::test]
    async fn guest_egress_proxy_bridge_relays_tcp_to_upstream_uds() {
        let dir = tempfile::tempdir().unwrap();
        let fake_vsock_uds = dir.path().join("v.sock_5201");
        let uds_listener = UnixListener::bind(&fake_vsock_uds).unwrap();

        // Simulated host-side vsock-to-EgressProxy responder.
        let host_task = tokio::spawn(async move {
            let (mut uds, _) = uds_listener.accept().await.unwrap();
            let mut req_buf = vec![0u8; 512];
            let n = uds.read(&mut req_buf).await.unwrap();
            let req = String::from_utf8_lossy(&req_buf[..n]);
            assert!(req.starts_with("GET http://example.com/hello HTTP/1.1"));
            uds.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nvsock-prox",
            )
            .await
            .unwrap();
            let _ = uds.shutdown().await;
        });

        let uds_path = fake_vsock_uds.clone();
        let bridge = start_egress_proxy_bridge_with_connector(None, 5201, move || {
            let p = uds_path.clone();
            async move { UnixStream::connect(p).await }
        })
        .await
        .unwrap();

        let mut client = TcpStream::connect(bridge.listen_addr()).await.unwrap();
        client
            .write_all(b"GET http://example.com/hello HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        assert!(resp.ends_with("vsock-prox"), "got: {resp}");

        host_task.await.unwrap();
        drop(bridge);
    }

    #[tokio::test]
    async fn non_root_exec_enables_no_new_privs_and_workspace_mount_sets_nosuid_nodev() {
        assert_ne!(WORKSPACE_MOUNT_FLAGS & libc::MS_NOSUID, 0);
        assert_ne!(WORKSPACE_MOUNT_FLAGS & libc::MS_NODEV, 0);
        assert_ne!(WORKSPACE_MOUNT_FLAGS & libc::MS_NOATIME, 0);

        let cur_uid = unsafe { libc::geteuid() };
        let cur_gid = unsafe { libc::getegid() };
        // Non-root execution (or any non-zero uid) must set NoNewPrivs: 1 in /proc/self/status.
        let exec_uid = if cur_uid == 0 {
            Some(1000)
        } else {
            Some(cur_uid)
        };
        let exec_gid = if cur_gid == 0 {
            Some(1000)
        } else {
            Some(cur_gid)
        };
        let resp = handle_request(
            GuestRequest::ExecDetailed {
                command: Some("grep '^NoNewPrivs:' /proc/self/status".to_string()),
                argv: None,
                cwd: "/tmp".to_string(),
                env: BTreeMap::new(),
                inherit_env: true,
                timeout_ms: Some(5000),
                exec_uid,
                exec_gid,
            },
            false,
        )
        .await;
        match resp {
            GuestResponse::ExecDetailedOutput {
                outcome,
                exit_code,
                chunks,
                ..
            } => {
                assert_eq!(outcome, "exited");
                assert_eq!(exit_code, Some(0));
                let out: Vec<u8> = chunks
                    .into_iter()
                    .filter(|c| c.stream == "stdout")
                    .flat_map(|c| BASE64.decode(c.data_b64).unwrap())
                    .collect();
                let s = String::from_utf8_lossy(&out);
                assert!(
                    s.contains("NoNewPrivs:\t1"),
                    "expected NoNewPrivs: 1 in /proc/self/status, got: {s:?}"
                );
            }
            other => panic!("unexpected reply: {other:?}"),
        }
    }

    #[tokio::test]
    async fn run_exec_stream_caps_output_at_8mib_and_kills_on_receiver_drop() {
        // 1. Output > 8 MiB is capped at MAX_EXEC_OUTPUT_BYTES plus truncation banner.
        let (tx, mut rx) = mpsc::channel::<GuestResponse>(64);
        let task = tokio::spawn(run_exec_stream(
            ExecParams {
                command: Some("dd if=/dev/zero bs=65536 count=144 2>/dev/null".to_string()),
                argv: None,
                cwd: "/tmp".to_string(),
                env: BTreeMap::new(),
                inherit_env: true,
                timeout_ms: Some(15_000),
                exec_uid: None,
                exec_gid: None,
            },
            tx,
        ));
        let mut stdout_bytes = 0usize;
        let mut saw_trunc_notice = false;
        let mut ended = false;
        while let Some(frame) = rx.recv().await {
            match frame {
                GuestResponse::StreamChunk { stream, data_b64 } => {
                    let data = BASE64.decode(data_b64).unwrap();
                    if stream == "stdout" {
                        stdout_bytes += data.len();
                    } else if String::from_utf8_lossy(&data).contains("truncated at 8 MiB") {
                        saw_trunc_notice = true;
                    }
                }
                GuestResponse::StreamEnd { outcome, .. } => {
                    assert_eq!(outcome, "exited");
                    ended = true;
                    break;
                }
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        task.await.unwrap();
        assert!(ended);
        assert_eq!(stdout_bytes, MAX_EXEC_OUTPUT_BYTES);
        assert!(
            saw_trunc_notice,
            "expected 8 MiB truncation banner on stderr"
        );

        // 2. Dropping receiver kills sleeping child process promptly via tx.closed().
        let (tx2, rx2) = mpsc::channel::<GuestResponse>(8);
        let t0 = tokio::time::Instant::now();
        let task2 = tokio::spawn(run_exec_stream(
            ExecParams {
                command: Some("sleep 30".to_string()),
                argv: None,
                cwd: "/tmp".to_string(),
                env: BTreeMap::new(),
                inherit_env: true,
                timeout_ms: Some(30_000),
                exec_uid: None,
                exec_gid: None,
            },
            tx2,
        ));
        tokio::time::sleep(Duration::from_millis(60)).await;
        drop(rx2);
        tokio::time::timeout(Duration::from_secs(3), task2)
            .await
            .expect("run_exec_stream did not abort promptly on receiver drop")
            .unwrap();
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "expected prompt kill on disconnect, took {:?}",
            t0.elapsed()
        );
    }

    #[tokio::test]
    async fn serve_unix_enforces_0700_parent_dir_and_0600_socket_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sockdir");
        std::fs::create_dir(&sub).unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sock = sub.join("agent.sock");

        let sock_clone = sock.clone();
        let srv = tokio::spawn(async move {
            let _ = serve_unix(&sock_clone, false).await;
        });
        for _ in 0..40 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(sock.exists(), "unix socket was not created");

        let dir_mode = std::fs::metadata(&sub).unwrap().permissions().mode() & 0o777;
        let sock_mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "parent dir mode should be 0o700");
        assert_eq!(sock_mode, 0o600, "socket mode should be 0o600");

        // Verify socket accepts connections cleanly after atomic rename.
        let _stream = UnixStream::connect(&sock).await.unwrap();
        srv.abort();
    }

    #[test]
    fn exec_uid_defaults_gid_and_sanitizes_root_home() {
        assert_eq!(
            resolve_exec_uid_gid(Some(1000), None),
            (Some(1000), Some(1000))
        );
        assert_eq!(
            resolve_exec_uid_gid(Some(1000), Some(2000)),
            (Some(1000), Some(2000))
        );
        assert_eq!(resolve_exec_uid_gid(None, Some(2000)), (None, Some(2000)));
        assert_eq!(resolve_exec_uid_gid(None, None), (None, None));

        assert_eq!(sanitize_inherited_home(Some("/root"), true), Some("/tmp"));
        assert_eq!(
            sanitize_inherited_home(Some("/root/sub"), true),
            Some("/tmp")
        );
        assert_eq!(sanitize_inherited_home(Some("/home/dev"), true), None);
        assert_eq!(sanitize_inherited_home(Some("/root"), false), None);
        assert_eq!(sanitize_inherited_home(None, true), None);
    }

    #[tokio::test]
    async fn handle_client_and_sync_connection_kill_silent_exec_stream_on_peer_disconnect() {
        use std::io::Write;
        use std::os::unix::net::UnixStream as StdUnixStream;

        let dir = tempfile::tempdir().unwrap();

        // 1. Async UnixStream (`handle_client`): silent command writing its PID then sleeping 30s
        //    must be killed immediately when client disconnects.
        let pid_file_async = dir.path().join("async.pid");
        let (srv_stream, mut cli_stream) = UnixStream::pair().unwrap();
        let srv_task = tokio::spawn(handle_client(srv_stream, false));
        let req = serde_json::to_string(&GuestRequest::ExecStream {
            command: Some(format!("echo $$ > {}; sleep 30", pid_file_async.display())),
            argv: None,
            cwd: "/tmp".to_string(),
            env: BTreeMap::new(),
            inherit_env: true,
            timeout_ms: Some(30_000),
            exec_uid: None,
            exec_gid: None,
        })
        .unwrap();
        cli_stream
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        cli_stream.flush().await.unwrap();

        for _ in 0..50 {
            if pid_file_async.exists()
                && !std::fs::read_to_string(&pid_file_async)
                    .unwrap_or_default()
                    .trim()
                    .is_empty()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let child_pid_async: i32 = std::fs::read_to_string(&pid_file_async)
            .unwrap()
            .trim()
            .parse()
            .unwrap();

        // Disconnect client without reading anything further.
        drop(cli_stream);
        tokio::time::timeout(Duration::from_secs(3), srv_task)
            .await
            .expect("handle_client did not cancel silent ExecStream promptly on peer disconnect")
            .unwrap();
        assert_ne!(
            unsafe { libc::kill(child_pid_async, 0) },
            0,
            "silent child process {child_pid_async} must be dead after async peer disconnect"
        );

        // 2. Sync vsock-style connection (`handle_sync_connection`): silent command must also be
        //    killed immediately when host disconnects.
        let pid_file_sync = dir.path().join("sync.pid");
        let (srv_std, mut cli_std) = StdUnixStream::pair().unwrap();
        let srv_fd: OwnedFd = srv_std.into();
        let rt_handle = tokio::runtime::Handle::current();
        let sync_task = tokio::task::spawn_blocking(move || {
            handle_sync_connection(srv_fd, false, rt_handle);
        });
        let req_sync = serde_json::to_string(&GuestRequest::ExecStream {
            command: Some(format!("echo $$ > {}; sleep 30", pid_file_sync.display())),
            argv: None,
            cwd: "/tmp".to_string(),
            env: BTreeMap::new(),
            inherit_env: true,
            timeout_ms: Some(30_000),
            exec_uid: None,
            exec_gid: None,
        })
        .unwrap();
        cli_std
            .write_all(format!("{req_sync}\n").as_bytes())
            .unwrap();
        cli_std.flush().unwrap();

        for _ in 0..50 {
            if pid_file_sync.exists()
                && !std::fs::read_to_string(&pid_file_sync)
                    .unwrap_or_default()
                    .trim()
                    .is_empty()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let child_pid_sync: i32 = std::fs::read_to_string(&pid_file_sync)
            .unwrap()
            .trim()
            .parse()
            .unwrap();

        drop(cli_std);
        tokio::time::timeout(Duration::from_secs(3), sync_task)
            .await
            .expect("handle_sync_connection did not cancel silent ExecStream promptly on peer disconnect")
            .unwrap();
        assert_ne!(
            unsafe { libc::kill(child_pid_sync, 0) },
            0,
            "silent child process {child_pid_sync} must be dead after sync peer disconnect"
        );
    }

    #[test]
    fn dual_path_sanitization_rejects_traversal_and_absolute_paths() {
        assert_eq!(
            sanitize_relative_subpath("node_modules").unwrap(),
            "node_modules"
        );
        assert_eq!(
            sanitize_relative_subpath("./apps/web/node_modules/").unwrap(),
            "apps/web/node_modules"
        );
        assert_eq!(sanitize_relative_subpath(".next").unwrap(), ".next");
        assert_eq!(sanitize_relative_subpath("a//b/./c").unwrap(), "a/b/c");

        for bad in [
            "",
            ".",
            "./",
            "..",
            "../etc",
            "apps/../../etc/passwd",
            "/etc/passwd",
            "/workspace/node_modules",
            "foo\0bar",
        ] {
            assert!(
                sanitize_relative_subpath(bad).is_err(),
                "path '{bad}' MUST be rejected"
            );
        }
    }

    #[test]
    fn dual_project_bind_dir_auto_detection_and_merge_sanitization() {
        let dir = tempfile::tempdir().unwrap();
        assert!(detect_project_bind_dirs(dir.path()).is_empty());

        std::fs::write(dir.path().join("package.json"), b"{}").unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), b"[package]\n").unwrap();
        std::fs::write(dir.path().join("pyproject.toml"), b"[project]\n").unwrap();

        let detected = detect_project_bind_dirs(dir.path());
        assert_eq!(
            detected,
            vec![
                ".next".to_string(),
                ".venv".to_string(),
                "node_modules".to_string(),
                "target".to_string(),
            ]
        );

        // Merge with explicit monorepo subpaths; parent paths appear before deeper children.
        let resolved = resolve_bind_dirs(
            dir.path(),
            &[
                "./apps/web/node_modules/".to_string(),
                "apps".to_string(),
                "target".to_string(),
            ],
            true,
        )
        .unwrap();
        assert!(resolved.contains(&"apps".to_string()));
        assert!(resolved.contains(&"apps/web/node_modules".to_string()));
        assert!(resolved.contains(&"node_modules".to_string()));
        assert!(resolved.contains(&".next".to_string()));
        assert!(resolved.contains(&"target".to_string()));
        assert!(resolved.contains(&".venv".to_string()));
        let pos_apps = resolved.iter().position(|p| p == "apps").unwrap();
        let pos_child = resolved
            .iter()
            .position(|p| p == "apps/web/node_modules")
            .unwrap();
        assert!(
            pos_apps < pos_child,
            "parent bind dir must be mounted before nested child: {resolved:?}"
        );

        // Invalid explicit path fails closed.
        assert!(resolve_bind_dirs(dir.path(), &["../escape".to_string()], true).is_err());
        assert!(resolve_bind_dirs(dir.path(), &["/abs/path".to_string()], true).is_err());

        // Python `.venv` directory alone triggers `.venv` detection too.
        let py_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(py_dir.path().join(".venv")).unwrap();
        assert_eq!(
            detect_project_bind_dirs(py_dir.path()),
            vec![".venv".to_string()]
        );
    }

    #[test]
    fn dual_handoff_unmount_order_is_strictly_descending_by_path_length() {
        let mounts = vec![
            "/workspace/target".to_string(),
            "/workspace/apps/web/node_modules".to_string(),
            "/workspace/.next".to_string(),
            "/workspace/apps/web/.next".to_string(),
            "/workspace/target".to_string(),
            "/workspace/apps".to_string(),
        ];
        let ordered = sort_bind_mounts_for_unmount(&mounts);
        assert_eq!(ordered.len(), 5, "duplicates must be collapsed");
        assert_eq!(ordered[0], "/workspace/apps/web/node_modules");
        assert_eq!(ordered[1], "/workspace/apps/web/.next");
        assert_eq!(ordered[2], "/workspace/target");
        assert_eq!(ordered[3], "/workspace/.next");
        assert_eq!(ordered[4], "/workspace/apps");
        for pair in ordered.windows(2) {
            assert!(
                pair[0].len() >= pair[1].len(),
                "unmount order must be non-increasing by length: {ordered:?}"
            );
        }
    }

    #[test]
    fn dual_proc_straggler_scanner_matches_cwd_root_fd_maps_and_skips_pid1_self_and_unrelated() {
        let prefixes = vec!["/workspace".to_string(), "/run/kelson-scratch".to_string()];

        // Boundary and `(deleted)` unit checks.
        assert!(path_references_mount("/workspace", &prefixes));
        assert!(path_references_mount("/workspace/app/index.js", &prefixes));
        assert!(path_references_mount(
            "/workspace/app/log.txt (deleted)",
            &prefixes
        ));
        assert!(path_references_mount(
            "/run/kelson-scratch/tree/node_modules",
            &prefixes
        ));
        assert!(!path_references_mount("/workspace2/file", &prefixes));
        assert!(!path_references_mount(
            "/run/kelson-scratch-other",
            &prefixes
        ));
        assert!(!path_references_mount("/tmp/unrelated", &prefixes));

        assert!(maps_line_references_mount(
            "7f0000000000-7f0000010000 r-xp 00000000 08:01 12345   /workspace/my app/lib.so (deleted)\n",
            &prefixes
        ));
        assert!(!maps_line_references_mount(
            "7f0000000000-7f0000010000 rw-p 00000000 00:00 0 \n",
            &prefixes
        ));
        assert!(!maps_line_references_mount(
            "7f0000000000-7f0000010000 r-xp 00000000 08:01 99      /usr/lib/libc.so.6\n",
            &prefixes
        ));

        // Synthetic `/proc` tree verification.
        let fake_proc = tempfile::tempdir().unwrap();
        let mk_proc = |pid: u32| {
            let d = fake_proc.path().join(pid.to_string());
            std::fs::create_dir_all(d.join("fd")).unwrap();
            d
        };

        // PID 1 (init) referencing /workspace -> MUST be skipped.
        let p1 = mk_proc(1);
        std::os::unix::fs::symlink("/workspace", p1.join("cwd")).unwrap();

        // self_pid (999) referencing /workspace -> MUST be skipped.
        let pself = mk_proc(999);
        std::os::unix::fs::symlink("/workspace", pself.join("cwd")).unwrap();

        // PID 100: cwd under /workspace.
        let p100 = mk_proc(100);
        std::os::unix::fs::symlink("/workspace/src", p100.join("cwd")).unwrap();

        // PID 101: root on /run/kelson-scratch.
        let p101 = mk_proc(101);
        std::os::unix::fs::symlink("/run/kelson-scratch", p101.join("root")).unwrap();

        // PID 102: open deleted fd under /workspace.
        let p102 = mk_proc(102);
        std::os::unix::fs::symlink("/tmp", p102.join("cwd")).unwrap();
        std::os::unix::fs::symlink("/workspace/dev.log (deleted)", p102.join("fd/3")).unwrap();

        // PID 103: mmap referencing /run/kelson-scratch/tree/target/debug/bin.
        let p103 = mk_proc(103);
        std::os::unix::fs::symlink("/tmp", p103.join("cwd")).unwrap();
        std::fs::write(
            p103.join("maps"),
            "555555554000-555555560000 r-xp 00000000 fe:01 777 /run/kelson-scratch/tree/target/debug/bin\n",
        )
        .unwrap();

        // PID 104: unrelated process + prefix-adjacent `/workspace2` -> MUST NOT match.
        let p104 = mk_proc(104);
        std::os::unix::fs::symlink("/workspace2/other", p104.join("cwd")).unwrap();
        std::os::unix::fs::symlink("/tmp/foo", p104.join("fd/4")).unwrap();
        std::fs::write(
            p104.join("maps"),
            "7f0000-7f1000 r--p 00000000 08:01 1 /usr/bin/sh\n",
        )
        .unwrap();

        let found = find_straggler_pids_in_proc(fake_proc.path(), 999, &prefixes);
        assert_eq!(found, vec![100, 101, 102, 103]);
    }

    #[tokio::test]
    async fn tiered_apply_overlay_handles_deletes_dirs_atomic_files_modes_mtimes_and_absolute_symlinks()
     {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let root_dir = tempfile::tempdir().unwrap();
        let ext_dir = tempfile::tempdir().unwrap();
        let ext_keep = ext_dir.path().join("do_not_delete.txt");
        std::fs::write(&ext_keep, b"outside").unwrap();

        // Pre-populate files/dirs to mutate and delete.
        std::fs::create_dir_all(root_dir.path().join("old_dir/nested")).unwrap();
        std::fs::write(root_dir.path().join("old_dir/nested/stale.txt"), b"gone").unwrap();
        std::fs::write(root_dir.path().join("morph_to_dir"), b"was-file").unwrap();
        std::fs::create_dir_all(root_dir.path().join("morph_to_file/sub")).unwrap();
        std::fs::write(root_dir.path().join("morph_to_file/sub/x"), b"was-dir").unwrap();
        std::os::unix::fs::symlink(ext_dir.path(), root_dir.path().join("ext_link")).unwrap();

        let target_mtime_ns: i64 = 1_700_000_123_456_789_000;
        let cur_uid = unsafe { libc::geteuid() };
        let cur_gid = unsafe { libc::getegid() };

        // Deliberately list child file BEFORE its parent Dir entry to prove dirs-before-children sorting!
        let req = GuestRequest::ApplyOverlay {
            mount_point: Some(root_dir.path().to_string_lossy().into_owned()),
            deleted_subtrees: vec![
                "old_dir".to_string(),
                "ext_link".to_string(),
                "nonexistent/ignored".to_string(),
            ],
            upserts: vec![
                GuestOverlayUpsert {
                    path: "src/app.sh".to_string(),
                    kind: GuestOverlayUpsertKind::File {
                        data_b64: BASE64.encode(b"#!/bin/sh\necho v2\n"),
                        mode: Some(0o755),
                        mtime_ns: Some(target_mtime_ns),
                    },
                },
                GuestOverlayUpsert {
                    path: "src".to_string(),
                    kind: GuestOverlayUpsertKind::Dir { mode: Some(0o750) },
                },
                GuestOverlayUpsert {
                    path: "morph_to_dir".to_string(),
                    kind: GuestOverlayUpsertKind::Dir { mode: Some(0o755) },
                },
                GuestOverlayUpsert {
                    path: "morph_to_file".to_string(),
                    kind: GuestOverlayUpsertKind::File {
                        data_b64: BASE64.encode(b"now-a-file"),
                        mode: Some(0o640),
                        mtime_ns: None,
                    },
                },
                GuestOverlayUpsert {
                    path: ".venv/bin/python".to_string(),
                    kind: GuestOverlayUpsertKind::Symlink {
                        target: "/usr/bin/python3".to_string(),
                    },
                },
                GuestOverlayUpsert {
                    path: "latest.sh".to_string(),
                    kind: GuestOverlayUpsertKind::Symlink {
                        target: "src/app.sh".to_string(),
                    },
                },
            ],
            uid: Some(cur_uid),
            gid: Some(cur_gid),
        };

        // Round-trip through JSON to verify serde tagging/flattening!
        let wire = serde_json::to_string(&req).unwrap();
        let parsed: GuestRequest = serde_json::from_str(&wire).unwrap();
        let resp = handle_request(parsed, false).await;
        assert!(
            matches!(resp, GuestResponse::Ok { dry_run: false, .. }),
            "expected Ok from ApplyOverlay, got: {resp:?}"
        );

        assert!(!root_dir.path().join("old_dir").exists());
        assert!(std::fs::symlink_metadata(root_dir.path().join("ext_link")).is_err());
        assert!(
            ext_keep.exists(),
            "deleting symlink in overlay MUST NOT delete external target!"
        );

        let src_meta = std::fs::metadata(root_dir.path().join("src")).unwrap();
        assert!(src_meta.is_dir());
        assert_eq!(src_meta.permissions().mode() & 0o777, 0o750);

        let app_path = root_dir.path().join("src/app.sh");
        assert_eq!(std::fs::read(&app_path).unwrap(), b"#!/bin/sh\necho v2\n");
        let app_meta = std::fs::metadata(&app_path).unwrap();
        assert_eq!(app_meta.permissions().mode() & 0o777, 0o755);
        assert_eq!(app_meta.mtime(), target_mtime_ns.div_euclid(1_000_000_000));
        assert_eq!(
            app_meta.mtime_nsec(),
            target_mtime_ns.rem_euclid(1_000_000_000)
        );

        assert!(root_dir.path().join("morph_to_dir").is_dir());
        assert_eq!(
            std::fs::read(root_dir.path().join("morph_to_file")).unwrap(),
            b"now-a-file"
        );
        assert_eq!(
            std::fs::read_link(root_dir.path().join(".venv/bin/python")).unwrap(),
            std::path::PathBuf::from("/usr/bin/python3")
        );
        assert_eq!(
            std::fs::read_link(root_dir.path().join("latest.sh")).unwrap(),
            std::path::PathBuf::from("src/app.sh")
        );

        // No temporary `.kelson-ovl-*.tmp` files left behind.
        for entry in std::fs::read_dir(root_dir.path().join("src")).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!name.contains(".kelson-ovl-"), "orphan temp file: {name}");
        }

        // Path traversal and symlink parent escape MUST be rejected.
        let bad_resp = handle_request(
            GuestRequest::ApplyOverlay {
                mount_point: Some(root_dir.path().to_string_lossy().into_owned()),
                deleted_subtrees: vec!["../escape".to_string()],
                upserts: vec![],
                uid: None,
                gid: None,
            },
            false,
        )
        .await;
        assert!(matches!(bad_resp, GuestResponse::Error { .. }));

        std::os::unix::fs::symlink(ext_dir.path(), root_dir.path().join("escape_dir")).unwrap();
        let sym_escape = handle_request(
            GuestRequest::ApplyOverlay {
                mount_point: Some(root_dir.path().to_string_lossy().into_owned()),
                deleted_subtrees: vec![],
                upserts: vec![GuestOverlayUpsert {
                    path: "escape_dir/pwned.txt".to_string(),
                    kind: GuestOverlayUpsertKind::File {
                        data_b64: BASE64.encode(b"bad"),
                        mode: None,
                        mtime_ns: None,
                    },
                }],
                uid: None,
                gid: None,
            },
            false,
        )
        .await;
        assert!(matches!(sym_escape, GuestResponse::Error { .. }));
        assert!(!ext_dir.path().join("pwned.txt").exists());
    }

    #[tokio::test]
    async fn dual_scratch_env_redirects_inherited_by_exec_and_overridable_by_caller() {
        let scratch = tempfile::tempdir().unwrap();
        let scratch_str = scratch.path().to_string_lossy().into_owned();
        let cur_uid = unsafe { libc::geteuid() };
        let cur_gid = unsafe { libc::getegid() };

        let redirects = create_scratch_env_dirs(&scratch_str, cur_uid, cur_gid, false).unwrap();
        assert_eq!(redirects.len(), SCRATCH_ENV_REDIRECTS.len());
        for (env_key, subdir) in SCRATCH_ENV_REDIRECTS {
            let expected = format!("{}/env/{subdir}", scratch_str.trim_end_matches('/'));
            assert_eq!(
                redirects.get(*env_key).map(String::as_str),
                Some(expected.as_str())
            );
            assert!(Path::new(&expected).is_dir());
        }

        // Install redirects in daemon state and verify ExecDetailed inherits them + caller wins on override.
        let _state_lock = DUAL_STATE_TEST_LOCK.lock().await;
        struct StateResetGuard;
        impl Drop for StateResetGuard {
            fn drop(&mut self) {
                if let Ok(mut s) = DUAL_WORKSPACE_STATE.lock() {
                    *s = DualWorkspaceState::default();
                }
            }
        }
        let _guard = StateResetGuard;
        {
            let mut s = DUAL_WORKSPACE_STATE.lock().unwrap();
            s.env_redirects = redirects.clone();
        }

        let mut caller_env = BTreeMap::new();
        caller_env.insert("CARGO_HOME".to_string(), "/custom/cargo".to_string());
        let resp = handle_request(
            GuestRequest::ExecDetailed {
                command: Some(
                    "printf '%s|%s|%s' \"$CARGO_HOME\" \"$UV_CACHE_DIR\" \"$PYTHONPYCACHEPREFIX\""
                        .to_string(),
                ),
                argv: None,
                cwd: "/tmp".to_string(),
                env: caller_env,
                inherit_env: false,
                timeout_ms: Some(5000),
                exec_uid: None,
                exec_gid: None,
            },
            false,
        )
        .await;
        match resp {
            GuestResponse::ExecDetailedOutput {
                outcome,
                exit_code,
                chunks,
                ..
            } => {
                assert_eq!(outcome, "exited");
                assert_eq!(exit_code, Some(0));
                let out: Vec<u8> = chunks
                    .into_iter()
                    .filter(|c| c.stream == "stdout")
                    .flat_map(|c| BASE64.decode(c.data_b64).unwrap())
                    .collect();
                let rendered = String::from_utf8(out).unwrap();
                assert_eq!(
                    rendered,
                    format!(
                        "/custom/cargo|{}|{}",
                        redirects["UV_CACHE_DIR"], redirects["PYTHONPYCACHEPREFIX"]
                    )
                );
            }
            other => panic!("unexpected exec response: {other:?}"),
        }
    }

    #[tokio::test]
    async fn dual_protocol_serde_defaults_dry_run_and_ioctl_constants() {
        assert_eq!(FIFREEZE as u32, 0xC004_5877);
        assert_eq!(FITHAW as u32, 0xC004_5878);

        // Minimal PrepareDualWorkspace JSON exercises all serde defaults.
        let prep_json = r#"{"op":"prepare_dual_workspace","source_device":"/dev/vdb","mount_point":"/workspace"}"#;
        let prep: GuestRequest = serde_json::from_str(prep_json).unwrap();
        match &prep {
            GuestRequest::PrepareDualWorkspace {
                source_device,
                scratch_device,
                mount_point,
                scratch_mount_point,
                bind_dirs,
                auto_detect_bind_dirs,
                flush_block_cache,
                uid,
                gid,
                host_unix_time_ns,
            } => {
                assert_eq!(source_device, "/dev/vdb");
                assert!(scratch_device.is_none());
                assert_eq!(mount_point, "/workspace");
                assert_eq!(scratch_mount_point, "/run/kelson-scratch");
                assert!(bind_dirs.is_empty());
                assert!(*auto_detect_bind_dirs);
                assert!(*flush_block_cache);
                assert!(uid.is_none() && gid.is_none() && host_unix_time_ns.is_none());
            }
            other => panic!("unexpected variant: {other:?}"),
        }
        assert!(matches!(
            handle_request(prep, false).await,
            GuestResponse::Ok { dry_run: true, .. }
        ));

        // Minimal HandoffDualWorkspace JSON exercises defaults.
        let ho_json = r#"{"op":"handoff_dual_workspace","mount_point":"/workspace"}"#;
        let ho: GuestRequest = serde_json::from_str(ho_json).unwrap();
        assert!(matches!(
            handle_request(ho, false).await,
            GuestResponse::Ok { dry_run: true, .. }
        ));

        // FreezeWorkspace & ThawWorkspace dry-run roundtrip.
        let frz: GuestRequest = serde_json::from_str(
            r#"{"op":"freeze_workspace","mount_points":["/workspace","/run/kelson-scratch"]}"#,
        )
        .unwrap();
        assert!(matches!(
            handle_request(frz, false).await,
            GuestResponse::Ok { dry_run: true, .. }
        ));
        let thaw: GuestRequest = serde_json::from_str(
            r#"{"op":"thaw_workspace","mount_points":["/workspace","/run/kelson-scratch"]}"#,
        )
        .unwrap();
        assert!(matches!(
            handle_request(thaw, false).await,
            GuestResponse::Ok { dry_run: true, .. }
        ));
    }

    #[test]
    fn scratch_env_and_bind_src_reject_symlinks_componentwise() {
        let scratch = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let cur_uid = unsafe { libc::geteuid() };
        let cur_gid = unsafe { libc::getegid() };

        // 1. Symlink at `scratch_root/env` MUST be rejected.
        std::os::unix::fs::symlink(outside.path(), scratch.path().join("env")).unwrap();
        let err =
            create_scratch_env_dirs(scratch.path().to_str().unwrap(), cur_uid, cur_gid, false)
                .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        std::fs::remove_file(scratch.path().join("env")).unwrap();

        // 2. Symlink at `scratch_root/tree` MUST be rejected.
        std::os::unix::fs::symlink(outside.path(), scratch.path().join("tree")).unwrap();
        let err =
            create_scratch_env_dirs(scratch.path().to_str().unwrap(), cur_uid, cur_gid, false)
                .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        std::fs::remove_file(scratch.path().join("tree")).unwrap();

        // 3. Clean creation succeeds and rejects symlink planted at `env/cargo`.
        create_scratch_env_dirs(scratch.path().to_str().unwrap(), cur_uid, cur_gid, false).unwrap();
        std::fs::remove_dir(scratch.path().join("env/cargo")).unwrap();
        std::os::unix::fs::symlink(outside.path(), scratch.path().join("env/cargo")).unwrap();
        let err =
            create_scratch_env_dirs(scratch.path().to_str().unwrap(), cur_uid, cur_gid, false)
                .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        // 4. `prepare_scratch_bind_src_dir` rejects symlink intermediate (`tree/apps -> outside`)
        //    AND symlink leaf (`tree/ok/node_modules -> outside`).
        let tree_root = scratch.path().join("tree");
        let bound_set: BTreeSet<String> =
            ["apps/web/node_modules".to_string()].into_iter().collect();
        std::os::unix::fs::symlink(outside.path(), tree_root.join("apps")).unwrap();
        let err = prepare_scratch_bind_src_dir(
            &tree_root,
            "apps/web/node_modules",
            &bound_set,
            cur_uid,
            cur_gid,
            false,
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            !outside.path().join("web").exists(),
            "must never create subdirectories across symlinked scratch ancestor"
        );
        std::fs::remove_file(tree_root.join("apps")).unwrap();

        std::fs::create_dir_all(tree_root.join("apps/web")).unwrap();
        std::os::unix::fs::symlink(outside.path(), tree_root.join("apps/web/node_modules"))
            .unwrap();
        let err = prepare_scratch_bind_src_dir(
            &tree_root,
            "apps/web/node_modules",
            &bound_set,
            cur_uid,
            cur_gid,
            false,
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        // 5. `create_dir_all_owned` also refuses symlink ancestors without touching outside dirs.
        let ws = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), ws.path().join("escape")).unwrap();
        let err = create_dir_all_owned(
            &ws.path().join("escape/sub/leaf"),
            ws.path(),
            Some(cur_uid),
            Some(cur_gid),
            false,
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(!outside.path().join("sub").exists());
    }

    #[test]
    fn apply_overlay_strips_suid_sgid_and_sticky_bits() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let upserts = vec![
            GuestOverlayUpsert {
                path: "bin".to_string(),
                kind: GuestOverlayUpsertKind::Dir { mode: Some(0o2755) },
            },
            GuestOverlayUpsert {
                path: "bin/tool".to_string(),
                kind: GuestOverlayUpsertKind::File {
                    data_b64: BASE64.encode(b"#!/bin/sh\n"),
                    mode: Some(0o4755),
                    mtime_ns: None,
                },
            },
        ];
        apply_overlay_native(root.path(), &[], &upserts, None, None, false).unwrap();

        let dir_mode = std::fs::metadata(root.path().join("bin"))
            .unwrap()
            .permissions()
            .mode();
        let file_mode = std::fs::metadata(root.path().join("bin/tool"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(dir_mode & 0o7777, 0o755, "SGID bit must be stripped on dir");
        assert_eq!(
            file_mode & 0o7777,
            0o755,
            "SUID bit must be stripped on file"
        );
    }

    #[test]
    fn read_file_bounded_rejects_fifo_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let dir = tempfile::tempdir().unwrap();
        let fifo_path = dir.path().join("trap.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        let err = read_file_bounded(fifo_path.to_str().unwrap()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn thaw_workspace_attempts_all_mounts_and_tolerates_already_unfrozen_einval() {
        let mounts = vec![
            "/workspace".to_string(),
            "/run/kelson-scratch".to_string(),
            "/mnt/extra".to_string(),
        ];

        // Even if mount #1 returns EIO, mounts #2 and #3 MUST still be thawed!
        let mut attempted = Vec::new();
        let err = thaw_workspace_with(&mounts, |mp| {
            attempted.push(mp.to_string());
            if mp == "/workspace" {
                Err(std::io::Error::from_raw_os_error(libc::EIO))
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EIO));
        assert_eq!(attempted, mounts);

        // EINVAL (already thawed) is tolerated without failing the remaining mounts.
        let mut attempted_einval = Vec::new();
        let count = thaw_workspace_with(&mounts, |mp| {
            attempted_einval.push(mp.to_string());
            if mp == "/workspace" {
                Err(std::io::Error::from_raw_os_error(libc::EINVAL))
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert_eq!(attempted_einval, mounts);
        assert_eq!(count, 2);
    }

    static DUAL_STATE_TEST_LOCK: AsyncMutex<()> = AsyncMutex::const_new(());

    #[test]
    fn handoff_dual_workspace_updates_state_incrementally_on_partial_umount_error() {
        let _test_lock = DUAL_STATE_TEST_LOCK.blocking_lock();
        struct StateResetGuard;
        impl Drop for StateResetGuard {
            fn drop(&mut self) {
                if let Ok(mut s) = DUAL_WORKSPACE_STATE.lock() {
                    *s = DualWorkspaceState::default();
                }
            }
        }
        let _guard = StateResetGuard;

        {
            let mut s = DUAL_WORKSPACE_STATE.lock().unwrap();
            *s = DualWorkspaceState::default();
            s.active_mount_point = Some("/workspace".to_string());
            s.active_scratch_mount_point = Some("/run/kelson-scratch".to_string());
            s.active_bind_mounts = vec![b"/workspace/node_modules".to_vec()];
            s.env_redirects = build_scratch_env_redirects("/run/kelson-scratch");
        }

        // Simulate bind mount & scratch unmounting cleanly, then `/workspace` failing with EBUSY.
        let err = handoff_dual_workspace_unmount_with(
            "/workspace",
            Some("/run/kelson-scratch"),
            &["/workspace/node_modules".to_string()],
            |_mp| Ok(true),
            |_mp| Ok(()),
            |mp, _tol| {
                if mp == "/workspace" {
                    Err(std::io::Error::from_raw_os_error(libc::EBUSY))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBUSY));

        {
            let s = DUAL_WORKSPACE_STATE.lock().unwrap();
            assert!(
                s.active_bind_mounts.is_empty(),
                "unmounted bind mounts must be cleared immediately"
            );
            assert!(
                s.active_scratch_mount_point.is_none(),
                "unmounted scratch mount point must be cleared immediately"
            );
            assert!(
                s.env_redirects.is_empty(),
                "env_redirects must be cleared as soon as scratch is unmounted"
            );
            assert_eq!(s.active_mount_point.as_deref(), Some("/workspace"));
            assert!(
                s.last_handed_off_mount_point.is_none(),
                "failed primary unmount must not mark primary as handed off"
            );
        }

        // Retry with explicit `Some("/run/kelson-scratch")` when scratch is ALREADY unmounted
        // (`is_mounted_fn` returns false for scratch, true for `/workspace`): MUST skip sync/umount
        // on scratch instead of failing `ensure_separate_mount`, and cleanly unmount `/workspace`!
        let mut synced = Vec::new();
        let mut unmounted = Vec::new();
        let retry_binds = handoff_dual_workspace_unmount_with(
            "/workspace",
            Some("/run/kelson-scratch"),
            &[],
            |mp| Ok(mp == "/workspace"),
            |mp| {
                synced.push(mp.to_string());
                if mp == "/run/kelson-scratch" {
                    Err(std::io::Error::other(
                        "scratch must not be synced when already unmounted",
                    ))
                } else {
                    Ok(())
                }
            },
            |mp, _tol| {
                unmounted.push(mp.to_string());
                Ok(())
            },
        )
        .expect("retry after partial unmount must skip already-unmounted scratch and succeed");
        assert_eq!(retry_binds, 0);
        assert_eq!(synced, vec!["/workspace".to_string()]);
        assert_eq!(unmounted, vec!["/workspace".to_string()]);
        {
            let s = DUAL_WORKSPACE_STATE.lock().unwrap();
            assert!(s.active_mount_point.is_none());
            assert_eq!(s.last_handed_off_mount_point.as_deref(), Some("/workspace"));
        }

        // Idempotent retry when a previous handoff already succeeded on `/workspace` (e.g. vsock
        // timed out before host read Ok) and neither mount is mounted anymore succeeds without
        // calling sync/umount again.
        let mut post_synced = Vec::new();
        let mut post_unmounted = Vec::new();
        handoff_dual_workspace_unmount_with(
            "/workspace",
            Some("/run/kelson-scratch"),
            &[],
            |_mp| Ok(false),
            |mp| {
                post_synced.push(mp.to_string());
                Ok(())
            },
            |mp, _tol| {
                post_unmounted.push(mp.to_string());
                Ok(())
            },
        )
        .expect("idempotent retry after completed handoff must succeed");
        assert!(post_synced.is_empty());
        assert!(post_unmounted.is_empty());

        // Calling handoff for an unrelated never-mounted path must still invoke sync_fn (which
        // enforces `ensure_separate_mount`) and fail closed.
        let err_bogus = handoff_dual_workspace_unmount_with(
            "/etc",
            None,
            &[],
            |_mp| Ok(false),
            |mp| {
                Err(std::io::Error::other(format!(
                    "mount point {mp} is not mounted on a separate device"
                )))
            },
            |_mp, _tol| Ok(()),
        )
        .unwrap_err();
        assert!(
            err_bogus
                .to_string()
                .contains("not mounted on a separate device")
        );
    }

    #[test]
    fn is_separate_mount_distinguishes_mounted_fs_from_plain_dir_and_missing_path() {
        assert!(
            is_separate_mount("/proc").unwrap(),
            "/proc must be detected as a separate mount from /"
        );
        let tmp = tempfile::tempdir().unwrap();
        let plain_child = tmp.path().join("unmounted-scratch");
        std::fs::create_dir(&plain_child).unwrap();
        assert!(
            !is_separate_mount(plain_child.to_str().unwrap()).unwrap(),
            "plain child directory on same device as parent must return false"
        );
        let missing = tmp.path().join("does-not-exist");
        assert!(
            !is_separate_mount(missing.to_str().unwrap()).unwrap(),
            "nonexistent mount target must return false"
        );
    }

    #[tokio::test]
    async fn prepare_workspace_and_sync_clock_serde_roundtrip() {
        // Legacy PrepareWorkspace JSON without `host_unix_time_ns` still deserializes cleanly.
        let legacy: GuestRequest = serde_json::from_str(
            r#"{"op":"prepare_workspace","device":"/dev/vdb","mount_point":"/workspace"}"#,
        )
        .unwrap();
        assert!(matches!(
            legacy,
            GuestRequest::PrepareWorkspace {
                host_unix_time_ns: None,
                ..
            }
        ));

        let with_clock: GuestRequest = serde_json::from_str(
            r#"{"op":"prepare_workspace","device":"/dev/vdb","mount_point":"/workspace","host_unix_time_ns":1798600000000000000}"#,
        )
        .unwrap();
        assert!(matches!(
            with_clock,
            GuestRequest::PrepareWorkspace {
                host_unix_time_ns: Some(1_798_600_000_000_000_000),
                ..
            }
        ));

        let sync_clk: GuestRequest =
            serde_json::from_str(r#"{"op":"sync_clock","host_unix_time_ns":1798600000000000000}"#)
                .unwrap();
        assert!(matches!(
            handle_request(sync_clk, false).await,
            GuestResponse::Ok { dry_run: true, .. }
        ));
    }

    #[test]
    fn create_dir_all_owned_and_dual_binds_pin_directory_fds_across_symlink_swap() {
        use std::os::unix::fs::MetadataExt;

        let cur_uid = unsafe { libc::geteuid() };
        let cur_gid = unsafe { libc::getegid() };

        let workspace = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();

        // 1. `create_dir_all_owned` returns a pinned OwnedFd matching the final directory inode
        //    (and handles target == root cleanly via F_DUPFD_CLOEXEC).
        let root_fd = create_dir_all_owned(
            workspace.path(),
            workspace.path(),
            Some(cur_uid),
            Some(cur_gid),
            false,
        )
        .unwrap();
        let mut root_st: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(root_fd.as_raw_fd(), &mut root_st) }, 0);
        let root_meta = std::fs::metadata(workspace.path()).unwrap();
        assert_eq!(root_st.st_ino, root_meta.ino());
        assert_eq!(root_st.st_dev, root_meta.dev());

        let leaf_path = workspace.path().join("deep/nested/dir");
        let leaf_fd = create_dir_all_owned(
            &leaf_path,
            workspace.path(),
            Some(cur_uid),
            Some(cur_gid),
            false,
        )
        .unwrap();
        let mut leaf_st: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(leaf_fd.as_raw_fd(), &mut leaf_st) }, 0);
        let leaf_meta = std::fs::metadata(&leaf_path).unwrap();
        assert_eq!(leaf_st.st_mode & libc::S_IFMT, libc::S_IFDIR);
        assert_eq!(leaf_st.st_ino, leaf_meta.ino());
        drop(leaf_fd);

        // 2. `prepare_dual_workspace_binds_with` pins both src_fd and dst_fd across nested
        //    `bound_set` ancestors and survives a simulated TOCTOU symlink swap inside `bind_fn`.
        let (_redirects, tree_fd) = create_scratch_env_dirs_pinned(
            scratch.path().to_str().unwrap(),
            cur_uid,
            cur_gid,
            false,
        )
        .unwrap();
        let ws_fd = open_dir_nosymlink(workspace.path()).unwrap();
        let outside_ino = std::fs::metadata(outside.path()).unwrap().ino();
        let resolved_binds = vec!["apps".to_string(), "apps/web/node_modules".to_string()];
        let mut active_binds = Vec::new();
        let mut observed_pairs = Vec::new();

        prepare_dual_workspace_binds_with(
            ws_fd.as_raw_fd(),
            tree_fd.as_raw_fd(),
            workspace.path(),
            &resolved_binds,
            cur_uid,
            cur_gid,
            false,
            &mut active_binds,
            |src_fd, dst_fd| {
                let mut src_st: libc::stat = unsafe { std::mem::zeroed() };
                let mut dst_st: libc::stat = unsafe { std::mem::zeroed() };
                assert_eq!(unsafe { libc::fstat(src_fd.as_raw_fd(), &mut src_st) }, 0);
                assert_eq!(unsafe { libc::fstat(dst_fd.as_raw_fd(), &mut dst_st) }, 0);
                assert_eq!(src_st.st_mode & libc::S_IFMT, libc::S_IFDIR);
                assert_eq!(dst_st.st_mode & libc::S_IFMT, libc::S_IFDIR);

                // Verify `/proc/self/fd/{fd}` resolves to the exact pinned inodes.
                let proc_src = proc_self_fd_path(src_fd.as_raw_fd());
                let proc_dst = proc_self_fd_path(dst_fd.as_raw_fd());
                assert_eq!(std::fs::metadata(&proc_src).unwrap().ino(), src_st.st_ino);
                assert_eq!(std::fs::metadata(&proc_dst).unwrap().ino(), dst_st.st_ino);

                // Simulate a racing UID-1000 daemon swapping the leaf dir with a symlink to `outside`
                // right before the kernel `mount()` syscall!
                if observed_pairs.len() == 1 {
                    let dst_leaf = workspace.path().join("apps/web/node_modules");
                    let moved = workspace.path().join("apps/web/node_modules.moved");
                    std::fs::rename(&dst_leaf, &moved).unwrap();
                    std::os::unix::fs::symlink(outside.path(), &dst_leaf).unwrap();

                    // Pinned `/proc/self/fd/{dst_fd}` MUST STILL resolve to original inode, NEVER `outside`!
                    let after_swap_ino = std::fs::metadata(&proc_dst).unwrap().ino();
                    assert_eq!(after_swap_ino, dst_st.st_ino);
                    assert_ne!(after_swap_ino, outside_ino);

                    // Restore directory for clean post-state.
                    std::fs::remove_file(&dst_leaf).unwrap();
                    std::fs::rename(&moved, &dst_leaf).unwrap();
                }

                observed_pairs.push((src_st.st_ino, dst_st.st_ino));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(observed_pairs.len(), 2);
        assert_eq!(active_binds.len(), 2);

        // 3. Symlink planted beneath a `bound_set` ancestor MUST be rejected cleanly before bind_fn,
        //    leaving already-mounted binds recorded for rollback and `outside` untouched.
        std::fs::remove_dir_all(workspace.path().join("apps/web")).unwrap();
        std::os::unix::fs::symlink(outside.path(), workspace.path().join("apps/web")).unwrap();
        let mut rollback_binds = Vec::new();
        let mut bind_calls = 0usize;
        let err = prepare_dual_workspace_binds_with(
            ws_fd.as_raw_fd(),
            tree_fd.as_raw_fd(),
            workspace.path(),
            &resolved_binds,
            cur_uid,
            cur_gid,
            false,
            &mut rollback_binds,
            |_src_fd, _dst_fd| {
                bind_calls += 1;
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            bind_calls, 1,
            "second bind must fail before invoking bind_fn"
        );
        assert_eq!(
            rollback_binds.len(),
            1,
            "first succeeded bind must remain tracked for rollback"
        );
        assert!(
            !outside.path().join("node_modules").exists(),
            "must never create bind destination across symlinked workspace ancestor"
        );
    }

    #[test]
    fn apply_overlay_fd_pinned_blocks_symlink_dir_chmod_delete_and_file_swap_escapes() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::set_permissions(outside.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let outside_secret = outside.path().join("secret.txt");
        std::fs::write(&outside_secret, b"do-not-touch").unwrap();
        std::fs::set_permissions(&outside_secret, std::fs::Permissions::from_mode(0o600)).unwrap();

        // 1. Symlink overlay root itself MUST be rejected.
        let root_sym_parent = tempfile::tempdir().unwrap();
        let root_sym = root_sym_parent.path().join("root_link");
        std::os::unix::fs::symlink(outside.path(), &root_sym).unwrap();
        let err = apply_overlay_native(&root_sym, &[], &[], None, None, false).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        // 2. `deleted_subtrees` traversing through a symlink parent MUST be rejected without
        //    touching the external target.
        std::os::unix::fs::symlink(outside.path(), root.path().join("link_to_outside")).unwrap();
        let err = apply_overlay_native(
            root.path(),
            &["link_to_outside/secret.txt".to_string()],
            &[],
            None,
            None,
            false,
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(outside_secret.exists());

        // 3. Recursive deletion of a directory containing a symlink to `outside` MUST NOT touch `outside`.
        std::fs::create_dir_all(root.path().join("deep_dir/inner")).unwrap();
        std::fs::write(root.path().join("deep_dir/inner/a.txt"), b"x").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("deep_dir/ext")).unwrap();

        // 4. Plant a symlink at a file target (`sym_file -> outside/secret.txt`) and a non-empty dir
        //    at a symlink target (`dir_to_sym/sub/file`).
        std::os::unix::fs::symlink(&outside_secret, root.path().join("sym_file")).unwrap();
        std::fs::create_dir_all(root.path().join("dir_to_sym/sub")).unwrap();
        std::fs::write(root.path().join("dir_to_sym/sub/old.txt"), b"old").unwrap();

        let (deleted, upserted) = apply_overlay_native(
            root.path(),
            &["deep_dir".to_string()],
            &[
                // Replacing symlink `link_to_outside` with a Dir MUST NOT chmod `outside`!
                GuestOverlayUpsert {
                    path: "link_to_outside".to_string(),
                    kind: GuestOverlayUpsertKind::Dir { mode: Some(0o755) },
                },
                // Replacing symlink `sym_file` with a File MUST NOT write/chmod `outside/secret.txt`!
                GuestOverlayUpsert {
                    path: "sym_file".to_string(),
                    kind: GuestOverlayUpsertKind::File {
                        data_b64: BASE64.encode(b"new-regular-file"),
                        mode: Some(0o644),
                        mtime_ns: None,
                    },
                },
                // Replacing non-empty dir `dir_to_sym` with a Symlink MUST remove dir and install link.
                GuestOverlayUpsert {
                    path: "dir_to_sym".to_string(),
                    kind: GuestOverlayUpsertKind::Symlink {
                        target: "/etc/hosts".to_string(),
                    },
                },
            ],
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(deleted, 1);
        assert_eq!(upserted, 3);

        assert!(!root.path().join("deep_dir").exists());
        assert!(root.path().join("link_to_outside").is_dir());
        assert!(
            !std::fs::symlink_metadata(root.path().join("link_to_outside"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::metadata(root.path().join("link_to_outside"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        // External dir and secret file MUST remain completely untouched!
        assert_eq!(
            std::fs::metadata(outside.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(std::fs::read(&outside_secret).unwrap(), b"do-not-touch");
        assert_eq!(
            std::fs::metadata(&outside_secret)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::read(root.path().join("sym_file")).unwrap(),
            b"new-regular-file"
        );
        assert_eq!(
            std::fs::read_link(root.path().join("dir_to_sym")).unwrap(),
            std::path::PathBuf::from("/etc/hosts")
        );
    }

    #[test]
    fn freeze_thaw_preemption_race_rolls_back_and_never_leaves_mounts_frozen() {
        use std::sync::mpsc as std_mpsc;

        let mounts = vec!["/workspace".to_string(), "/run/kelson-scratch".to_string()];

        // Case A: Mid-freeze preemption (Conn #1 flushing FIFREEZE("/workspace"), Conn #2 sends
        // recovery ThawWorkspace). Conn #1 MUST roll back "/workspace", MUST NOT freeze
        // "/run/kelson-scratch", and final mount table MUST have zero frozen mounts.
        {
            let lock = Arc::new(std::sync::Mutex::new(()));
            let epoch = Arc::new(AtomicU64::new(0));
            let frozen_state = Arc::new(std::sync::Mutex::new(BTreeSet::<String>::new()));
            let frozen_attempts = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let (in_freeze_tx, in_freeze_rx) = std_mpsc::channel::<()>();
            let (release_freeze_tx, release_freeze_rx) = std_mpsc::channel::<()>();

            let lock1 = Arc::clone(&lock);
            let epoch1 = Arc::clone(&epoch);
            let state1 = Arc::clone(&frozen_state);
            let attempts1 = Arc::clone(&frozen_attempts);
            let mounts1 = mounts.clone();

            let start_epoch = epoch1.load(Ordering::SeqCst);
            let t_freeze = std::thread::spawn(move || {
                freeze_workspace_coordinated_with(
                    &lock1,
                    &epoch1,
                    start_epoch,
                    &mounts1,
                    |mp| {
                        attempts1.lock().unwrap().push(mp.to_string());
                        if mp == "/workspace" {
                            in_freeze_tx.send(()).unwrap();
                            release_freeze_rx.recv().unwrap();
                        }
                        state1.lock().unwrap().insert(mp.to_string());
                        Ok(())
                    },
                    |mp| {
                        if state1.lock().unwrap().remove(mp) {
                            Ok(())
                        } else {
                            Err(std::io::Error::from_raw_os_error(libc::EINVAL))
                        }
                    },
                )
            });

            // Wait until Conn #1 holds `lock` and is blocked inside FIFREEZE("/workspace").
            in_freeze_rx.recv().unwrap();

            // Conn #2 arrives with recovery ThawWorkspace while Conn #1 is still in FIFREEZE.
            let lock2 = Arc::clone(&lock);
            let epoch2 = Arc::clone(&epoch);
            let state2 = Arc::clone(&frozen_state);
            let mounts2 = mounts.clone();
            let t_thaw = std::thread::spawn(move || {
                thaw_workspace_coordinated_with(&lock2, &epoch2, true, &mounts2, |mp| {
                    if state2.lock().unwrap().remove(mp) {
                        Ok(())
                    } else {
                        Err(std::io::Error::from_raw_os_error(libc::EINVAL))
                    }
                })
            });

            // Wait until Conn #2 has bumped `epoch` before letting FIFREEZE("/workspace") finish.
            let deadline = Instant::now() + Duration::from_secs(2);
            while epoch.load(Ordering::SeqCst) == start_epoch {
                assert!(Instant::now() < deadline, "thaw did not bump epoch in time");
                std::thread::sleep(Duration::from_millis(1));
            }
            release_freeze_tx.send(()).unwrap();

            let freeze_err = t_freeze.join().unwrap().unwrap_err();
            assert_eq!(
                freeze_err.to_string(),
                "freeze preempted by concurrent thaw"
            );
            t_thaw.join().unwrap().unwrap();

            assert_eq!(
                *frozen_attempts.lock().unwrap(),
                vec!["/workspace".to_string()],
                "preempted freeze must never proceed to /run/kelson-scratch"
            );
            assert!(
                frozen_state.lock().unwrap().is_empty(),
                "no mount may remain frozen after preemption rollback + thaw"
            );
        }

        // Case B: Pre-lock preemption (Thaw finishes before queued Freeze even acquires lock).
        {
            let lock = std::sync::Mutex::new(());
            let epoch = AtomicU64::new(0);
            let start_epoch = epoch.load(Ordering::SeqCst);

            let thawed = thaw_workspace_coordinated_with(&lock, &epoch, true, &mounts, |_mp| {
                Err(std::io::Error::from_raw_os_error(libc::EINVAL))
            })
            .unwrap();
            assert_eq!(thawed, 0);

            let mut freeze_calls = 0usize;
            let err = freeze_workspace_coordinated_with(
                &lock,
                &epoch,
                start_epoch,
                &mounts,
                |_mp| {
                    freeze_calls += 1;
                    Ok(())
                },
                |_mp| Ok(()),
            )
            .unwrap_err();
            assert_eq!(err.to_string(), "freeze preempted by concurrent thaw");
            assert_eq!(
                freeze_calls, 0,
                "stale freeze must not freeze any mount after a newer thaw"
            );
        }

        // Case C: Preemption during the FINAL mount's FIFREEZE must roll back ALL frozen mounts
        // in reverse order.
        {
            let lock = std::sync::Mutex::new(());
            let epoch = AtomicU64::new(0);
            let start_epoch = epoch.load(Ordering::SeqCst);
            let mut rollback_order = Vec::new();
            let err = freeze_workspace_coordinated_with(
                &lock,
                &epoch,
                start_epoch,
                &mounts,
                |mp| {
                    if mp == "/run/kelson-scratch" {
                        // Simulate a concurrent ThawWorkspace bumping epoch mid-ioctl on mount #2.
                        epoch.fetch_add(1, Ordering::SeqCst);
                    }
                    Ok(())
                },
                |mp| {
                    rollback_order.push(mp.to_string());
                    Ok(())
                },
            )
            .unwrap_err();
            assert_eq!(err.to_string(), "freeze preempted by concurrent thaw");
            assert_eq!(
                rollback_order,
                vec!["/run/kelson-scratch".to_string(), "/workspace".to_string()]
            );
        }
    }

    #[tokio::test]
    async fn selective_orphan_zombie_reaping_parses_status_and_preserves_managed_children() {
        // 1. `/proc/<pid>/status` parser unit checks.
        assert!(proc_status_is_zombie_child_of(
            "Name:\tdefunct\nUmask:\t0022\nState:\tZ (zombie)\nTgid:\t42\nPid:\t42\nPPid:\t1\n",
            1
        ));
        assert!(proc_status_is_zombie_child_of(
            "Name:\tshort\nState: Z\nPPid: 77\n",
            77
        ));
        assert!(!proc_status_is_zombie_child_of(
            "Name:\trunner\nState:\tS (sleeping)\nPPid:\t1\n",
            1
        ));
        assert!(!proc_status_is_zombie_child_of(
            "Name:\tother_parent\nState:\tZ (zombie)\nPPid:\t99\n",
            1
        ));
        assert!(!proc_status_is_zombie_child_of(
            "Name:\tState:\tZ (zombie)\nState:\tR (running)\nPPid:\t1\n",
            1
        ));
        assert!(!proc_status_is_zombie_child_of(
            "Name:\tweird\nState:\tZZZ\nPPid:\t1\n",
            1
        ));

        // 2. Synthetic `/proc` scan + managed PID exclusion.
        let fake_proc = tempfile::tempdir().unwrap();
        let write_status = |pid: u32, state: &str, ppid: u32| {
            let pdir = fake_proc.path().join(pid.to_string());
            std::fs::create_dir_all(&pdir).unwrap();
            std::fs::write(
                pdir.join("status"),
                format!("Name:\tp{pid}\nState:\t{state}\nPid:\t{pid}\nPPid:\t{ppid}\n"),
            )
            .unwrap();
        };
        write_status(1, "S (sleeping)", 0); // PID 1 itself -> ignored
        write_status(200, "S (sleeping)", 1); // live child -> ignored
        write_status(201, "Z (zombie)", 200); // zombie with different PPid -> ignored
        write_status(202, "Z (zombie)", 1); // managed child zombie -> MUST NOT be reaped
        write_status(203, "Z (zombie)", 1); // unmanaged orphan zombie -> MUST be reaped
        write_status(204, "Z (zombie)", 1); // unmanaged orphan zombie -> MUST be reaped

        let managed_map = std::sync::Mutex::new(BTreeMap::from([(202i32, 1usize)]));
        let mut reaped_pids = Vec::new();
        let count = reap_orphan_zombies_with(fake_proc.path(), 1, &managed_map, |pid| {
            reaped_pids.push(pid);
            true
        });
        assert_eq!(count, 2);
        assert_eq!(reaped_pids, vec![203, 204]);

        // 3. Real Linux kernel `/proc` + `waitpid` check: selectively reaps an unmanaged zombie
        //    child while preserving a simultaneously-exited `ManagedChild` exit status!
        let mut managed_cmd = Command::new("sh");
        managed_cmd.args(["-c", "exit 42"]);
        let mut managed = ManagedChild::spawn(&mut managed_cmd).unwrap();
        let managed_pid = i32::try_from(managed.id().unwrap()).unwrap();

        let orphan = std::process::Command::new("sh")
            .args(["-c", "exit 7"])
            .spawn()
            .unwrap();
        let orphan_pid = i32::try_from(orphan.id()).unwrap();

        // Wait until both children have exited into kernel `State: Z (zombie)`.
        let self_pid = std::process::id();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let m_status =
                std::fs::read_to_string(format!("/proc/{managed_pid}/status")).unwrap_or_default();
            let o_status =
                std::fs::read_to_string(format!("/proc/{orphan_pid}/status")).unwrap_or_default();
            if proc_status_is_zombie_child_of(&m_status, self_pid)
                && proc_status_is_zombie_child_of(&o_status, self_pid)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "children did not enter zombie state in time"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let reaped = reap_orphan_zombies_with(
            Path::new("/proc"),
            self_pid,
            &MANAGED_CHILD_PIDS,
            waitpid_nohang_reap,
        );
        assert!(
            reaped >= 1,
            "selective reaper must reap unmanaged zombie pid {orphan_pid}"
        );

        // Unmanaged orphan MUST already be reaped (`waitpid` returns -1 / ECHILD).
        let mut st: libc::c_int = 0;
        let rc = unsafe { libc::waitpid(orphan_pid, &mut st, libc::WNOHANG) };
        assert_eq!(rc, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
        drop(orphan);

        // Managed child MUST still be intact and yield exact exit code 42 via `wait()`.
        let status = managed.wait().await.unwrap();
        assert_eq!(status.code(), Some(42));
        assert!(
            !MANAGED_CHILD_PIDS
                .lock()
                .unwrap()
                .contains_key(&managed_pid),
            "managed pid must be unregistered immediately after wait()"
        );
    }

    #[tokio::test]
    async fn run_exec_detailed_bounds_alternating_1byte_stdout_stderr_chunks_and_frame_size() {
        // 1. Unit check on ExecOutputAccumulator: 100,000 alternating 1-byte stdout/stderr
        //    writes MUST cap chunk count and serialized JSON size far below 32 MiB.
        let mut acc = ExecOutputAccumulator::new();
        for i in 0..100_000usize {
            let stream = if i % 2 == 0 { "stdout" } else { "stderr" };
            acc.push(stream, b"x");
        }
        assert!(
            acc.truncated,
            "alternating 1-byte flood must trigger truncation"
        );
        let chunks = acc.into_chunks();
        assert!(
            chunks.len() <= MAX_EXEC_CHUNKS + 1,
            "chunk count {} exceeded MAX_EXEC_CHUNKS + 1 ({})",
            chunks.len(),
            MAX_EXEC_CHUNKS + 1
        );
        let synthetic_resp = GuestResponse::ExecDetailedOutput {
            outcome: "exited".to_string(),
            exit_code: Some(0),
            error: None,
            chunks,
        };
        let encoded = serde_json::to_vec(&synthetic_resp).unwrap();
        assert!(
            encoded.len() <= MAX_EXEC_SERIALIZED_BYTES + 1024,
            "serialized JSON {} exceeded 16 MiB budget",
            encoded.len()
        );
        assert!(
            encoded.len() < MAX_FRAME_BYTES,
            "serialized JSON {} must stay strictly below 32 MiB frame limit",
            encoded.len()
        );

        // 2. Contiguous 9 MiB stdout still preserves exact MAX_EXEC_OUTPUT_BYTES (8 MiB)
        //    with the 8 MiB truncation banner and stays well below 16 MiB JSON.
        let mut contig = ExecOutputAccumulator::new();
        let block = vec![b'a'; 4096];
        for _ in 0..(9 * 1024 * 1024 / 4096) {
            contig.push("stdout", &block);
        }
        assert!(contig.truncated);
        let contig_chunks = contig.into_chunks();
        let mut stdout_len = 0usize;
        let mut saw_8mib_banner = false;
        for c in &contig_chunks {
            let raw = BASE64.decode(&c.data_b64).unwrap();
            if c.stream == "stdout" {
                stdout_len += raw.len();
            } else if String::from_utf8_lossy(&raw).contains("truncated at 8 MiB") {
                saw_8mib_banner = true;
            }
        }
        assert_eq!(stdout_len, MAX_EXEC_OUTPUT_BYTES);
        assert!(saw_8mib_banner);
        let contig_json = serde_json::to_vec(&GuestResponse::ExecDetailedOutput {
            outcome: "exited".to_string(),
            exit_code: Some(0),
            error: None,
            chunks: contig_chunks,
        })
        .unwrap();
        assert!(contig_json.len() <= MAX_EXEC_SERIALIZED_BYTES + 1024);

        // 3. Live subprocess alternating 1-byte writes to stdout and stderr via run_exec_detailed.
        let resp = run_exec_detailed(ExecParams {
            command: Some(
                "python3 -c 'import os; [os.write(1 if i % 2 == 0 else 2, b\"a\") for i in range(45000)]'"
                    .to_string(),
            ),
            argv: None,
            cwd: "/tmp".to_string(),
            env: BTreeMap::new(),
            inherit_env: true,
            timeout_ms: Some(15_000),
            exec_uid: None,
            exec_gid: None,
        })
        .await;
        match resp {
            GuestResponse::ExecDetailedOutput {
                ref outcome,
                ref chunks,
                ..
            } => {
                assert_eq!(outcome, "exited");
                assert!(
                    chunks.len() <= MAX_EXEC_CHUNKS + 1,
                    "live alternating 1-byte exec produced {} chunks (> {})",
                    chunks.len(),
                    MAX_EXEC_CHUNKS + 1
                );
                let live_json = serde_json::to_vec(&resp).unwrap();
                assert!(
                    live_json.len() <= MAX_EXEC_SERIALIZED_BYTES + 1024,
                    "live serialized frame {} exceeded 16 MiB budget",
                    live_json.len()
                );
                assert!(live_json.len() < MAX_FRAME_BYTES);
            }
            other => panic!("unexpected response from run_exec_detailed: {other:?}"),
        }
    }

    #[tokio::test]
    async fn managed_child_drop_keeps_pid_protected_until_background_wait_reaps() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 0.25"]);
        let managed = ManagedChild::spawn(&mut cmd).unwrap();
        let pid = i32::try_from(managed.id().unwrap()).unwrap();
        assert!(
            MANAGED_CHILD_PIDS.lock().unwrap().contains_key(&pid),
            "spawned child PID must be tracked in MANAGED_CHILD_PIDS"
        );

        // Drop `ManagedChild` WITHOUT awaiting `wait()` (simulating timeout expiry or task cancel).
        drop(managed);

        // While the child is still running, PID MUST remain registered in `MANAGED_CHILD_PIDS`
        // so `reap_orphan_zombies` never reaps it behind Tokio's back.
        assert!(
            MANAGED_CHILD_PIDS.lock().unwrap().contains_key(&pid),
            "dropping unwaited ManagedChild must keep PID protected until background wait() reaps it"
        );

        // Once the child exits, the spawned background task reaps it and unregisters the PID.
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if !MANAGED_CHILD_PIDS.lock().unwrap().contains_key(&pid) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            !MANAGED_CHILD_PIDS.lock().unwrap().contains_key(&pid),
            "background drop reaper must unregister PID after child exits"
        );

        // Confirm child was reaped cleanly (no zombie left behind).
        let mut st: libc::c_int = 0;
        let rc = unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) };
        assert_eq!(rc, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }

    #[test]
    fn apply_overlay_native_retries_past_existing_tmp_files_and_bounds_collisions() {
        let root = tempfile::tempdir().unwrap();
        // Pre-plant the previously predictable `.kelson-ovl-1-0.tmp` (Firecracker PID 1 seq 0)
        // and `.kelson-ovl-<pid>-0.tmp`.
        let planted_pid1 = root.path().join(".kelson-ovl-1-0.tmp");
        let planted_self = root
            .path()
            .join(format!(".kelson-ovl-{}-0.tmp", std::process::id()));
        std::fs::write(&planted_pid1, b"pre-existing-pid1-tmp").unwrap();
        std::fs::write(&planted_self, b"pre-existing-self-tmp").unwrap();

        let upserts = vec![
            GuestOverlayUpsert {
                path: "hello.txt".to_string(),
                kind: GuestOverlayUpsertKind::File {
                    data_b64: BASE64.encode(b"overlay-ok"),
                    mode: Some(0o644),
                    mtime_ns: None,
                },
            },
            GuestOverlayUpsert {
                path: "hello.link".to_string(),
                kind: GuestOverlayUpsertKind::Symlink {
                    target: "hello.txt".to_string(),
                },
            },
        ];
        let (deleted, upserted) =
            apply_overlay_native(root.path(), &[], &upserts, None, None, false).unwrap();
        assert_eq!(deleted, 0);
        assert_eq!(upserted, 2);
        assert_eq!(
            std::fs::read(root.path().join("hello.txt")).unwrap(),
            b"overlay-ok"
        );
        assert_eq!(
            std::fs::read_link(root.path().join("hello.link")).unwrap(),
            Path::new("hello.txt")
        );
        assert_eq!(
            std::fs::read(&planted_pid1).unwrap(),
            b"pre-existing-pid1-tmp",
            "pre-existing .kelson-ovl-1-0.tmp must not be overwritten or fail apply_overlay_native"
        );

        // Directly exercise the bounded AlreadyExists retry loop against real colliding files.
        let dir_fd = open_dir_nosymlink(root.path()).unwrap();
        for i in 0..5 {
            std::fs::write(root.path().join(format!(".kelson-ovl-1-{i}.tmp")), b"taken").unwrap();
        }
        let mut attempts = 0usize;
        let (chosen_name, _file) = create_unique_overlay_tmp(
            |idx| {
                attempts += 1;
                format!(".kelson-ovl-1-{idx}.tmp")
            },
            |c_name| openat_create_new_file(dir_fd.as_raw_fd(), c_name, 0o600),
        )
        .expect("retry loop must skip colliding AlreadyExists names and succeed");
        assert_eq!(attempts, 6);
        assert_eq!(chosen_name.to_str().unwrap(), ".kelson-ovl-1-5.tmp");
        let _ = unlinkat_ignore_enoent(dir_fd.as_raw_fd(), &chosen_name, 0);

        // When every candidate collides, retry loop terminates cleanly at MAX_OVERLAY_TMP_RETRIES.
        let mut exhausted_attempts = 0usize;
        let err = create_unique_overlay_tmp(
            |_| {
                exhausted_attempts += 1;
                ".kelson-ovl-1-0.tmp".to_string()
            },
            |c_name| openat_create_new_file(dir_fd.as_raw_fd(), c_name, 0o600),
        )
        .expect_err("exhausted collisions must fail with AlreadyExists");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(exhausted_attempts, MAX_OVERLAY_TMP_RETRIES);
    }

    #[test]
    fn freeze_workspace_skips_already_unmounted_scratch_in_partial_state_and_rejects_when_none_mounted()
     {
        let mounts = vec!["/workspace".to_string(), "/run/kelson-scratch".to_string()];

        // 1. Partial state: `/workspace` is still mounted, `/run/kelson-scratch` already unmounted.
        //    FreezeWorkspace MUST freeze `/workspace`, skip `/run/kelson-scratch`, NOT roll back
        //    `/workspace`, and return Ok(1).
        let lock = std::sync::Mutex::new(());
        let epoch = AtomicU64::new(0);
        let mut frozen = Vec::new();
        let mut thawed = Vec::new();
        let count = freeze_workspace_coordinated_with_mount_check(
            &lock,
            &epoch,
            0,
            &mounts,
            |mp| Ok(mp == "/workspace"),
            |mp| {
                frozen.push(mp.to_string());
                Ok(())
            },
            |mp| {
                thawed.push(mp.to_string());
                Ok(())
            },
        )
        .expect("partial state freeze must skip unmounted scratch and quiesce /workspace");
        assert_eq!(count, 1);
        assert_eq!(frozen, vec!["/workspace".to_string()]);
        assert!(
            thawed.is_empty(),
            "/workspace must NOT be rolled back when scratch is already unmounted"
        );

        // 2. When NONE of the requested paths are separately mounted, fail closed (never report
        //    fs_quiesced=true for unmounted directories).
        let mut frozen_none = Vec::new();
        let err = freeze_workspace_coordinated_with_mount_check(
            &lock,
            &epoch,
            0,
            &mounts,
            |_mp| Ok(false),
            |mp| {
                frozen_none.push(mp.to_string());
                Ok(())
            },
            |_mp| Ok(()),
        )
        .expect_err("freeze with zero mounted paths must fail closed");
        assert!(frozen_none.is_empty());
        assert!(
            err.to_string()
                .contains("none of the requested mount points are mounted on a separate device")
        );

        // 3. `thaw_mount_point_native` on a non-mounted path returns EINVAL (tolerated by
        //    `thaw_workspace_with`) instead of issuing FITHAW on parent tmpfs/rootfs or ENOENT.
        let tmp = tempfile::tempdir().unwrap();
        let unmounted = tmp.path().join("not-mounted-scratch");
        std::fs::create_dir(&unmounted).unwrap();
        let missing = tmp.path().join("missing-scratch");
        let thaw_count = thaw_workspace_with(
            &[
                unmounted.to_string_lossy().into_owned(),
                missing.to_string_lossy().into_owned(),
            ],
            thaw_mount_point_native,
        )
        .expect("thaw_workspace_with must tolerate already-unmounted/missing scratch");
        assert_eq!(thaw_count, 0);
    }

    #[test]
    fn handoff_discovers_and_unmounts_relocated_submounts_from_mountinfo_before_primary() {
        let _test_lock = DUAL_STATE_TEST_LOCK.blocking_lock();
        struct StateResetGuard;
        impl Drop for StateResetGuard {
            fn drop(&mut self) {
                if let Ok(mut s) = DUAL_WORKSPACE_STATE.lock() {
                    *s = DualWorkspaceState::default();
                }
            }
        }
        let _guard = StateResetGuard;

        // Simulate a nested bind mount originally created at `/workspace/apps/web/node_modules`
        // whose ancestor `/workspace/apps` was renamed by an unprivileged guest process to
        // `/workspace/apps_moved`, plus a deeper nested submount with an escaped space (`\040`).
        let mock_mountinfo = "\
22 1 0:21 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n\
24 1 0:23 / /run rw,nosuid,nodev - tmpfs tmpfs rw\n\
30 1 253:16 / /workspace rw,relatime - ext4 /dev/vdb rw\n\
31 24 253:32 / /run/kelson-scratch rw,relatime - ext4 /dev/vdc rw\n\
32 30 253:32 /tree/apps/web/node_modules /workspace/apps_moved/web/node_modules rw,relatime - ext4 /dev/vdc rw\n\
33 32 253:32 /tree/apps/web/node_modules/sub /workspace/apps_moved/web/node_modules/sub\\040dir rw,relatime - ext4 /dev/vdc rw\n\
34 1 253:48 / /workspace2/other_mount rw,relatime - ext4 /dev/vdd rw\n";

        let discovered =
            discover_submounts_under_from_mountinfo_bytes(mock_mountinfo.as_bytes(), b"/workspace");
        assert_eq!(
            discovered,
            vec![
                b"/workspace/apps_moved/web/node_modules/sub dir".to_vec(),
                b"/workspace/apps_moved/web/node_modules".to_vec(),
            ],
            "must discover all live submounts strictly under /workspace in descending path-length order and exclude /workspace itself and /workspace2/*"
        );

        let stale_tracked = vec![b"/workspace/apps/web/node_modules".to_vec()];
        {
            let mut s = DUAL_WORKSPACE_STATE.lock().unwrap();
            *s = DualWorkspaceState::default();
            s.active_mount_point = Some("/workspace".to_string());
            s.active_scratch_mount_point = Some("/run/kelson-scratch".to_string());
            s.active_bind_mounts = stale_tracked.clone();
            s.env_redirects = build_scratch_env_redirects("/run/kelson-scratch");
        }

        // Simulate kernel EBUSY on `/workspace` if ANY relocated live submount is still mounted!
        let live_mounts = std::cell::RefCell::new(BTreeSet::from([
            b"/workspace".to_vec(),
            b"/run/kelson-scratch".to_vec(),
            b"/workspace/apps_moved/web/node_modules".to_vec(),
            b"/workspace/apps_moved/web/node_modules/sub dir".to_vec(),
        ]));
        let mut umount_order: Vec<(Vec<u8>, bool)> = Vec::new();
        let unmounted_binds = handoff_dual_workspace_unmount_with_submounts(
            "/workspace",
            Some("/run/kelson-scratch"),
            &stale_tracked,
            Some(&discovered),
            |mp| Ok(live_mounts.borrow().contains(mp.as_bytes())),
            |_mp| Ok(()),
            |_, sub| {
                Ok(SubmountUmountTarget::SyntheticPath(
                    trim_trailing_slashes_bytes(sub).to_vec(),
                ))
            },
            |mp, tolerate_not_mounted| {
                umount_order.push((mp.to_vec(), tolerate_not_mounted));
                let mut live = live_mounts.borrow_mut();
                if mp == b"/workspace" && live.iter().any(|m| m.starts_with(b"/workspace/")) {
                    return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
                }
                if mp == b"/workspace/apps_moved/web/node_modules"
                    && live.contains(b"/workspace/apps_moved/web/node_modules/sub dir".as_slice())
                {
                    return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
                }
                let removed = live.remove(mp);
                if !removed && !tolerate_not_mounted {
                    return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
                }
                Ok(())
            },
        )
        .expect(
            "handoff with relocated submounts discovered from mountinfo must succeed without EBUSY",
        );

        assert_eq!(unmounted_binds, 2);
        assert!(live_mounts.borrow().is_empty());
        assert_eq!(
            umount_order,
            vec![
                (
                    b"/workspace/apps_moved/web/node_modules/sub dir".to_vec(),
                    true
                ),
                (b"/workspace/apps_moved/web/node_modules".to_vec(), true),
                (b"/run/kelson-scratch".to_vec(), false),
                (b"/workspace".to_vec(), false),
            ],
            "when mountinfo is readable, stale tracked_binds must NOT be passed to umount2"
        );
        let s = DUAL_WORKSPACE_STATE.lock().unwrap();
        assert!(s.active_bind_mounts.is_empty());
        assert!(s.active_mount_point.is_none());
        assert_eq!(s.last_handed_off_mount_point.as_deref(), Some("/workspace"));
    }

    #[test]
    fn mountinfo_submount_discovery_and_handoff_preserve_cr_ff_and_non_utf8_bytes() {
        use std::ffi::CString;

        let _test_lock = DUAL_STATE_TEST_LOCK.blocking_lock();
        struct StateResetGuard;
        impl Drop for StateResetGuard {
            fn drop(&mut self) {
                if let Ok(mut s) = DUAL_WORKSPACE_STATE.lock() {
                    *s = DualWorkspaceState::default();
                }
            }
        }
        let _guard = StateResetGuard;

        // Build raw `/proc/self/mountinfo` bytes matching Linux kernel `show_mountinfo`:
        // only `' '`, `'\t'`, `'\n'`, `'\\'` are octal-escaped, while `\r`, `\x0c`, and
        // `0x80..=0xff` appear verbatim in both field 3 (root) and field 4 (mount point).
        let mut raw_mountinfo = Vec::new();
        raw_mountinfo
            .extend_from_slice(b"22 1 0:21 / /proc rw,nosuid,nodev,noexec - proc proc rw\n");
        raw_mountinfo
            .extend_from_slice(b"30 1 253:16 / /workspace rw,relatime - ext4 /dev/vdb rw\n");
        raw_mountinfo
            .extend_from_slice(b"31 24 253:32 / /run/kelson-scratch rw - ext4 /dev/vdc rw\n");
        // Submount containing raw carriage return (`\r` = 0x0d):
        raw_mountinfo.extend_from_slice(
            b"32 30 253:32 /tree/sub /workspace/a\rb/target rw,relatime - ext4 /dev/vdc rw\n",
        );
        // Submount containing raw form feed (`\x0c` = 0x0c) AND `\r` in field 3:
        raw_mountinfo.extend_from_slice(
            b"33 30 253:32 /tree/r\rroot /workspace/c\x0cd/node_modules rw - ext4 /dev/vdc rw\n",
        );
        // Submount containing raw non-UTF-8 byte `0xff` AND escaped space/tab/backslash:
        raw_mountinfo.extend_from_slice(
            b"34 30 253:32 /tree/bad\xffroot /workspace/bad\xffdir/sub\\040\\011\\134target rw - ext4 /dev/vdc rw\n",
        );
        // Nested submount under the non-UTF-8 submount combining `\r`, `\x0c`, and `0xff`:
        raw_mountinfo.extend_from_slice(
            b"35 34 253:32 /tree/inner /workspace/bad\xffdir/sub\\040\\011\\134target/in\r\x0c\xff rw - ext4 /dev/vdc rw\n",
        );

        let expected_nested = b"/workspace/bad\xffdir/sub \t\\target/in\r\x0c\xff".to_vec();
        let expected_non_utf8 = b"/workspace/bad\xffdir/sub \t\\target".to_vec();
        let expected_ff = b"/workspace/c\x0cd/node_modules".to_vec();
        let expected_cr = b"/workspace/a\rb/target".to_vec();

        // Verify `mountinfo_contains_mount_point_bytes` works even when raw non-UTF-8 bytes
        // exist elsewhere in `/proc/self/mountinfo` AND when the target itself contains them.
        assert!(mountinfo_contains_mount_point_bytes(
            &raw_mountinfo,
            b"/proc"
        ));
        assert!(mountinfo_contains_mount_point_bytes(
            &raw_mountinfo,
            b"/run/kelson-scratch/"
        ));
        assert!(mountinfo_contains_mount_point_bytes(
            &raw_mountinfo,
            &expected_cr
        ));
        assert!(mountinfo_contains_mount_point_bytes(
            &raw_mountinfo,
            &expected_ff
        ));
        assert!(mountinfo_contains_mount_point_bytes(
            &raw_mountinfo,
            &expected_non_utf8
        ));
        assert!(!mountinfo_contains_mount_point_bytes(
            &raw_mountinfo,
            b"/workspace/a"
        ));
        assert!(!mountinfo_contains_mount_point_bytes(
            &raw_mountinfo,
            b"/workspace/c"
        ));

        let discovered =
            discover_submounts_under_from_mountinfo_bytes(&raw_mountinfo, b"/workspace");
        assert_eq!(
            discovered,
            vec![
                expected_nested.clone(),
                expected_non_utf8.clone(),
                expected_ff.clone(),
                expected_cr.clone(),
            ],
            "all \\r, \\x0c, and raw non-UTF-8 0xff submounts must be faithfully discovered and sorted descending by raw byte length"
        );
        // Every discovered raw byte path must construct a valid NUL-free CString for `umount2`.
        for path in &discovered {
            let cs = CString::new(path.as_slice())
                .expect("discovered mount path bytes must convert cleanly to CString");
            assert_eq!(cs.as_bytes(), path.as_slice());
        }

        // Verify handoff unmounts every discovered raw-byte submount in strict descending order
        // before `/run/kelson-scratch` and `/workspace`, clearing EBUSY cleanly without touching
        // stale `tracked_binds`.
        let stale_tracked = vec![b"/workspace/sub/target".to_vec()];
        {
            let mut s = DUAL_WORKSPACE_STATE.lock().unwrap();
            *s = DualWorkspaceState::default();
            s.active_mount_point = Some("/workspace".to_string());
            s.active_scratch_mount_point = Some("/run/kelson-scratch".to_string());
            s.active_bind_mounts = stale_tracked.clone();
        }
        let live_mounts = std::cell::RefCell::new(BTreeSet::from([
            b"/workspace".to_vec(),
            b"/run/kelson-scratch".to_vec(),
            expected_nested.clone(),
            expected_non_utf8.clone(),
            expected_ff.clone(),
            expected_cr.clone(),
        ]));
        let mut umount_calls: Vec<Vec<u8>> = Vec::new();
        let unmounted = handoff_dual_workspace_unmount_with_submounts(
            "/workspace",
            Some("/run/kelson-scratch"),
            &stale_tracked,
            Some(&discovered),
            |mp| Ok(live_mounts.borrow().contains(mp.as_bytes())),
            |_mp| Ok(()),
            |_, sub| {
                Ok(SubmountUmountTarget::SyntheticPath(
                    trim_trailing_slashes_bytes(sub).to_vec(),
                ))
            },
            |mp, tolerate_not_mounted| {
                umount_calls.push(mp.to_vec());
                let mut live = live_mounts.borrow_mut();
                if mp == b"/workspace" && live.iter().any(|m| m.starts_with(b"/workspace/")) {
                    return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
                }
                if mp == expected_non_utf8.as_slice() && live.contains(expected_nested.as_slice()) {
                    return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
                }
                let removed = live.remove(mp);
                if !removed && !tolerate_not_mounted {
                    return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
                }
                Ok(())
            },
        )
        .expect("handoff must unmount \\r, \\x0c, and non-UTF-8 submounts cleanly without EBUSY");

        assert_eq!(unmounted, 4);
        assert!(live_mounts.borrow().is_empty());
        assert_eq!(
            umount_calls,
            vec![
                expected_nested.clone(),
                expected_non_utf8.clone(),
                expected_ff.clone(),
                expected_cr.clone(),
                b"/run/kelson-scratch".to_vec(),
                b"/workspace".to_vec(),
            ]
        );

        // Also verify rollback preserves failed raw non-UTF-8 bind mounts losslessly in state.
        rollback_dual_workspace_mounts_with(
            "/workspace",
            Some("/run/kelson-scratch"),
            &[],
            Some(std::slice::from_ref(&expected_non_utf8)),
            |_, sub| {
                Ok(SubmountUmountTarget::SyntheticPath(
                    trim_trailing_slashes_bytes(sub).to_vec(),
                ))
            },
            |mp, _| {
                if mp == expected_non_utf8.as_slice() || mp == b"/workspace" {
                    Err(std::io::Error::from_raw_os_error(libc::EBUSY))
                } else {
                    Ok(())
                }
            },
        );
        let s = DUAL_WORKSPACE_STATE.lock().unwrap();
        assert_eq!(s.active_bind_mounts, vec![expected_non_utf8]);
    }

    #[test]
    fn detect_project_bind_dirs_skips_regular_files_and_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("package.json"), b"{}").unwrap();
        std::fs::write(ws.join("Cargo.toml"), b"[package]\nname='x'\n").unwrap();
        std::fs::write(ws.join("pyproject.toml"), b"[project]\n").unwrap();

        // `.next` is a regular file, `target` is a symlink to a dir, `.venv` is a regular file,
        // while `node_modules` is absent (bindable).
        std::fs::write(ws.join(".next"), b"not-a-dir").unwrap();
        let real_target = tmp.path().join("real-target");
        std::fs::create_dir_all(&real_target).unwrap();
        std::os::unix::fs::symlink(&real_target, ws.join("target")).unwrap();
        std::fs::write(ws.join(".venv"), b"not-a-dir").unwrap();

        let detected = detect_project_bind_dirs(&ws);
        assert_eq!(
            detected,
            vec!["node_modules".to_string()],
            "non-directory entries (.next file, target symlink, .venv file) must be skipped"
        );

        // A real directory for `target` is included; standalone `.venv` as a regular file or
        // symlink (without pyproject.toml/requirements.txt) must NOT trigger `.venv`.
        let ws2 = tmp.path().join("ws2");
        std::fs::create_dir_all(ws2.join("target")).unwrap();
        std::fs::write(ws2.join("Cargo.toml"), b"[package]\n").unwrap();
        std::os::unix::fs::symlink(&real_target, ws2.join(".venv")).unwrap();
        assert_eq!(detect_project_bind_dirs(&ws2), vec!["target".to_string()]);
    }

    #[test]
    fn prepare_dual_workspace_rollback_updates_state_so_handoff_can_recover() {
        let _test_lock = DUAL_STATE_TEST_LOCK.blocking_lock();
        struct StateResetGuard;
        impl Drop for StateResetGuard {
            fn drop(&mut self) {
                if let Ok(mut s) = DUAL_WORKSPACE_STATE.lock() {
                    *s = DualWorkspaceState::default();
                }
            }
        }
        let _guard = StateResetGuard;

        // Seed state mimicking MountState::Partial before PrepareDualWorkspace fails & rolls back.
        {
            let mut s = DUAL_WORKSPACE_STATE.lock().unwrap();
            *s = DualWorkspaceState::default();
            s.active_mount_point = Some("/workspace".to_string());
            s.active_scratch_mount_point = Some("/run/kelson-scratch".to_string());
            s.active_bind_mounts = vec![b"/workspace/node_modules".to_vec()];
            s.env_redirects = build_scratch_env_redirects("/run/kelson-scratch");
            s.last_handed_off_mount_point = None;
        }

        // Case 1: Rollback (mountinfo unavailable fallback) unmounts binds, scratch, and `/workspace` cleanly.
        let mut unmounted: Vec<Vec<u8>> = Vec::new();
        rollback_dual_workspace_mounts_with(
            "/workspace",
            Some("/run/kelson-scratch"),
            &[b"/workspace/node_modules".to_vec()],
            None,
            |_, sub| {
                Ok(SubmountUmountTarget::SyntheticPath(
                    trim_trailing_slashes_bytes(sub).to_vec(),
                ))
            },
            |mp, _tol| {
                unmounted.push(mp.to_vec());
                Ok(())
            },
        );
        assert_eq!(
            unmounted,
            vec![
                b"/workspace/node_modules".to_vec(),
                b"/run/kelson-scratch".to_vec(),
                b"/workspace".to_vec(),
            ]
        );
        {
            let s = DUAL_WORKSPACE_STATE.lock().unwrap();
            assert!(s.active_mount_point.is_none());
            assert!(s.active_scratch_mount_point.is_none());
            assert!(s.active_bind_mounts.is_empty());
            assert!(s.env_redirects.is_empty());
            assert_eq!(
                s.last_handed_off_mount_point.as_deref(),
                Some("/workspace"),
                "successful primary rollback unmount must record last_handed_off_mount_point"
            );
        }

        // Subsequent `HandoffDualWorkspace` when both mounts are now unmounted MUST succeed
        // cleanly instead of dead-ending on `ensure_separate_mount("/workspace")`.
        handoff_dual_workspace_unmount_with(
            "/workspace",
            Some("/run/kelson-scratch"),
            &[],
            |_mp| Ok(false),
            |mp| {
                Err(std::io::Error::other(format!(
                    "must not sync already-unmounted {mp}"
                )))
            },
            |_mp, _tol| Ok(()),
        )
        .expect("handoff after PrepareDualWorkspace rollback must recover cleanly");

        // Case 2: If rollback `umount2("/workspace")` fails with EBUSY, DO NOT mark it handed off.
        rollback_dual_workspace_mounts_with(
            "/workspace",
            Some("/run/kelson-scratch"),
            &[],
            Some(&[]),
            |_, sub| {
                Ok(SubmountUmountTarget::SyntheticPath(
                    trim_trailing_slashes_bytes(sub).to_vec(),
                ))
            },
            |mp, _tol| {
                if mp == b"/workspace" {
                    Err(std::io::Error::from_raw_os_error(libc::EBUSY))
                } else {
                    Ok(())
                }
            },
        );
        {
            let s = DUAL_WORKSPACE_STATE.lock().unwrap();
            assert_eq!(s.active_mount_point.as_deref(), Some("/workspace"));
            assert!(
                s.last_handed_off_mount_point.is_none(),
                "failed primary rollback unmount must NOT mark primary as handed off"
            );
        }
    }

    #[test]
    fn verify_submount_path_nosymlink_rejects_leaf_intermediate_and_malformed_paths() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("workspace");
        let real_sub = ws.join("apps/web/node_modules");
        std::fs::create_dir_all(&real_sub).unwrap();

        // Raw-byte directory containing non-UTF-8 (0xff), `\r`, and `\x0c`.
        let raw_parent = ws.join(OsStr::from_bytes(b"bad\xffdir"));
        let raw_leaf = raw_parent.join(OsStr::from_bytes(b"sub\r\x0c\xff"));
        std::fs::create_dir_all(&raw_leaf).unwrap();

        let ws_bytes = ws.as_os_str().as_bytes();
        let real_sub_bytes = real_sub.as_os_str().as_bytes();
        let raw_leaf_bytes = raw_leaf.as_os_str().as_bytes();

        // 1. Valid real directories (ASCII and raw non-UTF-8 / \r / \x0c) pass verification, pin
        //    ONLY the immediate parent FD, and leave zero open FDs once dropped.
        let pinned_ascii = verify_submount_path_nosymlink(ws_bytes, real_sub_bytes).unwrap();
        let ascii_target = pinned_ascii.umount_path_bytes();
        assert!(ascii_target.starts_with(b"/proc/self/fd/"));
        assert!(ascii_target.ends_with(b"/node_modules"));
        drop(pinned_ascii);

        let pinned_raw = verify_submount_path_nosymlink(ws_bytes, raw_leaf_bytes).unwrap();
        let raw_target = pinned_raw.umount_path_bytes();
        assert!(raw_target.starts_with(b"/proc/self/fd/"));
        assert!(raw_target.ends_with(b"/sub\r\x0c\xff"));
        drop(pinned_raw);

        for entry in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
            if let Ok(target) = std::fs::read_link(entry.path()) {
                assert!(
                    !target.starts_with(&ws),
                    "verify_submount_path_nosymlink leaked open fd to {}",
                    target.display()
                );
            }
        }

        // 2. Leaf symlink to `/proc` (and dangling leaf symlink) MUST be rejected before `umount2`.
        let app_dir = ws.join("app");
        std::fs::create_dir_all(&app_dir).unwrap();
        let leaf_symlink = app_dir.join("node_modules");
        std::os::unix::fs::symlink("/proc", &leaf_symlink).unwrap();
        let dangling_leaf = app_dir.join("dangling");
        std::os::unix::fs::symlink("/nonexistent/mount/target", &dangling_leaf).unwrap();

        for sym in [&leaf_symlink, &dangling_leaf] {
            let mut umount_called = false;
            let err = umount_submount_under_with_verifier(
                ws_bytes,
                sym.as_os_str().as_bytes(),
                true,
                verify_submount_path_nosymlink,
                |_, _| {
                    umount_called = true;
                    Ok(())
                },
            )
            .expect_err("leaf symlink must be rejected before umount2");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
            assert!(
                !umount_called,
                "umount2 must NEVER be invoked on leaf symlink {}",
                sym.display()
            );
        }

        // 3. Intermediate symlink (`ws/evil -> /`, targeting `ws/evil/proc`) MUST be rejected
        //    before `umount2` (defeating the intermediate-symlink bypass of `UMOUNT_NOFOLLOW`).
        let evil_intermediate = ws.join("evil");
        std::os::unix::fs::symlink("/", &evil_intermediate).unwrap();
        let evil_proc = evil_intermediate.join("proc");
        let mut umount_called = false;
        let err = umount_submount_under_with_verifier(
            ws_bytes,
            evil_proc.as_os_str().as_bytes(),
            true,
            verify_submount_path_nosymlink,
            |_, _| {
                umount_called = true;
                Ok(())
            },
        )
        .expect_err("intermediate symlink must be rejected before umount2");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            !umount_called,
            "umount2 must NEVER be invoked through intermediate symlink"
        );

        // 4. Regular file (at leaf or intermediate) and symlinked mount_point MUST be rejected.
        let reg_file = app_dir.join("regular_file");
        std::fs::write(&reg_file, b"not a dir").unwrap();
        assert_eq!(
            verify_submount_path_nosymlink(ws_bytes, reg_file.as_os_str().as_bytes())
                .err()
                .expect("regular file leaf must be rejected")
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        let under_file = reg_file.join("child");
        assert_eq!(
            verify_submount_path_nosymlink(ws_bytes, under_file.as_os_str().as_bytes())
                .err()
                .expect("regular file intermediate must be rejected")
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        let sym_ws = tmp.path().join("sym_workspace");
        std::os::unix::fs::symlink(&ws, &sym_ws).unwrap();
        assert_eq!(
            verify_submount_path_nosymlink(
                sym_ws.as_os_str().as_bytes(),
                sym_ws.join("apps/web/node_modules").as_os_str().as_bytes(),
            )
            .err()
            .expect("symlinked mount_point must be rejected")
            .kind(),
            std::io::ErrorKind::InvalidInput
        );

        // 5. Traversal (`..`), `.`, empty (`//`), NUL, equal-to-root, sibling prefix, and outside
        //    paths MUST all be rejected with `InvalidInput`.
        let malformed: Vec<Vec<u8>> = vec![
            [ws_bytes, b"/apps/../apps/web/node_modules"].concat(),
            [ws_bytes, b"/apps/./web/node_modules"].concat(),
            [ws_bytes, b"/apps//web/node_modules"].concat(),
            [ws_bytes, b"//apps/web/node_modules"].concat(),
            [ws_bytes, b"/apps/web\0/node_modules"].concat(),
            ws_bytes.to_vec(),
            [ws_bytes, b"2/node_modules"].concat(),
            b"/proc".to_vec(),
        ];
        for bad in &malformed {
            assert_eq!(
                verify_submount_path_nosymlink(ws_bytes, bad)
                    .err()
                    .expect("malformed submount path must be rejected")
                    .kind(),
                std::io::ErrorKind::InvalidInput,
                "malformed submount path {:?} must be rejected",
                String::from_utf8_lossy(bad)
            );
        }

        // 6. Non-existent submount path returns ENOENT and is tolerated when tolerate_not_mounted=true
        //    WITHOUT calling umount_fn.
        let missing = ws.join("already_removed/node_modules");
        let mut called_missing = false;
        umount_submount_under_with_verifier(
            ws_bytes,
            missing.as_os_str().as_bytes(),
            true,
            verify_submount_path_nosymlink,
            |_, _| {
                called_missing = true;
                Ok(())
            },
        )
        .expect("ENOENT with tolerate_not_mounted=true must succeed without calling umount2");
        assert!(!called_missing);

        // 7. On Linux hosts `/proc/self/mountinfo` is readable so `discover_live_submounts_under`
        //    returns `Some(...)` (even when 0 live submounts exist under a temp directory).
        let live_opt = discover_live_submounts_under(ws.to_str().unwrap());
        assert_eq!(live_opt, Some(Vec::new()));
    }

    #[test]
    fn handoff_and_rollback_unmount_only_live_submounts_when_mountinfo_readable_and_fallback_safely_on_none()
     {
        use std::os::unix::ffi::OsStrExt;

        let _test_lock = DUAL_STATE_TEST_LOCK.blocking_lock();
        struct StateResetGuard;
        impl Drop for StateResetGuard {
            fn drop(&mut self) {
                if let Ok(mut s) = DUAL_WORKSPACE_STATE.lock() {
                    *s = DualWorkspaceState::default();
                }
            }
        }
        let _guard = StateResetGuard;

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("workspace");
        let scratch = tmp.path().join("scratch");
        let relocated_parent = ws.join("zzzzzz");
        let relocated_bind = relocated_parent.join("node_modules");
        let stale_parent = ws.join("app");
        std::fs::create_dir_all(&relocated_bind).unwrap();
        std::fs::create_dir_all(&stale_parent).unwrap();
        std::fs::create_dir_all(&scratch).unwrap();

        // Unprivileged UID-1000 guest attack from Round I P1-1:
        // 1) Leaf symlink at stale tracked path -> `/proc`
        // 2) Intermediate symlink `ws/evil -> /`, targeting stale tracked path `ws/evil/proc`
        let stale_leaf_symlink = stale_parent.join("node_modules");
        std::os::unix::fs::symlink("/proc", &stale_leaf_symlink).unwrap();
        let evil_dir_symlink = ws.join("evil");
        std::os::unix::fs::symlink("/", &evil_dir_symlink).unwrap();
        let stale_intermediate_symlink = evil_dir_symlink.join("proc");

        let ws_str = ws.to_str().unwrap();
        let scratch_str = scratch.to_str().unwrap();
        let relocated_bytes = relocated_bind.as_os_str().as_bytes().to_vec();
        let stale_leaf_bytes = stale_leaf_symlink.as_os_str().as_bytes().to_vec();
        let stale_inter_bytes = stale_intermediate_symlink.as_os_str().as_bytes().to_vec();
        let stale_tracked = vec![stale_leaf_bytes.clone(), stale_inter_bytes.clone()];

        let assert_pinned_proc_fd_for =
            |target: &[u8], expected_parent: &Path, expected_leaf: &[u8]| {
                let suffix = [b"/".as_slice(), expected_leaf].concat();
                assert!(
                    target.starts_with(b"/proc/self/fd/") && target.ends_with(&suffix),
                    "expected /proc/self/fd/<fd>/{:?}, got {:?}",
                    String::from_utf8_lossy(expected_leaf),
                    String::from_utf8_lossy(target)
                );
                let parent_link = &target[..target.len() - suffix.len()];
                let parent_link_str = std::str::from_utf8(parent_link).unwrap();
                assert_eq!(
                    std::fs::read_link(parent_link_str).unwrap(),
                    expected_parent,
                    "parent_fd must stay pinned to verified parent during umount2"
                );
            };

        // Subcase A: `/proc/self/mountinfo` IS readable (`Some(&[relocated_bytes])`).
        // Handoff MUST unmount ONLY pinned `/proc/self/fd/<parent_fd>/node_modules` (dropping
        // `parent_fd` before unmounting scratch and `ws`) and NEVER touch stale symlinks!
        {
            let mut s = DUAL_WORKSPACE_STATE.lock().unwrap();
            *s = DualWorkspaceState::default();
            s.active_mount_point = Some(ws_str.to_string());
            s.active_scratch_mount_point = Some(scratch_str.to_string());
            s.active_bind_mounts = stale_tracked.clone();
        }
        let mut umount_calls: Vec<Vec<u8>> = Vec::new();
        let unmounted = handoff_dual_workspace_unmount_with_submounts(
            ws_str,
            Some(scratch_str),
            &stale_tracked,
            Some(std::slice::from_ref(&relocated_bytes)),
            |_| Ok(true),
            |_| Ok(()),
            verify_submount_path_nosymlink,
            |mp, _| {
                if mp.starts_with(b"/proc/self/fd/") {
                    assert_pinned_proc_fd_for(mp, &relocated_parent, b"node_modules");
                } else if mp == ws_str.as_bytes() {
                    // `parent_fd` MUST already be dropped before primary `/workspace` unmount!
                    for entry in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
                        if let Ok(target) = std::fs::read_link(entry.path()) {
                            assert!(
                                !target.starts_with(&ws),
                                "parent_fd leaked past submount umount into primary unmount: {}",
                                target.display()
                            );
                        }
                    }
                }
                umount_calls.push(mp.to_vec());
                Ok(())
            },
        )
        .expect("live-only handoff with readable mountinfo must succeed without touching symlinks");
        assert_eq!(unmounted, 1);
        assert_eq!(umount_calls.len(), 3);
        assert!(umount_calls[0].starts_with(b"/proc/self/fd/"));
        assert!(umount_calls[0].ends_with(b"/node_modules"));
        assert_eq!(umount_calls[1], scratch_str.as_bytes());
        assert_eq!(umount_calls[2], ws_str.as_bytes());
        assert!(
            DUAL_WORKSPACE_STATE
                .lock()
                .unwrap()
                .active_bind_mounts
                .is_empty()
        );

        // Subcase B: `/proc/self/mountinfo` readable with ZERO live submounts (`Some(&[])`).
        // Stale symlinked `tracked_binds` MUST NOT be passed to `umount2`.
        {
            let mut s = DUAL_WORKSPACE_STATE.lock().unwrap();
            *s = DualWorkspaceState::default();
            s.active_mount_point = Some(ws_str.to_string());
            s.active_bind_mounts = stale_tracked.clone();
        }
        let mut empty_live_calls: Vec<Vec<u8>> = Vec::new();
        let unmounted_empty = handoff_dual_workspace_unmount_with_submounts(
            ws_str,
            None,
            &stale_tracked,
            Some(&[]),
            |_| Ok(true),
            |_| Ok(()),
            verify_submount_path_nosymlink,
            |mp, _| {
                empty_live_calls.push(mp.to_vec());
                Ok(())
            },
        )
        .expect(
            "readable mountinfo with empty live submounts must skip stale symlinked tracked_binds",
        );
        assert_eq!(unmounted_empty, 0);
        assert_eq!(empty_live_calls, vec![ws_str.as_bytes().to_vec()]);

        // Subcase C: `/proc/self/mountinfo` unavailable (`None`) -> falls back to `tracked_binds`.
        // 1) Legitimate real-dir tracked bind unmounts cleanly via pinned `/proc/self/fd/<fd>/<leaf>`.
        {
            let mut s = DUAL_WORKSPACE_STATE.lock().unwrap();
            *s = DualWorkspaceState::default();
            s.active_mount_point = Some(ws_str.to_string());
            s.active_bind_mounts = vec![relocated_bytes.clone()];
        }
        let mut fallback_ok_calls: Vec<Vec<u8>> = Vec::new();
        let unmounted_fallback = handoff_dual_workspace_unmount_with_submounts(
            ws_str,
            None,
            std::slice::from_ref(&relocated_bytes),
            None,
            |_| Ok(true),
            |_| Ok(()),
            verify_submount_path_nosymlink,
            |mp, _| {
                if mp.starts_with(b"/proc/self/fd/") {
                    assert_pinned_proc_fd_for(mp, &relocated_parent, b"node_modules");
                }
                fallback_ok_calls.push(mp.to_vec());
                Ok(())
            },
        )
        .expect("fallback on mountinfo=None must unmount legitimate tracked bind dirs");
        assert_eq!(unmounted_fallback, 1);
        assert_eq!(fallback_ok_calls.len(), 2);
        assert!(fallback_ok_calls[0].starts_with(b"/proc/self/fd/"));
        assert!(fallback_ok_calls[0].ends_with(b"/node_modules"));
        assert_eq!(fallback_ok_calls[1], ws_str.as_bytes());

        // 2) Symlinked tracked bind (leaf or intermediate) in `None` fallback is rejected BEFORE
        //    `umount2` is ever invoked!
        for malicious in [&stale_leaf_bytes, &stale_inter_bytes] {
            let mut fallback_bad_calls: Vec<Vec<u8>> = Vec::new();
            let err = handoff_dual_workspace_unmount_with_submounts(
                ws_str,
                None,
                std::slice::from_ref(malicious),
                None,
                |_| Ok(true),
                |_| Ok(()),
                verify_submount_path_nosymlink,
                |mp, _| {
                    fallback_bad_calls.push(mp.to_vec());
                    Ok(())
                },
            )
            .expect_err("fallback on mountinfo=None must reject symlinked tracked_binds");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
            assert!(
                fallback_bad_calls.is_empty(),
                "umount2 must NEVER be called for symlinked fallback path"
            );
        }

        // Subcase D: Rollback ignores stale symlinks when mountinfo is `Some`, and refuses
        // symlinked tracked binds (never invoking `umount2` on them) when mountinfo is `None`.
        let mut rb_live_calls: Vec<Vec<u8>> = Vec::new();
        rollback_dual_workspace_mounts_with(
            ws_str,
            Some(scratch_str),
            &stale_tracked,
            Some(std::slice::from_ref(&relocated_bytes)),
            verify_submount_path_nosymlink,
            |mp, _| {
                if mp.starts_with(b"/proc/self/fd/") {
                    assert_pinned_proc_fd_for(mp, &relocated_parent, b"node_modules");
                }
                rb_live_calls.push(mp.to_vec());
                Ok(())
            },
        );
        assert_eq!(rb_live_calls.len(), 3);
        assert!(rb_live_calls[0].starts_with(b"/proc/self/fd/"));
        assert!(rb_live_calls[0].ends_with(b"/node_modules"));
        assert_eq!(rb_live_calls[1], scratch_str.as_bytes());
        assert_eq!(rb_live_calls[2], ws_str.as_bytes());

        let mut rb_fallback_calls: Vec<Vec<u8>> = Vec::new();
        rollback_dual_workspace_mounts_with(
            ws_str,
            None,
            &stale_tracked,
            None,
            verify_submount_path_nosymlink,
            |mp, _| {
                rb_fallback_calls.push(mp.to_vec());
                Ok(())
            },
        );
        assert_eq!(
            rb_fallback_calls,
            vec![ws_str.as_bytes().to_vec()],
            "rollback fallback must never invoke umount2 on symlinked submounts"
        );
    }

    #[test]
    fn pin_submount_parent_nosymlink_defeats_intermediate_rename_symlink_toctou_and_builds_raw_proc_fd_target()
     {
        use std::ffi::{CString, OsStr};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;

        // 1. Leaf validation rejects empty, `.`, `..`, `/`, and NUL while allowing raw OS bytes.
        for bad_leaf in [
            b"".as_slice(),
            b".".as_slice(),
            b"..".as_slice(),
            b"a/b".as_slice(),
            b"bad\0leaf".as_slice(),
        ] {
            assert_eq!(
                validate_submount_leaf(bad_leaf).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
        }
        validate_submount_leaf(b"node_modules").unwrap();
        validate_submount_leaf(b"sub\r\x0c\xff").unwrap();

        // 2. Raw-byte `/proc/self/fd/<fd>/<leaf>` construction preserves non-UTF-8, `\r`, `\x0c`.
        assert_eq!(
            build_proc_fd_leaf_path(42, b"sub\r\x0c\xff"),
            b"/proc/self/fd/42/sub\r\x0c\xff".to_vec()
        );

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("workspace");
        let outside = tmp.path().join("outside_host_mount");
        let sub_dir = ws.join("sub");
        let leaf_dir = sub_dir.join("leaf");
        let outside_leaf = outside.join("leaf");
        let top_level_leaf = ws.join("top_level_bind");
        std::fs::create_dir_all(&leaf_dir).unwrap();
        std::fs::create_dir_all(&outside_leaf).unwrap();
        std::fs::create_dir_all(&top_level_leaf).unwrap();

        let original_leaf_meta = std::fs::symlink_metadata(&leaf_dir).unwrap();
        let outside_leaf_meta = std::fs::symlink_metadata(&outside_leaf).unwrap();
        assert_ne!(original_leaf_meta.ino(), outside_leaf_meta.ino());

        // 3. Top-level submount (`ws/top_level_bind`) pins `ws` itself (and NEVER opens leaf).
        let pinned_top = pin_submount_parent_nosymlink(
            ws.as_os_str().as_bytes(),
            top_level_leaf.as_os_str().as_bytes(),
        )
        .unwrap();
        assert_eq!(
            std::fs::read_link(format!(
                "/proc/self/fd/{}",
                pinned_top.parent_fd.as_raw_fd()
            ))
            .unwrap(),
            ws
        );
        assert_eq!(pinned_top.leaf, b"top_level_bind");
        drop(pinned_top);

        // 4. Nested submount (`ws/sub/leaf`) pins ONLY `ws/sub` (ws ancestor FD already closed,
        //    leaf itself NOT opened), and defeats the Round J intermediate rename + symlink swap!
        let pinned = pin_submount_parent_nosymlink(
            ws.as_os_str().as_bytes(),
            leaf_dir.as_os_str().as_bytes(),
        )
        .unwrap();
        let pinned_fd = pinned.parent_fd.as_raw_fd();
        let proc_target = pinned.proc_fd_umount_target();
        assert_eq!(
            proc_target,
            format!("/proc/self/fd/{pinned_fd}/leaf").into_bytes()
        );

        // Verify ONLY `sub_dir` is open under `ws` (neither `ws` nor `leaf_dir` is held open).
        let open_under_ws: Vec<std::path::PathBuf> = std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .flatten()
            .filter_map(|e| std::fs::read_link(e.path()).ok())
            .filter(|p| p.starts_with(&ws))
            .collect();
        assert_eq!(
            open_under_ws,
            vec![sub_dir.clone()],
            "only immediate parent_fd must remain open; ancestor and leaf FDs must not be held"
        );

        // Simulate the unprivileged guest attacker renaming `ws/sub -> ws/sub_moved` and replacing
        // `ws/sub` with a symlink to `outside_host_mount` during an `EBUSY` retry sleep!
        let moved_sub = ws.join("sub_moved");
        std::fs::rename(&sub_dir, &moved_sub).unwrap();
        std::os::unix::fs::symlink(&outside, &sub_dir).unwrap();

        // Resolving the raw path `ws/sub/leaf` now points at `outside/leaf`, whereas resolving
        // `pinned.proc_fd_umount_target()` (`/proc/self/fd/<parent_fd>/leaf`) STILL resolves
        // to the original moved directory's leaf (`ws/sub_moved/leaf`)!
        assert_eq!(
            std::fs::metadata(&leaf_dir).unwrap().ino(),
            outside_leaf_meta.ino(),
            "raw path was redirected to outside_host_mount by intermediate rename + symlink"
        );
        let c_proc_target = CString::new(proc_target).unwrap();
        let mut pinned_st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::lstat(c_proc_target.as_ptr(), &mut pinned_st) };
        assert_eq!(
            rc, 0,
            "lstat on /proc/self/fd/<parent_fd>/<leaf> must succeed"
        );
        assert_eq!(
            pinned_st.st_ino,
            original_leaf_meta.ino(),
            "pinned /proc/self/fd/<parent_fd>/<leaf> MUST stay bound to original directory, defeating rename+symlink TOCTOU"
        );
        drop(pinned);

        // 5. Verify `umount_submount_under_with_verifier` keeps `parent_fd` open across multiple
        //    simulated `EBUSY` retries and drops `parent_fd` immediately on BOTH Ok and Err!
        let raw_dir = ws.join(OsStr::from_bytes(b"raw\xffparent"));
        let raw_leaf = raw_dir.join(OsStr::from_bytes(b"leaf\r\x0c\xff"));
        std::fs::create_dir_all(&raw_leaf).unwrap();
        let mut observed_fd_path = Vec::new();
        let err = umount_submount_under_with_verifier(
            ws.as_os_str().as_bytes(),
            raw_leaf.as_os_str().as_bytes(),
            true,
            verify_submount_path_nosymlink,
            |mp, _| {
                // Simulate 2 EBUSY sleeps while verifying the pinned parent FD stays alive.
                let prefix_len = mp.len() - b"/leaf\r\x0c\xff".len();
                let fd_link = std::str::from_utf8(&mp[..prefix_len]).unwrap().to_string();
                assert_eq!(std::fs::read_link(&fd_link).unwrap(), raw_dir);
                assert_eq!(std::fs::read_link(&fd_link).unwrap(), raw_dir);
                observed_fd_path = fd_link.into_bytes();
                Err(std::io::Error::from_raw_os_error(libc::EBUSY))
            },
        )
        .expect_err("simulated EBUSY must propagate");
        assert_eq!(err.raw_os_error(), Some(libc::EBUSY));
        // Even on Err, `parent_fd` MUST be closed immediately after `umount_fn` returns!
        assert!(
            std::fs::read_link(std::str::from_utf8(&observed_fd_path).unwrap()).is_err(),
            "parent_fd must be closed immediately after umount_fn returns"
        );
    }

    #[test]
    fn single_drive_handoff_tracks_last_handed_off_for_idempotent_retry() {
        static SINGLE_STATE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _lock = SINGLE_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        struct ResetGuard;
        impl Drop for ResetGuard {
            fn drop(&mut self) {
                if let Ok(mut last) = SINGLE_WORKSPACE_LAST_HANDED_OFF.lock() {
                    *last = None;
                }
            }
        }
        let _reset = ResetGuard;
        *SINGLE_WORKSPACE_LAST_HANDED_OFF.lock().unwrap() = None;

        // 1. Before any handoff (fresh VM), calling handoff on an unmounted path MUST fail in sync.
        let err = handoff_unmount_with(
            "/workspace",
            |_| Ok(false),
            |mp| {
                Err(std::io::Error::other(format!(
                    "mount point {mp} is not mounted on a separate device"
                )))
            },
            |_, _| Ok(()),
        )
        .expect_err("handoff on never-mounted path must fail");
        assert!(err.to_string().contains("not mounted on a separate device"));

        // 2. First handoff on a mounted `/workspace/` syncs, calls umount(tolerate=false), and
        //    records normalized `"/workspace"` in `SINGLE_WORKSPACE_LAST_HANDED_OFF`.
        let mut sync_calls = 0usize;
        let mut umount_calls: Vec<(Vec<u8>, bool)> = Vec::new();
        handoff_unmount_with(
            "/workspace/",
            |_| Ok(true),
            |mp| {
                assert_eq!(mp, "/workspace");
                sync_calls += 1;
                Ok(())
            },
            |mp, tol| {
                umount_calls.push((mp.to_vec(), tol));
                Ok(())
            },
        )
        .expect("initial single-drive handoff must succeed");
        assert_eq!(sync_calls, 1);
        assert_eq!(umount_calls, vec![(b"/workspace".to_vec(), false)]);
        assert_eq!(
            SINGLE_WORKSPACE_LAST_HANDED_OFF.lock().unwrap().as_deref(),
            Some("/workspace")
        );

        // 3. Idempotent retry after cancellation mid-Handoff.await (guest already unmounted):
        //    MUST succeed immediately without invoking sync or umount!
        handoff_unmount_with(
            "/workspace",
            |_| Ok(false),
            |mp| {
                Err(std::io::Error::other(format!(
                    "must not sync already-unmounted {mp}"
                )))
            },
            |_, _| Err(std::io::Error::other("must not umount already-unmounted")),
        )
        .expect("idempotent single-drive Handoff retry while unmounted must succeed");

        // 4. If `/workspace` is STILL mounted (e.g. remounted or previous umount got EBUSY),
        //    handoff MUST still run sync + umount even if `SINGLE_WORKSPACE_LAST_HANDED_OFF` was set.
        let mut retry_synced = false;
        let mut retry_unmounted = false;
        handoff_unmount_with(
            "/workspace",
            |_| Ok(true),
            |_| {
                retry_synced = true;
                Ok(())
            },
            |mp, tol| {
                assert_eq!(mp, b"/workspace");
                assert!(!tol);
                retry_unmounted = true;
                Ok(())
            },
        )
        .expect("handoff while still mounted must execute sync + umount");
        assert!(retry_synced && retry_unmounted);
    }

    #[test]
    fn remove_entry_at_cstr_refuses_to_cross_mount_boundary_st_dev() {
        use std::ffi::CString;

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("workspace");
        let local_sub = ws.join("local_sub/nested");
        let foreign_nonempty = ws.join("node_modules");
        let foreign_empty = ws.join("empty_bind");
        std::fs::create_dir_all(&local_sub).unwrap();
        std::fs::write(local_sub.join("delete_me.txt"), b"source-file").unwrap();
        std::fs::create_dir_all(&foreign_nonempty).unwrap();
        std::fs::write(
            foreign_nonempty.join("keep_scratch.txt"),
            b"persistent-cache",
        )
        .unwrap();
        std::fs::create_dir_all(&foreign_empty).unwrap();

        let ws_fd = open_dir_nosymlink(&ws).unwrap();
        let ws_dev = fstat_fd(ws_fd.as_raw_fd()).unwrap().st_dev;
        let foreign_dev = ws_dev.wrapping_add(1);

        // 1. Same-device subtree removes cleanly.
        let c_local = CString::new("local_sub").unwrap();
        assert!(remove_entry_at_cstr(ws_fd.as_raw_fd(), &c_local, ws_dev, 0).unwrap());
        assert!(!ws.join("local_sub").exists());

        // 2. Different `st_dev` non-empty directory MUST be refused BEFORE touching any child!
        let c_foreign_nonempty = CString::new("node_modules").unwrap();
        let err = remove_entry_at_cstr(ws_fd.as_raw_fd(), &c_foreign_nonempty, foreign_dev, 0)
            .expect_err("remove_entry_at_cstr must refuse cross-device non-empty directory");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            std::fs::read(foreign_nonempty.join("keep_scratch.txt")).unwrap(),
            b"persistent-cache",
            "files inside cross-device mountpoint MUST remain untouched"
        );

        // 3. Different `st_dev` empty directory MUST also be refused!
        let c_foreign_empty = CString::new("empty_bind").unwrap();
        let err_empty = remove_entry_at_cstr(ws_fd.as_raw_fd(), &c_foreign_empty, foreign_dev, 0)
            .expect_err("remove_entry_at_cstr must refuse cross-device empty directory");
        assert_eq!(err_empty.kind(), std::io::ErrorKind::InvalidInput);
        assert!(foreign_empty.is_dir());

        // 4. `open_existing_dir_nosymlink_at` and `ensure_subdir_nosymlink` also refuse crossing
        //    mountpoint boundaries when `expected_dev` is provided.
        let err_open =
            open_existing_dir_nosymlink_at(ws_fd.as_raw_fd(), "node_modules", Some(foreign_dev))
                .expect_err("open_existing_dir_nosymlink_at must reject st_dev mismatch");
        assert_eq!(err_open.kind(), std::io::ErrorKind::InvalidInput);

        let err_ensure = ensure_subdir_nosymlink(
            ws_fd.as_raw_fd(),
            "node_modules",
            None,
            None,
            None,
            false,
            false,
            Some(foreign_dev),
        )
        .expect_err("ensure_subdir_nosymlink must reject st_dev mismatch");
        assert_eq!(err_ensure.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn accept_error_classification_and_active_conn_guard_concurrency_cap() {
        // 1. Transient immediate retries (must NEVER crash PID 1).
        for errno in [
            libc::EINTR,
            libc::EAGAIN,
            libc::EWOULDBLOCK,
            libc::ECONNABORTED,
            libc::ECONNRESET,
            libc::EPROTO,
        ] {
            let err = std::io::Error::from_raw_os_error(errno);
            assert_eq!(
                classify_accept_error(&err),
                AcceptErrorAction::RetryImmediate,
                "errno {errno} must classify as RetryImmediate"
            );
        }

        // 2. Resource pressure errors (must log + back off 10ms, NEVER crash PID 1).
        for errno in [libc::EMFILE, libc::ENFILE, libc::ENOMEM, libc::ENOBUFS] {
            let err = std::io::Error::from_raw_os_error(errno);
            assert_eq!(
                classify_accept_error(&err),
                AcceptErrorAction::BackoffAndRetry,
                "errno {errno} must classify as BackoffAndRetry"
            );
        }

        // 3. Fatal listener errors (the ONLY errors allowed to terminate the accept loop).
        for errno in [libc::EBADF, libc::EINVAL, libc::ENOTSOCK] {
            let err = std::io::Error::from_raw_os_error(errno);
            assert_eq!(
                classify_accept_error(&err),
                AcceptErrorAction::Fatal,
                "errno {errno} must classify as Fatal"
            );
        }

        // 4. `ActiveConnGuard` enforces strict concurrency cap and releases cleanly on drop/unwind.
        let active = Arc::new(AtomicUsize::new(0));
        assert!(ActiveConnGuard::try_acquire(&active, 0).is_none());
        assert_eq!(active.load(Ordering::SeqCst), 0);

        let g1 = ActiveConnGuard::try_acquire(&active, 3).expect("slot 1");
        let g2 = ActiveConnGuard::try_acquire(&active, 3).expect("slot 2");
        let g3 = ActiveConnGuard::try_acquire(&active, 3).expect("slot 3");
        assert_eq!(active.load(Ordering::SeqCst), 3);
        assert!(
            ActiveConnGuard::try_acquire(&active, 3).is_none(),
            "4th connection must be rejected when cap=3 is saturated"
        );
        assert_eq!(active.load(Ordering::SeqCst), 3);

        drop(g2);
        assert_eq!(active.load(Ordering::SeqCst), 2);
        let g4 = ActiveConnGuard::try_acquire(&active, 3).expect("slot freed after drop");
        assert_eq!(active.load(Ordering::SeqCst), 3);
        assert!(ActiveConnGuard::try_acquire(&active, 3).is_none());

        // Verify panic unwinding inside a worker thread still decrements `active`.
        let panic_res = std::thread::spawn(move || {
            let _held = g4;
            panic!("simulated handler panic");
        })
        .join();
        assert!(panic_res.is_err());
        assert_eq!(
            active.load(Ordering::SeqCst),
            2,
            "ActiveConnGuard drop during thread unwind must release concurrency slot"
        );

        drop(g1);
        drop(g3);
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }
}
