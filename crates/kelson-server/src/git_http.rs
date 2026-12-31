//! Native Git Smart HTTP protocol (`/git/{ws_id}.git/info/refs`, `git-upload-pack`,
//! and `git-receive-pack`) backed by deterministic `git fast-import` materialization and
//! atomic `WorkspaceStore` commits on push.

use crate::state::AppState;
use flate2::read::GzDecoder;
use kelson_core::{
    Actor, BranchName, KelsonError, Provenance, Result, VersionId, WorkspaceId, validate_identifier,
};
use kelson_fs::{MAX_FILE_BYTES, WorkspaceStore, normalize_rel_path, validate_symlink_target};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

const MAX_GIT_RPC_BYTES: usize = 64 * 1024 * 1024;
const MAX_GIT_TREE_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_GIT_TREE_ENTRIES: usize = 50_000;
const MAX_GIT_MATERIALIZE_BRANCHES: usize = 256;
const MAX_GIT_MATERIALIZE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_GIT_UPLOAD_PACK_OUTPUT_BYTES: usize = 256 * 1024 * 1024;
const MAX_GIT_STDERR_BYTES: usize = 1024 * 1024;
const GIT_SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(60);

/// Parses and validates `{ws_id}.git` path segments against traversal and invalid identifiers.
pub fn parse_git_repo_ws_id(repo_segment: &str) -> Result<WorkspaceId> {
    let raw = repo_segment.strip_suffix(".git").ok_or_else(|| {
        KelsonError::InvalidArgument(format!(
            "invalid git repository path '{repo_segment}' (expected '<workspace_id>.git')"
        ))
    })?;
    validate_identifier("workspace_id", raw, false)?;
    Ok(WorkspaceId::new(raw))
}

/// Builds a `git` subprocess completely isolated from host `~/.gitconfig` and system git config,
/// placed in its own Unix process group so timeout/error teardown reliably kills grandchildren.
fn clean_git_cmd() -> Command {
    let mut cmd = Command::new("git");
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null");
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd
}

fn git_cmd(repo_dir: &Path) -> Command {
    let mut cmd = clean_git_cmd();
    cmd.arg("-C").arg(repo_dir);
    cmd
}

#[cfg(unix)]
fn kill_pid_process_group(pid: u32) {
    let pgid = pid as libc::pid_t;
    if pgid > 1 {
        // SAFETY: `pgid > 1` targets only the dedicated process group created by
        // `CommandExt::process_group(0)` for this child and its helper grandchildren.
        unsafe {
            let _ = libc::kill(-pgid, libc::SIGKILL);
        }
    }
}

fn kill_child_process_group(child: &mut Child) {
    #[cfg(unix)]
    {
        kill_pid_process_group(child.id());
    }
    let _ = child.kill();
}

/// Background deadline watchdog that SIGKILLs a subprocess's entire process group if blocking
/// pipe I/O (`read_line`, `read_exact`, `write_all`) exceeds `deadline`, unblocking pipe reads
/// and preventing orphaned helper grandchildren from hanging thread joins.
struct ProcessGroupWatchdog {
    signal: Arc<(Mutex<bool>, Condvar)>,
    timed_out: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl ProcessGroupWatchdog {
    fn start(pid: u32, deadline: Instant) -> Self {
        let signal = Arc::new((Mutex::new(false), Condvar::new()));
        let timed_out = Arc::new(AtomicBool::new(false));
        let sig_bg = Arc::clone(&signal);
        let to_bg = Arc::clone(&timed_out);
        let handle = std::thread::spawn(move || {
            let (lock, cvar) = &*sig_bg;
            let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
            while !*done {
                let now = Instant::now();
                if now >= deadline {
                    to_bg.store(true, Ordering::Release);
                    #[cfg(unix)]
                    kill_pid_process_group(pid);
                    #[cfg(not(unix))]
                    let _ = pid;
                    break;
                }
                let remaining = deadline.saturating_duration_since(now);
                let (guard, _) = cvar
                    .wait_timeout(done, remaining)
                    .unwrap_or_else(|e| e.into_inner());
                done = guard;
            }
        });
        Self {
            signal,
            timed_out,
            handle: Some(handle),
        }
    }

    fn timed_out(&self) -> bool {
        self.timed_out.load(Ordering::Acquire)
    }
}

impl Drop for ProcessGroupWatchdog {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.signal;
        {
            let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
            *done = true;
            cvar.notify_all();
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn wait_child_with_deadline(
    child: &mut Child,
    deadline: Instant,
    abort_flag: Option<&AtomicBool>,
    label: &str,
) -> Result<ExitStatus> {
    let mut sleep_ms = 2u64;
    loop {
        if let Some(flag) = abort_flag
            && flag.load(Ordering::Acquire)
        {
            kill_child_process_group(child);
            let _ = child.wait();
            return Err(KelsonError::InvalidArgument(format!(
                "{label} output exceeded maximum size limit"
            )));
        }
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_child_process_group(child);
                    let _ = child.wait();
                    return Err(KelsonError::Storage(format!(
                        "{label} timed out after {}s",
                        GIT_SUBPROCESS_TIMEOUT.as_secs()
                    )));
                }
                std::thread::sleep(Duration::from_millis(sleep_ms));
                sleep_ms = (sleep_ms * 2).min(25);
            }
            Err(e) => {
                kill_child_process_group(child);
                let _ = child.wait();
                return Err(KelsonError::Storage(format!("{label} wait failed: {e}")));
            }
        }
    }
}

/// Executes a `git` subprocess with concurrent stdin writing, bounded stdout/stderr draining,
/// and a hard wall-clock timeout so large RPC payloads or misbehaving packs can never deadlock
/// OS pipe buffers or exhaust memory.
fn run_git_bounded(
    cmd: &mut Command,
    stdin_bytes: Option<Vec<u8>>,
    max_stdout_bytes: usize,
    timeout: Duration,
    label: &str,
) -> Result<Vec<u8>> {
    let has_stdin = stdin_bytes.is_some();
    cmd.stdin(if has_stdin {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| KelsonError::Storage(format!("{label} spawn failed: {e}")))?;

    let stdout_overflow = Arc::new(AtomicBool::new(false));
    let overflow_flag = Arc::clone(&stdout_overflow);
    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| KelsonError::Internal(format!("{label} stdout missing")))?;
    let stdout_thread = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let n = stdout_pipe.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            if buf.len().saturating_add(n) > max_stdout_bytes {
                overflow_flag.store(true, Ordering::Release);
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        Ok(buf)
    });

    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| KelsonError::Internal(format!("{label} stderr missing")))?;
    let stderr_thread = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        let _ = stderr_pipe
            .by_ref()
            .take(MAX_GIT_STDERR_BYTES as u64)
            .read_to_end(&mut buf);
        // Drain any remaining stderr bytes without storing them so the child never blocks.
        let mut sink = [0u8; 4096];
        while let Ok(n) = stderr_pipe.read(&mut sink) {
            if n == 0 {
                break;
            }
        }
        buf
    });

    let stdin_thread = if let Some(payload) = stdin_bytes {
        let mut stdin_pipe = child
            .stdin
            .take()
            .ok_or_else(|| KelsonError::Internal(format!("{label} stdin missing")))?;
        Some(std::thread::spawn(move || {
            let _ = stdin_pipe.write_all(&payload);
            let _ = stdin_pipe.flush();
        }))
    } else {
        None
    };

    let deadline = Instant::now() + timeout;
    let status_res = wait_child_with_deadline(&mut child, deadline, Some(&stdout_overflow), label);

    if let Some(t) = stdin_thread {
        let _ = t.join();
    }
    let stderr_bytes = stderr_thread.join().unwrap_or_default();
    let stdout_res = stdout_thread
        .join()
        .map_err(|_| KelsonError::Internal(format!("{label} stdout reader thread panicked")))?;

    let status = status_res?;
    if stdout_overflow.load(Ordering::Acquire) {
        return Err(KelsonError::InvalidArgument(format!(
            "{label} output exceeds limit ({max_stdout_bytes} bytes)"
        )));
    }
    let stdout_bytes =
        stdout_res.map_err(|e| KelsonError::Storage(format!("{label} stdout read failed: {e}")))?;
    if !status.success() {
        return Err(KelsonError::Storage(format!(
            "{label} failed: {}",
            String::from_utf8_lossy(&stderr_bytes).trim()
        )));
    }
    Ok(stdout_bytes)
}

/// Quotes a path for `git fast-import` using C-style octal byte escapes for control chars,
/// quotes, backslashes, and non-ASCII UTF-8 bytes so arbitrary UTF-8 paths round-trip intact.
fn quote_fast_import_path(path: &str) -> String {
    if !path
        .bytes()
        .any(|b| b == b'"' || b == b'\\' || !(0x20..0x7f).contains(&b))
    {
        return path.to_string();
    }
    let mut out = String::with_capacity(path.len() + 4);
    out.push('"');
    for b in path.bytes() {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            c if !(0x20..0x7f).contains(&c) => out.push_str(&format!("\\{:03o}", c)),
            c => out.push(c as char),
        }
    }
    out.push('"');
    out
}

fn list_bare_heads(repo_dir: &Path) -> Result<HashMap<String, String>> {
    let mut cmd = git_cmd(repo_dir);
    cmd.args([
        "for-each-ref",
        "--format=%(refname:short) %(objectname)",
        "refs/heads",
    ]);
    let stdout = run_git_bounded(
        &mut cmd,
        None,
        8 * 1024 * 1024,
        GIT_SUBPROCESS_TIMEOUT,
        "git for-each-ref",
    )?;
    let mut map = HashMap::new();
    for line in String::from_utf8_lossy(&stdout).lines() {
        if let Some((branch, sha)) = line.split_once(' ')
            && !branch.is_empty()
            && !sha.is_empty()
        {
            map.insert(branch.to_string(), sha.to_string());
        }
    }
    Ok(map)
}

/// Materializes all branches of `ws` into a bare Git repository with deterministic commit SHAs
/// using `git fast-import` blob marks (`mark :N`) so shared CAS blobs across fanout branches are
/// written once rather than duplicated per branch.
/// Returns `(git_heads, kelson_heads)` for CAS verification on push.
fn materialize_bare_repo(
    ws_store: &WorkspaceStore,
    ws: &WorkspaceId,
    bare_dir: &Path,
) -> Result<(HashMap<String, String>, HashMap<String, VersionId>)> {
    let mut branches = ws_store.list_branches(ws)?;
    if branches.is_empty() {
        return Err(KelsonError::NotFound(format!("workspace {ws}")));
    }
    if branches.len() > MAX_GIT_MATERIALIZE_BRANCHES {
        return Err(KelsonError::InvalidArgument(format!(
            "workspace {ws} exceeds maximum git materialization branch limit ({MAX_GIT_MATERIALIZE_BRANCHES})"
        )));
    }
    branches.sort_by(|a, b| a.branch.0.cmp(&b.branch.0));

    let mut init_cmd = clean_git_cmd();
    init_cmd.args(["init", "--bare", "--quiet"]).arg(bare_dir);
    let _ = run_git_bounded(
        &mut init_cmd,
        None,
        1024 * 1024,
        GIT_SUBPROCESS_TIMEOUT,
        "git init --bare",
    )?;

    for (k, v) in [
        ("http.uploadpack", "true"),
        ("http.receivepack", "true"),
        ("core.quotepath", "false"),
    ] {
        let mut cfg_cmd = git_cmd(bare_dir);
        cfg_cmd.args(["config", k, v]);
        let _ = run_git_bounded(
            &mut cfg_cmd,
            None,
            1024 * 1024,
            GIT_SUBPROCESS_TIMEOUT,
            &format!("git config {k}"),
        )?;
    }

    let mut import_child = git_cmd(bare_dir)
        .args(["fast-import", "--quiet"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| KelsonError::Storage(format!("git fast-import spawn failed: {e}")))?;

    // Drain stderr concurrently so `git fast-import` can never block on stderr pipe.
    let mut err_pipe = import_child
        .stderr
        .take()
        .ok_or_else(|| KelsonError::Internal("fast-import stderr missing".to_string()))?;
    let err_thread = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        let _ = err_pipe
            .by_ref()
            .take(MAX_GIT_STDERR_BYTES as u64)
            .read_to_end(&mut buf);
        let mut sink = [0u8; 4096];
        while let Ok(n) = err_pipe.read(&mut sink) {
            if n == 0 {
                break;
            }
        }
        buf
    });

    let deadline = Instant::now() + GIT_SUBPROCESS_TIMEOUT;
    let watchdog = ProcessGroupWatchdog::start(import_child.id(), deadline);
    let mut kelson_heads = HashMap::with_capacity(branches.len());
    let mut blob_marks: HashMap<VersionId, usize> = HashMap::new();
    let mut next_mark: usize = 1;
    let mut materialized_bytes: u64 = 0;

    let write_res: Result<()> = (|| {
        let mut stdin = import_child
            .stdin
            .take()
            .ok_or_else(|| KelsonError::Internal("fast-import stdin missing".to_string()))?;

        for bref in &branches {
            if Instant::now() >= deadline {
                return Err(KelsonError::Storage(format!(
                    "git fast-import timed out after {}s",
                    GIT_SUBPROCESS_TIMEOUT.as_secs()
                )));
            }
            kelson_heads.insert(bref.branch.0.clone(), bref.head.clone());
            let commit = ws_store.load_commit(ws, &bref.head)?;
            let tree = ws_store.load_tree(&commit.tree_hash)?;
            let ts = commit.created_at.timestamp().max(0);
            let msg = if commit.message.ends_with('\n') {
                commit.message.clone()
            } else {
                format!("{}\n", commit.message)
            };

            // Emit each unique CAS blob ONCE with a `mark :N` before referencing it in commits.
            for entry in tree.files.values() {
                if entry.symlink_target.is_some() || blob_marks.contains_key(&entry.blob_hash) {
                    continue;
                }
                let next_total = materialized_bytes.saturating_add(entry.size);
                if next_total > MAX_GIT_MATERIALIZE_BYTES {
                    return Err(KelsonError::InvalidArgument(format!(
                        "git materialization exceeds maximum unique blob budget ({MAX_GIT_MATERIALIZE_BYTES} bytes)"
                    )));
                }
                let bytes = ws_store.cas().get_bytes(&entry.blob_hash)?;
                materialized_bytes = materialized_bytes.saturating_add(bytes.len() as u64);
                if materialized_bytes > MAX_GIT_MATERIALIZE_BYTES {
                    return Err(KelsonError::InvalidArgument(format!(
                        "git materialization exceeds maximum unique blob budget ({MAX_GIT_MATERIALIZE_BYTES} bytes)"
                    )));
                }
                let mark_id = next_mark;
                next_mark = next_mark.saturating_add(1);
                writeln!(stdin, "blob")
                    .map_err(|e| KelsonError::Storage(format!("fast-import write failed: {e}")))?;
                writeln!(stdin, "mark :{mark_id}")
                    .map_err(|e| KelsonError::Storage(format!("fast-import write failed: {e}")))?;
                writeln!(stdin, "data {}", bytes.len())
                    .map_err(|e| KelsonError::Storage(format!("fast-import write failed: {e}")))?;
                stdin
                    .write_all(&bytes)
                    .map_err(|e| KelsonError::Storage(format!("fast-import write failed: {e}")))?;
                writeln!(stdin)
                    .map_err(|e| KelsonError::Storage(format!("fast-import write failed: {e}")))?;
                blob_marks.insert(entry.blob_hash.clone(), mark_id);
            }

            writeln!(stdin, "commit refs/heads/{}", bref.branch.as_str())
                .map_err(|e| KelsonError::Storage(format!("fast-import write failed: {e}")))?;
            writeln!(stdin, "author Kelson <kelson@local> {ts} +0000")
                .map_err(|e| KelsonError::Storage(format!("fast-import write failed: {e}")))?;
            writeln!(stdin, "committer Kelson <kelson@local> {ts} +0000")
                .map_err(|e| KelsonError::Storage(format!("fast-import write failed: {e}")))?;
            writeln!(stdin, "data {}", msg.len())
                .map_err(|e| KelsonError::Storage(format!("fast-import write failed: {e}")))?;
            stdin
                .write_all(msg.as_bytes())
                .map_err(|e| KelsonError::Storage(format!("fast-import write failed: {e}")))?;
            writeln!(stdin, "deleteall")
                .map_err(|e| KelsonError::Storage(format!("fast-import write failed: {e}")))?;

            for (path, entry) in &tree.files {
                let quoted = quote_fast_import_path(path);
                if let Some(ref target) = entry.symlink_target {
                    writeln!(stdin, "M 120000 inline {quoted}").map_err(|e| {
                        KelsonError::Storage(format!("fast-import write failed: {e}"))
                    })?;
                    writeln!(stdin, "data {}", target.len()).map_err(|e| {
                        KelsonError::Storage(format!("fast-import write failed: {e}"))
                    })?;
                    stdin.write_all(target.as_bytes()).map_err(|e| {
                        KelsonError::Storage(format!("fast-import write failed: {e}"))
                    })?;
                    writeln!(stdin).map_err(|e| {
                        KelsonError::Storage(format!("fast-import write failed: {e}"))
                    })?;
                } else {
                    let mode = if entry.executable || (entry.mode & 0o111) != 0 {
                        "100755"
                    } else {
                        "100644"
                    };
                    let mark_id = blob_marks
                        .get(&entry.blob_hash)
                        .copied()
                        .ok_or_else(|| KelsonError::Internal("missing blob mark".to_string()))?;
                    writeln!(stdin, "M {mode} :{mark_id} {quoted}").map_err(|e| {
                        KelsonError::Storage(format!("fast-import write failed: {e}"))
                    })?;
                }
            }
            writeln!(stdin)
                .map_err(|e| KelsonError::Storage(format!("fast-import write failed: {e}")))?;
        }
        writeln!(stdin, "done")
            .map_err(|e| KelsonError::Storage(format!("fast-import write failed: {e}")))?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let timed_out = watchdog.timed_out();
        kill_child_process_group(&mut import_child);
        let _ = import_child.wait();
        drop(watchdog);
        let _ = err_thread.join();
        if timed_out {
            return Err(KelsonError::Storage(format!(
                "git fast-import timed out after {}s",
                GIT_SUBPROCESS_TIMEOUT.as_secs()
            )));
        }
        return Err(e);
    }

    let status_res = wait_child_with_deadline(&mut import_child, deadline, None, "git fast-import");
    drop(watchdog);
    let status = status_res?;
    let stderr_bytes = err_thread.join().unwrap_or_default();
    if !status.success() {
        return Err(KelsonError::Storage(format!(
            "git fast-import failed: {}",
            String::from_utf8_lossy(&stderr_bytes).trim()
        )));
    }

    let default_branch = if branches.iter().any(|b| b.branch.as_str() == "main") {
        "main"
    } else {
        branches[0].branch.as_str()
    };
    let mut sym_cmd = git_cmd(bare_dir);
    sym_cmd.args([
        "symbolic-ref",
        "HEAD",
        &format!("refs/heads/{default_branch}"),
    ]);
    let _ = run_git_bounded(
        &mut sym_cmd,
        None,
        1024 * 1024,
        GIT_SUBPROCESS_TIMEOUT,
        "git symbolic-ref HEAD",
    )?;

    Ok((list_bare_heads(bare_dir)?, kelson_heads))
}

fn pkt_line_service_header(service: &str) -> Vec<u8> {
    let payload = format!("# service={service}\n");
    format!("{:04x}{payload}0000", payload.len() + 4).into_bytes()
}

fn decode_maybe_gzip(body: &[u8], is_gzip: bool) -> Result<Vec<u8>> {
    if !is_gzip {
        if body.len() > MAX_GIT_RPC_BYTES {
            return Err(KelsonError::InvalidArgument(format!(
                "git RPC body exceeds limit ({MAX_GIT_RPC_BYTES} bytes)"
            )));
        }
        return Ok(body.to_vec());
    }
    let mut dec = GzDecoder::new(Cursor::new(body)).take((MAX_GIT_RPC_BYTES + 1) as u64);
    let mut out = Vec::new();
    dec.read_to_end(&mut out)
        .map_err(|e| KelsonError::InvalidArgument(format!("invalid gzip git RPC body: {e}")))?;
    if out.len() > MAX_GIT_RPC_BYTES {
        return Err(KelsonError::InvalidArgument(format!(
            "decompressed git RPC body exceeds limit ({MAX_GIT_RPC_BYTES} bytes)"
        )));
    }
    Ok(out)
}

pub async fn handle_info_refs(
    state: AppState,
    ws: WorkspaceId,
    service: String,
) -> Result<(String, Vec<u8>)> {
    let subcmd = match service.as_str() {
        "git-upload-pack" => "upload-pack",
        "git-receive-pack" => "receive-pack",
        other => {
            return Err(KelsonError::InvalidArgument(format!(
                "unsupported git service '{other}'"
            )));
        }
    };
    let svc_clone = service.clone();
    let payload = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        let tmp = tempfile::tempdir()?;
        let bare = tmp.path().join("repo.git");
        let _ = materialize_bare_repo(&state.ws_store, &ws, &bare)?;
        let mut cmd = clean_git_cmd();
        cmd.args([subcmd, "--stateless-rpc", "--advertise-refs"])
            .arg(&bare);
        let stdout = run_git_bounded(
            &mut cmd,
            None,
            MAX_GIT_RPC_BYTES,
            GIT_SUBPROCESS_TIMEOUT,
            &format!("git {subcmd} advertise"),
        )?;
        let mut body = pkt_line_service_header(&svc_clone);
        body.extend_from_slice(&stdout);
        Ok(body)
    })
    .await
    .map_err(|e| KelsonError::Internal(format!("git info/refs join error: {e}")))??;

    Ok((format!("application/x-{service}-advertisement"), payload))
}

pub async fn handle_upload_pack(
    state: AppState,
    ws: WorkspaceId,
    raw_body: Vec<u8>,
    is_gzip: bool,
) -> Result<Vec<u8>> {
    tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        let req_bytes = decode_maybe_gzip(&raw_body, is_gzip)?;
        let tmp = tempfile::tempdir()?;
        let bare = tmp.path().join("repo.git");
        let _ = materialize_bare_repo(&state.ws_store, &ws, &bare)?;
        let mut cmd = clean_git_cmd();
        cmd.args(["upload-pack", "--stateless-rpc"]).arg(&bare);
        run_git_bounded(
            &mut cmd,
            Some(req_bytes),
            MAX_GIT_UPLOAD_PACK_OUTPUT_BYTES,
            GIT_SUBPROCESS_TIMEOUT,
            "git upload-pack",
        )
    })
    .await
    .map_err(|e| KelsonError::Internal(format!("git upload-pack join error: {e}")))?
}

struct GitTreeEntry {
    mode: String,
    sha: String,
    size: u64,
    path: String,
}

fn read_git_tree_entries(bare_dir: &Path, commit_sha: &str) -> Result<Vec<GitTreeEntry>> {
    let mut cmd = git_cmd(bare_dir);
    cmd.args(["ls-tree", "-r", "-l", "-z", commit_sha]);
    let stdout = run_git_bounded(
        &mut cmd,
        None,
        MAX_GIT_RPC_BYTES,
        GIT_SUBPROCESS_TIMEOUT,
        "git ls-tree",
    )?;
    let mut entries = Vec::new();
    for rec in stdout.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let rec_str = std::str::from_utf8(rec).map_err(|_| {
            KelsonError::InvalidArgument("non-UTF-8 path in pushed git tree".to_string())
        })?;
        let Some((meta, raw_path)) = rec_str.split_once('\t') else {
            continue;
        };
        let mut parts = meta.split_whitespace();
        let Some(mode) = parts.next() else {
            continue;
        };
        let Some(kind) = parts.next() else {
            continue;
        };
        let Some(sha) = parts.next() else {
            continue;
        };
        let Some(size_str) = parts.next() else {
            continue;
        };
        if kind == "blob" {
            if entries.len() >= MAX_GIT_TREE_ENTRIES {
                return Err(KelsonError::InvalidArgument(format!(
                    "pushed git tree exceeds maximum entry limit ({MAX_GIT_TREE_ENTRIES})"
                )));
            }
            let size = size_str.parse::<u64>().map_err(|_| {
                KelsonError::InvalidArgument(format!(
                    "invalid blob size '{size_str}' in git ls-tree for '{raw_path}'"
                ))
            })?;
            entries.push(GitTreeEntry {
                mode: mode.to_string(),
                sha: sha.to_string(),
                size,
                path: raw_path.to_string(),
            });
        }
    }
    Ok(entries)
}

/// Reads all unique pushed blob objects through a single `git cat-file --batch` subprocess
/// with concurrent stdin/stderr piping, per-file `MAX_FILE_BYTES`, cumulative byte cap, and
/// a hard wall-clock deadline (avoiding O(N) `git cat-file` process forks).
fn read_git_blobs_batch(
    bare_dir: &Path,
    shas: &[String],
    max_file_bytes: usize,
    max_total_bytes: u64,
) -> Result<HashMap<String, Vec<u8>>> {
    let mut unique_shas = Vec::new();
    let mut seen = BTreeSet::new();
    for sha in shas {
        if seen.insert(sha.as_str()) {
            unique_shas.push(sha.clone());
        }
    }
    if unique_shas.is_empty() {
        return Ok(HashMap::new());
    }

    let mut child = git_cmd(bare_dir)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| KelsonError::Storage(format!("git cat-file --batch spawn failed: {e}")))?;

    let mut stdin_pipe = child
        .stdin
        .take()
        .ok_or_else(|| KelsonError::Internal("cat-file --batch stdin missing".to_string()))?;
    let shas_for_writer = unique_shas.clone();
    let writer_thread = std::thread::spawn(move || {
        for sha in &shas_for_writer {
            if writeln!(stdin_pipe, "{sha}").is_err() {
                break;
            }
        }
        let _ = stdin_pipe.flush();
    });

    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| KelsonError::Internal("cat-file --batch stderr missing".to_string()))?;
    let stderr_thread = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        let _ = stderr_pipe
            .by_ref()
            .take(MAX_GIT_STDERR_BYTES as u64)
            .read_to_end(&mut buf);
        let mut sink = [0u8; 4096];
        while let Ok(n) = stderr_pipe.read(&mut sink) {
            if n == 0 {
                break;
            }
        }
        buf
    });

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| KelsonError::Internal("cat-file --batch stdout missing".to_string()))?;
    let mut reader = BufReader::new(stdout_pipe);

    let deadline = Instant::now() + GIT_SUBPROCESS_TIMEOUT;
    let watchdog = ProcessGroupWatchdog::start(child.id(), deadline);
    let mut blobs = HashMap::with_capacity(unique_shas.len());
    let mut total_read: u64 = 0;

    let read_res: Result<()> = (|| {
        let mut header_line = String::new();
        for expected_sha in &unique_shas {
            if Instant::now() >= deadline {
                return Err(KelsonError::Storage(format!(
                    "git cat-file --batch timed out after {}s",
                    GIT_SUBPROCESS_TIMEOUT.as_secs()
                )));
            }
            header_line.clear();
            let n = reader.read_line(&mut header_line).map_err(|e| {
                KelsonError::Storage(format!("git cat-file --batch header read failed: {e}"))
            })?;
            if n == 0 {
                return Err(KelsonError::Storage(format!(
                    "unexpected EOF from git cat-file --batch for blob {expected_sha}"
                )));
            }
            let trimmed = header_line.trim_end_matches(&['\r', '\n'][..]);
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() != 3 || parts[1] != "blob" {
                return Err(KelsonError::InvalidArgument(format!(
                    "invalid git object header for {expected_sha}: {trimmed}"
                )));
            }
            let size = parts[2].parse::<usize>().map_err(|_| {
                KelsonError::InvalidArgument(format!(
                    "invalid blob size '{}' from git cat-file --batch",
                    parts[2]
                ))
            })?;
            if size > max_file_bytes {
                return Err(KelsonError::InvalidArgument(format!(
                    "pushed blob {expected_sha} exceeds MAX_FILE_BYTES ({max_file_bytes})"
                )));
            }
            total_read = total_read.saturating_add(size as u64);
            if total_read > max_total_bytes {
                return Err(KelsonError::InvalidArgument(format!(
                    "pushed git blobs exceed maximum cumulative size ({total_read} > {max_total_bytes})"
                )));
            }
            let mut data = vec![0u8; size];
            reader.read_exact(&mut data).map_err(|e| {
                KelsonError::Storage(format!("git cat-file --batch blob read failed: {e}"))
            })?;
            let mut lf = [0u8; 1];
            reader.read_exact(&mut lf).map_err(|e| {
                KelsonError::Storage(format!("git cat-file --batch trailing LF read failed: {e}"))
            })?;
            blobs.insert(expected_sha.clone(), data);
        }
        Ok(())
    })();

    if let Err(e) = read_res {
        let timed_out = watchdog.timed_out();
        kill_child_process_group(&mut child);
        let _ = child.wait();
        drop(watchdog);
        let _ = writer_thread.join();
        let _ = stderr_thread.join();
        if timed_out {
            return Err(KelsonError::Storage(format!(
                "git cat-file --batch timed out after {}s",
                GIT_SUBPROCESS_TIMEOUT.as_secs()
            )));
        }
        return Err(e);
    }

    let status_res = wait_child_with_deadline(&mut child, deadline, None, "git cat-file --batch");
    drop(watchdog);
    let status = status_res?;
    let _ = writer_thread.join();
    let stderr_bytes = stderr_thread.join().unwrap_or_default();
    if !status.success() {
        return Err(KelsonError::Storage(format!(
            "git cat-file --batch failed: {}",
            String::from_utf8_lossy(&stderr_bytes).trim()
        )));
    }
    Ok(blobs)
}

fn read_git_commit_message(bare_dir: &Path, sha: &str) -> String {
    let mut cmd = git_cmd(bare_dir);
    cmd.args(["log", "-1", "--format=%B", sha]);
    run_git_bounded(
        &mut cmd,
        None,
        64 * 1024,
        GIT_SUBPROCESS_TIMEOUT,
        "git log commit message",
    )
    .ok()
    .map(|o| String::from_utf8_lossy(&o).trim().to_string())
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| format!("git push {sha}"))
}

enum StagedGitEntry {
    File {
        path: String,
        mode: u32,
        data: Vec<u8>,
    },
    Symlink {
        path: String,
        target: String,
    },
}

fn validate_tree_symlinks(tree: &kelson_fs::FileTree) -> Result<()> {
    let symlink_map: BTreeMap<String, String> = tree
        .files
        .iter()
        .filter_map(|(path, entry)| {
            entry
                .symlink_target
                .as_ref()
                .map(|target| (path.clone(), target.clone()))
        })
        .collect();
    if symlink_map.is_empty() {
        return Ok(());
    }
    kelson_fs::validate_all_symlink_chains(&symlink_map)
}

struct PreparedBranchPush {
    branch: BranchName,
    new_sha: String,
    expected_before_head: Option<VersionId>,
    commit_msg: String,
    entries: Vec<StagedGitEntry>,
    new_paths: BTreeSet<String>,
}

enum PushChange {
    Updated {
        branch: BranchName,
        commit_id: VersionId,
        generation: u64,
        git_sha: String,
    },
    Deleted {
        branch: BranchName,
        generation: u64,
    },
}

pub async fn handle_receive_pack(
    state: AppState,
    ws: WorkspaceId,
    raw_body: Vec<u8>,
    is_gzip: bool,
    subject: String,
) -> Result<Vec<u8>> {
    let state_bg = state.clone();
    let ws_bg = ws.clone();
    let subject_bg = subject.clone();
    let (stdout, mut changes, branches_to_delete) = tokio::task::spawn_blocking(
        move || -> Result<(Vec<u8>, Vec<PushChange>, Vec<BranchName>)> {
            let req_bytes = decode_maybe_gzip(&raw_body, is_gzip)?;
            let tmp = tempfile::tempdir()?;
            let bare = tmp.path().join("repo.git");
            let (before_refs, before_heads) =
                materialize_bare_repo(&state_bg.ws_store, &ws_bg, &bare)?;

            // Enforce protected `main` (HEAD) ref deletion rejection inside `git receive-pack`
            // itself so git clients receive a real `ng refs/heads/main ...` rejection status.
            let mut receive_cmd = clean_git_cmd();
            receive_cmd
                .args([
                    "-c",
                    &format!("receive.maxInputSize={MAX_GIT_RPC_BYTES}"),
                    "-c",
                    "receive.denyDeleteCurrent=refuse",
                    "receive-pack",
                    "--stateless-rpc",
                ])
                .arg(&bare);
            let receive_stdout = run_git_bounded(
                &mut receive_cmd,
                Some(req_bytes),
                MAX_GIT_RPC_BYTES,
                GIT_SUBPROCESS_TIMEOUT,
                "git receive-pack",
            )?;

            let after_refs = list_bare_heads(&bare)?;
            if before_refs.contains_key("main") && !after_refs.contains_key("main") {
                return Err(KelsonError::InvalidArgument(
                    "cannot delete protected branch 'main'".to_string(),
                ));
            }

            // Phase 1: Validate ALL pushed branches, entry counts, cumulative blob sizes, quotas,
            // and chained symlinks BEFORE forking any branch or mutating WorkspaceStore.
            let mut prepared: Vec<PreparedBranchPush> = Vec::new();
            let mut cumulative_push_bytes: u64 = 0;
            let mut cumulative_entries: usize = 0;
            for (branch_name, new_sha) in &after_refs {
                if before_refs.get(branch_name) == Some(new_sha) {
                    continue;
                }
                validate_identifier("branch", branch_name, true)?;
                let br = BranchName::new(branch_name);
                let expected_before_head = before_heads.get(branch_name).cloned();

                // CAS check against materialized head before doing any work.
                if let Some(ref before_ver) = expected_before_head {
                    let (cur, _) = state_bg.ws_store.get_branch(&ws_bg, &br)?;
                    if cur.head != *before_ver {
                        return Err(KelsonError::Conflict(format!(
                            "concurrent modification on branch '{br}' during git push"
                        )));
                    }
                }

                let raw_entries = read_git_tree_entries(&bare, new_sha)?;
                cumulative_entries = cumulative_entries.saturating_add(raw_entries.len());
                if cumulative_entries > MAX_GIT_TREE_ENTRIES {
                    return Err(KelsonError::InvalidArgument(format!(
                        "pushed git trees exceed maximum entry limit ({MAX_GIT_TREE_ENTRIES})"
                    )));
                }
                let mut branch_bytes: u64 = 0;
                let mut blob_shas: Vec<String> = Vec::with_capacity(raw_entries.len());
                for entry in &raw_entries {
                    let norm = normalize_rel_path(&entry.path)?;
                    if entry.size > MAX_FILE_BYTES as u64 {
                        return Err(KelsonError::InvalidArgument(format!(
                            "pushed file '{norm}' exceeds MAX_FILE_BYTES ({} > {MAX_FILE_BYTES})",
                            entry.size
                        )));
                    }
                    branch_bytes = branch_bytes.saturating_add(entry.size);
                    cumulative_push_bytes = cumulative_push_bytes.saturating_add(entry.size);
                    if cumulative_push_bytes > MAX_GIT_TREE_TOTAL_BYTES {
                        return Err(KelsonError::InvalidArgument(format!(
                            "pushed git trees exceed maximum cumulative size ({cumulative_push_bytes} > {MAX_GIT_TREE_TOTAL_BYTES})"
                        )));
                    }
                    state_bg.check_workspace_bytes_projected_for(
                        &subject_bg,
                        ws_bg.as_str(),
                        branch_bytes,
                    )?;
                    blob_shas.push(entry.sha.clone());
                }

                // Read all unique blobs for this branch in a single `git cat-file --batch` pass.
                let blobs =
                    read_git_blobs_batch(&bare, &blob_shas, MAX_FILE_BYTES, MAX_GIT_TREE_TOTAL_BYTES)?;

                let commit_msg = read_git_commit_message(&bare, new_sha);
                let mut staged = Vec::with_capacity(raw_entries.len());
                let mut new_paths = BTreeSet::new();
                let mut symlink_map: BTreeMap<String, String> = BTreeMap::new();
                for entry in &raw_entries {
                    let norm = normalize_rel_path(&entry.path)?;
                    let data = blobs.get(&entry.sha).cloned().ok_or_else(|| {
                        KelsonError::Storage(format!("missing batched blob {}", entry.sha))
                    })?;
                    if entry.mode == "120000" {
                        let target = String::from_utf8(data).map_err(|_| {
                            KelsonError::InvalidArgument(format!(
                                "non-UTF-8 symlink target at {norm}"
                            ))
                        })?;
                        validate_symlink_target(&norm, &target)?;
                        symlink_map.insert(norm.clone(), target.clone());
                        staged.push(StagedGitEntry::Symlink {
                            path: norm.clone(),
                            target,
                        });
                    } else {
                        let mode = if entry.mode == "100755" { 0o755 } else { 0o644 };
                        symlink_map.remove(&norm);
                        staged.push(StagedGitEntry::File {
                            path: norm.clone(),
                            mode,
                            data,
                        });
                    }
                    new_paths.insert(norm);
                }

                // Verify no chained symlink resolves outside the workspace root (or loops),
                // including chains traversing missing or non-directory intermediate segments.
                if !symlink_map.is_empty() {
                    kelson_fs::validate_all_symlink_chains(&symlink_map)?;
                }

                prepared.push(PreparedBranchPush {
                    branch: br,
                    new_sha: new_sha.clone(),
                    expected_before_head,
                    commit_msg,
                    entries: staged,
                    new_paths,
                });
            }

            // Phase 2: Commit validated branch pushes atomically into WorkspaceStore.
            let mut applied = Vec::new();
            for item in prepared {
                let mut created_branch = false;
                if state_bg.ws_store.get_branch(&ws_bg, &item.branch).is_err() {
                    let main_head = state_bg
                        .ws_store
                        .head(&ws_bg, &BranchName::main_branch())
                        .or_else(|_| {
                            let branches = state_bg.ws_store.list_branches(&ws_bg)?;
                            branches
                                .first()
                                .map(|b| b.head.clone())
                                .ok_or_else(|| KelsonError::NotFound(format!("workspace {ws_bg}")))
                        })?;
                    state_bg
                        .ws_store
                        .fork_branch(&ws_bg, &main_head, &item.branch)?;
                    created_branch = true;
                } else if let Some(ref before_ver) = item.expected_before_head {
                    let (cur, _) = state_bg.ws_store.get_branch(&ws_bg, &item.branch)?;
                    if cur.head != *before_ver {
                        return Err(KelsonError::Conflict(format!(
                            "concurrent modification on branch '{}' during git push",
                            item.branch
                        )));
                    }
                }

                let apply_res = (|| -> Result<(VersionId, u64)> {
                    let mut tx = state_bg.ws_store.begin(
                        &ws_bg,
                        &item.branch,
                        Provenance::harness(None, None),
                    )?;
                    // Step 1: Delete stale/removed files FIRST so replacing a file `foo` with
                    // a directory `foo/bar.txt` does not hit `not_directory`.
                    let stale_paths: Vec<String> = tx
                        .working_tree()
                        .files
                        .keys()
                        .filter(|p| !item.new_paths.contains(*p))
                        .cloned()
                        .collect();
                    for stale in stale_paths {
                        let _ = tx.rm_opts(&stale, false, true);
                    }
                    // Step 2: Clean up empty/colliding directories deepest-first so replacing a
                    // directory `foo/bar.txt` with a file `foo` does not hit `is_directory`.
                    let mut required_dirs = BTreeSet::new();
                    for p in &item.new_paths {
                        let mut cur = p.as_str();
                        while let Some((parent, _)) = cur.rsplit_once('/') {
                            required_dirs.insert(parent.to_string());
                            cur = parent;
                        }
                    }
                    let mut existing_dirs: Vec<String> =
                        tx.working_tree().dirs.iter().cloned().collect();
                    existing_dirs.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));
                    for dir in existing_dirs {
                        if item.new_paths.contains(&dir) || !required_dirs.contains(&dir) {
                            let _ = tx.rmdir_if_empty(&dir);
                        }
                    }
                    // Step 3: Write all pushed files and symlinks.
                    for entry in &item.entries {
                        match entry {
                            StagedGitEntry::File { path, mode, data } => {
                                tx.write_with_mode(path, data, *mode)?;
                            }
                            StagedGitEntry::Symlink { path, target } => {
                                tx.write_symlink(path, target)?;
                            }
                        }
                    }
                    validate_tree_symlinks(tx.working_tree())?;
                    let (commit, generation) = tx.commit_with_generation(&item.commit_msg)?;
                    Ok((commit.id, generation))
                })();

                match apply_res {
                    Ok((commit_id, generation)) => {
                        applied.push(PushChange::Updated {
                            branch: item.branch,
                            commit_id,
                            generation,
                            git_sha: item.new_sha,
                        });
                    }
                    Err(e) => {
                        if created_branch {
                            let _ = state_bg.ws_store.delete_branch(&ws_bg, &item.branch);
                        }
                        return Err(e);
                    }
                }
            }

            // Collect deleted branches to tear down asynchronously (never allow deleting 'main').
            let mut branches_to_delete: Vec<BranchName> = Vec::new();
            for branch_name in before_refs.keys() {
                if !after_refs.contains_key(branch_name) && branch_name != "main" {
                    branches_to_delete.push(BranchName::new(branch_name));
                }
            }

            Ok((receive_stdout, applied, branches_to_delete))
        },
    )
    .await
    .map_err(|e| KelsonError::Internal(format!("git receive-pack join error: {e}")))??;

    // Tear down deleted branches with the same full cleanup sequence as HTTP `delete_branch`
    // (PTYs, background processes, manual attachment guards, warm leases, and host scratch).
    for br in branches_to_delete {
        let ws_get = ws.clone();
        let br_get = br.clone();
        let ws_store_get = state.ws_store.clone();
        let maybe_bref =
            tokio::task::spawn_blocking(move || ws_store_get.get_branch(&ws_get, &br_get).ok())
                .await
                .map_err(|e| {
                    KelsonError::Internal(format!("git branch delete lookup join error: {e}"))
                })?;
        let Some((bref, _)) = maybe_bref else {
            continue;
        };
        state.cancel_ptys_for_target(&ws, Some(&br));
        state
            .processes
            .stop_for_target(&ws, Some(&br), &state.compute)
            .await;
        state.release_manual_guards_for_target(&ws, Some(&br)).await;
        let _ = state.leases.evict(&ws, Some(&br)).await;

        let state_del = state.clone();
        let ws_del = ws.clone();
        let br_del = br.clone();
        let bref_del = bref.clone();
        let deleted = tokio::task::spawn_blocking(move || -> Result<bool> {
            let ok = state_del.ws_store.delete_branch(&ws_del, &br_del)?;
            if ok {
                state_del.delete_workspace_scratch(&ws_del, std::slice::from_ref(&bref_del));
            }
            Ok(ok)
        })
        .await
        .map_err(|e| KelsonError::Internal(format!("git branch delete join error: {e}")))??;
        if deleted {
            changes.push(PushChange::Deleted {
                branch: br,
                generation: bref.generation,
            });
        }
    }

    // Compute accurate max workspace bytes across all remaining branches so
    // `QuotaEnforcer::on_workspace_mutated` reflects the post-push state.
    if !changes.is_empty() && state.has_quota_enforcer() {
        let ws_store_q = state.ws_store.clone();
        let ws_q = ws.clone();
        let peak_bytes = tokio::task::spawn_blocking(move || {
            let mut peak = 0u64;
            if let Ok(all_branches) = ws_store_q.list_branches(&ws_q) {
                for bref in all_branches {
                    if let Ok(tree) = ws_store_q.load_tree_at(&ws_q, &bref.head) {
                        let sz: u64 = tree.files.values().map(|e| e.size).sum();
                        peak = peak.max(sz);
                    }
                }
            }
            peak
        })
        .await
        .map_err(|e| KelsonError::Internal(format!("git quota scan join error: {e}")))?;
        state.notify_workspace_mutated_bytes(&subject, &ws, peak_bytes);
    }

    for change in changes {
        match change {
            PushChange::Updated {
                branch,
                commit_id,
                generation,
                git_sha,
            } => {
                state.notify_branch_changed(&ws, &branch, &commit_id, generation, true);
                state.metrics.record_workspace_write();
                state.record_audit_best_effort(
                    "git.push",
                    Actor::Human,
                    None,
                    Some(&ws),
                    serde_json::json!({
                        "subject": subject,
                        "branch": branch.0,
                        "commit": commit_id.0,
                        "git_sha": git_sha,
                        "generation": generation,
                    }),
                );
            }
            PushChange::Deleted { branch, generation } => {
                state.notify_branch_deleted(&ws, &branch, generation);
                state.record_audit_best_effort(
                    "git.branch_delete",
                    Actor::Human,
                    None,
                    Some(&ws),
                    serde_json::json!({
                        "subject": subject,
                        "branch": branch.0,
                    }),
                );
            }
        }
    }

    Ok(stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_ws_id_validation_rejects_traversal() {
        assert_eq!(parse_git_repo_ws_id("ws-123.git").unwrap().0, "ws-123");
        assert!(parse_git_repo_ws_id("ws-123").is_err());
        assert!(parse_git_repo_ws_id("../evil.git").is_err());
        assert!(parse_git_repo_ws_id("a/b.git").is_err());
        assert!(parse_git_repo_ws_id(".git").is_err());
    }

    #[test]
    fn materialize_bare_repo_produces_deterministic_shas_and_preserves_utf8_quoted_paths() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path()).unwrap();
        let created = state
            .ws_store
            .create_workspace(Some(WorkspaceId::new("ws-git-det")))
            .unwrap();
        let utf8_path = "café \"1\".txt";
        let mut tx = state
            .ws_store
            .begin(
                &created.workspace_id,
                &BranchName::main_branch(),
                Provenance::system(),
            )
            .unwrap();
        tx.write("hello.txt", b"hello git\n", false).unwrap();
        tx.write("run.sh", b"#!/bin/sh\necho hi\n", true).unwrap();
        tx.write(utf8_path, "bonjour café\n".as_bytes(), false)
            .unwrap();
        tx.commit("initial files").unwrap();

        let bare1 = tempfile::tempdir().unwrap();
        let bare2 = tempfile::tempdir().unwrap();
        let r1_dir = bare1.path().join("r.git");
        let r2_dir = bare2.path().join("r.git");
        let (refs1, _) =
            materialize_bare_repo(&state.ws_store, &created.workspace_id, &r1_dir).unwrap();
        let (refs2, _) =
            materialize_bare_repo(&state.ws_store, &created.workspace_id, &r2_dir).unwrap();
        assert_eq!(refs1.get("main"), refs2.get("main"));
        let main_sha = refs1.get("main").unwrap();
        assert_eq!(main_sha.len(), 40);

        let entries = read_git_tree_entries(&r1_dir, main_sha).unwrap();
        let utf8_entry = entries
            .iter()
            .find(|e| e.path == utf8_path)
            .expect("UTF-8 quoted path must round-trip intact without Latin-1 corruption");
        assert_eq!(utf8_entry.size, "bonjour café\n".len() as u64);
    }

    #[tokio::test]
    async fn git_push_file_dir_replacements_and_protected_main_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path()).unwrap();
        let ws = WorkspaceId::new("ws-git-bugs");
        let main = BranchName::main_branch();
        state.ws_store.create_workspace(Some(ws.clone())).unwrap();
        {
            let mut tx = state
                .ws_store
                .begin(&ws, &main, Provenance::system())
                .unwrap();
            tx.write("foo", b"i am a file\n", false).unwrap();
            tx.write("a/b/c.txt", b"deep\n", false).unwrap();
            tx.commit("seed").unwrap();
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = crate::http::router(state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let work_tmp = tempfile::tempdir().unwrap();
        let clone_dir = work_tmp.path().join("repo");
        let remote_url = format!("http://{addr}/git/{}.git", ws.0);

        let clone_dir_bg = clone_dir.clone();
        let remote_url_bg = remote_url.clone();
        let git_out = tokio::task::spawn_blocking(move || {
            let run_git = |cwd: &Path, args: &[&str]| {
                clean_git_cmd()
                    .current_dir(cwd)
                    .args(args)
                    .output()
                    .expect("spawn git")
            };

            let r = clean_git_cmd()
                .args(["clone", "--quiet", &remote_url_bg])
                .arg(&clone_dir_bg)
                .output()
                .expect("git clone");
            assert!(
                r.status.success(),
                "git clone failed: {}",
                String::from_utf8_lossy(&r.stderr)
            );
            assert!(
                run_git(&clone_dir_bg, &["config", "user.name", "Test"])
                    .status
                    .success()
            );
            assert!(
                run_git(&clone_dir_bg, &["config", "user.email", "t@local"])
                    .status
                    .success()
            );

            // 1. Replace file `foo` with directory `foo/bar.txt` AND replace nested dir `a/b/c.txt` with file `a`.
            std::fs::remove_file(clone_dir_bg.join("foo")).unwrap();
            std::fs::create_dir_all(clone_dir_bg.join("foo")).unwrap();
            std::fs::write(clone_dir_bg.join("foo/bar.txt"), "nested\n").unwrap();
            std::fs::remove_dir_all(clone_dir_bg.join("a")).unwrap();
            std::fs::write(clone_dir_bg.join("a"), "flat\n").unwrap();
            assert!(run_git(&clone_dir_bg, &["add", "-A"]).status.success());
            assert!(
                run_git(
                    &clone_dir_bg,
                    &["commit", "-m", "file->dir and dir->file", "--quiet"]
                )
                .status
                .success()
            );
            let push1 = run_git(&clone_dir_bg, &["push", "origin", "main"]);
            assert!(
                push1.status.success(),
                "push1 (file->dir & dir->file) failed: {}",
                String::from_utf8_lossy(&push1.stderr)
            );

            // Sync with Kelson's synthetic commit SHA and verify file->dir round-tripped.
            assert!(
                run_git(&clone_dir_bg, &["fetch", "origin", "--quiet"])
                    .status
                    .success()
            );
            assert!(
                run_git(
                    &clone_dir_bg,
                    &["reset", "--hard", "origin/main", "--quiet"]
                )
                .status
                .success()
            );
            assert_eq!(
                std::fs::read_to_string(clone_dir_bg.join("foo/bar.txt")).unwrap(),
                "nested\n"
            );
            assert_eq!(
                std::fs::read_to_string(clone_dir_bg.join("a")).unwrap(),
                "flat\n"
            );

            // 2. Replace directory `foo/bar.txt` back with file `foo`.
            std::fs::remove_dir_all(clone_dir_bg.join("foo")).unwrap();
            std::fs::write(clone_dir_bg.join("foo"), "file-again\n").unwrap();
            assert!(run_git(&clone_dir_bg, &["add", "-A"]).status.success());
            assert!(
                run_git(
                    &clone_dir_bg,
                    &["commit", "-m", "dir->file again", "--quiet"]
                )
                .status
                .success()
            );
            let push2 = run_git(&clone_dir_bg, &["push", "origin", "main"]);
            assert!(
                push2.status.success(),
                "push2 (dir->file) failed: {}",
                String::from_utf8_lossy(&push2.stderr)
            );

            // Sync again before testing protected :main delete & non-main branch push/delete.
            assert!(
                run_git(&clone_dir_bg, &["fetch", "origin", "--quiet"])
                    .status
                    .success()
            );
            assert!(
                run_git(
                    &clone_dir_bg,
                    &["reset", "--hard", "origin/main", "--quiet"]
                )
                .status
                .success()
            );

            // 3. Attempting to delete protected `main` MUST fail (never return false ok).
            let del_main = run_git(&clone_dir_bg, &["push", "origin", ":main"]);
            assert!(
                !del_main.status.success(),
                "deleting protected main must fail; stdout={} stderr={}",
                String::from_utf8_lossy(&del_main.stdout),
                String::from_utf8_lossy(&del_main.stderr)
            );
            let del_main_stderr = String::from_utf8_lossy(&del_main.stderr).to_string();
            assert!(
                del_main_stderr.contains("remote rejected")
                    || del_main_stderr.contains("prohibited"),
                "expected remote rejection for :main, got: {del_main_stderr}"
            );

            // 4. Pushing and deleting a non-main branch still succeeds.
            assert!(
                run_git(&clone_dir_bg, &["checkout", "-b", "feat", "--quiet"])
                    .status
                    .success()
            );
            std::fs::write(clone_dir_bg.join("feat.txt"), "branch\n").unwrap();
            assert!(run_git(&clone_dir_bg, &["add", "-A"]).status.success());
            assert!(
                run_git(&clone_dir_bg, &["commit", "-m", "feat", "--quiet"])
                    .status
                    .success()
            );
            let push_feat = run_git(&clone_dir_bg, &["push", "origin", "feat"]);
            assert!(
                push_feat.status.success(),
                "push feat failed: {}",
                String::from_utf8_lossy(&push_feat.stderr)
            );
            let del_feat = run_git(&clone_dir_bg, &["push", "origin", ":feat"]);
            assert!(
                del_feat.status.success(),
                "delete feat failed: {}",
                String::from_utf8_lossy(&del_feat.stderr)
            );
            del_main_stderr
        })
        .await
        .unwrap();
        assert!(!git_out.is_empty());

        let head = state.ws_store.head(&ws, &main).unwrap();
        assert_eq!(
            state.ws_store.read_text(&ws, &head, "foo").unwrap(),
            "file-again\n"
        );
        assert_eq!(state.ws_store.read_text(&ws, &head, "a").unwrap(), "flat\n");
        assert!(
            state
                .ws_store
                .get_branch(&ws, &BranchName::new("feat"))
                .is_err()
        );

        srv.abort();
    }

    #[test]
    fn chained_symlink_escape_is_rejected_by_validate_tree_symlinks() {
        let mut tree = kelson_fs::FileTree::default();
        for dir in ["a", "a/b", "a/b/c", "a/b/c/d", "a/b/c/d/e"] {
            tree.dirs.insert(dir.to_string());
        }
        // Single-link lexical validation allows `a/b/c/d/e/up -> ../../../../..` (depth 5 -> root)
        // and `escape -> a/b/c/d/e/up/../../../../../../etc/passwd` (depth 6 - 6 = 0),
        // but resolving the chain escapes the workspace root.
        assert!(validate_symlink_target("a/b/c/d/e/up", "../../../../..").is_ok());
        assert!(
            validate_symlink_target("escape", "a/b/c/d/e/up/../../../../../../etc/passwd").is_ok()
        );
        tree.files.insert(
            "a/b/c/d/e/up".to_string(),
            kelson_fs::FileEntry {
                path: "a/b/c/d/e/up".to_string(),
                blob_hash: VersionId::new("symlink"),
                size: 14,
                mode: 0o120777,
                executable: false,
                symlink_target: Some("../../../../..".to_string()),
                mtime_ms: 0,
            },
        );
        tree.files.insert(
            "escape".to_string(),
            kelson_fs::FileEntry {
                path: "escape".to_string(),
                blob_hash: VersionId::new("symlink"),
                size: 42,
                mode: 0o120777,
                executable: false,
                symlink_target: Some("a/b/c/d/e/up/../../../../../../etc/passwd".to_string()),
                mtime_ms: 0,
            },
        );

        let err =
            validate_tree_symlinks(&tree).expect_err("chained symlink escape must be rejected");
        assert!(
            err.to_string().contains("unsafe symlink chain"),
            "unexpected error: {err}"
        );

        // Escaping chain traversing a missing segment (`a/b/up -> ../..`,
        // `a/b/escape -> up/missing/../../etc/passwd`) and a non-directory regular file segment
        // must also be rejected by `validate_tree_symlinks`.
        let mut missing_seg_tree = kelson_fs::FileTree::default();
        missing_seg_tree.dirs.insert("a".to_string());
        missing_seg_tree.dirs.insert("a/b".to_string());
        missing_seg_tree.files.insert(
            "a/b/up".to_string(),
            kelson_fs::FileEntry {
                path: "a/b/up".to_string(),
                blob_hash: VersionId::new("symlink"),
                size: 5,
                mode: 0o120777,
                executable: false,
                symlink_target: Some("../..".to_string()),
                mtime_ms: 0,
            },
        );
        missing_seg_tree.files.insert(
            "a/b/escape".to_string(),
            kelson_fs::FileEntry {
                path: "a/b/escape".to_string(),
                blob_hash: VersionId::new("symlink"),
                size: 27,
                mode: 0o120777,
                executable: false,
                symlink_target: Some("up/missing/../../etc/passwd".to_string()),
                mtime_ms: 0,
            },
        );
        let err_missing = validate_tree_symlinks(&missing_seg_tree)
            .expect_err("chained symlink escape through missing segment must be rejected");
        assert!(
            err_missing.to_string().contains("unsafe symlink chain"),
            "unexpected error: {err_missing}"
        );

        // Non-directory regular file segment at workspace root (`regfile`).
        missing_seg_tree.files.insert(
            "regfile".to_string(),
            kelson_fs::FileEntry {
                path: "regfile".to_string(),
                blob_hash: VersionId::new("file"),
                size: 2,
                mode: 0o644,
                executable: false,
                symlink_target: None,
                mtime_ms: 0,
            },
        );
        missing_seg_tree
            .files
            .get_mut("a/b/escape")
            .unwrap()
            .symlink_target = Some("up/regfile/../../etc/passwd".to_string());
        let err_nondir = validate_tree_symlinks(&missing_seg_tree)
            .expect_err("chained symlink escape through non-directory segment must be rejected");
        assert!(
            err_nondir.to_string().contains("unsafe symlink chain"),
            "unexpected error: {err_nondir}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn git_push_multi_branch_atomic_rejects_escaping_symlink_through_missing_segment() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path()).unwrap();
        let ws = WorkspaceId::new("ws-git-symlink-atomic");
        let main = BranchName::main_branch();
        state.ws_store.create_workspace(Some(ws.clone())).unwrap();
        let initial_head = {
            let mut tx = state
                .ws_store
                .begin(&ws, &main, Provenance::system())
                .unwrap();
            tx.write("good.txt", b"v1", false).unwrap();
            tx.commit("initial").unwrap().id
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = crate::http::router(state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let work_tmp = tempfile::tempdir().unwrap();
        let clone_dir = work_tmp.path().join("repo");
        let remote_url = format!("http://{addr}/git/{}.git", ws.0);

        let push_ok = tokio::task::spawn_blocking(move || {
            let run_git = |cwd: &Path, args: &[&str]| {
                clean_git_cmd()
                    .current_dir(cwd)
                    .args(args)
                    .output()
                    .expect("spawn git")
            };
            assert!(
                clean_git_cmd()
                    .args(["clone", "--quiet", &remote_url])
                    .arg(&clone_dir)
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
            assert!(
                run_git(&clone_dir, &["config", "user.name", "Test"])
                    .status
                    .success()
            );
            assert!(
                run_git(&clone_dir, &["config", "user.email", "t@local"])
                    .status
                    .success()
            );
            // Branch 1 (`main`): valid update.
            std::fs::write(clone_dir.join("good.txt"), b"v2").unwrap();
            assert!(run_git(&clone_dir, &["add", "-A"]).status.success());
            assert!(
                run_git(&clone_dir, &["commit", "-m", "valid branch 1", "--quiet"])
                    .status
                    .success()
            );
            // Branch 2 (`evil-branch`): escaping symlink chain through missing segment.
            assert!(
                run_git(&clone_dir, &["checkout", "-b", "evil-branch", "--quiet"])
                    .status
                    .success()
            );
            std::fs::create_dir_all(clone_dir.join("a/b")).unwrap();
            std::os::unix::fs::symlink("../..", clone_dir.join("a/b/up")).unwrap();
            std::os::unix::fs::symlink("up/missing/../../etc/passwd", clone_dir.join("a/b/escape"))
                .unwrap();
            assert!(run_git(&clone_dir, &["add", "-A"]).status.success());
            assert!(
                run_git(
                    &clone_dir,
                    &["commit", "-m", "chained escape via missing seg", "--quiet"]
                )
                .status
                .success()
            );
            // Push BOTH branches in a single git push request.
            run_git(&clone_dir, &["push", "origin", "main", "evil-branch"])
                .status
                .success()
        })
        .await
        .unwrap();

        assert!(
            !push_ok,
            "2-branch git push containing escaping symlink chain must fail in Phase 1"
        );
        // Branch 1 (`main`) MUST NOT have committed `good.txt = v2`!
        let head_after = state.ws_store.head(&ws, &main).unwrap();
        assert_eq!(
            head_after, initial_head,
            "branch 1 (`main`) must not commit when branch 2 fails Phase 1 symlink validation"
        );
        assert_eq!(
            state
                .ws_store
                .read_text(&ws, &head_after, "good.txt")
                .unwrap(),
            "v1"
        );
        assert!(
            state
                .ws_store
                .get_branch(&ws, &BranchName::new("evil-branch"))
                .is_err(),
            "branch 2 (`evil-branch`) must not be created"
        );
        srv.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn git_push_rejects_chained_symlink_escape() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path()).unwrap();
        let ws = WorkspaceId::new("ws-git-symlink-chain");
        state.ws_store.create_workspace(Some(ws.clone())).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = crate::http::router(state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let work_tmp = tempfile::tempdir().unwrap();
        let clone_dir = work_tmp.path().join("repo");
        let remote_url = format!("http://{addr}/git/{}.git", ws.0);

        let push_ok = tokio::task::spawn_blocking(move || {
            let run_git = |cwd: &Path, args: &[&str]| {
                clean_git_cmd()
                    .current_dir(cwd)
                    .args(args)
                    .output()
                    .expect("spawn git")
            };
            assert!(
                clean_git_cmd()
                    .args(["clone", "--quiet", &remote_url])
                    .arg(&clone_dir)
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
            assert!(
                run_git(&clone_dir, &["config", "user.name", "Test"])
                    .status
                    .success()
            );
            assert!(
                run_git(&clone_dir, &["config", "user.email", "t@local"])
                    .status
                    .success()
            );
            std::fs::create_dir_all(clone_dir.join("a/b/c/d/e")).unwrap();
            std::os::unix::fs::symlink("../../../../..", clone_dir.join("a/b/c/d/e/up")).unwrap();
            std::os::unix::fs::symlink(
                "a/b/c/d/e/up/../../../../../../etc/passwd",
                clone_dir.join("escape"),
            )
            .unwrap();
            assert!(run_git(&clone_dir, &["add", "-A"]).status.success());
            assert!(
                run_git(&clone_dir, &["commit", "-m", "chained escape", "--quiet"])
                    .status
                    .success()
            );
            run_git(&clone_dir, &["push", "origin", "main"])
                .status
                .success()
        })
        .await
        .unwrap();
        assert!(!push_ok, "git push with chained symlink escape must fail");
        srv.abort();
    }

    #[cfg(unix)]
    #[test]
    fn run_git_bounded_kills_process_group_grandchildren_on_timeout() {
        use std::os::unix::process::CommandExt;

        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "sleep 30 & sleep 30"]);
        cmd.process_group(0);

        let started = Instant::now();
        let err = run_git_bounded(
            &mut cmd,
            None,
            64 * 1024,
            Duration::from_millis(150),
            "grandchild-timeout-test",
        )
        .expect_err("command with background grandchild must time out");
        let elapsed = started.elapsed();
        assert!(
            err.to_string().contains("timed out"),
            "expected timeout error, got: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "grandchild holding pipe FDs hung run_git_bounded for {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn git_push_branch_delete_tears_down_leases_guards_and_scratch() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path()).unwrap();
        let ws = WorkspaceId::new("ws-git-del-teardown");
        let created = state.ws_store.create_workspace(Some(ws.clone())).unwrap();
        let feat = BranchName::new("feat");
        state.ws_store.fork_branch(&ws, &created.id, &feat).unwrap();

        // Populate a warm lease and a manual attachment guard on `feat` before deleting via git push.
        let lease_guard = state.leases.prepare_for_cold_attach_for(&ws, &feat).await;
        let lease_att = state
            .compute
            .attach(&ws, &feat, kelson_core::ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        state
            .leases
            .checkin(
                ws.clone(),
                feat.clone(),
                lease_att.attachment_id.clone(),
                created.id.clone(),
                1,
                Duration::from_secs(60),
                lease_guard,
            )
            .await;
        assert_eq!(state.leases.list().await.len(), 1);

        let manual_in_use = state.leases.prepare_for_cold_attach_for(&ws, &feat).await;
        let manual_att = state
            .compute
            .attach(&ws, &feat, kelson_core::ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        state.register_manual_guard(
            manual_att.attachment_id.clone(),
            ws.clone(),
            feat.clone(),
            Some("dev".to_string()),
            manual_in_use,
        );
        assert!(
            state
                .manual_guard_workspace(&manual_att.attachment_id)
                .is_some()
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = crate::http::router(state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let work_tmp = tempfile::tempdir().unwrap();
        let clone_dir = work_tmp.path().join("repo");
        let remote_url = format!("http://{addr}/git/{}.git", ws.0);
        let push_ok = tokio::task::spawn_blocking(move || {
            let run_git = |cwd: &Path, args: &[&str]| {
                clean_git_cmd()
                    .current_dir(cwd)
                    .args(args)
                    .output()
                    .expect("spawn git")
            };
            assert!(
                clean_git_cmd()
                    .args(["clone", "--quiet", &remote_url])
                    .arg(&clone_dir)
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
            run_git(&clone_dir, &["push", "origin", ":feat"])
                .status
                .success()
        })
        .await
        .unwrap();
        assert!(push_ok, "git push origin :feat must succeed");

        assert!(
            state.ws_store.get_branch(&ws, &feat).is_err(),
            "feat branch must be deleted"
        );
        assert!(
            state.leases.list().await.is_empty(),
            "warm lease for deleted branch must be evicted"
        );
        assert!(
            state
                .manual_guard_workspace(&manual_att.attachment_id)
                .is_none(),
            "manual attachment guard for deleted branch must be released"
        );
        srv.abort();
    }
}
