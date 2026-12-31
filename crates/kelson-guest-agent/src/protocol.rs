use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

fn default_true() -> bool {
    true
}

fn default_scratch_mount_point() -> String {
    "/run/kelson-scratch".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestExecChunk {
    pub stream: String,
    pub data_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GuestOverlayUpsertKind {
    File {
        data_b64: String,
        #[serde(default)]
        mode: Option<u32>,
        #[serde(default)]
        mtime_ns: Option<i64>,
    },
    Dir {
        #[serde(default)]
        mode: Option<u32>,
    },
    Symlink {
        target: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestOverlayUpsert {
    pub path: String,
    #[serde(flatten)]
    pub kind: GuestOverlayUpsertKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum GuestRequest {
    Health,
    PrepareWorkspace {
        device: String,
        mount_point: String,
        /// Optional host UTC wallclock time in nanoseconds since UNIX_EPOCH; stepped via
        /// `clock_settime(CLOCK_REALTIME)` on snapshot restore so incremental build tools
        /// and TLS cert checks never observe backwards snapshot clocks.
        #[serde(default)]
        host_unix_time_ns: Option<i64>,
    },
    SyncClock {
        /// Host UTC wallclock time in nanoseconds since UNIX_EPOCH for `CLOCK_REALTIME` sync.
        host_unix_time_ns: i64,
    },
    PrepareDualWorkspace {
        source_device: String,
        #[serde(default)]
        scratch_device: Option<String>,
        mount_point: String,
        #[serde(default = "default_scratch_mount_point")]
        scratch_mount_point: String,
        #[serde(default)]
        bind_dirs: Vec<String>,
        #[serde(default = "default_true")]
        auto_detect_bind_dirs: bool,
        #[serde(default = "default_true")]
        flush_block_cache: bool,
        #[serde(default)]
        uid: Option<u32>,
        #[serde(default)]
        gid: Option<u32>,
        /// Optional host UTC wallclock time in nanoseconds since UNIX_EPOCH; stepped via
        /// `clock_settime(CLOCK_REALTIME)` on snapshot restore so incremental build tools
        /// (`cargo`, `make`, `tsc`) and TLS cert checks never observe backwards snapshot clocks.
        #[serde(default)]
        host_unix_time_ns: Option<i64>,
    },
    ApplyOverlay {
        #[serde(default)]
        mount_point: Option<String>,
        #[serde(default)]
        deleted_subtrees: Vec<String>,
        #[serde(default)]
        upserts: Vec<GuestOverlayUpsert>,
        #[serde(default)]
        uid: Option<u32>,
        #[serde(default)]
        gid: Option<u32>,
    },
    ReadFile {
        path: String,
    },
    Exec {
        cmd: String,
        cwd: String,
    },
    ExecDetailed {
        command: Option<String>,
        argv: Option<Vec<String>>,
        cwd: String,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default = "default_true")]
        inherit_env: bool,
        #[serde(default)]
        timeout_ms: Option<u64>,
        #[serde(default)]
        exec_uid: Option<u32>,
        #[serde(default)]
        exec_gid: Option<u32>,
    },
    ExecStream {
        command: Option<String>,
        argv: Option<Vec<String>>,
        cwd: String,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default = "default_true")]
        inherit_env: bool,
        #[serde(default)]
        timeout_ms: Option<u64>,
        #[serde(default)]
        exec_uid: Option<u32>,
        #[serde(default)]
        exec_gid: Option<u32>,
    },
    ConfigureEgressProxy {
        /// Host `AF_VSOCK` port (CID 2) bridged to the host `EgressProxy` (0 stops the bridge).
        vsock_port: u32,
        /// Optional loopback TCP port inside the guest (defaults to ephemeral port on `127.0.0.1`).
        #[serde(default)]
        listen_port: Option<u16>,
    },
    Handoff {
        mount_point: String,
        freeze_only: bool,
    },
    HandoffDualWorkspace {
        mount_point: String,
        #[serde(default)]
        scratch_mount_point: Option<String>,
        #[serde(default = "default_true")]
        kill_stragglers: bool,
        #[serde(default)]
        grace_ms: Option<u64>,
    },
    FreezeWorkspace {
        #[serde(default)]
        mount_points: Vec<String>,
    },
    ThawWorkspace {
        #[serde(default)]
        mount_points: Vec<String>,
        /// Optional host UTC wallclock time in nanoseconds since UNIX_EPOCH for clock sync on cross-node resume.
        #[serde(default)]
        host_unix_time_ns: Option<i64>,
    },
    SyncWorkspace {
        mount_point: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum GuestResponse {
    Ok {
        message: String,
        dry_run: bool,
    },
    FileBytes {
        data_b64: String,
    },
    ExecOutput {
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    ExecDetailedOutput {
        outcome: String,
        exit_code: Option<i32>,
        error: Option<String>,
        chunks: Vec<GuestExecChunk>,
    },
    StreamChunk {
        stream: String,
        data_b64: String,
    },
    StreamEnd {
        outcome: String,
        exit_code: Option<i32>,
        error: Option<String>,
    },
    ProxyReady {
        listen_addr: String,
    },
    Error {
        message: String,
    },
}
