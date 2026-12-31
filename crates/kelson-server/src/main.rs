use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use clap::{Args, Parser, Subcommand};
use kelson_api_types::{
    BranchRefDto, CompareBranchesResponse, ComputeExecRequest, ComputeExecResponse,
    ComputeRunRequest, ComputeRunResponse, DeleteResponse, EditFileRequest, FanoutBranchItem,
    FanoutBranchesRequest, FanoutBranchesResponse, GrepRequest, MergeRequest, TextEditDto,
    UpdateWorkspacePolicyRequest, WorkspacePolicyResponse, WorkspaceSummaryDto, WriteFileRequest,
};
use kelson_compute::{ExecCommand, ExecSpec, FirecrackerUblkBackend, GpuLeaseAdvisor};
use kelson_core::{
    Actor, BranchName, ComputeSpec, EntryId, GpuSpec, Provenance, VersionId, WorkspaceId,
};
use kelson_fs::{
    GrepOptions, TextEdit, build_sidecar_index, extract_scratch_prefixes, read_file_from_ext4,
    subtree_policy_from_prefixes, synthesize_ext4,
};
use kelson_server::{
    bench, cli_dx, cli_verbs, http, mcp, mcp_install, observability,
    state::{AppConfig, AppState},
};
use kelson_tx::{SessionCommitRequest, TranscriptEntry};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[derive(Args, Default, Clone)]
struct StorageFlags {
    /// Optional PostgreSQL connection URL for WorkspaceStore Head CAS (falls back to KELSON_PG_URL env).
    #[arg(long)]
    pg_url: Option<String>,

    /// PostgreSQL connection pool size (falls back to KELSON_PG_POOL_SIZE env).
    #[arg(long)]
    pg_pool_size: Option<usize>,

    /// Optional S3-compatible endpoint (falls back to KELSON_S3_ENDPOINT env).
    #[arg(long)]
    s3_endpoint: Option<String>,

    /// S3 bucket name when S3 storage is configured (falls back to KELSON_S3_BUCKET env).
    #[arg(long)]
    s3_bucket: Option<String>,

    /// S3 region when S3 storage is configured (falls back to KELSON_S3_REGION env).
    #[arg(long)]
    s3_region: Option<String>,

    /// S3 access key when S3 storage is configured (falls back to KELSON_S3_ACCESS_KEY env).
    #[arg(long)]
    s3_access_key: Option<String>,

    /// S3 secret key when S3 storage is configured (falls back to KELSON_S3_SECRET_KEY env).
    #[arg(long)]
    s3_secret_key: Option<String>,

    /// Optional S3 session token for temporary credentials (falls back to KELSON_S3_SESSION_TOKEN env).
    #[arg(long)]
    s3_session_token: Option<String>,

    /// Local disk cache directory for immutable S3 objects (falls back to KELSON_S3_CACHE_DIR).
    #[arg(long)]
    s3_cache_dir: Option<PathBuf>,

    /// Max RAM cache MiB for immutable S3 objects; 0 disables cache (falls back to KELSON_S3_CACHE_MB, default 64).
    #[arg(long)]
    s3_cache_mb: Option<usize>,
}

#[derive(Args, Default, Clone)]
struct FirecrackerPathsFlags {
    /// Firecracker binary path when --compute-backend firecracker-ublk (falls back to KELSON_FC_BIN).
    #[arg(long)]
    fc_bin: Option<PathBuf>,

    /// Guest kernel path when --compute-backend firecracker-ublk (falls back to KELSON_FC_KERNEL).
    #[arg(long)]
    fc_kernel: Option<PathBuf>,

    /// Guest rootfs ext4 path when --compute-backend firecracker-ublk (falls back to KELSON_FC_ROOTFS).
    #[arg(long)]
    fc_rootfs: Option<PathBuf>,

    /// kelson-ublkd binary path when --compute-backend firecracker-ublk (falls back to KELSON_UBLKD_BIN).
    #[arg(long)]
    ublkd_bin: Option<PathBuf>,
}

#[derive(Args, Default, Clone)]
struct ServerFlags {
    #[command(flatten)]
    storage: StorageFlags,

    #[command(flatten)]
    fc_paths: FirecrackerPathsFlags,

    /// Compute backend: auto | local | docker | firecracker | firecracker-ublk (falls back to KELSON_COMPUTE_BACKEND).
    #[arg(long, alias = "backend")]
    compute_backend: Option<String>,

    /// Container image when --compute-backend docker (falls back to KELSON_DOCKER_IMAGE).
    #[arg(long)]
    docker_image: Option<String>,

    /// Number of persistent ublk slots (falls back to KELSON_FC_SLOTS, default 2).
    #[arg(long)]
    fc_slots: Option<usize>,

    /// vCPUs for Firecracker template microVMs (falls back to KELSON_FC_VCPU, default 2).
    #[arg(long)]
    fc_vcpu: Option<u32>,

    /// Memory MiB for Firecracker template microVMs (falls back to KELSON_FC_MEM_MIB, default 1024).
    #[arg(long)]
    fc_mem_mib: Option<u32>,

    /// ext4 workspace volume size MiB for Firecracker (falls back to KELSON_FC_VOL_SIZE_MB, default 512).
    #[arg(long)]
    fc_vol_size_mb: Option<u64>,

    /// Runtime work directory for Firecracker templates & temp ext4 images (falls back to KELSON_FC_WORK_DIR).
    #[arg(long)]
    fc_work_dir: Option<PathBuf>,

    /// Metadata prefetch bytes per ublk slot bind (falls back to KELSON_FC_PREFETCH_BYTES).
    #[arg(long)]
    fc_prefetch_bytes: Option<usize>,

    /// Max dirty write bytes buffered per Firecracker ublk volume (falls back to KELSON_FC_MAX_DIRTY_BYTES).
    #[arg(long)]
    fc_max_dirty_bytes: Option<u64>,

    /// Optional Firecracker jailer binary path (falls back to KELSON_FC_JAILER_BIN).
    #[arg(long)]
    fc_jailer_bin: Option<PathBuf>,

    /// UID used by Firecracker jailer (falls back to KELSON_FC_JAILER_UID).
    #[arg(long)]
    fc_jailer_uid: Option<u32>,

    /// GID used by Firecracker jailer (falls back to KELSON_FC_JAILER_GID).
    #[arg(long)]
    fc_jailer_gid: Option<u32>,

    /// Chroot base directory for Firecracker jailer (falls back to KELSON_FC_JAILER_CHROOT_BASE).
    #[arg(long)]
    fc_jailer_chroot_base: Option<PathBuf>,

    /// Idle timeout in seconds for egress allowlist proxy tunnels (falls back to KELSON_EGRESS_IDLE_TIMEOUT_SEC).
    #[arg(long)]
    egress_idle_timeout_sec: Option<u64>,

    /// Max lifetime in seconds for egress allowlist proxy tunnels (falls back to KELSON_EGRESS_MAX_TUNNEL_SEC).
    #[arg(long)]
    egress_max_tunnel_sec: Option<u64>,

    /// Idle warm session lease TTL in ms for `kelson serve` (falls back to KELSON_WARM_LEASE_MS, default 10000; 0 disables).
    #[arg(long)]
    warm_lease_ms: Option<u64>,

    /// Optional wildcard preview subdomain suffix, e.g. `preview.example.com` (falls back to KELSON_PREVIEW_DOMAIN).
    #[arg(long)]
    preview_domain: Option<String>,

    /// Comma-separated list of trusted reverse proxy IPs/CIDRs (falls back to KELSON_TRUSTED_PROXIES).
    #[arg(long)]
    trusted_proxies: Option<String>,

    /// Idle TTL in seconds for manual compute attachments (falls back to KELSON_MANUAL_ATTACH_TTL_SEC, default 3600).
    #[arg(long)]
    manual_attach_ttl_sec: Option<u64>,

    /// Explicitly allow binding `kelson serve` to a non-loopback address without auth configured.
    #[arg(long)]
    allow_insecure_no_auth: bool,

    /// MCP tool profile: `minimal` (default 4-tool Code-Mode) or `legacy` (34 tools); falls back to KELSON_MCP_PROFILE.
    #[arg(long)]
    mcp_profile: Option<String>,

    /// Mount drop-in E2B-compatible HTTP + envd shim routes (`/sandboxes`, `/v2/sandboxes`, `/envd/...`); falls back to KELSON_E2B_COMPAT=1.
    #[arg(long)]
    e2b_compat: bool,
}

#[derive(Parser)]
#[command(
    name = "kelson",
    version,
    about = "Kelson: versioned workspaces and on-demand microVM compute for AI agents"
)]
struct Cli {
    /// Directory for local object store and SQLite WAL transaction database (defaults to ~/.kelson/data, respects KELSON_DATA_DIR).
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    /// Bearer API key required for HTTP endpoints except `/health` (falls back to KELSON_API_KEY).
    #[arg(long, global = true)]
    api_key: Option<String>,

    /// Structured log format: `pretty` or `json` (falls back to KELSON_LOG_FORMAT, default `pretty`).
    #[arg(long, global = true)]
    log_format: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a command in an isolated workspace branch without mutating host files (zero ceremony, signed receipt).
    Run {
        /// Network egress policy: `none` (default), `full`, or `allow:host1,host2` (repeatable).
        #[arg(long)]
        net: Vec<String>,
        /// Zero-secret egress binding `ENV@host` (injects placeholder into sandbox; swaps on host).
        #[arg(long = "secret")]
        secret: Vec<String>,
        /// Optional container image override.
        #[arg(long)]
        image: Option<String>,
        /// Optional explicit branch name (defaults to an isolated `run-...` branch).
        #[arg(long)]
        branch: Option<String>,
        /// Keep/pin this run branch from automatic pruning.
        #[arg(long)]
        keep: bool,
        /// Optional project directory (defaults to current working directory).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Optional Kelson server URL override (falls back to KELSON_URL / running daemon).
        #[arg(long)]
        url: Option<String>,
        /// Command and arguments to run (e.g. `kelson run -- cargo test`).
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Fork O(1) parallel branches and run a command concurrently across all N lanes.
    Fork {
        /// Number of parallel branches to fork and run concurrently (1..=32).
        #[arg(short = 'n', long = "count", default_value_t = 2)]
        count: usize,
        /// Network egress policy: `none` (default), `full`, or `allow:host1,host2`.
        #[arg(long)]
        net: Vec<String>,
        /// Zero-secret egress binding `ENV@host` (repeatable).
        #[arg(long = "secret")]
        secret: Vec<String>,
        /// Optional container image override.
        #[arg(long)]
        image: Option<String>,
        /// Optional branch name prefix (defaults to `fork-<seq>`).
        #[arg(long)]
        branch: Option<String>,
        /// Optional project directory (defaults to current working directory).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Output machine-readable JSON comparison report.
        #[arg(long)]
        json: bool,
        /// Optional Kelson server URL override.
        #[arg(long)]
        url: Option<String>,
        /// Command and arguments to run concurrently across all N branches.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Atomically apply verified Source delta from a run branch or receipt back to host cwd (aborts on local edits).
    Apply {
        /// Branch name or receipt ID (`rcpt_...`) to apply (defaults to latest `kelson run` branch).
        target: Option<String>,
        /// Preview planned file operations without modifying host files.
        #[arg(long)]
        dry_run: bool,
        /// Output unified git patch instead of modifying host files.
        #[arg(long)]
        patch: bool,
        /// Optional project directory (defaults to current working directory).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Optional Kelson server URL override.
        #[arg(long)]
        url: Option<String>,
    },
    /// Roll back an applied delta or rewind a branch head to a commit or receipt pre-state.
    Rollback {
        /// Branch name, commit ID, or receipt ID (`rcpt_...`) to roll back to (defaults to previous apply or latest run).
        target: Option<String>,
        /// Branch name override.
        #[arg(long)]
        branch: Option<String>,
        /// Optional project directory (defaults to current working directory).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Optional Kelson server URL override.
        #[arg(long)]
        url: Option<String>,
    },
    /// Inspect or verify cryptographic Ed25519+BLAKE3 execution receipts offline.
    Receipt {
        #[command(subcommand)]
        action: ReceiptAction,
    },
    /// Zero-VM Workspace operations (routes via running daemon when active, or local store).
    Ws {
        /// Optional Kelson HTTP server URL override (falls back to KELSON_URL / running daemon).
        #[arg(long, global = true)]
        url: Option<String>,
        #[command(subcommand)]
        action: WsAction,
    },
    /// Attach on-demand compute to run a command (commits mutations by default; pass --discard to preview staged diff).
    Exec {
        /// Workspace ID (defaults to workspace_id in `.kelson.json`).
        #[arg(long)]
        ws: Option<String>,
        /// Branch name (defaults to branch in `.kelson.json` or "main").
        #[arg(long)]
        branch: Option<String>,
        /// Optional Kelson HTTP server URL override (falls back to KELSON_URL / running daemon).
        #[arg(long)]
        url: Option<String>,
        /// Shell command string to execute (alternative to trailing positional command args).
        #[arg(long, conflicts_with = "args")]
        cmd: Option<String>,
        /// Commit filesystem mutations back to the workspace branch (defaults to true; supports `--commit`, `--commit=true`, `--commit=false`).
        #[arg(
            long,
            num_args = 0..=1,
            default_missing_value = "true",
            require_equals = true,
            conflicts_with = "discard"
        )]
        commit: Option<bool>,
        /// Discard staged filesystem mutations instead of committing and print the staged unified diff.
        #[arg(long, conflicts_with = "commit")]
        discard: bool,
        /// Container image override for Docker/microVM compute (falls back to `.kelson.json` `default_image` or daemon default).
        #[arg(long)]
        image: Option<String>,
        /// Number of vCPUs to allocate for the compute sandbox.
        #[arg(long)]
        vcpu: Option<u32>,
        /// Number of GPUs to request for GPU-enabled compute sandboxes (requires `--approved`).
        #[arg(long)]
        gpu_count: Option<u32>,
        /// Explicitly approve GPU or approval-gated compute specs (required when `--gpu-count` is set).
        #[arg(long)]
        approved: bool,
        /// Shared memory (`/dev/shm`) size in MiB for Docker compute sandboxes.
        #[arg(long)]
        shm_size_mib: Option<u32>,
        /// Stream stdout/stderr live as chunks arrive (via SSE when daemon is active).
        #[arg(long)]
        stream: bool,
        /// Command and arguments to run (e.g. `kelson exec -- cargo test`).
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Pull files from a Kelson workspace branch into the local project directory.
    Pull {
        /// Target project directory (defaults to `.kelson.json` root or current directory).
        dir: Option<PathBuf>,
        /// Workspace ID override (defaults to `.kelson.json`).
        #[arg(long)]
        ws: Option<String>,
        /// Branch name override (defaults to `.kelson.json` or "main").
        #[arg(long)]
        branch: Option<String>,
        /// Optional server URL override (falls back to KELSON_URL / running daemon).
        #[arg(long)]
        url: Option<String>,
        /// Show planned file operations without modifying local files.
        #[arg(long)]
        dry_run: bool,
        /// Delete local files not present in the remote workspace.
        #[arg(long)]
        delete: bool,
    },
    /// Push local directory changes to a Kelson workspace branch (respecting `.gitignore`).
    Push {
        /// Source project directory (defaults to `.kelson.json` root or current directory).
        dir: Option<PathBuf>,
        /// Workspace ID override (defaults to `.kelson.json`).
        #[arg(long)]
        ws: Option<String>,
        /// Branch name override (defaults to `.kelson.json` or "main").
        #[arg(long)]
        branch: Option<String>,
        /// Optional server URL override (falls back to KELSON_URL / running daemon).
        #[arg(long)]
        url: Option<String>,
        /// Show planned file operations without committing changes.
        #[arg(long)]
        dry_run: bool,
        /// Delete remote workspace files missing locally.
        #[arg(long)]
        delete: bool,
        /// Optional commit message.
        #[arg(long)]
        msg: Option<String>,
    },
    /// Show Zero-VM unified diff (auto-targets latest `kelson run` branch, receipt ID, or workspace).
    Diff {
        /// Branch name, receipt ID (`rcpt_...`), or project directory (defaults to latest run branch).
        target: Option<String>,
        /// Base branch or commit reference to diff against.
        #[arg(long)]
        against: Option<String>,
        /// Show concise file change summary instead of unified patch.
        #[arg(long)]
        stat: bool,
        /// Workspace ID override (for direct workspace sync diff).
        #[arg(long)]
        ws: Option<String>,
        /// Branch name override.
        #[arg(long)]
        branch: Option<String>,
        /// Optional project directory (defaults to current working directory).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Optional server URL override (falls back to KELSON_URL / running daemon).
        #[arg(long)]
        url: Option<String>,
    },
    /// Run local single-node unreferenced object garbage collection.
    Gc {
        #[command(flatten)]
        storage: StorageFlags,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Audit log inspection and tamper-evident hash chain verification.
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// Host setup helpers and prerequisite checks for isolation backends.
    Setup {
        #[command(subcommand)]
        action: SetupAction,
    },
    /// Export or inspect deterministic ext4 images offline (no mount/root/VM).
    Ext4 {
        #[command(subcommand)]
        action: Ext4Action,
    },
    /// Run the flagship 15-second 4-act interactive Kelson showcase.
    Demo {
        /// Pause between acts in interactive terminals (press Enter to continue).
        #[arg(long)]
        step: bool,
        /// Keep the demo workspace/data directory afterward instead of auto-cleaning.
        #[arg(long)]
        keep: bool,
        /// Output machine-readable JSON summary.
        #[arg(long)]
        json: bool,
    },
    /// Run the full Divergent Checkpoint Isolation + joint atomic fork + Bash rollback demo.
    DemoConsistency,
    /// Print Firecracker/ublk and Cloud Hypervisor GPU launch plan JSON.
    ShowPlan {
        #[arg(long)]
        ws: Option<String>,
        #[arg(long, default_value = "cpu")]
        mode: String,
    },
    /// Start a detached local Kelson daemon (HTTP + Streamable HTTP /mcp).
    Up {
        /// Listen address for the daemon (falls back to KELSON_ADDR, default 127.0.0.1:8080).
        #[arg(long)]
        addr: Option<String>,
        /// Port override for the daemon listen address (e.g. `--port 9090` -> `127.0.0.1:9090`).
        #[arg(long)]
        port: Option<u16>,
        #[command(flatten)]
        server: ServerFlags,
    },
    /// Gracefully stop the background Kelson daemon.
    #[command(visible_alias = "stop")]
    Down,
    /// Check daemon health and runtime metrics.
    Status {
        /// Optional server URL override.
        #[arg(long)]
        url: Option<String>,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect local environment prerequisites and detect MCP clients.
    Doctor {
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Initialize a project directory as a Kelson workspace and write `.kelson.json`.
    Init {
        /// Project directory path (defaults to current directory).
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Optional explicit workspace ID.
        #[arg(long)]
        ws: Option<String>,
        /// Target branch name.
        #[arg(long, default_value = "main")]
        branch: String,
        /// Optional Kelson server URL override.
        #[arg(long)]
        url: Option<String>,
        /// Create workspace and marker without importing files.
        #[arg(long)]
        no_import: bool,
    },
    /// Run the Axum REST HTTP server (also serves Streamable HTTP MCP at /mcp).
    Serve {
        /// Listen address (falls back to KELSON_ADDR, default 127.0.0.1:8080).
        #[arg(long)]
        addr: Option<String>,
        /// Port override for the server listen address (e.g. `--port 9090` -> `127.0.0.1:9090`).
        #[arg(long)]
        port: Option<u16>,
        #[command(flatten)]
        server: ServerFlags,
    },
    /// Run the stdio MCP server, or install/uninstall Kelson in coding clients.
    Mcp {
        /// MCP tool profile: `minimal` (default 4-tool Code-Mode) or `legacy` (34 tools); falls back to KELSON_MCP_PROFILE.
        #[arg(long)]
        mcp_profile: Option<String>,
        #[command(subcommand)]
        action: Option<McpAction>,
    },
    /// Open an interactive PTY shell attached to a workspace via WebSocket (/compute/pty).
    Shell {
        /// Workspace ID (defaults to workspace_id in local .kelson.json).
        #[arg(long)]
        ws: Option<String>,
        /// Branch name (defaults to branch in .kelson.json or "main").
        #[arg(long)]
        branch: Option<String>,
        /// Server HTTP/WS URL override (defaults to running daemon or http://127.0.0.1:8080).
        #[arg(long)]
        url: Option<String>,
        /// Shell executable override (e.g. /bin/bash).
        #[arg(long)]
        shell: Option<String>,
        /// Do not commit filesystem mutations on exit.
        #[arg(long)]
        no_commit: bool,
    },
    /// Run built-in microbenchmarks and print a Markdown report.
    Bench,
    /// Print or save the OpenAPI 3.1 JSON specification.
    Openapi {
        /// Optional file path to write JSON (prints to stdout when omitted).
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ReceiptAction {
    /// Verify a signed Ed25519+BLAKE3 execution receipt by ID or JSON file path (100% offline capable).
    Verify {
        /// Receipt ID (`rcpt_...`) or path to a signed receipt `.json` file.
        target: String,
        /// Optional expected base64 Ed25519 public key to pin verification against.
        #[arg(long)]
        public_key: Option<String>,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
        /// Optional server URL override if fetching a receipt ID from a remote daemon.
        #[arg(long)]
        url: Option<String>,
    },
    /// List recently issued execution receipts (local store or remote daemon via `--url`).
    List {
        /// Maximum number of receipts to show.
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
        /// Optional server URL override.
        #[arg(long)]
        url: Option<String>,
    },
}

#[derive(Subcommand)]
enum AuditAction {
    /// Verify the tamper-evident append-only audit hash chain (exits non-zero if broken).
    Verify {
        /// Optional server URL override (falls back to KELSON_URL / running daemon).
        #[arg(long)]
        url: Option<String>,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum SetupAction {
    /// Check Linux KVM, ublk_drv, e2fsprogs, Firecracker, jailer, kernel, and rootfs readiness.
    Firecracker {
        #[command(flatten)]
        fc_paths: FirecrackerPathsFlags,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum McpAction {
    /// Run the official MCP server over stdio (default when no subcommand is passed).
    Stdio {
        /// MCP tool profile: `minimal` (default 4-tool Code-Mode) or `legacy` (34 tools); falls back to KELSON_MCP_PROFILE.
        #[arg(long)]
        mcp_profile: Option<String>,
    },
    /// Configure an MCP client to connect to Kelson.
    Install {
        /// Target client: claude-code, codex, grok-build, grok-build-desktop (alias: cursor), antigravity (aliases: agy, google-antigravity), gemini-cli, vscode, claude-desktop, windsurf, cline, zed, or all.
        client: String,
        /// MCP tool profile: `minimal` (default 4-tool Code-Mode) or `legacy` (34 tools); falls back to KELSON_MCP_PROFILE.
        #[arg(long)]
        mcp_profile: Option<String>,
        /// Transport mode: auto, http, or stdio.
        #[arg(long, default_value = "auto")]
        transport: String,
        /// Write to project-local config instead of global user config (when supported).
        #[arg(long)]
        project: bool,
        /// Explicit Streamable HTTP MCP URL override.
        #[arg(long)]
        url: Option<String>,
        /// Server entry name in client config.
        #[arg(long, default_value = "kelson")]
        name: String,
        /// Env var name supplying the Bearer token for HTTP auth headers.
        #[arg(long)]
        api_key_env: Option<String>,
        /// Explicit path to `kelson` binary for stdio entries.
        #[arg(long)]
        bin: Option<String>,
        /// Explicit config file path override (single client only).
        #[arg(long)]
        config_path: Option<PathBuf>,
        /// Also install Kelson's embedded `agentskills.io` `SKILL.md` for supported clients.
        #[arg(long, alias = "skill")]
        with_skill: bool,
        /// Preview the resulting config without writing any files.
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove the Kelson entry from an MCP client config.
    Uninstall {
        /// Target client: claude-code, codex, grok-build, grok-build-desktop (alias: cursor), antigravity (aliases: agy, google-antigravity), gemini-cli, vscode, claude-desktop, windsurf, cline, zed, or all.
        client: String,
        /// Target project-local config instead of global user config.
        #[arg(long)]
        project: bool,
        /// Server entry name in client config.
        #[arg(long, default_value = "kelson")]
        name: String,
        /// Explicit config file path override (single client only).
        #[arg(long)]
        config_path: Option<PathBuf>,
        /// Also remove Kelson's installed `SKILL.md` for supported clients.
        #[arg(long, alias = "skill")]
        with_skill: bool,
        /// Preview the resulting config without writing any files.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum WsAction {
    /// Create a new versioned workspace.
    Create {
        /// Optional explicit workspace ID (auto-generated when omitted).
        #[arg(long, alias = "ws")]
        id: Option<String>,
    },
    /// List all workspaces and their branches.
    #[command(name = "list-all")]
    ListAll,
    /// Delete a workspace and all of its branches.
    Delete {
        /// Workspace ID to delete (defaults to `.kelson.json` when omitted).
        #[arg(long, conflicts_with = "ws_pos")]
        ws: Option<String>,
        /// Workspace ID to delete (positional alternative to `--ws`).
        #[arg(value_name = "WORKSPACE_ID", conflicts_with = "ws")]
        ws_pos: Option<String>,
    },
    /// Atomically roll back a workspace branch head to a historical commit.
    Rollback {
        #[arg(long)]
        ws: Option<String>,
        #[arg(long)]
        branch: Option<String>,
        /// Target historical commit ID to reset the branch head to.
        #[arg(long, alias = "to")]
        target: String,
        /// Optional CAS guard: require current branch head to match this commit ID.
        #[arg(long)]
        expected_head: Option<String>,
    },
    /// Read a text file from a workspace branch or commit without booting a VM.
    Read {
        #[arg(long)]
        ws: Option<String>,
        /// File path inside the workspace (or pass as a positional argument).
        #[arg(long, conflicts_with = "path_pos")]
        path: Option<String>,
        /// File path inside the workspace (positional alternative to `--path`).
        #[arg(value_name = "PATH", conflicts_with = "path")]
        path_pos: Option<String>,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        at: Option<String>,
    },
    /// Write and commit a file to a workspace branch without booting a VM.
    Write {
        #[arg(long)]
        ws: Option<String>,
        /// File path inside the workspace (or pass as a positional argument).
        #[arg(long, conflicts_with = "path_pos")]
        path: Option<String>,
        /// File path inside the workspace (positional alternative to `--path`).
        #[arg(value_name = "PATH", conflicts_with = "path")]
        path_pos: Option<String>,
        #[arg(long)]
        content: String,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "cli write")]
        msg: String,
    },
    /// Apply an exact text replacement edit to a file in a workspace branch.
    Edit {
        #[arg(long)]
        ws: Option<String>,
        /// File path inside the workspace (or pass as a positional argument).
        #[arg(long, conflicts_with = "path_pos")]
        path: Option<String>,
        /// File path inside the workspace (positional alternative to `--path`).
        #[arg(value_name = "PATH", conflicts_with = "path")]
        path_pos: Option<String>,
        #[arg(long)]
        old: String,
        #[arg(long)]
        new: String,
        #[arg(long)]
        branch: Option<String>,
    },
    /// List files in a workspace directory recursively.
    List {
        #[arg(long)]
        ws: Option<String>,
        /// Directory prefix inside the workspace (or pass as a positional argument; defaults to root).
        #[arg(long, conflicts_with = "dir_pos")]
        dir: Option<String>,
        /// Directory prefix inside the workspace (positional alternative to `--dir`).
        #[arg(value_name = "DIR", conflicts_with = "dir")]
        dir_pos: Option<String>,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        at: Option<String>,
    },
    /// Match workspace files against a glob pattern.
    Glob {
        #[arg(long)]
        ws: Option<String>,
        /// Glob pattern to match (or pass as a positional argument).
        #[arg(long, conflicts_with = "pattern_pos")]
        pattern: Option<String>,
        /// Glob pattern to match (positional alternative to `--pattern`).
        #[arg(value_name = "PATTERN", conflicts_with = "pattern")]
        pattern_pos: Option<String>,
        #[arg(long)]
        branch: Option<String>,
    },
    /// Search file contents with a regular expression without booting a VM.
    Grep {
        #[arg(long)]
        ws: Option<String>,
        /// Regular expression pattern to search (or pass as a positional argument).
        #[arg(long, conflicts_with = "pattern_pos")]
        pattern: Option<String>,
        /// Regular expression pattern to search (positional alternative to `--pattern`).
        #[arg(value_name = "PATTERN", conflicts_with = "pattern")]
        pattern_pos: Option<String>,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        smart_case: bool,
    },
    /// Print the unified diff between two commit versions.
    Diff {
        #[arg(long)]
        ws: Option<String>,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
    },
    /// Fork a new branch or workspace from a branch head or historical commit.
    Fork {
        #[arg(long)]
        ws: Option<String>,
        #[arg(long)]
        source_branch: Option<String>,
        #[arg(long)]
        as_of: Option<String>,
        #[arg(long)]
        branch: Option<String>,
    },
    /// Atomically fan out N O(1) sibling branches ({prefix}-1..{prefix}-{count}).
    Fanout {
        #[arg(long)]
        ws: Option<String>,
        #[arg(long)]
        source_branch: Option<String>,
        #[arg(long)]
        count: usize,
        #[arg(long)]
        prefix: String,
        #[arg(long)]
        as_of: Option<String>,
    },
    /// Compare two branches directly (added/modified/deleted files, LCA, fast-forward, unified diff).
    Compare {
        #[arg(long)]
        ws: Option<String>,
        #[arg(long, default_value = "main")]
        base: String,
        #[arg(long)]
        head: String,
    },
    /// View or update per-workspace scratch subtree prefixes (e.g. `node_modules,target,.next`).
    Policy {
        #[arg(long)]
        ws: Option<String>,
        /// Comma-separated scratch directory prefixes to persist on the workspace.
        #[arg(long)]
        set_scratch: Option<String>,
    },
    /// Three-way merge two branches (auto-detecting LCA when --base is omitted).
    Merge {
        #[arg(long)]
        ws: Option<String>,
        /// Optional base commit version ID (auto-detects LCA when omitted).
        #[arg(long)]
        base: Option<String>,
        #[arg(long)]
        ours: String,
        #[arg(long)]
        theirs: String,
    },
    /// List all branches in a workspace.
    Branches {
        #[arg(long)]
        ws: Option<String>,
    },
    /// Show recent commit history for a workspace branch.
    Log {
        #[arg(long)]
        ws: Option<String>,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Import a .tar or .tar.gz archive into a workspace branch.
    Import {
        #[arg(long)]
        ws: Option<String>,
        #[arg(long)]
        branch: Option<String>,
        /// Path to a .tar or .tar.gz archive file.
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "cli archive import")]
        msg: String,
    },
    /// Export a workspace branch or commit to a .tar or .tar.gz archive.
    Export {
        #[arg(long)]
        ws: Option<String>,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        at: Option<String>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "tar.gz")]
        format: String,
    },
}

#[derive(Subcommand)]
enum Ext4Action {
    /// Synthesize a deterministic ext4 image from a workspace snapshot offline.
    Export {
        #[arg(long)]
        ws: Option<String>,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        at: Option<String>,
    },
    /// Inspect an offline ext4 image sidecar index or read a file inside it.
    Inspect {
        img: PathBuf,
        #[arg(long)]
        read: Option<String>,
    },
}

fn parse_csv_list(raw: Option<String>) -> Vec<String> {
    raw.map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(String::from)
            .collect()
    })
    .unwrap_or_default()
}

fn resolve_required_arg(flag: Option<String>, pos: Option<String>, label: &str) -> Result<String> {
    flag.or(pos).filter(|s| !s.is_empty()).with_context(|| {
        format!(
            "missing required argument: pass --{label} <value> or a positional <{}>",
            label.to_ascii_uppercase()
        )
    })
}

fn resolve_ws_arg(ws: Option<String>, marker: Option<&cli_dx::ProjectMarker>) -> Result<String> {
    ws.filter(|s| !s.trim().is_empty())
        .or_else(|| marker.map(|m| m.workspace_id.clone()))
        .context("missing workspace ID; pass --ws <id> or run inside a `kelson init` directory")
}

fn resolve_branch_arg(branch: Option<String>, marker: Option<&cli_dx::ProjectMarker>) -> String {
    branch
        .filter(|s| !s.trim().is_empty())
        .or_else(|| marker.map(|m| m.branch.clone()))
        .unwrap_or_else(|| "main".to_string())
}

fn apply_port_override(base_addr: &str, port: u16) -> String {
    let trimmed = base_addr.trim();
    if let Some((host_part, port_part)) = trimmed.rsplit_once(':')
        && port_part.chars().all(|c| c.is_ascii_digit())
        && !port_part.is_empty()
    {
        return format!("{host_part}:{port}");
    }
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

fn resolve_addr_arg(addr: Option<String>, port: Option<u16>) -> (String, bool) {
    let (base, explicit) = if let Some(a) = addr.filter(|s| !s.trim().is_empty()) {
        (a, true)
    } else if let Ok(env_a) = std::env::var("KELSON_ADDR")
        && !env_a.trim().is_empty()
    {
        (env_a, true)
    } else {
        ("127.0.0.1:8080".to_string(), false)
    };
    if let Some(p) = port {
        (apply_port_override(&base, p), true)
    } else {
        (base, explicit)
    }
}

fn expand_opt_path(p: Option<PathBuf>) -> Option<PathBuf> {
    p.as_deref().map(cli_dx::expand_tilde)
}

fn env_parse<T: std::str::FromStr>(key: &str) -> Option<T> {
    std::env::var(key).ok().and_then(|s| s.parse().ok())
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|s| !s.trim().is_empty())
}

fn resolve_gc_options_with_env(
    explicit_data_dir: Option<PathBuf>,
    storage: StorageFlags,
    json: bool,
    env_lookup: impl Fn(&str) -> Option<String>,
) -> cli_dx::GcOptions {
    let parse_env = |key: &str| env_lookup(key).and_then(|v| v.trim().parse().ok());
    let s3_cache_dir = expand_opt_path(
        storage
            .s3_cache_dir
            .or_else(|| env_lookup("KELSON_S3_CACHE_DIR").map(PathBuf::from)),
    );
    cli_dx::GcOptions {
        data_dir: explicit_data_dir,
        pg_url: storage.pg_url,
        pg_pool_size: storage
            .pg_pool_size
            .or_else(|| parse_env("KELSON_PG_POOL_SIZE")),
        s3_endpoint: storage.s3_endpoint,
        s3_bucket: storage.s3_bucket,
        s3_region: storage.s3_region.or_else(|| env_lookup("KELSON_S3_REGION")),
        s3_access_key: storage.s3_access_key,
        s3_secret_key: storage.s3_secret_key,
        s3_session_token: storage.s3_session_token,
        s3_cache_dir,
        s3_cache_mb: storage
            .s3_cache_mb
            .or_else(|| parse_env("KELSON_S3_CACHE_MB")),
        json,
    }
}

fn resolve_exec_command(cmd: Option<String>, args: Vec<String>) -> Result<ExecCommand> {
    if let Some(c) = cmd {
        if c.trim().is_empty() {
            bail!("--cmd must not be empty");
        }
        Ok(ExecCommand::Shell(c))
    } else if !args.is_empty() {
        Ok(ExecCommand::Argv(args))
    } else {
        bail!(
            "missing command; pass --cmd '<shell command>' or trailing args (e.g. `kelson exec -- cargo test`)"
        );
    }
}

fn shell_quote_argv(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| {
            if !arg.is_empty()
                && arg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"@%_+=:,./-".contains(&b))
            {
                arg.clone()
            } else {
                format!("'{}'", arg.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn env_bool(key: &str) -> bool {
    std::env::var(key).ok().is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let log_format = cli
        .log_format
        .clone()
        .or_else(|| env_non_empty("KELSON_LOG_FORMAT"))
        .unwrap_or_else(|| "pretty".to_string());
    observability::init_tracing(&log_format);

    let api_key = cli
        .api_key
        .clone()
        .or_else(|| env_non_empty("KELSON_API_KEY"));
    let explicit_data_dir = expand_opt_path(cli.data_dir.clone());

    match cli.command {
        Commands::Run {
            net,
            secret,
            image,
            branch,
            keep,
            dir,
            url,
            command,
        } => {
            let code = cli_verbs::cmd_run(cli_verbs::RunOptions {
                dir,
                net,
                secrets: secret,
                image,
                branch,
                keep,
                url,
                data_dir: explicit_data_dir,
                api_key,
                command,
            })
            .await?;
            if code != 0 {
                std::process::exit(code);
            }
            return Ok(());
        }
        Commands::Fork {
            count,
            net,
            secret,
            image,
            branch,
            dir,
            json,
            url,
            command,
        } => {
            let code = cli_verbs::cmd_fork(cli_verbs::ForkOptions {
                dir,
                count,
                net,
                secrets: secret,
                image,
                prefix: branch,
                json,
                url,
                data_dir: explicit_data_dir,
                api_key,
                command,
            })
            .await?;
            if code != 0 {
                std::process::exit(code);
            }
            return Ok(());
        }
        Commands::Apply {
            target,
            dry_run,
            patch,
            dir,
            url,
        } => {
            cli_verbs::cmd_apply(cli_verbs::ApplyOptions {
                dir,
                target,
                dry_run,
                patch,
                url,
                data_dir: explicit_data_dir,
                api_key,
            })
            .await?;
            return Ok(());
        }
        Commands::Rollback {
            target,
            branch,
            dir,
            url,
        } => {
            cli_verbs::cmd_rollback(cli_verbs::RollbackOptions {
                dir,
                target,
                branch,
                url,
                data_dir: explicit_data_dir,
                api_key,
            })
            .await?;
            return Ok(());
        }
        Commands::Receipt { action } => match action {
            ReceiptAction::Verify {
                target,
                public_key,
                json,
                url,
            } => {
                let valid = cli_verbs::cmd_receipt_verify(cli_verbs::ReceiptVerifyOptions {
                    target,
                    public_key_b64: public_key,
                    json,
                    url,
                    data_dir: explicit_data_dir,
                    api_key,
                })
                .await?;
                if !valid {
                    std::process::exit(1);
                }
                return Ok(());
            }
            ReceiptAction::List { limit, json, url } => {
                cli_verbs::cmd_receipt_list(cli_verbs::ReceiptListOptions {
                    limit,
                    json,
                    url,
                    data_dir: explicit_data_dir,
                    api_key,
                })
                .await?;
                return Ok(());
            }
        },
        Commands::Bench => {
            bench::run_bench().await?;
            return Ok(());
        }
        Commands::Demo { step, keep, json } => {
            cli_dx::cmd_demo(cli_dx::DemoOptions {
                step,
                keep,
                json,
                data_dir: explicit_data_dir,
                api_key,
            })
            .await?;
            return Ok(());
        }
        Commands::DemoConsistency => {
            run_demo_consistency().await?;
            return Ok(());
        }
        Commands::Openapi { output } => {
            let json = serde_json::to_string_pretty(&http::openapi_json())?;
            if let Some(raw_path) = output {
                let path = cli_dx::expand_tilde(&raw_path);
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&path, format!("{json}\n"))?;
            } else {
                println!("{json}");
            }
            return Ok(());
        }
        Commands::Up { addr, port, server } => {
            let (resolved_addr, addr_explicit) = resolve_addr_arg(addr, port);
            let fc_bin = expand_opt_path(
                server
                    .fc_paths
                    .fc_bin
                    .or_else(|| env_non_empty("KELSON_FC_BIN").map(PathBuf::from)),
            );
            let fc_kernel = expand_opt_path(
                server
                    .fc_paths
                    .fc_kernel
                    .or_else(|| env_non_empty("KELSON_FC_KERNEL").map(PathBuf::from)),
            );
            let fc_rootfs = expand_opt_path(
                server
                    .fc_paths
                    .fc_rootfs
                    .or_else(|| env_non_empty("KELSON_FC_ROOTFS").map(PathBuf::from)),
            );
            let ublkd_bin = expand_opt_path(
                server
                    .fc_paths
                    .ublkd_bin
                    .or_else(|| env_non_empty("KELSON_UBLKD_BIN").map(PathBuf::from)),
            );
            let fc_work_dir = expand_opt_path(
                server
                    .fc_work_dir
                    .or_else(|| env_non_empty("KELSON_FC_WORK_DIR").map(PathBuf::from)),
            );
            let fc_jailer_bin = expand_opt_path(
                server
                    .fc_jailer_bin
                    .or_else(|| env_non_empty("KELSON_FC_JAILER_BIN").map(PathBuf::from)),
            );
            let fc_jailer_chroot_base = expand_opt_path(
                server
                    .fc_jailer_chroot_base
                    .or_else(|| env_non_empty("KELSON_FC_JAILER_CHROOT_BASE").map(PathBuf::from)),
            );
            let s3_cache_dir = expand_opt_path(
                server
                    .storage
                    .s3_cache_dir
                    .or_else(|| env_non_empty("KELSON_S3_CACHE_DIR").map(PathBuf::from)),
            );
            let trusted_proxies = parse_csv_list(
                server
                    .trusted_proxies
                    .or_else(|| env_non_empty("KELSON_TRUSTED_PROXIES")),
            );
            cli_dx::cmd_up(cli_dx::UpOptions {
                addr: resolved_addr,
                addr_explicit,
                data_dir: explicit_data_dir,
                compute_backend: server
                    .compute_backend
                    .or_else(|| env_non_empty("KELSON_COMPUTE_BACKEND")),
                docker_image: server
                    .docker_image
                    .or_else(|| env_non_empty("KELSON_DOCKER_IMAGE")),
                pg_url: server
                    .storage
                    .pg_url
                    .or_else(|| env_non_empty("KELSON_PG_URL")),
                pg_pool_size: server
                    .storage
                    .pg_pool_size
                    .or_else(|| env_parse("KELSON_PG_POOL_SIZE")),
                s3_endpoint: server
                    .storage
                    .s3_endpoint
                    .or_else(|| env_non_empty("KELSON_S3_ENDPOINT")),
                s3_bucket: server
                    .storage
                    .s3_bucket
                    .or_else(|| env_non_empty("KELSON_S3_BUCKET")),
                s3_region: server
                    .storage
                    .s3_region
                    .or_else(|| env_non_empty("KELSON_S3_REGION")),
                s3_access_key: server
                    .storage
                    .s3_access_key
                    .or_else(|| env_non_empty("KELSON_S3_ACCESS_KEY")),
                s3_secret_key: server
                    .storage
                    .s3_secret_key
                    .or_else(|| env_non_empty("KELSON_S3_SECRET_KEY")),
                s3_session_token: server
                    .storage
                    .s3_session_token
                    .or_else(|| env_non_empty("KELSON_S3_SESSION_TOKEN")),
                s3_cache_dir,
                s3_cache_mb: server
                    .storage
                    .s3_cache_mb
                    .or_else(|| env_parse("KELSON_S3_CACHE_MB")),
                warm_lease_ms: server
                    .warm_lease_ms
                    .or_else(|| env_parse("KELSON_WARM_LEASE_MS")),
                fc_bin,
                fc_kernel,
                fc_rootfs,
                ublkd_bin,
                fc_slots: server.fc_slots.or_else(|| env_parse("KELSON_FC_SLOTS")),
                fc_vcpu: server.fc_vcpu.or_else(|| env_parse("KELSON_FC_VCPU")),
                fc_mem_mib: server.fc_mem_mib.or_else(|| env_parse("KELSON_FC_MEM_MIB")),
                fc_vol_size_mb: server
                    .fc_vol_size_mb
                    .or_else(|| env_parse("KELSON_FC_VOL_SIZE_MB")),
                fc_work_dir,
                fc_prefetch_bytes: server
                    .fc_prefetch_bytes
                    .or_else(|| env_parse("KELSON_FC_PREFETCH_BYTES")),
                fc_max_dirty_bytes: server
                    .fc_max_dirty_bytes
                    .or_else(|| env_parse("KELSON_FC_MAX_DIRTY_BYTES")),
                fc_jailer_bin,
                fc_jailer_uid: server
                    .fc_jailer_uid
                    .or_else(|| env_parse("KELSON_FC_JAILER_UID")),
                fc_jailer_gid: server
                    .fc_jailer_gid
                    .or_else(|| env_parse("KELSON_FC_JAILER_GID")),
                fc_jailer_chroot_base,
                egress_idle_timeout_sec: server
                    .egress_idle_timeout_sec
                    .or_else(|| env_parse("KELSON_EGRESS_IDLE_TIMEOUT_SEC")),
                egress_max_tunnel_sec: server
                    .egress_max_tunnel_sec
                    .or_else(|| env_parse("KELSON_EGRESS_MAX_TUNNEL_SEC")),
                manual_attach_ttl_sec: server
                    .manual_attach_ttl_sec
                    .or_else(|| env_parse("KELSON_MANUAL_ATTACH_TTL_SEC")),
                api_key,
                preview_domain: server
                    .preview_domain
                    .or_else(|| env_non_empty("KELSON_PREVIEW_DOMAIN")),
                trusted_proxies,
                log_format: cli.log_format.clone(),
                allow_insecure_no_auth: server.allow_insecure_no_auth,
                mcp_profile: server
                    .mcp_profile
                    .or_else(|| env_non_empty("KELSON_MCP_PROFILE")),
                e2b_compat: server.e2b_compat || env_bool("KELSON_E2B_COMPAT"),
            })
            .await?;
            return Ok(());
        }
        Commands::Down => {
            cli_dx::cmd_down_with_data_dir(explicit_data_dir.as_deref()).await?;
            return Ok(());
        }
        Commands::Status { url, json } => {
            if !cli_dx::cmd_status_with_data_dir(url, api_key, json, explicit_data_dir.as_deref())
                .await?
            {
                std::process::exit(1);
            }
            return Ok(());
        }
        Commands::Doctor { json } => {
            cli_dx::cmd_doctor(json, explicit_data_dir.as_deref()).await?;
            return Ok(());
        }
        Commands::Init {
            dir,
            ws,
            branch,
            url,
            no_import,
        } => {
            cli_dx::cmd_init(cli_dx::InitOptions {
                dir,
                ws,
                branch,
                url,
                data_dir: explicit_data_dir,
                api_key,
                no_import,
            })
            .await?;
            return Ok(());
        }
        Commands::Pull {
            dir,
            ws,
            branch,
            url,
            dry_run,
            delete,
        } => {
            cli_dx::cmd_pull(cli_dx::SyncOptions {
                dir,
                ws,
                branch,
                url,
                data_dir: explicit_data_dir,
                api_key,
                dry_run,
                delete,
                message: None,
            })
            .await?;
            return Ok(());
        }
        Commands::Push {
            dir,
            ws,
            branch,
            url,
            dry_run,
            delete,
            msg,
        } => {
            cli_dx::cmd_push(cli_dx::SyncOptions {
                dir,
                ws,
                branch,
                url,
                data_dir: explicit_data_dir,
                api_key,
                dry_run,
                delete,
                message: msg,
            })
            .await?;
            return Ok(());
        }
        Commands::Diff {
            target,
            against,
            stat,
            ws,
            branch,
            dir,
            url,
        } => {
            let cwd_dir = dir
                .clone()
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            let target_path = target
                .as_deref()
                .map(|t| cli_dx::expand_tilde(Path::new(t)));
            let target_is_dir = target_path.as_deref().is_some_and(Path::is_dir);
            let target_has_legacy_marker = target_path
                .as_deref()
                .is_some_and(|p| p.join(".kelson.json").is_file());
            let has_repo_cli_cache = cli_verbs::has_repo_cache(&cwd_dir);
            let target_matches_repo_branch = target
                .as_deref()
                .is_some_and(|t| cli_verbs::repo_cache_has_branch(&cwd_dir, t));
            let has_legacy_marker = cli_dx::load_project_marker().is_some();
            let target_is_legacy_dir = target_is_dir
                && against.is_none()
                && !stat
                && !target_matches_repo_branch
                && (target_has_legacy_marker || (!has_repo_cli_cache && has_legacy_marker));
            let use_legacy = ws.is_some()
                || target_is_legacy_dir
                || (target.is_none()
                    && against.is_none()
                    && !stat
                    && !has_repo_cli_cache
                    && has_legacy_marker);
            if use_legacy {
                let legacy_dir = if target_is_legacy_dir || (ws.is_some() && target_is_dir) {
                    target.map(PathBuf::from)
                } else {
                    dir
                };
                cli_dx::cmd_diff(cli_dx::SyncOptions {
                    dir: legacy_dir,
                    ws,
                    branch,
                    url,
                    data_dir: explicit_data_dir,
                    api_key,
                    dry_run: false,
                    delete: false,
                    message: None,
                })
                .await?;
            } else {
                cli_verbs::cmd_fast_diff(cli_verbs::FastDiffOptions {
                    dir,
                    target: target.or(branch),
                    against,
                    stat,
                    url,
                    data_dir: explicit_data_dir,
                    api_key,
                })
                .await?;
            }
            return Ok(());
        }
        Commands::Gc { storage, json } => {
            cli_dx::cmd_gc(resolve_gc_options_with_env(
                explicit_data_dir,
                storage,
                json,
                env_non_empty,
            ))
            .await?;
            return Ok(());
        }
        Commands::Audit {
            action: AuditAction::Verify { url, json },
        } => {
            cli_dx::cmd_audit_verify(cli_dx::AuditVerifyOptions {
                url,
                data_dir: explicit_data_dir,
                api_key,
                json,
            })
            .await?;
            return Ok(());
        }
        Commands::Setup {
            action: SetupAction::Firecracker { fc_paths, json },
        } => {
            let fc_bin = expand_opt_path(
                fc_paths
                    .fc_bin
                    .or_else(|| env_non_empty("KELSON_FC_BIN").map(PathBuf::from)),
            );
            let fc_kernel = expand_opt_path(
                fc_paths
                    .fc_kernel
                    .or_else(|| env_non_empty("KELSON_FC_KERNEL").map(PathBuf::from)),
            );
            let fc_rootfs = expand_opt_path(
                fc_paths
                    .fc_rootfs
                    .or_else(|| env_non_empty("KELSON_FC_ROOTFS").map(PathBuf::from)),
            );
            let ublkd_bin = expand_opt_path(
                fc_paths
                    .ublkd_bin
                    .or_else(|| env_non_empty("KELSON_UBLKD_BIN").map(PathBuf::from)),
            );
            cli_dx::cmd_setup_firecracker(cli_dx::SetupFirecrackerOptions {
                fc_bin,
                fc_kernel,
                fc_rootfs,
                ublkd_bin,
                json,
            })?;
            return Ok(());
        }
        Commands::Mcp {
            mcp_profile,
            action:
                Some(McpAction::Install {
                    client,
                    mcp_profile: sub_mcp_profile,
                    transport,
                    project,
                    url,
                    name,
                    api_key_env,
                    bin,
                    config_path,
                    with_skill,
                    dry_run,
                }),
        } => {
            let effective_profile_arg = sub_mcp_profile.or(mcp_profile);
            let explicit_profile = effective_profile_arg
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(mcp::McpProfile::parse)
                .transpose()?
                .map(|p| p.as_str().to_string());
            let transport_is_auto =
                transport.trim().is_empty() || transport.trim().eq_ignore_ascii_case("auto");
            let url_omitted = url.as_deref().is_none_or(|s| s.trim().is_empty());
            let client_for_skill = client.clone();
            let outcomes = mcp_install::run_install(&mcp_install::InstallOptions {
                client,
                transport,
                project,
                url,
                name,
                api_key_env,
                bin_path: bin,
                data_dir: explicit_data_dir.clone(),
                config_path,
                mcp_profile: explicit_profile.clone(),
                dry_run,
                uninstall: false,
            })?;
            print_mcp_install_outcomes(&outcomes);
            if with_skill {
                let skill_outcomes =
                    mcp_install::install_skills(&client_for_skill, project, dry_run, false)?;
                print_skill_install_outcomes(&skill_outcomes);
            }
            if !dry_run && outcomes.iter().any(|o| o.action != "skipped") {
                if explicit_profile.as_deref() == Some("legacy") {
                    println!(
                        "Kelson MCP ready (legacy 34-tool profile) — reload or restart your coding client to pick up the updated Kelson MCP configuration."
                    );
                } else {
                    println!(
                        "Kelson MCP ready (default 4-tool Code-Mode profile; pass --mcp-profile legacy for 34 tools) — reload or restart your coding client to pick up the updated Kelson MCP configuration."
                    );
                }
            }
            if !dry_run
                && transport_is_auto
                && url_omitted
                && outcomes
                    .iter()
                    .any(|o| o.transport == "http" && o.action != "skipped")
                && !cli_dx::is_local_daemon_running_for(explicit_data_dir.as_deref())
            {
                eprintln!(
                    "note: configured Streamable HTTP transport, but no local Kelson daemon is running. Start one with `kelson up`, or re-run with `--transport stdio` for daemonless mode."
                );
            }
            return Ok(());
        }
        Commands::Mcp {
            action:
                Some(McpAction::Uninstall {
                    client,
                    project,
                    name,
                    config_path,
                    with_skill,
                    dry_run,
                }),
            ..
        } => {
            let client_for_skill = client.clone();
            let outcomes = mcp_install::run_install(&mcp_install::InstallOptions {
                client,
                transport: "auto".to_string(),
                project,
                url: None,
                name,
                api_key_env: None,
                bin_path: None,
                data_dir: None,
                config_path,
                mcp_profile: None,
                dry_run,
                uninstall: true,
            })?;
            print_mcp_install_outcomes(&outcomes);
            if with_skill {
                let skill_outcomes =
                    mcp_install::install_skills(&client_for_skill, project, dry_run, true)?;
                print_skill_install_outcomes(&skill_outcomes);
            }
            return Ok(());
        }
        Commands::Shell {
            ws,
            branch,
            url,
            shell,
            no_commit,
        } => {
            let code = cli_dx::cmd_shell(cli_dx::ShellOptions {
                ws,
                branch,
                url,
                data_dir: explicit_data_dir,
                shell,
                api_key,
                commit: !no_commit,
            })
            .await?;
            if code != 0 {
                std::process::exit(code);
            }
            return Ok(());
        }
        _ => {}
    }

    let marker = cli_dx::load_project_marker();
    let is_long_lived = matches!(
        cli.command,
        Commands::Serve { .. }
            | Commands::Mcp {
                action: None | Some(McpAction::Stdio { .. }),
                ..
            }
    );
    let data_dir = if is_long_lived {
        cli_dx::resolve_data_dir(explicit_data_dir.as_deref(), None)?
    } else {
        cli_dx::resolve_data_dir(explicit_data_dir.as_deref(), marker.as_ref())?
    };

    // Transparently route `kelson ws` and `kelson exec` over HTTP when a live daemon or URL is active.
    match &cli.command {
        Commands::Ws { url, .. } => {
            if let Some(base_url) = cli_dx::resolve_daemon_url(
                url.as_deref(),
                explicit_data_dir.as_deref(),
                &data_dir,
                marker.as_ref(),
                api_key.as_deref(),
            )
            .await
            {
                let url_is_explicit = url.as_deref().is_some_and(|s| !s.trim().is_empty())
                    || env_non_empty("KELSON_URL").is_some();
                let eff_key = cli_dx::effective_api_key_for_url(
                    &base_url,
                    url_is_explicit,
                    api_key.as_deref(),
                );
                let Commands::Ws { action, .. } = cli.command else {
                    unreachable!()
                };
                handle_ws_http(&base_url, eff_key, action, marker.as_ref()).await?;
                return Ok(());
            }
        }
        Commands::Exec { url, .. } => {
            if let Some(base_url) = cli_dx::resolve_daemon_url(
                url.as_deref(),
                explicit_data_dir.as_deref(),
                &data_dir,
                marker.as_ref(),
                api_key.as_deref(),
            )
            .await
            {
                let url_is_explicit = url.as_deref().is_some_and(|s| !s.trim().is_empty())
                    || env_non_empty("KELSON_URL").is_some();
                let eff_key = cli_dx::effective_api_key_for_url(
                    &base_url,
                    url_is_explicit,
                    api_key.as_deref(),
                );
                let Commands::Exec {
                    ws,
                    branch,
                    cmd,
                    commit,
                    discard,
                    image,
                    vcpu,
                    gpu_count,
                    approved,
                    shm_size_mib,
                    stream,
                    args,
                    ..
                } = cli.command
                else {
                    unreachable!()
                };
                let resolved_image = image
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| marker.as_ref().and_then(|m| m.default_image.clone()));
                let command = resolve_exec_command(cmd, args)?;
                let exit_code = handle_exec_http(
                    &base_url,
                    eff_key,
                    resolve_ws_arg(ws, marker.as_ref())?,
                    resolve_branch_arg(branch, marker.as_ref()),
                    command,
                    commit,
                    discard,
                    resolved_image,
                    vcpu,
                    gpu_count,
                    approved,
                    shm_size_mib,
                    stream,
                )
                .await?;
                if exit_code != 0 {
                    std::process::exit(exit_code);
                }
                return Ok(());
            }
        }
        _ => {}
    }

    let server_flags = match &cli.command {
        Commands::Serve { server, .. } => server.clone(),
        _ => ServerFlags::default(),
    };
    let fc_bin = expand_opt_path(
        server_flags
            .fc_paths
            .fc_bin
            .or_else(|| env_non_empty("KELSON_FC_BIN").map(PathBuf::from)),
    );
    let fc_kernel = expand_opt_path(
        server_flags
            .fc_paths
            .fc_kernel
            .or_else(|| env_non_empty("KELSON_FC_KERNEL").map(PathBuf::from)),
    );
    let fc_rootfs = expand_opt_path(
        server_flags
            .fc_paths
            .fc_rootfs
            .or_else(|| env_non_empty("KELSON_FC_ROOTFS").map(PathBuf::from)),
    );
    let ublkd_bin = expand_opt_path(
        server_flags
            .fc_paths
            .ublkd_bin
            .or_else(|| env_non_empty("KELSON_UBLKD_BIN").map(PathBuf::from)),
    );
    let fc_work_dir = expand_opt_path(
        server_flags
            .fc_work_dir
            .or_else(|| env_non_empty("KELSON_FC_WORK_DIR").map(PathBuf::from)),
    );
    let fc_jailer_bin = expand_opt_path(
        server_flags
            .fc_jailer_bin
            .or_else(|| env_non_empty("KELSON_FC_JAILER_BIN").map(PathBuf::from)),
    );
    let fc_jailer_chroot_base = expand_opt_path(
        server_flags
            .fc_jailer_chroot_base
            .or_else(|| env_non_empty("KELSON_FC_JAILER_CHROOT_BASE").map(PathBuf::from)),
    );
    let s3_cache_dir = expand_opt_path(
        server_flags
            .storage
            .s3_cache_dir
            .or_else(|| env_non_empty("KELSON_S3_CACHE_DIR").map(PathBuf::from)),
    );
    let trusted_proxies = parse_csv_list(
        server_flags
            .trusted_proxies
            .or_else(|| env_non_empty("KELSON_TRUSTED_PROXIES")),
    );
    let compute_backend_raw = server_flags
        .compute_backend
        .or_else(|| env_non_empty("KELSON_COMPUTE_BACKEND"));
    let warm_lease_ms = server_flags
        .warm_lease_ms
        .or_else(|| env_parse("KELSON_WARM_LEASE_MS"))
        .unwrap_or(if is_long_lived { 10_000 } else { 0 });

    let resolved_compute_backend = match compute_backend_raw.as_deref().map(str::trim) {
        Some("auto") => Some(
            cli_dx::detect_best_backend(
                fc_bin.as_deref(),
                fc_kernel.as_deref(),
                fc_rootfs.as_deref(),
                ublkd_bin.as_deref(),
            )
            .to_string(),
        ),
        Some(other) => Some(cli_dx::normalize_compute_backend(other)),
        None => None,
    };

    let state = AppState::open_with_config_async(AppConfig {
        data_dir,
        pg_url: server_flags
            .storage
            .pg_url
            .or_else(|| env_non_empty("KELSON_PG_URL")),
        pg_pool_size: server_flags
            .storage
            .pg_pool_size
            .or_else(|| env_parse("KELSON_PG_POOL_SIZE")),
        s3_endpoint: server_flags
            .storage
            .s3_endpoint
            .or_else(|| env_non_empty("KELSON_S3_ENDPOINT")),
        s3_bucket: server_flags
            .storage
            .s3_bucket
            .or_else(|| env_non_empty("KELSON_S3_BUCKET")),
        s3_region: server_flags
            .storage
            .s3_region
            .or_else(|| env_non_empty("KELSON_S3_REGION")),
        s3_access_key: server_flags
            .storage
            .s3_access_key
            .or_else(|| env_non_empty("KELSON_S3_ACCESS_KEY")),
        s3_secret_key: server_flags
            .storage
            .s3_secret_key
            .or_else(|| env_non_empty("KELSON_S3_SECRET_KEY")),
        s3_session_token: server_flags
            .storage
            .s3_session_token
            .or_else(|| env_non_empty("KELSON_S3_SESSION_TOKEN")),
        s3_cache_dir,
        s3_cache_mb: server_flags
            .storage
            .s3_cache_mb
            .or_else(|| env_parse("KELSON_S3_CACHE_MB")),
        warm_lease_ms: Some(warm_lease_ms),
        compute_backend: resolved_compute_backend,
        docker_image: server_flags
            .docker_image
            .or_else(|| env_non_empty("KELSON_DOCKER_IMAGE")),
        fc_bin,
        fc_kernel,
        fc_rootfs,
        ublkd_bin,
        fc_slots: server_flags
            .fc_slots
            .or_else(|| env_parse("KELSON_FC_SLOTS")),
        fc_vcpu_count: server_flags.fc_vcpu.or_else(|| env_parse("KELSON_FC_VCPU")),
        fc_mem_mib: server_flags
            .fc_mem_mib
            .or_else(|| env_parse("KELSON_FC_MEM_MIB")),
        fc_vol_size_mb: server_flags
            .fc_vol_size_mb
            .or_else(|| env_parse("KELSON_FC_VOL_SIZE_MB")),
        fc_work_dir,
        fc_prefetch_bytes: server_flags
            .fc_prefetch_bytes
            .or_else(|| env_parse("KELSON_FC_PREFETCH_BYTES")),
        fc_max_dirty_bytes: server_flags
            .fc_max_dirty_bytes
            .or_else(|| env_parse("KELSON_FC_MAX_DIRTY_BYTES")),
        fc_jailer_bin,
        fc_jailer_uid: server_flags
            .fc_jailer_uid
            .or_else(|| env_parse("KELSON_FC_JAILER_UID")),
        fc_jailer_gid: server_flags
            .fc_jailer_gid
            .or_else(|| env_parse("KELSON_FC_JAILER_GID")),
        fc_jailer_chroot_base,
        egress_idle_timeout_sec: server_flags
            .egress_idle_timeout_sec
            .or_else(|| env_parse("KELSON_EGRESS_IDLE_TIMEOUT_SEC")),
        egress_max_tunnel_sec: server_flags
            .egress_max_tunnel_sec
            .or_else(|| env_parse("KELSON_EGRESS_MAX_TUNNEL_SEC")),
        api_key,
        manual_attach_ttl_sec: server_flags
            .manual_attach_ttl_sec
            .or_else(|| env_parse("KELSON_MANUAL_ATTACH_TTL_SEC")),
        preview_domain: server_flags
            .preview_domain
            .or_else(|| env_non_empty("KELSON_PREVIEW_DOMAIN")),
        trusted_proxies,
        allow_insecure_no_auth: server_flags.allow_insecure_no_auth,
    })
    .await?;

    match cli.command {
        Commands::Ws { action, .. } => handle_ws(&state, action, marker.as_ref())?,
        Commands::Exec {
            ws,
            branch,
            cmd,
            commit,
            discard,
            image,
            vcpu,
            gpu_count,
            approved,
            shm_size_mib,
            stream,
            args,
            ..
        } => {
            let should_commit = resolve_exec_commit(commit, discard)?;
            let command = resolve_exec_command(cmd, args)?;
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker.as_ref())?);
            let branch_name = BranchName::new(resolve_branch_arg(branch, marker.as_ref()));
            let resolved_image = image
                .filter(|s| !s.trim().is_empty())
                .or_else(|| marker.as_ref().and_then(|m| m.default_image.clone()));
            let mut spec = ComputeSpec::small_cpu();
            spec.egress_hook_context = Some(ws_id.0.clone());
            if let Some(ref img) = resolved_image {
                spec.image = img.clone();
            }
            if let Some(c) = vcpu {
                spec.vcpu = c;
            }
            if let Some(gc) = gpu_count {
                if gc == 0 {
                    bail!("--gpu-count must be at least 1");
                }
                spec.gpu = Some(GpuSpec {
                    gpu_type: "nvidia".to_string(),
                    count: gc,
                });
                spec.approval_required = true;
            }
            if spec.approval_required && !approved {
                bail!(
                    "approval_required: GPU compute attach requires explicit approval (pass --approved)"
                );
            }
            if let Some(shm) = shm_size_mib {
                spec.shm_size_mib = Some(shm);
            }
            let att = state
                .compute
                .attach(&ws_id, &branch_name, spec, approved)
                .await?;
            let exec_spec = ExecSpec {
                command,
                cwd: None,
                env: BTreeMap::new(),
                inherit_env: false,
                timeout_ms: None,
            };
            let detailed = if stream {
                let (chunk_tx, mut chunk_rx) =
                    tokio::sync::mpsc::channel::<kelson_compute::ExecChunk>(256);
                let printer = tokio::spawn(async move {
                    while let Some(chunk) = chunk_rx.recv().await {
                        match chunk.stream {
                            kelson_compute::ExecStream::Stdout => {
                                let _ = std::io::stdout().write_all(&chunk.data);
                                let _ = std::io::stdout().flush();
                            }
                            kelson_compute::ExecStream::Stderr => {
                                let _ = std::io::stderr().write_all(&chunk.data);
                                let _ = std::io::stderr().flush();
                            }
                        }
                    }
                });
                let res = state
                    .compute
                    .exec_stream(&att.attachment_id, exec_spec, chunk_tx)
                    .await?;
                let _ = printer.await;
                res
            } else {
                state
                    .compute
                    .exec_detailed(&att.attachment_id, exec_spec)
                    .await?
            };
            let exit_code = match detailed.status {
                kelson_compute::ExecStatus::Exited(code) => code,
                kelson_compute::ExecStatus::Timeout => 124,
                kelson_compute::ExecStatus::SpawnError(ref msg) => {
                    eprintln!("{msg}");
                    127
                }
            };
            let staged = state.compute.staged_diff(&att.attachment_id).await?;
            if stream {
                eprintln!("attach_ms={:.2} exit_code={exit_code}", att.attach_ms);
            } else {
                println!("attach_ms={:.2} exit_code={exit_code}", att.attach_ms);
                for chunk in &detailed.chunks {
                    let text = String::from_utf8_lossy(&chunk.data);
                    match chunk.stream {
                        kelson_compute::ExecStream::Stdout => print!("{text}"),
                        kelson_compute::ExecStream::Stderr => eprint!("{text}"),
                    }
                }
            }
            cli_dx::maybe_print_docker_exit_127_hint(
                exit_code,
                state.compute.backend_name() == "docker",
                resolved_image.as_deref(),
            );
            if !should_commit && !staged.unified_diff.is_empty() {
                println!("--- staged diff ---\n{}", staged.unified_diff);
            }
            if should_commit {
                if let Some(cr) = state
                    .compute
                    .commit_staged_if_dirty(&att.attachment_id, "cli exec commit")
                    .await?
                {
                    println!(
                        "committed={} h1_ms={:.2} h2_ms={:.2}",
                        cr.commit.id.short(),
                        cr.metrics.handoff_h1_ms,
                        cr.metrics.handoff_h2_ms
                    );
                }
            } else {
                state.compute.discard_staged(&att.attachment_id).await?;
                println!("staged changes discarded (including Bash edits)");
            }
            state.compute.release(&att.attachment_id).await?;
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
        }
        Commands::Ext4 { action } => match action {
            Ext4Action::Export {
                ws,
                branch,
                out,
                at,
            } => {
                let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker.as_ref())?);
                let branch_name = BranchName::new(resolve_branch_arg(branch, marker.as_ref()));
                let ver = match at {
                    Some(v) => VersionId::new(v),
                    None => state.ws_store.head(&ws_id, &branch_name)?,
                };
                let tree = state.ws_store.load_tree_at(&ws_id, &ver)?;
                let out_path = cli_dx::expand_tilde(&out);
                let report = synthesize_ext4(state.ws_store.cas(), &tree, &out_path)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            Ext4Action::Inspect { img, read } => {
                let img_path = cli_dx::expand_tilde(&img);
                if let Some(p) = read {
                    let bytes = read_file_from_ext4(&img_path, &p)?;
                    print!("{}", String::from_utf8_lossy(&bytes));
                } else {
                    let idx = build_sidecar_index(&img_path)?;
                    println!("{}", serde_json::to_string_pretty(&idx)?);
                }
            }
        },
        Commands::ShowPlan { ws, mode } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker.as_ref())?);
            let ver = state.ws_store.head(&ws_id, &BranchName::main_branch())?;
            if mode == "gpu" {
                let plan = GpuLeaseAdvisor::build_gpu_plan(
                    &ws_id,
                    &ver,
                    "0000:41:00.0",
                    "/run/kelson/vhost-blk-gpu0.sock",
                );
                println!("{}", serde_json::to_string_pretty(&plan)?);
            } else {
                let fc = FirecrackerUblkBackend::default();
                let plan = fc.build_launch_plan(
                    &ws_id,
                    &ver,
                    &ComputeSpec::small_cpu(),
                    "/dev/ublkb0",
                    "kelson-ns-0",
                    "/run/kelson/vsock-0.sock",
                )?;
                println!("{}", serde_json::to_string_pretty(&plan)?);
            }
        }
        Commands::Serve { addr, port, server } => {
            let (addr, _) = resolve_addr_arg(addr, port);
            if !state.auth_enabled() && !server.allow_insecure_no_auth {
                let host = addr
                    .rsplit_once(':')
                    .map(|(h, _)| h.trim_matches(|c| c == '[' || c == ']'))
                    .unwrap_or(addr.as_str());
                let is_loopback = host.eq_ignore_ascii_case("localhost")
                    || host
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback());
                if !is_loopback {
                    bail!(
                        "refusing to bind non-loopback address '{addr}' without --api-key / KELSON_API_KEY (pass --allow-insecure-no-auth to override)"
                    );
                }
            }
            let mcp_profile = mcp::McpProfile::resolve(server.mcp_profile.as_deref())?;
            let e2b_compat = server.e2b_compat || env_bool("KELSON_E2B_COMPAT");
            state.start_background_tasks();
            let listener = tokio::net::TcpListener::bind(&addr).await?;
            let bound_addr = listener.local_addr()?;
            state.set_bound_port(bound_addr.port());
            let shutdown_ct = CancellationToken::new();
            eprintln!(
                "kelson HTTP server listening on http://{bound_addr} (mcp=http://{bound_addr}/mcp, mcp_profile={}, e2b_compat={}, kvm={}, head_store={}, tx_store={}, object_store={}, compute_backend={}, warm_lease_ms={}, auth={})",
                mcp_profile.as_str(),
                e2b_compat,
                kelson_compute::has_kvm(),
                state.ws_store.head_store_name(),
                state.tx_store_backend(),
                state.object_store_kind,
                state.compute.backend_name(),
                state.leases.default_ttl_ms(),
                state.auth_enabled()
            );
            let ct_for_signal = shutdown_ct.clone();
            let http_cfg = http::HttpConfig {
                mcp_profile,
                e2b_compat,
            };
            axum::serve(
                listener,
                http::router_with_config(state.clone(), shutdown_ct, http_cfg)
                    .into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                shutdown_signal().await;
                ct_for_signal.cancel();
            })
            .await?;
            state.shutdown().await;
        }
        Commands::Mcp {
            mcp_profile,
            action: None,
        } => {
            let profile = mcp::McpProfile::resolve(mcp_profile.as_deref())?;
            mcp::serve_mcp_stdio_with_profile(state, profile).await?;
        }
        Commands::Mcp {
            mcp_profile,
            action:
                Some(McpAction::Stdio {
                    mcp_profile: sub_mcp_profile,
                }),
        } => {
            let effective_profile = sub_mcp_profile.or(mcp_profile);
            let profile = mcp::McpProfile::resolve(effective_profile.as_deref())?;
            mcp::serve_mcp_stdio_with_profile(state, profile).await?;
        }
        Commands::Run { .. }
        | Commands::Fork { .. }
        | Commands::Apply { .. }
        | Commands::Rollback { .. }
        | Commands::Receipt { .. }
        | Commands::Bench
        | Commands::Demo { .. }
        | Commands::DemoConsistency
        | Commands::Openapi { .. }
        | Commands::Up { .. }
        | Commands::Down
        | Commands::Status { .. }
        | Commands::Doctor { .. }
        | Commands::Init { .. }
        | Commands::Pull { .. }
        | Commands::Push { .. }
        | Commands::Diff { .. }
        | Commands::Gc { .. }
        | Commands::Audit { .. }
        | Commands::Setup { .. }
        | Commands::Mcp { .. }
        | Commands::Shell { .. } => unreachable!(),
    }

    Ok(())
}

fn print_mcp_install_outcomes(outcomes: &[mcp_install::InstallOutcome]) {
    if outcomes.is_empty() {
        println!(
            "No MCP clients detected automatically (checked config directories and PATH).\n\
             Install explicitly for your client:\n\
             \x20 kelson mcp install claude-code --with-skill\n\
             \x20 kelson mcp install codex --with-skill\n\
             \x20 kelson mcp install grok-build --with-skill\n\
             \x20 kelson mcp install grok-build-desktop --with-skill   # alias: cursor\n\
             \x20 kelson mcp install antigravity --with-skill          # alias: agy\n\
             \x20 kelson mcp install gemini-cli --with-skill\n\
             \x20 kelson mcp install vscode\n\
             \x20 kelson mcp install zed"
        );
        return;
    }
    for o in outcomes {
        let mode = if o.dry_run { " [dry-run]" } else { "" };
        let transport_tag = if o.transport.is_empty() {
            String::new()
        } else {
            format!(" ({})", o.transport)
        };
        println!(
            "{:<18} {:<10}{}{} -> {}",
            o.client, o.action, transport_tag, mode, o.config_path
        );
        if let Some(ref bak) = o.backup_path {
            println!("  backup: {bak}");
        }
        for w in &o.warnings {
            println!("  warning: {w}");
        }
        if let Some(ref preview) = o.preview {
            println!("{preview}");
        }
    }
}

fn print_skill_install_outcomes(outcomes: &[mcp_install::SkillInstallOutcome]) {
    for o in outcomes {
        let mode = if o.dry_run { " [dry-run]" } else { "" };
        println!(
            "{:<18} {:<10} (skill: {}){} -> {}",
            "skill",
            o.action,
            o.clients.join(", "),
            mode,
            o.path
        );
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

fn build_http_client(timeout_secs: u64) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

async fn send_http(
    req: reqwest::RequestBuilder,
    base: &str,
    ctx: &str,
) -> Result<reqwest::Response> {
    req.send()
        .await
        .map_err(|e| cli_dx::format_reqwest_error(e, base, ctx))
}

async fn check_http_json(resp: reqwest::Response, base: &str, ctx: &str) -> Result<Value> {
    if !resp.status().is_success() {
        let st = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(cli_dx::format_http_status_error(st, &text, base, ctx));
    }
    Ok(resp.json::<Value>().await?)
}

async fn handle_ws_http(
    base_url: &str,
    api_key: Option<&str>,
    action: WsAction,
    marker: Option<&cli_dx::ProjectMarker>,
) -> Result<()> {
    let base = base_url.trim_end_matches('/');
    let client = build_http_client(120)?;
    let auth = |req: reqwest::RequestBuilder| -> reqwest::RequestBuilder {
        match api_key {
            Some(k) => req.bearer_auth(k),
            None => req,
        }
    };

    match action {
        WsAction::Create { id } => {
            let resp = send_http(
                auth(
                    client
                        .post(format!("{base}/workspaces"))
                        .json(&serde_json::json!({ "workspace_id": id })),
                ),
                base,
                "create workspace",
            )
            .await?;
            let body = check_http_json(resp, base, "create workspace").await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        WsAction::ListAll => {
            let resp = send_http(
                auth(client.get(format!("{base}/workspaces"))),
                base,
                "list workspaces",
            )
            .await?;
            let body = check_http_json(resp, base, "list workspaces").await?;
            let list = body.get("workspaces").unwrap_or(&body);
            println!("{}", serde_json::to_string_pretty(list)?);
        }
        WsAction::Delete { ws, ws_pos } => {
            let ws_s = resolve_ws_arg(ws.or(ws_pos), marker)?;
            let ws_enc = cli_dx::urlencode_component(&ws_s);
            let resp = send_http(
                auth(client.delete(format!("{base}/workspaces/{ws_enc}"))),
                base,
                "delete workspace",
            )
            .await?;
            let body = check_http_json(resp, base, "delete workspace").await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        WsAction::Rollback {
            ws,
            branch,
            target,
            expected_head,
        } => {
            let ws_s = resolve_ws_arg(ws, marker)?;
            let br_s = resolve_branch_arg(branch, marker);
            cli_dx::cmd_ws_rollback(
                base,
                api_key,
                &ws_s,
                &br_s,
                &target,
                expected_head.as_deref(),
            )
            .await?;
        }
        WsAction::Read {
            ws,
            path,
            path_pos,
            branch,
            at,
        } => {
            let ws_s = resolve_ws_arg(ws, marker)?;
            let br_s = resolve_branch_arg(branch, marker);
            let path = resolve_required_arg(path, path_pos, "path")?;
            let ws_enc = cli_dx::urlencode_component(&ws_s);
            let mut url = format!(
                "{base}/workspaces/{ws_enc}/file?path={}&branch={}",
                cli_dx::urlencode_component(&path),
                cli_dx::urlencode_component(&br_s),
            );
            if let Some(ref v) = at {
                url.push_str(&format!("&at={}", cli_dx::urlencode_component(v)));
            }
            let resp = send_http(auth(client.get(url)), base, "read file").await?;
            let body = check_http_json(resp, base, "read file").await?;
            print!("{}", body["content"].as_str().unwrap_or_default());
        }
        WsAction::Write {
            ws,
            path,
            path_pos,
            content,
            branch,
            msg,
        } => {
            let ws_s = resolve_ws_arg(ws, marker)?;
            let br_s = resolve_branch_arg(branch, marker);
            let path = resolve_required_arg(path, path_pos, "path")?;
            let ws_enc = cli_dx::urlencode_component(&ws_s);
            let req = WriteFileRequest {
                path,
                content,
                branch: Some(br_s),
                message: Some(msg),
                executable: None,
            };
            let resp = send_http(
                auth(
                    client
                        .put(format!("{base}/workspaces/{ws_enc}/file"))
                        .json(&req),
                ),
                base,
                "write file",
            )
            .await?;
            let body = check_http_json(resp, base, "write file").await?;
            println!("{}", body["commit"].as_str().unwrap_or_default());
        }
        WsAction::Edit {
            ws,
            path,
            path_pos,
            old,
            new,
            branch,
        } => {
            let ws_s = resolve_ws_arg(ws, marker)?;
            let br_s = resolve_branch_arg(branch, marker);
            let path = resolve_required_arg(path, path_pos, "path")?;
            let ws_enc = cli_dx::urlencode_component(&ws_s);
            let req = EditFileRequest {
                path,
                edits: vec![TextEditDto {
                    old_text: old,
                    new_text: new,
                }],
                branch: Some(br_s),
                message: Some("cli edit".to_string()),
            };
            let resp = send_http(
                auth(
                    client
                        .post(format!("{base}/workspaces/{ws_enc}/edit"))
                        .json(&req),
                ),
                base,
                "edit file",
            )
            .await?;
            let body = check_http_json(resp, base, "edit file").await?;
            println!("{}", body["commit"].as_str().unwrap_or_default());
        }
        WsAction::List {
            ws,
            dir,
            dir_pos,
            branch,
            at,
        } => {
            let ws_s = resolve_ws_arg(ws, marker)?;
            let br_s = resolve_branch_arg(branch, marker);
            let dir = dir.or(dir_pos).unwrap_or_default();
            let ws_enc = cli_dx::urlencode_component(&ws_s);
            let mut url = format!(
                "{base}/workspaces/{ws_enc}/list?dir={}&branch={}&recursive=true",
                cli_dx::urlencode_component(&dir),
                cli_dx::urlencode_component(&br_s),
            );
            if let Some(ref v) = at {
                url.push_str(&format!("&at={}", cli_dx::urlencode_component(v)));
            }
            let resp = send_http(auth(client.get(url)), base, "list files").await?;
            let body = check_http_json(resp, base, "list files").await?;
            let files = body
                .as_array()
                .or_else(|| body.get("files").and_then(Value::as_array));
            if let Some(files) = files {
                for f in files {
                    if let Some(p) = f.as_str() {
                        println!("{p}");
                    }
                }
            }
        }
        WsAction::Glob {
            ws,
            pattern,
            pattern_pos,
            branch,
        } => {
            let ws_s = resolve_ws_arg(ws, marker)?;
            let br_s = resolve_branch_arg(branch, marker);
            let pattern = resolve_required_arg(pattern, pattern_pos, "pattern")?;
            let ws_enc = cli_dx::urlencode_component(&ws_s);
            let url = format!(
                "{base}/workspaces/{ws_enc}/glob?pattern={}&branch={}",
                cli_dx::urlencode_component(&pattern),
                cli_dx::urlencode_component(&br_s),
            );
            let resp = send_http(auth(client.get(url)), base, "glob files").await?;
            let body = check_http_json(resp, base, "glob files").await?;
            if let Some(matches) = body["matches"].as_array() {
                for m in matches {
                    if let Some(p) = m.as_str() {
                        println!("{p}");
                    }
                }
            }
        }
        WsAction::Grep {
            ws,
            pattern,
            pattern_pos,
            branch,
            smart_case,
        } => {
            let ws_s = resolve_ws_arg(ws, marker)?;
            let br_s = resolve_branch_arg(branch, marker);
            let pattern = resolve_required_arg(pattern, pattern_pos, "pattern")?;
            let ws_enc = cli_dx::urlencode_component(&ws_s);
            let req = GrepRequest {
                pattern,
                branch: Some(br_s),
                at: None,
                paths: None,
                max_matches: None,
                smart_case: Some(smart_case),
                case_insensitive: None,
            };
            let resp = send_http(
                auth(
                    client
                        .post(format!("{base}/workspaces/{ws_enc}/grep"))
                        .json(&req),
                ),
                base,
                "grep files",
            )
            .await?;
            let body = check_http_json(resp, base, "grep files").await?;
            if let Some(matches) = body["matches"].as_array() {
                for m in matches {
                    println!(
                        "{}:{}:{}",
                        m["path"].as_str().unwrap_or_default(),
                        m["line"].as_u64().unwrap_or(0),
                        m["text"].as_str().unwrap_or_default()
                    );
                }
            }
        }
        WsAction::Diff { ws, from, to } => {
            let ws_s = resolve_ws_arg(ws, marker)?;
            let ws_enc = cli_dx::urlencode_component(&ws_s);
            let url = format!(
                "{base}/workspaces/{ws_enc}/diff?from={}&to={}",
                cli_dx::urlencode_component(&from),
                cli_dx::urlencode_component(&to),
            );
            let resp = send_http(auth(client.get(url)), base, "diff commits").await?;
            let body = check_http_json(resp, base, "diff commits").await?;
            print!("{}", body["unified_diff"].as_str().unwrap_or_default());
        }
        WsAction::Fork {
            ws,
            source_branch,
            as_of,
            branch,
        } => {
            let ws_s = resolve_ws_arg(ws, marker)?;
            let src_br = resolve_branch_arg(source_branch, marker);
            let ws_enc = cli_dx::urlencode_component(&ws_s);
            let payload = serde_json::json!({
                "branch": src_br,
                "as_of": as_of,
                "new_branch": branch,
            });
            let resp = send_http(
                auth(
                    client
                        .post(format!("{base}/workspaces/{ws_enc}/fork"))
                        .json(&payload),
                ),
                base,
                "fork workspace",
            )
            .await?;
            let body = check_http_json(resp, base, "fork workspace").await?;
            if branch.is_some() {
                println!("{}", serde_json::to_string_pretty(&body)?);
            } else {
                println!(
                    "workspace_id={} head={}",
                    body["workspace_id"].as_str().unwrap_or_default(),
                    body["head"].as_str().unwrap_or_default()
                );
            }
        }
        WsAction::Fanout {
            ws,
            source_branch,
            count,
            prefix,
            as_of,
        } => {
            let ws_s = resolve_ws_arg(ws, marker)?;
            let src_br = resolve_branch_arg(source_branch, marker);
            let ws_enc = cli_dx::urlencode_component(&ws_s);
            let req = FanoutBranchesRequest {
                source_branch: Some(src_br),
                count,
                prefix,
                as_of,
            };
            let resp = send_http(
                auth(
                    client
                        .post(format!("{base}/workspaces/{ws_enc}/fanout"))
                        .json(&req),
                ),
                base,
                "fanout branches",
            )
            .await?;
            let body = check_http_json(resp, base, "fanout branches").await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        WsAction::Compare {
            ws,
            base: base_br,
            head,
        } => {
            let ws_s = resolve_ws_arg(ws, marker)?;
            let ws_enc = cli_dx::urlencode_component(&ws_s);
            let url = format!(
                "{base}/workspaces/{ws_enc}/compare?base={}&head={}",
                cli_dx::urlencode_component(&base_br),
                cli_dx::urlencode_component(&head),
            );
            let resp = send_http(auth(client.get(url)), base, "compare branches").await?;
            let body = check_http_json(resp, base, "compare branches").await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        WsAction::Policy { ws, set_scratch } => {
            let ws_s = resolve_ws_arg(ws, marker)?;
            let ws_enc = cli_dx::urlencode_component(&ws_s);
            let resp = if let Some(csv) = set_scratch {
                let scratch_prefixes = parse_csv_list(Some(csv));
                let req = UpdateWorkspacePolicyRequest { scratch_prefixes };
                send_http(
                    auth(
                        client
                            .patch(format!("{base}/workspaces/{ws_enc}/policy"))
                            .json(&req),
                    ),
                    base,
                    "update workspace policy",
                )
                .await?
            } else {
                send_http(
                    auth(client.get(format!("{base}/workspaces/{ws_enc}/policy"))),
                    base,
                    "get workspace policy",
                )
                .await?
            };
            let body = check_http_json(resp, base, "workspace policy").await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        WsAction::Merge {
            ws,
            base: base_ver,
            ours,
            theirs,
        } => {
            let ws_s = resolve_ws_arg(ws, marker)?;
            let ws_enc = cli_dx::urlencode_component(&ws_s);
            let req = MergeRequest {
                base: base_ver.filter(|s| !s.trim().is_empty()),
                ours,
                theirs,
            };
            let resp = send_http(
                auth(
                    client
                        .post(format!("{base}/workspaces/{ws_enc}/merge"))
                        .json(&req),
                ),
                base,
                "merge branches",
            )
            .await?;
            let body = check_http_json(resp, base, "merge branches").await?;
            let commit_id = body["commit"].as_str().unwrap_or_default();
            let short: String = commit_id.chars().take(12).collect();
            let clean = body["clean"].as_bool().unwrap_or(false);
            let conflicts = body["conflicts"].as_array().map(Vec::len).unwrap_or(0);
            println!("commit={short} clean={clean} conflicts={conflicts}");
        }
        WsAction::Branches { ws } => {
            let ws_s = resolve_ws_arg(ws, marker)?;
            let ws_enc = cli_dx::urlencode_component(&ws_s);
            let resp = send_http(
                auth(client.get(format!("{base}/workspaces/{ws_enc}/branches"))),
                base,
                "list branches",
            )
            .await?;
            let body = check_http_json(resp, base, "list branches").await?;
            println!("{}", serde_json::to_string_pretty(&body["branches"])?);
        }
        WsAction::Log { ws, branch, limit } => {
            let ws_s = resolve_ws_arg(ws, marker)?;
            let br_s = resolve_branch_arg(branch, marker);
            let ws_enc = cli_dx::urlencode_component(&ws_s);
            let url = format!(
                "{base}/workspaces/{ws_enc}/log?branch={}&limit={limit}",
                cli_dx::urlencode_component(&br_s),
            );
            let resp = send_http(auth(client.get(url)), base, "commit log").await?;
            let body = check_http_json(resp, base, "commit log").await?;
            println!("{}", serde_json::to_string_pretty(&body["commits"])?);
        }
        WsAction::Import {
            ws,
            branch,
            file,
            msg,
        } => {
            let ws_s = resolve_ws_arg(ws, marker)?;
            let br_s = resolve_branch_arg(branch, marker);
            let ws_enc = cli_dx::urlencode_component(&ws_s);
            let file_path = cli_dx::expand_tilde(&file);
            let bytes = std::fs::read(&file_path)?;
            let url = format!(
                "{base}/workspaces/{ws_enc}/import?branch={}&message={}",
                cli_dx::urlencode_component(&br_s),
                cli_dx::urlencode_component(&msg),
            );
            let resp = send_http(
                auth(
                    client
                        .post(url)
                        .header("content-type", "application/octet-stream")
                        .body(bytes),
                ),
                base,
                "import archive",
            )
            .await?;
            let body = check_http_json(resp, base, "import archive").await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        WsAction::Export {
            ws,
            branch,
            at,
            out,
            format,
        } => {
            let ws_s = resolve_ws_arg(ws, marker)?;
            let br_s = resolve_branch_arg(branch, marker);
            let ws_enc = cli_dx::urlencode_component(&ws_s);
            let mut url = format!(
                "{base}/workspaces/{ws_enc}/export?branch={}&format={}",
                cli_dx::urlencode_component(&br_s),
                cli_dx::urlencode_component(&format),
            );
            if let Some(ref v) = at {
                url.push_str(&format!("&at={}", cli_dx::urlencode_component(v)));
            }
            let resp = send_http(auth(client.get(url)), base, "export archive").await?;
            if !resp.status().is_success() {
                let st = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                return Err(cli_dx::format_http_status_error(
                    st,
                    &txt,
                    base,
                    "export archive",
                ));
            }
            let bytes = resp.bytes().await?;
            let out_path = cli_dx::expand_tilde(&out);
            if let Some(parent) = out_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&out_path, &bytes)?;
            println!("exported {} bytes to {}", bytes.len(), out_path.display());
        }
    }
    Ok(())
}

fn resolve_exec_commit(commit_flag: Option<bool>, discard_flag: bool) -> Result<bool> {
    if commit_flag.is_some() && discard_flag {
        bail!("--commit and --discard cannot be used together");
    }
    if discard_flag {
        return Ok(false);
    }
    Ok(commit_flag.unwrap_or(true))
}

fn resolve_exec_exit_code(status: &str, exit_code: Option<i32>, error: Option<&str>) -> i32 {
    if status == "timeout" {
        return 124;
    }
    if (status == "error" || error.is_some_and(|e| !e.is_empty())) && exit_code == Some(0) {
        return 1;
    }
    if let Some(code) = exit_code {
        return code;
    }
    if status == "exited" {
        return 0;
    }
    if status == "spawn_error"
        && error.is_some_and(|e| e.to_ascii_lowercase().contains("not found"))
    {
        return 127;
    }
    1
}

#[allow(clippy::too_many_arguments)]
fn build_compute_exec_request(
    ws: String,
    branch: String,
    cmd: ExecCommand,
    should_commit: bool,
    image: Option<String>,
    vcpu: Option<u32>,
    gpu_count: Option<u32>,
    approved: bool,
    shm_size_mib: Option<u32>,
) -> ComputeExecRequest {
    let (command, argv) = match cmd {
        ExecCommand::Shell(s) => (Some(s), None),
        ExecCommand::Argv(a) => (None, Some(a)),
    };
    let spec_hint = gpu_count.map(|_| "gpu".to_string());
    ComputeExecRequest {
        workspace_id: ws,
        branch: Some(branch),
        command,
        argv,
        commit: Some(should_commit),
        image,
        vcpu,
        spec_hint,
        gpu_count,
        approved: approved.then_some(true),
        shm_size_mib,
        ..Default::default()
    }
}

async fn maybe_print_http_docker_hint(
    base: &str,
    api_key: Option<&str>,
    exit_code: i32,
    is_spawn_error: bool,
    req_image: Option<&str>,
) {
    if exit_code != 127 && !is_spawn_error {
        return;
    }
    let (daemon_is_docker, daemon_image) = cli_dx::resolve_server_docker_info(base, api_key).await;
    let hint_image = req_image.map(str::to_string).or(daemon_image);
    cli_dx::maybe_print_docker_exit_127_hint(127, daemon_is_docker, hint_image.as_deref());
}

fn should_use_warm_exec_endpoint(
    should_commit: bool,
    vcpu: Option<u32>,
    has_image: bool,
    has_gpu_count: bool,
    has_shm_size: bool,
) -> bool {
    should_commit || vcpu.is_some() || has_image || has_gpu_count || has_shm_size
}

#[allow(clippy::too_many_arguments)]
async fn handle_exec_http(
    base_url: &str,
    api_key: Option<&str>,
    ws: String,
    branch: String,
    cmd: ExecCommand,
    commit: Option<bool>,
    discard: bool,
    image: Option<String>,
    vcpu: Option<u32>,
    gpu_count: Option<u32>,
    approved: bool,
    shm_size_mib: Option<u32>,
    stream: bool,
) -> Result<i32> {
    let should_commit = resolve_exec_commit(commit, discard)?;
    let base = base_url.trim_end_matches('/');
    let req_image = image.clone();
    let client = build_http_client(600)?;
    let auth = |req: reqwest::RequestBuilder| -> reqwest::RequestBuilder {
        match api_key {
            Some(k) => req.bearer_auth(k),
            None => req,
        }
    };

    if stream {
        let req = build_compute_exec_request(
            ws,
            branch,
            cmd,
            should_commit,
            image,
            vcpu,
            gpu_count,
            approved,
            shm_size_mib,
        );
        let mut resp = send_http(
            auth(
                client
                    .post(format!("{base}/compute/exec/stream"))
                    .header("accept", "text/event-stream")
                    .json(&req),
            ),
            base,
            "compute exec stream",
        )
        .await?;
        if !resp.status().is_success() {
            let st = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            return Err(cli_dx::format_http_status_error(
                st,
                &txt,
                base,
                "compute exec stream",
            ));
        }

        let mut buf = String::new();
        let mut current_event = String::new();
        let mut data_lines: Vec<String> = Vec::new();
        let mut exit_code: i32 = 1;
        let mut saw_exit = false;
        let mut is_spawn_error = false;
        let mut attach_ms: f64 = 0.0;
        let mut committed_version: Option<String> = None;
        let mut h1_ms: Option<f64> = None;
        let mut h2_ms: Option<f64> = None;

        let mut handle_sse_block = |ev: &str, data: &str| {
            let Ok(v) = serde_json::from_str::<Value>(data) else {
                return;
            };
            match ev {
                "start" => {
                    attach_ms = v["attach_ms"].as_f64().unwrap_or(0.0);
                }
                "stdout" => {
                    if let Some(b64) = v["data_b64"].as_str()
                        && let Ok(bytes) = BASE64.decode(b64.as_bytes())
                    {
                        let _ = std::io::stdout().write_all(&bytes);
                        let _ = std::io::stdout().flush();
                    } else if let Some(text) = v["text"].as_str() {
                        print!("{text}");
                        let _ = std::io::stdout().flush();
                    }
                }
                "stderr" => {
                    if let Some(b64) = v["data_b64"].as_str()
                        && let Ok(bytes) = BASE64.decode(b64.as_bytes())
                    {
                        let _ = std::io::stderr().write_all(&bytes);
                        let _ = std::io::stderr().flush();
                    } else if let Some(text) = v["text"].as_str() {
                        eprint!("{text}");
                        let _ = std::io::stderr().flush();
                    }
                }
                "exit" => {
                    saw_exit = true;
                    let status = v["status"].as_str().unwrap_or("exited");
                    let err_msg = v["error"].as_str().filter(|s| !s.is_empty());
                    is_spawn_error = status == "spawn_error";
                    exit_code = resolve_exec_exit_code(
                        status,
                        v["exit_code"].as_i64().map(|n| n as i32),
                        err_msg,
                    );
                    if let Some(err_msg) = err_msg {
                        eprintln!("{err_msg}");
                    }
                    if let Some(ver) = v["committed_version"].as_str() {
                        committed_version = Some(ver.to_string());
                    }
                    h1_ms = v["handoff_h1_ms"].as_f64();
                    h2_ms = v["handoff_h2_ms"].as_f64();
                    if let Some(a) = v["attach_ms"].as_f64() {
                        attach_ms = a;
                    }
                }
                _ => {}
            }
        };

        while let Some(chunk) = resp.chunk().await? {
            buf.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(nl) = buf.find('\n') {
                let mut line = buf[..nl].to_string();
                buf.drain(..=nl);
                if line.ends_with('\r') {
                    line.pop();
                }
                if line.is_empty() {
                    if !data_lines.is_empty() {
                        let joined = data_lines.join("\n");
                        handle_sse_block(current_event.as_str(), &joined);
                        data_lines.clear();
                    }
                    current_event.clear();
                } else if let Some(rest) = line.strip_prefix("event:") {
                    current_event = rest.trim().to_string();
                } else if let Some(rest) = line.strip_prefix("data:") {
                    data_lines.push(rest.strip_prefix(' ').unwrap_or(rest).to_string());
                }
            }
        }
        if !buf.is_empty() {
            let line = buf.trim_end_matches('\r');
            if let Some(rest) = line.strip_prefix("event:") {
                current_event = rest.trim().to_string();
            } else if let Some(rest) = line.strip_prefix("data:") {
                data_lines.push(rest.strip_prefix(' ').unwrap_or(rest).to_string());
            }
        }
        if !data_lines.is_empty() {
            let joined = data_lines.join("\n");
            handle_sse_block(current_event.as_str(), &joined);
        }

        if !saw_exit {
            bail!(
                "compute exec stream from {base} ended before receiving an exit event (truncated SSE stream)"
            );
        }

        eprintln!("attach_ms={attach_ms:.2} exit_code={exit_code}");
        maybe_print_http_docker_hint(
            base,
            api_key,
            exit_code,
            is_spawn_error,
            req_image.as_deref(),
        )
        .await;
        if let Some(ref ver) = committed_version {
            eprintln!(
                "committed={} h1_ms={:.2} h2_ms={:.2}",
                ver.chars().take(12).collect::<String>(),
                h1_ms.unwrap_or(0.0),
                h2_ms.unwrap_or(0.0)
            );
        } else if !should_commit {
            eprintln!("staged changes discarded (including Bash edits)");
        }
        return Ok(exit_code);
    }

    if should_use_warm_exec_endpoint(
        should_commit,
        vcpu,
        image.is_some(),
        gpu_count.is_some(),
        shm_size_mib.is_some(),
    ) {
        let req = build_compute_exec_request(
            ws,
            branch,
            cmd,
            should_commit,
            image,
            vcpu,
            gpu_count,
            approved,
            shm_size_mib,
        );
        let resp = send_http(
            auth(client.post(format!("{base}/compute/exec")).json(&req)),
            base,
            "compute exec",
        )
        .await?;
        if !resp.status().is_success() {
            let st = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            return Err(cli_dx::format_http_status_error(
                st,
                &txt,
                base,
                "compute exec",
            ));
        }
        let body: ComputeExecResponse = resp.json().await?;
        let is_spawn_error = body.status == "spawn_error";
        let exit_code = resolve_exec_exit_code(&body.status, body.exit_code, body.error.as_deref());
        println!("attach_ms={:.2} exit_code={exit_code}", body.attach_ms);
        for chunk in &body.chunks {
            if let Ok(bytes) = BASE64.decode(chunk.data_b64.as_bytes()) {
                let s = String::from_utf8_lossy(&bytes);
                if chunk.stream == "stderr" {
                    eprint!("{s}");
                } else {
                    print!("{s}");
                }
            }
        }
        if let Some(ref err_msg) = body.error
            && !err_msg.is_empty()
        {
            eprintln!("{err_msg}");
        }
        maybe_print_http_docker_hint(
            base,
            api_key,
            exit_code,
            is_spawn_error,
            req_image.as_deref(),
        )
        .await;
        if !should_commit
            && let Some(ref diff) = body.unified_diff
            && !diff.is_empty()
        {
            println!("--- staged diff ---\n{diff}");
        }
        if let Some(ref warn) = body.scratch_warning {
            eprintln!("warning: {warn}");
        }
        if let Some(ref ver) = body.committed_version {
            println!(
                "committed={} h1_ms={:.2} h2_ms={:.2}",
                ver.chars().take(12).collect::<String>(),
                body.handoff_h1_ms.unwrap_or(0.0),
                body.handoff_h2_ms.unwrap_or(0.0)
            );
        } else if !should_commit {
            println!("staged changes discarded (including Bash edits)");
        }
        return Ok(exit_code);
    }

    let shell_cmd = match cmd {
        ExecCommand::Shell(s) => s,
        ExecCommand::Argv(a) => shell_quote_argv(&a),
    };
    let req = ComputeRunRequest {
        workspace_id: ws,
        branch: Some(branch),
        cmd: shell_cmd,
        commit: Some(false),
        keep_staged: None,
        image: None,
        network: None,
        allowed_hosts: None,
        gpu_type: None,
        approved: None,
        attachment_id: None,
        gpu_count,
        shm_size_mib,
        cache_mounts: None,
    };
    let resp = send_http(
        auth(client.post(format!("{base}/compute/run")).json(&req)),
        base,
        "compute run",
    )
    .await?;
    if !resp.status().is_success() {
        let st = resp.status();
        let txt = resp.text().await.unwrap_or_default();
        return Err(cli_dx::format_http_status_error(
            st,
            &txt,
            base,
            "compute run",
        ));
    }
    let body: ComputeRunResponse = resp.json().await?;
    println!(
        "attach_ms={:.2} exit_code={}",
        body.attach_ms, body.exit_code
    );
    if !body.stdout.is_empty() {
        print!("{}", body.stdout);
    }
    if !body.stderr.is_empty() {
        eprint!("{}", body.stderr);
    }
    maybe_print_http_docker_hint(base, api_key, body.exit_code, false, req_image.as_deref()).await;
    if !body.unified_diff.is_empty() {
        println!("--- staged diff ---\n{}", body.unified_diff);
    }
    if let Some(ref warn) = body.scratch_warning {
        eprintln!("warning: {warn}");
    }
    if let Some(ref ver) = body.committed_version {
        println!(
            "committed={} h1_ms={:.2} h2_ms={:.2}",
            ver.chars().take(12).collect::<String>(),
            body.handoff_h1_ms.unwrap_or(0.0),
            body.handoff_h2_ms.unwrap_or(0.0)
        );
    } else if !should_commit {
        println!("staged changes discarded (including Bash edits)");
    }
    Ok(body.exit_code)
}

fn handle_ws(
    state: &AppState,
    action: WsAction,
    marker: Option<&cli_dx::ProjectMarker>,
) -> Result<()> {
    match action {
        WsAction::Create { id } => {
            let c = state.ws_store.create_workspace(id.map(WorkspaceId::new))?;
            println!("{}", serde_json::to_string_pretty(&c)?);
        }
        WsAction::ListAll => {
            let ws_ids = state.ws_store.list_workspaces()?;
            let mut out = Vec::with_capacity(ws_ids.len());
            for ws_id in ws_ids {
                let branches = state
                    .ws_store
                    .list_branches(&ws_id)?
                    .into_iter()
                    .map(|b| BranchRefDto {
                        workspace_id: b.workspace_id.0,
                        branch: b.branch.0,
                        head: b.head.0,
                        generation: b.generation,
                        fence_token: b.fence_token,
                        updated_at: b.updated_at.to_rfc3339(),
                    })
                    .collect();
                out.push(WorkspaceSummaryDto {
                    workspace_id: ws_id.0,
                    branches,
                });
            }
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        WsAction::Delete { ws, ws_pos } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws.or(ws_pos), marker)?);
            let branches = state.ws_store.list_branches(&ws_id)?;
            if branches.is_empty() {
                bail!("workspace '{ws_id}' not found");
            }
            let removed = state.ws_store.delete_workspace(&ws_id)?;
            state.delete_workspace_scratch(&ws_id, &branches);
            let resp = DeleteResponse {
                deleted: true,
                branches_removed: Some(removed),
            };
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        WsAction::Rollback {
            ws,
            branch,
            target,
            expected_head,
        } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker)?);
            let branch_name = BranchName::new(resolve_branch_arg(branch, marker));
            let target_ver = VersionId::new(target);
            let expected_ver = expected_head
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(VersionId::new);
            let res = state.ws_store.rollback_branch(
                &ws_id,
                &branch_name,
                &target_ver,
                expected_ver.as_ref(),
            )?;
            println!(
                "{}",
                cli_dx::format_rollback_summary(
                    &ws_id.0,
                    &branch_name.0,
                    &res.previous_head.0,
                    &res.new_head.0,
                )
            );
        }
        WsAction::Read {
            ws,
            path,
            path_pos,
            branch,
            at,
        } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker)?);
            let branch_name = BranchName::new(resolve_branch_arg(branch, marker));
            let path = resolve_required_arg(path, path_pos, "path")?;
            let ver = at
                .map(VersionId::new)
                .unwrap_or(state.ws_store.head(&ws_id, &branch_name)?);
            print!("{}", state.ws_store.read_text(&ws_id, &ver, &path)?);
        }
        WsAction::Write {
            ws,
            path,
            path_pos,
            content,
            branch,
            msg,
        } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker)?);
            let branch_name = BranchName::new(resolve_branch_arg(branch, marker));
            let path = resolve_required_arg(path, path_pos, "path")?;
            let mut tx = state
                .ws_store
                .begin(&ws_id, &branch_name, Provenance::system())?;
            tx.write(&path, content.as_bytes(), false)?;
            let c = tx.commit(msg)?;
            println!("{}", c.id);
        }
        WsAction::Edit {
            ws,
            path,
            path_pos,
            old,
            new,
            branch,
        } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker)?);
            let branch_name = BranchName::new(resolve_branch_arg(branch, marker));
            let path = resolve_required_arg(path, path_pos, "path")?;
            let mut tx = state
                .ws_store
                .begin(&ws_id, &branch_name, Provenance::system())?;
            tx.edit(
                &path,
                &[TextEdit {
                    old_text: old,
                    new_text: new,
                }],
            )?;
            let c = tx.commit("cli edit")?;
            println!("{}", c.id);
        }
        WsAction::List {
            ws,
            dir,
            dir_pos,
            branch,
            at,
        } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker)?);
            let branch_name = BranchName::new(resolve_branch_arg(branch, marker));
            let dir = dir.or(dir_pos).unwrap_or_default();
            let ver = at
                .map(VersionId::new)
                .unwrap_or(state.ws_store.head(&ws_id, &branch_name)?);
            for p in state.ws_store.list(&ws_id, &ver, &dir, true)? {
                println!("{p}");
            }
        }
        WsAction::Glob {
            ws,
            pattern,
            pattern_pos,
            branch,
        } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker)?);
            let branch_name = BranchName::new(resolve_branch_arg(branch, marker));
            let pattern = resolve_required_arg(pattern, pattern_pos, "pattern")?;
            let ver = state.ws_store.head(&ws_id, &branch_name)?;
            for p in state.ws_store.glob(&ws_id, &ver, &pattern)? {
                println!("{p}");
            }
        }
        WsAction::Grep {
            ws,
            pattern,
            pattern_pos,
            branch,
            smart_case,
        } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker)?);
            let branch_name = BranchName::new(resolve_branch_arg(branch, marker));
            let pattern = resolve_required_arg(pattern, pattern_pos, "pattern")?;
            let ver = state.ws_store.head(&ws_id, &branch_name)?;
            let matches = state.ws_store.grep(
                &ws_id,
                &ver,
                &pattern,
                GrepOptions {
                    smart_case,
                    ..Default::default()
                },
            )?;
            for m in matches {
                println!("{}:{}:{}", m.path, m.line, m.text);
            }
        }
        WsAction::Diff { ws, from, to } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker)?);
            print!(
                "{}",
                state
                    .ws_store
                    .diff(&ws_id, &VersionId::new(from), &VersionId::new(to))?
            );
        }
        WsAction::Fork {
            ws,
            source_branch,
            as_of,
            branch,
        } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker)?);
            let src_br = BranchName::new(resolve_branch_arg(source_branch, marker));
            let ver = as_of
                .map(VersionId::new)
                .unwrap_or(state.ws_store.head(&ws_id, &src_br)?);
            if let Some(b) = branch {
                let bref = state
                    .ws_store
                    .fork_branch(&ws_id, &ver, &BranchName::new(b))?;
                println!("{}", serde_json::to_string_pretty(&bref)?);
            } else {
                let (dst, c) = state.ws_store.fork_workspace(&ws_id, &ver, None)?;
                println!("workspace_id={dst} head={}", c.id);
            }
        }
        WsAction::Fanout {
            ws,
            source_branch,
            count,
            prefix,
            as_of,
        } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker)?);
            let src_br = BranchName::new(resolve_branch_arg(source_branch, marker));
            let as_of_ver = as_of
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(VersionId::new);
            let created = state.ws_store.fanout_branches(
                &ws_id,
                &src_br,
                count,
                &prefix,
                as_of_ver.as_ref(),
                Actor::Human,
            )?;
            let source_version_id = created
                .first()
                .map(|(_, v)| v.0.clone())
                .unwrap_or_default();
            let resp = FanoutBranchesResponse {
                workspace_id: ws_id.0,
                source_branch: src_br.0,
                source_version_id,
                branches: created
                    .into_iter()
                    .map(|(b, v)| FanoutBranchItem {
                        branch: b.0,
                        head_version_id: v.0,
                    })
                    .collect(),
            };
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        WsAction::Compare {
            ws,
            base: base_br,
            head,
        } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker)?);
            let summary = state.ws_store.compare_branches(
                &ws_id,
                &BranchName::new(base_br),
                &BranchName::new(head),
            )?;
            let total_changed_files = summary.total_changed_files();
            let can_fast_forward = summary.can_fast_forward();
            let resp = CompareBranchesResponse {
                workspace_id: ws_id.0,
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
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        WsAction::Policy { ws, set_scratch } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker)?);
            let resp = if let Some(csv) = set_scratch {
                let prefixes = parse_csv_list(Some(csv));
                let policy = subtree_policy_from_prefixes(&prefixes)?;
                state.ws_store.set_subtree_policy(&ws_id, &policy)?;
                WorkspacePolicyResponse {
                    workspace_id: ws_id.0,
                    scratch_prefixes: extract_scratch_prefixes(&policy),
                    is_default: false,
                }
            } else {
                let (policy, is_default) = state.ws_store.get_subtree_policy_with_status(&ws_id)?;
                WorkspacePolicyResponse {
                    workspace_id: ws_id.0,
                    scratch_prefixes: extract_scratch_prefixes(&policy),
                    is_default,
                }
            };
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        WsAction::Merge {
            ws,
            base,
            ours,
            theirs,
        } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker)?);
            let base_ver = base
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(VersionId::new);
            let (commit, outcome) = state.ws_store.merge_branches_auto(
                &ws_id,
                base_ver.as_ref(),
                &BranchName::new(ours),
                &BranchName::new(theirs),
                Provenance::system(),
            )?;
            println!(
                "commit={} clean={} conflicts={}",
                commit.id.short(),
                outcome.is_clean(),
                outcome.conflicts.len()
            );
        }
        WsAction::Branches { ws } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker)?);
            let branches = state.ws_store.list_branches(&ws_id)?;
            println!("{}", serde_json::to_string_pretty(&branches)?);
        }
        WsAction::Log { ws, branch, limit } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker)?);
            let branch_name = BranchName::new(resolve_branch_arg(branch, marker));
            let head = state.ws_store.head(&ws_id, &branch_name)?;
            let commits = state.ws_store.commit_log(&ws_id, &head, limit)?;
            println!("{}", serde_json::to_string_pretty(&commits)?);
        }
        WsAction::Import {
            ws,
            branch,
            file,
            msg,
        } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker)?);
            let branch_name = BranchName::new(resolve_branch_arg(branch, marker));
            let file_path = cli_dx::expand_tilde(&file);
            let bytes = std::fs::read(&file_path)?;
            let (resp, _) = kelson_server::archive::import_tar_bytes(
                &state.ws_store,
                &ws_id,
                &branch_name,
                &bytes,
                &msg,
            )?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        WsAction::Export {
            ws,
            branch,
            at,
            out,
            format,
        } => {
            let ws_id = WorkspaceId::new(resolve_ws_arg(ws, marker)?);
            let branch_name = BranchName::new(resolve_branch_arg(branch, marker));
            let ver = match at {
                Some(v) => VersionId::new(v),
                None => state.ws_store.head(&ws_id, &branch_name)?,
            };
            let gzip = match format.as_str() {
                "tar.gz" | "tgz" | "gzip" => true,
                "tar" => false,
                other => bail!("unsupported export format '{other}' (use tar or tar.gz)"),
            };
            let bytes =
                kelson_server::archive::export_tar_bytes(&state.ws_store, &ws_id, &ver, gzip)?;
            let out_path = cli_dx::expand_tilde(&out);
            if let Some(parent) = out_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&out_path, &bytes)?;
            println!("exported {} bytes to {}", bytes.len(), out_path.display());
        }
    }
    Ok(())
}

async fn run_demo_consistency() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let state = AppState::open(dir.path())?;
    let init = state.ws_store.create_workspace(None)?;
    let ws = &init.workspace_id;
    let main = BranchName::main_branch();
    let sid = state.tx_store.create_session(None)?;

    println!(
        "=== Workspace/Compute Consistency Demo (Divergent Checkpoint Isolation + Joint Atomic Fork) ==="
    );

    // 1. Atomic commit of config.json v1 + session entry e1 + asOf document
    let mut tx1 = state
        .ws_store
        .begin(ws, &main, Provenance::model(Some(sid.clone()), None))?;
    tx1.write(
        "config.json",
        b"{\"services\": [\"indexer\", \"api\"]}\n",
        false,
    )?;
    tx1.write("spec.md", b"# Spec v1\n- enable indexer\n", false)?;
    let r1 = state.tx_store.commit_atomically(SessionCommitRequest {
        session_id: sid.clone(),
        entry: TranscriptEntry {
            entry_id: EntryId::new("e1"),
            role: "assistant".to_string(),
            content: "created config v1".to_string(),
        },
        documents: BTreeMap::from([("stage".to_string(), serde_json::json!({"step": 1}))]),
        workspace_txs: BTreeMap::from([("main".to_string(), tx1)]),
        workspace_refs: BTreeMap::new(),
        commit_message: "v1 config".to_string(),
        actor: Actor::Model,
    })?;
    let v1 = r1.workspace_versions["main"].1.clone();
    println!(
        "[1] Committed W@v1 ({}) atomically with session entry e1",
        v1.short()
    );

    // 2. Attach Compute A and save checkpoint (immutable binding to W@v1)
    let att_a = state
        .compute
        .attach(ws, &main, ComputeSpec::small_cpu(), false)
        .await?;
    let cp_a = state
        .compute
        .checkpoint(&att_a.attachment_id, "mem://compute-a.snap")
        .await?;
    state.compute.release(&att_a.attachment_id).await?;
    println!("[2] Checkpointed Compute A ({cp_a}) bound immutably to W@v1");

    // 3. Offline API edit (ZERO VM!) advances main from W@v1 -> W@v2
    let mut tx2 = state
        .ws_store
        .begin(ws, &main, Provenance::harness(Some(sid.clone()), None))?;
    tx2.edit(
        "config.json",
        &[TextEdit {
            old_text: "\"indexer\", ".into(),
            new_text: "".into(),
        }],
    )?;
    tx2.edit(
        "spec.md",
        &[TextEdit {
            old_text: "v1".into(),
            new_text: "v2 (indexer removed)".into(),
        }],
    )?;
    let r2 = state.tx_store.commit_atomically(SessionCommitRequest {
        session_id: sid.clone(),
        entry: TranscriptEntry {
            entry_id: EntryId::new("e2"),
            role: "user".to_string(),
            content: "removed indexer offline".to_string(),
        },
        documents: BTreeMap::from([("stage".to_string(), serde_json::json!({"step": 2}))]),
        workspace_txs: BTreeMap::from([("main".to_string(), tx2)]),
        workspace_refs: BTreeMap::new(),
        commit_message: "offline edit v2".to_string(),
        actor: Actor::Human,
    })?;
    let v2 = r2.workspace_versions["main"].1.clone();
    println!(
        "[3] Offline API advanced main to W@v2 ({}) with ZERO VM booted",
        v2.short()
    );

    // 4. resume(A) isolates onto its own branch rooted at W@v1 (does NOT corrupt v2!)
    let resumed = state.compute.resume(&cp_a).await?;
    assert!(resumed.main_diverged);
    let r_cat = state
        .compute
        .exec(&resumed.attachment_id, "cat config.json")
        .await?;
    println!(
        "[4] resume(A) -> branch={} main_diverged={} config={}",
        resumed.branch,
        resumed.main_diverged,
        r_cat.stdout.trim()
    );
    state
        .compute
        .exec(
            &resumed.attachment_id,
            "sed 's/api/BAD/' config.json > config.json.tmp && mv config.json.tmp config.json",
        )
        .await?;
    state.compute.discard_staged(&resumed.attachment_id).await?;
    let r_after = state
        .compute
        .exec(&resumed.attachment_id, "cat config.json")
        .await?;
    assert!(r_after.stdout.contains("api"));
    println!(
        "[5] Bash `sed -i` rollback verified cleanly: {}",
        r_after.stdout.trim()
    );
    state.compute.release(&resumed.attachment_id).await?;

    // 5. attach(W@v2) reads latest main cleanly
    let att_b = state
        .compute
        .attach(ws, &main, ComputeSpec::small_cpu(), false)
        .await?;
    let b_cat = state
        .compute
        .exec(&att_b.attachment_id, "cat config.json")
        .await?;
    println!(
        "[6] attach(W@v2) -> fresh compute sees main: {}",
        b_cat.stdout.trim()
    );
    state.compute.release(&att_b.attachment_id).await?;

    // 6. fork_session(asOf=e1) rewinds transcript + documents + workspace files together
    let forked = state
        .tx_store
        .fork_session(&state.ws_store, &sid, &EntryId::new("e1"), None)?;
    let (f_ws, f_ver) = &forked.forked_workspaces["main"];
    let f_plan = state.ws_store.read_text(f_ws, f_ver, "spec.md")?;
    let main_plan = state
        .ws_store
        .read_text(ws, &state.ws_store.head(ws, &main)?, "spec.md")?;
    println!(
        "[7] fork_session(asOf=e1) -> doc={} | forked plan={:?} | main plan={:?}",
        forked.documents["stage"],
        f_plan.trim(),
        main_plan.trim()
    );

    // 7. Append-only audit hash chain intact
    let audit_len = state.tx_store.verify_audit_chain()?;
    println!("[8] Append-only audit chain verified: {audit_len} tamper-evident records");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_exec_commits_by_default_and_routes_to_warm_exec() {
        let cli_default =
            Cli::try_parse_from(["kelson", "exec", "--ws", "ws1", "--cmd", "echo hi"]).unwrap();
        let Commands::Exec {
            commit,
            discard,
            image,
            vcpu,
            gpu_count,
            shm_size_mib,
            ..
        } = cli_default.command
        else {
            panic!("expected Exec command");
        };
        assert!(commit.is_none());
        assert!(!discard);
        assert!(image.is_none());
        let should_commit = resolve_exec_commit(commit, discard).unwrap();
        assert!(should_commit, "kelson exec must commit by default");
        assert!(
            should_use_warm_exec_endpoint(
                should_commit,
                vcpu,
                image.is_some(),
                gpu_count.is_some(),
                shm_size_mib.is_some()
            ),
            "default kelson exec must route to /compute/exec to preserve warm leases"
        );

        let cli_explicit_commit = Cli::try_parse_from([
            "kelson", "exec", "--ws", "ws1", "--cmd", "echo hi", "--commit",
        ])
        .unwrap();
        let Commands::Exec {
            commit,
            discard,
            image,
            vcpu,
            gpu_count,
            shm_size_mib,
            ..
        } = cli_explicit_commit.command
        else {
            panic!("expected Exec command");
        };
        assert_eq!(commit, Some(true));
        let should_commit = resolve_exec_commit(commit, discard).unwrap();
        assert!(should_commit);
        assert!(should_use_warm_exec_endpoint(
            should_commit,
            vcpu,
            image.is_some(),
            gpu_count.is_some(),
            shm_size_mib.is_some()
        ));

        // `--commit=false` must disable commit cleanly without clap error.
        let cli_commit_false = Cli::try_parse_from([
            "kelson",
            "exec",
            "--ws",
            "ws1",
            "--commit=false",
            "--",
            "sh",
            "-c",
            "echo hi",
        ])
        .unwrap();
        let Commands::Exec {
            commit,
            discard,
            args,
            ..
        } = cli_commit_false.command
        else {
            panic!("expected Exec command");
        };
        assert_eq!(commit, Some(false));
        assert!(!resolve_exec_commit(commit, discard).unwrap());
        assert_eq!(args, vec!["sh", "-c", "echo hi"]);

        // `--commit=true` works and `--commit echo hi` does NOT swallow `echo` (require_equals).
        let cli_commit_true = Cli::try_parse_from([
            "kelson",
            "exec",
            "--ws",
            "ws1",
            "--commit=true",
            "--cmd",
            "echo hi",
        ])
        .unwrap();
        let Commands::Exec { commit, .. } = cli_commit_true.command else {
            panic!("expected Exec command");
        };
        assert_eq!(commit, Some(true));
        assert!(resolve_exec_commit(commit, false).unwrap());

        let cli_commit_positional =
            Cli::try_parse_from(["kelson", "exec", "--ws", "ws1", "--commit", "echo", "hi"])
                .unwrap();
        let Commands::Exec { commit, args, .. } = cli_commit_positional.command else {
            panic!("expected Exec command");
        };
        assert_eq!(commit, Some(true));
        assert_eq!(args, vec!["echo", "hi"]);

        let cli_discard = Cli::try_parse_from([
            "kelson",
            "exec",
            "--ws",
            "ws1",
            "--cmd",
            "echo hi",
            "--discard",
        ])
        .unwrap();
        let Commands::Exec {
            commit,
            discard,
            image,
            vcpu,
            gpu_count,
            shm_size_mib,
            ..
        } = cli_discard.command
        else {
            panic!("expected Exec command");
        };
        let should_commit = resolve_exec_commit(commit, discard).unwrap();
        assert!(!should_commit, "--discard must disable commit");
        assert!(
            !should_use_warm_exec_endpoint(
                should_commit,
                vcpu,
                image.is_some(),
                gpu_count.is_some(),
                shm_size_mib.is_some()
            ),
            "--discard without --vcpu/--image routes to /compute/run for staged diff output"
        );

        // --discard WITH --image routes to /compute/exec so the image override is honored.
        assert!(should_use_warm_exec_endpoint(
            false, None, true, false, false
        ));

        // --gpu-count automatically populates spec_hint = Some("gpu") for HTTP /compute/exec
        // and --approved wires approved = Some(true).
        let gpu_req = build_compute_exec_request(
            "ws1".into(),
            "main".into(),
            ExecCommand::Shell("nvidia-smi".into()),
            true,
            None,
            None,
            Some(2),
            true,
            None,
        );
        assert_eq!(gpu_req.spec_hint.as_deref(), Some("gpu"));
        assert_eq!(gpu_req.gpu_count, Some(2));
        assert_eq!(gpu_req.approved, Some(true));
        let cpu_req = build_compute_exec_request(
            "ws1".into(),
            "main".into(),
            ExecCommand::Shell("echo ok".into()),
            true,
            None,
            None,
            None,
            false,
            None,
        );
        assert!(cpu_req.spec_hint.is_none());
        assert!(cpu_req.approved.is_none());

        // spawn_error with "not found" maps to exit code 127; other spawn_errors map to 1.
        assert_eq!(
            resolve_exec_exit_code("spawn_error", None, Some("not found: python3")),
            127
        );
        assert_eq!(
            resolve_exec_exit_code("spawn_error", None, Some("permission denied")),
            1
        );
        assert_eq!(resolve_exec_exit_code("exited", None, None), 0);
        assert_eq!(resolve_exec_exit_code("exited", Some(42), None), 42);

        // --commit and --discard are mutually exclusive.
        assert!(
            Cli::try_parse_from([
                "kelson",
                "exec",
                "--ws",
                "ws1",
                "--cmd",
                "echo hi",
                "--commit",
                "--discard",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "kelson",
                "exec",
                "--ws",
                "ws1",
                "--cmd",
                "echo hi",
                "--commit=false",
                "--discard",
            ])
            .is_err()
        );
    }

    #[test]
    fn cli_gc_accepts_storage_flags_including_s3_region() {
        let cli = Cli::try_parse_from([
            "kelson",
            "gc",
            "--pg-url",
            "postgres://u:p@host:5432/db",
            "--s3-endpoint",
            "http://127.0.0.1:9000",
            "--s3-bucket",
            "kelson-prod",
            "--s3-region",
            "eu-west-1",
            "--json",
        ])
        .unwrap();
        let Commands::Gc { storage, json } = cli.command else {
            panic!("expected Gc command");
        };
        assert!(json);
        assert_eq!(
            storage.pg_url.as_deref(),
            Some("postgres://u:p@host:5432/db")
        );
        assert_eq!(
            storage.s3_endpoint.as_deref(),
            Some("http://127.0.0.1:9000")
        );
        assert_eq!(storage.s3_bucket.as_deref(), Some("kelson-prod"));
        assert_eq!(storage.s3_region.as_deref(), Some("eu-west-1"));
    }

    #[test]
    fn cli_exec_accepts_positional_trailing_args_and_ws_url_is_global() {
        let cli = Cli::try_parse_from([
            "kelson",
            "exec",
            "--ws",
            "ws1",
            "--",
            "cargo",
            "test",
            "--release",
        ])
        .unwrap();
        let Commands::Exec { cmd, args, .. } = cli.command else {
            panic!("expected Exec command");
        };
        assert!(cmd.is_none());
        match resolve_exec_command(cmd, args).unwrap() {
            ExecCommand::Argv(v) => assert_eq!(
                v,
                vec![
                    "cargo".to_string(),
                    "test".to_string(),
                    "--release".to_string()
                ]
            ),
            ExecCommand::Shell(s) => panic!("expected Argv, got Shell({s})"),
        }

        // `ws --url` works both before AND after the `ws` subcommand.
        let ws_before = Cli::try_parse_from([
            "kelson",
            "ws",
            "--url",
            "http://127.0.0.1:9090",
            "list",
            "--ws",
            "ws1",
        ])
        .unwrap();
        assert!(matches!(
            ws_before.command,
            Commands::Ws {
                url: Some(ref u),
                action: WsAction::List { .. }
            } if u == "http://127.0.0.1:9090"
        ));
        let ws_after = Cli::try_parse_from([
            "kelson",
            "ws",
            "list",
            "--ws",
            "ws1",
            "--url",
            "http://127.0.0.1:9090",
        ])
        .unwrap();
        assert!(matches!(
            ws_after.command,
            Commands::Ws {
                url: Some(ref u),
                action: WsAction::List { .. }
            } if u == "http://127.0.0.1:9090"
        ));

        // Top-level `--help` stays concise and does not dump Firecracker/S3 server flags.
        use clap::CommandFactory;
        let help = Cli::command().render_help().to_string();
        assert!(help.contains("--data-dir"));
        assert!(help.contains("--api-key"));
        assert!(!help.contains("--fc-jailer-bin"));
        assert!(!help.contains("--s3-endpoint"));

        // `serve` accepts new compute config flags.
        let srv = Cli::try_parse_from([
            "kelson",
            "serve",
            "--fc-max-dirty-bytes",
            "1048576",
            "--egress-idle-timeout-sec",
            "30",
            "--egress-max-tunnel-sec",
            "300",
        ])
        .unwrap();
        let Commands::Serve { server, .. } = srv.command else {
            panic!("expected Serve command");
        };
        assert_eq!(server.fc_max_dirty_bytes, Some(1_048_576));
        assert_eq!(server.egress_idle_timeout_sec, Some(30));
        assert_eq!(server.egress_max_tunnel_sec, Some(300));
    }

    #[test]
    fn cli_wave2b_ergonomics_image_port_stop_rollback_and_dual_ws_args() {
        // 1. `--image`, `--gpu-count`, `--shm-size-mib` on `exec`.
        let exec_cli = Cli::try_parse_from([
            "kelson",
            "exec",
            "--ws",
            "demo",
            "--image",
            "python:3.12-slim",
            "--gpu-count",
            "1",
            "--shm-size-mib",
            "2048",
            "--",
            "pytest",
        ])
        .unwrap();
        let Commands::Exec {
            image,
            gpu_count,
            shm_size_mib,
            ..
        } = exec_cli.command
        else {
            panic!("expected Exec");
        };
        assert_eq!(image.as_deref(), Some("python:3.12-slim"));
        assert_eq!(gpu_count, Some(1));
        assert_eq!(shm_size_mib, Some(2048));

        // 2. `--port` on `up` and `serve`, plus `stop` alias for `down`.
        let up_cli = Cli::try_parse_from(["kelson", "up", "--port", "9090"]).unwrap();
        let Commands::Up { addr, port, .. } = up_cli.command else {
            panic!("expected Up");
        };
        assert_eq!(port, Some(9090));
        assert_eq!(
            resolve_addr_arg(addr, port),
            ("127.0.0.1:9090".to_string(), true)
        );
        assert_eq!(apply_port_override("0.0.0.0:8080", 9090), "0.0.0.0:9090");
        assert_eq!(apply_port_override("[::1]:8080", 9090), "[::1]:9090");

        let srv_cli = Cli::try_parse_from([
            "kelson",
            "serve",
            "--addr",
            "0.0.0.0:8080",
            "--port",
            "9191",
        ])
        .unwrap();
        let Commands::Serve { addr, port, .. } = srv_cli.command else {
            panic!("expected Serve");
        };
        assert_eq!(
            resolve_addr_arg(addr, port),
            ("0.0.0.0:9191".to_string(), true)
        );

        let stop_cli = Cli::try_parse_from(["kelson", "stop"]).unwrap();
        assert!(matches!(stop_cli.command, Commands::Down));

        // 3. `ws list-all`, `ws delete`, `ws create --ws`, `ws rollback`.
        assert!(matches!(
            Cli::try_parse_from(["kelson", "ws", "list-all"])
                .unwrap()
                .command,
            Commands::Ws {
                action: WsAction::ListAll,
                ..
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["kelson", "ws", "delete", "--ws", "demo"]).unwrap().command,
            Commands::Ws {
                action: WsAction::Delete {
                    ws: Some(ref w),
                    ws_pos: None,
                },
                ..
            } if w == "demo"
        ));
        assert!(matches!(
            Cli::try_parse_from(["kelson", "ws", "create", "--ws", "demo"]).unwrap().command,
            Commands::Ws {
                action: WsAction::Create { id: Some(ref id) },
                ..
            } if id == "demo"
        ));
        let rb = Cli::try_parse_from([
            "kelson",
            "ws",
            "rollback",
            "--ws",
            "demo",
            "--branch",
            "main",
            "--target",
            "abc123",
            "--expected-head",
            "def456",
        ])
        .unwrap();
        assert!(matches!(
            rb.command,
            Commands::Ws {
                action: WsAction::Rollback {
                    ws: Some(ref w),
                    branch: Some(ref b),
                    ref target,
                    expected_head: Some(ref eh),
                },
                ..
            } if w == "demo" && b == "main" && target == "abc123" && eh == "def456"
        ));

        // 4. Both positional AND flag forms work on Read/List/Glob/Grep/Write/Edit.
        let cases: &[&[&str]] = &[
            &["kelson", "ws", "read", "--ws", "demo", "src/lib.rs"],
            &[
                "kelson",
                "ws",
                "read",
                "--ws",
                "demo",
                "--path",
                "src/lib.rs",
            ],
            &["kelson", "ws", "list", "--ws", "demo", "src"],
            &["kelson", "ws", "list", "--ws", "demo", "--dir", "src"],
            &["kelson", "ws", "list", "--ws", "demo"],
            &["kelson", "ws", "glob", "--ws", "demo", "**/*.rs"],
            &[
                "kelson",
                "ws",
                "glob",
                "--ws",
                "demo",
                "--pattern",
                "**/*.rs",
            ],
            &["kelson", "ws", "grep", "--ws", "demo", "verify_jwt"],
            &[
                "kelson",
                "ws",
                "grep",
                "--ws",
                "demo",
                "--pattern",
                "verify_jwt",
            ],
            &[
                "kelson",
                "ws",
                "write",
                "--ws",
                "demo",
                "src/main.rs",
                "--content",
                "hi",
            ],
            &[
                "kelson",
                "ws",
                "write",
                "--ws",
                "demo",
                "--path",
                "src/main.rs",
                "--content",
                "hi",
            ],
            &[
                "kelson",
                "ws",
                "edit",
                "--ws",
                "demo",
                "src/auth.rs",
                "--old",
                "a",
                "--new",
                "b",
            ],
            &[
                "kelson",
                "ws",
                "edit",
                "--ws",
                "demo",
                "--path",
                "src/auth.rs",
                "--old",
                "a",
                "--new",
                "b",
            ],
        ];
        for argv in cases {
            Cli::try_parse_from(*argv)
                .unwrap_or_else(|e| panic!("failed to parse {:?}: {e}", argv));
        }

        // Passing both flag and positional conflicts cleanly.
        assert!(
            Cli::try_parse_from([
                "kelson", "ws", "read", "--ws", "demo", "--path", "a.rs", "b.rs",
            ])
            .is_err()
        );
    }

    #[test]
    fn wave2_cli_gpu_approved_and_help_polish() {
        use clap::CommandFactory;

        // 1. `kelson exec --gpu-count 2 --approved -- nvidia-smi` parses cleanly.
        let cli = Cli::try_parse_from([
            "kelson",
            "exec",
            "--ws",
            "demo",
            "--gpu-count",
            "2",
            "--approved",
            "--",
            "nvidia-smi",
        ])
        .unwrap();
        let Commands::Exec {
            gpu_count,
            approved,
            ..
        } = cli.command
        else {
            panic!("expected Exec");
        };
        assert_eq!(gpu_count, Some(2));
        assert!(approved);

        // 2. `--mcp-profile` is supported on `mcp`, `mcp stdio`, and `mcp install`,
        //    and NOT listed on `mcp uninstall --help`.
        assert!(Cli::try_parse_from(["kelson", "mcp", "--mcp-profile", "legacy"]).is_ok());
        assert!(Cli::try_parse_from(["kelson", "mcp", "stdio", "--mcp-profile", "legacy"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "kelson",
                "mcp",
                "install",
                "claude-code",
                "--mcp-profile",
                "legacy",
                "--dry-run",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "kelson",
                "mcp",
                "uninstall",
                "claude-code",
                "--mcp-profile",
                "legacy",
            ])
            .is_err(),
            "--mcp-profile must not be accepted on `mcp uninstall`"
        );

        let mut root = Cli::command();
        let mcp_cmd = root.find_subcommand_mut("mcp").unwrap();
        let uninstall_help = mcp_cmd
            .find_subcommand_mut("uninstall")
            .unwrap()
            .render_help()
            .to_string();
        assert!(
            !uninstall_help.contains("--mcp-profile"),
            "mcp uninstall --help must not advertise --mcp-profile:\n{uninstall_help}"
        );

        let mut root = Cli::command();
        let rb_help = root
            .find_subcommand_mut("rollback")
            .unwrap()
            .render_help()
            .to_string();
        assert!(
            rb_help.to_ascii_lowercase().contains("branch") && rb_help.contains("rcpt_"),
            "rollback --help should mention branch and receipt ID:\n{rb_help}"
        );

        let mut root = Cli::command();
        let diff_help = root
            .find_subcommand_mut("diff")
            .unwrap()
            .render_help()
            .to_string();
        assert!(
            !diff_help.contains("legacy `.kelson.json`")
                && !diff_help.contains("legacy .kelson.json"),
            "diff --help must not contain stale 'legacy .kelson.json':\n{diff_help}"
        );

        let mut root = Cli::command();
        let receipt_help = root
            .find_subcommand_mut("receipt")
            .unwrap()
            .render_help()
            .to_string();
        assert!(
            receipt_help.contains("--url") || receipt_help.contains("remote"),
            "receipt --help should mention remote / --url support:\n{receipt_help}"
        );
    }

    #[test]
    fn resolve_exec_exit_code_handles_timeout_commit_error_and_normal_codes() {
        assert_eq!(resolve_exec_exit_code("timeout", None, None), 124);
        assert_eq!(
            resolve_exec_exit_code("timeout", Some(0), Some("command timed out")),
            124
        );
        assert_eq!(
            resolve_exec_exit_code("error", Some(0), Some("commit failed: conflict")),
            1
        );
        assert_eq!(resolve_exec_exit_code("error", Some(0), None), 1);
        assert_eq!(
            resolve_exec_exit_code("exited", Some(0), Some("commit failed")),
            1
        );
        assert_eq!(
            resolve_exec_exit_code("error", Some(2), Some("commit failed")),
            2
        );
        assert_eq!(resolve_exec_exit_code("exited", Some(0), None), 0);
        assert_eq!(resolve_exec_exit_code("exited", Some(0), Some("")), 0);
        assert_eq!(resolve_exec_exit_code("exited", Some(42), None), 42);
        assert_eq!(resolve_exec_exit_code("exited", None, None), 0);
        assert_eq!(
            resolve_exec_exit_code("spawn_error", None, Some("binary not found")),
            127
        );
        assert_eq!(
            resolve_exec_exit_code("spawn_error", None, Some("permission denied")),
            1
        );
    }

    #[tokio::test]
    async fn handle_exec_http_stream_errors_on_truncated_sse_and_maps_exit_codes() {
        use axum::{
            Router,
            http::{StatusCode, header},
            response::IntoResponse,
            routing::post,
        };

        async fn spawn_sse_mock(body: &'static str) -> (String, tokio::task::JoinHandle<()>) {
            let app = Router::new().route(
                "/compute/exec/stream",
                post(move || async move {
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/event-stream")],
                        body,
                    )
                        .into_response()
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (format!("http://{addr}"), srv)
        }

        // 1. Truncated SSE stream reaching EOF before `event: exit` MUST return Err (never Ok(0)).
        let (base_trunc, srv_trunc) = spawn_sse_mock(
            "event: start\ndata: {\"attach_ms\":1.5}\n\nevent: stdout\ndata: {\"text\":\"hi\\n\"}\n\n",
        )
        .await;
        let err = handle_exec_http(
            &base_trunc,
            None,
            "ws1".to_string(),
            "main".to_string(),
            ExecCommand::Shell("echo hi".to_string()),
            Some(true),
            false,
            None,
            None,
            None,
            false,
            None,
            true,
        )
        .await
        .expect_err("truncated SSE stream must return error, never Ok(0)");
        assert!(
            err.to_string().contains("exit event"),
            "unexpected truncated SSE error: {err}"
        );
        srv_trunc.abort();

        // 2. Commit error with exit_code=0 MUST return Ok(1).
        let (base_err, srv_err) = spawn_sse_mock(
            "event: start\ndata: {\"attach_ms\":2.0}\n\nevent: exit\ndata: {\"status\":\"error\",\"exit_code\":0,\"error\":\"commit failed\",\"committed_version\":null}\n\n",
        )
        .await;
        let code_err = handle_exec_http(
            &base_err,
            None,
            "ws1".to_string(),
            "main".to_string(),
            ExecCommand::Shell("echo hi".to_string()),
            Some(true),
            false,
            None,
            None,
            None,
            false,
            None,
            true,
        )
        .await
        .unwrap();
        assert_eq!(code_err, 1);
        srv_err.abort();

        // 3. Timeout status MUST return Ok(124).
        let (base_to, srv_to) = spawn_sse_mock(
            "event: start\ndata: {\"attach_ms\":2.0}\n\nevent: exit\ndata: {\"status\":\"timeout\",\"exit_code\":null,\"error\":\"timed out\"}\n\n",
        )
        .await;
        let code_to = handle_exec_http(
            &base_to,
            None,
            "ws1".to_string(),
            "main".to_string(),
            ExecCommand::Shell("sleep 99".to_string()),
            Some(true),
            false,
            None,
            None,
            None,
            false,
            None,
            true,
        )
        .await
        .unwrap();
        assert_eq!(code_to, 124);
        srv_to.abort();

        // 4. Clean exited 0 returns Ok(0).
        let (base_ok, srv_ok) = spawn_sse_mock(
            "event: start\ndata: {\"attach_ms\":1.0}\n\nevent: exit\ndata: {\"status\":\"exited\",\"exit_code\":0,\"committed_version\":\"abcdef0123456789\"}\n\n",
        )
        .await;
        let code_ok = handle_exec_http(
            &base_ok,
            None,
            "ws1".to_string(),
            "main".to_string(),
            ExecCommand::Shell("true".to_string()),
            Some(true),
            false,
            None,
            None,
            None,
            false,
            None,
            true,
        )
        .await
        .unwrap();
        assert_eq!(code_ok, 0);
        srv_ok.abort();
    }

    #[test]
    fn resolve_gc_options_forwards_pg_pool_size_and_env_fallbacks() {
        // 1. Env fallback populates pg_pool_size and s3_cache_mb when CLI flags are omitted.
        let cli = Cli::try_parse_from(["kelson", "gc"]).unwrap();
        let Commands::Gc { storage, json } = cli.command else {
            panic!("expected Gc");
        };
        let env_opts = resolve_gc_options_with_env(None, storage, json, |k| match k {
            "KELSON_PG_POOL_SIZE" => Some("32".to_string()),
            "KELSON_S3_CACHE_MB" => Some("256".to_string()),
            "KELSON_S3_REGION" => Some("us-west-2".to_string()),
            _ => None,
        });
        assert_eq!(env_opts.pg_pool_size, Some(32));
        assert_eq!(env_opts.s3_cache_mb, Some(256));
        assert_eq!(env_opts.s3_region.as_deref(), Some("us-west-2"));

        // 2. Explicit CLI flags override env fallbacks.
        let cli_flags =
            Cli::try_parse_from(["kelson", "gc", "--pg-pool-size", "12", "--s3-cache-mb", "0"])
                .unwrap();
        let Commands::Gc { storage, json } = cli_flags.command else {
            panic!("expected Gc");
        };
        let flag_opts = resolve_gc_options_with_env(None, storage, json, |k| match k {
            "KELSON_PG_POOL_SIZE" => Some("32".to_string()),
            "KELSON_S3_CACHE_MB" => Some("256".to_string()),
            _ => None,
        });
        assert_eq!(flag_opts.pg_pool_size, Some(12));
        assert_eq!(flag_opts.s3_cache_mb, Some(0));
    }
}
