#[cfg(not(unix))]
use crate::local::ensure_no_symlink_ancestors_in_dir;
use crate::local::{
    CheckpointOverlayParams, ResumeBranchGuard, archive_checkpoint_overlay,
    configured_max_duration_sec, emit_exec_chunk_cancellable, extract_tree_symlinks, make_workdir,
    prepare_scratch_dir_private, remove_dir_best_effort, resolve_checkpoint_archive_path,
    restore_checkpoint_overlay_with_known_symlinks, restore_scratch_dirs_with_known_symlinks,
    save_scratch_dirs, validate_max_duration_sec, wait_for_cancel, wipe_non_scratch_tree,
};
#[cfg(unix)]
use crate::local::{
    DirWalkFrame, MAX_OPEN_WALK_FDS, dup_dir_fd, ensure_top_walk_fd_readonly, evict_walk_fds,
    open_dir_at_nofollow_readonly, open_dir_nofollow_readonly, read_dir_entry_names, stat_dev_ino,
};
use crate::{
    AttachmentHandle, BoxFuture, CommitAttachmentResult, ComputeBackend, EgressProxy,
    EgressProxyConfig, EgressRequestHook, ExecChunk, ExecCommand, ExecDetailedResult, ExecResult,
    ExecSpec, ExecStatus, ExecStream, HandoffMetrics, StagedReport, build_ca_bundle_with_extra_pem,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use kelson_core::types::ReadOnlyMount;
use kelson_core::{
    Actor, AttachmentId, BranchName, ComputeSpec, KelsonError, NetworkMode, Provenance, Result,
    SnapshotId, SubtreePolicy, VersionId, WorkspaceId,
};
use kelson_fs::{
    FileTree, WorkspaceStore, normalize_dir_path, normalize_rel_path, replay_dir_delta_to_tx,
    validate_symlink_target,
};
use kelson_tx::{MachineCheckpoint, TxStore};
#[cfg(unix)]
use std::collections::HashSet;
use std::collections::{BTreeMap, BTreeSet};
#[cfg(unix)]
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

const CONTAINER_EGRESS_CA_BUNDLE_PATH: &str = "/etc/kelson/egress-ca-bundle.pem";
const DEFAULT_DOCKER_GPU_IMAGE: &str = "pytorch/pytorch:2.6.0-cuda12.6-cudnn9-runtime";
const DEFAULT_MAX_VCPU: u32 = 32;
const DEFAULT_MAX_MEMORY_MIB: u32 = 65_536;
const DEFAULT_MAX_PIDS_LIMIT: u32 = 65_536;
const DEFAULT_SANDBOX_UID: u32 = 65_532;
const DEFAULT_GPU_TMPFS_MIB: u32 = 1024;
const MAX_GPU_TMPFS_MIB: u32 = 16_384;
const DEFAULT_ALLOWED_CACHE_ROOTS: &[&str] = &["/cache", "/var/cache/kelson", "/mnt/kelson-cache"];

fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

fn configured_max_vcpu() -> u32 {
    std::env::var("KELSON_MAX_VCPU")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_MAX_VCPU)
}

fn configured_max_memory_mib() -> u32 {
    std::env::var("KELSON_MAX_MEMORY_MIB")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_MAX_MEMORY_MIB)
}

fn validate_resource_limits(spec: &ComputeSpec) -> Result<()> {
    let max_vcpu = configured_max_vcpu();
    if spec.vcpu > max_vcpu {
        return Err(KelsonError::InvalidArgument(format!(
            "requested vcpu {} exceeds maximum allowed ({max_vcpu})",
            spec.vcpu
        )));
    }
    let max_mem = configured_max_memory_mib();
    if spec.memory_mib > max_mem {
        return Err(KelsonError::InvalidArgument(format!(
            "requested memory_mib {} exceeds maximum allowed ({max_mem})",
            spec.memory_mib
        )));
    }
    if let Some(shm) = spec.shm_size_mib
        && (shm == 0 || shm > max_mem)
    {
        return Err(KelsonError::InvalidArgument(format!(
            "requested shm_size_mib {shm} must be within 1..={max_mem}"
        )));
    }
    if let Some(pids) = spec.pids_limit
        && (pids == 0 || pids > DEFAULT_MAX_PIDS_LIMIT)
    {
        return Err(KelsonError::InvalidArgument(format!(
            "requested pids_limit {pids} must be within 1..={DEFAULT_MAX_PIDS_LIMIT}"
        )));
    }
    validate_max_duration_sec(spec.max_duration_sec)?;
    Ok(())
}

/// Represents a single discoverable host GPU device exposed via NVIDIA CDI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuDevice {
    /// Concrete CDI device ID or NVIDIA UUID/MIG identifier (never `"all"`).
    pub id: String,
    /// Optional GPU model/type hint (e.g. `"NVIDIA H100 80GB HBM3"` or `"L40S"`).
    pub gpu_type: Option<String>,
}

struct GpuPoolState {
    devices: Vec<GpuDevice>,
    in_use: BTreeSet<String>,
}

/// Thread-safe host GPU device pool backing per-attachment NVIDIA CDI allocation
/// (`--device=nvidia.com/gpu=<id>`). Never exposes `--gpus all`.
#[derive(Clone)]
pub struct GpuDevicePool {
    state: Arc<Mutex<GpuPoolState>>,
}

/// RAII allocation guard returning allocated GPU device IDs to [`GpuDevicePool`] on drop.
pub struct GpuAllocationGuard {
    pool: Arc<Mutex<GpuPoolState>>,
    device_ids: Vec<String>,
}

impl GpuAllocationGuard {
    pub fn device_ids(&self) -> &[String] {
        &self.device_ids
    }

    /// Formats NVIDIA CDI device flags (`--device=nvidia.com/gpu=<id>`) for `docker run`.
    pub fn cdi_device_args(&self) -> Vec<String> {
        self.device_ids
            .iter()
            .map(|id| format!("--device=nvidia.com/gpu={id}"))
            .collect()
    }
}

impl Drop for GpuAllocationGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.pool.lock() {
            for id in &self.device_ids {
                guard.in_use.remove(id);
            }
        }
    }
}

fn sanitize_gpu_device_id(raw: &str) -> Option<String> {
    let unquoted = raw.trim().trim_matches('"').trim_matches('\'').trim();
    let stripped = unquoted
        .strip_prefix("nvidia.com/gpu=")
        .unwrap_or(unquoted)
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim();
    if stripped.is_empty()
        || stripped.eq_ignore_ascii_case("all")
        || stripped.eq_ignore_ascii_case("none")
        || stripped
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
    {
        return None;
    }
    Some(stripped.to_string())
}

/// Strips an unquoted YAML `# ...` comment from a scalar line.
fn strip_yaml_inline_comment(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_space = true;
    for (idx, ch) in s.char_indices() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                prev_space = false;
            }
            '"' if !in_single => {
                in_double = !in_double;
                prev_space = false;
            }
            '#' if !in_single && !in_double && prev_space => {
                return &s[..idx];
            }
            c if c.is_whitespace() => {
                prev_space = true;
            }
            _ => {
                prev_space = false;
            }
        }
    }
    s
}

fn unquote_yaml_scalar(raw: &str) -> &str {
    strip_yaml_inline_comment(raw)
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim()
}

fn is_yaml_seq_dash(trimmed: &str) -> bool {
    trimmed == "-" || trimmed.starts_with("- ") || trimmed.starts_with("-\t")
}

/// Ranks GPU CDI device aliases referring to the same physical `deviceNodes`:
/// GPU/MIG UUIDs (`GPU-...` / `MIG-...`) > canonical numeric/MIG index (`0`, `0:0`) > other alias.
fn gpu_cdi_id_priority(id: &str) -> u8 {
    if id.starts_with("GPU-") || id.starts_with("MIG-") {
        3
    } else if id.bytes().all(|b| b.is_ascii_digit())
        || id.split_once(':').is_some_and(|(a, b)| {
            !a.is_empty()
                && !b.is_empty()
                && a.bytes().all(|c| c.is_ascii_digit())
                && b.bytes().all(|c| c.is_ascii_digit())
        })
    {
        2
    } else {
        1
    }
}

struct ParsedCdiEntry {
    id: String,
    device_nodes: BTreeSet<String>,
}

fn deduplicate_cdi_entries(raw_entries: Vec<ParsedCdiEntry>) -> Vec<GpuDevice> {
    let mut out: Vec<ParsedCdiEntry> = Vec::new();
    let mut by_nodes: BTreeMap<Vec<String>, usize> = BTreeMap::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();

    for entry in raw_entries {
        if !entry.device_nodes.is_empty() {
            let key: Vec<String> = entry.device_nodes.iter().cloned().collect();
            if let Some(&slot) = by_nodes.get(&key) {
                let existing = &mut out[slot];
                if gpu_cdi_id_priority(&entry.id) > gpu_cdi_id_priority(&existing.id) {
                    seen_ids.remove(&existing.id);
                    if seen_ids.insert(entry.id.clone()) {
                        existing.id = entry.id;
                    }
                }
                continue;
            }
            if !seen_ids.insert(entry.id.clone()) {
                continue;
            }
            let slot = out.len();
            by_nodes.insert(key, slot);
            out.push(entry);
        } else if seen_ids.insert(entry.id.clone()) {
            out.push(entry);
        }
    }

    out.into_iter()
        .map(|e| GpuDevice {
            id: e.id,
            gpu_type: None,
        })
        .collect()
}

fn parse_cdi_json_entries(json_text: &str, out: &mut Vec<ParsedCdiEntry>) -> bool {
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(json_text) else {
        return false;
    };
    let Some(kind) = doc.get("kind").and_then(|k| k.as_str()) else {
        return false;
    };
    if !kind.eq_ignore_ascii_case("nvidia.com/gpu") {
        return true;
    }
    let Some(devices) = doc.get("devices").and_then(|d| d.as_array()) else {
        return true;
    };
    for dev in devices {
        let Some(name_raw) = dev.get("name").and_then(|n| n.as_str()) else {
            continue;
        };
        let Some(id) = sanitize_gpu_device_id(name_raw) else {
            continue;
        };
        let mut device_nodes = BTreeSet::new();
        if let Some(nodes) = dev
            .get("containerEdits")
            .and_then(|ce| ce.get("deviceNodes"))
            .and_then(|dn| dn.as_array())
        {
            for node in nodes {
                let host_path = node
                    .get("hostPath")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let path = node
                    .get("path")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(phys) = host_path.or(path) {
                    device_nodes.insert(phys.to_string());
                }
            }
        }
        out.push(ParsedCdiEntry { id, device_nodes });
    }
    true
}

fn parse_cdi_yaml_document(lines: &[&str], out: &mut Vec<ParsedCdiEntry>) {
    let mut doc_kind: Option<String> = None;
    let mut doc_entries: Vec<ParsedCdiEntry> = Vec::new();

    let mut in_devices = false;
    let mut devices_indent: usize = 0;
    let mut item_dash_indent: Option<usize> = None;

    let mut in_entry = false;
    let mut cur_name: Option<String> = None;
    let mut cur_nodes: BTreeSet<String> = BTreeSet::new();

    let mut in_container_edits = false;
    let mut container_edits_col: usize = 0;

    let mut in_device_nodes = false;
    let mut device_nodes_col: usize = 0;
    let mut node_dash_indent: Option<usize> = None;
    let mut cur_node_path: Option<String> = None;
    let mut cur_node_host_path: Option<String> = None;

    let flush_node = |cur_node_path: &mut Option<String>,
                      cur_node_host_path: &mut Option<String>,
                      cur_nodes: &mut BTreeSet<String>| {
        if let Some(phys) = cur_node_host_path.take().or_else(|| cur_node_path.take())
            && !phys.is_empty()
        {
            cur_nodes.insert(phys);
        }
        *cur_node_path = None;
        *cur_node_host_path = None;
    };

    let flush_entry = |in_entry: &mut bool,
                       cur_name: &mut Option<String>,
                       cur_nodes: &mut BTreeSet<String>,
                       cur_node_path: &mut Option<String>,
                       cur_node_host_path: &mut Option<String>,
                       doc_entries: &mut Vec<ParsedCdiEntry>| {
        flush_node(cur_node_path, cur_node_host_path, cur_nodes);
        if *in_entry {
            if let Some(raw_name) = cur_name.take()
                && let Some(id) = sanitize_gpu_device_id(&raw_name)
            {
                doc_entries.push(ParsedCdiEntry {
                    id,
                    device_nodes: std::mem::take(cur_nodes),
                });
            }
            cur_nodes.clear();
            *in_entry = false;
        }
    };

    for &line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();

        if in_devices
            && (indent < devices_indent || (indent == devices_indent && !is_yaml_seq_dash(trimmed)))
        {
            flush_entry(
                &mut in_entry,
                &mut cur_name,
                &mut cur_nodes,
                &mut cur_node_path,
                &mut cur_node_host_path,
                &mut doc_entries,
            );
            in_devices = false;
            item_dash_indent = None;
            in_container_edits = false;
            in_device_nodes = false;
            node_dash_indent = None;
        }

        if !in_devices {
            if indent == 0 {
                if let Some(rest) = trimmed.strip_prefix("kind:") {
                    let kind = unquote_yaml_scalar(rest);
                    if !kind.is_empty() {
                        doc_kind = Some(kind.to_string());
                    }
                    continue;
                }
                if let Some(rest) = trimmed.strip_prefix("devices:") {
                    let val = strip_yaml_inline_comment(rest).trim();
                    if val != "[]" {
                        in_devices = true;
                        devices_indent = indent;
                        item_dash_indent = None;
                    }
                    continue;
                }
            }
            continue;
        }

        // Inside `devices:`: detect new device sequence item.
        if is_yaml_seq_dash(trimmed)
            && (item_dash_indent.is_none() || Some(indent) == item_dash_indent)
        {
            flush_entry(
                &mut in_entry,
                &mut cur_name,
                &mut cur_nodes,
                &mut cur_node_path,
                &mut cur_node_host_path,
                &mut doc_entries,
            );
            item_dash_indent = Some(indent);
            in_entry = true;
            in_container_edits = false;
            in_device_nodes = false;
            node_dash_indent = None;

            let after_dash = trimmed[1..].trim_start();
            if after_dash.is_empty() {
                continue;
            }
            let field_col = indent + (trimmed.len() - after_dash.len());
            if let Some(rest) = after_dash.strip_prefix("name:") {
                let scalar = unquote_yaml_scalar(rest);
                if !scalar.is_empty() {
                    cur_name = Some(scalar.to_string());
                }
            } else if let Some(rest) = after_dash.strip_prefix("containerEdits:") {
                let val = strip_yaml_inline_comment(rest).trim();
                if val != "{}" {
                    in_container_edits = true;
                    container_edits_col = field_col;
                }
            }
            continue;
        }

        if !in_entry {
            continue;
        }

        // Exit nested `deviceNodes:` / `containerEdits:` blocks when indentation dedents back.
        if in_device_nodes
            && (indent < device_nodes_col
                || (indent == device_nodes_col && !is_yaml_seq_dash(trimmed)))
        {
            flush_node(&mut cur_node_path, &mut cur_node_host_path, &mut cur_nodes);
            in_device_nodes = false;
            node_dash_indent = None;
        }
        if in_container_edits && indent <= container_edits_col {
            in_container_edits = false;
        }

        if in_device_nodes {
            if is_yaml_seq_dash(trimmed)
                && (node_dash_indent.is_none() || Some(indent) == node_dash_indent)
            {
                flush_node(&mut cur_node_path, &mut cur_node_host_path, &mut cur_nodes);
                node_dash_indent = Some(indent);
                let after_dash = trimmed[1..].trim_start();
                if let Some(rest) = after_dash.strip_prefix("hostPath:") {
                    let s = unquote_yaml_scalar(rest);
                    if !s.is_empty() {
                        cur_node_host_path = Some(s.to_string());
                    }
                } else if let Some(rest) = after_dash.strip_prefix("path:") {
                    let s = unquote_yaml_scalar(rest);
                    if !s.is_empty() {
                        cur_node_path = Some(s.to_string());
                    }
                }
            } else if let Some(rest) = trimmed.strip_prefix("hostPath:") {
                let s = unquote_yaml_scalar(rest);
                if !s.is_empty() {
                    cur_node_host_path = Some(s.to_string());
                }
            } else if let Some(rest) = trimmed.strip_prefix("path:") {
                let s = unquote_yaml_scalar(rest);
                if !s.is_empty() {
                    cur_node_path = Some(s.to_string());
                }
            }
            continue;
        }

        if in_container_edits {
            if let Some(rest) = trimmed.strip_prefix("deviceNodes:") {
                let val = strip_yaml_inline_comment(rest).trim();
                if val != "[]" {
                    in_device_nodes = true;
                    device_nodes_col = indent;
                    node_dash_indent = None;
                }
            }
            continue;
        }

        // Top-level fields of the current `devices[]` item.
        if let Some(rest) = trimmed.strip_prefix("name:") {
            let scalar = unquote_yaml_scalar(rest);
            if !scalar.is_empty() {
                cur_name = Some(scalar.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("containerEdits:") {
            let val = strip_yaml_inline_comment(rest).trim();
            if val != "{}" {
                in_container_edits = true;
                container_edits_col = indent;
            }
        }
    }

    flush_entry(
        &mut in_entry,
        &mut cur_name,
        &mut cur_nodes,
        &mut cur_node_path,
        &mut cur_node_host_path,
        &mut doc_entries,
    );

    if doc_kind
        .as_deref()
        .is_some_and(|k| k.eq_ignore_ascii_case("nvidia.com/gpu"))
    {
        out.extend(doc_entries);
    }
}

fn parse_cdi_yaml_entries(yaml: &str, out: &mut Vec<ParsedCdiEntry>) {
    let mut cur_doc: Vec<&str> = Vec::new();
    for line in yaml.lines() {
        let trimmed = line.trim();
        if trimmed == "---" || trimmed == "..." {
            if !cur_doc.is_empty() {
                parse_cdi_yaml_document(&cur_doc, out);
                cur_doc.clear();
            }
            continue;
        }
        cur_doc.push(line);
    }
    if !cur_doc.is_empty() {
        parse_cdi_yaml_document(&cur_doc, out);
    }
}

impl GpuDevicePool {
    /// Discovers host GPUs in priority order:
    /// 1. `KELSON_GPU_DEVICES` env var (comma-separated concrete device IDs/UUIDs; `"all"`/`"none"` rejected)
    /// 2. `/var/run/cdi` and `/etc/cdi` (`*.yaml`, `*.yml`, `*.json` NVIDIA CDI specs)
    /// 3. `nvidia-smi -L` UUIDs
    pub fn discover() -> Self {
        if let Ok(raw) = std::env::var("KELSON_GPU_DEVICES") {
            let devices = Self::parse_env_devices(&raw);
            return Self::from_devices(devices);
        }
        let cdi_devices =
            Self::discover_cdi_devices_in_dirs(&[Path::new("/var/run/cdi"), Path::new("/etc/cdi")]);
        if !cdi_devices.is_empty() {
            return Self::from_devices(cdi_devices);
        }
        if let Ok(out) = std::process::Command::new("nvidia-smi")
            .arg("-L")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let devices = Self::parse_nvidia_smi_list(&text);
            if !devices.is_empty() {
                return Self::from_devices(devices);
            }
        }
        Self::from_devices(Vec::new())
    }

    /// Scans `dirs` in order for all `*.yaml`, `*.yml`, and `*.json` CDI spec files (sorted
    /// deterministically per directory) and deduplicates aliases across all specs via
    /// [`deduplicate_cdi_entries`].
    pub(crate) fn discover_cdi_devices_in_dirs(dirs: &[&Path]) -> Vec<GpuDevice> {
        let mut raw_entries: Vec<ParsedCdiEntry> = Vec::new();
        for dir in dirs {
            let Ok(rd) = fs::read_dir(dir) else {
                continue;
            };
            let mut spec_paths: Vec<PathBuf> = rd
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| {
                    path.is_file()
                        && path
                            .extension()
                            .and_then(|ext| ext.to_str())
                            .is_some_and(|ext| {
                                ext.eq_ignore_ascii_case("yaml")
                                    || ext.eq_ignore_ascii_case("yml")
                                    || ext.eq_ignore_ascii_case("json")
                            })
                })
                .collect();
            spec_paths.sort();
            for path in spec_paths {
                let Ok(contents) = fs::read_to_string(&path) else {
                    continue;
                };
                let is_json = path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
                if is_json {
                    let _ = parse_cdi_json_entries(&contents, &mut raw_entries);
                } else if !(contents.trim_start().starts_with('{')
                    && parse_cdi_json_entries(&contents, &mut raw_entries))
                {
                    parse_cdi_yaml_entries(&contents, &mut raw_entries);
                }
            }
        }
        deduplicate_cdi_entries(raw_entries)
    }

    pub fn from_devices(devices: Vec<GpuDevice>) -> Self {
        let mut seen = BTreeSet::new();
        let mut deduped = Vec::new();
        for d in devices {
            if let Some(clean_id) = sanitize_gpu_device_id(&d.id)
                && seen.insert(clean_id.clone())
            {
                deduped.push(GpuDevice {
                    id: clean_id,
                    gpu_type: d.gpu_type,
                });
            }
        }
        Self {
            state: Arc::new(Mutex::new(GpuPoolState {
                devices: deduped,
                in_use: BTreeSet::new(),
            })),
        }
    }

    pub fn from_device_ids<I, S>(ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let devices = ids
            .into_iter()
            .map(|id| GpuDevice {
                id: id.into(),
                gpu_type: None,
            })
            .collect();
        Self::from_devices(devices)
    }

    pub fn parse_env_devices(raw: &str) -> Vec<GpuDevice> {
        let mut out = Vec::new();
        for tok in raw.split(',') {
            if let Some(id) = sanitize_gpu_device_id(tok) {
                out.push(GpuDevice { id, gpu_type: None });
            }
        }
        out
    }

    /// Parses concrete `kind: nvidia.com/gpu` device names from an NVIDIA CDI YAML (or JSON)
    /// specification, rejecting `all`/`none` and non-GPU CDI kinds, and deduplicating aliases
    /// that map to identical physical `deviceNodes` (preferring GPU UUIDs `GPU-...` or canonical
    /// indices).
    pub fn parse_cdi_yaml_devices(yaml: &str) -> Vec<GpuDevice> {
        let mut raw_entries: Vec<ParsedCdiEntry> = Vec::new();
        if yaml.trim_start().starts_with('{') && parse_cdi_json_entries(yaml, &mut raw_entries) {
            return deduplicate_cdi_entries(raw_entries);
        }
        parse_cdi_yaml_entries(yaml, &mut raw_entries);
        deduplicate_cdi_entries(raw_entries)
    }

    /// Parses `nvidia-smi -L` lines into [`GpuDevice`] entries with UUIDs and model names.
    /// On MIG-enabled GPUs, child `MIG-...` lines replace their parent `GPU-...` entry and
    /// inherit the parent's `gpu_type` so physical GPUs are never double-allocated.
    pub fn parse_nvidia_smi_list(output: &str) -> Vec<GpuDevice> {
        let mut out = Vec::new();
        let mut current_parent: Option<GpuDevice> = None;
        let mut current_migs: Vec<GpuDevice> = Vec::new();

        let flush_parent = |out: &mut Vec<GpuDevice>,
                            current_parent: &mut Option<GpuDevice>,
                            current_migs: &mut Vec<GpuDevice>| {
            if !current_migs.is_empty() {
                out.append(current_migs);
                *current_parent = None;
            } else if let Some(parent) = current_parent.take() {
                out.push(parent);
            }
        };

        for line in output.lines() {
            let trimmed = line.trim();
            let Some((_, after_uuid)) = trimmed.split_once("UUID:") else {
                continue;
            };
            let uuid_raw = after_uuid.split(')').next().unwrap_or("").trim();
            let Some(id) = sanitize_gpu_device_id(uuid_raw) else {
                continue;
            };
            let is_mig = trimmed.starts_with("MIG ") || id.starts_with("MIG-");
            if is_mig {
                let inherited_type = current_parent.as_ref().and_then(|p| p.gpu_type.clone());
                current_migs.push(GpuDevice {
                    id,
                    gpu_type: inherited_type,
                });
            } else {
                flush_parent(&mut out, &mut current_parent, &mut current_migs);
                let gpu_type = trimmed
                    .split_once(':')
                    .and_then(|(_, rest)| rest.split("(UUID:").next())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                current_parent = Some(GpuDevice { id, gpu_type });
            }
        }
        flush_parent(&mut out, &mut current_parent, &mut current_migs);
        out
    }

    pub fn total_count(&self) -> usize {
        self.state.lock().map(|s| s.devices.len()).unwrap_or(0)
    }

    pub fn allocated_count(&self) -> usize {
        self.state.lock().map(|s| s.in_use.len()).unwrap_or(0)
    }

    pub fn available_count(&self) -> usize {
        self.state
            .lock()
            .map(|s| s.devices.len().saturating_sub(s.in_use.len()))
            .unwrap_or(0)
    }

    /// Allocates exactly `count` concrete GPU devices from the pool, preferring devices matching
    /// `preferred_type` (case-insensitive substring match; untyped devices match any request).
    pub fn allocate(&self, count: u32, preferred_type: Option<&str>) -> Result<GpuAllocationGuard> {
        if count == 0 {
            return Err(KelsonError::InvalidArgument(
                "gpu.count must be >= 1".to_string(),
            ));
        }
        let need = count as usize;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KelsonError::Internal("gpu_pool mutex poisoned".to_string()))?;

        let want_type = preferred_type
            .map(str::trim)
            .filter(|s| {
                !s.is_empty() && !s.eq_ignore_ascii_case("any") && !s.eq_ignore_ascii_case("gpu")
            })
            .map(|s| s.to_ascii_lowercase());

        let mut selected = Vec::with_capacity(need);
        // First pass: exact/substring model matches.
        if let Some(ref want) = want_type {
            for dev in &guard.devices {
                if selected.len() == need {
                    break;
                }
                if guard.in_use.contains(&dev.id) {
                    continue;
                }
                if let Some(ref ty) = dev.gpu_type
                    && ty.to_ascii_lowercase().contains(want)
                {
                    selected.push(dev.id.clone());
                }
            }
        }
        // Second pass: untyped devices (e.g. CDI YAML / KELSON_GPU_DEVICES) or any device if untyped request.
        for dev in &guard.devices {
            if selected.len() == need {
                break;
            }
            if guard.in_use.contains(&dev.id) || selected.contains(&dev.id) {
                continue;
            }
            let eligible = match (&want_type, &dev.gpu_type) {
                (None, _) => true,
                (Some(_), None) => true,
                (Some(want), Some(ty)) => ty.to_ascii_lowercase().contains(want),
            };
            if eligible {
                selected.push(dev.id.clone());
            }
        }

        if selected.len() < need {
            let avail = guard.devices.len().saturating_sub(guard.in_use.len());
            return Err(KelsonError::Conflict(format!(
                "insufficient GPUs available: requested {need} (type={preferred_type:?}), matched {}, total available {avail}/{} (configure KELSON_GPU_DEVICES or NVIDIA CDI)",
                selected.len(),
                guard.devices.len()
            )));
        }

        for id in &selected {
            guard.in_use.insert(id.clone());
        }
        Ok(GpuAllocationGuard {
            pool: Arc::clone(&self.state),
            device_ids: selected,
        })
    }
}

fn validate_abs_mount_path(label: &str, raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with('/')
        || trimmed == "/"
        || trimmed
            .chars()
            .any(|c| c == '\0' || c == ':' || c.is_control() || c.is_whitespace())
    {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid {label} path for read-only cache mount: {raw:?}"
        )));
    }
    let path = Path::new(trimmed);
    for comp in path.components() {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            return Err(KelsonError::InvalidArgument(format!(
                "{label} path must be canonical (no '.' or '..' segments): {raw:?}"
            )));
        }
    }
    if trimmed
        .split('/')
        .skip(1)
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(KelsonError::InvalidArgument(format!(
            "{label} path must be canonical (no empty, '.', or '..' segments): {raw:?}"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_ro_cache_mount_syntax(mount: &ReadOnlyMount) -> Result<ReadOnlyMount> {
    let host_path = validate_abs_mount_path("host_path", &mount.host_path)?;
    let guest_path = validate_abs_mount_path("guest_path", &mount.guest_path)?;
    for forbidden in [
        "/workspace",
        "/tmp",
        "/var/tmp",
        "/etc",
        "/proc",
        "/sys",
        "/dev",
    ] {
        if guest_path == forbidden
            || guest_path
                .strip_prefix(forbidden)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return Err(KelsonError::InvalidArgument(format!(
                "cache mount guest_path {guest_path:?} collides with reserved container path {forbidden}"
            )));
        }
    }
    Ok(ReadOnlyMount {
        host_path,
        guest_path,
    })
}

fn parse_env_ro_cache_mounts() -> Result<Vec<ReadOnlyMount>> {
    let Ok(raw) = std::env::var("KELSON_DOCKER_RO_CACHE_MOUNTS") else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((host, guest)) = trimmed.split_once(':') else {
            return Err(KelsonError::InvalidArgument(format!(
                "invalid KELSON_DOCKER_RO_CACHE_MOUNTS entry {trimmed:?}: expected '<host_path>:<guest_path>'"
            )));
        };
        out.push(validate_ro_cache_mount_syntax(&ReadOnlyMount {
            host_path: host.to_string(),
            guest_path: guest.to_string(),
        })?);
    }
    Ok(out)
}

fn validate_spec_cache_mount_host_root_with_roots(
    mount: &ReadOnlyMount,
    operator_mounts: &[ReadOnlyMount],
    allowed_roots: &[PathBuf],
) -> Result<ReadOnlyMount> {
    let host_p = Path::new(&mount.host_path);
    let canonical_host = fs::canonicalize(host_p).map_err(|e| {
        KelsonError::InvalidArgument(format!(
            "cache mount host_path {:?} must already exist on the host and pass canonicalization: {e}",
            mount.host_path
        ))
    })?;
    let canonical_str = canonical_host
        .to_str()
        .ok_or_else(|| {
            KelsonError::InvalidArgument(format!(
                "cache mount host_path {:?} canonicalized to non-UTF-8 path",
                mount.host_path
            ))
        })?
        .to_string();
    if canonical_str.contains(':')
        || canonical_str
            .chars()
            .any(|c| c.is_control() || c == '\0' || c == '\n' || c == '\r')
    {
        return Err(KelsonError::InvalidArgument(format!(
            "cache mount canonical host_path {:?} contains forbidden characters",
            canonical_str
        )));
    }

    let canonical_mount = ReadOnlyMount {
        host_path: canonical_str,
        guest_path: mount.guest_path.clone(),
    };

    if operator_mounts.iter().any(|m| {
        if m.host_path == mount.host_path || m.host_path == canonical_mount.host_path {
            return true;
        }
        fs::canonicalize(&m.host_path)
            .ok()
            .is_some_and(|op_canon| op_canon == canonical_host)
    }) {
        return Ok(canonical_mount);
    }

    for root in allowed_roots {
        let Ok(canonical_root) = fs::canonicalize(root) else {
            continue;
        };
        if canonical_host.starts_with(&canonical_root) {
            return Ok(canonical_mount);
        }
    }
    Err(KelsonError::InvalidArgument(format!(
        "cache mount host_path {:?} is outside allowed cache roots (set KELSON_DOCKER_ALLOWED_CACHE_ROOTS or KELSON_DOCKER_RO_CACHE_MOUNTS)",
        mount.host_path
    )))
}

fn validate_spec_cache_mount_host_root(
    mount: &ReadOnlyMount,
    operator_mounts: &[ReadOnlyMount],
) -> Result<ReadOnlyMount> {
    let allowed_roots: Vec<PathBuf> = match std::env::var("KELSON_DOCKER_ALLOWED_CACHE_ROOTS") {
        Ok(raw) => raw
            .split(',')
            .map(str::trim)
            .filter(|s| s.starts_with('/') && !s.contains(".."))
            .map(PathBuf::from)
            .collect(),
        Err(_) => DEFAULT_ALLOWED_CACHE_ROOTS
            .iter()
            .map(PathBuf::from)
            .collect(),
    };
    validate_spec_cache_mount_host_root_with_roots(mount, operator_mounts, &allowed_roots)
}

fn configured_gpu_tmpfs_mib() -> u32 {
    std::env::var("KELSON_DOCKER_GPU_TMPFS_MIB")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.clamp(256, MAX_GPU_TMPFS_MIB))
        .unwrap_or(DEFAULT_GPU_TMPFS_MIB)
}

fn configured_gpu_runtime() -> Result<Option<String>> {
    let Ok(raw) = std::env::var("KELSON_DOCKER_GPU_RUNTIME") else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid KELSON_DOCKER_GPU_RUNTIME value: {trimmed:?}"
        )));
    }
    Ok(Some(trimmed.to_string()))
}

#[cfg(unix)]
fn resolve_sandbox_uid_gid(euid: u32, egid: u32) -> (u32, u32) {
    if euid != 0 {
        return (euid, egid);
    }
    let uid = std::env::var("KELSON_DOCKER_SANDBOX_UID")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&u| u > 0)
        .unwrap_or(DEFAULT_SANDBOX_UID);
    let gid = std::env::var("KELSON_DOCKER_SANDBOX_GID")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&g| g > 0)
        .unwrap_or(uid);
    (uid, gid)
}

/// Iteratively chowns a directory tree rooted at `dir_fd` using FD-pinned
/// `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC` traversal with a strictly bounded open-FD window
/// (matching `local.rs` iterative walkers) so deep valid workspace/scratch trees (depth 65..=128
/// and beyond) are properly chowned without exhausting stack space or FDs, and symlinks are never
/// followed.
#[cfg(unix)]
fn lchown_dir_fd_recursive(dir_fd: RawFd, uid: u32, gid: u32, _depth: usize) {
    let Ok(root_fd) = dup_dir_fd(dir_fd) else {
        return;
    };
    unsafe {
        libc::fchown(root_fd.as_raw_fd(), uid, gid);
    }
    let Ok(root_dev_ino) = stat_dev_ino(root_fd.as_raw_fd()) else {
        return;
    };
    let Ok(root_pending) = read_dir_entry_names(root_fd.as_raw_fd()) else {
        return;
    };

    let mut visited_dirs = HashSet::new();
    visited_dirs.insert(root_dev_ino);
    let mut stack = vec![DirWalkFrame {
        name: None,
        fd: Some(root_fd),
        pending: root_pending,
        dev_ino: root_dev_ino,
    }];
    let mut open_fds = 1usize;

    while !stack.is_empty() {
        let Some(next_name) = stack.last_mut().and_then(|f| f.pending.pop()) else {
            let finished = stack.pop().expect("non-empty stack");
            if finished.fd.is_some() {
                open_fds -= 1;
            }
            continue;
        };
        let Ok(c_name) = CString::new(next_name.as_bytes()) else {
            continue;
        };
        let Ok(parent_fd) = ensure_top_walk_fd_readonly(&mut stack, &mut open_fds) else {
            let aborted = stack.pop().expect("non-empty stack");
            if aborted.fd.is_some() {
                open_fds -= 1;
            }
            continue;
        };
        match open_dir_at_nofollow_readonly(parent_fd, &c_name) {
            Ok(child_fd) => {
                let Ok(child_dev_ino) = stat_dev_ino(child_fd.as_raw_fd()) else {
                    continue;
                };
                if !visited_dirs.insert(child_dev_ino) {
                    continue;
                }
                unsafe {
                    libc::fchown(child_fd.as_raw_fd(), uid, gid);
                }
                let Ok(child_pending) = read_dir_entry_names(child_fd.as_raw_fd()) else {
                    continue;
                };
                if !child_pending.is_empty() {
                    evict_walk_fds(
                        &mut stack,
                        &mut open_fds,
                        MAX_OPEN_WALK_FDS.saturating_sub(1),
                    );
                    stack.push(DirWalkFrame {
                        name: Some(c_name),
                        fd: Some(child_fd),
                        pending: child_pending,
                        dev_ino: child_dev_ino,
                    });
                    open_fds += 1;
                }
            }
            Err(err) => {
                if err.raw_os_error() != Some(libc::ENOENT) {
                    unsafe {
                        libc::fchownat(
                            parent_fd,
                            c_name.as_ptr(),
                            uid,
                            gid,
                            libc::AT_SYMLINK_NOFOLLOW,
                        );
                    }
                }
            }
        }
    }
}

#[cfg(unix)]
fn lchown_tree_recursive(path: &Path, uid: u32, gid: u32, _depth: usize) {
    match open_dir_nofollow_readonly(path) {
        Ok(root_fd) => lchown_dir_fd_recursive(root_fd.as_raw_fd(), uid, gid, 0),
        Err(err) if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) => {
            if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
                unsafe {
                    libc::lchown(c_path.as_ptr(), uid, gid);
                }
            }
        }
        Err(_) => {}
    }
}

/// Returns true if the Docker CLI can talk to a live daemon.
pub fn has_docker() -> bool {
    std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn remove_docker_network_sync(network_name: &str) {
    let _ = std::process::Command::new("docker")
        .args(["network", "rm", network_name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

async fn remove_docker_network_async(network_name: &str) {
    let _ = Command::new("docker")
        .args(["network", "rm", network_name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
}

/// Parses the gateway IP from `docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}}|{{.Subnet}}\n{{end}}'`.
/// Falls back to deriving the first host address (`.1` / `::1`) from `.Subnet` when older
/// Docker daemons omit `.Gateway` on `--internal` bridge networks.
fn parse_internal_network_gateway(inspect_output: &str) -> Result<IpAddr> {
    for line in inspect_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (gw_part, subnet_part) = trimmed.split_once('|').unwrap_or((trimmed, ""));
        let gw_str = gw_part.trim();
        if !gw_str.is_empty()
            && let Ok(ip) = gw_str.parse::<IpAddr>()
        {
            return Ok(ip);
        }
        let subnet_str = subnet_part.trim();
        if let Some((base_str, prefix_str)) = subnet_str.split_once('/')
            && let Ok(prefix) = prefix_str.parse::<u8>()
        {
            if let Ok(v4) = base_str.parse::<Ipv4Addr>()
                && prefix <= 30
            {
                let derived = u32::from(v4).saturating_add(1);
                return Ok(IpAddr::V4(Ipv4Addr::from(derived)));
            }
            if let Ok(v6) = base_str.parse::<Ipv6Addr>()
                && prefix <= 126
            {
                let derived = u128::from(v6).saturating_add(1);
                return Ok(IpAddr::V6(Ipv6Addr::from(derived)));
            }
        }
    }
    Err(KelsonError::ExternalTool(format!(
        "failed to determine gateway IP for internal Docker network (inspect output: {inspect_output:?})"
    )))
}

struct DockerNetworkGuard {
    network_name: String,
    armed: bool,
}

impl Drop for DockerNetworkGuard {
    fn drop(&mut self) {
        if self.armed {
            remove_docker_network_sync(&self.network_name);
        }
    }
}

struct ContainerCleanupGuard {
    container_name: String,
    armed: bool,
}

impl Drop for ContainerCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", &self.container_name])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// Builds per-bridge `iptables`/`ip6tables` `INPUT` isolation rule specifications allowing only
/// `ESTABLISHED,RELATED` and TCP to `gateway_ip:proxy_port`, while dropping other host-bound
/// traffic originating on `bridge_iface`.
fn build_iptables_input_rules(
    bridge_iface: &str,
    gateway_ip: IpAddr,
    proxy_port: u16,
) -> (&'static str, Vec<Vec<String>>) {
    let bin = match gateway_ip {
        IpAddr::V4(_) => "iptables",
        IpAddr::V6(_) => "ip6tables",
    };
    let gw = gateway_ip.to_string();
    let port = proxy_port.to_string();
    let rules = vec![
        vec![
            "-i".into(),
            bridge_iface.into(),
            "-d".into(),
            gw,
            "-p".into(),
            "tcp".into(),
            "--dport".into(),
            port,
            "-j".into(),
            "ACCEPT".into(),
        ],
        vec![
            "-i".into(),
            bridge_iface.into(),
            "-m".into(),
            "conntrack".into(),
            "--ctstate".into(),
            "ESTABLISHED,RELATED".into(),
            "-j".into(),
            "ACCEPT".into(),
        ],
        vec!["-i".into(), bridge_iface.into(), "-j".into(), "DROP".into()],
    ];
    (bin, rules)
}

/// Builds the companion IP-family `INPUT` `DROP` rule for `bridge_iface` so containers on an
/// IPv4 `--internal` bridge cannot bypass IPv4 `iptables` rules via IPv6 link-local
/// `fe80::...%eth0` to reach dual-stack `[::]:*` host services (and vice versa for IPv6 bridges).
fn build_companion_ip_family_drop_rule(
    bridge_iface: &str,
    gateway_ip: IpAddr,
) -> (&'static str, Vec<String>) {
    let companion_bin = match gateway_ip {
        IpAddr::V4(_) => "ip6tables",
        IpAddr::V6(_) => "iptables",
    };
    (
        companion_bin,
        vec!["-i".into(), bridge_iface.into(), "-j".into(), "DROP".into()],
    )
}

fn build_iptables_insert_args(rule: &[String]) -> Vec<String> {
    let mut args = vec![
        "-w".to_string(),
        "5".to_string(),
        "-I".to_string(),
        "INPUT".to_string(),
        "1".to_string(),
    ];
    args.extend(rule.iter().cloned());
    args
}

fn build_iptables_delete_args(rule: &[String]) -> Vec<String> {
    let mut args = vec![
        "-w".to_string(),
        "5".to_string(),
        "-D".to_string(),
        "INPUT".to_string(),
    ];
    args.extend(rule.iter().cloned());
    args
}

/// RAII guard removing per-bridge host `INPUT` `iptables`/`ip6tables` isolation rules on drop.
struct IptablesInputGuard {
    installed_rules: Vec<(&'static str, Vec<String>)>,
}

impl IptablesInputGuard {
    fn install_with_runner<F>(
        bridge_iface: &str,
        gateway_ip: IpAddr,
        proxy_port: u16,
        explicit_required: bool,
        running_as_root: bool,
        mut run_cmd: F,
    ) -> Result<Option<Self>>
    where
        F: FnMut(&'static str, &[String]) -> bool,
    {
        if !explicit_required && !running_as_root {
            return Ok(None);
        }

        let (primary_bin, primary_rules) =
            build_iptables_input_rules(bridge_iface, gateway_ip, proxy_port);
        let (companion_bin, companion_drop) =
            build_companion_ip_family_drop_rule(bridge_iface, gateway_ip);

        // Insert primary rules in reverse order at position 1 so final top-to-bottom order matches
        // `primary_rules`, then install companion family `-I INPUT 1 -i <br> -j DROP`.
        let mut plan: Vec<(&'static str, Vec<String>)> =
            Vec::with_capacity(primary_rules.len() + 1);
        for rule in primary_rules.into_iter().rev() {
            plan.push((primary_bin, rule));
        }
        plan.push((companion_bin, companion_drop));

        let mut installed: Vec<(&'static str, Vec<String>)> = Vec::with_capacity(plan.len());
        for (bin, rule) in plan {
            let args = build_iptables_insert_args(&rule);
            if !run_cmd(bin, &args) {
                for (prev_bin, prev_rule) in installed.iter().rev() {
                    let del = build_iptables_delete_args(prev_rule);
                    let _ = run_cmd(prev_bin, &del);
                }
                if explicit_required {
                    return Err(KelsonError::ExternalTool(format!(
                        "failed to install {bin} INPUT isolation rule for bridge {bridge_iface} \
                         (KELSON_DOCKER_EGRESS_IPTABLES=1 requires fail-closed host firewall setup)"
                    )));
                }
                return Ok(None);
            }
            installed.push((bin, rule));
        }
        Ok(Some(Self {
            installed_rules: installed,
        }))
    }

    fn try_install(
        bridge_iface: &str,
        gateway_ip: IpAddr,
        proxy_port: u16,
    ) -> Result<Option<Self>> {
        let explicit_required = env_flag("KELSON_DOCKER_EGRESS_IPTABLES");
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (bridge_iface, gateway_ip, proxy_port);
            if explicit_required {
                return Err(KelsonError::ExternalTool(
                    "KELSON_DOCKER_EGRESS_IPTABLES=1 is only supported on Linux; failing closed"
                        .to_string(),
                ));
            }
            Ok(None)
        }
        #[cfg(target_os = "linux")]
        {
            let running_as_root = unsafe { libc::geteuid() == 0 };
            Self::install_with_runner(
                bridge_iface,
                gateway_ip,
                proxy_port,
                explicit_required,
                running_as_root,
                |bin, args| {
                    std::process::Command::new(bin)
                        .args(args)
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .is_ok_and(|s| s.success())
                },
            )
        }
    }

    #[cfg(test)]
    fn into_installed_rules(mut self) -> Vec<(&'static str, Vec<String>)> {
        std::mem::take(&mut self.installed_rules)
    }
}

impl Drop for IptablesInputGuard {
    fn drop(&mut self) {
        for (bin, rule) in self.installed_rules.iter().rev() {
            let args = build_iptables_delete_args(rule);
            let _ = std::process::Command::new(bin)
                .args(&args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// Writes `HTTP_PROXY`/`HTTPS_PROXY` credentials into a private `0o600` temp file passed to
/// `docker run --env-file` so proxy secrets never appear on CLI argv (`/proc/<pid>/cmdline`).
fn write_docker_run_env_file(proxy_url: &str) -> Result<tempfile::NamedTempFile> {
    if proxy_url.contains('\n') || proxy_url.contains('\r') || proxy_url.contains('\0') {
        return Err(KelsonError::InvalidArgument(
            "egress proxy URL contains forbidden control character".into(),
        ));
    }
    let mut tf = tempfile::NamedTempFile::new()?;
    #[cfg(unix)]
    fs::set_permissions(tf.path(), fs::Permissions::from_mode(0o600))?;
    writeln!(tf, "HTTP_PROXY={proxy_url}")?;
    writeln!(tf, "HTTPS_PROXY={proxy_url}")?;
    writeln!(tf, "http_proxy={proxy_url}")?;
    writeln!(tf, "https_proxy={proxy_url}")?;
    writeln!(tf, "NO_PROXY=localhost,127.0.0.1")?;
    writeln!(tf, "no_proxy=localhost,127.0.0.1")?;
    tf.flush()?;
    Ok(tf)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EgressGatewayTarget {
    BridgeIp(IpAddr),
    HostGateway,
}

fn ensure_host_gateway_fallback_allowed(
    network: &NetworkMode,
    gateway_ip: IpAddr,
    has_egress_hook: bool,
    allow_unisolated_egress: bool,
) -> Result<()> {
    if (*network == NetworkMode::EgressAllowlist || has_egress_hook) && !allow_unisolated_egress {
        let mode_desc = match (network, has_egress_hook) {
            (NetworkMode::EgressAllowlist, true) => {
                "NetworkMode::EgressAllowlist with an active EgressRequestHook"
            }
            (NetworkMode::EgressAllowlist, false) => "NetworkMode::EgressAllowlist",
            (_, true) => "NetworkMode::Full with an active EgressRequestHook",
            _ => unreachable!(),
        };
        return Err(KelsonError::InvalidArgument(format!(
            "{mode_desc} requires host-bindable Docker --internal bridge isolation, \
             but bridge gateway {gateway_ip} is not bindable on this host (AddrNotAvailable, common \
             on macOS/Windows Docker VMs). Refusing to fall back to an unisolated Docker bridge that \
             bypasses the egress allowlist, EgressRequestHook DLP guards, and SSRF guards. Run on Linux \
             or Firecracker, or set KELSON_DOCKER_ALLOW_UNISOLATED_EGRESS=1 explicitly for local dev \
             only (advisory HTTP_PROXY)."
        )));
    }
    Ok(())
}

fn classify_docker_run_failure(image: &str, stderr: &str) -> KelsonError {
    let trimmed = stderr.trim();
    let lower = trimmed.to_ascii_lowercase();
    let is_image_unavailable = lower.contains("pull access denied")
        || lower.contains("manifest unknown")
        || lower.contains("no such image")
        || lower.contains("no matching manifest")
        || lower.contains("invalid reference format")
        || lower.contains("failed to resolve reference")
        || lower.contains("repository does not exist")
        || (lower.contains("manifest for") && lower.contains("not found"))
        || (lower.contains("unable to find image")
            && (lower.contains("not found")
                || lower.contains("denied")
                || lower.contains("unauthorized")
                || lower.contains("name unknown")
                || lower.contains("pull")));
    if is_image_unavailable {
        return KelsonError::InvalidArgument(format!(
            "Docker image '{image}' could not be found or pulled: {trimmed}"
        ));
    }
    KelsonError::ExternalTool(format!("docker run failed: {stderr}"))
}

struct DockerRunPlan<'a> {
    container_name: &'a str,
    workdir: &'a Path,
    image: &'a str,
    spec: &'a ComputeSpec,
    gpu_device_ids: &'a [String],
    gpu_runtime: Option<&'a str>,
    gpu_tmpfs_size_mib: Option<u32>,
    ro_cache_mounts: &'a [ReadOnlyMount],
    egress_internal_network: Option<&'a str>,
    egress_gateway_target: Option<EgressGatewayTarget>,
    egress_env_file: Option<&'a Path>,
    egress_ca_bundle_host_path: Option<&'a Path>,
    #[cfg(unix)]
    uid_gid: Option<(u32, u32)>,
}

fn build_docker_run_args(plan: &DockerRunPlan<'_>) -> Vec<String> {
    let mem_mib = plan.spec.memory_mib.max(64);
    let mem_arg = format!("{mem_mib}m");
    let cpu_arg = format!("{}", plan.spec.vcpu.max(1));
    let mount_arg = format!("{}:/workspace", plan.workdir.display());
    let max_duration_sec = if plan.spec.max_duration_sec == 0 {
        300
    } else {
        plan.spec
            .max_duration_sec
            .min(configured_max_duration_sec())
    };
    let is_gpu = plan.spec.gpu.is_some();
    let pids_limit = plan
        .spec
        .pids_limit
        .unwrap_or(if is_gpu { 4096 } else { 256 });
    let nofile_ulimit = if is_gpu {
        "nofile=65536:65536"
    } else {
        "nofile=1024:2048"
    };

    let mut args: Vec<String> = vec![
        "run".into(),
        "-d".into(),
        "--rm".into(),
        "--name".into(),
        plan.container_name.into(),
        "--cpus".into(),
        cpu_arg,
        "--memory".into(),
        mem_arg.clone(),
        "--memory-swap".into(),
        mem_arg,
        format!("--pids-limit={pids_limit}"),
        "--ulimit".into(),
        nofile_ulimit.into(),
        "--read-only".into(),
        "--cap-drop=ALL".into(),
        "--security-opt=no-new-privileges:true".into(),
        "--entrypoint".into(),
        String::new(),
        "-v".into(),
        mount_arg,
        "-w".into(),
        "/workspace".into(),
    ];

    if let Some(shm_mib) = plan
        .spec
        .shm_size_mib
        .or_else(|| is_gpu.then(|| (mem_mib / 2).clamp(64, 8192)))
    {
        args.push("--shm-size".into());
        args.push(format!("{}m", shm_mib.max(64)));
    }

    if is_gpu {
        let gpu_tmpfs_mib = plan
            .gpu_tmpfs_size_mib
            .unwrap_or(DEFAULT_GPU_TMPFS_MIB)
            .clamp(256, MAX_GPU_TMPFS_MIB);
        args.push("--tmpfs".into());
        args.push(format!("/tmp:rw,nosuid,nodev,size={gpu_tmpfs_mib}m"));
        args.push("--tmpfs".into());
        args.push(format!("/var/tmp:rw,nosuid,nodev,size={gpu_tmpfs_mib}m"));
        // NVIDIA CDI per-device passthrough (NEVER `--gpus all`).
        for dev_id in plan.gpu_device_ids {
            args.push(format!("--device=nvidia.com/gpu={dev_id}"));
        }
        if let Some(runtime) = plan.gpu_runtime {
            args.push("--runtime".into());
            args.push(runtime.into());
        }
    } else {
        args.push("--tmpfs".into());
        args.push("/tmp:rw,nosuid,nodev,size=256m".into());
        args.push("--tmpfs".into());
        args.push("/var/tmp:rw,nosuid,nodev,size=256m".into());
    }

    for mount in plan.ro_cache_mounts {
        args.push("-v".into());
        args.push(format!("{}:{}:ro", mount.host_path, mount.guest_path));
    }

    #[cfg(unix)]
    if let Some((uid, gid)) = plan.uid_gid {
        args.push("--user".into());
        args.push(format!("{uid}:{gid}"));
        args.push("-e".into());
        args.push("HOME=/tmp".into());
    }

    match plan.spec.network {
        NetworkMode::None => {
            args.push("--network".into());
            args.push("none".into());
        }
        NetworkMode::EgressAllowlist | NetworkMode::Full => {
            if let Some(net) = plan.egress_internal_network {
                args.push("--network".into());
                args.push(net.into());
            }
            match plan.egress_gateway_target {
                Some(EgressGatewayTarget::BridgeIp(gw)) => {
                    args.push(format!("--add-host=kelson-egress:{gw}"));
                }
                Some(EgressGatewayTarget::HostGateway) => {
                    args.push("--add-host=kelson-egress:host-gateway".into());
                }
                None => {}
            }
            if let Some(env_file) = plan.egress_env_file {
                args.push("--env-file".into());
                args.push(env_file.to_string_lossy().into_owned());
            }
            if let Some(ca_host_path) = plan.egress_ca_bundle_host_path {
                args.push("-v".into());
                args.push(format!(
                    "{}:{CONTAINER_EGRESS_CA_BUNDLE_PATH}:ro",
                    ca_host_path.display()
                ));
                args.push("-e".into());
                args.push(format!("SSL_CERT_FILE={CONTAINER_EGRESS_CA_BUNDLE_PATH}"));
                args.push("-e".into());
                args.push(format!(
                    "REQUESTS_CA_BUNDLE={CONTAINER_EGRESS_CA_BUNDLE_PATH}"
                ));
                args.push("-e".into());
                args.push(format!("CURL_CA_BUNDLE={CONTAINER_EGRESS_CA_BUNDLE_PATH}"));
                args.push("-e".into());
                args.push(format!(
                    "NODE_EXTRA_CA_CERTS={CONTAINER_EGRESS_CA_BUNDLE_PATH}"
                ));
            }
        }
    }

    args.push("--".into());
    args.push(plan.image.into());
    args.push("sleep".into());
    args.push(max_duration_sec.to_string());
    args
}

type ScratchLockTable = Mutex<BTreeMap<(WorkspaceId, BranchName), Weak<Mutex<()>>>>;
type ScratchLockMap = Arc<ScratchLockTable>;
type ScratchLockMapWeak = Weak<ScratchLockTable>;

struct ActiveDockerAttachment {
    handle: AttachmentHandle,
    container_name: String,
    workdir: TempDir,
    _gpu_allocation: Option<GpuAllocationGuard>,
    base_tree: FileTree,
    base_block_manifest_ref: Option<String>,
    base_scratch_digest: Option<[u8; 32]>,
    policy: SubtreePolicy,
    scratch_dir: Option<PathBuf>,
    ws_lock: Option<Arc<Mutex<()>>>,
    scratch_locks: ScratchLockMapWeak,
    egress_proxy: Option<EgressProxy>,
    _egress_ca_dir: Option<TempDir>,
    has_egress_ca: bool,
    internal_network: Option<String>,
    _iptables_guard: Option<IptablesInputGuard>,
    watchdog_abort: Option<tokio::task::AbortHandle>,
    cancel_tx: tokio::sync::watch::Sender<bool>,
    exec_drain_tx: Option<tokio::sync::mpsc::Sender<()>>,
    exec_drain_rx: Option<tokio::sync::mpsc::Receiver<()>>,
    op_drain: Arc<tokio::sync::RwLock<()>>,
    releasing: Arc<AtomicBool>,
    dirty_after_timeout: bool,
    last_scratch_warning: Option<String>,
    released: bool,
}

impl Drop for ActiveDockerAttachment {
    fn drop(&mut self) {
        self.releasing.store(true, Ordering::Release);
        let _ = self.cancel_tx.send(true);
        self.exec_drain_tx.take();
        if let Some(abort) = self.watchdog_abort.take() {
            abort.abort();
        }
        if !self.released {
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", &self.container_name])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if let Some(ref net) = self.internal_network {
                remove_docker_network_sync(net);
            }
            if let (Some(scratch_dir), Some(lock)) = (&self.scratch_dir, &self.ws_lock) {
                let _g = lock.lock();
                let _ = save_scratch_dirs(self.workdir.path(), scratch_dir, &self.policy);
            }
            remove_dir_best_effort(self.workdir.path());
        }
        // Release our strong lock handle BEFORE pruning dead weak entries from `scratch_locks`.
        self.ws_lock.take();
        if let Some(locks) = self.scratch_locks.upgrade()
            && let Ok(mut map) = locks.lock()
        {
            map.retain(|_, weak| weak.strong_count() > 0);
        }
    }
}

#[derive(Default)]
struct DockerResumeContext {
    main_diverged: bool,
    isolated_from_checkpoint: Option<SnapshotId>,
    overlay_archive: Option<PathBuf>,
}

/// Real isolated Docker container backend (CPU/memory/swap/ulimit/tmpfs/read-only rootfs capped,
/// NVIDIA CDI GPU device pool, unbypassable `--internal` network `EgressAllowlist`/`Full` via
/// `EgressProxy` + macOS/Windows `host-gateway` fallback, streaming exec, and real checkpoints)
/// for containerized agent workloads.
#[derive(Clone)]
pub struct DockerSandboxBackend {
    ws_store: WorkspaceStore,
    tx_store: Arc<TxStore>,
    default_image: String,
    scratch_root: Option<PathBuf>,
    run_root: Option<PathBuf>,
    checkpoint_root: Option<PathBuf>,
    fallback_checkpoint_dir: Arc<Mutex<Option<TempDir>>>,
    scratch_locks: ScratchLockMap,
    active: Arc<Mutex<BTreeMap<AttachmentId, ActiveDockerAttachment>>>,
    egress_hook: Arc<RwLock<Option<Arc<dyn EgressRequestHook>>>>,
    egress_idle_timeout: Option<Duration>,
    egress_max_tunnel_duration: Option<Duration>,
    gpu_pool: Arc<GpuDevicePool>,
}

#[cfg(unix)]
fn open_root_dir_fd(root: &Path) -> Result<OwnedFd> {
    let c_root = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| KelsonError::InvalidArgument("workdir path contains NUL".into()))?;
    let fd = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(unix)]
fn ensure_subdir_component_safe(
    root: &Path,
    norm_rel: &str,
    include_leaf: bool,
) -> Result<OwnedFd> {
    let mut dir_fd = open_root_dir_fd(root)?;
    let parts: Vec<&str> = norm_rel.split('/').collect();
    if parts.is_empty()
        || parts
            .iter()
            .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
    {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid relative path during materialization: {norm_rel}"
        )));
    }
    let count = if include_leaf {
        parts.len()
    } else {
        parts.len().saturating_sub(1)
    };
    for seg in &parts[..count] {
        let c_seg = CString::new(seg.as_bytes()).map_err(|_| {
            KelsonError::InvalidArgument(format!("path segment contains NUL: {norm_rel}"))
        })?;
        let mut next_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_seg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                let mk_rc = unsafe { libc::mkdirat(dir_fd.as_raw_fd(), c_seg.as_ptr(), 0o755) };
                if mk_rc < 0 {
                    let mk_err = std::io::Error::last_os_error();
                    if mk_err.raw_os_error() != Some(libc::EEXIST) {
                        return Err(mk_err.into());
                    }
                }
                next_fd = unsafe {
                    libc::openat(
                        dir_fd.as_raw_fd(),
                        c_seg.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
            }
        }
        if next_fd < 0 {
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
                return Err(KelsonError::InvalidArgument(format!(
                    "refusing to traverse symlink/non-directory ancestor while materializing {norm_rel}"
                )));
            }
            return Err(err.into());
        }
        dir_fd = unsafe { OwnedFd::from_raw_fd(next_fd) };
    }
    Ok(dir_fd)
}

#[cfg(unix)]
fn materialize_file_component_safe(
    root: &Path,
    norm_rel: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<()> {
    let parent_fd = ensure_subdir_component_safe(root, norm_rel, false)?;
    let leaf = norm_rel
        .rsplit('/')
        .next()
        .ok_or_else(|| KelsonError::InvalidArgument(format!("empty leaf in {norm_rel}")))?;
    let c_leaf = CString::new(leaf.as_bytes())
        .map_err(|_| KelsonError::InvalidArgument(format!("leaf contains NUL: {norm_rel}")))?;
    unsafe {
        let _ = libc::unlinkat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), 0);
    }
    let clean_mode = (mode & 0o777) as libc::c_uint;
    let fd = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            c_leaf.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            clean_mode,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(KelsonError::InvalidArgument(format!(
                "refusing to overwrite symlink while materializing {norm_rel}"
            )));
        }
        return Err(err.into());
    }
    let mut file = fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    file.write_all(bytes)?;
    file.set_permissions(fs::Permissions::from_mode(mode & 0o777))?;
    Ok(())
}

#[cfg(unix)]
fn materialize_symlink_component_safe(root: &Path, norm_rel: &str, target: &str) -> Result<()> {
    let parent_fd = ensure_subdir_component_safe(root, norm_rel, false)?;
    let leaf = norm_rel
        .rsplit('/')
        .next()
        .ok_or_else(|| KelsonError::InvalidArgument(format!("empty leaf in {norm_rel}")))?;
    let c_leaf = CString::new(leaf.as_bytes())
        .map_err(|_| KelsonError::InvalidArgument(format!("leaf contains NUL: {norm_rel}")))?;
    let c_target = CString::new(target.as_bytes()).map_err(|_| {
        KelsonError::InvalidArgument(format!("symlink target contains NUL: {norm_rel}"))
    })?;
    unsafe {
        let _ = libc::unlinkat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), 0);
    }
    let rc = unsafe { libc::symlinkat(c_target.as_ptr(), parent_fd.as_raw_fd(), c_leaf.as_ptr()) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

impl DockerSandboxBackend {
    pub fn new(
        ws_store: WorkspaceStore,
        tx_store: Arc<TxStore>,
        default_image: impl Into<String>,
    ) -> Self {
        Self {
            ws_store,
            tx_store,
            default_image: default_image.into(),
            scratch_root: None,
            run_root: None,
            checkpoint_root: None,
            fallback_checkpoint_dir: Arc::new(Mutex::new(None)),
            scratch_locks: Arc::new(Mutex::new(BTreeMap::new())),
            active: Arc::new(Mutex::new(BTreeMap::new())),
            egress_hook: Arc::new(RwLock::new(None)),
            egress_idle_timeout: None,
            egress_max_tunnel_duration: None,
            gpu_pool: Arc::new(GpuDevicePool::discover()),
        }
    }

    pub fn with_gpu_pool(mut self, gpu_pool: Arc<GpuDevicePool>) -> Self {
        self.gpu_pool = gpu_pool;
        self
    }

    pub fn gpu_pool(&self) -> &Arc<GpuDevicePool> {
        &self.gpu_pool
    }

    pub fn with_egress_hook(self, hook: Arc<dyn EgressRequestHook>) -> Self {
        if let Ok(mut guard) = self.egress_hook.write() {
            *guard = Some(hook);
        }
        self
    }

    /// Configures per-tunnel idle and maximum duration timeouts for container [`EgressProxy`]
    /// instances (defaulting to [`EgressProxyConfig::default`] when `None`).
    pub fn with_egress_timeouts(
        mut self,
        idle_timeout: Option<Duration>,
        max_tunnel_duration: Option<Duration>,
    ) -> Self {
        self.egress_idle_timeout = idle_timeout;
        self.egress_max_tunnel_duration = max_tunnel_duration;
        self
    }

    fn prepare_egress_ca_bundle_file(ca_pem: &str) -> Result<(TempDir, PathBuf)> {
        let dir = tempfile::tempdir()?;
        #[cfg(unix)]
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755))?;
        let bundle_path = dir.path().join("egress-ca-bundle.pem");
        let combined = build_ca_bundle_with_extra_pem(ca_pem);
        fs::write(&bundle_path, combined.as_bytes())?;
        #[cfg(unix)]
        fs::set_permissions(&bundle_path, fs::Permissions::from_mode(0o644))?;
        Ok((dir, bundle_path))
    }

    pub fn with_scratch_root(
        mut self,
        scratch_root: impl Into<PathBuf>,
        run_root: impl Into<PathBuf>,
    ) -> Self {
        self.scratch_root = Some(scratch_root.into());
        self.run_root = Some(run_root.into());
        self
    }

    pub fn with_checkpoint_root(mut self, checkpoint_root: impl Into<PathBuf>) -> Self {
        self.checkpoint_root = Some(checkpoint_root.into());
        self
    }

    pub fn checkpoints_dir(&self) -> Result<PathBuf> {
        if let Some(ref root) = self.checkpoint_root {
            return Ok(root.clone());
        }
        if let Some(ref run_root) = self.run_root {
            return Ok(run_root.join("checkpoints"));
        }
        if let Some(ref scratch_root) = self.scratch_root {
            return Ok(scratch_root.join("checkpoints"));
        }
        let mut guard = self
            .fallback_checkpoint_dir
            .lock()
            .map_err(|_| KelsonError::Internal("checkpoint_dir mutex poisoned".to_string()))?;
        if guard.is_none() {
            *guard = Some(tempfile::tempdir()?);
        }
        Ok(guard
            .as_ref()
            .expect("initialized")
            .path()
            .join("checkpoints"))
    }

    fn ws_scratch_lock(&self, ws_id: &WorkspaceId, branch: &BranchName) -> Result<Arc<Mutex<()>>> {
        let mut map = self
            .scratch_locks
            .lock()
            .map_err(|_| KelsonError::Internal("scratch_locks mutex poisoned".to_string()))?;
        map.retain(|_, weak| weak.strong_count() > 0);
        let key = (ws_id.clone(), branch.clone());
        if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
            return Ok(existing);
        }
        let lock = Arc::new(Mutex::new(()));
        map.insert(key, Arc::downgrade(&lock));
        Ok(lock)
    }

    fn resolve_docker_image(&self, spec_image: &str) -> String {
        let trimmed = spec_image.trim();
        if trimmed.is_empty() || trimmed == "ubuntu-24.04-minimal" {
            self.default_image.clone()
        } else if trimmed == "cuda-12.6-pytorch-2" {
            std::env::var("KELSON_DOCKER_GPU_IMAGE")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_DOCKER_GPU_IMAGE.to_string())
        } else {
            trimmed.to_string()
        }
    }

    fn materialize_tree(&self, tree: &FileTree, dest: &Path) -> Result<()> {
        tree.validate_all_symlinks()?;
        #[cfg(unix)]
        {
            for dir in &tree.dirs {
                let norm = normalize_rel_path(dir)?;
                let _ = ensure_subdir_component_safe(dest, &norm, true)?;
            }
            for (rel, entry) in &tree.files {
                let norm = normalize_rel_path(rel)?;
                if let Some(ref target) = entry.symlink_target {
                    validate_symlink_target(&norm, target)?;
                    materialize_symlink_component_safe(dest, &norm, target)?;
                } else {
                    let bytes = self.ws_store.cas().get_bytes(&entry.blob_hash)?;
                    materialize_file_component_safe(dest, &norm, &bytes, entry.mode)?;
                }
            }
        }
        #[cfg(not(unix))]
        {
            for dir in &tree.dirs {
                let norm = normalize_rel_path(dir)?;
                ensure_no_symlink_ancestors_in_dir(dest, &norm)?;
                fs::create_dir_all(dest.join(&norm))?;
            }
            for (rel, entry) in &tree.files {
                let norm = normalize_rel_path(rel)?;
                ensure_no_symlink_ancestors_in_dir(dest, &norm)?;
                let full = dest.join(&norm);
                if let Some(parent) = full.parent() {
                    fs::create_dir_all(parent)?;
                }
                if let Some(ref target) = entry.symlink_target {
                    validate_symlink_target(&norm, target)?;
                    let _ = fs::remove_file(&full);
                    fs::write(&full, target.as_bytes())?;
                } else {
                    if fs::symlink_metadata(&full).is_ok() {
                        let _ = fs::remove_file(&full);
                    }
                    let bytes = self.ws_store.cas().get_bytes(&entry.blob_hash)?;
                    fs::write(&full, bytes)?;
                }
            }
        }
        Ok(())
    }

    fn normalize_oci_registry(reg: &str) -> String {
        let lower = reg.trim().trim_end_matches('/').to_ascii_lowercase();
        match lower.as_str() {
            "index.docker.io" | "registry-1.docker.io" => "docker.io".to_string(),
            _ => lower,
        }
    }

    fn is_valid_oci_domain(domain: &str) -> bool {
        if domain.is_empty() || domain.len() > 255 {
            return false;
        }
        let (host, port_opt) = if let Some(rest) = domain.strip_prefix('[') {
            let Some((ipv6_str, after_bracket)) = rest.split_once(']') else {
                return false;
            };
            if ipv6_str.parse::<Ipv6Addr>().is_err() {
                return false;
            }
            if after_bracket.is_empty() {
                return true;
            }
            let Some(port_str) = after_bracket.strip_prefix(':') else {
                return false;
            };
            return !port_str.is_empty()
                && port_str.bytes().all(|b| b.is_ascii_digit())
                && port_str.parse::<u16>().is_ok_and(|p| p > 0);
        } else if let Some((h, p)) = domain.rsplit_once(':') {
            if h.contains(':') {
                return false;
            }
            (h, Some(p))
        } else {
            (domain, None)
        };

        if let Some(port_str) = port_opt
            && (port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
                || !port_str.parse::<u16>().is_ok_and(|p| p > 0))
        {
            return false;
        }

        if host.is_empty() {
            return false;
        }
        for label in host.split('.') {
            if label.is_empty() || label.len() > 63 {
                return false;
            }
            let bytes = label.as_bytes();
            if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
            {
                return false;
            }
            if !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
            {
                return false;
            }
        }
        true
    }

    fn is_valid_oci_path_component(comp: &str) -> bool {
        let bytes = comp.as_bytes();
        if bytes.is_empty() {
            return false;
        }
        let is_alnum = |b: u8| matches!(b, b'a'..=b'z' | b'0'..=b'9');
        if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) {
            return false;
        }
        let mut i = 0;
        while i < bytes.len() {
            if is_alnum(bytes[i]) {
                i += 1;
                continue;
            }
            // OCI Distribution / Docker reference separator grammar: `.` | `_` | `__` | `-+`.
            match bytes[i] {
                b'.' => {
                    i += 1;
                }
                b'_' => {
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'_' {
                        i += 1;
                    }
                }
                b'-' => {
                    while i < bytes.len() && bytes[i] == b'-' {
                        i += 1;
                    }
                }
                _ => return false,
            }
            if i >= bytes.len() || !is_alnum(bytes[i]) {
                return false;
            }
        }
        true
    }

    fn is_valid_oci_tag(tag: &str) -> bool {
        let bytes = tag.as_bytes();
        if bytes.is_empty() || bytes.len() > 128 {
            return false;
        }
        if !(bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_') {
            return false;
        }
        bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    }

    fn is_valid_oci_digest(digest: &str) -> bool {
        let Some((algo, hex)) = digest.split_once(':') else {
            return false;
        };
        let expected_len = match algo {
            "sha256" => 64,
            "sha512" => 128,
            _ => return false,
        };
        hex.len() == expected_len && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    /// Validates OCI reference grammar, rejects raw local Docker image IDs / digest-only
    /// references (`sha256:*`, `sha512:*`, or bare `[0-9a-fA-F]{12,64}`), and returns
    /// `(normalized_registry, canonical_image_ref)`.
    /// Official Docker Hub shorthand (e.g. `alpine:3.21`) normalizes to
    /// `("docker.io", "docker.io/library/alpine:3.21")`.
    fn parse_oci_registry_and_canonical(trimmed: &str) -> Result<(String, String)> {
        if trimmed.is_empty()
            || trimmed.len() > 512
            || trimmed.starts_with('-')
            || trimmed
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
        {
            return Err(KelsonError::InvalidArgument(format!(
                "invalid OCI image reference: {trimmed:?}"
            )));
        }

        // Reject digest-only and raw local Docker image ID references so Docker can never
        // resolve an un-namespaced cached local image ID and bypass registry/image allowlists.
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("sha256:") || lower.starts_with("sha512:") {
            return Err(KelsonError::InvalidArgument(format!(
                "digest-only or raw local Docker image ID reference is not permitted: {trimmed:?}"
            )));
        }
        if !trimmed.contains('/')
            && !trimmed.contains(':')
            && !trimmed.contains('@')
            && (12..=64).contains(&trimmed.len())
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(KelsonError::InvalidArgument(format!(
                "raw local Docker image ID reference is not permitted: {trimmed:?}"
            )));
        }

        let (name_and_tag, digest_opt) = if let Some((left, right)) = trimmed.split_once('@') {
            if left.is_empty() || right.contains('@') || !Self::is_valid_oci_digest(right) {
                return Err(KelsonError::InvalidArgument(format!(
                    "invalid OCI image digest in reference: {trimmed:?}"
                )));
            }
            (left, Some(right))
        } else {
            (trimmed, None)
        };

        let (registry, repo_and_tag) = if let Some((first, rest)) = name_and_tag.split_once('/')
            && (first.contains('.')
                || first.contains(':')
                || first.eq_ignore_ascii_case("localhost"))
        {
            if !Self::is_valid_oci_domain(first) {
                return Err(KelsonError::InvalidArgument(format!(
                    "invalid OCI registry domain in image reference: {trimmed:?}"
                )));
            }
            (Self::normalize_oci_registry(first), rest)
        } else {
            ("docker.io".to_string(), name_and_tag)
        };

        let (repo_path, tag_opt) = if let Some((repo, tag)) = repo_and_tag.split_once(':') {
            if tag.contains(':') || !Self::is_valid_oci_tag(tag) {
                return Err(KelsonError::InvalidArgument(format!(
                    "invalid OCI image tag in image reference: {trimmed:?}"
                )));
            }
            (repo, Some(tag))
        } else {
            (repo_and_tag, None)
        };

        if repo_path.is_empty()
            || repo_path.len() > 255
            || !repo_path.split('/').all(Self::is_valid_oci_path_component)
        {
            return Err(KelsonError::InvalidArgument(format!(
                "invalid OCI repository name in image reference: {trimmed:?}"
            )));
        }

        let canonical_repo = if registry == "docker.io" && !repo_path.contains('/') {
            format!("library/{repo_path}")
        } else {
            repo_path.to_string()
        };
        let mut canonical = format!("{registry}/{canonical_repo}");
        if let Some(tag) = tag_opt {
            canonical.push(':');
            canonical.push_str(tag);
        }
        if let Some(digest) = digest_opt {
            canonical.push('@');
            canonical.push_str(digest);
        }
        Ok((registry, canonical))
    }

    fn oci_image_matches_pattern(canonical_image: &str, raw_pattern: &str) -> bool {
        let pat = raw_pattern.trim();
        if pat.is_empty() {
            return false;
        }
        if let Some(base) = pat.strip_suffix("/*") {
            let base = base.trim_end_matches('/');
            if base.is_empty() || base.contains('*') {
                return false;
            }
            let canonical_prefix = if let Some((first, rest)) = base.split_once('/') {
                if first.contains('.')
                    || first.contains(':')
                    || first.eq_ignore_ascii_case("localhost")
                {
                    format!("{}/{rest}/", Self::normalize_oci_registry(first))
                } else {
                    format!("docker.io/{base}/")
                }
            } else if base.contains('.')
                || base.contains(':')
                || base.eq_ignore_ascii_case("localhost")
            {
                format!("{}/", Self::normalize_oci_registry(base))
            } else {
                format!("docker.io/{base}/")
            };
            return canonical_image.starts_with(&canonical_prefix);
        }
        if pat.contains('*') {
            return false;
        }
        let Ok((_, canonical_pat)) = Self::parse_oci_registry_and_canonical(pat) else {
            return false;
        };
        let tail = canonical_pat.rsplit('/').next().unwrap_or("");
        if tail.contains(':') || tail.contains('@') {
            canonical_image == canonical_pat
        } else {
            canonical_image == canonical_pat
                || canonical_image.starts_with(&format!("{canonical_pat}:"))
                || canonical_image.starts_with(&format!("{canonical_pat}@"))
        }
    }

    /// Validates an OCI image reference against optional registry/image allowlists and returns the
    /// image reference to pass to `docker run`. Whenever either allowlist is configured, returns
    /// the canonical registry-qualified reference (e.g. `docker.io/library/ubuntu:24.04`) so
    /// Docker never falls back to matching an un-namespaced cached local image ID.
    fn validate_oci_image_with_allowlists(
        image: &str,
        allowed_registries_raw: Option<&str>,
        allowed_images_raw: Option<&str>,
    ) -> Result<String> {
        let trimmed = image.trim();
        let (registry, canonical_image) = Self::parse_oci_registry_and_canonical(trimmed)?;
        let mut allowlist_active = false;

        if let Some(raw) = allowed_registries_raw {
            let allowed_registries: Vec<String> = raw
                .split(',')
                .map(Self::normalize_oci_registry)
                .filter(|s| !s.is_empty())
                .collect();
            if !allowed_registries.is_empty() {
                allowlist_active = true;
                if !allowed_registries.iter().any(|r| r == &registry) {
                    return Err(KelsonError::InvalidArgument(format!(
                        "OCI image {trimmed:?} (registry {registry:?}) is not permitted by KELSON_DOCKER_ALLOWED_REGISTRIES"
                    )));
                }
            }
        }

        if let Some(raw) = allowed_images_raw {
            let allowed_images: Vec<&str> = raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if !allowed_images.is_empty() {
                allowlist_active = true;
                if !allowed_images
                    .iter()
                    .any(|pat| Self::oci_image_matches_pattern(&canonical_image, pat))
                {
                    return Err(KelsonError::InvalidArgument(format!(
                        "OCI image {trimmed:?} is not permitted by KELSON_DOCKER_ALLOWED_IMAGES"
                    )));
                }
            }
        }

        if allowlist_active {
            Ok(canonical_image)
        } else {
            Ok(trimmed.to_string())
        }
    }

    fn validate_oci_image(image: &str) -> Result<String> {
        let allowed_registries = std::env::var("KELSON_DOCKER_ALLOWED_REGISTRIES").ok();
        let allowed_images = std::env::var("KELSON_DOCKER_ALLOWED_IMAGES").ok();
        Self::validate_oci_image_with_allowlists(
            image,
            allowed_registries.as_deref(),
            allowed_images.as_deref(),
        )
    }

    fn parse_bridge_iface_from_inspect(raw: &str) -> Option<String> {
        let (custom, id) = raw.trim().split_once('|')?;
        let custom = custom.trim();
        if !custom.is_empty() && custom != "<no value>" {
            return Some(custom.to_string());
        }
        let id_trim = id.trim();
        let prefix: String = id_trim.chars().take(12).collect();
        if prefix.len() == 12 && prefix.bytes().all(|b| b.is_ascii_alphanumeric()) {
            Some(format!("br-{prefix}"))
        } else {
            None
        }
    }

    async fn create_internal_network(
        network_name: &str,
    ) -> Result<(DockerNetworkGuard, IpAddr, Option<String>)> {
        let create_out = Command::new("docker")
            .args([
                "network",
                "create",
                "--driver",
                "bridge",
                "--internal",
                network_name,
            ])
            .output()
            .await?;
        if !create_out.status.success() {
            return Err(KelsonError::ExternalTool(format!(
                "docker network create --internal failed: {}",
                String::from_utf8_lossy(&create_out.stderr)
            )));
        }
        let guard = DockerNetworkGuard {
            network_name: network_name.to_string(),
            armed: true,
        };
        let inspect_out = Command::new("docker")
            .args([
                "network",
                "inspect",
                "-f",
                "{{range .IPAM.Config}}{{.Gateway}}|{{.Subnet}}\n{{end}}",
                network_name,
            ])
            .output()
            .await?;
        if !inspect_out.status.success() {
            return Err(KelsonError::ExternalTool(format!(
                "docker network inspect failed: {}",
                String::from_utf8_lossy(&inspect_out.stderr)
            )));
        }
        let stdout = String::from_utf8_lossy(&inspect_out.stdout);
        let gateway_ip = parse_internal_network_gateway(&stdout)?;

        // Determine the Linux bridge interface name (`br-<12-hex-net-id>` or custom option) for
        // optional per-bridge host `INPUT` iptables isolation.
        let bridge_iface = Command::new("docker")
            .args([
                "network",
                "inspect",
                "-f",
                "{{index .Options \"com.docker.network.bridge.name\"}}|{{.Id}}",
                network_name,
            ])
            .output()
            .await
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| {
                let s = String::from_utf8_lossy(&o.stdout);
                Self::parse_bridge_iface_from_inspect(&s)
            });

        Ok((guard, gateway_ip, bridge_iface))
    }

    fn resolve_egress_hook_context(spec: &ComputeSpec, att_id: &AttachmentId) -> Option<String> {
        spec.egress_hook_context
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| Some(att_id.as_str().to_string()))
    }

    async fn attach_inner(
        &self,
        ws_id: &WorkspaceId,
        branch: &BranchName,
        base_version: VersionId,
        spec: ComputeSpec,
        resume_ctx: DockerResumeContext,
    ) -> Result<AttachmentHandle> {
        let start = Instant::now();
        validate_resource_limits(&spec)?;

        // Validate and resolve OCI image, GPU runtime, and read-only cache mounts BEFORE
        // allocating any host directories, networks, or GPU devices.
        let raw_image = self.resolve_docker_image(&spec.image);
        let image = Self::validate_oci_image(&raw_image)?;
        let gpu_runtime = if spec.gpu.is_some() {
            configured_gpu_runtime()?
        } else {
            None
        };
        let operator_mounts = if spec.gpu.is_some() {
            parse_env_ro_cache_mounts()?
        } else {
            Vec::new()
        };
        let mut ro_cache_mounts: Vec<ReadOnlyMount> = Vec::new();
        let mut seen_guests = BTreeSet::new();
        for m in &operator_mounts {
            if seen_guests.insert(m.guest_path.clone()) {
                ro_cache_mounts.push(m.clone());
            }
        }
        for raw_m in &spec.cache_mounts {
            let clean = validate_ro_cache_mount_syntax(raw_m)?;
            let canonical_mount = validate_spec_cache_mount_host_root(&clean, &operator_mounts)?;
            if seen_guests.insert(canonical_mount.guest_path.clone()) {
                ro_cache_mounts.push(canonical_mount);
            }
        }

        // Allocate concrete GPU device(s) from GpuDevicePool (RAII guard auto-returns on failure).
        let gpu_allocation = if let Some(ref gpu_spec) = spec.gpu {
            Some(
                self.gpu_pool
                    .allocate(gpu_spec.count, Some(gpu_spec.gpu_type.as_str()))?,
            )
        } else {
            None
        };

        let base_commit = self.ws_store.load_commit(ws_id, &base_version)?;
        let base_tree = self.ws_store.load_tree(&base_commit.tree_hash)?;
        let base_block_manifest_ref = base_commit.block_manifest_ref;
        let workdir = make_workdir(self.run_root.as_deref())?;
        // Keep host bind-mount private to the server user (or sandbox UID when running as root).
        #[cfg(unix)]
        fs::set_permissions(workdir.path(), fs::Permissions::from_mode(0o700))?;
        self.materialize_tree(&base_tree, workdir.path())?;
        let mut known_state_symlinks = extract_tree_symlinks(&base_tree);

        if let Some(ref archive_path) = resume_ctx.overlay_archive {
            restore_checkpoint_overlay_with_known_symlinks(
                archive_path,
                workdir.path(),
                Some(&mut known_state_symlinks),
            )
            .await?;
        }

        let base_scratch_digest =
            crate::scratch_block::restore_scratch_from_block_with_state_symlinks(
                &self.ws_store,
                ws_id,
                branch,
                base_block_manifest_ref.as_deref(),
                workdir.path(),
                Some(&known_state_symlinks),
            )?;

        let policy = self.ws_store.get_subtree_policy(ws_id)?;
        let (scratch_dir, ws_lock) = if let Some(ref root) = self.scratch_root {
            let sdir = prepare_scratch_dir_private(root, ws_id, branch)?;
            let lock = self.ws_scratch_lock(ws_id, branch)?;
            let sdir_bg = sdir.clone();
            let wd_bg = workdir.path().to_path_buf();
            let policy_bg = policy.clone();
            let known_bg = known_state_symlinks.clone();
            let lock_bg = Arc::clone(&lock);
            tokio::task::spawn_blocking(move || -> Result<()> {
                let _g = lock_bg
                    .lock()
                    .map_err(|_| KelsonError::Internal("scratch ws lock poisoned".to_string()))?;
                restore_scratch_dirs_with_known_symlinks(
                    &sdir_bg,
                    &wd_bg,
                    &policy_bg,
                    Some(&known_bg),
                )
            })
            .await
            .map_err(|e| KelsonError::Internal(format!("scratch restore join error: {e}")))??;
            (Some(sdir), Some(lock))
        } else {
            (None, None)
        };

        let gpu_tmpfs_size_mib = spec.gpu.is_some().then(configured_gpu_tmpfs_mib);

        let att_id = AttachmentId::generate();
        let att_str = att_id.as_str();
        let suffix = &att_str[att_str.len() - 12..];
        let container_name = format!("kelson-sbx-{suffix}");

        let mut egress_proxy = None;
        let mut egress_ca_dir: Option<TempDir> = None;
        let mut egress_ca_bundle_path: Option<PathBuf> = None;
        // Drop order matters on failure/cancellation: declare `iptables_guard` and `net_guard`
        // BEFORE `container_guard` so `container_guard` removes the container FIRST, then
        // `net_guard` removes the bridge network cleanly, then `iptables_guard` cleans rules.
        let mut iptables_guard: Option<IptablesInputGuard> = None;
        let mut net_guard: Option<DockerNetworkGuard> = None;
        let mut egress_gateway_target: Option<EgressGatewayTarget> = None;
        let mut egress_env_file: Option<tempfile::NamedTempFile> = None;

        if matches!(
            spec.network,
            NetworkMode::EgressAllowlist | NetworkMode::Full
        ) {
            let network_name = format!("kelson-net-{suffix}");
            let (guard, gateway_ip, bridge_iface) =
                Self::create_internal_network(&network_name).await?;
            let secret = uuid::Uuid::new_v4().simple().to_string();
            let auth_raw = format!("kelson:{secret}");
            let auth_b64 = BASE64.encode(auth_raw.as_bytes());
            let hook = self.egress_hook.read().ok().and_then(|g| g.clone());
            if let Some(ca_pem) = hook
                .as_ref()
                .and_then(|h| h.ca_cert_pem())
                .filter(|s| !s.trim().is_empty())
            {
                let (dir, bundle_path) = Self::prepare_egress_ca_bundle_file(&ca_pem)?;
                egress_ca_dir = Some(dir);
                egress_ca_bundle_path = Some(bundle_path);
            }
            let hook_ctx = Self::resolve_egress_hook_context(&spec, &att_id);
            let proxy_cfg = EgressProxyConfig::default()
                .with_timeouts(self.egress_idle_timeout, self.egress_max_tunnel_duration);

            // Probe whether `gateway_ip` is directly bindable on the host. On Linux it succeeds
            // and we keep the isolated `--internal` bridge; on macOS Docker Desktop / OrbStack /
            // Colima & Windows Docker runs inside a Linux VM so binding `gateway_ip` returns
            // `AddrNotAvailable`. For `NetworkMode::EgressAllowlist` or whenever an
            // `EgressRequestHook` is active, fail closed unless the explicit dev opt-in
            // `KELSON_DOCKER_ALLOW_UNISOLATED_EGRESS=1` is set.
            let use_host_gateway_fallback = match tokio::net::TcpListener::bind(SocketAddr::new(
                gateway_ip, 0,
            ))
            .await
            {
                Ok(probe) => {
                    drop(probe);
                    false
                }
                Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => {
                    let allow_unisolated = env_flag("KELSON_DOCKER_ALLOW_UNISOLATED_EGRESS");
                    let has_egress_hook = hook.is_some();
                    ensure_host_gateway_fallback_allowed(
                        &spec.network,
                        gateway_ip,
                        has_egress_hook,
                        allow_unisolated,
                    )?;
                    tracing::warn!(
                        gateway_ip = %gateway_ip,
                        network = ?spec.network,
                        has_egress_hook,
                        allow_unisolated_egress = allow_unisolated,
                        "Docker bridge gateway IP is not bindable on host (macOS/Windows Docker VM); falling back to 127.0.0.1 EgressProxy via --add-host=kelson-egress:host-gateway (without --internal bridge isolation)"
                    );
                    true
                }
                Err(e) => {
                    return Err(KelsonError::ExternalTool(format!(
                        "egress proxy bind probe failed on {gateway_ip}: {e}"
                    )));
                }
            };

            let bind_addr = if use_host_gateway_fallback {
                drop(guard); // Clean up unused `--internal` bridge immediately.
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
            } else {
                net_guard = Some(guard);
                SocketAddr::new(gateway_ip, 0)
            };

            let proxy = match spec.network {
                NetworkMode::EgressAllowlist => {
                    EgressProxy::start_with_hook(
                        bind_addr,
                        spec.allowed_hosts.clone(),
                        Some(auth_b64),
                        proxy_cfg,
                        hook,
                        hook_ctx,
                    )
                    .await?
                }
                NetworkMode::Full => {
                    EgressProxy::start_unrestricted_with_hook(
                        bind_addr,
                        Some(auth_b64),
                        proxy_cfg,
                        hook,
                        hook_ctx,
                    )
                    .await?
                }
                NetworkMode::None => unreachable!(),
            };
            let proxy_port = proxy.local_addr().port();

            let proxy_url = if use_host_gateway_fallback {
                egress_gateway_target = Some(EgressGatewayTarget::HostGateway);
                format!("http://kelson:{secret}@kelson-egress:{proxy_port}")
            } else {
                if let Some(ref br_if) = bridge_iface {
                    iptables_guard =
                        IptablesInputGuard::try_install(br_if, gateway_ip, proxy_port)?;
                } else if env_flag("KELSON_DOCKER_EGRESS_IPTABLES") {
                    return Err(KelsonError::ExternalTool(
                        "KELSON_DOCKER_EGRESS_IPTABLES=1 is set, but Docker --internal bridge interface could not be resolved; failing closed".to_string(),
                    ));
                }
                if iptables_guard.is_none() {
                    tracing::warn!(
                        gateway_ip = %gateway_ip,
                        proxy_port,
                        "Docker --internal bridge host INPUT filtering is not active; host services bound on 0.0.0.0/:: (including kelson-server if non-loopback) may be reachable on gateway_ip (enable KELSON_DOCKER_EGRESS_IPTABLES=1 with CAP_NET_ADMIN, bind services to 127.0.0.1, or use Firecracker)"
                    );
                }
                let gw_host = match gateway_ip {
                    IpAddr::V4(v4) => v4.to_string(),
                    IpAddr::V6(v6) => format!("[{v6}]"),
                };
                egress_gateway_target = Some(EgressGatewayTarget::BridgeIp(gateway_ip));
                format!("http://kelson:{secret}@{gw_host}:{proxy_port}")
            };

            egress_env_file = Some(write_docker_run_env_file(&proxy_url)?);
            egress_proxy = Some(proxy);
        }

        #[cfg(unix)]
        let uid_gid = {
            let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
            let (sbx_uid, sbx_gid) = resolve_sandbox_uid_gid(euid, egid);
            if euid == 0 && (sbx_uid != 0 || sbx_gid != 0) {
                lchown_tree_recursive(workdir.path(), sbx_uid, sbx_gid, 0);
            }
            Some((sbx_uid, sbx_gid))
        };

        let has_egress_ca = egress_ca_bundle_path.is_some();
        let gpu_device_ids: &[String] = gpu_allocation
            .as_ref()
            .map(|g| g.device_ids())
            .unwrap_or(&[]);
        let run_args = build_docker_run_args(&DockerRunPlan {
            container_name: &container_name,
            workdir: workdir.path(),
            image: &image,
            spec: &spec,
            gpu_device_ids,
            gpu_runtime: gpu_runtime.as_deref(),
            gpu_tmpfs_size_mib,
            ro_cache_mounts: &ro_cache_mounts,
            egress_internal_network: net_guard.as_ref().map(|g| g.network_name.as_str()),
            egress_gateway_target,
            egress_env_file: egress_env_file.as_ref().map(|f| f.path()),
            egress_ca_bundle_host_path: egress_ca_bundle_path.as_deref(),
            #[cfg(unix)]
            uid_gid,
        });

        // Guard container creation BEFORE invoking `docker run -d` so future cancellation cleans up
        // both the detached container and the `--internal` bridge network.
        let mut container_guard = ContainerCleanupGuard {
            container_name: container_name.clone(),
            armed: true,
        };

        let out = Command::new("docker").args(&run_args).output().await?;
        drop(egress_env_file);
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(classify_docker_run_failure(&image, &stderr));
        }

        let internal_network = net_guard.map(|mut g| {
            g.armed = false;
            g.network_name.clone()
        });

        let effective_max_duration = if spec.max_duration_sec == 0 {
            300
        } else {
            spec.max_duration_sec.min(configured_max_duration_sec())
        };
        let attach_ms = start.elapsed().as_secs_f64() * 1000.0;
        let handle = AttachmentHandle {
            attachment_id: att_id.clone(),
            workspace_id: ws_id.clone(),
            branch: branch.clone(),
            base_version,
            spec,
            attach_ms,
            main_diverged: resume_ctx.main_diverged,
            isolated_from_checkpoint: resume_ctx.isolated_from_checkpoint,
        };
        let watchdog_abort = if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let active_w = Arc::downgrade(&self.active);
            let att_id_w = att_id.clone();
            let jh = rt.spawn(async move {
                tokio::time::sleep(Duration::from_secs(
                    effective_max_duration.saturating_add(2),
                ))
                .await;
                if let Some(active) = active_w.upgrade() {
                    tracing::warn!(
                        attachment_id = %att_id_w,
                        max_duration_sec = effective_max_duration,
                        "docker attachment reached max_duration_sec; releasing host resources"
                    );
                    let _ =
                        DockerSandboxBackend::release_from_active(&active, &att_id_w, false).await;
                }
            });
            Some(jh.abort_handle())
        } else {
            None
        };
        let (cancel_tx, _) = tokio::sync::watch::channel(false);
        let (exec_drain_tx, exec_drain_rx) = tokio::sync::mpsc::channel(1);
        let op_drain = Arc::new(tokio::sync::RwLock::new(()));
        let releasing = Arc::new(AtomicBool::new(false));
        let active_att = ActiveDockerAttachment {
            handle: handle.clone(),
            container_name,
            workdir,
            _gpu_allocation: gpu_allocation,
            base_tree,
            base_block_manifest_ref,
            base_scratch_digest,
            policy,
            scratch_dir,
            ws_lock,
            scratch_locks: Arc::downgrade(&self.scratch_locks),
            egress_proxy,
            _egress_ca_dir: egress_ca_dir,
            has_egress_ca,
            internal_network,
            _iptables_guard: iptables_guard,
            watchdog_abort,
            cancel_tx,
            exec_drain_tx: Some(exec_drain_tx),
            exec_drain_rx: Some(exec_drain_rx),
            op_drain,
            releasing,
            dirty_after_timeout: false,
            last_scratch_warning: None,
            released: false,
        };
        let mut map = self
            .active
            .lock()
            .map_err(|_| KelsonError::Internal("docker attachment mutex poisoned".to_string()))?;
        container_guard.armed = false;
        map.insert(att_id, active_att);
        Ok(handle)
    }

    fn pause_container_guard(container_name: &str) -> Result<ContainerPauseGuard> {
        let out = std::process::Command::new("docker")
            .args(["pause", container_name])
            .output()
            .map_err(|e| {
                KelsonError::ExternalTool(format!(
                    "failed to invoke docker pause for {container_name}: {e}"
                ))
            })?;
        if out.status.success() {
            return Ok(ContainerPauseGuard {
                container_name: container_name.to_string(),
                paused: true,
            });
        }
        if env_flag("KELSON_DOCKER_ALLOW_UNPAUSED_SYNC") {
            tracing::warn!(
                container = container_name,
                stderr = %String::from_utf8_lossy(&out.stderr).trim(),
                "docker pause failed; continuing unpaused because KELSON_DOCKER_ALLOW_UNPAUSED_SYNC=1"
            );
            return Ok(ContainerPauseGuard {
                container_name: container_name.to_string(),
                paused: false,
            });
        }
        Err(KelsonError::ExternalTool(format!(
            "docker pause failed for container {container_name} (refusing unpaused host sync; set KELSON_DOCKER_ALLOW_UNPAUSED_SYNC=1 to override): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_staged_tx_from(
        &self,
        att_id: &AttachmentId,
        ws_id: &WorkspaceId,
        branch: &BranchName,
        base_version: &VersionId,
        base_tree: &FileTree,
        workdir_path: &Path,
        container_name: &str,
    ) -> Result<(kelson_fs::WorkspaceTx, usize)> {
        let _pause = Self::pause_container_guard(container_name)?;
        let prov = Provenance {
            session_id: None,
            entry_id: None,
            tool_call_id: None,
            compute_id: Some(att_id.clone()),
            actor: Actor::Harness,
            timestamp: Utc::now(),
        };
        let mut tx = self
            .ws_store
            .begin_at_version(ws_id, branch, base_version, prov)?;
        let policy = tx.policy().clone();
        let delta_count = replay_dir_delta_to_tx(base_tree, workdir_path, &policy, &mut tx)?;
        Ok((tx, delta_count))
    }

    fn build_staged_tx(&self, att_id: &AttachmentId) -> Result<(kelson_fs::WorkspaceTx, usize)> {
        let (
            ws_id,
            branch,
            base_version,
            base_tree,
            workdir_path,
            container_name,
            _op_guard,
            releasing,
        ) = {
            let map = self.active.lock().map_err(|_| {
                KelsonError::Internal("docker attachment mutex poisoned".to_string())
            })?;
            let att = map
                .get(att_id)
                .ok_or_else(|| KelsonError::NotFound(format!("attachment {att_id}")))?;
            if att.releasing.load(Ordering::Acquire) {
                return Err(KelsonError::NotFound(format!(
                    "attachment {att_id} is releasing"
                )));
            }
            let op_guard = Arc::clone(&att.op_drain)
                .try_read_owned()
                .map_err(|_| KelsonError::NotFound(format!("attachment {att_id} is releasing")))?;
            (
                att.handle.workspace_id.clone(),
                att.handle.branch.clone(),
                att.handle.base_version.clone(),
                att.base_tree.clone(),
                att.workdir.path().to_path_buf(),
                att.container_name.clone(),
                op_guard,
                Arc::clone(&att.releasing),
            )
        };
        let res = self.build_staged_tx_from(
            att_id,
            &ws_id,
            &branch,
            &base_version,
            &base_tree,
            &workdir_path,
            &container_name,
        )?;
        if releasing.load(Ordering::Acquire) {
            return Err(KelsonError::NotFound(format!(
                "attachment {att_id} was released during staged_diff"
            )));
        }
        Ok(res)
    }

    fn commit_staged_inner(
        &self,
        attachment_id: &AttachmentId,
        message: &str,
        only_if_dirty: bool,
    ) -> Result<Option<CommitAttachmentResult>> {
        self.commit_staged_inner_with_pause(
            attachment_id,
            message,
            only_if_dirty,
            Self::pause_container_guard,
        )
    }

    fn commit_staged_inner_with_pause<F>(
        &self,
        attachment_id: &AttachmentId,
        message: &str,
        only_if_dirty: bool,
        pause_fn: F,
    ) -> Result<Option<CommitAttachmentResult>>
    where
        F: FnOnce(&str) -> Result<ContainerPauseGuard>,
    {
        let h1_start = Instant::now();
        let (
            ws_id,
            branch,
            base_version,
            base_tree,
            base_ref,
            base_digest,
            workdir_path,
            container_name,
            _op_guard,
            releasing,
        ) = {
            let map = self.active.lock().map_err(|_| {
                KelsonError::Internal("docker attachment mutex poisoned".to_string())
            })?;
            let att = map
                .get(attachment_id)
                .ok_or_else(|| KelsonError::NotFound(format!("attachment {attachment_id}")))?;
            if att.releasing.load(Ordering::Acquire) {
                return Err(KelsonError::NotFound(format!(
                    "attachment {attachment_id} is releasing"
                )));
            }
            let op_guard = Arc::clone(&att.op_drain).try_read_owned().map_err(|_| {
                KelsonError::NotFound(format!("attachment {attachment_id} is releasing"))
            })?;
            (
                att.handle.workspace_id.clone(),
                att.handle.branch.clone(),
                att.handle.base_version.clone(),
                att.base_tree.clone(),
                att.base_block_manifest_ref.clone(),
                att.base_scratch_digest,
                att.workdir.path().to_path_buf(),
                att.container_name.clone(),
                op_guard,
                Arc::clone(&att.releasing),
            )
        };

        let (mut tx, changed_files, handoff_h1_ms, h2_start, scratch_outcome) = {
            // Pause container across BOTH state delta replay and scratch subtree snapshotting so
            // mutations inside the container cannot race with H1/H2 reads (fail closed).
            let _pause = pause_fn(&container_name)?;
            let prov = Provenance {
                session_id: None,
                entry_id: None,
                tool_call_id: None,
                compute_id: Some(attachment_id.clone()),
                actor: Actor::Harness,
                timestamp: Utc::now(),
            };
            let mut tx = self
                .ws_store
                .begin_at_version(&ws_id, &branch, &base_version, prov)?;
            let policy = tx.policy().clone();
            let changed_files =
                replay_dir_delta_to_tx(&base_tree, &workdir_path, &policy, &mut tx)?;
            let handoff_h1_ms = h1_start.elapsed().as_secs_f64() * 1000.0;
            let h2_start = Instant::now();
            let state_symlinks = extract_tree_symlinks(tx.working_tree());
            let scratch_outcome =
                crate::scratch_block::snapshot_dir_scratch_to_block_with_state_symlinks_graceful(
                    &self.ws_store,
                    &ws_id,
                    &branch,
                    base_ref.as_deref(),
                    base_digest,
                    &workdir_path,
                    &state_symlinks,
                )?;
            (tx, changed_files, handoff_h1_ms, h2_start, scratch_outcome)
        };

        let mut scratch_warning: Option<String> = None;
        let (scratch_changed, next_ref, next_digest) = match scratch_outcome {
            crate::scratch_block::ScratchBlockOutcome::Snapshot(
                crate::scratch_block::ScratchSnapshotOutcome::Unchanged,
            ) => (false, base_ref, base_digest),
            crate::scratch_block::ScratchBlockOutcome::Snapshot(
                crate::scratch_block::ScratchSnapshotOutcome::Cleared,
            ) => {
                tx.clear_block_manifest_ref();
                (true, None, None)
            }
            crate::scratch_block::ScratchBlockOutcome::Snapshot(
                crate::scratch_block::ScratchSnapshotOutcome::Updated {
                    manifest_ref,
                    digest,
                },
            ) => {
                tx.set_block_manifest_ref(manifest_ref.clone());
                (true, Some(manifest_ref), Some(digest))
            }
            crate::scratch_block::ScratchBlockOutcome::SkippedOverflow { reason } => {
                tracing::warn!(
                    ws = %ws_id,
                    branch = %branch,
                    attachment_id = %attachment_id,
                    error = %reason,
                    "scratch subtree exceeds kelson-block limit; committing source FileTree and preserving host scratch cache"
                );
                scratch_warning = Some(format!(
                    "scratch snapshot skipped ({reason}); source files committed and host scratch cache retained"
                ));
                (false, base_ref, base_digest)
            }
        };

        if releasing.load(Ordering::Acquire)
            || !self
                .active
                .lock()
                .map_err(|_| KelsonError::Internal("docker attachment mutex poisoned".to_string()))?
                .contains_key(attachment_id)
        {
            return Err(KelsonError::NotFound(format!(
                "attachment {attachment_id} was released before commit"
            )));
        }

        if only_if_dirty && tx.staged_changes().is_empty() && !scratch_changed {
            if let Ok(mut map) = self.active.lock()
                && let Some(att) = map.get_mut(attachment_id)
            {
                att.last_scratch_warning = scratch_warning;
            }
            return Ok(None);
        }

        let new_tree = tx.working_tree().clone();
        let commit = tx.commit(message)?;
        let handoff_h2_ms = handoff_h1_ms + h2_start.elapsed().as_secs_f64() * 1000.0;

        let mut map = self
            .active
            .lock()
            .map_err(|_| KelsonError::Internal("docker attachment mutex poisoned".to_string()))?;
        if let Some(att) = map.get_mut(attachment_id) {
            att.base_tree = new_tree;
            att.handle.base_version = commit.id.clone();
            att.base_block_manifest_ref = next_ref;
            att.base_scratch_digest = next_digest;
            att.last_scratch_warning = scratch_warning;
        }
        Ok(Some(CommitAttachmentResult {
            commit,
            metrics: HandoffMetrics {
                handoff_h1_ms,
                handoff_h2_ms,
                changed_files,
            },
        }))
    }

    const DOCKER_KILL_HELPER_TIMEOUT: Duration = Duration::from_secs(3);

    fn build_kill_pgroup_script(pidfile: &str) -> String {
        // Reject symlinks (`! -L`) and non-regular files (`-f`), bound reads to 32 bytes via
        // POSIX `dd` (never `cat`ing unbounded data; host-side timeout kills the helper if a
        // TOCTOU race swaps the path to a FIFO between `[ -f ]` and `open`), and validate
        // strictly positive ASCII digits > 1 so a container cannot spoof PID 1 or negative PIDs.
        format!(
            "if [ ! -L '{pidfile}' ] && [ -f '{pidfile}' ]; then p=$(dd if='{pidfile}' bs=32 count=1 2>/dev/null); rm -f '{pidfile}'; case \"$p\" in ''|*[!0-9]*) ;; *) if [ \"$p\" -gt 1 ]; then kill -9 \"-$p\" 2>/dev/null || true; fi ;; esac; else rm -f '{pidfile}' 2>/dev/null || true; fi"
        )
    }

    async fn run_bounded_helper_command(mut cmd: Command, timeout: Duration) -> bool {
        cmd.kill_on_drop(true)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let Ok(mut child) = cmd.spawn() else {
            return false;
        };
        match tokio::time::timeout(timeout, child.wait()).await {
            Ok(Ok(status)) => status.success(),
            Ok(Err(_)) => false,
            Err(_) => {
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_millis(200), child.wait()).await;
                false
            }
        }
    }

    async fn kill_container_exec_pgroup(container_name: &str, pidfile: &str) {
        let script = Self::build_kill_pgroup_script(pidfile);
        let mut cmd = Command::new("docker");
        cmd.args(["exec", container_name, "sh", "-c", &script]);
        let _ = Self::run_bounded_helper_command(cmd, Self::DOCKER_KILL_HELPER_TIMEOUT).await;
    }

    async fn cleanup_pidfile(container_name: &str, pidfile: &str) {
        let mut cmd = Command::new("docker");
        cmd.args(["exec", container_name, "rm", "-f", pidfile]);
        let _ = Self::run_bounded_helper_command(cmd, Self::DOCKER_KILL_HELPER_TIMEOUT).await;
    }

    fn build_scrub_allowed_keys(
        has_egress_proxy: bool,
        has_egress_ca: bool,
        has_gpu: bool,
        extra_keys: &[String],
    ) -> Vec<String> {
        let mut allowed_keys = Vec::with_capacity(extra_keys.len() + 20);
        if has_egress_proxy {
            for k in [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "http_proxy",
                "https_proxy",
                "NO_PROXY",
                "no_proxy",
            ] {
                allowed_keys.push(k.to_string());
            }
        }
        if has_egress_ca {
            for k in [
                "SSL_CERT_FILE",
                "REQUESTS_CA_BUNDLE",
                "CURL_CA_BUNDLE",
                "NODE_EXTRA_CA_CERTS",
            ] {
                allowed_keys.push(k.to_string());
            }
        }
        if has_gpu {
            for k in [
                "CUDA_VISIBLE_DEVICES",
                "NVIDIA_VISIBLE_DEVICES",
                "NVIDIA_DRIVER_CAPABILITIES",
                "LD_LIBRARY_PATH",
                "CUDA_HOME",
                "HF_HOME",
                "TORCH_HOME",
            ] {
                allowed_keys.push(k.to_string());
            }
        }
        for k in extra_keys {
            if !allowed_keys.iter().any(|existing| existing == k) {
                allowed_keys.push(k.clone());
            }
        }
        for keep in ["PATH", "HOME"] {
            if !allowed_keys.iter().any(|k| k == keep) {
                allowed_keys.push(keep.to_string());
            }
        }
        allowed_keys
    }

    /// Builds the POSIX `sh` environment-scrubbing wrapper for `!inherit_env`.
    /// Saves/restores `IFS` cleanly across the newline-delimited `for` loop (with globbing
    /// disabled via `set -f`) so setting `IFS` in `spec.env` never breaks variable enumeration
    /// or leaks non-allowlisted container env vars.
    fn build_env_scrub_script(allow_list: &str, multiline_decode: &str) -> String {
        format!(
            "echo $$ > \"$1\"; shift; \
             __kelson_had_ifs=${{IFS+1}}; __kelson_saved_ifs=${{IFS-}}; \
             IFS='\n'; set -f; \
             for __k in $(env | sed -n 's/^\\([A-Za-z_][A-Za-z0-9_]*\\)=.*/\\1/p'); do \
             case \" {allow_list} \" in \
             *\" $__k \"*) ;; \
             *) if [ \"$__k\" = \"IFS\" ]; then __kelson_had_ifs=; else unset \"$__k\" 2>/dev/null || true; fi ;; \
             esac; \
             done; \
             set +f; \
             if [ -n \"$__kelson_had_ifs\" ]; then IFS=\"$__kelson_saved_ifs\"; else unset IFS; fi; \
             unset __k __kelson_had_ifs __kelson_saved_ifs; \
             {multiline_decode}exec \"$@\""
        )
    }

    /// Validates `spec.env` and splits entries into `--env-file` lines plus a deferred shell
    /// decode snippet. Multiline values, `IFS`, and `PATH` are transported through base64
    /// `__KELSON_ML_ENV_*` holders so Docker never mutates `IFS` or `PATH` before the outer
    /// `setsid` / scrub / `base64 -d` wrapper executes. `PATH` is always decoded dead last
    /// (after multiline vars and `IFS`, immediately before `exec "$@"`) so `setsid`, `env`,
    /// `sed`, and `base64` always resolve via the container's intact default `PATH`.
    fn prepare_exec_env(
        env: &BTreeMap<String, String>,
    ) -> Result<(Vec<String>, Vec<String>, String)> {
        let mut env_file_lines: Vec<String> = Vec::with_capacity(env.len());
        let mut extra_allowed_keys: Vec<String> = Vec::with_capacity(env.len() * 2);
        let mut multiline_decode = String::new();
        let mut deferred_ifs_decode = String::new();
        let mut deferred_path_decode = String::new();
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
            if k == "IFS" || k == "PATH" || v.contains('\n') || v.contains('\r') {
                let b64 = BASE64.encode(v.as_bytes());
                let holder = format!("__KELSON_ML_ENV_{ml_idx}");
                ml_idx += 1;
                env_file_lines.push(format!("{holder}={b64}"));
                // Trailing sentinel `x` preserves any trailing newlines across command substitution.
                // Deferring `IFS` via holder prevents BusyBox `ash` from breaking wrapper
                // word-splitting AND prevents `dash`/`bash` startup from resetting user `IFS`.
                // Deferring `PATH` dead last preserves the container's default `PATH` while
                // `setsid`, `env`, `sed`, and `base64` execute.
                let snippet = format!(
                    "export {k}=\"$(printf '%s' \"${holder}\" | base64 -d; printf x)\"; {k}=\"${{{k}%x}}\"; unset {holder}; "
                );
                if k == "IFS" {
                    deferred_ifs_decode.push_str(&snippet);
                } else if k == "PATH" {
                    deferred_path_decode.push_str(&snippet);
                } else {
                    multiline_decode.push_str(&snippet);
                }
                extra_allowed_keys.push(holder);
            } else {
                env_file_lines.push(format!("{k}={v}"));
            }
            extra_allowed_keys.push(k.clone());
        }
        multiline_decode.push_str(&deferred_ifs_decode);
        multiline_decode.push_str(&deferred_path_decode);
        Ok((env_file_lines, extra_allowed_keys, multiline_decode))
    }

    /// Builds the target argv passed to `exec "$@"`. Uses absolute `/bin/sh` for
    /// [`ExecCommand::Shell`] so shell commands still execute when `spec.env["PATH"]` omits `/bin`
    /// or is empty.
    fn build_exec_inner_args(command: &ExecCommand) -> Option<Vec<String>> {
        match command {
            ExecCommand::Shell(script) => Some(vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                script.clone(),
            ]),
            ExecCommand::Argv(argv) => {
                if argv.is_empty() {
                    None
                } else {
                    Some(argv.clone())
                }
            }
        }
    }

    fn reset_workdir_to_base(
        &self,
        ws_id: &WorkspaceId,
        base_tree: &FileTree,
        workdir_path: &Path,
    ) -> Result<()> {
        let policy = self.ws_store.get_subtree_policy(ws_id)?;
        wipe_non_scratch_tree(workdir_path, &policy)?;
        self.materialize_tree(base_tree, workdir_path)?;
        #[cfg(unix)]
        {
            let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
            let (sbx_uid, sbx_gid) = resolve_sandbox_uid_gid(euid, egid);
            if euid == 0 && (sbx_uid != 0 || sbx_gid != 0) {
                lchown_tree_recursive(workdir_path, sbx_uid, sbx_gid, 0);
            }
        }
        Ok(())
    }

    fn discard_staged_inner(&self, attachment_id: &AttachmentId) -> Result<()> {
        let (ws_id, base_tree, workdir_path, container_name, _op_guard) = {
            let map = self.active.lock().map_err(|_| {
                KelsonError::Internal("docker attachment mutex poisoned".to_string())
            })?;
            let att = map
                .get(attachment_id)
                .ok_or_else(|| KelsonError::NotFound(format!("attachment {attachment_id}")))?;
            if att.releasing.load(Ordering::Acquire) {
                return Err(KelsonError::NotFound(format!(
                    "attachment {attachment_id} is releasing"
                )));
            }
            let op_guard = Arc::clone(&att.op_drain).try_read_owned().map_err(|_| {
                KelsonError::NotFound(format!("attachment {attachment_id} is releasing"))
            })?;
            (
                att.handle.workspace_id.clone(),
                att.base_tree.clone(),
                att.workdir.path().to_path_buf(),
                att.container_name.clone(),
                op_guard,
            )
        };
        let _pause = Self::pause_container_guard(&container_name)?;
        self.reset_workdir_to_base(&ws_id, &base_tree, &workdir_path)
    }

    fn mark_dirty_after_timeout(&self, attachment_id: &AttachmentId) {
        if let Ok(mut map) = self.active.lock()
            && let Some(att) = map.get_mut(attachment_id)
        {
            att.dirty_after_timeout = true;
        }
    }

    async fn exec_detailed_with_sink(
        &self,
        attachment_id: &AttachmentId,
        spec: ExecSpec,
        sink: Option<tokio::sync::mpsc::Sender<ExecChunk>>,
    ) -> Result<ExecDetailedResult> {
        const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
        let (
            container_name,
            has_egress_proxy,
            has_egress_ca,
            has_gpu,
            max_duration_sec,
            dirty_after_timeout,
            mut cancel_rx,
            _exec_drain_guard,
        ) = {
            let map = self.active.lock().map_err(|_| {
                KelsonError::Internal("docker attachment mutex poisoned".to_string())
            })?;
            let att = map
                .get(attachment_id)
                .ok_or_else(|| KelsonError::NotFound(format!("attachment {attachment_id}")))?;
            if att.releasing.load(Ordering::Acquire) {
                return Err(KelsonError::NotFound(format!(
                    "attachment {attachment_id} is releasing"
                )));
            }
            (
                att.container_name.clone(),
                matches!(
                    att.handle.spec.network,
                    NetworkMode::EgressAllowlist | NetworkMode::Full
                ),
                att.has_egress_ca,
                att.handle.spec.gpu.is_some(),
                att.handle.spec.max_duration_sec,
                att.dirty_after_timeout,
                att.cancel_tx.subscribe(),
                att.exec_drain_tx.clone(),
            )
        };
        if *cancel_rx.borrow() {
            return Ok(ExecDetailedResult {
                status: ExecStatus::Timeout,
                chunks: Vec::new(),
                duration_ms: 0.0,
            });
        }
        if dirty_after_timeout {
            return Err(KelsonError::Conflict(format!(
                "attachment {attachment_id} was tainted by a prior exec timeout and must be released/recycled"
            )));
        }
        let cwd = match spec.cwd.as_deref() {
            None | Some("") | Some(".") | Some("/") => "/workspace".to_string(),
            Some(rel) => {
                let norm = normalize_dir_path(rel)?;
                if norm.is_empty() {
                    "/workspace".to_string()
                } else {
                    format!("/workspace/{norm}")
                }
            }
        };

        let (env_file_lines, extra_allowed_keys, multiline_decode) =
            Self::prepare_exec_env(&spec.env)?;
        let mut env_file = None;
        if !env_file_lines.is_empty() {
            let mut tf = tempfile::NamedTempFile::new()?;
            #[cfg(unix)]
            fs::set_permissions(tf.path(), fs::Permissions::from_mode(0o600))?;
            for line in &env_file_lines {
                writeln!(tf, "{line}")?;
            }
            tf.flush()?;
            env_file = Some(tf);
        }

        let exec_tag = AttachmentId::generate();
        let exec_str = exec_tag.as_str();
        let pidfile = format!("/tmp/.kelson_exec_{}.pid", &exec_str[exec_str.len() - 12..]);

        let mut cmd = Command::new("docker");
        cmd.args(["exec", "-w", &cwd]);
        if let Some(ref tf) = env_file {
            cmd.arg("--env-file").arg(tf.path());
        }
        cmd.arg(&container_name);

        let Some(inner_args) = Self::build_exec_inner_args(&spec.command) else {
            return Ok(ExecDetailedResult {
                status: ExecStatus::SpawnError("empty argv".to_string()),
                chunks: Vec::new(),
                duration_ms: 0.0,
            });
        };

        // Run inside setsid with a pidfile so timeouts/aborts kill the entire container process group
        // without terminating PID 1. Wrap `setsid` inside a non-tail-exec outer `sh` (`setsid "$@";
        // exit $?`) so `setsid` is never invoked as an existing process-group leader (otherwise
        // BusyBox `setsid` forks and immediately exits 0, losing exit codes!).
        // When `!inherit_env`, pass ONLY allowed key names (never values) so the inner shell unsets
        // every non-allowlisted variable before `exec "$@"`, while keeping PATH, HOME, proxy vars,
        // CA vars, and (for GPU containers) CUDA/NVIDIA/HF/Torch env vars intact.
        if !spec.inherit_env {
            let allowed_keys = Self::build_scrub_allowed_keys(
                has_egress_proxy,
                has_egress_ca,
                has_gpu,
                &extra_allowed_keys,
            );
            let allow_list = allowed_keys.join(" ");
            let scrub_script = Self::build_env_scrub_script(&allow_list, &multiline_decode);
            cmd.args([
                "sh",
                "-c",
                "setsid \"$@\"; exit $?",
                "_",
                "sh",
                "-c",
                &scrub_script,
                "_",
                &pidfile,
            ]);
            cmd.args(inner_args);
        } else {
            let wrapper = format!("echo $$ > \"$1\"; shift; {multiline_decode}exec \"$@\"");
            cmd.args([
                "sh",
                "-c",
                "setsid \"$@\"; exit $?",
                "_",
                "sh",
                "-c",
                &wrapper,
                "_",
                &pidfile,
            ]);
            cmd.args(inner_args);
        }

        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        if *cancel_rx.borrow() {
            return Ok(ExecDetailedResult {
                status: ExecStatus::Timeout,
                chunks: Vec::new(),
                duration_ms: 0.0,
            });
        }
        let start = Instant::now();
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return Ok(ExecDetailedResult {
                    status: ExecStatus::SpawnError(e.to_string()),
                    chunks: Vec::new(),
                    duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                });
            }
        };

        let mut abort_guard = DockerExecAbortGuard {
            active: Arc::downgrade(&self.active),
            attachment_id: attachment_id.clone(),
            container_name: container_name.clone(),
            pidfile: pidfile.clone(),
            armed: true,
        };
        if *cancel_rx.borrow() {
            self.mark_dirty_after_timeout(attachment_id);
            let _ = child.start_kill();
            Self::kill_container_exec_pgroup(&container_name, &pidfile).await;
            abort_guard.armed = false;
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            return Ok(ExecDetailedResult {
                status: ExecStatus::Timeout,
                chunks: Vec::new(),
                duration_ms: start.elapsed().as_secs_f64() * 1000.0,
            });
        }

        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();
        let mut out_buf = [0u8; 4096];
        let mut err_buf = [0u8; 4096];
        let mut chunks = Vec::new();
        let mut output_bytes = 0usize;
        let mut truncated_emitted = false;
        let mut timed_out = false;
        let mut saw_spawn_not_found = false;
        let argv_not_found_markers = match &spec.command {
            ExecCommand::Argv(argv) => Some((
                format!("{}: not found", argv[0]),
                format!("can't execute '{}'", argv[0]),
            )),
            ExecCommand::Shell(_) => None,
        };
        let max_exec_ms = if has_gpu {
            max_duration_sec
                .saturating_mul(1000)
                .clamp(600_000, 3_600_000)
        } else {
            600_000
        };
        let deadline = spec.timeout_ms.and_then(|ms| {
            tokio::time::Instant::now().checked_add(Duration::from_millis(ms.min(max_exec_ms)))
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
                            if output_bytes < MAX_OUTPUT_BYTES {
                                let take = n.min(MAX_OUTPUT_BYTES - output_bytes);
                                output_bytes += take;
                                if !emit_exec_chunk_cancellable(
                                    ExecChunk {
                                        stream: ExecStream::Stdout,
                                        data: out_buf[..take].to_vec(),
                                    },
                                    &sink,
                                    &mut chunks,
                                    deadline,
                                    &mut cancel_rx,
                                )
                                .await
                                {
                                    timed_out = true;
                                    break;
                                }
                                if take < n && !truncated_emitted {
                                    truncated_emitted = true;
                                    if !emit_exec_chunk_cancellable(
                                        ExecChunk {
                                            stream: ExecStream::Stderr,
                                            data: b"\n[output truncated at 8 MiB]\n".to_vec(),
                                        },
                                        &sink,
                                        &mut chunks,
                                        deadline,
                                        &mut cancel_rx,
                                    )
                                    .await
                                    {
                                        timed_out = true;
                                        break;
                                    }
                                }
                            } else if !truncated_emitted {
                                truncated_emitted = true;
                                if !emit_exec_chunk_cancellable(
                                    ExecChunk {
                                        stream: ExecStream::Stderr,
                                        data: b"\n[output truncated at 8 MiB]\n".to_vec(),
                                    },
                                    &sink,
                                    &mut chunks,
                                    deadline,
                                    &mut cancel_rx,
                                )
                                .await
                                {
                                    timed_out = true;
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
                            if !saw_spawn_not_found
                                && let Some((ref nf, ref ce)) = argv_not_found_markers
                            {
                                let s = String::from_utf8_lossy(&err_buf[..n]);
                                if s.contains("executable file not found")
                                    || s.contains(nf.as_str())
                                    || s.contains(ce.as_str())
                                {
                                    saw_spawn_not_found = true;
                                }
                            }
                            if output_bytes < MAX_OUTPUT_BYTES {
                                let take = n.min(MAX_OUTPUT_BYTES - output_bytes);
                                output_bytes += take;
                                if !emit_exec_chunk_cancellable(
                                    ExecChunk {
                                        stream: ExecStream::Stderr,
                                        data: err_buf[..take].to_vec(),
                                    },
                                    &sink,
                                    &mut chunks,
                                    deadline,
                                    &mut cancel_rx,
                                )
                                .await
                                {
                                    timed_out = true;
                                    break;
                                }
                                if take < n && !truncated_emitted {
                                    truncated_emitted = true;
                                    if !emit_exec_chunk_cancellable(
                                        ExecChunk {
                                            stream: ExecStream::Stderr,
                                            data: b"\n[output truncated at 8 MiB]\n".to_vec(),
                                        },
                                        &sink,
                                        &mut chunks,
                                        deadline,
                                        &mut cancel_rx,
                                    )
                                    .await
                                    {
                                        timed_out = true;
                                        break;
                                    }
                                }
                            } else if !truncated_emitted {
                                truncated_emitted = true;
                                if !emit_exec_chunk_cancellable(
                                    ExecChunk {
                                        stream: ExecStream::Stderr,
                                        data: b"\n[output truncated at 8 MiB]\n".to_vec(),
                                    },
                                    &sink,
                                    &mut chunks,
                                    deadline,
                                    &mut cancel_rx,
                                )
                                .await
                                {
                                    timed_out = true;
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
                    break;
                }
                _ = async {
                    match sink.as_ref() {
                        Some(tx) => tx.closed().await,
                        None => std::future::pending().await,
                    }
                }, if sink.is_some() => {
                    timed_out = true;
                    break;
                }
                _ = wait_for_cancel(&mut cancel_rx) => {
                    timed_out = true;
                    break;
                }
            }
        }

        if timed_out {
            self.mark_dirty_after_timeout(attachment_id);
            let _ = child.start_kill();
            Self::kill_container_exec_pgroup(&container_name, &pidfile).await;
            abort_guard.armed = false;
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            return Ok(ExecDetailedResult {
                status: ExecStatus::Timeout,
                chunks,
                duration_ms: start.elapsed().as_secs_f64() * 1000.0,
            });
        }

        let exit_status = tokio::select! {
            res = child.wait() => res?,
            _ = async {
                match deadline {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending().await,
                }
            }, if deadline.is_some() => {
                self.mark_dirty_after_timeout(attachment_id);
                let _ = child.start_kill();
                Self::kill_container_exec_pgroup(&container_name, &pidfile).await;
                abort_guard.armed = false;
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                return Ok(ExecDetailedResult {
                    status: ExecStatus::Timeout,
                    chunks,
                    duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                });
            }
            _ = async {
                match sink.as_ref() {
                    Some(tx) => tx.closed().await,
                    None => std::future::pending().await,
                }
            }, if sink.is_some() => {
                self.mark_dirty_after_timeout(attachment_id);
                let _ = child.start_kill();
                Self::kill_container_exec_pgroup(&container_name, &pidfile).await;
                abort_guard.armed = false;
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                return Ok(ExecDetailedResult {
                    status: ExecStatus::Timeout,
                    chunks,
                    duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                });
            }
            _ = wait_for_cancel(&mut cancel_rx) => {
                self.mark_dirty_after_timeout(attachment_id);
                let _ = child.start_kill();
                Self::kill_container_exec_pgroup(&container_name, &pidfile).await;
                abort_guard.armed = false;
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                return Ok(ExecDetailedResult {
                    status: ExecStatus::Timeout,
                    chunks,
                    duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                });
            }
        };
        Self::kill_container_exec_pgroup(&container_name, &pidfile).await;
        Self::cleanup_pidfile(&container_name, &pidfile).await;
        abort_guard.armed = false;
        drop(env_file);

        #[cfg(unix)]
        let code = exit_status
            .code()
            .or_else(|| exit_status.signal().map(|sig| 128 + sig))
            .unwrap_or(1);
        #[cfg(not(unix))]
        let code = exit_status.code().unwrap_or(1);
        // Missing binary wrapped in `sh -c exec "$@"` exits 126/127 with known error strings.
        if (code == 126 || code == 127)
            && saw_spawn_not_found
            && let ExecCommand::Argv(ref argv) = spec.command
        {
            return Ok(ExecDetailedResult {
                status: ExecStatus::SpawnError(format!("not found: {}", argv[0])),
                chunks: Vec::new(),
                duration_ms: start.elapsed().as_secs_f64() * 1000.0,
            });
        }

        Ok(ExecDetailedResult {
            status: ExecStatus::Exited(code),
            chunks,
            duration_ms: start.elapsed().as_secs_f64() * 1000.0,
        })
    }

    async fn release_from_active(
        active: &Mutex<BTreeMap<AttachmentId, ActiveDockerAttachment>>,
        attachment_id: &AttachmentId,
        abort_watchdog: bool,
    ) -> Result<()> {
        let removed = {
            let mut map = active.lock().map_err(|_| {
                KelsonError::Internal("docker attachment mutex poisoned".to_string())
            })?;
            if let Some(att) = map.get(attachment_id) {
                att.releasing.store(true, Ordering::Release);
            }
            map.remove(attachment_id)
        };
        if let Some(mut att) = removed {
            let watchdog_abort = att.watchdog_abort.take();
            if abort_watchdog && let Some(abort) = watchdog_abort {
                abort.abort();
            }
            // Signal any in-flight `exec_detailed_with_sink` tasks to cancel cleanly.
            let _ = att.cancel_tx.send(true);
            // Wait for any in-flight host filesystem ops (`commit_staged`, `staged_diff`,
            // `checkpoint`, `discard_staged`) to finish BEFORE destroying the container or
            // wiping `workdir`.
            let op_drain = Arc::clone(&att.op_drain);
            let _op_drain_guard = op_drain.write().await;
            let _ = Command::new("docker")
                .args(["rm", "-f", &att.container_name])
                .output()
                .await;
            att.exec_drain_tx.take();
            if let Some(mut drain_rx) = att.exec_drain_rx.take() {
                let _ = tokio::time::timeout(Duration::from_secs(3), drain_rx.recv()).await;
            }
            if let Some(ref net) = att.internal_network {
                remove_docker_network_async(net).await;
            }
            let _ = tokio::task::spawn_blocking(move || {
                if let (Some(scratch_dir), Some(lock)) = (&att.scratch_dir, &att.ws_lock)
                    && let Ok(_g) = lock.lock()
                {
                    let _ = save_scratch_dirs(att.workdir.path(), scratch_dir, &att.policy);
                }
                remove_dir_best_effort(att.workdir.path());
                att.released = true;
                drop(att);
            })
            .await;
        }
        Ok(())
    }
}

struct ContainerPauseGuard {
    container_name: String,
    paused: bool,
}

impl Drop for ContainerPauseGuard {
    fn drop(&mut self) {
        if self.paused {
            let _ = std::process::Command::new("docker")
                .args(["unpause", &self.container_name])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

struct DockerExecAbortGuard {
    active: Weak<Mutex<BTreeMap<AttachmentId, ActiveDockerAttachment>>>,
    attachment_id: AttachmentId,
    container_name: String,
    pidfile: String,
    armed: bool,
}

impl Drop for DockerExecAbortGuard {
    fn drop(&mut self) {
        if self.armed {
            // Synchronously taint the attachment BEFORE spawning the best-effort async pgroup
            // kill so future cancellation or `child.wait()?` errors never leave a tainted
            // container eligible for reuse.
            if let Some(active) = self.active.upgrade()
                && let Ok(mut map) = active.lock()
                && let Some(att) = map.get_mut(&self.attachment_id)
            {
                att.dirty_after_timeout = true;
            }
            let cn = self.container_name.clone();
            let pf = self.pidfile.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    DockerSandboxBackend::kill_container_exec_pgroup(&cn, &pf).await;
                });
            }
        }
    }
}

impl ComputeBackend for DockerSandboxBackend {
    fn backend_name(&self) -> &'static str {
        "docker"
    }

    // Intentionally do NOT expose host `workdir_path` for Docker containers:
    // host-side background processes and PTYs must not bypass container isolation.
    // Instead expose `container_ref` and `supports_interactive_pty` so the server can run
    // `docker exec -it` PTYs and in-container background processes cleanly.
    fn container_ref(&self, attachment_id: &AttachmentId) -> Option<String> {
        self.active
            .lock()
            .ok()
            .and_then(|m| m.get(attachment_id).map(|a| a.container_name.clone()))
    }

    fn supports_interactive_pty(&self) -> bool {
        true
    }

    fn is_attachment_dirty(&self, attachment_id: &AttachmentId) -> bool {
        self.active
            .lock()
            .ok()
            .and_then(|m| m.get(attachment_id).map(|a| a.dirty_after_timeout))
            .unwrap_or(false)
    }

    fn take_scratch_warning(&self, attachment_id: &AttachmentId) -> Option<String> {
        self.active.lock().ok().and_then(|mut m| {
            m.get_mut(attachment_id)
                .and_then(|a| a.last_scratch_warning.take())
        })
    }

    fn set_egress_hook(&self, hook: Option<Arc<dyn EgressRequestHook>>) {
        if let Ok(mut guard) = self.egress_hook.write() {
            *guard = hook.clone();
        }
        if let Ok(map) = self.active.lock() {
            for att in map.values() {
                if let Some(ref proxy) = att.egress_proxy {
                    proxy.set_request_hook(hook.clone());
                }
            }
        }
    }

    fn attach<'a>(
        &'a self,
        ws_id: &'a WorkspaceId,
        branch: &'a BranchName,
        spec: ComputeSpec,
        approved: bool,
    ) -> BoxFuture<'a, Result<AttachmentHandle>> {
        Box::pin(async move {
            if spec.approval_required && !approved {
                return Err(KelsonError::ApprovalRequired(format!(
                    "spec requires explicit approval (gpu={:?})",
                    spec.gpu
                )));
            }
            let head = self.ws_store.head(ws_id, branch)?;
            self.attach_inner(ws_id, branch, head, spec, DockerResumeContext::default())
                .await
        })
    }

    fn checkpoint_requires_gpu(&self, checkpoint_id: &SnapshotId) -> Result<Option<bool>> {
        Ok(Some(
            self.tx_store
                .get_checkpoint(checkpoint_id)?
                .spec
                .gpu
                .is_some(),
        ))
    }

    fn resume<'a>(
        &'a self,
        checkpoint_id: &'a SnapshotId,
    ) -> BoxFuture<'a, Result<AttachmentHandle>> {
        Box::pin(async move {
            let cp = self.tx_store.get_checkpoint(checkpoint_id)?;
            let main = BranchName::main_branch();
            let current_main = self.ws_store.head(&cp.bound_workspace_id, &main)?;
            let main_diverged = current_main != cp.bound_version_id;

            let suffix_id = AttachmentId::generate();
            let suffix = &suffix_id.as_str()[suffix_id.as_str().len() - 12..];
            let isolated_branch =
                BranchName::new(format!("resume/{}-{suffix}", checkpoint_id.as_str()));
            self.ws_store.fork_branch(
                &cp.bound_workspace_id,
                &cp.bound_version_id,
                &isolated_branch,
            )?;
            let mut branch_guard =
                ResumeBranchGuard::new(&self.ws_store, &cp.bound_workspace_id, &isolated_branch);

            let checkpoints_dir = self.checkpoints_dir()?;
            let overlay_archive =
                resolve_checkpoint_archive_path(&checkpoints_dir, checkpoint_id, &cp.snapshot_uri);

            let handle = self
                .attach_inner(
                    &cp.bound_workspace_id,
                    &isolated_branch,
                    cp.bound_version_id,
                    cp.spec,
                    DockerResumeContext {
                        main_diverged,
                        isolated_from_checkpoint: Some(checkpoint_id.clone()),
                        overlay_archive,
                    },
                )
                .await?;
            branch_guard.disarm();
            Ok(handle)
        })
    }

    fn exec<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        cmd: &'a str,
    ) -> BoxFuture<'a, Result<ExecResult>> {
        Box::pin(async move {
            let detailed = self
                .exec_detailed_with_sink(
                    attachment_id,
                    ExecSpec {
                        command: ExecCommand::Shell(cmd.to_string()),
                        cwd: None,
                        env: BTreeMap::new(),
                        inherit_env: true,
                        timeout_ms: Some(120_000),
                    },
                    None,
                )
                .await?;
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            for c in detailed.chunks {
                match c.stream {
                    ExecStream::Stdout => stdout.extend_from_slice(&c.data),
                    ExecStream::Stderr => stderr.extend_from_slice(&c.data),
                }
            }
            let exit_code = match detailed.status {
                ExecStatus::Exited(code) => code,
                ExecStatus::Timeout => {
                    stderr.extend_from_slice(b"\n[command timed out]\n");
                    124
                }
                ExecStatus::SpawnError(msg) => {
                    stderr.extend_from_slice(msg.as_bytes());
                    127
                }
            };
            Ok(ExecResult {
                exit_code,
                stdout: String::from_utf8_lossy(&stdout).into_owned(),
                stderr: String::from_utf8_lossy(&stderr).into_owned(),
                duration_ms: detailed.duration_ms,
            })
        })
    }

    fn exec_detailed<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        spec: ExecSpec,
    ) -> BoxFuture<'a, Result<ExecDetailedResult>> {
        Box::pin(async move {
            self.exec_detailed_with_sink(attachment_id, spec, None)
                .await
        })
    }

    fn exec_stream<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        spec: ExecSpec,
        tx: tokio::sync::mpsc::Sender<ExecChunk>,
    ) -> BoxFuture<'a, Result<ExecDetailedResult>> {
        Box::pin(async move {
            self.exec_detailed_with_sink(attachment_id, spec, Some(tx))
                .await
        })
    }

    fn staged_diff<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
    ) -> BoxFuture<'a, Result<StagedReport>> {
        Box::pin(async move {
            let this = self.clone();
            let att_id = attachment_id.clone();
            tokio::task::spawn_blocking(move || {
                let (tx, _) = this.build_staged_tx(&att_id)?;
                Ok(StagedReport {
                    changes: tx.staged_changes(),
                    unified_diff: tx.staged_diff()?,
                })
            })
            .await
            .map_err(|e| KelsonError::Internal(format!("staged_diff join error: {e}")))?
        })
    }

    fn commit_staged<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        message: &'a str,
    ) -> BoxFuture<'a, Result<CommitAttachmentResult>> {
        Box::pin(async move {
            let this = self.clone();
            let att_id = attachment_id.clone();
            let msg = message.to_string();
            let res =
                tokio::task::spawn_blocking(move || this.commit_staged_inner(&att_id, &msg, false))
                    .await
                    .map_err(|e| {
                        KelsonError::Internal(format!("commit_staged join error: {e}"))
                    })??;
            res.ok_or_else(|| {
                KelsonError::Internal("commit_staged unexpectedly returned None".to_string())
            })
        })
    }

    fn commit_staged_if_dirty<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        message: &'a str,
    ) -> BoxFuture<'a, Result<Option<CommitAttachmentResult>>> {
        Box::pin(async move {
            let this = self.clone();
            let att_id = attachment_id.clone();
            let msg = message.to_string();
            tokio::task::spawn_blocking(move || this.commit_staged_inner(&att_id, &msg, true))
                .await
                .map_err(|e| {
                    KelsonError::Internal(format!("commit_staged_if_dirty join error: {e}"))
                })?
        })
    }

    fn discard_staged<'a>(&'a self, attachment_id: &'a AttachmentId) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let this = self.clone();
            let att_id = attachment_id.clone();
            tokio::task::spawn_blocking(move || this.discard_staged_inner(&att_id))
                .await
                .map_err(|e| KelsonError::Internal(format!("discard_staged join error: {e}")))?
        })
    }

    fn checkpoint<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        snapshot_uri: &'a str,
    ) -> BoxFuture<'a, Result<SnapshotId>> {
        Box::pin(async move {
            let (
                ws_id,
                branch,
                base_version,
                base_tree,
                spec,
                workdir_path,
                container_name,
                _op_guard,
                releasing,
            ) = {
                let map = self.active.lock().map_err(|_| {
                    KelsonError::Internal("docker attachment mutex poisoned".to_string())
                })?;
                let att = map
                    .get(attachment_id)
                    .ok_or_else(|| KelsonError::NotFound(format!("attachment {attachment_id}")))?;
                if att.releasing.load(Ordering::Acquire) {
                    return Err(KelsonError::NotFound(format!(
                        "attachment {attachment_id} is releasing"
                    )));
                }
                let op_guard = Arc::clone(&att.op_drain).try_read_owned().map_err(|_| {
                    KelsonError::NotFound(format!("attachment {attachment_id} is releasing"))
                })?;
                (
                    att.handle.workspace_id.clone(),
                    att.handle.branch.clone(),
                    att.handle.base_version.clone(),
                    att.base_tree.clone(),
                    att.handle.spec.clone(),
                    att.workdir.path().to_path_buf(),
                    att.container_name.clone(),
                    op_guard,
                    Arc::clone(&att.releasing),
                )
            };
            let this = self.clone();
            let att_id = attachment_id.clone();
            let ws_bg = ws_id.clone();
            let branch_bg = branch.clone();
            let ver_bg = base_version.clone();
            let tree_bg = base_tree.clone();
            let working_tree = tokio::task::spawn_blocking(move || {
                let (tx, _) = this.build_staged_tx_from(
                    &att_id,
                    &ws_bg,
                    &branch_bg,
                    &ver_bg,
                    &tree_bg,
                    &workdir_path,
                    &container_name,
                )?;
                Ok::<_, KelsonError>(tx.working_tree().clone())
            })
            .await
            .map_err(|e| {
                KelsonError::Internal(format!("checkpoint build_staged_tx join error: {e}"))
            })??;
            if releasing.load(Ordering::Acquire) {
                return Err(KelsonError::NotFound(format!(
                    "attachment {attachment_id} was released during checkpoint"
                )));
            }
            let cp_id = SnapshotId::generate();
            let checkpoints_dir = self.checkpoints_dir()?;
            let (_archive_path, recorded_uri) =
                archive_checkpoint_overlay(CheckpointOverlayParams {
                    ws_store: &self.ws_store,
                    checkpoints_dir: &checkpoints_dir,
                    cp_id: &cp_id,
                    snapshot_uri,
                    ws_id: &ws_id,
                    base_version: &base_version,
                    base_tree: &base_tree,
                    working_tree: &working_tree,
                })
                .await?;
            if releasing.load(Ordering::Acquire) {
                return Err(KelsonError::NotFound(format!(
                    "attachment {attachment_id} was released before checkpoint registration"
                )));
            }

            self.tx_store.register_checkpoint(&MachineCheckpoint {
                checkpoint_id: cp_id.clone(),
                attachment_id: attachment_id.clone(),
                snapshot_uri: recorded_uri,
                bound_workspace_id: ws_id,
                bound_version_id: base_version,
                spec,
                created_at: Utc::now(),
            })?;
            Ok(cp_id)
        })
    }

    fn release<'a>(&'a self, attachment_id: &'a AttachmentId) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { Self::release_from_active(&self.active, attachment_id, true).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kelson_core::{GpuSpec, InMemoryObjectStore};

    #[test]
    fn parse_internal_network_gateway_handles_explicit_and_subnet_fallback() {
        assert_eq!(
            parse_internal_network_gateway("172.18.0.1|172.18.0.0/16\n").unwrap(),
            "172.18.0.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            parse_internal_network_gateway("|172.24.0.0/16\n").unwrap(),
            "172.24.0.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            parse_internal_network_gateway("|fd00:1234::/64\n").unwrap(),
            "fd00:1234::1".parse::<IpAddr>().unwrap()
        );
        assert!(parse_internal_network_gateway("").is_err());
    }

    #[test]
    fn docker_run_args_enforce_hardening_internal_network_max_duration_and_cdi_gpus() {
        let mut spec = ComputeSpec {
            vcpu: 4,
            memory_mib: 16384,
            network: NetworkMode::EgressAllowlist,
            max_duration_sec: 180,
            gpu: Some(GpuSpec {
                gpu_type: "L40S".into(),
                count: 2,
            }),
            shm_size_mib: Some(8192),
            pids_limit: Some(4096),
            ..Default::default()
        };
        let gw: IpAddr = "172.22.0.1".parse().unwrap();
        let ca_path = Path::new("/tmp/kelson-ca/egress-ca-bundle.pem");
        let env_file = write_docker_run_env_file("http://kelson:supersecret@172.22.0.1:41234")
            .expect("write proxy env file");
        let gpu_ids = vec!["GPU-aaa".to_string(), "GPU-bbb".to_string()];
        let ro_mounts = vec![ReadOnlyMount {
            host_path: "/cache/hf".to_string(),
            guest_path: "/cache/hf".to_string(),
        }];
        let args = build_docker_run_args(&DockerRunPlan {
            container_name: "kelson-sbx-abc123",
            workdir: Path::new("/tmp/kelson-test-wd"),
            image: DEFAULT_DOCKER_GPU_IMAGE,
            spec: &spec,
            gpu_device_ids: &gpu_ids,
            gpu_runtime: Some("runsc"),
            gpu_tmpfs_size_mib: Some(2048),
            ro_cache_mounts: &ro_mounts,
            egress_internal_network: Some("kelson-net-abc123"),
            egress_gateway_target: Some(EgressGatewayTarget::BridgeIp(gw)),
            egress_env_file: Some(env_file.path()),
            egress_ca_bundle_host_path: Some(ca_path),
            #[cfg(unix)]
            uid_gid: Some((1000, 1000)),
        });

        let has_pair = |k: &str, v: &str| args.windows(2).any(|w| w[0] == k && w[1] == v);
        assert!(has_pair("--memory", "16384m"), "args: {args:?}");
        assert!(has_pair("--memory-swap", "16384m"), "args: {args:?}");
        assert!(has_pair("--shm-size", "8192m"), "args: {args:?}");
        assert!(
            args.iter().any(|a| a == "--pids-limit=4096"),
            "args: {args:?}"
        );
        assert!(has_pair("--ulimit", "nofile=65536:65536"), "args: {args:?}");
        assert!(args.iter().any(|a| a == "--read-only"), "args: {args:?}");
        assert!(
            has_pair("--tmpfs", "/tmp:rw,nosuid,nodev,size=2048m"),
            "GPU /tmp must be bounded tmpfs with nosuid,nodev: {args:?}"
        );
        assert!(
            has_pair("--tmpfs", "/var/tmp:rw,nosuid,nodev,size=2048m"),
            "GPU /var/tmp must be bounded tmpfs with nosuid,nodev: {args:?}"
        );
        assert!(has_pair("-v", "/cache/hf:/cache/hf:ro"), "args: {args:?}");
        assert!(has_pair("--runtime", "runsc"), "args: {args:?}");
        // CRITICAL: Must use NVIDIA CDI `--device=nvidia.com/gpu=<id>`, NEVER `--gpus all`!
        assert!(
            !args.iter().any(|a| a == "--gpus" || a == "all"),
            "MUST NEVER emit `--gpus all`: {args:?}"
        );
        assert!(
            args.iter().any(|a| a == "--device=nvidia.com/gpu=GPU-aaa"),
            "missing CDI device 0: {args:?}"
        );
        assert!(
            args.iter().any(|a| a == "--device=nvidia.com/gpu=GPU-bbb"),
            "missing CDI device 1: {args:?}"
        );
        assert!(
            has_pair("--network", "kelson-net-abc123"),
            "EgressAllowlist MUST attach to isolated --internal network: {args:?}"
        );
        // M3: proxy credentials MUST be passed via 0o600 --env-file, NEVER on CLI argv!
        assert!(
            has_pair("--env-file", &env_file.path().to_string_lossy()),
            "missing --env-file for proxy credentials: {args:?}"
        );
        assert!(
            !args
                .iter()
                .any(|a| a.contains("supersecret") || a.contains("HTTP_PROXY=")),
            "proxy secret MUST NOT appear on docker run CLI argv: {args:?}"
        );
        #[cfg(unix)]
        {
            let mode = fs::metadata(env_file.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "proxy env-file must be 0o600");
        }
        let env_contents = fs::read_to_string(env_file.path()).unwrap();
        assert!(env_contents.contains("HTTPS_PROXY=http://kelson:supersecret@172.22.0.1:41234"));
        assert!(
            has_pair(
                "-v",
                "/tmp/kelson-ca/egress-ca-bundle.pem:/etc/kelson/egress-ca-bundle.pem:ro"
            ),
            "CA bundle must be mounted read-only: {args:?}"
        );
        for env_key in [
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "NODE_EXTRA_CA_CERTS",
        ] {
            assert!(
                has_pair(
                    "-e",
                    &format!("{env_key}={CONTAINER_EGRESS_CA_BUNDLE_PATH}")
                ),
                "missing CA env {env_key} in args: {args:?}"
            );
        }
        assert!(
            !args
                .iter()
                .any(|a| a.contains("host.docker.internal:host-gateway")),
            "Linux bridge path must NOT expose default bridge host-gateway: {args:?}"
        );
        assert!(
            has_pair("sleep", "180"),
            "must honor spec.max_duration_sec: {args:?}"
        );

        // NetworkMode::Full MUST ALSO route through the isolated `--internal` network + env-file.
        spec.network = NetworkMode::Full;
        let args_full = build_docker_run_args(&DockerRunPlan {
            container_name: "kelson-sbx-full",
            workdir: Path::new("/tmp/kelson-test-wd"),
            image: "alpine:3.21",
            spec: &spec,
            gpu_device_ids: &gpu_ids[..1],
            gpu_runtime: None,
            gpu_tmpfs_size_mib: None,
            ro_cache_mounts: &[],
            egress_internal_network: Some("kelson-net-full"),
            egress_gateway_target: Some(EgressGatewayTarget::BridgeIp(gw)),
            egress_env_file: Some(env_file.path()),
            egress_ca_bundle_host_path: Some(ca_path),
            #[cfg(unix)]
            uid_gid: Some((1000, 1000)),
        });
        assert!(
            args_full
                .windows(2)
                .any(|w| w == ["--network", "kelson-net-full"]),
            "NetworkMode::Full MUST attach to isolated --internal network: {args_full:?}"
        );
        assert!(
            args_full
                .windows(2)
                .any(|w| w[0] == "--env-file" && w[1] == env_file.path().to_string_lossy()),
            "NetworkMode::Full MUST pass proxy via --env-file: {args_full:?}"
        );
        assert!(
            args_full
                .windows(2)
                .any(|w| w == ["--tmpfs", "/tmp:rw,nosuid,nodev,size=1024m"]),
            "default GPU /tmp tmpfs must enforce nosuid,nodev,size=1024m: {args_full:?}"
        );

        // macOS/Windows AddrNotAvailable fallback: omits --network <internal> and routes via host-gateway.
        let args_mac_win = build_docker_run_args(&DockerRunPlan {
            container_name: "kelson-sbx-mac",
            workdir: Path::new("/tmp/kelson-test-wd"),
            image: "alpine:3.21",
            spec: &spec,
            gpu_device_ids: &gpu_ids[..1],
            gpu_runtime: None,
            gpu_tmpfs_size_mib: None,
            ro_cache_mounts: &[],
            egress_internal_network: None,
            egress_gateway_target: Some(EgressGatewayTarget::HostGateway),
            egress_env_file: Some(env_file.path()),
            egress_ca_bundle_host_path: None,
            #[cfg(unix)]
            uid_gid: Some((1000, 1000)),
        });
        assert!(
            args_mac_win
                .iter()
                .any(|a| a == "--add-host=kelson-egress:host-gateway"),
            "HostGateway fallback must emit --add-host=kelson-egress:host-gateway: {args_mac_win:?}"
        );
        assert!(
            !args_mac_win.iter().any(|a| a == "--network"),
            "HostGateway fallback must not attach unreachable --internal bridge: {args_mac_win:?}"
        );

        // Without GPU and with zero max_duration_sec -> no CDI/--gpus, 256m /tmp & /var/tmp tmpfs, 300s fallback.
        spec.gpu = None;
        spec.shm_size_mib = None;
        spec.pids_limit = None;
        spec.max_duration_sec = 0;
        spec.network = NetworkMode::None;
        let args_no_gpu = build_docker_run_args(&DockerRunPlan {
            container_name: "kelson-sbx-nogpu",
            workdir: Path::new("/tmp/kelson-test-wd"),
            image: "alpine:3.21",
            spec: &spec,
            gpu_device_ids: &[],
            gpu_runtime: None,
            gpu_tmpfs_size_mib: None,
            ro_cache_mounts: &[],
            egress_internal_network: None,
            egress_gateway_target: None,
            egress_env_file: None,
            egress_ca_bundle_host_path: None,
            #[cfg(unix)]
            uid_gid: Some((1000, 1000)),
        });
        assert!(
            !args_no_gpu
                .iter()
                .any(|a| a == "--gpus" || a.starts_with("--device=nvidia.com/gpu="))
        );
        assert!(args_no_gpu.iter().any(|a| a == "--read-only"));
        assert!(args_no_gpu.iter().any(|a| a == "--pids-limit=256"));
        assert!(
            args_no_gpu
                .windows(2)
                .any(|w| w == ["--ulimit", "nofile=1024:2048"])
        );
        assert!(
            args_no_gpu
                .windows(2)
                .any(|w| w == ["--tmpfs", "/tmp:rw,nosuid,nodev,size=256m"])
        );
        assert!(
            args_no_gpu
                .windows(2)
                .any(|w| w == ["--tmpfs", "/var/tmp:rw,nosuid,nodev,size=256m"])
        );
        assert!(args_no_gpu.windows(2).any(|w| w == ["--network", "none"]));
        assert!(args_no_gpu.windows(2).any(|w| w == ["sleep", "300"]));
    }

    #[test]
    fn gpu_device_pool_discovers_parses_allocates_and_returns_cdi_devices() {
        // 1. Parse CDI YAML (must ignore `name: all`!).
        let cdi_yaml = r#"
cdiVersion: "0.5.0"
kind: nvidia.com/gpu
devices:
  - name: "0"
    containerEdits: {}
  - name: "1"
    containerEdits: {}
  - name: all
    containerEdits: {}
"#;
        let cdi_devs = GpuDevicePool::parse_cdi_yaml_devices(cdi_yaml);
        assert_eq!(cdi_devs.len(), 2);
        assert_eq!(cdi_devs[0].id, "0");
        assert_eq!(cdi_devs[1].id, "1");

        // 2. Parse `nvidia-smi -L` output with types and UUIDs.
        let smi_out = "\
GPU 0: NVIDIA H100 80GB HBM3 (UUID: GPU-11111111-aaaa-bbbb-cccc-000000000000)
GPU 1: NVIDIA L40S (UUID: GPU-22222222-aaaa-bbbb-cccc-111111111111)
";
        let smi_devs = GpuDevicePool::parse_nvidia_smi_list(smi_out);
        assert_eq!(smi_devs.len(), 2);
        assert_eq!(smi_devs[0].id, "GPU-11111111-aaaa-bbbb-cccc-000000000000");
        assert_eq!(
            smi_devs[0].gpu_type.as_deref(),
            Some("NVIDIA H100 80GB HBM3")
        );
        assert_eq!(smi_devs[1].id, "GPU-22222222-aaaa-bbbb-cccc-111111111111");
        assert_eq!(smi_devs[1].gpu_type.as_deref(), Some("NVIDIA L40S"));

        // 3. Parse env devices (strips optional `nvidia.com/gpu=` prefix and rejects `all`).
        let env_devs = GpuDevicePool::parse_env_devices("nvidia.com/gpu=GPU-a, all, GPU-b, ");
        assert_eq!(env_devs.len(), 2);
        assert_eq!(env_devs[0].id, "GPU-a");
        assert_eq!(env_devs[1].id, "GPU-b");

        // 4. Allocation, type preference, exhaustion error, and RAII Drop return.
        let pool = GpuDevicePool::from_devices(smi_devs);
        assert_eq!(pool.total_count(), 2);
        assert_eq!(pool.available_count(), 2);

        let g_l40s = pool.allocate(1, Some("L40S")).unwrap();
        assert_eq!(
            g_l40s.cdi_device_args(),
            vec!["--device=nvidia.com/gpu=GPU-22222222-aaaa-bbbb-cccc-111111111111"]
        );
        assert_eq!(pool.allocated_count(), 1);
        assert_eq!(pool.available_count(), 1);

        // Requesting another L40S when only H100 remains must fail clearly!
        let err = pool
            .allocate(1, Some("L40S"))
            .err()
            .expect("must fail when requested GPU type is exhausted");
        assert!(err.to_string().contains("insufficient GPUs"), "err: {err}");

        // Requesting H100 succeeds.
        let g_h100 = pool.allocate(1, Some("H100")).unwrap();
        assert_eq!(
            g_h100.device_ids(),
            &["GPU-11111111-aaaa-bbbb-cccc-000000000000"]
        );
        assert_eq!(pool.available_count(), 0);

        // Dropping guards returns both devices cleanly to the pool.
        drop(g_l40s);
        assert_eq!(pool.available_count(), 1);
        drop(g_h100);
        assert_eq!(pool.available_count(), 2);
        assert_eq!(pool.allocated_count(), 0);

        // Requesting 0 GPUs must be rejected.
        assert!(pool.allocate(0, None).is_err());
    }

    #[test]
    fn docker_gpu_image_mapping_resource_caps_cache_mounts_and_cuda_env() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = DockerSandboxBackend::new(ws_store, tx_store, "alpine:3.21");

        // P0-1: cuda-12.6-pytorch-2 maps to pullable PyTorch CUDA image.
        assert_eq!(
            backend.resolve_docker_image("cuda-12.6-pytorch-2"),
            DEFAULT_DOCKER_GPU_IMAGE
        );
        assert_eq!(
            backend.resolve_docker_image("ubuntu-24.04-minimal"),
            "alpine:3.21"
        );
        assert_eq!(
            backend.resolve_docker_image("python:3.12-slim"),
            "python:3.12-slim"
        );

        // H10a: Hard ceilings reject uncapped vcpu / memory_mib.
        let too_many_cpus = ComputeSpec {
            vcpu: 999,
            ..Default::default()
        };
        assert!(validate_resource_limits(&too_many_cpus).is_err());
        let too_much_mem = ComputeSpec {
            memory_mib: 1_000_000,
            ..Default::default()
        };
        assert!(validate_resource_limits(&too_much_mem).is_err());
        assert!(validate_resource_limits(&ComputeSpec::gpu("L40S", 1)).is_ok());

        // Cache mount validation rejects `..`, relative paths, reserved guest paths, nonexistent
        // host paths, symlink escapes, and paths outside allowed roots; returns canonical host_path.
        assert!(
            validate_ro_cache_mount_syntax(&ReadOnlyMount {
                host_path: "/cache/../etc".into(),
                guest_path: "/cache/hf".into(),
            })
            .is_err()
        );
        assert!(
            validate_ro_cache_mount_syntax(&ReadOnlyMount {
                host_path: "relative/cache".into(),
                guest_path: "/cache/hf".into(),
            })
            .is_err()
        );
        assert!(
            validate_ro_cache_mount_syntax(&ReadOnlyMount {
                host_path: "/cache/hf".into(),
                guest_path: "/workspace/hf".into(),
            })
            .is_err()
        );
        let missing_mount = validate_ro_cache_mount_syntax(&ReadOnlyMount {
            host_path: "/cache/does-not-exist-on-host-kelson-test".into(),
            guest_path: "/cache/hf".into(),
        })
        .unwrap();
        assert!(
            validate_spec_cache_mount_host_root(&missing_mount, &[]).is_err(),
            "nonexistent host_path must fail closed (preventing Docker from creating root-owned dirs)"
        );

        let cache_root_dir = tempfile::tempdir().unwrap();
        let outside_dir = tempfile::tempdir().unwrap();
        let hf_subdir = cache_root_dir.path().join("hf");
        fs::create_dir_all(&hf_subdir).unwrap();
        let allowed_roots = vec![cache_root_dir.path().to_path_buf()];

        let ok_mount = validate_ro_cache_mount_syntax(&ReadOnlyMount {
            host_path: hf_subdir.to_string_lossy().into_owned(),
            guest_path: "/cache/hf".into(),
        })
        .unwrap();
        let resolved_mount =
            validate_spec_cache_mount_host_root_with_roots(&ok_mount, &[], &allowed_roots)
                .expect("existing subdir under allowed cache root should pass");
        assert_eq!(
            PathBuf::from(&resolved_mount.host_path),
            fs::canonicalize(&hf_subdir).unwrap()
        );

        let nonexistent_under_root = validate_ro_cache_mount_syntax(&ReadOnlyMount {
            host_path: cache_root_dir
                .path()
                .join("not-created-yet")
                .to_string_lossy()
                .into_owned(),
            guest_path: "/cache/missing".into(),
        })
        .unwrap();
        assert!(
            validate_spec_cache_mount_host_root_with_roots(
                &nonexistent_under_root,
                &[],
                &allowed_roots
            )
            .is_err(),
            "nonexistent path even under an existing allowed root must be rejected"
        );

        #[cfg(unix)]
        {
            let escape_link = cache_root_dir.path().join("escape");
            std::os::unix::fs::symlink(outside_dir.path(), &escape_link).unwrap();
            let escape_mount = validate_ro_cache_mount_syntax(&ReadOnlyMount {
                host_path: escape_link.to_string_lossy().into_owned(),
                guest_path: "/cache/escape".into(),
            })
            .unwrap();
            assert!(
                validate_spec_cache_mount_host_root_with_roots(&escape_mount, &[], &allowed_roots)
                    .is_err(),
                "symlink under allowed root targeting outside directory must be rejected"
            );
        }

        let evil_mount = validate_ro_cache_mount_syntax(&ReadOnlyMount {
            host_path: "/etc/shadow".into(),
            guest_path: "/mnt/shadow".into(),
        })
        .unwrap();
        assert!(validate_spec_cache_mount_host_root(&evil_mount, &[]).is_err());

        // OCI image/registry allowlists: open by default, enforced when configured.
        assert_eq!(
            DockerSandboxBackend::validate_oci_image_with_allowlists("alpine:3.21", None, None)
                .unwrap(),
            "alpine:3.21"
        );
        assert_eq!(
            DockerSandboxBackend::validate_oci_image_with_allowlists(
                "ghcr.io/kelsonfs/kelson:0.1.0",
                Some("ghcr.io, docker.io"),
                None,
            )
            .unwrap(),
            "ghcr.io/kelsonfs/kelson:0.1.0"
        );
        assert_eq!(
            DockerSandboxBackend::validate_oci_image_with_allowlists(
                "alpine:3.21",
                Some("index.docker.io"),
                None,
            )
            .unwrap(),
            "docker.io/library/alpine:3.21"
        );
        assert_eq!(
            DockerSandboxBackend::validate_oci_image_with_allowlists(
                "ubuntu:24.04",
                Some("docker.io"),
                None,
            )
            .unwrap(),
            "docker.io/library/ubuntu:24.04"
        );
        assert!(
            DockerSandboxBackend::validate_oci_image_with_allowlists(
                "evil.registry.example/cryptominer:latest",
                Some("ghcr.io, docker.io"),
                None,
            )
            .is_err()
        );
        assert_eq!(
            DockerSandboxBackend::validate_oci_image_with_allowlists(
                "alpine:3.21",
                None,
                Some("alpine:3.21, pytorch/*, ghcr.io/kelsonfs/*"),
            )
            .unwrap(),
            "docker.io/library/alpine:3.21"
        );
        assert_eq!(
            DockerSandboxBackend::validate_oci_image_with_allowlists(
                "pytorch/pytorch:2.6.0-cuda12.6-cudnn9-runtime",
                None,
                Some("alpine:3.21, pytorch/*"),
            )
            .unwrap(),
            "docker.io/pytorch/pytorch:2.6.0-cuda12.6-cudnn9-runtime"
        );
        assert!(
            DockerSandboxBackend::validate_oci_image_with_allowlists(
                "alpine:3.20",
                None,
                Some("alpine:3.21"),
            )
            .is_err()
        );
        assert!(
            DockerSandboxBackend::validate_oci_image_with_allowlists(
                "alpine-evil:3.21",
                None,
                Some("alpine"),
            )
            .is_err()
        );
        assert!(
            DockerSandboxBackend::validate_oci_image_with_allowlists(
                "ghcr.io/kelsonfs-evil/img:1",
                None,
                Some("ghcr.io/kelsonfs/*"),
            )
            .is_err()
        );
        assert!(
            DockerSandboxBackend::validate_oci_image_with_allowlists(
                "alpine:3.21",
                None,
                Some("*"),
            )
            .is_err(),
            "bare wildcard '*' must not match arbitrary images"
        );

        // Digest-only and raw local Docker image ID references MUST be rejected (even under
        // `docker.io` / `docker.io/*` / `docker.io/library/*` / `library/*` or no allowlists).
        let hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let hex128 = format!("{hex64}{hex64}");
        for raw_id in [
            format!("sha256:{hex64}"),
            format!("SHA256:{hex64}"),
            "sha256:0123456789ab".to_string(),
            format!("sha512:{hex128}"),
            "0123456789ab".to_string(),
            "DEADBEEF1234".to_string(),
            hex64.to_string(),
            format!("@sha256:{hex64}"),
            "ubuntu@sha256:nothex".to_string(),
            "ubuntu@sha256:0123456789ab".to_string(),
            "ALPINE:3.21".to_string(),
            "ghcr.io/".to_string(),
            "ubuntu:".to_string(),
            "ubuntu:bad:tag".to_string(),
            "ubuntu:.badtag".to_string(),
            "ghcr.io/a//b:1".to_string(),
            "localhost:99999/app:1".to_string(),
        ] {
            for (regs, imgs) in [
                (None, None),
                (Some("docker.io"), None),
                (Some("docker.io"), Some("docker.io/*")),
                (Some("docker.io"), Some("docker.io/library/*")),
                (Some("docker.io"), Some("library/*")),
            ] {
                assert!(
                    DockerSandboxBackend::validate_oci_image_with_allowlists(&raw_id, regs, imgs)
                        .is_err(),
                    "raw ID / malformed OCI reference {raw_id:?} must be rejected (regs={regs:?}, imgs={imgs:?})"
                );
            }
        }

        // Valid digest-pinned OCI references with valid repo names MUST succeed and canonicalize.
        let pinned = format!("ubuntu:24.04@sha256:{hex64}");
        assert_eq!(
            DockerSandboxBackend::validate_oci_image_with_allowlists(
                &pinned,
                Some("docker.io"),
                Some("ubuntu:24.04@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
            )
            .unwrap(),
            format!("docker.io/library/ubuntu:24.04@sha256:{hex64}")
        );
        assert_eq!(
            DockerSandboxBackend::validate_oci_image_with_allowlists(
                "localhost:5000/team/my_app:v1.2",
                Some("localhost:5000"),
                None,
            )
            .unwrap(),
            "localhost:5000/team/my_app:v1.2"
        );
        // Canonicalized reference flows cleanly into `build_docker_run_args`.
        let canon_img = DockerSandboxBackend::validate_oci_image_with_allowlists(
            "ubuntu:24.04",
            Some("docker.io"),
            None,
        )
        .unwrap();
        let wd_canon = tempfile::tempdir().unwrap();
        let canon_args = build_docker_run_args(&DockerRunPlan {
            container_name: "kelson-canon-test",
            workdir: wd_canon.path(),
            image: &canon_img,
            spec: &ComputeSpec::small_cpu(),
            gpu_device_ids: &[],
            gpu_runtime: None,
            gpu_tmpfs_size_mib: None,
            ro_cache_mounts: &[],
            egress_internal_network: None,
            egress_gateway_target: None,
            egress_env_file: None,
            egress_ca_bundle_host_path: None,
            #[cfg(unix)]
            uid_gid: None,
        });
        let dash_pos = canon_args.iter().position(|a| a == "--").unwrap();
        assert_eq!(canon_args[dash_pos + 1], "docker.io/library/ubuntu:24.04");

        // Non-ASCII bridge ID must never panic on byte slicing.
        assert_eq!(
            DockerSandboxBackend::parse_bridge_iface_from_inspect(
                "<no value>|abcdef0123456789abcdef"
            ),
            Some("br-abcdef012345".to_string())
        );
        assert_eq!(
            DockerSandboxBackend::parse_bridge_iface_from_inspect("custom-br0|short"),
            Some("custom-br0".to_string())
        );
        assert_eq!(
            DockerSandboxBackend::parse_bridge_iface_from_inspect("<no value>|🔥🔥🔥🔥🔥🔥🔥🔥"),
            None
        );
        assert_eq!(
            DockerSandboxBackend::parse_bridge_iface_from_inspect("<no value>|abc123"),
            None
        );

        // CUDA/ML env vars are preserved when `!inherit_env` on GPU containers.
        let gpu_keys = DockerSandboxBackend::build_scrub_allowed_keys(true, true, true, &[]);
        for k in [
            "CUDA_VISIBLE_DEVICES",
            "NVIDIA_VISIBLE_DEVICES",
            "NVIDIA_DRIVER_CAPABILITIES",
            "LD_LIBRARY_PATH",
            "CUDA_HOME",
            "HF_HOME",
            "TORCH_HOME",
            "HTTP_PROXY",
            "SSL_CERT_FILE",
            "PATH",
            "HOME",
        ] {
            assert!(gpu_keys.iter().any(|x| x == k), "missing GPU key {k}");
        }
        let cpu_keys = DockerSandboxBackend::build_scrub_allowed_keys(false, false, false, &[]);
        assert!(!cpu_keys.iter().any(|x| x == "CUDA_VISIBLE_DEVICES"));

        // M3: Root server UID 0:0 maps to non-root sandbox UID 65532:65532.
        #[cfg(unix)]
        {
            assert_eq!(
                resolve_sandbox_uid_gid(0, 0),
                (DEFAULT_SANDBOX_UID, DEFAULT_SANDBOX_UID)
            );
            assert_eq!(resolve_sandbox_uid_gid(1000, 1000), (1000, 1000));
        }

        // H2: Per-bridge iptables INPUT isolation rule generation for IPv4 & IPv6.
        let (bin4, rules4) =
            build_iptables_input_rules("br-1234567890ab", "172.22.0.1".parse().unwrap(), 41234);
        assert_eq!(bin4, "iptables");
        assert_eq!(rules4.len(), 3);
        assert!(
            rules4[0].contains(&"41234".to_string()) && rules4[0].contains(&"ACCEPT".to_string())
        );
        assert!(rules4[2].contains(&"DROP".to_string()));

        let (bin6, rules6) =
            build_iptables_input_rules("br-abcdef012345", "fd00::1".parse().unwrap(), 41235);
        assert_eq!(bin6, "ip6tables");
        assert_eq!(rules6.len(), 3);
    }

    #[test]
    fn docker_pause_fails_closed_and_materialize_rejects_symlink_ancestors() {
        // H3: pause_container_guard MUST fail closed when `docker pause` cannot pause container.
        let err = DockerSandboxBackend::pause_container_guard("kelson-nonexistent-container-xyz")
            .err()
            .expect("pause_container_guard must fail closed on pause failure");
        assert!(
            err.to_string().contains("docker pause failed")
                || err.to_string().contains("failed to invoke docker pause"),
            "unexpected error: {err}"
        );

        // H3: Component-safe materialize_tree rejects symlink directory ancestors.
        #[cfg(unix)]
        {
            let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
            let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
            let backend = DockerSandboxBackend::new(ws_store.clone(), tx_store, "alpine:3.21");

            let dir = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(outside.path(), dir.path().join("sub")).unwrap();

            let blob = ws_store.cas().put_bytes(b"pwned").unwrap();
            let mut tree = FileTree::new();
            tree.insert(kelson_fs::FileEntry {
                path: "sub/target.txt".to_string(),
                blob_hash: blob,
                size: 5,
                mode: 0o644,
                executable: false,
                symlink_target: None,
                mtime_ms: 0,
            });
            let mat_err = backend
                .materialize_tree(&tree, dir.path())
                .expect_err("component-safe materialize_tree MUST reject symlink ancestor");
            assert!(
                mat_err.to_string().contains("symlink"),
                "unexpected error: {mat_err}"
            );
            assert!(!outside.path().join("target.txt").exists());
        }
    }

    #[test]
    fn docker_ca_bundle_file_is_world_readable_and_includes_custom_ca() {
        let custom_pem = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n";
        let (_dir, path) = DockerSandboxBackend::prepare_egress_ca_bundle_file(custom_pem).unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.contains(custom_pem.trim()));
        assert!(contents.matches("-----BEGIN CERTIFICATE-----").count() >= 2);
        #[cfg(unix)]
        {
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o644,
                "CA bundle file must be 0644 for non-root containers"
            );
        }
    }

    #[test]
    fn docker_kill_pgroup_script_guards_against_pid1_and_invalid_pidfiles() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("exec.pid");
        let script = DockerSandboxBackend::build_kill_pgroup_script(&pidfile.to_string_lossy());
        assert!(
            script.contains("-gt 1"),
            "script must guard p > 1: {script}"
        );

        #[cfg(unix)]
        for bad in ["1", "0", "-1", "abc", "1; echo pwn"] {
            fs::write(&pidfile, bad).unwrap();
            let status = std::process::Command::new("sh")
                .args(["-c", &script])
                .status()
                .unwrap();
            assert!(status.success(), "script failed cleanly for pid={bad:?}");
            assert!(!pidfile.exists(), "pidfile should be removed after check");
        }
    }

    #[test]
    fn docker_backend_configures_egress_timeouts() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = DockerSandboxBackend::new(ws_store, tx_store, "alpine:3.21")
            .with_egress_timeouts(Some(Duration::from_secs(12)), Some(Duration::from_secs(90)));
        assert_eq!(backend.egress_idle_timeout, Some(Duration::from_secs(12)));
        assert_eq!(
            backend.egress_max_tunnel_duration,
            Some(Duration::from_secs(90))
        );
    }

    #[test]
    fn docker_backend_advertises_interactive_pty_capability() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = DockerSandboxBackend::new(ws_store, tx_store, "alpine:3.21");
        assert!(backend.supports_interactive_pty());
        assert!(
            backend
                .container_ref(&AttachmentId::new("att_missing"))
                .is_none()
        );
    }

    #[test]
    fn docker_egress_hook_context_prefers_spec_context_with_att_fallback() {
        let att_id = AttachmentId::new("att_fallback_123");
        let spec_with_ctx = ComputeSpec {
            egress_hook_context: Some("ws_scoped_99".to_string()),
            ..Default::default()
        };
        assert_eq!(
            DockerSandboxBackend::resolve_egress_hook_context(&spec_with_ctx, &att_id).as_deref(),
            Some("ws_scoped_99")
        );

        let spec_without_ctx = ComputeSpec::default();
        assert_eq!(
            DockerSandboxBackend::resolve_egress_hook_context(&spec_without_ctx, &att_id)
                .as_deref(),
            Some("att_fallback_123")
        );
    }

    /// Live Docker integration test verifying:
    /// 1. Unbypassable `NetworkMode::EgressAllowlist` via `--internal` Docker network:
    ///    direct sockets to public IP (`1.1.1.1`) and metadata (`169.254.169.254`) fail even after
    ///    `unset HTTP_PROXY`, while requests via `$HTTP_PROXY` reach host-bound `EgressProxy`.
    /// 2. True incremental `exec_stream` delivery before command exit.
    /// 3. `container_ref` exposure without exposing `workdir_path`.
    /// 4. Real checkpoint overlay archiving & resume + nested scratch persistence across concurrent attachments.
    /// 5. Clean teardown of both container and `--internal` Docker network on `release`.
    #[tokio::test]
    #[ignore = "requires live Docker daemon with alpine:3.21"]
    async fn live_docker_internal_egress_streaming_checkpoint_and_scratch() {
        assert!(has_docker(), "Docker daemon not reachable");
        let dir = tempfile::tempdir().unwrap();
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend =
            DockerSandboxBackend::new(ws_store.clone(), Arc::clone(&tx_store), "alpine:3.21")
                .with_scratch_root(dir.path().join("scratch"), dir.path().join("run"));

        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("app.txt", b"v1\n", false).unwrap();
        tx.commit("v1").unwrap();

        let spec = ComputeSpec {
            vcpu: 1,
            memory_mib: 128,
            network: NetworkMode::EgressAllowlist,
            allowed_hosts: vec!["example.com".into()],
            max_duration_sec: 120,
            ..Default::default()
        };
        let att = backend.attach(&ws, &main, spec, false).await.unwrap();
        assert!(backend.workdir_path(&att.attachment_id).is_none());
        let container_name = backend
            .container_ref(&att.attachment_id)
            .expect("container_ref must return running container name");
        let expected_net = container_name.replace("kelson-sbx-", "kelson-net-");

        // 1a. Unbypassable egress: unsetting proxy vars and connecting directly to public IP / IMDS MUST fail.
        let bypass_pub = backend
            .exec(
                &att.attachment_id,
                "unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy && nc -z -w 2 1.1.1.1 80",
            )
            .await
            .unwrap();
        assert_ne!(
            bypass_pub.exit_code, 0,
            "direct connection to 1.1.1.1:80 MUST fail inside --internal network!"
        );
        let bypass_imds = backend
            .exec(
                &att.attachment_id,
                "unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy && nc -z -w 2 169.254.169.254 80",
            )
            .await
            .unwrap();
        assert_ne!(
            bypass_imds.exit_code, 0,
            "direct connection to 169.254.169.254:80 MUST fail inside --internal network!"
        );

        // 1b. Proxy path on internal gateway reaches host-bound EgressProxy and returns 403 for disallowed host.
        let via_proxy = backend
            .exec(
                &att.attachment_id,
                "wget -S -O - --timeout=5 http://blocked.invalid/test 2>&1 || true",
            )
            .await
            .unwrap();
        assert!(
            via_proxy.stdout.contains("403") || via_proxy.stderr.contains("403"),
            "expected EgressProxy 403 via internal gateway, stdout={:?} stderr={:?}",
            via_proxy.stdout,
            via_proxy.stderr
        );

        // 2. True incremental exec_stream receives first chunk before command completes.
        let (tx_chunks, mut rx_chunks) = tokio::sync::mpsc::channel(64);
        let backend_clone = backend.clone();
        let att_id_clone = att.attachment_id.clone();
        let exec_fut = tokio::spawn(async move {
            backend_clone
                .exec_stream(
                    &att_id_clone,
                    ExecSpec {
                        command: ExecCommand::Shell("echo first; sleep 0.35; echo second".into()),
                        cwd: None,
                        env: BTreeMap::new(),
                        inherit_env: true,
                        timeout_ms: Some(15_000),
                    },
                    tx_chunks,
                )
                .await
                .unwrap()
        });
        let first_chunk = tokio::time::timeout(Duration::from_secs(5), rx_chunks.recv())
            .await
            .expect("timed out waiting for first streamed chunk")
            .expect("stream closed early");
        assert!(
            !exec_fut.is_finished(),
            "first chunk should arrive incrementally while command is still sleeping"
        );
        assert!(
            String::from_utf8_lossy(&first_chunk.data).contains("first"),
            "unexpected first chunk: {:?}",
            String::from_utf8_lossy(&first_chunk.data)
        );
        let detailed = exec_fut.await.unwrap();
        assert!(matches!(detailed.status, ExecStatus::Exited(0)));

        // 3. Uncommitted checkpoint + nested scratch persistence.
        let mut_res = backend
            .exec(
                &att.attachment_id,
                "echo dirty-docker > app.txt && echo extra > uncommitted.txt && mkdir -p apps/web/node_modules/pkg && echo cached > apps/web/node_modules/pkg/ver.txt",
            )
            .await
            .unwrap();
        assert_eq!(mut_res.exit_code, 0, "stderr: {}", mut_res.stderr);

        let cp_id = backend
            .checkpoint(&att.attachment_id, "mem://docker-dirty.snap")
            .await
            .unwrap();
        backend.release(&att.attachment_id).await.unwrap();

        // Verify internal network was cleaned up on release!
        let net_check = Command::new("docker")
            .args(["network", "inspect", &expected_net])
            .output()
            .await
            .unwrap();
        assert!(
            !net_check.status.success(),
            "internal Docker network {expected_net} was leaked after release!"
        );

        // Resume restores uncommitted changes into a fresh container on isolated branch.
        let resumed = backend.resume(&cp_id).await.unwrap();
        let resumed_check = backend
            .exec(&resumed.attachment_id, "cat app.txt && cat uncommitted.txt")
            .await
            .unwrap();
        assert_eq!(
            resumed_check.exit_code, 0,
            "stderr: {}",
            resumed_check.stderr
        );
        assert!(resumed_check.stdout.contains("dirty-docker"));
        assert!(resumed_check.stdout.contains("extra"));
        backend.release(&resumed.attachment_id).await.unwrap();

        // Re-attaching main restores nested `apps/web/node_modules` without destructive rename.
        let att2 = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let att3 = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let sc2 = backend
            .exec(&att2.attachment_id, "cat apps/web/node_modules/pkg/ver.txt")
            .await
            .unwrap();
        let sc3 = backend
            .exec(&att3.attachment_id, "cat apps/web/node_modules/pkg/ver.txt")
            .await
            .unwrap();
        assert_eq!(sc2.stdout.trim(), "cached");
        assert_eq!(sc3.stdout.trim(), "cached");
        backend.release(&att2.attachment_id).await.unwrap();
        backend.release(&att3.attachment_id).await.unwrap();
    }

    #[test]
    fn host_gateway_fallback_fails_closed_for_egress_allowlist_without_opt_in() {
        let gw: IpAddr = "172.24.0.1".parse().unwrap();

        // EgressAllowlist MUST fail closed without explicit dev opt-in.
        let err =
            ensure_host_gateway_fallback_allowed(&NetworkMode::EgressAllowlist, gw, false, false)
                .expect_err("EgressAllowlist must reject unisolated fallback by default");
        assert!(matches!(err, KelsonError::InvalidArgument(_)));
        let msg = err.to_string();
        assert!(
            msg.contains("KELSON_DOCKER_ALLOW_UNISOLATED_EGRESS"),
            "error must document opt-in env var: {msg}"
        );
        assert!(
            msg.contains("EgressAllowlist"),
            "error must name EgressAllowlist: {msg}"
        );

        // NetworkMode::Full WITH an active EgressRequestHook MUST also fail closed by default.
        let hook_err = ensure_host_gateway_fallback_allowed(&NetworkMode::Full, gw, true, false)
            .expect_err("NetworkMode::Full with active EgressRequestHook must fail closed");
        assert!(matches!(hook_err, KelsonError::InvalidArgument(_)));
        let hook_msg = hook_err.to_string();
        assert!(
            hook_msg.contains("KELSON_DOCKER_ALLOW_UNISOLATED_EGRESS"),
            "error must document opt-in env var: {hook_msg}"
        );
        assert!(
            hook_msg.contains("EgressRequestHook"),
            "error must name EgressRequestHook: {hook_msg}"
        );

        // EgressAllowlist with an active EgressRequestHook also fails closed by default.
        assert!(
            ensure_host_gateway_fallback_allowed(&NetworkMode::EgressAllowlist, gw, true, false)
                .is_err()
        );

        // Explicit dev opt-in allows fallback on EgressAllowlist and Full+hook.
        assert!(
            ensure_host_gateway_fallback_allowed(&NetworkMode::EgressAllowlist, gw, false, true)
                .is_ok()
        );
        assert!(ensure_host_gateway_fallback_allowed(&NetworkMode::Full, gw, true, true).is_ok());

        // NetworkMode::Full WITHOUT an EgressRequestHook is unrestricted and allowed to fall back.
        assert!(ensure_host_gateway_fallback_allowed(&NetworkMode::Full, gw, false, false).is_ok());
    }

    #[test]
    fn iptables_guard_args_always_include_xtables_wait_lock() {
        let (_, rules) =
            build_iptables_input_rules("br-1234567890ab", "172.22.0.1".parse().unwrap(), 41234);
        assert!(!rules.is_empty());
        for rule in &rules {
            let ins = build_iptables_insert_args(rule);
            assert_eq!(&ins[..5], &["-w", "5", "-I", "INPUT", "1"]);
            assert_eq!(&ins[5..], rule.as_slice());

            let del = build_iptables_delete_args(rule);
            assert_eq!(&del[..4], &["-w", "5", "-D", "INPUT"]);
            assert_eq!(&del[4..], rule.as_slice());
        }
    }

    #[test]
    fn classify_docker_run_failure_surfaces_missing_or_unpullable_image_cleanly() {
        for sample in [
            "Unable to find image 'nonexistent/foo:v99' locally\ndocker: Error response from daemon: pull access denied for nonexistent/foo, repository does not exist or may require 'docker login'.",
            "Unable to find image 'ghcr.io/x/y:bad' locally\ndocker: Error response from daemon: manifest for ghcr.io/x/y:bad not found: manifest unknown.",
            "docker: invalid reference format: repository name must be lowercase.",
            "Error response from daemon: no matching manifest for linux/amd64 in the manifest list entries",
        ] {
            let err = classify_docker_run_failure("nonexistent/foo:v99", sample);
            assert!(
                matches!(err, KelsonError::InvalidArgument(_)),
                "missing/unpullable image should map to InvalidArgument (400), got {err:?} for {sample:?}"
            );
            assert!(
                err.to_string()
                    .contains("Docker image 'nonexistent/foo:v99' could not be found or pulled"),
                "structured message prefix missing: {err}"
            );
        }

        // Unrelated daemon/runtime errors stay ExternalTool.
        let daemon_err = classify_docker_run_failure(
            "alpine:3.20",
            "docker: Error response from daemon: failed to create task for container: cgroups OOM.",
        );
        assert!(matches!(daemon_err, KelsonError::ExternalTool(_)));
    }

    #[test]
    fn gpu_cdi_deduplicates_physical_device_nodes_filters_non_gpu_kinds_and_rejects_none() {
        // 1. NVIDIA Container Toolkit v1.15-v1.20+ alphabetical YAML with
        //    --device-name-strategy=[index, uuid], `all`, `none`, and multi-document non-GPU kind.
        let cdi_yaml = r#"
cdiVersion: 0.6.0
kind: management.nvidia.com/gpu
devices:
- containerEdits:
    deviceNodes:
    - path: /dev/nvidia-mgmt0
  name: mgmt0
---
cdiVersion: 0.6.0
containerEdits:
  deviceNodes:
  - path: /dev/nvidiactl
  - path: /dev/nvidia-uvm
devices:
- containerEdits:
    deviceNodes:
    - path: /dev/nvidia0
    - path: /dev/dri/card0
  name: "0"
- containerEdits:
    deviceNodes:
    - hostPath: /dev/nvidia0
      path: /dev/nvidia0
    - path: /dev/dri/card0
  name: GPU-11111111-aaaa-bbbb-cccc-000000000000
- containerEdits:
    deviceNodes:
    - path: /dev/nvidia1
    - path: /dev/dri/card1
  name: "1"
- containerEdits:
    deviceNodes:
    - path: /dev/nvidia1
    - path: /dev/dri/card1
  name: GPU-22222222-aaaa-bbbb-cccc-111111111111
- containerEdits:
    deviceNodes:
    - path: /dev/nvidia0
    - path: /dev/nvidia1
  name: all
- containerEdits: {}
  name: none
- containerEdits: {}
  name: NONE
kind: nvidia.com/gpu
---
cdiVersion: 0.6.0
kind: intel.com/gpu
devices:
  - name: card0
    containerEdits:
      deviceNodes:
        - path: /dev/dri/card9
"#;
        let parsed = GpuDevicePool::parse_cdi_yaml_devices(cdi_yaml);
        assert_eq!(
            parsed.len(),
            2,
            "must not double-count physical GPUs: {parsed:?}"
        );
        assert_eq!(parsed[0].id, "GPU-11111111-aaaa-bbbb-cccc-000000000000");
        assert_eq!(parsed[1].id, "GPU-22222222-aaaa-bbbb-cccc-111111111111");

        // 2. Canonical index preferred over non-UUID alias when sharing physical deviceNodes.
        let alias_yaml = r#"
cdiVersion: "0.5.0"
kind: nvidia.com/gpu
devices:
  - name: pci-0000:00:04.0
    containerEdits:
      deviceNodes:
        - path: /dev/nvidia0
  - name: "0"
    containerEdits:
      deviceNodes:
        - path: /dev/nvidia0
"#;
        let alias_devs = GpuDevicePool::parse_cdi_yaml_devices(alias_yaml);
        assert_eq!(alias_devs.len(), 1);
        assert_eq!(alias_devs[0].id, "0");

        // 3. JSON CDI spec also deduplicates and enforces kind: nvidia.com/gpu.
        let cdi_json = r#"{
            "cdiVersion": "0.6.0",
            "kind": "nvidia.com/gpu",
            "devices": [
                {"name": "0", "containerEdits": {"deviceNodes": [{"path": "/dev/nvidia0"}]}},
                {"name": "GPU-abcd", "containerEdits": {"deviceNodes": [{"path": "/dev/nvidia0"}]}},
                {"name": "none", "containerEdits": {}},
                {"name": "all", "containerEdits": {}}
            ]
        }"#;
        let json_devs = GpuDevicePool::parse_cdi_yaml_devices(cdi_json);
        assert_eq!(json_devs.len(), 1);
        assert_eq!(json_devs[0].id, "GPU-abcd");

        // 4. sanitize_gpu_device_id and parse_env_devices reject `none` alongside `all`.
        for bad in [
            "none",
            "NONE",
            "None",
            "nvidia.com/gpu=none",
            "all",
            "ALL",
            "nvidia.com/gpu=all",
        ] {
            assert!(
                sanitize_gpu_device_id(bad).is_none(),
                "expected {bad:?} to be rejected"
            );
        }
        let env_devs =
            GpuDevicePool::parse_env_devices("GPU-1, none, NONE, all, nvidia.com/gpu=none, GPU-2");
        assert_eq!(
            env_devs.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
            vec!["GPU-1", "GPU-2"]
        );
    }

    #[test]
    fn iptables_input_guard_installs_companion_ip6tables_drop_and_fails_closed_when_explicit() {
        // 1. IPv4 gateway installs 3 iptables rules + 1 ip6tables DROP rule on bridge.
        let mut calls: Vec<(&'static str, Vec<String>)> = Vec::new();
        let guard = IptablesInputGuard::install_with_runner(
            "br-1234567890ab",
            "172.22.0.1".parse().unwrap(),
            41234,
            true,
            false,
            |bin, args| {
                calls.push((bin, args.to_vec()));
                true
            },
        )
        .unwrap()
        .expect("explicit=true must install guard");
        let installed = guard.into_installed_rules();
        assert_eq!(installed.len(), 4);
        assert_eq!(installed[0].0, "iptables");
        assert_eq!(installed[1].0, "iptables");
        assert_eq!(installed[2].0, "iptables");
        assert_eq!(installed[3].0, "ip6tables");
        assert_eq!(installed[3].1, vec!["-i", "br-1234567890ab", "-j", "DROP"]);
        assert_eq!(calls.len(), 4);
        assert_eq!(calls[3].0, "ip6tables");
        assert_eq!(
            calls[3].1,
            vec![
                "-w",
                "5",
                "-I",
                "INPUT",
                "1",
                "-i",
                "br-1234567890ab",
                "-j",
                "DROP"
            ]
        );

        // 2. IPv6 gateway installs 3 ip6tables rules + 1 iptables DROP rule symmetrically.
        let guard6 = IptablesInputGuard::install_with_runner(
            "br-abcdef012345",
            "fd00::1".parse().unwrap(),
            41235,
            true,
            true,
            |_bin, _args| true,
        )
        .unwrap()
        .unwrap();
        let installed6 = guard6.into_installed_rules();
        assert_eq!(installed6.len(), 4);
        assert_eq!(installed6[3].0, "iptables");
        assert_eq!(installed6[3].1, vec!["-i", "br-abcdef012345", "-j", "DROP"]);

        // 3. If ip6tables fails after iptables succeeded, ALL 3 iptables rules are rolled back
        //    and explicit=true fails closed with Err(...).
        let mut rollback_calls: Vec<(&'static str, Vec<String>)> = Vec::new();
        let err = IptablesInputGuard::install_with_runner(
            "br-1234567890ab",
            "172.22.0.1".parse().unwrap(),
            41234,
            true,
            true,
            |bin, args| {
                rollback_calls.push((bin, args.to_vec()));
                bin != "ip6tables"
            },
        )
        .err()
        .expect("explicit KELSON_DOCKER_EGRESS_IPTABLES=1 must fail closed on ip6tables failure");
        assert!(err.to_string().contains("ip6tables"), "err: {err}");
        let deletes: Vec<_> = rollback_calls
            .iter()
            .filter(|(bin, args)| {
                *bin == "iptables" && args.get(2).map(String::as_str) == Some("-D")
            })
            .collect();
        assert_eq!(
            deletes.len(),
            3,
            "all 3 prior iptables rules must roll back"
        );

        // 4. When explicit=false (root best-effort), failure rolls back cleanly and returns Ok(None).
        let res = IptablesInputGuard::install_with_runner(
            "br-1234567890ab",
            "172.22.0.1".parse().unwrap(),
            41234,
            false,
            true,
            |bin, _| bin != "ip6tables",
        )
        .unwrap();
        assert!(res.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn env_scrub_script_preserves_allowlisted_ifs_and_scrubs_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let pidfile = tmp.path().join("exec.pid");

        // Case 1: spec.env sets custom IFS (":", "", "A") via deferred holder alongside inherited secrets.
        // Inspect the exec'd child process environment directly via `env` (avoids dash resetting its own `$IFS`).
        for custom_ifs in [":", "", "A"] {
            let b64 = BASE64.encode(custom_ifs.as_bytes());
            let decode = "export IFS=\"$(printf '%s' \"$__KELSON_ML_ENV_0\" | base64 -d; printf x)\"; IFS=\"${IFS%x}\"; unset __KELSON_ML_ENV_0; ";
            let script = DockerSandboxBackend::build_env_scrub_script(
                "PATH HOME __KELSON_ML_ENV_0 IFS KEEP_ME",
                decode,
            );
            let out = std::process::Command::new("sh")
                .args(["-c", &script, "_", &pidfile.to_string_lossy(), "env"])
                .env("__KELSON_ML_ENV_0", &b64)
                .env("KEEP_ME", "ok")
                .env("SECRET_TOKEN", "top-secret-leak")
                .env("ANOTHER_SECRET", "also-secret")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "scrub script failed for IFS={custom_ifs:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let env_lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
            assert!(
                env_lines.contains(&format!("IFS={custom_ifs}").as_str()),
                "expected IFS={custom_ifs:?} in {env_lines:?}"
            );
            assert!(env_lines.contains(&"KEEP_ME=ok"));
            assert!(!env_lines.iter().any(|l| l.starts_with("SECRET_TOKEN=")));
            assert!(!env_lines.iter().any(|l| l.starts_with("ANOTHER_SECRET=")));
            assert!(
                !env_lines
                    .iter()
                    .any(|l| l.starts_with("__KELSON_ML_ENV_0="))
            );
        }

        // Case 2: Simulate BusyBox `ash` (which does NOT reset `$IFS` on startup) by exporting
        // `IFS=:` inside the shell before running the scrub script body.
        let inner_allow_ifs =
            DockerSandboxBackend::build_env_scrub_script("PATH HOME IFS KEEP_ME", "");
        let sim_ash_keep = format!("export IFS=':'; {inner_allow_ifs}");
        let out_ash = std::process::Command::new("sh")
            .args(["-c", &sim_ash_keep, "_", &pidfile.to_string_lossy(), "env"])
            .env("KEEP_ME", "ok")
            .env("SECRET_TOKEN", "must-not-leak")
            .output()
            .unwrap();
        assert!(out_ash.status.success());
        let ash_lines: Vec<&str> = std::str::from_utf8(&out_ash.stdout)
            .unwrap()
            .lines()
            .collect();
        assert!(
            ash_lines.contains(&"IFS=:"),
            "expected IFS=: in {ash_lines:?}"
        );
        assert!(ash_lines.contains(&"KEEP_ME=ok"));
        assert!(!ash_lines.iter().any(|l| l.starts_with("SECRET_TOKEN=")));

        // Case 3: inherited IFS NOT in allow_list must be unset along with inherited secrets.
        let script_no_ifs = DockerSandboxBackend::build_env_scrub_script("PATH HOME KEEP_ME", "");
        let sim_ash_drop = format!("export IFS=':'; {script_no_ifs}");
        let out2 = std::process::Command::new("sh")
            .args(["-c", &sim_ash_drop, "_", &pidfile.to_string_lossy(), "env"])
            .env("KEEP_ME", "ok")
            .env("SECRET_TOKEN", "leak")
            .output()
            .unwrap();
        assert!(out2.status.success());
        let drop_lines: Vec<&str> = std::str::from_utf8(&out2.stdout).unwrap().lines().collect();
        assert!(!drop_lines.iter().any(|l| l.starts_with("IFS=")));
        assert!(!drop_lines.iter().any(|l| l.starts_with("SECRET_TOKEN=")));
        assert!(drop_lines.contains(&"KEEP_ME=ok"));
    }

    #[tokio::test]
    async fn docker_resume_cleans_up_resume_branch_when_attach_inner_fails() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend =
            DockerSandboxBackend::new(ws_store.clone(), Arc::clone(&tx_store), "alpine:3.21")
                .with_gpu_pool(Arc::new(GpuDevicePool::from_devices(Vec::new())));
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let head = ws_store.head(&ws, &main).unwrap();

        // Requesting 1 GPU on an empty GPU pool fails inside `attach_inner` before invoking Docker.
        let cp_id = SnapshotId::generate();
        tx_store
            .register_checkpoint(&MachineCheckpoint {
                checkpoint_id: cp_id.clone(),
                attachment_id: AttachmentId::generate(),
                bound_workspace_id: ws.clone(),
                bound_version_id: head,
                snapshot_uri: "file:///nonexistent".to_string(),
                spec: ComputeSpec::gpu("H100", 1),
                created_at: Utc::now(),
            })
            .unwrap();

        let branches_before: Vec<String> = ws_store
            .list_branches(&ws)
            .unwrap()
            .into_iter()
            .map(|b| b.branch.as_str().to_string())
            .collect();
        let err = backend
            .resume(&cp_id)
            .await
            .expect_err("resume must fail when GPU pool is empty");
        assert!(err.to_string().contains("insufficient GPUs"), "err: {err}");
        let branches_after: Vec<String> = ws_store
            .list_branches(&ws)
            .unwrap()
            .into_iter()
            .map(|b| b.branch.as_str().to_string())
            .collect();
        assert_eq!(
            branches_after, branches_before,
            "failed attach_inner must clean up the forked resume/* branch"
        );
    }

    #[test]
    fn validate_ro_cache_mount_syntax_rejects_curdir_and_empty_segments() {
        for bad_guest in [
            "//etc/kelson/egress-ca-bundle.pem",
            "/./workspace",
            "/workspace//sub",
            "/cache/./foo",
            "/cache/foo/.",
            "/cache/foo/",
            "//cache/foo",
            "/./etc",
        ] {
            let err = validate_ro_cache_mount_syntax(&ReadOnlyMount {
                host_path: "/cache/hf".into(),
                guest_path: bad_guest.into(),
            })
            .expect_err(&format!(
                "must reject non-canonical guest_path {bad_guest:?}"
            ));
            assert!(matches!(err, KelsonError::InvalidArgument(_)), "err: {err}");
        }

        for bad_host in [
            "//cache/hf",
            "/./cache/hf",
            "/cache//hf",
            "/cache/./hf",
            "/cache/hf/.",
            "/cache/hf/",
        ] {
            let err = validate_ro_cache_mount_syntax(&ReadOnlyMount {
                host_path: bad_host.into(),
                guest_path: "/cache/hf".into(),
            })
            .expect_err(&format!("must reject non-canonical host_path {bad_host:?}"));
            assert!(matches!(err, KelsonError::InvalidArgument(_)), "err: {err}");
        }

        let ok = validate_ro_cache_mount_syntax(&ReadOnlyMount {
            host_path: "/cache/foo".into(),
            guest_path: "/cache/foo".into(),
        })
        .expect("canonical /cache/foo must be accepted");
        assert_eq!(ok.host_path, "/cache/foo");
        assert_eq!(ok.guest_path, "/cache/foo");
    }

    #[cfg(unix)]
    #[test]
    fn lchown_tree_recursive_is_fd_pinned_and_never_follows_symlinks() {
        use std::os::unix::fs::MetadataExt;

        let outside = tempfile::tempdir().unwrap();
        let ext_file = outside.path().join("ext_secret.txt");
        fs::write(&ext_file, b"secret").unwrap();
        fs::set_permissions(&ext_file, fs::Permissions::from_mode(0o400)).unwrap();

        let ext_dir = outside.path().join("ext_ro_dir");
        fs::create_dir(&ext_dir).unwrap();
        let ext_child = ext_dir.join("child.txt");
        fs::write(&ext_child, b"keep").unwrap();
        fs::set_permissions(&ext_child, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(&ext_dir, fs::Permissions::from_mode(0o555)).unwrap();

        let tree = tempfile::tempdir().unwrap();
        let ro_sub = tree.path().join("ro_sub");
        fs::create_dir(&ro_sub).unwrap();
        let in_file = ro_sub.join("inside.txt");
        fs::write(&in_file, b"inside").unwrap();
        std::os::unix::fs::symlink(&ext_file, ro_sub.join("sym_file")).unwrap();
        std::os::unix::fs::symlink(&ext_dir, ro_sub.join("sym_dir")).unwrap();
        fs::set_permissions(&ro_sub, fs::Permissions::from_mode(0o555)).unwrap();

        let sym_root_parent = tempfile::tempdir().unwrap();
        let sym_root = sym_root_parent.path().join("root_sym");
        std::os::unix::fs::symlink(&ext_dir, &sym_root).unwrap();

        let ext_file_ctime_before = {
            let md = fs::symlink_metadata(&ext_file).unwrap();
            (md.ctime(), md.ctime_nsec())
        };
        let ext_dir_ctime_before = {
            let md = fs::symlink_metadata(&ext_dir).unwrap();
            (md.ctime(), md.ctime_nsec())
        };
        let ext_child_ctime_before = {
            let md = fs::symlink_metadata(&ext_child).unwrap();
            (md.ctime(), md.ctime_nsec())
        };

        // Ensure clock tick advances so any unintended chown on external targets would alter ctime.
        std::thread::sleep(Duration::from_millis(20));

        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        lchown_tree_recursive(tree.path(), euid, egid, 0);
        lchown_tree_recursive(&sym_root, euid, egid, 0);

        let ext_file_md = fs::symlink_metadata(&ext_file).unwrap();
        let ext_dir_md = fs::symlink_metadata(&ext_dir).unwrap();
        let ext_child_md = fs::symlink_metadata(&ext_child).unwrap();
        assert_eq!(
            (ext_file_md.ctime(), ext_file_md.ctime_nsec()),
            ext_file_ctime_before,
            "external symlink-to-file target must never be chowned"
        );
        assert_eq!(
            (ext_dir_md.ctime(), ext_dir_md.ctime_nsec()),
            ext_dir_ctime_before,
            "external symlink-to-dir target must never be traversed or chowned"
        );
        assert_eq!(
            (ext_child_md.ctime(), ext_child_md.ctime_nsec()),
            ext_child_ctime_before,
            "files inside external symlink-to-dir target must never be chowned"
        );
        assert_eq!(ext_dir_md.permissions().mode() & 0o777, 0o555);
        assert_eq!(ext_file_md.permissions().mode() & 0o777, 0o400);

        fs::set_permissions(&ro_sub, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&ext_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&ext_child, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&ext_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn docker_exec_defers_custom_path_dead_last_and_uses_abs_bin_sh() {
        let mut env = BTreeMap::new();
        env.insert("IFS".to_string(), ":".to_string());
        env.insert("MULTI".to_string(), "line1\nline2\n".to_string());
        env.insert("PATH".to_string(), "/workspace/bin".to_string());
        env.insert("PLAIN".to_string(), "ok".to_string());

        let (env_file_lines, extra_allowed, decode_script) =
            DockerSandboxBackend::prepare_exec_env(&env).unwrap();

        // Neither PATH nor IFS may appear directly in --env-file; both must use base64 holders.
        assert!(!env_file_lines.iter().any(|l| l.starts_with("PATH=")));
        assert!(!env_file_lines.iter().any(|l| l.starts_with("IFS=")));
        assert!(env_file_lines.iter().any(|l| l == "PLAIN=ok"));
        assert_eq!(
            env_file_lines
                .iter()
                .filter(|l| l.starts_with("__KELSON_ML_ENV_"))
                .count(),
            3
        );
        assert!(extra_allowed.iter().any(|k| k == "PATH"));
        assert!(extra_allowed.iter().any(|k| k == "IFS"));

        // Order inside decode_script MUST be: multiline vars -> IFS -> PATH (dead last).
        let multi_pos = decode_script.find("export MULTI=").unwrap();
        let ifs_pos = decode_script.find("export IFS=").unwrap();
        let path_pos = decode_script.find("export PATH=").unwrap();
        assert!(
            multi_pos < ifs_pos && ifs_pos < path_pos,
            "expected MULTI < IFS < PATH decode order, got: {decode_script}"
        );

        // ExecCommand::Shell must use absolute `/bin/sh` so empty/custom PATH still executes.
        assert_eq!(
            DockerSandboxBackend::build_exec_inner_args(&ExecCommand::Shell(
                "echo hello".to_string()
            )),
            Some(vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "echo hello".to_string(),
            ])
        );
        assert_eq!(
            DockerSandboxBackend::build_exec_inner_args(&ExecCommand::Argv(Vec::new())),
            None
        );

        #[cfg(unix)]
        {
            let tmp = tempfile::tempdir().unwrap();
            let pidfile = tmp.path().join("exec_path.pid");

            // Test both empty PATH and custom `/workspace/bin` combined with IFS + multiline + !inherit_env.
            for (custom_path, custom_ifs) in [("", ":"), ("/workspace/bin", ""), ("/usr/bin", ":")]
            {
                let mut spec_env = BTreeMap::new();
                spec_env.insert("PATH".to_string(), custom_path.to_string());
                spec_env.insert("IFS".to_string(), custom_ifs.to_string());
                spec_env.insert("MULTI".to_string(), "a\nb\n".to_string());
                spec_env.insert("KEEP_ME".to_string(), "yes".to_string());

                let (lines, extra_keys, decode) =
                    DockerSandboxBackend::prepare_exec_env(&spec_env).unwrap();
                let allowed = DockerSandboxBackend::build_scrub_allowed_keys(
                    false,
                    false,
                    false,
                    &extra_keys,
                );
                let scrub_script =
                    DockerSandboxBackend::build_env_scrub_script(&allowed.join(" "), &decode);

                // 1. ExecCommand::Shell uses `/bin/sh` so shell exec works even when PATH="" or omits `/bin`.
                let shell_args = DockerSandboxBackend::build_exec_inner_args(&ExecCommand::Shell(
                    "printf 'P=%s|M=%s|K=%s|S=%s' \"$PATH\" \"$MULTI\" \"$KEEP_ME\" \"${SECRET_TOKEN:-}\"".to_string(),
                ))
                .unwrap();

                let mut shell_cmd = std::process::Command::new("sh");
                shell_cmd.args([
                    "-c",
                    "setsid \"$@\"; exit $?",
                    "_",
                    "sh",
                    "-c",
                    &scrub_script,
                    "_",
                    &pidfile.to_string_lossy(),
                ]);
                shell_cmd.args(&shell_args);
                shell_cmd.env("SECRET_TOKEN", "must-not-leak");
                for line in &lines {
                    let (k, v) = line.split_once('=').unwrap();
                    shell_cmd.env(k, v);
                }
                let shell_out = shell_cmd.output().unwrap();
                assert!(
                    shell_out.status.success(),
                    "shell wrapper failed for PATH={custom_path:?}, IFS={custom_ifs:?}: stderr={}",
                    String::from_utf8_lossy(&shell_out.stderr)
                );
                assert_eq!(
                    String::from_utf8_lossy(&shell_out.stdout),
                    format!("P={custom_path}|M=a\nb\n|K=yes|S=")
                );

                // 2. ExecCommand::Argv(["/usr/bin/env"]) inspects child env directly (avoids dash resetting $IFS).
                let env_bin = if Path::new("/usr/bin/env").exists() {
                    "/usr/bin/env"
                } else {
                    "/bin/env"
                };
                let argv_args =
                    DockerSandboxBackend::build_exec_inner_args(&ExecCommand::Argv(vec![
                        env_bin.to_string(),
                    ]))
                    .unwrap();
                let mut argv_cmd = std::process::Command::new("sh");
                argv_cmd.args([
                    "-c",
                    "setsid \"$@\"; exit $?",
                    "_",
                    "sh",
                    "-c",
                    &scrub_script,
                    "_",
                    &pidfile.to_string_lossy(),
                ]);
                argv_cmd.args(&argv_args);
                argv_cmd.env("SECRET_TOKEN", "must-not-leak");
                for line in &lines {
                    let (k, v) = line.split_once('=').unwrap();
                    argv_cmd.env(k, v);
                }
                let argv_out = argv_cmd.output().unwrap();
                assert!(
                    argv_out.status.success(),
                    "argv wrapper failed for PATH={custom_path:?}, IFS={custom_ifs:?}: stderr={}",
                    String::from_utf8_lossy(&argv_out.stderr)
                );
                let stdout = String::from_utf8_lossy(&argv_out.stdout);
                let env_lines: Vec<&str> = stdout.lines().collect();
                assert!(
                    env_lines.contains(&format!("PATH={custom_path}").as_str()),
                    "expected PATH={custom_path:?} in {env_lines:?}"
                );
                assert!(
                    env_lines.contains(&format!("IFS={custom_ifs}").as_str()),
                    "expected IFS={custom_ifs:?} in {env_lines:?}"
                );
                assert!(env_lines.contains(&"KEEP_ME=yes"));
                assert!(
                    stdout.contains("MULTI=a\nb\n"),
                    "expected multiline MULTI in {stdout:?}"
                );
                assert!(!env_lines.iter().any(|l| l.starts_with("SECRET_TOKEN=")));
                assert!(!env_lines.iter().any(|l| l.starts_with("__KELSON_ML_ENV_")));
            }
        }
    }

    #[test]
    fn docker_validate_resource_limits_rejects_excessive_max_duration_sec_and_clamps_sleep() {
        let mut huge = ComputeSpec::small_cpu();
        huge.max_duration_sec = u64::MAX;
        let err = validate_resource_limits(&huge)
            .expect_err("u64::MAX max_duration_sec must be rejected");
        assert!(matches!(err, KelsonError::InvalidArgument(_)));

        let mut over_default = ComputeSpec::small_cpu();
        over_default.max_duration_sec = crate::local::DEFAULT_MAX_SANDBOX_DURATION_SEC + 1;
        assert!(matches!(
            validate_resource_limits(&over_default),
            Err(KelsonError::InvalidArgument(_))
        ));

        let mut at_limit = ComputeSpec::small_cpu();
        at_limit.max_duration_sec = crate::local::DEFAULT_MAX_SANDBOX_DURATION_SEC;
        assert!(validate_resource_limits(&at_limit).is_ok());

        // Defense-in-depth: build_docker_run_args also clamps sleep duration.
        let wd = tempfile::tempdir().unwrap();
        let args = build_docker_run_args(&DockerRunPlan {
            container_name: "kelson-test-clamp",
            workdir: wd.path(),
            image: "alpine:3.20",
            spec: &huge,
            gpu_device_ids: &[],
            gpu_runtime: None,
            gpu_tmpfs_size_mib: None,
            ro_cache_mounts: &[],
            egress_internal_network: None,
            egress_gateway_target: None,
            egress_env_file: None,
            egress_ca_bundle_host_path: None,
            #[cfg(unix)]
            uid_gid: None,
        });
        assert_eq!(
            args.last().map(String::as_str),
            Some(configured_max_duration_sec().to_string().as_str())
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn docker_active_attachment_drop_and_release_remove_0o555_and_0o000_workdirs() {
        let run_root = tempfile::tempdir().unwrap();
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = DockerSandboxBackend::new(ws_store.clone(), tx_store, "alpine:3.20");
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let head = ws_store.head(&ws, &main).unwrap();

        let make_locked_att = |att_id: AttachmentId| -> (ActiveDockerAttachment, PathBuf) {
            let wd = tempfile::tempdir_in(run_root.path()).unwrap();
            let wd_path = wd.path().to_path_buf();
            let mod_dir = wd_path.join("mod/cache");
            fs::create_dir_all(&mod_dir).unwrap();
            fs::write(mod_dir.join("a.go"), b"package a\n").unwrap();
            fs::set_permissions(&mod_dir, fs::Permissions::from_mode(0o555)).unwrap();
            fs::set_permissions(wd_path.join("mod"), fs::Permissions::from_mode(0o555)).unwrap();
            let locked_dir = wd_path.join("locked");
            fs::create_dir(&locked_dir).unwrap();
            fs::write(locked_dir.join("secret.txt"), b"x").unwrap();
            fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();

            let (cancel_tx, _) = tokio::sync::watch::channel(false);
            let (exec_drain_tx, exec_drain_rx) = tokio::sync::mpsc::channel(1);
            let att = ActiveDockerAttachment {
                handle: AttachmentHandle {
                    attachment_id: att_id.clone(),
                    workspace_id: ws.clone(),
                    branch: main.clone(),
                    base_version: head.clone(),
                    spec: ComputeSpec::small_cpu(),
                    attach_ms: 0.0,
                    main_diverged: false,
                    isolated_from_checkpoint: None,
                },
                container_name: format!("kelson-nonexistent-test-{}", att_id.as_str()),
                workdir: wd,
                _gpu_allocation: None,
                base_tree: FileTree::default(),
                base_block_manifest_ref: None,
                base_scratch_digest: None,
                policy: SubtreePolicy::default(),
                scratch_dir: None,
                ws_lock: None,
                scratch_locks: Arc::downgrade(&backend.scratch_locks),
                egress_proxy: None,
                _egress_ca_dir: None,
                has_egress_ca: false,
                internal_network: None,
                _iptables_guard: None,
                watchdog_abort: None,
                cancel_tx,
                exec_drain_tx: Some(exec_drain_tx),
                exec_drain_rx: Some(exec_drain_rx),
                op_drain: Arc::new(tokio::sync::RwLock::new(())),
                releasing: Arc::new(AtomicBool::new(false)),
                dirty_after_timeout: false,
                last_scratch_warning: None,
                released: false,
            };
            (att, wd_path)
        };

        // 1. Direct Drop of ActiveDockerAttachment must remove 0o555/0o000 workdir completely.
        let (att_drop, wd_drop) = make_locked_att(AttachmentId::generate());
        drop(att_drop);
        assert!(
            !wd_drop.exists(),
            "ActiveDockerAttachment::drop leaked 0o555/0o000 workdir {}",
            wd_drop.display()
        );

        // 2. DockerSandboxBackend::release() must also remove 0o555/0o000 workdir completely.
        let att_id = AttachmentId::generate();
        let (att_rel, wd_rel) = make_locked_att(att_id.clone());
        backend
            .active
            .lock()
            .unwrap()
            .insert(att_id.clone(), att_rel);
        backend.release(&att_id).await.unwrap();
        assert!(
            !wd_rel.exists(),
            "DockerSandboxBackend::release leaked 0o555/0o000 workdir {}",
            wd_rel.display()
        );
    }

    #[test]
    fn gpu_cdi_directory_discovery_scans_json_yaml_yml_and_deduplicates_across_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let var_run_cdi = tmp.path().join("var_run_cdi");
        let etc_cdi = tmp.path().join("etc_cdi");
        fs::create_dir_all(&var_run_cdi).unwrap();
        fs::create_dir_all(&etc_cdi).unwrap();

        // /var/run/cdi/nvidia.json using --device-name-strategy=index plus `all` and `none`.
        fs::write(
            var_run_cdi.join("nvidia.json"),
            r#"{
                "cdiVersion": "0.6.0",
                "kind": "nvidia.com/gpu",
                "devices": [
                    {"name": "0", "containerEdits": {"deviceNodes": [{"path": "/dev/nvidia0"}]}},
                    {"name": "1", "containerEdits": {"deviceNodes": [{"path": "/dev/nvidia1"}]}},
                    {"name": "all", "containerEdits": {}},
                    {"name": "none", "containerEdits": {}}
                ]
            }"#,
        )
        .unwrap();

        // Non-NVIDIA CDI spec in /var/run/cdi MUST be ignored.
        fs::write(
            var_run_cdi.join("amd.json"),
            r#"{
                "cdiVersion": "0.6.0",
                "kind": "amd.com/gpu",
                "devices": [
                    {"name": "card0", "containerEdits": {"deviceNodes": [{"path": "/dev/dri/card0"}]}}
                ]
            }"#,
        )
        .unwrap();

        // Non-spec file extension MUST be ignored.
        fs::write(var_run_cdi.join("readme.txt"), "kind: nvidia.com/gpu").unwrap();

        // /etc/cdi/extra.yml adds GPU-uuid alias for /dev/nvidia0 (deduped in favor of UUID)
        // plus a distinct third GPU /dev/nvidia2.
        fs::write(
            etc_cdi.join("extra.yml"),
            r#"
cdiVersion: "0.5.0"
kind: nvidia.com/gpu
devices:
  - name: GPU-11111111-aaaa-bbbb-cccc-000000000000
    containerEdits:
      deviceNodes:
        - path: /dev/nvidia0
  - name: "2"
    containerEdits:
      deviceNodes:
        - path: /dev/nvidia2
"#,
        )
        .unwrap();

        let devices = GpuDevicePool::discover_cdi_devices_in_dirs(&[
            var_run_cdi.as_path(),
            etc_cdi.as_path(),
        ]);
        let ids: Vec<&str> = devices.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["GPU-11111111-aaaa-bbbb-cccc-000000000000", "1", "2"]
        );

        // JSON-only directory (index strategy) discovers numeric IDs cleanly.
        let json_only = tmp.path().join("json_only");
        fs::create_dir_all(&json_only).unwrap();
        fs::write(
            json_only.join("nvidia.json"),
            r#"{
                "cdiVersion": "0.5.0",
                "kind": "nvidia.com/gpu",
                "devices": [
                    {"name": "0", "containerEdits": {"deviceNodes": [{"path": "/dev/nvidia0"}]}}
                ]
            }"#,
        )
        .unwrap();
        let json_devs = GpuDevicePool::discover_cdi_devices_in_dirs(&[json_only.as_path()]);
        assert_eq!(json_devs.len(), 1);
        assert_eq!(json_devs[0].id, "0");
    }

    #[test]
    fn parse_nvidia_smi_list_replaces_mig_parent_gpu_and_inherits_gpu_type() {
        let smi_mig_output = "\
GPU 0: NVIDIA A100-SXM4-80GB (UUID: GPU-11111111-2222-3333-4444-555555555555)
  MIG 1g.10gb     Device  0: (UUID: MIG-aaaaaaaa-bbbb-cccc-dddd-000000000001)
  MIG 2g.20gb     Device  1: (UUID: MIG-aaaaaaaa-bbbb-cccc-dddd-000000000002)
GPU 1: NVIDIA H100 80GB HBM3 (UUID: GPU-99999999-8888-7777-6666-555555555555)
GPU 2: NVIDIA A100-SXM4-80GB (UUID: GPU-22222222-3333-4444-5555-666666666666)
  MIG 3g.40gb     Device  0: (UUID: MIG-bbbbbbbb-cccc-dddd-eeee-000000000003)
";
        let devs = GpuDevicePool::parse_nvidia_smi_list(smi_mig_output);
        assert_eq!(
            devs,
            vec![
                GpuDevice {
                    id: "MIG-aaaaaaaa-bbbb-cccc-dddd-000000000001".to_string(),
                    gpu_type: Some("NVIDIA A100-SXM4-80GB".to_string()),
                },
                GpuDevice {
                    id: "MIG-aaaaaaaa-bbbb-cccc-dddd-000000000002".to_string(),
                    gpu_type: Some("NVIDIA A100-SXM4-80GB".to_string()),
                },
                GpuDevice {
                    id: "GPU-99999999-8888-7777-6666-555555555555".to_string(),
                    gpu_type: Some("NVIDIA H100 80GB HBM3".to_string()),
                },
                GpuDevice {
                    id: "MIG-bbbbbbbb-cccc-dddd-eeee-000000000003".to_string(),
                    gpu_type: Some("NVIDIA A100-SXM4-80GB".to_string()),
                },
            ]
        );

        let pool = GpuDevicePool::from_devices(devs);
        assert_eq!(pool.total_count(), 4);
        let a100 = pool.allocate(1, Some("A100")).unwrap();
        assert_eq!(
            a100.device_ids(),
            &["MIG-aaaaaaaa-bbbb-cccc-dddd-000000000001"]
        );
        let h100 = pool.allocate(1, Some("H100")).unwrap();
        assert_eq!(
            h100.device_ids(),
            &["GPU-99999999-8888-7777-6666-555555555555"]
        );
    }

    #[tokio::test]
    async fn docker_watchdog_release_completes_without_self_abort_and_explicit_release_aborts_watchdog()
     {
        use tokio::sync::Notify;

        let dir = tempfile::tempdir().unwrap();
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = DockerSandboxBackend::new(ws_store.clone(), tx_store, "alpine:3.20");
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let head = ws_store.head(&ws, &main).unwrap();

        let make_att = |att_id: AttachmentId, watchdog_abort: Option<tokio::task::AbortHandle>| {
            let wd = tempfile::tempdir_in(dir.path()).unwrap();
            let wd_path = wd.path().to_path_buf();
            fs::write(wd_path.join("marker.txt"), b"ok").unwrap();
            let (cancel_tx, _) = tokio::sync::watch::channel(false);
            let (exec_drain_tx, exec_drain_rx) = tokio::sync::mpsc::channel(1);
            let att = ActiveDockerAttachment {
                handle: AttachmentHandle {
                    attachment_id: att_id.clone(),
                    workspace_id: ws.clone(),
                    branch: main.clone(),
                    base_version: head.clone(),
                    spec: ComputeSpec::small_cpu(),
                    attach_ms: 0.0,
                    main_diverged: false,
                    isolated_from_checkpoint: None,
                },
                container_name: format!("kelson-nonexistent-wd-test-{}", att_id.as_str()),
                workdir: wd,
                _gpu_allocation: None,
                base_tree: FileTree::default(),
                base_block_manifest_ref: None,
                base_scratch_digest: None,
                policy: SubtreePolicy::default(),
                scratch_dir: None,
                ws_lock: None,
                scratch_locks: Arc::downgrade(&backend.scratch_locks),
                egress_proxy: None,
                _egress_ca_dir: None,
                has_egress_ca: false,
                internal_network: None,
                _iptables_guard: None,
                watchdog_abort,
                cancel_tx,
                exec_drain_tx: Some(exec_drain_tx),
                exec_drain_rx: Some(exec_drain_rx),
                op_drain: Arc::new(tokio::sync::RwLock::new(())),
                releasing: Arc::new(AtomicBool::new(false)),
                dirty_after_timeout: false,
                last_scratch_warning: None,
                released: false,
            };
            (att, wd_path)
        };

        // 1. Watchdog-triggered expiry (`abort_watchdog = false`) must complete `release_from_active`
        //    through async `docker rm -f` + `spawn_blocking` WITHOUT self-cancelling!
        let att_id = AttachmentId::generate();
        let trigger = Arc::new(Notify::new());
        let completed = Arc::new(AtomicBool::new(false));
        let active_w = Arc::downgrade(&backend.active);
        let att_id_w = att_id.clone();
        let trigger_w = Arc::clone(&trigger);
        let completed_w = Arc::clone(&completed);
        let watchdog_jh = tokio::spawn(async move {
            trigger_w.notified().await;
            let active = active_w.upgrade().expect("docker backend active map alive");
            DockerSandboxBackend::release_from_active(&active, &att_id_w, false)
                .await
                .expect("watchdog release_from_active must succeed");
            completed_w.store(true, Ordering::SeqCst);
        });
        let (att, wd_path) = make_att(att_id.clone(), Some(watchdog_jh.abort_handle()));
        backend.active.lock().unwrap().insert(att_id.clone(), att);

        trigger.notify_one();
        watchdog_jh
            .await
            .expect("docker watchdog task must NOT self-cancel during release_from_active");
        assert!(
            completed.load(Ordering::SeqCst),
            "code after release_from_active(...).await inside docker watchdog must run"
        );
        assert!(!backend.active.lock().unwrap().contains_key(&att_id));
        assert!(
            !wd_path.exists(),
            "docker watchdog release must remove workdir {}",
            wd_path.display()
        );

        // 2. Explicit `release()` (`abort_watchdog = true`) must cancel a sleeping watchdog task.
        let att_id2 = AttachmentId::generate();
        let sleeping_jh = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        });
        let (att2, wd_path2) = make_att(att_id2.clone(), Some(sleeping_jh.abort_handle()));
        backend.active.lock().unwrap().insert(att_id2.clone(), att2);

        backend.release(&att_id2).await.unwrap();
        let join_err = sleeping_jh
            .await
            .expect_err("explicit docker release() must abort sleeping watchdog task");
        assert!(join_err.is_cancelled());
        assert!(!wd_path2.exists());
    }

    #[tokio::test]
    async fn docker_scratch_locks_reclaims_dead_ephemeral_branch_entries() {
        let dir = tempfile::tempdir().unwrap();
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = DockerSandboxBackend::new(ws_store.clone(), tx_store, "alpine:3.20");
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let head = ws_store.head(&ws, &main).unwrap();

        // 1. Live locks for the same (ws, branch) share the exact same Arc<Mutex<()>>.
        let main_a = backend.ws_scratch_lock(&ws, &main).unwrap();
        let main_b = backend.ws_scratch_lock(&ws, &main).unwrap();
        assert!(Arc::ptr_eq(&main_a, &main_b));
        assert_eq!(backend.scratch_locks.lock().unwrap().len(), 1);

        // 2. Ephemeral `resume/*` branch locks are pruned on subsequent insert once dropped.
        for i in 0..32 {
            let ephemeral = BranchName::new(format!("resume/snap-{i:04}"));
            let lock = backend.ws_scratch_lock(&ws, &ephemeral).unwrap();
            drop(lock);
        }
        // Triggering one more lookup prunes all dead ephemeral entries while retaining live `main`.
        let _main_c = backend.ws_scratch_lock(&ws, &main).unwrap();
        assert_eq!(
            backend.scratch_locks.lock().unwrap().len(),
            1,
            "dead ephemeral resume/* scratch_locks entries must be reclaimed on insert"
        );
        drop(_main_c);
        drop(main_a);
        drop(main_b);

        // 3. Releasing an attachment holding the last strong lock handle prunes its entry immediately.
        let ephemeral_branch = BranchName::new("resume/release-prune-test".to_string());
        let att_id = AttachmentId::generate();
        let ws_lock = backend.ws_scratch_lock(&ws, &ephemeral_branch).unwrap();
        assert_eq!(backend.scratch_locks.lock().unwrap().len(), 1);
        let wd = tempfile::tempdir_in(dir.path()).unwrap();
        let (cancel_tx, _) = tokio::sync::watch::channel(false);
        let (exec_drain_tx, exec_drain_rx) = tokio::sync::mpsc::channel(1);
        let att = ActiveDockerAttachment {
            handle: AttachmentHandle {
                attachment_id: att_id.clone(),
                workspace_id: ws.clone(),
                branch: ephemeral_branch,
                base_version: head,
                spec: ComputeSpec::small_cpu(),
                attach_ms: 0.0,
                main_diverged: false,
                isolated_from_checkpoint: None,
            },
            container_name: format!("kelson-nonexistent-lock-test-{}", att_id.as_str()),
            workdir: wd,
            _gpu_allocation: None,
            base_tree: FileTree::default(),
            base_block_manifest_ref: None,
            base_scratch_digest: None,
            policy: SubtreePolicy::default(),
            scratch_dir: None,
            ws_lock: Some(ws_lock),
            scratch_locks: Arc::downgrade(&backend.scratch_locks),
            egress_proxy: None,
            _egress_ca_dir: None,
            has_egress_ca: false,
            internal_network: None,
            _iptables_guard: None,
            watchdog_abort: None,
            cancel_tx,
            exec_drain_tx: Some(exec_drain_tx),
            exec_drain_rx: Some(exec_drain_rx),
            op_drain: Arc::new(tokio::sync::RwLock::new(())),
            releasing: Arc::new(AtomicBool::new(false)),
            dirty_after_timeout: false,
            last_scratch_warning: None,
            released: false,
        };
        backend.active.lock().unwrap().insert(att_id.clone(), att);
        backend.release(&att_id).await.unwrap();
        assert_eq!(
            backend.scratch_locks.lock().unwrap().len(),
            0,
            "releasing the last attachment for a branch must prune its dead scratch_locks entry"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn docker_kill_pgroup_script_rejects_symlinks_and_fifos_and_helper_is_bounded() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("exec.pid");
        let script = DockerSandboxBackend::build_kill_pgroup_script(&pidfile.to_string_lossy());
        assert!(
            script.contains("! -L"),
            "kill pgroup script must reject symlinks via `! -L`: {script}"
        );
        assert!(
            script.contains("bs=32 count=1"),
            "kill pgroup script must bound reads instead of unbounded cat: {script}"
        );

        // 1. Create a real unopened FIFO (opening it for read would block forever).
        let fifo_path = dir.path().join("trap.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        let mkfifo_rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(mkfifo_rc, 0, "mkfifo failed");

        // 1a. Symlink -> FIFO at pidfile: MUST return immediately without opening FIFO and unlink symlink.
        symlink(&fifo_path, &pidfile).unwrap();
        let mut cmd_sym_fifo = Command::new("sh");
        cmd_sym_fifo.args(["-c", &script]);
        let t0 = Instant::now();
        let ok =
            DockerSandboxBackend::run_bounded_helper_command(cmd_sym_fifo, Duration::from_secs(2))
                .await;
        assert!(
            ok && t0.elapsed() < Duration::from_secs(1),
            "symlink->FIFO pidfile must be rejected immediately without blocking (ok={ok}, elapsed={:?})",
            t0.elapsed()
        );
        assert!(
            fs::symlink_metadata(&pidfile).is_err(),
            "symlink pidfile should be removed"
        );
        assert!(
            fs::symlink_metadata(&fifo_path).is_ok(),
            "target FIFO must not be deleted through symlink"
        );

        // 1b. Direct FIFO at pidfile: MUST return immediately without opening FIFO.
        let c_pid_fifo = CString::new(pidfile.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_pid_fifo.as_ptr(), 0o600) }, 0);
        let mut cmd_fifo = Command::new("sh");
        cmd_fifo.args(["-c", &script]);
        let t1 = Instant::now();
        let ok_fifo =
            DockerSandboxBackend::run_bounded_helper_command(cmd_fifo, Duration::from_secs(2))
                .await;
        assert!(
            ok_fifo && t1.elapsed() < Duration::from_secs(1),
            "direct FIFO pidfile must not block"
        );
        assert!(fs::symlink_metadata(&pidfile).is_err());

        // 1c. Symlink -> regular file containing a live PID: MUST NOT read or signal it.
        let regular_target = dir.path().join("victim.pid");
        fs::write(&regular_target, format!("{}\n", std::process::id())).unwrap();
        symlink(&regular_target, &pidfile).unwrap();
        let mut cmd_sym_reg = Command::new("sh");
        cmd_sym_reg.args(["-c", &script]);
        assert!(
            DockerSandboxBackend::run_bounded_helper_command(cmd_sym_reg, Duration::from_secs(2))
                .await
        );
        assert!(
            fs::symlink_metadata(&pidfile).is_err(),
            "symlink pidfile should be unlinked"
        );
        assert!(
            regular_target.exists(),
            "symlink target regular file must remain untouched"
        );

        // 2. Host-side bounded timeout kills a hanging helper (simulating TOCTOU FIFO swap).
        let mut cmd_hang = Command::new("sh");
        cmd_hang.args(["-c", "sleep 30"]);
        let t2 = Instant::now();
        let ok_hang =
            DockerSandboxBackend::run_bounded_helper_command(cmd_hang, Duration::from_millis(150))
                .await;
        assert!(
            !ok_hang,
            "hanging helper command must time out and return false"
        );
        assert!(
            t2.elapsed() < Duration::from_secs(2),
            "hanging helper must be killed within bounded timeout, took {:?}",
            t2.elapsed()
        );
    }

    #[tokio::test]
    async fn docker_exec_abort_guard_drop_marks_attachment_dirty_synchronously() {
        let dir = tempfile::tempdir().unwrap();
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = DockerSandboxBackend::new(ws_store.clone(), tx_store, "alpine:3.20");
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let head = ws_store.head(&ws, &main).unwrap();

        let att_id = AttachmentId::generate();
        let wd = tempfile::tempdir_in(dir.path()).unwrap();
        let container_name = format!("kelson-nonexistent-abort-guard-test-{}", att_id.as_str());
        let (cancel_tx, _) = tokio::sync::watch::channel(false);
        let (exec_drain_tx, exec_drain_rx) = tokio::sync::mpsc::channel(1);
        let att = ActiveDockerAttachment {
            handle: AttachmentHandle {
                attachment_id: att_id.clone(),
                workspace_id: ws,
                branch: main,
                base_version: head,
                spec: ComputeSpec::small_cpu(),
                attach_ms: 0.0,
                main_diverged: false,
                isolated_from_checkpoint: None,
            },
            container_name: container_name.clone(),
            workdir: wd,
            _gpu_allocation: None,
            base_tree: FileTree::default(),
            base_block_manifest_ref: None,
            base_scratch_digest: None,
            policy: SubtreePolicy::default(),
            scratch_dir: None,
            ws_lock: None,
            scratch_locks: Arc::downgrade(&backend.scratch_locks),
            egress_proxy: None,
            _egress_ca_dir: None,
            has_egress_ca: false,
            internal_network: None,
            _iptables_guard: None,
            watchdog_abort: None,
            cancel_tx,
            exec_drain_tx: Some(exec_drain_tx),
            exec_drain_rx: Some(exec_drain_rx),
            op_drain: Arc::new(tokio::sync::RwLock::new(())),
            releasing: Arc::new(AtomicBool::new(false)),
            dirty_after_timeout: false,
            last_scratch_warning: None,
            released: false,
        };
        backend.active.lock().unwrap().insert(att_id.clone(), att);
        assert!(!backend.is_attachment_dirty(&att_id));

        // 1. Disarmed guard drop must NOT taint the attachment.
        {
            let mut guard = DockerExecAbortGuard {
                active: Arc::downgrade(&backend.active),
                attachment_id: att_id.clone(),
                container_name: container_name.clone(),
                pidfile: "/tmp/.kelson_exec_test_disarmed.pid".to_string(),
                armed: true,
            };
            guard.armed = false;
        }
        assert!(
            !backend.is_attachment_dirty(&att_id),
            "disarmed DockerExecAbortGuard must not mark attachment dirty"
        );

        // 2. Armed guard drop (simulating future cancellation or child.wait() error) MUST
        //    synchronously mark `dirty_after_timeout = true` immediately on Drop without awaiting.
        {
            let _guard = DockerExecAbortGuard {
                active: Arc::downgrade(&backend.active),
                attachment_id: att_id.clone(),
                container_name,
                pidfile: "/tmp/.kelson_exec_test_armed.pid".to_string(),
                armed: true,
            };
        }
        assert!(
            backend.is_attachment_dirty(&att_id),
            "dropping an armed DockerExecAbortGuard must synchronously set dirty_after_timeout = true"
        );

        // 3. Subsequent exec on the tainted attachment must fail closed with Conflict.
        let err = backend
            .exec(&att_id, "echo should-not-run")
            .await
            .expect_err("exec on attachment tainted by dropped abort guard must fail closed");
        assert!(
            matches!(err, KelsonError::Conflict(_)),
            "expected Conflict error on dirty attachment, got {err:?}"
        );

        backend.release(&att_id).await.unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn lchown_tree_recursive_traverses_beyond_depth_64_iteratively_without_following_symlinks() {
        use std::os::unix::fs::MetadataExt;

        let outside = tempfile::tempdir().unwrap();
        let ext_file = outside.path().join("ext_deep_secret.txt");
        fs::write(&ext_file, b"secret").unwrap();
        fs::set_permissions(&ext_file, fs::Permissions::from_mode(0o400)).unwrap();

        let ext_dir = outside.path().join("ext_deep_ro_dir");
        fs::create_dir(&ext_dir).unwrap();
        let ext_child = ext_dir.join("child.txt");
        fs::write(&ext_child, b"keep").unwrap();
        fs::set_permissions(&ext_child, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(&ext_dir, fs::Permissions::from_mode(0o555)).unwrap();

        let tree = tempfile::tempdir().unwrap();
        // Build a 130-deep nested chain (crossing both the old depth-64 cutoff and the
        // `MAX_OPEN_WALK_FDS = 64` eviction window), placing test entries at depth 75 and 130.
        let mut cur = tree.path().to_path_buf();
        let mut dir75 = PathBuf::new();
        for depth in 1..=130 {
            cur = cur.join("d");
            fs::create_dir(&cur).unwrap();
            if depth == 75 {
                dir75 = cur.clone();
            }
        }
        let dir130 = cur;
        let file75 = dir75.join("leaf75.txt");
        let sym75_file = dir75.join("sym_ext_file");
        let sym75_dir = dir75.join("sym_ext_dir");
        fs::write(&file75, b"depth75").unwrap();
        std::os::unix::fs::symlink(&ext_file, &sym75_file).unwrap();
        std::os::unix::fs::symlink(&ext_dir, &sym75_dir).unwrap();

        let file130 = dir130.join("leaf130.txt");
        fs::write(&file130, b"depth130").unwrap();

        let ctime_of = |p: &Path| {
            let md = fs::symlink_metadata(p).unwrap();
            (md.ctime(), md.ctime_nsec())
        };
        let dir75_before = ctime_of(&dir75);
        let file75_before = ctime_of(&file75);
        let sym75_before = ctime_of(&sym75_file);
        let dir130_before = ctime_of(&dir130);
        let file130_before = ctime_of(&file130);
        let ext_file_before = ctime_of(&ext_file);
        let ext_dir_before = ctime_of(&ext_dir);
        let ext_child_before = ctime_of(&ext_child);

        // Advance coarse kernel timestamp tick so successful fchown/fchownat updates ctime.
        std::thread::sleep(Duration::from_millis(25));

        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        lchown_tree_recursive(tree.path(), euid, egid, 0);

        assert!(
            ctime_of(&dir75) > dir75_before,
            "depth-75 directory must be chowned by iterative lchown_tree_recursive"
        );
        assert!(
            ctime_of(&file75) > file75_before,
            "depth-75 file must be chowned by iterative lchown_tree_recursive"
        );
        assert!(
            ctime_of(&sym75_file) > sym75_before,
            "depth-75 symlink itself must be lchowned by iterative lchown_tree_recursive"
        );
        assert!(
            ctime_of(&dir130) > dir130_before,
            "depth-130 directory must be chowned across bounded-FD window eviction/reopen"
        );
        assert!(
            ctime_of(&file130) > file130_before,
            "depth-130 file must be chowned across bounded-FD window eviction/reopen"
        );

        assert_eq!(
            ctime_of(&ext_file),
            ext_file_before,
            "external file targeted by depth-75 symlink must never be chowned"
        );
        assert_eq!(
            ctime_of(&ext_dir),
            ext_dir_before,
            "external dir targeted by depth-75 symlink must never be traversed or chowned"
        );
        assert_eq!(
            ctime_of(&ext_child),
            ext_child_before,
            "child inside external dir targeted by depth-75 symlink must never be chowned"
        );
        assert_eq!(
            fs::symlink_metadata(&ext_dir).unwrap().permissions().mode() & 0o777,
            0o555
        );
        assert_eq!(
            fs::symlink_metadata(&ext_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o400
        );

        fs::set_permissions(&ext_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&ext_child, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&ext_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[tokio::test]
    async fn docker_release_from_active_drains_in_flight_commit_staged_and_prevents_wiped_commit() {
        let dir = tempfile::tempdir().unwrap();
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = DockerSandboxBackend::new(ws_store.clone(), tx_store, "alpine:3.20");

        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("keep.txt", b"precious\n", false).unwrap();
        let v1 = tx.commit("v1").unwrap();
        let base_tree = ws_store
            .load_tree(&ws_store.load_commit(&ws, &v1.id).unwrap().tree_hash)
            .unwrap();

        let att_id = AttachmentId::generate();
        let wd = tempfile::tempdir_in(dir.path()).unwrap();
        let wd_path = wd.path().to_path_buf();
        fs::write(wd_path.join("keep.txt"), b"precious\n").unwrap();
        fs::write(wd_path.join("staged.txt"), b"hello\n").unwrap();

        let (cancel_tx, _) = tokio::sync::watch::channel(false);
        let (exec_drain_tx, exec_drain_rx) = tokio::sync::mpsc::channel(1);
        let container_name = format!("kelson-nonexistent-drain-test-{}", att_id.as_str());
        let att = ActiveDockerAttachment {
            handle: AttachmentHandle {
                attachment_id: att_id.clone(),
                workspace_id: ws.clone(),
                branch: main.clone(),
                base_version: v1.id.clone(),
                spec: ComputeSpec::small_cpu(),
                attach_ms: 0.0,
                main_diverged: false,
                isolated_from_checkpoint: None,
            },
            container_name: container_name.clone(),
            workdir: wd,
            _gpu_allocation: None,
            base_tree,
            base_block_manifest_ref: None,
            base_scratch_digest: None,
            policy: SubtreePolicy::default(),
            scratch_dir: None,
            ws_lock: None,
            scratch_locks: Arc::downgrade(&backend.scratch_locks),
            egress_proxy: None,
            _egress_ca_dir: None,
            has_egress_ca: false,
            internal_network: None,
            _iptables_guard: None,
            watchdog_abort: None,
            cancel_tx,
            exec_drain_tx: Some(exec_drain_tx),
            exec_drain_rx: Some(exec_drain_rx),
            op_drain: Arc::new(tokio::sync::RwLock::new(())),
            releasing: Arc::new(AtomicBool::new(false)),
            dirty_after_timeout: false,
            last_scratch_warning: None,
            released: false,
        };
        backend.active.lock().unwrap().insert(att_id.clone(), att);

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (proceed_tx, proceed_rx) = std::sync::mpsc::channel::<()>();

        let backend_commit = backend.clone();
        let att_id_commit = att_id.clone();
        let commit_jh = tokio::task::spawn_blocking(move || {
            backend_commit.commit_staged_inner_with_pause(
                &att_id_commit,
                "raced docker commit",
                false,
                move |cname| {
                    let _ = entered_tx.send(());
                    let _ = proceed_rx.recv();
                    Ok(ContainerPauseGuard {
                        container_name: cname.to_string(),
                        paused: false,
                    })
                },
            )
        });

        entered_rx
            .await
            .expect("docker commit_staged must enter critical section");

        let active_rel = Arc::clone(&backend.active);
        let att_id_rel = att_id.clone();
        let release_jh = tokio::spawn(async move {
            DockerSandboxBackend::release_from_active(&active_rel, &att_id_rel, false).await
        });

        // Wait until `release_from_active` has marked `releasing = true` and removed the attachment.
        tokio::time::timeout(Duration::from_secs(2), async {
            while backend.active.lock().unwrap().contains_key(&att_id) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("docker release_from_active must remove attachment from active map promptly");

        // Confirm `release_from_active` stays blocked on `op_drain.write().await` and leaves
        // `workdir` completely intact while `commit_staged` holds `_op_guard`.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !release_jh.is_finished(),
            "docker release_from_active must wait on op_drain while commit_staged is in-flight"
        );
        assert!(
            wd_path.join("keep.txt").is_file() && wd_path.join("staged.txt").is_file(),
            "docker workdir files must remain intact while commit_staged is in-flight"
        );

        // Resume `commit_staged`: it must detect teardown before `tx.commit` and fail closed!
        proceed_tx.send(()).unwrap();
        let commit_res = commit_jh.await.unwrap();
        assert!(
            matches!(commit_res, Err(KelsonError::NotFound(_))),
            "docker commit_staged racing with release_from_active must fail closed with NotFound, got {commit_res:?}"
        );

        // Once `commit_staged` drops `_op_guard`, `release_from_active` must complete and clean up `workdir`.
        tokio::time::timeout(Duration::from_secs(5), release_jh)
            .await
            .expect("docker release_from_active must unblock after commit_staged exits")
            .unwrap()
            .unwrap();
        assert!(
            !wd_path.exists(),
            "docker release_from_active must remove workdir after drain"
        );

        // Branch head MUST still be `v1` with `keep.txt` intact (NEVER a wiped commit!).
        assert_eq!(ws_store.head(&ws, &main).unwrap(), v1.id);
        let head_tree = ws_store
            .load_tree(&ws_store.load_commit(&ws, &v1.id).unwrap().tree_hash)
            .unwrap();
        assert!(
            head_tree.files.contains_key("keep.txt"),
            "branch head must retain keep.txt"
        );
    }
}
