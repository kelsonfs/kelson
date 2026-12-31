//! Production `ComputeBackend` unifying `WorkspaceStore` with real Firecracker microVMs
//! and a persistent multi-slot Linux `ublk_drv` daemon (`kelson-ublkd`).
//!
//! Lifecycle per attachment:
//! 1. Synthesize a deterministic fixed-size `ext4` image from `FileTree` (no host mount).
//! 2. Acquire a free persistent `/dev/ublkb*` slot, bind the image to an ephemeral per-attachment
//!    `vol-store/fc-<att_id>` directory, and run host `BLKFLSBUF`.
//! 3. Resolve/build a cached template snapshot keyed by `(rootfs_hash, vcpu, mem_mib, kernel, vol_size)`
//!    (converting custom `spec.image` OCI images into cached ext4 rootfs via `OciTemplateBuilder`).
//! 4. Spawn Firecracker (either via production `jailer` chroot + non-root UID/GID when configured,
//!    or in a private mount namespace by default) and `PUT /snapshot/load` with `drive_overrides`
//!    pointing at `/dev/ublkb*`.
//! 5. Connect `AF_VSOCK` -> `GuestRequest::PrepareWorkspace` (`BLKFLSBUF` + `mount MS_NOATIME`),
//!    and if `NetworkMode::EgressAllowlist`/`Full` is requested, bridge guest `127.0.0.1` over
//!    `AF_VSOCK` port 5201 to a host-side `EgressProxy` (zero TAP/root iptables).
//! 6. Run `Exec` / `ExecDetailed` / live streaming `ExecStream` inside the real Linux guest kernel.
//! 7. Checkpoint: pause VM (`PATCH /vm`), flush `ublkd`, copy ext4 + `PUT /snapshot/create`,
//!    resume VM; `resume()` restores live RAM+FS via `PUT /snapshot/load` onto an isolated branch.
//! 8. H1/H2 handoff & zero-leak teardown (`release()` removes ephemeral `vol-store/fc-<att_id>`).

use crate::firecracker::JailerConfig;
#[cfg(not(target_os = "linux"))]
use crate::{
    AttachmentHandle, BoxFuture, CommitAttachmentResult, ComputeBackend, EgressRequestHook,
    ExecChunk, ExecDetailedResult, ExecResult, ExecSpec, StagedReport,
};
#[cfg(not(target_os = "linux"))]
use kelson_core::{AttachmentId, BranchName, SnapshotId, WorkspaceId};
use kelson_core::{ComputeSpec, KelsonError, Result, VersionId};
#[cfg(not(target_os = "linux"))]
use kelson_fs::WorkspaceStore;
#[cfg(not(target_os = "linux"))]
use kelson_tx::TxStore;
use std::path::{Path, PathBuf};
#[cfg(not(target_os = "linux"))]
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct FirecrackerRuntimeConfig {
    pub firecracker_bin: PathBuf,
    pub ublkd_bin: PathBuf,
    pub kernel_path: PathBuf,
    pub rootfs_path: PathBuf,
    pub work_dir: PathBuf,
    pub slots: usize,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub vol_size_bytes: u64,
    pub prefetch_bytes: usize,
    /// Optional per-slot dirty-page RAM limit forwarded to `kelson-ublkd --max-dirty-bytes`
    /// (`None` uses `kelson-ublkd`'s built-in 64 MiB default).
    pub max_dirty_bytes: Option<u64>,
    /// Optional per-tunnel idle timeout (seconds) for microVM `EgressProxy` instances
    /// (`None` uses `EgressProxyConfig::default().idle_timeout`).
    pub egress_idle_timeout_sec: Option<u64>,
    /// Optional hard maximum tunnel duration (seconds) for microVM `EgressProxy` instances
    /// (`None` uses `EgressProxyConfig::default().max_tunnel_duration`).
    pub egress_max_tunnel_sec: Option<u64>,
    pub slot_acquire_timeout_ms: u64,
    /// Optional path to Firecracker's `jailer` binary. When `Some`, microVMs are launched inside
    /// a chroot jail with non-root UID/GID; when `None`, Firecracker is spawned directly in a
    /// private mount namespace.
    pub jailer_bin: Option<PathBuf>,
    /// Unprivileged UID used by `jailer` (defaults to `65534` / `nobody` when `jailer_bin` is set).
    pub jailer_uid: Option<u32>,
    /// Unprivileged GID used by `jailer` (defaults to `65534` / `nogroup` when `jailer_bin` is set).
    pub jailer_gid: Option<u32>,
    /// Base chroot directory for `jailer --chroot-base-dir` (defaults to `<work_dir>/jailer`).
    pub jailer_chroot_base: Option<PathBuf>,
}

impl Default for FirecrackerRuntimeConfig {
    fn default() -> Self {
        let default_spec = ComputeSpec::small_cpu();
        Self {
            firecracker_bin: PathBuf::from("/usr/local/bin/firecracker"),
            ublkd_bin: PathBuf::from("/usr/local/bin/kelson-ublkd"),
            kernel_path: PathBuf::from("/var/lib/kelson/vmlinux"),
            rootfs_path: PathBuf::from("/var/lib/kelson/rootfs.ext4"),
            work_dir: PathBuf::from("/run/kelson-fc-runtime"),
            slots: 2,
            vcpu_count: default_spec.vcpu,
            mem_size_mib: default_spec.memory_mib,
            vol_size_bytes: 512 * 1024 * 1024,
            prefetch_bytes: 2 * 1024 * 1024,
            max_dirty_bytes: None,
            egress_idle_timeout_sec: None,
            egress_max_tunnel_sec: None,
            slot_acquire_timeout_ms: 30_000,
            jailer_bin: None,
            jailer_uid: None,
            jailer_gid: None,
            jailer_chroot_base: None,
        }
    }
}

/// Default base UID for Firecracker `jailer` slots (unique `base + slot_idx`, never `65534`).
pub const DEFAULT_JAILER_BASE_UID: u32 = 300_000;
/// Default base GID for Firecracker `jailer` slots (unique `base + slot_idx`, never `65534`).
pub const DEFAULT_JAILER_BASE_GID: u32 = 300_000;
/// Default maximum bytes retained in the `oci-rootfs-cache` directory (16 GiB).
pub const DEFAULT_OCI_MAX_CACHE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Default per-step subprocess timeout for OCI image import steps (120s).
pub const DEFAULT_OCI_STEP_TIMEOUT_SECS: u64 = 120;
/// Default maximum entries extracted from an OCI rootfs archive.
pub const DEFAULT_OCI_MAX_ENTRIES: usize = 200_000;
/// Default maximum single-file byte size extracted from an OCI rootfs archive (256 MiB).
pub const DEFAULT_OCI_MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Default maximum total extracted bytes for an OCI rootfs archive (2 GiB).
pub const DEFAULT_OCI_MAX_ROOTFS_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default maximum synthesized ext4 rootfs image size (4 GiB).
pub const DEFAULT_OCI_MAX_IMAGE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

fn parse_env_u32(key: &str) -> Option<u32> {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
}

fn parse_env_u64(key: &str) -> Option<u64> {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
}

fn parse_env_csv(key: &str) -> Vec<String> {
    std::env::var(key)
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

impl FirecrackerRuntimeConfig {
    /// Resolves the active [`JailerConfig`] for slot `0` when `jailer_bin` is configured.
    pub fn jailer_config(&self) -> Option<JailerConfig> {
        self.jailer_config_for_slot(0)
    }

    /// Resolves a unique per-slot [`JailerConfig`] (`base_uid + slot_idx`, `base_gid + slot_idx`)
    /// so concurrent jailed Firecracker VMs never share a UID/GID or `65534` (`nobody`).
    pub fn jailer_config_for_slot(&self, slot_idx: usize) -> Option<JailerConfig> {
        let jailer_bin = self.jailer_bin.clone()?;
        let base_uid = self
            .jailer_uid
            .or_else(|| parse_env_u32("KELSON_FC_JAILER_BASE_UID"))
            .unwrap_or(DEFAULT_JAILER_BASE_UID);
        let base_gid = self
            .jailer_gid
            .or_else(|| parse_env_u32("KELSON_FC_JAILER_BASE_GID"))
            .unwrap_or(DEFAULT_JAILER_BASE_GID);
        let offset = u32::try_from(slot_idx).unwrap_or(0);
        Some(JailerConfig {
            jailer_bin,
            uid: base_uid.saturating_add(offset),
            gid: base_gid.saturating_add(offset),
            chroot_base: self
                .jailer_chroot_base
                .clone()
                .unwrap_or_else(|| self.work_dir.join("jailer")),
            numa_node: 0,
        })
    }

    /// Builds an [`crate::EgressProxyConfig`] incorporating any configured egress timeouts.
    pub fn egress_proxy_config(&self) -> crate::EgressProxyConfig {
        crate::EgressProxyConfig::default().with_timeouts(
            self.egress_idle_timeout_sec
                .map(std::time::Duration::from_secs),
            self.egress_max_tunnel_sec
                .map(std::time::Duration::from_secs),
        )
    }
}

/// Computes the deterministic template snapshot key (`snapshots/<key>.{vmstate,mem,meta.json}`)
/// from `(rootfs_hash, vcpu, mem_mib, kernel, vol_size_bytes)`.
pub fn compute_template_key(
    rootfs_hash: &str,
    vcpu_count: u32,
    mem_size_mib: u32,
    kernel_id: &str,
    vol_size_bytes: u64,
) -> String {
    let payload = format!(
        "kelson-fc-template-v1|rootfs={rootfs_hash}|vcpu={vcpu_count}|mem={mem_size_mib}|kernel={kernel_id}|vol={vol_size_bytes}"
    );
    let digest = VersionId::from_bytes(payload.as_bytes());
    let short: String = digest.as_str().chars().take(24).collect();
    format!("tpl-{short}")
}

/// Hard resource caps enforced during pure-Rust OCI tar extraction.
#[derive(Debug, Clone, Copy)]
pub struct OciExtractLimits {
    pub max_entries: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for OciExtractLimits {
    fn default() -> Self {
        Self {
            max_entries: parse_env_u64("KELSON_OCI_MAX_ENTRIES")
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(DEFAULT_OCI_MAX_ENTRIES),
            max_file_bytes: parse_env_u64("KELSON_OCI_MAX_FILE_BYTES")
                .unwrap_or(DEFAULT_OCI_MAX_FILE_BYTES),
            max_total_bytes: parse_env_u64("KELSON_OCI_MAX_ROOTFS_BYTES")
                .unwrap_or(DEFAULT_OCI_MAX_ROOTFS_BYTES),
        }
    }
}

/// Converts custom OCI container images (`spec.image`) into cached Firecracker ext4 rootfs images
/// with `/usr/local/bin/kelson-guest-agent` and `/sbin/kelson-init` injected (`docker create` +
/// streaming `docker export` + safe pure-Rust tar extraction + `mke2fs -d`).
#[derive(Debug, Clone)]
pub struct OciTemplateBuilder {
    cache_dir: PathBuf,
    guest_agent_bin: Option<PathBuf>,
    min_rootfs_bytes: u64,
    max_image_bytes: u64,
    max_cache_bytes: u64,
    step_timeout: std::time::Duration,
    allowed_registries: Option<Vec<String>>,
    allowed_images: Option<Vec<String>>,
    extract_limits: OciExtractLimits,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct OciRootfsMeta {
    image: String,
    guest_agent_fp: String,
    size_bytes: u64,
}

impl OciTemplateBuilder {
    pub fn new(cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            cache_dir: cache_dir.into(),
            guest_agent_bin: None,
            min_rootfs_bytes: 256 * 1024 * 1024,
            max_image_bytes: parse_env_u64("KELSON_OCI_MAX_IMAGE_BYTES")
                .unwrap_or(DEFAULT_OCI_MAX_IMAGE_BYTES),
            max_cache_bytes: parse_env_u64("KELSON_OCI_MAX_CACHE_BYTES")
                .unwrap_or(DEFAULT_OCI_MAX_CACHE_BYTES),
            step_timeout: std::time::Duration::from_secs(
                parse_env_u64("KELSON_OCI_STEP_TIMEOUT_SEC")
                    .unwrap_or(DEFAULT_OCI_STEP_TIMEOUT_SECS),
            ),
            allowed_registries: None,
            allowed_images: None,
            extract_limits: OciExtractLimits::default(),
        }
    }

    pub fn with_guest_agent_bin(mut self, bin: impl Into<PathBuf>) -> Self {
        self.guest_agent_bin = Some(bin.into());
        self
    }

    pub fn with_min_rootfs_bytes(mut self, bytes: u64) -> Self {
        self.min_rootfs_bytes = bytes.max(32 * 1024 * 1024);
        self
    }

    pub fn with_max_cache_bytes(mut self, bytes: u64) -> Self {
        self.max_cache_bytes = bytes.max(1);
        self
    }

    pub fn with_step_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.step_timeout = timeout.max(std::time::Duration::from_secs(1));
        self
    }

    pub fn with_allowed_registries(mut self, registries: Vec<String>) -> Self {
        self.allowed_registries = Some(registries);
        self
    }

    pub fn with_allowed_images(mut self, images: Vec<String>) -> Self {
        self.allowed_images = Some(images);
        self
    }

    pub fn with_extract_limits(mut self, limits: OciExtractLimits) -> Self {
        self.extract_limits = limits;
        self
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    /// Returns true if `image` refers to the default preconfigured host `rootfs_path`.
    pub fn is_default_image(image: &str, default_rootfs: &Path) -> bool {
        let trimmed = image.trim();
        trimmed.is_empty()
            || trimmed == "ubuntu-24.04-minimal"
            || trimmed == "default"
            || trimmed == default_rootfs.to_string_lossy()
    }

    /// Validates an OCI image reference against CLI flag injection and control characters.
    pub fn validate_oci_image(image: &str) -> Result<()> {
        let trimmed = image.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('-')
            || trimmed
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
        {
            return Err(KelsonError::InvalidArgument(format!(
                "invalid OCI image reference: {image:?}"
            )));
        }
        Ok(())
    }

    /// Extracts the canonical registry hostname from an OCI image reference (`docker.io` when omitted).
    pub fn extract_oci_registry(image: &str) -> String {
        let trimmed = image.trim();
        let without_digest = trimmed.split('@').next().unwrap_or(trimmed);
        if let Some((first, _rest)) = without_digest.split_once('/')
            && (first.contains('.')
                || first.contains(':')
                || first.eq_ignore_ascii_case("localhost"))
        {
            return first.to_ascii_lowercase();
        }
        "docker.io".to_string()
    }

    /// Enforces optional OCI registry and image allowlists (`KELSON_OCI_ALLOWED_REGISTRIES` /
    /// `KELSON_OCI_ALLOWED_IMAGES`). Empty allowlists permit any syntactically valid OCI image.
    pub fn validate_oci_image_policy(
        image: &str,
        allowed_registries: &[String],
        allowed_images: &[String],
    ) -> Result<()> {
        Self::validate_oci_image(image)?;
        let trimmed = image.trim();
        if !allowed_registries.is_empty() {
            let registry = Self::extract_oci_registry(trimmed);
            let ok = allowed_registries
                .iter()
                .any(|r| r.trim().eq_ignore_ascii_case(&registry));
            if !ok {
                return Err(KelsonError::InvalidArgument(format!(
                    "OCI image {trimmed:?} from registry {registry:?} is not in allowed registries"
                )));
            }
        }
        if !allowed_images.is_empty() {
            let ok = allowed_images.iter().any(|pat| {
                let p = pat.trim();
                if let Some(prefix) = p.strip_suffix('*') {
                    trimmed.starts_with(prefix)
                } else {
                    trimmed == p
                }
            });
            if !ok {
                return Err(KelsonError::InvalidArgument(format!(
                    "OCI image {trimmed:?} is not in allowed images list"
                )));
            }
        }
        Ok(())
    }

    fn effective_allowed_registries(&self) -> Vec<String> {
        self.allowed_registries
            .clone()
            .unwrap_or_else(|| parse_env_csv("KELSON_OCI_ALLOWED_REGISTRIES"))
    }

    fn effective_allowed_images(&self) -> Vec<String> {
        self.allowed_images
            .clone()
            .unwrap_or_else(|| parse_env_csv("KELSON_OCI_ALLOWED_IMAGES"))
    }

    /// Computes a deterministic cache key for a custom OCI image + guest agent fingerprint.
    pub fn image_cache_key(image: &str, guest_agent_fp: &str) -> String {
        let digest = VersionId::from_bytes(
            format!("kelson-oci-rootfs-v1|{image}|{guest_agent_fp}").as_bytes(),
        );
        let short: String = digest.as_str().chars().take(24).collect();
        format!("oci-{short}")
    }

    /// Renders the minimal `/sbin/kelson-init` PID 1 script injected into custom OCI rootfs images.
    pub fn render_kelson_init_script() -> &'static str {
        "#!/bin/sh\n\
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n\
mount -t proc proc /proc 2>/dev/null || true\n\
mount -t sysfs sysfs /sys 2>/dev/null || true\n\
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true\n\
mkdir -p /dev/pts /dev/shm /tmp /run /var/tmp /workspace\n\
mount -t devpts devpts /dev/pts 2>/dev/null || true\n\
mount -t tmpfs -o nosuid,nodev,size=256M,mode=1777 tmpfs /tmp 2>/dev/null || true\n\
mount -t tmpfs -o nosuid,nodev,size=64M,mode=0755 tmpfs /run 2>/dev/null || true\n\
mount -t tmpfs -o nosuid,nodev,size=256M,mode=1777 tmpfs /dev/shm 2>/dev/null || true\n\
mount -t tmpfs -o nosuid,nodev,size=256M,mode=1777 tmpfs /var/tmp 2>/dev/null || true\n\
ip link set lo up 2>/dev/null || true\n\
exec /usr/local/bin/kelson-guest-agent --vsock-port 5200 --privileged-guest\n"
    }

    fn locate_guest_agent_bin(&self) -> Result<PathBuf> {
        if let Some(ref explicit) = self.guest_agent_bin {
            if explicit.is_file() {
                return Ok(explicit.clone());
            }
            return Err(KelsonError::ExternalTool(format!(
                "configured kelson-guest-agent binary not found at {}",
                explicit.display()
            )));
        }
        if let Ok(env_val) = std::env::var("KELSON_GUEST_AGENT_BIN")
            && !env_val.trim().is_empty()
        {
            let p = PathBuf::from(env_val.trim());
            if p.is_file() {
                return Ok(p);
            }
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            let sibling = dir.join("kelson-guest-agent");
            if sibling.is_file() {
                return Ok(sibling);
            }
        }
        for candidate in [
            "/usr/local/bin/kelson-guest-agent",
            "/usr/bin/kelson-guest-agent",
        ] {
            let p = PathBuf::from(candidate);
            if p.is_file() {
                return Ok(p);
            }
        }
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join("kelson-guest-agent");
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
        Err(KelsonError::ExternalTool(
            "kelson-guest-agent binary not found (set KELSON_GUEST_AGENT_BIN or install to /usr/local/bin/kelson-guest-agent)"
                .to_string(),
        ))
    }

    /// Builds (or returns cached) ext4 rootfs image for `image` by enforcing optional OCI
    /// registry/image allowlists, running timeout-bounded `docker create` + streaming
    /// `docker export` through a pure-Rust safe tar extractor (rejecting device/FIFO/sparse
    /// entries, stripping setuid/setgid/sticky bits, enforcing entry and byte caps), injecting
    /// `kelson-guest-agent` + `/sbin/kelson-init`, invoking `mke2fs -t ext4 -d`, and enforcing
    /// an LRU byte quota on `cache_dir`.
    pub fn build_or_get_rootfs(&self, image: &str) -> Result<PathBuf> {
        self.build_or_get_rootfs_pinned(image)
            .map(|(path, _pin)| path)
    }

    pub(crate) fn build_or_get_rootfs_pinned(
        &self,
        image: &str,
    ) -> Result<(PathBuf, CacheKeyPinGuard)> {
        use std::fs;
        use std::io::Read;
        use std::process::{Command, Stdio};
        use std::sync::{Arc, Condvar, Mutex};
        use std::time::{Duration, Instant};

        let allowed_regs = self.effective_allowed_registries();
        let allowed_imgs = self.effective_allowed_images();
        Self::validate_oci_image_policy(image, &allowed_regs, &allowed_imgs)?;
        let guest_agent_bin = self.locate_guest_agent_bin()?;
        let mke2fs_bin = kelson_fs::locate_tool("mke2fs")?;

        let ga_meta = fs::metadata(&guest_agent_bin)?;
        let ga_mtime = ga_meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let guest_agent_fp = format!("{}:{}:{ga_mtime}", guest_agent_bin.display(), ga_meta.len());

        fs::create_dir_all(&self.cache_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.cache_dir, fs::Permissions::from_mode(0o700))?;
        }
        let cache_key = Self::image_cache_key(image, &guest_agent_fp);
        let pin = pin_oci_cache_key(&cache_key);
        let cached_ext4 = self.cache_dir.join(format!("{cache_key}.ext4"));
        let cached_meta = self.cache_dir.join(format!("{cache_key}.meta.json"));
        if cached_ext4.is_file()
            && cached_meta.is_file()
            && let Ok(raw) = fs::read_to_string(&cached_meta)
            && let Ok(meta) = serde_json::from_str::<OciRootfsMeta>(&raw)
            && meta.image == image
            && meta.guest_agent_fp == guest_agent_fp
        {
            // Refresh metadata mtime on cache hit so LRU eviction keeps hot images.
            let _ = touch_file_mtime(&cached_meta);
            return Ok((cached_ext4, pin));
        }

        struct ContainerCleanupGuard(String);
        impl Drop for ContainerCleanupGuard {
            fn drop(&mut self) {
                let mut cmd = Command::new("docker");
                cmd.args(["rm", "-f", &self.0]);
                let _ = run_command_with_timeout(&mut cmd, Duration::from_secs(15), "docker rm");
            }
        }

        let mut create_cmd = Command::new("docker");
        create_cmd.args(["create", "--entrypoint", "/bin/true", "--", image]);
        let create_out = run_command_with_timeout(
            &mut create_cmd,
            self.step_timeout,
            &format!("docker create {image}"),
        )?;
        if !create_out.status.success() {
            return Err(KelsonError::ExternalTool(format!(
                "docker create {image} failed: {}",
                String::from_utf8_lossy(&create_out.stderr).trim()
            )));
        }
        let cid = String::from_utf8_lossy(&create_out.stdout)
            .trim()
            .to_string();
        if cid.is_empty() {
            return Err(KelsonError::ExternalTool(format!(
                "docker create {image} returned empty container id"
            )));
        }
        let _rm_guard = ContainerCleanupGuard(cid.clone());

        let stage_tmp = tempfile::tempdir_in(&self.cache_dir)?;
        let rootfs_dir = stage_tmp.path().join("rootfs");
        fs::create_dir_all(&rootfs_dir)?;

        // Stream `docker export` directly into our pure-Rust safe tar extractor under a strict
        // timeout watchdog (never shelling out to root `tar -xf` and never staging an unbounded
        // intermediate tarball on disk).
        let mut export_child = Command::new("docker")
            .args(["export", &cid])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| KelsonError::ExternalTool(format!("docker export {image} failed: {e}")))?;
        let export_pid = export_child.id();
        let export_stdout = export_child.stdout.take().ok_or_else(|| {
            KelsonError::ExternalTool(format!("docker export {image} missing stdout pipe"))
        })?;
        let export_stderr = export_child.stderr.take();
        let stderr_thread = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(err) = export_stderr {
                let _ = err.take(64 * 1024).read_to_end(&mut buf);
            }
            buf
        });

        let export_deadline = Instant::now() + self.step_timeout;
        let done_pair = Arc::new((Mutex::new(false), Condvar::new()));
        let timed_out = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_wd = Arc::clone(&done_pair);
        let timed_out_wd = Arc::clone(&timed_out);
        let wd_timeout = self.step_timeout;
        let wd_thread = std::thread::spawn(move || {
            let (lock, cvar) = &*done_wd;
            if let Ok(guard) = lock.lock() {
                let res = cvar.wait_timeout_while(guard, wd_timeout, |done| !*done);
                if let Ok((guard, _)) = res
                    && !*guard
                {
                    timed_out_wd.store(true, std::sync::atomic::Ordering::SeqCst);
                    #[cfg(unix)]
                    unsafe {
                        libc::kill(export_pid as libc::pid_t, libc::SIGKILL);
                    }
                }
            }
        });

        let extract_res = extract_oci_tar_safely(
            export_stdout,
            &rootfs_dir,
            self.extract_limits,
            Some(export_deadline),
        );
        // Stop and join the watchdog BEFORE calling `try_wait()`/`wait()` so `wd_thread` can
        // NEVER send `SIGKILL` to an already-reaped (potentially recycled) host PID.
        {
            let (lock, cvar) = &*done_pair;
            if let Ok(mut done) = lock.lock() {
                *done = true;
                cvar.notify_one();
            }
        }
        let _ = wd_thread.join();

        let export_status =
            if extract_res.is_err() || timed_out.load(std::sync::atomic::Ordering::SeqCst) {
                let _ = export_child.kill();
                export_child.wait()
            } else {
                loop {
                    match export_child.try_wait() {
                        Ok(Some(status)) => break Ok(status),
                        Ok(None) => {
                            if Instant::now() >= export_deadline {
                                timed_out.store(true, std::sync::atomic::Ordering::SeqCst);
                                let _ = export_child.kill();
                                break export_child.wait();
                            }
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(e) => break Err(e),
                    }
                }
            };
        let stderr_bytes = stderr_thread.join().unwrap_or_default();

        if timed_out.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(KelsonError::ExternalTool(format!(
                "docker export {image} timed out after {:?}",
                self.step_timeout
            )));
        }
        extract_res?;
        let status = export_status.map_err(|e| {
            KelsonError::ExternalTool(format!("docker export {image} wait failed: {e}"))
        })?;
        if !status.success() {
            return Err(KelsonError::ExternalTool(format!(
                "docker export {image} failed: {}",
                String::from_utf8_lossy(&stderr_bytes).trim()
            )));
        }

        // Inject Kelson PID 1 init wrapper and kelson-guest-agent binary + required mountpoints,
        // validating that no directory or target symlink escapes `rootfs_dir`.
        Self::inject_guest_agent_into_rootfs(&rootfs_dir, &guest_agent_bin)?;

        let content_bytes = dir_total_bytes_bounded(
            &rootfs_dir,
            self.extract_limits.max_total_bytes,
            self.extract_limits.max_entries.saturating_add(64),
        )?;
        let raw_size = content_bytes
            .saturating_mul(3)
            .saturating_div(2)
            .saturating_add(128 * 1024 * 1024)
            .max(self.min_rootfs_bytes);
        let align = 4 * 1024 * 1024u64;
        let img_size = raw_size.div_ceil(align).saturating_mul(align);
        if img_size > self.max_image_bytes {
            return Err(KelsonError::InvalidArgument(format!(
                "OCI rootfs image {image:?} size ({img_size} bytes) exceeds maximum allowed ({} bytes)",
                self.max_image_bytes
            )));
        }

        let ext4_tmp = self.cache_dir.join(format!(
            "{cache_key}.{}.ext4.tmp",
            uuid::Uuid::new_v4().simple()
        ));
        let meta_tmp = self.cache_dir.join(format!(
            "{cache_key}.{}.meta.tmp",
            uuid::Uuid::new_v4().simple()
        ));
        let f = fs::File::create(&ext4_tmp)?;
        f.set_len(img_size)?;
        drop(f);

        let mut mk_cmd = Command::new(&mke2fs_bin);
        mk_cmd
            .args(["-t", "ext4", "-d"])
            .arg(&rootfs_dir)
            .args(["-F", "-q", "-m", "0"])
            .arg(&ext4_tmp);
        let mk_out =
            run_command_with_timeout(&mut mk_cmd, self.step_timeout, &format!("mke2fs {image}"));
        let mk_out = match mk_out {
            Ok(o) => o,
            Err(e) => {
                let _ = fs::remove_file(&ext4_tmp);
                return Err(e);
            }
        };
        if !mk_out.status.success() {
            let _ = fs::remove_file(&ext4_tmp);
            return Err(KelsonError::ExternalTool(format!(
                "mke2fs failed for {image}: {}",
                String::from_utf8_lossy(&mk_out.stderr).trim()
            )));
        }

        let meta = OciRootfsMeta {
            image: image.to_string(),
            guest_agent_fp,
            size_bytes: img_size,
        };
        fs::write(&meta_tmp, serde_json::to_vec_pretty(&meta)?)?;
        fs::rename(&ext4_tmp, &cached_ext4)?;
        fs::rename(&meta_tmp, &cached_meta)?;
        let _ = enforce_oci_cache_quota(&self.cache_dir, self.max_cache_bytes, &cache_key);
        Ok((cached_ext4, pin))
    }

    /// Creates required guest mountpoint directories and injects `/usr/local/bin/kelson-guest-agent`
    /// plus `/sbin/kelson-init` into an extracted OCI rootfs directory while rejecting any symlink
    /// (directory or target leaf) that escapes `rootfs_dir`. Legitimate relative in-rootfs
    /// `usrmerge` symlinks (such as `sbin -> usr/sbin`) resolve safely inside `rootfs_dir`.
    pub fn inject_guest_agent_into_rootfs(rootfs_dir: &Path, guest_agent_bin: &Path) -> Result<()> {
        let bin_dir = resolve_dir_within_rootfs(rootfs_dir, "usr/local/bin")?;
        let sbin_dir = resolve_dir_within_rootfs(rootfs_dir, "sbin")?;
        for rel in [
            "workspace",
            "proc",
            "sys",
            "dev",
            "dev/pts",
            "dev/shm",
            "tmp",
            "run",
            "var/tmp",
        ] {
            let _ = resolve_dir_within_rootfs(rootfs_dir, rel)?;
        }

        let agent_bytes = std::fs::read(guest_agent_bin)?;
        write_bytes_no_symlink(&bin_dir, "kelson-guest-agent", &agent_bytes, 0o755)?;
        write_bytes_no_symlink(
            &sbin_dir,
            "kelson-init",
            Self::render_kelson_init_script().as_bytes(),
            0o755,
        )?;
        Ok(())
    }
}

/// Resolves and creates `rel_dir` strictly inside `rootfs_dir`, safely traversing in-rootfs
/// symlinks (both relative like `sbin -> usr/sbin` and rootfs-relative absolute links like
/// `var/run -> /run` found in Debian/Ubuntu/Alpine OCI layers) while clamping resolution inside
/// `rootfs_dir` and rejecting `..` escapes, prefixed targets, symlink loops, and non-directory
/// collisions.
fn resolve_dir_within_rootfs(rootfs_dir: &Path, rel_dir: &str) -> Result<PathBuf> {
    use std::collections::VecDeque;
    use std::path::Component;

    let root = std::fs::canonicalize(rootfs_dir)?;
    let mut queue: VecDeque<std::ffi::OsString> = VecDeque::new();
    for comp in Path::new(rel_dir).components() {
        match comp {
            Component::Normal(seg) => queue.push_back(seg.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(KelsonError::InvalidArgument(format!(
                    "invalid relative rootfs directory {rel_dir:?}"
                )));
            }
        }
    }

    let mut cur = root.clone();
    let mut symlink_hops = 0usize;
    const MAX_SYMLINK_HOPS: usize = 32;

    while let Some(seg) = queue.pop_front() {
        if seg == "." {
            continue;
        }
        if seg == ".." {
            if cur == root || !cur.pop() || !cur.starts_with(&root) {
                return Err(KelsonError::InvalidArgument(format!(
                    "OCI rootfs symlink traversal escapes rootfs boundary while resolving {rel_dir:?}"
                )));
            }
            continue;
        }

        let candidate = cur.join(&seg);
        match std::fs::symlink_metadata(&candidate) {
            Ok(md) if md.file_type().is_symlink() => {
                symlink_hops += 1;
                if symlink_hops > MAX_SYMLINK_HOPS {
                    return Err(KelsonError::InvalidArgument(format!(
                        "OCI rootfs symlink loop detected while resolving {rel_dir:?}"
                    )));
                }
                let target = std::fs::read_link(&candidate)?;
                let mut target_segs = Vec::new();
                let mut is_abs = false;
                for comp in target.components() {
                    match comp {
                        Component::RootDir => {
                            // Interpret OCI absolute symlinks (e.g. `/var/run -> /run`) relative
                            // to `rootfs_dir` while strictly clamping `..` traversal inside `root`.
                            is_abs = true;
                        }
                        Component::CurDir => {}
                        Component::ParentDir => target_segs.push(std::ffi::OsString::from("..")),
                        Component::Normal(s) => target_segs.push(s.to_os_string()),
                        Component::Prefix(_) => {
                            return Err(KelsonError::InvalidArgument(format!(
                                "OCI rootfs contains prefixed symlink {} -> {}",
                                candidate.display(),
                                target.display()
                            )));
                        }
                    }
                }
                if is_abs {
                    cur = root.clone();
                }
                for s in target_segs.into_iter().rev() {
                    queue.push_front(s);
                }
            }
            Ok(md) if md.file_type().is_dir() => {
                cur = candidate;
            }
            Ok(_) => {
                return Err(KelsonError::InvalidArgument(format!(
                    "expected directory in OCI rootfs at {}, found non-directory",
                    candidate.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&candidate)?;
                cur = candidate;
            }
            Err(e) => return Err(e.into()),
        }
    }

    let resolved = std::fs::canonicalize(&cur)?;
    if !resolved.starts_with(&root) {
        return Err(KelsonError::InvalidArgument(format!(
            "resolved OCI rootfs directory {} escapes {}",
            resolved.display(),
            root.display()
        )));
    }
    Ok(resolved)
}

fn write_bytes_no_symlink(dir: &Path, file_name: &str, bytes: &[u8], mode: u32) -> Result<()> {
    use std::io::Write;

    if file_name.is_empty()
        || file_name == "."
        || file_name == ".."
        || file_name.contains('/')
        || file_name.contains('\\')
    {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid target filename {file_name:?}"
        )));
    }
    let target = dir.join(file_name);
    if let Ok(md) = std::fs::symlink_metadata(&target) {
        if md.file_type().is_symlink() {
            return Err(KelsonError::InvalidArgument(format!(
                "refusing to write through symlink in OCI rootfs at {}",
                target.display()
            )));
        }
        if md.file_type().is_dir() {
            return Err(KelsonError::InvalidArgument(format!(
                "refusing to overwrite directory in OCI rootfs at {}",
                target.display()
            )));
        }
    }

    let tmp_path = dir.join(format!(
        ".{file_name}.{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    std::fs::rename(&tmp_path, &target)?;
    Ok(())
}

fn touch_file_mtime(path: &Path) -> std::io::Result<()> {
    let f = std::fs::OpenOptions::new().write(true).open(path)?;
    f.set_modified(std::time::SystemTime::now())
}

fn run_command_with_timeout(
    cmd: &mut std::process::Command,
    timeout: std::time::Duration,
    label: &str,
) -> Result<std::process::Output> {
    use std::io::Read;
    use std::process::Stdio;
    use std::time::Instant;

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| KelsonError::ExternalTool(format!("{label} failed to spawn: {e}")))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = stdout_pipe {
            let _ = p.take(1024 * 1024).read_to_end(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = stderr_pipe {
            let _ = p.take(1024 * 1024).read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_thread.join();
                    let _ = err_thread.join();
                    return Err(KelsonError::ExternalTool(format!(
                        "{label} timed out after {timeout:?}"
                    )));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(KelsonError::ExternalTool(format!(
                    "{label} wait failed: {e}"
                )));
            }
        }
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

fn read_exact_or_eof<R: std::io::Read>(reader: &mut R, buf: &mut [u8]) -> Result<bool> {
    let mut off = 0usize;
    while off < buf.len() {
        let n = reader.read(&mut buf[off..])?;
        if n == 0 {
            if off == 0 {
                return Ok(false);
            }
            return Err(KelsonError::InvalidArgument(
                "truncated tar archive header".to_string(),
            ));
        }
        off += n;
    }
    Ok(true)
}

fn parse_tar_num(field: &[u8]) -> Result<u64> {
    if field.is_empty() {
        return Ok(0);
    }
    // GNU base-256 binary encoding (high bit set).
    if (field[0] & 0x80) != 0 {
        if field[0] == 0xff || (field[0] & 0x40) != 0 {
            return Err(KelsonError::InvalidArgument(
                "negative tar base-256 numeric value rejected".to_string(),
            ));
        }
        let mut val = u64::from(field[0] & 0x7f);
        for &b in &field[1..] {
            val = val
                .checked_mul(256)
                .and_then(|v| v.checked_add(u64::from(b)))
                .ok_or_else(|| KelsonError::InvalidArgument("tar numeric overflow".to_string()))?;
        }
        return Ok(val);
    }
    let trimmed = field
        .iter()
        .copied()
        .skip_while(|&b| b == b' ' || b == 0)
        .take_while(|&b| b != 0 && b != b' ')
        .collect::<Vec<u8>>();
    if trimmed.is_empty() {
        return Ok(0);
    }
    let s = std::str::from_utf8(&trimmed).map_err(|_| {
        KelsonError::InvalidArgument("invalid UTF-8 in tar octal field".to_string())
    })?;
    u64::from_str_radix(s, 8)
        .map_err(|_| KelsonError::InvalidArgument(format!("invalid tar octal value {s:?}")))
}

fn parse_tar_cstr(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn verify_tar_header_checksum(hdr: &[u8; 512]) -> Result<()> {
    let stored = parse_tar_num(&hdr[148..156])?;
    let mut unsigned_sum = 0u64;
    let mut signed_sum = 0i64;
    for (i, &b) in hdr.iter().enumerate() {
        let eff = if (148..156).contains(&i) { b' ' } else { b };
        unsigned_sum += u64::from(eff);
        signed_sum += i64::from(eff as i8);
    }
    if stored == unsigned_sum || (signed_sum >= 0 && stored == signed_sum as u64) {
        Ok(())
    } else {
        Err(KelsonError::InvalidArgument(
            "corrupt tar header checksum".to_string(),
        ))
    }
}

fn skip_exact_bytes<R: std::io::Read>(reader: &mut R, mut remaining: u64) -> Result<()> {
    let mut buf = [0u8; 8192];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = reader.read(&mut buf[..want])?;
        if n == 0 {
            return Err(KelsonError::InvalidArgument(
                "truncated tar entry payload".to_string(),
            ));
        }
        remaining -= n as u64;
    }
    Ok(())
}

fn parse_pax_records(data: &[u8]) -> (Option<String>, Option<String>, Option<u64>) {
    let mut path = None;
    let mut linkpath = None;
    let mut size = None;
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(sp_off) = data[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let Ok(len_str) = std::str::from_utf8(&data[pos..pos + sp_off]) else {
            break;
        };
        let Ok(rec_len) = len_str.parse::<usize>() else {
            break;
        };
        if rec_len <= sp_off.saturating_add(1) || pos.saturating_add(rec_len) > data.len() {
            break;
        }
        let rec = &data[pos + sp_off + 1..pos + rec_len];
        let rec_trimmed = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(eq_off) = rec_trimmed.iter().position(|&b| b == b'=') {
            let key = &rec_trimmed[..eq_off];
            let val = &rec_trimmed[eq_off + 1..];
            if key == b"path" {
                path = Some(String::from_utf8_lossy(val).into_owned());
            } else if key == b"linkpath" {
                linkpath = Some(String::from_utf8_lossy(val).into_owned());
            } else if key == b"size"
                && let Ok(s) = std::str::from_utf8(val)
                && let Ok(n) = s.parse::<u64>()
            {
                size = Some(n);
            }
        }
        pos += rec_len;
    }
    (path, linkpath, size)
}

fn normalize_oci_tar_path(raw: &str) -> Result<Option<(String, String)>> {
    if raw.contains('\0') {
        return Err(KelsonError::InvalidArgument(
            "OCI tar entry path contains NUL byte".to_string(),
        ));
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(KelsonError::InvalidArgument(format!(
                "OCI tar entry path traversal rejected: {raw:?}"
            )));
        }
        segs.push(seg);
    }
    let Some(leaf) = segs.pop() else {
        return Ok(None);
    };
    Ok(Some((segs.join("/"), leaf.to_string())))
}

/// Safely extracts an OCI rootfs tar stream in pure Rust directly into `rootfs_dir`.
///
/// Security guarantees:
/// - Rejects device nodes (`3`/`4`), FIFOs (`6`), GNU sparse (`S`), and unknown special types.
/// - Strips setuid/setgid/sticky bits (`mode & 0o777`).
/// - Rejects `..` path traversal and escaping symlinks (resolves parents strictly inside
///   `rootfs_dir` via `resolve_dir_within_rootfs` and opens leaf files with `O_NOFOLLOW`).
/// - Enforces strict entry count, per-file byte size, total extracted byte caps, and deadline.
pub fn extract_oci_tar_safely<R: std::io::Read>(
    mut reader: R,
    rootfs_dir: &Path,
    limits: OciExtractLimits,
    deadline: Option<std::time::Instant>,
) -> Result<(usize, u64)> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    const MAX_META_RECORD_BYTES: u64 = 1024 * 1024;
    let mut entries = 0usize;
    let mut total_bytes = 0u64;
    let mut next_pax_path: Option<String> = None;
    let mut next_pax_link: Option<String> = None;
    let mut next_pax_size: Option<u64> = None;
    let mut next_gnu_name: Option<String> = None;
    let mut next_gnu_link: Option<String> = None;
    let mut zero_blocks = 0u8;
    let mut copy_buf = vec![0u8; 64 * 1024];

    #[cfg(unix)]
    let running_as_root = unsafe { libc::geteuid() == 0 };

    loop {
        if let Some(dl) = deadline
            && std::time::Instant::now() >= dl
        {
            return Err(KelsonError::ExternalTool(
                "OCI tar extraction timed out".to_string(),
            ));
        }
        let mut hdr = [0u8; 512];
        if !read_exact_or_eof(&mut reader, &mut hdr)? {
            break;
        }
        if hdr.iter().all(|&b| b == 0) {
            zero_blocks += 1;
            if zero_blocks >= 2 {
                break;
            }
            continue;
        }
        zero_blocks = 0;
        verify_tar_header_checksum(&hdr)?;

        let typeflag = hdr[156];
        let raw_mode = parse_tar_num(&hdr[100..108])? as u32;
        let hdr_size = parse_tar_num(&hdr[124..136])?;
        let pad_bytes = (512 - (hdr_size % 512)) % 512;

        if typeflag == b'x' || typeflag == b'g' {
            if hdr_size > MAX_META_RECORD_BYTES {
                return Err(KelsonError::InvalidArgument(
                    "OCI PAX header exceeds 1 MiB limit".to_string(),
                ));
            }
            let mut meta_buf = vec![0u8; hdr_size as usize];
            if !meta_buf.is_empty() && !read_exact_or_eof(&mut reader, &mut meta_buf)? {
                return Err(KelsonError::InvalidArgument(
                    "truncated PAX extended header".to_string(),
                ));
            }
            skip_exact_bytes(&mut reader, pad_bytes)?;
            if typeflag == b'x' {
                let (p, l, s) = parse_pax_records(&meta_buf);
                if p.is_some() {
                    next_pax_path = p;
                }
                if l.is_some() {
                    next_pax_link = l;
                }
                if s.is_some() {
                    next_pax_size = s;
                }
            }
            continue;
        }
        if typeflag == b'L' || typeflag == b'K' {
            if hdr_size > 65_536 {
                return Err(KelsonError::InvalidArgument(
                    "OCI GNU long path exceeds 64 KiB limit".to_string(),
                ));
            }
            let mut name_buf = vec![0u8; hdr_size as usize];
            if !name_buf.is_empty() && !read_exact_or_eof(&mut reader, &mut name_buf)? {
                return Err(KelsonError::InvalidArgument(
                    "truncated GNU long path".to_string(),
                ));
            }
            skip_exact_bytes(&mut reader, pad_bytes)?;
            let parsed = parse_tar_cstr(&name_buf);
            if typeflag == b'L' {
                next_gnu_name = Some(parsed);
            } else {
                next_gnu_link = Some(parsed);
            }
            continue;
        }

        let name_part = parse_tar_cstr(&hdr[0..100]);
        let magic = &hdr[257..263];
        let prefix_part = if magic == b"ustar\0" || magic == b"ustar " {
            parse_tar_cstr(&hdr[345..500])
        } else {
            String::new()
        };
        let default_path = if prefix_part.is_empty() {
            name_part
        } else {
            format!("{prefix_part}/{name_part}")
        };
        let default_link = parse_tar_cstr(&hdr[157..257]);

        let entry_path = next_pax_path
            .take()
            .or_else(|| next_gnu_name.take())
            .unwrap_or(default_path);
        let entry_link = next_pax_link
            .take()
            .or_else(|| next_gnu_link.take())
            .unwrap_or(default_link);
        let size = next_pax_size.take().unwrap_or(hdr_size);
        let data_pad = (512 - (size % 512)) % 512;

        entries = entries.saturating_add(1);
        if entries > limits.max_entries {
            return Err(KelsonError::InvalidArgument(format!(
                "OCI archive exceeds max entry count ({})",
                limits.max_entries
            )));
        }

        // Strip setuid (04000), setgid (02000), and sticky (01000) bits unconditionally.
        let safe_mode = raw_mode & 0o777;

        match typeflag {
            b'5' => {
                skip_exact_bytes(&mut reader, size.saturating_add(data_pad))?;
                if let Some((parent_rel, leaf)) = normalize_oci_tar_path(&entry_path)? {
                    let full_rel = if parent_rel.is_empty() {
                        leaf
                    } else {
                        format!("{parent_rel}/{leaf}")
                    };
                    let dir_path = resolve_dir_within_rootfs(rootfs_dir, &full_rel)?;
                    #[cfg(unix)]
                    {
                        let dir_mode = safe_mode | 0o700;
                        let _ = std::fs::set_permissions(
                            &dir_path,
                            std::fs::Permissions::from_mode(dir_mode),
                        );
                    }
                    #[cfg(not(unix))]
                    let _ = dir_path;
                }
            }
            b'0' | 0 => {
                if size > limits.max_file_bytes {
                    return Err(KelsonError::InvalidArgument(format!(
                        "OCI archive file {entry_path:?} ({size} bytes) exceeds max file size ({})",
                        limits.max_file_bytes
                    )));
                }
                let next_total = total_bytes.saturating_add(size);
                if next_total > limits.max_total_bytes {
                    return Err(KelsonError::InvalidArgument(format!(
                        "OCI archive extracted size ({next_total} bytes) exceeds max total bytes ({})",
                        limits.max_total_bytes
                    )));
                }
                let Some((parent_rel, leaf)) = normalize_oci_tar_path(&entry_path)? else {
                    skip_exact_bytes(&mut reader, size.saturating_add(data_pad))?;
                    continue;
                };
                let parent_dir = if parent_rel.is_empty() {
                    std::fs::canonicalize(rootfs_dir)?
                } else {
                    resolve_dir_within_rootfs(rootfs_dir, &parent_rel)?
                };
                let dst = parent_dir.join(&leaf);
                if let Ok(md) = std::fs::symlink_metadata(&dst) {
                    if md.file_type().is_dir() {
                        return Err(KelsonError::InvalidArgument(format!(
                            "OCI archive attempts to overwrite directory with file at {entry_path:?}"
                        )));
                    }
                    std::fs::remove_file(&dst)?;
                }
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                opts.custom_flags(libc::O_NOFOLLOW);
                let mut out_file = opts.open(&dst)?;
                let mut rem = size;
                while rem > 0 {
                    if let Some(dl) = deadline
                        && std::time::Instant::now() >= dl
                    {
                        return Err(KelsonError::ExternalTool(
                            "OCI tar extraction timed out".to_string(),
                        ));
                    }
                    let want = (rem as usize).min(copy_buf.len());
                    let n = reader.read(&mut copy_buf[..want])?;
                    if n == 0 {
                        return Err(KelsonError::InvalidArgument(format!(
                            "truncated OCI tar file payload at {entry_path:?}"
                        )));
                    }
                    out_file.write_all(&copy_buf[..n])?;
                    rem -= n as u64;
                }
                drop(out_file);
                skip_exact_bytes(&mut reader, data_pad)?;
                total_bytes = next_total;

                #[cfg(unix)]
                {
                    let eff_mode = if running_as_root {
                        safe_mode
                    } else {
                        safe_mode | 0o400
                    };
                    let _ =
                        std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(eff_mode));
                }
            }
            b'2' => {
                skip_exact_bytes(&mut reader, size.saturating_add(data_pad))?;
                if entry_link.contains('\0') {
                    return Err(KelsonError::InvalidArgument(format!(
                        "OCI tar symlink target contains NUL at {entry_path:?}"
                    )));
                }
                let Some((parent_rel, leaf)) = normalize_oci_tar_path(&entry_path)? else {
                    continue;
                };
                let parent_dir = if parent_rel.is_empty() {
                    std::fs::canonicalize(rootfs_dir)?
                } else {
                    resolve_dir_within_rootfs(rootfs_dir, &parent_rel)?
                };
                let dst = parent_dir.join(&leaf);
                if let Ok(md) = std::fs::symlink_metadata(&dst) {
                    if md.file_type().is_dir() {
                        return Err(KelsonError::InvalidArgument(format!(
                            "OCI archive attempts to overwrite directory with symlink at {entry_path:?}"
                        )));
                    }
                    std::fs::remove_file(&dst)?;
                }
                #[cfg(unix)]
                std::os::unix::fs::symlink(&entry_link, &dst)?;
            }
            b'1' => {
                skip_exact_bytes(&mut reader, size.saturating_add(data_pad))?;
                let Some((dst_parent_rel, dst_leaf)) = normalize_oci_tar_path(&entry_path)? else {
                    continue;
                };
                let Some((src_parent_rel, src_leaf)) = normalize_oci_tar_path(&entry_link)? else {
                    return Err(KelsonError::InvalidArgument(format!(
                        "invalid OCI tar hardlink target {entry_link:?}"
                    )));
                };
                let src_parent = if src_parent_rel.is_empty() {
                    std::fs::canonicalize(rootfs_dir)?
                } else {
                    resolve_dir_within_rootfs(rootfs_dir, &src_parent_rel)?
                };
                let src = src_parent.join(&src_leaf);
                let src_md = std::fs::symlink_metadata(&src).map_err(|e| {
                    KelsonError::InvalidArgument(format!(
                        "OCI tar hardlink target {entry_link:?} missing: {e}"
                    ))
                })?;
                if !src_md.file_type().is_file() {
                    return Err(KelsonError::InvalidArgument(format!(
                        "OCI tar hardlink target {entry_link:?} is not a regular file"
                    )));
                }
                let next_total = total_bytes.saturating_add(src_md.len());
                if next_total > limits.max_total_bytes {
                    return Err(KelsonError::InvalidArgument(format!(
                        "OCI archive hardlink size ({next_total} bytes) exceeds max total bytes ({})",
                        limits.max_total_bytes
                    )));
                }
                total_bytes = next_total;

                let dst_parent = if dst_parent_rel.is_empty() {
                    std::fs::canonicalize(rootfs_dir)?
                } else {
                    resolve_dir_within_rootfs(rootfs_dir, &dst_parent_rel)?
                };
                let dst = dst_parent.join(&dst_leaf);
                if let Ok(md) = std::fs::symlink_metadata(&dst) {
                    if md.file_type().is_dir() {
                        return Err(KelsonError::InvalidArgument(format!(
                            "OCI archive attempts to overwrite directory with hardlink at {entry_path:?}"
                        )));
                    }
                    std::fs::remove_file(&dst)?;
                }
                std::fs::hard_link(&src, &dst)?;
            }
            other => {
                return Err(KelsonError::InvalidArgument(format!(
                    "OCI archive contains forbidden tar entry type {:?} (0x{other:02x}) at {entry_path:?}",
                    other as char
                )));
            }
        }
    }
    Ok((entries, total_bytes))
}

fn dir_total_bytes_bounded(root: &Path, max_bytes: u64, max_entries: usize) -> Result<u64> {
    let mut total = 0u64;
    let mut count = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            count = count.saturating_add(1);
            if count > max_entries {
                return Err(KelsonError::InvalidArgument(format!(
                    "OCI rootfs exceeds maximum entry count ({max_entries})"
                )));
            }
            let path = entry.path();
            let Ok(md) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let add = if md.file_type().is_symlink() {
                4096
            } else if md.is_dir() {
                stack.push(path);
                4096
            } else {
                md.len().max(4096)
            };
            total = total.saturating_add(add);
            if total > max_bytes {
                return Err(KelsonError::InvalidArgument(format!(
                    "OCI rootfs total size ({total} bytes) exceeds maximum allowed ({max_bytes} bytes)"
                )));
            }
        }
    }
    Ok(total)
}

static PINNED_OCI_CACHE_KEYS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::BTreeMap<String, usize>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::BTreeMap::new()));
static PINNED_TEMPLATE_CACHE_KEYS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::BTreeMap<String, usize>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::BTreeMap::new()));

/// RAII pin holding a refcount on an OCI rootfs or VM template cache key so concurrent
/// LRU quota eviction never unlinks files that an in-flight attach is still staging.
pub(crate) struct CacheKeyPinGuard {
    registry: &'static std::sync::Mutex<std::collections::BTreeMap<String, usize>>,
    key: String,
}

impl Drop for CacheKeyPinGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.registry.lock()
            && let Some(count) = map.get_mut(&self.key)
        {
            if *count <= 1 {
                map.remove(&self.key);
            } else {
                *count -= 1;
            }
        }
    }
}

pub(crate) fn pin_oci_cache_key(key: &str) -> CacheKeyPinGuard {
    let reg = &*PINNED_OCI_CACHE_KEYS;
    if let Ok(mut map) = reg.lock() {
        *map.entry(key.to_string()).or_insert(0) += 1;
    }
    CacheKeyPinGuard {
        registry: reg,
        key: key.to_string(),
    }
}

pub(crate) fn evict_oci_cache_key_if_unpinned<F: FnOnce()>(key: &str, unlink: F) -> bool {
    let Ok(map) = PINNED_OCI_CACHE_KEYS.lock() else {
        return false;
    };
    if map.get(key).copied().unwrap_or(0) > 0 {
        return false;
    }
    unlink();
    true
}

pub(crate) fn pin_template_cache_key(key: &str) -> CacheKeyPinGuard {
    let reg = &*PINNED_TEMPLATE_CACHE_KEYS;
    if let Ok(mut map) = reg.lock() {
        *map.entry(key.to_string()).or_insert(0) += 1;
    }
    CacheKeyPinGuard {
        registry: reg,
        key: key.to_string(),
    }
}

pub(crate) fn evict_template_cache_key_if_unpinned<F: FnOnce()>(key: &str, unlink: F) -> bool {
    let Ok(map) = PINNED_TEMPLATE_CACHE_KEYS.lock() else {
        return false;
    };
    if map.get(key).copied().unwrap_or(0) > 0 {
        return false;
    }
    unlink();
    true
}

pub(crate) fn current_host_unix_time_ns() -> Option<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
}

/// Evicts oldest `oci-*.{ext4,meta.json}` cached rootfs entries (LRU by metadata mtime)
/// until total bytes in `cache_dir` fit within `max_cache_bytes`, always preserving `preserve_key`
/// and any actively pinned keys.
pub(crate) fn enforce_oci_cache_quota(
    cache_dir: &Path,
    max_cache_bytes: u64,
    preserve_key: &str,
) -> Result<usize> {
    let Ok(rd) = std::fs::read_dir(cache_dir) else {
        return Ok(0);
    };
    let mut items: Vec<(String, PathBuf, PathBuf, u64, std::time::SystemTime)> = Vec::new();
    let mut total_bytes = 0u64;
    for entry in rd.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(key) = name.strip_suffix(".ext4") else {
            continue;
        };
        if !key.starts_with("oci-") {
            continue;
        }
        let Ok(md) = std::fs::metadata(&path) else {
            continue;
        };
        let meta_path = cache_dir.join(format!("{key}.meta.json"));
        let lru_time = std::fs::metadata(&meta_path)
            .and_then(|m| m.modified())
            .or_else(|_| md.modified())
            .unwrap_or(std::time::UNIX_EPOCH);
        let sz = md.len();
        total_bytes = total_bytes.saturating_add(sz);
        items.push((key.to_string(), path, meta_path, sz, lru_time));
    }
    if total_bytes <= max_cache_bytes {
        return Ok(0);
    }
    items.sort_by(|a, b| a.4.cmp(&b.4).then_with(|| a.0.cmp(&b.0)));
    let mut evicted = 0usize;
    for (key, ext4_path, meta_path, sz, _) in items {
        if total_bytes <= max_cache_bytes {
            break;
        }
        if key == preserve_key {
            continue;
        }
        let did_evict = evict_oci_cache_key_if_unpinned(&key, || {
            let _ = std::fs::remove_file(&ext4_path);
            let _ = std::fs::remove_file(&meta_path);
        });
        if !did_evict {
            continue;
        }
        total_bytes = total_bytes.saturating_sub(sz);
        evicted += 1;
    }
    Ok(evicted)
}

// ============================================================================
// Kelson Dual-Drive Firecracker Configuration, DTOs & Pure Helpers
// ============================================================================

/// Configuration for [`FirecrackerTieredEngine`] managing persistent paired Source (`/dev/vdb`,
/// 16 GiB) + Scratch (`/dev/vdc`, 32 GiB) `kelson-ublkd` tiered CoW slots and cross-node GCS/S3
/// checkpointing.
#[derive(Debug, Clone)]
pub struct FirecrackerTieredConfig {
    pub firecracker_bin: PathBuf,
    pub ublkd_bin: PathBuf,
    pub kernel_path: PathBuf,
    pub rootfs_path: PathBuf,
    pub work_dir: PathBuf,
    /// Shared object store URI (`file:///...`, `s3://bucket[/prefix]`, `gs://bucket[/prefix]`).
    pub store_uri: String,
    /// Optional local NVMe cache directory for Tier-2 CAS and per-slot spill files
    /// (defaults to `<work_dir>/nvme-cache`).
    pub nvme_cache_dir: Option<PathBuf>,
    /// Shared daemon-wide Tier-1 RAM LRU cache size in MiB (default: 512).
    pub ram_cache_mb: usize,
    /// Shared daemon-wide Tier-2 NVMe CAS disk cap in GiB (default: 16).
    pub nvme_cache_gb: u64,
    /// Number of paired (Source + Scratch) VM slots (total ublk slots = `2 * slot_pairs`).
    pub slot_pairs: usize,
    /// Fixed thin-provisioned Source drive capacity (default: 16 GiB).
    pub source_size_bytes: u64,
    /// Fixed thin-provisioned Scratch drive capacity (default: 32 GiB).
    pub scratch_size_bytes: u64,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    /// Optional pinned Firecracker CPU template (e.g. `Some("T2S")`) for cross-host KVM resume.
    pub cpu_template: Option<String>,
    /// Optional per-slot dirty RAM cap passed to `kelson-ublkd --max-dirty-bytes`.
    pub max_dirty_bytes: Option<u64>,
    pub slot_acquire_timeout_ms: u64,
    /// If `true` (default), `FirecrackerTieredEngine::start` pre-warms the dual-drive template
    /// snapshot and uploads `template_mem_manifest` immediately. Set `false` on a cold Host B
    /// that resumes directly from GCS/S3 checkpoints without building a local template first.
    pub warm_template_on_start: bool,
    pub jailer_bin: Option<PathBuf>,
    pub jailer_uid: Option<u32>,
    pub jailer_gid: Option<u32>,
    pub jailer_chroot_base: Option<PathBuf>,
    pub egress_idle_timeout_sec: Option<u64>,
    pub egress_max_tunnel_sec: Option<u64>,
}

impl Default for FirecrackerTieredConfig {
    fn default() -> Self {
        Self {
            firecracker_bin: PathBuf::from("/usr/local/bin/firecracker"),
            ublkd_bin: PathBuf::from("/usr/local/bin/kelson-ublkd"),
            kernel_path: PathBuf::from("/var/lib/kelson/vmlinux"),
            rootfs_path: PathBuf::from("/var/lib/kelson/rootfs.ext4"),
            work_dir: PathBuf::from("/run/kelson-fc"),
            store_uri: "file:///run/kelson-fc/store".to_string(),
            nvme_cache_dir: None,
            ram_cache_mb: 512,
            nvme_cache_gb: 16,
            slot_pairs: 2,
            source_size_bytes: kelson_block::tiered::DEFAULT_SOURCE_VOLUME_BYTES,
            scratch_size_bytes: kelson_block::tiered::DEFAULT_SCRATCH_VOLUME_BYTES,
            vcpu_count: 2,
            mem_size_mib: 512,
            cpu_template: None,
            max_dirty_bytes: None,
            slot_acquire_timeout_ms: 30_000,
            warm_template_on_start: true,
            jailer_bin: None,
            jailer_uid: None,
            jailer_gid: None,
            jailer_chroot_base: None,
            egress_idle_timeout_sec: None,
            egress_max_tunnel_sec: None,
        }
    }
}

impl FirecrackerTieredConfig {
    pub fn effective_nvme_cache_dir(&self) -> PathBuf {
        self.nvme_cache_dir
            .clone()
            .unwrap_or_else(|| self.work_dir.join("nvme-cache"))
    }

    /// Converts VM/jailer/egress settings into a [`FirecrackerRuntimeConfig`] for shared VMM helpers.
    pub fn to_runtime_config(&self) -> FirecrackerRuntimeConfig {
        FirecrackerRuntimeConfig {
            firecracker_bin: self.firecracker_bin.clone(),
            ublkd_bin: self.ublkd_bin.clone(),
            kernel_path: self.kernel_path.clone(),
            rootfs_path: self.rootfs_path.clone(),
            work_dir: self.work_dir.clone(),
            slots: self.slot_pairs.max(1) * 2,
            vcpu_count: self.vcpu_count.max(1),
            mem_size_mib: self.mem_size_mib.max(128),
            vol_size_bytes: self.source_size_bytes,
            prefetch_bytes: 0,
            max_dirty_bytes: self.max_dirty_bytes,
            egress_idle_timeout_sec: self.egress_idle_timeout_sec,
            egress_max_tunnel_sec: self.egress_max_tunnel_sec,
            slot_acquire_timeout_ms: self.slot_acquire_timeout_ms,
            jailer_bin: self.jailer_bin.clone(),
            jailer_uid: self.jailer_uid,
            jailer_gid: self.jailer_gid,
            jailer_chroot_base: self.jailer_chroot_base.clone(),
        }
    }

    /// Builds the paired-slot [`crate::ublk_tiered::UblkTieredDaemonConfig`] matching this engine config.
    pub fn to_ublkd_tiered_config(&self) -> crate::ublk_tiered::UblkTieredDaemonConfig {
        crate::ublk_tiered::UblkTieredDaemonConfig {
            ublkd_bin: self.ublkd_bin.clone(),
            work_dir: self.work_dir.clone(),
            slot_pairs: self.slot_pairs.max(1),
            source_size_bytes: self.source_size_bytes,
            scratch_size_bytes: self.scratch_size_bytes,
            store_uri: Some(self.store_uri.clone()),
            nvme_cache_dir: Some(self.effective_nvme_cache_dir()),
            ram_cache_mb: self.ram_cache_mb,
            nvme_cache_gb: self.nvme_cache_gb,
            max_dirty_bytes: self.max_dirty_bytes,
            ready_timeout: std::time::Duration::from_secs(20),
        }
    }
}

/// Optional zero-TAP `AF_VSOCK` egress proxy configuration for a [`FirecrackerTieredSession`].
#[derive(Clone, Default)]
pub struct VsockEgressConfig {
    pub network: kelson_core::NetworkMode,
    pub allowed_hosts: Vec<String>,
    pub hook: Option<std::sync::Arc<dyn crate::EgressRequestHook>>,
    pub hook_context: Option<String>,
}

impl std::fmt::Debug for VsockEgressConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VsockEgressConfig")
            .field("network", &self.network)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("has_hook", &self.hook.is_some())
            .field("hook_context", &self.hook_context)
            .finish()
    }
}

/// Materialized pending Zero-VM write overlay sent to the guest over `AF_VSOCK` via
/// `GuestRequest::ApplyOverlay` directly onto Source (`/dev/vdb`) BEFORE `PrepareDualWorkspace`
/// mounts Scratch and attaches bind mounts.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PendingChunkOverlay {
    pub deleted_subtrees: Vec<String>,
    pub upserts: Vec<kelson_guest_agent::protocol::GuestOverlayUpsert>,
}

impl PendingChunkOverlay {
    pub fn is_empty(&self) -> bool {
        self.deleted_subtrees.is_empty() && self.upserts.is_empty()
    }

    /// Resolves a [`kelson_fs::OverlayDelta`] against `cas` into base64-framed guest upserts.
    pub fn from_overlay_delta(
        delta: &kelson_fs::OverlayDelta,
        cas: &kelson_core::CasStore,
    ) -> Result<Self> {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        use kelson_fs::OverlayUpsert;
        use kelson_guest_agent::protocol::{GuestOverlayUpsert, GuestOverlayUpsertKind};

        let deleted_subtrees: Vec<String> = delta.deleted_subtrees.iter().cloned().collect();
        let mut upserts = Vec::with_capacity(delta.upserts.len());
        for (path, entry) in &delta.upserts {
            let kind = match entry {
                OverlayUpsert::File {
                    blob_hash,
                    mode,
                    mtime_ns,
                    ..
                } => {
                    let bytes = cas.get_bytes(blob_hash)?;
                    GuestOverlayUpsertKind::File {
                        data_b64: BASE64.encode(&bytes),
                        mode: Some(*mode),
                        mtime_ns: Some(*mtime_ns),
                    }
                }
                OverlayUpsert::Dir { mode } => GuestOverlayUpsertKind::Dir { mode: Some(*mode) },
                OverlayUpsert::Symlink { target } => GuestOverlayUpsertKind::Symlink {
                    target: target.clone(),
                },
            };
            upserts.push(GuestOverlayUpsert {
                path: path.clone(),
                kind,
            });
        }
        Ok(Self {
            deleted_subtrees,
            upserts,
        })
    }
}

/// Target maximum serialized JSON line size per `GuestRequest::ApplyOverlay` frame
/// (16 MiB, well below `kelson-guest-agent`'s `MAX_FRAME_BYTES = 32 MiB` cap).
pub(crate) const MAX_APPLY_OVERLAY_FRAME_BYTES: usize = 16 * 1024 * 1024;

struct JsonByteCounter(usize);

impl std::io::Write for JsonByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn serialized_json_len<T: serde::Serialize>(val: &T) -> Result<usize> {
    let mut counter = JsonByteCounter(0);
    serde_json::to_writer(&mut counter, val).map_err(|e| {
        KelsonError::Internal(format!("failed to measure ApplyOverlay JSON size: {e}"))
    })?;
    Ok(counter.0)
}

/// Partitions a [`PendingChunkOverlay`] into ordered, size-bounded `GuestRequest::ApplyOverlay`
/// frames, each serializing to at most `max_frame_bytes` bytes (including trailing newline).
///
/// Ordering guarantees:
/// 1. All `deleted_subtrees` precede all `upserts`.
/// 2. All `Dir` upserts precede all `File`/`Symlink` upserts in parent-first `(path.len(), path)` order.
/// 3. Remaining `File`/`Symlink` upserts follow in deterministic `(path.len(), path)` order.
///
/// Fails pre-flight with [`KelsonError::InvalidArgument`] if any single entry alone exceeds
/// `max_frame_bytes`, preventing partial guest mutations and mid-attach vsock disconnects.
pub(crate) fn batch_apply_overlay_requests(
    overlay: &PendingChunkOverlay,
    mount_point: &str,
    uid: Option<u32>,
    gid: Option<u32>,
    max_frame_bytes: usize,
) -> Result<Vec<kelson_guest_agent::protocol::GuestRequest>> {
    use kelson_guest_agent::protocol::{GuestOverlayUpsert, GuestOverlayUpsertKind, GuestRequest};

    if overlay.is_empty() {
        return Ok(Vec::new());
    }

    let empty_envelope = GuestRequest::ApplyOverlay {
        mount_point: Some(mount_point.to_string()),
        deleted_subtrees: Vec::new(),
        upserts: Vec::new(),
        uid,
        gid,
    };
    let base_bytes = serialized_json_len(&empty_envelope)?.saturating_add(1);
    if base_bytes > max_frame_bytes {
        return Err(KelsonError::InvalidArgument(format!(
            "ApplyOverlay envelope ({base_bytes} bytes) exceeds frame budget ({max_frame_bytes} bytes)"
        )));
    }

    let mut dirs: Vec<&GuestOverlayUpsert> = Vec::new();
    let mut non_dirs: Vec<&GuestOverlayUpsert> = Vec::new();
    for u in &overlay.upserts {
        match u.kind {
            GuestOverlayUpsertKind::Dir { .. } => dirs.push(u),
            GuestOverlayUpsertKind::File { .. } | GuestOverlayUpsertKind::Symlink { .. } => {
                non_dirs.push(u);
            }
        }
    }
    dirs.sort_by(|a, b| {
        a.path
            .len()
            .cmp(&b.path.len())
            .then_with(|| a.path.cmp(&b.path))
    });
    non_dirs.sort_by(|a, b| {
        a.path
            .len()
            .cmp(&b.path.len())
            .then_with(|| a.path.cmp(&b.path))
    });

    let mut batches: Vec<GuestRequest> = Vec::new();
    let mut cur_deletes: Vec<String> = Vec::new();
    let mut cur_upserts: Vec<GuestOverlayUpsert> = Vec::new();
    let mut cur_bytes: usize = base_bytes;

    let flush = |batches: &mut Vec<GuestRequest>,
                 cur_deletes: &mut Vec<String>,
                 cur_upserts: &mut Vec<GuestOverlayUpsert>,
                 cur_bytes: &mut usize| {
        if cur_deletes.is_empty() && cur_upserts.is_empty() {
            return;
        }
        batches.push(GuestRequest::ApplyOverlay {
            mount_point: Some(mount_point.to_string()),
            deleted_subtrees: std::mem::take(cur_deletes),
            upserts: std::mem::take(cur_upserts),
            uid,
            gid,
        });
        *cur_bytes = base_bytes;
    };

    for del in &overlay.deleted_subtrees {
        let item_bytes = serialized_json_len(del)?;
        let single_frame = base_bytes.saturating_add(item_bytes);
        if single_frame > max_frame_bytes {
            return Err(KelsonError::InvalidArgument(format!(
                "overlay deleted_subtree entry {del:?} ({single_frame} bytes) exceeds ApplyOverlay frame budget ({max_frame_bytes} bytes)"
            )));
        }
        let added = if cur_deletes.is_empty() {
            item_bytes
        } else {
            item_bytes.saturating_add(1)
        };
        if cur_bytes.saturating_add(added) > max_frame_bytes {
            flush(
                &mut batches,
                &mut cur_deletes,
                &mut cur_upserts,
                &mut cur_bytes,
            );
        }
        let added_after = if cur_deletes.is_empty() {
            item_bytes
        } else {
            item_bytes.saturating_add(1)
        };
        cur_deletes.push(del.clone());
        cur_bytes = cur_bytes.saturating_add(added_after);
    }

    for upsert in dirs.into_iter().chain(non_dirs) {
        let item_bytes = serialized_json_len(upsert)?;
        let single_frame = base_bytes.saturating_add(item_bytes);
        if single_frame > max_frame_bytes {
            return Err(KelsonError::InvalidArgument(format!(
                "overlay entry {:?} ({single_frame} bytes encoded) exceeds ApplyOverlay frame budget ({max_frame_bytes} bytes)",
                upsert.path
            )));
        }
        let added = if cur_upserts.is_empty() {
            item_bytes
        } else {
            item_bytes.saturating_add(1)
        };
        if cur_bytes.saturating_add(added) > max_frame_bytes {
            flush(
                &mut batches,
                &mut cur_deletes,
                &mut cur_upserts,
                &mut cur_bytes,
            );
        }
        let added_after = if cur_upserts.is_empty() {
            item_bytes
        } else {
            item_bytes.saturating_add(1)
        };
        cur_upserts.push(upsert.clone());
        cur_bytes = cur_bytes.saturating_add(added_after);
    }

    flush(
        &mut batches,
        &mut cur_deletes,
        &mut cur_upserts,
        &mut cur_bytes,
    );
    Ok(batches)
}

/// Outcome of [`FirecrackerTieredSession::commit_and_handoff`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CommitTieredResult {
    pub source_manifest: kelson_block::tiered::TieredVolumeManifest,
    pub scratch_manifest: kelson_block::tiered::TieredVolumeManifest,
    pub source_dirty_chunks: usize,
    pub scratch_dirty_chunks: usize,
    pub source_uploaded_bytes: u64,
    pub scratch_uploaded_bytes: u64,
    pub handoff_ms: f64,
    pub commit_ms: f64,
}

/// Outcome of [`FirecrackerTieredSession::checkpoint_to_store`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CheckpointResult {
    pub manifest: crate::checkpoint::VmCheckpointManifest,
    pub mem_stats: crate::checkpoint::MemUploadStats,
    pub source_dirty_chunks: usize,
    pub scratch_dirty_chunks: usize,
    pub checkpoint_ms: f64,
}

/// Computes the deterministic dual-drive template snapshot key from portable content digests
/// (`rootfs_digest`, `kernel_digest`), VM shape, dual volume sizes, and optional CPU template.
pub fn compute_tiered_template_key(
    rootfs_digest: &str,
    kernel_digest: &str,
    vcpu_count: u32,
    mem_size_mib: u32,
    source_size_bytes: u64,
    scratch_size_bytes: u64,
    cpu_template: Option<&str>,
) -> String {
    let cpu_str = cpu_template.map(str::trim).unwrap_or("");
    let payload = format!(
        "kelson-fc-template-tiered|rootfs={rootfs_digest}|kernel={kernel_digest}|vcpu={vcpu_count}|mem={mem_size_mib}|src={source_size_bytes}|scr={scratch_size_bytes}|cpu={cpu_str}"
    );
    let digest = VersionId::from_bytes(payload.as_bytes());
    let short: String = digest.as_str().chars().take(24).collect();
    format!("tpl-tiered-{short}")
}

/// Builds the Firecracker `/machine-config` JSON payload, including `"cpu_template"` only when
/// explicitly configured (`Some(non_empty)`).
pub fn build_dual_machine_config(
    vcpu_count: u32,
    mem_size_mib: u32,
    cpu_template: Option<&str>,
) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "vcpu_count": vcpu_count.max(1),
        "mem_size_mib": mem_size_mib.max(128),
        "smt": false
    });
    if let Some(tpl) = cpu_template.map(str::trim).filter(|s| !s.is_empty())
        && let Some(map) = obj.as_object_mut()
    {
        map.insert("cpu_template".to_string(), serde_json::json!(tpl));
    }
    obj
}

/// Builds the Firecracker `/snapshot/load` `drive_overrides` array wiring BOTH paired tiered drives
/// (`workspace` -> `/dev/ublkb<2*slot>`, `scratch` -> `/dev/ublkb<2*slot+1>`) plus optional
/// `rootfs` override for jailed or cross-host resume paths.
pub fn build_dual_drive_overrides(
    source_dev_api: &str,
    scratch_dev_api: &str,
    rootfs_api: Option<&str>,
) -> Vec<serde_json::Value> {
    let mut overrides = vec![
        serde_json::json!({
            "drive_id": "workspace",
            "path_on_host": source_dev_api
        }),
        serde_json::json!({
            "drive_id": "scratch",
            "path_on_host": scratch_dev_api
        }),
    ];
    if let Some(rootfs) = rootfs_api {
        overrides.push(serde_json::json!({
            "drive_id": "rootfs",
            "path_on_host": rootfs
        }));
    }
    overrides
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::{
        CacheKeyPinGuard, FirecrackerRuntimeConfig, OciTemplateBuilder, compute_template_key,
        current_host_unix_time_ns, evict_template_cache_key_if_unpinned, parse_env_u64,
        pin_template_cache_key, touch_file_mtime,
    };
    use crate::firecracker::{
        configured_max_memory_mib, jailer_instance_dir, spawn_firecracker_with_jailer,
        validate_unix_socket_path_len, validate_vm_resource_limits,
    };
    use crate::local::extract_tree_symlinks;
    use crate::scratch_block::{
        ScratchBlockOutcome, ScratchSnapshotOutcome,
        snapshot_ext4_scratch_to_block_with_state_symlinks_graceful,
        synthesize_ext4_fixed_size_with_scratch,
    };
    use crate::{
        AttachmentHandle, BoxFuture, CommitAttachmentResult, ComputeBackend, EgressProxy,
        EgressProxyConfig, EgressRequestHook, ExecChunk, ExecCommand, ExecDetailedResult,
        ExecResult, ExecSpec, ExecStatus, ExecStream, FirecrackerApiClient, HandoffMetrics,
        StagedReport, VsockHostClient, VsockSession, has_kvm,
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use chrono::Utc;
    use kelson_core::{
        Actor, AttachmentId, BranchName, ComputeSpec, KelsonError, NetworkMode, Provenance, Result,
        SnapshotId, VersionId, WorkspaceId,
    };
    use kelson_fs::{FileTree, WorkspaceStore, normalize_dir_path, replay_ext4_delta_to_tx};
    use kelson_guest_agent::{GuestRequest, GuestResponse};
    use kelson_tx::{MachineCheckpoint, TxStore};
    use serde::{Deserialize, Serialize};
    use serde_json::json;
    use std::collections::{BTreeMap, VecDeque};
    use std::fs::{self, File};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::SocketAddr;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, RwLock};
    use std::time::{Duration, Instant};
    use tokio::net::{TcpStream, UnixListener, UnixStream as AsyncUnixStream};
    use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore, oneshot};
    use tokio::task::{AbortHandle, JoinHandle};

    const VSOCK_PORT: u32 = 5200;
    const EGRESS_VSOCK_PORT: u32 = 5201;
    const VSOCK_MOUNTPOINT: &str = "/run/kelson-fc-vsock";
    pub(crate) const JAILER_API_SOCK_IN_CHROOT: &str = "/run/fc.sock";
    pub(crate) const MAX_VMSTATE_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;
    const GUEST_EGRESS_CA_DIR: &str = "/run/kelson";
    pub(crate) const GUEST_EGRESS_CA_BUNDLE_PATH: &str = "/run/kelson/egress-ca-bundle.pem";
    const BLKFLSBUF: libc::Ioctl = 0x1261;
    const FC_CHECKPOINT_FRAGMENT: &str = "#fc_checkpoint=";
    const MAX_BRIDGE_CONNS: usize = 64;
    const MAX_EXEC_STREAM_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
    const MAX_UBLK_RPC_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
    const DEFAULT_MAX_TEMPLATE_CACHE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
    const DEFAULT_MAX_CHECKPOINTS_PER_WORKSPACE: usize = 8;
    const DEFAULT_MAX_CHECKPOINTS_TOTAL_BYTES: u64 = 32 * 1024 * 1024 * 1024;

    #[derive(Debug, Deserialize)]
    struct UblkCtlResponse {
        status: String,
        #[serde(default)]
        message: Option<String>,
        #[serde(default)]
        dev_path: Option<String>,
        #[serde(default)]
        h2_ms: Option<f64>,
        #[serde(default)]
        stats: Option<serde_json::Value>,
    }

    pub(crate) struct ManagedProc {
        child: Mutex<Option<Child>>,
        label: String,
    }

    impl ManagedProc {
        pub(crate) fn new(child: Child, label: impl Into<String>) -> Self {
            Self {
                child: Mutex::new(Some(child)),
                label: label.into(),
            }
        }

        pub(crate) fn stop_gracefully(&self, timeout: Duration) {
            let Ok(mut guard) = self.child.lock() else {
                return;
            };
            let Some(mut child) = guard.take() else {
                return;
            };
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
            let pid = child.id() as libc::pid_t;
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            let deadline = Instant::now() + timeout;
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            let _ = child.kill();
            let _ = child.wait();
            let _ = &self.label;
        }

        pub(crate) fn kill_now(&self) {
            if let Ok(mut guard) = self.child.lock()
                && let Some(mut child) = guard.take()
            {
                if let Ok(Some(_)) = child.try_wait() {
                    return;
                }
                let _ = child.kill();
                let _ = child.wait();
            }
        }

        fn try_wait(&self) -> Option<std::process::ExitStatus> {
            let Ok(mut guard) = self.child.lock() else {
                return None;
            };
            let status = guard.as_mut().and_then(|c| c.try_wait().ok().flatten());
            if status.is_some() {
                guard.take();
            }
            status
        }
    }

    impl Drop for ManagedProc {
        fn drop(&mut self) {
            if let Ok(mut guard) = self.child.lock()
                && let Some(mut child) = guard.take()
                && let Ok(None) = child.try_wait()
            {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    /// Component-by-component FD-pinned directory validator and creator:
    /// 1. Rejects empty paths, `..` (`Component::ParentDir`), and root-only paths.
    /// 2. Walks forward from `/` (or `.`) using `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`
    ///    so NO intermediate or final symlink can ever be followed.
    /// 3. Validates every existing ancestor directory via `fstat` (`uid == 0 || uid == euid` and
    ///    either `(mode & 0o022) == 0` or a root-owned sticky dir `uid == 0 && S_ISVTX`).
    /// 4. Creates missing segments via `mkdirat(0o700)` + `openat(O_DIRECTORY | O_NOFOLLOW)` +
    ///    `fstat` + `fchmod(0o700)` (never path-based `set_permissions`).
    /// 5. Enforces `uid == euid` and `0o700` via `fchmod` + post-`fstat` on the leaf directory,
    ///    returning its pinned `OwnedFd`.
    pub(crate) fn ensure_secure_work_dir_fd(dir: &Path) -> Result<std::os::fd::OwnedFd> {
        use std::ffi::CString;
        use std::os::fd::{FromRawFd, OwnedFd};
        use std::path::Component;

        if dir.as_os_str().is_empty() {
            return Err(KelsonError::InvalidArgument(
                "work_dir must not be empty".to_string(),
            ));
        }

        let mut is_abs = false;
        let mut normal_comps: Vec<&std::ffi::OsStr> = Vec::new();
        for comp in dir.components() {
            match comp {
                Component::RootDir => {
                    is_abs = true;
                }
                Component::CurDir => {}
                Component::Normal(os) => normal_comps.push(os),
                Component::ParentDir => {
                    return Err(KelsonError::InvalidArgument(format!(
                        "refusing '..' component in work_dir {}",
                        dir.display()
                    )));
                }
                Component::Prefix(_) => {
                    return Err(KelsonError::InvalidArgument(format!(
                        "unsupported path prefix in work_dir {}",
                        dir.display()
                    )));
                }
            }
        }
        if normal_comps.is_empty() {
            return Err(KelsonError::InvalidArgument(format!(
                "refusing root or empty work_dir {}",
                dir.display()
            )));
        }

        let euid = unsafe { libc::geteuid() };
        let fstat_fd = |fd: libc::c_int| -> Result<libc::stat> {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fd, &mut st) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(st)
        };
        let check_ancestor_stat = |st: &libc::stat, label: &str| -> Result<()> {
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                return Err(KelsonError::InvalidArgument(format!(
                    "ancestor {label} of work_dir {} is not a directory",
                    dir.display()
                )));
            }
            let uid = st.st_uid;
            let mode = st.st_mode;
            let owner_ok = uid == 0 || uid == euid;
            let mode_ok = (mode & 0o022) == 0 || (uid == 0 && (mode & libc::S_ISVTX) != 0);
            if !owner_ok || !mode_ok {
                return Err(KelsonError::InvalidArgument(format!(
                    "refusing unsafe ancestor {label} in work_dir {} (uid={uid}, mode={:#o}, expected owner 0 or {euid} with no group/world write or root+sticky)",
                    dir.display(),
                    mode & 0o7777
                )));
            }
            Ok(())
        };

        let anchor_c = if is_abs { c"/" } else { c"." };
        let anchor_raw = unsafe {
            libc::open(
                anchor_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if anchor_raw < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut cur_fd = unsafe { OwnedFd::from_raw_fd(anchor_raw) };
        if !is_abs {
            let st = fstat_fd(cur_fd.as_raw_fd())?;
            check_ancestor_stat(&st, ".")?;
        }

        let open_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        for (idx, comp) in normal_comps.iter().enumerate() {
            let is_last = idx + 1 == normal_comps.len();
            let c_comp = CString::new(comp.as_bytes()).map_err(|_| {
                KelsonError::InvalidArgument(format!(
                    "work_dir {} contains NUL byte",
                    dir.display()
                ))
            })?;
            let comp_label = comp.to_string_lossy();

            let raw = unsafe { libc::openat(cur_fd.as_raw_fd(), c_comp.as_ptr(), open_flags) };
            let (next_fd, actually_created) = if raw >= 0 {
                (unsafe { OwnedFd::from_raw_fd(raw) }, false)
            } else {
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::ENOENT) => {
                        let mk_rc =
                            unsafe { libc::mkdirat(cur_fd.as_raw_fd(), c_comp.as_ptr(), 0o700) };
                        let actually_created = if mk_rc == 0 {
                            true
                        } else {
                            let mk_err = std::io::Error::last_os_error();
                            if mk_err.raw_os_error() != Some(libc::EEXIST) {
                                return Err(mk_err.into());
                            }
                            false
                        };
                        let raw2 = unsafe {
                            libc::openat(cur_fd.as_raw_fd(), c_comp.as_ptr(), open_flags)
                        };
                        if raw2 < 0 {
                            let err2 = std::io::Error::last_os_error();
                            if matches!(err2.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
                                return Err(KelsonError::InvalidArgument(format!(
                                    "refusing symlink or non-directory component {:?} in work_dir {}: {err2}",
                                    comp_label,
                                    dir.display()
                                )));
                            }
                            return Err(err2.into());
                        }
                        (unsafe { OwnedFd::from_raw_fd(raw2) }, actually_created)
                    }
                    Some(libc::ELOOP | libc::ENOTDIR) => {
                        return Err(KelsonError::InvalidArgument(format!(
                            "refusing symlink or non-directory component {:?} in work_dir {}: {err}",
                            comp_label,
                            dir.display()
                        )));
                    }
                    _ => return Err(err.into()),
                }
            };

            let st = fstat_fd(next_fd.as_raw_fd())?;
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                return Err(KelsonError::InvalidArgument(format!(
                    "component {:?} of work_dir {} is not a directory",
                    comp_label,
                    dir.display()
                )));
            }

            if is_last {
                if st.st_uid != euid {
                    return Err(KelsonError::InvalidArgument(format!(
                        "refusing work_dir {} owned by uid {} (expected euid {euid})",
                        dir.display(),
                        st.st_uid
                    )));
                }
                if (st.st_mode & 0o022) != 0 {
                    return Err(KelsonError::InvalidArgument(format!(
                        "refusing group/world-writable work_dir {} (mode={:04o})",
                        dir.display(),
                        st.st_mode & 0o7777
                    )));
                }
                if (st.st_mode & 0o7777) != 0o700
                    && unsafe { libc::fchmod(next_fd.as_raw_fd(), 0o700) } != 0
                {
                    return Err(std::io::Error::last_os_error().into());
                }
                let post = fstat_fd(next_fd.as_raw_fd())?;
                if (post.st_mode & libc::S_IFMT) != libc::S_IFDIR
                    || post.st_uid != euid
                    || (post.st_mode & 0o7777) != 0o700
                {
                    return Err(KelsonError::InvalidArgument(format!(
                        "work_dir {} failed post-fchmod ownership/mode verification",
                        dir.display()
                    )));
                }
            } else if actually_created {
                // Missing intermediate segment created by us: verify owner == euid and no
                // group/world-write bits, and normalize exact mode to 0o700 (clearing SGID/etc.).
                if st.st_uid != euid {
                    return Err(KelsonError::InvalidArgument(format!(
                        "created ancestor {:?} in work_dir {} is owned by uid {} (expected euid {euid})",
                        comp_label,
                        dir.display(),
                        st.st_uid
                    )));
                }
                if (st.st_mode & 0o022) != 0 {
                    return Err(KelsonError::InvalidArgument(format!(
                        "refusing group/world-writable ancestor {:?} in work_dir {} (mode={:04o})",
                        comp_label,
                        dir.display(),
                        st.st_mode & 0o7777
                    )));
                }
                if (st.st_mode & 0o7777) != 0o700
                    && unsafe { libc::fchmod(next_fd.as_raw_fd(), 0o700) } != 0
                {
                    return Err(std::io::Error::last_os_error().into());
                }
                let post = fstat_fd(next_fd.as_raw_fd())?;
                if post.st_uid != euid || (post.st_mode & 0o7777) != 0o700 {
                    return Err(KelsonError::InvalidArgument(format!(
                        "created ancestor {:?} in work_dir {} failed post-fchmod verification",
                        comp_label,
                        dir.display()
                    )));
                }
            } else {
                check_ancestor_stat(&st, &comp_label)?;
            }

            cur_fd = next_fd;
        }

        Ok(cur_fd)
    }

    /// Validates that `dir` (and every ancestor component) is a non-symlink trusted directory and
    /// enforces `uid == euid` + `0o700` on `dir` via FD-pinned syscalls.
    pub(crate) fn ensure_secure_work_dir(dir: &Path) -> Result<()> {
        let _ = ensure_secure_work_dir_fd(dir)?;
        Ok(())
    }

    /// Validates that a block device path reported by `kelson-ublkd` strictly matches
    /// `^/dev/ublkb[0-9]+$`.
    pub(crate) fn validate_ublk_dev_path(dev_path: &str) -> Result<()> {
        let Some(suffix) = dev_path.strip_prefix("/dev/ublkb") else {
            return Err(KelsonError::InvalidArgument(format!(
                "invalid ublk device path {dev_path:?}: expected /dev/ublkb<digits>"
            )));
        };
        if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
            return Err(KelsonError::InvalidArgument(format!(
                "invalid ublk device path {dev_path:?}: expected /dev/ublkb<digits>"
            )));
        }
        Ok(())
    }

    /// Opens `target_dir` without following symlinks. When `anchor_root` is `Some(root)`, opens
    /// `root` first and traverses every relative component down to `target_dir` using
    /// `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` so a compromised jailed VMM
    /// cannot swap any intermediate directory inside its chroot with a symlink.
    pub(crate) fn open_dir_nosymlink_under(
        anchor_root: Option<&Path>,
        target_dir: &Path,
    ) -> Result<std::os::fd::OwnedFd> {
        use std::ffi::CString;
        use std::os::fd::FromRawFd;

        let open_one = |path: &Path| -> Result<std::os::fd::OwnedFd> {
            let c_path = CString::new(path.as_os_str().as_bytes())
                .map_err(|_| KelsonError::InvalidArgument("path contains NUL".to_string()))?;
            let fd = unsafe {
                libc::open(
                    c_path.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                let err = std::io::Error::last_os_error();
                return Err(KelsonError::InvalidArgument(format!(
                    "failed to open non-symlink directory {}: {err}",
                    path.display()
                )));
            }
            Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
        };

        let Some(root) = anchor_root else {
            return open_one(target_dir);
        };
        let rel = target_dir.strip_prefix(root).map_err(|_| {
            KelsonError::InvalidArgument(format!(
                "target dir {} is not inside chroot root {}",
                target_dir.display(),
                root.display()
            ))
        })?;
        let mut cur_fd = open_one(root)?;
        for comp in rel.components() {
            match comp {
                std::path::Component::CurDir => {}
                std::path::Component::Normal(os) => {
                    let c_comp = CString::new(os.as_bytes()).map_err(|_| {
                        KelsonError::InvalidArgument("path component contains NUL".to_string())
                    })?;
                    let next = unsafe {
                        libc::openat(
                            cur_fd.as_raw_fd(),
                            c_comp.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if next < 0 {
                        let err = std::io::Error::last_os_error();
                        return Err(KelsonError::InvalidArgument(format!(
                            "refusing symlink or non-directory component {:?} under {}: {err}",
                            os,
                            root.display()
                        )));
                    }
                    cur_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(next) };
                }
                _ => {
                    return Err(KelsonError::InvalidArgument(format!(
                        "unsafe path component in {}",
                        target_dir.display()
                    )));
                }
            }
        }
        Ok(cur_fd)
    }

    fn invalidate_host_block_dev(dev_path: &str) -> Result<()> {
        let f = File::open(dev_path).map_err(|e| {
            KelsonError::ExternalTool(format!("open {dev_path} for BLKFLSBUF failed: {e}"))
        })?;
        let rc = unsafe { libc::ioctl(f.as_raw_fd(), BLKFLSBUF) };
        if rc < 0 {
            return Err(KelsonError::ExternalTool(format!(
                "host ioctl(BLKFLSBUF) failed on {dev_path}: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    /// Removes the ephemeral per-attachment `vol-store` directory (plus any legacy shared-store
    /// `h/<vol_id>` / `m/<vol_id>` metadata entries) so host disk never leaks across attachments.
    pub(crate) fn cleanup_attachment_vol_store(
        att_vol_store: &Path,
        shared_vol_store: &Path,
        vol_id: &str,
    ) {
        if att_vol_store != shared_vol_store && att_vol_store.exists() {
            let _ = fs::remove_dir_all(att_vol_store);
        }
        let legacy_head = shared_vol_store.join("h").join(vol_id);
        if legacy_head.exists() {
            let _ = fs::remove_file(&legacy_head);
        }
        let legacy_manifests = shared_vol_store.join("m").join(vol_id);
        if legacy_manifests.exists() {
            let _ = fs::remove_dir_all(&legacy_manifests);
        }
    }

    /// Host-side Unix domain socket listener bridging Firecracker guest-initiated vsock connections
    /// (`{vsock_dir}/v.sock_5201`, triggered when guest connects to `AF_VSOCK` CID 2 port 5201)
    /// directly into the attachment's loopback `EgressProxy` / `FullEgressProxy` TCP socket.
    pub(crate) struct VsockEgressBridge {
        uds_path: PathBuf,
        chroot_root: Option<PathBuf>,
        shutdown_tx: Option<oneshot::Sender<()>>,
        task: Option<JoinHandle<()>>,
    }

    impl VsockEgressBridge {
        #[cfg(test)]
        pub(crate) async fn start(
            uds_path: PathBuf,
            upstream_tcp: SocketAddr,
            jailer_uid_gid: Option<(u32, u32)>,
        ) -> Result<Self> {
            Self::start_with_staging(uds_path, upstream_tcp, jailer_uid_gid, None, None).await
        }

        /// Binds, `chmod`s, and `chown`s the egress UDS inside a host-owned `0o700` staging
        /// directory (`<staging_parent>/.eg/<pid>-<seq>`) outside the chroot, then atomically
        /// `renameat`s it into the `O_DIRECTORY | O_NOFOLLOW`-verified target directory so a
        /// compromised jailed VMM can never trick host root into `chmod`/`chown`ing an arbitrary
        /// symlinked host file.
        pub(crate) async fn start_with_staging(
            uds_path: PathBuf,
            upstream_tcp: SocketAddr,
            jailer_uid_gid: Option<(u32, u32)>,
            staging_parent: Option<&Path>,
            chroot_root: Option<&Path>,
        ) -> Result<Self> {
            use std::ffi::CString;

            static EGRESS_STAGE_SEQ: AtomicUsize = AtomicUsize::new(1);

            let target_dir = uds_path.parent().ok_or_else(|| {
                KelsonError::InvalidArgument(format!(
                    "vsock egress UDS path {} missing parent directory",
                    uds_path.display()
                ))
            })?;
            let target_name = uds_path.file_name().ok_or_else(|| {
                KelsonError::InvalidArgument(format!(
                    "vsock egress UDS path {} missing file name",
                    uds_path.display()
                ))
            })?;
            let c_target_name = CString::new(target_name.as_bytes()).map_err(|_| {
                KelsonError::InvalidArgument("vsock egress UDS filename contains NUL".into())
            })?;

            if chroot_root.is_none() && jailer_uid_gid.is_none() && !target_dir.exists() {
                ensure_secure_work_dir(target_dir)?;
            }
            let target_dir_fd = open_dir_nosymlink_under(chroot_root, target_dir)?;

            // Stage in a host-owned `0o700` directory on the same filesystem (under `<chroot_base>/.eg`
            // for jailed VMs, keeping the bind socket path short for Linux's 108-byte `sun_path` limit).
            let stage_base = staging_parent.unwrap_or(target_dir);
            let stage_dir = stage_base.join(".eg");
            let stage_dir_fd = ensure_secure_work_dir_fd(&stage_dir)?;
            let seq = EGRESS_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
            let stage_name = format!("{}-{seq}", std::process::id());
            let c_stage_name = CString::new(stage_name.as_str()).map_err(|_| {
                KelsonError::InvalidArgument("staged vsock UDS name contains NUL".into())
            })?;
            let staged_sock = stage_dir.join(&stage_name);
            validate_unix_socket_path_len("staged host vsock egress UDS", &staged_sock)?;
            unsafe {
                let _ = libc::unlinkat(stage_dir_fd.as_raw_fd(), c_stage_name.as_ptr(), 0);
            }

            let listener = UnixListener::bind(&staged_sock).map_err(|e| {
                KelsonError::ExternalTool(format!(
                    "failed to bind staged host vsock egress UDS {}: {e}",
                    staged_sock.display()
                ))
            })?;

            if let Some((uid, gid)) = jailer_uid_gid {
                unsafe {
                    let _ =
                        libc::fchmodat(stage_dir_fd.as_raw_fd(), c_stage_name.as_ptr(), 0o660, 0);
                    let _ = libc::fchownat(
                        stage_dir_fd.as_raw_fd(),
                        c_stage_name.as_ptr(),
                        uid,
                        gid,
                        libc::AT_SYMLINK_NOFOLLOW,
                    );
                }
            } else {
                unsafe {
                    let _ =
                        libc::fchmodat(stage_dir_fd.as_raw_fd(), c_stage_name.as_ptr(), 0o600, 0);
                }
            }

            let rc = unsafe {
                libc::renameat(
                    stage_dir_fd.as_raw_fd(),
                    c_stage_name.as_ptr(),
                    target_dir_fd.as_raw_fd(),
                    c_target_name.as_ptr(),
                )
            };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                unsafe {
                    let _ = libc::unlinkat(stage_dir_fd.as_raw_fd(), c_stage_name.as_ptr(), 0);
                }
                return Err(KelsonError::ExternalTool(format!(
                    "atomic renameat of host vsock egress UDS into {} failed: {err}",
                    uds_path.display()
                )));
            }

            let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
            let sem = Arc::new(Semaphore::new(MAX_BRIDGE_CONNS));

            let task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => break,
                        accepted = listener.accept() => {
                            let mut guest_stream: AsyncUnixStream = match accepted {
                                Ok((s, _)) => s,
                                Err(_) => {
                                    tokio::time::sleep(Duration::from_millis(10)).await;
                                    continue;
                                }
                            };
                            let Ok(permit) = sem.clone().try_acquire_owned() else {
                                drop(guest_stream);
                                continue;
                            };
                            tokio::spawn(async move {
                                let _permit = permit;
                                let Ok(Ok(mut proxy_stream)) = tokio::time::timeout(
                                    Duration::from_secs(10),
                                    TcpStream::connect(upstream_tcp),
                                ).await else {
                                    return;
                                };
                                let _ = tokio::io::copy_bidirectional(
                                    &mut guest_stream,
                                    &mut proxy_stream,
                                )
                                .await;
                            });
                        }
                    }
                }
            });

            Ok(Self {
                uds_path,
                chroot_root: chroot_root.map(Path::to_path_buf),
                shutdown_tx: Some(shutdown_tx),
                task: Some(task),
            })
        }
    }

    impl Drop for VsockEgressBridge {
        fn drop(&mut self) {
            if let Some(tx) = self.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(task) = self.task.take() {
                task.abort();
            }
            if let (Some(parent), Some(name)) = (self.uds_path.parent(), self.uds_path.file_name())
                && let Ok(dir_fd) = open_dir_nosymlink_under(self.chroot_root.as_deref(), parent)
                && let Ok(c_name) = std::ffi::CString::new(name.as_bytes())
            {
                unsafe {
                    let _ = libc::unlinkat(dir_fd.as_raw_fd(), c_name.as_ptr(), 0);
                }
            }
        }
    }

    /// Lightweight SSRF-safe full-egress HTTP/HTTPS `CONNECT` proxy used for `NetworkMode::Full`
    /// over Firecracker's vsock tunnel (allows public internet hosts while blocking loopback,
    /// RFC1918, cloud metadata `169.254.169.254`, and IPv6 ULA/mapped ranges), with full
    /// [`EgressRequestHook`] support (both plain HTTP `upgrade_tls` and `CONNECT` TLS interception),
    /// IPv6 `Host:` bracketing, and strict CRLF header rejection.
    pub(crate) struct FullEgressProxy {
        inner: EgressProxy,
    }

    impl FullEgressProxy {
        #[cfg(test)]
        pub(crate) async fn start(
            bind_addr: SocketAddr,
            basic_auth_b64: Option<String>,
        ) -> Result<Self> {
            Self::start_with_hook(
                bind_addr,
                basic_auth_b64,
                EgressProxyConfig::default(),
                None,
                None,
            )
            .await
        }

        pub(crate) async fn start_with_hook(
            bind_addr: SocketAddr,
            basic_auth_b64: Option<String>,
            config: EgressProxyConfig,
            hook: Option<Arc<dyn EgressRequestHook>>,
            hook_context: Option<String>,
        ) -> Result<Self> {
            let inner = EgressProxy::start_unrestricted_with_hook(
                bind_addr,
                basic_auth_b64,
                config,
                hook,
                hook_context,
            )
            .await?;
            Ok(Self { inner })
        }

        pub(crate) fn local_addr(&self) -> SocketAddr {
            self.inner.local_addr()
        }

        pub(crate) fn set_request_hook(&self, hook: Option<Arc<dyn EgressRequestHook>>) {
            self.inner.set_request_hook(hook);
        }
    }

    enum FcEgressBackend {
        Allowlist(EgressProxy),
        Full(FullEgressProxy),
    }

    impl FcEgressBackend {
        fn local_addr(&self) -> SocketAddr {
            match self {
                Self::Allowlist(p) => p.local_addr(),
                Self::Full(p) => p.local_addr(),
            }
        }

        fn set_request_hook(&self, hook: Option<Arc<dyn EgressRequestHook>>) {
            match self {
                Self::Allowlist(p) => p.set_request_hook(hook),
                Self::Full(p) => p.set_request_hook(hook),
            }
        }
    }

    struct ActiveEgress {
        backend: FcEgressBackend,
        _bridge: VsockEgressBridge,
        proxy_url: String,
        ca_bundle_path: Option<String>,
    }

    pub(crate) fn build_ublkd_args(
        cfg: &FirecrackerRuntimeConfig,
        control_sock: &Path,
        ready_file: &Path,
    ) -> Vec<std::ffi::OsString> {
        let mut args: Vec<std::ffi::OsString> = vec![
            "--mount".into(),
            "--propagation".into(),
            "private".into(),
            cfg.ublkd_bin.clone().into_os_string(),
            "--control-sock".into(),
            control_sock.as_os_str().to_os_string(),
            "--slots".into(),
            cfg.slots.max(1).to_string().into(),
            "--slot-size-bytes".into(),
            cfg.vol_size_bytes.to_string().into(),
            "--prefetch-bytes".into(),
            cfg.prefetch_bytes.to_string().into(),
            "--ready-file".into(),
            ready_file.as_os_str().to_os_string(),
        ];
        if let Some(max_dirty) = cfg.max_dirty_bytes {
            args.push("--max-dirty-bytes".into());
            args.push(max_dirty.to_string().into());
        }
        args
    }

    pub(crate) struct UblkPoolInner {
        proc: ManagedProc,
        control_sock: PathBuf,
        slot_devs: Vec<String>,
        rpc_lock: Mutex<()>,
    }

    impl UblkPoolInner {
        #[cfg(test)]
        pub(crate) fn new_for_test(control_sock: PathBuf) -> Self {
            let child = Command::new("true")
                .spawn()
                .expect("spawn true for UblkPoolInner::new_for_test");
            Self {
                proc: ManagedProc::new(child, "ublkd-test"),
                control_sock,
                slot_devs: Vec::new(),
                rpc_lock: Mutex::new(()),
            }
        }

        fn start(cfg: &FirecrackerRuntimeConfig) -> Result<Self> {
            use std::os::unix::fs::OpenOptionsExt;

            let control_sock = cfg.work_dir.join("ublkd.sock");
            crate::ublk_tiered::validate_ublkd_control_sock_path("ublkd control", &control_sock)?;
            ensure_secure_work_dir(&cfg.work_dir)?;
            let ready_file = cfg.work_dir.join("ublkd.ready");
            let log_path = cfg.work_dir.join("ublkd.log");
            let _ = fs::remove_file(&control_sock);
            let _ = fs::remove_file(&ready_file);
            let _ = fs::remove_file(&log_path);

            let log_file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&log_path)?;
            let log_err = log_file.try_clone()?;

            let ublkd_args = build_ublkd_args(cfg, &control_sock, &ready_file);
            let child = Command::new("unshare")
                .args(&ublkd_args)
                .stdout(Stdio::from(log_file))
                .stderr(Stdio::from(log_err))
                .spawn()
                .map_err(|e| {
                    KelsonError::ExternalTool(format!("failed to spawn kelson-ublkd: {e}"))
                })?;
            let proc = ManagedProc::new(child, "kelson-ublkd");

            let deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < deadline {
                if ready_file.exists() && control_sock.exists() {
                    let raw = fs::read_to_string(&ready_file)?;
                    let slots: Vec<String> = serde_json::from_str(&raw)?;
                    if slots.len() == cfg.slots.max(1) {
                        for dev in &slots {
                            validate_ublk_dev_path(dev)?;
                        }
                        if slots.iter().all(|p| Path::new(p).exists()) {
                            return Ok(Self {
                                proc,
                                control_sock,
                                slot_devs: slots,
                                rpc_lock: Mutex::new(()),
                            });
                        }
                    }
                }
                if let Some(status) = proc.try_wait() {
                    let logs = fs::read_to_string(&log_path).unwrap_or_default();
                    return Err(KelsonError::ExternalTool(format!(
                        "kelson-ublkd exited early with {status}:\n{logs}"
                    )));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            let logs = fs::read_to_string(&log_path).unwrap_or_default();
            Err(KelsonError::ExternalTool(format!(
                "kelson-ublkd timed out waiting for ready file:\n{logs}"
            )))
        }

        fn rpc(&self, payload: serde_json::Value) -> Result<UblkCtlResponse> {
            let _guard = self
                .rpc_lock
                .lock()
                .map_err(|_| KelsonError::Internal("ublkd rpc mutex poisoned".to_string()))?;
            let mut stream = UnixStream::connect(&self.control_sock).map_err(|e| {
                KelsonError::ExternalTool(format!(
                    "connect ublkd control sock {} failed: {e}",
                    self.control_sock.display()
                ))
            })?;
            let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
            let mut encoded = serde_json::to_vec(&payload)?;
            encoded.push(b'\n');
            stream.write_all(&encoded)?;
            stream.flush()?;

            let mut line = String::new();
            let mut reader = BufReader::new(stream.take(MAX_UBLK_RPC_RESPONSE_BYTES));
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                return Err(KelsonError::ExternalTool(
                    "ublkd control socket returned EOF".to_string(),
                ));
            }
            if line.len() as u64 >= MAX_UBLK_RPC_RESPONSE_BYTES && !line.ends_with('\n') {
                return Err(KelsonError::ExternalTool(format!(
                    "ublkd control response exceeded {MAX_UBLK_RPC_RESPONSE_BYTES} byte limit"
                )));
            }
            let resp: UblkCtlResponse = serde_json::from_str(&line)?;
            if resp.status != "ok" {
                return Err(KelsonError::ExternalTool(format!(
                    "ublkd RPC failed: {}",
                    resp.message.unwrap_or_else(|| "unknown error".to_string())
                )));
            }
            Ok(resp)
        }

        pub(crate) fn bind_and_invalidate(
            &self,
            slot: usize,
            image: &Path,
            vol_store: &Path,
            vol_id: &str,
        ) -> Result<String> {
            fs::create_dir_all(vol_store)?;
            let resp = self.rpc(json!({
                "op": "bind",
                "slot": slot,
                "image": image,
                "vol_store": vol_store,
                "vol_id": vol_id,
            }))?;
            let dev_path = resp.dev_path.ok_or_else(|| {
                KelsonError::ExternalTool("bind response missing dev_path".to_string())
            })?;
            invalidate_host_block_dev(&dev_path)?;
            Ok(dev_path)
        }

        fn flush(&self, slot: usize) -> Result<()> {
            let _ = self.rpc(json!({ "op": "flush", "slot": slot }))?;
            Ok(())
        }

        fn commit_cow(&self, slot: usize) -> Result<f64> {
            let resp = self.rpc(json!({ "op": "commit_cow", "slot": slot }))?;
            Ok(resp.h2_ms.unwrap_or(0.0))
        }

        fn unbind(&self, slot: usize, flush_dirty: bool) -> Result<()> {
            let _ = self.rpc(json!({
                "op": "unbind",
                "slot": slot,
                "flush_dirty": flush_dirty,
            }))?;
            Ok(())
        }

        fn invalidate_and_unbind(&self, slot: usize, flush_dirty: bool) -> Result<()> {
            if let Some(dev_path) = self.slot_devs.get(slot) {
                let _ = invalidate_host_block_dev(dev_path);
            }
            self.unbind(slot, flush_dirty)
        }

        fn slot_writes(&self, slot: usize) -> Result<u64> {
            let resp = self.rpc(json!({ "op": "stats", "slot": slot }))?;
            Ok(resp
                .stats
                .and_then(|s| s.get("writes").and_then(|v| v.as_u64()))
                .unwrap_or(0))
        }
    }

    impl Drop for UblkPoolInner {
        fn drop(&mut self) {
            let _ = self.rpc(json!({ "op": "shutdown" }));
            self.proc.stop_gracefully(Duration::from_secs(3));
        }
    }

    pub(crate) struct FcVmInstance {
        proc: Arc<ManagedProc>,
        api: FirecrackerApiClient,
        vsock_dir: PathBuf,
        vm_dir: PathBuf,
        log_path: PathBuf,
        chroot_root: Option<PathBuf>,
        jailer_instance_dir: Option<PathBuf>,
        egress_staging_base: PathBuf,
        jailer_uid_gid: Option<(u32, u32)>,
    }

    /// Stages a host file into `<chroot_root>/assets/<alias>`:
    /// - When `writable == false`: hard-links (falling back to copy) and sets `0o444`,
    ///   NEVER calling `chown` to `jailer_uid_gid` so a compromised jailed VMM cannot `chmod`
    ///   or overwrite shared host assets (`vmlinux`, `rootfs.ext4`, template snapshots).
    /// - When `writable == true`: ALWAYS copies (never hard-links) to an isolated inode, sets
    ///   `0o600`, and `chown`s to `jailer_uid_gid`.
    pub(crate) fn stage_file_into_chroot_dir(
        chroot_root: &Path,
        jailer_uid_gid: Option<(u32, u32)>,
        host_path: &Path,
        alias: &str,
        writable: bool,
    ) -> Result<String> {
        let assets_dir = chroot_root.join("assets");
        fs::create_dir_all(&assets_dir)?;
        let dest = assets_dir.join(alias);
        if fs::symlink_metadata(&dest).is_ok() {
            let _ = fs::remove_file(&dest);
        }
        if writable {
            fs::copy(host_path, &dest)?;
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));
            if let Some((uid, gid)) = jailer_uid_gid
                && let Ok(c_path) = std::ffi::CString::new(dest.as_os_str().as_bytes())
            {
                unsafe {
                    let _ = libc::lchown(c_path.as_ptr(), uid, gid);
                }
            }
        } else {
            if fs::hard_link(host_path, &dest).is_err() {
                fs::copy(host_path, &dest)?;
            }
            // Keep host/root ownership on read-only hardlinked assets and grant 0o444 read-only access.
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o444));
        }
        Ok(format!("/assets/{alias}"))
    }

    /// Stages a private read-only VM file (such as checkpoint `restore.mem` or `restore.vmstate`)
    /// into `<chroot_root>/assets/<alias>` with mode `0o440` and group `jailer_gid` (retaining
    /// host/root owner so the jailed VMM cannot `chmod`/overwrite it and NO other local user can
    /// read guest RAM). When `isolate_inode == true`, copies to a fresh inode instead of
    /// hard-linking so shared host checkpoint/template files never have their mode/group mutated.
    pub(crate) fn stage_private_ro_file_into_chroot_dir(
        chroot_root: &Path,
        jailer_uid_gid: Option<(u32, u32)>,
        host_path: &Path,
        alias: &str,
        isolate_inode: bool,
    ) -> Result<String> {
        let assets_dir = chroot_root.join("assets");
        fs::create_dir_all(&assets_dir)?;
        let dest = assets_dir.join(alias);
        if fs::symlink_metadata(&dest).is_ok() {
            let _ = fs::remove_file(&dest);
        }
        if isolate_inode || fs::hard_link(host_path, &dest).is_err() {
            fs::copy(host_path, &dest)?;
        }
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o440))?;
        if let Some((_uid, gid)) = jailer_uid_gid
            && let Ok(c_path) = std::ffi::CString::new(dest.as_os_str().as_bytes())
        {
            let rc = unsafe { libc::lchown(c_path.as_ptr(), libc::uid_t::MAX, gid) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if unsafe { libc::geteuid() } == 0 {
                    return Err(KelsonError::ExternalTool(format!(
                        "lchown group {gid} on private chroot asset {} failed: {err}",
                        dest.display()
                    )));
                }
            }
        }
        Ok(format!("/assets/{alias}"))
    }

    impl FcVmInstance {
        fn vsock_path(&self) -> PathBuf {
            self.vsock_dir.join("v.sock")
        }

        fn egress_vsock_uds_path(&self) -> PathBuf {
            self.vsock_dir.join(format!("v.sock_{EGRESS_VSOCK_PORT}"))
        }

        fn dump_log(&self) -> String {
            fs::read_to_string(&self.log_path).unwrap_or_default()
        }

        fn stage_file_into_chroot(
            &self,
            host_path: &Path,
            alias: &str,
            writable: bool,
        ) -> Result<String> {
            let Some(ref chroot_root) = self.chroot_root else {
                return Ok(host_path.display().to_string());
            };
            stage_file_into_chroot_dir(chroot_root, self.jailer_uid_gid, host_path, alias, writable)
        }

        fn stage_private_ro_file_into_chroot(
            &self,
            host_path: &Path,
            alias: &str,
            isolate_inode: bool,
        ) -> Result<String> {
            let Some(ref chroot_root) = self.chroot_root else {
                return Ok(host_path.display().to_string());
            };
            stage_private_ro_file_into_chroot_dir(
                chroot_root,
                self.jailer_uid_gid,
                host_path,
                alias,
                isolate_inode,
            )
        }

        fn stage_block_device_into_chroot(&self, host_dev: &Path, alias: &str) -> Result<String> {
            let Some(ref chroot_root) = self.chroot_root else {
                return Ok(host_dev.display().to_string());
            };
            let dest = chroot_root.join("dev").join(alias);
            if dest.exists() {
                let _ = fs::remove_file(&dest);
            }
            let md = fs::metadata(host_dev)?;
            let rdev = md.rdev();
            let c_dest = std::ffi::CString::new(dest.as_os_str().as_bytes())
                .map_err(|_| KelsonError::InvalidArgument("invalid chroot device path".into()))?;
            let rc = unsafe { libc::mknod(c_dest.as_ptr(), libc::S_IFBLK | 0o600, rdev) };
            if rc != 0 {
                return Err(KelsonError::ExternalTool(format!(
                    "mknod {} for jailed block device failed: {}",
                    dest.display(),
                    std::io::Error::last_os_error()
                )));
            }
            if let Some((uid, gid)) = self.jailer_uid_gid {
                unsafe {
                    let _ = libc::chown(c_dest.as_ptr(), uid, gid);
                }
            }
            Ok(format!("/dev/{alias}"))
        }

        fn snapshot_output_paths(&self, host_dest: &Path, alias: &str) -> (String, PathBuf) {
            match self.chroot_root {
                Some(ref chroot_root) => (
                    format!("/snapshots/{alias}"),
                    chroot_root.join("snapshots").join(alias),
                ),
                None => (host_dest.display().to_string(), host_dest.to_path_buf()),
            }
        }

        fn cleanup_dirs(&self) {
            let _ = fs::remove_dir_all(&self.vm_dir);
            if let Some(ref jailer_dir) = self.jailer_instance_dir {
                let _ = fs::remove_dir_all(jailer_dir);
            }
        }

        /// Stages snapshot, rootfs, and workspace block device paths into the VM's chroot (when
        /// jailed) or uses host paths directly (when unjailed), and submits `PUT /snapshot/load`
        /// with BOTH `"workspace"` and `"rootfs"` in `drive_overrides` unconditionally so templates
        /// and checkpoints created in jailed mode (`/assets/rootfs.ext4`) also load cleanly when
        /// running unjailed.
        pub(crate) async fn load_single_drive_snapshot(
            &self,
            snap_vmstate: &Path,
            snap_mem: &Path,
            is_private_checkpoint: bool,
            rootfs_path: &Path,
            dev_path: &Path,
        ) -> Result<()> {
            let (snap_api, mem_api) = if is_private_checkpoint {
                (
                    self.stage_private_ro_file_into_chroot(snap_vmstate, "restore.vmstate", true)?,
                    self.stage_private_ro_file_into_chroot(snap_mem, "restore.mem", true)?,
                )
            } else {
                (
                    self.stage_file_into_chroot(snap_vmstate, "restore.vmstate", false)?,
                    self.stage_file_into_chroot(snap_mem, "restore.mem", false)?,
                )
            };
            let rootfs_api = self.stage_file_into_chroot(rootfs_path, "rootfs.ext4", false)?;
            let ws_dev_api = self.stage_block_device_into_chroot(dev_path, "workspace")?;
            let drive_overrides = vec![
                json!({
                    "drive_id": "workspace",
                    "path_on_host": ws_dev_api
                }),
                json!({
                    "drive_id": "rootfs",
                    "path_on_host": rootfs_api
                }),
            ];
            self.api
                .put_json(
                    "/snapshot/load",
                    &json!({
                        "snapshot_path": snap_api,
                        "mem_backend": {
                            "backend_path": mem_api,
                            "backend_type": "File"
                        },
                        "resume_vm": true,
                        "drive_overrides": drive_overrides
                    }),
                )
                .await
                .map_err(|e| {
                    KelsonError::ExternalTool(format!(
                        "snapshot/load failed: {e}\n{}",
                        self.dump_log()
                    ))
                })?;
            Ok(())
        }

        #[cfg(test)]
        pub(crate) fn new_mock_unjailed_for_test(api_sock: PathBuf, vm_dir: PathBuf) -> Self {
            let child = std::process::Command::new("true")
                .spawn()
                .expect("spawn true for mock fc proc");
            Self {
                proc: Arc::new(ManagedProc::new(child, "fc-mock-unjailed")),
                api: FirecrackerApiClient::new(api_sock),
                vsock_dir: vm_dir.clone(),
                vm_dir: vm_dir.clone(),
                log_path: vm_dir.join("fc.log"),
                chroot_root: None,
                jailer_instance_dir: None,
                egress_staging_base: vm_dir,
                jailer_uid_gid: None,
            }
        }
    }

    /// Compacts any VM tag (template key, attachment UUID, resume UUID) into a fixed 18-byte
    /// jailer ID (`v-<16 lowercase hex>` from BLAKE3) so jailed host UDS paths stay well under
    /// Linux's 108-byte `sockaddr_un.sun_path` limit.
    pub(crate) fn compact_jailer_id(tag: &str) -> String {
        let hash = blake3::hash(tag.as_bytes());
        let hex = hash.to_hex();
        format!("v-{}", &hex.as_str()[..16])
    }

    /// Computes all host-bound/connected UDS paths for a jailed Firecracker VM:
    /// `(jailer_id, host_api_sock, host_vsock_sock, egress_staged_sock_sample)`.
    pub(crate) fn compute_jailed_vm_uds_paths(
        jailer: &crate::firecracker::JailerConfig,
        fc_bin: &Path,
        tag: &str,
    ) -> (String, PathBuf, PathBuf, PathBuf) {
        let jailer_id = compact_jailer_id(tag);
        let chroot_root = jailer_instance_dir(&jailer.chroot_base, fc_bin, &jailer_id).join("root");
        let host_api_sock = chroot_root.join(JAILER_API_SOCK_IN_CHROOT.trim_start_matches('/'));
        let host_vsock_sock = chroot_root
            .join(VSOCK_MOUNTPOINT.trim_start_matches('/'))
            .join("v.sock");
        let egress_staged_sock = jailer
            .chroot_base
            .join(".eg")
            .join(format!("{}-999999", std::process::id()));
        (
            jailer_id,
            host_api_sock,
            host_vsock_sock,
            egress_staged_sock,
        )
    }

    /// Computes all host-bound/connected UDS paths for an unjailed Firecracker VM:
    /// `(compact_id, api_sock, vsock_sock, egress_staged_sock_sample)`.
    pub(crate) fn compute_unjailed_vm_uds_paths(
        parent_dir: &Path,
        tag: &str,
    ) -> (String, PathBuf, PathBuf, PathBuf) {
        let compact_id = compact_jailer_id(tag);
        let vm_dir = parent_dir.join(&compact_id);
        let api_sock = vm_dir.join("api.sock");
        let vsock_sock = vm_dir.join("vsock").join("v.sock");
        let egress_staged_sock = parent_dir
            .join(".eg")
            .join(format!("{}-999999", std::process::id()));
        (compact_id, api_sock, vsock_sock, egress_staged_sock)
    }

    async fn spawn_firecracker_vm(
        cfg: &FirecrackerRuntimeConfig,
        parent_dir: &Path,
        tag: &str,
        slot_offset: usize,
    ) -> Result<FcVmInstance> {
        let compact_id = compact_jailer_id(tag);
        let vm_dir = parent_dir.join(&compact_id);
        let log_path = vm_dir.join("fc.log");

        // Pre-validate all host UDS paths strictly `< 108` bytes BEFORE creating dirs or spawning.
        let jailer_opt = cfg.jailer_config_for_slot(slot_offset);
        if let Some(ref jailer) = jailer_opt {
            let (_id, host_api_sock, host_vsock_sock, egress_staged_sock) =
                compute_jailed_vm_uds_paths(jailer, &cfg.firecracker_bin, tag);
            validate_unix_socket_path_len("jailed firecracker API", &host_api_sock)?;
            validate_unix_socket_path_len("jailed firecracker vsock", &host_vsock_sock)?;
            validate_unix_socket_path_len(
                "jailed firecracker egress staging",
                &egress_staged_sock,
            )?;
        } else {
            let (_id, api_sock, vsock_sock, egress_staged_sock) =
                compute_unjailed_vm_uds_paths(parent_dir, tag);
            validate_unix_socket_path_len("firecracker API", &api_sock)?;
            validate_unix_socket_path_len("firecracker vsock", &vsock_sock)?;
            validate_unix_socket_path_len("firecracker egress staging", &egress_staged_sock)?;
        }

        fs::create_dir_all(&vm_dir)?;
        let _ = fs::set_permissions(&vm_dir, fs::Permissions::from_mode(0o700));

        let inst = if let Some(jailer) = jailer_opt {
            let jailer_id = compact_id;
            ensure_secure_work_dir(&jailer.chroot_base)?;
            if let Some(exec_base) =
                jailer_instance_dir(&jailer.chroot_base, &cfg.firecracker_bin, &jailer_id).parent()
            {
                ensure_secure_work_dir(exec_base)?;
            }
            let (child, host_api_sock, chroot_root, instance_dir) = spawn_firecracker_with_jailer(
                &jailer,
                &cfg.firecracker_bin,
                &jailer_id,
                JAILER_API_SOCK_IN_CHROOT,
                VSOCK_MOUNTPOINT,
                &log_path,
            )?;
            let vsock_dir = chroot_root.join(VSOCK_MOUNTPOINT.trim_start_matches('/'));
            FcVmInstance {
                proc: Arc::new(ManagedProc::new(child, format!("fc-jailed-{tag}"))),
                api: FirecrackerApiClient::new(&host_api_sock),
                vsock_dir,
                vm_dir,
                log_path,
                chroot_root: Some(chroot_root),
                jailer_instance_dir: Some(instance_dir),
                egress_staging_base: jailer.chroot_base,
                jailer_uid_gid: Some((jailer.uid, jailer.gid)),
            }
        } else {
            fs::create_dir_all(VSOCK_MOUNTPOINT)?;
            let vsock_dir = vm_dir.join("vsock");
            fs::create_dir_all(&vsock_dir)?;
            let _ = fs::set_permissions(&vsock_dir, fs::Permissions::from_mode(0o700));
            let api_sock = vm_dir.join("api.sock");
            let _ = fs::remove_file(&api_sock);
            let _ = fs::remove_file(vsock_dir.join("v.sock"));

            let child = crate::spawn_firecracker_in_mount_ns(
                &cfg.firecracker_bin,
                &vsock_dir,
                VSOCK_MOUNTPOINT,
                &api_sock,
                &log_path,
            )?;

            FcVmInstance {
                proc: Arc::new(ManagedProc::new(child, format!("fc-{tag}"))),
                api: FirecrackerApiClient::new(&api_sock),
                vsock_dir,
                vm_dir,
                log_path,
                chroot_root: None,
                jailer_instance_dir: None,
                egress_staging_base: parent_dir.to_path_buf(),
                jailer_uid_gid: None,
            }
        };

        if let Err(e) = inst.api.wait_ready(Duration::from_secs(5)).await {
            let log = inst.dump_log();
            inst.proc.kill_now();
            inst.cleanup_dirs();
            return Err(KelsonError::ExternalTool(format!(
                "{e}\nfirecracker log:\n{log}"
            )));
        }
        Ok(inst)
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct FileFingerprint {
        path: String,
        size: u64,
        mtime_ns: i128,
    }

    impl FileFingerprint {
        fn digest_key(&self) -> String {
            VersionId::from_bytes(
                format!("{}:{}:{}", self.path, self.size, self.mtime_ns).as_bytes(),
            )
            .as_str()
            .to_string()
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct TemplateMeta {
        kernel: FileFingerprint,
        rootfs: FileFingerprint,
        #[serde(default)]
        vcpu_count: u32,
        #[serde(default)]
        mem_size_mib: u32,
        vol_size_bytes: u64,
        #[serde(default)]
        entropy_enabled: bool,
    }

    fn file_fingerprint(path: &Path) -> Result<FileFingerprint> {
        let meta = fs::metadata(path)?;
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i128)
            .unwrap_or(0);
        Ok(FileFingerprint {
            path: path.display().to_string(),
            size: meta.len(),
            mtime_ns,
        })
    }

    /// Extracts a Firecracker snapshot file (`vmstate` or sparse `mem`) from a VMM-writable
    /// directory (such as `<chroot_root>/snapshots`) into a host-owned destination `dst`:
    /// 1. Opens the source parent dir component-by-component via `O_DIRECTORY | O_NOFOLLOW`
    ///    anchored at `chroot_root` (when jailed).
    /// 2. Opens the snapshot file via `openat(dir_fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)`.
    /// 3. Verifies via `fstat` that the opened FD is strictly a regular file (`S_ISREG`) and
    ///    `st_size <= max_bytes` (preventing sparse-file host OOM from a compromised VMM).
    /// 4. Copies data extents from the pinned FD (preserving sparse holes via `SEEK_DATA`/`SEEK_HOLE`)
    ///    into a `0o600` non-symlink file at `dst` (with an RAII unlink guard on error), then
    ///    removes the source via `unlinkat`.
    pub(crate) fn extract_snapshot_file_safely(
        chroot_root: Option<&Path>,
        src: &Path,
        dst: &Path,
        max_bytes: u64,
    ) -> Result<()> {
        use std::ffi::CString;
        use std::io::Read;
        use std::os::fd::FromRawFd;
        use std::os::unix::fs::{FileExt, OpenOptionsExt};

        struct DstCleanupGuard<'a>(Option<&'a Path>);
        impl Drop for DstCleanupGuard<'_> {
            fn drop(&mut self) {
                if let Some(p) = self.0.take() {
                    let _ = fs::remove_file(p);
                }
            }
        }

        let src_parent = src.parent().ok_or_else(|| {
            KelsonError::InvalidArgument(format!("snapshot src {} missing parent", src.display()))
        })?;
        let src_name = src.file_name().ok_or_else(|| {
            KelsonError::InvalidArgument(format!("snapshot src {} missing name", src.display()))
        })?;
        let c_src_name = CString::new(src_name.as_bytes()).map_err(|_| {
            KelsonError::InvalidArgument("snapshot src filename contains NUL".to_string())
        })?;

        let dir_fd = open_dir_nosymlink_under(chroot_root, src_parent)?;
        let raw_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_src_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(KelsonError::InvalidArgument(format!(
                "refusing snapshot file {} (openat O_NOFOLLOW failed): {err}",
                src.display()
            )));
        }
        let src_file = File::from(unsafe { std::os::fd::OwnedFd::from_raw_fd(raw_fd) });
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(src_file.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(KelsonError::InvalidArgument(format!(
                "refusing non-regular snapshot file {}",
                src.display()
            )));
        }
        let total_len = u64::try_from(st.st_size).map_err(|_| {
            KelsonError::InvalidArgument(format!(
                "negative snapshot file size for {}",
                src.display()
            ))
        })?;
        if total_len > max_bytes {
            return Err(KelsonError::InvalidArgument(format!(
                "snapshot file {} size ({total_len} bytes) exceeds maximum allowed ({max_bytes} bytes)",
                src.display()
            )));
        }
        if src == dst {
            unsafe {
                let _ = libc::fchmod(src_file.as_raw_fd(), 0o600);
            }
            return Ok(());
        }

        if let Some(dst_parent) = dst.parent() {
            let _ = open_dir_nosymlink_under(None, dst_parent)?;
        }
        if fs::symlink_metadata(dst).is_ok() {
            let _ = fs::remove_file(dst);
        }
        let dst_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(dst)?;
        let mut dst_guard = DstCleanupGuard(Some(dst));
        dst_file.set_len(total_len)?;

        // Copy allocated data extents sparsely from the pinned `src_file` FD so multi-GiB
        // guest RAM snapshots stay sparse and fast, falling back to linear copy if `SEEK_DATA`
        // is unsupported by the filesystem.
        let mut pos: u64 = 0;
        let mut buf = vec![0u8; 1024 * 1024];
        let mut linear_fallback = false;
        while pos < total_len {
            let pos_off = libc::off_t::try_from(pos).map_err(|_| {
                KelsonError::InvalidArgument(format!("snapshot offset {pos} overflows off_t"))
            })?;
            let data_off = unsafe { libc::lseek(src_file.as_raw_fd(), pos_off, libc::SEEK_DATA) };
            if data_off < 0 {
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::ENXIO) => break,
                    Some(libc::EINVAL | libc::EOPNOTSUPP) => {
                        linear_fallback = true;
                        break;
                    }
                    _ => return Err(err.into()),
                }
            }
            let data_start = data_off as u64;
            if data_start >= total_len {
                break;
            }
            let hole_off = unsafe { libc::lseek(src_file.as_raw_fd(), data_off, libc::SEEK_HOLE) };
            let hole_start = if hole_off < 0 {
                let err = std::io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) {
                    linear_fallback = true;
                    break;
                }
                return Err(err.into());
            } else {
                (hole_off as u64).min(total_len)
            };
            if hole_start <= data_start {
                linear_fallback = true;
                break;
            }

            let mut cur = data_start;
            while cur < hole_start {
                let want = ((hole_start - cur) as usize).min(buf.len());
                let n = src_file.read_at(&mut buf[..want], cur)?;
                if n == 0 {
                    break;
                }
                dst_file.write_all_at(&buf[..n], cur)?;
                cur += n as u64;
            }
            pos = hole_start;
        }
        if linear_fallback {
            let mut cur = pos;
            while cur < total_len {
                let want = ((total_len - cur) as usize).min(buf.len());
                let n = src_file.read_at(&mut buf[..want], cur)?;
                if n == 0 {
                    break;
                }
                dst_file.write_all_at(&buf[..n], cur)?;
                cur += n as u64;
            }
        }
        let _ = (&src_file).take(0); // ensure `src_file` stays alive until copy finishes
        dst_file.sync_data()?;
        dst_guard.0 = None;
        drop(dst_file);
        drop(src_file);

        // Remove the chroot snapshot file via `unlinkat` on the verified `dir_fd` (never following symlinks).
        unsafe {
            let _ = libc::unlinkat(dir_fd.as_raw_fd(), c_src_name.as_ptr(), 0);
        }
        Ok(())
    }

    fn configured_max_template_cache_bytes() -> u64 {
        parse_env_u64("KELSON_FC_MAX_TEMPLATE_CACHE_BYTES")
            .unwrap_or(DEFAULT_MAX_TEMPLATE_CACHE_BYTES)
    }

    /// Evicts oldest `tpl-*.{vmstate,mem,meta.json}` snapshot triplets (LRU by `.meta.json` mtime)
    /// until `snap_dir` total bytes fit within `max_bytes`, always preserving `preserve_key`
    /// and any actively pinned keys.
    pub(crate) fn enforce_template_cache_quota(
        snap_dir: &Path,
        max_bytes: u64,
        preserve_key: &str,
    ) -> Result<usize> {
        let Ok(rd) = fs::read_dir(snap_dir) else {
            return Ok(0);
        };
        let mut items: Vec<(String, u64, std::time::SystemTime)> = Vec::new();
        let mut total_bytes = 0u64;
        for entry in rd.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(key) = name.strip_suffix(".meta.json") else {
                continue;
            };
            if !key.starts_with("tpl-") {
                continue;
            }
            let vmstate = snap_dir.join(format!("{key}.vmstate"));
            let mem = snap_dir.join(format!("{key}.mem"));
            let sz = fs::metadata(&vmstate)
                .map(|m| m.len())
                .unwrap_or(0)
                .saturating_add(fs::metadata(&mem).map(|m| m.len()).unwrap_or(0))
                .saturating_add(fs::metadata(&path).map(|m| m.len()).unwrap_or(0));
            let mtime = fs::metadata(&path)
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            total_bytes = total_bytes.saturating_add(sz);
            items.push((key.to_string(), sz, mtime));
        }
        if total_bytes <= max_bytes {
            return Ok(0);
        }
        items.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)));
        let mut evicted = 0usize;
        for (key, sz, _) in items {
            if total_bytes <= max_bytes {
                break;
            }
            if key == preserve_key {
                continue;
            }
            let did_evict = evict_template_cache_key_if_unpinned(&key, || {
                let _ = fs::remove_file(snap_dir.join(format!("{key}.vmstate")));
                let _ = fs::remove_file(snap_dir.join(format!("{key}.mem")));
                let _ = fs::remove_file(snap_dir.join(format!("{key}.meta.json")));
            });
            if !did_evict {
                continue;
            }
            total_bytes = total_bytes.saturating_sub(sz);
            evicted += 1;
        }
        Ok(evicted)
    }

    async fn ensure_wb_template_for(
        cfg: &FirecrackerRuntimeConfig,
        rootfs_path: &Path,
        vcpu_count: u32,
        mem_size_mib: u32,
    ) -> Result<(String, PathBuf, PathBuf)> {
        static TEMPLATE_UID_SEQ: AtomicUsize = AtomicUsize::new(0);

        let snap_dir = cfg.work_dir.join("snapshots");
        fs::create_dir_all(&snap_dir)?;
        let _ = fs::set_permissions(&snap_dir, fs::Permissions::from_mode(0o700));

        let vcpu = vcpu_count.max(1);
        let mem_mib = mem_size_mib.max(128);
        validate_vm_resource_limits(vcpu, mem_mib)?;
        let kernel_fp = file_fingerprint(&cfg.kernel_path)?;
        let rootfs_fp = file_fingerprint(rootfs_path)?;
        let template_key = compute_template_key(
            &rootfs_fp.digest_key(),
            vcpu,
            mem_mib,
            &kernel_fp.digest_key(),
            cfg.vol_size_bytes,
        );

        let vmstate = snap_dir.join(format!("{template_key}.vmstate"));
        let mem = snap_dir.join(format!("{template_key}.mem"));
        let meta_path = snap_dir.join(format!("{template_key}.meta.json"));

        let expected_meta = TemplateMeta {
            kernel: kernel_fp,
            rootfs: rootfs_fp,
            vcpu_count: vcpu,
            mem_size_mib: mem_mib,
            vol_size_bytes: cfg.vol_size_bytes,
            entropy_enabled: true,
        };
        if vmstate.exists()
            && mem.exists()
            && meta_path.exists()
            && let Ok(raw) = fs::read_to_string(&meta_path)
            && let Ok(saved) = serde_json::from_str::<TemplateMeta>(&raw)
            && saved == expected_meta
        {
            let _ = touch_file_mtime(&meta_path);
            return Ok((template_key, vmstate, mem));
        }

        let vmstate_tmp = snap_dir.join(format!("{template_key}.vmstate.tmp"));
        let mem_tmp = snap_dir.join(format!("{template_key}.mem.tmp"));
        let meta_tmp = snap_dir.join(format!("{template_key}.meta.json.tmp"));
        let _ = fs::remove_file(&vmstate_tmp);
        let _ = fs::remove_file(&mem_tmp);
        let _ = fs::remove_file(&meta_tmp);

        struct TemplateBuildGuard {
            fc: Option<FcVmInstance>,
            placeholder: PathBuf,
            tmp_files: Vec<PathBuf>,
            keep_tmps: bool,
        }

        impl Drop for TemplateBuildGuard {
            fn drop(&mut self) {
                let fc = self.fc.take();
                let placeholder = self.placeholder.clone();
                let tmp_files = if self.keep_tmps {
                    Vec::new()
                } else {
                    std::mem::take(&mut self.tmp_files)
                };
                let cleanup = move || {
                    if let Some(fc) = fc {
                        fc.proc.kill_now();
                        fc.cleanup_dirs();
                    }
                    let _ = fs::remove_file(&placeholder);
                    for p in tmp_files {
                        let _ = fs::remove_file(p);
                    }
                };
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    rt.spawn_blocking(cleanup);
                } else {
                    cleanup();
                }
            }
        }

        let placeholder = cfg.work_dir.join(format!("placeholder-{template_key}.img"));
        let f = File::create(&placeholder)?;
        f.set_len(cfg.vol_size_bytes)?;
        f.sync_all()?;

        let mut tpl_guard = TemplateBuildGuard {
            fc: None,
            placeholder: placeholder.clone(),
            tmp_files: vec![vmstate_tmp.clone(), mem_tmp.clone(), meta_tmp.clone()],
            keep_tmps: false,
        };

        let tpl_slot_offset = cfg
            .slots
            .max(1)
            .saturating_add(1024)
            .saturating_add(TEMPLATE_UID_SEQ.fetch_add(1, Ordering::Relaxed) % 4096);
        let fc = spawn_firecracker_vm(
            cfg,
            &snap_dir,
            &format!("tpl-{template_key}"),
            tpl_slot_offset,
        )
        .await?;
        tpl_guard.fc = Some(fc);

        let build_res = async {
            let fc = tpl_guard
                .fc
                .as_ref()
                .ok_or_else(|| KelsonError::Internal("missing template FC instance".into()))?;
            let kernel_api = fc.stage_file_into_chroot(&cfg.kernel_path, "vmlinux", false)?;
            let rootfs_api = fc.stage_file_into_chroot(rootfs_path, "rootfs.ext4", false)?;
            let placeholder_api = fc.stage_file_into_chroot(&placeholder, "workspace.img", true)?;

            fc.api
                .put_json(
                    "/boot-source",
                    &json!({
                        "kernel_image_path": kernel_api,
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off random.trust_cpu=on init=/sbin/kelson-init"
                    }),
                )
                .await?;
            fc.api
                .put_json(
                    "/machine-config",
                    &json!({
                        "vcpu_count": vcpu,
                        "mem_size_mib": mem_mib,
                        "smt": false
                    }),
                )
                .await?;
            fc.api
                .put_json(
                    "/drives/rootfs",
                    &json!({
                        "drive_id": "rootfs",
                        "path_on_host": rootfs_api,
                        "is_root_device": true,
                        "is_read_only": true,
                        "cache_type": "Writeback",
                        "io_engine": "Sync"
                    }),
                )
                .await?;
            fc.api
                .put_json(
                    "/drives/workspace",
                    &json!({
                        "drive_id": "workspace",
                        "path_on_host": placeholder_api,
                        "is_root_device": false,
                        "is_read_only": false,
                        "cache_type": "Writeback",
                        "io_engine": "Sync"
                    }),
                )
                .await?;
            fc.api
                .put_json(
                    "/vsock",
                    &json!({
                        "guest_cid": 3,
                        "uds_path": format!("{VSOCK_MOUNTPOINT}/v.sock")
                    }),
                )
                .await?;
            // Attach virtio-rng entropy device (/dev/hwrng) to the guest; Firecracker enables
            // ACPI VMGENCTR (VMGenID) automatically for CRNG reseeding on snapshot restore.
            fc.api.put_json("/entropy", &json!({})).await?;
            fc.api
                .put_json("/actions", &json!({"action_type": "InstanceStart"}))
                .await?;

            let mut sess = VsockHostClient::new(fc.vsock_path(), VSOCK_PORT)
                .connect_with_retry(Duration::from_secs(20))
                .await?;
            let health: GuestResponse = sess.call(&GuestRequest::Health).await?;
            match health {
                GuestResponse::Ok {
                    message,
                    dry_run: false,
                } if message == "alive" => {}
                other => {
                    return Err(KelsonError::ExternalTool(format!(
                        "unexpected guest template health reply: {other:?}"
                    )));
                }
            }
            drop(sess);

            fc.api
                .patch_json("/vm", &json!({"state": "Paused"}))
                .await?;
            let (vmstate_api, vmstate_written) =
                fc.snapshot_output_paths(&vmstate_tmp, "tpl.vmstate");
            let (mem_api, mem_written) = fc.snapshot_output_paths(&mem_tmp, "tpl.mem");
            fc.api
                .put_json(
                    "/snapshot/create",
                    &json!({
                        "snapshot_type": "Full",
                        "snapshot_path": vmstate_api,
                        "mem_file_path": mem_api
                    }),
                )
                .await?;
            let dst_vs = vmstate_tmp.clone();
            let dst_mem = mem_tmp.clone();
            let chroot_root_bg = fc.chroot_root.clone();
            let max_mem_bytes = u64::from(configured_max_memory_mib()).saturating_mul(1024 * 1024);
            tokio::task::spawn_blocking(move || -> Result<()> {
                extract_snapshot_file_safely(
                    chroot_root_bg.as_deref(),
                    &vmstate_written,
                    &dst_vs,
                    MAX_VMSTATE_SNAPSHOT_BYTES,
                )?;
                extract_snapshot_file_safely(
                    chroot_root_bg.as_deref(),
                    &mem_written,
                    &dst_mem,
                    max_mem_bytes,
                )?;
                Ok(())
            })
            .await
            .map_err(|e| KelsonError::Internal(format!("template move join error: {e}")))??;
            Ok(())
        }
        .await;

        if let Some(fc) = tpl_guard.fc.take() {
            let _ = tokio::task::spawn_blocking(move || {
                fc.proc.stop_gracefully(Duration::from_secs(5));
                fc.cleanup_dirs();
            })
            .await;
        }
        let _ = fs::remove_file(&placeholder);

        build_res?;

        tpl_guard.keep_tmps = true;
        fs::rename(&vmstate_tmp, &vmstate)?;
        fs::rename(&mem_tmp, &mem)?;
        fs::write(&meta_tmp, serde_json::to_vec_pretty(&expected_meta)?)?;
        fs::rename(&meta_tmp, &meta_path)?;
        let _ = enforce_template_cache_quota(
            &snap_dir,
            configured_max_template_cache_bytes(),
            &template_key,
        );
        Ok((template_key, vmstate, mem))
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct FcCheckpointMeta {
        mounted: bool,
        #[serde(default)]
        mount_partial: bool,
        vol_size_bytes: u64,
        rootfs_path: PathBuf,
        #[serde(default)]
        workspace_id: Option<String>,
    }

    fn configured_max_checkpoints_per_workspace() -> usize {
        parse_env_u64("KELSON_FC_MAX_CHECKPOINTS_PER_WS")
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(DEFAULT_MAX_CHECKPOINTS_PER_WORKSPACE)
    }

    fn configured_max_checkpoints_total_bytes() -> u64 {
        parse_env_u64("KELSON_FC_MAX_CHECKPOINT_BYTES")
            .unwrap_or(DEFAULT_MAX_CHECKPOINTS_TOTAL_BYTES)
    }

    /// Enforces per-workspace checkpoint count and global checkpoint disk byte caps under
    /// `<work_dir>/checkpoints` before creating a new Firecracker RAM+FS checkpoint.
    pub(crate) fn enforce_checkpoint_quotas(
        checkpoints_root: &Path,
        ws_id: &WorkspaceId,
        max_per_workspace: usize,
        max_total_bytes: u64,
    ) -> Result<()> {
        let Ok(rd) = fs::read_dir(checkpoints_root) else {
            return Ok(());
        };
        let mut ws_count = 0usize;
        let mut total_bytes = 0u64;
        for entry in rd.flatten() {
            let cp_dir = entry.path();
            if !cp_dir.is_dir() {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(cp_dir.join("checkpoint.json"))
                && let Ok(meta) = serde_json::from_str::<FcCheckpointMeta>(&raw)
                && meta.workspace_id.as_deref() == Some(ws_id.as_str())
            {
                ws_count = ws_count.saturating_add(1);
            }
            if let Ok(files) = fs::read_dir(&cp_dir) {
                for f in files.flatten() {
                    if let Ok(md) = f.metadata() {
                        total_bytes = total_bytes.saturating_add(md.len());
                    }
                }
            }
        }
        if ws_count >= max_per_workspace {
            return Err(KelsonError::Conflict(format!(
                "workspace {ws_id} reached maximum Firecracker checkpoints quota ({max_per_workspace})"
            )));
        }
        if total_bytes >= max_total_bytes {
            return Err(KelsonError::Conflict(format!(
                "Firecracker checkpoints storage quota exceeded ({total_bytes} >= {max_total_bytes} bytes)"
            )));
        }
        Ok(())
    }

    pub(crate) fn encode_fc_checkpoint_uri(base_uri: &str, cp_dir: &Path) -> String {
        let base = base_uri
            .split_once(FC_CHECKPOINT_FRAGMENT)
            .map(|(prefix, _)| prefix)
            .unwrap_or(base_uri);
        format!("{base}{FC_CHECKPOINT_FRAGMENT}{}", cp_dir.display())
    }

    /// Resolves a Firecracker checkpoint directory from `snapshot_uri` or the default
    /// `<work_dir>/checkpoints/<cp_id>` path, validating that it stays strictly inside
    /// `<work_dir>/checkpoints` and contains `vm.vmstate`, `vm.mem`, and `workspace.ext4`.
    pub(crate) fn resolve_fc_checkpoint_dir(
        snapshot_uri: &str,
        work_dir: &Path,
        cp_id: &SnapshotId,
    ) -> Option<PathBuf> {
        let checkpoints_root = work_dir.join("checkpoints");
        let canonical_root = fs::canonicalize(&checkpoints_root).ok()?;
        let candidate = snapshot_uri
            .split_once(FC_CHECKPOINT_FRAGMENT)
            .map(|(_, path_str)| PathBuf::from(path_str.trim()))
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| checkpoints_root.join(cp_id.as_str()));
        let canonical_dir = fs::canonicalize(&candidate).ok()?;
        if !canonical_dir.starts_with(&canonical_root) || canonical_dir == canonical_root {
            return None;
        }
        let vmstate = canonical_dir.join("vm.vmstate");
        let mem = canonical_dir.join("vm.mem");
        let ext4 = canonical_dir.join("workspace.ext4");
        if vmstate.is_file() && mem.is_file() && ext4.is_file() {
            Some(canonical_dir)
        } else {
            None
        }
    }

    pub(crate) fn guest_exec_ids_for_owner(uid: u32, gid: u32) -> (Option<u32>, Option<u32>) {
        if uid == 0 && gid == 0 {
            (None, None)
        } else {
            (Some(uid), Some(gid))
        }
    }

    pub(crate) fn configured_guest_exec_ids() -> (Option<u32>, Option<u32>) {
        let (uid, gid) = kelson_fs::configured_ext4_root_owner();
        guest_exec_ids_for_owner(uid, gid)
    }

    pub(crate) fn merge_proxy_env(
        env: &mut BTreeMap<String, String>,
        proxy_url: Option<&str>,
        ca_bundle_path: Option<&str>,
    ) {
        if let Some(url) = proxy_url {
            env.insert("HTTP_PROXY".to_string(), url.to_string());
            env.insert("HTTPS_PROXY".to_string(), url.to_string());
            env.insert("http_proxy".to_string(), url.to_string());
            env.insert("https_proxy".to_string(), url.to_string());
            env.entry("NO_PROXY".to_string())
                .or_insert_with(|| "localhost,127.0.0.1".to_string());
            env.entry("no_proxy".to_string())
                .or_insert_with(|| "localhost,127.0.0.1".to_string());
        }
        if let Some(ca_path) = ca_bundle_path {
            env.insert("SSL_CERT_FILE".to_string(), ca_path.to_string());
            env.insert("REQUESTS_CA_BUNDLE".to_string(), ca_path.to_string());
            env.insert("CURL_CA_BUNDLE".to_string(), ca_path.to_string());
            env.insert("NODE_EXTRA_CA_CERTS".to_string(), ca_path.to_string());
        }
    }

    pub(crate) fn build_guest_ca_install_script() -> String {
        format!(
            "set -e; umask 022; \
             [ -n \"$KELSON_EGRESS_CA_B64\" ]; \
             if [ -L {GUEST_EGRESS_CA_DIR} ] || {{ [ -e {GUEST_EGRESS_CA_DIR} ] && [ ! -d {GUEST_EGRESS_CA_DIR} ]; }}; then rm -f {GUEST_EGRESS_CA_DIR}; fi; \
             mkdir -p {GUEST_EGRESS_CA_DIR} && chown 0:0 {GUEST_EGRESS_CA_DIR} && chmod 0755 {GUEST_EGRESS_CA_DIR}; \
             if [ -L {GUEST_EGRESS_CA_BUNDLE_PATH} ]; then rm -f {GUEST_EGRESS_CA_BUNDLE_PATH}; \
             elif [ -d {GUEST_EGRESS_CA_BUNDLE_PATH} ]; then rm -rf {GUEST_EGRESS_CA_BUNDLE_PATH}; \
             elif [ -e {GUEST_EGRESS_CA_BUNDLE_PATH} ] && [ ! -f {GUEST_EGRESS_CA_BUNDLE_PATH} ]; then rm -f {GUEST_EGRESS_CA_BUNDLE_PATH}; fi; \
             tmp=$(mktemp {GUEST_EGRESS_CA_DIR}/.ca.XXXXXX); \
             trap 'rm -f \"$tmp\"' EXIT; \
             (if [ -s /etc/ssl/certs/ca-certificates.crt ]; then cat /etc/ssl/certs/ca-certificates.crt; \
              elif [ -s /etc/pki/tls/certs/ca-bundle.crt ]; then cat /etc/pki/tls/certs/ca-bundle.crt; \
              elif [ -s /etc/ssl/cert.pem ]; then cat /etc/ssl/cert.pem; fi; \
              printf '\\n'; printf '%s' \"$KELSON_EGRESS_CA_B64\" | base64 -d && printf '\\n') > \"$tmp\"; \
             [ -s \"$tmp\" ]; \
             chown 0:0 \"$tmp\" && chmod 0644 \"$tmp\" && \
             mv -f \"$tmp\" {GUEST_EGRESS_CA_BUNDLE_PATH}; \
             trap - EXIT"
        )
    }

    /// Cancellation-safe guard for Firecracker `checkpoint()` / `checkpoint_to_store()`:
    /// holds the session's `OwnedMutexGuard<S>` so if the checkpoint future is cancelled or fails
    /// during/after `FreezeWorkspace` or `PATCH /vm {"state":"Paused"}`, `Drop` transfers the
    /// `OwnedMutexGuard<S>` into an uncancelled Tokio recovery task that resumes the VM (if paused)
    /// and thaws frozen guest filesystems (if `thaw_vsock` is set) BEFORE unlocking `self.state`,
    /// preventing subsequent operations from racing stale recovery.
    pub(crate) struct CheckpointPauseGuard<S: Send + 'static = ()> {
        pub(crate) api: FirecrackerApiClient,
        pub(crate) cp_dir: PathBuf,
        pub(crate) paused: bool,
        pub(crate) cleanup_dir: bool,
        pub(crate) thaw_vsock: Option<(PathBuf, Vec<String>)>,
        pub(crate) state_guard: Option<tokio::sync::OwnedMutexGuard<S>>,
    }

    impl<S: Send + 'static> CheckpointPauseGuard<S> {
        pub(crate) fn state_mut(&mut self) -> &mut S {
            self.state_guard
                .as_mut()
                .expect("CheckpointPauseGuard state_guard must still be held")
        }

        pub(crate) fn release_state_lock(&mut self) {
            drop(self.state_guard.take());
        }
    }

    impl<S: Send + 'static> Drop for CheckpointPauseGuard<S> {
        fn drop(&mut self) {
            let should_resume = self.paused;
            let should_clean = self.cleanup_dir;
            let thaw_vsock = self.thaw_vsock.take();
            let state_guard = if should_resume || thaw_vsock.is_some() {
                self.state_guard.take()
            } else {
                drop(self.state_guard.take());
                None
            };
            if !should_resume && !should_clean && thaw_vsock.is_none() {
                return;
            }
            let api = self.api.clone();
            let cp_dir = self.cp_dir.clone();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _state_guard = state_guard;
                    if should_resume {
                        let _ = api.patch_json("/vm", &json!({"state": "Resumed"})).await;
                    }
                    if let Some((vsock_path, mount_points)) = thaw_vsock
                        && let Ok(mut sess) = VsockHostClient::new(vsock_path, VSOCK_PORT)
                            .connect_with_retry(Duration::from_secs(5))
                            .await
                    {
                        let _ = sess
                            .call_with_timeout::<_, GuestResponse>(
                                &GuestRequest::ThawWorkspace {
                                    mount_points,
                                    host_unix_time_ns: current_host_unix_time_ns(),
                                },
                                Duration::from_secs(15),
                            )
                            .await;
                    }
                    drop(_state_guard);
                    if should_clean {
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = fs::remove_dir_all(&cp_dir);
                        })
                        .await;
                    }
                });
            } else {
                drop(state_guard);
                if should_clean {
                    let _ = fs::remove_dir_all(&cp_dir);
                }
            }
        }
    }

    const DEFAULT_GUEST_EXEC_TIMEOUT_MS: u64 = 120_000;
    const MAX_GUEST_EXEC_TIMEOUT_MS: u64 = 600_000;
    const VSOCK_EXEC_TIMEOUT_GRACE_MS: u64 = 15_000;

    pub(crate) fn resolve_exec_timeout_ms(
        requested_ms: Option<u64>,
        att_deadline: Option<Instant>,
    ) -> Result<u64> {
        let mut effective = requested_ms.map(|ms| ms.min(MAX_GUEST_EXEC_TIMEOUT_MS));
        if let Some(dl) = att_deadline {
            let now = Instant::now();
            if now >= dl {
                return Err(KelsonError::Conflict(
                    "attachment max_duration_sec exceeded".to_string(),
                ));
            }
            let rem_ms = dl.saturating_duration_since(now).as_millis().max(1) as u64;
            effective = Some(match effective {
                Some(req) => req.min(rem_ms),
                None => rem_ms.min(MAX_GUEST_EXEC_TIMEOUT_MS),
            });
        }
        Ok(effective.unwrap_or(DEFAULT_GUEST_EXEC_TIMEOUT_MS))
    }

    struct ImgCleanupGuard {
        path: Option<PathBuf>,
    }

    impl ImgCleanupGuard {
        fn new(path: PathBuf) -> Self {
            Self { path: Some(path) }
        }

        fn disarm(&mut self) -> Option<PathBuf> {
            self.path.take()
        }
    }

    impl Drop for ImgCleanupGuard {
        fn drop(&mut self) {
            if let Some(p) = self.path.take() {
                let _ = fs::remove_file(p);
            }
        }
    }

    pub(crate) struct AttachSlotGuard {
        slot_idx: usize,
        pool: Arc<UblkPoolInner>,
        free_slots: Arc<Mutex<VecDeque<usize>>>,
        fc: Option<FcVmInstance>,
        egress: Option<ActiveEgress>,
        img_path: Option<PathBuf>,
        att_vol_store: PathBuf,
        shared_vol_store: PathBuf,
        vol_id: String,
        in_flight_bind: Option<JoinHandle<()>>,
        _permit: Option<OwnedSemaphorePermit>,
        armed: bool,
    }

    impl AttachSlotGuard {
        #[cfg(test)]
        #[allow(clippy::too_many_arguments)]
        pub(crate) fn new_for_test(
            slot_idx: usize,
            pool: Arc<UblkPoolInner>,
            free_slots: Arc<Mutex<VecDeque<usize>>>,
            img_path: Option<PathBuf>,
            att_vol_store: PathBuf,
            shared_vol_store: PathBuf,
            vol_id: String,
            in_flight_bind: Option<JoinHandle<()>>,
            permit: Option<OwnedSemaphorePermit>,
        ) -> Self {
            Self {
                slot_idx,
                pool,
                free_slots,
                fc: None,
                egress: None,
                img_path,
                att_vol_store,
                shared_vol_store,
                vol_id,
                in_flight_bind,
                _permit: permit,
                armed: true,
            }
        }

        fn disarm(
            &mut self,
        ) -> (
            Option<FcVmInstance>,
            Option<ActiveEgress>,
            Option<OwnedSemaphorePermit>,
        ) {
            self.armed = false;
            self.in_flight_bind = None;
            (self.fc.take(), self.egress.take(), self._permit.take())
        }
    }

    impl Drop for AttachSlotGuard {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            self.armed = false;
            drop(self.egress.take());
            let fc = self.fc.take();
            let pool = Arc::clone(&self.pool);
            let free_slots = Arc::clone(&self.free_slots);
            let slot_idx = self.slot_idx;
            let att_vol_store = self.att_vol_store.clone();
            let shared_vol_store = self.shared_vol_store.clone();
            let vol_id = self.vol_id.clone();
            let img_path = self.img_path.take();
            let in_flight_bind = self.in_flight_bind.take();
            let permit = self._permit.take();
            let cleanup = move || {
                if let Some(fc) = fc {
                    fc.proc.kill_now();
                    fc.cleanup_dirs();
                }
                let _ = pool.invalidate_and_unbind(slot_idx, false);
                cleanup_attachment_vol_store(&att_vol_store, &shared_vol_store, &vol_id);
                if let Some(ref p) = img_path {
                    let _ = fs::remove_file(p);
                }
                if let Ok(mut q) = free_slots.lock() {
                    q.push_back(slot_idx);
                }
                drop(permit);
            };
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    if let Some(handle) = in_flight_bind {
                        let _ = handle.await;
                    }
                    let _ = tokio::task::spawn_blocking(cleanup).await;
                });
            } else {
                cleanup();
            }
        }
    }

    struct FcAttachmentState {
        base_tree: FileTree,
        base_version: VersionId,
        base_block_manifest_ref: Option<String>,
        base_scratch_digest: Option<[u8; 32]>,
        fc: Option<FcVmInstance>,
        vsock: Option<VsockSession>,
        mount_state: MountState,
        needs_flush: bool,
        released: bool,
        last_ublk_writes: u64,
        dirty_since_commit: bool,
        h1_ms: Option<f64>,
    }

    pub(crate) fn compute_attachment_deadline(
        now: Instant,
        max_duration_sec: u64,
    ) -> Result<Option<Instant>> {
        if max_duration_sec == 0 {
            return Ok(None);
        }
        now.checked_add(Duration::from_secs(max_duration_sec))
            .map(Some)
            .ok_or_else(|| {
                KelsonError::InvalidArgument(format!(
                    "requested max_duration_sec {max_duration_sec} overflows monotonic clock"
                ))
            })
    }

    struct ActiveFcAttachment {
        handle: AttachmentHandle,
        slot_idx: usize,
        img_path: PathBuf,
        vsock_path: PathBuf,
        rootfs_path: PathBuf,
        att_vol_store: PathBuf,
        shared_vol_store: PathBuf,
        vol_id: String,
        deadline: Option<Instant>,
        /// Process kill handle stored OUTSIDE `state` so `release()` and the `max_duration_sec`
        /// watchdog can SIGKILL a hung Firecracker VM immediately without blocking on
        /// `state.lock().await` (which `exec()` holds during long guest commands).
        vm_proc: Option<Arc<ManagedProc>>,
        egress: Mutex<Option<ActiveEgress>>,
        egress_proxy_url: Option<String>,
        egress_ca_bundle_path: Option<String>,
        watchdog: Mutex<Option<AbortHandle>>,
        last_scratch_warning: Mutex<Option<String>>,
        pool: Arc<UblkPoolInner>,
        free_slots: Arc<Mutex<VecDeque<usize>>>,
        released: AtomicBool,
        state: Arc<AsyncMutex<FcAttachmentState>>,
        _permit: Option<OwnedSemaphorePermit>,
    }

    impl ActiveFcAttachment {
        fn ensure_not_released(&self, st: &FcAttachmentState) -> Result<()> {
            if st.released || self.released.load(Ordering::SeqCst) {
                return Err(KelsonError::NotFound(format!(
                    "attachment {} has already been released",
                    self.handle.attachment_id
                )));
            }
            Ok(())
        }
    }

    impl Drop for ActiveFcAttachment {
        fn drop(&mut self) {
            if let Ok(mut wd) = self.watchdog.lock()
                && let Some(task) = wd.take()
            {
                task.abort();
            }
            if self.released.swap(true, Ordering::SeqCst) {
                return;
            }
            if let Ok(mut eg) = self.egress.lock() {
                let _ = eg.take();
            }
            let vm_proc = self.vm_proc.take();
            let vm_proc_pre = vm_proc.clone();
            let state = Arc::clone(&self.state);
            let pool = Arc::clone(&self.pool);
            let free_slots = Arc::clone(&self.free_slots);
            let slot_idx = self.slot_idx;
            let att_vol_store = self.att_vol_store.clone();
            let shared_vol_store = self.shared_vol_store.clone();
            let vol_id = self.vol_id.clone();
            let img_path = self.img_path.clone();
            let permit = self._permit.take();
            let cleanup = move |fc: Option<FcVmInstance>| {
                if let Some(proc) = vm_proc {
                    proc.kill_now();
                }
                if let Some(fc) = fc {
                    fc.proc.kill_now();
                    fc.cleanup_dirs();
                }
                let _ = pool.invalidate_and_unbind(slot_idx, false);
                cleanup_attachment_vol_store(&att_vol_store, &shared_vol_store, &vol_id);
                let _ = fs::remove_file(&img_path);
                if let Ok(mut q) = free_slots.lock() {
                    q.push_back(slot_idx);
                }
                drop(permit);
            };
            if let Ok(mut st) = state.try_lock() {
                st.released = true;
                st.vsock = None;
                let fc = st.fc.take();
                drop(st);
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    rt.spawn_blocking(move || cleanup(fc));
                } else {
                    cleanup(fc);
                }
            } else if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    if let Some(proc) = vm_proc_pre {
                        let _ = tokio::task::spawn_blocking(move || proc.kill_now()).await;
                    }
                    let fc = {
                        let mut st = state.lock().await;
                        st.released = true;
                        st.vsock = None;
                        st.fc.take()
                    };
                    let _ = tokio::task::spawn_blocking(move || cleanup(fc)).await;
                });
            } else {
                cleanup(None);
            }
        }
    }

    pub(crate) struct FcShared {
        cfg: FirecrackerRuntimeConfig,
        vol_store: PathBuf,
        oci_builder: OciTemplateBuilder,
        oci_image_locks: Mutex<BTreeMap<String, Arc<AsyncMutex<()>>>>,
        template_locks: Mutex<BTreeMap<String, Arc<AsyncMutex<()>>>>,
        template_cache: AsyncMutex<BTreeMap<String, (PathBuf, PathBuf)>>,
        slot_sem: Arc<Semaphore>,
        free_slots: Arc<Mutex<VecDeque<usize>>>,
        egress_hook: RwLock<Option<Arc<dyn EgressRequestHook>>>,
        // Declare `active` BEFORE `pool` so active Firecracker VMs are torn down before kelson-ublkd.
        active: Mutex<BTreeMap<AttachmentId, Arc<ActiveFcAttachment>>>,
        pool: Arc<UblkPoolInner>,
    }

    #[derive(Clone)]
    pub struct FirecrackerComputeBackend {
        ws_store: WorkspaceStore,
        tx_store: Arc<TxStore>,
        shared: Arc<FcShared>,
    }

    impl FirecrackerComputeBackend {
        #[cfg(test)]
        pub(crate) fn new_for_test(
            ws_store: WorkspaceStore,
            tx_store: Arc<TxStore>,
            work_dir: PathBuf,
            control_sock: PathBuf,
        ) -> Self {
            let vol_store = work_dir.join("vol-store");
            let oci_cache_dir = work_dir.join("oci-rootfs-cache");
            let cfg = FirecrackerRuntimeConfig {
                work_dir,
                slots: 1,
                ..FirecrackerRuntimeConfig::default()
            };
            let pool = UblkPoolInner::new_for_test(control_sock);
            Self {
                ws_store,
                tx_store,
                shared: Arc::new(FcShared {
                    cfg,
                    vol_store,
                    oci_builder: OciTemplateBuilder::new(oci_cache_dir),
                    oci_image_locks: Mutex::new(BTreeMap::new()),
                    template_locks: Mutex::new(BTreeMap::new()),
                    template_cache: AsyncMutex::new(BTreeMap::new()),
                    slot_sem: Arc::new(Semaphore::new(1)),
                    free_slots: Arc::new(Mutex::new(VecDeque::new())),
                    egress_hook: RwLock::new(None),
                    active: Mutex::new(BTreeMap::new()),
                    pool: Arc::new(pool),
                }),
            }
        }

        #[cfg(test)]
        pub(crate) fn shared_weak_for_test(&self) -> std::sync::Weak<FcShared> {
            Arc::downgrade(&self.shared)
        }

        #[cfg(test)]
        #[allow(clippy::too_many_arguments)]
        pub(crate) fn insert_active_for_test(
            &self,
            att_id: AttachmentId,
            ws_id: WorkspaceId,
            branch: BranchName,
            base_version: VersionId,
            img_path: PathBuf,
            watchdog: Option<AbortHandle>,
            spawn_real_watchdog_sec: Option<u64>,
        ) -> Result<()> {
            let vol_id = format!("fc-{att_id}");
            let att_vol_store = self.shared.vol_store.join(&vol_id);
            let handle = AttachmentHandle {
                attachment_id: att_id.clone(),
                workspace_id: ws_id,
                branch,
                base_version: base_version.clone(),
                spec: ComputeSpec::small_cpu(),
                attach_ms: 0.0,
                main_diverged: false,
                isolated_from_checkpoint: None,
            };
            let active_att = Arc::new(ActiveFcAttachment {
                handle,
                slot_idx: 0,
                img_path,
                vsock_path: self.shared.cfg.work_dir.join("test-vsock.sock"),
                rootfs_path: self.shared.cfg.rootfs_path.clone(),
                att_vol_store,
                shared_vol_store: self.shared.vol_store.clone(),
                vol_id,
                deadline: None,
                vm_proc: None,
                egress: Mutex::new(None),
                egress_proxy_url: None,
                egress_ca_bundle_path: None,
                watchdog: Mutex::new(watchdog),
                last_scratch_warning: Mutex::new(None),
                pool: Arc::clone(&self.shared.pool),
                free_slots: Arc::clone(&self.shared.free_slots),
                released: AtomicBool::new(false),
                state: Arc::new(AsyncMutex::new(FcAttachmentState {
                    base_tree: FileTree::default(),
                    base_version,
                    base_block_manifest_ref: None,
                    base_scratch_digest: None,
                    fc: None,
                    vsock: None,
                    mount_state: MountState::Unmounted,
                    needs_flush: false,
                    released: false,
                    last_ublk_writes: 0,
                    dirty_since_commit: false,
                    h1_ms: None,
                })),
                _permit: None,
            });
            let mut map = self
                .shared
                .active
                .lock()
                .map_err(|_| KelsonError::Internal("fc active mutex poisoned".to_string()))?;
            if let Some(secs) = spawn_real_watchdog_sec
                && let Some(wd) = self.spawn_max_duration_watchdog(&att_id, secs)
                && let Ok(mut guard) = active_att.watchdog.lock()
            {
                *guard = Some(wd);
            }
            map.insert(att_id, active_att);
            Ok(())
        }

        #[cfg(test)]
        pub(crate) fn active_contains_for_test(&self, att_id: &AttachmentId) -> bool {
            self.shared
                .active
                .lock()
                .map(|m| m.contains_key(att_id))
                .unwrap_or(false)
        }

        #[cfg(test)]
        pub(crate) fn free_slots_snapshot_for_test(&self) -> Vec<usize> {
            self.shared
                .free_slots
                .lock()
                .map(|q| q.iter().copied().collect())
                .unwrap_or_default()
        }

        #[cfg(test)]
        pub(crate) async fn set_attachment_mount_for_test(
            &self,
            att_id: &AttachmentId,
            mounted: bool,
            last_ublk_writes: u64,
            dirty_since_commit: bool,
        ) {
            let state = if mounted {
                MountState::Mounted
            } else {
                MountState::Unmounted
            };
            self.set_attachment_mount_state_for_test(
                att_id,
                state,
                false,
                last_ublk_writes,
                dirty_since_commit,
            )
            .await;
        }

        #[cfg(test)]
        pub(crate) async fn set_attachment_mount_state_for_test(
            &self,
            att_id: &AttachmentId,
            mount_state: MountState,
            needs_flush: bool,
            last_ublk_writes: u64,
            dirty_since_commit: bool,
        ) {
            let att = self.get_att(att_id).unwrap();
            let mut st = att.state.lock().await;
            st.mount_state = mount_state;
            st.needs_flush = needs_flush;
            st.last_ublk_writes = last_ublk_writes;
            st.dirty_since_commit = dirty_since_commit;
        }

        #[cfg(test)]
        pub(crate) async fn attachment_mount_snapshot_for_test(
            &self,
            att_id: &AttachmentId,
        ) -> (bool, u64, bool) {
            let att = self.get_att(att_id).unwrap();
            let st = att.state.lock().await;
            (
                st.mount_state == MountState::Mounted,
                st.last_ublk_writes,
                st.dirty_since_commit,
            )
        }

        #[cfg(test)]
        pub(crate) async fn attachment_mount_state_for_test(
            &self,
            att_id: &AttachmentId,
        ) -> MountState {
            let att = self.get_att(att_id).unwrap();
            let st = att.state.lock().await;
            st.mount_state
        }

        #[cfg(test)]
        pub(crate) async fn attachment_needs_flush_for_test(&self, att_id: &AttachmentId) -> bool {
            let att = self.get_att(att_id).unwrap();
            let st = att.state.lock().await;
            st.needs_flush
        }

        #[cfg(test)]
        pub(crate) async fn attachment_base_version_for_test(
            &self,
            att_id: &AttachmentId,
        ) -> VersionId {
            let att = self.get_att(att_id).unwrap();
            let st = att.state.lock().await;
            st.base_version.clone()
        }

        #[cfg(test)]
        pub(crate) async fn ensure_mounted_for_test(&self, att_id: &AttachmentId) -> Result<()> {
            let att = self.get_att(att_id)?;
            let mut st = att.state.lock().await;
            self.ensure_mounted_locked(&att.vsock_path, att.slot_idx, &mut st)
                .await
        }

        #[cfg(test)]
        pub(crate) async fn unmount_keep_vm_alive_for_test(
            &self,
            att_id: &AttachmentId,
        ) -> Result<f64> {
            let att = self.get_att(att_id)?;
            let mut st = att.state.lock().await;
            self.unmount_keep_vm_alive_locked(&att.vsock_path, att.slot_idx, &mut st)
                .await
        }

        #[cfg(test)]
        pub(crate) async fn attach_mock_fc_to_attachment_for_test(
            &self,
            att_id: &AttachmentId,
            api_sock: PathBuf,
            vm_dir: PathBuf,
        ) {
            let att = self.get_att(att_id).unwrap();
            let child = std::process::Command::new("true")
                .spawn()
                .expect("spawn true for mock fc proc");
            let mut st = att.state.lock().await;
            st.fc = Some(FcVmInstance {
                proc: Arc::new(ManagedProc::new(child, "fc-mock")),
                api: FirecrackerApiClient::new(api_sock),
                vsock_dir: vm_dir.clone(),
                vm_dir: vm_dir.clone(),
                log_path: vm_dir.join("fc.log"),
                chroot_root: None,
                jailer_instance_dir: None,
                egress_staging_base: vm_dir,
                jailer_uid_gid: None,
            });
        }

        #[cfg(test)]
        pub(crate) async fn attach_with_snapshot_for_test(
            &self,
            ws_id: &WorkspaceId,
            branch: &BranchName,
            base_version: VersionId,
            spec: ComputeSpec,
        ) -> Result<AttachmentHandle> {
            self.attach_with_snapshot(ws_id, branch, base_version, spec, false, None, None)
                .await
        }

        pub fn with_egress_hook(self, hook: Arc<dyn EgressRequestHook>) -> Self {
            if let Ok(mut guard) = self.shared.egress_hook.write() {
                *guard = Some(hook);
            }
            self
        }

        pub async fn start(
            ws_store: WorkspaceStore,
            tx_store: Arc<TxStore>,
            cfg: FirecrackerRuntimeConfig,
        ) -> Result<Self> {
            if !has_kvm() {
                return Err(KelsonError::ExternalTool(
                    "/dev/kvm not available on this host".to_string(),
                ));
            }
            if !Path::new("/dev/ublk-control").exists() {
                return Err(KelsonError::ExternalTool(
                    "/dev/ublk-control not available; run `modprobe ublk_drv`".to_string(),
                ));
            }

            let slots = cfg.slots.max(1);
            ensure_secure_work_dir(&cfg.work_dir)?;
            let vol_store = cfg.work_dir.join("vol-store");
            ensure_secure_work_dir(&vol_store)?;
            let oci_cache_dir = cfg.work_dir.join("oci-rootfs-cache");
            ensure_secure_work_dir(&oci_cache_dir)?;

            let cfg_pool = cfg.clone();
            let pool = tokio::task::spawn_blocking(move || UblkPoolInner::start(&cfg_pool))
                .await
                .map_err(|e| KelsonError::Internal(format!("ublkd start join failed: {e}")))??;

            // Pre-warm the default template snapshot keyed by (rootfs, vcpu, mem, kernel, vol_size).
            let (default_key, vmstate_path, mem_path) =
                ensure_wb_template_for(&cfg, &cfg.rootfs_path, cfg.vcpu_count, cfg.mem_size_mib)
                    .await?;
            let mut cache = BTreeMap::new();
            cache.insert(default_key, (vmstate_path, mem_path));

            let free_slots: VecDeque<usize> = (0..slots).collect();
            Ok(Self {
                ws_store,
                tx_store,
                shared: Arc::new(FcShared {
                    cfg,
                    vol_store,
                    oci_builder: OciTemplateBuilder::new(oci_cache_dir),
                    oci_image_locks: Mutex::new(BTreeMap::new()),
                    template_locks: Mutex::new(BTreeMap::new()),
                    template_cache: AsyncMutex::new(cache),
                    slot_sem: Arc::new(Semaphore::new(slots)),
                    free_slots: Arc::new(Mutex::new(free_slots)),
                    egress_hook: RwLock::new(None),
                    active: Mutex::new(BTreeMap::new()),
                    pool: Arc::new(pool),
                }),
            })
        }

        fn singleflight_lock(
            map: &Mutex<BTreeMap<String, Arc<AsyncMutex<()>>>>,
            key: &str,
        ) -> Result<Arc<AsyncMutex<()>>> {
            let mut guard = map
                .lock()
                .map_err(|_| KelsonError::Internal("singleflight lock map poisoned".to_string()))?;
            // Bound idle map growth if many unique images/templates are requested over time.
            if guard.len() > 512 {
                guard.retain(|_, lock| Arc::strong_count(lock) > 1);
            }
            Ok(Arc::clone(
                guard
                    .entry(key.to_string())
                    .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
            ))
        }

        async fn resolve_rootfs_and_template(
            &self,
            spec: &ComputeSpec,
        ) -> Result<(PathBuf, PathBuf, PathBuf, Vec<CacheKeyPinGuard>)> {
            let vcpu = if spec.vcpu == 0 {
                self.shared.cfg.vcpu_count.max(1)
            } else {
                spec.vcpu.max(1)
            };
            let mem_mib = if spec.memory_mib == 0 {
                self.shared.cfg.mem_size_mib.max(128)
            } else {
                spec.memory_mib.max(128)
            };
            validate_vm_resource_limits(vcpu, mem_mib)?;

            let mut pins: Vec<CacheKeyPinGuard> = Vec::with_capacity(2);
            let rootfs_path = if OciTemplateBuilder::is_default_image(
                &spec.image,
                &self.shared.cfg.rootfs_path,
            ) {
                self.shared.cfg.rootfs_path.clone()
            } else {
                // Per-image singleflight lock so slow/stalled pulls for one image never block
                // other images or template builds across the host.
                let img_lock =
                    Self::singleflight_lock(&self.shared.oci_image_locks, spec.image.trim())?;
                let _img_guard = img_lock.lock().await;
                let builder = self.shared.oci_builder.clone();
                let img = spec.image.clone();
                let (path, oci_pin) =
                    tokio::task::spawn_blocking(move || builder.build_or_get_rootfs_pinned(&img))
                        .await
                        .map_err(|e| {
                            KelsonError::Internal(format!("OCI rootfs build join error: {e}"))
                        })??;
                pins.push(oci_pin);
                path
            };

            let kernel_path_bg = self.shared.cfg.kernel_path.clone();
            let rootfs_path_bg = rootfs_path.clone();
            let (kernel_fp, rootfs_fp) = tokio::task::spawn_blocking(move || -> Result<_> {
                let kfp = file_fingerprint(&kernel_path_bg)?;
                let rfp = file_fingerprint(&rootfs_path_bg)?;
                Ok((kfp, rfp))
            })
            .await
            .map_err(|e| {
                KelsonError::Internal(format!("template fingerprint join error: {e}"))
            })??;
            let tpl_key = compute_template_key(
                &rootfs_fp.digest_key(),
                vcpu,
                mem_mib,
                &kernel_fp.digest_key(),
                self.shared.cfg.vol_size_bytes,
            );
            // Pin `tpl_key` before consulting or populating the cache so concurrent LRU quota
            // eviction can never unlink `.vmstate`/`.mem` while this attach synthesizes ext4 or
            // waits for a ublk slot.
            pins.push(pin_template_cache_key(&tpl_key));

            let cached = self
                .shared
                .template_cache
                .lock()
                .await
                .get(&tpl_key)
                .cloned();
            if let Some((vmstate, mem)) = cached
                && tokio::fs::try_exists(&vmstate).await.unwrap_or(false)
                && tokio::fs::try_exists(&mem).await.unwrap_or(false)
            {
                let meta_path = self
                    .shared
                    .cfg
                    .work_dir
                    .join("snapshots")
                    .join(format!("{tpl_key}.meta.json"));
                let _ = tokio::task::spawn_blocking(move || touch_file_mtime(&meta_path)).await;
                return Ok((rootfs_path, vmstate, mem, pins));
            }

            let tpl_lock = Self::singleflight_lock(&self.shared.template_locks, &tpl_key)?;
            let _build_guard = tpl_lock.lock().await;
            let cached_after_lock = self
                .shared
                .template_cache
                .lock()
                .await
                .get(&tpl_key)
                .cloned();
            if let Some((vmstate, mem)) = cached_after_lock
                && tokio::fs::try_exists(&vmstate).await.unwrap_or(false)
                && tokio::fs::try_exists(&mem).await.unwrap_or(false)
            {
                return Ok((rootfs_path, vmstate, mem, pins));
            }
            let (key, vmstate, mem) =
                ensure_wb_template_for(&self.shared.cfg, &rootfs_path, vcpu, mem_mib).await?;
            self.shared
                .template_cache
                .lock()
                .await
                .insert(key, (vmstate.clone(), mem.clone()));
            Ok((rootfs_path, vmstate, mem, pins))
        }

        pub(crate) fn resolve_egress_hook_context(
            spec: &ComputeSpec,
            att_id: &AttachmentId,
        ) -> Option<String> {
            spec.egress_hook_context
                .clone()
                .filter(|s| !s.is_empty())
                .or_else(|| Some(att_id.as_str().to_string()))
        }

        async fn setup_egress_for_vm(
            cfg: &FirecrackerRuntimeConfig,
            spec: &ComputeSpec,
            att_id: &AttachmentId,
            hook: Option<Arc<dyn EgressRequestHook>>,
            fc: &FcVmInstance,
            sess: &mut VsockSession,
        ) -> Result<Option<ActiveEgress>> {
            if spec.network == NetworkMode::None {
                return Ok(None);
            }
            let secret = uuid::Uuid::new_v4().simple().to_string();
            let auth_b64 = BASE64.encode(format!("kelson:{secret}").as_bytes());
            let loopback: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
            let hook_ctx = Self::resolve_egress_hook_context(spec, att_id);
            let ca_pem_opt = hook
                .as_ref()
                .and_then(|h| h.ca_cert_pem())
                .filter(|s| !s.trim().is_empty());
            let proxy_cfg = cfg.egress_proxy_config();

            let backend = match spec.network {
                NetworkMode::None => return Ok(None),
                NetworkMode::EgressAllowlist => {
                    let proxy = EgressProxy::start_with_hook(
                        loopback,
                        spec.allowed_hosts.clone(),
                        Some(auth_b64),
                        proxy_cfg,
                        hook,
                        hook_ctx,
                    )
                    .await?;
                    FcEgressBackend::Allowlist(proxy)
                }
                NetworkMode::Full => {
                    let proxy = FullEgressProxy::start_with_hook(
                        loopback,
                        Some(auth_b64),
                        proxy_cfg,
                        hook,
                        hook_ctx,
                    )
                    .await?;
                    FcEgressBackend::Full(proxy)
                }
            };

            let staging_parent = Some(fc.egress_staging_base.as_path());
            let bridge = VsockEgressBridge::start_with_staging(
                fc.egress_vsock_uds_path(),
                backend.local_addr(),
                fc.jailer_uid_gid,
                staging_parent,
                fc.chroot_root.as_deref(),
            )
            .await?;

            let resp: GuestResponse = sess
                .call_with_timeout(
                    &GuestRequest::ConfigureEgressProxy {
                        vsock_port: EGRESS_VSOCK_PORT,
                        listen_port: None,
                    },
                    Duration::from_secs(10),
                )
                .await?;
            let listen_addr = match resp {
                GuestResponse::ProxyReady { listen_addr } => listen_addr,
                other => {
                    return Err(KelsonError::ExternalTool(format!(
                        "guest ConfigureEgressProxy failed: {other:?}"
                    )));
                }
            };

            let ca_bundle_path = if let Some(ca_pem) = ca_pem_opt {
                let mut ca_env = BTreeMap::new();
                ca_env.insert(
                    "KELSON_EGRESS_CA_B64".to_string(),
                    BASE64.encode(ca_pem.as_bytes()),
                );
                let ca_resp: GuestResponse = sess
                    .call_with_timeout(
                        &GuestRequest::ExecDetailed {
                            command: Some(build_guest_ca_install_script()),
                            argv: None,
                            cwd: "/".to_string(),
                            env: ca_env,
                            inherit_env: true,
                            timeout_ms: Some(10_000),
                            exec_uid: None,
                            exec_gid: None,
                        },
                        Duration::from_secs(15),
                    )
                    .await?;
                match ca_resp {
                    GuestResponse::ExecDetailedOutput {
                        outcome,
                        exit_code: Some(0),
                        ..
                    } if outcome == "exited" => Some(GUEST_EGRESS_CA_BUNDLE_PATH.to_string()),
                    other => {
                        return Err(KelsonError::ExternalTool(format!(
                            "failed to install egress MITM CA bundle inside guest: {other:?}"
                        )));
                    }
                }
            } else {
                None
            };

            let proxy_url = format!("http://kelson:{secret}@{listen_addr}");
            Ok(Some(ActiveEgress {
                backend,
                _bridge: bridge,
                proxy_url,
                ca_bundle_path,
            }))
        }

        pub(crate) async fn release_from_shared(
            shared: &Arc<FcShared>,
            attachment_id: &AttachmentId,
            abort_watchdog: bool,
        ) -> Result<()> {
            let removed = {
                let mut map = shared
                    .active
                    .lock()
                    .map_err(|_| KelsonError::Internal("fc active mutex poisoned".to_string()))?;
                map.remove(attachment_id)
            };
            if let Some(att) = removed {
                // Run teardown inside an uncancelled spawned task so caller cancellation cannot
                // skip Firecracker kill/wait + BLKFLSBUF + ublkd unbind + vol-store cleanup + slot return.
                let join = tokio::spawn(async move {
                    let wd_task = att.watchdog.lock().ok().and_then(|mut wd| wd.take());
                    if abort_watchdog && let Some(task) = wd_task {
                        task.abort();
                    }
                    if !att.released.swap(true, Ordering::SeqCst) {
                        if let Ok(mut eg) = att.egress.lock() {
                            let _ = eg.take();
                        }
                        // Kill Firecracker IMMEDIATELY using the kill handle stored OUTSIDE
                        // `att.state` so hung guest commands (holding `att.state` for up to
                        // 615s) wake up with vsock EOF in milliseconds and never deadlock
                        // `release()` or the `max_duration_sec` watchdog.
                        if let Some(proc) = att.vm_proc.clone() {
                            let _ = tokio::task::spawn_blocking(move || {
                                proc.kill_now();
                            })
                            .await;
                        }
                        let fc_opt = {
                            let mut st = att.state.lock().await;
                            st.released = true;
                            st.vsock = None;
                            st.fc.take()
                        };
                        let pool = Arc::clone(&att.pool);
                        let slot_idx = att.slot_idx;
                        let img_path = att.img_path.clone();
                        let att_vol_store = att.att_vol_store.clone();
                        let shared_vol_store = att.shared_vol_store.clone();
                        let vol_id = att.vol_id.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            if let Some(fc) = fc_opt {
                                fc.proc.kill_now();
                                fc.cleanup_dirs();
                            }
                            let _ = pool.invalidate_and_unbind(slot_idx, false);
                            cleanup_attachment_vol_store(
                                &att_vol_store,
                                &shared_vol_store,
                                &vol_id,
                            );
                            let _ = fs::remove_file(&img_path);
                        })
                        .await;
                        if let Ok(mut q) = att.free_slots.lock() {
                            q.push_back(slot_idx);
                        }
                    }
                    drop(att);
                });
                let _ = join.await;
            }
            Ok(())
        }

        fn spawn_max_duration_watchdog(
            &self,
            att_id: &AttachmentId,
            max_duration_sec: u64,
        ) -> Option<AbortHandle> {
            if max_duration_sec == 0 {
                return None;
            }
            let rt = tokio::runtime::Handle::try_current().ok()?;
            let shared_w = Arc::downgrade(&self.shared);
            let id = att_id.clone();
            let jh = rt.spawn(async move {
                tokio::time::sleep(Duration::from_secs(max_duration_sec)).await;
                if let Some(shared) = shared_w.upgrade() {
                    tracing::warn!(
                        attachment_id = %id,
                        max_duration_sec,
                        "firecracker attachment exceeded max_duration_sec; releasing"
                    );
                    let _ =
                        FirecrackerComputeBackend::release_from_shared(&shared, &id, false).await;
                }
            });
            Some(jh.abort_handle())
        }

        #[allow(clippy::too_many_arguments)]
        async fn attach_with_snapshot(
            &self,
            ws_id: &WorkspaceId,
            branch: &BranchName,
            base_version: VersionId,
            spec: ComputeSpec,
            main_diverged: bool,
            isolated_from_checkpoint: Option<SnapshotId>,
            checkpoint_dir: Option<PathBuf>,
        ) -> Result<AttachmentHandle> {
            crate::local::validate_max_duration_sec(spec.max_duration_sec)?;
            let start = Instant::now();
            let ws_store_bg = self.ws_store.clone();
            let ws_id_bg = ws_id.clone();
            let base_ver_bg = base_version.clone();
            let (base_commit, base_tree) = tokio::task::spawn_blocking(move || -> Result<_> {
                let commit = ws_store_bg.load_commit(&ws_id_bg, &base_ver_bg)?;
                let tree = ws_store_bg.load_tree(&commit.tree_hash)?;
                Ok((commit, tree))
            })
            .await
            .map_err(|e| {
                KelsonError::Internal(format!("load base commit/tree join error: {e}"))
            })??;
            let base_block_manifest_ref = base_commit.block_manifest_ref;
            let att_id = AttachmentId::generate();
            let img_path = self.shared.cfg.work_dir.join(format!("{att_id}.ext4"));
            let mut img_guard = ImgCleanupGuard::new(img_path.clone());

            // Determine snapshot source (real checkpoint RAM+FS vs keyed template snapshot).
            let (
                rootfs_path,
                snap_vmstate,
                snap_mem,
                restored_mount_state,
                dirty_initial,
                base_scratch_digest,
                is_private_checkpoint,
                _cache_pins,
            ) = if let Some(ref cp_dir) = checkpoint_dir {
                let cp_dir_bg = cp_dir.clone();
                let dst_img_bg = img_path.clone();
                let expected_vol_bytes = self.shared.cfg.vol_size_bytes;
                let cp_prepared = tokio::task::spawn_blocking(move || -> Result<_> {
                    let cp_ext4 = cp_dir_bg.join("workspace.ext4");
                    let cp_meta: Option<FcCheckpointMeta> =
                        fs::read_to_string(cp_dir_bg.join("checkpoint.json"))
                            .ok()
                            .and_then(|s| serde_json::from_str(&s).ok());
                    let ext4_len = fs::metadata(&cp_ext4).map(|m| m.len()).unwrap_or(0);
                    if ext4_len == expected_vol_bytes {
                        fs::copy(&cp_ext4, &dst_img_bg)?;
                        Ok(Some(cp_meta))
                    } else {
                        Ok(None)
                    }
                })
                .await
                .map_err(|e| {
                    KelsonError::Internal(format!("checkpoint prepare/copy join error: {e}"))
                })??;
                if let Some(cp_meta) = cp_prepared {
                    let rootfs = cp_meta
                        .as_ref()
                        .map(|m| m.rootfs_path.clone())
                        .unwrap_or_else(|| self.shared.cfg.rootfs_path.clone());
                    let mount_state = cp_meta
                        .as_ref()
                        .map(|m| MountState::from_checkpoint_flags(m.mounted, m.mount_partial))
                        .unwrap_or(MountState::Mounted);
                    (
                        rootfs,
                        cp_dir.join("vm.vmstate"),
                        cp_dir.join("vm.mem"),
                        mount_state,
                        true,
                        None,
                        true,
                        Vec::new(),
                    )
                } else {
                    let (rootfs, vmstate, mem, pins) =
                        self.resolve_rootfs_and_template(&spec).await?;
                    let ws_store = self.ws_store.clone();
                    let ws_clone = ws_id.clone();
                    let br_clone = branch.clone();
                    let synth_tree = base_tree.clone();
                    let scratch_ref = base_block_manifest_ref.clone();
                    let synth_img = img_path.clone();
                    let vol_bytes = self.shared.cfg.vol_size_bytes;
                    let digest = tokio::task::spawn_blocking(move || {
                        synthesize_ext4_fixed_size_with_scratch(
                            &ws_store,
                            &ws_clone,
                            &br_clone,
                            &synth_tree,
                            scratch_ref.as_deref(),
                            &synth_img,
                            vol_bytes,
                        )
                    })
                    .await
                    .map_err(|e| KelsonError::Internal(format!("ext4 synth join error: {e}")))??;
                    (
                        rootfs,
                        vmstate,
                        mem,
                        MountState::Unmounted,
                        false,
                        digest,
                        false,
                        pins,
                    )
                }
            } else {
                let (rootfs, vmstate, mem, pins) = self.resolve_rootfs_and_template(&spec).await?;
                // 1. Synthesize deterministic fixed-size ext4 from FileTree + persisted kelson-block scratch (zero host mount).
                let ws_store = self.ws_store.clone();
                let ws_clone = ws_id.clone();
                let br_clone = branch.clone();
                let synth_tree = base_tree.clone();
                let scratch_ref = base_block_manifest_ref.clone();
                let synth_img = img_path.clone();
                let vol_bytes = self.shared.cfg.vol_size_bytes;
                let digest = tokio::task::spawn_blocking(move || {
                    synthesize_ext4_fixed_size_with_scratch(
                        &ws_store,
                        &ws_clone,
                        &br_clone,
                        &synth_tree,
                        scratch_ref.as_deref(),
                        &synth_img,
                        vol_bytes,
                    )
                })
                .await
                .map_err(|e| KelsonError::Internal(format!("ext4 synth join error: {e}")))??;
                (
                    rootfs,
                    vmstate,
                    mem,
                    MountState::Unmounted,
                    false,
                    digest,
                    false,
                    pins,
                )
            };

            // 2. Acquire a free persistent ublk slot under bounded timeout & cancellation-safe guard.
            let acquire_timeout =
                Duration::from_millis(self.shared.cfg.slot_acquire_timeout_ms.max(1));
            let permit = tokio::time::timeout(
                acquire_timeout,
                self.shared.slot_sem.clone().acquire_owned(),
            )
            .await
            .map_err(|_| {
                KelsonError::Conflict(format!(
                    "timed out after {}ms waiting for a free ublk VM slot",
                    acquire_timeout.as_millis()
                ))
            })?
            .map_err(|_| KelsonError::Internal("ublk slot semaphore closed".to_string()))?;
            let slot_idx = {
                let mut q =
                    self.shared.free_slots.lock().map_err(|_| {
                        KelsonError::Internal("free_slots mutex poisoned".to_string())
                    })?;
                q.pop_front().ok_or_else(|| {
                    KelsonError::Internal("free_slots queue unexpectedly empty".into())
                })?
            };
            let vol_id = format!("fc-{att_id}");
            let att_vol_store = self.shared.vol_store.join(&vol_id);
            let mut slot_guard = AttachSlotGuard {
                slot_idx,
                pool: Arc::clone(&self.shared.pool),
                free_slots: Arc::clone(&self.shared.free_slots),
                fc: None,
                egress: None,
                img_path: img_guard.disarm(),
                att_vol_store: att_vol_store.clone(),
                shared_vol_store: self.shared.vol_store.clone(),
                vol_id: vol_id.clone(),
                in_flight_bind: None,
                _permit: Some(permit),
                armed: true,
            };

            let pool = Arc::clone(&self.shared.pool);
            let bind_img = img_path.clone();
            let bind_store = att_vol_store.clone();
            let bind_vol_id = vol_id.clone();
            let (bind_tx, bind_rx) = oneshot::channel();
            slot_guard.in_flight_bind = Some(tokio::task::spawn_blocking(move || {
                let outcome =
                    pool.bind_and_invalidate(slot_idx, &bind_img, &bind_store, &bind_vol_id);
                let _ = bind_tx.send(outcome);
            }));
            let dev_path = bind_rx.await.map_err(|_| {
                KelsonError::Internal("ublk bind task terminated unexpectedly".into())
            })??;
            slot_guard.in_flight_bind = None;

            // 3. Spawn Firecracker (via jailer if configured, else mount ns) & load snapshot.
            let tag = att_id.as_str().replace('-', "");
            let fc =
                spawn_firecracker_vm(&self.shared.cfg, &self.shared.cfg.work_dir, &tag, slot_idx)
                    .await?;
            let vsock_path = fc.vsock_path();
            slot_guard.fc = Some(fc);

            if let Some(fc_ref) = slot_guard.fc.as_ref() {
                fc_ref
                    .load_single_drive_snapshot(
                        &snap_vmstate,
                        &snap_mem,
                        is_private_checkpoint,
                        &rootfs_path,
                        Path::new(&dev_path),
                    )
                    .await?;
            }
            drop(_cache_pins);

            // 4. Connect vsock & mount `/dev/vdb` -> `/workspace` (unless already mounted or
            //    partially mounted in RAM checkpoint).
            let mut sess = VsockHostClient::new(vsock_path.clone(), VSOCK_PORT)
                .connect_with_retry(Duration::from_secs(5))
                .await?;

            let initial_mount_state = match restored_mount_state {
                MountState::Mounted | MountState::Partial => {
                    let health: GuestResponse = sess.call(&GuestRequest::Health).await?;
                    if !matches!(health, GuestResponse::Ok { ref message, .. } if message == "alive")
                    {
                        return Err(KelsonError::ExternalTool(format!(
                            "restored checkpoint guest health check failed: {health:?}"
                        )));
                    }
                    if let Some(now_ns) = current_host_unix_time_ns() {
                        let _ = sess
                            .call_with_timeout::<_, GuestResponse>(
                                &GuestRequest::SyncClock {
                                    host_unix_time_ns: now_ns,
                                },
                                Duration::from_secs(5),
                            )
                            .await;
                    }
                    restored_mount_state
                }
                MountState::Unmounted => {
                    let prep_resp: GuestResponse = sess
                        .call(&GuestRequest::PrepareWorkspace {
                            device: "/dev/vdb".to_string(),
                            mount_point: "/workspace".to_string(),
                            host_unix_time_ns: current_host_unix_time_ns(),
                        })
                        .await?;
                    if !matches!(prep_resp, GuestResponse::ExecOutput { exit_code: 0, .. }) {
                        return Err(KelsonError::ExternalTool(format!(
                            "guest PrepareWorkspace failed: {prep_resp:?}"
                        )));
                    }
                    MountState::Mounted
                }
            };

            // 5. Start host egress proxy + vsock bridge + guest bridge (+ optional MITM CA bundle)
            // when networking is requested.
            let active_egress = if let Some(fc_ref) = slot_guard.fc.as_ref() {
                let hook = self.shared.egress_hook.read().ok().and_then(|g| g.clone());
                Self::setup_egress_for_vm(&self.shared.cfg, &spec, &att_id, hook, fc_ref, &mut sess)
                    .await?
            } else {
                None
            };
            let egress_proxy_url = active_egress.as_ref().map(|e| e.proxy_url.clone());
            let egress_ca_bundle_path = active_egress
                .as_ref()
                .and_then(|e| e.ca_bundle_path.clone());
            slot_guard.egress = active_egress;

            let init_writes = {
                let pool_w = Arc::clone(&self.shared.pool);
                tokio::task::spawn_blocking(move || pool_w.slot_writes(slot_idx))
                    .await
                    .map_err(|e| KelsonError::Internal(format!("slot_writes join error: {e}")))??
            };

            let deadline = compute_attachment_deadline(Instant::now(), spec.max_duration_sec)?;
            let max_duration_sec = spec.max_duration_sec;

            let attach_ms = start.elapsed().as_secs_f64() * 1000.0;
            let handle = AttachmentHandle {
                attachment_id: att_id.clone(),
                workspace_id: ws_id.clone(),
                branch: branch.clone(),
                base_version: base_version.clone(),
                spec,
                attach_ms,
                main_diverged,
                isolated_from_checkpoint,
            };
            let (fc_opt, egress_opt, permit) = slot_guard.disarm();
            let vm_proc = fc_opt.as_ref().map(|f| Arc::clone(&f.proc));
            let active_att = Arc::new(ActiveFcAttachment {
                handle: handle.clone(),
                slot_idx,
                img_path,
                vsock_path,
                rootfs_path,
                att_vol_store,
                shared_vol_store: self.shared.vol_store.clone(),
                vol_id,
                deadline,
                vm_proc,
                egress: Mutex::new(egress_opt),
                egress_proxy_url,
                egress_ca_bundle_path,
                watchdog: Mutex::new(None),
                last_scratch_warning: Mutex::new(None),
                pool: Arc::clone(&self.shared.pool),
                free_slots: Arc::clone(&self.shared.free_slots),
                released: AtomicBool::new(false),
                state: Arc::new(AsyncMutex::new(FcAttachmentState {
                    base_tree,
                    base_version,
                    base_block_manifest_ref,
                    base_scratch_digest,
                    fc: fc_opt,
                    vsock: Some(sess),
                    mount_state: initial_mount_state,
                    needs_flush: initial_mount_state == MountState::Partial,
                    released: false,
                    last_ublk_writes: init_writes,
                    dirty_since_commit: dirty_initial,
                    h1_ms: None,
                })),
                _permit: permit,
            });
            {
                let mut map =
                    self.shared.active.lock().map_err(|_| {
                        KelsonError::Internal("fc active mutex poisoned".to_string())
                    })?;
                if let Some(wd) = self.spawn_max_duration_watchdog(&att_id, max_duration_sec)
                    && let Ok(mut guard) = active_att.watchdog.lock()
                {
                    *guard = Some(wd);
                }
                map.insert(att_id.clone(), Arc::clone(&active_att));
            }
            Ok(handle)
        }

        fn get_att(&self, att_id: &AttachmentId) -> Result<Arc<ActiveFcAttachment>> {
            let map = self
                .shared
                .active
                .lock()
                .map_err(|_| KelsonError::Internal("fc active mutex poisoned".to_string()))?;
            map.get(att_id)
                .cloned()
                .ok_or_else(|| KelsonError::NotFound(format!("attachment {att_id}")))
        }

        /// Sends a request over the attachment's vsock session, taking ownership across the
        /// await so any timeout, abort, or error drops the potentially desynced stream and forces
        /// a clean reconnect on the next RPC.
        async fn vsock_call_locked(
            vsock_path: &Path,
            st: &mut FcAttachmentState,
            req: &GuestRequest,
            timeout: Duration,
        ) -> Result<GuestResponse> {
            let mut sess = match st.vsock.take() {
                Some(s) => s,
                None => {
                    VsockHostClient::new(vsock_path.to_path_buf(), VSOCK_PORT)
                        .connect_with_retry(Duration::from_secs(5))
                        .await?
                }
            };
            let resp = sess.call_with_timeout(req, timeout).await?;
            st.vsock = Some(sess);
            Ok(resp)
        }

        async fn ensure_mounted_locked(
            &self,
            vsock_path: &Path,
            slot_idx: usize,
            st: &mut FcAttachmentState,
        ) -> Result<()> {
            if st.mount_state == MountState::Mounted {
                return Ok(());
            }
            // Transition to `MountState::Partial` + `needs_flush = true` BEFORE awaiting
            // `PrepareWorkspace` so vsock timeout, error, or future cancellation mid-await
            // NEVER leaves stale `MountState::Unmounted` while `/dev/vdb` may already be
            // live-mounted RW at `/workspace` inside the guest.
            st.mount_state = MountState::Partial;
            st.needs_flush = true;
            let prep_resp: GuestResponse = Self::vsock_call_locked(
                vsock_path,
                st,
                &GuestRequest::PrepareWorkspace {
                    device: "/dev/vdb".to_string(),
                    mount_point: "/workspace".to_string(),
                    host_unix_time_ns: current_host_unix_time_ns(),
                },
                Duration::from_secs(30),
            )
            .await?;
            if !matches!(prep_resp, GuestResponse::ExecOutput { exit_code: 0, .. }) {
                return Err(KelsonError::ExternalTool(format!(
                    "guest PrepareWorkspace remount failed: {prep_resp:?}"
                )));
            }
            // Guest `/dev/vdb` is now live-mounted RW at `/workspace`; record `MountState::Mounted`
            // and clear `needs_flush` / `h1_ms` BEFORE awaiting `pool_w.slot_writes(slot_idx)`
            // so a transient `ublkd` stats failure or cancellation across `.await` never leaves
            // `MountState::Partial` or `Unmounted`.
            st.h1_ms = None;
            st.mount_state = MountState::Mounted;
            st.needs_flush = false;
            if !st.dirty_since_commit {
                let pool_w = Arc::clone(&self.shared.pool);
                let cur_writes = tokio::task::spawn_blocking(move || pool_w.slot_writes(slot_idx))
                    .await
                    .map_err(|e| KelsonError::Internal(format!("slot_writes join error: {e}")))??;
                st.last_ublk_writes = cur_writes;
            }
            Ok(())
        }

        async fn unmount_keep_vm_alive_locked(
            &self,
            vsock_path: &Path,
            slot_idx: usize,
            st: &mut FcAttachmentState,
        ) -> Result<f64> {
            if st.mount_state == MountState::Unmounted {
                if st.needs_flush {
                    let h1_start = Instant::now();
                    let pool_f = Arc::clone(&self.shared.pool);
                    tokio::task::spawn_blocking(move || pool_f.flush(slot_idx))
                        .await
                        .map_err(|e| {
                            KelsonError::Internal(format!("ublk flush join error: {e}"))
                        })??;
                    st.needs_flush = false;
                    let h1_elapsed =
                        st.h1_ms.unwrap_or(0.0) + h1_start.elapsed().as_secs_f64() * 1000.0;
                    st.h1_ms = Some(h1_elapsed);
                    return Ok(h1_elapsed);
                }
                return Ok(st.h1_ms.unwrap_or(0.0));
            }
            let h1_start = Instant::now();
            // Transition to `MountState::Partial` + `needs_flush = true` BEFORE awaiting
            // `Handoff` so cancellation/timeout after the guest unmounts `/workspace` NEVER
            // leaves stale `MountState::Mounted` (which would cause `exec` to skip remounting
            // or cause `SyncWorkspace` to fail permanently).
            st.mount_state = MountState::Partial;
            st.needs_flush = true;
            let resp: GuestResponse = Self::vsock_call_locked(
                vsock_path,
                st,
                &GuestRequest::Handoff {
                    mount_point: "/workspace".to_string(),
                    freeze_only: false,
                },
                Duration::from_secs(30),
            )
            .await?;
            if !matches!(resp, GuestResponse::ExecOutput { exit_code: 0, .. }) {
                return Err(KelsonError::ExternalTool(format!(
                    "guest Handoff unmount failed: {resp:?}"
                )));
            }
            // Guest `/workspace` is now unmounted; record `MountState::Unmounted` and keep
            // `needs_flush = true` BEFORE calling `pool_f.flush` so a transient ublkd flush error
            // never leaves `MountState::Partial`/`Mounted` (and retried flush skips re-Handoff).
            st.mount_state = MountState::Unmounted;
            st.needs_flush = true;
            // Ensure ublkd flushes any remaining volatile dirty pages before host ext4-view reads.
            let pool_f = Arc::clone(&self.shared.pool);
            tokio::task::spawn_blocking(move || pool_f.flush(slot_idx))
                .await
                .map_err(|e| KelsonError::Internal(format!("ublk flush join error: {e}")))??;
            st.needs_flush = false;
            let h1_elapsed = h1_start.elapsed().as_secs_f64() * 1000.0;
            st.h1_ms = Some(h1_elapsed);
            Ok(h1_elapsed)
        }

        fn build_staged_tx_blocking(
            ws_store: &WorkspaceStore,
            ws_id: &WorkspaceId,
            branch: &BranchName,
            att_id: &AttachmentId,
            img_path: &Path,
            base_tree: &FileTree,
            base_version: &VersionId,
        ) -> Result<(kelson_fs::WorkspaceTx, usize)> {
            let prov = Provenance {
                session_id: None,
                entry_id: None,
                tool_call_id: None,
                compute_id: Some(att_id.clone()),
                actor: Actor::Harness,
                timestamp: Utc::now(),
            };
            let mut tx = ws_store.begin_at_version(ws_id, branch, base_version, prov)?;
            let policy = tx.policy().clone();
            let delta_count = replay_ext4_delta_to_tx(base_tree, img_path, &policy, &mut tx)?;
            Ok((tx, delta_count))
        }

        fn resolve_guest_cwd(cwd: Option<&str>) -> Result<String> {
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
    }

    impl ComputeBackend for FirecrackerComputeBackend {
        fn backend_name(&self) -> &'static str {
            "firecracker-ublk"
        }

        fn take_scratch_warning(&self, attachment_id: &AttachmentId) -> Option<String> {
            let att = self.get_att(attachment_id).ok()?;
            att.last_scratch_warning
                .lock()
                .ok()
                .and_then(|mut g| g.take())
        }

        fn set_egress_hook(&self, hook: Option<Arc<dyn EgressRequestHook>>) {
            if let Ok(mut guard) = self.shared.egress_hook.write() {
                *guard = hook.clone();
            }
            if let Ok(map) = self.shared.active.lock() {
                for att in map.values() {
                    if let Ok(guard) = att.egress.lock()
                        && let Some(ref active) = *guard
                    {
                        active.backend.set_request_hook(hook.clone());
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
                if spec.gpu.is_some() {
                    return Err(KelsonError::InvalidArgument(
                        "Firecracker does not support VFIO GPU passthrough; route to CloudHypervisorGpuPlan"
                            .to_string(),
                    ));
                }
                validate_vm_resource_limits(spec.vcpu, spec.memory_mib)?;
                crate::local::validate_max_duration_sec(spec.max_duration_sec)?;
                let ws_store_bg = self.ws_store.clone();
                let ws_id_bg = ws_id.clone();
                let branch_bg = branch.clone();
                let head =
                    tokio::task::spawn_blocking(move || ws_store_bg.head(&ws_id_bg, &branch_bg))
                        .await
                        .map_err(|e| {
                            KelsonError::Internal(format!("attach head lookup join error: {e}"))
                        })??;
                self.attach_with_snapshot(ws_id, branch, head, spec, false, None, None)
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
                let tx_store_bg = Arc::clone(&self.tx_store);
                let ws_store_bg = self.ws_store.clone();
                let cp_id_bg = checkpoint_id.clone();
                let work_dir_bg = self.shared.cfg.work_dir.clone();
                let (cp, isolated_branch, main_diverged, real_cp_dir) =
                    tokio::task::spawn_blocking(move || -> Result<_> {
                        let cp = tx_store_bg.get_checkpoint(&cp_id_bg)?;
                        if cp.spec.gpu.is_some() {
                            return Err(KelsonError::InvalidArgument(format!(
                                "checkpoint {cp_id_bg} requires GPU ({:?}), which is not supported by Firecracker CPU backend",
                                cp.spec.gpu
                            )));
                        }
                        validate_vm_resource_limits(cp.spec.vcpu, cp.spec.memory_mib)?;
                        crate::local::validate_max_duration_sec(cp.spec.max_duration_sec)?;
                        let main = BranchName::main_branch();
                        let current_main = ws_store_bg.head(&cp.bound_workspace_id, &main)?;
                        let main_diverged = current_main != cp.bound_version_id;

                        let suffix_id = AttachmentId::generate();
                        let suffix = &suffix_id.as_str()[suffix_id.as_str().len() - 12..];
                        let isolated_branch =
                            BranchName::new(format!("resume/{}-{suffix}", cp_id_bg.as_str()));
                        ws_store_bg.fork_branch(
                            &cp.bound_workspace_id,
                            &cp.bound_version_id,
                            &isolated_branch,
                        )?;

                        let real_cp_dir =
                            resolve_fc_checkpoint_dir(&cp.snapshot_uri, &work_dir_bg, &cp_id_bg);
                        Ok((cp, isolated_branch, main_diverged, real_cp_dir))
                    })
                    .await
                    .map_err(|e| {
                        KelsonError::Internal(format!("resume metadata prepare join error: {e}"))
                    })??;
                match self
                    .attach_with_snapshot(
                        &cp.bound_workspace_id,
                        &isolated_branch,
                        cp.bound_version_id,
                        cp.spec,
                        main_diverged,
                        Some(checkpoint_id.clone()),
                        real_cp_dir,
                    )
                    .await
                {
                    Ok(handle) => Ok(handle),
                    Err(err) => {
                        let ws_clean = self.ws_store.clone();
                        let ws_id_clean = cp.bound_workspace_id.clone();
                        let br_clean = isolated_branch.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = ws_clean.delete_branch(&ws_id_clean, &br_clean);
                        })
                        .await;
                        Err(err)
                    }
                }
            })
        }

        fn exec<'a>(
            &'a self,
            attachment_id: &'a AttachmentId,
            cmd: &'a str,
        ) -> BoxFuture<'a, Result<ExecResult>> {
            Box::pin(async move {
                let att = self.get_att(attachment_id)?;
                let effective_ms =
                    resolve_exec_timeout_ms(Some(DEFAULT_GUEST_EXEC_TIMEOUT_MS), att.deadline)?;
                let (exec_uid, exec_gid) = configured_guest_exec_ids();

                if att.egress_proxy_url.is_some()
                    || att.egress_ca_bundle_path.is_some()
                    || exec_uid.is_some()
                    || exec_gid.is_some()
                {
                    let mut env = BTreeMap::new();
                    merge_proxy_env(
                        &mut env,
                        att.egress_proxy_url.as_deref(),
                        att.egress_ca_bundle_path.as_deref(),
                    );
                    let det = self
                        .exec_detailed(
                            attachment_id,
                            ExecSpec {
                                command: ExecCommand::Shell(cmd.to_string()),
                                cwd: None,
                                env,
                                inherit_env: true,
                                timeout_ms: Some(effective_ms),
                            },
                        )
                        .await?;
                    let mut stdout = Vec::new();
                    let mut stderr = Vec::new();
                    for chunk in det.chunks {
                        match chunk.stream {
                            ExecStream::Stdout => stdout.extend_from_slice(&chunk.data),
                            ExecStream::Stderr => stderr.extend_from_slice(&chunk.data),
                        }
                    }
                    let exit_code = match det.status {
                        ExecStatus::Exited(c) => c,
                        ExecStatus::Timeout => {
                            stderr.extend_from_slice(b"\n[command timed out]\n");
                            124
                        }
                        ExecStatus::SpawnError(msg) => return Err(KelsonError::ExternalTool(msg)),
                    };
                    return Ok(ExecResult {
                        exit_code,
                        stdout: String::from_utf8_lossy(&stdout).into_owned(),
                        stderr: String::from_utf8_lossy(&stderr).into_owned(),
                        duration_ms: det.duration_ms,
                    });
                }

                let mut st = att.state.lock().await;
                att.ensure_not_released(&st)?;
                self.ensure_mounted_locked(&att.vsock_path, att.slot_idx, &mut st)
                    .await?;
                let start = Instant::now();
                let vsock_timeout =
                    Duration::from_millis(effective_ms.saturating_add(VSOCK_EXEC_TIMEOUT_GRACE_MS));
                let resp: GuestResponse = Self::vsock_call_locked(
                    &att.vsock_path,
                    &mut st,
                    &GuestRequest::Exec {
                        cmd: cmd.to_string(),
                        cwd: "/workspace".to_string(),
                    },
                    vsock_timeout,
                )
                .await?;
                let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
                match resp {
                    GuestResponse::ExecOutput {
                        exit_code,
                        stdout,
                        stderr,
                    } => Ok(ExecResult {
                        exit_code,
                        stdout,
                        stderr,
                        duration_ms,
                    }),
                    GuestResponse::Error { message } => Err(KelsonError::ExternalTool(message)),
                    other => Err(KelsonError::ExternalTool(format!(
                        "unexpected guest exec response: {other:?}"
                    ))),
                }
            })
        }

        fn exec_detailed<'a>(
            &'a self,
            attachment_id: &'a AttachmentId,
            mut spec: ExecSpec,
        ) -> BoxFuture<'a, Result<ExecDetailedResult>> {
            Box::pin(async move {
                let att = self.get_att(attachment_id)?;
                let effective_ms = resolve_exec_timeout_ms(spec.timeout_ms, att.deadline)?;
                merge_proxy_env(
                    &mut spec.env,
                    att.egress_proxy_url.as_deref(),
                    att.egress_ca_bundle_path.as_deref(),
                );
                let (exec_uid, exec_gid) = configured_guest_exec_ids();

                let mut st = att.state.lock().await;
                att.ensure_not_released(&st)?;
                self.ensure_mounted_locked(&att.vsock_path, att.slot_idx, &mut st)
                    .await?;
                let cwd = Self::resolve_guest_cwd(spec.cwd.as_deref())?;
                let (command, argv) = match spec.command {
                    ExecCommand::Shell(s) => (Some(s), None),
                    ExecCommand::Argv(a) => (None, Some(a)),
                };
                let vsock_timeout =
                    Duration::from_millis(effective_ms.saturating_add(VSOCK_EXEC_TIMEOUT_GRACE_MS));
                let req = GuestRequest::ExecDetailed {
                    command,
                    argv,
                    cwd,
                    env: spec.env,
                    inherit_env: spec.inherit_env,
                    timeout_ms: Some(effective_ms),
                    exec_uid,
                    exec_gid,
                };

                let start = Instant::now();
                let resp: GuestResponse =
                    Self::vsock_call_locked(&att.vsock_path, &mut st, &req, vsock_timeout).await?;
                let duration_ms = start.elapsed().as_secs_f64() * 1000.0;

                match resp {
                    GuestResponse::ExecDetailedOutput {
                        outcome,
                        exit_code,
                        error,
                        chunks,
                    } => {
                        let mut parsed_chunks = Vec::with_capacity(chunks.len());
                        for c in chunks {
                            let data = BASE64.decode(c.data_b64).map_err(|e| {
                                KelsonError::ExternalTool(format!("invalid base64 from guest: {e}"))
                            })?;
                            let stream = if c.stream == "stderr" {
                                ExecStream::Stderr
                            } else {
                                ExecStream::Stdout
                            };
                            parsed_chunks.push(ExecChunk { stream, data });
                        }
                        let status = match outcome.as_str() {
                            "exited" => ExecStatus::Exited(exit_code.unwrap_or(0)),
                            "timeout" => ExecStatus::Timeout,
                            _ => ExecStatus::SpawnError(
                                error.unwrap_or_else(|| "guest spawn error".to_string()),
                            ),
                        };
                        Ok(ExecDetailedResult {
                            status,
                            chunks: parsed_chunks,
                            duration_ms,
                        })
                    }
                    GuestResponse::Error { message } => Err(KelsonError::ExternalTool(message)),
                    other => Err(KelsonError::ExternalTool(format!(
                        "unexpected guest exec_detailed response: {other:?}"
                    ))),
                }
            })
        }

        fn exec_stream<'a>(
            &'a self,
            attachment_id: &'a AttachmentId,
            mut spec: ExecSpec,
            tx: tokio::sync::mpsc::Sender<ExecChunk>,
        ) -> BoxFuture<'a, Result<ExecDetailedResult>> {
            Box::pin(async move {
                let att = self.get_att(attachment_id)?;
                let effective_ms = resolve_exec_timeout_ms(spec.timeout_ms, att.deadline)?;
                merge_proxy_env(
                    &mut spec.env,
                    att.egress_proxy_url.as_deref(),
                    att.egress_ca_bundle_path.as_deref(),
                );
                let (exec_uid, exec_gid) = configured_guest_exec_ids();

                let mut st = att.state.lock().await;
                att.ensure_not_released(&st)?;
                self.ensure_mounted_locked(&att.vsock_path, att.slot_idx, &mut st)
                    .await?;
                let cwd = Self::resolve_guest_cwd(spec.cwd.as_deref())?;
                let (command, argv) = match spec.command {
                    ExecCommand::Shell(s) => (Some(s), None),
                    ExecCommand::Argv(a) => (None, Some(a)),
                };
                let vsock_timeout =
                    Duration::from_millis(effective_ms.saturating_add(VSOCK_EXEC_TIMEOUT_GRACE_MS));
                let req = GuestRequest::ExecStream {
                    command,
                    argv,
                    cwd,
                    env: spec.env,
                    inherit_env: spec.inherit_env,
                    timeout_ms: Some(effective_ms),
                    exec_uid,
                    exec_gid,
                };

                let mut sess = match st.vsock.take() {
                    Some(s) => s,
                    None => {
                        VsockHostClient::new(att.vsock_path.clone(), VSOCK_PORT)
                            .connect_with_retry(Duration::from_secs(5))
                            .await?
                    }
                };

                let start = Instant::now();
                let final_status: Arc<Mutex<Option<ExecStatus>>> = Arc::new(Mutex::new(None));
                let final_status_cb = Arc::clone(&final_status);
                let streamed_bytes = Arc::new(AtomicUsize::new(0));
                let streamed_bytes_cb = Arc::clone(&streamed_bytes);
                let truncated_emitted = Arc::new(AtomicBool::new(false));
                let truncated_emitted_cb = Arc::clone(&truncated_emitted);
                let receiver_closed = Arc::new(AtomicBool::new(false));
                let receiver_closed_cb = Arc::clone(&receiver_closed);
                let stream_res = sess
                    .call_stream_async_cancellable(
                        &req,
                        vsock_timeout,
                        tx.closed(),
                        |resp: GuestResponse| {
                            let tx_ref = tx.clone();
                            let status_slot = Arc::clone(&final_status_cb);
                            let bytes_ctr = Arc::clone(&streamed_bytes_cb);
                            let trunc_flag = Arc::clone(&truncated_emitted_cb);
                            let closed_flag = Arc::clone(&receiver_closed_cb);
                            async move {
                                match resp {
                                    GuestResponse::StreamChunk { stream, data_b64 } => {
                                        if tx_ref.is_closed() {
                                            closed_flag.store(true, Ordering::SeqCst);
                                            return Ok(false);
                                        }
                                        let prev = bytes_ctr.load(Ordering::Relaxed);
                                        if prev >= MAX_EXEC_STREAM_OUTPUT_BYTES {
                                            if !trunc_flag.swap(true, Ordering::SeqCst)
                                                && tx_ref
                                                    .send(ExecChunk {
                                                        stream: ExecStream::Stderr,
                                                        data: b"\n[output truncated at 8 MiB]\n"
                                                            .to_vec(),
                                                    })
                                                    .await
                                                    .is_err()
                                            {
                                                closed_flag.store(true, Ordering::SeqCst);
                                                return Ok(false);
                                            }
                                            return Ok(true);
                                        }
                                        let mut data = BASE64.decode(data_b64).map_err(|e| {
                                            KelsonError::ExternalTool(format!(
                                                "invalid base64 chunk from guest: {e}"
                                            ))
                                        })?;
                                        let rem = MAX_EXEC_STREAM_OUTPUT_BYTES.saturating_sub(prev);
                                        let was_truncated = data.len() > rem;
                                        if was_truncated {
                                            data.truncate(rem);
                                        }
                                        bytes_ctr.fetch_add(data.len(), Ordering::Relaxed);
                                        let strm = if stream == "stderr" {
                                            ExecStream::Stderr
                                        } else {
                                            ExecStream::Stdout
                                        };
                                        if !data.is_empty()
                                            && tx_ref
                                                .send(ExecChunk { stream: strm, data })
                                                .await
                                                .is_err()
                                        {
                                            closed_flag.store(true, Ordering::SeqCst);
                                            return Ok(false);
                                        }
                                        if was_truncated
                                            && !trunc_flag.swap(true, Ordering::SeqCst)
                                            && tx_ref
                                                .send(ExecChunk {
                                                    stream: ExecStream::Stderr,
                                                    data: b"\n[output truncated at 8 MiB]\n"
                                                        .to_vec(),
                                                })
                                                .await
                                                .is_err()
                                        {
                                            closed_flag.store(true, Ordering::SeqCst);
                                            return Ok(false);
                                        }
                                        Ok(true)
                                    }
                                    GuestResponse::StreamEnd {
                                        outcome,
                                        exit_code,
                                        error,
                                    } => {
                                        let status = match outcome.as_str() {
                                            "exited" => ExecStatus::Exited(exit_code.unwrap_or(0)),
                                            "timeout" => ExecStatus::Timeout,
                                            _ => {
                                                ExecStatus::SpawnError(error.unwrap_or_else(|| {
                                                    "guest spawn error".to_string()
                                                }))
                                            }
                                        };
                                        if let Ok(mut guard) = status_slot.lock() {
                                            *guard = Some(status);
                                        }
                                        Ok(false)
                                    }
                                    GuestResponse::Error { message } => {
                                        Err(KelsonError::ExternalTool(message))
                                    }
                                    other => Err(KelsonError::ExternalTool(format!(
                                        "unexpected guest exec_stream frame: {other:?}"
                                    ))),
                                }
                            }
                        },
                    )
                    .await;

                let cancelled_by_disconnect = stream_res?;
                if cancelled_by_disconnect || receiver_closed.load(Ordering::SeqCst) {
                    // Close vsock immediately (do not return `sess` to `st.vsock`) so the guest
                    // agent detects disconnect and SIGKILLs the running process group right away.
                    drop(sess);
                    return Err(KelsonError::Conflict(
                        "exec_stream receiver closed; aborted guest stream".to_string(),
                    ));
                }
                st.vsock = Some(sess);
                let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
                let status = final_status
                    .lock()
                    .ok()
                    .and_then(|mut g| g.take())
                    .ok_or_else(|| {
                        KelsonError::ExternalTool(
                            "guest exec_stream ended without StreamEnd frame".to_string(),
                        )
                    })?;
                Ok(ExecDetailedResult {
                    status,
                    chunks: Vec::new(),
                    duration_ms,
                })
            })
        }

        fn staged_diff<'a>(
            &'a self,
            attachment_id: &'a AttachmentId,
        ) -> BoxFuture<'a, Result<StagedReport>> {
            Box::pin(async move {
                let att = self.get_att(attachment_id)?;
                let mut st = att.state.lock().await;
                att.ensure_not_released(&st)?;
                match st.mount_state {
                    MountState::Mounted => {
                        let resp: GuestResponse = Self::vsock_call_locked(
                            &att.vsock_path,
                            &mut st,
                            &GuestRequest::SyncWorkspace {
                                mount_point: "/workspace".to_string(),
                            },
                            Duration::from_secs(30),
                        )
                        .await?;
                        if !matches!(resp, GuestResponse::ExecOutput { exit_code: 0, .. }) {
                            return Err(KelsonError::ExternalTool(format!(
                                "guest SyncWorkspace failed: {resp:?}"
                            )));
                        }
                        let pool_w = Arc::clone(&self.shared.pool);
                        let slot_idx = att.slot_idx;
                        let cur_writes =
                            tokio::task::spawn_blocking(move || pool_w.slot_writes(slot_idx))
                                .await
                                .map_err(|e| {
                                    KelsonError::Internal(format!("slot_writes join error: {e}"))
                                })??;
                        if !st.dirty_since_commit && cur_writes == st.last_ublk_writes {
                            return Ok(StagedReport {
                                changes: Vec::new(),
                                unified_diff: String::new(),
                            });
                        }
                        st.dirty_since_commit = true;
                        self.unmount_keep_vm_alive_locked(&att.vsock_path, att.slot_idx, &mut st)
                            .await?;
                    }
                    MountState::Partial => {
                        // In `MountState::Partial`, `/workspace` may be live-mounted OR already
                        // unmounted after a cancelled `PrepareWorkspace`/`Handoff`. Skip
                        // `SyncWorkspace` (which fails if already unmounted) and conservatively
                        // run idempotent `Handoff` + `pool.flush` before diffing the ext4 view.
                        st.dirty_since_commit = true;
                        self.unmount_keep_vm_alive_locked(&att.vsock_path, att.slot_idx, &mut st)
                            .await?;
                    }
                    MountState::Unmounted => {
                        if !st.dirty_since_commit && !st.needs_flush {
                            return Ok(StagedReport {
                                changes: Vec::new(),
                                unified_diff: String::new(),
                            });
                        } else if st.needs_flush {
                            self.unmount_keep_vm_alive_locked(
                                &att.vsock_path,
                                att.slot_idx,
                                &mut st,
                            )
                            .await?;
                        }
                    }
                }
                let ws_store = self.ws_store.clone();
                let ws_id = att.handle.workspace_id.clone();
                let branch = att.handle.branch.clone();
                let att_id = att.handle.attachment_id.clone();
                let img_path = att.img_path.clone();
                let base_tree = st.base_tree.clone();
                let base_version = st.base_version.clone();
                tokio::task::spawn_blocking(move || -> Result<StagedReport> {
                    let (tx, _) = Self::build_staged_tx_blocking(
                        &ws_store,
                        &ws_id,
                        &branch,
                        &att_id,
                        &img_path,
                        &base_tree,
                        &base_version,
                    )?;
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
                let att = self.get_att(attachment_id)?;
                let mut st = att.state.lock().await;
                att.ensure_not_released(&st)?;
                st.dirty_since_commit = true;
                let handoff_h1_ms = self
                    .unmount_keep_vm_alive_locked(&att.vsock_path, att.slot_idx, &mut st)
                    .await?;
                let h2_start = Instant::now();

                let pool = Arc::clone(&self.shared.pool);
                let slot_idx = att.slot_idx;
                let cur_writes = tokio::task::spawn_blocking(move || -> Result<u64> {
                    let _ = pool.commit_cow(slot_idx)?;
                    pool.slot_writes(slot_idx)
                })
                .await
                .map_err(|e| {
                    KelsonError::Internal(format!("commit_cow/slot_writes join error: {e}"))
                })??;

                struct CommittedFcOutput {
                    commit: kelson_fs::Commit,
                    new_tree: FileTree,
                    changed_files: usize,
                    next_ref: Option<String>,
                    next_digest: Option<[u8; 32]>,
                    scratch_warning: Option<String>,
                }

                let ws_store = self.ws_store.clone();
                let ws_id = att.handle.workspace_id.clone();
                let branch = att.handle.branch.clone();
                let att_id = att.handle.attachment_id.clone();
                let img_path = att.img_path.clone();
                let base_tree = st.base_tree.clone();
                let base_version = st.base_version.clone();
                let base_ref = st.base_block_manifest_ref.clone();
                let base_digest = st.base_scratch_digest;
                let msg = message.to_string();
                let committed =
                    tokio::task::spawn_blocking(move || -> Result<CommittedFcOutput> {
                        let (mut tx, changed_files) = Self::build_staged_tx_blocking(
                            &ws_store,
                            &ws_id,
                            &branch,
                            &att_id,
                            &img_path,
                            &base_tree,
                            &base_version,
                        )?;
                        let state_symlinks = extract_tree_symlinks(tx.working_tree());
                        let scratch_outcome =
                            snapshot_ext4_scratch_to_block_with_state_symlinks_graceful(
                                &ws_store,
                                &ws_id,
                                &branch,
                                base_ref.as_deref(),
                                base_digest,
                                &img_path,
                                &state_symlinks,
                            )?;
                        let mut scratch_warning: Option<String> = None;
                        let (next_ref, next_digest) = match scratch_outcome {
                            ScratchBlockOutcome::Snapshot(ScratchSnapshotOutcome::Unchanged) => {
                                (base_ref, base_digest)
                            }
                            ScratchBlockOutcome::Snapshot(ScratchSnapshotOutcome::Cleared) => {
                                tx.clear_block_manifest_ref();
                                (None, None)
                            }
                            ScratchBlockOutcome::Snapshot(ScratchSnapshotOutcome::Updated {
                                manifest_ref,
                                digest,
                            }) => {
                                tx.set_block_manifest_ref(manifest_ref.clone());
                                (Some(manifest_ref), Some(digest))
                            }
                            ScratchBlockOutcome::SkippedOverflow { reason } => {
                                tracing::warn!(
                                    ws = %ws_id,
                                    branch = %branch,
                                    attachment_id = %att_id,
                                    error = %reason,
                                    "Firecracker scratch subtree exceeds kelson-block limit; committing source FileTree and skipping oversized scratch block snapshot"
                                );
                                scratch_warning = Some(format!(
                                    "scratch snapshot skipped ({reason}); source files committed cleanly"
                                ));
                                (base_ref, base_digest)
                            }
                        };
                        let new_tree = tx.working_tree().clone();
                        let commit = tx.commit(&msg)?;
                        Ok(CommittedFcOutput {
                            commit,
                            new_tree,
                            changed_files,
                            next_ref,
                            next_digest,
                            scratch_warning,
                        })
                    })
                    .await
                    .map_err(|e| {
                        KelsonError::Internal(format!("commit_staged join error: {e}"))
                    })??;

                let handoff_h2_ms = h2_start.elapsed().as_secs_f64() * 1000.0;

                st.base_tree = committed.new_tree;
                st.base_version = committed.commit.id.clone();
                st.base_block_manifest_ref = committed.next_ref;
                st.base_scratch_digest = committed.next_digest;
                st.dirty_since_commit = false;
                st.last_ublk_writes = cur_writes;
                if let Ok(mut warn_slot) = att.last_scratch_warning.lock() {
                    *warn_slot = committed.scratch_warning;
                }

                Ok(CommitAttachmentResult {
                    commit: committed.commit,
                    metrics: HandoffMetrics {
                        handoff_h1_ms,
                        handoff_h2_ms,
                        changed_files: committed.changed_files,
                    },
                })
            })
        }

        fn commit_staged_if_dirty<'a>(
            &'a self,
            attachment_id: &'a AttachmentId,
            message: &'a str,
        ) -> BoxFuture<'a, Result<Option<CommitAttachmentResult>>> {
            Box::pin(async move {
                let att = self.get_att(attachment_id)?;
                let mut st = att.state.lock().await;
                att.ensure_not_released(&st)?;
                match st.mount_state {
                    MountState::Mounted => {
                        let resp: GuestResponse = Self::vsock_call_locked(
                            &att.vsock_path,
                            &mut st,
                            &GuestRequest::SyncWorkspace {
                                mount_point: "/workspace".to_string(),
                            },
                            Duration::from_secs(30),
                        )
                        .await?;
                        if !matches!(resp, GuestResponse::ExecOutput { exit_code: 0, .. }) {
                            return Err(KelsonError::ExternalTool(format!(
                                "guest SyncWorkspace failed: {resp:?}"
                            )));
                        }
                        let pool_w = Arc::clone(&self.shared.pool);
                        let slot_idx = att.slot_idx;
                        let cur_writes =
                            tokio::task::spawn_blocking(move || pool_w.slot_writes(slot_idx))
                                .await
                                .map_err(|e| {
                                    KelsonError::Internal(format!("slot_writes join error: {e}"))
                                })??;
                        if !st.dirty_since_commit && cur_writes == st.last_ublk_writes {
                            return Ok(None);
                        }
                        st.dirty_since_commit = true;
                    }
                    MountState::Partial => {
                        // In `MountState::Partial`, `/workspace` may be live-mounted OR already
                        // unmounted after a cancelled `PrepareWorkspace`/`Handoff`. Skip
                        // `SyncWorkspace` and conservatively run idempotent `Handoff` + flush.
                        st.dirty_since_commit = true;
                    }
                    MountState::Unmounted => {
                        if !st.dirty_since_commit && !st.needs_flush {
                            return Ok(None);
                        }
                    }
                }

                let handoff_h1_ms = self
                    .unmount_keep_vm_alive_locked(&att.vsock_path, att.slot_idx, &mut st)
                    .await?;
                let h2_start = Instant::now();
                let pool = Arc::clone(&self.shared.pool);
                let slot_idx = att.slot_idx;
                let cur_writes = tokio::task::spawn_blocking(move || -> Result<u64> {
                    let _ = pool.commit_cow(slot_idx)?;
                    pool.slot_writes(slot_idx)
                })
                .await
                .map_err(|e| {
                    KelsonError::Internal(format!("commit_cow/slot_writes join error: {e}"))
                })??;

                struct CommittedFcOutput {
                    commit: kelson_fs::Commit,
                    new_tree: FileTree,
                    changed_files: usize,
                    next_ref: Option<String>,
                    next_digest: Option<[u8; 32]>,
                }

                let ws_store = self.ws_store.clone();
                let ws_id = att.handle.workspace_id.clone();
                let branch = att.handle.branch.clone();
                let att_id = att.handle.attachment_id.clone();
                let img_path = att.img_path.clone();
                let base_tree = st.base_tree.clone();
                let base_version = st.base_version.clone();
                let base_ref = st.base_block_manifest_ref.clone();
                let base_digest = st.base_scratch_digest;
                let msg = message.to_string();
                let (commit_opt, scratch_warning) =
                    tokio::task::spawn_blocking(
                        move || -> Result<(Option<CommittedFcOutput>, Option<String>)> {
                            let (mut tx, changed_files) = Self::build_staged_tx_blocking(
                                &ws_store,
                                &ws_id,
                                &branch,
                                &att_id,
                                &img_path,
                                &base_tree,
                                &base_version,
                            )?;
                            let state_symlinks = extract_tree_symlinks(tx.working_tree());
                            let scratch_outcome =
                                snapshot_ext4_scratch_to_block_with_state_symlinks_graceful(
                                    &ws_store,
                                    &ws_id,
                                    &branch,
                                    base_ref.as_deref(),
                                    base_digest,
                                    &img_path,
                                    &state_symlinks,
                                )?;
                            let mut scratch_warning: Option<String> = None;
                            let (scratch_changed, next_ref, next_digest) = match scratch_outcome {
                                ScratchBlockOutcome::Snapshot(
                                    ScratchSnapshotOutcome::Unchanged,
                                ) => (false, base_ref, base_digest),
                                ScratchBlockOutcome::Snapshot(ScratchSnapshotOutcome::Cleared) => {
                                    tx.clear_block_manifest_ref();
                                    (true, None, None)
                                }
                                ScratchBlockOutcome::Snapshot(ScratchSnapshotOutcome::Updated {
                                    manifest_ref,
                                    digest,
                                }) => {
                                    tx.set_block_manifest_ref(manifest_ref.clone());
                                    (true, Some(manifest_ref), Some(digest))
                                }
                                ScratchBlockOutcome::SkippedOverflow { reason } => {
                                    tracing::warn!(
                                        ws = %ws_id,
                                        branch = %branch,
                                        attachment_id = %att_id,
                                        error = %reason,
                                        "Firecracker scratch subtree exceeds kelson-block limit; committing source FileTree and skipping oversized scratch block snapshot"
                                    );
                                    scratch_warning = Some(format!(
                                        "scratch snapshot skipped ({reason}); source files committed cleanly"
                                    ));
                                    (false, base_ref, base_digest)
                                }
                            };
                            if tx.staged_changes().is_empty() && !scratch_changed {
                                return Ok((None, scratch_warning));
                            }
                            let new_tree = tx.working_tree().clone();
                            let commit = tx.commit(&msg)?;
                            Ok((
                                Some(CommittedFcOutput {
                                    commit,
                                    new_tree,
                                    changed_files,
                                    next_ref,
                                    next_digest,
                                }),
                                scratch_warning,
                            ))
                        },
                    )
                    .await
                    .map_err(|e| {
                        KelsonError::Internal(format!("commit_staged_if_dirty join error: {e}"))
                    })??;

                if let Ok(mut warn_slot) = att.last_scratch_warning.lock() {
                    *warn_slot = scratch_warning;
                }

                let Some(committed) = commit_opt else {
                    st.dirty_since_commit = false;
                    st.last_ublk_writes = cur_writes;
                    return Ok(None);
                };

                let handoff_h2_ms = h2_start.elapsed().as_secs_f64() * 1000.0;

                st.base_tree = committed.new_tree;
                st.base_version = committed.commit.id.clone();
                st.base_block_manifest_ref = committed.next_ref;
                st.base_scratch_digest = committed.next_digest;
                st.dirty_since_commit = false;
                st.last_ublk_writes = cur_writes;

                Ok(Some(CommitAttachmentResult {
                    commit: committed.commit,
                    metrics: HandoffMetrics {
                        handoff_h1_ms,
                        handoff_h2_ms,
                        changed_files: committed.changed_files,
                    },
                }))
            })
        }

        fn discard_staged<'a>(
            &'a self,
            attachment_id: &'a AttachmentId,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let att = self.get_att(attachment_id)?;
                let mut st = att.state.lock().await;
                att.ensure_not_released(&st)?;
                // 1. Mark dirty conservatively before unmounting so post-unmount failures in
                // `invalidate_and_unbind` or ext4 re-synthesis never hide uncommitted mutations.
                st.dirty_since_commit = true;
                // Unmount guest cleanly (and finish any pending ublk flush) before swapping the
                // underlying ext4 image.
                if st.mount_state != MountState::Unmounted || st.needs_flush {
                    self.unmount_keep_vm_alive_locked(&att.vsock_path, att.slot_idx, &mut st)
                        .await?;
                }
                // 2. Flush host block cache & unbind slot without flushing dirty pages,
                // re-synthesize clean base_tree + persisted scratch, re-bind + BLKFLSBUF.
                let slot_idx = att.slot_idx;
                let pool_u = Arc::clone(&self.shared.pool);
                tokio::task::spawn_blocking(move || pool_u.invalidate_and_unbind(slot_idx, false))
                    .await
                    .map_err(|e| KelsonError::Internal(format!("ublk unbind join error: {e}")))??;

                let ws_store = self.ws_store.clone();
                let ws_id = att.handle.workspace_id.clone();
                let branch = att.handle.branch.clone();
                let clean_tree = st.base_tree.clone();
                let scratch_ref = st.base_block_manifest_ref.clone();
                let target_img = att.img_path.clone();
                let tmp_img = att.img_path.with_extension("reset.ext4.tmp");
                let vol_bytes = self.shared.cfg.vol_size_bytes;
                let restored_digest =
                    tokio::task::spawn_blocking(move || -> Result<Option<[u8; 32]>> {
                        let _ = fs::remove_file(&tmp_img);
                        let d = synthesize_ext4_fixed_size_with_scratch(
                            &ws_store,
                            &ws_id,
                            &branch,
                            &clean_tree,
                            scratch_ref.as_deref(),
                            &tmp_img,
                            vol_bytes,
                        )?;
                        fs::rename(&tmp_img, &target_img)?;
                        Ok(d)
                    })
                    .await
                    .map_err(|e| {
                        KelsonError::Internal(format!("ext4 reset synth join error: {e}"))
                    })??;

                let pool_b = Arc::clone(&self.shared.pool);
                let bind_img = att.img_path.clone();
                let vol_store = att.att_vol_store.clone();
                let vol_id = att.vol_id.clone();
                let cur_writes = tokio::task::spawn_blocking(move || -> Result<u64> {
                    pool_b.bind_and_invalidate(slot_idx, &bind_img, &vol_store, &vol_id)?;
                    pool_b.slot_writes(slot_idx)
                })
                .await
                .map_err(|e| KelsonError::Internal(format!("ublk rebind join error: {e}")))??;

                st.base_scratch_digest = restored_digest;
                st.last_ublk_writes = cur_writes;
                st.dirty_since_commit = false;
                st.needs_flush = false;
                st.h1_ms = None;
                Ok(())
            })
        }

        fn checkpoint<'a>(
            &'a self,
            attachment_id: &'a AttachmentId,
            snapshot_uri: &'a str,
        ) -> BoxFuture<'a, Result<SnapshotId>> {
            Box::pin(async move {
                let att = self.get_att(attachment_id)?;
                let mut st = Arc::clone(&att.state).lock_owned().await;
                att.ensure_not_released(&st)?;
                let base_version = st.base_version.clone();
                let cp_id = SnapshotId::generate();
                let checkpoints_root = self.shared.cfg.work_dir.join("checkpoints");
                let ws_id_quota = att.handle.workspace_id.clone();
                let max_per_ws = configured_max_checkpoints_per_workspace();
                let max_total_bytes = configured_max_checkpoints_total_bytes();
                let cp_root_bg = checkpoints_root.clone();
                tokio::task::spawn_blocking(move || {
                    enforce_checkpoint_quotas(
                        &cp_root_bg,
                        &ws_id_quota,
                        max_per_ws,
                        max_total_bytes,
                    )
                })
                .await
                .map_err(|e| {
                    KelsonError::Internal(format!("checkpoint quota check join error: {e}"))
                })??;
                let cp_dir = checkpoints_root.join(cp_id.as_str());

                let mut stored_uri = snapshot_uri.to_string();
                let mut pause_guard: Option<CheckpointPauseGuard<FcAttachmentState>> = None;
                if st.fc.is_some() {
                    match st.mount_state {
                        MountState::Mounted => {
                            let resp: GuestResponse = Self::vsock_call_locked(
                                &att.vsock_path,
                                &mut st,
                                &GuestRequest::SyncWorkspace {
                                    mount_point: "/workspace".to_string(),
                                },
                                Duration::from_secs(30),
                            )
                            .await?;
                            if !matches!(resp, GuestResponse::ExecOutput { exit_code: 0, .. }) {
                                return Err(KelsonError::ExternalTool(format!(
                                    "guest SyncWorkspace before checkpoint failed: {resp:?}"
                                )));
                            }
                        }
                        MountState::Partial => {
                            // In `MountState::Partial`, `/workspace` may be live-mounted (after
                            // cancelled `PrepareWorkspace`) OR already unmounted (after cancelled
                            // `Handoff`). Issue `SyncWorkspace` so mounted ext4 buffers are flushed,
                            // tolerating ONLY `"not mounted on a separate device"` when already
                            // unmounted while persisting `mount_partial: true` in checkpoint metadata.
                            let resp: GuestResponse = Self::vsock_call_locked(
                                &att.vsock_path,
                                &mut st,
                                &GuestRequest::SyncWorkspace {
                                    mount_point: "/workspace".to_string(),
                                },
                                Duration::from_secs(30),
                            )
                            .await?;
                            match resp {
                                GuestResponse::ExecOutput { exit_code: 0, .. } => {}
                                GuestResponse::ExecOutput {
                                    exit_code: 1,
                                    ref stderr,
                                    ..
                                } if stderr.contains("not mounted on a separate device") => {
                                    tracing::warn!(
                                        attachment_id = %att.handle.attachment_id,
                                        stderr = %stderr,
                                        "SyncWorkspace in MountState::Partial observed /workspace already unmounted; continuing checkpoint with mount_partial=true"
                                    );
                                }
                                other => {
                                    return Err(KelsonError::ExternalTool(format!(
                                        "guest SyncWorkspace before checkpoint (Partial) failed: {other:?}"
                                    )));
                                }
                            }
                        }
                        MountState::Unmounted => {}
                    }
                    // Close persistent vsock before snapshotting so resumed VMs handshake cleanly.
                    st.vsock = None;

                    let fc_api = st
                        .fc
                        .as_ref()
                        .ok_or_else(|| KelsonError::Internal("missing active FC VM".into()))?
                        .api
                        .clone();
                    let mut guard = CheckpointPauseGuard {
                        api: fc_api.clone(),
                        cp_dir: cp_dir.clone(),
                        paused: false,
                        cleanup_dir: true,
                        thaw_vsock: None,
                        state_guard: Some(st),
                    };

                    let cp_dir_create = cp_dir.clone();
                    tokio::task::spawn_blocking(move || -> Result<()> {
                        fs::create_dir_all(&cp_dir_create)?;
                        let _ =
                            fs::set_permissions(&cp_dir_create, fs::Permissions::from_mode(0o700));
                        Ok(())
                    })
                    .await
                    .map_err(|e| {
                        KelsonError::Internal(format!("cp_dir create join error: {e}"))
                    })??;

                    let vmstate_dst = cp_dir.join("vm.vmstate");
                    let mem_dst = cp_dir.join("vm.mem");
                    let ext4_dst = cp_dir.join("workspace.ext4");

                    // Arm `paused = true` BEFORE `PATCH /vm Paused` so cancellation mid-await
                    // still resumes the VM while holding `state_guard`.
                    guard.paused = true;
                    fc_api
                        .patch_json("/vm", &json!({"state": "Paused"}))
                        .await?;

                    let snap_result: Result<()> = async {
                        let st_ref = guard.state_mut();
                        let fc_ref = st_ref
                            .fc
                            .as_ref()
                            .ok_or_else(|| KelsonError::Internal("missing active FC VM".into()))?;
                        // Run `PUT /snapshot/create` FIRST while paused: per Firecracker's snapshot
                        // spec, draining in-flight virtio-blk I/O and `fsync`ing Writeback block
                        // devices (`/dev/ublkb*`) occurs during `/snapshot/create`, NOT `Paused`.
                        let (vmstate_api, vmstate_written) =
                            fc_ref.snapshot_output_paths(&vmstate_dst, &format!("{cp_id}.vmstate"));
                        let (mem_api, mem_written) =
                            fc_ref.snapshot_output_paths(&mem_dst, &format!("{cp_id}.mem"));
                        let chroot_root_bg = fc_ref.chroot_root.clone();
                        let (mounted, mount_partial) = st_ref.mount_state.to_checkpoint_flags();
                        fc_api
                            .put_json(
                                "/snapshot/create",
                                &json!({
                                    "snapshot_type": "Full",
                                    "snapshot_path": vmstate_api,
                                    "mem_file_path": mem_api
                                }),
                            )
                            .await?;

                        // Flush ublkd volatile dirty pages AFTER `/snapshot/create` has drained and
                        // fsynced `/dev/ublkb*`, then safely extract vmstate/mem via O_NOFOLLOW.
                        let pool_f = Arc::clone(&self.shared.pool);
                        let slot_idx = att.slot_idx;
                        let src_img = att.img_path.clone();
                        let dst_ext4 = ext4_dst.clone();
                        let meta = FcCheckpointMeta {
                            mounted,
                            mount_partial,
                            vol_size_bytes: self.shared.cfg.vol_size_bytes,
                            rootfs_path: att.rootfs_path.clone(),
                            workspace_id: Some(att.handle.workspace_id.as_str().to_string()),
                        };
                        let cp_meta_path = cp_dir.join("checkpoint.json");
                        let dst_vmstate = vmstate_dst.clone();
                        let dst_mem = mem_dst.clone();
                        let max_mem_bytes =
                            u64::from(configured_max_memory_mib()).saturating_mul(1024 * 1024);
                        tokio::task::spawn_blocking(move || -> Result<()> {
                            pool_f.flush(slot_idx)?;
                            fs::copy(&src_img, &dst_ext4)?;
                            extract_snapshot_file_safely(
                                chroot_root_bg.as_deref(),
                                &vmstate_written,
                                &dst_vmstate,
                                MAX_VMSTATE_SNAPSHOT_BYTES,
                            )?;
                            extract_snapshot_file_safely(
                                chroot_root_bg.as_deref(),
                                &mem_written,
                                &dst_mem,
                                max_mem_bytes,
                            )?;
                            fs::write(&cp_meta_path, serde_json::to_vec_pretty(&meta)?)?;
                            Ok(())
                        })
                        .await
                        .map_err(|e| {
                            KelsonError::Internal(format!("checkpoint finalize join error: {e}"))
                        })??;
                        if guard.state_mut().mount_state == MountState::Unmounted {
                            guard.state_mut().needs_flush = false;
                        }
                        Ok(())
                    }
                    .await;

                    // Always resume the running VM regardless of snapshot outcome.
                    let resume_res = fc_api.patch_json("/vm", &json!({"state": "Resumed"})).await;
                    if resume_res.is_ok() {
                        guard.paused = false;
                    }
                    if let Err(e) = snap_result {
                        // Drop guard cleanly (cleaning up partial `cp_dir` and retrying resume under lock if needed).
                        drop(guard);
                        return Err(e);
                    }
                    if let Err(e) = resume_res {
                        drop(guard);
                        return Err(e);
                    }
                    // VM is now cleanly resumed; release the state mutex before registering the
                    // checkpoint while keeping `cleanup_dir = true` armed until registration succeeds.
                    guard.release_state_lock();
                    stored_uri = encode_fc_checkpoint_uri(snapshot_uri, &cp_dir);
                    pause_guard = Some(guard);
                } else {
                    drop(st);
                }

                let tx_store = Arc::clone(&self.tx_store);
                let cp_record = MachineCheckpoint {
                    checkpoint_id: cp_id.clone(),
                    attachment_id: attachment_id.clone(),
                    snapshot_uri: stored_uri,
                    bound_workspace_id: att.handle.workspace_id.clone(),
                    bound_version_id: base_version,
                    spec: att.handle.spec.clone(),
                    created_at: Utc::now(),
                };
                tokio::task::spawn_blocking(move || tx_store.register_checkpoint(&cp_record))
                    .await
                    .map_err(|e| {
                        KelsonError::Internal(format!("register_checkpoint join error: {e}"))
                    })??;
                if let Some(mut guard) = pause_guard {
                    guard.cleanup_dir = false;
                }
                Ok(cp_id)
            })
        }

        fn release<'a>(&'a self, attachment_id: &'a AttachmentId) -> BoxFuture<'a, Result<()>> {
            Box::pin(
                async move { Self::release_from_shared(&self.shared, attachment_id, true).await },
            )
        }
    }

    // ========================================================================
    // Kelson Dual-Drive Firecracker Engine (`FirecrackerTieredEngine`)
    // ========================================================================

    use super::{
        CheckpointResult, CommitTieredResult, FirecrackerTieredConfig, PendingChunkOverlay,
        VsockEgressConfig, build_dual_drive_overrides, build_dual_machine_config,
        compute_tiered_template_key,
    };
    use crate::checkpoint::{
        MemRestoreStats, VmCheckpointManifest, blake3_file_hex, chunk_and_upload_vm_mem,
        download_vmstate, load_checkpoint_manifest, materialize_vm_mem_from_manifest,
        save_checkpoint_manifest, upload_vmstate,
    };
    use crate::ublk_tiered::{
        UblkTieredDaemonHandle, UblkTieredPoolClient, create_empty_tiered_manifest,
        scratch_slot_index, source_slot_index, spawn_ublkd_tiered,
    };
    use kelson_block::tiered::{TieredChunkStore, TieredChunkStoreConfig, TieredVolumeManifest};
    use kelson_core::{ObjectStore, open_object_store_uri, validate_identifier};

    const DEFAULT_SCRATCH_MOUNT_POINT: &str = "/run/kelson-scratch";

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct TieredTemplateMeta {
        kernel_fp: FileFingerprint,
        rootfs_fp: FileFingerprint,
        kernel_digest: String,
        rootfs_digest: String,
        vcpu_count: u32,
        mem_size_mib: u32,
        source_size_bytes: u64,
        scratch_size_bytes: u64,
        cpu_template: Option<String>,
        template_mem_manifest_version: VersionId,
    }

    #[derive(Debug, Clone)]
    struct TemplateArtifact {
        #[allow(dead_code)]
        key: String,
        vmstate_path: PathBuf,
        mem_path: PathBuf,
        mem_manifest: Arc<TieredVolumeManifest>,
    }

    fn create_sparse_placeholder_for_fc(
        fc: &FcVmInstance,
        host_fallback: &Path,
        alias: &str,
        size_bytes: u64,
    ) -> Result<String> {
        let target = match fc.chroot_root {
            Some(ref chroot_root) => {
                let assets_dir = chroot_root.join("assets");
                fs::create_dir_all(&assets_dir)?;
                assets_dir.join(alias)
            }
            None => host_fallback.to_path_buf(),
        };
        if target.exists() {
            let _ = fs::remove_file(&target);
        }
        let f = File::create(&target)?;
        f.set_len(size_bytes)?;
        f.sync_all()?;
        drop(f);
        if fc.chroot_root.is_some() {
            let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o600));
            if let Some((uid, gid)) = fc.jailer_uid_gid
                && let Ok(c_path) = std::ffi::CString::new(target.as_os_str().as_bytes())
            {
                unsafe {
                    let _ = libc::chown(c_path.as_ptr(), uid, gid);
                }
            }
            Ok(format!("/assets/{alias}"))
        } else {
            Ok(target.display().to_string())
        }
    }

    async fn ensure_dual_drive_template(
        cfg: &FirecrackerTieredConfig,
        kernel_digest: &str,
        rootfs_digest: &str,
        chunk_store: &Arc<TieredChunkStore>,
        object_store: &Arc<dyn ObjectStore>,
    ) -> Result<TemplateArtifact> {
        static TEMPLATE_UID_SEQ: AtomicUsize = AtomicUsize::new(0);

        let snap_dir = cfg.work_dir.join("snapshots-tiered");
        fs::create_dir_all(&snap_dir)?;
        let _ = fs::set_permissions(&snap_dir, fs::Permissions::from_mode(0o700));

        let vcpu = cfg.vcpu_count.max(1);
        let mem_mib = cfg.mem_size_mib.max(128);
        validate_vm_resource_limits(vcpu, mem_mib)?;

        let kernel_path_bg = cfg.kernel_path.clone();
        let rootfs_path_bg = cfg.rootfs_path.clone();
        let (kernel_fp, rootfs_fp) = tokio::task::spawn_blocking(move || -> Result<_> {
            Ok((
                file_fingerprint(&kernel_path_bg)?,
                file_fingerprint(&rootfs_path_bg)?,
            ))
        })
        .await
        .map_err(|e| {
            KelsonError::Internal(format!("tiered template fingerprint join error: {e}"))
        })??;

        let cpu_tpl = cfg
            .cpu_template
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let key = compute_tiered_template_key(
            rootfs_digest,
            kernel_digest,
            vcpu,
            mem_mib,
            cfg.source_size_bytes,
            cfg.scratch_size_bytes,
            cpu_tpl.as_deref(),
        );
        let vmstate = snap_dir.join(format!("{key}.vmstate"));
        let mem = snap_dir.join(format!("{key}.mem"));
        let meta_path = snap_dir.join(format!("{key}.meta.json"));

        if vmstate.exists()
            && mem.exists()
            && meta_path.exists()
            && let Ok(raw) = fs::read_to_string(&meta_path)
            && let Ok(saved) = serde_json::from_str::<TieredTemplateMeta>(&raw)
            && saved.kernel_fp == kernel_fp
            && saved.rootfs_fp == rootfs_fp
            && saved.kernel_digest == kernel_digest
            && saved.rootfs_digest == rootfs_digest
            && saved.vcpu_count == vcpu
            && saved.mem_size_mib == mem_mib
            && saved.source_size_bytes == cfg.source_size_bytes
            && saved.scratch_size_bytes == cfg.scratch_size_bytes
            && saved.cpu_template == cpu_tpl
        {
            let obj_bg = Arc::clone(object_store);
            let cs_bg = Arc::clone(chunk_store);
            let mem_bg = mem.clone();
            let meta_bg = meta_path.clone();
            let saved_ver = saved.template_mem_manifest_version.clone();
            let saved_clone = saved.clone();
            let mem_manifest =
                tokio::task::spawn_blocking(move || -> Result<Arc<TieredVolumeManifest>> {
                    let _ = touch_file_mtime(&meta_bg);
                    match TieredVolumeManifest::load_manifest(obj_bg.as_ref(), &saved_ver) {
                        Ok(m) => {
                            cs_bg.register_known_locs(&m);
                            Ok(Arc::new(m))
                        }
                        Err(KelsonError::NotFound(_)) => {
                            // Existing local template targeting a fresh bucket: upload template mem chunks once.
                            let (m, _) = chunk_and_upload_vm_mem(
                                &mem_bg,
                                None,
                                cs_bg.as_ref(),
                                obj_bg.as_ref(),
                            )?;
                            let mut updated = saved_clone;
                            updated.template_mem_manifest_version = m.version_id.clone();
                            let _ = fs::write(&meta_bg, serde_json::to_vec_pretty(&updated)?);
                            Ok(Arc::new(m))
                        }
                        Err(e) => Err(e),
                    }
                })
                .await
                .map_err(|e| {
                    KelsonError::Internal(format!(
                        "tiered template mem manifest load join error: {e}"
                    ))
                })??;

            return Ok(TemplateArtifact {
                key,
                vmstate_path: vmstate,
                mem_path: mem,
                mem_manifest,
            });
        }

        let vmstate_tmp = snap_dir.join(format!("{key}.vmstate.tmp"));
        let mem_tmp = snap_dir.join(format!("{key}.mem.tmp"));
        let meta_tmp = snap_dir.join(format!("{key}.meta.json.tmp"));
        let src_placeholder = cfg.work_dir.join(format!("placeholder-src-{key}.img"));
        let scr_placeholder = cfg.work_dir.join(format!("placeholder-scr-{key}.img"));
        let _ = fs::remove_file(&vmstate_tmp);
        let _ = fs::remove_file(&mem_tmp);
        let _ = fs::remove_file(&meta_tmp);

        struct TemplateBuildGuard {
            fc: Option<FcVmInstance>,
            placeholders: Vec<PathBuf>,
            tmp_files: Vec<PathBuf>,
            keep_tmps: bool,
        }

        impl Drop for TemplateBuildGuard {
            fn drop(&mut self) {
                let fc = self.fc.take();
                let placeholders = std::mem::take(&mut self.placeholders);
                let tmp_files = if self.keep_tmps {
                    Vec::new()
                } else {
                    std::mem::take(&mut self.tmp_files)
                };
                let cleanup = move || {
                    if let Some(fc) = fc {
                        fc.proc.kill_now();
                        fc.cleanup_dirs();
                    }
                    for p in placeholders {
                        let _ = fs::remove_file(p);
                    }
                    for p in tmp_files {
                        let _ = fs::remove_file(p);
                    }
                };
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    rt.spawn_blocking(cleanup);
                } else {
                    cleanup();
                }
            }
        }

        let mut guard = TemplateBuildGuard {
            fc: None,
            placeholders: vec![src_placeholder.clone(), scr_placeholder.clone()],
            tmp_files: vec![vmstate_tmp.clone(), mem_tmp.clone(), meta_tmp.clone()],
            keep_tmps: false,
        };

        let rt_cfg = cfg.to_runtime_config();
        let tpl_slot_offset = cfg
            .slot_pairs
            .max(1)
            .saturating_mul(2)
            .saturating_add(2048)
            .saturating_add(TEMPLATE_UID_SEQ.fetch_add(1, Ordering::Relaxed) % 4096);
        let fc = spawn_firecracker_vm(&rt_cfg, &snap_dir, &format!("tpl-{key}"), tpl_slot_offset)
            .await?;
        guard.fc = Some(fc);

        let build_res = async {
            let fc = guard
                .fc
                .as_ref()
                .ok_or_else(|| KelsonError::Internal("missing tiered template FC instance".into()))?;
            let kernel_api = fc.stage_file_into_chroot(&cfg.kernel_path, "vmlinux", false)?;
            let rootfs_api = fc.stage_file_into_chroot(&cfg.rootfs_path, "rootfs.ext4", false)?;
            let src_api = create_sparse_placeholder_for_fc(
                fc,
                &src_placeholder,
                "workspace.img",
                cfg.source_size_bytes,
            )?;
            let scr_api = create_sparse_placeholder_for_fc(
                fc,
                &scr_placeholder,
                "scratch.img",
                cfg.scratch_size_bytes,
            )?;

            fc.api
                .put_json(
                    "/boot-source",
                    &json!({
                        "kernel_image_path": kernel_api,
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off random.trust_cpu=on init=/sbin/kelson-init"
                    }),
                )
                .await?;
            fc.api
                .put_json(
                    "/machine-config",
                    &build_dual_machine_config(vcpu, mem_mib, cpu_tpl.as_deref()),
                )
                .await?;
            fc.api
                .put_json(
                    "/drives/rootfs",
                    &json!({
                        "drive_id": "rootfs",
                        "path_on_host": rootfs_api,
                        "is_root_device": true,
                        "is_read_only": true,
                        "cache_type": "Writeback",
                        "io_engine": "Sync"
                    }),
                )
                .await?;
            fc.api
                .put_json(
                    "/drives/workspace",
                    &json!({
                        "drive_id": "workspace",
                        "path_on_host": src_api,
                        "is_root_device": false,
                        "is_read_only": false,
                        "cache_type": "Writeback",
                        "io_engine": "Sync"
                    }),
                )
                .await?;
            fc.api
                .put_json(
                    "/drives/scratch",
                    &json!({
                        "drive_id": "scratch",
                        "path_on_host": scr_api,
                        "is_root_device": false,
                        "is_read_only": false,
                        "cache_type": "Writeback",
                        "io_engine": "Sync"
                    }),
                )
                .await?;
            fc.api
                .put_json(
                    "/vsock",
                    &json!({
                        "guest_cid": 3,
                        "uds_path": format!("{VSOCK_MOUNTPOINT}/v.sock")
                    }),
                )
                .await?;
            fc.api.put_json("/entropy", &json!({})).await?;
            fc.api
                .put_json("/actions", &json!({"action_type": "InstanceStart"}))
                .await?;

            let mut sess = VsockHostClient::new(fc.vsock_path(), VSOCK_PORT)
                .connect_with_retry(Duration::from_secs(20))
                .await?;
            let health: GuestResponse = sess.call(&GuestRequest::Health).await?;
            match health {
                GuestResponse::Ok {
                    message,
                    dry_run: false,
                } if message == "alive" => {}
                other => {
                    return Err(KelsonError::ExternalTool(format!(
                        "unexpected guest tiered template health reply: {other:?}"
                    )));
                }
            }
            drop(sess);

            fc.api
                .patch_json("/vm", &json!({"state": "Paused"}))
                .await?;
            let (vmstate_api, vmstate_written) =
                fc.snapshot_output_paths(&vmstate_tmp, "tpl-tiered.vmstate");
            let (mem_api, mem_written) = fc.snapshot_output_paths(&mem_tmp, "tpl-tiered.mem");
            fc.api
                .put_json(
                    "/snapshot/create",
                    &json!({
                        "snapshot_type": "Full",
                        "snapshot_path": vmstate_api,
                        "mem_file_path": mem_api
                    }),
                )
                .await?;

            let dst_vs = vmstate_tmp.clone();
            let dst_mem = mem_tmp.clone();
            let chroot_root_bg = fc.chroot_root.clone();
            let max_mem_bytes = u64::from(configured_max_memory_mib()).saturating_mul(1024 * 1024);
            tokio::task::spawn_blocking(move || -> Result<()> {
                extract_snapshot_file_safely(
                    chroot_root_bg.as_deref(),
                    &vmstate_written,
                    &dst_vs,
                    MAX_VMSTATE_SNAPSHOT_BYTES,
                )?;
                extract_snapshot_file_safely(
                    chroot_root_bg.as_deref(),
                    &mem_written,
                    &dst_mem,
                    max_mem_bytes,
                )?;
                Ok(())
            })
            .await
            .map_err(|e| KelsonError::Internal(format!("tiered template move join error: {e}")))??;
            Ok(())
        }
        .await;

        if let Some(fc) = guard.fc.take() {
            let _ = tokio::task::spawn_blocking(move || {
                fc.proc.stop_gracefully(Duration::from_secs(5));
                fc.cleanup_dirs();
            })
            .await;
        }
        for p in &guard.placeholders {
            let _ = fs::remove_file(p);
        }
        build_res?;

        // Pre-compute and upload template_mem_manifest so every live checkpoint achieves 70-85% RAM dedup.
        let mem_tmp_bg = mem_tmp.clone();
        let cs_bg = Arc::clone(chunk_store);
        let obj_bg = Arc::clone(object_store);
        let (mem_manifest, _mem_stats) = tokio::task::spawn_blocking(move || {
            chunk_and_upload_vm_mem(&mem_tmp_bg, None, cs_bg.as_ref(), obj_bg.as_ref())
        })
        .await
        .map_err(|e| {
            KelsonError::Internal(format!("tiered template mem chunk join error: {e}"))
        })??;

        let meta = TieredTemplateMeta {
            kernel_fp,
            rootfs_fp,
            kernel_digest: kernel_digest.to_string(),
            rootfs_digest: rootfs_digest.to_string(),
            vcpu_count: vcpu,
            mem_size_mib: mem_mib,
            source_size_bytes: cfg.source_size_bytes,
            scratch_size_bytes: cfg.scratch_size_bytes,
            cpu_template: cpu_tpl,
            template_mem_manifest_version: mem_manifest.version_id.clone(),
        };

        guard.keep_tmps = true;
        fs::rename(&vmstate_tmp, &vmstate)?;
        fs::rename(&mem_tmp, &mem)?;
        fs::write(&meta_tmp, serde_json::to_vec_pretty(&meta)?)?;
        fs::rename(&meta_tmp, &meta_path)?;

        Ok(TemplateArtifact {
            key,
            vmstate_path: vmstate,
            mem_path: mem,
            mem_manifest: Arc::new(mem_manifest),
        })
    }

    pub(crate) struct AttachPairGuard {
        pair_idx: usize,
        shared: Arc<FcTieredShared>,
        fc: Option<FcVmInstance>,
        egress: Option<ActiveEgress>,
        in_flight_bind: Option<JoinHandle<()>>,
        permit: Option<OwnedSemaphorePermit>,
        armed: bool,
    }

    impl AttachPairGuard {
        #[cfg(test)]
        pub(crate) fn new_for_test(
            pair_idx: usize,
            shared: Arc<FcTieredShared>,
            in_flight_bind: Option<JoinHandle<()>>,
            permit: Option<OwnedSemaphorePermit>,
        ) -> Self {
            Self {
                pair_idx,
                shared,
                fc: None,
                egress: None,
                in_flight_bind,
                permit,
                armed: true,
            }
        }

        fn disarm(
            &mut self,
        ) -> (
            Option<FcVmInstance>,
            Option<ActiveEgress>,
            Option<OwnedSemaphorePermit>,
        ) {
            self.armed = false;
            self.in_flight_bind = None;
            (self.fc.take(), self.egress.take(), self.permit.take())
        }
    }

    impl Drop for AttachPairGuard {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            self.armed = false;
            drop(self.egress.take());
            let fc = self.fc.take();
            let shared = Arc::clone(&self.shared);
            let pair_idx = self.pair_idx;
            let in_flight_bind = self.in_flight_bind.take();
            let permit = self.permit.take();
            let cleanup_blocking = move || {
                if let Some(fc) = fc {
                    fc.proc.kill_now();
                    fc.cleanup_dirs();
                }
                // Always unbind unconditionally so a failed `invalidate_host_block_dev` or
                // cancelled mid-`bind_pair_tiered` future never returns a bound pair to `free_pairs`.
                let _ = shared.ublkd.client().unbind_pair_tiered(pair_idx, false);
                if let Ok(mut q) = shared.free_pairs.lock() {
                    q.push_back(pair_idx);
                }
                drop(permit);
                drop(shared);
            };
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    if let Some(handle) = in_flight_bind {
                        let _ = handle.await;
                    }
                    let _ = tokio::task::spawn_blocking(cleanup_blocking).await;
                });
            } else {
                cleanup_blocking();
            }
        }
    }

    const MAX_PERSISTED_MANIFEST_CACHE_ENTRIES: usize = 4096;

    /// Bounded FIFO cache of immutable [`VersionId`]s known to be durably persisted at
    /// `tm/{version_id}` in the engine's object store, avoiding redundant `save_manifest` PUTs
    /// on repeated VM attaches.
    pub(super) struct PersistedManifestCache {
        inner: Mutex<PersistedManifestCacheInner>,
        max_entries: usize,
    }

    struct PersistedManifestCacheInner {
        set: std::collections::HashSet<VersionId>,
        order: VecDeque<VersionId>,
    }

    impl PersistedManifestCache {
        pub(super) fn new(max_entries: usize) -> Self {
            Self {
                inner: Mutex::new(PersistedManifestCacheInner {
                    set: std::collections::HashSet::new(),
                    order: VecDeque::new(),
                }),
                max_entries: max_entries.max(1),
            }
        }

        pub(super) fn contains(&self, ver: &VersionId) -> bool {
            if ver.as_str().is_empty() {
                return false;
            }
            self.inner
                .lock()
                .map(|g| g.set.contains(ver))
                .unwrap_or(false)
        }

        pub(super) fn insert(&self, ver: VersionId) {
            if ver.as_str().is_empty() {
                return;
            }
            if let Ok(mut g) = self.inner.lock() {
                if g.set.contains(&ver) {
                    return;
                }
                while g.set.len() >= self.max_entries {
                    if let Some(oldest) = g.order.pop_front() {
                        g.set.remove(&oldest);
                    } else {
                        break;
                    }
                }
                g.set.insert(ver.clone());
                g.order.push_back(ver);
            }
        }
    }

    fn ensure_manifest_persisted(
        manifest: &TieredVolumeManifest,
        obj_store: &dyn ObjectStore,
        chunk_store: &TieredChunkStore,
        persisted: &PersistedManifestCache,
    ) -> Result<()> {
        if !persisted.contains(&manifest.version_id) {
            let ver = manifest.save_manifest(obj_store)?;
            persisted.insert(ver);
        }
        chunk_store.register_known_locs(manifest);
        Ok(())
    }

    pub(super) fn prepare_attach_manifests(
        src_manifest_in: TieredVolumeManifest,
        scr_manifest_in: Option<TieredVolumeManifest>,
        scratch_size: u64,
        obj_store: &dyn ObjectStore,
        chunk_store: &TieredChunkStore,
        persisted: &PersistedManifestCache,
    ) -> Result<(TieredVolumeManifest, TieredVolumeManifest)> {
        std::thread::scope(|s| {
            let src_h = s.spawn(|| -> Result<TieredVolumeManifest> {
                ensure_manifest_persisted(&src_manifest_in, obj_store, chunk_store, persisted)?;
                Ok(src_manifest_in)
            });
            let scr_res: Result<TieredVolumeManifest> = match scr_manifest_in {
                Some(m) => {
                    ensure_manifest_persisted(&m, obj_store, chunk_store, persisted)?;
                    Ok(m)
                }
                None => {
                    let vol_id = format!("scr-{}", uuid::Uuid::now_v7().simple());
                    let m = create_empty_tiered_manifest(
                        &vol_id,
                        scratch_size,
                        chunk_store,
                        obj_store,
                    )?;
                    persisted.insert(m.version_id.clone());
                    Ok(m)
                }
            };
            let src_res = src_h.join().unwrap_or_else(|_| {
                Err(KelsonError::Internal(
                    "attach_tiered source manifest prep thread panicked".into(),
                ))
            });
            Ok((src_res?, scr_res?))
        })
    }

    pub(super) fn load_committed_pair_manifests(
        src_commit_ver: &VersionId,
        scr_commit_ver: &VersionId,
        cur_src: TieredVolumeManifest,
        cur_scr: TieredVolumeManifest,
        obj_store: &dyn ObjectStore,
        chunk_store: &TieredChunkStore,
        persisted: &PersistedManifestCache,
    ) -> Result<(TieredVolumeManifest, TieredVolumeManifest)> {
        let need_src =
            cur_src.version_id.as_str().is_empty() || *src_commit_ver != cur_src.version_id;
        let need_scr =
            cur_scr.version_id.as_str().is_empty() || *scr_commit_ver != cur_scr.version_id;

        let (src_m, scr_m) = match (need_src, need_scr) {
            (false, false) => (cur_src, cur_scr),
            (true, false) => {
                let src_m = TieredVolumeManifest::load_manifest(obj_store, src_commit_ver)?;
                chunk_store.register_known_locs(&src_m);
                (src_m, cur_scr)
            }
            (false, true) => {
                let scr_m = TieredVolumeManifest::load_manifest(obj_store, scr_commit_ver)?;
                chunk_store.register_known_locs(&scr_m);
                (cur_src, scr_m)
            }
            (true, true) => std::thread::scope(|s| -> Result<_> {
                let src_h =
                    s.spawn(|| TieredVolumeManifest::load_manifest(obj_store, src_commit_ver));
                let scr_res = TieredVolumeManifest::load_manifest(obj_store, scr_commit_ver);
                let src_res = src_h.join().unwrap_or_else(|_| {
                    Err(KelsonError::Internal(
                        "commit load_manifest source thread panicked".into(),
                    ))
                });
                let src_m = src_res?;
                let scr_m = scr_res?;
                chunk_store.register_known_locs(&src_m);
                chunk_store.register_known_locs(&scr_m);
                Ok((src_m, scr_m))
            })?,
        };

        persisted.insert(src_m.version_id.clone());
        persisted.insert(scr_m.version_id.clone());
        Ok((src_m, scr_m))
    }

    pub(super) fn load_resume_artifacts(
        cp: &VmCheckpointManifest,
        scratch_size: u64,
        obj_store: &dyn ObjectStore,
        chunk_store: &TieredChunkStore,
        persisted: &PersistedManifestCache,
    ) -> Result<(
        TieredVolumeManifest,
        TieredVolumeManifest,
        TieredVolumeManifest,
        Vec<u8>,
    )> {
        let (src_res, scr_res, mem_res, vmstate_res) = std::thread::scope(|s| {
            let src_h = s.spawn(|| {
                TieredVolumeManifest::load_manifest(obj_store, &cp.source_manifest_version)
            });
            let scr_h = s.spawn(|| match cp.scratch_manifest_version.as_ref() {
                Some(ver) => TieredVolumeManifest::load_manifest(obj_store, ver),
                None => create_empty_tiered_manifest(
                    &format!("scr-resume-{}", uuid::Uuid::now_v7().simple()),
                    scratch_size,
                    chunk_store,
                    obj_store,
                ),
            });
            let mem_h = s
                .spawn(|| TieredVolumeManifest::load_manifest(obj_store, &cp.mem_manifest_version));
            let vmstate_res = download_vmstate(&cp.vmstate_key, obj_store);

            let src_res = src_h.join().unwrap_or_else(|_| {
                Err(KelsonError::Internal(
                    "resume source manifest load thread panicked".into(),
                ))
            });
            let scr_res = scr_h.join().unwrap_or_else(|_| {
                Err(KelsonError::Internal(
                    "resume scratch manifest load thread panicked".into(),
                ))
            });
            let mem_res = mem_h.join().unwrap_or_else(|_| {
                Err(KelsonError::Internal(
                    "resume mem manifest load thread panicked".into(),
                ))
            });
            (src_res, scr_res, mem_res, vmstate_res)
        });

        let src_m = src_res?;
        let scr_m = scr_res?;
        let mem_m = mem_res?;
        let vmstate = vmstate_res?;
        if mem_m.volume_size_bytes != cp.total_mem_bytes {
            return Err(KelsonError::InvalidArgument(format!(
                "checkpoint {} mem manifest volume_size_bytes ({}) does not match checkpoint total_mem_bytes ({})",
                cp.checkpoint_id, mem_m.volume_size_bytes, cp.total_mem_bytes
            )));
        }
        chunk_store.register_known_locs(&src_m);
        chunk_store.register_known_locs(&scr_m);
        persisted.insert(src_m.version_id.clone());
        persisted.insert(scr_m.version_id.clone());
        persisted.insert(mem_m.version_id.clone());
        Ok((src_m, scr_m, mem_m, vmstate))
    }

    pub(crate) struct FcTieredShared {
        cfg: FirecrackerTieredConfig,
        rt_cfg: FirecrackerRuntimeConfig,
        object_store: Arc<dyn ObjectStore>,
        chunk_store: Arc<TieredChunkStore>,
        persisted_manifests: Arc<PersistedManifestCache>,
        kernel_digest: String,
        rootfs_digest: String,
        template: AsyncMutex<Option<TemplateArtifact>>,
        pair_sem: Arc<Semaphore>,
        free_pairs: Arc<Mutex<VecDeque<usize>>>,
        // Keep `ublkd` alive for as long as `FcTieredShared` (and any `FirecrackerTieredSession`) exists.
        ublkd: UblkTieredDaemonHandle,
    }

    #[cfg(test)]
    impl FcTieredShared {
        pub(crate) fn new_for_test(
            ublkd: UblkTieredDaemonHandle,
            free_pairs: Arc<Mutex<VecDeque<usize>>>,
            pair_sem: Arc<Semaphore>,
        ) -> Arc<Self> {
            Self::new_for_test_with_work_dir(
                FirecrackerTieredConfig::default().work_dir,
                ublkd,
                free_pairs,
                pair_sem,
            )
        }

        pub(crate) fn new_for_test_with_work_dir(
            work_dir: PathBuf,
            ublkd: UblkTieredDaemonHandle,
            free_pairs: Arc<Mutex<VecDeque<usize>>>,
            pair_sem: Arc<Semaphore>,
        ) -> Arc<Self> {
            let cfg = FirecrackerTieredConfig {
                work_dir,
                ..FirecrackerTieredConfig::default()
            };
            let rt_cfg = cfg.to_runtime_config();
            let object_store: Arc<dyn ObjectStore> =
                Arc::new(kelson_core::InMemoryObjectStore::new());
            let chunk_store = Arc::new(
                TieredChunkStore::new(
                    Arc::clone(&object_store),
                    TieredChunkStoreConfig {
                        ram_cache_bytes: 1024 * 1024,
                        nvme_cas_dir: None,
                        max_nvme_bytes: 0,
                        ..TieredChunkStoreConfig::default()
                    },
                )
                .expect("TieredChunkStore::new for test"),
            );
            Arc::new(Self {
                cfg,
                rt_cfg,
                object_store,
                chunk_store,
                persisted_manifests: Arc::new(PersistedManifestCache::new(16)),
                kernel_digest: "test-kernel".to_string(),
                rootfs_digest: "test-rootfs".to_string(),
                template: AsyncMutex::new(None),
                pair_sem,
                free_pairs,
                ublkd,
            })
        }
    }

    /// Kelson Dual-Drive Firecracker runtime managing persistent paired `kelson-ublkd` tiered
    /// Source (`/dev/vdb`, 16 GiB) + Scratch (`/dev/vdc`, 32 GiB) CoW volumes and portable
    /// cross-node GCS/S3 checkpoints.
    #[derive(Clone)]
    pub struct FirecrackerTieredEngine {
        shared: Arc<FcTieredShared>,
    }

    /// Validates portable checkpoint compatibility against host digests, CPU template, and
    /// configured maximum VM memory ceiling (`KELSON_MAX_MEMORY_MIB`).
    pub(crate) fn validate_tiered_checkpoint_compatibility(
        cp: &VmCheckpointManifest,
        expected_rootfs: &str,
        expected_kernel: &str,
        expected_cpu_template: Option<&str>,
        max_memory_mib: u32,
    ) -> Result<()> {
        if cp.rootfs_digest != expected_rootfs {
            return Err(KelsonError::Conflict(format!(
                "checkpoint {} rootfs_digest mismatch: checkpoint={} host={expected_rootfs}",
                cp.checkpoint_id, cp.rootfs_digest
            )));
        }
        if cp.kernel_digest != expected_kernel {
            return Err(KelsonError::Conflict(format!(
                "checkpoint {} kernel_digest mismatch: checkpoint={} host={expected_kernel}",
                cp.checkpoint_id, cp.kernel_digest
            )));
        }
        let max_mem_bytes = u64::from(max_memory_mib).saturating_mul(1024 * 1024);
        if cp.total_mem_bytes > max_mem_bytes {
            return Err(KelsonError::InvalidArgument(format!(
                "checkpoint {} total_mem_bytes ({}) exceeds host maximum ({max_mem_bytes} bytes / {max_memory_mib} MiB)",
                cp.checkpoint_id, cp.total_mem_bytes
            )));
        }
        let norm_cp_tpl = cp
            .cpu_template
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let norm_host_tpl = expected_cpu_template
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if norm_cp_tpl != norm_host_tpl {
            return Err(KelsonError::Conflict(format!(
                "checkpoint {} cpu_template mismatch: checkpoint={norm_cp_tpl:?} host={norm_host_tpl:?}",
                cp.checkpoint_id
            )));
        }
        Ok(())
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum MountState {
        Mounted,
        Partial,
        Unmounted,
    }

    impl MountState {
        pub(crate) fn to_checkpoint_flags(self) -> (bool, bool) {
            match self {
                Self::Mounted => (true, false),
                Self::Partial => (true, true),
                Self::Unmounted => (false, false),
            }
        }

        pub(crate) fn from_checkpoint_flags(mounted: bool, mount_partial: bool) -> Self {
            if mount_partial {
                Self::Partial
            } else if mounted {
                Self::Mounted
            } else {
                Self::Unmounted
            }
        }
    }

    struct FcTieredSessionState {
        fc: Option<FcVmInstance>,
        vsock: Option<VsockSession>,
        mount_state: MountState,
        released: bool,
        source_manifest: TieredVolumeManifest,
        scratch_manifest: TieredVolumeManifest,
        bind_dirs: Vec<String>,
        auto_detect_bind_dirs: bool,
    }

    /// Active dual-drive Firecracker microVM session bound to a paired Source + Scratch
    /// `kelson-ublkd` slot pair (`2 * pair_idx`, `2 * pair_idx + 1`).
    ///
    /// Automatically kills the VM, unbinds both ublk slots, and returns the slot pair on [`Drop`],
    /// or call [`FirecrackerTieredSession::release`] for deterministic async teardown.
    pub struct FirecrackerTieredSession {
        session_id: String,
        pair_idx: usize,
        vsock_path: PathBuf,
        attach_ms: f64,
        restore_stats: Option<MemRestoreStats>,
        vm_proc: Option<Arc<ManagedProc>>,
        egress: Arc<Mutex<Option<ActiveEgress>>>,
        egress_proxy_url: Option<String>,
        egress_ca_bundle_path: Option<String>,
        shared: Arc<FcTieredShared>,
        released: AtomicBool,
        state: Arc<AsyncMutex<FcTieredSessionState>>,
        permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
    }

    #[cfg(test)]
    impl FirecrackerTieredSession {
        pub(crate) fn new_for_test(
            shared: Arc<FcTieredShared>,
            pair_idx: usize,
            permit: Option<OwnedSemaphorePermit>,
        ) -> Self {
            Self::new_for_test_with_vsock(
                shared,
                pair_idx,
                permit,
                PathBuf::from("/tmp/nonexistent-v.sock"),
                MountState::Unmounted,
            )
        }

        pub(crate) fn new_for_test_with_vsock(
            shared: Arc<FcTieredShared>,
            pair_idx: usize,
            permit: Option<OwnedSemaphorePermit>,
            vsock_path: PathBuf,
            mount_state: MountState,
        ) -> Self {
            let empty_src = crate::ublk_tiered::create_empty_tiered_manifest(
                "test-src",
                8 * 1024 * 1024,
                shared.chunk_store.as_ref(),
                shared.object_store.as_ref(),
            )
            .expect("empty source manifest for test");
            let empty_scr = crate::ublk_tiered::create_empty_tiered_manifest(
                "test-scr",
                8 * 1024 * 1024,
                shared.chunk_store.as_ref(),
                shared.object_store.as_ref(),
            )
            .expect("empty scratch manifest for test");
            Self {
                session_id: format!("test-sess-{pair_idx}"),
                pair_idx,
                vsock_path,
                attach_ms: 0.0,
                restore_stats: None,
                vm_proc: None,
                egress: Arc::new(Mutex::new(None)),
                egress_proxy_url: None,
                egress_ca_bundle_path: None,
                shared,
                released: AtomicBool::new(false),
                state: Arc::new(AsyncMutex::new(FcTieredSessionState {
                    fc: None,
                    vsock: None,
                    mount_state,
                    released: false,
                    source_manifest: empty_src,
                    scratch_manifest: empty_scr,
                    bind_dirs: Vec::new(),
                    auto_detect_bind_dirs: false,
                })),
                permit: Arc::new(Mutex::new(permit)),
            }
        }

        pub(crate) async fn mount_state_for_test(&self) -> MountState {
            self.state.lock().await.mount_state
        }

        pub(crate) async fn ensure_mounted_for_test(&self) -> Result<()> {
            let mut st = self.state.lock().await;
            self.ensure_mounted_locked(&mut st).await
        }

        pub(crate) async fn attach_mock_fc_for_test(&self, api_sock: PathBuf, vm_dir: PathBuf) {
            let child = std::process::Command::new("true")
                .spawn()
                .expect("spawn true for mock fc proc");
            let mut st = self.state.lock().await;
            st.fc = Some(FcVmInstance {
                proc: Arc::new(ManagedProc::new(child, "fc-mock")),
                api: FirecrackerApiClient::new(api_sock),
                vsock_dir: vm_dir.clone(),
                vm_dir: vm_dir.clone(),
                log_path: vm_dir.join("fc.log"),
                chroot_root: None,
                jailer_instance_dir: None,
                egress_staging_base: vm_dir,
                jailer_uid_gid: None,
            });
        }
    }

    impl Drop for FirecrackerTieredSession {
        fn drop(&mut self) {
            if self.released.swap(true, Ordering::SeqCst) {
                return;
            }
            if let Ok(mut eg) = self.egress.lock() {
                let _ = eg.take();
            }
            let vm_proc = self.vm_proc.take();
            let vm_proc_pre = vm_proc.clone();
            let state = Arc::clone(&self.state);
            let shared = Arc::clone(&self.shared);
            let pair_idx = self.pair_idx;
            let permit = Arc::clone(&self.permit);
            let cleanup_fc = move |fc: Option<FcVmInstance>| {
                if let Some(proc) = vm_proc {
                    proc.kill_now();
                }
                if let Some(fc) = fc {
                    fc.proc.kill_now();
                    fc.cleanup_dirs();
                }
                let _ = shared.ublkd.client().unbind_pair_tiered(pair_idx, false);
                if let Ok(mut q) = shared.free_pairs.lock() {
                    q.push_back(pair_idx);
                }
                if let Ok(mut p) = permit.lock() {
                    let _ = p.take();
                }
                drop(shared);
            };
            if let Ok(mut st) = state.try_lock() {
                st.released = true;
                st.vsock = None;
                let fc = st.fc.take();
                drop(st);
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    rt.spawn_blocking(move || cleanup_fc(fc));
                } else {
                    cleanup_fc(fc);
                }
            } else if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    if let Some(proc) = vm_proc_pre {
                        let _ = tokio::task::spawn_blocking(move || proc.kill_now()).await;
                    }
                    let fc = {
                        let mut st = state.lock().await;
                        st.released = true;
                        st.vsock = None;
                        st.fc.take()
                    };
                    let _ = tokio::task::spawn_blocking(move || cleanup_fc(fc)).await;
                });
            } else {
                cleanup_fc(None);
            }
        }
    }

    pub(crate) fn open_tiered_engine_stores(
        cfg: &FirecrackerTieredConfig,
    ) -> Result<(Arc<dyn ObjectStore>, Arc<TieredChunkStore>)> {
        let nvme_cache_dir = cfg.effective_nvme_cache_dir();
        let nvme_cas_dir = nvme_cache_dir.join("nvme_cas");
        // Validate/create every directory with O_NOFOLLOW + 0o700 BEFORE opening the object store
        // or calling `TieredChunkStore::new` (which uses raw `fs::create_dir_all` under process
        // umask and scans/unlinks `.tmp-*` entries).
        ensure_secure_work_dir(&cfg.work_dir)?;
        ensure_secure_work_dir(&nvme_cache_dir)?;
        ensure_secure_work_dir(&nvme_cas_dir)?;
        if let Some(rest) = cfg.store_uri.trim().strip_prefix("file://") {
            let store_path = rest.trim();
            if store_path.is_empty() {
                return Err(KelsonError::InvalidArgument(format!(
                    "file:// store URI has empty path: {}",
                    cfg.store_uri
                )));
            }
            ensure_secure_work_dir(Path::new(store_path))?;
        }

        let ram_bytes = cfg.ram_cache_mb.saturating_mul(1024 * 1024);
        let nvme_bytes = cfg.nvme_cache_gb.saturating_mul(1024 * 1024 * 1024);
        let obj = open_object_store_uri(&cfg.store_uri)?;
        let cs = Arc::new(TieredChunkStore::new(
            Arc::clone(&obj),
            TieredChunkStoreConfig {
                ram_cache_bytes: ram_bytes,
                nvme_cas_dir: Some(nvme_cas_dir),
                max_nvme_bytes: nvme_bytes,
                ..TieredChunkStoreConfig::default()
            },
        )?);
        Ok((obj, cs))
    }

    impl FirecrackerTieredEngine {
        /// Starts a persistent `kelson-ublkd` daemon with paired Source (16 GiB) + Scratch
        /// (32 GiB) slots, opens the configured `store_uri` (`file://`, `s3://`, `gs://`) +
        /// shared [`TieredChunkStore`], computes portable kernel/rootfs BLAKE3 digests, and
        /// (when `cfg.warm_template_on_start` is true) pre-warms the dual-drive template snapshot.
        pub async fn start(cfg: FirecrackerTieredConfig) -> Result<Self> {
            let cfg_open = cfg.clone();
            let (object_store, chunk_store) =
                tokio::task::spawn_blocking(move || open_tiered_engine_stores(&cfg_open))
                    .await
                    .map_err(|e| {
                        KelsonError::Internal(format!("tiered store open join error: {e}"))
                    })??;

            Self::start_with_store(cfg, object_store, chunk_store).await
        }

        /// Starts a [`FirecrackerTieredEngine`] sharing caller-provided `object_store` and
        /// `chunk_store` instances (ideal for sharing Tier-1 RAM + Tier-2 NVMe caches with
        /// Zero-VM [`crate::ublk_tiered::open_zero_vm_volume`] and benchmarks).
        pub async fn start_with_store(
            cfg: FirecrackerTieredConfig,
            object_store: Arc<dyn ObjectStore>,
            chunk_store: Arc<TieredChunkStore>,
        ) -> Result<Self> {
            if !has_kvm() {
                return Err(KelsonError::ExternalTool(
                    "/dev/kvm not available on this host".to_string(),
                ));
            }
            if !Path::new("/dev/ublk-control").exists() {
                return Err(KelsonError::ExternalTool(
                    "/dev/ublk-control not available; run `modprobe ublk_drv`".to_string(),
                ));
            }
            validate_vm_resource_limits(cfg.vcpu_count.max(1), cfg.mem_size_mib.max(128))?;

            ensure_secure_work_dir(&cfg.work_dir)?;

            let ublkd_cfg = cfg.to_ublkd_tiered_config();
            let kernel_path_bg = cfg.kernel_path.clone();
            let rootfs_path_bg = cfg.rootfs_path.clone();

            let (ublkd, kernel_digest, rootfs_digest) =
                tokio::task::spawn_blocking(move || -> Result<_> {
                    let handle = spawn_ublkd_tiered(&ublkd_cfg)?;
                    let k_dig = blake3_file_hex(&kernel_path_bg)?;
                    let r_dig = blake3_file_hex(&rootfs_path_bg)?;
                    Ok((handle, k_dig, r_dig))
                })
                .await
                .map_err(|e| {
                    KelsonError::Internal(format!("tiered engine init join error: {e}"))
                })??;

            let initial_tpl = if cfg.warm_template_on_start {
                Some(
                    ensure_dual_drive_template(
                        &cfg,
                        &kernel_digest,
                        &rootfs_digest,
                        &chunk_store,
                        &object_store,
                    )
                    .await?,
                )
            } else {
                None
            };

            let pairs = cfg.slot_pairs.max(1);
            let rt_cfg = cfg.to_runtime_config();
            Ok(Self {
                shared: Arc::new(FcTieredShared {
                    cfg,
                    rt_cfg,
                    object_store,
                    chunk_store,
                    persisted_manifests: Arc::new(PersistedManifestCache::new(
                        MAX_PERSISTED_MANIFEST_CACHE_ENTRIES,
                    )),
                    kernel_digest,
                    rootfs_digest,
                    template: AsyncMutex::new(initial_tpl),
                    pair_sem: Arc::new(Semaphore::new(pairs)),
                    free_pairs: Arc::new(Mutex::new((0..pairs).collect())),
                    ublkd,
                }),
            })
        }

        pub fn config(&self) -> &FirecrackerTieredConfig {
            &self.shared.cfg
        }

        pub fn object_store(&self) -> &Arc<dyn ObjectStore> {
            &self.shared.object_store
        }

        pub fn chunk_store(&self) -> &Arc<TieredChunkStore> {
            &self.shared.chunk_store
        }

        pub fn ublk_client(&self) -> &Arc<UblkTieredPoolClient> {
            self.shared.ublkd.client()
        }

        pub fn kernel_digest(&self) -> &str {
            &self.shared.kernel_digest
        }

        pub fn rootfs_digest(&self) -> &str {
            &self.shared.rootfs_digest
        }

        async fn ensure_template(&self) -> Result<TemplateArtifact> {
            let mut guard = self.shared.template.lock().await;
            if let Some(ref existing) = *guard
                && existing.vmstate_path.exists()
                && existing.mem_path.exists()
            {
                return Ok(existing.clone());
            }
            let built = ensure_dual_drive_template(
                &self.shared.cfg,
                &self.shared.kernel_digest,
                &self.shared.rootfs_digest,
                &self.shared.chunk_store,
                &self.shared.object_store,
            )
            .await?;
            *guard = Some(built.clone());
            Ok(built)
        }

        /// Returns the pre-computed `template_mem_manifest` (building the dual-drive template
        /// lazily if `warm_template_on_start` was `false`).
        pub async fn template_mem_manifest(&self) -> Result<Arc<TieredVolumeManifest>> {
            Ok(self.ensure_template().await?.mem_manifest)
        }

        async fn acquire_slot_pair(&self) -> Result<(usize, OwnedSemaphorePermit)> {
            let timeout = Duration::from_millis(self.shared.cfg.slot_acquire_timeout_ms.max(1));
            let permit =
                tokio::time::timeout(timeout, self.shared.pair_sem.clone().acquire_owned())
                    .await
                    .map_err(|_| {
                        KelsonError::Conflict(format!(
                            "timed out after {}ms waiting for a free dual-drive ublk slot pair",
                            timeout.as_millis()
                        ))
                    })?
                    .map_err(|_| KelsonError::Internal("ublk pair semaphore closed".into()))?;
            let pair_idx = {
                let mut q = self
                    .shared
                    .free_pairs
                    .lock()
                    .map_err(|_| KelsonError::Internal("free_pairs mutex poisoned".into()))?;
                q.pop_front().ok_or_else(|| {
                    KelsonError::Internal("free_pairs queue unexpectedly empty".into())
                })?
            };
            Ok((pair_idx, permit))
        }

        /// Attaches a warm Firecracker microVM to persistent paired Source (`/dev/vdb`) +
        /// Scratch (`/dev/vdc`) CoW volumes via `kelson-ublkd` — ZERO `mke2fs`, ZERO full-disk
        /// download.
        ///
        /// - When `scratch_manifest` is `None`, provisions an O(1) cached empty 32 GiB Scratch
        ///   volume automatically so `/run/kelson-scratch` and all 9 env-redirected tool caches
        ///   are immediately active.
        /// - When `pending_overlay` is `Some(ov)` and non-empty, applies it atomically inside the
        ///   guest kernel via `GuestRequest::ApplyOverlay` over `AF_VSOCK`.
        pub async fn attach_tiered(
            &self,
            source_manifest: &TieredVolumeManifest,
            scratch_manifest: Option<&TieredVolumeManifest>,
            pending_overlay: Option<&PendingChunkOverlay>,
            egress_config: Option<VsockEgressConfig>,
        ) -> Result<FirecrackerTieredSession> {
            self.attach_tiered_with_options(
                source_manifest,
                scratch_manifest,
                pending_overlay,
                egress_config,
                Vec::new(),
                true,
            )
            .await
        }

        /// Prepares the guest dual workspace, ordering `ApplyOverlay` strictly BEFORE scratch
        /// mounting, `detect_project_bind_dirs`, and scratch bind mounts whenever `overlay_batches`
        /// is non-empty:
        /// 1. When `!overlay_batches.is_empty()`, mounts Source (`/dev/vdb` -> `/workspace`) alone
        ///    via `PrepareWorkspace` (no Scratch mount or bind mounts yet), then applies every
        ///    `ApplyOverlay` batch directly to the unmasked Source ext4 tree.
        /// 2. Calls `PrepareDualWorkspace` (which cleanly syncs & unmounts any pre-overlay
        ///    `/workspace`, flushes `/dev/vdb` + `/dev/vdc` block caches, mounts Source + Scratch,
        ///    auto-detects project bind dirs seeing newly overlaid markers, and attaches scratch
        ///    bind mounts).
        #[allow(clippy::too_many_arguments)]
        pub(crate) async fn prepare_tiered_guest_workspace_with_overlay(
            sess: &mut VsockSession,
            overlay_batches: &[GuestRequest],
            bind_dirs: &[String],
            auto_detect_bind_dirs: bool,
            owner_uid: u32,
            owner_gid: u32,
            host_now_ns: Option<i64>,
        ) -> Result<()> {
            if !overlay_batches.is_empty() {
                let src_prep_resp: GuestResponse = sess
                    .call_with_timeout(
                        &GuestRequest::PrepareWorkspace {
                            device: "/dev/vdb".to_string(),
                            mount_point: "/workspace".to_string(),
                            host_unix_time_ns: host_now_ns,
                        },
                        Duration::from_secs(30),
                    )
                    .await?;
                if !matches!(
                    src_prep_resp,
                    GuestResponse::ExecOutput { exit_code: 0, .. }
                ) {
                    return Err(KelsonError::ExternalTool(format!(
                        "guest PrepareWorkspace (pre-overlay source mount) failed: {src_prep_resp:?}"
                    )));
                }

                for (batch_idx, ov_req) in overlay_batches.iter().enumerate() {
                    let ov_resp: GuestResponse = sess
                        .call_with_timeout(ov_req, Duration::from_secs(60))
                        .await?;
                    match ov_resp {
                        GuestResponse::Ok { dry_run: false, .. } => {}
                        other => {
                            return Err(KelsonError::ExternalTool(format!(
                                "guest ApplyOverlay batch {}/{} failed: {other:?}",
                                batch_idx + 1,
                                overlay_batches.len()
                            )));
                        }
                    }
                }
            }

            let prep_resp: GuestResponse = sess
                .call_with_timeout(
                    &GuestRequest::PrepareDualWorkspace {
                        source_device: "/dev/vdb".to_string(),
                        scratch_device: Some("/dev/vdc".to_string()),
                        mount_point: "/workspace".to_string(),
                        scratch_mount_point: DEFAULT_SCRATCH_MOUNT_POINT.to_string(),
                        bind_dirs: bind_dirs.to_vec(),
                        auto_detect_bind_dirs,
                        flush_block_cache: true,
                        uid: Some(owner_uid),
                        gid: Some(owner_gid),
                        host_unix_time_ns: current_host_unix_time_ns().or(host_now_ns),
                    },
                    Duration::from_secs(30),
                )
                .await?;
            match prep_resp {
                GuestResponse::Ok { dry_run: false, .. } => Ok(()),
                other => Err(KelsonError::ExternalTool(format!(
                    "guest PrepareDualWorkspace failed: {other:?}"
                ))),
            }
        }

        /// Same as [`FirecrackerTieredEngine::attach_tiered`] with explicit `bind_dirs` and
        /// `auto_detect_bind_dirs` controls forwarded to `GuestRequest::PrepareDualWorkspace`.
        pub async fn attach_tiered_with_options(
            &self,
            source_manifest: &TieredVolumeManifest,
            scratch_manifest: Option<&TieredVolumeManifest>,
            pending_overlay: Option<&PendingChunkOverlay>,
            egress_config: Option<VsockEgressConfig>,
            bind_dirs: Vec<String>,
            auto_detect_bind_dirs: bool,
        ) -> Result<FirecrackerTieredSession> {
            let start = Instant::now();
            let (owner_uid, owner_gid) = kelson_fs::configured_ext4_root_owner();
            let overlay_batches = match pending_overlay {
                Some(ov) if !ov.is_empty() => super::batch_apply_overlay_requests(
                    ov,
                    "/workspace",
                    Some(owner_uid),
                    Some(owner_gid),
                    super::MAX_APPLY_OVERLAY_FRAME_BYTES,
                )?,
                _ => Vec::new(),
            };
            let tpl = self.ensure_template().await?;

            // Ensure both source and scratch manifests exist in ObjectStore (zero full-disk download),
            // skipping redundant PUTs for manifests already known persisted and parallelizing cold misses.
            let src_manifest_in = source_manifest.clone();
            let scr_manifest_in = scratch_manifest.cloned();
            let scratch_size = self.shared.cfg.scratch_size_bytes;
            let obj_bg = Arc::clone(&self.shared.object_store);
            let cs_bg = Arc::clone(&self.shared.chunk_store);
            let persisted_bg = Arc::clone(&self.shared.persisted_manifests);

            let (src_manifest, scr_manifest) = tokio::task::spawn_blocking(move || -> Result<_> {
                prepare_attach_manifests(
                    src_manifest_in,
                    scr_manifest_in,
                    scratch_size,
                    obj_bg.as_ref(),
                    cs_bg.as_ref(),
                    persisted_bg.as_ref(),
                )
            })
            .await
            .map_err(|e| {
                KelsonError::Internal(format!("attach_tiered manifest prep join: {e}"))
            })??;

            let (pair_idx, permit) = self.acquire_slot_pair().await?;
            let session_id = format!("fc-{}", uuid::Uuid::now_v7().simple());
            let mut guard = AttachPairGuard {
                pair_idx,
                shared: Arc::clone(&self.shared),
                fc: None,
                egress: None,
                in_flight_bind: None,
                permit: Some(permit),
                armed: true,
            };

            let ublk_client = Arc::clone(self.shared.ublkd.client());
            let store_uri = self.shared.cfg.store_uri.clone();
            let src_vol = src_manifest.volume_id.clone();
            let src_ver = src_manifest.version_id.clone();
            let scr_vol = scr_manifest.volume_id.clone();
            let scr_ver = scr_manifest.version_id.clone();

            let (bind_tx, bind_rx) = oneshot::channel();
            guard.in_flight_bind = Some(tokio::task::spawn_blocking(move || {
                let outcome = (|| -> Result<_> {
                    let res = ublk_client.bind_pair_tiered(
                        pair_idx,
                        Some(&store_uri),
                        &src_vol,
                        Some(&src_ver),
                        &scr_vol,
                        Some(&scr_ver),
                        false,
                    )?;
                    if let Err(e) = invalidate_host_block_dev(&res.source_dev_path)
                        .and_then(|()| invalidate_host_block_dev(&res.scratch_dev_path))
                    {
                        let _ = ublk_client.unbind_pair_tiered(pair_idx, false);
                        return Err(e);
                    }
                    Ok(res)
                })();
                let _ = bind_tx.send(outcome);
            }));
            let bound = bind_rx.await.map_err(|_| {
                KelsonError::Internal("bind_pair_tiered task terminated unexpectedly".into())
            })??;
            guard.in_flight_bind = None;

            let fc = spawn_firecracker_vm(
                &self.shared.rt_cfg,
                &self.shared.cfg.work_dir,
                &session_id,
                pair_idx,
            )
            .await?;
            let vsock_path = fc.vsock_path();
            guard.fc = Some(fc);

            if let Some(fc_ref) = guard.fc.as_ref() {
                let snap_api =
                    fc_ref.stage_file_into_chroot(&tpl.vmstate_path, "restore.vmstate", false)?;
                let mem_api = fc_ref.stage_file_into_chroot(&tpl.mem_path, "restore.mem", false)?;
                let rootfs_api = fc_ref.stage_file_into_chroot(
                    &self.shared.cfg.rootfs_path,
                    "rootfs.ext4",
                    false,
                )?;
                let ws_dev_api = fc_ref.stage_block_device_into_chroot(
                    Path::new(&bound.source_dev_path),
                    "workspace",
                )?;
                let scr_dev_api = fc_ref.stage_block_device_into_chroot(
                    Path::new(&bound.scratch_dev_path),
                    "scratch",
                )?;
                let drive_overrides =
                    build_dual_drive_overrides(&ws_dev_api, &scr_dev_api, Some(&rootfs_api));
                fc_ref
                    .api
                    .put_json(
                        "/snapshot/load",
                        &json!({
                            "snapshot_path": snap_api,
                            "mem_backend": {
                                "backend_path": mem_api,
                                "backend_type": "File"
                            },
                            "resume_vm": true,
                            "drive_overrides": drive_overrides
                        }),
                    )
                    .await
                    .map_err(|e| {
                        KelsonError::ExternalTool(format!(
                            "tiered snapshot/load failed: {e}\n{}",
                            fc_ref.dump_log()
                        ))
                    })?;
            }

            let mut sess = VsockHostClient::new(vsock_path.clone(), VSOCK_PORT)
                .connect_with_retry(Duration::from_secs(5))
                .await?;

            let host_now_ns = current_host_unix_time_ns();
            Self::prepare_tiered_guest_workspace_with_overlay(
                &mut sess,
                &overlay_batches,
                &bind_dirs,
                auto_detect_bind_dirs,
                owner_uid,
                owner_gid,
                host_now_ns,
            )
            .await?;

            let active_egress = if let Some(eg) = egress_config
                && eg.network != NetworkMode::None
                && let Some(fc_ref) = guard.fc.as_ref()
            {
                let mut spec = ComputeSpec::small_cpu();
                spec.network = eg.network;
                spec.allowed_hosts = eg.allowed_hosts;
                spec.egress_hook_context = eg.hook_context;
                let att_id = AttachmentId::new(&session_id);
                FirecrackerComputeBackend::setup_egress_for_vm(
                    &self.shared.rt_cfg,
                    &spec,
                    &att_id,
                    eg.hook,
                    fc_ref,
                    &mut sess,
                )
                .await?
            } else {
                None
            };
            let egress_proxy_url = active_egress.as_ref().map(|e| e.proxy_url.clone());
            let egress_ca_bundle_path = active_egress
                .as_ref()
                .and_then(|e| e.ca_bundle_path.clone());
            guard.egress = active_egress;

            let (fc_opt, egress_opt, permit) = guard.disarm();
            let vm_proc = fc_opt.as_ref().map(|f| Arc::clone(&f.proc));
            let attach_ms = start.elapsed().as_secs_f64() * 1000.0;

            Ok(FirecrackerTieredSession {
                session_id,
                pair_idx,
                vsock_path,
                attach_ms,
                restore_stats: None,
                vm_proc,
                egress: Arc::new(Mutex::new(egress_opt)),
                egress_proxy_url,
                egress_ca_bundle_path,
                shared: Arc::clone(&self.shared),
                released: AtomicBool::new(false),
                state: Arc::new(AsyncMutex::new(FcTieredSessionState {
                    fc: fc_opt,
                    vsock: Some(sess),
                    mount_state: MountState::Mounted,
                    released: false,
                    source_manifest: src_manifest,
                    scratch_manifest: scr_manifest,
                    bind_dirs,
                    auto_detect_bind_dirs,
                })),
                permit: Arc::new(Mutex::new(permit)),
            })
        }

        /// Resumes a live Firecracker checkpoint (`checkpoints/{cp_id}.json`) from GCS/S3 on a cold
        /// or warm host:
        /// 1. Loads [`VmCheckpointManifest`] & verifies portable `rootfs_digest`, `kernel_digest`,
        ///    `cpu_template`, and `total_mem_bytes <= configured_max_memory_mib()`.
        /// 2. Lazily binds BOTH Source (`/dev/vdb`) + Scratch (`/dev/vdc`) via `bind_tiered` (0 disk download).
        /// 3. Reconstructs sparse `restore.mem` via [`materialize_vm_mem_from_manifest`] (local
        ///    template copy when present + parallel `get_ranges` of dirty chunks from GCS/S3).
        /// 4. Loads `/snapshot/load` with dual `drive_overrides`, calls `PATCH /vm {"state":"Resumed"}`,
        ///    and calls `GuestRequest::ThawWorkspace` when `fs_quiesced` is true.
        pub async fn resume_from_store(&self, cp_id: &str) -> Result<FirecrackerTieredSession> {
            self.resume_from_store_with_options(cp_id, None, true).await
        }

        /// Same as [`FirecrackerTieredEngine::resume_from_store`] with explicit egress config and
        /// `use_local_template` flag (pass `false` to benchmark pure cold Host B GCS restore).
        pub async fn resume_from_store_with_options(
            &self,
            cp_id: &str,
            egress_config: Option<VsockEgressConfig>,
            use_local_template: bool,
        ) -> Result<FirecrackerTieredSession> {
            let start = Instant::now();
            validate_identifier("checkpoint_id", cp_id, false)?;

            let cp_id_owned = cp_id.to_string();
            let obj_bg = Arc::clone(&self.shared.object_store);
            let cs_bg = Arc::clone(&self.shared.chunk_store);
            let persisted_bg = Arc::clone(&self.shared.persisted_manifests);
            let expected_rootfs = self.shared.rootfs_digest.clone();
            let expected_kernel = self.shared.kernel_digest.clone();
            let expected_cpu_template = self.shared.cfg.cpu_template.clone();
            let max_memory_mib = configured_max_memory_mib();
            let scratch_size = self.shared.cfg.scratch_size_bytes;

            let (cp_manifest, src_manifest, scr_manifest, mem_manifest, vmstate_bytes) =
                tokio::task::spawn_blocking(move || -> Result<_> {
                    let cp = load_checkpoint_manifest(&cp_id_owned, obj_bg.as_ref())?;
                    validate_tiered_checkpoint_compatibility(
                        &cp,
                        &expected_rootfs,
                        &expected_kernel,
                        expected_cpu_template.as_deref(),
                        max_memory_mib,
                    )?;
                    let (src_m, scr_m, mem_m, vmstate) = load_resume_artifacts(
                        &cp,
                        scratch_size,
                        obj_bg.as_ref(),
                        cs_bg.as_ref(),
                        persisted_bg.as_ref(),
                    )?;
                    if mem_m.volume_size_bytes != cp.total_mem_bytes {
                        return Err(KelsonError::InvalidArgument(format!(
                            "checkpoint {} mem manifest volume_size_bytes ({}) does not match checkpoint total_mem_bytes ({})",
                            cp.checkpoint_id, mem_m.volume_size_bytes, cp.total_mem_bytes
                        )));
                    }
                    Ok((cp, src_m, scr_m, mem_m, vmstate))
                })
                .await
                .map_err(|e| {
                    KelsonError::Internal(format!("resume_tiered load join error: {e}"))
                })??;

            let local_tpl = if use_local_template {
                self.shared.template.lock().await.clone()
            } else {
                None
            };

            let (pair_idx, permit) = self.acquire_slot_pair().await?;
            let session_id = format!("fc-res-{}", uuid::Uuid::now_v7().simple());
            let mut guard = AttachPairGuard {
                pair_idx,
                shared: Arc::clone(&self.shared),
                fc: None,
                egress: None,
                in_flight_bind: None,
                permit: Some(permit),
                armed: true,
            };

            let ublk_client = Arc::clone(self.shared.ublkd.client());
            let store_uri = self.shared.cfg.store_uri.clone();
            let src_vol = src_manifest.volume_id.clone();
            let src_ver = src_manifest.version_id.clone();
            let scr_vol = scr_manifest.volume_id.clone();
            let scr_ver = scr_manifest.version_id.clone();

            let (bind_tx, bind_rx) = oneshot::channel();
            guard.in_flight_bind = Some(tokio::task::spawn_blocking(move || {
                let outcome = (|| -> Result<_> {
                    let res = ublk_client.bind_pair_tiered(
                        pair_idx,
                        Some(&store_uri),
                        &src_vol,
                        Some(&src_ver),
                        &scr_vol,
                        Some(&scr_ver),
                        false,
                    )?;
                    if let Err(e) = invalidate_host_block_dev(&res.source_dev_path)
                        .and_then(|()| invalidate_host_block_dev(&res.scratch_dev_path))
                    {
                        let _ = ublk_client.unbind_pair_tiered(pair_idx, false);
                        return Err(e);
                    }
                    Ok(res)
                })();
                let _ = bind_tx.send(outcome);
            }));
            let bound = bind_rx.await.map_err(|_| {
                KelsonError::Internal("resume_tiered bind task terminated unexpectedly".into())
            })??;
            guard.in_flight_bind = None;

            let fc = spawn_firecracker_vm(
                &self.shared.rt_cfg,
                &self.shared.cfg.work_dir,
                &session_id,
                pair_idx,
            )
            .await?;
            let vsock_path = fc.vsock_path();
            let restore_vmstate_path = fc.vm_dir.join("restore.vmstate");
            let restore_mem_path = fc.vm_dir.join("restore.mem");
            guard.fc = Some(fc);

            // Reconstruct sparse `restore.mem` + write `restore.vmstate` inside `vm_dir` (auto-cleaned on release).
            let cs_restore = Arc::clone(&self.shared.chunk_store);
            let vmstate_dst = restore_vmstate_path.clone();
            let mem_dst = restore_mem_path.clone();
            let restore_stats = tokio::task::spawn_blocking(move || -> Result<MemRestoreStats> {
                fs::write(&vmstate_dst, &vmstate_bytes)?;
                let (tpl_path, tpl_manifest) = match local_tpl.as_ref() {
                    Some(t) => (Some(t.mem_path.as_path()), Some(t.mem_manifest.as_ref())),
                    None => (None, None),
                };
                materialize_vm_mem_from_manifest(
                    &mem_manifest,
                    tpl_path,
                    tpl_manifest,
                    &mem_dst,
                    cs_restore.as_ref(),
                )
            })
            .await
            .map_err(|e| {
                KelsonError::Internal(format!("resume_tiered mem materialize join: {e}"))
            })??;

            if let Some(fc_ref) = guard.fc.as_ref() {
                // `restore.vmstate` and `restore.mem` live inside this VM's private `vm_dir` and
                // contain live tenant guest RAM; stage them with `0o440` + `root:jailer_gid`.
                let snap_api = fc_ref.stage_private_ro_file_into_chroot(
                    &restore_vmstate_path,
                    "restore.vmstate",
                    false,
                )?;
                let mem_api = fc_ref.stage_private_ro_file_into_chroot(
                    &restore_mem_path,
                    "restore.mem",
                    false,
                )?;
                let rootfs_api = fc_ref.stage_file_into_chroot(
                    &self.shared.cfg.rootfs_path,
                    "rootfs.ext4",
                    false,
                )?;
                let ws_dev_api = fc_ref.stage_block_device_into_chroot(
                    Path::new(&bound.source_dev_path),
                    "workspace",
                )?;
                let scr_dev_api = fc_ref.stage_block_device_into_chroot(
                    Path::new(&bound.scratch_dev_path),
                    "scratch",
                )?;
                let drive_overrides =
                    build_dual_drive_overrides(&ws_dev_api, &scr_dev_api, Some(&rootfs_api));
                fc_ref
                    .api
                    .put_json(
                        "/snapshot/load",
                        &json!({
                            "snapshot_path": snap_api,
                            "mem_backend": {
                                "backend_path": mem_api,
                                "backend_type": "File"
                            },
                            "resume_vm": false,
                            "drive_overrides": drive_overrides
                        }),
                    )
                    .await
                    .map_err(|e| {
                        KelsonError::ExternalTool(format!(
                            "checkpoint resume snapshot/load failed: {e}\n{}",
                            fc_ref.dump_log()
                        ))
                    })?;
                fc_ref
                    .api
                    .patch_json("/vm", &json!({"state": "Resumed"}))
                    .await
                    .map_err(|e| {
                        KelsonError::ExternalTool(format!(
                            "checkpoint resume PATCH /vm Resumed failed: {e}\n{}",
                            fc_ref.dump_log()
                        ))
                    })?;
            }

            let mut sess = VsockHostClient::new(vsock_path.clone(), VSOCK_PORT)
                .connect_with_retry(Duration::from_secs(10))
                .await?;

            if cp_manifest.fs_quiesced {
                let host_now_ns = current_host_unix_time_ns();
                let thaw_resp: GuestResponse = sess
                    .call_with_timeout(
                        &GuestRequest::ThawWorkspace {
                            mount_points: vec![
                                "/workspace".to_string(),
                                DEFAULT_SCRATCH_MOUNT_POINT.to_string(),
                            ],
                            host_unix_time_ns: host_now_ns,
                        },
                        Duration::from_secs(15),
                    )
                    .await?;
                match thaw_resp {
                    GuestResponse::Ok { dry_run: false, .. } => {}
                    other => {
                        return Err(KelsonError::ExternalTool(format!(
                            "guest ThawWorkspace on resume failed: {other:?}"
                        )));
                    }
                }
            } else {
                let health: GuestResponse = sess
                    .call_with_timeout(&GuestRequest::Health, Duration::from_secs(10))
                    .await?;
                if !matches!(health, GuestResponse::Ok { ref message, dry_run: false } if message == "alive")
                {
                    return Err(KelsonError::ExternalTool(format!(
                        "restored checkpoint guest health failed: {health:?}"
                    )));
                }
                if let Some(now_ns) = current_host_unix_time_ns() {
                    let _ = sess
                        .call_with_timeout::<_, GuestResponse>(
                            &GuestRequest::SyncClock {
                                host_unix_time_ns: now_ns,
                            },
                            Duration::from_secs(5),
                        )
                        .await;
                }
            }

            let active_egress = if let Some(eg) = egress_config
                && eg.network != NetworkMode::None
                && let Some(fc_ref) = guard.fc.as_ref()
            {
                let mut spec = ComputeSpec::small_cpu();
                spec.network = eg.network;
                spec.allowed_hosts = eg.allowed_hosts;
                spec.egress_hook_context = eg.hook_context;
                let att_id = AttachmentId::new(&session_id);
                FirecrackerComputeBackend::setup_egress_for_vm(
                    &self.shared.rt_cfg,
                    &spec,
                    &att_id,
                    eg.hook,
                    fc_ref,
                    &mut sess,
                )
                .await?
            } else {
                None
            };
            let egress_proxy_url = active_egress.as_ref().map(|e| e.proxy_url.clone());
            let egress_ca_bundle_path = active_egress
                .as_ref()
                .and_then(|e| e.ca_bundle_path.clone());
            guard.egress = active_egress;

            let (fc_opt, egress_opt, permit) = guard.disarm();
            let vm_proc = fc_opt.as_ref().map(|f| Arc::clone(&f.proc));
            let attach_ms = start.elapsed().as_secs_f64() * 1000.0;

            Ok(FirecrackerTieredSession {
                session_id,
                pair_idx,
                vsock_path,
                attach_ms,
                restore_stats: Some(restore_stats),
                vm_proc,
                egress: Arc::new(Mutex::new(egress_opt)),
                egress_proxy_url,
                egress_ca_bundle_path,
                shared: Arc::clone(&self.shared),
                released: AtomicBool::new(false),
                state: Arc::new(AsyncMutex::new(FcTieredSessionState {
                    fc: fc_opt,
                    vsock: Some(sess),
                    mount_state: MountState::from_checkpoint_flags(
                        cp_manifest.mounted,
                        cp_manifest.mount_partial,
                    ),
                    released: false,
                    source_manifest: src_manifest,
                    scratch_manifest: scr_manifest,
                    bind_dirs: cp_manifest.bind_dirs,
                    auto_detect_bind_dirs: cp_manifest.auto_detect_bind_dirs,
                })),
                permit: Arc::new(Mutex::new(permit)),
            })
        }
    }

    impl FirecrackerTieredSession {
        pub fn session_id(&self) -> &str {
            &self.session_id
        }

        pub fn pair_idx(&self) -> usize {
            self.pair_idx
        }

        pub fn source_slot(&self) -> usize {
            source_slot_index(self.pair_idx)
        }

        pub fn scratch_slot(&self) -> usize {
            scratch_slot_index(self.pair_idx)
        }

        pub fn attach_ms(&self) -> f64 {
            self.attach_ms
        }

        pub fn restore_stats(&self) -> Option<&MemRestoreStats> {
            self.restore_stats.as_ref()
        }

        pub fn egress_proxy_url(&self) -> Option<&str> {
            self.egress_proxy_url.as_deref()
        }

        pub fn egress_ca_bundle_path(&self) -> Option<&str> {
            self.egress_ca_bundle_path.as_deref()
        }

        pub async fn current_source_manifest(&self) -> TieredVolumeManifest {
            self.state.lock().await.source_manifest.clone()
        }

        pub async fn current_scratch_manifest(&self) -> TieredVolumeManifest {
            self.state.lock().await.scratch_manifest.clone()
        }

        async fn vsock_call_locked(
            vsock_path: &Path,
            st: &mut FcTieredSessionState,
            req: &GuestRequest,
            timeout: Duration,
        ) -> Result<GuestResponse> {
            let mut sess = match st.vsock.take() {
                Some(s) => s,
                None => {
                    VsockHostClient::new(vsock_path.to_path_buf(), VSOCK_PORT)
                        .connect_with_retry(Duration::from_secs(5))
                        .await?
                }
            };
            let resp = sess.call_with_timeout(req, timeout).await?;
            st.vsock = Some(sess);
            Ok(resp)
        }

        async fn ensure_mounted_locked(&self, st: &mut FcTieredSessionState) -> Result<()> {
            if st.mount_state == MountState::Mounted {
                return Ok(());
            }
            // Transition to `Partial` immediately BEFORE awaiting `PrepareDualWorkspace` so any
            // vsock timeout, error, or future cancellation mid-await never leaves stale `Unmounted`
            // while `/dev/vdb` or `/dev/vdc` may already be live-mounted RW in the guest.
            st.mount_state = MountState::Partial;
            let (owner_uid, owner_gid) = kelson_fs::configured_ext4_root_owner();
            let host_now_ns = current_host_unix_time_ns();
            let resp = Self::vsock_call_locked(
                &self.vsock_path,
                st,
                &GuestRequest::PrepareDualWorkspace {
                    source_device: "/dev/vdb".to_string(),
                    scratch_device: Some("/dev/vdc".to_string()),
                    mount_point: "/workspace".to_string(),
                    scratch_mount_point: DEFAULT_SCRATCH_MOUNT_POINT.to_string(),
                    bind_dirs: st.bind_dirs.clone(),
                    auto_detect_bind_dirs: st.auto_detect_bind_dirs,
                    flush_block_cache: true,
                    uid: Some(owner_uid),
                    gid: Some(owner_gid),
                    host_unix_time_ns: host_now_ns,
                },
                Duration::from_secs(30),
            )
            .await?;
            match resp {
                GuestResponse::Ok { dry_run: false, .. } => {
                    st.mount_state = MountState::Mounted;
                    Ok(())
                }
                other => Err(KelsonError::ExternalTool(format!(
                    "guest PrepareDualWorkspace remount failed: {other:?}"
                ))),
            }
        }

        fn ensure_not_released(&self, st: &FcTieredSessionState) -> Result<()> {
            if st.released || self.released.load(Ordering::SeqCst) {
                return Err(KelsonError::Conflict(format!(
                    "session {} has already been released",
                    self.session_id
                )));
            }
            Ok(())
        }

        fn resolve_tiered_cwd(cwd: Option<&str>) -> Result<String> {
            match cwd {
                None | Some("") | Some(".") => Ok("/workspace".to_string()),
                Some(p) if p.starts_with('/') => Ok(p.to_string()),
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

        /// Executes a native POSIX shell command inside the dual-drive Firecracker guest
        /// over `AF_VSOCK`, inheriting the 9 scratch tool-cache env redirects and any configured
        /// host egress proxy / MITM CA bundle env vars.
        pub async fn exec_tiered(
            &self,
            cmd: &str,
            cwd: Option<&str>,
            mut env: BTreeMap<String, String>,
            timeout_ms: Option<u64>,
        ) -> Result<ExecResult> {
            if self.released.load(Ordering::SeqCst) {
                return Err(KelsonError::Conflict(format!(
                    "session {} has already been released",
                    self.session_id
                )));
            }
            merge_proxy_env(
                &mut env,
                self.egress_proxy_url.as_deref(),
                self.egress_ca_bundle_path.as_deref(),
            );
            let resolved_cwd = Self::resolve_tiered_cwd(cwd)?;
            let effective_ms = resolve_exec_timeout_ms(timeout_ms, None)?;
            let (exec_uid, exec_gid) = configured_guest_exec_ids();

            let mut st = self.state.lock().await;
            self.ensure_not_released(&st)?;
            self.ensure_mounted_locked(&mut st).await?;

            let req = GuestRequest::ExecDetailed {
                command: Some(cmd.to_string()),
                argv: None,
                cwd: resolved_cwd,
                env,
                inherit_env: true,
                timeout_ms: Some(effective_ms),
                exec_uid,
                exec_gid,
            };
            let vsock_timeout =
                Duration::from_millis(effective_ms.saturating_add(VSOCK_EXEC_TIMEOUT_GRACE_MS));
            let start = Instant::now();
            let resp =
                Self::vsock_call_locked(&self.vsock_path, &mut st, &req, vsock_timeout).await?;
            let duration_ms = start.elapsed().as_secs_f64() * 1000.0;

            match resp {
                GuestResponse::ExecDetailedOutput {
                    outcome,
                    exit_code,
                    error,
                    chunks,
                } => {
                    let mut stdout = Vec::new();
                    let mut stderr = Vec::new();
                    for c in chunks {
                        let data = BASE64.decode(c.data_b64).map_err(|e| {
                            KelsonError::ExternalTool(format!("invalid base64 from guest: {e}"))
                        })?;
                        if c.stream == "stderr" {
                            stderr.extend_from_slice(&data);
                        } else {
                            stdout.extend_from_slice(&data);
                        }
                    }
                    let code = match outcome.as_str() {
                        "exited" => exit_code.unwrap_or(0),
                        "timeout" => {
                            stderr.extend_from_slice(b"\n[command timed out]\n");
                            124
                        }
                        _ => {
                            return Err(KelsonError::ExternalTool(
                                error
                                    .unwrap_or_else(|| "guest exec_tiered spawn error".to_string()),
                            ));
                        }
                    };
                    Ok(ExecResult {
                        exit_code: code,
                        stdout: String::from_utf8_lossy(&stdout).into_owned(),
                        stderr: String::from_utf8_lossy(&stderr).into_owned(),
                        duration_ms,
                    })
                }
                GuestResponse::Error { message } => Err(KelsonError::ExternalTool(message)),
                other => Err(KelsonError::ExternalTool(format!(
                    "unexpected guest exec_tiered response: {other:?}"
                ))),
            }
        }

        /// Executes clean PID-1 `HandoffDualWorkspace` (optional straggler reap + strict descending bind
        /// unmount + `syncfs` + `umount2`) followed by strictly `O(dirty chunks)` `commit_cow`
        /// on BOTH Source (`2 * pair_idx`) and Scratch (`2 * pair_idx + 1`) `kelson-ublkd` slots.
        pub async fn commit_and_handoff(
            &self,
            kill_stragglers: bool,
        ) -> Result<CommitTieredResult> {
            if self.released.load(Ordering::SeqCst) {
                return Err(KelsonError::Conflict(format!(
                    "session {} has already been released",
                    self.session_id
                )));
            }
            let mut st = self.state.lock().await;
            self.ensure_not_released(&st)?;
            let t_handoff = Instant::now();
            if st.mount_state != MountState::Unmounted {
                // Transition to `Partial` immediately BEFORE awaiting `HandoffDualWorkspace` so
                // future cancellation, timeout, or transport error mid-await never leaves stale
                // `Mounted` after the guest may have already unmounted bind mounts, scratch, or
                // `/workspace`.
                st.mount_state = MountState::Partial;
                let resp = Self::vsock_call_locked(
                    &self.vsock_path,
                    &mut st,
                    &GuestRequest::HandoffDualWorkspace {
                        mount_point: "/workspace".to_string(),
                        scratch_mount_point: Some(DEFAULT_SCRATCH_MOUNT_POINT.to_string()),
                        kill_stragglers,
                        grace_ms: Some(150),
                    },
                    Duration::from_secs(30),
                )
                .await;
                match resp {
                    Ok(GuestResponse::Ok { dry_run: false, .. }) => {
                        st.mount_state = MountState::Unmounted;
                    }
                    Ok(other) => {
                        // A partial handoff may have unmounted bind mounts or scratch while
                        // leaving `/workspace` mounted and dirty; keep `Partial` so retry
                        // `commit_and_handoff` still runs `HandoffDualWorkspace` (never committing
                        // a live mounted ext4 volume as `clean_unmounted = true`), `checkpoint_to_store`
                        // still freezes, and `ensure_mounted_locked` cleanly remounts.
                        st.mount_state = MountState::Partial;
                        return Err(KelsonError::ExternalTool(format!(
                            "guest HandoffDualWorkspace failed: {other:?}"
                        )));
                    }
                    Err(err) => {
                        st.mount_state = MountState::Partial;
                        return Err(err);
                    }
                }
            }
            let handoff_ms = t_handoff.elapsed().as_secs_f64() * 1000.0;

            let t_commit = Instant::now();
            let ublk_client = Arc::clone(self.shared.ublkd.client());
            let obj_store = Arc::clone(&self.shared.object_store);
            let chunk_store = Arc::clone(&self.shared.chunk_store);
            let persisted = Arc::clone(&self.shared.persisted_manifests);
            let pair_idx = self.pair_idx;
            let cur_src = st.source_manifest.clone();
            let cur_scr = st.scratch_manifest.clone();

            let (src_commit, scr_commit, src_manifest, scr_manifest) =
                tokio::task::spawn_blocking(move || -> Result<_> {
                    let (src_c, scr_c) =
                        ublk_client.commit_pair_tiered(pair_idx, true, None, None, true)?;
                    let (src_m, scr_m) = load_committed_pair_manifests(
                        &src_c.manifest_version_id,
                        &scr_c.manifest_version_id,
                        cur_src,
                        cur_scr,
                        obj_store.as_ref(),
                        chunk_store.as_ref(),
                        persisted.as_ref(),
                    )?;
                    Ok((src_c, scr_c, src_m, scr_m))
                })
                .await
                .map_err(|e| {
                    KelsonError::Internal(format!("commit_and_handoff join error: {e}"))
                })??;
            let commit_ms = t_commit.elapsed().as_secs_f64() * 1000.0;

            st.source_manifest = src_manifest.clone();
            st.scratch_manifest = scr_manifest.clone();

            Ok(CommitTieredResult {
                source_manifest: src_manifest,
                scratch_manifest: scr_manifest,
                source_dirty_chunks: src_commit.dirty_chunks,
                scratch_dirty_chunks: scr_commit.dirty_chunks,
                source_uploaded_bytes: src_commit.uploaded_bytes,
                scratch_uploaded_bytes: scr_commit.uploaded_bytes,
                handoff_ms,
                commit_ms,
            })
        }

        /// Explicitly freezes `/workspace` and `/run/kelson-scratch` via native `FIFREEZE`.
        pub async fn freeze_tiered(&self, timeout_ms: u64) -> Result<()> {
            let mut st = self.state.lock().await;
            self.ensure_not_released(&st)?;
            let resp = Self::vsock_call_locked(
                &self.vsock_path,
                &mut st,
                &GuestRequest::FreezeWorkspace {
                    mount_points: vec![
                        "/workspace".to_string(),
                        DEFAULT_SCRATCH_MOUNT_POINT.to_string(),
                    ],
                },
                Duration::from_millis(timeout_ms.max(100)),
            )
            .await?;
            match resp {
                GuestResponse::Ok { dry_run: false, .. } => Ok(()),
                other => Err(KelsonError::ExternalTool(format!(
                    "guest FreezeWorkspace failed: {other:?}"
                ))),
            }
        }

        /// Explicitly thaws `/workspace` and `/run/kelson-scratch` via native `FITHAW`.
        pub async fn thaw_tiered(&self, timeout_ms: u64) -> Result<()> {
            let host_now_ns = current_host_unix_time_ns();
            let mut st = self.state.lock().await;
            self.ensure_not_released(&st)?;
            let resp = Self::vsock_call_locked(
                &self.vsock_path,
                &mut st,
                &GuestRequest::ThawWorkspace {
                    mount_points: vec![
                        "/workspace".to_string(),
                        DEFAULT_SCRATCH_MOUNT_POINT.to_string(),
                    ],
                    host_unix_time_ns: host_now_ns,
                },
                Duration::from_millis(timeout_ms.max(100)),
            )
            .await?;
            match resp {
                GuestResponse::Ok { dry_run: false, .. } => Ok(()),
                other => Err(KelsonError::ExternalTool(format!(
                    "guest ThawWorkspace failed: {other:?}"
                ))),
            }
        }

        /// Creates a portable cross-node checkpoint in GCS/S3 (`checkpoints/{cp_id}.json`):
        /// 1. Attempts `FreezeWorkspace` (`FIFREEZE`, safely thawing and falling back to
        ///    `fs_quiesced: false` if `freeze_timeout_ms` expires or fails).
        /// 2. `PATCH /vm {"state": "Paused"}`.
        /// 3. `PUT /snapshot/create` FIRST while paused (draining & `fsync`ing `/dev/ublkb*`).
        /// 4. Commits BOTH Source and Scratch `ublk` slots (`commit_cow`, `clean_unmounted: false`),
        ///    extracts `vmstate`/`mem` via `O_NOFOLLOW`, uploads template-deduped RAM chunks,
        ///    and persists `VmCheckpointManifest`.
        /// 5. Resumes the VM on the source host (`PATCH /vm {"state": "Resumed"}` + `ThawWorkspace`
        ///    if `fs_quiesced`).
        pub async fn checkpoint_to_store(
            &self,
            cp_id: &str,
            freeze_timeout_ms: u64,
        ) -> Result<CheckpointResult> {
            if self.released.load(Ordering::SeqCst) {
                return Err(KelsonError::Conflict(format!(
                    "session {} has already been released",
                    self.session_id
                )));
            }
            validate_identifier("checkpoint_id", cp_id, false)?;
            let t0 = Instant::now();

            let st = Arc::clone(&self.state).lock_owned().await;
            self.ensure_not_released(&st)?;
            let fc_api = st
                .fc
                .as_ref()
                .ok_or_else(|| KelsonError::Internal("missing active FC tiered VM".into()))?
                .api
                .clone();
            let fc_chroot_root = st.fc.as_ref().and_then(|f| f.chroot_root.clone());

            let tmp_cp_dir = self
                .shared
                .cfg
                .work_dir
                .join("checkpoints-tmp")
                .join(format!("{cp_id}-{}", uuid::Uuid::now_v7().simple()));

            // Arm `CheckpointPauseGuard` BEFORE `FreezeWorkspace` and transfer `OwnedMutexGuard`
            // so ANY cancellation or error during freeze/pause/snapshot holds `self.state` until
            // background VM resume + guest thaw finish (zero race with subsequent ops).
            let mut guard = CheckpointPauseGuard {
                api: fc_api.clone(),
                cp_dir: tmp_cp_dir.clone(),
                paused: false,
                cleanup_dir: false,
                thaw_vsock: None,
                state_guard: Some(st),
            };

            let freeze_mounts = vec![
                "/workspace".to_string(),
                DEFAULT_SCRATCH_MOUNT_POINT.to_string(),
            ];
            let mut fs_quiesced = false;
            if guard.state_mut().mount_state != MountState::Unmounted && freeze_timeout_ms > 0 {
                // Arm `thaw_vsock` BEFORE sending `FreezeWorkspace` so cancellation mid-freeze
                // always issues a recovery `ThawWorkspace` while holding `state_guard`.
                guard.thaw_vsock = Some((self.vsock_path.clone(), freeze_mounts.clone()));
                let freeze_req = GuestRequest::FreezeWorkspace {
                    mount_points: freeze_mounts.clone(),
                };
                match Self::vsock_call_locked(
                    &self.vsock_path,
                    guard.state_mut(),
                    &freeze_req,
                    Duration::from_millis(freeze_timeout_ms),
                )
                .await
                {
                    Ok(GuestResponse::Ok { dry_run: false, .. }) => {
                        fs_quiesced = true;
                    }
                    Ok(other) => {
                        tracing::warn!(
                            cp_id = %cp_id,
                            reply = ?other,
                            "FreezeWorkspace returned non-ok; issuing recovery ThawWorkspace before continuing with fs_quiesced=false"
                        );
                        guard.state_mut().vsock = None;
                        let thaw_res = Self::vsock_call_locked(
                            &self.vsock_path,
                            guard.state_mut(),
                            &GuestRequest::ThawWorkspace {
                                mount_points: freeze_mounts.clone(),
                                host_unix_time_ns: current_host_unix_time_ns(),
                            },
                            Duration::from_secs(5),
                        )
                        .await;
                        if matches!(thaw_res, Ok(GuestResponse::Ok { dry_run: false, .. })) {
                            guard.thaw_vsock = None;
                        } else {
                            return Err(KelsonError::ExternalTool(format!(
                                "FreezeWorkspace returned {other:?} and recovery ThawWorkspace failed ({thaw_res:?}); aborting checkpoint"
                            )));
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            cp_id = %cp_id,
                            error = %err,
                            "FreezeWorkspace timed out/failed; issuing recovery ThawWorkspace before continuing with fs_quiesced=false"
                        );
                        guard.state_mut().vsock = None;
                        let thaw_res = Self::vsock_call_locked(
                            &self.vsock_path,
                            guard.state_mut(),
                            &GuestRequest::ThawWorkspace {
                                mount_points: freeze_mounts.clone(),
                                host_unix_time_ns: current_host_unix_time_ns(),
                            },
                            Duration::from_secs(5),
                        )
                        .await;
                        if matches!(thaw_res, Ok(GuestResponse::Ok { dry_run: false, .. })) {
                            guard.thaw_vsock = None;
                        } else {
                            return Err(KelsonError::ExternalTool(format!(
                                "FreezeWorkspace failed ({err}) and recovery ThawWorkspace failed ({thaw_res:?}); aborting checkpoint"
                            )));
                        }
                    }
                }
            }
            // Close persistent vsock before snapshotting so Host B handshakes cleanly.
            guard.state_mut().vsock = None;

            guard.cleanup_dir = true;
            let cp_dir_create = tmp_cp_dir.clone();
            tokio::task::spawn_blocking(move || -> Result<()> {
                fs::create_dir_all(&cp_dir_create)?;
                let _ = fs::set_permissions(&cp_dir_create, fs::Permissions::from_mode(0o700));
                Ok(())
            })
            .await
            .map_err(|e| KelsonError::Internal(format!("cp_res tmp dir join error: {e}")))??;

            let tpl_mem_manifest = self
                .shared
                .template
                .lock()
                .await
                .as_ref()
                .map(|t| Arc::clone(&t.mem_manifest));

            // Arm `paused = true` BEFORE `PATCH /vm Paused` so cancellation mid-await still
            // resumes the VM and thaws guest mounts while holding `state_guard`.
            guard.paused = true;
            fc_api
                .patch_json("/vm", &json!({"state": "Paused"}))
                .await?;

            let snap_result: Result<(
                VmCheckpointManifest,
                crate::checkpoint::MemUploadStats,
                usize,
                usize,
                TieredVolumeManifest,
                TieredVolumeManifest,
            )> = async {
                let (
                    vmstate_api,
                    vmstate_written,
                    mem_api,
                    mem_written,
                    cur_src,
                    cur_scr,
                    mounted,
                    mount_partial,
                    bind_dirs,
                    auto_detect_bind_dirs,
                ) = {
                    let st_ref = guard.state_mut();
                    let fc_ref = st_ref.fc.as_ref().ok_or_else(|| {
                        KelsonError::Internal("missing active FC tiered VM".into())
                    })?;
                    let vmstate_dst = tmp_cp_dir.join("vm.vmstate");
                    let mem_dst = tmp_cp_dir.join("vm.mem");
                    let (vmstate_api, vmstate_written) =
                        fc_ref.snapshot_output_paths(&vmstate_dst, &format!("{cp_id}.vmstate"));
                    let (mem_api, mem_written) =
                        fc_ref.snapshot_output_paths(&mem_dst, &format!("{cp_id}.mem"));
                    let (mounted, mount_partial) = st_ref.mount_state.to_checkpoint_flags();
                    (
                        vmstate_api,
                        vmstate_written,
                        mem_api,
                        mem_written,
                        st_ref.source_manifest.clone(),
                        st_ref.scratch_manifest.clone(),
                        mounted,
                        mount_partial,
                        st_ref.bind_dirs.clone(),
                        st_ref.auto_detect_bind_dirs,
                    )
                };
                // 1. Run `PUT /snapshot/create` FIRST while paused so Firecracker drains in-flight
                //    virtio-blk requests and `fsync`s BOTH `/dev/ublkb*` devices into `kelson-ublkd`
                //    BEFORE we snapshot the ublk dirty-page overlays!
                let vmstate_dst = tmp_cp_dir.join("vm.vmstate");
                let mem_dst = tmp_cp_dir.join("vm.mem");

                fc_api
                    .put_json(
                        "/snapshot/create",
                        &json!({
                            "snapshot_type": "Full",
                            "snapshot_path": vmstate_api,
                            "mem_file_path": mem_api
                        }),
                    )
                    .await?;

                // 2. Commit BOTH Source and Scratch ublk slots AFTER `/snapshot/create` has
                //    flushed Firecracker's block devices.
                let ublk_client = Arc::clone(self.shared.ublkd.client());
                let pair_idx = self.pair_idx;
                let obj_c = Arc::clone(&self.shared.object_store);
                let cs_c = Arc::clone(&self.shared.chunk_store);
                let persisted_c = Arc::clone(&self.shared.persisted_manifests);

                let (src_c, scr_c, src_m, scr_m) =
                    tokio::task::spawn_blocking(move || -> Result<_> {
                        let (src_c, scr_c) =
                            ublk_client.commit_pair_tiered(pair_idx, true, None, None, false)?;
                        let (src_m, scr_m) = load_committed_pair_manifests(
                            &src_c.manifest_version_id,
                            &scr_c.manifest_version_id,
                            cur_src,
                            cur_scr,
                            obj_c.as_ref(),
                            cs_c.as_ref(),
                            persisted_c.as_ref(),
                        )?;
                        Ok((src_c, scr_c, src_m, scr_m))
                    })
                    .await
                    .map_err(|e| {
                        KelsonError::Internal(format!("checkpoint commit join error: {e}"))
                    })??;

                let obj_up = Arc::clone(&self.shared.object_store);
                let cs_up = Arc::clone(&self.shared.chunk_store);
                let cp_id_owned = cp_id.to_string();
                let rootfs_digest = self.shared.rootfs_digest.clone();
                let kernel_digest = self.shared.kernel_digest.clone();
                let cpu_template = self.shared.cfg.cpu_template.clone();
                let src_ver = src_c.manifest_version_id.clone();
                let scr_ver = scr_c.manifest_version_id.clone();
                let chroot_root_bg = fc_chroot_root.clone();
                let max_mem_bytes =
                    u64::from(configured_max_memory_mib()).saturating_mul(1024 * 1024);

                let (manifest, mem_stats) = tokio::task::spawn_blocking(move || -> Result<_> {
                    extract_snapshot_file_safely(
                        chroot_root_bg.as_deref(),
                        &vmstate_written,
                        &vmstate_dst,
                        MAX_VMSTATE_SNAPSHOT_BYTES,
                    )?;
                    extract_snapshot_file_safely(
                        chroot_root_bg.as_deref(),
                        &mem_written,
                        &mem_dst,
                        max_mem_bytes,
                    )?;
                    let vmstate_bytes = fs::read(&vmstate_dst)?;
                    let vmstate_key = upload_vmstate(&vmstate_bytes, obj_up.as_ref())?;
                    let (mem_manifest, mem_stats) = chunk_and_upload_vm_mem(
                        &mem_dst,
                        tpl_mem_manifest.as_deref(),
                        cs_up.as_ref(),
                        obj_up.as_ref(),
                    )?;
                    let manifest = VmCheckpointManifest {
                        checkpoint_id: cp_id_owned,
                        created_at_utc: Utc::now().to_rfc3339(),
                        source_manifest_version: src_ver,
                        scratch_manifest_version: Some(scr_ver),
                        vmstate_key,
                        mem_manifest_version: mem_manifest.version_id,
                        template_mem_manifest_version: tpl_mem_manifest
                            .as_ref()
                            .map(|m| m.version_id.clone()),
                        rootfs_digest,
                        kernel_digest,
                        cpu_template,
                        fs_quiesced,
                        mounted,
                        mount_partial,
                        total_mem_bytes: mem_stats.total_bytes,
                        uploaded_mem_chunks: mem_stats.uploaded_chunks,
                        deduped_template_chunks: mem_stats.deduped_template_chunks,
                        bind_dirs,
                        auto_detect_bind_dirs,
                    };
                    save_checkpoint_manifest(&manifest, obj_up.as_ref())?;
                    Ok((manifest, mem_stats))
                })
                .await
                .map_err(|e| {
                    KelsonError::Internal(format!("checkpoint upload join error: {e}"))
                })??;

                Ok((
                    manifest,
                    mem_stats,
                    src_c.dirty_chunks,
                    scr_c.dirty_chunks,
                    src_m,
                    scr_m,
                ))
            }
            .await;

            // Always resume the running VM and thaw if frozen before returning.
            let resume_res = fc_api.patch_json("/vm", &json!({"state": "Resumed"})).await;
            if resume_res.is_ok() {
                guard.paused = false;
            }

            let mut thaw_err: Option<KelsonError> = None;
            if fs_quiesced && resume_res.is_ok() {
                let host_now_ns = current_host_unix_time_ns();
                let thaw_res = Self::vsock_call_locked(
                    &self.vsock_path,
                    guard.state_mut(),
                    &GuestRequest::ThawWorkspace {
                        mount_points: freeze_mounts,
                        host_unix_time_ns: host_now_ns,
                    },
                    Duration::from_secs(15),
                )
                .await;
                match thaw_res {
                    Ok(GuestResponse::Ok { dry_run: false, .. }) => {
                        guard.thaw_vsock = None;
                    }
                    Ok(other) => {
                        thaw_err = Some(KelsonError::ExternalTool(format!(
                            "post-checkpoint ThawWorkspace returned unexpected reply: {other:?}"
                        )));
                    }
                    Err(e) => {
                        thaw_err = Some(KelsonError::ExternalTool(format!(
                            "post-checkpoint ThawWorkspace failed: {e}"
                        )));
                    }
                }
            }

            let (manifest, mem_stats, src_dirty, scr_dirty, src_m, scr_m) = match snap_result {
                Ok(v) => v,
                Err(e) => {
                    drop(guard);
                    return Err(e);
                }
            };
            if let Err(e) = resume_res {
                drop(guard);
                return Err(e);
            }
            if let Some(e) = thaw_err {
                drop(guard);
                return Err(e);
            }

            {
                let st_mut = guard.state_mut();
                st_mut.source_manifest = src_m;
                st_mut.scratch_manifest = scr_m;
            }
            // VM is resumed and thawed: drop guard synchronously releases `state_guard` and cleans `tmp_cp_dir`.
            drop(guard);

            Ok(CheckpointResult {
                manifest,
                mem_stats,
                source_dirty_chunks: src_dirty,
                scratch_dirty_chunks: scr_dirty,
                checkpoint_ms: t0.elapsed().as_secs_f64() * 1000.0,
            })
        }

        /// Deterministically terminates the Firecracker microVM, unbinds BOTH paired ublk
        /// slots, cleans up temporary VM/jailer directories, and returns the slot pair to the pool.
        ///
        /// Teardown runs inside an uncancelled `tokio::spawn` task so dropping/cancelling the
        /// caller's future mid-await can never leak the slot pair or desync `free_pairs`/`pair_sem`.
        pub async fn release(&self) -> Result<()> {
            if self.released.swap(true, Ordering::SeqCst) {
                return Ok(());
            }
            let egress = Arc::clone(&self.egress);
            let vm_proc = self.vm_proc.clone();
            let state = Arc::clone(&self.state);
            let shared = Arc::clone(&self.shared);
            let permit = Arc::clone(&self.permit);
            let pair_idx = self.pair_idx;

            let join = tokio::spawn(async move {
                if let Ok(mut eg) = egress.lock() {
                    let _ = eg.take();
                }
                if let Some(proc) = vm_proc {
                    let _ = tokio::task::spawn_blocking(move || {
                        proc.kill_now();
                    })
                    .await;
                }
                let fc_opt = {
                    let mut st = state.lock().await;
                    st.released = true;
                    st.vsock = None;
                    st.fc.take()
                };
                let _ = tokio::task::spawn_blocking(move || {
                    if let Some(fc) = fc_opt {
                        fc.proc.kill_now();
                        fc.cleanup_dirs();
                    }
                    let _ = shared.ublkd.client().unbind_pair_tiered(pair_idx, false);
                    if let Ok(mut q) = shared.free_pairs.lock() {
                        q.push_back(pair_idx);
                    }
                    if let Ok(mut p) = permit.lock() {
                        let _ = p.take();
                    }
                    drop(shared);
                })
                .await;
            });
            let _ = join.await;
            Ok(())
        }
    }
} // mod linux_impl

#[cfg(target_os = "linux")]
pub(crate) use linux_impl::ensure_secure_work_dir;
#[cfg(target_os = "linux")]
pub use linux_impl::{
    FirecrackerComputeBackend, FirecrackerTieredEngine, FirecrackerTieredSession,
};

#[cfg(not(target_os = "linux"))]
#[derive(Clone)]
pub struct FirecrackerComputeBackend;

#[cfg(not(target_os = "linux"))]
impl FirecrackerComputeBackend {
    pub fn with_egress_hook(self, _hook: Arc<dyn EgressRequestHook>) -> Self {
        self
    }

    pub async fn start(
        _ws_store: WorkspaceStore,
        _tx_store: Arc<TxStore>,
        _cfg: FirecrackerRuntimeConfig,
    ) -> Result<Self> {
        Err(kelson_core::KelsonError::ExternalTool(
            "firecracker-ublk requires Linux KVM and ublk_drv".to_string(),
        ))
    }
}

#[cfg(not(target_os = "linux"))]
impl ComputeBackend for FirecrackerComputeBackend {
    fn backend_name(&self) -> &'static str {
        "firecracker-ublk"
    }

    fn set_egress_hook(&self, _hook: Option<Arc<dyn EgressRequestHook>>) {}

    fn attach<'a>(
        &'a self,
        _ws_id: &'a WorkspaceId,
        _branch: &'a BranchName,
        _spec: ComputeSpec,
        _approved: bool,
    ) -> BoxFuture<'a, Result<AttachmentHandle>> {
        Box::pin(async {
            Err(kelson_core::KelsonError::ExternalTool(
                "firecracker-ublk requires Linux KVM and ublk_drv".to_string(),
            ))
        })
    }

    fn resume<'a>(
        &'a self,
        _checkpoint_id: &'a SnapshotId,
    ) -> BoxFuture<'a, Result<AttachmentHandle>> {
        Box::pin(async {
            Err(kelson_core::KelsonError::ExternalTool(
                "firecracker-ublk requires Linux KVM and ublk_drv".to_string(),
            ))
        })
    }

    fn exec<'a>(
        &'a self,
        _attachment_id: &'a AttachmentId,
        _cmd: &'a str,
    ) -> BoxFuture<'a, Result<ExecResult>> {
        Box::pin(async {
            Err(kelson_core::KelsonError::ExternalTool(
                "firecracker-ublk requires Linux KVM and ublk_drv".to_string(),
            ))
        })
    }

    fn exec_detailed<'a>(
        &'a self,
        _attachment_id: &'a AttachmentId,
        _spec: ExecSpec,
    ) -> BoxFuture<'a, Result<ExecDetailedResult>> {
        Box::pin(async {
            Err(kelson_core::KelsonError::ExternalTool(
                "firecracker-ublk requires Linux KVM and ublk_drv".to_string(),
            ))
        })
    }

    fn exec_stream<'a>(
        &'a self,
        _attachment_id: &'a AttachmentId,
        _spec: ExecSpec,
        _tx: tokio::sync::mpsc::Sender<ExecChunk>,
    ) -> BoxFuture<'a, Result<ExecDetailedResult>> {
        Box::pin(async {
            Err(kelson_core::KelsonError::ExternalTool(
                "firecracker-ublk requires Linux KVM and ublk_drv".to_string(),
            ))
        })
    }

    fn staged_diff<'a>(
        &'a self,
        _attachment_id: &'a AttachmentId,
    ) -> BoxFuture<'a, Result<StagedReport>> {
        Box::pin(async {
            Err(kelson_core::KelsonError::ExternalTool(
                "firecracker-ublk requires Linux KVM and ublk_drv".to_string(),
            ))
        })
    }

    fn commit_staged<'a>(
        &'a self,
        _attachment_id: &'a AttachmentId,
        _message: &'a str,
    ) -> BoxFuture<'a, Result<CommitAttachmentResult>> {
        Box::pin(async {
            Err(kelson_core::KelsonError::ExternalTool(
                "firecracker-ublk requires Linux KVM and ublk_drv".to_string(),
            ))
        })
    }

    fn commit_staged_if_dirty<'a>(
        &'a self,
        _attachment_id: &'a AttachmentId,
        _message: &'a str,
    ) -> BoxFuture<'a, Result<Option<CommitAttachmentResult>>> {
        Box::pin(async {
            Err(kelson_core::KelsonError::ExternalTool(
                "firecracker-ublk requires Linux KVM and ublk_drv".to_string(),
            ))
        })
    }

    fn discard_staged<'a>(&'a self, _attachment_id: &'a AttachmentId) -> BoxFuture<'a, Result<()>> {
        Box::pin(async {
            Err(kelson_core::KelsonError::ExternalTool(
                "firecracker-ublk requires Linux KVM and ublk_drv".to_string(),
            ))
        })
    }

    fn checkpoint<'a>(
        &'a self,
        _attachment_id: &'a AttachmentId,
        _snapshot_uri: &'a str,
    ) -> BoxFuture<'a, Result<SnapshotId>> {
        Box::pin(async {
            Err(kelson_core::KelsonError::ExternalTool(
                "firecracker-ublk requires Linux KVM and ublk_drv".to_string(),
            ))
        })
    }

    fn release<'a>(&'a self, _attachment_id: &'a AttachmentId) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

#[cfg(not(target_os = "linux"))]
#[derive(Clone)]
pub struct FirecrackerTieredEngine;

#[cfg(not(target_os = "linux"))]
pub struct FirecrackerTieredSession;

#[cfg(not(target_os = "linux"))]
impl FirecrackerTieredEngine {
    pub async fn start(_cfg: FirecrackerTieredConfig) -> Result<Self> {
        Err(KelsonError::ExternalTool(
            "FirecrackerTieredEngine requires Linux KVM and ublk_drv".to_string(),
        ))
    }

    pub async fn start_with_store(
        _cfg: FirecrackerTieredConfig,
        _object_store: Arc<dyn kelson_core::ObjectStore>,
        _chunk_store: Arc<kelson_block::tiered::TieredChunkStore>,
    ) -> Result<Self> {
        Err(KelsonError::ExternalTool(
            "FirecrackerTieredEngine requires Linux KVM and ublk_drv".to_string(),
        ))
    }

    pub async fn attach_tiered(
        &self,
        _source_manifest: &kelson_block::tiered::TieredVolumeManifest,
        _scratch_manifest: Option<&kelson_block::tiered::TieredVolumeManifest>,
        _pending_overlay: Option<&PendingChunkOverlay>,
        _egress_config: Option<VsockEgressConfig>,
    ) -> Result<FirecrackerTieredSession> {
        Err(KelsonError::ExternalTool(
            "FirecrackerTieredEngine requires Linux KVM and ublk_drv".to_string(),
        ))
    }

    pub async fn resume_from_store(&self, _cp_id: &str) -> Result<FirecrackerTieredSession> {
        Err(KelsonError::ExternalTool(
            "FirecrackerTieredEngine requires Linux KVM and ublk_drv".to_string(),
        ))
    }
}

#[cfg(not(target_os = "linux"))]
impl FirecrackerTieredSession {
    pub async fn exec_tiered(
        &self,
        _cmd: &str,
        _cwd: Option<&str>,
        _env: std::collections::BTreeMap<String, String>,
        _timeout_ms: Option<u64>,
    ) -> Result<ExecResult> {
        Err(KelsonError::ExternalTool(
            "FirecrackerTieredSession requires Linux KVM and ublk_drv".to_string(),
        ))
    }

    pub async fn commit_and_handoff(&self, _kill_stragglers: bool) -> Result<CommitTieredResult> {
        Err(KelsonError::ExternalTool(
            "FirecrackerTieredSession requires Linux KVM and ublk_drv".to_string(),
        ))
    }

    pub async fn checkpoint_to_store(
        &self,
        _cp_id: &str,
        _freeze_timeout_ms: u64,
    ) -> Result<CheckpointResult> {
        Err(KelsonError::ExternalTool(
            "FirecrackerTieredSession requires Linux KVM and ublk_drv".to_string(),
        ))
    }

    pub async fn release(&self) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_cache_keying_tracks_rootfs_vcpu_mem_kernel_and_vol_size() {
        let base = compute_template_key("rootfs-aaa", 2, 1024, "kernel-1", 512 * 1024 * 1024);
        assert!(base.starts_with("tpl-"));
        assert_eq!(
            base,
            compute_template_key("rootfs-aaa", 2, 1024, "kernel-1", 512 * 1024 * 1024)
        );
        // Any dimension change must yield a distinct template snapshot key.
        assert_ne!(
            base,
            compute_template_key("rootfs-bbb", 2, 1024, "kernel-1", 512 * 1024 * 1024)
        );
        assert_ne!(
            base,
            compute_template_key("rootfs-aaa", 4, 1024, "kernel-1", 512 * 1024 * 1024)
        );
        assert_ne!(
            base,
            compute_template_key("rootfs-aaa", 2, 2048, "kernel-1", 512 * 1024 * 1024)
        );
        assert_ne!(
            base,
            compute_template_key("rootfs-aaa", 2, 1024, "kernel-2", 512 * 1024 * 1024)
        );
        assert_ne!(
            base,
            compute_template_key("rootfs-aaa", 2, 1024, "kernel-1", 1024 * 1024 * 1024)
        );
    }

    #[test]
    fn oci_template_builder_validation_default_detection_and_init_script() {
        let default_rootfs = Path::new("/var/lib/kelson/rootfs.ext4");
        assert!(OciTemplateBuilder::is_default_image("", default_rootfs));
        assert!(OciTemplateBuilder::is_default_image(
            "ubuntu-24.04-minimal",
            default_rootfs
        ));
        assert!(OciTemplateBuilder::is_default_image(
            "default",
            default_rootfs
        ));
        assert!(OciTemplateBuilder::is_default_image(
            "/var/lib/kelson/rootfs.ext4",
            default_rootfs
        ));
        assert!(!OciTemplateBuilder::is_default_image(
            "python:3.12-slim",
            default_rootfs
        ));

        assert!(OciTemplateBuilder::validate_oci_image("python:3.12-slim").is_ok());
        assert!(OciTemplateBuilder::validate_oci_image("ghcr.io/org/img:v1.2").is_ok());
        assert!(OciTemplateBuilder::validate_oci_image("").is_err());
        assert!(OciTemplateBuilder::validate_oci_image("--privileged").is_err());
        assert!(OciTemplateBuilder::validate_oci_image("alpine latest").is_err());

        let k1 = OciTemplateBuilder::image_cache_key("python:3.12-slim", "ga:100:1");
        let k2 = OciTemplateBuilder::image_cache_key("node:22-alpine", "ga:100:1");
        let k3 = OciTemplateBuilder::image_cache_key("python:3.12-slim", "ga:200:2");
        assert!(k1.starts_with("oci-"));
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);

        let init = OciTemplateBuilder::render_kelson_init_script();
        assert!(init.contains("size=256M,mode=1777 tmpfs /tmp"));
        assert!(init.contains("size=64M,mode=0755 tmpfs /run"));
        assert!(init.contains("size=256M,mode=1777 tmpfs /dev/shm"));
        assert!(init.contains("size=256M,mode=1777 tmpfs /var/tmp"));
        assert!(init.contains("kelson-guest-agent --vsock-port 5200 --privileged-guest"));
    }

    #[test]
    fn firecracker_runtime_config_jailer_defaults_and_override() {
        let mut cfg = FirecrackerRuntimeConfig::default();
        assert!(cfg.jailer_config().is_none());

        cfg.jailer_bin = Some(PathBuf::from("/usr/local/bin/jailer"));
        let j0 = cfg.jailer_config().expect("jailer enabled");
        assert_ne!(
            j0.uid, 65534,
            "jailer must never default to shared nobody 65534"
        );
        assert_ne!(
            j0.gid, 65534,
            "jailer must never default to shared nogroup 65534"
        );
        assert_eq!(j0.uid, DEFAULT_JAILER_BASE_UID);
        assert_eq!(j0.gid, DEFAULT_JAILER_BASE_GID);
        assert_eq!(j0.chroot_base, cfg.work_dir.join("jailer"));

        // Distinct VM slots receive unique non-overlapping UID/GID pairs.
        let j1 = cfg.jailer_config_for_slot(1).expect("slot 1");
        let j2 = cfg.jailer_config_for_slot(2).expect("slot 2");
        assert_eq!(j1.uid, j0.uid + 1);
        assert_eq!(j1.gid, j0.gid + 1);
        assert_eq!(j2.uid, j0.uid + 2);
        assert_eq!(j2.gid, j0.gid + 2);

        cfg.jailer_uid = Some(2000);
        cfg.jailer_gid = Some(2001);
        cfg.jailer_chroot_base = Some(PathBuf::from("/srv/fc-jail"));
        let jc0 = cfg.jailer_config().expect("jailer customized");
        let jc1 = cfg
            .jailer_config_for_slot(1)
            .expect("jailer customized slot 1");
        assert_eq!(jc0.uid, 2000);
        assert_eq!(jc0.gid, 2001);
        assert_eq!(jc1.uid, 2001);
        assert_eq!(jc1.gid, 2002);
        assert_eq!(jc0.chroot_base, PathBuf::from("/srv/fc-jail"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_attachment_vol_store_and_checkpoint_uri_safety() {
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("vol-store");
        let att_dir = shared.join("fc-att_123");
        std::fs::create_dir_all(att_dir.join("bp")).unwrap();
        std::fs::create_dir_all(shared.join("h")).unwrap();
        std::fs::create_dir_all(shared.join("m/fc-att_123")).unwrap();
        std::fs::write(att_dir.join("bp/pack1"), b"bytes").unwrap();
        std::fs::write(shared.join("h/fc-att_123"), b"head").unwrap();
        std::fs::write(shared.join("m/fc-att_123/v1"), b"man").unwrap();

        linux_impl::cleanup_attachment_vol_store(&att_dir, &shared, "fc-att_123");
        assert!(!att_dir.exists());
        assert!(!shared.join("h/fc-att_123").exists());
        assert!(!shared.join("m/fc-att_123").exists());
        assert!(shared.exists());

        // Checkpoint URI resolution + traversal guard.
        let cp_id = kelson_core::SnapshotId::new("snap_test_01");
        let cp_dir = dir.path().join("checkpoints").join(cp_id.as_str());
        std::fs::create_dir_all(&cp_dir).unwrap();
        std::fs::write(cp_dir.join("vm.vmstate"), b"state").unwrap();
        std::fs::write(cp_dir.join("vm.mem"), b"mem").unwrap();
        std::fs::write(cp_dir.join("workspace.ext4"), b"ext4").unwrap();

        let uri = linux_impl::encode_fc_checkpoint_uri("fc://snap/base", &cp_dir);
        assert!(uri.starts_with("fc://snap/base#fc_checkpoint="));
        let resolved = linux_impl::resolve_fc_checkpoint_dir(&uri, dir.path(), &cp_id);
        assert_eq!(resolved, Some(std::fs::canonicalize(&cp_dir).unwrap()));

        // Path traversal outside <work_dir>/checkpoints must be rejected.
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("vm.vmstate"), b"state").unwrap();
        std::fs::write(outside.join("vm.mem"), b"mem").unwrap();
        std::fs::write(outside.join("workspace.ext4"), b"ext4").unwrap();
        let malicious = format!("fc://snap/base#fc_checkpoint={}", outside.display());
        assert!(linux_impl::resolve_fc_checkpoint_dir(&malicious, dir.path(), &cp_id).is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn host_vsock_egress_bridge_enforces_egress_proxy_auth_allowlist_and_ssrf() {
        use crate::EgressProxy;
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpStream, UnixStream};

        let dir = tempfile::tempdir().unwrap();
        let uds_path = dir.path().join("v.sock_5201");
        let auth_b64 = BASE64.encode(b"kelson:secret-token");

        let proxy = EgressProxy::start_with_auth(
            "127.0.0.1:0".parse().unwrap(),
            vec!["example.com".to_string(), "169.254.169.254".to_string()],
            Some(auth_b64.clone()),
        )
        .await
        .unwrap();

        let _host_bridge =
            linux_impl::VsockEgressBridge::start(uds_path.clone(), proxy.local_addr(), None)
                .await
                .unwrap();

        // Guest-side localhost proxy bridge forwarding TCP -> host vsock UDS (`v.sock_5201`).
        let uds_for_guest = uds_path.clone();
        let guest_bridge = kelson_guest_agent::server::start_egress_proxy_bridge_with_connector(
            None,
            5201,
            move || {
                let p = uds_for_guest.clone();
                async move { UnixStream::connect(p).await }
            },
        )
        .await
        .unwrap();

        // 1. Missing Proxy-Authorization -> 407 Proxy Authentication Required.
        let mut s_noauth = TcpStream::connect(guest_bridge.listen_addr())
            .await
            .unwrap();
        s_noauth
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut r_noauth = String::new();
        s_noauth.read_to_string(&mut r_noauth).await.unwrap();
        assert!(r_noauth.starts_with("HTTP/1.1 407"), "got: {r_noauth}");

        // 2. Authenticated request to disallowed host -> 403 Forbidden.
        let mut s_denied = TcpStream::connect(guest_bridge.listen_addr())
            .await
            .unwrap();
        let req_denied = format!(
            "CONNECT evil.invalid:443 HTTP/1.1\r\nHost: evil.invalid:443\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        s_denied.write_all(req_denied.as_bytes()).await.unwrap();
        let mut r_denied = String::new();
        s_denied.read_to_string(&mut r_denied).await.unwrap();
        assert!(r_denied.starts_with("HTTP/1.1 403"), "got: {r_denied}");

        // 3. Authenticated SSRF attempt against cloud metadata IP (even if listed) -> 403 Forbidden.
        let mut s_ssrf = TcpStream::connect(guest_bridge.listen_addr())
            .await
            .unwrap();
        let req_ssrf = format!(
            "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        s_ssrf.write_all(req_ssrf.as_bytes()).await.unwrap();
        let mut r_ssrf = String::new();
        s_ssrf.read_to_string(&mut r_ssrf).await.unwrap();
        assert!(r_ssrf.starts_with("HTTP/1.1 403"), "got: {r_ssrf}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn full_egress_proxy_enforces_auth_and_blocks_ssrf() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let auth_b64 = BASE64.encode(b"kelson:full-secret");
        let proxy = linux_impl::FullEgressProxy::start(
            "127.0.0.1:0".parse().unwrap(),
            Some(auth_b64.clone()),
        )
        .await
        .unwrap();

        let mut s_noauth = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s_noauth
            .write_all(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
            .await
            .unwrap();
        let mut r_noauth = String::new();
        s_noauth.read_to_string(&mut r_noauth).await.unwrap();
        assert!(r_noauth.starts_with("HTTP/1.1 407"), "got: {r_noauth}");

        let mut s_meta = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req_meta = format!(
            "CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        s_meta.write_all(req_meta.as_bytes()).await.unwrap();
        let mut r_meta = String::new();
        s_meta.read_to_string(&mut r_meta).await.unwrap();
        assert!(r_meta.starts_with("HTTP/1.1 403"), "got: {r_meta}");
    }

    #[cfg(unix)]
    #[test]
    fn oci_rootfs_injection_allows_usrmerge_and_rejects_escaping_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let fake_agent = tmp.path().join("fake-agent");
        std::fs::write(&fake_agent, b"#!/bin/sh\necho fake\n").unwrap();

        // 1. Legitimate usrmerge layout (`sbin -> usr/sbin` inside rootfs) succeeds safely.
        let ok_rootfs = tmp.path().join("rootfs-usrmerge");
        std::fs::create_dir_all(ok_rootfs.join("usr/sbin")).unwrap();
        symlink("usr/sbin", ok_rootfs.join("sbin")).unwrap();
        OciTemplateBuilder::inject_guest_agent_into_rootfs(&ok_rootfs, &fake_agent).unwrap();
        assert_eq!(
            std::fs::read(ok_rootfs.join("usr/local/bin/kelson-guest-agent")).unwrap(),
            b"#!/bin/sh\necho fake\n"
        );
        let init_text = std::fs::read_to_string(ok_rootfs.join("usr/sbin/kelson-init")).unwrap();
        assert!(init_text.contains("kelson-guest-agent"));
        assert!(ok_rootfs.join("sbin/kelson-init").is_file());

        // 2a. Absolute symlink on `sbin` is interpreted relative to `rootfs_dir` (clamped inside
        //     rootfs, never writing to the host `outside` directory).
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let abs_rootfs = tmp.path().join("rootfs-abs");
        std::fs::create_dir_all(&abs_rootfs).unwrap();
        symlink(&outside, abs_rootfs.join("sbin")).unwrap();
        OciTemplateBuilder::inject_guest_agent_into_rootfs(&abs_rootfs, &fake_agent).unwrap();
        assert!(
            !outside.join("kelson-init").exists(),
            "absolute symlink must NEVER write to host directory outside rootfs"
        );

        // 2b. Absolute symlink attempting `..` traversal out of rootfs (`/../outside`) is rejected.
        let abs_esc_rootfs = tmp.path().join("rootfs-abs-escape");
        std::fs::create_dir_all(&abs_esc_rootfs).unwrap();
        symlink("/../outside", abs_esc_rootfs.join("sbin")).unwrap();
        assert!(
            OciTemplateBuilder::inject_guest_agent_into_rootfs(&abs_esc_rootfs, &fake_agent)
                .is_err()
        );
        assert!(!outside.join("kelson-init").exists());

        // 3. Relative `..` symlink on `usr/local/bin` escaping rootfs must be rejected.
        let rel_rootfs = tmp.path().join("rootfs-rel");
        std::fs::create_dir_all(rel_rootfs.join("usr/local")).unwrap();
        symlink("../../../outside", rel_rootfs.join("usr/local/bin")).unwrap();
        assert!(
            OciTemplateBuilder::inject_guest_agent_into_rootfs(&rel_rootfs, &fake_agent).is_err()
        );
        assert!(!outside.join("kelson-guest-agent").exists());

        // 4. Target leaf symlink `sbin/kelson-init -> outside/pwn` must be rejected.
        let leaf_rootfs = tmp.path().join("rootfs-leaf");
        std::fs::create_dir_all(leaf_rootfs.join("sbin")).unwrap();
        symlink(outside.join("pwn"), leaf_rootfs.join("sbin/kelson-init")).unwrap();
        assert!(
            OciTemplateBuilder::inject_guest_agent_into_rootfs(&leaf_rootfs, &fake_agent).is_err()
        );
        assert!(!outside.join("pwn").exists());

        // 5. Symlink loop must be rejected cleanly without hanging.
        let loop_rootfs = tmp.path().join("rootfs-loop");
        std::fs::create_dir_all(&loop_rootfs).unwrap();
        symlink("loop_b", loop_rootfs.join("sbin")).unwrap();
        symlink("sbin", loop_rootfs.join("loop_b")).unwrap();
        assert!(
            OciTemplateBuilder::inject_guest_agent_into_rootfs(&loop_rootfs, &fake_agent).is_err()
        );
    }

    #[test]
    fn firecracker_runtime_default_matches_small_cpu_template_key() {
        let cfg = FirecrackerRuntimeConfig::default();
        let small = ComputeSpec::small_cpu();
        assert_eq!(cfg.vcpu_count, small.vcpu);
        assert_eq!(cfg.mem_size_mib, small.memory_mib);
        assert_eq!(
            compute_template_key(
                "rootfs-default",
                cfg.vcpu_count,
                cfg.mem_size_mib,
                "kernel-1",
                cfg.vol_size_bytes
            ),
            compute_template_key(
                "rootfs-default",
                small.vcpu,
                small.memory_mib,
                "kernel-1",
                cfg.vol_size_bytes
            ),
            "default pre-warmed template key must match ComputeSpec::small_cpu()"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn firecracker_egress_hook_context_prefers_spec_context_with_att_fallback() {
        let att_id = kelson_core::AttachmentId::new("att_fc_fallback");
        let spec_ws = ComputeSpec {
            egress_hook_context: Some("ws_fc_42".to_string()),
            ..Default::default()
        };
        assert_eq!(
            FirecrackerComputeBackend::resolve_egress_hook_context(&spec_ws, &att_id).as_deref(),
            Some("ws_fc_42")
        );
        let spec_none = ComputeSpec::default();
        assert_eq!(
            FirecrackerComputeBackend::resolve_egress_hook_context(&spec_none, &att_id).as_deref(),
            Some("att_fc_fallback")
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn full_egress_proxy_invokes_hook_for_upgrade_tls_connect_mitm_and_ipv6_host() {
        use crate::egress_proxy::test_tls;
        use crate::{EgressHttpRequest, EgressProxyConfig, EgressRequestHook};
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        use rustls_pki_types::ServerName;
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let mitm_pki = test_tls::generate_test_pki(&["api.full.test"]);
        let upstream_pki = test_tls::generate_test_pki(&["api.full.test"]);
        let (tls_upstream_addr, mut captured_rx) =
            test_tls::spawn_tls_echo_upstream(upstream_pki.server_config.clone()).await;

        struct FullHook {
            server_config: Arc<rustls::ServerConfig>,
        }

        impl EgressRequestHook for FullHook {
            fn on_http_request(
                &self,
                context: Option<&str>,
                req: &mut EgressHttpRequest,
            ) -> kelson_core::Result<()> {
                if req.request_target.contains("/reject") {
                    return Err(KelsonError::InvalidArgument(
                        "rejected in full proxy".into(),
                    ));
                }
                req.headers.push((
                    "X-Full-Ctx".to_string(),
                    context.unwrap_or("none").to_string(),
                ));
                req.upgrade_tls = true;
                Ok(())
            }

            fn connect_tls_server_config(
                &self,
                _context: Option<&str>,
                host: &str,
                port: u16,
            ) -> kelson_core::Result<Option<Arc<rustls::ServerConfig>>> {
                if host == "api.full.test" && port == 443 {
                    Ok(Some(Arc::clone(&self.server_config)))
                } else {
                    Ok(None)
                }
            }
        }

        let auth_b64 = BASE64.encode(b"kelson:full-hook-secret");
        let proxy = linux_impl::FullEgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            Some(auth_b64.clone()),
            EgressProxyConfig {
                test_upstream_override: Some(tls_upstream_addr),
                test_upstream_root_certs: vec![upstream_pki.ca_cert.clone()],
                ..Default::default()
            },
            Some(Arc::new(FullHook {
                server_config: mitm_pki.server_config.clone(),
            })),
            Some("ws_full_77".to_string()),
        )
        .await
        .unwrap();

        // 1. Plain HTTP -> hook sets upgrade_tls = true -> upstream receives over verified TLS.
        let mut s_http = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req_http = format!(
            "GET http://api.full.test/v1/ping HTTP/1.1\r\nHost: api.full.test\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        s_http.write_all(req_http.as_bytes()).await.unwrap();
        let _ = s_http.shutdown().await;
        let mut resp_http = String::new();
        s_http.read_to_string(&mut resp_http).await.unwrap();
        assert!(resp_http.starts_with("HTTP/1.1 200"), "got: {resp_http}");
        let got_http = captured_rx.recv().await.unwrap();
        assert!(
            got_http.contains("X-Full-Ctx: ws_full_77\r\n"),
            "FullEgressProxy did not invoke hook on HTTP upgrade_tls: {got_http}"
        );

        // 2. CONNECT -> MITM TLS interception invokes hook and forwards over verified upstream TLS.
        let mut raw = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let conn_req = format!(
            "CONNECT api.full.test:443 HTTP/1.1\r\nHost: api.full.test:443\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        raw.write_all(conn_req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 64];
        let n = raw.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));

        let client_tls =
            test_tls::build_test_tls_connector(std::slice::from_ref(&mitm_pki.ca_cert));
        let mut tls = client_tls
            .connect(
                ServerName::try_from("api.full.test".to_string()).unwrap(),
                raw,
            )
            .await
            .unwrap();
        tls.write_all(
            b"GET /v1/secure HTTP/1.1\r\nHost: api.full.test\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();
        let mut resp_tls = String::new();
        tls.read_to_string(&mut resp_tls).await.unwrap();
        assert!(resp_tls.starts_with("HTTP/1.1 200"), "got: {resp_tls}");
        let got_tls = captured_rx.recv().await.unwrap();
        assert!(
            got_tls.contains("X-Full-Ctx: ws_full_77\r\n"),
            "FullEgressProxy did not invoke hook inside CONNECT: {got_tls}"
        );

        // 3. Hook rejection inside FullEgressProxy returns 403 and does not contact upstream.
        let mut s_rej = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req_rej = format!(
            "GET http://api.full.test/reject HTTP/1.1\r\nHost: api.full.test\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        s_rej.write_all(req_rej.as_bytes()).await.unwrap();
        let mut resp_rej = String::new();
        s_rej.read_to_string(&mut resp_rej).await.unwrap();
        assert!(resp_rej.starts_with("HTTP/1.1 403"), "got: {resp_rej}");
        assert!(captured_rx.try_recv().is_err());

        // 4. Bare IPv6 literal request gets bracketed Host header after clearing hook.
        proxy.set_request_hook(None);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plain_addr = listener.local_addr().unwrap();
        let (ptx, mut prx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut b = vec![0u8; 1024];
                let n = s.read(&mut b).await.unwrap_or(0);
                let _ = ptx.send(String::from_utf8_lossy(&b[..n]).into_owned());
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                    )
                    .await;
            }
        });
        let ipv6_proxy = linux_impl::FullEgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            None,
            EgressProxyConfig {
                test_upstream_override: Some(plain_addr),
                ..Default::default()
            },
            None,
            None,
        )
        .await
        .unwrap();
        let mut s_v6 = TcpStream::connect(ipv6_proxy.local_addr()).await.unwrap();
        s_v6.write_all(
            b"GET http://[2001:db8::5]:8080/hi HTTP/1.1\r\nHost: [2001:db8::5]:8080\r\n\r\n",
        )
        .await
        .unwrap();
        let _ = s_v6.shutdown().await;
        let mut r_v6 = String::new();
        s_v6.read_to_string(&mut r_v6).await.unwrap();
        assert!(r_v6.starts_with("HTTP/1.1 200"), "got: {r_v6}");
        let got_v6 = prx.recv().await.unwrap();
        assert!(
            got_v6.contains("Host: [2001:db8::5]:8080\r\n"),
            "FullEgressProxy failed to bracket IPv6 Host header: {got_v6}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ublkd_args_and_egress_timeouts_and_guest_ca_env_wiring() {
        let mut cfg = FirecrackerRuntimeConfig::default();
        let args_default = linux_impl::build_ublkd_args(
            &cfg,
            Path::new("/tmp/ublkd.sock"),
            Path::new("/tmp/ublkd.ready"),
        );
        assert!(
            !args_default.iter().any(|a| a == "--max-dirty-bytes"),
            "default config should omit --max-dirty-bytes: {args_default:?}"
        );

        cfg.max_dirty_bytes = Some(16 * 1024 * 1024);
        cfg.egress_idle_timeout_sec = Some(25);
        cfg.egress_max_tunnel_sec = Some(120);
        let args_capped = linux_impl::build_ublkd_args(
            &cfg,
            Path::new("/tmp/ublkd.sock"),
            Path::new("/tmp/ublkd.ready"),
        );
        assert!(
            args_capped
                .windows(2)
                .any(|w| w[0] == "--max-dirty-bytes" && w[1] == "16777216"),
            "configured max_dirty_bytes must be forwarded to kelson-ublkd: {args_capped:?}"
        );

        let proxy_cfg = cfg.egress_proxy_config();
        assert_eq!(proxy_cfg.idle_timeout, std::time::Duration::from_secs(25));
        assert_eq!(
            proxy_cfg.max_tunnel_duration,
            std::time::Duration::from_secs(120)
        );

        let mut env = std::collections::BTreeMap::new();
        linux_impl::merge_proxy_env(
            &mut env,
            Some("http://kelson:sec@127.0.0.1:4100"),
            Some(linux_impl::GUEST_EGRESS_CA_BUNDLE_PATH),
        );
        assert_eq!(
            env.get("HTTPS_PROXY").map(String::as_str),
            Some("http://kelson:sec@127.0.0.1:4100")
        );
        for key in [
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "NODE_EXTRA_CA_CERTS",
        ] {
            assert_eq!(
                env.get(key).map(String::as_str),
                Some("/run/kelson/egress-ca-bundle.pem"),
                "missing guest CA env var {key}"
            );
        }
        let script = linux_impl::build_guest_ca_install_script();
        assert!(
            script.contains(
                "mkdir -p /run/kelson && chown 0:0 /run/kelson && chmod 0755 /run/kelson"
            )
        );
        assert!(script.contains("if [ -L /run/kelson/egress-ca-bundle.pem ]; then rm -f /run/kelson/egress-ca-bundle.pem"));
        assert!(script.contains("elif [ -d /run/kelson/egress-ca-bundle.pem ]; then rm -rf /run/kelson/egress-ca-bundle.pem"));
        assert!(script.contains("mktemp /run/kelson/.ca.XXXXXX"));
        assert!(script.contains("chown 0:0 \"$tmp\" && chmod 0644 \"$tmp\""));
        assert!(script.contains("mv -f \"$tmp\" /run/kelson/egress-ca-bundle.pem"));
        assert!(
            !script.contains("/tmp"),
            "guest root CA install must never write inside world-writable /tmp: {script}"
        );
        let sh_check = std::process::Command::new("sh")
            .args(["-n", "-c", &script])
            .status()
            .expect("sh -n syntax check");
        assert!(
            sh_check.success(),
            "guest CA install script failed POSIX sh -n syntax check"
        );

        // Execute the exact script logic against an unprivileged temp dir (stubbing only `chown 0:0`)
        // to prove obstructing directory, symlink-to-directory, and non-dir CA dir entries are
        // cleaned up safely before atomic replacement without touching the symlink's target dir.
        let tmp = tempfile::tempdir().unwrap();
        let fake_ca_dir = tmp.path().join("kelson");
        let fake_ca_bundle = fake_ca_dir.join("egress-ca-bundle.pem");
        let victim_dir = tmp.path().join("victim");
        std::fs::create_dir_all(&victim_dir).unwrap();
        std::fs::write(victim_dir.join("keep.txt"), b"untouched").unwrap();

        let adapted = script
            .replace("/run/kelson", fake_ca_dir.to_str().unwrap())
            .replace("chown 0:0 \"$tmp\"", "true")
            .replace(&format!("chown 0:0 {}", fake_ca_dir.display()), "true");
        use base64::Engine as _;
        let ca_b64 = base64::engine::general_purpose::STANDARD
            .encode(b"-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n");

        // Case 1: obstructing non-empty directory at egress-ca-bundle.pem.
        std::fs::create_dir_all(fake_ca_bundle.join("nested")).unwrap();
        std::fs::write(fake_ca_bundle.join("nested/junk"), b"x").unwrap();
        let st1 = std::process::Command::new("sh")
            .args(["-c", &adapted])
            .env("KELSON_EGRESS_CA_B64", &ca_b64)
            .status()
            .expect("run CA install over obstructing dir");
        assert!(
            st1.success(),
            "CA install must replace obstructing directory"
        );
        assert!(
            std::fs::symlink_metadata(&fake_ca_bundle)
                .unwrap()
                .is_file()
        );

        // Case 2: obstructing symlink-to-directory at egress-ca-bundle.pem must unlink the symlink
        // without removing or writing into `victim_dir`.
        std::fs::remove_file(&fake_ca_bundle).unwrap();
        std::os::unix::fs::symlink(&victim_dir, &fake_ca_bundle).unwrap();
        let st2 = std::process::Command::new("sh")
            .args(["-c", &adapted])
            .env("KELSON_EGRESS_CA_B64", &ca_b64)
            .status()
            .expect("run CA install over symlink-to-dir");
        assert!(st2.success(), "CA install must replace symlink-to-dir");
        assert!(
            std::fs::symlink_metadata(&fake_ca_bundle)
                .unwrap()
                .is_file()
        );
        assert_eq!(
            std::fs::read(victim_dir.join("keep.txt")).unwrap(),
            b"untouched",
            "removing symlink-to-dir must never delete or mutate victim_dir"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn checkpoint_pause_guard_resumes_vm_and_cleans_partial_dir_on_cancel() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let api_sock = dir.path().join("fc-api.sock");
        let cp_dir = dir.path().join("partial-cp");
        std::fs::create_dir_all(&cp_dir).unwrap();
        std::fs::write(cp_dir.join("vm.mem"), b"partial").unwrap();

        let listener = UnixListener::bind(&api_sock).unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(4);
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = vec![0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let _ = tx.send(req).await;
                let _ = s
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });

        {
            let _guard: linux_impl::CheckpointPauseGuard = linux_impl::CheckpointPauseGuard {
                api: crate::FirecrackerApiClient::new(&api_sock),
                cp_dir: cp_dir.clone(),
                paused: true,
                cleanup_dir: true,
                thaw_vsock: None,
                state_guard: None,
            };
            // Drop immediately without disarming, simulating future cancellation while VM is Paused.
        }

        let got = tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv())
            .await
            .expect("timed out waiting for resume PATCH")
            .expect("mock api channel closed");
        assert!(
            got.starts_with("PATCH /vm HTTP/1.1") && got.contains("\"Resumed\""),
            "expected PATCH /vm Resumed on cancel drop, got: {got:?}"
        );
        // Wait briefly for spawn_blocking directory cleanup to complete.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while cp_dir.exists() && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            !cp_dir.exists(),
            "partial checkpoint directory must be deleted on cancellation"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn managed_proc_kill_now_terminates_promptly_and_is_idempotent() {
        let child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("spawn sleep");
        let proc_handle = std::sync::Arc::new(linux_impl::ManagedProc::new(child, "test-sleep"));
        let killer = std::sync::Arc::clone(&proc_handle);
        let t0 = std::time::Instant::now();
        tokio::task::spawn_blocking(move || killer.kill_now())
            .await
            .unwrap();
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(2),
            "kill_now must terminate immediately"
        );
        // Second kill_now is a safe no-op (no double-kill / PID reuse).
        proc_handle.kill_now();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stage_file_into_chroot_preserves_ro_owner_and_isolates_writable_copies() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let tmp = tempfile::tempdir().unwrap();
        let chroot = tmp.path().join("chroot");
        let ro_src = tmp.path().join("vmlinux");
        let rw_src = tmp.path().join("placeholder.img");
        std::fs::write(&ro_src, b"kernel-image").unwrap();
        std::fs::write(&rw_src, b"workspace-placeholder").unwrap();

        let src_ro_ino = std::fs::metadata(&ro_src).unwrap().ino();
        let src_ro_uid = std::fs::metadata(&ro_src).unwrap().uid();
        let src_rw_ino = std::fs::metadata(&rw_src).unwrap().ino();

        let ro_api = linux_impl::stage_file_into_chroot_dir(
            &chroot,
            Some((300_005, 300_005)),
            &ro_src,
            "vmlinux",
            false,
        )
        .unwrap();
        assert_eq!(ro_api, "/assets/vmlinux");
        let ro_dest = chroot.join("assets/vmlinux");
        let ro_md = std::fs::metadata(&ro_dest).unwrap();
        assert_eq!(ro_md.ino(), src_ro_ino, "RO asset should hardlink cleanly");
        assert_eq!(ro_md.uid(), src_ro_uid, "RO hardlink must keep host owner");
        assert_eq!(ro_md.permissions().mode() & 0o777, 0o444);

        let rw_api = linux_impl::stage_file_into_chroot_dir(
            &chroot,
            Some((300_005, 300_005)),
            &rw_src,
            "workspace.img",
            true,
        )
        .unwrap();
        assert_eq!(rw_api, "/assets/workspace.img");
        let rw_dest = chroot.join("assets/workspace.img");
        let rw_md = std::fs::metadata(&rw_dest).unwrap();
        assert_ne!(
            rw_md.ino(),
            src_rw_ino,
            "writable asset MUST be copied to an isolated inode before chown"
        );
        assert_eq!(rw_md.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn oci_registry_and_image_allowlist_policy() {
        assert_eq!(
            OciTemplateBuilder::extract_oci_registry("python:3.12-slim"),
            "docker.io"
        );
        assert_eq!(
            OciTemplateBuilder::extract_oci_registry("pytorch/pytorch:2.6.0"),
            "docker.io"
        );
        assert_eq!(
            OciTemplateBuilder::extract_oci_registry("ghcr.io/kelsonfs/agent:v1"),
            "ghcr.io"
        );
        assert_eq!(
            OciTemplateBuilder::extract_oci_registry("localhost:5000/test:latest"),
            "localhost:5000"
        );

        // Empty allowlists allow any valid image.
        assert!(
            OciTemplateBuilder::validate_oci_image_policy("python:3.12-slim", &[], &[]).is_ok()
        );

        // Registry allowlist blocks non-matching registries.
        let regs = vec!["ghcr.io".to_string()];
        assert!(
            OciTemplateBuilder::validate_oci_image_policy("ghcr.io/org/app:v1", &regs, &[]).is_ok()
        );
        assert!(
            OciTemplateBuilder::validate_oci_image_policy("python:3.12-slim", &regs, &[]).is_err()
        );

        // Image allowlist supports exact and trailing wildcard prefix match.
        let imgs = vec!["ghcr.io/org/*".to_string(), "python:3.12-slim".to_string()];
        assert!(
            OciTemplateBuilder::validate_oci_image_policy("ghcr.io/org/trainer:v2", &[], &imgs)
                .is_ok()
        );
        assert!(
            OciTemplateBuilder::validate_oci_image_policy("python:3.12-slim", &[], &imgs).is_ok()
        );
        assert!(
            OciTemplateBuilder::validate_oci_image_policy("ghcr.io/evil/img:v1", &[], &imgs)
                .is_err()
        );
    }

    fn make_tar_entry(name: &str, typeflag: u8, mode: u32, linkname: &str, data: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
        let mode_s = format!("{mode:07o}\0");
        hdr[100..108].copy_from_slice(mode_s.as_bytes());
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_s = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(size_s.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = typeflag;
        let lb = linkname.as_bytes();
        hdr[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let chksum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
        let chk_s = format!("{chksum:06o}\0 ");
        hdr[148..156].copy_from_slice(chk_s.as_bytes());

        let mut out = Vec::new();
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.extend(std::iter::repeat_n(0u8, pad));
        out
    }

    #[cfg(unix)]
    #[test]
    fn pure_rust_oci_tar_extractor_strips_setuid_rejects_specials_traversal_and_enforces_caps() {
        use std::os::unix::fs::PermissionsExt;

        // 1. Valid archive with setuid file, dir, symlink, hardlink extracts safely with 0o7000 stripped.
        let mut tar = Vec::new();
        tar.extend(make_tar_entry("usr/bin/", b'5', 0o755, "", b""));
        tar.extend(make_tar_entry(
            "usr/bin/sudo",
            b'0',
            0o4755,
            "",
            b"#!/bin/sh\necho hi\n",
        ));
        tar.extend(make_tar_entry(
            "usr/bin/sudo_hl",
            b'1',
            0o755,
            "usr/bin/sudo",
            b"",
        ));
        tar.extend(make_tar_entry("bin", b'2', 0o777, "usr/bin", b""));
        tar.extend(vec![0u8; 1024]);

        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path().join("rootfs_ok");
        std::fs::create_dir_all(&rootfs).unwrap();
        let (entries, total_bytes) = extract_oci_tar_safely(
            std::io::Cursor::new(&tar),
            &rootfs,
            OciExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(entries, 4);
        assert!(total_bytes >= 18);
        let sudo_mode = std::fs::metadata(rootfs.join("usr/bin/sudo"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(
            sudo_mode & 0o7000,
            0,
            "setuid/setgid/sticky bits MUST be stripped, got mode {sudo_mode:o}"
        );
        assert!(rootfs.join("usr/bin/sudo_hl").is_file());

        // 2. Device nodes (char '3', block '4') and FIFOs ('6') are rejected fail-closed.
        for bad_type in *b"346S" {
            let mut bad_tar = make_tar_entry("dev/bad", bad_type, 0o600, "", b"");
            bad_tar.extend(vec![0u8; 1024]);
            let dst = tmp.path().join(format!("rootfs_bad_{bad_type}"));
            std::fs::create_dir_all(&dst).unwrap();
            assert!(
                extract_oci_tar_safely(
                    std::io::Cursor::new(&bad_tar),
                    &dst,
                    OciExtractLimits::default(),
                    None,
                )
                .is_err(),
                "tar entry type {:?} MUST be rejected",
                bad_type as char
            );
        }

        // 3. Path traversal `../escape` is rejected cleanly.
        let mut trav_tar = make_tar_entry("../escape.txt", b'0', 0o644, "", b"pwn");
        trav_tar.extend(vec![0u8; 1024]);
        let dst_trav = tmp.path().join("rootfs_trav");
        std::fs::create_dir_all(&dst_trav).unwrap();
        assert!(
            extract_oci_tar_safely(
                std::io::Cursor::new(&trav_tar),
                &dst_trav,
                OciExtractLimits::default(),
                None,
            )
            .is_err()
        );
        assert!(!tmp.path().join("escape.txt").exists());

        // 4. Entry count & total bytes caps reject oversized archives.
        let dst_cap = tmp.path().join("rootfs_cap");
        std::fs::create_dir_all(&dst_cap).unwrap();
        assert!(
            extract_oci_tar_safely(
                std::io::Cursor::new(&tar),
                &dst_cap,
                OciExtractLimits {
                    max_entries: 2,
                    max_file_bytes: 1024,
                    max_total_bytes: 1024,
                },
                None,
            )
            .is_err()
        );
        let dst_bcap = tmp.path().join("rootfs_bcap");
        std::fs::create_dir_all(&dst_bcap).unwrap();
        assert!(
            extract_oci_tar_safely(
                std::io::Cursor::new(&tar),
                &dst_bcap,
                OciExtractLimits {
                    max_entries: 100,
                    max_file_bytes: 1024,
                    max_total_bytes: 10,
                },
                None,
            )
            .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn oci_and_template_cache_lru_eviction_checkpoint_quotas_and_non_root_guest_default() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. OCI cache LRU eviction drops oldest entry while keeping newer + preserved entries.
        let oci_dir = tmp.path().join("oci-cache");
        std::fs::create_dir_all(&oci_dir).unwrap();
        for (i, key) in ["oci-oldest", "oci-mid", "oci-newest"].iter().enumerate() {
            std::fs::write(oci_dir.join(format!("{key}.ext4")), vec![0u8; 1000]).unwrap();
            let mp = oci_dir.join(format!("{key}.meta.json"));
            std::fs::write(&mp, b"{}").unwrap();
            let ts = std::time::UNIX_EPOCH
                + std::time::Duration::from_secs(1_700_000_000 + (i as u64) * 100);
            std::fs::OpenOptions::new()
                .write(true)
                .open(&mp)
                .unwrap()
                .set_modified(ts)
                .unwrap();
        }
        let evicted = enforce_oci_cache_quota(&oci_dir, 2100, "oci-newest").unwrap();
        assert_eq!(evicted, 1);
        assert!(!oci_dir.join("oci-oldest.ext4").exists());
        assert!(oci_dir.join("oci-mid.ext4").exists());
        assert!(oci_dir.join("oci-newest.ext4").exists());

        // 2. Template snapshot cache LRU eviction drops oldest triplet.
        let snap_dir = tmp.path().join("snapshots");
        std::fs::create_dir_all(&snap_dir).unwrap();
        for (i, key) in ["tpl-old", "tpl-keep"].iter().enumerate() {
            std::fs::write(snap_dir.join(format!("{key}.vmstate")), vec![0u8; 500]).unwrap();
            std::fs::write(snap_dir.join(format!("{key}.mem")), vec![0u8; 1000]).unwrap();
            let mp = snap_dir.join(format!("{key}.meta.json"));
            std::fs::write(&mp, b"{}").unwrap();
            let ts = std::time::UNIX_EPOCH
                + std::time::Duration::from_secs(1_700_000_000 + (i as u64) * 100);
            std::fs::OpenOptions::new()
                .write(true)
                .open(&mp)
                .unwrap()
                .set_modified(ts)
                .unwrap();
        }
        let tpl_evicted =
            linux_impl::enforce_template_cache_quota(&snap_dir, 2000, "tpl-keep").unwrap();
        assert_eq!(tpl_evicted, 1);
        assert!(!snap_dir.join("tpl-old.mem").exists());
        assert!(snap_dir.join("tpl-keep.mem").exists());

        // 3. Per-workspace checkpoint quota rejects once workspace hits cap.
        let cp_root = tmp.path().join("checkpoints");
        let ws_a = kelson_core::WorkspaceId::new("ws_quota_a");
        let ws_b = kelson_core::WorkspaceId::new("ws_quota_b");
        for i in 0..2 {
            let d = cp_root.join(format!("snap_{i}"));
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(
                d.join("checkpoint.json"),
                r#"{"mounted":true,"vol_size_bytes":1024,"rootfs_path":"/r","workspace_id":"ws_quota_a"}"#,
            )
            .unwrap();
        }
        assert!(linux_impl::enforce_checkpoint_quotas(&cp_root, &ws_a, 2, 10_000_000).is_err());
        assert!(linux_impl::enforce_checkpoint_quotas(&cp_root, &ws_b, 2, 10_000_000).is_ok());

        // 4. Default guest exec UID/GID is non-root 1000:1000 when env vars are unset.
        if std::env::var_os("KELSON_FC_EXEC_UID").is_none()
            && std::env::var_os("KELSON_FC_EXEC_GID").is_none()
            && std::env::var_os("KELSON_FC_ALLOW_ROOT_EXEC").is_none()
        {
            assert_eq!(
                linux_impl::configured_guest_exec_ids(),
                (Some(1000), Some(1000))
            );
        }

        // 5. Guest exec IDs align with kelson_fs::resolve_ext4_root_owner_values across all overrides.
        let check = |uid_env: Option<&str>, gid_env: Option<&str>, allow_root: Option<&str>| {
            let (u, g) = kelson_fs::resolve_ext4_root_owner_values(uid_env, gid_env, allow_root);
            ((u, g), linux_impl::guest_exec_ids_for_owner(u, g))
        };
        assert_eq!(
            check(None, None, None),
            ((1000, 1000), (Some(1000), Some(1000)))
        );
        assert_eq!(check(None, None, Some("yes")), ((0, 0), (None, None)));
        assert_eq!(
            check(Some("2000"), None, None),
            ((2000, 2000), (Some(2000), Some(2000)))
        );
        assert_eq!(
            check(Some("2000"), Some("3000"), None),
            ((2000, 3000), (Some(2000), Some(3000)))
        );
        assert_eq!(
            check(None, Some("3000"), Some("yes")),
            ((0, 3000), (Some(0), Some(3000)))
        );
    }

    #[test]
    fn parse_pax_records_never_panics_on_crafted_short_lengths() {
        for crafted in [
            b"1 x=y\n".as_slice(),
            b"2 x=y\n".as_slice(),
            b"0 x=y\n".as_slice(),
            b"12 path=short\n".as_slice(),
            b"9999999999999999999999999 path=a\n".as_slice(),
            b"18446744073709551615 path=a\n".as_slice(),
            b"no_space_at_all".as_slice(),
        ] {
            let _ = parse_pax_records(crafted);
        }
        // Valid PAX record still parses path, linkpath, and size cleanly.
        let valid = b"16 path=a/b.txt\n19 linkpath=/run/x\n13 size=4096\n";
        let (path, linkpath, size) = parse_pax_records(valid);
        assert_eq!(path.as_deref(), Some("a/b.txt"));
        assert_eq!(linkpath.as_deref(), Some("/run/x"));
        assert_eq!(size, Some(4096));
    }

    #[cfg(unix)]
    #[test]
    fn extract_oci_tar_handles_rootfs_relative_absolute_symlinks_and_rejects_escapes() {
        let make_tar_entry =
            |name: &str, typeflag: u8, mode: u32, linkname: &str, data: &[u8]| -> Vec<u8> {
                let mut hdr = [0u8; 512];
                hdr[..name.len()].copy_from_slice(name.as_bytes());
                let mode_s = format!("{mode:07o}\0");
                hdr[100..108].copy_from_slice(mode_s.as_bytes());
                let size_s = format!("{:011o}\0", data.len());
                hdr[124..136].copy_from_slice(size_s.as_bytes());
                hdr[148..156].copy_from_slice(b"        ");
                hdr[156] = typeflag;
                hdr[157..157 + linkname.len()].copy_from_slice(linkname.as_bytes());
                hdr[257..263].copy_from_slice(b"ustar\0");
                let csum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
                let csum_s = format!("{csum:06o}\0 ");
                hdr[148..156].copy_from_slice(csum_s.as_bytes());
                let mut out = hdr.to_vec();
                out.extend_from_slice(data);
                let pad = (512 - (data.len() % 512)) % 512;
                out.extend(vec![0u8; pad]);
                out
            };

        let tmp = tempfile::tempdir().unwrap();

        // 1. Legitimate Debian/Ubuntu/Alpine absolute symlink (`var/run -> /run`) followed by a
        //    file extracted under `var/run/lock/app.pid` resolves strictly inside `<rootfs>/run/lock/`.
        let mut ok_tar = Vec::new();
        ok_tar.extend(make_tar_entry("run/", b'5', 0o755, "", b""));
        ok_tar.extend(make_tar_entry("var/", b'5', 0o755, "", b""));
        ok_tar.extend(make_tar_entry("var/run", b'2', 0o777, "/run", b""));
        ok_tar.extend(make_tar_entry(
            "var/run/lock/app.pid",
            b'0',
            0o644,
            "",
            b"12345\n",
        ));
        // Also embed a crafted malformed PAX record (`"1 x=y\n"`) right before a valid file to
        // verify zero panic end-to-end.
        ok_tar.extend(make_tar_entry("pax", b'x', 0o644, "", b"1 x=y\n"));
        ok_tar.extend(make_tar_entry("etc/ok.txt", b'0', 0o644, "", b"ok\n"));
        ok_tar.extend(vec![0u8; 1024]);

        let ok_rootfs = tmp.path().join("rootfs-abs-ok");
        std::fs::create_dir_all(&ok_rootfs).unwrap();
        let (entries, _) = extract_oci_tar_safely(
            std::io::Cursor::new(&ok_tar),
            &ok_rootfs,
            OciExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(entries, 5);
        assert_eq!(
            std::fs::read_to_string(ok_rootfs.join("run/lock/app.pid")).unwrap(),
            "12345\n"
        );
        assert_eq!(
            std::fs::read_to_string(ok_rootfs.join("etc/ok.txt")).unwrap(),
            "ok\n"
        );

        // 2. Absolute symlink attempting `..` escape (`var/esc -> /../outside`) MUST be rejected.
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let mut bad_tar = Vec::new();
        bad_tar.extend(make_tar_entry("var/", b'5', 0o755, "", b""));
        bad_tar.extend(make_tar_entry("var/esc", b'2', 0o777, "/../outside", b""));
        bad_tar.extend(make_tar_entry("var/esc/pwn.txt", b'0', 0o644, "", b"pwn"));
        bad_tar.extend(vec![0u8; 1024]);

        let bad_rootfs = tmp.path().join("rootfs-abs-bad");
        std::fs::create_dir_all(&bad_rootfs).unwrap();
        assert!(
            extract_oci_tar_safely(
                std::io::Cursor::new(&bad_tar),
                &bad_rootfs,
                OciExtractLimits::default(),
                None,
            )
            .is_err()
        );
        assert!(!outside.join("pwn.txt").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn vsock_call_stream_async_cancellable_aborts_silent_stream_on_tx_closed() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("vsock.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        // Mock Firecracker vsock proxy that completes `CONNECT 5200\n` -> `OK 1\n`, reads the
        // JSON request, and then stays completely silent (simulating `sleep 60` in guest).
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut connect_line = String::new();
            reader.read_line(&mut connect_line).await.unwrap();
            assert_eq!(connect_line.trim(), "CONNECT 5200");
            w.write_all(b"OK 1\n").await.unwrap();
            w.flush().await.unwrap();
            let mut req_line = String::new();
            reader.read_line(&mut req_line).await.unwrap();
            // Wait until host drops the vsock connection (EOF).
            let mut tail = String::new();
            let n = reader.read_line(&mut tail).await.unwrap();
            assert_eq!(n, 0, "expected host disconnect EOF");
        });

        let mut sess = crate::VsockHostClient::new(&sock_path, 5200)
            .connect_with_retry(std::time::Duration::from_secs(2))
            .await
            .unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel::<crate::ExecChunk>(4);
        let cancel_task = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            drop(rx);
        });

        let t0 = tokio::time::Instant::now();
        let cancelled = sess
            .call_stream_async_cancellable(
                &serde_json::json!({"op": "exec_stream"}),
                std::time::Duration::from_secs(30),
                tx.closed(),
                |_frame: serde_json::Value| async { Ok(true) },
            )
            .await
            .unwrap();
        assert!(cancelled, "silent stream must abort when tx.closed() fires");
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(2),
            "expected prompt cancellation, took {:?}",
            t0.elapsed()
        );
        drop(sess);
        cancel_task.await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), srv)
            .await
            .expect("peer should observe vsock EOF promptly after host drops session")
            .unwrap();
    }

    #[test]
    fn firecracker_tiered_template_key_machine_config_dual_overrides_and_overlay_conversion() {
        let src_sz = kelson_block::tiered::DEFAULT_SOURCE_VOLUME_BYTES;
        let scr_sz = kelson_block::tiered::DEFAULT_SCRATCH_VOLUME_BYTES;
        let k0 = compute_tiered_template_key("r1", "k1", 2, 512, src_sz, scr_sz, None);
        assert!(k0.starts_with("tpl-tiered-"));
        assert_eq!(
            k0,
            compute_tiered_template_key("r1", "k1", 2, 512, src_sz, scr_sz, Some(""))
        );
        assert_ne!(
            k0,
            compute_tiered_template_key("r1", "k1", 2, 512, src_sz, scr_sz, Some("T2S"))
        );
        assert_ne!(
            k0,
            compute_tiered_template_key("r2", "k1", 2, 512, src_sz, scr_sz, None)
        );
        assert_ne!(
            k0,
            compute_tiered_template_key("r1", "k1", 2, 512, src_sz, scr_sz / 2, None)
        );

        let mc_none = build_dual_machine_config(2, 512, None);
        assert_eq!(mc_none["vcpu_count"], 2);
        assert_eq!(mc_none["mem_size_mib"], 512);
        assert!(mc_none.get("cpu_template").is_none());

        let mc_t2s = build_dual_machine_config(4, 1024, Some("T2S"));
        assert_eq!(mc_t2s["vcpu_count"], 4);
        assert_eq!(mc_t2s["mem_size_mib"], 1024);
        assert_eq!(mc_t2s["cpu_template"], "T2S");

        let ov =
            build_dual_drive_overrides("/dev/ublkb0", "/dev/ublkb1", Some("/assets/rootfs.ext4"));
        assert_eq!(ov.len(), 3);
        assert_eq!(ov[0]["drive_id"], "workspace");
        assert_eq!(ov[0]["path_on_host"], "/dev/ublkb0");
        assert_eq!(ov[1]["drive_id"], "scratch");
        assert_eq!(ov[1]["path_on_host"], "/dev/ublkb1");
        assert_eq!(ov[2]["drive_id"], "rootfs");
        assert_eq!(ov[2]["path_on_host"], "/assets/rootfs.ext4");

        // Verify PendingChunkOverlay::from_overlay_delta resolves files, dirs, symlinks & deletes.
        let cas = kelson_core::CasStore::new(std::sync::Arc::new(
            kelson_core::InMemoryObjectStore::new(),
        ));
        let blob = cas.put_bytes(b"hello overlay v2\n").unwrap();
        let mut delta = kelson_fs::OverlayDelta::new();
        delta.delete("old_dir").unwrap();
        delta.upsert_dir("new_dir", 0o755).unwrap();
        delta
            .upsert_file(
                "new_dir/hello.txt",
                blob,
                17,
                0o644,
                1_700_000_000_000_000_000,
            )
            .unwrap();
        delta
            .upsert_symlink(".venv/bin/python", "/usr/bin/python3")
            .unwrap();

        let pending = PendingChunkOverlay::from_overlay_delta(&delta, &cas).unwrap();
        assert!(!pending.is_empty());
        assert_eq!(pending.deleted_subtrees, vec!["old_dir".to_string()]);
        assert_eq!(pending.upserts.len(), 3);
        assert!(pending.upserts.iter().any(|u| {
            u.path == ".venv/bin/python"
                && matches!(
                    &u.kind,
                    kelson_guest_agent::protocol::GuestOverlayUpsertKind::Symlink { target }
                        if target == "/usr/bin/python3"
                )
        }));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tiered_manifest_cache_skips_redundant_puts_and_parallelizes_attach_commit_and_resume() {
        use kelson_block::tiered::{CHUNK_SIZE, TieredChunkStore, TieredVolumeManifest};
        use kelson_core::{InMemoryObjectStore, ObjectMeta, ObjectStore, StoreStats};
        use std::ops::Range;
        use std::sync::{Arc, Barrier, Mutex};

        struct BarrierObjectStore {
            inner: InMemoryObjectStore,
            put_barrier: Mutex<Option<Arc<Barrier>>>,
            get_barrier: Mutex<Option<Arc<Barrier>>>,
        }

        impl BarrierObjectStore {
            fn new() -> Self {
                Self {
                    inner: InMemoryObjectStore::new(),
                    put_barrier: Mutex::new(None),
                    get_barrier: Mutex::new(None),
                }
            }
            fn set_put_barrier(&self, b: Option<Arc<Barrier>>) {
                *self.put_barrier.lock().unwrap() = b;
            }
            fn set_get_barrier(&self, b: Option<Arc<Barrier>>) {
                *self.get_barrier.lock().unwrap() = b;
            }
        }

        impl ObjectStore for BarrierObjectStore {
            fn put(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta> {
                self.inner.put(key, data)
            }
            fn get(&self, key: &str) -> Result<(Vec<u8>, ObjectMeta)> {
                let b = self.get_barrier.lock().unwrap().clone();
                if let Some(barrier) = b {
                    barrier.wait();
                }
                self.inner.get(key)
            }
            fn get_range(&self, key: &str, range: Range<u64>) -> Result<Vec<u8>> {
                self.inner.get_range(key, range)
            }
            fn put_if_absent(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta> {
                let b = self.put_barrier.lock().unwrap().clone();
                if let Some(barrier) = b {
                    barrier.wait();
                }
                self.inner.put_if_absent(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                expected_etag: &str,
                data: Vec<u8>,
            ) -> Result<ObjectMeta> {
                self.inner.put_if_match(key, expected_etag, data)
            }
            fn delete(&self, key: &str) -> Result<bool> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
            fn exists(&self, key: &str) -> Result<bool> {
                self.inner.exists(key)
            }
            fn stats(&self) -> StoreStats {
                self.inner.stats()
            }
            fn reset_stats(&self) {
                self.inner.reset_stats()
            }
        }

        // 1. Bounded FIFO eviction on PersistedManifestCache.
        let small_cache = linux_impl::PersistedManifestCache::new(2);
        small_cache.insert(VersionId::new("ver-a"));
        small_cache.insert(VersionId::new("ver-b"));
        assert!(small_cache.contains(&VersionId::new("ver-a")));
        assert!(small_cache.contains(&VersionId::new("ver-b")));
        small_cache.insert(VersionId::new("ver-c"));
        assert!(!small_cache.contains(&VersionId::new("ver-a")));
        assert!(small_cache.contains(&VersionId::new("ver-b")));
        assert!(small_cache.contains(&VersionId::new("ver-c")));

        // 2. prepare_attach_manifests: cold miss parallelizes Source + Scratch PUTs; warm hit does 0 PUTs.
        let store = Arc::new(BarrierObjectStore::new());
        let cs = Arc::new(TieredChunkStore::in_memory(store.clone(), 4 * CHUNK_SIZE).unwrap());
        let cache = linux_impl::PersistedManifestCache::new(64);

        let mut src_m = TieredVolumeManifest::empty("src-att", 4 * CHUNK_SIZE as u64);
        src_m.finalize_version_id();
        let mut scr_m = TieredVolumeManifest::empty("scr-att", 4 * CHUNK_SIZE as u64);
        scr_m.finalize_version_id();

        store.set_put_barrier(Some(Arc::new(Barrier::new(2))));
        store.reset_stats();
        let (s1, c1) = linux_impl::prepare_attach_manifests(
            src_m.clone(),
            Some(scr_m.clone()),
            4 * CHUNK_SIZE as u64,
            store.as_ref(),
            cs.as_ref(),
            &cache,
        )
        .unwrap();
        assert_eq!(s1.version_id, src_m.version_id);
        assert_eq!(c1.version_id, scr_m.version_id);
        assert_eq!(store.stats().puts, 2);

        // Repeat attach with cached manifests MUST execute ZERO PUTs.
        store.set_put_barrier(None);
        store.reset_stats();
        let _ = linux_impl::prepare_attach_manifests(
            src_m.clone(),
            Some(scr_m.clone()),
            4 * CHUNK_SIZE as u64,
            store.as_ref(),
            cs.as_ref(),
            &cache,
        )
        .unwrap();
        assert_eq!(
            store.stats().puts,
            0,
            "cached manifests must skip redundant save_manifest PUTs on attach"
        );

        // 3. load_committed_pair_manifests: 0 GETs when unchanged, 2 parallel GETs when both dirty.
        store.reset_stats();
        let (unch_src, unch_scr) = linux_impl::load_committed_pair_manifests(
            &src_m.version_id,
            &scr_m.version_id,
            src_m.clone(),
            scr_m.clone(),
            store.as_ref(),
            cs.as_ref(),
            &cache,
        )
        .unwrap();
        assert_eq!(unch_src.version_id, src_m.version_id);
        assert_eq!(unch_scr.version_id, scr_m.version_id);
        assert_eq!(
            store.stats().gets,
            0,
            "unchanged version_ids must skip redundant load_manifest GETs"
        );

        let mut src_m2 = src_m.clone();
        src_m2.generation = 2;
        src_m2.finalize_version_id();
        src_m2.save_manifest(store.as_ref()).unwrap();

        let mut scr_m2 = scr_m.clone();
        scr_m2.generation = 2;
        scr_m2.finalize_version_id();
        scr_m2.save_manifest(store.as_ref()).unwrap();

        // Both dirty -> barrier of 2 proves concurrent load_manifest GETs!
        store.set_get_barrier(Some(Arc::new(Barrier::new(2))));
        store.reset_stats();
        let (new_src, new_scr) = linux_impl::load_committed_pair_manifests(
            &src_m2.version_id,
            &scr_m2.version_id,
            src_m.clone(),
            scr_m.clone(),
            store.as_ref(),
            cs.as_ref(),
            &cache,
        )
        .unwrap();
        assert_eq!(new_src.version_id, src_m2.version_id);
        assert_eq!(new_scr.version_id, scr_m2.version_id);
        assert_eq!(store.stats().gets, 2);
        assert!(cache.contains(&src_m2.version_id));
        assert!(cache.contains(&scr_m2.version_id));

        // 4. load_resume_artifacts: barrier of 4 proves src, scr, mem, vmstate GETs run concurrently!
        store.set_get_barrier(None);
        let mut mem_m = TieredVolumeManifest::empty("mem-res", 4 * CHUNK_SIZE as u64);
        mem_m.finalize_version_id();
        mem_m.save_manifest(store.as_ref()).unwrap();
        let vmstate_key =
            crate::checkpoint::upload_vmstate(b"vmstate-payload-test", store.as_ref()).unwrap();

        let cp = crate::checkpoint::VmCheckpointManifest {
            checkpoint_id: "cp-par-test".to_string(),
            created_at_utc: "2026-12-30T00:00:00Z".to_string(),
            source_manifest_version: src_m2.version_id.clone(),
            scratch_manifest_version: Some(scr_m2.version_id.clone()),
            vmstate_key,
            mem_manifest_version: mem_m.version_id.clone(),
            template_mem_manifest_version: None,
            rootfs_digest: "r".to_string(),
            kernel_digest: "k".to_string(),
            cpu_template: None,
            fs_quiesced: true,
            mounted: true,
            mount_partial: false,
            total_mem_bytes: 4 * CHUNK_SIZE as u64,
            uploaded_mem_chunks: 0,
            deduped_template_chunks: 0,
            bind_dirs: Vec::new(),
            auto_detect_bind_dirs: true,
        };
        let resume_cache = linux_impl::PersistedManifestCache::new(64);
        store.set_get_barrier(Some(Arc::new(Barrier::new(4))));
        store.reset_stats();
        let (r_src, r_scr, r_mem, r_vmstate) = linux_impl::load_resume_artifacts(
            &cp,
            4 * CHUNK_SIZE as u64,
            store.as_ref(),
            cs.as_ref(),
            &resume_cache,
        )
        .unwrap();
        assert_eq!(r_src.version_id, src_m2.version_id);
        assert_eq!(r_scr.version_id, scr_m2.version_id);
        assert_eq!(r_mem.version_id, mem_m.version_id);
        assert_eq!(r_vmstate, b"vmstate-payload-test");
        assert_eq!(store.stats().gets, 4);
        assert!(resume_cache.contains(&src_m2.version_id));
        assert!(resume_cache.contains(&scr_m2.version_id));
        assert!(resume_cache.contains(&mem_m.version_id));

        // 5. Crafted checkpoint whose mem_manifest.volume_size_bytes != cp.total_mem_bytes MUST be rejected!
        store.set_get_barrier(None);
        let mut oversized_mem_m = TieredVolumeManifest::empty("mem-huge", 16 * 1024 * 1024 * 1024);
        oversized_mem_m.finalize_version_id();
        oversized_mem_m.save_manifest(store.as_ref()).unwrap();
        let mut crafted_cp = cp.clone();
        crafted_cp.mem_manifest_version = oversized_mem_m.version_id.clone();
        crafted_cp.total_mem_bytes = 512 * 1024 * 1024;
        let mismatch_err = linux_impl::load_resume_artifacts(
            &crafted_cp,
            4 * CHUNK_SIZE as u64,
            store.as_ref(),
            cs.as_ref(),
            &resume_cache,
        )
        .expect_err("mismatched mem_manifest.volume_size_bytes must be rejected");
        assert!(
            matches!(mismatch_err, KelsonError::InvalidArgument(_)),
            "expected InvalidArgument on mem volume_size_bytes mismatch, got: {mismatch_err:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn vsock_egress_bridge_staging_blocks_symlink_hijack_and_relays_cleanly() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let instance_dir = tmp.path().join("inst");
        let chroot_root = instance_dir.join("root");
        let vsock_dir = chroot_root.join("run/kelson-fc-vsock");
        std::fs::create_dir_all(&vsock_dir).unwrap();

        // Victim host file outside the chroot with strict `0o600` permissions.
        let victim = tmp.path().join("host-secret.txt");
        std::fs::write(&victim, b"secret-do-not-chmod").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();

        // 1. Compromised VMM plants a symlink at `v.sock_5201 -> victim` inside chroot.
        let uds_path = vsock_dir.join("v.sock_5201");
        std::os::unix::fs::symlink(&victim, &uds_path).unwrap();

        let proxy = crate::EgressProxy::start_with_auth(
            "127.0.0.1:0".parse().unwrap(),
            vec!["example.com".to_string()],
            None,
        )
        .await
        .unwrap();

        let bridge = linux_impl::VsockEgressBridge::start_with_staging(
            uds_path.clone(),
            proxy.local_addr(),
            None,
            Some(&instance_dir),
            Some(&chroot_root),
        )
        .await
        .expect("atomic renameat staging must safely replace planted symlink");

        // Victim file MUST remain untouched (mode 0o600, intact contents), and `uds_path` MUST be a real socket!
        assert_eq!(std::fs::read(&victim).unwrap(), b"secret-do-not-chmod");
        assert_eq!(
            std::fs::symlink_metadata(&victim)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(
            !std::fs::symlink_metadata(&uds_path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        // Connecting to the renamed UDS reaches the proxy cleanly.
        let mut s = tokio::net::UnixStream::connect(&uds_path).await.unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        s.write_all(b"CONNECT evil.invalid:443 HTTP/1.1\r\nHost: evil.invalid:443\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 403"), "got: {resp}");
        drop(bridge);

        // 2. Compromised VMM swaps `run/kelson-fc-vsock` itself for a symlink to outside dir -> MUST FAIL!
        let outside_dir = tmp.path().join("outside");
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::remove_dir_all(&vsock_dir).unwrap();
        std::os::unix::fs::symlink(&outside_dir, &vsock_dir).unwrap();
        let err = linux_impl::VsockEgressBridge::start_with_staging(
            uds_path,
            proxy.local_addr(),
            None,
            Some(&instance_dir),
            Some(&chroot_root),
        )
        .await
        .err()
        .expect("symlinked vsock_dir inside chroot MUST be rejected");
        assert!(
            err.to_string().contains("refusing symlink"),
            "unexpected error: {err}"
        );
        assert!(!outside_dir.join("v.sock_5201").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn extract_snapshot_file_safely_rejects_symlinks_and_fifos_and_preserves_sparse_data() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{FileExt, PermissionsExt};

        let tmp = tempfile::tempdir().unwrap();
        let chroot = tmp.path().join("chroot");
        let snaps = chroot.join("snapshots");
        let dst_dir = tmp.path().join("host-cp");
        std::fs::create_dir_all(&snaps).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();

        let host_secret = tmp.path().join("host-secret");
        std::fs::write(&host_secret, b"DO_NOT_EXFILTRATE").unwrap();

        // 1. Symlink planted at `snapshots/evil.vmstate -> host_secret` MUST be rejected.
        let evil_link = snaps.join("evil.vmstate");
        std::os::unix::fs::symlink(&host_secret, &evil_link).unwrap();
        let evil_dst = dst_dir.join("evil.vmstate");
        assert!(
            linux_impl::extract_snapshot_file_safely(
                Some(&chroot),
                &evil_link,
                &evil_dst,
                linux_impl::MAX_VMSTATE_SNAPSHOT_BYTES,
            )
            .is_err()
        );
        assert!(!evil_dst.exists());
        assert_eq!(std::fs::read(&host_secret).unwrap(), b"DO_NOT_EXFILTRATE");

        // 2. FIFO planted at `snapshots/trap.mem` MUST fail immediately (no hang).
        let trap_fifo = snaps.join("trap.mem");
        let c_fifo = CString::new(trap_fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let fifo_dst = dst_dir.join("trap.mem");
        assert!(
            linux_impl::extract_snapshot_file_safely(
                Some(&chroot),
                &trap_fifo,
                &fifo_dst,
                16 * 1024 * 1024,
            )
            .is_err()
        );
        assert!(!fifo_dst.exists());

        // 3. Oversized sparse vmstate (16 GiB) MUST be rejected before opening `dst` (zero OOM).
        let huge_sparse = snaps.join("huge.vmstate");
        let hf = std::fs::File::create(&huge_sparse).unwrap();
        hf.set_len(16 * 1024 * 1024 * 1024).unwrap();
        drop(hf);
        let huge_dst = dst_dir.join("huge.vmstate");
        let cap_err = linux_impl::extract_snapshot_file_safely(
            Some(&chroot),
            &huge_sparse,
            &huge_dst,
            linux_impl::MAX_VMSTATE_SNAPSHOT_BYTES,
        )
        .expect_err("oversized sparse vmstate must be rejected");
        assert!(matches!(cap_err, KelsonError::InvalidArgument(_)));
        assert!(!huge_dst.exists(), "oversized snapshot must not create dst");
        // Also rejected when src == dst (non-jailed path).
        assert!(matches!(
            linux_impl::extract_snapshot_file_safely(
                Some(&chroot),
                &huge_sparse,
                &huge_sparse,
                linux_impl::MAX_VMSTATE_SNAPSHOT_BYTES,
            ),
            Err(KelsonError::InvalidArgument(_))
        ));

        // 4. Real sparse file extracts with identical bytes, `0o600` mode, and unlinks source.
        let good_src = snaps.join("good.mem");
        let f = std::fs::File::create(&good_src).unwrap();
        f.set_len(2 * 1024 * 1024).unwrap();
        f.write_all_at(b"HEAD-PAGE", 0).unwrap();
        f.write_all_at(b"TAIL-PAGE", 2 * 1024 * 1024 - 9).unwrap();
        drop(f);

        let good_dst = dst_dir.join("good.mem");
        linux_impl::extract_snapshot_file_safely(
            Some(&chroot),
            &good_src,
            &good_dst,
            16 * 1024 * 1024,
        )
        .unwrap();
        assert!(
            !good_src.exists(),
            "chroot snapshot source must be unlinked"
        );
        assert_eq!(
            std::fs::metadata(&good_dst).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let extracted = std::fs::read(&good_dst).unwrap();
        assert_eq!(extracted.len(), 2 * 1024 * 1024);
        assert_eq!(&extracted[..9], b"HEAD-PAGE");
        assert_eq!(&extracted[extracted.len() - 9..], b"TAIL-PAGE");
        assert!(extracted[9..extracted.len() - 9].iter().all(|&b| b == 0));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stage_private_ro_file_enforces_0440_and_isolates_checkpoint_inodes() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let tmp = tempfile::tempdir().unwrap();
        let chroot = tmp.path().join("chroot");
        let src_mem = tmp.path().join("vm.mem");
        std::fs::write(&src_mem, b"live-guest-ram-secret").unwrap();
        std::fs::set_permissions(&src_mem, std::fs::Permissions::from_mode(0o600)).unwrap();
        let src_ino = std::fs::metadata(&src_mem).unwrap().ino();

        let api = linux_impl::stage_private_ro_file_into_chroot_dir(
            &chroot,
            Some((unsafe { libc::geteuid() }, unsafe { libc::getegid() })),
            &src_mem,
            "restore.mem",
            true,
        )
        .unwrap();
        assert_eq!(api, "/assets/restore.mem");

        let staged = chroot.join("assets/restore.mem");
        let staged_md = std::fs::metadata(&staged).unwrap();
        assert_ne!(
            staged_md.ino(),
            src_ino,
            "isolated copy must use a fresh inode"
        );
        assert_eq!(
            staged_md.permissions().mode() & 0o777,
            0o440,
            "private guest RAM must be 0o440 (never world-readable 0o444)"
        );
        assert_eq!(
            std::fs::metadata(&src_mem).unwrap().permissions().mode() & 0o777,
            0o600,
            "source checkpoint file mode must not be mutated"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn checkpoint_pause_guard_thaws_frozen_guest_mounts_on_cancel_or_pause_error() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let api_sock = dir.path().join("fc-api.sock");
        let vsock_path = dir.path().join("v.sock");
        let cp_dir = dir.path().join("partial-tiered-cp");
        std::fs::create_dir_all(&cp_dir).unwrap();

        let api_listener = UnixListener::bind(&api_sock).unwrap();
        let vsock_listener = UnixListener::bind(&vsock_path).unwrap();
        let (tx_thaw, mut rx_thaw) = tokio::sync::mpsc::channel::<String>(4);

        // Mock Firecracker API (not even contacted when `paused == false`, simulating PATCH /vm Paused error).
        let _api_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = api_listener.accept().await {
                let mut buf = vec![0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });

        // Mock vsock proxy accepting `CONNECT 5200` and forwarding `ThawWorkspace`.
        let vsock_task = tokio::spawn(async move {
            let (stream, _) = vsock_listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut connect = String::new();
            reader.read_line(&mut connect).await.unwrap();
            assert_eq!(connect.trim(), "CONNECT 5200");
            w.write_all(b"OK 1\n").await.unwrap();
            w.flush().await.unwrap();
            let mut req_line = String::new();
            reader.read_line(&mut req_line).await.unwrap();
            let _ = tx_thaw.send(req_line).await;
            w.write_all(b"{\"status\":\"ok\",\"message\":\"thawed\",\"dry_run\":false}\n")
                .await
                .unwrap();
            w.flush().await.unwrap();
        });

        {
            let _guard: linux_impl::CheckpointPauseGuard = linux_impl::CheckpointPauseGuard {
                api: crate::FirecrackerApiClient::new(&api_sock),
                cp_dir: cp_dir.clone(),
                paused: false,
                cleanup_dir: true,
                thaw_vsock: Some((
                    vsock_path.clone(),
                    vec!["/workspace".to_string(), "/run/kelson-scratch".to_string()],
                )),
                state_guard: None,
            };
        }

        let got = tokio::time::timeout(std::time::Duration::from_secs(3), rx_thaw.recv())
            .await
            .expect("timed out waiting for ThawWorkspace on guard drop")
            .expect("thaw channel closed");
        assert!(
            got.contains("\"op\":\"thaw_workspace\"") && got.contains("/run/kelson-scratch"),
            "expected ThawWorkspace RPC on drop, got: {got}"
        );
        vsock_task.await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn secure_work_dir_ublk_dev_path_checkpoint_compat_tar_num_and_cache_pins() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();

        // 1. ensure_secure_work_dir rejects symlinked dir and enforces 0o700.
        let real_dir = tmp.path().join("real-work");
        let link_dir = tmp.path().join("link-work");
        std::fs::create_dir_all(&real_dir).unwrap();
        std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
        assert!(linux_impl::ensure_secure_work_dir(&link_dir).is_err());
        linux_impl::ensure_secure_work_dir(&real_dir).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&real_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        // 2. validate_ublk_dev_path strictly requires `^/dev/ublkb[0-9]+$`.
        assert!(linux_impl::validate_ublk_dev_path("/dev/ublkb0").is_ok());
        assert!(linux_impl::validate_ublk_dev_path("/dev/ublkb42").is_ok());
        for bad in [
            "/dev/sda",
            "/dev/ublkb",
            "/dev/ublkb0a",
            "/dev/ublkb0/../sda",
            "ublkb0",
        ] {
            assert!(
                linux_impl::validate_ublk_dev_path(bad).is_err(),
                "expected invalid ublk path {bad:?}"
            );
        }

        // 3. validate_tiered_checkpoint_compatibility rejects oversized RAM and mismatched cpu_template.
        let cp = crate::checkpoint::VmCheckpointManifest {
            checkpoint_id: "cp-compat-1".to_string(),
            created_at_utc: "2026-12-30T00:00:00Z".to_string(),
            source_manifest_version: VersionId::new("v1"),
            scratch_manifest_version: None,
            vmstate_key: format!("checkpoints/vmstate/{}", "aa".repeat(32)),
            mem_manifest_version: VersionId::new("m1"),
            template_mem_manifest_version: None,
            rootfs_digest: "r1".to_string(),
            kernel_digest: "k1".to_string(),
            cpu_template: Some("T2S".to_string()),
            fs_quiesced: true,
            mounted: true,
            mount_partial: false,
            total_mem_bytes: 512 * 1024 * 1024,
            uploaded_mem_chunks: 1,
            deduped_template_chunks: 0,
            bind_dirs: vec!["target".to_string()],
            auto_detect_bind_dirs: false,
        };
        assert!(
            linux_impl::validate_tiered_checkpoint_compatibility(
                &cp,
                "r1",
                "k1",
                Some("T2S"),
                1024
            )
            .is_ok()
        );
        assert!(matches!(
            linux_impl::validate_tiered_checkpoint_compatibility(&cp, "r1", "k1", Some("T2S"), 256),
            Err(KelsonError::InvalidArgument(_))
        ));
        assert!(matches!(
            linux_impl::validate_tiered_checkpoint_compatibility(&cp, "r1", "k1", Some("C3"), 1024),
            Err(KelsonError::Conflict(_))
        ));
        assert!(matches!(
            linux_impl::validate_tiered_checkpoint_compatibility(&cp, "r1", "k1", None, 1024),
            Err(KelsonError::Conflict(_))
        ));

        // 4. parse_tar_num handles positive GNU base-256 and rejects negative / >64-bit overflow.
        let pos_256 = [0x80u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x00];
        assert_eq!(parse_tar_num(&pos_256).unwrap(), 256);
        let neg_base256 = [0xffu8; 12];
        assert!(parse_tar_num(&neg_base256).is_err());
        let overflow_base256 = [0x80u8, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_tar_num(&overflow_base256).is_err());

        // 5. CacheKeyPinGuard prevents LRU eviction of active OCI/template cache keys until dropped.
        let oci_dir = tmp.path().join("oci-pin");
        std::fs::create_dir_all(&oci_dir).unwrap();
        for (i, key) in ["oci-pinned-old", "oci-other-new"].iter().enumerate() {
            std::fs::write(oci_dir.join(format!("{key}.ext4")), vec![0u8; 1000]).unwrap();
            let mp = oci_dir.join(format!("{key}.meta.json"));
            std::fs::write(&mp, b"{}").unwrap();
            let ts = std::time::UNIX_EPOCH
                + std::time::Duration::from_secs(1_700_000_000 + (i as u64) * 100);
            std::fs::OpenOptions::new()
                .write(true)
                .open(&mp)
                .unwrap()
                .set_modified(ts)
                .unwrap();
        }
        let oci_pin = pin_oci_cache_key("oci-pinned-old");
        let evicted_pinned = enforce_oci_cache_quota(&oci_dir, 1100, "oci-other-new").unwrap();
        assert_eq!(evicted_pinned, 0, "pinned OCI key must not be evicted");
        assert!(oci_dir.join("oci-pinned-old.ext4").exists());
        drop(oci_pin);
        let evicted_after = enforce_oci_cache_quota(&oci_dir, 1100, "oci-other-new").unwrap();
        assert_eq!(evicted_after, 1, "unpinned OCI key must be evicted cleanly");
        assert!(!oci_dir.join("oci-pinned-old.ext4").exists());

        let snap_dir = tmp.path().join("snap-pin");
        std::fs::create_dir_all(&snap_dir).unwrap();
        for (i, key) in ["tpl-pinned-old", "tpl-other-new"].iter().enumerate() {
            std::fs::write(snap_dir.join(format!("{key}.vmstate")), vec![0u8; 500]).unwrap();
            std::fs::write(snap_dir.join(format!("{key}.mem")), vec![0u8; 1000]).unwrap();
            let mp = snap_dir.join(format!("{key}.meta.json"));
            std::fs::write(&mp, b"{}").unwrap();
            let ts = std::time::UNIX_EPOCH
                + std::time::Duration::from_secs(1_700_000_000 + (i as u64) * 100);
            std::fs::OpenOptions::new()
                .write(true)
                .open(&mp)
                .unwrap()
                .set_modified(ts)
                .unwrap();
        }
        let tpl_pin = pin_template_cache_key("tpl-pinned-old");
        let tpl_ev_pinned =
            linux_impl::enforce_template_cache_quota(&snap_dir, 1600, "tpl-other-new").unwrap();
        assert_eq!(tpl_ev_pinned, 0, "pinned template key must not be evicted");
        assert!(snap_dir.join("tpl-pinned-old.mem").exists());
        drop(tpl_pin);
        let tpl_ev_after =
            linux_impl::enforce_template_cache_quota(&snap_dir, 1600, "tpl-other-new").unwrap();
        assert_eq!(
            tpl_ev_after, 1,
            "unpinned template key must be evicted cleanly"
        );
        assert!(!snap_dir.join("tpl-pinned-old.mem").exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn default_jailed_firecracker_uds_paths_fit_strictly_under_108_bytes() {
        use crate::firecracker::{
            UNIX_SUN_PATH_MAX_LEN, validate_jailer_id, validate_unix_socket_path_len,
        };

        let rt_cfg = FirecrackerRuntimeConfig {
            jailer_bin: Some(PathBuf::from("/usr/local/bin/jailer")),
            ..FirecrackerRuntimeConfig::default()
        };
        let rt_jailer = rt_cfg.jailer_config_for_slot(0).unwrap();

        let tiered_cfg = FirecrackerTieredConfig {
            jailer_bin: Some(PathBuf::from("/usr/local/bin/jailer")),
            ..FirecrackerTieredConfig::default()
        };
        let tiered_rt_cfg = tiered_cfg.to_runtime_config();
        let tiered_jailer = tiered_rt_cfg.jailer_config_for_slot(0).unwrap();

        let tpl_key = compute_template_key("r", 2, 512, "k", 512 * 1024 * 1024);
        let tiered_tpl_key =
            compute_tiered_template_key("r", "k", 2, 512, 16 << 30, 32 << 30, None);
        let sample_uuid = uuid::Uuid::now_v7().simple().to_string();

        let cases = [
            (
                "runtime-template",
                &rt_jailer,
                &rt_cfg.firecracker_bin,
                format!("tpl-{tpl_key}"),
            ),
            (
                "runtime-attach",
                &rt_jailer,
                &rt_cfg.firecracker_bin,
                format!("att-{sample_uuid}"),
            ),
            (
                "tiered-template",
                &tiered_jailer,
                &tiered_rt_cfg.firecracker_bin,
                format!("tpl-{tiered_tpl_key}"),
            ),
            (
                "tiered-attach",
                &tiered_jailer,
                &tiered_rt_cfg.firecracker_bin,
                format!("fc-{sample_uuid}"),
            ),
            (
                "tiered-resume",
                &tiered_jailer,
                &tiered_rt_cfg.firecracker_bin,
                format!("fc-res-{sample_uuid}"),
            ),
        ];

        assert_eq!(linux_impl::JAILER_API_SOCK_IN_CHROOT, "/run/fc.sock");
        for (label, jailer, fc_bin, tag) in cases {
            let (id, api_sock, vsock_sock, egress_sock) =
                linux_impl::compute_jailed_vm_uds_paths(jailer, fc_bin, &tag);
            assert_eq!(id.len(), 18, "{label}: compact jailer_id must be v-<16hex>");
            assert!(id.starts_with("v-"), "{label}: unexpected id {id}");
            validate_jailer_id(&id).expect("compact jailer_id must pass validate_jailer_id");

            for (kind, path) in [
                ("api_sock", &api_sock),
                ("vsock_sock", &vsock_sock),
                ("egress_staged_sock", &egress_sock),
            ] {
                let len = path.to_string_lossy().len();
                assert!(
                    len <= UNIX_SUN_PATH_MAX_LEN,
                    "{label} {kind} {} is {len} bytes (exceeds {UNIX_SUN_PATH_MAX_LEN})",
                    path.display()
                );
                validate_unix_socket_path_len(kind, path).unwrap();
            }
            // Verify generous headroom under 108B for default configs.
            assert!(
                vsock_sock.to_string_lossy().len() <= 92,
                "{label}: expected vsock_sock <= 92B, got {} ({})",
                vsock_sock.to_string_lossy().len(),
                vsock_sock.display()
            );
        }

        // Concurrent VsockEgressBridge instances sharing `<chroot_base>/.eg` must not collide
        // or delete each other's staging dir on Drop.
        let tmp = tempfile::tempdir().unwrap();
        let chroot_base = tmp.path().join("jailer");
        let chroot_a = chroot_base.join("firecracker/v-aaaa/root");
        let chroot_b = chroot_base.join("firecracker/v-bbbb/root");
        std::fs::create_dir_all(chroot_a.join("run/kelson-fc-vsock")).unwrap();
        std::fs::create_dir_all(chroot_b.join("run/kelson-fc-vsock")).unwrap();
        let proxy = crate::EgressProxy::start_with_auth(
            "127.0.0.1:0".parse().unwrap(),
            vec!["example.com".to_string()],
            None,
        )
        .await
        .unwrap();
        let uds_a = chroot_a.join("run/kelson-fc-vsock/v.sock_5201");
        let uds_b = chroot_b.join("run/kelson-fc-vsock/v.sock_5201");
        let bridge_a = linux_impl::VsockEgressBridge::start_with_staging(
            uds_a.clone(),
            proxy.local_addr(),
            None,
            Some(&chroot_base),
            Some(&chroot_a),
        )
        .await
        .unwrap();
        let bridge_b = linux_impl::VsockEgressBridge::start_with_staging(
            uds_b.clone(),
            proxy.local_addr(),
            None,
            Some(&chroot_base),
            Some(&chroot_b),
        )
        .await
        .unwrap();
        drop(bridge_a);
        assert!(chroot_base.join(".eg").is_dir());
        assert!(uds_b.exists());
        drop(bridge_b);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ensure_secure_work_dir_blocks_intermediate_symlinks_parent_traversal_and_unsafe_ancestors() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let victim_dir = tmp.path().join("victim");
        let victim_existing_sub = victim_dir.join("cron.d");
        std::fs::create_dir_all(&victim_existing_sub).unwrap();
        std::fs::set_permissions(&victim_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&victim_existing_sub, std::fs::Permissions::from_mode(0o755))
            .unwrap();

        // 1. Intermediate symlink -> existing target directory: MUST fail without fchmodding victim!
        let sym_ancestor = tmp.path().join("sym");
        std::os::unix::fs::symlink(&victim_dir, &sym_ancestor).unwrap();
        let err_existing = linux_impl::ensure_secure_work_dir(&sym_ancestor.join("cron.d"))
            .expect_err("intermediate symlink to existing dir must be rejected");
        assert!(matches!(err_existing, KelsonError::InvalidArgument(_)));
        assert_eq!(
            std::fs::symlink_metadata(&victim_existing_sub)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755,
            "victim directory mode must NOT be altered through intermediate symlink"
        );

        // 2. Intermediate symlink -> missing leaf: MUST fail without creating dir in victim!
        let err_missing = linux_impl::ensure_secure_work_dir(&sym_ancestor.join("new-child"))
            .expect_err("intermediate symlink with missing leaf must be rejected");
        assert!(matches!(err_missing, KelsonError::InvalidArgument(_)));
        assert!(
            !victim_dir.join("new-child").exists(),
            "missing leaf must NOT be created through intermediate symlink"
        );

        // 3. Reject `..`, empty path, and `/`.
        assert!(matches!(
            linux_impl::ensure_secure_work_dir(&tmp.path().join("a/../b")),
            Err(KelsonError::InvalidArgument(_))
        ));
        assert!(matches!(
            linux_impl::ensure_secure_work_dir(Path::new("")),
            Err(KelsonError::InvalidArgument(_))
        ));
        assert!(matches!(
            linux_impl::ensure_secure_work_dir(Path::new("/")),
            Err(KelsonError::InvalidArgument(_))
        ));

        // 4. Reject non-sticky world-writable ancestor (0o777 without S_ISVTX).
        let world_writable = tmp.path().join("world-open");
        std::fs::create_dir(&world_writable).unwrap();
        std::fs::set_permissions(&world_writable, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err_ww = linux_impl::ensure_secure_work_dir(&world_writable.join("child"))
            .expect_err("world-writable non-sticky ancestor must be rejected");
        assert!(matches!(err_ww, KelsonError::InvalidArgument(_)));
        assert!(!world_writable.join("child").exists());

        // 5. Legitimate multi-level missing path creates every missing segment with 0o700.
        let nested = tmp.path().join("nested-a/nested-b/work");
        linux_impl::ensure_secure_work_dir(&nested).unwrap();
        for seg in [
            tmp.path().join("nested-a"),
            tmp.path().join("nested-a/nested-b"),
            nested,
        ] {
            assert_eq!(
                std::fs::symlink_metadata(&seg)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700,
                "newly created segment {} must have 0o700 mode",
                seg.display()
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn checkpoint_pause_guard_holds_state_lock_until_background_resume_and_thaw_complete() {
        use std::sync::Arc;
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;
        use tokio::sync::{Mutex as AsyncMutex, Notify};

        let dir = tempfile::tempdir().unwrap();
        let api_sock = dir.path().join("fc-api.sock");
        let vsock_path = dir.path().join("v.sock");
        let cp_dir = dir.path().join("partial-cp-locked");
        std::fs::create_dir_all(&cp_dir).unwrap();

        let api_listener = UnixListener::bind(&api_sock).unwrap();
        let vsock_listener = UnixListener::bind(&vsock_path).unwrap();
        let resume_reached = Arc::new(Notify::new());
        let allow_resume = Arc::new(Notify::new());
        let thaw_reached = Arc::new(Notify::new());
        let allow_thaw = Arc::new(Notify::new());

        let rr = Arc::clone(&resume_reached);
        let ar = Arc::clone(&allow_resume);
        let api_task = tokio::spawn(async move {
            let (mut s, _) = api_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 512];
            let _ = s.read(&mut buf).await;
            rr.notify_one();
            ar.notified().await;
            let _ = s
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await;
            let _ = s.flush().await;
        });

        let tr = Arc::clone(&thaw_reached);
        let at = Arc::clone(&allow_thaw);
        let vsock_task = tokio::spawn(async move {
            let (stream, _) = vsock_listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut connect = String::new();
            reader.read_line(&mut connect).await.unwrap();
            w.write_all(b"OK 1\n").await.unwrap();
            w.flush().await.unwrap();
            let mut req_line = String::new();
            reader.read_line(&mut req_line).await.unwrap();
            tr.notify_one();
            at.notified().await;
            w.write_all(b"{\"status\":\"ok\",\"message\":\"thawed\",\"dry_run\":false}\n")
                .await
                .unwrap();
            w.flush().await.unwrap();
        });

        let state_mutex = Arc::new(AsyncMutex::new(42u32));
        let owned_guard = Arc::clone(&state_mutex).lock_owned().await;
        {
            let _guard = linux_impl::CheckpointPauseGuard {
                api: crate::FirecrackerApiClient::new(&api_sock),
                cp_dir: cp_dir.clone(),
                paused: true,
                cleanup_dir: true,
                thaw_vsock: Some((
                    vsock_path.clone(),
                    vec!["/workspace".to_string(), "/run/kelson-scratch".to_string()],
                )),
                state_guard: Some(owned_guard),
            };
            // Drop guard to trigger background recovery holding `state_guard`.
        }

        // Recovery must reach PATCH /vm Resumed while state_mutex stays locked.
        tokio::time::timeout(std::time::Duration::from_secs(3), resume_reached.notified())
            .await
            .expect("recovery did not send PATCH /vm Resumed");
        assert!(
            state_mutex.try_lock().is_err(),
            "state mutex MUST remain locked while PATCH /vm Resumed is in progress"
        );
        allow_resume.notify_one();

        // Recovery must next reach ThawWorkspace while state_mutex STILL stays locked.
        tokio::time::timeout(std::time::Duration::from_secs(3), thaw_reached.notified())
            .await
            .expect("recovery did not send ThawWorkspace");
        assert!(
            state_mutex.try_lock().is_err(),
            "state mutex MUST remain locked while ThawWorkspace is in progress"
        );
        allow_thaw.notify_one();

        // As soon as both resume and thaw complete, state_mutex unlocks cleanly.
        let val = tokio::time::timeout(std::time::Duration::from_secs(3), state_mutex.lock())
            .await
            .expect("state mutex should unlock once recovery finishes");
        assert_eq!(*val, 42);
        api_task.await.unwrap();
        vsock_task.await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn attach_pair_guard_awaits_in_flight_bind_and_unbinds_before_returning_pair() {
        use std::collections::VecDeque;
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;
        use tokio::sync::{Notify, Semaphore};

        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("ublkd-mock.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let bind_entered = Arc::new(Notify::new());
        let allow_bind_reply = Arc::new(Notify::new());
        let unbind_slots: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));

        let be = Arc::clone(&bind_entered);
        let abr = Arc::clone(&allow_bind_reply);
        let us = Arc::clone(&unbind_slots);
        let srv = tokio::spawn(async move {
            // Serve 2 bind_tiered calls (source + scratch) then 2 unbind_tiered calls.
            for call_idx in 0..4 {
                let (stream, _) = listener.accept().await.unwrap();
                let (r, mut w) = stream.into_split();
                let mut line = String::new();
                BufReader::new(r).read_line(&mut line).await.unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let op = req["op"].as_str().unwrap_or("");
                let slot = req["slot"].as_u64().unwrap_or(0) as usize;
                if op == "bind_tiered" {
                    if call_idx == 0 {
                        be.notify_one();
                        abr.notified().await;
                    }
                    let reply = serde_json::json!({
                        "status": "ok",
                        "dev_path": format!("/dev/ublkb{slot}")
                    });
                    w.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
                } else if op == "unbind_tiered" {
                    us.lock().unwrap().push(slot);
                    let reply = serde_json::json!({ "status": "ok" });
                    w.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
                }
                w.flush().await.unwrap();
            }
        });

        let client = Arc::new(crate::ublk_tiered::UblkTieredPoolClient::new(&sock_path));
        let free_pairs = Arc::new(Mutex::new(VecDeque::<usize>::new()));
        let sem = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        let ublkd = crate::ublk_tiered::UblkTieredDaemonHandle::new_for_test(
            Arc::clone(&client),
            None,
            1,
            tmp.path().join("ublkd.log"),
        );
        let shared = linux_impl::FcTieredShared::new_for_test(
            ublkd,
            Arc::clone(&free_pairs),
            Arc::clone(&sem),
        );

        let client_bg = Arc::clone(&client);
        let in_flight = tokio::task::spawn_blocking(move || {
            let _ = client_bg.bind_pair_tiered(
                0,
                Some("file:///tmp/store"),
                "src-vol",
                Some(&VersionId::new("v1")),
                "scr-vol",
                Some(&VersionId::new("v2")),
                false,
            );
        });

        {
            let _guard = linux_impl::AttachPairGuard::new_for_test(
                0,
                Arc::clone(&shared),
                Some(in_flight),
                Some(permit),
            );
            // Wait until bind_tiered is actively in-flight, then drop guard (simulating cancel).
            tokio::time::timeout(std::time::Duration::from_secs(3), bind_entered.notified())
                .await
                .expect("bind_tiered never reached mock server");
        }

        // While bind_tiered is still blocked, pair_idx MUST NOT be returned and permit MUST stay held.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            free_pairs.lock().unwrap().is_empty(),
            "pair_idx must NOT be returned to free_pairs while bind_tiered is still in-flight"
        );
        assert_eq!(
            sem.available_permits(),
            0,
            "semaphore permit must remain held until bind finishes and unbind completes"
        );

        // Allow bind_tiered to finish -> Drop cleanup awaits bind, unbinds BOTH slots, then returns pair.
        allow_bind_reply.notify_one();
        let _reacquired = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            Arc::clone(&sem).acquire_owned(),
        )
        .await
        .expect("permit should be released after unbind finishes")
        .unwrap();
        srv.await.unwrap();

        let mut unbound = unbind_slots.lock().unwrap().clone();
        unbound.sort_unstable();
        assert_eq!(
            unbound,
            vec![0, 1],
            "AttachPairGuard::drop must unconditionally unbind both source (0) and scratch (1) slots"
        );
        assert_eq!(
            free_pairs.lock().unwrap().pop_front(),
            Some(0),
            "pair_idx must be returned to free_pairs after unbind completes"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cache_key_pin_and_eviction_are_serialized_atomically() {
        use std::sync::{Arc, Barrier};

        let tmp = tempfile::tempdir().unwrap();
        let key = format!("oci-atomic-race-{}", uuid::Uuid::now_v7().simple());
        let file_path = tmp.path().join(format!("{key}.ext4"));
        std::fs::write(&file_path, b"rootfs-bytes").unwrap();

        // 1. Prove `evict_oci_cache_key_if_unpinned` holds PINNED_OCI_CACHE_KEYS across unlink:
        //    Thread B enters the unlink callback and signals Thread A; Thread A tries to
        //    `pin_oci_cache_key` and MUST block until Thread B finishes unlinking so Thread A
        //    never observes `exists() == true` followed by an eviction unlink.
        let entered_unlink = Arc::new(Barrier::new(2));
        let entered_bg = Arc::clone(&entered_unlink);
        let key_bg = key.clone();
        let path_bg = file_path.clone();
        let unlinked_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let unlinked_bg = Arc::clone(&unlinked_flag);

        let evictor = std::thread::spawn(move || {
            let evicted = evict_oci_cache_key_if_unpinned(&key_bg, || {
                entered_bg.wait();
                std::thread::sleep(std::time::Duration::from_millis(40));
                std::fs::remove_file(&path_bg).unwrap();
                unlinked_bg.store(true, std::sync::atomic::Ordering::SeqCst);
            });
            assert!(evicted);
        });

        entered_unlink.wait();
        let _pin = pin_oci_cache_key(&key);
        assert!(
            unlinked_flag.load(std::sync::atomic::Ordering::SeqCst),
            "pin_oci_cache_key must not acquire pin until in-flight atomic eviction finishes unlinking"
        );
        assert!(
            !file_path.exists(),
            "post-pin existence check must cleanly see cache miss (never ENOENT after hit)"
        );
        evictor.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ensure_secure_work_dir_rejects_preexisting_group_world_writable_leaf_and_normalizes_special_bits()
     {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();

        // 1. Pre-existing group-writable (0o770, 0o775) and world-writable (0o777, 0o1777) leaf
        //    directories MUST be rejected BEFORE fchmod so their mode is never mutated!
        for (name, bad_mode) in [
            ("leaf-770", 0o770u32),
            ("leaf-775", 0o775u32),
            ("leaf-777", 0o777u32),
            ("leaf-1777", 0o1777u32),
        ] {
            let dir = tmp.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(bad_mode)).unwrap();
            let err = linux_impl::ensure_secure_work_dir(&dir)
                .expect_err("pre-existing group/world-writable leaf dir must be rejected");
            assert!(
                matches!(err, KelsonError::InvalidArgument(_)),
                "{name}: expected InvalidArgument, got {err:?}"
            );
            assert_eq!(
                std::fs::symlink_metadata(&dir)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                bad_mode,
                "{name}: rejected leaf dir mode must NOT be mutated by fchmod"
            );
        }

        // 2. Pre-existing non-group/world-writable leaf dirs with extra read/exec bits (0o755),
        //    missing write bit (0o500), or special bits (0o1700 sticky / 0o2700 SGID) are
        //    normalized cleanly to exact 0o700.
        for (name, orig_mode) in [
            ("leaf-755", 0o755u32),
            ("leaf-500", 0o500u32),
            ("leaf-1700", 0o1700u32),
            ("leaf-2700", 0o2700u32),
        ] {
            let dir = tmp.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(orig_mode)).unwrap();
            linux_impl::ensure_secure_work_dir(&dir).unwrap();
            assert_eq!(
                std::fs::symlink_metadata(&dir)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                0o700,
                "{name}: expected exact normalized mode 0o700"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn attach_slot_guard_awaits_in_flight_bind_before_unbind_unlink_and_slot_return() {
        use std::collections::VecDeque;
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;
        use tokio::sync::{Notify, Semaphore};

        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("ublkd-slot-mock.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let bind_entered = Arc::new(Notify::new());
        let allow_bind_reply = Arc::new(Notify::new());
        let ops_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        let be = Arc::clone(&bind_entered);
        let abr = Arc::clone(&allow_bind_reply);
        let ops_bg = Arc::clone(&ops_log);
        let srv = tokio::spawn(async move {
            // Serve 1 `bind` call (held open until allowed), then 1 `unbind` call.
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let (r, mut w) = stream.into_split();
                let mut line = String::new();
                BufReader::new(r).read_line(&mut line).await.unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let op = req["op"].as_str().unwrap_or("").to_string();
                ops_bg.lock().unwrap().push(op.clone());
                if op == "bind" {
                    be.notify_one();
                    abr.notified().await;
                    let reply = serde_json::json!({
                        "status": "ok",
                        "dev_path": "/dev/nonexistent-test-ublkb0"
                    });
                    w.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
                } else if op == "unbind" {
                    let reply = serde_json::json!({ "status": "ok" });
                    w.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
                }
                w.flush().await.unwrap();
            }
        });

        let pool = Arc::new(linux_impl::UblkPoolInner::new_for_test(sock_path.clone()));
        let free_slots = Arc::new(Mutex::new(VecDeque::<usize>::new()));
        let sem = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&sem).acquire_owned().await.unwrap();

        let shared_vol_store = tmp.path().join("vols");
        let att_vol_store = shared_vol_store.join("fc-slot-test");
        let img_path = tmp.path().join("att.ext4");
        std::fs::write(&img_path, b"ext4-img").unwrap();

        let pool_bg = Arc::clone(&pool);
        let img_bg = img_path.clone();
        let store_bg = att_vol_store.clone();
        let in_flight = tokio::task::spawn_blocking(move || {
            let _ = pool_bg.bind_and_invalidate(0, &img_bg, &store_bg, "fc-slot-test");
        });

        {
            let _guard = linux_impl::AttachSlotGuard::new_for_test(
                0,
                Arc::clone(&pool),
                Arc::clone(&free_slots),
                Some(img_path.clone()),
                att_vol_store.clone(),
                shared_vol_store.clone(),
                "fc-slot-test".to_string(),
                Some(in_flight),
                Some(permit),
            );
            tokio::time::timeout(std::time::Duration::from_secs(3), bind_entered.notified())
                .await
                .expect("bind RPC never reached mock server");
        }

        // While `bind_and_invalidate` is still in-flight, AttachSlotGuard::drop MUST NOT
        // unbind, delete `img_path`, return `slot_idx`, or release the semaphore permit.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            free_slots.lock().unwrap().is_empty(),
            "slot_idx must NOT be returned while bind_and_invalidate is still in-flight"
        );
        assert!(
            img_path.exists(),
            "img_path must NOT be unlinked while bind_and_invalidate is still in-flight"
        );
        assert_eq!(sem.available_permits(), 0);
        assert_eq!(*ops_log.lock().unwrap(), vec!["bind".to_string()]);

        // Allow bind to complete -> Drop cleanup awaits bind, runs unbind, removes img, returns slot.
        allow_bind_reply.notify_one();
        let _reacquired = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            Arc::clone(&sem).acquire_owned(),
        )
        .await
        .expect("permit should be released after bind+unbind completes")
        .unwrap();
        srv.await.unwrap();

        assert_eq!(
            *ops_log.lock().unwrap(),
            vec!["bind".to_string(), "unbind".to_string()]
        );
        assert!(
            !img_path.exists(),
            "img_path must be cleaned up after unbind completes"
        );
        assert_eq!(free_slots.lock().unwrap().pop_front(), Some(0));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tiered_session_drop_release_and_attach_pair_guard_retain_shared_until_unbind_completes()
     {
        use std::collections::VecDeque;
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;
        use tokio::sync::{Notify, Semaphore};

        for mode in [
            "session_drop",
            "session_release_cancelled",
            "attach_pair_guard_drop",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let sock_path = tmp.path().join(format!("ublkd-{mode}.sock"));
            let listener = UnixListener::bind(&sock_path).unwrap();

            let first_unbind_seen = Arc::new(Notify::new());
            let allow_unbind_reply = Arc::new(Notify::new());
            let ops_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

            let fus = Arc::clone(&first_unbind_seen);
            let aur = Arc::clone(&allow_unbind_reply);
            let ops_bg = Arc::clone(&ops_log);
            let srv = tokio::spawn(async move {
                // Expect 2 `unbind_tiered` RPCs (source + scratch) strictly BEFORE 1 `shutdown` RPC.
                for idx in 0..3 {
                    let (stream, _) = listener.accept().await.unwrap();
                    let (r, mut w) = stream.into_split();
                    let mut line = String::new();
                    BufReader::new(r).read_line(&mut line).await.unwrap();
                    let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                    let op = req["op"].as_str().unwrap_or("").to_string();
                    ops_bg.lock().unwrap().push(op.clone());
                    if op == "unbind_tiered" && idx == 0 {
                        fus.notify_one();
                        aur.notified().await;
                    }
                    let reply = serde_json::json!({ "status": "ok" });
                    w.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
                    w.flush().await.unwrap();
                    if op == "shutdown" {
                        break;
                    }
                }
            });

            let child = std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .expect("spawn sleep mock ublkd");
            let client = Arc::new(crate::ublk_tiered::UblkTieredPoolClient::new(&sock_path));
            let ublkd = crate::ublk_tiered::UblkTieredDaemonHandle::new_for_test(
                Arc::clone(&client),
                Some(child),
                1,
                tmp.path().join("ublkd.log"),
            );
            let free_pairs = Arc::new(Mutex::new(VecDeque::<usize>::new()));
            let sem = Arc::new(Semaphore::new(1));
            let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
            let shared = linux_impl::FcTieredShared::new_for_test(
                ublkd,
                Arc::clone(&free_pairs),
                Arc::clone(&sem),
            );
            let shared_weak = Arc::downgrade(&shared);

            match mode {
                "session_drop" => {
                    let session =
                        linux_impl::FirecrackerTieredSession::new_for_test(shared, 0, Some(permit));
                    // Drop the ONLY owner of `shared` (engine already dropped) -> async teardown
                    // must keep `shared` (and `ublkd`) alive until after `unbind_pair_tiered`!
                    drop(session);
                }
                "session_release_cancelled" => {
                    let session =
                        linux_impl::FirecrackerTieredSession::new_for_test(shared, 0, Some(permit));
                    // Start `release()`, let teardown reach `unbind_tiered`, then cancel & drop
                    // the session so ONLY the spawned teardown task retains `shared`!
                    let rel_fut = session.release();
                    tokio::select! {
                        _ = rel_fut => unreachable!("unbind is blocked until allow_unbind_reply"),
                        _ = first_unbind_seen.notified() => {}
                    }
                    drop(session);
                }
                "attach_pair_guard_drop" => {
                    let guard =
                        linux_impl::AttachPairGuard::new_for_test(0, shared, None, Some(permit));
                    drop(guard);
                }
                _ => unreachable!(),
            }

            if mode != "session_release_cancelled" {
                tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    first_unbind_seen.notified(),
                )
                .await
                .unwrap_or_else(|_| panic!("{mode}: unbind_tiered never reached mock server"));
            }

            // While `unbind_tiered` is still in progress, `FcTieredShared` (and `ublkd`) MUST stay alive!
            assert!(
                shared_weak.upgrade().is_some(),
                "{mode}: FcTieredShared must remain alive until unbind_pair_tiered completes"
            );
            assert_eq!(
                *ops_log.lock().unwrap(),
                vec!["unbind_tiered".to_string()],
                "{mode}: shutdown must NOT be sent before unbind_pair_tiered finishes"
            );

            allow_unbind_reply.notify_one();
            tokio::time::timeout(std::time::Duration::from_secs(5), srv)
                .await
                .unwrap_or_else(|_| panic!("{mode}: mock server timed out"))
                .unwrap();

            assert_eq!(
                *ops_log.lock().unwrap(),
                vec![
                    "unbind_tiered".to_string(),
                    "unbind_tiered".to_string(),
                    "shutdown".to_string(),
                ],
                "{mode}: both unbind_tiered RPCs must complete strictly BEFORE ublkd shutdown"
            );
            assert_eq!(free_pairs.lock().unwrap().pop_front(), Some(0));
            assert_eq!(sem.available_permits(), 1);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolve_exec_timeout_ms_always_returns_explicit_guest_timeout() {
        let now = std::time::Instant::now();

        // `timeout_ms: None` with no attachment deadline defaults to explicit 120s (never None).
        assert_eq!(
            linux_impl::resolve_exec_timeout_ms(None, None).unwrap(),
            120_000
        );

        // `timeout_ms: None` with an attachment deadline preserves the attachment deadline (capped at 600s).
        let rem_200s = linux_impl::resolve_exec_timeout_ms(
            None,
            Some(now + std::time::Duration::from_secs(200)),
        )
        .unwrap();
        assert!(
            (195_000..=200_000).contains(&rem_200s),
            "expected ~200_000ms, got {rem_200s}"
        );
        assert_eq!(
            linux_impl::resolve_exec_timeout_ms(
                None,
                Some(now + std::time::Duration::from_secs(900)),
            )
            .unwrap(),
            600_000
        );

        // Explicit `timeout_ms` is clamped to 600s and bounded by remaining attachment deadline.
        assert_eq!(
            linux_impl::resolve_exec_timeout_ms(Some(900_000), None).unwrap(),
            600_000
        );
        let bounded = linux_impl::resolve_exec_timeout_ms(
            Some(30_000),
            Some(now + std::time::Duration::from_secs(10)),
        )
        .unwrap();
        assert!((9_000..=10_000).contains(&bounded), "got {bounded}");

        // Already-expired attachment deadline returns Conflict.
        let expired = now.checked_sub(std::time::Duration::from_secs(1));
        if let Some(past) = expired {
            assert!(matches!(
                linux_impl::resolve_exec_timeout_ms(None, Some(past)),
                Err(KelsonError::Conflict(_))
            ));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unjailed_vm_uds_paths_use_compact_id_under_108_bytes() {
        use crate::firecracker::{UNIX_SUN_PATH_MAX_LEN, validate_unix_socket_path_len};

        let tiered_tpl_key =
            compute_tiered_template_key("r", "k", 2, 512, 16 << 30, 32 << 30, None);
        let long_tag = format!("tpl-{tiered_tpl_key}");
        assert!(
            long_tag.len() >= 35,
            "expected long template tag, got {long_tag}"
        );

        // A 58-byte `work_dir` previously failed (58 + 73 = 131B > 107B) for unjailed
        // `ensure_dual_drive_template`, and now fits strictly <= 107B (58 + 49 = 107B)!
        let work_dir = PathBuf::from(format!("/tmp/{}", "w".repeat(53)));
        assert_eq!(work_dir.to_string_lossy().len(), 58);
        let snap_dir = work_dir.join("snapshots-tiered");
        let (compact_id, api_sock, vsock_sock, egress_sock) =
            linux_impl::compute_unjailed_vm_uds_paths(&snap_dir, &long_tag);
        assert_eq!(compact_id.len(), 18);
        assert!(compact_id.starts_with("v-"));
        assert_eq!(
            vsock_sock.to_string_lossy().len(),
            UNIX_SUN_PATH_MAX_LEN,
            "58B work_dir + 49B compact suffix must equal exactly 107B: {}",
            vsock_sock.display()
        );
        validate_unix_socket_path_len("unjailed API", &api_sock).unwrap();
        validate_unix_socket_path_len("unjailed vsock", &vsock_sock).unwrap();
        validate_unix_socket_path_len("unjailed egress staging", &egress_sock).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn firecracker_rejects_excessive_max_duration_sec_and_handles_checked_add_overflow() {
        use crate::ComputeBackend;
        use kelson_core::{BranchName, ComputeSpec, InMemoryObjectStore};
        use kelson_fs::WorkspaceStore;
        use kelson_tx::TxStore;
        use std::sync::Arc;

        // Direct checked_add deadline helper rejects overflow with InvalidArgument (never panics).
        let now = std::time::Instant::now();
        assert!(
            linux_impl::compute_attachment_deadline(now, 0)
                .unwrap()
                .is_none()
        );
        assert!(
            linux_impl::compute_attachment_deadline(now, 60)
                .unwrap()
                .is_some()
        );
        let overflow_err = linux_impl::compute_attachment_deadline(now, u64::MAX)
            .expect_err("u64::MAX must fail with InvalidArgument instead of panicking");
        assert!(
            matches!(overflow_err, KelsonError::InvalidArgument(_)),
            "expected InvalidArgument, got {overflow_err:?}"
        );

        let tmp = tempfile::tempdir().unwrap();
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let head = ws_store.head(&ws, &main).unwrap();

        let backend = linux_impl::FirecrackerComputeBackend::new_for_test(
            ws_store,
            tx_store,
            tmp.path().to_path_buf(),
            tmp.path().join("nonexistent-ublkd.sock"),
        );

        for bad_dur in [u64::MAX, crate::local::DEFAULT_MAX_SANDBOX_DURATION_SEC + 1] {
            let mut spec = ComputeSpec::small_cpu();
            spec.max_duration_sec = bad_dur;

            let err = backend
                .attach(&ws, &main, spec.clone(), false)
                .await
                .expect_err("attach must reject excessive max_duration_sec");
            assert!(
                matches!(err, KelsonError::InvalidArgument(_)),
                "attach expected InvalidArgument for max_duration_sec={bad_dur}, got {err:?}"
            );

            let snap_err = backend
                .attach_with_snapshot_for_test(&ws, &main, head.clone(), spec)
                .await
                .expect_err("attach_with_snapshot must reject excessive max_duration_sec");
            assert!(
                matches!(snap_err, KelsonError::InvalidArgument(_)),
                "attach_with_snapshot expected InvalidArgument for max_duration_sec={bad_dur}, got {snap_err:?}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn firecracker_watchdog_uses_weak_shared_and_completes_expiry_without_self_abort() {
        use crate::ComputeBackend;
        use kelson_core::{AttachmentId, BranchName, InMemoryObjectStore};
        use kelson_fs::WorkspaceStore;
        use kelson_tx::TxStore;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::sync::Notify;

        // 1. Arc::downgrade non-retention: dropping FirecrackerComputeBackend while an active
        //    attachment has a live 300s watchdog MUST immediately drop FcShared (no strong cycle)
        //    and tear down the active attachment cleanly.
        let tmp = tempfile::tempdir().unwrap();
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let head = ws_store.head(&ws, &main).unwrap();

        let img_drop = tmp.path().join("drop-cycle.ext4");
        std::fs::write(&img_drop, b"fake-ext4").unwrap();
        let shared_weak = {
            let backend = linux_impl::FirecrackerComputeBackend::new_for_test(
                ws_store.clone(),
                Arc::clone(&tx_store),
                tmp.path().to_path_buf(),
                tmp.path().join("nonexistent-drop-ublkd.sock"),
            );
            let weak = backend.shared_weak_for_test();
            backend
                .insert_active_for_test(
                    AttachmentId::generate(),
                    ws.clone(),
                    main.clone(),
                    head.clone(),
                    img_drop.clone(),
                    None,
                    Some(300),
                )
                .unwrap();
            assert!(weak.upgrade().is_some());
            weak
        };
        assert!(
            shared_weak.upgrade().is_none(),
            "spawn_max_duration_watchdog must hold Weak<FcShared>, never strong Arc<FcShared>"
        );
        // Wait briefly for ActiveFcAttachment::drop's spawn_blocking cleanup to unlink img_drop.
        for _ in 0..50 {
            if !img_drop.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            !img_drop.exists(),
            "ActiveFcAttachment::drop cleanup must unlink img_path after backend drop"
        );

        // 2. Watchdog-triggered release (`abort_watchdog = false`) completes without self-aborting.
        let backend2 = linux_impl::FirecrackerComputeBackend::new_for_test(
            ws_store,
            tx_store,
            tmp.path().to_path_buf(),
            tmp.path().join("nonexistent-wd-ublkd.sock"),
        );
        let att_id = AttachmentId::generate();
        let img_wd = tmp.path().join("watchdog-expiry.ext4");
        std::fs::write(&img_wd, b"fake-ext4-wd").unwrap();
        let trigger = Arc::new(Notify::new());
        let completed = Arc::new(AtomicBool::new(false));
        let shared_w = backend2.shared_weak_for_test();
        let att_id_w = att_id.clone();
        let trigger_w = Arc::clone(&trigger);
        let completed_w = Arc::clone(&completed);
        let watchdog_jh = tokio::spawn(async move {
            trigger_w.notified().await;
            let shared = shared_w.upgrade().expect("FcShared alive");
            linux_impl::FirecrackerComputeBackend::release_from_shared(&shared, &att_id_w, false)
                .await
                .expect("watchdog release_from_shared must succeed");
            completed_w.store(true, Ordering::SeqCst);
        });
        backend2
            .insert_active_for_test(
                att_id.clone(),
                ws.clone(),
                main.clone(),
                head.clone(),
                img_wd.clone(),
                Some(watchdog_jh.abort_handle()),
                None,
            )
            .unwrap();

        trigger.notify_one();
        watchdog_jh
            .await
            .expect("Firecracker watchdog task must NOT self-abort during release_from_shared");
        assert!(completed.load(Ordering::SeqCst));
        assert!(!backend2.active_contains_for_test(&att_id));
        assert!(!img_wd.exists());
        assert_eq!(backend2.free_slots_snapshot_for_test(), vec![0]);

        // 3. Explicit `release()` (`abort_watchdog = true`) cancels a sleeping watchdog task.
        let att_id2 = AttachmentId::generate();
        let img_rel = tmp.path().join("explicit-release.ext4");
        std::fs::write(&img_rel, b"fake-ext4-rel").unwrap();
        let sleeping_jh = tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        });
        backend2
            .insert_active_for_test(
                att_id2.clone(),
                ws,
                main,
                head,
                img_rel.clone(),
                Some(sleeping_jh.abort_handle()),
                None,
            )
            .unwrap();

        backend2.release(&att_id2).await.unwrap();
        let join_err = sleeping_jh
            .await
            .expect_err("explicit Firecracker release() must abort sleeping watchdog task");
        assert!(join_err.is_cancelled());
        assert!(!img_rel.exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tiered_session_partial_handoff_preserves_partial_state_retries_handoff_and_freezes_on_checkpoint()
     {
        use kelson_guest_agent::{GuestRequest, GuestResponse};
        use std::collections::VecDeque;
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;
        use tokio::sync::Semaphore;

        let tmp = tempfile::tempdir().unwrap();
        let vsock_path = tmp.path().join("v.sock");
        let ublk_sock = tmp.path().join("ublkd.sock");
        let api_sock = tmp.path().join("fc-api.sock");
        let vm_dir = tmp.path().join("vm-dir");
        std::fs::create_dir_all(&vm_dir).unwrap();

        // Scripted guest replies over Firecracker vsock (`CONNECT 5200\n` -> `OK 1\n`).
        enum ScriptedReply {
            Json(GuestResponse),
            DropConnection,
        }
        let vsock_ops: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let scripted: Arc<Mutex<VecDeque<ScriptedReply>>> = Arc::new(Mutex::new(VecDeque::from([
            // 1. commit_and_handoff(false) -> EBUSY error -> Partial
            ScriptedReply::Json(GuestResponse::Error {
                message: "handoff_dual_workspace failed: Device or resource busy".to_string(),
            }),
            // 2. commit_and_handoff(false) retry -> dry_run: true -> still Partial
            ScriptedReply::Json(GuestResponse::Ok {
                message: "would run handoff".to_string(),
                dry_run: true,
            }),
            // 3. checkpoint_to_store from Partial -> FreezeWorkspace succeeds (proving freeze ran)
            ScriptedReply::Json(GuestResponse::Ok {
                message: "frozen".to_string(),
                dry_run: false,
            }),
            // 4. checkpoint_to_store abort -> recovery ThawWorkspace from CheckpointPauseGuard/Drop
            ScriptedReply::Json(GuestResponse::Ok {
                message: "thawed".to_string(),
                dry_run: false,
            }),
            // 5. ensure_mounted_for_test from Partial -> PrepareDualWorkspace succeeds -> Mounted
            ScriptedReply::Json(GuestResponse::Ok {
                message: "prepared".to_string(),
                dry_run: false,
            }),
            // 6. commit_and_handoff(false) -> transport EOF -> Partial
            ScriptedReply::DropConnection,
            // 7. commit_and_handoff(true) retry -> HandoffDualWorkspace Ok { dry_run: false } -> Unmounted
            ScriptedReply::Json(GuestResponse::Ok {
                message: "handoff complete".to_string(),
                dry_run: false,
            }),
            // 8. ensure_mounted_for_test from Unmounted -> PrepareDualWorkspace succeeds -> Mounted
            ScriptedReply::Json(GuestResponse::Ok {
                message: "prepared".to_string(),
                dry_run: false,
            }),
        ])));

        let vsock_listener = UnixListener::bind(&vsock_path).unwrap();
        let vsock_ops_srv = Arc::clone(&vsock_ops);
        let scripted_srv = Arc::clone(&scripted);
        let vsock_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = vsock_listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut connect = String::new();
                if reader.read_line(&mut connect).await.unwrap_or(0) == 0 {
                    continue;
                }
                if w.write_all(b"OK 1\n").await.is_err() || w.flush().await.is_err() {
                    continue;
                }
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            let req: GuestRequest = serde_json::from_str(line.trim()).unwrap();
                            let tag = match req {
                                GuestRequest::HandoffDualWorkspace {
                                    kill_stragglers, ..
                                } => format!("handoff:{kill_stragglers}"),
                                GuestRequest::PrepareDualWorkspace { .. } => "prepare".to_string(),
                                GuestRequest::FreezeWorkspace { .. } => "freeze".to_string(),
                                GuestRequest::ThawWorkspace { .. } => "thaw".to_string(),
                                other => format!("other:{other:?}"),
                            };
                            vsock_ops_srv.lock().unwrap().push(tag);
                            let next = scripted_srv.lock().unwrap().pop_front();
                            match next {
                                Some(ScriptedReply::Json(resp)) => {
                                    let mut encoded = serde_json::to_string(&resp).unwrap();
                                    encoded.push('\n');
                                    if w.write_all(encoded.as_bytes()).await.is_err()
                                        || w.flush().await.is_err()
                                    {
                                        break;
                                    }
                                }
                                Some(ScriptedReply::DropConnection) | None => {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });

        // Mock Firecracker API socket: returns HTTP 500 on PATCH /vm so checkpoint_to_store stops
        // cleanly right after the freeze decision without needing real snapshot files.
        let api_listener = UnixListener::bind(&api_sock).unwrap();
        let api_srv = tokio::spawn(async move {
            while let Ok((mut stream, _)) = api_listener.accept().await {
                let mut buf = vec![0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\n\r\n{}")
                    .await;
            }
        });

        // Mock ublkd control server recording every RPC.
        let ublk_commits: Arc<Mutex<Vec<(usize, bool)>>> = Arc::new(Mutex::new(Vec::new()));
        let ublk_versions: Arc<Mutex<(String, String)>> =
            Arc::new(Mutex::new((String::new(), String::new())));
        let ublk_listener = UnixListener::bind(&ublk_sock).unwrap();
        let ublk_commits_srv = Arc::clone(&ublk_commits);
        let ublk_versions_srv = Arc::clone(&ublk_versions);
        let ublk_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = ublk_listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                let op = req["op"].as_str().unwrap_or("");
                let resp = match op {
                    "commit_tiered" => {
                        let slot = req["slot"].as_u64().unwrap() as usize;
                        let clean = req["clean_unmounted"].as_bool().unwrap();
                        ublk_commits_srv.lock().unwrap().push((slot, clean));
                        let (src_ver, scr_ver) = ublk_versions_srv.lock().unwrap().clone();
                        let ver = if slot.is_multiple_of(2) {
                            src_ver
                        } else {
                            scr_ver
                        };
                        serde_json::json!({
                            "status": "ok",
                            "manifest_version_id": ver,
                            "dirty_chunks": 0,
                            "uploaded_bytes": 0,
                            "commit_ms": 0.1
                        })
                    }
                    _ => serde_json::json!({ "status": "ok" }),
                };
                let mut encoded = serde_json::to_string(&resp).unwrap();
                encoded.push('\n');
                let _ = w.write_all(encoded.as_bytes()).await;
            }
        });

        let client = Arc::new(crate::ublk_tiered::UblkTieredPoolClient::new(&ublk_sock));
        let ublkd = crate::ublk_tiered::UblkTieredDaemonHandle::new_for_test(
            client,
            None,
            1,
            tmp.path().join("ublkd.log"),
        );
        let free_pairs = Arc::new(Mutex::new(VecDeque::<usize>::new()));
        let sem = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        let shared = linux_impl::FcTieredShared::new_for_test_with_work_dir(
            tmp.path().to_path_buf(),
            ublkd,
            free_pairs,
            sem,
        );
        let session = linux_impl::FirecrackerTieredSession::new_for_test_with_vsock(
            shared,
            0,
            Some(permit),
            vsock_path,
            linux_impl::MountState::Mounted,
        );
        session.attach_mock_fc_for_test(api_sock, vm_dir).await;
        {
            let src_ver = session
                .current_source_manifest()
                .await
                .version_id
                .as_str()
                .to_string();
            let scr_ver = session
                .current_scratch_manifest()
                .await
                .version_id
                .as_str()
                .to_string();
            *ublk_versions.lock().unwrap() = (src_ver, scr_ver);
        }

        // 1. Failed handoff (EBUSY) MUST transition Mounted -> Partial (NOT Unmounted) and MUST NOT commit.
        let err1 = session
            .commit_and_handoff(false)
            .await
            .expect_err("EBUSY handoff must fail");
        assert!(matches!(err1, KelsonError::ExternalTool(_)));
        assert_eq!(
            session.mount_state_for_test().await,
            linux_impl::MountState::Partial
        );
        assert!(
            ublk_commits.lock().unwrap().is_empty(),
            "ublk commit must never run when handoff fails"
        );

        // 2. Retry commit_and_handoff from Partial MUST re-invoke HandoffDualWorkspace;
        //    `Ok { dry_run: true }` MUST be rejected and keep MountState::Partial.
        let err2 = session
            .commit_and_handoff(false)
            .await
            .expect_err("dry_run=true handoff must fail");
        assert!(matches!(err2, KelsonError::ExternalTool(_)));
        assert_eq!(
            session.mount_state_for_test().await,
            linux_impl::MountState::Partial
        );
        assert!(ublk_commits.lock().unwrap().is_empty());

        // 3. checkpoint_to_store from Partial MUST attempt FreezeWorkspace (never skip freeze).
        let _ = session.checkpoint_to_store("cp-partial-test", 2000).await;
        // Wait briefly for CheckpointPauseGuard's Drop recovery task to release state & thaw.
        for _ in 0..50 {
            if vsock_ops.lock().unwrap().iter().any(|op| op == "thaw") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            vsock_ops.lock().unwrap().iter().any(|op| op == "freeze"),
            "checkpoint_to_store in MountState::Partial must still invoke FreezeWorkspace"
        );

        // 4. ensure_mounted_locked from Partial remounts -> Mounted; second call is a no-op.
        session
            .ensure_mounted_for_test()
            .await
            .expect("ensure_mounted from Partial must succeed");
        assert_eq!(
            session.mount_state_for_test().await,
            linux_impl::MountState::Mounted
        );
        let ops_after_remount = vsock_ops.lock().unwrap().len();
        session.ensure_mounted_for_test().await.unwrap();
        assert_eq!(
            vsock_ops.lock().unwrap().len(),
            ops_after_remount,
            "ensure_mounted while Mounted must not send redundant PrepareDualWorkspace"
        );

        // 5. Transport error on HandoffDualWorkspace -> Partial (NOT Unmounted), zero commits.
        assert!(session.commit_and_handoff(false).await.is_err());
        assert_eq!(
            session.mount_state_for_test().await,
            linux_impl::MountState::Partial
        );
        assert!(ublk_commits.lock().unwrap().is_empty());

        // 6. Retry commit_and_handoff(true) from Partial sends HandoffDualWorkspace { kill_stragglers: true },
        //    transitions to Unmounted ONLY on `Ok { dry_run: false }`, and then commits with clean_unmounted=true.
        session
            .commit_and_handoff(true)
            .await
            .expect("retry commit_and_handoff(true) from Partial must succeed");
        assert_eq!(
            session.mount_state_for_test().await,
            linux_impl::MountState::Unmounted
        );
        let commits = ublk_commits.lock().unwrap().clone();
        assert_eq!(commits.len(), 2);
        assert!(
            commits.iter().all(|(_, clean)| *clean),
            "clean_unmounted=true must only be sent after successful handoff"
        );

        // 7. checkpoint_to_store while Unmounted skips FreezeWorkspace.
        let freezes_before = vsock_ops
            .lock()
            .unwrap()
            .iter()
            .filter(|op| op.as_str() == "freeze")
            .count();
        let _ = session.checkpoint_to_store("cp-unmounted-test", 2000).await;
        let freezes_after = vsock_ops
            .lock()
            .unwrap()
            .iter()
            .filter(|op| op.as_str() == "freeze")
            .count();
        assert_eq!(
            freezes_before, freezes_after,
            "checkpoint_to_store in MountState::Unmounted must skip FreezeWorkspace"
        );

        // 8. ensure_mounted_locked from Unmounted remounts back to Mounted.
        session.ensure_mounted_for_test().await.unwrap();
        assert_eq!(
            session.mount_state_for_test().await,
            linux_impl::MountState::Mounted
        );

        let recorded_ops = vsock_ops.lock().unwrap().clone();
        assert_eq!(
            recorded_ops,
            vec![
                "handoff:false",
                "handoff:false",
                "freeze",
                "thaw",
                "prepare",
                "handoff:false",
                "handoff:true",
                "prepare",
            ]
        );

        session.release().await.unwrap();
        vsock_srv.abort();
        api_srv.abort();
        ublk_srv.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn open_tiered_engine_stores_secures_dirs_before_chunk_store_and_blocks_symlinks() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("obj-store");
        let store_uri = format!("file://{}", store_dir.display());

        // 1. Fresh work_dir + fresh file:// store_uri: work_dir, effective_nvme_cache_dir,
        //    nvme_cas, and file:// store_dir MUST all be created with 0o700 via
        //    ensure_secure_work_dir BEFORE LocalFsObjectStore/TieredChunkStore::new run.
        let fresh_work = tmp.path().join("fresh-work");
        let cfg_fresh = FirecrackerTieredConfig {
            work_dir: fresh_work.clone(),
            store_uri: store_uri.clone(),
            ..FirecrackerTieredConfig::default()
        };
        let (_obj, _cs) = linux_impl::open_tiered_engine_stores(&cfg_fresh)
            .expect("open_tiered_engine_stores must succeed on fresh work_dir and file:// store");
        for dir in [
            fresh_work.clone(),
            cfg_fresh.effective_nvme_cache_dir(),
            cfg_fresh.effective_nvme_cache_dir().join("nvme_cas"),
            store_dir.clone(),
        ] {
            let mode = std::fs::symlink_metadata(&dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(
                mode,
                0o700,
                "directory {} must be secured as 0o700 before store open (got {:04o})",
                dir.display(),
                mode
            );
        }
        linux_impl::ensure_secure_work_dir(&fresh_work)
            .expect("subsequent start_with_store ensure_secure_work_dir must pass");

        // 2. Pre-existing group-writable 0o775 work_dir (as created under umask 0o002 by raw
        //    fs::create_dir_all) MUST fail BEFORE TieredChunkStore::new creates nvme_cas/c.
        let gw_work = tmp.path().join("gw-work");
        std::fs::create_dir(&gw_work).unwrap();
        std::fs::set_permissions(&gw_work, std::fs::Permissions::from_mode(0o775)).unwrap();
        let cfg_gw = FirecrackerTieredConfig {
            work_dir: gw_work.clone(),
            store_uri: store_uri.clone(),
            ..FirecrackerTieredConfig::default()
        };
        let gw_err = linux_impl::open_tiered_engine_stores(&cfg_gw)
            .err()
            .expect("group-writable work_dir must be rejected");
        assert!(matches!(gw_err, KelsonError::InvalidArgument(_)));
        assert!(
            !cfg_gw.effective_nvme_cache_dir().exists(),
            "TieredChunkStore::new must not create nvme-cache when work_dir fails security check"
        );

        // 3. Pre-planted symlink at work_dir or nvme_cache_dir or nvme_cas MUST fail BEFORE
        //    TieredChunkStore::new can follow it to create `c/` or unlink `.tmp-*` entries.
        let victim = tmp.path().join("victim");
        let victim_sentinel = victim.join("c/00/.tmp-999999-sentinel");
        std::fs::create_dir_all(victim_sentinel.parent().unwrap()).unwrap();
        std::fs::write(&victim_sentinel, b"must-survive").unwrap();

        let sym_work = tmp.path().join("sym-work");
        std::os::unix::fs::symlink(&victim, &sym_work).unwrap();
        let cfg_sym_work = FirecrackerTieredConfig {
            work_dir: sym_work,
            store_uri: store_uri.clone(),
            ..FirecrackerTieredConfig::default()
        };
        let err_sym_work = linux_impl::FirecrackerTieredEngine::start(cfg_sym_work)
            .await
            .err()
            .expect("symlinked work_dir must be rejected by FirecrackerTieredEngine::start");
        assert!(matches!(err_sym_work, KelsonError::InvalidArgument(_)));
        assert!(
            victim_sentinel.exists(),
            "TieredChunkStore::new must never follow symlinked work_dir"
        );

        let real_work = tmp.path().join("real-work");
        let sym_nvme = tmp.path().join("sym-nvme");
        std::os::unix::fs::symlink(&victim, &sym_nvme).unwrap();
        let cfg_sym_nvme = FirecrackerTieredConfig {
            work_dir: real_work.clone(),
            nvme_cache_dir: Some(sym_nvme),
            store_uri: store_uri.clone(),
            ..FirecrackerTieredConfig::default()
        };
        let err_sym_nvme = linux_impl::open_tiered_engine_stores(&cfg_sym_nvme)
            .err()
            .expect("symlinked nvme_cache_dir must be rejected");
        assert!(matches!(err_sym_nvme, KelsonError::InvalidArgument(_)));
        assert!(victim_sentinel.exists());

        let real_work2 = tmp.path().join("real-work-2");
        let real_nvme2 = real_work2.join("nvme-cache");
        std::fs::create_dir_all(&real_nvme2).unwrap();
        std::fs::set_permissions(&real_work2, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&real_nvme2, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&victim, real_nvme2.join("nvme_cas")).unwrap();
        let cfg_sym_cas = FirecrackerTieredConfig {
            work_dir: real_work2,
            nvme_cache_dir: Some(real_nvme2),
            store_uri,
            ..FirecrackerTieredConfig::default()
        };
        let err_sym_cas = linux_impl::open_tiered_engine_stores(&cfg_sym_cas)
            .err()
            .expect("symlinked nvme_cas must be rejected");
        assert!(matches!(err_sym_cas, KelsonError::InvalidArgument(_)));
        assert!(
            victim_sentinel.exists(),
            "TieredChunkStore::new must never unlink .tmp-* inside symlinked nvme_cas target"
        );

        // 4. Symlinked or group-writable `file://` store_uri MUST be rejected BEFORE
        //    LocalFsObjectStore::open can follow the symlink or write world-readable objects.
        let sym_store = tmp.path().join("sym-store");
        std::os::unix::fs::symlink(&victim, &sym_store).unwrap();
        let cfg_sym_store = FirecrackerTieredConfig {
            work_dir: tmp.path().join("real-work-3"),
            store_uri: format!("file://{}", sym_store.display()),
            ..FirecrackerTieredConfig::default()
        };
        let err_sym_store = linux_impl::open_tiered_engine_stores(&cfg_sym_store)
            .err()
            .expect("symlinked file:// store_uri must be rejected");
        assert!(matches!(err_sym_store, KelsonError::InvalidArgument(_)));
        assert!(victim_sentinel.exists());

        let gw_store = tmp.path().join("gw-store");
        std::fs::create_dir(&gw_store).unwrap();
        std::fs::set_permissions(&gw_store, std::fs::Permissions::from_mode(0o775)).unwrap();
        let cfg_gw_store = FirecrackerTieredConfig {
            work_dir: tmp.path().join("real-work-4"),
            store_uri: format!("file://{}", gw_store.display()),
            ..FirecrackerTieredConfig::default()
        };
        let err_gw_store = linux_impl::open_tiered_engine_stores(&cfg_gw_store)
            .err()
            .expect("group-writable file:// store_uri must be rejected");
        assert!(matches!(err_gw_store, KelsonError::InvalidArgument(_)));
    }

    #[tokio::test]
    async fn batch_apply_overlay_requests_partitions_over_24mib_payload_preserves_order_and_rejects_oversized_single_entry()
     {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        use kelson_guest_agent::protocol::{
            GuestOverlayUpsert, GuestOverlayUpsertKind, GuestRequest,
        };

        // Empty overlay yields zero frames.
        let empty_batches = batch_apply_overlay_requests(
            &PendingChunkOverlay::default(),
            "/workspace",
            Some(1000),
            Some(1000),
            MAX_APPLY_OVERLAY_FRAME_BYTES,
        )
        .unwrap();
        assert!(empty_batches.is_empty());

        // Build a >24 MiB raw overlay (5 x 6 MiB = 30 MiB raw -> ~40 MiB JSON) with
        // deleted_subtrees, out-of-order nested Dir entries, a Symlink, and large Files.
        let file_size = 6 * 1024 * 1024;
        let mut expected_files: Vec<(String, Vec<u8>)> = Vec::new();
        let mut upserts = vec![
            GuestOverlayUpsert {
                path: "a/b/c".to_string(),
                kind: GuestOverlayUpsertKind::Dir { mode: Some(0o755) },
            },
            GuestOverlayUpsert {
                path: "a".to_string(),
                kind: GuestOverlayUpsertKind::Dir { mode: Some(0o755) },
            },
            GuestOverlayUpsert {
                path: "a/b".to_string(),
                kind: GuestOverlayUpsertKind::Dir { mode: Some(0o755) },
            },
            GuestOverlayUpsert {
                path: "link.bin".to_string(),
                kind: GuestOverlayUpsertKind::Symlink {
                    target: "a/b/c/file_0.bin".to_string(),
                },
            },
        ];
        for i in 0..5u8 {
            let rel = format!("a/b/c/file_{i}.bin");
            let data = vec![b'A' + i; file_size];
            upserts.push(GuestOverlayUpsert {
                path: rel.clone(),
                kind: GuestOverlayUpsertKind::File {
                    data_b64: BASE64.encode(&data),
                    mode: Some(0o644),
                    mtime_ns: Some(1_700_000_000_000_000_000),
                },
            });
            expected_files.push((rel, data));
        }

        let overlay = PendingChunkOverlay {
            deleted_subtrees: vec!["old_dir".to_string(), "stale/remove.txt".to_string()],
            upserts,
        };

        let batches = batch_apply_overlay_requests(
            &overlay,
            "/workspace",
            Some(1000),
            Some(1000),
            MAX_APPLY_OVERLAY_FRAME_BYTES,
        )
        .expect("30 MiB raw overlay must partition cleanly into <= 16 MiB frames");
        assert!(
            batches.len() >= 3,
            "expected >= 3 frames for ~40 MiB encoded overlay, got {}",
            batches.len()
        );

        // Verify every frame fits strictly within MAX_APPLY_OVERLAY_FRAME_BYTES (16 MiB) and
        // preserves strict ordering: deleted_subtrees -> parent-first Dirs -> Files/Symlinks.
        let mut seen_non_dir = false;
        let mut seen_dirs: Vec<String> = Vec::new();
        let mut seen_deletes: Vec<String> = Vec::new();
        for (idx, req) in batches.iter().enumerate() {
            let encoded_len = serde_json::to_vec(req).unwrap().len() + 1;
            assert!(
                encoded_len <= MAX_APPLY_OVERLAY_FRAME_BYTES,
                "batch {idx} serialized to {encoded_len} bytes > budget {MAX_APPLY_OVERLAY_FRAME_BYTES}"
            );
            match req {
                GuestRequest::ApplyOverlay {
                    deleted_subtrees,
                    upserts,
                    ..
                } => {
                    if !deleted_subtrees.is_empty() {
                        assert!(
                            !seen_non_dir && seen_dirs.is_empty(),
                            "deleted_subtrees must precede all upserts across frames"
                        );
                        seen_deletes.extend(deleted_subtrees.iter().cloned());
                    }
                    for u in upserts {
                        match u.kind {
                            GuestOverlayUpsertKind::Dir { .. } => {
                                assert!(
                                    !seen_non_dir,
                                    "Dir upserts must precede all File/Symlink upserts"
                                );
                                seen_dirs.push(u.path.clone());
                            }
                            GuestOverlayUpsertKind::File { .. }
                            | GuestOverlayUpsertKind::Symlink { .. } => {
                                seen_non_dir = true;
                            }
                        }
                    }
                }
                other => panic!("unexpected request variant: {other:?}"),
            }
        }
        assert_eq!(seen_deletes, vec!["old_dir", "stale/remove.txt"]);
        assert_eq!(seen_dirs, vec!["a", "a/b", "a/b/c"]);

        // Apply all batched frames end-to-end via kelson_guest_agent::handle_request on Linux.
        #[cfg(target_os = "linux")]
        {
            let ws_dir = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(ws_dir.path().join("old_dir/nested")).unwrap();
            std::fs::write(ws_dir.path().join("old_dir/nested/x"), b"gone").unwrap();
            std::fs::create_dir_all(ws_dir.path().join("stale")).unwrap();
            std::fs::write(ws_dir.path().join("stale/remove.txt"), b"gone").unwrap();

            let apply_batches = batch_apply_overlay_requests(
                &overlay,
                ws_dir.path().to_str().unwrap(),
                None,
                None,
                MAX_APPLY_OVERLAY_FRAME_BYTES,
            )
            .unwrap();
            for req in apply_batches {
                let resp = kelson_guest_agent::handle_request(req, true).await;
                assert!(
                    matches!(
                        resp,
                        kelson_guest_agent::GuestResponse::Ok { dry_run: false, .. }
                    ),
                    "guest ApplyOverlay batch failed: {resp:?}"
                );
            }
            assert!(!ws_dir.path().join("old_dir").exists());
            assert!(!ws_dir.path().join("stale/remove.txt").exists());
            assert!(ws_dir.path().join("a/b/c").is_dir());
            assert_eq!(
                std::fs::read_link(ws_dir.path().join("link.bin")).unwrap(),
                PathBuf::from("a/b/c/file_0.bin")
            );
            for (rel, expected) in &expected_files {
                let actual = std::fs::read(ws_dir.path().join(rel)).unwrap();
                assert_eq!(actual.len(), expected.len());
                assert_eq!(&actual[..64], &expected[..64]);
                assert_eq!(
                    &actual[actual.len() - 64..],
                    &expected[expected.len() - 64..]
                );
            }
        }

        // Single file whose encoded JSON exceeds the 16 MiB frame budget must fail pre-flight
        // with KelsonError::InvalidArgument (13 MiB raw -> ~17.3 MiB base64 > 16 MiB).
        let oversized = PendingChunkOverlay {
            deleted_subtrees: Vec::new(),
            upserts: vec![GuestOverlayUpsert {
                path: "huge.bin".to_string(),
                kind: GuestOverlayUpsertKind::File {
                    data_b64: BASE64.encode(vec![0x55u8; 13 * 1024 * 1024]),
                    mode: Some(0o644),
                    mtime_ns: None,
                },
            }],
        };
        let err = batch_apply_overlay_requests(
            &oversized,
            "/workspace",
            Some(1000),
            Some(1000),
            MAX_APPLY_OVERLAY_FRAME_BYTES,
        )
        .expect_err("single file exceeding frame budget must fail pre-flight");
        assert!(
            matches!(err, KelsonError::InvalidArgument(ref msg) if msg.contains("huge.bin")),
            "expected InvalidArgument naming huge.bin, got: {err:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn commit_staged_and_commit_staged_if_dirty_preserve_dirty_tracking_after_post_unmount_failure()
     {
        use crate::ComputeBackend;
        use kelson_core::{AttachmentId, BranchName, InMemoryObjectStore};
        use kelson_fs::{WorkspaceStore, locate_tool};
        use kelson_guest_agent::{GuestRequest, GuestResponse};
        use kelson_tx::TxStore;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicU64, Ordering},
        };
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let tmp = tempfile::tempdir().unwrap();
        let work_dir = tmp.path().join("fc-work");
        std::fs::create_dir_all(&work_dir).unwrap();
        let ublk_sock = tmp.path().join("ublkd.sock");
        let vsock_path = work_dir.join("test-vsock.sock");

        // Build a real ext4 image with a staged file edit ("src/app.txt") that differs from the
        // initial empty FileTree so staged_diff and commit_staged_if_dirty observe real deltas.
        let stage = tmp.path().join("stage");
        std::fs::create_dir_all(stage.join("src")).unwrap();
        std::fs::write(stage.join("src/app.txt"), b"uncommitted-edit-v1\n").unwrap();
        let img_path = tmp.path().join("att.ext4");
        let mke2fs = locate_tool("mke2fs").unwrap();
        let mk = std::process::Command::new(&mke2fs)
            .args([
                "-t",
                "ext4",
                "-O",
                "^has_journal",
                "-d",
                &stage.to_string_lossy(),
                "-b",
                "4096",
                "-F",
                "--",
                &img_path.to_string_lossy(),
                "8192K",
            ])
            .output()
            .unwrap();
        assert!(mk.status.success(), "mke2fs failed");

        // Mock vsock guest agent returning exit_code=0 for SyncWorkspace, Handoff, PrepareWorkspace.
        let vsock_listener = UnixListener::bind(&vsock_path).unwrap();
        let vsock_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = vsock_listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut connect = String::new();
                if reader.read_line(&mut connect).await.unwrap_or(0) == 0 {
                    continue;
                }
                if w.write_all(b"OK 1\n").await.is_err() || w.flush().await.is_err() {
                    continue;
                }
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            let _req: GuestRequest = serde_json::from_str(line.trim()).unwrap();
                            let resp = GuestResponse::ExecOutput {
                                exit_code: 0,
                                stdout: String::new(),
                                stderr: String::new(),
                            };
                            let mut encoded = serde_json::to_string(&resp).unwrap();
                            encoded.push('\n');
                            if w.write_all(encoded.as_bytes()).await.is_err()
                                || w.flush().await.is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
        });

        // Mock ublkd server where `commit_cow` fails when `fail_cow` is true.
        let fail_cow = Arc::new(AtomicBool::new(true));
        let writes_counter = Arc::new(AtomicU64::new(5));
        let ublk_listener = UnixListener::bind(&ublk_sock).unwrap();
        let fail_cow_srv = Arc::clone(&fail_cow);
        let writes_srv = Arc::clone(&writes_counter);
        let ublk_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = ublk_listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                let resp = match req["op"].as_str().unwrap_or("") {
                    "stats" => serde_json::json!({
                        "status": "ok",
                        "stats": { "writes": writes_srv.load(Ordering::SeqCst) }
                    }),
                    "commit_cow" => {
                        if fail_cow_srv.load(Ordering::SeqCst) {
                            serde_json::json!({
                                "status": "error",
                                "message": "injected post-unmount commit_cow failure"
                            })
                        } else {
                            serde_json::json!({ "status": "ok", "h2_ms": 0.1 })
                        }
                    }
                    _ => serde_json::json!({ "status": "ok" }),
                };
                let mut encoded = serde_json::to_string(&resp).unwrap();
                encoded.push('\n');
                let _ = w.write_all(encoded.as_bytes()).await;
            }
        });

        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());

        let backend = linux_impl::FirecrackerComputeBackend::new_for_test(
            ws_store.clone(),
            tx_store,
            work_dir,
            ublk_sock,
        );
        let att_id = AttachmentId::generate();
        backend
            .insert_active_for_test(
                att_id.clone(),
                ws.clone(),
                main.clone(),
                init.id.clone(),
                img_path.clone(),
                None,
                None,
            )
            .unwrap();

        // Case 1: `commit_staged_if_dirty` fails AFTER unmount (`commit_cow` fails).
        backend
            .set_attachment_mount_for_test(&att_id, true, 0, false)
            .await;
        let err1 = backend
            .commit_staged_if_dirty(&att_id, "attempt-1")
            .await
            .expect_err("injected commit_cow failure must propagate");
        assert!(matches!(err1, KelsonError::ExternalTool(_)));
        let (mounted_1, _, dirty_1) = backend.attachment_mount_snapshot_for_test(&att_id).await;
        assert!(!mounted_1, "unmount succeeded before commit_cow failed");
        assert!(
            dirty_1,
            "dirty_since_commit MUST remain true after post-unmount commit_staged_if_dirty failure"
        );

        // Even after remounting (`ensure_mounted_locked`), `last_ublk_writes` must NOT hide the
        // dirty state, and `staged_diff` MUST still report the uncommitted change.
        backend.ensure_mounted_for_test(&att_id).await.unwrap();
        let (mounted_2, last_writes_2, dirty_2) =
            backend.attachment_mount_snapshot_for_test(&att_id).await;
        assert!(mounted_2);
        assert_eq!(
            last_writes_2, 0,
            "ensure_mounted_locked must not overwrite last_ublk_writes while dirty_since_commit is true"
        );
        assert!(dirty_2);

        let diff = backend.staged_diff(&att_id).await.unwrap();
        assert!(
            !diff.changes.is_empty(),
            "staged_diff must still observe uncommitted mutations after post-unmount failure"
        );

        // Retry `commit_staged_if_dirty` with commit_cow succeeding: MUST commit instead of Ok(None).
        fail_cow.store(false, Ordering::SeqCst);
        let committed = backend
            .commit_staged_if_dirty(&att_id, "retry-succeeds")
            .await
            .unwrap()
            .expect("retry commit_staged_if_dirty must commit preserved dirty mutations");
        assert!(committed.metrics.changed_files >= 1);
        let (_, _, dirty_after) = backend.attachment_mount_snapshot_for_test(&att_id).await;
        assert!(!dirty_after);

        // Case 2: `commit_staged` fails AFTER unmount (`commit_cow` fails) while `dirty_since_commit`
        // started `false` and `cur_writes == last_ublk_writes` after remount.
        std::fs::write(stage.join("src/app.txt"), b"uncommitted-edit-v2\n").unwrap();
        let mk2 = std::process::Command::new(&mke2fs)
            .args([
                "-t",
                "ext4",
                "-O",
                "^has_journal",
                "-d",
                &stage.to_string_lossy(),
                "-b",
                "4096",
                "-F",
                "--",
                &img_path.to_string_lossy(),
                "8192K",
            ])
            .output()
            .unwrap();
        assert!(mk2.status.success());

        fail_cow.store(true, Ordering::SeqCst);
        backend
            .set_attachment_mount_for_test(&att_id, true, 5, false)
            .await;
        let err2 = backend
            .commit_staged(&att_id, "explicit-commit-fails")
            .await
            .expect_err("injected commit_cow failure must propagate from commit_staged");
        assert!(matches!(err2, KelsonError::ExternalTool(_)));
        let (mounted_3, _, dirty_3) = backend.attachment_mount_snapshot_for_test(&att_id).await;
        assert!(!mounted_3);
        assert!(
            dirty_3,
            "dirty_since_commit MUST remain true after post-unmount commit_staged failure"
        );

        fail_cow.store(false, Ordering::SeqCst);
        let committed2 = backend
            .commit_staged_if_dirty(&att_id, "retry-after-commit-staged-failure")
            .await
            .unwrap()
            .expect("commit_staged_if_dirty must commit mutation after failed commit_staged");
        assert!(committed2.metrics.changed_files >= 1);
        assert_ne!(committed2.commit.id, committed.commit.id);

        vsock_srv.abort();
        ublk_srv.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn checkpoint_to_store_in_partial_state_persists_mount_partial_and_roundtrips_tristate() {
        use kelson_guest_agent::{GuestRequest, GuestResponse};
        use std::collections::VecDeque;
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;
        use tokio::sync::Semaphore;

        // 1. Direct tri-state flag encoding/decoding round-trip + legacy manifest compatibility.
        for state in [
            linux_impl::MountState::Mounted,
            linux_impl::MountState::Partial,
            linux_impl::MountState::Unmounted,
        ] {
            let (mounted, mount_partial) = state.to_checkpoint_flags();
            assert_eq!(
                linux_impl::MountState::from_checkpoint_flags(mounted, mount_partial),
                state,
                "MountState {state:?} must round-trip losslessly"
            );
        }
        assert_eq!(
            linux_impl::MountState::from_checkpoint_flags(true, false),
            linux_impl::MountState::Mounted
        );
        assert_eq!(
            linux_impl::MountState::from_checkpoint_flags(true, true),
            linux_impl::MountState::Partial
        );
        assert_eq!(
            linux_impl::MountState::from_checkpoint_flags(false, false),
            linux_impl::MountState::Unmounted
        );

        // 2. End-to-end `checkpoint_to_store` from `MountState::Partial`: persists
        //    `mounted: true, mount_partial: true, fs_quiesced: true` into ObjectStore!
        let tmp = tempfile::tempdir().unwrap();
        let vsock_path = tmp.path().join("v.sock");
        let ublk_sock = tmp.path().join("ublkd.sock");
        let api_sock = tmp.path().join("fc-api.sock");
        let vm_dir = tmp.path().join("vm-dir");
        std::fs::create_dir_all(&vm_dir).unwrap();

        let vsock_listener = UnixListener::bind(&vsock_path).unwrap();
        let vsock_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = vsock_listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut connect = String::new();
                if reader.read_line(&mut connect).await.unwrap_or(0) == 0 {
                    continue;
                }
                if w.write_all(b"OK 1\n").await.is_err() || w.flush().await.is_err() {
                    continue;
                }
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            let _req: GuestRequest = serde_json::from_str(line.trim()).unwrap();
                            let resp = GuestResponse::Ok {
                                message: "ok".to_string(),
                                dry_run: false,
                            };
                            let mut encoded = serde_json::to_string(&resp).unwrap();
                            encoded.push('\n');
                            if w.write_all(encoded.as_bytes()).await.is_err()
                                || w.flush().await.is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
        });

        // Mock Firecracker HTTP API creating real snapshot/mem files on PUT /snapshot/create.
        let api_listener = UnixListener::bind(&api_sock).unwrap();
        let api_srv = tokio::spawn(async move {
            while let Ok((mut stream, _)) = api_listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                if req_str.starts_with("PUT /snapshot/create")
                    && let Some((_, body)) = req_str.split_once("\r\n\r\n")
                    && let Ok(val) = serde_json::from_str::<serde_json::Value>(body.trim())
                {
                    if let Some(sp) = val["snapshot_path"].as_str() {
                        let _ = std::fs::write(sp, b"mock-vmstate-bytes");
                    }
                    if let Some(mp) = val["mem_file_path"].as_str() {
                        let _ = std::fs::write(mp, vec![0xABu8; 64 * 1024]);
                    }
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });

        let ublk_versions: Arc<Mutex<(String, String)>> =
            Arc::new(Mutex::new((String::new(), String::new())));
        let ublk_listener = UnixListener::bind(&ublk_sock).unwrap();
        let ublk_versions_srv = Arc::clone(&ublk_versions);
        let ublk_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = ublk_listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                let resp = match req["op"].as_str().unwrap_or("") {
                    "commit_tiered" => {
                        let slot = req["slot"].as_u64().unwrap() as usize;
                        let (src_ver, scr_ver) = ublk_versions_srv.lock().unwrap().clone();
                        let ver = if slot.is_multiple_of(2) {
                            src_ver
                        } else {
                            scr_ver
                        };
                        serde_json::json!({
                            "status": "ok",
                            "manifest_version_id": ver,
                            "dirty_chunks": 0,
                            "uploaded_bytes": 0,
                            "commit_ms": 0.1
                        })
                    }
                    _ => serde_json::json!({ "status": "ok" }),
                };
                let mut encoded = serde_json::to_string(&resp).unwrap();
                encoded.push('\n');
                let _ = w.write_all(encoded.as_bytes()).await;
            }
        });

        let client = Arc::new(crate::ublk_tiered::UblkTieredPoolClient::new(&ublk_sock));
        let ublkd = crate::ublk_tiered::UblkTieredDaemonHandle::new_for_test(
            client,
            None,
            1,
            tmp.path().join("ublkd.log"),
        );
        let free_pairs = Arc::new(Mutex::new(VecDeque::<usize>::new()));
        let sem = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        let shared = linux_impl::FcTieredShared::new_for_test_with_work_dir(
            tmp.path().to_path_buf(),
            ublkd,
            free_pairs,
            sem,
        );
        let session = linux_impl::FirecrackerTieredSession::new_for_test_with_vsock(
            shared,
            0,
            Some(permit),
            vsock_path,
            linux_impl::MountState::Partial,
        );
        session.attach_mock_fc_for_test(api_sock, vm_dir).await;
        {
            let src_ver = session
                .current_source_manifest()
                .await
                .version_id
                .as_str()
                .to_string();
            let scr_ver = session
                .current_scratch_manifest()
                .await
                .version_id
                .as_str()
                .to_string();
            *ublk_versions.lock().unwrap() = (src_ver, scr_ver);
        }

        let cp_res = session
            .checkpoint_to_store("cp-partial-roundtrip", 2000)
            .await
            .expect("checkpoint_to_store in MountState::Partial must succeed");
        assert!(cp_res.manifest.fs_quiesced);
        assert!(cp_res.manifest.mounted);
        assert!(
            cp_res.manifest.mount_partial,
            "checkpoint_to_store from MountState::Partial must persist mount_partial=true"
        );
        assert_eq!(
            linux_impl::MountState::from_checkpoint_flags(
                cp_res.manifest.mounted,
                cp_res.manifest.mount_partial,
            ),
            linux_impl::MountState::Partial,
            "resuming from Partial checkpoint must restore MountState::Partial (not Mounted)"
        );

        session.release().await.unwrap();
        vsock_srv.abort();
        api_srv.abort();
        ublk_srv.abort();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn build_guest_ca_install_script_propagates_base64_and_empty_env_failures_under_posix_sh() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let ca_dir = tmp.path().join("ca-dir");
        let ca_bundle = ca_dir.join("egress-ca-bundle.pem");

        // Adapt only the root-owned `/run/kelson` target paths to our tempdir so we test the
        // exact POSIX `set -e` control flow of `build_guest_ca_install_script()` via `/bin/sh`.
        let raw_script = linux_impl::build_guest_ca_install_script();
        assert!(
            raw_script.contains("base64 -d && printf '\\n') > \"$tmp\";"),
            "subshell must terminate with `;` and chain `base64 -d && printf`: {raw_script}"
        );
        assert!(
            raw_script.contains("[ -s \"$tmp\" ];"),
            "script must verify non-empty $tmp before install: {raw_script}"
        );
        let test_script = raw_script
            .replace(
                "/run/kelson/egress-ca-bundle.pem",
                &ca_bundle.to_string_lossy(),
            )
            .replace("/run/kelson", &ca_dir.to_string_lossy());

        // Helper to build a controlled PATH containing real basic utilities + no-op `chown` shim.
        let make_bin_dir = |name: &str, base64_mode: &str| -> PathBuf {
            let bin = tmp.path().join(name);
            std::fs::create_dir_all(&bin).unwrap();
            for tool in ["mkdir", "chmod", "rm", "mv", "cat", "mktemp"] {
                let real = ["/usr/bin", "/bin"]
                    .iter()
                    .map(|d| Path::new(d).join(tool))
                    .find(|p| p.exists())
                    .unwrap_or_else(|| panic!("missing host tool {tool}"));
                std::os::unix::fs::symlink(real, bin.join(tool)).unwrap();
            }
            let chown_shim = bin.join("chown");
            std::fs::write(&chown_shim, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&chown_shim, std::fs::Permissions::from_mode(0o755)).unwrap();

            match base64_mode {
                "missing" => {}
                "failing" => {
                    let b64 = bin.join("base64");
                    std::fs::write(&b64, "#!/bin/sh\nexit 1\n").unwrap();
                    std::fs::set_permissions(&b64, std::fs::Permissions::from_mode(0o755)).unwrap();
                }
                "real" => {
                    let real_b64 = ["/usr/bin/base64", "/bin/base64"]
                        .iter()
                        .map(Path::new)
                        .find(|p| p.exists())
                        .expect("missing host base64");
                    std::os::unix::fs::symlink(real_b64, bin.join("base64")).unwrap();
                }
                other => panic!("unknown mode {other}"),
            }
            bin
        };

        let pem = "-----BEGIN CERTIFICATE-----\nMIIFAKECERTDATA\n-----END CERTIFICATE-----\n";
        let pem_b64 = BASE64.encode(pem.as_bytes());

        // 1. Missing `base64` binary MUST fail non-zero (NOT masked to 0) and leave no bundle.
        let bin_missing = make_bin_dir("bin-missing", "missing");
        let out_missing = std::process::Command::new("/bin/sh")
            .args(["-c", &test_script])
            .env("PATH", &bin_missing)
            .env("KELSON_EGRESS_CA_B64", &pem_b64)
            .output()
            .unwrap();
        assert!(
            !out_missing.status.success(),
            "missing base64 MUST exit non-zero under /bin/sh set -e"
        );
        assert!(
            !ca_bundle.exists(),
            "failed install must not create CA bundle"
        );

        // 2. Failing `base64 -d` MUST fail non-zero and clean up temp file via EXIT trap.
        let bin_failing = make_bin_dir("bin-failing", "failing");
        let out_failing = std::process::Command::new("/bin/sh")
            .args(["-c", &test_script])
            .env("PATH", &bin_failing)
            .env("KELSON_EGRESS_CA_B64", &pem_b64)
            .output()
            .unwrap();
        assert!(
            !out_failing.status.success(),
            "failing base64 -d MUST exit non-zero under /bin/sh set -e"
        );
        assert!(!ca_bundle.exists());
        let leftovers: Vec<_> = std::fs::read_dir(&ca_dir).unwrap().flatten().collect();
        assert!(
            leftovers.is_empty(),
            "EXIT trap must clean up temp CA file on failure: {leftovers:?}"
        );

        // 3. Empty `KELSON_EGRESS_CA_B64` MUST fail non-zero.
        let bin_real = make_bin_dir("bin-real", "real");
        let out_empty = std::process::Command::new("/bin/sh")
            .args(["-c", &test_script])
            .env("PATH", &bin_real)
            .env("KELSON_EGRESS_CA_B64", "")
            .output()
            .unwrap();
        assert!(
            !out_empty.status.success(),
            "empty KELSON_EGRESS_CA_B64 MUST exit non-zero"
        );
        assert!(!ca_bundle.exists());

        // 4. Valid `base64` + valid PEM succeeds and installs decoded CA PEM.
        let out_ok = std::process::Command::new("/bin/sh")
            .args(["-c", &test_script])
            .env("PATH", &bin_real)
            .env("KELSON_EGRESS_CA_B64", &pem_b64)
            .output()
            .unwrap();
        assert!(
            out_ok.status.success(),
            "valid CA install must succeed: stderr={}",
            String::from_utf8_lossy(&out_ok.stderr)
        );
        let installed = std::fs::read_to_string(&ca_bundle).unwrap();
        assert!(
            installed.contains("MIIFAKECERTDATA"),
            "installed bundle must contain decoded MITM CA PEM"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn unmount_transient_flush_failure_records_unmounted_and_retries_flush_without_re_handoff()
     {
        use crate::ComputeBackend;
        use kelson_core::{AttachmentId, BranchName, InMemoryObjectStore, KelsonError};
        use kelson_fs::{WorkspaceStore, locate_tool};
        use kelson_guest_agent::{GuestRequest, GuestResponse};
        use kelson_tx::TxStore;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };

        let tmp = tempfile::tempdir().unwrap();
        let work_dir = tmp.path().join("fc-work");
        std::fs::create_dir_all(&work_dir).unwrap();
        let vsock_path = work_dir.join("test-vsock.sock");
        let ublk_sock = work_dir.join("ublkd.sock");
        let img_path = tmp.path().join("att.ext4");

        let stage = tmp.path().join("stage");
        std::fs::create_dir_all(stage.join("src")).unwrap();
        std::fs::write(stage.join("src/app.txt"), b"pending-flush-edit\n").unwrap();
        let mk = std::process::Command::new(&mke2fs)
            .args([
                "-t",
                "ext4",
                "-O",
                "^has_journal",
                "-d",
                &stage.to_string_lossy(),
                "-b",
                "4096",
                "-F",
                "--",
                &img_path.to_string_lossy(),
                "8192K",
            ])
            .output()
            .unwrap();
        assert!(mk.status.success(), "mke2fs failed");

        // Stateful mock guest agent: mirrors real `ensure_separate_mount("/workspace")` so a
        // duplicate `Handoff` or `SyncWorkspace` while unmounted FAILS non-zero!
        let guest_mounted = Arc::new(AtomicBool::new(true));
        let handoff_calls = Arc::new(AtomicUsize::new(0));
        let guest_mounted_srv = Arc::clone(&guest_mounted);
        let handoff_calls_srv = Arc::clone(&handoff_calls);
        let vsock_listener = UnixListener::bind(&vsock_path).unwrap();
        let vsock_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = vsock_listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut connect = String::new();
                if reader.read_line(&mut connect).await.unwrap_or(0) == 0 {
                    continue;
                }
                if w.write_all(b"OK 1\n").await.is_err() || w.flush().await.is_err() {
                    continue;
                }
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            let req: GuestRequest = serde_json::from_str(line.trim()).unwrap();
                            let resp = match req {
                                GuestRequest::Handoff { .. } => {
                                    handoff_calls_srv.fetch_add(1, Ordering::SeqCst);
                                    if guest_mounted_srv.swap(false, Ordering::SeqCst) {
                                        GuestResponse::ExecOutput {
                                            exit_code: 0,
                                            stdout: String::new(),
                                            stderr: String::new(),
                                        }
                                    } else {
                                        GuestResponse::ExecOutput {
                                            exit_code: 1,
                                            stdout: String::new(),
                                            stderr: "mount point /workspace is not mounted on a separate device".to_string(),
                                        }
                                    }
                                }
                                GuestRequest::SyncWorkspace { .. } => {
                                    if guest_mounted_srv.load(Ordering::SeqCst) {
                                        GuestResponse::ExecOutput {
                                            exit_code: 0,
                                            stdout: String::new(),
                                            stderr: String::new(),
                                        }
                                    } else {
                                        GuestResponse::ExecOutput {
                                            exit_code: 1,
                                            stdout: String::new(),
                                            stderr: "mount point /workspace is not mounted on a separate device".to_string(),
                                        }
                                    }
                                }
                                GuestRequest::PrepareWorkspace { .. } => {
                                    guest_mounted_srv.store(true, Ordering::SeqCst);
                                    GuestResponse::ExecOutput {
                                        exit_code: 0,
                                        stdout: String::new(),
                                        stderr: String::new(),
                                    }
                                }
                                _ => GuestResponse::ExecOutput {
                                    exit_code: 0,
                                    stdout: String::new(),
                                    stderr: String::new(),
                                },
                            };
                            let mut encoded = serde_json::to_string(&resp).unwrap();
                            encoded.push('\n');
                            if w.write_all(encoded.as_bytes()).await.is_err()
                                || w.flush().await.is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
        });

        // Mock ublkd server where `flush` transiently fails while `fail_flush` is true.
        let fail_flush = Arc::new(AtomicBool::new(true));
        let flush_ok_count = Arc::new(AtomicUsize::new(0));
        let fail_flush_srv = Arc::clone(&fail_flush);
        let flush_ok_srv = Arc::clone(&flush_ok_count);
        let ublk_listener = UnixListener::bind(&ublk_sock).unwrap();
        let ublk_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = ublk_listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                let resp = match req["op"].as_str().unwrap_or("") {
                    "stats" => serde_json::json!({
                        "status": "ok",
                        "stats": { "writes": 5 }
                    }),
                    "flush" => {
                        if fail_flush_srv.load(Ordering::SeqCst) {
                            serde_json::json!({
                                "status": "error",
                                "message": "injected transient ublk flush failure"
                            })
                        } else {
                            flush_ok_srv.fetch_add(1, Ordering::SeqCst);
                            serde_json::json!({ "status": "ok" })
                        }
                    }
                    "commit_cow" => serde_json::json!({ "status": "ok", "h2_ms": 0.1 }),
                    _ => serde_json::json!({ "status": "ok" }),
                };
                let mut encoded = serde_json::to_string(&resp).unwrap();
                encoded.push('\n');
                let _ = w.write_all(encoded.as_bytes()).await;
            }
        });

        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());

        let backend = linux_impl::FirecrackerComputeBackend::new_for_test(
            ws_store.clone(),
            tx_store,
            work_dir,
            ublk_sock,
        );
        let att_id = AttachmentId::generate();
        backend
            .insert_active_for_test(
                att_id.clone(),
                ws.clone(),
                main.clone(),
                init.id.clone(),
                img_path,
                None,
                None,
            )
            .unwrap();
        backend
            .set_attachment_mount_for_test(&att_id, true, 0, false)
            .await;

        // 1. `staged_diff` runs guest `Handoff` (succeeds, unmounting `/workspace`), then hits
        //    injected `pool.flush` failure. State MUST immediately record `mounted == false` and
        //    `needs_flush == true`.
        let err1 = backend
            .staged_diff(&att_id)
            .await
            .expect_err("transient ublk flush error must propagate");
        assert!(matches!(err1, KelsonError::ExternalTool(_)));
        assert_eq!(handoff_calls.load(Ordering::SeqCst), 1);
        assert!(!guest_mounted.load(Ordering::SeqCst));
        let (mounted_1, _, dirty_1) = backend.attachment_mount_snapshot_for_test(&att_id).await;
        assert!(
            !mounted_1,
            "st.mounted MUST be false immediately after guest Handoff returns 0"
        );
        assert!(dirty_1);
        assert!(
            backend.attachment_needs_flush_for_test(&att_id).await,
            "st.needs_flush MUST be true after transient ublk flush failure"
        );

        // 2. Retrying `staged_diff` while `flush` still fails MUST retry `flush` (refusing to read
        //    unflushed `att.img_path`) WITHOUT calling guest `Handoff` or `SyncWorkspace` again.
        let err2 = backend
            .staged_diff(&att_id)
            .await
            .expect_err("staged_diff retry must not read unflushed img_path while flush fails");
        assert!(matches!(err2, KelsonError::ExternalTool(_)));
        assert_eq!(
            handoff_calls.load(Ordering::SeqCst),
            1,
            "retry after flush failure must NOT re-send guest Handoff"
        );

        // 3. Once `ublkd` recovers, `staged_diff` flushes cleanly and reads the ext4 diff without
        //    re-entering guest `Handoff`.
        fail_flush.store(false, Ordering::SeqCst);
        let diff = backend
            .staged_diff(&att_id)
            .await
            .expect("staged_diff retry must flush and succeed once ublk recovers");
        assert!(!diff.changes.is_empty());
        assert_eq!(handoff_calls.load(Ordering::SeqCst), 1);
        assert_eq!(flush_ok_count.load(Ordering::SeqCst), 1);
        assert!(!backend.attachment_needs_flush_for_test(&att_id).await);

        // 4. Remount via `ensure_mounted_for_test`, inject flush failure during
        //    `commit_staged_if_dirty`, verify `ensure_mounted_for_test` remounts (instead of
        //    seeing stale `mounted == true`), then hit flush failure again and verify
        //    `commit_staged_if_dirty` retry flushes and commits cleanly without re-calling Handoff.
        backend.ensure_mounted_for_test(&att_id).await.unwrap();
        assert!(guest_mounted.load(Ordering::SeqCst));
        fail_flush.store(true, Ordering::SeqCst);
        let err3 = backend
            .commit_staged_if_dirty(&att_id, "flush-fail-1")
            .await
            .expect_err("transient flush error in commit_staged_if_dirty must propagate");
        assert!(matches!(err3, KelsonError::ExternalTool(_)));
        assert_eq!(handoff_calls.load(Ordering::SeqCst), 2);
        assert!(!guest_mounted.load(Ordering::SeqCst));
        assert!(backend.attachment_needs_flush_for_test(&att_id).await);

        // Remounting after flush failure MUST actually run `PrepareWorkspace`!
        backend.ensure_mounted_for_test(&att_id).await.unwrap();
        assert!(
            guest_mounted.load(Ordering::SeqCst),
            "ensure_mounted_locked must remount /dev/vdb when mounted==false after flush error"
        );
        assert!(!backend.attachment_needs_flush_for_test(&att_id).await);

        // Unmount + flush failure again, then recover and retry `commit_staged_if_dirty`.
        let err4 = backend
            .commit_staged_if_dirty(&att_id, "flush-fail-2")
            .await
            .expect_err("second transient flush failure must propagate");
        assert!(matches!(err4, KelsonError::ExternalTool(_)));
        assert_eq!(handoff_calls.load(Ordering::SeqCst), 3);
        assert!(backend.attachment_needs_flush_for_test(&att_id).await);

        fail_flush.store(false, Ordering::SeqCst);
        let committed = backend
            .commit_staged_if_dirty(&att_id, "retry-flush-succeeds")
            .await
            .expect("commit_staged_if_dirty retry must flush and commit cleanly")
            .expect("expected dirty commit");
        assert!(committed.metrics.changed_files >= 1);
        assert_eq!(
            handoff_calls.load(Ordering::SeqCst),
            3,
            "commit_staged_if_dirty retry must flush without re-invoking guest Handoff"
        );
        assert_eq!(flush_ok_count.load(Ordering::SeqCst), 2);
        assert!(!backend.attachment_needs_flush_for_test(&att_id).await);

        vsock_srv.abort();
        ublk_srv.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn discard_staged_post_unmount_failure_preserves_dirty_since_commit() {
        use crate::ComputeBackend;
        use kelson_core::{AttachmentId, BranchName, InMemoryObjectStore, KelsonError};
        use kelson_fs::{WorkspaceStore, locate_tool};
        use kelson_guest_agent::{GuestRequest, GuestResponse};
        use kelson_tx::TxStore;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };

        let tmp = tempfile::tempdir().unwrap();
        let work_dir = tmp.path().join("fc-work");
        std::fs::create_dir_all(&work_dir).unwrap();
        let vsock_path = work_dir.join("test-vsock.sock");
        let ublk_sock = work_dir.join("ublkd.sock");
        let img_path = tmp.path().join("att.ext4");

        let stage = tmp.path().join("stage");
        std::fs::create_dir_all(stage.join("src")).unwrap();
        std::fs::write(stage.join("src/app.txt"), b"uncommitted-discard-fail\n").unwrap();
        let mk = std::process::Command::new(&mke2fs)
            .args([
                "-t",
                "ext4",
                "-O",
                "^has_journal",
                "-d",
                &stage.to_string_lossy(),
                "-b",
                "4096",
                "-F",
                "--",
                &img_path.to_string_lossy(),
                "8192K",
            ])
            .output()
            .unwrap();
        assert!(mk.status.success(), "mke2fs failed");

        let vsock_listener = UnixListener::bind(&vsock_path).unwrap();
        let vsock_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = vsock_listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut connect = String::new();
                if reader.read_line(&mut connect).await.unwrap_or(0) == 0 {
                    continue;
                }
                if w.write_all(b"OK 1\n").await.is_err() || w.flush().await.is_err() {
                    continue;
                }
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            let _req: GuestRequest = serde_json::from_str(line.trim()).unwrap();
                            let resp = GuestResponse::ExecOutput {
                                exit_code: 0,
                                stdout: String::new(),
                                stderr: String::new(),
                            };
                            let mut encoded = serde_json::to_string(&resp).unwrap();
                            encoded.push('\n');
                            if w.write_all(encoded.as_bytes()).await.is_err()
                                || w.flush().await.is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
        });

        let fail_unbind = Arc::new(AtomicBool::new(true));
        let fail_unbind_srv = Arc::clone(&fail_unbind);
        let ublk_listener = UnixListener::bind(&ublk_sock).unwrap();
        let ublk_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = ublk_listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                let resp = match req["op"].as_str().unwrap_or("") {
                    "stats" => serde_json::json!({
                        "status": "ok",
                        "stats": { "writes": 5 }
                    }),
                    "unbind" => {
                        if fail_unbind_srv.load(Ordering::SeqCst) {
                            serde_json::json!({
                                "status": "error",
                                "message": "injected post-unmount unbind failure"
                            })
                        } else {
                            serde_json::json!({ "status": "ok" })
                        }
                    }
                    "commit_cow" => serde_json::json!({ "status": "ok", "h2_ms": 0.1 }),
                    _ => serde_json::json!({ "status": "ok" }),
                };
                let mut encoded = serde_json::to_string(&resp).unwrap();
                encoded.push('\n');
                let _ = w.write_all(encoded.as_bytes()).await;
            }
        });

        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ws_store = WorkspaceStore::new(obj_store);
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());

        let backend = linux_impl::FirecrackerComputeBackend::new_for_test(
            ws_store.clone(),
            tx_store,
            work_dir,
            ublk_sock,
        );
        let att_id = AttachmentId::generate();
        backend
            .insert_active_for_test(att_id.clone(), ws, main, init.id, img_path, None, None)
            .unwrap();
        backend
            .set_attachment_mount_for_test(&att_id, true, 0, false)
            .await;

        // `discard_staged` unmounts `/workspace`, then fails in `invalidate_and_unbind`.
        // `st.dirty_since_commit` MUST be `true` so the uncommitted mutations in `att.img_path`
        // are NEVER silently hidden from `staged_diff`, `ensure_mounted_locked`, or
        // `commit_staged_if_dirty`!
        let err = backend
            .discard_staged(&att_id)
            .await
            .expect_err("injected invalidate_and_unbind failure must propagate");
        assert!(matches!(err, KelsonError::ExternalTool(_)));
        let (mounted_after, last_writes_after, dirty_after) =
            backend.attachment_mount_snapshot_for_test(&att_id).await;
        assert!(
            !mounted_after,
            "guest unmount completed before unbind failed"
        );
        assert_eq!(last_writes_after, 0);
        assert!(
            dirty_after,
            "discard_staged MUST set dirty_since_commit = true before unmount_keep_vm_alive_locked"
        );

        // `staged_diff` while still unmounted MUST observe the uncommitted change.
        let diff = backend.staged_diff(&att_id).await.unwrap();
        assert!(
            !diff.changes.is_empty(),
            "staged_diff must not return empty after post-unmount discard_staged failure"
        );

        // Remounting MUST NOT overwrite `last_ublk_writes = 5` while `dirty_since_commit == true`.
        backend.ensure_mounted_for_test(&att_id).await.unwrap();
        let (mounted_remount, last_writes_remount, dirty_remount) =
            backend.attachment_mount_snapshot_for_test(&att_id).await;
        assert!(mounted_remount);
        assert_eq!(
            last_writes_remount, 0,
            "ensure_mounted_locked must preserve last_ublk_writes when dirty_since_commit is true"
        );
        assert!(dirty_remount);

        // `commit_staged_if_dirty` MUST commit the preserved uncommitted mutation instead of Ok(None).
        let committed = backend
            .commit_staged_if_dirty(&att_id, "recover-after-failed-discard")
            .await
            .unwrap()
            .expect(
                "commit_staged_if_dirty must commit mutations left behind by failed discard_staged",
            );
        assert!(committed.metrics.changed_files >= 1);

        vsock_srv.abort();
        ublk_srv.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn ensure_mounted_locked_records_mounted_before_slot_writes_error() {
        use crate::ComputeBackend;
        use kelson_core::{AttachmentId, BranchName, InMemoryObjectStore, KelsonError};
        use kelson_fs::{WorkspaceStore, locate_tool};
        use kelson_guest_agent::{GuestRequest, GuestResponse};
        use kelson_tx::TxStore;
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        };
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };

        let tmp = tempfile::tempdir().unwrap();
        let work_dir = tmp.path().join("fc-work");
        std::fs::create_dir_all(&work_dir).unwrap();
        let vsock_path = work_dir.join("test-vsock.sock");
        let ublk_sock = work_dir.join("ublkd.sock");
        let img_path = tmp.path().join("att.ext4");

        let stage = tmp.path().join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        let mk = std::process::Command::new(&mke2fs)
            .args([
                "-t",
                "ext4",
                "-O",
                "^has_journal",
                "-d",
                &stage.to_string_lossy(),
                "-b",
                "4096",
                "-F",
                "--",
                &img_path.to_string_lossy(),
                "8192K",
            ])
            .output()
            .unwrap();
        assert!(mk.status.success(), "mke2fs failed");

        let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let guest_mounted = Arc::new(AtomicBool::new(false));
        let events_vsock = Arc::clone(&events);
        let guest_mounted_srv = Arc::clone(&guest_mounted);

        let vsock_listener = UnixListener::bind(&vsock_path).unwrap();
        let vsock_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = vsock_listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut connect = String::new();
                if reader.read_line(&mut connect).await.unwrap_or(0) == 0 {
                    continue;
                }
                if w.write_all(b"OK 1\n").await.is_err() || w.flush().await.is_err() {
                    continue;
                }
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            let req: GuestRequest = serde_json::from_str(line.trim()).unwrap();
                            match req {
                                GuestRequest::PrepareWorkspace { .. } => {
                                    guest_mounted_srv.store(true, Ordering::SeqCst);
                                    events_vsock.lock().unwrap().push("prepare");
                                }
                                GuestRequest::Handoff { .. } => {
                                    guest_mounted_srv.store(false, Ordering::SeqCst);
                                    events_vsock.lock().unwrap().push("handoff");
                                }
                                _ => {}
                            }
                            let resp = GuestResponse::ExecOutput {
                                exit_code: 0,
                                stdout: String::new(),
                                stderr: String::new(),
                            };
                            let mut encoded = serde_json::to_string(&resp).unwrap();
                            encoded.push('\n');
                            if w.write_all(encoded.as_bytes()).await.is_err()
                                || w.flush().await.is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
        });

        let fail_stats = Arc::new(AtomicBool::new(true));
        let fail_stats_srv = Arc::clone(&fail_stats);
        let events_ublk = Arc::clone(&events);
        let ublk_listener = UnixListener::bind(&ublk_sock).unwrap();
        let ublk_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = ublk_listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                let resp = match req["op"].as_str().unwrap_or("") {
                    "stats" => {
                        if fail_stats_srv.load(Ordering::SeqCst) {
                            serde_json::json!({
                                "status": "error",
                                "message": "injected transient ublkd stats error"
                            })
                        } else {
                            serde_json::json!({
                                "status": "ok",
                                "stats": { "writes": 7 }
                            })
                        }
                    }
                    "unbind" => {
                        events_ublk.lock().unwrap().push("unbind");
                        serde_json::json!({
                            "status": "error",
                            "message": "stop after verifying handoff preceded unbind"
                        })
                    }
                    _ => serde_json::json!({ "status": "ok" }),
                };
                let mut encoded = serde_json::to_string(&resp).unwrap();
                encoded.push('\n');
                let _ = w.write_all(encoded.as_bytes()).await;
            }
        });

        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let init = ws_store.create_workspace(None).unwrap();
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = linux_impl::FirecrackerComputeBackend::new_for_test(
            ws_store, tx_store, work_dir, ublk_sock,
        );
        let att_id = AttachmentId::generate();
        backend
            .insert_active_for_test(
                att_id.clone(),
                init.workspace_id,
                BranchName::main_branch(),
                init.id,
                img_path,
                None,
                None,
            )
            .unwrap();
        backend
            .set_attachment_mount_for_test(&att_id, false, 0, false)
            .await;

        // `PrepareWorkspace` mounts `/dev/vdb` RW in guest, then `slot_writes` fails.
        // Host MUST already record `st.mounted == true` and `st.needs_flush == false`!
        let err = backend
            .ensure_mounted_for_test(&att_id)
            .await
            .expect_err("transient slot_writes error must propagate");
        assert!(matches!(err, KelsonError::ExternalTool(_)));
        assert!(guest_mounted.load(Ordering::SeqCst));
        let (mounted_after, last_writes_after, dirty_after) =
            backend.attachment_mount_snapshot_for_test(&att_id).await;
        assert!(
            mounted_after,
            "st.mounted MUST be true immediately after PrepareWorkspace returns 0 (before slot_writes)"
        );
        assert!(!backend.attachment_needs_flush_for_test(&att_id).await);
        assert_eq!(last_writes_after, 0);
        assert!(!dirty_after);

        // Subsequent `discard_staged` MUST unmount the guest (`Handoff`) BEFORE calling `unbind`!
        let _ = backend.discard_staged(&att_id).await;
        assert!(!guest_mounted.load(Ordering::SeqCst));
        assert_eq!(
            *events.lock().unwrap(),
            vec!["prepare", "handoff", "unbind"],
            "discard_staged must run guest Handoff before unbind after ensure_mounted slot_writes error"
        );

        vsock_srv.abort();
        ublk_srv.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tiered_session_marks_partial_before_vsock_await_on_cancellation_and_error() {
        use kelson_core::KelsonError;
        use kelson_guest_agent::{GuestRequest, GuestResponse};
        use std::collections::VecDeque;
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;
        use tokio::sync::{Notify, Semaphore};

        let tmp = tempfile::tempdir().unwrap();
        let vsock_path = tmp.path().join("tiered-cancel-vsock.sock");
        let ublk_sock = tmp.path().join("tiered-cancel-ublk.sock");

        let reached_await = Arc::new(Notify::new());
        let mode = Arc::new(AtomicUsize::new(0)); // 0 = stall, 1 = error, 2 = ok
        let reached_srv = Arc::clone(&reached_await);
        let mode_srv = Arc::clone(&mode);

        let vsock_listener = UnixListener::bind(&vsock_path).unwrap();
        let vsock_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = vsock_listener.accept().await {
                let reached_c = Arc::clone(&reached_srv);
                let mode_c = Arc::clone(&mode_srv);
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut reader = BufReader::new(r);
                    let mut connect = String::new();
                    if reader.read_line(&mut connect).await.unwrap_or(0) == 0 {
                        return;
                    }
                    if w.write_all(b"OK 1\n").await.is_err() || w.flush().await.is_err() {
                        return;
                    }
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                let _req: GuestRequest = serde_json::from_str(line.trim()).unwrap();
                                match mode_c.load(Ordering::SeqCst) {
                                    0 => {
                                        // Signal that guest received request, then stall until cancelled.
                                        reached_c.notify_one();
                                        let mut drain = String::new();
                                        let _ = reader.read_line(&mut drain).await;
                                        break;
                                    }
                                    1 => {
                                        let resp = GuestResponse::Error {
                                            message: "injected PrepareDualWorkspace error"
                                                .to_string(),
                                        };
                                        let mut enc = serde_json::to_string(&resp).unwrap();
                                        enc.push('\n');
                                        if w.write_all(enc.as_bytes()).await.is_err()
                                            || w.flush().await.is_err()
                                        {
                                            break;
                                        }
                                    }
                                    _ => {
                                        let resp = GuestResponse::Ok {
                                            message: "ok".to_string(),
                                            dry_run: false,
                                        };
                                        let mut enc = serde_json::to_string(&resp).unwrap();
                                        enc.push('\n');
                                        if w.write_all(enc.as_bytes()).await.is_err()
                                            || w.flush().await.is_err()
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                });
            }
        });

        let ublk_versions = Arc::new(Mutex::new((String::new(), String::new())));
        let ublk_versions_srv = Arc::clone(&ublk_versions);
        let ublk_listener = UnixListener::bind(&ublk_sock).unwrap();
        let ublk_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = ublk_listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                let slot = req["slot"].as_u64().unwrap_or(0) as usize;
                let (src_v, scr_v) = ublk_versions_srv.lock().unwrap().clone();
                let ver = if slot.is_multiple_of(2) { src_v } else { scr_v };
                let resp = serde_json::json!({
                    "status": "ok",
                    "manifest_version_id": ver,
                    "dirty_chunks": 0,
                    "uploaded_bytes": 0,
                    "commit_ms": 0.1
                });
                let mut enc = serde_json::to_string(&resp).unwrap();
                enc.push('\n');
                let _ = w.write_all(enc.as_bytes()).await;
            }
        });

        let client = Arc::new(crate::ublk_tiered::UblkTieredPoolClient::new(&ublk_sock));
        let ublkd = crate::ublk_tiered::UblkTieredDaemonHandle::new_for_test(
            client,
            None,
            1,
            tmp.path().join("ublkd.log"),
        );
        let free_pairs = Arc::new(Mutex::new(VecDeque::<usize>::new()));
        let sem = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        let shared = linux_impl::FcTieredShared::new_for_test_with_work_dir(
            tmp.path().to_path_buf(),
            ublkd,
            free_pairs,
            sem,
        );
        let session = linux_impl::FirecrackerTieredSession::new_for_test_with_vsock(
            shared,
            0,
            Some(permit),
            vsock_path,
            linux_impl::MountState::Unmounted,
        );
        {
            let src_ver = session
                .current_source_manifest()
                .await
                .version_id
                .as_str()
                .to_string();
            let scr_ver = session
                .current_scratch_manifest()
                .await
                .version_id
                .as_str()
                .to_string();
            *ublk_versions.lock().unwrap() = (src_ver, scr_ver);
        }

        // Case A1: Cancelling `ensure_mounted_locked` mid-`.await` from `MountState::Unmounted`
        // MUST leave `MountState::Partial` (never stale `Unmounted`).
        mode.store(0, Ordering::SeqCst);
        tokio::select! {
            _ = session.ensure_mounted_for_test() => panic!("mock vsock should stall"),
            _ = reached_await.notified() => {}
        }
        assert_eq!(
            session.mount_state_for_test().await,
            linux_impl::MountState::Partial,
            "cancelling ensure_mounted_locked mid-vsock await must leave MountState::Partial"
        );

        // Case A2: Returning `GuestResponse::Error` from `ensure_mounted_locked` starting from
        // `Unmounted` also leaves `MountState::Partial`.
        mode.store(2, Ordering::SeqCst);
        session.commit_and_handoff(false).await.unwrap();
        assert_eq!(
            session.mount_state_for_test().await,
            linux_impl::MountState::Unmounted
        );
        mode.store(1, Ordering::SeqCst);
        let err = session
            .ensure_mounted_for_test()
            .await
            .expect_err("PrepareDualWorkspace error must propagate");
        assert!(matches!(err, KelsonError::ExternalTool(_)));
        assert_eq!(
            session.mount_state_for_test().await,
            linux_impl::MountState::Partial,
            "failed PrepareDualWorkspace from Unmounted must leave MountState::Partial"
        );

        // Transition cleanly to Mounted.
        mode.store(2, Ordering::SeqCst);
        session.ensure_mounted_for_test().await.unwrap();
        assert_eq!(
            session.mount_state_for_test().await,
            linux_impl::MountState::Mounted
        );

        // Case B: Cancelling `commit_and_handoff` mid-`.await` from `MountState::Mounted`
        // MUST leave `MountState::Partial` (never stale `Mounted`).
        mode.store(0, Ordering::SeqCst);
        tokio::select! {
            _ = session.commit_and_handoff(false) => panic!("mock vsock should stall"),
            _ = reached_await.notified() => {}
        }
        assert_eq!(
            session.mount_state_for_test().await,
            linux_impl::MountState::Partial,
            "cancelling commit_and_handoff mid-vsock await must leave MountState::Partial"
        );

        // Retry from `Partial` succeeds cleanly to `Unmounted`.
        mode.store(2, Ordering::SeqCst);
        session.commit_and_handoff(true).await.unwrap();
        assert_eq!(
            session.mount_state_for_test().await,
            linux_impl::MountState::Unmounted
        );

        vsock_srv.abort();
        ublk_srv.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn commit_staged_and_if_dirty_preserve_base_version_sync_on_slot_writes_error() {
        use crate::ComputeBackend;
        use kelson_core::{AttachmentId, BranchName, InMemoryObjectStore, KelsonError};
        use kelson_fs::{WorkspaceStore, locate_tool};
        use kelson_guest_agent::{GuestRequest, GuestResponse};
        use kelson_tx::TxStore;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };

        let tmp = tempfile::tempdir().unwrap();
        let work_dir = tmp.path().join("fc-work");
        std::fs::create_dir_all(&work_dir).unwrap();
        let vsock_path = work_dir.join("test-vsock.sock");
        let ublk_sock = work_dir.join("ublkd.sock");
        let img_path = tmp.path().join("att.ext4");

        let stage = tmp.path().join("stage");
        std::fs::create_dir_all(stage.join("src")).unwrap();
        let rebuild_img = |content: &[u8]| {
            std::fs::write(stage.join("src/file.txt"), content).unwrap();
            let mk = std::process::Command::new(&mke2fs)
                .args([
                    "-t",
                    "ext4",
                    "-O",
                    "^has_journal",
                    "-d",
                    &stage.to_string_lossy(),
                    "-b",
                    "4096",
                    "-F",
                    "--",
                    &img_path.to_string_lossy(),
                    "8192K",
                ])
                .output()
                .unwrap();
            assert!(mk.status.success(), "mke2fs failed");
        };
        rebuild_img(b"v1-content\n");

        let vsock_listener = UnixListener::bind(&vsock_path).unwrap();
        let vsock_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = vsock_listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut connect = String::new();
                if reader.read_line(&mut connect).await.unwrap_or(0) == 0 {
                    continue;
                }
                if w.write_all(b"OK 1\n").await.is_err() || w.flush().await.is_err() {
                    continue;
                }
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            let _req: GuestRequest = serde_json::from_str(line.trim()).unwrap();
                            let resp = GuestResponse::ExecOutput {
                                exit_code: 0,
                                stdout: String::new(),
                                stderr: String::new(),
                            };
                            let mut enc = serde_json::to_string(&resp).unwrap();
                            enc.push('\n');
                            if w.write_all(enc.as_bytes()).await.is_err()
                                || w.flush().await.is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
        });

        // `fail_on_stats_call == 0`: never fail; `== N > 0`: fail when stats call counter == N.
        let stats_calls = Arc::new(AtomicUsize::new(0));
        let fail_on_stats_call = Arc::new(AtomicUsize::new(1));
        let stats_calls_srv = Arc::clone(&stats_calls);
        let fail_on_srv = Arc::clone(&fail_on_stats_call);
        let ublk_listener = UnixListener::bind(&ublk_sock).unwrap();
        let ublk_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = ublk_listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                let resp = match req["op"].as_str().unwrap_or("") {
                    "stats" => {
                        let n = stats_calls_srv.fetch_add(1, Ordering::SeqCst) + 1;
                        let target = fail_on_srv.load(Ordering::SeqCst);
                        if target != 0 && n == target {
                            serde_json::json!({
                                "status": "error",
                                "message": "injected transient ublkd stats error"
                            })
                        } else {
                            serde_json::json!({
                                "status": "ok",
                                "stats": { "writes": 10 }
                            })
                        }
                    }
                    "commit_cow" => serde_json::json!({ "status": "ok", "h2_ms": 0.1 }),
                    _ => serde_json::json!({ "status": "ok" }),
                };
                let mut enc = serde_json::to_string(&resp).unwrap();
                enc.push('\n');
                let _ = w.write_all(enc.as_bytes()).await;
            }
        });

        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = linux_impl::FirecrackerComputeBackend::new_for_test(
            ws_store.clone(),
            tx_store,
            work_dir,
            ublk_sock,
        );
        let att_id = AttachmentId::generate();
        backend
            .insert_active_for_test(
                att_id.clone(),
                ws.clone(),
                main.clone(),
                init.id.clone(),
                img_path.clone(),
                None,
                None,
            )
            .unwrap();
        backend
            .set_attachment_mount_for_test(&att_id, true, 0, false)
            .await;

        // Case 1: `commit_staged` hits `slot_writes` error (stats call #1).
        // Because `slot_writes` runs BEFORE `tx.commit`, `WorkspaceStore` and `st.base_version`
        // MUST both remain at `init.id` (no permanent CAS divergence)!
        let err1 = backend
            .commit_staged(&att_id, "v1-stats-fail")
            .await
            .expect_err("injected slot_writes error must propagate");
        assert!(matches!(err1, KelsonError::ExternalTool(_)));
        assert_eq!(ws_store.head(&ws, &main).unwrap(), init.id);
        assert_eq!(
            backend.attachment_base_version_for_test(&att_id).await,
            init.id
        );
        let (_, _, dirty_after_err1) = backend.attachment_mount_snapshot_for_test(&att_id).await;
        assert!(dirty_after_err1);

        // Retry `commit_staged` with stats succeeding -> commits cleanly without CAS conflict!
        fail_on_stats_call.store(0, Ordering::SeqCst);
        let c1 = backend
            .commit_staged(&att_id, "v1-retry-ok")
            .await
            .expect("retry commit_staged must succeed without CAS conflict");
        assert_eq!(ws_store.head(&ws, &main).unwrap(), c1.commit.id);
        assert_eq!(
            backend.attachment_base_version_for_test(&att_id).await,
            c1.commit.id
        );
        let (_, last_w1, dirty1) = backend.attachment_mount_snapshot_for_test(&att_id).await;
        assert_eq!(last_w1, 10);
        assert!(!dirty1);

        // Case 2: `commit_staged_if_dirty` passes the pre-unmount dirty check (`stats` succeeds),
        // then hits `slot_writes` error after `commit_cow` (BEFORE `tx.commit`).
        rebuild_img(b"v2-content\n");
        backend
            .set_attachment_mount_for_test(&att_id, true, 0, false)
            .await;
        let cur_calls = stats_calls.load(Ordering::SeqCst);
        // Call `cur_calls + 1` is pre-unmount dirty check (ok); `cur_calls + 2` is commit_cow/slot_writes (fail).
        fail_on_stats_call.store(cur_calls + 2, Ordering::SeqCst);
        let err2 = backend
            .commit_staged_if_dirty(&att_id, "v2-stats-fail")
            .await
            .expect_err("injected post-commit_cow slot_writes error must propagate");
        assert!(matches!(err2, KelsonError::ExternalTool(_)));
        assert_eq!(
            ws_store.head(&ws, &main).unwrap(),
            c1.commit.id,
            "WorkspaceStore head must not advance if slot_writes fails"
        );
        assert_eq!(
            backend.attachment_base_version_for_test(&att_id).await,
            c1.commit.id,
            "st.base_version must remain synchronized with WorkspaceStore head"
        );
        let (_, _, dirty_after_err2) = backend.attachment_mount_snapshot_for_test(&att_id).await;
        assert!(dirty_after_err2);

        // Retry `commit_staged_if_dirty` with stats succeeding -> commits cleanly without CAS conflict!
        fail_on_stats_call.store(0, Ordering::SeqCst);
        let c2 = backend
            .commit_staged_if_dirty(&att_id, "v2-retry-ok")
            .await
            .expect("retry commit_staged_if_dirty must succeed without CAS conflict")
            .expect("expected v2 commit");
        assert_ne!(c2.commit.id, c1.commit.id);
        assert_eq!(ws_store.head(&ws, &main).unwrap(), c2.commit.id);
        assert_eq!(
            backend.attachment_base_version_for_test(&att_id).await,
            c2.commit.id
        );

        vsock_srv.abort();
        ublk_srv.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn attach_with_snapshot_unjailed_includes_rootfs_drive_override() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;
        use tokio::sync::oneshot;

        let tmp = tempfile::tempdir().unwrap();
        let vm_dir = tmp.path().join("vm-unjailed");
        std::fs::create_dir_all(&vm_dir).unwrap();
        let api_sock = vm_dir.join("api.sock");
        let vmstate = tmp.path().join("tpl.vmstate");
        let mem = tmp.path().join("tpl.mem");
        let rootfs = tmp.path().join("host-rootfs.ext4");
        std::fs::write(&vmstate, b"vmstate").unwrap();
        std::fs::write(&mem, b"mem").unwrap();
        std::fs::write(&rootfs, b"rootfs").unwrap();

        let (tx, rx) = oneshot::channel::<(String, serde_json::Value)>();
        let listener = UnixListener::bind(&api_sock).unwrap();
        let srv = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let header_end = loop {
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let headers = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let req_line = headers.lines().next().unwrap_or("").to_string();
            let content_len: usize = headers
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while buf.len() < header_end + content_len {
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&chunk[..n]);
            }
            let body: serde_json::Value =
                serde_json::from_slice(&buf[header_end..header_end + content_len]).unwrap();
            let _ = tx.send((req_line, body));
            let _ = stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await;
        });

        let fc = linux_impl::FcVmInstance::new_mock_unjailed_for_test(api_sock, vm_dir);
        fc.load_single_drive_snapshot(&vmstate, &mem, false, &rootfs, Path::new("/dev/ublkb0"))
            .await
            .expect("unjailed snapshot/load must succeed");

        let (req_line, payload) = rx.await.unwrap();
        assert!(
            req_line.starts_with("PUT /snapshot/load "),
            "expected PUT /snapshot/load, got {req_line}"
        );
        assert_eq!(
            payload["drive_overrides"],
            serde_json::json!([
                {
                    "drive_id": "workspace",
                    "path_on_host": "/dev/ublkb0"
                },
                {
                    "drive_id": "rootfs",
                    "path_on_host": rootfs.display().to_string()
                }
            ]),
            "unjailed attach_with_snapshot MUST include rootfs in drive_overrides so jailed templates/checkpoints load cleanly"
        );

        srv.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn single_drive_tristate_mount_state_survives_cancellation_mid_prepare_and_mid_handoff() {
        use crate::ComputeBackend;
        use kelson_core::{AttachmentId, BranchName, InMemoryObjectStore};
        use kelson_fs::{WorkspaceStore, locate_tool};
        use kelson_guest_agent::{GuestRequest, GuestResponse};
        use kelson_tx::TxStore;
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        };
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;
        use tokio::sync::Notify;

        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };

        let tmp = tempfile::tempdir().unwrap();
        let work_dir = tmp.path().join("fc-work");
        std::fs::create_dir_all(&work_dir).unwrap();
        let vsock_path = work_dir.join("test-vsock.sock");
        let ublk_sock = work_dir.join("ublkd.sock");
        let fc_api_sock = work_dir.join("fc-api.sock");
        let img_path = tmp.path().join("att.ext4");

        let stage = tmp.path().join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        let mk = std::process::Command::new(&mke2fs)
            .args([
                "-t",
                "ext4",
                "-O",
                "^has_journal",
                "-d",
                &stage.to_string_lossy(),
                "-b",
                "4096",
                "-F",
                "--",
                &img_path.to_string_lossy(),
                "8192K",
            ])
            .output()
            .unwrap();
        assert!(mk.status.success(), "mke2fs failed");

        let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let guest_mounted = Arc::new(AtomicBool::new(false));
        let guest_last_handed_off = Arc::new(AtomicBool::new(false));
        let stall_prepare = Arc::new(AtomicBool::new(false));
        let stall_handoff = Arc::new(AtomicBool::new(false));
        let reached_await = Arc::new(Notify::new());

        let vsock_listener = UnixListener::bind(&vsock_path).unwrap();
        let events_v = Arc::clone(&events);
        let mounted_v = Arc::clone(&guest_mounted);
        let handed_v = Arc::clone(&guest_last_handed_off);
        let stall_prep_v = Arc::clone(&stall_prepare);
        let stall_ho_v = Arc::clone(&stall_handoff);
        let reached_v = Arc::clone(&reached_await);
        let vsock_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = vsock_listener.accept().await {
                let events_c = Arc::clone(&events_v);
                let mounted_c = Arc::clone(&mounted_v);
                let handed_c = Arc::clone(&handed_v);
                let stall_prep_c = Arc::clone(&stall_prep_v);
                let stall_ho_c = Arc::clone(&stall_ho_v);
                let reached_c = Arc::clone(&reached_v);
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut reader = BufReader::new(r);
                    let mut connect = String::new();
                    if reader.read_line(&mut connect).await.unwrap_or(0) == 0 {
                        return;
                    }
                    if w.write_all(b"OK 1\n").await.is_err() || w.flush().await.is_err() {
                        return;
                    }
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                let req: GuestRequest = serde_json::from_str(line.trim()).unwrap();
                                let resp = match req {
                                    GuestRequest::PrepareWorkspace { .. } => {
                                        // Simulate guest mounting `/dev/vdb` BEFORE host cancels!
                                        mounted_c.store(true, Ordering::SeqCst);
                                        handed_c.store(false, Ordering::SeqCst);
                                        events_c.lock().unwrap().push("prepare");
                                        if stall_prep_c.load(Ordering::SeqCst) {
                                            reached_c.notify_one();
                                            let mut drain = String::new();
                                            let _ = reader.read_line(&mut drain).await;
                                            break;
                                        }
                                        GuestResponse::ExecOutput {
                                            exit_code: 0,
                                            stdout: String::new(),
                                            stderr: String::new(),
                                        }
                                    }
                                    GuestRequest::Handoff { .. } => {
                                        if mounted_c.swap(false, Ordering::SeqCst) {
                                            handed_c.store(true, Ordering::SeqCst);
                                            events_c.lock().unwrap().push("handoff");
                                            if stall_ho_c.load(Ordering::SeqCst) {
                                                reached_c.notify_one();
                                                let mut drain = String::new();
                                                let _ = reader.read_line(&mut drain).await;
                                                break;
                                            }
                                            GuestResponse::ExecOutput {
                                                exit_code: 0,
                                                stdout: String::new(),
                                                stderr: String::new(),
                                            }
                                        } else if handed_c.load(Ordering::SeqCst) {
                                            events_c.lock().unwrap().push("handoff_idempotent");
                                            GuestResponse::ExecOutput {
                                                exit_code: 0,
                                                stdout: String::new(),
                                                stderr: String::new(),
                                            }
                                        } else {
                                            GuestResponse::ExecOutput {
                                                exit_code: 1,
                                                stdout: String::new(),
                                                stderr: "mount point /workspace is not mounted on a separate device".to_string(),
                                            }
                                        }
                                    }
                                    GuestRequest::SyncWorkspace { .. } => {
                                        events_c.lock().unwrap().push("sync");
                                        if mounted_c.load(Ordering::SeqCst) {
                                            GuestResponse::ExecOutput {
                                                exit_code: 0,
                                                stdout: String::new(),
                                                stderr: String::new(),
                                            }
                                        } else {
                                            GuestResponse::ExecOutput {
                                                exit_code: 1,
                                                stdout: String::new(),
                                                stderr: "mount point /workspace is not mounted on a separate device".to_string(),
                                            }
                                        }
                                    }
                                    _ => GuestResponse::Ok {
                                        message: "ok".to_string(),
                                        dry_run: false,
                                    },
                                };
                                let mut enc = serde_json::to_string(&resp).unwrap();
                                enc.push('\n');
                                if w.write_all(enc.as_bytes()).await.is_err()
                                    || w.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let ublk_listener = UnixListener::bind(&ublk_sock).unwrap();
        let events_u = Arc::clone(&events);
        let ublk_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = ublk_listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                let resp = match req["op"].as_str().unwrap_or("") {
                    "flush" => {
                        events_u.lock().unwrap().push("flush");
                        serde_json::json!({ "status": "ok" })
                    }
                    "unbind" => {
                        events_u.lock().unwrap().push("unbind");
                        serde_json::json!({
                            "status": "error",
                            "message": "stop after verifying handoff preceded unbind"
                        })
                    }
                    "stats" => serde_json::json!({ "status": "ok", "stats": { "writes": 1 } }),
                    "commit_cow" => serde_json::json!({ "status": "ok", "dirty_chunks": 0 }),
                    _ => serde_json::json!({ "status": "ok" }),
                };
                let mut enc = serde_json::to_string(&resp).unwrap();
                enc.push('\n');
                let _ = w.write_all(enc.as_bytes()).await;
            }
        });

        let fc_listener = UnixListener::bind(&fc_api_sock).unwrap();
        let fc_srv = tokio::spawn(async move {
            while let Ok((mut stream, _)) = fc_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end = loop {
                        let n = match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let headers = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    let req_line = headers.lines().next().unwrap_or("").to_string();
                    let content_len: usize = headers
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + content_len {
                        let n = match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    if req_line.starts_with("PUT /snapshot/create ") {
                        let body: serde_json::Value =
                            serde_json::from_slice(&buf[header_end..header_end + content_len])
                                .unwrap();
                        if let Some(p) = body["snapshot_path"].as_str() {
                            std::fs::write(p, b"mock-vmstate").unwrap();
                        }
                        if let Some(p) = body["mem_file_path"].as_str() {
                            std::fs::write(p, b"mock-mem").unwrap();
                        }
                    }
                    let _ = stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });

        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let init = ws_store.create_workspace(None).unwrap();
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let backend = linux_impl::FirecrackerComputeBackend::new_for_test(
            ws_store,
            tx_store,
            work_dir.clone(),
            ublk_sock,
        );
        let att_id = AttachmentId::generate();
        backend
            .insert_active_for_test(
                att_id.clone(),
                init.workspace_id,
                BranchName::main_branch(),
                init.id,
                img_path,
                None,
                None,
            )
            .unwrap();
        backend
            .attach_mock_fc_to_attachment_for_test(&att_id, fc_api_sock, work_dir.clone())
            .await;

        // --- Subcase A: Cancellation mid-`PrepareWorkspace.await` from `Unmounted` ---
        backend
            .set_attachment_mount_state_for_test(
                &att_id,
                linux_impl::MountState::Unmounted,
                false,
                0,
                false,
            )
            .await;
        stall_prepare.store(true, Ordering::SeqCst);
        tokio::select! {
            _ = backend.ensure_mounted_for_test(&att_id) => panic!("mock vsock should stall"),
            _ = reached_await.notified() => {}
        }
        stall_prepare.store(false, Ordering::SeqCst);
        assert!(guest_mounted.load(Ordering::SeqCst));
        assert_eq!(
            backend.attachment_mount_state_for_test(&att_id).await,
            linux_impl::MountState::Partial,
            "cancelling PrepareWorkspace mid-await must leave MountState::Partial"
        );
        assert!(
            backend.attachment_needs_flush_for_test(&att_id).await,
            "cancelling PrepareWorkspace mid-await must set needs_flush=true"
        );

        // `checkpoint` in `Partial` (while guest IS mounted) MUST run `SyncWorkspace` and
        // persist `mounted: true, mount_partial: true` in `checkpoint.json`!
        let cp1_id = backend
            .checkpoint(&att_id, "file:///tmp/cp1")
            .await
            .expect("checkpoint in MountState::Partial (mounted) must succeed");
        let cp1_meta: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(
                work_dir
                    .join("checkpoints")
                    .join(cp1_id.as_str())
                    .join("checkpoint.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(cp1_meta["mounted"], true);
        assert_eq!(
            cp1_meta["mount_partial"], true,
            "checkpoint in Partial state must persist mount_partial=true"
        );
        assert!(
            events.lock().unwrap().contains(&"sync"),
            "checkpoint in Partial state must issue SyncWorkspace"
        );

        // `discard_staged` in `Partial` MUST run `Handoff` + `flush` BEFORE `unbind` (never
        // overwriting a live-mounted ext4 image underneath the guest!).
        events.lock().unwrap().clear();
        let _ = backend.discard_staged(&att_id).await;
        assert!(!guest_mounted.load(Ordering::SeqCst));
        assert_eq!(
            backend.attachment_mount_state_for_test(&att_id).await,
            linux_impl::MountState::Unmounted
        );
        assert_eq!(
            *events.lock().unwrap(),
            vec!["handoff", "flush", "unbind"],
            "Handoff + flush MUST precede ublk unbind in discard_staged from Partial"
        );

        // --- Subcase B: Cancellation mid-`Handoff.await` from `Mounted` + idempotent recovery ---
        backend.ensure_mounted_for_test(&att_id).await.unwrap();
        assert_eq!(
            backend.attachment_mount_state_for_test(&att_id).await,
            linux_impl::MountState::Mounted
        );
        assert!(guest_mounted.load(Ordering::SeqCst));

        events.lock().unwrap().clear();
        stall_handoff.store(true, Ordering::SeqCst);
        tokio::select! {
            _ = backend.unmount_keep_vm_alive_for_test(&att_id) => panic!("mock vsock should stall"),
            _ = reached_await.notified() => {}
        }
        stall_handoff.store(false, Ordering::SeqCst);
        // Guest ALREADY unmounted `/workspace`, while host future was cancelled mid-await!
        assert!(!guest_mounted.load(Ordering::SeqCst));
        assert!(guest_last_handed_off.load(Ordering::SeqCst));
        assert_eq!(
            backend.attachment_mount_state_for_test(&att_id).await,
            linux_impl::MountState::Partial,
            "cancelling Handoff mid-await must leave MountState::Partial"
        );
        assert!(backend.attachment_needs_flush_for_test(&att_id).await);

        // 1) `checkpoint` in `Partial` when guest already unmounted tolerates
        //    "not mounted on a separate device" and still succeeds with `mount_partial: true`!
        let cp2_id = backend
            .checkpoint(&att_id, "file:///tmp/cp2")
            .await
            .expect("checkpoint in Partial after cancelled Handoff must not brick");
        let cp2_meta: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(
                work_dir
                    .join("checkpoints")
                    .join(cp2_id.as_str())
                    .join("checkpoint.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(cp2_meta["mounted"], true);
        assert_eq!(cp2_meta["mount_partial"], true);

        // 2) `staged_diff` in `Partial` skips `SyncWorkspace`, recovers via idempotent `Handoff`,
        //    flushes ublk, and transitions cleanly to `Unmounted`!
        events.lock().unwrap().clear();
        let diff = backend
            .staged_diff(&att_id)
            .await
            .expect("staged_diff in Partial must recover via idempotent Handoff");
        assert!(diff.changes.is_empty());
        assert_eq!(
            backend.attachment_mount_state_for_test(&att_id).await,
            linux_impl::MountState::Unmounted
        );
        assert_eq!(
            *events.lock().unwrap(),
            vec!["handoff_idempotent", "flush"],
            "staged_diff in Partial must skip SyncWorkspace and run idempotent Handoff + flush"
        );

        // 3) `commit_staged_if_dirty` in `Partial` (guest already unmounted) also recovers cleanly!
        backend
            .set_attachment_mount_state_for_test(
                &att_id,
                linux_impl::MountState::Partial,
                true,
                0,
                false,
            )
            .await;
        events.lock().unwrap().clear();
        let committed = backend
            .commit_staged_if_dirty(&att_id, "noop")
            .await
            .expect("commit_staged_if_dirty in Partial must recover cleanly");
        assert!(committed.is_none());
        assert_eq!(
            backend.attachment_mount_state_for_test(&att_id).await,
            linux_impl::MountState::Unmounted
        );
        assert_eq!(*events.lock().unwrap(), vec!["handoff_idempotent", "flush"]);

        // 4) `ensure_mounted_for_test` from `Partial` (guest already unmounted) MUST NOT skip
        //    `PrepareWorkspace`; it remounts `/dev/vdb` and transitions to `Mounted`!
        backend
            .set_attachment_mount_state_for_test(
                &att_id,
                linux_impl::MountState::Partial,
                true,
                0,
                false,
            )
            .await;
        backend
            .ensure_mounted_for_test(&att_id)
            .await
            .expect("ensure_mounted from Partial must remount /dev/vdb");
        assert!(guest_mounted.load(Ordering::SeqCst));
        assert_eq!(
            backend.attachment_mount_state_for_test(&att_id).await,
            linux_impl::MountState::Mounted
        );
        assert!(!backend.attachment_needs_flush_for_test(&att_id).await);

        vsock_srv.abort();
        ublk_srv.abort();
        fc_srv.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn prepare_tiered_guest_workspace_applies_overlay_before_dual_bind_mounts() {
        use crate::firecracker::VsockHostClient;
        use kelson_core::KelsonError;
        use kelson_guest_agent::protocol::{GuestOverlayUpsert, GuestOverlayUpsertKind};
        use kelson_guest_agent::{GuestRequest, GuestResponse};
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        };
        use std::time::Duration;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let tmp = tempfile::tempdir().unwrap();
        let vsock_path = tmp.path().join("tiered-overlay-order.sock");
        let received: Arc<Mutex<Vec<GuestRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let fail_overlay = Arc::new(AtomicBool::new(false));

        let listener = UnixListener::bind(&vsock_path).unwrap();
        let received_srv = Arc::clone(&received);
        let fail_overlay_srv = Arc::clone(&fail_overlay);
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let rec = Arc::clone(&received_srv);
                let fail_ov = Arc::clone(&fail_overlay_srv);
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut reader = BufReader::new(r);
                    let mut connect = String::new();
                    if reader.read_line(&mut connect).await.unwrap_or(0) == 0 {
                        return;
                    }
                    if w.write_all(b"OK 1\n").await.is_err() || w.flush().await.is_err() {
                        return;
                    }
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                let req: GuestRequest = serde_json::from_str(line.trim()).unwrap();
                                let resp = match &req {
                                    GuestRequest::PrepareWorkspace { .. } => {
                                        GuestResponse::ExecOutput {
                                            exit_code: 0,
                                            stdout: String::new(),
                                            stderr: String::new(),
                                        }
                                    }
                                    GuestRequest::ApplyOverlay { .. } => {
                                        if fail_ov.load(Ordering::SeqCst) {
                                            GuestResponse::Error {
                                                message: "injected overlay error".to_string(),
                                            }
                                        } else {
                                            GuestResponse::Ok {
                                                message: "applied".to_string(),
                                                dry_run: false,
                                            }
                                        }
                                    }
                                    GuestRequest::PrepareDualWorkspace { .. } => {
                                        GuestResponse::Ok {
                                            message: "prepared".to_string(),
                                            dry_run: false,
                                        }
                                    }
                                    _ => GuestResponse::Ok {
                                        message: "ok".to_string(),
                                        dry_run: false,
                                    },
                                };
                                rec.lock().unwrap().push(req);
                                let mut enc = serde_json::to_string(&resp).unwrap();
                                enc.push('\n');
                                if w.write_all(enc.as_bytes()).await.is_err()
                                    || w.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let mut sess = VsockHostClient::new(vsock_path, 5252)
            .connect_with_retry(Duration::from_secs(5))
            .await
            .unwrap();

        // Subcase A: Non-empty overlay batches MUST mount Source via `PrepareWorkspace`, apply
        // EVERY `ApplyOverlay` batch to unmasked Source, and ONLY THEN invoke `PrepareDualWorkspace`
        // (with scratch mount, project bind auto-detection, bind mounts, and flush_block_cache=true).
        let batches = vec![
            GuestRequest::ApplyOverlay {
                mount_point: Some("/workspace".to_string()),
                deleted_subtrees: vec!["node_modules".to_string()],
                upserts: Vec::new(),
                uid: Some(1000),
                gid: Some(1000),
            },
            GuestRequest::ApplyOverlay {
                mount_point: Some("/workspace".to_string()),
                deleted_subtrees: Vec::new(),
                upserts: vec![GuestOverlayUpsert {
                    path: "package.json".to_string(),
                    kind: GuestOverlayUpsertKind::File {
                        data_b64: "e30=".to_string(),
                        mode: Some(0o644),
                        mtime_ns: None,
                    },
                }],
                uid: Some(1000),
                gid: Some(1000),
            },
        ];
        linux_impl::FirecrackerTieredEngine::prepare_tiered_guest_workspace_with_overlay(
            &mut sess,
            &batches,
            &["node_modules".to_string()],
            true,
            1000,
            1000,
            Some(1_700_000_000_000_000_000),
        )
        .await
        .expect("non-empty overlay attach prep must succeed");

        let seq = received.lock().unwrap().clone();
        assert_eq!(
            seq.len(),
            4,
            "expected PrepareWorkspace + 2 ApplyOverlay + PrepareDualWorkspace"
        );
        assert!(matches!(
            &seq[0],
            GuestRequest::PrepareWorkspace { device, mount_point, .. }
                if device == "/dev/vdb" && mount_point == "/workspace"
        ));
        assert!(matches!(
            &seq[1],
            GuestRequest::ApplyOverlay { deleted_subtrees, .. }
                if deleted_subtrees == &["node_modules".to_string()]
        ));
        assert!(matches!(
            &seq[2],
            GuestRequest::ApplyOverlay { upserts, .. }
                if upserts.len() == 1 && upserts[0].path == "package.json"
        ));
        assert!(matches!(
            &seq[3],
            GuestRequest::PrepareDualWorkspace {
                source_device,
                scratch_device,
                mount_point,
                bind_dirs,
                auto_detect_bind_dirs: true,
                flush_block_cache: true,
                uid: Some(1000),
                gid: Some(1000),
                ..
            } if source_device == "/dev/vdb"
                && scratch_device.as_deref() == Some("/dev/vdc")
                && mount_point == "/workspace"
                && bind_dirs == &["node_modules".to_string()]
        ));

        // Subcase B: Empty overlay batches skip pre-overlay `PrepareWorkspace` and invoke ONLY
        // `PrepareDualWorkspace` (1 RPC).
        received.lock().unwrap().clear();
        linux_impl::FirecrackerTieredEngine::prepare_tiered_guest_workspace_with_overlay(
            &mut sess,
            &[],
            &[],
            true,
            1000,
            1000,
            Some(1_700_000_000_000_000_000),
        )
        .await
        .expect("empty overlay attach prep must succeed");
        let empty_seq = received.lock().unwrap().clone();
        assert_eq!(empty_seq.len(), 1);
        assert!(matches!(
            &empty_seq[0],
            GuestRequest::PrepareDualWorkspace { .. }
        ));

        // Subcase C: If `ApplyOverlay` fails, error propagates and `PrepareDualWorkspace` is NOT sent.
        received.lock().unwrap().clear();
        fail_overlay.store(true, Ordering::SeqCst);
        let err = linux_impl::FirecrackerTieredEngine::prepare_tiered_guest_workspace_with_overlay(
            &mut sess,
            &batches,
            &["node_modules".to_string()],
            true,
            1000,
            1000,
            Some(1_700_000_000_000_000_000),
        )
        .await
        .expect_err("ApplyOverlay failure must propagate");
        assert!(matches!(err, KelsonError::ExternalTool(_)));
        let fail_seq = received.lock().unwrap().clone();
        assert_eq!(fail_seq.len(), 2);
        assert!(matches!(
            &fail_seq[0],
            GuestRequest::PrepareWorkspace { .. }
        ));
        assert!(matches!(&fail_seq[1], GuestRequest::ApplyOverlay { .. }));

        srv.abort();
    }
}
