use kelson_core::{ComputeSpec, KelsonError, Result, VersionId, WorkspaceId};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Returns true only when hardware KVM virtualization is exposed on the host.
pub fn has_kvm() -> bool {
    Path::new("/dev/kvm").exists()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirecrackerDriveConfig {
    pub drive_id: String,
    pub path_on_host: String,
    pub is_root_device: bool,
    pub is_read_only: bool,
    /// MUST be `"Writeback"` (never `"Unsafe"`): Firecracker's default `"Unsafe"` mode
    /// ignores guest `FLUSH` barriers and can drop uncommitted blocks on `ublk`.
    pub cache_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirecrackerLaunchPlan {
    pub workspace_id: WorkspaceId,
    pub version_id: VersionId,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub rootfs_drive: FirecrackerDriveConfig,
    /// Placeholder `/dev/vdb` overridden on `PUT /snapshot/load` to point at a host `ublk` device.
    pub workspace_drive_override: FirecrackerDriveConfig,
    pub vsock_uds_path: String,
    pub prebuilt_netns: String,
    pub tap_device: String,
    pub vmgenid_rng_reseed: bool,
    pub guest_post_restore_commands: Vec<String>,
    pub snapshot_load_payload: serde_json::Value,
}

/// Production KVM adapter generating Firecracker snapshot-restore + `ublk` placeholder
/// drive override payloads. Fails loudly if asked to launch a VM without `/dev/kvm`.
#[derive(Debug, Clone)]
pub struct FirecrackerUblkBackend {
    pub template_snapshot_path: String,
    pub template_mem_path: String,
    pub base_rootfs_path: String,
}

impl Default for FirecrackerUblkBackend {
    fn default() -> Self {
        Self {
            template_snapshot_path: "/var/lib/kelson/templates/cpu-2x4g.vmstate".to_string(),
            template_mem_path: "/var/lib/kelson/templates/cpu-2x4g.mem".to_string(),
            base_rootfs_path: "/var/lib/kelson/images/ubuntu-24.04-minimal.ext4".to_string(),
        }
    }
}

pub const DEFAULT_MAX_VCPU: u32 = 32;
pub const DEFAULT_MAX_MEMORY_MIB: u32 = 65_536;

/// Returns the configured maximum allowed vCPU count per VM (`KELSON_MAX_VCPU`, default 32).
pub fn configured_max_vcpu() -> u32 {
    std::env::var("KELSON_MAX_VCPU")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_MAX_VCPU)
}

/// Returns the configured maximum allowed memory (MiB) per VM (`KELSON_MAX_MEMORY_MIB`, default 65536).
pub fn configured_max_memory_mib() -> u32 {
    std::env::var("KELSON_MAX_MEMORY_MIB")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&v| v >= 128)
        .unwrap_or(DEFAULT_MAX_MEMORY_MIB)
}

/// Validates requested VM `vcpu` and `memory_mib` against hard configured ceilings.
pub fn validate_vm_resource_limits(vcpu: u32, memory_mib: u32) -> Result<()> {
    let max_vcpu = configured_max_vcpu();
    if vcpu > max_vcpu {
        return Err(KelsonError::InvalidArgument(format!(
            "requested vcpu {vcpu} exceeds maximum allowed ({max_vcpu})"
        )));
    }
    let max_mem = configured_max_memory_mib();
    if memory_mib > max_mem {
        return Err(KelsonError::InvalidArgument(format!(
            "requested memory_mib {memory_mib} exceeds maximum allowed ({max_mem})"
        )));
    }
    Ok(())
}

impl FirecrackerUblkBackend {
    pub fn build_launch_plan(
        &self,
        ws_id: &WorkspaceId,
        ver_id: &VersionId,
        spec: &ComputeSpec,
        ublk_device_path: &str,
        netns_name: &str,
        vsock_path: &str,
    ) -> Result<FirecrackerLaunchPlan> {
        if spec.gpu.is_some() {
            return Err(KelsonError::InvalidArgument(
                "Firecracker does not support VFIO GPU passthrough; route to CloudHypervisorGpuPlan"
                    .to_string(),
            ));
        }
        validate_vm_resource_limits(spec.vcpu, spec.memory_mib)?;
        let rootfs_drive = FirecrackerDriveConfig {
            drive_id: "rootfs".to_string(),
            path_on_host: self.base_rootfs_path.clone(),
            is_root_device: true,
            is_read_only: true,
            cache_type: "Writeback".to_string(),
        };
        let workspace_drive_override = FirecrackerDriveConfig {
            drive_id: "workspace".to_string(),
            path_on_host: ublk_device_path.to_string(),
            is_root_device: false,
            is_read_only: false,
            cache_type: "Writeback".to_string(),
        };
        let snapshot_load_payload = serde_json::json!({
            "snapshot_path": self.template_snapshot_path,
            "mem_backend": {
                "backend_path": self.template_mem_path,
                "backend_type": "File"
            },
            "resume_vm": true,
            "drive_overrides": [{
                "drive_id": "workspace",
                "path_on_host": ublk_device_path
            }]
        });
        Ok(FirecrackerLaunchPlan {
            workspace_id: ws_id.clone(),
            version_id: ver_id.clone(),
            vcpu_count: spec.vcpu,
            mem_size_mib: spec.memory_mib,
            rootfs_drive,
            workspace_drive_override,
            vsock_uds_path: vsock_path.to_string(),
            prebuilt_netns: netns_name.to_string(),
            tap_device: format!("tap-{netns_name}"),
            vmgenid_rng_reseed: true,
            guest_post_restore_commands: vec![
                "blockdev --flushbufs /dev/vdb".to_string(),
                "mount -t ext4 -o defaults,noatime /dev/vdb /workspace".to_string(),
            ],
            snapshot_load_payload,
        })
    }

    pub fn ensure_kvm_available(&self) -> Result<()> {
        if !has_kvm() {
            return Err(KelsonError::ExternalTool(
                "/dev/kvm not available on this host; run on bare metal or nested-virt (e.g. GCE C3/N2 or AWS C8i/M8i)"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// Spawns Firecracker directly into a private mount namespace with `vsock_dir` bind-mounted
/// onto `vsock_mountpoint` using async-signal-safe `libc` calls inside `pre_exec`.
/// Eliminates intermediate `unshare` + `sh` + `mount` forks and ensures `child.id()` is the real
/// Firecracker PID.
#[cfg(target_os = "linux")]
pub fn spawn_firecracker_in_mount_ns(
    fc_bin: &Path,
    vsock_dir: &Path,
    vsock_mountpoint: &str,
    api_sock: &Path,
    log_path: &Path,
) -> Result<std::process::Child> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let src_c = CString::new(vsock_dir.as_os_str().as_bytes())
        .map_err(|_| KelsonError::InvalidArgument("invalid vsock_dir path".to_string()))?;
    let dst_c = CString::new(vsock_mountpoint.as_bytes())
        .map_err(|_| KelsonError::InvalidArgument("invalid vsock_mountpoint".to_string()))?;
    let root_c = CString::new("/").expect("static string has no NUL");

    let log_file = std::fs::File::create(log_path)?;
    let log_err = log_file.try_clone()?;

    let mut cmd = Command::new(fc_bin);
    cmd.arg("--api-sock")
        .arg(api_sock)
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));

    unsafe {
        cmd.pre_exec(move || {
            if libc::unshare(libc::CLONE_NEWNS) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::mount(
                std::ptr::null(),
                root_c.as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if libc::mount(
                src_c.as_ptr(),
                dst_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    cmd.spawn()
        .map_err(|e| KelsonError::ExternalTool(format!("failed to spawn firecracker: {e}")))
}

#[cfg(not(target_os = "linux"))]
pub fn spawn_firecracker_in_mount_ns(
    _fc_bin: &Path,
    _vsock_dir: &Path,
    _vsock_mountpoint: &str,
    _api_sock: &Path,
    _log_path: &Path,
) -> Result<std::process::Child> {
    Err(KelsonError::ExternalTool(
        "spawn_firecracker_in_mount_ns requires Linux".to_string(),
    ))
}

/// Configuration for launching Firecracker through the production `jailer` binary
/// (chroot jail, non-root UID/GID privilege drop, and isolated socket paths).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JailerConfig {
    pub jailer_bin: std::path::PathBuf,
    pub uid: u32,
    pub gid: u32,
    pub chroot_base: std::path::PathBuf,
    /// Legacy NUMA node field kept for config compatibility; Firecracker Jailer v1.19.0+
    /// removed `--node` (`UnexpectedArgument("node")`), so this field is not passed on argv.
    #[serde(default)]
    pub numa_node: u32,
}

/// Maximum byte length of a Unix-domain socket path on Linux (`sizeof(sockaddr_un.sun_path) - 1`).
/// Rust's `std::os::unix::net::SocketAddr::from_pathname` rejects paths of length `>= 108`.
pub const UNIX_SUN_PATH_MAX_LEN: usize = 107;

/// Validates that a host Unix-domain socket path fits strictly within Linux's 108-byte `sun_path`
/// buffer (length `< 108`, i.e. `<= 107` bytes excluding the NUL terminator).
pub fn validate_unix_socket_path_len(label: &str, path: &Path) -> Result<()> {
    #[cfg(unix)]
    let byte_len = {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().len()
    };
    #[cfg(not(unix))]
    let byte_len = path.to_string_lossy().len();

    if byte_len == 0 || byte_len > UNIX_SUN_PATH_MAX_LEN {
        return Err(KelsonError::InvalidArgument(format!(
            "{label} Unix socket path {} is {byte_len} bytes (must be 1..={UNIX_SUN_PATH_MAX_LEN} bytes for Linux SUN_LEN=108)",
            path.display()
        )));
    }
    Ok(())
}

/// Validates a Firecracker jailer `--id` (`1..=64` ASCII alphanumeric or `-` characters).
pub fn validate_jailer_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid jailer id {id:?}: must be 1..=64 ASCII alphanumeric or '-' characters"
        )));
    }
    Ok(())
}

/// Returns the host directory `<chroot_base>/<exec_file_name>/<id>` managed by Firecracker's `jailer`.
pub fn jailer_instance_dir(chroot_base: &Path, fc_bin: &Path, id: &str) -> std::path::PathBuf {
    let exec_name = fc_bin
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("firecracker");
    chroot_base.join(exec_name).join(id)
}

/// Returns the host path to the jailer chroot root `<chroot_base>/<exec_file_name>/<id>/root`.
pub fn jailer_chroot_root(chroot_base: &Path, fc_bin: &Path, id: &str) -> std::path::PathBuf {
    jailer_instance_dir(chroot_base, fc_bin, id).join("root")
}

/// Constructs the deterministic argv list for launching Firecracker under `jailer`.
pub fn build_jailer_args(
    jailer: &JailerConfig,
    fc_bin: &Path,
    id: &str,
    api_sock_in_chroot: &str,
) -> Result<Vec<String>> {
    validate_jailer_id(id)?;
    let api_sock_clean = api_sock_in_chroot.trim();
    if api_sock_clean.is_empty() || !api_sock_clean.starts_with('/') {
        return Err(KelsonError::InvalidArgument(format!(
            "jailer api_sock_in_chroot must be an absolute path inside chroot (got {api_sock_in_chroot:?})"
        )));
    }
    // Note: Firecracker Jailer removed `--node`; pass only supported Jailer v1.19.0+ flags.
    // Deliberately omit `--new-pid-ns`: with `--new-pid-ns`, `jailer` calls `clone(CLONE_NEWPID)`
    // and exits immediately, leaving Firecracker orphaned from `Child` so `kill()`/`wait()` only
    // reap the dead jailer wrapper while Firecracker keeps `/dev/ublkb*` open across slot reuse.
    // Omitting `--new-pid-ns` makes `jailer` `execve` Firecracker directly in-place so `child.id()`
    // is the real Firecracker VMM host PID (while preserving `pivot_root`, uid/gid drop, and seccomp).
    Ok(vec![
        "--id".to_string(),
        id.to_string(),
        "--exec-file".to_string(),
        fc_bin.to_string_lossy().into_owned(),
        "--uid".to_string(),
        jailer.uid.to_string(),
        "--gid".to_string(),
        jailer.gid.to_string(),
        "--chroot-base-dir".to_string(),
        jailer.chroot_base.to_string_lossy().into_owned(),
        "--".to_string(),
        "--api-sock".to_string(),
        api_sock_clean.to_string(),
    ])
}

#[cfg(target_os = "linux")]
fn prepare_jailer_instance_dirs(
    jailer: &JailerConfig,
    fc_bin: &Path,
    id: &str,
    api_sock_in_chroot: &str,
    vsock_mountpoint_in_chroot: &str,
) -> Result<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    validate_jailer_id(id)?;
    let instance_dir = jailer_instance_dir(&jailer.chroot_base, fc_bin, id);
    let chroot_root = instance_dir.join("root");

    let rel_api = api_sock_in_chroot.trim_start_matches('/');
    let host_api_sock = chroot_root.join(rel_api);
    let rel_vsock = vsock_mountpoint_in_chroot.trim_start_matches('/');
    let host_vsock_dir = chroot_root.join(rel_vsock);
    let host_vsock_sock = host_vsock_dir.join("v.sock");

    // Pre-validate all host-connected UDS paths against Linux's 108-byte `sun_path` limit
    // before touching the filesystem or launching jailer.
    validate_unix_socket_path_len("jailed firecracker API", &host_api_sock)?;
    validate_unix_socket_path_len("jailed firecracker vsock", &host_vsock_sock)?;

    // Validate/create `jailer.chroot_base` and `<chroot_base>/<exec_name>` with FD-pinned `0o700`
    // checks BEFORE any path-based removal, chmod, or lchown runs as root. This eliminates both
    // root symlink risks on custom `chroot_base` and `umask 0o002` `0o775` ancestor creation that
    // would otherwise cause `VsockEgressBridge` (`<chroot_base>/.eg`) to reject the ancestor.
    crate::firecracker_runtime::ensure_secure_work_dir(&jailer.chroot_base)?;
    let exec_base = instance_dir.parent().ok_or_else(|| {
        KelsonError::InvalidArgument(format!(
            "jailer instance_dir {} missing exec_name parent directory",
            instance_dir.display()
        ))
    })?;
    crate::firecracker_runtime::ensure_secure_work_dir(exec_base)?;

    // Clean any stale directory for the same ID so jailer never fails with EEXIST on exec-file copy.
    if let Ok(md) = std::fs::symlink_metadata(&instance_dir) {
        if md.file_type().is_symlink() {
            return Err(KelsonError::InvalidArgument(format!(
                "refusing symlink at jailer instance_dir {}",
                instance_dir.display()
            )));
        }
        let _ = std::fs::remove_dir_all(&instance_dir);
    }

    // Create and enforce `0o700` on `instance_dir` via FD-pinned syscalls (outside `pivot_root`)
    // so non-root local users cannot traverse custom `jailer_chroot_base` paths to read guest RAM
    // (`restore.mem`) or sockets. `jailer` enters `chroot_root` while root before dropping
    // privileges, so the jailed VMM never traverses `instance_dir`.
    crate::firecracker_runtime::ensure_secure_work_dir(&instance_dir)?;
    std::fs::create_dir_all(&chroot_root)?;
    if let Some(api_parent) = host_api_sock.parent() {
        std::fs::create_dir_all(api_parent)?;
    }
    std::fs::create_dir_all(&host_vsock_dir)?;
    let assets_dir = chroot_root.join("assets");
    let dev_dir = chroot_root.join("dev");
    let snapshots_dir = chroot_root.join("snapshots");
    std::fs::create_dir_all(&assets_dir)?;
    std::fs::create_dir_all(&dev_dir)?;
    std::fs::create_dir_all(&snapshots_dir)?;
    // Keep `/assets` and `/dev` host-owned (never chowned to `jailer.uid`) with 0o755 so the
    // jailed VMM can open read-only host assets and block devices without unlinking or chmodding
    // shared inodes.
    std::fs::set_permissions(&assets_dir, std::fs::Permissions::from_mode(0o755))?;
    std::fs::set_permissions(&dev_dir, std::fs::Permissions::from_mode(0o755))?;

    // Best-effort lchown of chroot writable subdirs to jailer uid:gid when invoked as root so the
    // unprivileged jailed Firecracker process can bind api.sock, vsock UDS, and write snapshots.
    for dir in [
        host_api_sock.parent().map(|p| p.to_path_buf()),
        Some(host_vsock_dir),
        Some(snapshots_dir),
    ]
    .into_iter()
    .flatten()
    {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750))?;
        if let Ok(c_path) = CString::new(dir.as_os_str().as_bytes()) {
            unsafe {
                let _ = libc::lchown(c_path.as_ptr(), jailer.uid, jailer.gid);
            }
        }
    }

    Ok((host_api_sock, chroot_root, instance_dir))
}

/// Spawns Firecracker via `jailer` with chroot isolation and non-root UID/GID.
///
/// Returns `(child, host_api_sock, chroot_root, instance_dir)`.
#[cfg(target_os = "linux")]
pub fn spawn_firecracker_with_jailer(
    jailer: &JailerConfig,
    fc_bin: &Path,
    id: &str,
    api_sock_in_chroot: &str,
    vsock_mountpoint_in_chroot: &str,
    log_path: &Path,
) -> Result<(
    std::process::Child,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
)> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::process::{Command, Stdio};

    let args = build_jailer_args(jailer, fc_bin, id, api_sock_in_chroot)?;
    let (host_api_sock, chroot_root, instance_dir) = prepare_jailer_instance_dirs(
        jailer,
        fc_bin,
        id,
        api_sock_in_chroot,
        vsock_mountpoint_in_chroot,
    )?;

    if let Some(log_parent) = log_path.parent() {
        std::fs::create_dir_all(log_parent)?;
    }
    let log_file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(log_path)?;
    let log_err = log_file.try_clone()?;

    let child = Command::new(&jailer.jailer_bin)
        .args(&args)
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|e| {
            KelsonError::ExternalTool(format!(
                "failed to spawn firecracker via jailer {}: {e}",
                jailer.jailer_bin.display()
            ))
        })?;

    Ok((child, host_api_sock, chroot_root, instance_dir))
}

#[cfg(not(target_os = "linux"))]
pub fn spawn_firecracker_with_jailer(
    _jailer: &JailerConfig,
    _fc_bin: &Path,
    _id: &str,
    _api_sock_in_chroot: &str,
    _vsock_mountpoint_in_chroot: &str,
    _log_path: &Path,
) -> Result<(
    std::process::Child,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
)> {
    Err(KelsonError::ExternalTool(
        "spawn_firecracker_with_jailer requires Linux".to_string(),
    ))
}

/// Minimal dependency-free HTTP/1.1 client for Firecracker's Unix-domain API socket.
#[derive(Debug, Clone)]
pub struct FirecrackerApiClient {
    socket_path: std::path::PathBuf,
}

impl FirecrackerApiClient {
    pub fn new(socket_path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    #[cfg(unix)]
    pub async fn wait_ready(&self, timeout: std::time::Duration) -> Result<()> {
        validate_unix_socket_path_len("firecracker API socket", &self.socket_path)?;
        let start = std::time::Instant::now();
        let deadline = start + timeout;
        let fast_window = start + std::time::Duration::from_millis(50);
        while std::time::Instant::now() < deadline {
            if self.socket_path.exists()
                && tokio::net::UnixStream::connect(&self.socket_path)
                    .await
                    .is_ok()
            {
                return Ok(());
            }
            let sleep_for = if std::time::Instant::now() < fast_window {
                std::time::Duration::from_micros(200)
            } else {
                std::time::Duration::from_millis(1)
            };
            tokio::time::sleep(sleep_for).await;
        }
        Err(KelsonError::ExternalTool(format!(
            "firecracker API socket {} did not become ready in {:?}",
            self.socket_path.display(),
            timeout
        )))
    }

    #[cfg(not(unix))]
    pub async fn wait_ready(&self, _timeout: std::time::Duration) -> Result<()> {
        Err(KelsonError::ExternalTool(format!(
            "firecracker API socket {} requires Unix domain sockets",
            self.socket_path.display()
        )))
    }

    pub async fn put_json(&self, path: &str, body: &serde_json::Value) -> Result<String> {
        self.request_json("PUT", path, body).await
    }

    pub async fn patch_json(&self, path: &str, body: &serde_json::Value) -> Result<String> {
        self.request_json("PATCH", path, body).await
    }

    #[cfg(unix)]
    async fn request_json(
        &self,
        method: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<String> {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        validate_unix_socket_path_len("firecracker API socket", &self.socket_path)?;

        const FC_API_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
        const MAX_FC_API_RESPONSE_BODY_BYTES: usize = 4 * 1024 * 1024;
        const MAX_FC_API_HEADER_COUNT: usize = 128;
        const MAX_FC_API_HEADER_BYTES: usize = 64 * 1024;

        let payload = serde_json::to_vec(body)?;
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        let stream = tokio::time::timeout(
            FC_API_IO_TIMEOUT,
            tokio::net::UnixStream::connect(&self.socket_path),
        )
        .await
        .map_err(|_| {
            KelsonError::ExternalTool(format!(
                "connect {} timed out after {FC_API_IO_TIMEOUT:?}",
                self.socket_path.display()
            ))
        })?
        .map_err(|e| {
            KelsonError::ExternalTool(format!(
                "connect {} failed: {e}",
                self.socket_path.display()
            ))
        })?;
        let (read_half, mut write_half) = stream.into_split();
        tokio::time::timeout(FC_API_IO_TIMEOUT, async {
            write_half.write_all(req.as_bytes()).await.map_err(|e| {
                KelsonError::ExternalTool(format!("firecracker HTTP write failed: {e}"))
            })?;
            write_half.write_all(&payload).await.map_err(|e| {
                KelsonError::ExternalTool(format!("firecracker body write failed: {e}"))
            })?;
            write_half
                .flush()
                .await
                .map_err(|e| KelsonError::ExternalTool(format!("firecracker flush failed: {e}")))
        })
        .await
        .map_err(|_| {
            KelsonError::ExternalTool(format!(
                "firecracker {method} {path} request write timed out after {FC_API_IO_TIMEOUT:?}"
            ))
        })??;

        // Firecracker's micro_http ignores `Connection: close` and keeps the socket open.
        // Read bounded headers until blank line and consume up to `MAX_FC_API_RESPONSE_BODY_BYTES`.
        let mut reader = BufReader::new(read_half);
        let mut header_bytes: usize = 0;
        let mut status_line = String::new();
        let status_cap = (MAX_FC_API_HEADER_BYTES + 1) as u64;
        let n = tokio::time::timeout(
            FC_API_IO_TIMEOUT,
            (&mut reader).take(status_cap).read_line(&mut status_line),
        )
        .await
        .map_err(|_| {
            KelsonError::ExternalTool(format!(
                "firecracker {method} {path} timed out reading status"
            ))
        })?
        .map_err(|e| KelsonError::ExternalTool(format!("firecracker status read failed: {e}")))?;
        if n == 0 {
            return Err(KelsonError::ExternalTool(format!(
                "firecracker {method} {path} returned empty response"
            )));
        }
        header_bytes = header_bytes.saturating_add(n);
        if header_bytes > MAX_FC_API_HEADER_BYTES || !status_line.ends_with('\n') {
            return Err(KelsonError::ExternalTool(format!(
                "firecracker {method} {path} response status line exceeds {MAX_FC_API_HEADER_BYTES} byte header limit"
            )));
        }

        let mut content_length: usize = 0;
        let mut header_count: usize = 0;
        loop {
            let remaining = MAX_FC_API_HEADER_BYTES.saturating_sub(header_bytes);
            let mut line = String::new();
            let hn = tokio::time::timeout(
                FC_API_IO_TIMEOUT,
                (&mut reader)
                    .take((remaining + 1) as u64)
                    .read_line(&mut line),
            )
            .await
            .map_err(|_| {
                KelsonError::ExternalTool(format!(
                    "firecracker {method} {path} header read timed out"
                ))
            })?
            .map_err(|e| {
                KelsonError::ExternalTool(format!("firecracker header read failed: {e}"))
            })?;
            header_bytes = header_bytes.saturating_add(hn);
            if header_bytes > MAX_FC_API_HEADER_BYTES {
                return Err(KelsonError::ExternalTool(format!(
                    "firecracker {method} {path} response headers exceed {MAX_FC_API_HEADER_BYTES} byte limit"
                )));
            }
            if hn == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            header_count += 1;
            if header_count > MAX_FC_API_HEADER_COUNT {
                return Err(KelsonError::ExternalTool(format!(
                    "firecracker {method} {path} response exceeds {MAX_FC_API_HEADER_COUNT} header limit"
                )));
            }
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                let parsed = v.trim().parse::<usize>().map_err(|e| {
                    KelsonError::ExternalTool(format!(
                        "firecracker {method} {path} invalid Content-Length {:?}: {e}",
                        v.trim()
                    ))
                })?;
                if parsed > MAX_FC_API_RESPONSE_BODY_BYTES {
                    return Err(KelsonError::ExternalTool(format!(
                        "firecracker {method} {path} Content-Length {parsed} exceeds {MAX_FC_API_RESPONSE_BODY_BYTES} byte limit"
                    )));
                }
                content_length = parsed;
            }
        }

        let mut resp_buf = vec![0u8; content_length];
        if content_length > 0 {
            tokio::time::timeout(FC_API_IO_TIMEOUT, reader.read_exact(&mut resp_buf))
                .await
                .map_err(|_| {
                    KelsonError::ExternalTool(format!(
                        "firecracker {method} {path} body read timed out"
                    ))
                })?
                .map_err(|e| {
                    KelsonError::ExternalTool(format!("firecracker body read failed: {e}"))
                })?;
        }

        let resp_body = String::from_utf8_lossy(&resp_buf).into_owned();
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status_code) {
            return Err(KelsonError::ExternalTool(format!(
                "firecracker {method} {path} returned HTTP {status_code}: {resp_body}"
            )));
        }
        Ok(resp_body)
    }

    #[cfg(not(unix))]
    async fn request_json(
        &self,
        _method: &str,
        _path: &str,
        _body: &serde_json::Value,
    ) -> Result<String> {
        Err(KelsonError::ExternalTool(
            "FirecrackerApiClient requires Unix domain sockets".to_string(),
        ))
    }
}

/// Host-side client speaking Firecracker's vsock UDS proxy protocol (`CONNECT <port>\n` -> `OK <id>\n`)
/// followed by newline-delimited JSON RPC frames.
#[derive(Debug, Clone)]
pub struct VsockHostClient {
    uds_path: std::path::PathBuf,
    port: u32,
}

impl VsockHostClient {
    pub fn new(uds_path: impl Into<std::path::PathBuf>, port: u32) -> Self {
        Self {
            uds_path: uds_path.into(),
            port,
        }
    }

    /// Retries `CONNECT <port>\n` with tight sub-ms backoff initially to minimize post-restore
    /// handshake latency while tolerating `TRANSPORT_RESET`.
    #[cfg(unix)]
    pub async fn connect_with_retry(&self, timeout: std::time::Duration) -> Result<VsockSession> {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        validate_unix_socket_path_len("firecracker vsock UDS", &self.uds_path)?;
        let deadline = tokio::time::Instant::now() + timeout;
        let mut last_err = String::new();
        let mut attempt = 0u32;
        while tokio::time::Instant::now() < deadline {
            attempt = attempt.saturating_add(1);
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let io_timeout = remaining.min(if attempt <= 10 {
                std::time::Duration::from_millis(50)
            } else {
                std::time::Duration::from_millis(250)
            });
            match tokio::time::timeout(io_timeout, tokio::net::UnixStream::connect(&self.uds_path))
                .await
            {
                Ok(Ok(stream)) => {
                    let (r, mut w) = stream.into_split();
                    let cmd = format!("CONNECT {}\n", self.port);
                    let write_rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    let write_timeout = write_rem.min(io_timeout);
                    let write_res = tokio::time::timeout(write_timeout, async {
                        w.write_all(cmd.as_bytes()).await?;
                        w.flush().await
                    })
                    .await;
                    match write_res {
                        Ok(Ok(())) => {
                            let mut reader = BufReader::new(r);
                            let mut line = String::new();
                            let read_rem =
                                deadline.saturating_duration_since(tokio::time::Instant::now());
                            let read_timeout = read_rem.min(io_timeout);
                            match tokio::time::timeout(
                                read_timeout,
                                (&mut reader).take(4096).read_line(&mut line),
                            )
                            .await
                            {
                                Ok(Ok(n)) if n > 0 && line.starts_with("OK ") => {
                                    return Ok(VsockSession { reader, writer: w });
                                }
                                Ok(Ok(_)) => {
                                    last_err = format!(
                                        "unexpected vsock handshake reply: {:?}",
                                        line.trim()
                                    );
                                }
                                Ok(Err(e)) => {
                                    last_err = format!("vsock handshake read error: {e}");
                                }
                                Err(_) => last_err = "vsock handshake read timed out".to_string(),
                            }
                        }
                        Ok(Err(e)) => last_err = format!("vsock handshake write error: {e}"),
                        Err(_) => last_err = "vsock handshake write timed out".to_string(),
                    }
                }
                Ok(Err(e)) => last_err = format!("vsock connect error: {e}"),
                Err(_) => last_err = "vsock connect timed out".to_string(),
            }
            let sleep_rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if sleep_rem.is_zero() {
                break;
            }
            let sleep_for = if attempt <= 100 {
                std::time::Duration::from_micros(250)
            } else {
                std::time::Duration::from_millis(1)
            };
            tokio::time::sleep(sleep_for.min(sleep_rem)).await;
        }
        Err(KelsonError::ExternalTool(format!(
            "vsock connect {} port {} timed out after {:?}: {last_err}",
            self.uds_path.display(),
            self.port,
            timeout
        )))
    }

    #[cfg(not(unix))]
    pub async fn connect_with_retry(&self, _timeout: std::time::Duration) -> Result<VsockSession> {
        Err(KelsonError::ExternalTool(format!(
            "vsock connect {} port {} requires Unix domain sockets",
            self.uds_path.display(),
            self.port
        )))
    }
}

#[cfg(unix)]
pub struct VsockSession {
    reader: tokio::io::BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: tokio::net::unix::OwnedWriteHalf,
}

#[cfg(unix)]
impl VsockSession {
    async fn write_frame<Req: Serialize>(&mut self, req: &Req) -> Result<()> {
        use tokio::io::AsyncWriteExt;

        let mut encoded = serde_json::to_vec(req)?;
        encoded.push(b'\n');
        self.writer
            .write_all(&encoded)
            .await
            .map_err(|e| KelsonError::ExternalTool(format!("vsock write failed: {e}")))?;
        self.writer
            .flush()
            .await
            .map_err(|e| KelsonError::ExternalTool(format!("vsock flush failed: {e}")))?;
        Ok(())
    }

    async fn read_frame_bytes(&mut self) -> Result<Vec<u8>> {
        use tokio::io::AsyncBufReadExt;

        const MAX_VSOCK_FRAME_BYTES: usize = 32 * 1024 * 1024;
        let mut buf = Vec::new();
        loop {
            let avail = self
                .reader
                .fill_buf()
                .await
                .map_err(|e| KelsonError::ExternalTool(format!("vsock read failed: {e}")))?;
            if avail.is_empty() {
                if buf.is_empty() {
                    return Err(KelsonError::ExternalTool(
                        "vsock peer closed EOF".to_string(),
                    ));
                }
                break;
            }
            if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
                let take = nl + 1;
                if buf.len() + take > MAX_VSOCK_FRAME_BYTES {
                    return Err(KelsonError::ExternalTool(
                        "vsock response exceeds 32 MiB frame limit".to_string(),
                    ));
                }
                buf.extend_from_slice(&avail[..nl]);
                self.reader.consume(take);
                break;
            }
            let len = avail.len();
            if buf.len() + len > MAX_VSOCK_FRAME_BYTES {
                return Err(KelsonError::ExternalTool(
                    "vsock response exceeds 32 MiB frame limit".to_string(),
                ));
            }
            buf.extend_from_slice(avail);
            self.reader.consume(len);
        }
        Ok(buf)
    }

    pub async fn call<Req: Serialize, Resp: serde::de::DeserializeOwned>(
        &mut self,
        req: &Req,
    ) -> Result<Resp> {
        self.call_with_timeout(req, std::time::Duration::from_secs(120))
            .await
    }

    pub async fn call_with_timeout<Req: Serialize, Resp: serde::de::DeserializeOwned>(
        &mut self,
        req: &Req,
        timeout: std::time::Duration,
    ) -> Result<Resp> {
        let deadline = tokio::time::Instant::now() + timeout;
        tokio::time::timeout_at(deadline, self.write_frame(req))
            .await
            .map_err(|_| {
                KelsonError::ExternalTool(format!("vsock write timed out after {timeout:?}"))
            })??;
        let buf = tokio::time::timeout_at(deadline, self.read_frame_bytes())
            .await
            .map_err(|_| {
                KelsonError::ExternalTool(format!("vsock read timed out after {timeout:?}"))
            })??;
        Ok(serde_json::from_slice(&buf)?)
    }

    /// Sends a single NDJSON request and invokes `on_frame` incrementally for each NDJSON
    /// response frame received until `on_frame` returns `Ok(false)` (terminal frame) or `Err`.
    pub async fn call_stream<Req, Resp, F>(
        &mut self,
        req: &Req,
        timeout: std::time::Duration,
        mut on_frame: F,
    ) -> Result<()>
    where
        Req: Serialize,
        Resp: serde::de::DeserializeOwned,
        F: FnMut(Resp) -> Result<bool>,
    {
        let deadline = tokio::time::Instant::now() + timeout;
        tokio::time::timeout_at(deadline, self.write_frame(req))
            .await
            .map_err(|_| {
                KelsonError::ExternalTool(format!("vsock write timed out after {timeout:?}"))
            })??;
        loop {
            let buf = tokio::time::timeout_at(deadline, self.read_frame_bytes())
                .await
                .map_err(|_| {
                    KelsonError::ExternalTool(format!("vsock stream timed out after {timeout:?}"))
                })??;
            if buf.is_empty() {
                continue;
            }
            let frame: Resp = serde_json::from_slice(&buf)?;
            if !on_frame(frame)? {
                return Ok(());
            }
        }
    }

    /// Async variant of [`Self::call_stream`] allowing callers to apply backpressure (e.g.
    /// sending chunks to a bounded `tokio::sync::mpsc::Sender`) under the shared `timeout`.
    pub async fn call_stream_async<Req, Resp, F, Fut>(
        &mut self,
        req: &Req,
        timeout: std::time::Duration,
        mut on_frame: F,
    ) -> Result<()>
    where
        Req: Serialize,
        Resp: serde::de::DeserializeOwned,
        F: FnMut(Resp) -> Fut,
        Fut: std::future::Future<Output = Result<bool>>,
    {
        let deadline = tokio::time::Instant::now() + timeout;
        tokio::time::timeout_at(deadline, self.write_frame(req))
            .await
            .map_err(|_| {
                KelsonError::ExternalTool(format!("vsock write timed out after {timeout:?}"))
            })??;
        loop {
            let buf = tokio::time::timeout_at(deadline, self.read_frame_bytes())
                .await
                .map_err(|_| {
                    KelsonError::ExternalTool(format!("vsock stream timed out after {timeout:?}"))
                })??;
            if buf.is_empty() {
                continue;
            }
            let frame: Resp = serde_json::from_slice(&buf)?;
            let keep_going = tokio::time::timeout_at(deadline, on_frame(frame))
                .await
                .map_err(|_| {
                    KelsonError::ExternalTool(format!("vsock stream timed out after {timeout:?}"))
                })??;
            if !keep_going {
                return Ok(());
            }
        }
    }

    /// Like [`Self::call_stream_async`], but races `cancel` alongside `read_frame_bytes()` and
    /// `on_frame(...)` so silent guest streams abort immediately when the host caller disconnects.
    /// Returns `Ok(true)` if `cancel` fired, or `Ok(false)` when `on_frame` ended the stream.
    pub async fn call_stream_async_cancellable<Req, Resp, F, Fut, C>(
        &mut self,
        req: &Req,
        timeout: std::time::Duration,
        cancel: C,
        mut on_frame: F,
    ) -> Result<bool>
    where
        Req: Serialize,
        Resp: serde::de::DeserializeOwned,
        F: FnMut(Resp) -> Fut,
        Fut: std::future::Future<Output = Result<bool>>,
        C: std::future::Future<Output = ()>,
    {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut cancel = std::pin::pin!(cancel);
        tokio::select! {
            biased;
            () = cancel.as_mut() => return Ok(true),
            res = tokio::time::timeout_at(deadline, self.write_frame(req)) => {
                res.map_err(|_| {
                    KelsonError::ExternalTool(format!("vsock write timed out after {timeout:?}"))
                })??;
            }
        }
        loop {
            let buf = tokio::select! {
                biased;
                () = cancel.as_mut() => return Ok(true),
                res = tokio::time::timeout_at(deadline, self.read_frame_bytes()) => {
                    res.map_err(|_| {
                        KelsonError::ExternalTool(format!("vsock stream timed out after {timeout:?}"))
                    })??
                }
            };
            if buf.is_empty() {
                continue;
            }
            let frame: Resp = serde_json::from_slice(&buf)?;
            let keep_going = tokio::select! {
                biased;
                () = cancel.as_mut() => return Ok(true),
                res = tokio::time::timeout_at(deadline, on_frame(frame)) => {
                    res.map_err(|_| {
                        KelsonError::ExternalTool(format!("vsock stream timed out after {timeout:?}"))
                    })??
                }
            };
            if !keep_going {
                return Ok(false);
            }
        }
    }
}

#[cfg(not(unix))]
pub struct VsockSession;

#[cfg(not(unix))]
impl VsockSession {
    pub async fn call<Req: Serialize, Resp: serde::de::DeserializeOwned>(
        &mut self,
        _req: &Req,
    ) -> Result<Resp> {
        Err(KelsonError::ExternalTool(
            "VsockSession requires Unix domain sockets".to_string(),
        ))
    }

    pub async fn call_with_timeout<Req: Serialize, Resp: serde::de::DeserializeOwned>(
        &mut self,
        _req: &Req,
        _timeout: std::time::Duration,
    ) -> Result<Resp> {
        Err(KelsonError::ExternalTool(
            "VsockSession requires Unix domain sockets".to_string(),
        ))
    }

    pub async fn call_stream<Req, Resp, F>(
        &mut self,
        _req: &Req,
        _timeout: std::time::Duration,
        _on_frame: F,
    ) -> Result<()>
    where
        Req: Serialize,
        Resp: serde::de::DeserializeOwned,
        F: FnMut(Resp) -> Result<bool>,
    {
        Err(KelsonError::ExternalTool(
            "VsockSession requires Unix domain sockets".to_string(),
        ))
    }

    pub async fn call_stream_async<Req, Resp, F, Fut>(
        &mut self,
        _req: &Req,
        _timeout: std::time::Duration,
        _on_frame: F,
    ) -> Result<()>
    where
        Req: Serialize,
        Resp: serde::de::DeserializeOwned,
        F: FnMut(Resp) -> Fut,
        Fut: std::future::Future<Output = Result<bool>>,
    {
        Err(KelsonError::ExternalTool(
            "VsockSession requires Unix domain sockets".to_string(),
        ))
    }

    pub async fn call_stream_async_cancellable<Req, Resp, F, Fut, C>(
        &mut self,
        _req: &Req,
        _timeout: std::time::Duration,
        _cancel: C,
        _on_frame: F,
    ) -> Result<bool>
    where
        Req: Serialize,
        Resp: serde::de::DeserializeOwned,
        F: FnMut(Resp) -> Fut,
        Fut: std::future::Future<Output = Result<bool>>,
        C: std::future::Future<Output = ()>,
    {
        Err(KelsonError::ExternalTool(
            "VsockSession requires Unix domain sockets".to_string(),
        ))
    }
}

/// Cloud Hypervisor v54+ GPU lease-pool config plan (VFIO + 1 GiB hugepages + `add-disk`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudHypervisorGpuPlan {
    pub workspace_id: WorkspaceId,
    pub version_id: VersionId,
    pub gpu_bdf: String,
    pub hugepage_size: String,
    pub vhost_user_blk_socket: String,
    pub add_disk_payload: serde_json::Value,
    pub tenant_sticky_lease: bool,
}

pub struct GpuLeaseAdvisor;

impl GpuLeaseAdvisor {
    /// Returns `true` when releasing a warm GPU VM during an idle gap saves cost:
    /// `E[gap] > t_r * (1 + lambda / p_g)`
    /// where `t_r` = restore seconds, `p_g` = GPU price ($/s), `lambda` = latency penalty ($/s).
    pub fn should_release(
        expected_gap_sec: f64,
        restore_sec: f64,
        gpu_price_per_sec: f64,
        latency_penalty_per_sec: f64,
    ) -> bool {
        if gpu_price_per_sec <= 0.0 {
            return false;
        }
        let threshold = restore_sec * (1.0 + latency_penalty_per_sec / gpu_price_per_sec);
        expected_gap_sec > threshold
    }

    pub fn build_gpu_plan(
        ws_id: &WorkspaceId,
        ver_id: &VersionId,
        gpu_bdf: impl Into<String>,
        vhost_sock: impl Into<String>,
    ) -> CloudHypervisorGpuPlan {
        let sock = vhost_sock.into();
        CloudHypervisorGpuPlan {
            workspace_id: ws_id.clone(),
            version_id: ver_id.clone(),
            gpu_bdf: gpu_bdf.into(),
            hugepage_size: "1G".to_string(),
            vhost_user_blk_socket: sock.clone(),
            add_disk_payload: serde_json::json!({
                "vhost_user": true,
                "vhost_socket": sock,
                "queue_size": 128,
                "num_queues": 2,
                "direct": false
            }),
            tenant_sticky_lease: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn jailer_args_and_chroot_paths_validate_ids_and_flags() {
        let cfg = JailerConfig {
            jailer_bin: PathBuf::from("/usr/local/bin/jailer"),
            uid: 10001,
            gid: 10001,
            chroot_base: PathBuf::from("/srv/jailer"),
            numa_node: 0,
        };
        let fc_bin = Path::new("/usr/local/bin/firecracker");
        let args = build_jailer_args(&cfg, fc_bin, "vm-abc-123", "/run/firecracker.socket")
            .expect("valid jailer args");
        assert_eq!(
            args,
            vec![
                "--id",
                "vm-abc-123",
                "--exec-file",
                "/usr/local/bin/firecracker",
                "--uid",
                "10001",
                "--gid",
                "10001",
                "--chroot-base-dir",
                "/srv/jailer",
                "--",
                "--api-sock",
                "/run/firecracker.socket",
            ]
        );
        assert!(
            !args.iter().any(|a| a == "--node"),
            "Firecracker Jailer v1.19.0+ rejects removed --node flag"
        );
        assert!(
            !args.iter().any(|a| a == "--new-pid-ns"),
            "Omitting --new-pid-ns ensures jailer execve's Firecracker in-place so Child tracks the real VMM PID"
        );
        assert_eq!(
            jailer_chroot_root(&cfg.chroot_base, fc_bin, "vm-abc-123"),
            PathBuf::from("/srv/jailer/firecracker/vm-abc-123/root")
        );

        // Reject invalid IDs (path traversal / underscore / empty / >64 chars) and relative api sock.
        assert!(build_jailer_args(&cfg, fc_bin, "", "/run/api.sock").is_err());
        assert!(build_jailer_args(&cfg, fc_bin, "../escape", "/run/api.sock").is_err());
        assert!(build_jailer_args(&cfg, fc_bin, "bad_id", "/run/api.sock").is_err());
        assert!(build_jailer_args(&cfg, fc_bin, &"a".repeat(65), "/run/api.sock").is_err());
        assert!(build_jailer_args(&cfg, fc_bin, "ok-1", "relative.sock").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn jailer_instance_dir_enforces_0700_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let cfg = JailerConfig {
            jailer_bin: PathBuf::from("/usr/local/bin/jailer"),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            chroot_base: tmp.path().to_path_buf(),
            numa_node: 0,
        };
        let fc_bin = Path::new("/usr/local/bin/firecracker");
        let (_, chroot_root, instance_dir) = prepare_jailer_instance_dirs(
            &cfg,
            fc_bin,
            "vm-perm-1",
            "/run/firecracker.socket",
            "/run/kelson-fc-vsock",
        )
        .unwrap();
        let mode = std::fs::metadata(&instance_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o700,
            "jailer instance_dir must be 0o700 to protect guest RAM under custom chroot_base"
        );
        assert!(chroot_root.join("assets").is_dir());
        assert!(chroot_root.join("snapshots").is_dir());
    }

    #[test]
    fn build_launch_plan_omits_clock_realtime_and_deprecated_enable_diff_snapshots() {
        let fc = FirecrackerUblkBackend::default();
        let plan = fc
            .build_launch_plan(
                &WorkspaceId::new("ws_plan_test"),
                &VersionId::new("v1"),
                &ComputeSpec::small_cpu(),
                "/dev/ublkb0",
                "ns0",
                "/run/kelson/v.sock",
            )
            .unwrap();
        assert!(
            plan.snapshot_load_payload.get("clock_realtime").is_none(),
            "snapshot/load payload must not set clock_realtime (breaks nested KVM/aarch64/FC<1.16)"
        );
        assert!(
            plan.snapshot_load_payload
                .get("enable_diff_snapshots")
                .is_none(),
            "snapshot/load payload must not set deprecated enable_diff_snapshots"
        );
        assert_eq!(plan.snapshot_load_payload["resume_vm"], true);
    }

    #[test]
    fn vm_resource_limits_reject_excessive_vcpu_and_memory() {
        assert!(validate_vm_resource_limits(2, 1024).is_ok());
        assert!(
            validate_vm_resource_limits(configured_max_vcpu(), configured_max_memory_mib()).is_ok()
        );
        assert!(matches!(
            validate_vm_resource_limits(configured_max_vcpu() + 1, 1024),
            Err(KelsonError::InvalidArgument(_))
        ));
        assert!(matches!(
            validate_vm_resource_limits(2, configured_max_memory_mib() + 1),
            Err(KelsonError::InvalidArgument(_))
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn vsock_session_call_stream_streams_frames_and_reuses_session() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        use kelson_guest_agent::{GuestRequest, GuestResponse};
        use std::collections::BTreeMap;
        use std::time::Duration;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let uds_path = dir.path().join("v.sock");
        let listener = UnixListener::bind(&uds_path).unwrap();

        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut lines = BufReader::new(r).lines();

            // Firecracker host->guest vsock handshake.
            let connect = lines.next_line().await.unwrap().unwrap();
            assert_eq!(connect, "CONNECT 5200");
            w.write_all(b"OK 1073741824\n").await.unwrap();
            w.flush().await.unwrap();

            // First request: ExecStream -> emit chunk 1 immediately, sleep 180ms, emit stderr + StreamEnd.
            let req_line = lines.next_line().await.unwrap().unwrap();
            let req: GuestRequest = serde_json::from_str(&req_line).unwrap();
            assert!(matches!(req, GuestRequest::ExecStream { .. }));

            let c1 = serde_json::to_string(&GuestResponse::StreamChunk {
                stream: "stdout".to_string(),
                data_b64: BASE64.encode(b"live-part-1\n"),
            })
            .unwrap();
            w.write_all(format!("{c1}\n").as_bytes()).await.unwrap();
            w.flush().await.unwrap();

            tokio::time::sleep(Duration::from_millis(180)).await;

            let c2 = serde_json::to_string(&GuestResponse::StreamChunk {
                stream: "stderr".to_string(),
                data_b64: BASE64.encode(b"warn-part-2\n"),
            })
            .unwrap();
            let end = serde_json::to_string(&GuestResponse::StreamEnd {
                outcome: "exited".to_string(),
                exit_code: Some(0),
                error: None,
            })
            .unwrap();
            w.write_all(format!("{c2}\n{end}\n").as_bytes())
                .await
                .unwrap();
            w.flush().await.unwrap();

            // Second request on same persistent vsock session: Health.
            let h_line = lines.next_line().await.unwrap().unwrap();
            let h_req: GuestRequest = serde_json::from_str(&h_line).unwrap();
            assert!(matches!(h_req, GuestRequest::Health));
            let ok = serde_json::to_string(&GuestResponse::Ok {
                message: "alive".to_string(),
                dry_run: false,
            })
            .unwrap();
            w.write_all(format!("{ok}\n").as_bytes()).await.unwrap();
            w.flush().await.unwrap();
        });

        let mut sess = VsockHostClient::new(&uds_path, 5200)
            .connect_with_retry(Duration::from_secs(2))
            .await
            .unwrap();

        let req = GuestRequest::ExecStream {
            command: Some("echo test".to_string()),
            argv: None,
            cwd: "/workspace".to_string(),
            env: BTreeMap::new(),
            inherit_env: true,
            timeout_ms: Some(5000),
            exec_uid: None,
            exec_gid: None,
        };

        let t0 = std::time::Instant::now();
        let mut first_chunk_elapsed = None;
        let mut received = Vec::new();
        let mut final_exit = None;

        sess.call_stream(
            &req,
            Duration::from_secs(5),
            |frame: GuestResponse| match frame {
                GuestResponse::StreamChunk { stream, data_b64 } => {
                    if first_chunk_elapsed.is_none() {
                        first_chunk_elapsed = Some(t0.elapsed());
                    }
                    let bytes = BASE64.decode(data_b64).unwrap();
                    received.push((stream, String::from_utf8(bytes).unwrap()));
                    Ok(true)
                }
                GuestResponse::StreamEnd {
                    outcome, exit_code, ..
                } => {
                    assert_eq!(outcome, "exited");
                    final_exit = exit_code;
                    Ok(false)
                }
                other => panic!("unexpected frame: {other:?}"),
            },
        )
        .await
        .unwrap();

        assert!(
            first_chunk_elapsed.unwrap() < Duration::from_millis(150),
            "expected first frame before 180ms pause, got {:?}",
            first_chunk_elapsed
        );
        assert_eq!(
            received,
            vec![
                ("stdout".to_string(), "live-part-1\n".to_string()),
                ("stderr".to_string(), "warn-part-2\n".to_string()),
            ]
        );
        assert_eq!(final_exit, Some(0));

        // Reuse the same VsockSession after streaming completes.
        let health: GuestResponse = sess.call(&GuestRequest::Health).await.unwrap();
        assert!(matches!(
            health,
            GuestResponse::Ok {
                message,
                dry_run: false
            } if message == "alive"
        ));
        srv.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn firecracker_api_client_rejects_oversized_content_length_and_headers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();

        // 1. Oversized Content-Length (> 4 MiB) must be rejected without allocating.
        let sock_len = dir.path().join("fc-oversized-len.sock");
        let listener1 = UnixListener::bind(&sock_len).unwrap();
        let srv1 = tokio::spawn(async move {
            let (mut s, _) = listener1.accept().await.unwrap();
            let mut tmp = [0u8; 512];
            let _ = s.read(&mut tmp).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n")
                .await;
            let _ = s.flush().await;
        });
        let client1 = FirecrackerApiClient::new(&sock_len);
        let err1 = client1
            .put_json("/machine-config", &serde_json::json!({}))
            .await
            .expect_err("oversized Content-Length must be rejected");
        assert!(
            err1.to_string().contains("exceeds"),
            "unexpected error for oversized Content-Length: {err1}"
        );
        srv1.await.unwrap();

        // 2. Excessive header count (> 128) must be rejected.
        let sock_hdrs = dir.path().join("fc-too-many-hdrs.sock");
        let listener2 = UnixListener::bind(&sock_hdrs).unwrap();
        let srv2 = tokio::spawn(async move {
            let (mut s, _) = listener2.accept().await.unwrap();
            let mut tmp = [0u8; 512];
            let _ = s.read(&mut tmp).await;
            let mut resp = String::from("HTTP/1.1 200 OK\r\n");
            for i in 0..140 {
                resp.push_str(&format!("X-H-{i}: v\r\n"));
            }
            resp.push_str("\r\n");
            let _ = s.write_all(resp.as_bytes()).await;
            let _ = s.flush().await;
        });
        let client2 = FirecrackerApiClient::new(&sock_hdrs);
        let err2 = client2
            .put_json("/machine-config", &serde_json::json!({}))
            .await
            .expect_err("excessive headers must be rejected");
        assert!(
            err2.to_string().contains("header limit"),
            "unexpected error for excessive headers: {err2}"
        );
        srv2.await.unwrap();

        // 3. Normal 204 No Content still succeeds cleanly.
        let sock_ok = dir.path().join("fc-ok.sock");
        let listener3 = UnixListener::bind(&sock_ok).unwrap();
        let srv3 = tokio::spawn(async move {
            let (mut s, _) = listener3.accept().await.unwrap();
            let mut tmp = [0u8; 512];
            let _ = s.read(&mut tmp).await;
            let _ = s
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await;
            let _ = s.flush().await;
        });
        let client3 = FirecrackerApiClient::new(&sock_ok);
        let body = client3
            .put_json(
                "/actions",
                &serde_json::json!({"action_type": "InstanceStart"}),
            )
            .await
            .expect("valid 204 response should succeed");
        assert!(body.is_empty());
        srv3.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn vsock_connect_and_session_enforce_timeouts_on_stalled_peer() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("vsock-stall.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        // Accept and stall forever without answering CONNECT -> must respect connect timeout.
        let srv_stall = tokio::spawn(async move {
            let (_s, _) = listener.accept().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        });
        let t0 = std::time::Instant::now();
        let err = VsockHostClient::new(&sock, 5200)
            .connect_with_retry(std::time::Duration::from_millis(120))
            .await
            .err()
            .expect("stalled handshake must time out");
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(1),
            "connect_with_retry exceeded deadline: {:?} ({err})",
            t0.elapsed()
        );
        srv_stall.abort();

        // Test VsockSession::call_with_timeout timing out when peer accepts handshake then stalls.
        let sock2 = dir.path().join("vsock-session-stall.sock");
        let listener2 = UnixListener::bind(&sock2).unwrap();
        let srv2 = tokio::spawn(async move {
            let (s, _) = listener2.accept().await.unwrap();
            let (r, mut w) = s.into_split();
            let mut reader = BufReader::new(r);
            let mut line = String::new();
            let _ = reader.read_line(&mut line).await;
            let _ = w.write_all(b"OK 999\n").await;
            let _ = w.flush().await;
            // Never read request or write response.
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        });
        let mut sess = VsockHostClient::new(&sock2, 5200)
            .connect_with_retry(std::time::Duration::from_secs(1))
            .await
            .unwrap();
        let err2 = sess
            .call_with_timeout::<_, serde_json::Value>(
                &serde_json::json!({"op": "ping"}),
                std::time::Duration::from_millis(100),
            )
            .await
            .expect_err("stalled session call must time out");
        assert!(
            err2.to_string().contains("timed out"),
            "unexpected error: {err2}"
        );
        srv2.abort();
    }

    #[test]
    fn validate_unix_socket_path_len_enforces_strict_108_byte_sun_len_bound() {
        let p_ok = PathBuf::from(format!("/{}", "a".repeat(UNIX_SUN_PATH_MAX_LEN - 1)));
        assert_eq!(p_ok.to_string_lossy().len(), 107);
        assert!(validate_unix_socket_path_len("test", &p_ok).is_ok());

        let p_108 = PathBuf::from(format!("/{}", "a".repeat(UNIX_SUN_PATH_MAX_LEN)));
        assert_eq!(p_108.to_string_lossy().len(), 108);
        assert!(matches!(
            validate_unix_socket_path_len("test", &p_108),
            Err(KelsonError::InvalidArgument(_))
        ));

        assert!(matches!(
            validate_unix_socket_path_len("test", Path::new("")),
            Err(KelsonError::InvalidArgument(_))
        ));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn jailer_dirs_and_uds_clients_fail_fast_on_overlong_sun_path() {
        let tmp = tempfile::tempdir().unwrap();
        let deep_base = tmp.path().join("x".repeat(65));
        let cfg = JailerConfig {
            jailer_bin: PathBuf::from("/usr/local/bin/jailer"),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            chroot_base: deep_base.clone(),
            numa_node: 0,
        };
        let fc_bin = Path::new("/usr/local/bin/firecracker");
        let err = prepare_jailer_instance_dirs(
            &cfg,
            fc_bin,
            "v-0123456789abcdef",
            "/run/fc.sock",
            "/run/kelson-fc-vsock",
        )
        .expect_err("overlong jailer UDS path must be rejected before creating dirs");
        assert!(
            matches!(err, KelsonError::InvalidArgument(_)),
            "expected InvalidArgument, got: {err:?}"
        );
        assert!(
            !deep_base.exists(),
            "failed pre-validation must not create chroot_base directories"
        );

        let overlong_sock = PathBuf::from(format!("/tmp/{}.sock", "z".repeat(105)));
        assert!(overlong_sock.to_string_lossy().len() >= 108);
        let t0 = std::time::Instant::now();
        let api_err = FirecrackerApiClient::new(&overlong_sock)
            .wait_ready(std::time::Duration::from_secs(5))
            .await
            .expect_err("wait_ready must fail fast on >=108B path");
        assert!(matches!(api_err, KelsonError::InvalidArgument(_)));
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(200),
            "wait_ready must fail immediately instead of spinning until timeout"
        );

        let t1 = std::time::Instant::now();
        let vsock_err = VsockHostClient::new(&overlong_sock, 5200)
            .connect_with_retry(std::time::Duration::from_secs(5))
            .await
            .err()
            .expect("connect_with_retry must fail fast on >=108B path");
        assert!(matches!(vsock_err, KelsonError::InvalidArgument(_)));
        assert!(
            t1.elapsed() < std::time::Duration::from_millis(200),
            "connect_with_retry must fail immediately instead of spinning until timeout"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prepare_jailer_instance_dirs_validates_chroot_base_and_exec_dir_0700() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let fc_bin = Path::new("/usr/local/bin/firecracker");

        // 1. Symlink `chroot_base` must be rejected without touching the symlink target.
        let victim = tmp.path().join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sym_base = tmp.path().join("sym-jailer");
        std::os::unix::fs::symlink(&victim, &sym_base).unwrap();
        let sym_cfg = JailerConfig {
            jailer_bin: PathBuf::from("/usr/local/bin/jailer"),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            chroot_base: sym_base,
            numa_node: 0,
        };
        let sym_err = prepare_jailer_instance_dirs(
            &sym_cfg,
            fc_bin,
            "v-0123456789abcdef",
            "/run/fc.sock",
            "/run/kelson-fc-vsock",
        )
        .expect_err("symlink chroot_base must be rejected");
        assert!(matches!(sym_err, KelsonError::InvalidArgument(_)));
        assert!(!victim.join("firecracker").exists());
        assert_eq!(
            std::fs::symlink_metadata(&victim)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755,
            "victim target mode must remain untouched"
        );

        // 2. Pre-existing group/world-writable `chroot_base` (e.g. 0o775) must be rejected
        //    without chmodding it.
        let writable_base = tmp.path().join("writable-jailer");
        std::fs::create_dir(&writable_base).unwrap();
        std::fs::set_permissions(&writable_base, std::fs::Permissions::from_mode(0o775)).unwrap();
        let writable_cfg = JailerConfig {
            jailer_bin: PathBuf::from("/usr/local/bin/jailer"),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            chroot_base: writable_base.clone(),
            numa_node: 0,
        };
        let wr_err = prepare_jailer_instance_dirs(
            &writable_cfg,
            fc_bin,
            "v-0123456789abcdef",
            "/run/fc.sock",
            "/run/kelson-fc-vsock",
        )
        .expect_err("group-writable chroot_base must be rejected");
        assert!(matches!(wr_err, KelsonError::InvalidArgument(_)));
        assert_eq!(
            std::fs::symlink_metadata(&writable_base)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o775,
            "rejected group-writable chroot_base must NOT be fchmodded"
        );

        // 3. Missing `<work_dir>/jailer` creates BOTH `chroot_base`, `<chroot_base>/firecracker`,
        //    and `instance_dir` with exact 0o700 so `VsockEgressBridge` (`<chroot_base>/.eg`)
        //    always passes ancestor validation regardless of process umask!
        let fresh_base = tmp.path().join("fresh-jailer");
        let fresh_cfg = JailerConfig {
            jailer_bin: PathBuf::from("/usr/local/bin/jailer"),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            chroot_base: fresh_base.clone(),
            numa_node: 0,
        };
        let (_, _, instance_dir) = prepare_jailer_instance_dirs(
            &fresh_cfg,
            fc_bin,
            "v-0123456789abcdef",
            "/run/fc.sock",
            "/run/kelson-fc-vsock",
        )
        .unwrap();
        for dir in [&fresh_base, &fresh_base.join("firecracker"), &instance_dir] {
            assert_eq!(
                std::fs::symlink_metadata(dir).unwrap().permissions().mode() & 0o7777,
                0o700,
                "directory {} must have exact 0o700 permissions",
                dir.display()
            );
        }
        // Creating `<chroot_base>/.eg` (VsockEgressBridge staging dir) succeeds cleanly.
        crate::firecracker_runtime::ensure_secure_work_dir(&fresh_base.join(".eg")).unwrap();
    }
}
