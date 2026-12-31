#[cfg(target_os = "linux")]
fn tmpfs_mount_specs() -> &'static [(&'static str, &'static str)] {
    &[
        ("/tmp", "size=256M,mode=1777"),
        ("/run", "size=64M,mode=0755"),
        ("/dev/shm", "size=256M,mode=1777"),
        ("/var/tmp", "size=256M,mode=1777"),
    ]
}

#[cfg(target_os = "linux")]
use kelson_guest_agent::server::mountinfo_contains_mount_point_bytes;

#[cfg(target_os = "linux")]
fn is_target_already_mounted(target: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    if let Ok(mountinfo) = std::fs::read("/proc/self/mountinfo")
        && mountinfo_contains_mount_point_bytes(&mountinfo, target.as_os_str().as_bytes())
    {
        return true;
    }

    if let Some(parent) = target.parent()
        && parent != target
        && let (Ok(target_meta), Ok(parent_meta)) =
            (std::fs::symlink_metadata(target), std::fs::metadata(parent))
        && target_meta.dev() != parent_meta.dev()
    {
        return true;
    }

    false
}

#[cfg(target_os = "linux")]
fn init_tmpfs_mounts_with<FIsMounted, FMount>(
    specs: &[(&str, &str)],
    mut is_mounted: FIsMounted,
    mut mount_fn: FMount,
) where
    FIsMounted: FnMut(&str) -> bool,
    FMount: FnMut(&str, &str) -> std::io::Result<()>,
{
    for &(target, opts) in specs {
        if is_mounted(target) {
            continue;
        }
        if let Err(err) = mount_fn(target, opts)
            && err.raw_os_error() != Some(libc::EBUSY)
        {
            eprintln!("kelson-guest-agent: mount tmpfs on {target} ({opts}) failed: {err}");
        }
    }
}

#[cfg(target_os = "linux")]
fn init_pid1_environment() {
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;

    // Ensure writable, size-capped tmpfs mounts exist on read-only microVM rootfs images
    // without stacking duplicate mounts when `/sbin/kelson-init` already mounted them.
    init_tmpfs_mounts_with(
        tmpfs_mount_specs(),
        |target| is_target_already_mounted(std::path::Path::new(target)),
        |target, opts| {
            let _ = fs::create_dir_all(target);
            let src = CString::new("tmpfs").map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid tmpfs source")
            })?;
            let dst = CString::new(std::path::Path::new(target).as_os_str().as_bytes()).map_err(
                |_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid mount target"),
            )?;
            let fstype = CString::new("tmpfs").map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid fstype")
            })?;
            let data = CString::new(opts).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid mount opts")
            })?;
            let rc = unsafe {
                libc::mount(
                    src.as_ptr(),
                    dst.as_ptr(),
                    fstype.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV,
                    data.as_ptr().cast::<libc::c_void>(),
                )
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        },
    );

    // Bring up loopback `lo` (`127.0.0.1/8`) via ioctl so localhost works inside microVMs.
    bring_up_loopback();
}

#[cfg(target_os = "linux")]
fn bring_up_loopback() {
    const SIOCGIFFLAGS: libc::Ioctl = 0x8913;
    const SIOCSIFFLAGS: libc::Ioctl = 0x8914;
    const SIOCSIFADDR: libc::Ioctl = 0x8916;
    const SIOCSIFNETMASK: libc::Ioctl = 0x891c;

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct IfReqFlags {
        ifr_name: [libc::c_char; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct IfReqAddr {
        ifr_name: [libc::c_char; libc::IFNAMSIZ],
        ifr_addr: libc::sockaddr_in,
        _pad: [u8; 8],
    }

    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return;
    }

    let mut ifr_name = [0 as libc::c_char; libc::IFNAMSIZ];
    ifr_name[0] = b'l' as libc::c_char;
    ifr_name[1] = b'o' as libc::c_char;

    let mut addr = IfReqAddr {
        ifr_name,
        ifr_addr: libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
            },
            sin_zero: [0; 8],
        },
        _pad: [0; 8],
    };
    let mut mask = IfReqAddr {
        ifr_name,
        ifr_addr: libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes([255, 0, 0, 0]),
            },
            sin_zero: [0; 8],
        },
        _pad: [0; 8],
    };
    let mut flags = IfReqFlags {
        ifr_name,
        ifr_flags: 0,
        _pad: [0; 22],
    };

    unsafe {
        let _ = libc::ioctl(fd, SIOCSIFADDR, &mut addr);
        let _ = libc::ioctl(fd, SIOCSIFNETMASK, &mut mask);
        if libc::ioctl(fd, SIOCGIFFLAGS, &mut flags) == 0 {
            flags.ifr_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            let _ = libc::ioctl(fd, SIOCSIFFLAGS, &mut flags);
        }
        libc::close(fd);
    }
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use kelson_guest_agent::{serve_unix, serve_vsock};
    use std::path::PathBuf;

    let args: Vec<String> = std::env::args().collect();
    let mut sock_path = PathBuf::from("/run/kelson-guest-agent.sock");
    let mut vsock_port: Option<u32> = None;
    let mut egress_proxy_vsock_port: Option<u32> = None;
    let mut egress_proxy_listen_port: Option<u16> = None;
    let mut privileged = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--sock" if i + 1 < args.len() => {
                sock_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--vsock-port" if i + 1 < args.len() => {
                vsock_port = Some(args[i + 1].parse()?);
                i += 2;
            }
            "--egress-proxy-vsock-port" if i + 1 < args.len() => {
                egress_proxy_vsock_port = Some(args[i + 1].parse()?);
                i += 2;
            }
            "--egress-proxy-listen-port" if i + 1 < args.len() => {
                egress_proxy_listen_port = Some(args[i + 1].parse()?);
                i += 2;
            }
            "--privileged-guest" => {
                privileged = true;
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    if std::process::id() == 1 {
        init_pid1_environment();
        tokio::spawn(async {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let _ =
                    tokio::task::spawn_blocking(kelson_guest_agent::server::reap_orphan_zombies)
                        .await;
            }
        });
    }

    if let Some(proxy_port) = egress_proxy_vsock_port
        && proxy_port > 0
        && let Err(e) = kelson_guest_agent::server::configure_egress_proxy_bridge(
            proxy_port,
            egress_proxy_listen_port,
        )
        .await
    {
        eprintln!(
            "kelson-guest-agent: failed to start egress proxy bridge on vsock port {proxy_port}: {e}"
        );
    }

    if let Some(port) = vsock_port {
        serve_vsock(port, privileged).await?;
    } else {
        serve_unix(&sock_path, privileged).await?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    Err("kelson-guest-agent daemon requires Linux".into())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn tmpfs_mount_specs_cap_all_writable_mounts() {
        let specs = tmpfs_mount_specs();
        assert_eq!(specs.len(), 4);
        assert!(specs.contains(&("/tmp", "size=256M,mode=1777")));
        assert!(specs.contains(&("/dev/shm", "size=256M,mode=1777")));
        assert!(specs.contains(&("/var/tmp", "size=256M,mode=1777")));
        assert!(specs.contains(&("/run", "size=64M,mode=0755")));
    }

    #[test]
    fn mountinfo_and_already_mounted_skip_prevents_double_stacked_tmpfs() {
        let mut sample = Vec::new();
        sample.extend_from_slice(
            b"22 1 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:5 - proc proc rw\n",
        );
        sample.extend_from_slice(
            b"24 1 0:23 / /run rw,nosuid,nodev shared:7 - tmpfs tmpfs rw,size=65536k,mode=755\n",
        );
        sample.extend_from_slice(
            b"25 24 8:32 / /run/kelson-scratch rw,nosuid,nodev - ext4 /dev/vdc rw\n",
        );
        sample.extend_from_slice(b"26 1 0:24 / /tmp\\040space rw,nosuid,nodev - tmpfs tmpfs rw\n");
        // Unrelated mount line containing raw `\r`, `\x0c`, and non-UTF-8 `0xff` bytes must
        // NEVER break mountinfo parsing for `/proc`, `/run`, or the raw-byte mount itself.
        sample.extend_from_slice(
            b"27 1 8:32 /tree/r\rroot /workspace/bad\xffdir/a\rb/c\x0cd rw - ext4 /dev/vdc rw\n",
        );

        assert!(mountinfo_contains_mount_point_bytes(&sample, b"/proc"));
        assert!(mountinfo_contains_mount_point_bytes(&sample, b"/run"));
        assert!(mountinfo_contains_mount_point_bytes(&sample, b"/run/"));
        assert!(mountinfo_contains_mount_point_bytes(&sample, b"/tmp space"));
        assert!(mountinfo_contains_mount_point_bytes(
            &sample,
            b"/workspace/bad\xffdir/a\rb/c\x0cd"
        ));
        assert!(!mountinfo_contains_mount_point_bytes(
            &sample,
            b"/workspace/bad\xffdir/a"
        ));
        assert!(!mountinfo_contains_mount_point_bytes(&sample, b"/tmp"));
        assert!(!mountinfo_contains_mount_point_bytes(&sample, b"/dev/shm"));
        assert!(!mountinfo_contains_mount_point_bytes(&sample, b"/var/tmp"));

        // Live Linux kernel check: `/proc` is mounted; a newly created subdir is not.
        assert!(is_target_already_mounted(std::path::Path::new("/proc")));
        let uniq = format!(
            "kelson-ga-mnt-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let dir = std::env::temp_dir().join(uniq);
        let child = dir.join("unmounted-child");
        std::fs::create_dir_all(&child).unwrap();
        assert!(!is_target_already_mounted(&child));
        let _ = std::fs::remove_dir_all(&dir);

        // `init_tmpfs_mounts_with` must skip already-mounted targets so OCI `/sbin/kelson-init`
        // followed by `exec kelson-guest-agent` does not stack duplicate tmpfs mounts.
        let mut mounted_calls: Vec<(String, String)> = Vec::new();
        init_tmpfs_mounts_with(
            tmpfs_mount_specs(),
            |target| target == "/run" || target == "/tmp",
            |target, opts| {
                mounted_calls.push((target.to_string(), opts.to_string()));
                Ok(())
            },
        );
        assert_eq!(
            mounted_calls,
            vec![
                ("/dev/shm".to_string(), "size=256M,mode=1777".to_string()),
                ("/var/tmp".to_string(), "size=256M,mode=1777".to_string()),
            ]
        );
    }
}
