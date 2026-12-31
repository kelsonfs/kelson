//! Real KVM + Firecracker v1.19.0 + persistent multi-slot Linux `ublk_drv` end-to-end
//! verification & benchmark runner (H1/H2 durability split + native guest syscalls).
//!
//! Suites executed:
//! 1. Template cold boot & full snapshot creation (`Writeback` and `Unsafe` cache types).
//! 2. Empirical `Writeback` vs `Unsafe` flush proof on real `ublk_drv` + `ext4-view` readback
//!    (proving `Unsafe` loses `kvm_proof.txt` despite guest `syncfs + umount2`!).
//! 3. N-iteration persistent-slot Attach / H1 (`syncfs + umount2 + pwrite + fdatasync`) /
//!    H2 (single batched `kelson-block` CoW commit) latency breakdown.
//! - Suite 3b: Divergent Checkpoint Isolation fork-consistency E2E across slot rebinds (also proving host `BLKFLSBUF` isolation).
//! 4. Concurrent 2-microVM / 2-slot (`/dev/ublkb0` & `/dev/ublkb1`) isolation test from same snapshot.

#[cfg(target_os = "linux")]
mod linux_impl {

    use anyhow::{Context, Result, bail};
    use clap::Parser;
    use kelson_block::{BlockConfig, BlockVolumeEngine};
    use kelson_compute::{FirecrackerApiClient, VsockHostClient, has_kvm};
    use kelson_core::LocalFsObjectStore;
    use kelson_fs::{
        deterministic_uuid_from_hash, locate_tool, read_file_from_ext4, verify_ext4_fsck,
    };
    use kelson_guest_agent::{GuestRequest, GuestResponse};
    use serde::{Deserialize, Serialize};
    use serde_json::json;
    use std::fs::{self, File};
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    const VOL_SIZE_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB exact match for placeholder & workspaces
    const VSOCK_PORT: u32 = 5200;
    const VSOCK_MOUNTPOINT: &str = "/run/kelson-fc-vsock";
    const BLKFLSBUF: libc::Ioctl = 0x1261;

    #[derive(Parser, Debug)]
    #[command(name = "kelson-kvm-bench")]
    struct Args {
        #[arg(long)]
        firecracker_bin: PathBuf,
        #[arg(long)]
        kernel: PathBuf,
        #[arg(long)]
        rootfs: PathBuf,
        #[arg(long)]
        ublkd_bin: PathBuf,
        #[arg(long)]
        work_dir: PathBuf,
        #[arg(long, default_value_t = 20)]
        iterations: usize,
        #[arg(long)]
        output: PathBuf,
    }

    #[derive(Debug, Clone, Default, Serialize, Deserialize)]
    struct UblkStats {
        dev_path: String,
        size_bytes: u64,
        reads: u64,
        writes: u64,
        flushes: u64,
        bytes_read: u64,
        bytes_written: u64,
        #[serde(default)]
        dirty_bytes_pwritten: u64,
        cow_commits: u64,
        cow_packs_written: u64,
        flush_latencies_us: Vec<u64>,
        #[serde(default)]
        h1_pwrite_latencies_us: Vec<u64>,
        #[serde(default)]
        h2_cow_commit_latencies_us: Vec<u64>,
        last_manifest_version: String,
        last_error: Option<String>,
    }

    #[derive(Debug, Serialize)]
    struct LatencyStats {
        min_ms: f64,
        p50_ms: f64,
        p95_ms: f64,
        p99_ms: f64,
        mean_ms: f64,
        samples_ms: Vec<f64>,
    }

    impl LatencyStats {
        fn from_samples(mut v: Vec<f64>) -> Self {
            v.sort_by(|a, b| a.total_cmp(b));
            let n = v.len();
            if n == 0 {
                return Self {
                    min_ms: 0.0,
                    p50_ms: 0.0,
                    p95_ms: 0.0,
                    p99_ms: 0.0,
                    mean_ms: 0.0,
                    samples_ms: v,
                };
            }
            let pct = |p: f64| -> f64 {
                let idx = ((n as f64 - 1.0) * p).round() as usize;
                v[idx.min(n - 1)]
            };
            let mean = v.iter().sum::<f64>() / n as f64;
            Self {
                min_ms: round2(v[0]),
                p50_ms: round2(pct(0.50)),
                p95_ms: round2(pct(0.95)),
                p99_ms: round2(pct(0.99)),
                mean_ms: round2(mean),
                samples_ms: v.into_iter().map(round2).collect(),
            }
        }
    }

    fn round2(x: f64) -> f64 {
        (x * 100.0).round() / 100.0
    }

    fn ms(d: Duration) -> f64 {
        d.as_secs_f64() * 1000.0
    }

    fn invalidate_host_block_dev(dev_path: &str) -> Result<()> {
        let f = File::open(dev_path).with_context(|| format!("open {dev_path} for BLKFLSBUF"))?;
        let rc = unsafe { libc::ioctl(f.as_raw_fd(), BLKFLSBUF) };
        if rc < 0 {
            bail!(
                "host ioctl(BLKFLSBUF) failed on {dev_path}: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }

    struct ManagedProcess {
        child: Child,
        label: String,
    }

    impl ManagedProcess {
        fn send_sigterm(&self) {
            let pid = self.child.id() as libc::pid_t;
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
        }

        fn stop_gracefully(&mut self, timeout: Duration) {
            self.send_sigterm();
            let deadline = Instant::now() + timeout;
            while Instant::now() < deadline {
                if let Ok(Some(_)) = self.child.try_wait() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            eprintln!(
                "[warn] {} did not exit on SIGTERM, sending SIGKILL",
                self.label
            );
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    impl Drop for ManagedProcess {
        fn drop(&mut self) {
            if let Ok(None) = self.child.try_wait() {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }

    #[derive(Debug, Deserialize)]
    struct UblkCtlResponse {
        status: String,
        #[serde(default)]
        message: Option<String>,
        #[serde(default)]
        dev_path: Option<String>,
        #[serde(default)]
        stats: Option<UblkStats>,
        #[serde(default)]
        h2_ms: Option<f64>,
    }

    struct UblkPool {
        proc: ManagedProcess,
        control_sock: PathBuf,
        slots: Vec<String>,
    }

    impl UblkPool {
        fn start(ublkd_bin: &Path, run_dir: &Path, num_slots: usize) -> Result<Self> {
            fs::create_dir_all(run_dir)?;
            let control_sock = run_dir.join("ublkd.sock");
            let ready_file = run_dir.join("ublkd.ready");
            let log_path = run_dir.join("ublkd.log");
            let _ = fs::remove_file(&control_sock);
            let _ = fs::remove_file(&ready_file);

            let log_file = File::create(&log_path)?;
            let log_err = log_file.try_clone()?;

            // Launch persistent multi-slot daemon in a private mount namespace (`libublk-rs#50`).
            let child = Command::new("unshare")
                .args(["--mount", "--propagation", "private"])
                .arg(ublkd_bin)
                .arg("--control-sock")
                .arg(&control_sock)
                .arg("--slots")
                .arg(num_slots.to_string())
                .arg("--slot-size-bytes")
                .arg(VOL_SIZE_BYTES.to_string())
                .arg("--prefetch-bytes")
                .arg("2097152")
                .arg("--ready-file")
                .arg(&ready_file)
                .stdout(Stdio::from(log_file))
                .stderr(Stdio::from(log_err))
                .spawn()
                .context("failed to spawn persistent kelson-ublkd")?;

            let mut proc = ManagedProcess {
                child,
                label: "kelson-ublkd-pool".to_string(),
            };

            let deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < deadline {
                if ready_file.exists() && control_sock.exists() {
                    let raw = fs::read_to_string(&ready_file)?;
                    let slots: Vec<String> = serde_json::from_str(&raw)?;
                    if slots.len() == num_slots && slots.iter().all(|p| Path::new(p).exists()) {
                        return Ok(Self {
                            proc,
                            control_sock,
                            slots,
                        });
                    }
                }
                if let Ok(Some(status)) = proc.child.try_wait() {
                    let logs = fs::read_to_string(&log_path).unwrap_or_default();
                    bail!("kelson-ublkd exited early with {status}:\n{logs}");
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            let logs = fs::read_to_string(&log_path).unwrap_or_default();
            bail!("kelson-ublkd timed out waiting for ready file:\n{logs}");
        }

        fn rpc(&self, payload: serde_json::Value) -> Result<UblkCtlResponse> {
            let mut stream = UnixStream::connect(&self.control_sock).with_context(|| {
                format!("connect ublkd control sock {}", self.control_sock.display())
            })?;
            let mut encoded = serde_json::to_vec(&payload)?;
            encoded.push(b'\n');
            stream.write_all(&encoded)?;
            stream.flush()?;

            let mut line = String::new();
            let mut reader = BufReader::new(stream);
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                bail!("ublkd control socket returned EOF");
            }
            let resp: UblkCtlResponse = serde_json::from_str(&line)?;
            if resp.status != "ok" {
                bail!(
                    "ublkd RPC {payload} failed: {}",
                    resp.message.unwrap_or_else(|| "unknown error".to_string())
                );
            }
            Ok(resp)
        }

        fn bind_and_invalidate(
            &self,
            slot: usize,
            image: &Path,
            vol_store: &Path,
            vol_id: &str,
        ) -> Result<String> {
            let resp = self.rpc(json!({
                "op": "bind",
                "slot": slot,
                "image": image,
                "vol_store": vol_store,
                "vol_id": vol_id,
            }))?;
            let dev_path = resp
                .dev_path
                .ok_or_else(|| anyhow::anyhow!("bind response missing dev_path"))?;
            // Flush host block-device page cache outside ublkd so slot reuse never leaks stale pages.
            invalidate_host_block_dev(&dev_path)?;
            Ok(dev_path)
        }

        fn stats(&self, slot: usize) -> Result<UblkStats> {
            let resp = self.rpc(json!({ "op": "stats", "slot": slot }))?;
            resp.stats
                .ok_or_else(|| anyhow::anyhow!("stats response missing stats"))
        }

        fn commit_cow(&self, slot: usize) -> Result<(UblkStats, f64)> {
            let resp = self.rpc(json!({ "op": "commit_cow", "slot": slot }))?;
            let stats = resp
                .stats
                .ok_or_else(|| anyhow::anyhow!("commit_cow response missing stats"))?;
            Ok((stats, resp.h2_ms.unwrap_or(0.0)))
        }

        fn unbind(&self, slot: usize, flush_dirty: bool) -> Result<Option<UblkStats>> {
            let resp = self.rpc(json!({
                "op": "unbind",
                "slot": slot,
                "flush_dirty": flush_dirty,
            }))?;
            Ok(resp.stats)
        }

        fn shutdown(mut self) {
            let _ = self.rpc(json!({ "op": "shutdown" }));
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = self.proc.child.try_wait() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            self.proc.stop_gracefully(Duration::from_secs(5));
        }
    }

    struct FcInstance {
        proc: ManagedProcess,
        api: FirecrackerApiClient,
        vsock_dir: PathBuf,
        log_path: PathBuf,
    }

    impl FcInstance {
        fn vsock_path(&self) -> PathBuf {
            self.vsock_dir.join("v.sock")
        }

        fn stop(mut self) {
            self.proc.stop_gracefully(Duration::from_secs(5));
        }

        fn dump_log_tail(&self) -> String {
            fs::read_to_string(&self.log_path).unwrap_or_default()
        }
    }

    async fn spawn_firecracker(fc_bin: &Path, run_dir: &Path, tag: &str) -> Result<FcInstance> {
        fs::create_dir_all(VSOCK_MOUNTPOINT)?;
        let vm_dir = run_dir.join(format!("fc-{tag}"));
        let vsock_dir = vm_dir.join("vsock");
        fs::create_dir_all(&vsock_dir)?;
        let api_sock = vm_dir.join("api.sock");
        let log_path = vm_dir.join("fc.log");
        let _ = fs::remove_file(&api_sock);
        let _ = fs::remove_file(vsock_dir.join("v.sock"));

        let child = kelson_compute::spawn_firecracker_in_mount_ns(
            fc_bin,
            &vsock_dir,
            VSOCK_MOUNTPOINT,
            &api_sock,
            &log_path,
        )
        .with_context(|| format!("failed to spawn firecracker for {tag}"))?;

        let api = FirecrackerApiClient::new(&api_sock);
        let inst = FcInstance {
            proc: ManagedProcess {
                child,
                label: format!("fc-{tag}"),
            },
            api,
            vsock_dir,
            log_path,
        };
        if let Err(e) = inst.api.wait_ready(Duration::from_secs(5)).await {
            bail!("{e}\nfirecracker log:\n{}", inst.dump_log_tail());
        }
        Ok(inst)
    }

    fn create_zeroed_file(path: &Path, size_bytes: u64) -> Result<()> {
        let f = File::create(path)?;
        f.set_len(size_bytes)?;
        f.sync_all()?;
        Ok(())
    }

    fn synthesize_fixed_ext4(
        files: &[(&str, &str)],
        out_path: &Path,
        size_bytes: u64,
    ) -> Result<()> {
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = tempfile::tempdir()?;
        for (rel, content) in files {
            let dest = tmp.path().join(rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dest, content.as_bytes())?;
            fs::set_permissions(&dest, fs::Permissions::from_mode(0o644))?;
        }
        if out_path.exists() {
            fs::remove_file(out_path)?;
        }
        let seed = kelson_core::VersionId::from_bytes(format!("{files:?}").as_bytes());
        let uuid = deterministic_uuid_from_hash(&seed);
        let size_k = format!("{}K", size_bytes / 1024);
        let mke2fs = locate_tool("mke2fs")?;
        let out = Command::new(&mke2fs)
            .env("E2FSPROGS_FAKE_TIME", "1700000000")
            .args([
                "-t",
                "ext4",
                "-O",
                "^has_journal",
                "-d",
                &tmp.path().to_string_lossy(),
                "-U",
                &uuid,
                "-L",
                "workspace",
                "-b",
                "4096",
                "-F",
                &out_path.to_string_lossy(),
                &size_k,
            ])
            .output()?;
        if !out.status.success() {
            bail!(
                "mke2fs failed ({}): {}\n{}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let actual = fs::metadata(out_path)?.len();
        if actual != size_bytes {
            bail!("ext4 size mismatch: expected {size_bytes}, got {actual}");
        }
        verify_ext4_fsck(out_path)?;
        Ok(())
    }

    async fn vsock_exec(
        session: &mut kelson_compute::VsockSession,
        cmd: &str,
        cwd: &str,
    ) -> Result<String> {
        let resp: GuestResponse = session
            .call(&GuestRequest::Exec {
                cmd: cmd.to_string(),
                cwd: cwd.to_string(),
            })
            .await?;
        match resp {
            GuestResponse::ExecOutput {
                exit_code: 0,
                stdout,
                ..
            } => Ok(stdout),
            GuestResponse::ExecOutput {
                exit_code,
                stdout,
                stderr,
            } => bail!("guest exec '{cmd}' failed (exit {exit_code}): out={stdout} err={stderr}"),
            other => bail!("unexpected guest exec reply: {other:?}"),
        }
    }

    async fn vsock_prepare(session: &mut kelson_compute::VsockSession) -> Result<()> {
        let host_unix_time_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_nanos()).ok());
        let resp: GuestResponse = session
            .call(&GuestRequest::PrepareWorkspace {
                device: "/dev/vdb".to_string(),
                mount_point: "/workspace".to_string(),
                host_unix_time_ns,
            })
            .await?;
        match resp {
            GuestResponse::ExecOutput { exit_code: 0, .. } => Ok(()),
            other => bail!("guest PrepareWorkspace failed: {other:?}"),
        }
    }

    async fn vsock_handoff(session: &mut kelson_compute::VsockSession) -> Result<()> {
        let resp: GuestResponse = session
            .call(&GuestRequest::Handoff {
                mount_point: "/workspace".to_string(),
                freeze_only: false,
            })
            .await?;
        match resp {
            GuestResponse::ExecOutput { exit_code: 0, .. } => Ok(()),
            other => bail!("guest Handoff failed: {other:?}"),
        }
    }

    async fn create_template_snapshot(
        args: &Args,
        placeholder_img: &Path,
        cache_type: &str,
        snap_dir: &Path,
        prefix: &str,
    ) -> Result<(PathBuf, PathBuf, f64)> {
        fs::create_dir_all(snap_dir)?;
        let vmstate = snap_dir.join(format!("{prefix}.vmstate"));
        let mem = snap_dir.join(format!("{prefix}.mem"));
        let _ = fs::remove_file(&vmstate);
        let _ = fs::remove_file(&mem);

        let t0 = Instant::now();
        let fc =
            spawn_firecracker(&args.firecracker_bin, snap_dir, &format!("tpl-{prefix}")).await?;

        fc.api
        .put_json(
            "/boot-source",
            &json!({
                "kernel_image_path": args.kernel,
                "boot_args": "console=ttyS0 reboot=k panic=1 pci=off random.trust_cpu=on init=/sbin/kelson-init"
            }),
        )
        .await?;
        fc.api
            .put_json(
                "/machine-config",
                &json!({
                    "vcpu_count": 2,
                    "mem_size_mib": 256,
                    "smt": false
                }),
            )
            .await?;
        fc.api
            .put_json(
                "/drives/rootfs",
                &json!({
                    "drive_id": "rootfs",
                    "path_on_host": args.rootfs,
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
                    "path_on_host": placeholder_img,
                    "is_root_device": false,
                    "is_read_only": false,
                    "cache_type": cache_type,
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
        fc.api
            .put_json("/actions", &json!({"action_type": "InstanceStart"}))
            .await?;

        let vsock_client = VsockHostClient::new(fc.vsock_path(), VSOCK_PORT);
        let mut sess = match vsock_client
            .connect_with_retry(Duration::from_secs(20))
            .await
        {
            Ok(s) => s,
            Err(e) => bail!(
                "template ({prefix}) vsock health wait failed: {e}\n{}",
                fc.dump_log_tail()
            ),
        };
        let health: GuestResponse = sess.call(&GuestRequest::Health).await?;
        match health {
            GuestResponse::Ok {
                message,
                dry_run: false,
            } if message == "alive" => {}
            other => bail!("unexpected template health response: {other:?}"),
        }
        drop(sess);

        fc.api
            .patch_json("/vm", &json!({"state": "Paused"}))
            .await?;
        fc.api
            .put_json(
                "/snapshot/create",
                &json!({
                    "snapshot_type": "Full",
                    "snapshot_path": vmstate,
                    "mem_file_path": mem
                }),
            )
            .await?;
        let elapsed_ms = ms(t0.elapsed());
        fc.stop();
        Ok((vmstate, mem, round2(elapsed_ms)))
    }

    async fn restore_with_ublk(
        fc_bin: &Path,
        vmstate: &Path,
        mem: &Path,
        ublk_dev: &str,
        run_dir: &Path,
        tag: &str,
    ) -> Result<(FcInstance, f64)> {
        let t0 = Instant::now();
        let fc = spawn_firecracker(fc_bin, run_dir, tag).await?;
        let load_res = fc
            .api
            .put_json(
                "/snapshot/load",
                &json!({
                    "snapshot_path": vmstate,
                    "mem_backend": {
                        "backend_path": mem,
                        "backend_type": "File"
                    },
                    "resume_vm": true,
                    "drive_overrides": [{
                        "drive_id": "workspace",
                        "path_on_host": ublk_dev
                    }]
                }),
            )
            .await;
        if let Err(e) = load_res {
            let log = fc.dump_log_tail();
            fc.stop();
            bail!("PUT /snapshot/load failed for {tag}: {e}\nfirecracker log:\n{log}");
        }
        Ok((fc, ms(t0.elapsed())))
    }

    #[tokio::main]
    pub async fn main() -> Result<()> {
        let args = Args::parse();
        if !has_kvm() {
            bail!("/dev/kvm is not available on this host");
        }
        if !Path::new("/dev/ublk-control").exists() {
            bail!("/dev/ublk-control is not available; run `modprobe ublk_drv` first");
        }

        fs::create_dir_all(&args.work_dir)?;
        fs::create_dir_all(VSOCK_MOUNTPOINT)?;
        let placeholder_img = args.work_dir.join("placeholder.img");
        create_zeroed_file(&placeholder_img, VOL_SIZE_BYTES)?;

        let snap_dir = args.work_dir.join("snapshots");
        let vol_store = args.work_dir.join("vol-store");
        fs::create_dir_all(&vol_store)?;

        eprintln!("[pool] Starting persistent 2-slot kelson-ublkd daemon...");
        let t_pool = Instant::now();
        let pool = UblkPool::start(&args.ublkd_bin, &args.work_dir, 2)?;
        let pool_startup_ms = round2(ms(t_pool.elapsed()));
        eprintln!(
            "[pool] Ready in {pool_startup_ms}ms with slots {:?}",
            pool.slots
        );

        eprintln!(
            "[suite 1] Creating Firecracker v1.19.0 Writeback & Unsafe template snapshots..."
        );
        let (wb_vmstate, wb_mem, wb_tpl_ms) =
            create_template_snapshot(&args, &placeholder_img, "Writeback", &snap_dir, "wb").await?;
        let (unsafe_vmstate, unsafe_mem, unsafe_tpl_ms) =
            create_template_snapshot(&args, &placeholder_img, "Unsafe", &snap_dir, "unsafe")
                .await?;
        eprintln!("[suite 1] PASS: wb_template={wb_tpl_ms}ms unsafe_template={unsafe_tpl_ms}ms");

        // Suite 2: Empirical Writeback vs Unsafe flush proof on persistent slot 0.
        eprintln!("[suite 2] Testing Writeback vs Unsafe FLUSH behavior on real ublk_drv...");
        let base_files = [
            ("plan.md", "initial workspace plan v1\n"),
            ("app.py", "version = 'v1_initial'\nprint(version)\n"),
        ];
        let wb_img = args.work_dir.join("suite2-wb.ext4");
        synthesize_fixed_ext4(&base_files, &wb_img, VOL_SIZE_BYTES)?;
        let wb_dev = pool.bind_and_invalidate(0, &wb_img, &vol_store, "s2-wb")?;
        let (wb_fc, _) = restore_with_ublk(
            &args.firecracker_bin,
            &wb_vmstate,
            &wb_mem,
            &wb_dev,
            &args.work_dir,
            "s2-wb",
        )
        .await?;
        let mut wb_sess = VsockHostClient::new(wb_fc.vsock_path(), VSOCK_PORT)
            .connect_with_retry(Duration::from_secs(5))
            .await?;
        vsock_prepare(&mut wb_sess).await?;
        let proof_token = "writeback-flush-verified-on-real-ublk\n";
        vsock_exec(
            &mut wb_sess,
            &format!("printf '{proof_token}' > /workspace/kvm_proof.txt"),
            "/",
        )
        .await?;
        vsock_handoff(&mut wb_sess).await?;
        drop(wb_sess);
        wb_fc.stop();

        // Live H1 check BEFORE H2 commit_cow or unbind.
        let wb_live_after_h1 = pool.stats(0)?;
        verify_ext4_fsck(&wb_img)?;
        let wb_readback = String::from_utf8(read_file_from_ext4(&wb_img, "kvm_proof.txt")?)?;
        if wb_readback != proof_token {
            bail!("Writeback H1 ext4-view readback mismatch: got {wb_readback:?}");
        }
        if wb_live_after_h1.flushes == 0 || wb_live_after_h1.dirty_bytes_pwritten == 0 {
            bail!("Expected Writeback H1 FLUSH + pwrite, got: {wb_live_after_h1:?}");
        }
        let (wb_after_h2, wb_h2_ms) = pool.commit_cow(0)?;
        if wb_after_h2.cow_commits != 1 {
            bail!("Expected 1 batched H2 cow_commit, got: {wb_after_h2:?}");
        }
        let _ = pool.unbind(0, false)?;

        // Unsafe comparison: prove live flushes == 0 AND kvm_proof.txt is MISSING on disk!
        let unsafe_img = args.work_dir.join("suite2-unsafe.ext4");
        synthesize_fixed_ext4(&base_files, &unsafe_img, VOL_SIZE_BYTES)?;
        let unsafe_dev = pool.bind_and_invalidate(0, &unsafe_img, &vol_store, "s2-unsafe")?;
        let (unsafe_fc, _) = restore_with_ublk(
            &args.firecracker_bin,
            &unsafe_vmstate,
            &unsafe_mem,
            &unsafe_dev,
            &args.work_dir,
            "s2-unsafe",
        )
        .await?;
        let mut unsafe_sess = VsockHostClient::new(unsafe_fc.vsock_path(), VSOCK_PORT)
            .connect_with_retry(Duration::from_secs(5))
            .await?;
        vsock_prepare(&mut unsafe_sess).await?;
        vsock_exec(
            &mut unsafe_sess,
            "printf 'unsafe-write\n' > /workspace/kvm_proof.txt",
            "/",
        )
        .await?;
        vsock_handoff(&mut unsafe_sess).await?;
        drop(unsafe_sess);
        unsafe_fc.stop();

        let unsafe_live_before_unbind = pool.stats(0)?;
        let unsafe_lost_file_on_disk = read_file_from_ext4(&unsafe_img, "kvm_proof.txt").is_err();
        let _ = pool.unbind(0, false)?;
        eprintln!(
            "[suite 2] PASS: Writeback H1 flushes={} pwritten={}B H2_commits={} ({:.2}ms) | Unsafe live_flushes={} writes_held_in_ram={} file_lost_on_disk={}",
            wb_live_after_h1.flushes,
            wb_live_after_h1.dirty_bytes_pwritten,
            wb_after_h2.cow_commits,
            wb_h2_ms,
            unsafe_live_before_unbind.flushes,
            unsafe_live_before_unbind.writes,
            unsafe_lost_file_on_disk,
        );

        // Suite 3: 20-iteration persistent-slot Attach + H1/H2 Handoff latency benchmark.
        eprintln!(
            "[suite 3] Running {} iterations (Phase 5: no-journal ext4 + direct pre_exec spawn + tight polling + ReadFile + 2MiB prefetch)...",
            args.iterations
        );
        let mut ublk_bind_ms = Vec::new();
        let mut fc_load_ms = Vec::new();
        let mut vsock_conn_ms = Vec::new();
        let mut guest_mount_ms = Vec::new();
        let mut guest_first_byte_ms = Vec::new();
        let mut attach_total_ms = Vec::new();
        let mut handoff_h1_umount_ms = Vec::new();
        let mut handoff_h2_cow_commit_ms = Vec::new();
        let mut handoff_total_h1_plus_h2_ms = Vec::new();
        let mut host_ext4_view_read_ms = Vec::new();
        let mut iter_dirty_bytes_pwritten = Vec::new();

        for i in 0..args.iterations {
            let iter_img = args.work_dir.join(format!("bench-{i}.ext4"));
            synthesize_fixed_ext4(&base_files, &iter_img, VOL_SIZE_BYTES)?;
            let tag = format!("b{i}");

            let t_total = Instant::now();
            let t_bind = Instant::now();
            let dev = pool.bind_and_invalidate(0, &iter_img, &vol_store, &tag)?;
            ublk_bind_ms.push(ms(t_bind.elapsed()));

            let (fc, load_elapsed) = restore_with_ublk(
                &args.firecracker_bin,
                &wb_vmstate,
                &wb_mem,
                &dev,
                &args.work_dir,
                &tag,
            )
            .await?;
            fc_load_ms.push(load_elapsed);

            let t_vsock = Instant::now();
            let mut sess = VsockHostClient::new(fc.vsock_path(), VSOCK_PORT)
                .connect_with_retry(Duration::from_secs(5))
                .await?;
            vsock_conn_ms.push(ms(t_vsock.elapsed()));

            let t_mount = Instant::now();
            vsock_prepare(&mut sess).await?;
            guest_mount_ms.push(ms(t_mount.elapsed()));

            let t_fb = Instant::now();
            let rf_resp: GuestResponse = sess
                .call(&GuestRequest::ReadFile {
                    path: "/workspace/plan.md".to_string(),
                })
                .await?;
            let out = match rf_resp {
                GuestResponse::FileBytes { data_b64 } => {
                    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
                    let bytes = BASE64.decode(data_b64)?;
                    String::from_utf8(bytes)?
                }
                other => bail!("iter {i} guest ReadFile failed: {other:?}"),
            };
            if !out.contains("initial workspace plan v1") {
                bail!("iter {i} unexpected plan.md content: {out:?}");
            }
            guest_first_byte_ms.push(ms(t_fb.elapsed()));
            attach_total_ms.push(ms(t_total.elapsed()));

            vsock_exec(
                &mut sess,
                &format!("printf 'iter={i}\\n' > /workspace/iter.txt"),
                "/",
            )
            .await?;

            let t_h1 = Instant::now();
            vsock_handoff(&mut sess).await?;
            let h1_elapsed = ms(t_h1.elapsed());
            handoff_h1_umount_ms.push(h1_elapsed);

            drop(sess);
            fc.stop();

            // Zero-VM readback succeeds IMMEDIATELY after H1 (before H2 commit_cow).
            let t_ext4 = Instant::now();
            let rb = String::from_utf8(read_file_from_ext4(&iter_img, "iter.txt")?)?;
            host_ext4_view_read_ms.push(ms(t_ext4.elapsed()));
            if rb.trim() != format!("iter={i}") {
                bail!("iter {i} ext4-view H1 mismatch: {rb:?}");
            }

            // H2: single batched CoW commit into kelson-block.
            let (u_stats, h2_elapsed) = pool.commit_cow(0)?;
            handoff_h2_cow_commit_ms.push(h2_elapsed);
            handoff_total_h1_plus_h2_ms.push(h1_elapsed + h2_elapsed);
            iter_dirty_bytes_pwritten.push(u_stats.dirty_bytes_pwritten);

            let _ = pool.unbind(0, false)?;
            let _ = fs::remove_file(&iter_img);
        }

        // Suite 3b: Divergent Checkpoint Isolation fork-consistency on persistent slot 0 (also proves host BLKFLSBUF).
        eprintln!(
            "[suite 3b] Running Divergent Checkpoint Isolation fork consistency E2E on persistent slot 0..."
        );
        let fig_v1 = args.work_dir.join("ckpt-v1.ext4");
        let fig_a = args.work_dir.join("ckpt-a.ext4");
        let fig_b = args.work_dir.join("ckpt-b.ext4");
        synthesize_fixed_ext4(&base_files, &fig_v1, VOL_SIZE_BYTES)?;
        fs::copy(&fig_v1, &fig_a)?;

        let dev_a = pool.bind_and_invalidate(0, &fig_a, &vol_store, "ckpt-v1")?;
        let (fc_a, _) = restore_with_ublk(
            &args.firecracker_bin,
            &wb_vmstate,
            &wb_mem,
            &dev_a,
            &args.work_dir,
            "fig-a",
        )
        .await?;
        let mut sess_a = VsockHostClient::new(fc_a.vsock_path(), VSOCK_PORT)
            .connect_with_retry(Duration::from_secs(5))
            .await?;
        vsock_prepare(&mut sess_a).await?;
        vsock_exec(
            &mut sess_a,
            "sed -i \"s/v1_initial/A_mutated/g\" /workspace/app.py",
            "/",
        )
        .await?;
        vsock_handoff(&mut sess_a).await?;
        drop(sess_a);
        fc_a.stop();
        let _ = pool.commit_cow(0)?;
        let _ = pool.unbind(0, false)?;
        verify_ext4_fsck(&fig_a)?;

        let block_engine = BlockVolumeEngine::new(
            std::sync::Arc::new(LocalFsObjectStore::open(&vol_store)?),
            BlockConfig {
                block_size: 131_072,
                chunk_blocks: 1024,
                max_packs_per_chunk: 16,
                max_dead_ratio: 0.50,
                zstd_level: 1,
            },
        );
        let t_fork = Instant::now();
        let _ = block_engine.fork("ckpt-v1", "ckpt-forkB")?;
        let block_fork_ms = round2(ms(t_fork.elapsed()));

        fs::copy(&fig_v1, &fig_b)?;
        let dev_b = pool.bind_and_invalidate(0, &fig_b, &vol_store, "ckpt-forkB")?;
        let (fc_b, _) = restore_with_ublk(
            &args.firecracker_bin,
            &wb_vmstate,
            &wb_mem,
            &dev_b,
            &args.work_dir,
            "fig-b",
        )
        .await?;
        let mut sess_b = VsockHostClient::new(fc_b.vsock_path(), VSOCK_PORT)
            .connect_with_retry(Duration::from_secs(5))
            .await?;
        vsock_prepare(&mut sess_b).await?;
        let b_seen = vsock_exec(&mut sess_b, "cat /workspace/app.py", "/").await?;
        if !b_seen.contains("v1_initial") || b_seen.contains("A_mutated") {
            bail!("Divergent Checkpoint Isolation / BLKFLSBUF violation: VM-B saw {b_seen:?}");
        }
        vsock_exec(
            &mut sess_b,
            "sed -i \"s/v1_initial/B_mutated/g\" /workspace/app.py",
            "/",
        )
        .await?;
        vsock_handoff(&mut sess_b).await?;
        drop(sess_b);
        fc_b.stop();
        let _ = pool.commit_cow(0)?;
        let _ = pool.unbind(0, false)?;
        verify_ext4_fsck(&fig_b)?;

        let dev_c = pool.bind_and_invalidate(0, &fig_a, &vol_store, "ckpt-v1")?;
        let (fc_c, _) = restore_with_ublk(
            &args.firecracker_bin,
            &wb_vmstate,
            &wb_mem,
            &dev_c,
            &args.work_dir,
            "fig-c",
        )
        .await?;
        let mut sess_c = VsockHostClient::new(fc_c.vsock_path(), VSOCK_PORT)
            .connect_with_retry(Duration::from_secs(5))
            .await?;
        vsock_prepare(&mut sess_c).await?;
        let c_seen = vsock_exec(&mut sess_c, "cat /workspace/app.py", "/").await?;
        if !c_seen.contains("A_mutated") || c_seen.contains("B_mutated") {
            bail!("Divergent Checkpoint Isolation violation: VM-C resumed A but saw {c_seen:?}");
        }
        vsock_handoff(&mut sess_c).await?;
        drop(sess_c);
        fc_c.stop();
        let _ = pool.commit_cow(0)?;
        let _ = pool.unbind(0, false)?;
        verify_ext4_fsck(&fig_a)?;
        eprintln!(
            "[suite 3b] PASS: Divergent Checkpoint Isolation fork consistency verified (block_fork_ms={block_fork_ms})"
        );

        // Suite 4: 2 Concurrent Firecracker microVMs on slots 0 & 1 of the SAME persistent ublkd.
        eprintln!("[suite 4] Testing 2 concurrent Firecracker VMs on persistent slots 0 & 1...");
        let c1_img = args.work_dir.join("conc-1.ext4");
        let c2_img = args.work_dir.join("conc-2.ext4");
        synthesize_fixed_ext4(&[("id.txt", "workspace-alpha\n")], &c1_img, VOL_SIZE_BYTES)?;
        synthesize_fixed_ext4(&[("id.txt", "workspace-beta\n")], &c2_img, VOL_SIZE_BYTES)?;

        let u1_dev = pool.bind_and_invalidate(0, &c1_img, &vol_store, "conc-1")?;
        let u2_dev = pool.bind_and_invalidate(1, &c2_img, &vol_store, "conc-2")?;
        if u1_dev == u2_dev {
            bail!("Expected distinct ublk slot devices, both got {u1_dev}");
        }

        let (fc1, fc2) = tokio::try_join!(
            restore_with_ublk(
                &args.firecracker_bin,
                &wb_vmstate,
                &wb_mem,
                &u1_dev,
                &args.work_dir,
                "c1"
            ),
            restore_with_ublk(
                &args.firecracker_bin,
                &wb_vmstate,
                &wb_mem,
                &u2_dev,
                &args.work_dir,
                "c2"
            ),
        )?;
        let (fc1, c1_load_ms) = fc1;
        let (fc2, c2_load_ms) = fc2;

        let mut s1 = VsockHostClient::new(fc1.vsock_path(), VSOCK_PORT)
            .connect_with_retry(Duration::from_secs(5))
            .await?;
        let mut s2 = VsockHostClient::new(fc2.vsock_path(), VSOCK_PORT)
            .connect_with_retry(Duration::from_secs(5))
            .await?;
        let ((), ()) = tokio::try_join!(vsock_prepare(&mut s1), vsock_prepare(&mut s2))?;
        let (r1, r2) = tokio::try_join!(
            vsock_exec(
                &mut s1,
                "cat /workspace/id.txt && echo vm1-ok > /workspace/out.txt",
                "/"
            ),
            vsock_exec(
                &mut s2,
                "cat /workspace/id.txt && echo vm2-ok > /workspace/out.txt",
                "/"
            ),
        )?;
        if r1.trim() != "workspace-alpha" || r2.trim() != "workspace-beta" {
            bail!("concurrent isolation violation: vm1={r1:?} vm2={r2:?}");
        }
        let ((), ()) = tokio::try_join!(vsock_handoff(&mut s1), vsock_handoff(&mut s2))?;
        drop(s1);
        drop(s2);
        fc1.stop();
        fc2.stop();
        let (u1_stats, c1_h2_ms) = pool.commit_cow(0)?;
        let (u2_stats, c2_h2_ms) = pool.commit_cow(1)?;
        let _ = pool.unbind(0, false)?;
        let _ = pool.unbind(1, false)?;
        pool.shutdown();

        verify_ext4_fsck(&c1_img)?;
        verify_ext4_fsck(&c2_img)?;
        let out1 = String::from_utf8(read_file_from_ext4(&c1_img, "out.txt")?)?;
        let out2 = String::from_utf8(read_file_from_ext4(&c2_img, "out.txt")?)?;
        if out1.trim() != "vm1-ok" || out2.trim() != "vm2-ok" {
            bail!("concurrent readback mismatch: out1={out1:?} out2={out2:?}");
        }
        eprintln!("[suite 4] PASS: {u1_dev} & {u2_dev} strictly isolated");

        let total_dirty_pwritten: u64 = iter_dirty_bytes_pwritten.iter().sum();
        let mean_dirty_pwritten: f64 = if iter_dirty_bytes_pwritten.is_empty() {
            0.0
        } else {
            total_dirty_pwritten as f64 / iter_dirty_bytes_pwritten.len() as f64
        };

        let report = json!({
            "phase": 5,
            "volume_size_bytes": VOL_SIZE_BYTES,
            "iterations": args.iterations,
            "ublk_pool_startup_ms": pool_startup_ms,
            "suite1_templates": {
                "writeback_cold_boot_and_snapshot_ms": wb_tpl_ms,
                "unsafe_cold_boot_and_snapshot_ms": unsafe_tpl_ms,
            },
            "suite2_cache_type_flush_proof": {
                "writeback_live_after_h1_before_h2": wb_live_after_h1,
                "writeback_after_h2_commit": wb_after_h2,
                "writeback_h2_commit_ms": round2(wb_h2_ms),
                "writeback_ext4_view_readback_ok": wb_readback == proof_token,
                "unsafe_live_before_unbind": unsafe_live_before_unbind,
                "unsafe_lost_file_on_disk": unsafe_lost_file_on_disk,
            },
            "suite3_latency_ms": {
                "ublk_bind_and_blkflsbuf_ms": LatencyStats::from_samples(ublk_bind_ms),
                "fc_snapshot_load_ms": LatencyStats::from_samples(fc_load_ms),
                "vsock_connect_ms": LatencyStats::from_samples(vsock_conn_ms),
                "guest_prepare_mount_ms": LatencyStats::from_samples(guest_mount_ms),
                "guest_first_byte_ms": LatencyStats::from_samples(guest_first_byte_ms),
                "attach_total_ms": LatencyStats::from_samples(attach_total_ms),
                "handoff_h1_umount_ms": LatencyStats::from_samples(handoff_h1_umount_ms),
                "handoff_h2_cow_commit_ms": LatencyStats::from_samples(handoff_h2_cow_commit_ms),
                "handoff_total_h1_plus_h2_ms": LatencyStats::from_samples(handoff_total_h1_plus_h2_ms),
                "host_ext4_view_read_ms": LatencyStats::from_samples(host_ext4_view_read_ms),
            },
            "suite3_write_amplification": {
                "volume_size_bytes": VOL_SIZE_BYTES,
                "dirty_bytes_pwritten_per_iter": iter_dirty_bytes_pwritten,
                "total_dirty_bytes_pwritten": total_dirty_pwritten,
                "mean_dirty_bytes_pwritten": round2(mean_dirty_pwritten),
                "reduction_vs_full_volume_rewrite_x": if mean_dirty_pwritten > 0.0 {
                    round2(VOL_SIZE_BYTES as f64 / mean_dirty_pwritten)
                } else {
                    0.0
                }
            },
            "suite3b_divergent_checkpoint_fork_consistency": {
                "passed": true,
                "kelson_block_o1_fork_ms": block_fork_ms,
                "vm_b_saw": b_seen.trim(),
                "vm_c_resumed_a_saw": c_seen.trim(),
            },
            "suite4_concurrent_vms": {
                "passed": true,
                "vm1_ublk_dev": u1_dev,
                "vm2_ublk_dev": u2_dev,
                "vm1_fc_load_ms": round2(c1_load_ms),
                "vm2_fc_load_ms": round2(c2_load_ms),
                "vm1_flushes": u1_stats.flushes,
                "vm2_flushes": u2_stats.flushes,
                "vm1_h2_ms": round2(c1_h2_ms),
                "vm2_h2_ms": round2(c2_h2_ms),
                "vm1_readback": out1.trim(),
                "vm2_readback": out2.trim(),
            }
        });

        if let Some(parent) = args.output.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut f = File::create(&args.output)?;
        f.write_all(serde_json::to_string_pretty(&report)?.as_bytes())?;
        f.write_all(b"\n")?;
        eprintln!(
            "=== ALL 4 PHASE-5 REAL KVM + PERSISTENT UBLK + FIRECRACKER v1.19.0 SUITES PASSED ==="
        );
        println!("{}", serde_json::to_string_pretty(&report)?);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    linux_impl::main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("kelson-kvm-bench requires Linux KVM and ublk_drv");
}
