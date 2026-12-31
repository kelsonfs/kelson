"""AttachBench v0.1 driver adapters.

Drivers:
- `kelson-local`: Spawns `kelson serve --compute-backend local` on an ephemeral port.
- `kelson-docker`: Spawns `kelson serve --compute-backend docker --docker-image <img?>` on an ephemeral port.
- `kelson-remote`: Connects to an already-running `kelson serve` URL (e.g. a Firecracker KVM node).
- `docker-baseline`: Apples-to-apples baseline using plain `docker` CLI containers.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
from typing import Any
import uuid

from kelson import KelsonClient


def percentile(samples: list[float], p: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    idx = int(round((len(ordered) - 1) * p))
    idx = max(0, min(len(ordered) - 1, idx))
    return float(ordered[idx])


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def summarize(samples: list[float]) -> dict[str, float]:
    if not samples:
        return {"p50_ms": 0.0, "p99_ms": 0.0, "min_ms": 0.0, "max_ms": 0.0, "mean_ms": 0.0}
    return {
        "p50_ms": round(percentile(samples, 0.50), 3),
        "p99_ms": round(percentile(samples, 0.99), 3),
        "min_ms": round(min(samples), 3),
        "max_ms": round(max(samples), 3),
        "mean_ms": round(sum(samples) / len(samples), 3),
    }


@dataclass
class BenchConfig:
    iterations: int
    forks: int
    kelson_bin: str
    kelson_url: str | None
    docker_image: str
    warm_lease_ms: int = 10000
    max_workers: int = 0
    timeout: float = 60.0


def _ensure_docker_image(image: str) -> None:
    check = subprocess.run(
        ["docker", "image", "inspect", image],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if check.returncode != 0:
        subprocess.run(["docker", "pull", image], check=True)


def run_kelson_driver(driver_name: str, cfg: BenchConfig) -> dict[str, Any]:
    """Run AttachBench W1-W4 against `kelson serve` (`kelson-local`, `kelson-docker`, or `kelson-remote`)."""
    tmpdir: tempfile.TemporaryDirectory[str] | None = None
    proc: subprocess.Popen[str] | None = None
    log_path: Path | None = None
    log_fh: Any | None = None

    if driver_name == "kelson-remote":
        if not cfg.kelson_url:
            return {
                "driver": driver_name,
                "status": "skipped",
                "reason": "Provide --kelson-url http://<host>:<port> to benchmark a remote kelson serve instance.",
            }
        base_url = cfg.kelson_url.rstrip("/")
    else:
        backend = "docker" if driver_name == "kelson-docker" else "local"
        if backend == "docker":
            _ensure_docker_image(cfg.docker_image)
        tmpdir = tempfile.TemporaryDirectory(prefix=f"attachbench-{driver_name}-")
        port = free_port()
        base_url = f"http://127.0.0.1:{port}"
        cmd = [
            cfg.kelson_bin,
            "--data-dir",
            tmpdir.name,
            "serve",
            "--addr",
            f"127.0.0.1:{port}",
            "--compute-backend",
            backend,
            "--warm-lease-ms",
            str(cfg.warm_lease_ms),
        ]
        if backend == "docker":
            cmd.extend(["--docker-image", cfg.docker_image])
        # Write server logs to a temp file rather than an unread PIPE: per-request
        # tracing logs easily exceed the 64 KiB Linux pipe buffer and would deadlock
        # `kelson serve` mid-benchmark if left undrained.
        log_path = Path(tmpdir.name) / "kelson-serve.log"
        log_fh = log_path.open("w+", encoding="utf-8")
        proc = subprocess.Popen(cmd, stdout=log_fh, stderr=subprocess.STDOUT, text=True)

    try:
        client = KelsonClient(base_url, timeout=cfg.timeout)
        deadline = time.monotonic() + 20.0
        health: dict[str, Any] | None = None
        while time.monotonic() < deadline:
            if proc is not None and proc.poll() is not None:
                if log_fh is not None:
                    log_fh.flush()
                output = (
                    log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
                    if log_path is not None and log_path.exists()
                    else ""
                )
                raise RuntimeError(f"{driver_name} exited early ({proc.returncode}): {output}")
            try:
                health = client.health()
                if health.get("status") == "ok":
                    break
            except Exception:
                time.sleep(0.05)
        if not health or health.get("status") != "ok":
            raise TimeoutError(f"Timed out waiting for {driver_name} /health at {base_url}")

        # --- W1: Zero-VM Offline State Ops (50-file workspace) ---
        ws_w1 = client.create_workspace()
        write_ms: list[float] = []
        for i in range(50):
            t0 = time.perf_counter()
            ws_w1.write(
                f"src/mod_{i}.py",
                f"def fn_{i}():\n    return {i * 2}\n# Needle_{i}\n",
                message=f"seed {i}",
            )
            write_ms.append((time.perf_counter() - t0) * 1000.0)

        read_ms: list[float] = []
        grep_ms: list[float] = []
        for i in range(50):
            t0 = time.perf_counter()
            content = ws_w1.read(f"src/mod_{i}.py")
            read_ms.append((time.perf_counter() - t0) * 1000.0)
            assert f"Needle_{i}" in content

            t0 = time.perf_counter()
            hits = ws_w1.grep("Needle_42")
            grep_ms.append((time.perf_counter() - t0) * 1000.0)
            assert len(hits) == 1

        lower_hits = ws_w1.grep("needle_42")
        rg_exact = len(lower_hits) == 0

        # --- W2: Parallel Fork Fanout ---
        base_rev = str(ws_w1.head()["head"])
        fork_workers = (
            cfg.max_workers
            if cfg.max_workers > 0
            else min(16, max(4, (os.cpu_count() or 2) * 2))
        )
        t0 = time.perf_counter()
        forks = ws_w1.fork_many(
            cfg.forks,
            prefix="ab-fork",
            as_of=base_rev,
            mode="branch",
            max_workers=fork_workers,
        )
        fork_total_ms = (time.perf_counter() - t0) * 1000.0
        assert len(forks) == cfg.forks

        # --- W3: Cold Attach, Warm Lease, Handoff H1/H2 & Bash Rollback (50-file workspace matching docker-baseline) ---
        ws_w3 = client.create_workspace()
        for i in range(50):
            ws_w3.write(
                f"src/mod_{i}.py",
                f"def fn_{i}():\n    return {i * 2}\n# Needle_{i}\n",
                message=f"seed w3 {i}",
            )
        ws_w3.write("app.txt", "v1\n", message="init")

        cold_attach_ms: list[float] = []
        cold_e2e_ms: list[float] = []
        warm_attach_ms: list[float] = []
        warm_e2e_ms: list[float] = []
        h1_ms: list[float] = []
        h2_ms: list[float] = []

        for i in range(cfg.iterations):
            client.evict_lease(ws_w3.workspace_id, ws_w3.branch)
            t0 = time.perf_counter()
            rc = ws_w3.exec("echo ok", commit=False, warm_lease_ms=0)
            cold_e2e_ms.append((time.perf_counter() - t0) * 1000.0)
            assert rc.ok and not rc.warm_lease_hit
            cold_attach_ms.append(rc.attach_ms)

            # Prime a warm lease, then measure a repeat warm hit.
            prime = ws_w3.exec("echo prime", commit=True, warm_lease_ms=cfg.warm_lease_ms)
            assert prime.ok
            t0 = time.perf_counter()
            rw = ws_w3.exec("echo warm", commit=True, warm_lease_ms=cfg.warm_lease_ms)
            warm_e2e_ms.append((time.perf_counter() - t0) * 1000.0)
            assert rw.ok and rw.warm_lease_hit
            warm_attach_ms.append(rw.attach_ms)

            # Mutating exec measuring H1/H2 handoff commit latency.
            mut = ws_w3.exec(
                f"echo iter-{i} >> out.log",
                commit=True,
                warm_lease_ms=cfg.warm_lease_ms,
            )
            assert mut.ok
            if mut.handoff_h1_ms is not None:
                h1_ms.append(mut.handoff_h1_ms)
            if mut.handoff_h2_ms is not None:
                h2_ms.append(mut.handoff_h2_ms)

        client.evict_lease(ws_w3.workspace_id, ws_w3.branch)
        staged = ws_w3.run_staged("sed -i 's/v1/MUTATED/' app.txt", commit=False)
        rollback_ok = (staged.get("staged_changes", 0) >= 1) and (ws_w3.read("app.txt") == "v1\n")

        # --- W4: Burst Compute Turn Cost Model (600 s window, 3 spaced short execs) ---
        ws_w4 = client.create_workspace()
        for i in range(5):
            ws_w4.write(f"pkg/file_{i}.py", f"VAL = {i}\n")
        for i in range(20):
            ws_w4.read(f"pkg/file_{i % 5}.py")
        exec_active_ms = 0.0
        for i in range(3):
            res = ws_w4.exec(f"echo step-{i}", commit=True, warm_lease_ms=cfg.warm_lease_ms)
            assert res.ok
            exec_active_ms += res.attach_ms + res.duration_ms
        client.evict_lease(ws_w4.workspace_id, ws_w4.branch)
        # Model 3 spaced shell calls across a 600 s turn: each call incurs one warm_lease_ms idle tail.
        idle_tail_ms = 3 * cfg.warm_lease_ms
        active_compute_s = (exec_active_ms + idle_tail_ms) / 1000.0
        zero_vm_ops_w4 = 25  # 5 writes + 20 reads
        read_without_vm_ratio = round(zero_vm_ops_w4 / (zero_vm_ops_w4 + 3), 4)

        return {
            "driver": driver_name,
            "status": "ok",
            "health": health,
            "w1_offline_state": {
                "zero_vm_offline_ops": True,
                "read": summarize(read_ms),
                "write": summarize(write_ms),
                "grep": summarize(grep_ms),
                "rg_exact_case_sensitive": rg_exact,
            },
            "w2_fork_fanout": {
                "forks": cfg.forks,
                "o1_cow_fork": True,
                "total_ms": round(fork_total_ms, 3),
                "ms_per_fork": round(fork_total_ms / max(1, cfg.forks), 4),
            },
            "w3_compute": {
                "iterations": cfg.iterations,
                "seeded_files": 51,
                "cold_attach": summarize(cold_attach_ms),
                "cold_exec_e2e": summarize(cold_e2e_ms),
                "warm_attach": summarize(warm_attach_ms),
                "warm_exec_e2e": summarize(warm_e2e_ms),
                "handoff_h1": summarize(h1_ms),
                "handoff_h2": summarize(h2_ms),
                "bash_rollback_native": rollback_ok,
            },
            "w4_cost_model_10min_turn": {
                "is_model": True,
                "model_note": "Modeled as sum(attach + exec) + 3 * warm_lease_ms idle tail for 3 spaced shell calls across a 600 s window.",
                "turn_wall_seconds": 600.0,
                "zero_vm_ops": zero_vm_ops_w4,
                "compute_exec_calls": 3,
                "read_without_vm_ratio": read_without_vm_ratio,
                "warm_lease_tail_seconds": round(idle_tail_ms / 1000.0, 3),
                "compute_active_seconds": round(active_compute_s, 3),
                "savings_vs_always_on_pct": round((1.0 - active_compute_s / 600.0) * 100.0, 2),
            },
        }
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        if log_fh is not None:
            log_fh.close()
        if tmpdir is not None:
            tmpdir.cleanup()


def run_docker_baseline(cfg: BenchConfig) -> dict[str, Any]:
    """Apples-to-apples plain Docker baseline (persistent container model)."""
    _ensure_docker_image(cfg.docker_image)
    run_id = uuid.uuid4().hex[:8]
    cname = f"attachbench-base-{run_id}"
    tmpdir = Path(tempfile.mkdtemp(prefix=f"attachbench-docker-base-{run_id}-"))
    src_dir = tmpdir / "ws"
    (src_dir / "src").mkdir(parents=True)
    fork_root = tmpdir / "forks"
    fork_root.mkdir()

    try:
        # Start a persistent container representing a traditional long-lived sandbox.
        subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                cname,
                "--network",
                "none",
                "-v",
                f"{src_dir}:/workspace",
                cfg.docker_image,
                "sleep",
                "600",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )

        # --- W1: Container-exec read / write / grep (NO zero-VM offline ops) ---
        write_ms: list[float] = []
        for i in range(50):
            body = f"def fn_{i}():\n    return {i * 2}\n# Needle_{i}\n"
            t0 = time.perf_counter()
            subprocess.run(
                [
                    "docker",
                    "exec",
                    "-i",
                    cname,
                    "sh",
                    "-c",
                    'cat > "$1"',
                    "_",
                    f"/workspace/src/mod_{i}.py",
                ],
                input=body,
                text=True,
                check=True,
                stdout=subprocess.DEVNULL,
            )
            write_ms.append((time.perf_counter() - t0) * 1000.0)

        read_ms: list[float] = []
        grep_ms: list[float] = []
        for i in range(50):
            t0 = time.perf_counter()
            out = subprocess.check_output(
                ["docker", "exec", cname, "cat", f"/workspace/src/mod_{i}.py"],
                text=True,
            )
            read_ms.append((time.perf_counter() - t0) * 1000.0)
            assert f"Needle_{i}" in out

            t0 = time.perf_counter()
            gout = subprocess.check_output(
                ["docker", "exec", cname, "grep", "-rn", "Needle_42", "/workspace/src"],
                text=True,
            )
            grep_ms.append((time.perf_counter() - t0) * 1000.0)
            assert "mod_42.py" in gout

        lower = subprocess.run(
            ["docker", "exec", cname, "grep", "-rn", "needle_42", "/workspace/src"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        rg_exact = lower.returncode == 1

        # --- W2: Directory copy fanout (`cp -a`), non-O(1) ---
        def _copy_one(idx: int) -> None:
            subprocess.run(
                ["cp", "-a", str(src_dir), str(fork_root / f"fork-{idx}")],
                check=True,
            )

        t0 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=min(16, max(1, cfg.forks))) as pool:
            list(pool.map(_copy_one, range(cfg.forks)))
        fork_total_ms = (time.perf_counter() - t0) * 1000.0

        # --- W3: Cold `docker run --rm` vs warm `docker exec` (same 50-file mounted workspace) ---
        cold_e2e_ms: list[float] = []
        warm_e2e_ms: list[float] = []
        for _ in range(cfg.iterations):
            t0 = time.perf_counter()
            subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--network",
                    "none",
                    "-v",
                    f"{src_dir}:/workspace",
                    cfg.docker_image,
                    "sh",
                    "-c",
                    "echo ok",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            cold_e2e_ms.append((time.perf_counter() - t0) * 1000.0)

            t0 = time.perf_counter()
            subprocess.run(
                ["docker", "exec", cname, "sh", "-c", "echo warm"],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            warm_e2e_ms.append((time.perf_counter() - t0) * 1000.0)

        return {
            "driver": "docker-baseline",
            "status": "ok",
            "image": cfg.docker_image,
            "w1_offline_state": {
                "zero_vm_offline_ops": False,
                "read": summarize(read_ms),
                "write": summarize(write_ms),
                "grep": summarize(grep_ms),
                "rg_exact_case_sensitive": rg_exact,
            },
            "w2_fork_fanout": {
                "forks": cfg.forks,
                "o1_cow_fork": False,
                "method": "cp -a (50-file workspace directory)",
                "total_ms": round(fork_total_ms, 3),
                "ms_per_fork": round(fork_total_ms / max(1, cfg.forks), 4),
            },
            "w3_compute": {
                "iterations": cfg.iterations,
                "seeded_files": 50,
                "cold_attach": None,
                "cold_exec_e2e": summarize(cold_e2e_ms),
                "warm_attach": {"p50_ms": 0.0, "p99_ms": 0.0, "min_ms": 0.0, "max_ms": 0.0, "mean_ms": 0.0},
                "warm_exec_e2e": summarize(warm_e2e_ms),
                "handoff_h1": None,
                "handoff_h2": None,
                "bash_rollback_native": False,
            },
            "w4_cost_model_10min_turn": {
                "is_model": True,
                "model_note": "Persistent container remains active for the full 600 s window.",
                "turn_wall_seconds": 600.0,
                "zero_vm_ops": 0,
                "compute_exec_calls": 28,
                "read_without_vm_ratio": 0.0,
                "compute_active_seconds": 600.0,
                "savings_vs_always_on_pct": 0.0,
            },
        }
    finally:
        subprocess.run(
            ["docker", "rm", "-f", cname],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        shutil.rmtree(tmpdir, ignore_errors=True)


def run_driver(name: str, cfg: BenchConfig) -> dict[str, Any]:
    if name in ("kelson-local", "kelson-docker", "kelson-remote"):
        return run_kelson_driver(name, cfg)
    if name == "docker-baseline":
        return run_docker_baseline(cfg)
    raise ValueError(f"Unknown AttachBench driver: {name}")
