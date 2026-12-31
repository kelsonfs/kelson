---
name: kelson
description: Run isolated, reversible sandbox commands, O(1) parallel branch forks, zero-VM diffs, atomic rollbacks, host-injected secret egress (--secret ENV@host), and Ed25519 receipt verification using Kelson's 5 Core CLI Commands or 4-tool Code-Mode MCP surface.
license: MIT OR Apache-2.0
metadata:
  repository: https://github.com/kelsonfs/kelson
  homepage: https://kelsonfs.dev
  version: "0.1.0"
---

# Kelson Agent Skill

Kelson runs commands in isolated Firecracker / Docker / local CoW sandboxes without mutating the host repo in place. In the dual-volume `kelson-bench` / engine architecture, source files live on `/dev/vdb` (`16 GiB` thin Source volume) and build caches (`target`, `node_modules`, `.venv`, `.next`) live on a separate `/dev/vdc` (`32 GiB` PruneFS Scratch sidecar) so diffs stay 0 B clean (`99.99%` snapshot reduction) and incremental builds stay warm (`79.3x` faster `cargo check`). *(In `v0.1.0`, `kelson serve` uses single-volume Firecracker/Docker + the CAS workspace store while the dual-volume engine runs in the engine crates and `kelson-bench`.)*

## 5 Core CLI Commands (+ Receipts)

No `.kelson.json` files are added to your repository — workspace metadata lives under `~/.cache/kelson/repos/<blake3>.json`. `kelson run` executes directly against your local data dir (or `--url` / running `kelson up` daemon); it does not auto-spawn a background daemon.

1. **`kelson run [flags] -- <cmd>`** — Run any command on an isolated branch (keeps host cwd clean, prints diff stat + Ed25519 receipt ID):
   ```bash
   kelson run -- npm test
   kelson run --net allow:api.openai.com,registry.npmjs.org \
     --secret OPENAI_API_KEY@api.openai.com -- pytest -q
   ```
2. **`kelson fork -n <N> [flags] -- <cmd>`** — O(1) CoW fan-out across N parallel branches to compare competing fixes or strategies:
   ```bash
   kelson fork -n 4 -- cargo test
   ```
3. **`kelson diff [<branch|receipt>] [--against <ref>] [--stat]`** — Zero-VM unified diff directly over CoW state (no VM boot, 0 B build-cache noise).
4. **`kelson apply [<branch|receipt>] [--patch | --dry-run]`** — Atomically apply verified source changes back to host cwd (aborts safely if host files drifted).
5. **`kelson rollback [<branch|rev|receipt>]`** — Instant O(1) rewind reverting all shell/script edits (including `sed -i` / codegen mutations).
6. **`kelson receipt verify <rcpt_id> [--json]`** — Offline Ed25519 + BLAKE3 verification of execution provenance (pre/post commit, command digest, exit code, changed files, blocked egress count).

## Zero-Secret Egress & Streaming DLP Rules

- Network is **off by default** (Zero-TAP `AF_VSOCK` inside Firecracker; `ip -o addr` exposes `lo` only). Unlock only required hosts with `--net allow:host1,host2` (presets: `pypi`, `npm`, `crates`, `github`, `huggingface`).
- Pass credentials strictly via `--secret ENV_VAR@allowed.host`: the guest only sees an opaque placeholder (`kelson_ph_...`); the host streaming proxy injects the real secret solely for `allowed.host` and blocks exfiltration to any other host (`403 DLP` even across 64 KiB chunk boundaries and 20 MiB uploads, attested in the receipt).

## Agent Operating Rules

- **Prefer `kelson run` / `kelson fork` over raw host mutations** for builds, tests, refactors, and untrusted scripts.
- **Inspect with `kelson diff` before `kelson apply`**; if anything breaks, run `kelson rollback` immediately.
- **When using MCP (`/mcp`), use the default 4-tool Code-Mode surface (~650 tokens, no native POSIX tool shadowing):** `sandbox_exec`, `workspace_branch`, `workspace_diff` (zero-VM), and `workspace_policy` (PruneFS scratch prefixes & receipt verification). Full 34-tool compatibility mode remains available via `kelson mcp --mcp-profile legacy` (or `kelson mcp install <client> --mcp-profile legacy`). Config paths: Antigravity (`~/.gemini/config/mcp_config.json` global, `.agents/mcp_config.json` workspace), Devin Desktop / formerly Windsurf (`.devin/mcp_config.json` workspace). For remote or reverse-proxy `/mcp` deployments, set `KELSON_MCP_ALLOWED_HOSTS` (comma-separated) for non-loopback `Host` headers.
- **RL, Eval & Compat:** Native Harbor environment adapter (`pip install kelson-harbor`, `-e kelson_harbor:KelsonEnvironment --ek receipt_dir=./receipts`), opt-in REST JSON `/sandboxes` + `/envd` HTTP compatibility (`kelson up --e2b-compat` or `KELSON_E2B_COMPAT=1`, default off), OpenAPI 3.1 REST (`docs/openapi.json`), and 4 zero-dependency SDKs.
