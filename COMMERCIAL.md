# Kelson Commercial Policy & Edition Matrix

Kelson follows a transparent **open-core** model: the **single-node durable workspace and sandbox runtime** is 100% open source (`MIT OR Apache-2.0`), while **multi-node, multi-tenant, and regulated-enterprise control plane** capabilities live exclusively in the proprietary `kelson-enterprise` edition.

This document is the single source of truth for the architectural boundary and pricing between Community OSS and commercial editions.

## Why Single-Node Is 100% Open Source

Individual developers, AI researchers, and single-server CI/CD teams should have a complete, vendor-lock-in-free runtime with zero artificial feature crippling on a single host. The `v0.1.0` OSS repository includes:

- Dual-volume 64 KiB CoW `ublk` + PruneFS Source/Scratch split (`16 GiB Source` + `32 GiB Scratch`, zero `mke2fs` resynthesis, `CLOCK_REALTIME` sync, PID-1 straggler reaping)
- Zero-VM state inspection (`ChunkMapExt4Reader` + `ext4_fast_diff` + `InodePathCache`), 3-way merge, grep, and O(1) parallel CoW forks
- Content-addressed Local FS, S3-compatible, and GCS ADC object storage (`kelson-block`, `kelson-core`) with immutable-key caching
- Single-node atomic SQLite WAL commits, session transcripts, tamper-evident local BLAKE3 audit chain (`kelson-tx`), and offline-verifiable Ed25519 + BLAKE3 execution receipts (`kelson-exec-receipt/v1`)
- All three compute backends on a single node: `local`, `docker` (with opt-in egress filtering & single-node NVIDIA CDI GPU burst), and `firecracker-ublk` (`kelson-ublkd` + `kelson-guest-agent`)
- Single-host ephemeral secret injection (`kelson run --secret ENV@host`), the `EgressRequestHook` trait, and the bounded-memory 64 KiB streaming split-boundary DLP engine
- 5 core CLI commands (`run`, `fork`, `diff`, `apply`, `rollback`, plus `receipt verify` / `up` / `demo` / `shell`), 4-tool default Code-Mode MCP server (`~650 tokens`, 11 clients; optional `--mcp-profile legacy` for 34 tools), Git Smart HTTP, Preview Proxy, and embedded VT100 Web Console
- Drop-in Harbor / Terminal-Bench / SWE-bench runner (`kelson-harbor`), all language SDKs (`kelson-client`, `kelson-sdk`, `@kelsonfs/sdk`, Go), and `pi-durable-env`
- Single-node deployment packaging: [`Dockerfile`](Dockerfile), [`examples/docker_compose_quickstart.yml`](examples/docker_compose_quickstart.yml), and [`deploy/systemd/kelson.service`](deploy/systemd/kelson.service)

There is no license key check, no "phone-home" telemetry, and no hidden expiration in the OSS runtime.

## Why Multi-Node Control Plane Features Are Commercial

Operating fleet-scale, multi-tenant, and compliance-audited production clusters requires continuous cloud-provider integration, security engineering, compliance validation, and SLA-backed operations. Housing those control-plane capabilities in the proprietary `kelson-enterprise` edition sustains long-term investment in the open-source core while keeping clean extension traits (`AuthProvider`, `QuotaEnforcer`, `EgressRequestHook`, `AuditSink`) between the two codebases.

## Edition Comparison Matrix

| Capability | Community OSS (`$0`) | Team BYOC (`$399/mo`) | Enterprise VPC (`$2,500/mo`) | Air-Gap / On-Prem (`From $60,000/yr`) |
| --- | :---: | :---: | :---: | :---: |
| **License / Packaging** | `MIT OR Apache-2.0` | **2 CPU nodes / up to 16 active VM slots** incl.; `+$125/mo` per extra CPU node up to **18 CPU nodes (`$2,399/mo`)**; optional `+$399/mo` per GPU node | **18 CPU nodes** incl.; `+$125/mo` per extra CPU node; optional `+$399/mo` per GPU node | Up to **24 nodes** incl. (custom enterprise quote above); offline Ed25519 `KELSON-LIC-V1` + deterministic `SHA256SUMS` bundle |
| **Deployment Model** | Single host (binary, Docker, Compose, systemd) | Customer VPC / BYOC multi-node HA (sales-issued key; 24h local Docker eval available) | Customer VPC / multi-tenant Kubernetes HA | Air-gapped / isolated on-prem enclave (zero internet) |
| **Core Workspace Engine (`kelson-fs`), Dual-Volume PruneFS (`kelson-block`), Local/S3/GCS ADC** | Included | Included | Included | Included |
| **Compute Backends (`local`, `docker`, `firecracker-ublk`), Local-Disk Ed25519 Receipts, Opt-in REST JSON E2B Compat (`/sandboxes` + `/envd`), Git Smart HTTP, Preview Proxy, VT100 UI, 4-Tool MCP (11 Clients), `kelson-harbor`, 4 SDKs** | Included | Included | Included | Included |
| **Single-Node GPU Burst (Docker NVIDIA CDI, `--shm-size`, `huggingface` preset)** | Included | Included *(+ multi-node GPU-aware Docker CDI scheduling)* | Included *(+ multi-node GPU-aware Docker CDI scheduling)* | Included *(+ multi-node GPU-aware Docker CDI scheduling)* |
| **Single-Node Egress Secret Hook (`kelson run --secret ENV@host`), `EgressRequestHook` Trait & 64 KiB Streaming DLP** | Included | Included | Included | Included |
| **Single-Node Deployment Files (`Dockerfile`, Compose, systemd)** | Included | Included | Included | Included |
| **1. Multi-Node BLAKE3 Affinity Scheduler & GPU-Aware Placement** | — | Included | Included | Included |
| **2. Automated Spot Preemption Watch & Evacuation** *(GCP/AWS/Azure termination notice → `disk_only` drain on current server backends; `live_memory` GCS RAM checkpoint/resume in engine crates & `kelson-bench`)* | — | Included | Included | Included |
| **3. Managed Secret Vault (`kelson-ent-security`)** *(AES-256-GCM DEK/KEK envelope encryption, zero-re-encrypt KEK rotation, HA PG17 persistence, global/workspace scope, host rules & streaming DLP)* | — *(ephemeral CLI hook only)* | Included | Included | Included |
| **4. HA PostgreSQL 17 `kelson-tx`, `LISTEN/NOTIFY` Cache Sync & OIDC / RBAC** | — *(SQLite WAL + single API key)* | Included | Included | Included |
| **5. HA Helm Chart** | — | Included | Included | Included |
| **6. Multi-Tenant Quotas, Rate Limiting & CSV Cost Chargeback** | — | — | Included | Included |
| **7. Revocable Tenant-Scoped Service Keys** | — | — | Included | Included |
| **8. Enterprise RFC 5280 MITM TLS CA, Dry-Run Policy Mode & SIEM DLP Alerting** | — *(CLI `--secret` ephemeral CA only)* | — | Included | Included |
| **9. SIEM TLS, S3/GCS WORM Compliance Archiving & Signed Evidence Packs** | — *(local BLAKE3 audit chain only)* | — *(HA PG17 audit log only)* | Included | Included |
| **10. Automated Hot/Cold Object Tiering & Policy GC** | — | — | Included | Included |
| **11. Terraform Modules & Kubernetes Agent Sandbox CRD** | — | — | Included | Included |
| **Support & SLA** | Community best-effort | Business support | Dedicated Enterprise SLA & private channel | Dedicated Enterprise SLA & security review |

### Monotonic Linear Pricing (Zero Cliff, Zero Reverse Cliff)

Both Team BYOC and Enterprise VPC price CPU nodes and GPU nodes identically and additively — there is no `"16 CPU OR 6 GPU"` ambiguity and no step-jump cliff when scaling past node 18:

- **Team BYOC (`$399/mo` base, up to 18 CPU nodes):**
  - 2 CPU nodes (up to 16 active VM slots): **`$399/mo`**
  - 4 CPU nodes: **`$649/mo`** (`$399 + 2 × $125`)
  - 8 CPU nodes: **`$1,149/mo`** (`$399 + 6 × $125`)
  - 18 CPU nodes: **`$2,399/mo`** (`$399 + 16 × $125`)
  - Optional GPU node add-on: **`+$399/mo` per GPU node** (additive on top of CPU node pricing; unlocks GPU-aware Docker CDI scheduling)
- **Enterprise VPC (`$2,500/mo` base, includes 18 CPU nodes):**
  - 18 CPU nodes: **`$2,500/mo`** (smooth `+$101/mo` transition from Team 18 CPU nodes — unlocks quotas, CSV chargeback, revocable tenant keys, Enterprise RFC 5280 MITM TLS CA + dry-run + SIEM DLP alerting, SIEM TLS + WORM, Evidence Packs, Auto-Tiering/GC, Terraform/CRD, and SLA)
  - 24 CPU nodes: **`$3,250/mo`** (`$2,500 + 6 × $125`)
  - Optional GPU node add-on: **`+$399/mo` per GPU node** (additive on top of CPU node pricing)
- **Air-Gap / On-Prem (`From $60,000/yr`):**
  - Includes up to 24 nodes with offline Ed25519 `KELSON-LIC-V1` license key and deterministic `SHA256SUMS` air-gap bundle; custom enterprise quote above 24 nodes.

> **VM Slot Sizing & `v0.1.0` Runtime Wiring Status:** Pricing examples reflect 2-vCPU VM slots (~8 active VMs per `c3-standard-16` CPU node, matching [`docs/kvm_benchmark_report.md`](docs/kvm_benchmark_report.md)). Single-node GPU support uses Docker NVIDIA CDI pinning (`--device=nvidia.com/gpu=...`) and does not claim Firecracker GPU passthrough or VRAM checkpointing. In `v0.1.0`, the dual-volume `FirecrackerTieredEngine`, Zero-VM `ChunkMapExt4Reader` / `ext4_fast_diff`, and 2-node GCS RAM checkpoint/resume pipeline run in the engine crates and `kelson-bench`; the `kelson serve` / `kelson-enterprise serve` daemons currently wire single-volume Firecracker, Docker, and local backends over the CAS workspace store, so automated Spot evacuation on current server backends executes in **`disk_only` drain mode** (stopping active processes, flushing workspace state, and rescheduling affinity rather than `live_memory` RAM migration). Receipts (`ReceiptStore`) are persisted on local disk in `v0.1.0`.

## Commercial Control-Plane Capabilities (`kelson-enterprise`)

The following capabilities are developed and distributed exclusively in the proprietary `kelson-enterprise` repository:

1. **Multi-Node BLAKE3 Affinity Scheduler** — Places and routes agent workloads across compute nodes based on warm cache locality, hardware capabilities (`/dev/kvm`, `ublk`, GPU-aware Docker CDI nodes), and load balancing.
2. **Automated Spot Preemption Watch & Evacuation** — Listens for GCP, AWS, and Azure spot/preemptible termination notices and drains affected slots (`disk_only` flush & affinity reschedule on current `v0.1.0` server backends; `live_memory` GCS RAM checkpoint/resume implemented in engine crates & `kelson-bench`).
3. **Managed Secret Vault (`kelson-ent-security`)** — AES-256-GCM DEK/KEK envelope encryption, zero-re-encrypt KEK rotation, HA PG17 persistence, global/workspace scoping, host allowlist rules, and streaming DLP. *(Single-host ephemeral CLI `--secret ENV@host`, the `EgressRequestHook` trait, and the 64 KiB streaming DLP engine remain 100% OSS.)*
4. **HA PostgreSQL 17 `kelson-tx`, `LISTEN/NOTIFY` Cache Sync, OIDC/RBAC & HA Helm Chart** — Coordinates highly available metadata transactions across nodes with enterprise identity federation and production Kubernetes Helm deployment (`oci://ghcr.io/kelsonfs/charts/kelson-enterprise`).
5. **Enterprise Governance, Compliance & Automation** *(Enterprise VPC & Air-Gap)* — Multi-tenant quotas, rate limits, CSV chargeback, revocable tenant-scoped service keys, Enterprise RFC 5280 MITM TLS CA with dry-run policy mode and SIEM DLP alerting, SIEM TLS + S3/GCS WORM archiving with signed Compliance Evidence Packs, automated hot/cold tiering & GC, Terraform modules, Kubernetes Agent Sandbox CRD, and SLA-backed support.
6. **Air-Gap / On-Prem Offline Kit** *(Air-Gap / On-Prem)* — Signed offline/air-gapped artifact bundles (`SHA256SUMS` + private Harbor/ECR mirror) and offline Ed25519 `KELSON-LIC-V1` license enforcement.

## Open-Core Boundary Enforcement

This repository enforces the OSS/Enterprise boundary automatically in CI via `python3 scripts/check_oss_boundary.py`. Pull requests that introduce proprietary control-plane assets (such as multi-node Helm charts or Kubernetes Agent Sandbox CRDs) into OSS `kelson` will fail CI. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for contributor guidelines.

## Trademarks

Code licensing and brand licensing are distinct. You may freely use or fork the OSS code under `MIT OR Apache-2.0`, but commercial redistribution or operating a third-party service branded as **Kelson** or **Kelson Enterprise** requires written permission. See [`TRADEMARKS.md`](TRADEMARKS.md) for details.

## Commercial Licensing, Evaluation & Contact

To evaluate Team BYOC or Enterprise VPC, run either the **instant 24-hour local 2-node Docker evaluation (no key required)** or request a **30-day offline `KELSON-LIC-V1` key** via `https://kelsonfs.dev/enterprise#eval-kit` or contact:

- **Commercial & Enterprise Licensing**: `hello@kelsonfs.dev` (alias: `enterprise@kelsonfs.dev`)

Please include your target deployment model (`Team BYOC`, `Enterprise VPC`, or `Air-Gap / On-Prem`), approximate CPU/GPU worker node scale, identity provider and compliance requirements, and target timeline.
