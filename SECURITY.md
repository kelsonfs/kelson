# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` (`main`) | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in Kelson, please **do not** open a public issue or pull request with exploit details.

Instead, report it privately via GitHub Security Advisories for this repository, or email `security@kelsonfs.dev`. Include:

- A clear description of the issue and its potential impact
- Affected component(s), backend (`local`, `docker`, `firecracker-ublk`), and version/commit
- Minimal reproduction steps or a proof of concept

We aim to acknowledge reports promptly and coordinate a fix before public disclosure.

## Security Architecture (Community OSS Single-Node)

Kelson separates **offline versioned workspace state** from **on-demand compute execution** and applies defense-in-depth across its single-node runtime boundaries:

- **HTTP, Git Smart HTTP & MCP Authentication**:
  - Single-key authentication via `--api-key` / `KELSON_API_KEY` using constant-time BLAKE3 comparison.
  - Binding `kelson serve` to a non-loopback address without `--api-key` / `KELSON_API_KEY` is refused by default unless `--allow-insecure-no-auth` is explicitly passed.
  - `/health` redacts backend and storage details when auth is enabled and the caller is unauthenticated.
  - Reverse-proxy client IP extraction validates `--trusted-proxies` right-to-left to prevent `X-Forwarded-For` spoofing.
  - Custom authentication and quota plugins can be wired by downstream hosts via `AuthProvider` and `QuotaEnforcer`.
- **Interactive PTY WebSockets**: Browser clients exchange Bearer auth for short-lived, single-use scoped tickets via `POST /compute/pty/ticket` and authenticate with the `kelson-ticket.<ticket>` subprotocol (master keys are rejected in WebSocket subprotocols). Origin checks prevent DNS-rebinding and cross-site WebSocket hijacking (CSWSH).
- **Preview Proxy Isolation**: Exposing a background process port requires an explicit `expose_ports` declaration (undeclared ports return `403`).
  - **Isolated Subdomain Origin (`KELSON_PREVIEW_DOMAIN` / `--preview-domain`)**: Preview traffic is served on a dedicated per-port, per-workspace subdomain (`<port>-<ws_id>.<preview_domain>`) isolated from the control-plane origin. Browser sessions call `POST /compute/processes/{proc_id}/preview-session` with Bearer auth to obtain a short-lived single-use exchange URL (`/__kelson_preview_auth?token=...`), which atomically redeems the token into a **host-only `HttpOnly` preview cookie** (`kelson_preview`, `SameSite=Lax`, no `Domain=` attribute so cookies cannot leak across sibling workspace subdomains).
  - **Header & Service Worker Hardening**: Inbound `Authorization` headers are stripped before proxying upstream, upstream `Service-Worker-Allowed` headers are stripped to prevent cross-path service-worker scope escalation, and path-based `/preview/*` responses enforce a sandbox `Content-Security-Policy`.
- **Execution Environment Defaults**: Child processes default to `inherit_env: false` with a minimal safe environment. Pass `inherit_env: true` explicitly only when trusted host environment propagation is desired.
- **Compute Isolation & Automatic MITM CA Bundle Injection**:
  - `firecracker-ublk`: hardware-virtualized microVMs with optional `jailer` chroot/UID/GID isolation (`KELSON_FC_JAILER_*`), virtio-rng entropy device + automatic ACPI VMGenID reseeding, capped tmpfs & `exec_uid`/`exec_gid` inside `kelson-guest-agent`, per-slot CoW `ublk` volumes (`Writeback` flush barrier + `--max-dirty-bytes`), and `VsockEgressBridge` routing outbound traffic through host-side `EgressProxy` SSRF checks.
  - `docker`: unprivileged user execution with drop-all capabilities, memory/PID/CPU limits, unbypassable `--internal` network `EgressAllowlist` routing through host `EgressProxy` (with IPv4/IPv6 SSRF protection and `EgressRequestHook` extension support).
  - **Automatic MITM CA Bundle Injection**: When a host configures an `EgressRequestHook` with a TLS-intercepting CA certificate (such as transparent egress policy enforcement or credential injection), Kelson automatically materializes a merged system+proxy CA bundle inside the sandbox (read-only bind-mount in `docker`, or atomic root-owned `/run/kelson/egress-ca-bundle.pem` inside `firecracker-ublk`) and injects `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, and `CURL_CA_BUNDLE` into guest processes without exposing private CA keys to the guest.
  - `local`: developer convenience backend without kernel or container sandboxing; intended for trusted local workflows only.
- **Local Audit Integrity**: Single-node `kelson-tx` maintains an append-only BLAKE3 hash-chained `audit_provenance_log` (`kelson-audit-v1`) that never rewinds on `fork_session(asOf)`. Verify locally with `kelson audit verify` or `GET /audit/verify`.
- **Archive & Path Safety**: Workspace identifiers, branch names, symlink targets, and `.tar`/`.tar.gz` imports enforce traversal guards, entry-count caps, and decompressed size bounds to mitigate zip/gzip bombs and path escapes.
- **Secrets & Local State**: Daemon state (`~/.kelson/daemon.json`), logs (`~/.kelson/daemon.log`), and MCP client configuration updates use atomic temp-file replacement with `0o600` permissions on Unix and pass database/S3 credentials via environment variables rather than process argv.
- **Distribution Integrity**: `scripts/install.sh`, `scripts/install.ps1`, and `@kelsonfs/cli` enforce TLS 1.2+, strict release tag validation, exact anchored SHA-256 verification against `SHA256SUMS.txt`, and atomic binary swaps. Release workflows also publish SPDX SBOMs and SLSA build provenance attestations (`actions/attest-build-provenance`).

## Enterprise Security Capabilities

This repository covers **single-node** deployments (`MIT OR Apache-2.0`). The following security and compliance features are provided exclusively in the commercial **Kelson Enterprise** edition (see [`COMMERCIAL.md`](COMMERCIAL.md)):

- Multi-tenant RBAC, OIDC/SAML SSO federation, per-tenant quotas, rate limiting, and chargeback reporting
- Transparent host-side egress secret injection (zero plaintext long-lived API tokens inside sandboxes)
- SIEM/WORM compliance archiving and visual time-travel audit replay console
- Air-gapped offline deployment kits, HA Kubernetes deployment manifests, and enterprise security SLAs

See also [`TRADEMARKS.md`](TRADEMARKS.md) for brand and hosted-service licensing terms, and [`README.md#license`](README.md#license) for the SPDX license audit and transitive dependency disclosure.
