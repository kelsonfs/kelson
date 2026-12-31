# `kelson-harbor`

Drop-in [Harbor](https://docs.harborframework.com/sandboxes/custom-sandboxes) / Terminal-Bench / SWE-bench `BaseEnvironment` backend powered by **Kelson**.

## Why Kelson for Harbor & RL Rollouts?

- **O(1) Trial Forking:** Pre-ingest a benchmark repo or OCI task workspace once (`base_workspace_id`) and fork hundreds of isolated trial branches in sub-millisecond time.
- **Zero-VM File Upload, Download & Verification:** `upload_file`, `upload_dir`, `download_file`, `download_dir`, and `diff` operate directly on Kelson's content-addressed state plane — zero VM boot required during grading.
- **Verifiable Ed25519 + BLAKE3 Execution Receipts:** Pass `--ek receipt_dir=./receipts` to persist signed cryptographic execution receipts (`kelson-exec-receipt/v1`) for every command in a trial, closing agent-tampered-grader loopholes.

## 2-Line Quickstart

```bash
pip install kelson-harbor
harbor run --dataset terminal-bench@2.0 -a codex -m openai/gpt-5.6-sol \
  -e kelson_harbor:KelsonEnvironment \
  --ek url=http://127.0.0.1:8080 \
  --ek receipt_dir=./receipts
```

## Environment Options (`--ek key=value`)

| Option | Default | Description |
|---|---|---|
| `url` | `$KELSON_URL` or `http://127.0.0.1:8080` | Kelson server base URL |
| `api_key` | `$KELSON_API_KEY` | Optional Bearer token |
| `image` | `None` (Docker default: `alpine:3.21`) | Compute image override (defaults to task `docker_image` when set) |
| `base_workspace_id` | `None` | Pre-ingested workspace to O(1)-fork each trial from |
| `network` | `none` | `none`, `egress_allowlist`, or `full` |
| `allowed_hosts` | `[]` | Egress allowlist hosts/presets (`pypi`, `npm`, `crates`, `github`) |
| `warm_lease_ms` | `30000` | Warm compute lease TTL between commands |
| `receipt_dir` | `None` | Directory to save verified `SignedExecutionReceipt` JSON files per trial |
| `verify_receipts` | `true` | Verify receipt signatures via `GET /receipts/{id}/verify` when saving |

## Testing

```bash
cd sdks/harbor
pytest -q
```
