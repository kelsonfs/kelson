## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] New feature
- [ ] Documentation / packaging / CI
- [ ] Performance / reliability hardening

## Verification

<!-- List exact commands and results run locally (e.g., cargo test, pytest, npm test). -->

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace` (or targeted crates/SDKs)
- [ ] `python3 scripts/audit_licenses.py` (no GPL/AGPL/SSPL/BUSL dependencies added)
- [ ] `python3 scripts/check_oss_boundary.py` (OSS / Enterprise boundary intact)

## Contributor Checklist

- [ ] Commits include a Developer Certificate of Origin sign-off (`git commit -s` → `Signed-off-by:`).
- [ ] No secrets, private project IDs, internal bucket URIs, or personal paths are included.
- [ ] If HTTP routes/DTOs changed, `docs/openapi.json` has been regenerated via `kelson openapi`.
