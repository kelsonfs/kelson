#!/usr/bin/env python3
"""Defense 1 automated CI guard: enforces the hard technical Open-Core boundary.

Scans `crates/` and `sdks/` in the MIT/Apache-2.0 OSS `kelson` repository and fails
with `file:line` diagnostics if any closed-source Kelson Enterprise symbol, env flag,
route, or dependency leaks back into the open-source tree.

Usage:
    python3 scripts/check_oss_boundary.py                  # default: --scope all
    python3 scripts/check_oss_boundary.py --scope core     # exclude crates/kelson-server
    python3 scripts/check_oss_boundary.py --self-test      # run built-in detector tests
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SKIP_DIR_NAMES = {
    ".git",
    "target",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "dist",
}

BINARY_SUFFIXES = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".webp",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".zip",
    ".tar",
    ".gz",
    ".zst",
    ".wasm",
    ".so",
    ".dylib",
    ".dll",
    ".exe",
    ".a",
    ".o",
    ".pyc",
    ".ext4",
    ".img",
    ".sqlite",
    ".db",
}


@dataclass(frozen=True)
class BoundaryRule:
    rule_id: str
    pattern: re.Pattern[str]
    reason: str
    path_prefix: str | None = None
    exact_relpath: str | None = None


RULES: tuple[BoundaryRule, ...] = (
    # Enterprise Egress Secret Broker / credential injection
    BoundaryRule(
        "ent-egress-secret-rule",
        re.compile(r"\bEgressSecretRule(?:Dto)?\b"),
        "Enterprise egress secret rule type is forbidden in OSS",
    ),
    BoundaryRule(
        "ent-egress-secrets-field",
        re.compile(r"\begress_secrets\b"),
        "Enterprise `egress_secrets` field/symbol is forbidden in OSS",
    ),
    BoundaryRule(
        "ent-set-egress-secrets",
        re.compile(r"\b(?:set_egress_secrets|SetEgressSecretsRequest)\b"),
        "Enterprise `set_egress_secrets` API/method is forbidden in OSS",
    ),
    BoundaryRule(
        "ent-egress-secret-broker",
        re.compile(r"\bEgressSecretBroker\b"),
        "Enterprise `EgressSecretBroker` belongs exclusively in kelson-enterprise",
    ),
    # Enterprise HA PostgreSQL TxStore
    BoundaryRule(
        "ent-txstore-open-postgres",
        re.compile(r"TxStore::open_postgres\b"),
        "Distributed HA PostgreSQL TxStore belongs exclusively in kelson-enterprise",
    ),
    BoundaryRule(
        "ent-kelson-tx-open-postgres",
        re.compile(r"\bfn\s+open_postgres\b"),
        "OSS `kelson-tx` must remain pure single-node SQLite WAL (no `fn open_postgres`)",
        path_prefix="crates/kelson-tx/",
    ),
    BoundaryRule(
        "ent-kelson-tx-postgres-dep",
        re.compile(r"^\s*postgres\s*="),
        "OSS `kelson-tx` must not depend on `postgres`",
        exact_relpath="crates/kelson-tx/Cargo.toml",
    ),
    # Enterprise Multi-Tenant Auth, OIDC/OAuth, Quotas, Rate Limits & Admin GC
    BoundaryRule(
        "ent-auth-tokens-env",
        re.compile(r"\bKELSON_AUTH_TOKENS(?:_FILE)?\b"),
        "Multi-tenant RBAC token env flags belong exclusively in kelson-enterprise",
    ),
    BoundaryRule(
        "ent-auth-tokens-file",
        re.compile(r"\bauth_tokens_file\b"),
        "Multi-tenant `auth_tokens_file` belongs exclusively in kelson-enterprise",
    ),
    BoundaryRule(
        "ent-oauth-issuer",
        re.compile(r"\bKELSON_OAUTH_ISSUER\b"),
        "Enterprise OIDC/OAuth issuer flag belongs exclusively in kelson-enterprise",
    ),
    BoundaryRule(
        "ent-oauth-protected-resource",
        re.compile(r"(?:oauth-protected-resource|\bOAuthProtectedResourceMetadata\b)"),
        "Enterprise OAuth Protected Resource metadata belongs exclusively in kelson-enterprise",
    ),
    BoundaryRule(
        "ent-rate-limit-rps",
        re.compile(r"\bKELSON_RATE_LIMIT_RPS\b"),
        "Enterprise multi-tenant rate limit flag belongs exclusively in kelson-enterprise",
    ),
    BoundaryRule(
        "ent-max-workspaces",
        re.compile(r"\bKELSON_MAX_WORKSPACES\b"),
        "Enterprise tenant workspace quota flag belongs exclusively in kelson-enterprise",
    ),
    BoundaryRule(
        "ent-max-workspace-bytes",
        re.compile(r"\bKELSON_MAX_WORKSPACE_BYTES\b"),
        "Enterprise tenant storage quota flag belongs exclusively in kelson-enterprise",
    ),
    BoundaryRule(
        "ent-gc-interval-sec",
        re.compile(r"\bKELSON_GC_INTERVAL_SEC\b"),
        "Enterprise automated tiering/GC scheduler flag belongs exclusively in kelson-enterprise",
    ),
    BoundaryRule(
        "ent-admin-gc-route",
        re.compile(r"(?:POST\s+/admin/gc|[\"'][^\"']*/admin/gc[\"']|`/admin/gc`)"),
        "Enterprise `POST /admin/gc` route belongs exclusively in kelson-enterprise",
    ),
    # Enterprise Control Plane & Compliance symbols
    BoundaryRule(
        "ent-cluster-scheduler",
        re.compile(r"\bClusterScheduler\b"),
        "Enterprise `ClusterScheduler` belongs exclusively in kelson-enterprise",
    ),
    BoundaryRule(
        "ent-spot-evacuator",
        re.compile(r"\bSpotEvacuator\b"),
        "Enterprise `SpotEvacuator` belongs exclusively in kelson-enterprise",
    ),
    BoundaryRule(
        "ent-siem-forwarder",
        re.compile(r"\bSiemForwarder\b"),
        "Enterprise `SiemForwarder` belongs exclusively in kelson-enterprise",
    ),
    BoundaryRule(
        "ent-worm-archiver",
        re.compile(r"\bWormArchiver\b"),
        "Enterprise `WormArchiver` belongs exclusively in kelson-enterprise",
    ),
    BoundaryRule(
        "ent-chargeback-tracker",
        re.compile(r"\bChargebackTracker\b"),
        "Enterprise `ChargebackTracker` belongs exclusively in kelson-enterprise",
    ),
    BoundaryRule(
        "ent-crate-prefix",
        re.compile(r"\bkelson-ent-"),
        "Proprietary `kelson-ent-*` crate references are forbidden in OSS",
    ),
)


@dataclass(frozen=True)
class Violation:
    relpath: str
    line_no: int
    rule_id: str
    reason: str
    snippet: str


def iter_target_files(root: Path, scope: str) -> list[Path]:
    """Collect text files under `crates/` and `sdks/` matching the requested scope."""
    self_path = Path(__file__).resolve()
    files: list[Path] = []
    for top in ("crates", "sdks"):
        base = root / top
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            if path.resolve() == self_path:
                continue
            rel = path.relative_to(root).as_posix()
            parts = rel.split("/")
            if any(part in SKIP_DIR_NAMES for part in parts):
                continue
            if scope == "core" and rel.startswith("crates/kelson-server/"):
                continue
            if path.suffix.lower() in BINARY_SUFFIXES:
                continue
            files.append(path)
    return files


def scan_tree(root: Path, scope: str) -> tuple[int, list[Violation]]:
    files = iter_target_files(root, scope)
    violations: list[Violation] = []
    for path in files:
        rel = path.relative_to(root).as_posix()
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        text = raw.decode("utf-8", errors="replace")
        applicable = [
            rule
            for rule in RULES
            if (rule.path_prefix is None or rel.startswith(rule.path_prefix))
            and (rule.exact_relpath is None or rel == rule.exact_relpath)
        ]
        if not applicable:
            continue
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule in applicable:
                if rule.pattern.search(line):
                    violations.append(
                        Violation(
                            relpath=rel,
                            line_no=line_no,
                            rule_id=rule.rule_id,
                            reason=rule.reason,
                            snippet=line.strip()[:140],
                        )
                    )
    return len(files), violations


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="kelson-boundary-test-") as tmp:
        tmp_root = Path(tmp)
        (tmp_root / "crates" / "kelson-tx").mkdir(parents=True)
        (tmp_root / "crates" / "kelson-tx" / "src").mkdir(parents=True)
        (tmp_root / "crates" / "kelson-core" / "src").mkdir(parents=True)
        (tmp_root / "crates" / "kelson-server" / "src").mkdir(parents=True)
        (tmp_root / "sdks" / "python").mkdir(parents=True)

        # Clean baseline passes both scopes.
        (tmp_root / "crates" / "kelson-core" / "src" / "lib.rs").write_text(
            "pub trait EgressRequestHook {}\n", encoding="utf-8"
        )
        _, v_clean = scan_tree(tmp_root, "all")
        assert not v_clean, f"expected clean pass, got {v_clean}"

        # Server-only leak fails `--scope all` but is ignored by `--scope core`.
        (tmp_root / "crates" / "kelson-server" / "src" / "http.rs").write_text(
            'const R: &str = "/admin/gc";\nconst E: &str = "KELSON_AUTH_TOKENS";\n',
            encoding="utf-8",
        )
        _, v_core = scan_tree(tmp_root, "core")
        assert not v_core, f"expected core scope clean, got {v_core}"
        _, v_all = scan_tree(tmp_root, "all")
        assert len(v_all) == 2, f"expected 2 violations in all scope, got {v_all}"

        # Core leaks are detected in `--scope core`.
        (tmp_root / "crates" / "kelson-tx" / "Cargo.toml").write_text(
            'postgres = "0.19"\n', encoding="utf-8"
        )
        (tmp_root / "crates" / "kelson-tx" / "src" / "lib.rs").write_text(
            "pub fn open_postgres() {}\n", encoding="utf-8"
        )
        (tmp_root / "crates" / "kelson-core" / "src" / "leak.rs").write_text(
            "\n".join(
                [
                    "struct EgressSecretRule;",
                    "let egress_secrets = 1;",
                    "fn set_egress_secrets() {}",
                    "struct EgressSecretBroker;",
                    "TxStore::open_postgres();",
                    'const A: &str = "auth_tokens_file";',
                    'const B: &str = "KELSON_OAUTH_ISSUER";',
                    'const C: &str = "oauth-protected-resource";',
                    'const D: &str = "KELSON_RATE_LIMIT_RPS";',
                    'const E: &str = "KELSON_MAX_WORKSPACES";',
                    'const F: &str = "KELSON_MAX_WORKSPACE_BYTES";',
                    'const G: &str = "KELSON_GC_INTERVAL_SEC";',
                    'const H: &str = "POST /admin/gc";',
                    "struct ClusterScheduler;",
                    "struct SpotEvacuator;",
                    "struct SiemForwarder;",
                    "struct WormArchiver;",
                    "struct ChargebackTracker;",
                    'const K: &str = "kelson-ent-core";',
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        _, v_leaks = scan_tree(tmp_root, "core")
        detected_ids = {v.rule_id for v in v_leaks}
        expected_ids = {r.rule_id for r in RULES if r.rule_id != "ent-auth-tokens-env"}
        missing = expected_ids - detected_ids
        assert not missing, f"self-test missed rules: {sorted(missing)}"

    print(f"OSS boundary checker self-test: PASS ({len(RULES)} rules verified)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Enforce Defense 1 Open-Core technical boundary in OSS kelson."
    )
    parser.add_argument(
        "--scope",
        choices=("core", "all"),
        default="all",
        help="Files to scan: `core` skips crates/kelson-server; `all` scans crates/ and sdks/ (default).",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root directory (defaults to parent of scripts/).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in unit tests for all boundary rules and exit.",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    scanned, violations = scan_tree(args.root.resolve(), args.scope)
    if violations:
        print(
            f"OSS boundary check FAILED (scope={args.scope}, scanned={scanned} files, "
            f"{len(violations)} violation(s)):",
            file=sys.stderr,
        )
        for v in violations:
            print(
                f"  {v.relpath}:{v.line_no}: [{v.rule_id}] {v.reason}\n    > {v.snippet}",
                file=sys.stderr,
            )
        return 1

    print(
        f"OSS boundary check PASS (scope={args.scope}, scanned={scanned} files, "
        f"{len(RULES)} rules, 0 violations)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
