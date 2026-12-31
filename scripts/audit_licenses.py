#!/usr/bin/env python3
"""Automated SPDX license audit for Rust crates (cargo metadata) and npm packages.

Policy:
- FAIL (exit 1) if any dependency is missing a license field, has an unparseable
  SPDX expression, uses an unrecognized license, or requires strong copyleft /
  source-available terms (GPL, AGPL, SSPL, BUSL, etc.) with no selectable
  permissive/weak OR alternative.
- NOTE (exit 0) for weak file-level copyleft (MPL-2.0 / MPL-2.0+ / LGPL-*).
- PASS (exit 0) for permissive licenses.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PERMISSIVE_TOKENS = {
    "MIT",
    "MIT-0",
    "APACHE-2.0",
    "BSD-2-CLAUSE",
    "BSD-3-CLAUSE",
    "ISC",
    "UNLICENSE",
    "CC0-1.0",
    "0BSD",
    "ZLIB",
    "UNICODE-3.0",
    "UNICODE-DFS-2016",
    "BSL-1.0",
    "CDLA-PERMISSIVE-2.0",
    "BLUEOAK-1.0.0",
    "BOOST",
    "APACHE-2.0 WITH LLVM-EXCEPTION",
}

WEAK_TOKENS = {
    "MPL-2.0",
    "MPL-2.0+",
    "LGPL-2.1",
    "LGPL-2.1-OR-LATER",
    "LGPL-3.0",
    "LGPL-3.0-OR-LATER",
}


class SpdxParseError(ValueError):
    """Raised on malformed SPDX license expressions."""


def _tokenize_spdx(expr: str) -> list[tuple[str, str]]:
    """Tokenize an SPDX expression into (kind, value) tuples."""
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "(":
            tokens.append(("LPAREN", "("))
            i += 1
            continue
        if ch == ")":
            tokens.append(("RPAREN", ")"))
            i += 1
            continue
        if ch == "/":
            tokens.append(("OR", "OR"))
            i += 1
            continue
        start = i
        while i < n and not expr[i].isspace() and expr[i] not in "()/":
            i += 1
        word = expr[start:i]
        upper = word.upper()
        if upper in ("AND", "OR", "WITH"):
            tokens.append((upper, upper))
        else:
            tokens.append(("ID", upper))
    return tokens


class _SpdxParser:
    """Recursive-descent SPDX parser (precedence: WITH > AND > OR)."""

    def __init__(self, tokens: list[tuple[str, str]]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> tuple[str, str] | None:
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def consume(self, expected: str | None = None) -> tuple[str, str]:
        tok = self.peek()
        if tok is None:
            raise SpdxParseError("unexpected end of SPDX expression")
        if expected is not None and tok[0] != expected:
            raise SpdxParseError(f"expected {expected}, got {tok[0]} ({tok[1]})")
        self.pos += 1
        return tok

    def parse(self) -> tuple:
        if not self.tokens:
            raise SpdxParseError("empty SPDX expression")
        node = self.parse_or()
        if self.peek() is not None:
            raise SpdxParseError(f"unexpected trailing token: {self.peek()}")
        return node

    def parse_or(self) -> tuple:
        left = self.parse_and()
        while (tok := self.peek()) is not None and tok[0] == "OR":
            self.consume("OR")
            right = self.parse_and()
            left = ("OR", left, right)
        return left

    def parse_and(self) -> tuple:
        left = self.parse_primary()
        while (tok := self.peek()) is not None and tok[0] == "AND":
            self.consume("AND")
            right = self.parse_primary()
            left = ("AND", left, right)
        return left

    def parse_primary(self) -> tuple:
        tok = self.peek()
        if tok is None:
            raise SpdxParseError("unexpected end of SPDX expression")
        if tok[0] == "LPAREN":
            self.consume("LPAREN")
            node = self.parse_or()
            self.consume("RPAREN")
            return node
        if tok[0] == "ID":
            ident = self.consume("ID")[1]
            if (nxt := self.peek()) is not None and nxt[0] == "WITH":
                self.consume("WITH")
                exc = self.consume("ID")[1]
                return ("ATOM", f"{ident} WITH {exc}")
            return ("ATOM", ident)
        raise SpdxParseError(f"unexpected token {tok[0]} ({tok[1]})")


def _eval_spdx(node: tuple, allowed: set[str]) -> bool:
    kind = node[0]
    if kind == "ATOM":
        return node[1] in allowed
    if kind == "OR":
        return _eval_spdx(node[1], allowed) or _eval_spdx(node[2], allowed)
    if kind == "AND":
        return _eval_spdx(node[1], allowed) and _eval_spdx(node[2], allowed)
    raise SpdxParseError(f"unknown AST node kind: {kind}")


def classify_license(expr: str | None) -> tuple[str, str]:
    """Return (status, reason) where status is 'permissive', 'weak', or 'fail'."""
    if not expr or not expr.strip():
        return "fail", "missing license"

    cleaned = expr.strip()
    try:
        tokens = _tokenize_spdx(cleaned)
        ast = _SpdxParser(tokens).parse()
    except SpdxParseError as exc:
        return "fail", f"invalid SPDX expression '{cleaned}': {exc}"

    if _eval_spdx(ast, PERMISSIVE_TOKENS):
        return "permissive", cleaned
    if _eval_spdx(ast, PERMISSIVE_TOKENS | WEAK_TOKENS):
        return "weak", cleaned
    return "fail", f"disallowed or unrecognized license: {cleaned}"


def _extract_npm_license(raw: object) -> str | None:
    if isinstance(raw, str):
        return raw
    if isinstance(raw, dict):
        lic_type = raw.get("type")
        return str(lic_type) if lic_type else None
    if isinstance(raw, list):
        parts: list[str] = []
        for item in raw:
            extracted = _extract_npm_license(item)
            if extracted:
                parts.append(extracted)
        return " OR ".join(parts) if parts else None
    return None


def audit_rust() -> tuple[int, int, list[tuple[str, str, str]], list[tuple[str, str, str]]]:
    raw = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1"],
        cwd=ROOT,
        text=True,
    )
    meta = json.loads(raw)
    pkgs = meta["packages"]
    permissive = 0
    weak: list[tuple[str, str, str]] = []
    failed: list[tuple[str, str, str]] = []

    for pkg in pkgs:
        lic = pkg.get("license")
        status, reason = classify_license(lic)
        if status == "permissive":
            permissive += 1
        elif status == "weak":
            weak.append((pkg["name"], pkg["version"], reason))
        else:
            failed.append((pkg["name"], pkg["version"], reason))

    return len(pkgs), permissive, weak, failed


def audit_npm(lock_path: Path) -> tuple[int, int, list[tuple[str, str, str]], list[tuple[str, str, str]]]:
    if not lock_path.exists():
        return 0, 0, [], [(str(lock_path.relative_to(ROOT)), "-", "missing package-lock.json")]

    data = json.loads(lock_path.read_text(encoding="utf-8"))
    pkgs = data.get("packages", {})
    total = 0
    permissive = 0
    weak: list[tuple[str, str, str]] = []
    failed: list[tuple[str, str, str]] = []

    for key, info in pkgs.items():
        if key == "":
            continue
        total += 1
        name = info.get("name") or key.split("node_modules/")[-1]
        version = info.get("version", "?")
        lic = _extract_npm_license(info.get("license"))
        status, reason = classify_license(lic)
        if status == "permissive":
            permissive += 1
        elif status == "weak":
            weak.append((name, version, reason))
        else:
            failed.append((name, version, reason))

    return total, permissive, weak, failed


def run_self_test() -> int:
    cases = [
        ("MIT OR Apache-2.0", "permissive"),
        ("MIT/Apache-2.0", "permissive"),
        ("Apache-2.0 WITH LLVM-exception", "permissive"),
        ("MIT OR GPL-3.0-only", "permissive"),
        ("((MIT)) AND (BSD-3-Clause OR Apache-2.0)", "permissive"),
        ("MPL-2.0", "weak"),
        ("MPL-2.0+", "weak"),
        ("MPL-2.0 AND MIT", "weak"),
        ("GPL-3.0-only AND (BSD-3-Clause OR MIT)", "fail"),
        ("MPL-2.0 AND GPL-3.0-only", "fail"),
        ("LGPL-2.1-only", "fail"),
        ("AND(", "fail"),
        ("()", "fail"),
        ("", "fail"),
        ("MIT AND", "fail"),
        ("MIT OR", "fail"),
        ("MIT WITH", "fail"),
        ("((((MIT))))", "permissive"),
    ]
    failures: list[str] = []
    for expr, expected in cases:
        got, reason = classify_license(expr)
        if got != expected:
            failures.append(f"{expr!r}: expected {expected}, got {got} ({reason})")
    if _extract_npm_license({"type": "MIT"}) != "MIT":
        failures.append("npm dict license extraction failed")
    if _extract_npm_license([{"type": "MIT"}, "Apache-2.0"]) != "MIT OR Apache-2.0":
        failures.append("npm list license extraction failed")
    if failures:
        for f in failures:
            print(f"SELF-TEST FAIL: {f}", file=sys.stderr)
        return 1
    print(f"SPDX license auditor self-test: PASS ({len(cases) + 2} cases)")
    return 0


def main() -> int:
    if "--self-test" in sys.argv[1:]:
        return run_self_test()

    rust_total, rust_perm, rust_weak, rust_fail = audit_rust()
    npm_lock = ROOT / "packages" / "pi-durable-env" / "package-lock.json"
    npm_total, npm_perm, npm_weak, npm_fail = audit_npm(npm_lock)

    print("## License Audit Summary")
    print()
    print(
        f"- Rust crates (`cargo metadata --locked`): **{rust_total}** total — "
        f"{rust_perm} permissive, {len(rust_weak)} weak file-level copyleft, {len(rust_fail)} failed"
    )
    print(
        f"- npm packages (`packages/pi-durable-env`): **{npm_total}** total — "
        f"{npm_perm} permissive, {len(npm_weak)} weak file-level copyleft, {len(npm_fail)} failed"
    )

    if rust_weak:
        print("\n### Notes (Rust weak file-level copyleft — allowed)")
        for name, ver, lic in sorted(rust_weak):
            print(f"- `{name} {ver}`: `{lic}`")

    if npm_weak:
        print(f"\n### Notes (npm weak file-level copyleft — {len(npm_weak)} package(s), allowed)")
        for name, ver, lic in sorted(npm_weak):
            print(f"- `{name} {ver}`: `{lic}`")

    if rust_fail or npm_fail:
        print("\n### FAILURES (disallowed or missing licenses)", file=sys.stderr)
        for name, ver, lic in sorted(rust_fail):
            print(f"- [rust] `{name} {ver}`: {lic}", file=sys.stderr)
        for name, ver, lic in sorted(npm_fail):
            print(f"- [npm] `{name} {ver}`: {lic}", file=sys.stderr)
        return 1

    print("\nPolicy check: **PASS** (0 GPL / 0 AGPL / 0 SSPL / 0 BUSL)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
