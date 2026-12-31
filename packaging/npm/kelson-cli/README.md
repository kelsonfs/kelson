# @kelsonfs/cli

Zero-dependency launcher for the [Kelson](https://github.com/kelsonfs/kelson) CLI binary.

```bash
npx @kelsonfs/cli up
npx @kelsonfs/cli doctor
npx @kelsonfs/cli mcp install claude-code         # Claude Code
npx @kelsonfs/cli mcp install codex               # OpenAI Codex
npx @kelsonfs/cli mcp install grok-build          # Grok Build TUI
npx @kelsonfs/cli mcp install grok-build-desktop  # Grok Build Desktop (formerly Cursor; alias: cursor)
# Or: npx @kelsonfs/cli mcp install all  (all 11 supported coding clients)
```

For manual configs and agent skill instructions, see `examples/mcp_claude_cursor.json`, `examples/mcp_grok_codex.toml`, and `skills/kelson/SKILL.md` in the repository.

Environment overrides:
- `KELSON_BIN`: use an explicit local `kelson` binary path.
- `KELSON_VERSION`: pin a release tag (defaults to the package version).
- `KELSON_HOME`: override the cache directory (`~/.kelson`).
- `KELSON_REPO`: override the release repository (`kelsonfs/kelson`).
