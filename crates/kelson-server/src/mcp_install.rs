//! Automated MCP client configuration installer/uninstaller for major 2026 coding clients.
//!
//! Supports 11 targets led by the 2026 mainstream harnesses: `claude-code`, `codex`,
//! `grok-build` (TUI), `grok-build-desktop` (formerly Cursor; alias: `cursor`),
//! `antigravity` (Google Antigravity; aliases: `agy`, `google-antigravity`),
//! `gemini-cli`, `vscode`, `claude-desktop`, `windsurf` (Devin Desktop), `cline`, `zed`,
//! and `all` (auto-detected clients).

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use toml_edit::{Array, DocumentMut, InlineTable, Item, Table, Value as TomlValue, value};

/// Per-tool timeout (seconds) written to Codex and Grok Build TUI TOML configs so Kelson's
/// `compute_exec` (default 120s, max 600s) is not truncated by Codex's 60s default.
const DEFAULT_TOML_TOOL_TIMEOUT_SEC: i64 = 600;

/// Embedded `agentskills.io` `SKILL.md` installed when `--with-skill` is passed.
pub const EMBEDDED_SKILL_MD: &str = include_str!("../../../skills/kelson/SKILL.md");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientKind {
    ClaudeCode,
    Codex,
    GrokBuild,
    GrokBuildDesktop,
    Antigravity,
    GeminiCli,
    Vscode,
    ClaudeDesktop,
    Windsurf,
    Cline,
    Zed,
}

impl ClientKind {
    pub const ALL: [ClientKind; 11] = [
        ClientKind::ClaudeCode,
        ClientKind::Codex,
        ClientKind::GrokBuild,
        ClientKind::GrokBuildDesktop,
        ClientKind::Antigravity,
        ClientKind::GeminiCli,
        ClientKind::Vscode,
        ClientKind::ClaudeDesktop,
        ClientKind::Windsurf,
        ClientKind::Cline,
        ClientKind::Zed,
    ];

    pub fn id(self) -> &'static str {
        match self {
            ClientKind::ClaudeCode => "claude-code",
            ClientKind::Codex => "codex",
            ClientKind::GrokBuild => "grok-build",
            ClientKind::GrokBuildDesktop => "grok-build-desktop",
            ClientKind::Antigravity => "antigravity",
            ClientKind::GeminiCli => "gemini-cli",
            ClientKind::Vscode => "vscode",
            ClientKind::ClaudeDesktop => "claude-desktop",
            ClientKind::Windsurf => "windsurf",
            ClientKind::Cline => "cline",
            ClientKind::Zed => "zed",
        }
    }

    pub fn parse(raw: &str) -> Result<Vec<ClientKind>> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" => Ok(Self::ALL.to_vec()),
            "claude-code" | "claude" => Ok(vec![ClientKind::ClaudeCode]),
            "codex" | "codex-cli" | "openai-codex" => Ok(vec![ClientKind::Codex]),
            "grok-build" | "grok" | "grok-tui" | "grok-cli" | "grok-build-tui" => {
                Ok(vec![ClientKind::GrokBuild])
            }
            "grok-build-desktop" | "cursor" | "grok-desktop" => {
                Ok(vec![ClientKind::GrokBuildDesktop])
            }
            "antigravity" | "agy" | "google-antigravity" => Ok(vec![ClientKind::Antigravity]),
            "gemini-cli" | "gemini" => Ok(vec![ClientKind::GeminiCli]),
            "vscode" | "vs-code" | "copilot" => Ok(vec![ClientKind::Vscode]),
            "claude-desktop" => Ok(vec![ClientKind::ClaudeDesktop]),
            "windsurf" | "devin" | "devin-desktop" => Ok(vec![ClientKind::Windsurf]),
            "cline" => Ok(vec![ClientKind::Cline]),
            "zed" => Ok(vec![ClientKind::Zed]),
            other => bail!(
                "unknown MCP client '{other}' (valid: claude-code, codex, grok-build, grok-build-desktop [alias: cursor], antigravity [aliases: agy, google-antigravity], gemini-cli, vscode, claude-desktop, windsurf, cline, zed, all)"
            ),
        }
    }

    pub fn default_transport(self) -> TransportMode {
        match self {
            // Claude Desktop config files launch stdio MCP servers.
            ClientKind::ClaudeDesktop => TransportMode::Stdio,
            _ => TransportMode::Http,
        }
    }

    pub fn supports_project_scope(self) -> bool {
        matches!(
            self,
            ClientKind::ClaudeCode
                | ClientKind::Codex
                | ClientKind::GrokBuild
                | ClientKind::GrokBuildDesktop
                | ClientKind::Antigravity
                | ClientKind::GeminiCli
                | ClientKind::Vscode
                | ClientKind::Windsurf
        )
    }

    pub fn uses_toml(self) -> bool {
        matches!(self, ClientKind::Codex | ClientKind::GrokBuild)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportMode {
    Http,
    Stdio,
}

impl TransportMode {
    pub fn resolve(raw: &str, client: ClientKind) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" | "" => Ok(client.default_transport()),
            "http" | "streamable-http" => Ok(TransportMode::Http),
            "stdio" => Ok(TransportMode::Stdio),
            other => bail!("invalid transport '{other}' (valid: auto, http, stdio)"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct InstallOptions {
    pub client: String,
    pub transport: String,
    pub project: bool,
    pub url: Option<String>,
    pub name: String,
    pub api_key_env: Option<String>,
    pub bin_path: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub config_path: Option<PathBuf>,
    pub mcp_profile: Option<String>,
    pub dry_run: bool,
    pub uninstall: bool,
}

/// Optional per-client environment overrides (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GROK_HOME`,
/// `ANTIGRAVITY_HOME`, `CLINE_MCP_SETTINGS_PATH`, `PATH`). Kept explicit so isolated tests passing
/// a custom `home` are never polluted by host environment variables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientEnvOverrides {
    pub claude_config_dir: Option<PathBuf>,
    pub codex_home: Option<PathBuf>,
    pub grok_home: Option<PathBuf>,
    pub antigravity_home: Option<PathBuf>,
    pub cline_mcp_settings_path: Option<PathBuf>,
    pub path_env: Option<std::ffi::OsString>,
}

impl ClientEnvOverrides {
    pub fn from_process_env() -> Self {
        Self {
            claude_config_dir: non_empty_env_path("CLAUDE_CONFIG_DIR"),
            codex_home: non_empty_env_path("CODEX_HOME"),
            grok_home: non_empty_env_path("GROK_HOME"),
            antigravity_home: non_empty_env_path("ANTIGRAVITY_HOME"),
            cline_mcp_settings_path: non_empty_env_path("CLINE_MCP_SETTINGS_PATH"),
            path_env: std::env::var_os("PATH").filter(|v| !v.is_empty()),
        }
    }
}

fn non_empty_env_path(var: &str) -> Option<PathBuf> {
    let val = std::env::var_os(var)?;
    if val.is_empty() {
        return None;
    }
    if let Some(s) = val.to_str()
        && s.trim().is_empty()
    {
        return None;
    }
    Some(PathBuf::from(val))
}

fn expand_tilde_against(path: &Path, home: &Path) -> PathBuf {
    let Some(raw) = path.to_str() else {
        return path.to_path_buf();
    };
    let trimmed = raw.trim();
    if trimmed == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        return home.join(rest);
    }
    #[cfg(windows)]
    if let Some(rest) = trimmed.strip_prefix("~\\") {
        return home.join(rest);
    }
    PathBuf::from(trimmed)
}

#[derive(Debug, Clone, Serialize)]
pub struct DetectedClient {
    pub client: String,
    pub detected: bool,
    pub config_path: String,
    pub kelson_configured: bool,
    pub skill_installed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillInstallOutcome {
    pub path: String,
    pub action: String,
    pub clients: Vec<String>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct InstallOutcome {
    pub client: String,
    pub action: String,
    pub transport: String,
    pub config_path: String,
    pub backup_path: Option<String>,
    pub dry_run: bool,
    pub preview: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Resolves the user home directory, preferring `$HOME` on Unix so isolated tests work reliably.
pub fn user_home_dir() -> Result<PathBuf> {
    #[cfg(unix)]
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        return Ok(PathBuf::from(home));
    }
    dirs::home_dir().context("could not determine user home directory")
}

#[cfg(target_os = "windows")]
fn windows_appdata_dir(home: &Path) -> PathBuf {
    std::env::var_os("APPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join("AppData").join("Roaming"))
}

fn vscode_user_dir(home: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        home.join("Library")
            .join("Application Support")
            .join("Code")
            .join("User")
    }
    #[cfg(target_os = "windows")]
    {
        windows_appdata_dir(home).join("Code").join("User")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        home.join(".config").join("Code").join("User")
    }
}

/// Resolves the config path purely relative to `cwd` and `home` (ignoring host env overrides).
pub fn resolve_config_path(client: ClientKind, project: bool, cwd: &Path, home: &Path) -> PathBuf {
    resolve_config_path_with_env(client, project, cwd, home, &ClientEnvOverrides::default())
}

/// Resolves the config path honoring explicit [`ClientEnvOverrides`] (`CLAUDE_CONFIG_DIR`,
/// `CODEX_HOME`, `GROK_HOME`, `CLINE_MCP_SETTINGS_PATH`).
pub fn resolve_config_path_with_env(
    client: ClientKind,
    project: bool,
    cwd: &Path,
    home: &Path,
    env: &ClientEnvOverrides,
) -> PathBuf {
    if project && client.supports_project_scope() {
        return match client {
            ClientKind::ClaudeCode => cwd.join(".mcp.json"),
            ClientKind::Codex => cwd.join(".codex").join("config.toml"),
            ClientKind::GrokBuild => cwd.join(".grok").join("config.toml"),
            ClientKind::GrokBuildDesktop => cwd.join(".cursor").join("mcp.json"),
            ClientKind::Antigravity => cwd.join(".agents").join("mcp_config.json"),
            ClientKind::GeminiCli => cwd.join(".gemini").join("settings.json"),
            ClientKind::Vscode => cwd.join(".vscode").join("mcp.json"),
            ClientKind::Windsurf => cwd.join(".devin").join("mcp_config.json"),
            _ => unreachable!(),
        };
    }

    match client {
        ClientKind::ClaudeCode => env
            .claude_config_dir
            .as_deref()
            .map(|dir| expand_tilde_against(dir, home).join(".claude.json"))
            .unwrap_or_else(|| home.join(".claude.json")),
        ClientKind::Codex => env
            .codex_home
            .as_deref()
            .map(|dir| expand_tilde_against(dir, home).join("config.toml"))
            .unwrap_or_else(|| home.join(".codex").join("config.toml")),
        ClientKind::GrokBuild => env
            .grok_home
            .as_deref()
            .map(|dir| expand_tilde_against(dir, home).join("config.toml"))
            .unwrap_or_else(|| home.join(".grok").join("config.toml")),
        ClientKind::GrokBuildDesktop => home.join(".cursor").join("mcp.json"),
        ClientKind::Antigravity => env
            .antigravity_home
            .as_deref()
            .map(|dir| expand_tilde_against(dir, home).join("mcp_config.json"))
            .unwrap_or_else(|| home.join(".gemini").join("config").join("mcp_config.json")),
        ClientKind::GeminiCli => home.join(".gemini").join("settings.json"),
        ClientKind::Vscode => vscode_user_dir(home).join("mcp.json"),
        ClientKind::ClaudeDesktop => {
            #[cfg(target_os = "macos")]
            {
                home.join("Library")
                    .join("Application Support")
                    .join("Claude")
                    .join("claude_desktop_config.json")
            }
            #[cfg(target_os = "windows")]
            {
                windows_appdata_dir(home)
                    .join("Claude")
                    .join("claude_desktop_config.json")
            }
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            {
                home.join(".config")
                    .join("Claude")
                    .join("claude_desktop_config.json")
            }
        }
        ClientKind::Windsurf => {
            #[cfg(target_os = "windows")]
            let primary = windows_appdata_dir(home)
                .join("devin")
                .join("mcp_config.json");
            #[cfg(not(target_os = "windows"))]
            let primary = home.join(".config").join("devin").join("mcp_config.json");

            let legacy = home
                .join(".codeium")
                .join("windsurf")
                .join("mcp_config.json");
            if !primary.exists() && (legacy.exists() || legacy.parent().is_some_and(Path::is_dir)) {
                legacy
            } else {
                primary
            }
        }
        ClientKind::Cline => {
            if let Some(custom) = env.cline_mcp_settings_path.as_deref() {
                return expand_tilde_against(custom, home);
            }
            let primary = home
                .join(".cline")
                .join("data")
                .join("settings")
                .join("cline_mcp_settings.json");
            if primary.exists() {
                return primary;
            }
            let vscode_cline = vscode_user_dir(home)
                .join("globalStorage")
                .join("saoudrizwan.claude-dev")
                .join("settings")
                .join("cline_mcp_settings.json");
            if vscode_cline.exists() || vscode_cline.parent().is_some_and(Path::is_dir) {
                vscode_cline
            } else {
                primary
            }
        }
        ClientKind::Zed => {
            #[cfg(target_os = "windows")]
            {
                windows_appdata_dir(home).join("Zed").join("settings.json")
            }
            #[cfg(not(target_os = "windows"))]
            {
                home.join(".config").join("zed").join("settings.json")
            }
        }
    }
}

fn client_path_binaries(client: ClientKind) -> &'static [&'static str] {
    match client {
        ClientKind::ClaudeCode => &["claude"],
        ClientKind::Codex => &["codex"],
        ClientKind::GrokBuild => &["grok"],
        ClientKind::GeminiCli => &["gemini"],
        ClientKind::Antigravity => &["agy", "antigravity"],
        ClientKind::Vscode => &["code"],
        ClientKind::Zed => &["zed"],
        _ => &[],
    }
}

fn is_user_client_detected(
    client: ClientKind,
    user_path: &Path,
    home: &Path,
    env: &ClientEnvOverrides,
) -> bool {
    if user_path.exists() {
        return true;
    }
    let dir_detected = match client {
        ClientKind::ClaudeCode => {
            if let Some(dir) = env.claude_config_dir.as_deref() {
                expand_tilde_against(dir, home).is_dir()
            } else {
                home.join(".claude").is_dir()
            }
        }
        ClientKind::Antigravity => {
            if let Some(dir) = env.antigravity_home.as_deref() {
                expand_tilde_against(dir, home).is_dir()
            } else {
                home.join(".gemini")
                    .join("config")
                    .join("mcp_config.json")
                    .exists()
                    || home.join(".gemini").join("antigravity").is_dir()
            }
        }
        ClientKind::Windsurf => {
            user_path.parent().is_some_and(Path::is_dir)
                || home.join(".codeium").join("windsurf").is_dir()
        }
        ClientKind::Cline if env.cline_mcp_settings_path.is_some() => {
            home.join(".cline").join("data").join("settings").is_dir()
        }
        _ => user_path.parent().is_some_and(Path::is_dir),
    };
    if dir_detected {
        return true;
    }
    client_path_binaries(client)
        .iter()
        .any(|bin| bin_in_path(bin, env.path_env.as_deref()))
}

/// Resolves the `agentskills.io` `SKILL.md` destination path for a client (`claude-code` ->
/// `~/.claude/skills/kelson/SKILL.md` or `.claude/skills/kelson/SKILL.md`; shared harnesses
/// `codex`, `grok-build`, `grok-build-desktop`, `antigravity`, `gemini-cli` ->
/// `~/.agents/skills/kelson/SKILL.md` or `.agents/skills/kelson/SKILL.md`).
pub fn resolve_skill_path_with_env(
    client: ClientKind,
    project: bool,
    cwd: &Path,
    home: &Path,
    env: &ClientEnvOverrides,
) -> Option<PathBuf> {
    match client {
        ClientKind::ClaudeCode => {
            if project {
                Some(
                    cwd.join(".claude")
                        .join("skills")
                        .join("kelson")
                        .join("SKILL.md"),
                )
            } else {
                let base = env
                    .claude_config_dir
                    .as_deref()
                    .map(|dir| expand_tilde_against(dir, home))
                    .unwrap_or_else(|| home.join(".claude"));
                Some(base.join("skills").join("kelson").join("SKILL.md"))
            }
        }
        ClientKind::Codex
        | ClientKind::GrokBuild
        | ClientKind::GrokBuildDesktop
        | ClientKind::Antigravity
        | ClientKind::GeminiCli => {
            if project {
                Some(
                    cwd.join(".agents")
                        .join("skills")
                        .join("kelson")
                        .join("SKILL.md"),
                )
            } else {
                Some(
                    home.join(".agents")
                        .join("skills")
                        .join("kelson")
                        .join("SKILL.md"),
                )
            }
        }
        _ => None,
    }
}

/// Returns `true` if `path` contains a `"kelson"` MCP entry for `client`.
pub fn is_kelson_configured(client: ClientKind, path: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    if client.uses_toml() {
        raw.parse::<DocumentMut>()
            .ok()
            .and_then(|doc| {
                doc.get("mcp_servers")
                    .and_then(Item::as_table_like)
                    .map(|t| t.contains_key("kelson"))
            })
            .unwrap_or(false)
    } else {
        let cleaned = strip_jsonc(&raw);
        serde_json::from_str::<Value>(&cleaned)
            .ok()
            .and_then(|v| {
                v.get(json_container_key(client))
                    .and_then(Value::as_object)
                    .map(|m| m.contains_key("kelson"))
            })
            .unwrap_or(false)
    }
}

fn is_skill_installed_for_client(
    client: ClientKind,
    cwd: &Path,
    home: &Path,
    env: &ClientEnvOverrides,
) -> bool {
    let user_has =
        resolve_skill_path_with_env(client, false, cwd, home, env).is_some_and(|p| p.is_file());
    let proj_has =
        resolve_skill_path_with_env(client, true, cwd, home, env).is_some_and(|p| p.is_file());
    user_has || proj_has
}

fn is_client_detected_with_env(
    client: ClientKind,
    project: bool,
    path: &Path,
    cwd: &Path,
    home: &Path,
    env: &ClientEnvOverrides,
) -> bool {
    if path.exists() {
        return true;
    }
    if project {
        if client != ClientKind::ClaudeCode && path.parent().is_some_and(Path::is_dir) {
            return true;
        }
        let user_path = resolve_config_path_with_env(client, false, cwd, home, env);
        return is_user_client_detected(client, &user_path, home, env);
    }
    is_user_client_detected(client, path, home, env)
}

/// Detects which supported MCP clients appear to be installed on this host.
pub fn detect_clients() -> Vec<DetectedClient> {
    let Ok(home) = user_home_dir() else {
        return Vec::new();
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let env = ClientEnvOverrides::from_process_env();
    detect_clients_with_env(&home, &cwd, &env)
}

/// Detects supported MCP clients using explicit `home`, `cwd`, and [`ClientEnvOverrides`].
pub fn detect_clients_with_env(
    home: &Path,
    cwd: &Path,
    env: &ClientEnvOverrides,
) -> Vec<DetectedClient> {
    ClientKind::ALL
        .iter()
        .map(|&c| {
            let path = resolve_config_path_with_env(c, false, cwd, home, env);
            let detected = is_client_detected_with_env(c, false, &path, cwd, home, env);
            DetectedClient {
                client: c.id().to_string(),
                detected,
                config_path: path.display().to_string(),
                kelson_configured: is_kelson_configured(c, &path),
                skill_installed: is_skill_installed_for_client(c, cwd, home, env),
            }
        })
        .collect()
}

fn json_container_key(client: ClientKind) -> &'static str {
    match client {
        ClientKind::Vscode => "servers",
        ClientKind::Zed => "context_servers",
        ClientKind::Codex | ClientKind::GrokBuild => {
            unreachable!("TOML clients use [mcp_servers]")
        }
        _ => "mcpServers",
    }
}

fn default_mcp_url_for(explicit_data_dir: Option<&Path>) -> String {
    if let Ok(state) = crate::cli_dx::read_daemon_state_for(explicit_data_dir)
        && !state.mcp_url.is_empty()
    {
        return state.mcp_url;
    }
    "http://127.0.0.1:8080/mcp".to_string()
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

fn bin_in_path(name: &str, path_var: Option<&std::ffi::OsStr>) -> bool {
    let Some(path_var) = path_var else {
        return false;
    };
    for dir in std::env::split_paths(path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        if is_executable_file(&dir.join(name)) {
            return true;
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                if is_executable_file(&dir.join(format!("{name}.{ext}"))) {
                    return true;
                }
            }
        }
    }
    false
}

fn resolve_kelson_bin_with_path(
    explicit: Option<&str>,
    path_var: Option<&std::ffi::OsStr>,
    fallback_exe: Option<&Path>,
) -> String {
    if let Some(b) = explicit.filter(|s| !s.trim().is_empty()) {
        return crate::cli_dx::expand_tilde_str(b.trim());
    }
    if bin_in_path("kelson", path_var) {
        return "kelson".to_string();
    }
    fallback_exe
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "kelson".to_string())
}

fn resolve_kelson_bin(explicit: Option<&str>) -> String {
    let path_var = std::env::var_os("PATH");
    let current = std::env::current_exe().ok();
    resolve_kelson_bin_with_path(explicit, path_var.as_deref(), current.as_deref())
}

fn validate_env_var_name(name: &str) -> Result<()> {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        bail!("--api-key-env cannot be empty");
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        bail!("invalid --api-key-env '{name}': must match ^[A-Za-z_][A-Za-z0-9_]*$");
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        bail!("invalid --api-key-env '{name}': must match ^[A-Za-z_][A-Za-z0-9_]*$");
    }
    Ok(())
}

/// Validates an MCP server entry name across all 2026 coding clients (Claude Code, Codex,
/// Grok Build TUI `qualify_mcp_tool_name`, Grok Build Desktop, etc.):
/// - Matches `^[A-Za-z][A-Za-z0-9_-]*$`
/// - Length <= 64
/// - No trailing `_` (avoids `server___tool` rejection in Grok Build TUI)
/// - No double underscore `__` (reserved tool namespace separator)
/// - Not reserved `"workspace"`
pub fn validate_server_name(name: &str) -> Result<()> {
    if name.trim().is_empty() {
        bail!("server name cannot be empty");
    }
    if name.len() > 64 {
        bail!(
            "invalid server name '{name}': length {} exceeds 64-character limit",
            name.len()
        );
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        bail!("server name cannot be empty");
    };
    if !first.is_ascii_alphabetic()
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        bail!("invalid server name '{name}': must match ^[A-Za-z][A-Za-z0-9_-]*$");
    }
    if name.ends_with('_') {
        bail!(
            "invalid server name '{name}': trailing '_' is not allowed (causes ambiguous '___' qualified tool names)"
        );
    }
    if name.contains("__") {
        bail!(
            "invalid server name '{name}': double underscore '__' is not allowed (reserved MCP tool namespace separator)"
        );
    }
    if name.eq_ignore_ascii_case("workspace") {
        bail!("invalid server name '{name}': 'workspace' is reserved");
    }
    Ok(())
}

fn default_stdio_args(explicit_data_dir: Option<&Path>, mcp_profile: Option<&str>) -> Vec<String> {
    let mut args = if let Some(d) = explicit_data_dir {
        vec![
            "--data-dir".to_string(),
            crate::cli_dx::expand_tilde(d).display().to_string(),
            "mcp".to_string(),
        ]
    } else if let Some(env_dir) = std::env::var_os("KELSON_DATA_DIR").filter(|v| !v.is_empty()) {
        vec![
            "--data-dir".to_string(),
            crate::cli_dx::expand_tilde(&PathBuf::from(env_dir))
                .display()
                .to_string(),
            "mcp".to_string(),
        ]
    } else if let Ok(home) = crate::cli_dx::kelson_home_dir() {
        vec![
            "--data-dir".to_string(),
            home.join("data").display().to_string(),
            "mcp".to_string(),
        ]
    } else {
        vec!["mcp".to_string()]
    };
    if let Some(profile) = mcp_profile.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--mcp-profile".to_string());
        args.push(profile.to_string());
    }
    args
}

fn auth_header_value(client: ClientKind, api_key_env: &str) -> String {
    match client {
        ClientKind::Vscode
        | ClientKind::GrokBuildDesktop
        | ClientKind::Windsurf
        | ClientKind::Cline => {
            format!("Bearer ${{env:{api_key_env}}}")
        }
        ClientKind::GeminiCli => format!("Bearer ${api_key_env}"),
        _ => format!("Bearer ${{{api_key_env}}}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_json_entry(
    client: ClientKind,
    transport: TransportMode,
    url: &str,
    bin: &str,
    api_key_env: Option<&str>,
    data_dir: Option<&Path>,
    mcp_profile: Option<&str>,
) -> Value {
    let headers_opt = api_key_env
        .filter(|s| !s.trim().is_empty())
        .map(|env_name| {
            json!({
                "Authorization": auth_header_value(client, env_name)
            })
        });
    let stdio_args = default_stdio_args(data_dir, mcp_profile);

    match (client, transport) {
        (ClientKind::ClaudeCode, TransportMode::Http) => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("http"));
            obj.insert("url".into(), json!(url));
            if let Some(h) = headers_opt {
                obj.insert("headers".into(), h);
            }
            Value::Object(obj)
        }
        (ClientKind::ClaudeCode, TransportMode::Stdio) => json!({
            "type": "stdio",
            "command": bin,
            "args": stdio_args,
        }),
        (ClientKind::ClaudeDesktop, _) => json!({
            "command": bin,
            "args": stdio_args,
        }),
        (ClientKind::GrokBuildDesktop, TransportMode::Http) => {
            let mut obj = Map::new();
            obj.insert("url".into(), json!(url));
            if let Some(h) = headers_opt {
                obj.insert("headers".into(), h);
            }
            Value::Object(obj)
        }
        (ClientKind::GrokBuildDesktop, TransportMode::Stdio) => json!({
            "type": "stdio",
            "command": bin,
            "args": stdio_args,
        }),
        (ClientKind::Antigravity, TransportMode::Http) => {
            let mut obj = Map::new();
            obj.insert("serverUrl".into(), json!(url));
            obj.insert("timeoutSeconds".into(), json!(600));
            if let Some(h) = headers_opt {
                obj.insert("headers".into(), h);
            }
            Value::Object(obj)
        }
        (ClientKind::Antigravity, TransportMode::Stdio) => json!({
            "command": bin,
            "args": stdio_args,
            "timeoutSeconds": 600,
        }),
        (ClientKind::Vscode, TransportMode::Http) => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("http"));
            obj.insert("url".into(), json!(url));
            if let Some(h) = headers_opt {
                obj.insert("headers".into(), h);
            }
            Value::Object(obj)
        }
        (ClientKind::Vscode, TransportMode::Stdio) => json!({
            "type": "stdio",
            "command": bin,
            "args": stdio_args,
        }),
        (ClientKind::Windsurf, TransportMode::Http) => {
            let mut obj = Map::new();
            obj.insert("serverUrl".into(), json!(url));
            if let Some(h) = headers_opt {
                obj.insert("headers".into(), h);
            }
            Value::Object(obj)
        }
        (ClientKind::Windsurf, TransportMode::Stdio) => json!({
            "command": bin,
            "args": stdio_args,
        }),
        (ClientKind::GeminiCli, TransportMode::Http) => {
            let mut obj = Map::new();
            obj.insert("httpUrl".into(), json!(url));
            if let Some(h) = headers_opt {
                obj.insert("headers".into(), h);
            }
            Value::Object(obj)
        }
        (ClientKind::GeminiCli, TransportMode::Stdio) => json!({
            "command": bin,
            "args": stdio_args,
        }),
        (ClientKind::Cline, TransportMode::Http) => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("streamableHttp"));
            obj.insert("url".into(), json!(url));
            obj.insert("disabled".into(), json!(false));
            if let Some(h) = headers_opt {
                obj.insert("headers".into(), h);
            }
            Value::Object(obj)
        }
        (ClientKind::Cline, TransportMode::Stdio) => json!({
            "type": "stdio",
            "command": bin,
            "args": stdio_args,
            "disabled": false,
        }),
        (ClientKind::Zed, TransportMode::Http) => {
            let mut obj = Map::new();
            obj.insert("url".into(), json!(url));
            if let Some(h) = headers_opt {
                obj.insert("headers".into(), h);
            }
            Value::Object(obj)
        }
        (ClientKind::Zed, TransportMode::Stdio) => json!({
            "command": bin,
            "args": stdio_args,
        }),
        (ClientKind::Codex | ClientKind::GrokBuild, _) => unreachable!("TOML client"),
    }
}

fn detect_json_entry_transport(entry: &Value) -> &'static str {
    let Some(obj) = entry.as_object() else {
        return "";
    };
    if obj.get("type").and_then(Value::as_str) == Some("stdio") || obj.contains_key("command") {
        "stdio"
    } else if obj.contains_key("url")
        || obj.contains_key("serverUrl")
        || obj.contains_key("httpUrl")
    {
        "http"
    } else {
        ""
    }
}

fn detect_toml_entry_transport(item: &Item) -> &'static str {
    let Some(tbl) = item.as_table_like() else {
        return "";
    };
    if tbl.contains_key("command") {
        "stdio"
    } else if tbl.contains_key("url") {
        "http"
    } else {
        ""
    }
}

/// Strips JSONC `//` line comments, `/* */` block comments, and trailing commas outside strings.
pub fn strip_jsonc(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            no_comments.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            no_comments.push(b);
            i += 1;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    no_comments.push(b'\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            no_comments.push(b);
            i += 1;
        }
    }

    // Remove trailing commas immediately preceding `}` or `]` outside strings.
    let mut out = Vec::with_capacity(no_comments.len());
    in_string = false;
    escaped = false;
    for idx in 0..no_comments.len() {
        let b = no_comments[idx];
        if in_string {
            out.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        if b == b'"' {
            in_string = true;
            out.push(b);
        } else if b == b',' {
            let mut look = idx + 1;
            while look < no_comments.len()
                && matches!(no_comments[look], b' ' | b'\t' | b'\r' | b'\n')
            {
                look += 1;
            }
            if look < no_comments.len() && matches!(no_comments[look], b'}' | b']') {
                continue;
            }
            out.push(b);
        } else {
            out.push(b);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn backup_once(path: &Path) -> Result<Option<PathBuf>> {
    if !path.exists() {
        return Ok(None);
    }
    let mut backup_os = path.as_os_str().to_os_string();
    backup_os.push(".kelson.bak");
    let backup = PathBuf::from(backup_os);
    if !backup.exists() {
        std::fs::copy(path, &backup)
            .with_context(|| format!("failed to create backup at {}", backup.display()))?;
    }
    Ok(Some(backup))
}

fn atomic_write(path: &Path, content: &str) -> Result<()> {
    atomic_write_mode(path, content, 0o600)
}

fn atomic_write_mode(path: &Path, content: &str, mode: u32) -> Result<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("failed to create directory {}", parent.display()))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("failed to create temp file in {}", parent.display()))?;
    tmp.write_all(content.as_bytes())
        .with_context(|| format!("failed to write temp file {}", tmp.path().display()))?;
    tmp.flush()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = mode;
    tmp.persist(path).map_err(|e| {
        anyhow::anyhow!(
            "failed to replace config file {}: {}",
            path.display(),
            e.error
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    Ok(())
}

fn update_json_config(
    client: ClientKind,
    path: &Path,
    name: &str,
    entry: Option<Value>,
) -> Result<(String, bool, Option<&'static str>)> {
    let file_exists = path.exists();
    let existing = if file_exists {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let cleaned = strip_jsonc(&raw);
        if cleaned.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str::<Value>(&cleaned)
                .with_context(|| format!("invalid JSON in {}", path.display()))?
        }
    } else {
        json!({})
    };

    let mut root = existing
        .as_object()
        .cloned()
        .with_context(|| format!("expected JSON object at root of {}", path.display()))?;
    let key = json_container_key(client);
    let mut changed = false;
    let mut removed_transport: Option<&'static str> = None;

    if let Some(new_val) = entry {
        let container = root
            .entry(key.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        let map = container.as_object_mut().with_context(|| {
            format!("expected '{key}' to be a JSON object in {}", path.display())
        })?;
        if !file_exists || map.get(name) != Some(&new_val) {
            map.insert(name.to_string(), new_val);
            changed = true;
        }
    } else if let Some(container) = root.get_mut(key).and_then(Value::as_object_mut)
        && let Some(prev) = container.remove(name)
    {
        removed_transport = Some(detect_json_entry_transport(&prev));
        changed = true;
    }

    let rendered = format!("{}\n", serde_json::to_string_pretty(&Value::Object(root))?);
    Ok((rendered, changed, removed_transport))
}

#[allow(clippy::too_many_arguments)]
fn update_toml_config(
    client: ClientKind,
    path: &Path,
    name: &str,
    transport: TransportMode,
    url: &str,
    bin: &str,
    api_key_env: Option<&str>,
    data_dir: Option<&Path>,
    mcp_profile: Option<&str>,
    uninstall: bool,
) -> Result<(String, bool, Option<&'static str>)> {
    let file_exists = path.exists();
    let raw = if file_exists {
        std::fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?
    } else {
        String::new()
    };
    let mut doc = raw
        .parse::<DocumentMut>()
        .with_context(|| format!("invalid TOML in {}", path.display()))?;
    let mut changed = false;
    let mut removed_transport: Option<&'static str> = None;

    if uninstall {
        if let Some(servers) = doc.get_mut("mcp_servers").and_then(Item::as_table_like_mut)
            && let Some(prev) = servers.remove(name)
        {
            removed_transport = Some(detect_toml_entry_transport(&prev));
            changed = true;
        }
    } else {
        if !doc.contains_key("mcp_servers") {
            let mut tbl = Table::new();
            tbl.set_implicit(true);
            doc["mcp_servers"] = Item::Table(tbl);
        }
        let servers = doc["mcp_servers"]
            .as_table_mut()
            .with_context(|| format!("expected [mcp_servers] table in {}", path.display()))?;
        let mut entry = Table::new();
        match transport {
            TransportMode::Http => {
                entry["url"] = value(url);
                if let Some(env_name) = api_key_env.filter(|s| !s.trim().is_empty()) {
                    match client {
                        ClientKind::Codex => {
                            entry["bearer_token_env_var"] = value(env_name);
                        }
                        ClientKind::GrokBuild => {
                            let mut headers = InlineTable::new();
                            headers.insert(
                                "Authorization",
                                TomlValue::from(format!("Bearer ${{{env_name}}}")),
                            );
                            entry["headers"] = Item::Value(TomlValue::InlineTable(headers));
                        }
                        _ => unreachable!("only Codex and GrokBuild use TOML"),
                    }
                }
                entry["tool_timeout_sec"] = value(DEFAULT_TOML_TOOL_TIMEOUT_SEC);
            }
            TransportMode::Stdio => {
                entry["command"] = value(bin);
                let mut args = Array::new();
                for arg in default_stdio_args(data_dir, mcp_profile) {
                    args.push(arg);
                }
                entry["args"] = value(args);
                entry["tool_timeout_sec"] = value(DEFAULT_TOML_TOOL_TIMEOUT_SEC);
            }
        }
        servers[name] = Item::Table(entry);
        let mut candidate = doc.to_string();
        if !candidate.is_empty() && !candidate.ends_with('\n') {
            candidate.push('\n');
        }
        let mut normalized_raw = raw.clone();
        if !normalized_raw.is_empty() && !normalized_raw.ends_with('\n') {
            normalized_raw.push('\n');
        }
        if !file_exists || candidate != normalized_raw {
            changed = true;
        }
    }

    let mut rendered = doc.to_string();
    if !rendered.is_empty() && !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    Ok((rendered, changed, removed_transport))
}

/// Runs `kelson mcp install` or `kelson mcp uninstall` across one or more clients.
pub fn run_install(opts: &InstallOptions) -> Result<Vec<InstallOutcome>> {
    let home = user_home_dir()?;
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let env = ClientEnvOverrides::from_process_env();
    run_install_in_with_env(opts, &home, &cwd, &env)
}

/// Runs install/uninstall against an explicit `home`, `cwd`, and [`ClientEnvOverrides`]
/// (never reading host `CLAUDE_CONFIG_DIR`/`CODEX_HOME`/`GROK_HOME` unless explicitly passed).
pub fn run_install_in_with_env(
    opts: &InstallOptions,
    home: &Path,
    cwd: &Path,
    env: &ClientEnvOverrides,
) -> Result<Vec<InstallOutcome>> {
    validate_server_name(&opts.name)?;
    if !opts.uninstall
        && let Some(ref env_name) = opts.api_key_env
        && !env_name.is_empty()
    {
        validate_env_var_name(env_name)?;
    }
    let normalized_mcp_profile: Option<&'static str> = if !opts.uninstall
        && let Some(raw_profile) = opts
            .mcp_profile
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        Some(crate::mcp::McpProfile::parse(raw_profile)?.as_str())
    } else {
        None
    };
    let url = opts
        .url
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default_mcp_url_for(opts.data_dir.as_deref()));
    let bin = resolve_kelson_bin(opts.bin_path.as_deref());
    let daemon_auth_enabled = crate::cli_dx::read_daemon_state_for(opts.data_dir.as_deref())
        .ok()
        .is_some_and(|s| s.auth_enabled);

    let clients = if opts.client.eq_ignore_ascii_case("all") {
        let detected: Vec<ClientKind> = ClientKind::ALL
            .into_iter()
            .filter(|&c| {
                let p = resolve_config_path_with_env(c, opts.project, cwd, home, env);
                is_client_detected_with_env(c, opts.project, &p, cwd, home, env)
            })
            .collect();
        if detected.is_empty() {
            return Ok(Vec::new());
        }
        detected
    } else {
        ClientKind::parse(&opts.client)?
    };

    if opts.config_path.is_some() && clients.len() != 1 {
        bail!("--config-path can only be used with a single MCP client");
    }

    let mut outcomes = Vec::with_capacity(clients.len());
    for client in clients {
        if opts.project && !client.supports_project_scope() && opts.config_path.is_none() {
            if opts.client.eq_ignore_ascii_case("all") {
                continue;
            }
            bail!(
                "client '{}' does not support --project scope (omit --project to update global config)",
                client.id()
            );
        }
        let mut path = opts
            .config_path
            .as_deref()
            .map(|p| expand_tilde_against(p, home))
            .unwrap_or_else(|| resolve_config_path_with_env(client, opts.project, cwd, home, env));
        let legacy_antigravity_path = if client == ClientKind::Antigravity
            && !opts.project
            && opts.config_path.is_none()
            && env.antigravity_home.is_none()
        {
            Some(
                home.join(".gemini")
                    .join("antigravity")
                    .join("mcp_config.json"),
            )
        } else {
            None
        };
        if opts.uninstall
            && !path.exists()
            && let Some(ref legacy) = legacy_antigravity_path
            && legacy.is_file()
        {
            path = legacy.clone();
        }
        let transport = TransportMode::resolve(&opts.transport, client)?;
        if !opts.uninstall
            && client == ClientKind::ClaudeDesktop
            && transport == TransportMode::Http
        {
            if opts.client.eq_ignore_ascii_case("all") {
                outcomes.push(InstallOutcome {
                    client: client.id().to_string(),
                    action: "skipped".to_string(),
                    transport: "http".to_string(),
                    config_path: path.display().to_string(),
                    backup_path: None,
                    dry_run: opts.dry_run,
                    preview: None,
                    warnings: vec![
                        "claude-desktop only supports stdio transport; skipped under --transport http (run `kelson mcp install claude-desktop --transport stdio` to configure it)"
                            .to_string(),
                    ],
                });
                continue;
            }
            bail!(
                "claude-desktop only supports stdio transport; omit --transport or pass --transport stdio"
            );
        }

        let mut warnings = Vec::new();
        if !opts.uninstall
            && let Some(ref legacy) = legacy_antigravity_path
            && legacy.is_file()
        {
            warnings.push(format!(
                "Legacy Antigravity MCP config found at {}; current Antigravity reads {} (wrote there; remove the legacy entry if unused).",
                legacy.display(),
                path.display()
            ));
        }
        if !opts.uninstall && transport == TransportMode::Http {
            if let Some(profile) = normalized_mcp_profile {
                warnings.push(format!(
                    "--mcp-profile {profile} only applies to stdio entries; for HTTP transport, start the daemon with `kelson up --mcp-profile {profile}` (or set `KELSON_MCP_PROFILE={profile}`)."
                ));
            }
            if opts.api_key_env.is_none() && daemon_auth_enabled {
                warnings.push(
                    "Active Kelson daemon has Bearer auth enabled; pass --api-key-env <ENV_VAR> so this client can authenticate."
                        .to_string(),
                );
            }
            if client == ClientKind::Zed && opts.api_key_env.is_some() {
                warnings.push(
                    "Zed context_servers header interpolation for ${ENV} varies by version; verify auth after reloading Zed."
                        .to_string(),
                );
            }
            if client == ClientKind::Antigravity && opts.api_key_env.is_some() {
                warnings.push(
                    "Google Antigravity does not document ${ENV} header interpolation in mcp_config.json; verify auth after reloading Antigravity (or use stdio transport)."
                        .to_string(),
                );
            }
        }

        let (rendered, changed, removed_transport) = if client.uses_toml() {
            update_toml_config(
                client,
                &path,
                &opts.name,
                transport,
                &url,
                &bin,
                opts.api_key_env.as_deref(),
                opts.data_dir.as_deref(),
                normalized_mcp_profile,
                opts.uninstall,
            )?
        } else {
            let entry = if opts.uninstall {
                None
            } else {
                Some(build_json_entry(
                    client,
                    transport,
                    &url,
                    &bin,
                    opts.api_key_env.as_deref(),
                    opts.data_dir.as_deref(),
                    normalized_mcp_profile,
                ))
            };
            update_json_config(client, &path, &opts.name, entry)?
        };

        let action = if opts.uninstall {
            if changed { "removed" } else { "unchanged" }
        } else if changed {
            "installed"
        } else {
            "unchanged"
        };

        let backup_path = if !opts.dry_run && changed {
            backup_once(&path)?.map(|p| p.display().to_string())
        } else {
            None
        };

        if !opts.dry_run && changed {
            atomic_write(&path, &rendered)?;
        }

        let outcome_transport = if opts.uninstall {
            removed_transport.unwrap_or("").to_string()
        } else {
            match transport {
                TransportMode::Http => "http".to_string(),
                TransportMode::Stdio => "stdio".to_string(),
            }
        };

        outcomes.push(InstallOutcome {
            client: client.id().to_string(),
            action: action.to_string(),
            transport: outcome_transport,
            config_path: path.display().to_string(),
            backup_path,
            dry_run: opts.dry_run,
            preview: opts.dry_run.then_some(rendered),
            warnings,
        });
    }

    Ok(outcomes)
}

/// Installs or removes the embedded `agentskills.io` `SKILL.md` for one or more clients.
pub fn install_skills(
    client: &str,
    project: bool,
    dry_run: bool,
    uninstall: bool,
) -> Result<Vec<SkillInstallOutcome>> {
    let home = user_home_dir()?;
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let env = ClientEnvOverrides::from_process_env();
    install_skills_in_with_env(client, project, dry_run, uninstall, &home, &cwd, &env)
}

/// Installs or removes the embedded `SKILL.md` against explicit `home`, `cwd`, and env overrides.
pub fn install_skills_in_with_env(
    client_spec: &str,
    project: bool,
    dry_run: bool,
    uninstall: bool,
    home: &Path,
    cwd: &Path,
    env: &ClientEnvOverrides,
) -> Result<Vec<SkillInstallOutcome>> {
    let mut targets: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();
    if client_spec.eq_ignore_ascii_case("all") {
        let detected: Vec<ClientKind> = ClientKind::ALL
            .into_iter()
            .filter(|&c| {
                let p = resolve_config_path_with_env(c, project, cwd, home, env);
                is_client_detected_with_env(c, project, &p, cwd, home, env)
            })
            .collect();
        if detected.is_empty() {
            let fallback_path = if project {
                cwd.join(".agents")
                    .join("skills")
                    .join("kelson")
                    .join("SKILL.md")
            } else {
                home.join(".agents")
                    .join("skills")
                    .join("kelson")
                    .join("SKILL.md")
            };
            if !uninstall || fallback_path.is_file() {
                targets.insert(fallback_path, vec!["shared-agents".to_string()]);
            }
        } else {
            for c in detected {
                if let Some(skill_path) = resolve_skill_path_with_env(c, project, cwd, home, env) {
                    targets
                        .entry(skill_path)
                        .or_default()
                        .push(c.id().to_string());
                }
            }
        }
    } else {
        for c in ClientKind::parse(client_spec)? {
            if let Some(skill_path) = resolve_skill_path_with_env(c, project, cwd, home, env) {
                targets
                    .entry(skill_path)
                    .or_default()
                    .push(c.id().to_string());
            }
        }
    }

    let mut outcomes = Vec::with_capacity(targets.len());
    for (path, matched_clients) in targets {
        let action = if uninstall {
            if path.is_file() {
                if !dry_run {
                    std::fs::remove_file(&path)
                        .with_context(|| format!("failed to remove {}", path.display()))?;
                }
                "removed"
            } else {
                "unchanged"
            }
        } else {
            let existing = std::fs::read_to_string(&path).ok();
            if existing.as_deref() == Some(EMBEDDED_SKILL_MD) {
                "unchanged"
            } else {
                if !dry_run {
                    atomic_write_mode(&path, EMBEDDED_SKILL_MD, 0o644)?;
                }
                "installed"
            }
        };
        outcomes.push(SkillInstallOutcome {
            path: path.display().to_string(),
            action: action.to_string(),
            clients: matched_clients,
            dry_run,
        });
    }

    Ok(outcomes)
}

#[cfg(test)]
fn run_install_in(opts: &InstallOptions, home: &Path, cwd: &Path) -> Result<Vec<InstallOutcome>> {
    run_install_in_with_env(opts, home, cwd, &ClientEnvOverrides::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn base_opts(client: &str) -> InstallOptions {
        InstallOptions {
            client: client.to_string(),
            transport: "auto".to_string(),
            project: false,
            url: Some("http://127.0.0.1:8080/mcp".to_string()),
            name: "kelson".to_string(),
            api_key_env: None,
            bin_path: Some("/usr/local/bin/kelson".to_string()),
            data_dir: None,
            config_path: None,
            mcp_profile: None,
            dry_run: false,
            uninstall: false,
        }
    }

    #[test]
    fn client_kind_all_order_and_aliases() {
        let ids: Vec<&str> = ClientKind::ALL.iter().map(|c| c.id()).collect();
        assert_eq!(
            ids,
            vec![
                "claude-code",
                "codex",
                "grok-build",
                "grok-build-desktop",
                "antigravity",
                "gemini-cli",
                "vscode",
                "claude-desktop",
                "windsurf",
                "cline",
                "zed",
            ]
        );

        for alias in [
            "grok-build",
            "grok",
            "grok-tui",
            "grok-cli",
            "grok-build-tui",
        ] {
            assert_eq!(
                ClientKind::parse(alias).unwrap(),
                vec![ClientKind::GrokBuild]
            );
        }
        for alias in ["grok-build-desktop", "cursor", "grok-desktop"] {
            assert_eq!(
                ClientKind::parse(alias).unwrap(),
                vec![ClientKind::GrokBuildDesktop]
            );
        }
        for alias in ["antigravity", "agy", "google-antigravity"] {
            assert_eq!(
                ClientKind::parse(alias).unwrap(),
                vec![ClientKind::Antigravity]
            );
        }
        assert_eq!(ClientKind::parse("all").unwrap().len(), 11);
    }

    #[test]
    fn validate_server_name_enforces_2026_client_rules() {
        for good in ["kelson", "kelson-prod", "kelson_1", "Kelson2", "a"] {
            validate_server_name(good).unwrap_or_else(|e| panic!("expected '{good}' valid: {e}"));
        }
        validate_server_name(&"a".repeat(64)).expect("64 chars is allowed");

        for bad in [
            "",
            "   ",
            "1kelson",
            "-kelson",
            "_kelson",
            "kelson_",
            "kelson__dev",
            "kelson.prod",
            "kelson dev",
            "workspace",
            "Workspace",
            "WORKSPACE",
        ] {
            assert!(
                validate_server_name(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
        assert!(validate_server_name(&"a".repeat(65)).is_err());
    }

    #[test]
    fn resolve_kelson_bin_prefers_path_over_current_exe_and_honors_explicit_bin() {
        let dir = tempfile::tempdir().unwrap();
        let fake_bin = dir.path().join("kelson");
        std::fs::write(&fake_bin, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path_with_kelson = OsString::from(dir.path().as_os_str());
        let empty_dir = tempfile::tempdir().unwrap();
        let path_without_kelson = OsString::from(empty_dir.path().as_os_str());
        let fallback = Path::new("/tmp/workspace/target/debug/kelson");

        // 1. Explicit --bin always wins, even when kelson is on PATH.
        assert_eq!(
            resolve_kelson_bin_with_path(
                Some("/opt/custom/kelson"),
                Some(path_with_kelson.as_os_str()),
                Some(fallback),
            ),
            "/opt/custom/kelson"
        );

        // 2. When kelson is on PATH and --bin is omitted, prefer bare "kelson" instead of target/debug/kelson.
        assert_eq!(
            resolve_kelson_bin_with_path(None, Some(path_with_kelson.as_os_str()), Some(fallback)),
            "kelson"
        );

        // 3. When kelson is NOT on PATH and --bin is omitted, fall back to current_exe.
        assert_eq!(
            resolve_kelson_bin_with_path(
                None,
                Some(path_without_kelson.as_os_str()),
                Some(fallback),
            ),
            fallback.display().to_string()
        );

        // 4. When both PATH and current_exe are unavailable, fall back to "kelson".
        assert_eq!(resolve_kelson_bin_with_path(None, None, None), "kelson");

        // 5. Non-executable file on Unix PATH is ignored.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let non_exec_dir = tempfile::tempdir().unwrap();
            let non_exec = non_exec_dir.path().join("kelson");
            std::fs::write(&non_exec, "not executable").unwrap();
            std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                resolve_kelson_bin_with_path(
                    None,
                    Some(non_exec_dir.path().as_os_str()),
                    Some(fallback),
                ),
                fallback.display().to_string()
            );
        }
    }

    #[test]
    fn install_all_http_skips_claude_desktop_and_continues() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let cwd = dir.path().join("work");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&cwd).unwrap();

        // Seed GrokBuildDesktop (before ClaudeDesktop), ClaudeDesktop, and Zed (after ClaudeDesktop).
        let cur_path = resolve_config_path(ClientKind::GrokBuildDesktop, false, &cwd, &home);
        let cd_path = resolve_config_path(ClientKind::ClaudeDesktop, false, &cwd, &home);
        let zed_path = resolve_config_path(ClientKind::Zed, false, &cwd, &home);
        for p in [&cur_path, &cd_path, &zed_path] {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "{}").unwrap();
        }

        let mut opts = base_opts("all");
        opts.transport = "http".to_string();
        let outcomes = run_install_in(&opts, &home, &cwd).unwrap();

        let cd_out = outcomes
            .iter()
            .find(|o| o.client == "claude-desktop")
            .expect("claude-desktop outcome");
        assert_eq!(cd_out.action, "skipped");
        assert!(
            cd_out.warnings.iter().any(|w| w.contains("stdio")),
            "expected stdio warning, got {:?}",
            cd_out.warnings
        );

        for (id, path) in [("grok-build-desktop", &cur_path), ("zed", &zed_path)] {
            let out = outcomes
                .iter()
                .find(|o| o.client == id)
                .unwrap_or_else(|| panic!("{id} must still be installed"));
            assert_eq!(out.action, "installed");
            assert_eq!(out.transport, "http");
            assert!(std::fs::read_to_string(path).unwrap().contains("kelson"));
        }

        // Explicit `claude-desktop --transport http` still fails with a clear error.
        let mut cd_opts = base_opts("claude-desktop");
        cd_opts.transport = "http".to_string();
        cd_opts.config_path = Some(cd_path);
        cd_opts.dry_run = true;
        let err = run_install_in(&cd_opts, &home, &cwd).unwrap_err();
        assert!(
            err.to_string()
                .contains("claude-desktop only supports stdio"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn grok_build_and_codex_toml_http_stdio_project_and_uninstall() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let cwd = dir.path().join("proj");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&cwd).unwrap();

        // 1. Grok Build TUI user HTTP config preserves comments & other tables.
        let grok_cfg = home.join(".grok").join("config.toml");
        std::fs::create_dir_all(grok_cfg.parent().unwrap()).unwrap();
        std::fs::write(
            &grok_cfg,
            "# grok comment\nmodel = \"grok-4.7\"\n\n[mcp_servers.other]\nurl = \"http://127.0.0.1:9999/mcp\"\n",
        )
        .unwrap();

        let mut opts = base_opts("grok");
        opts.api_key_env = Some("KELSON_API_KEY".to_string());
        let res = run_install_in(&opts, &home, &cwd).unwrap();
        assert_eq!(res[0].client, "grok-build");
        assert_eq!(res[0].config_path, grok_cfg.display().to_string());

        let body = std::fs::read_to_string(&grok_cfg).unwrap();
        assert!(body.contains("# grok comment"));
        assert!(body.contains("model = \"grok-4.7\""));
        assert!(body.contains("[mcp_servers.other]"));
        assert!(body.contains("[mcp_servers.kelson]"));
        assert!(body.contains("url = \"http://127.0.0.1:8080/mcp\""));
        assert!(
            body.contains("Authorization = \"Bearer ${KELSON_API_KEY}\""),
            "unexpected grok TOML:\n{body}"
        );
        assert!(body.contains("tool_timeout_sec = 600"));
        let parsed: DocumentMut = body.parse().expect("valid TOML");
        assert_eq!(
            parsed["mcp_servers"]["kelson"]["tool_timeout_sec"].as_integer(),
            Some(600)
        );

        // 2. Grok Build TUI stdio + --project writes <cwd>/.grok/config.toml.
        let mut proj_opts = base_opts("grok-build");
        proj_opts.project = true;
        proj_opts.transport = "stdio".to_string();
        let proj_res = run_install_in(&proj_opts, &home, &cwd).unwrap();
        let proj_grok = cwd.join(".grok").join("config.toml");
        assert_eq!(proj_res[0].config_path, proj_grok.display().to_string());
        let proj_body = std::fs::read_to_string(&proj_grok).unwrap();
        assert!(proj_body.contains("command = \"/usr/local/bin/kelson\""));
        assert!(proj_body.contains("tool_timeout_sec = 600"));

        // 3. Uninstall removes [mcp_servers.kelson] cleanly while preserving comments & other tables.
        let mut uninst = base_opts("grok-build");
        uninst.uninstall = true;
        run_install_in(&uninst, &home, &cwd).unwrap();
        let after = std::fs::read_to_string(&grok_cfg).unwrap();
        assert!(after.contains("# grok comment"));
        assert!(after.contains("[mcp_servers.other]"));
        assert!(!after.contains("[mcp_servers.kelson]"));

        // 4. Codex project scope (.codex/config.toml) + stdio both emit tool_timeout_sec = 600.
        let mut codex_proj = base_opts("codex");
        codex_proj.project = true;
        codex_proj.transport = "stdio".to_string();
        let codex_res = run_install_in(&codex_proj, &home, &cwd).unwrap();
        let codex_cfg = cwd.join(".codex").join("config.toml");
        assert_eq!(codex_res[0].config_path, codex_cfg.display().to_string());
        let codex_body = std::fs::read_to_string(&codex_cfg).unwrap();
        assert!(codex_body.contains("command = \"/usr/local/bin/kelson\""));
        assert!(codex_body.contains("tool_timeout_sec = 600"));
    }

    #[test]
    fn env_overrides_resolve_and_detect_without_host_pollution() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let cwd = dir.path().join("proj");
        let claude_dir = dir.path().join("custom-claude");
        let codex_dir = dir.path().join("custom-codex");
        let grok_dir = dir.path().join("custom-grok");
        let agy_dir = dir.path().join("custom-agy");
        let cline_file = dir
            .path()
            .join("custom-cline")
            .join("cline_mcp_settings.json");
        for d in [&home, &cwd, &claude_dir, &codex_dir, &grok_dir, &agy_dir] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::create_dir_all(cline_file.parent().unwrap()).unwrap();
        std::fs::write(&cline_file, "{}").unwrap();

        let env = ClientEnvOverrides {
            claude_config_dir: Some(claude_dir.clone()),
            codex_home: Some(codex_dir.clone()),
            grok_home: Some(grok_dir.clone()),
            antigravity_home: Some(agy_dir.clone()),
            cline_mcp_settings_path: Some(cline_file.clone()),
            path_env: None,
        };

        assert_eq!(
            resolve_config_path_with_env(ClientKind::ClaudeCode, false, &cwd, &home, &env),
            claude_dir.join(".claude.json")
        );
        assert_eq!(
            resolve_config_path_with_env(ClientKind::Codex, false, &cwd, &home, &env),
            codex_dir.join("config.toml")
        );
        assert_eq!(
            resolve_config_path_with_env(ClientKind::GrokBuild, false, &cwd, &home, &env),
            grok_dir.join("config.toml")
        );
        assert_eq!(
            resolve_config_path_with_env(ClientKind::Antigravity, false, &cwd, &home, &env),
            agy_dir.join("mcp_config.json")
        );
        assert_eq!(
            resolve_config_path_with_env(ClientKind::Cline, false, &cwd, &home, &env),
            cline_file
        );

        // Pure resolve_config_path ignores env overrides completely.
        assert_eq!(
            resolve_config_path(ClientKind::ClaudeCode, false, &cwd, &home),
            home.join(".claude.json")
        );
        assert_eq!(
            resolve_config_path(ClientKind::Codex, false, &cwd, &home),
            home.join(".codex").join("config.toml")
        );
        assert_eq!(
            resolve_config_path(ClientKind::GrokBuild, false, &cwd, &home),
            home.join(".grok").join("config.toml")
        );
        assert_eq!(
            resolve_config_path(ClientKind::Antigravity, false, &cwd, &home),
            home.join(".gemini").join("config").join("mcp_config.json")
        );
        assert_eq!(
            resolve_config_path(ClientKind::Antigravity, true, &cwd, &home),
            cwd.join(".agents").join("mcp_config.json")
        );
        assert_eq!(
            resolve_config_path(ClientKind::Windsurf, true, &cwd, &home),
            cwd.join(".devin").join("mcp_config.json")
        );

        let detected = detect_clients_with_env(&home, &cwd, &env);
        for id in ["claude-code", "codex", "grok-build", "antigravity", "cline"] {
            let item = detected
                .iter()
                .find(|d| d.client == id)
                .unwrap_or_else(|| panic!("missing {id}"));
            assert!(item.detected, "expected {id} detected via env override");
        }
        // Unseeded client must not be falsely detected.
        assert!(
            !detected
                .iter()
                .find(|d| d.client == "grok-build-desktop")
                .unwrap()
                .detected
        );
    }

    #[test]
    fn grok_build_desktop_and_zed_stdio_schemas_match_2026_specs() {
        let gbd = build_json_entry(
            ClientKind::GrokBuildDesktop,
            TransportMode::Stdio,
            "http://127.0.0.1:8080/mcp",
            "/usr/local/bin/kelson",
            None,
            None,
            None,
        );
        assert_eq!(gbd["type"], "stdio");
        assert_eq!(gbd["command"], "/usr/local/bin/kelson");
        assert!(gbd["args"].is_array());

        let zed = build_json_entry(
            ClientKind::Zed,
            TransportMode::Stdio,
            "http://127.0.0.1:8080/mcp",
            "/usr/local/bin/kelson",
            None,
            None,
            None,
        );
        assert_eq!(zed["command"], "/usr/local/bin/kelson");
        assert!(zed["args"].is_array());
    }

    #[test]
    fn stdio_install_honors_data_dir_reports_unchanged_and_uninstall_reports_actual_transport() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let cwd = dir.path().join("proj");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&cwd).unwrap();

        let cfg = dir.path().join("claude.json");
        let custom_data = dir.path().join("custom-kelson-data");

        let mut opts = base_opts("claude-code");
        opts.transport = "stdio".to_string();
        opts.data_dir = Some(custom_data.clone());
        opts.config_path = Some(cfg.clone());

        // 1. First install writes `--data-dir <custom_data>` and reports "installed".
        let res1 = run_install_in(&opts, &home, &cwd).unwrap();
        assert_eq!(res1[0].action, "installed");
        assert_eq!(res1[0].transport, "stdio");
        let parsed: Value = serde_json::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(
            parsed["mcpServers"]["kelson"]["args"],
            json!(["--data-dir", custom_data.display().to_string(), "mcp"])
        );

        // 2. Identical second install reports "unchanged" without creating a backup.
        let res2 = run_install_in(&opts, &home, &cwd).unwrap();
        assert_eq!(res2[0].action, "unchanged");
        assert!(res2[0].backup_path.is_none());

        // 3. Uninstall removes the stdio entry and reports its actual transport ("stdio", not default "http").
        let mut uninst = base_opts("claude-code");
        uninst.config_path = Some(cfg.clone());
        uninst.uninstall = true;
        let res3 = run_install_in(&uninst, &home, &cwd).unwrap();
        assert_eq!(res3[0].action, "removed");
        assert_eq!(res3[0].transport, "stdio");

        // 4. Second uninstall reports "unchanged" with empty transport.
        let res4 = run_install_in(&uninst, &home, &cwd).unwrap();
        assert_eq!(res4[0].action, "unchanged");
        assert_eq!(res4[0].transport, "");
    }

    #[test]
    fn antigravity_mcp_and_with_skill_install_work() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let cwd = dir.path().join("proj");
        std::fs::create_dir_all(home.join(".gemini").join("antigravity")).unwrap();
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        std::fs::create_dir_all(&cwd).unwrap();

        // Seed a legacy ~/.gemini/antigravity/mcp_config.json to verify warning note on install.
        let legacy_cfg = home
            .join(".gemini")
            .join("antigravity")
            .join("mcp_config.json");
        std::fs::write(
            &legacy_cfg,
            r#"{"mcpServers":{"old":{"serverUrl":"http://old"}}}"#,
        )
        .unwrap();

        // Install Antigravity via alias `agy` (HTTP + API key env).
        let mut opts = base_opts("agy");
        opts.api_key_env = Some("KELSON_API_KEY".to_string());
        let res = run_install_in(&opts, &home, &cwd).unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].client, "antigravity");
        assert_eq!(res[0].action, "installed");
        let cfg_path = home.join(".gemini").join("config").join("mcp_config.json");
        assert_eq!(res[0].config_path, cfg_path.display().to_string());
        assert!(
            res[0]
                .warnings
                .iter()
                .any(|w| w.contains("Legacy Antigravity MCP config")),
            "expected legacy path note warning, got: {:?}",
            res[0].warnings
        );
        assert!(
            res[0]
                .warnings
                .iter()
                .any(|w| w.contains("header interpolation")),
            "expected api-key-env header interpolation warning, got: {:?}",
            res[0].warnings
        );
        let parsed: Value =
            serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(
            parsed["mcpServers"]["kelson"]["serverUrl"],
            "http://127.0.0.1:8080/mcp"
        );
        assert_eq!(parsed["mcpServers"]["kelson"]["timeoutSeconds"], 600);
        assert_eq!(
            parsed["mcpServers"]["kelson"]["headers"]["Authorization"],
            "Bearer ${KELSON_API_KEY}"
        );

        // Project-scoped install writes <cwd>/.agents/mcp_config.json and <cwd>/.devin/mcp_config.json.
        let mut proj_agy = base_opts("antigravity");
        proj_agy.project = true;
        let proj_agy_res = run_install_in(&proj_agy, &home, &cwd).unwrap();
        assert_eq!(
            proj_agy_res[0].config_path,
            cwd.join(".agents")
                .join("mcp_config.json")
                .display()
                .to_string()
        );
        assert!(cwd.join(".agents").join("mcp_config.json").is_file());

        let mut proj_devin = base_opts("devin");
        proj_devin.project = true;
        let proj_devin_res = run_install_in(&proj_devin, &home, &cwd).unwrap();
        assert_eq!(
            proj_devin_res[0].config_path,
            cwd.join(".devin")
                .join("mcp_config.json")
                .display()
                .to_string()
        );
        assert!(cwd.join(".devin").join("mcp_config.json").is_file());

        // Install skills for `all` -> writes both ~/.claude/skills/kelson/SKILL.md and ~/.agents/skills/kelson/SKILL.md (deduped).
        let env = ClientEnvOverrides::default();
        let sk1 =
            install_skills_in_with_env("all", false, false, false, &home, &cwd, &env).unwrap();
        assert_eq!(sk1.len(), 2);
        let claude_skill = home
            .join(".claude")
            .join("skills")
            .join("kelson")
            .join("SKILL.md");
        let agents_skill = home
            .join(".agents")
            .join("skills")
            .join("kelson")
            .join("SKILL.md");
        assert_eq!(
            std::fs::read_to_string(&claude_skill).unwrap(),
            EMBEDDED_SKILL_MD
        );
        assert_eq!(
            std::fs::read_to_string(&agents_skill).unwrap(),
            EMBEDDED_SKILL_MD
        );

        // Second run is idempotent ("unchanged").
        let sk2 =
            install_skills_in_with_env("all", false, false, false, &home, &cwd, &env).unwrap();
        assert!(sk2.iter().all(|s| s.action == "unchanged"));

        // Detection now reports kelson_configured + skill_installed on Antigravity.
        let detected = detect_clients_with_env(&home, &cwd, &env);
        let agy_det = detected
            .iter()
            .find(|d| d.client == "antigravity")
            .expect("antigravity detected");
        assert!(agy_det.detected);
        assert!(agy_det.kelson_configured);
        assert!(agy_det.skill_installed);

        // Project-local skill install writes `.claude/skills/kelson/SKILL.md` and `.agents/skills/kelson/SKILL.md`.
        let sk_proj =
            install_skills_in_with_env("all", true, false, false, &home, &cwd, &env).unwrap();
        assert_eq!(sk_proj.len(), 2);
        assert!(cwd.join(".claude/skills/kelson/SKILL.md").is_file());
        assert!(cwd.join(".agents/skills/kelson/SKILL.md").is_file());

        // Uninstall removes project-local skill files cleanly.
        let sk_rm =
            install_skills_in_with_env("all", true, false, true, &home, &cwd, &env).unwrap();
        assert!(sk_rm.iter().all(|s| s.action == "removed"));
        assert!(!cwd.join(".claude/skills/kelson/SKILL.md").exists());
        assert!(!cwd.join(".agents/skills/kelson/SKILL.md").exists());
    }

    #[test]
    fn path_detection_finds_cli_clients_without_config_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let cwd = dir.path().join("proj");
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();

        for name in ["claude", "codex", "grok", "gemini", "agy", "code", "zed"] {
            let bin_path = bin_dir.join(name);
            std::fs::write(&bin_path, "#!/bin/sh\nexit 0\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
            }
        }

        let env = ClientEnvOverrides {
            path_env: Some(OsString::from(bin_dir.as_os_str())),
            ..Default::default()
        };

        let detected = detect_clients_with_env(&home, &cwd, &env);
        for expected in [
            "claude-code",
            "codex",
            "grok-build",
            "gemini-cli",
            "antigravity",
            "vscode",
            "zed",
        ] {
            let item = detected
                .iter()
                .find(|d| d.client == expected)
                .unwrap_or_else(|| panic!("missing client {expected}"));
            assert!(
                item.detected,
                "expected {expected} detected via executable on PATH"
            );
        }
        // Clients without PATH stubs or config dirs remain undetected.
        for undetected in ["grok-build-desktop", "claude-desktop", "windsurf", "cline"] {
            let item = detected
                .iter()
                .find(|d| d.client == undetected)
                .unwrap_or_else(|| panic!("missing client {undetected}"));
            assert!(
                !item.detected,
                "expected {undetected} not detected with empty home and no PATH stub"
            );
        }

        // `kelson mcp install all` installs configs for all PATH-detected clients.
        let opts = base_opts("all");
        let outcomes = run_install_in_with_env(&opts, &home, &cwd, &env).unwrap();
        assert_eq!(outcomes.len(), 7);
        assert!(outcomes.iter().all(|o| o.action == "installed"));
    }

    #[test]
    fn install_all_with_skill_writes_shared_agents_skill_when_zero_clients_detected() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("fresh-home");
        let cwd = dir.path().join("fresh-proj");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&cwd).unwrap();

        let env = ClientEnvOverrides::default();

        // Confirm zero clients are detected on a fresh machine.
        let detected = detect_clients_with_env(&home, &cwd, &env);
        assert!(detected.iter().all(|d| !d.detected));

        // `kelson mcp install all --with-skill` still installs ~/.agents/skills/kelson/SKILL.md.
        let sk1 =
            install_skills_in_with_env("all", false, false, false, &home, &cwd, &env).unwrap();
        assert_eq!(sk1.len(), 1);
        assert_eq!(sk1[0].action, "installed");
        let shared_skill = home
            .join(".agents")
            .join("skills")
            .join("kelson")
            .join("SKILL.md");
        assert_eq!(sk1[0].path, shared_skill.display().to_string());
        assert_eq!(
            std::fs::read_to_string(&shared_skill).unwrap(),
            EMBEDDED_SKILL_MD
        );

        // Second run is idempotent.
        let sk2 =
            install_skills_in_with_env("all", false, false, false, &home, &cwd, &env).unwrap();
        assert_eq!(sk2.len(), 1);
        assert_eq!(sk2[0].action, "unchanged");

        // Uninstall removes the fallback skill cleanly.
        let sk_rm =
            install_skills_in_with_env("all", false, false, true, &home, &cwd, &env).unwrap();
        assert_eq!(sk_rm.len(), 1);
        assert_eq!(sk_rm[0].action, "removed");
        assert!(!shared_skill.exists());

        // Project-scoped fallback writes <cwd>/.agents/skills/kelson/SKILL.md.
        let sk_proj =
            install_skills_in_with_env("all", true, false, false, &home, &cwd, &env).unwrap();
        assert_eq!(sk_proj.len(), 1);
        assert_eq!(sk_proj[0].action, "installed");
        assert!(cwd.join(".agents/skills/kelson/SKILL.md").is_file());
    }

    #[test]
    fn install_honors_explicit_data_dir_daemon_json() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let cwd = dir.path().join("proj");
        let alt_data_dir = dir.path().join("alt-daemon-data");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(&alt_data_dir).unwrap();

        let daemon_state = crate::cli_dx::DaemonState {
            pid: std::process::id(),
            addr: "127.0.0.1:19456".to_string(),
            url: "http://127.0.0.1:19456".to_string(),
            mcp_url: "http://127.0.0.1:19456/mcp".to_string(),
            openapi_url: "http://127.0.0.1:19456/openapi.json".to_string(),
            data_dir: alt_data_dir.clone(),
            log_path: alt_data_dir.join("daemon.log"),
            compute_backend: "local".to_string(),
            docker_image: None,
            auth_enabled: true,
            started_at: "2026-12-31T00:00:00Z".to_string(),
        };
        std::fs::write(
            alt_data_dir.join("daemon.json"),
            serde_json::to_string_pretty(&daemon_state).unwrap(),
        )
        .unwrap();

        assert_eq!(
            default_mcp_url_for(Some(&alt_data_dir)),
            "http://127.0.0.1:19456/mcp"
        );

        let mut opts = base_opts("claude-code");
        opts.url = None;
        opts.api_key_env = None;
        opts.data_dir = Some(alt_data_dir.clone());

        let env = ClientEnvOverrides::default();
        let outcomes = run_install_in_with_env(&opts, &home, &cwd, &env).unwrap();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].action, "installed");
        assert_eq!(outcomes[0].transport, "http");

        let cfg: Value =
            serde_json::from_str(&std::fs::read_to_string(&outcomes[0].config_path).unwrap())
                .unwrap();
        assert_eq!(
            cfg["mcpServers"]["kelson"]["url"], "http://127.0.0.1:19456/mcp",
            "mcp install must use mcp_url from <alt>/daemon.json"
        );
        assert!(
            outcomes[0]
                .warnings
                .iter()
                .any(|w| w.contains("Bearer auth enabled")),
            "mcp install must read auth_enabled from <alt>/daemon.json; warnings={:?}",
            outcomes[0].warnings
        );
    }
}
