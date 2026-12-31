//! Kelson Zero-Ceremony 5 Golden CLI Verbs & Offline Receipt Verification:
//! - `kelson run [--net ...] [--secret ENV@host]... [--image ...] [--branch ...] [--keep] -- <cmd...>`
//! - `kelson fork -n <count> [--net ...] [--secret ...] [--image ...] -- <cmd...>`
//! - `kelson diff [<branch|receipt>] [--against <ref>] [--stat]`
//! - `kelson apply [<branch|receipt>] [--dry-run] [--patch]`
//! - `kelson rollback [<rev|receipt>]`
//! - `kelson receipt verify <id|path> [--json] [--public-key <b64>]`
//!
//! Repo state is stored strictly outside the user's repository at
//! `~/.cache/kelson/repos/<blake3-canonical-cwd>.json` (honoring `KELSON_CACHE_DIR`
//! and `XDG_CACHE_HOME`), keeping working trees 100% clean (zero `.kelson.json`).

use crate::cli_dx::{
    self, LocalEntryKind, TermStyle, effective_api_key_for_url, format_http_status_error,
    format_reqwest_error, local_app_config, resolve_daemon_url, resolve_data_dir,
    sanitize_sync_rel_path, scan_local_project, symlink_stays_inside_root, urlencode_component,
};
use crate::extensions::AppExtensions;
use crate::mcp_install;
use crate::receipt::{
    ExecutionReceiptV1, RECEIPT_ID_HEADER, RECEIPT_SIGNING_KEY_FILENAME, RECEIPTS_SUBDIR,
    ReceiptStore, ReceiptVerifyReport, SignedExecutionReceipt, blake3_hex, validate_receipt_id,
    verify_signed_receipt, verify_signed_receipt_with_key,
};
use crate::state::{AppConfig, AppState};
use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::{DateTime, Datelike, Duration as ChronoDuration, Timelike, Utc};
use kelson_api_types::{BatchOp, ComputeExecRequest, ComputeExecResponse, FsBatchRequest};
use kelson_compute::egress_proxy::{
    rustls,
    rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
use kelson_compute::{
    BodyInspectionMode, EgressDeny, EgressHttpHeaders, EgressHttpRequest, EgressRequestHook,
    ExecCommand, ExecSpec, ExecStatus, ExecStream,
};
use kelson_core::{
    BranchName, ComputeSpec, KelsonError, NetworkMode, Provenance, SubtreeClass, SubtreePolicy,
    VersionId, WorkspaceId,
};
use kelson_fs::{FileTree, subtree_policy_from_prefixes};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

const REPO_CACHE_SCHEMA_VERSION: u32 = 1;
const MAX_RUN_HISTORY: usize = 64;
const MAX_SYNC_BATCH_JSON_BYTES: usize = 16 * 1024 * 1024;
const CLI_MITM_LEAF_CACHE_CAP: usize = 64;
const DEFAULT_SCRATCH_PREFIXES: &[&str] = &[
    "node_modules/",
    "target/",
    ".venv/",
    ".next/",
    "__pycache__/",
    ".cargo/",
    ".pytest_cache/",
    ".mypy_cache/",
];

// ---------------------------------------------------------------------------
// Public CLI Option Structs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub dir: Option<PathBuf>,
    pub net: Vec<String>,
    pub secrets: Vec<String>,
    pub image: Option<String>,
    pub branch: Option<String>,
    pub keep: bool,
    pub url: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub api_key: Option<String>,
    pub command: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ForkOptions {
    pub dir: Option<PathBuf>,
    pub count: usize,
    pub net: Vec<String>,
    pub secrets: Vec<String>,
    pub image: Option<String>,
    pub prefix: Option<String>,
    pub json: bool,
    pub url: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub api_key: Option<String>,
    pub command: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct FastDiffOptions {
    pub dir: Option<PathBuf>,
    pub target: Option<String>,
    pub against: Option<String>,
    pub stat: bool,
    pub url: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub api_key: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ApplyOptions {
    pub dir: Option<PathBuf>,
    pub target: Option<String>,
    pub dry_run: bool,
    pub patch: bool,
    pub url: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub api_key: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RollbackOptions {
    pub dir: Option<PathBuf>,
    pub target: Option<String>,
    pub branch: Option<String>,
    pub url: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub api_key: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ReceiptVerifyOptions {
    pub target: String,
    pub public_key_b64: Option<String>,
    pub json: bool,
    pub url: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub api_key: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ReceiptListOptions {
    pub limit: usize,
    pub json: bool,
    pub url: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub api_key: Option<String>,
}

// ---------------------------------------------------------------------------
// Out-of-Repo Cache State (`~/.cache/kelson/repos/<blake3-cwd>.json`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoRunRecord {
    pub branch: String,
    pub base_commit_id: String,
    pub post_commit_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<String>,
    pub exit_code: i32,
    pub added: usize,
    pub modified: usize,
    pub deleted: usize,
    #[serde(default)]
    pub changed_files: Vec<String>,
    #[serde(default)]
    pub kept: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyBackupRecord {
    pub previous_base_commit_id: String,
    pub new_base_commit_id: String,
    pub applied_branch: String,
    pub touched_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_branch_base: Option<String>,
    pub applied_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoCacheState {
    pub schema_version: u32,
    pub repo_root: PathBuf,
    pub repo_hash: String,
    pub workspace_id: String,
    pub base_branch: String,
    pub base_commit_id: String,
    #[serde(default)]
    pub base_file_hashes: BTreeMap<String, String>,
    #[serde(default)]
    pub branch_bases: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_run_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_receipt_id: Option<String>,
    #[serde(default)]
    pub run_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_apply: Option<ApplyBackupRecord>,
    #[serde(default)]
    pub runs: Vec<RepoRunRecord>,
    pub updated_at: String,
}

/// Resolves the out-of-repo cache directory (`~/.cache/kelson/repos`, honoring
/// `KELSON_CACHE_DIR` and `XDG_CACHE_HOME`).
pub fn repo_cache_dir() -> Result<PathBuf> {
    if let Some(custom) = std::env::var_os("KELSON_CACHE_DIR").filter(|v| !v.is_empty()) {
        return Ok(cli_dx::expand_tilde(&PathBuf::from(custom)).join("repos"));
    }
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        return Ok(cli_dx::expand_tilde(&PathBuf::from(xdg))
            .join("kelson")
            .join("repos"));
    }
    let home = mcp_install::user_home_dir().context("cannot resolve home directory")?;
    Ok(home.join(".cache").join("kelson").join("repos"))
}

/// Computes the canonical repository root (walking up to an existing cached parent or
/// `.git` root so `kelson diff`/`apply`/`rollback` work seamlessly from subdirectories),
/// along with its BLAKE3 digest and cache file path.
pub fn repo_cache_path_for_dir(dir: &Path) -> Result<(PathBuf, String, PathBuf)> {
    let canonical = std::fs::canonicalize(dir)
        .with_context(|| format!("directory does not exist: {}", dir.display()))?;
    if !canonical.is_dir() {
        bail!("path is not a directory: {}", canonical.display());
    }
    let cache_dir = repo_cache_dir()?;

    // 1. Prefer the nearest ancestor (including `canonical` itself) that already has a repo cache.
    for ancestor in canonical.ancestors() {
        let hash = blake3_hex(ancestor.to_string_lossy().as_bytes());
        let path = cache_dir.join(format!("{hash}.json"));
        if path.is_file() {
            return Ok((ancestor.to_path_buf(), hash, path));
        }
    }

    // 2. Otherwise walk up to the nearest git repository root (`.git` dir or worktree file).
    for ancestor in canonical.ancestors() {
        if ancestor.join(".git").exists() {
            let hash = blake3_hex(ancestor.to_string_lossy().as_bytes());
            let path = cache_dir.join(format!("{hash}.json"));
            return Ok((ancestor.to_path_buf(), hash, path));
        }
    }

    // 3. Fallback to canonical directory itself.
    let hash = blake3_hex(canonical.to_string_lossy().as_bytes());
    let path = cache_dir.join(format!("{hash}.json"));
    Ok((canonical, hash, path))
}

/// Loads an existing out-of-repo cache state for `dir`, if one exists.
pub fn load_repo_cache(dir: &Path) -> Result<Option<RepoCacheState>> {
    let (_, _, path) = repo_cache_path_for_dir(dir)?;
    if !path.is_file() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("failed reading repo cache {}", path.display()))?;
    let state: RepoCacheState = serde_json::from_str(&raw)
        .with_context(|| format!("failed parsing repo cache {}", path.display()))?;
    Ok(Some(state))
}

fn save_repo_cache(path: &Path, state: &RepoCacheState) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("json.tmp.{}", Uuid::now_v7().simple()));
    let encoded = serde_json::to_vec_pretty(state)?;
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&encoded)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Returns `true` when `dir` (or an ancestor git/cached root) has an out-of-repo workspace cache file.
pub fn has_repo_cache(dir: &Path) -> bool {
    repo_cache_path_for_dir(dir)
        .map(|(_, _, path)| path.is_file())
        .unwrap_or(false)
}

/// Returns `true` when the repo cache for `dir` records a branch matching `candidate`.
pub fn repo_cache_has_branch(dir: &Path, candidate: &str) -> bool {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(Some(cache)) = load_repo_cache(dir) else {
        return false;
    };
    cache.base_branch == trimmed
        || cache.branch_bases.contains_key(trimmed)
        || cache.latest_run_branch.as_deref() == Some(trimmed)
        || cache.runs.iter().any(|r| r.branch == trimmed)
}

// ---------------------------------------------------------------------------
// Network & Zero-Secret `--secret ENV@host` Parsing + Host Egress MITM CA & DLP
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SecretBindingSpec {
    pub env_var: String,
    pub host: String,
    pub placeholder: String,
    real_value: String,
}

impl std::fmt::Display for SecretBindingSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}@{} (placeholder={})",
            self.env_var, self.host, self.placeholder
        )
    }
}

/// Parses `--secret ENV@host` specifications, reading real values from host env
/// and generating cryptographic placeholders (`kelson_ph_...`) for sandbox injection.
pub fn parse_secret_bindings(raw_specs: &[String]) -> Result<Vec<SecretBindingSpec>> {
    parse_secret_bindings_with(raw_specs, |name| std::env::var(name))
}

fn parse_secret_bindings_with<F>(
    raw_specs: &[String],
    mut env_lookup: F,
) -> Result<Vec<SecretBindingSpec>>
where
    F: FnMut(&str) -> std::result::Result<String, std::env::VarError>,
{
    let mut out = Vec::with_capacity(raw_specs.len());
    for raw in raw_specs {
        let trimmed = raw.trim();
        let Some((env_part, host_part)) = trimmed.split_once('@') else {
            bail!(
                "invalid --secret '{trimmed}': expected ENV@host (e.g. OPENAI_API_KEY@api.openai.com)"
            );
        };
        let env_var = env_part.trim();
        let host = host_part.trim().to_ascii_lowercase();
        if env_var.is_empty()
            || !env_var
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || env_var.as_bytes()[0].is_ascii_digit()
        {
            bail!("invalid secret env var name '{env_var}' in --secret '{trimmed}'");
        }
        if host.is_empty() || host.contains('/') || host.contains(char::is_whitespace) {
            bail!("invalid secret target host '{host}' in --secret '{trimmed}'");
        }
        let real_value = env_lookup(env_var).with_context(|| {
            format!("secret env var '{env_var}' required by --secret '{trimmed}' is not set in host environment")
        })?;
        if real_value.is_empty() {
            bail!("secret env var '{env_var}' is empty");
        }
        if real_value.contains(['\r', '\n']) {
            bail!("secret env var '{env_var}' must not contain CR/LF newline characters");
        }
        // Cryptographic non-reversible placeholder unique to this invocation.
        let nonce = Uuid::new_v4();
        let digest = blake3_hex(format!("{env_var}:{host}:{nonce}").as_bytes());
        let placeholder = format!("kelson_ph_{}", &digest[..24]);
        out.push(SecretBindingSpec {
            env_var: env_var.to_string(),
            host,
            placeholder,
            real_value,
        });
    }
    Ok(out)
}

/// Parses `--net` flags (`none`, `full`, `allow:host1,host2`) merged with secret hosts.
pub fn parse_network_flags(
    net_flags: &[String],
    secrets: &[SecretBindingSpec],
) -> Result<(NetworkMode, Vec<String>)> {
    let mut mode = NetworkMode::None;
    let mut hosts: BTreeSet<String> = BTreeSet::new();
    for raw in net_flags {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed
            .strip_prefix("allow:")
            .or_else(|| trimmed.strip_prefix("allowlist:"))
        {
            let mut any = false;
            for item in rest.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                hosts.insert(item.to_ascii_lowercase());
                any = true;
            }
            if !any {
                bail!("--net '{trimmed}' must list at least one allowed domain");
            }
            mode = NetworkMode::EgressAllowlist;
        } else if trimmed.eq_ignore_ascii_case("none") || trimmed.eq_ignore_ascii_case("offline") {
            if !hosts.is_empty() {
                bail!("cannot combine --net none with --net allow:...");
            }
            mode = NetworkMode::None;
        } else if trimmed.eq_ignore_ascii_case("full") || trimmed.eq_ignore_ascii_case("all") {
            mode = NetworkMode::Full;
        } else {
            bail!(
                "invalid --net value '{trimmed}' (expected 'none', 'full', or 'allow:host1,host2')"
            );
        }
    }
    for s in secrets {
        hosts.insert(s.host.clone());
        if matches!(mode, NetworkMode::None) {
            mode = NetworkMode::EgressAllowlist;
        }
    }
    Ok((mode, hosts.into_iter().collect()))
}

/// Returns `true` when the user explicitly requested network isolation (`--net none` or
/// `--net allow:...`) that cannot be silently ignored on an unsandboxed `local` backend.
fn explicit_net_isolation_requested(net_flags: &[String], resolved: &NetworkMode) -> bool {
    let has_explicit_net = net_flags.iter().any(|s| !s.trim().is_empty());
    matches!(resolved, NetworkMode::EgressAllowlist)
        || (has_explicit_net && matches!(resolved, NetworkMode::None))
}

// --- Pure-Rust RFC 5280 ECDSA P-256 Ephemeral MITM CA (zero external cert crates) ---

const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_ORGANIZATION_NAME: &[u8] = &[0x55, 0x04, 0x0a];
const OID_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(len + 6);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_set(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x31, &body)
}

fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_bytes)
}

fn der_bool(val: bool) -> Vec<u8> {
    der_tlv(0x01, &[if val { 0xff } else { 0x00 }])
}

fn der_integer_u64(val: u64) -> Vec<u8> {
    if val == 0 {
        return der_tlv(0x02, &[0x00]);
    }
    let be = val.to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    let slice = &be[first..];
    if slice[0] & 0x80 != 0 {
        let mut v = Vec::with_capacity(slice.len() + 1);
        v.push(0x00);
        v.extend_from_slice(slice);
        der_tlv(0x02, &v)
    } else {
        der_tlv(0x02, slice)
    }
}

fn der_positive_serial(rng: &SystemRandom) -> kelson_core::Result<Vec<u8>> {
    let mut raw = [0u8; 16];
    rng.fill(&mut raw)
        .map_err(|_| KelsonError::Internal("CSPRNG failed generating X.509 serial".into()))?;
    raw[0] = (raw[0] & 0x7f) | 0x01;
    Ok(der_tlv(0x02, &raw))
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

fn der_octet_string(b: &[u8]) -> Vec<u8> {
    der_tlv(0x04, b)
}

fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_explicit(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xa0 | tag_num, inner)
}

fn der_time(dt: DateTime<Utc>) -> Vec<u8> {
    let year = dt.year();
    if (1950..2050).contains(&year) {
        let s = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        der_tlv(0x17, s.as_bytes())
    } else {
        let s = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            year,
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        der_tlv(0x18, s.as_bytes())
    }
}

fn der_name(org: &str, cn: &str) -> Vec<u8> {
    let rdn_o = der_set(&[&der_seq(&[
        &der_oid(OID_ORGANIZATION_NAME),
        &der_utf8_string(org),
    ])]);
    let rdn_cn = der_set(&[&der_seq(&[&der_oid(OID_COMMON_NAME), &der_utf8_string(cn)])]);
    der_seq(&[&rdn_o, &rdn_cn])
}

fn der_ecdsa_sha256_alg_id() -> Vec<u8> {
    der_seq(&[&der_oid(OID_ECDSA_WITH_SHA256)])
}

fn der_p256_spki(uncompressed_pub: &[u8]) -> Vec<u8> {
    let alg = der_seq(&[&der_oid(OID_ID_EC_PUBLIC_KEY), &der_oid(OID_PRIME256V1)]);
    let bits = der_bit_string(0, uncompressed_pub);
    der_seq(&[&alg, &bits])
}

fn der_extension(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let oid_der = der_oid(oid);
    let val_oct = der_octet_string(value_der);
    if critical {
        let crit = der_bool(true);
        der_seq(&[&oid_der, &crit, &val_oct])
    } else {
        der_seq(&[&oid_der, &val_oct])
    }
}

fn der_to_pem(label: &str, der: &[u8]) -> String {
    let b64 = BASE64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn sign_x509_cert(
    tbs_der: &[u8],
    issuer_kp: &EcdsaKeyPair,
    rng: &SystemRandom,
) -> kelson_core::Result<Vec<u8>> {
    let sig = issuer_kp
        .sign(rng, tbs_der)
        .map_err(|_| KelsonError::Internal("ECDSA P-256 certificate signing failed".into()))?;
    let sig_alg = der_ecdsa_sha256_alg_id();
    let sig_bits = der_bit_string(0, sig.as_ref());
    Ok(der_seq(&[tbs_der, &sig_alg, &sig_bits]))
}

enum ValidatedLeafHost {
    Ip(IpAddr, String),
    Dns(String),
}

impl ValidatedLeafHost {
    fn canonical(&self) -> &str {
        match self {
            Self::Ip(_, s) | Self::Dns(s) => s.as_str(),
        }
    }
}

fn validate_mitm_leaf_host(raw: &str) -> kelson_core::Result<ValidatedLeafHost> {
    if raw.is_empty() || !raw.is_ascii() || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid TLS leaf host '{raw}'"
        )));
    }
    if raw.starts_with('[') || raw.ends_with(']') {
        let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            return Err(KelsonError::InvalidArgument(format!(
                "invalid TLS leaf host '{raw}': mismatched IPv6 brackets"
            )));
        };
        let ip: std::net::Ipv6Addr = inner.parse().map_err(|_| {
            KelsonError::InvalidArgument(format!(
                "invalid TLS leaf host '{raw}': invalid IPv6 literal"
            ))
        })?;
        return Ok(ValidatedLeafHost::Ip(IpAddr::V6(ip), ip.to_string()));
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(ValidatedLeafHost::Ip(ip, ip.to_string()));
    }
    let candidate = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
    if candidate.is_empty() || candidate.contains('*') || candidate.len() > 64 {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid TLS leaf host '{raw}'"
        )));
    }
    let labels: Vec<&str> = candidate.split('.').collect();
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(KelsonError::InvalidArgument(format!(
                "invalid TLS leaf host '{raw}': bad DNS label '{label}'"
            )));
        }
    }
    if labels.len() >= 2
        && labels
            .last()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid TLS leaf host '{raw}': numeric TLD rejected"
        )));
    }
    Ok(ValidatedLeafHost::Dns(candidate))
}

type LeafCertCache = (HashMap<String, Arc<rustls::ServerConfig>>, VecDeque<String>);

struct CliEphemeralMitmCa {
    ca_keypair: EcdsaKeyPair,
    ca_subject_der: Vec<u8>,
    ca_ski: [u8; 20],
    ca_cert_der: CertificateDer<'static>,
    ca_cert_pem: String,
    rng: SystemRandom,
    cache: Mutex<LeafCertCache>,
}

impl CliEphemeralMitmCa {
    fn generate() -> kelson_core::Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| KelsonError::Internal("ECDSA P-256 ephemeral CA keygen failed".into()))?;
        let ca_keypair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
            .map_err(|_| {
                KelsonError::Internal("ECDSA P-256 ephemeral CA key parse failed".into())
            })?;

        let ca_pub = ca_keypair.public_key().as_ref();
        let ski_hash = digest(&SHA256, ca_pub);
        let mut ca_ski = [0u8; 20];
        ca_ski.copy_from_slice(&ski_hash.as_ref()[..20]);

        let now = Utc::now();
        let not_before = now - ChronoDuration::minutes(5);
        let not_after = now + ChronoDuration::hours(24);

        let version = der_explicit(0, &der_integer_u64(2));
        let serial = der_positive_serial(&rng)?;
        let sig_alg = der_ecdsa_sha256_alg_id();
        let ca_subject_der = der_name("Kelson CLI", "Kelson CLI Ephemeral Egress CA");
        let validity = der_seq(&[&der_time(not_before), &der_time(not_after)]);
        let spki = der_p256_spki(ca_pub);

        let bc_val = der_seq(&[&der_bool(true), &der_integer_u64(0)]);
        let ext_bc = der_extension(OID_BASIC_CONSTRAINTS, true, &bc_val);
        let ku_val = der_bit_string(1, &[0x06]); // keyCertSign | cRLSign
        let ext_ku = der_extension(OID_KEY_USAGE, true, &ku_val);
        let ski_val = der_octet_string(&ca_ski);
        let ext_ski = der_extension(OID_SUBJECT_KEY_ID, false, &ski_val);
        let extensions = der_explicit(3, &der_seq(&[&ext_bc, &ext_ku, &ext_ski]));

        let tbs_der = der_seq(&[
            &version,
            &serial,
            &sig_alg,
            &ca_subject_der,
            &validity,
            &ca_subject_der,
            &spki,
            &extensions,
        ]);
        let cert_der = sign_x509_cert(&tbs_der, &ca_keypair, &rng)?;
        let ca_cert_pem = der_to_pem("CERTIFICATE", &cert_der);

        Ok(Self {
            ca_keypair,
            ca_subject_der,
            ca_ski,
            ca_cert_der: CertificateDer::from(cert_der),
            ca_cert_pem,
            rng,
            cache: Mutex::new((HashMap::new(), VecDeque::new())),
        })
    }

    fn ca_cert_pem(&self) -> String {
        self.ca_cert_pem.clone()
    }

    fn server_config_for_host(&self, host: &str) -> kelson_core::Result<Arc<rustls::ServerConfig>> {
        let validated = validate_mitm_leaf_host(host)?;
        let cache_key = validated.canonical().to_string();
        if let Ok(guard) = self.cache.lock()
            && let Some(hit) = guard.0.get(&cache_key)
        {
            return Ok(Arc::clone(hit));
        }

        let leaf_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &self.rng)
                .map_err(|_| KelsonError::Internal("ECDSA P-256 leaf keygen failed".into()))?;
        let leaf_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, leaf_pkcs8.as_ref())
                .map_err(|_| KelsonError::Internal("ECDSA P-256 leaf key parse failed".into()))?;

        let now = Utc::now();
        let not_before = now - ChronoDuration::minutes(5);
        let not_after = now + ChronoDuration::hours(24);

        let version = der_explicit(0, &der_integer_u64(2));
        let serial = der_positive_serial(&self.rng)?;
        let sig_alg = der_ecdsa_sha256_alg_id();
        let validity = der_seq(&[&der_time(not_before), &der_time(not_after)]);
        let subject_der = der_name("Kelson CLI Egress", validated.canonical());
        let spki = der_p256_spki(leaf_kp.public_key().as_ref());

        let bc_val = der_seq(&[]);
        let ext_bc = der_extension(OID_BASIC_CONSTRAINTS, true, &bc_val);
        let ku_val = der_bit_string(7, &[0x80]); // digitalSignature
        let ext_ku = der_extension(OID_KEY_USAGE, true, &ku_val);
        let eku_val = der_seq(&[&der_oid(OID_SERVER_AUTH)]);
        let ext_eku = der_extension(OID_EXT_KEY_USAGE, false, &eku_val);

        let san_entry = match &validated {
            ValidatedLeafHost::Ip(IpAddr::V4(v4), _) => der_tlv(0x87, &v4.octets()),
            ValidatedLeafHost::Ip(IpAddr::V6(v6), _) => der_tlv(0x87, &v6.octets()),
            ValidatedLeafHost::Dns(dns) => der_tlv(0x82, dns.as_bytes()),
        };
        let san_val = der_seq(&[&san_entry]);
        let ext_san = der_extension(OID_SUBJECT_ALT_NAME, false, &san_val);

        let aki_key_id = der_tlv(0x80, &self.ca_ski);
        let aki_val = der_seq(&[&aki_key_id]);
        let ext_aki = der_extension(OID_AUTHORITY_KEY_ID, false, &aki_val);

        let extensions = der_explicit(
            3,
            &der_seq(&[&ext_bc, &ext_ku, &ext_eku, &ext_san, &ext_aki]),
        );

        let tbs_der = der_seq(&[
            &version,
            &serial,
            &sig_alg,
            &self.ca_subject_der,
            &validity,
            &subject_der,
            &spki,
            &extensions,
        ]);
        let leaf_cert =
            CertificateDer::from(sign_x509_cert(&tbs_der, &self.ca_keypair, &self.rng)?);
        let leaf_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_pkcs8.as_ref().to_vec()));

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| KelsonError::Internal(format!("rustls ServerConfig versions: {e}")))?
            .with_no_client_auth()
            .with_single_cert(vec![leaf_cert, self.ca_cert_der.clone()], leaf_key)
            .map_err(|e| KelsonError::Internal(format!("rustls ServerConfig cert chain: {e}")))?;
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let arc_cfg = Arc::new(server_cfg);

        if let Ok(mut guard) = self.cache.lock() {
            if !guard.0.contains_key(&cache_key) {
                while guard.0.len() >= CLI_MITM_LEAF_CACHE_CAP {
                    if let Some(oldest) = guard.1.pop_front() {
                        guard.0.remove(&oldest);
                    } else {
                        break;
                    }
                }
                guard.1.push_back(cache_key.clone());
            }
            guard.0.insert(cache_key, Arc::clone(&arc_cfg));
        }

        Ok(arc_cfg)
    }
}

/// Pure-Rust host-side zero-secret egress hook for embedded `kelson run`/`kelson fork`
/// with `--secret ENV@host`: generates an ephemeral per-run ECDSA P-256 MITM CA so HTTPS
/// `CONNECT` requests inject real secrets ONLY on matching host headers, upgrades plain-HTTP
/// injected requests to verified TLS (`upgrade_tls = true`), and blocks prompt-injected
/// exfiltration to unauthorized destinations with streaming DLP.
pub struct CliSecretEgressHook {
    bindings: Vec<SecretBindingSpec>,
    mitm_ca: Option<std::result::Result<CliEphemeralMitmCa, String>>,
    blocked_count: AtomicU64,
    injected_count: AtomicU64,
}

impl CliSecretEgressHook {
    pub fn new(bindings: Vec<SecretBindingSpec>) -> Self {
        let mitm_ca = (!bindings.is_empty())
            .then(|| CliEphemeralMitmCa::generate().map_err(|e| e.to_string()));
        Self {
            bindings,
            mitm_ca,
            blocked_count: AtomicU64::new(0),
            injected_count: AtomicU64::new(0),
        }
    }

    pub fn blocked_count(&self) -> u64 {
        self.blocked_count.load(Ordering::Relaxed)
    }

    pub fn injected_count(&self) -> u64 {
        self.injected_count.load(Ordering::Relaxed)
    }

    pub fn audit_root(&self) -> Option<String> {
        if self.bindings.is_empty() {
            return None;
        }
        let summary = serde_json::json!({
            "bindings": self.bindings.iter().map(|b| (&b.env_var, &b.host)).collect::<Vec<_>>(),
            "injected_count": self.injected_count.load(Ordering::Relaxed),
            "blocked_count": self.blocked_count(),
        });
        Some(blake3_hex(summary.to_string().as_bytes()))
    }
}

impl EgressRequestHook for CliSecretEgressHook {
    fn on_http_request(
        &self,
        _context: Option<&str>,
        req: &mut EgressHttpRequest,
    ) -> kelson_core::Result<()> {
        let host_lower = req.target_host.to_ascii_lowercase();
        for b in &self.bindings {
            if host_lower == b.host {
                let mut swapped = false;
                for (_, v) in &mut req.headers {
                    if v.contains(&b.placeholder) {
                        *v = v.replace(&b.placeholder, &b.real_value);
                        swapped = true;
                    }
                }
                if swapped {
                    // Never send injected real secrets over cleartext port 80.
                    req.upgrade_tls = true;
                    self.injected_count.fetch_add(1, Ordering::Relaxed);
                }
            } else {
                let ph_lower = b.placeholder.to_ascii_lowercase();
                let in_method = req.method.to_ascii_lowercase().contains(&ph_lower);
                let in_target = req.request_target.contains(&b.placeholder);
                let in_hdr = req.headers.iter().any(|(k, v)| {
                    k.to_ascii_lowercase().contains(&ph_lower) || v.contains(&b.placeholder)
                });
                let in_body = req
                    .body
                    .windows(b.placeholder.len())
                    .any(|w| w == b.placeholder.as_bytes());
                if in_method || in_target || in_hdr || in_body {
                    self.blocked_count.fetch_add(1, Ordering::Relaxed);
                    return Err(KelsonError::ApprovalRequired(format!(
                        "DLP blocked exfiltration of secret {} to unauthorized host '{}'",
                        b.env_var, req.target_host
                    )));
                }
            }
        }
        Ok(())
    }

    fn on_http_headers(
        &self,
        _context: Option<&str>,
        req: &mut EgressHttpHeaders,
    ) -> std::result::Result<BodyInspectionMode, EgressDeny> {
        let host_lower = req.host.to_ascii_lowercase();
        let mut blocked_needles = Vec::new();
        for b in &self.bindings {
            if host_lower == b.host {
                let mut swapped = false;
                for (_, v) in &mut req.headers {
                    if v.contains(&b.placeholder) {
                        *v = v.replace(&b.placeholder, &b.real_value);
                        swapped = true;
                    }
                }
                if swapped {
                    // Never send injected real secrets over cleartext port 80.
                    req.upgrade_tls = true;
                    self.injected_count.fetch_add(1, Ordering::Relaxed);
                }
            } else {
                let ph_lower = b.placeholder.to_ascii_lowercase();
                if req.method.to_ascii_lowercase().contains(&ph_lower)
                    || req.target.contains(&b.placeholder)
                    || req.headers.iter().any(|(k, v)| {
                        k.to_ascii_lowercase().contains(&ph_lower) || v.contains(&b.placeholder)
                    })
                {
                    self.blocked_count.fetch_add(1, Ordering::Relaxed);
                    return Err(EgressDeny::DlpBlocked {
                        reason: format!(
                            "DLP blocked exfiltration of secret {} to unauthorized host '{}'",
                            b.env_var, req.host
                        ),
                    });
                }
                blocked_needles.push(b.placeholder.as_bytes().to_vec());
            }
        }
        if blocked_needles.is_empty() {
            Ok(BodyInspectionMode::StreamPassthrough)
        } else {
            Ok(BodyInspectionMode::StreamScanDlpOnly { blocked_needles })
        }
    }

    fn on_stream_aborted(
        &self,
        _context: Option<&str>,
        _host: &str,
        _port: u16,
        _request_target: &str,
        deny: &EgressDeny,
        _matched_needle: Option<&[u8]>,
    ) {
        if matches!(deny, EgressDeny::DlpBlocked { .. }) {
            self.blocked_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn on_policy_blocked(&self, _context: Option<&str>, _host: &str, _port: u16, _reason: &str) {
        self.blocked_count.fetch_add(1, Ordering::Relaxed);
    }

    fn connect_tls_server_config(
        &self,
        _context: Option<&str>,
        host: &str,
        _port: u16,
    ) -> kelson_core::Result<Option<Arc<rustls::ServerConfig>>> {
        if self.bindings.is_empty() {
            return Ok(None);
        }
        // Fail closed on any CA or certificate minting error — never fall back to opaque CONNECT.
        let ca = self
            .mitm_ca
            .as_ref()
            .ok_or_else(|| KelsonError::Internal("CLI MITM CA was not initialized".into()))?
            .as_ref()
            .map_err(|e| KelsonError::Internal(format!("CLI MITM CA unavailable: {e}")))?;
        ca.server_config_for_host(host).map(Some)
    }

    fn ca_cert_pem(&self) -> Option<String> {
        if self.bindings.is_empty() {
            return None;
        }
        self.mitm_ca
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .map(CliEphemeralMitmCa::ca_cert_pem)
    }
}

// ---------------------------------------------------------------------------
// Hashing, Host Entry Safety & Atomic Apply/Rollback Helpers
// ---------------------------------------------------------------------------

fn hash_local_entry(entry: &LocalEntryKind) -> String {
    match entry {
        LocalEntryKind::File { data, mode } => {
            let exec = if (*mode & 0o111) != 0 { "x" } else { "f" };
            format!("{exec}:{}", blake3_hex(data))
        }
        LocalEntryKind::Symlink { target } => format!("l:{}", blake3_hex(target.as_bytes())),
    }
}

fn hash_map_from_entries(entries: &BTreeMap<String, LocalEntryKind>) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(k, v)| (k.clone(), hash_local_entry(v)))
        .collect()
}

fn default_cli_policy(repo_root: &Path) -> Result<(SubtreePolicy, Vec<String>)> {
    if let Some((pol, prefixes)) = cli_dx::load_kelsonignore_policy(repo_root)? {
        return Ok((pol, prefixes));
    }
    let prefixes: Vec<String> = DEFAULT_SCRATCH_PREFIXES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let pol = subtree_policy_from_prefixes(&prefixes)?;
    Ok((pol, prefixes))
}

fn entries_from_tree(
    state: &AppState,
    tree: &FileTree,
) -> Result<BTreeMap<String, LocalEntryKind>> {
    let mut out = BTreeMap::new();
    for (path, entry) in &tree.files {
        if let Some(ref target) = entry.symlink_target {
            if symlink_stays_inside_root(path, target) {
                out.insert(
                    path.clone(),
                    LocalEntryKind::Symlink {
                        target: target.clone(),
                    },
                );
            }
        } else {
            let data = state.ws_store.cas().get_bytes(&entry.blob_hash)?;
            let mode = if entry.mode == 0 {
                if entry.executable { 0o755 } else { 0o644 }
            } else {
                entry.mode & 0o777
            };
            out.insert(path.clone(), LocalEntryKind::File { data, mode });
        }
    }
    Ok(out)
}

fn diff_counts_and_paths(
    base: &BTreeMap<String, LocalEntryKind>,
    head: &BTreeMap<String, LocalEntryKind>,
) -> (usize, usize, usize, Vec<String>) {
    let mut added = 0usize;
    let mut modified = 0usize;
    let mut deleted = 0usize;
    let mut changed = Vec::new();
    for (p, h) in head {
        match base.get(p) {
            None => {
                added += 1;
                changed.push(p.clone());
            }
            Some(b) if hash_local_entry(b) != hash_local_entry(h) => {
                modified += 1;
                changed.push(p.clone());
            }
            _ => {}
        }
    }
    for p in base.keys() {
        if !head.contains_key(p) {
            deleted += 1;
            changed.push(p.clone());
        }
    }
    changed.sort();
    (added, modified, deleted, changed)
}

#[derive(Debug, Clone)]
enum HostEntry {
    Missing,
    Known(LocalEntryKind),
    Special(&'static str),
}

fn host_entry_at(
    repo_root: &Path,
    rel: &str,
    delete_set: Option<&BTreeSet<String>>,
) -> Result<HostEntry> {
    let Some(clean_rel) = sanitize_sync_rel_path(rel) else {
        bail!("refusing to inspect unsafe or reserved path: '{rel}'");
    };
    let parts: Vec<&str> = clean_rel.split('/').collect();
    let Some((leaf, parent_parts)) = parts.split_last() else {
        bail!("empty relative path");
    };

    // Walk every strict ancestor component-by-component with `symlink_metadata` so we never
    // follow a host symlink before safety validation.
    let mut cur = repo_root.to_path_buf();
    let mut rel_prefix = String::new();
    for seg in parent_parts {
        if !rel_prefix.is_empty() {
            rel_prefix.push('/');
        }
        rel_prefix.push_str(seg);
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                let ft = meta.file_type();
                if ft.is_symlink() {
                    if delete_set.is_some_and(|set| set.contains(&rel_prefix)) {
                        return Ok(HostEntry::Missing);
                    }
                    bail!(
                        "refusing to traverse host symlink ancestor '{}' while inspecting '{clean_rel}'",
                        cur.display()
                    );
                }
                if !ft.is_dir() {
                    return Ok(HostEntry::Missing);
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.kind() == std::io::ErrorKind::NotADirectory =>
            {
                return Ok(HostEntry::Missing);
            }
            Err(e) => return Err(e.into()),
        }
    }

    cur.push(leaf);
    let meta = match std::fs::symlink_metadata(&cur) {
        Ok(m) => m,
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                || e.kind() == std::io::ErrorKind::NotADirectory =>
        {
            return Ok(HostEntry::Missing);
        }
        Err(e) => return Err(e.into()),
    };
    let ft = meta.file_type();
    if ft.is_file() {
        let data = std::fs::read(&cur)?;
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            let m = meta.permissions().mode() & 0o777;
            if m == 0 { 0o644 } else { m }
        };
        #[cfg(not(unix))]
        let mode = 0o644;
        Ok(HostEntry::Known(LocalEntryKind::File { data, mode }))
    } else if ft.is_symlink() {
        let target = std::fs::read_link(&cur)?.to_string_lossy().into_owned();
        Ok(HostEntry::Known(LocalEntryKind::Symlink { target }))
    } else if ft.is_dir() {
        Ok(HostEntry::Special("directory"))
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if ft.is_fifo() {
                return Ok(HostEntry::Special("FIFO"));
            }
            if ft.is_socket() {
                return Ok(HostEntry::Special("socket"));
            }
            if ft.is_block_device() || ft.is_char_device() {
                return Ok(HostEntry::Special("device"));
            }
        }
        Ok(HostEntry::Special("special file"))
    }
}

/// Returns `Ok(true)` iff `repo_root/rel_dir` is a genuine non-symlink directory whose entire
/// subtree will be emptied and pruned by deleting the paths in `delete_set` (every non-directory
/// entry under `rel_dir` is in `delete_set`, and every subdirectory contains at least one deleted
/// descendant so `prune_empty_parent_dirs` actually removes it). Strictly uses `symlink_metadata`
/// and never traverses symlinks.
fn dir_will_be_emptied_by_deletes(
    repo_root: &Path,
    rel_dir: &str,
    delete_set: &BTreeSet<String>,
) -> Result<bool> {
    let Some(clean_dir) = sanitize_sync_rel_path(rel_dir) else {
        return Ok(false);
    };
    let root_dir = repo_root.join(&clean_dir);
    let root_meta = match std::fs::symlink_metadata(&root_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Ok(false);
    }

    fn walk_dir(abs_dir: &Path, rel_prefix: &str, delete_set: &BTreeSet<String>) -> Result<bool> {
        let mut has_deleted_descendant = false;
        for entry_res in std::fs::read_dir(abs_dir)? {
            let entry = entry_res?;
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                return Ok(false);
            };
            let child_abs = entry.path();
            let child_rel = format!("{rel_prefix}/{name}");
            let meta = std::fs::symlink_metadata(&child_abs)?;
            let ft = meta.file_type();
            if ft.is_symlink() {
                if !delete_set.contains(&child_rel) {
                    return Ok(false);
                }
                has_deleted_descendant = true;
            } else if ft.is_dir() {
                if !walk_dir(&child_abs, &child_rel, delete_set)? {
                    return Ok(false);
                }
                has_deleted_descendant = true;
            } else {
                if !delete_set.contains(&child_rel) {
                    return Ok(false);
                }
                has_deleted_descendant = true;
            }
        }
        Ok(has_deleted_descendant)
    }

    walk_dir(&root_dir, &clean_dir, delete_set)
}

/// Verifies that every existing ancestor directory of `clean_rel` under `canon_root`
/// is a genuine non-symlink directory whose canonical path stays inside `canon_root`.
/// Ancestors present in `deleted_paths` may be non-directory files/symlinks scheduled
/// to be deleted before writes execute.
fn verify_host_ancestors_safe_with_deletes(
    canon_root: &Path,
    clean_rel: &str,
    deleted_paths: Option<&BTreeSet<String>>,
) -> Result<()> {
    let parts: Vec<&str> = clean_rel.split('/').collect();
    let Some((_, parent_parts)) = parts.split_last() else {
        bail!("empty relative path");
    };
    let mut cur = canon_root.to_path_buf();
    let mut rel_prefix = String::new();
    for seg in parent_parts {
        if !rel_prefix.is_empty() {
            rel_prefix.push('/');
        }
        rel_prefix.push_str(seg);
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if !meta.file_type().is_dir()
                    && deleted_paths.is_some_and(|set| set.contains(&rel_prefix))
                {
                    // File or symlink scheduled to be unlinked before directory creation;
                    // do not traverse into it, stop ancestor verification here.
                    break;
                }
                if meta.file_type().is_symlink() {
                    bail!(
                        "refusing to traverse host symlink ancestor '{}' for '{clean_rel}'",
                        cur.display()
                    );
                }
                if !meta.file_type().is_dir() {
                    bail!(
                        "host ancestor '{}' is not a directory for '{clean_rel}'",
                        cur.display()
                    );
                }
                let canon_cur = std::fs::canonicalize(&cur)?;
                if !canon_cur.starts_with(canon_root) {
                    bail!(
                        "refusing to write outside repository root for '{clean_rel}' (resolved ancestor: {})",
                        canon_cur.display()
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn verify_host_ancestors_safe(canon_root: &Path, clean_rel: &str) -> Result<()> {
    verify_host_ancestors_safe_with_deletes(canon_root, clean_rel, None)
}

/// Removes newly empty parent directories of `removed_file` walking upward while strictly
/// staying inside `canon_root` (never removing `canon_root` itself or non-empty directories).
fn prune_empty_parent_dirs(canon_root: &Path, removed_file: &Path) {
    let mut cur = removed_file.parent();
    while let Some(dir) = cur {
        if dir == canon_root || !dir.starts_with(canon_root) {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) if meta.file_type().is_dir() && !meta.file_type().is_symlink() => {}
            _ => break,
        }
        if std::fs::remove_dir(dir).is_err() {
            break;
        }
        cur = dir.parent();
    }
}

/// Validates full symlink chains (`validate_all_symlink_chains`), single-link containment,
/// reserved path rejection, file/symlink parent collisions, and host ancestor directories
/// BEFORE writing any file to `repo_root`.
fn validate_host_mutation_safety(
    repo_root: &Path,
    existing_host_entries: &BTreeMap<String, LocalEntryKind>,
    writes: &[(String, LocalEntryKind)],
    deletes: &[String],
) -> Result<()> {
    let canon_root = std::fs::canonicalize(repo_root)
        .with_context(|| format!("failed canonicalizing repo root {}", repo_root.display()))?;

    let delete_set: BTreeSet<&str> = deletes.iter().map(String::as_str).collect();
    let mut combined_symlinks: BTreeMap<String, String> = BTreeMap::new();
    for (rel, entry) in existing_host_entries {
        if delete_set.contains(rel.as_str()) {
            continue;
        }
        if let LocalEntryKind::Symlink { target } = entry
            && let Some(clean) = sanitize_sync_rel_path(rel)
        {
            combined_symlinks.insert(clean, target.clone());
        }
    }

    let mut clean_writes: Vec<String> = Vec::with_capacity(writes.len());
    let mut written_paths: BTreeSet<String> = BTreeSet::new();
    for (rel, entry) in writes {
        let Some(clean) = sanitize_sync_rel_path(rel) else {
            bail!("refusing to write unsafe or reserved path: '{rel}'");
        };
        match entry {
            LocalEntryKind::Symlink { target } => {
                if !symlink_stays_inside_root(&clean, target) {
                    bail!("refusing to write escaping symlink '{clean}' -> '{target}'");
                }
                combined_symlinks.insert(clean.clone(), target.clone());
            }
            LocalEntryKind::File { .. } => {
                combined_symlinks.remove(&clean);
            }
        }
        written_paths.insert(clean.clone());
        clean_writes.push(clean);
    }

    let mut clean_deletes: Vec<String> = Vec::with_capacity(deletes.len());
    let mut clean_delete_set: BTreeSet<String> = BTreeSet::new();
    for rel in deletes {
        let Some(clean) = sanitize_sync_rel_path(rel) else {
            bail!("refusing to delete unsafe or reserved path: '{rel}'");
        };
        clean_delete_set.insert(clean.clone());
        clean_deletes.push(clean);
    }

    // Deletes run first: verify existing host ancestors for each deletion target are safe
    // (never traversing a host symlink). Note that a deletion target's ancestor may itself
    // be in `written_paths` (e.g., replacing directory `foo/bar` with file `foo`).
    for clean in &clean_deletes {
        verify_host_ancestors_safe(&canon_root, clean)?;
    }

    // Writes run after deletes (and empty-dir pruning): reject writing through any final
    // symlink ancestor or another written file path, and verify host ancestors (allowing
    // non-directory host ancestors that are scheduled for deletion first).
    for clean in &clean_writes {
        let segs: Vec<&str> = clean.split('/').collect();
        let mut prefix = String::new();
        for seg in &segs[..segs.len().saturating_sub(1)] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if combined_symlinks.contains_key(&prefix) {
                bail!("refusing to access '{clean}' through symlink parent '{prefix}'");
            }
            if written_paths.contains(&prefix) {
                bail!("refusing to access '{clean}' through non-directory parent '{prefix}'");
            }
        }
        verify_host_ancestors_safe_with_deletes(&canon_root, clean, Some(&clean_delete_set))?;
    }

    if !combined_symlinks.is_empty() {
        kelson_fs::validate_all_symlink_chains(&combined_symlinks)
            .map_err(|e| anyhow!("refusing to apply unsafe symlink chain: {e}"))?;
    }

    Ok(())
}

/// Creates missing parent directories of `dest` under `canon_root`, recording each newly
/// created directory so mid-apply rollback can clean them up cleanly.
fn create_parents_tracking(
    canon_root: &Path,
    clean_rel: &str,
    created_dirs: &mut Vec<PathBuf>,
) -> Result<PathBuf> {
    let parts: Vec<&str> = clean_rel.split('/').collect();
    let Some((file_name, parent_parts)) = parts.split_last() else {
        bail!("empty relative path");
    };
    let mut cur = canon_root.to_path_buf();
    for seg in parent_parts {
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "refusing to traverse host symlink ancestor '{}' for '{clean_rel}'",
                        cur.display()
                    );
                }
                if !meta.file_type().is_dir() {
                    bail!(
                        "host ancestor '{}' is not a directory for '{clean_rel}'",
                        cur.display()
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&cur)?;
                created_dirs.push(cur.clone());
            }
            Err(e) => return Err(e.into()),
        }
    }
    let canon_parent = std::fs::canonicalize(&cur)?;
    if !canon_parent.starts_with(canon_root) {
        bail!(
            "refusing to write outside repository root for '{clean_rel}' (resolved parent: {})",
            canon_parent.display()
        );
    }
    Ok(canon_parent.join(file_name))
}

fn write_host_entry_safe(
    canon_root: &Path,
    rel: &str,
    entry: &LocalEntryKind,
    created_dirs: &mut Vec<PathBuf>,
) -> Result<()> {
    let clean = sanitize_sync_rel_path(rel)
        .ok_or_else(|| anyhow!("refusing to write unsafe or reserved path: '{rel}'"))?;
    let dest = create_parents_tracking(canon_root, &clean, created_dirs)?;
    match entry {
        LocalEntryKind::File { data, mode } => {
            atomic_write_host_file(&dest, data, *mode)?;
        }
        LocalEntryKind::Symlink { target } => {
            if !symlink_stays_inside_root(&clean, target) {
                bail!("refusing to write escaping symlink {clean} -> {target}");
            }
            if let Ok(meta) = std::fs::symlink_metadata(&dest) {
                if meta.file_type().is_dir() {
                    bail!("refusing to overwrite existing directory '{clean}' with symlink");
                }
                std::fs::remove_file(&dest)?;
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink(target, &dest)?;
            #[cfg(not(unix))]
            std::fs::write(&dest, target.as_bytes())?;
        }
    }
    Ok(())
}

/// Restores already-modified host paths on mid-apply/mid-rollback failure.
/// Removes newly added files and created directories first so file<->directory
/// replacements roll back cleanly without colliding with newly created paths.
fn rollback_host_mutations(
    canon_root: &Path,
    applied_paths: &[String],
    originals: &BTreeMap<String, Option<LocalEntryKind>>,
    created_dirs: &[PathBuf],
) {
    // 1. Remove newly added files (which had no original entry).
    for path in applied_paths.iter().rev() {
        if matches!(originals.get(path), Some(None)) {
            let dest = canon_root.join(path);
            if let Ok(meta) = std::fs::symlink_metadata(&dest)
                && !meta.file_type().is_dir()
            {
                let _ = std::fs::remove_file(&dest);
                prune_empty_parent_dirs(canon_root, &dest);
            }
        }
    }
    // 2. Remove directories created during the failed operation.
    for dir in created_dirs.iter().rev() {
        let _ = std::fs::remove_dir(dir);
    }
    // 3. Restore all modified/deleted original entries.
    let mut dummy_dirs = Vec::new();
    for path in applied_paths.iter().rev() {
        if let Some(Some(entry)) = originals.get(path) {
            let _ = write_host_entry_safe(canon_root, path, entry, &mut dummy_dirs);
        }
    }
}

fn atomic_write_host_file(dest: &Path, data: &[u8], mode: u32) -> Result<()> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let fname = dest
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let tmp = parent.join(format!(".{fname}.kelson-apply.{}", Uuid::now_v7().simple()));
    let write_res: Result<()> = (|| {
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(data)?;
            f.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perm_mode = if (mode & 0o111) != 0 { 0o755 } else { 0o644 };
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(perm_mode));
        }
        std::fs::rename(&tmp, dest)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_res
}

// ---------------------------------------------------------------------------
// Backend Transport Abstraction (Running Daemon HTTP vs Embedded Local Store)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
struct ConnectPolicy {
    needs_compute: bool,
    has_secrets: bool,
    require_net_isolation: bool,
    remote_only: bool,
}

impl ConnectPolicy {
    fn storage_only() -> Self {
        Self::default()
    }

    fn remote_only() -> Self {
        Self {
            remote_only: true,
            ..Self::default()
        }
    }
}

fn env_path_opt(key: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(|v| cli_dx::expand_tilde(&PathBuf::from(v)))
}

enum CliBackend {
    Http {
        base_url: String,
        api_key: Option<String>,
        client: reqwest::Client,
        url_is_explicit: bool,
    },
    Embedded {
        state: Box<AppState>,
    },
}

struct ExecOutcome {
    exit_code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    duration_ms: f64,
    post_commit_id: String,
    receipt_id: Option<String>,
}

impl CliBackend {
    async fn connect(
        url: Option<&str>,
        data_dir: Option<&Path>,
        api_key: Option<&str>,
        egress_hook: Option<Arc<dyn EgressRequestHook>>,
        policy: ConnectPolicy,
    ) -> Result<(Self, PathBuf)> {
        let explicit_data_dir = data_dir.map(cli_dx::expand_tilde);
        let url_is_explicit = url.is_some_and(|s| !s.trim().is_empty())
            || std::env::var("KELSON_URL")
                .ok()
                .is_some_and(|s| !s.trim().is_empty());
        let effective_data_dir = match resolve_data_dir(explicit_data_dir.as_deref(), None) {
            Ok(dir) => dir,
            Err(_) if policy.remote_only && url_is_explicit => PathBuf::new(),
            Err(e) => return Err(e),
        };

        let daemon_url = if effective_data_dir.as_os_str().is_empty() && url_is_explicit {
            url.filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .or_else(|| {
                    std::env::var("KELSON_URL")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| s.trim().trim_end_matches('/').to_string())
                })
        } else {
            resolve_daemon_url(
                url,
                explicit_data_dir.as_deref(),
                &effective_data_dir,
                None,
                api_key,
            )
            .await
        };

        // Fail closed: never drop host `--secret ENV@host` proxy hooks while sending fake
        // `kelson_ph_...` placeholders to a remote HTTP server without a host secret broker.
        if policy.has_secrets && url_is_explicit {
            let target = daemon_url.as_deref().unwrap_or("<remote>");
            bail!(
                "--secret ENV@host cannot be enforced against remote HTTP server {target} without a host secret broker; omit --url/KELSON_URL to run locally with an isolated backend (Docker/Firecracker), or configure Enterprise Secret Vault on the server"
            );
        }

        if let Some(base_url) = daemon_url
            && (!policy.has_secrets || url_is_explicit)
        {
            let eff_key =
                effective_api_key_for_url(&base_url, url_is_explicit, api_key).map(str::to_string);
            let trimmed_url = base_url.trim_end_matches('/').to_string();
            if policy.needs_compute
                && policy.require_net_isolation
                && cli_dx::resolve_server_backend(&trimmed_url, eff_key.as_deref())
                    .await
                    .as_deref()
                    == Some("local")
            {
                bail!(
                    "--net isolation cannot be enforced because the Kelson server at {trimmed_url} is running the unsandboxed 'local' compute backend; restart it with Docker or Firecracker (e.g. `kelson up --compute-backend docker`)"
                );
            }
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(600))
                .redirect(reqwest::redirect::Policy::none())
                .build()?;
            return Ok((
                Self::Http {
                    base_url: trimmed_url,
                    api_key: eff_key,
                    client,
                    url_is_explicit,
                },
                effective_data_dir,
            ));
        }

        if policy.remote_only {
            bail!("no running Kelson daemon or explicit --url/KELSON_URL available");
        }

        let mut cfg: AppConfig = local_app_config(effective_data_dir.clone());
        if policy.needs_compute {
            let fc_bin = env_path_opt("KELSON_FC_BIN");
            let fc_kernel = env_path_opt("KELSON_FC_KERNEL");
            let fc_rootfs = env_path_opt("KELSON_FC_ROOTFS");
            let ublkd_bin = env_path_opt("KELSON_UBLKD_BIN");

            let raw_backend = std::env::var("KELSON_COMPUTE_BACKEND")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let auto_selected = match raw_backend.as_deref() {
                None => true,
                Some(v) => cli_dx::normalize_compute_backend(v) == "auto",
            };
            let resolved_backend = if auto_selected {
                cli_dx::detect_best_backend(
                    fc_bin.as_deref(),
                    fc_kernel.as_deref(),
                    fc_rootfs.as_deref(),
                    ublkd_bin.as_deref(),
                )
                .to_string()
            } else {
                cli_dx::normalize_compute_backend(raw_backend.as_deref().unwrap_or("local"))
            };

            if resolved_backend == "local" {
                if policy.has_secrets {
                    bail!(
                        "--secret ENV@host requires an isolated compute backend with egress proxy (docker or firecracker-ublk), but only the unsandboxed 'local' backend is available; start Docker or run `kelson setup firecracker` (refusing to inject fake secret placeholders without proxy swap/DLP)"
                    );
                }
                if policy.require_net_isolation {
                    bail!(
                        "--net isolation requires an isolated compute backend (docker or firecracker-ublk), but only the unsandboxed 'local' backend is available; start Docker or run `kelson setup firecracker`"
                    );
                }
                if auto_selected {
                    eprintln!(
                        "warning: Docker and Firecracker+ublk were not detected; falling back to unsandboxed 'local' compute backend (commands execute on host without network isolation)."
                    );
                }
            }

            cfg.compute_backend = Some(resolved_backend);
            cfg.fc_bin = fc_bin;
            cfg.fc_kernel = fc_kernel;
            cfg.fc_rootfs = fc_rootfs;
            cfg.ublkd_bin = ublkd_bin;
            if let Ok(img) = std::env::var("KELSON_DOCKER_IMAGE")
                && !img.trim().is_empty()
            {
                cfg.docker_image = Some(img.trim().to_string());
            }
        } else {
            // Zero-VM storage/diff/apply/rollback/receipt verbs do not launch compute sandboxes.
            cfg.compute_backend = Some("local".to_string());
        }

        let ext = AppExtensions {
            egress_hook,
            ..Default::default()
        };
        let state = AppState::open_with_extensions_async(cfg, ext).await?;
        Ok((
            Self::Embedded {
                state: Box::new(state),
            },
            effective_data_dir,
        ))
    }

    async fn docker_hint_info(&self) -> (bool, Option<String>) {
        match self {
            Self::Http {
                base_url, api_key, ..
            } => cli_dx::resolve_server_docker_info(base_url, api_key.as_deref()).await,
            Self::Embedded { state } => {
                let is_docker = state.compute.backend_name().eq_ignore_ascii_case("docker");
                let env_img = std::env::var("KELSON_DOCKER_IMAGE")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                (is_docker, env_img)
            }
        }
    }

    fn auth_req(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Self::Http {
            api_key: Some(key), ..
        } = self
        {
            req.bearer_auth(key)
        } else {
            req
        }
    }

    async fn ensure_workspace_and_policy(
        &self,
        ws_id: &str,
        scratch_prefixes: &[String],
    ) -> Result<String> {
        match self {
            Self::Http {
                base_url, client, ..
            } => {
                let ws_enc = urlencode_component(ws_id);
                let resp = self
                    .auth_req(
                        client
                            .post(format!("{base_url}/workspaces"))
                            .json(&serde_json::json!({ "workspace_id": ws_id })),
                    )
                    .send()
                    .await
                    .map_err(|e| format_reqwest_error(e, base_url, "create workspace"))?;
                let head = if resp.status().is_success() {
                    let body: Value = resp.json().await?;
                    // Configure default scratch policy on freshly created workspace.
                    let _ = self
                        .auth_req(
                            client
                                .patch(format!("{base_url}/workspaces/{ws_enc}/policy"))
                                .json(&serde_json::json!({ "scratch_prefixes": scratch_prefixes })),
                        )
                        .send()
                        .await;
                    body["head"].as_str().unwrap_or_default().to_string()
                } else if resp.status() == reqwest::StatusCode::CONFLICT {
                    self.head(ws_id, "main").await?
                } else {
                    let st = resp.status();
                    let txt = resp.text().await.unwrap_or_default();
                    return Err(format_http_status_error(
                        st,
                        &txt,
                        base_url,
                        "create workspace",
                    ));
                };
                Ok(head)
            }
            Self::Embedded { state } => {
                let ws = WorkspaceId::new(ws_id);
                let main = BranchName::main_branch();
                match state.ws_store.create_workspace(Some(ws.clone())) {
                    Ok(c) => {
                        let pol = subtree_policy_from_prefixes(scratch_prefixes)?;
                        state.ws_store.set_subtree_policy(&ws, &pol)?;
                        Ok(c.id.0)
                    }
                    Err(KelsonError::AlreadyExists(_)) => Ok(state.ws_store.head(&ws, &main)?.0),
                    Err(e) => Err(e.into()),
                }
            }
        }
    }

    async fn head(&self, ws_id: &str, branch: &str) -> Result<String> {
        match self {
            Self::Http {
                base_url, client, ..
            } => {
                let ws_enc = urlencode_component(ws_id);
                let br_enc = urlencode_component(branch);
                let resp = self
                    .auth_req(client.get(format!(
                        "{base_url}/workspaces/{ws_enc}/head?branch={br_enc}"
                    )))
                    .send()
                    .await
                    .map_err(|e| format_reqwest_error(e, base_url, "fetch branch head"))?;
                if !resp.status().is_success() {
                    let st = resp.status();
                    let txt = resp.text().await.unwrap_or_default();
                    return Err(format_http_status_error(
                        st,
                        &txt,
                        base_url,
                        "fetch branch head",
                    ));
                }
                let body: Value = resp.json().await?;
                Ok(body["head"].as_str().unwrap_or_default().to_string())
            }
            Self::Embedded { state } => Ok(state
                .ws_store
                .head(&WorkspaceId::new(ws_id), &BranchName::new(branch))?
                .0),
        }
    }

    async fn load_entries_at(
        &self,
        ws_id: &str,
        branch_or_commit: &str,
        is_commit: bool,
    ) -> Result<BTreeMap<String, LocalEntryKind>> {
        match self {
            Self::Http {
                base_url, client, ..
            } => {
                let ws_enc = urlencode_component(ws_id);
                let query = if is_commit {
                    format!("at={}&format=tar", urlencode_component(branch_or_commit))
                } else {
                    format!(
                        "branch={}&format=tar",
                        urlencode_component(branch_or_commit)
                    )
                };
                let resp = self
                    .auth_req(client.get(format!("{base_url}/workspaces/{ws_enc}/export?{query}")))
                    .send()
                    .await
                    .map_err(|e| format_reqwest_error(e, base_url, "export workspace snapshot"))?;
                if !resp.status().is_success() {
                    let st = resp.status();
                    let txt = resp.text().await.unwrap_or_default();
                    return Err(format_http_status_error(
                        st,
                        &txt,
                        base_url,
                        "export workspace snapshot",
                    ));
                }
                let bytes = resp.bytes().await?;
                cli_dx::decode_tar_entries(&bytes)
            }
            Self::Embedded { state } => {
                let ws = WorkspaceId::new(ws_id);
                let ver = if is_commit {
                    VersionId::new(branch_or_commit)
                } else {
                    state
                        .ws_store
                        .head(&ws, &BranchName::new(branch_or_commit))?
                };
                let tree = state.ws_store.load_tree_at(&ws, &ver)?;
                entries_from_tree(state, &tree)
            }
        }
    }

    async fn sync_entries_incremental(
        &self,
        ws_id: &str,
        branch: &str,
        local_entries: &BTreeMap<String, LocalEntryKind>,
        remote_entries: &BTreeMap<String, LocalEntryKind>,
    ) -> Result<String> {
        let mut ops: Vec<BatchOp> = Vec::new();
        // Emit deletes before writes/symlinks so file<->directory replacements (e.g., `pkg` ->
        // `pkg/mod.rs` or `sub/leaf.txt` -> `sub`) never collide inside the workspace tree.
        let mut deleted_paths: BTreeSet<String> = BTreeSet::new();
        for path in remote_entries.keys() {
            if !local_entries.contains_key(path) && deleted_paths.insert(path.clone()) {
                ops.push(BatchOp::Delete {
                    path: path.clone(),
                    recursive: Some(true),
                    force: Some(true),
                });
            }
        }
        // When a remote directory is replaced by a local file/symlink at the same path, also
        // recursively delete the directory node itself so explicit `FileTree.dirs` entries are cleared.
        for path in local_entries.keys() {
            let prefix = format!("{path}/");
            let had_remote_descendant = remote_entries
                .range(prefix.clone()..)
                .next()
                .is_some_and(|(k, _)| k.starts_with(&prefix));
            if had_remote_descendant && deleted_paths.insert(path.clone()) {
                ops.push(BatchOp::Delete {
                    path: path.clone(),
                    recursive: Some(true),
                    force: Some(true),
                });
            }
        }
        for (path, entry) in local_entries {
            let needs_write = match remote_entries.get(path) {
                Some(rem) => hash_local_entry(rem) != hash_local_entry(entry),
                None => true,
            };
            if needs_write {
                match entry {
                    LocalEntryKind::File { data, mode } => {
                        ops.push(BatchOp::Write {
                            path: path.clone(),
                            content: None,
                            content_b64: Some(BASE64.encode(data)),
                            executable: Some((*mode & 0o111) != 0),
                        });
                    }
                    LocalEntryKind::Symlink { target } => {
                        ops.push(BatchOp::Symlink {
                            path: path.clone(),
                            target: target.clone(),
                        });
                    }
                }
            }
        }
        if ops.is_empty() {
            return self.head(ws_id, branch).await;
        }

        match self {
            Self::Http {
                base_url, client, ..
            } => {
                let ws_enc = urlencode_component(ws_id);
                let chunks = chunk_batch_ops(ops, MAX_SYNC_BATCH_JSON_BYTES);
                let total_chunks = chunks.len();
                let mut latest_version = String::new();
                for (idx, chunk) in chunks.into_iter().enumerate() {
                    let message = if total_chunks == 1 {
                        "kelson incremental sync".to_string()
                    } else {
                        format!("kelson incremental sync ({}/{})", idx + 1, total_chunks)
                    };
                    let req_body = FsBatchRequest {
                        branch: Some(branch.to_string()),
                        message: Some(message),
                        ops: chunk,
                    };
                    let resp = self
                        .auth_req(
                            client
                                .post(format!("{base_url}/workspaces/{ws_enc}/fs/batch"))
                                .json(&req_body),
                        )
                        .send()
                        .await
                        .map_err(|e| format_reqwest_error(e, base_url, "sync workspace files"))?;
                    if !resp.status().is_success() {
                        let st = resp.status();
                        let txt = resp.text().await.unwrap_or_default();
                        return Err(format_http_status_error(
                            st,
                            &txt,
                            base_url,
                            "sync workspace files",
                        ));
                    }
                    let body: Value = resp.json().await?;
                    latest_version = body["version"]
                        .as_str()
                        .or_else(|| body["commit"].as_str())
                        .unwrap_or_default()
                        .to_string();
                }
                Ok(latest_version)
            }
            Self::Embedded { state } => {
                let ws = WorkspaceId::new(ws_id);
                let br = BranchName::new(branch);
                let mut tx = state
                    .ws_store
                    .begin(&ws, &br, Provenance::harness(None, None))?;
                for op in ops {
                    match op {
                        BatchOp::Write {
                            path,
                            content_b64,
                            executable,
                            ..
                        } => {
                            let bytes = BASE64
                                .decode(content_b64.unwrap_or_default())
                                .context("decode sync payload")?;
                            tx.write(&path, &bytes, executable.unwrap_or(false))?;
                        }
                        BatchOp::Symlink { path, target } => {
                            tx.write_symlink(&path, &target)?;
                        }
                        BatchOp::Delete {
                            path,
                            recursive,
                            force,
                        } => {
                            let _ = tx.rm_opts(
                                &path,
                                recursive.unwrap_or(true),
                                force.unwrap_or(true),
                            )?;
                        }
                        _ => {}
                    }
                }
                let commit = tx.commit("kelson incremental sync")?;
                Ok(commit.id.0)
            }
        }
    }

    async fn fork_branch(
        &self,
        ws_id: &str,
        source_branch: &str,
        new_branch: &str,
    ) -> Result<String> {
        match self {
            Self::Http {
                base_url, client, ..
            } => {
                let ws_enc = urlencode_component(ws_id);
                let resp = self
                    .auth_req(
                        client
                            .post(format!("{base_url}/workspaces/{ws_enc}/fork"))
                            .json(&serde_json::json!({
                                "branch": source_branch,
                                "new_branch": new_branch
                            })),
                    )
                    .send()
                    .await
                    .map_err(|e| format_reqwest_error(e, base_url, "fork branch"))?;
                if !resp.status().is_success() {
                    let st = resp.status();
                    let txt = resp.text().await.unwrap_or_default();
                    return Err(format_http_status_error(st, &txt, base_url, "fork branch"));
                }
                let body: Value = resp.json().await?;
                Ok(body["head"].as_str().unwrap_or_default().to_string())
            }
            Self::Embedded { state } => {
                let ws = WorkspaceId::new(ws_id);
                let src_head = state.ws_store.head(&ws, &BranchName::new(source_branch))?;
                let bref =
                    state
                        .ws_store
                        .fork_branch(&ws, &src_head, &BranchName::new(new_branch))?;
                Ok(bref.head.0)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn exec_command(
        &self,
        ws_id: &str,
        branch: &str,
        argv: &[String],
        env: BTreeMap<String, String>,
        network: NetworkMode,
        explicit_network: bool,
        allowed_hosts: Vec<String>,
        image: Option<String>,
        secret_hook: Option<&Arc<CliSecretEgressHook>>,
    ) -> Result<ExecOutcome> {
        let cmd_digest = ExecutionReceiptV1::argv_digest(argv);
        match self {
            Self::Http {
                base_url, client, ..
            } => {
                let net_opt = if explicit_network {
                    Some(
                        match network {
                            NetworkMode::None => "none",
                            NetworkMode::EgressAllowlist => "egress_allowlist",
                            NetworkMode::Full => "full",
                        }
                        .to_string(),
                    )
                } else {
                    None
                };
                let pre_head = self.head(ws_id, branch).await?;
                let req = ComputeExecRequest {
                    workspace_id: ws_id.to_string(),
                    branch: Some(branch.to_string()),
                    command: None,
                    argv: Some(argv.to_vec()),
                    cwd: None,
                    env: if env.is_empty() { None } else { Some(env) },
                    inherit_env: Some(false),
                    timeout_ms: None,
                    image,
                    vcpu: None,
                    memory_mib: None,
                    network: net_opt,
                    allowed_hosts: if allowed_hosts.is_empty() {
                        None
                    } else {
                        Some(allowed_hosts)
                    },
                    spec_hint: None,
                    gpu_count: None,
                    shm_size_mib: None,
                    cache_mounts: None,
                    approved: Some(false),
                    commit: Some(true),
                    warm_lease_ms: None,
                };
                let resp = self
                    .auth_req(client.post(format!("{base_url}/compute/exec")).json(&req))
                    .send()
                    .await
                    .map_err(|e| format_reqwest_error(e, base_url, "execute command"))?;
                let receipt_id = resp
                    .headers()
                    .get("x-kelson-receipt-id")
                    .or_else(|| resp.headers().get(RECEIPT_ID_HEADER))
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                if !resp.status().is_success() {
                    let st = resp.status();
                    let txt = resp.text().await.unwrap_or_default();
                    return Err(format_http_status_error(
                        st,
                        &txt,
                        base_url,
                        "execute command",
                    ));
                }
                let body: ComputeExecResponse = resp.json().await?;
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                for c in body.chunks {
                    let raw = BASE64.decode(&c.data_b64).unwrap_or_default();
                    if c.stream == "stderr" {
                        stderr.extend_from_slice(&raw);
                    } else {
                        stdout.extend_from_slice(&raw);
                    }
                }
                let exit_code = match body.status.as_str() {
                    "timeout" => 124,
                    "spawn_error" => {
                        if let Some(err) = body.error {
                            stderr.extend_from_slice(err.as_bytes());
                            stderr.push(b'\n');
                        }
                        127
                    }
                    _ => body.exit_code.unwrap_or(0),
                };
                let post_commit_id = body.committed_version.unwrap_or(pre_head);
                Ok(ExecOutcome {
                    exit_code,
                    stdout,
                    stderr,
                    duration_ms: body.duration_ms,
                    post_commit_id,
                    receipt_id,
                })
            }
            Self::Embedded { state } => {
                let ws = WorkspaceId::new(ws_id);
                let br = BranchName::new(branch);
                let pre_head = state.ws_store.head(&ws, &br)?;
                let mut spec = ComputeSpec::small_cpu();
                spec.network = network;
                spec.allowed_hosts = allowed_hosts;
                spec.egress_hook_context = Some(ws.0.clone());
                if let Some(img) = image.filter(|s| !s.trim().is_empty()) {
                    spec.image = img;
                }
                let att = state.compute.attach(&ws, &br, spec, false).await?;
                let exec_spec = ExecSpec {
                    command: ExecCommand::Argv(argv.to_vec()),
                    cwd: None,
                    env,
                    inherit_env: false,
                    timeout_ms: None,
                };
                let detailed = state
                    .compute
                    .exec_detailed(&att.attachment_id, exec_spec)
                    .await;
                let detailed = match detailed {
                    Ok(d) => d,
                    Err(e) => {
                        let _ = state.compute.release(&att.attachment_id).await;
                        return Err(e.into());
                    }
                };
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                for c in &detailed.chunks {
                    match c.stream {
                        ExecStream::Stdout => stdout.extend_from_slice(&c.data),
                        ExecStream::Stderr => stderr.extend_from_slice(&c.data),
                    }
                }
                let exit_code = match detailed.status {
                    ExecStatus::Exited(c) => c,
                    ExecStatus::Timeout => 124,
                    ExecStatus::SpawnError(ref msg) => {
                        stderr.extend_from_slice(msg.as_bytes());
                        stderr.push(b'\n');
                        127
                    }
                };
                let post_head = if matches!(detailed.status, ExecStatus::Exited(_)) {
                    if let Some(cr) = state
                        .compute
                        .commit_staged_if_dirty(&att.attachment_id, "kelson run commit")
                        .await?
                    {
                        cr.commit.id
                    } else {
                        pre_head.clone()
                    }
                } else {
                    let _ = state.compute.discard_staged(&att.attachment_id).await;
                    pre_head.clone()
                };
                let _ = state.compute.release(&att.attachment_id).await;

                let changed_files = state.changed_files_between(&ws, &pre_head, &post_head);
                let (egress_audit_root, egress_blocked_count) = match secret_hook {
                    Some(h) => (h.audit_root(), h.blocked_count()),
                    None => (None, 0),
                };
                let signed = state.issue_exec_receipt(
                    &ws,
                    &br,
                    &pre_head,
                    &post_head,
                    cmd_digest,
                    exit_code,
                    changed_files,
                    egress_audit_root,
                    egress_blocked_count,
                )?;
                Ok(ExecOutcome {
                    exit_code,
                    stdout,
                    stderr,
                    duration_ms: detailed.duration_ms,
                    post_commit_id: post_head.0,
                    receipt_id: Some(signed.receipt.receipt_id),
                })
            }
        }
    }

    async fn unified_patch(&self, ws_id: &str, from: &str, to: &str) -> Result<String> {
        match self {
            Self::Http {
                base_url, client, ..
            } => {
                let ws_enc = urlencode_component(ws_id);
                let from_enc = urlencode_component(from);
                let to_enc = urlencode_component(to);
                let resp = self
                    .auth_req(client.get(format!(
                        "{base_url}/workspaces/{ws_enc}/patch?from={from_enc}&to={to_enc}"
                    )))
                    .send()
                    .await
                    .map_err(|e| format_reqwest_error(e, base_url, "fetch unified patch"))?;
                if !resp.status().is_success() {
                    let st = resp.status();
                    let txt = resp.text().await.unwrap_or_default();
                    return Err(format_http_status_error(
                        st,
                        &txt,
                        base_url,
                        "fetch unified patch",
                    ));
                }
                Ok(resp.text().await?)
            }
            Self::Embedded { state } => Ok(state.ws_store.diff_git_patch(
                &WorkspaceId::new(ws_id),
                &VersionId::new(from),
                &VersionId::new(to),
            )?),
        }
    }

    async fn commit_exists(&self, ws_id: &str, commit_id: &str) -> Result<bool> {
        match self {
            Self::Http {
                base_url, client, ..
            } => {
                let ws_enc = urlencode_component(ws_id);
                let at_enc = urlencode_component(commit_id);
                let resp = self
                    .auth_req(
                        client.get(format!("{base_url}/workspaces/{ws_enc}/list?at={at_enc}")),
                    )
                    .send()
                    .await
                    .map_err(|e| format_reqwest_error(e, base_url, "check commit existence"))?;
                if resp.status() == reqwest::StatusCode::NOT_FOUND {
                    return Ok(false);
                }
                if !resp.status().is_success() {
                    let st = resp.status();
                    let txt = resp.text().await.unwrap_or_default();
                    return Err(format_http_status_error(
                        st,
                        &txt,
                        base_url,
                        "check commit existence",
                    ));
                }
                Ok(true)
            }
            Self::Embedded { state } => {
                match state
                    .ws_store
                    .load_tree_at(&WorkspaceId::new(ws_id), &VersionId::new(commit_id))
                {
                    Ok(_) => Ok(true),
                    Err(KelsonError::NotFound(_)) => Ok(false),
                    Err(e) => Err(e.into()),
                }
            }
        }
    }

    async fn rollback_branch(
        &self,
        ws_id: &str,
        branch: &str,
        target_commit: &str,
    ) -> Result<(String, String)> {
        match self {
            Self::Http {
                base_url, client, ..
            } => {
                let ws_enc = urlencode_component(ws_id);
                let resp = self
                    .auth_req(
                        client
                            .post(format!("{base_url}/workspaces/{ws_enc}/rollback"))
                            .json(&serde_json::json!({
                                "branch": branch,
                                "target_commit": target_commit
                            })),
                    )
                    .send()
                    .await
                    .map_err(|e| format_reqwest_error(e, base_url, "rollback branch"))?;
                if !resp.status().is_success() {
                    let st = resp.status();
                    let txt = resp.text().await.unwrap_or_default();
                    return Err(format_http_status_error(
                        st,
                        &txt,
                        base_url,
                        "rollback branch",
                    ));
                }
                let body: Value = resp.json().await?;
                Ok((
                    body["previous_head"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                    body["new_head"].as_str().unwrap_or_default().to_string(),
                ))
            }
            Self::Embedded { state } => {
                let res = state.ws_store.rollback_branch(
                    &WorkspaceId::new(ws_id),
                    &BranchName::new(branch),
                    &VersionId::new(target_commit),
                    None,
                )?;
                Ok((res.previous_head.0, res.new_head.0))
            }
        }
    }

    async fn fetch_receipt(
        &self,
        receipt_id: &str,
        data_dir: &Path,
    ) -> Result<Option<SignedExecutionReceipt>> {
        match self {
            Self::Http {
                base_url,
                client,
                url_is_explicit,
                ..
            } => {
                let id_enc = urlencode_component(receipt_id);
                let resp = self
                    .auth_req(client.get(format!("{base_url}/receipts/{id_enc}")))
                    .send()
                    .await
                    .map_err(|e| format_reqwest_error(e, base_url, "fetch receipt"))?;
                if resp.status() == reqwest::StatusCode::NOT_FOUND {
                    if !*url_is_explicit
                        && !data_dir.as_os_str().is_empty()
                        && let Ok(Some(hit)) = read_local_receipt_readonly(data_dir, receipt_id)
                    {
                        return Ok(Some(hit));
                    }
                    return Ok(None);
                }
                if !resp.status().is_success() {
                    let st = resp.status();
                    let txt = resp.text().await.unwrap_or_default();
                    return Err(format_http_status_error(
                        st,
                        &txt,
                        base_url,
                        "fetch receipt",
                    ));
                }
                let parsed: SignedExecutionReceipt = resp.json().await?;
                Ok(Some(parsed))
            }
            Self::Embedded { state } => Ok(state.receipts.get(receipt_id)?),
        }
    }

    async fn list_receipts(&self, limit: usize) -> Result<Vec<SignedExecutionReceipt>> {
        let cap = limit.clamp(1, 500);
        match self {
            Self::Http {
                base_url, client, ..
            } => {
                let resp = self
                    .auth_req(client.get(format!("{base_url}/receipts?limit={cap}")))
                    .send()
                    .await
                    .map_err(|e| format_reqwest_error(e, base_url, "list receipts"))?;
                if !resp.status().is_success() {
                    let st = resp.status();
                    let txt = resp.text().await.unwrap_or_default();
                    return Err(format_http_status_error(
                        st,
                        &txt,
                        base_url,
                        "list receipts",
                    ));
                }
                let body: Value = resp.json().await?;
                let list = serde_json::from_value::<Vec<SignedExecutionReceipt>>(
                    body.get("receipts")
                        .cloned()
                        .unwrap_or_else(|| Value::Array(Vec::new())),
                )?;
                Ok(list)
            }
            Self::Embedded { state } => Ok(state.receipts.list_recent(cap)?),
        }
    }
}

fn estimate_batch_op_json_bytes(op: &BatchOp) -> usize {
    match op {
        BatchOp::Write {
            path,
            content,
            content_b64,
            ..
        } => {
            160 + path.len()
                + content.as_deref().map_or(0, str::len)
                + content_b64.as_deref().map_or(0, str::len)
        }
        BatchOp::Symlink { path, target } => 128 + path.len() + target.len(),
        BatchOp::Delete { path, .. } => 128 + path.len(),
        other => serde_json::to_vec(other).map_or(256, |v| v.len()),
    }
}

fn chunk_batch_ops(ops: Vec<BatchOp>, max_chunk_bytes: usize) -> Vec<Vec<BatchOp>> {
    let budget = max_chunk_bytes.max(1024);
    let mut chunks: Vec<Vec<BatchOp>> = Vec::new();
    let mut current: Vec<BatchOp> = Vec::new();
    let mut current_bytes = 256usize;
    for op in ops {
        let op_bytes = estimate_batch_op_json_bytes(&op);
        if !current.is_empty() && current_bytes.saturating_add(op_bytes) > budget {
            chunks.push(std::mem::take(&mut current));
            current_bytes = 256;
        }
        current_bytes = current_bytes.saturating_add(op_bytes);
        current.push(op);
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

// ---------------------------------------------------------------------------
// Shared Repo Sync Helper
// ---------------------------------------------------------------------------

async fn sync_repo_base(
    backend: &CliBackend,
    repo_root: &Path,
    repo_hash: &str,
    cache_path: &Path,
) -> Result<(RepoCacheState, SubtreePolicy)> {
    let (policy, prefixes) = default_cli_policy(repo_root)?;
    let (local_entries, _skipped) = scan_local_project(repo_root, &policy)?;
    let local_hashes = hash_map_from_entries(&local_entries);

    let mut cache = if let Some(existing) = load_repo_cache(repo_root)? {
        existing
    } else {
        let workspace_id = format!("repo-{}", &repo_hash[..12]);
        let base_head = backend
            .ensure_workspace_and_policy(&workspace_id, &prefixes)
            .await?;
        RepoCacheState {
            schema_version: REPO_CACHE_SCHEMA_VERSION,
            repo_root: repo_root.to_path_buf(),
            repo_hash: repo_hash.to_string(),
            workspace_id,
            base_branch: "main".to_string(),
            base_commit_id: base_head,
            base_file_hashes: BTreeMap::new(),
            branch_bases: BTreeMap::new(),
            latest_run_branch: None,
            latest_receipt_id: None,
            run_seq: 0,
            last_apply: None,
            runs: Vec::new(),
            updated_at: Utc::now().to_rfc3339(),
        }
    };

    // Ensure workspace exists in the current backend (e.g., if data_dir changed).
    let remote_head = backend
        .ensure_workspace_and_policy(&cache.workspace_id, &prefixes)
        .await?;

    let needs_sync = cache.base_file_hashes != local_hashes || cache.base_commit_id != remote_head;
    if needs_sync {
        let remote_entries = backend
            .load_entries_at(&cache.workspace_id, &cache.base_branch, false)
            .await?;
        let new_head = backend
            .sync_entries_incremental(
                &cache.workspace_id,
                &cache.base_branch,
                &local_entries,
                &remote_entries,
            )
            .await?;
        cache.base_commit_id = new_head;
        cache.base_file_hashes = local_hashes;
        cache.updated_at = Utc::now().to_rfc3339();
        save_repo_cache(cache_path, &cache)?;
    }

    Ok((cache, policy))
}

fn push_run_record(cache: &mut RepoCacheState, rec: RepoRunRecord, set_latest: bool) {
    const MAX_TOTAL_RUN_HISTORY: usize = 512;
    if set_latest {
        cache.latest_run_branch = Some(rec.branch.clone());
        cache.latest_receipt_id = rec.receipt_id.clone();
    }
    cache.runs.push(rec);
    while cache.runs.len() > MAX_RUN_HISTORY {
        if let Some(idx) = cache.runs.iter().position(|r| !r.kept) {
            cache.runs.remove(idx);
        } else if cache.runs.len() > MAX_TOTAL_RUN_HISTORY {
            cache.runs.remove(0);
        } else {
            break;
        }
    }
    cache.updated_at = Utc::now().to_rfc3339();
}

// ---------------------------------------------------------------------------
// Verb 1: `kelson run`
// ---------------------------------------------------------------------------

pub async fn cmd_run(opts: RunOptions) -> Result<i32> {
    if opts.command.is_empty() {
        bail!("missing command; usage: kelson run [--net ...] [--secret ENV@host] -- <cmd...>");
    }
    let cwd = match opts.dir {
        Some(ref d) => cli_dx::expand_tilde(d),
        None => std::env::current_dir().context("failed to determine current directory")?,
    };
    let (repo_root, repo_hash, cache_path) = repo_cache_path_for_dir(&cwd)?;

    let secrets = parse_secret_bindings(&opts.secrets)?;
    let (network, allowed_hosts) = parse_network_flags(&opts.net, &secrets)?;
    let require_net_isolation = explicit_net_isolation_requested(&opts.net, &network);
    let explicit_network = !opts.net.is_empty() || network != NetworkMode::None;
    let secret_hook = (!secrets.is_empty() || network == NetworkMode::EgressAllowlist)
        .then(|| Arc::new(CliSecretEgressHook::new(secrets.clone())));
    let hook_trait: Option<Arc<dyn EgressRequestHook>> = secret_hook
        .as_ref()
        .map(|h| Arc::clone(h) as Arc<dyn EgressRequestHook>);

    let (backend, _data_dir) = CliBackend::connect(
        opts.url.as_deref(),
        opts.data_dir.as_deref(),
        opts.api_key.as_deref(),
        hook_trait,
        ConnectPolicy {
            needs_compute: true,
            has_secrets: !secrets.is_empty(),
            require_net_isolation,
            remote_only: false,
        },
    )
    .await?;

    let (mut cache, _policy) =
        sync_repo_base(&backend, &repo_root, &repo_hash, &cache_path).await?;

    cache.run_seq = cache.run_seq.saturating_add(1);
    let run_branch = match opts
        .branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => {
            kelson_core::validate_identifier("branch", explicit, true)?;
            explicit.to_string()
        }
        None => format!(
            "run-{:02}-{}",
            cache.run_seq,
            &Uuid::now_v7().simple().to_string()[..6]
        ),
    };

    // Fork O(1) isolated run branch from base_branch (never mutating host cwd or main).
    // On repeated runs against the same explicit `--branch`, preserve the initial base_commit_id
    // so `kelson diff <branch>` and `kelson apply <branch>` keep all cumulative changes since run #1.
    let (pre_run_head, branch_base_commit_id) =
        match backend.head(&cache.workspace_id, &run_branch).await {
            Ok(h) if opts.branch.is_some() => {
                let orig_base = cache
                    .branch_bases
                    .get(&run_branch)
                    .cloned()
                    .or_else(|| {
                        cache
                            .runs
                            .iter()
                            .find(|r| r.branch == run_branch)
                            .map(|r| r.base_commit_id.clone())
                    })
                    .unwrap_or_else(|| cache.base_commit_id.clone());
                (h, orig_base)
            }
            _ => {
                let forked = backend
                    .fork_branch(&cache.workspace_id, &cache.base_branch, &run_branch)
                    .await?;
                (forked.clone(), forked)
            }
        };
    cache
        .branch_bases
        .entry(run_branch.clone())
        .or_insert_with(|| branch_base_commit_id.clone());

    // Inject ONLY cryptographic placeholders into sandbox env (never real host secrets).
    let mut env = BTreeMap::new();
    for s in &secrets {
        env.insert(s.env_var.clone(), s.placeholder.clone());
    }

    let outcome = backend
        .exec_command(
            &cache.workspace_id,
            &run_branch,
            &opts.command,
            env,
            network,
            explicit_network,
            allowed_hosts,
            opts.image.clone(),
            secret_hook.as_ref(),
        )
        .await?;

    // Replay command stdout/stderr faithfully.
    let _ = std::io::stdout().write_all(&outcome.stdout);
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().write_all(&outcome.stderr);
    let _ = std::io::stderr().flush();

    let (added, modified, deleted, changed_files) = if pre_run_head != outcome.post_commit_id {
        let base_entries = backend
            .load_entries_at(&cache.workspace_id, &pre_run_head, true)
            .await?;
        let post_entries = backend
            .load_entries_at(&cache.workspace_id, &outcome.post_commit_id, true)
            .await?;
        diff_counts_and_paths(&base_entries, &post_entries)
    } else {
        (0, 0, 0, Vec::new())
    };

    push_run_record(
        &mut cache,
        RepoRunRecord {
            branch: run_branch.clone(),
            base_commit_id: branch_base_commit_id,
            post_commit_id: outcome.post_commit_id.clone(),
            receipt_id: outcome.receipt_id.clone(),
            exit_code: outcome.exit_code,
            added,
            modified,
            deleted,
            changed_files,
            kept: opts.keep,
            created_at: Utc::now().to_rfc3339(),
        },
        true,
    );
    save_repo_cache(&cache_path, &cache)?;

    if outcome.exit_code == 127 {
        let (is_docker, default_img) = backend.docker_hint_info().await;
        let effective_img = opts.image.as_deref().or(default_img.as_deref());
        cli_dx::maybe_print_docker_exit_127_hint(outcome.exit_code, is_docker, effective_img);
    }

    // Status footer goes strictly to stderr so `kelson run -- ... | jq` keeps pure command stdout.
    let style = TermStyle::stderr();
    let status_badge = if outcome.exit_code == 0 {
        style.green("✓")
    } else {
        style.red("✗")
    };
    let rcpt_label = outcome.receipt_id.as_deref().unwrap_or("rcpt_unavailable");
    let plus_count = added + modified;
    eprintln!(
        "{status_badge} exit {} · +{plus_count}/-{deleted} files · receipt {rcpt_label}",
        outcome.exit_code
    );
    eprintln!("Next: kelson diff {run_branch}  |  kelson apply {run_branch}  |  kelson rollback");

    Ok(outcome.exit_code)
}

// ---------------------------------------------------------------------------
// Verb 2: `kelson fork -n <count>`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
struct ForkLaneResult {
    branch: String,
    exit_code: i32,
    duration_ms: f64,
    added: usize,
    modified: usize,
    deleted: usize,
    changed_files: Vec<String>,
    base_commit_id: String,
    post_commit_id: String,
    receipt_id: Option<String>,
    stdout: String,
    stderr: String,
}

pub async fn cmd_fork(opts: ForkOptions) -> Result<i32> {
    if opts.command.is_empty() {
        bail!("missing command; usage: kelson fork -n <count> -- <cmd...>");
    }
    if opts.count == 0 || opts.count > 32 {
        bail!("--count (-n) must be between 1 and 32 (got {})", opts.count);
    }
    let cwd = match opts.dir {
        Some(ref d) => cli_dx::expand_tilde(d),
        None => std::env::current_dir().context("failed to determine current directory")?,
    };
    let (repo_root, repo_hash, cache_path) = repo_cache_path_for_dir(&cwd)?;

    let secrets = parse_secret_bindings(&opts.secrets)?;
    let (network, allowed_hosts) = parse_network_flags(&opts.net, &secrets)?;
    let require_net_isolation = explicit_net_isolation_requested(&opts.net, &network);
    let explicit_network = !opts.net.is_empty() || network != NetworkMode::None;
    let secret_hook = (!secrets.is_empty() || network == NetworkMode::EgressAllowlist)
        .then(|| Arc::new(CliSecretEgressHook::new(secrets.clone())));
    let hook_trait: Option<Arc<dyn EgressRequestHook>> = secret_hook
        .as_ref()
        .map(|h| Arc::clone(h) as Arc<dyn EgressRequestHook>);

    let (backend, _data_dir) = CliBackend::connect(
        opts.url.as_deref(),
        opts.data_dir.as_deref(),
        opts.api_key.as_deref(),
        hook_trait,
        ConnectPolicy {
            needs_compute: true,
            has_secrets: !secrets.is_empty(),
            require_net_isolation,
            remote_only: false,
        },
    )
    .await?;
    let backend = Arc::new(backend);

    let (mut cache, _policy) =
        sync_repo_base(&backend, &repo_root, &repo_hash, &cache_path).await?;
    cache.run_seq = cache.run_seq.saturating_add(1);
    let prefix = match opts
        .prefix
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(p) => {
            kelson_core::validate_identifier("branch", p, true)?;
            p.to_string()
        }
        None => format!("fork-{}", cache.run_seq),
    };

    // O(1) fork N branches from current repo base commit; if a branch with the requested
    // `--branch <prefix>` already exists from an earlier run, cleanly reset it to base_commit_id.
    let mut branch_specs: Vec<(usize, String, String)> = Vec::with_capacity(opts.count);
    let fork_started = Instant::now();
    for i in 1..=opts.count {
        let br = format!("{prefix}-{i}");
        let base_head = if backend.head(&cache.workspace_id, &br).await.is_ok() {
            let (_, reset_head) = backend
                .rollback_branch(&cache.workspace_id, &br, &cache.base_commit_id)
                .await?;
            reset_head
        } else {
            backend
                .fork_branch(&cache.workspace_id, &cache.base_branch, &br)
                .await?
        };
        cache.branch_bases.insert(br.clone(), base_head.clone());
        branch_specs.push((i, br, base_head));
    }
    let fork_ms = fork_started.elapsed().as_secs_f64() * 1000.0;

    let base_entries = Arc::new(
        backend
            .load_entries_at(&cache.workspace_id, &cache.base_commit_id, true)
            .await?,
    );

    let mut env = BTreeMap::new();
    for s in &secrets {
        env.insert(s.env_var.clone(), s.placeholder.clone());
    }

    // Run <cmd> concurrently across all N branches.
    let mut join_set = tokio::task::JoinSet::new();
    for (idx, br, base_head) in branch_specs {
        let b_arc = Arc::clone(&backend);
        let ws_id = cache.workspace_id.clone();
        let argv = opts.command.clone();
        let mut lane_env = env.clone();
        lane_env.insert("KELSON_FORK_INDEX".to_string(), idx.to_string());
        lane_env.insert("KELSON_BRANCH".to_string(), br.clone());
        let lane_net = network.clone();
        let lane_explicit_net = explicit_network;
        let allowed = allowed_hosts.clone();
        let img = opts.image.clone();
        let hook = secret_hook.clone();
        let base_entries_c = Arc::clone(&base_entries);

        join_set.spawn(async move {
            let t0 = Instant::now();
            let outcome = b_arc
                .exec_command(
                    &ws_id,
                    &br,
                    &argv,
                    lane_env,
                    lane_net,
                    lane_explicit_net,
                    allowed,
                    img,
                    hook.as_ref(),
                )
                .await?;
            let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let (added, modified, deleted, changed_files) = if base_head != outcome.post_commit_id {
                let post_entries = b_arc
                    .load_entries_at(&ws_id, &outcome.post_commit_id, true)
                    .await?;
                diff_counts_and_paths(&base_entries_c, &post_entries)
            } else {
                (0, 0, 0, Vec::new())
            };
            Ok::<(usize, ForkLaneResult), anyhow::Error>((
                idx,
                ForkLaneResult {
                    branch: br,
                    exit_code: outcome.exit_code,
                    duration_ms: if outcome.duration_ms > 0.0 {
                        outcome.duration_ms
                    } else {
                        wall_ms
                    },
                    added,
                    modified,
                    deleted,
                    changed_files,
                    base_commit_id: base_head,
                    post_commit_id: outcome.post_commit_id,
                    receipt_id: outcome.receipt_id,
                    stdout: String::from_utf8_lossy(&outcome.stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&outcome.stderr).into_owned(),
                },
            ))
        });
    }

    let mut lanes: Vec<(usize, ForkLaneResult)> = Vec::with_capacity(opts.count);
    while let Some(joined) = join_set.join_next().await {
        let pair = joined.context("fork worker task panicked")??;
        lanes.push(pair);
    }
    lanes.sort_by_key(|(idx, _)| *idx);
    let results: Vec<ForkLaneResult> = lanes.into_iter().map(|(_, r)| r).collect();

    let winner = results
        .iter()
        .find(|r| r.exit_code == 0)
        .or_else(|| results.first())
        .map(|r| r.branch.clone())
        .unwrap_or_else(|| format!("{prefix}-1"));

    for r in &results {
        let is_winner = r.branch == winner;
        push_run_record(
            &mut cache,
            RepoRunRecord {
                branch: r.branch.clone(),
                base_commit_id: r.base_commit_id.clone(),
                post_commit_id: r.post_commit_id.clone(),
                receipt_id: r.receipt_id.clone(),
                exit_code: r.exit_code,
                added: r.added,
                modified: r.modified,
                deleted: r.deleted,
                changed_files: r.changed_files.clone(),
                kept: false,
                created_at: Utc::now().to_rfc3339(),
            },
            is_winner,
        );
    }
    save_repo_cache(&cache_path, &cache)?;

    if opts.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "workspace_id": cache.workspace_id,
                "fork_ms": fork_ms,
                "winner": winner,
                "lanes": results,
            }))?
        );
    } else {
        println!(
            "{:<18} | {:<4} | {:<10} | {:<8} | RECEIPT",
            "BRANCH", "EXIT", "DURATION", "CHANGED"
        );
        for r in &results {
            let changed = format!("+{}/-{}", r.added + r.modified, r.deleted);
            let rcpt = r.receipt_id.as_deref().unwrap_or("-");
            println!(
                "{:<18} | {:<4} | {:>7.1} ms | {:<8} | {}",
                r.branch, r.exit_code, r.duration_ms, changed, rcpt
            );
        }
        for r in &results {
            if r.exit_code != 0 && (!r.stderr.trim().is_empty() || !r.stdout.trim().is_empty()) {
                eprintln!("\n--- {} (exit {}) ---", r.branch, r.exit_code);
                if !r.stderr.trim().is_empty() {
                    eprint!("{}", r.stderr);
                    if !r.stderr.ends_with('\n') {
                        eprintln!();
                    }
                }
                if !r.stdout.trim().is_empty() {
                    eprint!("{}", r.stdout);
                    if !r.stdout.ends_with('\n') {
                        eprintln!();
                    }
                }
            }
        }
        println!("Next: kelson diff {winner}  |  kelson apply {winner}");
    }

    let any_ok = results.iter().any(|r| r.exit_code == 0);
    Ok(if any_ok { 0 } else { 1 })
}

// ---------------------------------------------------------------------------
// Verb 3: `kelson diff [<branch|receipt>] [--against <ref>] [--stat]`
// ---------------------------------------------------------------------------

async fn resolve_target_commits(
    backend: &CliBackend,
    cache: &RepoCacheState,
    data_dir: &Path,
    target: Option<&str>,
    against: Option<&str>,
) -> Result<(String, String, String, String)> {
    // Returns (ws_id, label, from_commit, to_commit)
    let target_str = match target.map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => t.to_string(),
        None => cache.latest_run_branch.clone().ok_or_else(|| {
            anyhow!("no prior `kelson run` found for this repo; pass a branch or receipt ID")
        })?,
    };

    if target_str.starts_with("rcpt_") {
        let signed = backend
            .fetch_receipt(&target_str, data_dir)
            .await?
            .ok_or_else(|| anyhow!("receipt '{target_str}' not found"))?;
        let ws_id = signed.receipt.workspace_id.clone();
        let from_commit = match against.map(str::trim).filter(|s| !s.is_empty()) {
            Some(ref_str) => resolve_ref_commit(backend, &ws_id, ref_str).await?,
            None => signed.receipt.pre_commit_id.clone(),
        };
        return Ok((
            ws_id,
            target_str,
            from_commit,
            signed.receipt.post_commit_id,
        ));
    }

    let ws_id = cache.workspace_id.clone();
    let to_commit = resolve_ref_commit(backend, &ws_id, &target_str).await?;
    let from_commit = match against.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ref_str) => resolve_ref_commit(backend, &ws_id, ref_str).await?,
        None => cache
            .branch_bases
            .get(&target_str)
            .cloned()
            .or_else(|| {
                cache
                    .runs
                    .iter()
                    .find(|r| r.branch == target_str)
                    .map(|r| r.base_commit_id.clone())
            })
            .unwrap_or_else(|| cache.base_commit_id.clone()),
    };
    Ok((ws_id, target_str, from_commit, to_commit))
}

async fn resolve_ref_commit(backend: &CliBackend, ws_id: &str, ref_str: &str) -> Result<String> {
    if let Ok(head) = backend.head(ws_id, ref_str).await
        && !head.is_empty()
    {
        return Ok(head);
    }
    if backend.commit_exists(ws_id, ref_str).await? {
        return Ok(ref_str.to_string());
    }
    bail!("branch or commit '{ref_str}' not found")
}

pub async fn cmd_fast_diff(opts: FastDiffOptions) -> Result<()> {
    let cwd = match opts.dir {
        Some(ref d) => cli_dx::expand_tilde(d),
        None => std::env::current_dir().context("failed to determine current directory")?,
    };
    let (repo_root, _, _) = repo_cache_path_for_dir(&cwd)?;
    let (backend, data_dir) = CliBackend::connect(
        opts.url.as_deref(),
        opts.data_dir.as_deref(),
        opts.api_key.as_deref(),
        None,
        ConnectPolicy::storage_only(),
    )
    .await?;

    let (ws_id, _label, from_commit, to_commit) = if let Some(rcpt) = opts
        .target
        .as_deref()
        .map(str::trim)
        .filter(|s| s.starts_with("rcpt_"))
    {
        let signed = backend
            .fetch_receipt(rcpt, &data_dir)
            .await?
            .ok_or_else(|| anyhow!("receipt '{rcpt}' not found"))?;
        let ws_id = signed.receipt.workspace_id.clone();
        let from_c = match opts
            .against
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(r) => resolve_ref_commit(&backend, &ws_id, r).await?,
            None => signed.receipt.pre_commit_id.clone(),
        };
        (
            ws_id,
            rcpt.to_string(),
            from_c,
            signed.receipt.post_commit_id,
        )
    } else {
        let cache = load_repo_cache(&repo_root)?.ok_or_else(|| {
            anyhow!(
                "no Kelson state found for {}; run `kelson run -- <cmd>` first",
                repo_root.display()
            )
        })?;
        resolve_target_commits(
            &backend,
            &cache,
            &data_dir,
            opts.target.as_deref(),
            opts.against.as_deref(),
        )
        .await?
    };

    if opts.stat {
        let base_entries = backend.load_entries_at(&ws_id, &from_commit, true).await?;
        let post_entries = backend.load_entries_at(&ws_id, &to_commit, true).await?;
        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut deleted = Vec::new();
        for (p, h) in &post_entries {
            match base_entries.get(p) {
                None => added.push(p.clone()),
                Some(b) if hash_local_entry(b) != hash_local_entry(h) => modified.push(p.clone()),
                _ => {}
            }
        }
        for p in base_entries.keys() {
            if !post_entries.contains_key(p) {
                deleted.push(p.clone());
            }
        }
        let style = TermStyle::stdout();
        for p in &added {
            println!("{} {p}", style.green("A"));
        }
        for p in &modified {
            println!("{} {p}", style.yellow("M"));
        }
        for p in &deleted {
            println!("{} {p}", style.red("D"));
        }
        println!(
            "{} file(s) changed (+{} added, ~{} modified, -{} deleted)",
            added.len() + modified.len() + deleted.len(),
            added.len(),
            modified.len(),
            deleted.len()
        );
        return Ok(());
    }

    let patch = backend
        .unified_patch(&ws_id, &from_commit, &to_commit)
        .await?;
    if patch.trim().is_empty() {
        println!("(no differences)");
    } else {
        print!("{patch}");
        if !patch.ends_with('\n') {
            println!();
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Verb 4: `kelson apply [<branch|receipt>] [--dry-run] [--patch]`
// ---------------------------------------------------------------------------

pub async fn cmd_apply(opts: ApplyOptions) -> Result<()> {
    let cwd = match opts.dir {
        Some(ref d) => cli_dx::expand_tilde(d),
        None => std::env::current_dir().context("failed to determine current directory")?,
    };
    let (repo_root, _, cache_path) = repo_cache_path_for_dir(&cwd)?;
    let mut cache = load_repo_cache(&repo_root)?.ok_or_else(|| {
        anyhow!(
            "no Kelson state found for {}; run `kelson run -- <cmd>` first",
            repo_root.display()
        )
    })?;
    let (policy, _) = default_cli_policy(&repo_root)?;

    let (backend, data_dir) = CliBackend::connect(
        opts.url.as_deref(),
        opts.data_dir.as_deref(),
        opts.api_key.as_deref(),
        None,
        ConnectPolicy::storage_only(),
    )
    .await?;

    let (ws_id, target_label, from_commit, to_commit) =
        resolve_target_commits(&backend, &cache, &data_dir, opts.target.as_deref(), None).await?;

    // Reject applying a receipt produced for a different repository/workspace.
    if ws_id != cache.workspace_id {
        bail!(
            "refusing to apply '{target_label}': receipt workspace '{ws_id}' does not match current repository workspace '{}' ({})",
            cache.workspace_id,
            repo_root.display()
        );
    }

    if opts.patch {
        let patch = backend
            .unified_patch(&ws_id, &from_commit, &to_commit)
            .await?;
        print!("{patch}");
        if !patch.is_empty() && !patch.ends_with('\n') {
            println!();
        }
        return Ok(());
    }

    let base_entries = backend.load_entries_at(&ws_id, &from_commit, true).await?;
    let target_entries = backend.load_entries_at(&ws_id, &to_commit, true).await?;

    let mut to_add: Vec<(String, LocalEntryKind)> = Vec::new();
    let mut to_modify: Vec<(String, LocalEntryKind)> = Vec::new();
    let mut to_delete: Vec<String> = Vec::new();

    for (path, tgt) in &target_entries {
        if policy.classify(path) == SubtreeClass::ScratchBlock {
            continue;
        }
        match base_entries.get(path) {
            None => to_add.push((path.clone(), tgt.clone())),
            Some(base) if hash_local_entry(base) != hash_local_entry(tgt) => {
                to_modify.push((path.clone(), tgt.clone()));
            }
            _ => {}
        }
    }
    for path in base_entries.keys() {
        if policy.classify(path) == SubtreeClass::ScratchBlock {
            continue;
        }
        if !target_entries.contains_key(path) {
            to_delete.push(path.clone());
        }
    }

    if to_add.is_empty() && to_modify.is_empty() && to_delete.is_empty() {
        println!("Nothing to apply from '{target_label}' (0 Source files changed).");
        return Ok(());
    }

    // Conflict check: verify EVERY touched host path still matches its exact base_commit hash
    // (treating directories/FIFOs/sockets as conflicts unless a directory will be completely
    // emptied and pruned by `to_delete`) and capture original entries for rollback.
    let delete_set: BTreeSet<String> = to_delete.iter().cloned().collect();
    let mut conflicts: Vec<String> = Vec::new();
    let mut originals: BTreeMap<String, Option<LocalEntryKind>> = BTreeMap::new();
    for (path, _) in &to_add {
        match host_entry_at(&repo_root, path, Some(&delete_set))? {
            HostEntry::Missing => {
                originals.insert(path.clone(), None);
            }
            HostEntry::Known(_) => {
                conflicts.push(format!("{path} (created on host since run)"));
            }
            HostEntry::Special("directory")
                if dir_will_be_emptied_by_deletes(&repo_root, path, &delete_set)? =>
            {
                originals.insert(path.clone(), None);
            }
            HostEntry::Special(kind) => {
                conflicts.push(format!(
                    "{path} (existing {kind} on host conflicts with file to add)"
                ));
            }
        }
    }
    for (path, _) in &to_modify {
        let expected_hash = base_entries.get(path).map(hash_local_entry);
        match host_entry_at(&repo_root, path, None)? {
            HostEntry::Known(entry) => {
                if Some(hash_local_entry(&entry)) != expected_hash {
                    conflicts.push(format!("{path} (modified on host since run)"));
                } else {
                    originals.insert(path.clone(), Some(entry));
                }
            }
            HostEntry::Missing => {
                conflicts.push(format!("{path} (deleted on host since run)"));
            }
            HostEntry::Special(kind) => {
                conflicts.push(format!("{path} (replaced by {kind} on host since run)"));
            }
        }
    }
    for path in &to_delete {
        let expected_hash = base_entries.get(path).map(hash_local_entry);
        match host_entry_at(&repo_root, path, None)? {
            HostEntry::Known(entry) => {
                if Some(hash_local_entry(&entry)) != expected_hash {
                    conflicts.push(format!(
                        "{path} (modified on host since run, refusing to delete)"
                    ));
                } else {
                    originals.insert(path.clone(), Some(entry));
                }
            }
            HostEntry::Missing => {
                if expected_hash.is_some() {
                    conflicts.push(format!(
                        "{path} (deleted on host since run, refusing to delete)"
                    ));
                } else {
                    originals.insert(path.clone(), None);
                }
            }
            HostEntry::Special(kind) => {
                conflicts.push(format!(
                    "{path} (replaced by {kind} on host, refusing to delete)"
                ));
            }
        }
    }

    if !conflicts.is_empty() {
        bail!(
            "conflict: host files changed since run base (refusing to clobber local edits):\n  - {}\nTip: inspect with `kelson diff {target_label}` or export patch with `kelson apply {target_label} --patch`",
            conflicts.join("\n  - ")
        );
    }

    // Validate full symlink chains AND verify NO host ancestor under repo_root is a symlink or
    // non-directory BEFORE writing any file.
    let all_writes: Vec<(String, LocalEntryKind)> =
        to_add.iter().chain(to_modify.iter()).cloned().collect();
    let (existing_host_entries, _) = scan_local_project(&repo_root, &policy)?;
    validate_host_mutation_safety(&repo_root, &existing_host_entries, &all_writes, &to_delete)?;

    if opts.dry_run {
        for (p, _) in &to_add {
            println!("[add]    {p}");
        }
        for (p, _) in &to_modify {
            println!("[modify] {p}");
        }
        for p in &to_delete {
            println!("[delete] {p}");
        }
        println!(
            "Dry run complete: +{} add, ~{} modify, -{} delete (0 files written).",
            to_add.len(),
            to_modify.len(),
            to_delete.len()
        );
        return Ok(());
    }

    // Apply atomically to host cwd, rolling back already-written files if any error occurs mid-apply.
    let canon_root = std::fs::canonicalize(&repo_root)?;
    let mut touched_files: Vec<String> = Vec::new();
    let mut created_dirs: Vec<PathBuf> = Vec::new();
    let apply_res: Result<()> = (|| {
        for path in &to_delete {
            let clean = sanitize_sync_rel_path(path)
                .ok_or_else(|| anyhow!("refusing to delete unsafe or reserved path: '{path}'"))?;
            verify_host_ancestors_safe(&canon_root, &clean)?;
            let dest = canon_root.join(&clean);
            if let Ok(meta) = std::fs::symlink_metadata(&dest) {
                if meta.file_type().is_dir() {
                    bail!("refusing to remove directory '{clean}' during apply");
                }
                std::fs::remove_file(&dest)?;
                prune_empty_parent_dirs(&canon_root, &dest);
            }
            touched_files.push(path.clone());
        }
        for (path, entry) in &all_writes {
            write_host_entry_safe(&canon_root, path, entry, &mut created_dirs)?;
            touched_files.push(path.clone());
        }
        Ok(())
    })();

    if let Err(err) = apply_res {
        rollback_host_mutations(&canon_root, &touched_files, &originals, &created_dirs);
        return Err(err.context("apply failed mid-operation (host changes rolled back)"));
    }

    touched_files.sort();
    touched_files.dedup();

    // Update repo's main branch & out-of-repo cache so subsequent runs and `kelson rollback` stay exact.
    let prev_base = cache.base_commit_id.clone();
    let (local_after, _) = scan_local_project(&repo_root, &policy)?;
    let remote_main = backend
        .load_entries_at(&cache.workspace_id, &cache.base_branch, false)
        .await?;
    let new_base = backend
        .sync_entries_incremental(
            &cache.workspace_id,
            &cache.base_branch,
            &local_after,
            &remote_main,
        )
        .await?;
    let previous_branch_base = if !target_label.starts_with("rcpt_") {
        cache.branch_bases.insert(target_label.clone(), to_commit)
    } else {
        None
    };
    cache.last_apply = Some(ApplyBackupRecord {
        previous_base_commit_id: prev_base,
        new_base_commit_id: new_base.clone(),
        applied_branch: target_label.clone(),
        touched_files,
        previous_branch_base,
        applied_at: Utc::now().to_rfc3339(),
    });
    cache.base_commit_id = new_base;
    cache.base_file_hashes = hash_map_from_entries(&local_after);
    cache.updated_at = Utc::now().to_rfc3339();
    save_repo_cache(&cache_path, &cache)?;

    let style = TermStyle::stdout();
    println!(
        "{} applied '{target_label}' (+{} added, ~{} modified, -{} deleted)",
        style.green("✓"),
        to_add.len(),
        to_modify.len(),
        to_delete.len()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Verb 5: `kelson rollback [<rev|branch|receipt>]`
// ---------------------------------------------------------------------------

pub async fn cmd_rollback(opts: RollbackOptions) -> Result<()> {
    let cwd = match opts.dir {
        Some(ref d) => cli_dx::expand_tilde(d),
        None => std::env::current_dir().context("failed to determine current directory")?,
    };
    let (repo_root, _, cache_path) = repo_cache_path_for_dir(&cwd)?;
    let mut cache = load_repo_cache(&repo_root)?.ok_or_else(|| {
        anyhow!(
            "no Kelson state found for {}; run `kelson run -- <cmd>` first",
            repo_root.display()
        )
    })?;
    let (policy, _) = default_cli_policy(&repo_root)?;

    let (backend, data_dir) = CliBackend::connect(
        opts.url.as_deref(),
        opts.data_dir.as_deref(),
        opts.api_key.as_deref(),
        None,
        ConnectPolicy::storage_only(),
    )
    .await?;

    let style = TermStyle::stdout();

    // Case A: Explicit receipt ID, branch name, or commit hash.
    if let Some(target_raw) = opts
        .target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (ws_id, branch_name, target_commit) = if target_raw.starts_with("rcpt_") {
            let signed = backend
                .fetch_receipt(target_raw, &data_dir)
                .await?
                .ok_or_else(|| anyhow!("receipt '{target_raw}' not found"))?;
            let br = opts
                .branch
                .clone()
                .unwrap_or_else(|| signed.receipt.branch.clone());
            (
                signed.receipt.workspace_id,
                br,
                signed.receipt.pre_commit_id,
            )
        } else if opts.branch.is_none()
            && (cache.branch_bases.contains_key(target_raw)
                || cache.runs.iter().any(|r| r.branch == target_raw)
                || backend.head(&cache.workspace_id, target_raw).await.is_ok())
        {
            // Explicit branch name target (e.g. `kelson rollback exp`): rewind that branch
            // to its recorded pre-run base commit.
            let base_commit = cache
                .branch_bases
                .get(target_raw)
                .cloned()
                .or_else(|| {
                    cache
                        .runs
                        .iter()
                        .find(|r| r.branch == target_raw)
                        .map(|r| r.base_commit_id.clone())
                })
                .unwrap_or_else(|| cache.base_commit_id.clone());
            (
                cache.workspace_id.clone(),
                target_raw.to_string(),
                base_commit,
            )
        } else {
            let br = opts
                .branch
                .clone()
                .or_else(|| cache.latest_run_branch.clone())
                .unwrap_or_else(|| cache.base_branch.clone());
            (cache.workspace_id.clone(), br, target_raw.to_string())
        };

        let (prev_head, new_head) = backend
            .rollback_branch(&ws_id, &branch_name, &target_commit)
            .await?;
        if ws_id == cache.workspace_id && branch_name == cache.base_branch {
            let rolled_entries = backend.load_entries_at(&ws_id, &new_head, true).await?;
            cache.base_commit_id = new_head.clone();
            cache.base_file_hashes = hash_map_from_entries(&rolled_entries);
            cache.updated_at = Utc::now().to_rfc3339();
            save_repo_cache(&cache_path, &cache)?;
        }
        println!(
            "{} rolled back {ws_id}@{branch_name}: {} -> {}",
            style.green("✓"),
            prev_head.chars().take(12).collect::<String>(),
            new_head.chars().take(12).collect::<String>()
        );
        return Ok(());
    }

    // Case B: Omitted target & last action was `kelson apply` -> check post-apply host edits,
    // then safely restore host files + rewind `main`!
    if let Some(backup) = cache.last_apply.clone() {
        let applied_entries = backend
            .load_entries_at(&cache.workspace_id, &backup.new_base_commit_id, true)
            .await?;
        let target_entries = backend
            .load_entries_at(&cache.workspace_id, &backup.previous_base_commit_id, true)
            .await?;

        let mut conflicts: Vec<String> = Vec::new();
        let mut originals: BTreeMap<String, Option<LocalEntryKind>> = BTreeMap::new();
        let mut writes: Vec<(String, LocalEntryKind)> = Vec::new();
        let mut deletes: Vec<String> = Vec::new();
        let mut touched_source_paths: Vec<String> = Vec::new();

        for path in &backup.touched_files {
            if policy.classify(path) == SubtreeClass::ScratchBlock {
                continue;
            }
            touched_source_paths.push(path.clone());
            match target_entries.get(path) {
                Some(entry) => writes.push((path.clone(), entry.clone())),
                None => deletes.push(path.clone()),
            }
        }
        let delete_set: BTreeSet<String> = deletes.iter().cloned().collect();

        for path in &touched_source_paths {
            let expected_applied = applied_entries.get(path);
            let allowed_deleted_ancestors = if expected_applied.is_none() {
                Some(&delete_set)
            } else {
                None
            };
            match host_entry_at(&repo_root, path, allowed_deleted_ancestors)? {
                HostEntry::Known(entry) => {
                    if expected_applied.map(hash_local_entry) != Some(hash_local_entry(&entry)) {
                        conflicts.push(format!("{path} (modified on host since apply)"));
                    } else {
                        originals.insert(path.clone(), Some(entry));
                    }
                }
                HostEntry::Missing => {
                    if expected_applied.is_some() {
                        conflicts.push(format!("{path} (deleted on host since apply)"));
                    } else {
                        originals.insert(path.clone(), None);
                    }
                }
                HostEntry::Special("directory")
                    if expected_applied.is_none()
                        && dir_will_be_emptied_by_deletes(&repo_root, path, &delete_set)? =>
                {
                    originals.insert(path.clone(), None);
                }
                HostEntry::Special(kind) => {
                    conflicts.push(format!("{path} (replaced by {kind} on host since apply)"));
                }
            }
        }

        if !conflicts.is_empty() {
            bail!(
                "conflict: host files changed since `kelson apply` (refusing to clobber post-apply edits):\n  - {}",
                conflicts.join("\n  - ")
            );
        }

        let (existing_host_entries, _) = scan_local_project(&repo_root, &policy)?;
        validate_host_mutation_safety(&repo_root, &existing_host_entries, &writes, &deletes)?;

        let canon_root = std::fs::canonicalize(&repo_root)?;
        let mut applied_paths: Vec<String> = Vec::new();
        let mut created_dirs: Vec<PathBuf> = Vec::new();
        let restore_res: Result<()> = (|| {
            for path in &deletes {
                let clean = sanitize_sync_rel_path(path).ok_or_else(|| {
                    anyhow!("refusing to delete unsafe or reserved path: '{path}'")
                })?;
                verify_host_ancestors_safe(&canon_root, &clean)?;
                let dest = canon_root.join(&clean);
                if let Ok(meta) = std::fs::symlink_metadata(&dest) {
                    if meta.file_type().is_dir() {
                        bail!("refusing to remove directory '{clean}' during rollback");
                    }
                    std::fs::remove_file(&dest)?;
                    prune_empty_parent_dirs(&canon_root, &dest);
                }
                applied_paths.push(path.clone());
            }
            for (path, entry) in &writes {
                write_host_entry_safe(&canon_root, path, entry, &mut created_dirs)?;
                applied_paths.push(path.clone());
            }
            Ok(())
        })();

        if let Err(err) = restore_res {
            rollback_host_mutations(&canon_root, &applied_paths, &originals, &created_dirs);
            return Err(err.context("rollback failed mid-operation (host state preserved)"));
        }

        let (prev_head, new_head) = backend
            .rollback_branch(
                &cache.workspace_id,
                &cache.base_branch,
                &backup.previous_base_commit_id,
            )
            .await?;
        let (local_after, _) = scan_local_project(&repo_root, &policy)?;
        cache.last_apply = None;
        if let Some(prev_br_base) = backup.previous_branch_base {
            cache
                .branch_bases
                .insert(backup.applied_branch.clone(), prev_br_base);
        }
        cache.base_commit_id = new_head.clone();
        cache.base_file_hashes = hash_map_from_entries(&local_after);
        cache.updated_at = Utc::now().to_rfc3339();
        save_repo_cache(&cache_path, &cache)?;
        println!(
            "{} rolled back applied changes from '{}' ({} -> {}, {} file(s) restored)",
            style.green("✓"),
            backup.applied_branch,
            prev_head.chars().take(12).collect::<String>(),
            new_head.chars().take(12).collect::<String>(),
            backup.touched_files.len()
        );
        return Ok(());
    }

    // Case C: Omitted target & no pending apply backup -> roll back latest run branch to its pre-run commit!
    let last_run = cache.runs.last().cloned().ok_or_else(|| {
        anyhow!(
            "no run or apply history to roll back; pass an explicit commit, branch, or receipt ID"
        )
    })?;
    let branch_name = opts.branch.unwrap_or(last_run.branch);
    let target_base = cache
        .branch_bases
        .get(&branch_name)
        .cloned()
        .unwrap_or(last_run.base_commit_id);
    let (prev_head, new_head) = backend
        .rollback_branch(&cache.workspace_id, &branch_name, &target_base)
        .await?;
    println!(
        "{} rolled back {}@{branch_name}: {} -> {}",
        style.green("✓"),
        cache.workspace_id,
        prev_head.chars().take(12).collect::<String>(),
        new_head.chars().take(12).collect::<String>()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Verb 6: `kelson receipt verify <id|path> [--json] [--public-key <b64>]`
// ---------------------------------------------------------------------------

/// Reads the existing local receipt signing key's base64 public key strictly read-only
/// (never creating directories or generating a new key).
fn read_local_receipt_public_key_readonly(data_dir: &Path) -> Option<String> {
    let key_path = data_dir.join(RECEIPT_SIGNING_KEY_FILENAME);
    let bytes = std::fs::read(&key_path).ok()?;
    let kp = if bytes.len() == 32 {
        Ed25519KeyPair::from_seed_unchecked(&bytes).ok()?
    } else {
        Ed25519KeyPair::from_pkcs8(&bytes).ok()?
    };
    Some(BASE64.encode(kp.public_key().as_ref()))
}

/// Reads a locally persisted signed receipt by ID strictly read-only
/// (never creating directories or generating a signing key).
fn read_local_receipt_readonly(
    data_dir: &Path,
    receipt_id: &str,
) -> Result<Option<SignedExecutionReceipt>> {
    validate_receipt_id(receipt_id)?;
    let path = data_dir
        .join(RECEIPTS_SUBDIR)
        .join(format!("{receipt_id}.json"));
    match std::fs::read(&path) {
        Ok(raw) => {
            let parsed: SignedExecutionReceipt = serde_json::from_slice(&raw)
                .with_context(|| format!("invalid signed receipt JSON in {}", path.display()))?;
            Ok(Some(parsed))
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::PermissionDenied
                    | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(e) => {
            Err(e).with_context(|| format!("failed reading local receipt {}", path.display()))
        }
    }
}

pub async fn cmd_receipt_verify(opts: ReceiptVerifyOptions) -> Result<bool> {
    let raw_target = opts.target.trim();
    if raw_target.is_empty() {
        bail!("missing receipt ID or file path");
    }

    let explicit_data_dir = opts.data_dir.as_deref().map(cli_dx::expand_tilde);
    let effective_data_dir = resolve_data_dir(explicit_data_dir.as_deref(), None).ok();
    let local_pk = effective_data_dir
        .as_deref()
        .and_then(read_local_receipt_public_key_readonly);

    let expanded = cli_dx::expand_tilde(Path::new(raw_target));
    let signed: SignedExecutionReceipt = if expanded.is_file()
        || raw_target.ends_with(".json")
        || raw_target.contains('/')
        || raw_target.contains('\\')
    {
        let raw = std::fs::read(&expanded)
            .with_context(|| format!("failed reading receipt file {}", expanded.display()))?;
        serde_json::from_slice(&raw)
            .with_context(|| format!("invalid signed receipt JSON in {}", expanded.display()))?
    } else {
        validate_receipt_id(raw_target)?;
        let url_is_explicit = opts.url.as_deref().is_some_and(|s| !s.trim().is_empty())
            || std::env::var("KELSON_URL")
                .ok()
                .is_some_and(|s| !s.trim().is_empty());

        // Offline read-only local store first (unless --url/KELSON_URL explicitly requested remote),
        // then optional HTTP daemon fallback without ever creating local directories or keys.
        let local_hit = if url_is_explicit {
            None
        } else {
            match effective_data_dir.as_deref() {
                Some(dir) => read_local_receipt_readonly(dir, raw_target)?,
                None => None,
            }
        };
        if let Some(hit) = local_hit {
            hit
        } else {
            let daemon_url = match effective_data_dir.as_deref() {
                Some(dir) => {
                    resolve_daemon_url(
                        opts.url.as_deref(),
                        explicit_data_dir.as_deref(),
                        dir,
                        None,
                        opts.api_key.as_deref(),
                    )
                    .await
                }
                None => opts
                    .url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.trim_end_matches('/').to_string())
                    .or_else(|| {
                        std::env::var("KELSON_URL")
                            .ok()
                            .map(|s| s.trim().trim_end_matches('/').to_string())
                            .filter(|s| !s.is_empty())
                    }),
            };
            if daemon_url.is_some() {
                let (backend, data_dir) = CliBackend::connect(
                    opts.url.as_deref(),
                    opts.data_dir.as_deref(),
                    opts.api_key.as_deref(),
                    None,
                    ConnectPolicy::remote_only(),
                )
                .await?;
                backend
                    .fetch_receipt(raw_target, &data_dir)
                    .await?
                    .ok_or_else(|| {
                        anyhow!("receipt '{raw_target}' not found locally or on daemon")
                    })?
            } else {
                bail!("receipt '{raw_target}' not found locally or on daemon");
            }
        }
    };

    let pinned_pk = opts
        .public_key_b64
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let valid = match pinned_pk {
        Some(expected_pk) => verify_signed_receipt_with_key(&signed, expected_pk)?,
        None => verify_signed_receipt(&signed)?,
    };
    let matches_local_key = local_pk
        .as_deref()
        .is_some_and(|pk| pk == signed.public_key_b64.trim());
    let unpinned_warning = (pinned_pk.is_none() && valid && !matches_local_key).then(|| {
        "receipt signature is self-consistent against its embedded public key, but does NOT match this machine's local signing key (no --public-key pinned); pass --public-key <b64> to verify provenance against a trusted signer".to_string()
    });
    let report = ReceiptVerifyReport {
        receipt_id: signed.receipt.receipt_id.clone(),
        valid,
        payload_blake3: signed.payload_blake3.clone(),
        public_key_b64: signed.public_key_b64.clone(),
        matches_local_key,
        error: (!valid)
            .then(|| "Ed25519 signature or BLAKE3 payload digest verification failed".to_string()),
    };

    if opts.json {
        let mut payload = serde_json::json!({
            "verification": report,
            "receipt": signed.receipt,
        });
        if let Some(ref warn) = unpinned_warning
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert("warning".to_string(), serde_json::json!(warn));
        }
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        let style = TermStyle::stdout();
        let icon = if valid {
            style.green("✓ VALID")
        } else {
            style.red("✗ INVALID")
        };
        println!(
            "{icon} receipt {} (alg={}, workspace={}@{}, exit={})",
            signed.receipt.receipt_id,
            signed.signature_alg,
            signed.receipt.workspace_id,
            signed.receipt.branch,
            signed.receipt.exit_code
        );
        println!("  payload_blake3: {}", signed.payload_blake3);
        println!(
            "  commits:        {} -> {}",
            signed
                .receipt
                .pre_commit_id
                .chars()
                .take(12)
                .collect::<String>(),
            signed
                .receipt
                .post_commit_id
                .chars()
                .take(12)
                .collect::<String>()
        );
        println!(
            "  changed_files:  {} · egress_blocked: {}",
            signed.receipt.changed_files.len(),
            signed.receipt.egress_blocked_count
        );
        println!("  public_key_b64: {}", signed.public_key_b64);
        if let Some(ref warn) = unpinned_warning {
            eprintln!("warning: {warn}");
        }
        if let Some(ref err) = report.error {
            eprintln!("  error: {err}");
        }
    }

    Ok(valid)
}

pub async fn cmd_receipt_list(opts: ReceiptListOptions) -> Result<()> {
    let explicit_data_dir = opts.data_dir.as_deref().map(cli_dx::expand_tilde);
    let effective_data_dir = resolve_data_dir(explicit_data_dir.as_deref(), None)?;
    let daemon_url = resolve_daemon_url(
        opts.url.as_deref(),
        explicit_data_dir.as_deref(),
        &effective_data_dir,
        None,
        opts.api_key.as_deref(),
    )
    .await;

    let list = if daemon_url.is_some() {
        let (backend, _) = CliBackend::connect(
            opts.url.as_deref(),
            opts.data_dir.as_deref(),
            opts.api_key.as_deref(),
            None,
            ConnectPolicy::storage_only(),
        )
        .await?;
        backend.list_receipts(opts.limit.max(1)).await?
    } else {
        let store = ReceiptStore::open(&effective_data_dir)?;
        store.list_recent(opts.limit.max(1))?
    };

    if opts.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({ "receipts": list }))?
        );
        return Ok(());
    }
    if list.is_empty() {
        println!("No execution receipts recorded yet.");
        return Ok(());
    }
    println!(
        "{:<37} | {:<18} | {:<14} | {:<4} | FILES",
        "RECEIPT", "WORKSPACE", "BRANCH", "EXIT"
    );
    for r in &list {
        println!(
            "{:<37} | {:<18} | {:<14} | {:<4} | {}",
            r.receipt.receipt_id,
            r.receipt.workspace_id,
            r.receipt.branch,
            r.receipt.exit_code,
            r.receipt.changed_files.len()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_network_flags_and_secret_bindings_work() {
        let (mode, hosts) = parse_network_flags(&[], &[]).unwrap();
        assert_eq!(mode, NetworkMode::None);
        assert!(hosts.is_empty());

        let (mode, hosts) = parse_network_flags(
            &["allow:api.openai.com,registry.npmjs.org".to_string()],
            &[],
        )
        .unwrap();
        assert_eq!(mode, NetworkMode::EgressAllowlist);
        assert_eq!(hosts, vec!["api.openai.com", "registry.npmjs.org"]);

        let (mode, _) = parse_network_flags(&["full".to_string()], &[]).unwrap();
        assert_eq!(mode, NetworkMode::Full);

        assert!(parse_network_flags(&["allow:".to_string()], &[]).is_err());
        assert!(parse_network_flags(&["bogus".to_string()], &[]).is_err());
    }

    #[test]
    fn cli_secret_hook_injects_on_allowed_host_and_blocks_exfil_on_other_host() {
        let binding = SecretBindingSpec {
            env_var: "OPENAI_API_KEY".to_string(),
            host: "api.openai.com".to_string(),
            placeholder: "kelson_ph_0123456789abcdef01234567".to_string(),
            real_value: "sk-real-secret-value".to_string(),
        };
        let hook = CliSecretEgressHook::new(vec![binding.clone()]);

        // Allowed host -> swaps placeholder in header and allows passthrough.
        let mut allowed_hdrs = EgressHttpHeaders {
            method: "POST".to_string(),
            target: "/v1/responses".to_string(),
            host: "api.openai.com".to_string(),
            port: 443,
            headers: vec![(
                "Authorization".to_string(),
                format!("Bearer {}", binding.placeholder),
            )],
            content_length: Some(10),
            chunked: false,
            upgrade_tls: false,
        };
        let mode = hook.on_http_headers(None, &mut allowed_hdrs).unwrap();
        assert_eq!(mode, BodyInspectionMode::StreamPassthrough);
        assert_eq!(allowed_hdrs.headers[0].1, "Bearer sk-real-secret-value");
        assert!(
            allowed_hdrs.upgrade_tls,
            "plain HTTP secret injection must force upgrade_tls = true"
        );
        assert_eq!(hook.injected_count(), 1);
        assert_eq!(hook.blocked_count(), 0);

        // Buffered on_http_request path must also set upgrade_tls = true on secret injection.
        let mut buffered_req = EgressHttpRequest {
            method: "POST".to_string(),
            target_host: "api.openai.com".to_string(),
            target_port: 80,
            request_target: "/v1/responses".to_string(),
            headers: vec![(
                "Authorization".to_string(),
                format!("Bearer {}", binding.placeholder),
            )],
            body: Vec::new(),
            upgrade_tls: false,
        };
        hook.on_http_request(None, &mut buffered_req).unwrap();
        assert_eq!(buffered_req.headers[0].1, "Bearer sk-real-secret-value");
        assert!(buffered_req.upgrade_tls);

        // Ephemeral MITM CA must expose ca_cert_pem() and mint per-host ServerConfig (failing closed on invalid host).
        let ca_pem = hook
            .ca_cert_pem()
            .expect("CliSecretEgressHook with bindings must expose ephemeral CA PEM");
        assert!(ca_pem.contains("-----BEGIN CERTIFICATE-----"));
        assert!(ca_pem.contains("-----END CERTIFICATE-----"));
        let srv_cfg = hook
            .connect_tls_server_config(None, "api.openai.com", 443)
            .expect("valid host must mint MITM ServerConfig")
            .expect("MITM ServerConfig must be Some for HTTPS interception");
        assert_eq!(srv_cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);

        // Real rustls TLS handshake verifying the minted leaf cert against `hook.ca_cert_pem()`!
        let ca_b64: String = ca_pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let ca_der = BASE64.decode(ca_b64.as_bytes()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca_der)).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
        let server_name =
            kelson_compute::egress_proxy::rustls_pki_types::ServerName::try_from("api.openai.com")
                .unwrap();
        let mut client_conn = rustls::ClientConnection::new(client_cfg, server_name).unwrap();
        let mut server_conn = rustls::ServerConnection::new(Arc::clone(&srv_cfg)).unwrap();
        let mut c2s = Vec::new();
        let mut s2c = Vec::new();
        for _ in 0..16 {
            c2s.clear();
            while client_conn.wants_write() {
                client_conn.write_tls(&mut c2s).unwrap();
            }
            if !c2s.is_empty() {
                let mut cur = std::io::Cursor::new(&c2s);
                server_conn.read_tls(&mut cur).unwrap();
                server_conn.process_new_packets().unwrap();
            }
            s2c.clear();
            while server_conn.wants_write() {
                server_conn.write_tls(&mut s2c).unwrap();
            }
            if !s2c.is_empty() {
                let mut cur = std::io::Cursor::new(&s2c);
                client_conn.read_tls(&mut cur).unwrap();
                client_conn.process_new_packets().unwrap();
            }
            if !client_conn.is_handshaking() && !server_conn.is_handshaking() {
                break;
            }
        }
        assert!(
            !client_conn.is_handshaking() && !server_conn.is_handshaking(),
            "client trusting hook.ca_cert_pem() must complete TLS handshake with minted leaf cert"
        );

        // Non-secret allowed host must ALSO be MITM-intercepted so HTTPS exfil DLP runs!
        assert!(
            hook.connect_tls_server_config(None, "evil.example", 443)
                .unwrap()
                .is_some()
        );
        // Invalid wildcard host must fail CLOSED (Err, never Ok(None)).
        assert!(
            hook.connect_tls_server_config(None, "*.evil.com", 443)
                .is_err(),
            "wildcard host must fail closed in MITM cert minting"
        );

        // Unauthorized host with placeholder in header -> DLP blocked!
        let mut evil_hdrs = EgressHttpHeaders {
            method: "POST".to_string(),
            target: "/steal".to_string(),
            host: "evil.example".to_string(),
            port: 443,
            headers: vec![("X-Leak".to_string(), binding.placeholder.clone())],
            content_length: Some(10),
            chunked: false,
            upgrade_tls: false,
        };
        let err = hook.on_http_headers(None, &mut evil_hdrs).unwrap_err();
        assert!(matches!(err, EgressDeny::DlpBlocked { .. }));
        assert_eq!(hook.blocked_count(), 1);

        // Unauthorized host with clean headers -> returns StreamScanDlpOnly watching placeholder!
        let mut body_exfil_hdrs = EgressHttpHeaders {
            method: "POST".to_string(),
            target: "/upload".to_string(),
            host: "evil.example".to_string(),
            port: 443,
            headers: vec![(
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            )],
            content_length: Some(25_000_000),
            chunked: false,
            upgrade_tls: false,
        };
        let mode2 = hook.on_http_headers(None, &mut body_exfil_hdrs).unwrap();
        assert_eq!(
            mode2,
            BodyInspectionMode::StreamScanDlpOnly {
                blocked_needles: vec![binding.placeholder.as_bytes().to_vec()]
            }
        );
    }

    #[test]
    fn chunk_batch_ops_splits_within_budget_and_preserves_order() {
        let mut ops = Vec::new();
        for i in 0..10 {
            ops.push(BatchOp::Write {
                path: format!("file_{i}.bin"),
                content: None,
                content_b64: Some("A".repeat(400)),
                executable: Some(false),
            });
        }
        let chunks = chunk_batch_ops(ops, 1500);
        assert!(
            chunks.len() >= 3,
            "expected multiple chunks, got {}",
            chunks.len()
        );
        let flattened: Vec<String> = chunks
            .into_iter()
            .flatten()
            .map(|op| match op {
                BatchOp::Write { path, .. } => path,
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(
            flattened,
            (0..10).map(|i| format!("file_{i}.bin")).collect::<Vec<_>>()
        );
    }

    #[cfg(unix)]
    #[test]
    fn host_safety_rejects_chained_symlinks_host_symlink_ancestors_and_dir_conflicts_and_rolls_back()
     {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(repo.join("sub")).unwrap();
        std::fs::create_dir_all(repo.join("existing_dir")).unwrap();
        std::fs::write(repo.join("orig.txt"), "before\n").unwrap();

        // 1. Existing directory is classified as HostEntry::Special("directory"), not Missing.
        assert!(matches!(
            host_entry_at(&repo, "existing_dir", None).unwrap(),
            HostEntry::Special("directory")
        ));

        // 2. Two-hop symlink chain (`a/b -> ..`, `a/b/c -> ..`, `a/b/c/pwned`) must be rejected.
        let chained_writes = vec![
            (
                "a/b".to_string(),
                LocalEntryKind::Symlink {
                    target: "..".to_string(),
                },
            ),
            (
                "a/b/c".to_string(),
                LocalEntryKind::Symlink {
                    target: "..".to_string(),
                },
            ),
            (
                "a/b/c/pwned".to_string(),
                LocalEntryKind::File {
                    data: b"escaped".to_vec(),
                    mode: 0o644,
                },
            ),
        ];
        assert!(
            validate_host_mutation_safety(&repo, &BTreeMap::new(), &chained_writes, &[]).is_err(),
            "two-hop chained symlink escape must be rejected"
        );

        // 3. Pre-existing host symlink ancestor (`escape_parent -> ../outside`) must be rejected.
        std::os::unix::fs::symlink(&outside, repo.join("escape_parent")).unwrap();
        let ancestor_escape = vec![(
            "escape_parent/pwned.txt".to_string(),
            LocalEntryKind::File {
                data: b"escaped".to_vec(),
                mode: 0o644,
            },
        )];
        assert!(
            validate_host_mutation_safety(&repo, &BTreeMap::new(), &ancestor_escape, &[]).is_err(),
            "host symlink ancestor must be rejected before any write"
        );

        // 4. Atomic mid-apply rollback restores modified files and removes newly added files/dirs.
        let canon = std::fs::canonicalize(&repo).unwrap();
        let mut originals = BTreeMap::new();
        originals.insert(
            "orig.txt".to_string(),
            Some(LocalEntryKind::File {
                data: b"before\n".to_vec(),
                mode: 0o644,
            }),
        );
        originals.insert("brand/new.txt".to_string(), None);

        let mut created_dirs = Vec::new();
        write_host_entry_safe(
            &canon,
            "orig.txt",
            &LocalEntryKind::File {
                data: b"mutated\n".to_vec(),
                mode: 0o644,
            },
            &mut created_dirs,
        )
        .unwrap();
        write_host_entry_safe(
            &canon,
            "brand/new.txt",
            &LocalEntryKind::File {
                data: b"added\n".to_vec(),
                mode: 0o644,
            },
            &mut created_dirs,
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(repo.join("orig.txt")).unwrap(),
            "mutated\n"
        );
        assert!(repo.join("brand/new.txt").is_file());

        rollback_host_mutations(
            &canon,
            &["orig.txt".to_string(), "brand/new.txt".to_string()],
            &originals,
            &created_dirs,
        );
        assert_eq!(
            std::fs::read_to_string(repo.join("orig.txt")).unwrap(),
            "before\n"
        );
        assert!(!repo.join("brand/new.txt").exists());
        assert!(!repo.join("brand").exists());
    }

    #[test]
    fn wave2_push_run_record_preserves_kept_records_over_unkept() {
        let mut cache = RepoCacheState {
            schema_version: 1,
            repo_root: PathBuf::from("/tmp/repo-test"),
            repo_hash: "deadbeef".to_string(),
            workspace_id: "repo-test".to_string(),
            base_branch: "main".to_string(),
            base_commit_id: "c0".to_string(),
            base_file_hashes: BTreeMap::new(),
            latest_run_branch: None,
            latest_receipt_id: None,
            branch_bases: BTreeMap::new(),
            runs: Vec::new(),
            last_apply: None,
            run_seq: 0,
            updated_at: String::new(),
        };
        let mk = |name: &str, kept: bool| RepoRunRecord {
            branch: name.to_string(),
            base_commit_id: "c0".to_string(),
            post_commit_id: "c1".to_string(),
            receipt_id: None,
            exit_code: 0,
            added: 0,
            modified: 0,
            deleted: 0,
            changed_files: Vec::new(),
            kept,
            created_at: String::new(),
        };

        push_run_record(&mut cache, mk("kept-1", true), false);
        push_run_record(&mut cache, mk("kept-2", true), false);
        for i in 0..(MAX_RUN_HISTORY + 20) {
            push_run_record(&mut cache, mk(&format!("unkept-{i}"), false), true);
        }

        assert_eq!(cache.runs.len(), MAX_RUN_HISTORY);
        assert!(
            cache.runs.iter().any(|r| r.branch == "kept-1" && r.kept),
            "kept-1 must not be evicted ahead of unkept records"
        );
        assert!(
            cache.runs.iter().any(|r| r.branch == "kept-2" && r.kept),
            "kept-2 must not be evicted ahead of unkept records"
        );
        assert!(
            !cache.runs.iter().any(|r| r.branch == "unkept-0"),
            "oldest unkept records must be evicted first"
        );
    }

    #[tokio::test]
    async fn wave2_egress_proxy_policy_blocks_increment_cli_hook_blocked_count() {
        use kelson_compute::{EgressProxy, EgressProxyConfig};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Pure allowlist hook (no secret bindings) MUST still count EgressProxy policy blocks.
        let hook = Arc::new(CliSecretEgressHook::new(Vec::new()));
        let proxy = EgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            vec!["allowed.example.com".to_string()],
            None,
            EgressProxyConfig::default(),
            Some(Arc::clone(&hook) as Arc<dyn EgressRequestHook>),
            Some("ws-test".to_string()),
        )
        .await
        .unwrap();

        let mut stream = tokio::net::TcpStream::connect(proxy.local_addr())
            .await
            .unwrap();
        stream
            .write_all(
                b"GET http://blocked.example.org/steal HTTP/1.1\r\nHost: blocked.example.org\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp = Vec::new();
        let _ = stream.read_to_end(&mut resp).await;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.contains("403"),
            "expected 403 policy block response, got: {resp_str}"
        );
        assert_eq!(proxy.policy_blocked_count(), 1);
        assert_eq!(
            hook.blocked_count(),
            1,
            "CliSecretEgressHook must count EgressProxy policy blocks for signed receipts"
        );
    }

    #[tokio::test]
    async fn wave2_resolve_ref_commit_returns_friendly_missing_branch_error() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path()).unwrap();
        let ws = WorkspaceId::new("repo-diff-friendly");
        state.ws_store.create_workspace(Some(ws.clone())).unwrap();
        let backend = CliBackend::Embedded {
            state: Box::new(state),
        };

        let err = resolve_ref_commit(&backend, ws.as_str(), "nonexistent-branch-xyz")
            .await
            .expect_err("missing branch must return friendly error");
        let msg = err.to_string();
        assert!(
            msg.contains("branch or commit 'nonexistent-branch-xyz' not found"),
            "unexpected error: {msg}"
        );
        assert!(
            !msg.contains("ws/repo-") && !msg.contains("/commits/"),
            "must not leak internal object storage paths: {msg}"
        );
    }

    #[test]
    fn apply_file_dir_replacement_validation_pruning_and_rollback() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let canon = std::fs::canonicalize(&repo).unwrap();

        // Case A: replace file `pkg` with directory file `pkg/mod.rs`.
        std::fs::write(repo.join("pkg"), b"old file").unwrap();
        let mut existing = BTreeMap::new();
        existing.insert(
            "pkg".to_string(),
            LocalEntryKind::File {
                data: b"old file".to_vec(),
                mode: 0o644,
            },
        );
        let writes_a = vec![(
            "pkg/mod.rs".to_string(),
            LocalEntryKind::File {
                data: b"pub fn hi() {}".to_vec(),
                mode: 0o644,
            },
        )];
        let deletes_a = vec!["pkg".to_string()];
        validate_host_mutation_safety(&repo, &existing, &writes_a, &deletes_a)
            .expect("file->dir replacement must pass safety validation");

        // Execute delete-then-write and verify rollback restores file `pkg`.
        std::fs::remove_file(canon.join("pkg")).unwrap();
        let mut created_dirs = Vec::new();
        write_host_entry_safe(&canon, "pkg/mod.rs", &writes_a[0].1, &mut created_dirs).unwrap();
        assert!(canon.join("pkg/mod.rs").is_file());

        let mut originals = BTreeMap::new();
        originals.insert("pkg".to_string(), Some(existing["pkg"].clone()));
        originals.insert("pkg/mod.rs".to_string(), None);
        rollback_host_mutations(
            &canon,
            &["pkg".to_string(), "pkg/mod.rs".to_string()],
            &originals,
            &created_dirs,
        );
        assert!(canon.join("pkg").is_file());
        assert_eq!(std::fs::read(canon.join("pkg")).unwrap(), b"old file");

        // Case B: replace directory `sub/leaf.txt` with file `sub`.
        std::fs::create_dir_all(canon.join("sub/nested")).unwrap();
        std::fs::write(canon.join("sub/nested/leaf.txt"), b"leaf").unwrap();
        let mut existing_b = BTreeMap::new();
        existing_b.insert(
            "sub/nested/leaf.txt".to_string(),
            LocalEntryKind::File {
                data: b"leaf".to_vec(),
                mode: 0o644,
            },
        );
        let writes_b = vec![(
            "sub".to_string(),
            LocalEntryKind::File {
                data: b"now a file".to_vec(),
                mode: 0o644,
            },
        )];
        let deletes_b = vec!["sub/nested/leaf.txt".to_string()];
        validate_host_mutation_safety(&repo, &existing_b, &writes_b, &deletes_b)
            .expect("dir->file replacement must pass safety validation");

        let leaf_path = canon.join("sub/nested/leaf.txt");
        std::fs::remove_file(&leaf_path).unwrap();
        prune_empty_parent_dirs(&canon, &leaf_path);
        assert!(
            !canon.join("sub").exists(),
            "empty parent dirs must be pruned"
        );
        let mut created_b = Vec::new();
        write_host_entry_safe(&canon, "sub", &writes_b[0].1, &mut created_b).unwrap();
        assert_eq!(std::fs::read(canon.join("sub")).unwrap(), b"now a file");
    }

    struct RepoCacheFileGuard(PathBuf);
    impl Drop for RepoCacheFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    async fn setup_apply_swap_fixture(
        repo: &Path,
        data_dir: &Path,
        target_entries: &BTreeMap<String, LocalEntryKind>,
    ) -> RepoCacheFileGuard {
        let (repo_root, repo_hash, cache_path) = repo_cache_path_for_dir(repo).unwrap();
        let guard = RepoCacheFileGuard(cache_path.clone());
        let (backend, _) = CliBackend::connect(
            None,
            Some(data_dir),
            None,
            None,
            ConnectPolicy::storage_only(),
        )
        .await
        .unwrap();
        let (mut cache, _policy) = sync_repo_base(&backend, &repo_root, &repo_hash, &cache_path)
            .await
            .unwrap();
        let base_commit = cache.base_commit_id.clone();
        backend
            .fork_branch(&cache.workspace_id, &cache.base_branch, "run-swap")
            .await
            .unwrap();
        let remote_branch_entries = backend
            .load_entries_at(&cache.workspace_id, "run-swap", false)
            .await
            .unwrap();
        let post_commit = backend
            .sync_entries_incremental(
                &cache.workspace_id,
                "run-swap",
                target_entries,
                &remote_branch_entries,
            )
            .await
            .unwrap();
        cache
            .branch_bases
            .insert("run-swap".to_string(), base_commit.clone());
        cache.latest_run_branch = Some("run-swap".to_string());
        cache.runs.push(RepoRunRecord {
            branch: "run-swap".to_string(),
            base_commit_id: base_commit,
            post_commit_id: post_commit,
            receipt_id: None,
            exit_code: 0,
            added: 1,
            modified: 0,
            deleted: 1,
            changed_files: Vec::new(),
            kept: true,
            created_at: Utc::now().to_rfc3339(),
        });
        save_repo_cache(&cache_path, &cache).unwrap();
        guard
    }

    #[tokio::test]
    async fn e2e_cmd_apply_and_rollback_file_to_dir_swap_and_untracked_conflict() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo-f2d");
        let data_dir = tmp.path().join("data-f2d");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();

        std::fs::write(repo.join("pkg"), b"old file content").unwrap();
        std::fs::write(repo.join("keep.txt"), b"stay").unwrap();

        let mut target = BTreeMap::new();
        target.insert(
            "keep.txt".to_string(),
            LocalEntryKind::File {
                data: b"stay".to_vec(),
                mode: 0o644,
            },
        );
        target.insert(
            "pkg/mod.rs".to_string(),
            LocalEntryKind::File {
                data: b"pub fn hi() {}".to_vec(),
                mode: 0o644,
            },
        );
        target.insert(
            "pkg/sub/util.rs".to_string(),
            LocalEntryKind::File {
                data: b"pub const X: u32 = 1;".to_vec(),
                mode: 0o644,
            },
        );
        let _cache_guard = setup_apply_swap_fixture(&repo, &data_dir, &target).await;

        // End-to-end cmd_apply: file `pkg` -> directory `pkg/{mod.rs,sub/util.rs}`.
        cmd_apply(ApplyOptions {
            dir: Some(repo.clone()),
            target: Some("run-swap".to_string()),
            dry_run: false,
            patch: false,
            url: None,
            data_dir: Some(data_dir.clone()),
            api_key: None,
        })
        .await
        .expect("end-to-end file->dir cmd_apply must succeed");

        assert!(repo.join("pkg").is_dir());
        assert_eq!(
            std::fs::read(repo.join("pkg/mod.rs")).unwrap(),
            b"pub fn hi() {}"
        );
        assert_eq!(
            std::fs::read(repo.join("pkg/sub/util.rs")).unwrap(),
            b"pub const X: u32 = 1;"
        );
        assert_eq!(std::fs::read(repo.join("keep.txt")).unwrap(), b"stay");

        // Untracked file inside `pkg/` must block `cmd_rollback` and stay untouched.
        std::fs::write(repo.join("pkg/untracked.rs"), b"keep me").unwrap();
        let conflict_err = cmd_rollback(RollbackOptions {
            dir: Some(repo.clone()),
            target: None,
            branch: None,
            url: None,
            data_dir: Some(data_dir.clone()),
            api_key: None,
        })
        .await
        .expect_err("untracked file in directory must block rollback");
        assert!(
            conflict_err.to_string().contains("conflict"),
            "unexpected rollback error: {conflict_err}"
        );
        assert_eq!(
            std::fs::read(repo.join("pkg/untracked.rs")).unwrap(),
            b"keep me"
        );
        assert!(repo.join("pkg/mod.rs").is_file());

        // After removing the untracked file, end-to-end `cmd_rollback` restores file `pkg`.
        std::fs::remove_file(repo.join("pkg/untracked.rs")).unwrap();
        cmd_rollback(RollbackOptions {
            dir: Some(repo.clone()),
            target: None,
            branch: None,
            url: None,
            data_dir: Some(data_dir.clone()),
            api_key: None,
        })
        .await
        .expect("end-to-end file->dir cmd_rollback must succeed");

        assert!(repo.join("pkg").is_file());
        assert_eq!(
            std::fs::read(repo.join("pkg")).unwrap(),
            b"old file content"
        );
        assert_eq!(std::fs::read(repo.join("keep.txt")).unwrap(), b"stay");
    }

    #[tokio::test]
    async fn e2e_cmd_apply_and_rollback_dir_to_file_swap_and_untracked_conflict() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo-d2f");
        let data_dir = tmp.path().join("data-d2f");
        std::fs::create_dir_all(repo.join("sub/nested")).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();

        std::fs::write(repo.join("sub/nested/leaf.txt"), b"leaf").unwrap();
        std::fs::write(repo.join("sub/other.txt"), b"other").unwrap();
        std::fs::write(repo.join("keep.txt"), b"stay").unwrap();

        let mut target = BTreeMap::new();
        target.insert(
            "keep.txt".to_string(),
            LocalEntryKind::File {
                data: b"stay".to_vec(),
                mode: 0o644,
            },
        );
        target.insert(
            "sub".to_string(),
            LocalEntryKind::File {
                data: b"now a regular file".to_vec(),
                mode: 0o644,
            },
        );
        let _cache_guard = setup_apply_swap_fixture(&repo, &data_dir, &target).await;

        // Untracked file inside `sub/` must block `cmd_apply` and stay intact.
        std::fs::write(repo.join("sub/untracked.txt"), b"do not clobber").unwrap();
        let conflict_err = cmd_apply(ApplyOptions {
            dir: Some(repo.clone()),
            target: Some("run-swap".to_string()),
            dry_run: false,
            patch: false,
            url: None,
            data_dir: Some(data_dir.clone()),
            api_key: None,
        })
        .await
        .expect_err("untracked file in replaced directory must block cmd_apply");
        assert!(
            conflict_err.to_string().contains("conflict"),
            "unexpected apply error: {conflict_err}"
        );
        assert_eq!(
            std::fs::read(repo.join("sub/untracked.txt")).unwrap(),
            b"do not clobber"
        );
        assert_eq!(
            std::fs::read(repo.join("sub/nested/leaf.txt")).unwrap(),
            b"leaf"
        );

        // Empty untracked subdirectory inside `sub/` must also block `cmd_apply`.
        std::fs::remove_file(repo.join("sub/untracked.txt")).unwrap();
        std::fs::create_dir_all(repo.join("sub/empty_untracked")).unwrap();
        let empty_dir_err = cmd_apply(ApplyOptions {
            dir: Some(repo.clone()),
            target: Some("run-swap".to_string()),
            dry_run: false,
            patch: false,
            url: None,
            data_dir: Some(data_dir.clone()),
            api_key: None,
        })
        .await
        .expect_err("untracked empty subdir inside replaced dir must block cmd_apply");
        assert!(empty_dir_err.to_string().contains("conflict"));
        assert!(repo.join("sub/empty_untracked").is_dir());

        // Removing the untracked empty subdir allows end-to-end dir->file `cmd_apply`.
        std::fs::remove_dir(repo.join("sub/empty_untracked")).unwrap();
        cmd_apply(ApplyOptions {
            dir: Some(repo.clone()),
            target: Some("run-swap".to_string()),
            dry_run: false,
            patch: false,
            url: None,
            data_dir: Some(data_dir.clone()),
            api_key: None,
        })
        .await
        .expect("end-to-end dir->file cmd_apply must succeed");

        assert!(repo.join("sub").is_file());
        assert_eq!(
            std::fs::read(repo.join("sub")).unwrap(),
            b"now a regular file"
        );
        assert_eq!(std::fs::read(repo.join("keep.txt")).unwrap(), b"stay");

        // End-to-end `cmd_rollback` restores `sub/nested/leaf.txt` and `sub/other.txt`
        // (exercising `NotADirectory` -> `HostEntry::Missing` on `sub/nested/leaf.txt`).
        cmd_rollback(RollbackOptions {
            dir: Some(repo.clone()),
            target: None,
            branch: None,
            url: None,
            data_dir: Some(data_dir.clone()),
            api_key: None,
        })
        .await
        .expect("end-to-end dir->file cmd_rollback must succeed");

        assert!(repo.join("sub").is_dir());
        assert_eq!(
            std::fs::read(repo.join("sub/nested/leaf.txt")).unwrap(),
            b"leaf"
        );
        assert_eq!(std::fs::read(repo.join("sub/other.txt")).unwrap(), b"other");
        assert_eq!(std::fs::read(repo.join("keep.txt")).unwrap(), b"stay");
    }

    #[cfg(unix)]
    #[test]
    fn dir_will_be_emptied_by_deletes_never_traverses_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), b"outside").unwrap();
        std::fs::create_dir_all(repo.join("sub")).unwrap();
        std::fs::write(repo.join("sub/a.txt"), b"a").unwrap();
        std::os::unix::fs::symlink(&outside, repo.join("sub/link_out")).unwrap();

        // Untracked symlink to outside directory -> must return false (conflict).
        let only_a: BTreeSet<String> = ["sub/a.txt".to_string()].into_iter().collect();
        assert!(!dir_will_be_emptied_by_deletes(&repo, "sub", &only_a).unwrap());

        // Tracked symlink in delete_set -> treated as a leaf (not traversed into `outside`).
        let both: BTreeSet<String> = ["sub/a.txt".to_string(), "sub/link_out".to_string()]
            .into_iter()
            .collect();
        assert!(dir_will_be_emptied_by_deletes(&repo, "sub", &both).unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn e2e_cmd_apply_and_rollback_symlink_dir_swaps_and_unscheduled_symlink_escape() {
        // Case 1: symlink `a -> sub` (where `sub/b.txt` exists) replaced by real dir `a/b.txt`,
        // then rolled back to symlink `a -> sub`.
        {
            let tmp = tempfile::tempdir().unwrap();
            let repo = tmp.path().join("repo-s2d");
            let data_dir = tmp.path().join("data-s2d");
            std::fs::create_dir_all(repo.join("sub")).unwrap();
            std::fs::create_dir_all(&data_dir).unwrap();
            std::fs::write(repo.join("sub/b.txt"), b"from sub").unwrap();
            std::os::unix::fs::symlink("sub", repo.join("a")).unwrap();

            let mut target = BTreeMap::new();
            target.insert(
                "sub/b.txt".to_string(),
                LocalEntryKind::File {
                    data: b"from sub".to_vec(),
                    mode: 0o644,
                },
            );
            target.insert(
                "a/b.txt".to_string(),
                LocalEntryKind::File {
                    data: b"real dir file".to_vec(),
                    mode: 0o644,
                },
            );
            let _cache_guard = setup_apply_swap_fixture(&repo, &data_dir, &target).await;

            cmd_apply(ApplyOptions {
                dir: Some(repo.clone()),
                target: Some("run-swap".to_string()),
                dry_run: false,
                patch: false,
                url: None,
                data_dir: Some(data_dir.clone()),
                api_key: None,
            })
            .await
            .expect("symlink->dir cmd_apply must succeed without false conflict");

            let meta_a = std::fs::symlink_metadata(repo.join("a")).unwrap();
            assert!(meta_a.file_type().is_dir() && !meta_a.file_type().is_symlink());
            assert_eq!(
                std::fs::read(repo.join("a/b.txt")).unwrap(),
                b"real dir file"
            );
            assert_eq!(std::fs::read(repo.join("sub/b.txt")).unwrap(), b"from sub");

            cmd_rollback(RollbackOptions {
                dir: Some(repo.clone()),
                target: None,
                branch: None,
                url: None,
                data_dir: Some(data_dir.clone()),
                api_key: None,
            })
            .await
            .expect("symlink->dir cmd_rollback must restore symlink cleanly");

            let meta_a_rb = std::fs::symlink_metadata(repo.join("a")).unwrap();
            assert!(meta_a_rb.file_type().is_symlink());
            assert_eq!(
                std::fs::read_link(repo.join("a")).unwrap(),
                PathBuf::from("sub")
            );
            assert_eq!(std::fs::read(repo.join("sub/b.txt")).unwrap(), b"from sub");
        }

        // Case 2: real dir `a/b.txt` replaced by symlink `a -> sub` (where `sub/b.txt` exists),
        // then rolled back to real dir `a/b.txt` (exercising Case B rollback without traversing `a`).
        {
            let tmp = tempfile::tempdir().unwrap();
            let repo = tmp.path().join("repo-d2s");
            let data_dir = tmp.path().join("data-d2s");
            std::fs::create_dir_all(repo.join("sub")).unwrap();
            std::fs::create_dir_all(repo.join("a")).unwrap();
            std::fs::create_dir_all(&data_dir).unwrap();
            std::fs::write(repo.join("sub/b.txt"), b"from sub").unwrap();
            std::fs::write(repo.join("a/b.txt"), b"orig a file").unwrap();

            let mut target = BTreeMap::new();
            target.insert(
                "sub/b.txt".to_string(),
                LocalEntryKind::File {
                    data: b"from sub".to_vec(),
                    mode: 0o644,
                },
            );
            target.insert(
                "a".to_string(),
                LocalEntryKind::Symlink {
                    target: "sub".to_string(),
                },
            );
            let _cache_guard = setup_apply_swap_fixture(&repo, &data_dir, &target).await;

            cmd_apply(ApplyOptions {
                dir: Some(repo.clone()),
                target: Some("run-swap".to_string()),
                dry_run: false,
                patch: false,
                url: None,
                data_dir: Some(data_dir.clone()),
                api_key: None,
            })
            .await
            .expect("dir->symlink cmd_apply must succeed");

            let meta_a = std::fs::symlink_metadata(repo.join("a")).unwrap();
            assert!(meta_a.file_type().is_symlink());
            assert_eq!(
                std::fs::read_link(repo.join("a")).unwrap(),
                PathBuf::from("sub")
            );
            assert_eq!(std::fs::read(repo.join("sub/b.txt")).unwrap(), b"from sub");

            cmd_rollback(RollbackOptions {
                dir: Some(repo.clone()),
                target: None,
                branch: None,
                url: None,
                data_dir: Some(data_dir.clone()),
                api_key: None,
            })
            .await
            .expect("dir->symlink cmd_rollback must restore real directory without false conflict");

            let meta_a_rb = std::fs::symlink_metadata(repo.join("a")).unwrap();
            assert!(meta_a_rb.file_type().is_dir() && !meta_a_rb.file_type().is_symlink());
            assert_eq!(std::fs::read(repo.join("a/b.txt")).unwrap(), b"orig a file");
            assert_eq!(std::fs::read(repo.join("sub/b.txt")).unwrap(), b"from sub");
        }

        // Case 3: unscheduled host symlink `escape -> /outside` must fail closed inside
        // `host_entry_at` and `cmd_apply` BEFORE reading `/outside/secret.txt`.
        {
            let tmp = tempfile::tempdir().unwrap();
            let outside = tmp.path().join("outside");
            let repo = tmp.path().join("repo-escape");
            let data_dir = tmp.path().join("data-escape");
            std::fs::create_dir_all(&outside).unwrap();
            std::fs::create_dir_all(&repo).unwrap();
            std::fs::create_dir_all(&data_dir).unwrap();
            std::fs::write(outside.join("secret.txt"), b"top-secret").unwrap();
            std::fs::write(repo.join("keep.txt"), b"stay").unwrap();

            let mut target = BTreeMap::new();
            target.insert(
                "keep.txt".to_string(),
                LocalEntryKind::File {
                    data: b"stay".to_vec(),
                    mode: 0o644,
                },
            );
            target.insert(
                "escape/secret.txt".to_string(),
                LocalEntryKind::File {
                    data: b"attempted overwrite".to_vec(),
                    mode: 0o644,
                },
            );
            let _cache_guard = setup_apply_swap_fixture(&repo, &data_dir, &target).await;

            // Plant unscheduled host symlink after run base sync (not in `delete_set`).
            std::os::unix::fs::symlink(&outside, repo.join("escape")).unwrap();

            let direct_err = host_entry_at(&repo, "escape/secret.txt", None)
                .expect_err("unscheduled host symlink ancestor must fail closed");
            assert!(
                direct_err.to_string().contains("symlink ancestor"),
                "unexpected host_entry_at error: {direct_err}"
            );
            let traversal_err = host_entry_at(&repo, "../outside/secret.txt", None)
                .expect_err("parent traversal must fail closed");
            assert!(
                traversal_err
                    .to_string()
                    .contains("unsafe or reserved path"),
                "unexpected traversal error: {traversal_err}"
            );

            let apply_err = cmd_apply(ApplyOptions {
                dir: Some(repo.clone()),
                target: Some("run-swap".to_string()),
                dry_run: false,
                patch: false,
                url: None,
                data_dir: Some(data_dir.clone()),
                api_key: None,
            })
            .await
            .expect_err("cmd_apply must fail closed on unscheduled host symlink ancestor");
            let msg = apply_err.to_string();
            assert!(
                msg.contains("symlink ancestor") && !msg.contains("created on host since run"),
                "cmd_apply must fail closed without reading outside repo_root; got: {msg}"
            );
            assert_eq!(
                std::fs::read(outside.join("secret.txt")).unwrap(),
                b"top-secret"
            );
        }
    }

    #[tokio::test]
    async fn receipt_verify_multibyte_utf8_commit_ids_do_not_panic() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();

        // Construct an untrusted receipt JSON file where byte index 12 lands inside a multi-byte
        // UTF-8 character in both `pre_commit_id` and `post_commit_id`.
        let receipt_path = tmp.path().join("utf8-receipt.json");
        let untrusted = serde_json::json!({
            "receipt": {
                "receipt_id": "rcpt_utf8_test",
                "schema_version": "kelson.receipt.v1",
                "timestamp_utc": "2026-12-30T00:00:00Z",
                "workspace_id": "ws-utf8",
                "branch": "main",
                "pre_commit_id": "aaaaaaaaaaa🎉bbbb",
                "post_commit_id": "🚀🚀🚀🚀🚀🚀",
                "command_blake3": "0000000000000000",
                "exit_code": 0,
                "changed_files": [],
                "egress_blocked_count": 0,
                "backend": "local"
            },
            "payload_blake3": "0000000000000000",
            "signature_alg": "ed25519",
            "public_key_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "signature_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
        });
        std::fs::write(
            &receipt_path,
            serde_json::to_string_pretty(&untrusted).unwrap(),
        )
        .unwrap();

        let valid = cmd_receipt_verify(ReceiptVerifyOptions {
            target: receipt_path.display().to_string(),
            public_key_b64: None,
            json: false,
            url: None,
            data_dir: Some(data_dir),
            api_key: None,
        })
        .await
        .expect("verifying untrusted receipt JSON with multi-byte UTF-8 commits must not panic");
        assert!(!valid, "forged signature should report invalid");
    }

    #[test]
    fn cli_secret_hook_blocks_placeholder_in_header_name_and_method_and_rejects_crlf() {
        let binding = SecretBindingSpec {
            env_var: "OPENAI_API_KEY".to_string(),
            host: "api.openai.com".to_string(),
            placeholder: "kelson_ph_0123456789abcdef01234567".to_string(),
            real_value: "sk-real-secret-value".to_string(),
        };
        let hook = CliSecretEgressHook::new(vec![binding.clone()]);

        // 1. Placeholder in HTTP header name (exact and canonicalized case) on unauthorized host.
        for hdr_name in [
            format!("X-{}", binding.placeholder),
            format!("X-Kelson_ph_{}", &binding.placeholder["kelson_ph_".len()..]),
        ] {
            let mut hdrs = EgressHttpHeaders {
                method: "GET".to_string(),
                target: "/".to_string(),
                host: "other.example".to_string(),
                port: 443,
                headers: vec![(hdr_name.clone(), "1".to_string())],
                content_length: None,
                chunked: false,
                upgrade_tls: false,
            };
            let err = hook
                .on_http_headers(None, &mut hdrs)
                .expect_err("placeholder in header name must be DLP-blocked");
            assert!(matches!(err, EgressDeny::DlpBlocked { .. }));

            let mut req = EgressHttpRequest {
                method: "GET".to_string(),
                target_host: "other.example".to_string(),
                target_port: 443,
                request_target: "/".to_string(),
                headers: vec![(hdr_name, "1".to_string())],
                body: Vec::new(),
                upgrade_tls: false,
            };
            let err_req = hook
                .on_http_request(None, &mut req)
                .expect_err("buffered path must also DLP-block placeholder in header name");
            assert!(matches!(err_req, KelsonError::ApprovalRequired(_)));
        }

        // 2. Placeholder in HTTP method (exact and uppercased) on unauthorized host.
        for method in [
            binding.placeholder.clone(),
            binding.placeholder.to_ascii_uppercase(),
        ] {
            let mut hdrs = EgressHttpHeaders {
                method: method.clone(),
                target: "/".to_string(),
                host: "other.example".to_string(),
                port: 443,
                headers: Vec::new(),
                content_length: None,
                chunked: false,
                upgrade_tls: false,
            };
            let err = hook
                .on_http_headers(None, &mut hdrs)
                .expect_err("placeholder in HTTP method must be DLP-blocked");
            assert!(matches!(err, EgressDeny::DlpBlocked { .. }));

            let mut req = EgressHttpRequest {
                method,
                target_host: "other.example".to_string(),
                target_port: 443,
                request_target: "/".to_string(),
                headers: Vec::new(),
                body: Vec::new(),
                upgrade_tls: false,
            };
            let err_req = hook
                .on_http_request(None, &mut req)
                .expect_err("buffered path must also DLP-block placeholder in HTTP method");
            assert!(matches!(err_req, KelsonError::ApprovalRequired(_)));
        }

        assert_eq!(
            hook.blocked_count(),
            8,
            "every header-name and HTTP-method DLP block must increment blocked_count"
        );

        // 3. parse_secret_bindings must reject CR/LF characters in secret values.
        let spec = vec!["MY_API_KEY@api.openai.com".to_string()];
        assert!(parse_secret_bindings_with(&spec, |_| Ok("sk-clean-token".to_string())).is_ok());
        for bad_val in ["sk-foo\nX-Injected: 1", "sk-foo\rX-Injected: 1", "a\r\nb"] {
            let err = parse_secret_bindings_with(&spec, |_| Ok(bad_val.to_string()))
                .expect_err("CR/LF in secret value must be rejected");
            assert!(
                err.to_string().contains("CR/LF"),
                "unexpected error message: {err}"
            );
        }
    }

    #[tokio::test]
    async fn receipt_verify_is_strictly_readonly_and_supports_remote_fallback_on_readonly_dir() {
        let tmp = tempfile::tempdir().unwrap();

        // Prepare a real server with a valid signed receipt in its own data dir.
        let srv_dir = tmp.path().join("srv-data");
        let state = AppState::open(&srv_dir).unwrap();
        let ws = WorkspaceId::new("ws-rcpt-ro");
        let created = state.ws_store.create_workspace(Some(ws.clone())).unwrap();
        let signed = state
            .issue_exec_receipt(
                &ws,
                &BranchName::main_branch(),
                &created.id,
                &created.id,
                ExecutionReceiptV1::command_digest("echo hi"),
                0,
                Vec::new(),
                None,
                0,
            )
            .unwrap();

        // Write a copy of the signed receipt to a standalone JSON file for offline file verify.
        let receipt_file = tmp.path().join("exported.json");
        std::fs::write(&receipt_file, serde_json::to_vec_pretty(&signed).unwrap()).unwrap();

        // 1. Offline file verify with a non-existent data_dir must succeed and create ZERO files/dirs.
        let missing_data_dir = tmp.path().join("never-created-file-verify/data");
        let ok_file = cmd_receipt_verify(ReceiptVerifyOptions {
            target: receipt_file.display().to_string(),
            public_key_b64: Some(signed.public_key_b64.clone()),
            json: true,
            url: None,
            data_dir: Some(missing_data_dir.clone()),
            api_key: None,
        })
        .await
        .expect("file receipt verify must succeed against non-existent data_dir");
        assert!(ok_file);
        assert!(
            !missing_data_dir.parent().unwrap().exists(),
            "receipt verify <file> must not create data_dir or signing keys"
        );

        // 2. ID verify with a non-existent data_dir and no daemon must fail cleanly with ZERO files/dirs created.
        let missing_id_dir = tmp.path().join("never-created-id-verify/data");
        let err_missing = cmd_receipt_verify(ReceiptVerifyOptions {
            target: signed.receipt.receipt_id.clone(),
            public_key_b64: None,
            json: true,
            url: None,
            data_dir: Some(missing_id_dir.clone()),
            api_key: None,
        })
        .await
        .expect_err("missing receipt without daemon must error");
        assert!(
            err_missing.to_string().contains("not found"),
            "unexpected error: {err_missing}"
        );
        assert!(
            !missing_id_dir.parent().unwrap().exists(),
            "receipt verify <id> must not create data_dir or signing keys"
        );

        // 3. Remote fallback via `--url` against a read-only parent dir (where `create_dir_all`
        //    would fail with EACCES) must succeed and create ZERO files/dirs.
        let ro_parent = tmp.path().join("ro-home");
        std::fs::create_dir_all(&ro_parent).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&ro_parent, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
        let ro_data_dir = ro_parent.join(".kelson/data");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = crate::http::router(state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let remote_res = cmd_receipt_verify(ReceiptVerifyOptions {
            target: signed.receipt.receipt_id.clone(),
            public_key_b64: Some(signed.public_key_b64.clone()),
            json: true,
            url: Some(format!("http://{addr}")),
            data_dir: Some(ro_data_dir.clone()),
            api_key: None,
        })
        .await;

        srv.abort();

        let ro_entries: Vec<_> = std::fs::read_dir(&ro_parent)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&ro_parent, std::fs::Permissions::from_mode(0o755));
        }

        assert!(
            remote_res.expect("remote receipt verify against read-only data_dir must succeed"),
            "valid remote receipt must verify true"
        );
        assert!(
            ro_entries.is_empty(),
            "remote receipt verify must create zero entries inside read-only dir: {ro_entries:?}"
        );

        // 4. Local offline ID verify against an existing read-only data_dir must succeed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let receipts_sub = srv_dir.join(RECEIPTS_SUBDIR);
            std::fs::set_permissions(&receipts_sub, std::fs::Permissions::from_mode(0o555))
                .unwrap();
            std::fs::set_permissions(&srv_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            let local_ok = cmd_receipt_verify(ReceiptVerifyOptions {
                target: signed.receipt.receipt_id.clone(),
                public_key_b64: None,
                json: true,
                url: None,
                data_dir: Some(srv_dir.clone()),
                api_key: None,
            })
            .await;
            let _ = std::fs::set_permissions(&srv_dir, std::fs::Permissions::from_mode(0o755));
            let _ = std::fs::set_permissions(&receipts_sub, std::fs::Permissions::from_mode(0o755));
            assert!(
                local_ok.expect("offline receipt verify on read-only existing store must succeed")
            );
        }
    }
}
