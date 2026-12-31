//! Verifiable Ed25519 + BLAKE3 execution receipts for Kelson.
//!
//! Every sandbox execution or state-mutating operation can emit a self-contained
//! [`SignedExecutionReceipt`] attesting to:
//! - exact pre- and post-execution workspace commit IDs and optional chunked volume manifests
//! - BLAKE3 digest of the executed command or argv array
//! - exit code and canonical sorted list of modified source files
//! - optional egress audit root hash and count of DLP/policy-blocked egress attempts
//! - compute backend identity
//!
//! Receipts are hashed over deterministic canonical JSON with BLAKE3-256 and signed with
//! a persistent Ed25519 key stored at `<data_dir>/receipt_signing_key.ed25519` (`0600` perms).
//! Verification ([`verify_signed_receipt`]) is 100% offline and requires no running daemon.

use crate::extensions::{AuthPrincipal, AuthRole};
use crate::state::AppState;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use axum::{
    Extension, Json, Router,
    extract::{Path as AxumPath, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use kelson_core::{Actor, KelsonError, Result, VersionId, WorkspaceId};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use utoipa::ToSchema;
use uuid::Uuid;

pub const RECEIPT_SCHEMA_VERSION: &str = "kelson-exec-receipt/v1";
pub const RECEIPT_SIGNATURE_ALG: &str = "ed25519-blake3-v1";
pub const RECEIPT_SIGNING_KEY_FILENAME: &str = "receipt_signing_key.ed25519";
pub const RECEIPTS_SUBDIR: &str = "receipts";
pub const RECEIPT_ID_HEADER: &str = "X-Kelson-Receipt-Id";
pub const DEFAULT_RECEIPT_CACHE_CAP: usize = 4096;

/// Computes lowercase 64-character BLAKE3-256 hex digest using `kelson_core`'s BLAKE3 primitive.
pub fn blake3_hex(bytes: &[u8]) -> String {
    VersionId::from_bytes(bytes).0
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Validates a receipt identifier (`rcpt_<hex/alnum>`, 1..=128 ASCII chars, no path separators).
pub fn validate_receipt_id(receipt_id: &str) -> Result<()> {
    if receipt_id.is_empty() || receipt_id.len() > 128 {
        return Err(KelsonError::InvalidArgument(
            "invalid receipt_id: must be 1..=128 bytes".to_string(),
        ));
    }
    if !receipt_id.starts_with("rcpt_") {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid receipt_id '{receipt_id}': must start with 'rcpt_'"
        )));
    }
    if !receipt_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid receipt_id '{receipt_id}': contains forbidden characters"
        )));
    }
    Ok(())
}

/// Recursively converts a `serde_json::Value` so all object maps have lexicographically
/// sorted keys, guaranteeing byte-identical canonical JSON across platforms and languages.
fn canonicalize_value(val: Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, canonicalize_value(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(canonicalize_value).collect()),
        other => other,
    }
}

/// Unsigned payload of a Kelson cryptographic execution receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ExecutionReceiptV1 {
    pub receipt_id: String,
    pub schema_version: String,
    pub timestamp_utc: String,
    pub workspace_id: String,
    pub branch: String,
    pub pre_commit_id: String,
    pub post_commit_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_volume_manifest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_volume_manifest: Option<String>,
    pub command_blake3: String,
    pub exit_code: i32,
    #[serde(default)]
    pub changed_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_audit_root: Option<String>,
    #[serde(default)]
    pub egress_blocked_count: u64,
    pub backend: String,
}

impl ExecutionReceiptV1 {
    /// Generates a new collision-resistant, time-sortable receipt ID (`rcpt_<32hex>`).
    pub fn generate_receipt_id() -> String {
        format!("rcpt_{}", Uuid::now_v7().simple())
    }

    /// Computes the BLAKE3 digest of a shell command string.
    pub fn command_digest(command: &str) -> String {
        blake3_hex(command.as_bytes())
    }

    /// Computes the BLAKE3 digest of an argv slice via canonical JSON array encoding.
    pub fn argv_digest(argv: &[String]) -> String {
        let encoded = serde_json::to_vec(argv).unwrap_or_default();
        blake3_hex(&encoded)
    }

    /// Returns canonical compact JSON with deterministically sorted object keys.
    pub fn canonical_json(&self) -> Result<String> {
        let value = serde_json::to_value(self)?;
        let canonical = canonicalize_value(value);
        serde_json::to_string(&canonical).map_err(KelsonError::from)
    }

    /// Computes the BLAKE3-256 hex digest over [`Self::canonical_json`].
    pub fn payload_blake3(&self) -> Result<String> {
        let json = self.canonical_json()?;
        Ok(blake3_hex(json.as_bytes()))
    }
}

/// Domain-separated signing input bound to the receipt schema version and BLAKE3 payload digest.
pub fn receipt_signing_message(payload_blake3: &str) -> String {
    format!("{RECEIPT_SCHEMA_VERSION}:{payload_blake3}")
}

/// Self-contained signed execution receipt suitable for WORM archival and offline verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SignedExecutionReceipt {
    pub receipt: ExecutionReceiptV1,
    pub payload_blake3: String,
    pub signature_alg: String,
    pub public_key_b64: String,
    pub signature_b64: String,
}

impl SignedExecutionReceipt {
    /// Verifies both the canonical BLAKE3 payload digest and the Ed25519 signature offline.
    pub fn verify(&self) -> Result<bool> {
        verify_signed_receipt(self)
    }
}

/// Verification report returned by [`ReceiptStore::verify_stored`] and `GET /receipts/{id}/verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ReceiptVerifyReport {
    pub receipt_id: String,
    pub valid: bool,
    pub payload_blake3: String,
    pub public_key_b64: String,
    pub matches_local_key: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Response returned by `GET /receipts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ReceiptListResponse {
    pub receipts: Vec<SignedExecutionReceipt>,
}

/// Verifies a [`SignedExecutionReceipt`] completely offline (zero network or daemon state).
///
/// Checks:
/// 1. Schema version and signature algorithm match `kelson-exec-receipt/v1` / `ed25519-blake3-v1`.
/// 2. Recomputed canonical JSON BLAKE3 digest matches `signed.payload_blake3` in constant time.
/// 3. Ed25519 signature over `kelson-exec-receipt/v1:<payload_blake3>` verifies against `public_key_b64`.
pub fn verify_signed_receipt(signed: &SignedExecutionReceipt) -> Result<bool> {
    if signed.receipt.schema_version != RECEIPT_SCHEMA_VERSION {
        return Ok(false);
    }
    if signed.signature_alg != RECEIPT_SIGNATURE_ALG {
        return Ok(false);
    }
    let expected_digest = signed.receipt.payload_blake3()?;
    if !constant_time_eq(expected_digest.as_bytes(), signed.payload_blake3.as_bytes()) {
        return Ok(false);
    }
    let Ok(pk_bytes) = BASE64.decode(signed.public_key_b64.trim().as_bytes()) else {
        return Ok(false);
    };
    if pk_bytes.len() != 32 {
        return Ok(false);
    }
    let Ok(sig_bytes) = BASE64.decode(signed.signature_b64.trim().as_bytes()) else {
        return Ok(false);
    };
    if sig_bytes.len() != 64 {
        return Ok(false);
    }
    let msg = receipt_signing_message(&expected_digest);
    let verifier = UnparsedPublicKey::new(&ED25519, pk_bytes);
    Ok(verifier.verify(msg.as_bytes(), &sig_bytes).is_ok())
}

/// Verifies a [`SignedExecutionReceipt`] AND asserts it was signed by `expected_public_key_b64`.
pub fn verify_signed_receipt_with_key(
    signed: &SignedExecutionReceipt,
    expected_public_key_b64: &str,
) -> Result<bool> {
    if !constant_time_eq(
        signed.public_key_b64.trim().as_bytes(),
        expected_public_key_b64.trim().as_bytes(),
    ) {
        return Ok(false);
    }
    verify_signed_receipt(signed)
}

/// Persistent Ed25519 signing authority for Kelson execution receipts.
#[derive(Clone)]
pub struct ReceiptSigner {
    keypair: Arc<Ed25519KeyPair>,
    public_key_b64: String,
    key_id: String,
}

impl std::fmt::Debug for ReceiptSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiptSigner")
            .field("key_id", &self.key_id)
            .field("public_key_b64", &self.public_key_b64)
            .finish()
    }
}

impl ReceiptSigner {
    fn from_keypair(kp: Ed25519KeyPair) -> Self {
        let pk_bytes = kp.public_key().as_ref();
        let public_key_b64 = BASE64.encode(pk_bytes);
        let key_hash = blake3_hex(pk_bytes);
        let key_id = key_hash[..16].to_string();
        Self {
            keypair: Arc::new(kp),
            public_key_b64,
            key_id,
        }
    }

    /// Loads `<data_dir>/receipt_signing_key.ed25519` or generates and persists a new key
    /// atomically with `0600` file permissions on Unix.
    pub fn open_or_create(data_dir: impl AsRef<Path>) -> Result<Self> {
        let dir = data_dir.as_ref();
        fs::create_dir_all(dir)?;
        let key_path = dir.join(RECEIPT_SIGNING_KEY_FILENAME);
        if key_path.exists() {
            let bytes = fs::read(&key_path)?;
            let kp = Self::parse_key_bytes(&bytes)?;
            return Ok(Self::from_keypair(kp));
        }

        let kp = Ed25519KeyPair::generate()
            .map_err(|_| KelsonError::Internal("ed25519 key generation failed".to_string()))?;
        let pkcs8 = kp
            .to_pkcs8()
            .map_err(|_| KelsonError::Internal("ed25519 pkcs8 serialization failed".to_string()))?;

        // Write to a sibling temp file created directly with 0600 perms, then atomically persist.
        let tmp_path = dir.join(format!(
            ".{RECEIPT_SIGNING_KEY_FILENAME}.tmp.{}",
            Uuid::now_v7().simple()
        ));
        write_secret_file_0600(&tmp_path, pkcs8.as_ref())?;
        // Handle concurrent startup cleanly: if another process created the key first, load theirs.
        match fs::hard_link(&tmp_path, &key_path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
                Ok(Self::from_keypair(kp))
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp_path);
                let existing = fs::read(&key_path)?;
                let loaded = Self::parse_key_bytes(&existing)?;
                Ok(Self::from_keypair(loaded))
            }
            Err(_) => {
                // Fallback for filesystems without hard_link support.
                fs::rename(&tmp_path, &key_path)?;
                Ok(Self::from_keypair(kp))
            }
        }
    }

    fn parse_key_bytes(bytes: &[u8]) -> Result<Ed25519KeyPair> {
        if bytes.len() == 32 {
            Ed25519KeyPair::from_seed_unchecked(bytes).map_err(|e| {
                KelsonError::InvalidArgument(format!("invalid ed25519 raw seed key: {e}"))
            })
        } else {
            Ed25519KeyPair::from_pkcs8(bytes).map_err(|e| {
                KelsonError::InvalidArgument(format!("invalid ed25519 pkcs8 key: {e}"))
            })
        }
    }

    /// Creates a deterministic signer from a raw 32-byte Ed25519 seed (useful for tests/HSMs).
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        let kp = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|e| KelsonError::InvalidArgument(format!("invalid ed25519 seed: {e}")))?;
        Ok(Self::from_keypair(kp))
    }

    /// Creates a fresh in-memory ephemeral signer (useful for tests).
    pub fn ephemeral() -> Result<Self> {
        let kp = Ed25519KeyPair::generate()
            .map_err(|_| KelsonError::Internal("ed25519 key generation failed".to_string()))?;
        Ok(Self::from_keypair(kp))
    }

    /// Base64-encoded 32-byte raw Ed25519 public key.
    pub fn public_key_b64(&self) -> &str {
        &self.public_key_b64
    }

    /// Short 16-hex-character BLAKE3 fingerprint of the public key.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Canonicalizes and signs an [`ExecutionReceiptV1`], returning a [`SignedExecutionReceipt`].
    pub fn sign(&self, mut receipt: ExecutionReceiptV1) -> Result<SignedExecutionReceipt> {
        if receipt.receipt_id.trim().is_empty() {
            receipt.receipt_id = ExecutionReceiptV1::generate_receipt_id();
        }
        validate_receipt_id(&receipt.receipt_id)?;
        if receipt.schema_version.trim().is_empty() {
            receipt.schema_version = RECEIPT_SCHEMA_VERSION.to_string();
        }
        if receipt.timestamp_utc.trim().is_empty() {
            receipt.timestamp_utc = Utc::now().to_rfc3339();
        }
        receipt.changed_files.sort();
        receipt.changed_files.dedup();

        let payload_blake3 = receipt.payload_blake3()?;
        let msg = receipt_signing_message(&payload_blake3);
        let sig = self.keypair.sign(msg.as_bytes());
        Ok(SignedExecutionReceipt {
            receipt,
            payload_blake3,
            signature_alg: RECEIPT_SIGNATURE_ALG.to_string(),
            public_key_b64: self.public_key_b64.clone(),
            signature_b64: BASE64.encode(sig.as_ref()),
        })
    }
}

fn write_secret_file_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    Ok(())
}

struct ReceiptCache {
    order: VecDeque<String>,
    entries: HashMap<String, SignedExecutionReceipt>,
    lookup_order: VecDeque<String>,
    lookup_entries: HashMap<String, SignedExecutionReceipt>,
    disk_hydrated: bool,
    cache_complete: bool,
}

impl ReceiptCache {
    fn new() -> Self {
        Self {
            order: VecDeque::new(),
            entries: HashMap::new(),
            lookup_order: VecDeque::new(),
            lookup_entries: HashMap::new(),
            disk_hydrated: false,
            cache_complete: false,
        }
    }

    fn sort_key(receipt: &SignedExecutionReceipt) -> (&str, &str) {
        (
            receipt.receipt.timestamp_utc.as_str(),
            receipt.receipt.receipt_id.as_str(),
        )
    }

    /// Inserts a newly written receipt into the chronological recent-tail cache (`order` is
    /// maintained oldest-at-front .. newest-at-back by `(timestamp_utc, receipt_id)`).
    fn insert_recent(&mut self, receipt: SignedExecutionReceipt, cap: usize) {
        if cap == 0 {
            self.cache_complete = false;
            return;
        }
        let id = receipt.receipt.receipt_id.clone();
        // If already present in lookup_entries, remove the duplicate there.
        if self.lookup_entries.remove(&id).is_some() {
            self.lookup_order.retain(|x| x != &id);
        }
        if self.entries.contains_key(&id) {
            self.order.retain(|x| x != &id);
        }
        let new_key = (
            receipt.receipt.timestamp_utc.clone(),
            receipt.receipt.receipt_id.clone(),
        );
        // Fast path: newly issued receipts belong at the newest back end.
        let insert_pos = match self
            .order
            .back()
            .and_then(|back_id| self.entries.get(back_id))
        {
            None => self.order.len(),
            Some(back) if Self::sort_key(back) <= (new_key.0.as_str(), new_key.1.as_str()) => {
                self.order.len()
            }
            Some(_) => self
                .order
                .iter()
                .position(|existing_id| {
                    self.entries.get(existing_id).is_some_and(|e| {
                        Self::sort_key(e) > (new_key.0.as_str(), new_key.1.as_str())
                    })
                })
                .unwrap_or(self.order.len()),
        };
        self.order.insert(insert_pos, id.clone());
        self.entries.insert(id, receipt);
        while self.entries.len() > cap {
            if let Some(evicted) = self.order.pop_front() {
                self.entries.remove(&evicted);
                self.cache_complete = false;
            } else {
                break;
            }
        }
    }

    /// Caches a receipt loaded from disk by `get()` without mutating `order` / `entries`
    /// (so fetching older receipts never corrupts `list_recent` chronology or short-circuits
    /// cold-start disk scans).
    fn insert_lookup(&mut self, receipt: SignedExecutionReceipt, cap: usize) {
        if cap == 0 {
            return;
        }
        let id = receipt.receipt.receipt_id.clone();
        if self.entries.contains_key(&id) {
            return;
        }
        if let std::collections::hash_map::Entry::Occupied(mut e) =
            self.lookup_entries.entry(id.clone())
        {
            e.insert(receipt);
            return;
        }
        while self.lookup_entries.len() >= cap {
            if let Some(evicted) = self.lookup_order.pop_front() {
                self.lookup_entries.remove(&evicted);
            } else {
                break;
            }
        }
        self.lookup_order.push_back(id.clone());
        self.lookup_entries.insert(id, receipt);
    }

    /// Hydrates the recent-tail cache from disk while preserving any concurrently inserted newer
    /// receipts already present in `entries`. Sets `cache_complete = true` iff all disk receipts
    /// were loaded and no entries had to be evicted to fit `cap`.
    fn hydrate_from_disk(
        &mut self,
        disk_receipts: &[SignedExecutionReceipt],
        all_disk_loaded: bool,
        cap: usize,
    ) {
        if cap == 0 {
            self.disk_hydrated = true;
            self.cache_complete = false;
            return;
        }
        let mut by_id: HashMap<String, SignedExecutionReceipt> =
            HashMap::with_capacity(disk_receipts.len() + self.entries.len());
        for r in disk_receipts {
            by_id.insert(r.receipt.receipt_id.clone(), r.clone());
        }
        for (id, r) in self.entries.drain() {
            by_id.entry(id).or_insert(r);
        }
        let mut merged: Vec<SignedExecutionReceipt> = by_id.into_values().collect();
        merged.sort_by(|a, b| Self::sort_key(a).cmp(&Self::sort_key(b)));
        let evicted = merged.len() > cap;
        if evicted {
            let drop_n = merged.len() - cap;
            merged.drain(..drop_n);
        }
        self.order.clear();
        for r in merged {
            let id = r.receipt.receipt_id.clone();
            if self.lookup_entries.remove(&id).is_some() {
                self.lookup_order.retain(|x| x != &id);
            }
            self.order.push_back(id.clone());
            self.entries.insert(id, r);
        }
        self.disk_hydrated = true;
        self.cache_complete = all_disk_loaded && !evicted;
    }

    fn get(&self, id: &str) -> Option<SignedExecutionReceipt> {
        self.entries
            .get(id)
            .or_else(|| self.lookup_entries.get(id))
            .cloned()
    }
}

/// Thread-safe bounded store for signed execution receipts backed by `<data_dir>/receipts/`.
#[derive(Clone)]
pub struct ReceiptStore {
    signer: ReceiptSigner,
    receipts_dir: Option<PathBuf>,
    max_entries: usize,
    cache: Arc<Mutex<ReceiptCache>>,
    #[cfg(test)]
    disk_scans: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    disk_file_reads: Arc<std::sync::atomic::AtomicUsize>,
}

impl std::fmt::Debug for ReceiptStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiptStore")
            .field("signer", &self.signer)
            .field("receipts_dir", &self.receipts_dir)
            .field("max_entries", &self.max_entries)
            .finish()
    }
}

impl ReceiptStore {
    /// Opens (or initializes) a persistent [`ReceiptStore`] under `data_dir`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_capacity(data_dir, DEFAULT_RECEIPT_CACHE_CAP)
    }

    /// Opens (or initializes) a persistent [`ReceiptStore`] with an explicit in-memory cache cap.
    pub fn open_with_capacity(data_dir: impl AsRef<Path>, max_entries: usize) -> Result<Self> {
        let base = data_dir.as_ref();
        fs::create_dir_all(base)?;
        let signer = ReceiptSigner::open_or_create(base)?;
        let receipts_dir = base.join(RECEIPTS_SUBDIR);
        fs::create_dir_all(&receipts_dir)?;
        let dir_has_receipts = fs::read_dir(&receipts_dir)?
            .filter_map(|e| e.ok())
            .any(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"));
        let mut cache = ReceiptCache::new();
        cache.disk_hydrated = !dir_has_receipts;
        cache.cache_complete = !dir_has_receipts;
        Ok(Self {
            signer,
            receipts_dir: Some(receipts_dir),
            max_entries: max_entries.max(1),
            cache: Arc::new(Mutex::new(cache)),
            #[cfg(test)]
            disk_scans: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(test)]
            disk_file_reads: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })
    }

    /// Creates an in-memory-only [`ReceiptStore`] with an ephemeral signing key (for tests/fallback).
    pub fn ephemeral(max_entries: usize) -> Result<Self> {
        let mut cache = ReceiptCache::new();
        cache.disk_hydrated = true;
        cache.cache_complete = true;
        Ok(Self {
            signer: ReceiptSigner::ephemeral()?,
            receipts_dir: None,
            max_entries: max_entries.max(1),
            cache: Arc::new(Mutex::new(cache)),
            #[cfg(test)]
            disk_scans: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(test)]
            disk_file_reads: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })
    }

    pub fn signer(&self) -> &ReceiptSigner {
        &self.signer
    }

    pub fn public_key_b64(&self) -> &str {
        self.signer.public_key_b64()
    }

    /// Signs `receipt`, persists it to `<data_dir>/receipts/<receipt_id>.json`, and caches it.
    pub fn issue_and_store(&self, receipt: ExecutionReceiptV1) -> Result<SignedExecutionReceipt> {
        let signed = self.signer.sign(receipt)?;
        self.put(signed.clone())?;
        Ok(signed)
    }

    /// Persists an already-signed receipt to disk (when persistent) and inserts it in the cache.
    pub fn put(&self, signed: SignedExecutionReceipt) -> Result<()> {
        let id = &signed.receipt.receipt_id;
        validate_receipt_id(id)?;
        if let Some(ref dir) = self.receipts_dir {
            let final_path = dir.join(format!("{id}.json"));
            let tmp_path = dir.join(format!(".{id}.tmp.{}", Uuid::now_v7().simple()));
            let payload = serde_json::to_vec_pretty(&signed)?;
            {
                let mut f = fs::File::create(&tmp_path)?;
                f.write_all(&payload)?;
                f.sync_all()?;
            }
            fs::rename(&tmp_path, &final_path)?;
        }
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert_recent(signed, self.max_entries);
        Ok(())
    }

    /// Loads a signed receipt by ID from the in-memory cache or `<data_dir>/receipts/<id>.json`.
    pub fn get(&self, receipt_id: &str) -> Result<Option<SignedExecutionReceipt>> {
        validate_receipt_id(receipt_id)?;
        {
            let guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(hit) = guard.get(receipt_id) {
                return Ok(Some(hit));
            }
        }
        let Some(ref dir) = self.receipts_dir else {
            return Ok(None);
        };
        let path = dir.join(format!("{receipt_id}.json"));
        if !path.is_file() {
            return Ok(None);
        }
        let raw = fs::read(&path)?;
        let parsed: SignedExecutionReceipt = serde_json::from_slice(&raw)?;
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert_lookup(parsed.clone(), self.max_entries);
        Ok(Some(parsed))
    }

    /// Returns up to `limit` most recently issued receipts (newest first).
    pub fn list_recent(&self, limit: usize) -> Result<Vec<SignedExecutionReceipt>> {
        self.list_recent_filtered(limit, |_| true)
    }

    /// Returns up to `limit` most recently issued receipts matching `predicate` (newest first).
    pub fn list_recent_filtered<F>(
        &self,
        limit: usize,
        mut predicate: F,
    ) -> Result<Vec<SignedExecutionReceipt>>
    where
        F: FnMut(&SignedExecutionReceipt) -> bool,
    {
        let cap = limit.clamp(1, 500);
        let (disk_hydrated, cache_complete, mut matched, checked_ids): (
            bool,
            bool,
            Vec<SignedExecutionReceipt>,
            Option<std::collections::HashSet<String>>,
        ) = {
            let guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if self.receipts_dir.is_some() && !guard.disk_hydrated {
                (false, false, Vec::new(), None)
            } else {
                let items: Vec<SignedExecutionReceipt> = guard
                    .order
                    .iter()
                    .rev()
                    .filter_map(|id| guard.entries.get(id))
                    .filter(|r| predicate(r))
                    .take(cap)
                    .cloned()
                    .collect();
                let need_post_eviction_fallback =
                    self.receipts_dir.is_some() && !guard.cache_complete && items.len() < cap;
                let checked = if need_post_eviction_fallback {
                    Some(guard.entries.keys().cloned().collect())
                } else {
                    None
                };
                (guard.disk_hydrated, guard.cache_complete, items, checked)
            }
        };
        if self.receipts_dir.is_none()
            || (disk_hydrated && (cache_complete || matched.len() >= cap))
        {
            return Ok(matched);
        }
        let Some(ref dir) = self.receipts_dir else {
            return Ok(matched);
        };

        #[cfg(test)]
        self.disk_scans
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        // Collect only `.json` filenames and sort newest-first (`rcpt_<uuidv7>.json` sorts
        // chronologically by embedded 48-bit Unix ms timestamp + monotonic counter).
        let mut disk_entries: Vec<(String, PathBuf)> = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            disk_entries.push((name, path));
        }
        disk_entries.sort_by(|a, b| b.0.cmp(&a.0));

        if !disk_hydrated {
            let total_disk_files = disk_entries.len();
            let all_disk_loaded = total_disk_files <= self.max_entries;
            let hydrate_target = total_disk_files.min(self.max_entries);
            let mut hydrate_batch: Vec<SignedExecutionReceipt> = Vec::with_capacity(hydrate_target);

            if all_disk_loaded {
                for (_, path) in &disk_entries {
                    #[cfg(test)]
                    self.disk_file_reads
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if let Ok(raw) = fs::read(path)
                        && let Ok(parsed) = serde_json::from_slice::<SignedExecutionReceipt>(&raw)
                    {
                        hydrate_batch.push(parsed);
                    }
                }
                let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                guard.hydrate_from_disk(&hydrate_batch, true, self.max_entries);
                if guard.cache_complete {
                    let items = guard
                        .order
                        .iter()
                        .rev()
                        .filter_map(|id| guard.entries.get(id))
                        .filter(|r| predicate(r))
                        .take(cap)
                        .cloned()
                        .collect();
                    return Ok(items);
                }
                // Rare concurrent `put()` overflowed `max_entries` during cold hydration: merge
                // the bounded loaded batch with `guard.entries` so nothing is missed.
                let mut combined: HashMap<String, SignedExecutionReceipt> =
                    HashMap::with_capacity(hydrate_batch.len() + guard.entries.len());
                for r in hydrate_batch {
                    combined.insert(r.receipt.receipt_id.clone(), r);
                }
                for (id, r) in &guard.entries {
                    combined.entry(id.clone()).or_insert_with(|| r.clone());
                }
                drop(guard);
                let mut out: Vec<SignedExecutionReceipt> =
                    combined.into_values().filter(|r| predicate(r)).collect();
                out.sort_by(|a, b| {
                    b.receipt
                        .timestamp_utc
                        .cmp(&a.receipt.timestamp_utc)
                        .then_with(|| b.receipt.receipt_id.cmp(&a.receipt.receipt_id))
                });
                out.truncate(cap);
                return Ok(out);
            }

            // Cold start with more disk files than `max_entries`: hydrate the newest `max_entries`
            // and stop reading older files as soon as `cap` predicate matches are found.
            for (_, path) in &disk_entries {
                let need_hydrate = hydrate_batch.len() < hydrate_target;
                let need_match = matched.len() < cap;
                if !need_hydrate && !need_match {
                    break;
                }
                #[cfg(test)]
                self.disk_file_reads
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if let Ok(raw) = fs::read(path)
                    && let Ok(parsed) = serde_json::from_slice::<SignedExecutionReceipt>(&raw)
                {
                    if need_match && predicate(&parsed) {
                        matched.push(parsed.clone());
                    }
                    if need_hydrate {
                        hydrate_batch.push(parsed);
                    }
                }
            }
            {
                let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                guard.hydrate_from_disk(&hydrate_batch, false, self.max_entries);
            }
            matched.sort_by(|a, b| {
                b.receipt
                    .timestamp_utc
                    .cmp(&a.receipt.timestamp_utc)
                    .then_with(|| b.receipt.receipt_id.cmp(&a.receipt.receipt_id))
            });
            matched.truncate(cap);
            return Ok(matched);
        }

        // Post-eviction fallback (`disk_hydrated && !cache_complete && matched.len() < cap`):
        // skip entries already inspected in RAM and stream older files newest-first, stopping
        // immediately once `cap` predicate matches are found.
        let skip_ids = checked_ids.unwrap_or_default();
        for (name, path) in &disk_entries {
            if matched.len() >= cap {
                break;
            }
            if let Some(stem) = name.strip_suffix(".json")
                && skip_ids.contains(stem)
            {
                continue;
            }
            #[cfg(test)]
            self.disk_file_reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Ok(raw) = fs::read(path)
                && let Ok(parsed) = serde_json::from_slice::<SignedExecutionReceipt>(&raw)
                && predicate(&parsed)
            {
                matched.push(parsed);
            }
        }
        matched.sort_by(|a, b| {
            b.receipt
                .timestamp_utc
                .cmp(&a.receipt.timestamp_utc)
                .then_with(|| b.receipt.receipt_id.cmp(&a.receipt.receipt_id))
        });
        matched.truncate(cap);
        Ok(matched)
    }

    /// Cryptographically verifies an already-loaded receipt against both its embedded key
    /// and this store's local signing public key.
    pub fn verify_loaded(&self, signed: SignedExecutionReceipt) -> ReceiptVerifyReport {
        let matches_local_key = constant_time_eq(
            signed.public_key_b64.trim().as_bytes(),
            self.public_key_b64().as_bytes(),
        );
        match verify_signed_receipt(&signed) {
            Ok(valid) => ReceiptVerifyReport {
                receipt_id: signed.receipt.receipt_id,
                valid,
                payload_blake3: signed.payload_blake3,
                public_key_b64: signed.public_key_b64,
                matches_local_key,
                error: if valid {
                    None
                } else {
                    Some("receipt signature or BLAKE3 payload digest mismatch".to_string())
                },
            },
            Err(e) => ReceiptVerifyReport {
                receipt_id: signed.receipt.receipt_id,
                valid: false,
                payload_blake3: signed.payload_blake3,
                public_key_b64: signed.public_key_b64,
                matches_local_key,
                error: Some(e.to_string()),
            },
        }
    }

    /// Loads and cryptographically verifies a stored receipt against both its embedded key
    /// and this store's local signing public key.
    pub fn verify_stored(&self, receipt_id: &str) -> Result<ReceiptVerifyReport> {
        let Some(signed) = self.get(receipt_id)? else {
            return Err(KelsonError::NotFound(format!("receipt {receipt_id}")));
        };
        Ok(self.verify_loaded(signed))
    }
}

#[derive(Deserialize, Default)]
pub(crate) struct ListReceiptsQuery {
    limit: Option<usize>,
}

fn receipt_error_response(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
) -> axum::response::Response {
    (
        status,
        Json(serde_json::json!({
            "code": code,
            "error": message.into(),
        })),
    )
        .into_response()
}

fn resolve_receipt_principal(
    state: &AppState,
    principal_ext: Option<Extension<AuthPrincipal>>,
) -> std::result::Result<AuthPrincipal, axum::response::Response> {
    match principal_ext {
        Some(Extension(p)) => Ok(p),
        None if !state.auth_enabled() => Ok(AuthPrincipal::anonymous_admin()),
        None => {
            state.metrics.record_auth_failure();
            Err(receipt_error_response(
                StatusCode::FORBIDDEN,
                "forbidden",
                "missing authenticated principal",
            ))
        }
    }
}

fn authorize_receipt_workspace(
    state: &AppState,
    principal: &AuthPrincipal,
    workspace_id: &str,
    action: &str,
    receipt_id: &str,
) -> std::result::Result<(), axum::response::Response> {
    if !principal.allows_role(AuthRole::Reader)
        || !state.authorize_workspace(principal, workspace_id, AuthRole::Reader)
    {
        state.metrics.record_auth_failure();
        let ws = WorkspaceId::new(workspace_id);
        state.record_audit_best_effort(
            "auth.forbidden",
            Actor::System,
            None,
            Some(&ws),
            serde_json::json!({
                "subject": principal.subject,
                "role": principal.role.as_str(),
                "action": action,
                "receipt_id": receipt_id,
                "reason": "principal is not authorized to access receipt workspace",
            }),
        );
        return Err(receipt_error_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            format!(
                "subject '{}' is not authorized to access receipt '{receipt_id}'",
                principal.subject
            ),
        ));
    }
    Ok(())
}

/// Mountable Axum router exposing `GET /receipts`, `GET /receipts/{id}`, and `GET /receipts/{id}/verify`.
pub fn receipt_router(state: AppState) -> Router {
    Router::new()
        .route("/receipts", get(http_list_receipts))
        .route("/receipts/{id}", get(http_get_receipt))
        .route("/receipts/{id}/verify", get(http_verify_receipt))
        .with_state(state)
}

#[utoipa::path(
    get,
    path = "/receipts",
    params(("limit" = Option<usize>, Query, description = "Maximum number of recent receipts to return (1..=500, default 50)")),
    responses(
        (status = 200, description = "Authorized recent execution receipts (newest first)", body = ReceiptListResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden")
    )
)]
pub(crate) async fn http_list_receipts(
    State(state): State<AppState>,
    principal_ext: Option<Extension<AuthPrincipal>>,
    Query(q): Query<ListReceiptsQuery>,
) -> impl IntoResponse {
    let principal = match resolve_receipt_principal(&state, principal_ext) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    if !principal.allows_role(AuthRole::Reader) {
        state.metrics.record_auth_failure();
        return receipt_error_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "reader role required to list receipts",
        );
    }
    let limit = q.limit.unwrap_or(50);
    let st = state.clone();
    let res = tokio::task::spawn_blocking(move || {
        st.receipts.list_recent_filtered(limit, |r| {
            st.authorize_workspace(&principal, &r.receipt.workspace_id, AuthRole::Reader)
        })
    })
    .await;
    match res {
        Ok(Ok(receipts)) => {
            (StatusCode::OK, Json(ReceiptListResponse { receipts })).into_response()
        }
        Ok(Err(e)) => {
            receipt_error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string())
        }
        Err(e) => receipt_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            format!("receipt task join error: {e}"),
        ),
    }
}

#[utoipa::path(
    get,
    path = "/receipts/{id}",
    params(("id" = String, Path, description = "Execution receipt identifier (rcpt_...)")),
    responses(
        (status = 200, description = "Signed execution receipt", body = SignedExecutionReceipt),
        (status = 400, description = "Invalid receipt ID"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Receipt not found")
    )
)]
pub(crate) async fn http_get_receipt(
    State(state): State<AppState>,
    principal_ext: Option<Extension<AuthPrincipal>>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    let principal = match resolve_receipt_principal(&state, principal_ext) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let store = Arc::clone(&state.receipts);
    let id_bg = id.clone();
    let res = tokio::task::spawn_blocking(move || store.get(&id_bg)).await;
    match res {
        Ok(Ok(Some(receipt))) => {
            if let Err(resp) = authorize_receipt_workspace(
                &state,
                &principal,
                &receipt.receipt.workspace_id,
                "receipt.get",
                &id,
            ) {
                return resp;
            }
            (StatusCode::OK, Json(receipt)).into_response()
        }
        Ok(Ok(None)) => {
            receipt_error_response(StatusCode::NOT_FOUND, "not_found", "receipt not found")
        }
        Ok(Err(KelsonError::InvalidArgument(msg))) => {
            receipt_error_response(StatusCode::BAD_REQUEST, "invalid", msg)
        }
        Ok(Err(e)) => {
            receipt_error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string())
        }
        Err(e) => receipt_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            format!("receipt task join error: {e}"),
        ),
    }
}

#[utoipa::path(
    get,
    path = "/receipts/{id}/verify",
    params(("id" = String, Path, description = "Execution receipt identifier (rcpt_...)")),
    responses(
        (status = 200, description = "Receipt cryptographic verification report", body = ReceiptVerifyReport),
        (status = 400, description = "Invalid receipt ID"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Receipt not found")
    )
)]
pub(crate) async fn http_verify_receipt(
    State(state): State<AppState>,
    principal_ext: Option<Extension<AuthPrincipal>>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    let principal = match resolve_receipt_principal(&state, principal_ext) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let store = Arc::clone(&state.receipts);
    let id_bg = id.clone();
    let res = tokio::task::spawn_blocking(move || store.get(&id_bg)).await;
    match res {
        Ok(Ok(Some(signed))) => {
            if let Err(resp) = authorize_receipt_workspace(
                &state,
                &principal,
                &signed.receipt.workspace_id,
                "receipt.verify",
                &id,
            ) {
                return resp;
            }
            let store_verify = Arc::clone(&state.receipts);
            let verified =
                tokio::task::spawn_blocking(move || store_verify.verify_loaded(signed)).await;
            match verified {
                Ok(report) => (StatusCode::OK, Json(report)).into_response(),
                Err(e) => receipt_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    format!("receipt task join error: {e}"),
                ),
            }
        }
        Ok(Ok(None)) => {
            receipt_error_response(StatusCode::NOT_FOUND, "not_found", format!("receipt {id}"))
        }
        Ok(Err(KelsonError::InvalidArgument(msg))) => {
            receipt_error_response(StatusCode::BAD_REQUEST, "invalid", msg)
        }
        Ok(Err(e)) => {
            receipt_error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string())
        }
        Err(e) => receipt_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            format!("receipt task join error: {e}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_receipt() -> ExecutionReceiptV1 {
        ExecutionReceiptV1 {
            receipt_id: ExecutionReceiptV1::generate_receipt_id(),
            schema_version: RECEIPT_SCHEMA_VERSION.to_string(),
            timestamp_utc: "2026-12-29T23:00:00Z".to_string(),
            workspace_id: "ws_demo".to_string(),
            branch: "main".to_string(),
            pre_commit_id: "a".repeat(64),
            post_commit_id: "b".repeat(64),
            pre_volume_manifest: Some("m_pre_1234".to_string()),
            post_volume_manifest: Some("m_post_5678".to_string()),
            command_blake3: ExecutionReceiptV1::command_digest("cargo test"),
            exit_code: 0,
            changed_files: vec!["src/b.rs".to_string(), "src/a.rs".to_string()],
            egress_audit_root: Some("c".repeat(64)),
            egress_blocked_count: 2,
            backend: "firecracker-ublk".to_string(),
        }
    }

    #[test]
    fn sign_and_verify_offline_roundtrip_and_tamper_detection() {
        let signer = ReceiptSigner::from_seed(&[7u8; 32]).unwrap();
        let signed = signer.sign(sample_receipt()).unwrap();
        assert_eq!(signed.receipt.changed_files, vec!["src/a.rs", "src/b.rs"]);
        assert!(verify_signed_receipt(&signed).unwrap());
        assert!(verify_signed_receipt_with_key(&signed, signer.public_key_b64()).unwrap());

        // Tamper exit_code -> must fail verification.
        let mut tampered_exit = signed.clone();
        tampered_exit.receipt.exit_code = 1;
        assert!(!verify_signed_receipt(&tampered_exit).unwrap());

        // Tamper changed_files -> must fail verification.
        let mut tampered_files = signed.clone();
        tampered_files
            .receipt
            .changed_files
            .push("src/evil.rs".to_string());
        assert!(!verify_signed_receipt(&tampered_files).unwrap());

        // Tamper signature -> must fail verification.
        let mut tampered_sig = signed.clone();
        let mut sig_raw = BASE64.decode(&tampered_sig.signature_b64).unwrap();
        sig_raw[0] ^= 0xFF;
        tampered_sig.signature_b64 = BASE64.encode(sig_raw);
        assert!(!verify_signed_receipt(&tampered_sig).unwrap());

        // Wrong pinned public key -> must fail key-pinned verification.
        let other = ReceiptSigner::from_seed(&[9u8; 32]).unwrap();
        assert!(!verify_signed_receipt_with_key(&signed, other.public_key_b64()).unwrap());
    }

    #[test]
    fn persistent_key_and_receipt_store_survive_restart_with_0600_perms() {
        let dir = tempfile::tempdir().unwrap();
        let store1 = ReceiptStore::open_with_capacity(dir.path(), 2).unwrap();
        let pk1 = store1.public_key_b64().to_string();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(dir.path().join(RECEIPT_SIGNING_KEY_FILENAME)).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        let r1 = store1.issue_and_store(sample_receipt()).unwrap();
        let r2 = store1.issue_and_store(sample_receipt()).unwrap();
        let r3 = store1.issue_and_store(sample_receipt()).unwrap();

        // Cache cap is 2, so r1 was evicted from RAM but must still load from disk.
        let loaded_r1 = store1.get(&r1.receipt.receipt_id).unwrap().unwrap();
        assert_eq!(loaded_r1, r1);

        // Cold restart loads exact same Ed25519 key and verifies stored receipts from disk.
        let store2 = ReceiptStore::open(dir.path()).unwrap();
        assert_eq!(store2.public_key_b64(), pk1);
        let rep = store2.verify_stored(&r3.receipt.receipt_id).unwrap();
        assert!(rep.valid);
        assert!(rep.matches_local_key);
        assert_eq!(store2.list_recent(10).unwrap().len(), 3);
        let _ = r2;
    }

    #[test]
    fn receipt_id_validation_rejects_traversal() {
        assert!(validate_receipt_id("rcpt_0123456789abcdef").is_ok());
        assert!(validate_receipt_id("../etc/passwd").is_err());
        assert!(validate_receipt_id("rcpt_../../evil").is_err());
        assert!(validate_receipt_id("not_rcpt_123").is_err());
    }

    #[test]
    fn generated_receipt_ids_are_collision_free_within_same_millisecond() {
        let mut seen = std::collections::HashSet::with_capacity(1000);
        for _ in 0..1000 {
            let id = ExecutionReceiptV1::generate_receipt_id();
            assert!(validate_receipt_id(&id).is_ok());
            assert!(seen.insert(id), "duplicate receipt_id generated");
        }
        assert_eq!(seen.len(), 1000);
    }

    #[test]
    fn disk_get_preserves_list_recent_chronology_and_cold_start_hydration() {
        let dir = tempfile::tempdir().unwrap();
        let store1 = ReceiptStore::open_with_capacity(dir.path(), 2).unwrap();

        let mut raw1 = sample_receipt();
        raw1.timestamp_utc = "2026-12-29T23:00:01Z".to_string();
        let r1 = store1.issue_and_store(raw1).unwrap();

        let mut raw2 = sample_receipt();
        raw2.timestamp_utc = "2026-12-29T23:00:02Z".to_string();
        let r2 = store1.issue_and_store(raw2).unwrap();

        let mut raw3 = sample_receipt();
        raw3.timestamp_utc = "2026-12-29T23:00:03Z".to_string();
        let r3 = store1.issue_and_store(raw3).unwrap();

        // Warm cache cap=2 holds [r2, r3]; fetching evicted oldest r1 from disk MUST NOT
        // push r1 to the newest end or evict r2.
        assert_eq!(store1.get(&r1.receipt.receipt_id).unwrap().unwrap(), r1);
        let recent_after_get: Vec<String> = store1
            .list_recent(2)
            .unwrap()
            .into_iter()
            .map(|r| r.receipt.receipt_id)
            .collect();
        assert_eq!(
            recent_after_get,
            vec![r3.receipt.receipt_id.clone(), r2.receipt.receipt_id.clone()]
        );

        // Cold restart: fetching oldest r1 FIRST MUST NOT short-circuit list_recent(1)!
        let store2 = ReceiptStore::open_with_capacity(dir.path(), 10).unwrap();
        assert_eq!(store2.get(&r1.receipt.receipt_id).unwrap().unwrap(), r1);
        let top1: Vec<String> = store2
            .list_recent(1)
            .unwrap()
            .into_iter()
            .map(|r| r.receipt.receipt_id)
            .collect();
        assert_eq!(top1, vec![r3.receipt.receipt_id.clone()]);
        let all3: Vec<String> = store2
            .list_recent(10)
            .unwrap()
            .into_iter()
            .map(|r| r.receipt.receipt_id)
            .collect();
        assert_eq!(
            all3,
            vec![
                r3.receipt.receipt_id,
                r2.receipt.receipt_id,
                r1.receipt.receipt_id,
            ]
        );
    }

    #[tokio::test]
    async fn receipt_http_errors_emit_structured_code_and_error_fields() {
        use crate::extensions::{AppExtensions, AuthDecision, AuthProvider};
        use axum::http::{HeaderMap, header};
        use std::net::IpAddr;

        struct TestAuth;
        impl AuthProvider for TestAuth {
            fn auth_enabled(&self) -> bool {
                true
            }
            fn authenticate_http(
                &self,
                _method: &str,
                _path: &str,
                headers: &HeaderMap,
                _peer_ip: Option<IpAddr>,
            ) -> AuthDecision {
                let tok = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("Bearer "))
                    .unwrap_or("");
                match tok {
                    "admin-tok" => AuthDecision::Allowed(AuthPrincipal::admin()),
                    "other-reader" => AuthDecision::Allowed(AuthPrincipal::new(
                        "reader-other",
                        AuthRole::Reader,
                        Some(vec!["other-ws".to_string()]),
                    )),
                    _ => AuthDecision::Unauthorized {
                        message: "unauthorized".to_string(),
                        www_authenticate: None,
                    },
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open_with_extensions(
            crate::state::AppConfig {
                data_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
            AppExtensions {
                auth_provider: Some(Arc::new(TestAuth)),
                ..Default::default()
            },
        )
        .unwrap();
        let signed = state.receipts.issue_and_store(sample_receipt()).unwrap();
        let app = crate::http::router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // 1. Invalid receipt ID -> 400 with code="invalid" + error
        let resp_bad = client
            .get(format!("{base}/receipts/not-a-valid-id"))
            .bearer_auth("admin-tok")
            .send()
            .await
            .unwrap();
        assert_eq!(resp_bad.status(), StatusCode::BAD_REQUEST);
        let body_bad: Value = resp_bad.json().await.unwrap();
        assert_eq!(body_bad["code"], "invalid");
        assert!(body_bad["error"].is_string());

        // 2. Missing receipt -> 404 with code="not_found" + error
        let resp_404 = client
            .get(format!("{base}/receipts/rcpt_0000000000000000"))
            .bearer_auth("admin-tok")
            .send()
            .await
            .unwrap();
        assert_eq!(resp_404.status(), StatusCode::NOT_FOUND);
        let body_404: Value = resp_404.json().await.unwrap();
        assert_eq!(body_404["code"], "not_found");
        assert!(body_404["error"].is_string());

        // 3. Unauthorized workspace reader -> 403 with code="forbidden" + error
        let resp_403 = client
            .get(format!(
                "{base}/receipts/{}/verify",
                signed.receipt.receipt_id
            ))
            .bearer_auth("other-reader")
            .send()
            .await
            .unwrap();
        assert_eq!(resp_403.status(), StatusCode::FORBIDDEN);
        let body_403: Value = resp_403.json().await.unwrap();
        assert_eq!(body_403["code"], "forbidden");
        assert!(body_403["error"].is_string());
    }

    #[test]
    fn list_recent_filtered_uses_complete_cache_and_early_stops_disk_fallback() {
        use std::sync::atomic::Ordering;

        // 1. Fresh persistent store (`cache_complete == true`) must NOT scan disk when matching
        //    results < limit (including 0 matches).
        let dir1 = tempfile::tempdir().unwrap();
        let store1 = ReceiptStore::open_with_capacity(dir1.path(), 10).unwrap();
        let mut issued1 = Vec::new();
        for i in 0..3 {
            let mut r = sample_receipt();
            r.workspace_id = "ws_a".to_string();
            r.timestamp_utc = format!("2026-12-29T23:00:{i:02}Z");
            issued1.push(store1.issue_and_store(r).unwrap());
        }

        let empty = store1
            .list_recent_filtered(50, |r| r.receipt.workspace_id == "ws_other")
            .unwrap();
        assert!(empty.is_empty());
        assert_eq!(store1.disk_scans.load(Ordering::SeqCst), 0);
        assert_eq!(store1.disk_file_reads.load(Ordering::SeqCst), 0);

        let all_a = store1
            .list_recent_filtered(50, |r| r.receipt.workspace_id == "ws_a")
            .unwrap();
        assert_eq!(all_a.len(), 3);
        assert_eq!(all_a[0].receipt.receipt_id, issued1[2].receipt.receipt_id);
        assert_eq!(store1.disk_scans.load(Ordering::SeqCst), 0);
        assert_eq!(store1.disk_file_reads.load(Ordering::SeqCst), 0);

        // Cold restart with `total_disk_files (3) <= max_entries (10)` hydrates once and sets
        // `cache_complete = true`, so subsequent calls with `< limit` never scan disk again.
        let store2 = ReceiptStore::open_with_capacity(dir1.path(), 10).unwrap();
        let cold_empty = store2
            .list_recent_filtered(50, |r| r.receipt.workspace_id == "ws_other")
            .unwrap();
        assert!(cold_empty.is_empty());
        assert_eq!(store2.disk_scans.load(Ordering::SeqCst), 1);
        assert_eq!(store2.disk_file_reads.load(Ordering::SeqCst), 3);

        let repeat_empty = store2
            .list_recent_filtered(50, |r| r.receipt.workspace_id == "ws_other")
            .unwrap();
        assert!(repeat_empty.is_empty());
        let repeat_a = store2
            .list_recent_filtered(50, |r| r.receipt.workspace_id == "ws_a")
            .unwrap();
        assert_eq!(repeat_a.len(), 3);
        assert_eq!(
            store2.disk_scans.load(Ordering::SeqCst),
            1,
            "complete cache after cold hydration must serve < limit queries without re-scanning disk"
        );
        assert_eq!(store2.disk_file_reads.load(Ordering::SeqCst), 3);

        // 2. Post-eviction fallback (`!cache_complete`): sorts filenames newest-first, skips
        //    entries already checked in RAM, and stops reading as soon as `cap` matches are found.
        let dir2 = tempfile::tempdir().unwrap();
        let store3 = ReceiptStore::open_with_capacity(dir2.path(), 2).unwrap();
        let mut issued2 = Vec::new();
        for i in 0..15 {
            let mut r = sample_receipt();
            r.workspace_id = "ws_a".to_string();
            r.timestamp_utc = format!("2026-12-29T23:00:{i:02}Z");
            issued2.push(store3.issue_and_store(r).unwrap());
        }

        // Cache holds [13, 14]; asking for 4 needs only 2 older files ([12, 11]) from disk.
        let top4 = store3
            .list_recent_filtered(4, |r| r.receipt.workspace_id == "ws_a")
            .unwrap();
        let top4_ids: Vec<String> = top4.into_iter().map(|r| r.receipt.receipt_id).collect();
        assert_eq!(
            top4_ids,
            vec![
                issued2[14].receipt.receipt_id.clone(),
                issued2[13].receipt.receipt_id.clone(),
                issued2[12].receipt.receipt_id.clone(),
                issued2[11].receipt.receipt_id.clone(),
            ]
        );
        assert_eq!(store3.disk_scans.load(Ordering::SeqCst), 1);
        assert_eq!(
            store3.disk_file_reads.load(Ordering::SeqCst),
            2,
            "post-eviction disk fallback must skip cached IDs and stop early after cap matches"
        );

        // Cold restart with `total_disk_files (15) > max_entries (2)` must ALSO stop early after
        // reading only the newest `max(max_entries, cap) == 4` files.
        let store4 = ReceiptStore::open_with_capacity(dir2.path(), 2).unwrap();
        let cold_top4 = store4
            .list_recent_filtered(4, |r| r.receipt.workspace_id == "ws_a")
            .unwrap();
        let cold_top4_ids: Vec<String> = cold_top4
            .into_iter()
            .map(|r| r.receipt.receipt_id)
            .collect();
        assert_eq!(cold_top4_ids, top4_ids);
        assert_eq!(store4.disk_scans.load(Ordering::SeqCst), 1);
        assert_eq!(
            store4.disk_file_reads.load(Ordering::SeqCst),
            4,
            "cold-start fallback over > max_entries files must stop reading once hydrated and cap matched"
        );

        // Subsequent request satisfiable from hydrated tail (limit=2) hits RAM with 0 extra I/O.
        let hot_top2 = store4
            .list_recent_filtered(2, |r| r.receipt.workspace_id == "ws_a")
            .unwrap();
        assert_eq!(hot_top2.len(), 2);
        assert_eq!(store4.disk_scans.load(Ordering::SeqCst), 1);
        assert_eq!(store4.disk_file_reads.load(Ordering::SeqCst), 4);
    }
}
