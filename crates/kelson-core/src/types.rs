use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WorkspaceId(pub String);

impl WorkspaceId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn generate() -> Self {
        Self(format!("ws_{}", Uuid::now_v7().simple()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for WorkspaceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct VersionId(pub String);

impl VersionId {
    pub fn new(hash: impl Into<String>) -> Self {
        Self(hash.into())
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(blake3::hash(bytes).to_hex().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn short(&self) -> &str {
        let s = self.0.as_str();
        match s.char_indices().nth(12) {
            Some((idx, _)) => &s[..idx],
            None => s,
        }
    }
}

impl fmt::Display for VersionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BranchName(pub String);

impl BranchName {
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    pub fn main_branch() -> Self {
        Self("main".to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BranchName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionId(pub String);

impl SessionId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn generate() -> Self {
        Self(format!("sess_{}", Uuid::now_v7().simple()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EntryId(pub String);

impl EntryId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn generate() -> Self {
        Self(format!("ent_{}", Uuid::now_v7().simple()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EntryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AttachmentId(pub String);

impl AttachmentId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn generate() -> Self {
        Self(format!("att_{}", Uuid::now_v7().simple()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AttachmentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SnapshotId(pub String);

impl SnapshotId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn generate() -> Self {
        Self(format!("snap_{}", Uuid::now_v7().simple()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SnapshotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Monotonically increasing fencing token protecting single-writer invariants
/// across distributed compute attachments and offline API writers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FenceToken(pub u64);

impl FenceToken {
    pub fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }

    /// Monotonically increments the fence token, returning an error on `u64::MAX` overflow
    /// instead of silently saturating and weakening single-writer fencing.
    pub fn checked_next(self) -> crate::Result<Self> {
        self.0.checked_add(1).map(Self).ok_or_else(|| {
            crate::KelsonError::Conflict("fence token overflow (u64::MAX)".to_string())
        })
    }
}

/// Validates workspace, branch, version, and session identifiers against traversal
/// and delimiter-injection patterns.
pub fn validate_identifier(kind: &str, value: &str, allow_slash: bool) -> crate::Result<()> {
    if value.is_empty() || value.len() > 256 {
        return Err(crate::KelsonError::InvalidArgument(format!(
            "invalid {kind}: must be 1..=256 bytes"
        )));
    }
    if value.starts_with('/') || value.ends_with('/') {
        return Err(crate::KelsonError::InvalidArgument(format!(
            "invalid {kind}: leading/trailing slash not allowed"
        )));
    }
    if value.chars().any(|c| {
        c == '\0'
            || c == '\\'
            || c.is_control()
            || c.is_whitespace()
            || matches!(c, '"' | '\'' | ';' | '?' | '#' | '&' | '%' | '<' | '>')
            || (!allow_slash && c == '/')
    }) {
        return Err(crate::KelsonError::InvalidArgument(format!(
            "invalid {kind}: contains forbidden character"
        )));
    }
    for seg in value.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(crate::KelsonError::InvalidArgument(format!(
                "invalid {kind}: empty or dot path segment"
            )));
        }
    }
    Ok(())
}

impl fmt::Display for FenceToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Actor {
    Model,
    Harness,
    Human,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub session_id: Option<SessionId>,
    pub entry_id: Option<EntryId>,
    pub tool_call_id: Option<String>,
    pub compute_id: Option<AttachmentId>,
    pub actor: Actor,
    pub timestamp: DateTime<Utc>,
}

impl Provenance {
    pub fn system() -> Self {
        Self {
            session_id: None,
            entry_id: None,
            tool_call_id: None,
            compute_id: None,
            actor: Actor::System,
            timestamp: Utc::now(),
        }
    }

    pub fn harness(session_id: Option<SessionId>, tool_call_id: Option<String>) -> Self {
        Self {
            session_id,
            entry_id: None,
            tool_call_id,
            compute_id: None,
            actor: Actor::Harness,
            timestamp: Utc::now(),
        }
    }

    pub fn model(session_id: Option<SessionId>, tool_call_id: Option<String>) -> Self {
        Self {
            session_id,
            entry_id: None,
            tool_call_id,
            compute_id: None,
            actor: Actor::Model,
            timestamp: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuSpec {
    pub gpu_type: String,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadOnlyMount {
    pub host_path: String,
    pub guest_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    #[default]
    None,
    EgressAllowlist,
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeSpec {
    pub vcpu: u32,
    pub memory_mib: u32,
    pub gpu: Option<GpuSpec>,
    pub image: String,
    pub network: NetworkMode,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Opaque context key (e.g. workspace or attachment ID) forwarded to an optional
    /// `EgressRequestHook` registered on the compute backend. Not interpreted by OSS core.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_hook_context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shm_size_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cache_mounts: Vec<ReadOnlyMount>,
    pub max_duration_sec: u64,
    pub approval_required: bool,
}

impl Default for ComputeSpec {
    fn default() -> Self {
        Self {
            vcpu: 2,
            memory_mib: 4096,
            gpu: None,
            image: "ubuntu-24.04-minimal".to_string(),
            network: NetworkMode::None,
            allowed_hosts: Vec::new(),
            egress_hook_context: None,
            shm_size_mib: None,
            pids_limit: None,
            cache_mounts: Vec::new(),
            max_duration_sec: 300,
            approval_required: false,
        }
    }
}

impl ComputeSpec {
    pub fn small_cpu() -> Self {
        Self::default()
    }

    pub fn gpu(gpu_type: impl Into<String>, count: u32) -> Self {
        Self {
            vcpu: 8,
            memory_mib: 32768,
            gpu: Some(GpuSpec {
                gpu_type: gpu_type.into(),
                count,
            }),
            image: "cuda-12.6-pytorch-2".to_string(),
            network: NetworkMode::EgressAllowlist,
            allowed_hosts: Vec::new(),
            egress_hook_context: None,
            shm_size_mib: Some(8192),
            pids_limit: Some(4096),
            cache_mounts: Vec::new(),
            max_duration_sec: 1800,
            approval_required: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_id_short_handles_multibyte_utf8() {
        let v = VersionId::new("a🔥🔥🔥🔥tail");
        assert_eq!(v.short(), "a🔥🔥🔥🔥tail");
        let long = VersionId::new("🔥".repeat(20));
        assert_eq!(long.short().chars().count(), 12);
    }

    #[test]
    fn validate_identifier_checks_traversal_and_slashes() {
        assert!(validate_identifier("workspace_id", "ws_123", false).is_ok());
        assert!(validate_identifier("workspace_id", "ws/bad", false).is_err());
        assert!(validate_identifier("branch", "resume/cp-1", true).is_ok());
        assert!(validate_identifier("branch", "../evil", true).is_err());
        assert!(validate_identifier("branch", "a//b", true).is_err());
        assert!(validate_identifier("branch", "a\\b", true).is_err());
        assert!(validate_identifier("branch", "a\0b", true).is_err());
    }

    #[test]
    fn compute_spec_egress_hook_context_serde_is_optional() {
        let spec = ComputeSpec::default();
        let json = serde_json::to_string(&spec).unwrap();
        assert!(!json.contains("egress_hook_context"));
        assert!(!json.contains("shm_size_mib"));
        assert!(!json.contains("pids_limit"));
        assert!(!json.contains("cache_mounts"));
        let roundtrip: ComputeSpec = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip.egress_hook_context, None);
        assert_eq!(roundtrip.shm_size_mib, None);
        assert_eq!(roundtrip.pids_limit, None);
        assert!(roundtrip.cache_mounts.is_empty());

        let with_ctx = ComputeSpec {
            egress_hook_context: Some("ws_123".to_string()),
            ..Default::default()
        };
        let json_ctx = serde_json::to_string(&with_ctx).unwrap();
        assert!(json_ctx.contains("\"egress_hook_context\":\"ws_123\""));
        let decoded: ComputeSpec = serde_json::from_str(&json_ctx).unwrap();
        assert_eq!(decoded.egress_hook_context.as_deref(), Some("ws_123"));
    }

    #[test]
    fn compute_spec_gpu_defaults_and_legacy_json_compatibility() {
        let gpu = ComputeSpec::gpu("H100", 2);
        assert_eq!(gpu.vcpu, 8);
        assert_eq!(gpu.memory_mib, 32768);
        assert_eq!(gpu.shm_size_mib, Some(8192));
        assert_eq!(gpu.pids_limit, Some(4096));
        assert!(gpu.cache_mounts.is_empty());
        assert_eq!(
            gpu.gpu,
            Some(GpuSpec {
                gpu_type: "H100".to_string(),
                count: 2
            })
        );

        // Legacy JSON missing shm_size_mib, pids_limit, and cache_mounts must deserialize cleanly.
        let legacy_json = r#"{
            "vcpu": 2,
            "memory_mib": 2048,
            "gpu": null,
            "image": "ubuntu-24.04-minimal",
            "network": "none",
            "allowed_hosts": [],
            "max_duration_sec": 300,
            "approval_required": false
        }"#;
        let decoded: ComputeSpec = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(decoded.vcpu, 2);
        assert_eq!(decoded.shm_size_mib, None);
        assert_eq!(decoded.pids_limit, None);
        assert!(decoded.cache_mounts.is_empty());

        // Roundtrip with cache mounts.
        let with_mounts = ComputeSpec {
            shm_size_mib: Some(4096),
            pids_limit: Some(2048),
            cache_mounts: vec![ReadOnlyMount {
                host_path: "/cache/hf".to_string(),
                guest_path: "/cache/hf".to_string(),
            }],
            ..ComputeSpec::gpu("L40S", 1)
        };
        let encoded = serde_json::to_string(&with_mounts).unwrap();
        let roundtrip: ComputeSpec = serde_json::from_str(&encoded).unwrap();
        assert_eq!(roundtrip, with_mounts);
    }
}
