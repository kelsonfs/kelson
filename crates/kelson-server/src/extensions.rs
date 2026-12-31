//! Open-source MIT/Apache-2.0 extension hooks for composing Kelson Server.
//!
//! External deployments and commercial editions can plug custom authentication,
//! multi-tenant quota/rate-limit enforcement, outbound HTTP egress request hooks,
//! and append-only audit sinks into [`crate::state::AppState::open_with_extensions`]
//! without forking `kelson-server`.

use axum::http::HeaderMap;
use kelson_compute::EgressRequestHook;
use kelson_tx::AuditSink;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

/// Role-based access level carried by an [`AuthPrincipal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthRole {
    Reader = 1,
    Writer = 2,
    Admin = 3,
}

impl AuthRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthRole::Reader => "reader",
            AuthRole::Writer => "writer",
            AuthRole::Admin => "admin",
        }
    }
}

impl fmt::Display for AuthRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Authenticated caller identity and optional workspace authorization scope.
///
/// When `allowed_workspaces` is `None` (or contains `"*"`), the principal may access
/// any workspace permitted by its [`AuthRole`]. External [`AuthProvider`] implementations
/// may also attach an opaque `scope_owner` and arbitrary key-value `metadata` directly onto
/// the principal for downstream authorization, quota, and auditing hooks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthPrincipal {
    pub subject: String,
    pub role: AuthRole,
    pub allowed_workspaces: Option<Vec<String>>,
    /// Optional opaque owner/namespace scope attached by an external [`AuthProvider`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_owner: Option<String>,
    /// Optional extensible key-value metadata attached by an external [`AuthProvider`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

impl AuthPrincipal {
    /// Creates a new principal with empty `scope_owner` and `metadata`.
    pub fn new(
        subject: impl Into<String>,
        role: AuthRole,
        allowed_workspaces: Option<Vec<String>>,
    ) -> Self {
        Self {
            subject: subject.into(),
            role,
            allowed_workspaces,
            scope_owner: None,
            metadata: BTreeMap::new(),
        }
    }

    /// Returns a wildcard administrator principal (`subject = "admin"`).
    pub fn admin() -> Self {
        Self::new("admin", AuthRole::Admin, None)
    }

    /// Returns this principal with a custom subject identifier.
    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = subject.into();
        self
    }

    /// Attaches an opaque scope owner identifier to this principal.
    pub fn with_scope_owner(mut self, owner: impl Into<String>) -> Self {
        self.scope_owner = Some(owner.into());
        self
    }

    /// Attaches a custom metadata key/value pair to this principal.
    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    /// Looks up a metadata value by key.
    pub fn metadata_value(&self, key: &str) -> Option<&str> {
        self.metadata.get(key).map(String::as_str)
    }

    /// Open local-dev principal used when authentication is disabled.
    pub fn anonymous_admin() -> Self {
        Self::new("anonymous", AuthRole::Admin, None)
    }

    /// Unauthenticated placeholder principal attached on unauthenticated `/health` probes.
    pub fn unauthenticated() -> Self {
        Self::new("unauthenticated", AuthRole::Reader, Some(Vec::new()))
    }

    /// Returns `true` if this principal has wildcard access across all workspaces.
    pub fn has_wildcard_workspaces(&self) -> bool {
        match self.allowed_workspaces {
            None => true,
            Some(ref list) => list.iter().any(|w| w == "*"),
        }
    }

    /// Returns `true` if this principal is authorized to access `ws_id`.
    pub fn allows_workspace(&self, ws_id: &str) -> bool {
        match self.allowed_workspaces {
            None => true,
            Some(ref list) => list.iter().any(|w| w == "*" || w == ws_id),
        }
    }

    /// Returns `true` if this principal holds at least `required` role.
    pub fn allows_role(&self, required: AuthRole) -> bool {
        self.role >= required
    }

    /// Returns `true` if this principal can perform write/mutation operations (`Writer` or `Admin`).
    pub fn can_write(&self) -> bool {
        self.role >= AuthRole::Writer
    }

    /// Returns `true` if this principal holds the `Admin` role.
    pub fn is_admin(&self) -> bool {
        self.role == AuthRole::Admin
    }

    /// Verifies both required role and optional workspace scope, returning a human-readable
    /// denial reason on failure.
    pub fn check(
        &self,
        required: AuthRole,
        ws_id: Option<&str>,
    ) -> std::result::Result<(), String> {
        if !self.allows_role(required) {
            return Err(format!(
                "role '{}' lacks required '{}' permission",
                self.role, required
            ));
        }
        if let Some(ws) = ws_id
            && !self.allows_workspace(ws)
        {
            return Err(format!(
                "subject '{}' is not authorized for workspace '{ws}'",
                self.subject
            ));
        }
        Ok(())
    }
}

/// Outcome returned by [`AuthProvider::authenticate_http`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDecision {
    Allowed(AuthPrincipal),
    Unauthorized {
        message: String,
        www_authenticate: Option<String>,
    },
    Forbidden {
        message: String,
    },
}

/// Pluggable HTTP authentication provider.
///
/// When omitted from [`AppExtensions`], OSS `kelson-server` installs its built-in
/// single-node [`crate::auth::SingleKeyAuthProvider`].
pub trait AuthProvider: Send + Sync {
    /// Returns `true` when authentication is enforced on protected routes.
    fn auth_enabled(&self) -> bool;

    /// Authenticates an incoming HTTP request and returns an [`AuthDecision`].
    fn authenticate_http(
        &self,
        method: &str,
        path: &str,
        headers: &HeaderMap,
        peer_ip: Option<IpAddr>,
    ) -> AuthDecision;

    /// Returns `true` if `principal` is authorized for `required_role` on `workspace_id`.
    ///
    /// External providers may override this to enforce dynamic namespace or ownership checks
    /// beyond static `AuthPrincipal::allowed_workspaces`.
    fn authorize_workspace(
        &self,
        principal: &AuthPrincipal,
        workspace_id: &str,
        required_role: AuthRole,
    ) -> bool {
        principal.check(required_role, Some(workspace_id)).is_ok()
    }

    /// Filters `workspace_ids` down to those readable by `principal`.
    ///
    /// External providers may override this to perform batched ownership/visibility filtering
    /// across list/discovery endpoints without N+1 lookups.
    fn filter_visible_workspaces(
        &self,
        principal: &AuthPrincipal,
        workspace_ids: Vec<String>,
    ) -> Vec<String> {
        workspace_ids
            .into_iter()
            .filter(|ws| self.authorize_workspace(principal, ws, AuthRole::Reader))
            .collect()
    }
}

/// Resource usage telemetry event emitted to [`QuotaEnforcer::record_usage`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageEvent {
    pub subject: String,
    pub workspace_id: Option<String>,
    pub kind: String,
    pub duration_ms: u64,
    pub bytes: u64,
    #[serde(default)]
    pub vcpu: u32,
    #[serde(default)]
    pub memory_mib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_type: Option<String>,
    #[serde(default)]
    pub gpu_count: u32,
}

/// Pluggable rate-limit, quota, and usage-accounting hook.
pub trait QuotaEnforcer: Send + Sync {
    /// Enforces request rate limiting. Returns `Err(retry_after_sec)` to trigger HTTP 429.
    fn check_rate_limit(&self, subject: &str, client_ip: &str) -> std::result::Result<(), u64>;

    /// Enforces maximum workspace count before creating or forking a workspace.
    fn check_workspace_create(&self, current_count: usize) -> std::result::Result<(), String>;

    /// Enforces maximum workspace size in bytes before writing/importing/pushing data.
    fn check_workspace_bytes(
        &self,
        ws_id: &str,
        projected_bytes: u64,
    ) -> std::result::Result<(), String>;

    /// Subject-aware workspace creation quota hook (delegates to [`Self::check_workspace_create`] by default).
    fn check_workspace_create_for(
        &self,
        _subject: &str,
        current_count: usize,
    ) -> std::result::Result<(), String> {
        self.check_workspace_create(current_count)
    }

    /// Subject-aware workspace byte quota hook (delegates to [`Self::check_workspace_bytes`] by default).
    fn check_workspace_bytes_for(
        &self,
        _subject: &str,
        ws_id: &str,
        projected_bytes: u64,
    ) -> std::result::Result<(), String> {
        self.check_workspace_bytes(ws_id, projected_bytes)
    }

    /// Enforces maximum active concurrent compute attachments / leases before booting a new VM/sandbox.
    fn check_concurrent_vms(&self, _current_active: usize) -> std::result::Result<(), String> {
        Ok(())
    }

    /// Subject-aware concurrent compute attachment quota hook (delegates to [`Self::check_concurrent_vms`] by default).
    fn check_concurrent_vms_for(
        &self,
        _subject: &str,
        current_active: usize,
    ) -> std::result::Result<(), String> {
        self.check_concurrent_vms(current_active)
    }

    /// Records a billable or observable usage event (no-op by default).
    fn record_usage(&self, _event: UsageEvent) {}

    /// Notifies the enforcer of a workspace's updated byte size after a committed mutation (no-op by default).
    fn on_workspace_mutated(&self, _subject: &str, _ws_id: &str, _current_bytes: u64) {}

    /// Notifies the enforcer that a workspace was deleted so aggregate storage accounting can release it (no-op by default).
    fn on_workspace_deleted(&self, _ws_id: &str) {}
}

/// Optional extension bundle injected into [`crate::state::AppState::open_with_extensions`].
#[derive(Default, Clone)]
pub struct AppExtensions {
    pub auth_provider: Option<Arc<dyn AuthProvider>>,
    pub quota_enforcer: Option<Arc<dyn QuotaEnforcer>>,
    pub egress_hook: Option<Arc<dyn EgressRequestHook>>,
    pub audit_sinks: Vec<Arc<dyn AuditSink>>,
    pub tx_store_override: Option<Arc<kelson_tx::TxStore>>,
    pub extra_prometheus_metrics: Option<Arc<dyn Fn() -> String + Send + Sync>>,
}

impl fmt::Debug for AppExtensions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppExtensions")
            .field("auth_provider", &self.auth_provider.is_some())
            .field("quota_enforcer", &self.quota_enforcer.is_some())
            .field("egress_hook", &self.egress_hook.is_some())
            .field("audit_sinks_count", &self.audit_sinks.len())
            .field("tx_store_override", &self.tx_store_override.is_some())
            .field(
                "extra_prometheus_metrics",
                &self.extra_prometheus_metrics.is_some(),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_principal_helpers_cover_roles_and_workspace_scoping() {
        let admin = AuthPrincipal::admin();
        assert_eq!(admin.subject, "admin");
        assert!(admin.is_admin());
        assert!(admin.can_write());
        assert!(admin.has_wildcard_workspaces());
        assert!(admin.allows_workspace("any-ws"));
        assert!(admin.check(AuthRole::Admin, Some("any-ws")).is_ok());

        let writer = AuthPrincipal::new("dev-1", AuthRole::Writer, Some(vec!["ws-1".to_string()]))
            .with_scope_owner("org-alpha")
            .with_metadata("tier", "pro");
        assert!(!writer.is_admin());
        assert!(writer.can_write());
        assert!(!writer.has_wildcard_workspaces());
        assert!(writer.allows_workspace("ws-1"));
        assert!(!writer.allows_workspace("ws-2"));
        assert_eq!(writer.scope_owner.as_deref(), Some("org-alpha"));
        assert_eq!(writer.metadata_value("tier"), Some("pro"));
        assert_eq!(writer.metadata_value("missing"), None);
        assert!(writer.check(AuthRole::Writer, Some("ws-1")).is_ok());
        assert!(writer.check(AuthRole::Writer, Some("ws-2")).is_err());
        assert!(writer.check(AuthRole::Admin, Some("ws-1")).is_err());

        let reader = AuthPrincipal::new("ci-ro", AuthRole::Reader, Some(vec!["*".to_string()]));
        assert!(!reader.is_admin());
        assert!(!reader.can_write());
        assert!(reader.has_wildcard_workspaces());
        assert!(reader.allows_workspace("anything"));
        assert_eq!(reader.scope_owner, None);
        assert!(reader.metadata.is_empty());
        assert!(reader.check(AuthRole::Reader, Some("anything")).is_ok());
        assert!(reader.check(AuthRole::Writer, Some("anything")).is_err());
    }
}
