//! Single-node API key authentication and trusted reverse-proxy helpers.
//!
//! OSS `kelson-server` supports a single admin `--api-key` / `KELSON_API_KEY` (or open
//! anonymous admin on localhost dev mode) via [`SingleKeyAuthProvider`]. Multi-tenant
//! RBAC, OIDC/SSO, and per-tenant rate limiting are composed via [`crate::extensions`].

use crate::extensions::{AuthDecision, AuthPrincipal, AuthProvider};
use axum::http::{HeaderMap, header};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use kelson_core::VersionId;
use std::fmt;
use std::net::IpAddr;

pub use crate::extensions::{AuthPrincipal as Principal, AuthRole as Role};

/// Constant-time comparison of two secret tokens via fixed-length BLAKE3 digests.
pub fn constant_time_secret_eq(expected: &str, provided: &str) -> bool {
    let a = VersionId::from_bytes(expected.as_bytes());
    let b = VersionId::from_bytes(provided.as_bytes());
    let ab = a.0.as_bytes();
    let bb = b.0.as_bytes();
    let mut diff = (ab.len() ^ bb.len()) as u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Default OSS single-node [`AuthProvider`].
///
/// Supports either:
/// - a single configured admin `--api-key` / `KELSON_API_KEY` (Bearer header, or HTTP Basic
///   password/username on `/git/...` Smart HTTP routes), or
/// - anonymous local-dev admin when no API key is configured.
#[derive(Clone)]
pub struct SingleKeyAuthProvider {
    api_key: Option<String>,
}

impl fmt::Debug for SingleKeyAuthProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SingleKeyAuthProvider")
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl SingleKeyAuthProvider {
    pub fn new(api_key: Option<String>) -> Self {
        Self {
            api_key: api_key.filter(|s| !s.is_empty()),
        }
    }

    pub fn authenticate_token(&self, provided: &str) -> Option<AuthPrincipal> {
        if provided.is_empty() {
            return None;
        }
        let expected = self.api_key.as_deref()?;
        if constant_time_secret_eq(expected, provided) {
            Some(AuthPrincipal::admin().with_subject("api-key"))
        } else {
            None
        }
    }

    pub fn authenticate_basic(&self, headers: &HeaderMap) -> Option<AuthPrincipal> {
        let (user, pass) = extract_basic_credentials(headers)?;
        if !pass.is_empty()
            && let Some(p) = self.authenticate_token(&pass)
        {
            return Some(p);
        }
        if !user.is_empty() {
            return self.authenticate_token(&user);
        }
        None
    }
}

impl AuthProvider for SingleKeyAuthProvider {
    fn auth_enabled(&self) -> bool {
        self.api_key.is_some()
    }

    fn authenticate_http(
        &self,
        _method: &str,
        path: &str,
        headers: &HeaderMap,
        _peer_ip: Option<IpAddr>,
    ) -> AuthDecision {
        if self.api_key.is_none() {
            return AuthDecision::Allowed(AuthPrincipal::anonymous_admin());
        }
        if let Some(tok) = extract_bearer_token(headers)
            && let Some(principal) = self.authenticate_token(tok)
        {
            return AuthDecision::Allowed(principal);
        }
        let is_git = path.starts_with("/git/");
        if is_git && let Some(principal) = self.authenticate_basic(headers) {
            return AuthDecision::Allowed(principal);
        }
        let www_authenticate = if is_git {
            "Basic realm=\"kelson\", Bearer realm=\"kelson\"".to_string()
        } else {
            "Bearer realm=\"kelson\"".to_string()
        };
        AuthDecision::Unauthorized {
            message: "missing or invalid Bearer token".to_string(),
            www_authenticate: Some(www_authenticate),
        }
    }
}

pub fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

pub fn extract_basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, b64) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = BASE64.decode(b64.trim().as_bytes()).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    match text.split_once(':') {
        Some((u, p)) => Some((u.to_string(), p.to_string())),
        None => Some((text, String::new())),
    }
}

fn ip_matches_cidr(ip: IpAddr, rule: &str) -> bool {
    let trimmed = rule.trim();
    if trimmed == "*" {
        return true;
    }
    if let Some((net_str, prefix_str)) = trimmed.split_once('/') {
        let Ok(net_ip) = net_str.trim().parse::<IpAddr>() else {
            return false;
        };
        let Ok(prefix) = prefix_str.trim().parse::<u32>() else {
            return false;
        };
        match (ip, net_ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                (u32::from(a) & mask) == (u32::from(b) & mask)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                (u128::from(a) & mask) == (u128::from(b) & mask)
            }
            _ => false,
        }
    } else {
        trimmed.parse::<IpAddr>().is_ok_and(|exact| exact == ip)
    }
}

/// Returns true iff `peer_ip` is allowed by `trusted_proxies` (exact IPs, CIDRs, or `"*"`).
pub fn is_trusted_proxy(peer_ip: Option<IpAddr>, trusted_proxies: &[String]) -> bool {
    if trusted_proxies.is_empty() {
        return false;
    }
    if trusted_proxies.iter().any(|r| r.trim() == "*") {
        return true;
    }
    let Some(ip) = peer_ip else {
        return false;
    };
    trusted_proxies.iter().any(|rule| ip_matches_cidr(ip, rule))
}

/// Returns the effective client IP, walking `X-Forwarded-For` right-to-left across
/// `trusted_proxies` and selecting the rightmost untrusted IP so spoofed leftmost headers
/// cannot forge client identity.
pub fn extract_client_ip(
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    trusted_proxies: &[String],
) -> String {
    if is_trusted_proxy(peer_ip, trusted_proxies) {
        let allow_any = trusted_proxies.iter().any(|r| r.trim() == "*");
        let entries: Vec<&str> = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|s| s.split(','))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        for raw in entries.into_iter().rev() {
            let Ok(ip) = raw.parse::<IpAddr>() else {
                break;
            };
            if allow_any || !trusted_proxies.iter().any(|rule| ip_matches_cidr(ip, rule)) {
                return ip.to_string();
            }
        }
    }
    peer_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "local".to_string())
}

/// Returns true iff the incoming request should be treated as HTTPS (honoring `X-Forwarded-Proto`
/// only from trusted proxies).
pub fn is_request_https(
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    trusted_proxies: &[String],
) -> bool {
    is_trusted_proxy(peer_ip, trusted_proxies)
        && headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("https"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extensions::AuthRole;
    use axum::http::HeaderValue;

    #[test]
    fn single_key_auth_provider_handles_open_and_protected_modes() {
        let open = SingleKeyAuthProvider::new(None);
        assert!(!open.auth_enabled());
        match open.authenticate_http("GET", "/workspaces", &HeaderMap::new(), None) {
            AuthDecision::Allowed(p) => {
                assert_eq!(p.subject, "anonymous");
                assert_eq!(p.role, AuthRole::Admin);
                assert!(p.has_wildcard_workspaces());
            }
            other => panic!("expected anonymous admin, got {other:?}"),
        }

        let locked = SingleKeyAuthProvider::new(Some("master-secret-123".to_string()));
        assert!(locked.auth_enabled());
        assert!(!format!("{locked:?}").contains("master-secret-123"));
        assert!(format!("{locked:?}").contains("[REDACTED]"));

        // Missing auth -> 401 Bearer challenge
        match locked.authenticate_http("GET", "/workspaces", &HeaderMap::new(), None) {
            AuthDecision::Unauthorized {
                www_authenticate, ..
            } => {
                assert_eq!(www_authenticate.as_deref(), Some("Bearer realm=\"kelson\""));
            }
            other => panic!("expected unauthorized, got {other:?}"),
        }

        // Valid Bearer -> Allowed admin
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer master-secret-123"),
        );
        match locked.authenticate_http("GET", "/workspaces", &h, None) {
            AuthDecision::Allowed(p) => {
                assert_eq!(p.subject, "api-key");
                assert!(p.is_admin());
            }
            other => panic!("expected allowed, got {other:?}"),
        }

        // Git Smart HTTP accepts HTTP Basic credentials and returns Basic+Bearer challenge on 401
        match locked.authenticate_http("GET", "/git/ws.git/info/refs", &HeaderMap::new(), None) {
            AuthDecision::Unauthorized {
                www_authenticate, ..
            } => {
                assert!(
                    www_authenticate
                        .as_deref()
                        .unwrap_or("")
                        .contains("Basic realm=\"kelson\"")
                );
            }
            other => panic!("expected git 401, got {other:?}"),
        }
        let mut git_h = HeaderMap::new();
        let b64 = BASE64.encode("kelson:master-secret-123");
        git_h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {b64}")).unwrap(),
        );
        assert!(matches!(
            locked.authenticate_http("GET", "/git/ws.git/info/refs", &git_h, None),
            AuthDecision::Allowed(_)
        ));
    }

    #[test]
    fn trusted_proxies_guard_forwarded_headers_and_ignore_spoofed_leftmost_xff() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 203.0.113.9, 10.0.0.2"),
        );
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let private: IpAddr = "10.2.3.4".parse().unwrap();

        // Untrusted by default
        assert!(!is_request_https(Some(loopback), &headers, &[]));
        assert_eq!(
            extract_client_ip(Some(loopback), &headers, &[]),
            "127.0.0.1"
        );

        // Trusted CIDR matches private proxy and walks right-to-left skipping 10.0.0.2 -> 203.0.113.9
        let trusted = vec!["10.0.0.0/8".to_string()];
        assert!(!is_request_https(Some(loopback), &headers, &trusted));
        assert!(is_request_https(Some(private), &headers, &trusted));
        assert_eq!(
            extract_client_ip(Some(private), &headers, &trusted),
            "203.0.113.9"
        );

        // Malformed rightmost XFF entry fails safely back to peer IP
        let mut bad_headers = HeaderMap::new();
        bad_headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.9, not-an-ip"),
        );
        assert_eq!(
            extract_client_ip(Some(private), &bad_headers, &trusted),
            "10.2.3.4"
        );
    }
}
