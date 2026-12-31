use crate::store::BranchRef;
use chrono::{DateTime, Utc};
use kelson_core::{BranchName, KelsonError, ObjectStore, Result, VersionId, WorkspaceId};
use postgres::config::SslMode;
use postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use postgres::{Client, NoTls};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, InvalidDnsNameError, ServerName};
use std::future::Future;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll};
use std::thread;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Single-source-of-truth branch head metadata store supporting optimistic CAS.
pub trait HeadStore: Send + Sync {
    fn backend_name(&self) -> &'static str;

    /// Returns `(BranchRef, cas_token)` for `(ws, branch)`.
    fn get_branch(&self, ws: &WorkspaceId, branch: &BranchName) -> Result<(BranchRef, String)>;

    /// Returns `true` if `(ws, branch)` already exists.
    fn branch_exists(&self, ws: &WorkspaceId, branch: &BranchName) -> Result<bool>;

    /// Lists all branches in `ws` sorted by branch name.
    fn list_branches(&self, ws: &WorkspaceId) -> Result<Vec<BranchRef>>;

    /// Lists all distinct workspace IDs sorted lexicographically.
    fn list_workspaces(&self) -> Result<Vec<WorkspaceId>>;

    /// Deletes a single branch head pointer. Returns `true` if it existed.
    fn delete_branch(&self, ws: &WorkspaceId, branch: &BranchName) -> Result<bool>;

    /// Deletes all branch head pointers belonging to `ws`. Returns count removed.
    fn delete_workspace(&self, ws: &WorkspaceId) -> Result<usize>;

    /// Atomically creates a new branch head, failing with `KelsonError::AlreadyExists` if present.
    /// Returns the newly assigned CAS token.
    fn create_branch(&self, bref: &BranchRef) -> Result<String>;

    /// Atomically updates an existing branch head if its current CAS token equals
    /// `expected_cas_token`. Returns the new CAS token on success, `KelsonError::NotFound` if the
    /// branch does not exist, or `KelsonError::Conflict` if the token does not match.
    fn cas_branch(&self, expected_cas_token: &str, new_ref: &BranchRef) -> Result<String>;
}

/// Default `HeadStore` backed directly by `ObjectStore` conditional PUTs (`If-None-Match` / `If-Match`).
pub struct ObjectStoreHeadStore {
    store: Arc<dyn ObjectStore>,
}

impl ObjectStoreHeadStore {
    pub fn new(store: Arc<dyn ObjectStore>) -> Self {
        Self { store }
    }

    fn branch_key(ws: &WorkspaceId, branch: &BranchName) -> String {
        format!("ws/{ws}/branches/{branch}")
    }
}

impl HeadStore for ObjectStoreHeadStore {
    fn backend_name(&self) -> &'static str {
        "object_store"
    }

    fn get_branch(&self, ws: &WorkspaceId, branch: &BranchName) -> Result<(BranchRef, String)> {
        let (bytes, meta) = self.store.get(&Self::branch_key(ws, branch))?;
        Ok((serde_json::from_slice(&bytes)?, meta.etag))
    }

    fn branch_exists(&self, ws: &WorkspaceId, branch: &BranchName) -> Result<bool> {
        self.store.exists(&Self::branch_key(ws, branch))
    }

    fn list_branches(&self, ws: &WorkspaceId) -> Result<Vec<BranchRef>> {
        let prefix = format!("ws/{ws}/branches/");
        let metas = self.store.list_prefix(&prefix)?;
        let mut out = Vec::new();
        for m in metas {
            match self.store.get(&m.key) {
                Ok((bytes, _)) => out.push(serde_json::from_slice(&bytes)?),
                Err(KelsonError::NotFound(_)) => continue,
                Err(e) => return Err(e),
            }
        }
        out.sort_by(|a: &BranchRef, b: &BranchRef| a.branch.as_str().cmp(b.branch.as_str()));
        Ok(out)
    }

    fn list_workspaces(&self) -> Result<Vec<WorkspaceId>> {
        let metas = self.store.list_prefix("ws/")?;
        let mut ids = std::collections::BTreeSet::new();
        for m in metas {
            if let Some(rest) = m.key.strip_prefix("ws/")
                && let Some((ws, tail)) = rest.split_once('/')
                && tail.starts_with("branches/")
            {
                ids.insert(ws.to_string());
            }
        }
        Ok(ids.into_iter().map(WorkspaceId::new).collect())
    }

    fn delete_branch(&self, ws: &WorkspaceId, branch: &BranchName) -> Result<bool> {
        self.store.delete(&Self::branch_key(ws, branch))
    }

    fn delete_workspace(&self, ws: &WorkspaceId) -> Result<usize> {
        let prefix = format!("ws/{ws}/branches/");
        let metas = self.store.list_prefix(&prefix)?;
        let mut count = 0usize;
        for m in metas {
            if self.store.delete(&m.key)? {
                count += 1;
            }
        }
        Ok(count)
    }

    fn create_branch(&self, bref: &BranchRef) -> Result<String> {
        let key = Self::branch_key(&bref.workspace_id, &bref.branch);
        let bytes = serde_json::to_vec(bref)?;
        match self.store.put_if_absent(&key, bytes) {
            Ok(meta) => Ok(meta.etag),
            Err(KelsonError::AlreadyExists(msg)) | Err(KelsonError::Conflict(msg)) => {
                Err(KelsonError::AlreadyExists(msg))
            }
            Err(e) => Err(e),
        }
    }

    fn cas_branch(&self, expected_cas_token: &str, new_ref: &BranchRef) -> Result<String> {
        let key = Self::branch_key(&new_ref.workspace_id, &new_ref.branch);
        let bytes = serde_json::to_vec(new_ref)?;
        let meta = self.store.put_if_match(&key, expected_cas_token, bytes)?;
        Ok(meta.etag)
    }
}

fn build_root_cert_store(extra_root_cert_path: Option<&Path>) -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(ca_path) = extra_root_cert_path {
        // Strict CA pinning matching libpq `sslrootcert`: trust ONLY the configured PEM CA file(s).
        let iter = CertificateDer::pem_file_iter(ca_path).map_err(|e| {
            KelsonError::Storage(format!(
                "failed to read postgres sslrootcert {}: {e}",
                ca_path.display()
            ))
        })?;
        let mut added = 0usize;
        for item in iter {
            let cert = item.map_err(|e| {
                KelsonError::Storage(format!(
                    "invalid PEM cert in postgres sslrootcert {}: {e}",
                    ca_path.display()
                ))
            })?;
            roots.add(cert).map_err(|e| {
                KelsonError::Storage(format!(
                    "failed to add postgres sslrootcert {}: {e}",
                    ca_path.display()
                ))
            })?;
            added += 1;
        }
        if added == 0 {
            return Err(KelsonError::Storage(format!(
                "postgres sslrootcert {} contained no PEM certificates",
                ca_path.display()
            )));
        }
    } else {
        roots.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
    }
    Ok(roots)
}

/// Custom `ServerCertVerifier` implementing PostgreSQL `sslmode=verify-ca` semantics:
/// strictly validates the full X.509 CA trust chain, validity period (`notBefore`/`notAfter`),
/// `serverAuth` EKU, and TLS 1.2/1.3 handshake signatures against `roots`, while omitting ONLY
/// the SAN/hostname (`verify_server_name`) check.
#[derive(Debug)]
struct VerifyCaServerCertVerifier {
    roots: Arc<rustls::RootCertStore>,
    supported_algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for VerifyCaServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let cert = rustls::server::ParsedCertificate::try_from(end_entity)?;
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &cert,
            &self.roots,
            intermediates,
            now,
            self.supported_algs.all,
        )?;
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

/// Pure-Rust `rustls` TLS connector for `postgres` / `tokio-postgres`.
#[derive(Clone)]
pub struct MakeRustlsConnect {
    config: Arc<rustls::ClientConfig>,
}

impl MakeRustlsConnect {
    /// Builds a `rustls` client configuration with strict hostname verification enabled
    /// (`sslmode=verify-full` semantics). When `extra_root_cert_path` (`sslrootcert` /
    /// `KELSON_PG_SSLROOTCERT` / `PGSSLROOTCERT`) is `Some`, enforces strict CA pinning using
    /// ONLY that PEM file; when `None`, uses bundled WebPKI roots + OS native roots.
    pub fn new(extra_root_cert_path: Option<&Path>) -> Result<Self> {
        Self::new_with_hostname_verification(extra_root_cert_path, true)
    }

    /// Builds a `rustls` client configuration with configurable hostname verification:
    /// - `verify_hostname = true`: full WebPKI validation (CA chain, validity, `serverAuth` EKU,
    ///   SAN/hostname matching, and TLS signatures — PostgreSQL `sslmode=verify-full` semantics).
    /// - `verify_hostname = false`: strict CA-only validation (full X.509 CA chain, validity
    ///   period, `serverAuth` EKU, and TLS 1.2/1.3 handshake signatures against `roots`, skipping
    ///   ONLY the SAN/hostname check — PostgreSQL `sslmode=verify-ca` semantics, e.g. GCP Cloud
    ///   SQL private-IP connections).
    pub fn new_with_hostname_verification(
        extra_root_cert_path: Option<&Path>,
        verify_hostname: bool,
    ) -> Result<Self> {
        let roots = build_root_cert_store(extra_root_cert_path)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| KelsonError::Storage(format!("rustls protocol config failed: {e}")))?;
        let config = if verify_hostname {
            builder.with_root_certificates(roots).with_no_client_auth()
        } else {
            if roots.is_empty() {
                return Err(KelsonError::Storage(
                    "rustls root certificate store is empty".to_string(),
                ));
            }
            let verifier = VerifyCaServerCertVerifier {
                roots: Arc::new(roots),
                supported_algs: provider.signature_verification_algorithms,
            };
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth()
        };
        Ok(Self {
            config: Arc::new(config),
        })
    }
}

pub struct RustlsConnect {
    connector: tokio_rustls::TlsConnector,
    server_name: ServerName<'static>,
}

pub struct RustlsStream<S>(tokio_rustls::client::TlsStream<S>);

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RustlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RustlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChannelBindingHash {
    Sha256,
    Sha384,
    Sha512,
}

const OID_SHA384_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
const OID_SHA512_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D];
const OID_RSASSA_PSS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
const OID_ECDSA_WITH_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
const OID_ECDSA_WITH_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04];
const OID_DSA_WITH_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x03];
const OID_DSA_WITH_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x04];
const OID_HASH_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_HASH_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

/// Reads a single DER TLV `(tag, value, remainder)` without panicking on truncated/malformed input.
fn der_read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first_len, rest) = rest.split_first()?;
    let (len, after_len) = if first_len < 0x80 {
        (usize::from(first_len), rest)
    } else if first_len == 0x80 {
        // Indefinite length is forbidden in DER.
        return None;
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let mut len = 0usize;
        for &b in &rest[..count] {
            len = len.checked_shl(8)?.checked_add(usize::from(b))?;
        }
        (len, &rest[count..])
    };
    if after_len.len() < len {
        return None;
    }
    Some((tag, &after_len[..len], &after_len[len..]))
}

/// Selects the RFC 5929 §4.1 `tls-server-end-point` hash algorithm for a DER-encoded X.509
/// leaf certificate by inspecting the outer `Certificate.signatureAlgorithm` `AlgorithmIdentifier`:
/// - SHA-384 signature OIDs (including RSASSA-PSS with SHA-384) -> `Sha384`
/// - SHA-512 signature OIDs (including RSASSA-PSS with SHA-512) -> `Sha512`
/// - MD5, SHA-1, SHA-256, Ed25519/Ed448, or any other/unknown OID -> `Sha256` (RFC 5929 §4.1)
fn select_channel_binding_hash(cert_der: &[u8]) -> ChannelBindingHash {
    let Some((0x30, cert_body, _)) = der_read_tlv(cert_der) else {
        return ChannelBindingHash::Sha256;
    };
    // Element 0: `tbsCertificate` SEQUENCE.
    let Some((0x30, _tbs_cert, rest)) = der_read_tlv(cert_body) else {
        return ChannelBindingHash::Sha256;
    };
    // Element 1: `signatureAlgorithm` AlgorithmIdentifier SEQUENCE.
    let Some((0x30, sig_alg_body, _)) = der_read_tlv(rest) else {
        return ChannelBindingHash::Sha256;
    };
    // First child of AlgorithmIdentifier: `algorithm` OBJECT IDENTIFIER (0x06).
    let Some((0x06, oid, params)) = der_read_tlv(sig_alg_body) else {
        return ChannelBindingHash::Sha256;
    };
    match oid {
        OID_SHA384_WITH_RSA | OID_ECDSA_WITH_SHA384 | OID_DSA_WITH_SHA384 => {
            ChannelBindingHash::Sha384
        }
        OID_SHA512_WITH_RSA | OID_ECDSA_WITH_SHA512 | OID_DSA_WITH_SHA512 => {
            ChannelBindingHash::Sha512
        }
        OID_RSASSA_PSS => {
            // RSASSA-PSS-params ::= SEQUENCE { hashAlgorithm [0] HashAlgorithm DEFAULT sha1, ... }
            let Some((0x30, pss_body, _)) = der_read_tlv(params) else {
                return ChannelBindingHash::Sha256;
            };
            let Some((0xA0, hash_ctx, _)) = der_read_tlv(pss_body) else {
                return ChannelBindingHash::Sha256;
            };
            let Some((0x30, hash_alg_body, _)) = der_read_tlv(hash_ctx) else {
                return ChannelBindingHash::Sha256;
            };
            let Some((0x06, hash_oid, _)) = der_read_tlv(hash_alg_body) else {
                return ChannelBindingHash::Sha256;
            };
            match hash_oid {
                OID_HASH_SHA384 => ChannelBindingHash::Sha384,
                OID_HASH_SHA512 => ChannelBindingHash::Sha512,
                _ => ChannelBindingHash::Sha256,
            }
        }
        _ => ChannelBindingHash::Sha256,
    }
}

/// Standard FIPS 180-4 SHA-512 over a public X.509 DER certificate (used for RFC 5929 §4.1
/// `tls-server-end-point` channel binding without adding extra crate dependencies).
fn sha512_digest(data: &[u8]) -> [u8; 64] {
    const H_INIT: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    const K: [u64; 80] = [
        0x428a2f98d728ae22,
        0x7137449123ef65cd,
        0xb5c0fbcfec4d3b2f,
        0xe9b5dba58189dbbc,
        0x3956c25bf348b538,
        0x59f111f1b605d019,
        0x923f82a4af194f9b,
        0xab1c5ed5da6d8118,
        0xd807aa98a3030242,
        0x12835b0145706fbe,
        0x243185be4ee4b28c,
        0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f,
        0x80deb1fe3b1696b1,
        0x9bdc06a725c71235,
        0xc19bf174cf692694,
        0xe49b69c19ef14ad2,
        0xefbe4786384f25e3,
        0x0fc19dc68b8cd5b5,
        0x240ca1cc77ac9c65,
        0x2de92c6f592b0275,
        0x4a7484aa6ea6e483,
        0x5cb0a9dcbd41fbd4,
        0x76f988da831153b5,
        0x983e5152ee66dfab,
        0xa831c66d2db43210,
        0xb00327c898fb213f,
        0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2,
        0xd5a79147930aa725,
        0x06ca6351e003826f,
        0x142929670a0e6e70,
        0x27b70a8546d22ffc,
        0x2e1b21385c26c926,
        0x4d2c6dfc5ac42aed,
        0x53380d139d95b3df,
        0x650a73548baf63de,
        0x766a0abb3c77b2a8,
        0x81c2c92e47edaee6,
        0x92722c851482353b,
        0xa2bfe8a14cf10364,
        0xa81a664bbc423001,
        0xc24b8b70d0f89791,
        0xc76c51a30654be30,
        0xd192e819d6ef5218,
        0xd69906245565a910,
        0xf40e35855771202a,
        0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8,
        0x1e376c085141ab53,
        0x2748774cdf8eeb99,
        0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63,
        0x4ed8aa4ae3418acb,
        0x5b9cca4f7763e373,
        0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc,
        0x78a5636f43172f60,
        0x84c87814a1f0ab72,
        0x8cc702081a6439ec,
        0x90befffa23631e28,
        0xa4506cebde82bde9,
        0xbef9a3f7b2c67915,
        0xc67178f2e372532b,
        0xca273eceea26619c,
        0xd186b8c721c0c207,
        0xeada7dd6cde0eb1e,
        0xf57d4f7fee6ed178,
        0x06f067aa72176fba,
        0x0a637dc5a2c898a6,
        0x113f9804bef90dae,
        0x1b710b35131c471b,
        0x28db77f523047d84,
        0x32caab7b40c72493,
        0x3c9ebe0a15c9bebc,
        0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6,
        0x597f299cfc657e2a,
        0x5fcb6fab3ad6faec,
        0x6c44198c4a475817,
    ];

    let compress = |state: &mut [u64; 8], block: &[u8; 128]| {
        let mut w = [0u64; 80];
        for (i, chunk) in block.as_chunks::<8>().0.iter().enumerate() {
            w[i] = u64::from_be_bytes(*chunk);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    };

    let mut state = H_INIT;
    let (full_blocks, tail) = data.as_chunks::<128>();
    for block in full_blocks {
        compress(&mut state, block);
    }

    let mut pad = [0u8; 128];
    pad[..tail.len()].copy_from_slice(tail);
    pad[tail.len()] = 0x80;
    if tail.len() >= 112 {
        compress(&mut state, &pad);
        pad = [0u8; 128];
    }
    let bit_len = (data.len() as u128).wrapping_mul(8);
    pad[112..128].copy_from_slice(&bit_len.to_be_bytes());
    compress(&mut state, &pad);

    let mut out = [0u8; 64];
    for (i, word) in state.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes the RFC 5929 §4.1 `tls-server-end-point` channel binding digest for a leaf X.509
/// certificate DER payload (using `rustls`'s `aws-lc-rs` provider for SHA-256/SHA-384 and FIPS
/// 180-4 SHA-512 for SHA-512).
fn tls_server_end_point_digest(cert_der: &[u8]) -> Vec<u8> {
    match select_channel_binding_hash(cert_der) {
        ChannelBindingHash::Sha256 => {
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
                .tls13()
                .expect("TLS1.3 SHA-256 suite")
                .common
                .hash_provider
                .hash(cert_der)
                .as_ref()
                .to_vec()
        }
        ChannelBindingHash::Sha384 => {
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384
                .tls13()
                .expect("TLS1.3 SHA-384 suite")
                .common
                .hash_provider
                .hash(cert_der)
                .as_ref()
                .to_vec()
        }
        ChannelBindingHash::Sha512 => sha512_digest(cert_der).to_vec(),
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream for RustlsStream<S> {
    fn channel_binding(&self) -> ChannelBinding {
        match self
            .0
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
        {
            Some(cert) => {
                ChannelBinding::tls_server_end_point(tls_server_end_point_digest(cert.as_ref()))
            }
            None => ChannelBinding::none(),
        }
    }
}

/// RFC 3986 percent-decoding matching libpq / `tokio-postgres` URI query parameter decoding
/// (`%HH` -> byte, literal `+` preserved, UTF-8 validated).
fn percent_decode_uri_component(s: &str) -> Result<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).map_err(|e| {
        KelsonError::Storage(format!(
            "invalid UTF-8 in percent-encoded postgres URI parameter: {e}"
        ))
    })
}

impl<S> MakeTlsConnect<S> for MakeRustlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = RustlsStream<S>;
    type TlsConnect = RustlsConnect;
    type Error = InvalidDnsNameError;

    fn make_tls_connect(
        &mut self,
        domain: &str,
    ) -> std::result::Result<Self::TlsConnect, Self::Error> {
        let server_name = ServerName::try_from(domain.to_owned())?;
        Ok(RustlsConnect {
            connector: tokio_rustls::TlsConnector::from(Arc::clone(&self.config)),
            server_name,
        })
    }
}

impl<S> TlsConnect<S> for RustlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = RustlsStream<S>;
    type Error = io::Error;
    type Future =
        Pin<Box<dyn Future<Output = std::result::Result<Self::Stream, Self::Error>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        Box::pin(async move {
            let tls = self.connector.connect(self.server_name, stream).await?;
            Ok(RustlsStream(tls))
        })
    }
}

fn parse_pg_url_and_tls_opts(url: &str) -> Result<(postgres::Config, Option<String>, bool)> {
    let env_sslrootcert = std::env::var("KELSON_PG_SSLROOTCERT")
        .ok()
        .or_else(|| std::env::var("PGSSLROOTCERT").ok())
        .filter(|s| !s.trim().is_empty());
    let env_sslmode = std::env::var("PGSSLMODE")
        .ok()
        .filter(|s| !s.trim().is_empty());
    parse_pg_url_and_tls_opts_with_env(url, env_sslrootcert.as_deref(), env_sslmode.as_deref())
}

fn parse_pg_url_and_tls_opts_with_env(
    url: &str,
    env_sslrootcert: Option<&str>,
    env_sslmode: Option<&str>,
) -> Result<(postgres::Config, Option<String>, bool)> {
    let mut sslrootcert: Option<String> = None;
    let mut explicit_sslmode: Option<String> = None;
    let normalized = if url.starts_with("postgres://") || url.starts_with("postgresql://") {
        if let Some((base, query)) = url.split_once('?') {
            let mut kept = Vec::new();
            for pair in query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                if let Some((k, v)) = pair.split_once('=') {
                    let decoded_k = percent_decode_uri_component(k)?;
                    match decoded_k.as_str() {
                        "sslrootcert" => {
                            let decoded_v = percent_decode_uri_component(v)?;
                            if !decoded_v.trim().is_empty() {
                                sslrootcert = Some(decoded_v);
                            }
                            continue;
                        }
                        "sslmode" => {
                            let decoded_v = percent_decode_uri_component(v)?;
                            explicit_sslmode = Some(decoded_v.clone());
                            if matches!(decoded_v.as_str(), "verify-ca" | "verify-full") {
                                kept.push("sslmode=require".to_string());
                                continue;
                            }
                        }
                        _ => {}
                    }
                }
                kept.push(pair.to_string());
            }
            if kept.is_empty() {
                base.to_string()
            } else {
                format!("{base}?{}", kept.join("&"))
            }
        } else {
            url.to_string()
        }
    } else {
        // Key-value libpq format (e.g. `host=localhost user=postgres sslmode=require`).
        let mut kept = Vec::new();
        for token in url.split_whitespace() {
            if let Some((k, v)) = token.split_once('=') {
                match k {
                    "sslrootcert" => {
                        let cleaned = v.trim_matches('\'').trim_matches('"');
                        if !cleaned.is_empty() {
                            sslrootcert = Some(cleaned.to_string());
                        }
                        continue;
                    }
                    "sslmode" => {
                        let cleaned = v.trim_matches('\'').trim_matches('"');
                        explicit_sslmode = Some(cleaned.to_string());
                        if matches!(cleaned, "verify-ca" | "verify-full") {
                            kept.push("sslmode=require".to_string());
                            continue;
                        }
                    }
                    _ => {}
                }
            }
            kept.push(token.to_string());
        }
        kept.join(" ")
    };

    if sslrootcert.is_none() {
        sslrootcert = env_sslrootcert
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
    }

    let mut cfg: postgres::Config = normalized
        .parse()
        .map_err(|e| KelsonError::Storage(format!("invalid postgres url: {e}")))?;

    // Preserve `verify_hostname = false` strictly for `sslmode=verify-ca`; default to `true`
    // (`verify-full` semantics) for `verify-full`, `require`, `prefer`, or unset.
    // When the URL/connstr omits `sslmode`, honor strengthening `PGSSLMODE` (`verify-ca`,
    // `verify-full`, `require`) without ever allowing `PGSSLMODE` to weaken defaults to `disable`.
    let verify_hostname = match explicit_sslmode.as_deref() {
        Some("verify-ca") => false,
        Some(_) => true,
        None => match env_sslmode.map(str::trim) {
            Some("verify-ca") => {
                cfg.ssl_mode(SslMode::Require);
                false
            }
            Some("verify-full" | "require") => {
                cfg.ssl_mode(SslMode::Require);
                true
            }
            _ => true,
        },
    };

    Ok((cfg, sslrootcert, verify_hostname))
}

const PG_QUEUE_CAPACITY: usize = 1024;
const PG_OP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(35);
const PG_WORKER_STARTUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const PG_KEEPALIVE_IDLE: std::time::Duration = std::time::Duration::from_secs(30);
const PG_KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);
const PG_KEEPALIVE_RETRIES: u32 = 3;

fn configure_pg_timeouts_and_keepalives(cfg: &mut postgres::Config) {
    cfg.connect_timeout(std::time::Duration::from_secs(10));
    cfg.keepalives(true);
    cfg.keepalives_idle(PG_KEEPALIVE_IDLE);
    cfg.keepalives_interval(PG_KEEPALIVE_INTERVAL);
    cfg.keepalives_retries(PG_KEEPALIVE_RETRIES);
}

/// Connects a synchronous `postgres::Client` with connect/statement timeouts, TCP keepalives,
/// and full TLS support (`sslmode=disable` via `NoTls`, or
/// `sslmode=prefer`/`require`/`verify-ca`/`verify-full` via pure-Rust `rustls`).
///
/// Must be called from a dedicated non-Tokio OS thread (not inside a Tokio runtime).
pub fn connect_postgres(url: &str) -> Result<Client> {
    let (mut cfg, sslrootcert, verify_hostname) = parse_pg_url_and_tls_opts(url)?;
    configure_pg_timeouts_and_keepalives(&mut cfg);
    let mut client = match cfg.get_ssl_mode() {
        SslMode::Disable => cfg
            .connect(NoTls)
            .map_err(|e| KelsonError::Storage(format!("postgres connect failed: {e}")))?,
        SslMode::Prefer | SslMode::Require | _ => {
            let tls = MakeRustlsConnect::new_with_hostname_verification(
                sslrootcert.as_deref().map(Path::new),
                verify_hostname,
            )?;
            cfg.connect(tls)
                .map_err(|e| KelsonError::Storage(format!("postgres tls connect failed: {e}")))?
        }
    };
    client
        .batch_execute("SET statement_timeout = '30s'")
        .map_err(|e| KelsonError::Storage(format!("postgres set statement_timeout failed: {e}")))?;
    Ok(client)
}

enum PgOp {
    GetBranch {
        ws: WorkspaceId,
        branch: BranchName,
        reply: mpsc::Sender<Result<(BranchRef, String)>>,
    },
    BranchExists {
        ws: WorkspaceId,
        branch: BranchName,
        reply: mpsc::Sender<Result<bool>>,
    },
    ListBranches {
        ws: WorkspaceId,
        reply: mpsc::Sender<Result<Vec<BranchRef>>>,
    },
    ListWorkspaces {
        reply: mpsc::Sender<Result<Vec<WorkspaceId>>>,
    },
    DeleteBranch {
        ws: WorkspaceId,
        branch: BranchName,
        reply: mpsc::Sender<Result<bool>>,
    },
    DeleteWorkspace {
        ws: WorkspaceId,
        reply: mpsc::Sender<Result<usize>>,
    },
    CreateBranch {
        bref: BranchRef,
        reply: mpsc::Sender<Result<String>>,
    },
    CasBranch {
        expected_cas_token: String,
        new_ref: BranchRef,
        reply: mpsc::Sender<Result<String>>,
    },
}

impl PgOp {
    fn reply_err(self, err: KelsonError) {
        match self {
            Self::GetBranch { reply, .. } => {
                let _ = reply.send(Err(err));
            }
            Self::BranchExists { reply, .. } => {
                let _ = reply.send(Err(err));
            }
            Self::ListBranches { reply, .. } => {
                let _ = reply.send(Err(err));
            }
            Self::ListWorkspaces { reply } => {
                let _ = reply.send(Err(err));
            }
            Self::DeleteBranch { reply, .. } => {
                let _ = reply.send(Err(err));
            }
            Self::DeleteWorkspace { reply, .. } => {
                let _ = reply.send(Err(err));
            }
            Self::CreateBranch { reply, .. } => {
                let _ = reply.send(Err(err));
            }
            Self::CasBranch { reply, .. } => {
                let _ = reply.send(Err(err));
            }
        }
    }
}

const PG_SCHEMA_LOCK_KEY: i64 = 73910421;

const PG_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS workspace_heads (
    workspace_id TEXT NOT NULL,
    branch TEXT NOT NULL,
    head_version TEXT NOT NULL,
    generation BIGINT NOT NULL,
    fence_token BIGINT NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, branch)
);
CREATE INDEX IF NOT EXISTS idx_workspace_heads_ws ON workspace_heads (workspace_id);
";

/// PostgreSQL-backed `HeadStore` executing all synchronous `postgres::Client` calls on a
/// dedicated pool of OS worker threads.
///
/// Running `postgres` 0.19 on dedicated non-Tokio threads avoids `"Cannot start a runtime from
/// within a runtime"` panics inside Axum/Tokio handlers while delivering true N-connection
/// concurrent MVCC CAS contention.
pub struct PostgresHeadStore {
    tx: Mutex<Option<mpsc::SyncSender<PgOp>>>,
    shutdown: Arc<AtomicBool>,
    _workers: Vec<thread::JoinHandle<()>>,
}

fn pg_connect_with_timeouts(url: &str) -> Result<Client> {
    connect_postgres(url)
}

fn recv_pg_reply<T>(rx: mpsc::Receiver<Result<T>>) -> Result<T> {
    recv_pg_reply_with_timeout(rx, PG_OP_TIMEOUT)
}

fn recv_pg_reply_with_timeout<T>(
    rx: mpsc::Receiver<Result<T>>,
    timeout: std::time::Duration,
) -> Result<T> {
    match rx.recv_timeout(timeout) {
        Ok(res) => res,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(KelsonError::Storage(format!(
            "postgres operation timed out after {}s",
            timeout.as_secs()
        ))),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(KelsonError::Storage(
            "postgres worker dropped reply".to_string(),
        )),
    }
}

fn run_pg_worker_loop(
    worker_rx: &Arc<Mutex<mpsc::Receiver<PgOp>>>,
    shutdown: &AtomicBool,
    mut run_op: impl FnMut(PgOp),
) {
    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let job = {
            let Ok(guard) = worker_rx.lock() else {
                break;
            };
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            guard.recv()
        };
        let Ok(op) = job else {
            break;
        };
        if shutdown.load(Ordering::Acquire) {
            op.reply_err(KelsonError::Storage(
                "postgres head store shutting down".to_string(),
            ));
            break;
        }
        run_op(op);
    }
    if shutdown.load(Ordering::Acquire)
        && let Ok(guard) = worker_rx.lock()
    {
        while let Ok(op) = guard.try_recv() {
            op.reply_err(KelsonError::Storage(
                "postgres head store shutting down".to_string(),
            ));
        }
    }
}

fn cleanup_pg_workers(
    shutdown: &AtomicBool,
    tx: Option<mpsc::SyncSender<PgOp>>,
    workers: &mut Vec<thread::JoinHandle<()>>,
) {
    shutdown.store(true, Ordering::Release);
    drop(tx);
    for handle in workers.drain(..) {
        let _ = handle.join();
    }
}

impl PostgresHeadStore {
    pub fn connect(url: impl Into<String>, pool_size: usize) -> Result<Self> {
        let url = url.into();
        let workers_count = pool_size.max(1);
        let (parsed_cfg, _, verify_hostname) = parse_pg_url_and_tls_opts(&url)?;
        tracing::info!(
            pool_size = workers_count,
            ssl_mode = ?parsed_cfg.get_ssl_mode(),
            verify_hostname,
            "connecting PostgresHeadStore"
        );

        // Initialize schema under an advisory lock to prevent concurrent PG17 `pg_type` races.
        let init_url = url.clone();
        let init_res = thread::Builder::new()
            .name("kelson-pg-init".to_string())
            .spawn(move || -> Result<()> {
                let mut client = pg_connect_with_timeouts(&init_url)?;
                client
                    .execute("SELECT pg_advisory_lock($1)", &[&PG_SCHEMA_LOCK_KEY])
                    .map_err(|e| {
                        KelsonError::Storage(format!("postgres advisory lock failed: {e}"))
                    })?;
                let schema_res = client
                    .batch_execute(PG_SCHEMA_SQL)
                    .map_err(|e| KelsonError::Storage(format!("postgres schema init failed: {e}")));
                let _ = client.execute("SELECT pg_advisory_unlock($1)", &[&PG_SCHEMA_LOCK_KEY]);
                schema_res?;
                Ok(())
            })
            .map_err(|e| KelsonError::Internal(format!("failed to spawn pg init thread: {e}")))?
            .join()
            .map_err(|_| KelsonError::Internal("pg init thread panicked".to_string()))?;
        init_res?;

        let (tx, rx) = mpsc::sync_channel::<PgOp>(PG_QUEUE_CAPACITY);
        let rx = Arc::new(Mutex::new(rx));
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut workers = Vec::with_capacity(workers_count);

        for idx in 0..workers_count {
            let worker_url = url.clone();
            let worker_rx = Arc::clone(&rx);
            let worker_shutdown = Arc::clone(&shutdown);
            let (ready_tx, ready_rx) = mpsc::channel::<Result<()>>();
            let handle = match thread::Builder::new()
                .name(format!("kelson-pg-worker-{idx}"))
                .spawn(move || {
                    let mut client = match pg_connect_with_timeouts(&worker_url) {
                        Ok(c) => {
                            let _ = ready_tx.send(Ok(()));
                            c
                        }
                        Err(e) => {
                            let _ = ready_tx.send(Err(e));
                            return;
                        }
                    };
                    if worker_shutdown.load(Ordering::Acquire) {
                        return;
                    }
                    run_pg_worker_loop(&worker_rx, &worker_shutdown, |op| {
                        let mut reconnected_for_op = false;
                        if client.is_closed() {
                            if worker_shutdown.load(Ordering::Acquire) {
                                op.reply_err(KelsonError::Storage(
                                    "postgres head store shutting down".to_string(),
                                ));
                                return;
                            }
                            match pg_connect_with_timeouts(&worker_url) {
                                Ok(reconn) => {
                                    client = reconn;
                                    reconnected_for_op = true;
                                }
                                Err(err) => {
                                    // Fail immediately after a single reconnect attempt so an
                                    // unreachable PostgreSQL never double-stalls for 20s+.
                                    op.reply_err(err);
                                    return;
                                }
                            }
                        }
                        dispatch_pg_op(&mut client, &worker_url, op, !reconnected_for_op);
                    });
                }) {
                Ok(h) => h,
                Err(e) => {
                    cleanup_pg_workers(&shutdown, Some(tx), &mut workers);
                    return Err(KelsonError::Internal(format!(
                        "failed to spawn pg worker {idx}: {e}"
                    )));
                }
            };
            workers.push(handle);
            let ready_res = ready_rx
                .recv_timeout(PG_WORKER_STARTUP_TIMEOUT)
                .map_err(|e| KelsonError::Internal(format!("pg worker {idx} startup failed: {e}")))
                .and_then(|r| r);
            if let Err(err) = ready_res {
                cleanup_pg_workers(&shutdown, Some(tx), &mut workers);
                return Err(err);
            }
        }

        Ok(Self {
            tx: Mutex::new(Some(tx)),
            shutdown,
            _workers: workers,
        })
    }

    fn send(&self, op: PgOp) -> Result<()> {
        if self.shutdown.load(Ordering::Acquire) {
            return Err(KelsonError::Storage(
                "postgres head store is closed".to_string(),
            ));
        }
        let sender = {
            let guard = self
                .tx
                .lock()
                .map_err(|_| KelsonError::Internal("pg sender mutex poisoned".to_string()))?;
            let Some(sender) = guard.as_ref() else {
                return Err(KelsonError::Storage(
                    "postgres head store is closed".to_string(),
                ));
            };
            sender.clone()
        };
        match sender.try_send(op) {
            Ok(()) => Ok(()),
            Err(mpsc::TrySendError::Full(_)) => Err(KelsonError::Storage(format!(
                "postgres head store queue full ({PG_QUEUE_CAPACITY} pending operations)"
            ))),
            Err(mpsc::TrySendError::Disconnected(_)) => Err(KelsonError::Storage(
                "postgres worker pool stopped".to_string(),
            )),
        }
    }
}

impl Drop for PostgresHeadStore {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let taken = self.tx.lock().ok().and_then(|mut guard| guard.take());
        cleanup_pg_workers(&self.shutdown, taken, &mut self._workers);
    }
}

impl HeadStore for PostgresHeadStore {
    fn backend_name(&self) -> &'static str {
        "postgres"
    }

    fn get_branch(&self, ws: &WorkspaceId, branch: &BranchName) -> Result<(BranchRef, String)> {
        let (reply, rx) = mpsc::channel();
        self.send(PgOp::GetBranch {
            ws: ws.clone(),
            branch: branch.clone(),
            reply,
        })?;
        recv_pg_reply(rx)
    }

    fn branch_exists(&self, ws: &WorkspaceId, branch: &BranchName) -> Result<bool> {
        let (reply, rx) = mpsc::channel();
        self.send(PgOp::BranchExists {
            ws: ws.clone(),
            branch: branch.clone(),
            reply,
        })?;
        recv_pg_reply(rx)
    }

    fn list_branches(&self, ws: &WorkspaceId) -> Result<Vec<BranchRef>> {
        let (reply, rx) = mpsc::channel();
        self.send(PgOp::ListBranches {
            ws: ws.clone(),
            reply,
        })?;
        recv_pg_reply(rx)
    }

    fn list_workspaces(&self) -> Result<Vec<WorkspaceId>> {
        let (reply, rx) = mpsc::channel();
        self.send(PgOp::ListWorkspaces { reply })?;
        recv_pg_reply(rx)
    }

    fn delete_branch(&self, ws: &WorkspaceId, branch: &BranchName) -> Result<bool> {
        let (reply, rx) = mpsc::channel();
        self.send(PgOp::DeleteBranch {
            ws: ws.clone(),
            branch: branch.clone(),
            reply,
        })?;
        recv_pg_reply(rx)
    }

    fn delete_workspace(&self, ws: &WorkspaceId) -> Result<usize> {
        let (reply, rx) = mpsc::channel();
        self.send(PgOp::DeleteWorkspace {
            ws: ws.clone(),
            reply,
        })?;
        recv_pg_reply(rx)
    }

    fn create_branch(&self, bref: &BranchRef) -> Result<String> {
        let (reply, rx) = mpsc::channel();
        self.send(PgOp::CreateBranch {
            bref: bref.clone(),
            reply,
        })?;
        recv_pg_reply(rx)
    }

    fn cas_branch(&self, expected_cas_token: &str, new_ref: &BranchRef) -> Result<String> {
        let (reply, rx) = mpsc::channel();
        self.send(PgOp::CasBranch {
            expected_cas_token: expected_cas_token.to_string(),
            new_ref: new_ref.clone(),
            reply,
        })?;
        recv_pg_reply(rx)
    }
}

fn format_cas_token(generation: u64, fence_token: u64, head_version: &str) -> String {
    format!("{generation}:{fence_token}:{head_version}")
}

fn parse_cas_token(token: &str) -> Result<(i64, i64, &str)> {
    let mut parts = token.splitn(3, ':');
    let (Some(gen_s), Some(fence_s), Some(head_ver)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(KelsonError::Conflict(format!(
            "invalid postgres CAS token format: {token}"
        )));
    };
    if head_ver.is_empty() {
        return Err(KelsonError::Conflict(format!(
            "missing head_version in CAS token: {token}"
        )));
    }
    let g = gen_s
        .parse::<i64>()
        .map_err(|_| KelsonError::Conflict(format!("invalid generation in CAS token: {token}")))?;
    let f = fence_s
        .parse::<i64>()
        .map_err(|_| KelsonError::Conflict(format!("invalid fence_token in CAS token: {token}")))?;
    Ok((g, f, head_ver))
}

fn to_i64(val: u64, label: &str) -> Result<i64> {
    i64::try_from(val)
        .map_err(|_| KelsonError::InvalidArgument(format!("{label} overflows BIGINT: {val}")))
}

fn parse_updated_at(raw: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| KelsonError::Storage(format!("corrupt updated_at timestamp '{raw}': {e}")))
}

fn parse_non_neg_u64(val: i64, label: &str) -> Result<u64> {
    u64::try_from(val)
        .map_err(|_| KelsonError::Storage(format!("negative {label} in postgres: {val}")))
}

fn ensure_connected(client: &mut Client, url: &str) -> Result<()> {
    if client.is_closed() {
        *client = pg_connect_with_timeouts(url)?;
    }
    Ok(())
}

fn pg_get_branch(
    client: &mut Client,
    ws: &WorkspaceId,
    branch: &BranchName,
) -> Result<(BranchRef, String)> {
    let row = client
        .query_opt(
            "SELECT head_version, generation, fence_token, updated_at
             FROM workspace_heads
             WHERE workspace_id = $1 AND branch = $2",
            &[&ws.as_str(), &branch.as_str()],
        )
        .map_err(|e| KelsonError::Storage(format!("postgres get_branch failed: {e}")))?;

    let Some(row) = row else {
        return Err(KelsonError::NotFound(format!("branch {ws}:{branch}")));
    };
    let head_version: String = row.get(0);
    let generation_i64: i64 = row.get(1);
    let fence_i64: i64 = row.get(2);
    let updated_raw: String = row.get(3);
    let generation = parse_non_neg_u64(generation_i64, "generation")?;
    let fence_token = parse_non_neg_u64(fence_i64, "fence_token")?;
    let updated_at = parse_updated_at(&updated_raw)?;
    let token = format_cas_token(generation, fence_token, &head_version);
    Ok((
        BranchRef {
            workspace_id: ws.clone(),
            branch: branch.clone(),
            head: VersionId::new(head_version),
            generation,
            fence_token,
            updated_at,
        },
        token,
    ))
}

fn pg_branch_exists(client: &mut Client, ws: &WorkspaceId, branch: &BranchName) -> Result<bool> {
    let row = client
        .query_opt(
            "SELECT 1 FROM workspace_heads WHERE workspace_id = $1 AND branch = $2",
            &[&ws.as_str(), &branch.as_str()],
        )
        .map_err(|e| KelsonError::Storage(format!("postgres branch_exists failed: {e}")))?;
    Ok(row.is_some())
}

fn pg_list_branches(client: &mut Client, ws: &WorkspaceId) -> Result<Vec<BranchRef>> {
    let rows = client
        .query(
            "SELECT branch, head_version, generation, fence_token, updated_at
             FROM workspace_heads
             WHERE workspace_id = $1
             ORDER BY branch ASC",
            &[&ws.as_str()],
        )
        .map_err(|e| KelsonError::Storage(format!("postgres list_branches failed: {e}")))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let branch: String = row.get(0);
        let head_version: String = row.get(1);
        let generation_i64: i64 = row.get(2);
        let fence_i64: i64 = row.get(3);
        let updated_raw: String = row.get(4);
        out.push(BranchRef {
            workspace_id: ws.clone(),
            branch: BranchName::new(branch),
            head: VersionId::new(head_version),
            generation: parse_non_neg_u64(generation_i64, "generation")?,
            fence_token: parse_non_neg_u64(fence_i64, "fence_token")?,
            updated_at: parse_updated_at(&updated_raw)?,
        });
    }
    Ok(out)
}

fn pg_create_branch(client: &mut Client, bref: &BranchRef) -> Result<String> {
    let gen_i64 = to_i64(bref.generation, "generation")?;
    let fence_i64 = to_i64(bref.fence_token, "fence_token")?;
    let updated_at = bref.updated_at.to_rfc3339();
    let inserted = client
        .execute(
            "INSERT INTO workspace_heads
             (workspace_id, branch, head_version, generation, fence_token, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (workspace_id, branch) DO NOTHING",
            &[
                &bref.workspace_id.as_str(),
                &bref.branch.as_str(),
                &bref.head.as_str(),
                &gen_i64,
                &fence_i64,
                &updated_at,
            ],
        )
        .map_err(|e| KelsonError::Storage(format!("postgres create_branch failed: {e}")))?;
    if inserted == 0 {
        return Err(KelsonError::AlreadyExists(format!(
            "branch {}:{}",
            bref.workspace_id, bref.branch
        )));
    }
    Ok(format_cas_token(
        bref.generation,
        bref.fence_token,
        bref.head.as_str(),
    ))
}

fn pg_cas_branch(
    client: &mut Client,
    expected_cas_token: &str,
    new_ref: &BranchRef,
) -> Result<String> {
    let (exp_gen, exp_fence, exp_head) = parse_cas_token(expected_cas_token)?;
    let new_gen = to_i64(new_ref.generation, "generation")?;
    let new_fence = to_i64(new_ref.fence_token, "fence_token")?;
    let updated_at = new_ref.updated_at.to_rfc3339();
    let updated = client
        .execute(
            "UPDATE workspace_heads
             SET head_version = $1, generation = $2, fence_token = $3, updated_at = $4
             WHERE workspace_id = $5 AND branch = $6 AND generation = $7 AND fence_token = $8 AND head_version = $9",
            &[
                &new_ref.head.as_str(),
                &new_gen,
                &new_fence,
                &updated_at,
                &new_ref.workspace_id.as_str(),
                &new_ref.branch.as_str(),
                &exp_gen,
                &exp_fence,
                &exp_head,
            ],
        )
        .map_err(|e| KelsonError::Storage(format!("postgres cas_branch failed: {e}")))?;

    if updated == 1 {
        return Ok(format_cas_token(
            new_ref.generation,
            new_ref.fence_token,
            new_ref.head.as_str(),
        ));
    }
    if !pg_branch_exists(client, &new_ref.workspace_id, &new_ref.branch)? {
        return Err(KelsonError::NotFound(format!(
            "branch {}:{}",
            new_ref.workspace_id, new_ref.branch
        )));
    }
    Err(KelsonError::Conflict(format!(
        "CAS mismatch for {}:{} (expected {expected_cas_token})",
        new_ref.workspace_id, new_ref.branch
    )))
}

fn pg_list_workspaces(client: &mut Client) -> Result<Vec<WorkspaceId>> {
    let rows = client
        .query(
            "SELECT DISTINCT workspace_id FROM workspace_heads ORDER BY workspace_id ASC",
            &[],
        )
        .map_err(|e| KelsonError::Storage(format!("postgres list_workspaces failed: {e}")))?;
    Ok(rows
        .into_iter()
        .map(|row| WorkspaceId::new(row.get::<_, String>(0)))
        .collect())
}

fn pg_delete_branch(client: &mut Client, ws: &WorkspaceId, branch: &BranchName) -> Result<bool> {
    let deleted = client
        .execute(
            "DELETE FROM workspace_heads WHERE workspace_id = $1 AND branch = $2",
            &[&ws.as_str(), &branch.as_str()],
        )
        .map_err(|e| KelsonError::Storage(format!("postgres delete_branch failed: {e}")))?;
    Ok(deleted > 0)
}

fn pg_delete_workspace(client: &mut Client, ws: &WorkspaceId) -> Result<usize> {
    let deleted = client
        .execute(
            "DELETE FROM workspace_heads WHERE workspace_id = $1",
            &[&ws.as_str()],
        )
        .map_err(|e| KelsonError::Storage(format!("postgres delete_workspace failed: {e}")))?;
    Ok(usize::try_from(deleted).unwrap_or(0))
}

fn dispatch_pg_op(client: &mut Client, url: &str, op: PgOp, allow_reconnect: bool) {
    match op {
        PgOp::GetBranch { ws, branch, reply } => {
            let mut res = pg_get_branch(client, &ws, &branch);
            if allow_reconnect
                && matches!(res, Err(KelsonError::Storage(_)))
                && client.is_closed()
                && ensure_connected(client, url).is_ok()
            {
                res = pg_get_branch(client, &ws, &branch);
            }
            let _ = reply.send(res);
        }
        PgOp::BranchExists { ws, branch, reply } => {
            let mut res = pg_branch_exists(client, &ws, &branch);
            if allow_reconnect
                && matches!(res, Err(KelsonError::Storage(_)))
                && client.is_closed()
                && ensure_connected(client, url).is_ok()
            {
                res = pg_branch_exists(client, &ws, &branch);
            }
            let _ = reply.send(res);
        }
        PgOp::ListBranches { ws, reply } => {
            let mut res = pg_list_branches(client, &ws);
            if allow_reconnect
                && matches!(res, Err(KelsonError::Storage(_)))
                && client.is_closed()
                && ensure_connected(client, url).is_ok()
            {
                res = pg_list_branches(client, &ws);
            }
            let _ = reply.send(res);
        }
        PgOp::ListWorkspaces { reply } => {
            let mut res = pg_list_workspaces(client);
            if allow_reconnect
                && matches!(res, Err(KelsonError::Storage(_)))
                && client.is_closed()
                && ensure_connected(client, url).is_ok()
            {
                res = pg_list_workspaces(client);
            }
            let _ = reply.send(res);
        }
        // Never blindly retry ambiguous write ops after transport failure, and never stall
        // the caller with a synchronous post-error reconnect (the worker reconnects once on
        // the next op when `client.is_closed()`).
        PgOp::DeleteBranch { ws, branch, reply } => {
            let res = pg_delete_branch(client, &ws, &branch);
            let _ = reply.send(res);
        }
        PgOp::DeleteWorkspace { ws, reply } => {
            let res = pg_delete_workspace(client, &ws);
            let _ = reply.send(res);
        }
        PgOp::CreateBranch { bref, reply } => {
            let res = pg_create_branch(client, &bref);
            let _ = reply.send(res);
        }
        PgOp::CasBranch {
            expected_cas_token,
            new_ref,
            reply,
        } => {
            let res = pg_cas_branch(client, &expected_cas_token, &new_ref);
            let _ = reply.send(res);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgres_url_parses_sslmode_and_normalizes_verify_modes() {
        let (cfg_dis, _, vh_dis) = parse_pg_url_and_tls_opts_with_env(
            "postgres://u:p@127.0.0.1:5432/kelson?sslmode=disable",
            None,
            None,
        )
        .unwrap();
        assert_eq!(cfg_dis.get_ssl_mode(), SslMode::Disable);
        assert!(vh_dis);

        let (cfg_pref, _, vh_pref) = parse_pg_url_and_tls_opts_with_env(
            "postgres://u:p@127.0.0.1:5432/kelson?sslmode=prefer",
            None,
            None,
        )
        .unwrap();
        assert_eq!(cfg_pref.get_ssl_mode(), SslMode::Prefer);
        assert!(vh_pref);

        let (cfg_req, _, vh_req) = parse_pg_url_and_tls_opts_with_env(
            "postgres://u:p@db.example.com:5432/kelson?sslmode=require",
            None,
            None,
        )
        .unwrap();
        assert_eq!(cfg_req.get_ssl_mode(), SslMode::Require);
        assert!(vh_req);

        let (cfg_vf, ca, vh_vf) = parse_pg_url_and_tls_opts_with_env(
            "postgres://u:p@db.example.com:5432/kelson?sslmode=verify-full&sslrootcert=/etc/ca.pem",
            None,
            None,
        )
        .unwrap();
        assert_eq!(cfg_vf.get_ssl_mode(), SslMode::Require);
        assert_eq!(ca.as_deref(), Some("/etc/ca.pem"));
        assert!(vh_vf);

        let (cfg_vca, ca_vca, vh_vca) = parse_pg_url_and_tls_opts_with_env(
            "postgres://u:p@10.0.0.5:5432/kelson?sslmode=verify-ca&sslrootcert=/etc/cloudsql-ca.pem",
            None,
            None,
        )
        .unwrap();
        assert_eq!(cfg_vca.get_ssl_mode(), SslMode::Require);
        assert_eq!(ca_vca.as_deref(), Some("/etc/cloudsql-ca.pem"));
        assert!(!vh_vca, "sslmode=verify-ca must set verify_hostname=false");

        // Last sslmode parameter wins in URI query string.
        let (cfg_override, _, vh_override) = parse_pg_url_and_tls_opts_with_env(
            "postgres://u:p@10.0.0.5:5432/kelson?sslmode=verify-ca&sslmode=verify-full",
            None,
            None,
        )
        .unwrap();
        assert_eq!(cfg_override.get_ssl_mode(), SslMode::Require);
        assert!(vh_override);

        let (cfg_kv, ca_kv, vh_kv) = parse_pg_url_and_tls_opts_with_env(
            "host=db.example.com user=kelson sslmode=verify-ca sslrootcert=/tmp/root.crt",
            None,
            None,
        )
        .unwrap();
        assert_eq!(cfg_kv.get_ssl_mode(), SslMode::Require);
        assert_eq!(ca_kv.as_deref(), Some("/tmp/root.crt"));
        assert!(
            !vh_kv,
            "key-value sslmode=verify-ca must set verify_hostname=false"
        );

        let (cfg_kv_quoted, ca_kv_quoted, vh_kv_quoted) = parse_pg_url_and_tls_opts_with_env(
            "host=10.0.0.5 user=kelson sslmode='verify-ca' sslrootcert='/tmp/root.crt'",
            None,
            None,
        )
        .unwrap();
        assert_eq!(cfg_kv_quoted.get_ssl_mode(), SslMode::Require);
        assert_eq!(ca_kv_quoted.as_deref(), Some("/tmp/root.crt"));
        assert!(!vh_kv_quoted);

        let (cfg_kv_vf, _, vh_kv_vf) = parse_pg_url_and_tls_opts_with_env(
            "host=db.example.com user=kelson sslmode=verify-full",
            None,
            None,
        )
        .unwrap();
        assert_eq!(cfg_kv_vf.get_ssl_mode(), SslMode::Require);
        assert!(vh_kv_vf);

        // PGSSLMODE env fallback when URL omits sslmode:
        let (cfg_env_vca, ca_env, vh_env_vca) = parse_pg_url_and_tls_opts_with_env(
            "postgres://u:p@10.0.0.5:5432/kelson",
            Some("/etc/ca.pem"),
            Some("verify-ca"),
        )
        .unwrap();
        assert_eq!(cfg_env_vca.get_ssl_mode(), SslMode::Require);
        assert_eq!(ca_env.as_deref(), Some("/etc/ca.pem"));
        assert!(!vh_env_vca);

        let (cfg_env_vf, _, vh_env_vf) = parse_pg_url_and_tls_opts_with_env(
            "postgres://u:p@10.0.0.5:5432/kelson",
            None,
            Some("verify-full"),
        )
        .unwrap();
        assert_eq!(cfg_env_vf.get_ssl_mode(), SslMode::Require);
        assert!(vh_env_vf);

        // PGSSLMODE=disable must NOT weaken default SslMode::Prefer or verify_hostname.
        let (cfg_env_dis, _, vh_env_dis) = parse_pg_url_and_tls_opts_with_env(
            "postgres://u:p@10.0.0.5:5432/kelson",
            None,
            Some("disable"),
        )
        .unwrap();
        assert_eq!(cfg_env_dis.get_ssl_mode(), SslMode::Prefer);
        assert!(vh_env_dis);

        // Explicit URL sslmode overrides PGSSLMODE env var.
        let (cfg_url_wins, _, vh_url_wins) = parse_pg_url_and_tls_opts_with_env(
            "postgres://u:p@10.0.0.5:5432/kelson?sslmode=verify-full",
            None,
            Some("verify-ca"),
        )
        .unwrap();
        assert_eq!(cfg_url_wins.get_ssl_mode(), SslMode::Require);
        assert!(vh_url_wins);
    }

    #[test]
    fn postgres_config_sets_tcp_keepalives_and_timeouts() {
        let (mut cfg, _, vh) = parse_pg_url_and_tls_opts_with_env(
            "postgres://u:p@127.0.0.1:5432/kelson?sslmode=disable",
            None,
            None,
        )
        .unwrap();
        assert!(vh);
        configure_pg_timeouts_and_keepalives(&mut cfg);
        assert_eq!(
            cfg.get_connect_timeout(),
            Some(&std::time::Duration::from_secs(10))
        );
        assert!(cfg.get_keepalives());
        assert_eq!(cfg.get_keepalives_idle(), PG_KEEPALIVE_IDLE);
        assert_eq!(cfg.get_keepalives_interval(), Some(PG_KEEPALIVE_INTERVAL));
        assert_eq!(cfg.get_keepalives_retries(), Some(PG_KEEPALIVE_RETRIES));
    }

    #[test]
    fn recv_pg_reply_times_out_cleanly_instead_of_hanging() {
        let (_tx, rx) = mpsc::channel::<Result<usize>>();
        let err = recv_pg_reply_with_timeout(rx, std::time::Duration::from_millis(20))
            .expect_err("expected timeout error");
        assert!(
            matches!(err, KelsonError::Storage(ref msg) if msg.contains("timed out")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn bounded_postgres_head_store_rejects_when_queue_is_full() {
        let (tx, _rx) = mpsc::sync_channel::<PgOp>(1);
        let store = PostgresHeadStore {
            tx: Mutex::new(Some(tx)),
            shutdown: Arc::new(AtomicBool::new(false)),
            _workers: Vec::new(),
        };
        let (r1, _rx1) = mpsc::channel();
        store.send(PgOp::ListWorkspaces { reply: r1 }).unwrap();
        let (r2, _rx2) = mpsc::channel();
        let err = store
            .send(PgOp::ListWorkspaces { reply: r2 })
            .expect_err("expected full queue rejection");
        assert!(
            matches!(err, KelsonError::Storage(ref msg) if msg.contains("queue full")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn make_rustls_connect_builds_and_validates_server_names_and_ca_path() {
        let mut tls = MakeRustlsConnect::new(None).unwrap();
        assert!(
            <MakeRustlsConnect as MakeTlsConnect<tokio::net::TcpStream>>::make_tls_connect(
                &mut tls,
                "db.example.com"
            )
            .is_ok()
        );
        assert!(
            <MakeRustlsConnect as MakeTlsConnect<tokio::net::TcpStream>>::make_tls_connect(
                &mut tls,
                "127.0.0.1"
            )
            .is_ok()
        );
        // Non-existent sslrootcert fails cleanly with Storage error.
        let err = MakeRustlsConnect::new(Some(Path::new("/nonexistent/kelson-ca.pem")))
            .err()
            .expect("expected missing sslrootcert error");
        assert!(matches!(err, KelsonError::Storage(_)));
    }

    fn der_to_pem_cert(der: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
        for chunk in der.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            b64.push(TABLE[(b0 >> 2) as usize] as char);
            b64.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                b64.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                b64.push('=');
            }
            if chunk.len() > 2 {
                b64.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                b64.push('=');
            }
        }
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        pem
    }

    #[test]
    fn sslrootcert_enforces_strict_ca_pinning_without_merging_public_roots() {
        let default_roots = build_root_cert_store(None).unwrap();
        assert!(
            default_roots.len() > 10,
            "default roots should include bundled WebPKI CAs"
        );

        let sample_der = webpki_root_certs::TLS_SERVER_ROOT_CERTS[0].as_ref();
        let pem = der_to_pem_cert(sample_der);
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), pem.as_bytes()).unwrap();

        let pinned_roots = build_root_cert_store(Some(tmp.path())).unwrap();
        assert_eq!(
            pinned_roots.len(),
            1,
            "strict CA pinning must trust ONLY the supplied PEM cert, not WebPKI/OS roots"
        );
        assert!(MakeRustlsConnect::new(Some(tmp.path())).is_ok());
    }

    #[test]
    fn postgres_head_store_drop_aborts_queued_ops_immediately() {
        use std::sync::atomic::AtomicUsize;

        let (tx, rx) = mpsc::sync_channel::<PgOp>(64);
        let rx = Arc::new(Mutex::new(rx));
        let shutdown = Arc::new(AtomicBool::new(false));
        let executed = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = mpsc::channel();
        let (unblock_tx, unblock_rx) = mpsc::channel::<()>();

        let worker_rx = Arc::clone(&rx);
        drop(rx);
        let worker_shutdown = Arc::clone(&shutdown);
        let worker_exec = Arc::clone(&executed);
        let handle = thread::spawn(move || {
            run_pg_worker_loop(&worker_rx, &worker_shutdown, |op| {
                let n = worker_exec.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    let _ = started_tx.send(());
                    let _ = unblock_rx.recv();
                } else {
                    // Simulate slow Postgres op that would stall Drop if queued ops drained.
                    thread::sleep(std::time::Duration::from_secs(5));
                }
                op.reply_err(KelsonError::Storage("mock done".to_string()));
            });
        });

        let store = PostgresHeadStore {
            tx: Mutex::new(Some(tx)),
            shutdown: Arc::clone(&shutdown),
            _workers: vec![handle],
        };

        // Enqueue 1 in-flight op + 20 queued ops.
        let (r0, _rx0) = mpsc::channel();
        store.send(PgOp::ListWorkspaces { reply: r0 }).unwrap();
        started_rx.recv().unwrap();

        let mut reply_rxs = Vec::new();
        for _ in 0..20 {
            let (r, rx_reply) = mpsc::channel();
            store.send(PgOp::ListWorkspaces { reply: r }).unwrap();
            reply_rxs.push(rx_reply);
        }

        // Unblock the single in-flight op ONLY once Drop has entered and set `shutdown = true`.
        let obs_shutdown = Arc::clone(&shutdown);
        let unblocker = thread::spawn(move || {
            while !obs_shutdown.load(Ordering::Acquire) {
                thread::yield_now();
            }
            let _ = unblock_tx.send(());
        });

        let start = std::time::Instant::now();
        drop(store);
        let elapsed = start.elapsed();
        unblocker.join().unwrap();

        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "Drop should abort queued ops immediately, took {elapsed:?}"
        );
        assert_eq!(
            executed.load(Ordering::SeqCst),
            1,
            "queued ops must NOT execute after shutdown begins"
        );
        for rx_reply in reply_rxs {
            assert!(
                matches!(
                    rx_reply.recv_timeout(std::time::Duration::from_secs(1)),
                    Ok(Err(KelsonError::Storage(ref msg))) if msg.contains("shutting down")
                ),
                "aborted queued op must fail fast with shutting-down error"
            );
        }
    }

    #[test]
    fn verify_ca_vs_verify_full_loopback_tls_handshake_and_chain_enforcement() {
        use rustls::client::danger::ServerCertVerifier;
        use rustls::pki_types::PrivateKeyDer;
        use std::process::Command;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let openssl = Command::new("openssl").arg("version").output();
        if !matches!(openssl, Ok(out) if out.status.success()) {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let run_openssl = |args: &[&str]| {
            let out = Command::new("openssl")
                .args(args)
                .output()
                .expect("spawn openssl");
            assert!(
                out.status.success(),
                "openssl {:?} failed:\nstdout: {}\nstderr: {}",
                args,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        };

        let gen_ca = |prefix: &str, cn: &str| -> (std::path::PathBuf, std::path::PathBuf) {
            let key = dir.path().join(format!("{prefix}_key.pem"));
            let cert = dir.path().join(format!("{prefix}_cert.pem"));
            let ext = dir.path().join(format!("{prefix}_ext.cnf"));
            std::fs::write(
                &ext,
                "[req]\ndistinguished_name = dn\n[dn]\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n",
            )
            .unwrap();
            run_openssl(&[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                &key.to_string_lossy(),
                "-out",
                &cert.to_string_lossy(),
                "-days",
                "7",
                "-subj",
                &format!("/CN={cn}"),
                "-config",
                &ext.to_string_lossy(),
                "-extensions",
                "v3_ca",
            ]);
            (cert, key)
        };

        let sign_leaf = |prefix: &str,
                         ca_cert: &Path,
                         ca_key: &Path,
                         cn: &str,
                         ext_body: &str|
         -> (std::path::PathBuf, std::path::PathBuf) {
            let key = dir.path().join(format!("{prefix}_key.pem"));
            let csr = dir.path().join(format!("{prefix}.csr"));
            let cert = dir.path().join(format!("{prefix}_cert.pem"));
            let ext = dir.path().join(format!("{prefix}_ext.cnf"));
            std::fs::write(&ext, ext_body).unwrap();
            run_openssl(&[
                "req",
                "-new",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                &key.to_string_lossy(),
                "-out",
                &csr.to_string_lossy(),
                "-subj",
                &format!("/CN={cn}"),
            ]);
            run_openssl(&[
                "x509",
                "-req",
                "-in",
                &csr.to_string_lossy(),
                "-CA",
                &ca_cert.to_string_lossy(),
                "-CAkey",
                &ca_key.to_string_lossy(),
                "-CAcreateserial",
                "-out",
                &cert.to_string_lossy(),
                "-days",
                "7",
                "-extfile",
                &ext.to_string_lossy(),
            ]);
            (cert, key)
        };

        let (trusted_ca_cert, trusted_ca_key) = gen_ca("trusted_ca", "Kelson Test Cloud SQL CA");
        let (untrusted_ca_cert, untrusted_ca_key) = gen_ca("untrusted_ca", "Rogue Untrusted CA");

        // 1. Cloud SQL GOOGLE_MANAGED_INTERNAL_CA shape: CN=proj:inst, serverAuth EKU, NO IP SAN.
        let (cloudsql_cert, cloudsql_key) = sign_leaf(
            "cloudsql",
            &trusted_ca_cert,
            &trusted_ca_key,
            "my-gcp-project:my-cloudsql-instance",
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n",
        );
        // 2. Cloud SQL GOOGLE_MANAGED_CAS_CA shape: non-matching DNS SAN, no IP SAN.
        let (mismatch_san_cert, mismatch_san_key) = sign_leaf(
            "mismatch_san",
            &trusted_ca_cert,
            &trusted_ca_key,
            "my-gcp-project:my-cloudsql-instance",
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:other.sql.goog\n",
        );
        // 3. Matching IP SAN (`IP:127.0.0.1`) signed by trusted CA.
        let (matching_ip_cert, matching_ip_key) = sign_leaf(
            "matching_ip",
            &trusted_ca_cert,
            &trusted_ca_key,
            "127.0.0.1",
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n",
        );
        // 4. Untrusted CA cert (even WITH matching `IP:127.0.0.1` SAN).
        let (untrusted_cert, untrusted_key) = sign_leaf(
            "untrusted_leaf",
            &untrusted_ca_cert,
            &untrusted_ca_key,
            "127.0.0.1",
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n",
        );
        // 5. Trusted CA cert with wrong EKU (`clientAuth` only, missing `serverAuth`).
        let (wrong_eku_cert, wrong_eku_key) = sign_leaf(
            "wrong_eku",
            &trusted_ca_cert,
            &trusted_ca_key,
            "127.0.0.1",
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=IP:127.0.0.1\n",
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let run_loopback_handshake = |cert_path: &Path,
                                      key_path: &Path,
                                      ca_path: &Path,
                                      verify_hostname: bool|
         -> std::result::Result<(), io::Error> {
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
                .unwrap()
                .map(|c| c.unwrap())
                .collect();
            let key = PrivateKeyDer::from_pem_file(key_path).unwrap();
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

            let mut make_tls =
                MakeRustlsConnect::new_with_hostname_verification(Some(ca_path), verify_hostname)
                    .unwrap();

            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();

                let server_task = tokio::spawn(async move {
                    let (tcp, _) = listener.accept().await.unwrap();
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        let mut buf = [0u8; 4];
                        if tls.read_exact(&mut buf).await.is_ok() {
                            let _ = tls.write_all(b"pong").await;
                            let _ = tls.shutdown().await;
                        }
                    }
                });

                let client_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
                let connector =
                    <MakeRustlsConnect as MakeTlsConnect<tokio::net::TcpStream>>::make_tls_connect(
                        &mut make_tls,
                        "127.0.0.1",
                    )
                    .unwrap();
                let connect_res = connector.connect(client_tcp).await;
                let res = match connect_res {
                    Ok(mut tls_stream) => {
                        let peer_leaf = tls_stream
                            .0
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|c| c.first())
                            .expect("TLS client must observe peer leaf certificate");
                        assert_eq!(tls_server_end_point_digest(peer_leaf.as_ref()).len(), 32);
                        let _cb = tls_stream.channel_binding();
                        tls_stream.write_all(b"ping").await?;
                        let mut reply = [0u8; 4];
                        tls_stream.read_exact(&mut reply).await?;
                        assert_eq!(&reply, b"pong");
                        Ok(())
                    }
                    Err(e) => Err(e),
                };
                let _ = server_task.await;
                res
            })
        };

        // (a) Cloud SQL cert (CN=proj:inst, no SAN) PASSES verify-ca and FAILS verify-full.
        run_loopback_handshake(&cloudsql_cert, &cloudsql_key, &trusted_ca_cert, false)
            .expect("CA-signed Cloud SQL cert without IP SAN must PASS verify-ca");
        let err_cloudsql_full =
            run_loopback_handshake(&cloudsql_cert, &cloudsql_key, &trusted_ca_cert, true)
                .expect_err("CA-signed Cloud SQL cert without IP SAN must FAIL verify-full");
        assert!(
            err_cloudsql_full.to_string().contains("NotValidForName")
                || err_cloudsql_full
                    .to_string()
                    .contains("invalid peer certificate"),
            "unexpected verify-full error for Cloud SQL cert: {err_cloudsql_full}"
        );

        // Mismatched DNS SAN cert also PASSES verify-ca and FAILS verify-full.
        run_loopback_handshake(
            &mismatch_san_cert,
            &mismatch_san_key,
            &trusted_ca_cert,
            false,
        )
        .expect("CA-signed cert with mismatched DNS SAN must PASS verify-ca");
        run_loopback_handshake(
            &mismatch_san_cert,
            &mismatch_san_key,
            &trusted_ca_cert,
            true,
        )
        .expect_err("CA-signed cert with mismatched DNS SAN must FAIL verify-full");

        // Matching IP SAN cert PASSES both verify-ca and verify-full.
        run_loopback_handshake(&matching_ip_cert, &matching_ip_key, &trusted_ca_cert, true)
            .expect("CA-signed cert with matching IP SAN must PASS verify-full");
        run_loopback_handshake(&matching_ip_cert, &matching_ip_key, &trusted_ca_cert, false)
            .expect("CA-signed cert with matching IP SAN must PASS verify-ca");

        // (c) Untrusted CA cert FAILS BOTH verify-ca and verify-full (even with matching IP SAN).
        let err_untrusted_ca =
            run_loopback_handshake(&untrusted_cert, &untrusted_key, &trusted_ca_cert, false)
                .expect_err("untrusted CA cert must FAIL verify-ca");
        assert!(
            err_untrusted_ca.to_string().contains("UnknownIssuer")
                || err_untrusted_ca
                    .to_string()
                    .contains("invalid peer certificate"),
            "unexpected verify-ca untrusted CA error: {err_untrusted_ca}"
        );
        run_loopback_handshake(&untrusted_cert, &untrusted_key, &trusted_ca_cert, true)
            .expect_err("untrusted CA cert must FAIL verify-full");

        // (d) Wrong EKU (`clientAuth` only) FAILS verify-ca.
        run_loopback_handshake(&wrong_eku_cert, &wrong_eku_key, &trusted_ca_cert, false)
            .expect_err("cert missing serverAuth EKU must FAIL verify-ca");

        // (e) Expired certificate FAILS verify-ca validity-period check.
        let roots = build_root_cert_store(Some(&trusted_ca_cert)).unwrap();
        let verifier = VerifyCaServerCertVerifier {
            roots: Arc::new(roots),
            supported_algs: rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms,
        };
        let leaf_der = CertificateDer::pem_file_iter(&cloudsql_cert)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let ten_years_later = rustls::pki_types::UnixTime::since_unix_epoch(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                + std::time::Duration::from_secs(10 * 365 * 24 * 3600),
        );
        let expired_err = verifier
            .verify_server_cert(
                &leaf_der,
                &[],
                &ServerName::try_from("127.0.0.1".to_string()).unwrap(),
                &[],
                ten_years_later,
            )
            .unwrap_err();
        assert!(
            matches!(
                expired_err,
                rustls::Error::InvalidCertificate(
                    rustls::CertificateError::Expired
                        | rustls::CertificateError::ExpiredContext { .. }
                )
            ),
            "verify-ca must reject expired certificates, got {expired_err:?}"
        );
    }

    fn der_wrap(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(body.len() + 6);
        out.push(tag);
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else if body.len() <= 0xFF {
            out.push(0x81);
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.push((body.len() >> 8) as u8);
            out.push((body.len() & 0xFF) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    fn synthetic_cert_with_sig_alg(oid: &[u8], params: &[u8]) -> Vec<u8> {
        let tbs = der_wrap(0x30, &[0x02, 0x01, 0x01]);
        let mut sig_alg_inner = der_wrap(0x06, oid);
        sig_alg_inner.extend_from_slice(params);
        let sig_alg = der_wrap(0x30, &sig_alg_inner);
        let sig_val = der_wrap(0x03, &[0x00, 0xDE, 0xAD, 0xBE, 0xEF]);
        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        cert_body.extend_from_slice(&sig_alg);
        cert_body.extend_from_slice(&sig_val);
        der_wrap(0x30, &cert_body)
    }

    fn hex_lower(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[test]
    fn sha512_digest_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            hex_lower(&sha512_digest(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            hex_lower(&sha512_digest(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            hex_lower(&sha512_digest(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            )),
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );
    }

    #[test]
    fn rfc5929_channel_binding_hash_selection_and_digest_lengths() {
        const OID_MD5_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x04];
        const OID_SHA1_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05];
        const OID_SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
        const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
        const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];
        const OID_HASH_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

        let null_params = [0x05, 0x00];

        // SHA-256 + RFC 5929 §4.1 fallbacks (MD5, SHA-1, Ed25519, unknown, truncated DER).
        for oid in [
            OID_SHA256_WITH_RSA,
            OID_ECDSA_WITH_SHA256,
            OID_MD5_WITH_RSA,
            OID_SHA1_WITH_RSA,
            OID_ED25519,
            &[0x2B, 0x06, 0x01, 0x04, 0x01],
        ] {
            let der = synthetic_cert_with_sig_alg(oid, &null_params);
            assert_eq!(
                select_channel_binding_hash(&der),
                ChannelBindingHash::Sha256
            );
            assert_eq!(tls_server_end_point_digest(&der).len(), 32);
        }
        assert_eq!(
            select_channel_binding_hash(&[0x30, 0x80, 0x00]),
            ChannelBindingHash::Sha256
        );
        assert_eq!(tls_server_end_point_digest(b"truncated").len(), 32);

        // SHA-384 OIDs (RSA, ECDSA, DSA, RSASSA-PSS with SHA-384).
        for oid in [
            OID_SHA384_WITH_RSA,
            OID_ECDSA_WITH_SHA384,
            OID_DSA_WITH_SHA384,
        ] {
            let der = synthetic_cert_with_sig_alg(oid, &null_params);
            assert_eq!(
                select_channel_binding_hash(&der),
                ChannelBindingHash::Sha384
            );
            assert_eq!(tls_server_end_point_digest(&der).len(), 48);
        }
        let pss_sha384_params = der_wrap(
            0x30,
            &der_wrap(0xA0, &der_wrap(0x30, &der_wrap(0x06, OID_HASH_SHA384))),
        );
        let der_pss_384 = synthetic_cert_with_sig_alg(OID_RSASSA_PSS, &pss_sha384_params);
        assert_eq!(
            select_channel_binding_hash(&der_pss_384),
            ChannelBindingHash::Sha384
        );
        assert_eq!(tls_server_end_point_digest(&der_pss_384).len(), 48);

        // SHA-512 OIDs (RSA, ECDSA, DSA, RSASSA-PSS with SHA-512).
        for oid in [
            OID_SHA512_WITH_RSA,
            OID_ECDSA_WITH_SHA512,
            OID_DSA_WITH_SHA512,
        ] {
            let der = synthetic_cert_with_sig_alg(oid, &null_params);
            assert_eq!(
                select_channel_binding_hash(&der),
                ChannelBindingHash::Sha512
            );
            let digest = tls_server_end_point_digest(&der);
            assert_eq!(digest.len(), 64);
            assert_eq!(digest.as_slice(), &sha512_digest(&der));
        }
        let pss_sha512_params = der_wrap(
            0x30,
            &der_wrap(0xA0, &der_wrap(0x30, &der_wrap(0x06, OID_HASH_SHA512))),
        );
        let der_pss_512 = synthetic_cert_with_sig_alg(OID_RSASSA_PSS, &pss_sha512_params);
        assert_eq!(
            select_channel_binding_hash(&der_pss_512),
            ChannelBindingHash::Sha512
        );
        assert_eq!(tls_server_end_point_digest(&der_pss_512).len(), 64);

        // RSASSA-PSS with SHA-256 or default params (SHA-1) -> SHA-256.
        let pss_sha256_params = der_wrap(
            0x30,
            &der_wrap(0xA0, &der_wrap(0x30, &der_wrap(0x06, OID_HASH_SHA256))),
        );
        let der_pss_256 = synthetic_cert_with_sig_alg(OID_RSASSA_PSS, &pss_sha256_params);
        assert_eq!(
            select_channel_binding_hash(&der_pss_256),
            ChannelBindingHash::Sha256
        );
        let der_pss_default = synthetic_cert_with_sig_alg(OID_RSASSA_PSS, &der_wrap(0x30, &[]));
        assert_eq!(
            select_channel_binding_hash(&der_pss_default),
            ChannelBindingHash::Sha256
        );

        // Cross-check real OpenSSL-generated X.509 certificates signed with SHA-256/384/512.
        let openssl = std::process::Command::new("openssl")
            .arg("version")
            .output();
        if matches!(openssl, Ok(out) if out.status.success()) {
            let dir = tempfile::tempdir().unwrap();
            for (alg_flag, expected_hash, expected_len) in [
                ("-sha256", ChannelBindingHash::Sha256, 32usize),
                ("-sha384", ChannelBindingHash::Sha384, 48usize),
                ("-sha512", ChannelBindingHash::Sha512, 64usize),
            ] {
                let key = dir.path().join(format!("key_{alg_flag}.pem"));
                let cert_der_path = dir.path().join(format!("cert_{alg_flag}.der"));
                let gen_out = std::process::Command::new("openssl")
                    .args([
                        "req",
                        "-x509",
                        "-newkey",
                        "rsa:2048",
                        "-nodes",
                        "-keyout",
                        &key.to_string_lossy(),
                        "-out",
                        &cert_der_path.to_string_lossy(),
                        "-outform",
                        "DER",
                        "-days",
                        "1",
                        alg_flag,
                        "-subj",
                        "/CN=cb.example.com",
                    ])
                    .output()
                    .unwrap();
                assert!(
                    gen_out.status.success(),
                    "openssl req {alg_flag} failed: {}",
                    String::from_utf8_lossy(&gen_out.stderr)
                );
                let der = std::fs::read(&cert_der_path).unwrap();
                assert_eq!(select_channel_binding_hash(&der), expected_hash);
                let got = tls_server_end_point_digest(&der);
                assert_eq!(got.len(), expected_len);

                let dgst = std::process::Command::new("openssl")
                    .args([
                        "dgst",
                        alg_flag,
                        "-binary",
                        &cert_der_path.to_string_lossy(),
                    ])
                    .output()
                    .unwrap();
                assert!(dgst.status.success());
                assert_eq!(
                    got, dgst.stdout,
                    "RFC 5929 digest mismatch against openssl dgst {alg_flag}"
                );
            }
        }
    }

    #[test]
    fn postgres_url_percent_decodes_sslrootcert_and_sslmode_and_preserves_channel_binding() {
        let (cfg, ca, vh) = parse_pg_url_and_tls_opts_with_env(
            "postgres://u:p@db.example.com:5432/kelson?sslmode=verify-full&channel_binding=require&sslrootcert=%2Fetc%2Fssl%2Fca.pem",
            None,
            None,
        )
        .unwrap();
        assert_eq!(cfg.get_ssl_mode(), SslMode::Require);
        assert_eq!(
            cfg.get_channel_binding(),
            postgres::config::ChannelBinding::Require
        );
        assert_eq!(ca.as_deref(), Some("/etc/ssl/ca.pem"));
        assert!(vh);

        // Percent-encoded sslmode (`verify%2Dca`), spaces (`%20`), and literal `+` in path.
        let (cfg_vca, ca_vca, vh_vca) = parse_pg_url_and_tls_opts_with_env(
            "postgresql://u:p@10.0.0.5:5432/kelson?sslmode=verify%2Dca&sslrootcert=%2Fetc%2Fmy%20certs%2Fca+prod%2B1.pem",
            None,
            None,
        )
        .unwrap();
        assert_eq!(cfg_vca.get_ssl_mode(), SslMode::Require);
        assert_eq!(ca_vca.as_deref(), Some("/etc/my certs/ca+prod+1.pem"));
        assert!(!vh_vca);

        // Invalid UTF-8 percent escape in sslrootcert fails cleanly.
        let err = parse_pg_url_and_tls_opts_with_env(
            "postgres://u:p@db.example.com:5432/kelson?sslrootcert=%FF",
            None,
            None,
        )
        .expect_err("invalid UTF-8 percent escape must fail");
        assert!(matches!(err, KelsonError::Storage(_)));
    }
}
