//! Kelson Content-Addressed 64 KiB Sparse Block Volume Engine with Range-Indexed Segments.
//!
//! Architecture highlights:
//! - Fixed 64 KiB chunks (`CHUNK_SIZE = 65_536 = 16 × 4 KiB ext4 blocks`).
//! - Absent chunk indices in [`TieredVolumeManifest::chunks`] represent all-zero sparse chunks
//!   (0 bytes stored).
//! - Commits pack independently zstd-1 compressed dirty chunks back-to-back into immutable
//!   range-indexed segments (`seg/{seg_blake3}`, split at 16 MiB) — 1–3 PUTs per commit and
//!   zero read amplification on single-chunk demand-paged reads via `ObjectStore::get_range`.
//! - [`TieredChunkStore`] layers a shared bounded RAM LRU (Tier-1) -> local NVMe CAS
//!   (`nvme_cas/c/{h[0..2]}/{h}`, Tier-2) -> remote `ObjectStore` `get_range` (Tier-3) with
//!   strict BLAKE3 verification and per-hash singleflight coalescing.

use chrono::{DateTime, Utc};
use kelson_core::{FenceToken, KelsonError, ObjectStore, Result, VersionId, validate_identifier};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};

/// Fixed chunk granularity: 64 KiB (16 × 4 KiB ext4 blocks).
pub const CHUNK_SIZE: usize = 65_536;

/// BLAKE3 digest of an all-zero 64 KiB chunk (`&[0u8; CHUNK_SIZE]`).
pub const ZERO_CHUNK_HASH: [u8; 32] = [
    0x3b, 0xde, 0xaf, 0x8f, 0x8e, 0x98, 0x78, 0x0b, 0x31, 0x81, 0x06, 0xaa, 0xfd, 0xc3, 0xca, 0x25,
    0x7f, 0x73, 0xdf, 0x12, 0x3d, 0x97, 0xb6, 0x91, 0x12, 0xb2, 0x60, 0x44, 0xc9, 0x1a, 0x7d, 0x56,
];

/// Default thin-provisioned source workspace volume capacity (16 GiB).
pub const DEFAULT_SOURCE_VOLUME_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Default thin-provisioned scratch sidecar volume capacity (32 GiB).
pub const DEFAULT_SCRATCH_VOLUME_BYTES: u64 = 32 * 1024 * 1024 * 1024;

/// Maximum packed immutable segment size before splitting into another segment PUT (16 MiB).
pub const MAX_SEGMENT_PACK_BYTES: usize = 16 * 1024 * 1024;

/// Default zstd compression level for independently compressed 64 KiB chunks and manifests.
pub const DEFAULT_ZSTD_LEVEL: i32 = 1;

const TIERED_MANIFEST_MAGIC: &[u8; 4] = b"KVM1";
const TIERED_MANIFEST_FORMAT_VERSION: u32 = 1;
const MAX_DECOMPRESSED_MANIFEST_BYTES: u64 = 256 * 1024 * 1024;
const MAX_KNOWN_LOCS_ENTRIES: usize = 1_000_000;
const MAX_COMPRESS_BATCH_CHUNKS: usize = 256;

/// Lowercase hex encoding helper for 32-byte BLAKE3 digests.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a 64-character hex string into a 32-byte digest.
pub fn hex_decode_32(s: &str) -> Result<[u8; 32]> {
    if s.len() != 64 {
        return Err(KelsonError::InvalidArgument(format!(
            "expected 64-char hex digest, got {} bytes",
            s.len()
        )));
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(KelsonError::InvalidArgument(format!(
            "invalid hex character byte 0x{b:02x}"
        ))),
    }
}

/// Content-addressed pointer to one independently zstd-compressed 64 KiB chunk inside an
/// immutable segment object (`seg/{seg_id}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChunkLoc {
    /// BLAKE3 digest of the uncompressed 64 KiB chunk (content equality + integrity verification).
    pub hash: [u8; 32],
    /// BLAKE3 digest of the immutable segment object stored at `seg/{hex}`.
    pub seg_id: [u8; 32],
    /// Byte offset inside the segment object.
    pub offset: u32,
    /// Compressed byte length inside the segment object (HTTP Range GET size).
    pub len: u32,
}

impl ChunkLoc {
    pub fn hash_hex(&self) -> String {
        hex_encode(&self.hash)
    }

    pub fn seg_hex(&self) -> String {
        hex_encode(&self.seg_id)
    }

    pub fn seg_key(&self) -> String {
        format!("seg/{}", self.seg_hex())
    }

    pub fn byte_range(&self) -> Range<u64> {
        let start = self.offset as u64;
        start..start.saturating_add(self.len as u64)
    }
}

/// Mutable head pointer stored at `h/{volume_id}` guarding single-writer CAS + fencing tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TieredHeadObject {
    pub volume_id: String,
    pub manifest_version: VersionId,
    pub generation: u64,
    pub fence_token: FenceToken,
    pub updated_at: DateTime<Utc>,
}

/// Flat sparse 64 KiB chunk map representing an immutable point-in-time tiered block volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TieredVolumeManifest {
    pub volume_id: String,
    pub version_id: VersionId,
    pub volume_size_bytes: u64,
    pub chunk_size: u32,
    pub generation: u64,
    pub fence_token: FenceToken,
    pub clean_unmounted: bool,
    /// Absent `chunk_idx` => all-zero 64 KiB sparse chunk (0 bytes stored).
    pub chunks: BTreeMap<u32, ChunkLoc>,
}

impl TieredVolumeManifest {
    /// Creates an empty all-zero sparse manifest of `volume_size_bytes` with canonical `version_id`.
    pub fn empty(volume_id: impl Into<String>, volume_size_bytes: u64) -> Self {
        let mut m = Self {
            volume_id: volume_id.into(),
            version_id: VersionId::new(""),
            volume_size_bytes,
            chunk_size: CHUNK_SIZE as u32,
            generation: 0,
            fence_token: FenceToken(1),
            clean_unmounted: true,
            chunks: BTreeMap::new(),
        };
        m.finalize_version_id();
        m
    }

    /// Total logical chunk count covering `volume_size_bytes`.
    pub fn total_chunks(&self) -> u32 {
        let cs = (self.chunk_size as u64).max(1);
        u32::try_from(self.volume_size_bytes.div_ceil(cs)).unwrap_or(u32::MAX)
    }

    /// Object key for a persisted tiered manifest (`tm/{version_id}`).
    pub fn manifest_key(version_id: &VersionId) -> String {
        format!("tm/{}", version_id.as_str())
    }

    /// Object key for a volume head pointer (`h/{vol_id}`).
    pub fn head_key(vol_id: &str) -> String {
        format!("h/{vol_id}")
    }

    /// Canonical BLAKE3 version digest computed over the deterministic binary encoding
    /// (excluding `version_id` itself).
    pub fn compute_version_id(&self) -> VersionId {
        let raw = self.encode_binary(false);
        VersionId::from_bytes(&raw)
    }

    /// Recomputes and stores the canonical `version_id` on this manifest.
    pub fn finalize_version_id(&mut self) {
        self.version_id = self.compute_version_id();
    }

    fn encode_binary(&self, include_version_id: bool) -> Vec<u8> {
        // Deduplicate segment IDs into a compact sorted table so repeated `seg_id`s
        // cost 4 bytes per chunk instead of 32 bytes.
        let mut seg_ids: BTreeMap<[u8; 32], u32> = BTreeMap::new();
        for loc in self.chunks.values() {
            seg_ids.entry(loc.seg_id).or_insert(0);
        }
        let mut seg_table: Vec<[u8; 32]> = Vec::with_capacity(seg_ids.len());
        for (idx, (seg_id, slot)) in seg_ids.iter_mut().enumerate() {
            *slot = idx as u32;
            seg_table.push(*seg_id);
        }

        let ver_bytes: &[u8] = if include_version_id {
            self.version_id.as_str().as_bytes()
        } else {
            b""
        };
        let vol_bytes = self.volume_id.as_bytes();
        let est_cap =
            64 + vol_bytes.len() + ver_bytes.len() + seg_table.len() * 32 + self.chunks.len() * 48;
        let mut out = Vec::with_capacity(est_cap);

        out.extend_from_slice(TIERED_MANIFEST_MAGIC);
        out.extend_from_slice(&TIERED_MANIFEST_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&(vol_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(vol_bytes);
        out.extend_from_slice(&(ver_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(ver_bytes);
        out.extend_from_slice(&self.volume_size_bytes.to_le_bytes());
        out.extend_from_slice(&self.chunk_size.to_le_bytes());
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.fence_token.0.to_le_bytes());
        out.push(u8::from(self.clean_unmounted));

        out.extend_from_slice(&(seg_table.len() as u32).to_le_bytes());
        for seg_id in &seg_table {
            out.extend_from_slice(seg_id);
        }

        out.extend_from_slice(&(self.chunks.len() as u32).to_le_bytes());
        for (&chunk_idx, loc) in &self.chunks {
            let seg_idx = seg_ids[&loc.seg_id];
            out.extend_from_slice(&chunk_idx.to_le_bytes());
            out.extend_from_slice(&loc.hash);
            out.extend_from_slice(&seg_idx.to_le_bytes());
            out.extend_from_slice(&loc.offset.to_le_bytes());
            out.extend_from_slice(&loc.len.to_le_bytes());
        }
        out
    }

    /// Encodes the manifest into compact little-endian binary form compressed with zstd-1.
    pub fn to_compressed_bytes(&self) -> Result<Vec<u8>> {
        if self.volume_id.len() > u32::MAX as usize
            || self.version_id.as_str().len() > u32::MAX as usize
        {
            return Err(KelsonError::InvalidArgument(
                "manifest identifier exceeds u32 length".into(),
            ));
        }
        if self.chunks.len() > u32::MAX as usize {
            return Err(KelsonError::InvalidArgument(
                "manifest chunk count exceeds u32::MAX".into(),
            ));
        }
        let raw = self.encode_binary(true);
        zstd::stream::encode_all(Cursor::new(&raw), DEFAULT_ZSTD_LEVEL)
            .map_err(|e| KelsonError::Storage(format!("zstd tiered manifest encode failed: {e}")))
    }

    /// Decodes a zstd-compressed binary [`TieredVolumeManifest`].
    pub fn from_compressed_bytes(bytes: &[u8]) -> Result<Self> {
        let decoder = zstd::stream::read::Decoder::new(Cursor::new(bytes)).map_err(|e| {
            KelsonError::Storage(format!("zstd tiered manifest decoder init failed: {e}"))
        })?;
        let mut raw = Vec::new();
        let mut limited = decoder.take(MAX_DECOMPRESSED_MANIFEST_BYTES + 1);
        limited.read_to_end(&mut raw).map_err(|e| {
            KelsonError::Storage(format!("zstd tiered manifest decode failed: {e}"))
        })?;
        if raw.len() as u64 > MAX_DECOMPRESSED_MANIFEST_BYTES {
            return Err(KelsonError::Storage(
                "tiered manifest decompressed size exceeds safety cap".into(),
            ));
        }
        Self::decode_binary(&raw)
    }

    fn decode_binary(raw: &[u8]) -> Result<Self> {
        let mut cur = BinaryCursor::new(raw);
        let magic = cur.read_exact::<4>()?;
        if &magic != TIERED_MANIFEST_MAGIC {
            return Err(KelsonError::Storage(format!(
                "invalid tiered manifest magic: {magic:?}"
            )));
        }
        let format_ver = cur.read_u32()?;
        if format_ver != TIERED_MANIFEST_FORMAT_VERSION {
            return Err(KelsonError::Storage(format!(
                "unsupported tiered manifest format version: {format_ver}"
            )));
        }
        let vol_len = cur.read_u32()? as usize;
        let vol_bytes = cur.read_slice(vol_len)?;
        let volume_id = String::from_utf8(vol_bytes.to_vec())
            .map_err(|e| KelsonError::Storage(format!("invalid UTF-8 volume_id: {e}")))?;

        let ver_len = cur.read_u32()? as usize;
        let ver_bytes = cur.read_slice(ver_len)?;
        let version_id = VersionId::new(
            String::from_utf8(ver_bytes.to_vec())
                .map_err(|e| KelsonError::Storage(format!("invalid UTF-8 version_id: {e}")))?,
        );

        let volume_size_bytes = cur.read_u64()?;
        let chunk_size = cur.read_u32()?;
        if chunk_size == 0 {
            return Err(KelsonError::Storage(
                "tiered manifest chunk_size is 0".into(),
            ));
        }
        let generation = cur.read_u64()?;
        let fence_token = FenceToken(cur.read_u64()?);
        let clean_byte = cur.read_u8()?;
        let clean_unmounted = match clean_byte {
            0 => false,
            1 => true,
            other => {
                return Err(KelsonError::Storage(format!(
                    "invalid clean_unmounted byte: {other}"
                )));
            }
        };

        let seg_count = cur.read_u32()? as usize;
        if seg_count.saturating_mul(32) > cur.remaining() {
            return Err(KelsonError::Storage(
                "truncated tiered manifest segment table".into(),
            ));
        }
        let mut seg_table = Vec::with_capacity(seg_count);
        for _ in 0..seg_count {
            seg_table.push(cur.read_exact::<32>()?);
        }

        let chunk_count = cur.read_u32()? as usize;
        if chunk_count.saturating_mul(48) > cur.remaining() {
            return Err(KelsonError::Storage(
                "truncated tiered manifest chunk entries".into(),
            ));
        }
        let mut chunks = BTreeMap::new();
        for _ in 0..chunk_count {
            let chunk_idx = cur.read_u32()?;
            let hash = cur.read_exact::<32>()?;
            let seg_idx = cur.read_u32()? as usize;
            let &seg_id = seg_table.get(seg_idx).ok_or_else(|| {
                KelsonError::Storage(format!(
                    "tiered manifest chunk {chunk_idx} references out-of-bounds segment index {seg_idx}"
                ))
            })?;
            let offset = cur.read_u32()?;
            let len = cur.read_u32()?;
            chunks.insert(
                chunk_idx,
                ChunkLoc {
                    hash,
                    seg_id,
                    offset,
                    len,
                },
            );
        }

        if cur.remaining() != 0 {
            return Err(KelsonError::Storage(format!(
                "tiered manifest has {} trailing bytes",
                cur.remaining()
            )));
        }

        Ok(Self {
            volume_id,
            version_id,
            volume_size_bytes,
            chunk_size,
            generation,
            fence_token,
            clean_unmounted,
            chunks,
        })
    }

    /// Persists this manifest immutably at `tm/{version_id}` and returns its `VersionId`.
    ///
    /// If `self.version_id` is empty, computes the canonical digest on a serialized copy.
    /// When `self.version_id` is non-empty, verifies it matches `compute_version_id()` so
    /// stale or tampered manifests can never be persisted under an inconsistent ID.
    /// Existing identical immutable manifest objects are treated as idempotent success.
    pub fn save_manifest(&self, store: &(impl ObjectStore + ?Sized)) -> Result<VersionId> {
        let (ver, compressed) = if self.version_id.as_str().is_empty() {
            let mut copy = self.clone();
            copy.finalize_version_id();
            let v = copy.version_id.clone();
            let c = copy.to_compressed_bytes()?;
            (v, c)
        } else {
            validate_identifier("version_id", self.version_id.as_str(), false)?;
            let expected = self.compute_version_id();
            if self.version_id != expected {
                return Err(KelsonError::ChecksumMismatch {
                    id: Self::manifest_key(&self.version_id),
                    expected: expected.0,
                    actual: self.version_id.0.clone(),
                });
            }
            (self.version_id.clone(), self.to_compressed_bytes()?)
        };
        let key = Self::manifest_key(&ver);
        match store.put_if_absent(&key, compressed) {
            Ok(_) | Err(KelsonError::AlreadyExists(_)) => Ok(ver),
            Err(e) => Err(e),
        }
    }

    /// Loads, decodes, and BLAKE3-verifies a [`TieredVolumeManifest`] from `tm/{version_id}`.
    pub fn load_manifest(
        store: &(impl ObjectStore + ?Sized),
        version_id: &VersionId,
    ) -> Result<Self> {
        validate_identifier("version_id", version_id.as_str(), false)?;
        let key = Self::manifest_key(version_id);
        let (bytes, _) = store.get(&key)?;
        let manifest = Self::from_compressed_bytes(&bytes)?;
        let actual = manifest.compute_version_id();
        if actual != *version_id || manifest.version_id != *version_id {
            return Err(KelsonError::ChecksumMismatch {
                id: key,
                expected: version_id.0.clone(),
                actual: actual.0,
            });
        }
        Ok(manifest)
    }

    /// Loads the mutable volume head pointer `h/{vol_id}` and its backend CAS ETag/generation.
    pub fn load_head(
        store: &(impl ObjectStore + ?Sized),
        vol_id: &str,
    ) -> Result<(TieredHeadObject, String)> {
        validate_identifier("vol_id", vol_id, false)?;
        let (bytes, meta) = store.get(&Self::head_key(vol_id))?;
        let head: TieredHeadObject = serde_json::from_slice(&bytes)?;
        Ok((head, meta.etag))
    }

    /// Atomically advances (or creates when `expected_fence == FenceToken(0)`) the head pointer
    /// `h/{vol_id}` using backend conditional write CAS + fencing token enforcement.
    ///
    /// Enforces data-before-metadata ordering by persisting `new_manifest` before CAS.
    pub fn cas_head(
        store: &(impl ObjectStore + ?Sized),
        vol_id: &str,
        expected_fence: FenceToken,
        new_manifest: &TieredVolumeManifest,
    ) -> Result<TieredHeadObject> {
        validate_identifier("vol_id", vol_id, false)?;
        let manifest_ver = new_manifest.save_manifest(store)?;
        Self::cas_head_with_version(store, vol_id, expected_fence, new_manifest, manifest_ver)
    }

    /// Atomically advances (or creates when `expected_fence == FenceToken(0)`) the head pointer
    /// `h/{vol_id}` assuming `new_manifest` has already been durably saved at `tm/{manifest_ver}`
    /// via [`Self::save_manifest`], avoiding a redundant zstd encode and object-store PUT.
    pub fn cas_head_persisted(
        store: &(impl ObjectStore + ?Sized),
        vol_id: &str,
        expected_fence: FenceToken,
        new_manifest: &TieredVolumeManifest,
        manifest_ver: VersionId,
    ) -> Result<TieredHeadObject> {
        validate_identifier("vol_id", vol_id, false)?;
        if manifest_ver.as_str().is_empty()
            || (!new_manifest.version_id.as_str().is_empty()
                && manifest_ver != new_manifest.version_id)
        {
            return Err(KelsonError::InvalidArgument(format!(
                "cas_head_persisted manifest_ver '{}' does not match manifest version_id '{}'",
                manifest_ver.as_str(),
                new_manifest.version_id.as_str()
            )));
        }
        Self::cas_head_with_version(store, vol_id, expected_fence, new_manifest, manifest_ver)
    }

    fn cas_head_with_version(
        store: &(impl ObjectStore + ?Sized),
        vol_id: &str,
        expected_fence: FenceToken,
        new_manifest: &TieredVolumeManifest,
        manifest_ver: VersionId,
    ) -> Result<TieredHeadObject> {
        let head_key = Self::head_key(vol_id);

        match Self::load_head(store, vol_id) {
            Err(KelsonError::NotFound(_)) => {
                if expected_fence.0 != 0 {
                    return Err(KelsonError::NotFound(format!("volume head {vol_id}")));
                }
                let head = TieredHeadObject {
                    volume_id: vol_id.to_string(),
                    manifest_version: manifest_ver,
                    generation: new_manifest.generation,
                    fence_token: new_manifest.fence_token.max(FenceToken(1)),
                    updated_at: Utc::now(),
                };
                store.put_if_absent(&head_key, serde_json::to_vec(&head)?)?;
                Ok(head)
            }
            Ok((cur, etag)) => {
                if expected_fence < cur.fence_token {
                    return Err(KelsonError::StaleFenceToken {
                        expected: cur.fence_token.0,
                        actual: expected_fence.0,
                    });
                }
                if expected_fence != cur.fence_token {
                    return Err(KelsonError::Conflict(format!(
                        "fence mismatch for {vol_id}: expected {}, got {}",
                        cur.fence_token, expected_fence
                    )));
                }
                let min_next_fence = cur.fence_token.checked_next()?;
                let min_next_gen = cur.generation.checked_add(1).ok_or_else(|| {
                    KelsonError::Conflict(format!("generation overflow for {vol_id}"))
                })?;
                let next = TieredHeadObject {
                    volume_id: vol_id.to_string(),
                    manifest_version: manifest_ver,
                    generation: new_manifest.generation.max(min_next_gen),
                    fence_token: new_manifest.fence_token.max(min_next_fence),
                    updated_at: Utc::now(),
                };
                store.put_if_match(&head_key, &etag, serde_json::to_vec(&next)?)?;
                Ok(next)
            }
            Err(e) => Err(e),
        }
    }
}

/// Free-function helper delegating to [`TieredVolumeManifest::save_manifest`].
pub fn save_manifest(
    store: &(impl ObjectStore + ?Sized),
    manifest: &TieredVolumeManifest,
) -> Result<VersionId> {
    manifest.save_manifest(store)
}

/// Free-function helper delegating to [`TieredVolumeManifest::load_manifest`].
pub fn load_manifest(
    store: &(impl ObjectStore + ?Sized),
    version_id: &VersionId,
) -> Result<TieredVolumeManifest> {
    TieredVolumeManifest::load_manifest(store, version_id)
}

/// Free-function helper delegating to [`TieredVolumeManifest::load_head`].
pub fn load_head(
    store: &(impl ObjectStore + ?Sized),
    vol_id: &str,
) -> Result<(TieredHeadObject, String)> {
    TieredVolumeManifest::load_head(store, vol_id)
}

/// Free-function helper delegating to [`TieredVolumeManifest::cas_head`].
pub fn cas_head(
    store: &(impl ObjectStore + ?Sized),
    vol_id: &str,
    expected_fence: FenceToken,
    new_manifest: &TieredVolumeManifest,
) -> Result<TieredHeadObject> {
    TieredVolumeManifest::cas_head(store, vol_id, expected_fence, new_manifest)
}

/// Returns all `chunk_idx` positions whose logical content hash differs between manifests `a` and `b`.
///
/// Runs in `O(|a.chunks| + |b.chunks|)` with zero chunk data reads.
pub fn diff_chunk_maps(a: &TieredVolumeManifest, b: &TieredVolumeManifest) -> BTreeSet<u32> {
    let mut changed = BTreeSet::new();
    let mut ia = a.chunks.iter().peekable();
    let mut ib = b.chunks.iter().peekable();
    while let (Some(&(&ka, la)), Some(&(&kb, lb))) = (ia.peek(), ib.peek()) {
        match ka.cmp(&kb) {
            std::cmp::Ordering::Less => {
                if la.hash != ZERO_CHUNK_HASH {
                    changed.insert(ka);
                }
                ia.next();
            }
            std::cmp::Ordering::Greater => {
                if lb.hash != ZERO_CHUNK_HASH {
                    changed.insert(kb);
                }
                ib.next();
            }
            std::cmp::Ordering::Equal => {
                if la.hash != lb.hash {
                    changed.insert(ka);
                }
                ia.next();
                ib.next();
            }
        }
    }
    for (&ka, la) in ia {
        if la.hash != ZERO_CHUNK_HASH {
            changed.insert(ka);
        }
    }
    for (&kb, lb) in ib {
        if lb.hash != ZERO_CHUNK_HASH {
            changed.insert(kb);
        }
    }
    changed
}

/// O(1) zero-I/O manifest fork cloning `base` under `new_vol_id` with a fresh canonical `version_id`.
pub fn fork_manifest(base: &TieredVolumeManifest, new_vol_id: &str) -> TieredVolumeManifest {
    let mut forked = TieredVolumeManifest {
        volume_id: new_vol_id.to_string(),
        version_id: VersionId::new(""),
        volume_size_bytes: base.volume_size_bytes,
        chunk_size: base.chunk_size,
        generation: 0,
        fence_token: FenceToken(1),
        clean_unmounted: base.clean_unmounted,
        chunks: base.chunks.clone(),
    };
    forked.finalize_version_id();
    forked
}

struct BinaryCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinaryCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_slice(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| KelsonError::Storage("tiered manifest decode offset overflow".into()))?;
        if end > self.buf.len() {
            return Err(KelsonError::Storage(format!(
                "unexpected EOF in tiered manifest (need {n} bytes, have {})",
                self.remaining()
            )));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_exact<const N: usize>(&mut self) -> Result<[u8; N]> {
        let s = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_exact::<1>()?[0])
    }

    fn read_u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.read_exact::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.read_exact::<8>()?))
    }
}

/// Content-addressed 64 KiB chunk store trait used by `kelson-ublkd`, zero-VM ext4 readers,
/// and cross-node VM checkpointing.
pub trait ChunkStore: Send + Sync {
    fn get_chunk(&self, loc: &ChunkLoc) -> Result<Arc<[u8; CHUNK_SIZE]>>;
    fn get_chunks_batch(&self, locs: &[ChunkLoc]) -> Result<Vec<Arc<[u8; CHUNK_SIZE]>>>;
    fn put_segment(&self, chunks: &[([u8; 32], Vec<u8>)]) -> Result<Vec<ChunkLoc>>;
    /// Optional dedup lookup: returns an existing `ChunkLoc` if `hash` is already live in remote store.
    fn lookup_known_loc(&self, hash: &[u8; 32]) -> Option<ChunkLoc>;
}

/// Configuration for [`TieredChunkStore`].
#[derive(Debug, Clone)]
pub struct TieredChunkStoreConfig {
    /// Bounded Tier-1 RAM LRU capacity in bytes (default: 512 MiB).
    pub ram_cache_bytes: usize,
    /// Optional Tier-2 local NVMe CAS root directory (stores chunks at `<dir>/c/{h[0..2]}/{h}`).
    pub nvme_cas_dir: Option<PathBuf>,
    /// Maximum Tier-2 NVMe CAS disk usage in bytes before LRU eviction (default: 16 GiB).
    pub max_nvme_bytes: u64,
    /// Split threshold for immutable segment PUTs (default: 16 MiB).
    pub max_segment_bytes: usize,
    /// Zstd compression level for individual 64 KiB chunks (default: 1).
    pub zstd_level: i32,
}

impl Default for TieredChunkStoreConfig {
    fn default() -> Self {
        Self {
            ram_cache_bytes: 512 * 1024 * 1024,
            nvme_cas_dir: None,
            max_nvme_bytes: 16 * 1024 * 1024 * 1024,
            max_segment_bytes: MAX_SEGMENT_PACK_BYTES,
            zstd_level: DEFAULT_ZSTD_LEVEL,
        }
    }
}

/// Summary returned by [`TieredChunkStore::put_segment_with_stats`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SegmentWriteStats {
    pub segments_written: usize,
    pub uploaded_bytes: u64,
    pub deduped_chunks: usize,
    pub packed_chunks: usize,
}

/// Observable cache and I/O counters for [`TieredChunkStore`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChunkStoreStats {
    pub zero_hits: u64,
    pub ram_hits: u64,
    pub nvme_hits: u64,
    pub remote_fetches: u64,
    pub singleflight_coalesced: u64,
    pub corrupt_evictions: u64,
    pub segments_written: u64,
    pub bytes_uploaded: u64,
    pub ram_entries: usize,
    pub ram_bytes: usize,
    pub nvme_entries: usize,
    pub nvme_bytes: u64,
}

#[derive(Default)]
struct ChunkRamLru {
    entries: HashMap<[u8; 32], (Arc<[u8; CHUNK_SIZE]>, u64)>,
    lru: BTreeMap<u64, [u8; 32]>,
    clock: u64,
    max_entries: usize,
}

impl ChunkRamLru {
    fn new(max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            lru: BTreeMap::new(),
            clock: 0,
            max_entries: max_bytes / CHUNK_SIZE,
        }
    }

    fn next_stamp(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    fn get(&mut self, hash: &[u8; 32]) -> Option<Arc<[u8; CHUNK_SIZE]>> {
        let (arc, old_stamp) = {
            let (a, s) = self.entries.get(hash)?;
            (Arc::clone(a), *s)
        };
        self.lru.remove(&old_stamp);
        let new_stamp = self.next_stamp();
        if let Some((_, stamp)) = self.entries.get_mut(hash) {
            *stamp = new_stamp;
        }
        self.lru.insert(new_stamp, *hash);
        Some(arc)
    }

    fn insert(&mut self, hash: [u8; 32], chunk: Arc<[u8; CHUNK_SIZE]>) {
        if self.max_entries == 0 {
            return;
        }
        if let Some((_, old_stamp)) = self.entries.remove(&hash) {
            self.lru.remove(&old_stamp);
        }
        while self.entries.len() >= self.max_entries {
            let Some((_, evict_hash)) = self.lru.pop_first() else {
                break;
            };
            self.entries.remove(&evict_hash);
        }
        let stamp = self.next_stamp();
        self.lru.insert(stamp, hash);
        self.entries.insert(hash, (chunk, stamp));
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.lru.clear();
    }
}

#[derive(Default)]
struct NvmeCasIndex {
    entries: HashMap<[u8; 32], u64>,
    lru: BTreeMap<u64, [u8; 32]>,
    clock: u64,
    used_bytes: u64,
    max_bytes: u64,
}

impl NvmeCasIndex {
    fn new(max_bytes: u64) -> Self {
        Self {
            entries: HashMap::new(),
            lru: BTreeMap::new(),
            clock: 0,
            used_bytes: 0,
            max_bytes,
        }
    }

    fn next_stamp(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    fn touch(&mut self, hash: &[u8; 32]) {
        let Some(&old_stamp) = self.entries.get(hash) else {
            return;
        };
        self.lru.remove(&old_stamp);
        let new_stamp = self.next_stamp();
        self.entries.insert(*hash, new_stamp);
        self.lru.insert(new_stamp, *hash);
    }

    fn remove(&mut self, hash: &[u8; 32]) {
        if let Some(old_stamp) = self.entries.remove(hash) {
            self.lru.remove(&old_stamp);
            self.used_bytes = self.used_bytes.saturating_sub(CHUNK_SIZE as u64);
        }
    }

    fn record_and_evict(&mut self, base_dir: &Path, hash: [u8; 32]) {
        if let Some(old_stamp) = self.entries.remove(&hash) {
            self.lru.remove(&old_stamp);
            self.used_bytes = self.used_bytes.saturating_sub(CHUNK_SIZE as u64);
        }
        let stamp = self.next_stamp();
        self.entries.insert(hash, stamp);
        self.lru.insert(stamp, hash);
        self.used_bytes = self.used_bytes.saturating_add(CHUNK_SIZE as u64);

        while self.used_bytes > self.max_bytes {
            let Some((_, evict_hash)) = self.lru.pop_first() else {
                break;
            };
            if self.entries.remove(&evict_hash).is_some() {
                self.used_bytes = self.used_bytes.saturating_sub(CHUNK_SIZE as u64);
                let _ = fs::remove_file(nvme_chunk_path(base_dir, &evict_hash));
            }
        }
    }
}

fn nvme_chunk_path(base_dir: &Path, hash: &[u8; 32]) -> PathBuf {
    let hex = hex_encode(hash);
    base_dir.join("c").join(&hex[0..2]).join(&hex)
}

#[derive(Clone)]
enum InflightOutcome {
    Ok(Arc<[u8; CHUNK_SIZE]>),
    Err(String),
    Checksum {
        id: String,
        expected: String,
        actual: String,
    },
    NotFound(String),
}

impl InflightOutcome {
    fn from_result(res: Result<Arc<[u8; CHUNK_SIZE]>>) -> Self {
        match res {
            Ok(arc) => Self::Ok(arc),
            Err(KelsonError::ChecksumMismatch {
                id,
                expected,
                actual,
            }) => Self::Checksum {
                id,
                expected,
                actual,
            },
            Err(KelsonError::NotFound(msg)) => Self::NotFound(msg),
            Err(other) => Self::Err(other.to_string()),
        }
    }

    fn into_result(self) -> Result<Arc<[u8; CHUNK_SIZE]>> {
        match self {
            Self::Ok(arc) => Ok(arc),
            Self::Checksum {
                id,
                expected,
                actual,
            } => Err(KelsonError::ChecksumMismatch {
                id,
                expected,
                actual,
            }),
            Self::NotFound(msg) => Err(KelsonError::NotFound(msg)),
            Self::Err(msg) => Err(KelsonError::Storage(msg)),
        }
    }
}

struct InflightSlot {
    outcome: Mutex<Option<InflightOutcome>>,
    cvar: Condvar,
}

impl InflightSlot {
    fn new() -> Self {
        Self {
            outcome: Mutex::new(None),
            cvar: Condvar::new(),
        }
    }

    fn complete(&self, outcome: InflightOutcome) {
        if let Ok(mut guard) = self.outcome.lock() {
            *guard = Some(outcome);
            self.cvar.notify_all();
        }
    }

    fn wait(&self) -> Result<Arc<[u8; CHUNK_SIZE]>> {
        let mut guard = self
            .outcome
            .lock()
            .map_err(|_| KelsonError::Internal("singleflight mutex poisoned".into()))?;
        while guard.is_none() {
            guard = self
                .cvar
                .wait(guard)
                .map_err(|_| KelsonError::Internal("singleflight condvar poisoned".into()))?;
        }
        guard
            .clone()
            .expect("singleflight outcome checked Some")
            .into_result()
    }
}

/// Drop guard guaranteeing a singleflight entry is always removed & waiters woken even on panic.
struct InflightLeaderGuard<'a> {
    inflight: &'a Mutex<HashMap<[u8; 32], Arc<InflightSlot>>>,
    hash: [u8; 32],
    slot: Arc<InflightSlot>,
    completed: bool,
}

impl InflightLeaderGuard<'_> {
    fn finish(mut self, outcome: InflightOutcome) {
        if let Ok(mut map) = self.inflight.lock() {
            map.remove(&self.hash);
        }
        self.slot.complete(outcome);
        self.completed = true;
    }
}

impl Drop for InflightLeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            if let Ok(mut map) = self.inflight.lock() {
                map.remove(&self.hash);
            }
            self.slot.complete(InflightOutcome::Err(
                "singleflight leader aborted unexpectedly".into(),
            ));
        }
    }
}

fn decompress_chunk_exact(
    compressed: &[u8],
    expected_hash: &[u8; 32],
    id: &str,
) -> Result<Arc<[u8; CHUNK_SIZE]>> {
    let decoder = zstd::stream::read::Decoder::new(Cursor::new(compressed)).map_err(|e| {
        KelsonError::Storage(format!("zstd chunk decoder init failed for {id}: {e}"))
    })?;
    let mut raw = Vec::with_capacity(CHUNK_SIZE);
    let mut limited = decoder.take((CHUNK_SIZE + 1) as u64);
    limited
        .read_to_end(&mut raw)
        .map_err(|e| KelsonError::Storage(format!("zstd chunk decode failed for {id}: {e}")))?;
    if raw.len() != CHUNK_SIZE {
        return Err(KelsonError::Storage(format!(
            "decompressed chunk {id} length {} != {CHUNK_SIZE}",
            raw.len()
        )));
    }
    let actual = *blake3::hash(&raw).as_bytes();
    if actual != *expected_hash {
        return Err(KelsonError::ChecksumMismatch {
            id: id.to_string(),
            expected: hex_encode(expected_hash),
            actual: hex_encode(&actual),
        });
    }
    let boxed: Box<[u8; CHUNK_SIZE]> = raw
        .into_boxed_slice()
        .try_into()
        .map_err(|_| KelsonError::Internal("chunk length mismatch after check".into()))?;
    Ok(Arc::from(boxed))
}

static NVME_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static TIERED_STORE_INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Three-tier content-addressed 64 KiB chunk store:
/// 1. **Tier-1 RAM LRU** (`Arc<[u8; 65_536]>` shared across all VM slots / threads).
/// 2. **Tier-2 Local NVMe CAS** (`nvme_cas/c/{h[0..2]}/{h}` with BLAKE3 verification & LRU eviction).
/// 3. **Tier-3 Remote `ObjectStore`** range-GET (`seg/{seg_hex}`) with singleflight deduplication.
pub struct TieredChunkStore {
    object_store: Arc<dyn ObjectStore>,
    config: TieredChunkStoreConfig,
    ram: Mutex<ChunkRamLru>,
    nvme: Mutex<NvmeCasIndex>,
    inflight: Mutex<HashMap<[u8; 32], Arc<InflightSlot>>>,
    /// Maps chunk BLAKE3 -> `(ChunkLoc, verified)`, where `verified == true` means this store
    /// wrote or BLAKE3-verified the exact chunk range in `object_store`.
    known_locs: RwLock<HashMap<[u8; 32], (ChunkLoc, bool)>>,
    instance_id: u64,
    zero_hits: AtomicU64,
    ram_hits: AtomicU64,
    nvme_hits: AtomicU64,
    remote_fetches: AtomicU64,
    singleflight_coalesced: AtomicU64,
    corrupt_evictions: AtomicU64,
    segments_written: AtomicU64,
    bytes_uploaded: AtomicU64,
}

impl std::fmt::Debug for TieredChunkStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TieredChunkStore")
            .field("config", &self.config)
            .finish()
    }
}

impl TieredChunkStore {
    /// Returns a globally shared zeroed 64 KiB chunk `Arc`.
    pub fn zero_chunk() -> Arc<[u8; CHUNK_SIZE]> {
        static ZERO: OnceLock<Arc<[u8; CHUNK_SIZE]>> = OnceLock::new();
        Arc::clone(ZERO.get_or_init(|| Arc::from(Box::new([0u8; CHUNK_SIZE]))))
    }

    pub fn new(object_store: Arc<dyn ObjectStore>, config: TieredChunkStoreConfig) -> Result<Self> {
        let instance_id = TIERED_STORE_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
        let my_pid_prefix = format!(".tmp-{}-", std::process::id());
        let mut nvme_index = NvmeCasIndex::new(config.max_nvme_bytes);
        if let Some(ref dir) = config.nvme_cas_dir {
            let cas_root = dir.join("c");
            fs::create_dir_all(&cas_root)?;
            // Scan existing CAS buckets (2-hex-char fanout) to rebuild LRU index & clean stray temps
            // from prior processes (never unlinking active temps belonging to our live process).
            let mut existing = Vec::new();
            for bucket_entry in fs::read_dir(&cas_root)? {
                let bucket_entry = bucket_entry?;
                if !bucket_entry.file_type()?.is_dir() {
                    continue;
                }
                for file_entry in fs::read_dir(bucket_entry.path())? {
                    let file_entry = file_entry?;
                    let name = file_entry.file_name().to_string_lossy().to_string();
                    let path = file_entry.path();
                    if name.starts_with(".tmp-") {
                        if !name.starts_with(&my_pid_prefix) {
                            let _ = fs::remove_file(&path);
                        }
                        continue;
                    }
                    if file_entry.file_type()?.is_file()
                        && let Ok(hash) = hex_decode_32(&name)
                    {
                        let mtime = file_entry.metadata().ok().and_then(|m| m.modified().ok());
                        existing.push((mtime, hash));
                    }
                }
            }
            existing.sort_by_key(|(m, _)| *m);
            for (_, hash) in existing {
                nvme_index.record_and_evict(dir, hash);
            }
        }
        Ok(Self {
            object_store,
            ram: Mutex::new(ChunkRamLru::new(config.ram_cache_bytes)),
            nvme: Mutex::new(nvme_index),
            config,
            inflight: Mutex::new(HashMap::new()),
            known_locs: RwLock::new(HashMap::new()),
            instance_id,
            zero_hits: AtomicU64::new(0),
            ram_hits: AtomicU64::new(0),
            nvme_hits: AtomicU64::new(0),
            remote_fetches: AtomicU64::new(0),
            singleflight_coalesced: AtomicU64::new(0),
            corrupt_evictions: AtomicU64::new(0),
            segments_written: AtomicU64::new(0),
            bytes_uploaded: AtomicU64::new(0),
        })
    }

    pub fn in_memory(object_store: Arc<dyn ObjectStore>, ram_cache_bytes: usize) -> Result<Self> {
        Self::new(
            object_store,
            TieredChunkStoreConfig {
                ram_cache_bytes,
                nvme_cas_dir: None,
                ..TieredChunkStoreConfig::default()
            },
        )
    }

    pub fn object_store(&self) -> &Arc<dyn ObjectStore> {
        &self.object_store
    }

    pub fn config(&self) -> &TieredChunkStoreConfig {
        &self.config
    }

    /// Seeds the live dedup index from an existing manifest's `ChunkLoc` entries.
    ///
    /// Seeded entries are marked unverified until their backing segment and chunk range are
    /// verified against `self.object_store`, preventing cross-volume dedup poisoning or dangling
    /// pointers to GC'd segments.
    pub fn register_known_locs(&self, manifest: &TieredVolumeManifest) {
        if let Ok(mut known) = self.known_locs.write() {
            for &loc in manifest.chunks.values() {
                if known.len() >= MAX_KNOWN_LOCS_ENTRIES {
                    break;
                }
                known.entry(loc.hash).or_insert((loc, false));
            }
        }
    }

    /// Clears the in-memory Tier-1 RAM LRU (NVMe CAS and backing `ObjectStore` are untouched).
    pub fn clear_ram_cache(&self) {
        if let Ok(mut ram) = self.ram.lock() {
            ram.clear();
        }
    }

    pub fn stats(&self) -> ChunkStoreStats {
        let ram_entries = self.ram.lock().map(|r| r.entries.len()).unwrap_or(0);
        let (nvme_entries, nvme_bytes) = self
            .nvme
            .lock()
            .map(|n| (n.entries.len(), n.used_bytes))
            .unwrap_or((0, 0));
        ChunkStoreStats {
            zero_hits: self.zero_hits.load(Ordering::Relaxed),
            ram_hits: self.ram_hits.load(Ordering::Relaxed),
            nvme_hits: self.nvme_hits.load(Ordering::Relaxed),
            remote_fetches: self.remote_fetches.load(Ordering::Relaxed),
            singleflight_coalesced: self.singleflight_coalesced.load(Ordering::Relaxed),
            corrupt_evictions: self.corrupt_evictions.load(Ordering::Relaxed),
            segments_written: self.segments_written.load(Ordering::Relaxed),
            bytes_uploaded: self.bytes_uploaded.load(Ordering::Relaxed),
            ram_entries,
            ram_bytes: ram_entries.saturating_mul(CHUNK_SIZE),
            nvme_entries,
            nvme_bytes,
        }
    }

    /// Non-blocking Tier-1 RAM LRU probe (also fast-paths [`ZERO_CHUNK_HASH`]).
    pub fn try_get_ram(&self, hash: &[u8; 32]) -> Option<Arc<[u8; CHUNK_SIZE]>> {
        if *hash == ZERO_CHUNK_HASH {
            self.zero_hits.fetch_add(1, Ordering::Relaxed);
            return Some(Self::zero_chunk());
        }
        if let Ok(mut ram) = self.ram.lock()
            && let Some(hit) = ram.get(hash)
        {
            self.ram_hits.fetch_add(1, Ordering::Relaxed);
            return Some(hit);
        }
        None
    }

    /// Fast local Tier-1 (RAM) -> Tier-2 (NVMe CAS) lookup without issuing remote network I/O.
    /// Returns `None` on a cold miss so async callers (e.g. `kelson-ublkd`) can drop locks before
    /// awaiting a remote `get_range`.
    pub fn try_get_local(&self, loc: &ChunkLoc) -> Option<Arc<[u8; CHUNK_SIZE]>> {
        if let Some(hit) = self.try_get_ram(&loc.hash) {
            return Some(hit);
        }
        if let Some(hit) = self.read_nvme(&loc.hash) {
            self.nvme_hits.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut ram) = self.ram.lock() {
                ram.insert(loc.hash, Arc::clone(&hit));
            }
            return Some(hit);
        }
        None
    }

    fn read_nvme(&self, hash: &[u8; 32]) -> Option<Arc<[u8; CHUNK_SIZE]>> {
        let dir = self.config.nvme_cas_dir.as_ref()?;
        let path = nvme_chunk_path(dir, hash);
        let raw = fs::read(&path).ok()?;
        if raw.len() != CHUNK_SIZE || blake3::hash(&raw).as_bytes() != hash {
            // Re-verify under `nvme.lock()` before unlinking so we cannot delete a freshly
            // renamed valid chunk written concurrently by `write_nvme`.
            if let Ok(mut nvme) = self.nvme.lock() {
                if let Ok(recheck) = fs::read(&path)
                    && recheck.len() == CHUNK_SIZE
                    && blake3::hash(&recheck).as_bytes() == hash
                {
                    nvme.touch(hash);
                    let boxed: Box<[u8; CHUNK_SIZE]> =
                        recheck.into_boxed_slice().try_into().ok()?;
                    return Some(Arc::from(boxed));
                }
                tracing::warn!(
                    hash = %hex_encode(hash),
                    path = %path.display(),
                    "evicting corrupted NVMe CAS chunk"
                );
                let _ = fs::remove_file(&path);
                nvme.remove(hash);
            }
            self.corrupt_evictions.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if let Ok(mut nvme) = self.nvme.lock() {
            nvme.touch(hash);
        }
        let boxed: Box<[u8; CHUNK_SIZE]> = raw.into_boxed_slice().try_into().ok()?;
        Some(Arc::from(boxed))
    }

    fn write_nvme(&self, hash: [u8; 32], chunk: &[u8; CHUNK_SIZE]) {
        let Some(ref dir) = self.config.nvme_cas_dir else {
            return;
        };
        if self.config.max_nvme_bytes < CHUNK_SIZE as u64 {
            return;
        }
        let target = nvme_chunk_path(dir, &hash);
        let Some(parent) = target.parent() else {
            return;
        };
        if fs::create_dir_all(parent).is_err() {
            return;
        }
        let seq = NVME_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp = parent.join(format!(".tmp-{pid}-{}-{seq}", self.instance_id));
        let write_ok = (|| -> std::io::Result<()> {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            f.write_all(chunk)?;
            Ok(())
        })();
        if write_ok.is_err() {
            let _ = fs::remove_file(&tmp);
            return;
        }
        if let Ok(mut nvme) = self.nvme.lock() {
            if fs::rename(&tmp, &target).is_ok() {
                nvme.record_and_evict(dir, hash);
            } else {
                let _ = fs::remove_file(&tmp);
            }
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }

    fn record_known_loc(&self, loc: ChunkLoc) {
        if let Ok(mut known) = self.known_locs.write() {
            if known.len() >= MAX_KNOWN_LOCS_ENTRIES && !known.contains_key(&loc.hash) {
                known.clear();
            }
            known.insert(loc.hash, (loc, true));
        }
    }

    fn evict_known_loc_hash(&self, hash: &[u8; 32]) {
        if let Ok(mut known) = self.known_locs.write() {
            known.remove(hash);
        }
    }

    fn evict_known_locs_for_segment(&self, seg_id: &[u8; 32]) {
        if let Ok(mut known) = self.known_locs.write() {
            known.retain(|_, (loc, _)| &loc.seg_id != seg_id);
        }
    }

    fn fetch_remote_singleflight(&self, loc: &ChunkLoc) -> Result<Arc<[u8; CHUNK_SIZE]>> {
        let (is_leader, slot) = {
            let mut map = self
                .inflight
                .lock()
                .map_err(|_| KelsonError::Internal("singleflight map poisoned".into()))?;
            if let Some(existing) = map.get(&loc.hash) {
                self.singleflight_coalesced.fetch_add(1, Ordering::Relaxed);
                (false, Arc::clone(existing))
            } else {
                let s = Arc::new(InflightSlot::new());
                map.insert(loc.hash, Arc::clone(&s));
                (true, s)
            }
        };

        if !is_leader {
            return slot.wait();
        }

        let guard = InflightLeaderGuard {
            inflight: &self.inflight,
            hash: loc.hash,
            slot,
            completed: false,
        };

        // Re-check RAM after acquiring leadership in case an earlier flight just populated it.
        if let Some(hit) = self.try_get_ram(&loc.hash) {
            guard.finish(InflightOutcome::Ok(Arc::clone(&hit)));
            return Ok(hit);
        }

        let res = self.fetch_remote_uncached(loc);
        match res {
            Ok(arc) => {
                self.write_nvme(loc.hash, &arc);
                if let Ok(mut ram) = self.ram.lock() {
                    ram.insert(loc.hash, Arc::clone(&arc));
                }
                self.record_known_loc(*loc);
                guard.finish(InflightOutcome::Ok(Arc::clone(&arc)));
                Ok(arc)
            }
            Err(err) => {
                let outcome = InflightOutcome::from_result(Err(err));
                let ret = outcome.clone().into_result();
                guard.finish(outcome);
                ret
            }
        }
    }

    fn fetch_remote_uncached(&self, loc: &ChunkLoc) -> Result<Arc<[u8; CHUNK_SIZE]>> {
        self.remote_fetches.fetch_add(1, Ordering::Relaxed);
        let key = loc.seg_key();
        let compressed = match self.object_store.get_range(&key, loc.byte_range()) {
            Ok(c) => c,
            Err(e @ KelsonError::NotFound(_)) => {
                self.evict_known_locs_for_segment(&loc.seg_id);
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        let res = decompress_chunk_exact(&compressed, &loc.hash, &format!("{key}@{}", loc.offset));
        if res.is_err() {
            self.evict_known_loc_hash(&loc.hash);
        }
        res
    }

    fn lookup_verified_known_loc(
        &self,
        hash: &[u8; 32],
        seg_exists_cache: &mut HashMap<[u8; 32], bool>,
    ) -> Option<ChunkLoc> {
        let (loc, verified) = self
            .known_locs
            .read()
            .ok()
            .and_then(|map| map.get(hash).copied())?;
        let seg_exists = *seg_exists_cache
            .entry(loc.seg_id)
            .or_insert_with(|| self.object_store.exists(&loc.seg_key()).unwrap_or(false));
        if !seg_exists {
            self.evict_known_locs_for_segment(&loc.seg_id);
            return None;
        }
        if verified {
            return Some(loc);
        }
        // Unverified entry from `register_known_locs`: prove the remote segment range actually
        // decodes to `hash` before trusting it for dedup, then promote to verified.
        match self.fetch_remote_uncached(&loc) {
            Ok(_) => {
                self.record_known_loc(loc);
                Some(loc)
            }
            Err(_) => {
                self.evict_known_loc_hash(hash);
                None
            }
        }
    }

    /// Packs dirty uncompressed 64 KiB chunks into one or more immutable range-indexed segments
    /// (`seg/{seg_blake3}`, split at `config.max_segment_bytes`), returning both per-chunk
    /// [`ChunkLoc`]s and upload statistics.
    ///
    /// Simultaneously populates Tier-2 NVMe CAS, Tier-1 RAM LRU, and the live dedup index.
    pub fn put_segment_with_stats(
        &self,
        chunks: &[([u8; 32], Vec<u8>)],
    ) -> Result<(Vec<ChunkLoc>, SegmentWriteStats)> {
        if chunks.is_empty() {
            return Ok((Vec::new(), SegmentWriteStats::default()));
        }

        let mut stats = SegmentWriteStats::default();
        let mut resolved: HashMap<[u8; 32], ChunkLoc> = HashMap::with_capacity(chunks.len());
        let mut to_pack: Vec<([u8; 32], &[u8])> = Vec::new();
        let mut seen_pack: HashMap<[u8; 32], ()> = HashMap::new();
        let mut seg_exists_cache: HashMap<[u8; 32], bool> = HashMap::new();

        for (idx, (hash, raw)) in chunks.iter().enumerate() {
            if raw.len() != CHUNK_SIZE {
                return Err(KelsonError::InvalidArgument(format!(
                    "chunk {idx} length {} != CHUNK_SIZE ({CHUNK_SIZE})",
                    raw.len()
                )));
            }
            let actual = *blake3::hash(raw).as_bytes();
            if actual != *hash {
                return Err(KelsonError::ChecksumMismatch {
                    id: format!("put_segment[{idx}]"),
                    expected: hex_encode(hash),
                    actual: hex_encode(&actual),
                });
            }
            if let Some(existing) = self.lookup_verified_known_loc(hash, &mut seg_exists_cache) {
                resolved.insert(*hash, existing);
                stats.deduped_chunks += 1;
                // Keep local tiers warm for deduped chunks too.
                if let Ok(arr) = <&[u8; CHUNK_SIZE]>::try_from(raw.as_slice()) {
                    let arc: Arc<[u8; CHUNK_SIZE]> = Arc::from(Box::new(*arr));
                    self.write_nvme(*hash, &arc);
                    if let Ok(mut ram) = self.ram.lock() {
                        ram.insert(*hash, arc);
                    }
                }
                continue;
            }
            if seen_pack.insert(*hash, ()).is_none() {
                to_pack.push((*hash, raw.as_slice()));
            } else {
                stats.deduped_chunks += 1;
            }
        }

        if !to_pack.is_empty() {
            type CompressedChunk<'a> = ([u8; 32], &'a [u8], Vec<u8>);
            let zstd_level = self.config.zstd_level;
            let max_workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(2)
                .clamp(1, 8);
            let max_seg = self.config.max_segment_bytes.max(1);
            let mut seg_buf = Vec::new();
            let mut pending: Vec<([u8; 32], &[u8], u32, u32)> = Vec::new();

            let flush_segment = |seg_buf: &mut Vec<u8>,
                                 pending: &mut Vec<([u8; 32], &[u8], u32, u32)>,
                                 resolved: &mut HashMap<[u8; 32], ChunkLoc>,
                                 stats: &mut SegmentWriteStats|
             -> Result<()> {
                if pending.is_empty() {
                    return Ok(());
                }
                let seg_id = *blake3::hash(seg_buf).as_bytes();
                let seg_key = format!("seg/{}", hex_encode(&seg_id));
                let seg_len = seg_buf.len() as u64;
                let data = std::mem::take(seg_buf);
                match self.object_store.put_if_absent(&seg_key, data) {
                    Ok(_) => {
                        stats.segments_written += 1;
                        stats.uploaded_bytes = stats.uploaded_bytes.saturating_add(seg_len);
                        self.segments_written.fetch_add(1, Ordering::Relaxed);
                        self.bytes_uploaded.fetch_add(seg_len, Ordering::Relaxed);
                    }
                    Err(KelsonError::AlreadyExists(_)) => {
                        // Content-addressed immutable segment already exists in remote store.
                    }
                    Err(e) => return Err(e),
                }
                for (hash, raw, offset, len) in pending.drain(..) {
                    let loc = ChunkLoc {
                        hash,
                        seg_id,
                        offset,
                        len,
                    };
                    resolved.insert(hash, loc);
                    self.record_known_loc(loc);
                    stats.packed_chunks += 1;
                    if let Ok(arr) = <&[u8; CHUNK_SIZE]>::try_from(raw) {
                        let arc: Arc<[u8; CHUNK_SIZE]> = Arc::from(Box::new(*arr));
                        self.write_nvme(hash, &arc);
                        if let Ok(mut ram) = self.ram.lock() {
                            ram.insert(hash, arc);
                        }
                    }
                }
                Ok(())
            };

            // Compress and feed `seg_buf` in bounded sub-batches so `compressed_items` RAM stays
            // O(MAX_COMPRESS_BATCH_CHUNKS * CHUNK_SIZE) even for large inputs while still packing
            // segments strictly up to `max_seg`.
            for compress_batch in to_pack.chunks(MAX_COMPRESS_BATCH_CHUNKS) {
                let compressed_items: Vec<CompressedChunk<'_>> = if compress_batch.len() >= 4 {
                    let workers = max_workers.min(compress_batch.len());
                    let chunk_per_worker = compress_batch.len().div_ceil(workers);
                    let mut results: Vec<Result<Vec<CompressedChunk<'_>>>> =
                        Vec::with_capacity(workers);
                    std::thread::scope(|s| {
                        let mut handles = Vec::with_capacity(workers);
                        for slice in compress_batch.chunks(chunk_per_worker) {
                            handles.push(s.spawn(move || {
                                let mut part = Vec::with_capacity(slice.len());
                                for &(hash, raw) in slice {
                                    let comp =
                                        zstd::stream::encode_all(Cursor::new(raw), zstd_level)
                                            .map_err(|e| {
                                                KelsonError::Storage(format!(
                                                    "zstd chunk compress failed: {e}"
                                                ))
                                            })?;
                                    part.push((hash, raw, comp));
                                }
                                Ok::<_, KelsonError>(part)
                            }));
                        }
                        for h in handles {
                            match h.join() {
                                Ok(part_res) => results.push(part_res),
                                Err(_) => results.push(Err(KelsonError::Internal(
                                    "parallel zstd worker panicked".into(),
                                ))),
                            }
                        }
                    });
                    let mut merged = Vec::with_capacity(compress_batch.len());
                    for r in results {
                        merged.extend(r?);
                    }
                    merged
                } else {
                    let mut merged = Vec::with_capacity(compress_batch.len());
                    for &(hash, raw) in compress_batch {
                        let comp = zstd::stream::encode_all(Cursor::new(raw), zstd_level).map_err(
                            |e| KelsonError::Storage(format!("zstd chunk compress failed: {e}")),
                        )?;
                        merged.push((hash, raw, comp));
                    }
                    merged
                };

                for (hash, raw, comp) in compressed_items {
                    if !seg_buf.is_empty() && seg_buf.len().saturating_add(comp.len()) > max_seg {
                        flush_segment(&mut seg_buf, &mut pending, &mut resolved, &mut stats)?;
                    }
                    let offset = u32::try_from(seg_buf.len()).map_err(|_| {
                        KelsonError::InvalidArgument("segment offset exceeds u32::MAX".into())
                    })?;
                    let len = u32::try_from(comp.len()).map_err(|_| {
                        KelsonError::InvalidArgument("compressed chunk exceeds u32::MAX".into())
                    })?;
                    seg_buf.extend_from_slice(&comp);
                    pending.push((hash, raw, offset, len));
                }
            }
            flush_segment(&mut seg_buf, &mut pending, &mut resolved, &mut stats)?;
        }

        let mut locs = Vec::with_capacity(chunks.len());
        for (hash, _) in chunks {
            let loc = resolved.get(hash).copied().ok_or_else(|| {
                KelsonError::Internal(format!("missing ChunkLoc for {}", hex_encode(hash)))
            })?;
            locs.push(loc);
        }
        Ok((locs, stats))
    }
}

impl ChunkStore for TieredChunkStore {
    fn get_chunk(&self, loc: &ChunkLoc) -> Result<Arc<[u8; CHUNK_SIZE]>> {
        if let Some(hit) = self.try_get_local(loc) {
            return Ok(hit);
        }
        self.fetch_remote_singleflight(loc)
    }

    fn get_chunks_batch(&self, locs: &[ChunkLoc]) -> Result<Vec<Arc<[u8; CHUNK_SIZE]>>> {
        if locs.is_empty() {
            return Ok(Vec::new());
        }
        let mut results: Vec<Option<Arc<[u8; CHUNK_SIZE]>>> = vec![None; locs.len()];
        // Map unique missing hash -> (first ChunkLoc, list of output indices).
        let mut missing_by_hash: HashMap<[u8; 32], (ChunkLoc, Vec<usize>)> = HashMap::new();

        for (idx, loc) in locs.iter().enumerate() {
            if let Some(hit) = self.try_get_local(loc) {
                results[idx] = Some(hit);
            } else {
                missing_by_hash
                    .entry(loc.hash)
                    .and_modify(|(_, idxs)| idxs.push(idx))
                    .or_insert_with(|| (*loc, vec![idx]));
            }
        }

        if !missing_by_hash.is_empty() {
            type BatchMiss = (ChunkLoc, Vec<usize>);
            type BatchFetched = (Arc<[u8; CHUNK_SIZE]>, Vec<usize>);

            // Group unique misses by segment to use coalesced `get_ranges`.
            let mut by_seg: BTreeMap<[u8; 32], Vec<BatchMiss>> = BTreeMap::new();
            for (_, entry) in missing_by_hash {
                by_seg.entry(entry.0.seg_id).or_default().push(entry);
            }

            let seg_groups: Vec<([u8; 32], Vec<BatchMiss>)> = by_seg.into_iter().collect();

            let fetch_group = |entries: &[BatchMiss]| -> Result<Vec<BatchFetched>> {
                if entries.len() == 1 {
                    let (loc, idxs) = &entries[0];
                    let arc = self.fetch_remote_singleflight(loc)?;
                    return Ok(vec![(arc, idxs.clone())]);
                }
                let seg_key = entries[0].0.seg_key();
                let ranges: Vec<Range<u64>> = entries.iter().map(|(l, _)| l.byte_range()).collect();
                self.remote_fetches.fetch_add(1, Ordering::Relaxed);
                let slices = self.object_store.get_ranges(&seg_key, &ranges)?;
                if slices.len() != entries.len() {
                    return Err(KelsonError::Storage(format!(
                        "get_ranges({seg_key}) returned {} slices, expected {}",
                        slices.len(),
                        entries.len()
                    )));
                }
                let mut out = Vec::with_capacity(entries.len());
                for ((loc, idxs), compressed) in entries.iter().zip(slices) {
                    let arc = decompress_chunk_exact(
                        &compressed,
                        &loc.hash,
                        &format!("{seg_key}@{}", loc.offset),
                    )?;
                    self.write_nvme(loc.hash, &arc);
                    if let Ok(mut ram) = self.ram.lock() {
                        ram.insert(loc.hash, Arc::clone(&arc));
                    }
                    self.record_known_loc(*loc);
                    out.push((arc, idxs.clone()));
                }
                Ok(out)
            };

            let fetched_groups: Vec<Result<Vec<BatchFetched>>> = if seg_groups.len() > 1 {
                let workers = seg_groups.len().min(8);
                let per_worker = seg_groups.len().div_ceil(workers);
                let mut all = Vec::with_capacity(seg_groups.len());
                std::thread::scope(|s| {
                    let mut handles = Vec::with_capacity(workers);
                    for slice in seg_groups.chunks(per_worker) {
                        handles.push(s.spawn(move || {
                            let mut local_out = Vec::with_capacity(slice.len());
                            for (_, entries) in slice {
                                local_out.push(fetch_group(entries));
                            }
                            local_out
                        }));
                    }
                    for h in handles {
                        match h.join() {
                            Ok(part) => all.extend(part),
                            Err(_) => all.push(Err(KelsonError::Internal(
                                "batch segment fetch thread panicked".into(),
                            ))),
                        }
                    }
                });
                all
            } else {
                seg_groups
                    .iter()
                    .map(|(_, entries)| fetch_group(entries))
                    .collect()
            };

            for group_res in fetched_groups {
                for (arc, idxs) in group_res? {
                    for i in idxs {
                        results[i] = Some(Arc::clone(&arc));
                    }
                }
            }
        }

        results
            .into_iter()
            .enumerate()
            .map(|(i, opt)| {
                opt.ok_or_else(|| KelsonError::Internal(format!("missing batch chunk result {i}")))
            })
            .collect()
    }

    fn put_segment(&self, chunks: &[([u8; 32], Vec<u8>)]) -> Result<Vec<ChunkLoc>> {
        let (locs, _) = self.put_segment_with_stats(chunks)?;
        Ok(locs)
    }

    fn lookup_known_loc(&self, hash: &[u8; 32]) -> Option<ChunkLoc> {
        let mut cache = HashMap::new();
        self.lookup_verified_known_loc(hash, &mut cache)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kelson_core::{InMemoryObjectStore, LocalFsObjectStore, ObjectMeta, StoreStats};
    use std::sync::Barrier;
    use std::time::Duration;

    fn make_chunk(seed: u8) -> ([u8; 32], Vec<u8>) {
        let mut data = vec![0u8; CHUNK_SIZE];
        for (i, b) in data.iter_mut().enumerate() {
            *b = seed.wrapping_add((i.wrapping_mul(31) >> 4) as u8);
        }
        let hash = *blake3::hash(&data).as_bytes();
        (hash, data)
    }

    #[test]
    fn zero_chunk_hash_matches_blake3_of_64kib_zeroes() {
        let expected = *blake3::hash(&[0u8; CHUNK_SIZE]).as_bytes();
        assert_eq!(
            ZERO_CHUNK_HASH, expected,
            "ZERO_CHUNK_HASH mismatch; expected: {:02x?}",
            expected
        );
    }

    #[test]
    fn tiered_manifest_binary_zstd_roundtrip_fork_diff_and_cas_head() {
        let store = InMemoryObjectStore::new();
        let mut m1 = TieredVolumeManifest::empty("vol-src", DEFAULT_SOURCE_VOLUME_BYTES);
        let seg_a = [0x11u8; 32];
        let seg_b = [0x22u8; 32];
        m1.chunks.insert(
            0,
            ChunkLoc {
                hash: [0xAA; 32],
                seg_id: seg_a,
                offset: 0,
                len: 1200,
            },
        );
        m1.chunks.insert(
            42,
            ChunkLoc {
                hash: [0xBB; 32],
                seg_id: seg_a,
                offset: 1200,
                len: 3400,
            },
        );
        m1.chunks.insert(
            999,
            ChunkLoc {
                hash: [0xCC; 32],
                seg_id: seg_b,
                offset: 0,
                len: 512,
            },
        );
        m1.finalize_version_id();

        let encoded = m1.to_compressed_bytes().unwrap();
        let decoded = TieredVolumeManifest::from_compressed_bytes(&encoded).unwrap();
        assert_eq!(decoded, m1);

        // Save & load manifest from ObjectStore.
        let saved_ver = m1.save_manifest(&store).unwrap();
        assert_eq!(saved_ver, m1.version_id);
        let loaded = TieredVolumeManifest::load_manifest(&store, &saved_ver).unwrap();
        assert_eq!(loaded, m1);

        // Initial CAS head with expected_fence = 0 succeeds.
        let h1 = cas_head(&store, "vol-src", FenceToken(0), &m1).unwrap();
        assert_eq!(h1.manifest_version, saved_ver);
        assert_eq!(h1.fence_token, FenceToken(1));

        // O(1) fork clones chunk map with fresh version_id and generation=0.
        let mut forked = fork_manifest(&m1, "vol-fork");
        assert_eq!(forked.volume_id, "vol-fork");
        assert_eq!(forked.chunks, m1.chunks);
        assert_ne!(forked.version_id, m1.version_id);
        assert!(diff_chunk_maps(&m1, &forked).is_empty());

        // Modify one chunk and remove another on forked -> exact diff.
        forked.chunks.insert(
            42,
            ChunkLoc {
                hash: [0xDD; 32],
                seg_id: seg_b,
                offset: 512,
                len: 900,
            },
        );
        forked.chunks.remove(&999);
        forked.chunks.insert(
            1000,
            ChunkLoc {
                hash: [0xEE; 32],
                seg_id: seg_b,
                offset: 1412,
                len: 700,
            },
        );
        forked.generation = 1;
        forked.fence_token = FenceToken(2);
        forked.finalize_version_id();
        let diff = diff_chunk_maps(&m1, &forked);
        assert_eq!(diff, BTreeSet::from([42, 999, 1000]));

        // Stale fence token must be rejected; matching fence advances head cleanly.
        assert!(matches!(
            cas_head(&store, "vol-src", FenceToken(0), &forked),
            Err(KelsonError::StaleFenceToken {
                expected: 1,
                actual: 0
            })
        ));
        let h2 = cas_head(&store, "vol-src", FenceToken(1), &forked).unwrap();
        assert_eq!(h2.generation, 1);
        assert_eq!(h2.fence_token, FenceToken(2));
        let (reloaded_head, _) = load_head(&store, "vol-src").unwrap();
        assert_eq!(reloaded_head.manifest_version, forked.version_id);
    }

    #[test]
    fn tiered_chunk_store_ram_nvme_range_get_segment_split_and_corruption_detection() {
        let tmp = tempfile::tempdir().unwrap();
        let obj_dir = tmp.path().join("objects");
        let nvme_dir = tmp.path().join("nvme_cas");
        let obj_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::open(&obj_dir).unwrap());

        // Small segment split threshold (40 KiB) so 6 incompressible chunks split across multiple segments.
        let chunk_store = TieredChunkStore::new(
            Arc::clone(&obj_store),
            TieredChunkStoreConfig {
                ram_cache_bytes: 16 * CHUNK_SIZE,
                nvme_cas_dir: Some(nvme_dir.clone()),
                max_nvme_bytes: 16 * CHUNK_SIZE as u64,
                max_segment_bytes: 40 * 1024,
                zstd_level: 1,
            },
        )
        .unwrap();

        let items: Vec<([u8; 32], Vec<u8>)> = (1..=6u8).map(make_chunk).collect();
        let (locs, write_stats) = chunk_store.put_segment_with_stats(&items).unwrap();
        assert_eq!(locs.len(), 6);
        assert!(write_stats.uploaded_bytes > 0);
        assert_eq!(write_stats.packed_chunks, 6);

        // 1. Hot RAM hit after write (zero remote GETs).
        obj_store.reset_stats();
        for (i, loc) in locs.iter().enumerate() {
            let got = chunk_store.get_chunk(loc).unwrap();
            assert_eq!(got.as_slice(), items[i].1.as_slice());
        }
        assert_eq!(obj_store.stats().gets, 0);
        assert_eq!(chunk_store.stats().ram_hits, 6);

        // 2. Evict RAM -> Tier-2 NVMe CAS hit (still zero remote GETs!).
        chunk_store.clear_ram_cache();
        for (i, loc) in locs.iter().enumerate() {
            let got = chunk_store.get_chunk(loc).unwrap();
            assert_eq!(got.as_slice(), items[i].1.as_slice());
        }
        assert_eq!(obj_store.stats().gets, 0);
        assert_eq!(chunk_store.stats().nvme_hits, 6);

        // 3. Corrupt NVMe CAS file for chunk 0 & clear RAM -> auto-evict + refetch via Tier-3 get_range!
        chunk_store.clear_ram_cache();
        let nvme_p0 = nvme_chunk_path(&nvme_dir, &locs[0].hash);
        fs::write(&nvme_p0, vec![0xFFu8; CHUNK_SIZE]).unwrap();
        let recovered = chunk_store.get_chunk(&locs[0]).unwrap();
        assert_eq!(recovered.as_slice(), items[0].1.as_slice());
        assert_eq!(chunk_store.stats().corrupt_evictions, 1);
        assert_eq!(obj_store.stats().gets, 1);

        // 4. Batch get_chunks_batch across cold store fetches exact chunks via get_ranges.
        let cold_store = TieredChunkStore::in_memory(Arc::clone(&obj_store), 0).unwrap();
        let batch = cold_store.get_chunks_batch(&locs).unwrap();
        for (i, got) in batch.iter().enumerate() {
            assert_eq!(got.as_slice(), items[i].1.as_slice());
        }

        // 5. Corrupt remote segment bytes -> BLAKE3 verification rejects with ChecksumMismatch!
        let seg_key = locs[0].seg_key();
        let (mut seg_bytes, _) = obj_store.get(&seg_key).unwrap();
        // Flip a byte inside chunk 0's compressed payload (or decompresses to wrong bytes / zstd err).
        // Replace the whole segment with a validly compressed *wrong* 64 KiB chunk at offset 0.
        let (_, wrong_chunk) = make_chunk(0xFE);
        let wrong_comp = zstd::stream::encode_all(Cursor::new(&wrong_chunk), 1).unwrap();
        if wrong_comp.len() <= locs[0].len as usize {
            seg_bytes[locs[0].offset as usize..locs[0].offset as usize + wrong_comp.len()]
                .copy_from_slice(&wrong_comp);
        }
        let mut forged_loc = locs[0];
        forged_loc.offset = 0;
        forged_loc.len = wrong_comp.len() as u32;
        obj_store.put(&seg_key, wrong_comp).unwrap();
        let err = cold_store.get_chunk(&forged_loc).unwrap_err();
        assert!(
            matches!(err, KelsonError::ChecksumMismatch { .. }),
            "expected ChecksumMismatch, got {err:?}"
        );
    }

    struct SlowRangeCountingStore {
        inner: InMemoryObjectStore,
        delay: Duration,
        range_calls: AtomicU64,
    }

    impl ObjectStore for SlowRangeCountingStore {
        fn put(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta> {
            self.inner.put(key, data)
        }
        fn get(&self, key: &str) -> Result<(Vec<u8>, ObjectMeta)> {
            self.inner.get(key)
        }
        fn get_range(&self, key: &str, range: Range<u64>) -> Result<Vec<u8>> {
            self.range_calls.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(self.delay);
            self.inner.get_range(key, range)
        }
        fn put_if_absent(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta> {
            self.inner.put_if_absent(key, data)
        }
        fn put_if_match(
            &self,
            key: &str,
            expected_etag: &str,
            data: Vec<u8>,
        ) -> Result<ObjectMeta> {
            self.inner.put_if_match(key, expected_etag, data)
        }
        fn delete(&self, key: &str) -> Result<bool> {
            self.inner.delete(key)
        }
        fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
            self.inner.list_prefix(prefix)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn stats(&self) -> StoreStats {
            self.inner.stats()
        }
        fn reset_stats(&self) {
            self.inner.reset_stats();
        }
    }

    #[test]
    fn tiered_chunk_store_singleflight_coalesces_concurrent_cold_misses() {
        let slow = Arc::new(SlowRangeCountingStore {
            inner: InMemoryObjectStore::new(),
            delay: Duration::from_millis(40),
            range_calls: AtomicU64::new(0),
        });
        let writer = TieredChunkStore::in_memory(slow.clone(), 4 * CHUNK_SIZE).unwrap();
        let (h, raw) = make_chunk(77);
        let locs = writer.put_segment(&[(h, raw.clone())]).unwrap();
        let loc = locs[0];

        // Fresh cold reader shared across 12 concurrent threads hitting the exact same chunk.
        let reader = Arc::new(TieredChunkStore::in_memory(slow.clone(), 4 * CHUNK_SIZE).unwrap());
        let threads = 12usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let r = Arc::clone(&reader);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                r.get_chunk(&loc).unwrap()
            }));
        }
        for handle in handles {
            let got = handle.join().unwrap();
            assert_eq!(got.as_slice(), raw.as_slice());
        }
        assert_eq!(
            slow.range_calls.load(Ordering::SeqCst),
            1,
            "12 concurrent cold misses must coalesce into exactly 1 remote get_range"
        );
        let st = reader.stats();
        assert_eq!(st.remote_fetches, 1);
        assert!(st.singleflight_coalesced >= 1);
    }

    #[test]
    fn cas_head_persisted_skips_redundant_manifest_put_and_enforces_fence() {
        let store = InMemoryObjectStore::new();
        let mut m1 = TieredVolumeManifest::empty("vol-cas-persisted", 16 * 1024 * 1024);
        m1.generation = 1;
        m1.fence_token = FenceToken(1);
        m1.finalize_version_id();

        let ver1 = m1.save_manifest(&store).unwrap();
        store.reset_stats();

        // cas_head_persisted must NOT re-PUT tm/{ver1}; only head GET + head put_if_absent.
        let h1 = TieredVolumeManifest::cas_head_persisted(
            &store,
            "vol-cas-persisted",
            FenceToken(0),
            &m1,
            ver1.clone(),
        )
        .unwrap();
        assert_eq!(h1.manifest_version, ver1);
        assert_eq!(h1.fence_token, FenceToken(1));
        assert_eq!(
            store.stats().puts,
            1,
            "expected only 1 PUT (head object), skipping redundant manifest PUT"
        );

        // Advance with a second persisted manifest and stale fence rejection.
        let mut m2 = m1.clone();
        m2.generation = 2;
        m2.fence_token = FenceToken(2);
        m2.finalize_version_id();
        let ver2 = m2.save_manifest(&store).unwrap();

        let stale = TieredVolumeManifest::cas_head_persisted(
            &store,
            "vol-cas-persisted",
            FenceToken(0),
            &m2,
            ver2.clone(),
        );
        assert!(matches!(stale, Err(KelsonError::StaleFenceToken { .. })));

        let mismatch = TieredVolumeManifest::cas_head_persisted(
            &store,
            "vol-cas-persisted",
            FenceToken(1),
            &m2,
            ver1.clone(),
        );
        assert!(matches!(mismatch, Err(KelsonError::InvalidArgument(_))));

        store.reset_stats();
        let h2 = TieredVolumeManifest::cas_head_persisted(
            &store,
            "vol-cas-persisted",
            FenceToken(1),
            &m2,
            ver2.clone(),
        )
        .unwrap();
        assert_eq!(h2.manifest_version, ver2);
        assert_eq!(h2.fence_token, FenceToken(2));
        assert_eq!(store.stats().puts, 1);
    }

    #[test]
    fn load_manifest_and_save_manifest_enforce_blake3_integrity() {
        let store = InMemoryObjectStore::new();
        let mut m = TieredVolumeManifest::empty("vol-int", 16 * 1024 * 1024);
        m.generation = 1;
        m.fence_token = FenceToken(1);
        m.finalize_version_id();
        let ver = m.save_manifest(&store).unwrap();

        // Tamper with stored payload while keeping embedded `version_id` identical!
        let mut tampered = m.clone();
        tampered.clean_unmounted = false;
        tampered.chunks.insert(
            0,
            ChunkLoc {
                hash: [0x99; 32],
                seg_id: [0x88; 32],
                offset: 0,
                len: 123,
            },
        );
        // save_manifest must reject stale/mismatched embedded version_id!
        assert!(matches!(
            tampered.save_manifest(&store),
            Err(KelsonError::ChecksumMismatch { .. })
        ));
        // Overwrite tm/{ver} directly in backing store with tampered bytes keeping version_id == ver.
        store
            .put(
                &TieredVolumeManifest::manifest_key(&ver),
                tampered.to_compressed_bytes().unwrap(),
            )
            .unwrap();
        // load_manifest must recompute BLAKE3 and reject tampered manifest!
        assert!(matches!(
            TieredVolumeManifest::load_manifest(&store, &ver),
            Err(KelsonError::ChecksumMismatch { .. })
        ));
    }

    #[test]
    fn cas_head_strictly_advances_fence_token_blocking_zombie_writers() {
        let store = InMemoryObjectStore::new();
        let m0 = TieredVolumeManifest::empty("vol-fence", 16 * 1024 * 1024);
        let h0 = cas_head(&store, "vol-fence", FenceToken(0), &m0).unwrap();
        assert_eq!(h0.fence_token, FenceToken(1));

        // Writer A commits with fence_token still set to 1 on the manifest itself:
        // cas_head MUST strictly advance the head's fence_token to 2!
        let mut m1 = m0.clone();
        m1.generation = 1;
        m1.fence_token = FenceToken(1);
        m1.finalize_version_id();
        let h1 = cas_head(&store, "vol-fence", FenceToken(1), &m1).unwrap();
        assert_eq!(
            h1.fence_token,
            FenceToken(2),
            "cas_head must advance fence_token strictly past cur.fence_token"
        );

        // Zombie Writer B retrying with expected_fence = 1 MUST be rejected with StaleFenceToken!
        let mut m_zombie = m0.clone();
        m_zombie.generation = 2;
        m_zombie.fence_token = FenceToken(1);
        m_zombie.finalize_version_id();
        assert!(matches!(
            cas_head(&store, "vol-fence", FenceToken(1), &m_zombie),
            Err(KelsonError::StaleFenceToken {
                expected: 2,
                actual: 1
            })
        ));

        // Fence overflow at u64::MAX must fail cleanly instead of saturating!
        let max_head = TieredHeadObject {
            volume_id: "vol-max".to_string(),
            manifest_version: m0.version_id.clone(),
            generation: 0,
            fence_token: FenceToken(u64::MAX),
            updated_at: Utc::now(),
        };
        store
            .put(
                &TieredVolumeManifest::head_key("vol-max"),
                serde_json::to_vec(&max_head).unwrap(),
            )
            .unwrap();
        assert!(matches!(
            cas_head(&store, "vol-max", FenceToken(u64::MAX), &m1),
            Err(KelsonError::Conflict(_))
        ));
    }

    #[test]
    fn known_locs_rejects_poisoned_and_gcd_segments_and_reuploads_fresh() {
        let store = Arc::new(InMemoryObjectStore::new());
        let chunk_store = TieredChunkStore::in_memory(store.clone(), 8 * CHUNK_SIZE).unwrap();
        let (h, raw) = make_chunk(0x42);

        // Seed a poisoned unverified manifest pointing to a non-existent segment.
        let mut poisoned_manifest = TieredVolumeManifest::empty("vol-poison", 1024 * 1024);
        let bogus_loc = ChunkLoc {
            hash: h,
            seg_id: [0xDE; 32],
            offset: 0,
            len: 64,
        };
        poisoned_manifest.chunks.insert(0, bogus_loc);
        chunk_store.register_known_locs(&poisoned_manifest);

        // put_segment_with_stats must NOT dedup onto missing segment; must upload fresh!
        let (locs, stats) = chunk_store
            .put_segment_with_stats(&[(h, raw.clone())])
            .unwrap();
        assert_eq!(stats.deduped_chunks, 0);
        assert_eq!(stats.packed_chunks, 1);
        assert_ne!(locs[0].seg_id, bogus_loc.seg_id);
        assert_eq!(
            chunk_store.get_chunk(&locs[0]).unwrap().as_slice(),
            raw.as_slice()
        );

        // Now delete the uploaded segment externally (simulating GC) and upload same chunk again:
        // must detect missing segment and re-upload fresh instead of returning dangling ChunkLoc!
        assert!(store.delete(&locs[0].seg_key()).unwrap());
        let (locs2, stats2) = chunk_store
            .put_segment_with_stats(&[(h, raw.clone())])
            .unwrap();
        assert_eq!(stats2.deduped_chunks, 0);
        assert_eq!(stats2.packed_chunks, 1);
        assert!(store.exists(&locs2[0].seg_key()).unwrap());
    }

    #[test]
    fn put_segment_with_stats_batches_compression_preserving_segment_packing() {
        let store = Arc::new(InMemoryObjectStore::new());
        let chunk_count = MAX_COMPRESS_BATCH_CHUNKS + 44; // 300 chunks (> 1 compression sub-batch)
        let mut items: Vec<([u8; 32], Vec<u8>)> = Vec::with_capacity(chunk_count);
        for i in 0..chunk_count {
            let mut raw = vec![((i % 251) as u8).wrapping_add(1); CHUNK_SIZE];
            raw[..4].copy_from_slice(&(i as u32).to_le_bytes());
            raw[CHUNK_SIZE - 4..].copy_from_slice(&(i as u32).to_le_bytes());
            let hash = *blake3::hash(&raw).as_bytes();
            items.push((hash, raw));
        }

        // 1. Default 16 MiB max_segment_bytes: 300 compressible chunks must STILL pack into 1 segment
        //    across multiple MAX_COMPRESS_BATCH_CHUNKS sub-batches (no spurious segment split).
        let writer = TieredChunkStore::in_memory(store.clone(), 8 * CHUNK_SIZE).unwrap();
        let (locs, stats) = writer.put_segment_with_stats(&items).unwrap();
        assert_eq!(locs.len(), chunk_count);
        assert_eq!(stats.packed_chunks, chunk_count);
        assert_eq!(stats.deduped_chunks, 0);
        assert_eq!(
            stats.segments_written, 1,
            "compression sub-batching must not introduce spurious segment splits"
        );
        assert_eq!(store.list_prefix("seg/").unwrap().len(), 1);
        let seg_bytes: u64 = store
            .list_prefix("seg/")
            .unwrap()
            .iter()
            .map(|m| m.size as u64)
            .sum();
        assert_eq!(stats.uploaded_bytes, seg_bytes);

        let cold_reader = TieredChunkStore::in_memory(store.clone(), 8 * CHUNK_SIZE).unwrap();
        for (i, ((_, expected), loc)) in items.iter().zip(locs.iter()).enumerate() {
            let got = cold_reader.get_chunk(loc).unwrap();
            assert_eq!(got.as_slice(), expected.as_slice(), "chunk {i} mismatch");
        }

        // 2. Small max_segment_bytes: verify multi-segment splitting across compression sub-batches.
        let store2 = Arc::new(InMemoryObjectStore::new());
        let writer2 = TieredChunkStore::new(
            store2.clone(),
            TieredChunkStoreConfig {
                ram_cache_bytes: 8 * CHUNK_SIZE,
                nvme_cas_dir: None,
                max_nvme_bytes: 0,
                max_segment_bytes: 4 * 1024,
                zstd_level: DEFAULT_ZSTD_LEVEL,
            },
        )
        .unwrap();
        let (locs2, stats2) = writer2.put_segment_with_stats(&items).unwrap();
        assert_eq!(locs2.len(), chunk_count);
        assert_eq!(stats2.packed_chunks, chunk_count);
        assert!(
            stats2.segments_written >= 2,
            "expected multiple segments under 4 KiB max_segment_bytes, got {}",
            stats2.segments_written
        );
        let segs2 = store2.list_prefix("seg/").unwrap();
        assert_eq!(segs2.len(), stats2.segments_written);
        assert_eq!(
            stats2.uploaded_bytes,
            segs2.iter().map(|m| m.size as u64).sum::<u64>()
        );
        let cold_reader2 = TieredChunkStore::in_memory(store2, 8 * CHUNK_SIZE).unwrap();
        for idx in [
            0,
            1,
            MAX_COMPRESS_BATCH_CHUNKS - 1,
            MAX_COMPRESS_BATCH_CHUNKS,
            chunk_count - 1,
        ] {
            let got = cold_reader2.get_chunk(&locs2[idx]).unwrap();
            assert_eq!(got.as_slice(), items[idx].1.as_slice());
        }
    }
}
