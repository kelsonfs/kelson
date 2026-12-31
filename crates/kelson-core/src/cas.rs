use crate::error::{KelsonError, Result};
use crate::object_store::ObjectStore;
use crate::types::VersionId;
use std::io::{Cursor, Read};
use std::sync::Arc;
use std::time::Duration;

/// Maximum age an existing CAS object (`p/*` or `trees/*`) may have on a dedup hit before its
/// freshness timestamp is refreshed (`mtime`/`created_at` touch or rewrite) to prevent concurrent
/// `gc_sweep_with_grace` (default grace: 5 min) from deleting a freshly resurrected object.
pub const CAS_DEDUP_REFRESH_AGE: Duration = Duration::from_secs(60);

/// Hard upper bound on CAS blob size (64 MiB, matching `kelson_fs::MAX_FILE_BYTES`), enforced
/// symmetrically on `put_bytes` and `get_bytes` to prevent zstd zip-bomb OOM DoS and >64 MiB
/// overlay poison pills.
pub const MAX_CAS_BLOB_BYTES: usize = 64 * 1024 * 1024;

/// Content-addressed blob store backed by an `ObjectStore`.
///
/// Key convention: `p/{blake3_hex}` (zstd-compressed payload).
/// Every read recomputes the BLAKE3 digest to enforce end-to-end
/// checksum corruption detection.
#[derive(Clone)]
pub struct CasStore {
    store: Arc<dyn ObjectStore>,
    compression_level: i32,
}

impl CasStore {
    pub fn new(store: Arc<dyn ObjectStore>) -> Self {
        Self {
            store,
            compression_level: 3,
        }
    }

    pub fn with_compression_level(mut self, level: i32) -> Self {
        self.compression_level = level;
        self
    }

    pub fn object_store(&self) -> Arc<dyn ObjectStore> {
        Arc::clone(&self.store)
    }

    pub fn key_for(hash: &VersionId) -> String {
        format!("p/{}", hash.as_str())
    }

    pub fn put_bytes(&self, data: &[u8]) -> Result<VersionId> {
        if data.len() > MAX_CAS_BLOB_BYTES {
            return Err(KelsonError::InvalidArgument(format!(
                "CAS blob size {} exceeds maximum allowed size ({MAX_CAS_BLOB_BYTES} bytes)",
                data.len()
            )));
        }
        let hash = VersionId::from_bytes(data);
        let key = Self::key_for(&hash);
        if self.store.touch_if_stale(&key, CAS_DEDUP_REFRESH_AGE)? {
            return Ok(hash);
        }
        let compressed = zstd::stream::encode_all(Cursor::new(data), self.compression_level)
            .map_err(|e| KelsonError::Storage(format!("zstd compress failed: {e}")))?;
        self.store.put(&key, compressed)?;
        Ok(hash)
    }

    pub fn get_bytes(&self, hash: &VersionId) -> Result<Vec<u8>> {
        self.get_bytes_with_limit(hash, MAX_CAS_BLOB_BYTES)
    }

    /// Reads and verifies a CAS blob while capping decompressed output at `max_bytes`.
    pub fn get_bytes_with_limit(&self, hash: &VersionId, max_bytes: usize) -> Result<Vec<u8>> {
        let key = Self::key_for(hash);
        let (compressed, _) = self.store.get(&key)?;
        let decoder = zstd::stream::read::Decoder::new(Cursor::new(&compressed))
            .map_err(|e| KelsonError::Storage(format!("zstd decompress failed for {key}: {e}")))?;
        let mut decoded = Vec::new();
        let cap = (max_bytes as u64).saturating_add(1);
        decoder
            .take(cap)
            .read_to_end(&mut decoded)
            .map_err(|e| KelsonError::Storage(format!("zstd decompress failed for {key}: {e}")))?;
        if decoded.len() > max_bytes {
            return Err(KelsonError::Storage(format!(
                "CAS blob {key} exceeds maximum decompressed size ({max_bytes} bytes)"
            )));
        }
        let actual = VersionId::from_bytes(&decoded);
        if actual != *hash {
            return Err(KelsonError::ChecksumMismatch {
                id: key,
                expected: hash.0.clone(),
                actual: actual.0,
            });
        }
        Ok(decoded)
    }

    pub fn exists(&self, hash: &VersionId) -> Result<bool> {
        self.store.exists(&Self::key_for(hash))
    }

    pub fn delete(&self, hash: &VersionId) -> Result<bool> {
        self.store.delete(&Self::key_for(hash))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object_store::{InMemoryObjectStore, LocalFsObjectStore};

    #[test]
    fn cas_deduplicates_and_verifies_checksum() {
        let mem = Arc::new(InMemoryObjectStore::new());
        let cas = CasStore::new(mem.clone());
        let payload = b"hello kelson versioned workspace".repeat(32);

        let h1 = cas.put_bytes(&payload).unwrap();
        let h2 = cas.put_bytes(&payload).unwrap();
        assert_eq!(h1, h2);
        assert_eq!(mem.stats().puts, 1);

        let back = cas.get_bytes(&h1).unwrap();
        assert_eq!(back, payload);

        // Corrupt the stored object and ensure checksum verification catches it.
        let bad = zstd::stream::encode_all(Cursor::new(b"tampered".as_slice()), 1).unwrap();
        mem.put(&CasStore::key_for(&h1), bad).unwrap();
        assert!(matches!(
            cas.get_bytes(&h1),
            Err(KelsonError::ChecksumMismatch { .. })
        ));
    }

    #[test]
    fn local_fs_object_store_cas_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let fs_store = LocalFsObjectStore::open(dir.path()).unwrap();
        let m1 = fs_store.put_if_absent("h/test", b"v1".to_vec()).unwrap();
        assert!(fs_store.put_if_absent("h/test", b"v2".to_vec()).is_err());
        let m2 = fs_store
            .put_if_match("h/test", &m1.etag, b"v2".to_vec())
            .unwrap();
        assert!(
            fs_store
                .put_if_match("h/test", &m1.etag, b"v3".to_vec())
                .is_err()
        );
        assert_ne!(m1.etag, m2.etag);
    }

    #[test]
    fn cas_put_bytes_propagates_storage_error() {
        let mem = Arc::new(InMemoryObjectStore::new());
        let chaos = Arc::new(crate::chaos::ChaosObjectStore::new(mem, 1));
        let cas = CasStore::new(chaos);
        let err = cas.put_bytes(b"must fail").unwrap_err();
        assert!(matches!(err, KelsonError::Storage(_)));
    }

    #[test]
    fn cas_put_bytes_refreshes_stale_blob_mtime_on_dedup_hit() {
        use crate::object_store::ObjectStore;

        // 1. InMemoryObjectStore refreshes aged `created_at` in place on dedup hit.
        let mem = Arc::new(InMemoryObjectStore::new());
        let cas = CasStore::new(mem.clone());
        let payload = b"resurrected blob payload";
        let h = cas.put_bytes(payload).unwrap();
        let key = CasStore::key_for(&h);
        let stale_ts = chrono::Utc::now() - chrono::Duration::minutes(10);
        assert!(mem.set_created_at(&key, stale_ts).unwrap());

        let h2 = cas.put_bytes(payload).unwrap();
        assert_eq!(h, h2);
        let (_, meta) = mem.get(&key).unwrap();
        assert!(
            meta.created_at > stale_ts + chrono::Duration::minutes(5),
            "dedup hit must refresh stale created_at, got {}",
            meta.created_at
        );

        // 2. LocalFsObjectStore refreshes aged file mtime in place on dedup hit.
        let dir = tempfile::tempdir().unwrap();
        let fs_store = Arc::new(LocalFsObjectStore::open(dir.path()).unwrap());
        let fs_cas = CasStore::new(fs_store.clone());
        let fh = fs_cas.put_bytes(payload).unwrap();
        let fkey = CasStore::key_for(&fh);
        let fpath = dir.path().join(&fkey);
        let old_sys = std::time::SystemTime::now() - Duration::from_secs(600);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&fpath)
            .unwrap()
            .set_modified(old_sys)
            .unwrap();

        let fh2 = fs_cas.put_bytes(payload).unwrap();
        assert_eq!(fh, fh2);
        let (_, fmeta) = fs_store.get(&fkey).unwrap();
        let cutoff = chrono::Utc::now() - chrono::Duration::seconds(30);
        assert!(
            fmeta.created_at > cutoff,
            "dedup hit must refresh stale local fs mtime, got {}",
            fmeta.created_at
        );
        // delete_if_older_than with a cutoff before refresh must NOT delete the refreshed object.
        assert!(!fs_store.delete_if_older_than(&fkey, cutoff).unwrap());
        assert_eq!(fs_cas.get_bytes(&fh).unwrap(), payload);
    }

    #[test]
    fn cas_get_bytes_rejects_oversized_zstd_bomb_before_checksum() {
        let mem = Arc::new(InMemoryObjectStore::new());
        let cas = CasStore::new(mem.clone());

        // Compress a payload larger than a custom cap AND larger than MAX_CAS_BLOB_BYTES
        // (zeroes compress down to a few KiB in zstd).
        let huge_zeroes = vec![0u8; MAX_CAS_BLOB_BYTES + 4096];
        let fake_hash = VersionId::from_bytes(b"small-expected");
        let bomb = zstd::stream::encode_all(Cursor::new(&huge_zeroes), 1).unwrap();
        assert!(bomb.len() < 32 * 1024);
        mem.put(&CasStore::key_for(&fake_hash), bomb).unwrap();

        let err = cas.get_bytes(&fake_hash).unwrap_err();
        assert!(
            matches!(err, KelsonError::Storage(ref msg) if msg.contains("maximum decompressed size")),
            "expected size limit error, got {err:?}"
        );

        // Custom small limit also enforced.
        let small = vec![b'x'; 2048];
        let sh = cas.put_bytes(&small).unwrap();
        assert_eq!(cas.get_bytes_with_limit(&sh, 2048).unwrap(), small);
        let err_small = cas.get_bytes_with_limit(&sh, 1024).unwrap_err();
        assert!(
            matches!(err_small, KelsonError::Storage(ref msg) if msg.contains("maximum decompressed size")),
            "expected custom limit error, got {err_small:?}"
        );
    }

    #[test]
    fn cas_put_bytes_rejects_oversized_blob_symmetrically() {
        let mem = Arc::new(InMemoryObjectStore::new());
        let cas = CasStore::new(mem.clone());

        let oversized = vec![0u8; MAX_CAS_BLOB_BYTES + 1];
        let err = cas
            .put_bytes(&oversized)
            .expect_err("put_bytes must fail closed for > MAX_CAS_BLOB_BYTES");
        assert!(
            matches!(err, KelsonError::InvalidArgument(ref msg) if msg.contains("maximum allowed size")),
            "expected InvalidArgument for > MAX_CAS_BLOB_BYTES, got {err:?}"
        );
        assert_eq!(
            mem.stats().puts,
            0,
            "oversized put_bytes must not write anything to ObjectStore"
        );

        // Exact boundary (MAX_CAS_BLOB_BYTES) succeeds and round-trips through get_bytes.
        let exact = vec![0u8; MAX_CAS_BLOB_BYTES];
        let h = cas
            .put_bytes(&exact)
            .expect("exact MAX_CAS_BLOB_BYTES put_bytes must succeed");
        assert_eq!(mem.stats().puts, 1);
        let back = cas
            .get_bytes(&h)
            .expect("exact MAX_CAS_BLOB_BYTES must read back");
        assert_eq!(back.len(), MAX_CAS_BLOB_BYTES);
    }
}
