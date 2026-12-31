pub mod cache_store;
pub mod cas;
pub mod chaos;
pub mod error;
pub mod gcs_store;
pub mod object_store;
pub mod policy;
pub mod s3_store;
pub mod types;

pub use cache_store::{CacheConfig, CacheStats, CachedObjectStore, is_immutable_key};
pub use cas::{CAS_DEDUP_REFRESH_AGE, CasStore, MAX_CAS_BLOB_BYTES};
pub use chaos::ChaosObjectStore;
pub use error::{KelsonError, Result};
pub use gcs_store::{GcsConfig, GcsObjectStore, parse_gcs_uri};
pub use object_store::{
    InMemoryObjectStore, LocalFsObjectStore, ObjectMeta, ObjectStore, PrefixedObjectStore,
    StoreStats,
};
pub use policy::{SubtreeClass, SubtreePolicy};
pub use s3_store::{S3Config, S3ObjectStore, S3Options};
pub use types::{
    Actor, AttachmentId, BranchName, ComputeSpec, EntryId, FenceToken, GpuSpec, NetworkMode,
    Provenance, SessionId, SnapshotId, VersionId, WorkspaceId, validate_identifier,
};

/// Opens an `ObjectStore` from a storage URI (`file:///path`, `s3://bucket[/prefix]`, or
/// `gs://bucket[/prefix]`).
pub fn open_object_store_uri(uri: &str) -> Result<std::sync::Arc<dyn ObjectStore>> {
    let trimmed = uri.trim();
    if let Some(rest) = trimmed.strip_prefix("file://") {
        let path = rest.trim();
        if path.is_empty() {
            return Err(KelsonError::InvalidArgument(format!(
                "file:// store URI has empty path: {uri}"
            )));
        }
        return Ok(std::sync::Arc::new(LocalFsObjectStore::open(path)?));
    }
    if trimmed.starts_with("gs://") {
        return Ok(std::sync::Arc::new(GcsObjectStore::connect_uri(trimmed)?));
    }
    if let Some(rest) = trimmed.strip_prefix("s3://") {
        let (bucket_raw, prefix_raw) = match rest.split_once('/') {
            Some((b, p)) => (b, Some(p)),
            None => (rest, None),
        };
        let bucket = bucket_raw.trim();
        object_store::validate_bucket_name("S3", bucket)?;
        let s3 = std::sync::Arc::new(S3ObjectStore::connect_with_options(
            S3Options::from_env_or_imds(None, bucket, None),
        )?);
        if let Some(raw_prefix) = prefix_raw {
            let p = raw_prefix.trim_matches('/');
            if !p.is_empty() {
                return Ok(std::sync::Arc::new(PrefixedObjectStore::new(s3, p)?));
            }
        }
        return Ok(s3);
    }
    Err(KelsonError::InvalidArgument(format!(
        "unsupported object store URI scheme (expected file://, s3://, or gs://): {uri}"
    )))
}
