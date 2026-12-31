use thiserror::Error;

pub type Result<T> = std::result::Result<T, KelsonError>;

#[derive(Debug, Error)]
pub enum KelsonError {
    #[error("not found: {0}")]
    NotFound(String),

    #[error("already exists: {0}")]
    AlreadyExists(String),

    #[error("conflict (CAS/optimistic concurrency mismatch): {0}")]
    Conflict(String),

    #[error("stale fence token: expected >= {expected}, got {actual}")]
    StaleFenceToken { expected: u64, actual: u64 },

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("checksum mismatch for {id}: expected {expected}, got {actual}")]
    ChecksumMismatch {
        id: String,
        expected: String,
        actual: String,
    },

    #[error("approval required: {0}")]
    ApprovalRequired(String),

    #[error("merge conflict across {count} path(s)")]
    MergeConflict { count: usize },

    #[error("external tool failed: {0}")]
    ExternalTool(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("storage backend error: {0}")]
    Storage(String),

    #[error("internal error: {0}")]
    Internal(String),
}
