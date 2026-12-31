//! Atomic joint transaction store (`transcript + asOf documents + workspace version`)
//! backed by single-node SQLite in WAL mode, plus an append-only hash-chained audit log
//! that never rewinds on fork/rollback (mitigating checkpoint-rollback attacks) and a
//! pluggable [`AuditSink`] extension seam for external archival/forwarding.

use chrono::{DateTime, Utc};
use kelson_core::{
    Actor, AttachmentId, BranchName, ComputeSpec, EntryId, KelsonError, Provenance, Result,
    SessionId, SnapshotId, VersionId, WorkspaceId, validate_identifier,
};
use kelson_fs::{WorkspaceStore, WorkspaceTx};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TranscriptEntry {
    pub entry_id: EntryId,
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredEntry {
    pub seq: i64,
    pub entry_id: EntryId,
    pub role: String,
    pub content: String,
    pub created_at: String,
}

pub struct SessionCommitRequest {
    pub session_id: SessionId,
    pub entry: TranscriptEntry,
    /// Application-defined typed JSON documents versioned `asOf` each entry (Pi Durable pattern).
    pub documents: BTreeMap<String, serde_json::Value>,
    /// Workspace transactions committed atomically alongside the entry.
    pub workspace_txs: BTreeMap<String, WorkspaceTx>,
    /// Already-committed workspace versions to bind directly (e.g. from compute `commit_staged`).
    pub workspace_refs: BTreeMap<String, (WorkspaceId, VersionId)>,
    pub commit_message: String,
    pub actor: Actor,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionCommitReceipt {
    pub session_id: SessionId,
    pub entry_id: EntryId,
    pub entry_seq: i64,
    pub workspace_versions: BTreeMap<String, (WorkspaceId, VersionId)>,
    pub audit_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForkSessionReceipt {
    pub new_session_id: SessionId,
    pub parent_session_id: SessionId,
    pub as_of_entry_id: EntryId,
    pub as_of_seq: i64,
    pub documents: BTreeMap<String, serde_json::Value>,
    pub forked_workspaces: BTreeMap<String, (WorkspaceId, VersionId)>,
}

/// Immutable binding `(MemSnapshot, W@v1)` preventing stale VM memory from silently
/// corrupting an evolved workspace branch `W@v2` (divergent checkpoint isolation).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineCheckpoint {
    pub checkpoint_id: SnapshotId,
    pub attachment_id: AttachmentId,
    pub snapshot_uri: String,
    pub bound_workspace_id: WorkspaceId,
    pub bound_version_id: VersionId,
    pub spec: ComputeSpec,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub seq: i64,
    pub session_id: Option<String>,
    pub entry_id: Option<String>,
    pub action: String,
    pub workspace_id: Option<String>,
    pub version_id: Option<String>,
    pub actor: String,
    pub detail_json: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub created_at: String,
}

/// Extension sink notified after every committed [`AuditRecord`] is persisted to the
/// append-only BLAKE3 hash-chained audit log.
pub trait AuditSink: Send + Sync {
    fn on_audit_record(&self, record: &AuditRecord);
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: SessionId,
    pub parent_session_id: Option<SessionId>,
    pub forked_at_entry_id: Option<EntryId>,
    pub entry_count: i64,
    pub created_at: String,
}

struct ForkSnapshot {
    as_of_seq: i64,
    entries_to_copy: Vec<StoredEntry>,
    docs_history: Vec<(String, i64, String)>,
    docs_snapshot: BTreeMap<String, serde_json::Value>,
    refs_snapshot: BTreeMap<String, (WorkspaceId, VersionId)>,
}

struct CommitTxArgs {
    session_id: SessionId,
    entry: TranscriptEntry,
    documents: BTreeMap<String, serde_json::Value>,
    resolved_refs: BTreeMap<String, (WorkspaceId, VersionId)>,
    commit_message: String,
    actor_str: String,
    now: String,
}

struct ForkInsertArgs {
    child_sid: SessionId,
    src_session_id: SessionId,
    as_of_entry_id: EntryId,
    as_of_seq: i64,
    entries_to_copy: Vec<StoredEntry>,
    docs_history: Vec<(String, i64, String)>,
    forked_workspaces: BTreeMap<String, (WorkspaceId, VersionId)>,
    now: String,
}

/// Pure-OSS pluggable storage backend trait for [`TxStore`].
///
/// The built-in OSS implementation uses single-node SQLite in WAL mode via [`TxStore::open`]
/// and [`TxStore::open_in_memory`]. External deployments can inject custom backends via
/// [`TxStore::from_backend`] without modifying `kelson-tx`.
pub trait TxStoreBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;

    fn add_audit_sink(&self, _sink: Arc<dyn AuditSink>) {}

    fn create_session(&self, session_id: Option<SessionId>) -> Result<SessionId>;

    fn append_audit_event(
        &self,
        event_type: &str,
        actor: Actor,
        session_id: Option<&SessionId>,
        workspace_id: Option<&WorkspaceId>,
        payload: serde_json::Value,
    ) -> Result<AuditRecord>;

    fn list_audit_page(
        &self,
        before_seq: Option<i64>,
        event_type: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditRecord>>;

    fn commit_atomically(&self, req: SessionCommitRequest) -> Result<SessionCommitReceipt>;

    fn fork_session(
        &self,
        ws_store: &WorkspaceStore,
        src_session_id: &SessionId,
        as_of_entry_id: &EntryId,
        new_session_id: Option<SessionId>,
    ) -> Result<ForkSessionReceipt>;

    fn list_entries(&self, session_id: &SessionId) -> Result<Vec<StoredEntry>>;

    fn register_checkpoint(&self, cp: &MachineCheckpoint) -> Result<()>;

    fn get_checkpoint(&self, checkpoint_id: &SnapshotId) -> Result<MachineCheckpoint>;

    fn audit_log(&self) -> Result<Vec<AuditRecord>>;

    fn list_sessions(&self, limit: usize) -> Result<Vec<SessionSummary>>;

    fn recent_audit(&self, limit: usize) -> Result<Vec<AuditRecord>>;

    fn verify_audit_chain(&self) -> Result<usize>;

    /// Returns the distinct workspace IDs bound to each requested session via `workspace_refs`
    /// or session-scoped audit records. Backends should override with an indexed query.
    fn list_session_workspace_bindings(
        &self,
        session_ids: &[SessionId],
    ) -> Result<BTreeMap<String, BTreeSet<String>>> {
        if session_ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let wanted: BTreeSet<&str> = session_ids.iter().map(SessionId::as_str).collect();
        let mut map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for rec in self.audit_log()? {
            if let (Some(sid), Some(ws)) = (rec.session_id, rec.workspace_id)
                && !sid.is_empty()
                && !ws.is_empty()
                && wanted.contains(sid.as_str())
            {
                map.entry(sid).or_default().insert(ws);
            }
        }
        Ok(map)
    }
}

enum TxInner {
    Sqlite(SqliteTxBackend),
    Custom(Arc<dyn TxStoreBackend>),
}

pub struct TxStore {
    inner: TxInner,
}

impl TxStore {
    pub fn open_in_memory() -> Result<Self> {
        Ok(Self {
            inner: TxInner::Sqlite(SqliteTxBackend::open_in_memory()?),
        })
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            inner: TxInner::Sqlite(SqliteTxBackend::open(path)?),
        })
    }

    /// Constructs a [`TxStore`] backed by a custom [`TxStoreBackend`] implementation.
    pub fn from_backend(backend: Arc<dyn TxStoreBackend>) -> Self {
        Self {
            inner: TxInner::Custom(backend),
        }
    }

    fn backend(&self) -> &dyn TxStoreBackend {
        match &self.inner {
            TxInner::Sqlite(s) => s,
            TxInner::Custom(c) => c.as_ref(),
        }
    }

    pub fn backend_name(&self) -> &'static str {
        self.backend().backend_name()
    }

    /// Registers an [`AuditSink`] that is invoked after every committed audit record.
    pub fn add_audit_sink(&self, sink: Arc<dyn AuditSink>) {
        self.backend().add_audit_sink(sink);
    }

    /// Computes the canonical `kelson-audit-v1` BLAKE3 hash for an audit chain entry.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_audit_hash(
        seq: i64,
        prev_hash: &str,
        session_id: Option<&str>,
        entry_id: Option<&str>,
        action: &str,
        workspace_id: Option<&str>,
        version_id: Option<&str>,
        actor: &str,
        detail_json: &str,
        created_at: &str,
    ) -> String {
        SqliteTxBackend::compute_audit_hash(
            seq,
            prev_hash,
            session_id,
            entry_id,
            action,
            workspace_id,
            version_id,
            actor,
            detail_json,
            created_at,
        )
    }

    pub fn create_session(&self, session_id: Option<SessionId>) -> Result<SessionId> {
        self.backend().create_session(session_id)
    }

    /// Appends an arbitrary security or operational event (workspace writes, compute execs,
    /// MCP tool calls, auth failures, etc.) directly into the tamper-evident BLAKE3 audit chain.
    pub fn append_audit_event(
        &self,
        event_type: &str,
        actor: Actor,
        session_id: Option<&SessionId>,
        workspace_id: Option<&WorkspaceId>,
        payload: serde_json::Value,
    ) -> Result<AuditRecord> {
        self.backend()
            .append_audit_event(event_type, actor, session_id, workspace_id, payload)
    }

    /// Cursor-paginated query over the append-only audit log.
    ///
    /// Returns up to `limit` records with `seq < before_seq` (when `before_seq` is `Some`) and
    /// `action == event_type` (when `event_type` is `Some` and non-empty), ordered newest-first
    /// (`seq DESC`) so callers can pass `page.last().map(|r| r.seq)` as the next cursor.
    pub fn list_audit_page(
        &self,
        before_seq: Option<i64>,
        event_type: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditRecord>> {
        self.backend()
            .list_audit_page(before_seq, event_type, limit)
    }

    /// Commits workspace transactions (data-first durability) and binds their resulting
    /// `VersionId`s with the transcript entry, `asOf` documents, and append-only audit log
    /// inside a single atomic DB transaction.
    ///
    /// If the DB transaction fails after one or more `WorkspaceTx` commits have already landed,
    /// logs a warning and best-effort appends a compensation audit event recording the unlinked
    /// workspace commits.
    pub fn commit_atomically(&self, req: SessionCommitRequest) -> Result<SessionCommitReceipt> {
        self.backend().commit_atomically(req)
    }

    /// Forks a session as of `as_of_entry_id`, rewinding transcript entries, `asOf` documents,
    /// AND workspace files (via O(1) `WorkspaceStore::fork_workspace`) together.
    /// The append-only `audit_provenance_log` is NEVER rewound.
    pub fn fork_session(
        &self,
        ws_store: &WorkspaceStore,
        src_session_id: &SessionId,
        as_of_entry_id: &EntryId,
        new_session_id: Option<SessionId>,
    ) -> Result<ForkSessionReceipt> {
        self.backend()
            .fork_session(ws_store, src_session_id, as_of_entry_id, new_session_id)
    }

    pub fn list_entries(&self, session_id: &SessionId) -> Result<Vec<StoredEntry>> {
        self.backend().list_entries(session_id)
    }

    pub fn register_checkpoint(&self, cp: &MachineCheckpoint) -> Result<()> {
        self.backend().register_checkpoint(cp)
    }

    pub fn get_checkpoint(&self, checkpoint_id: &SnapshotId) -> Result<MachineCheckpoint> {
        self.backend().get_checkpoint(checkpoint_id)
    }

    pub fn audit_log(&self) -> Result<Vec<AuditRecord>> {
        self.backend().audit_log()
    }

    pub fn list_sessions(&self, limit: usize) -> Result<Vec<SessionSummary>> {
        self.backend().list_sessions(limit)
    }

    pub fn recent_audit(&self, limit: usize) -> Result<Vec<AuditRecord>> {
        self.backend().recent_audit(limit)
    }

    /// Streams and verifies the entire append-only audit hash chain (contiguous seq + BLAKE3).
    pub fn verify_audit_chain(&self) -> Result<usize> {
        self.backend().verify_audit_chain()
    }

    /// Returns distinct bound workspace IDs for each requested session ID without scanning
    /// the entire audit log.
    pub fn list_session_workspace_bindings(
        &self,
        session_ids: &[SessionId],
    ) -> Result<BTreeMap<String, BTreeSet<String>>> {
        self.backend().list_session_workspace_bindings(session_ids)
    }

    /// Returns distinct bound workspace IDs for a single session ID.
    pub fn session_workspace_bindings(&self, session_id: &SessionId) -> Result<BTreeSet<String>> {
        Ok(self
            .list_session_workspace_bindings(std::slice::from_ref(session_id))?
            .remove(session_id.as_str())
            .unwrap_or_default())
    }
}

struct SqliteTxBackend {
    conn: Mutex<Connection>,
    audit_sinks: RwLock<Vec<Arc<dyn AuditSink>>>,
    /// Ordered FIFO queue populated while `self.conn` is still locked (strictly matching SQLite
    /// committed `seq` order) and drained under `audit_dispatch_lock` after releasing `self.conn`.
    audit_queue: Mutex<VecDeque<AuditRecord>>,
    audit_dispatch_lock: Mutex<()>,
}

impl SqliteTxBackend {
    fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|e| KelsonError::Storage(format!("sqlite open failed: {e}")))?;
        Self::init_sqlite(conn)
    }

    fn open(path: impl AsRef<Path>) -> Result<Self> {
        if let Some(parent) = path.as_ref().parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(&path)
            .map_err(|e| KelsonError::Storage(format!("sqlite open failed: {e}")))?;
        tracing::info!(path = %path.as_ref().display(), "opened SQLite WAL TxStore");
        Self::init_sqlite(conn)
    }

    /// Enqueues committed audit records while `self.conn` is STILL held so their order in
    /// `self.audit_queue` strictly matches committed SQLite `seq` order.
    fn enqueue_audit_records(&self, records: &[AuditRecord]) {
        if records.is_empty() {
            return;
        }
        let has_sinks = self.audit_sinks.read().is_ok_and(|g| !g.is_empty());
        if !has_sinks {
            return;
        }
        let mut queue = self.audit_queue.lock().unwrap_or_else(|e| e.into_inner());
        for rec in records {
            queue.push_back(rec.clone());
        }
    }

    /// Drains queued audit records to all registered sinks strictly in committed `seq` order
    /// WITHOUT holding `self.conn` during sink callbacks.
    fn drain_audit_sinks(&self) {
        let _dispatch = self
            .audit_dispatch_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        loop {
            let batch: Vec<AuditRecord> = {
                let mut queue = self.audit_queue.lock().unwrap_or_else(|e| e.into_inner());
                queue.drain(..).collect()
            };
            if batch.is_empty() {
                break;
            }
            let sinks = match self.audit_sinks.read() {
                Ok(guard) => guard.clone(),
                Err(_) => return,
            };
            if sinks.is_empty() {
                continue;
            }
            for rec in &batch {
                for sink in &sinks {
                    sink.on_audit_record(rec);
                }
            }
        }
    }

    fn map_sqlite_err(ctx: &str, e: rusqlite::Error) -> KelsonError {
        if let rusqlite::Error::SqliteFailure(err, _) = &e
            && err.code == rusqlite::ErrorCode::ConstraintViolation
        {
            return KelsonError::AlreadyExists(format!("{ctx}: {e}"));
        }
        KelsonError::Storage(format!("{ctx}: {e}"))
    }

    fn init_sqlite(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA busy_timeout = 5000;
            PRAGMA foreign_keys = ON;
            PRAGMA synchronous = FULL;

            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                parent_session_id TEXT,
                forked_at_entry_id TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS transcript_entries (
                session_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                entry_id TEXT NOT NULL,
                role TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (session_id, seq),
                UNIQUE (session_id, entry_id),
                FOREIGN KEY (session_id) REFERENCES sessions(session_id)
            );

            CREATE TABLE IF NOT EXISTS session_documents (
                session_id TEXT NOT NULL,
                doc_key TEXT NOT NULL,
                entry_seq INTEGER NOT NULL,
                payload_json TEXT NOT NULL,
                PRIMARY KEY (session_id, doc_key, entry_seq),
                FOREIGN KEY (session_id) REFERENCES sessions(session_id)
            );

            CREATE TABLE IF NOT EXISTS workspace_refs (
                session_id TEXT NOT NULL,
                mount_name TEXT NOT NULL,
                entry_seq INTEGER NOT NULL,
                workspace_id TEXT NOT NULL,
                version_id TEXT NOT NULL,
                PRIMARY KEY (session_id, mount_name, entry_seq),
                FOREIGN KEY (session_id) REFERENCES sessions(session_id)
            );

            CREATE TABLE IF NOT EXISTS audit_provenance_log (
                seq INTEGER PRIMARY KEY,
                session_id TEXT,
                entry_id TEXT,
                action TEXT NOT NULL,
                workspace_id TEXT,
                version_id TEXT,
                actor TEXT NOT NULL,
                detail_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_provenance_log (session_id);
            CREATE INDEX IF NOT EXISTS idx_audit_ws ON audit_provenance_log (workspace_id);
            CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_provenance_log (action);

            CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
            BEFORE UPDATE ON audit_provenance_log
            BEGIN
                SELECT RAISE(ABORT, 'audit_provenance_log is append-only');
            END;

            CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
            BEFORE DELETE ON audit_provenance_log
            BEGIN
                SELECT RAISE(ABORT, 'audit_provenance_log is append-only');
            END;

            CREATE TABLE IF NOT EXISTS machine_checkpoints (
                checkpoint_id TEXT PRIMARY KEY,
                attachment_id TEXT NOT NULL,
                snapshot_uri TEXT NOT NULL,
                bound_workspace_id TEXT NOT NULL,
                bound_version_id TEXT NOT NULL,
                spec_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_checkpoints_ws ON machine_checkpoints (bound_workspace_id);
            ",
        )
        .map_err(|e| KelsonError::Storage(format!("sqlite schema init failed: {e}")))?;
        Ok(Self {
            conn: Mutex::new(conn),
            audit_sinks: RwLock::new(Vec::new()),
            audit_queue: Mutex::new(VecDeque::new()),
            audit_dispatch_lock: Mutex::new(()),
        })
    }

    fn update_req(h: &mut blake3::Hasher, s: &str) {
        h.update(&(s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    }

    fn update_opt(h: &mut blake3::Hasher, opt: Option<&str>) {
        match opt {
            None => {
                h.update(&[0u8]);
            }
            Some(s) => {
                h.update(&[1u8]);
                Self::update_req(h, s);
            }
        }
    }

    /// Computes the canonical `kelson-audit-v1` BLAKE3 hash for an audit chain entry.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_audit_hash(
        seq: i64,
        prev_hash: &str,
        session_id: Option<&str>,
        entry_id: Option<&str>,
        action: &str,
        workspace_id: Option<&str>,
        version_id: Option<&str>,
        actor: &str,
        detail_json: &str,
        created_at: &str,
    ) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"kelson-audit-v1\0");
        h.update(&seq.to_le_bytes());
        Self::update_req(&mut h, prev_hash);
        Self::update_opt(&mut h, session_id);
        Self::update_opt(&mut h, entry_id);
        Self::update_req(&mut h, action);
        Self::update_opt(&mut h, workspace_id);
        Self::update_opt(&mut h, version_id);
        Self::update_req(&mut h, actor);
        Self::update_req(&mut h, detail_json);
        Self::update_req(&mut h, created_at);
        h.finalize().to_hex().to_string()
    }

    fn actor_label(actor: &Actor) -> Result<String> {
        Ok(serde_json::to_string(actor)?.trim_matches('"').to_string())
    }

    #[allow(clippy::too_many_arguments)]
    fn append_audit_sqlite_tx(
        tx: &rusqlite::Transaction<'_>,
        session_id: Option<&str>,
        entry_id: Option<&str>,
        action: &str,
        workspace_id: Option<&str>,
        version_id: Option<&str>,
        actor: &str,
        detail_json: &str,
        created_at: &str,
    ) -> Result<AuditRecord> {
        let prev_opt: Option<(i64, String)> = tx
            .query_row(
                "SELECT seq, entry_hash FROM audit_provenance_log ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        let (next_seq, prev_hash) = match prev_opt {
            Some((seq, hash)) => (seq + 1, hash),
            None => (1, "GENESIS".to_string()),
        };
        let entry_hash = Self::compute_audit_hash(
            next_seq,
            &prev_hash,
            session_id,
            entry_id,
            action,
            workspace_id,
            version_id,
            actor,
            detail_json,
            created_at,
        );
        tx.execute(
            "INSERT INTO audit_provenance_log
             (seq, session_id, entry_id, action, workspace_id, version_id, actor, detail_json, prev_hash, entry_hash, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                next_seq,
                session_id,
                entry_id,
                action,
                workspace_id,
                version_id,
                actor,
                detail_json,
                prev_hash,
                entry_hash,
                created_at,
            ],
        )
        .map_err(|e| Self::map_sqlite_err("audit insert failed", e))?;
        Ok(AuditRecord {
            seq: next_seq,
            session_id: session_id.map(str::to_string),
            entry_id: entry_id.map(str::to_string),
            action: action.to_string(),
            workspace_id: workspace_id.map(str::to_string),
            version_id: version_id.map(str::to_string),
            actor: actor.to_string(),
            detail_json: detail_json.to_string(),
            prev_hash,
            entry_hash,
            created_at: created_at.to_string(),
        })
    }

    pub fn create_session(&self, session_id: Option<SessionId>) -> Result<SessionId> {
        let sid = session_id.unwrap_or_else(SessionId::generate);
        validate_identifier("session_id", sid.as_str(), false)?;
        let now = Utc::now().to_rfc3339();
        {
            let mut conn = self
                .conn
                .lock()
                .map_err(|_| KelsonError::Internal("sqlite mutex poisoned".to_string()))?;
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| KelsonError::Storage(e.to_string()))?;
            tx.execute(
                "INSERT INTO sessions (session_id, parent_session_id, forked_at_entry_id, created_at)
                 VALUES (?1, NULL, NULL, ?2)",
                params![sid.as_str(), now],
            )
            .map_err(|e| Self::map_sqlite_err("create_session failed", e))?;
            let rec = Self::append_audit_sqlite_tx(
                &tx,
                Some(sid.as_str()),
                None,
                "session_created",
                None,
                None,
                "system",
                "{}",
                &now,
            )?;
            tx.commit()
                .map_err(|e| KelsonError::Storage(e.to_string()))?;
            self.enqueue_audit_records(std::slice::from_ref(&rec));
        }
        self.drain_audit_sinks();
        Ok(sid)
    }

    /// Appends an arbitrary security or operational event (workspace writes, compute execs,
    /// MCP tool calls, auth failures, etc.) directly into the tamper-evident BLAKE3 audit chain.
    pub fn append_audit_event(
        &self,
        event_type: &str,
        actor: Actor,
        session_id: Option<&SessionId>,
        workspace_id: Option<&WorkspaceId>,
        payload: serde_json::Value,
    ) -> Result<AuditRecord> {
        let trimmed = event_type.trim();
        if trimmed.is_empty() {
            return Err(KelsonError::InvalidArgument(
                "audit event_type must not be empty".to_string(),
            ));
        }
        let actor_str = Self::actor_label(&actor)?;
        let detail_json = serde_json::to_string(&payload)?;
        let now = Utc::now().to_rfc3339();

        let rec = {
            let mut conn = self
                .conn
                .lock()
                .map_err(|_| KelsonError::Internal("sqlite mutex poisoned".to_string()))?;
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| KelsonError::Storage(e.to_string()))?;
            let rec = Self::append_audit_sqlite_tx(
                &tx,
                session_id.map(SessionId::as_str),
                None,
                trimmed,
                workspace_id.map(WorkspaceId::as_str),
                None,
                &actor_str,
                &detail_json,
                &now,
            )?;
            tx.commit()
                .map_err(|e| KelsonError::Storage(e.to_string()))?;
            self.enqueue_audit_records(std::slice::from_ref(&rec));
            rec
        };
        self.drain_audit_sinks();
        tracing::debug!(
            seq = rec.seq,
            event_type = %rec.action,
            actor = %rec.actor,
            "appended audit event"
        );
        Ok(rec)
    }

    /// Cursor-paginated query over the append-only audit log.
    ///
    /// Returns up to `limit` records with `seq < before_seq` (when `before_seq` is `Some`) and
    /// `action == event_type` (when `event_type` is `Some` and non-empty), ordered newest-first
    /// (`seq DESC`) so callers can pass `page.last().map(|r| r.seq)` as the next cursor.
    pub fn list_audit_page(
        &self,
        before_seq: Option<i64>,
        event_type: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditRecord>> {
        let lim = i64::try_from(limit.clamp(1, 10_000)).unwrap_or(100);
        let et_filter = event_type
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let conn = self
            .conn
            .lock()
            .map_err(|_| KelsonError::Internal("sqlite mutex poisoned".to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT seq, session_id, entry_id, action, workspace_id, version_id, actor, detail_json, prev_hash, entry_hash, created_at
                 FROM audit_provenance_log
                 WHERE (?1 IS NULL OR seq < ?1)
                   AND (?2 IS NULL OR action = ?2)
                 ORDER BY seq DESC
                 LIMIT ?3",
            )
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![before_seq, et_filter, lim], |row| {
                Ok(AuditRecord {
                    seq: row.get(0)?,
                    session_id: row.get(1)?,
                    entry_id: row.get(2)?,
                    action: row.get(3)?,
                    workspace_id: row.get(4)?,
                    version_id: row.get(5)?,
                    actor: row.get(6)?,
                    detail_json: row.get(7)?,
                    prev_hash: row.get(8)?,
                    entry_hash: row.get(9)?,
                    created_at: row.get(10)?,
                })
            })
            .map_err(|e| KelsonError::Storage(e.to_string()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        Ok(rows)
    }

    fn record_commit_compensation_audit(
        &self,
        session_id: &SessionId,
        entry_id: &EntryId,
        committed_workspaces: &[(String, WorkspaceId, VersionId)],
        failed_mount: Option<&str>,
        err: &KelsonError,
    ) {
        if committed_workspaces.is_empty() {
            return;
        }
        let mounts_json: Vec<serde_json::Value> = committed_workspaces
            .iter()
            .map(|(m, w, v)| {
                serde_json::json!({
                    "mount": m,
                    "workspace_id": w.as_str(),
                    "version_id": v.as_str(),
                })
            })
            .collect();
        tracing::warn!(
            session_id = %session_id,
            entry_id = %entry_id,
            failed_mount = ?failed_mount,
            committed_workspaces = ?committed_workspaces,
            error = %err,
            "tx commit failed after WorkspaceTx::commit; recording best-effort compensation audit event"
        );
        let primary_ws = committed_workspaces.first().map(|(_, w, _)| w);
        let mut detail = serde_json::json!({
            "entry_id": entry_id.as_str(),
            "error": err.to_string(),
            "unlinked_workspace_commits": mounts_json,
        });
        if let Some(m) = failed_mount
            && let Some(obj) = detail.as_object_mut()
        {
            obj.insert("failed_mount".to_string(), serde_json::json!(m));
        }
        let _ = self.append_audit_event(
            "commit_atomically_failed",
            Actor::System,
            Some(session_id),
            primary_ws,
            detail,
        );
    }

    /// Commits workspace transactions (data-first durability) and binds their resulting
    /// `VersionId`s with the transcript entry, `asOf` documents, and append-only audit log
    /// inside a single atomic DB transaction.
    ///
    /// If a later `WorkspaceTx::commit` or the DB transaction fails after one or more
    /// `WorkspaceTx` commits have already landed, logs a warning and best-effort appends a
    /// compensation audit event recording the unlinked workspace commits.
    pub fn commit_atomically(&self, req: SessionCommitRequest) -> Result<SessionCommitReceipt> {
        validate_identifier("session_id", req.session_id.as_str(), false)?;
        validate_identifier("entry_id", req.entry.entry_id.as_str(), false)?;
        for (mount, (ws_id, ver_id)) in &req.workspace_refs {
            validate_identifier("mount_name", mount, false)?;
            validate_identifier("workspace_id", ws_id.as_str(), false)?;
            validate_identifier("version_id", ver_id.as_str(), false)?;
        }
        for mount in req.workspace_txs.keys() {
            validate_identifier("mount_name", mount, false)?;
        }

        let mut resolved_refs = req.workspace_refs;
        let mut committed_workspaces: Vec<(String, WorkspaceId, VersionId)> = Vec::new();
        for (mount, wtx) in req.workspace_txs {
            match wtx.commit(&req.commit_message) {
                Ok(committed) => {
                    committed_workspaces.push((
                        mount.clone(),
                        committed.workspace_id.clone(),
                        committed.id.clone(),
                    ));
                    resolved_refs.insert(mount, (committed.workspace_id, committed.id));
                }
                Err(err) => {
                    self.record_commit_compensation_audit(
                        &req.session_id,
                        &req.entry.entry_id,
                        &committed_workspaces,
                        Some(&mount),
                        &err,
                    );
                    return Err(err);
                }
            }
        }

        let now = Utc::now().to_rfc3339();
        let actor_str = Self::actor_label(&req.actor)?;
        let session_id = req.session_id.clone();
        let entry_id = req.entry.entry_id.clone();
        let ws_versions_for_receipt = resolved_refs.clone();

        let commit_res: Result<(i64, String)> = {
            let mut conn = self
                .conn
                .lock()
                .map_err(|_| KelsonError::Internal("sqlite mutex poisoned".to_string()))?;
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| KelsonError::Storage(e.to_string()))?;
            Self::exec_commit_sqlite(
                &tx,
                CommitTxArgs {
                    session_id: req.session_id,
                    entry: req.entry,
                    documents: req.documents,
                    resolved_refs,
                    commit_message: req.commit_message,
                    actor_str,
                    now,
                },
            )
            .and_then(|(entry_seq, audit_hash, emitted_records)| {
                tx.commit()
                    .map_err(|e| KelsonError::Storage(e.to_string()))?;
                self.enqueue_audit_records(&emitted_records);
                Ok((entry_seq, audit_hash))
            })
        };

        match commit_res {
            Ok((entry_seq, audit_hash)) => {
                self.drain_audit_sinks();
                tracing::debug!(
                    session_id = %session_id,
                    entry_id = %entry_id,
                    entry_seq,
                    mounts = ws_versions_for_receipt.len(),
                    "committed session transaction"
                );
                Ok(SessionCommitReceipt {
                    session_id,
                    entry_id,
                    entry_seq,
                    workspace_versions: ws_versions_for_receipt,
                    audit_hash,
                })
            }
            Err(err) => {
                self.record_commit_compensation_audit(
                    &session_id,
                    &entry_id,
                    &committed_workspaces,
                    None,
                    &err,
                );
                Err(err)
            }
        }
    }

    fn exec_commit_sqlite(
        tx: &rusqlite::Transaction<'_>,
        args: CommitTxArgs,
    ) -> Result<(i64, String, Vec<AuditRecord>)> {
        let mut emitted = Vec::with_capacity(2);
        let inserted_session = tx
            .execute(
                "INSERT OR IGNORE INTO sessions (session_id, parent_session_id, forked_at_entry_id, created_at)
                 VALUES (?1, NULL, NULL, ?2)",
                params![args.session_id.as_str(), args.now],
            )
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        if inserted_session > 0 {
            let rec = Self::append_audit_sqlite_tx(
                tx,
                Some(args.session_id.as_str()),
                None,
                "session_created",
                None,
                None,
                "system",
                "{\"implicit\":true}",
                &args.now,
            )?;
            emitted.push(rec);
        }

        let next_seq: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(seq), 0) + 1 FROM transcript_entries WHERE session_id = ?1",
                params![args.session_id.as_str()],
                |row| row.get(0),
            )
            .map_err(|e| KelsonError::Storage(e.to_string()))?;

        tx.execute(
            "INSERT INTO transcript_entries (session_id, seq, entry_id, role, content, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                args.session_id.as_str(),
                next_seq,
                args.entry.entry_id.as_str(),
                args.entry.role,
                args.entry.content,
                args.now
            ],
        )
        .map_err(|e| Self::map_sqlite_err("entry insert failed", e))?;

        for (doc_key, val) in &args.documents {
            tx.execute(
                "INSERT INTO session_documents (session_id, doc_key, entry_seq, payload_json)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    args.session_id.as_str(),
                    doc_key,
                    next_seq,
                    serde_json::to_string(val)?
                ],
            )
            .map_err(|e| Self::map_sqlite_err("doc insert failed", e))?;
        }

        let mut primary_ws: Option<String> = None;
        let mut primary_ver: Option<String> = None;
        let mut refs_detail = BTreeMap::new();
        for (mount, (ws_id, ver_id)) in &args.resolved_refs {
            if primary_ws.is_none() {
                primary_ws = Some(ws_id.0.clone());
                primary_ver = Some(ver_id.0.clone());
            }
            refs_detail.insert(
                mount.as_str(),
                serde_json::json!({
                    "workspace_id": ws_id.as_str(),
                    "version_id": ver_id.as_str(),
                }),
            );
            tx.execute(
                "INSERT INTO workspace_refs (session_id, mount_name, entry_seq, workspace_id, version_id)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    args.session_id.as_str(),
                    mount,
                    next_seq,
                    ws_id.as_str(),
                    ver_id.as_str()
                ],
            )
            .map_err(|e| Self::map_sqlite_err("workspace_ref insert failed", e))?;
        }

        let detail = serde_json::json!({
            "message": args.commit_message,
            "docs": args.documents.keys().collect::<Vec<_>>(),
            "mounts": args.resolved_refs.keys().collect::<Vec<_>>(),
            "workspace_refs": refs_detail,
        })
        .to_string();

        let rec = Self::append_audit_sqlite_tx(
            tx,
            Some(args.session_id.as_str()),
            Some(args.entry.entry_id.as_str()),
            "commit_atomically",
            primary_ws.as_deref(),
            primary_ver.as_deref(),
            &args.actor_str,
            &detail,
            &args.now,
        )?;
        let audit_hash = rec.entry_hash.clone();
        emitted.push(rec);
        Ok((next_seq, audit_hash, emitted))
    }

    /// Forks a session as of `as_of_entry_id`, rewinding transcript entries, `asOf` documents,
    /// AND workspace files (via O(1) `WorkspaceStore::fork_workspace`) together.
    /// The append-only `audit_provenance_log` is NEVER rewound.
    pub fn fork_session(
        &self,
        ws_store: &WorkspaceStore,
        src_session_id: &SessionId,
        as_of_entry_id: &EntryId,
        new_session_id: Option<SessionId>,
    ) -> Result<ForkSessionReceipt> {
        let child_sid = new_session_id.unwrap_or_else(SessionId::generate);
        validate_identifier("src_session_id", src_session_id.as_str(), false)?;
        validate_identifier("as_of_entry_id", as_of_entry_id.as_str(), false)?;
        validate_identifier("new_session_id", child_sid.as_str(), false)?;
        let now = Utc::now().to_rfc3339();

        let snap = {
            let conn = self
                .conn
                .lock()
                .map_err(|_| KelsonError::Internal("sqlite mutex poisoned".to_string()))?;
            Self::load_fork_snapshot_sqlite(&conn, src_session_id, as_of_entry_id, &child_sid)?
        };

        let cleanup_orphaned_workspaces =
            |forked: &BTreeMap<String, (WorkspaceId, VersionId)>, err: &KelsonError| {
                if forked.is_empty() {
                    return;
                }
                let mut cleaned_up = Vec::new();
                let mut orphaned = Vec::new();
                for (mount, (dst_ws, dst_ver)) in forked {
                    match ws_store.delete_workspace(dst_ws) {
                        Ok(_) => cleaned_up.push(serde_json::json!({
                            "mount": mount,
                            "workspace_id": dst_ws.as_str(),
                            "version_id": dst_ver.as_str(),
                        })),
                        Err(del_err) => {
                            tracing::warn!(
                                child_session = %child_sid,
                                workspace_id = %dst_ws,
                                error = %del_err,
                                "failed to clean up orphaned forked workspace after fork_session failure"
                            );
                            orphaned.push(serde_json::json!({
                                "mount": mount,
                                "workspace_id": dst_ws.as_str(),
                                "version_id": dst_ver.as_str(),
                                "cleanup_error": del_err.to_string(),
                            }));
                        }
                    }
                }
                // Pass `None` for `workspace_id` because `dst_ws` is an ephemeral child workspace
                // (already deleted/cleaned up above) whose IDs are captured in the JSON detail;
                // recording `Some(dst_ws)` on `src_session_id` would permanently bind `src_session_id`
                // to a deleted/unowned workspace via `list_session_workspace_bindings`.
                let _ = self.append_audit_event(
                    "fork_session_failed",
                    Actor::System,
                    Some(src_session_id),
                    None,
                    serde_json::json!({
                        "child_session_id": child_sid.as_str(),
                        "as_of_entry_id": as_of_entry_id.as_str(),
                        "error": err.to_string(),
                        "cleaned_up_workspaces": cleaned_up,
                        "orphaned_workspaces": orphaned,
                    }),
                );
            };

        // Fork each bound workspace at its exact historical commit version (O(1)).
        let mut forked_workspaces = BTreeMap::new();
        for (mount, (src_ws, src_ver)) in snap.refs_snapshot {
            match ws_store.fork_workspace(&src_ws, &src_ver, None) {
                Ok((dst_ws, dst_commit)) => {
                    forked_workspaces.insert(mount, (dst_ws, dst_commit.id));
                }
                Err(err) => {
                    cleanup_orphaned_workspaces(&forked_workspaces, &err);
                    return Err(err);
                }
            }
        }

        let insert_args = ForkInsertArgs {
            child_sid: child_sid.clone(),
            src_session_id: src_session_id.clone(),
            as_of_entry_id: as_of_entry_id.clone(),
            as_of_seq: snap.as_of_seq,
            entries_to_copy: snap.entries_to_copy,
            docs_history: snap.docs_history,
            forked_workspaces: forked_workspaces.clone(),
            now,
        };

        let insert_res: Result<()> = {
            let mut conn = self
                .conn
                .lock()
                .map_err(|_| KelsonError::Internal("sqlite mutex poisoned".to_string()))?;
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| KelsonError::Storage(e.to_string()))?;
            let rec = Self::insert_fork_sqlite(&tx, insert_args)?;
            tx.commit()
                .map_err(|e| KelsonError::Storage(e.to_string()))?;
            self.enqueue_audit_records(std::slice::from_ref(&rec));
            Ok(())
        };
        if let Err(err) = insert_res {
            cleanup_orphaned_workspaces(&forked_workspaces, &err);
            return Err(err);
        }
        self.drain_audit_sinks();

        tracing::info!(
            parent = %src_session_id,
            child = %child_sid,
            as_of_entry = %as_of_entry_id,
            as_of_seq = snap.as_of_seq,
            "forked session"
        );
        Ok(ForkSessionReceipt {
            new_session_id: child_sid,
            parent_session_id: src_session_id.clone(),
            as_of_entry_id: as_of_entry_id.clone(),
            as_of_seq: snap.as_of_seq,
            documents: snap.docs_snapshot,
            forked_workspaces,
        })
    }

    fn load_fork_snapshot_sqlite(
        conn: &Connection,
        src_session_id: &SessionId,
        as_of_entry_id: &EntryId,
        child_sid: &SessionId,
    ) -> Result<ForkSnapshot> {
        // Pre-check that `child_sid` does not already exist BEFORE forking workspaces outside SQLite.
        let child_exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM sessions WHERE session_id = ?1",
                params![child_sid.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        if child_exists.is_some() {
            return Err(KelsonError::AlreadyExists(format!(
                "fork_session target session {child_sid} already exists"
            )));
        }

        let as_of_seq: i64 = conn
            .query_row(
                "SELECT seq FROM transcript_entries WHERE session_id = ?1 AND entry_id = ?2",
                params![src_session_id.as_str(), as_of_entry_id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| KelsonError::Storage(e.to_string()))?
            .ok_or_else(|| {
                KelsonError::NotFound(format!(
                    "entry {as_of_entry_id} in session {src_session_id}"
                ))
            })?;

        let mut estmt = conn
            .prepare(
                "SELECT seq, entry_id, role, content, created_at
                 FROM transcript_entries
                 WHERE session_id = ?1 AND seq <= ?2
                 ORDER BY seq ASC",
            )
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        let entries_to_copy: Vec<StoredEntry> = estmt
            .query_map(params![src_session_id.as_str(), as_of_seq], |row| {
                Ok(StoredEntry {
                    seq: row.get(0)?,
                    entry_id: EntryId::new(row.get::<_, String>(1)?),
                    role: row.get(2)?,
                    content: row.get(3)?,
                    created_at: row.get(4)?,
                })
            })
            .map_err(|e| KelsonError::Storage(e.to_string()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| KelsonError::Storage(e.to_string()))?;

        let mut dh_stmt = conn
            .prepare(
                "SELECT doc_key, entry_seq, payload_json
                 FROM session_documents
                 WHERE session_id = ?1 AND entry_seq <= ?2
                 ORDER BY entry_seq ASC",
            )
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        let docs_history: Vec<(String, i64, String)> = dh_stmt
            .query_map(params![src_session_id.as_str(), as_of_seq], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .map_err(|e| KelsonError::Storage(e.to_string()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| KelsonError::Storage(e.to_string()))?;

        let mut docs_snapshot = BTreeMap::new();
        for (k, _, v) in &docs_history {
            docs_snapshot.insert(k.clone(), serde_json::from_str(v)?);
        }

        let mut wh_stmt = conn
            .prepare(
                "SELECT mount_name, entry_seq, workspace_id, version_id
                 FROM workspace_refs
                 WHERE session_id = ?1 AND entry_seq <= ?2
                 ORDER BY entry_seq ASC",
            )
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        let refs_history: Vec<(String, i64, WorkspaceId, VersionId)> = wh_stmt
            .query_map(params![src_session_id.as_str(), as_of_seq], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    WorkspaceId::new(row.get::<_, String>(2)?),
                    VersionId::new(row.get::<_, String>(3)?),
                ))
            })
            .map_err(|e| KelsonError::Storage(e.to_string()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| KelsonError::Storage(e.to_string()))?;

        let mut refs_snapshot = BTreeMap::new();
        for (mount, _, ws_id, ver_id) in &refs_history {
            refs_snapshot.insert(mount.clone(), (ws_id.clone(), ver_id.clone()));
        }

        Ok(ForkSnapshot {
            as_of_seq,
            entries_to_copy,
            docs_history,
            docs_snapshot,
            refs_snapshot,
        })
    }

    fn insert_fork_sqlite(
        tx: &rusqlite::Transaction<'_>,
        args: ForkInsertArgs,
    ) -> Result<AuditRecord> {
        tx.execute(
            "INSERT INTO sessions (session_id, parent_session_id, forked_at_entry_id, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                args.child_sid.as_str(),
                args.src_session_id.as_str(),
                args.as_of_entry_id.as_str(),
                args.now
            ],
        )
        .map_err(|e| Self::map_sqlite_err("fork_session insert failed", e))?;

        for e in &args.entries_to_copy {
            tx.execute(
                "INSERT INTO transcript_entries (session_id, seq, entry_id, role, content, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    args.child_sid.as_str(),
                    e.seq,
                    e.entry_id.as_str(),
                    e.role,
                    e.content,
                    e.created_at
                ],
            )
            .map_err(|e| Self::map_sqlite_err("fork_session entry copy failed", e))?;
        }

        for (doc_key, entry_seq, payload_json) in &args.docs_history {
            tx.execute(
                "INSERT INTO session_documents (session_id, doc_key, entry_seq, payload_json)
                 VALUES (?1, ?2, ?3, ?4)",
                params![args.child_sid.as_str(), doc_key, entry_seq, payload_json],
            )
            .map_err(|e| Self::map_sqlite_err("fork_session doc copy failed", e))?;
        }

        // Bind ONLY the newly forked child workspaces at `as_of_seq` (never copy pre-fork parent
        // `workspace_id` rows into the child session, preserving scoped workspace AuthZ isolation).
        for (mount, (f_ws, f_ver)) in &args.forked_workspaces {
            tx.execute(
                "INSERT OR REPLACE INTO workspace_refs (session_id, mount_name, entry_seq, workspace_id, version_id)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    args.child_sid.as_str(),
                    mount,
                    args.as_of_seq,
                    f_ws.as_str(),
                    f_ver.as_str()
                ],
            )
            .map_err(|e| Self::map_sqlite_err("fork_session latest workspace_ref failed", e))?;
        }

        let mut forked_detail = BTreeMap::new();
        for (mount, (f_ws, f_ver)) in &args.forked_workspaces {
            forked_detail.insert(
                mount.as_str(),
                serde_json::json!({
                    "workspace_id": f_ws.as_str(),
                    "version_id": f_ver.as_str(),
                }),
            );
        }
        let (mut primary_ws, primary_ver) = args
            .forked_workspaces
            .values()
            .next()
            .map(|(w, v)| (Some(w.0.clone()), Some(v.0.clone())))
            .unwrap_or((None, None));
        if primary_ws.is_none() {
            primary_ws = tx
                .query_row(
                    "SELECT workspace_id FROM audit_provenance_log
                     WHERE session_id = ?1 AND workspace_id IS NOT NULL AND workspace_id != ''
                     ORDER BY seq DESC LIMIT 1",
                    params![args.src_session_id.as_str()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| KelsonError::Storage(e.to_string()))?;
        }

        let detail = serde_json::json!({
            "parent_session_id": args.src_session_id.as_str(),
            "as_of_entry_id": args.as_of_entry_id.as_str(),
            "as_of_seq": args.as_of_seq,
            "forked_workspaces": forked_detail,
        })
        .to_string();
        Self::append_audit_sqlite_tx(
            tx,
            Some(args.child_sid.as_str()),
            Some(args.as_of_entry_id.as_str()),
            "session_forked",
            primary_ws.as_deref(),
            primary_ver.as_deref(),
            "harness",
            &detail,
            &args.now,
        )
    }

    pub fn list_entries(&self, session_id: &SessionId) -> Result<Vec<StoredEntry>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KelsonError::Internal("sqlite mutex poisoned".to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT seq, entry_id, role, content, created_at
                 FROM transcript_entries WHERE session_id = ?1 ORDER BY seq ASC",
            )
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![session_id.as_str()], |row| {
                Ok(StoredEntry {
                    seq: row.get(0)?,
                    entry_id: EntryId::new(row.get::<_, String>(1)?),
                    role: row.get(2)?,
                    content: row.get(3)?,
                    created_at: row.get(4)?,
                })
            })
            .map_err(|e| KelsonError::Storage(e.to_string()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        Ok(rows)
    }

    pub fn register_checkpoint(&self, cp: &MachineCheckpoint) -> Result<()> {
        validate_identifier("checkpoint_id", cp.checkpoint_id.as_str(), false)?;
        validate_identifier("attachment_id", cp.attachment_id.as_str(), false)?;
        validate_identifier("bound_workspace_id", cp.bound_workspace_id.as_str(), false)?;
        validate_identifier("bound_version_id", cp.bound_version_id.as_str(), false)?;
        if cp.snapshot_uri.trim().is_empty() {
            return Err(KelsonError::InvalidArgument(
                "checkpoint snapshot_uri must not be empty".to_string(),
            ));
        }
        let now = Utc::now().to_rfc3339();
        {
            let mut conn = self
                .conn
                .lock()
                .map_err(|_| KelsonError::Internal("sqlite mutex poisoned".to_string()))?;
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| KelsonError::Storage(e.to_string()))?;
            tx.execute(
                "INSERT INTO machine_checkpoints
                 (checkpoint_id, attachment_id, snapshot_uri, bound_workspace_id, bound_version_id, spec_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    cp.checkpoint_id.as_str(),
                    cp.attachment_id.as_str(),
                    cp.snapshot_uri,
                    cp.bound_workspace_id.as_str(),
                    cp.bound_version_id.as_str(),
                    serde_json::to_string(&cp.spec)?,
                    cp.created_at.to_rfc3339(),
                ],
            )
            .map_err(|e| Self::map_sqlite_err("register_checkpoint failed", e))?;
            let rec = Self::append_audit_sqlite_tx(
                &tx,
                None,
                None,
                "checkpoint_registered",
                Some(cp.bound_workspace_id.as_str()),
                Some(cp.bound_version_id.as_str()),
                "system",
                &serde_json::json!({
                    "checkpoint_id": cp.checkpoint_id.as_str(),
                    "attachment_id": cp.attachment_id.as_str(),
                    "snapshot_uri": cp.snapshot_uri,
                })
                .to_string(),
                &now,
            )?;
            tx.commit()
                .map_err(|e| KelsonError::Storage(e.to_string()))?;
            self.enqueue_audit_records(std::slice::from_ref(&rec));
        }
        self.drain_audit_sinks();
        Ok(())
    }

    pub fn get_checkpoint(&self, checkpoint_id: &SnapshotId) -> Result<MachineCheckpoint> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KelsonError::Internal("sqlite mutex poisoned".to_string()))?;
        conn.query_row(
            "SELECT checkpoint_id, attachment_id, snapshot_uri, bound_workspace_id, bound_version_id, spec_json, created_at
             FROM machine_checkpoints WHERE checkpoint_id = ?1",
            params![checkpoint_id.as_str()],
            |row| {
                let spec_str: String = row.get(5)?;
                let created_str: String = row.get(6)?;
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    spec_str,
                    created_str,
                ))
            },
        )
        .optional()
        .map_err(|e| KelsonError::Storage(e.to_string()))?
        .map(|(cid, aid, uri, ws, ver, spec_str, created_str)| {
            parse_checkpoint_row(cid, aid, uri, ws, ver, &spec_str, &created_str)
        })
        .ok_or_else(|| KelsonError::NotFound(format!("checkpoint {checkpoint_id}")))?
    }

    pub fn audit_log(&self) -> Result<Vec<AuditRecord>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KelsonError::Internal("sqlite mutex poisoned".to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT seq, session_id, entry_id, action, workspace_id, version_id, actor, detail_json, prev_hash, entry_hash, created_at
                 FROM audit_provenance_log ORDER BY seq ASC",
            )
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(AuditRecord {
                    seq: row.get(0)?,
                    session_id: row.get(1)?,
                    entry_id: row.get(2)?,
                    action: row.get(3)?,
                    workspace_id: row.get(4)?,
                    version_id: row.get(5)?,
                    actor: row.get(6)?,
                    detail_json: row.get(7)?,
                    prev_hash: row.get(8)?,
                    entry_hash: row.get(9)?,
                    created_at: row.get(10)?,
                })
            })
            .map_err(|e| KelsonError::Storage(e.to_string()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        Ok(rows)
    }

    pub fn list_sessions(&self, limit: usize) -> Result<Vec<SessionSummary>> {
        let lim = i64::try_from(limit.clamp(1, 10_000)).unwrap_or(100);
        let conn = self
            .conn
            .lock()
            .map_err(|_| KelsonError::Internal("sqlite mutex poisoned".to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT s.session_id, s.parent_session_id, s.forked_at_entry_id, s.created_at,
                        (SELECT COUNT(*) FROM transcript_entries t WHERE t.session_id = s.session_id)
                 FROM sessions s
                 ORDER BY s.created_at DESC
                 LIMIT ?1",
            )
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![lim], |row| {
                let sid: String = row.get(0)?;
                let parent: Option<String> = row.get(1)?;
                let fork_entry: Option<String> = row.get(2)?;
                let created_at: String = row.get(3)?;
                let entry_count: i64 = row.get(4)?;
                Ok(SessionSummary {
                    session_id: SessionId::new(sid),
                    parent_session_id: parent.map(SessionId::new),
                    forked_at_entry_id: fork_entry.map(EntryId::new),
                    entry_count,
                    created_at,
                })
            })
            .map_err(|e| KelsonError::Storage(e.to_string()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        Ok(rows)
    }

    pub fn recent_audit(&self, limit: usize) -> Result<Vec<AuditRecord>> {
        let lim = i64::try_from(limit.clamp(1, 10_000)).unwrap_or(100);
        let conn = self
            .conn
            .lock()
            .map_err(|_| KelsonError::Internal("sqlite mutex poisoned".to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT seq, session_id, entry_id, action, workspace_id, version_id, actor, detail_json, prev_hash, entry_hash, created_at
                 FROM audit_provenance_log ORDER BY seq DESC LIMIT ?1",
            )
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        let mut rows = stmt
            .query_map(params![lim], |row| {
                Ok(AuditRecord {
                    seq: row.get(0)?,
                    session_id: row.get(1)?,
                    entry_id: row.get(2)?,
                    action: row.get(3)?,
                    workspace_id: row.get(4)?,
                    version_id: row.get(5)?,
                    actor: row.get(6)?,
                    detail_json: row.get(7)?,
                    prev_hash: row.get(8)?,
                    entry_hash: row.get(9)?,
                    created_at: row.get(10)?,
                })
            })
            .map_err(|e| KelsonError::Storage(e.to_string()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        rows.reverse();
        Ok(rows)
    }

    /// Streams and verifies the entire append-only audit hash chain (contiguous seq + BLAKE3).
    pub fn verify_audit_chain(&self) -> Result<usize> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KelsonError::Internal("sqlite mutex poisoned".to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT seq, session_id, entry_id, action, workspace_id, version_id, actor, detail_json, prev_hash, entry_hash, created_at
                 FROM audit_provenance_log ORDER BY seq ASC",
            )
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        let mut verifier = AuditChainVerifier::new();
        while let Some(row) = rows
            .next()
            .map_err(|e| KelsonError::Storage(e.to_string()))?
        {
            let rec = AuditRecord {
                seq: row
                    .get(0)
                    .map_err(|e| KelsonError::Storage(e.to_string()))?,
                session_id: row
                    .get(1)
                    .map_err(|e| KelsonError::Storage(e.to_string()))?,
                entry_id: row
                    .get(2)
                    .map_err(|e| KelsonError::Storage(e.to_string()))?,
                action: row
                    .get(3)
                    .map_err(|e| KelsonError::Storage(e.to_string()))?,
                workspace_id: row
                    .get(4)
                    .map_err(|e| KelsonError::Storage(e.to_string()))?,
                version_id: row
                    .get(5)
                    .map_err(|e| KelsonError::Storage(e.to_string()))?,
                actor: row
                    .get(6)
                    .map_err(|e| KelsonError::Storage(e.to_string()))?,
                detail_json: row
                    .get(7)
                    .map_err(|e| KelsonError::Storage(e.to_string()))?,
                prev_hash: row
                    .get(8)
                    .map_err(|e| KelsonError::Storage(e.to_string()))?,
                entry_hash: row
                    .get(9)
                    .map_err(|e| KelsonError::Storage(e.to_string()))?,
                created_at: row
                    .get(10)
                    .map_err(|e| KelsonError::Storage(e.to_string()))?,
            };
            verifier.verify_next(&rec)?;
        }
        let count = verifier.count;
        tracing::debug!(verified_records = count, "verified audit hash chain");
        Ok(count)
    }

    fn list_session_workspace_bindings(
        &self,
        session_ids: &[SessionId],
    ) -> Result<BTreeMap<String, BTreeSet<String>>> {
        if session_ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let conn = self
            .conn
            .lock()
            .map_err(|_| KelsonError::Internal("sqlite mutex poisoned".to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT w.workspace_id
                 FROM workspace_refs w
                 LEFT JOIN sessions s ON s.session_id = w.session_id
                 LEFT JOIN transcript_entries fe
                   ON fe.session_id = s.session_id AND fe.entry_id = s.forked_at_entry_id
                 WHERE w.session_id = ?1
                   AND (fe.seq IS NULL OR w.entry_seq >= fe.seq)
                 UNION
                 SELECT workspace_id FROM audit_provenance_log
                 WHERE session_id = ?1 AND workspace_id IS NOT NULL AND workspace_id != ''",
            )
            .map_err(|e| KelsonError::Storage(e.to_string()))?;
        let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for sid in session_ids {
            let rows = stmt
                .query_map(params![sid.as_str()], |row| row.get::<_, String>(0))
                .map_err(|e| KelsonError::Storage(e.to_string()))?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| KelsonError::Storage(e.to_string()))?;
            let mut set = BTreeSet::new();
            for ws in rows {
                if !ws.is_empty() {
                    set.insert(ws);
                }
            }
            if !set.is_empty() {
                out.insert(sid.0.clone(), set);
            }
        }
        Ok(out)
    }
}

impl TxStoreBackend for SqliteTxBackend {
    fn backend_name(&self) -> &'static str {
        "sqlite"
    }

    fn add_audit_sink(&self, sink: Arc<dyn AuditSink>) {
        if let Ok(mut guard) = self.audit_sinks.write() {
            guard.push(sink);
        }
    }

    fn create_session(&self, session_id: Option<SessionId>) -> Result<SessionId> {
        SqliteTxBackend::create_session(self, session_id)
    }

    fn append_audit_event(
        &self,
        event_type: &str,
        actor: Actor,
        session_id: Option<&SessionId>,
        workspace_id: Option<&WorkspaceId>,
        payload: serde_json::Value,
    ) -> Result<AuditRecord> {
        SqliteTxBackend::append_audit_event(
            self,
            event_type,
            actor,
            session_id,
            workspace_id,
            payload,
        )
    }

    fn list_audit_page(
        &self,
        before_seq: Option<i64>,
        event_type: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditRecord>> {
        SqliteTxBackend::list_audit_page(self, before_seq, event_type, limit)
    }

    fn commit_atomically(&self, req: SessionCommitRequest) -> Result<SessionCommitReceipt> {
        SqliteTxBackend::commit_atomically(self, req)
    }

    fn fork_session(
        &self,
        ws_store: &WorkspaceStore,
        src_session_id: &SessionId,
        as_of_entry_id: &EntryId,
        new_session_id: Option<SessionId>,
    ) -> Result<ForkSessionReceipt> {
        SqliteTxBackend::fork_session(
            self,
            ws_store,
            src_session_id,
            as_of_entry_id,
            new_session_id,
        )
    }

    fn list_entries(&self, session_id: &SessionId) -> Result<Vec<StoredEntry>> {
        SqliteTxBackend::list_entries(self, session_id)
    }

    fn register_checkpoint(&self, cp: &MachineCheckpoint) -> Result<()> {
        SqliteTxBackend::register_checkpoint(self, cp)
    }

    fn get_checkpoint(&self, checkpoint_id: &SnapshotId) -> Result<MachineCheckpoint> {
        SqliteTxBackend::get_checkpoint(self, checkpoint_id)
    }

    fn audit_log(&self) -> Result<Vec<AuditRecord>> {
        SqliteTxBackend::audit_log(self)
    }

    fn list_sessions(&self, limit: usize) -> Result<Vec<SessionSummary>> {
        SqliteTxBackend::list_sessions(self, limit)
    }

    fn recent_audit(&self, limit: usize) -> Result<Vec<AuditRecord>> {
        SqliteTxBackend::recent_audit(self, limit)
    }

    fn verify_audit_chain(&self) -> Result<usize> {
        SqliteTxBackend::verify_audit_chain(self)
    }

    fn list_session_workspace_bindings(
        &self,
        session_ids: &[SessionId],
    ) -> Result<BTreeMap<String, BTreeSet<String>>> {
        SqliteTxBackend::list_session_workspace_bindings(self, session_ids)
    }
}

/// Streaming verifier for the `kelson-audit-v1` BLAKE3 append-only audit hash chain.
pub struct AuditChainVerifier {
    expected_prev: String,
    expected_seq: i64,
    count: usize,
}

impl Default for AuditChainVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditChainVerifier {
    pub fn new() -> Self {
        Self {
            expected_prev: "GENESIS".to_string(),
            expected_seq: 1,
            count: 0,
        }
    }

    pub fn count(&self) -> usize {
        self.count
    }

    pub fn verify_next(&mut self, rec: &AuditRecord) -> Result<()> {
        if rec.seq != self.expected_seq {
            return Err(KelsonError::ChecksumMismatch {
                id: format!("audit seq gap at {}", rec.seq),
                expected: self.expected_seq.to_string(),
                actual: rec.seq.to_string(),
            });
        }
        if rec.prev_hash != self.expected_prev {
            return Err(KelsonError::ChecksumMismatch {
                id: format!("audit seq {}", rec.seq),
                expected: self.expected_prev.clone(),
                actual: rec.prev_hash.clone(),
            });
        }
        let recomputed = TxStore::compute_audit_hash(
            rec.seq,
            &rec.prev_hash,
            rec.session_id.as_deref(),
            rec.entry_id.as_deref(),
            &rec.action,
            rec.workspace_id.as_deref(),
            rec.version_id.as_deref(),
            &rec.actor,
            &rec.detail_json,
            &rec.created_at,
        );
        if recomputed != rec.entry_hash {
            return Err(KelsonError::ChecksumMismatch {
                id: format!("audit seq {}", rec.seq),
                expected: recomputed,
                actual: rec.entry_hash.clone(),
            });
        }
        self.expected_prev = rec.entry_hash.clone();
        self.expected_seq += 1;
        self.count += 1;
        Ok(())
    }
}

/// Parses persisted checkpoint row columns into a typed [`MachineCheckpoint`].
pub fn parse_checkpoint_row(
    cid: String,
    aid: String,
    uri: String,
    ws: String,
    ver: String,
    spec_str: &str,
    created_str: &str,
) -> Result<MachineCheckpoint> {
    let spec: ComputeSpec = serde_json::from_str(spec_str)?;
    let created_at = DateTime::parse_from_rfc3339(created_str)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|e| {
            KelsonError::Storage(format!(
                "corrupt checkpoint created_at '{created_str}': {e}"
            ))
        })?;
    Ok(MachineCheckpoint {
        checkpoint_id: SnapshotId::new(cid),
        attachment_id: AttachmentId::new(aid),
        snapshot_uri: uri,
        bound_workspace_id: WorkspaceId::new(ws),
        bound_version_id: VersionId::new(ver),
        spec,
        created_at,
    })
}

/// Convenience helper mirroring the `commit_atomically` helper from the API blueprint.
pub fn make_simple_workspace_tx(
    ws_store: &WorkspaceStore,
    ws_id: &WorkspaceId,
    branch: &BranchName,
    actor: Actor,
) -> Result<WorkspaceTx> {
    let prov = Provenance {
        session_id: None,
        entry_id: None,
        tool_call_id: None,
        compute_id: None,
        actor,
        timestamp: Utc::now(),
    };
    ws_store.begin(ws_id, branch, prov)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kelson_core::InMemoryObjectStore;

    #[test]
    fn atomic_commit_and_as_of_fork_keep_audit_immutable() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = TxStore::open_in_memory().unwrap();
        assert_eq!(tx_store.backend_name(), "sqlite");
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let sid = tx_store.create_session(None).unwrap();

        // Turn 1: write plan v1 + document v1
        let mut wtx1 = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        wtx1.write("plan.md", b"v1 plan", false).unwrap();
        let r1 = tx_store
            .commit_atomically(SessionCommitRequest {
                session_id: sid.clone(),
                entry: TranscriptEntry {
                    entry_id: EntryId::new("e1"),
                    role: "assistant".to_string(),
                    content: "created v1".to_string(),
                },
                documents: BTreeMap::from([(
                    "plan_meta".to_string(),
                    serde_json::json!({"rev": 1}),
                )]),
                workspace_txs: BTreeMap::from([("main".to_string(), wtx1)]),
                workspace_refs: BTreeMap::new(),
                commit_message: "v1".to_string(),
                actor: Actor::Model,
            })
            .unwrap();

        // Turn 2: evolve plan to v2 + document v2
        let mut wtx2 = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        wtx2.write("plan.md", b"v2 evolved", false).unwrap();
        let _r2 = tx_store
            .commit_atomically(SessionCommitRequest {
                session_id: sid.clone(),
                entry: TranscriptEntry {
                    entry_id: EntryId::new("e2"),
                    role: "assistant".to_string(),
                    content: "updated v2".to_string(),
                },
                documents: BTreeMap::from([(
                    "plan_meta".to_string(),
                    serde_json::json!({"rev": 2}),
                )]),
                workspace_txs: BTreeMap::from([("main".to_string(), wtx2)]),
                workspace_refs: BTreeMap::new(),
                commit_message: "v2".to_string(),
                actor: Actor::Model,
            })
            .unwrap();

        let audit_before_fork = tx_store.audit_log().unwrap().len();

        // Fork session asOf e1 -> BOTH document AND workspace files rewind together!
        let forked = tx_store
            .fork_session(&ws_store, &sid, &EntryId::new("e1"), None)
            .unwrap();
        assert_eq!(forked.documents["plan_meta"], serde_json::json!({"rev": 1}));
        let (f_ws, f_ver) = &forked.forked_workspaces["main"];
        assert_eq!(
            ws_store.read_text(f_ws, f_ver, "plan.md").unwrap(),
            "v1 plan"
        );
        assert_eq!(
            r1.workspace_versions["main"].1,
            ws_store.load_commit(f_ws, f_ver).unwrap().parents[0]
        );

        // Main branch remains untouched at v2.
        let main_head = ws_store.head(&ws, &main).unwrap();
        assert_eq!(
            ws_store.read_text(&ws, &main_head, "plan.md").unwrap(),
            "v2 evolved"
        );

        // Append-only audit log grew instead of rewinding, and hash chain verifies.
        let verified_count = tx_store.verify_audit_chain().unwrap();
        assert_eq!(verified_count, audit_before_fork + 1);
    }

    #[test]
    fn append_audit_event_and_cursor_pagination_verify_chain() {
        let tx_store = TxStore::open_in_memory().unwrap();
        let sid = tx_store.create_session(None).unwrap();
        let ws = WorkspaceId::new("ws_audit_test");

        let r1 = tx_store
            .append_audit_event(
                "workspace_write",
                Actor::Model,
                Some(&sid),
                Some(&ws),
                serde_json::json!({"path": "a.txt"}),
            )
            .unwrap();
        let r2 = tx_store
            .append_audit_event(
                "auth_failure",
                Actor::Human,
                None,
                None,
                serde_json::json!({"reason": "invalid_token"}),
            )
            .unwrap();
        let r3 = tx_store
            .append_audit_event(
                "workspace_write",
                Actor::Harness,
                Some(&sid),
                Some(&ws),
                serde_json::json!({"path": "b.txt"}),
            )
            .unwrap();
        let r4 = tx_store
            .append_audit_event(
                "mcp_call",
                Actor::Model,
                Some(&sid),
                Some(&ws),
                serde_json::json!({"tool": "workspace_read"}),
            )
            .unwrap();

        assert_eq!(r2.prev_hash, r1.entry_hash);
        assert_eq!(r3.prev_hash, r2.entry_hash);
        assert_eq!(r4.prev_hash, r3.entry_hash);
        assert_eq!(tx_store.verify_audit_chain().unwrap(), 5);

        // Cursor pagination newest-first across all events (2 per page).
        let p1 = tx_store.list_audit_page(None, None, 2).unwrap();
        assert_eq!(p1.len(), 2);
        assert_eq!(p1[0].seq, r4.seq);
        assert_eq!(p1[1].seq, r3.seq);

        let p2 = tx_store
            .list_audit_page(Some(p1.last().unwrap().seq), None, 2)
            .unwrap();
        assert_eq!(p2.len(), 2);
        assert_eq!(p2[0].seq, r2.seq);
        assert_eq!(p2[1].seq, r1.seq);

        // Filtered by event_type.
        let writes = tx_store
            .list_audit_page(None, Some("workspace_write"), 10)
            .unwrap();
        assert_eq!(writes.len(), 2);
        assert_eq!(writes[0].seq, r3.seq);
        assert_eq!(writes[1].seq, r1.seq);

        // Empty event_type is rejected cleanly.
        assert!(matches!(
            tx_store.append_audit_event("  ", Actor::System, None, None, serde_json::json!({})),
            Err(KelsonError::InvalidArgument(_))
        ));
    }

    #[test]
    fn commit_atomically_logs_compensation_audit_if_db_fails_after_workspace_commit() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = TxStore::open_in_memory().unwrap();
        let ws = ws_store.create_workspace(None).unwrap().workspace_id;
        let main = BranchName::main_branch();
        let sid = tx_store.create_session(None).unwrap();

        // First commit with entry_id "dup" succeeds.
        let mut wtx1 = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        wtx1.write("a.txt", b"v1", false).unwrap();
        tx_store
            .commit_atomically(SessionCommitRequest {
                session_id: sid.clone(),
                entry: TranscriptEntry {
                    entry_id: EntryId::new("dup"),
                    role: "assistant".to_string(),
                    content: "first".to_string(),
                },
                documents: BTreeMap::new(),
                workspace_txs: BTreeMap::from([("main".to_string(), wtx1)]),
                workspace_refs: BTreeMap::new(),
                commit_message: "first".to_string(),
                actor: Actor::Model,
            })
            .unwrap();

        // Second commit with duplicate entry_id "dup" fails inside SQLite AFTER wtx2 commits ->
        // must record a best-effort `commit_atomically_failed` compensation audit record.
        let mut wtx2 = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        wtx2.write("a.txt", b"v2", false).unwrap();
        let err = tx_store
            .commit_atomically(SessionCommitRequest {
                session_id: sid.clone(),
                entry: TranscriptEntry {
                    entry_id: EntryId::new("dup"),
                    role: "assistant".to_string(),
                    content: "duplicate".to_string(),
                },
                documents: BTreeMap::new(),
                workspace_txs: BTreeMap::from([("main".to_string(), wtx2)]),
                workspace_refs: BTreeMap::new(),
                commit_message: "second".to_string(),
                actor: Actor::Model,
            })
            .unwrap_err();
        assert!(matches!(err, KelsonError::AlreadyExists(_)));

        let comp = tx_store
            .list_audit_page(None, Some("commit_atomically_failed"), 10)
            .unwrap();
        assert_eq!(comp.len(), 1);
        assert!(comp[0].detail_json.contains("unlinked_workspace_commits"));
        assert!(tx_store.verify_audit_chain().unwrap() >= 3);
    }

    #[test]
    fn audit_chain_blocks_and_detects_actor_tampering_and_delimiter_collisions() {
        let tx_store = TxStore::open_in_memory().unwrap();
        let _sid = tx_store.create_session(None).unwrap();

        let h1 = TxStore::compute_audit_hash(
            1,
            "GENESIS",
            Some("a|b"),
            Some("c"),
            "act",
            None,
            Some(""),
            "model",
            "{}",
            "2026-01-01T00:00:00Z",
        );
        let h2 = TxStore::compute_audit_hash(
            1,
            "GENESIS",
            Some("a"),
            Some("b|c"),
            "act",
            Some(""),
            None,
            "model",
            "{}",
            "2026-01-01T00:00:00Z",
        );
        assert_ne!(h1, h2);

        // Append-only trigger blocks UPDATE directly.
        {
            let TxInner::Sqlite(ref sq) = tx_store.inner else {
                panic!("expected sqlite backend");
            };
            let conn = sq.conn.lock().unwrap();
            assert!(
                conn.execute("UPDATE audit_provenance_log SET actor = 'human'", [])
                    .is_err()
            );
            // Even if trigger is dropped by a DB admin, verify_audit_chain catches actor forgery.
            conn.execute_batch("DROP TRIGGER trg_audit_no_update;")
                .unwrap();
            conn.execute("UPDATE audit_provenance_log SET actor = 'human'", [])
                .unwrap();
        }
        assert!(matches!(
            tx_store.verify_audit_chain(),
            Err(KelsonError::ChecksumMismatch { .. })
        ));
    }

    #[test]
    fn audit_sink_receives_every_committed_record_in_chain_order() {
        struct RecordingSink(Mutex<Vec<AuditRecord>>);
        impl AuditSink for RecordingSink {
            fn on_audit_record(&self, record: &AuditRecord) {
                self.0.lock().unwrap().push(record.clone());
            }
        }

        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = TxStore::open_in_memory().unwrap();
        let sink = Arc::new(RecordingSink(Mutex::new(Vec::new())));
        tx_store.add_audit_sink(Arc::clone(&sink) as Arc<dyn AuditSink>);

        let ws = ws_store.create_workspace(None).unwrap().workspace_id;
        let main = BranchName::main_branch();
        let sid = SessionId::new("sess_sink");

        // Implicit session creation + commit emits 2 chained records.
        let mut wtx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        wtx.write("f.txt", b"hello", false).unwrap();
        let receipt = tx_store
            .commit_atomically(SessionCommitRequest {
                session_id: sid.clone(),
                entry: TranscriptEntry {
                    entry_id: EntryId::new("e1"),
                    role: "assistant".to_string(),
                    content: "ok".to_string(),
                },
                documents: BTreeMap::new(),
                workspace_txs: BTreeMap::from([("main".to_string(), wtx)]),
                workspace_refs: BTreeMap::new(),
                commit_message: "c1".to_string(),
                actor: Actor::Model,
            })
            .unwrap();

        // Explicit audit event, fork, and checkpoint.
        tx_store
            .append_audit_event(
                "custom_op",
                Actor::Harness,
                Some(&sid),
                Some(&ws),
                serde_json::json!({"ok": true}),
            )
            .unwrap();
        let fork = tx_store
            .fork_session(&ws_store, &sid, &EntryId::new("e1"), None)
            .unwrap();
        tx_store
            .register_checkpoint(&MachineCheckpoint {
                checkpoint_id: SnapshotId::new("snap_1"),
                attachment_id: AttachmentId::new("att_1"),
                snapshot_uri: "file:///tmp/snap".to_string(),
                bound_workspace_id: ws.clone(),
                bound_version_id: receipt.workspace_versions["main"].1.clone(),
                spec: ComputeSpec::default(),
                created_at: Utc::now(),
            })
            .unwrap();

        // Failed create_session (duplicate session ID) MUST NOT emit to sink.
        assert!(tx_store.create_session(Some(sid.clone())).is_err());

        let persisted = tx_store.audit_log().unwrap();
        let streamed = sink.0.lock().unwrap().clone();
        assert_eq!(streamed.len(), persisted.len());
        assert_eq!(streamed.len(), 5);
        for (a, b) in streamed.iter().zip(persisted.iter()) {
            assert_eq!(a.seq, b.seq);
            assert_eq!(a.action, b.action);
            assert_eq!(a.entry_hash, b.entry_hash);
            assert_eq!(a.prev_hash, b.prev_hash);
        }
        assert_eq!(tx_store.verify_audit_chain().unwrap(), 5);

        // session_forked audit record must record non-NULL forked workspace_id and version_id.
        let fork_audit = persisted
            .iter()
            .find(|r| r.action == "session_forked")
            .expect("session_forked audit row");
        let (forked_ws, forked_ver) = &fork.forked_workspaces["main"];
        assert_eq!(fork_audit.workspace_id.as_deref(), Some(forked_ws.as_str()));
        assert_eq!(fork_audit.version_id.as_deref(), Some(forked_ver.as_str()));

        // Indexed list_session_workspace_bindings resolves both parent and forked sessions.
        let bindings = tx_store
            .list_session_workspace_bindings(&[sid.clone(), fork.new_session_id.clone()])
            .unwrap();
        assert_eq!(
            bindings.get(sid.as_str()).cloned().unwrap_or_default(),
            BTreeSet::from([ws.0.clone()])
        );
        assert_eq!(
            bindings
                .get(fork.new_session_id.as_str())
                .cloned()
                .unwrap_or_default(),
            BTreeSet::from([forked_ws.0.clone()])
        );
    }

    #[test]
    fn custom_tx_store_backend_delegates_cleanly() {
        struct WrappingBackend {
            inner: SqliteTxBackend,
        }
        impl TxStoreBackend for WrappingBackend {
            fn backend_name(&self) -> &'static str {
                "custom-test"
            }
            fn add_audit_sink(&self, sink: Arc<dyn AuditSink>) {
                TxStoreBackend::add_audit_sink(&self.inner, sink);
            }
            fn create_session(&self, session_id: Option<SessionId>) -> Result<SessionId> {
                TxStoreBackend::create_session(&self.inner, session_id)
            }
            fn append_audit_event(
                &self,
                event_type: &str,
                actor: Actor,
                session_id: Option<&SessionId>,
                workspace_id: Option<&WorkspaceId>,
                payload: serde_json::Value,
            ) -> Result<AuditRecord> {
                TxStoreBackend::append_audit_event(
                    &self.inner,
                    event_type,
                    actor,
                    session_id,
                    workspace_id,
                    payload,
                )
            }
            fn list_audit_page(
                &self,
                before_seq: Option<i64>,
                event_type: Option<&str>,
                limit: usize,
            ) -> Result<Vec<AuditRecord>> {
                TxStoreBackend::list_audit_page(&self.inner, before_seq, event_type, limit)
            }
            fn commit_atomically(&self, req: SessionCommitRequest) -> Result<SessionCommitReceipt> {
                TxStoreBackend::commit_atomically(&self.inner, req)
            }
            fn fork_session(
                &self,
                ws_store: &WorkspaceStore,
                src_session_id: &SessionId,
                as_of_entry_id: &EntryId,
                new_session_id: Option<SessionId>,
            ) -> Result<ForkSessionReceipt> {
                TxStoreBackend::fork_session(
                    &self.inner,
                    ws_store,
                    src_session_id,
                    as_of_entry_id,
                    new_session_id,
                )
            }
            fn list_entries(&self, session_id: &SessionId) -> Result<Vec<StoredEntry>> {
                TxStoreBackend::list_entries(&self.inner, session_id)
            }
            fn register_checkpoint(&self, cp: &MachineCheckpoint) -> Result<()> {
                TxStoreBackend::register_checkpoint(&self.inner, cp)
            }
            fn get_checkpoint(&self, checkpoint_id: &SnapshotId) -> Result<MachineCheckpoint> {
                TxStoreBackend::get_checkpoint(&self.inner, checkpoint_id)
            }
            fn audit_log(&self) -> Result<Vec<AuditRecord>> {
                TxStoreBackend::audit_log(&self.inner)
            }
            fn list_sessions(&self, limit: usize) -> Result<Vec<SessionSummary>> {
                TxStoreBackend::list_sessions(&self.inner, limit)
            }
            fn recent_audit(&self, limit: usize) -> Result<Vec<AuditRecord>> {
                TxStoreBackend::recent_audit(&self.inner, limit)
            }
            fn verify_audit_chain(&self) -> Result<usize> {
                TxStoreBackend::verify_audit_chain(&self.inner)
            }
        }

        let backend = Arc::new(WrappingBackend {
            inner: SqliteTxBackend::open_in_memory().unwrap(),
        });
        let tx = TxStore::from_backend(backend);
        assert_eq!(tx.backend_name(), "custom-test");

        let sid = tx.create_session(Some(SessionId::new("s-custom"))).unwrap();
        let ws = WorkspaceId::new("ws-custom");
        tx.append_audit_event(
            "custom.event",
            Actor::System,
            Some(&sid),
            Some(&ws),
            serde_json::json!({"k": "v"}),
        )
        .unwrap();
        assert_eq!(
            tx.session_workspace_bindings(&sid).unwrap(),
            BTreeSet::from(["ws-custom".to_string()])
        );
        assert_eq!(tx.verify_audit_chain().unwrap(), 2);
    }

    #[test]
    fn forked_session_at_later_entry_does_not_inherit_parent_workspace_binding() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = TxStore::open_in_memory().unwrap();
        let ws_parent = ws_store.create_workspace(None).unwrap().workspace_id;
        let main = BranchName::main_branch();
        let parent_sid = tx_store.create_session(None).unwrap();

        // Turn 1
        let mut wtx1 = ws_store
            .begin(&ws_parent, &main, Provenance::system())
            .unwrap();
        wtx1.write("a.txt", b"v1", false).unwrap();
        tx_store
            .commit_atomically(SessionCommitRequest {
                session_id: parent_sid.clone(),
                entry: TranscriptEntry {
                    entry_id: EntryId::new("e1"),
                    role: "assistant".to_string(),
                    content: "turn 1".to_string(),
                },
                documents: BTreeMap::new(),
                workspace_txs: BTreeMap::from([("main".to_string(), wtx1)]),
                workspace_refs: BTreeMap::new(),
                commit_message: "t1".to_string(),
                actor: Actor::Model,
            })
            .unwrap();

        // Turn 2
        let mut wtx2 = ws_store
            .begin(&ws_parent, &main, Provenance::system())
            .unwrap();
        wtx2.write("a.txt", b"v2", false).unwrap();
        tx_store
            .commit_atomically(SessionCommitRequest {
                session_id: parent_sid.clone(),
                entry: TranscriptEntry {
                    entry_id: EntryId::new("e2"),
                    role: "assistant".to_string(),
                    content: "turn 2".to_string(),
                },
                documents: BTreeMap::new(),
                workspace_txs: BTreeMap::from([("main".to_string(), wtx2)]),
                workspace_refs: BTreeMap::new(),
                commit_message: "t2".to_string(),
                actor: Actor::Model,
            })
            .unwrap();

        // Fork at e2 (seq 2 > seq 1): child bindings MUST contain ONLY ws_child, NEVER ws_parent!
        let fork = tx_store
            .fork_session(&ws_store, &parent_sid, &EntryId::new("e2"), None)
            .unwrap();
        let (ws_child, _) = &fork.forked_workspaces["main"];
        assert_ne!(ws_child, &ws_parent);
        let child_bindings = tx_store
            .session_workspace_bindings(&fork.new_session_id)
            .unwrap();
        assert_eq!(
            child_bindings,
            BTreeSet::from([ws_child.0.clone()]),
            "forked child session must not inherit parent workspace_id"
        );

        // Pre-check duplicate child_sid rejects BEFORE creating any orphaned workspace!
        let ws_count_before = ws_store.list_workspaces().unwrap().len();
        let dup_err = tx_store
            .fork_session(
                &ws_store,
                &parent_sid,
                &EntryId::new("e2"),
                Some(fork.new_session_id.clone()),
            )
            .unwrap_err();
        assert!(matches!(dup_err, KelsonError::AlreadyExists(_)));
        assert_eq!(
            ws_store.list_workspaces().unwrap().len(),
            ws_count_before,
            "duplicate child_sid must not leak an orphaned forked workspace"
        );
    }

    #[test]
    fn commit_atomically_logs_compensation_audit_when_second_mount_commit_fails() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = TxStore::open_in_memory().unwrap();
        let ws_a = ws_store.create_workspace(None).unwrap().workspace_id;
        let ws_b = ws_store.create_workspace(None).unwrap().workspace_id;
        let main = BranchName::main_branch();
        let sid = tx_store.create_session(None).unwrap();

        let mut wtx_a = ws_store.begin(&ws_a, &main, Provenance::system()).unwrap();
        wtx_a.write("a.txt", b"ok", false).unwrap();

        // Begin wtx_b on ws_b, then advance ws_b concurrently so wtx_b.commit() fails with Conflict!
        let mut wtx_b = ws_store.begin(&ws_b, &main, Provenance::system()).unwrap();
        wtx_b.write("b.txt", b"stale", false).unwrap();
        let mut racer = ws_store.begin(&ws_b, &main, Provenance::system()).unwrap();
        racer.write("b.txt", b"winner", false).unwrap();
        racer.commit("race winner").unwrap();

        let mut txs = BTreeMap::new();
        txs.insert("a-first".to_string(), wtx_a);
        txs.insert("b-second".to_string(), wtx_b);

        let err = tx_store
            .commit_atomically(SessionCommitRequest {
                session_id: sid.clone(),
                entry: TranscriptEntry {
                    entry_id: EntryId::new("e-partial"),
                    role: "assistant".to_string(),
                    content: "multi-mount".to_string(),
                },
                documents: BTreeMap::new(),
                workspace_txs: txs,
                workspace_refs: BTreeMap::new(),
                commit_message: "multi".to_string(),
                actor: Actor::Model,
            })
            .unwrap_err();
        assert!(matches!(err, KelsonError::Conflict(_)));

        let comp = tx_store
            .list_audit_page(None, Some("commit_atomically_failed"), 10)
            .unwrap();
        assert_eq!(comp.len(), 1);
        assert!(comp[0].detail_json.contains("a-first"));
        assert!(comp[0].detail_json.contains("b-second"));
        assert!(tx_store.verify_audit_chain().unwrap() >= 2);
    }

    #[test]
    fn concurrent_audit_writers_deliver_strictly_ordered_chain_to_streaming_sink() {
        struct StreamingVerifierSink {
            verifier: Mutex<AuditChainVerifier>,
            error: Mutex<Option<String>>,
        }
        impl AuditSink for StreamingVerifierSink {
            fn on_audit_record(&self, record: &AuditRecord) {
                let mut v = self.verifier.lock().unwrap();
                if let Err(e) = v.verify_next(record) {
                    let mut err = self.error.lock().unwrap();
                    if err.is_none() {
                        *err = Some(format!("seq={} err={e}", record.seq));
                    }
                }
            }
        }

        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let sink = Arc::new(StreamingVerifierSink {
            verifier: Mutex::new(AuditChainVerifier::new()),
            error: Mutex::new(None),
        });
        tx_store.add_audit_sink(Arc::clone(&sink) as Arc<dyn AuditSink>);

        let threads = 8usize;
        let per_thread = 25usize;
        let barrier = Arc::new(std::sync::Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for t in 0..threads {
            let tx = Arc::clone(&tx_store);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                for i in 0..per_thread {
                    tx.append_audit_event(
                        "concurrent_evt",
                        Actor::Harness,
                        None,
                        None,
                        serde_json::json!({"t": t, "i": i}),
                    )
                    .unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        assert!(
            sink.error.lock().unwrap().is_none(),
            "streaming sink observed out-of-order or invalid audit record: {:?}",
            *sink.error.lock().unwrap()
        );
        assert_eq!(sink.verifier.lock().unwrap().count(), threads * per_thread);
        assert_eq!(tx_store.verify_audit_chain().unwrap(), threads * per_thread);
    }

    #[test]
    fn tx_store_validates_identifiers_on_session_commit_and_checkpoint() {
        let tx_store = TxStore::open_in_memory().unwrap();
        for bad in ["", "a/b", "../escape", "bad\\id"] {
            assert!(matches!(
                tx_store.create_session(Some(SessionId::new(bad))),
                Err(KelsonError::InvalidArgument(_))
            ));
            assert!(matches!(
                tx_store.commit_atomically(SessionCommitRequest {
                    session_id: SessionId::new(bad),
                    entry: TranscriptEntry {
                        entry_id: EntryId::new("e1"),
                        role: "assistant".to_string(),
                        content: "hi".to_string(),
                    },
                    documents: BTreeMap::new(),
                    workspace_txs: BTreeMap::new(),
                    workspace_refs: BTreeMap::new(),
                    commit_message: "m".to_string(),
                    actor: Actor::Model,
                }),
                Err(KelsonError::InvalidArgument(_))
            ));
            assert!(matches!(
                tx_store.register_checkpoint(&MachineCheckpoint {
                    checkpoint_id: SnapshotId::new(bad),
                    attachment_id: AttachmentId::new("att_1"),
                    snapshot_uri: "file:///tmp/snap".to_string(),
                    bound_workspace_id: WorkspaceId::new("ws_1"),
                    bound_version_id: VersionId::new("v1"),
                    spec: ComputeSpec::default(),
                    created_at: Utc::now(),
                }),
                Err(KelsonError::InvalidArgument(_))
            ));
        }
        // Empty snapshot_uri rejected on register_checkpoint.
        assert!(matches!(
            tx_store.register_checkpoint(&MachineCheckpoint {
                checkpoint_id: SnapshotId::new("cp_ok"),
                attachment_id: AttachmentId::new("att_1"),
                snapshot_uri: "   ".to_string(),
                bound_workspace_id: WorkspaceId::new("ws_1"),
                bound_version_id: VersionId::new("v1"),
                spec: ComputeSpec::default(),
                created_at: Utc::now(),
            }),
            Err(KelsonError::InvalidArgument(_))
        ));
    }

    #[test]
    fn fork_session_failed_audit_does_not_bind_src_session_to_deleted_child_workspace() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = TxStore::open_in_memory().unwrap();

        let ws_a = WorkspaceId::new("ws_fork_ok");
        let ws_b = WorkspaceId::new("ws_fork_missing_commit");
        let c_a = ws_store.create_workspace(Some(ws_a.clone())).unwrap();
        let _c_b = ws_store.create_workspace(Some(ws_b.clone())).unwrap();

        let src_sid = tx_store.create_session(None).unwrap();
        let mut refs = BTreeMap::new();
        refs.insert("a".to_string(), (ws_a.clone(), c_a.id.clone()));
        refs.insert(
            "b".to_string(),
            (ws_b.clone(), VersionId::new("missing_commit_v1")),
        );
        tx_store
            .commit_atomically(SessionCommitRequest {
                session_id: src_sid.clone(),
                entry: TranscriptEntry {
                    entry_id: EntryId::new("e1"),
                    role: "assistant".to_string(),
                    content: "bound two workspaces".to_string(),
                },
                documents: BTreeMap::new(),
                workspace_txs: BTreeMap::new(),
                workspace_refs: refs,
                commit_message: "bind".to_string(),
                actor: Actor::Model,
            })
            .unwrap();

        let ws_count_before = ws_store.list_workspaces().unwrap().len();
        // Forking mount "a" succeeds (creating an ephemeral child workspace), then mount "b" fails,
        // triggering cleanup_orphaned_workspaces and appending `fork_session_failed`.
        let err = tx_store
            .fork_session(&ws_store, &src_sid, &EntryId::new("e1"), None)
            .unwrap_err();
        assert!(matches!(err, KelsonError::NotFound(_)));
        assert_eq!(
            ws_store.list_workspaces().unwrap().len(),
            ws_count_before,
            "ephemeral forked workspace must be cleaned up on partial fork failure"
        );

        let audit = tx_store.audit_log().unwrap();
        let fail_rec = audit
            .iter()
            .find(|r| r.action == "fork_session_failed")
            .expect("fork_session_failed audit record must be emitted");
        assert_eq!(fail_rec.session_id.as_deref(), Some(src_sid.as_str()));
        assert_eq!(
            fail_rec.workspace_id, None,
            "fork_session_failed must record workspace_id=None instead of deleted ephemeral child workspace"
        );
        let detail: serde_json::Value = serde_json::from_str(&fail_rec.detail_json).unwrap();
        let cleaned = detail["cleaned_up_workspaces"].as_array().unwrap();
        assert_eq!(cleaned.len(), 1);
        let ephemeral_ws = cleaned[0]["workspace_id"].as_str().unwrap().to_string();

        // src_sid's workspace bindings must NOT contain the deleted ephemeral child workspace!
        let bindings = tx_store.session_workspace_bindings(&src_sid).unwrap();
        assert!(bindings.contains(ws_a.as_str()));
        assert!(bindings.contains(ws_b.as_str()));
        assert!(
            !bindings.contains(&ephemeral_ws),
            "src_session_id must not be bound to deleted ephemeral workspace {ephemeral_ws}: {bindings:?}"
        );
        assert!(tx_store.verify_audit_chain().unwrap() >= 2);
    }
}
