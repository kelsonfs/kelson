//! Kelson `ublk` CoW pool client, `TieredChunkStore` -> `ChunkReadProvider` bridge,
//! and one-time thin ext4 volume ingestion / O(1) empty volume helpers.
//!
//! Bridges:
//! - [`TieredChunkReadProvider`] + [`manifest_to_sparse_chunk_map`] so Zero-VM
//!   [`kelson_fs::ChunkMapExt4Reader`], [`kelson_fs::ZeroVmExt4Volume`], and
//!   [`kelson_fs::diff_chunk_volumes`] operate directly over any GCS/S3/NVMe
//!   [`TieredVolumeManifest`].
//! - [`UblkTieredPoolClient`] + [`spawn_ublkd_tiered`] speaking `kelson-ublkd`'s Unix-socket
//!   JSON RPC protocol (`status`, `bind_tiered`, `commit_tiered`, `unbind_tiered`, `stats_tiered`,
//!   `flush`, `shutdown`) with paired Source (`2 * pair_idx`, 16 GiB) + Scratch
//!   (`2 * pair_idx + 1`, 32 GiB) slots.
//! - [`ingest_dir_to_tiered_manifest`] (one-time base import via `mke2fs` + `SEEK_DATA`,
//!   never called on attach or fork) and [`create_empty_tiered_manifest`] (O(1) cached
//!   formatted thin ext4 manifests for empty 16 GiB Source / 32 GiB Scratch volumes).

use kelson_block::tiered::{
    CHUNK_SIZE, ChunkLoc, ChunkStore, ChunkStoreStats, DEFAULT_SCRATCH_VOLUME_BYTES,
    DEFAULT_SOURCE_VOLUME_BYTES, TieredChunkStore, TieredVolumeManifest, ZERO_CHUNK_HASH,
    hex_encode,
};
use kelson_core::{FenceToken, KelsonError, ObjectStore, Result, VersionId};
use kelson_fs::{
    ChunkReadProvider, SparseChunkMap, TIERED_CHUNK_SIZE, ZeroVmExt4Volume,
    configured_ext4_root_owner, create_thin_ext4_from_dir, ingest_sparse_ext4_to_chunks,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

const _: () = assert!(CHUNK_SIZE == TIERED_CHUNK_SIZE);

/// Batch size (in 64 KiB chunks = 16 MiB raw) flushed per `put_segment` call during ingestion.
const INGEST_BATCH_CHUNKS: usize = 256;

/// Maximum JSON control response line length accepted from `kelson-ublkd` (4 MiB).
#[cfg(unix)]
const MAX_UBLK_RPC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

// ============================================================================
// TieredChunkStore -> kelson_fs::ChunkReadProvider Bridge
// ============================================================================

/// Bridges a [`TieredChunkStore`] (RAM LRU -> local NVMe CAS -> GCS/S3 `get_range`) and a
/// manifest's chunk table onto [`kelson_fs::ChunkReadProvider`].
///
/// Enables Zero-VM [`kelson_fs::ChunkMapExt4Reader`], [`kelson_fs::ZeroVmExt4Volume`], and
/// O(changed chunks) [`kelson_fs::diff_chunk_volumes`] to inspect any remote or local
/// [`TieredVolumeManifest`] without booting a VM or downloading the full disk.
#[derive(Clone)]
pub struct TieredChunkReadProvider {
    pub store: Arc<TieredChunkStore>,
    pub locs: BTreeMap<u32, ChunkLoc>,
}

impl std::fmt::Debug for TieredChunkReadProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TieredChunkReadProvider")
            .field("chunks", &self.locs.len())
            .finish()
    }
}

impl TieredChunkReadProvider {
    /// Creates a provider backed by `store` and an explicit `chunk_idx -> ChunkLoc` table.
    pub fn new(store: Arc<TieredChunkStore>, locs: BTreeMap<u32, ChunkLoc>) -> Self {
        Self { store, locs }
    }

    /// Creates a provider from a [`TieredVolumeManifest`], registering its `ChunkLoc`s in `store`'s
    /// dedup/lookup index.
    pub fn from_manifest(store: Arc<TieredChunkStore>, manifest: &TieredVolumeManifest) -> Self {
        store.register_known_locs(manifest);
        Self {
            store,
            locs: manifest.chunks.clone(),
        }
    }

    pub fn store(&self) -> &Arc<TieredChunkStore> {
        &self.store
    }

    pub fn locs(&self) -> &BTreeMap<u32, ChunkLoc> {
        &self.locs
    }
}

impl ChunkReadProvider for TieredChunkReadProvider {
    fn read_chunk(&self, chunk_idx: u32, hash: &[u8; 32]) -> Result<Arc<[u8; TIERED_CHUNK_SIZE]>> {
        if *hash == ZERO_CHUNK_HASH {
            return Ok(TieredChunkStore::zero_chunk());
        }
        if let Some(loc) = self.locs.get(&chunk_idx) {
            if loc.hash == *hash {
                return self.store.get_chunk(loc);
            }
            if let Some(known) = self.store.lookup_known_loc(hash) {
                return self.store.get_chunk(&known);
            }
            return Err(KelsonError::ChecksumMismatch {
                id: format!("chunk[{chunk_idx}]"),
                expected: hex_encode(hash),
                actual: hex_encode(&loc.hash),
            });
        }
        if let Some(known) = self.store.lookup_known_loc(hash) {
            return self.store.get_chunk(&known);
        }
        Err(KelsonError::NotFound(format!(
            "chunk {chunk_idx} ({}) not found in TieredChunkReadProvider",
            hex_encode(hash)
        )))
    }
}

/// Converts a [`TieredVolumeManifest`] into a [`SparseChunkMap`] suitable for
/// [`kelson_fs::ChunkMapExt4Reader`], [`kelson_fs::ZeroVmExt4Volume`], and
/// [`kelson_fs::diff_chunk_volumes`].
pub fn manifest_to_sparse_chunk_map(m: &TieredVolumeManifest) -> SparseChunkMap {
    let chunks = m
        .chunks
        .iter()
        .filter(|(_, loc)| loc.hash != ZERO_CHUNK_HASH)
        .map(|(&idx, loc)| (idx, loc.hash))
        .collect();
    SparseChunkMap {
        volume_size_bytes: m.volume_size_bytes,
        chunk_size: m.chunk_size,
        chunks,
    }
}

/// Opens a thread-safe Zero-VM [`ZeroVmExt4Volume`] directly over a [`TieredVolumeManifest`] and
/// shared [`TieredChunkStore`] (cold open reads only 1–2 chunks for superblock + BGD).
pub fn open_zero_vm_volume(
    manifest: &TieredVolumeManifest,
    store: Arc<TieredChunkStore>,
) -> ZeroVmExt4Volume {
    let map = Arc::new(manifest_to_sparse_chunk_map(manifest));
    let provider: Arc<dyn ChunkReadProvider> =
        Arc::new(TieredChunkReadProvider::from_manifest(store, manifest));
    ZeroVmExt4Volume::new(map, provider)
}

// ============================================================================
// One-Time Thin Ext4 Ingestion & O(1) Cached Empty Volumes
// ============================================================================

type EmptyExt4TemplateChunks = Arc<Vec<(u32, [u8; 32], Vec<u8>)>>;
type EmptyExt4CacheMap = HashMap<(u64, u32, u32), EmptyExt4TemplateChunks>;

fn empty_ext4_template_cache() -> &'static Mutex<EmptyExt4CacheMap> {
    static CACHE: OnceLock<Mutex<EmptyExt4CacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn build_empty_ext4_chunks(
    volume_size_bytes: u64,
    root_uid: u32,
    root_gid: u32,
) -> Result<EmptyExt4TemplateChunks> {
    let key = (volume_size_bytes, root_uid, root_gid);
    if let Ok(guard) = empty_ext4_template_cache().lock()
        && let Some(cached) = guard.get(&key)
    {
        return Ok(Arc::clone(cached));
    }

    let tmp = tempfile::tempdir()?;
    let img_path = tmp.path().join("empty-tiered.ext4");
    create_thin_ext4_from_dir(None, &img_path, volume_size_bytes, root_uid, root_gid)?;

    let mut raw_chunks: Vec<(u32, [u8; 32], Vec<u8>)> = Vec::new();
    ingest_sparse_ext4_to_chunks(&img_path, |chunk_idx, hash, buf| {
        if hash != ZERO_CHUNK_HASH {
            raw_chunks.push((chunk_idx, hash, buf.to_vec()));
        }
        Ok(())
    })?;

    let arc = Arc::new(raw_chunks);
    if let Ok(mut guard) = empty_ext4_template_cache().lock() {
        guard.insert(key, Arc::clone(&arc));
    }
    Ok(arc)
}

/// One-time base import: formats a thin-provisioned sparse ext4 volume from `src_dir`
/// (or an empty ext4 filesystem when `src_dir` is `None`), scans only allocated non-zero 64 KiB
/// chunks via `SEEK_DATA`, packs them into immutable range-indexed segments in `store`, and saves
/// the resulting [`TieredVolumeManifest`] in `object_store`.
///
/// Uses [`kelson_fs::configured_ext4_root_owner`] (default `1000:1000`).
/// **Never called on attach or fork** — only for initial repository/workspace import.
pub fn ingest_dir_to_tiered_manifest(
    src_dir: Option<&Path>,
    vol_id: &str,
    volume_size_bytes: u64,
    store: &TieredChunkStore,
    object_store: &dyn ObjectStore,
) -> Result<TieredVolumeManifest> {
    let (uid, gid) = configured_ext4_root_owner();
    ingest_dir_to_tiered_manifest_with_owner(
        src_dir,
        vol_id,
        volume_size_bytes,
        uid,
        gid,
        store,
        object_store,
    )
}

/// Same as [`ingest_dir_to_tiered_manifest`] with explicit root owner `uid:gid`.
pub fn ingest_dir_to_tiered_manifest_with_owner(
    src_dir: Option<&Path>,
    vol_id: &str,
    volume_size_bytes: u64,
    root_uid: u32,
    root_gid: u32,
    store: &TieredChunkStore,
    object_store: &dyn ObjectStore,
) -> Result<TieredVolumeManifest> {
    kelson_core::validate_identifier("vol_id", vol_id, false)?;
    if volume_size_bytes == 0 || !volume_size_bytes.is_multiple_of(CHUNK_SIZE as u64) {
        return Err(KelsonError::InvalidArgument(format!(
            "volume_size_bytes must be a positive multiple of {CHUNK_SIZE}, got {volume_size_bytes}"
        )));
    }

    let tmp = tempfile::tempdir()?;
    let img_path = tmp.path().join("ingest-tiered.ext4");
    create_thin_ext4_from_dir(src_dir, &img_path, volume_size_bytes, root_uid, root_gid)?;

    let mut chunk_locs: BTreeMap<u32, ChunkLoc> = BTreeMap::new();
    let mut batch_indices: Vec<u32> = Vec::with_capacity(INGEST_BATCH_CHUNKS);
    let mut batch_chunks: Vec<([u8; 32], Vec<u8>)> = Vec::with_capacity(INGEST_BATCH_CHUNKS);

    let flush_batch = |batch_indices: &mut Vec<u32>,
                       batch_chunks: &mut Vec<([u8; 32], Vec<u8>)>,
                       chunk_locs: &mut BTreeMap<u32, ChunkLoc>|
     -> Result<()> {
        if batch_chunks.is_empty() {
            return Ok(());
        }
        let locs = store.put_segment(batch_chunks)?;
        for (idx, loc) in batch_indices.drain(..).zip(locs) {
            chunk_locs.insert(idx, loc);
        }
        batch_chunks.clear();
        Ok(())
    };

    ingest_sparse_ext4_to_chunks(&img_path, |chunk_idx, hash, buf| {
        if hash == ZERO_CHUNK_HASH {
            return Ok(());
        }
        if let Some(existing) = store.lookup_known_loc(&hash) {
            chunk_locs.insert(chunk_idx, existing);
            return Ok(());
        }
        batch_indices.push(chunk_idx);
        batch_chunks.push((hash, buf.to_vec()));
        if batch_chunks.len() >= INGEST_BATCH_CHUNKS {
            flush_batch(&mut batch_indices, &mut batch_chunks, &mut chunk_locs)?;
        }
        Ok(())
    })?;
    flush_batch(&mut batch_indices, &mut batch_chunks, &mut chunk_locs)?;

    let mut manifest = TieredVolumeManifest {
        volume_id: vol_id.to_string(),
        version_id: VersionId::new(""),
        volume_size_bytes,
        chunk_size: CHUNK_SIZE as u32,
        generation: 0,
        fence_token: FenceToken(1),
        clean_unmounted: true,
        chunks: chunk_locs,
    };
    manifest.finalize_version_id();
    manifest.save_manifest(object_store)?;
    store.register_known_locs(&manifest);
    Ok(manifest)
}

/// Creates a mountable empty thin-provisioned ext4 [`TieredVolumeManifest`] (e.g. 16 GiB Source or
/// 32 GiB Scratch) in O(1) after the first cached template build per `(volume_size_bytes, uid, gid)`.
///
/// All chunks are content-addressed and deduplicated across volumes in `store` / `object_store`.
pub fn create_empty_tiered_manifest(
    vol_id: &str,
    volume_size_bytes: u64,
    store: &TieredChunkStore,
    object_store: &dyn ObjectStore,
) -> Result<TieredVolumeManifest> {
    kelson_core::validate_identifier("vol_id", vol_id, false)?;
    if volume_size_bytes == 0 || !volume_size_bytes.is_multiple_of(CHUNK_SIZE as u64) {
        return Err(KelsonError::InvalidArgument(format!(
            "volume_size_bytes must be a positive multiple of {CHUNK_SIZE}, got {volume_size_bytes}"
        )));
    }
    let (uid, gid) = configured_ext4_root_owner();
    let template_chunks = build_empty_ext4_chunks(volume_size_bytes, uid, gid)?;

    let mut chunk_locs: BTreeMap<u32, ChunkLoc> = BTreeMap::new();
    let mut to_put_indices: Vec<u32> = Vec::new();
    let mut to_put: Vec<([u8; 32], Vec<u8>)> = Vec::new();

    for (idx, hash, raw) in template_chunks.iter() {
        if let Some(existing) = store.lookup_known_loc(hash) {
            chunk_locs.insert(*idx, existing);
        } else {
            to_put_indices.push(*idx);
            to_put.push((*hash, raw.clone()));
        }
    }
    if !to_put.is_empty() {
        let locs = store.put_segment(&to_put)?;
        for (idx, loc) in to_put_indices.into_iter().zip(locs) {
            chunk_locs.insert(idx, loc);
        }
    }

    let mut manifest = TieredVolumeManifest {
        volume_id: vol_id.to_string(),
        version_id: VersionId::new(""),
        volume_size_bytes,
        chunk_size: CHUNK_SIZE as u32,
        generation: 0,
        fence_token: FenceToken(1),
        clean_unmounted: true,
        chunks: chunk_locs,
    };
    manifest.finalize_version_id();
    manifest.save_manifest(object_store)?;
    store.register_known_locs(&manifest);
    Ok(manifest)
}

// ============================================================================
// Paired Slot Index Helpers & kelson-ublkd Control Socket Client
// ============================================================================

/// Returns the `kelson-ublkd` slot index (`2 * pair_idx`) for a VM pair's 16 GiB Source drive.
#[inline]
pub const fn source_slot_index(pair_idx: usize) -> usize {
    pair_idx * 2
}

/// Returns the `kelson-ublkd` slot index (`2 * pair_idx + 1`) for a VM pair's 32 GiB Scratch drive.
#[inline]
pub const fn scratch_slot_index(pair_idx: usize) -> usize {
    pair_idx * 2 + 1
}

/// Summary of one `kelson-ublkd` slot returned by the `status` RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UblkSlotStatus {
    pub slot: usize,
    pub dev_path: String,
    pub size_bytes: u64,
    pub mode: String,
    #[serde(default)]
    pub vol_id: Option<String>,
    #[serde(default)]
    pub manifest_version_id: Option<String>,
}

/// Per-slot tiered runtime statistics returned by `stats_tiered` and `unbind_tiered`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UblkTieredSlotStats {
    #[serde(default)]
    pub dev_path: String,
    #[serde(default)]
    pub vol_id: String,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub reads: u64,
    #[serde(default)]
    pub writes: u64,
    #[serde(default)]
    pub flushes: u64,
    #[serde(default)]
    pub discards: u64,
    #[serde(default)]
    pub write_zeroes: u64,
    #[serde(default)]
    pub auto_flushes: u64,
    #[serde(default)]
    pub remote_read_misses: u64,
    #[serde(default)]
    pub bytes_read: u64,
    #[serde(default)]
    pub bytes_written: u64,
    #[serde(default)]
    pub bytes_discarded: u64,
    #[serde(default)]
    pub dirty_bytes_pwritten: u64,
    #[serde(default)]
    pub cow_commits: u64,
    #[serde(default)]
    pub segments_written: u64,
    #[serde(default)]
    pub uploaded_bytes: u64,
    #[serde(default)]
    pub ram_dirty_chunks: usize,
    #[serde(default)]
    pub dirty_bitmap_chunks: usize,
    #[serde(default)]
    pub zeroed_bitmap_chunks: usize,
    #[serde(default)]
    pub flush_latencies_us: VecDeque<u64>,
    #[serde(default)]
    pub h1_pwrite_latencies_us: VecDeque<u64>,
    #[serde(default)]
    pub h2_cow_commit_latencies_us: VecDeque<u64>,
    #[serde(default)]
    pub last_manifest_version: String,
    #[serde(default)]
    pub last_error: Option<String>,
}

/// Response returned by [`UblkTieredPoolClient::status`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UblkTieredStatusResponse {
    pub slots: Vec<String>,
    pub slot_statuses: Vec<UblkSlotStatus>,
    pub cache_stats: Option<ChunkStoreStats>,
}

/// Response returned by [`UblkTieredPoolClient::stats_tiered`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UblkTieredStatsResponse {
    pub stats_tiered: Option<UblkTieredSlotStats>,
    pub cache_stats: Option<ChunkStoreStats>,
}

/// Request parameters for [`UblkTieredPoolClient::bind_tiered`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BindTieredRequest {
    pub slot: usize,
    pub store_uri: Option<String>,
    pub vol_id: String,
    pub manifest_version_id: Option<String>,
    pub fence_token: Option<u64>,
    pub create_if_missing: bool,
}

/// Outcome of a single [`UblkTieredPoolClient::bind_tiered`] call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindTieredResult {
    pub slot: usize,
    pub dev_path: String,
    pub manifest_version_id: VersionId,
}

/// Outcome of binding a paired Source (`2 * pair_idx`) + Scratch (`2 * pair_idx + 1`) slot pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedBindResult {
    pub pair_idx: usize,
    pub source_slot: usize,
    pub scratch_slot: usize,
    pub source_dev_path: String,
    pub scratch_dev_path: String,
    pub source_manifest_version: VersionId,
    pub scratch_manifest_version: VersionId,
}

/// Outcome of an O(dirty chunks) `commit_tiered` RPC.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommitCowResult {
    pub slot: usize,
    pub manifest_version_id: VersionId,
    pub dirty_chunks: usize,
    pub uploaded_bytes: u64,
    pub commit_ms: f64,
}

#[derive(Debug, Deserialize)]
struct RawUblkTieredResponse {
    status: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    slots: Option<Vec<String>>,
    #[serde(default)]
    dev_path: Option<String>,
    #[serde(default)]
    manifest_version_id: Option<String>,
    #[serde(default)]
    dirty_chunks: Option<usize>,
    #[serde(default)]
    uploaded_bytes: Option<u64>,
    #[serde(default)]
    commit_ms: Option<f64>,
    #[serde(default)]
    stats_tiered: Option<UblkTieredSlotStats>,
    #[serde(default)]
    cache_stats: Option<ChunkStoreStats>,
    #[serde(default)]
    slot_statuses: Option<Vec<UblkSlotStatus>>,
}

/// Thread-safe control-socket client for `kelson-ublkd` supporting single-slot and
/// paired Source (`2 * pair_idx`) + Scratch (`2 * pair_idx + 1`) operations.
pub struct UblkTieredPoolClient {
    control_sock: PathBuf,
    timeout: Duration,
}

impl std::fmt::Debug for UblkTieredPoolClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UblkTieredPoolClient")
            .field("control_sock", &self.control_sock)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl UblkTieredPoolClient {
    pub fn new(control_sock: impl Into<PathBuf>) -> Self {
        Self {
            control_sock: control_sock.into(),
            timeout: Duration::from_secs(60),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(100));
        self
    }

    pub fn control_sock(&self) -> &Path {
        &self.control_sock
    }

    #[cfg(unix)]
    fn rpc(&self, payload: serde_json::Value) -> Result<RawUblkTieredResponse> {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::os::unix::net::UnixStream;

        let mut stream = UnixStream::connect(&self.control_sock).map_err(|e| {
            KelsonError::ExternalTool(format!(
                "connect ublkd control sock {} failed: {e}",
                self.control_sock.display()
            ))
        })?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let mut encoded = serde_json::to_vec(&payload)?;
        encoded.push(b'\n');
        stream.write_all(&encoded)?;
        stream.flush()?;

        let mut reader = BufReader::new(stream.take(MAX_UBLK_RPC_RESPONSE_BYTES as u64));
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Err(KelsonError::ExternalTool(
                "ublkd control socket returned EOF".into(),
            ));
        }
        let resp: RawUblkTieredResponse = serde_json::from_str(&line)?;
        if resp.status != "ok" {
            return Err(KelsonError::ExternalTool(format!(
                "ublkd RPC failed: {}",
                resp.message.unwrap_or_else(|| "unknown error".to_string())
            )));
        }
        Ok(resp)
    }

    #[cfg(not(unix))]
    fn rpc(&self, _payload: serde_json::Value) -> Result<RawUblkTieredResponse> {
        Err(KelsonError::ExternalTool(
            "UblkTieredPoolClient requires Unix domain sockets".into(),
        ))
    }

    /// Calls `status` returning all slot device paths, per-slot flat/tiered binding states, and
    /// daemon-wide shared [`ChunkStoreStats`].
    pub fn status(&self) -> Result<UblkTieredStatusResponse> {
        let resp = self.rpc(json!({ "op": "status" }))?;
        Ok(UblkTieredStatusResponse {
            slots: resp.slots.unwrap_or_default(),
            slot_statuses: resp.slot_statuses.unwrap_or_default(),
            cache_stats: resp.cache_stats,
        })
    }

    /// Lists all `/dev/ublkb*` device paths exposed by the daemon.
    pub fn list_slots(&self) -> Result<Vec<String>> {
        let resp = self.rpc(json!({ "op": "list" }))?;
        Ok(resp.slots.unwrap_or_default())
    }

    /// Lazily binds a single tiered slot to a `TieredVolumeManifest` (zero full-disk download).
    pub fn bind_tiered(&self, req: &BindTieredRequest) -> Result<BindTieredResult> {
        let resp = self.rpc(json!({
            "op": "bind_tiered",
            "slot": req.slot,
            "store_uri": req.store_uri,
            "vol_id": req.vol_id,
            "manifest_version_id": req.manifest_version_id,
            "fence_token": req.fence_token,
            "create_if_missing": req.create_if_missing,
        }))?;
        let dev_path = resp.dev_path.ok_or_else(|| {
            KelsonError::ExternalTool("bind_tiered response missing dev_path".into())
        })?;
        let manifest_version_id = VersionId::new(resp.manifest_version_id.unwrap_or_default());
        Ok(BindTieredResult {
            slot: req.slot,
            dev_path,
            manifest_version_id,
        })
    }

    /// Atomically binds a paired Source (`2 * pair_idx`) + Scratch (`2 * pair_idx + 1`) slot pair
    /// concurrently via `std::thread::scope`.
    ///
    /// If either slot fails while the other succeeded, the succeeded slot is automatically unbound
    /// so no slot is ever left leaked.
    #[allow(clippy::too_many_arguments)]
    pub fn bind_pair_tiered(
        &self,
        pair_idx: usize,
        store_uri: Option<&str>,
        source_vol_id: &str,
        source_manifest_version: Option<&VersionId>,
        scratch_vol_id: &str,
        scratch_manifest_version: Option<&VersionId>,
        create_if_missing: bool,
    ) -> Result<PairedBindResult> {
        let src_slot = source_slot_index(pair_idx);
        let scr_slot = scratch_slot_index(pair_idx);
        let src_req = BindTieredRequest {
            slot: src_slot,
            store_uri: store_uri.map(str::to_string),
            vol_id: source_vol_id.to_string(),
            manifest_version_id: source_manifest_version.map(|v| v.as_str().to_string()),
            fence_token: None,
            create_if_missing,
        };
        let scr_req = BindTieredRequest {
            slot: scr_slot,
            store_uri: store_uri.map(str::to_string),
            vol_id: scratch_vol_id.to_string(),
            manifest_version_id: scratch_manifest_version.map(|v| v.as_str().to_string()),
            fence_token: None,
            create_if_missing,
        };

        let (src_res, scr_res) = std::thread::scope(|s| {
            let src_h = s.spawn(|| self.bind_tiered(&src_req));
            let scr_res = self.bind_tiered(&scr_req);
            let src_res = src_h.join().unwrap_or_else(|_| {
                Err(KelsonError::Internal(
                    "bind_tiered source thread panicked".into(),
                ))
            });
            (src_res, scr_res)
        });

        let (src_res, scr_res) = match (src_res, scr_res) {
            (Ok(src), Ok(scr)) => (src, scr),
            (Ok(_), Err(e)) => {
                let _ = self.unbind_tiered(src_slot, false);
                return Err(e);
            }
            (Err(e), Ok(_)) => {
                let _ = self.unbind_tiered(scr_slot, false);
                return Err(e);
            }
            (Err(e), Err(_)) => return Err(e),
        };

        Ok(PairedBindResult {
            pair_idx,
            source_slot: src_slot,
            scratch_slot: scr_slot,
            source_dev_path: src_res.dev_path,
            scratch_dev_path: scr_res.dev_path,
            source_manifest_version: src_res.manifest_version_id,
            scratch_manifest_version: scr_res.manifest_version_id,
        })
    }

    /// Executes an O(dirty chunks) H2 CoW commit on `slot`, packing dirty non-zero 64 KiB chunks
    /// into immutable range-indexed segment(s) and publishing a new [`TieredVolumeManifest`].
    pub fn commit_tiered(
        &self,
        slot: usize,
        update_head: bool,
        expected_fence: Option<u64>,
        clean_unmounted: bool,
    ) -> Result<CommitCowResult> {
        let resp = self.rpc(json!({
            "op": "commit_tiered",
            "slot": slot,
            "update_head": update_head,
            "expected_fence": expected_fence,
            "clean_unmounted": clean_unmounted,
        }))?;
        let manifest_version_id = VersionId::new(resp.manifest_version_id.ok_or_else(|| {
            KelsonError::ExternalTool("commit_tiered response missing manifest_version_id".into())
        })?);
        Ok(CommitCowResult {
            slot,
            manifest_version_id,
            dirty_chunks: resp.dirty_chunks.unwrap_or(0),
            uploaded_bytes: resp.uploaded_bytes.unwrap_or(0),
            commit_ms: resp.commit_ms.unwrap_or(0.0),
        })
    }

    /// Executes O(dirty chunks) H2 CoW commits on both Source (`2 * pair_idx`) and Scratch
    /// (`2 * pair_idx + 1`) slots in parallel via `std::thread::scope`.
    pub fn commit_pair_tiered(
        &self,
        pair_idx: usize,
        update_head: bool,
        expected_source_fence: Option<u64>,
        expected_scratch_fence: Option<u64>,
        clean_unmounted: bool,
    ) -> Result<(CommitCowResult, CommitCowResult)> {
        let src_slot = source_slot_index(pair_idx);
        let scr_slot = scratch_slot_index(pair_idx);
        let (src_res, scr_res) = std::thread::scope(|s| {
            let src_h = s.spawn(|| {
                self.commit_tiered(
                    src_slot,
                    update_head,
                    expected_source_fence,
                    clean_unmounted,
                )
            });
            let scr_res = self.commit_tiered(
                scr_slot,
                update_head,
                expected_scratch_fence,
                clean_unmounted,
            );
            let src_res = src_h.join().unwrap_or_else(|_| {
                Err(KelsonError::Internal(
                    "commit_tiered source thread panicked".into(),
                ))
            });
            (src_res, scr_res)
        });
        Ok((src_res?, scr_res?))
    }

    /// Flushes any buffered H1 dirty RAM chunks on `slot` to its local NVMe sparse spill file.
    pub fn flush(&self, slot: usize) -> Result<()> {
        let _ = self.rpc(json!({ "op": "flush", "slot": slot }))?;
        Ok(())
    }

    /// Unbinds a tiered slot, cleaning up its local NVMe spill file and running host `BLKFLSBUF`.
    pub fn unbind_tiered(
        &self,
        slot: usize,
        flush_dirty: bool,
    ) -> Result<Option<UblkTieredSlotStats>> {
        let resp = self.rpc(json!({
            "op": "unbind_tiered",
            "slot": slot,
            "flush_dirty": flush_dirty,
        }))?;
        Ok(resp.stats_tiered)
    }

    /// Unbinds both Source (`2 * pair_idx`) and Scratch (`2 * pair_idx + 1`) slots in a pair
    /// concurrently via `std::thread::scope`.
    pub fn unbind_pair_tiered(&self, pair_idx: usize, flush_dirty: bool) -> Result<()> {
        let src_slot = source_slot_index(pair_idx);
        let scr_slot = scratch_slot_index(pair_idx);
        let (r1, r2) = std::thread::scope(|s| {
            let h1 = s.spawn(|| self.unbind_tiered(src_slot, flush_dirty));
            let r2 = self.unbind_tiered(scr_slot, flush_dirty);
            let r1 = h1.join().unwrap_or_else(|_| {
                Err(KelsonError::Internal(
                    "unbind_tiered source thread panicked".into(),
                ))
            });
            (r1, r2)
        });
        r1?;
        r2?;
        Ok(())
    }

    /// Queries tiered statistics for a specific slot (`Some(slot)`) or daemon-wide cache stats (`None`).
    pub fn stats_tiered(&self, slot: Option<usize>) -> Result<UblkTieredStatsResponse> {
        let resp = self.rpc(json!({
            "op": "stats_tiered",
            "slot": slot,
        }))?;
        Ok(UblkTieredStatsResponse {
            stats_tiered: resp.stats_tiered,
            cache_stats: resp.cache_stats,
        })
    }

    /// Requests graceful daemon shutdown.
    pub fn shutdown(&self) -> Result<()> {
        let _ = self.rpc(json!({ "op": "shutdown" }))?;
        Ok(())
    }
}

// ============================================================================
// Daemon Launcher (`spawn_ublkd_tiered`)
// ============================================================================

/// Configuration for spawning a persistent `kelson-ublkd` daemon with paired
/// Source (16 GiB) + Scratch (32 GiB) slots and shared RAM/NVMe caches.
#[derive(Debug, Clone)]
pub struct UblkTieredDaemonConfig {
    pub ublkd_bin: PathBuf,
    pub work_dir: PathBuf,
    /// Number of VM slot pairs; exposes `2 * slot_pairs` devices (even = Source, odd = Scratch).
    pub slot_pairs: usize,
    /// Virtual size of every even Source slot (default: 16 GiB).
    pub source_size_bytes: u64,
    /// Virtual size of every odd Scratch slot (default: 32 GiB).
    pub scratch_size_bytes: u64,
    /// Default object store URI (`file:///...`, `s3://...`, `gs://...`).
    pub store_uri: Option<String>,
    /// Local NVMe cache directory for Tier-2 CAS (`nvme_cas/`) and per-slot spill files (`slots/`).
    pub nvme_cache_dir: Option<PathBuf>,
    /// Shared daemon-wide Tier-1 RAM LRU cache size in MiB (default: 512).
    pub ram_cache_mb: usize,
    /// Shared daemon-wide Tier-2 NVMe CAS disk budget in GiB (default: 16).
    pub nvme_cache_gb: u64,
    /// Optional per-slot dirty RAM ceiling before H1 spill to NVMe (`None` = daemon default 64 MiB).
    pub max_dirty_bytes: Option<u64>,
    /// Startup timeout waiting for all `/dev/ublkb*` slots and control socket.
    pub ready_timeout: Duration,
}

impl Default for UblkTieredDaemonConfig {
    fn default() -> Self {
        Self {
            ublkd_bin: PathBuf::from("/usr/local/bin/kelson-ublkd"),
            work_dir: PathBuf::from("/run/kelson-ublkd-tiered"),
            slot_pairs: 2,
            source_size_bytes: DEFAULT_SOURCE_VOLUME_BYTES,
            scratch_size_bytes: DEFAULT_SCRATCH_VOLUME_BYTES,
            store_uri: None,
            nvme_cache_dir: None,
            ram_cache_mb: 512,
            nvme_cache_gb: 16,
            max_dirty_bytes: None,
            ready_timeout: Duration::from_secs(20),
        }
    }
}

/// Validates that a device path read from `kelson-ublkd`'s `ready_file` strictly matches
/// `^/dev/ublkb[0-9]+$` (preventing arbitrary block device injection such as `/dev/sda` or
/// path traversal).
fn is_valid_ublk_block_dev_path(path: &str) -> bool {
    let Some(suffix) = path.strip_prefix("/dev/ublkb") else {
        return false;
    };
    !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
}

/// Parses and validates the JSON array of `/dev/ublkb*` paths written to `ready_file`.
/// Returns `Ok(None)` when the slot count does not yet match `expected_slots`, and returns an
/// error immediately if any entry fails strict `^/dev/ublkb[0-9]+$` validation or is duplicated.
fn parse_and_validate_ready_slots(raw: &str, expected_slots: usize) -> Result<Option<Vec<String>>> {
    let slots: Vec<String> = serde_json::from_str(raw)?;
    if slots.len() != expected_slots {
        return Ok(None);
    }
    let mut seen = std::collections::BTreeSet::new();
    for dev in &slots {
        if !is_valid_ublk_block_dev_path(dev) {
            return Err(KelsonError::ExternalTool(format!(
                "refusing invalid ublk device path in ready file: {dev:?} (must match ^/dev/ublkb[0-9]+$)"
            )));
        }
        if !seen.insert(dev.as_str()) {
            return Err(KelsonError::ExternalTool(format!(
                "duplicate ublk device path in ready file: {dev:?}"
            )));
        }
    }
    Ok(Some(slots))
}

/// Creates (with `0o700`) or validates an existing private directory by walking forward
/// component-by-component from `/` (or `.`) strictly via `openat(..., O_DIRECTORY | O_NOFOLLOW)`:
/// rejects empty paths, `..` traversal components, symlink/non-directory ancestors or leaf,
/// untrusted ancestor ownership, group/world-writable non-sticky ancestors, and unsafe/foreign
/// leaf directories, creating missing components one-by-one with `mkdirat(..., 0o700)` and
/// tightening via `fchmod(..., 0o700)` on the verified descriptor.
#[cfg(unix)]
fn ensure_secure_private_dir(dir: &Path) -> Result<()> {
    use std::ffi::{CString, OsStr};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    if dir.as_os_str().is_empty() {
        return Err(KelsonError::InvalidArgument(
            "work directory path cannot be empty".into(),
        ));
    }

    let mut is_absolute = false;
    let mut normal_comps: Vec<&OsStr> = Vec::new();
    for comp in dir.components() {
        match comp {
            Component::RootDir => is_absolute = true,
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(KelsonError::InvalidArgument(format!(
                    "work directory path must not contain '..': {}",
                    dir.display()
                )));
            }
            Component::Normal(seg) => normal_comps.push(seg),
            Component::Prefix(_) => {
                return Err(KelsonError::InvalidArgument(format!(
                    "unsupported path prefix in work directory path: {}",
                    dir.display()
                )));
            }
        }
    }

    if is_absolute && normal_comps.is_empty() {
        return Err(KelsonError::InvalidArgument(
            "refusing filesystem root as private work directory".into(),
        ));
    }

    let euid = unsafe { libc::geteuid() };
    let open_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

    let fstat_dir = |fd: &OwnedFd, label: &str| -> Result<libc::stat> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(KelsonError::InvalidArgument(format!(
                "{label} is not a directory: {}",
                dir.display()
            )));
        }
        Ok(st)
    };

    let check_ancestor = |st: &libc::stat, label: &str| -> Result<()> {
        if st.st_uid != 0 && st.st_uid != euid {
            return Err(KelsonError::InvalidArgument(format!(
                "{label} in {} is owned by uid {}, expected root or euid {euid}",
                dir.display(),
                st.st_uid
            )));
        }
        let is_root_sticky = st.st_uid == 0 && (st.st_mode & libc::S_ISVTX) != 0;
        if (st.st_mode & 0o022) != 0 && !is_root_sticky {
            return Err(KelsonError::InvalidArgument(format!(
                "{label} in {} has unsafe group/world-writable mode {:04o}",
                dir.display(),
                st.st_mode & 0o7777
            )));
        }
        Ok(())
    };

    let enforce_private_dir = |fd: &OwnedFd, st: &libc::stat, label: &str| -> Result<()> {
        if st.st_uid != euid {
            return Err(KelsonError::InvalidArgument(format!(
                "{label} {} is owned by uid {}, expected euid {euid}",
                dir.display(),
                st.st_uid
            )));
        }
        if (st.st_mode & 0o022) != 0 {
            return Err(KelsonError::InvalidArgument(format!(
                "{label} {} has unsafe group/world-writable mode {:04o}",
                dir.display(),
                st.st_mode & 0o7777
            )));
        }
        if (st.st_mode & 0o7777) != 0o700 && unsafe { libc::fchmod(fd.as_raw_fd(), 0o700) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    };

    let anchor_c = if is_absolute {
        CString::new("/").expect("static '/' has no NUL")
    } else {
        CString::new(".").expect("static '.' has no NUL")
    };
    let anchor_raw = unsafe { libc::open(anchor_c.as_ptr(), open_flags) };
    if anchor_raw < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut cur_fd = unsafe { OwnedFd::from_raw_fd(anchor_raw) };
    let anchor_st = fstat_dir(&cur_fd, "work directory anchor")?;

    if normal_comps.is_empty() {
        // Relative path resolving to `.` itself.
        return enforce_private_dir(&cur_fd, &anchor_st, "work directory");
    }
    check_ancestor(&anchor_st, "ancestor directory")?;

    for (idx, comp) in normal_comps.iter().enumerate() {
        let is_final = idx + 1 == normal_comps.len();
        let c_comp = CString::new(comp.as_bytes()).map_err(|_| {
            KelsonError::InvalidArgument(format!("directory path contains NUL: {}", dir.display()))
        })?;

        let mut created_or_new = false;
        let next_raw = unsafe { libc::openat(cur_fd.as_raw_fd(), c_comp.as_ptr(), open_flags) };
        let next_fd = if next_raw >= 0 {
            unsafe { OwnedFd::from_raw_fd(next_raw) }
        } else {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ENOENT) => {
                    let mk_rc =
                        unsafe { libc::mkdirat(cur_fd.as_raw_fd(), c_comp.as_ptr(), 0o700) };
                    if mk_rc != 0 {
                        let mk_err = std::io::Error::last_os_error();
                        if mk_err.raw_os_error() != Some(libc::EEXIST) {
                            return Err(mk_err.into());
                        }
                    }
                    created_or_new = true;
                    let reopened =
                        unsafe { libc::openat(cur_fd.as_raw_fd(), c_comp.as_ptr(), open_flags) };
                    if reopened < 0 {
                        let open_err = std::io::Error::last_os_error();
                        if matches!(
                            open_err.raw_os_error(),
                            Some(libc::ELOOP) | Some(libc::ENOTDIR)
                        ) {
                            return Err(KelsonError::InvalidArgument(format!(
                                "refusing symlink or non-directory component {:?} in work directory path: {}",
                                comp,
                                dir.display()
                            )));
                        }
                        return Err(open_err.into());
                    }
                    unsafe { OwnedFd::from_raw_fd(reopened) }
                }
                Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                    return Err(KelsonError::InvalidArgument(format!(
                        "refusing symlink or non-directory component {:?} in work directory path: {}",
                        comp,
                        dir.display()
                    )));
                }
                _ => return Err(err.into()),
            }
        };

        let st = fstat_dir(
            &next_fd,
            if is_final {
                "work directory"
            } else {
                "ancestor directory"
            },
        )?;

        if is_final || created_or_new {
            enforce_private_dir(
                &next_fd,
                &st,
                if is_final {
                    "work directory"
                } else {
                    "created work directory ancestor"
                },
            )?;
        } else {
            check_ancestor(&st, "ancestor directory")?;
        }
        cur_fd = next_fd;
    }

    Ok(())
}

/// Safely creates a private `0o600` regular file using `O_NOFOLLOW | O_CREAT | O_EXCL | O_CLOEXEC`.
/// Refuses symlinks, non-regular files, or files owned by another user before recreating.
#[cfg(unix)]
fn create_private_file_nofollow(path: &Path) -> Result<std::fs::File> {
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let euid = unsafe { libc::geteuid() };
    match fs::symlink_metadata(path) {
        Ok(md) => {
            if md.file_type().is_symlink() || !md.file_type().is_file() {
                return Err(KelsonError::InvalidArgument(format!(
                    "refusing symlink or non-regular file: {}",
                    path.display()
                )));
            }
            if md.uid() != euid {
                return Err(KelsonError::InvalidArgument(format!(
                    "refusing to overwrite file {} owned by uid {} (expected euid {euid})",
                    path.display(),
                    md.uid()
                )));
            }
            fs::remove_file(path)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }

    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    Ok(file)
}

/// Removes an existing stale file/socket only after verifying it is not a symlink and is owned by `geteuid()`.
#[cfg(unix)]
fn remove_stale_owned_entry_nofollow(path: &Path, allow_socket: bool) -> Result<()> {
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let euid = unsafe { libc::geteuid() };
    match fs::symlink_metadata(path) {
        Ok(md) => {
            let ft = md.file_type();
            if ft.is_symlink() || !(ft.is_file() || (allow_socket && ft.is_socket())) {
                return Err(KelsonError::InvalidArgument(format!(
                    "refusing unexpected or symlink entry: {}",
                    path.display()
                )));
            }
            if md.uid() != euid {
                return Err(KelsonError::InvalidArgument(format!(
                    "refusing to remove {} owned by uid {} (expected euid {euid})",
                    path.display(),
                    md.uid()
                )));
            }
            fs::remove_file(path)?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Reads a regular file owned by `geteuid()` without following symlinks, capped at `max_bytes`.
#[cfg(unix)]
fn read_private_file_nofollow_bounded(path: &Path, max_bytes: usize) -> Result<String> {
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let euid = unsafe { libc::geteuid() };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let md = file.metadata()?;
    if !md.file_type().is_file() {
        return Err(KelsonError::InvalidArgument(format!(
            "refusing non-regular file: {}",
            path.display()
        )));
    }
    if md.uid() != euid {
        return Err(KelsonError::InvalidArgument(format!(
            "refusing file {} owned by uid {} (expected euid {euid})",
            path.display(),
            md.uid()
        )));
    }
    let mut buf = Vec::new();
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(KelsonError::ExternalTool(format!(
            "file {} exceeds maximum size ({max_bytes} bytes)",
            path.display()
        )));
    }
    String::from_utf8(buf)
        .map_err(|e| KelsonError::ExternalTool(format!("invalid UTF-8 in {}: {e}", path.display())))
}

/// Builds the exact `unshare --mount --propagation private kelson-ublkd ...` argv vector for
/// paired tiered Source (`2 * i`) + Scratch (`2 * i + 1`) slots.
pub fn build_ublkd_tiered_args(
    cfg: &UblkTieredDaemonConfig,
    control_sock: &Path,
    ready_file: &Path,
) -> Vec<OsString> {
    let pairs = cfg.slot_pairs.max(1);
    let total_slots = pairs * 2;
    let mut slot_sizes = Vec::with_capacity(total_slots);
    for _ in 0..pairs {
        slot_sizes.push(cfg.source_size_bytes.to_string());
        slot_sizes.push(cfg.scratch_size_bytes.to_string());
    }
    let slot_sizes_csv = slot_sizes.join(",");

    let mut args: Vec<OsString> = vec![
        "--mount".into(),
        "--propagation".into(),
        "private".into(),
        cfg.ublkd_bin.clone().into_os_string(),
        "--control-sock".into(),
        control_sock.as_os_str().to_os_string(),
        "--slots".into(),
        total_slots.to_string().into(),
        "--slot-sizes-bytes".into(),
        slot_sizes_csv.into(),
        "--ready-file".into(),
        ready_file.as_os_str().to_os_string(),
        "--ram-cache-mb".into(),
        cfg.ram_cache_mb.to_string().into(),
        "--nvme-cache-gb".into(),
        cfg.nvme_cache_gb.to_string().into(),
    ];
    if let Some(ref uri) = cfg.store_uri
        && !uri.trim().is_empty()
    {
        args.push("--store-uri".into());
        args.push(uri.trim().into());
    }
    if let Some(ref nvme_dir) = cfg.nvme_cache_dir {
        args.push("--nvme-cache-dir".into());
        args.push(nvme_dir.as_os_str().to_os_string());
    }
    if let Some(max_dirty) = cfg.max_dirty_bytes {
        args.push("--max-dirty-bytes".into());
        args.push(max_dirty.to_string().into());
    }
    args
}

/// Owned handle to a running `kelson-ublkd` daemon process.
///
/// Automatically issues a `shutdown` RPC and reaps the child process on [`Drop`].
pub struct UblkTieredDaemonHandle {
    child: Mutex<Option<std::process::Child>>,
    client: Arc<UblkTieredPoolClient>,
    slot_devs: Vec<String>,
    slot_pairs: usize,
    log_path: PathBuf,
}

impl std::fmt::Debug for UblkTieredDaemonHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UblkTieredDaemonHandle")
            .field("control_sock", &self.client.control_sock())
            .field("slot_pairs", &self.slot_pairs)
            .field("slot_devs", &self.slot_devs)
            .finish()
    }
}

impl UblkTieredDaemonHandle {
    #[cfg(test)]
    pub(crate) fn new_for_test(
        client: Arc<UblkTieredPoolClient>,
        child: Option<std::process::Child>,
        slot_pairs: usize,
        log_path: PathBuf,
    ) -> Self {
        let slot_devs = (0..slot_pairs * 2)
            .map(|i| format!("/dev/ublkb{i}"))
            .collect();
        Self {
            child: Mutex::new(child),
            client,
            slot_devs,
            slot_pairs,
            log_path,
        }
    }

    pub fn client(&self) -> &Arc<UblkTieredPoolClient> {
        &self.client
    }

    pub fn slot_devs(&self) -> &[String] {
        &self.slot_devs
    }

    pub fn slot_pairs(&self) -> usize {
        self.slot_pairs
    }

    pub fn pair_devs(&self, pair_idx: usize) -> Option<(&str, &str)> {
        let src = self.slot_devs.get(source_slot_index(pair_idx))?;
        let scr = self.slot_devs.get(scratch_slot_index(pair_idx))?;
        Some((src.as_str(), scr.as_str()))
    }

    pub fn log_path(&self) -> &Path {
        &self.log_path
    }

    pub fn shutdown_and_wait(&self) {
        let mut child = {
            let Ok(mut guard) = self.child.lock() else {
                return;
            };
            let Some(child) = guard.take() else {
                return;
            };
            child
        };
        let shutdown_timeout = self.client.timeout.min(Duration::from_secs(2));
        let short_client =
            UblkTieredPoolClient::new(self.client.control_sock()).with_timeout(shutdown_timeout);
        let _ = short_client.shutdown();
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        #[cfg(unix)]
        {
            let pid = child.id() as libc::pid_t;
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}

impl Drop for UblkTieredDaemonHandle {
    fn drop(&mut self) {
        self.shutdown_and_wait();
    }
}

/// Pre-validates that BOTH `control_sock` and the private staging socket path `kelson-ublkd`
/// creates inside `control_sock.parent()` fit strictly within Linux's 108-byte `sun_path` limit.
///
/// Accounts for `kelson-ublkd`'s compact staging path `<parent>/.u<pid_hex>-<seq_hex>/s`
/// (20-byte worst-case probe covering 8-hex PID + 6-hex sequence) so overlong `work_dir` paths
/// fail fast with `InvalidArgument` before spawning `unshare kelson-ublkd`.
pub(crate) fn validate_ublkd_control_sock_path(label: &str, control_sock: &Path) -> Result<()> {
    crate::firecracker::validate_unix_socket_path_len(label, control_sock)?;
    if let Some(parent) = control_sock.parent() {
        let stage_probe = parent.join(".uffffffff-ffffff").join("s");
        crate::firecracker::validate_unix_socket_path_len(
            &format!("{label} staging"),
            &stage_probe,
        )?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn ensure_secure_ublkd_tiered_dirs(cfg: &UblkTieredDaemonConfig) -> Result<()> {
    ensure_secure_private_dir(&cfg.work_dir)?;
    if let Some(ref nvme_dir) = cfg.nvme_cache_dir {
        ensure_secure_private_dir(nvme_dir)?;
    }
    if let Some(ref uri) = cfg.store_uri
        && let Some(rest) = uri.trim().strip_prefix("file://")
    {
        let store_path = rest.trim();
        if store_path.is_empty() {
            return Err(KelsonError::InvalidArgument(format!(
                "file:// store URI has empty path: {uri}"
            )));
        }
        ensure_secure_private_dir(Path::new(store_path))?;
    }
    Ok(())
}

/// Spawns `kelson-ublkd` inside a private mount namespace (`unshare --mount --propagation private`)
/// with paired Source (`2 * i`) + Scratch (`2 * i + 1`) slots and waits until all `/dev/ublkb*`
/// devices and the Unix control socket are ready.
#[cfg(target_os = "linux")]
pub fn spawn_ublkd_tiered(cfg: &UblkTieredDaemonConfig) -> Result<UblkTieredDaemonHandle> {
    use std::fs;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    let control_sock = cfg.work_dir.join("ublkd-tiered.sock");
    validate_ublkd_control_sock_path("ublkd-tiered control", &control_sock)?;

    if !Path::new("/dev/ublk-control").exists() {
        return Err(KelsonError::ExternalTool(
            "/dev/ublk-control not available; run `modprobe ublk_drv`".into(),
        ));
    }
    let pairs = cfg.slot_pairs.max(1);
    let expected_slots = pairs * 2;

    ensure_secure_ublkd_tiered_dirs(cfg)?;

    let ready_file = cfg.work_dir.join("ublkd-tiered.ready");
    let log_path = cfg.work_dir.join("ublkd-tiered.log");
    remove_stale_owned_entry_nofollow(&control_sock, true)?;
    remove_stale_owned_entry_nofollow(&ready_file, false)?;

    let log_file = create_private_file_nofollow(&log_path)?;
    let log_err = log_file.try_clone()?;

    let args = build_ublkd_tiered_args(cfg, &control_sock, &ready_file);
    let mut child = Command::new("unshare")
        .args(&args)
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|e| KelsonError::ExternalTool(format!("failed to spawn kelson-ublkd: {e}")))?;

    let deadline = Instant::now() + cfg.ready_timeout.max(Duration::from_secs(1));
    while Instant::now() < deadline {
        if ready_file.exists() && control_sock.exists() {
            let ready_res = read_private_file_nofollow_bounded(&ready_file, 64 * 1024)
                .and_then(|raw| parse_and_validate_ready_slots(&raw, expected_slots));
            match ready_res {
                Ok(Some(slots))
                    if slots.iter().all(|p| {
                        fs::symlink_metadata(p).is_ok_and(|md| !md.file_type().is_symlink())
                    }) =>
                {
                    return Ok(UblkTieredDaemonHandle {
                        child: Mutex::new(Some(child)),
                        client: Arc::new(UblkTieredPoolClient::new(control_sock)),
                        slot_devs: slots,
                        slot_pairs: pairs,
                        log_path,
                    });
                }
                Ok(_) => {}
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(err);
                }
            }
        }
        if let Some(status) = child.try_wait()? {
            let logs =
                read_private_file_nofollow_bounded(&log_path, 256 * 1024).unwrap_or_default();
            return Err(KelsonError::ExternalTool(format!(
                "kelson-ublkd exited early with {status}:\n{logs}"
            )));
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    let _ = child.kill();
    let _ = child.wait();
    let logs = read_private_file_nofollow_bounded(&log_path, 256 * 1024).unwrap_or_default();
    Err(KelsonError::ExternalTool(format!(
        "kelson-ublkd timed out waiting for ready file:\n{logs}"
    )))
}

#[cfg(not(target_os = "linux"))]
pub fn spawn_ublkd_tiered(_cfg: &UblkTieredDaemonConfig) -> Result<UblkTieredDaemonHandle> {
    Err(KelsonError::ExternalTool(
        "spawn_ublkd_tiered requires Linux with ublk_drv".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kelson_block::tiered::TieredChunkStoreConfig;
    use kelson_core::LocalFsObjectStore;
    use kelson_fs::{ChangeStatus, diff_chunk_volumes, unified_diff_for_changes};
    use std::fs;

    #[test]
    fn tiered_chunk_read_provider_and_ingest_support_zero_vm_reader_and_fast_diff() {
        let tmp = tempfile::tempdir().unwrap();
        let obj_store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::open(tmp.path().join("obj")).unwrap());
        let chunk_store = Arc::new(
            TieredChunkStore::new(
                Arc::clone(&obj_store),
                TieredChunkStoreConfig {
                    ram_cache_bytes: 16 * 1024 * 1024,
                    nvme_cas_dir: Some(tmp.path().join("nvme-cas")),
                    ..TieredChunkStoreConfig::default()
                },
            )
            .unwrap(),
        );

        let src_v1 = tmp.path().join("repo-v1");
        fs::create_dir_all(src_v1.join("src")).unwrap();
        fs::create_dir_all(src_v1.join(".venv/bin")).unwrap();
        fs::write(
            src_v1.join("src/main.rs"),
            b"fn main() {\n    println!(\"hello v1\");\n}\n",
        )
        .unwrap();
        fs::write(src_v1.join("README.md"), b"# Kelson Repo\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/usr/bin/python3", src_v1.join(".venv/bin/python")).unwrap();

        let vol_bytes = 64 * 1024 * 1024u64;
        let m1 = ingest_dir_to_tiered_manifest(
            Some(&src_v1),
            "ws-src-v1",
            vol_bytes,
            &chunk_store,
            obj_store.as_ref(),
        )
        .unwrap();
        assert_eq!(m1.volume_size_bytes, vol_bytes);
        assert!(!m1.chunks.is_empty());

        // Clear RAM cache to prove Zero-VM reader transparently hydrates from NVMe / ObjectStore.
        chunk_store.clear_ram_cache();

        let vol1 = open_zero_vm_volume(&m1, Arc::clone(&chunk_store));
        let main_bytes = vol1.read_file("src/main.rs").unwrap();
        assert_eq!(
            String::from_utf8(main_bytes).unwrap(),
            "fn main() {\n    println!(\"hello v1\");\n}\n"
        );
        #[cfg(unix)]
        {
            let st = vol1.stat(".venv/bin/python").unwrap();
            assert_eq!(st.symlink_target.as_deref(), Some("/usr/bin/python3"));
        }
        let matches = vol1.grep("hello v1", false, None, 2).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].path, "src/main.rs");

        // Ingest modified tree v2 and run Zero-VM O(changed chunks) ext4_fast_diff!
        let src_dir = tmp.path().join("repo-v2");
        fs::create_dir_all(src_dir.join("src")).unwrap();
        fs::create_dir_all(src_dir.join(".venv/bin")).unwrap();
        fs::write(
            src_dir.join("src/main.rs"),
            b"fn main() {\n    println!(\"hello v2\");\n}\n",
        )
        .unwrap();
        let readme_v1_mtime = fs::metadata(src_v1.join("README.md"))
            .unwrap()
            .modified()
            .unwrap();
        let readme_v2_path = src_dir.join("README.md");
        fs::write(&readme_v2_path, b"# Kelson Repo\n").unwrap();
        fs::File::options()
            .write(true)
            .open(&readme_v2_path)
            .unwrap()
            .set_modified(readme_v1_mtime)
            .unwrap();
        fs::write(
            src_dir.join("src/added.rs"),
            b"pub fn added() -> u32 { 42 }\n",
        )
        .unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/usr/bin/python3", src_dir.join(".venv/bin/python")).unwrap();

        let m2 = ingest_dir_to_tiered_manifest(
            Some(&src_dir),
            "ws-src-v2",
            vol_bytes,
            &chunk_store,
            obj_store.as_ref(),
        )
        .unwrap();

        let map1 = Arc::new(manifest_to_sparse_chunk_map(&m1));
        let map2 = Arc::new(manifest_to_sparse_chunk_map(&m2));
        let prov1: Arc<dyn ChunkReadProvider> = Arc::new(TieredChunkReadProvider::from_manifest(
            Arc::clone(&chunk_store),
            &m1,
        ));
        let prov2: Arc<dyn ChunkReadProvider> = Arc::new(TieredChunkReadProvider::from_manifest(
            Arc::clone(&chunk_store),
            &m2,
        ));

        let diff_res = diff_chunk_volumes(&map1, &prov1, &map2, &prov2, None).unwrap();
        let changed_paths: BTreeMap<String, ChangeStatus> = diff_res
            .changes
            .iter()
            .map(|c| (c.path.clone(), c.status))
            .collect();
        assert_eq!(
            changed_paths.get("src/main.rs"),
            Some(&ChangeStatus::Modified)
        );
        assert_eq!(
            changed_paths.get("src/added.rs"),
            Some(&ChangeStatus::Added)
        );
        assert!(!changed_paths.contains_key("README.md"));

        let patch =
            unified_diff_for_changes(&map1, &prov1, &map2, &prov2, &diff_res.changes).unwrap();
        assert!(patch.contains("-    println!(\"hello v1\");"));
        assert!(patch.contains("+    println!(\"hello v2\");"));
        assert!(patch.contains("+pub fn added() -> u32 { 42 }"));
    }

    #[test]
    fn create_empty_tiered_manifest_is_valid_ext4_and_o1_cached() {
        let tmp = tempfile::tempdir().unwrap();
        let obj_store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::open(tmp.path().join("obj")).unwrap());
        let chunk_store = Arc::new(
            TieredChunkStore::in_memory(Arc::clone(&obj_store), 16 * 1024 * 1024).unwrap(),
        );

        let vol_bytes = 64 * 1024 * 1024u64;
        let m1 = create_empty_tiered_manifest(
            "empty-src-1",
            vol_bytes,
            &chunk_store,
            obj_store.as_ref(),
        )
        .unwrap();
        let segs_after_first = chunk_store.stats().segments_written;
        assert!(segs_after_first >= 1);
        assert!(!m1.chunks.is_empty());

        // Second empty volume of the same size reuses cached ext4 chunks + dedup index with 0 new segments!
        let m2 = create_empty_tiered_manifest(
            "empty-src-2",
            vol_bytes,
            &chunk_store,
            obj_store.as_ref(),
        )
        .unwrap();
        assert_eq!(chunk_store.stats().segments_written, segs_after_first);
        assert_eq!(m1.chunks, m2.chunks);
        assert_ne!(m1.version_id, m2.version_id);

        // Both manifests open cleanly as valid ext4 via ZeroVmExt4Volume!
        let vol = open_zero_vm_volume(&m2, Arc::clone(&chunk_store));
        let root_entries = vol.list_dir("", false).unwrap();
        assert!(root_entries.is_empty() || root_entries.iter().all(|e| e.path == "lost+found"));
    }

    #[test]
    fn build_ublkd_tiered_args_formats_paired_slot_sizes_and_flags() {
        let cfg = UblkTieredDaemonConfig {
            ublkd_bin: PathBuf::from("/usr/local/bin/kelson-ublkd"),
            work_dir: PathBuf::from("/tmp/ublk-tiered"),
            slot_pairs: 2,
            source_size_bytes: DEFAULT_SOURCE_VOLUME_BYTES,
            scratch_size_bytes: DEFAULT_SCRATCH_VOLUME_BYTES,
            store_uri: Some("gs://kelson-bench/prefix".into()),
            nvme_cache_dir: Some(PathBuf::from("/mnt/nvme/cache")),
            ram_cache_mb: 1024,
            nvme_cache_gb: 32,
            max_dirty_bytes: Some(128 * 1024 * 1024),
            ready_timeout: Duration::from_secs(10),
        };
        let args: Vec<String> = build_ublkd_tiered_args(
            &cfg,
            Path::new("/tmp/ublk-tiered/ublkd-tiered.sock"),
            Path::new("/tmp/ublk-tiered/ublkd-tiered.ready"),
        )
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();

        assert_eq!(
            &args[0..4],
            &[
                "--mount",
                "--propagation",
                "private",
                "/usr/local/bin/kelson-ublkd"
            ]
        );
        let slots_pos = args.iter().position(|a| a == "--slots").unwrap();
        assert_eq!(args[slots_pos + 1], "4");
        let sizes_pos = args.iter().position(|a| a == "--slot-sizes-bytes").unwrap();
        assert_eq!(
            args[sizes_pos + 1],
            format!(
                "{},{},{},{}",
                DEFAULT_SOURCE_VOLUME_BYTES,
                DEFAULT_SCRATCH_VOLUME_BYTES,
                DEFAULT_SOURCE_VOLUME_BYTES,
                DEFAULT_SCRATCH_VOLUME_BYTES
            )
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["--store-uri", "gs://kelson-bench/prefix"])
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["--nvme-cache-dir", "/mnt/nvme/cache"])
        );
        assert!(args.windows(2).any(|w| w == ["--ram-cache-mb", "1024"]));
        assert!(args.windows(2).any(|w| w == ["--nvme-cache-gb", "32"]));
        assert!(
            args.windows(2)
                .any(|w| w == ["--max-dirty-bytes", "134217728"])
        );
    }

    #[cfg(unix)]
    #[test]
    fn ublk_tiered_pool_client_rpc_framing_and_paired_rollback() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("mock-ublkd.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let seen_ops = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let seen_srv = Arc::clone(&seen_ops);

        let srv = std::thread::spawn(move || {
            for stream_res in listener.incoming() {
                let mut stream = stream_res.unwrap();
                let mut line = String::new();
                {
                    let mut reader = BufReader::new(&stream);
                    reader.read_line(&mut line).unwrap();
                }
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                seen_srv.lock().unwrap().push(req.clone());
                let op = req["op"].as_str().unwrap_or("");
                let resp = match op {
                    "status" => json!({
                        "status": "ok",
                        "slots": ["/dev/ublkb0", "/dev/ublkb1", "/dev/ublkb2", "/dev/ublkb3"],
                        "slot_statuses": [
                            {"slot": 0, "dev_path": "/dev/ublkb0", "size_bytes": 17179869184u64, "mode": "unbound"},
                            {"slot": 1, "dev_path": "/dev/ublkb1", "size_bytes": 34359738368u64, "mode": "unbound"}
                        ],
                        "cache_stats": {
                            "zero_hits": 1, "ram_hits": 2, "nvme_hits": 3, "remote_fetches": 4,
                            "singleflight_coalesced": 0, "corrupt_evictions": 0,
                            "segments_written": 1, "bytes_uploaded": 4096,
                            "ram_entries": 2, "ram_bytes": 131072,
                            "nvme_entries": 3, "nvme_bytes": 196608
                        }
                    }),
                    "bind_tiered" => {
                        let slot = req["slot"].as_u64().unwrap();
                        let vol = req["vol_id"].as_str().unwrap();
                        if vol == "fail-scratch" {
                            json!({"status": "error", "message": "simulated scratch bind failure"})
                        } else {
                            json!({
                                "status": "ok",
                                "dev_path": format!("/dev/ublkb{slot}"),
                                "manifest_version_id": format!("ver-{vol}")
                            })
                        }
                    }
                    "commit_tiered" => json!({
                        "status": "ok",
                        "manifest_version_id": "ver-committed-1",
                        "dirty_chunks": 7,
                        "uploaded_bytes": 88412,
                        "commit_ms": 4.25
                    }),
                    "stats_tiered" => json!({
                        "status": "ok",
                        "stats_tiered": {
                            "dev_path": "/dev/ublkb0",
                            "vol_id": "src-0",
                            "size_bytes": 17179869184u64,
                            "reads": 12,
                            "writes": 5,
                            "remote_read_misses": 2,
                            "cow_commits": 1,
                            "last_manifest_version": "ver-committed-1"
                        }
                    }),
                    "unbind_tiered" => json!({
                        "status": "ok",
                        "stats_tiered": {
                            "dev_path": format!("/dev/ublkb{}", req["slot"].as_u64().unwrap()),
                            "vol_id": "src-0",
                            "size_bytes": 17179869184u64
                        }
                    }),
                    "shutdown" => {
                        let mut out = serde_json::to_vec(&json!({"status": "ok"})).unwrap();
                        out.push(b'\n');
                        stream.write_all(&out).unwrap();
                        break;
                    }
                    other => {
                        json!({"status": "error", "message": format!("unexpected op {other}")})
                    }
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                stream.write_all(&out).unwrap();
            }
        });

        let client = UblkTieredPoolClient::new(&sock_path);
        let st = client.status().unwrap();
        assert_eq!(st.slots.len(), 4);
        assert_eq!(st.slot_statuses.len(), 2);
        assert_eq!(st.cache_stats.unwrap().remote_fetches, 4);

        // Paired bind succeeds for pair 0 -> slots 0 (source) & 1 (scratch).
        let src_ver = VersionId::new("ver-src-init");
        let scr_ver = VersionId::new("ver-scr-init");
        let bound = client
            .bind_pair_tiered(
                0,
                Some("gs://bucket/prefix"),
                "src-0",
                Some(&src_ver),
                "scr-0",
                Some(&scr_ver),
                false,
            )
            .unwrap();
        assert_eq!(bound.source_slot, 0);
        assert_eq!(bound.scratch_slot, 1);
        assert_eq!(bound.source_dev_path, "/dev/ublkb0");
        assert_eq!(bound.scratch_dev_path, "/dev/ublkb1");

        let commit = client.commit_tiered(0, true, Some(1), true).unwrap();
        assert_eq!(commit.manifest_version_id.as_str(), "ver-committed-1");
        assert_eq!(commit.dirty_chunks, 7);
        assert_eq!(commit.uploaded_bytes, 88412);

        let stats = client.stats_tiered(Some(0)).unwrap();
        assert_eq!(stats.stats_tiered.unwrap().remote_read_misses, 2);

        client.unbind_pair_tiered(0, false).unwrap();

        // Paired bind rollback: if scratch (slot 3) fails, source (slot 2) MUST be unbound!
        let err = client
            .bind_pair_tiered(1, None, "src-1", None, "fail-scratch", None, true)
            .unwrap_err();
        assert!(err.to_string().contains("simulated scratch bind failure"));

        client.shutdown().unwrap();
        srv.join().unwrap();

        let recorded = seen_ops.lock().unwrap();
        assert!(
            recorded
                .iter()
                .any(|v| v["op"] == "unbind_tiered" && v["slot"] == 2),
            "source slot 2 must be rolled back on scratch slot 3 bind failure: {recorded:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn ublk_tiered_pool_client_parallelizes_bind_and_commit_without_rpc_lock() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::Barrier;

        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("parallel-ublkd.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let bind_barrier = Arc::new(Barrier::new(2));
        let commit_barrier = Arc::new(Barrier::new(2));

        let srv = std::thread::spawn(move || {
            let mut workers = Vec::new();
            for stream_res in listener.incoming() {
                let mut stream = stream_res.unwrap();
                let mut line = String::new();
                {
                    let mut reader = BufReader::new(&stream);
                    reader.read_line(&mut line).unwrap();
                }
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let op = req["op"].as_str().unwrap_or("").to_string();
                if op == "shutdown" {
                    let mut out = serde_json::to_vec(&json!({"status": "ok"})).unwrap();
                    out.push(b'\n');
                    stream.write_all(&out).unwrap();
                    break;
                }
                let bb = Arc::clone(&bind_barrier);
                let cb = Arc::clone(&commit_barrier);
                workers.push(std::thread::spawn(move || {
                    let resp = match op.as_str() {
                        "bind_tiered" => {
                            // Both Source & Scratch bind RPCs MUST arrive concurrently to pass the barrier.
                            bb.wait();
                            let slot = req["slot"].as_u64().unwrap();
                            json!({
                                "status": "ok",
                                "dev_path": format!("/dev/ublkb{slot}"),
                                "manifest_version_id": format!("ver-slot-{slot}")
                            })
                        }
                        "commit_tiered" => {
                            // Both Source & Scratch commit RPCs MUST arrive concurrently to pass the barrier.
                            cb.wait();
                            let slot = req["slot"].as_u64().unwrap();
                            json!({
                                "status": "ok",
                                "manifest_version_id": format!("ver-commit-{slot}"),
                                "dirty_chunks": 1,
                                "uploaded_bytes": 4096,
                                "commit_ms": 1.0
                            })
                        }
                        other => {
                            json!({"status": "error", "message": format!("unexpected op {other}")})
                        }
                    };
                    let mut out = serde_json::to_vec(&resp).unwrap();
                    out.push(b'\n');
                    stream.write_all(&out).unwrap();
                }));
            }
            for w in workers {
                w.join().unwrap();
            }
        });

        let client = UblkTieredPoolClient::new(&sock_path).with_timeout(Duration::from_secs(3));
        let bound = client
            .bind_pair_tiered(0, None, "src-par", None, "scr-par", None, true)
            .unwrap();
        assert_eq!(bound.source_dev_path, "/dev/ublkb0");
        assert_eq!(bound.scratch_dev_path, "/dev/ublkb1");

        let (src_c, scr_c) = client
            .commit_pair_tiered(0, true, None, None, true)
            .unwrap();
        assert_eq!(src_c.manifest_version_id.as_str(), "ver-commit-0");
        assert_eq!(scr_c.manifest_version_id.as_str(), "ver-commit-1");

        client.shutdown().unwrap();
        srv.join().unwrap();
    }

    #[test]
    fn ublk_tiered_default_work_dir_avoids_tmp_and_validates_ready_slots() {
        let def = UblkTieredDaemonConfig::default();
        assert_eq!(def.work_dir, PathBuf::from("/run/kelson-ublkd-tiered"));

        assert!(is_valid_ublk_block_dev_path("/dev/ublkb0"));
        assert!(is_valid_ublk_block_dev_path("/dev/ublkb42"));
        for bad in [
            "/dev/sda",
            "/dev/ublkb",
            "/dev/ublkb-1",
            "/dev/ublkb0/../sda",
            "/dev/ublkb0\n",
            "/dev/ublkb0 ",
            "ublkb0",
            "/dev/ublkc0",
        ] {
            assert!(
                !is_valid_ublk_block_dev_path(bad),
                "expected invalid ublk dev path: {bad:?}"
            );
        }

        let valid = parse_and_validate_ready_slots(r#"["/dev/ublkb0","/dev/ublkb1"]"#, 2)
            .unwrap()
            .unwrap();
        assert_eq!(valid, vec!["/dev/ublkb0", "/dev/ublkb1"]);

        // Fewer than expected slots returns Ok(None) while daemon is still initializing.
        assert!(
            parse_and_validate_ready_slots(r#"["/dev/ublkb0"]"#, 2)
                .unwrap()
                .is_none()
        );

        // Injected host block device path or duplicate must fail closed immediately.
        let err = parse_and_validate_ready_slots(r#"["/dev/sda","/dev/ublkb1"]"#, 2).unwrap_err();
        assert!(err.to_string().contains("/dev/sda"), "err: {err}");
        let dup_err =
            parse_and_validate_ready_slots(r#"["/dev/ublkb0","/dev/ublkb0"]"#, 2).unwrap_err();
        assert!(dup_err.to_string().contains("duplicate"), "err: {dup_err}");
    }

    #[cfg(unix)]
    #[test]
    fn ublk_tiered_work_dir_and_log_file_reject_symlinks_and_unsafe_modes() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();

        // 1. Fresh work_dir is created with 0o700.
        let fresh_dir = tmp.path().join("fresh-ublkd");
        ensure_secure_private_dir(&fresh_dir).unwrap();
        let mode = fs::symlink_metadata(&fresh_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);

        // 2. Existing owned 0o755 dir is accepted and tightened to 0o700.
        let tight_dir = tmp.path().join("tighten-dir");
        fs::create_dir(&tight_dir).unwrap();
        fs::set_permissions(&tight_dir, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_secure_private_dir(&tight_dir).unwrap();
        assert_eq!(
            fs::symlink_metadata(&tight_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        // 3. Group/world-writable existing dir (0o775 / 0o777) MUST be rejected.
        let writable_dir = tmp.path().join("unsafe-writable");
        fs::create_dir(&writable_dir).unwrap();
        fs::set_permissions(&writable_dir, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(ensure_secure_private_dir(&writable_dir).is_err());

        // 4. Symlink work_dir MUST be rejected.
        let target_dir = tmp.path().join("real-target");
        fs::create_dir(&target_dir).unwrap();
        let link_dir = tmp.path().join("symlink-work");
        std::os::unix::fs::symlink(&target_dir, &link_dir).unwrap();
        assert!(ensure_secure_private_dir(&link_dir).is_err());

        // 5. Regular file as work_dir MUST be rejected.
        let reg_file = tmp.path().join("not-a-dir");
        fs::write(&reg_file, b"x").unwrap();
        assert!(ensure_secure_private_dir(&reg_file).is_err());

        // 6. Log file creation uses 0o600 + O_NOFOLLOW and refuses symlinks without clobbering target.
        let victim = tmp.path().join("victim.txt");
        fs::write(&victim, b"precious").unwrap();
        let log_link = fresh_dir.join("ublkd-tiered.log");
        std::os::unix::fs::symlink(&victim, &log_link).unwrap();
        assert!(create_private_file_nofollow(&log_link).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"precious");
        assert!(read_private_file_nofollow_bounded(&log_link, 1024).is_err());
        assert!(remove_stale_owned_entry_nofollow(&log_link, false).is_err());

        // 7. Legitimate regular log file is created 0o600 and can be cleanly recreated.
        let good_log = fresh_dir.join("good.log");
        let f = create_private_file_nofollow(&good_log).unwrap();
        drop(f);
        assert_eq!(
            fs::symlink_metadata(&good_log)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let f2 = create_private_file_nofollow(&good_log).unwrap();
        drop(f2);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_secure_private_dir_rejects_intermediate_symlinks_dotdot_and_writable_ancestors() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();

        // 1. Empty path and filesystem root MUST be rejected.
        assert!(ensure_secure_private_dir(Path::new("")).is_err());
        assert!(ensure_secure_private_dir(Path::new("/")).is_err());

        // 2. '..' traversal components MUST be rejected.
        assert!(ensure_secure_private_dir(&tmp.path().join("a/../b")).is_err());
        assert!(ensure_secure_private_dir(Path::new("../escape")).is_err());

        // 3. Intermediate symlink ancestor -> existing target subdir (0o755) MUST be rejected
        //    without fchmodding the target subdir.
        let target = tmp.path().join("victim_root");
        let existing_child = target.join("child");
        fs::create_dir_all(&existing_child).unwrap();
        fs::set_permissions(&existing_child, fs::Permissions::from_mode(0o755)).unwrap();

        let sym_ancestor = tmp.path().join("sym");
        std::os::unix::fs::symlink(&target, &sym_ancestor).unwrap();
        assert!(
            ensure_secure_private_dir(&sym_ancestor.join("child")).is_err(),
            "intermediate symlink to existing leaf must be rejected"
        );
        assert_eq!(
            fs::symlink_metadata(&existing_child)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755,
            "target child directory must not be fchmodded through intermediate symlink"
        );

        // 4. Intermediate symlink ancestor -> non-existent leaf MUST be rejected without creating target/new_child.
        assert!(
            ensure_secure_private_dir(&sym_ancestor.join("new_child")).is_err(),
            "intermediate symlink to missing leaf must be rejected"
        );
        assert!(
            !target.join("new_child").exists(),
            "must not create directory inside symlink target"
        );

        // 5. Group/world-writable non-root-sticky ancestor MUST be rejected without creating child.
        let gwrite_parent = tmp.path().join("gwrite_parent");
        fs::create_dir(&gwrite_parent).unwrap();
        fs::set_permissions(&gwrite_parent, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(
            ensure_secure_private_dir(&gwrite_parent.join("child")).is_err(),
            "group-writable non-root ancestor must be rejected"
        );
        assert!(!gwrite_parent.join("child").exists());

        // 6. Sticky shared /tmp itself as final leaf MUST be rejected (allowed as ancestor only).
        assert!(ensure_secure_private_dir(Path::new("/tmp")).is_err());

        // 7. Foreign-owned directory (/etc when non-root) MUST be rejected.
        if unsafe { libc::geteuid() } != 0 && Path::new("/etc").exists() {
            assert!(ensure_secure_private_dir(Path::new("/etc")).is_err());
        }

        // 8. Valid nested creation under temp dir creates every missing component with mode 0o700.
        let nested = tmp.path().join("valid_nested/level1/level2");
        ensure_secure_private_dir(&nested).unwrap();
        for p in [
            tmp.path().join("valid_nested"),
            tmp.path().join("valid_nested/level1"),
            nested.clone(),
        ] {
            assert_eq!(
                fs::symlink_metadata(&p).unwrap().permissions().mode() & 0o777,
                0o700,
                "created component {} must have mode 0o700",
                p.display()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn daemon_handle_shutdown_is_idempotent_on_drop_and_bounded_on_hung_socket() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Instant;

        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("ublkd-idempotent.sock");

        // Listener #1 serves the first shutdown RPC.
        let listener1 = UnixListener::bind(&sock_path).unwrap();
        let l1_hits = Arc::new(AtomicUsize::new(0));
        let l1_hits_srv = Arc::clone(&l1_hits);
        let srv1 = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener1.accept() {
                let mut line = String::new();
                let _ = BufReader::new(&stream).read_line(&mut line);
                l1_hits_srv.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(b"{\"status\":\"ok\"}\n");
                let _ = stream.flush();
            }
        });

        let child1 = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let handle1 = UblkTieredDaemonHandle {
            child: Mutex::new(Some(child1)),
            client: Arc::new(UblkTieredPoolClient::new(&sock_path)),
            slot_devs: vec!["/dev/ublkb0".to_string(), "/dev/ublkb1".to_string()],
            slot_pairs: 1,
            log_path: tmp.path().join("ublkd-1.log"),
        };

        handle1.shutdown_and_wait();
        srv1.join().unwrap();
        assert_eq!(l1_hits.load(Ordering::SeqCst), 1);

        // Bind a brand-new replacement daemon listener on the EXACT same socket path.
        let _ = fs::remove_file(&sock_path);
        let listener2 = UnixListener::bind(&sock_path).unwrap();
        listener2.set_nonblocking(true).unwrap();

        // Calling shutdown_and_wait again AND dropping handle1 must NOT touch listener #2.
        handle1.shutdown_and_wait();
        drop(handle1);
        match listener2.accept() {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!(
                "second shutdown_and_wait / Drop must not connect to replacement daemon socket, got {other:?}"
            ),
        }

        // Hung socket with default 60s client timeout MUST NOT block for 60s (bounded to <= 2s RPC + teardown).
        let hung_sock = tmp.path().join("ublkd-hung.sock");
        let hung_listener = UnixListener::bind(&hung_sock).unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let hung_srv = std::thread::spawn(move || {
            let mut held = Vec::new();
            if let Ok((stream, _)) = hung_listener.accept() {
                held.push(stream);
            }
            let _ = done_rx.recv();
            drop(held);
        });

        let child2 = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let handle2 = UblkTieredDaemonHandle {
            child: Mutex::new(Some(child2)),
            client: Arc::new(UblkTieredPoolClient::new(&hung_sock)), // default 60s timeout
            slot_devs: vec![],
            slot_pairs: 1,
            log_path: tmp.path().join("ublkd-2.log"),
        };

        let started = Instant::now();
        handle2.shutdown_and_wait();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(8),
            "hung control socket blocked shutdown_and_wait for {elapsed:?} (expected bounded ~2s, not 60s)"
        );
        let _ = done_tx.send(());
        hung_srv.join().unwrap();
    }

    #[test]
    fn validate_ublkd_control_sock_path_rejects_overlong_staging_paths() {
        let ok_sock = PathBuf::from("/tmp/kelson-ublkd/ublkd-tiered.sock");
        validate_ublkd_control_sock_path("ublkd-tiered control", &ok_sock).unwrap();

        // Work dir (88B) where `ublkd-tiered.sock` itself fits under 108B (88 + 18 = 106B)
        // and `ublkd.sock` fits (88 + 11 = 99B), but `kelson-ublkd`'s staging path
        // `<work_dir>/.u<pid_hex>-ffffff/s` (88 + 20 = 108B) exceeds 107B!
        let deep_work_dir = PathBuf::from(format!("/tmp/{}", "a".repeat(83)));
        assert_eq!(deep_work_dir.to_string_lossy().len(), 88);
        let deep_sock = deep_work_dir.join("ublkd-tiered.sock");
        assert!(
            deep_sock.to_string_lossy().len() <= crate::firecracker::UNIX_SUN_PATH_MAX_LEN,
            "control_sock itself fits under 108B"
        );
        let err = validate_ublkd_control_sock_path("ublkd-tiered control", &deep_sock)
            .expect_err("staging path > 107B must be rejected before spawning ublkd");
        assert!(matches!(err, KelsonError::InvalidArgument(_)));

        #[cfg(target_os = "linux")]
        {
            let tmp = tempfile::tempdir().unwrap();
            let overlong_work = tmp.path().join("x".repeat(80));
            let cfg = UblkTieredDaemonConfig {
                work_dir: overlong_work.clone(),
                ..UblkTieredDaemonConfig::default()
            };
            let spawn_err = spawn_ublkd_tiered(&cfg)
                .expect_err("spawn_ublkd_tiered must fail fast on overlong control_sock");
            assert!(
                matches!(spawn_err, KelsonError::InvalidArgument(_)),
                "expected InvalidArgument, got: {spawn_err:?}"
            );
            assert!(
                !overlong_work.exists(),
                "failed pre-validation must not create work_dir"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ensure_secure_ublkd_tiered_dirs_secures_file_store_uri_and_rejects_symlink() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let work_dir = tmp.path().join("work");
        let fresh_store = tmp.path().join("fresh-file-store");

        let cfg_ok = UblkTieredDaemonConfig {
            work_dir: work_dir.clone(),
            store_uri: Some(format!("file://{}", fresh_store.display())),
            nvme_cache_dir: None,
            ..UblkTieredDaemonConfig::default()
        };
        ensure_secure_ublkd_tiered_dirs(&cfg_ok)
            .expect("fresh file:// store_uri must be created with 0o700");
        let mode = std::fs::symlink_metadata(&fresh_store)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o700, "file:// store dir must be 0o700");

        let target = tmp.path().join("real-target");
        std::fs::create_dir(&target).unwrap();
        let sym_store = tmp.path().join("symlink-store");
        std::os::unix::fs::symlink(&target, &sym_store).unwrap();
        let cfg_sym = UblkTieredDaemonConfig {
            work_dir: work_dir.clone(),
            store_uri: Some(format!("file://{}", sym_store.display())),
            nvme_cache_dir: None,
            ..UblkTieredDaemonConfig::default()
        };
        let err = ensure_secure_ublkd_tiered_dirs(&cfg_sym)
            .expect_err("symlinked file:// store_uri must be rejected");
        assert!(matches!(err, KelsonError::InvalidArgument(_)));

        let cfg_empty = UblkTieredDaemonConfig {
            work_dir,
            store_uri: Some("file://   ".to_string()),
            nvme_cache_dir: None,
            ..UblkTieredDaemonConfig::default()
        };
        assert!(matches!(
            ensure_secure_ublkd_tiered_dirs(&cfg_empty),
            Err(KelsonError::InvalidArgument(_))
        ));
    }
}
