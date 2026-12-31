//! Kelson Portable Cross-Node Firecracker Checkpoint & Spot Resume Engine over GCS/S3.
//!
//! Replaces local-disk-only v1 checkpoints (`work_dir/checkpoints/<id>`) with immutable,
//! content-addressed, cross-node checkpoint manifests (`checkpoints/{cp_id}.json`) backed by any
//! [`ObjectStore`] (GCS, S3/R2, or local filesystem) and [`TieredChunkStore`]:
//! - **`chunk_and_upload_vm_mem`**: parallel 64 KiB BLAKE3 scan of `vm.mem` skipping sparse holes
//!   and all-zero chunks AND deduplicating unchanged guest RAM pages against `template_mem`
//!   (typically saving 70–85% RAM upload!), packing ONLY dirty pages into range-indexed immutable
//!   segments via `TieredChunkStore::put_segment_with_stats`.
//! - **`materialize_vm_mem_from_manifest`**: reconstructs sparse `restore.mem` on a cold Host B
//!   by copying unchanged template pages locally when `template_mem_path` is present (with BLAKE3
//!   verification) and parallel-fetching ONLY dirty chunks from GCS/S3 via
//!   `TieredChunkStore::get_chunks_batch` (`get_ranges`).

use kelson_block::tiered::{
    CHUNK_SIZE, ChunkLoc, ChunkStore, TieredChunkStore, TieredVolumeManifest, ZERO_CHUNK_HASH,
    hex_encode,
};
use kelson_core::{FenceToken, KelsonError, ObjectStore, Result, VersionId, validate_identifier};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Window size (in 64 KiB chunks = 64 MiB raw) processed per parallel scan+upload iteration so
/// even 4–16 GiB VM checkpoints stay bounded in host RAM.
const MEM_SCAN_WINDOW_CHUNKS: usize = 1024;

/// Batch size (in 64 KiB chunks = 32 MiB raw) fetched per `get_chunks_batch` call during restore.
const MEM_RESTORE_BATCH_CHUNKS: usize = 512;

fn default_true() -> bool {
    true
}

/// Portable cross-node Firecracker checkpoint manifest persisted at `checkpoints/{checkpoint_id}.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmCheckpointManifest {
    pub checkpoint_id: String,
    pub created_at_utc: String,
    pub source_manifest_version: VersionId,
    pub scratch_manifest_version: Option<VersionId>,
    pub vmstate_key: String,
    pub mem_manifest_version: VersionId,
    pub template_mem_manifest_version: Option<VersionId>,
    pub rootfs_digest: String,
    pub kernel_digest: String,
    pub cpu_template: Option<String>,
    pub fs_quiesced: bool,
    pub mounted: bool,
    #[serde(default)]
    pub mount_partial: bool,
    pub total_mem_bytes: u64,
    pub uploaded_mem_chunks: usize,
    pub deduped_template_chunks: usize,
    #[serde(default)]
    pub bind_dirs: Vec<String>,
    #[serde(default = "default_true")]
    pub auto_detect_bind_dirs: bool,
}

/// Statistics produced by [`chunk_and_upload_vm_mem`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MemUploadStats {
    pub total_bytes: u64,
    pub total_chunks: usize,
    pub zero_chunks_skipped: usize,
    pub deduped_template_chunks: usize,
    pub deduped_store_chunks: usize,
    pub dirty_non_template_chunks: usize,
    pub uploaded_chunks: usize,
    pub segments_written: usize,
    pub uploaded_bytes: u64,
    pub scan_ms: f64,
    pub upload_ms: f64,
}

/// Statistics produced by [`materialize_vm_mem_from_manifest`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MemRestoreStats {
    pub total_bytes: u64,
    pub total_populated_chunks: usize,
    pub copied_from_template_file: usize,
    pub fetched_from_store: usize,
    pub zero_chunks_sparse: usize,
    pub remote_fetches_delta: u64,
    pub restore_ms: f64,
}

/// Returns the canonical `ObjectStore` key `checkpoints/{cp_id}.json` after validating `cp_id`.
pub fn checkpoint_manifest_key(cp_id: &str) -> Result<String> {
    validate_identifier("checkpoint_id", cp_id, false)?;
    Ok(format!("checkpoints/{cp_id}.json"))
}

/// Returns the content-addressed `ObjectStore` key `checkpoints/vmstate/{hash_hex}` for a VM state blob.
pub fn checkpoint_vmstate_key(hash_hex: &str) -> String {
    format!("checkpoints/vmstate/{hash_hex}")
}

/// Validates that `vmstate_key` strictly matches `checkpoints/vmstate/<64 lowercase hex>`
/// and returns the expected 64-character BLAKE3 hex digest suffix.
pub fn validate_vmstate_key(vmstate_key: &str) -> Result<&str> {
    let Some(expected_hex) = vmstate_key.strip_prefix("checkpoints/vmstate/") else {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid vmstate_key {vmstate_key:?}: must match 'checkpoints/vmstate/<64-hex>'"
        )));
    };
    if expected_hex.len() != 64
        || !expected_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid vmstate_key {vmstate_key:?}: expected 64 lowercase hex characters"
        )));
    }
    Ok(expected_hex)
}

/// Persists a [`VmCheckpointManifest`] immutably at `checkpoints/{checkpoint_id}.json`.
pub fn save_checkpoint_manifest(
    manifest: &VmCheckpointManifest,
    object_store: &dyn ObjectStore,
) -> Result<String> {
    let key = checkpoint_manifest_key(&manifest.checkpoint_id)?;
    validate_vmstate_key(&manifest.vmstate_key)?;
    let bytes = serde_json::to_vec_pretty(manifest)?;
    object_store.put_if_absent(&key, bytes)?;
    Ok(key)
}

/// Loads and validates a [`VmCheckpointManifest`] from `checkpoints/{cp_id}.json`.
pub fn load_checkpoint_manifest(
    cp_id: &str,
    object_store: &dyn ObjectStore,
) -> Result<VmCheckpointManifest> {
    let key = checkpoint_manifest_key(cp_id)?;
    let (bytes, _) = object_store.get(&key)?;
    let manifest: VmCheckpointManifest = serde_json::from_slice(&bytes)?;
    if manifest.checkpoint_id != cp_id {
        return Err(KelsonError::Storage(format!(
            "checkpoint manifest {key} has mismatched checkpoint_id {:?} (expected {cp_id:?})",
            manifest.checkpoint_id
        )));
    }
    validate_vmstate_key(&manifest.vmstate_key)?;
    Ok(manifest)
}

/// Uploads Firecracker `vmstate` bytes immutably under `checkpoints/vmstate/{blake3_hex}` and returns the key.
pub fn upload_vmstate(vmstate_bytes: &[u8], object_store: &dyn ObjectStore) -> Result<String> {
    let digest = blake3::hash(vmstate_bytes).to_hex().to_string();
    let key = checkpoint_vmstate_key(&digest);
    match object_store.put_if_absent(&key, vmstate_bytes.to_vec()) {
        Ok(_) | Err(KelsonError::AlreadyExists(_)) => Ok(key),
        Err(e) => Err(e),
    }
}

/// Downloads Firecracker `vmstate` bytes from `vmstate_key`, strictly requiring
/// `checkpoints/vmstate/<64 lowercase hex>` and verifying BLAKE3 integrity unconditionally.
pub fn download_vmstate(vmstate_key: &str, object_store: &dyn ObjectStore) -> Result<Vec<u8>> {
    let expected_hex = validate_vmstate_key(vmstate_key)?;
    let (bytes, _) = object_store.get(vmstate_key)?;
    let actual_hex = blake3::hash(&bytes).to_hex().to_string();
    if actual_hex != expected_hex {
        return Err(KelsonError::ChecksumMismatch {
            id: vmstate_key.to_string(),
            expected: expected_hex.to_string(),
            actual: actual_hex,
        });
    }
    Ok(bytes)
}

/// Computes a streaming lowercase BLAKE3 hex digest of any file (e.g. `vmlinux` or `rootfs.ext4`)
/// for portable cross-node verification.
pub fn blake3_file_hex(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

#[inline]
fn is_all_zero(buf: &[u8]) -> bool {
    let (chunks, rem) = buf.as_chunks::<8>();
    chunks.iter().all(|w| u64::from_ne_bytes(*w) == 0) && rem.iter().all(|&b| b == 0)
}

/// Enumerates candidate non-hole 64 KiB chunk indices in `file` using `SEEK_DATA`/`SEEK_HOLE`
/// on Unix (skipping sparse zero holes in O(allocated extents)), falling back cleanly to linear
/// chunk enumeration if the filesystem does not support `SEEK_DATA`.
fn collect_non_hole_chunk_indices(file: &File, total_bytes: u64) -> Result<Vec<u32>> {
    if total_bytes == 0 {
        return Ok(Vec::new());
    }
    let chunk_size_u64 = CHUNK_SIZE as u64;
    let total_chunks = total_bytes.div_ceil(chunk_size_u64);
    if total_chunks > u64::from(u32::MAX) {
        return Err(KelsonError::InvalidArgument(format!(
            "vm memory file size {total_bytes} exceeds addressable chunk range"
        )));
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        use std::os::fd::AsRawFd;

        let fd = file.as_raw_fd();
        let mut indices = Vec::new();
        let mut pos: u64 = 0;
        let mut use_linear_fallback = false;

        while pos < total_bytes {
            let pos_off = libc::off_t::try_from(pos).map_err(|_| {
                KelsonError::InvalidArgument(format!("vm memory offset {pos} overflows off_t"))
            })?;
            // SAFETY: `fd` is an open file descriptor owned by `file` for the loop duration.
            let data_off = unsafe { libc::lseek(fd, pos_off, libc::SEEK_DATA) };
            if data_off < 0 {
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::ENXIO) => break,
                    Some(libc::EINVAL | libc::EOPNOTSUPP) => {
                        use_linear_fallback = true;
                        break;
                    }
                    _ => return Err(err.into()),
                }
            }
            let data_start = data_off as u64;
            if data_start >= total_bytes {
                break;
            }
            // SAFETY: `fd` is open and `data_off` is in-range.
            let hole_off = unsafe { libc::lseek(fd, data_off, libc::SEEK_HOLE) };
            let hole_start = if hole_off < 0 {
                let err = std::io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) {
                    use_linear_fallback = true;
                    break;
                }
                return Err(err.into());
            } else {
                (hole_off as u64).min(total_bytes)
            };

            let first_c = data_start / chunk_size_u64;
            let last_c_excl = hole_start.div_ceil(chunk_size_u64);
            for c in first_c..last_c_excl {
                indices.push(c as u32);
            }
            pos = last_c_excl.saturating_mul(chunk_size_u64);
        }

        if use_linear_fallback {
            let start_c = pos / chunk_size_u64;
            for c in start_c..total_chunks {
                indices.push(c as u32);
            }
        }
        Ok(indices)
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    {
        Ok((0..total_chunks as u32).collect())
    }
}

#[cfg(unix)]
fn read_chunk_padded_at(file: &File, total_bytes: u64, chunk_idx: u32) -> Result<Vec<u8>> {
    use std::os::unix::fs::FileExt;

    let offset = u64::from(chunk_idx) * (CHUNK_SIZE as u64);
    let to_read = (total_bytes.saturating_sub(offset)).min(CHUNK_SIZE as u64) as usize;
    let mut buf = vec![0u8; CHUNK_SIZE];
    if to_read > 0 {
        file.read_exact_at(&mut buf[..to_read], offset)?;
    }
    Ok(buf)
}

#[cfg(not(unix))]
fn read_chunk_padded_at(file: &File, total_bytes: u64, chunk_idx: u32) -> Result<Vec<u8>> {
    use std::io::{Seek, SeekFrom};

    let offset = u64::from(chunk_idx) * (CHUNK_SIZE as u64);
    let to_read = (total_bytes.saturating_sub(offset)).min(CHUNK_SIZE as u64) as usize;
    let mut f = file.try_clone()?;
    f.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; CHUNK_SIZE];
    if to_read > 0 {
        f.read_exact(&mut buf[..to_read])?;
    }
    Ok(buf)
}

#[cfg(unix)]
fn write_chunk_clamped_at(
    file: &File,
    total_bytes: u64,
    chunk_idx: u32,
    data: &[u8; CHUNK_SIZE],
) -> Result<()> {
    use std::os::unix::fs::FileExt;

    let offset = u64::from(chunk_idx) * (CHUNK_SIZE as u64);
    let to_write = (total_bytes.saturating_sub(offset)).min(CHUNK_SIZE as u64) as usize;
    if to_write > 0 {
        file.write_all_at(&data[..to_write], offset)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn write_chunk_clamped_at(
    file: &File,
    total_bytes: u64,
    chunk_idx: u32,
    data: &[u8; CHUNK_SIZE],
) -> Result<()> {
    use std::io::{Seek, SeekFrom, Write};

    let offset = u64::from(chunk_idx) * (CHUNK_SIZE as u64);
    let to_write = (total_bytes.saturating_sub(offset)).min(CHUNK_SIZE as u64) as usize;
    if to_write > 0 {
        let mut f = file.try_clone()?;
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(&data[..to_write])?;
    }
    Ok(())
}

enum ScannedMemChunk {
    Zero,
    TemplateMatch(u32, ChunkLoc),
    Dirty(u32, [u8; 32], Vec<u8>),
}

/// Scans a Firecracker guest memory file (`vm.mem`) in parallel at 64 KiB granularity:
/// - Skips sparse holes (via `SEEK_DATA`) and all-zero chunks (0 bytes stored).
/// - Reuses [`ChunkLoc`] directly from `template_mem` for every unchanged template RAM page
///   (typically 70–85% of guest RAM), avoiding both compression and object-store upload.
/// - Packs ONLY dirty RAM pages into immutable range-indexed segments via
///   [`TieredChunkStore::put_segment_with_stats`] and saves the resulting [`TieredVolumeManifest`]
///   in `object_store`.
pub fn chunk_and_upload_vm_mem(
    mem_path: &Path,
    template_mem: Option<&TieredVolumeManifest>,
    store: &TieredChunkStore,
    object_store: &dyn ObjectStore,
) -> Result<(TieredVolumeManifest, MemUploadStats)> {
    let file = File::open(mem_path)?;
    let total_bytes = file.metadata()?.len();
    let total_chunks = usize::try_from(total_bytes.div_ceil(CHUNK_SIZE as u64)).map_err(|_| {
        KelsonError::InvalidArgument(format!(
            "vm memory size {total_bytes} exceeds usize chunk count"
        ))
    })?;

    let mut stats = MemUploadStats {
        total_bytes,
        total_chunks,
        ..MemUploadStats::default()
    };

    if let Some(tpl) = template_mem {
        store.register_known_locs(tpl);
    }

    let template_by_hash: HashMap<[u8; 32], ChunkLoc> = template_mem
        .map(|tpl| {
            let mut map = HashMap::with_capacity(tpl.chunks.len());
            for &loc in tpl.chunks.values() {
                map.entry(loc.hash).or_insert(loc);
            }
            map
        })
        .unwrap_or_default();

    let t_scan_total = Instant::now();
    let candidates = collect_non_hole_chunk_indices(&file, total_bytes)?;
    stats.zero_chunks_skipped = total_chunks.saturating_sub(candidates.len());

    let mut chunks_map: BTreeMap<u32, ChunkLoc> = BTreeMap::new();
    let mut upload_elapsed_secs = 0.0f64;

    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(1, 8);

    for window in candidates.chunks(MEM_SCAN_WINDOW_CHUNKS) {
        let scanned: Vec<ScannedMemChunk> = if window.len() >= 8 && cfg!(unix) {
            let w_count = workers.min(window.len());
            let per_worker = window.len().div_ceil(w_count);
            let mut parts: Vec<Result<Vec<ScannedMemChunk>>> = Vec::with_capacity(w_count);
            let file_ref = &file;
            let tpl_by_hash_ref = &template_by_hash;

            std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(w_count);
                for slice in window.chunks(per_worker) {
                    handles.push(s.spawn(move || {
                        let mut local = Vec::with_capacity(slice.len());
                        for &chunk_idx in slice {
                            let buf = read_chunk_padded_at(file_ref, total_bytes, chunk_idx)?;
                            if is_all_zero(&buf) {
                                local.push(ScannedMemChunk::Zero);
                                continue;
                            }
                            let hash = *blake3::hash(&buf).as_bytes();
                            if hash == ZERO_CHUNK_HASH {
                                local.push(ScannedMemChunk::Zero);
                                continue;
                            }
                            if let Some(tpl) = template_mem
                                && let Some(&same_loc) = tpl.chunks.get(&chunk_idx)
                                && same_loc.hash == hash
                            {
                                local.push(ScannedMemChunk::TemplateMatch(chunk_idx, same_loc));
                                continue;
                            }
                            if let Some(&other_loc) = tpl_by_hash_ref.get(&hash) {
                                local.push(ScannedMemChunk::TemplateMatch(chunk_idx, other_loc));
                                continue;
                            }
                            local.push(ScannedMemChunk::Dirty(chunk_idx, hash, buf));
                        }
                        Ok::<_, KelsonError>(local)
                    }));
                }
                for h in handles {
                    match h.join() {
                        Ok(res) => parts.push(res),
                        Err(_) => parts.push(Err(KelsonError::Internal(
                            "parallel vm.mem scanner thread panicked".into(),
                        ))),
                    }
                }
            });

            let mut merged = Vec::with_capacity(window.len());
            for p in parts {
                merged.extend(p?);
            }
            merged
        } else {
            let mut merged = Vec::with_capacity(window.len());
            for &chunk_idx in window {
                let buf = read_chunk_padded_at(&file, total_bytes, chunk_idx)?;
                if is_all_zero(&buf) {
                    merged.push(ScannedMemChunk::Zero);
                    continue;
                }
                let hash = *blake3::hash(&buf).as_bytes();
                if hash == ZERO_CHUNK_HASH {
                    merged.push(ScannedMemChunk::Zero);
                    continue;
                }
                if let Some(tpl) = template_mem
                    && let Some(&same_loc) = tpl.chunks.get(&chunk_idx)
                    && same_loc.hash == hash
                {
                    merged.push(ScannedMemChunk::TemplateMatch(chunk_idx, same_loc));
                    continue;
                }
                if let Some(&other_loc) = template_by_hash.get(&hash) {
                    merged.push(ScannedMemChunk::TemplateMatch(chunk_idx, other_loc));
                    continue;
                }
                merged.push(ScannedMemChunk::Dirty(chunk_idx, hash, buf));
            }
            merged
        };

        let mut dirty_indices: Vec<u32> = Vec::new();
        let mut dirty_payloads: Vec<([u8; 32], Vec<u8>)> = Vec::new();
        for item in scanned {
            match item {
                ScannedMemChunk::Zero => {
                    stats.zero_chunks_skipped += 1;
                }
                ScannedMemChunk::TemplateMatch(idx, loc) => {
                    chunks_map.insert(idx, loc);
                    stats.deduped_template_chunks += 1;
                }
                ScannedMemChunk::Dirty(idx, hash, raw) => {
                    dirty_indices.push(idx);
                    dirty_payloads.push((hash, raw));
                }
            }
        }

        if !dirty_payloads.is_empty() {
            let t_up = Instant::now();
            stats.dirty_non_template_chunks += dirty_payloads.len();
            let (locs, seg_stats) = store.put_segment_with_stats(&dirty_payloads)?;
            upload_elapsed_secs += t_up.elapsed().as_secs_f64();

            stats.uploaded_chunks += seg_stats.packed_chunks;
            stats.deduped_store_chunks += seg_stats.deduped_chunks;
            stats.segments_written += seg_stats.segments_written;
            stats.uploaded_bytes = stats
                .uploaded_bytes
                .saturating_add(seg_stats.uploaded_bytes);

            for (idx, loc) in dirty_indices.into_iter().zip(locs) {
                chunks_map.insert(idx, loc);
            }
        }
    }

    let t_manifest = Instant::now();
    let vol_id = format!("vmmem-{}", uuid::Uuid::now_v7().simple());
    let mut manifest = TieredVolumeManifest {
        volume_id: vol_id,
        version_id: VersionId::new(""),
        volume_size_bytes: total_bytes,
        chunk_size: CHUNK_SIZE as u32,
        generation: 1,
        fence_token: FenceToken(1),
        clean_unmounted: true,
        chunks: chunks_map,
    };
    manifest.finalize_version_id();
    manifest.save_manifest(object_store)?;
    store.register_known_locs(&manifest);
    upload_elapsed_secs += t_manifest.elapsed().as_secs_f64();

    let total_elapsed_secs = t_scan_total.elapsed().as_secs_f64();
    stats.upload_ms = upload_elapsed_secs * 1000.0;
    stats.scan_ms = (total_elapsed_secs - upload_elapsed_secs).max(0.0) * 1000.0;

    Ok((manifest, stats))
}

struct TempFileGuard(Option<PathBuf>);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

/// Reconstructs a sparse Firecracker memory image (`dest_mem_path`) from `mem_manifest`:
/// - Pre-sizes `dest_mem_path` sparsely so all absent zero chunks consume 0 disk blocks and 0 I/O.
/// - When both `template_mem_path` (on local NVMe) and `template_mem` are available, copies
///   unchanged template-matching chunks locally (verifying BLAKE3 on every copied chunk and
///   falling back to `store` if any local byte mismatches).
/// - Parallel-fetches ONLY non-template / dirty chunks from GCS/S3 via
///   [`TieredChunkStore::get_chunks_batch`] (`get_ranges`).
pub fn materialize_vm_mem_from_manifest(
    mem_manifest: &TieredVolumeManifest,
    template_mem_path: Option<&Path>,
    template_mem: Option<&TieredVolumeManifest>,
    dest_mem_path: &Path,
    store: &TieredChunkStore,
) -> Result<MemRestoreStats> {
    let t0 = Instant::now();
    if mem_manifest.chunk_size as usize != CHUNK_SIZE {
        return Err(KelsonError::InvalidArgument(format!(
            "unsupported mem_manifest chunk_size {} (expected {CHUNK_SIZE})",
            mem_manifest.chunk_size
        )));
    }
    if let Some(parent) = dest_mem_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let before_remote = store.stats().remote_fetches;
    let total_bytes = mem_manifest.volume_size_bytes;
    let total_chunks = usize::try_from(total_bytes.div_ceil(CHUNK_SIZE as u64)).unwrap_or(0);
    let total_populated = mem_manifest.chunks.len();

    // Reject out-of-range chunk indices BEFORE touching disk or downloading chunks from object storage.
    for &dest_idx in mem_manifest.chunks.keys() {
        if u64::from(dest_idx)
            .checked_mul(CHUNK_SIZE as u64)
            .is_none_or(|off| off >= total_bytes)
        {
            return Err(KelsonError::InvalidArgument(format!(
                "mem_manifest chunk index {dest_idx} out of range for volume_size_bytes {total_bytes}"
            )));
        }
    }

    let tmp_name = format!(
        ".{}.{}.tmp",
        dest_mem_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("restore.mem"),
        uuid::Uuid::now_v7().simple()
    );
    let tmp_path = dest_mem_path.with_file_name(tmp_name);
    let mut tmp_guard = TempFileGuard(Some(tmp_path.clone()));

    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let dest_file = open_opts.open(&tmp_path)?;
    dest_file.set_len(total_bytes)?;

    struct LocalTemplateContext<'a> {
        file: File,
        len: u64,
        manifest: &'a TieredVolumeManifest,
        hash_to_idx: HashMap<[u8; 32], u32>,
    }

    type LocalCopyBatchResult = Result<(usize, Vec<(u32, ChunkLoc)>)>;

    // Open optional local template memory image & build content-addressed chunk index.
    let local_template: Option<LocalTemplateContext<'_>> = match (template_mem_path, template_mem) {
        (Some(tpl_path), Some(tpl_manifest)) if tpl_path.is_file() => {
            if let Ok(f) = File::open(tpl_path)
                && let Ok(md) = f.metadata()
            {
                let mut hash_to_idx = HashMap::with_capacity(tpl_manifest.chunks.len());
                for (&idx, loc) in &tpl_manifest.chunks {
                    hash_to_idx.entry(loc.hash).or_insert(idx);
                }
                Some(LocalTemplateContext {
                    file: f,
                    len: md.len(),
                    manifest: tpl_manifest,
                    hash_to_idx,
                })
            } else {
                None
            }
        }
        _ => None,
    };

    let mut local_copies: Vec<(u32, u32, ChunkLoc)> = Vec::new();
    let mut remote_fetches: Vec<(u32, ChunkLoc)> = Vec::new();

    for (&dest_idx, &loc) in &mem_manifest.chunks {
        if loc.hash == ZERO_CHUNK_HASH {
            continue;
        }
        if let Some(ref tpl) = local_template {
            if tpl
                .manifest
                .chunks
                .get(&dest_idx)
                .is_some_and(|t| t.hash == loc.hash)
            {
                local_copies.push((dest_idx, dest_idx, loc));
                continue;
            }
            if let Some(&src_idx) = tpl.hash_to_idx.get(&loc.hash) {
                local_copies.push((dest_idx, src_idx, loc));
                continue;
            }
        }
        remote_fetches.push((dest_idx, loc));
    }

    let mut copied_from_template = 0usize;
    if let Some(ref tpl) = local_template
        && !local_copies.is_empty()
    {
        let tpl_file = &tpl.file;
        let tpl_len = tpl.len;
        if local_copies.len() >= 64 && cfg!(unix) {
            let workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(2)
                .clamp(1, 8)
                .min(local_copies.len());
            let per_worker = local_copies.len().div_ceil(workers);
            let mut results: Vec<LocalCopyBatchResult> = Vec::with_capacity(workers);
            let dest_ref = &dest_file;

            std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(workers);
                for slice in local_copies.chunks(per_worker) {
                    handles.push(s.spawn(move || {
                        let mut ok_count = 0usize;
                        let mut fallbacks = Vec::new();
                        for &(dest_idx, src_idx, loc) in slice {
                            let buf = read_chunk_padded_at(tpl_file, tpl_len, src_idx)?;
                            if blake3::hash(&buf).as_bytes() == &loc.hash {
                                let arr: &[u8; CHUNK_SIZE] =
                                    buf.as_slice().try_into().map_err(|_| {
                                        KelsonError::Internal("chunk size mismatch".into())
                                    })?;
                                write_chunk_clamped_at(dest_ref, total_bytes, dest_idx, arr)?;
                                ok_count += 1;
                            } else {
                                fallbacks.push((dest_idx, loc));
                            }
                        }
                        Ok::<_, KelsonError>((ok_count, fallbacks))
                    }));
                }
                for h in handles {
                    match h.join() {
                        Ok(r) => results.push(r),
                        Err(_) => results.push(Err(KelsonError::Internal(
                            "parallel template mem copy thread panicked".into(),
                        ))),
                    }
                }
            });

            for r in results {
                let (ok_count, fallbacks) = r?;
                copied_from_template += ok_count;
                remote_fetches.extend(fallbacks);
            }
        } else {
            for (dest_idx, src_idx, loc) in local_copies {
                let buf = read_chunk_padded_at(tpl_file, tpl_len, src_idx)?;
                if blake3::hash(&buf).as_bytes() == &loc.hash {
                    let arr: &[u8; CHUNK_SIZE] = buf
                        .as_slice()
                        .try_into()
                        .map_err(|_| KelsonError::Internal("chunk size mismatch".into()))?;
                    write_chunk_clamped_at(&dest_file, total_bytes, dest_idx, arr)?;
                    copied_from_template += 1;
                } else {
                    remote_fetches.push((dest_idx, loc));
                }
            }
        }
    }

    let mut fetched_from_store = 0usize;
    for batch in remote_fetches.chunks(MEM_RESTORE_BATCH_CHUNKS) {
        let locs: Vec<ChunkLoc> = batch.iter().map(|(_, loc)| *loc).collect();
        let chunks = store.get_chunks_batch(&locs)?;
        for ((dest_idx, _), data) in batch.iter().zip(chunks) {
            write_chunk_clamped_at(&dest_file, total_bytes, *dest_idx, &data)?;
            fetched_from_store += 1;
        }
    }

    dest_file.sync_data()?;
    drop(dest_file);
    fs::rename(&tmp_path, dest_mem_path)?;
    tmp_guard.0 = None;

    let remote_fetches_delta = store.stats().remote_fetches.saturating_sub(before_remote);
    Ok(MemRestoreStats {
        total_bytes,
        total_populated_chunks: total_populated,
        copied_from_template_file: copied_from_template,
        fetched_from_store,
        zero_chunks_sparse: total_chunks.saturating_sub(total_populated),
        remote_fetches_delta,
        restore_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

/// Convenience helper formatting a 32-byte digest into lowercase hex (re-exported for callers).
pub fn digest_hex(bytes: &[u8; 32]) -> String {
    hex_encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kelson_block::tiered::TieredChunkStoreConfig;
    use kelson_core::LocalFsObjectStore;
    use std::io::Write;
    use std::sync::Arc;

    fn synthetic_chunk(seed: u32) -> [u8; CHUNK_SIZE] {
        let mut buf = [0u8; CHUNK_SIZE];
        let mut x = seed.wrapping_mul(2654435761) ^ 0x9e37_79b9;
        for word in buf.as_chunks_mut::<4>().0 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *word = x.to_le_bytes();
        }
        buf
    }

    #[test]
    fn vm_mem_checkpoint_achieves_over_75pct_template_dedup_and_recovers_exact_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let obj_store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::open(tmp.path().join("obj")).unwrap());

        let host_a_store = TieredChunkStore::new(
            Arc::clone(&obj_store),
            TieredChunkStoreConfig {
                ram_cache_bytes: 32 * 1024 * 1024,
                nvme_cas_dir: Some(tmp.path().join("host-a-nvme")),
                ..TieredChunkStoreConfig::default()
            },
        )
        .unwrap();

        // Build a synthetic 12 MiB template vm.mem (192 chunks: 40 zero holes + 152 non-zero pages).
        let total_chunks = 192u32;
        let total_bytes = u64::from(total_chunks) * (CHUNK_SIZE as u64);
        let tpl_mem_path = tmp.path().join("template.mem");
        {
            let mut f = File::create(&tpl_mem_path).unwrap();
            for c in 0..total_chunks {
                if c % 5 == 0 {
                    f.write_all(&[0u8; CHUNK_SIZE]).unwrap();
                } else {
                    f.write_all(&synthetic_chunk(c + 100)).unwrap();
                }
            }
            f.sync_all().unwrap();
        }

        let (tpl_manifest, tpl_stats) =
            chunk_and_upload_vm_mem(&tpl_mem_path, None, &host_a_store, obj_store.as_ref())
                .unwrap();
        assert_eq!(tpl_manifest.volume_size_bytes, total_bytes);
        assert_eq!(tpl_stats.deduped_template_chunks, 0);
        assert_eq!(tpl_manifest.chunks.len(), tpl_stats.uploaded_chunks);
        assert!(tpl_stats.zero_chunks_skipped >= 38);

        // Simulate running VM on Host A mutating ONLY 15% of non-zero RAM pages (22 dirty pages + 1 zeroed).
        let live_mem_path = tmp.path().join("live-host-a.mem");
        fs::copy(&tpl_mem_path, &live_mem_path).unwrap();
        {
            let mut f = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&live_mem_path)
                .unwrap();
            use std::io::{Seek, SeekFrom};
            let mut mutated = 0u32;
            for c in 0..total_chunks {
                if c % 5 != 0 && mutated < 22 {
                    f.seek(SeekFrom::Start(u64::from(c) * (CHUNK_SIZE as u64)))
                        .unwrap();
                    f.write_all(&synthetic_chunk(9000 + c)).unwrap();
                    mutated += 1;
                }
            }
            // Zero out one previously non-zero page (chunk 181).
            f.seek(SeekFrom::Start(181 * (CHUNK_SIZE as u64))).unwrap();
            f.write_all(&[0u8; CHUNK_SIZE]).unwrap();
            f.sync_all().unwrap();
        }

        let (live_manifest, live_stats) = chunk_and_upload_vm_mem(
            &live_mem_path,
            Some(&tpl_manifest),
            &host_a_store,
            obj_store.as_ref(),
        )
        .unwrap();

        let non_zero_total = live_stats.deduped_template_chunks + live_stats.uploaded_chunks;
        let dedup_ratio = live_stats.deduped_template_chunks as f64 / non_zero_total as f64;
        assert!(
            dedup_ratio > 0.75,
            "expected >75% template RAM deduplication, got {:.1}% (deduped={}, uploaded={})",
            dedup_ratio * 100.0,
            live_stats.deduped_template_chunks,
            live_stats.uploaded_chunks
        );
        assert_eq!(live_stats.uploaded_chunks, 22);
        assert!(!live_manifest.chunks.contains_key(&181));

        // Save portable VmCheckpointManifest + vmstate into ObjectStore.
        let vmstate_bytes = b"FIRECRACKER_VMSTATE_PAYLOAD_BYTES";
        let vmstate_key = upload_vmstate(vmstate_bytes, obj_store.as_ref()).unwrap();
        let cp_manifest = VmCheckpointManifest {
            checkpoint_id: "cp-spot-001".to_string(),
            created_at_utc: "2026-12-29T00:00:00Z".to_string(),
            source_manifest_version: VersionId::new("src-ver-1"),
            scratch_manifest_version: Some(VersionId::new("scr-ver-1")),
            vmstate_key: vmstate_key.clone(),
            mem_manifest_version: live_manifest.version_id.clone(),
            template_mem_manifest_version: Some(tpl_manifest.version_id.clone()),
            rootfs_digest: "aa".repeat(32),
            kernel_digest: "bb".repeat(32),
            cpu_template: Some("T2S".to_string()),
            fs_quiesced: true,
            mounted: true,
            mount_partial: false,
            total_mem_bytes: total_bytes,
            uploaded_mem_chunks: live_stats.uploaded_chunks,
            deduped_template_chunks: live_stats.deduped_template_chunks,
            bind_dirs: vec!["node_modules".to_string(), "target".to_string()],
            auto_detect_bind_dirs: false,
        };
        let saved_key = save_checkpoint_manifest(&cp_manifest, obj_store.as_ref()).unwrap();
        assert_eq!(saved_key, "checkpoints/cp-spot-001.json");

        // Host B (completely fresh TieredChunkStore!) restores checkpoint:
        // Case 1: Host B WITH local template.mem -> copies unchanged pages locally, fetches ONLY 22 dirty chunks!
        let host_b_store = TieredChunkStore::new(
            Arc::clone(&obj_store),
            TieredChunkStoreConfig {
                ram_cache_bytes: 32 * 1024 * 1024,
                nvme_cas_dir: Some(tmp.path().join("host-b-nvme")),
                ..TieredChunkStoreConfig::default()
            },
        )
        .unwrap();
        let loaded_cp = load_checkpoint_manifest("cp-spot-001", obj_store.as_ref()).unwrap();
        assert_eq!(loaded_cp, cp_manifest);
        assert_eq!(
            download_vmstate(&loaded_cp.vmstate_key, obj_store.as_ref()).unwrap(),
            vmstate_bytes
        );

        let loaded_mem_manifest = TieredVolumeManifest::load_manifest(
            obj_store.as_ref(),
            &loaded_cp.mem_manifest_version,
        )
        .unwrap();
        let loaded_tpl_manifest = TieredVolumeManifest::load_manifest(
            obj_store.as_ref(),
            loaded_cp.template_mem_manifest_version.as_ref().unwrap(),
        )
        .unwrap();

        let restored_warm_path = tmp.path().join("host-b-warm-restore.mem");
        let warm_stats = materialize_vm_mem_from_manifest(
            &loaded_mem_manifest,
            Some(&tpl_mem_path),
            Some(&loaded_tpl_manifest),
            &restored_warm_path,
            &host_b_store,
        )
        .unwrap();
        assert_eq!(
            warm_stats.copied_from_template_file,
            live_stats.deduped_template_chunks
        );
        assert_eq!(warm_stats.fetched_from_store, 22);
        assert_eq!(
            blake3_file_hex(&restored_warm_path).unwrap(),
            blake3_file_hex(&live_mem_path).unwrap()
        );

        // Case 2: Cold Host C WITHOUT local template.mem -> fetches all populated chunks from ObjectStore!
        let host_c_store =
            TieredChunkStore::in_memory(Arc::clone(&obj_store), 32 * 1024 * 1024).unwrap();
        let restored_cold_path = tmp.path().join("host-c-cold-restore.mem");
        let cold_stats = materialize_vm_mem_from_manifest(
            &loaded_mem_manifest,
            None,
            None,
            &restored_cold_path,
            &host_c_store,
        )
        .unwrap();
        assert_eq!(cold_stats.copied_from_template_file, 0);
        assert_eq!(
            cold_stats.fetched_from_store,
            loaded_mem_manifest.chunks.len()
        );
        assert_eq!(
            blake3_file_hex(&restored_cold_path).unwrap(),
            blake3_file_hex(&live_mem_path).unwrap()
        );
    }

    #[test]
    fn materialize_handles_unaligned_size_and_corrupt_template_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let obj_store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::open(tmp.path().join("obj")).unwrap());
        let store = TieredChunkStore::in_memory(Arc::clone(&obj_store), 8 * 1024 * 1024).unwrap();

        let src_path = tmp.path().join("unaligned.mem");
        let mut raw = vec![0u8; CHUNK_SIZE * 2 + 1337];
        raw[..CHUNK_SIZE].copy_from_slice(&synthetic_chunk(1));
        raw[CHUNK_SIZE * 2..CHUNK_SIZE * 2 + 1337].fill(0xAB);
        fs::write(&src_path, &raw).unwrap();

        let (manifest, _) =
            chunk_and_upload_vm_mem(&src_path, None, &store, obj_store.as_ref()).unwrap();

        // Corrupt a local copy of the template file and verify fallback fetches clean bytes from store!
        let bad_tpl = tmp.path().join("bad-template.mem");
        let mut corrupted = raw.clone();
        corrupted[10] ^= 0xFF;
        fs::write(&bad_tpl, &corrupted).unwrap();

        let restored = tmp.path().join("restored-unaligned.mem");
        let stats = materialize_vm_mem_from_manifest(
            &manifest,
            Some(&bad_tpl),
            Some(&manifest),
            &restored,
            &store,
        )
        .unwrap();
        assert_eq!(stats.fetched_from_store, 1); // chunk 0 fell back to store due to BLAKE3 mismatch
        assert_eq!(stats.copied_from_template_file, 1); // chunk 2 matched cleanly
        assert_eq!(fs::read(&restored).unwrap(), raw);
    }

    #[test]
    fn vmstate_key_validation_blocks_arbitrary_store_reads_and_blake3_bypass() {
        let tmp = tempfile::tempdir().unwrap();
        let obj_store = LocalFsObjectStore::open(tmp.path().join("obj")).unwrap();

        // Plant an unrelated secret object in the store.
        obj_store
            .put("secrets/tenant-key.json", b"TOP_SECRET".to_vec())
            .unwrap();

        // Reject arbitrary keys, short hashes, uppercase hex, and path traversal.
        for bad_key in [
            "secrets/tenant-key.json",
            "checkpoints/vmstate/short",
            &format!("checkpoints/vmstate/{}", "AA".repeat(32)),
            &format!("checkpoints/vmstate/{}/extra", "aa".repeat(32)),
            "checkpoints/vmstate/../secrets/tenant-key.json",
        ] {
            assert!(
                matches!(
                    download_vmstate(bad_key, &obj_store),
                    Err(KelsonError::InvalidArgument(_))
                ),
                "expected InvalidArgument for bad vmstate_key={bad_key:?}"
            );
        }

        // Tampered checkpoint manifest with arbitrary `vmstate_key` must be rejected on load.
        let tampered_json = serde_json::json!({
            "checkpoint_id": "cp-evil-1",
            "created_at_utc": "2026-12-30T00:00:00Z",
            "source_manifest_version": "v1",
            "scratch_manifest_version": null,
            "vmstate_key": "secrets/tenant-key.json",
            "mem_manifest_version": "m1",
            "template_mem_manifest_version": null,
            "rootfs_digest": "aa".repeat(32),
            "kernel_digest": "bb".repeat(32),
            "cpu_template": null,
            "fs_quiesced": false,
            "mounted": true,
            "total_mem_bytes": 1024,
            "uploaded_mem_chunks": 0,
            "deduped_template_chunks": 0
        });
        obj_store
            .put(
                "checkpoints/cp-evil-1.json",
                serde_json::to_vec(&tampered_json).unwrap(),
            )
            .unwrap();
        assert!(matches!(
            load_checkpoint_manifest("cp-evil-1", &obj_store),
            Err(KelsonError::InvalidArgument(_))
        ));

        // Corrupted bytes at a syntactically valid vmstate key must fail BLAKE3 ChecksumMismatch.
        let valid_key = format!("checkpoints/vmstate/{}", "00".repeat(32));
        obj_store
            .put(&valid_key, b"corrupted-bytes".to_vec())
            .unwrap();
        assert!(matches!(
            download_vmstate(&valid_key, &obj_store),
            Err(KelsonError::ChecksumMismatch { .. })
        ));

        // Legacy manifest JSON omitting `bind_dirs` / `auto_detect_bind_dirs` deserializes with safe defaults.
        let valid_vmstate_key = upload_vmstate(b"good-vmstate", &obj_store).unwrap();
        let legacy_json = serde_json::json!({
            "checkpoint_id": "cp-legacy-1",
            "created_at_utc": "2026-12-30T00:00:00Z",
            "source_manifest_version": "v1",
            "scratch_manifest_version": null,
            "vmstate_key": valid_vmstate_key,
            "mem_manifest_version": "m1",
            "template_mem_manifest_version": null,
            "rootfs_digest": "aa".repeat(32),
            "kernel_digest": "bb".repeat(32),
            "cpu_template": null,
            "fs_quiesced": false,
            "mounted": true,
            "total_mem_bytes": 1024,
            "uploaded_mem_chunks": 0,
            "deduped_template_chunks": 0
        });
        obj_store
            .put(
                "checkpoints/cp-legacy-1.json",
                serde_json::to_vec(&legacy_json).unwrap(),
            )
            .unwrap();
        let loaded = load_checkpoint_manifest("cp-legacy-1", &obj_store).unwrap();
        assert!(loaded.bind_dirs.is_empty());
        assert!(loaded.auto_detect_bind_dirs);
    }

    #[test]
    fn materialize_vm_mem_rejects_out_of_range_chunks_without_fetching_and_sets_0600() {
        let tmp = tempfile::tempdir().unwrap();
        let obj_store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::open(tmp.path().join("obj")).unwrap());
        let chunk_store = TieredChunkStore::new(
            Arc::clone(&obj_store),
            TieredChunkStoreConfig {
                nvme_cas_dir: Some(tmp.path().join("nvme")),
                ram_cache_bytes: 8 * 1024 * 1024,
                max_nvme_bytes: 32 * 1024 * 1024,
                ..TieredChunkStoreConfig::default()
            },
        )
        .unwrap();

        // 1. Out-of-range chunk index (dest_idx * CHUNK_SIZE >= volume_size_bytes) MUST fail with
        //    InvalidArgument BEFORE touching disk or issuing any remote chunk fetches.
        let mut bad_manifest = TieredVolumeManifest::empty("mem-bad", 2 * CHUNK_SIZE as u64);
        bad_manifest.chunks.insert(
            2, // offset = 2 * CHUNK_SIZE == total_bytes (out of range!)
            ChunkLoc {
                hash: [0x11; 32],
                seg_id: [0xaa; 32],
                offset: 0,
                len: 64,
            },
        );
        let bad_dst = tmp.path().join("bad.mem");
        let before_fetches = chunk_store.stats().remote_fetches;
        let err =
            materialize_vm_mem_from_manifest(&bad_manifest, None, None, &bad_dst, &chunk_store)
                .expect_err("out-of-range chunk index must be rejected");
        assert!(
            matches!(err, KelsonError::InvalidArgument(_)),
            "expected InvalidArgument, got: {err:?}"
        );
        assert_eq!(
            chunk_store.stats().remote_fetches,
            before_fetches,
            "rejected manifest must trigger zero remote chunk fetches"
        );
        assert!(
            !bad_dst.exists(),
            "rejected manifest must not leave dest file"
        );

        // Also reject u32::MAX overflow.
        let mut overflow_manifest =
            TieredVolumeManifest::empty("mem-overflow", 2 * CHUNK_SIZE as u64);
        overflow_manifest.chunks.insert(
            u32::MAX,
            ChunkLoc {
                hash: [0x22; 32],
                seg_id: [0xbb; 32],
                offset: 0,
                len: 64,
            },
        );
        assert!(matches!(
            materialize_vm_mem_from_manifest(
                &overflow_manifest,
                None,
                None,
                &bad_dst,
                &chunk_store
            ),
            Err(KelsonError::InvalidArgument(_))
        ));

        // 2. Valid manifest materializes with strict 0o600 permissions on Unix.
        let src_mem = tmp.path().join("src.mem");
        {
            let mut f = File::create(&src_mem).unwrap();
            f.write_all(&synthetic_chunk(7)).unwrap();
            f.write_all(&[0u8; CHUNK_SIZE]).unwrap();
        }
        let (good_manifest, _) =
            chunk_and_upload_vm_mem(&src_mem, None, &chunk_store, obj_store.as_ref()).unwrap();
        let good_dst = tmp.path().join("good.mem");
        materialize_vm_mem_from_manifest(&good_manifest, None, None, &good_dst, &chunk_store)
            .unwrap();
        assert_eq!(fs::read(&good_dst).unwrap(), fs::read(&src_mem).unwrap());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&good_dst)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o600,
                "materialized guest RAM must have 0o600 permissions"
            );
        }
    }

    #[test]
    fn checkpoint_manifest_mount_partial_serde_roundtrip_and_legacy_compat() {
        let obj_store = kelson_core::InMemoryObjectStore::new();
        let vmstate_key = upload_vmstate(b"vmstate-partial-test", &obj_store).unwrap();
        let partial_cp = VmCheckpointManifest {
            checkpoint_id: "cp-partial-serde".to_string(),
            created_at_utc: "2026-12-31T00:00:00Z".to_string(),
            source_manifest_version: VersionId::new("src-1"),
            scratch_manifest_version: Some(VersionId::new("scr-1")),
            vmstate_key: vmstate_key.clone(),
            mem_manifest_version: VersionId::new("mem-1"),
            template_mem_manifest_version: None,
            rootfs_digest: "aa".repeat(32),
            kernel_digest: "bb".repeat(32),
            cpu_template: None,
            fs_quiesced: true,
            mounted: true,
            mount_partial: true,
            total_mem_bytes: 4096,
            uploaded_mem_chunks: 1,
            deduped_template_chunks: 0,
            bind_dirs: vec!["node_modules".to_string()],
            auto_detect_bind_dirs: true,
        };
        save_checkpoint_manifest(&partial_cp, &obj_store).unwrap();
        let loaded = load_checkpoint_manifest("cp-partial-serde", &obj_store).unwrap();
        assert!(loaded.mounted);
        assert!(loaded.mount_partial);
        assert_eq!(loaded, partial_cp);

        // Legacy manifests serialized without `mount_partial` must default to `false`.
        let mut legacy_val = serde_json::to_value(&partial_cp).unwrap();
        legacy_val.as_object_mut().unwrap().remove("mount_partial");
        let legacy: VmCheckpointManifest = serde_json::from_value(legacy_val).unwrap();
        assert!(legacy.mounted);
        assert!(
            !legacy.mount_partial,
            "legacy manifests without mount_partial must deserialize as mount_partial=false"
        );
    }
}
