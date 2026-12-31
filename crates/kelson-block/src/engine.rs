use crate::manifest::{BlockConfig, BlockPack, HeadObject, PackEntry, VolumeManifest};
use chrono::{DateTime, Duration, Utc};
use kelson_core::{FenceToken, KelsonError, ObjectStore, Result, VersionId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};
use std::sync::Arc;

const PACK_MAGIC: &[u8; 5] = b"AWPK\x01";
const MAX_FORK_WORKERS: usize = 64;
/// Hard upper bound on decompressed block pack size (256 MiB) to prevent zstd zip-bomb OOM DoS
/// before BLAKE3 verification while accommodating full default 128 MiB chunk packs
/// (`21 + 1024 * (4 + 131072) = 134,221,845` bytes).
const MAX_DECOMPRESSED_PACK_BYTES: usize = 256 * 1024 * 1024;
/// Default number of recent manifests retained per live volume during `gc_sweep`.
pub const DEFAULT_KEEP_MANIFESTS: usize = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WriteResult {
    pub manifest_version: VersionId,
    pub generation: u64,
    pub fence_token: FenceToken,
    pub packs_written: usize,
    pub compacted_chunks: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionReport {
    pub compacted_chunks: Vec<u64>,
    pub packs_before: usize,
    pub packs_after: usize,
    pub fence_token: FenceToken,
    pub manifest_version: VersionId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GcReport {
    pub live_packs_kept: usize,
    pub grace_period_kept: usize,
    pub deleted_packs: usize,
    #[serde(default)]
    pub deleted_manifests: usize,
    pub reclaimed_bytes: u64,
}

#[derive(Clone)]
pub struct BlockVolumeEngine {
    store: Arc<dyn ObjectStore>,
    config: BlockConfig,
}

impl BlockVolumeEngine {
    pub fn new(store: Arc<dyn ObjectStore>, config: BlockConfig) -> Self {
        Self { store, config }
    }

    pub fn config(&self) -> &BlockConfig {
        &self.config
    }

    pub fn store(&self) -> Arc<dyn ObjectStore> {
        Arc::clone(&self.store)
    }

    fn head_key(vol_id: &str) -> String {
        format!("h/{vol_id}")
    }

    fn manifest_key(vol_id: &str, ver: &VersionId) -> String {
        format!("m/{vol_id}/{}", ver.as_str())
    }

    fn pack_key(pack_id: &VersionId) -> String {
        format!("bp/{}", pack_id.as_str())
    }

    fn encode_pack(&self, pack: &BlockPack) -> Result<(VersionId, Vec<u8>)> {
        let block_size_u32 = u32::try_from(pack.block_size).map_err(|_| {
            KelsonError::InvalidArgument(format!("pack block_size too large: {}", pack.block_size))
        })?;
        let count_u32 = u32::try_from(pack.blocks.len())
            .map_err(|_| KelsonError::InvalidArgument("too many blocks in pack".into()))?;
        let header_len: usize = 5 + 8 + 4 + 4;
        let entry_len = 4usize
            .checked_add(pack.block_size)
            .ok_or_else(|| KelsonError::InvalidArgument("pack entry overflow".into()))?;
        let payload_len = pack
            .blocks
            .len()
            .checked_mul(entry_len)
            .ok_or_else(|| KelsonError::InvalidArgument("pack size overflow".into()))?;
        let cap = header_len
            .checked_add(payload_len)
            .ok_or_else(|| KelsonError::InvalidArgument("pack size overflow".into()))?;
        if cap > MAX_DECOMPRESSED_PACK_BYTES {
            return Err(KelsonError::InvalidArgument(format!(
                "block pack size ({cap} bytes) exceeds maximum decompressed size ({MAX_DECOMPRESSED_PACK_BYTES} bytes)"
            )));
        }
        let mut raw = Vec::with_capacity(cap);
        raw.extend_from_slice(PACK_MAGIC);
        raw.extend_from_slice(&pack.chunk_idx.to_le_bytes());
        raw.extend_from_slice(&block_size_u32.to_le_bytes());
        raw.extend_from_slice(&count_u32.to_le_bytes());
        for (&local_idx, data) in &pack.blocks {
            if data.len() != pack.block_size {
                return Err(KelsonError::InvalidArgument(format!(
                    "pack block {local_idx} len {} != block_size {}",
                    data.len(),
                    pack.block_size
                )));
            }
            raw.extend_from_slice(&local_idx.to_le_bytes());
            raw.extend_from_slice(data);
        }
        let compressed = zstd::stream::encode_all(Cursor::new(&raw), self.config.zstd_level)
            .map_err(|e| KelsonError::Storage(format!("zstd pack encode failed: {e}")))?;
        let pack_id = VersionId::from_bytes(&raw);
        Ok((pack_id, compressed))
    }

    fn decode_pack(&self, pack_id: &VersionId, compressed: &[u8]) -> Result<BlockPack> {
        let decoder = zstd::stream::read::Decoder::new(Cursor::new(compressed))
            .map_err(|e| KelsonError::Storage(format!("zstd pack decode failed: {e}")))?;
        let mut raw = Vec::new();
        decoder
            .take((MAX_DECOMPRESSED_PACK_BYTES as u64).saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| KelsonError::Storage(format!("zstd pack decode failed: {e}")))?;
        if raw.len() > MAX_DECOMPRESSED_PACK_BYTES {
            return Err(KelsonError::Storage(format!(
                "block pack {} exceeds maximum decompressed size ({MAX_DECOMPRESSED_PACK_BYTES} bytes)",
                Self::pack_key(pack_id)
            )));
        }
        let actual = VersionId::from_bytes(&raw);
        if actual != *pack_id {
            return Err(KelsonError::ChecksumMismatch {
                id: Self::pack_key(pack_id),
                expected: pack_id.0.clone(),
                actual: actual.0,
            });
        }
        if raw.starts_with(PACK_MAGIC) {
            if raw.len() < 21 {
                return Err(KelsonError::Storage(
                    "truncated binary block pack header".into(),
                ));
            }
            let chunk_idx = u64::from_le_bytes(raw[5..13].try_into().unwrap());
            let block_size = u32::from_le_bytes(raw[13..17].try_into().unwrap()) as usize;
            let count = u32::from_le_bytes(raw[17..21].try_into().unwrap()) as usize;
            let stride = 4usize
                .checked_add(block_size)
                .ok_or_else(|| KelsonError::Storage("binary pack stride overflow".into()))?;
            let expected_len = 21usize
                .checked_add(
                    count
                        .checked_mul(stride)
                        .ok_or_else(|| KelsonError::Storage("binary pack size overflow".into()))?,
                )
                .ok_or_else(|| KelsonError::Storage("binary pack len overflow".into()))?;
            if raw.len() != expected_len {
                return Err(KelsonError::Storage(format!(
                    "binary block pack size mismatch: got {}, expected {expected_len}",
                    raw.len()
                )));
            }
            let mut blocks = BTreeMap::new();
            let mut off = 21usize;
            for _ in 0..count {
                let local_idx = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
                off += 4;
                blocks.insert(local_idx, raw[off..off + block_size].to_vec());
                off += block_size;
            }
            return Ok(BlockPack {
                chunk_idx,
                block_size,
                blocks,
            });
        }
        // Backward compatibility for legacy JSON-encoded packs.
        Ok(serde_json::from_slice(&raw)?)
    }

    fn put_pack(&self, pack: &BlockPack) -> Result<PackEntry> {
        let (pack_id, compressed) = self.encode_pack(pack)?;
        let key = Self::pack_key(&pack_id);
        let compressed_bytes = compressed.len();
        // Always PUT so S3/object-store last_modified is refreshed and GC grace period
        // cannot be defeated by an older unreferenced copy of identical bytes.
        self.store.put(&key, compressed)?;
        Ok(PackEntry {
            pack_id,
            block_indices: pack.blocks.keys().copied().collect(),
            compressed_bytes,
            created_at: Utc::now(),
        })
    }

    pub fn load_head(&self, vol_id: &str) -> Result<(HeadObject, String)> {
        kelson_core::validate_identifier("vol_id", vol_id, false)?;
        let (bytes, meta) = self.store.get(&Self::head_key(vol_id))?;
        let head: HeadObject = serde_json::from_slice(&bytes)?;
        Ok((head, meta.etag))
    }

    pub fn load_manifest(&self, vol_id: &str, ver: &VersionId) -> Result<VolumeManifest> {
        kelson_core::validate_identifier("vol_id", vol_id, false)?;
        kelson_core::validate_identifier("version_id", ver.as_str(), false)?;
        let (bytes, _) = self.store.get(&Self::manifest_key(vol_id, ver))?;
        let manifest: VolumeManifest = serde_json::from_slice(&bytes)?;
        let actual = manifest.compute_version_id()?;
        if actual != *ver || manifest.version_id != *ver {
            return Err(KelsonError::ChecksumMismatch {
                id: Self::manifest_key(vol_id, ver),
                expected: ver.0.clone(),
                actual: actual.0,
            });
        }
        Ok(manifest)
    }

    pub fn load_current_manifest(&self, vol_id: &str) -> Result<VolumeManifest> {
        kelson_core::validate_identifier("vol_id", vol_id, false)?;
        let (head, _) = self.load_head(vol_id)?;
        self.load_manifest(vol_id, &head.manifest_version)
    }

    pub fn create_volume(&self, vol_id: &str, volume_size_bytes: u64) -> Result<VolumeManifest> {
        kelson_core::validate_identifier("vol_id", vol_id, false)?;
        self.config.validate()?;
        let mut manifest = VolumeManifest {
            volume_id: vol_id.to_string(),
            version_id: VersionId::new(""),
            volume_size_bytes,
            block_size: self.config.block_size,
            chunk_blocks: self.config.chunk_blocks,
            generation: 0,
            fence_token: FenceToken(1),
            created_at: Utc::now(),
            chunks: BTreeMap::new(),
        };
        manifest.version_id = manifest.compute_version_id()?;
        let m_bytes = serde_json::to_vec(&manifest)?;
        self.store
            .put(&Self::manifest_key(vol_id, &manifest.version_id), m_bytes)?;

        let head = HeadObject {
            volume_id: vol_id.to_string(),
            manifest_version: manifest.version_id.clone(),
            generation: 0,
            fence_token: FenceToken(1),
            updated_at: Utc::now(),
        };
        self.store
            .put_if_absent(&Self::head_key(vol_id), serde_json::to_vec(&head)?)?;
        tracing::info!(
            vol_id,
            volume_size_bytes,
            manifest_version = %manifest.version_id.short(),
            "created block volume"
        );
        Ok(manifest)
    }

    /// Deletes a block volume's head pointer (`h/{vol_id}`) and all of its manifest objects
    /// (`m/{vol_id}/*`). Shared content-addressed packs (`bp/*`) are kept intact so forked
    /// volumes remain unaffected; call [`Self::gc_sweep`] to reclaim unreferenced packs.
    ///
    /// Returns the total number of deleted metadata objects (head + manifests).
    pub fn delete_volume(&self, vol_id: &str) -> Result<u64> {
        kelson_core::validate_identifier("vol_id", vol_id, false)?;
        let mut deleted_objects = 0u64;
        if self.store.delete(&Self::head_key(vol_id))? {
            deleted_objects += 1;
        }
        let manifest_prefix = format!("m/{vol_id}/");
        for meta in self.store.list_prefix(&manifest_prefix)? {
            if self.store.delete(&meta.key)? {
                deleted_objects += 1;
            }
        }
        if deleted_objects == 0 {
            return Err(KelsonError::NotFound(format!("volume {vol_id}")));
        }
        tracing::info!(vol_id, deleted_objects, "deleted block volume");
        Ok(deleted_objects)
    }

    /// Writes dirty blocks (`global_block_idx -> bytes`) enforcing:
    /// 1) Data-before-metadata ordering (packs PUT first, manifest PUT second, head CAS last).
    /// 2) Fencing token guard (`expected_fence` must match current head).
    /// 3) Single-pass automatic per-chunk compaction when thresholds are crossed.
    pub fn write_blocks(
        &self,
        vol_id: &str,
        expected_fence: FenceToken,
        dirty_blocks: BTreeMap<u64, Vec<u8>>,
        auto_compact: bool,
    ) -> Result<WriteResult> {
        kelson_core::validate_identifier("vol_id", vol_id, false)?;
        let (head, head_etag) = self.load_head(vol_id)?;
        if expected_fence < head.fence_token {
            tracing::warn!(
                vol_id,
                expected = head.fence_token.0,
                actual = expected_fence.0,
                "rejected block write with stale fence token"
            );
            return Err(KelsonError::StaleFenceToken {
                expected: head.fence_token.0,
                actual: expected_fence.0,
            });
        }
        if expected_fence != head.fence_token {
            return Err(KelsonError::Conflict(format!(
                "fence mismatch for {vol_id}: expected {}, got {}",
                head.fence_token, expected_fence
            )));
        }

        let mut manifest = self.load_manifest(vol_id, &head.manifest_version)?;
        let block_size = manifest.block_size;

        // Group dirty blocks by chunk index using manifest geometry.
        let mut by_chunk: BTreeMap<u64, BTreeMap<u32, Vec<u8>>> = BTreeMap::new();
        for (global_block, bytes) in dirty_blocks {
            if bytes.len() != block_size {
                return Err(KelsonError::InvalidArgument(format!(
                    "block {global_block} size {} != manifest block_size {block_size}",
                    bytes.len()
                )));
            }
            let (chunk_idx, local_idx) = manifest.split_block(global_block)?;
            by_chunk
                .entry(chunk_idx)
                .or_default()
                .insert(local_idx, bytes);
        }

        let mut packs_written = 0usize;
        let mut compacted_chunks = Vec::new();
        for (chunk_idx, blocks) in by_chunk {
            let will_compact = if auto_compact {
                let mut probe = manifest.chunks.get(&chunk_idx).cloned().unwrap_or_default();
                let new_indices: Vec<u32> = blocks.keys().copied().collect();
                probe.push(PackEntry {
                    pack_id: VersionId::new("pending"),
                    block_indices: new_indices,
                    compressed_bytes: 0,
                    created_at: Utc::now(),
                });
                let mut probe_manifest = VolumeManifest {
                    volume_id: String::new(),
                    version_id: VersionId::new(""),
                    volume_size_bytes: manifest.volume_size_bytes,
                    block_size,
                    chunk_blocks: manifest.chunk_blocks,
                    generation: 0,
                    fence_token: FenceToken(1),
                    created_at: manifest.created_at,
                    chunks: BTreeMap::new(),
                };
                probe_manifest.chunks.insert(chunk_idx, probe);
                self.should_compact_chunk(&probe_manifest, chunk_idx)
            } else {
                false
            };

            if will_compact {
                // Compact existing packs + overlay dirty blocks directly in memory (single PUT).
                let existing = manifest.chunks.get(&chunk_idx).cloned().unwrap_or_default();
                let mut merged_blocks: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
                for entry in &existing {
                    let (compressed, _) = self.store.get(&Self::pack_key(&entry.pack_id))?;
                    let pack = self.decode_pack(&entry.pack_id, &compressed)?;
                    for (local_idx, data) in pack.blocks {
                        merged_blocks.insert(local_idx, data);
                    }
                }
                for (local_idx, data) in blocks {
                    merged_blocks.insert(local_idx, data);
                }
                let base_pack = BlockPack {
                    chunk_idx,
                    block_size,
                    blocks: merged_blocks,
                };
                let base_entry = self.put_pack(&base_pack)?;
                manifest.chunks.insert(chunk_idx, vec![base_entry]);
                compacted_chunks.push(chunk_idx);
                packs_written += 1;
            } else {
                let pack = BlockPack {
                    chunk_idx,
                    block_size,
                    blocks,
                };
                let entry = self.put_pack(&pack)?;
                packs_written += 1;
                manifest.chunks.entry(chunk_idx).or_default().push(entry);
            }
        }

        let next_gen = head
            .generation
            .checked_add(1)
            .ok_or_else(|| KelsonError::Conflict(format!("generation overflow for {vol_id}")))?;
        let next_fence = head.fence_token.checked_next()?;
        manifest.generation = next_gen;
        manifest.fence_token = next_fence;
        manifest.created_at = Utc::now();
        manifest.version_id = manifest.compute_version_id()?;

        // Persist manifest BEFORE updating head CAS pointer.
        self.store.put(
            &Self::manifest_key(vol_id, &manifest.version_id),
            serde_json::to_vec(&manifest)?,
        )?;

        let new_head = HeadObject {
            volume_id: vol_id.to_string(),
            manifest_version: manifest.version_id.clone(),
            generation: next_gen,
            fence_token: next_fence,
            updated_at: Utc::now(),
        };
        self.store.put_if_match(
            &Self::head_key(vol_id),
            &head_etag,
            serde_json::to_vec(&new_head)?,
        )?;

        Ok(WriteResult {
            manifest_version: manifest.version_id,
            generation: next_gen,
            fence_token: next_fence,
            packs_written,
            compacted_chunks,
        })
    }

    pub fn should_compact_chunk(&self, manifest: &VolumeManifest, chunk_idx: u64) -> bool {
        let count = manifest.chunks.get(&chunk_idx).map(Vec::len).unwrap_or(0);
        if count > self.config.max_packs_per_chunk {
            return true;
        }
        if count <= 1 {
            return false;
        }
        let (_, _, dead_ratio) = manifest.chunk_dead_stats(chunk_idx);
        dead_ratio > self.config.max_dead_ratio
    }

    fn compact_single_chunk(&self, manifest: &mut VolumeManifest, chunk_idx: u64) -> Result<()> {
        let entries = match manifest.chunks.get(&chunk_idx) {
            Some(e) if e.len() > 1 => e.clone(),
            _ => return Ok(()),
        };
        let mut merged_blocks: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        for entry in &entries {
            let (compressed, _) = self.store.get(&Self::pack_key(&entry.pack_id))?;
            let pack = self.decode_pack(&entry.pack_id, &compressed)?;
            for (local_idx, data) in pack.blocks {
                merged_blocks.insert(local_idx, data);
            }
        }
        let base_pack = BlockPack {
            chunk_idx,
            block_size: manifest.block_size,
            blocks: merged_blocks,
        };
        let base_entry = self.put_pack(&base_pack)?;
        manifest.chunks.insert(chunk_idx, vec![base_entry]);
        Ok(())
    }

    pub fn compact_volume(
        &self,
        vol_id: &str,
        expected_fence: FenceToken,
    ) -> Result<CompactionReport> {
        kelson_core::validate_identifier("vol_id", vol_id, false)?;
        let (head, head_etag) = self.load_head(vol_id)?;
        if expected_fence != head.fence_token {
            return Err(KelsonError::StaleFenceToken {
                expected: head.fence_token.0,
                actual: expected_fence.0,
            });
        }
        let mut manifest = self.load_manifest(vol_id, &head.manifest_version)?;
        let packs_before = manifest.total_packs();
        let chunk_ids: Vec<u64> = manifest.chunks.keys().copied().collect();
        let mut compacted_chunks = Vec::new();
        for cid in chunk_ids {
            if manifest.chunks.get(&cid).map(Vec::len).unwrap_or(0) > 1 {
                self.compact_single_chunk(&mut manifest, cid)?;
                compacted_chunks.push(cid);
            }
        }
        let packs_after = manifest.total_packs();
        let (out_fence, out_ver) = if !compacted_chunks.is_empty() {
            manifest.generation = head.generation.checked_add(1).ok_or_else(|| {
                KelsonError::Conflict(format!("generation overflow for {vol_id}"))
            })?;
            manifest.fence_token = head.fence_token.checked_next()?;
            manifest.created_at = Utc::now();
            manifest.version_id = manifest.compute_version_id()?;
            self.store.put(
                &Self::manifest_key(vol_id, &manifest.version_id),
                serde_json::to_vec(&manifest)?,
            )?;
            let new_head = HeadObject {
                volume_id: vol_id.to_string(),
                manifest_version: manifest.version_id.clone(),
                generation: manifest.generation,
                fence_token: manifest.fence_token,
                updated_at: Utc::now(),
            };
            self.store.put_if_match(
                &Self::head_key(vol_id),
                &head_etag,
                serde_json::to_vec(&new_head)?,
            )?;
            (manifest.fence_token, manifest.version_id)
        } else {
            (head.fence_token, head.manifest_version)
        };
        Ok(CompactionReport {
            compacted_chunks,
            packs_before,
            packs_after,
            fence_token: out_fence,
            manifest_version: out_ver,
        })
    }

    pub fn read_block(&self, vol_id: &str, global_block: u64) -> Result<Vec<u8>> {
        kelson_core::validate_identifier("vol_id", vol_id, false)?;
        let manifest = self.load_current_manifest(vol_id)?;
        self.read_block_at(&manifest, global_block)
    }

    pub fn read_block_at(&self, manifest: &VolumeManifest, global_block: u64) -> Result<Vec<u8>> {
        let (chunk_idx, local_idx) = manifest.split_block(global_block)?;
        if let Some(entries) = manifest.chunks.get(&chunk_idx) {
            for entry in entries.iter().rev() {
                if entry.block_indices.binary_search(&local_idx).is_ok() {
                    let (compressed, _) = self.store.get(&Self::pack_key(&entry.pack_id))?;
                    let pack = self.decode_pack(&entry.pack_id, &compressed)?;
                    if let Some(bytes) = pack.blocks.get(&local_idx) {
                        return Ok(bytes.clone());
                    }
                }
            }
        }
        // Unwritten sparse blocks read back as zeros.
        Ok(vec![0u8; manifest.block_size])
    }

    /// Reads multiple blocks from `manifest` in a single batched pass, grouping requested blocks
    /// by their winning `pack_id` (newest pack containing each block) so each referenced
    /// `bp/{pack_id}` is fetched and zstd-decompressed at most ONCE.
    ///
    /// Returns a `Vec<Option<Vec<u8>>>` aligned 1:1 with `block_indices`, where `None` represents
    /// an unwritten sparse (all-zero) block and `Some(bytes)` holds the written block payload.
    pub fn read_blocks_batched(
        &self,
        manifest: &VolumeManifest,
        block_indices: &[u64],
    ) -> Result<Vec<Option<Vec<u8>>>> {
        let mut results: Vec<Option<Vec<u8>>> = vec![None; block_indices.len()];
        if block_indices.is_empty() {
            return Ok(results);
        }

        let mut by_pack: BTreeMap<VersionId, Vec<(usize, u32)>> = BTreeMap::new();
        for (slot, &global_block) in block_indices.iter().enumerate() {
            let (chunk_idx, local_idx) = manifest.split_block(global_block)?;
            if let Some(entries) = manifest.chunks.get(&chunk_idx) {
                for entry in entries.iter().rev() {
                    if entry.block_indices.binary_search(&local_idx).is_ok() {
                        by_pack
                            .entry(entry.pack_id.clone())
                            .or_default()
                            .push((slot, local_idx));
                        break;
                    }
                }
            }
        }

        for (pack_id, slots) in by_pack {
            let (compressed, _) = self.store.get(&Self::pack_key(&pack_id))?;
            let pack = self.decode_pack(&pack_id, &compressed)?;
            for (slot, local_idx) in slots {
                if let Some(bytes) = pack.blocks.get(&local_idx) {
                    results[slot] = Some(bytes.clone());
                }
            }
        }
        Ok(results)
    }

    /// Reads all live (non-shadowed) written blocks belonging to `chunk_idx`, fetching and
    /// zstd-decompressing each referenced `bp/{pack_id}` in that chunk at most ONCE.
    pub fn read_chunk_blocks(
        &self,
        manifest: &VolumeManifest,
        chunk_idx: u64,
    ) -> Result<BTreeMap<u32, Vec<u8>>> {
        let Some(entries) = manifest.chunks.get(&chunk_idx) else {
            return Ok(BTreeMap::new());
        };
        let mut seen_locals: BTreeSet<u32> = BTreeSet::new();
        let mut needed_by_pack: BTreeMap<VersionId, Vec<u32>> = BTreeMap::new();
        for entry in entries.iter().rev() {
            for &local_idx in &entry.block_indices {
                if seen_locals.insert(local_idx) {
                    needed_by_pack
                        .entry(entry.pack_id.clone())
                        .or_default()
                        .push(local_idx);
                }
            }
        }

        let mut out = BTreeMap::new();
        for (pack_id, local_indices) in needed_by_pack {
            let (compressed, _) = self.store.get(&Self::pack_key(&pack_id))?;
            let mut pack = self.decode_pack(&pack_id, &compressed)?;
            for local_idx in local_indices {
                if let Some(bytes) = pack.blocks.remove(&local_idx) {
                    out.insert(local_idx, bytes);
                }
            }
        }
        Ok(out)
    }

    /// Strictly O(1) flat-manifest fork: copies only the flat manifest object.
    /// Executes exactly 2 object-store PUT operations (PUT child manifest + PUT child head).
    pub fn fork_from_manifest(
        &self,
        src: &VolumeManifest,
        dst_vol_id: &str,
    ) -> Result<VolumeManifest> {
        kelson_core::validate_identifier("vol_id", dst_vol_id, false)?;
        let mut child = src.clone();
        child.volume_id = dst_vol_id.to_string();
        child.generation = 0;
        child.fence_token = FenceToken(1);
        child.created_at = Utc::now();
        child.version_id = child.compute_version_id()?;

        self.store.put(
            &Self::manifest_key(dst_vol_id, &child.version_id),
            serde_json::to_vec(&child)?,
        )?;
        let head = HeadObject {
            volume_id: dst_vol_id.to_string(),
            manifest_version: child.version_id.clone(),
            generation: 0,
            fence_token: FenceToken(1),
            updated_at: Utc::now(),
        };
        self.store
            .put_if_absent(&Self::head_key(dst_vol_id), serde_json::to_vec(&head)?)?;
        Ok(child)
    }

    /// Fork directly from `src_vol_id` head using a minimal GET + PUT manifest clone.
    pub fn fork(&self, src_vol_id: &str, dst_vol_id: &str) -> Result<VolumeManifest> {
        kelson_core::validate_identifier("vol_id", src_vol_id, false)?;
        kelson_core::validate_identifier("vol_id", dst_vol_id, false)?;
        let src = self.load_current_manifest(src_vol_id)?;
        self.fork_from_manifest(&src, dst_vol_id)
    }

    /// Fans out O(1) flat-manifest forks across bounded worker threads, preserving output
    /// order and returning the first error encountered.
    pub fn fork_from_manifest_many(
        &self,
        src: &VolumeManifest,
        dst_vol_ids: &[String],
        concurrency: usize,
    ) -> Result<Vec<VolumeManifest>> {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        if dst_vol_ids.is_empty() {
            return Ok(Vec::new());
        }
        let workers = concurrency
            .clamp(1, MAX_FORK_WORKERS)
            .min(dst_vol_ids.len());
        let next = AtomicUsize::new(0);
        let results: Vec<Mutex<Option<VolumeManifest>>> =
            (0..dst_vol_ids.len()).map(|_| Mutex::new(None)).collect();
        let first_err: Mutex<Option<KelsonError>> = Mutex::new(None);

        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    loop {
                        if first_err.lock().is_ok_and(|g| g.is_some()) {
                            break;
                        }
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        if idx >= dst_vol_ids.len() {
                            break;
                        }
                        match self.fork_from_manifest(src, &dst_vol_ids[idx]) {
                            Ok(child) => {
                                if let Ok(mut slot) = results[idx].lock() {
                                    *slot = Some(child);
                                }
                            }
                            Err(e) => {
                                if let Ok(mut g) = first_err.lock()
                                    && g.is_none()
                                {
                                    *g = Some(e);
                                }
                                break;
                            }
                        }
                    }
                });
            }
        });

        if let Some(err) = first_err
            .into_inner()
            .map_err(|_| KelsonError::Internal("fork_many error mutex poisoned".to_string()))?
        {
            return Err(err);
        }
        let mut out = Vec::with_capacity(dst_vol_ids.len());
        for slot in results {
            let m = slot
                .into_inner()
                .map_err(|_| KelsonError::Internal("fork_many result mutex poisoned".to_string()))?
                .ok_or_else(|| {
                    KelsonError::Internal("fork_many missed an output slot".to_string())
                })?;
            out.push(m);
        }
        Ok(out)
    }

    /// Loads `src_vol_id`'s current manifest once and fans out O(1) forks concurrently.
    pub fn fork_many(
        &self,
        src_vol_id: &str,
        dst_vol_ids: &[String],
        concurrency: usize,
    ) -> Result<Vec<VolumeManifest>> {
        kelson_core::validate_identifier("vol_id", src_vol_id, false)?;
        let src = self.load_current_manifest(src_vol_id)?;
        self.fork_from_manifest_many(&src, dst_vol_ids, concurrency)
    }

    /// Mark-and-sweep GC over `bp/` packs and superseded `m/{vol_id}/*` manifests, keeping
    /// [`DEFAULT_KEEP_MANIFESTS`] recent manifests per live volume in addition to all pinned
    /// `live_manifests`, live volume heads under `h/*`, and objects within `grace_period`.
    pub fn gc_sweep(
        &self,
        live_manifests: &[VolumeManifest],
        grace_period: Duration,
        now: DateTime<Utc>,
    ) -> Result<GcReport> {
        self.gc_sweep_with_retention(live_manifests, grace_period, now, DEFAULT_KEEP_MANIFESTS)
    }

    /// Mark-and-sweep GC over `bp/` packs and superseded `m/{vol_id}/*` manifests with
    /// configurable per-volume manifest retention (`keep_manifests`, minimum 1 for live volumes).
    ///
    /// Ordering invariants:
    /// 1. Mark live heads (`h/*`), caller-pinned manifests, AND all historical manifests retained
    ///    by `keep_manifests` BEFORE sweeping `bp/*` so retained manifests never suffer dangling
    ///    pack 404s.
    /// 2. Delete superseded `m/*` manifests before sweeping `bp/*`, using `delete_if_older_than`
    ///    on both manifests and packs to protect concurrent writers/resurrections.
    pub fn gc_sweep_with_retention(
        &self,
        live_manifests: &[VolumeManifest],
        grace_period: Duration,
        now: DateTime<Utc>,
        keep_manifests: usize,
    ) -> Result<GcReport> {
        let cutoff = now - grace_period;
        // Snapshot candidate packs before scanning heads/manifests so any pack created after
        // the mark phase starts is protected by `cutoff` (or unseen in this cycle).
        let all_packs = self.store.list_prefix("bp/")?;

        let mut live_ids = BTreeSet::new();
        let mut grace_manifest_pack_ids = BTreeSet::new();
        let mut pinned_manifest_keys = BTreeSet::new();
        for m in live_manifests {
            live_ids.extend(m.referenced_pack_ids());
            pinned_manifest_keys.insert(Self::manifest_key(&m.volume_id, &m.version_id));
        }

        // Scan all live heads directly so caller omissions cannot delete active packs or heads.
        let mut live_vol_ids = BTreeSet::new();
        for head_meta in self.store.list_prefix("h/")? {
            let vol_id = head_meta.key.strip_prefix("h/").unwrap_or(&head_meta.key);
            if kelson_core::validate_identifier("vol_id", vol_id, false).is_err() {
                continue;
            }
            match self.load_current_manifest(vol_id) {
                Ok(m) => {
                    live_vol_ids.insert(vol_id.to_string());
                    pinned_manifest_keys.insert(Self::manifest_key(vol_id, &m.version_id));
                    live_ids.extend(m.referenced_pack_ids());
                }
                Err(KelsonError::NotFound(_)) => continue,
                Err(e) => return Err(e),
            }
        }

        let mut live_packs_kept = 0usize;
        let mut grace_period_kept = 0usize;
        let mut deleted_packs = 0usize;
        let mut deleted_manifests = 0usize;
        let mut reclaimed_bytes = 0u64;

        // Evaluate `m/{vol_id}/*` retention FIRST so packs referenced by retained manifests
        // (and grace-kept manifests) are marked before sweeping `bp/*`.
        let mut manifests_by_vol: BTreeMap<String, Vec<kelson_core::ObjectMeta>> = BTreeMap::new();
        for meta in self.store.list_prefix("m/")? {
            if let Some(rest) = meta.key.strip_prefix("m/")
                && let Some((vol_id, _ver)) = rest.split_once('/')
            {
                manifests_by_vol
                    .entry(vol_id.to_string())
                    .or_default()
                    .push(meta);
            }
        }

        let load_manifest_packs = |key: &str| -> Result<Option<(u64, BTreeSet<String>)>> {
            match self.store.get(key) {
                Ok((b, _)) => {
                    let m = serde_json::from_slice::<VolumeManifest>(&b).map_err(|e| {
                        KelsonError::Storage(format!("corrupt block manifest {key}: {e}"))
                    })?;
                    Ok(Some((m.generation, m.referenced_pack_ids())))
                }
                Err(KelsonError::NotFound(_)) => Ok(None),
                Err(e) => Err(e),
            }
        };

        let keep_per_live_vol = keep_manifests.max(1);
        for (vol_id, metas) in manifests_by_vol {
            let vol_is_live = live_vol_ids.contains(&vol_id);
            if !vol_is_live {
                for meta in metas {
                    if pinned_manifest_keys.contains(&meta.key) {
                        if let Some((_, packs)) = load_manifest_packs(&meta.key)? {
                            live_ids.extend(packs);
                        }
                        continue;
                    }
                    if now.signed_duration_since(meta.created_at) < grace_period {
                        if let Some((_, packs)) = load_manifest_packs(&meta.key)? {
                            grace_manifest_pack_ids.extend(packs);
                        }
                        continue;
                    }
                    if self.store.delete_if_older_than(&meta.key, cutoff)? {
                        deleted_manifests += 1;
                        reclaimed_bytes += meta.size as u64;
                    } else if let Some((_, packs)) = load_manifest_packs(&meta.key)? {
                        grace_manifest_pack_ids.extend(packs);
                    }
                }
                continue;
            }

            struct RankedManifest {
                is_pinned: bool,
                generation: u64,
                created_at: DateTime<Utc>,
                meta: kelson_core::ObjectMeta,
                packs: BTreeSet<String>,
            }
            // Rank live volume's manifests newest-first by (is_pinned, generation, created_at).
            let mut ranked: Vec<RankedManifest> = Vec::with_capacity(metas.len());
            for meta in metas {
                let is_pinned = pinned_manifest_keys.contains(&meta.key);
                let Some((generation, packs)) = load_manifest_packs(&meta.key)? else {
                    continue;
                };
                let created_at = meta.created_at;
                ranked.push(RankedManifest {
                    is_pinned,
                    generation,
                    created_at,
                    meta,
                    packs,
                });
            }
            ranked.sort_by(|a, b| {
                b.is_pinned
                    .cmp(&a.is_pinned)
                    .then_with(|| b.generation.cmp(&a.generation))
                    .then_with(|| b.created_at.cmp(&a.created_at))
                    .then_with(|| b.meta.key.cmp(&a.meta.key))
            });

            // Protect packs of all pinned and `keep_per_live_vol` retained manifests, plus any
            // superseded manifests still within `grace_period` or skipped by conditional delete.
            for (idx, item) in ranked.into_iter().enumerate() {
                if item.is_pinned || idx < keep_per_live_vol {
                    live_ids.extend(item.packs);
                    continue;
                }
                if now.signed_duration_since(item.meta.created_at) < grace_period {
                    grace_manifest_pack_ids.extend(item.packs);
                    continue;
                }
                if self.store.delete_if_older_than(&item.meta.key, cutoff)? {
                    deleted_manifests += 1;
                    reclaimed_bytes += item.meta.size as u64;
                } else {
                    grace_manifest_pack_ids.extend(item.packs);
                }
            }
        }

        // Sweep unreferenced `bp/*` packs with atomic conditional age check (`delete_if_older_than`).
        for meta in all_packs {
            let pack_id = meta.key.strip_prefix("bp/").unwrap_or(&meta.key);
            if live_ids.contains(pack_id) {
                live_packs_kept += 1;
                continue;
            }
            if grace_manifest_pack_ids.contains(pack_id)
                || now.signed_duration_since(meta.created_at) < grace_period
            {
                grace_period_kept += 1;
                continue;
            }
            if self.store.delete_if_older_than(&meta.key, cutoff)? {
                deleted_packs += 1;
                reclaimed_bytes += meta.size as u64;
            } else {
                grace_period_kept += 1;
            }
        }

        tracing::info!(
            live_packs_kept,
            grace_period_kept,
            deleted_packs,
            deleted_manifests,
            reclaimed_bytes,
            keep_manifests,
            "block gc_sweep completed"
        );
        Ok(GcReport {
            live_packs_kept,
            grace_period_kept,
            deleted_packs,
            deleted_manifests,
            reclaimed_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kelson_core::InMemoryObjectStore;

    fn make_block(cfg: &BlockConfig, fill: u8) -> Vec<u8> {
        vec![fill; cfg.block_size]
    }

    #[test]
    fn flat_manifest_supports_1000_o1_forks() {
        let store = Arc::new(InMemoryObjectStore::new());
        let cfg = BlockConfig::small_for_bench();
        let engine = BlockVolumeEngine::new(store.clone(), cfg.clone());

        let m0 = engine.create_volume("base", 16 * 1024 * 1024).unwrap();
        let mut dirty = BTreeMap::new();
        dirty.insert(0, make_block(&cfg, 0xAA));
        dirty.insert(17, make_block(&cfg, 0xBB));
        let w = engine
            .write_blocks("base", m0.fence_token, dirty, true)
            .unwrap();
        let base_manifest = engine.load_manifest("base", &w.manifest_version).unwrap();

        store.reset_stats();
        for i in 0..1000 {
            let dst = format!("fork-{i}");
            let child = engine.fork_from_manifest(&base_manifest, &dst).unwrap();
            assert_eq!(child.total_packs(), base_manifest.total_packs());
        }
        // Exactly 2 PUTs per fork (manifest + head) and 0 pack copies.
        assert_eq!(store.stats().puts, 2000);
        assert_eq!(store.stats().gets, 0);
        assert_eq!(
            engine.read_block("fork-999", 0).unwrap(),
            make_block(&cfg, 0xAA)
        );
    }

    #[test]
    fn concurrent_fork_from_manifest_many_preserves_order_and_blocks() {
        let store = Arc::new(InMemoryObjectStore::new());
        let cfg = BlockConfig::small_for_bench();
        let engine = BlockVolumeEngine::new(store.clone(), cfg.clone());

        let m0 = engine.create_volume("fan-base", 4 * 1024 * 1024).unwrap();
        let mut dirty = BTreeMap::new();
        dirty.insert(0, make_block(&cfg, 0x5A));
        let w = engine
            .write_blocks("fan-base", m0.fence_token, dirty, true)
            .unwrap();
        let src = engine
            .load_manifest("fan-base", &w.manifest_version)
            .unwrap();

        let dsts: Vec<String> = (0..100).map(|i| format!("fan-fk-{i:03}")).collect();
        store.reset_stats();
        let children = engine.fork_from_manifest_many(&src, &dsts, 8).unwrap();
        assert_eq!(children.len(), 100);
        assert_eq!(store.stats().puts, 200);
        assert_eq!(store.stats().gets, 0);
        for (idx, child) in children.iter().enumerate() {
            assert_eq!(child.volume_id, dsts[idx]);
        }
        assert_eq!(
            engine.read_block(&dsts[99], 0).unwrap(),
            make_block(&cfg, 0x5A)
        );
    }

    #[test]
    fn hundred_generations_trigger_compaction_and_gc_reclaims_dead_packs() {
        let store = Arc::new(InMemoryObjectStore::new());
        let cfg = BlockConfig::small_for_bench();
        let engine = BlockVolumeEngine::new(store.clone(), cfg.clone());

        let m0 = engine.create_volume("vol", 1024 * 1024).unwrap();
        let mut fence = m0.fence_token;
        let mut pinned_snapshot = None;
        let mut compacted_count = 0usize;

        for generation in 1u8..=100 {
            let mut dirty = BTreeMap::new();
            dirty.insert(0, make_block(&cfg, generation));
            let res = engine.write_blocks("vol", fence, dirty, true).unwrap();
            fence = res.fence_token;
            compacted_count += res.compacted_chunks.len();
            if generation == 20 {
                pinned_snapshot = Some(engine.load_current_manifest("vol").unwrap());
            }
        }

        assert!(
            compacted_count > 0,
            "expected compaction to fire during 100 overwrites"
        );
        let latest = engine.load_current_manifest("vol").unwrap();
        assert!(
            latest.max_chunk_packs() <= cfg.max_packs_per_chunk,
            "pack chain stayed unbounded: {}",
            latest.max_chunk_packs()
        );
        assert_eq!(engine.read_block("vol", 0).unwrap(), make_block(&cfg, 100));

        // Pinned snapshot still reads historical value 20 cleanly.
        let snap = pinned_snapshot.unwrap();
        assert_eq!(
            engine.read_block_at(&snap, 0).unwrap(),
            make_block(&cfg, 20)
        );

        // GC within grace period deletes nothing.
        let r_grace = engine
            .gc_sweep(
                &[latest.clone(), snap.clone()],
                Duration::hours(24),
                Utc::now(),
            )
            .unwrap();
        assert_eq!(r_grace.deleted_packs, 0);
        assert!(r_grace.grace_period_kept > 0);

        // GC after grace period deletes dead packs while keeping live + pinned snapshot packs.
        let r_after = engine
            .gc_sweep(
                &[latest, snap.clone()],
                Duration::hours(24),
                Utc::now() + Duration::hours(25),
            )
            .unwrap();
        assert!(r_after.deleted_packs > 0);
        assert_eq!(
            engine.read_block_at(&snap, 0).unwrap(),
            make_block(&cfg, 20)
        );
    }

    #[test]
    fn stale_fence_token_is_rejected() {
        let store = Arc::new(InMemoryObjectStore::new());
        let cfg = BlockConfig::small_for_bench();
        let engine = BlockVolumeEngine::new(store, cfg.clone());
        let m0 = engine.create_volume("fenced", 1024 * 1024).unwrap();
        let mut dirty = BTreeMap::new();
        dirty.insert(0, make_block(&cfg, 1));
        let _w1 = engine
            .write_blocks("fenced", m0.fence_token, dirty.clone(), true)
            .unwrap();

        let err = engine
            .write_blocks("fenced", m0.fence_token, dirty, true)
            .unwrap_err();
        assert!(matches!(err, KelsonError::StaleFenceToken { .. }));
    }

    #[test]
    fn binary_pack_round_trip_bounds_check_and_gc_head_scan() {
        let store = Arc::new(InMemoryObjectStore::new());
        let cfg = BlockConfig::small_for_bench();
        let engine = BlockVolumeEngine::new(store.clone(), cfg.clone());
        let m0 = engine
            .create_volume("bounded", 16 * cfg.block_size as u64)
            .unwrap();

        // Out-of-bounds block must fail.
        let mut oob = BTreeMap::new();
        oob.insert(16, make_block(&cfg, 9));
        assert!(
            engine
                .write_blocks("bounded", m0.fence_token, oob, false)
                .is_err()
        );

        // Write valid block 0 -> binary pack magic AWPK\x01 used.
        let mut d1 = BTreeMap::new();
        d1.insert(0, make_block(&cfg, 7));
        let w1 = engine
            .write_blocks("bounded", m0.fence_token, d1, false)
            .unwrap();
        assert_eq!(
            engine.read_block("bounded", 0).unwrap(),
            make_block(&cfg, 7)
        );
        let loaded = engine.load_current_manifest("bounded").unwrap();
        let pack_id = &loaded.chunks[&0][0].pack_id;
        let (compressed, _) = store.get(&BlockVolumeEngine::pack_key(pack_id)).unwrap();
        let raw = zstd::stream::decode_all(Cursor::new(&compressed)).unwrap();
        assert!(raw.starts_with(PACK_MAGIC));

        // GC must keep packs referenced by live `h/*` heads even if caller passes empty slice.
        let r_gc = engine
            .gc_sweep(&[], Duration::hours(0), Utc::now() + Duration::hours(1))
            .unwrap();
        assert_eq!(r_gc.deleted_packs, 0);
        assert_eq!(
            engine.read_block("bounded", 0).unwrap(),
            make_block(&cfg, 7)
        );

        // Corrupting manifest fails load_manifest checksum check.
        let mkey = BlockVolumeEngine::manifest_key("bounded", &w1.manifest_version);
        let (mut mbytes, _) = store.get(&mkey).unwrap();
        if let Some(pos) = mbytes.windows(10).position(|w| w == b"\"generatio") {
            let _ = pos;
        }
        let mut tampered: VolumeManifest = serde_json::from_slice(&mbytes).unwrap();
        tampered.generation = 999;
        mbytes = serde_json::to_vec(&tampered).unwrap();
        store.put(&mkey, mbytes).unwrap();
        assert!(matches!(
            engine.load_manifest("bounded", &w1.manifest_version),
            Err(KelsonError::ChecksumMismatch { .. })
        ));
    }

    #[test]
    fn delete_volume_and_gc_sweep_prune_superseded_manifests_safely() {
        let store = Arc::new(InMemoryObjectStore::new());
        let cfg = BlockConfig::small_for_bench();
        let engine = BlockVolumeEngine::new(store.clone(), cfg.clone());

        let m0 = engine.create_volume("parent-vol", 1024 * 1024).unwrap();
        let mut fence = m0.fence_token;
        for g in 1u8..=8 {
            let mut dirty = BTreeMap::new();
            dirty.insert(0, make_block(&cfg, g));
            let res = engine
                .write_blocks("parent-vol", fence, dirty, false)
                .unwrap();
            fence = res.fence_token;
        }
        // 1 initial + 8 writes = 9 manifests under m/parent-vol/.
        assert_eq!(store.list_prefix("m/parent-vol/").unwrap().len(), 9);

        // Fork a child volume sharing packs with parent-vol, plus write a unique block on parent-vol.
        engine.fork("parent-vol", "child-vol").unwrap();
        let mut unique = BTreeMap::new();
        unique.insert(1, make_block(&cfg, 0xEE));
        engine
            .write_blocks("parent-vol", fence, unique, false)
            .unwrap();
        assert_eq!(store.list_prefix("m/parent-vol/").unwrap().len(), 10);

        // GC with keep_manifests = 3 prunes 7 old manifests while preserving latest 3.
        let report = engine
            .gc_sweep_with_retention(&[], Duration::zero(), Utc::now() + Duration::seconds(1), 3)
            .unwrap();
        assert_eq!(report.deleted_manifests, 7);
        assert_eq!(store.list_prefix("m/parent-vol/").unwrap().len(), 3);
        assert_eq!(
            engine.read_block("parent-vol", 1).unwrap(),
            make_block(&cfg, 0xEE)
        );
        assert_eq!(
            engine.read_block("child-vol", 0).unwrap(),
            make_block(&cfg, 8)
        );

        // Delete parent-vol -> removes head + 3 manifests (4 objects), preserves child-vol!
        let deleted = engine.delete_volume("parent-vol").unwrap();
        assert_eq!(deleted, 4);
        assert!(matches!(
            engine.delete_volume("parent-vol"),
            Err(KelsonError::NotFound(_))
        ));
        assert!(store.list_prefix("m/parent-vol/").unwrap().is_empty());

        // GC reclaims parent-vol's unshared pack while child-vol remains readable!
        let report2 = engine
            .gc_sweep(&[], Duration::zero(), Utc::now() + Duration::seconds(1))
            .unwrap();
        assert!(report2.deleted_packs >= 1);
        assert_eq!(
            engine.read_block("child-vol", 0).unwrap(),
            make_block(&cfg, 8)
        );
    }

    #[test]
    fn batched_reads_match_single_reads_and_fetch_each_pack_once() {
        let store = Arc::new(InMemoryObjectStore::new());
        let cfg = BlockConfig::small_for_bench(); // chunk_blocks = 16, block_size = 4096
        let engine = BlockVolumeEngine::new(store.clone(), cfg.clone());

        let m0 = engine
            .create_volume("batch-vol", 64 * cfg.block_size as u64)
            .unwrap();

        // Write 12 blocks in chunk 0 and 4 blocks in chunk 1 (2 packs total).
        let mut dirty1 = BTreeMap::new();
        for b in 0u64..12 {
            dirty1.insert(b, make_block(&cfg, (b + 1) as u8));
        }
        for b in 16u64..20 {
            dirty1.insert(b, make_block(&cfg, (b + 10) as u8));
        }
        let w1 = engine
            .write_blocks("batch-vol", m0.fence_token, dirty1, false)
            .unwrap();

        // Overwrite 3 blocks in chunk 0 (adds a 2nd pack to chunk 0 shadowing blocks 2, 5, 8).
        let mut dirty2 = BTreeMap::new();
        dirty2.insert(2, make_block(&cfg, 0xF2));
        dirty2.insert(5, make_block(&cfg, 0xF5));
        dirty2.insert(8, make_block(&cfg, 0xF8));
        let w2 = engine
            .write_blocks("batch-vol", w1.fence_token, dirty2, false)
            .unwrap();

        let manifest = engine
            .load_manifest("batch-vol", &w2.manifest_version)
            .unwrap();

        // Request 22 indices across chunk 0 (both packs), sparse blocks (13, 25), chunk 1, and duplicates.
        let req: Vec<u64> = vec![
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 16, 17, 18, 19, 25, 2, 16,
        ];
        store.reset_stats();
        let batched = engine.read_blocks_batched(&manifest, &req).unwrap();
        assert_eq!(batched.len(), req.len());
        // Only 3 packs exist across all requested blocks (2 in chunk 0 + 1 in chunk 1), NOT 20 GETs!
        assert_eq!(
            store.stats().gets,
            3,
            "read_blocks_batched must fetch each referenced pack exactly once"
        );

        let zero_block = vec![0u8; cfg.block_size];
        for (i, &blk_idx) in req.iter().enumerate() {
            let single = engine.read_block_at(&manifest, blk_idx).unwrap();
            let got = batched[i].as_deref().unwrap_or(&zero_block);
            assert_eq!(
                got,
                single.as_slice(),
                "batched block {blk_idx} must be byte-identical to read_block_at"
            );
        }
        assert!(batched[12].is_none(), "sparse block 13 should be None");
        assert!(batched[17].is_none(), "sparse block 25 should be None");

        // Verify read_chunk_blocks fetches only the 2 packs in chunk 0 and returns exact latest values.
        store.reset_stats();
        let chunk0 = engine.read_chunk_blocks(&manifest, 0).unwrap();
        assert_eq!(store.stats().gets, 2);
        assert_eq!(chunk0.len(), 12);
        for local in 0u32..12 {
            assert_eq!(
                chunk0[&local],
                engine.read_block_at(&manifest, u64::from(local)).unwrap()
            );
        }

        // Empty chunk returns empty map with 0 GETs.
        store.reset_stats();
        assert!(engine.read_chunk_blocks(&manifest, 3).unwrap().is_empty());
        assert_eq!(store.stats().gets, 0);
    }

    #[test]
    fn gc_sweep_with_retention_keeps_packs_for_all_retained_manifests() {
        let store = Arc::new(InMemoryObjectStore::new());
        let cfg = BlockConfig::small_for_bench();
        let engine = BlockVolumeEngine::new(store.clone(), cfg.clone());

        let m0 = engine.create_volume("ret-vol", 1024 * 1024).unwrap();
        let mut fence = m0.fence_token;
        let mut history = Vec::new();
        // Force compaction on each write so each generation replaces the pack ID in chunk 0.
        for g in 1u8..=8 {
            let mut dirty = BTreeMap::new();
            dirty.insert(0, make_block(&cfg, g));
            let res = engine.write_blocks("ret-vol", fence, dirty, true).unwrap();
            fence = res.fence_token;
            history.push((g, res.manifest_version));
        }

        // Sweep with keep_manifests = 4 after grace period expires.
        let report = engine
            .gc_sweep_with_retention(&[], Duration::zero(), Utc::now() + Duration::hours(1), 4)
            .unwrap();
        assert!(report.deleted_manifests > 0);

        // ALL 4 retained manifests under m/ret-vol/ MUST remain 100% readable without dangling pack 404s!
        let remaining_manifests = store.list_prefix("m/ret-vol/").unwrap();
        assert_eq!(remaining_manifests.len(), 4);
        for meta in &remaining_manifests {
            let ver = VersionId::new(meta.key.strip_prefix("m/ret-vol/").unwrap());
            let m = engine.load_manifest("ret-vol", &ver).unwrap();
            let got = engine.read_block_at(&m, 0).unwrap();
            assert_eq!(
                got,
                make_block(&cfg, m.generation as u8),
                "retained manifest gen {} must not have dangling pack 404",
                m.generation
            );
        }
    }

    #[test]
    fn decode_pack_rejects_zstd_bomb_and_validates_vol_id() {
        let store = Arc::new(InMemoryObjectStore::new());
        let cfg = BlockConfig::small_for_bench();
        let engine = BlockVolumeEngine::new(store, cfg);

        // Oversized zstd bomb (> 256 MiB) rejected before BLAKE3 / full allocation.
        let bomb_src = std::io::repeat(0u8).take((MAX_DECOMPRESSED_PACK_BYTES as u64) + 4096);
        let bomb = zstd::stream::encode_all(bomb_src, 1).unwrap();
        let fake_id = VersionId::from_bytes(b"small");
        let err = engine.decode_pack(&fake_id, &bomb).unwrap_err();
        assert!(
            matches!(err, KelsonError::Storage(ref s) if s.contains("maximum decompressed size"))
        );

        // Invalid vol_id containing slash or traversal rejected on every entry point.
        for bad in ["", "a/b", "../escape", "vol\\bad"] {
            assert!(matches!(
                engine.load_head(bad),
                Err(KelsonError::InvalidArgument(_))
            ));
            assert!(matches!(
                engine.load_manifest(bad, &fake_id),
                Err(KelsonError::InvalidArgument(_))
            ));
            assert!(matches!(
                engine.write_blocks(bad, FenceToken(1), BTreeMap::new(), false),
                Err(KelsonError::InvalidArgument(_))
            ));
            assert!(matches!(
                engine.compact_volume(bad, FenceToken(1)),
                Err(KelsonError::InvalidArgument(_))
            ));
            assert!(matches!(
                engine.read_block(bad, 0),
                Err(KelsonError::InvalidArgument(_))
            ));
            assert!(matches!(
                engine.fork(bad, "ok-dst"),
                Err(KelsonError::InvalidArgument(_))
            ));
            assert!(matches!(
                engine.fork_many(bad, &["ok-dst".to_string()], 1),
                Err(KelsonError::InvalidArgument(_))
            ));
        }
    }

    #[test]
    fn default_128mib_full_chunk_pack_roundtrips_and_oversized_encode_rejected() {
        let store = Arc::new(InMemoryObjectStore::new());
        let cfg = BlockConfig::default();
        assert_eq!(cfg.block_size, 128 * 1024);
        assert_eq!(cfg.chunk_blocks, 1024);
        let engine = BlockVolumeEngine::new(store, cfg.clone());

        // Full default 128 MiB chunk pack (1024 blocks * 128 KiB + header = 134,221,845 B > 64 MiB).
        let mut blocks = BTreeMap::new();
        for local_idx in 0..(cfg.chunk_blocks as u32) {
            let fill = (local_idx % 251) as u8;
            blocks.insert(local_idx, vec![fill; cfg.block_size]);
        }
        let pack = BlockPack {
            chunk_idx: 0,
            block_size: cfg.block_size,
            blocks,
        };
        let (pack_id, compressed) = engine.encode_pack(&pack).unwrap();
        let decoded = engine.decode_pack(&pack_id, &compressed).unwrap();
        assert_eq!(decoded.chunk_idx, 0);
        assert_eq!(decoded.block_size, cfg.block_size);
        assert_eq!(decoded.blocks.len(), cfg.chunk_blocks);
        assert_eq!(decoded.blocks[&0][0], 0);
        assert_eq!(decoded.blocks[&1023][0], (1023 % 251) as u8);

        // Oversized pack (> MAX_DECOMPRESSED_PACK_BYTES) must be rejected by encode_pack before allocating.
        let mut huge_blocks = BTreeMap::new();
        huge_blocks.insert(0, Vec::new());
        let huge_pack = BlockPack {
            chunk_idx: 0,
            block_size: MAX_DECOMPRESSED_PACK_BYTES,
            blocks: huge_blocks,
        };
        let err = engine.encode_pack(&huge_pack).unwrap_err();
        assert!(
            matches!(err, KelsonError::InvalidArgument(ref s) if s.contains("maximum decompressed size")),
            "expected InvalidArgument maximum decompressed size, got {err:?}"
        );
    }

    #[test]
    fn gc_sweep_with_retention_fails_closed_on_transient_manifest_error_without_deleting_packs() {
        struct FaultyGetObjectStore {
            inner: Arc<InMemoryObjectStore>,
            fail_key: std::sync::RwLock<Option<String>>,
        }

        impl ObjectStore for FaultyGetObjectStore {
            fn put(&self, key: &str, data: Vec<u8>) -> Result<kelson_core::ObjectMeta> {
                self.inner.put(key, data)
            }
            fn get(&self, key: &str) -> Result<(Vec<u8>, kelson_core::ObjectMeta)> {
                if self.fail_key.read().unwrap().as_deref() == Some(key) {
                    return Err(KelsonError::Storage(format!(
                        "simulated transient 503 reading {key}"
                    )));
                }
                self.inner.get(key)
            }
            fn put_if_absent(&self, key: &str, data: Vec<u8>) -> Result<kelson_core::ObjectMeta> {
                self.inner.put_if_absent(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                expected_etag: &str,
                data: Vec<u8>,
            ) -> Result<kelson_core::ObjectMeta> {
                self.inner.put_if_match(key, expected_etag, data)
            }
            fn delete(&self, key: &str) -> Result<bool> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> Result<Vec<kelson_core::ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
            fn exists(&self, key: &str) -> Result<bool> {
                self.inner.exists(key)
            }
            fn delete_if_older_than(&self, key: &str, cutoff: DateTime<Utc>) -> Result<bool> {
                self.inner.delete_if_older_than(key, cutoff)
            }
            fn stats(&self) -> kelson_core::StoreStats {
                self.inner.stats()
            }
            fn reset_stats(&self) {
                self.inner.reset_stats()
            }
        }

        let inner = Arc::new(InMemoryObjectStore::new());
        let faulty = Arc::new(FaultyGetObjectStore {
            inner: inner.clone(),
            fail_key: std::sync::RwLock::new(None),
        });
        let cfg = BlockConfig::small_for_bench();
        let engine = BlockVolumeEngine::new(faulty.clone(), cfg.clone());

        let m0 = engine.create_volume("gc-fail-vol", 1024 * 1024).unwrap();
        let mut fence = m0.fence_token;
        let mut versions = Vec::new();
        for g in 1u8..=4 {
            let mut dirty = BTreeMap::new();
            dirty.insert(0, make_block(&cfg, g));
            let res = engine
                .write_blocks("gc-fail-vol", fence, dirty, true)
                .unwrap();
            fence = res.fence_token;
            versions.push(res.manifest_version);
        }
        // Create an orphan pack that a normal sweep would delete — prove failed GC deletes ZERO packs.
        inner
            .put("bp/orphan-pack-id", b"orphan-pack".to_vec())
            .unwrap();
        let packs_before: BTreeSet<String> = inner
            .list_prefix("bp/")
            .unwrap()
            .into_iter()
            .map(|m| m.key)
            .collect();
        assert!(packs_before.len() >= 5);

        // 1. Transient storage error reading a retained historical manifest of a live volume
        //    must abort GC fail-closed without deleting any `bp/*` packs.
        let target_manifest_key = format!("m/gc-fail-vol/{}", versions[2].as_str());
        *faulty.fail_key.write().unwrap() = Some(target_manifest_key.clone());
        let err = engine
            .gc_sweep_with_retention(&[], Duration::zero(), Utc::now() + Duration::hours(1), 3)
            .unwrap_err();
        assert!(
            matches!(err, KelsonError::Storage(ref s) if s.contains("simulated transient 503")),
            "expected transient Storage error, got {err:?}"
        );
        let packs_after_err: BTreeSet<String> = inner
            .list_prefix("bp/")
            .unwrap()
            .into_iter()
            .map(|m| m.key)
            .collect();
        assert_eq!(
            packs_after_err, packs_before,
            "failed GC sweep must not delete any packs"
        );
        *faulty.fail_key.write().unwrap() = None;

        // 2. Transient storage error reading a grace-period manifest of a deleted volume
        //    must also abort GC fail-closed without deleting any `bp/*` packs.
        let m_del = engine.create_volume("del-vol", 1024 * 1024).unwrap();
        let mut dirty_del = BTreeMap::new();
        dirty_del.insert(0, make_block(&cfg, 0xAB));
        let w_del = engine
            .write_blocks("del-vol", m_del.fence_token, dirty_del, true)
            .unwrap();
        // Delete head only so `m/del-vol/*` stays within grace period for `!vol_is_live` branch.
        inner.delete("h/del-vol").unwrap();
        let del_manifest_key = format!("m/del-vol/{}", w_del.manifest_version.as_str());
        let packs_before_del: BTreeSet<String> = inner
            .list_prefix("bp/")
            .unwrap()
            .into_iter()
            .map(|m| m.key)
            .collect();
        *faulty.fail_key.write().unwrap() = Some(del_manifest_key.clone());
        let err_del = engine
            .gc_sweep_with_retention(&[], Duration::hours(1), Utc::now(), 3)
            .unwrap_err();
        assert!(
            matches!(err_del, KelsonError::Storage(ref s) if s.contains("simulated transient 503")),
            "expected transient Storage error on grace manifest, got {err_del:?}"
        );
        let packs_after_del: BTreeSet<String> = inner
            .list_prefix("bp/")
            .unwrap()
            .into_iter()
            .map(|m| m.key)
            .collect();
        assert_eq!(packs_after_del, packs_before_del);
        *faulty.fail_key.write().unwrap() = None;

        // 3. Corrupt JSON manifest must also abort GC fail-closed without deleting packs.
        inner
            .put(&del_manifest_key, b"{corrupt-json".to_vec())
            .unwrap();
        let err_corrupt = engine
            .gc_sweep_with_retention(&[], Duration::hours(1), Utc::now(), 3)
            .unwrap_err();
        assert!(
            matches!(err_corrupt, KelsonError::Storage(ref s) if s.contains("corrupt block manifest")),
            "expected corrupt block manifest Storage error, got {err_corrupt:?}"
        );
        let packs_after_corrupt: BTreeSet<String> = inner
            .list_prefix("bp/")
            .unwrap()
            .into_iter()
            .map(|m| m.key)
            .collect();
        assert_eq!(packs_after_corrupt, packs_before_del);
    }
}
