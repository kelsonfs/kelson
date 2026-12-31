//! Persistent multi-slot Linux kernel `ublk` CoW block daemon backed by `kelson-block` (flat + tiered).
//!
//! Architecture (strictly `MIT OR Apache-2.0`, zero GPL/AGPL deps):
//! - Persistent `--slots N` devices (`/dev/ublkb0`, `/dev/ublkb1`, ...) eliminate per-attach
//!   daemon spawn overhead.
//! - **flat mode** (`bind` / `commit_cow` / `unbind`): demand-paged `pread` on local backing image
//!   + sparse 4 KiB dirty page overlay + `BlockVolumeEngine`.
//! - **tiered mode** (`--store-uri`, `bind_tiered` / `commit_tiered` / `unbind_tiered` / `stats_tiered`):
//!   - Shared daemon-wide `Arc<TieredChunkStore>` (bounded RAM LRU -> local NVMe CAS -> async
//!     multi-thread Tokio singleflight `get_range` fetcher with `eventfd` wakeup into `io_uring`).
//!   - Per-slot `TieredSlotOverlay`: immutable `Arc<TieredVolumeManifest>`, bounded 64 KiB `ram_dirty`,
//!     sparse NVMe `spill_file` (`slots/slot_{i}.dirty`), `dirty_bitmap`, `zeroed_bitmap`,
//!     coalesced H1 `pwrite` + `fdatasync`, aligned 64 KiB `FALLOC_FL_PUNCH_HOLE` discard, and
//!     strictly `O(dirty chunks)` parallel BLAKE3 + zstd-1 segment packing on `commit_tiered`.
//! - Always launch inside `unshare --mount --propagation private` (`libublk-rs#50` safety).

#[cfg(target_os = "linux")]
mod linux_impl {

    use anyhow::{Context, Result, bail};
    use clap::Parser;
    use io_uring::IoUring;
    use kelson_block::tiered::{
        CHUNK_SIZE, ChunkLoc, ChunkStore, ChunkStoreStats, TieredChunkStore,
        TieredChunkStoreConfig, TieredVolumeManifest, ZERO_CHUNK_HASH,
    };
    use kelson_block::{BlockConfig, BlockVolumeEngine};
    use kelson_core::{
        FenceToken, KelsonError, LocalFsObjectStore, VersionId, validate_identifier,
    };
    use libublk::ctrl::{UblkCtrl, UblkCtrlBuilder};
    use libublk::helpers::IoBuf;
    use libublk::io::{UblkDev, UblkQueue};
    use libublk::{BufDesc, UblkError, UblkFlags, UblkRuntime};
    use serde::{Deserialize, Serialize};
    use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
    use std::fs::{self, File, OpenOptions};
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::rc::Rc;
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
    use std::sync::{Arc, Condvar, Mutex, mpsc};
    use std::time::{Duration, Instant};

    const PAGE_SIZE: usize = 4096;
    const MAX_LATENCY_SAMPLES: usize = 256;
    const MAX_RUN_BUF_BYTES: usize = 2 * 1024 * 1024;
    const MAX_CONTROL_LINE_BYTES: usize = 64 * 1024;
    const MAX_CONTROL_WORKERS: usize = 64;
    const CONTROL_READ_POLL_TIMEOUT: Duration = Duration::from_millis(250);
    const CONTROL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
    const CONTROL_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(20);
    const MAX_MANIFEST_GEN_RETRIES: usize = 32;
    const DEFAULT_TIERED_WORK_DIR: &str = "/run/kelson-ublkd-tiered";
    const DEFAULT_MAX_DIRTY_BYTES: usize = 64 * 1024 * 1024;
    const DEFAULT_RAM_CACHE_MB: usize = 512;
    const DEFAULT_NVME_CACHE_GB: u64 = 16;
    const DEFAULT_IO_BUF_BYTES: u32 = 262_144;
    const MAX_SINGLE_DISCARD_BYTES: u64 = 16 * 1024 * 1024;
    /// Window size (in 64 KiB chunks = 32 MiB raw) processed per iteration of `commit_tiered` so
    /// host RAM stays bounded regardless of how many GiB were spilled to `slots/slot_{i}.dirty`.
    const COMMIT_WINDOW_CHUNKS: usize = 512;

    fn default_true() -> bool {
        true
    }

    fn push_latency(q: &mut VecDeque<u64>, val: u64) {
        if q.len() >= MAX_LATENCY_SAMPLES {
            q.pop_front();
        }
        q.push_back(val);
    }

    #[derive(Parser, Debug)]
    #[command(
        name = "kelson-ublkd",
        about = "Persistent multi-slot Linux ublk CoW daemon backed by kelson-block (flat + tiered)"
    )]
    struct Args {
        /// Unix socket path for flat (`list`, `bind`, `stats`, `flush`, `commit_cow`, `unbind`,
        /// `status`, `shutdown`) and tiered (`bind_tiered`, `commit_tiered`, `unbind_tiered`, `stats_tiered`) RPCs.
        #[arg(long)]
        control_sock: PathBuf,
        /// Number of persistent `/dev/ublkbN` slots to expose.
        #[arg(long, default_value_t = 2)]
        slots: usize,
        /// Fixed virtual size (bytes) for each ublk slot (must match placeholder & images).
        #[arg(long, default_value_t = 67_108_864)]
        slot_size_bytes: u64,
        /// Optional comma-separated per-slot virtual sizes (bytes), e.g. for paired 16 GiB
        /// source + 32 GiB scratch slots. Overrides `--slot-size-bytes` when set.
        #[arg(long, value_delimiter = ',')]
        slot_sizes_bytes: Option<Vec<u64>>,
        /// File where daemon writes JSON array of slot device paths once all slots are ready.
        #[arg(long)]
        ready_file: PathBuf,
        /// `kelson-block` v1 block granularity in bytes (default: 128 KiB).
        #[arg(long, default_value_t = 131_072)]
        block_bytes: usize,
        /// Sequential prefix (bytes) prefetched from each v1 backing image on `bind` (0 disables).
        #[arg(long, default_value_t = 2_097_152)]
        prefetch_bytes: usize,
        /// Maximum buffered dirty RAM per bound slot before auto-flushing H1 data to local disk
        /// (default: 64 MiB; 0 disables auto-flush).
        #[arg(long, default_value_t = DEFAULT_MAX_DIRTY_BYTES)]
        max_dirty_bytes: usize,
        /// Optional default tiered object store URI (`file:///path`, `s3://bucket[/prefix]`,
        /// `gs://bucket[/prefix]`) shared across all tiered slots.
        #[arg(long)]
        store_uri: Option<String>,
        /// Optional local NVMe cache directory for tiered Tier-2 CAS (`nvme_cas/`) and per-slot
        /// sparse dirty spill files (`slots/slot_{i}.dirty`).
        #[arg(long)]
        nvme_cache_dir: Option<PathBuf>,
        /// Shared daemon-wide tiered Tier-1 RAM LRU cache size in MiB (default: 512 MiB).
        #[arg(long, default_value_t = DEFAULT_RAM_CACHE_MB)]
        ram_cache_mb: usize,
        /// Shared daemon-wide tiered Tier-2 NVMe CAS size limit in GiB (default: 16 GiB).
        #[arg(long, default_value_t = DEFAULT_NVME_CACHE_GB)]
        nvme_cache_gb: u64,
    }

    #[derive(Debug, Clone, Default, Serialize, Deserialize)]
    struct UblkStats {
        dev_path: String,
        size_bytes: u64,
        reads: u64,
        writes: u64,
        flushes: u64,
        #[serde(default)]
        discards: u64,
        #[serde(default)]
        write_zeroes: u64,
        #[serde(default)]
        auto_flushes: u64,
        bytes_read: u64,
        bytes_written: u64,
        #[serde(default)]
        bytes_discarded: u64,
        dirty_bytes_pwritten: u64,
        cow_commits: u64,
        cow_packs_written: u64,
        flush_latencies_us: VecDeque<u64>,
        h1_pwrite_latencies_us: VecDeque<u64>,
        h2_cow_commit_latencies_us: VecDeque<u64>,
        last_manifest_version: String,
        last_error: Option<String>,
    }

    struct BoundVolume {
        image_file: File,
        size_bytes: u64,
        block_bytes: usize,
        max_dirty_bytes: usize,
        prefetch_buf: Vec<u8>,
        dirty_pages: BTreeMap<usize, [u8; PAGE_SIZE]>,
        pending_cow_blocks: HashSet<u64>,
        engine: BlockVolumeEngine,
        vol_id: String,
        fence: Option<FenceToken>,
        stats: UblkStats,
    }

    impl BoundVolume {
        #[allow(clippy::too_many_arguments)]
        fn open(
            dev_path: String,
            image_path: &Path,
            vol_store: &Path,
            vol_id: String,
            slot_size_bytes: u64,
            block_bytes: usize,
            prefetch_bytes: usize,
            max_dirty_bytes: usize,
        ) -> Result<Self> {
            if block_bytes == 0 || !block_bytes.is_multiple_of(512) {
                bail!("block_bytes must be a positive multiple of 512");
            }
            let meta = fs::metadata(image_path)
                .with_context(|| format!("stat backing image {}", image_path.display()))?;
            if meta.len() != slot_size_bytes {
                bail!(
                    "image {} size {} != slot_size_bytes {}",
                    image_path.display(),
                    meta.len(),
                    slot_size_bytes
                );
            }
            let image_file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(image_path)
                .with_context(|| format!("open backing image rw {}", image_path.display()))?;
            let prefetch_len = (slot_size_bytes as usize).min(prefetch_bytes);
            let mut prefetch_buf = vec![0u8; prefetch_len];
            if prefetch_len > 0 {
                image_file.read_exact_at(&mut prefetch_buf, 0)?;
            }
            let store = Arc::new(LocalFsObjectStore::open(vol_store)?);
            let cfg = BlockConfig {
                block_size: block_bytes,
                chunk_blocks: 1024,
                max_packs_per_chunk: 16,
                max_dead_ratio: 0.50,
                zstd_level: 1,
            };
            let engine = BlockVolumeEngine::new(store, cfg);
            Ok(Self {
                image_file,
                size_bytes: slot_size_bytes,
                block_bytes,
                max_dirty_bytes,
                prefetch_buf,
                dirty_pages: BTreeMap::new(),
                pending_cow_blocks: HashSet::new(),
                engine,
                vol_id,
                fence: None,
                stats: UblkStats {
                    dev_path,
                    size_bytes: slot_size_bytes,
                    ..UblkStats::default()
                },
            })
        }

        fn maybe_auto_flush(&mut self) -> i32 {
            if self.max_dirty_bytes > 0
                && self.dirty_pages.len().saturating_mul(PAGE_SIZE) >= self.max_dirty_bytes
            {
                let rc = self.handle_flush();
                if rc != 0 {
                    return rc;
                }
                self.stats.auto_flushes += 1;
            }
            0
        }

        fn read(&mut self, off: usize, bytes: usize, dst: &mut [u8]) -> i32 {
            if (off as u64).saturating_add(bytes as u64) > self.size_bytes || bytes > dst.len() {
                return -libc::EINVAL;
            }
            let Ok(bytes_i32) = i32::try_from(bytes) else {
                return -libc::EINVAL;
            };
            if bytes == 0 {
                return 0;
            }
            if off.saturating_add(bytes) <= self.prefetch_buf.len() {
                dst[..bytes].copy_from_slice(&self.prefetch_buf[off..off + bytes]);
            } else if let Err(e) = self.image_file.read_exact_at(&mut dst[..bytes], off as u64) {
                self.stats.last_error = Some(format!("read_exact_at failed: {e}"));
                return -libc::EIO;
            }
            if !self.dirty_pages.is_empty() {
                let first_page = off / PAGE_SIZE;
                let last_page = (off + bytes - 1) / PAGE_SIZE;
                for (&page_idx, page_buf) in self.dirty_pages.range(first_page..=last_page) {
                    let page_start = page_idx * PAGE_SIZE;
                    let inter_start = off.max(page_start);
                    let inter_end = (off + bytes).min(page_start + PAGE_SIZE);
                    if inter_start < inter_end {
                        let dst_off = inter_start - off;
                        let src_off = inter_start - page_start;
                        let len = inter_end - inter_start;
                        dst[dst_off..dst_off + len]
                            .copy_from_slice(&page_buf[src_off..src_off + len]);
                    }
                }
            }
            self.stats.reads += 1;
            self.stats.bytes_read += bytes as u64;
            bytes_i32
        }

        fn write(&mut self, off: usize, bytes: usize, src: &[u8]) -> i32 {
            if (off as u64).saturating_add(bytes as u64) > self.size_bytes || bytes > src.len() {
                return -libc::EINVAL;
            }
            let Ok(bytes_i32) = i32::try_from(bytes) else {
                return -libc::EINVAL;
            };
            if bytes == 0 {
                return 0;
            }
            let end = off + bytes;
            let first_page = off / PAGE_SIZE;
            let last_page = (end - 1) / PAGE_SIZE;

            // Perform all RMW reads for missing pages BEFORE mutating `dirty_pages` so partial
            // I/O errors leave the overlay strictly untouched.
            let mut staged_new_pages: Vec<(usize, [u8; PAGE_SIZE])> = Vec::new();
            for page_idx in first_page..=last_page {
                if self.dirty_pages.contains_key(&page_idx) {
                    continue;
                }
                let page_start = page_idx * PAGE_SIZE;
                let inter_start = off.max(page_start);
                let inter_end = end.min(page_start + PAGE_SIZE);
                let slice_off = inter_start - page_start;
                let slice_len = inter_end - inter_start;
                let mut page_buf = [0u8; PAGE_SIZE];
                if !(slice_off == 0 && slice_len == PAGE_SIZE) {
                    let read_len = PAGE_SIZE.min((self.size_bytes as usize) - page_start);
                    if let Err(e) = self
                        .image_file
                        .read_exact_at(&mut page_buf[..read_len], page_start as u64)
                    {
                        self.stats.last_error = Some(format!("rmw read_exact_at failed: {e}"));
                        return -libc::EIO;
                    }
                }
                staged_new_pages.push((page_idx, page_buf));
            }

            for (page_idx, page_buf) in staged_new_pages {
                self.dirty_pages.insert(page_idx, page_buf);
            }
            for page_idx in first_page..=last_page {
                let page_start = page_idx * PAGE_SIZE;
                let inter_start = off.max(page_start);
                let inter_end = end.min(page_start + PAGE_SIZE);
                let slice_off = inter_start - page_start;
                let slice_len = inter_end - inter_start;
                let src_off = inter_start - off;
                if let Some(entry) = self.dirty_pages.get_mut(&page_idx) {
                    entry[slice_off..slice_off + slice_len]
                        .copy_from_slice(&src[src_off..src_off + slice_len]);
                }
            }

            let first_blk = (off / self.block_bytes) as u64;
            let last_blk = ((end - 1) / self.block_bytes) as u64;
            for b in first_blk..=last_blk {
                self.pending_cow_blocks.insert(b);
            }
            self.stats.writes += 1;
            self.stats.bytes_written += bytes as u64;

            let flush_rc = self.maybe_auto_flush();
            if flush_rc != 0 {
                return flush_rc;
            }
            bytes_i32
        }

        /// Zeroes `[off, off + bytes)` in the dirty-page overlay (handling both `UBLK_IO_OP_DISCARD`
        /// and `UBLK_IO_OP_WRITE_ZEROES`), marks all touched CoW blocks dirty, and respects
        /// `max_dirty_bytes` by flushing H1 incrementally on large ranges.
        fn zero_range(&mut self, off: usize, bytes: usize, is_discard: bool) -> i32 {
            if (off as u64).saturating_add(bytes as u64) > self.size_bytes {
                return -libc::EINVAL;
            }
            let Ok(bytes_i32) = i32::try_from(bytes) else {
                return -libc::EINVAL;
            };
            if bytes == 0 {
                return 0;
            }

            let end = off + bytes;
            let chunk_limit = if self.max_dirty_bytes >= PAGE_SIZE {
                self.max_dirty_bytes
            } else {
                bytes
            };

            let mut cur = off;
            while cur < end {
                let chunk_end = end.min(cur.saturating_add(chunk_limit));
                let first_page = cur / PAGE_SIZE;
                let last_page = (chunk_end - 1) / PAGE_SIZE;

                // Stage RMW reads for partial pages before mutating `dirty_pages`.
                let mut staged_new_pages: Vec<(usize, [u8; PAGE_SIZE])> = Vec::new();
                for page_idx in first_page..=last_page {
                    if self.dirty_pages.contains_key(&page_idx) {
                        continue;
                    }
                    let page_start = page_idx * PAGE_SIZE;
                    let inter_start = cur.max(page_start);
                    let inter_end = chunk_end.min(page_start + PAGE_SIZE);
                    let slice_off = inter_start - page_start;
                    let slice_len = inter_end - inter_start;
                    let mut page_buf = [0u8; PAGE_SIZE];
                    if !(slice_off == 0 && slice_len == PAGE_SIZE) {
                        let read_len = PAGE_SIZE.min((self.size_bytes as usize) - page_start);
                        if let Err(e) = self
                            .image_file
                            .read_exact_at(&mut page_buf[..read_len], page_start as u64)
                        {
                            self.stats.last_error =
                                Some(format!("zero_range rmw read_exact_at failed: {e}"));
                            return -libc::EIO;
                        }
                    }
                    staged_new_pages.push((page_idx, page_buf));
                }

                for (page_idx, page_buf) in staged_new_pages {
                    self.dirty_pages.insert(page_idx, page_buf);
                }
                for page_idx in first_page..=last_page {
                    let page_start = page_idx * PAGE_SIZE;
                    let inter_start = cur.max(page_start);
                    let inter_end = chunk_end.min(page_start + PAGE_SIZE);
                    let slice_off = inter_start - page_start;
                    let slice_len = inter_end - inter_start;
                    if let Some(entry) = self.dirty_pages.get_mut(&page_idx) {
                        entry[slice_off..slice_off + slice_len].fill(0);
                    }
                }

                let first_blk = (cur / self.block_bytes) as u64;
                let last_blk = ((chunk_end - 1) / self.block_bytes) as u64;
                for b in first_blk..=last_blk {
                    self.pending_cow_blocks.insert(b);
                }

                let flush_rc = self.maybe_auto_flush();
                if flush_rc != 0 {
                    return flush_rc;
                }
                cur = chunk_end;
            }

            if is_discard {
                self.stats.discards += 1;
                self.stats.bytes_discarded += bytes as u64;
            } else {
                self.stats.write_zeroes += 1;
                self.stats.bytes_written += bytes as u64;
            }
            bytes_i32
        }

        fn flush_h1_pages(&mut self) -> Result<u64> {
            let mut iter = self.dirty_pages.iter();
            let Some((&first_idx, first_buf)) = iter.next() else {
                return Ok(0);
            };
            let mut run_start_page = first_idx;
            let mut run_last_page = first_idx;
            let mut run_buf = Vec::with_capacity(PAGE_SIZE * 4);
            run_buf.extend_from_slice(first_buf);
            let mut total_written = 0u64;

            for (&page_idx, page_buf) in iter {
                if page_idx == run_last_page + 1 && run_buf.len() + PAGE_SIZE <= MAX_RUN_BUF_BYTES {
                    run_last_page = page_idx;
                    run_buf.extend_from_slice(page_buf);
                } else {
                    let start = (run_start_page * PAGE_SIZE) as u64;
                    let max_len = (self.size_bytes.saturating_sub(start)) as usize;
                    let write_len = run_buf.len().min(max_len);
                    self.image_file.write_all_at(&run_buf[..write_len], start)?;
                    total_written += write_len as u64;

                    run_start_page = page_idx;
                    run_last_page = page_idx;
                    run_buf.clear();
                    run_buf.extend_from_slice(page_buf);
                }
            }
            let start = (run_start_page * PAGE_SIZE) as u64;
            let max_len = (self.size_bytes.saturating_sub(start)) as usize;
            let write_len = run_buf.len().min(max_len);
            self.image_file.write_all_at(&run_buf[..write_len], start)?;
            total_written += write_len as u64;

            self.image_file.sync_data()?;
            // Keep metadata prefetch buffer coherent with flushed H1 pages.
            let pf_len = self.prefetch_buf.len();
            if pf_len > 0 {
                for (&page_idx, page_buf) in &self.dirty_pages {
                    let page_start = page_idx * PAGE_SIZE;
                    if page_start < pf_len {
                        let copy_len = PAGE_SIZE.min(pf_len - page_start);
                        self.prefetch_buf[page_start..page_start + copy_len]
                            .copy_from_slice(&page_buf[..copy_len]);
                    }
                }
            }
            self.dirty_pages.clear();
            Ok(total_written)
        }

        /// **H1 barrier flush**: persists dirty 4 KiB pages to the backing image via coalesced
        /// `pwrite` + single `fdatasync`. Defers object-store CoW commit to H2 (`commit_cow`).
        fn handle_flush(&mut self) -> i32 {
            let t0 = Instant::now();
            self.stats.flushes += 1;
            if !self.dirty_pages.is_empty() {
                let t_pw = Instant::now();
                match self.flush_h1_pages() {
                    Ok(written) => {
                        self.stats.dirty_bytes_pwritten += written;
                        push_latency(
                            &mut self.stats.h1_pwrite_latencies_us,
                            t_pw.elapsed().as_micros() as u64,
                        );
                    }
                    Err(e) => {
                        self.stats.last_error = Some(format!("H1 dirty page pwrite failed: {e}"));
                        return -libc::EIO;
                    }
                }
            }
            push_latency(
                &mut self.stats.flush_latencies_us,
                t0.elapsed().as_micros() as u64,
            );
            0
        }

        /// **H2 durable CoW commit**: batches all 128 KiB blocks touched since the previous H2
        /// into a single `BlockVolumeEngine::write_blocks(...)` pack + manifest + Head CAS commit.
        fn commit_cow(&mut self) -> Result<f64> {
            let t0 = Instant::now();
            if self.pending_cow_blocks.is_empty() {
                return Ok(0.0);
            }
            if !self.dirty_pages.is_empty() {
                let rc = self.handle_flush();
                if rc != 0 {
                    bail!(
                        "commit_cow H1 flush failed (errno {}): {}",
                        -rc,
                        self.stats.last_error.as_deref().unwrap_or_default()
                    );
                }
            }
            // Read each dirty 128 KiB block from `image_file`, overlaying any unflushed dirty pages.
            let mut dirty_blocks = BTreeMap::new();
            let mut sorted_blocks: Vec<u64> = self.pending_cow_blocks.iter().copied().collect();
            sorted_blocks.sort_unstable();
            for blk in sorted_blocks {
                let start = blk * self.block_bytes as u64;
                if start >= self.size_bytes {
                    continue;
                }
                let read_len = self.block_bytes.min((self.size_bytes - start) as usize);
                let mut block = vec![0u8; self.block_bytes];
                self.image_file
                    .read_exact_at(&mut block[..read_len], start)?;
                if !self.dirty_pages.is_empty() {
                    let first_page = (start as usize) / PAGE_SIZE;
                    let last_page = ((start as usize) + read_len - 1) / PAGE_SIZE;
                    for (&page_idx, page_buf) in self.dirty_pages.range(first_page..=last_page) {
                        let page_start = page_idx * PAGE_SIZE;
                        let inter_start = (start as usize).max(page_start);
                        let inter_end = ((start as usize) + read_len).min(page_start + PAGE_SIZE);
                        if inter_start < inter_end {
                            let dst_off = inter_start - (start as usize);
                            let src_off = inter_start - page_start;
                            let len = inter_end - inter_start;
                            block[dst_off..dst_off + len]
                                .copy_from_slice(&page_buf[src_off..src_off + len]);
                        }
                    }
                }
                dirty_blocks.insert(blk, block);
            }

            let fence = match self.fence {
                Some(f) => f,
                None => match self.engine.load_head(&self.vol_id) {
                    Ok((head, _)) => head.fence_token,
                    Err(KelsonError::NotFound(_)) => {
                        self.engine
                            .create_volume(&self.vol_id, self.size_bytes)?
                            .fence_token
                    }
                    Err(e) => return Err(e.into()),
                },
            };
            let res = self
                .engine
                .write_blocks(&self.vol_id, fence, dirty_blocks, true)?;
            let elapsed_us = t0.elapsed().as_micros() as u64;
            self.fence = Some(res.fence_token);
            self.stats.cow_commits += 1;
            self.stats.cow_packs_written += res.packs_written as u64;
            self.stats.last_manifest_version = res.manifest_version.0;
            push_latency(&mut self.stats.h2_cow_commit_latencies_us, elapsed_us);
            self.pending_cow_blocks.clear();
            Ok(elapsed_us as f64 / 1000.0)
        }
    }

    #[cfg(test)]
    mod test_hooks {
        use std::cell::RefCell;

        type FlushHook = Box<dyn FnMut(&str)>;

        thread_local! {
            static ON_FLUSH_DEV: RefCell<Option<FlushHook>> = RefCell::new(None);
        }

        pub(super) struct FlushHookGuard;

        impl Drop for FlushHookGuard {
            fn drop(&mut self) {
                ON_FLUSH_DEV.with(|cell| {
                    *cell.borrow_mut() = None;
                });
            }
        }

        pub(super) fn install_flush_hook(f: impl FnMut(&str) + 'static) -> FlushHookGuard {
            ON_FLUSH_DEV.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(f));
            });
            FlushHookGuard
        }

        pub(super) fn notify_flush_block_dev(dev_path: &str) {
            ON_FLUSH_DEV.with(|cell| {
                if let Some(cb) = cell.borrow_mut().as_mut() {
                    cb(dev_path);
                }
            });
        }
    }

    fn flush_block_dev_cache(dev_path: &str) {
        #[cfg(test)]
        test_hooks::notify_flush_block_dev(dev_path);
        if !dev_path.starts_with("/dev/") {
            return;
        }
        if let Ok(file) = OpenOptions::new().read(true).open(dev_path) {
            const BLKFLSBUF: libc::c_ulong = 0x1261;
            let _ = unsafe { libc::ioctl(file.as_raw_fd(), BLKFLSBUF as _, 0) };
        }
    }

    fn bitmap_words(num_chunks: usize) -> usize {
        num_chunks.div_ceil(64)
    }

    #[inline]
    fn bit_get(bm: &[u64], idx: u32) -> bool {
        let w = (idx as usize) >> 6;
        let b = (idx as usize) & 63;
        bm.get(w).is_some_and(|word| (word & (1u64 << b)) != 0)
    }

    #[inline]
    fn bit_set(bm: &mut [u64], idx: u32) {
        let w = (idx as usize) >> 6;
        let b = (idx as usize) & 63;
        if let Some(word) = bm.get_mut(w) {
            *word |= 1u64 << b;
        }
    }

    #[inline]
    fn bit_clear(bm: &mut [u64], idx: u32) {
        let w = (idx as usize) >> 6;
        let b = (idx as usize) & 63;
        if let Some(word) = bm.get_mut(w) {
            *word &= !(1u64 << b);
        }
    }

    fn union_set_bits(a: &[u64], b: &[u64]) -> Vec<u32> {
        let n = a.len().max(b.len());
        let mut out = Vec::new();
        for i in 0..n {
            let mut w = a.get(i).copied().unwrap_or(0) | b.get(i).copied().unwrap_or(0);
            while w != 0 {
                let tz = w.trailing_zeros();
                out.push((i as u32) * 64 + tz);
                w &= w - 1;
            }
        }
        out
    }

    fn punch_hole_spill_file(file: &File, offset: u64, len: u64) {
        if len == 0 {
            return;
        }
        let Ok(file_len) = file.metadata().map(|m| m.len()) else {
            return;
        };
        if offset >= file_len {
            return;
        }
        let punch_len = len.min(file_len - offset);
        let _ = unsafe {
            libc::fallocate(
                file.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                offset as libc::off_t,
                punch_len as libc::off_t,
            )
        };
    }

    /// Lightweight Linux `eventfd` used to interrupt `UblkRuntime`'s `io_uring_enter` park
    /// immediately (in microseconds) whenever a background remote `get_range` completes.
    struct EventFdWaker {
        fd: OwnedFd,
    }

    impl EventFdWaker {
        fn new() -> Result<Self> {
            let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if raw < 0 {
                return Err(std::io::Error::last_os_error()).context("eventfd creation failed");
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            Ok(Self { fd })
        }

        fn raw_fd(&self) -> RawFd {
            self.fd.as_raw_fd()
        }

        fn wake(&self) {
            let val: u64 = 1;
            let _ = unsafe {
                libc::write(
                    self.fd.as_raw_fd(),
                    (&val as *const u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                )
            };
        }

        fn drain(&self) {
            let mut val: u64 = 0;
            let _ = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    (&mut val as *mut u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                )
            };
        }
    }

    type FetchResult = std::result::Result<Arc<[u8; CHUNK_SIZE]>, String>;
    type FetchWaiter = (
        tokio::sync::oneshot::Sender<FetchResult>,
        Option<Arc<EventFdWaker>>,
    );
    type InflightMap = HashMap<(usize, [u8; 32]), Vec<FetchWaiter>>;

    /// RAII leader guard guaranteeing every coalesced waiter and `EventFdWaker` is woken with an
    /// error and `store_key` is evicted from `inflight` even if `store.get_chunk` panics or the
    /// blocking task is dropped during runtime shutdown.
    struct AsyncInflightLeaderGuard {
        inflight: Arc<Mutex<InflightMap>>,
        store_key: (usize, [u8; 32]),
        completed: bool,
    }

    impl AsyncInflightLeaderGuard {
        fn complete(
            inflight: &Arc<Mutex<InflightMap>>,
            store_key: &(usize, [u8; 32]),
            res: FetchResult,
        ) {
            let waiters = inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(store_key)
                .unwrap_or_default();
            for (waiter_tx, waiter_waker) in waiters {
                let _ = waiter_tx.send(res.clone());
                if let Some(w) = waiter_waker {
                    w.wake();
                }
            }
        }

        fn finish(mut self, res: FetchResult) {
            self.completed = true;
            Self::complete(&self.inflight, &self.store_key, res);
        }
    }

    impl Drop for AsyncInflightLeaderGuard {
        fn drop(&mut self) {
            if !self.completed {
                Self::complete(
                    &self.inflight,
                    &self.store_key,
                    Err("async chunk fetcher worker panicked".to_string()),
                );
            }
        }
    }

    /// Multi-thread Tokio remote chunk fetcher with per-`(store, hash)` async singleflight
    /// coalescing so concurrent cold `io_uring` tag misses issue strictly 1 remote `get_range`.
    struct AsyncChunkFetcher {
        rt: Option<tokio::runtime::Runtime>,
        inflight: Arc<Mutex<InflightMap>>,
        coalesced: AtomicU64,
    }

    impl Drop for AsyncChunkFetcher {
        fn drop(&mut self) {
            if let Some(rt) = self.rt.take() {
                rt.shutdown_background();
            }
        }
    }

    impl AsyncChunkFetcher {
        fn new(worker_threads: usize) -> Result<Self> {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(worker_threads.max(2))
                .thread_name("kelson-ublkd-fetch")
                .enable_all()
                .build()
                .context("failed to build tiered async chunk fetcher Tokio runtime")?;
            Ok(Self {
                rt: Some(rt),
                inflight: Arc::new(Mutex::new(HashMap::new())),
                coalesced: AtomicU64::new(0),
            })
        }

        fn fetch_async(
            &self,
            store: Arc<TieredChunkStore>,
            loc: ChunkLoc,
            waker: Option<Arc<EventFdWaker>>,
        ) -> tokio::sync::oneshot::Receiver<FetchResult> {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let store_key = (Arc::as_ptr(&store) as usize, loc.hash);

            let is_leader = match self.inflight.lock() {
                Ok(mut map) => {
                    if let Some(waiters) = map.get_mut(&store_key) {
                        waiters.push((tx, waker));
                        self.coalesced.fetch_add(1, Ordering::Relaxed);
                        false
                    } else {
                        map.insert(store_key, vec![(tx, waker)]);
                        true
                    }
                }
                Err(_) => {
                    let _ = tx.send(Err("async fetcher inflight mutex poisoned".to_string()));
                    if let Some(w) = waker {
                        w.wake();
                    }
                    return rx;
                }
            };

            if is_leader {
                let guard = AsyncInflightLeaderGuard {
                    inflight: Arc::clone(&self.inflight),
                    store_key,
                    completed: false,
                };
                if let Some(ref rt) = self.rt {
                    rt.spawn_blocking(move || {
                        let guard = guard;
                        let res = store.get_chunk(&loc).map_err(|e| e.to_string());
                        guard.finish(res);
                    });
                } else {
                    guard.finish(Err("async chunk fetcher runtime shut down".to_string()));
                }
            }

            rx
        }
    }

    const MAX_CACHED_STORES_BY_URI: usize = 16;

    struct StoreUriCache {
        entries: HashMap<String, (Arc<TieredChunkStore>, u64)>,
        access_seq: u64,
        max_entries: usize,
    }

    impl StoreUriCache {
        fn new(max_entries: usize) -> Self {
            Self {
                entries: HashMap::new(),
                access_seq: 0,
                max_entries: max_entries.max(1),
            }
        }

        fn get(&mut self, uri: &str) -> Option<Arc<TieredChunkStore>> {
            if let Some((store, last_used)) = self.entries.get_mut(uri) {
                self.access_seq = self.access_seq.wrapping_add(1);
                *last_used = self.access_seq;
                Some(Arc::clone(store))
            } else {
                None
            }
        }

        fn insert(&mut self, uri: String, store: Arc<TieredChunkStore>) -> Arc<TieredChunkStore> {
            self.access_seq = self.access_seq.wrapping_add(1);
            let seq = self.access_seq;
            if let Some((existing, last_used)) = self.entries.get_mut(&uri) {
                *last_used = seq;
                return Arc::clone(existing);
            }
            while self.entries.len() >= self.max_entries {
                if let Some(evict_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(k, _)| k.clone())
                {
                    self.entries.remove(&evict_key);
                } else {
                    break;
                }
            }
            self.entries.insert(uri, (Arc::clone(&store), seq));
            store
        }

        #[cfg(test)]
        fn len(&self) -> usize {
            self.entries.len()
        }

        #[cfg(test)]
        fn contains_key(&self, uri: &str) -> bool {
            self.entries.contains_key(uri)
        }
    }

    /// Daemon-wide shared tiered cache & store registry so all VM slots share one RAM LRU,
    /// isolated per-URI NVMe CAS directories, and one multi-thread async fetcher pool.
    struct UblkTieredContext {
        default_store_uri: Option<String>,
        default_store: Option<Arc<TieredChunkStore>>,
        stores_by_uri: Mutex<StoreUriCache>,
        open_locks: Mutex<HashMap<String, std::sync::Weak<Mutex<()>>>>,
        nvme_cache_dir: PathBuf,
        ram_cache_bytes: usize,
        max_nvme_bytes: u64,
        fetcher: Arc<AsyncChunkFetcher>,
        next_bind_gen: AtomicU64,
    }

    impl UblkTieredContext {
        fn new(
            store_uri: Option<String>,
            nvme_cache_dir: PathBuf,
            ram_cache_bytes: usize,
            max_nvme_bytes: u64,
        ) -> Result<Self> {
            ensure_secure_dir(&nvme_cache_dir).with_context(|| {
                format!(
                    "prepare secure tiered nvme cache dir {}",
                    nvme_cache_dir.display()
                )
            })?;
            ensure_secure_dir(&nvme_cache_dir.join("slots")).with_context(|| {
                format!("create tiered slots dir in {}", nvme_cache_dir.display())
            })?;
            ensure_secure_dir(&nvme_cache_dir.join("nvme_cas")).with_context(|| {
                format!("create tiered nvme_cas dir in {}", nvme_cache_dir.display())
            })?;
            let fetcher = Arc::new(AsyncChunkFetcher::new(4)?);
            let default_store = match store_uri.as_deref() {
                Some(uri) => Some(Self::open_tiered_store(
                    uri,
                    &nvme_cache_dir,
                    ram_cache_bytes,
                    max_nvme_bytes,
                )?),
                None => None,
            };
            Ok(Self {
                default_store_uri: store_uri,
                default_store,
                stores_by_uri: Mutex::new(StoreUriCache::new(MAX_CACHED_STORES_BY_URI)),
                open_locks: Mutex::new(HashMap::new()),
                nvme_cache_dir,
                ram_cache_bytes,
                max_nvme_bytes,
                fetcher,
                next_bind_gen: AtomicU64::new(1),
            })
        }

        fn uri_nvme_cas_dir(nvme_cache_dir: &Path, uri: &str) -> PathBuf {
            let digest = blake3::hash(uri.as_bytes()).to_hex();
            nvme_cache_dir.join("nvme_cas").join(digest.as_str())
        }

        fn secondary_ram_cache_bytes(&self) -> usize {
            if self.ram_cache_bytes == 0 {
                return 0;
            }
            let divisor = if self.default_store.is_some() {
                MAX_CACHED_STORES_BY_URI + 1
            } else {
                MAX_CACHED_STORES_BY_URI
            };
            let per_store = self.ram_cache_bytes / divisor;
            if self.ram_cache_bytes >= CHUNK_SIZE {
                per_store.max(CHUNK_SIZE)
            } else {
                0
            }
        }

        fn secondary_max_nvme_bytes(&self) -> u64 {
            if self.max_nvme_bytes == 0 {
                return 0;
            }
            let divisor = if self.default_store.is_some() {
                (MAX_CACHED_STORES_BY_URI + 1) as u64
            } else {
                MAX_CACHED_STORES_BY_URI as u64
            };
            let per_store = self.max_nvme_bytes / divisor;
            if self.max_nvme_bytes >= CHUNK_SIZE as u64 {
                per_store.max(CHUNK_SIZE as u64)
            } else {
                0
            }
        }

        fn open_tiered_store(
            uri: &str,
            nvme_cache_dir: &Path,
            ram_cache_bytes: usize,
            max_nvme_bytes: u64,
        ) -> Result<Arc<TieredChunkStore>> {
            let obj_store = kelson_core::open_object_store_uri(uri)
                .with_context(|| format!("open tiered object store URI {uri}"))?;
            let nvme_cas_root = nvme_cache_dir.join("nvme_cas");
            ensure_secure_dir(&nvme_cas_root)?;
            let uri_cas_dir = Self::uri_nvme_cas_dir(nvme_cache_dir, uri);
            ensure_secure_dir(&uri_cas_dir)?;
            let cfg = TieredChunkStoreConfig {
                ram_cache_bytes,
                nvme_cas_dir: Some(uri_cas_dir),
                max_nvme_bytes,
                ..TieredChunkStoreConfig::default()
            };
            Ok(Arc::new(TieredChunkStore::new(obj_store, cfg)?))
        }

        fn resolve_store(&self, uri_opt: Option<&str>) -> Result<Arc<TieredChunkStore>> {
            let Some(uri_raw) = uri_opt.map(str::trim).filter(|s| !s.is_empty()) else {
                return self.default_store.clone().ok_or_else(|| {
                    anyhow::anyhow!(
                        "no tiered object store configured: pass --store-uri on daemon startup or store_uri in bind_tiered"
                    )
                });
            };
            if self.default_store_uri.as_deref() == Some(uri_raw)
                && let Some(ref s) = self.default_store
            {
                return Ok(Arc::clone(s));
            }
            if let Some(existing) = self
                .stores_by_uri
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(uri_raw)
            {
                return Ok(existing);
            }
            // Serialize concurrent opens for the same URI so we never allocate duplicate
            // TieredChunkStore RAM-LRU caches under parallel binds, while avoiding blocking
            // opens of distinct URIs.
            let uri_lock = {
                let mut locks = self.open_locks.lock().unwrap_or_else(|e| e.into_inner());
                locks.retain(|_, w| w.strong_count() > 0);
                if let Some(existing) = locks.get(uri_raw).and_then(std::sync::Weak::upgrade) {
                    existing
                } else {
                    let lk = Arc::new(Mutex::new(()));
                    locks.insert(uri_raw.to_string(), Arc::downgrade(&lk));
                    lk
                }
            };
            let _uri_guard = uri_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = self
                .stores_by_uri
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(uri_raw)
            {
                return Ok(existing);
            }
            let opened = Self::open_tiered_store(
                uri_raw,
                &self.nvme_cache_dir,
                self.secondary_ram_cache_bytes(),
                self.secondary_max_nvme_bytes(),
            )?;
            let cached = self
                .stores_by_uri
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(uri_raw.to_string(), opened);
            Ok(cached)
        }

        fn slot_spill_path(&self, slot_idx: usize) -> PathBuf {
            self.nvme_cache_dir
                .join("slots")
                .join(format!("slot_{slot_idx}.dirty"))
        }

        fn next_gen(&self) -> u64 {
            self.next_bind_gen.fetch_add(1, Ordering::Relaxed)
        }

        fn aggregate_cache_stats(&self) -> Option<ChunkStoreStats> {
            if let Some(ref s) = self.default_store {
                return Some(s.stats());
            }
            let cache = self.stores_by_uri.lock().unwrap_or_else(|e| e.into_inner());
            cache
                .entries
                .values()
                .max_by_key(|(_, ts)| *ts)
                .map(|(store, _)| store.stats())
        }
    }

    #[derive(Debug, Clone, Default, Serialize, Deserialize)]
    struct TieredSlotStats {
        dev_path: String,
        vol_id: String,
        size_bytes: u64,
        reads: u64,
        writes: u64,
        flushes: u64,
        discards: u64,
        write_zeroes: u64,
        auto_flushes: u64,
        remote_read_misses: u64,
        bytes_read: u64,
        bytes_written: u64,
        bytes_discarded: u64,
        dirty_bytes_pwritten: u64,
        cow_commits: u64,
        segments_written: u64,
        uploaded_bytes: u64,
        ram_dirty_chunks: usize,
        dirty_bitmap_chunks: usize,
        zeroed_bitmap_chunks: usize,
        flush_latencies_us: VecDeque<u64>,
        h1_pwrite_latencies_us: VecDeque<u64>,
        h2_cow_commit_latencies_us: VecDeque<u64>,
        last_manifest_version: String,
        last_error: Option<String>,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct CommitTieredResult {
        manifest_version_id: String,
        dirty_chunks: usize,
        uploaded_bytes: u64,
        commit_ms: f64,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct SlotStatusSummary {
        slot: usize,
        dev_path: String,
        size_bytes: u64,
        mode: String,
        vol_id: Option<String>,
        manifest_version_id: Option<String>,
    }

    fn resolve_and_validate_expected_fence(
        current: FenceToken,
        expected_fence: Option<u64>,
        vol_id: &str,
    ) -> Result<FenceToken> {
        let Some(ef_raw) = expected_fence else {
            return Ok(current);
        };
        let ef = FenceToken(ef_raw);
        if ef < current {
            return Err(KelsonError::StaleFenceToken {
                expected: current.0,
                actual: ef.0,
            }
            .into());
        }
        if ef != current {
            return Err(KelsonError::Conflict(format!(
                "fence mismatch for {vol_id}: expected {current}, got {ef}"
            ))
            .into());
        }
        Ok(ef)
    }

    fn compute_next_fence(
        expected: FenceToken,
        base_manifest_fence: FenceToken,
    ) -> Result<FenceToken> {
        let from_expected = expected.checked_next()?;
        let from_base = if base_manifest_fence.0 == 0 {
            FenceToken(1)
        } else {
            base_manifest_fence.checked_next()?
        };
        Ok(from_expected.max(from_base))
    }

    /// Per-slot tiered CoW overlay with bounded 64 KiB `ram_dirty`, sparse NVMe `spill_file`,
    /// `dirty_bitmap`, and `zeroed_bitmap`.
    ///
    /// Four-state chunk invariants (strictly preserved across every mutation):
    /// - I1: `ram_dirty.contains_key(&c)` => `ram_dirty[c]` authoritative, `dirty_bitmap[c]=1`, `zeroed_bitmap[c]=0`.
    /// - I2: `!ram_dirty` && `zeroed_bitmap[c]=1` => `dirty_bitmap[c]=0`, logically all zeroes.
    /// - I3: `!ram_dirty` && `dirty_bitmap[c]=1` => `zeroed_bitmap[c]=0`, `spill_file[c*64KiB..]` authoritative.
    /// - I4: `!ram_dirty` && `!zeroed` && `!dirty` => `base_manifest.chunks.get(&c)` authoritative (zeros if absent).
    struct TieredSlotOverlay {
        vol_id: String,
        bind_gen: u64,
        manifest_gen: u64,
        base_manifest_persisted: bool,
        size_bytes: u64,
        max_dirty_bytes: usize,
        base_manifest: Arc<TieredVolumeManifest>,
        chunk_store: Arc<TieredChunkStore>,
        fence_token: FenceToken,
        ram_dirty: BTreeMap<u32, Box<[u8; CHUNK_SIZE]>>,
        spill_file: File,
        spill_path: PathBuf,
        dirty_bitmap: Vec<u64>,
        zeroed_bitmap: Vec<u64>,
        stats: TieredSlotStats,
    }

    impl TieredSlotOverlay {
        #[allow(clippy::too_many_arguments)]
        fn open(
            dev_path: String,
            vol_id: String,
            bind_gen: u64,
            size_bytes: u64,
            max_dirty_bytes: usize,
            base_manifest: Arc<TieredVolumeManifest>,
            chunk_store: Arc<TieredChunkStore>,
            fence_token: FenceToken,
            spill_path: PathBuf,
        ) -> Result<Self> {
            if base_manifest.volume_id != vol_id {
                bail!(
                    "tiered manifest volume_id '{}' != target vol_id '{}'",
                    base_manifest.volume_id,
                    vol_id
                );
            }
            if base_manifest.volume_size_bytes != size_bytes {
                bail!(
                    "tiered manifest volume_size_bytes {} != slot_size_bytes {}",
                    base_manifest.volume_size_bytes,
                    size_bytes
                );
            }
            if base_manifest.chunk_size as usize != CHUNK_SIZE {
                bail!(
                    "unsupported tiered manifest chunk_size {} (expected {CHUNK_SIZE})",
                    base_manifest.chunk_size
                );
            }
            let spill_parent = spill_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "tiered spill path {} has no parent directory",
                        spill_path.display()
                    )
                })?;
            ensure_secure_dir(spill_parent)?;
            let euid = unsafe { libc::geteuid() };
            if let Ok(existing) = fs::symlink_metadata(&spill_path) {
                if existing.file_type().is_symlink() {
                    bail!(
                        "refusing to open symlink tiered spill file {}",
                        spill_path.display()
                    );
                }
                if !existing.file_type().is_file() {
                    bail!(
                        "tiered spill path {} is not a regular file",
                        spill_path.display()
                    );
                }
                if existing.uid() != euid {
                    bail!(
                        "tiered spill file {} is owned by uid {}, expected {}",
                        spill_path.display(),
                        existing.uid(),
                        euid
                    );
                }
                fs::remove_file(&spill_path).with_context(|| {
                    format!("remove stale tiered spill file {}", spill_path.display())
                })?;
            }
            let spill_file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&spill_path)
                .with_context(|| format!("open tiered spill file {}", spill_path.display()))?;
            let num_chunks = usize::try_from(size_bytes.div_ceil(CHUNK_SIZE as u64))
                .context("volume chunk count exceeds usize")?;
            let words = bitmap_words(num_chunks);
            let initial_ver = base_manifest.version_id.0.clone();
            chunk_store.register_known_locs(&base_manifest);
            Ok(Self {
                vol_id: vol_id.clone(),
                bind_gen,
                manifest_gen: 0,
                base_manifest_persisted: false,
                size_bytes,
                max_dirty_bytes,
                base_manifest,
                chunk_store,
                fence_token,
                ram_dirty: BTreeMap::new(),
                spill_file,
                spill_path,
                dirty_bitmap: vec![0u64; words],
                zeroed_bitmap: vec![0u64; words],
                stats: TieredSlotStats {
                    dev_path,
                    vol_id,
                    size_bytes,
                    last_manifest_version: initial_ver,
                    ..TieredSlotStats::default()
                },
            })
        }

        fn snapshot_stats(&self) -> TieredSlotStats {
            let mut st = self.stats.clone();
            st.ram_dirty_chunks = self.ram_dirty.len();
            st.dirty_bitmap_chunks = self
                .dirty_bitmap
                .iter()
                .map(|w| w.count_ones() as usize)
                .sum();
            st.zeroed_bitmap_chunks = self
                .zeroed_bitmap
                .iter()
                .map(|w| w.count_ones() as usize)
                .sum();
            st
        }

        fn flush_ram_dirty(&mut self) -> Result<u64> {
            let mut iter = self.ram_dirty.iter();
            let Some((&first_c, first_buf)) = iter.next() else {
                return Ok(0);
            };
            let mut run_start_c = first_c;
            let mut run_last_c = first_c;
            let mut run_buf = Vec::with_capacity(CHUNK_SIZE * 4);
            run_buf.extend_from_slice(first_buf.as_slice());
            let mut total_written = 0u64;

            for (&c, chunk_buf) in iter {
                if c == run_last_c + 1 && run_buf.len() + CHUNK_SIZE <= MAX_RUN_BUF_BYTES {
                    run_last_c = c;
                    run_buf.extend_from_slice(chunk_buf.as_slice());
                } else {
                    let start = (run_start_c as u64) * (CHUNK_SIZE as u64);
                    self.spill_file.write_all_at(&run_buf, start)?;
                    total_written += run_buf.len() as u64;

                    run_start_c = c;
                    run_last_c = c;
                    run_buf.clear();
                    run_buf.extend_from_slice(chunk_buf.as_slice());
                }
            }
            let start = (run_start_c as u64) * (CHUNK_SIZE as u64);
            self.spill_file.write_all_at(&run_buf, start)?;
            total_written += run_buf.len() as u64;

            self.spill_file.sync_data()?;
            self.ram_dirty.clear();
            Ok(total_written)
        }

        /// H1 barrier flush: coalesces `ram_dirty` 64 KiB chunks to sparse `spill_file` + single `fdatasync`.
        fn handle_flush(&mut self) -> i32 {
            let t0 = Instant::now();
            self.stats.flushes += 1;
            if !self.ram_dirty.is_empty() {
                let t_pw = Instant::now();
                match self.flush_ram_dirty() {
                    Ok(written) => {
                        self.stats.dirty_bytes_pwritten += written;
                        push_latency(
                            &mut self.stats.h1_pwrite_latencies_us,
                            t_pw.elapsed().as_micros() as u64,
                        );
                    }
                    Err(e) => {
                        self.stats.last_error = Some(format!("tiered H1 spill pwrite failed: {e}"));
                        return -libc::EIO;
                    }
                }
            }
            push_latency(
                &mut self.stats.flush_latencies_us,
                t0.elapsed().as_micros() as u64,
            );
            0
        }

        fn maybe_auto_flush(&mut self) -> i32 {
            if self.max_dirty_bytes > 0
                && self.ram_dirty.len().saturating_mul(CHUNK_SIZE) >= self.max_dirty_bytes
            {
                let rc = self.handle_flush();
                if rc != 0 {
                    return rc;
                }
                self.stats.auto_flushes += 1;
            }
            0
        }

        /// H2 durable CoW commit: strictly `O(dirty chunks)` parallel BLAKE3 hash & zstd-1
        /// compression, drops `ZERO_CHUNK_HASH`, skips unchanged hashes, packs into immutable
        /// segment(s), saves `TieredVolumeManifest` (+ optional `cas_head`), clears bitmaps, and
        /// truncates `spill_file` to 0 bytes.
        fn commit_tiered(
            &mut self,
            update_head: bool,
            expected_fence: Option<u64>,
            clean_unmounted: bool,
        ) -> Result<CommitTieredResult> {
            let t0 = Instant::now();
            let ef = resolve_and_validate_expected_fence(
                self.fence_token,
                expected_fence,
                &self.vol_id,
            )?;

            if !self.ram_dirty.is_empty() {
                let rc = self.handle_flush();
                if rc != 0 {
                    bail!(
                        "commit_cow H1 flush failed (errno {}): {}",
                        -rc,
                        self.stats.last_error.as_deref().unwrap_or_default()
                    );
                }
            }

            let touched = union_set_bits(&self.dirty_bitmap, &self.zeroed_bitmap);
            if touched.is_empty() && self.base_manifest.clean_unmounted == clean_unmounted {
                let obj_store = self.chunk_store.object_store();
                if !self.base_manifest_persisted {
                    let saved_ver = self.base_manifest.save_manifest(obj_store.as_ref())?;
                    if self.base_manifest.version_id != saved_ver {
                        let mut updated = (*self.base_manifest).clone();
                        updated.version_id = saved_ver;
                        self.base_manifest = Arc::new(updated);
                        self.manifest_gen = self.manifest_gen.wrapping_add(1);
                        self.stats.last_manifest_version = self.base_manifest.version_id.0.clone();
                    }
                    self.base_manifest_persisted = true;
                }

                if update_head {
                    if self.fence_token.0 == 0 {
                        if self.base_manifest.fence_token.0 == 0 {
                            let mut updated = (*self.base_manifest).clone();
                            updated.volume_id = self.vol_id.clone();
                            updated.fence_token = FenceToken(1);
                            updated.finalize_version_id();
                            let ver = updated.save_manifest(obj_store.as_ref())?;
                            let head = TieredVolumeManifest::cas_head_persisted(
                                obj_store.as_ref(),
                                &self.vol_id,
                                ef,
                                &updated,
                                ver.clone(),
                            )?;
                            self.fence_token = head.fence_token;
                            self.base_manifest = Arc::new(updated);
                            self.manifest_gen = self.manifest_gen.wrapping_add(1);
                            self.stats.last_manifest_version = ver.0;
                        } else {
                            let head = TieredVolumeManifest::cas_head_persisted(
                                obj_store.as_ref(),
                                &self.vol_id,
                                ef,
                                &self.base_manifest,
                                self.base_manifest.version_id.clone(),
                            )?;
                            self.fence_token = head.fence_token;
                        }
                    } else {
                        let (cur_head, _) =
                            TieredVolumeManifest::load_head(obj_store.as_ref(), &self.vol_id)?;
                        if ef < cur_head.fence_token {
                            return Err(KelsonError::StaleFenceToken {
                                expected: cur_head.fence_token.0,
                                actual: ef.0,
                            }
                            .into());
                        }
                        if ef != cur_head.fence_token {
                            return Err(KelsonError::Conflict(format!(
                                "fence mismatch for {}: expected {}, got {}",
                                self.vol_id, cur_head.fence_token, ef
                            ))
                            .into());
                        }
                        if cur_head.manifest_version != self.base_manifest.version_id {
                            let next_fence =
                                compute_next_fence(ef, self.base_manifest.fence_token)?;
                            let mut updated = (*self.base_manifest).clone();
                            updated.volume_id = self.vol_id.clone();
                            updated.generation = self
                                .base_manifest
                                .generation
                                .max(cur_head.generation)
                                .saturating_add(1);
                            updated.fence_token = next_fence;
                            updated.finalize_version_id();
                            let ver = updated.save_manifest(obj_store.as_ref())?;
                            let head = TieredVolumeManifest::cas_head_persisted(
                                obj_store.as_ref(),
                                &self.vol_id,
                                ef,
                                &updated,
                                ver.clone(),
                            )?;
                            self.fence_token = head.fence_token;
                            self.base_manifest = Arc::new(updated);
                            self.manifest_gen = self.manifest_gen.wrapping_add(1);
                            self.stats.last_manifest_version = ver.0;
                        }
                    }
                }
                let elapsed_ms = t0.elapsed().as_micros() as f64 / 1000.0;
                return Ok(CommitTieredResult {
                    manifest_version_id: self.base_manifest.version_id.0.clone(),
                    dirty_chunks: 0,
                    uploaded_bytes: 0,
                    commit_ms: elapsed_ms,
                });
            }

            // Validate fence arithmetic before spending I/O hashing & uploading dirty segments.
            let next_fence = compute_next_fence(ef, self.base_manifest.fence_token)?;

            let mut new_manifest = (*self.base_manifest).clone();
            new_manifest.volume_id = self.vol_id.clone();

            // Track verified ChunkLocs already resolved/uploaded during this commit (mapping
            // content hash -> first chunk_idx written into `new_manifest.chunks`) so identical
            // chunks appearing in later windows reuse the exact ChunkLoc without redundant uploads
            // or store lookups, even if `TieredChunkStore::known_locs` evicts under multi-tenant load.
            let mut uploaded_chunk_by_hash: HashMap<[u8; 32], u32> = HashMap::new();
            let mut total_segments_written: u64 = 0;
            let mut total_uploaded_bytes: u64 = 0;

            let hash_workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(2)
                .clamp(1, 8);

            for window in touched.chunks(COMMIT_WINDOW_CHUNKS) {
                let mut dirty_raw: Vec<(u32, Vec<u8>)> = Vec::new();
                for &c in window {
                    if let Some(ram_buf) = self.ram_dirty.get(&c) {
                        dirty_raw.push((c, ram_buf.as_slice().to_vec()));
                    } else if bit_get(&self.zeroed_bitmap, c) {
                        new_manifest.chunks.remove(&c);
                    } else if bit_get(&self.dirty_bitmap, c) {
                        let mut buf = vec![0u8; CHUNK_SIZE];
                        let off = (c as u64) * (CHUNK_SIZE as u64);
                        self.spill_file
                            .read_exact_at(&mut buf, off)
                            .with_context(|| format!("read spilled chunk {c} at offset {off}"))?;
                        dirty_raw.push((c, buf));
                    }
                }

                if dirty_raw.is_empty() {
                    continue;
                }

                // Parallel BLAKE3 hash over this window's dirty chunks (<= COMMIT_WINDOW_CHUNKS).
                let mut hashes = vec![[0u8; 32]; dirty_raw.len()];
                if dirty_raw.len() >= 4 {
                    let workers = hash_workers.min(dirty_raw.len());
                    let per_worker = dirty_raw.len().div_ceil(workers);
                    std::thread::scope(|s| {
                        let mut raw_chunks = dirty_raw.chunks(per_worker);
                        let mut hash_chunks = hashes.chunks_mut(per_worker);
                        for (r_slice, h_slice) in raw_chunks.by_ref().zip(hash_chunks.by_ref()) {
                            s.spawn(move || {
                                for ((_, raw), out_h) in r_slice.iter().zip(h_slice.iter_mut()) {
                                    *out_h = *blake3::hash(raw).as_bytes();
                                }
                            });
                        }
                    });
                } else {
                    for ((_, raw), out_h) in dirty_raw.iter().zip(hashes.iter_mut()) {
                        *out_h = *blake3::hash(raw).as_bytes();
                    }
                }

                let mut window_pack_targets: Vec<(u32, [u8; 32])> = Vec::new();
                let mut window_pending_hashes: HashSet<[u8; 32]> = HashSet::new();
                let mut pack_input: Vec<([u8; 32], Vec<u8>)> = Vec::new();

                for ((c, raw), hash) in dirty_raw.into_iter().zip(hashes) {
                    if hash == ZERO_CHUNK_HASH {
                        new_manifest.chunks.remove(&c);
                    } else if self
                        .base_manifest
                        .chunks
                        .get(&c)
                        .is_some_and(|old| old.hash == hash)
                    {
                        // Identical content to base manifest — skip upload.
                    } else if let Some(&prev_c) = uploaded_chunk_by_hash.get(&hash)
                        && let Some(&existing_loc) = new_manifest.chunks.get(&prev_c)
                    {
                        // Content already uploaded/verified in an earlier window of this commit —
                        // reuse its ChunkLoc directly without re-uploading.
                        new_manifest.chunks.insert(c, existing_loc);
                    } else {
                        window_pack_targets.push((c, hash));
                        if window_pending_hashes.insert(hash) {
                            pack_input.push((hash, raw));
                        }
                    }
                }

                if !pack_input.is_empty() {
                    let (packed_locs, seg_stats) =
                        self.chunk_store.put_segment_with_stats(&pack_input)?;
                    total_segments_written =
                        total_segments_written.saturating_add(seg_stats.segments_written as u64);
                    total_uploaded_bytes =
                        total_uploaded_bytes.saturating_add(seg_stats.uploaded_bytes);

                    let mut window_locs: HashMap<[u8; 32], ChunkLoc> =
                        HashMap::with_capacity(packed_locs.len());
                    for ((hash, _), loc) in pack_input.into_iter().zip(packed_locs) {
                        window_locs.insert(hash, loc);
                    }

                    for (c, hash) in window_pack_targets {
                        let loc = *window_locs.get(&hash).ok_or_else(|| {
                            anyhow::anyhow!("missing packed ChunkLoc for dirty chunk {c}")
                        })?;
                        new_manifest.chunks.insert(c, loc);
                        uploaded_chunk_by_hash.entry(hash).or_insert(c);
                    }
                }
                // All raw chunk buffers for this window have been dropped before the next window.
            }

            new_manifest.generation = self.base_manifest.generation.saturating_add(1);
            new_manifest.clean_unmounted = clean_unmounted;
            new_manifest.fence_token = next_fence;
            new_manifest.finalize_version_id();

            let ver = new_manifest.save_manifest(self.chunk_store.object_store().as_ref())?;
            if update_head {
                let head = TieredVolumeManifest::cas_head_persisted(
                    self.chunk_store.object_store().as_ref(),
                    &self.vol_id,
                    ef,
                    &new_manifest,
                    ver.clone(),
                )?;
                self.fence_token = head.fence_token;
            }

            self.base_manifest = Arc::new(new_manifest);
            self.base_manifest_persisted = true;
            self.manifest_gen = self.manifest_gen.wrapping_add(1);
            self.dirty_bitmap.fill(0);
            self.zeroed_bitmap.fill(0);
            self.ram_dirty.clear();
            self.spill_file.set_len(0)?;

            let elapsed_us = t0.elapsed().as_micros() as u64;
            self.stats.cow_commits += 1;
            self.stats.segments_written += total_segments_written;
            self.stats.uploaded_bytes += total_uploaded_bytes;
            self.stats.last_manifest_version = ver.0.clone();
            push_latency(&mut self.stats.h2_cow_commit_latencies_us, elapsed_us);

            Ok(CommitTieredResult {
                manifest_version_id: ver.0,
                dirty_chunks: touched.len(),
                uploaded_bytes: total_uploaded_bytes,
                commit_ms: elapsed_us as f64 / 1000.0,
            })
        }
    }

    enum BoundSlot {
        Flat(BoundVolume),
        Tiered(TieredSlotOverlay),
    }

    struct SlotBacking {
        slot_idx: usize,
        dev_path: String,
        size_bytes: u64,
        block_bytes: usize,
        prefetch_bytes: usize,
        max_dirty_bytes: usize,
        bound: Option<BoundSlot>,
    }

    impl SlotBacking {
        #[cfg(test)]
        fn new(
            size_bytes: u64,
            block_bytes: usize,
            prefetch_bytes: usize,
            max_dirty_bytes: usize,
        ) -> Self {
            Self::new_indexed(0, size_bytes, block_bytes, prefetch_bytes, max_dirty_bytes)
        }

        fn new_indexed(
            slot_idx: usize,
            size_bytes: u64,
            block_bytes: usize,
            prefetch_bytes: usize,
            max_dirty_bytes: usize,
        ) -> Self {
            Self {
                slot_idx,
                dev_path: String::new(),
                size_bytes,
                block_bytes,
                prefetch_bytes,
                max_dirty_bytes,
                bound: None,
            }
        }

        #[cfg(test)]
        fn v1_bound(&self) -> Option<&BoundVolume> {
            match self.bound.as_ref() {
                Some(BoundSlot::Flat(v)) => Some(v),
                _ => None,
            }
        }

        #[cfg(test)]
        fn v1_bound_mut(&mut self) -> Option<&mut BoundVolume> {
            match self.bound.as_mut() {
                Some(BoundSlot::Flat(v)) => Some(v),
                _ => None,
            }
        }

        #[cfg(test)]
        fn tiered_bound(&self) -> Option<&TieredSlotOverlay> {
            match self.bound.as_ref() {
                Some(BoundSlot::Tiered(v)) => Some(v),
                _ => None,
            }
        }

        fn bind(&mut self, image: &Path, vol_store: &Path, vol_id: String) -> Result<String> {
            if self.bound.is_some() {
                bail!("slot {} is already bound; unbind first", self.dev_path);
            }
            let vol = BoundVolume::open(
                self.dev_path.clone(),
                image,
                vol_store,
                vol_id,
                self.size_bytes,
                self.block_bytes,
                self.prefetch_bytes,
                self.max_dirty_bytes,
            )?;
            self.bound = Some(BoundSlot::Flat(vol));
            Ok(self.dev_path.clone())
        }

        fn bind_tiered(
            &mut self,
            tiered_ctx: &UblkTieredContext,
            store_uri: Option<&str>,
            vol_id: String,
            manifest_version_id: Option<String>,
            fence_token: Option<u64>,
            create_if_missing: bool,
        ) -> Result<(String, String)> {
            if self.bound.is_some() {
                bail!("slot {} is already bound; unbind first", self.dev_path);
            }
            validate_identifier("vol_id", &vol_id, false)?;
            let chunk_store = tiered_ctx.resolve_store(store_uri)?;
            let obj_store = chunk_store.object_store();
            let (manifest, resolved_fence) = if let Some(ver_str) = manifest_version_id {
                let ver = VersionId::new(ver_str);
                let mut m = TieredVolumeManifest::load_manifest(obj_store.as_ref(), &ver)?;
                let head_fence = match TieredVolumeManifest::load_head(obj_store.as_ref(), &vol_id)
                {
                    Ok((h, _)) => h.fence_token,
                    Err(KelsonError::NotFound(_)) => FenceToken(0),
                    Err(e) => return Err(e.into()),
                };
                let f = fence_token.map(FenceToken).unwrap_or(head_fence);
                if m.volume_id != vol_id {
                    // Adopt foreign/template manifest cleanly under target `vol_id` so subsequent
                    // commits always publish manifests aligned with `h/{vol_id}`.
                    m.volume_id = vol_id.clone();
                    if head_fence.0 == 0 {
                        m.generation = 0;
                        m.fence_token = f.max(FenceToken(1));
                    } else {
                        m.fence_token = m.fence_token.max(f);
                    }
                    m.finalize_version_id();
                    m.save_manifest(obj_store.as_ref())?;
                }
                (m, f)
            } else {
                match TieredVolumeManifest::load_head(obj_store.as_ref(), &vol_id) {
                    Ok((head, _)) => {
                        let m = TieredVolumeManifest::load_manifest(
                            obj_store.as_ref(),
                            &head.manifest_version,
                        )?;
                        let f = fence_token.map(FenceToken).unwrap_or(head.fence_token);
                        (m, f)
                    }
                    Err(KelsonError::NotFound(_)) if create_if_missing => {
                        let m = TieredVolumeManifest::empty(&vol_id, self.size_bytes);
                        m.save_manifest(obj_store.as_ref())?;
                        let f = fence_token.map(FenceToken).unwrap_or(FenceToken(0));
                        (m, f)
                    }
                    Err(e) => return Err(e.into()),
                }
            };
            let ver_str = manifest.version_id.0.clone();
            let spill_path = tiered_ctx.slot_spill_path(self.slot_idx);
            let mut overlay = TieredSlotOverlay::open(
                self.dev_path.clone(),
                vol_id,
                tiered_ctx.next_gen(),
                self.size_bytes,
                self.max_dirty_bytes,
                Arc::new(manifest),
                chunk_store,
                resolved_fence,
                spill_path,
            )?;
            overlay.base_manifest_persisted = true;
            self.bound = Some(BoundSlot::Tiered(overlay));
            Ok((self.dev_path.clone(), ver_str))
        }

        fn stats(&self) -> Result<UblkStats> {
            match self.bound.as_ref() {
                Some(BoundSlot::Flat(vol)) => Ok(vol.stats.clone()),
                Some(BoundSlot::Tiered(_)) => {
                    bail!(
                        "slot {} is bound in tiered mode; use stats_tiered RPC",
                        self.dev_path
                    )
                }
                None => bail!("slot {} is not bound", self.dev_path),
            }
        }

        fn stats_tiered(&self) -> Result<TieredSlotStats> {
            match self.bound.as_ref() {
                Some(BoundSlot::Tiered(ov)) => Ok(ov.snapshot_stats()),
                Some(BoundSlot::Flat(_)) => {
                    bail!("slot {} is bound in v1 mode; use stats RPC", self.dev_path)
                }
                None => bail!("slot {} is not bound", self.dev_path),
            }
        }

        fn flush(&mut self) -> Result<(Option<UblkStats>, Option<TieredSlotStats>)> {
            match self.bound.as_mut() {
                Some(BoundSlot::Flat(vol)) => {
                    if !vol.dirty_pages.is_empty() {
                        let rc = vol.handle_flush();
                        if rc != 0 {
                            bail!(
                                "flush failed (errno {}): {}",
                                -rc,
                                vol.stats.last_error.as_deref().unwrap_or_default()
                            );
                        }
                    }
                    Ok((Some(vol.stats.clone()), None))
                }
                Some(BoundSlot::Tiered(ov)) => {
                    if !ov.ram_dirty.is_empty() {
                        let rc = ov.handle_flush();
                        if rc != 0 {
                            bail!(
                                "tiered flush failed (errno {}): {}",
                                -rc,
                                ov.stats.last_error.as_deref().unwrap_or_default()
                            );
                        }
                    }
                    Ok((None, Some(ov.snapshot_stats())))
                }
                None => bail!("slot {} is not bound", self.dev_path),
            }
        }

        fn commit_cow(&mut self) -> Result<(UblkStats, f64)> {
            match self.bound.as_mut() {
                Some(BoundSlot::Flat(vol)) => {
                    let h2_ms = vol.commit_cow()?;
                    Ok((vol.stats.clone(), h2_ms))
                }
                Some(BoundSlot::Tiered(_)) => {
                    bail!(
                        "slot {} is bound in tiered mode; use commit_tiered RPC",
                        self.dev_path
                    )
                }
                None => bail!("slot {} is not bound", self.dev_path),
            }
        }

        fn commit_tiered(
            &mut self,
            update_head: bool,
            expected_fence: Option<u64>,
            clean_unmounted: bool,
        ) -> Result<CommitTieredResult> {
            match self.bound.as_mut() {
                Some(BoundSlot::Tiered(ov)) => {
                    ov.commit_tiered(update_head, expected_fence, clean_unmounted)
                }
                Some(BoundSlot::Flat(_)) => {
                    bail!(
                        "slot {} is bound in flat mode; use commit_cow RPC",
                        self.dev_path
                    )
                }
                None => bail!("slot {} is not bound", self.dev_path),
            }
        }

        fn unbind(&mut self, flush_dirty: bool) -> Result<(Option<UblkStats>, Option<String>)> {
            let Some(bound) = self.bound.take() else {
                return Ok((None, None));
            };
            let dev_path = self.dev_path.clone();
            match bound {
                BoundSlot::Flat(mut vol) => {
                    if flush_dirty && !vol.dirty_pages.is_empty() {
                        let rc = vol.handle_flush();
                        if rc != 0 {
                            bail!(
                                "unbind flush_dirty failed (errno {}): {}",
                                -rc,
                                vol.stats.last_error.unwrap_or_default()
                            );
                        }
                    }
                    Ok((Some(vol.stats), Some(dev_path)))
                }
                BoundSlot::Tiered(mut ov) => {
                    if flush_dirty && !ov.ram_dirty.is_empty() {
                        let rc = ov.handle_flush();
                        if rc != 0 {
                            bail!(
                                "unbind tiered flush_dirty failed (errno {}): {}",
                                -rc,
                                ov.stats.last_error.unwrap_or_default()
                            );
                        }
                    }
                    let _ = ov.spill_file.set_len(0);
                    let _ = fs::remove_file(&ov.spill_path);
                    Ok((None, Some(dev_path)))
                }
            }
        }

        fn unbind_tiered(
            &mut self,
            flush_dirty: bool,
        ) -> Result<(Option<TieredSlotStats>, Option<String>)> {
            let Some(bound) = self.bound.take() else {
                return Ok((None, None));
            };
            let dev_path = self.dev_path.clone();
            match bound {
                BoundSlot::Tiered(mut ov) => {
                    if flush_dirty && !ov.ram_dirty.is_empty() {
                        let rc = ov.handle_flush();
                        if rc != 0 {
                            bail!(
                                "unbind_tiered flush_dirty failed (errno {}): {}",
                                -rc,
                                ov.stats.last_error.unwrap_or_default()
                            );
                        }
                    }
                    let final_stats = ov.snapshot_stats();
                    let _ = ov.spill_file.set_len(0);
                    let _ = fs::remove_file(&ov.spill_path);
                    Ok((Some(final_stats), Some(dev_path)))
                }
                BoundSlot::Flat(vol) => {
                    self.bound = Some(BoundSlot::Flat(vol));
                    bail!("slot {} is bound in v1 mode; use unbind RPC", self.dev_path);
                }
            }
        }

        fn status_summary(&self) -> SlotStatusSummary {
            match self.bound.as_ref() {
                None => SlotStatusSummary {
                    slot: self.slot_idx,
                    dev_path: self.dev_path.clone(),
                    size_bytes: self.size_bytes,
                    mode: "unbound".to_string(),
                    vol_id: None,
                    manifest_version_id: None,
                },
                Some(BoundSlot::Flat(vol)) => SlotStatusSummary {
                    slot: self.slot_idx,
                    dev_path: self.dev_path.clone(),
                    size_bytes: self.size_bytes,
                    mode: "flat".to_string(),
                    vol_id: Some(vol.vol_id.clone()),
                    manifest_version_id: (!vol.stats.last_manifest_version.is_empty())
                        .then(|| vol.stats.last_manifest_version.clone()),
                },
                Some(BoundSlot::Tiered(ov)) => SlotStatusSummary {
                    slot: self.slot_idx,
                    dev_path: self.dev_path.clone(),
                    size_bytes: self.size_bytes,
                    mode: "tiered".to_string(),
                    vol_id: Some(ov.vol_id.clone()),
                    manifest_version_id: Some(ov.base_manifest.version_id.0.clone()),
                },
            }
        }
    }

    fn dispatch_io(
        vol: &mut BoundVolume,
        op_flags: u32,
        start_sector: u64,
        nr_sectors: u32,
        io_buf: &mut [u8],
    ) -> i32 {
        let op = op_flags & 0xff;
        // Linux blk-mq sets `start_sector = (sector_t)-1` (`u64::MAX`) and `nr_sectors = 0`
        // on empty flush barriers, so dispatch FLUSH before computing byte offsets.
        if op == libublk::sys::UBLK_IO_OP_FLUSH {
            return vol.handle_flush();
        }
        let is_fua = (op_flags & libublk::sys::UBLK_IO_F_FUA) != 0;
        let Some(off_u64) = start_sector.checked_mul(512) else {
            return -libc::EINVAL;
        };
        let Some(bytes_u64) = (nr_sectors as u64).checked_mul(512) else {
            return -libc::EINVAL;
        };
        let (Ok(off), Ok(bytes)) = (usize::try_from(off_u64), usize::try_from(bytes_u64)) else {
            return -libc::EINVAL;
        };
        match op {
            libublk::sys::UBLK_IO_OP_READ => vol.read(off, bytes, io_buf),
            libublk::sys::UBLK_IO_OP_WRITE => {
                let written = vol.write(off, bytes, io_buf);
                if written >= 0 && is_fua {
                    let flush_rc = vol.handle_flush();
                    if flush_rc != 0 {
                        return flush_rc;
                    }
                }
                written
            }
            libublk::sys::UBLK_IO_OP_DISCARD => {
                let rc = vol.zero_range(off, bytes, true);
                if rc >= 0 && is_fua {
                    let flush_rc = vol.handle_flush();
                    if flush_rc != 0 {
                        return flush_rc;
                    }
                }
                rc
            }
            libublk::sys::UBLK_IO_OP_WRITE_ZEROES => {
                let rc = vol.zero_range(off, bytes, false);
                if rc >= 0 && is_fua {
                    let flush_rc = vol.handle_flush();
                    if flush_rc != 0 {
                        return flush_rc;
                    }
                }
                rc
            }
            _ => -libc::EINVAL,
        }
    }

    async fn fetch_missing_chunks(
        chunk_store: &Arc<TieredChunkStore>,
        missing: &[(u32, ChunkLoc)],
        fetcher: &AsyncChunkFetcher,
        waker: Option<&Arc<EventFdWaker>>,
    ) -> std::result::Result<HashMap<u32, Arc<[u8; CHUNK_SIZE]>>, String> {
        let mut receivers = Vec::with_capacity(missing.len());
        for &(c, loc) in missing {
            let rx = fetcher.fetch_async(Arc::clone(chunk_store), loc, waker.cloned());
            receivers.push((c, rx));
        }
        let mut fetched = HashMap::with_capacity(missing.len());
        for (c, rx) in receivers {
            let arc = rx
                .await
                .map_err(|_| "async chunk fetcher dropped reply".to_string())??;
            fetched.insert(c, arc);
        }
        Ok(fetched)
    }

    async fn handle_io_tiered_read(
        off: u64,
        bytes: usize,
        io_buf: &mut [u8],
        slot: &Arc<Mutex<SlotBacking>>,
        fetcher: &AsyncChunkFetcher,
        waker: Option<&Arc<EventFdWaker>>,
    ) -> i32 {
        let Ok(bytes_i32) = i32::try_from(bytes) else {
            return -libc::EINVAL;
        };
        if bytes > io_buf.len() {
            return -libc::EINVAL;
        }
        if bytes == 0 {
            return 0;
        }
        let Some(end) = off.checked_add(bytes as u64) else {
            return -libc::EINVAL;
        };

        let first_c = (off / CHUNK_SIZE as u64) as u32;
        let last_c = ((end - 1) / CHUNK_SIZE as u64) as u32;
        let mut expected_bind_gen: Option<u64> = None;
        let mut total_remote_misses: u64 = 0;

        for _attempt in 0..MAX_MANIFEST_GEN_RETRIES {
            // Phase 1 (under short lock): fulfill all RAM/zero/spill/NVMe hits inline;
            // collect only remote Tier-3 misses.
            let (bind_gen, manifest_gen, chunk_store, missing_locs, missing_slices) = {
                let mut guard = match slot.lock() {
                    Ok(g) => g,
                    Err(_) => return -libc::EIO,
                };
                let Some(BoundSlot::Tiered(ov)) = guard.bound.as_mut() else {
                    return -libc::EIO;
                };
                if let Some(prev) = expected_bind_gen {
                    if ov.bind_gen != prev {
                        return -libc::EIO;
                    }
                } else {
                    expected_bind_gen = Some(ov.bind_gen);
                }
                if end > ov.size_bytes {
                    return -libc::EINVAL;
                }
                let bind_gen = ov.bind_gen;
                let manifest_gen = ov.manifest_gen;
                let chunk_store = Arc::clone(&ov.chunk_store);
                let mut missing_locs: Vec<(u32, ChunkLoc)> = Vec::new();
                let mut missing_slices: Vec<(u32, usize, usize, usize)> = Vec::new();

                for c in first_c..=last_c {
                    let chunk_start = (c as u64) * (CHUNK_SIZE as u64);
                    let inter_start = off.max(chunk_start);
                    let inter_end = end.min(chunk_start + CHUNK_SIZE as u64);
                    let dst_off = (inter_start - off) as usize;
                    let src_off = (inter_start - chunk_start) as usize;
                    let len = (inter_end - inter_start) as usize;

                    if let Some(dirty_buf) = ov.ram_dirty.get(&c) {
                        io_buf[dst_off..dst_off + len]
                            .copy_from_slice(&dirty_buf[src_off..src_off + len]);
                    } else if bit_get(&ov.zeroed_bitmap, c) {
                        io_buf[dst_off..dst_off + len].fill(0);
                    } else if bit_get(&ov.dirty_bitmap, c) {
                        if let Err(e) = ov
                            .spill_file
                            .read_exact_at(&mut io_buf[dst_off..dst_off + len], inter_start)
                        {
                            ov.stats.last_error = Some(format!("tiered spill pread failed: {e}"));
                            return -libc::EIO;
                        }
                    } else if let Some(&loc) = ov.base_manifest.chunks.get(&c) {
                        if let Some(arc) = chunk_store.try_get_local(&loc) {
                            io_buf[dst_off..dst_off + len]
                                .copy_from_slice(&arc[src_off..src_off + len]);
                        } else {
                            missing_locs.push((c, loc));
                            missing_slices.push((c, dst_off, src_off, len));
                        }
                    } else {
                        io_buf[dst_off..dst_off + len].fill(0);
                    }
                }

                if missing_locs.is_empty() {
                    ov.stats.reads += 1;
                    ov.stats.bytes_read += bytes as u64;
                    ov.stats.remote_read_misses += total_remote_misses;
                    return bytes_i32;
                }
                (
                    bind_gen,
                    manifest_gen,
                    chunk_store,
                    missing_locs,
                    missing_slices,
                )
            };

            // Phase 2 (NO lock held): await remote singleflight fetches concurrently so other
            // io_uring tags keep making progress!
            let fetched =
                match fetch_missing_chunks(&chunk_store, &missing_locs, fetcher, waker).await {
                    Ok(m) => m,
                    Err(err) => {
                        if let Ok(mut guard) = slot.lock()
                            && let Some(BoundSlot::Tiered(ov)) = guard.bound.as_mut()
                            && ov.bind_gen == bind_gen
                        {
                            ov.stats.last_error =
                                Some(format!("tiered remote chunk fetch failed: {err}"));
                        }
                        return -libc::EIO;
                    }
                };
            total_remote_misses += missing_locs.len() as u64;

            // Phase 3 (re-acquire short lock): verify slot identity & manifest_gen, then re-check
            // overlay precedence in case a concurrent write/discard mutated a chunk while awaiting.
            let mut guard = match slot.lock() {
                Ok(g) => g,
                Err(_) => return -libc::EIO,
            };
            let Some(BoundSlot::Tiered(ov)) = guard.bound.as_mut() else {
                return -libc::EIO;
            };
            if ov.bind_gen != bind_gen {
                return -libc::EIO;
            }
            if ov.manifest_gen != manifest_gen {
                // Concurrent `commit_tiered` swapped `base_manifest` and cleared dirty bitmaps
                // while we awaited remote I/O — retry cleanly from Phase 1 against the new manifest.
                drop(guard);
                continue;
            }
            for (c, dst_off, src_off, len) in missing_slices {
                let chunk_start = (c as u64) * (CHUNK_SIZE as u64);
                let inter_start = chunk_start + src_off as u64;
                if let Some(dirty_buf) = ov.ram_dirty.get(&c) {
                    io_buf[dst_off..dst_off + len]
                        .copy_from_slice(&dirty_buf[src_off..src_off + len]);
                } else if bit_get(&ov.zeroed_bitmap, c) {
                    io_buf[dst_off..dst_off + len].fill(0);
                } else if bit_get(&ov.dirty_bitmap, c) {
                    if let Err(e) = ov
                        .spill_file
                        .read_exact_at(&mut io_buf[dst_off..dst_off + len], inter_start)
                    {
                        ov.stats.last_error =
                            Some(format!("tiered post-await spill pread failed: {e}"));
                        return -libc::EIO;
                    }
                } else if let Some(arc) = fetched.get(&c) {
                    io_buf[dst_off..dst_off + len].copy_from_slice(&arc[src_off..src_off + len]);
                } else {
                    return -libc::EIO;
                }
            }
            ov.stats.reads += 1;
            ov.stats.bytes_read += bytes as u64;
            ov.stats.remote_read_misses += total_remote_misses;
            return bytes_i32;
        }

        if let Ok(mut guard) = slot.lock()
            && let Some(BoundSlot::Tiered(ov)) = guard.bound.as_mut()
            && expected_bind_gen == Some(ov.bind_gen)
        {
            ov.stats.last_error =
                Some("tiered read exceeded manifest_gen retry budget during commits".into());
        }
        -libc::EIO
    }

    async fn handle_io_tiered_write(
        off: u64,
        bytes: usize,
        src: &[u8],
        is_fua: bool,
        slot: &Arc<Mutex<SlotBacking>>,
        fetcher: &AsyncChunkFetcher,
        waker: Option<&Arc<EventFdWaker>>,
    ) -> i32 {
        let Ok(bytes_i32) = i32::try_from(bytes) else {
            return -libc::EINVAL;
        };
        if bytes > src.len() {
            return -libc::EINVAL;
        }
        if bytes == 0 {
            return 0;
        }
        let Some(end) = off.checked_add(bytes as u64) else {
            return -libc::EINVAL;
        };

        let first_c = (off / CHUNK_SIZE as u64) as u32;
        let last_c = ((end - 1) / CHUNK_SIZE as u64) as u32;
        let mut expected_bind_gen: Option<u64> = None;
        let mut total_remote_misses: u64 = 0;

        for _attempt in 0..MAX_MANIFEST_GEN_RETRIES {
            // Phase 1: check if any partial-chunk RMW needs an async remote fetch.
            let (bind_gen, manifest_gen, chunk_store, mut rmw_bases, missing_locs) = {
                let guard = match slot.lock() {
                    Ok(g) => g,
                    Err(_) => return -libc::EIO,
                };
                let Some(BoundSlot::Tiered(ov)) = guard.bound.as_ref() else {
                    return -libc::EIO;
                };
                if let Some(prev) = expected_bind_gen {
                    if ov.bind_gen != prev {
                        return -libc::EIO;
                    }
                } else {
                    expected_bind_gen = Some(ov.bind_gen);
                }
                if end > ov.size_bytes {
                    return -libc::EINVAL;
                }
                let mut rmw_bases: HashMap<u32, Arc<[u8; CHUNK_SIZE]>> = HashMap::new();
                let mut missing_locs: Vec<(u32, ChunkLoc)> = Vec::new();
                for c in first_c..=last_c {
                    let chunk_start = (c as u64) * (CHUNK_SIZE as u64);
                    let inter_start = off.max(chunk_start);
                    let inter_end = end.min(chunk_start + CHUNK_SIZE as u64);
                    let is_full_chunk = inter_start == chunk_start
                        && (inter_end - inter_start) == CHUNK_SIZE as u64;
                    if is_full_chunk
                        || ov.ram_dirty.contains_key(&c)
                        || bit_get(&ov.zeroed_bitmap, c)
                        || bit_get(&ov.dirty_bitmap, c)
                    {
                        continue;
                    }
                    if let Some(&loc) = ov.base_manifest.chunks.get(&c) {
                        if let Some(arc) = ov.chunk_store.try_get_local(&loc) {
                            rmw_bases.insert(c, arc);
                        } else {
                            missing_locs.push((c, loc));
                        }
                    }
                }
                (
                    ov.bind_gen,
                    ov.manifest_gen,
                    Arc::clone(&ov.chunk_store),
                    rmw_bases,
                    missing_locs,
                )
            };

            if !missing_locs.is_empty() {
                match fetch_missing_chunks(&chunk_store, &missing_locs, fetcher, waker).await {
                    Ok(fetched) => {
                        rmw_bases.extend(fetched);
                        total_remote_misses += missing_locs.len() as u64;
                    }
                    Err(err) => {
                        if let Ok(mut guard) = slot.lock()
                            && let Some(BoundSlot::Tiered(ov)) = guard.bound.as_mut()
                            && ov.bind_gen == bind_gen
                        {
                            ov.stats.last_error =
                                Some(format!("tiered write RMW fetch failed: {err}"));
                        }
                        return -libc::EIO;
                    }
                }
            }

            let mut guard = match slot.lock() {
                Ok(g) => g,
                Err(_) => return -libc::EIO,
            };
            let Some(BoundSlot::Tiered(ov)) = guard.bound.as_mut() else {
                return -libc::EIO;
            };
            if ov.bind_gen != bind_gen {
                return -libc::EIO;
            }
            if ov.manifest_gen != manifest_gen {
                // Concurrent `commit_tiered` advanced `base_manifest` and cleared dirty bitmaps —
                // retry cleanly from Phase 1 so we never apply stale `rmw_bases` over committed data.
                drop(guard);
                continue;
            }

            // Stage all new `ram_dirty` entries before mutating so spill read errors leave overlay untouched.
            let mut staged: Vec<(u32, Box<[u8; CHUNK_SIZE]>)> = Vec::new();
            for c in first_c..=last_c {
                if ov.ram_dirty.contains_key(&c) {
                    continue;
                }
                let chunk_start = (c as u64) * (CHUNK_SIZE as u64);
                let inter_start = off.max(chunk_start);
                let inter_end = end.min(chunk_start + CHUNK_SIZE as u64);
                let is_full_chunk =
                    inter_start == chunk_start && (inter_end - inter_start) == CHUNK_SIZE as u64;

                let mut buf = Box::new([0u8; CHUNK_SIZE]);
                if !is_full_chunk {
                    if bit_get(&ov.zeroed_bitmap, c) {
                        // Already all zeroes.
                    } else if bit_get(&ov.dirty_bitmap, c) {
                        if let Err(e) = ov.spill_file.read_exact_at(buf.as_mut_slice(), chunk_start)
                        {
                            ov.stats.last_error =
                                Some(format!("tiered write spill RMW failed: {e}"));
                            return -libc::EIO;
                        }
                    } else if let Some(base_arc) = rmw_bases.get(&c) {
                        buf.copy_from_slice(base_arc.as_slice());
                    } else if let Some(&loc) = ov.base_manifest.chunks.get(&c) {
                        if let Some(arc) = ov.chunk_store.try_get_local(&loc) {
                            buf.copy_from_slice(arc.as_slice());
                        } else {
                            ov.stats.last_error =
                                Some("tiered RMW base chunk vanished mid-write".into());
                            return -libc::EIO;
                        }
                    }
                }
                staged.push((c, buf));
            }

            for (c, buf) in staged {
                ov.ram_dirty.insert(c, buf);
            }
            for c in first_c..=last_c {
                let chunk_start = (c as u64) * (CHUNK_SIZE as u64);
                let inter_start = off.max(chunk_start);
                let inter_end = end.min(chunk_start + CHUNK_SIZE as u64);
                let dst_off = (inter_start - chunk_start) as usize;
                let src_off = (inter_start - off) as usize;
                let len = (inter_end - inter_start) as usize;
                if let Some(entry) = ov.ram_dirty.get_mut(&c) {
                    entry[dst_off..dst_off + len].copy_from_slice(&src[src_off..src_off + len]);
                }
                bit_clear(&mut ov.zeroed_bitmap, c);
                bit_set(&mut ov.dirty_bitmap, c);
            }

            ov.stats.writes += 1;
            ov.stats.bytes_written += bytes as u64;
            ov.stats.remote_read_misses += total_remote_misses;

            if is_fua {
                let rc = ov.handle_flush();
                if rc != 0 {
                    return rc;
                }
            } else {
                let rc = ov.maybe_auto_flush();
                if rc != 0 {
                    return rc;
                }
            }
            return bytes_i32;
        }

        if let Ok(mut guard) = slot.lock()
            && let Some(BoundSlot::Tiered(ov)) = guard.bound.as_mut()
            && expected_bind_gen == Some(ov.bind_gen)
        {
            ov.stats.last_error =
                Some("tiered write exceeded manifest_gen retry budget during commits".into());
        }
        -libc::EIO
    }

    async fn handle_io_tiered_zero_range(
        off: u64,
        bytes: usize,
        is_discard: bool,
        is_fua: bool,
        slot: &Arc<Mutex<SlotBacking>>,
        fetcher: &AsyncChunkFetcher,
        waker: Option<&Arc<EventFdWaker>>,
    ) -> i32 {
        let Ok(bytes_i32) = i32::try_from(bytes) else {
            return -libc::EINVAL;
        };
        if bytes == 0 {
            return 0;
        }
        let Some(end) = off.checked_add(bytes as u64) else {
            return -libc::EINVAL;
        };

        let first_c = (off / CHUNK_SIZE as u64) as u32;
        let last_c = ((end - 1) / CHUNK_SIZE as u64) as u32;

        // Identify at most 2 partial edge chunks (head/tail) vs aligned full 64 KiB middle chunks.
        let mut partial_edges: Vec<(u32, usize, usize)> = Vec::new();
        let first_start = (first_c as u64) * (CHUNK_SIZE as u64);
        let first_end = first_start + CHUNK_SIZE as u64;
        let first_full = off == first_start && end >= first_end;
        if !first_full {
            let s_off = (off - first_start) as usize;
            let s_end = (end.min(first_end) - first_start) as usize;
            partial_edges.push((first_c, s_off, s_end - s_off));
        }

        if last_c != first_c {
            let last_start = (last_c as u64) * (CHUNK_SIZE as u64);
            let last_end = last_start + CHUNK_SIZE as u64;
            let last_full = off <= last_start && end == last_end;
            if !last_full {
                let s_end = (end - last_start) as usize;
                partial_edges.push((last_c, 0, s_end));
            }
        }

        let aligned_start_c = if first_full { first_c } else { first_c + 1 };
        let aligned_end_c = if last_c == first_c {
            if first_full { first_c + 1 } else { first_c }
        } else {
            let last_start = (last_c as u64) * (CHUNK_SIZE as u64);
            let last_end = last_start + CHUNK_SIZE as u64;
            if end == last_end { last_c + 1 } else { last_c }
        };

        let mut expected_bind_gen: Option<u64> = None;
        let mut total_remote_misses: u64 = 0;

        for _attempt in 0..MAX_MANIFEST_GEN_RETRIES {
            // Phase 1: check if either partial edge requires an async remote RMW fetch.
            let (bind_gen, manifest_gen, chunk_store, mut rmw_bases, missing_locs) = {
                let guard = match slot.lock() {
                    Ok(g) => g,
                    Err(_) => return -libc::EIO,
                };
                let Some(BoundSlot::Tiered(ov)) = guard.bound.as_ref() else {
                    return -libc::EIO;
                };
                if let Some(prev) = expected_bind_gen {
                    if ov.bind_gen != prev {
                        return -libc::EIO;
                    }
                } else {
                    expected_bind_gen = Some(ov.bind_gen);
                }
                if end > ov.size_bytes {
                    return -libc::EINVAL;
                }
                let mut rmw_bases: HashMap<u32, Arc<[u8; CHUNK_SIZE]>> = HashMap::new();
                let mut missing_locs: Vec<(u32, ChunkLoc)> = Vec::new();
                for &(c, _, _) in &partial_edges {
                    if ov.ram_dirty.contains_key(&c)
                        || bit_get(&ov.zeroed_bitmap, c)
                        || bit_get(&ov.dirty_bitmap, c)
                    {
                        continue;
                    }
                    if let Some(&loc) = ov.base_manifest.chunks.get(&c) {
                        if let Some(arc) = ov.chunk_store.try_get_local(&loc) {
                            rmw_bases.insert(c, arc);
                        } else {
                            missing_locs.push((c, loc));
                        }
                    }
                }
                (
                    ov.bind_gen,
                    ov.manifest_gen,
                    Arc::clone(&ov.chunk_store),
                    rmw_bases,
                    missing_locs,
                )
            };

            if !missing_locs.is_empty() {
                match fetch_missing_chunks(&chunk_store, &missing_locs, fetcher, waker).await {
                    Ok(fetched) => {
                        rmw_bases.extend(fetched);
                        total_remote_misses += missing_locs.len() as u64;
                    }
                    Err(err) => {
                        if let Ok(mut guard) = slot.lock()
                            && let Some(BoundSlot::Tiered(ov)) = guard.bound.as_mut()
                            && ov.bind_gen == bind_gen
                        {
                            ov.stats.last_error =
                                Some(format!("tiered discard RMW fetch failed: {err}"));
                        }
                        return -libc::EIO;
                    }
                }
            }

            let mut guard = match slot.lock() {
                Ok(g) => g,
                Err(_) => return -libc::EIO,
            };
            let Some(BoundSlot::Tiered(ov)) = guard.bound.as_mut() else {
                return -libc::EIO;
            };
            if ov.bind_gen != bind_gen {
                return -libc::EIO;
            }
            if ov.manifest_gen != manifest_gen {
                // Concurrent `commit_tiered` advanced `base_manifest` and cleared dirty bitmaps —
                // retry cleanly from Phase 1 so partial-edge zeroing preserves committed data.
                drop(guard);
                continue;
            }

            // 1. Stage partial edges before mutating.
            let mut staged: Vec<(u32, Box<[u8; CHUNK_SIZE]>)> = Vec::new();
            for &(c, _, _) in &partial_edges {
                if ov.ram_dirty.contains_key(&c) || bit_get(&ov.zeroed_bitmap, c) {
                    continue;
                }
                if !bit_get(&ov.dirty_bitmap, c) && !ov.base_manifest.chunks.contains_key(&c) {
                    // Already logically all zeroes.
                    continue;
                }
                let chunk_start = (c as u64) * (CHUNK_SIZE as u64);
                let mut buf = Box::new([0u8; CHUNK_SIZE]);
                if bit_get(&ov.dirty_bitmap, c) {
                    if let Err(e) = ov.spill_file.read_exact_at(buf.as_mut_slice(), chunk_start) {
                        ov.stats.last_error = Some(format!("tiered discard spill RMW failed: {e}"));
                        return -libc::EIO;
                    }
                } else if let Some(arc) = rmw_bases.get(&c) {
                    buf.copy_from_slice(arc.as_slice());
                } else if let Some(&loc) = ov.base_manifest.chunks.get(&c) {
                    if let Some(arc) = ov.chunk_store.try_get_local(&loc) {
                        buf.copy_from_slice(arc.as_slice());
                    } else {
                        ov.stats.last_error = Some("tiered discard RMW base chunk vanished".into());
                        return -libc::EIO;
                    }
                }
                staged.push((c, buf));
            }

            for (c, buf) in staged {
                ov.ram_dirty.insert(c, buf);
            }
            for &(c, s_off, s_len) in &partial_edges {
                if let Some(entry) = ov.ram_dirty.get_mut(&c) {
                    entry[s_off..s_off + s_len].fill(0);
                    bit_clear(&mut ov.zeroed_bitmap, c);
                    bit_set(&mut ov.dirty_bitmap, c);
                }
            }

            // 2. Full 64 KiB aligned spans: drop from ram_dirty, set zeroed_bitmap, punch hole in spill_file!
            if aligned_start_c < aligned_end_c {
                for c in aligned_start_c..aligned_end_c {
                    ov.ram_dirty.remove(&c);
                    bit_clear(&mut ov.dirty_bitmap, c);
                    bit_set(&mut ov.zeroed_bitmap, c);
                }
                let punch_off = (aligned_start_c as u64) * (CHUNK_SIZE as u64);
                let punch_len = ((aligned_end_c - aligned_start_c) as u64) * (CHUNK_SIZE as u64);
                punch_hole_spill_file(&ov.spill_file, punch_off, punch_len);
            }

            if is_discard {
                ov.stats.discards += 1;
                ov.stats.bytes_discarded += bytes as u64;
            } else {
                ov.stats.write_zeroes += 1;
                ov.stats.bytes_written += bytes as u64;
            }
            ov.stats.remote_read_misses += total_remote_misses;

            if is_fua {
                let rc = ov.handle_flush();
                if rc != 0 {
                    return rc;
                }
            } else {
                let rc = ov.maybe_auto_flush();
                if rc != 0 {
                    return rc;
                }
            }
            return bytes_i32;
        }

        if let Ok(mut guard) = slot.lock()
            && let Some(BoundSlot::Tiered(ov)) = guard.bound.as_mut()
            && expected_bind_gen == Some(ov.bind_gen)
        {
            ov.stats.last_error =
                Some("tiered zero_range exceeded manifest_gen retry budget during commits".into());
        }
        -libc::EIO
    }

    async fn handle_io_async(
        op_flags: u32,
        start_sector: u64,
        nr_sectors: u32,
        io_buf: &mut [u8],
        slot: &Arc<Mutex<SlotBacking>>,
        fetcher: &AsyncChunkFetcher,
        waker: Option<&Arc<EventFdWaker>>,
    ) -> i32 {
        let op = op_flags & 0xff;
        // Fast check & inline execution for flat slots and tiered FLUSH barriers.
        {
            let mut guard = match slot.lock() {
                Ok(g) => g,
                Err(_) => return -libc::EIO,
            };
            match guard.bound.as_mut() {
                None => return -libc::EIO,
                Some(BoundSlot::Flat(vol)) => {
                    return dispatch_io(vol, op_flags, start_sector, nr_sectors, io_buf);
                }
                Some(BoundSlot::Tiered(ov)) => {
                    if op == libublk::sys::UBLK_IO_OP_FLUSH {
                        return ov.handle_flush();
                    }
                }
            }
        }

        let is_fua = (op_flags & libublk::sys::UBLK_IO_F_FUA) != 0;
        let Some(off) = start_sector.checked_mul(512) else {
            return -libc::EINVAL;
        };
        let Some(bytes_u64) = (nr_sectors as u64).checked_mul(512) else {
            return -libc::EINVAL;
        };
        let Ok(bytes) = usize::try_from(bytes_u64) else {
            return -libc::EINVAL;
        };

        match op {
            libublk::sys::UBLK_IO_OP_READ => {
                handle_io_tiered_read(off, bytes, io_buf, slot, fetcher, waker).await
            }
            libublk::sys::UBLK_IO_OP_WRITE => {
                handle_io_tiered_write(off, bytes, io_buf, is_fua, slot, fetcher, waker).await
            }
            libublk::sys::UBLK_IO_OP_DISCARD => {
                handle_io_tiered_zero_range(off, bytes, true, is_fua, slot, fetcher, waker).await
            }
            libublk::sys::UBLK_IO_OP_WRITE_ZEROES => {
                handle_io_tiered_zero_range(off, bytes, false, is_fua, slot, fetcher, waker).await
            }
            _ => -libc::EINVAL,
        }
    }

    async fn io_task(
        q: &UblkQueue,
        tag: u16,
        slot: Arc<Mutex<SlotBacking>>,
        fetcher: Arc<AsyncChunkFetcher>,
        waker: Arc<EventFdWaker>,
    ) -> std::result::Result<(), UblkError> {
        let buf_size = q.dev().dev_info().max_io_buf_bytes as usize;
        let mut buffer = IoBuf::<u8>::new(buf_size);

        q.submit_io_prep_cmd(tag, BufDesc::Slice(buffer.as_slice()))
            .await?;

        loop {
            let iod = q.get_iod(tag);
            let res = handle_io_async(
                iod.op_flags,
                iod.start_sector,
                iod.nr_sectors,
                buffer.as_mut_slice(),
                &slot,
                &fetcher,
                Some(&waker),
            )
            .await;
            q.submit_io_commit_cmd(tag, BufDesc::Slice(buffer.as_slice()), res)
                .await?;
        }
    }

    #[derive(Debug, Deserialize)]
    #[serde(tag = "op", rename_all = "snake_case")]
    enum ControlRequest {
        List,
        Status,
        Bind {
            slot: usize,
            image: PathBuf,
            vol_store: PathBuf,
            vol_id: String,
        },
        BindTiered {
            slot: usize,
            #[serde(default)]
            store_uri: Option<String>,
            vol_id: String,
            #[serde(default)]
            manifest_version_id: Option<String>,
            #[serde(default)]
            fence_token: Option<u64>,
            #[serde(default)]
            create_if_missing: bool,
        },
        Stats {
            slot: usize,
        },
        StatsTiered {
            #[serde(default)]
            slot: Option<usize>,
        },
        Flush {
            slot: usize,
        },
        CommitCow {
            slot: usize,
        },
        CommitTiered {
            slot: usize,
            #[serde(default = "default_true")]
            update_head: bool,
            #[serde(default)]
            expected_fence: Option<u64>,
            #[serde(default = "default_true")]
            clean_unmounted: bool,
        },
        Unbind {
            slot: usize,
            #[serde(default)]
            flush_dirty: bool,
        },
        UnbindTiered {
            slot: usize,
            #[serde(default)]
            flush_dirty: bool,
        },
        Shutdown,
    }

    #[derive(Debug, Default, Serialize)]
    struct ControlOkPayload {
        #[serde(skip_serializing_if = "Option::is_none")]
        slots: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        dev_path: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stats: Option<Box<UblkStats>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        h2_ms: Option<f64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        manifest_version_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        dirty_chunks: Option<usize>,
        #[serde(skip_serializing_if = "Option::is_none")]
        uploaded_bytes: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        commit_ms: Option<f64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stats_tiered: Option<Box<TieredSlotStats>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_stats: Option<ChunkStoreStats>,
        #[serde(skip_serializing_if = "Option::is_none")]
        slot_statuses: Option<Vec<SlotStatusSummary>>,
    }

    #[derive(Debug, Serialize)]
    #[serde(tag = "status", rename_all = "snake_case")]
    enum ControlResponse {
        Ok(Box<ControlOkPayload>),
        Error { message: String },
    }

    impl ControlResponse {
        fn ok(payload: ControlOkPayload) -> Self {
            Self::Ok(Box::new(payload))
        }

        fn err(msg: impl Into<String>) -> Self {
            Self::Error {
                message: msg.into(),
            }
        }
    }

    fn handle_control_request(
        req: ControlRequest,
        slots: &[Arc<Mutex<SlotBacking>>],
        tiered_ctx: &UblkTieredContext,
        stop_flag: &AtomicBool,
    ) -> (ControlResponse, bool) {
        match req {
            ControlRequest::List => {
                let mut devs = Vec::with_capacity(slots.len());
                for s in slots {
                    match s.lock() {
                        Ok(g) => devs.push(g.dev_path.clone()),
                        Err(_) => return (ControlResponse::err("slot mutex poisoned"), false),
                    }
                }
                (
                    ControlResponse::ok(ControlOkPayload {
                        slots: Some(devs),
                        ..Default::default()
                    }),
                    false,
                )
            }
            ControlRequest::Status => {
                let mut devs = Vec::with_capacity(slots.len());
                let mut summaries = Vec::with_capacity(slots.len());
                for s in slots {
                    match s.lock() {
                        Ok(g) => {
                            devs.push(g.dev_path.clone());
                            summaries.push(g.status_summary());
                        }
                        Err(_) => return (ControlResponse::err("slot mutex poisoned"), false),
                    }
                }
                (
                    ControlResponse::ok(ControlOkPayload {
                        slots: Some(devs),
                        slot_statuses: Some(summaries),
                        cache_stats: tiered_ctx.aggregate_cache_stats(),
                        ..Default::default()
                    }),
                    false,
                )
            }
            ControlRequest::Bind {
                slot,
                image,
                vol_store,
                vol_id,
            } => {
                let Some(s) = slots.get(slot) else {
                    return (
                        ControlResponse::err(format!("invalid slot index {slot}")),
                        false,
                    );
                };
                let res = {
                    s.lock()
                        .map_err(|_| anyhow::anyhow!("slot mutex poisoned"))
                        .and_then(|mut g| g.bind(&image, &vol_store, vol_id))
                };
                match res {
                    Ok(dev_path) => {
                        // Flush kernel block-device buffers strictly outside `slot.lock()` to
                        // prevent AB-BA self-deadlock with `handle_io_async`.
                        flush_block_dev_cache(&dev_path);
                        (
                            ControlResponse::ok(ControlOkPayload {
                                dev_path: Some(dev_path),
                                ..Default::default()
                            }),
                            false,
                        )
                    }
                    Err(e) => (ControlResponse::err(format!("{e:#}")), false),
                }
            }
            ControlRequest::BindTiered {
                slot,
                store_uri,
                vol_id,
                manifest_version_id,
                fence_token,
                create_if_missing,
            } => {
                let Some(s) = slots.get(slot) else {
                    return (
                        ControlResponse::err(format!("invalid slot index {slot}")),
                        false,
                    );
                };
                let res = {
                    s.lock()
                        .map_err(|_| anyhow::anyhow!("slot mutex poisoned"))
                        .and_then(|mut g| {
                            g.bind_tiered(
                                tiered_ctx,
                                store_uri.as_deref(),
                                vol_id,
                                manifest_version_id,
                                fence_token,
                                create_if_missing,
                            )
                        })
                };
                match res {
                    Ok((dev_path, ver)) => {
                        flush_block_dev_cache(&dev_path);
                        (
                            ControlResponse::ok(ControlOkPayload {
                                dev_path: Some(dev_path),
                                manifest_version_id: Some(ver),
                                ..Default::default()
                            }),
                            false,
                        )
                    }
                    Err(e) => (ControlResponse::err(format!("{e:#}")), false),
                }
            }
            ControlRequest::Stats { slot } => {
                let Some(s) = slots.get(slot) else {
                    return (
                        ControlResponse::err(format!("invalid slot index {slot}")),
                        false,
                    );
                };
                let res = s
                    .lock()
                    .map_err(|_| anyhow::anyhow!("slot mutex poisoned"))
                    .and_then(|g| g.stats());
                match res {
                    Ok(stats) => (
                        ControlResponse::ok(ControlOkPayload {
                            stats: Some(Box::new(stats)),
                            ..Default::default()
                        }),
                        false,
                    ),
                    Err(e) => (ControlResponse::err(format!("{e:#}")), false),
                }
            }
            ControlRequest::StatsTiered { slot } => {
                let (st2, cs) = match slot {
                    Some(idx) => {
                        let Some(s) = slots.get(idx) else {
                            return (
                                ControlResponse::err(format!("invalid slot index {idx}")),
                                false,
                            );
                        };
                        match s
                            .lock()
                            .map_err(|_| anyhow::anyhow!("slot mutex poisoned"))
                            .and_then(|g| {
                                let st = g.stats_tiered()?;
                                let cs = match g.bound.as_ref() {
                                    Some(BoundSlot::Tiered(ov)) => Some(ov.chunk_store.stats()),
                                    _ => None,
                                };
                                Ok((st, cs))
                            }) {
                            Ok((st, cs)) => (Some(Box::new(st)), cs),
                            Err(e) => return (ControlResponse::err(format!("{e:#}")), false),
                        }
                    }
                    None => (None, tiered_ctx.aggregate_cache_stats()),
                };
                (
                    ControlResponse::ok(ControlOkPayload {
                        stats_tiered: st2,
                        cache_stats: cs.or_else(|| tiered_ctx.aggregate_cache_stats()),
                        ..Default::default()
                    }),
                    false,
                )
            }
            ControlRequest::Flush { slot } => {
                let Some(s) = slots.get(slot) else {
                    return (
                        ControlResponse::err(format!("invalid slot index {slot}")),
                        false,
                    );
                };
                let res = s
                    .lock()
                    .map_err(|_| anyhow::anyhow!("slot mutex poisoned"))
                    .and_then(|mut g| g.flush());
                match res {
                    Ok((v1_stats, tiered_stats)) => (
                        ControlResponse::ok(ControlOkPayload {
                            stats: v1_stats.map(Box::new),
                            stats_tiered: tiered_stats.map(Box::new),
                            ..Default::default()
                        }),
                        false,
                    ),
                    Err(e) => (ControlResponse::err(format!("{e:#}")), false),
                }
            }
            ControlRequest::CommitCow { slot } => {
                let Some(s) = slots.get(slot) else {
                    return (
                        ControlResponse::err(format!("invalid slot index {slot}")),
                        false,
                    );
                };
                let res = s
                    .lock()
                    .map_err(|_| anyhow::anyhow!("slot mutex poisoned"))
                    .and_then(|mut g| g.commit_cow());
                match res {
                    Ok((stats, h2_ms)) => (
                        ControlResponse::ok(ControlOkPayload {
                            stats: Some(Box::new(stats)),
                            h2_ms: Some(h2_ms),
                            ..Default::default()
                        }),
                        false,
                    ),
                    Err(e) => (ControlResponse::err(format!("{e:#}")), false),
                }
            }
            ControlRequest::CommitTiered {
                slot,
                update_head,
                expected_fence,
                clean_unmounted,
            } => {
                let Some(s) = slots.get(slot) else {
                    return (
                        ControlResponse::err(format!("invalid slot index {slot}")),
                        false,
                    );
                };
                let res = s
                    .lock()
                    .map_err(|_| anyhow::anyhow!("slot mutex poisoned"))
                    .and_then(|mut g| {
                        g.commit_tiered(update_head, expected_fence, clean_unmounted)
                    });
                match res {
                    Ok(c) => (
                        ControlResponse::ok(ControlOkPayload {
                            manifest_version_id: Some(c.manifest_version_id),
                            dirty_chunks: Some(c.dirty_chunks),
                            uploaded_bytes: Some(c.uploaded_bytes),
                            commit_ms: Some(c.commit_ms),
                            ..Default::default()
                        }),
                        false,
                    ),
                    Err(e) => (ControlResponse::err(format!("{e:#}")), false),
                }
            }
            ControlRequest::Unbind { slot, flush_dirty } => {
                let Some(s) = slots.get(slot) else {
                    return (
                        ControlResponse::err(format!("invalid slot index {slot}")),
                        false,
                    );
                };
                let res = {
                    s.lock()
                        .map_err(|_| anyhow::anyhow!("slot mutex poisoned"))
                        .and_then(|mut g| g.unbind(flush_dirty))
                };
                match res {
                    Ok((stats, flush_dev)) => {
                        if let Some(dev_path) = flush_dev {
                            flush_block_dev_cache(&dev_path);
                        }
                        (
                            ControlResponse::ok(ControlOkPayload {
                                stats: stats.map(Box::new),
                                ..Default::default()
                            }),
                            false,
                        )
                    }
                    Err(e) => (ControlResponse::err(format!("{e:#}")), false),
                }
            }
            ControlRequest::UnbindTiered { slot, flush_dirty } => {
                let Some(s) = slots.get(slot) else {
                    return (
                        ControlResponse::err(format!("invalid slot index {slot}")),
                        false,
                    );
                };
                let res = {
                    s.lock()
                        .map_err(|_| anyhow::anyhow!("slot mutex poisoned"))
                        .and_then(|mut g| g.unbind_tiered(flush_dirty))
                };
                match res {
                    Ok((stats, flush_dev)) => {
                        if let Some(dev_path) = flush_dev {
                            flush_block_dev_cache(&dev_path);
                        }
                        (
                            ControlResponse::ok(ControlOkPayload {
                                stats_tiered: stats.map(Box::new),
                                ..Default::default()
                            }),
                            false,
                        )
                    }
                    Err(e) => (ControlResponse::err(format!("{e:#}")), false),
                }
            }
            ControlRequest::Shutdown => {
                stop_flag.store(true, Ordering::SeqCst);
                (ControlResponse::ok(ControlOkPayload::default()), true)
            }
        }
    }

    /// Blocks `SIGTERM` and `SIGINT` on the calling thread so they are delivered exclusively to
    /// the dedicated `sigwait` shutdown thread.
    ///
    /// **CRITICAL INVARIANT**: MUST be called in `main()` BEFORE `UblkTieredContext::new(...)`
    /// or any other thread / Tokio runtime creation (`kelson-ublkd-fetch`, `kelson-s3-io`,
    /// `kelson-gcs-io`, slot workers, etc.). Under POSIX/Linux signal delivery, `pthread_sigmask`
    /// only affects the calling thread and threads spawned *afterward*; any pre-existing thread
    /// retains `SIG_DFL` and would abruptly terminate the process on `SIGTERM`/`SIGINT` without
    /// waking `sigwait`, draining in-flight RPCs, tearing down ublk devices, or unlinking the
    /// control socket.
    fn block_termination_signals() -> Result<libc::sigset_t> {
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGTERM);
            libc::sigaddset(&mut set, libc::SIGINT);
            let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
            if rc != 0 {
                bail!("pthread_sigmask failed: {rc}");
            }
            Ok(set)
        }
    }

    /// Returns `true` iff both `SIGTERM` and `SIGINT` are currently blocked on the calling thread.
    fn termination_signals_are_blocked() -> bool {
        unsafe {
            let mut current: libc::sigset_t = std::mem::zeroed();
            if libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut current) != 0 {
                return false;
            }
            libc::sigismember(&current, libc::SIGTERM) == 1
                && libc::sigismember(&current, libc::SIGINT) == 1
        }
    }

    /// Probes kernel `ublk_drv` supported features and enables `UBLK_F_NO_AUTO_PART_SCAN` when
    /// available (Linux 6.6+) so the kernel never reads sector 0 of unbound slots.
    fn probe_ctrl_flags() -> u64 {
        let supported = UblkCtrl::get_features().unwrap_or(0);
        let no_auto_part_scan = libublk::sys::UBLK_F_NO_AUTO_PART_SCAN as u64;
        if (supported & no_auto_part_scan) != 0 {
            no_auto_part_scan
        } else {
            0
        }
    }

    /// Returns device creation flags for persistent slots, always including
    /// `UBLK_DEV_F_DEL_DEV_ASYNC` so `UblkCtrlInner::drop` never issues a blocking
    /// synchronous `UBLK_U_CMD_DEL_DEV` that can D-state wedge `/dev/ublkcN` teardown.
    fn slot_dev_flags() -> UblkFlags {
        UblkFlags::UBLK_DEV_F_ADD_DEV | UblkFlags::UBLK_DEV_F_DEL_DEV_ASYNC
    }

    #[allow(clippy::too_many_arguments)]
    fn run_slot_thread(
        slot_idx: usize,
        slot: Arc<Mutex<SlotBacking>>,
        dev_id_atom: Arc<AtomicI32>,
        vol_size: u64,
        ctrl_flags: u64,
        fetcher: Arc<AsyncChunkFetcher>,
        stop_flag: Arc<AtomicBool>,
        ready_tx: mpsc::Sender<Result<(usize, String)>>,
    ) -> Result<()> {
        if stop_flag.load(Ordering::Acquire) {
            let err = anyhow::anyhow!("slot {slot_idx} startup aborted: daemon stopping");
            let _ = ready_tx.send(Err(anyhow::anyhow!("{err}")));
            return Err(err);
        }

        let _ = libublk::io::ublk_init_task_ring(|cell| {
            if cell.get().is_none() {
                let ring = IoUring::<io_uring::squeue::Entry, io_uring::cqueue::Entry>::builder()
                    .setup_cqsize(128)
                    .setup_coop_taskrun()
                    .build(128)
                    .map_err(UblkError::IOError)?;
                cell.set(std::cell::RefCell::new(ring))
                    .map_err(|_| UblkError::OtherError(-libc::EEXIST))?;
            }
            Ok(())
        });

        let slot_waker = match EventFdWaker::new() {
            Ok(w) => Arc::new(w),
            Err(e) => {
                let _ = ready_tx.send(Err(anyhow::anyhow!("{e:#}")));
                return Err(e);
            }
        };

        let rt = match UblkRuntime::new() {
            Ok(r) => r,
            Err(e) => {
                let err = anyhow::anyhow!("slot {slot_idx} UblkRuntime::new failed: {e}");
                let _ = ready_tx.send(Err(anyhow::anyhow!("{err}")));
                return Err(err);
            }
        };

        rt.block_on(async move {
            if stop_flag.load(Ordering::Acquire) {
                let err = anyhow::anyhow!("slot {slot_idx} startup aborted before build_async");
                let _ = ready_tx.send(Err(anyhow::anyhow!("{err}")));
                return Err(err);
            }

            let ctrl_name = format!("kelson_slot_{slot_idx}");
            let ctrl = match UblkCtrlBuilder::default()
                .name(&ctrl_name)
                .id(-1_i32)
                .nr_queues(1_u16)
                .depth(64_u16)
                .io_buf_bytes(DEFAULT_IO_BUF_BYTES)
                .ctrl_flags(ctrl_flags)
                .dev_flags(slot_dev_flags())
                .build_async()
                .await
            {
                Ok(c) => Rc::new(c),
                Err(e) => {
                    let err = anyhow::anyhow!("slot {slot_idx} ublk build_async failed: {e}");
                    let _ = ready_tx.send(Err(anyhow::anyhow!("{err}")));
                    return Err(err);
                }
            };

            let dev_id = ctrl.dev_info().dev_id as i32;
            let dev_path = format!("/dev/ublkb{dev_id}");
            if let Ok(mut g) = slot.lock() {
                g.dev_path = dev_path.clone();
            }

            if stop_flag.load(Ordering::Acquire) {
                let err = anyhow::anyhow!("slot {slot_idx} startup aborted after build_async");
                let _ = ctrl.del_dev().await;
                let _ = ready_tx.send(Err(anyhow::anyhow!("{err}")));
                return Err(err);
            }

            let tgt_init = |dev: &mut UblkDev| {
                dev.set_default_params(vol_size);
                // Expose volatile writeback cache so blk-mq dispatches UBLK_IO_OP_FLUSH.
                dev.tgt.params.basic.attrs |= libublk::sys::UBLK_ATTR_VOLATILE_CACHE;
                // Expose DISCARD (TRIM) and WRITE_ZEROES support.
                dev.tgt.params.types |= libublk::sys::UBLK_PARAM_TYPE_DISCARD;
                let max_sectors = ((vol_size.min(MAX_SINGLE_DISCARD_BYTES)) / 512) as u32;
                dev.tgt.params.discard = libublk::sys::ublk_param_discard {
                    discard_alignment: 0,
                    discard_granularity: PAGE_SIZE as u32,
                    max_discard_sectors: max_sectors.max(1),
                    max_write_zeroes_sectors: max_sectors.max(1),
                    max_discard_segments: 1,
                    reserved0: 0,
                };
                Ok(())
            };
            let dev_rc = match UblkDev::new_async(ctrl.get_name(), tgt_init, &ctrl) {
                Ok(dev) => Arc::new(dev),
                Err(e) => {
                    let err = anyhow::anyhow!("slot {slot_idx} UblkDev::new_async failed: {e}");
                    dev_id_atom.store(-1, Ordering::SeqCst);
                    let _ = ctrl.del_dev().await;
                    let _ = ready_tx.send(Err(anyhow::anyhow!("{err}")));
                    return Err(err);
                }
            };
            let q_rc = match UblkQueue::new(0, &dev_rc) {
                Ok(q) => Rc::new(q),
                Err(e) => {
                    let err = anyhow::anyhow!("slot {slot_idx} UblkQueue::new failed: {e}");
                    drop(dev_rc);
                    dev_id_atom.store(-1, Ordering::SeqCst);
                    let _ = ctrl.del_dev().await;
                    let _ = ready_tx.send(Err(anyhow::anyhow!("{err}")));
                    return Err(err);
                }
            };

            // Bridge cross-thread async chunk completions into the thread-local io_uring park
            // via `eventfd` + `poll_add` so cold remote fetches wake the queue in microseconds.
            let slot_stopping = Arc::new(AtomicBool::new(false));
            let waker_loop = Arc::clone(&slot_waker);
            let stopping_loop = Arc::clone(&slot_stopping);
            let waker_handle = libublk::tokio::task::spawn_local(async move {
                while !stopping_loop.load(Ordering::Acquire) {
                    let Ok(poll_op) = libublk::ops::poll_add(
                        libublk::ops::TgtFd::Raw(waker_loop.raw_fd()),
                        libc::POLLIN as u32,
                    ) else {
                        break;
                    };
                    let rc = poll_op.await;
                    waker_loop.drain();
                    if rc < 0 && rc != -libc::EINTR {
                        break;
                    }
                }
            });

            let mut handles = Vec::new();
            for tag in 0..ctrl.dev_info().queue_depth {
                let q_clone = q_rc.clone();
                let slot_clone = Arc::clone(&slot);
                let fetcher_clone = Arc::clone(&fetcher);
                let waker_clone = Arc::clone(&slot_waker);
                handles.push(libublk::tokio::task::spawn_local(async move {
                    let _ = io_task(&q_clone, tag, slot_clone, fetcher_clone, waker_clone).await;
                }));
            }

            let start_res = if stop_flag.load(Ordering::Acquire) {
                Err(anyhow::anyhow!(
                    "slot {slot_idx} startup aborted before start_dev"
                ))
            } else {
                let ctrl_start = ctrl.clone();
                let dev_start = dev_rc.clone();
                match libublk::tokio::task::spawn_local(async move {
                    ctrl_start
                        .configure_queue(&dev_start, 0, unsafe { libc::gettid() })
                        .await?;
                    ctrl_start.start_dev(&dev_start).await
                })
                .await
                {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(e)) => Err(anyhow::anyhow!("slot {slot_idx} start_dev failed: {e}")),
                    Err(e) => Err(anyhow::anyhow!("slot {slot_idx} start join error: {e}")),
                }
            };

            if let Err(err) = start_res {
                slot_stopping.store(true, Ordering::Release);
                for h in &handles {
                    h.abort();
                }
                waker_handle.abort();
                slot_waker.wake();
                for h in handles {
                    let _ = h.await;
                }
                let _ = waker_handle.await;
                // Close `/dev/ublkcN` handles before deleting the device so kernel teardown
                // never blocks waiting for char-device release.
                drop(q_rc);
                drop(dev_rc);
                dev_id_atom.store(-1, Ordering::SeqCst);
                let _ = ctrl.del_dev().await;
                let _ = ready_tx.send(Err(anyhow::anyhow!("{err}")));
                return Err(err);
            }

            // Publish `dev_id` ONLY after `start_dev` succeeded so `stop_all_slots` can never
            // call `stop_dev()` prematurely before `start_dev()`, then re-check `stop_flag`.
            dev_id_atom.store(dev_id, Ordering::SeqCst);
            if stop_flag.load(Ordering::SeqCst) {
                let err = anyhow::anyhow!("slot {slot_idx} startup aborted after start_dev");
                // Claim `dev_id_atom` before self-stopping asynchronously so we never deadlock the
                // io_uring thread or race `stop_all_slots`.
                let self_stop_task = if dev_id_atom.swap(-1, Ordering::SeqCst) == dev_id {
                    let ctrl_stop = ctrl.clone();
                    Some(libublk::tokio::task::spawn_local(async move {
                        let _ = ctrl_stop.stop_dev().await;
                    }))
                } else {
                    None
                };
                let _ = ready_tx.send(Err(anyhow::anyhow!("{err}")));
                for h in handles {
                    let _ = h.await;
                }
                if let Some(t) = self_stop_task {
                    let _ = t.await;
                }
                slot_stopping.store(true, Ordering::Release);
                waker_handle.abort();
                slot_waker.wake();
                let _ = waker_handle.await;
                drop(q_rc);
                drop(dev_rc);
                let _ = ctrl.del_dev().await;
                return Err(err);
            }
            let _ = ready_tx.send(Ok((slot_idx, dev_path)));

            for h in handles {
                let _ = h.await;
            }
            slot_stopping.store(true, Ordering::Release);
            waker_handle.abort();
            slot_waker.wake();
            let _ = waker_handle.await;
            drop(q_rc);
            drop(dev_rc);
            let _ = ctrl.del_dev().await;
            Ok(())
        })
    }

    /// Drains all `slot_count` startup notifications from `ready_rx`. On the first startup error
    /// (or premature channel close), immediately sets `stop_flag = true` so sibling slots abort or
    /// self-stop, and keeps draining remaining notifications so every slot finishes startup/abort
    /// before the caller invokes `stop_all_slots` + `join`.
    fn collect_slot_ready_notifications(
        slot_count: usize,
        ready_rx: &mpsc::Receiver<Result<(usize, String)>>,
        stop_flag: &AtomicBool,
    ) -> Result<Vec<String>> {
        let mut dev_paths = vec![String::new(); slot_count];
        let mut first_err: Option<anyhow::Error> = None;
        for _ in 0..slot_count {
            match ready_rx.recv() {
                Ok(Ok((idx, path))) => {
                    if idx < dev_paths.len() {
                        dev_paths[idx] = path;
                    }
                }
                Ok(Err(e)) => {
                    stop_flag.store(true, Ordering::SeqCst);
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(_) => {
                    stop_flag.store(true, Ordering::SeqCst);
                    if first_err.is_none() {
                        first_err =
                            Some(anyhow::anyhow!("slot thread exited before becoming ready"));
                    }
                    break;
                }
            }
        }
        if let Some(err) = first_err {
            Err(err)
        } else {
            Ok(dev_paths)
        }
    }

    fn stop_all_slots(dev_ids: &[Arc<AtomicI32>]) {
        for id_atom in dev_ids {
            let id = id_atom.swap(-1, Ordering::SeqCst);
            if id >= 0
                && let Ok(ctrl) = libublk::ctrl::UblkCtrl::new_simple(id)
            {
                let _ = ctrl.stop_dev();
            }
        }
    }

    fn read_bounded_line(
        reader: &mut BufReader<UnixStream>,
        max_bytes: usize,
        stop_flag: &AtomicBool,
        max_idle: Duration,
    ) -> Result<Option<String>> {
        let mut buf = Vec::new();
        let started = Instant::now();
        loop {
            let avail = match reader.fill_buf() {
                Ok(b) => b,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if buf.is_empty() && stop_flag.load(Ordering::Acquire) {
                        return Ok(None);
                    }
                    if started.elapsed() >= max_idle {
                        return Err(e.into());
                    }
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            if avail.is_empty() {
                if buf.is_empty() {
                    return Ok(None);
                }
                break;
            }
            if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
                let take = nl + 1;
                if buf.len() + take > max_bytes {
                    bail!("control request exceeds {max_bytes} bytes");
                }
                buf.extend_from_slice(&avail[..nl]);
                reader.consume(take);
                break;
            }
            let len = avail.len();
            if buf.len() + len > max_bytes {
                bail!("control request exceeds {max_bytes} bytes");
            }
            buf.extend_from_slice(avail);
            reader.consume(len);
        }
        Ok(Some(String::from_utf8(buf)?))
    }

    fn serve_control_client(
        stream: UnixStream,
        slots: &[Arc<Mutex<SlotBacking>>],
        tiered_ctx: &UblkTieredContext,
        stop_flag: &AtomicBool,
    ) -> bool {
        let _ = stream.set_read_timeout(Some(CONTROL_READ_POLL_TIMEOUT));
        let _ = stream.set_write_timeout(Some(CONTROL_IDLE_TIMEOUT));
        let Ok(writer_stream) = stream.try_clone() else {
            return false;
        };
        let mut writer = writer_stream;
        let mut reader = BufReader::new(stream);
        loop {
            if stop_flag.load(Ordering::Acquire) {
                break;
            }
            let line = match read_bounded_line(
                &mut reader,
                MAX_CONTROL_LINE_BYTES,
                stop_flag,
                CONTROL_IDLE_TIMEOUT,
            ) {
                Ok(Some(l)) => l,
                Ok(None) => break,
                Err(e) => {
                    let resp = ControlResponse::Error {
                        message: format!("frame read error: {e}"),
                    };
                    if let Ok(mut encoded) = serde_json::to_vec(&resp) {
                        encoded.push(b'\n');
                        let _ = writer.write_all(&encoded);
                        let _ = writer.flush();
                    }
                    break;
                }
            };
            if line.trim().is_empty() {
                continue;
            }
            let (resp, should_stop) = match serde_json::from_str::<ControlRequest>(&line) {
                Ok(req) => handle_control_request(req, slots, tiered_ctx, stop_flag),
                Err(e) => (
                    ControlResponse::Error {
                        message: format!("invalid request: {e}"),
                    },
                    false,
                ),
            };
            if let Ok(mut encoded) = serde_json::to_vec(&resp) {
                encoded.push(b'\n');
                if writer.write_all(&encoded).is_err() || writer.flush().is_err() {
                    break;
                }
            }
            if should_stop {
                return true;
            }
        }
        false
    }

    fn is_shared_system_dir(path: &Path) -> bool {
        matches!(
            path.to_str(),
            Some("/" | "." | "/tmp" | "/var/tmp" | "/run" | "/dev/shm")
        )
    }

    fn default_nvme_cache_dir(control_sock: &Path) -> PathBuf {
        if let Some(parent) = control_sock
            .parent()
            .filter(|p| !p.as_os_str().is_empty() && !is_shared_system_dir(p))
        {
            return parent.join("ublkd-tiered-cache");
        }
        PathBuf::from(DEFAULT_TIERED_WORK_DIR).join("ublkd-tiered-cache")
    }

    fn openat_dir_nofollow(parent_fd: RawFd, c_name: &std::ffi::CStr) -> std::io::Result<OwnedFd> {
        let raw = unsafe {
            libc::openat(
                parent_fd,
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(unsafe { OwnedFd::from_raw_fd(raw) })
        }
    }

    fn fstat_dir_fd(fd: &OwnedFd, display: &Path) -> Result<libc::stat> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::fstat(fd.as_raw_fd(), &mut st) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("fstat directory {}", display.display()));
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            bail!(
                "opened descriptor for {} is not a directory",
                display.display()
            );
        }
        Ok(st)
    }

    fn verify_shared_dir_stat(st: &libc::stat, cur_path: &Path, euid: u32) -> Result<()> {
        let mode = st.st_mode & 0o7777;
        if cur_path == Path::new(".") {
            if (st.st_uid != euid && st.st_uid != 0) || (mode & 0o022) != 0 {
                bail!(
                    "working directory {} has unsafe owner/mode (uid={}, mode={:04o})",
                    cur_path.display(),
                    st.st_uid,
                    mode
                );
            }
            return Ok(());
        }
        let is_sticky = (mode & 0o1000) != 0;
        let non_writable = (mode & 0o022) == 0;
        if st.st_uid != 0 || (!is_sticky && !non_writable) {
            bail!(
                "shared system directory {} failed security check (uid={}, mode={:04o})",
                cur_path.display(),
                st.st_uid,
                mode
            );
        }
        Ok(())
    }

    fn verify_ancestor_stat(st: &libc::stat, cur_path: &Path, euid: u32) -> Result<()> {
        if is_shared_system_dir(cur_path) {
            return verify_shared_dir_stat(st, cur_path, euid);
        }
        let mode = st.st_mode & 0o7777;
        if st.st_uid != euid && st.st_uid != 0 {
            bail!(
                "ancestor directory {} is owned by uid {}, expected {} or root",
                cur_path.display(),
                st.st_uid,
                euid
            );
        }
        if (mode & 0o022) != 0 {
            bail!(
                "ancestor directory {} has unsafe group/world-writable mode {:04o}",
                cur_path.display(),
                mode
            );
        }
        Ok(())
    }

    fn verify_owned_dir_fd(
        fd: &OwnedFd,
        cur_path: &Path,
        expected_uid: u32,
        tighten_to_0700: bool,
    ) -> Result<()> {
        let st = fstat_dir_fd(fd, cur_path)?;
        let mode = st.st_mode & 0o7777;
        if st.st_uid != expected_uid {
            bail!(
                "directory {} is owned by uid {}, expected {}",
                cur_path.display(),
                st.st_uid,
                expected_uid
            );
        }
        if (mode & 0o022) != 0 {
            bail!(
                "directory {} has unsafe group/world-writable mode {:04o}",
                cur_path.display(),
                mode
            );
        }
        if tighten_to_0700 && (mode & 0o777) != 0o700 {
            let rc = unsafe { libc::fchmod(fd.as_raw_fd(), 0o700) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("fchmod 0700 directory {}", cur_path.display()));
            }
        }
        Ok(())
    }

    /// Walks `path` forward component-by-component from `/` (absolute) or `.` (relative) using
    /// `openat(dirfd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`.
    ///
    /// Rejects `..`, symlinked ancestors or targets (`ELOOP`), non-directory ancestors (`ENOTDIR`),
    /// foreign-owned directories, and unsafe group/world-writable modes on every ancestor. When
    /// `create_missing` is true, creates missing segments via `mkdirat(0o700)` + `openat(O_NOFOLLOW)`
    /// + `fstat` + `fchmod(0o700)`.
    fn walk_secure_dir_fd(
        path: &Path,
        expected_uid: u32,
        create_missing: bool,
        allow_shared_final: bool,
        tighten_final_to_0700: bool,
    ) -> Result<OwnedFd> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::path::Component;

        if path.as_os_str().is_empty() {
            bail!("directory path cannot be empty");
        }
        let mut is_abs = false;
        let mut normals: Vec<&std::ffi::OsStr> = Vec::new();
        for comp in path.components() {
            match comp {
                Component::RootDir => is_abs = true,
                Component::CurDir => {}
                Component::ParentDir => {
                    bail!(
                        "directory path {} must not contain '..' traversal segments",
                        path.display()
                    );
                }
                Component::Prefix(_) => {
                    bail!("unsupported path prefix in {}", path.display());
                }
                Component::Normal(name) => normals.push(name),
            }
        }

        if !allow_shared_final && is_shared_system_dir(path) {
            bail!(
                "refusing to use shared system directory {} as a private secure directory",
                path.display()
            );
        }

        let anchor_str = if is_abs { "/" } else { "." };
        let anchor_path = Path::new(anchor_str);
        let c_anchor = CString::new(anchor_str).expect("static anchor has no NUL");
        let mut cur_fd = openat_dir_nofollow(libc::AT_FDCWD, &c_anchor)
            .with_context(|| format!("open anchor directory {anchor_str}"))?;
        let anchor_st = fstat_dir_fd(&cur_fd, anchor_path)?;
        verify_shared_dir_stat(&anchor_st, anchor_path, expected_uid)?;

        if normals.is_empty() {
            if !allow_shared_final {
                bail!(
                    "refusing to use shared system directory {} as a private secure directory",
                    path.display()
                );
            }
            return Ok(cur_fd);
        }

        let mut cur_path = if is_abs {
            PathBuf::from("/")
        } else {
            PathBuf::new()
        };

        for (idx, comp) in normals.iter().enumerate() {
            let is_final = idx + 1 == normals.len();
            cur_path.push(comp);
            let c_comp = CString::new(comp.as_bytes()).map_err(|_| {
                anyhow::anyhow!(
                    "directory path {} contains interior NUL byte",
                    path.display()
                )
            })?;

            let (next_fd, was_created) = match openat_dir_nofollow(cur_fd.as_raw_fd(), &c_comp) {
                Ok(fd) => (fd, false),
                Err(e) if create_missing && e.raw_os_error() == Some(libc::ENOENT) => {
                    let rc = unsafe { libc::mkdirat(cur_fd.as_raw_fd(), c_comp.as_ptr(), 0o700) };
                    if rc != 0 {
                        let mkdir_err = std::io::Error::last_os_error();
                        if mkdir_err.raw_os_error() != Some(libc::EEXIST) {
                            return Err(mkdir_err).with_context(|| {
                                format!("mkdirat secure dir {}", cur_path.display())
                            });
                        }
                    }
                    let fd = match openat_dir_nofollow(cur_fd.as_raw_fd(), &c_comp) {
                        Ok(fd) => fd,
                        Err(open_err) if open_err.raw_os_error() == Some(libc::ELOOP) => {
                            bail!(
                                "refusing to traverse symlink directory {}",
                                cur_path.display()
                            );
                        }
                        Err(open_err) if open_err.raw_os_error() == Some(libc::ENOTDIR) => {
                            bail!("path {} is not a directory", cur_path.display());
                        }
                        Err(open_err) => {
                            return Err(open_err).with_context(|| {
                                format!("openat newly created dir {}", cur_path.display())
                            });
                        }
                    };
                    (fd, true)
                }
                Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                    bail!(
                        "refusing to traverse symlink directory {}",
                        cur_path.display()
                    );
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => {
                    bail!("path {} is not a directory", cur_path.display());
                }
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("openat directory nofollow {}", cur_path.display())
                    });
                }
            };

            if was_created {
                verify_owned_dir_fd(&next_fd, &cur_path, expected_uid, true)?;
            } else if is_final {
                if allow_shared_final && is_shared_system_dir(&cur_path) {
                    let st = fstat_dir_fd(&next_fd, &cur_path)?;
                    verify_shared_dir_stat(&st, &cur_path, expected_uid)?;
                } else {
                    if is_shared_system_dir(&cur_path) {
                        bail!(
                            "refusing to tighten shared system directory {}",
                            cur_path.display()
                        );
                    }
                    verify_owned_dir_fd(&next_fd, &cur_path, expected_uid, tighten_final_to_0700)?;
                }
            } else {
                let st = fstat_dir_fd(&next_fd, &cur_path)?;
                verify_ancestor_stat(&st, &cur_path, expected_uid)?;
            }
            cur_fd = next_fd;
        }

        Ok(cur_fd)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn open_dir_nofollow_and_verify(
        path: &Path,
        expected_uid: u32,
        tighten_to_0700: bool,
    ) -> Result<()> {
        walk_secure_dir_fd(path, expected_uid, false, false, tighten_to_0700).map(|_| ())
    }

    /// Ensures `path` exists as a non-symlink directory owned by `geteuid()` with no group/other
    /// write bits (`mode & 0o022 == 0`), tightening it to `0o700` via `fchmod` on a component-walked
    /// `O_NOFOLLOW | O_DIRECTORY` file descriptor. Rejects attacker-owned, unsafe-mode, or
    /// symlinked directories and intermediate ancestors.
    fn ensure_secure_dir(path: &Path) -> Result<()> {
        let euid = unsafe { libc::geteuid() };
        walk_secure_dir_fd(path, euid, true, false, true).map(|_| ())
    }

    fn ensure_secure_parent_dir_fd(parent: &Path) -> Result<OwnedFd> {
        let euid = unsafe { libc::geteuid() };
        walk_secure_dir_fd(parent, euid, true, true, true)
    }

    fn ensure_secure_parent_dir(parent: &Path) -> Result<()> {
        ensure_secure_parent_dir_fd(parent).map(|_| ())
    }

    fn write_ready_json(path: &Path, dev_paths: &[String]) -> Result<()> {
        static READY_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            bail!(
                "ready file path {} must not contain '..' traversal segments",
                path.display()
            );
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent_fd = ensure_secure_parent_dir_fd(parent)?;
        let euid = unsafe { libc::geteuid() };
        if let Ok(existing) = fs::symlink_metadata(path) {
            if existing.file_type().is_symlink() {
                bail!("refusing to replace symlink ready file {}", path.display());
            }
            if !existing.file_type().is_file() {
                bail!("ready file path {} is not a regular file", path.display());
            }
            if existing.uid() != euid {
                bail!(
                    "ready file {} is owned by uid {}, expected {}",
                    path.display(),
                    existing.uid(),
                    euid
                );
            }
        }

        let payload = serde_json::to_vec_pretty(dev_paths)?;
        let pid = std::process::id();
        let (tmp_path, mut tmp_file) = loop {
            let seq = READY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let candidate = parent.join(format!(".ready-{pid}-{seq}-{nanos:x}.tmp"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&candidate)
            {
                Ok(f) => break (candidate, f),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("create secure temp ready file {}", candidate.display())
                    });
                }
            }
        };

        let write_res = (|| -> Result<()> {
            tmp_file.write_all(&payload)?;
            tmp_file.sync_all()?;
            Ok(())
        })();
        drop(tmp_file);
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e).with_context(|| {
                format!(
                    "atomically install ready file {} -> {}",
                    tmp_path.display(),
                    path.display()
                )
            });
        }
        let _ = unsafe { libc::fsync(parent_fd.as_raw_fd()) };
        Ok(())
    }

    /// Linux `sockaddr_un.sun_path` is 108 bytes including NUL terminator.
    const MAX_UNIX_SOCK_PATH_BYTES: usize = 107;

    /// Compact staging directory name for `bind_control_socket_secure` (`/.u<hex-pid>-<hex-seq>/s`).
    /// Drops the 16-hex nanos suffix so staging overhead is typically 11–13 bytes (and <= 18 bytes
    /// even for `u32::MAX` pid + 16-bit seq), staying well under Linux's 108-byte `SUN_LEN` limit.
    fn control_socket_stage_dir_name(pid: u32, seq: u64) -> String {
        format!(".u{pid:x}-{seq:x}")
    }

    /// Binds the root control Unix socket inside a private `0700` staging directory, sets the
    /// socket inode mode to `0600`, and atomically renames it into `control_sock` so there is
    /// never a world-accessible bind-before-chmod window.
    fn bind_control_socket_secure(control_sock: &Path) -> Result<UnixListener> {
        static BIND_SEQ: AtomicU64 = AtomicU64::new(0);

        if control_sock
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            bail!(
                "control socket path {} must not contain '..' traversal segments",
                control_sock.display()
            );
        }
        let sock_len = control_sock.as_os_str().as_encoded_bytes().len();
        if sock_len > MAX_UNIX_SOCK_PATH_BYTES {
            bail!(
                "control socket path {} ({sock_len} bytes) exceeds Linux UNIX socket limit ({MAX_UNIX_SOCK_PATH_BYTES} bytes)",
                control_sock.display()
            );
        }
        let parent = control_sock
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        ensure_secure_parent_dir(parent)?;
        let euid = unsafe { libc::geteuid() };
        if let Ok(existing) = fs::symlink_metadata(control_sock) {
            if existing.file_type().is_symlink() {
                bail!(
                    "refusing to replace symlink at control socket path {}",
                    control_sock.display()
                );
            }
            if existing.uid() != euid {
                bail!(
                    "control socket path {} is owned by uid {}, expected {}",
                    control_sock.display(),
                    existing.uid(),
                    euid
                );
            }
        }

        let pid = std::process::id();
        let mut stage_dir_opt = None;
        for _ in 0..4096 {
            let seq = BIND_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(control_socket_stage_dir_name(pid, seq));
            let stage_sock_candidate = candidate.join("s");
            let stage_len = stage_sock_candidate.as_os_str().as_encoded_bytes().len();
            if stage_len > MAX_UNIX_SOCK_PATH_BYTES {
                bail!(
                    "staged control socket path {} ({stage_len} bytes) exceeds Linux UNIX socket limit ({MAX_UNIX_SOCK_PATH_BYTES} bytes)",
                    stage_sock_candidate.display()
                );
            }
            match fs::DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => {
                    stage_dir_opt = Some(candidate);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("create control staging dir {}", candidate.display())
                    });
                }
            }
        }
        let stage_dir = stage_dir_opt.ok_or_else(|| {
            anyhow::anyhow!(
                "exhausted control socket staging dir attempts in {}",
                parent.display()
            )
        })?;
        struct StageCleanup(PathBuf);
        impl Drop for StageCleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let stage_cleanup = StageCleanup(stage_dir.clone());

        let stage_sock = stage_dir.join("s");
        let listener = UnixListener::bind(&stage_sock)
            .with_context(|| format!("bind staged control socket {}", stage_sock.display()))?;
        fs::set_permissions(&stage_sock, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 staged socket {}", stage_sock.display()))?;
        fs::rename(&stage_sock, control_sock).with_context(|| {
            format!(
                "atomically install control socket {} -> {}",
                stage_sock.display(),
                control_sock.display()
            )
        })?;
        drop(stage_cleanup);
        Ok(listener)
    }

    struct ControlWorkerGateState {
        active: usize,
        closed: bool,
    }

    struct ControlWorkerGate {
        state: Arc<(Mutex<ControlWorkerGateState>, Condvar)>,
        max_workers: usize,
    }

    struct ControlWorkerPermit {
        state: Arc<(Mutex<ControlWorkerGateState>, Condvar)>,
    }

    impl Drop for ControlWorkerPermit {
        fn drop(&mut self) {
            let (lock, cvar) = &*self.state;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            st.active = st.active.saturating_sub(1);
            if st.active == 0 {
                cvar.notify_all();
            }
        }
    }

    impl ControlWorkerGate {
        fn new(max_workers: usize) -> Self {
            Self {
                state: Arc::new((
                    Mutex::new(ControlWorkerGateState {
                        active: 0,
                        closed: false,
                    }),
                    Condvar::new(),
                )),
                max_workers: max_workers.max(1),
            }
        }

        fn try_acquire(&self) -> Option<ControlWorkerPermit> {
            let (lock, _) = &*self.state;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed || st.active >= self.max_workers {
                return None;
            }
            st.active += 1;
            Some(ControlWorkerPermit {
                state: Arc::clone(&self.state),
            })
        }

        /// Marks the gate closed to new control workers and waits up to `timeout` for all
        /// active `ublkd-ctrl` workers to finish in-flight RPCs (e.g. `commit_tiered`/`unbind_tiered`).
        /// Returns `true` if all workers drained before `timeout`, `false` if timed out.
        fn drain_with_timeout(&self, timeout: Duration) -> bool {
            let (lock, cvar) = &*self.state;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            st.closed = true;
            let deadline = Instant::now() + timeout;
            while st.active > 0 {
                let now = Instant::now();
                if now >= deadline {
                    return false;
                }
                let remaining = deadline - now;
                let (guard, wait_res) = cvar
                    .wait_timeout(st, remaining)
                    .unwrap_or_else(|e| e.into_inner());
                st = guard;
                if wait_res.timed_out() && st.active > 0 {
                    return false;
                }
            }
            true
        }

        fn active_count(&self) -> usize {
            let (lock, _) = &*self.state;
            lock.lock().unwrap_or_else(|e| e.into_inner()).active
        }
    }

    pub fn main() -> Result<()> {
        let args = Args::parse();
        if args.slots == 0 {
            bail!("--slots must be >= 1");
        }
        let per_slot_sizes: Vec<u64> = if let Some(ref sizes) = args.slot_sizes_bytes {
            if sizes.len() != args.slots {
                bail!(
                    "--slot-sizes-bytes length ({}) must match --slots ({})",
                    sizes.len(),
                    args.slots
                );
            }
            sizes.clone()
        } else {
            vec![args.slot_size_bytes; args.slots]
        };
        for (idx, &sz) in per_slot_sizes.iter().enumerate() {
            if sz == 0 || !sz.is_multiple_of(512) {
                bail!("slot {idx} size {sz} must be a positive multiple of 512");
            }
        }

        // INVARIANT: Block SIGTERM and SIGINT on the main thread BEFORE spawning ANY background
        // thread or Tokio runtime (`UblkTieredContext::new` spawns the 4-worker
        // `kelson-ublkd-fetch` Tokio runtime and may spawn `kelson-s3-io`/`kelson-gcs-io`
        // threads). Under POSIX/Linux signal delivery, `pthread_sigmask` only applies to the
        // calling thread and threads created afterward; masking here guarantees every thread in
        // `kelson-ublkd` inherits blocked SIGTERM/SIGINT so `sigwait` handles graceful shutdown
        // and in-flight RPC drain deterministically.
        let sigset = block_termination_signals()?;
        debug_assert!(termination_signals_are_blocked());
        let stop_flag = Arc::new(AtomicBool::new(false));
        let sig_stop = Arc::clone(&stop_flag);
        std::thread::Builder::new()
            .name("ublkd-sigwait".to_string())
            .spawn(move || {
                let mut sig: libc::c_int = 0;
                let rc = unsafe { libc::sigwait(&sigset, &mut sig) };
                if rc == 0 {
                    // Signal graceful stop so main() aborts in-flight startup or drains in-flight
                    // control workers before stopping ublk slots and exiting.
                    sig_stop.store(true, Ordering::SeqCst);
                }
            })
            .context("spawn ublkd-sigwait thread")?;

        let nvme_cache_dir = args
            .nvme_cache_dir
            .clone()
            .unwrap_or_else(|| default_nvme_cache_dir(&args.control_sock));
        let ram_cache_bytes = args.ram_cache_mb.saturating_mul(1024 * 1024);
        let max_nvme_bytes = args.nvme_cache_gb.saturating_mul(1024 * 1024 * 1024);
        let tiered_ctx = Arc::new(UblkTieredContext::new(
            args.store_uri.clone(),
            nvme_cache_dir,
            ram_cache_bytes,
            max_nvme_bytes,
        )?);

        if stop_flag.load(Ordering::SeqCst) {
            return Ok(());
        }

        let ctrl_flags = probe_ctrl_flags();

        let mut slots = Vec::with_capacity(args.slots);
        let mut dev_ids = Vec::with_capacity(args.slots);
        let mut slot_threads = Vec::with_capacity(args.slots);
        let (ready_tx, ready_rx) = mpsc::channel();

        for (idx, &size) in per_slot_sizes.iter().enumerate() {
            let slot = Arc::new(Mutex::new(SlotBacking::new_indexed(
                idx,
                size,
                args.block_bytes,
                args.prefetch_bytes,
                args.max_dirty_bytes,
            )));
            let dev_id = Arc::new(AtomicI32::new(-1));
            slots.push(Arc::clone(&slot));
            dev_ids.push(Arc::clone(&dev_id));

            let tx = ready_tx.clone();
            let fetcher = Arc::clone(&tiered_ctx.fetcher);
            let slot_stop = Arc::clone(&stop_flag);
            slot_threads.push(std::thread::spawn(move || {
                run_slot_thread(idx, slot, dev_id, size, ctrl_flags, fetcher, slot_stop, tx)
            }));
        }
        drop(ready_tx);

        let dev_paths = match collect_slot_ready_notifications(args.slots, &ready_rx, &stop_flag) {
            Ok(paths) => paths,
            Err(e) => {
                stop_flag.store(true, Ordering::SeqCst);
                stop_all_slots(&dev_ids);
                for t in slot_threads {
                    let _ = t.join();
                }
                return Err(e);
            }
        };

        let listener = match bind_control_socket_secure(&args.control_sock) {
            Ok(l) => l,
            Err(e) => {
                stop_flag.store(true, Ordering::SeqCst);
                stop_all_slots(&dev_ids);
                for t in slot_threads {
                    let _ = t.join();
                }
                return Err(e);
            }
        };
        if let Err(e) = listener.set_nonblocking(true) {
            stop_flag.store(true, Ordering::SeqCst);
            stop_all_slots(&dev_ids);
            for t in slot_threads {
                let _ = t.join();
            }
            let _ = fs::remove_file(&args.control_sock);
            return Err(e.into());
        }

        if let Err(e) = write_ready_json(&args.ready_file, &dev_paths) {
            stop_flag.store(true, Ordering::SeqCst);
            stop_all_slots(&dev_ids);
            for t in slot_threads {
                let _ = t.join();
            }
            let _ = fs::remove_file(&args.control_sock);
            return Err(e);
        }

        let slots_shared = Arc::new(slots);
        let worker_gate = ControlWorkerGate::new(MAX_CONTROL_WORKERS);
        while !stop_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let Some(permit) = worker_gate.try_acquire() else {
                        let resp = ControlResponse::err(format!(
                            "too many concurrent control connections (max {MAX_CONTROL_WORKERS})"
                        ));
                        if let Ok(mut encoded) = serde_json::to_vec(&resp) {
                            encoded.push(b'\n');
                            let _ = stream.write(&encoded);
                        }
                        continue;
                    };
                    let _ = stream.set_nonblocking(false);
                    let slots_c = Arc::clone(&slots_shared);
                    let tiered_c = Arc::clone(&tiered_ctx);
                    let stop_c = Arc::clone(&stop_flag);
                    let spawn_res = std::thread::Builder::new()
                        .name("ublkd-ctrl".to_string())
                        .spawn(move || {
                            let _permit = permit;
                            let _ = serve_control_client(stream, &slots_c, &tiered_c, &stop_c);
                        });
                    if let Err(e) = spawn_res {
                        eprintln!("control worker spawn error: {e}");
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(e) => {
                    eprintln!("control accept error: {e}");
                    break;
                }
            }
        }

        // Stop accepting new connections and drain in-flight control workers (e.g. commit_tiered /
        // unbind_tiered) cleanly before tearing down ublk devices and exiting.
        drop(listener);
        if !worker_gate.drain_with_timeout(CONTROL_SHUTDOWN_DRAIN_TIMEOUT) {
            eprintln!(
                "kelson-ublkd shutdown drain timed out after {:?} with {} active control worker(s)",
                CONTROL_SHUTDOWN_DRAIN_TIMEOUT,
                worker_gate.active_count()
            );
        }

        stop_all_slots(&dev_ids);
        for t in slot_threads {
            let _ = t.join();
        }
        let _ = fs::remove_file(&args.control_sock);
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn demand_paged_overlay_h1_flush_h2_cow_commit_and_slot_reuse() {
            let dir = tempfile::tempdir().unwrap();
            let img_a = dir.path().join("vol_a.ext4");
            let img_b = dir.path().join("vol_b.ext4");
            let store_dir = dir.path().join("store");

            let mut initial_a = vec![0u8; 256 * 1024];
            initial_a[0..5].copy_from_slice(b"hello");
            fs::write(&img_a, &initial_a).unwrap();

            let mut initial_b = vec![0u8; 256 * 1024];
            initial_b[0..5].copy_from_slice(b"other");
            fs::write(&img_b, &initial_b).unwrap();

            let mut slot = SlotBacking::new(256 * 1024, 131_072, 131_072, DEFAULT_MAX_DIRTY_BYTES);
            slot.dev_path = "/dev/ublkb-test".to_string();
            slot.bind(&img_a, &store_dir, "vol-a".to_string()).unwrap();
            assert_eq!(slot.v1_bound().unwrap().prefetch_buf.len(), 131_072);

            // Demand-paged read before any write.
            let mut rbuf = vec![0u8; 5];
            assert_eq!(slot.v1_bound_mut().unwrap().read(0, 5, &mut rbuf), 5);
            assert_eq!(&rbuf, b"hello");

            // Sub-page RMW write + cross-page write (spans pages 31 and 32).
            assert_eq!(slot.v1_bound_mut().unwrap().write(2, 3, b"LLO"), 3);
            assert_eq!(slot.v1_bound_mut().unwrap().write(131_070, 4, b"1234"), 4);
            assert_eq!(slot.v1_bound().unwrap().dirty_pages.len(), 3);
            assert_eq!(slot.v1_bound().unwrap().pending_cow_blocks.len(), 2);

            // Read sees merged dirty overlay before H1 flush.
            assert_eq!(slot.v1_bound_mut().unwrap().read(0, 5, &mut rbuf), 5);
            assert_eq!(&rbuf, b"heLLO");
            let mut cross = vec![0u8; 4];
            assert_eq!(slot.v1_bound_mut().unwrap().read(131_070, 4, &mut cross), 4);
            assert_eq!(&cross, b"1234");

            // H1 barrier flush persists only 3 dirty 4 KiB pages (12,288 B); H2 CoW deferred.
            assert_eq!(slot.v1_bound_mut().unwrap().handle_flush(), 0);
            let s1 = slot.stats().unwrap();
            assert_eq!(s1.flushes, 1);
            assert_eq!(s1.dirty_bytes_pwritten, 3 * PAGE_SIZE as u64);
            assert_eq!(s1.cow_commits, 0);
            assert_eq!(s1.h1_pwrite_latencies_us.len(), 1);
            assert!(slot.v1_bound().unwrap().dirty_pages.is_empty());

            // Prefetch buffer MUST stay coherent after dirty_pages is cleared by H1 flush.
            let mut after_h1 = vec![0u8; 5];
            assert_eq!(slot.v1_bound_mut().unwrap().read(0, 5, &mut after_h1), 5);
            assert_eq!(&after_h1, b"heLLO");

            let persisted_a = fs::read(&img_a).unwrap();
            assert_eq!(&persisted_a[0..5], b"heLLO");
            assert_eq!(&persisted_a[131_070..131_074], b"1234");
            assert!(persisted_a[4096..126_976].iter().all(|&b| b == 0));
            assert!(persisted_a[135_168..].iter().all(|&b| b == 0));

            // H2 single batched CoW commit persists all touched 128 KiB blocks into kelson-block.
            let (s2, _h2_ms) = slot.commit_cow().unwrap();
            assert_eq!(s2.cow_commits, 1);
            assert_eq!(s2.h2_cow_commit_latencies_us.len(), 1);
            assert!(slot.v1_bound().unwrap().pending_cow_blocks.is_empty());
            let b0 = slot
                .v1_bound()
                .unwrap()
                .engine
                .read_block("vol-a", 0)
                .unwrap();
            assert_eq!(&b0[0..5], b"heLLO");
            let b1 = slot
                .v1_bound()
                .unwrap()
                .engine
                .read_block("vol-a", 1)
                .unwrap();
            assert_eq!(&b1[0..2], b"34");

            // Reuse the same slot for image B — zero stale data bleed from A.
            let _ = slot.unbind(false).unwrap();
            slot.bind(&img_b, &store_dir, "vol-b".to_string()).unwrap();
            assert_eq!(slot.v1_bound_mut().unwrap().read(0, 5, &mut rbuf), 5);
            assert_eq!(&rbuf, b"other");
        }

        #[test]
        fn flush_with_sentinel_start_sector_persists_dirty_pages() {
            let tmp = tempfile::tempdir().unwrap();
            let img = tmp.path().join("vol.ext4");
            let store_dir = tmp.path().join("store");
            let size = 256 * 1024u64;
            fs::write(&img, vec![0u8; size as usize]).unwrap();

            let mut slot = SlotBacking::new(size, 131_072, 65_536, DEFAULT_MAX_DIRTY_BYTES);
            slot.bind(&img, &store_dir, "vol-flush".to_string())
                .unwrap();

            let mut wbuf = vec![0u8; 512];
            wbuf[..11].copy_from_slice(b"FLUSH_OK_42");
            let vol = slot.v1_bound_mut().unwrap();
            let written = dispatch_io(vol, libublk::sys::UBLK_IO_OP_WRITE, 0, 1, &mut wbuf);
            assert_eq!(written, 512);
            assert_eq!(vol.stats.flushes, 0);

            // Linux blk-mq emits start_sector = u64::MAX and nr_sectors = 0 on empty flush barriers.
            let mut empty = [];
            let rc = dispatch_io(vol, libublk::sys::UBLK_IO_OP_FLUSH, u64::MAX, 0, &mut empty);
            assert_eq!(rc, 0);
            assert_eq!(vol.stats.flushes, 1);

            // Dirty page must now be flushed to the backing file on disk.
            let disk_bytes = fs::read(&img).unwrap();
            assert_eq!(&disk_bytes[..11], b"FLUSH_OK_42");

            // Overflowing start_sector on READ must still return -EINVAL.
            let mut rbuf = [0u8; 512];
            let read_rc = dispatch_io(vol, libublk::sys::UBLK_IO_OP_READ, u64::MAX, 1, &mut rbuf);
            assert_eq!(read_rc, -libc::EINVAL);
        }

        #[test]
        fn discard_and_write_zeroes_zero_pages_and_mark_cow_blocks() {
            let tmp = tempfile::tempdir().unwrap();
            let img = tmp.path().join("vol_trim.ext4");
            let store_dir = tmp.path().join("store");
            let size = 256 * 1024u64;
            // Fill entire image with 0xAA so zeroes are unmistakable.
            fs::write(&img, vec![0xAAu8; size as usize]).unwrap();

            let mut slot = SlotBacking::new(size, 131_072, 65_536, DEFAULT_MAX_DIRTY_BYTES);
            slot.bind(&img, &store_dir, "vol-trim".to_string()).unwrap();

            // 1. Sub-page DISCARD on sectors 1..3 (bytes 512..1536) inside prefetch window.
            // Notice io_buf is empty (DISCARD carries no payload buffer).
            let mut empty = [];
            let rc_disc = dispatch_io(
                slot.v1_bound_mut().unwrap(),
                libublk::sys::UBLK_IO_OP_DISCARD,
                1,
                2,
                &mut empty,
            );
            assert_eq!(rc_disc, 1024);

            // Surrounding bytes in page 0 remain 0xAA; discarded range reads as 0x00.
            let mut page0 = vec![0u8; PAGE_SIZE];
            assert_eq!(
                slot.v1_bound_mut().unwrap().read(0, PAGE_SIZE, &mut page0),
                PAGE_SIZE as i32
            );
            assert!(page0[0..512].iter().all(|&b| b == 0xAA));
            assert!(page0[512..1536].iter().all(|&b| b == 0));
            assert!(page0[1536..PAGE_SIZE].iter().all(|&b| b == 0xAA));

            // 2. Multi-page WRITE_ZEROES with FUA spanning the 128 KiB CoW block boundary
            //    (sectors 248..272 = bytes 126_976..139_264 = 12 KiB across block 0 and block 1).
            let rc_wz = dispatch_io(
                slot.v1_bound_mut().unwrap(),
                libublk::sys::UBLK_IO_OP_WRITE_ZEROES | libublk::sys::UBLK_IO_F_FUA,
                248,
                24,
                &mut empty,
            );
            assert_eq!(rc_wz, 24 * 512);
            let vol = slot.v1_bound().unwrap();
            assert_eq!(vol.stats.discards, 1);
            assert_eq!(vol.stats.write_zeroes, 1);
            assert_eq!(vol.stats.bytes_discarded, 1024);
            // FUA flushed H1 pages to disk and updated prefetch_buf.
            assert!(vol.dirty_pages.is_empty());
            assert!(vol.pending_cow_blocks.contains(&0));
            assert!(vol.pending_cow_blocks.contains(&1));

            // Verify persisted disk bytes & coherent prefetch buffer readback.
            let disk = fs::read(&img).unwrap();
            assert!(disk[0..512].iter().all(|&b| b == 0xAA));
            assert!(disk[512..1536].iter().all(|&b| b == 0));
            assert!(disk[1536..126_976].iter().all(|&b| b == 0xAA));
            assert!(disk[126_976..139_264].iter().all(|&b| b == 0));
            assert!(disk[139_264..].iter().all(|&b| b == 0xAA));

            let mut pf_check = vec![0u8; 2048];
            assert_eq!(
                slot.v1_bound_mut().unwrap().read(0, 2048, &mut pf_check),
                2048
            );
            assert!(pf_check[512..1536].iter().all(|&b| b == 0));

            // H2 CoW commit persists zeroed blocks into kelson-block.
            let (stats, _) = slot.commit_cow().unwrap();
            assert_eq!(stats.cow_commits, 1);
            let b0 = slot
                .v1_bound()
                .unwrap()
                .engine
                .read_block("vol-trim", 0)
                .unwrap();
            assert!(b0[512..1536].iter().all(|&b| b == 0));
            assert!(b0[126_976..131_072].iter().all(|&b| b == 0));
            let b1 = slot
                .v1_bound()
                .unwrap()
                .engine
                .read_block("vol-trim", 1)
                .unwrap();
            assert!(b1[0..8192].iter().all(|&b| b == 0));
            assert!(b1[8192..8200].iter().all(|&b| b == 0xAA));

            // Out-of-bounds DISCARD must return -EINVAL.
            let oob = dispatch_io(
                slot.v1_bound_mut().unwrap(),
                libublk::sys::UBLK_IO_OP_DISCARD,
                (size / 512) - 1,
                4,
                &mut empty,
            );
            assert_eq!(oob, -libc::EINVAL);
        }

        #[test]
        fn dirty_page_cap_triggers_auto_h1_flush_and_keeps_ram_bounded() {
            let tmp = tempfile::tempdir().unwrap();
            let img = tmp.path().join("vol_cap.ext4");
            let store_dir = tmp.path().join("store");
            let size = 256 * 1024u64;
            fs::write(&img, vec![0u8; size as usize]).unwrap();

            // Cap dirty RAM at 3 pages (12 KiB).
            let cap = 3 * PAGE_SIZE;
            let mut slot = SlotBacking::new(size, 131_072, 65_536, cap);
            slot.bind(&img, &store_dir, "vol-cap".to_string()).unwrap();

            let vol = slot.v1_bound_mut().unwrap();
            let page_a = vec![0x11u8; PAGE_SIZE];
            let page_b = vec![0x22u8; PAGE_SIZE];
            let page_c = vec![0x33u8; PAGE_SIZE];
            let page_d = vec![0x44u8; PAGE_SIZE];

            // Writes 1 & 2 stay in dirty_pages without triggering auto-flush.
            assert_eq!(vol.write(0, PAGE_SIZE, &page_a), PAGE_SIZE as i32);
            assert_eq!(vol.dirty_pages.len(), 1);
            assert_eq!(vol.stats.auto_flushes, 0);

            assert_eq!(vol.write(PAGE_SIZE, PAGE_SIZE, &page_b), PAGE_SIZE as i32);
            assert_eq!(vol.dirty_pages.len(), 2);
            assert_eq!(vol.stats.auto_flushes, 0);

            // Write 3 reaches 3 * PAGE_SIZE == cap -> triggers auto-H1 flush and empties dirty_pages!
            assert_eq!(
                vol.write(2 * PAGE_SIZE, PAGE_SIZE, &page_c),
                PAGE_SIZE as i32
            );
            assert!(vol.dirty_pages.is_empty());
            assert_eq!(vol.stats.auto_flushes, 1);
            assert_eq!(vol.stats.flushes, 1);

            // Verify backing disk & coherent prefetch buffer contain all 3 pages.
            let disk = fs::read(&img).unwrap();
            assert!(disk[0..PAGE_SIZE].iter().all(|&b| b == 0x11));
            assert!(disk[PAGE_SIZE..2 * PAGE_SIZE].iter().all(|&b| b == 0x22));
            assert!(
                disk[2 * PAGE_SIZE..3 * PAGE_SIZE]
                    .iter()
                    .all(|&b| b == 0x33)
            );
            let mut readback = vec![0u8; 3 * PAGE_SIZE];
            assert_eq!(
                vol.read(0, 3 * PAGE_SIZE, &mut readback),
                (3 * PAGE_SIZE) as i32
            );
            assert_eq!(&readback[..PAGE_SIZE], &page_a[..]);
            assert_eq!(&readback[PAGE_SIZE..2 * PAGE_SIZE], &page_b[..]);
            assert_eq!(&readback[2 * PAGE_SIZE..], &page_c[..]);

            // Write 4 stays buffered until cap is reached again.
            assert_eq!(
                vol.write(3 * PAGE_SIZE, PAGE_SIZE, &page_d),
                PAGE_SIZE as i32
            );
            assert_eq!(vol.dirty_pages.len(), 1);
            assert_eq!(vol.stats.auto_flushes, 1);

            // Large DISCARD spanning 8 pages (32 KiB > 12 KiB cap) flushes in bounded chunks.
            let mut empty = [];
            let disc_rc = dispatch_io(
                vol,
                libublk::sys::UBLK_IO_OP_DISCARD,
                0,
                (8 * PAGE_SIZE / 512) as u32,
                &mut empty,
            );
            assert_eq!(disc_rc, (8 * PAGE_SIZE) as i32);
            assert!(vol.dirty_pages.len() * PAGE_SIZE < cap);
            assert!(vol.stats.auto_flushes >= 3);
        }

        #[test]
        fn tiered_sparse_overlay_read_write_spill_discard_punch_hole_and_o_dirty_commit() {
            let tmp = tempfile::tempdir().unwrap();
            let store_dir = tmp.path().join("obj_store");
            let cache_dir = tmp.path().join("nvme_cache");
            let store_uri = format!("file://{}", store_dir.display());
            let vol_size: u64 = 16 * CHUNK_SIZE as u64; // 1 MiB (16 × 64 KiB chunks)

            // Cap ram_dirty at 2 chunks (128 KiB) to exercise auto-spill to sparse spill_file!
            let tiered_ctx = UblkTieredContext::new(
                Some(store_uri.clone()),
                cache_dir.clone(),
                4 * CHUNK_SIZE,
                64 * CHUNK_SIZE as u64,
            )
            .unwrap();

            let slot0 = Arc::new(Mutex::new(SlotBacking::new_indexed(
                0,
                vol_size,
                131_072,
                0,
                2 * CHUNK_SIZE,
            )));
            slot0.lock().unwrap().dev_path = "/tmp/ublkb-tiered-test0".to_string();
            let (_, init_ver) = slot0
                .lock()
                .unwrap()
                .bind_tiered(
                    &tiered_ctx,
                    None,
                    "vol-tiered".to_string(),
                    None,
                    None,
                    true,
                )
                .unwrap();
            assert!(!init_ver.is_empty());

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();

            rt.block_on(async {
                // 1. Cold read of sparse empty volume returns all zeros without touching store.
                let mut rbuf = vec![0xFFu8; 4096];
                let rc = handle_io_async(
                    libublk::sys::UBLK_IO_OP_READ,
                    0,
                    8,
                    &mut rbuf,
                    &slot0,
                    &tiered_ctx.fetcher,
                    None,
                )
                .await;
                assert_eq!(rc, 4096);
                assert!(rbuf.iter().all(|&b| b == 0));

                // 2. Write 3 distinct chunks -> chunk 0 & 1 trigger auto-spill on chunk 1!
                let mut c0 = vec![0x11u8; CHUNK_SIZE];
                let mut c1 = vec![0x22u8; CHUNK_SIZE];
                let mut c5 = vec![0x55u8; CHUNK_SIZE];
                assert_eq!(
                    handle_io_async(
                        libublk::sys::UBLK_IO_OP_WRITE,
                        0,
                        (CHUNK_SIZE / 512) as u32,
                        &mut c0,
                        &slot0,
                        &tiered_ctx.fetcher,
                        None,
                    )
                    .await,
                    CHUNK_SIZE as i32
                );
                assert_eq!(
                    slot0
                        .lock()
                        .unwrap()
                        .tiered_bound()
                        .unwrap()
                        .ram_dirty
                        .len(),
                    1
                );
                assert_eq!(
                    handle_io_async(
                        libublk::sys::UBLK_IO_OP_WRITE,
                        (CHUNK_SIZE / 512) as u64,
                        (CHUNK_SIZE / 512) as u32,
                        &mut c1,
                        &slot0,
                        &tiered_ctx.fetcher,
                        None,
                    )
                    .await,
                    CHUNK_SIZE as i32
                );
                // Reached 2 * CHUNK_SIZE cap -> auto-spilled to spill_file, ram_dirty emptied!
                {
                    let g = slot0.lock().unwrap();
                    let ov = g.tiered_bound().unwrap();
                    assert!(ov.ram_dirty.is_empty());
                    assert_eq!(ov.stats.auto_flushes, 1);
                    assert!(bit_get(&ov.dirty_bitmap, 0));
                    assert!(bit_get(&ov.dirty_bitmap, 1));
                    assert!(ov.spill_file.metadata().unwrap().len() >= 2 * CHUNK_SIZE as u64);
                }

                // Write chunk 5 + cross-chunk partial write at end of chunk 0 into start of chunk 1.
                assert_eq!(
                    handle_io_async(
                        libublk::sys::UBLK_IO_OP_WRITE,
                        (5 * CHUNK_SIZE / 512) as u64,
                        (CHUNK_SIZE / 512) as u32,
                        &mut c5,
                        &slot0,
                        &tiered_ctx.fetcher,
                        None,
                    )
                    .await,
                    CHUNK_SIZE as i32
                );
                let mut cross = vec![0x99u8; 1024];
                assert_eq!(
                    handle_io_async(
                        libublk::sys::UBLK_IO_OP_WRITE,
                        ((CHUNK_SIZE - 512) / 512) as u64,
                        2,
                        &mut cross,
                        &slot0,
                        &tiered_ctx.fetcher,
                        None,
                    )
                    .await,
                    1024
                );

                // Verify merged readback across spill + ram_dirty before commit.
                let mut verify_cross = vec![0u8; 2048];
                assert_eq!(
                    handle_io_async(
                        libublk::sys::UBLK_IO_OP_READ,
                        ((CHUNK_SIZE - 1024) / 512) as u64,
                        4,
                        &mut verify_cross,
                        &slot0,
                        &tiered_ctx.fetcher,
                        None,
                    )
                    .await,
                    2048
                );
                assert!(verify_cross[0..512].iter().all(|&b| b == 0x11));
                assert!(verify_cross[512..1536].iter().all(|&b| b == 0x99));
                assert!(verify_cross[1536..2048].iter().all(|&b| b == 0x22));

                // 3. H2 commit_tiered: packs ONLY the 3 dirty chunks into 1 segment PUT,
                //    publishes TieredVolumeManifest + cas_head, clears bitmaps & truncates spill_file!
                let c1_res = slot0
                    .lock()
                    .unwrap()
                    .commit_tiered(true, None, true)
                    .unwrap();
                assert_eq!(c1_res.dirty_chunks, 3);
                assert!(c1_res.uploaded_bytes > 0);
                {
                    let g = slot0.lock().unwrap();
                    let ov = g.tiered_bound().unwrap();
                    assert_eq!(ov.base_manifest.chunks.len(), 3);
                    assert_eq!(ov.spill_file.metadata().unwrap().len(), 0);
                    assert!(union_set_bits(&ov.dirty_bitmap, &ov.zeroed_bitmap).is_empty());
                }

                // 4. Full aligned DISCARD of chunk 1 + sub-chunk WRITE_ZEROES inside chunk 5
                //    + writing an all-zero chunk at chunk 8 (dropped via ZERO_CHUNK_HASH!).
                let mut empty = [];
                assert_eq!(
                    handle_io_async(
                        libublk::sys::UBLK_IO_OP_DISCARD,
                        (CHUNK_SIZE / 512) as u64,
                        (CHUNK_SIZE / 512) as u32,
                        &mut empty,
                        &slot0,
                        &tiered_ctx.fetcher,
                        None,
                    )
                    .await,
                    CHUNK_SIZE as i32
                );
                assert!(bit_get(
                    &slot0.lock().unwrap().tiered_bound().unwrap().zeroed_bitmap,
                    1
                ));

                // Sub-chunk WRITE_ZEROES of first 512B of chunk 5 (FUA flush).
                assert_eq!(
                    handle_io_async(
                        libublk::sys::UBLK_IO_OP_WRITE_ZEROES | libublk::sys::UBLK_IO_F_FUA,
                        (5 * CHUNK_SIZE / 512) as u64,
                        1,
                        &mut empty,
                        &slot0,
                        &tiered_ctx.fetcher,
                        None,
                    )
                    .await,
                    512
                );
                // Write all-zero 64 KiB chunk at chunk 8 -> must be dropped on commit!
                let mut zeros = vec![0u8; CHUNK_SIZE];
                assert_eq!(
                    handle_io_async(
                        libublk::sys::UBLK_IO_OP_WRITE,
                        (8 * CHUNK_SIZE / 512) as u64,
                        (CHUNK_SIZE / 512) as u32,
                        &mut zeros,
                        &slot0,
                        &tiered_ctx.fetcher,
                        None,
                    )
                    .await,
                    CHUNK_SIZE as i32
                );

                // Commit generation 2: chunk 1 removed, chunk 8 dropped (ZERO_CHUNK_HASH),
                // chunk 5 updated, chunk 0 untouched!
                let c2_res = slot0
                    .lock()
                    .unwrap()
                    .commit_tiered(true, None, true)
                    .unwrap();
                assert_eq!(c2_res.dirty_chunks, 3);
                assert_ne!(c2_res.manifest_version_id, c1_res.manifest_version_id);
                {
                    let g = slot0.lock().unwrap();
                    let ov = g.tiered_bound().unwrap();
                    assert!(ov.base_manifest.chunks.contains_key(&0));
                    assert!(!ov.base_manifest.chunks.contains_key(&1));
                    assert!(ov.base_manifest.chunks.contains_key(&5));
                    assert!(!ov.base_manifest.chunks.contains_key(&8));
                }

                // 5. Bind a completely fresh cold slot on a fresh UblkTieredContext (empty RAM & NVMe)
                //    and verify demand-paged remote range-GET reads exact committed bytes!
                let cold_cache = tmp.path().join("cold_nvme");
                let cold_ctx = UblkTieredContext::new(
                    Some(store_uri.clone()),
                    cold_cache,
                    4 * CHUNK_SIZE,
                    64 * CHUNK_SIZE as u64,
                )
                .unwrap();
                let slot1 = Arc::new(Mutex::new(SlotBacking::new_indexed(
                    1,
                    vol_size,
                    131_072,
                    0,
                    DEFAULT_MAX_DIRTY_BYTES,
                )));
                slot1
                    .lock()
                    .unwrap()
                    .bind_tiered(&cold_ctx, None, "vol-tiered".to_string(), None, None, false)
                    .unwrap();

                let mut chk0 = vec![0u8; CHUNK_SIZE];
                assert_eq!(
                    handle_io_async(
                        libublk::sys::UBLK_IO_OP_READ,
                        0,
                        (CHUNK_SIZE / 512) as u32,
                        &mut chk0,
                        &slot1,
                        &cold_ctx.fetcher,
                        None,
                    )
                    .await,
                    CHUNK_SIZE as i32
                );
                assert!(chk0[..CHUNK_SIZE - 512].iter().all(|&b| b == 0x11));
                assert!(chk0[CHUNK_SIZE - 512..].iter().all(|&b| b == 0x99));

                let mut chk1 = vec![0xFFu8; CHUNK_SIZE];
                assert_eq!(
                    handle_io_async(
                        libublk::sys::UBLK_IO_OP_READ,
                        (CHUNK_SIZE / 512) as u64,
                        (CHUNK_SIZE / 512) as u32,
                        &mut chk1,
                        &slot1,
                        &cold_ctx.fetcher,
                        None,
                    )
                    .await,
                    CHUNK_SIZE as i32
                );
                assert!(chk1.iter().all(|&b| b == 0));

                let mut chk5 = vec![0u8; CHUNK_SIZE];
                assert_eq!(
                    handle_io_async(
                        libublk::sys::UBLK_IO_OP_READ,
                        (5 * CHUNK_SIZE / 512) as u64,
                        (CHUNK_SIZE / 512) as u32,
                        &mut chk5,
                        &slot1,
                        &cold_ctx.fetcher,
                        None,
                    )
                    .await,
                    CHUNK_SIZE as i32
                );
                assert!(chk5[..512].iter().all(|&b| b == 0));
                assert!(chk5[512..].iter().all(|&b| b == 0x55));
            });
        }

        #[test]
        fn tiered_async_io_does_not_block_concurrent_tags_and_coalesces_cold_misses() {
            use kelson_core::{InMemoryObjectStore, ObjectMeta, ObjectStore, StoreStats};

            struct DelayedStore {
                inner: InMemoryObjectStore,
                range_calls: AtomicU64,
                delay: Duration,
            }
            impl ObjectStore for DelayedStore {
                fn put(&self, key: &str, data: Vec<u8>) -> kelson_core::Result<ObjectMeta> {
                    self.inner.put(key, data)
                }
                fn get(&self, key: &str) -> kelson_core::Result<(Vec<u8>, ObjectMeta)> {
                    self.inner.get(key)
                }
                fn get_range(
                    &self,
                    key: &str,
                    range: std::ops::Range<u64>,
                ) -> kelson_core::Result<Vec<u8>> {
                    self.range_calls.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(self.delay);
                    self.inner.get_range(key, range)
                }
                fn put_if_absent(
                    &self,
                    key: &str,
                    data: Vec<u8>,
                ) -> kelson_core::Result<ObjectMeta> {
                    self.inner.put_if_absent(key, data)
                }
                fn put_if_match(
                    &self,
                    key: &str,
                    expected_etag: &str,
                    data: Vec<u8>,
                ) -> kelson_core::Result<ObjectMeta> {
                    self.inner.put_if_match(key, expected_etag, data)
                }
                fn delete(&self, key: &str) -> kelson_core::Result<bool> {
                    self.inner.delete(key)
                }
                fn list_prefix(&self, prefix: &str) -> kelson_core::Result<Vec<ObjectMeta>> {
                    self.inner.list_prefix(prefix)
                }
                fn exists(&self, key: &str) -> kelson_core::Result<bool> {
                    self.inner.exists(key)
                }
                fn stats(&self) -> StoreStats {
                    self.inner.stats()
                }
                fn reset_stats(&self) {
                    self.inner.reset_stats();
                }
            }

            let delayed = Arc::new(DelayedStore {
                inner: InMemoryObjectStore::new(),
                range_calls: AtomicU64::new(0),
                delay: Duration::from_millis(60),
            });
            let vol_size = 4 * CHUNK_SIZE as u64;
            let raw_c0 = vec![0xABu8; CHUNK_SIZE];
            let h0 = *blake3::hash(&raw_c0).as_bytes();

            let writer_store =
                TieredChunkStore::in_memory(delayed.clone(), 4 * CHUNK_SIZE).unwrap();
            let locs = writer_store.put_segment(&[(h0, raw_c0.clone())]).unwrap();
            let mut manifest = TieredVolumeManifest::empty("vol-async", vol_size);
            manifest.chunks.insert(0, locs[0]);
            manifest.finalize_version_id();

            // Cold reader chunk store (RAM empty, no NVMe) so chunk 0 must hit `DelayedStore::get_range`.
            let cold_store =
                Arc::new(TieredChunkStore::in_memory(delayed.clone(), 4 * CHUNK_SIZE).unwrap());
            let tmp = tempfile::tempdir().unwrap();
            let overlay = TieredSlotOverlay::open(
                "/tmp/ublkb-async".to_string(),
                "vol-async".to_string(),
                1,
                vol_size,
                DEFAULT_MAX_DIRTY_BYTES,
                Arc::new(manifest),
                cold_store,
                FenceToken(1),
                tmp.path().join("slot_0.dirty"),
            )
            .unwrap();
            let slot = Arc::new(Mutex::new(SlotBacking {
                slot_idx: 0,
                dev_path: "/tmp/ublkb-async".to_string(),
                size_bytes: vol_size,
                block_bytes: 131_072,
                prefetch_bytes: 0,
                max_dirty_bytes: DEFAULT_MAX_DIRTY_BYTES,
                bound: Some(BoundSlot::Tiered(overlay)),
            }));
            let fetcher = Arc::new(AsyncChunkFetcher::new(2).unwrap());

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();

            rt.block_on(async {
                let local = tokio::task::LocalSet::new();
                local
                    .run_until(async {
                        // Spawn 8 concurrent tasks reading cold chunk 0 on the SAME LocalSet
                        // (identical to libublk's single-threaded queue loop!) PLUS 1 task reading
                        // sparse zero chunk 2 which must finish immediately without waiting 60 ms!
                        let mut cold_tasks = Vec::new();
                        for _ in 0..8 {
                            let s = Arc::clone(&slot);
                            let f = Arc::clone(&fetcher);
                            cold_tasks.push(tokio::task::spawn_local(async move {
                                let mut buf = vec![0u8; 4096];
                                let rc = handle_io_async(
                                    libublk::sys::UBLK_IO_OP_READ,
                                    0,
                                    8,
                                    &mut buf,
                                    &s,
                                    &f,
                                    None,
                                )
                                .await;
                                assert_eq!(rc, 4096);
                                assert!(buf.iter().all(|&b| b == 0xAB));
                            }));
                        }

                        // Yield once so cold tasks drop the slot lock and park on oneshot.
                        tokio::task::yield_now().await;

                        // Sparse chunk 2 read MUST complete immediately (< 30 ms, well under 60 ms delay)!
                        let t0 = Instant::now();
                        let mut zbuf = vec![0xFFu8; 4096];
                        let zrc = handle_io_async(
                            libublk::sys::UBLK_IO_OP_READ,
                            (2 * CHUNK_SIZE / 512) as u64,
                            8,
                            &mut zbuf,
                            &slot,
                            &fetcher,
                            None,
                        )
                        .await;
                        let sparse_elapsed = t0.elapsed();
                        assert_eq!(zrc, 4096);
                        assert!(zbuf.iter().all(|&b| b == 0));
                        assert!(
                            sparse_elapsed < Duration::from_millis(40),
                            "sparse chunk read was blocked by cold remote fetch ({sparse_elapsed:?})"
                        );

                        for t in cold_tasks {
                            t.await.unwrap();
                        }
                        assert_eq!(
                            delayed.range_calls.load(Ordering::SeqCst),
                            1,
                            "8 concurrent cold tag misses must coalesce into 1 remote get_range"
                        );
                        assert!(fetcher.coalesced.load(Ordering::Relaxed) >= 1);
                    })
                    .await;
            });
        }

        #[test]
        fn control_rpc_tiered_bind_commit_stats_status_and_unbind_roundtrip() {
            let tmp = tempfile::tempdir().unwrap();
            let store_dir = tmp.path().join("rpc_store");
            let cache_dir = tmp.path().join("rpc_cache");
            let store_uri = format!("file://{}", store_dir.display());
            let vol_size = 4 * CHUNK_SIZE as u64;

            let tiered_ctx = UblkTieredContext::new(
                Some(store_uri),
                cache_dir,
                4 * CHUNK_SIZE,
                16 * CHUNK_SIZE as u64,
            )
            .unwrap();
            let slot = Arc::new(Mutex::new(SlotBacking::new_indexed(
                0,
                vol_size,
                131_072,
                0,
                DEFAULT_MAX_DIRTY_BYTES,
            )));
            slot.lock().unwrap().dev_path = "/dev/ublkb99".to_string();
            let slots = vec![slot];
            let stop_flag = AtomicBool::new(false);

            let run_rpc = |json_str: &str| -> serde_json::Value {
                let req: ControlRequest = serde_json::from_str(json_str).unwrap();
                let (resp, _) = handle_control_request(req, &slots, &tiered_ctx, &stop_flag);
                serde_json::to_value(resp).unwrap()
            };

            let r_bind = run_rpc(
                r#"{"op":"bind_tiered","slot":0,"vol_id":"ws-rpc","create_if_missing":true}"#,
            );
            assert_eq!(r_bind["status"], "ok");
            assert_eq!(r_bind["dev_path"], "/dev/ublkb99");
            assert!(r_bind["manifest_version_id"].as_str().is_some());

            let r_status = run_rpc(r#"{"op":"status"}"#);
            assert_eq!(r_status["status"], "ok");
            assert_eq!(r_status["slot_statuses"][0]["mode"], "tiered");

            let r_stats = run_rpc(r#"{"op":"stats_tiered","slot":0}"#);
            assert_eq!(r_stats["status"], "ok");
            assert_eq!(r_stats["stats_tiered"]["vol_id"], "ws-rpc");
            assert!(r_stats["cache_stats"].is_object());

            let r_commit = run_rpc(r#"{"op":"commit_tiered","slot":0,"update_head":true}"#);
            assert_eq!(r_commit["status"], "ok");
            assert_eq!(r_commit["dirty_chunks"], 0);
            assert_eq!(r_commit["uploaded_bytes"], 0);
            assert!(r_commit["manifest_version_id"].as_str().is_some());
            assert!(r_commit["commit_ms"].as_f64().is_some());

            let r_unbind = run_rpc(r#"{"op":"unbind_tiered","slot":0,"flush_dirty":false}"#);
            assert_eq!(r_unbind["status"], "ok");
            assert!(r_unbind["stats_tiered"].is_object());

            let r_status2 = run_rpc(r#"{"op":"status"}"#);
            assert_eq!(r_status2["slot_statuses"][0]["mode"], "unbound");
        }

        #[test]
        fn tiered_punch_hole_reclaims_spill_blocks_and_unchanged_rewrite_skips_upload() {
            use std::os::unix::fs::MetadataExt;

            let tmp = tempfile::tempdir().unwrap();
            let store_dir = tmp.path().join("store");
            let cache_dir = tmp.path().join("cache");
            let store_uri = format!("file://{}", store_dir.display());
            let vol_size: u64 = 16 * CHUNK_SIZE as u64;

            let tiered_ctx = UblkTieredContext::new(
                Some(store_uri),
                cache_dir,
                8 * CHUNK_SIZE,
                64 * CHUNK_SIZE as u64,
            )
            .unwrap();
            let slot = Arc::new(Mutex::new(SlotBacking::new_indexed(
                0,
                vol_size,
                131_072,
                0,
                DEFAULT_MAX_DIRTY_BYTES,
            )));
            slot.lock()
                .unwrap()
                .bind_tiered(&tiered_ctx, None, "vol-punch".to_string(), None, None, true)
                .unwrap();

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                // Write 4 chunks and H1-flush them to spill_file.
                let mut payload = vec![0x77u8; 4 * CHUNK_SIZE];
                assert_eq!(
                    handle_io_async(
                        libublk::sys::UBLK_IO_OP_WRITE | libublk::sys::UBLK_IO_F_FUA,
                        0,
                        (4 * CHUNK_SIZE / 512) as u32,
                        &mut payload,
                        &slot,
                        &tiered_ctx.fetcher,
                        None,
                    )
                    .await,
                    (4 * CHUNK_SIZE) as i32
                );
                let blocks_before = slot
                    .lock()
                    .unwrap()
                    .tiered_bound()
                    .unwrap()
                    .spill_file
                    .metadata()
                    .unwrap()
                    .blocks();
                assert!(blocks_before > 0);

                // Aligned 64 KiB DISCARD of chunks 1..3 (128 KiB) punches holes in spill_file!
                let mut empty = [];
                assert_eq!(
                    handle_io_async(
                        libublk::sys::UBLK_IO_OP_DISCARD,
                        (CHUNK_SIZE / 512) as u64,
                        (2 * CHUNK_SIZE / 512) as u32,
                        &mut empty,
                        &slot,
                        &tiered_ctx.fetcher,
                        None,
                    )
                    .await,
                    (2 * CHUNK_SIZE) as i32
                );
                let blocks_after = slot
                    .lock()
                    .unwrap()
                    .tiered_bound()
                    .unwrap()
                    .spill_file
                    .metadata()
                    .unwrap()
                    .blocks();
                assert!(
                    blocks_after < blocks_before,
                    "expected FALLOC_FL_PUNCH_HOLE to reclaim spill blocks ({blocks_after} vs {blocks_before})"
                );

                // Commit generation 1 (chunks 0 & 3 persisted).
                let c1 = slot
                    .lock()
                    .unwrap()
                    .commit_tiered(true, None, true)
                    .unwrap();
                assert!(c1.uploaded_bytes > 0);

                // Overwrite chunk 0 with IDENTICAL bytes -> commit_cow skips upload (0 bytes)!
                let mut same_c0 = vec![0x77u8; CHUNK_SIZE];
                assert_eq!(
                    handle_io_async(
                        libublk::sys::UBLK_IO_OP_WRITE,
                        0,
                        (CHUNK_SIZE / 512) as u32,
                        &mut same_c0,
                        &slot,
                        &tiered_ctx.fetcher,
                        None,
                    )
                    .await,
                    CHUNK_SIZE as i32
                );
                let c2 = slot
                    .lock()
                    .unwrap()
                    .commit_tiered(true, None, true)
                    .unwrap();
                assert_eq!(c2.dirty_chunks, 1);
                assert_eq!(
                    c2.uploaded_bytes, 0,
                    "unchanged content rewrite must upload 0 bytes"
                );
            });
        }

        #[test]
        fn bind_control_socket_secure_sets_0600_atomically_and_replaces_stale_socket() {
            let tmp = tempfile::tempdir().unwrap();
            let sock_dir = tmp.path().join("ctrl");
            let sock_path = sock_dir.join("ublkd.sock");

            // Create a stale socket first to verify atomic rename replacement.
            fs::create_dir_all(&sock_dir).unwrap();
            fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o755)).unwrap();
            let stale = UnixListener::bind(&sock_path).unwrap();
            drop(stale);

            let listener = bind_control_socket_secure(&sock_path).unwrap();
            let dir_mode = fs::metadata(&sock_dir).unwrap().permissions().mode() & 0o777;
            let sock_mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "control dir must be tightened to 0700");
            assert_eq!(sock_mode, 0o600, "control socket must have 0600 mode");

            // Verify staging directory was cleaned up.
            let entries: Vec<_> = fs::read_dir(&sock_dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert_eq!(entries, vec!["ublkd.sock".to_string()]);

            // Verify live listener accepts connections on the atomically installed path.
            listener.set_nonblocking(true).unwrap();
            let _client = UnixStream::connect(&sock_path).unwrap();
            let (_srv, _) = listener.accept().unwrap();
        }

        #[test]
        fn control_worker_gate_enforces_cap_and_releases_on_drop() {
            let gate = ControlWorkerGate::new(MAX_CONTROL_WORKERS);
            let mut permits = Vec::with_capacity(MAX_CONTROL_WORKERS);
            for _ in 0..MAX_CONTROL_WORKERS {
                permits.push(gate.try_acquire().expect("permit within cap"));
            }
            assert_eq!(gate.active_count(), MAX_CONTROL_WORKERS);
            assert!(
                gate.try_acquire().is_none(),
                "must reject connections once MAX_CONTROL_WORKERS ({MAX_CONTROL_WORKERS}) reached"
            );
            permits.pop();
            assert_eq!(gate.active_count(), MAX_CONTROL_WORKERS - 1);
            let p = gate
                .try_acquire()
                .expect("dropping a permit must free capacity");
            assert_eq!(gate.active_count(), MAX_CONTROL_WORKERS);
            drop(p);
            drop(permits);
            assert_eq!(gate.active_count(), 0);
        }

        #[test]
        fn commit_tiered_with_update_head_saves_manifest_only_once() {
            use kelson_core::{InMemoryObjectStore, ObjectStore};

            let tmp = tempfile::tempdir().unwrap();
            let obj = Arc::new(InMemoryObjectStore::new());
            let cs = Arc::new(TieredChunkStore::in_memory(obj.clone(), 4 * CHUNK_SIZE).unwrap());
            let vol_size = 4 * CHUNK_SIZE as u64;
            let mut base = TieredVolumeManifest::empty("vol-single-save", vol_size);
            base.finalize_version_id();
            let mut overlay = TieredSlotOverlay::open(
                "/dev/ublkb-test".to_string(),
                "vol-single-save".to_string(),
                1,
                vol_size,
                DEFAULT_MAX_DIRTY_BYTES,
                Arc::new(base),
                cs,
                FenceToken(0),
                tmp.path().join("slot_single.dirty"),
            )
            .unwrap();

            overlay.ram_dirty.insert(0, Box::new([0x42u8; CHUNK_SIZE]));
            bit_set(&mut overlay.dirty_bitmap, 0);
            obj.reset_stats();

            let res = overlay.commit_tiered(true, None, true).unwrap();
            assert_eq!(res.dirty_chunks, 1);
            // Expect exactly 3 PUTs: 1 segment + 1 manifest + 1 head CAS (NEVER a 2nd manifest PUT).
            assert_eq!(
                obj.stats().puts,
                3,
                "commit_tiered(update_head=true) must perform 1 segment + 1 manifest + 1 head PUT (no double save_manifest)"
            );
        }

        #[test]
        fn tiered_context_caps_stores_by_uri_with_lru_and_deduplicates_concurrent_opens() {
            let tmp = tempfile::tempdir().unwrap();
            let nvme_dir = tmp.path().join("nvme");
            let ctx = Arc::new(
                UblkTieredContext::new(None, nvme_dir, 4 * CHUNK_SIZE, 1024 * 1024).unwrap(),
            );

            // 1. Concurrent opens of the exact same URI must serialize and share one Arc instance.
            let shared_dir = tmp.path().join("store_shared");
            fs::create_dir_all(&shared_dir).unwrap();
            let shared_uri = format!("file://{}", shared_dir.display());
            let mut handles = Vec::new();
            for _ in 0..8 {
                let ctx_c = Arc::clone(&ctx);
                let uri_c = shared_uri.clone();
                handles.push(std::thread::spawn(move || {
                    ctx_c.resolve_store(Some(&uri_c)).unwrap()
                }));
            }
            let opened: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            for s in &opened[1..] {
                assert!(
                    Arc::ptr_eq(&opened[0], s),
                    "concurrent resolve_store for same URI must return identical Arc<TieredChunkStore>"
                );
            }

            // 2. Opening > MAX_CACHED_STORES_BY_URI distinct URIs must enforce cap and LRU eviction.
            let mut uris = vec![shared_uri.clone()];
            for i in 1..(MAX_CACHED_STORES_BY_URI + 5) {
                let d = tmp.path().join(format!("store_{i}"));
                fs::create_dir_all(&d).unwrap();
                let u = format!("file://{}", d.display());
                // Touch `shared_uri` halfway through so it stays hot and isn't evicted as LRU!
                if i == MAX_CACHED_STORES_BY_URI / 2 {
                    let _ = ctx.resolve_store(Some(&shared_uri)).unwrap();
                }
                let _ = ctx.resolve_store(Some(&u)).unwrap();
                uris.push(u);
            }
            let cache = ctx.stores_by_uri.lock().unwrap();
            assert_eq!(
                cache.len(),
                MAX_CACHED_STORES_BY_URI,
                "stores_by_uri must stay capped at MAX_CACHED_STORES_BY_URI ({MAX_CACHED_STORES_BY_URI})"
            );
            assert!(
                cache.contains_key(&shared_uri),
                "recently touched URI must remain in LRU cache"
            );
            assert!(
                !cache.contains_key(&uris[1]),
                "oldest untouched URI must have been evicted by LRU"
            );
            assert!(
                cache.contains_key(uris.last().unwrap()),
                "most recently inserted URI must remain in LRU cache"
            );
        }

        #[test]
        fn control_rpc_releases_slot_lock_before_flush_block_dev_cache() {
            let tmp = tempfile::tempdir().unwrap();
            let img = tmp.path().join("flat.ext4");
            let flat_store = tmp.path().join("flat_store");
            let tiered_store = tmp.path().join("tiered_store");
            let cache_dir = tmp.path().join("cache");
            let vol_size = 4 * CHUNK_SIZE as u64;
            fs::write(&img, vec![0u8; vol_size as usize]).unwrap();

            let tiered_ctx = UblkTieredContext::new(
                Some(format!("file://{}", tiered_store.display())),
                cache_dir,
                4 * CHUNK_SIZE,
                16 * CHUNK_SIZE as u64,
            )
            .unwrap();
            let slot = Arc::new(Mutex::new(SlotBacking::new_indexed(
                0,
                vol_size,
                131_072,
                0,
                DEFAULT_MAX_DIRTY_BYTES,
            )));
            slot.lock().unwrap().dev_path = "/dev/ublkb-deadlock-test".to_string();
            let slots = vec![Arc::clone(&slot)];
            let stop_flag = AtomicBool::new(false);

            let flush_calls = Arc::new(AtomicU64::new(0));
            let lock_was_free = Arc::new(AtomicBool::new(true));
            let slot_for_hook = Arc::clone(&slot);
            let calls_for_hook = Arc::clone(&flush_calls);
            let free_for_hook = Arc::clone(&lock_was_free);
            let _hook_guard = test_hooks::install_flush_hook(move |dev_path| {
                assert_eq!(dev_path, "/dev/ublkb-deadlock-test");
                calls_for_hook.fetch_add(1, Ordering::SeqCst);
                // If `slot.lock()` were still held here (AB-BA BLKFLSBUF deadlock),
                // `try_lock()` would fail with WouldBlock!
                if slot_for_hook.try_lock().is_err() {
                    free_for_hook.store(false, Ordering::SeqCst);
                }
            });

            let run_rpc = |req: ControlRequest| -> serde_json::Value {
                let (resp, _) = handle_control_request(req, &slots, &tiered_ctx, &stop_flag);
                serde_json::to_value(resp).unwrap()
            };

            let r_bind = run_rpc(ControlRequest::Bind {
                slot: 0,
                image: img.clone(),
                vol_store: flat_store,
                vol_id: "vol-flat-lock".to_string(),
            });
            assert_eq!(r_bind["status"], "ok");

            let r_unbind = run_rpc(ControlRequest::Unbind {
                slot: 0,
                flush_dirty: false,
            });
            assert_eq!(r_unbind["status"], "ok");

            let r_bind_tiered = run_rpc(ControlRequest::BindTiered {
                slot: 0,
                store_uri: None,
                vol_id: "vol-tiered-lock".to_string(),
                manifest_version_id: None,
                fence_token: None,
                create_if_missing: true,
            });
            assert_eq!(r_bind_tiered["status"], "ok");

            let r_unbind_tiered = run_rpc(ControlRequest::UnbindTiered {
                slot: 0,
                flush_dirty: false,
            });
            assert_eq!(r_unbind_tiered["status"], "ok");

            // Unbinding an already-unbound slot must not spuriously invoke BLKFLSBUF.
            let r_unbind_noop = run_rpc(ControlRequest::UnbindTiered {
                slot: 0,
                flush_dirty: false,
            });
            assert_eq!(r_unbind_noop["status"], "ok");

            assert!(
                lock_was_free.load(Ordering::SeqCst),
                "slot.lock() must be released before calling flush_block_dev_cache"
            );
            assert_eq!(
                flush_calls.load(Ordering::SeqCst),
                4,
                "expected 4 lock-free flush_block_dev_cache calls across bind/unbind/bind_tiered/unbind_tiered"
            );
        }

        #[test]
        fn tiered_commit_strictly_increments_fence_enforces_zero_dirty_fencing_and_persists_empty_manifest()
         {
            let tmp = tempfile::tempdir().unwrap();
            let store_dir = tmp.path().join("fence_store");
            let cache_dir = tmp.path().join("fence_cache");
            let store_uri = format!("file://{}", store_dir.display());
            let vol_size = 4 * CHUNK_SIZE as u64;

            let ctx = UblkTieredContext::new(
                Some(store_uri),
                cache_dir,
                4 * CHUNK_SIZE,
                16 * CHUNK_SIZE as u64,
            )
            .unwrap();
            let obj_store = ctx.resolve_store(None).unwrap().object_store().clone();

            // 1. create_if_missing must immediately persist the initial empty manifest in `tm/*`
            //    so callers never receive an unsaved phantom manifest_version_id.
            let mut slot_a =
                SlotBacking::new_indexed(0, vol_size, 131_072, 0, DEFAULT_MAX_DIRTY_BYTES);
            let (_, init_ver) = slot_a
                .bind_tiered(&ctx, None, "vol-fence".to_string(), None, None, true)
                .unwrap();
            let loaded_init =
                TieredVolumeManifest::load_manifest(obj_store.as_ref(), &VersionId::new(&init_ver))
                    .expect("create_if_missing manifest must exist in tm/*");
            assert_eq!(loaded_init.volume_id, "vol-fence");

            // Also verify direct TieredSlotOverlay::open + zero-dirty commit(update_head=false)
            // persists an unsaved base_manifest to tm/*.
            {
                let unsaved_base = TieredVolumeManifest::empty("vol-unsaved", vol_size);
                let mut direct_ov = TieredSlotOverlay::open(
                    "/tmp/dev-direct".to_string(),
                    "vol-unsaved".to_string(),
                    99,
                    vol_size,
                    DEFAULT_MAX_DIRTY_BYTES,
                    Arc::new(unsaved_base),
                    ctx.resolve_store(None).unwrap(),
                    FenceToken(0),
                    tmp.path().join("direct_slot.dirty"),
                )
                .unwrap();
                let res = direct_ov.commit_tiered(false, None, true).unwrap();
                let loaded = TieredVolumeManifest::load_manifest(
                    obj_store.as_ref(),
                    &VersionId::new(&res.manifest_version_id),
                )
                .expect("zero-dirty commit(update_head=false) must persist base_manifest");
                assert_eq!(loaded.volume_id, "vol-unsaved");
            }

            // 2. First dirty commit from Writer A creates head and strictly advances fence_token.
            {
                let Some(BoundSlot::Tiered(ov)) = slot_a.bound.as_mut() else {
                    panic!("expected tiered slot");
                };
                ov.ram_dirty.insert(0, Box::new([0x11u8; CHUNK_SIZE]));
                bit_set(&mut ov.dirty_bitmap, 0);
            }
            let c1 = slot_a.commit_tiered(true, Some(0), true).unwrap();
            let (h1, _) = TieredVolumeManifest::load_head(obj_store.as_ref(), "vol-fence").unwrap();
            let m1 = TieredVolumeManifest::load_manifest(
                obj_store.as_ref(),
                &VersionId::new(&c1.manifest_version_id),
            )
            .unwrap();
            assert!(h1.fence_token.0 >= 1);
            assert_eq!(m1.fence_token, h1.fence_token);
            assert_eq!(slot_a.tiered_bound().unwrap().fence_token, h1.fence_token);

            // Bind Zombie Writer B at h1's fence BEFORE Writer A advances to h2!
            let mut slot_b =
                SlotBacking::new_indexed(1, vol_size, 131_072, 0, DEFAULT_MAX_DIRTY_BYTES);
            slot_b
                .bind_tiered(&ctx, None, "vol-fence".to_string(), None, None, false)
                .unwrap();
            assert_eq!(slot_b.tiered_bound().unwrap().fence_token, h1.fence_token);

            // 3. Second dirty commit from Writer A strictly increments fence_token (h2 > h1).
            {
                let Some(BoundSlot::Tiered(ov)) = slot_a.bound.as_mut() else {
                    panic!("expected tiered slot");
                };
                ov.ram_dirty.insert(1, Box::new([0x22u8; CHUNK_SIZE]));
                bit_set(&mut ov.dirty_bitmap, 1);
            }
            let c2 = slot_a
                .commit_tiered(true, Some(h1.fence_token.0), true)
                .unwrap();
            let (h2, _) = TieredVolumeManifest::load_head(obj_store.as_ref(), "vol-fence").unwrap();
            let m2 = TieredVolumeManifest::load_manifest(
                obj_store.as_ref(),
                &VersionId::new(&c2.manifest_version_id),
            )
            .unwrap();
            assert_eq!(
                h2.fence_token,
                h1.fence_token.checked_next().unwrap(),
                "subsequent commit must strictly increment head fence_token"
            );
            assert_eq!(m2.fence_token, h2.fence_token);
            assert_eq!(slot_a.tiered_bound().unwrap().fence_token, h2.fence_token);

            // 4. Zero-dirty commit on Writer A with stale expected_fence MUST fail (even with
            //    update_head=false and self.fence_token != 0).
            let stale_local = slot_a.commit_tiered(false, Some(h1.fence_token.0), true);
            assert!(
                stale_local.is_err(),
                "zero-dirty commit must validate expected_fence against self.fence_token"
            );

            // Valid zero-dirty commit on Writer A with current fence succeeds with 0 uploads.
            let zero_ok = slot_a
                .commit_tiered(true, Some(h2.fence_token.0), true)
                .unwrap();
            assert_eq!(zero_ok.dirty_chunks, 0);
            assert_eq!(zero_ok.uploaded_bytes, 0);
            assert_eq!(zero_ok.manifest_version_id, c2.manifest_version_id);

            // 5. Zombie Writer B (still at h1.fence_token) MUST be fenced out on BOTH zero-dirty
            //    and dirty commits!
            let zombie_zero = slot_b.commit_tiered(true, None, true);
            assert!(
                zombie_zero.is_err(),
                "zombie writer zero-dirty commit(update_head=true) must be rejected by head fence"
            );
            let zombie_zero_explicit = slot_b.commit_tiered(true, Some(h1.fence_token.0), true);
            assert!(
                zombie_zero_explicit.is_err(),
                "zombie writer zero-dirty commit with stale explicit fence must fail"
            );
            {
                let Some(BoundSlot::Tiered(ov)) = slot_b.bound.as_mut() else {
                    panic!("expected tiered slot");
                };
                ov.ram_dirty.insert(2, Box::new([0x99u8; CHUNK_SIZE]));
                bit_set(&mut ov.dirty_bitmap, 2);
            }
            let zombie_dirty = slot_b.commit_tiered(true, Some(h1.fence_token.0), true);
            assert!(
                zombie_dirty.is_err(),
                "zombie writer dirty commit with stale fence must fail"
            );

            // Head must still belong to Writer A's c2!
            let (h_after, _) =
                TieredVolumeManifest::load_head(obj_store.as_ref(), "vol-fence").unwrap();
            assert_eq!(h_after.manifest_version.0, c2.manifest_version_id);
            assert_eq!(h_after.fence_token, h2.fence_token);

            // 6. FenceToken u64::MAX overflow must fail rather than saturate.
            assert!(compute_next_fence(FenceToken(u64::MAX), FenceToken(1)).is_err());
            assert!(compute_next_fence(FenceToken(1), FenceToken(u64::MAX)).is_err());
        }

        #[test]
        fn secure_fs_helpers_reject_symlinks_unsafe_modes_and_enforce_0700_0600_and_run_default() {
            let tmp = tempfile::tempdir().unwrap();

            // 1. Default nvme_cache_dir never falls back to /tmp.
            assert_eq!(
                default_nvme_cache_dir(Path::new("/tmp/ublkd.sock")),
                PathBuf::from(DEFAULT_TIERED_WORK_DIR).join("ublkd-tiered-cache")
            );
            assert_eq!(
                default_nvme_cache_dir(Path::new("ublkd.sock")),
                PathBuf::from(DEFAULT_TIERED_WORK_DIR).join("ublkd-tiered-cache")
            );
            assert_eq!(
                default_nvme_cache_dir(Path::new("/run/custom-kelson/ublkd.sock")),
                PathBuf::from("/run/custom-kelson/ublkd-tiered-cache")
            );

            // 2. Reject group/world-writable directories (mode & 0o022 != 0).
            let writable_dir = tmp.path().join("world_writable");
            fs::create_dir(&writable_dir).unwrap();
            fs::set_permissions(&writable_dir, fs::Permissions::from_mode(0o777)).unwrap();
            assert!(ensure_secure_dir(&writable_dir).is_err());
            assert!(bind_control_socket_secure(&writable_dir.join("ublkd.sock")).is_err());
            assert!(
                UblkTieredContext::new(None, writable_dir.clone(), 4 * CHUNK_SIZE, 1024 * 1024)
                    .is_err()
            );

            // 3. Reject symlinked directories for cache dir, slots dir, and socket parent.
            let real_dir = tmp.path().join("real_target");
            fs::create_dir(&real_dir).unwrap();
            fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o700)).unwrap();
            let sym_dir = tmp.path().join("sym_dir");
            std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
            assert!(ensure_secure_dir(&sym_dir).is_err());
            assert!(ensure_secure_dir(&sym_dir.join("child")).is_err());
            assert!(bind_control_socket_secure(&sym_dir.join("ublkd.sock")).is_err());
            assert!(UblkTieredContext::new(None, sym_dir, 4 * CHUNK_SIZE, 1024 * 1024).is_err());

            // 4. Reject foreign-owned directory (e.g. /etc owned by root when running non-root).
            let euid = unsafe { libc::geteuid() };
            if euid != 0 {
                assert!(
                    ensure_secure_dir(Path::new("/etc")).is_err(),
                    "ensure_secure_dir must reject foreign-owned directories"
                );
            }

            // 5. write_ready_json: rejects symlink target, ignores planted predictable `.tmp`
            //    symlink, enforces 0600 mode, and leaves no stray temp files.
            let ready_dir = tmp.path().join("ready_dir");
            let victim = tmp.path().join("victim.txt");
            fs::write(&victim, b"DO_NOT_CLOBBER").unwrap();

            let ready_path = ready_dir.join("ublkd.ready");
            fs::create_dir(&ready_dir).unwrap();
            fs::set_permissions(&ready_dir, fs::Permissions::from_mode(0o700)).unwrap();
            let planted_predictable_tmp = ready_path.with_extension("tmp");
            std::os::unix::fs::symlink(&victim, &planted_predictable_tmp).unwrap();

            write_ready_json(&ready_path, &["/dev/ublkb0".to_string()]).unwrap();
            assert_eq!(
                fs::read(&victim).unwrap(),
                b"DO_NOT_CLOBBER",
                "predictable .tmp symlink must never be followed or clobbered"
            );
            let ready_mode = fs::symlink_metadata(&ready_path).unwrap().mode() & 0o777;
            assert_eq!(ready_mode, 0o600, "ready file must have 0600 mode");
            let parsed: Vec<String> =
                serde_json::from_slice(&fs::read(&ready_path).unwrap()).unwrap();
            assert_eq!(parsed, vec!["/dev/ublkb0".to_string()]);

            // Symlink at final ready_file path must be rejected without modifying victim.
            let sym_ready = ready_dir.join("sym.ready");
            std::os::unix::fs::symlink(&victim, &sym_ready).unwrap();
            assert!(write_ready_json(&sym_ready, &["/dev/ublkb0".to_string()]).is_err());
            assert_eq!(fs::read(&victim).unwrap(), b"DO_NOT_CLOBBER");

            // Symlink at control_sock path must be rejected.
            let sym_sock = ready_dir.join("sym.sock");
            std::os::unix::fs::symlink(&victim, &sym_sock).unwrap();
            assert!(bind_control_socket_secure(&sym_sock).is_err());

            // 6. TieredSlotOverlay::open: enforces 0700 on nvme dirs, 0600 on spill_file, and
            //    rejects symlinked spill_file without clobbering target.
            let cache_dir = tmp.path().join("secure_cache");
            let store_dir = tmp.path().join("secure_store");
            let ctx = UblkTieredContext::new(
                Some(format!("file://{}", store_dir.display())),
                cache_dir.clone(),
                4 * CHUNK_SIZE,
                16 * CHUNK_SIZE as u64,
            )
            .unwrap();
            assert_eq!(
                fs::symlink_metadata(&cache_dir).unwrap().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::symlink_metadata(cache_dir.join("slots"))
                    .unwrap()
                    .mode()
                    & 0o777,
                0o700
            );
            assert_eq!(
                fs::symlink_metadata(cache_dir.join("nvme_cas"))
                    .unwrap()
                    .mode()
                    & 0o777,
                0o700
            );

            let spill_sym = ctx.slot_spill_path(7);
            std::os::unix::fs::symlink(&victim, &spill_sym).unwrap();
            let mut slot_sym = SlotBacking::new_indexed(
                7,
                4 * CHUNK_SIZE as u64,
                131_072,
                0,
                DEFAULT_MAX_DIRTY_BYTES,
            );
            assert!(
                slot_sym
                    .bind_tiered(&ctx, None, "vol-sym".to_string(), None, None, true)
                    .is_err(),
                "symlinked spill file must be rejected"
            );
            assert_eq!(fs::read(&victim).unwrap(), b"DO_NOT_CLOBBER");

            let mut slot_ok = SlotBacking::new_indexed(
                0,
                4 * CHUNK_SIZE as u64,
                131_072,
                0,
                DEFAULT_MAX_DIRTY_BYTES,
            );
            slot_ok
                .bind_tiered(&ctx, None, "vol-ok".to_string(), None, None, true)
                .unwrap();
            let spill_mode = fs::symlink_metadata(ctx.slot_spill_path(0)).unwrap().mode() & 0o777;
            assert_eq!(
                spill_mode, 0o600,
                "spill file must be created with mode 0600"
            );
        }

        #[test]
        fn slot_dev_flags_enables_async_delete() {
            let flags = slot_dev_flags();
            assert!(flags.contains(UblkFlags::UBLK_DEV_F_ADD_DEV));
            assert!(
                flags.contains(UblkFlags::UBLK_DEV_F_DEL_DEV_ASYNC),
                "slots must set UBLK_DEV_F_DEL_DEV_ASYNC to prevent kernel D-state deadlock on start_dev failure"
            );
        }

        #[test]
        fn tiered_async_io_retries_cleanly_across_mid_await_commit_tiered() {
            use kelson_core::{InMemoryObjectStore, ObjectMeta, ObjectStore, StoreStats};

            struct PausableStore {
                inner: InMemoryObjectStore,
                gate: Mutex<(bool, bool)>, // (pause_next, paused_now)
                cvar: Condvar,
            }

            impl PausableStore {
                fn new() -> Self {
                    Self {
                        inner: InMemoryObjectStore::new(),
                        gate: Mutex::new((false, false)),
                        cvar: Condvar::new(),
                    }
                }

                fn arm_pause(&self) {
                    let mut g = self.gate.lock().unwrap();
                    *g = (true, false);
                }

                fn wait_until_paused(&self) {
                    let mut g = self.gate.lock().unwrap();
                    while !g.1 {
                        g = self.cvar.wait(g).unwrap();
                    }
                }

                fn release(&self) {
                    let mut g = self.gate.lock().unwrap();
                    *g = (false, false);
                    self.cvar.notify_all();
                }
            }

            impl ObjectStore for PausableStore {
                fn put(&self, key: &str, data: Vec<u8>) -> kelson_core::Result<ObjectMeta> {
                    self.inner.put(key, data)
                }
                fn get(&self, key: &str) -> kelson_core::Result<(Vec<u8>, ObjectMeta)> {
                    self.inner.get(key)
                }
                fn get_range(
                    &self,
                    key: &str,
                    range: std::ops::Range<u64>,
                ) -> kelson_core::Result<Vec<u8>> {
                    {
                        let mut g = self.gate.lock().unwrap();
                        if g.0 {
                            g.1 = true;
                            self.cvar.notify_all();
                            while g.0 {
                                g = self.cvar.wait(g).unwrap();
                            }
                        }
                    }
                    self.inner.get_range(key, range)
                }
                fn put_if_absent(
                    &self,
                    key: &str,
                    data: Vec<u8>,
                ) -> kelson_core::Result<ObjectMeta> {
                    self.inner.put_if_absent(key, data)
                }
                fn put_if_match(
                    &self,
                    key: &str,
                    expected_etag: &str,
                    data: Vec<u8>,
                ) -> kelson_core::Result<ObjectMeta> {
                    self.inner.put_if_match(key, expected_etag, data)
                }
                fn delete(&self, key: &str) -> kelson_core::Result<bool> {
                    self.inner.delete(key)
                }
                fn list_prefix(&self, prefix: &str) -> kelson_core::Result<Vec<ObjectMeta>> {
                    self.inner.list_prefix(prefix)
                }
                fn exists(&self, key: &str) -> kelson_core::Result<bool> {
                    self.inner.exists(key)
                }
                fn stats(&self) -> StoreStats {
                    self.inner.stats()
                }
                fn reset_stats(&self) {
                    self.inner.reset_stats()
                }
            }

            let tmp = tempfile::tempdir().unwrap();
            let store = Arc::new(PausableStore::new());
            let cs = Arc::new(TieredChunkStore::in_memory(store.clone(), 8 * CHUNK_SIZE).unwrap());
            let vol_size = 4 * CHUNK_SIZE as u64;

            // Seed gen0 with chunk 0 = 0x11 and chunk 1 = 0x22.
            let raw0 = vec![0x11u8; CHUNK_SIZE];
            let raw1 = vec![0x22u8; CHUNK_SIZE];
            let h0 = *blake3::hash(&raw0).as_bytes();
            let h1 = *blake3::hash(&raw1).as_bytes();
            let locs = cs.put_segment(&[(h0, raw0), (h1, raw1)]).unwrap();
            let mut m0 = TieredVolumeManifest::empty("vol-race", vol_size);
            m0.chunks.insert(0, locs[0]);
            m0.chunks.insert(1, locs[1]);
            m0.finalize_version_id();
            TieredVolumeManifest::cas_head(store.as_ref(), "vol-race", FenceToken(0), &m0).unwrap();

            let mut ov = TieredSlotOverlay::open(
                "/tmp/dev-race".to_string(),
                "vol-race".to_string(),
                1,
                vol_size,
                DEFAULT_MAX_DIRTY_BYTES,
                Arc::new(m0),
                Arc::clone(&cs),
                FenceToken(1),
                tmp.path().join("race.dirty"),
            )
            .unwrap();
            ov.base_manifest_persisted = true;
            let slot = Arc::new(Mutex::new(SlotBacking {
                slot_idx: 0,
                dev_path: "/tmp/dev-race".to_string(),
                size_bytes: vol_size,
                block_bytes: 131_072,
                prefetch_bytes: 0,
                max_dirty_bytes: DEFAULT_MAX_DIRTY_BYTES,
                bound: Some(BoundSlot::Tiered(ov)),
            }));
            let fetcher = Arc::new(AsyncChunkFetcher::new(2).unwrap());

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();

            // Case 1: partial write awaits cold chunk 0 while another write + commit_tiered updates
            // bytes 4096..8192 of chunk 0 to 0xDD. Retry must preserve committed 0xDD bytes!
            cs.clear_ram_cache();
            store.arm_pause();
            let slot_c = Arc::clone(&slot);
            let store_c = Arc::clone(&store);
            let commit_thread = std::thread::spawn(move || {
                store_c.wait_until_paused();
                {
                    let mut g = slot_c.lock().unwrap();
                    let Some(BoundSlot::Tiered(ov)) = g.bound.as_mut() else {
                        panic!("expected tiered slot");
                    };
                    let mut updated = Box::new([0x11u8; CHUNK_SIZE]);
                    updated[4096..8192].fill(0xDD);
                    ov.ram_dirty.insert(0, updated);
                    bit_set(&mut ov.dirty_bitmap, 0);
                    ov.commit_tiered(true, None, true).unwrap();
                    assert_eq!(ov.manifest_gen, 1);
                }
                store_c.release();
            });
            rt.block_on(async {
                let mut wbuf = vec![0xAAu8; 512];
                let rc = handle_io_async(
                    libublk::sys::UBLK_IO_OP_WRITE,
                    0,
                    1,
                    &mut wbuf,
                    &slot,
                    &fetcher,
                    None,
                )
                .await;
                assert_eq!(rc, 512, "write must retry cleanly instead of failing");

                let mut rbuf = vec![0u8; CHUNK_SIZE];
                let rrc = handle_io_async(
                    libublk::sys::UBLK_IO_OP_READ,
                    0,
                    (CHUNK_SIZE / 512) as u32,
                    &mut rbuf,
                    &slot,
                    &fetcher,
                    None,
                )
                .await;
                assert_eq!(rrc, CHUNK_SIZE as i32);
                assert!(rbuf[0..512].iter().all(|&b| b == 0xAA));
                assert!(
                    rbuf[4096..8192].iter().all(|&b| b == 0xDD),
                    "committed bytes in untouched portion of chunk 0 must NOT be reverted by stale rmw_bases"
                );
                assert!(rbuf[8192..].iter().all(|&b| b == 0x11));
            });
            commit_thread.join().unwrap();

            // Flush/commit Case 1's state cleanly before Case 2.
            slot.lock()
                .unwrap()
                .commit_tiered(true, None, true)
                .unwrap();

            // Case 2: cold read awaits chunk 0 while commit_tiered overwrites chunk 0 with 0x33.
            // Retry must return post-commit 0x33 (never stale pre-commit data).
            cs.clear_ram_cache();
            store.arm_pause();
            let slot_c = Arc::clone(&slot);
            let store_c = Arc::clone(&store);
            let commit_thread = std::thread::spawn(move || {
                store_c.wait_until_paused();
                {
                    let mut g = slot_c.lock().unwrap();
                    let Some(BoundSlot::Tiered(ov)) = g.bound.as_mut() else {
                        panic!("expected tiered slot");
                    };
                    ov.ram_dirty.insert(0, Box::new([0x33u8; CHUNK_SIZE]));
                    bit_set(&mut ov.dirty_bitmap, 0);
                    ov.commit_tiered(true, None, true).unwrap();
                }
                store_c.release();
            });
            rt.block_on(async {
                let mut rbuf = vec![0u8; CHUNK_SIZE];
                let rrc = handle_io_async(
                    libublk::sys::UBLK_IO_OP_READ,
                    0,
                    (CHUNK_SIZE / 512) as u32,
                    &mut rbuf,
                    &slot,
                    &fetcher,
                    None,
                )
                .await;
                assert_eq!(rrc, CHUNK_SIZE as i32);
                assert!(
                    rbuf.iter().all(|&b| b == 0x33),
                    "read must retry against post-commit manifest instead of returning stale bytes"
                );
            });
            commit_thread.join().unwrap();

            // Case 3: partial discard awaits chunk 0 while commit_tiered updates bytes 4096..8192 to 0xEE.
            cs.clear_ram_cache();
            store.arm_pause();
            let slot_c = Arc::clone(&slot);
            let store_c = Arc::clone(&store);
            let commit_thread = std::thread::spawn(move || {
                store_c.wait_until_paused();
                {
                    let mut g = slot_c.lock().unwrap();
                    let Some(BoundSlot::Tiered(ov)) = g.bound.as_mut() else {
                        panic!("expected tiered slot");
                    };
                    let mut updated = Box::new([0x33u8; CHUNK_SIZE]);
                    updated[4096..8192].fill(0xEE);
                    ov.ram_dirty.insert(0, updated);
                    bit_set(&mut ov.dirty_bitmap, 0);
                    ov.commit_tiered(true, None, true).unwrap();
                }
                store_c.release();
            });
            rt.block_on(async {
                let mut empty = [];
                let drc = handle_io_async(
                    libublk::sys::UBLK_IO_OP_DISCARD,
                    0,
                    1,
                    &mut empty,
                    &slot,
                    &fetcher,
                    None,
                )
                .await;
                assert_eq!(drc, 512);

                let mut rbuf = vec![0u8; CHUNK_SIZE];
                let rrc = handle_io_async(
                    libublk::sys::UBLK_IO_OP_READ,
                    0,
                    (CHUNK_SIZE / 512) as u32,
                    &mut rbuf,
                    &slot,
                    &fetcher,
                    None,
                )
                .await;
                assert_eq!(rrc, CHUNK_SIZE as i32);
                assert!(rbuf[0..512].iter().all(|&b| b == 0x00));
                assert!(
                    rbuf[4096..8192].iter().all(|&b| b == 0xEE),
                    "partial discard retry must preserve committed bytes in untouched range"
                );
            });
            commit_thread.join().unwrap();

            // Case 4: cross-chunk partial write spanning cold chunk 0 AND dirty chunk 1; while
            // awaiting chunk 0, chunk 1 is committed and evicted from RAM LRU -> must retry cleanly
            // without spurious -EIO!
            slot.lock()
                .unwrap()
                .commit_tiered(true, None, true)
                .unwrap();
            {
                let mut g = slot.lock().unwrap();
                let Some(BoundSlot::Tiered(ov)) = g.bound.as_mut() else {
                    panic!("expected tiered slot");
                };
                ov.ram_dirty.insert(1, Box::new([0x77u8; CHUNK_SIZE]));
                bit_set(&mut ov.dirty_bitmap, 1);
            }
            cs.clear_ram_cache();
            store.arm_pause();
            let slot_c = Arc::clone(&slot);
            let cs_c = Arc::clone(&cs);
            let store_c = Arc::clone(&store);
            let commit_thread = std::thread::spawn(move || {
                store_c.wait_until_paused();
                slot_c
                    .lock()
                    .unwrap()
                    .commit_tiered(true, None, true)
                    .unwrap();
                // Evict newly committed chunk 1 from RAM so Phase 3 without retry would hit -EIO!
                cs_c.clear_ram_cache();
                store_c.release();
            });
            rt.block_on(async {
                let mut cross = vec![0xCCu8; 1024];
                let rc = handle_io_async(
                    libublk::sys::UBLK_IO_OP_WRITE,
                    ((CHUNK_SIZE - 512) / 512) as u64,
                    2,
                    &mut cross,
                    &slot,
                    &fetcher,
                    None,
                )
                .await;
                assert_eq!(
                    rc, 1024,
                    "write whose dirty chunk was committed+evicted mid-await must retry cleanly without -EIO"
                );
                let mut verify = vec![0u8; 2048];
                let rrc = handle_io_async(
                    libublk::sys::UBLK_IO_OP_READ,
                    ((CHUNK_SIZE - 1024) / 512) as u64,
                    4,
                    &mut verify,
                    &slot,
                    &fetcher,
                    None,
                )
                .await;
                assert_eq!(rrc, 2048);
                assert!(verify[512..1536].iter().all(|&b| b == 0xCC));
                assert!(verify[1536..2048].iter().all(|&b| b == 0x77));
            });
            commit_thread.join().unwrap();
        }

        #[test]
        fn async_chunk_fetcher_panic_wakes_waiters_and_clears_inflight() {
            use kelson_core::{InMemoryObjectStore, ObjectMeta, ObjectStore, StoreStats};

            struct PanicOnceStore {
                inner: InMemoryObjectStore,
                should_panic: AtomicBool,
            }

            impl ObjectStore for PanicOnceStore {
                fn put(&self, key: &str, data: Vec<u8>) -> kelson_core::Result<ObjectMeta> {
                    self.inner.put(key, data)
                }
                fn get(&self, key: &str) -> kelson_core::Result<(Vec<u8>, ObjectMeta)> {
                    self.inner.get(key)
                }
                fn get_range(
                    &self,
                    key: &str,
                    range: std::ops::Range<u64>,
                ) -> kelson_core::Result<Vec<u8>> {
                    if self.should_panic.swap(false, Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(25));
                        panic!("simulated get_range panic inside spawn_blocking");
                    }
                    self.inner.get_range(key, range)
                }
                fn put_if_absent(
                    &self,
                    key: &str,
                    data: Vec<u8>,
                ) -> kelson_core::Result<ObjectMeta> {
                    self.inner.put_if_absent(key, data)
                }
                fn put_if_match(
                    &self,
                    key: &str,
                    expected_etag: &str,
                    data: Vec<u8>,
                ) -> kelson_core::Result<ObjectMeta> {
                    self.inner.put_if_match(key, expected_etag, data)
                }
                fn delete(&self, key: &str) -> kelson_core::Result<bool> {
                    self.inner.delete(key)
                }
                fn list_prefix(&self, prefix: &str) -> kelson_core::Result<Vec<ObjectMeta>> {
                    self.inner.list_prefix(prefix)
                }
                fn exists(&self, key: &str) -> kelson_core::Result<bool> {
                    self.inner.exists(key)
                }
                fn stats(&self) -> StoreStats {
                    self.inner.stats()
                }
                fn reset_stats(&self) {
                    self.inner.reset_stats()
                }
            }

            let store = Arc::new(PanicOnceStore {
                inner: InMemoryObjectStore::new(),
                should_panic: AtomicBool::new(true),
            });
            let writer = TieredChunkStore::in_memory(store.clone(), 4 * CHUNK_SIZE).unwrap();
            let raw = vec![0x6Bu8; CHUNK_SIZE];
            let hash = *blake3::hash(&raw).as_bytes();
            let loc = writer.put_segment(&[(hash, raw)]).unwrap()[0];

            let cold_store =
                Arc::new(TieredChunkStore::in_memory(store.clone(), 4 * CHUNK_SIZE).unwrap());
            let fetcher = AsyncChunkFetcher::new(2).unwrap();
            let waker1 = Arc::new(EventFdWaker::new().unwrap());
            let waker2 = Arc::new(EventFdWaker::new().unwrap());

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let rx1 =
                    fetcher.fetch_async(Arc::clone(&cold_store), loc, Some(Arc::clone(&waker1)));
                let rx2 =
                    fetcher.fetch_async(Arc::clone(&cold_store), loc, Some(Arc::clone(&waker2)));

                let r1 = tokio::time::timeout(Duration::from_secs(3), rx1)
                    .await
                    .expect("waiter 1 must not hang after worker panic")
                    .expect("oneshot must deliver error result");
                let r2 = tokio::time::timeout(Duration::from_secs(3), rx2)
                    .await
                    .expect("waiter 2 must not hang after worker panic")
                    .expect("oneshot must deliver error result");
                assert!(r1.is_err());
                assert!(r2.is_err());

                // Both eventfds must have been signaled.
                for w in [&waker1, &waker2] {
                    let mut pfd = libc::pollfd {
                        fd: w.raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let n = unsafe { libc::poll(&mut pfd, 1, 0) };
                    assert!(n > 0 && (pfd.revents & libc::POLLIN) != 0);
                    w.drain();
                }

                // Inflight map must be clean and a retry for the exact same hash must succeed.
                assert!(fetcher.inflight.lock().unwrap().is_empty());
                let rx3 = fetcher.fetch_async(Arc::clone(&cold_store), loc, None);
                let recovered = tokio::time::timeout(Duration::from_secs(3), rx3)
                    .await
                    .expect("retry after panic must not hang")
                    .unwrap()
                    .expect("retry must succeed");
                assert!(recovered.iter().all(|&b| b == 0x6B));
            });
        }

        #[test]
        fn control_worker_gate_drains_active_workers_on_shutdown_and_exits_idle_clients() {
            // 1. Drain waits for active workers to finish and rejects new acquisitions.
            let gate = Arc::new(ControlWorkerGate::new(4));
            let permit = gate.try_acquire().expect("initial permit");
            let gate_c = Arc::clone(&gate);
            let worker = std::thread::spawn(move || {
                let _p = permit;
                std::thread::sleep(Duration::from_millis(60));
            });

            let t0 = Instant::now();
            let drained = gate_c.drain_with_timeout(Duration::from_secs(2));
            let elapsed = t0.elapsed();
            worker.join().unwrap();
            assert!(drained, "drain_with_timeout must wait for active worker");
            assert!(elapsed >= Duration::from_millis(45));
            assert_eq!(gate.active_count(), 0);
            assert!(
                gate.try_acquire().is_none(),
                "closed gate must reject new workers during/after shutdown drain"
            );

            // 2. Bounded timeout returns false when a worker never finishes in time.
            let gate2 = ControlWorkerGate::new(2);
            let held = gate2.try_acquire().unwrap();
            assert!(!gate2.drain_with_timeout(Duration::from_millis(25)));
            assert_eq!(gate2.active_count(), 1);
            drop(held);
            assert_eq!(gate2.active_count(), 0);

            // 3. Idle keepalive control client exits promptly once stop_flag is set.
            let tmp = tempfile::tempdir().unwrap();
            let ctx = Arc::new(
                UblkTieredContext::new(None, tmp.path().join("cache"), 4 * CHUNK_SIZE, 1024 * 1024)
                    .unwrap(),
            );
            let slots: Vec<Arc<Mutex<SlotBacking>>> = Vec::new();
            let stop_flag = Arc::new(AtomicBool::new(false));
            let (server_stream, _client_stream) = UnixStream::pair().unwrap();

            let stop_c = Arc::clone(&stop_flag);
            let ctx_c = Arc::clone(&ctx);
            let srv = std::thread::spawn(move || {
                serve_control_client(server_stream, &slots, &ctx_c, &stop_c)
            });

            std::thread::sleep(Duration::from_millis(20));
            let t_stop = Instant::now();
            stop_flag.store(true, Ordering::SeqCst);
            let stopped_by_rpc = srv.join().unwrap();
            assert!(!stopped_by_rpc);
            assert!(
                t_stop.elapsed() < Duration::from_secs(2),
                "idle control client must exit promptly on shutdown instead of stalling 30s"
            );
        }

        #[test]
        fn tiered_context_isolates_per_uri_nvme_cas_and_bounds_secondary_ram_budget() {
            let tmp = tempfile::tempdir().unwrap();
            let store_a_dir = tmp.path().join("store_a");
            let store_b_dir = tmp.path().join("store_b");
            let store_def_dir = tmp.path().join("store_def");
            fs::create_dir_all(&store_a_dir).unwrap();
            fs::create_dir_all(&store_b_dir).unwrap();
            fs::create_dir_all(&store_def_dir).unwrap();

            let uri_a = format!("file://{}", store_a_dir.display());
            let uri_b = format!("file://{}", store_b_dir.display());
            let uri_def = format!("file://{}", store_def_dir.display());

            // Without default_store: secondary RAM & NVMe budgets are divided across MAX_CACHED_STORES_BY_URI.
            let total_ram = 32 * CHUNK_SIZE;
            let total_nvme = 64 * CHUNK_SIZE as u64;
            let ctx =
                UblkTieredContext::new(None, tmp.path().join("nvme_no_def"), total_ram, total_nvme)
                    .unwrap();
            let sa = ctx.resolve_store(Some(&uri_a)).unwrap();
            let sb = ctx.resolve_store(Some(&uri_b)).unwrap();
            let dir_a = sa.config().nvme_cas_dir.as_ref().unwrap();
            let dir_b = sb.config().nvme_cas_dir.as_ref().unwrap();
            assert_ne!(
                dir_a, dir_b,
                "distinct URIs must use isolated per-URI nvme_cas subdirectories"
            );
            assert_eq!(
                dir_a,
                &UblkTieredContext::uri_nvme_cas_dir(&ctx.nvme_cache_dir, &uri_a)
            );
            assert_eq!(
                dir_b,
                &UblkTieredContext::uri_nvme_cas_dir(&ctx.nvme_cache_dir, &uri_b)
            );
            assert_eq!(fs::symlink_metadata(dir_a).unwrap().mode() & 0o777, 0o700);
            assert_eq!(fs::symlink_metadata(dir_b).unwrap().mode() & 0o777, 0o700);
            assert!(
                sa.config().ram_cache_bytes * MAX_CACHED_STORES_BY_URI <= total_ram,
                "total RAM across MAX_CACHED_STORES_BY_URI secondary stores must stay bounded"
            );
            assert!(
                sa.config().max_nvme_bytes * MAX_CACHED_STORES_BY_URI as u64 <= total_nvme,
                "total NVMe budget across secondary stores must stay bounded"
            );

            // With default_store: default gets full budget; secondary stores get divided budget.
            let ctx_with_def = UblkTieredContext::new(
                Some(uri_def.clone()),
                tmp.path().join("nvme_with_def"),
                total_ram,
                total_nvme,
            )
            .unwrap();
            let s_def = ctx_with_def.resolve_store(None).unwrap();
            let s_sec = ctx_with_def.resolve_store(Some(&uri_a)).unwrap();
            assert_ne!(
                s_def.config().nvme_cas_dir,
                s_sec.config().nvme_cas_dir,
                "default and secondary URIs must use isolated nvme_cas subdirectories"
            );
            assert_eq!(s_def.config().ram_cache_bytes, total_ram);
            assert_eq!(
                s_sec.config().ram_cache_bytes,
                total_ram / (MAX_CACHED_STORES_BY_URI + 1)
            );
        }

        #[test]
        fn bind_tiered_explicit_manifest_aligns_volume_id_for_fork_and_commit() {
            let tmp = tempfile::tempdir().unwrap();
            let store_dir = tmp.path().join("fork_store");
            let cache_dir = tmp.path().join("fork_cache");
            let store_uri = format!("file://{}", store_dir.display());
            let vol_size = 4 * CHUNK_SIZE as u64;

            let ctx = UblkTieredContext::new(
                Some(store_uri),
                cache_dir,
                8 * CHUNK_SIZE,
                32 * CHUNK_SIZE as u64,
            )
            .unwrap();
            let obj_store = ctx.resolve_store(None).unwrap().object_store().clone();

            // 1. Create and commit template volume "vol-template" with chunk 0 = 0x5A.
            let mut tpl_slot =
                SlotBacking::new_indexed(0, vol_size, 131_072, 0, DEFAULT_MAX_DIRTY_BYTES);
            tpl_slot
                .bind_tiered(&ctx, None, "vol-template".to_string(), None, None, true)
                .unwrap();
            {
                let Some(BoundSlot::Tiered(ov)) = tpl_slot.bound.as_mut() else {
                    panic!("expected tiered slot");
                };
                ov.ram_dirty.insert(0, Box::new([0x5Au8; CHUNK_SIZE]));
                bit_set(&mut ov.dirty_bitmap, 0);
            }
            let tpl_commit = tpl_slot.commit_tiered(true, None, true).unwrap();
            let (tpl_head_before, _) =
                TieredVolumeManifest::load_head(obj_store.as_ref(), "vol-template").unwrap();

            // 2. Fork/clone into new volume "vol-fork" by binding explicit template manifest_version_id.
            let fork_slot = Arc::new(Mutex::new(SlotBacking::new_indexed(
                1,
                vol_size,
                131_072,
                0,
                DEFAULT_MAX_DIRTY_BYTES,
            )));
            let (_, bound_ver) = fork_slot
                .lock()
                .unwrap()
                .bind_tiered(
                    &ctx,
                    None,
                    "vol-fork".to_string(),
                    Some(tpl_commit.manifest_version_id.clone()),
                    None,
                    false,
                )
                .unwrap();

            let bound_m = TieredVolumeManifest::load_manifest(
                obj_store.as_ref(),
                &VersionId::new(&bound_ver),
            )
            .expect("adopted fork manifest must be persisted in tm/*");
            assert_eq!(bound_m.volume_id, "vol-fork");
            assert!(bound_m.chunks.contains_key(&0));

            // Reading chunk 0 from forked slot sees template's 0x5A bytes.
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let mut rbuf = vec![0u8; 4096];
                let rc = handle_io_async(
                    libublk::sys::UBLK_IO_OP_READ,
                    0,
                    8,
                    &mut rbuf,
                    &fork_slot,
                    &ctx.fetcher,
                    None,
                )
                .await;
                assert_eq!(rc, 4096);
                assert!(rbuf.iter().all(|&b| b == 0x5A));

                // Write chunk 1 on the fork and commit.
                let mut wbuf = vec![0xB7u8; CHUNK_SIZE];
                let wrc = handle_io_async(
                    libublk::sys::UBLK_IO_OP_WRITE,
                    (CHUNK_SIZE / 512) as u64,
                    (CHUNK_SIZE / 512) as u32,
                    &mut wbuf,
                    &fork_slot,
                    &ctx.fetcher,
                    None,
                )
                .await;
                assert_eq!(wrc, CHUNK_SIZE as i32);
            });

            let fork_commit = fork_slot
                .lock()
                .unwrap()
                .commit_tiered(true, None, true)
                .unwrap();
            let (fork_head, _) =
                TieredVolumeManifest::load_head(obj_store.as_ref(), "vol-fork").unwrap();
            let fork_m = TieredVolumeManifest::load_manifest(
                obj_store.as_ref(),
                &fork_head.manifest_version,
            )
            .unwrap();
            assert_eq!(
                fork_head.manifest_version.0,
                fork_commit.manifest_version_id
            );
            assert_eq!(
                fork_m.volume_id, "vol-fork",
                "committed manifest volume_id must match h/vol-fork"
            );
            assert!(fork_m.chunks.contains_key(&0));
            assert!(fork_m.chunks.contains_key(&1));

            // Template head must remain untouched.
            let (tpl_head_after, _) =
                TieredVolumeManifest::load_head(obj_store.as_ref(), "vol-template").unwrap();
            assert_eq!(
                tpl_head_after.manifest_version,
                tpl_head_before.manifest_version
            );

            // 3. Rebinding an existing volume ("vol-fork") back to "vol-template"'s manifest
            //    followed by a zero-dirty commit(update_head=true) must advance h/vol-fork cleanly.
            let _ = fork_slot.lock().unwrap().unbind_tiered(false).unwrap();
            fork_slot
                .lock()
                .unwrap()
                .bind_tiered(
                    &ctx,
                    None,
                    "vol-fork".to_string(),
                    Some(tpl_commit.manifest_version_id),
                    None,
                    false,
                )
                .unwrap();
            let rollback_commit = fork_slot
                .lock()
                .unwrap()
                .commit_tiered(true, None, true)
                .unwrap();
            let (fork_head_after, _) =
                TieredVolumeManifest::load_head(obj_store.as_ref(), "vol-fork").unwrap();
            let fork_m_after = TieredVolumeManifest::load_manifest(
                obj_store.as_ref(),
                &fork_head_after.manifest_version,
            )
            .unwrap();
            assert_eq!(
                fork_head_after.manifest_version.0,
                rollback_commit.manifest_version_id
            );
            assert!(fork_head_after.fence_token > fork_head.fence_token);
            assert_eq!(fork_m_after.volume_id, "vol-fork");
            assert!(fork_m_after.chunks.contains_key(&0));
            assert!(!fork_m_after.chunks.contains_key(&1));
        }

        #[test]
        fn secure_dir_component_walk_rejects_intermediate_symlinks_writable_ancestors_and_dotdot() {
            let tmp = tempfile::tempdir().unwrap();
            let euid = unsafe { libc::geteuid() };

            // 1. Intermediate symlink bypass test: `/tmp/.../sym_mid/existing_0755` where
            //    `sym_mid -> real_target` and `real_target/existing_0755` ALREADY exists with 0755.
            //    Old lstat+open(O_NOFOLLOW) followed `sym_mid`, fchmod'd `existing_0755` to 0700,
            //    and allowed writes inside `real_target/existing_0755`!
            let real_target = tmp.path().join("real_target");
            let existing_0755 = real_target.join("existing_0755");
            fs::create_dir_all(&existing_0755).unwrap();
            fs::set_permissions(&real_target, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&existing_0755, fs::Permissions::from_mode(0o755)).unwrap();
            let sym_mid = tmp.path().join("sym_mid");
            std::os::unix::fs::symlink(&real_target, &sym_mid).unwrap();

            assert!(ensure_secure_dir(&sym_mid.join("existing_0755")).is_err());
            assert_eq!(
                fs::symlink_metadata(&existing_0755).unwrap().mode() & 0o777,
                0o755,
                "intermediate symlink must NEVER fchmod target directory to 0700"
            );
            assert!(ensure_secure_dir(&sym_mid.join("existing_0755").join("new_child")).is_err());
            assert!(
                !existing_0755.join("new_child").exists(),
                "intermediate symlink must NEVER allow creating subdirectories in symlink target"
            );
            assert!(ensure_secure_parent_dir(&sym_mid.join("existing_0755")).is_err());
            assert!(
                open_dir_nofollow_and_verify(&sym_mid.join("existing_0755"), euid, true).is_err()
            );
            assert_eq!(
                fs::symlink_metadata(&existing_0755).unwrap().mode() & 0o777,
                0o755
            );
            assert!(write_ready_json(&sym_mid.join("existing_0755").join("r.json"), &[]).is_err());
            assert!(!existing_0755.join("r.json").exists());
            assert!(
                bind_control_socket_secure(&sym_mid.join("existing_0755").join("c.sock")).is_err()
            );

            // 2. Group/world-writable non-shared ancestor must be rejected even if child is 0700.
            let writable_anc = tmp.path().join("writable_anc");
            let child_0700 = writable_anc.join("child_0700");
            fs::create_dir_all(&child_0700).unwrap();
            fs::set_permissions(&child_0700, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&writable_anc, fs::Permissions::from_mode(0o777)).unwrap();
            assert!(ensure_secure_dir(&child_0700).is_err());
            assert!(ensure_secure_dir(&writable_anc.join("fresh_child")).is_err());
            assert!(open_dir_nofollow_and_verify(&child_0700, euid, false).is_err());

            // 3. Reject `..` traversal in all secure-dir / ready / control-sock helpers.
            let safe_sub = tmp.path().join("safe_sub");
            fs::create_dir(&safe_sub).unwrap();
            fs::set_permissions(&safe_sub, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(ensure_secure_dir(&safe_sub.join("../escaped")).is_err());
            assert!(ensure_secure_parent_dir(&safe_sub.join("../escaped")).is_err());
            assert!(
                open_dir_nofollow_and_verify(&safe_sub.join("../safe_sub"), euid, false).is_err()
            );
            assert!(write_ready_json(&safe_sub.join("../r.json"), &[]).is_err());
            assert!(bind_control_socket_secure(&safe_sub.join("../c.sock")).is_err());

            // 4. Shared system dirs: `ensure_secure_dir` refuses to tighten `/tmp`, while
            //    `ensure_secure_parent_dir` verifies `/tmp` (root + sticky) cleanly.
            assert!(ensure_secure_dir(Path::new("/tmp")).is_err());
            assert!(ensure_secure_parent_dir(Path::new("/tmp")).is_ok());

            // 5. Legitimate nested creation creates every segment with 0700 via mkdirat + fchmod.
            let nested = tmp.path().join("nested_a/nested_b/nested_c");
            ensure_secure_dir(&nested).unwrap();
            for p in [
                tmp.path().join("nested_a"),
                tmp.path().join("nested_a/nested_b"),
                nested,
            ] {
                assert_eq!(fs::symlink_metadata(&p).unwrap().mode() & 0o777, 0o700);
            }
        }

        #[test]
        fn multi_slot_startup_abort_sets_stop_flag_and_drains_all_slots_before_teardown() {
            // 1. `run_slot_thread` immediately aborts BEFORE touching `/dev/ublk-control` when
            //    `stop_flag` is already set, delivering its error notification cleanly.
            let stop_pre = Arc::new(AtomicBool::new(true));
            let (tx_pre, rx_pre) = mpsc::channel();
            let slot_pre = Arc::new(Mutex::new(SlotBacking::new_indexed(
                0,
                4 * 1024 * 1024,
                4096,
                0,
                DEFAULT_MAX_DIRTY_BYTES,
            )));
            let dev_id_pre = Arc::new(AtomicI32::new(-1));
            let fetcher_pre = Arc::new(AsyncChunkFetcher::new(1).unwrap());
            let res_pre = run_slot_thread(
                0,
                slot_pre,
                Arc::clone(&dev_id_pre),
                4 * 1024 * 1024,
                0,
                fetcher_pre,
                Arc::clone(&stop_pre),
                tx_pre,
            );
            assert!(res_pre.is_err());
            assert_eq!(dev_id_pre.load(Ordering::SeqCst), -1);
            assert!(rx_pre.recv().unwrap().is_err());

            // 2. Multi-slot drain coordination: slot 0 fails while slots 2 & 3 are still starting.
            //    `collect_slot_ready_notifications` must set `stop_flag = true` immediately on the
            //    first error AND keep draining all 4 notifications so sibling slots observe
            //    `stop_flag`, abort/self-stop, and never deadlock `join()`.
            let stop_flag = Arc::new(AtomicBool::new(false));
            let (ready_tx, ready_rx) = mpsc::channel();
            let slot2_saw_stop = Arc::new(AtomicBool::new(false));
            let slot3_finished = Arc::new(AtomicBool::new(false));
            let mut threads = Vec::new();

            // Slot 1: succeeds before slot 0 fails.
            {
                let tx = ready_tx.clone();
                threads.push(std::thread::spawn(move || {
                    let _ = tx.send(Ok((1, "/dev/ublkb1".to_string())));
                }));
            }
            // Slot 0: fails startup.
            {
                let tx = ready_tx.clone();
                threads.push(std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(10));
                    let _ = tx.send(Err(anyhow::anyhow!("slot 0 build_async failed")));
                }));
            }
            // Slot 2: polls `stop_flag` during simulated startup, aborts once set.
            {
                let tx = ready_tx.clone();
                let sf = Arc::clone(&stop_flag);
                let saw = Arc::clone(&slot2_saw_stop);
                threads.push(std::thread::spawn(move || {
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while !sf.load(Ordering::Acquire) && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    saw.store(sf.load(Ordering::Acquire), Ordering::Release);
                    let _ = tx.send(Err(anyhow::anyhow!("slot 2 aborted")));
                }));
            }
            // Slot 3: completes startup after slot 0 failed, self-stops, then notifies.
            {
                let tx = ready_tx.clone();
                let sf = Arc::clone(&stop_flag);
                let done = Arc::clone(&slot3_finished);
                threads.push(std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(40));
                    let _ = sf.load(Ordering::SeqCst);
                    done.store(true, Ordering::Release);
                    let _ = tx.send(Err(anyhow::anyhow!("slot 3 self-stopped")));
                }));
            }
            drop(ready_tx);

            let err = collect_slot_ready_notifications(4, &ready_rx, &stop_flag).unwrap_err();
            assert!(err.to_string().contains("slot 0 build_async failed"));
            assert!(stop_flag.load(Ordering::SeqCst));
            assert!(
                slot2_saw_stop.load(Ordering::Acquire),
                "sibling slot 2 must observe stop_flag=true while collect_slot_ready_notifications drains"
            );
            assert!(
                slot3_finished.load(Ordering::Acquire),
                "collect_slot_ready_notifications must wait for all slot notifications before returning"
            );
            for t in threads {
                t.join().unwrap();
            }
        }

        #[test]
        fn control_socket_staging_dir_overhead_is_compact_under_sun_len() {
            // Verify staging suffix `/{stage_dir}/s` stays strictly compact (no 16-hex nanos).
            let typical_overhead =
                format!("/{}/s", control_socket_stage_dir_name(4_194_304, 0xfff));
            assert!(
                typical_overhead.len() <= 16,
                "typical Linux PID staging overhead {typical_overhead:?} ({}B) should be <= 16B",
                typical_overhead.len()
            );
            let max_u32_overhead =
                format!("/{}/s", control_socket_stage_dir_name(u32::MAX, 0xffff));
            assert!(
                max_u32_overhead.len() <= 18,
                "worst-case u32::MAX PID staging overhead {max_u32_overhead:?} ({}B) should be <= 18B",
                max_u32_overhead.len()
            );

            // Build a deep private parent directory ~88 bytes long: fits with compact staging
            // (<= 106B < 108B SUN_LEN), whereas the old 32B nanos staging name would exceed 108B.
            let tmp = tempfile::tempdir().unwrap();
            fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let base_len = tmp.path().as_os_str().as_encoded_bytes().len();
            let pad_len = 87usize.saturating_sub(base_len + 1).max(4);
            let deep_parent = tmp.path().join("d".repeat(pad_len));
            fs::create_dir_all(&deep_parent).unwrap();
            fs::set_permissions(&deep_parent, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(
                deep_parent.as_os_str().as_encoded_bytes().len() >= 85,
                "deep_parent={} should be >= 85B to exercise SUN_LEN headroom",
                deep_parent.display()
            );

            let sock_path = deep_parent.join("ublkd-tiered.sock");
            assert!(
                sock_path.as_os_str().as_encoded_bytes().len() <= MAX_UNIX_SOCK_PATH_BYTES,
                "test sock_path {} must fit under SUN_LEN",
                sock_path.display()
            );
            let listener = bind_control_socket_secure(&sock_path)
                .expect("compact staging dir must fit under Linux 108B SUN_LEN");
            drop(listener);
            assert!(sock_path.exists());

            // Oversized socket path (> 107 bytes) fails closed with clear diagnostic.
            let too_long_sock = deep_parent.join(format!("{}.sock", "x".repeat(40)));
            let err = bind_control_socket_secure(&too_long_sock).unwrap_err();
            assert!(
                err.to_string().contains("exceeds Linux UNIX socket limit"),
                "expected UNIX socket limit error, got {err:?}"
            );
        }

        #[test]
        fn commit_tiered_windows_spilled_dirty_chunks_with_cross_window_dedup_and_zeros() {
            use kelson_core::{InMemoryObjectStore, ObjectStore};

            fn make_pattern_chunk(tag: u32) -> Vec<u8> {
                let fill = ((tag % 251) as u8).wrapping_add(1);
                let mut buf = vec![fill; CHUNK_SIZE];
                buf[..4].copy_from_slice(&tag.to_le_bytes());
                buf[CHUNK_SIZE / 2..CHUNK_SIZE / 2 + 4].copy_from_slice(&tag.to_le_bytes());
                buf[CHUNK_SIZE - 4..].copy_from_slice(&tag.to_le_bytes());
                buf
            }

            const SHARED_A_TAG: u32 = 50_001;
            const SHARED_B_TAG: u32 = 50_002;
            const SHARED_C_TAG: u32 = 50_003;

            let tmp = tempfile::tempdir().unwrap();
            let obj = Arc::new(InMemoryObjectStore::new());
            let cs = Arc::new(TieredChunkStore::in_memory(obj.clone(), 32 * CHUNK_SIZE).unwrap());
            let vol_chunks: u32 = 1_200;
            let vol_size = (vol_chunks as u64) * (CHUNK_SIZE as u64);

            // Small max_dirty_bytes (4 MiB = 64 chunks) forces repeated auto-flushes to spill_file.
            let mut base = TieredVolumeManifest::empty("vol-windowed", vol_size);
            base.finalize_version_id();
            let ov = TieredSlotOverlay::open(
                "/dev/ublkb-windowed".to_string(),
                "vol-windowed".to_string(),
                1,
                vol_size,
                64 * CHUNK_SIZE,
                Arc::new(base),
                cs.clone(),
                FenceToken(0),
                tmp.path().join("slot_windowed.dirty"),
            )
            .unwrap();
            let slot = Arc::new(Mutex::new(SlotBacking {
                slot_idx: 0,
                dev_path: "/dev/ublkb-windowed".to_string(),
                size_bytes: vol_size,
                block_bytes: 131_072,
                prefetch_bytes: 0,
                max_dirty_bytes: 64 * CHUNK_SIZE,
                bound: Some(BoundSlot::Tiered(ov)),
            }));
            let fetcher = Arc::new(AsyncChunkFetcher::new(2).unwrap());

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();

            rt.block_on(async {
                // Generation 1: seed 6 base chunks (0, 1, 2, 3, 600, 1150).
                for (c, tag) in [
                    (0u32, 9000u32),
                    (1, 9001),
                    (2, 9002),
                    (3, 9003),
                    (600, 9600),
                    (1150, 9950),
                ] {
                    let mut buf = make_pattern_chunk(tag);
                    let rc = handle_io_async(
                        libublk::sys::UBLK_IO_OP_WRITE,
                        ((c as u64) * (CHUNK_SIZE as u64)) / 512,
                        (CHUNK_SIZE / 512) as u32,
                        &mut buf,
                        &slot,
                        &fetcher,
                        None,
                    )
                    .await;
                    assert_eq!(rc, CHUNK_SIZE as i32);
                }
                let gen1 = slot
                    .lock()
                    .unwrap()
                    .commit_tiered(true, None, true)
                    .unwrap();
                assert_eq!(gen1.dirty_chunks, 6);

                let (base_c0_loc, base_c3_loc, base_c1150_loc, gen1_seg_keys, manifest_gen_before) =
                {
                    let g = slot.lock().unwrap();
                    let ov = g.tiered_bound().unwrap();
                    let segs: HashSet<String> = obj
                        .list_prefix("seg/")
                        .unwrap()
                        .into_iter()
                        .map(|m| m.key)
                        .collect();
                    (
                        ov.base_manifest.chunks[&0],
                        ov.base_manifest.chunks[&3],
                        ov.base_manifest.chunks[&1150],
                        segs,
                        ov.manifest_gen,
                    )
                };

                // Generation 2: touch exactly 1,100 chunks spanning 3 COMMIT_WINDOW_CHUNKS (512)
                // windows: {0, 1, 2} + 4..=1100 (leaving 3 and 1150 untouched).
                let shared_a = make_pattern_chunk(SHARED_A_TAG);
                let shared_b = make_pattern_chunk(SHARED_B_TAG);
                let shared_c = make_pattern_chunk(SHARED_C_TAG);
                let zeros = vec![0u8; CHUNK_SIZE];
                let mut empty = [];

                let mut expected_content: HashMap<u32, Vec<u8>> = HashMap::new();
                expected_content.insert(3, make_pattern_chunk(9003));
                expected_content.insert(1150, make_pattern_chunk(9950));

                let mut touched_list: Vec<u32> = vec![0, 1, 2];
                touched_list.extend(4u32..=1100);
                assert_eq!(touched_list.len(), 1_100);
                assert!(touched_list.len() > 2 * COMMIT_WINDOW_CHUNKS);

                for &c in &touched_list {
                    let sector = ((c as u64) * (CHUNK_SIZE as u64)) / 512;
                    let nr_sectors = (CHUNK_SIZE / 512) as u32;
                    let is_discard = c == 1 || c == 560 || (1085..1091).contains(&c);
                    if is_discard {
                        let rc = handle_io_async(
                            libublk::sys::UBLK_IO_OP_DISCARD,
                            sector,
                            nr_sectors,
                            &mut empty,
                            &slot,
                            &fetcher,
                            None,
                        )
                        .await;
                        assert_eq!(rc, CHUNK_SIZE as i32);
                        continue;
                    }

                    let mut payload = if c == 0 {
                        // Rewrite identical base content -> unchanged, skip upload.
                        make_pattern_chunk(9000)
                    } else if c == 2 || c == 40 || c == 550 || (1075..1085).contains(&c) {
                        zeros.clone()
                    } else if c == 10 || c == 20 || c == 520 || (1025..1055).contains(&c) {
                        shared_a.clone()
                    } else if c == 30 || c == 530 {
                        shared_b.clone()
                    } else if c == 540 || (1055..1075).contains(&c) {
                        shared_c.clone()
                    } else {
                        make_pattern_chunk(100_000 + c)
                    };

                    if payload != zeros {
                        expected_content.insert(c, payload.clone());
                    }

                    let rc = handle_io_async(
                        libublk::sys::UBLK_IO_OP_WRITE,
                        sector,
                        nr_sectors,
                        &mut payload,
                        &slot,
                        &fetcher,
                        None,
                    )
                    .await;
                    assert_eq!(rc, CHUNK_SIZE as i32);
                }

                // Confirm auto-flush spilled chunks to NVMe spill_file and kept ram_dirty bounded.
                {
                    let g = slot.lock().unwrap();
                    let ov = g.tiered_bound().unwrap();
                    assert!(
                        ov.stats.auto_flushes >= 10,
                        "expected repeated auto-flushes to spill_file, got {}",
                        ov.stats.auto_flushes
                    );
                    assert!(ov.ram_dirty.len() < 64);
                    assert!(ov.spill_file.metadata().unwrap().len() > 0);
                }

                let (segs_before, uploaded_before, store_segs_before, store_bytes_before) = {
                    let g = slot.lock().unwrap();
                    let ov = g.tiered_bound().unwrap();
                    let cs_st = cs.stats();
                    (
                        ov.stats.segments_written,
                        ov.stats.uploaded_bytes,
                        cs_st.segments_written,
                        cs_st.bytes_uploaded,
                    )
                };

                let gen2 = slot
                    .lock()
                    .unwrap()
                    .commit_tiered(true, None, true)
                    .unwrap();
                assert_eq!(gen2.dirty_chunks, 1_100);
                assert!(gen2.uploaded_bytes > 0);

                // Inspect newly written segments in object store.
                let new_segs: Vec<_> = obj
                    .list_prefix("seg/")
                    .unwrap()
                    .into_iter()
                    .filter(|m| !gen1_seg_keys.contains(&m.key))
                    .collect();
                let expected_new_bytes: u64 = new_segs.iter().map(|m| m.size as u64).sum();
                assert!(
                    new_segs.len() >= 3,
                    "expected >= 3 new segments across 3 non-empty windows, got {}",
                    new_segs.len()
                );
                assert_eq!(gen2.uploaded_bytes, expected_new_bytes);

                let committed_manifest = {
                    let g = slot.lock().unwrap();
                    let ov = g.tiered_bound().unwrap();
                    assert_eq!(ov.manifest_gen, manifest_gen_before + 1);
                    assert_eq!(ov.stats.cow_commits, 2);
                    assert_eq!(
                        ov.stats.segments_written - segs_before,
                        new_segs.len() as u64
                    );
                    assert_eq!(ov.stats.uploaded_bytes - uploaded_before, expected_new_bytes);
                    assert_eq!(ov.stats.last_manifest_version, gen2.manifest_version_id);
                    assert_eq!(ov.spill_file.metadata().unwrap().len(), 0);
                    assert!(ov.ram_dirty.is_empty());
                    assert!(union_set_bits(&ov.dirty_bitmap, &ov.zeroed_bitmap).is_empty());

                    let cs_st = cs.stats();
                    assert_eq!(
                        cs_st.segments_written - store_segs_before,
                        new_segs.len() as u64
                    );
                    assert_eq!(cs_st.bytes_uploaded - store_bytes_before, expected_new_bytes);

                    (*ov.base_manifest).clone()
                };

                // Verify manifest loaded from head matches overlay base_manifest exactly.
                let (head, _) =
                    TieredVolumeManifest::load_head(obj.as_ref(), "vol-windowed").unwrap();
                assert_eq!(head.manifest_version.0, gen2.manifest_version_id);
                let loaded =
                    TieredVolumeManifest::load_manifest(obj.as_ref(), &head.manifest_version)
                        .unwrap();
                assert_eq!(loaded.chunks.len(), expected_content.len());
                assert_eq!(loaded.chunks.len(), 1_081);
                assert_eq!(loaded.chunks, committed_manifest.chunks);

                // Untouched & unchanged chunks retain exact base ChunkLocs.
                assert_eq!(loaded.chunks[&0], base_c0_loc);
                assert_eq!(loaded.chunks[&3], base_c3_loc);
                assert_eq!(loaded.chunks[&1150], base_c1150_loc);

                // Discarded and zero-written chunks across all 3 windows are absent.
                for zero_c in [1u32, 2, 40, 550, 560, 1075, 1084, 1085, 1090] {
                    assert!(
                        !loaded.chunks.contains_key(&zero_c),
                        "expected chunk {zero_c} to be absent from manifest"
                    );
                }

                // Intra-window and cross-window duplicate content share identical ChunkLocs.
                let loc_a = loaded.chunks[&10];
                assert_eq!(loaded.chunks[&20], loc_a, "intra-window dup chunk 20");
                assert_eq!(loaded.chunks[&520], loc_a, "cross-window dup chunk 520");
                for c in 1025u32..1055 {
                    assert_eq!(
                        loaded.chunks[&c], loc_a,
                        "window-2 cross-window dup chunk {c} must reuse window-0 ChunkLoc"
                    );
                }
                let loc_b = loaded.chunks[&30];
                assert_eq!(loaded.chunks[&530], loc_b, "cross-window dup chunk 530");
                let loc_c = loaded.chunks[&540];
                for c in 1055u32..1075 {
                    assert_eq!(
                        loaded.chunks[&c], loc_c,
                        "window-2 cross-window dup chunk {c} must reuse window-1 ChunkLoc"
                    );
                }

                // Verify bit-for-bit cold readback across all categories via a fresh TieredChunkStore.
                let cold_cs = TieredChunkStore::in_memory(obj.clone(), 16 * CHUNK_SIZE).unwrap();
                for check_c in [
                    0u32, 3, 4, 10, 20, 30, 512, 513, 520, 530, 540, 600, 1024, 1025, 1054, 1055,
                    1074, 1091, 1100, 1150,
                ] {
                    let loc = loaded.chunks[&check_c];
                    let got = cold_cs.get_chunk(&loc).unwrap();
                    assert_eq!(
                        got.as_slice(),
                        expected_content[&check_c].as_slice(),
                        "cold readback mismatch at chunk {check_c}"
                    );
                }
            });

            // Phase 2: Prove a 2-window commit where Window 1 is 100% duplicates of Window 0
            // writes ZERO segments for Window 1 (exact 1 segment PUT + 1 manifest + 1 head = 3 PUTs).
            let obj_dedup = Arc::new(InMemoryObjectStore::new());
            let cs_dedup =
                Arc::new(TieredChunkStore::in_memory(obj_dedup.clone(), 16 * CHUNK_SIZE).unwrap());
            let dedup_chunks = COMMIT_WINDOW_CHUNKS + 200;
            let dedup_size = (dedup_chunks as u64) * (CHUNK_SIZE as u64);
            let mut dedup_base = TieredVolumeManifest::empty("vol-dedup-win", dedup_size);
            dedup_base.finalize_version_id();
            let mut dedup_ov = TieredSlotOverlay::open(
                "/dev/ublkb-dedup".to_string(),
                "vol-dedup-win".to_string(),
                2,
                dedup_size,
                64 * CHUNK_SIZE,
                Arc::new(dedup_base),
                cs_dedup.clone(),
                FenceToken(0),
                tmp.path().join("slot_dedup.dirty"),
            )
            .unwrap();
            let patterns: Vec<Vec<u8>> =
                (0..8u32).map(|k| make_pattern_chunk(70_000 + k)).collect();
            for c in 0..dedup_chunks as u32 {
                let off = (c as u64) * (CHUNK_SIZE as u64);
                dedup_ov
                    .spill_file
                    .write_all_at(&patterns[(c as usize) % patterns.len()], off)
                    .unwrap();
                bit_set(&mut dedup_ov.dirty_bitmap, c);
            }
            obj_dedup.reset_stats();

            let dedup_res = dedup_ov.commit_tiered(true, None, true).unwrap();
            assert_eq!(dedup_res.dirty_chunks, dedup_chunks);
            assert_eq!(dedup_ov.stats.segments_written, 1);
            assert_eq!(obj_dedup.list_prefix("seg/").unwrap().len(), 1);
            assert_eq!(
                obj_dedup.stats().puts,
                3,
                "expected exactly 1 segment PUT + 1 manifest PUT + 1 head CAS across 2 windows when window 1 is all duplicates"
            );
            for c in (COMMIT_WINDOW_CHUNKS as u32)..(dedup_chunks as u32) {
                assert_eq!(
                    dedup_ov.base_manifest.chunks[&c],
                    dedup_ov.base_manifest.chunks[&(c % 8)],
                    "chunk {c} in window 1 must deduplicate to window-0 ChunkLoc"
                );
            }
        }

        #[test]
        fn commit_tiered_mid_window_failure_preserves_overlay_state_and_recovers_on_retry() {
            use kelson_core::{InMemoryObjectStore, ObjectMeta, ObjectStore, StoreStats};

            struct FailNthSegmentPutStore {
                inner: InMemoryObjectStore,
                seg_put_attempts: AtomicU64,
                fail_on_attempt: AtomicU64,
            }

            impl ObjectStore for FailNthSegmentPutStore {
                fn put(&self, key: &str, data: Vec<u8>) -> kelson_core::Result<ObjectMeta> {
                    self.inner.put(key, data)
                }
                fn get(&self, key: &str) -> kelson_core::Result<(Vec<u8>, ObjectMeta)> {
                    self.inner.get(key)
                }
                fn get_range(
                    &self,
                    key: &str,
                    range: std::ops::Range<u64>,
                ) -> kelson_core::Result<Vec<u8>> {
                    self.inner.get_range(key, range)
                }
                fn put_if_absent(
                    &self,
                    key: &str,
                    data: Vec<u8>,
                ) -> kelson_core::Result<ObjectMeta> {
                    if key.starts_with("seg/") {
                        let attempt = self.seg_put_attempts.fetch_add(1, Ordering::SeqCst) + 1;
                        if attempt == self.fail_on_attempt.load(Ordering::SeqCst) {
                            return Err(KelsonError::Storage(format!(
                                "injected mid-window segment PUT failure at attempt {attempt}"
                            )));
                        }
                    }
                    self.inner.put_if_absent(key, data)
                }
                fn put_if_match(
                    &self,
                    key: &str,
                    expected_etag: &str,
                    data: Vec<u8>,
                ) -> kelson_core::Result<ObjectMeta> {
                    self.inner.put_if_match(key, expected_etag, data)
                }
                fn delete(&self, key: &str) -> kelson_core::Result<bool> {
                    self.inner.delete(key)
                }
                fn list_prefix(&self, prefix: &str) -> kelson_core::Result<Vec<ObjectMeta>> {
                    self.inner.list_prefix(prefix)
                }
                fn exists(&self, key: &str) -> kelson_core::Result<bool> {
                    self.inner.exists(key)
                }
                fn stats(&self) -> StoreStats {
                    self.inner.stats()
                }
                fn reset_stats(&self) {
                    self.inner.reset_stats();
                }
            }

            let tmp = tempfile::tempdir().unwrap();
            let store = Arc::new(FailNthSegmentPutStore {
                inner: InMemoryObjectStore::new(),
                seg_put_attempts: AtomicU64::new(0),
                fail_on_attempt: AtomicU64::new(2), // Window 0 succeeds (seg #1), Window 1 fails (seg #2).
            });
            let cs = Arc::new(TieredChunkStore::in_memory(store.clone(), 16 * CHUNK_SIZE).unwrap());
            let total_chunks = (COMMIT_WINDOW_CHUNKS + 64) as u32; // 576 chunks across 2 windows
            let vol_size = (total_chunks as u64) * (CHUNK_SIZE as u64);
            let mut base = TieredVolumeManifest::empty("vol-retry", vol_size);
            base.finalize_version_id();
            let mut ov = TieredSlotOverlay::open(
                "/dev/ublkb-retry".to_string(),
                "vol-retry".to_string(),
                1,
                vol_size,
                64 * CHUNK_SIZE,
                Arc::new(base),
                cs.clone(),
                FenceToken(0),
                tmp.path().join("slot_retry.dirty"),
            )
            .unwrap();

            for c in 0..total_chunks {
                let mut buf = vec![((c % 251) as u8).wrapping_add(1); CHUNK_SIZE];
                buf[..4].copy_from_slice(&c.to_le_bytes());
                let off = (c as u64) * (CHUNK_SIZE as u64);
                ov.spill_file.write_all_at(&buf, off).unwrap();
                bit_set(&mut ov.dirty_bitmap, c);
            }

            let ver_before = ov.base_manifest.version_id.clone();
            let mgen_before = ov.manifest_gen;
            let fence_before = ov.fence_token;
            let dirty_before = ov.dirty_bitmap.clone();
            let spill_len_before = ov.spill_file.metadata().unwrap().len();

            // Attempt 1 fails on Window 1's segment PUT.
            let err = ov.commit_tiered(true, None, true).unwrap_err();
            assert!(
                err.to_string()
                    .contains("injected mid-window segment PUT failure"),
                "unexpected error: {err:#}"
            );

            // Overlay state, bitmaps, spill_file, fence, and commit stats must remain intact.
            assert_eq!(ov.base_manifest.version_id, ver_before);
            assert_eq!(ov.manifest_gen, mgen_before);
            assert_eq!(ov.fence_token, fence_before);
            assert_eq!(ov.dirty_bitmap, dirty_before);
            assert_eq!(ov.spill_file.metadata().unwrap().len(), spill_len_before);
            assert_eq!(ov.stats.cow_commits, 0);
            assert_eq!(ov.stats.segments_written, 0);
            assert_eq!(ov.stats.uploaded_bytes, 0);
            assert_eq!(store.list_prefix("seg/").unwrap().len(), 1);

            // Disable fault injection and retry: Window 0 dedups against seg #1, Window 1 uploads seg #2.
            store.fail_on_attempt.store(0, Ordering::SeqCst);
            let ok = ov.commit_tiered(true, None, true).unwrap();
            assert_eq!(ok.dirty_chunks, total_chunks as usize);
            assert_eq!(ov.stats.cow_commits, 1);
            assert_eq!(
                ov.stats.segments_written, 1,
                "retry must dedup window 0 against already-uploaded seg #1 and only upload window 1"
            );
            assert_eq!(store.list_prefix("seg/").unwrap().len(), 2);
            assert_eq!(ov.spill_file.metadata().unwrap().len(), 0);
            assert!(union_set_bits(&ov.dirty_bitmap, &ov.zeroed_bitmap).is_empty());
            assert_eq!(ov.base_manifest.chunks.len(), total_chunks as usize);

            // Verify cold readback of chunks from both Window 0 and Window 1.
            let cold = TieredChunkStore::in_memory(store, 16 * CHUNK_SIZE).unwrap();
            for c in [0u32, 1, 511, 512, 575] {
                let loc = ov.base_manifest.chunks[&c];
                let got = cold.get_chunk(&loc).unwrap();
                let mut expected = vec![((c % 251) as u8).wrapping_add(1); CHUNK_SIZE];
                expected[..4].copy_from_slice(&c.to_le_bytes());
                assert_eq!(got.as_slice(), expected.as_slice(), "chunk {c} mismatch");
            }
        }

        #[test]
        fn round8h_block_termination_signals_inherited_by_tiered_context_tokio_workers() {
            // Save and restore the calling test thread's original signal mask on drop so
            // parallel tests in the same binary are unaffected.
            struct SigMaskRestore(libc::sigset_t);
            impl Drop for SigMaskRestore {
                fn drop(&mut self) {
                    unsafe {
                        libc::pthread_sigmask(libc::SIG_SETMASK, &self.0, std::ptr::null_mut());
                    }
                }
            }
            let mut orig_mask: libc::sigset_t = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut orig_mask)
            };
            assert_eq!(rc, 0, "querying original thread sigmask must succeed");
            let _restore = SigMaskRestore(orig_mask);

            // Mirror `main()`'s required startup ordering: mask termination signals FIRST,
            // BEFORE `UblkTieredContext::new(...)` spawns the `kelson-ublkd-fetch` Tokio pool.
            let _sigset = block_termination_signals().unwrap();
            assert!(
                termination_signals_are_blocked(),
                "calling thread must have SIGTERM and SIGINT blocked"
            );

            let tmp = tempfile::tempdir().unwrap();
            let nvme_dir = tmp.path().join("nvme_sigmask");
            let ctx = UblkTieredContext::new(None, nvme_dir, 4 * CHUNK_SIZE, 1024 * 1024).unwrap();

            // Synchronize 4 concurrent tasks on a 4-party barrier so all 4 Tokio worker threads
            // in `kelson-ublkd-fetch` execute simultaneously and report their thread signal masks.
            let rt = ctx
                .fetcher
                .rt
                .as_ref()
                .expect("fetcher Tokio runtime must be live");
            let worker_results: Vec<bool> = rt.block_on(async {
                let barrier = Arc::new(tokio::sync::Barrier::new(4));
                let mut handles = Vec::with_capacity(4);
                for _ in 0..4 {
                    let b = Arc::clone(&barrier);
                    handles.push(tokio::spawn(async move {
                        b.wait().await;
                        termination_signals_are_blocked()
                    }));
                }
                let mut results = Vec::with_capacity(4);
                for h in handles {
                    results.push(h.await.unwrap());
                }
                results
            });
            assert_eq!(
                worker_results,
                vec![true, true, true, true],
                "every kelson-ublkd-fetch Tokio worker thread must inherit blocked SIGTERM/SIGINT"
            );

            // Also confirm a freshly spawned OS thread inherits blocked SIGTERM/SIGINT.
            let child_blocked = std::thread::spawn(termination_signals_are_blocked)
                .join()
                .unwrap();
            assert!(
                child_blocked,
                "threads spawned after block_termination_signals() must inherit blocked SIGTERM/SIGINT"
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    linux_impl::main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("kelson-ublkd requires Linux ublk_drv");
}
