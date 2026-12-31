//! Warm idle auto-handoff lease manager for `ComputeBackend` attachments.
//!
//! Keeps recently used attachments warm across sequential `/compute/exec` calls on the same
//! `(workspace_id, branch)` while strictly invalidating on head divergence / offline mutations
//! and bounding slot utilization (`max_leases`) so fixed-slot Firecracker pools never deadlock.

use kelson_compute::{ComputeBackend, GpuLeaseAdvisor};
use kelson_core::{
    AttachmentId, BranchName, ComputeSpec, KelsonError, Result, VersionId, WorkspaceId,
};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{
    Arc, Mutex, MutexGuard,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

const MAX_TRACKED_BRANCH_EPOCHS: usize = 4096;
const MAX_TRACKED_WS_EPOCHS: usize = 2048;
pub const DEFAULT_GPU_WARM_IDLE_SECS: u64 = 30;

/// Canonical fingerprint of the execution-shaping fields of a [`ComputeSpec`] so
/// warm leases are safely partitioned across distinct images, resource tiers, GPU configs,
/// network/allowlist policies, and `/dev/shm` or read-only cache mount configurations.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct SpecFingerprint(pub String);

impl SpecFingerprint {
    pub fn from_spec(spec: &ComputeSpec) -> Self {
        let mut allowed_hosts = spec.allowed_hosts.clone();
        allowed_hosts.sort();
        allowed_hosts.dedup();
        let mut cache_mounts: Vec<(&str, &str)> = spec
            .cache_mounts
            .iter()
            .map(|m| (m.host_path.as_str(), m.guest_path.as_str()))
            .collect();
        cache_mounts.sort();
        cache_mounts.dedup();
        let canonical = serde_json::json!({
            "image": spec.image,
            "vcpu": spec.vcpu,
            "memory_mib": spec.memory_mib,
            "gpu": spec.gpu.as_ref().map(|g| (&g.gpu_type, g.count)),
            "network": spec.network,
            "allowed_hosts": allowed_hosts,
            "egress_hook_context": spec.egress_hook_context,
            "shm_size_mib": spec.shm_size_mib,
            "pids_limit": spec.pids_limit,
            "cache_mounts": cache_mounts,
            "max_duration_sec": spec.max_duration_sec,
        });
        let digest = VersionId::from_bytes(canonical.to_string().as_bytes());
        Self(digest.0)
    }

    pub fn default_cpu() -> Self {
        Self::from_spec(&ComputeSpec::small_cpu())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Returns the configured maximum idle TTL for warm GPU leases (`KELSON_GPU_WARM_IDLE_SECS`,
/// defaulting to 30 seconds).
pub fn gpu_warm_idle_ttl() -> Duration {
    let secs = std::env::var("KELSON_GPU_WARM_IDLE_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_GPU_WARM_IDLE_SECS);
    Duration::from_secs(secs)
}

type BranchKey = (WorkspaceId, BranchName);
type LeaseKey = (WorkspaceId, BranchName, SpecFingerprint);

#[derive(Debug, Clone)]
struct CapturedEpoch {
    key: BranchKey,
    branch_epoch: u64,
    ws_epoch: u64,
}

/// RAII token tracking an in-flight leased or cold-attaching compute slot.
/// Automatically decrements `in_use` synchronously if dropped without calling `checkin()`.
pub struct InUseGuard {
    pool: Arc<Mutex<LeasePoolState>>,
    active_mirror: Arc<AtomicUsize>,
    captured: Option<CapturedEpoch>,
    armed: bool,
}

impl InUseGuard {
    fn new(
        pool: Arc<Mutex<LeasePoolState>>,
        active_mirror: Arc<AtomicUsize>,
        captured: Option<CapturedEpoch>,
    ) -> Self {
        Self {
            pool,
            active_mirror,
            captured,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for InUseGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let mut st = lock_pool(&self.pool);
        st.in_use = st.in_use.saturating_sub(1);
        if let Some(ref cap) = self.captured {
            st.decrement_active_key(&cap.key);
        }
        self.active_mirror
            .store(st.idle.len().saturating_add(st.in_use), Ordering::Relaxed);
    }
}

/// Local RAII guard that spawns `compute.release(&id)` if dropped before being defused via
/// `take()`, ensuring future cancellation across an `.await` never leaks a checked-out attachment.
struct AttachmentReleaseOnDrop {
    compute: Arc<dyn ComputeBackend>,
    attachment_id: Option<AttachmentId>,
    runtime_handle: Option<tokio::runtime::Handle>,
}

impl AttachmentReleaseOnDrop {
    fn new(compute: Arc<dyn ComputeBackend>, attachment_id: AttachmentId) -> Self {
        Self {
            compute,
            attachment_id: Some(attachment_id),
            runtime_handle: tokio::runtime::Handle::try_current().ok(),
        }
    }

    fn take(&mut self) -> Option<AttachmentId> {
        self.attachment_id.take()
    }
}

impl Drop for AttachmentReleaseOnDrop {
    fn drop(&mut self) {
        if let Some(id) = self.attachment_id.take() {
            let compute = Arc::clone(&self.compute);
            let handle = self
                .runtime_handle
                .clone()
                .or_else(|| tokio::runtime::Handle::try_current().ok());
            if let Some(handle) = handle {
                handle.spawn(async move {
                    let _ = compute.release(&id).await;
                });
            }
        }
    }
}

fn lock_pool(pool: &Mutex<LeasePoolState>) -> MutexGuard<'_, LeasePoolState> {
    pool.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub struct CheckedOutLease {
    pub attachment_id: AttachmentId,
    pub base_version: VersionId,
    pub exec_count: u64,
    pub guard: InUseGuard,
}

#[derive(Debug, Clone, Serialize)]
pub struct LeaseInfo {
    pub workspace_id: String,
    pub branch: String,
    pub attachment_id: String,
    pub base_version: String,
    pub idle_ms: u64,
    pub exec_count: u64,
    pub ttl_ms: u64,
}

struct IdleLease {
    attachment_id: AttachmentId,
    base_version: VersionId,
    last_used: Instant,
    ttl: Duration,
    exec_count: u64,
}

struct LeasePoolState {
    idle: HashMap<LeaseKey, IdleLease>,
    epochs: HashMap<BranchKey, u64>,
    ws_epochs: HashMap<WorkspaceId, u64>,
    active_keys: HashMap<BranchKey, usize>,
    in_use: usize,
}

impl LeasePoolState {
    fn increment_active_key(&mut self, key: &BranchKey) {
        *self.active_keys.entry(key.clone()).or_insert(0) += 1;
    }

    fn decrement_active_key(&mut self, key: &BranchKey) {
        if let Some(cnt) = self.active_keys.get_mut(key) {
            if *cnt <= 1 {
                self.active_keys.remove(key);
            } else {
                *cnt -= 1;
            }
        }
    }

    fn prune_epochs_if_needed(&mut self) {
        if self.epochs.len() > MAX_TRACKED_BRANCH_EPOCHS {
            let idle = &self.idle;
            let active = &self.active_keys;
            self.epochs.retain(|(w, b), _| {
                idle.keys().any(|(iw, ib, _)| iw == w && ib == b)
                    || active.contains_key(&(w.clone(), b.clone()))
            });
        }
        if self.ws_epochs.len() > MAX_TRACKED_WS_EPOCHS {
            let idle = &self.idle;
            let active = &self.active_keys;
            self.ws_epochs.retain(|ws, _| {
                idle.keys().any(|(w, _, _)| w == ws) || active.keys().any(|(w, _)| w == ws)
            });
        }
    }
}

pub struct WarmLeaseManager {
    compute: Arc<dyn ComputeBackend>,
    default_ttl: Duration,
    max_leases: usize,
    state: Arc<Mutex<LeasePoolState>>,
    active_mirror: Arc<AtomicUsize>,
    evictions_cb: Option<Arc<dyn Fn() + Send + Sync>>,
    reaper_cancel: Mutex<Option<CancellationToken>>,
}

impl WarmLeaseManager {
    pub fn new(
        compute: Arc<dyn ComputeBackend>,
        default_ttl: Duration,
        max_leases: usize,
        evictions_cb: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        Self {
            compute,
            default_ttl,
            max_leases,
            state: Arc::new(Mutex::new(LeasePoolState {
                idle: HashMap::new(),
                epochs: HashMap::new(),
                ws_epochs: HashMap::new(),
                active_keys: HashMap::new(),
                in_use: 0,
            })),
            active_mirror: Arc::new(AtomicUsize::new(0)),
            evictions_cb,
            reaper_cancel: Mutex::new(None),
        }
    }

    pub fn default_ttl(&self) -> Duration {
        self.default_ttl
    }

    pub fn default_ttl_ms(&self) -> u64 {
        self.default_ttl.as_millis() as u64
    }

    /// Computes the effective warm lease idle TTL for `spec`, using [`GpuLeaseAdvisor`] and
    /// `KELSON_GPU_WARM_IDLE_SECS` (default 30s) to keep expensive GPU attachments tightly bounded.
    pub fn effective_ttl_for_spec(
        &self,
        spec: &ComputeSpec,
        requested_ttl: Option<Duration>,
    ) -> Duration {
        let base = requested_ttl.unwrap_or(self.default_ttl);
        if base.is_zero() {
            return Duration::ZERO;
        }
        if spec.gpu.is_some() {
            let gpu_cap = gpu_warm_idle_ttl();
            if gpu_cap.is_zero() {
                return Duration::ZERO;
            }
            let capped = base.min(gpu_cap);
            let gpu_count = spec.gpu.as_ref().map(|g| g.count.max(1)).unwrap_or(1) as f64;
            let gpu_price_per_sec = 0.0005 * gpu_count;
            let restore_sec = 10.0;
            let latency_penalty_per_sec = 0.001;
            // Apply GpuLeaseAdvisor cost/restore tradeoff (~10s restore, $0.0005/s per GPU,
            // $0.001/s latency). When holding idle for `base` exceeds the break-even threshold,
            // actively shorten the warm GPU TTL to release idle GPU capacity sooner.
            if GpuLeaseAdvisor::should_release(
                base.as_secs_f64(),
                restore_sec,
                gpu_price_per_sec,
                latency_penalty_per_sec,
            ) {
                let break_even_secs = (restore_sec
                    * (1.0 + latency_penalty_per_sec / gpu_price_per_sec))
                    .floor() as u64;
                let half_cap = capped / 2;
                let advised = Duration::from_secs(break_even_secs.max(1));
                return half_cap
                    .min(advised)
                    .max(Duration::from_secs(1))
                    .min(capped);
            }
            return capped;
        }
        base
    }

    pub fn active_count(&self) -> usize {
        self.active_mirror.load(Ordering::Relaxed)
    }

    fn update_mirror(&self, st: &LeasePoolState) {
        self.active_mirror
            .store(st.idle.len().saturating_add(st.in_use), Ordering::Relaxed);
    }

    fn drain_expired_locked(&self, st: &mut LeasePoolState) -> Vec<AttachmentId> {
        let now = Instant::now();
        let mut to_release = Vec::new();
        st.idle.retain(|_, lease| {
            let expired = lease.ttl.is_zero() || now.duration_since(lease.last_used) >= lease.ttl;
            if expired {
                to_release.push(lease.attachment_id.clone());
            }
            !expired
        });
        st.prune_epochs_if_needed();
        self.update_mirror(st);
        to_release
    }

    fn spawn_release_ids(
        &self,
        ids: Vec<AttachmentId>,
        count_evictions: bool,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if ids.is_empty() {
            return None;
        }
        let compute = Arc::clone(&self.compute);
        let cb = if count_evictions {
            self.evictions_cb.clone()
        } else {
            None
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            // Spawn so caller cancellation cannot leak released attachments.
            Some(handle.spawn(async move {
                for id in ids {
                    if let Some(ref f) = cb {
                        f();
                    }
                    let _ = compute.release(&id).await;
                }
            }))
        } else {
            None
        }
    }

    async fn release_ids(&self, ids: Vec<AttachmentId>) {
        if let Some(join) = self.spawn_release_ids(ids, true) {
            let _ = join.await;
        }
    }

    /// Checks out a matching warm lease for `(ws, branch)` using the default CPU spec fingerprint.
    pub async fn checkout(
        &self,
        ws: &WorkspaceId,
        branch: &BranchName,
        current_head: &VersionId,
    ) -> Option<CheckedOutLease> {
        self.checkout_with_spec(ws, branch, &SpecFingerprint::default_cpu(), current_head)
            .await
    }

    /// Checks out a matching warm lease for `(ws, branch, spec_fp)` iff its `base_version` equals
    /// `current_head`. Expired or stale leases are evicted and released cleanly.
    pub async fn checkout_with_spec(
        &self,
        ws: &WorkspaceId,
        branch: &BranchName,
        spec_fp: &SpecFingerprint,
        current_head: &VersionId,
    ) -> Option<CheckedOutLease> {
        let key = (ws.clone(), branch.clone(), spec_fp.clone());
        let branch_key = (ws.clone(), branch.clone());
        let (to_release, matched) = {
            let mut st = lock_pool(&self.state);
            let mut to_release = self.drain_expired_locked(&mut st);
            let entry = st.idle.remove(&key);
            if let Some(e) = entry {
                if e.base_version == *current_head {
                    st.in_use = st.in_use.saturating_add(1);
                    let branch_epoch = st.epochs.get(&branch_key).copied().unwrap_or(0);
                    let ws_epoch = st.ws_epochs.get(&branch_key.0).copied().unwrap_or(0);
                    st.increment_active_key(&branch_key);
                    self.update_mirror(&st);
                    let guard = InUseGuard::new(
                        Arc::clone(&self.state),
                        Arc::clone(&self.active_mirror),
                        Some(CapturedEpoch {
                            key: branch_key,
                            branch_epoch,
                            ws_epoch,
                        }),
                    );
                    let att_guard =
                        AttachmentReleaseOnDrop::new(Arc::clone(&self.compute), e.attachment_id);
                    (
                        to_release,
                        Some((att_guard, e.base_version, e.exec_count, guard)),
                    )
                } else {
                    to_release.push(e.attachment_id);
                    self.update_mirror(&st);
                    (to_release, None)
                }
            } else {
                self.update_mirror(&st);
                (to_release, None)
            }
        };
        if !to_release.is_empty() {
            self.release_ids(to_release).await;
        }
        let (mut att_guard, base_version, exec_count, guard) = matched?;
        let attachment_id = att_guard.take()?;
        Some(CheckedOutLease {
            attachment_id,
            base_version,
            exec_count,
            guard,
        })
    }

    /// Reserves an active slot prior to a cold `compute.attach()`, evicting the oldest idle
    /// lease(s) first whenever `idle + in_use >= max_leases` (prevents fixed-slot deadlock).
    pub async fn prepare_for_cold_attach(&self) -> InUseGuard {
        self.prepare_inner(None).await
    }

    /// Like `prepare_for_cold_attach`, but binds the returned guard to the current invalidation
    /// epoch of `(ws, branch)` (and wildcard workspace epoch) so a concurrent `evict`/`invalidate`
    /// prevents stale `checkin`.
    pub async fn prepare_for_cold_attach_for(
        &self,
        ws: &WorkspaceId,
        branch: &BranchName,
    ) -> InUseGuard {
        self.prepare_inner(Some((ws.clone(), branch.clone()))).await
    }

    /// Atomically evaluates `quota_check(current_active)` and reserves an active compute slot
    /// under the lease pool lock so concurrent requests cannot TOCTOU-race past concurrent VM caps.
    pub async fn prepare_for_cold_attach_checked<F>(
        &self,
        target: Option<(&WorkspaceId, &BranchName)>,
        quota_check: F,
    ) -> Result<InUseGuard>
    where
        F: FnOnce(usize) -> std::result::Result<(), String>,
    {
        let key_opt = target.map(|(ws, br)| (ws.clone(), br.clone()));
        let (to_release, res) = {
            let mut st = lock_pool(&self.state);
            let mut evicted_ids = self.drain_expired_locked(&mut st);
            if self.max_leases > 0 {
                while st.idle.len() + st.in_use >= self.max_leases {
                    let oldest_key = st
                        .idle
                        .iter()
                        .min_by_key(|(_, l)| l.last_used)
                        .map(|(k, _)| k.clone());
                    let Some(key) = oldest_key else {
                        break;
                    };
                    if let Some(evicted) = st.idle.remove(&key) {
                        evicted_ids.push(evicted.attachment_id);
                    }
                }
            }
            let current_active = st.idle.len().saturating_add(st.in_use);
            if let Err(msg) = quota_check(current_active) {
                self.update_mirror(&st);
                let formatted = if msg.contains("concurrent_vm_limit_exceeded") {
                    msg
                } else {
                    format!("concurrent_vm_limit_exceeded: {msg}")
                };
                (evicted_ids, Err(KelsonError::InvalidArgument(formatted)))
            } else {
                st.in_use = st.in_use.saturating_add(1);
                let captured = key_opt.map(|k| {
                    let branch_epoch = st.epochs.get(&k).copied().unwrap_or(0);
                    let ws_epoch = st.ws_epochs.get(&k.0).copied().unwrap_or(0);
                    st.increment_active_key(&k);
                    CapturedEpoch {
                        key: k,
                        branch_epoch,
                        ws_epoch,
                    }
                });
                self.update_mirror(&st);
                let guard = InUseGuard::new(
                    Arc::clone(&self.state),
                    Arc::clone(&self.active_mirror),
                    captured,
                );
                (evicted_ids, Ok(guard))
            }
        };
        if !to_release.is_empty() {
            self.release_ids(to_release).await;
        }
        res
    }

    async fn prepare_inner(&self, key_opt: Option<BranchKey>) -> InUseGuard {
        let (to_release, guard) = {
            let mut st = lock_pool(&self.state);
            let mut evicted_ids = self.drain_expired_locked(&mut st);
            if self.max_leases > 0 {
                while st.idle.len() + st.in_use >= self.max_leases {
                    let oldest_key = st
                        .idle
                        .iter()
                        .min_by_key(|(_, l)| l.last_used)
                        .map(|(k, _)| k.clone());
                    let Some(key) = oldest_key else {
                        break;
                    };
                    if let Some(evicted) = st.idle.remove(&key) {
                        evicted_ids.push(evicted.attachment_id);
                    }
                }
            }
            st.in_use = st.in_use.saturating_add(1);
            let captured = key_opt.map(|k| {
                let branch_epoch = st.epochs.get(&k).copied().unwrap_or(0);
                let ws_epoch = st.ws_epochs.get(&k.0).copied().unwrap_or(0);
                st.increment_active_key(&k);
                CapturedEpoch {
                    key: k,
                    branch_epoch,
                    ws_epoch,
                }
            });
            self.update_mirror(&st);
            // Construct guard immediately so cancellation during `release_ids` still decrements `in_use`.
            let guard = InUseGuard::new(
                Arc::clone(&self.state),
                Arc::clone(&self.active_mirror),
                captured,
            );
            (evicted_ids, guard)
        };
        if !to_release.is_empty() {
            self.release_ids(to_release).await;
        }
        guard
    }

    /// Synchronously transfers `attachment_id` into the idle pool under the default CPU spec
    /// fingerprint.
    #[allow(clippy::too_many_arguments)]
    pub fn checkin_now(
        &self,
        ws: WorkspaceId,
        branch: BranchName,
        attachment_id: AttachmentId,
        base_version: VersionId,
        exec_count: u64,
        ttl: Duration,
        guard: InUseGuard,
    ) -> Option<tokio::task::JoinHandle<()>> {
        self.checkin_with_spec_now(
            ws,
            branch,
            SpecFingerprint::default_cpu(),
            attachment_id,
            base_version,
            exec_count,
            ttl,
            guard,
        )
    }

    /// Synchronously transfers `attachment_id` into the idle pool for `(ws, branch, spec_fp)`
    /// (or schedules an uncancelled release task if `ttl == 0`, the attachment is dirty/tainted,
    /// or `(ws, branch)` / `ws` was invalidated while checked out).
    #[allow(clippy::too_many_arguments)]
    pub fn checkin_with_spec_now(
        &self,
        ws: WorkspaceId,
        branch: BranchName,
        spec_fp: SpecFingerprint,
        attachment_id: AttachmentId,
        base_version: VersionId,
        exec_count: u64,
        ttl: Duration,
        mut guard: InUseGuard,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let dirty = self.compute.is_attachment_dirty(&attachment_id);
        if ttl.is_zero() || self.max_leases == 0 || dirty {
            {
                let mut st = lock_pool(&self.state);
                st.in_use = st.in_use.saturating_sub(1);
                if let Some(ref cap) = guard.captured {
                    st.decrement_active_key(&cap.key);
                }
                guard.disarm();
                st.prune_epochs_if_needed();
                self.update_mirror(&st);
            }
            return self.spawn_release_ids(vec![attachment_id], false);
        }

        let branch_key = (ws.clone(), branch.clone());
        let key = (ws, branch, spec_fp);
        let (stale_reject, to_release) = {
            let mut st = lock_pool(&self.state);
            st.in_use = st.in_use.saturating_sub(1);
            if let Some(ref cap) = guard.captured {
                st.decrement_active_key(&cap.key);
            }
            let captured = guard
                .captured
                .as_ref()
                .filter(|c| c.key == branch_key)
                .cloned();
            guard.disarm();

            let current_branch_epoch = st.epochs.get(&branch_key).copied().unwrap_or(0);
            let current_ws_epoch = st.ws_epochs.get(&branch_key.0).copied().unwrap_or(0);
            let is_stale = captured.is_some_and(|cap| {
                cap.branch_epoch != current_branch_epoch || cap.ws_epoch != current_ws_epoch
            });

            if is_stale {
                st.prune_epochs_if_needed();
                self.update_mirror(&st);
                (true, vec![attachment_id])
            } else {
                let mut evicted_ids = Vec::new();
                if let Some(prev) = st.idle.insert(
                    key,
                    IdleLease {
                        attachment_id,
                        base_version,
                        last_used: Instant::now(),
                        ttl,
                        exec_count,
                    },
                ) {
                    evicted_ids.push(prev.attachment_id);
                }
                while st.idle.len() + st.in_use > self.max_leases {
                    let oldest_key = st
                        .idle
                        .iter()
                        .min_by_key(|(_, l)| l.last_used)
                        .map(|(k, _)| k.clone());
                    let Some(oldest) = oldest_key else {
                        break;
                    };
                    if let Some(evicted) = st.idle.remove(&oldest) {
                        evicted_ids.push(evicted.attachment_id);
                    }
                }
                st.prune_epochs_if_needed();
                self.update_mirror(&st);
                (false, evicted_ids)
            }
        };

        self.spawn_release_ids(to_release, !stale_reject)
    }

    /// Returns a warm attachment to the idle pool under the default CPU spec fingerprint.
    #[allow(clippy::too_many_arguments)]
    pub async fn checkin(
        &self,
        ws: WorkspaceId,
        branch: BranchName,
        attachment_id: AttachmentId,
        base_version: VersionId,
        exec_count: u64,
        ttl: Duration,
        guard: InUseGuard,
    ) {
        self.checkin_with_spec(
            ws,
            branch,
            SpecFingerprint::default_cpu(),
            attachment_id,
            base_version,
            exec_count,
            ttl,
            guard,
        )
        .await;
    }

    /// Returns a warm attachment to the idle pool for `(ws, branch, spec_fp)` (or releases it
    /// immediately if `ttl == 0`, dirty, or invalidated while checked out).
    #[allow(clippy::too_many_arguments)]
    pub async fn checkin_with_spec(
        &self,
        ws: WorkspaceId,
        branch: BranchName,
        spec_fp: SpecFingerprint,
        attachment_id: AttachmentId,
        base_version: VersionId,
        exec_count: u64,
        ttl: Duration,
        guard: InUseGuard,
    ) {
        if let Some(join) = self.checkin_with_spec_now(
            ws,
            branch,
            spec_fp,
            attachment_id,
            base_version,
            exec_count,
            ttl,
            guard,
        ) {
            let _ = join.await;
        }
    }

    /// Synchronously bumps the branch invalidation epoch and removes any diverged idle leases
    /// across all spec fingerprints for `(ws, branch)`, spawning backend `release()` asynchronously.
    /// When `new_head` is supplied, preserves idle leases that already match `new_head`.
    pub fn invalidate_nonblocking(
        &self,
        ws: &WorkspaceId,
        branch: &BranchName,
        new_head: Option<VersionId>,
    ) {
        let branch_key = (ws.clone(), branch.clone());
        let removed_ids = {
            let mut st = lock_pool(&self.state);
            let entry_ep = st.epochs.entry(branch_key).or_insert(0);
            *entry_ep = entry_ep.saturating_add(1);
            let mut out = Vec::new();
            st.idle.retain(|(w, b, _), lease| {
                let should_remove = w == ws
                    && b == branch
                    && new_head.as_ref().is_none_or(|h| lease.base_version != *h);
                if should_remove {
                    out.push(lease.attachment_id.clone());
                }
                !should_remove
            });
            st.prune_epochs_if_needed();
            self.update_mirror(&st);
            out
        };
        if !removed_ids.is_empty() {
            let _ = self.spawn_release_ids(removed_ids, true);
        }
    }

    /// Explicitly evicts idle leases matching `ws` (and optionally `branch`) across all spec
    /// fingerprints and bumps their invalidation epochs so concurrent cold attaches cannot
    /// resurrect stale leases.
    pub async fn evict(&self, ws: &WorkspaceId, branch: Option<&BranchName>) -> usize {
        let to_release = {
            let mut st = lock_pool(&self.state);
            let mut out = Vec::new();
            if let Some(br) = branch {
                let ep = st.epochs.entry((ws.clone(), br.clone())).or_insert(0);
                *ep = ep.saturating_add(1);
            } else {
                let ws_ep = st.ws_epochs.entry(ws.clone()).or_insert(0);
                *ws_ep = ws_ep.saturating_add(1);
                let bumped_keys: Vec<BranchKey> = st
                    .idle
                    .keys()
                    .map(|(w, b, _)| (w.clone(), b.clone()))
                    .chain(st.epochs.keys().cloned())
                    .filter(|(w, _)| w == ws)
                    .collect();
                for k in bumped_keys {
                    let ep = st.epochs.entry(k).or_insert(0);
                    *ep = ep.saturating_add(1);
                }
            }
            st.idle.retain(|(w, b, _), lease| {
                let matches = w == ws && branch.is_none_or(|target| b == target);
                if matches {
                    out.push(lease.attachment_id.clone());
                }
                !matches
            });
            st.prune_epochs_if_needed();
            self.update_mirror(&st);
            out
        };
        let count = to_release.len();
        self.release_ids(to_release).await;
        count
    }

    /// Returns a snapshot of currently idle warm leases.
    pub async fn list(&self) -> Vec<LeaseInfo> {
        let now = Instant::now();
        let st = lock_pool(&self.state);
        let mut out: Vec<LeaseInfo> = st
            .idle
            .iter()
            .map(|((ws, br, _), l)| LeaseInfo {
                workspace_id: ws.0.clone(),
                branch: br.0.clone(),
                attachment_id: l.attachment_id.0.clone(),
                base_version: l.base_version.0.clone(),
                idle_ms: now.duration_since(l.last_used).as_millis() as u64,
                exec_count: l.exec_count,
                ttl_ms: l.ttl.as_millis() as u64,
            })
            .collect();
        out.sort_by(|a, b| {
            a.workspace_id
                .cmp(&b.workspace_id)
                .then_with(|| a.branch.cmp(&b.branch))
                .then_with(|| a.attachment_id.cmp(&b.attachment_id))
        });
        out
    }

    /// Cancels the background reaper task if running.
    pub fn stop_reaper(&self) {
        if let Ok(mut guard) = self.reaper_cancel.lock()
            && let Some(ct) = guard.take()
        {
            ct.cancel();
        }
    }

    /// Spawns a background reaper task sweeping expired idle leases every 500 ms.
    /// Call only inside an active Tokio server task (never from sync constructors).
    pub fn start_reaper(&self) {
        let cancel = CancellationToken::new();
        if let Ok(mut guard) = self.reaper_cancel.lock()
            && let Some(prev) = guard.replace(cancel.clone())
        {
            prev.cancel();
        }
        let state = Arc::clone(&self.state);
        let mirror = Arc::clone(&self.active_mirror);
        let compute = Arc::clone(&self.compute);
        let cb = self.evictions_cb.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(500));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = interval.tick() => {
                        let now = Instant::now();
                        let expired = {
                            let mut st = lock_pool(&state);
                            let mut out = Vec::new();
                            st.idle.retain(|_, lease| {
                                let is_exp = lease.ttl.is_zero()
                                    || now.duration_since(lease.last_used) >= lease.ttl;
                                if is_exp {
                                    out.push(lease.attachment_id.clone());
                                }
                                !is_exp
                            });
                            st.prune_epochs_if_needed();
                            mirror.store(
                                st.idle.len().saturating_add(st.in_use),
                                Ordering::Relaxed,
                            );
                            out
                        };
                        for id in expired {
                            if let Some(ref f) = cb {
                                f();
                            }
                            let _ = compute.release(&id).await;
                        }
                    }
                }
            }
        });
    }

    /// Cancels the background reaper and releases every idle lease on graceful server shutdown.
    pub async fn shutdown_all(&self) {
        self.stop_reaper();
        let drained: Vec<AttachmentId> = {
            let mut st = lock_pool(&self.state);
            let ids = st.idle.drain().map(|(_, l)| l.attachment_id).collect();
            self.update_mirror(&st);
            ids
        };
        for id in drained {
            let _ = self.compute.release(&id).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kelson_compute::LocalSandboxBackend;
    use kelson_core::{ComputeSpec, InMemoryObjectStore};
    use kelson_fs::WorkspaceStore;
    use kelson_tx::TxStore;

    fn test_backend() -> (WorkspaceStore, Arc<dyn ComputeBackend>) {
        let ws = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx = Arc::new(TxStore::open_in_memory().unwrap());
        let compute: Arc<dyn ComputeBackend> = Arc::new(LocalSandboxBackend::new(ws.clone(), tx));
        (ws, compute)
    }

    #[tokio::test]
    async fn lease_checkout_head_mismatch_ttl_and_lru_eviction() {
        let (ws_store, compute) = test_backend();
        let evictions = Arc::new(AtomicUsize::new(0));
        let ev_cb = Arc::clone(&evictions);
        let mgr = WarmLeaseManager::new(
            Arc::clone(&compute),
            Duration::from_millis(200),
            2,
            Some(Arc::new(move || {
                ev_cb.fetch_add(1, Ordering::Relaxed);
            })),
        );

        let w1 = ws_store.create_workspace(None).unwrap();
        let w2 = ws_store.create_workspace(None).unwrap();
        let w3 = ws_store.create_workspace(None).unwrap();
        let main = BranchName::main_branch();

        // 1. Checkout hit on matching head
        let g1 = mgr.prepare_for_cold_attach().await;
        let a1 = compute
            .attach(&w1.workspace_id, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        mgr.checkin(
            w1.workspace_id.clone(),
            main.clone(),
            a1.attachment_id.clone(),
            w1.id.clone(),
            1,
            Duration::from_secs(10),
            g1,
        )
        .await;
        let hit = mgr
            .checkout(&w1.workspace_id, &main, &w1.id)
            .await
            .expect("expected warm lease hit");
        assert_eq!(hit.attachment_id, a1.attachment_id);
        assert_eq!(hit.exec_count, 1);
        mgr.checkin(
            w1.workspace_id.clone(),
            main.clone(),
            hit.attachment_id,
            w1.id.clone(),
            2,
            Duration::from_secs(10),
            hit.guard,
        )
        .await;

        // 2. Head mismatch evicts stale lease
        let stale = mgr
            .checkout(&w1.workspace_id, &main, &VersionId::new("diverged-ver"))
            .await;
        assert!(stale.is_none());
        assert_eq!(evictions.load(Ordering::Relaxed), 1);

        // 3. Max-leases LRU eviction when filling 3 workspaces into max_leases=2
        for w in [&w1, &w2] {
            let g = mgr.prepare_for_cold_attach().await;
            let a = compute
                .attach(&w.workspace_id, &main, ComputeSpec::small_cpu(), false)
                .await
                .unwrap();
            mgr.checkin(
                w.workspace_id.clone(),
                main.clone(),
                a.attachment_id,
                w.id.clone(),
                1,
                Duration::from_secs(10),
                g,
            )
            .await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let g3 = mgr.prepare_for_cold_attach().await;
        let a3 = compute
            .attach(&w3.workspace_id, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        mgr.checkin(
            w3.workspace_id.clone(),
            main.clone(),
            a3.attachment_id,
            w3.id.clone(),
            1,
            Duration::from_millis(40),
            g3,
        )
        .await;
        assert_eq!(mgr.list().await.len(), 2);
        assert!(evictions.load(Ordering::Relaxed) >= 2);

        // 4. Short TTL expiry drops w3 lease on checkout
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            mgr.checkout(&w3.workspace_id, &main, &w3.id)
                .await
                .is_none()
        );
        mgr.shutdown_all().await;
        assert!(mgr.list().await.is_empty());
    }

    #[tokio::test]
    async fn wildcard_evict_blocks_concurrent_cold_attach_for_unseen_branch() {
        let (ws_store, compute) = test_backend();
        let mgr = WarmLeaseManager::new(Arc::clone(&compute), Duration::from_secs(30), 4, None);
        let w = ws_store.create_workspace(None).unwrap();
        let feat = BranchName::new("feature-unseen");
        ws_store.fork_branch(&w.workspace_id, &w.id, &feat).unwrap();

        // Concurrent cold attach starts BEFORE `feat` ever appears in `idle` or `epochs`.
        let guard = mgr
            .prepare_for_cold_attach_for(&w.workspace_id, &feat)
            .await;
        let att = compute
            .attach(&w.workspace_id, &feat, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();

        // Wildcard workspace eviction (`branch = None`) happens while attach is in flight.
        mgr.evict(&w.workspace_id, None).await;

        // Checkin must reject and release the stale attachment rather than inserting into `idle`.
        mgr.checkin(
            w.workspace_id.clone(),
            feat.clone(),
            att.attachment_id,
            w.id.clone(),
            1,
            Duration::from_secs(30),
            guard,
        )
        .await;

        assert!(
            mgr.list().await.is_empty(),
            "wildcard evict must prevent concurrent cold attach on unseen branch from entering idle pool"
        );
        assert_eq!(mgr.active_count(), 0);
    }

    #[tokio::test]
    async fn in_use_guard_drop_decrements_synchronously_on_non_tokio_thread() {
        let (_ws_store, compute) = test_backend();
        let mgr = WarmLeaseManager::new(Arc::clone(&compute), Duration::from_secs(30), 4, None);
        let g = mgr.prepare_for_cold_attach().await;
        assert_eq!(mgr.active_count(), 1);
        // Drop on a plain OS thread with no Tokio runtime context.
        std::thread::spawn(move || drop(g)).join().unwrap();
        assert_eq!(mgr.active_count(), 0);
    }

    #[tokio::test]
    async fn epoch_map_growth_is_bounded_for_inactive_keys() {
        let (_ws_store, compute) = test_backend();
        let mgr = WarmLeaseManager::new(Arc::clone(&compute), Duration::from_secs(30), 4, None);
        let main = BranchName::main_branch();
        for i in 0..(MAX_TRACKED_BRANCH_EPOCHS + 128) {
            let ws = WorkspaceId::new(format!("ws-churn-{i}"));
            mgr.invalidate_nonblocking(&ws, &main, None);
        }
        let st = lock_pool(&mgr.state);
        assert!(
            st.epochs.len() <= MAX_TRACKED_BRANCH_EPOCHS,
            "epochs map must stay bounded, got {}",
            st.epochs.len()
        );
    }

    #[tokio::test]
    async fn spec_fingerprint_partitions_warm_leases_and_gpu_ttl_is_bounded() {
        let (ws_store, compute) = test_backend();
        let mgr = WarmLeaseManager::new(Arc::clone(&compute), Duration::from_secs(300), 8, None);
        let w = ws_store.create_workspace(None).unwrap();
        let main = BranchName::main_branch();

        let mut spec_a = ComputeSpec::small_cpu();
        spec_a.image = "python:3.12-slim".to_string();
        let mut spec_b = ComputeSpec::small_cpu();
        spec_b.image = "node:22-slim".to_string();
        let spec_gpu = ComputeSpec::gpu("L40S", 1);

        let fp_a = SpecFingerprint::from_spec(&spec_a);
        let fp_b = SpecFingerprint::from_spec(&spec_b);
        let fp_gpu = SpecFingerprint::from_spec(&spec_gpu);
        assert_ne!(fp_a, fp_b);
        assert_ne!(fp_a, fp_gpu);

        // GPU warm TTL is capped at DEFAULT_GPU_WARM_IDLE_SECS (30s) even when default_ttl is 300s.
        let gpu_ttl = mgr.effective_ttl_for_spec(&spec_gpu, None);
        assert!(gpu_ttl <= Duration::from_secs(DEFAULT_GPU_WARM_IDLE_SECS));
        assert!(!gpu_ttl.is_zero());
        assert_eq!(
            mgr.effective_ttl_for_spec(&spec_a, None),
            Duration::from_secs(300)
        );

        let g_a = mgr
            .prepare_for_cold_attach_for(&w.workspace_id, &main)
            .await;
        let a_att = compute
            .attach(&w.workspace_id, &main, spec_a.clone(), false)
            .await
            .unwrap();
        mgr.checkin_with_spec(
            w.workspace_id.clone(),
            main.clone(),
            fp_a.clone(),
            a_att.attachment_id.clone(),
            w.id.clone(),
            1,
            Duration::from_secs(30),
            g_a,
        )
        .await;

        let g_b = mgr
            .prepare_for_cold_attach_for(&w.workspace_id, &main)
            .await;
        let b_att = compute
            .attach(&w.workspace_id, &main, spec_b.clone(), false)
            .await
            .unwrap();
        mgr.checkin_with_spec(
            w.workspace_id.clone(),
            main.clone(),
            fp_b.clone(),
            b_att.attachment_id.clone(),
            w.id.clone(),
            1,
            Duration::from_secs(30),
            g_b,
        )
        .await;

        // Both specs coexist as distinct warm leases for the same (ws, branch).
        assert_eq!(mgr.list().await.len(), 2);
        let hit_a = mgr
            .checkout_with_spec(&w.workspace_id, &main, &fp_a, &w.id)
            .await
            .expect("spec_a lease hit");
        assert_eq!(hit_a.attachment_id, a_att.attachment_id);
        drop(hit_a);

        // Branch invalidation clears remaining specs on that branch.
        mgr.invalidate_nonblocking(&w.workspace_id, &main, None);
        assert!(mgr.list().await.is_empty());
        mgr.shutdown_all().await;
    }

    #[tokio::test]
    async fn dirty_attachment_is_released_instead_of_cached_on_checkin() {
        use kelson_compute::{
            AttachmentHandle, BoxFuture, CommitAttachmentResult, ExecDetailedResult, ExecResult,
            ExecSpec, StagedReport,
        };
        use kelson_core::SnapshotId;
        use std::sync::atomic::AtomicBool;

        struct DirtyMockBackend {
            inner: LocalSandboxBackend,
            dirty: AtomicBool,
            released: AtomicUsize,
        }
        impl ComputeBackend for DirtyMockBackend {
            fn backend_name(&self) -> &'static str {
                "dirty-mock"
            }
            fn attach<'a>(
                &'a self,
                ws: &'a WorkspaceId,
                br: &'a BranchName,
                spec: ComputeSpec,
                approved: bool,
            ) -> BoxFuture<'a, Result<AttachmentHandle>> {
                self.inner.attach(ws, br, spec, approved)
            }
            fn resume<'a>(&'a self, cp: &'a SnapshotId) -> BoxFuture<'a, Result<AttachmentHandle>> {
                self.inner.resume(cp)
            }
            fn exec<'a>(
                &'a self,
                att: &'a AttachmentId,
                cmd: &'a str,
            ) -> BoxFuture<'a, Result<ExecResult>> {
                self.inner.exec(att, cmd)
            }
            fn exec_detailed<'a>(
                &'a self,
                att: &'a AttachmentId,
                spec: ExecSpec,
            ) -> BoxFuture<'a, Result<ExecDetailedResult>> {
                ComputeBackend::exec_detailed(&self.inner, att, spec)
            }
            fn is_attachment_dirty(&self, _att: &AttachmentId) -> bool {
                self.dirty.load(Ordering::SeqCst)
            }
            fn staged_diff<'a>(
                &'a self,
                att: &'a AttachmentId,
            ) -> BoxFuture<'a, Result<StagedReport>> {
                self.inner.staged_diff(att)
            }
            fn commit_staged<'a>(
                &'a self,
                att: &'a AttachmentId,
                msg: &'a str,
            ) -> BoxFuture<'a, Result<CommitAttachmentResult>> {
                self.inner.commit_staged(att, msg)
            }
            fn commit_staged_if_dirty<'a>(
                &'a self,
                att: &'a AttachmentId,
                msg: &'a str,
            ) -> BoxFuture<'a, Result<Option<CommitAttachmentResult>>> {
                self.inner.commit_staged_if_dirty(att, msg)
            }
            fn discard_staged<'a>(&'a self, att: &'a AttachmentId) -> BoxFuture<'a, Result<()>> {
                self.inner.discard_staged(att)
            }
            fn checkpoint<'a>(
                &'a self,
                att: &'a AttachmentId,
                uri: &'a str,
            ) -> BoxFuture<'a, Result<SnapshotId>> {
                self.inner.checkpoint(att, uri)
            }
            fn release<'a>(&'a self, att: &'a AttachmentId) -> BoxFuture<'a, Result<()>> {
                self.released.fetch_add(1, Ordering::SeqCst);
                self.inner.release(att)
            }
        }

        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx = Arc::new(TxStore::open_in_memory().unwrap());
        let mock = Arc::new(DirtyMockBackend {
            inner: LocalSandboxBackend::new(ws_store.clone(), tx),
            dirty: AtomicBool::new(true),
            released: AtomicUsize::new(0),
        });
        let compute: Arc<dyn ComputeBackend> = mock.clone();
        let mgr = WarmLeaseManager::new(compute.clone(), Duration::from_secs(30), 4, None);
        let w = ws_store.create_workspace(None).unwrap();
        let main = BranchName::main_branch();

        let g = mgr
            .prepare_for_cold_attach_for(&w.workspace_id, &main)
            .await;
        let att = compute
            .attach(&w.workspace_id, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        mgr.checkin(
            w.workspace_id.clone(),
            main.clone(),
            att.attachment_id,
            w.id.clone(),
            1,
            Duration::from_secs(30),
            g,
        )
        .await;

        assert!(
            mgr.list().await.is_empty(),
            "dirty attachment must not be cached"
        );
        assert_eq!(mock.released.load(Ordering::SeqCst), 1);
        assert_eq!(mgr.active_count(), 0);
    }

    #[tokio::test]
    async fn atomic_cold_attach_quota_reservation_prevents_concurrent_overshoot() {
        let (_ws_store, compute) = test_backend();
        let mgr = Arc::new(WarmLeaseManager::new(
            compute,
            Duration::from_secs(30),
            16,
            None,
        ));
        let limit = 3usize;
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let m = Arc::clone(&mgr);
            tasks.push(tokio::spawn(async move {
                m.prepare_for_cold_attach_checked(None, |active| {
                    if active >= limit {
                        Err(format!("active {active} >= limit {limit}"))
                    } else {
                        Ok(())
                    }
                })
                .await
            }));
        }
        let mut guards = Vec::new();
        let mut rejected = 0usize;
        for t in tasks {
            match t.await.unwrap() {
                Ok(g) => guards.push(g),
                Err(e) => {
                    assert!(e.to_string().contains("concurrent_vm_limit_exceeded"));
                    rejected += 1;
                }
            }
        }
        assert_eq!(guards.len(), limit);
        assert_eq!(rejected, 16 - limit);
        assert_eq!(mgr.active_count(), limit);
        drop(guards);
        assert_eq!(mgr.active_count(), 0);
    }

    #[test]
    fn spec_fingerprint_sorts_lists_and_includes_hook_and_duration() {
        use kelson_core::types::ReadOnlyMount;

        let mut a = ComputeSpec::small_cpu();
        a.allowed_hosts = vec!["b.example.com".into(), "a.example.com".into()];
        a.cache_mounts = vec![
            ReadOnlyMount {
                host_path: "/cache/b".into(),
                guest_path: "/mnt/b".into(),
            },
            ReadOnlyMount {
                host_path: "/cache/a".into(),
                guest_path: "/mnt/a".into(),
            },
        ];

        let mut b = ComputeSpec::small_cpu();
        b.allowed_hosts = vec![
            "a.example.com".into(),
            "b.example.com".into(),
            "a.example.com".into(),
        ];
        b.cache_mounts = vec![
            ReadOnlyMount {
                host_path: "/cache/a".into(),
                guest_path: "/mnt/a".into(),
            },
            ReadOnlyMount {
                host_path: "/cache/b".into(),
                guest_path: "/mnt/b".into(),
            },
        ];

        assert_eq!(
            SpecFingerprint::from_spec(&a),
            SpecFingerprint::from_spec(&b),
            "reordered/duplicate allowed_hosts and cache_mounts must produce identical fingerprint"
        );

        let mut c = a.clone();
        c.egress_hook_context = Some("tenant-a:ws-1".into());
        assert_ne!(
            SpecFingerprint::from_spec(&a),
            SpecFingerprint::from_spec(&c),
            "egress_hook_context must partition SpecFingerprint"
        );

        let mut d = a.clone();
        d.max_duration_sec = 900;
        assert_ne!(
            SpecFingerprint::from_spec(&a),
            SpecFingerprint::from_spec(&d),
            "max_duration_sec must partition SpecFingerprint"
        );
    }

    #[test]
    fn gpu_lease_advisor_shortens_idle_ttl_above_break_even() {
        let (_ws_store, compute) = test_backend();
        let mgr = WarmLeaseManager::new(compute, Duration::from_secs(300), 4, None);
        let gpu_1 = ComputeSpec::gpu("L40S", 1);
        let gpu_4 = ComputeSpec::gpu("L40S", 4);

        // Short requested TTL (20s <= 30s break-even for 1 GPU) stays 20s.
        let short_ttl = mgr.effective_ttl_for_spec(&gpu_1, Some(Duration::from_secs(20)));
        assert_eq!(short_ttl, Duration::from_secs(20));

        // Long default TTL (300s > 30s break-even) triggers GpuLeaseAdvisor::should_release
        // and actively shortens TTL strictly below gpu_cap (30s) while remaining non-zero.
        let long_ttl = mgr.effective_ttl_for_spec(&gpu_1, None);
        assert!(
            long_ttl < Duration::from_secs(DEFAULT_GPU_WARM_IDLE_SECS),
            "expected advisor to shorten long GPU TTL below {DEFAULT_GPU_WARM_IDLE_SECS}s, got {long_ttl:?}"
        );
        assert!(!long_ttl.is_zero());

        // Multi-GPU (4 GPUs, 4x cost/sec) triggers shortening even at 20s requested TTL.
        let multi_ttl = mgr.effective_ttl_for_spec(&gpu_4, Some(Duration::from_secs(20)));
        assert!(
            multi_ttl < Duration::from_secs(20),
            "expected advisor to shorten 4-GPU lease below 20s, got {multi_ttl:?}"
        );
        assert!(!multi_ttl.is_zero());
    }

    #[tokio::test]
    async fn checkout_with_spec_cancellation_releases_matched_and_stale_attachments() {
        use kelson_compute::{
            AttachmentHandle, BoxFuture, CommitAttachmentResult, ExecDetailedResult, ExecResult,
            ExecSpec, StagedReport,
        };
        use kelson_core::SnapshotId;
        use tokio::sync::Notify;

        struct BlockingReleaseBackend {
            inner: LocalSandboxBackend,
            blocking_id: Mutex<Option<AttachmentId>>,
            release_started: Arc<Notify>,
            allow_finish: Arc<Notify>,
            released: Arc<Mutex<Vec<AttachmentId>>>,
        }

        impl ComputeBackend for BlockingReleaseBackend {
            fn backend_name(&self) -> &'static str {
                "blocking-release-mock"
            }
            fn attach<'a>(
                &'a self,
                ws: &'a WorkspaceId,
                br: &'a BranchName,
                spec: ComputeSpec,
                approved: bool,
            ) -> BoxFuture<'a, Result<AttachmentHandle>> {
                self.inner.attach(ws, br, spec, approved)
            }
            fn resume<'a>(&'a self, cp: &'a SnapshotId) -> BoxFuture<'a, Result<AttachmentHandle>> {
                self.inner.resume(cp)
            }
            fn exec<'a>(
                &'a self,
                att: &'a AttachmentId,
                cmd: &'a str,
            ) -> BoxFuture<'a, Result<ExecResult>> {
                self.inner.exec(att, cmd)
            }
            fn exec_detailed<'a>(
                &'a self,
                att: &'a AttachmentId,
                spec: ExecSpec,
            ) -> BoxFuture<'a, Result<ExecDetailedResult>> {
                ComputeBackend::exec_detailed(&self.inner, att, spec)
            }
            fn staged_diff<'a>(
                &'a self,
                att: &'a AttachmentId,
            ) -> BoxFuture<'a, Result<StagedReport>> {
                self.inner.staged_diff(att)
            }
            fn commit_staged<'a>(
                &'a self,
                att: &'a AttachmentId,
                msg: &'a str,
            ) -> BoxFuture<'a, Result<CommitAttachmentResult>> {
                self.inner.commit_staged(att, msg)
            }
            fn commit_staged_if_dirty<'a>(
                &'a self,
                att: &'a AttachmentId,
                msg: &'a str,
            ) -> BoxFuture<'a, Result<Option<CommitAttachmentResult>>> {
                self.inner.commit_staged_if_dirty(att, msg)
            }
            fn discard_staged<'a>(&'a self, att: &'a AttachmentId) -> BoxFuture<'a, Result<()>> {
                self.inner.discard_staged(att)
            }
            fn checkpoint<'a>(
                &'a self,
                att: &'a AttachmentId,
                uri: &'a str,
            ) -> BoxFuture<'a, Result<SnapshotId>> {
                self.inner.checkpoint(att, uri)
            }
            fn release<'a>(&'a self, att: &'a AttachmentId) -> BoxFuture<'a, Result<()>> {
                let id = att.clone();
                let should_block = self
                    .blocking_id
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|b| *b == id);
                let started = Arc::clone(&self.release_started);
                let allow = Arc::clone(&self.allow_finish);
                let released = Arc::clone(&self.released);
                Box::pin(async move {
                    if should_block {
                        started.notify_one();
                        allow.notified().await;
                    }
                    let res = self.inner.release(&id).await;
                    released.lock().unwrap().push(id);
                    res
                })
            }
        }

        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx = Arc::new(TxStore::open_in_memory().unwrap());
        let release_started = Arc::new(Notify::new());
        let allow_finish = Arc::new(Notify::new());
        let released = Arc::new(Mutex::new(Vec::new()));
        let mock = Arc::new(BlockingReleaseBackend {
            inner: LocalSandboxBackend::new(ws_store.clone(), tx),
            blocking_id: Mutex::new(None),
            release_started: Arc::clone(&release_started),
            allow_finish: Arc::clone(&allow_finish),
            released: Arc::clone(&released),
        });
        let compute: Arc<dyn ComputeBackend> = mock.clone();
        let mgr = Arc::new(WarmLeaseManager::new(
            Arc::clone(&compute),
            Duration::from_secs(30),
            4,
            None,
        ));
        let main = BranchName::main_branch();
        let w1 = ws_store.create_workspace(None).unwrap();
        let w2 = ws_store.create_workspace(None).unwrap();

        // Subcase 1: Matched entry held across `release_ids(expired).await` must be released
        // and `in_use` decremented if the checkout future is cancelled mid-release.
        let g1 = mgr
            .prepare_for_cold_attach_for(&w1.workspace_id, &main)
            .await;
        let exp_att = compute
            .attach(&w1.workspace_id, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        mgr.checkin(
            w1.workspace_id.clone(),
            main.clone(),
            exp_att.attachment_id.clone(),
            w1.id.clone(),
            1,
            Duration::from_millis(10),
            g1,
        )
        .await;

        let g2 = mgr
            .prepare_for_cold_attach_for(&w2.workspace_id, &main)
            .await;
        let match_att = compute
            .attach(&w2.workspace_id, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        mgr.checkin(
            w2.workspace_id.clone(),
            main.clone(),
            match_att.attachment_id.clone(),
            w2.id.clone(),
            1,
            Duration::from_secs(60),
            g2,
        )
        .await;

        tokio::time::sleep(Duration::from_millis(25)).await;
        *mock.blocking_id.lock().unwrap() = Some(exp_att.attachment_id.clone());

        let mgr_c = Arc::clone(&mgr);
        let ws2_id = w2.workspace_id.clone();
        let main_c = main.clone();
        let head2 = w2.id.clone();
        let handle = tokio::spawn(async move {
            mgr_c
                .checkout_with_spec(&ws2_id, &main_c, &SpecFingerprint::default_cpu(), &head2)
                .await
        });

        tokio::time::timeout(Duration::from_secs(2), release_started.notified())
            .await
            .expect("expired release must start");
        // Cancel the checkout future while it is suspended in `release_ids(expired).await`.
        handle.abort();
        let _ = handle.await;

        assert_eq!(
            mgr.active_count(),
            0,
            "cancelling checkout_with_spec must decrement in_use synchronously"
        );
        allow_finish.notify_waiters();

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let done = {
                let r = released.lock().unwrap();
                r.contains(&exp_att.attachment_id) && r.contains(&match_att.attachment_id)
            };
            if done {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for cancelled checkout to release both expired and matched attachments; released={:?}",
                released.lock().unwrap()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Subcase 2: Stale (head-mismatched) entry must also be queued with expired leases under
        // lock so cancelling during `release_ids(expired).await` still releases the stale ID.
        released.lock().unwrap().clear();
        let g3 = mgr
            .prepare_for_cold_attach_for(&w1.workspace_id, &main)
            .await;
        let exp_att_2 = compute
            .attach(&w1.workspace_id, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        mgr.checkin(
            w1.workspace_id.clone(),
            main.clone(),
            exp_att_2.attachment_id.clone(),
            w1.id.clone(),
            1,
            Duration::from_millis(10),
            g3,
        )
        .await;

        let g4 = mgr
            .prepare_for_cold_attach_for(&w2.workspace_id, &main)
            .await;
        let stale_att = compute
            .attach(&w2.workspace_id, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        mgr.checkin(
            w2.workspace_id.clone(),
            main.clone(),
            stale_att.attachment_id.clone(),
            w2.id.clone(),
            1,
            Duration::from_secs(60),
            g4,
        )
        .await;

        tokio::time::sleep(Duration::from_millis(25)).await;
        *mock.blocking_id.lock().unwrap() = Some(exp_att_2.attachment_id.clone());

        let mgr_c2 = Arc::clone(&mgr);
        let ws2_id2 = w2.workspace_id.clone();
        let main_c2 = main.clone();
        let handle2 = tokio::spawn(async move {
            mgr_c2
                .checkout_with_spec(
                    &ws2_id2,
                    &main_c2,
                    &SpecFingerprint::default_cpu(),
                    &VersionId::new("diverged-head"),
                )
                .await
        });

        tokio::time::timeout(Duration::from_secs(2), release_started.notified())
            .await
            .expect("second expired release must start");
        handle2.abort();
        let _ = handle2.await;

        assert_eq!(mgr.active_count(), 0);
        allow_finish.notify_waiters();

        let deadline2 = Instant::now() + Duration::from_secs(2);
        loop {
            let done = {
                let r = released.lock().unwrap();
                r.contains(&exp_att_2.attachment_id) && r.contains(&stale_att.attachment_id)
            };
            if done {
                break;
            }
            assert!(
                Instant::now() < deadline2,
                "timed out waiting for cancelled checkout to release both expired and stale attachments; released={:?}",
                released.lock().unwrap()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}
