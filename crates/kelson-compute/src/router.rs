use crate::{
    AttachmentHandle, BoxFuture, CommitAttachmentResult, ComputeBackend, EgressRequestHook,
    ExecChunk, ExecDetailedResult, ExecResult, ExecSpec, StagedReport,
};
use kelson_core::{
    AttachmentId, BranchName, ComputeSpec, KelsonError, Result, SnapshotId, WorkspaceId,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackendTarget {
    Cpu,
    Gpu,
}

/// Hybrid compute backend router that dispatches CPU specs (`spec.gpu.is_none()`) to a primary
/// CPU backend (e.g., Firecracker or Local) and GPU specs (`spec.gpu.is_some()`) to an optional
/// GPU-capable backend (e.g., Docker with NVIDIA CDI `GpuDevicePool`).
///
/// Tracks `attachment_id -> BackendTarget` (and `checkpoint_id -> BackendTarget`) so every
/// subsequent lifecycle operation (`exec`, `staged_diff`, `commit_staged`, `checkpoint`,
/// `resume`, `release`, etc.) is routed transparently to the owning backend.
#[derive(Clone)]
pub struct RouterComputeBackend {
    cpu: Arc<dyn ComputeBackend>,
    gpu: Option<Arc<dyn ComputeBackend>>,
    attachments: Arc<Mutex<HashMap<AttachmentId, BackendTarget>>>,
    checkpoints: Arc<Mutex<HashMap<SnapshotId, BackendTarget>>>,
}

impl RouterComputeBackend {
    pub fn new(cpu: Arc<dyn ComputeBackend>, gpu: Option<Arc<dyn ComputeBackend>>) -> Self {
        Self {
            cpu,
            gpu,
            attachments: Arc::new(Mutex::new(HashMap::new())),
            checkpoints: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn cpu_backend(&self) -> &Arc<dyn ComputeBackend> {
        &self.cpu
    }

    pub fn gpu_backend(&self) -> Option<&Arc<dyn ComputeBackend>> {
        self.gpu.as_ref()
    }

    pub fn has_gpu_backend(&self) -> bool {
        self.gpu.is_some()
    }

    fn backend_for_target(&self, target: BackendTarget) -> Result<&Arc<dyn ComputeBackend>> {
        match target {
            BackendTarget::Cpu => Ok(&self.cpu),
            BackendTarget::Gpu => self.gpu.as_ref().ok_or_else(|| {
                KelsonError::InvalidArgument(
                    "GPU compute requested, but no GPU compute backend is configured".to_string(),
                )
            }),
        }
    }

    fn lookup_attachment(&self, attachment_id: &AttachmentId) -> Result<BackendTarget> {
        let map = self
            .attachments
            .lock()
            .map_err(|_| KelsonError::Internal("router attachments mutex poisoned".to_string()))?;
        map.get(attachment_id)
            .copied()
            .ok_or_else(|| KelsonError::NotFound(format!("attachment {attachment_id}")))
    }

    fn record_attachment(&self, attachment_id: AttachmentId, target: BackendTarget) -> Result<()> {
        let mut map = self
            .attachments
            .lock()
            .map_err(|_| KelsonError::Internal("router attachments mutex poisoned".to_string()))?;
        map.insert(attachment_id, target);
        Ok(())
    }

    fn record_checkpoint(&self, checkpoint_id: SnapshotId, target: BackendTarget) -> Result<()> {
        let mut map = self
            .checkpoints
            .lock()
            .map_err(|_| KelsonError::Internal("router checkpoints mutex poisoned".to_string()))?;
        map.insert(checkpoint_id, target);
        Ok(())
    }
}

impl ComputeBackend for RouterComputeBackend {
    fn backend_name(&self) -> &'static str {
        "router"
    }

    fn attach<'a>(
        &'a self,
        ws_id: &'a WorkspaceId,
        branch: &'a BranchName,
        spec: ComputeSpec,
        approved: bool,
    ) -> BoxFuture<'a, Result<AttachmentHandle>> {
        Box::pin(async move {
            let target = if spec.gpu.is_some() {
                BackendTarget::Gpu
            } else {
                BackendTarget::Cpu
            };
            let backend = self.backend_for_target(target)?;
            let handle = backend.attach(ws_id, branch, spec, approved).await?;
            self.record_attachment(handle.attachment_id.clone(), target)?;
            Ok(handle)
        })
    }

    fn checkpoint_requires_gpu(&self, checkpoint_id: &SnapshotId) -> Result<Option<bool>> {
        match self.cpu.checkpoint_requires_gpu(checkpoint_id) {
            Ok(Some(v)) => Ok(Some(v)),
            Ok(None) => {
                if let Some(ref gpu) = self.gpu {
                    match gpu.checkpoint_requires_gpu(checkpoint_id) {
                        Ok(v) => Ok(v),
                        Err(KelsonError::NotFound(_)) => Ok(None),
                        Err(e) => Err(e),
                    }
                } else {
                    Ok(None)
                }
            }
            Err(KelsonError::NotFound(e)) => {
                if let Some(ref gpu) = self.gpu {
                    gpu.checkpoint_requires_gpu(checkpoint_id)
                } else {
                    Err(KelsonError::NotFound(e))
                }
            }
            Err(e) => Err(e),
        }
    }

    fn resume<'a>(
        &'a self,
        checkpoint_id: &'a SnapshotId,
    ) -> BoxFuture<'a, Result<AttachmentHandle>> {
        Box::pin(async move {
            let known_target = self
                .checkpoints
                .lock()
                .ok()
                .and_then(|m| m.get(checkpoint_id).copied());
            let resolved_target = if let Some(target) = known_target {
                Some(target)
            } else {
                let req_gpu = self.checkpoint_requires_gpu(checkpoint_id)?;
                req_gpu.map(|is_gpu| {
                    if is_gpu {
                        BackendTarget::Gpu
                    } else {
                        BackendTarget::Cpu
                    }
                })
            };

            if let Some(target) = resolved_target {
                let backend = self.backend_for_target(target)?;
                let handle = backend.resume(checkpoint_id).await?;
                self.record_attachment(handle.attachment_id.clone(), target)?;
                self.record_checkpoint(checkpoint_id.clone(), target)?;
                return Ok(handle);
            }

            // Fallback when neither backend can inspect checkpoint metadata directly.
            match self.cpu.resume(checkpoint_id).await {
                Ok(handle) => {
                    self.record_attachment(handle.attachment_id.clone(), BackendTarget::Cpu)?;
                    Ok(handle)
                }
                Err(cpu_err) => {
                    if let Some(ref gpu_backend) = self.gpu {
                        let handle = gpu_backend.resume(checkpoint_id).await?;
                        self.record_attachment(handle.attachment_id.clone(), BackendTarget::Gpu)?;
                        Ok(handle)
                    } else {
                        Err(cpu_err)
                    }
                }
            }
        })
    }

    fn exec<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        cmd: &'a str,
    ) -> BoxFuture<'a, Result<ExecResult>> {
        Box::pin(async move {
            let target = self.lookup_attachment(attachment_id)?;
            self.backend_for_target(target)?
                .exec(attachment_id, cmd)
                .await
        })
    }

    fn exec_detailed<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        spec: ExecSpec,
    ) -> BoxFuture<'a, Result<ExecDetailedResult>> {
        Box::pin(async move {
            let target = self.lookup_attachment(attachment_id)?;
            self.backend_for_target(target)?
                .exec_detailed(attachment_id, spec)
                .await
        })
    }

    fn exec_stream<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        spec: ExecSpec,
        tx: tokio::sync::mpsc::Sender<ExecChunk>,
    ) -> BoxFuture<'a, Result<ExecDetailedResult>> {
        Box::pin(async move {
            let target = self.lookup_attachment(attachment_id)?;
            self.backend_for_target(target)?
                .exec_stream(attachment_id, spec, tx)
                .await
        })
    }

    fn workdir_path(&self, attachment_id: &AttachmentId) -> Option<PathBuf> {
        let target = self.lookup_attachment(attachment_id).ok()?;
        self.backend_for_target(target)
            .ok()?
            .workdir_path(attachment_id)
    }

    fn container_ref(&self, attachment_id: &AttachmentId) -> Option<String> {
        let target = self.lookup_attachment(attachment_id).ok()?;
        self.backend_for_target(target)
            .ok()?
            .container_ref(attachment_id)
    }

    fn supports_interactive_pty(&self) -> bool {
        // Interactive PTY sessions always attach `ComputeSpec::small_cpu()` (`gpu: None`),
        // which routes to `self.cpu`. Never OR `self.gpu` or hybrid Firecracker-CPU +
        // Docker-GPU deployments bypass the fail-fast 501 gate and boot a microVM first.
        self.cpu.supports_interactive_pty()
    }

    fn is_attachment_dirty(&self, attachment_id: &AttachmentId) -> bool {
        let Ok(target) = self.lookup_attachment(attachment_id) else {
            return false;
        };
        self.backend_for_target(target)
            .ok()
            .is_some_and(|b| b.is_attachment_dirty(attachment_id))
    }

    fn take_scratch_warning(&self, attachment_id: &AttachmentId) -> Option<String> {
        let target = self.lookup_attachment(attachment_id).ok()?;
        self.backend_for_target(target)
            .ok()?
            .take_scratch_warning(attachment_id)
    }

    fn set_egress_hook(&self, hook: Option<Arc<dyn EgressRequestHook>>) {
        self.cpu.set_egress_hook(hook.clone());
        if let Some(ref gpu) = self.gpu {
            gpu.set_egress_hook(hook);
        }
    }

    fn staged_diff<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
    ) -> BoxFuture<'a, Result<StagedReport>> {
        Box::pin(async move {
            let target = self.lookup_attachment(attachment_id)?;
            self.backend_for_target(target)?
                .staged_diff(attachment_id)
                .await
        })
    }

    fn commit_staged<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        message: &'a str,
    ) -> BoxFuture<'a, Result<CommitAttachmentResult>> {
        Box::pin(async move {
            let target = self.lookup_attachment(attachment_id)?;
            self.backend_for_target(target)?
                .commit_staged(attachment_id, message)
                .await
        })
    }

    fn commit_staged_if_dirty<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        message: &'a str,
    ) -> BoxFuture<'a, Result<Option<CommitAttachmentResult>>> {
        Box::pin(async move {
            let target = self.lookup_attachment(attachment_id)?;
            self.backend_for_target(target)?
                .commit_staged_if_dirty(attachment_id, message)
                .await
        })
    }

    fn discard_staged<'a>(&'a self, attachment_id: &'a AttachmentId) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let target = self.lookup_attachment(attachment_id)?;
            self.backend_for_target(target)?
                .discard_staged(attachment_id)
                .await
        })
    }

    fn checkpoint<'a>(
        &'a self,
        attachment_id: &'a AttachmentId,
        snapshot_uri: &'a str,
    ) -> BoxFuture<'a, Result<SnapshotId>> {
        Box::pin(async move {
            let target = self.lookup_attachment(attachment_id)?;
            let cp_id = self
                .backend_for_target(target)?
                .checkpoint(attachment_id, snapshot_uri)
                .await?;
            self.record_checkpoint(cp_id.clone(), target)?;
            Ok(cp_id)
        })
    }

    fn release<'a>(&'a self, attachment_id: &'a AttachmentId) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let target = {
                let map = self.attachments.lock().map_err(|_| {
                    KelsonError::Internal("router attachments mutex poisoned".to_string())
                })?;
                map.get(attachment_id).copied()
            };
            if let Some(target) = target {
                // Keep the attachment mapped until `backend.release().await` succeeds so transient
                // failures can be retried cleanly without leaking containers/VMs/GPUs.
                self.backend_for_target(target)?
                    .release(attachment_id)
                    .await?;
                let mut map = self.attachments.lock().map_err(|_| {
                    KelsonError::Internal("router attachments mutex poisoned".to_string())
                })?;
                map.remove(attachment_id);
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EgressHttpRequest, LocalSandboxBackend};
    use kelson_core::{InMemoryObjectStore, Provenance};
    use kelson_fs::WorkspaceStore;
    use kelson_tx::TxStore;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TaggedBackend {
        tag: &'static str,
        ws_store: WorkspaceStore,
        tx_store: Arc<TxStore>,
        inner: LocalSandboxBackend,
        simulate_gpu: bool,
        supports_pty: bool,
        attach_calls: AtomicUsize,
        resume_calls: AtomicUsize,
        exec_calls: AtomicUsize,
        release_calls: AtomicUsize,
        fail_next_release: std::sync::atomic::AtomicBool,
        hook_sets: AtomicUsize,
    }

    impl TaggedBackend {
        fn new(tag: &'static str, ws_store: WorkspaceStore, tx_store: Arc<TxStore>) -> Self {
            Self {
                tag,
                ws_store: ws_store.clone(),
                tx_store: Arc::clone(&tx_store),
                inner: LocalSandboxBackend::new(ws_store, tx_store),
                simulate_gpu: false,
                supports_pty: true,
                attach_calls: AtomicUsize::new(0),
                resume_calls: AtomicUsize::new(0),
                exec_calls: AtomicUsize::new(0),
                release_calls: AtomicUsize::new(0),
                fail_next_release: std::sync::atomic::AtomicBool::new(false),
                hook_sets: AtomicUsize::new(0),
            }
        }

        fn new_gpu_mock(
            tag: &'static str,
            ws_store: WorkspaceStore,
            tx_store: Arc<TxStore>,
        ) -> Self {
            let mut b = Self::new(tag, ws_store, tx_store);
            b.simulate_gpu = true;
            b
        }

        fn with_pty(mut self, supports_pty: bool) -> Self {
            self.supports_pty = supports_pty;
            self
        }
    }

    impl ComputeBackend for TaggedBackend {
        fn backend_name(&self) -> &'static str {
            self.tag
        }

        fn attach<'a>(
            &'a self,
            ws_id: &'a WorkspaceId,
            branch: &'a BranchName,
            mut spec: ComputeSpec,
            approved: bool,
        ) -> BoxFuture<'a, Result<AttachmentHandle>> {
            self.attach_calls.fetch_add(1, Ordering::SeqCst);
            if self.simulate_gpu && spec.network == kelson_core::NetworkMode::EgressAllowlist {
                // `LocalSandboxBackend` fails closed on `EgressAllowlist`; this GPU mock only tests
                // router dispatch and checkpoint routing, so downgrade network mode on the mock leg.
                spec.network = kelson_core::NetworkMode::None;
            }
            self.inner.attach(ws_id, branch, spec, approved)
        }

        fn checkpoint_requires_gpu(&self, checkpoint_id: &SnapshotId) -> Result<Option<bool>> {
            self.inner.checkpoint_requires_gpu(checkpoint_id)
        }

        fn resume<'a>(
            &'a self,
            checkpoint_id: &'a SnapshotId,
        ) -> BoxFuture<'a, Result<AttachmentHandle>> {
            self.resume_calls.fetch_add(1, Ordering::SeqCst);
            if self.simulate_gpu {
                Box::pin(async move {
                    let mut cp = self.tx_store.get_checkpoint(checkpoint_id)?;
                    let suffix_id = AttachmentId::generate();
                    let suffix = &suffix_id.as_str()[suffix_id.as_str().len() - 12..];
                    let isolated_branch =
                        BranchName::new(format!("resume/{}-{suffix}", checkpoint_id.as_str()));
                    self.ws_store.fork_branch(
                        &cp.bound_workspace_id,
                        &cp.bound_version_id,
                        &isolated_branch,
                    )?;
                    if cp.spec.network == kelson_core::NetworkMode::EgressAllowlist {
                        cp.spec.network = kelson_core::NetworkMode::None;
                    }
                    let mut handle = self
                        .inner
                        .attach(&cp.bound_workspace_id, &isolated_branch, cp.spec, true)
                        .await?;
                    handle.isolated_from_checkpoint = Some(checkpoint_id.clone());
                    Ok(handle)
                })
            } else {
                self.inner.resume(checkpoint_id)
            }
        }

        fn exec<'a>(
            &'a self,
            attachment_id: &'a AttachmentId,
            cmd: &'a str,
        ) -> BoxFuture<'a, Result<ExecResult>> {
            self.exec_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.exec(attachment_id, cmd)
        }

        fn exec_detailed<'a>(
            &'a self,
            attachment_id: &'a AttachmentId,
            spec: ExecSpec,
        ) -> BoxFuture<'a, Result<ExecDetailedResult>> {
            self.exec_calls.fetch_add(1, Ordering::SeqCst);
            ComputeBackend::exec_detailed(&self.inner, attachment_id, spec)
        }

        fn staged_diff<'a>(
            &'a self,
            attachment_id: &'a AttachmentId,
        ) -> BoxFuture<'a, Result<StagedReport>> {
            self.inner.staged_diff(attachment_id)
        }

        fn commit_staged<'a>(
            &'a self,
            attachment_id: &'a AttachmentId,
            message: &'a str,
        ) -> BoxFuture<'a, Result<CommitAttachmentResult>> {
            self.inner.commit_staged(attachment_id, message)
        }

        fn commit_staged_if_dirty<'a>(
            &'a self,
            attachment_id: &'a AttachmentId,
            message: &'a str,
        ) -> BoxFuture<'a, Result<Option<CommitAttachmentResult>>> {
            self.inner.commit_staged_if_dirty(attachment_id, message)
        }

        fn discard_staged<'a>(
            &'a self,
            attachment_id: &'a AttachmentId,
        ) -> BoxFuture<'a, Result<()>> {
            self.inner.discard_staged(attachment_id)
        }

        fn checkpoint<'a>(
            &'a self,
            attachment_id: &'a AttachmentId,
            snapshot_uri: &'a str,
        ) -> BoxFuture<'a, Result<SnapshotId>> {
            self.inner.checkpoint(attachment_id, snapshot_uri)
        }

        fn release<'a>(&'a self, attachment_id: &'a AttachmentId) -> BoxFuture<'a, Result<()>> {
            self.release_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_next_release.swap(false, Ordering::SeqCst) {
                return Box::pin(async {
                    Err(KelsonError::ExternalTool(
                        "transient release error".to_string(),
                    ))
                });
            }
            self.inner.release(attachment_id)
        }

        fn workdir_path(&self, attachment_id: &AttachmentId) -> Option<PathBuf> {
            self.inner.workdir_path(attachment_id)
        }

        fn container_ref(&self, _attachment_id: &AttachmentId) -> Option<String> {
            Some(format!("{}-container", self.tag))
        }

        fn supports_interactive_pty(&self) -> bool {
            self.supports_pty
        }

        fn set_egress_hook(&self, _hook: Option<Arc<dyn EgressRequestHook>>) {
            self.hook_sets.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct DummyHook;
    impl EgressRequestHook for DummyHook {
        fn on_http_request(
            &self,
            _context: Option<&str>,
            _req: &mut EgressHttpRequest,
        ) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn router_dispatches_cpu_and_gpu_attachments_and_rejects_unconfigured_gpu() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("hello.txt", b"world\n", false).unwrap();
        tx.commit("seed").unwrap();

        // 1. Router WITHOUT GPU backend rejects `spec.gpu.is_some()` with InvalidArgument.
        let cpu_only = Arc::new(TaggedBackend::new(
            "cpu-only",
            ws_store.clone(),
            Arc::clone(&tx_store),
        ));
        let router_no_gpu = RouterComputeBackend::new(cpu_only.clone(), None);
        assert_eq!(router_no_gpu.backend_name(), "router");
        assert!(!router_no_gpu.has_gpu_backend());
        let gpu_err = router_no_gpu
            .attach(&ws, &main, ComputeSpec::gpu("L40S", 1), true)
            .await
            .expect_err("router without GPU backend must reject GPU spec");
        assert!(matches!(gpu_err, KelsonError::InvalidArgument(_)));
        assert_eq!(cpu_only.attach_calls.load(Ordering::SeqCst), 0);

        // 2. Router WITH both CPU & GPU backends routes each spec to the matching backend.
        let cpu = Arc::new(TaggedBackend::new(
            "cpu-fc",
            ws_store.clone(),
            Arc::clone(&tx_store),
        ));
        let gpu = Arc::new(TaggedBackend::new_gpu_mock(
            "gpu-docker",
            ws_store.clone(),
            Arc::clone(&tx_store),
        ));
        let router = RouterComputeBackend::new(cpu.clone(), Some(gpu.clone()));
        assert!(router.has_gpu_backend());

        // set_egress_hook propagates to BOTH backends.
        router.set_egress_hook(Some(Arc::new(DummyHook)));
        assert_eq!(cpu.hook_sets.load(Ordering::SeqCst), 1);
        assert_eq!(gpu.hook_sets.load(Ordering::SeqCst), 1);

        let cpu_att = router
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let gpu_att = router
            .attach(&ws, &main, ComputeSpec::gpu("H100", 1), true)
            .await
            .unwrap();
        assert_eq!(cpu.attach_calls.load(Ordering::SeqCst), 1);
        assert_eq!(gpu.attach_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            router.container_ref(&cpu_att.attachment_id).as_deref(),
            Some("cpu-fc-container")
        );
        assert_eq!(
            router.container_ref(&gpu_att.attachment_id).as_deref(),
            Some("gpu-docker-container")
        );

        let cpu_res = router
            .exec(&cpu_att.attachment_id, "echo cpu-ok")
            .await
            .unwrap();
        assert_eq!(cpu_res.stdout.trim(), "cpu-ok");
        assert_eq!(cpu.exec_calls.load(Ordering::SeqCst), 1);
        assert_eq!(gpu.exec_calls.load(Ordering::SeqCst), 0);

        let gpu_res = router
            .exec(&gpu_att.attachment_id, "echo gpu-ok")
            .await
            .unwrap();
        assert_eq!(gpu_res.stdout.trim(), "gpu-ok");
        assert_eq!(gpu.exec_calls.load(Ordering::SeqCst), 1);

        // Checkpoint & resume route back to the owning backend.
        let cp = router
            .checkpoint(&gpu_att.attachment_id, "file:///router-gpu-cp")
            .await
            .unwrap();
        let resumed = router.resume(&cp).await.unwrap();
        assert_eq!(
            router.container_ref(&resumed.attachment_id).as_deref(),
            Some("gpu-docker-container")
        );

        // Release removes tracking and is idempotent.
        router.release(&cpu_att.attachment_id).await.unwrap();
        router.release(&cpu_att.attachment_id).await.unwrap();
        assert!(
            router
                .exec(&cpu_att.attachment_id, "echo nope")
                .await
                .is_err()
        );

        router.release(&gpu_att.attachment_id).await.unwrap();
        router.release(&resumed.attachment_id).await.unwrap();
    }

    #[tokio::test]
    async fn router_post_restart_resume_routes_gpu_directly_and_release_preserves_mapping_on_error()
    {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("model.py", b"print('gpu')\n", false).unwrap();
        tx.commit("seed").unwrap();

        let cpu1 = Arc::new(TaggedBackend::new(
            "cpu-fc",
            ws_store.clone(),
            Arc::clone(&tx_store),
        ));
        let gpu1 = Arc::new(TaggedBackend::new_gpu_mock(
            "gpu-docker",
            ws_store.clone(),
            Arc::clone(&tx_store),
        ));
        let router1 = RouterComputeBackend::new(cpu1.clone(), Some(gpu1.clone()));
        let gpu_att = router1
            .attach(&ws, &main, ComputeSpec::gpu("H100", 1), true)
            .await
            .unwrap();
        let gpu_cp = router1
            .checkpoint(&gpu_att.attachment_id, "file:///gpu-restart-cp")
            .await
            .unwrap();

        // Simulate transient release failure: attachment mapping MUST stay so retry cleans up!
        gpu1.fail_next_release.store(true, Ordering::SeqCst);
        let rel_err = router1
            .release(&gpu_att.attachment_id)
            .await
            .expect_err("first release should propagate transient failure");
        assert!(matches!(rel_err, KelsonError::ExternalTool(_)));
        assert_eq!(
            router1.container_ref(&gpu_att.attachment_id).as_deref(),
            Some("gpu-docker-container"),
            "attachment mapping must NOT be dropped before release succeeds"
        );
        router1.release(&gpu_att.attachment_id).await.unwrap();
        assert_eq!(gpu1.release_calls.load(Ordering::SeqCst), 2);
        assert!(router1.container_ref(&gpu_att.attachment_id).is_none());

        // Simulate server restart: fresh router with EMPTY checkpoints map!
        let cpu_after = Arc::new(TaggedBackend::new(
            "cpu-fc-restarted",
            ws_store.clone(),
            Arc::clone(&tx_store),
        ));
        let gpu_after = Arc::new(TaggedBackend::new_gpu_mock(
            "gpu-docker-restarted",
            ws_store.clone(),
            Arc::clone(&tx_store),
        ));
        let router_restarted =
            RouterComputeBackend::new(cpu_after.clone(), Some(gpu_after.clone()));
        let branches_before = ws_store.list_branches(&ws).unwrap().len();
        let resumed = router_restarted.resume(&gpu_cp).await.unwrap();
        assert_eq!(
            cpu_after.resume_calls.load(Ordering::SeqCst),
            0,
            "CPU backend must NOT be probed when resuming a GPU checkpoint after restart"
        );
        assert_eq!(gpu_after.resume_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            router_restarted
                .container_ref(&resumed.attachment_id)
                .as_deref(),
            Some("gpu-docker-restarted-container")
        );
        assert_eq!(
            ws_store.list_branches(&ws).unwrap().len(),
            branches_before + 1
        );
        router_restarted
            .release(&resumed.attachment_id)
            .await
            .unwrap();

        // Router with NO GPU backend after restart must reject GPU checkpoint without touching CPU
        // or forking any `resume/...` branch.
        let cpu_only = Arc::new(TaggedBackend::new(
            "cpu-only-restarted",
            ws_store.clone(),
            Arc::clone(&tx_store),
        ));
        let router_no_gpu = RouterComputeBackend::new(cpu_only.clone(), None);
        let branches_before_err = ws_store.list_branches(&ws).unwrap().len();
        let err = router_no_gpu
            .resume(&gpu_cp)
            .await
            .expect_err("CPU-only router must reject GPU checkpoint resume");
        assert!(matches!(err, KelsonError::InvalidArgument(_)));
        assert_eq!(cpu_only.resume_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            ws_store.list_branches(&ws).unwrap().len(),
            branches_before_err,
            "failed GPU checkpoint resume must NOT leave behind a forked resume/... branch"
        );
    }

    #[tokio::test]
    async fn router_checkpoint_requires_gpu_and_resume_fall_through_on_gpu_not_found_and_avoid_duplicate_cpu_probe()
     {
        struct OpaqueCpuBackend {
            inner: Arc<TaggedBackend>,
            probe_calls: AtomicUsize,
        }

        impl ComputeBackend for OpaqueCpuBackend {
            fn backend_name(&self) -> &'static str {
                self.inner.backend_name()
            }

            fn attach<'a>(
                &'a self,
                ws_id: &'a WorkspaceId,
                branch: &'a BranchName,
                spec: ComputeSpec,
                approved: bool,
            ) -> BoxFuture<'a, Result<AttachmentHandle>> {
                self.inner.attach(ws_id, branch, spec, approved)
            }

            fn checkpoint_requires_gpu(&self, _checkpoint_id: &SnapshotId) -> Result<Option<bool>> {
                self.probe_calls.fetch_add(1, Ordering::SeqCst);
                Ok(None)
            }

            fn resume<'a>(
                &'a self,
                checkpoint_id: &'a SnapshotId,
            ) -> BoxFuture<'a, Result<AttachmentHandle>> {
                self.inner.resume(checkpoint_id)
            }

            fn exec<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
                cmd: &'a str,
            ) -> BoxFuture<'a, Result<ExecResult>> {
                self.inner.exec(attachment_id, cmd)
            }

            fn exec_detailed<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
                spec: ExecSpec,
            ) -> BoxFuture<'a, Result<ExecDetailedResult>> {
                self.inner.exec_detailed(attachment_id, spec)
            }

            fn staged_diff<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
            ) -> BoxFuture<'a, Result<StagedReport>> {
                self.inner.staged_diff(attachment_id)
            }

            fn commit_staged<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
                message: &'a str,
            ) -> BoxFuture<'a, Result<CommitAttachmentResult>> {
                self.inner.commit_staged(attachment_id, message)
            }

            fn commit_staged_if_dirty<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
                message: &'a str,
            ) -> BoxFuture<'a, Result<Option<CommitAttachmentResult>>> {
                self.inner.commit_staged_if_dirty(attachment_id, message)
            }

            fn discard_staged<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
            ) -> BoxFuture<'a, Result<()>> {
                self.inner.discard_staged(attachment_id)
            }

            fn checkpoint<'a>(
                &'a self,
                attachment_id: &'a AttachmentId,
                uri: &'a str,
            ) -> BoxFuture<'a, Result<SnapshotId>> {
                self.inner.checkpoint(attachment_id, uri)
            }

            fn release<'a>(&'a self, attachment_id: &'a AttachmentId) -> BoxFuture<'a, Result<()>> {
                self.inner.release(attachment_id)
            }
        }

        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let cpu_tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let gpu_tx_store = Arc::new(TxStore::open_in_memory().unwrap());
        let init = ws_store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let mut tx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write("app.txt", b"cpu-checkpoint\n", false).unwrap();
        tx.commit("seed").unwrap();

        let cpu_inner = Arc::new(TaggedBackend::new(
            "cpu-opaque",
            ws_store.clone(),
            Arc::clone(&cpu_tx_store),
        ));
        let cpu_att = cpu_inner
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        let cpu_cp = cpu_inner
            .checkpoint(&cpu_att.attachment_id, "file:///cpu-only-cp")
            .await
            .unwrap();
        cpu_inner.release(&cpu_att.attachment_id).await.unwrap();

        // Separate GPU backend with its own TxStore does NOT have `cpu_cp` -> returns NotFound.
        let gpu = Arc::new(TaggedBackend::new_gpu_mock(
            "gpu-separate-store",
            ws_store.clone(),
            Arc::clone(&gpu_tx_store),
        ));
        assert!(matches!(
            gpu.checkpoint_requires_gpu(&cpu_cp),
            Err(KelsonError::NotFound(_))
        ));

        // 1. Router with opaque CPU (Ok(None)) + separate GPU (Err(NotFound)):
        //    - checkpoint_requires_gpu returns Ok(None) (not NotFound).
        //    - resume falls through and resumes on CPU cleanly!
        let cpu_opaque = Arc::new(OpaqueCpuBackend {
            inner: Arc::clone(&cpu_inner),
            probe_calls: AtomicUsize::new(0),
        });
        let router = RouterComputeBackend::new(cpu_opaque.clone(), Some(gpu.clone()));
        assert_eq!(router.checkpoint_requires_gpu(&cpu_cp).unwrap(), None);
        let resumed = router.resume(&cpu_cp).await.expect(
            "GPU NotFound must fall through to CPU resume when CPU probe returned Ok(None)",
        );
        assert_eq!(cpu_inner.resume_calls.load(Ordering::SeqCst), 1);
        assert_eq!(gpu.resume_calls.load(Ordering::SeqCst), 0);
        router.release(&resumed.attachment_id).await.unwrap();

        // 2. Router with no GPU backend calls cpu.checkpoint_requires_gpu exactly ONCE (no duplicate).
        let cpu_no_gpu = Arc::new(OpaqueCpuBackend {
            inner: Arc::clone(&cpu_inner),
            probe_calls: AtomicUsize::new(0),
        });
        let router_no_gpu = RouterComputeBackend::new(cpu_no_gpu.clone(), None);
        assert_eq!(
            router_no_gpu.checkpoint_requires_gpu(&cpu_cp).unwrap(),
            None
        );
        assert_eq!(
            cpu_no_gpu.probe_calls.load(Ordering::SeqCst),
            1,
            "checkpoint_requires_gpu without GPU backend must not invoke CPU probe twice"
        );

        // 3. When CPU returns NotFound and GPU also returns NotFound, propagate NotFound.
        let cpu_known = Arc::new(TaggedBackend::new(
            "cpu-known",
            ws_store.clone(),
            Arc::clone(&cpu_tx_store),
        ));
        let router_both_known = RouterComputeBackend::new(cpu_known, Some(gpu));
        let missing = SnapshotId::new("snap_does_not_exist");
        assert!(matches!(
            router_both_known.checkpoint_requires_gpu(&missing),
            Err(KelsonError::NotFound(_))
        ));
    }

    #[test]
    fn router_supports_interactive_pty_reflects_cpu_backend_only() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let tx_store = Arc::new(TxStore::open_in_memory().unwrap());

        // Hybrid Firecracker-CPU (no PTY) + Docker-GPU (PTY capable) MUST report false so
        // `/pty` fails fast with 501 instead of booting a Firecracker microVM first.
        let cpu_no_pty = Arc::new(
            TaggedBackend::new("cpu-fc", ws_store.clone(), Arc::clone(&tx_store)).with_pty(false),
        );
        let gpu_with_pty = Arc::new(
            TaggedBackend::new_gpu_mock("gpu-docker", ws_store.clone(), Arc::clone(&tx_store))
                .with_pty(true),
        );
        let hybrid = RouterComputeBackend::new(cpu_no_pty.clone(), Some(gpu_with_pty));
        assert!(
            !hybrid.supports_interactive_pty(),
            "hybrid CPU(false) + GPU(true) router must not advertise interactive PTY"
        );

        let cpu_only_no_pty = RouterComputeBackend::new(cpu_no_pty, None);
        assert!(!cpu_only_no_pty.supports_interactive_pty());

        let cpu_with_pty = Arc::new(
            TaggedBackend::new("cpu-local", ws_store.clone(), Arc::clone(&tx_store)).with_pty(true),
        );
        let gpu_no_pty =
            Arc::new(TaggedBackend::new_gpu_mock("gpu-no-pty", ws_store, tx_store).with_pty(false));
        let cpu_pty_router = RouterComputeBackend::new(cpu_with_pty.clone(), Some(gpu_no_pty));
        assert!(cpu_pty_router.supports_interactive_pty());

        let cpu_only_with_pty = RouterComputeBackend::new(cpu_with_pty, None);
        assert!(cpu_only_with_pty.supports_interactive_pty());
    }
}
