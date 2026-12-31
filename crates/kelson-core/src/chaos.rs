use crate::error::{KelsonError, Result};
use crate::object_store::{ObjectMeta, ObjectStore, StoreStats};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

/// Deterministic fault-injecting wrapper around any `ObjectStore`.
///
/// Used to verify fault-injection durability invariants: under random mid-flight
/// PUT failures, committed metadata & pinned snapshots must never dangle (zero 404s)
/// or silently corrupt bytes.
#[derive(Debug)]
pub struct ChaosObjectStore<S: ObjectStore> {
    inner: Arc<S>,
    fail_every_n: u64,
    put_counter: AtomicU64,
    injected_failures: AtomicU64,
}

impl<S: ObjectStore> ChaosObjectStore<S> {
    /// Fails every `fail_every_n`-th mutating PUT deterministically (e.g. `4` => 25% failure rate).
    /// Pass `0` to disable fault injection.
    pub fn new(inner: Arc<S>, fail_every_n: u64) -> Self {
        Self {
            inner,
            fail_every_n,
            put_counter: AtomicU64::new(0),
            injected_failures: AtomicU64::new(0),
        }
    }

    pub fn injected_failures(&self) -> u64 {
        self.injected_failures.load(Ordering::Relaxed)
    }

    pub fn inner(&self) -> &Arc<S> {
        &self.inner
    }

    fn maybe_fail(&self, key: &str) -> Result<()> {
        if self.fail_every_n == 0 {
            return Ok(());
        }
        let n = self.put_counter.fetch_add(1, Ordering::Relaxed) + 1;
        // Deterministic pseudo-mix so failures hit packs, manifests, and heads alike.
        let mixed = n.wrapping_mul(2_654_435_761) >> 24;
        if mixed.is_multiple_of(self.fail_every_n) {
            self.injected_failures.fetch_add(1, Ordering::Relaxed);
            return Err(KelsonError::Storage(format!(
                "chaos: injected mid-flight PUT failure on {key} (op #{n})"
            )));
        }
        Ok(())
    }
}

impl<S: ObjectStore + 'static> ObjectStore for ChaosObjectStore<S> {
    fn put(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        self.maybe_fail(key)?;
        self.inner.put(key, data)
    }

    fn get(&self, key: &str) -> Result<(Vec<u8>, ObjectMeta)> {
        self.inner.get(key)
    }

    fn get_range(&self, key: &str, range: std::ops::Range<u64>) -> Result<Vec<u8>> {
        self.inner.get_range(key, range)
    }

    fn get_ranges(&self, key: &str, ranges: &[std::ops::Range<u64>]) -> Result<Vec<Vec<u8>>> {
        self.inner.get_ranges(key, ranges)
    }

    fn put_if_absent(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        self.maybe_fail(key)?;
        self.inner.put_if_absent(key, data)
    }

    fn put_if_match(&self, key: &str, expected_etag: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        self.maybe_fail(key)?;
        self.inner.put_if_match(key, expected_etag, data)
    }

    fn delete(&self, key: &str) -> Result<bool> {
        self.inner.delete(key)
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        self.inner.list_prefix(prefix)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }

    fn touch_if_stale(&self, key: &str, max_age: std::time::Duration) -> Result<bool> {
        self.inner.touch_if_stale(key, max_age)
    }

    fn delete_if_older_than(
        &self,
        key: &str,
        cutoff: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool> {
        self.inner.delete_if_older_than(key, cutoff)
    }

    fn stats(&self) -> StoreStats {
        self.inner.stats()
    }

    fn reset_stats(&self) {
        self.inner.reset_stats();
    }
}
