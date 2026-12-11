use crate::{
    model::{DesiredResource, ObservedResource, ResourceId, RuntimeSnapshot},
    store::{StateStore, StoreError},
    transaction::{OperationPhase, RuntimeOperation},
};
use std::{
    collections::HashSet,
    future::Future,
    pin::Pin,
    time::{SystemTime, UNIX_EPOCH},
};

pub trait ResourceHandler: Send + Sync {
    fn observe<'a>(
        &'a self,
        desired: &'a DesiredResource,
    ) -> Pin<Box<dyn Future<Output = Result<Option<ObservedResource>, String>> + Send + 'a>>;

    /// Apply the desired state for this resource.
    ///
    /// Implementations must be idempotent for the same resource ID and revision.
    /// Recovery may repeat an apply after a process interruption between the
    /// external side effect and persistence of the resulting snapshot.
    fn apply<'a>(
        &'a self,
        desired: &'a DesiredResource,
    ) -> Pin<Box<dyn Future<Output = Result<ObservedResource, String>> + Send + 'a>>;
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReconcileReport {
    pub unchanged: usize,
    pub applied: usize,
    pub failed: Vec<(ResourceId, String)>,
}

pub struct ReconcileEngine<H, S> {
    handler: H,
    store: S,
    reconcile_lock: tokio::sync::Mutex<()>,
}

impl<H: ResourceHandler, S: StateStore> ReconcileEngine<H, S> {
    pub fn new(handler: H, store: S) -> Self {
        Self {
            handler,
            store,
            reconcile_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Reconcile an upsert batch and persist its resulting state.
    ///
    /// Resources omitted from a batch are retained. Removal semantics are
    /// intentionally deferred until desired-state deletion is defined.
    pub async fn reconcile(
        &self,
        desired: &[DesiredResource],
    ) -> Result<ReconcileReport, StoreError> {
        let _guard = self.reconcile_lock.lock().await;
        let snapshot = self.store.load().await?;
        self.reconcile_locked(snapshot, desired).await
    }

    /// Re-observe and reconcile every persisted desired resource.
    ///
    /// Call this after constructing the engine during process startup. It
    /// reapplies missing or drifted resources and leaves converged resources
    /// untouched. Resource handlers must make apply idempotent.
    pub async fn recover(&self) -> Result<ReconcileReport, StoreError> {
        let _guard = self.reconcile_lock.lock().await;
        let snapshot = self.store.load().await?;
        let desired = snapshot.desired.values().cloned().collect::<Vec<_>>();
        self.reconcile_locked(snapshot, &desired).await
    }

    async fn reconcile_locked(
        &self,
        mut snapshot: RuntimeSnapshot,
        desired: &[DesiredResource],
    ) -> Result<ReconcileReport, StoreError> {
        let original = snapshot.clone();
        let mut report = ReconcileReport::default();
        let mut seen = HashSet::new();

        for resource in desired {
            if !seen.insert(resource.id.clone()) {
                report.failed.push((
                    resource.id.clone(),
                    "duplicate resource ID in reconciliation batch".into(),
                ));
                continue;
            }

            if let Some(current) = snapshot.desired.get(&resource.id) {
                if resource.revision < current.revision {
                    report.failed.push((
                        resource.id.clone(),
                        format!(
                            "stale desired revision: incoming {}, current {}",
                            resource.revision, current.revision
                        ),
                    ));
                    continue;
                }

                if resource.revision == current.revision
                    && (resource.kind != current.kind || resource.spec != current.spec)
                {
                    report.failed.push((
                        resource.id.clone(),
                        format!(
                            "desired revision {} conflicts with the already stored resource",
                            resource.revision
                        ),
                    ));
                    continue;
                }
            }

            snapshot
                .desired
                .insert(resource.id.clone(), resource.clone());

            let mut operation = RuntimeOperation::new(operation_id(resource), resource.revision);

            let observed = match self.handler.observe(resource).await {
                Ok(observed) => observed,
                Err(error) => {
                    snapshot.observed.remove(&resource.id);
                    operation.phase = OperationPhase::Failed;
                    operation.detail = Some(format!("observe failed: {error}"));
                    report
                        .failed
                        .push((resource.id.clone(), format!("observe failed: {error}")));
                    snapshot.operations.record(operation);
                    continue;
                }
            };

            match observed {
                Some(observed) if observed.id != resource.id => {
                    snapshot.observed.remove(&resource.id);
                    let error = format!(
                        "resource handler observed unexpected resource ID: expected {}, got {}",
                        resource.id.0, observed.id.0
                    );
                    report.failed.push((resource.id.clone(), error.clone()));
                    operation.phase = OperationPhase::Failed;
                    operation.detail = Some(error);
                    snapshot.operations.record(operation);
                    continue;
                }
                Some(observed) => {
                    snapshot
                        .observed
                        .insert(resource.id.clone(), observed.clone());
                    if is_converged(resource, &observed) {
                        report.unchanged += 1;
                        continue;
                    }
                }
                None => {
                    snapshot.observed.remove(&resource.id);
                }
            }

            operation.phase = OperationPhase::Applying;
            match self.handler.apply(resource).await {
                Ok(observed) if observed.id != resource.id => {
                    snapshot.observed.remove(&resource.id);
                    let error = format!(
                        "resource handler applied unexpected resource ID: expected {}, got {}",
                        resource.id.0, observed.id.0
                    );
                    report.failed.push((resource.id.clone(), error.clone()));
                    operation.phase = OperationPhase::Failed;
                    operation.detail = Some(error);
                }
                Ok(observed) => {
                    snapshot
                        .observed
                        .insert(resource.id.clone(), observed.clone());
                    if is_converged(resource, &observed) {
                        report.applied += 1;
                        operation.phase = OperationPhase::Committed;
                    } else {
                        let error =
                            "resource handler returned an unhealthy or mismatched state".to_owned();
                        report.failed.push((resource.id.clone(), error.clone()));
                        operation.phase = OperationPhase::Failed;
                        operation.detail = Some(error);
                    }
                }
                Err(error) => {
                    snapshot.observed.remove(&resource.id);
                    report.failed.push((resource.id.clone(), error.clone()));
                    operation.phase = OperationPhase::Failed;
                    operation.detail = Some(error);
                }
            }

            snapshot.operations.record(operation);
        }

        if snapshot != original {
            snapshot.generation = snapshot
                .generation
                .checked_add(1)
                .ok_or(StoreError::GenerationExhausted)?;
            self.store.save(&snapshot).await?;
        }

        Ok(report)
    }
}

fn operation_id(resource: &DesiredResource) -> String {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    format!("{}:{}:{nonce}", resource.id.0, resource.revision)
}

fn is_converged(desired: &DesiredResource, observed: &ObservedResource) -> bool {
    observed.id == desired.id
        && observed.kind == desired.kind
        && observed.healthy
        && observed.fingerprint == fingerprint(&desired.spec)
}

pub fn fingerprint(value: &serde_json::Value) -> String {
    use sha2::{Digest, Sha256};

    format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(value).unwrap_or_default())
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        model::{ResourceKind, RuntimeSnapshot},
        store::StoreError,
        transaction::OperationPhase,
    };
    use std::{
        collections::BTreeMap,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        },
    };

    #[derive(Clone, Default)]
    struct MemoryStore(Arc<Mutex<RuntimeSnapshot>>);

    impl StateStore for MemoryStore {
        fn load<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<RuntimeSnapshot, StoreError>> + Send + 'a>>
        {
            Box::pin(async move { Ok(self.0.lock().unwrap().clone()) })
        }

        fn save<'a>(
            &'a self,
            snapshot: &'a RuntimeSnapshot,
        ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>> {
            Box::pin(async move {
                *self.0.lock().unwrap() = snapshot.clone();
                Ok(())
            })
        }
    }

    impl MemoryStore {
        fn snapshot(&self) -> RuntimeSnapshot {
            self.0.lock().unwrap().clone()
        }
    }

    #[derive(Clone, Default)]
    struct FakeHandler {
        observed: Arc<Mutex<BTreeMap<ResourceId, ObservedResource>>>,
        apply_count: Arc<AtomicUsize>,
        fail_observe: bool,
        fail_apply: bool,
        apply_delay: bool,
        observe_wrong_id: bool,
        apply_wrong_id: bool,
    }

    impl ResourceHandler for FakeHandler {
        fn observe<'a>(
            &'a self,
            desired: &'a DesiredResource,
        ) -> Pin<Box<dyn Future<Output = Result<Option<ObservedResource>, String>> + Send + 'a>>
        {
            let mut observed = self.observed.lock().unwrap().get(&desired.id).cloned();
            let fail_observe = self.fail_observe;
            let observe_wrong_id = self.observe_wrong_id;
            Box::pin(async move {
                if fail_observe {
                    Err("observe failed".into())
                } else {
                    if observe_wrong_id {
                        if let Some(observed) = observed.as_mut() {
                            observed.id = ResourceId("unexpected:resource".into());
                        }
                    }
                    Ok(observed)
                }
            })
        }

        fn apply<'a>(
            &'a self,
            desired: &'a DesiredResource,
        ) -> Pin<Box<dyn Future<Output = Result<ObservedResource, String>> + Send + 'a>> {
            let observed_store = Arc::clone(&self.observed);
            let apply_count = Arc::clone(&self.apply_count);
            let fail_apply = self.fail_apply;
            let apply_delay = self.apply_delay;
            let apply_wrong_id = self.apply_wrong_id;

            Box::pin(async move {
                apply_count.fetch_add(1, Ordering::Relaxed);
                if fail_apply {
                    return Err("apply failed".into());
                }
                if apply_delay {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }

                let mut observed = ObservedResource {
                    id: desired.id.clone(),
                    kind: desired.kind.clone(),
                    fingerprint: fingerprint(&desired.spec),
                    healthy: true,
                    attributes: Default::default(),
                };
                if apply_wrong_id {
                    observed.id = ResourceId("unexpected:resource".into());
                }
                observed_store
                    .lock()
                    .unwrap()
                    .insert(observed.id.clone(), observed.clone());
                Ok(observed)
            })
        }
    }

    fn desired_resource() -> DesiredResource {
        DesiredResource {
            id: ResourceId("network:edge".into()),
            kind: ResourceKind::Network,
            revision: 1,
            spec: serde_json::json!({"cidr": "10.0.0.0/24"}),
        }
    }

    #[tokio::test]
    async fn recovers_persisted_desired_state_after_engine_restart() {
        let store = MemoryStore::default();
        let desired = desired_resource();
        let mut persisted = store.snapshot();
        persisted.generation = 6;
        persisted
            .desired
            .insert(desired.id.clone(), desired.clone());
        store.save(&persisted).await.unwrap();

        // A fresh handler represents a fresh process: no in-memory observation survives.
        let handler = FakeHandler::default();
        let apply_count = Arc::clone(&handler.apply_count);
        let engine = ReconcileEngine::new(handler, store.clone());

        let report = engine.recover().await.unwrap();

        assert_eq!(report.applied, 1);
        assert_eq!(report.unchanged, 0);
        assert!(report.failed.is_empty());
        assert_eq!(apply_count.load(Ordering::Relaxed), 1);

        let recovered = store.snapshot();
        assert_eq!(recovered.generation, 7);
        assert_eq!(recovered.desired.get(&desired.id), Some(&desired));
        let expected_fingerprint = fingerprint(&desired.spec);
        assert_eq!(
            recovered
                .observed
                .get(&desired.id)
                .map(|state| state.fingerprint.as_str()),
            Some(expected_fingerprint.as_str())
        );
        assert_eq!(
            recovered
                .operations
                .operations
                .last()
                .map(|operation| &operation.phase),
            Some(&OperationPhase::Committed)
        );
    }

    #[tokio::test]
    async fn recovery_is_a_noop_for_already_converged_resources() {
        let store = MemoryStore::default();
        let desired = desired_resource();
        let observed = ObservedResource {
            id: desired.id.clone(),
            kind: desired.kind.clone(),
            fingerprint: fingerprint(&desired.spec),
            healthy: true,
            attributes: Default::default(),
        };
        let mut persisted = store.snapshot();
        persisted.generation = 12;
        persisted
            .desired
            .insert(desired.id.clone(), desired.clone());
        persisted
            .observed
            .insert(desired.id.clone(), observed.clone());
        store.save(&persisted).await.unwrap();

        let handler = FakeHandler::default();
        handler
            .observed
            .lock()
            .unwrap()
            .insert(desired.id.clone(), observed);
        let apply_count = Arc::clone(&handler.apply_count);
        let engine = ReconcileEngine::new(handler, store.clone());

        let report = engine.recover().await.unwrap();

        assert_eq!(report.unchanged, 1);
        assert_eq!(report.applied, 0);
        assert!(report.failed.is_empty());
        assert_eq!(apply_count.load(Ordering::Relaxed), 0);
        assert_eq!(store.snapshot().generation, 12);
        assert!(store.snapshot().operations.operations.is_empty());
    }

    #[tokio::test]
    async fn applies_and_persists_missing_resource_then_detects_noop() {
        let store = MemoryStore::default();
        let handler = FakeHandler::default();
        let apply_count = Arc::clone(&handler.apply_count);
        let engine = ReconcileEngine::new(handler, store.clone());
        let desired = desired_resource();

        let first = engine
            .reconcile(std::slice::from_ref(&desired))
            .await
            .unwrap();

        assert_eq!(first.applied, 1);
        assert!(first.failed.is_empty());

        let snapshot = store.snapshot();
        assert_eq!(snapshot.generation, 1);
        assert_eq!(snapshot.desired.get(&desired.id), Some(&desired));
        assert!(snapshot.observed.contains_key(&desired.id));
        assert_eq!(snapshot.operations.operations.len(), 1);
        assert_eq!(
            snapshot.operations.operations[0].phase,
            OperationPhase::Committed
        );

        let second = engine.reconcile(&[desired]).await.unwrap();

        assert_eq!(second.unchanged, 1);
        assert_eq!(second.applied, 0);
        assert!(second.failed.is_empty());
        assert_eq!(store.snapshot().generation, 1);
        assert_eq!(store.snapshot().operations.operations.len(), 1);
        assert_eq!(apply_count.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn persists_failed_apply_outcome() {
        let store = MemoryStore::default();
        let handler = FakeHandler {
            fail_apply: true,
            ..FakeHandler::default()
        };
        let desired = desired_resource();
        handler.observed.lock().unwrap().insert(
            desired.id.clone(),
            ObservedResource {
                id: desired.id.clone(),
                kind: desired.kind.clone(),
                fingerprint: "previous-fingerprint".into(),
                healthy: true,
                attributes: Default::default(),
            },
        );
        let engine = ReconcileEngine::new(handler, store.clone());

        let report = engine
            .reconcile(std::slice::from_ref(&desired))
            .await
            .unwrap();

        assert_eq!(report.failed.len(), 1);
        assert_eq!(report.failed[0].1, "apply failed");

        let snapshot = store.snapshot();
        assert_eq!(snapshot.generation, 1);
        assert_eq!(snapshot.operations.operations.len(), 1);
        assert_eq!(
            snapshot.operations.operations[0].phase,
            OperationPhase::Failed
        );
        assert_eq!(
            snapshot.operations.operations[0].detail.as_deref(),
            Some("apply failed")
        );
        assert!(!snapshot.observed.contains_key(&desired.id));
    }

    #[tokio::test]
    async fn clears_stale_observation_when_observe_fails() {
        let store = MemoryStore::default();
        let desired = desired_resource();
        let mut initial = store.snapshot();
        initial.observed.insert(
            desired.id.clone(),
            ObservedResource {
                id: desired.id.clone(),
                kind: desired.kind.clone(),
                fingerprint: "previous-fingerprint".into(),
                healthy: true,
                attributes: Default::default(),
            },
        );
        store.save(&initial).await.unwrap();

        let handler = FakeHandler {
            fail_observe: true,
            ..FakeHandler::default()
        };
        let apply_count = Arc::clone(&handler.apply_count);
        let engine = ReconcileEngine::new(handler, store.clone());

        let report = engine
            .reconcile(std::slice::from_ref(&desired))
            .await
            .unwrap();

        assert_eq!(report.failed.len(), 1);
        assert_eq!(report.failed[0].1, "observe failed: observe failed");
        assert_eq!(apply_count.load(Ordering::Relaxed), 0);
        assert!(!store.snapshot().observed.contains_key(&desired.id));
        assert_eq!(
            store.snapshot().operations.operations[0].phase,
            OperationPhase::Failed
        );
    }

    #[tokio::test]
    async fn rejects_stale_desired_revision_without_replacing_current_state() {
        let store = MemoryStore::default();
        let mut current = desired_resource();
        current.revision = 8;
        current.spec = serde_json::json!({"cidr": "10.8.0.0/24"});
        let mut snapshot = store.snapshot();
        snapshot.generation = 4;
        snapshot.desired.insert(current.id.clone(), current.clone());
        store.save(&snapshot).await.unwrap();

        let handler = FakeHandler::default();
        let apply_count = Arc::clone(&handler.apply_count);
        let engine = ReconcileEngine::new(handler, store.clone());
        let stale = desired_resource();

        let report = engine.reconcile(&[stale]).await.unwrap();

        assert_eq!(report.failed.len(), 1);
        assert!(report.failed[0].1.contains("stale desired revision"));
        assert_eq!(apply_count.load(Ordering::Relaxed), 0);
        assert_eq!(store.snapshot().desired.get(&current.id), Some(&current));
        assert_eq!(store.snapshot().generation, 4);
    }

    #[tokio::test]
    async fn rejects_conflicting_content_for_the_same_desired_revision() {
        let store = MemoryStore::default();
        let current = desired_resource();
        let mut snapshot = store.snapshot();
        snapshot.generation = 2;
        snapshot.desired.insert(current.id.clone(), current.clone());
        store.save(&snapshot).await.unwrap();

        let handler = FakeHandler::default();
        let apply_count = Arc::clone(&handler.apply_count);
        let engine = ReconcileEngine::new(handler, store.clone());
        let mut conflict = current.clone();
        conflict.spec = serde_json::json!({"cidr": "10.9.0.0/24"});

        let report = engine.reconcile(&[conflict]).await.unwrap();

        assert_eq!(report.failed.len(), 1);
        assert!(report.failed[0].1.contains("conflicts"));
        assert_eq!(apply_count.load(Ordering::Relaxed), 0);
        assert_eq!(store.snapshot().desired.get(&current.id), Some(&current));
        assert_eq!(store.snapshot().generation, 2);
    }

    #[tokio::test]
    async fn rejects_observation_for_an_unexpected_resource_id() {
        let store = MemoryStore::default();
        let desired = desired_resource();
        let handler = FakeHandler {
            observe_wrong_id: true,
            ..FakeHandler::default()
        };
        handler.observed.lock().unwrap().insert(
            desired.id.clone(),
            ObservedResource {
                id: desired.id.clone(),
                kind: desired.kind.clone(),
                fingerprint: fingerprint(&desired.spec),
                healthy: true,
                attributes: Default::default(),
            },
        );
        let apply_count = Arc::clone(&handler.apply_count);
        let engine = ReconcileEngine::new(handler, store.clone());

        let report = engine
            .reconcile(std::slice::from_ref(&desired))
            .await
            .unwrap();

        assert_eq!(report.applied, 0);
        assert_eq!(apply_count.load(Ordering::Relaxed), 0);
        assert_eq!(report.failed.len(), 1);
        assert!(report.failed[0].1.contains("unexpected resource ID"));
        assert!(!store.snapshot().observed.contains_key(&desired.id));
        assert_eq!(
            store.snapshot().operations.operations[0].phase,
            OperationPhase::Failed
        );
    }

    #[tokio::test]
    async fn rejects_apply_result_for_an_unexpected_resource_id() {
        let store = MemoryStore::default();
        let desired = desired_resource();
        let handler = FakeHandler {
            apply_wrong_id: true,
            ..FakeHandler::default()
        };
        let engine = ReconcileEngine::new(handler, store.clone());

        let report = engine
            .reconcile(std::slice::from_ref(&desired))
            .await
            .unwrap();

        assert_eq!(report.applied, 0);
        assert_eq!(report.failed.len(), 1);
        assert!(report.failed[0].1.contains("unexpected resource ID"));
        assert!(!store.snapshot().observed.contains_key(&desired.id));
        assert_eq!(
            store.snapshot().operations.operations[0].phase,
            OperationPhase::Failed
        );
    }

    #[tokio::test]
    async fn serializes_concurrent_batches_for_one_engine() {
        let store = MemoryStore::default();
        let handler = FakeHandler {
            apply_delay: true,
            ..FakeHandler::default()
        };
        let apply_count = Arc::clone(&handler.apply_count);
        let engine = Arc::new(ReconcileEngine::new(handler, store.clone()));
        let desired = desired_resource();

        let (first, second) = tokio::join!(
            engine.reconcile(std::slice::from_ref(&desired)),
            engine.reconcile(std::slice::from_ref(&desired)),
        );
        let first = first.unwrap();
        let second = second.unwrap();

        assert_eq!(first.applied + second.applied, 1);
        assert_eq!(first.unchanged + second.unchanged, 1);
        assert_eq!(apply_count.load(Ordering::Relaxed), 1);
        assert_eq!(store.snapshot().generation, 1);
        assert_eq!(store.snapshot().operations.operations.len(), 1);
    }

    #[tokio::test]
    async fn rejects_duplicate_resource_ids_in_one_batch() {
        let store = MemoryStore::default();
        let handler = FakeHandler::default();
        let apply_count = Arc::clone(&handler.apply_count);
        let engine = ReconcileEngine::new(handler, store.clone());
        let desired = desired_resource();

        let report = engine.reconcile(&[desired.clone(), desired]).await.unwrap();

        assert_eq!(report.applied, 1);
        assert_eq!(report.failed.len(), 1);
        assert_eq!(apply_count.load(Ordering::Relaxed), 1);
        assert_eq!(store.snapshot().generation, 1);
    }
}
