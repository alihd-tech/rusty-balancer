use crate::{
    engine::{ReconcileEngine, ReconcileReport, ResourceHandler},
    host::{HostIdentity, HostInspector},
    model::DesiredResource,
    store::{StateStore, StoreError},
};
use serde::Serialize;
use std::{
    fmt,
    sync::{Arc, RwLock},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimePhase {
    Starting,
    InspectingHost,
    Recovering,
    Reconciling,
    Ready,
    Degraded,
    Stopping,
    Stopped,
    Failed,
    Disabled,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RecoverySummary {
    pub unchanged: usize,
    pub applied: usize,
    pub failed: usize,
}

impl From<&ReconcileReport> for RecoverySummary {
    fn from(report: &ReconcileReport) -> Self {
        Self {
            unchanged: report.unchanged,
            applied: report.applied,
            failed: report.failed.len(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct RuntimeStatus {
    pub phase: RuntimePhase,
    pub host: Option<HostIdentity>,
    pub recovery: Option<RecoverySummary>,
    pub error: Option<String>,
}

impl RuntimeStatus {
    pub fn disabled() -> Self {
        Self {
            phase: RuntimePhase::Disabled,
            host: None,
            recovery: None,
            error: None,
        }
    }
}

#[derive(Clone)]
pub struct RuntimeStatusHandle(Arc<RwLock<RuntimeStatus>>);

impl RuntimeStatusHandle {
    pub fn new() -> Self {
        Self(Arc::new(RwLock::new(RuntimeStatus {
            phase: RuntimePhase::Starting,
            host: None,
            recovery: None,
            error: None,
        })))
    }

    pub fn snapshot(&self) -> RuntimeStatus {
        self.0
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn set_phase(&self, phase: RuntimePhase) {
        self.update(|status| status.phase = phase);
    }

    pub fn set_host(&self, host: HostIdentity) {
        self.update(|status| status.host = Some(host));
    }

    pub fn set_recovery(&self, recovery: RecoverySummary) {
        self.update(|status| status.recovery = Some(recovery));
    }

    pub fn mark_stopping(&self) {
        self.set_phase(RuntimePhase::Stopping);
    }

    pub fn mark_stopped(&self) {
        self.set_phase(RuntimePhase::Stopped);
    }

    pub fn mark_failed(&self, message: impl Into<String>) {
        self.update(|status| {
            status.phase = RuntimePhase::Failed;
            status.error = Some(message.into());
        });
    }

    fn update(&self, update: impl FnOnce(&mut RuntimeStatus)) {
        let mut status = self
            .0
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        update(&mut status);
    }
}

impl Default for RuntimeStatusHandle {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
pub enum RuntimeBootstrapError {
    HostInspection(std::io::Error),
    HostInspectionTask(String),
    Recovery(StoreError),
}

impl fmt::Display for RuntimeBootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HostInspection(error) => write!(f, "host inspection failed: {error}"),
            Self::HostInspectionTask(error) => write!(f, "host inspection task failed: {error}"),
            Self::Recovery(error) => write!(f, "runtime recovery failed: {error}"),
        }
    }
}

impl std::error::Error for RuntimeBootstrapError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::HostInspection(error) => Some(error),
            Self::Recovery(error) => Some(error),
            Self::HostInspectionTask(_) => None,
        }
    }
}

pub struct RuntimeLifecycle<H, S> {
    engine: ReconcileEngine<H, S>,
    status: RuntimeStatusHandle,
}

impl<H: ResourceHandler, S: StateStore> RuntimeLifecycle<H, S> {
    /// Inspect the host and recover persisted desired state before the caller
    /// declares its process ready or binds externally reachable listeners.
    pub async fn bootstrap<I>(
        inspector: I,
        handler: H,
        store: S,
    ) -> Result<Self, RuntimeBootstrapError>
    where
        I: HostInspector + Send + 'static,
    {
        let status = RuntimeStatusHandle::new();
        status.set_phase(RuntimePhase::InspectingHost);

        let host = match tokio::task::spawn_blocking(move || inspector.inspect()).await {
            Ok(Ok(host)) => host,
            Ok(Err(error)) => {
                status.mark_failed(error.to_string());
                return Err(RuntimeBootstrapError::HostInspection(error));
            }
            Err(error) => {
                status.mark_failed(error.to_string());
                return Err(RuntimeBootstrapError::HostInspectionTask(error.to_string()));
            }
        };
        status.set_host(host);
        status.set_phase(RuntimePhase::Recovering);

        let engine = ReconcileEngine::new(handler, store);
        match engine.recover().await {
            Ok(report) => {
                status.set_recovery(RecoverySummary::from(&report));
                status.set_phase(if report.failed.is_empty() {
                    RuntimePhase::Ready
                } else {
                    RuntimePhase::Degraded
                });
                Ok(Self { engine, status })
            }
            Err(error) => {
                status.mark_failed(error.to_string());
                Err(RuntimeBootstrapError::Recovery(error))
            }
        }
    }

    pub fn status(&self) -> RuntimeStatusHandle {
        self.status.clone()
    }

    /// Reconcile new desired state through the same serialized engine used at startup.
    pub async fn reconcile(
        &self,
        desired: &[DesiredResource],
    ) -> Result<ReconcileReport, StoreError> {
        self.status.set_phase(RuntimePhase::Reconciling);
        match self.engine.reconcile(desired).await {
            Ok(report) => {
                self.status.set_recovery(RecoverySummary::from(&report));
                self.status.set_phase(if report.failed.is_empty() {
                    RuntimePhase::Ready
                } else {
                    RuntimePhase::Degraded
                });
                Ok(report)
            }
            Err(error) => {
                self.status.mark_failed(error.to_string());
                Err(error)
            }
        }
    }

    pub fn begin_shutdown(&self) {
        self.status.mark_stopping();
    }

    pub fn complete_shutdown(&self) {
        self.status.mark_stopped();
    }

    pub fn fail(&self, message: impl Into<String>) {
        self.status.mark_failed(message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ObservedResource, ResourceId, ResourceKind, RuntimeSnapshot};
    use std::{
        collections::BTreeMap,
        future::Future,
        pin::Pin,
        sync::{Arc, Mutex},
    };

    struct TestInspector;

    impl HostInspector for TestInspector {
        fn inspect(&self) -> Result<HostIdentity, std::io::Error> {
            Ok(HostIdentity {
                platform: "test".into(),
                kernel_release: "test-kernel".into(),
            })
        }
    }

    struct TestHandler {
        fail_observe: bool,
    }

    impl ResourceHandler for TestHandler {
        fn observe<'a>(
            &'a self,
            desired: &'a DesiredResource,
        ) -> Pin<Box<dyn Future<Output = Result<Option<ObservedResource>, String>> + Send + 'a>>
        {
            let fail = self.fail_observe;
            let id = desired.id.clone();
            Box::pin(async move {
                if fail {
                    Err("test observer unavailable".into())
                } else {
                    Ok(Some(ObservedResource {
                        id,
                        kind: ResourceKind::Service,
                        fingerprint: "test".into(),
                        healthy: true,
                        attributes: BTreeMap::new(),
                    }))
                }
            })
        }

        fn apply<'a>(
            &'a self,
            desired: &'a DesiredResource,
        ) -> Pin<Box<dyn Future<Output = Result<ObservedResource, String>> + Send + 'a>> {
            let id = desired.id.clone();
            Box::pin(async move {
                Ok(ObservedResource {
                    id,
                    kind: ResourceKind::Service,
                    fingerprint: "test".into(),
                    healthy: true,
                    attributes: BTreeMap::new(),
                })
            })
        }
    }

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

    fn desired() -> DesiredResource {
        DesiredResource {
            id: ResourceId("service:web".into()),
            kind: ResourceKind::Service,
            revision: 1,
            spec: serde_json::json!({"command":"web"}),
        }
    }

    #[tokio::test]
    async fn bootstraps_host_and_marks_empty_runtime_ready() {
        let runtime = RuntimeLifecycle::bootstrap(
            TestInspector,
            TestHandler {
                fail_observe: false,
            },
            MemoryStore::default(),
        )
        .await
        .unwrap();

        let status = runtime.status().snapshot();
        assert_eq!(status.phase, RuntimePhase::Ready);
        assert_eq!(status.host.unwrap().kernel_release, "test-kernel");
        assert_eq!(
            status.recovery,
            Some(RecoverySummary {
                unchanged: 0,
                applied: 0,
                failed: 0
            })
        );

        runtime.begin_shutdown();
        assert_eq!(runtime.status().snapshot().phase, RuntimePhase::Stopping);
        runtime.complete_shutdown();
        assert_eq!(runtime.status().snapshot().phase, RuntimePhase::Stopped);
    }

    #[tokio::test]
    async fn marks_runtime_degraded_when_persisted_resource_cannot_be_recovered() {
        let store = MemoryStore::default();
        {
            let mut snapshot = store.0.lock().unwrap();
            let desired = desired();
            snapshot.desired.insert(desired.id.clone(), desired);
        }

        let runtime =
            RuntimeLifecycle::bootstrap(TestInspector, TestHandler { fail_observe: true }, store)
                .await
                .unwrap();

        let status = runtime.status().snapshot();
        assert_eq!(status.phase, RuntimePhase::Degraded);
        assert_eq!(status.recovery.unwrap().failed, 1);
    }
}
