use crate::{
    engine::{ReconcileEngine, ReconcileReport},
    handler::{
        ExecutionAuthorizer, ExecutionPrincipal, ResourceHandlerCapabilities, ResourceHandlerRegistry,
    },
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
    #[serde(default)]
    pub handler_capabilities: Vec<ResourceHandlerCapabilities>,
}

impl RuntimeStatus {
    pub fn disabled() -> Self {
        Self {
            phase: RuntimePhase::Disabled,
            host: None,
            recovery: None,
            error: None,
            handler_capabilities: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct RuntimeStatusHandle(Arc<RwLock<RuntimeStatus>>);

impl RuntimeStatusHandle {
    pub fn new() -> Self {
        Self::with_handler_capabilities(Vec::new())
    }

    pub fn with_handler_capabilities(
        handler_capabilities: Vec<ResourceHandlerCapabilities>,
    ) -> Self {
        Self(Arc::new(RwLock::new(RuntimeStatus {
            phase: RuntimePhase::Starting,
            host: None,
            recovery: None,
            error: None,
            handler_capabilities,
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

pub struct RuntimeLifecycle<S> {
    engine: ReconcileEngine<S>,
    status: RuntimeStatusHandle,
}

impl<S: StateStore> RuntimeLifecycle<S> {
    /// Inspect the host and recover persisted desired state before the caller
    /// declares its process ready or binds externally reachable listeners.
    pub async fn bootstrap<I, A>(
        inspector: I,
        handlers: ResourceHandlerRegistry,
        authorizer: A,
        store: S,
    ) -> Result<Self, RuntimeBootstrapError>
    where
        I: HostInspector + Send + 'static,
        A: ExecutionAuthorizer + 'static,
    {
        let status =
            RuntimeStatusHandle::with_handler_capabilities(handlers.capabilities());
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

        let engine = ReconcileEngine::new(handlers, authorizer, store);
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

    pub fn handler_capabilities(&self) -> Vec<ResourceHandlerCapabilities> {
        self.engine.handler_capabilities()
    }

    /// Reconcile new desired state through the same serialized engine used at startup.
    pub async fn reconcile(
        &self,
        desired: &[DesiredResource],
    ) -> Result<ReconcileReport, StoreError> {
        self.reconcile_as(desired, ExecutionPrincipal::system()).await
    }

    pub async fn reconcile_as(
        &self,
        desired: &[DesiredResource],
        principal: ExecutionPrincipal,
    ) -> Result<ReconcileReport, StoreError> {
        self.status.set_phase(RuntimePhase::Reconciling);
        match self.engine.reconcile_as(desired, principal).await {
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
    use crate::{
        handler::{
            AuthorizationError, AuthorizationGrant, AuthorizationRequest, ExecutionPlan,
            HandlerError, HandlerFuture, ReadOnlyAuthorizer, ResourceHandlerCapabilities,
            TypedResourceHandler,
        },
        model::{
            ObservedResource, ResourceId, ResourceKind, RuntimeSnapshot, ServiceSpec,
            ServiceState, TypedDesiredResource,
        },
    };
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

    impl TypedResourceHandler for TestHandler {
        type Spec = ServiceSpec;

        fn capabilities(&self) -> ResourceHandlerCapabilities {
            ResourceHandlerCapabilities {
                kind: ResourceKind::Service,
                schema_version: ServiceSpec::SCHEMA_VERSION,
                can_observe: true,
                can_apply: true,
                can_rollback: true,
                required_host_capabilities: vec!["service.manager.read".into()],
            }
        }

        fn observe<'a>(
            &'a self,
            desired: &'a TypedDesiredResource<Self::Spec>,
            _context: &'a OperationContext,
        ) -> HandlerFuture<'a, Option<ObservedResource>> {
            let fail = self.fail_observe;
            let id = desired.id.clone();
            Box::pin(async move {
                if fail {
                    Err(HandlerError::new("test observer unavailable"))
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

        fn plan(
            &self,
            _desired: &TypedDesiredResource<Self::Spec>,
            _before: Option<&ObservedResource>,
        ) -> Result<ExecutionPlan, HandlerError> {
            Ok(ExecutionPlan {
                summary: "test service plan".into(),
                reversible: true,
                required_host_capabilities: Vec::new(),
            })
        }

        fn apply<'a>(
            &'a self,
            _desired: &'a TypedDesiredResource<Self::Spec>,
            _plan: &'a ExecutionPlan,
            _before: Option<&'a ObservedResource>,
            _context: &'a OperationContext,
        ) -> HandlerFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn rollback<'a>(
            &'a self,
            _desired: &'a TypedDesiredResource<Self::Spec>,
            _before: Option<&'a ObservedResource>,
            _context: &'a OperationContext,
        ) -> HandlerFuture<'a, ()> {
            Box::pin(async { Ok(()) })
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

    fn service_registry(fail_observe: bool) -> ResourceHandlerRegistry {
        let mut registry = ResourceHandlerRegistry::default();
        registry
            .register(TestHandler { fail_observe })
            .unwrap();
        registry
    }

    fn desired() -> DesiredResource {
        DesiredResource {
            id: ResourceId("service:web".into()),
            kind: ResourceKind::Service,
            revision: 1,
            spec: serde_json::json!({
                "unit": "web.service",
                "enabled": true,
                "state": "running"
            }),
        }
    }

    #[tokio::test]
    async fn bootstraps_host_and_marks_empty_runtime_ready() {
        let runtime = RuntimeLifecycle::bootstrap(
            TestInspector,
            ResourceHandlerRegistry::default(),
            ReadOnlyAuthorizer,
            MemoryStore::default(),
        )
        .await
        .unwrap();

        let status = runtime.status().snapshot();
        assert_eq!(status.phase, RuntimePhase::Ready);
        assert_eq!(status.host.unwrap().kernel_release, "test-kernel");
        assert!(status.handler_capabilities.is_empty());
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

        let runtime = RuntimeLifecycle::bootstrap(
            TestInspector,
            service_registry(true),
            ReadOnlyAuthorizer,
            store,
        )
        .await
        .unwrap();

        let status = runtime.status().snapshot();
        assert_eq!(status.phase, RuntimePhase::Degraded);
        assert_eq!(status.recovery.unwrap().failed, 1);
        assert_eq!(status.handler_capabilities.len(), 1);
    }
}