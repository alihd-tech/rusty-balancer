use crate::{
    engine::{ReconcileEngine, ReconcileReport},
    eyval::{
        EyvalCallerContext, EyvalExecutionAuthorizer, EyvalLocalIdentity, EyvalMutationGate,
        EyvalRuntimeReconcileRequest,
    },
    handler::{
        AuthorizationError, CapabilityGatedAuthorizer, ExecutionAuthorizer, ExecutionPrincipal,
        ResourceHandlerCapabilities, ResourceHandlerRegistry,
    },
    host::{
        CapabilityCheck, CapabilityState, HostCapabilityGate, HostCapabilitySnapshot,
        HostExecutionContext, HostIdentity, HostInspector,
    },
    model::{DesiredResource, ResourceKind},
    store::{StateStore, StateStoreWriterLock, StoreError},
    transaction::OperationCorrelation,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HandlerAvailabilityState {
    Available,
    Unsupported,
    Unavailable,
    Degraded,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HandlerAvailability {
    pub kind: ResourceKind,
    pub state: HandlerAvailabilityState,
    pub checks: Vec<CapabilityCheck>,
    pub reason: Option<String>,
}

fn evaluate_handler_availability(
    capabilities: &[ResourceHandlerCapabilities],
    snapshot: Option<&HostCapabilitySnapshot>,
) -> Vec<HandlerAvailability> {
    capabilities
        .iter()
        .map(|handler| {
            let platform = snapshot.map(|value| value.platform.as_str());
            if !handler.supported_platforms.is_empty()
                && platform
                    .is_some_and(|value| !handler.supported_platforms.iter().any(|p| p == value))
            {
                return HandlerAvailability {
                    kind: handler.kind,
                    state: HandlerAvailabilityState::Unsupported,
                    checks: Vec::new(),
                    reason: Some(format!(
                        "handler supports {:?}, host platform is {}",
                        handler.supported_platforms,
                        platform.unwrap_or("unknown")
                    )),
                };
            }
            let checks = match snapshot {
                Some(snapshot) => snapshot.assess(&handler.required_host_capabilities),
                None => handler
                    .required_host_capabilities
                    .iter()
                    .map(|id| CapabilityCheck {
                        id: id.clone(),
                        state: CapabilityState::Unknown,
                        source: None,
                        detail: Some("host capabilities have not been inspected".into()),
                    })
                    .collect(),
            };
            let state = if checks
                .iter()
                .any(|check| check.state == CapabilityState::Degraded)
            {
                HandlerAvailabilityState::Degraded
            } else if checks
                .iter()
                .any(|check| check.state != CapabilityState::Available)
            {
                HandlerAvailabilityState::Unavailable
            } else {
                HandlerAvailabilityState::Available
            };
            HandlerAvailability {
                kind: handler.kind,
                state,
                checks,
                reason: None,
            }
        })
        .collect()
}

#[derive(Clone, Debug, Serialize)]
pub struct RuntimeStatus {
    pub phase: RuntimePhase,
    pub host: Option<HostIdentity>,
    pub host_capabilities: Option<HostCapabilitySnapshot>,
    pub host_execution_context: Option<HostExecutionContext>,
    pub recovery: Option<RecoverySummary>,
    pub error: Option<String>,
    #[serde(default)]
    pub handler_capabilities: Vec<ResourceHandlerCapabilities>,
    #[serde(default)]
    pub handler_availability: Vec<HandlerAvailability>,
}

impl RuntimeStatus {
    pub fn disabled() -> Self {
        Self {
            phase: RuntimePhase::Disabled,
            host: None,
            host_capabilities: None,
            host_execution_context: None,
            recovery: None,
            error: None,
            handler_capabilities: Vec::new(),
            handler_availability: Vec::new(),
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
        let handler_availability = evaluate_handler_availability(&handler_capabilities, None);
        Self(Arc::new(RwLock::new(RuntimeStatus {
            phase: RuntimePhase::Starting,
            host: None,
            host_capabilities: None,
            host_execution_context: None,
            recovery: None,
            error: None,
            handler_capabilities,
            handler_availability,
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

    pub fn set_host_execution_context(&self, context: Option<HostExecutionContext>) {
        self.update(|status| status.host_execution_context = context);
    }

    pub fn set_host_capabilities(&self, snapshot: HostCapabilitySnapshot) {
        self.update(|status| {
            status.handler_availability =
                evaluate_handler_availability(&status.handler_capabilities, Some(&snapshot));
            if matches!(status.phase, RuntimePhase::Ready | RuntimePhase::Degraded) {
                let recovery_failed = status
                    .recovery
                    .as_ref()
                    .is_some_and(|recovery| recovery.failed > 0);
                status.phase = if recovery_failed {
                    RuntimePhase::Degraded
                } else {
                    RuntimePhase::Ready
                };
            }
            status.host_capabilities = Some(snapshot);
        });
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
    StateStoreLock(StoreError),
    HostInspection(std::io::Error),
    HostInspectionTask(String),
    Recovery(StoreError),
}

impl fmt::Display for RuntimeBootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StateStoreLock(error) => write!(f, "state-store writer lock failed: {error}"),
            Self::HostInspection(error) => write!(f, "host inspection failed: {error}"),
            Self::HostInspectionTask(error) => write!(f, "host inspection task failed: {error}"),
            Self::Recovery(error) => write!(f, "runtime recovery failed: {error}"),
        }
    }
}

impl std::error::Error for RuntimeBootstrapError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::StateStoreLock(error) => Some(error),
            Self::HostInspection(error) => Some(error),
            Self::Recovery(error) => Some(error),
            Self::HostInspectionTask(_) => None,
        }
    }
}


#[derive(Debug)]
pub enum EyvalReconcileError {
    Authorization(AuthorizationError),
    Store(StoreError),
}

impl fmt::Display for EyvalReconcileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authorization(error) => write!(f, "Eyval runtime authorization failed: {error}"),
            Self::Store(error) => write!(f, "Eyval runtime reconciliation failed: {error}"),
        }
    }
}

impl std::error::Error for EyvalReconcileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Authorization(error) => Some(error),
            Self::Store(error) => Some(error),
        }
    }
}

impl From<AuthorizationError> for EyvalReconcileError {
    fn from(error: AuthorizationError) -> Self {
        Self::Authorization(error)
    }
}

pub struct RuntimeLifecycle<S> {
    engine: ReconcileEngine<S>,
    status: RuntimeStatusHandle,
    inspector: Arc<dyn HostInspector>,
    capability_gate: HostCapabilityGate,
    _writer_lock: Option<Box<dyn StateStoreWriterLock>>,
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
        let handler_capabilities = handlers.capabilities();
        let status = RuntimeStatusHandle::with_handler_capabilities(handler_capabilities);
        status.set_phase(RuntimePhase::InspectingHost);
        let writer_lock = match store.acquire_writer_lock() {
            Ok(lock) => lock,
            Err(error) => {
                status.mark_failed(error.to_string());
                return Err(RuntimeBootstrapError::StateStoreLock(error));
            }
        };
        let inspector: Arc<dyn HostInspector> = Arc::new(inspector);
        let inspector_for_task = Arc::clone(&inspector);

        let (host, host_capabilities, host_execution_context) =
            match tokio::task::spawn_blocking(move || {
                let host = inspector_for_task.inspect()?;
                let capabilities = inspector_for_task.inspect_capabilities(&host);
                let execution_context = inspector_for_task.inspect_execution_context().ok();
                Ok::<_, std::io::Error>((host, capabilities, execution_context))
            })
            .await
            {
                Ok(Ok(result)) => result,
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
        status.set_host_capabilities(host_capabilities.clone());
        status.set_host_execution_context(host_execution_context);
        status.set_phase(RuntimePhase::Recovering);

        let capability_gate = HostCapabilityGate::new(host_capabilities);
        let guarded_authorizer =
            CapabilityGatedAuthorizer::new(authorizer, capability_gate.clone());
        let engine = ReconcileEngine::with_host_inspector(
            handlers,
            guarded_authorizer,
            store,
            Arc::clone(&inspector),
        );
        match engine.recover().await {
            Ok(report) => {
                status.set_recovery(RecoverySummary::from(&report));
                status.set_phase(if report.failed.is_empty() {
                    RuntimePhase::Ready
                } else {
                    RuntimePhase::Degraded
                });
                Ok(Self {
                    engine,
                    status,
                    inspector,
                    capability_gate,
                    _writer_lock: writer_lock,
                })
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

    /// Refresh read-only host evidence before admitting another reconciliation.
    /// A failed inspection produces unknown evidence, which fails closed.
    pub async fn refresh_host_capabilities(&self) -> HostCapabilitySnapshot {
        let identity = self.status.snapshot().host.unwrap_or(HostIdentity {
            platform: "unknown".into(),
            kernel_release: "unknown".into(),
        });
        let inspector = Arc::clone(&self.inspector);
        let fallback_identity = identity.clone();
        let inspected = tokio::task::spawn_blocking(move || {
            let capabilities = inspector.inspect_capabilities(&identity);
            let execution_context = inspector.inspect_execution_context().ok();
            (capabilities, execution_context)
        })
        .await;
        let (snapshot, execution_context) = inspected
            .unwrap_or_else(|_| (HostCapabilitySnapshot::unknown(&fallback_identity), None));
        self.capability_gate.replace(snapshot.clone());
        self.status.set_host_capabilities(snapshot.clone());
        self.status.set_host_execution_context(execution_context);
        snapshot
    }

    /// Reconcile new desired state through the same serialized engine used at startup.
    pub async fn reconcile(
        &self,
        desired: &[DesiredResource],
    ) -> Result<ReconcileReport, StoreError> {
        self.reconcile_as(desired, ExecutionPrincipal::system())
            .await
    }

    pub async fn reconcile_as(
        &self,
        desired: &[DesiredResource],
        principal: ExecutionPrincipal,
    ) -> Result<ReconcileReport, StoreError> {
        self.refresh_host_capabilities().await;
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


    /// Execute a single protocol-v3 Eyval dispatch. The caller context must be
    /// derived from authenticated local IPC peer credentials, and local identity
    /// must come from the API-owned installation identity store. The mutation
    /// gate defaults to Disabled and must only be advanced after installation
    /// acceptance.
    pub async fn reconcile_eyval_v3(
        &self,
        request: EyvalRuntimeReconcileRequest,
        caller: EyvalCallerContext,
        local_identity: EyvalLocalIdentity,
        mutation_gate: EyvalMutationGate,
    ) -> Result<ReconcileReport, EyvalReconcileError> {
        request.validate_protocol_version()?;

        let idempotency_key = request
            .operation
            .idempotency_key
            .clone()
            .ok_or_else(|| {
                AuthorizationError::new("Eyval runtime dispatch requires an idempotency key")
            })?;
        let correlation = OperationCorrelation::new(
            request.operation.operation_id.clone(),
            request.attempt.attempt_id.clone(),
            idempotency_key,
        )
        .map_err(AuthorizationError::new)?;
        let principal = ExecutionPrincipal::new(
            request.operation.authority.effective_principal.id.clone(),
        )?;
        let authorizer = EyvalExecutionAuthorizer::new(
            request.operation,
            request.attempt,
            request.dispatch,
            caller,
            local_identity,
            mutation_gate.is_enabled(),
        )?;

        self.refresh_host_capabilities().await;
        self.status.set_phase(RuntimePhase::Reconciling);
        let guarded_authorizer =
            CapabilityGatedAuthorizer::new(authorizer, self.capability_gate.clone());
        let desired = [request.desired];

        match self
            .engine
            .reconcile_authorized(
                &desired,
                principal,
                &guarded_authorizer,
                &correlation,
            )
            .await
        {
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
                Err(EyvalReconcileError::Store(error))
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
            ExecutionPlan, HandlerError, HandlerFuture, OperationContext, ReadOnlyAuthorizer,
            ResourceHandlerCapabilities, TypedResourceHandler,
        },
        model::{
            ObservedResource, ResourceId, ResourceKind, ResourceSpecType, RuntimeSnapshot,
            ServiceSpec, TypedDesiredResource,
        },
        store::FileStateStore,
    };
    use std::{
        collections::BTreeMap,
        future::Future,
        pin::Pin,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc, Mutex,
        },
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

    struct MutableCapabilityInspector {
        systemd_available: Arc<AtomicBool>,
    }

    impl HostInspector for MutableCapabilityInspector {
        fn inspect(&self) -> Result<HostIdentity, std::io::Error> {
            Ok(HostIdentity {
                platform: "linux".into(),
                kernel_release: "test-kernel".into(),
            })
        }

        fn inspect_capabilities(&self, identity: &HostIdentity) -> HostCapabilitySnapshot {
            let available = self.systemd_available.load(Ordering::Relaxed);
            let mut snapshot = HostCapabilitySnapshot::unknown(identity);
            snapshot.capabilities.insert(
                "host.linux.service_manager.systemd".into(),
                crate::host::HostCapabilityEvidence {
                    state: if available {
                        CapabilityState::Available
                    } else {
                        CapabilityState::Unavailable
                    },
                    source: "test inspector".into(),
                    detail: Some("mutable systemd evidence".into()),
                },
            );
            snapshot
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
                supported_platforms: vec!["linux".into()],
                required_host_capabilities: vec!["host.linux.service_manager.systemd".into()],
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
                target: crate::host::TargetIdentity::new(
                    ResourceKind::Service,
                    _desired.id.clone(),
                    "systemd:test.service",
                    crate::host::TargetScope::SystemdUnit {
                        unit: "test.service".into(),
                        invocation_id: None,
                        definition_fingerprint: None,
                    },
                ),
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
        registry.register(TestHandler { fail_observe }).unwrap();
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

    #[test]
    fn handler_availability_tracks_host_evidence_and_platform_support() {
        let capabilities = ResourceHandlerCapabilities {
            kind: ResourceKind::Service,
            schema_version: ServiceSpec::SCHEMA_VERSION,
            can_observe: true,
            can_apply: true,
            can_rollback: true,
            supported_platforms: vec!["linux".into()],
            required_host_capabilities: vec!["host.linux.service_manager.systemd".into()],
        };
        let status = RuntimeStatusHandle::with_handler_capabilities(vec![capabilities]);
        let identity = HostIdentity {
            platform: "linux".into(),
            kernel_release: "test-kernel".into(),
        };
        let mut snapshot = HostCapabilitySnapshot::unknown(&identity);
        snapshot.capabilities.insert(
            "host.linux.service_manager.systemd".into(),
            crate::host::HostCapabilityEvidence {
                state: CapabilityState::Available,
                source: "/run/systemd/system".into(),
                detail: Some("systemd runtime directory exists".into()),
            },
        );

        status.set_host_capabilities(snapshot.clone());
        assert_eq!(
            status.snapshot().handler_availability[0].state,
            HandlerAvailabilityState::Available
        );

        snapshot
            .capabilities
            .get_mut("host.linux.service_manager.systemd")
            .unwrap()
            .state = CapabilityState::Degraded;
        status.set_host_capabilities(snapshot.clone());
        assert_eq!(
            status.snapshot().handler_availability[0].state,
            HandlerAvailabilityState::Degraded
        );

        snapshot.platform = "freebsd".into();
        status.set_host_capabilities(snapshot);
        assert_eq!(
            status.snapshot().handler_availability[0].state,
            HandlerAvailabilityState::Unsupported
        );
    }


    #[cfg(unix)]
    #[tokio::test]
    async fn runtime_lifecycle_holds_the_file_store_writer_lock_until_drop() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "rusty-runtime-lifecycle-lock-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let store = FileStateStore::new(directory.join("runtime.json")).unwrap();

        let runtime = RuntimeLifecycle::bootstrap(
            TestInspector,
            ResourceHandlerRegistry::default(),
            ReadOnlyAuthorizer,
            store.clone(),
        )
        .await
        .unwrap();

        let second = RuntimeLifecycle::bootstrap(
            TestInspector,
            ResourceHandlerRegistry::default(),
            ReadOnlyAuthorizer,
            store.clone(),
        )
        .await;
        assert!(matches!(
            second,
            Err(RuntimeBootstrapError::StateStoreLock(
                StoreError::WriterAlreadyLocked
            ))
        ));

        drop(runtime);
        let third = RuntimeLifecycle::bootstrap(
            TestInspector,
            ResourceHandlerRegistry::default(),
            ReadOnlyAuthorizer,
            store,
        )
        .await
        .unwrap();
        drop(third);
        std::fs::remove_dir_all(directory).unwrap();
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
    async fn refreshes_host_evidence_and_updates_handler_readiness() {
        let systemd_available = Arc::new(AtomicBool::new(true));
        let runtime = RuntimeLifecycle::bootstrap(
            MutableCapabilityInspector {
                systemd_available: Arc::clone(&systemd_available),
            },
            service_registry(false),
            ReadOnlyAuthorizer,
            MemoryStore::default(),
        )
        .await
        .unwrap();

        assert_eq!(runtime.status().snapshot().phase, RuntimePhase::Ready);
        assert_eq!(
            runtime.status().snapshot().handler_availability[0].state,
            HandlerAvailabilityState::Available
        );

        systemd_available.store(false, Ordering::Relaxed);
        runtime.refresh_host_capabilities().await;

        let status = runtime.status().snapshot();
        assert_eq!(status.phase, RuntimePhase::Ready);
        assert_eq!(
            status.handler_availability[0].state,
            HandlerAvailabilityState::Unavailable
        );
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
