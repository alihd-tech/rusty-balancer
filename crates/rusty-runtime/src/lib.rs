//! Host-independent desired-state runtime primitives.
//! This crate deliberately contains no Linux syscalls and no Server OS dependencies.

pub mod engine;
pub mod eyval;
pub mod handler;
pub mod host;
pub mod lifecycle;
pub mod model;
pub mod store;
pub mod transaction;

pub use engine::{fingerprint, ReconcileEngine, ReconcileReport};
pub use eyval::{
    EyvalAdministrativeScope, EyvalAuthorityContext, EyvalAuthorizationDecision,
    EyvalCallerContext, EyvalCapabilityReference, EyvalDelegationAction, EyvalDelegationGrant,
    EyvalDispatchEnvelope, EyvalExecutionAuthorizer, EyvalIdentityReference, EyvalLocalIdentity,
    EyvalMutationGate, EyvalOperationAttempt, EyvalOperationEnvelope, EyvalResourceReference,
    EyvalRuntimeReconcileRequest,
};
pub use handler::{
    AuthorizationError, AuthorizationGrant, AuthorizationRequest, CapabilityGatedAuthorizer,
    ExecutionAuthorizer, ExecutionPlan, ExecutionPrincipal, HandlerError, HandlerFuture,
    ReadOnlyAuthorizer, RegistryError, ResourceHandlerCapabilities, ResourceHandlerRegistry,
    TypedResourceHandler,
};
pub use host::{
    CapabilityCheck, CapabilityState, HostCapabilityEvidence, HostCapabilityGate,
    HostCapabilitySnapshot, HostExecutionContext, HostIdentity, HostInspector, NamespaceIdentity,
    TargetIdentity, TargetScope, TargetValidation, TargetValidationState,
};
pub use lifecycle::{
    EyvalReconcileError, HandlerAvailability, HandlerAvailabilityState, RecoverySummary,
    RuntimeBootstrapError, RuntimeLifecycle, RuntimePhase, RuntimeStatus, RuntimeStatusHandle,
};
pub use model::{
    AddressFamily, CgroupSpec, CgroupState, DesiredResource, FilesystemSpec, FilesystemState,
    FirewallAction, FirewallPolicySpec, FirewallRule, LoadBalancingAlgorithm, NetworkRouteSpec,
    NetworkSpec, ObservedResource, ProcessSandbox, ProcessSpec, ProcessState, ProxyRouteSpec,
    ResourceId, ResourceKind, ResourceSpec, ResourceSpecType, ResourceValidationError,
    RestartPolicy, RuntimeConfigSpec, RuntimeConfigValue, RuntimeSnapshot, ServiceSpec,
    ServiceState, TransportProtocol, TypedDesiredResource, WorkloadPort, WorkloadRuntime,
    WorkloadSpec, WorkloadState, WorkloadTransportProtocol,
};
pub use store::{FileStateStore, StateStore, StateStoreLock, StateStoreWriterLock, StoreError};
pub use transaction::{
    ConsumedOperationAttempt, OperationAction, OperationAuthorization, OperationCorrelation,
    OperationJournal, OperationPhase, OperationPlanRecord, RuntimeOperation,
};
