//! Host-independent desired-state runtime primitives.
//! This crate deliberately contains no Linux syscalls and no Server OS dependencies.

pub mod engine;
pub mod handler;
pub mod host;
pub mod lifecycle;
pub mod model;
pub mod store;
pub mod transaction;

pub use engine::{fingerprint, ReconcileEngine, ReconcileReport};
pub use handler::{
    AuthorizationError, AuthorizationGrant, AuthorizationRequest, ExecutionAuthorizer,
    ExecutionPlan, ExecutionPrincipal, HandlerError, HandlerFuture, ReadOnlyAuthorizer,
    RegistryError, ResourceHandlerCapabilities, ResourceHandlerRegistry, TypedResourceHandler,
};
pub use host::{HostIdentity, HostInspector};
pub use lifecycle::{
    RecoverySummary, RuntimeBootstrapError, RuntimeLifecycle, RuntimePhase, RuntimeStatus,
    RuntimeStatusHandle,
};
pub use model::{
    AddressFamily, DesiredResource, FirewallAction, FirewallPolicySpec, FirewallRule,
    LoadBalancingAlgorithm, NetworkSpec, ObservedResource, ProcessSpec, ProcessState,
    ProxyRouteSpec, ResourceId, ResourceKind, ResourceSpec, ResourceSpecType,
    ResourceValidationError, RestartPolicy, RuntimeConfigSpec, RuntimeConfigValue, RuntimeSnapshot,
    ServiceSpec, ServiceState, TransportProtocol, TypedDesiredResource,
};
pub use store::{FileStateStore, StateStore, StoreError};
pub use transaction::{
    OperationAction, OperationAuthorization, OperationJournal, OperationPhase, OperationPlanRecord,
    RuntimeOperation,
};
