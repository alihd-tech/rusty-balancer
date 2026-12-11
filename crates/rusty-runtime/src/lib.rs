//! Host-independent desired-state runtime primitives.
//! This crate deliberately contains no Linux syscalls and no Server OS dependencies.

pub mod engine;
pub mod host;
pub mod lifecycle;
pub mod model;
pub mod store;
pub mod transaction;

pub use engine::{ReconcileEngine, ReconcileReport, ResourceHandler};
pub use host::{HostIdentity, HostInspector};
pub use lifecycle::{
    RecoverySummary, RuntimeBootstrapError, RuntimeLifecycle, RuntimePhase, RuntimeStatus,
    RuntimeStatusHandle,
};
pub use model::{DesiredResource, ObservedResource, ResourceId, ResourceKind, RuntimeSnapshot};
pub use store::{FileStateStore, StateStore, StoreError};
pub use transaction::{OperationJournal, OperationPhase, RuntimeOperation};
