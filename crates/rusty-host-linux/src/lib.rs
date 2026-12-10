//! Linux host inspection adapter.
//!
//! Mutating operations are intentionally not exposed until their netlink,
//! nftables transaction, authorization, and rollback contracts are implemented.

pub mod cgroups;
pub mod kernel;
pub mod namespaces;
pub mod network;

pub use kernel::{HostCapabilities, HostKernel, LinuxHost};
