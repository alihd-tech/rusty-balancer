//! Linux host inspection adapter. Mutating operations are intentionally not exposed
//! until their netlink/nftables transaction and rollback contracts are implemented.
pub mod cgroups;
pub mod kernel;
pub mod network;
pub mod namespaces;

pub use kernel::{HostCapabilities, HostKernel, LinuxHost};
