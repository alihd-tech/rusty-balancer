//! Linux host inspection and typed integration providers.
//!
//! Host changes are exposed only through narrow resource handlers and remain
//! subject to the runtime's caller-supplied authorization policy. No generic
//! shell or arbitrary command handler is registered.

pub mod cgroup_provider;
pub mod cgroups;
mod command;
pub mod filesystem;
pub mod firewall_provider;
pub mod kernel;
pub mod namespaces;
pub mod network;
pub mod network_provider;
pub mod process;
pub mod providers;
mod scoped_fs;
pub mod systemd;
pub mod workload_provider;

pub use cgroup_provider::CgroupV2Handler;
pub use filesystem::ScopedFilesystemHandler;
pub use firewall_provider::FirewallPolicyHandler;
pub use kernel::{HostCapabilities, LinuxHost};
pub use network_provider::NetworkInterfaceHandler;
pub use providers::registry;
pub use workload_provider::WorkloadHandler;
