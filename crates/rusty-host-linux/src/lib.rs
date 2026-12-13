//! Linux host inspection and typed integration providers.
//!
//! Host changes are exposed only through narrow resource handlers and remain
//! subject to the runtime's caller-supplied authorization policy. No generic
//! shell or arbitrary command handler is registered.

pub mod cgroups;
mod command;
pub mod kernel;
pub mod namespaces;
pub mod network;
pub mod process;
pub mod providers;
pub mod systemd;

pub use kernel::{HostCapabilities, LinuxHost};
pub use providers::registry;
