use crate::{
    cgroup_provider::CgroupV2Handler,
    filesystem::ScopedFilesystemHandler,
    firewall_provider::FirewallPolicyHandler,
    network_provider::NetworkInterfaceHandler,
    process::SystemdProcessHandler,
    systemd::SystemdServiceHandler,
    workload_provider::WorkloadHandler,
};
use rusty_runtime::{RegistryError, ResourceHandlerRegistry};

/// Construct the Linux provider registry. Every mutation provider is narrowly
/// scoped, declares its host capabilities and supports rollback.
pub fn registry() -> Result<ResourceHandlerRegistry, RegistryError> {
    let mut registry = ResourceHandlerRegistry::default();
    registry.register(SystemdServiceHandler::default())?;
    registry.register(SystemdProcessHandler::default())?;
    registry.register(NetworkInterfaceHandler::default())?;
    registry.register(FirewallPolicyHandler::default())?;
    registry.register(CgroupV2Handler::default())?;
    registry.register(ScopedFilesystemHandler::default())?;
    registry.register(WorkloadHandler::default())?;
    Ok(registry)
}
