use crate::{process::SystemdProcessHandler, systemd::SystemdServiceHandler};
use rusty_runtime::{RegistryError, ResourceHandlerRegistry};

/// Construct the Linux provider registry. Providers declare implementation
/// capability independently from the caller's authorization policy.
pub fn registry() -> Result<ResourceHandlerRegistry, RegistryError> {
    let mut registry = ResourceHandlerRegistry::default();
    registry.register(SystemdServiceHandler::default())?;
    registry.register(SystemdProcessHandler::default())?;
    Ok(registry)
}
