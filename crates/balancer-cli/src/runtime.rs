use rusty_runtime::ResourceHandlerRegistry;

/// Compose the reviewed Linux host providers. The standalone binary still uses
/// ReadOnlyAuthorizer, so provider capability never implies mutation authority.
pub fn registry() -> ResourceHandlerRegistry {
    rusty_host_linux::registry().expect("built-in Linux provider registry must be valid")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusty_runtime::ResourceKind;

    #[test]
    fn production_registry_exposes_only_the_reviewed_systemd_providers() {
        let registry = registry();
        assert_eq!(registry.len(), 2);
        assert!(registry.contains(ResourceKind::Service));
        assert!(registry.contains(ResourceKind::Process));
        let capabilities = registry.capabilities();
        assert_eq!(capabilities.len(), 2);
        assert!(capabilities.iter().all(|capability| capability.can_observe));
        assert!(capabilities.iter().all(|capability| capability.can_apply));
        assert!(capabilities
            .iter()
            .all(|capability| capability.can_rollback));
    }
}
