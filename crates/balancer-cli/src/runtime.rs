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
    fn production_registry_exposes_the_complete_typed_linux_provider_set() {
        let registry = registry();
        let expected = [
            ResourceKind::Service,
            ResourceKind::Process,
            ResourceKind::Network,
            ResourceKind::FirewallPolicy,
            ResourceKind::Cgroup,
            ResourceKind::Filesystem,
            ResourceKind::Workload,
        ];

        assert_eq!(registry.len(), expected.len());
        for kind in expected {
            assert!(registry.contains(kind), "missing {kind} provider");
        }

        let capabilities = registry.capabilities();
        assert_eq!(capabilities.len(), expected.len());
        assert!(capabilities.iter().all(|capability| capability.can_observe));
        assert!(capabilities.iter().all(|capability| capability.can_apply));
        assert!(capabilities
            .iter()
            .all(|capability| capability.can_rollback));
    }
}
