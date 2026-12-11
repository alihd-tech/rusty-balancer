use rusty_runtime::ResourceHandlerRegistry;

/// The standalone binary deliberately ships with no host-mutating handlers.
/// Platform adapters can register reviewed, typed handlers explicitly.
pub fn registry() -> ResourceHandlerRegistry {
    ResourceHandlerRegistry::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_registry_has_no_implicit_host_mutation_handlers() {
        let registry = registry();
        assert!(registry.is_empty());
        assert_eq!(registry.len(), 0);
    }
}
