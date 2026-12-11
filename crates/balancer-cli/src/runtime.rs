use rusty_runtime::{DesiredResource, ObservedResource, ResourceHandler};
use std::{future::Future, pin::Pin};

/// Explicitly denies host-resource work until a resource-specific, audited
/// observer and idempotent mutation handler is registered.
pub struct ReadOnlyResourceHandler;

impl ResourceHandler for ReadOnlyResourceHandler {
    fn observe<'a>(
        &'a self,
        desired: &'a DesiredResource,
    ) -> Pin<Box<dyn Future<Output = Result<Option<ObservedResource>, String>> + Send + 'a>> {
        let error = format!(
            "no read-only observer is registered for resource kind {:?}",
            desired.kind
        );
        Box::pin(async move { Err(error) })
    }

    fn apply<'a>(
        &'a self,
        desired: &'a DesiredResource,
    ) -> Pin<Box<dyn Future<Output = Result<ObservedResource, String>> + Send + 'a>> {
        let error = format!(
            "host mutation is disabled: no audited resource handler is registered for {:?}",
            desired.kind
        );
        Box::pin(async move { Err(error) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusty_runtime::{ResourceId, ResourceKind};

    #[tokio::test]
    async fn refuses_resource_observation_and_mutation_without_registered_handlers() {
        let handler = ReadOnlyResourceHandler;
        let desired = DesiredResource {
            id: ResourceId("service:web".into()),
            kind: ResourceKind::Service,
            revision: 1,
            spec: serde_json::json!({"command":"web"}),
        };

        assert!(handler
            .observe(&desired)
            .await
            .unwrap_err()
            .contains("no read-only observer"));
        assert!(handler
            .apply(&desired)
            .await
            .unwrap_err()
            .contains("host mutation is disabled"));
    }
}
