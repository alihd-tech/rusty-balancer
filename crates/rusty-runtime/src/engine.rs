use crate::model::{DesiredResource, ObservedResource, ResourceId};
use std::future::Future;
use std::pin::Pin;

pub trait ResourceHandler: Send + Sync {
    fn observe<'a>(
        &'a self,
        desired: &'a DesiredResource,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<Option<ObservedResource>, String>> + Send + 'a,
        >,
    >;

    fn apply<'a>(
        &'a self,
        desired: &'a DesiredResource,
    ) -> Pin<Box<dyn Future<Output = Result<ObservedResource, String>> + Send + 'a>>;

    fn delete<'a>(
        &'a self,
        id: &'a ResourceId,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReconcileReport {
    pub unchanged: usize,
    pub applied: usize,
    pub failed: Vec<(ResourceId, String)>,
}

pub struct ReconcileEngine<H> {
    handler: H,
}

impl<H: ResourceHandler> ReconcileEngine<H> {
    pub fn new(handler: H) -> Self {
        Self { handler }
    }

    pub async fn reconcile(&self, desired: &[DesiredResource]) -> ReconcileReport {
        let mut report = ReconcileReport::default();

        for resource in desired {
            match self.handler.observe(resource).await {
                Ok(Some(observed)) if is_converged(resource, &observed) => {
                    report.unchanged += 1;
                }
                Ok(_) => match self.handler.apply(resource).await {
                    Ok(observed) if is_converged(resource, &observed) => {
                        report.applied += 1;
                    }
                    Ok(_) => report.failed.push((
                        resource.id.clone(),
                        "resource handler returned an unhealthy or mismatched state".into(),
                    )),
                    Err(error) => report.failed.push((resource.id.clone(), error)),
                },
                Err(error) => report.failed.push((resource.id.clone(), error)),
            }
        }

        report
    }
}

fn is_converged(desired: &DesiredResource, observed: &ObservedResource) -> bool {
    observed.id == desired.id
        && observed.kind == desired.kind
        && observed.healthy
        && observed.fingerprint == fingerprint(&desired.spec)
}

pub fn fingerprint(value: &serde_json::Value) -> String {
    use sha2::{Digest, Sha256};

    format!("{:x}", Sha256::digest(serde_json::to_vec(value).unwrap_or_default()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ResourceKind;

    struct Fake;

    impl ResourceHandler for Fake {
        fn observe<'a>(
            &'a self,
            _: &'a DesiredResource,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<Option<ObservedResource>, String>> + Send + 'a,
            >,
        > {
            Box::pin(async { Ok(None) })
        }

        fn apply<'a>(
            &'a self,
            desired: &'a DesiredResource,
        ) -> Pin<Box<dyn Future<Output = Result<ObservedResource, String>> + Send + 'a>> {
            Box::pin(async move {
                Ok(ObservedResource {
                    id: desired.id.clone(),
                    kind: desired.kind.clone(),
                    fingerprint: fingerprint(&desired.spec),
                    healthy: true,
                    attributes: Default::default(),
                })
            })
        }

        fn delete<'a>(
            &'a self,
            _: &'a ResourceId,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn applies_missing_resource() {
        let desired = DesiredResource {
            id: ResourceId("network:edge".into()),
            kind: ResourceKind::Network,
            revision: 1,
            spec: serde_json::json!({"cidr": "10.0.0.0/24"}),
        };
        let report = ReconcileEngine::new(Fake).reconcile(&[desired]).await;

        assert_eq!(report.applied, 1);
        assert!(report.failed.is_empty());
    }
}
