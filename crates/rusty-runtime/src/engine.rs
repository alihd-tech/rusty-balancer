use crate::{
    handler::{
        AuthorizationError, AuthorizationGrant, AuthorizationRequest, ExecutionAuthorizer,
        ExecutionPlan, ExecutionPrincipal, OperationContext, ResourceHandlerCapabilities,
        ResourceHandlerRegistry,
    },
    host::{HostExecutionContext, HostInspector, TargetIdentity, TargetValidationState},
    model::{DesiredResource, ObservedResource, ResourceId, RuntimeSnapshot},
    store::{StateStore, StoreError},
    transaction::{OperationAction, OperationAuthorization, OperationPhase, RuntimeOperation},
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashSet},
    sync::Arc,
};

pub struct ReconcileEngine<S> {
    handlers: ResourceHandlerRegistry,
    authorizer: Arc<dyn ExecutionAuthorizer>,
    store: S,
    host_inspector: Option<Arc<dyn HostInspector>>,
    reconcile_lock: tokio::sync::Mutex<()>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReconcileReport {
    pub unchanged: usize,
    pub applied: usize,
    pub failed: Vec<(ResourceId, String)>,
}

struct RollbackRequest<'a> {
    handler: &'a dyn crate::handler::ErasedResourceHandler,
    resource: &'a DesiredResource,
    capabilities: &'a ResourceHandlerCapabilities,
    principal: &'a ExecutionPrincipal,
    operation: &'a mut RuntimeOperation,
    before: Option<ObservedResource>,
    required_host_capabilities: Vec<String>,
    cause: String,
}

#[derive(Clone, Copy)]
struct AuthorizationScope<'a> {
    target: Option<&'a TargetIdentity>,
    host_context: Option<&'a HostExecutionContext>,
}

impl<'a> AuthorizationScope<'a> {
    fn new(
        target: Option<&'a TargetIdentity>,
        host_context: Option<&'a HostExecutionContext>,
    ) -> Self {
        Self {
            target,
            host_context,
        }
    }
}

impl<S: StateStore> ReconcileEngine<S> {
    pub fn new<A>(handlers: ResourceHandlerRegistry, authorizer: A, store: S) -> Self
    where
        A: ExecutionAuthorizer + 'static,
    {
        Self {
            handlers,
            authorizer: Arc::new(authorizer),
            store,
            host_inspector: None,
            reconcile_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Construct an engine with an adapter capable of capturing and
    /// revalidating concrete host targets. Without one, mutating operations
    /// fail closed.
    pub fn with_host_inspector<A>(
        handlers: ResourceHandlerRegistry,
        authorizer: A,
        store: S,
        inspector: Arc<dyn HostInspector>,
    ) -> Self
    where
        A: ExecutionAuthorizer + 'static,
    {
        Self {
            handlers,
            authorizer: Arc::new(authorizer),
            store,
            host_inspector: Some(inspector),
            reconcile_lock: tokio::sync::Mutex::new(()),
        }
    }

    pub fn handler_capabilities(&self) -> Vec<ResourceHandlerCapabilities> {
        self.handlers.capabilities()
    }

    pub async fn reconcile(
        &self,
        desired: &[DesiredResource],
    ) -> Result<ReconcileReport, StoreError> {
        self.reconcile_as(desired, ExecutionPrincipal::system())
            .await
    }

    pub async fn reconcile_as(
        &self,
        desired: &[DesiredResource],
        principal: ExecutionPrincipal,
    ) -> Result<ReconcileReport, StoreError> {
        let _guard = self.reconcile_lock.lock().await;
        let snapshot = self.store.load().await?;
        self.reconcile_locked(snapshot, desired, principal, false)
            .await
    }

    /// Re-observe persisted desired state. An interrupted apply is resumed with
    /// the same operation identity; a terminal failure is surfaced for an
    /// explicit operator retry rather than being retried on every process boot.
    pub async fn recover(&self) -> Result<ReconcileReport, StoreError> {
        let _guard = self.reconcile_lock.lock().await;
        let snapshot = self.store.load().await?;
        let desired = snapshot.desired.values().cloned().collect::<Vec<_>>();
        self.reconcile_locked(snapshot, &desired, ExecutionPrincipal::system(), true)
            .await
    }

    async fn reconcile_locked(
        &self,
        mut snapshot: RuntimeSnapshot,
        desired: &[DesiredResource],
        principal: ExecutionPrincipal,
        recovering: bool,
    ) -> Result<ReconcileReport, StoreError> {
        let mut persisted = snapshot.clone();
        let host_context = self.inspect_host_context().await;
        let mut report = ReconcileReport::default();
        let mut seen = HashSet::new();

        for resource in desired {
            if !seen.insert(resource.id.clone()) {
                report.failed.push((
                    resource.id.clone(),
                    "duplicate resource ID in reconciliation batch".into(),
                ));
                continue;
            }

            if let Err(error) = resource.validate() {
                report.failed.push((resource.id.clone(), error.to_string()));
                continue;
            }

            if let Some(current) = snapshot.desired.get(&resource.id) {
                if resource.revision < current.revision {
                    report.failed.push((
                        resource.id.clone(),
                        format!(
                            "stale desired revision: incoming {}, current {}",
                            resource.revision, current.revision
                        ),
                    ));
                    continue;
                }

                if resource.revision == current.revision
                    && (resource.kind != current.kind || resource.spec != current.spec)
                {
                    report.failed.push((
                        resource.id.clone(),
                        format!(
                            "desired revision {} conflicts with the already stored resource",
                            resource.revision
                        ),
                    ));
                    continue;
                }
            }

            let operation_id = operation_id(resource);
            let previous_operation = snapshot.operations.get(&operation_id).cloned();
            snapshot
                .desired
                .insert(resource.id.clone(), resource.clone());

            let Some(handler) = self.handlers.resolve(resource.kind) else {
                let detail = format!("no handler is registered for {} resources", resource.kind);
                let operation = failed_operation(resource, &operation_id, None, detail.clone());
                snapshot.operations.record(operation);
                report.failed.push((resource.id.clone(), detail));
                continue;
            };
            let capabilities = handler.capabilities();
            if !capabilities.can_observe {
                let detail = "registered resource handler does not support observation".to_owned();
                snapshot.operations.record(failed_operation(
                    resource,
                    &operation_id,
                    None,
                    detail.clone(),
                ));
                report.failed.push((resource.id.clone(), detail));
                continue;
            }

            let pending = previous_operation
                .as_ref()
                .filter(|operation| !operation.phase.is_terminal())
                .cloned();

            if pending
                .as_ref()
                .is_some_and(|operation| operation.plan.is_none())
            {
                let mut operation = pending.clone().expect("pending operation was checked");
                operation.phase = OperationPhase::Failed;
                operation.detail = Some(
                    "interrupted operation has no persisted target-scoped execution plan; explicit reconciliation is required"
                        .into(),
                );
                snapshot.operations.record(operation);
                report.failed.push((
                    resource.id.clone(),
                    "interrupted operation has no persisted target-scoped execution plan; explicit reconciliation is required"
                        .into(),
                ));
                continue;
            }

            let pending_target = pending
                .as_ref()
                .and_then(|operation| operation.plan.as_ref())
                .map(|plan| (plan.target.clone(), plan.host_context.clone()));
            if pending_target
                .as_ref()
                .is_some_and(|(target, context)| target.is_none() || context.is_none())
            {
                let mut operation = pending.clone().expect("pending operation was checked");
                let detail = "persisted operation has no target-scoped identity or host context; explicit reconciliation is required".to_owned();
                operation.phase = OperationPhase::Failed;
                operation.detail = Some(detail.clone());
                snapshot.operations.record(operation);
                report.failed.push((resource.id.clone(), detail));
                continue;
            }

            let (observe_target, observe_host_context) = match pending_target {
                Some((Some(target), Some(context))) => (Some(target), Some(context)),
                _ => (None, host_context.clone()),
            };
            if let (Some(target), Some(expected_host)) =
                (observe_target.as_ref(), observe_host_context.as_ref())
            {
                if let Err(detail) = self.revalidate_target(target, expected_host).await {
                    let detail = format!(
                        "persisted target revalidation denied before observation: {detail}"
                    );
                    let mut operation = pending
                        .clone()
                        .expect("target belongs to a pending operation");
                    operation.phase = OperationPhase::Failed;
                    operation.detail = Some(detail.clone());
                    snapshot.operations.record(operation);
                    report.failed.push((resource.id.clone(), detail));
                    continue;
                }
            }

            let observe_context = operation_context(
                &operation_id,
                resource,
                &principal,
                OperationAction::Observe,
                observe_target.clone(),
                observe_host_context.clone(),
            );
            let observe_grant = match self.authorize(
                &principal,
                resource,
                OperationAction::Observe,
                &capabilities.required_host_capabilities,
                &capabilities.supported_platforms,
                AuthorizationScope::new(observe_target.as_ref(), observe_host_context.as_ref()),
            ) {
                Ok(grant) => grant,
                Err(error) => {
                    let detail = format!("observation authorization denied: {error}");
                    snapshot.operations.record(failed_operation(
                        resource,
                        &operation_id,
                        None,
                        detail.clone(),
                    ));
                    report.failed.push((resource.id.clone(), detail));
                    continue;
                }
            };

            if let (Some(target), Some(expected_host)) =
                (observe_target.as_ref(), observe_host_context.as_ref())
            {
                if let Err(detail) = self.revalidate_target(target, expected_host).await {
                    let detail = format!(
                        "target revalidation denied immediately before observation: {detail}"
                    );
                    if let Some(mut operation) = pending.clone() {
                        operation.phase = OperationPhase::Failed;
                        operation.detail = Some(detail.clone());
                        snapshot.operations.record(operation);
                    } else {
                        snapshot.operations.record(failed_operation(
                            resource,
                            &operation_id,
                            None,
                            detail.clone(),
                        ));
                    }
                    report.failed.push((resource.id.clone(), detail));
                    continue;
                }
            }

            let observed = match handler.observe(resource, &observe_context).await {
                Ok(observed) => observed,
                Err(error) => {
                    let detail = format!("observe failed: {error}");
                    let before = previous_operation
                        .as_ref()
                        .and_then(|operation| operation.before.clone());
                    snapshot.operations.record(failed_operation(
                        resource,
                        &operation_id,
                        before,
                        detail.clone(),
                    ));
                    report.failed.push((resource.id.clone(), detail));
                    continue;
                }
            };

            if let Some(observed) = &observed {
                if observed.id != resource.id || observed.kind != resource.kind {
                    let detail = format!(
                        "handler observed unexpected resource identity: expected {} {}, got {} {}",
                        resource.kind, resource.id.0, observed.kind, observed.id.0
                    );
                    snapshot.operations.record(failed_operation(
                        resource,
                        &operation_id,
                        previous_operation
                            .as_ref()
                            .and_then(|operation| operation.before.clone()),
                        detail.clone(),
                    ));
                    report.failed.push((resource.id.clone(), detail));
                    continue;
                }
            }

            if let Some(actual) = observed.as_ref() {
                snapshot
                    .observed
                    .insert(resource.id.clone(), actual.clone());
            } else {
                snapshot.observed.remove(&resource.id);
            }

            if let Some(mut operation) = pending.clone() {
                if operation.phase == OperationPhase::RollingBack {
                    let before = operation.before.clone();
                    if matches_before(before.as_ref(), observed.as_ref()) {
                        operation.phase = OperationPhase::RolledBack;
                        operation.after = observed.clone();
                        operation.detail =
                            Some("interrupted rollback was already restored and verified".into());
                        operation.authorizations.push(authorization_record(
                            observe_grant,
                            OperationAction::Observe,
                            observe_target.as_ref(),
                            observe_host_context.as_ref(),
                        ));
                        snapshot.operations.record(operation);
                        report.failed.push((
                            resource.id.clone(),
                            "previous operation was rolled back; explicit reconciliation is required"
                                .into(),
                        ));
                    } else {
                        self.rollback_operation(
                            RollbackRequest {
                                handler,
                                resource,
                                capabilities: &capabilities,
                                principal: &principal,
                                operation: &mut operation,
                                before,
                                required_host_capabilities: capabilities
                                    .required_host_capabilities
                                    .clone(),
                                cause: "resuming an interrupted rollback".into(),
                            },
                            &mut report,
                            &mut snapshot,
                            &mut persisted,
                        )
                        .await?;
                    }
                    continue;
                }
            }

            if observed
                .as_ref()
                .is_some_and(|actual| is_converged(resource, actual))
            {
                if let Some(mut operation) = previous_operation.clone() {
                    operation.phase = OperationPhase::Committed;
                    operation.after = observed.clone();
                    operation.detail = None;
                    operation.authorizations.push(authorization_record(
                        observe_grant,
                        OperationAction::Observe,
                        observe_target.as_ref(),
                        observe_host_context.as_ref(),
                    ));
                    snapshot.operations.record(operation);
                }
                report.unchanged += 1;
                continue;
            }

            if recovering
                && previous_operation.as_ref().is_some_and(|operation| {
                    matches!(
                        operation.phase,
                        OperationPhase::Failed | OperationPhase::RolledBack
                    )
                })
            {
                let detail = "previous execution ended in a terminal failure or rollback; explicit reconciliation is required".to_owned();
                report.failed.push((resource.id.clone(), detail));
                continue;
            }

            if !capabilities.can_apply {
                let detail = format!(
                    "handler for {} is observation-only; apply is not supported",
                    resource.kind
                );
                let mut operation =
                    failed_operation(resource, &operation_id, observed.clone(), detail.clone());
                operation.authorizations.push(authorization_record(
                    observe_grant,
                    OperationAction::Observe,
                    observe_target.as_ref(),
                    observe_host_context.as_ref(),
                ));
                snapshot.operations.record(operation);
                report.failed.push((resource.id.clone(), detail));
                continue;
            }

            let planned = match pending
                .as_ref()
                .and_then(|operation| operation.plan.as_ref())
            {
                Some(record) => match (record.target.clone(), record.host_context.clone()) {
                    (Some(target), Some(host_context)) => Ok((
                        ExecutionPlan {
                            summary: record.summary.clone(),
                            reversible: record.reversible,
                            required_host_capabilities: record.required_host_capabilities.clone(),
                            target,
                        },
                        host_context,
                    )),
                    _ => Err(
                        "persisted operation has no target-scoped identity or host context; explicit reconciliation is required"
                            .to_owned(),
                    ),
                },
                None => match handler.plan(resource, observed.as_ref()) {
                    Ok(plan) => match host_context.clone() {
                        Some(host_context) => Ok((plan, host_context)),
                        None => Err(
                            "host execution context is unavailable; mutating operation is denied"
                                .to_owned(),
                        ),
                    },
                    Err(error) => Err(format!("execution planning failed: {error}")),
                },
            };
            let (plan, operation_host_context) = match planned {
                Ok(value) => value,
                Err(detail) => {
                    let mut operation =
                        failed_operation(resource, &operation_id, observed.clone(), detail.clone());
                    operation.authorizations.push(authorization_record(
                        observe_grant,
                        OperationAction::Observe,
                        observe_target.as_ref(),
                        observe_host_context.as_ref(),
                    ));
                    snapshot.operations.record(operation);
                    report.failed.push((resource.id.clone(), detail));
                    continue;
                }
            };
            if let Err(error) = plan.validate() {
                let detail = format!("invalid execution plan: {error}");
                snapshot.operations.record(failed_operation(
                    resource,
                    &operation_id,
                    observed.clone(),
                    detail.clone(),
                ));
                report.failed.push((resource.id.clone(), detail));
                continue;
            }
            if plan.target.resource_kind != resource.kind || plan.target.resource_id != resource.id
            {
                let detail =
                    "execution plan target does not match the desired resource identity".to_owned();
                snapshot.operations.record(failed_operation(
                    resource,
                    &operation_id,
                    observed.clone(),
                    detail.clone(),
                ));
                report.failed.push((resource.id.clone(), detail));
                continue;
            }
            if !operation_host_context.is_complete() || operation_host_context.validate().is_err() {
                let detail =
                    "execution plan is not bound to a complete, valid host execution context"
                        .to_owned();
                snapshot.operations.record(failed_operation(
                    resource,
                    &operation_id,
                    observed.clone(),
                    detail.clone(),
                ));
                report.failed.push((resource.id.clone(), detail));
                continue;
            }
            if let Err(detail) = self
                .revalidate_target(&plan.target, &operation_host_context)
                .await
            {
                let detail = format!("target revalidation denied before authorization: {detail}");
                snapshot.operations.record(failed_operation(
                    resource,
                    &operation_id,
                    observed.clone(),
                    detail.clone(),
                ));
                report.failed.push((resource.id.clone(), detail));
                continue;
            }
            if plan.reversible && !capabilities.can_rollback {
                let detail =
                    "handler produced a reversible plan but did not declare rollback support"
                        .to_owned();
                snapshot.operations.record(failed_operation(
                    resource,
                    &operation_id,
                    observed.clone(),
                    detail.clone(),
                ));
                report.failed.push((resource.id.clone(), detail));
                continue;
            }

            let required_capabilities = merge_capabilities(
                &capabilities.required_host_capabilities,
                &plan.required_host_capabilities,
            );
            let apply_grant = match self.authorize(
                &principal,
                resource,
                OperationAction::Apply,
                &required_capabilities,
                &capabilities.supported_platforms,
                AuthorizationScope::new(Some(&plan.target), Some(&operation_host_context)),
            ) {
                Ok(grant) => grant,
                Err(error) => {
                    let detail = format!("apply authorization denied: {error}");
                    let mut operation =
                        failed_operation(resource, &operation_id, observed.clone(), detail.clone());
                    operation.authorizations.push(authorization_record(
                        observe_grant,
                        OperationAction::Observe,
                        observe_target.as_ref(),
                        observe_host_context.as_ref(),
                    ));
                    snapshot.operations.record(operation);
                    report.failed.push((resource.id.clone(), detail));
                    continue;
                }
            };

            let mut operation = match previous_operation {
                Some(previous) if !previous.phase.is_terminal() && previous.plan.is_some() => {
                    previous
                }
                _ => RuntimeOperation::for_resource(
                    operation_id.clone(),
                    operation_id.clone(),
                    resource.id.clone(),
                    resource.kind,
                    resource.revision,
                    observed.clone(),
                ),
            };
            if operation.phase == OperationPhase::Planned {
                operation.rollback_allowed = plan.reversible;
            }
            if operation.plan.is_none() {
                operation.plan = Some(crate::transaction::OperationPlanRecord {
                    summary: plan.summary.clone(),
                    reversible: plan.reversible,
                    required_host_capabilities: plan.required_host_capabilities.clone(),
                    target: Some(plan.target.clone()),
                    host_context: Some(operation_host_context.clone()),
                });
            }
            operation.phase = OperationPhase::Authorized;
            operation.detail = Some(plan.summary.clone());
            operation.authorizations.push(authorization_record(
                observe_grant,
                OperationAction::Observe,
                observe_target.as_ref(),
                observe_host_context.as_ref(),
            ));
            operation.authorizations.push(authorization_record(
                apply_grant,
                OperationAction::Apply,
                Some(&plan.target),
                Some(&operation_host_context),
            ));
            operation.phase = OperationPhase::Applying;
            snapshot.operations.record(operation.clone());
            self.persist_if_changed(&mut snapshot, &mut persisted)
                .await?;

            if let Err(detail) = self
                .revalidate_target(&plan.target, &operation_host_context)
                .await
            {
                let detail =
                    format!("target revalidation denied immediately before apply: {detail}");
                operation.phase = OperationPhase::Failed;
                operation.detail = Some(detail.clone());
                snapshot.operations.record(operation);
                report.failed.push((resource.id.clone(), detail));
                self.persist_if_changed(&mut snapshot, &mut persisted)
                    .await?;
                continue;
            }

            let apply_context = operation_context(
                &operation_id,
                resource,
                &principal,
                OperationAction::Apply,
                Some(plan.target.clone()),
                Some(operation_host_context.clone()),
            );
            let apply_result = handler
                .apply(resource, &plan, operation.before.as_ref(), &apply_context)
                .await;

            if let Err(error) = apply_result {
                let detail = format!("apply failed: {error}");
                let before_for_rollback = operation.before.clone();
                self.rollback_operation(
                    RollbackRequest {
                        handler,
                        resource,
                        capabilities: &capabilities,
                        principal: &principal,
                        operation: &mut operation,
                        before: before_for_rollback,
                        required_host_capabilities: required_capabilities,
                        cause: detail,
                    },
                    &mut report,
                    &mut snapshot,
                    &mut persisted,
                )
                .await?;
                continue;
            }

            operation.phase = OperationPhase::Verifying;
            snapshot.operations.record(operation.clone());
            self.persist_if_changed(&mut snapshot, &mut persisted)
                .await?;

            let verify_context = operation_context(
                &operation_id,
                resource,
                &principal,
                OperationAction::Observe,
                Some(plan.target.clone()),
                Some(operation_host_context.clone()),
            );
            if let Err(detail) = self
                .revalidate_target(&plan.target, &operation_host_context)
                .await
            {
                let cause = format!("post-apply target revalidation failed: {detail}");
                let before_for_rollback = operation.before.clone();
                self.rollback_operation(
                    RollbackRequest {
                        handler,
                        resource,
                        capabilities: &capabilities,
                        principal: &principal,
                        operation: &mut operation,
                        before: before_for_rollback,
                        required_host_capabilities: required_capabilities,
                        cause,
                    },
                    &mut report,
                    &mut snapshot,
                    &mut persisted,
                )
                .await?;
                continue;
            }
            let verify_grant = match self.authorize(
                &principal,
                resource,
                OperationAction::Observe,
                &required_capabilities,
                &capabilities.supported_platforms,
                AuthorizationScope::new(Some(&plan.target), Some(&operation_host_context)),
            ) {
                Ok(grant) => grant,
                Err(error) => {
                    let detail = format!("post-apply verification authorization denied: {error}");
                    let before_for_rollback = operation.before.clone();

                    self.rollback_operation(
                        RollbackRequest {
                            handler,
                            resource,
                            capabilities: &capabilities,
                            principal: &principal,
                            operation: &mut operation,
                            before: before_for_rollback,
                            required_host_capabilities: required_capabilities,
                            cause: detail,
                        },
                        &mut report,
                        &mut snapshot,
                        &mut persisted,
                    )
                    .await?;
                    continue;
                }
            };
            operation.authorizations.push(authorization_record(
                verify_grant,
                OperationAction::Observe,
                Some(&plan.target),
                Some(&operation_host_context),
            ));
            if let Err(detail) = self
                .revalidate_target(&plan.target, &operation_host_context)
                .await
            {
                let cause =
                    format!("target revalidation denied immediately before verification: {detail}");
                let before_for_rollback = operation.before.clone();
                self.rollback_operation(
                    RollbackRequest {
                        handler,
                        resource,
                        capabilities: &capabilities,
                        principal: &principal,
                        operation: &mut operation,
                        before: before_for_rollback,
                        required_host_capabilities: required_capabilities,
                        cause,
                    },
                    &mut report,
                    &mut snapshot,
                    &mut persisted,
                )
                .await?;
                continue;
            }

            let verified = handler.observe(resource, &verify_context).await;
            match verified {
                Ok(Some(actual))
                    if actual.id == resource.id
                        && actual.kind == resource.kind
                        && is_converged(resource, &actual) =>
                {
                    operation.phase = OperationPhase::Committed;
                    operation.after = Some(actual.clone());
                    operation.detail = None;
                    snapshot.observed.insert(resource.id.clone(), actual);
                    snapshot.operations.record(operation);
                    report.applied += 1;
                }
                Ok(actual) => {
                    let detail = match actual {
                        Some(actual) => format!(
                            "post-apply verification mismatch: observed {} {}, healthy={}, fingerprint={}",
                            actual.kind, actual.id.0, actual.healthy, actual.fingerprint
                        ),
                        None => "post-apply verification failed: resource is still absent".into(),
                    };
                    let before_for_rollback = operation.before.clone();

                    self.rollback_operation(
                        RollbackRequest {
                            handler,
                            resource,
                            capabilities: &capabilities,
                            principal: &principal,
                            operation: &mut operation,
                            before: before_for_rollback,
                            required_host_capabilities: required_capabilities,
                            cause: detail,
                        },
                        &mut report,
                        &mut snapshot,
                        &mut persisted,
                    )
                    .await?;
                }
                Err(error) => {
                    let detail = format!("post-apply observation failed: {error}");
                    let before_for_rollback = operation.before.clone();

                    self.rollback_operation(
                        RollbackRequest {
                            handler,
                            resource,
                            capabilities: &capabilities,
                            principal: &principal,
                            operation: &mut operation,
                            before: before_for_rollback,
                            required_host_capabilities: required_capabilities,
                            cause: detail,
                        },
                        &mut report,
                        &mut snapshot,
                        &mut persisted,
                    )
                    .await?;
                }
            }
        }

        self.persist_if_changed(&mut snapshot, &mut persisted)
            .await?;
        Ok(report)
    }

    async fn inspect_host_context(&self) -> Option<HostExecutionContext> {
        let inspector = Arc::clone(self.host_inspector.as_ref()?);
        tokio::task::spawn_blocking(move || inspector.inspect_execution_context())
            .await
            .ok()
            .and_then(Result::ok)
    }

    async fn revalidate_target(
        &self,
        target: &TargetIdentity,
        expected_host: &HostExecutionContext,
    ) -> Result<(), String> {
        target.validate()?;
        expected_host.validate()?;
        if !expected_host.is_complete() {
            return Err("captured host execution context is incomplete".into());
        }
        let inspector = self
            .host_inspector
            .as_ref()
            .cloned()
            .ok_or_else(|| "no host target revalidator is configured".to_owned())?;
        let target_fingerprint = target.fingerprint.clone();
        let host_fingerprint = expected_host.fingerprint();
        let target = target.clone();
        let expected_host = expected_host.clone();
        let validation = tokio::task::spawn_blocking(move || {
            inspector.revalidate_target(&target, &expected_host)
        })
        .await
        .map_err(|error| format!("host target revalidation task failed: {error}"))?;
        if validation.state != TargetValidationState::Verified
            || validation.target_fingerprint != target_fingerprint
            || validation.host_fingerprint != host_fingerprint
        {
            return Err(format!("{:?}: {}", validation.state, validation.detail));
        }
        Ok(())
    }

    fn authorize(
        &self,
        principal: &ExecutionPrincipal,
        resource: &DesiredResource,
        action: OperationAction,
        required_host_capabilities: &[String],
        supported_platforms: &[String],
        scope: AuthorizationScope<'_>,
    ) -> Result<AuthorizationGrant, AuthorizationError> {
        self.authorizer.authorize(&AuthorizationRequest {
            principal: principal.clone(),
            action,
            resource_id: resource.id.clone(),
            kind: resource.kind,
            revision: resource.revision,
            required_host_capabilities: required_host_capabilities.to_vec(),
            supported_platforms: supported_platforms.to_vec(),
            host_context: scope.host_context.cloned(),
            target: scope.target.cloned(),
        })
    }

    async fn rollback_operation(
        &self,
        request: RollbackRequest<'_>,
        report: &mut ReconcileReport,
        snapshot: &mut RuntimeSnapshot,
        persisted: &mut RuntimeSnapshot,
    ) -> Result<(), StoreError> {
        let RollbackRequest {
            handler,
            resource,
            capabilities,
            principal,
            operation,
            before,
            required_host_capabilities,
            cause,
        } = request;
        let target_and_context = operation
            .plan
            .as_ref()
            .and_then(|plan| Some((plan.target.as_ref()?, plan.host_context.as_ref()?)));
        let (target, operation_host_context) = match target_and_context {
            Some((target, host_context)) => (target.clone(), host_context.clone()),
            None => {
                let detail = format!(
                    "{cause}; rollback denied because persisted target identity or host context is missing"
                );
                operation.phase = OperationPhase::Failed;
                operation.detail = Some(detail.clone());
                snapshot.operations.record(operation.clone());
                report.failed.push((resource.id.clone(), detail));
                return Ok(());
            }
        };
        if let Err(detail) = self
            .revalidate_target(&target, &operation_host_context)
            .await
        {
            let detail = format!("{cause}; rollback target revalidation denied: {detail}");
            operation.phase = OperationPhase::Failed;
            operation.detail = Some(detail.clone());
            snapshot.operations.record(operation.clone());
            report.failed.push((resource.id.clone(), detail));
            return Ok(());
        }
        if !operation.rollback_allowed || !capabilities.can_rollback {
            snapshot.observed.remove(&resource.id);
            let detail = format!("{cause}; handler or execution plan does not support rollback");
            operation.phase = OperationPhase::Failed;
            operation.detail = Some(detail.clone());
            snapshot.operations.record(operation.clone());
            report.failed.push((resource.id.clone(), detail));
            return Ok(());
        }

        let rollback_grant = match self.authorize(
            principal,
            resource,
            OperationAction::Rollback,
            &required_host_capabilities,
            &capabilities.supported_platforms,
            AuthorizationScope::new(Some(&target), Some(&operation_host_context)),
        ) {
            Ok(grant) => grant,
            Err(error) => {
                snapshot.observed.remove(&resource.id);
                let detail = format!("{cause}; rollback authorization denied: {error}");
                operation.phase = OperationPhase::Failed;
                operation.detail = Some(detail.clone());
                snapshot.operations.record(operation.clone());
                report.failed.push((resource.id.clone(), detail));
                return Ok(());
            }
        };

        snapshot.observed.remove(&resource.id);
        snapshot.observed.remove(&resource.id);
        operation.phase = OperationPhase::RollingBack;
        operation.detail = Some(cause.clone());
        operation.authorizations.push(authorization_record(
            rollback_grant,
            OperationAction::Rollback,
            Some(&target),
            Some(&operation_host_context),
        ));
        snapshot.operations.record(operation.clone());
        self.persist_if_changed(snapshot, persisted).await?;

        if let Err(detail) = self
            .revalidate_target(&target, &operation_host_context)
            .await
        {
            let detail = format!(
                "{cause}; target revalidation denied immediately before rollback: {detail}"
            );
            operation.phase = OperationPhase::Failed;
            operation.detail = Some(detail.clone());
            snapshot.operations.record(operation.clone());
            report.failed.push((resource.id.clone(), detail));
            self.persist_if_changed(snapshot, persisted).await?;
            return Ok(());
        }

        let rollback_context = operation_context(
            &operation.id,
            resource,
            principal,
            OperationAction::Rollback,
            Some(target.clone()),
            Some(operation_host_context.clone()),
        );
        if let Err(error) = handler
            .rollback(resource, before.as_ref(), &rollback_context)
            .await
        {
            snapshot.observed.remove(&resource.id);
            let detail = format!("{cause}; rollback failed: {error}");
            operation.phase = OperationPhase::Failed;
            operation.detail = Some(detail.clone());
            snapshot.operations.record(operation.clone());
            report.failed.push((resource.id.clone(), detail));
            return Ok(());
        }

        let observe_context = operation_context(
            &operation.id,
            resource,
            principal,
            OperationAction::Observe,
            Some(target.clone()),
            Some(operation_host_context.clone()),
        );
        if let Err(detail) = self
            .revalidate_target(&target, &operation_host_context)
            .await
        {
            let detail = format!("{cause}; rollback target changed before verification: {detail}");
            operation.phase = OperationPhase::Failed;
            operation.detail = Some(detail.clone());
            snapshot.operations.record(operation.clone());
            report.failed.push((resource.id.clone(), detail));
            return Ok(());
        }
        let verify_grant = match self.authorize(
            principal,
            resource,
            OperationAction::Observe,
            &required_host_capabilities,
            &capabilities.supported_platforms,
            AuthorizationScope::new(Some(&target), Some(&operation_host_context)),
        ) {
            Ok(grant) => grant,
            Err(error) => {
                snapshot.observed.remove(&resource.id);
                let detail = format!(
                    "{cause}; rollback completed but verification authorization failed: {error}"
                );
                operation.phase = OperationPhase::Failed;
                operation.detail = Some(detail.clone());
                snapshot.operations.record(operation.clone());
                report.failed.push((resource.id.clone(), detail));
                return Ok(());
            }
        };
        operation.authorizations.push(authorization_record(
            verify_grant,
            OperationAction::Observe,
            Some(&target),
            Some(&operation_host_context),
        ));
        if let Err(detail) = self
            .revalidate_target(&target, &operation_host_context)
            .await
        {
            let detail = format!(
                "{cause}; target revalidation denied immediately before rollback verification: {detail}"
            );
            operation.phase = OperationPhase::Failed;
            operation.detail = Some(detail.clone());
            snapshot.operations.record(operation.clone());
            report.failed.push((resource.id.clone(), detail));
            self.persist_if_changed(snapshot, persisted).await?;
            return Ok(());
        }

        let restored = handler.observe(resource, &observe_context).await;
        match restored {
            Ok(actual) if matches_before(before.as_ref(), actual.as_ref()) => {
                if let Some(actual) = actual {
                    snapshot
                        .observed
                        .insert(resource.id.clone(), actual.clone());
                    operation.after = Some(actual);
                } else {
                    snapshot.observed.remove(&resource.id);
                    operation.after = None;
                }
                operation.phase = OperationPhase::RolledBack;
                operation.detail = Some(format!("{cause}; previous state restored and verified"));
                report.failed.push((
                    resource.id.clone(),
                    format!("{cause}; previous state restored and verified"),
                ));
            }
            Ok(actual) => {
                if let Some(value) = actual.as_ref() {
                    if value.id == resource.id && value.kind == resource.kind {
                        snapshot.observed.insert(resource.id.clone(), value.clone());
                    } else {
                        snapshot.observed.remove(&resource.id);
                    }
                } else {
                    snapshot.observed.remove(&resource.id);
                }
                let detail = format!(
                    "{cause}; rollback verification failed{}",
                    actual.map_or_else(String::new, |value| {
                        format!(
                            ": observed {} {}, healthy={}, fingerprint={}",
                            value.kind, value.id.0, value.healthy, value.fingerprint
                        )
                    })
                );
                operation.phase = OperationPhase::Failed;
                operation.detail = Some(detail.clone());
                report.failed.push((resource.id.clone(), detail));
            }
            Err(error) => {
                snapshot.observed.remove(&resource.id);
                let detail = format!("{cause}; rollback verification observation failed: {error}");
                operation.phase = OperationPhase::Failed;
                operation.detail = Some(detail.clone());
                report.failed.push((resource.id.clone(), detail));
            }
        }
        snapshot.operations.record(operation.clone());
        Ok(())
    }

    async fn persist_if_changed(
        &self,
        snapshot: &mut RuntimeSnapshot,
        persisted: &mut RuntimeSnapshot,
    ) -> Result<(), StoreError> {
        if snapshot != persisted {
            snapshot.generation = persisted
                .generation
                .checked_add(1)
                .ok_or(StoreError::GenerationExhausted)?;
            self.store.save(snapshot).await?;
            *persisted = snapshot.clone();
        }
        Ok(())
    }
}

fn failed_operation(
    resource: &DesiredResource,
    operation_id: &str,
    before: Option<ObservedResource>,
    detail: String,
) -> RuntimeOperation {
    let mut operation = RuntimeOperation::for_resource(
        operation_id.to_owned(),
        operation_id.to_owned(),
        resource.id.clone(),
        resource.kind,
        resource.revision,
        before,
    );
    operation.phase = OperationPhase::Failed;
    operation.detail = Some(detail);
    operation
}

fn authorization_record(
    grant: AuthorizationGrant,
    action: OperationAction,
    target: Option<&TargetIdentity>,
    host_context: Option<&HostExecutionContext>,
) -> OperationAuthorization {
    OperationAuthorization {
        principal_id: grant.principal_id,
        policy_id: grant.policy_id,
        action,
        granted_unix_ms: grant.granted_unix_ms,
        target_fingerprint: target.map(|value| value.fingerprint.clone()),
        host_fingerprint: host_context.map(HostExecutionContext::fingerprint),
    }
}

fn operation_context(
    operation_id: &str,
    resource: &DesiredResource,
    principal: &ExecutionPrincipal,
    action: OperationAction,
    target: Option<TargetIdentity>,
    host_context: Option<HostExecutionContext>,
) -> OperationContext {
    let action_key = match action {
        OperationAction::Observe => "observe",
        OperationAction::Apply => "apply",
        OperationAction::Rollback => "rollback",
    };
    let target_suffix = target
        .as_ref()
        .map(|value| format!(":{}", value.fingerprint))
        .unwrap_or_default();
    let host_suffix = host_context
        .as_ref()
        .map(|value| format!(":{}", value.fingerprint()))
        .unwrap_or_default();
    OperationContext {
        operation_id: operation_id.to_owned(),
        idempotency_key: format!("{operation_id}:{action_key}{target_suffix}{host_suffix}"),
        action,
        principal: principal.clone(),
        resource_id: resource.id.clone(),
        revision: resource.revision,
        host_context,
        target,
    }
}

fn operation_id(resource: &DesiredResource) -> String {
    let identity = format!(
        "{}:{}:{}:{}",
        resource.kind,
        resource.id.0,
        resource.revision,
        fingerprint(&resource.spec)
    );
    format!("op-{:x}", Sha256::digest(identity.as_bytes()))
}

fn merge_capabilities(handler: &[String], plan: &[String]) -> Vec<String> {
    handler
        .iter()
        .chain(plan.iter())
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn matches_before(before: Option<&ObservedResource>, actual: Option<&ObservedResource>) -> bool {
    match (before, actual) {
        (None, None) => true,
        (Some(expected), Some(actual)) => {
            expected.id == actual.id
                && expected.kind == actual.kind
                && expected.healthy == actual.healthy
                && expected.fingerprint == actual.fingerprint
        }
        _ => false,
    }
}

fn is_converged(desired: &DesiredResource, observed: &ObservedResource) -> bool {
    observed.id == desired.id
        && observed.kind == desired.kind
        && observed.healthy
        && observed.fingerprint == fingerprint(&desired.spec)
}

pub fn fingerprint(value: &serde_json::Value) -> String {
    format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(value).unwrap_or_default())
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        handler::{
            HandlerError, HandlerFuture, ReadOnlyAuthorizer, ResourceHandlerRegistry,
            TypedResourceHandler,
        },
        host::{
            HostExecutionContext, HostInspector, NamespaceIdentity, TargetIdentity, TargetScope,
            TargetValidation,
        },
        model::{
            NetworkSpec, ResourceKind, ResourceSpecType, RuntimeSnapshot, TypedDesiredResource,
        },
        store::StoreError,
        transaction::OperationPhase,
    };
    use std::{
        collections::BTreeMap,
        future::Future,
        pin::Pin,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        },
    };

    #[derive(Clone, Default)]
    struct MemoryStore(Arc<Mutex<RuntimeSnapshot>>);

    impl StateStore for MemoryStore {
        fn load<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<RuntimeSnapshot, StoreError>> + Send + 'a>>
        {
            Box::pin(async move { Ok(self.0.lock().unwrap().clone()) })
        }

        fn save<'a>(
            &'a self,
            snapshot: &'a RuntimeSnapshot,
        ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>> {
            Box::pin(async move {
                *self.0.lock().unwrap() = snapshot.clone();
                Ok(())
            })
        }
    }

    impl MemoryStore {
        fn snapshot(&self) -> RuntimeSnapshot {
            self.0.lock().unwrap().clone()
        }

        async fn seed(&self, snapshot: RuntimeSnapshot) {
            *self.0.lock().unwrap() = snapshot;
        }
    }

    #[derive(Clone, Default)]
    struct FakeNetworkHandler {
        observed: Arc<Mutex<Option<ObservedResource>>>,
        apply_count: Arc<AtomicUsize>,
        rollback_count: Arc<AtomicUsize>,
        fail_apply: bool,
        mismatch_after_apply: bool,
        fail_rollback: bool,
        reversible: Option<bool>,
    }

    impl TypedResourceHandler for FakeNetworkHandler {
        type Spec = NetworkSpec;

        fn capabilities(&self) -> ResourceHandlerCapabilities {
            ResourceHandlerCapabilities {
                kind: ResourceKind::Network,
                schema_version: NetworkSpec::SCHEMA_VERSION,
                can_observe: true,
                can_apply: true,
                can_rollback: true,
                supported_platforms: vec!["linux".into()],
                required_host_capabilities: vec!["host.linux.network.interfaces.read".into()],
            }
        }

        fn observe<'a>(
            &'a self,
            _desired: &'a TypedDesiredResource<Self::Spec>,
            _context: &'a OperationContext,
        ) -> HandlerFuture<'a, Option<ObservedResource>> {
            let observed = self.observed.lock().unwrap().clone();
            Box::pin(async move { Ok(observed) })
        }

        fn plan(
            &self,
            _desired: &TypedDesiredResource<Self::Spec>,
            _before: Option<&ObservedResource>,
        ) -> Result<ExecutionPlan, HandlerError> {
            Ok(ExecutionPlan {
                summary: "configure the declared network interface".into(),
                reversible: self.reversible.unwrap_or(true),
                required_host_capabilities: vec!["host.linux.capability.net_admin.effective".into()],
                target: TargetIdentity::new(
                    ResourceKind::Network,
                    _desired.id.clone(),
                    format!("netdev:{}", _desired.spec.interface),
                    TargetScope::NetworkInterface {
                        name: _desired.spec.interface.clone(),
                        ifindex: 2,
                        namespace_inode: 11,
                    },
                ),
            })
        }

        fn apply<'a>(
            &'a self,
            desired: &'a TypedDesiredResource<Self::Spec>,
            _plan: &'a ExecutionPlan,
            _before: Option<&'a ObservedResource>,
            context: &'a OperationContext,
        ) -> HandlerFuture<'a, ()> {
            let observed = Arc::clone(&self.observed);
            let apply_count = Arc::clone(&self.apply_count);
            let fail_apply = self.fail_apply;
            let mismatch_after_apply = self.mismatch_after_apply;
            Box::pin(async move {
                assert!(context.idempotency_key.contains(":apply:"));
                assert!(context.target.is_some());
                assert!(context
                    .host_context
                    .as_ref()
                    .is_some_and(HostExecutionContext::is_complete));
                apply_count.fetch_add(1, Ordering::Relaxed);
                if fail_apply {
                    return Err(HandlerError::new("injected apply failure"));
                }
                let mut state = ObservedResource {
                    id: desired.id.clone(),
                    kind: ResourceKind::Network,
                    fingerprint: fingerprint(
                        &serde_json::to_value(&desired.spec).expect("typed spec serializes"),
                    ),
                    healthy: true,
                    attributes: BTreeMap::new(),
                };
                if mismatch_after_apply {
                    state.fingerprint = "not-the-desired-fingerprint".into();
                }
                *observed.lock().unwrap() = Some(state);
                Ok(())
            })
        }

        fn rollback<'a>(
            &'a self,
            _desired: &'a TypedDesiredResource<Self::Spec>,
            before: Option<&'a ObservedResource>,
            context: &'a OperationContext,
        ) -> HandlerFuture<'a, ()> {
            let observed = Arc::clone(&self.observed);
            let rollback_count = Arc::clone(&self.rollback_count);
            let before = before.cloned();
            let fail_rollback = self.fail_rollback;
            Box::pin(async move {
                assert!(context.idempotency_key.contains(":rollback:"));
                assert!(context.target.is_some());
                rollback_count.fetch_add(1, Ordering::Relaxed);
                if fail_rollback {
                    return Err(HandlerError::new("injected rollback failure"));
                }
                *observed.lock().unwrap() = before;
                Ok(())
            })
        }
    }

    struct TestHostInspector;

    impl HostInspector for TestHostInspector {
        fn inspect(&self) -> Result<crate::host::HostIdentity, std::io::Error> {
            Ok(crate::host::HostIdentity {
                platform: "linux".into(),
                kernel_release: "test-kernel".into(),
            })
        }

        fn inspect_execution_context(&self) -> Result<HostExecutionContext, std::io::Error> {
            Ok(test_host_context())
        }

        fn revalidate_target(
            &self,
            target: &TargetIdentity,
            expected_host: &HostExecutionContext,
        ) -> TargetValidation {
            if target.validate().is_ok() && expected_host.is_complete() {
                TargetValidation::verified(target, expected_host, "test target remains stable")
            } else {
                TargetValidation::unknown(target, expected_host, "test target cannot be verified")
            }
        }
    }

    fn test_engine<A>(
        handlers: ResourceHandlerRegistry,
        authorizer: A,
        store: MemoryStore,
    ) -> ReconcileEngine<MemoryStore>
    where
        A: ExecutionAuthorizer + 'static,
    {
        ReconcileEngine::with_host_inspector(
            handlers,
            authorizer,
            store,
            Arc::new(TestHostInspector),
        )
    }

    fn test_host_context() -> HostExecutionContext {
        HostExecutionContext {
            platform: "linux".into(),
            kernel_release: "test-kernel".into(),
            boot_id: Some("01234567-89ab-cdef-0123-456789abcdef".into()),
            namespaces: vec![
                NamespaceIdentity {
                    kind: "mnt".into(),
                    inode: 10,
                },
                NamespaceIdentity {
                    kind: "net".into(),
                    inode: 11,
                },
                NamespaceIdentity {
                    kind: "pid".into(),
                    inode: 12,
                },
            ],
            cgroup_membership: Some("0::/".into()),
            observed_at_unix_ms: 1,
        }
    }

    struct FlippingTargetInspector {
        calls: Arc<AtomicUsize>,
        mismatch_on_call: usize,
    }

    impl HostInspector for FlippingTargetInspector {
        fn inspect(&self) -> Result<crate::host::HostIdentity, std::io::Error> {
            Ok(crate::host::HostIdentity {
                platform: "linux".into(),
                kernel_release: "test-kernel".into(),
            })
        }

        fn inspect_execution_context(&self) -> Result<HostExecutionContext, std::io::Error> {
            Ok(test_host_context())
        }

        fn revalidate_target(
            &self,
            target: &TargetIdentity,
            expected_host: &HostExecutionContext,
        ) -> TargetValidation {
            let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if call == self.mismatch_on_call {
                TargetValidation::mismatch(
                    target,
                    expected_host,
                    "simulated target identity changed between authorization and execution",
                )
            } else {
                TargetValidation::verified(target, expected_host, "test target remains stable")
            }
        }
    }

    fn test_engine_with_inspector<A>(
        handlers: ResourceHandlerRegistry,
        authorizer: A,
        store: MemoryStore,
        inspector: Arc<dyn HostInspector>,
    ) -> ReconcileEngine<MemoryStore>
    where
        A: ExecutionAuthorizer + 'static,
    {
        ReconcileEngine::with_host_inspector(handlers, authorizer, store, inspector)
    }

    #[derive(Clone, Copy)]
    struct AllowAllAuthorizer;

    impl ExecutionAuthorizer for AllowAllAuthorizer {
        fn authorize(
            &self,
            request: &AuthorizationRequest,
        ) -> Result<AuthorizationGrant, AuthorizationError> {
            Ok(AuthorizationGrant::new(
                request.principal.id.clone(),
                "test.allow_all",
            ))
        }
    }

    fn desired_resource() -> DesiredResource {
        DesiredResource {
            id: ResourceId("network:edge".into()),
            kind: ResourceKind::Network,
            revision: 1,
            spec: serde_json::json!({
                "interface": "eth0",
                "addresses": ["10.0.0.1/24"],
                "mtu": 1500
            }),
        }
    }

    fn registry(handler: FakeNetworkHandler) -> ResourceHandlerRegistry {
        let mut registry = ResourceHandlerRegistry::default();
        registry.register(handler).unwrap();
        registry
    }

    fn observed_before(desired: &DesiredResource) -> ObservedResource {
        ObservedResource {
            id: desired.id.clone(),
            kind: desired.kind,
            fingerprint: "previous-state".into(),
            healthy: true,
            attributes: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn applies_and_verifies_typed_resource_state() {
        let store = MemoryStore::default();
        let handler = FakeNetworkHandler::default();
        let apply_count = Arc::clone(&handler.apply_count);
        let engine = test_engine(registry(handler), AllowAllAuthorizer, store.clone());

        let report = engine
            .reconcile(std::slice::from_ref(&desired_resource()))
            .await
            .unwrap();

        assert_eq!(report.applied, 1);
        assert!(report.failed.is_empty());
        assert_eq!(apply_count.load(Ordering::Relaxed), 1);
        let snapshot = store.snapshot();
        assert_eq!(
            snapshot.operations.operations[0].phase,
            OperationPhase::Committed
        );
        assert!(snapshot.operations.operations[0].after.is_some());
        let authorizations = &snapshot.operations.operations[0].authorizations;
        assert_eq!(authorizations.len(), 3);
        assert!(authorizations[0].target_fingerprint.is_none());
        assert!(authorizations[0].host_fingerprint.is_some());
        assert!(authorizations[1].target_fingerprint.is_some());
        assert!(authorizations[1].host_fingerprint.is_some());
        assert_eq!(
            authorizations[1].target_fingerprint,
            authorizations[2].target_fingerprint
        );
        assert_eq!(
            authorizations[1].host_fingerprint,
            authorizations[2].host_fingerprint
        );
    }

    #[tokio::test]
    async fn revalidates_target_again_immediately_before_apply() {
        let store = MemoryStore::default();
        let handler = FakeNetworkHandler::default();
        let apply_count = Arc::clone(&handler.apply_count);
        let calls = Arc::new(AtomicUsize::new(0));
        let inspector = Arc::new(FlippingTargetInspector {
            calls: Arc::clone(&calls),
            mismatch_on_call: 2,
        });
        let engine = test_engine_with_inspector(
            registry(handler),
            AllowAllAuthorizer,
            store.clone(),
            inspector,
        );

        let report = engine
            .reconcile(std::slice::from_ref(&desired_resource()))
            .await
            .unwrap();

        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(apply_count.load(Ordering::Relaxed), 0);
        assert_eq!(report.applied, 0);
        assert_eq!(report.failed.len(), 1);
        assert!(report.failed[0].1.contains("immediately before apply"));
        assert_eq!(
            store.snapshot().operations.operations[0].phase,
            OperationPhase::Failed
        );
    }

    #[tokio::test]
    async fn read_only_authorizer_denies_apply_before_any_side_effect() {
        let store = MemoryStore::default();
        let handler = FakeNetworkHandler::default();
        let apply_count = Arc::clone(&handler.apply_count);
        let engine = test_engine(registry(handler), ReadOnlyAuthorizer, store.clone());

        let report = engine
            .reconcile(std::slice::from_ref(&desired_resource()))
            .await
            .unwrap();

        assert_eq!(report.applied, 0);
        assert_eq!(report.failed.len(), 1);
        assert_eq!(apply_count.load(Ordering::Relaxed), 0);
        assert_eq!(
            store.snapshot().operations.operations[0].phase,
            OperationPhase::Failed
        );
    }

    #[tokio::test]
    async fn verification_failure_rolls_back_and_verifies_the_previous_state() {
        let store = MemoryStore::default();
        let desired = desired_resource();
        let before = observed_before(&desired);
        let handler = FakeNetworkHandler {
            observed: Arc::new(Mutex::new(Some(before.clone()))),
            mismatch_after_apply: true,
            ..FakeNetworkHandler::default()
        };
        let rollback_count = Arc::clone(&handler.rollback_count);
        let state = Arc::clone(&handler.observed);
        let engine = test_engine(registry(handler), AllowAllAuthorizer, store.clone());

        let report = engine
            .reconcile(std::slice::from_ref(&desired))
            .await
            .unwrap();

        assert_eq!(report.applied, 0);
        assert_eq!(report.failed.len(), 1);
        assert_eq!(rollback_count.load(Ordering::Relaxed), 1);
        assert_eq!(*state.lock().unwrap(), Some(before));
        assert_eq!(
            store.snapshot().operations.operations[0].phase,
            OperationPhase::RolledBack
        );
    }

    #[tokio::test]
    async fn apply_failure_is_rolled_back_when_the_plan_is_reversible() {
        let store = MemoryStore::default();
        let handler = FakeNetworkHandler {
            fail_apply: true,
            ..FakeNetworkHandler::default()
        };
        let rollback_count = Arc::clone(&handler.rollback_count);
        let engine = test_engine(registry(handler), AllowAllAuthorizer, store.clone());

        let report = engine
            .reconcile(std::slice::from_ref(&desired_resource()))
            .await
            .unwrap();

        assert_eq!(report.failed.len(), 1);
        assert_eq!(rollback_count.load(Ordering::Relaxed), 1);
        assert_eq!(
            store.snapshot().operations.operations[0].phase,
            OperationPhase::RolledBack
        );
    }

    #[tokio::test]
    async fn irreversible_plan_never_invokes_rollback() {
        let store = MemoryStore::default();
        let handler = FakeNetworkHandler {
            fail_apply: true,
            reversible: Some(false),
            ..FakeNetworkHandler::default()
        };
        let rollback_count = Arc::clone(&handler.rollback_count);
        let engine = test_engine(registry(handler), AllowAllAuthorizer, store.clone());

        let report = engine
            .reconcile(std::slice::from_ref(&desired_resource()))
            .await
            .unwrap();

        assert_eq!(report.failed.len(), 1);
        assert_eq!(rollback_count.load(Ordering::Relaxed), 0);
        assert_eq!(
            store.snapshot().operations.operations[0].phase,
            OperationPhase::Failed
        );
    }

    #[tokio::test]
    async fn invalid_typed_spec_is_rejected_without_persisting_desired_state() {
        let store = MemoryStore::default();
        let mut desired = desired_resource();
        desired.spec["shell"] = serde_json::json!("must never be interpreted");
        let engine = test_engine(
            ResourceHandlerRegistry::default(),
            ReadOnlyAuthorizer,
            store.clone(),
        );

        let report = engine.reconcile(&[desired]).await.unwrap();

        assert_eq!(report.failed.len(), 1);
        assert!(store.snapshot().desired.is_empty());
        assert!(store.snapshot().operations.operations.is_empty());
    }

    #[tokio::test]
    async fn missing_handler_is_visible_and_desired_state_remains_recoverable() {
        let store = MemoryStore::default();
        let desired = desired_resource();
        let engine = test_engine(
            ResourceHandlerRegistry::default(),
            ReadOnlyAuthorizer,
            store.clone(),
        );

        let report = engine
            .reconcile(std::slice::from_ref(&desired))
            .await
            .unwrap();

        assert_eq!(report.failed.len(), 1);
        assert_eq!(store.snapshot().desired.get(&desired.id), Some(&desired));
        assert_eq!(
            store.snapshot().operations.operations[0].phase,
            OperationPhase::Failed
        );
    }

    #[tokio::test]
    async fn legacy_interrupted_apply_without_target_identity_fails_closed() {
        let store = MemoryStore::default();
        let desired = desired_resource();
        let operation_id = operation_id(&desired);
        let actual = ObservedResource {
            id: desired.id.clone(),
            kind: desired.kind,
            fingerprint: fingerprint(&desired.spec),
            healthy: true,
            attributes: BTreeMap::new(),
        };
        let mut pending = RuntimeOperation::for_resource(
            operation_id.clone(),
            operation_id,
            desired.id.clone(),
            desired.kind,
            desired.revision,
            None,
        );
        pending.phase = OperationPhase::Applying;
        let mut snapshot = RuntimeSnapshot::default();
        snapshot.desired.insert(desired.id.clone(), desired.clone());
        snapshot.operations.record(pending);
        store.seed(snapshot).await;

        let handler = FakeNetworkHandler {
            observed: Arc::new(Mutex::new(Some(actual))),
            ..FakeNetworkHandler::default()
        };
        let apply_count = Arc::clone(&handler.apply_count);
        let engine = test_engine(registry(handler), AllowAllAuthorizer, store.clone());

        let report = engine.recover().await.unwrap();

        assert_eq!(report.unchanged, 0);
        assert_eq!(report.failed.len(), 1);
        assert!(report.failed[0].1.contains("target-scoped execution plan"));
        assert_eq!(apply_count.load(Ordering::Relaxed), 0);
        assert_eq!(
            store.snapshot().operations.operations[0].phase,
            OperationPhase::Failed
        );
    }

    #[tokio::test]
    async fn legacy_interrupted_plan_without_target_identity_fails_closed() {
        let store = MemoryStore::default();
        let desired = desired_resource();
        let operation_id = operation_id(&desired);
        let mut pending = RuntimeOperation::for_resource(
            operation_id.clone(),
            operation_id,
            desired.id.clone(),
            desired.kind,
            desired.revision,
            None,
        );
        pending.phase = OperationPhase::Applying;
        pending.plan = Some(crate::transaction::OperationPlanRecord {
            summary: "legacy plan without a target".into(),
            reversible: true,
            required_host_capabilities: Vec::new(),
            target: None,
            host_context: None,
        });
        let mut snapshot = RuntimeSnapshot::default();
        snapshot.desired.insert(desired.id.clone(), desired.clone());
        snapshot.operations.record(pending);
        store.seed(snapshot).await;

        let handler = FakeNetworkHandler::default();
        let apply_count = Arc::clone(&handler.apply_count);
        let engine = test_engine(registry(handler), AllowAllAuthorizer, store.clone());

        let report = engine.recover().await.unwrap();

        assert_eq!(report.applied, 0);
        assert_eq!(report.failed.len(), 1);
        assert!(report.failed[0].1.contains("target-scoped identity"));
        assert_eq!(apply_count.load(Ordering::Relaxed), 0);
        assert_eq!(
            store.snapshot().operations.operations[0].phase,
            OperationPhase::Failed
        );
    }

    #[tokio::test]
    async fn recovery_does_not_automatically_retry_a_terminal_failure() {
        let store = MemoryStore::default();
        let desired = desired_resource();
        let mut failed = failed_operation(
            &desired,
            &operation_id(&desired),
            None,
            "operator review required".into(),
        );
        failed.phase = OperationPhase::RolledBack;
        let mut snapshot = RuntimeSnapshot::default();
        snapshot.desired.insert(desired.id.clone(), desired.clone());
        snapshot.operations.record(failed);
        store.seed(snapshot).await;

        let handler = FakeNetworkHandler::default();
        let apply_count = Arc::clone(&handler.apply_count);
        let engine = test_engine(registry(handler), AllowAllAuthorizer, store);

        let report = engine.recover().await.unwrap();

        assert_eq!(report.failed.len(), 1);
        assert_eq!(apply_count.load(Ordering::Relaxed), 0);
    }
}
