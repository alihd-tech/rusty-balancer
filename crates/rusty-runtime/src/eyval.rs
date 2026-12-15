//! Eyval authority adapter for Rusty's host execution engine.
//!
//! The control plane remains the owner of desired state and policy. This
//! module accepts one already-admitted Eyval operation, verifies its identity,
//! target, decision and optional delegation, then adapts it to Rusty's
//! operation-level authorization contract. Offline grants are deliberately not
//! accepted by this first integration slice.

use crate::{
    handler::{AuthorizationError, AuthorizationGrant, AuthorizationRequest, ExecutionAuthorizer},
    model::DesiredResource,
    transaction::OperationAction,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EyvalIdentityReference {
    pub kind: String,
    pub namespace: String,
    pub id: String,
    pub issuer: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EyvalAdministrativeScope {
    pub kind: String,
    pub namespace: String,
    pub id: String,
    pub issuer: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EyvalResourceReference {
    pub domain: String,
    pub kind: String,
    pub id: String,
    pub administrative_scope: EyvalAdministrativeScope,
    pub owning_installation: Option<EyvalIdentityReference>,
    pub owning_node: Option<EyvalIdentityReference>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EyvalCapabilityReference {
    pub domain: String,
    pub id: String,
    pub contract_version: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EyvalDelegationAction {
    pub domain: String,
    pub capability_id: String,
    pub contract_version: String,
    pub action_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EyvalDelegationGrant {
    pub grant_id: String,
    pub delegator: EyvalIdentityReference,
    pub delegate: EyvalIdentityReference,
    pub administrative_scope: EyvalAdministrativeScope,
    pub targets: Vec<EyvalResourceReference>,
    pub actions: Vec<EyvalDelegationAction>,
    pub issued_at: String,
    pub expires_at: String,
    pub policy_epoch: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EyvalAuthorizationDecision {
    pub decision_id: String,
    pub policy_id: String,
    pub policy_version: String,
    pub action: EyvalDelegationAction,
    pub outcome: String,
    pub evaluated_at: String,
    pub valid_until: Option<String>,
    pub policy_epoch: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EyvalAuthorityContext {
    pub initiator: Option<EyvalIdentityReference>,
    pub authenticated_principal: EyvalIdentityReference,
    pub effective_principal: EyvalIdentityReference,
    pub administrative_scope: EyvalAdministrativeScope,
    pub delegation: Option<EyvalDelegationGrant>,
    pub decision: EyvalAuthorizationDecision,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EyvalOperationEnvelope {
    pub operation_id: String,
    pub capability: EyvalCapabilityReference,
    pub action_id: String,
    pub targets: Vec<EyvalResourceReference>,
    pub authority: EyvalAuthorityContext,
    pub submitted_at: String,
    pub offline_authority_grant: Option<Value>,
    pub idempotency_key: Option<String>,
    pub parent_operation_id: Option<String>,
    pub desired_generation: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EyvalOperationAttempt {
    pub attempt_id: String,
    pub operation_id: String,
    pub attempt_number: u32,
    pub executor: EyvalIdentityReference,
    pub outcome: String,
    pub claimed_at: Option<String>,
    pub started_at: Option<String>,
    pub deadline_at: Option<String>,
    pub finished_at: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EyvalDispatchEnvelope {
    pub dispatch_id: String,
    pub operation_id: String,
    pub attempt_id: String,
    pub executor: EyvalIdentityReference,
    pub target: EyvalResourceReference,
    pub created_at: String,
    pub expires_at: String,
    pub idempotency_key: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EyvalCallerContext {
    pub actor_id: String,
    pub principal_id: String,
    pub session_id: String,
}

/// Strict protocol-v3 request accepted by the Rusty Runtime adapter.
/// Caller credentials and local installation identity are supplied separately
/// by the trusted Unix-socket/API adapter, never by this payload.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EyvalRuntimeReconcileRequest {
    pub protocol_version: u32,
    pub operation: EyvalOperationEnvelope,
    pub attempt: EyvalOperationAttempt,
    pub dispatch: EyvalDispatchEnvelope,
    pub desired: DesiredResource,
}

impl EyvalRuntimeReconcileRequest {
    pub const PROTOCOL_VERSION: u32 = 3;

    pub fn validate_protocol_version(&self) -> Result<(), AuthorizationError> {
        if self.protocol_version != Self::PROTOCOL_VERSION {
            return Err(denied("runtime.reconcile requires protocol version 3"));
        }
        Ok(())
    }
}

/// Mutations remain disabled unless the installer/runtime acceptance gate
/// explicitly advances to Accepted.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EyvalMutationGate {
    #[default]
    Disabled,
    Accepted,
}

impl EyvalMutationGate {
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Accepted)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EyvalLocalIdentity {
    pub installation_id: String,
    pub host_id: String,
    pub node_id: String,
}

/// Validates the exact Eyval operation before Rusty's host capability gate.
/// Mutation is an explicit runtime setting and is false by default.
pub struct EyvalExecutionAuthorizer {
    operation: EyvalOperationEnvelope,
    attempt: EyvalOperationAttempt,
    dispatch: EyvalDispatchEnvelope,
    caller: EyvalCallerContext,
    local_identity: EyvalLocalIdentity,
    mutations_enabled: bool,
}

impl EyvalExecutionAuthorizer {
    pub fn new(
        operation: EyvalOperationEnvelope,
        attempt: EyvalOperationAttempt,
        dispatch: EyvalDispatchEnvelope,
        caller: EyvalCallerContext,
        local_identity: EyvalLocalIdentity,
        mutations_enabled: bool,
    ) -> Result<Self, AuthorizationError> {
        let value = Self {
            operation,
            attempt,
            dispatch,
            caller,
            local_identity,
            mutations_enabled,
        };
        value.validate_envelope()?;
        Ok(value)
    }

    fn validate_envelope(&self) -> Result<(), AuthorizationError> {
        let operation = &self.operation;
        let authority = &operation.authority;
        let target = only_target(&operation.targets)?;
        let now = OffsetDateTime::now_utc();
        let submitted_at = timestamp(&operation.submitted_at)?;
        let evaluated_at = timestamp(&authority.decision.evaluated_at)?;
        let dispatch_created_at = timestamp(&self.dispatch.created_at)?;
        let dispatch_expires_at = timestamp(&self.dispatch.expires_at)?;
        let attempt_started_at = self
            .attempt
            .started_at
            .as_deref()
            .map(timestamp)
            .transpose()?;

        validate_identifier(&operation.operation_id, "operationId")?;
        validate_identifier(&self.attempt.attempt_id, "attemptId")?;
        validate_identifier(&self.attempt.operation_id, "attempt.operationId")?;
        validate_identifier(&self.dispatch.dispatch_id, "dispatchId")?;
        validate_identifier(&self.dispatch.operation_id, "dispatch.operationId")?;
        validate_identifier(&self.dispatch.attempt_id, "dispatch.attemptId")?;
        validate_identifier(&operation.action_id, "actionId")?;
        validate_identifier(&authority.decision.decision_id, "decisionId")?;
        validate_identifier(&authority.decision.policy_id, "policyId")?;
        validate_identifier(&authority.decision.policy_version, "policyVersion")?;
        validate_identifier(&authority.decision.action.domain, "decision.action.domain")?;
        validate_identifier(
            &authority.decision.action.capability_id,
            "decision.action.capabilityId",
        )?;
        validate_identifier(
            &authority.decision.action.contract_version,
            "decision.action.contractVersion",
        )?;
        validate_identifier(
            &authority.decision.action.action_id,
            "decision.action.actionId",
        )?;
        if let Some(policy_epoch) = authority.decision.policy_epoch.as_deref() {
            validate_identifier(policy_epoch, "decision.policyEpoch")?;
        }
        validate_identifier(&operation.capability.domain, "capability.domain")?;
        validate_identifier(&operation.capability.id, "capability.id")?;
        validate_identifier(
            &operation.capability.contract_version,
            "capability.contractVersion",
        )?;
        validate_identifier(&target.domain, "target.domain")?;
        validate_identifier(&target.kind, "target.kind")?;
        validate_identifier(&target.id, "target.id")?;
        validate_identifier(&self.caller.actor_id, "actorId")?;
        validate_identifier(&self.caller.principal_id, "principalId")?;
        validate_identifier(&self.caller.session_id, "sessionId")?;
        validate_identifier(&self.local_identity.installation_id, "localInstallationId")?;
        validate_identifier(&self.local_identity.host_id, "localHostId")?;
        validate_identifier(&self.local_identity.node_id, "localNodeId")?;
        validate_identity_reference(&authority.authenticated_principal, "authenticatedPrincipal")?;
        validate_identity_reference(&authority.effective_principal, "effectivePrincipal")?;
        validate_scope(&authority.administrative_scope, "administrativeScope")?;
        validate_identity_reference(&self.attempt.executor, "attempt.executor")?;
        validate_identity_reference(&self.dispatch.executor, "dispatch.executor")?;
        validate_scope(&target.administrative_scope, "target.administrativeScope")?;
        if let Some(initiator) = &authority.initiator {
            validate_identity_reference(initiator, "initiator")?;
        }
        if let Some(owner) = &target.owning_installation {
            validate_identity_reference(owner, "target.owningInstallation")?;
        }
        if let Some(owner) = &target.owning_node {
            validate_identity_reference(owner, "target.owningNode")?;
        }
        let idempotency_key = operation
            .idempotency_key
            .as_deref()
            .ok_or_else(|| denied("Eyval operation requires an idempotency key"))?;
        validate_identifier(idempotency_key, "idempotencyKey")?;
        if self.dispatch.idempotency_key.as_deref() != Some(idempotency_key) {
            return Err(denied(
                "Eyval dispatch idempotency key does not match the operation",
            ));
        }
        if let Some(valid_until) = authority.decision.valid_until.as_deref() {
            timestamp(valid_until)?;
        }

        if operation.offline_authority_grant.is_some() {
            return Err(denied(
                "signed offline grants are not enabled for this host-runtime integration",
            ));
        }
        if operation.authority.decision.outcome != "allow" {
            return Err(denied("Eyval authorization decision is not allow"));
        }
        if self.attempt.operation_id != operation.operation_id
            || self.dispatch.operation_id != operation.operation_id
            || self.dispatch.attempt_id != self.attempt.attempt_id
            || self.attempt.outcome != "executing"
            || self.attempt.attempt_number == 0
            || attempt_started_at.is_none()
            || self.attempt.finished_at.is_some()
            || self.attempt.executor != self.dispatch.executor
            || self.dispatch.executor.kind != "provider"
            || self.dispatch.executor.id != "eyval-host-runtime"
            || self.dispatch.target != *target
        {
            return Err(denied(
                "Eyval operation, attempt and dispatch bindings are inconsistent",
            ));
        }
        if dispatch_created_at > now || dispatch_expires_at <= now {
            return Err(denied("Eyval dispatch is not currently valid"));
        }
        if let Some(started_at) = attempt_started_at {
            if started_at < submitted_at || dispatch_created_at > started_at {
                return Err(denied(
                    "Eyval attempt start precedes operation submission or dispatch",
                ));
            }
        }
        if let Some(claimed_at) = self.attempt.claimed_at.as_deref() {
            if timestamp(claimed_at)? > attempt_started_at.unwrap_or(now) {
                return Err(denied("Eyval attempt claim occurs after its start"));
            }
        }
        if let (Some(deadline_at), Some(started_at)) =
            (self.attempt.deadline_at.as_deref(), attempt_started_at)
        {
            if timestamp(deadline_at)? <= started_at || timestamp(deadline_at)? <= now {
                return Err(denied(
                    "Eyval attempt deadline is expired or does not follow its start",
                ));
            }
        }
        if evaluated_at > submitted_at
            || evaluated_at > now
            || submitted_at > now + time::Duration::seconds(30)
        {
            return Err(denied("Eyval authorization timestamps are in the future"));
        }
        if authority.decision.action.domain != operation.capability.domain
            || authority.decision.action.capability_id != operation.capability.id
            || authority.decision.action.contract_version != operation.capability.contract_version
            || authority.decision.action.action_id != operation.action_id
        {
            return Err(denied(
                "Eyval decision does not authorize the exact capability action",
            ));
        }
        if authority.administrative_scope != target.administrative_scope {
            return Err(denied(
                "Eyval target is outside the operation administrative scope",
            ));
        }
        if self.caller.principal_id != authority.authenticated_principal.id {
            return Err(denied(
                "IPC caller principal does not match the authenticated Eyval principal",
            ));
        }
        if self.caller.actor_id
            != authority
                .initiator
                .as_ref()
                .unwrap_or(&authority.authenticated_principal)
                .id
        {
            return Err(denied(
                "IPC actor does not match the Eyval operation initiator",
            ));
        }
        if authority.initiator.is_none()
            && !matches!(
                authority.effective_principal.kind.as_str(),
                "service" | "installation" | "system"
            )
        {
            return Err(denied(
                "unattributed operations require a non-human effective principal",
            ));
        }
        if target.owning_installation.as_ref().is_none_or(|value| {
            value.kind != "installation" || value.id != self.local_identity.installation_id
        }) {
            return Err(denied("Eyval target does not belong to this installation"));
        }
        if target
            .owning_node
            .as_ref()
            .is_none_or(|value| value.kind != "node" || value.id != self.local_identity.node_id)
        {
            return Err(denied("Eyval target does not belong to this local node"));
        }

        if let Some(delegation) = &authority.delegation {
            validate_identifier(&delegation.grant_id, "delegation.grantId")?;
            validate_identity_reference(&delegation.delegator, "delegation.delegator")?;
            validate_identity_reference(&delegation.delegate, "delegation.delegate")?;
            validate_scope(
                &delegation.administrative_scope,
                "delegation.administrativeScope",
            )?;
            for delegated_target in &delegation.targets {
                validate_identifier(&delegated_target.domain, "delegation.target.domain")?;
                validate_identifier(&delegated_target.kind, "delegation.target.kind")?;
                validate_identifier(&delegated_target.id, "delegation.target.id")?;
                validate_scope(
                    &delegated_target.administrative_scope,
                    "delegation.target.administrativeScope",
                )?;
            }
            for action in &delegation.actions {
                validate_identifier(&action.domain, "delegation.action.domain")?;
                validate_identifier(&action.capability_id, "delegation.action.capabilityId")?;
                validate_identifier(
                    &action.contract_version,
                    "delegation.action.contractVersion",
                )?;
                validate_identifier(&action.action_id, "delegation.action.actionId")?;
            }
            let issued_at = timestamp(&delegation.issued_at)?;
            let expires_at = timestamp(&delegation.expires_at)?;
            if issued_at > evaluated_at || expires_at <= evaluated_at || expires_at <= now {
                return Err(denied("Eyval delegation is not currently valid"));
            }
            if authority.initiator.as_ref() != Some(&delegation.delegator)
                || delegation.delegator != authority.authenticated_principal
                || delegation.delegate != authority.effective_principal
                || delegation.administrative_scope != authority.administrative_scope
            {
                return Err(denied(
                    "Eyval delegation principal or scope binding is invalid",
                ));
            }
            if !delegation.targets.iter().any(|granted| granted == target) {
                return Err(denied("Eyval delegation does not include the exact target"));
            }
            if !delegation.actions.iter().any(|granted| {
                granted.domain == operation.capability.domain
                    && granted.capability_id == operation.capability.id
                    && granted.contract_version == operation.capability.contract_version
                    && granted.action_id == operation.action_id
            }) {
                return Err(denied(
                    "Eyval delegation does not include the exact capability action",
                ));
            }
            if delegation
                .policy_epoch
                .as_ref()
                .is_some_and(|epoch| authority.decision.policy_epoch.as_ref() != Some(epoch))
            {
                return Err(denied(
                    "Eyval delegation policy epoch does not match the decision",
                ));
            }
        } else if authority.authenticated_principal != authority.effective_principal
            || authority
                .initiator
                .as_ref()
                .is_some_and(|initiator| initiator != &authority.authenticated_principal)
        {
            return Err(denied(
                "a different effective or initiating principal requires an explicit delegation",
            ));
        }

        Ok(())
    }

    fn validate_request(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
        let operation = &self.operation;
        let target = only_target(&operation.targets)?;
        let dispatch_expires_at = timestamp(&self.dispatch.expires_at)?;
        if request.operation_id.as_deref() != Some(operation.operation_id.as_str())
            || request.attempt_id.as_deref() != Some(self.attempt.attempt_id.as_str())
            || request.idempotency_key.as_deref() != operation.idempotency_key.as_deref()
        {
            return Err(denied(
                "Rusty operation/attempt correlation does not match the Eyval dispatch",
            ));
        }
        if request.principal.id != self.operation.authority.effective_principal.id {
            return Err(denied(
                "Rusty effective principal does not match Eyval authority",
            ));
        }
        let expected_resource = format!("{}:{}:{}", target.domain, target.kind, target.id);
        if request.resource_id.0 != expected_resource || request.kind.as_str() != target.kind {
            return Err(denied(
                "Rusty desired resource does not match the exact Eyval target",
            ));
        }
        if let Some(execution_target) = request.target.as_ref() {
            if execution_target.resource_kind.as_str() != target.kind
                || execution_target.resource_id.0 != expected_resource
                || execution_target.validate().is_err()
            {
                return Err(denied(
                    "Rusty execution target does not match the exact Eyval target identity",
                ));
            }
        }
        if request.action != OperationAction::Observe {
            if !self.mutations_enabled {
                return Err(denied(
                    "host mutation is disabled until the Eyval runtime acceptance gate is enabled",
                ));
            }
            let execution_target = request.target.as_ref().ok_or_else(|| {
                denied("host mutation requires a target-scoped execution identity")
            })?;
            if execution_target.resource_kind.as_str() != target.kind
                || execution_target.resource_id.0 != expected_resource
                || execution_target.validate().is_err()
            {
                return Err(denied(
                    "Rusty execution target does not match the exact Eyval target identity",
                ));
            }
            let valid_until = self
                .operation
                .authority
                .decision
                .valid_until
                .as_deref()
                .ok_or_else(|| denied("mutating Eyval decisions require an explicit expiry"))?;
            let now = OffsetDateTime::now_utc();
            let decision_expires_at = timestamp(valid_until)?;
            if decision_expires_at <= now
                || timestamp(&self.dispatch.expires_at)? <= now
                || dispatch_expires_at > decision_expires_at
            {
                return Err(denied(
                    "Eyval dispatch or authorization decision is expired or outlives its policy decision",
                ));
            }
        }
        Ok(())
    }
}

impl ExecutionAuthorizer for EyvalExecutionAuthorizer {
    fn authorize(
        &self,
        request: &AuthorizationRequest,
    ) -> Result<AuthorizationGrant, AuthorizationError> {
        self.validate_request(request)?;
        Ok(AuthorizationGrant::new(
            request.principal.id.clone(),
            self.operation.authority.decision.policy_id.clone(),
        ))
    }
}

fn only_target(
    targets: &[EyvalResourceReference],
) -> Result<&EyvalResourceReference, AuthorizationError> {
    if targets.len() != 1 {
        return Err(denied(
            "the initial Rusty host adapter accepts exactly one Eyval target per operation",
        ));
    }
    Ok(&targets[0])
}

fn validate_identity_reference(
    value: &EyvalIdentityReference,
    field: &str,
) -> Result<(), AuthorizationError> {
    validate_identifier(&value.kind, &format!("{field}.kind"))?;
    validate_identifier(&value.namespace, &format!("{field}.namespace"))?;
    validate_identifier(&value.id, &format!("{field}.id"))?;
    validate_identifier(&value.issuer, &format!("{field}.issuer"))
}

fn validate_scope(value: &EyvalAdministrativeScope, field: &str) -> Result<(), AuthorizationError> {
    validate_identifier(&value.kind, &format!("{field}.kind"))?;
    validate_identifier(&value.namespace, &format!("{field}.namespace"))?;
    validate_identifier(&value.id, &format!("{field}.id"))?;
    validate_identifier(&value.issuer, &format!("{field}.issuer"))
}

fn validate_identifier(value: &str, field: &str) -> Result<(), AuthorizationError> {
    if value.trim().is_empty() || value.len() > 255 || value.chars().any(char::is_control) {
        return Err(denied(&format!("invalid Eyval identifier: {field}")));
    }
    Ok(())
}

fn timestamp(value: &str) -> Result<OffsetDateTime, AuthorizationError> {
    OffsetDateTime::parse(value, &Rfc3339)
        .map_err(|_| denied("Eyval operation contains an invalid RFC3339 timestamp"))
}

fn denied(message: &str) -> AuthorizationError {
    AuthorizationError::new(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        handler::ExecutionPrincipal,
        host::{TargetIdentity, TargetScope},
        model::{ResourceId, ResourceKind},
    };
    use serde_json::json;

    fn identity() -> EyvalLocalIdentity {
        EyvalLocalIdentity {
            installation_id: "11111111-1111-4111-8111-111111111111".into(),
            host_id: "22222222-2222-4222-8222-222222222222".into(),
            node_id: "33333333-3333-4333-8333-333333333333".into(),
        }
    }

    fn timestamp_in(offset_seconds: i64) -> String {
        (OffsetDateTime::now_utc() + time::Duration::seconds(offset_seconds))
            .format(&Rfc3339)
            .unwrap()
    }

    fn operation() -> EyvalOperationEnvelope {
        let evaluated_at = timestamp_in(-60);
        let submitted_at = timestamp_in(-30);
        let valid_until = timestamp_in(600);
        serde_json::from_value(json!({
            "operationId": "eyval-operation-1",
            "capability": {
                "domain": "host",
                "id": "runtime",
                "contractVersion": "1.0.0"
            },
            "actionId": "reconcile",
            "targets": [{
                "domain": "host",
                "kind": "service",
                "id": "nginx",
                "administrativeScope": {
                    "kind": "installation",
                    "namespace": "eyval.local",
                    "id": "installation-1",
                    "issuer": "eyval.local"
                },
                "owningInstallation": {
                    "kind": "installation",
                    "namespace": "eyval.local",
                    "id": "11111111-1111-4111-8111-111111111111",
                    "issuer": "eyval.local"
                },
                "owningNode": {
                    "kind": "node",
                    "namespace": "eyval.local",
                    "id": "33333333-3333-4333-8333-333333333333",
                    "issuer": "eyval.local"
                }
            }],
            "authority": {
                "initiator": {
                    "kind": "human",
                    "namespace": "eyval.local",
                    "id": "user-1",
                    "issuer": "eyval.local"
                },
                "authenticatedPrincipal": {
                    "kind": "human",
                    "namespace": "eyval.local",
                    "id": "user-1",
                    "issuer": "eyval.local"
                },
                "effectivePrincipal": {
                    "kind": "human",
                    "namespace": "eyval.local",
                    "id": "user-1",
                    "issuer": "eyval.local"
                },
                "administrativeScope": {
                    "kind": "installation",
                    "namespace": "eyval.local",
                    "id": "installation-1",
                    "issuer": "eyval.local"
                },
                "delegation": null,
                "decision": {
                    "decisionId": "decision-1",
                    "policyId": "policy-1",
                    "policyVersion": "1",
                    "action": {
                        "domain": "host",
                        "capabilityId": "runtime",
                        "contractVersion": "1.0.0",
                        "actionId": "reconcile"
                    },
                    "outcome": "allow",
                    "evaluatedAt": evaluated_at,
                    "validUntil": valid_until,
                    "policyEpoch": "epoch-1"
                }
            },
            "submittedAt": submitted_at,
            "idempotencyKey": "eyval-idempotency-1"
        }))
        .unwrap()
    }

    fn attempt_and_dispatch() -> (EyvalOperationAttempt, EyvalDispatchEnvelope) {
        let operation = operation();
        let executor = EyvalIdentityReference {
            kind: "provider".into(),
            namespace: "eyval.local".into(),
            id: "eyval-host-runtime".into(),
            issuer: "eyval.local".into(),
        };
        let attempt: EyvalOperationAttempt = serde_json::from_value(json!({
            "attemptId": "attempt-1",
            "operationId": operation.operation_id,
            "attemptNumber": 1,
            "executor": executor.clone(),
            "outcome": "executing",
            "claimedAt": timestamp_in(-8),
            "startedAt": timestamp_in(-4),
            "deadlineAt": timestamp_in(300)
        }))
        .unwrap();
        let dispatch: EyvalDispatchEnvelope = serde_json::from_value(json!({
            "dispatchId": "dispatch-1",
            "operationId": operation.operation_id,
            "attemptId": "attempt-1",
            "executor": executor,
            "target": operation.targets[0],
            "createdAt": timestamp_in(-6),
            "expiresAt": timestamp_in(240),
            "idempotencyKey": "eyval-idempotency-1"
        }))
        .unwrap();
        (attempt, dispatch)
    }

    fn caller() -> EyvalCallerContext {
        EyvalCallerContext {
            actor_id: "user-1".into(),
            principal_id: "user-1".into(),
            session_id: "session-1".into(),
        }
    }

    fn request(action: OperationAction) -> AuthorizationRequest {
        let id = ResourceId("host:service:nginx".into());
        let target = TargetIdentity::new(
            ResourceKind::Service,
            id.clone(),
            "systemd:nginx.service",
            TargetScope::SystemdUnit {
                unit: "nginx.service".into(),
                invocation_id: None,
                definition_fingerprint: None,
            },
        );
        AuthorizationRequest {
            operation_id: Some("eyval-operation-1".into()),
            attempt_id: Some("attempt-1".into()),
            idempotency_key: Some("eyval-idempotency-1".into()),
            principal: ExecutionPrincipal::new("user-1").unwrap(),
            action,
            resource_id: id,
            kind: ResourceKind::Service,
            revision: 1,
            required_host_capabilities: vec![],
            supported_platforms: vec!["linux".into()],
            host_context: None,
            target: if action == OperationAction::Observe {
                None
            } else {
                Some(target)
            },
        }
    }

    #[test]
    fn mutation_gate_defaults_to_disabled() {
        assert_eq!(EyvalMutationGate::default(), EyvalMutationGate::Disabled);
        assert!(!EyvalMutationGate::default().is_enabled());
        assert!(EyvalMutationGate::Accepted.is_enabled());
    }

    #[test]
    fn rejects_dispatch_without_exact_operation_idempotency_key() {
        let (attempt, mut dispatch) = attempt_and_dispatch();
        dispatch.idempotency_key = None;
        assert!(EyvalExecutionAuthorizer::new(
            operation(),
            attempt,
            dispatch,
            caller(),
            identity(),
            true,
        )
        .is_err());
    }

    #[test]
    fn rejects_rusty_target_identity_that_differs_from_eyval_target() {
        let (attempt, dispatch) = attempt_and_dispatch();
        let authorizer = EyvalExecutionAuthorizer::new(
            operation(),
            attempt,
            dispatch,
            caller(),
            identity(),
            true,
        )
        .unwrap();
        let mut bad = request(OperationAction::Apply);
        bad.target = Some(TargetIdentity::new(
            ResourceKind::Service,
            ResourceId("host:service:other".into()),
            "systemd:nginx.service",
            TargetScope::SystemdUnit {
                unit: "nginx.service".into(),
                invocation_id: None,
                definition_fingerprint: None,
            },
        ));
        assert!(authorizer.authorize(&bad).is_err());
    }

    #[test]
    fn protocol_v3_request_rejects_legacy_or_unknown_versions() {
        let (attempt, dispatch) = attempt_and_dispatch();
        let request = EyvalRuntimeReconcileRequest {
            protocol_version: 2,
            operation: operation(),
            attempt,
            dispatch,
            desired: crate::model::DesiredResource {
                id: ResourceId("host:service:nginx".into()),
                kind: ResourceKind::Service,
                revision: 1,
                spec: json!({"unit":"nginx.service","enabled":true,"state":"running"}),
            },
        };
        assert!(request.validate_protocol_version().is_err());
        let valid = EyvalRuntimeReconcileRequest {
            protocol_version: 3,
            ..request
        };
        assert!(valid.validate_protocol_version().is_ok());
    }

    #[test]
    fn exact_operation_context_is_authorized_for_observation() {
        let (attempt, dispatch) = attempt_and_dispatch();
        let authorizer = EyvalExecutionAuthorizer::new(
            operation(),
            attempt,
            dispatch,
            caller(),
            identity(),
            false,
        )
        .unwrap();
        assert!(authorizer
            .authorize(&request(OperationAction::Observe))
            .is_ok());
    }

    #[test]
    fn mutation_is_denied_until_the_runtime_gate_is_explicitly_enabled() {
        let (attempt, dispatch) = attempt_and_dispatch();
        let authorizer = EyvalExecutionAuthorizer::new(
            operation(),
            attempt,
            dispatch,
            caller(),
            identity(),
            false,
        )
        .unwrap();
        let error = authorizer
            .authorize(&request(OperationAction::Apply))
            .unwrap_err();
        assert!(error.message.contains("disabled"));
    }

    #[test]
    fn mutation_requires_a_fresh_exact_delegated_or_direct_decision() {
        let (attempt, dispatch) = attempt_and_dispatch();
        let authorizer = EyvalExecutionAuthorizer::new(
            operation(),
            attempt,
            dispatch,
            caller(),
            identity(),
            true,
        )
        .unwrap();
        assert!(authorizer
            .authorize(&request(OperationAction::Apply))
            .is_ok());

        let mut stale = request(OperationAction::Apply);
        stale.operation_id = Some("different-operation".into());
        assert!(authorizer.authorize(&stale).is_err());
    }

    #[test]
    fn rejects_targets_from_another_installation_or_node() {
        let mut value = serde_json::to_value(operation()).unwrap();
        value["targets"][0]["owningNode"]["id"] = json!("44444444-4444-4444-8444-444444444444");
        let bad: EyvalOperationEnvelope = serde_json::from_value(value).unwrap();
        let (attempt, dispatch) = attempt_and_dispatch();
        assert!(
            EyvalExecutionAuthorizer::new(bad, attempt, dispatch, caller(), identity(), true)
                .is_err()
        );
    }
}
