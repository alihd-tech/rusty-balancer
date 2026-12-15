use crate::{
    host::{HostExecutionContext, TargetIdentity},
    model::{ObservedResource, ResourceId, ResourceKind},
};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationPhase {
    Planned,
    Authorized,
    Applying,
    Verifying,
    RollingBack,
    RolledBack,
    Committed,
    Failed,
}

impl OperationPhase {
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::RolledBack | Self::Committed | Self::Failed)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationAction {
    Observe,
    Apply,
    Rollback,
}

/// Correlation supplied by Eyval for one durable operation attempt.
/// Rusty keeps its own deterministic resource journal key while preserving
/// these control-plane identities at every authorization/effect boundary.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationCorrelation {
    pub operation_id: String,
    pub attempt_id: String,
    pub idempotency_key: String,
}

impl OperationCorrelation {
    pub fn new(
        operation_id: impl Into<String>,
        attempt_id: impl Into<String>,
        idempotency_key: impl Into<String>,
    ) -> Result<Self, String> {
        let value = Self {
            operation_id: operation_id.into(),
            attempt_id: attempt_id.into(),
            idempotency_key: idempotency_key.into(),
        };
        for (field, identifier) in [
            ("operation_id", value.operation_id.as_str()),
            ("attempt_id", value.attempt_id.as_str()),
            ("idempotency_key", value.idempotency_key.as_str()),
        ] {
            if identifier.is_empty()
                || identifier.len() > 128
                || !identifier
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
            {
                return Err(format!("{field} must be 1..=128 safe ASCII characters"));
            }
        }
        Ok(value)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OperationAuthorization {
    pub principal_id: String,
    pub policy_id: String,
    pub action: OperationAction,
    pub granted_unix_ms: u128,
    #[serde(default)]
    pub target_fingerprint: Option<String>,
    #[serde(default)]
    pub host_fingerprint: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OperationPlanRecord {
    pub summary: String,
    pub reversible: bool,
    #[serde(default)]
    pub required_host_capabilities: Vec<String>,
    /// Missing target data is retained for legacy snapshots but is never
    /// sufficient to resume a mutating operation.
    #[serde(default)]
    pub target: Option<TargetIdentity>,
    #[serde(default)]
    pub host_context: Option<HostExecutionContext>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RuntimeOperation {
    pub id: String,
    /// Eyval's durable logical operation identity; absent for standalone use.
    #[serde(default)]
    pub external_operation_id: Option<String>,
    /// Latest Eyval attempt that was authorized to execute this journal entry.
    #[serde(default)]
    pub attempt_id: Option<String>,
    #[serde(default)]
    pub resource_id: Option<ResourceId>,
    #[serde(default)]
    pub kind: Option<ResourceKind>,
    pub revision: u64,
    #[serde(default)]
    pub idempotency_key: String,
    #[serde(default)]
    pub rollback_allowed: bool,
    #[serde(default)]
    pub plan: Option<OperationPlanRecord>,
    pub phase: OperationPhase,
    pub started_unix_ms: u128,
    pub detail: Option<String>,
    #[serde(default)]
    pub authorizations: Vec<OperationAuthorization>,
    #[serde(default)]
    pub before: Option<ObservedResource>,
    #[serde(default)]
    pub after: Option<ObservedResource>,
}

impl RuntimeOperation {
    pub fn new(id: impl Into<String>, revision: u64) -> Self {
        let started_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();

        Self {
            id: id.into(),
            external_operation_id: None,
            attempt_id: None,
            resource_id: None,
            kind: None,
            revision,
            idempotency_key: String::new(),
            rollback_allowed: false,
            plan: None,
            phase: OperationPhase::Planned,
            started_unix_ms,
            detail: None,
            authorizations: Vec::new(),
            before: None,
            after: None,
        }
    }

    pub fn for_resource(
        id: impl Into<String>,
        idempotency_key: impl Into<String>,
        resource_id: ResourceId,
        kind: ResourceKind,
        revision: u64,
        before: Option<ObservedResource>,
    ) -> Self {
        let mut operation = Self::new(id, revision);
        operation.idempotency_key = idempotency_key.into();
        operation.resource_id = Some(resource_id);
        operation.kind = Some(kind);
        operation.before = before;
        operation
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumedOperationAttempt {
    pub external_operation_id: String,
    pub attempt_id: String,
    pub idempotency_key: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OperationJournal {
    pub operations: Vec<RuntimeOperation>,
    #[serde(default)]
    pub consumed_attempts: Vec<ConsumedOperationAttempt>,
}

impl OperationJournal {
    pub fn has_consumed_attempt(&self, external_operation_id: &str, attempt_id: &str) -> bool {
        self.consumed_attempts.iter().any(|attempt| {
            attempt.external_operation_id == external_operation_id
                && attempt.attempt_id == attempt_id
        })
    }

    pub fn record_consumed_attempt(&mut self, attempt: ConsumedOperationAttempt) -> bool {
        if self.has_consumed_attempt(&attempt.external_operation_id, &attempt.attempt_id) {
            return false;
        }
        self.consumed_attempts.push(attempt);
        true
    }

    pub fn record(&mut self, operation: RuntimeOperation) {
        if let Some(existing) = self
            .operations
            .iter_mut()
            .find(|existing| existing.id == operation.id)
        {
            *existing = operation;
        } else {
            self.operations.push(operation);
        }

        while self.operations.len() > 1024 {
            let Some(index) = self
                .operations
                .iter()
                .position(|operation| operation.phase.is_terminal())
            else {
                break;
            };
            self.operations.remove(index);
        }
    }

    pub fn get(&self, id: &str) -> Option<&RuntimeOperation> {
        self.operations.iter().find(|operation| operation.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_correlation_rejects_unbounded_or_unsafe_identifiers() {
        assert!(OperationCorrelation::new("operation-1", "attempt-1", "idem-1").is_ok());
        assert!(OperationCorrelation::new("operation with spaces", "attempt-1", "idem-1").is_err());
        assert!(OperationCorrelation::new("operation-1", "attempt-1", "x".repeat(129)).is_err());
    }

    #[test]
    fn journal_updates_existing_operation_instead_of_duplicating_it() {
        let mut journal = OperationJournal::default();
        let mut operation = RuntimeOperation::new("stable-operation", 4);
        journal.record(operation.clone());
        operation.phase = OperationPhase::Applying;
        journal.record(operation);

        assert_eq!(journal.operations.len(), 1);
        assert_eq!(journal.operations[0].phase, OperationPhase::Applying);
    }

    #[test]
    fn journal_retains_only_the_most_recent_terminal_operations() {
        let mut journal = OperationJournal::default();
        for revision in 0..1025 {
            let mut operation = RuntimeOperation::new(format!("op-{revision}"), revision);
            operation.phase = OperationPhase::Committed;
            journal.record(operation);
        }

        assert_eq!(journal.operations.len(), 1024);
        assert_eq!(journal.operations[0].revision, 1);
        assert_eq!(journal.operations[1023].revision, 1024);
    }

    #[test]
    fn journal_retains_in_flight_operations_when_pruning_terminal_entries() {
        let mut journal = OperationJournal::default();
        for revision in 0..1024 {
            let mut operation = RuntimeOperation::new(format!("op-{revision}"), revision);
            operation.phase = OperationPhase::Committed;
            journal.record(operation);
        }
        let mut pending = RuntimeOperation::new("pending", 2048);
        pending.phase = OperationPhase::Applying;
        journal.record(pending);

        assert_eq!(journal.operations.len(), 1024);
        assert!(journal.get("pending").is_some());
    }

    #[test]
    fn old_journal_entries_deserialize_with_new_optional_fields() {
        let operation: RuntimeOperation = serde_json::from_value(serde_json::json!({
            "id": "old-operation",
            "revision": 4,
            "phase": "committed",
            "started_unix_ms": 4000,
            "detail": null
        }))
        .unwrap();

        assert!(operation.resource_id.is_none());
        assert!(operation.authorizations.is_empty());
        assert!(operation.before.is_none());
        assert!(!operation.rollback_allowed);
        assert!(operation.plan.is_none());
    }

    #[test]
    fn legacy_operation_plan_and_authorization_default_target_bindings_to_none() {
        let plan: OperationPlanRecord = serde_json::from_value(serde_json::json!({
            "summary": "legacy operation plan",
            "reversible": true,
            "required_host_capabilities": []
        }))
        .unwrap();
        assert!(plan.target.is_none());
        assert!(plan.host_context.is_none());

        let authorization: OperationAuthorization = serde_json::from_value(serde_json::json!({
            "principal_id": "system:runtime",
            "policy_id": "runtime.read_only",
            "action": "observe",
            "granted_unix_ms": 1
        }))
        .unwrap();
        assert!(authorization.target_fingerprint.is_none());
        assert!(authorization.host_fingerprint.is_none());
    }
}
