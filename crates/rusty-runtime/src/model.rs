use crate::transaction::OperationJournal;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ResourceId(pub String);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Network,
    FirewallPolicy,
    Service,
    Process,
    ProxyRoute,
    RuntimeConfig,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DesiredResource {
    pub id: ResourceId,
    pub kind: ResourceKind,
    pub revision: u64,
    pub spec: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ObservedResource {
    pub id: ResourceId,
    pub kind: ResourceKind,
    pub fingerprint: String,
    pub healthy: bool,
    pub attributes: BTreeMap<String, serde_json::Value>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RuntimeSnapshot {
    pub generation: u64,
    pub desired: BTreeMap<ResourceId, DesiredResource>,
    pub observed: BTreeMap<ResourceId, ObservedResource>,
    #[serde(default)]
    pub operations: OperationJournal,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_identity_is_orderable_and_serializable() {
        let id = ResourceId("service:web".into());
        let encoded = serde_json::to_string(&id).unwrap();

        assert_eq!(serde_json::from_str::<ResourceId>(&encoded).unwrap(), id);
    }

    #[test]
    fn older_snapshots_default_the_operation_journal() {
        let snapshot: RuntimeSnapshot = serde_json::from_value(serde_json::json!({
            "generation": 3,
            "desired": {},
            "observed": {}
        }))
        .unwrap();

        assert_eq!(snapshot.generation, 3);
        assert!(snapshot.operations.operations.is_empty());
    }
}
