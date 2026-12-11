use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Arc, RwLock},
};

/// The small set of host identity information shared across platform adapters.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HostIdentity {
    pub platform: String,
    pub kernel_release: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityState {
    Available,
    Unavailable,
    Unknown,
    Degraded,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCapabilityEvidence {
    pub state: CapabilityState,
    pub source: String,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCapabilitySnapshot {
    pub schema_version: u32,
    pub platform: String,
    pub kernel_release: String,
    pub observed_at_unix_ms: u128,
    pub capabilities: BTreeMap<String, HostCapabilityEvidence>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CapabilityCheck {
    pub id: String,
    pub state: CapabilityState,
    pub source: Option<String>,
    pub detail: Option<String>,
}

impl HostCapabilitySnapshot {
    pub fn unknown(identity: &HostIdentity) -> Self {
        Self {
            schema_version: 1,
            platform: identity.platform.clone(),
            kernel_release: identity.kernel_release.clone(),
            observed_at_unix_ms: 0,
            capabilities: BTreeMap::new(),
        }
    }

    pub fn assess(&self, required: &[String]) -> Vec<CapabilityCheck> {
        required
            .iter()
            .map(|id| match self.capabilities.get(id) {
                Some(evidence) => CapabilityCheck {
                    id: id.clone(),
                    state: evidence.state,
                    source: Some(evidence.source.clone()),
                    detail: evidence.detail.clone(),
                },
                None => CapabilityCheck {
                    id: id.clone(),
                    state: CapabilityState::Unknown,
                    source: None,
                    detail: Some("capability was not detected on this host".into()),
                },
            })
            .collect()
    }

    pub fn supports(&self, required: &[String]) -> bool {
        self.assess(required)
            .iter()
            .all(|check| check.state == CapabilityState::Available)
    }
}

/// Shared, replaceable host evidence used by authorization and status reporting.
#[derive(Clone)]
pub struct HostCapabilityGate(Arc<RwLock<HostCapabilitySnapshot>>);

impl HostCapabilityGate {
    pub fn new(snapshot: HostCapabilitySnapshot) -> Self {
        Self(Arc::new(RwLock::new(snapshot)))
    }

    pub fn snapshot(&self) -> HostCapabilitySnapshot {
        self.0
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn replace(&self, snapshot: HostCapabilitySnapshot) {
        *self
            .0
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = snapshot;
    }

    pub fn assess(&self, required: &[String]) -> Vec<CapabilityCheck> {
        self.snapshot().assess(required)
    }
}

/// Provides host identity and read-only capability evidence without exposing
/// operating-system-specific details to the runtime.
pub trait HostInspector: Send + Sync {
    fn inspect(&self) -> Result<HostIdentity, std::io::Error>;

    /// Adapters that cannot inspect capabilities safely return an unknown
    /// snapshot. Unknown evidence never satisfies an execution requirement.
    fn inspect_capabilities(&self, identity: &HostIdentity) -> HostCapabilitySnapshot {
        HostCapabilitySnapshot::unknown(identity)
    }
}
