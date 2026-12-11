use serde::{Deserialize, Serialize};

/// The small set of host identity information shared across platform adapters.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HostIdentity {
    pub platform: String,
    pub kernel_release: String,
}

/// Provides host identity without exposing operating-system-specific details.
pub trait HostInspector: Send + Sync {
    fn inspect(&self) -> Result<HostIdentity, std::io::Error>;
}
