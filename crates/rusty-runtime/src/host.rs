use crate::model::{ResourceId, ResourceKind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io,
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
    #[serde(default)]
    pub execution_context_fingerprint: Option<String>,
    pub capabilities: std::collections::BTreeMap<String, HostCapabilityEvidence>,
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
            execution_context_fingerprint: None,
            capabilities: std::collections::BTreeMap::new(),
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

/// A namespace identity is an inode scoped to one Linux namespace type.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceIdentity {
    pub kind: String,
    pub inode: u64,
}

impl NamespaceIdentity {
    pub fn validate(&self) -> Result<(), String> {
        const KINDS: &[&str] = &[
            "cgroup",
            "ipc",
            "mnt",
            "net",
            "pid",
            "pid_for_children",
            "time",
            "time_for_children",
            "user",
            "uts",
        ];
        if !KINDS.contains(&self.kind.as_str()) || self.inode == 0 {
            return Err(
                "namespace identity must contain a supported kind and nonzero inode".into(),
            );
        }
        Ok(())
    }
}

/// The execution environment captured before a target is planned. The stable
/// fingerprint deliberately excludes observation time.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostExecutionContext {
    pub platform: String,
    pub kernel_release: String,
    pub boot_id: Option<String>,
    pub namespaces: Vec<NamespaceIdentity>,
    pub cgroup_membership: Option<String>,
    pub observed_at_unix_ms: u128,
}

impl HostExecutionContext {
    pub fn unknown(identity: &HostIdentity) -> Self {
        Self {
            platform: identity.platform.clone(),
            kernel_release: identity.kernel_release.clone(),
            boot_id: None,
            namespaces: Vec::new(),
            cgroup_membership: None,
            observed_at_unix_ms: 0,
        }
    }

    pub fn is_complete(&self) -> bool {
        let has_namespace = |kind: &str| self.namespaces.iter().any(|item| item.kind == kind);
        self.boot_id
            .as_ref()
            .is_some_and(|value| !value.trim().is_empty())
            && has_namespace("net")
            && has_namespace("mnt")
            && has_namespace("pid")
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.platform.trim().is_empty() || self.kernel_release.trim().is_empty() {
            return Err("host execution context is missing platform or kernel identity".into());
        }
        let mut seen = BTreeSet::new();
        for namespace in &self.namespaces {
            namespace.validate()?;
            if !seen.insert(namespace.kind.as_str()) {
                return Err(format!("duplicate {} namespace identity", namespace.kind));
            }
        }
        if let Some(boot_id) = &self.boot_id {
            if boot_id.trim().is_empty()
                || boot_id.len() > 64
                || !boot_id
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
            {
                return Err("host boot ID is not a valid bounded identifier".into());
            }
        }
        if let Some(path) = &self.cgroup_membership {
            if path.len() > 4096 || path.chars().any(char::is_control) {
                return Err("host cgroup membership is invalid".into());
            }
        }
        Ok(())
    }

    pub fn fingerprint(&self) -> String {
        let stable = (
            &self.platform,
            &self.kernel_release,
            &self.boot_id,
            &self.namespaces,
            &self.cgroup_membership,
        );
        let encoded = serde_json::to_vec(&stable).unwrap_or_default();
        format!("{:x}", Sha256::digest(encoded))
    }
}

/// The concrete operating-system scope in which a resource is addressed.
/// These values are evidence, not permission to perform an operation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case", deny_unknown_fields)]
pub enum TargetScope {
    Host,
    NetworkInterface {
        name: String,
        ifindex: u32,
        namespace_inode: u64,
    },
    Process {
        pid: u32,
        start_time_ticks: u64,
        namespaces: Vec<NamespaceIdentity>,
    },
    Cgroup {
        path: String,
        device: u64,
        inode: u64,
    },
    FilesystemRoot {
        path: String,
        device: u64,
        inode: u64,
    },
    SystemdUnit {
        unit: String,
        invocation_id: Option<String>,
        #[serde(default)]
        definition_fingerprint: Option<String>,
    },
    SystemdProcess {
        unit: String,
        config_fingerprint: String,
    },
}

fn valid_systemd_service_unit(unit: &str) -> bool {
    let Some(name) = unit.strip_suffix(".service") else {
        return false;
    };
    !unit.starts_with('-')
        && unit.len() <= 255
        && !name.is_empty()
        && !name.ends_with('@')
        && unit
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.@:-".contains(&byte))
}

fn valid_sha256_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl TargetScope {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Host => Ok(()),
            Self::NetworkInterface {
                name,
                ifindex,
                namespace_inode,
            } => {
                if name.is_empty()
                    || name.len() > 15
                    || !name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_.:-".contains(&byte))
                    || *ifindex == 0
                    || *namespace_inode == 0
                {
                    return Err("network-interface target requires a safe name, ifindex and namespace inode".into());
                }
                Ok(())
            }
            Self::Process {
                pid,
                start_time_ticks,
                namespaces,
            } => {
                if *pid == 0 || *start_time_ticks == 0 || namespaces.is_empty() {
                    return Err(
                        "process target requires a PID, start-time identity and namespace set"
                            .into(),
                    );
                }
                let mut seen = BTreeSet::new();
                for namespace in namespaces {
                    namespace.validate()?;
                    if !seen.insert(namespace.kind.as_str()) {
                        return Err(format!(
                            "duplicate process {} namespace identity",
                            namespace.kind
                        ));
                    }
                }
                Ok(())
            }
            Self::Cgroup {
                path,
                device,
                inode,
            } => {
                let invalid_segment = path != "/"
                    && path
                        .split('/')
                        .skip(1)
                        .any(|segment| segment.is_empty() || segment == "." || segment == "..");
                if !path.starts_with('/')
                    || path.len() > 4096
                    || invalid_segment
                    || *device == 0
                    || *inode == 0
                {
                    return Err(
                        "cgroup target requires a normalized absolute path and filesystem identity"
                            .into(),
                    );
                }
                Ok(())
            }
            Self::FilesystemRoot {
                path,
                device,
                inode,
            } => {
                let invalid_segment = path != "/"
                    && path
                        .split('/')
                        .skip(1)
                        .any(|segment| segment.is_empty() || segment == "." || segment == "..");
                if !path.starts_with('/')
                    || path.len() > 4096
                    || invalid_segment
                    || *device == 0
                    || *inode == 0
                {
                    return Err(
                        "filesystem root target requires a normalized absolute path and filesystem identity"
                            .into(),
                    );
                }
                Ok(())
            }
            Self::SystemdUnit {
                unit,
                invocation_id,
                definition_fingerprint,
            } => {
                if !valid_systemd_service_unit(unit) {
                    return Err(
                        "systemd service target requires a valid instantiated .service unit".into(),
                    );
                }
                if invocation_id.as_ref().is_some_and(|value| {
                    value.is_empty()
                        || value.len() > 64
                        || !value
                            .bytes()
                            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
                }) {
                    return Err("systemd invocation ID is invalid".into());
                }
                if definition_fingerprint
                    .as_ref()
                    .is_some_and(|value| !valid_sha256_fingerprint(value))
                {
                    return Err("systemd unit definition fingerprint is invalid".into());
                }
                Ok(())
            }
            Self::SystemdProcess {
                unit,
                config_fingerprint,
            } => {
                if !valid_systemd_service_unit(unit)
                    || !valid_sha256_fingerprint(config_fingerprint)
                {
                    return Err(
                        "systemd process target requires a valid .service unit and SHA-256 configuration fingerprint"
                            .into(),
                    );
                }
                Ok(())
            }
        }
    }
}

/// A target identity is bound to the logical resource and a concrete OS scope.
/// Its fingerprint prevents accidental mutation between planning and execution.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetIdentity {
    pub resource_kind: ResourceKind,
    pub resource_id: ResourceId,
    pub locator: String,
    pub scope: TargetScope,
    pub fingerprint: String,
}

impl TargetIdentity {
    pub fn new(
        resource_kind: ResourceKind,
        resource_id: ResourceId,
        locator: impl Into<String>,
        scope: TargetScope,
    ) -> Self {
        let locator = locator.into();
        let scope = match scope {
            TargetScope::Process {
                pid,
                start_time_ticks,
                mut namespaces,
            } => {
                namespaces.sort();
                TargetScope::Process {
                    pid,
                    start_time_ticks,
                    namespaces,
                }
            }
            other => other,
        };
        let fingerprint =
            Self::calculate_fingerprint(resource_kind, &resource_id, &locator, &scope);
        Self {
            resource_kind,
            resource_id,
            locator,
            scope,
            fingerprint,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        self.resource_id.validate()?;
        if self.locator.trim().is_empty()
            || self.locator.len() > 512
            || self
                .locator
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
        {
            return Err("target locator must be 1..=512 printable characters".into());
        }
        self.scope.validate()?;
        match (&self.resource_kind, &self.scope) {
            (ResourceKind::Service, TargetScope::SystemdUnit { .. })
            | (ResourceKind::Process, TargetScope::SystemdProcess { .. })
            | (ResourceKind::Network, TargetScope::NetworkInterface { .. })
            | (ResourceKind::Cgroup, TargetScope::Cgroup { .. })
            | (ResourceKind::Filesystem, TargetScope::FilesystemRoot { .. })
            | (
                ResourceKind::FirewallPolicy
                | ResourceKind::Workload
                | ResourceKind::ProxyRoute
                | ResourceKind::RuntimeConfig,
                TargetScope::Host,
            ) => {}
            (ResourceKind::Network, _)
            | (ResourceKind::Cgroup, _)
            | (ResourceKind::Filesystem, _)
            | (ResourceKind::FirewallPolicy, _)
            | (ResourceKind::Workload, _) => {
                return Err("target scope does not match the resource kind".into());
            }
            (_, TargetScope::SystemdUnit { .. } | TargetScope::SystemdProcess { .. }) => {
                return Err("systemd target scope does not match the resource kind".into());
            }
            (_, TargetScope::FilesystemRoot { .. }) => {
                return Err("filesystem root target scope does not match the resource kind".into());
            }
            _ => {}
        }
        let expected_locator = match &self.scope {
            TargetScope::Host => "host".to_owned(),
            TargetScope::NetworkInterface { name, .. } => format!("netdev:{name}"),
            TargetScope::Process { pid, .. } => format!("pid:{pid}"),
            TargetScope::Cgroup { path, .. } => format!("cgroup:{path}"),
            TargetScope::FilesystemRoot { path, .. } => format!("filesystem-root:{path}"),
            TargetScope::SystemdUnit { unit, .. } => format!("systemd:{unit}"),
            TargetScope::SystemdProcess { unit, .. } => format!("systemd-process:{unit}"),
        };
        if self.locator != expected_locator {
            return Err("target locator does not match its typed scope".into());
        }
        let expected = Self::calculate_fingerprint(
            self.resource_kind,
            &self.resource_id,
            &self.locator,
            &self.scope,
        );
        if self.fingerprint != expected {
            return Err("target identity fingerprint does not match its descriptor".into());
        }
        Ok(())
    }

    fn calculate_fingerprint(
        resource_kind: ResourceKind,
        resource_id: &ResourceId,
        locator: &str,
        scope: &TargetScope,
    ) -> String {
        let encoded =
            serde_json::to_vec(&(resource_kind, resource_id, locator, scope)).unwrap_or_default();
        format!("{:x}", Sha256::digest(encoded))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetValidationState {
    Verified,
    Mismatch,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TargetValidation {
    pub state: TargetValidationState,
    pub target_fingerprint: String,
    pub host_fingerprint: String,
    pub detail: String,
}

impl TargetValidation {
    pub fn verified(
        target: &TargetIdentity,
        host: &HostExecutionContext,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            state: TargetValidationState::Verified,
            target_fingerprint: target.fingerprint.clone(),
            host_fingerprint: host.fingerprint(),
            detail: detail.into(),
        }
    }

    pub fn mismatch(
        target: &TargetIdentity,
        host: &HostExecutionContext,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            state: TargetValidationState::Mismatch,
            target_fingerprint: target.fingerprint.clone(),
            host_fingerprint: host.fingerprint(),
            detail: detail.into(),
        }
    }

    pub fn unknown(
        target: &TargetIdentity,
        host: &HostExecutionContext,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            state: TargetValidationState::Unknown,
            target_fingerprint: target.fingerprint.clone(),
            host_fingerprint: host.fingerprint(),
            detail: detail.into(),
        }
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

/// Provides host identity and read-only evidence without exposing platform
/// details to the host-independent runtime. Target validation must be repeated
/// immediately before each side effect.
pub trait HostInspector: Send + Sync {
    fn inspect(&self) -> Result<HostIdentity, io::Error>;

    fn inspect_capabilities(&self, identity: &HostIdentity) -> HostCapabilitySnapshot {
        HostCapabilitySnapshot::unknown(identity)
    }

    fn inspect_execution_context(&self) -> Result<HostExecutionContext, io::Error> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "host execution-context inspection is not implemented",
        ))
    }

    /// Revalidate the exact target against a previously captured host context.
    /// Unsupported adapters return Unknown, which never admits execution.
    fn revalidate_target(
        &self,
        target: &TargetIdentity,
        expected_host: &HostExecutionContext,
    ) -> TargetValidation {
        TargetValidation::unknown(
            target,
            expected_host,
            "target revalidation is not implemented by this host adapter",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host_context() -> HostExecutionContext {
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

    #[test]
    fn target_fingerprint_binds_resource_locator_and_scope() {
        let target = TargetIdentity::new(
            ResourceKind::Network,
            ResourceId("network:wan0".into()),
            "netdev:eth0",
            TargetScope::NetworkInterface {
                name: "eth0".into(),
                ifindex: 2,
                namespace_inode: 11,
            },
        );
        assert!(target.validate().is_ok());

        let mut tampered = target;
        tampered.locator = "netdev:eth1".into();
        assert!(tampered.validate().is_err());

        let mismatched_scope = TargetIdentity::new(
            ResourceKind::Network,
            ResourceId("network:wan0".into()),
            "netdev:eth1",
            TargetScope::NetworkInterface {
                name: "eth0".into(),
                ifindex: 2,
                namespace_inode: 11,
            },
        );
        assert!(mismatched_scope
            .validate()
            .unwrap_err()
            .contains("locator does not match"));
    }

    #[test]
    fn systemd_process_target_binds_unit_and_configuration_identity() {
        let target = TargetIdentity::new(
            ResourceKind::Process,
            ResourceId("process:worker".into()),
            "systemd-process:rusty-process-0123456789abcdef01234567.service",
            TargetScope::SystemdProcess {
                unit: "rusty-process-0123456789abcdef01234567.service".into(),
                config_fingerprint: "a".repeat(64),
            },
        );
        assert!(target.validate().is_ok());

        let mut tampered = target;
        if let TargetScope::SystemdProcess {
            config_fingerprint, ..
        } = &mut tampered.scope
        {
            config_fingerprint.replace_range(..1, "b");
        }
        assert!(tampered.validate().is_err());
    }

    #[test]
    fn host_execution_fingerprint_ignores_observation_time_but_binds_namespaces() {
        let first = host_context();
        let mut same_identity = first.clone();
        same_identity.observed_at_unix_ms = 99;
        assert_eq!(first.fingerprint(), same_identity.fingerprint());

        same_identity.namespaces[1].inode += 1;
        assert_ne!(first.fingerprint(), same_identity.fingerprint());
        assert!(first.is_complete());
    }

    #[test]
    fn target_scope_rejects_path_traversal_and_invalid_process_identity() {
        assert!(TargetScope::Cgroup {
            path: "/system.slice/../../etc".into(),
            device: 1,
            inode: 2,
        }
        .validate()
        .is_err());

        assert!(TargetScope::Process {
            pid: 0,
            start_time_ticks: 1,
            namespaces: vec![NamespaceIdentity {
                kind: "pid".into(),
                inode: 1,
            }],
        }
        .validate()
        .is_err());
    }
}
