use crate::transaction::OperationJournal;
use ipnet::IpNet;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt,
    net::IpAddr,
    path::{Component, PathBuf},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Network,
    FirewallPolicy,
    Service,
    Process,
    ProxyRoute,
    RuntimeConfig,
    Cgroup,
    Filesystem,
    Workload,
}

impl ResourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::FirewallPolicy => "firewall_policy",
            Self::Service => "service",
            Self::Process => "process",
            Self::ProxyRoute => "proxy_route",
            Self::RuntimeConfig => "runtime_config",
            Self::Cgroup => "cgroup",
            Self::Filesystem => "filesystem",
            Self::Workload => "workload",
        }
    }
}

impl fmt::Display for ResourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ResourceId(pub String);

impl ResourceId {
    pub fn validate(&self) -> Result<(), String> {
        let value = self.0.as_str();
        let valid = !value.is_empty()
            && value.len() <= 128
            && value.as_bytes()[0].is_ascii_alphanumeric()
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b":._-".contains(&byte))
            && !value.ends_with(':')
            && !value.contains("::");
        if valid {
            Ok(())
        } else {
            Err("resource ID must be 1..=128 ASCII letters, digits, ':', '.', '_' or '-' and must not contain empty namespace segments".into())
        }
    }
}

pub trait ResourceSpecType: DeserializeOwned + Serialize + Clone + Send + Sync + 'static {
    const KIND: ResourceKind;
    const SCHEMA_VERSION: u32 = 1;

    fn validate(&self) -> Result<(), String>;
}

#[derive(Clone, Debug, PartialEq)]
pub enum ResourceSpec {
    Network(NetworkSpec),
    FirewallPolicy(FirewallPolicySpec),
    Service(ServiceSpec),
    Process(ProcessSpec),
    ProxyRoute(ProxyRouteSpec),
    RuntimeConfig(RuntimeConfigSpec),
    Cgroup(CgroupSpec),
    Filesystem(FilesystemSpec),
    Workload(WorkloadSpec),
}

impl ResourceSpec {
    pub fn decode(
        kind: ResourceKind,
        value: &serde_json::Value,
    ) -> Result<Self, ResourceValidationError> {
        macro_rules! decode {
            ($type:ty, $variant:ident) => {{
                let spec: $type = serde_json::from_value(value.clone()).map_err(|error| {
                    ResourceValidationError::new(
                        kind,
                        format!("invalid {} specification: {error}", kind),
                    )
                })?;
                spec.validate()
                    .map_err(|message| ResourceValidationError::new(kind, message))?;
                Ok(Self::$variant(spec))
            }};
        }

        match kind {
            ResourceKind::Network => decode!(NetworkSpec, Network),
            ResourceKind::FirewallPolicy => decode!(FirewallPolicySpec, FirewallPolicy),
            ResourceKind::Service => decode!(ServiceSpec, Service),
            ResourceKind::Process => decode!(ProcessSpec, Process),
            ResourceKind::ProxyRoute => decode!(ProxyRouteSpec, ProxyRoute),
            ResourceKind::RuntimeConfig => decode!(RuntimeConfigSpec, RuntimeConfig),
            ResourceKind::Cgroup => decode!(CgroupSpec, Cgroup),
            ResourceKind::Filesystem => decode!(FilesystemSpec, Filesystem),
            ResourceKind::Workload => decode!(WorkloadSpec, Workload),
        }
    }

    pub const fn kind(&self) -> ResourceKind {
        match self {
            Self::Network(_) => ResourceKind::Network,
            Self::FirewallPolicy(_) => ResourceKind::FirewallPolicy,
            Self::Service(_) => ResourceKind::Service,
            Self::Process(_) => ResourceKind::Process,
            Self::ProxyRoute(_) => ResourceKind::ProxyRoute,
            Self::RuntimeConfig(_) => ResourceKind::RuntimeConfig,
            Self::Cgroup(_) => ResourceKind::Cgroup,
            Self::Filesystem(_) => ResourceKind::Filesystem,
            Self::Workload(_) => ResourceKind::Workload,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceValidationError {
    pub kind: ResourceKind,
    pub message: String,
}

impl ResourceValidationError {
    fn new(kind: ResourceKind, message: String) -> Self {
        Self { kind, message }
    }
}

impl fmt::Display for ResourceValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} resource: {}", self.kind, self.message)
    }
}

impl std::error::Error for ResourceValidationError {}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSpec {
    pub interface: String,
    #[serde(default)]
    pub addresses: Vec<IpNet>,
    #[serde(default)]
    pub routes: Vec<NetworkRouteSpec>,
    pub mtu: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkRouteSpec {
    pub destination: IpNet,
    pub gateway: Option<IpAddr>,
    pub metric: Option<u32>,
    pub table: Option<u32>,
}

impl ResourceSpecType for NetworkSpec {
    const KIND: ResourceKind = ResourceKind::Network;

    fn validate(&self) -> Result<(), String> {
        if self.interface.is_empty()
            || self.interface.len() > 15
            || !self
                .interface
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.:-".contains(&byte))
        {
            return Err(
                "interface must be a valid Linux interface name of at most 15 ASCII characters"
                    .into(),
            );
        }
        if self.addresses.is_empty() && self.routes.is_empty() && self.mtu.is_none() {
            return Err(
                "network specification must declare at least one address, route or MTU".into(),
            );
        }
        if let Some(mtu) = self.mtu {
            if !(576..=65_535).contains(&mtu) {
                return Err("MTU must be between 576 and 65535".into());
            }
        }
        let mut addresses = self.addresses.clone();
        addresses.sort();
        addresses.dedup();
        if addresses.len() != self.addresses.len() {
            return Err("network addresses must not contain duplicates".into());
        }
        let mut routes = self.routes.clone();
        routes.sort_by(|a, b| {
            a.destination
                .cmp(&b.destination)
                .then_with(|| a.gateway.cmp(&b.gateway))
                .then_with(|| a.table.cmp(&b.table))
        });
        routes.dedup();
        if routes.len() != self.routes.len() {
            return Err("network routes must not contain duplicates".into());
        }
        for route in &self.routes {
            if route
                .gateway
                .is_some_and(|gateway| gateway.is_ipv4() != route.destination.addr().is_ipv4())
            {
                return Err(
                    "network route gateway address family must match its destination".into(),
                );
            }
            if route.metric == Some(0) || route.table == Some(0) {
                return Err("network route metric and table must be greater than zero".into());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
    Any,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallAction {
    Accept,
    Drop,
    Reject,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportProtocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRule {
    pub action: FirewallAction,
    pub source: Option<IpNet>,
    pub destination: Option<IpNet>,
    pub protocol: Option<TransportProtocol>,
    pub destination_port: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallPolicySpec {
    pub family: AddressFamily,
    pub table: String,
    pub chain: String,
    pub default_action: FirewallAction,
    #[serde(default)]
    pub rules: Vec<FirewallRule>,
}

impl ResourceSpecType for FirewallPolicySpec {
    const KIND: ResourceKind = ResourceKind::FirewallPolicy;

    fn validate(&self) -> Result<(), String> {
        if !valid_identifier(&self.table, 32)
            || !valid_identifier(&self.chain, 32)
            || !self.table.starts_with("eyval_")
            || !self.chain.starts_with("eyval_")
        {
            return Err(
                "firewall table and chain must be 1..=32 ASCII identifiers in the eyval_ namespace"
                    .into(),
            );
        }
        for (index, rule) in self.rules.iter().enumerate() {
            for network in rule.source.iter().chain(rule.destination.iter()) {
                let matches_family = match self.family {
                    AddressFamily::Ipv4 => network.addr().is_ipv4(),
                    AddressFamily::Ipv6 => network.addr().is_ipv6(),
                    AddressFamily::Any => true,
                };
                if !matches_family {
                    return Err(format!(
                        "firewall rule {index} address family does not match the policy"
                    ));
                }
            }
            if let Some(port) = rule.destination_port {
                if port == 0
                    || !matches!(
                        rule.protocol,
                        Some(TransportProtocol::Tcp | TransportProtocol::Udp)
                    )
                {
                    return Err(format!("firewall rule {index} destination_port requires TCP or UDP and a nonzero port"));
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Running,
    Stopped,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSpec {
    pub unit: String,
    pub enabled: bool,
    pub state: ServiceState,
}

impl ResourceSpecType for ServiceSpec {
    const KIND: ResourceKind = ResourceKind::Service;

    fn validate(&self) -> Result<(), String> {
        let service_name = self.unit.strip_suffix(".service");
        if self.unit.starts_with('-')
            || self.unit.len() > 255
            || !self
                .unit
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.@:-".contains(&byte))
            || service_name.is_none()
            || service_name.is_some_and(|name| name.is_empty() || name.ends_with('@'))
        {
            return Err("service unit must be a valid instantiated .service unit name".into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessState {
    Running,
    Stopped,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessSandbox {
    #[default]
    Standard,
    Hardened,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestartPolicy {
    Never,
    OnFailure,
    Always,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessSpec {
    pub executable: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    pub working_directory: Option<PathBuf>,
    #[serde(default)]
    pub run_as_uid: Option<u32>,
    #[serde(default)]
    pub run_as_gid: Option<u32>,
    #[serde(default)]
    pub sandbox: ProcessSandbox,
    #[serde(default)]
    pub memory_max_bytes: Option<u64>,
    #[serde(default)]
    pub cpu_quota_percent: Option<u32>,
    #[serde(default)]
    pub tasks_max: Option<u32>,
    pub state: ProcessState,
    pub restart_policy: RestartPolicy,
}

impl ResourceSpecType for ProcessSpec {
    const KIND: ResourceKind = ResourceKind::Process;

    fn validate(&self) -> Result<(), String> {
        if !self.executable.is_absolute()
            || self
                .executable
                .components()
                .any(|part| matches!(part, Component::ParentDir))
        {
            return Err(
                "process executable must be an absolute path without parent-directory components"
                    .into(),
            );
        }
        if let Some(directory) = &self.working_directory {
            if !directory.is_absolute()
                || directory
                    .components()
                    .any(|part| matches!(part, Component::ParentDir))
            {
                return Err("process working_directory must be an absolute path without parent-directory components".into());
            }
        }
        if self.run_as_uid == Some(0) || self.run_as_gid == Some(0) {
            return Err("managed processes must not run as root".into());
        }
        if self.run_as_gid.is_some() && self.run_as_uid.is_none() {
            return Err("process group override requires an explicit non-root run_as_uid".into());
        }
        if self.memory_max_bytes == Some(0)
            || self
                .memory_max_bytes
                .is_some_and(|value| value > (1_u64 << 50))
        {
            return Err("process memory_max_bytes must be between 1 byte and 1 PiB".into());
        }
        if self
            .cpu_quota_percent
            .is_some_and(|value| !(1..=10_000).contains(&value))
        {
            return Err("process cpu_quota_percent must be between 1 and 10000".into());
        }
        if self
            .tasks_max
            .is_some_and(|value| !(1..=1_000_000).contains(&value))
        {
            return Err("process tasks_max must be between 1 and 1000000".into());
        }
        for key in self.environment.keys() {
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                || key.as_bytes()[0].is_ascii_digit()
            {
                return Err(format!("invalid process environment variable name: {key}"));
            }
        }
        if self.args.len() > 256 || self.environment.len() > 128 {
            return Err("process arguments or environment exceed the supported entry limit".into());
        }
        if self.args.iter().any(|value| value.contains('\0'))
            || self.environment.values().any(|value| value.contains('\0'))
        {
            return Err(
                "process arguments and environment values must not contain NUL bytes".into(),
            );
        }
        let payload_bytes = self.args.iter().map(String::len).sum::<usize>()
            + self
                .environment
                .iter()
                .map(|(key, value)| key.len() + value.len())
                .sum::<usize>();
        if payload_bytes > 64 * 1024 {
            return Err("process arguments and environment exceed the 64 KiB payload limit".into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalancingAlgorithm {
    RoundRobin,
    WeightedRoundRobin,
    LeastConnections,
    ConsistentHash,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyRouteSpec {
    pub host: String,
    pub path_prefix: String,
    pub upstreams: Vec<String>,
    pub algorithm: LoadBalancingAlgorithm,
}

impl ResourceSpecType for ProxyRouteSpec {
    const KIND: ResourceKind = ResourceKind::ProxyRoute;

    fn validate(&self) -> Result<(), String> {
        if self.host.is_empty()
            || self.host.len() > 253
            || self
                .host
                .chars()
                .any(|ch| matches!(ch, '/' | '@' | '?' | '#'))
            || self.host.bytes().any(|byte| byte.is_ascii_whitespace())
        {
            return Err("proxy route host must be a hostname or IP literal without a port, path, or credentials".into());
        }
        if !self.path_prefix.starts_with('/')
            || self.path_prefix.chars().any(|ch| matches!(ch, '?' | '#'))
            || self.path_prefix.split('/').any(|segment| segment == "..")
        {
            return Err("proxy route path_prefix must be an absolute path without query, fragment, or parent segments".into());
        }
        if self.upstreams.is_empty() || self.upstreams.len() > 64 {
            return Err("proxy route must declare between 1 and 64 upstreams".into());
        }
        for upstream in &self.upstreams {
            if !valid_upstream(upstream) {
                return Err(format!("upstream must be an absolute HTTP or HTTPS URI without credentials: {upstream}"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum RuntimeConfigValue {
    String(String),
    Integer(i64),
    Boolean(bool),
    StringList(Vec<String>),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfigSpec {
    pub key: String,
    pub value: RuntimeConfigValue,
}

impl ResourceSpecType for RuntimeConfigSpec {
    const KIND: ResourceKind = ResourceKind::RuntimeConfig;

    fn validate(&self) -> Result<(), String> {
        if self.key.is_empty()
            || self.key.len() > 128
            || !self.key.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
            })
            || !self.key.as_bytes()[0].is_ascii_lowercase()
        {
            return Err("runtime configuration key must be a dotted lowercase identifier".into());
        }
        if let RuntimeConfigValue::StringList(values) = &self.value {
            if values.len() > 256 {
                return Err("runtime configuration string list exceeds 256 entries".into());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilesystemState {
    Present,
    Absent,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemSpec {
    /// Path relative to the administrator-configured scoped root.
    pub path: String,
    pub state: FilesystemState,
    pub content: Option<String>,
    pub mode: Option<u32>,
}

impl ResourceSpecType for FilesystemSpec {
    const KIND: ResourceKind = ResourceKind::Filesystem;

    fn validate(&self) -> Result<(), String> {
        validate_relative_path(&self.path, 512)?;
        match self.state {
            FilesystemState::Present => {
                let content = self
                    .content
                    .as_ref()
                    .ok_or_else(|| "present filesystem resources require content".to_owned())?;
                if content.len() > 1024 * 1024 || content.contains('\0') {
                    return Err("filesystem content must be NUL-free and at most 1 MiB".into());
                }
            }
            FilesystemState::Absent if self.content.is_some() => {
                return Err("absent filesystem resources must not include content".into());
            }
            FilesystemState::Absent if self.mode.is_some() => {
                return Err("absent filesystem resources must not declare a file mode".into());
            }
            FilesystemState::Absent => {}
        }
        if self.mode.is_some_and(|mode| mode > 0o777) {
            return Err("filesystem mode may contain permission bits only (0000..0777)".into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CgroupState {
    Present,
    Absent,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CgroupSpec {
    /// Path relative to the pre-delegated cgroup-v2 root.
    pub path: String,
    pub state: CgroupState,
    pub memory_max_bytes: Option<u64>,
    pub cpu_max_quota: Option<u64>,
    pub cpu_max_period: Option<u64>,
    pub pids_max: Option<u64>,
}

impl ResourceSpecType for CgroupSpec {
    const KIND: ResourceKind = ResourceKind::Cgroup;

    fn validate(&self) -> Result<(), String> {
        validate_relative_path(&self.path, 255)?;
        if self.state == CgroupState::Present
            && self.memory_max_bytes.is_none()
            && self.cpu_max_quota.is_none()
            && self.pids_max.is_none()
        {
            return Err("present cgroup resources must declare at least one resource limit".into());
        }
        if self.memory_max_bytes == Some(0) || self.pids_max == Some(0) {
            return Err("cgroup memory and pids limits must be greater than zero".into());
        }
        match (self.cpu_max_quota, self.cpu_max_period) {
            (Some(quota), Some(period)) if quota > 0 && (1_000..=1_000_000).contains(&period) => {
                let _ = quota;
            }
            (None, None) => {}
            _ => return Err(
                "cgroup cpu_max_quota and cpu_max_period must be set together with valid values"
                    .into(),
            ),
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadRuntime {
    Docker,
    Containerd,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadState {
    Present,
    Running,
    Stopped,
    Absent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadTransportProtocol {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadPort {
    pub host_ip: Option<IpAddr>,
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: WorkloadTransportProtocol,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadSpec {
    pub runtime: WorkloadRuntime,
    pub name: String,
    /// Repository/name without credentials or digest. The digest is separate.
    pub image: String,
    /// Immutable SHA-256 manifest digest. Mutable tags are never executed alone.
    pub image_digest: String,
    pub state: WorkloadState,
    #[serde(default)]
    pub ports: Vec<WorkloadPort>,
    pub memory_max_bytes: Option<u64>,
    pub cpu_quota_percent: Option<u32>,
    pub pids_max: Option<u32>,
}

impl ResourceSpecType for WorkloadSpec {
    const KIND: ResourceKind = ResourceKind::Workload;

    fn validate(&self) -> Result<(), String> {
        if self.name.is_empty()
            || self.name.len() > 63
            || !self.name.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_.-".contains(&byte)
            })
            || !self.name.as_bytes()[0].is_ascii_alphanumeric()
        {
            return Err(
                "workload name must be a safe 1..=63 character container identifier".into(),
            );
        }
        if self.image.is_empty()
            || self.image.len() > 255
            || self.image.contains('@')
            || self.image.contains("://")
            || self.image.contains("..")
            || self.image.contains('/')
                && self
                    .image
                    .split('/')
                    .any(|part| part.is_empty() || part == "..")
            || self
                .image
                .bytes()
                .any(|byte| byte.is_ascii_whitespace() || byte == b'\0')
            || !self
                .image
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._:/-".contains(&byte))
        {
            return Err("workload image must be a safe registry/repository reference without credentials or digest".into());
        }
        if self.image_digest.len() != 64
            || !self
                .image_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err("workload image_digest must be a 64-character SHA-256 digest".into());
        }
        if self.ports.len() > 64 {
            return Err("workload may expose at most 64 ports".into());
        }
        let mut bindings = self
            .ports
            .iter()
            .map(|port| (port.host_ip, port.host_port, port.protocol))
            .collect::<Vec<_>>();
        bindings.sort();
        bindings.dedup();
        if bindings.len() != self.ports.len()
            || self
                .ports
                .iter()
                .any(|port| port.host_port == 0 || port.container_port == 0)
        {
            return Err(
                "workload host-port bindings must be unique and use nonzero host/container ports"
                    .into(),
            );
        }
        if self.memory_max_bytes == Some(0)
            || self
                .cpu_quota_percent
                .is_some_and(|value| !(1..=10_000).contains(&value))
            || self
                .pids_max
                .is_some_and(|value| !(1..=1_000_000).contains(&value))
        {
            return Err("workload resource limits are outside supported ranges".into());
        }
        Ok(())
    }
}

fn validate_relative_path(value: &str, max_len: usize) -> Result<(), String> {
    let path = PathBuf::from(value);
    if value.is_empty()
        || value.len() > max_len
        || path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
        || value
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
        || value.contains('\0')
    {
        return Err(
            "path must be a normalized relative path without dot, parent or root components".into(),
        );
    }
    Ok(())
}

fn valid_identifier(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value.as_bytes()[0].is_ascii_alphabetic()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

fn valid_upstream(value: &str) -> bool {
    let Some((scheme, remainder)) = value.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "http" | "https") || remainder.is_empty() {
        return false;
    }
    let authority = remainder.split(['/', '?', '#']).next().unwrap_or_default();
    !authority.is_empty()
        && !authority.contains('@')
        && !authority.bytes().any(|byte| byte.is_ascii_whitespace())
        && !value.contains('#')
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TypedDesiredResource<S> {
    pub id: ResourceId,
    pub revision: u64,
    pub spec: S,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DesiredResource {
    pub id: ResourceId,
    pub kind: ResourceKind,
    pub revision: u64,
    pub spec: serde_json::Value,
}

impl DesiredResource {
    pub fn validate(&self) -> Result<ResourceSpec, ResourceValidationError> {
        self.id
            .validate()
            .map_err(|message| ResourceValidationError::new(self.kind, message))?;
        if self.revision == 0 {
            return Err(ResourceValidationError::new(
                self.kind,
                "desired resource revision must be greater than zero".into(),
            ));
        }
        ResourceSpec::decode(self.kind, &self.spec)
    }

    pub fn typed<S: ResourceSpecType>(
        &self,
    ) -> Result<TypedDesiredResource<S>, ResourceValidationError> {
        if self.kind != S::KIND {
            return Err(ResourceValidationError::new(
                self.kind,
                format!("handler expects {} resources", S::KIND),
            ));
        }
        let spec: S = serde_json::from_value(self.spec.clone()).map_err(|error| {
            ResourceValidationError::new(
                self.kind,
                format!("invalid {} specification: {error}", self.kind),
            )
        })?;
        spec.validate()
            .map_err(|message| ResourceValidationError::new(self.kind, message))?;
        Ok(TypedDesiredResource {
            id: self.id.clone(),
            revision: self.revision,
            spec,
        })
    }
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
        assert!(id.validate().is_ok());
    }

    #[test]
    fn typed_specs_reject_unknown_fields_and_kind_mismatches() {
        let unknown = serde_json::json!({
            "interface": "eth0",
            "addresses": ["192.0.2.1/24"],
            "mtu": 1500,
            "shell": "rm -rf /"
        });
        assert!(ResourceSpec::decode(ResourceKind::Network, &unknown).is_err());

        let valid = serde_json::json!({
            "interface": "eth0",
            "addresses": ["192.0.2.1/24"],
            "mtu": 1500
        });
        assert!(ResourceSpec::decode(ResourceKind::Network, &valid).is_ok());
        assert!(ResourceSpec::decode(ResourceKind::Service, &valid).is_err());
    }

    #[test]
    fn process_spec_rejects_root_run_as_identity() {
        let spec = serde_json::json!({
            "executable": "/usr/bin/worker",
            "working_directory": null,
            "run_as_uid": 0,
            "run_as_gid": null,
            "state": "running",
            "restart_policy": "never"
        });
        assert!(ResourceSpec::decode(ResourceKind::Process, &spec).is_err());
    }

    #[test]
    fn service_spec_rejects_non_service_unit_types_and_templates() {
        for unit in [
            "nginx.socket",
            "backup.timer",
            "multi-user.target",
            "worker@.service",
        ] {
            let spec = serde_json::json!({
                "unit": unit,
                "enabled": false,
                "state": "stopped"
            });
            assert!(
                ResourceSpec::decode(ResourceKind::Service, &spec).is_err(),
                "{unit}"
            );
        }

        let instance = serde_json::json!({
            "unit": "worker@blue.service",
            "enabled": false,
            "state": "stopped"
        });
        assert!(ResourceSpec::decode(ResourceKind::Service, &instance).is_ok());
    }

    #[test]
    fn process_spec_rejects_invalid_resource_limits() {
        let mut spec = serde_json::json!({
            "executable": "/usr/bin/worker",
            "working_directory": null,
            "run_as_uid": 1000,
            "run_as_gid": null,
            "memory_max_bytes": 0,
            "cpu_quota_percent": 100,
            "tasks_max": 10,
            "state": "running",
            "restart_policy": "never"
        });
        assert!(ResourceSpec::decode(ResourceKind::Process, &spec).is_err());

        spec["memory_max_bytes"] = serde_json::json!(536870912);
        spec["cpu_quota_percent"] = serde_json::json!(0);
        assert!(ResourceSpec::decode(ResourceKind::Process, &spec).is_err());

        spec["cpu_quota_percent"] = serde_json::json!(150);
        spec["tasks_max"] = serde_json::json!(0);
        assert!(ResourceSpec::decode(ResourceKind::Process, &spec).is_err());

        spec["tasks_max"] = serde_json::json!(128);
        assert!(ResourceSpec::decode(ResourceKind::Process, &spec).is_ok());
    }

    #[test]
    fn process_spec_defaults_to_standard_sandbox_without_limits() {
        let spec: ProcessSpec = serde_json::from_value(serde_json::json!({
            "executable": "/usr/bin/worker",
            "working_directory": null,
            "run_as_uid": 1000,
            "run_as_gid": null,
            "state": "running",
            "restart_policy": "never"
        }))
        .unwrap();

        assert_eq!(spec.sandbox, ProcessSandbox::Standard);
        assert_eq!(spec.memory_max_bytes, None);
        assert_eq!(spec.cpu_quota_percent, None);
        assert_eq!(spec.tasks_max, None);
    }

    #[test]
    fn process_spec_rejects_nul_in_arguments() {
        let spec = serde_json::json!({
            "executable": "/usr/bin/worker",
            "working_directory": null,
            "run_as_uid": 1000,
            "run_as_gid": null,
            "args": ["bad\0arg"],
            "state": "running",
            "restart_policy": "never"
        });
        assert!(ResourceSpec::decode(ResourceKind::Process, &spec).is_err());
    }

    #[test]
    fn service_spec_rejects_option_like_unit_names() {
        let spec = serde_json::json!({
            "unit": "--help.service",
            "enabled": false,
            "state": "stopped"
        });
        assert!(ResourceSpec::decode(ResourceKind::Service, &spec).is_err());
    }

    #[test]
    fn process_spec_requires_absolute_executable_and_rejects_shell_field() {
        let relative = serde_json::json!({
            "executable": "bin/server",
            "args": [],
            "environment": {},
            "working_directory": null,
            "state": "running",
            "restart_policy": "on_failure"
        });
        assert!(ResourceSpec::decode(ResourceKind::Process, &relative).is_err());

        let absolute = serde_json::json!({
            "executable": "/usr/bin/server",
            "args": ["--port", "8080"],
            "environment": {"RUST_LOG": "info"},
            "working_directory": "/srv/server",
            "state": "running",
            "restart_policy": "on_failure"
        });
        assert!(ResourceSpec::decode(ResourceKind::Process, &absolute).is_ok());
    }

    #[test]
    fn proxy_routes_reject_credentials_and_parent_path_segments() {
        let mut spec = serde_json::json!({
            "host": "example.test",
            "path_prefix": "/api",
            "upstreams": ["https://origin.example.test:8443"],
            "algorithm": "round_robin"
        });
        assert!(ResourceSpec::decode(ResourceKind::ProxyRoute, &spec).is_ok());
        spec["upstreams"] = serde_json::json!(["https://user:secret@origin.example.test"]);
        assert!(ResourceSpec::decode(ResourceKind::ProxyRoute, &spec).is_err());
        spec["upstreams"] = serde_json::json!(["https://origin.example.test"]);
        spec["path_prefix"] = serde_json::json!("/api/../admin");
        assert!(ResourceSpec::decode(ResourceKind::ProxyRoute, &spec).is_err());
    }

    #[test]
    fn desired_resource_requires_valid_identity_revision_and_typed_spec() {
        let desired = DesiredResource {
            id: ResourceId("network:edge".into()),
            kind: ResourceKind::Network,
            revision: 1,
            spec: serde_json::json!({
                "interface": "eth0",
                "addresses": ["10.0.0.1/24"],
                "mtu": 1500
            }),
        };
        assert!(desired.validate().is_ok());

        let mut invalid = desired;
        invalid.revision = 0;
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn network_routes_validate_gateway_family_and_duplicate_entries() {
        let valid = serde_json::json!({
            "interface": "eth0",
            "addresses": [],
            "routes": [{
                "destination": "192.0.2.0/24",
                "gateway": "192.0.2.1",
                "metric": 10,
                "table": 100
            }],
            "mtu": null
        });
        assert!(ResourceSpec::decode(ResourceKind::Network, &valid).is_ok());

        let mut invalid = valid.clone();
        invalid["routes"][0]["gateway"] = serde_json::json!("2001:db8::1");
        assert!(ResourceSpec::decode(ResourceKind::Network, &invalid).is_err());
    }

    #[test]
    fn filesystem_specs_are_scoped_and_reject_path_traversal() {
        let valid = serde_json::json!({
            "path": "services/nginx.conf",
            "state": "present",
            "content": "worker_processes auto;",
            "mode": 384
        });
        assert!(ResourceSpec::decode(ResourceKind::Filesystem, &valid).is_ok());

        for path in [
            "/etc/passwd",
            "../outside",
            "services/../outside",
            "services//nginx.conf",
        ] {
            let mut invalid = valid.clone();
            invalid["path"] = serde_json::json!(path);
            assert!(
                ResourceSpec::decode(ResourceKind::Filesystem, &invalid).is_err(),
                "{path}"
            );
        }
    }

    #[test]
    fn cgroup_specs_require_complete_limits_and_safe_relative_paths() {
        let valid = serde_json::json!({
            "path": "workers/api",
            "state": "present",
            "memory_max_bytes": 536870912,
            "cpu_max_quota": 50000,
            "cpu_max_period": 100000,
            "pids_max": 128
        });
        assert!(ResourceSpec::decode(ResourceKind::Cgroup, &valid).is_ok());

        let mut invalid = valid.clone();
        invalid["cpu_max_period"] = serde_json::Value::Null;
        assert!(ResourceSpec::decode(ResourceKind::Cgroup, &invalid).is_err());
        invalid["path"] = serde_json::json!("../host");
        assert!(ResourceSpec::decode(ResourceKind::Cgroup, &invalid).is_err());
    }

    #[test]
    fn workload_specs_require_immutable_images_and_safe_port_bindings() {
        let valid = serde_json::json!({
            "runtime": "docker",
            "name": "eyval-api",
            "image": "registry.example.test/eyval/api",
            "image_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "state": "running",
            "ports": [{
                "host_ip": "127.0.0.1",
                "host_port": 8080,
                "container_port": 8080,
                "protocol": "tcp"
            }],
            "memory_max_bytes": 536870912,
            "cpu_quota_percent": 100,
            "pids_max": 128
        });
        assert!(ResourceSpec::decode(ResourceKind::Workload, &valid).is_ok());

        let mut invalid = valid.clone();
        invalid["image_digest"] = serde_json::json!("latest");
        assert!(ResourceSpec::decode(ResourceKind::Workload, &invalid).is_err());
        invalid = valid;
        invalid["ports"][0]["host_port"] = serde_json::json!(0);
        assert!(ResourceSpec::decode(ResourceKind::Workload, &invalid).is_err());
    }

    #[test]
    fn firewall_specs_are_restricted_to_the_eyval_owned_namespace() {
        let valid = serde_json::json!({
            "family": "ipv4",
            "table": "eyval_api",
            "chain": "eyval_input",
            "default_action": "drop",
            "rules": []
        });
        assert!(ResourceSpec::decode(ResourceKind::FirewallPolicy, &valid).is_ok());

        let mut invalid = valid;
        invalid["table"] = serde_json::json!("filter");
        assert!(ResourceSpec::decode(ResourceKind::FirewallPolicy, &invalid).is_err());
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
