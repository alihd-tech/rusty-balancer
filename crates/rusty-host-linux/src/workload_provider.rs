use std::{
    collections::BTreeMap,
    ffi::OsString,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rusty_runtime::{
    fingerprint,
    handler::{HandlerError, HandlerFuture, OperationContext},
    model::{
        ObservedResource, ResourceKind, ResourceSpecType, TypedDesiredResource, WorkloadRuntime,
        WorkloadSpec, WorkloadState, WorkloadTransportProtocol,
    },
    ExecutionPlan, ResourceHandlerCapabilities, TargetIdentity, TargetScope, TypedResourceHandler,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::command;

const WORKLOAD_CAPABILITY: &str = "host.linux.container.runtime";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_OUTPUT: usize = 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WorkloadSnapshot {
    pub container_id: String,
    pub resource_id: String,
    pub spec: WorkloadSpec,
    pub running: bool,
}

pub trait WorkloadAdapter: Send + Sync {
    fn inspect(&self, name: &str) -> Result<Option<WorkloadSnapshot>, HandlerError>;
    fn create(&self, spec: &WorkloadSpec, resource_id: &str) -> Result<(), HandlerError>;
    fn start(&self, name: &str) -> Result<(), HandlerError>;
    fn stop(&self, name: &str) -> Result<(), HandlerError>;
    fn remove(&self, name: &str) -> Result<(), HandlerError>;
}

#[derive(Clone, Debug)]
pub struct CommandWorkloadAdapter {
    runtime: WorkloadRuntime,
    binary: PathBuf,
    prefix: Vec<OsString>,
}

impl CommandWorkloadAdapter {
    pub fn docker() -> Self {
        Self {
            runtime: WorkloadRuntime::Docker,
            binary: find_binary(&["/usr/bin/docker", "/usr/local/bin/docker", "/bin/docker"]),
            prefix: Vec::new(),
        }
    }

    pub fn containerd() -> Self {
        Self {
            runtime: WorkloadRuntime::Containerd,
            binary: find_binary(&["/usr/bin/nerdctl", "/usr/local/bin/nerdctl", "/bin/nerdctl"]),
            prefix: vec!["--address".into(), "/run/containerd/containerd.sock".into()],
        }
    }

    fn run(&self, args: &[String]) -> Result<(bool, String, String), HandlerError> {
        let mut owned = self.prefix.clone();
        owned.extend(args.iter().map(OsString::from));
        let output = command::run_os(&self.binary, &owned, COMMAND_TIMEOUT, MAX_OUTPUT).map_err(
            |error| HandlerError::new(format!("container runtime command failed: {error}")),
        )?;
        Ok((
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ))
    }

    fn require_success(&self, args: Vec<String>, operation: &str) -> Result<(), HandlerError> {
        let (success, _, stderr) = self.run(&args)?;
        if success {
            Ok(())
        } else {
            Err(HandlerError::new(format!(
                "container runtime {operation} failed: {}",
                stderr[..stderr.len().min(512)].replace(['\r', '\n'], " ")
            )))
        }
    }

    fn config_spec(spec: &WorkloadSpec) -> WorkloadSpec {
        let mut config = spec.clone();
        config.state = WorkloadState::Present;
        config
    }

    fn labels(spec: &WorkloadSpec, resource_id: &str) -> Result<(String, String), HandlerError> {
        let config = Self::config_spec(spec);
        let encoded = serde_json::to_vec(&config)
            .map_err(|_| HandlerError::new("could not encode managed workload specification"))?;
        let spec_json = URL_SAFE_NO_PAD.encode(encoded);
        let spec_hash = fingerprint(
            &serde_json::to_value(&config)
                .map_err(|_| HandlerError::new("could not fingerprint managed workload spec"))?,
        );
        let _ = resource_id;
        Ok((spec_json, spec_hash))
    }

    fn pinned_image(spec: &WorkloadSpec) -> String {
        format!(
            "{}@sha256:{}",
            spec.image,
            spec.image_digest.to_ascii_lowercase()
        )
    }

    fn verify_live_config(
        value: &Value,
        spec: &WorkloadSpec,
        native: Option<&Value>,
        nerdctl_ports: Option<&str>,
    ) -> Result<(), HandlerError> {
        let require = |ok, field| {
            if ok {
                Ok(())
            } else {
                Err(HandlerError::new(format!(
                    "managed workload live configuration differs or cannot be verified: {field}"
                )))
            }
        };
        let observed_image = value
            .pointer("/Config/Image")
            .and_then(Value::as_str)
            .and_then(pinned_reference);
        let expected_image = Self::pinned_image(spec);
        require(
            observed_image.is_some() && observed_image == pinned_reference(&expected_image),
            "image pin",
        )?;
        let expected_network = if spec.ports.is_empty() {
            "none"
        } else {
            "bridge"
        };
        let host = &value["HostConfig"];
        require(
            host["NetworkMode"].as_str() == Some(expected_network)
                && value
                    .pointer("/NetworkSettings/Networks")
                    .and_then(Value::as_object)
                    .is_some_and(|networks| {
                        networks.len() <= 1
                            && networks.keys().all(|name| {
                                name == expected_network
                                    || (native.is_some()
                                        && expected_network == "bridge"
                                        && name.starts_with("unknown-"))
                            })
                    }),
            "network",
        )?;
        require(
            host["ReadonlyRootfs"].as_bool() == Some(true),
            "read-only root",
        )?;
        require(
            host["Privileged"].as_bool() == Some(false),
            "privileged mode",
        )?;
        require(
            host["Memory"].as_u64() == Some(spec.memory_max_bytes.unwrap_or(0)),
            "memory limit",
        )?;
        require(
            match spec.pids_max {
                Some(limit) => host["PidsLimit"].as_u64() == Some(u64::from(limit)),
                None => host
                    .get("PidsLimit")
                    .is_some_and(|value| value.is_null() || matches!(value.as_i64(), Some(0 | -1))),
            },
            "PID limit",
        )?;

        // Docker represents --cpus in nanocpus; nerdctl projects CFS quota and period.
        let nano_cpus = host.get("NanoCpus").map(Value::as_u64).unwrap_or(Some(0));
        let quota = host["CpuQuota"].as_i64();
        let period = host["CpuPeriod"].as_u64();
        let expected_nano = u64::from(spec.cpu_quota_percent.unwrap_or(0)) * 10_000_000;
        require(
            match (nano_cpus, quota, period) {
                (Some(nano), Some(-1..=0), Some(_)) => nano == expected_nano,
                (Some(nano), Some(quota), Some(period)) if quota > 0 && period > 0 => {
                    expected_nano > 0
                        && (nano == 0 || nano == expected_nano)
                        && (quota as u128) * 1_000_000_000
                            == u128::from(period) * u128::from(expected_nano)
                }
                _ => false,
            },
            "CPU limit",
        )?;

        if let Some(native) = native {
            // nerdctl's Docker-compatible output omits SecurityOpt and synthesizes CapDrop.
            let process = native.pointer("/Spec/process").unwrap_or(&Value::Null);
            require(
                process["noNewPrivileges"].as_bool() == Some(true),
                "no-new-privileges",
            )?;
            require(
                process["capabilities"]
                    .as_object()
                    .is_some_and(|caps| caps.values().all(empty_array_or_null)),
                "capabilities",
            )?;
            require(
                native
                    .pointer("/Labels/nerdctl~1networks")
                    .and_then(Value::as_str)
                    .and_then(|value| serde_json::from_str::<Vec<String>>(value).ok())
                    .is_some_and(|networks| networks == [expected_network]),
                "configured networks",
            )?;
        } else {
            require(
                host.get("CapAdd").is_some_and(empty_array_or_null)
                    && host["CapDrop"].as_array().is_some_and(|caps| {
                        caps.len() == 1
                            && caps[0]
                                .as_str()
                                .is_some_and(|name| name.eq_ignore_ascii_case("ALL"))
                    }),
                "capabilities",
            )?;
            require(
                host["SecurityOpt"].as_array().is_some_and(|options| {
                    options.len() == 1
                        && options.iter().all(|option| {
                            matches!(
                                option.as_str(),
                                Some(
                                    "no-new-privileges"
                                        | "no-new-privileges=true"
                                        | "no-new-privileges:true"
                                )
                            )
                        })
                }),
                "no-new-privileges",
            )?;
        }

        let mut expected = spec
            .ports
            .iter()
            .map(|port| {
                let protocol = match port.protocol {
                    WorkloadTransportProtocol::Tcp => "tcp",
                    WorkloadTransportProtocol::Udp => "udp",
                };
                (
                    format!("{}/{protocol}", port.container_port),
                    SocketAddr::new(
                        port.host_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                        port.host_port,
                    ),
                )
            })
            .collect::<Vec<_>>();
        expected.sort_unstable();
        let actual = if let Some(ports) = nerdctl_ports {
            nerdctl_port_bindings(ports)
        } else {
            docker_port_bindings(host.get("PortBindings"))
        };
        require(
            actual.is_some_and(|mut bindings| {
                bindings.sort_unstable();
                bindings == expected
            }),
            "published port bindings",
        )
    }

    fn inspect_json(&self, args: &[String]) -> Result<Option<Value>, HandlerError> {
        let (success, stdout, stderr) = self.run(args)?;
        if !success {
            if stderr.contains("No such object")
                || stderr.contains("no such container")
                || stderr.contains("not found")
            {
                return Ok(None);
            }
            return Err(HandlerError::new(format!(
                "inspect managed workload: {}",
                stderr
                    .chars()
                    .take(512)
                    .collect::<String>()
                    .replace(['\r', '\n'], " ")
            )));
        }
        let value = serde_json::from_str(stdout.trim())
            .map_err(|_| HandlerError::new("container runtime returned invalid inspect JSON"))?;
        Ok(Some(value))
    }

    fn create_args(spec: &WorkloadSpec, resource_id: &str) -> Result<Vec<String>, HandlerError> {
        let (spec_json, spec_hash) = Self::labels(spec, resource_id)?;
        let image = Self::pinned_image(spec);
        let mut args = vec![
            "create".into(),
            "--name".into(),
            spec.name.clone(),
            "--label".into(),
            "eyval.managed=true".into(),
            "--label".into(),
            format!("eyval.resource-id={resource_id}"),
            "--label".into(),
            format!("eyval.spec-json={spec_json}"),
            "--label".into(),
            format!("eyval.spec-sha256={spec_hash}"),
            "--network".into(),
            if spec.ports.is_empty() {
                "none".into()
            } else {
                "bridge".into()
            },
            "--read-only".into(),
            "--cap-drop".into(),
            "ALL".into(),
            "--security-opt".into(),
            "no-new-privileges".into(),
        ];
        if let Some(value) = spec.memory_max_bytes {
            args.extend(["--memory".into(), value.to_string()]);
        }
        if let Some(value) = spec.cpu_quota_percent {
            args.extend(["--cpus".into(), format!("{:.2}", value as f64 / 100.0)]);
        }
        if let Some(value) = spec.pids_max {
            args.extend(["--pids-limit".into(), value.to_string()]);
        }
        for port in &spec.ports {
            let host_ip = port.host_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
            let host = if host_ip.is_ipv6() {
                format!("[{host_ip}]:{}", port.host_port)
            } else {
                format!("{host_ip}:{}", port.host_port)
            };
            let protocol = match port.protocol {
                WorkloadTransportProtocol::Tcp => "tcp",
                WorkloadTransportProtocol::Udp => "udp",
            };
            args.extend([
                "--publish".into(),
                format!("{host}:{}:{protocol}", port.container_port),
            ]);
        }
        args.push(image);
        Ok(args)
    }
}

// Normalize the default Docker Hub namespace and remove a decorative tag from a
// digest-pinned reference. The repository and digest still have to match.
fn pinned_reference(reference: &str) -> Option<(String, String)> {
    let (name, digest) = reference.rsplit_once("@sha256:")?;
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let tail = name.rsplit('/').next()?;
    let name = tail.split_once(':').map_or(name, |(stem, _)| {
        &name[..name.len() - tail.len() + stem.len()]
    });
    let first = name.split('/').next()?;
    let repository = if let Some(suffix) = name
        .strip_prefix("docker.io/")
        .or_else(|| name.strip_prefix("index.docker.io/"))
    {
        if suffix.contains('/') {
            format!("docker.io/{suffix}")
        } else {
            format!("docker.io/library/{suffix}")
        }
    } else if name.contains('/') && (first.contains(['.', ':']) || first == "localhost") {
        name.to_owned()
    } else if name.contains('/') {
        format!("docker.io/{name}")
    } else {
        format!("docker.io/library/{name}")
    };
    Some((repository, digest.to_ascii_lowercase()))
}

fn inspect_id(value: &Value) -> Option<&str> {
    value
        .get("Id")
        .or_else(|| value.get("ID"))
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty() && !id.starts_with('-'))
}

fn empty_array_or_null(value: &Value) -> bool {
    value.is_null() || value.as_array().is_some_and(Vec::is_empty)
}

fn docker_port_bindings(value: Option<&Value>) -> Option<Vec<(String, SocketAddr)>> {
    let value = value?;
    if value.is_null() {
        return Some(Vec::new());
    }
    let mut result = Vec::new();
    for (container, bindings) in value.as_object()? {
        for binding in bindings.as_array()? {
            let ip = binding["HostIp"].as_str()?.parse().ok()?;
            let port = binding["HostPort"].as_str()?.parse().ok()?;
            result.push((container.clone(), SocketAddr::new(ip, port)));
        }
    }
    Some(result)
}

fn nerdctl_port_bindings(ports: &str) -> Option<Vec<(String, SocketAddr)>> {
    ports
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let (container, address) = line.split_once(" -> ")?;
            // nerdctl prints IPv6 without brackets (unlike SocketAddr's display).
            let (ip, port) = address.rsplit_once(':')?;
            let ip = ip
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse()
                .ok()?;
            Some((
                container.to_owned(),
                SocketAddr::new(ip, port.parse().ok()?),
            ))
        })
        .collect()
}

fn find_binary(paths: &[&str]) -> PathBuf {
    paths
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from(paths[0]))
}

impl WorkloadAdapter for CommandWorkloadAdapter {
    fn inspect(&self, name: &str) -> Result<Option<WorkloadSnapshot>, HandlerError> {
        let Some(value) = self.inspect_json(&[
            "inspect".into(),
            "--type".into(),
            "container".into(),
            "--format".into(),
            "{{json .}}".into(),
            name.into(),
        ])?
        else {
            return Ok(None);
        };
        let labels = value
            .get("Config")
            .and_then(|value| value.get("Labels"))
            .and_then(Value::as_object)
            .ok_or_else(|| HandlerError::new("container runtime omitted container labels"))?;
        if labels.get("eyval.managed").and_then(Value::as_str) != Some("true") {
            return Err(HandlerError::new(
                "container name is occupied by a workload not managed by Eyval",
            ));
        }
        let resource_id = labels
            .get("eyval.resource-id")
            .and_then(Value::as_str)
            .ok_or_else(|| HandlerError::new("managed container omitted its resource identity"))?;
        let encoded = labels
            .get("eyval.spec-json")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                HandlerError::new("managed container omitted its reversible spec snapshot")
            })?;
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| HandlerError::new("managed container spec snapshot is invalid"))?;
        let spec: WorkloadSpec = serde_json::from_slice(&bytes)
            .map_err(|_| HandlerError::new("managed container spec snapshot cannot be decoded"))?;
        let stored_hash = labels
            .get("eyval.spec-sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| HandlerError::new("managed container omitted its spec fingerprint"))?;
        if spec.state != WorkloadState::Present
            || spec.validate().is_err()
            || stored_hash
                != fingerprint(
                    &serde_json::to_value(&spec).map_err(|_| {
                        HandlerError::new("could not fingerprint stored workload spec")
                    })?,
                )
        {
            return Err(HandlerError::new(
                "managed container spec snapshot failed its integrity check",
            ));
        }
        if spec.name != name || spec.runtime != self.runtime {
            return Err(HandlerError::new(
                "managed workload identity does not match the runtime lookup",
            ));
        }
        let live_name = value
            .get("Name")
            .and_then(Value::as_str)
            .map(|name| name.strip_prefix('/').unwrap_or(name));
        if live_name != Some(name) {
            return Err(HandlerError::new(
                "container runtime returned a different container name",
            ));
        }
        let container_id = inspect_id(&value)
            .ok_or_else(|| HandlerError::new("container runtime omitted container ID"))?;
        let running = value
            .pointer("/State/Running")
            .and_then(Value::as_bool)
            .ok_or_else(|| HandlerError::new("container runtime omitted running state"))?;
        // The labels preserve what we could safely recreate; they do not prove actual
        // configuration. Refuse to converge or replace out-of-band configuration that
        // we cannot restore from the recorded snapshot.
        let (native, ports) = if self.runtime == WorkloadRuntime::Containerd {
            let native = self
                .inspect_json(&[
                    "inspect".into(),
                    "--type".into(),
                    "container".into(),
                    "--mode".into(),
                    "native".into(),
                    "--format".into(),
                    "{{json .}}".into(),
                    container_id.into(),
                ])?
                .filter(|value| inspect_id(value) == Some(container_id))
                .ok_or_else(|| {
                    HandlerError::new("cannot verify nerdctl native workload identity")
                })?;
            // nerdctl's compatible inspect omits configured bindings for stopped containers.
            let (success, ports, _) = self.run(&["port".into(), container_id.into()])?;
            if !success {
                return Err(HandlerError::new(
                    "cannot verify nerdctl published port bindings",
                ));
            }
            (Some(native), Some(ports))
        } else {
            (None, None)
        };
        Self::verify_live_config(&value, &spec, native.as_ref(), ports.as_deref())?;
        Ok(Some(WorkloadSnapshot {
            container_id: container_id.to_owned(),
            resource_id: resource_id.to_owned(),
            spec,
            running,
        }))
    }

    fn create(&self, spec: &WorkloadSpec, resource_id: &str) -> Result<(), HandlerError> {
        self.require_success(Self::create_args(spec, resource_id)?, "create")?;
        Ok(())
    }

    fn start(&self, name: &str) -> Result<(), HandlerError> {
        self.require_success(vec!["start".into(), name.into()], "start")
    }

    fn stop(&self, name: &str) -> Result<(), HandlerError> {
        self.require_success(
            vec!["stop".into(), "--time".into(), "10".into(), name.into()],
            "stop",
        )
    }

    fn remove(&self, name: &str) -> Result<(), HandlerError> {
        self.require_success(vec!["rm".into(), "--force".into(), name.into()], "remove")
    }
}

#[derive(Clone)]
pub struct WorkloadHandler {
    docker: Arc<dyn WorkloadAdapter>,
    containerd: Arc<dyn WorkloadAdapter>,
}

impl Default for WorkloadHandler {
    fn default() -> Self {
        Self::new(
            Arc::new(CommandWorkloadAdapter::docker()),
            Arc::new(CommandWorkloadAdapter::containerd()),
        )
    }
}

impl WorkloadHandler {
    pub fn new(docker: Arc<dyn WorkloadAdapter>, containerd: Arc<dyn WorkloadAdapter>) -> Self {
        Self { docker, containerd }
    }

    fn adapter(&self, runtime: WorkloadRuntime) -> &Arc<dyn WorkloadAdapter> {
        match runtime {
            WorkloadRuntime::Docker => &self.docker,
            WorkloadRuntime::Containerd => &self.containerd,
        }
    }

    fn config_spec(spec: &WorkloadSpec) -> WorkloadSpec {
        CommandWorkloadAdapter::config_spec(spec)
    }

    fn observed(
        snapshot: WorkloadSnapshot,
        desired: &TypedDesiredResource<WorkloadSpec>,
    ) -> Result<ObservedResource, HandlerError> {
        if snapshot.resource_id != desired.id.0 {
            return Err(HandlerError::new(
                "container name is managed by a different Eyval resource",
            ));
        }
        let spec_fingerprint =
            fingerprint(&serde_json::to_value(&snapshot.spec).unwrap_or(Value::Null));
        let attribute_value = json!({
            "name": desired.spec.name,
            "container_id": snapshot.container_id,
            "resource_id": snapshot.resource_id,
            "spec": snapshot.spec,
            "spec_fingerprint": spec_fingerprint,
            "running": snapshot.running,
            "runtime": format!("{:?}", desired.spec.runtime).to_ascii_lowercase()
        });
        let attributes = attribute_value
            .as_object()
            .expect("workload observation attributes are an object")
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<BTreeMap<_, _>>();
        Ok(ObservedResource {
            id: desired.id.clone(),
            kind: ResourceKind::Workload,
            fingerprint: fingerprint(&attribute_value),
            healthy: true,
            attributes,
        })
    }

    fn target(desired: &TypedDesiredResource<WorkloadSpec>) -> TargetIdentity {
        TargetIdentity::new(
            ResourceKind::Workload,
            desired.id.clone(),
            "host",
            TargetScope::Host,
        )
    }

    fn inspect(
        &self,
        desired: &TypedDesiredResource<WorkloadSpec>,
    ) -> Result<Option<WorkloadSnapshot>, HandlerError> {
        self.adapter(desired.spec.runtime)
            .inspect(&desired.spec.name)
    }

    fn desired_config_matches(
        current: &WorkloadSnapshot,
        desired: &TypedDesiredResource<WorkloadSpec>,
    ) -> bool {
        current.resource_id == desired.id.0 && current.spec == Self::config_spec(&desired.spec)
    }

    fn desired_state_matches(
        current: &WorkloadSnapshot,
        desired: &TypedDesiredResource<WorkloadSpec>,
    ) -> bool {
        Self::desired_config_matches(current, desired)
            && match desired.spec.state {
                WorkloadState::Present => true,
                WorkloadState::Running => current.running,
                WorkloadState::Stopped => !current.running,
                WorkloadState::Absent => false,
            }
    }

    fn restore_snapshot(
        &self,
        runtime: WorkloadRuntime,
        name: &str,
        resource_id: &str,
        snapshot: &WorkloadSnapshot,
    ) -> Result<(), HandlerError> {
        let adapter = self.adapter(runtime);
        if let Some(current) = adapter.inspect(name)? {
            if current.running {
                adapter.stop(name)?;
            }
            adapter.remove(name)?;
        }
        adapter.create(&snapshot.spec, resource_id)?;
        if snapshot.running {
            adapter.start(name)?;
        }
        Ok(())
    }
}

impl TypedResourceHandler for WorkloadHandler {
    type Spec = WorkloadSpec;

    fn capabilities(&self) -> ResourceHandlerCapabilities {
        ResourceHandlerCapabilities {
            kind: ResourceKind::Workload,
            schema_version: WorkloadSpec::SCHEMA_VERSION,
            can_observe: true,
            can_apply: true,
            can_rollback: true,
            supported_platforms: vec!["linux".into()],
            required_host_capabilities: vec![WORKLOAD_CAPABILITY.into()],
        }
    }

    fn is_converged(
        &self,
        desired: &TypedDesiredResource<Self::Spec>,
        observed: Option<&ObservedResource>,
    ) -> bool {
        if desired.spec.state == WorkloadState::Absent {
            return observed.is_none();
        }
        let Some(observed) = observed else {
            return false;
        };
        if !observed.healthy
            || observed
                .attributes
                .get("resource_id")
                .and_then(Value::as_str)
                != Some(desired.id.0.as_str())
            || observed.attributes.get("name").and_then(Value::as_str)
                != Some(desired.spec.name.as_str())
        {
            return false;
        }
        let expected_spec = fingerprint(
            &serde_json::to_value(Self::config_spec(&desired.spec)).unwrap_or(Value::Null),
        );
        if observed
            .attributes
            .get("spec_fingerprint")
            .and_then(Value::as_str)
            != Some(expected_spec.as_str())
        {
            return false;
        }
        let Some(running) = observed.attributes.get("running").and_then(Value::as_bool) else {
            return false;
        };
        match desired.spec.state {
            WorkloadState::Present => true,
            WorkloadState::Running => running,
            WorkloadState::Stopped => !running,
            WorkloadState::Absent => false,
        }
    }

    fn observe<'a>(
        &'a self,
        desired: &'a TypedDesiredResource<Self::Spec>,
        _context: &'a OperationContext,
    ) -> HandlerFuture<'a, Option<ObservedResource>> {
        Box::pin(async move {
            self.inspect(desired)?
                .map(|snapshot| Self::observed(snapshot, desired))
                .transpose()
        })
    }

    fn plan(
        &self,
        desired: &TypedDesiredResource<Self::Spec>,
        before: Option<&ObservedResource>,
    ) -> Result<ExecutionPlan, HandlerError> {
        if let Some(before) = before {
            if before.id != desired.id || before.kind != ResourceKind::Workload || !before.healthy {
                return Err(HandlerError::new(
                    "observed workload identity or health is invalid",
                ));
            }
            if before.attributes.get("name").and_then(Value::as_str)
                != Some(desired.spec.name.as_str())
            {
                return Err(HandlerError::new(
                    "observed workload name does not match desired name",
                ));
            }
        }
        Ok(ExecutionPlan {
            summary: format!(
                "reconcile {:?} workload {}",
                desired.spec.runtime, desired.spec.name
            ),
            reversible: true,
            required_host_capabilities: vec![
                WORKLOAD_CAPABILITY.into(),
                match desired.spec.runtime {
                    WorkloadRuntime::Docker => "host.linux.container.docker".into(),
                    WorkloadRuntime::Containerd => "host.linux.container.containerd".into(),
                },
            ],
            target: Self::target(desired),
        })
    }

    fn apply<'a>(
        &'a self,
        desired: &'a TypedDesiredResource<Self::Spec>,
        _plan: &'a ExecutionPlan,
        before: Option<&'a ObservedResource>,
        context: &'a OperationContext,
    ) -> HandlerFuture<'a, ()> {
        Box::pin(async move {
            if context.target.as_ref() != Some(&Self::target(desired)) {
                return Err(HandlerError::new(
                    "workload host target changed after planning",
                ));
            }
            let adapter = self.adapter(desired.spec.runtime);
            let current = adapter.inspect(&desired.spec.name)?;
            let matches_before = match (current.as_ref(), before) {
                (None, None) => true,
                (Some(snapshot), Some(before)) => {
                    let before_spec: WorkloadSpec = serde_json::from_value(
                        before
                            .attributes
                            .get("spec")
                            .cloned()
                            .unwrap_or(Value::Null),
                    )
                    .map_err(|_| HandlerError::new("captured workload spec snapshot is invalid"))?;
                    snapshot.resource_id
                        == before
                            .attributes
                            .get("resource_id")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                        && snapshot.container_id
                            == before
                                .attributes
                                .get("container_id")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                        && snapshot.spec == before_spec
                        && snapshot.running
                            == before
                                .attributes
                                .get("running")
                                .and_then(Value::as_bool)
                                .unwrap_or(false)
                }
                _ => false,
            };
            if !matches_before {
                return Err(HandlerError::new(
                    "workload changed after planning; refusing concurrent mutation",
                ));
            }

            if desired.spec.state == WorkloadState::Absent {
                if let Some(snapshot) = current.as_ref() {
                    if snapshot.running {
                        adapter.stop(&desired.spec.name)?;
                    }
                    adapter.remove(&desired.spec.name)?;
                }
                return Ok(());
            }

            let desired_config = Self::config_spec(&desired.spec);
            let needs_recreate = current
                .as_ref()
                .is_some_and(|snapshot| !Self::desired_config_matches(snapshot, desired));
            if needs_recreate {
                adapter.stop(&desired.spec.name)?;
                adapter.remove(&desired.spec.name)?;
            }
            if current.is_none() || needs_recreate {
                adapter.create(&desired_config, &desired.id.0)?;
            }
            let after_create = adapter.inspect(&desired.spec.name)?.ok_or_else(|| {
                HandlerError::new("container runtime did not retain the created workload")
            })?;
            match desired.spec.state {
                WorkloadState::Running if !after_create.running => {
                    adapter.start(&desired.spec.name)?
                }
                WorkloadState::Stopped if after_create.running => {
                    adapter.stop(&desired.spec.name)?
                }
                WorkloadState::Present => {}
                WorkloadState::Running | WorkloadState::Stopped | WorkloadState::Absent => {}
            }
            let verified = adapter
                .inspect(&desired.spec.name)?
                .ok_or_else(|| HandlerError::new("workload disappeared during verification"))?;
            if !Self::desired_state_matches(&verified, desired) {
                return Err(HandlerError::new(
                    "container runtime did not converge to the requested workload state",
                ));
            }
            Ok(())
        })
    }

    fn rollback<'a>(
        &'a self,
        desired: &'a TypedDesiredResource<Self::Spec>,
        before: Option<&'a ObservedResource>,
        context: &'a OperationContext,
    ) -> HandlerFuture<'a, ()> {
        Box::pin(async move {
            if context.target.as_ref() != Some(&Self::target(desired)) {
                return Err(HandlerError::new(
                    "workload host target changed before rollback",
                ));
            }
            let adapter = self.adapter(desired.spec.runtime);
            let current = adapter.inspect(&desired.spec.name)?;
            match before {
                Some(before) => {
                    let previous_spec: WorkloadSpec = serde_json::from_value(
                        before
                            .attributes
                            .get("spec")
                            .cloned()
                            .unwrap_or(Value::Null),
                    )
                    .map_err(|_| HandlerError::new("captured workload spec snapshot is invalid"))?;
                    let previous = WorkloadSnapshot {
                        container_id: before
                            .attributes
                            .get("container_id")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        resource_id: before
                            .attributes
                            .get("resource_id")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        spec: previous_spec,
                        running: before
                            .attributes
                            .get("running")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    };
                    if current.as_ref().is_some_and(|value| {
                        value.resource_id == previous.resource_id
                            && value.spec == previous.spec
                            && value.running == previous.running
                    }) {
                        return Ok(());
                    }
                    if current.as_ref().is_some_and(|value| {
                        value.resource_id != desired.id.0
                            || (value.spec != Self::config_spec(&desired.spec)
                                && value.spec != previous.spec)
                    }) {
                        return Err(HandlerError::new(
                            "workload name or spec changed outside this operation; refusing rollback",
                        ));
                    }
                    self.restore_snapshot(
                        desired.spec.runtime,
                        &desired.spec.name,
                        &desired.id.0,
                        &previous,
                    )?;
                }
                None => {
                    if let Some(current) = current {
                        if !Self::desired_config_matches(&current, desired) {
                            return Err(HandlerError::new(
                                "new workload changed outside this operation; refusing rollback",
                            ));
                        }
                        if current.running {
                            adapter.stop(&desired.spec.name)?;
                        }
                        adapter.remove(&desired.spec.name)?;
                    }
                }
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusty_runtime::{
        handler::{ExecutionPrincipal, OperationContext},
        model::{ResourceId, WorkloadPort, WorkloadTransportProtocol},
        transaction::OperationAction,
    };
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    };

    #[derive(Default)]
    struct FakeWorkloadAdapter {
        current: Mutex<Option<WorkloadSnapshot>>,
        fail_start_once: AtomicBool,
        next_id: Mutex<u64>,
    }

    impl WorkloadAdapter for FakeWorkloadAdapter {
        fn inspect(&self, _name: &str) -> Result<Option<WorkloadSnapshot>, HandlerError> {
            Ok(self.current.lock().unwrap().clone())
        }

        fn create(&self, spec: &WorkloadSpec, resource_id: &str) -> Result<(), HandlerError> {
            let mut next = self.next_id.lock().unwrap();
            *next += 1;
            *self.current.lock().unwrap() = Some(WorkloadSnapshot {
                container_id: format!("container-{}", *next),
                resource_id: resource_id.to_owned(),
                spec: CommandWorkloadAdapter::config_spec(spec),
                running: false,
            });
            Ok(())
        }

        fn start(&self, _name: &str) -> Result<(), HandlerError> {
            if self.fail_start_once.swap(false, Ordering::SeqCst) {
                return Err(HandlerError::new("injected workload start failure"));
            }
            if let Some(snapshot) = self.current.lock().unwrap().as_mut() {
                snapshot.running = true;
            }
            Ok(())
        }

        fn stop(&self, _name: &str) -> Result<(), HandlerError> {
            if let Some(snapshot) = self.current.lock().unwrap().as_mut() {
                snapshot.running = false;
            }
            Ok(())
        }

        fn remove(&self, _name: &str) -> Result<(), HandlerError> {
            *self.current.lock().unwrap() = None;
            Ok(())
        }
    }

    fn spec(digest: &str, state: WorkloadState) -> WorkloadSpec {
        WorkloadSpec {
            runtime: WorkloadRuntime::Docker,
            name: "eyval-api".into(),
            image: "registry.example.test/eyval/api".into(),
            image_digest: digest.into(),
            state,
            ports: vec![WorkloadPort {
                host_ip: Some("127.0.0.1".parse().unwrap()),
                host_port: 8080,
                container_port: 8080,
                protocol: WorkloadTransportProtocol::Tcp,
            }],
            memory_max_bytes: Some(536870912),
            cpu_quota_percent: Some(100),
            pids_max: Some(128),
        }
    }

    fn desired(digest: &str, state: WorkloadState) -> TypedDesiredResource<WorkloadSpec> {
        TypedDesiredResource {
            id: ResourceId("workload-api".into()),
            revision: 1,
            spec: spec(digest, state),
        }
    }

    fn context(
        desired: &TypedDesiredResource<WorkloadSpec>,
        target: TargetIdentity,
    ) -> OperationContext {
        OperationContext {
            operation_id: "workload-op".into(),
            idempotency_key: "workload-idem".into(),
            action: OperationAction::Apply,
            principal: ExecutionPrincipal::system(),
            resource_id: desired.id.clone(),
            revision: desired.revision,
            host_context: None,
            target: Some(target),
        }
    }

    fn live_inspect_fixture(spec: &WorkloadSpec) -> Value {
        let (encoded, fingerprint) = CommandWorkloadAdapter::labels(spec, "workload-api").unwrap();
        json!({
            "Id": "fixture-container",
            "Name": "/eyval-api",
            "State": {"Running": true},
            "Config": {
                "Image": CommandWorkloadAdapter::pinned_image(spec),
                "Labels": {
                    "eyval.managed": "true",
                    "eyval.resource-id": "workload-api",
                    "eyval.spec-json": encoded,
                    "eyval.spec-sha256": fingerprint
                }
            },
            "HostConfig": {
                "NetworkMode": "bridge",
                "ReadonlyRootfs": true,
                "Privileged": false,
                "Memory": 536870912,
                "NanoCpus": 1000000000,
                "CpuQuota": 0,
                "CpuPeriod": 0,
                "PidsLimit": 128,
                "CapAdd": null,
                "CapDrop": ["ALL"],
                "SecurityOpt": ["no-new-privileges:true"],
                "PortBindings": {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]}
            },
            "NetworkSettings": {"Networks": {"bridge": {}}}
        })
    }

    #[test]
    fn unchanged_labels_do_not_mask_docker_configuration_drift() {
        let spec = spec(&"a".repeat(64), WorkloadState::Present);
        let expected = live_inspect_fixture(&spec);
        CommandWorkloadAdapter::verify_live_config(&expected, &spec, None, None).unwrap();

        for (field, replacement, error_field) in [
            (
                "/Config/Image",
                json!("registry.example.test/other:latest"),
                "image pin",
            ),
            ("/HostConfig/Memory", json!(1), "memory limit"),
            ("/HostConfig/NanoCpus", json!(500000000), "CPU limit"),
            ("/HostConfig/PidsLimit", json!(256), "PID limit"),
            ("/HostConfig/ReadonlyRootfs", json!(false), "read-only root"),
            ("/HostConfig/Privileged", json!(true), "privileged mode"),
            ("/HostConfig/CapDrop", json!([]), "capabilities"),
            ("/HostConfig/SecurityOpt", json!([]), "no-new-privileges"),
            (
                "/HostConfig/PortBindings",
                json!({}),
                "published port bindings",
            ),
            (
                "/NetworkSettings/Networks",
                json!({"bridge": {}, "other": {}}),
                "network",
            ),
        ] {
            let mut observed = expected.clone();
            *observed.pointer_mut(field).unwrap() = replacement;
            assert_eq!(observed["Config"]["Labels"], expected["Config"]["Labels"]);
            let error = CommandWorkloadAdapter::verify_live_config(&observed, &spec, None, None)
                .unwrap_err();
            assert!(error.to_string().contains(error_field), "{field}: {error}");
        }

        let mut missing = expected;
        missing["HostConfig"]
            .as_object_mut()
            .unwrap()
            .remove("Memory");
        assert!(CommandWorkloadAdapter::verify_live_config(&missing, &spec, None, None).is_err());
    }

    #[test]
    fn nerdctl_uses_native_security_and_runtime_ports_not_compatible_placeholders() {
        let mut spec = spec(&"a".repeat(64), WorkloadState::Present);
        spec.runtime = WorkloadRuntime::Containerd;
        spec.image = "alpine".into();
        let mut compatible = live_inspect_fixture(&spec);
        compatible["Config"]["Image"] = json!(format!(
            "docker.io/library/alpine@sha256:{}",
            "a".repeat(64)
        ));
        let host = compatible["HostConfig"].as_object_mut().unwrap();
        host.remove("NanoCpus");
        host.remove("SecurityOpt");
        host.insert("CpuQuota".into(), json!(100000));
        host.insert("CpuPeriod".into(), json!(100000));
        host.insert("PortBindings".into(), Value::Null);
        compatible["State"]["Running"] = json!(false);
        compatible["NetworkSettings"]["Networks"] = json!({});
        let mut native = json!({
            "Labels": {"nerdctl/networks": "[\"bridge\"]"},
            "Spec": {"process": {"noNewPrivileges": true, "capabilities": {}}}
        });
        let ports = "8080/tcp -> 127.0.0.1:8080\n";
        assert_eq!(
            nerdctl_port_bindings("8080/tcp -> ::1:8080\n"),
            Some(vec![("8080/tcp".to_owned(), "[::1]:8080".parse().unwrap())])
        );
        CommandWorkloadAdapter::verify_live_config(&compatible, &spec, Some(&native), Some(ports))
            .unwrap();
        assert!(CommandWorkloadAdapter::verify_live_config(
            &compatible,
            &spec,
            Some(&native),
            Some("8080/tcp -> 127.0.0.1:8081"),
        )
        .is_err());
        native["Spec"]["process"]["capabilities"]["bounding"] = json!(["CAP_CHOWN"]);
        assert!(CommandWorkloadAdapter::verify_live_config(
            &compatible,
            &spec,
            Some(&native),
            Some(ports),
        )
        .is_err());
    }

    #[test]
    fn unbound_workload_accepts_explicitly_unlimited_inspect_values() {
        let mut spec = spec(&"a".repeat(64), WorkloadState::Present);
        spec.ports.clear();
        spec.memory_max_bytes = None;
        spec.cpu_quota_percent = None;
        spec.pids_max = None;
        let mut observed = live_inspect_fixture(&spec);
        observed["HostConfig"]["NetworkMode"] = json!("none");
        observed["HostConfig"]["Memory"] = json!(0);
        observed["HostConfig"]["NanoCpus"] = json!(0);
        observed["HostConfig"]["PidsLimit"] = Value::Null;
        observed["HostConfig"]["PortBindings"] = Value::Null;
        observed["NetworkSettings"]["Networks"] = json!({"none": {}});
        CommandWorkloadAdapter::verify_live_config(&observed, &spec, None, None).unwrap();
    }

    #[tokio::test]
    async fn rollback_removes_a_new_workload_after_start_failure() {
        let adapter = Arc::new(FakeWorkloadAdapter::default());
        adapter.fail_start_once.store(true, Ordering::SeqCst);
        let handler = WorkloadHandler::new(adapter.clone(), adapter.clone());
        let desired = desired(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            WorkloadState::Running,
        );
        let initial_context = OperationContext {
            operation_id: "workload-op".into(),
            idempotency_key: "workload-idem".into(),
            action: OperationAction::Apply,
            principal: ExecutionPrincipal::system(),
            resource_id: desired.id.clone(),
            revision: desired.revision,
            host_context: None,
            target: None,
        };
        let before = handler.observe(&desired, &initial_context).await.unwrap();
        assert!(before.is_none());
        let plan = handler.plan(&desired, before.as_ref()).unwrap();
        let context = context(&desired, plan.target.clone());

        assert!(handler
            .apply(&desired, &plan, before.as_ref(), &context)
            .await
            .is_err());
        assert!(adapter.current.lock().unwrap().is_some());
        handler
            .rollback(&desired, before.as_ref(), &context)
            .await
            .unwrap();
        assert!(adapter.current.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn rollback_recreates_the_previous_workload_after_failed_replacement() {
        let adapter = Arc::new(FakeWorkloadAdapter::default());
        let old_spec = spec(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            WorkloadState::Present,
        );
        adapter.create(&old_spec, "workload-api").unwrap();
        adapter.start("eyval-api").unwrap();

        let handler = WorkloadHandler::new(adapter.clone(), adapter.clone());
        let desired = desired(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            WorkloadState::Running,
        );
        let initial_context = OperationContext {
            operation_id: "workload-op".into(),
            idempotency_key: "workload-idem".into(),
            action: OperationAction::Apply,
            principal: ExecutionPrincipal::system(),
            resource_id: desired.id.clone(),
            revision: desired.revision,
            host_context: None,
            target: None,
        };
        let before = handler.observe(&desired, &initial_context).await.unwrap();
        assert!(before.is_some());
        let plan = handler.plan(&desired, before.as_ref()).unwrap();
        let context = context(&desired, plan.target.clone());
        adapter.fail_start_once.store(true, Ordering::SeqCst);

        assert!(handler
            .apply(&desired, &plan, before.as_ref(), &context)
            .await
            .is_err());
        handler
            .rollback(&desired, before.as_ref(), &context)
            .await
            .unwrap();

        let restored = adapter.current.lock().unwrap().clone().unwrap();
        assert_eq!(restored.spec.image_digest, old_spec.image_digest);
        assert!(restored.running);
    }
}
