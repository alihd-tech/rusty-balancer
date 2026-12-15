use std::{collections::BTreeMap, ffi::OsString, path::PathBuf, sync::Arc, time::Duration};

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
    binary: PathBuf,
    prefix: Vec<OsString>,
}

impl CommandWorkloadAdapter {
    pub fn docker() -> Self {
        Self {
            binary: find_binary(&["/usr/bin/docker", "/usr/local/bin/docker", "/bin/docker"]),
            prefix: Vec::new(),
        }
    }

    pub fn containerd() -> Self {
        Self {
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

    fn create_args(spec: &WorkloadSpec, resource_id: &str) -> Result<Vec<String>, HandlerError> {
        let (spec_json, spec_hash) = Self::labels(spec, resource_id)?;
        let image = format!(
            "{}@sha256:{}",
            spec.image,
            spec.image_digest.to_ascii_lowercase()
        );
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
            let host_ip = port.host_ip.unwrap_or_else(|| "127.0.0.1".parse().unwrap());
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

fn find_binary(paths: &[&str]) -> PathBuf {
    paths
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from(paths[0]))
}

impl WorkloadAdapter for CommandWorkloadAdapter {
    fn inspect(&self, name: &str) -> Result<Option<WorkloadSnapshot>, HandlerError> {
        let (success, stdout, stderr) = self.run(&[
            "inspect".into(),
            "--type".into(),
            "container".into(),
            "--format".into(),
            "{{json .}}".into(),
            name.into(),
        ])?;
        if !success {
            if stderr.contains("No such object")
                || stderr.contains("no such container")
                || stderr.contains("not found")
            {
                return Ok(None);
            }
            return Err(HandlerError::new(format!(
                "inspect managed workload: {}",
                stderr[..stderr.len().min(512)].replace(['\r', '\n'], " ")
            )));
        }
        let value: Value = serde_json::from_str(stdout.trim())
            .map_err(|_| HandlerError::new("container runtime returned invalid inspect JSON"))?;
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
        let container_id = value
            .get("Id")
            .and_then(Value::as_str)
            .or_else(|| value.get("ID").and_then(Value::as_str))
            .ok_or_else(|| HandlerError::new("container runtime omitted container ID"))?
            .to_owned();
        let running = value
            .get("State")
            .and_then(|value| value.get("Running"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        Ok(Some(WorkloadSnapshot {
            container_id,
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
