use crate::command;
use rusty_runtime::{
    fingerprint, ExecutionPlan, HandlerError, HandlerFuture, ObservedResource,
    ProcessSpec, ResourceHandlerCapabilities, ResourceKind, ResourceSpecType,
    RestartPolicy, ServiceSpec, ServiceState, TargetIdentity, TargetScope,
    TypedDesiredResource, TypedResourceHandler,
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

const SYSTEMD_CAPABILITY: &str = "host.linux.service_manager.systemd";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_COMMAND_OUTPUT: usize = 8 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemdUnitState {
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub unit_file_state: String,
    pub invocation_id: Option<String>,
    pub description: String,
}

impl SystemdUnitState {
    fn enabled(&self) -> bool {
        matches!(
            self.unit_file_state.as_str(),
            "enabled" | "enabled-runtime" | "linked" | "linked-runtime" | "alias" | "alias-runtime"
        )
    }

    fn service_state(&self) -> Result<ServiceState, HandlerError> {
        match self.active_state.as_str() {
            "active" => Ok(ServiceState::Running),
            "inactive" => Ok(ServiceState::Stopped),
            "failed" => Err(HandlerError::new(
                "systemd unit is failed; explicit service recovery is required",
            )),
            other => Err(HandlerError::new(format!(
                "systemd unit is in a transitional or unsupported state: {other}"
            ))),
        }
    }
}

/// Narrow service-manager contract. Implementations receive unit names and
/// typed state changes only; arbitrary systemctl arguments are never exposed.
pub trait SystemdExecutor: Send + Sync {
    fn inspect(&self, unit: &str) -> Result<Option<SystemdUnitState>, HandlerError>;
    fn set_enabled(&self, unit: &str, enabled: bool) -> Result<(), HandlerError>;
    fn set_running(&self, unit: &str, running: bool) -> Result<(), HandlerError>;
}

/// Additional typed operation for creating a managed native process unit.
pub trait SystemdProcessExecutor: SystemdExecutor {
    fn start_process(
        &self,
        unit: &str,
        spec: &ProcessSpec,
        config_fingerprint: &str,
    ) -> Result<(), HandlerError>;
}

#[derive(Clone, Debug)]
pub struct SystemdCommandExecutor {
    systemctl_path: PathBuf,
    systemd_run_path: PathBuf,
    timeout: Duration,
}

impl Default for SystemdCommandExecutor {
    fn default() -> Self {
        Self {
            systemctl_path: PathBuf::from("/usr/bin/systemctl"),
            systemd_run_path: PathBuf::from("/usr/bin/systemd-run"),
            timeout: COMMAND_TIMEOUT,
        }
    }
}

impl SystemdCommandExecutor {
    pub fn with_path(path: impl Into<PathBuf>) -> Self {
        Self {
            systemctl_path: path.into(),
            systemd_run_path: PathBuf::from("/usr/bin/systemd-run"),
            timeout: COMMAND_TIMEOUT,
        }
    }

    pub fn with_paths(
        systemctl_path: impl Into<PathBuf>,
        systemd_run_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            systemctl_path: systemctl_path.into(),
            systemd_run_path: systemd_run_path.into(),
            timeout: COMMAND_TIMEOUT,
        }
    }

    fn invoke(&self, args: &[&str]) -> Result<command::CommandOutput, HandlerError> {
        command::run(&self.systemctl_path, args, self.timeout, MAX_COMMAND_OUTPUT)
            .map_err(|error| HandlerError::new(format!("systemctl execution failed: {error}")))
    }

    fn action(&self, action: &str, unit: &str) -> Result<(), HandlerError> {
        let output = self.invoke(&["--system", "--no-pager", "--no-ask-password", action, unit])?;
        if output.status.success() {
            Ok(())
        } else {
            Err(HandlerError::new(format!(
                "systemctl {action} failed for {unit}: {}",
                bounded_stderr(&output.stderr)
            )))
        }
    }
}

impl SystemdExecutor for SystemdCommandExecutor {
    fn inspect(&self, unit: &str) -> Result<Option<SystemdUnitState>, HandlerError> {
        let output = self.invoke(&[
            "--system",
            "--no-pager",
            "show",
            "--property=LoadState",
            "--property=ActiveState",
            "--property=SubState",
            "--property=UnitFileState",
            "--property=InvocationID",
            "--property=Description",
            unit,
        ])?;
        if !output.status.success() {
            return Err(HandlerError::new(format!(
                "systemd inspection failed for {unit}: {}",
                bounded_stderr(&output.stderr)
            )));
        }

        let text = String::from_utf8(output.stdout)
            .map_err(|_| HandlerError::new("systemd returned non-UTF-8 unit properties"))?;
        let mut properties = BTreeMap::new();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            if properties
                .insert(key.to_owned(), value.to_owned())
                .is_some()
            {
                return Err(HandlerError::new(
                    "systemd returned duplicate unit properties",
                ));
            }
        }

        let load_state = required_property(&properties, "LoadState")?;
        if load_state == "not-found" {
            return Ok(None);
        }
        if !matches!(load_state.as_str(), "loaded" | "masked") {
            return Err(HandlerError::new(format!(
                "systemd unit {unit} has unsupported load state {load_state}"
            )));
        }

        let invocation_id = properties
            .get("InvocationID")
            .filter(|value| !value.is_empty())
            .cloned();
        Ok(Some(SystemdUnitState {
            load_state,
            active_state: required_property(&properties, "ActiveState")?,
            sub_state: properties.get("SubState").cloned().unwrap_or_default(),
            unit_file_state: properties.get("UnitFileState").cloned().unwrap_or_default(),
            invocation_id,
            description: properties.get("Description").cloned().unwrap_or_default(),
        }))
    }

    fn set_enabled(&self, unit: &str, enabled: bool) -> Result<(), HandlerError> {
        self.action(if enabled { "enable" } else { "disable" }, unit)
    }

    fn set_running(&self, unit: &str, running: bool) -> Result<(), HandlerError> {
        self.action(if running { "start" } else { "stop" }, unit)
    }
}


impl SystemdProcessExecutor for SystemdCommandExecutor {
    fn start_process(
        &self,
        unit: &str,
        spec: &ProcessSpec,
        config_fingerprint: &str,
    ) -> Result<(), HandlerError> {
        let uid = spec.run_as_uid.ok_or_else(|| {
            HandlerError::new("managed process launch requires an explicit non-root run_as_uid")
        })?;
        if uid == 0 || spec.run_as_gid == Some(0) {
            return Err(HandlerError::new("managed processes must not run as root"));
        }
        let restart = match spec.restart_policy {
            RestartPolicy::Never => "no",
            RestartPolicy::OnFailure => "on-failure",
            RestartPolicy::Always => "always",
        };
        let mut args = vec![
            OsString::from("--system"),
            OsString::from("--quiet"),
            OsString::from("--collect"),
            OsString::from(format!("--unit={unit}")),
            OsString::from(format!("--description=rusty-process:{config_fingerprint}")),
            OsString::from("--service-type=exec"),
            OsString::from(format!("--property=Restart={restart}")),
            OsString::from("--property=KillMode=control-group"),
            OsString::from(format!("--property=User={uid}")),
            OsString::from("--property=TimeoutStopSec=15s"),
        ];
        if let Some(gid) = spec.run_as_gid {
            args.push(OsString::from(format!("--property=Group={gid}")));
        }
        if let Some(directory) = &spec.working_directory {
            let directory = directory.to_str().ok_or_else(|| {
                HandlerError::new("process working directory must be valid UTF-8 for systemd")
            })?;
            args.push(OsString::from(format!("--property=WorkingDirectory={directory}")));
        }
        for (key, value) in &spec.environment {
            args.push(OsString::from(format!("--setenv={key}={value}")));
        }
        args.push(OsString::from("--"));
        args.push(spec.executable.as_os_str().to_os_string());
        args.extend(spec.args.iter().map(|arg| OsString::from(arg.as_str())));

        let output = command::run_os(
            &self.systemd_run_path,
            &args,
            self.timeout,
            MAX_COMMAND_OUTPUT,
        )
        .map_err(|error| HandlerError::new(format!("systemd-run execution failed: {error}")))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(HandlerError::new(format!(
                "systemd-run could not start managed process: {}",
                bounded_stderr(&output.stderr)
            )))
        }
    }
}

pub struct SystemdServiceHandler {
    executor: Arc<dyn SystemdExecutor>,
}

impl Default for SystemdServiceHandler {
    fn default() -> Self {
        Self::new(Arc::new(SystemdCommandExecutor::default()))
    }
}

impl SystemdServiceHandler {
    pub fn new(executor: Arc<dyn SystemdExecutor>) -> Self {
        Self { executor }
    }

    fn ensure_target(
        desired: &TypedDesiredResource<ServiceSpec>,
        context: &rusty_runtime::handler::OperationContext,
    ) -> Result<(), HandlerError> {
        let Some(target) = context.target.as_ref() else {
            return Err(HandlerError::new(
                "systemd service operation requires a target-scoped identity",
            ));
        };
        target
            .validate()
            .map_err(|error| HandlerError::new(format!("invalid service target: {error}")))?;
        if target.resource_kind != ResourceKind::Service
            || target.resource_id != desired.id
            || context.resource_id != desired.id
        {
            return Err(HandlerError::new(
                "systemd service target does not match the desired resource",
            ));
        }
        match &target.scope {
            TargetScope::SystemdUnit { unit, .. } if unit == &desired.spec.unit => Ok(()),
            _ => Err(HandlerError::new(
                "systemd service target does not identify the requested unit",
            )),
        }
    }

    fn observed(
        desired: &TypedDesiredResource<ServiceSpec>,
        state: SystemdUnitState,
    ) -> Result<ObservedResource, HandlerError> {
        let enabled = state.enabled();
        let service_state = state.service_state()?;
        let actual = ServiceSpec {
            unit: desired.spec.unit.clone(),
            enabled,
            state: service_state,
        };
        let spec = serde_json::to_value(&actual).map_err(|error| {
            HandlerError::new(format!("encode observed service state: {error}"))
        })?;
        let mut attributes = BTreeMap::new();
        attributes.insert("unit".into(), Value::String(desired.spec.unit.clone()));
        attributes.insert("enabled".into(), Value::Bool(enabled));
        attributes.insert(
            "state".into(),
            Value::String(
                match service_state {
                    ServiceState::Running => "running",
                    ServiceState::Stopped => "stopped",
                }
                .into(),
            ),
        );
        attributes.insert("load_state".into(), Value::String(state.load_state));
        attributes.insert("active_state".into(), Value::String(state.active_state));
        attributes.insert("sub_state".into(), Value::String(state.sub_state));
        attributes.insert(
            "unit_file_state".into(),
            Value::String(state.unit_file_state),
        );
        attributes.insert(
            "invocation_id".into(),
            state
                .invocation_id
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        attributes.insert("description".into(), Value::String(state.description));
        Ok(ObservedResource {
            id: desired.id.clone(),
            kind: ResourceKind::Service,
            fingerprint: fingerprint(&spec),
            healthy: true,
            attributes,
        })
    }

    fn previous_state(before: &ObservedResource) -> Result<(bool, bool), HandlerError> {
        let enabled = before
            .attributes
            .get("enabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| HandlerError::new("previous service state has no enabled value"))?;
        let running = match before.attributes.get("state").and_then(Value::as_str) {
            Some("running") => true,
            Some("stopped") => false,
            _ => return Err(HandlerError::new("previous service state is invalid")),
        };
        Ok((enabled, running))
    }
}

impl TypedResourceHandler for SystemdServiceHandler {
    type Spec = ServiceSpec;

    fn capabilities(&self) -> ResourceHandlerCapabilities {
        ResourceHandlerCapabilities {
            kind: ResourceKind::Service,
            schema_version: ServiceSpec::SCHEMA_VERSION,
            can_observe: true,
            can_apply: true,
            can_rollback: true,
            supported_platforms: vec!["linux".into()],
            required_host_capabilities: vec![SYSTEMD_CAPABILITY.into()],
        }
    }

    fn observe<'a>(
        &'a self,
        desired: &'a TypedDesiredResource<Self::Spec>,
        context: &'a rusty_runtime::handler::OperationContext,
    ) -> HandlerFuture<'a, Option<ObservedResource>> {
        let executor = Arc::clone(&self.executor);
        Box::pin(async move {
            if context.target.is_some() {
                Self::ensure_target(desired, context)?;
            }
            let unit = desired.spec.unit.clone();
            let state = tokio::task::spawn_blocking(move || executor.inspect(&unit))
                .await
                .map_err(|error| {
                    HandlerError::new(format!("systemd inspection task failed: {error}"))
                })??;
            state
                .map(|state| Self::observed(desired, state))
                .transpose()
        })
    }

    fn plan(
        &self,
        desired: &TypedDesiredResource<Self::Spec>,
        before: Option<&ObservedResource>,
    ) -> Result<ExecutionPlan, HandlerError> {
        let before = before.ok_or_else(|| {
            HandlerError::new(
                "systemd service units must already exist; this provider does not create unit files",
            )
        })?;
        if before.id != desired.id || before.kind != ResourceKind::Service || !before.healthy {
            return Err(HandlerError::new(
                "observed service identity or health does not match the desired resource",
            ));
        }
        if before.attributes.get("unit").and_then(Value::as_str) != Some(desired.spec.unit.as_str())
        {
            return Err(HandlerError::new(
                "observed systemd unit does not match the desired unit",
            ));
        }
        let load_state = before
            .attributes
            .get("load_state")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if desired.spec.state == ServiceState::Running && load_state == "masked" {
            return Err(HandlerError::new("masked systemd units cannot be started"));
        }
        let unit_file_state = before
            .attributes
            .get("unit_file_state")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let was_enabled = before
            .attributes
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if desired.spec.enabled != was_enabled && !matches!(unit_file_state, "enabled" | "disabled")
        {
            return Err(HandlerError::new(format!(
                "systemd unit-file state {unit_file_state} does not support a reversible enable/disable transition"
            )));
        }

        let target = TargetIdentity::new(
            ResourceKind::Service,
            desired.id.clone(),
            format!("systemd:{}", desired.spec.unit),
            TargetScope::SystemdUnit {
                unit: desired.spec.unit.clone(),
                // Invocation identity changes on a legitimate start/stop. The
                // stable target is the loaded unit; invocation is separate evidence.
                invocation_id: None,
            },
        );
        Ok(ExecutionPlan {
            summary: format!("reconcile systemd unit {}", desired.spec.unit),
            reversible: true,
            required_host_capabilities: vec![SYSTEMD_CAPABILITY.into()],
            target,
        })
    }

    fn apply<'a>(
        &'a self,
        desired: &'a TypedDesiredResource<Self::Spec>,
        _plan: &'a ExecutionPlan,
        before: Option<&'a ObservedResource>,
        context: &'a rusty_runtime::handler::OperationContext,
    ) -> HandlerFuture<'a, ()> {
        Box::pin(async move {
            Self::ensure_target(desired, context)?;
            let before = before.ok_or_else(|| {
                HandlerError::new("systemd service apply requires a captured pre-change state")
            })?;
            let (was_enabled, was_running) = Self::previous_state(before)?;
            let unit = desired.spec.unit.clone();
            let desired = desired.clone();
            let expected_before = before.fingerprint.clone();
            let executor = Arc::clone(&self.executor);
            let enabled = desired.spec.enabled;
            let running = desired.spec.state == ServiceState::Running;
            tokio::task::spawn_blocking(move || {
                let current = executor
                    .inspect(&unit)?
                    .ok_or_else(|| HandlerError::new("systemd unit disappeared before apply"))?;
                let current = Self::observed(&desired, current)?;
                if current.fingerprint != expected_before {
                    return Err(HandlerError::new(
                        "systemd unit state changed after planning; refusing to overwrite a concurrent change",
                    ));
                }
                if was_enabled != enabled {
                    executor.set_enabled(&unit, enabled)?;
                }
                if was_running != running {
                    executor.set_running(&unit, running)?;
                }
                Ok::<(), HandlerError>(())
            })
            .await
            .map_err(|error| HandlerError::new(format!("systemd apply task failed: {error}")))??;
            Ok(())
        })
    }

    fn rollback<'a>(
        &'a self,
        desired: &'a TypedDesiredResource<Self::Spec>,
        before: Option<&'a ObservedResource>,
        context: &'a rusty_runtime::handler::OperationContext,
    ) -> HandlerFuture<'a, ()> {
        Box::pin(async move {
            Self::ensure_target(desired, context)?;
            let before = before.ok_or_else(|| {
                HandlerError::new("systemd rollback requires a captured pre-change state")
            })?;
            let (before_enabled, before_running) = Self::previous_state(before)?;
            let unit = desired.spec.unit.clone();
            let desired = desired.clone();
            let before_fingerprint = before.fingerprint.clone();
            let desired_enabled = desired.spec.enabled;
            let desired_running = desired.spec.state == ServiceState::Running;
            let executor = Arc::clone(&self.executor);
            tokio::task::spawn_blocking(move || {
                let current = executor
                    .inspect(&unit)?
                    .ok_or_else(|| HandlerError::new("systemd unit disappeared before rollback"))?;
                let current = Self::observed(&desired, current)?;
                let (current_enabled, current_running) = Self::previous_state(&current)?;
                let is_before_state =
                    current_enabled == before_enabled && current_running == before_running;
                let is_desired_state =
                    current_enabled == desired_enabled && current_running == desired_running;
                let is_apply_intermediate =
                    current_enabled == desired_enabled && current_running == before_running;
                let state_is_known =
                    is_before_state || is_desired_state || is_apply_intermediate;
                if current.fingerprint != before_fingerprint && !state_is_known {
                    return Err(HandlerError::new(
                        "systemd unit changed outside this operation; refusing to overwrite concurrent state during rollback",
                    ));
                }
                if current_enabled != before_enabled {
                    executor.set_enabled(&unit, before_enabled)?;
                }
                if current_running != before_running {
                    executor.set_running(&unit, before_running)?;
                }
                Ok::<(), HandlerError>(())
            })
            .await
            .map_err(|error| HandlerError::new(format!("systemd rollback task failed: {error}")))??;
            Ok(())
        })
    }
}

fn required_property(
    properties: &BTreeMap<String, String>,
    key: &str,
) -> Result<String, HandlerError> {
    properties
        .get(key)
        .cloned()
        .ok_or_else(|| HandlerError::new(format!("systemd omitted required {key} property")))
}

fn bounded_stderr(stderr: &[u8]) -> String {
    String::from_utf8_lossy(&stderr[..stderr.len().min(512)]).replace(['\r', '\n'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusty_runtime::{ExecutionPrincipal, OperationAction, ResourceId};
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeSystemd {
        units: Mutex<BTreeMap<String, SystemdUnitState>>,
        actions: Mutex<Vec<String>>,
    }

    impl SystemdExecutor for FakeSystemd {
        fn inspect(&self, unit: &str) -> Result<Option<SystemdUnitState>, HandlerError> {
            Ok(self.units.lock().unwrap().get(unit).cloned())
        }

        fn set_enabled(&self, unit: &str, enabled: bool) -> Result<(), HandlerError> {
            self.actions.lock().unwrap().push(format!(
                "{}:{unit}",
                if enabled { "enable" } else { "disable" }
            ));
            if let Some(state) = self.units.lock().unwrap().get_mut(unit) {
                state.unit_file_state = if enabled { "enabled" } else { "disabled" }.into();
            }
            Ok(())
        }

        fn set_running(&self, unit: &str, running: bool) -> Result<(), HandlerError> {
            self.actions
                .lock()
                .unwrap()
                .push(format!("{}:{unit}", if running { "start" } else { "stop" }));
            if let Some(state) = self.units.lock().unwrap().get_mut(unit) {
                state.active_state = if running { "active" } else { "inactive" }.into();
                state.sub_state = if running { "running" } else { "dead" }.into();
            }
            Ok(())
        }
    }

    fn desired(state: ServiceState, enabled: bool) -> TypedDesiredResource<ServiceSpec> {
        TypedDesiredResource {
            id: ResourceId("service:nginx".into()),
            revision: 1,
            spec: ServiceSpec {
                unit: "nginx.service".into(),
                enabled,
                state,
            },
        }
    }

    fn state(enabled: bool, running: bool) -> SystemdUnitState {
        SystemdUnitState {
            load_state: "loaded".into(),
            active_state: if running { "active" } else { "inactive" }.into(),
            sub_state: if running { "running" } else { "dead" }.into(),
            unit_file_state: if enabled { "enabled" } else { "disabled" }.into(),
            invocation_id: None,
            description: "test-unit".into(),
        }
    }

    fn observed(
        desired: &TypedDesiredResource<ServiceSpec>,
        enabled: bool,
        running: bool,
    ) -> ObservedResource {
        SystemdServiceHandler::observed(desired, state(enabled, running)).unwrap()
    }

    fn context(
        desired: &TypedDesiredResource<ServiceSpec>,
    ) -> rusty_runtime::handler::OperationContext {
        let target = TargetIdentity::new(
            ResourceKind::Service,
            desired.id.clone(),
            format!("systemd:{}", desired.spec.unit),
            TargetScope::SystemdUnit {
                unit: desired.spec.unit.clone(),
                invocation_id: None,
            },
        );
        rusty_runtime::handler::OperationContext {
            operation_id: "operation-1".into(),
            idempotency_key: "operation-1:apply".into(),
            action: OperationAction::Apply,
            principal: ExecutionPrincipal::system(),
            resource_id: desired.id.clone(),
            revision: desired.revision,
            host_context: None,
            target: Some(target),
        }
    }

    fn fake() -> Arc<FakeSystemd> {
        let fake = Arc::new(FakeSystemd::default());
        fake.units
            .lock()
            .unwrap()
            .insert("nginx.service".into(), state(false, false));
        fake
    }

    #[test]
    fn transient_process_launch_uses_bounded_argv_and_explicit_non_root_user() {
        use std::{fs, os::unix::fs::PermissionsExt};

        let root = std::env::temp_dir().join(format!(
            "rusty-systemd-run-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let script = root.join("systemd-run");
        let log = root.join("argv.txt");
        fs::write(
            &script,
            format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n", log.display()),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();

        let executor = SystemdCommandExecutor::with_paths("/usr/bin/systemctl", &script);
        let spec = ProcessSpec {
            executable: "/usr/bin/sleep".into(),
            args: vec!["60; not shell syntax".into()],
            environment: BTreeMap::from([("TOKEN".into(), "value with spaces".into())]),
            working_directory: None,
            run_as_uid: Some(1000),
            run_as_gid: Some(1000),
            state: ProcessState::Running,
            restart_policy: RestartPolicy::Never,
        };
        executor
            .start_process("rusty-process-test.service", &spec, "abc123")
            .unwrap();

        let output = fs::read_to_string(&log).unwrap();
        assert!(output.contains("--collect"));
        assert!(output.contains("--property=User=1000"));
        assert!(output.contains("--property=Group=1000"));
        assert!(output.contains("--setenv=TOKEN=value with spaces"));
        assert!(output.contains("60; not shell syntax"));
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn observes_service_state_without_exposing_arbitrary_commands() {
        let fake = fake();
        let handler = SystemdServiceHandler::new(fake.clone());
        let desired = desired(ServiceState::Running, true);
        let context = context(&desired);
        let result = handler.observe(&desired, &context).await.unwrap().unwrap();

        assert_eq!(result.kind, ResourceKind::Service);
        assert_eq!(result.attributes["state"], "stopped");
        assert_eq!(result.attributes["enabled"], false);
        assert!(result.healthy);
    }

    #[tokio::test]
    async fn applies_only_typed_enable_and_start_changes() {
        let fake = fake();
        let handler = SystemdServiceHandler::new(fake.clone());
        let desired = desired(ServiceState::Running, true);
        let before = observed(&desired, false, false);
        let plan = handler.plan(&desired, Some(&before)).unwrap();
        let context = context(&desired);

        handler
            .apply(&desired, &plan, Some(&before), &context)
            .await
            .unwrap();

        assert_eq!(
            *fake.actions.lock().unwrap(),
            vec!["enable:nginx.service", "start:nginx.service"]
        );
    }

    #[tokio::test]
    async fn refuses_to_apply_after_external_state_changed_since_observation() {
        let fake = fake();
        let handler = SystemdServiceHandler::new(fake.clone());
        let desired = desired(ServiceState::Running, true);
        let before = observed(&desired, false, false);
        fake.units
            .lock()
            .unwrap()
            .insert("nginx.service".into(), state(false, true));
        let plan = handler.plan(&desired, Some(&before)).unwrap();
        let context = context(&desired);

        let error = handler
            .apply(&desired, &plan, Some(&before), &context)
            .await
            .unwrap_err();

        assert!(error.to_string().contains("changed after planning"));
        assert!(fake.actions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn rollback_restores_previous_enabled_and_running_state() {
        let fake = fake();
        let handler = SystemdServiceHandler::new(fake.clone());
        let desired = desired(ServiceState::Running, true);
        let before = observed(&desired, false, false);
        fake.units
            .lock()
            .unwrap()
            .insert("nginx.service".into(), state(true, true));
        let context = context(&desired);

        handler
            .rollback(&desired, Some(&before), &context)
            .await
            .unwrap();

        assert_eq!(
            *fake.actions.lock().unwrap(),
            vec!["disable:nginx.service", "stop:nginx.service"]
        );
    }

    #[test]
    fn refuses_non_persistent_enablement_transitions() {
        let handler = SystemdServiceHandler::default();
        let desired = desired(ServiceState::Stopped, false);
        let mut before = observed(&desired, true, false);
        before.attributes.insert(
            "unit_file_state".into(),
            Value::String("enabled-runtime".into()),
        );

        let error = handler.plan(&desired, Some(&before)).unwrap_err();

        assert!(error.to_string().contains("reversible enable/disable"));
    }

    #[test]
    fn plan_binds_service_operations_to_the_exact_systemd_unit() {
        let handler = SystemdServiceHandler::default();
        let desired = desired(ServiceState::Running, true);
        let before = observed(&desired, false, false);
        let plan = handler.plan(&desired, Some(&before)).unwrap();

        assert_eq!(plan.target.locator, "systemd:nginx.service");
        assert!(matches!(
            plan.target.scope,
            TargetScope::SystemdUnit { ref unit, invocation_id: None } if unit == "nginx.service"
        ));
        assert!(plan.reversible);
    }

    #[test]
    fn refuses_to_enable_static_units() {
        let handler = SystemdServiceHandler::default();
        let desired = desired(ServiceState::Stopped, true);
        let mut before = observed(&desired, false, false);
        before
            .attributes
            .insert("unit_file_state".into(), Value::String("static".into()));

        let error = handler.plan(&desired, Some(&before)).unwrap_err();

        assert!(error.to_string().contains("reversible enable/disable"));
    }
}
