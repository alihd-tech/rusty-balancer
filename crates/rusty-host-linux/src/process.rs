use crate::systemd::{SystemdCommandExecutor, SystemdProcessExecutor, SystemdUnitState};
use rusty_runtime::{
    fingerprint, ExecutionPlan, HandlerError, HandlerFuture, ObservedResource, ProcessSpec,
    ProcessState, ResourceHandlerCapabilities, ResourceKind, ResourceSpecType, TargetIdentity,
    TargetScope, TypedDesiredResource, TypedResourceHandler,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};

const SYSTEMD_CAPABILITY: &str = "host.linux.service_manager.systemd";
const SYSTEMD_RUN_CAPABILITY: &str = "host.linux.process_manager.systemd_run";
const PROCESS_DESCRIPTION_PREFIX: &str = "rusty-process:";

pub struct SystemdProcessHandler {
    executor: Arc<dyn SystemdProcessExecutor>,
}

impl Default for SystemdProcessHandler {
    fn default() -> Self {
        Self::new(Arc::new(SystemdCommandExecutor::default()))
    }
}

impl SystemdProcessHandler {
    pub fn new(executor: Arc<dyn SystemdProcessExecutor>) -> Self {
        Self { executor }
    }

    fn unit_name(desired: &TypedDesiredResource<ProcessSpec>) -> Result<String, HandlerError> {
        let identity = serde_json::to_value(&desired.id.0).map_err(|error| {
            HandlerError::new(format!("encode process resource identity: {error}"))
        })?;
        let digest = fingerprint(&identity);
        Ok(format!("rusty-process-{}.service", &digest[..24]))
    }

    fn config_fingerprint(spec: &ProcessSpec) -> Result<String, HandlerError> {
        let mut config = spec.clone();
        config.state = ProcessState::Running;
        let value = serde_json::to_value(config)
            .map_err(|error| HandlerError::new(format!("encode process configuration: {error}")))?;
        Ok(fingerprint(&value))
    }

    fn expected_description(config_fingerprint: &str) -> String {
        format!("{PROCESS_DESCRIPTION_PREFIX}{config_fingerprint}")
    }

    fn observed(
        desired: &TypedDesiredResource<ProcessSpec>,
        unit: &str,
        config_fingerprint: &str,
        state: Option<SystemdUnitState>,
    ) -> Result<ObservedResource, HandlerError> {
        let mut attributes = BTreeMap::new();
        attributes.insert("unit".into(), Value::String(unit.into()));

        let (actual_state, healthy, description, actual_fingerprint) = match state {
            None => {
                let mut actual = desired.spec.clone();
                actual.state = ProcessState::Stopped;
                let value = serde_json::to_value(actual).map_err(|error| {
                    HandlerError::new(format!("encode stopped process state: {error}"))
                })?;
                (ProcessState::Stopped, true, None, fingerprint(&value))
            }
            Some(state) => {
                if state.load_state == "masked" {
                    return Err(HandlerError::new(
                        "managed process unit is masked and requires explicit recovery",
                    ));
                }
                let actual_state = match state.active_state.as_str() {
                    "active" => ProcessState::Running,
                    "inactive" => ProcessState::Stopped,
                    "failed" => ProcessState::Stopped,
                    other => {
                        return Err(HandlerError::new(format!(
                            "managed process unit is in a transitional or unsupported state: {other}"
                        )))
                    }
                };
                let healthy = state.active_state != "failed";
                let description = state.description.clone();
                let description_matches =
                    description == Self::expected_description(config_fingerprint);
                let actual_fingerprint = if description_matches {
                    let mut actual = desired.spec.clone();
                    actual.state = actual_state;
                    let value = serde_json::to_value(actual).map_err(|error| {
                        HandlerError::new(format!("encode observed process state: {error}"))
                    })?;
                    fingerprint(&value)
                } else {
                    fingerprint(&json!({
                        "unit": unit,
                        "description": &description,
                        "active_state": &state.active_state,
                        "sub_state": &state.sub_state,
                    }))
                };
                (actual_state, healthy, Some(description), actual_fingerprint)
            }
        };

        attributes.insert(
            "state".into(),
            Value::String(
                match actual_state {
                    ProcessState::Running => "running",
                    ProcessState::Stopped => "stopped",
                }
                .into(),
            ),
        );
        let actual_config_fingerprint = description
            .as_deref()
            .and_then(|value| value.strip_prefix(PROCESS_DESCRIPTION_PREFIX));
        attributes.insert(
            "config_fingerprint".into(),
            actual_config_fingerprint
                .map(|value| Value::String(value.into()))
                .unwrap_or(Value::Null),
        );
        attributes.insert("unit_exists".into(), Value::Bool(description.is_some()));
        attributes.insert(
            "description".into(),
            description.map(Value::String).unwrap_or(Value::Null),
        );

        Ok(ObservedResource {
            id: desired.id.clone(),
            kind: ResourceKind::Process,
            fingerprint: actual_fingerprint,
            healthy,
            attributes,
        })
    }

    fn ensure_target(
        desired: &TypedDesiredResource<ProcessSpec>,
        context: &rusty_runtime::handler::OperationContext,
    ) -> Result<(), HandlerError> {
        let Some(target) = context.target.as_ref() else {
            return Err(HandlerError::new(
                "managed process operation requires a systemd-managed-process target identity",
            ));
        };
        target
            .validate()
            .map_err(|error| HandlerError::new(format!("invalid process target: {error}")))?;
        if target.resource_kind != ResourceKind::Process
            || target.resource_id != desired.id
            || context.resource_id != desired.id
        {
            return Err(HandlerError::new(
                "managed process target does not match the desired resource",
            ));
        }
        let expected_unit = Self::unit_name(desired)?;
        let expected_config_fingerprint = Self::config_fingerprint(&desired.spec)?;
        match &target.scope {
            TargetScope::SystemdProcess {
                unit,
                config_fingerprint,
            } if unit == &expected_unit
                && config_fingerprint == &expected_config_fingerprint
                && target.locator == format!("systemd-process:{expected_unit}") =>
            {
                Ok(())
            }
            _ => Err(HandlerError::new(
                "managed process target does not bind its deterministic unit and configuration identity",
            )),
        }
    }

    fn previous_state(before: &ObservedResource) -> Result<(bool, ProcessState), HandlerError> {
        let exists = before
            .attributes
            .get("unit_exists")
            .and_then(Value::as_bool)
            .ok_or_else(|| HandlerError::new("previous process state has no unit_exists value"))?;
        let state = match before.attributes.get("state").and_then(Value::as_str) {
            Some("running") => ProcessState::Running,
            Some("stopped") => ProcessState::Stopped,
            _ => return Err(HandlerError::new("previous process state is invalid")),
        };
        Ok((exists, state))
    }
}

impl TypedResourceHandler for SystemdProcessHandler {
    type Spec = ProcessSpec;

    fn capabilities(&self) -> ResourceHandlerCapabilities {
        ResourceHandlerCapabilities {
            kind: ResourceKind::Process,
            schema_version: ProcessSpec::SCHEMA_VERSION,
            can_observe: true,
            can_apply: true,
            can_rollback: true,
            supported_platforms: vec!["linux".into()],
            required_host_capabilities: vec![
                SYSTEMD_CAPABILITY.into(),
                SYSTEMD_RUN_CAPABILITY.into(),
            ],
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
            let unit = Self::unit_name(desired)?;
            let config_fingerprint = Self::config_fingerprint(&desired.spec)?;
            let inspect_unit = unit.clone();
            let state = tokio::task::spawn_blocking(move || executor.inspect(&inspect_unit))
                .await
                .map_err(|error| {
                    HandlerError::new(format!("systemd process inspection task failed: {error}"))
                })??;
            Self::observed(desired, &unit, &config_fingerprint, state).map(Some)
        })
    }

    fn plan(
        &self,
        desired: &TypedDesiredResource<Self::Spec>,
        before: Option<&ObservedResource>,
    ) -> Result<ExecutionPlan, HandlerError> {
        let before = before.ok_or_else(|| {
            HandlerError::new("managed process planning requires a captured host observation")
        })?;
        if before.id != desired.id || before.kind != ResourceKind::Process || !before.healthy {
            return Err(HandlerError::new(
                "observed process identity or health does not match the desired resource",
            ));
        }
        if desired.spec.state == ProcessState::Running && desired.spec.run_as_uid.is_none() {
            return Err(HandlerError::new(
                "managed process launch requires an explicit non-root run_as_uid",
            ));
        }
        let unit = Self::unit_name(desired)?;
        let config_fingerprint = Self::config_fingerprint(&desired.spec)?;
        let (unit_exists, _) = Self::previous_state(before)?;
        if unit_exists
            && before
                .attributes
                .get("config_fingerprint")
                .and_then(Value::as_str)
                != Some(config_fingerprint.as_str())
        {
            return Err(HandlerError::new(
                "managed process configuration is immutable for an existing unit; use a new resource identity to replace it",
            ));
        }

        Ok(ExecutionPlan {
            summary: format!("reconcile managed process {}", desired.id.0),
            reversible: true,
            required_host_capabilities: vec![
                SYSTEMD_CAPABILITY.into(),
                SYSTEMD_RUN_CAPABILITY.into(),
            ],
            target: TargetIdentity::new(
                ResourceKind::Process,
                desired.id.clone(),
                format!("systemd-process:{unit}"),
                TargetScope::SystemdProcess {
                    unit: unit.clone(),
                    config_fingerprint,
                },
            ),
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
                HandlerError::new("managed process apply requires a captured pre-change state")
            })?;
            let unit = Self::unit_name(desired)?;
            let config_fingerprint = Self::config_fingerprint(&desired.spec)?;
            let expected_before = before.fingerprint.clone();
            let desired = desired.clone();
            let executor = Arc::clone(&self.executor);
            tokio::task::spawn_blocking(move || {
                executor.wait_for_idle(&unit, std::time::Duration::from_secs(30))?;
                let current_state = executor.inspect(&unit)?;
                let current = Self::observed(
                    &desired,
                    &unit,
                    &config_fingerprint,
                    current_state.clone(),
                )?;
                if !current.healthy {
                    return Err(HandlerError::new(
                        "managed process unit is unhealthy; explicit recovery is required",
                    ));
                }
                if current.fingerprint != expected_before {
                    return Err(HandlerError::new(
                        "managed process changed after planning; refusing to overwrite concurrent state",
                    ));
                }

                match desired.spec.state {
                    ProcessState::Running => match current_state {
                        None => executor.start_process(&unit, &desired.spec, &config_fingerprint),
                        Some(state) => {
                            if state.description
                                != Self::expected_description(&config_fingerprint)
                            {
                                return Err(HandlerError::new(
                                    "systemd unit is not owned by this managed process resource",
                                ));
                            }
                            if state.active_state == "active" {
                                Ok(())
                            } else {
                                executor.set_running(&unit, true)
                            }
                        }
                    },
                    ProcessState::Stopped => match current_state {
                        Some(state) if state.description
                            != Self::expected_description(&config_fingerprint) =>
                        {
                            Err(HandlerError::new(
                                "systemd unit is not owned by this managed process resource",
                            ))
                        }
                        Some(state) if state.active_state == "active" => {
                            executor.set_running(&unit, false)
                        }
                        _ => Ok(()),
                    },
                }
            })
            .await
            .map_err(|error| HandlerError::new(format!("managed process apply task failed: {error}")))??;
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
                HandlerError::new("managed process rollback requires a captured pre-change state")
            })?;
            let (before_exists, before_state) = Self::previous_state(before)?;
            let unit = Self::unit_name(desired)?;
            let config_fingerprint = Self::config_fingerprint(&desired.spec)?;
            if before_exists
                && before
                    .attributes
                    .get("config_fingerprint")
                    .and_then(Value::as_str)
                    != Some(config_fingerprint.as_str())
            {
                return Err(HandlerError::new(
                    "previous process configuration does not match the rollback target",
                ));
            }
            let desired = desired.clone();
            let executor = Arc::clone(&self.executor);
            tokio::task::spawn_blocking(move || {
                executor.wait_for_idle(&unit, std::time::Duration::from_secs(30))?;
                let current_state = executor.inspect(&unit)?;
                if let Some(state) = current_state.as_ref() {
                    if state.description != Self::expected_description(&config_fingerprint) {
                        return Err(HandlerError::new(
                            "systemd process unit ownership changed; refusing rollback",
                        ));
                    }
                    if !matches!(state.active_state.as_str(), "active" | "inactive") {
                        return Err(HandlerError::new(
                            "systemd process unit is not in a stable state for rollback",
                        ));
                    }
                }

                if !before_exists {
                    if current_state
                        .as_ref()
                        .is_some_and(|state| state.active_state == "active")
                    {
                        return executor.set_running(&unit, false);
                    }
                    return Ok(());
                }

                match (before_state, current_state) {
                    (ProcessState::Running, None) => {
                        let mut restore = desired.spec.clone();
                        restore.state = ProcessState::Running;
                        executor.start_process(&unit, &restore, &config_fingerprint)
                    }
                    (ProcessState::Running, Some(state)) if state.active_state == "inactive" => {
                        executor.set_running(&unit, true)
                    }
                    (ProcessState::Stopped, Some(state)) if state.active_state == "active" => {
                        executor.set_running(&unit, false)
                    }
                    (ProcessState::Stopped, None) => Ok(()),
                    (ProcessState::Running, Some(state)) if state.active_state == "active" => {
                        Ok(())
                    }
                    (ProcessState::Stopped, Some(state)) if state.active_state == "inactive" => {
                        Ok(())
                    }
                    _ => Err(HandlerError::new(
                        "managed process changed outside this operation; refusing rollback",
                    )),
                }
            })
            .await
            .map_err(|error| {
                HandlerError::new(format!("managed process rollback task failed: {error}"))
            })??;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::systemd::SystemdUnitState;
    use rusty_runtime::{ExecutionPrincipal, OperationAction, ResourceId};
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeProcessExecutor {
        units: Mutex<BTreeMap<String, SystemdUnitState>>,
        actions: Mutex<Vec<String>>,
    }

    impl crate::systemd::SystemdExecutor for FakeProcessExecutor {
        fn inspect(&self, unit: &str) -> Result<Option<SystemdUnitState>, HandlerError> {
            Ok(self.units.lock().unwrap().get(unit).cloned())
        }

        fn wait_for_idle(
            &self,
            _unit: &str,
            _timeout: std::time::Duration,
        ) -> Result<(), HandlerError> {
            Ok(())
        }

        fn set_enabled(&self, _unit: &str, _enabled: bool) -> Result<(), HandlerError> {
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
                state.invocation_id = if running {
                    Some("test-invocation".into())
                } else {
                    None
                };
            }
            Ok(())
        }
    }

    impl SystemdProcessExecutor for FakeProcessExecutor {
        fn start_process(
            &self,
            unit: &str,
            _spec: &ProcessSpec,
            config_fingerprint: &str,
        ) -> Result<(), HandlerError> {
            self.actions.lock().unwrap().push(format!("launch:{unit}"));
            self.units.lock().unwrap().insert(
                unit.into(),
                SystemdUnitState {
                    load_state: "loaded".into(),
                    active_state: "active".into(),
                    sub_state: "running".into(),
                    unit_file_state: "transient".into(),
                    invocation_id: Some("test-invocation".into()),
                    description: Self::description(config_fingerprint),
                    fragment_path: String::new(),
                    drop_in_paths: String::new(),
                    need_daemon_reload: false,
                    transient: true,
                },
            );
            Ok(())
        }
    }

    impl FakeProcessExecutor {
        fn description(config_fingerprint: &str) -> String {
            format!("{PROCESS_DESCRIPTION_PREFIX}{config_fingerprint}")
        }
    }

    fn desired(state: ProcessState, run_as_uid: Option<u32>) -> TypedDesiredResource<ProcessSpec> {
        TypedDesiredResource {
            id: ResourceId("process:worker".into()),
            revision: 1,
            spec: ProcessSpec {
                executable: "/usr/bin/sleep".into(),
                args: vec!["60".into()],
                environment: BTreeMap::new(),
                working_directory: None,
                run_as_uid,
                run_as_gid: None,
                sandbox: rusty_runtime::ProcessSandbox::Standard,
                memory_max_bytes: None,
                cpu_quota_percent: None,
                tasks_max: None,
                state,
                restart_policy: rusty_runtime::RestartPolicy::Never,
            },
        }
    }

    fn context(
        desired: &TypedDesiredResource<ProcessSpec>,
    ) -> rusty_runtime::handler::OperationContext {
        let unit = SystemdProcessHandler::unit_name(desired).unwrap();
        let config_fingerprint = SystemdProcessHandler::config_fingerprint(&desired.spec).unwrap();
        rusty_runtime::handler::OperationContext {
            operation_id: "operation-process-1".into(),
            idempotency_key: "operation-process-1:apply".into(),
            action: OperationAction::Apply,
            principal: ExecutionPrincipal::system(),
            resource_id: desired.id.clone(),
            revision: desired.revision,
            host_context: None,
            target: Some(TargetIdentity::new(
                ResourceKind::Process,
                desired.id.clone(),
                format!("systemd-process:{unit}"),
                TargetScope::SystemdProcess {
                    unit,
                    config_fingerprint,
                },
            )),
        }
    }

    #[tokio::test]
    async fn reconciles_managed_process_through_the_full_runtime_engine() {
        use rusty_runtime::{
            AuthorizationError, AuthorizationGrant, AuthorizationRequest,
            CapabilityGatedAuthorizer, CapabilityState, DesiredResource, ExecutionAuthorizer,
            FileStateStore, HostCapabilityEvidence, HostCapabilityGate, HostCapabilitySnapshot,
            HostExecutionContext, HostIdentity, HostInspector, NamespaceIdentity, ReconcileEngine,
            ResourceHandlerRegistry, TargetValidation,
        };
        use std::{io, sync::Arc};

        struct AllowAll;

        impl ExecutionAuthorizer for AllowAll {
            fn authorize(
                &self,
                request: &AuthorizationRequest,
            ) -> Result<AuthorizationGrant, AuthorizationError> {
                Ok(AuthorizationGrant::new(
                    request.principal.id.clone(),
                    "test.allow_all",
                ))
            }
        }

        #[derive(Clone)]
        struct TestInspector {
            identity: HostIdentity,
            context: HostExecutionContext,
            capabilities: HostCapabilitySnapshot,
        }

        impl HostInspector for TestInspector {
            fn inspect(&self) -> Result<HostIdentity, io::Error> {
                Ok(self.identity.clone())
            }

            fn inspect_capabilities(&self, _identity: &HostIdentity) -> HostCapabilitySnapshot {
                self.capabilities.clone()
            }

            fn inspect_execution_context(&self) -> Result<HostExecutionContext, io::Error> {
                Ok(self.context.clone())
            }

            fn revalidate_target(
                &self,
                target: &TargetIdentity,
                expected_host: &HostExecutionContext,
            ) -> TargetValidation {
                if expected_host.fingerprint() != self.context.fingerprint() {
                    return TargetValidation::mismatch(
                        target,
                        expected_host,
                        "test host context changed",
                    );
                }
                if target.validate().is_err()
                    || !matches!(&target.scope, TargetScope::SystemdProcess { .. })
                {
                    return TargetValidation::unknown(
                        target,
                        expected_host,
                        "test systemd process target is invalid",
                    );
                }
                TargetValidation::verified(
                    target,
                    expected_host,
                    "test systemd process unit identity is stable",
                )
            }
        }

        let host_identity = HostIdentity {
            platform: "linux".into(),
            kernel_release: "test-kernel".into(),
        };
        let host_context = HostExecutionContext {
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
        };
        let mut host_capabilities = HostCapabilitySnapshot::unknown(&host_identity);
        host_capabilities.execution_context_fingerprint = Some(host_context.fingerprint());
        for capability in [SYSTEMD_CAPABILITY, SYSTEMD_RUN_CAPABILITY] {
            host_capabilities.capabilities.insert(
                capability.into(),
                HostCapabilityEvidence {
                    state: CapabilityState::Available,
                    source: "test inspector".into(),
                    detail: Some("fake systemd executor is available".into()),
                },
            );
        }
        let inspector = TestInspector {
            identity: host_identity,
            context: host_context,
            capabilities: host_capabilities.clone(),
        };
        let gate = HostCapabilityGate::new(host_capabilities);

        let executor = Arc::new(FakeProcessExecutor::default());
        let handler = SystemdProcessHandler::new(executor.clone());
        let mut registry = ResourceHandlerRegistry::default();
        registry.register(handler).unwrap();

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "rusty-process-engine-{}-{nonce}",
            std::process::id()
        ));
        let path = directory.join("state.json");
        let store = FileStateStore::new(&path).unwrap();
        let engine = ReconcileEngine::with_host_inspector(
            registry,
            CapabilityGatedAuthorizer::new(AllowAll, gate),
            store,
            Arc::new(inspector),
        );

        let desired = desired(ProcessState::Running, Some(1000));
        let resource = DesiredResource {
            id: desired.id.clone(),
            kind: ResourceKind::Process,
            revision: desired.revision,
            spec: serde_json::to_value(&desired.spec).unwrap(),
        };
        let report = engine.reconcile(&[resource]).await.unwrap();

        assert_eq!(report.applied, 1);
        assert!(report.failed.is_empty());
        assert_eq!(executor.actions.lock().unwrap().len(), 1);
        assert!(executor.actions.lock().unwrap()[0].starts_with("launch:"));

        tokio::fs::remove_dir_all(directory).await.unwrap();
    }

    #[tokio::test]
    async fn observes_missing_process_as_stopped() {
        let executor = Arc::new(FakeProcessExecutor::default());
        let handler = SystemdProcessHandler::new(executor);
        let desired = desired(ProcessState::Running, Some(1000));
        let context = context(&desired);

        let observed = handler.observe(&desired, &context).await.unwrap().unwrap();

        assert_eq!(observed.attributes["state"], "stopped");
        assert_eq!(observed.attributes["unit_exists"], false);
        assert!(observed.healthy);
    }

    #[tokio::test]
    async fn starts_a_non_root_process_and_rolls_it_back() {
        let executor = Arc::new(FakeProcessExecutor::default());
        let handler = SystemdProcessHandler::new(executor.clone());
        let desired = desired(ProcessState::Running, Some(1000));
        let context = context(&desired);
        let before = handler.observe(&desired, &context).await.unwrap().unwrap();
        let plan = handler.plan(&desired, Some(&before)).unwrap();

        handler
            .apply(&desired, &plan, Some(&before), &context)
            .await
            .unwrap();
        handler
            .rollback(&desired, Some(&before), &context)
            .await
            .unwrap();

        assert_eq!(executor.actions.lock().unwrap().len(), 2);
        assert!(executor.actions.lock().unwrap()[0].starts_with("launch:"));
        assert!(executor.actions.lock().unwrap()[1].starts_with("stop:"));
    }

    #[tokio::test]
    async fn refuses_to_reconfigure_an_existing_process_under_the_same_identity() {
        let executor = Arc::new(FakeProcessExecutor::default());
        let handler = SystemdProcessHandler::new(executor.clone());
        let original = desired(ProcessState::Running, Some(1000));
        let unit = SystemdProcessHandler::unit_name(&original).unwrap();
        let config = SystemdProcessHandler::config_fingerprint(&original.spec).unwrap();
        executor
            .start_process(&unit, &original.spec, &config)
            .unwrap();

        let mut replacement = desired(ProcessState::Running, Some(1000));
        replacement.spec.args = vec!["120".into()];
        let context = context(&replacement);
        let before = handler
            .observe(&replacement, &context)
            .await
            .unwrap()
            .unwrap();

        let error = handler.plan(&replacement, Some(&before)).unwrap_err();

        assert!(error.to_string().contains("immutable for an existing unit"));
    }

    #[tokio::test]
    async fn stops_and_restores_an_existing_managed_process() {
        let executor = Arc::new(FakeProcessExecutor::default());
        let handler = SystemdProcessHandler::new(executor.clone());
        let running = desired(ProcessState::Running, Some(1000));
        let unit = SystemdProcessHandler::unit_name(&running).unwrap();
        let config = SystemdProcessHandler::config_fingerprint(&running.spec).unwrap();
        executor
            .start_process(&unit, &running.spec, &config)
            .unwrap();

        let mut stopped = running.clone();
        stopped.spec.state = ProcessState::Stopped;
        let context = context(&stopped);
        let before = handler.observe(&stopped, &context).await.unwrap().unwrap();
        let plan = handler.plan(&stopped, Some(&before)).unwrap();

        handler
            .apply(&stopped, &plan, Some(&before), &context)
            .await
            .unwrap();
        handler
            .rollback(&stopped, Some(&before), &context)
            .await
            .unwrap();

        let actions = executor.actions.lock().unwrap().clone();
        assert_eq!(
            actions,
            vec![
                format!("launch:{unit}"),
                format!("stop:{unit}"),
                format!("start:{unit}"),
            ]
        );
    }

    #[test]
    fn refuses_process_launch_without_an_explicit_non_root_identity() {
        let handler = SystemdProcessHandler::default();
        let desired = desired(ProcessState::Running, None);
        let before = ObservedResource {
            id: desired.id.clone(),
            kind: ResourceKind::Process,
            fingerprint: "stopped".into(),
            healthy: true,
            attributes: BTreeMap::from([
                ("unit_exists".into(), Value::Bool(false)),
                ("state".into(), Value::String("stopped".into())),
            ]),
        };

        let error = handler.plan(&desired, Some(&before)).unwrap_err();

        assert!(error.to_string().contains("run_as_uid"));
    }
}
