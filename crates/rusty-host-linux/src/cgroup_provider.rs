use std::{
    collections::BTreeMap,
    io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::PathBuf,
};

use rusty_runtime::{
    fingerprint,
    handler::{HandlerError, HandlerFuture, OperationContext},
    model::{
        CgroupSpec, CgroupState, ObservedResource, ResourceKind, ResourceSpecType,
        TypedDesiredResource,
    },
    ExecutionPlan, ResourceHandlerCapabilities, TargetIdentity, TargetScope, TypedResourceHandler,
};
use serde_json::{json, Value};

use crate::scoped_fs::ScopedRoot;

const CGROUP_CAPABILITY: &str = "host.linux.cgroups.v2.delegated";

#[derive(Clone, Debug)]
pub struct CgroupV2Handler {
    root: PathBuf,
}

impl Default for CgroupV2Handler {
    fn default() -> Self {
        Self::new(
            std::env::var_os("EYVAL_RUSTY_CGROUP_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/sys/fs/cgroup/eyval.slice")),
        )
    }
}

impl CgroupV2Handler {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn open_root(&self) -> Result<ScopedRoot, HandlerError> {
        let root = ScopedRoot::open(&self.root)
            .map_err(|error| HandlerError::new(format!("open delegated cgroup root: {error}")))?;
        let metadata = root.root_metadata().map_err(|error| {
            HandlerError::new(format!("inspect delegated cgroup root: {error}"))
        })?;
        if metadata.uid() != unsafe { libc::geteuid() }
            || metadata.permissions().mode() & 0o200 == 0
        {
            return Err(HandlerError::new(
                "delegated cgroup root must be owned by the unprivileged runtime user",
            ));
        }
        root.read_file("cgroup.controllers", 4096)
            .map_err(|error| HandlerError::new(format!("verify cgroup-v2 delegation: {error}")))?;
        Ok(root)
    }

    fn target(
        &self,
        desired: &TypedDesiredResource<CgroupSpec>,
        root: &ScopedRoot,
    ) -> Result<TargetIdentity, HandlerError> {
        let metadata = root.root_metadata().map_err(|error| {
            HandlerError::new(format!("inspect delegated cgroup root: {error}"))
        })?;
        let path = root.path().to_string_lossy().into_owned();
        Ok(TargetIdentity::new(
            ResourceKind::Cgroup,
            desired.id.clone(),
            format!("cgroup:{path}"),
            TargetScope::Cgroup {
                path,
                device: metadata.dev(),
                inode: metadata.ino(),
            },
        ))
    }

    fn ensure_target(
        &self,
        desired: &TypedDesiredResource<CgroupSpec>,
        context: &OperationContext,
        root: &ScopedRoot,
    ) -> Result<(), HandlerError> {
        let expected = self.target(desired, root)?;
        let actual = context.target.as_ref().ok_or_else(|| {
            HandlerError::new("cgroup operation requires a delegated-root target identity")
        })?;
        if actual != &expected {
            return Err(HandlerError::new(
                "delegated cgroup root identity changed after planning",
            ));
        }
        Ok(())
    }

    fn control(root: &ScopedRoot, path: &str, name: &str) -> Option<String> {
        let full = format!("{path}/{name}");
        root.read_file(&full, 256)
            .ok()
            .and_then(|(bytes, _)| String::from_utf8(bytes).ok())
            .map(|value| value.trim().to_owned())
    }

    fn observed(
        desired: &TypedDesiredResource<CgroupSpec>,
        root: &ScopedRoot,
    ) -> Result<Option<ObservedResource>, HandlerError> {
        let metadata = match root.metadata(&desired.spec.path) {
            Ok(value) if value.is_dir() => value,
            Ok(_) => {
                return Err(HandlerError::new(
                    "cgroup target exists but is not a directory",
                ))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(HandlerError::new(format!("inspect cgroup target: {error}"))),
        };
        let attribute_value = json!({
            "path": desired.spec.path,
            "memory_max": Self::control(root, &desired.spec.path, "memory.max"),
            "cpu_max": Self::control(root, &desired.spec.path, "cpu.max"),
            "pids_max": Self::control(root, &desired.spec.path, "pids.max"),
            "device": metadata.dev(),
            "inode": metadata.ino()
        });
        let attributes = attribute_value
            .as_object()
            .expect("cgroup observation attributes are an object")
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<BTreeMap<_, _>>();
        Ok(Some(ObservedResource {
            id: desired.id.clone(),
            kind: ResourceKind::Cgroup,
            fingerprint: fingerprint(&attribute_value),
            healthy: true,
            attributes,
        }))
    }

    fn ensure_parent_exists(root: &ScopedRoot, path: &str) -> Result<(), HandlerError> {
        if let Some((parent, _)) = path.rsplit_once('/') {
            let metadata = root.metadata(parent).map_err(|error| {
                HandlerError::new(format!("inspect delegated cgroup parent: {error}"))
            })?;
            if !metadata.is_dir() {
                return Err(HandlerError::new(
                    "delegated cgroup parent is not a directory",
                ));
            }
        }
        Ok(())
    }

    fn write_limit(
        root: &ScopedRoot,
        path: &str,
        name: &str,
        value: Option<String>,
    ) -> Result<(), HandlerError> {
        if let Some(value) = value {
            root.write_control(&format!("{path}/{name}"), value.as_bytes())
                .map_err(|error| HandlerError::new(format!("write cgroup {name}: {error}")))?;
        }
        Ok(())
    }

    fn partial_matches(
        current: Option<&ObservedResource>,
        desired: &TypedDesiredResource<CgroupSpec>,
        before: &ObservedResource,
    ) -> bool {
        if desired.spec.state == CgroupState::Absent {
            return current.is_none();
        }
        let Some(current) = current else {
            return false;
        };
        let fields = [
            (
                "memory_max",
                desired.spec.memory_max_bytes.map(|value| value.to_string()),
            ),
            (
                "cpu_max",
                desired
                    .spec
                    .cpu_max_quota
                    .zip(desired.spec.cpu_max_period)
                    .map(|(quota, period)| format!("{quota} {period}")),
            ),
            (
                "pids_max",
                desired.spec.pids_max.map(|value| value.to_string()),
            ),
        ];
        fields.iter().all(|(key, desired_value)| {
            let current_value = current.attributes.get(*key).and_then(Value::as_str);
            let before_value = before.attributes.get(*key).and_then(Value::as_str);
            current_value == before_value
                || desired_value
                    .as_deref()
                    .is_some_and(|value| current_value == Some(value))
        })
    }

    fn restore_before(
        root: &ScopedRoot,
        desired: &TypedDesiredResource<CgroupSpec>,
        before: &ObservedResource,
    ) -> Result<(), HandlerError> {
        let previous = [
            ("memory.max", "memory_max"),
            ("cpu.max", "cpu_max"),
            ("pids.max", "pids_max"),
        ];
        for (file, key) in previous {
            if let Some(value) = before.attributes.get(key).and_then(Value::as_str) {
                root.write_control(&format!("{}/{file}", desired.spec.path), value.as_bytes())
                    .map_err(|error| {
                        HandlerError::new(format!("restore cgroup {file}: {error}"))
                    })?;
            }
        }
        Ok(())
    }
}

impl TypedResourceHandler for CgroupV2Handler {
    type Spec = CgroupSpec;

    fn capabilities(&self) -> ResourceHandlerCapabilities {
        ResourceHandlerCapabilities {
            kind: ResourceKind::Cgroup,
            schema_version: CgroupSpec::SCHEMA_VERSION,
            can_observe: true,
            can_apply: true,
            can_rollback: true,
            supported_platforms: vec!["linux".into()],
            required_host_capabilities: vec![CGROUP_CAPABILITY.into()],
        }
    }

    fn is_converged(
        &self,
        desired: &TypedDesiredResource<Self::Spec>,
        observed: Option<&ObservedResource>,
    ) -> bool {
        match desired.spec.state {
            CgroupState::Absent => observed.is_none(),
            CgroupState::Present => observed.is_some_and(|observed| {
                if !observed.healthy
                    || observed.attributes.get("path").and_then(Value::as_str)
                        != Some(desired.spec.path.as_str())
                {
                    return false;
                }
                let fields = [
                    (
                        "memory_max",
                        desired.spec.memory_max_bytes.map(|value| value.to_string()),
                    ),
                    (
                        "cpu_max",
                        desired
                            .spec
                            .cpu_max_quota
                            .zip(desired.spec.cpu_max_period)
                            .map(|(quota, period)| format!("{quota} {period}")),
                    ),
                    (
                        "pids_max",
                        desired.spec.pids_max.map(|value| value.to_string()),
                    ),
                ];
                fields.iter().all(|(key, expected)| {
                    expected.as_deref().map_or(true, |expected| {
                        observed.attributes.get(*key).and_then(Value::as_str)
                            == Some(expected)
                    })
                })
            }),
        }
    }

    fn observe<'a>(
        &'a self,
        desired: &'a TypedDesiredResource<Self::Spec>,
        _context: &'a OperationContext,
    ) -> HandlerFuture<'a, Option<ObservedResource>> {
        Box::pin(async move {
            let root = self.open_root()?;
            Self::observed(desired, &root)
        })
    }

    fn plan(
        &self,
        desired: &TypedDesiredResource<Self::Spec>,
        before: Option<&ObservedResource>,
    ) -> Result<ExecutionPlan, HandlerError> {
        if let Some(before) = before {
            if before.id != desired.id || before.kind != ResourceKind::Cgroup || !before.healthy {
                return Err(HandlerError::new(
                    "observed cgroup identity or health is invalid",
                ));
            }
            if before.attributes.get("path").and_then(Value::as_str)
                != Some(desired.spec.path.as_str())
            {
                return Err(HandlerError::new(
                    "observed cgroup path does not match desired path",
                ));
            }
        }
        let root = self.open_root()?;
        Self::ensure_parent_exists(&root, &desired.spec.path)?;
        let target = self.target(desired, &root)?;
        Ok(ExecutionPlan {
            summary: match desired.spec.state {
                CgroupState::Present => format!("reconcile delegated cgroup {}", desired.spec.path),
                CgroupState::Absent => format!("remove delegated cgroup {}", desired.spec.path),
            },
            reversible: true,
            required_host_capabilities: vec![CGROUP_CAPABILITY.into()],
            target,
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
            let root = self.open_root()?;
            self.ensure_target(desired, context, &root)?;
            let current = Self::observed(desired, &root)?;
            if current.as_ref().map(|value| &value.fingerprint)
                != before.map(|value| &value.fingerprint)
            {
                return Err(HandlerError::new(
                    "cgroup target changed after planning; refusing concurrent mutation",
                ));
            }
            match desired.spec.state {
                CgroupState::Absent => {
                    if before.is_some() {
                        root.remove_dir(&desired.spec.path).map_err(|error| {
                            HandlerError::new(format!("remove delegated cgroup: {error}"))
                        })?;
                    }
                }
                CgroupState::Present => {
                    if before.is_none() {
                        root.create_dir(&desired.spec.path, 0o755)
                            .map_err(|error| {
                                HandlerError::new(format!("create delegated cgroup: {error}"))
                            })?;
                    }
                    Self::write_limit(
                        &root,
                        &desired.spec.path,
                        "memory.max",
                        desired.spec.memory_max_bytes.map(|value| value.to_string()),
                    )?;
                    Self::write_limit(
                        &root,
                        &desired.spec.path,
                        "cpu.max",
                        desired
                            .spec
                            .cpu_max_quota
                            .zip(desired.spec.cpu_max_period)
                            .map(|(quota, period)| format!("{quota} {period}")),
                    )?;
                    Self::write_limit(
                        &root,
                        &desired.spec.path,
                        "pids.max",
                        desired.spec.pids_max.map(|value| value.to_string()),
                    )?;
                }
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
            let root = self.open_root()?;
            self.ensure_target(desired, context, &root)?;
            let current = Self::observed(desired, &root)?;
            if let Some(before) = before {
                if current
                    .as_ref()
                    .is_some_and(|value| value.fingerprint == before.fingerprint)
                {
                    return Ok(());
                }
                if !Self::partial_matches(current.as_ref(), desired, before) {
                    return Err(HandlerError::new(
                        "cgroup target changed outside this operation; refusing rollback",
                    ));
                }
                if current.is_none() {
                    Self::ensure_parent_exists(&root, &desired.spec.path)?;
                    root.create_dir(&desired.spec.path, 0o755)
                        .map_err(|error| {
                            HandlerError::new(format!(
                                "restore delegated cgroup directory: {error}"
                            ))
                        })?;
                }
                Self::restore_before(&root, desired, before)?;
            } else if current.is_some() {
                // A newly created cgroup is safe to remove only if the kernel
                // considers it empty; unlinkat(AT_REMOVEDIR) fails otherwise.
                root.remove_dir(&desired.spec.path).map_err(|error| {
                    HandlerError::new(format!("rollback delegated cgroup creation: {error}"))
                })?;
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
        model::ResourceId,
        transaction::OperationAction,
    };
    use std::os::unix::fs::PermissionsExt;

    fn root() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "eyval-cgroup-provider-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(path.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        let worker = path.join("worker");
        std::fs::create_dir(&worker).unwrap();
        for (name, value) in [
            ("memory.max", "max\n"),
            ("cpu.max", "max 100000\n"),
            ("pids.max", "max\n"),
            ("cgroup.procs", ""),
        ] {
            std::fs::write(worker.join(name), value).unwrap();
        }
        path
    }

    fn desired() -> TypedDesiredResource<CgroupSpec> {
        TypedDesiredResource {
            id: ResourceId("api-cgroup".into()),
            revision: 1,
            spec: CgroupSpec {
                path: "worker".into(),
                state: CgroupState::Present,
                memory_max_bytes: Some(536870912),
                cpu_max_quota: Some(50000),
                cpu_max_period: Some(100000),
                pids_max: Some(64),
            },
        }
    }

    fn context(
        desired: &TypedDesiredResource<CgroupSpec>,
        target: TargetIdentity,
    ) -> OperationContext {
        OperationContext {
            operation_id: "cgroup-op".into(),
            idempotency_key: "cgroup-idem".into(),
            action: OperationAction::Apply,
            principal: ExecutionPrincipal::system(),
            resource_id: desired.id.clone(),
            revision: desired.revision,
            host_context: None,
            target: Some(target),
        }
    }

    #[tokio::test]
    async fn rollback_restores_all_cgroup_v2_limits_after_apply() {
        let root_path = root();
        let handler = CgroupV2Handler::new(&root_path);
        let desired = desired();
        let empty_context = OperationContext {
            operation_id: "cgroup-op".into(),
            idempotency_key: "cgroup-idem".into(),
            action: OperationAction::Apply,
            principal: ExecutionPrincipal::system(),
            resource_id: desired.id.clone(),
            revision: desired.revision,
            host_context: None,
            target: None,
        };
        let before = handler.observe(&desired, &empty_context).await.unwrap();
        assert!(before.is_some());
        let plan = handler.plan(&desired, before.as_ref()).unwrap();
        let context = context(&desired, plan.target.clone());

        handler
            .apply(&desired, &plan, before.as_ref(), &context)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(root_path.join("worker/memory.max"))
                .unwrap()
                .trim(),
            "536870912"
        );
        assert_eq!(
            std::fs::read_to_string(root_path.join("worker/cpu.max"))
                .unwrap()
                .trim(),
            "50000 100000"
        );
        assert_eq!(
            std::fs::read_to_string(root_path.join("worker/pids.max"))
                .unwrap()
                .trim(),
            "64"
        );

        handler
            .rollback(&desired, before.as_ref(), &context)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(root_path.join("worker/memory.max"))
                .unwrap()
                .trim(),
            "max"
        );
        assert_eq!(
            std::fs::read_to_string(root_path.join("worker/cpu.max"))
                .unwrap()
                .trim(),
            "max 100000"
        );
        assert_eq!(
            std::fs::read_to_string(root_path.join("worker/pids.max"))
                .unwrap()
                .trim(),
            "max"
        );
        std::fs::remove_dir_all(root_path).unwrap();
    }
}
