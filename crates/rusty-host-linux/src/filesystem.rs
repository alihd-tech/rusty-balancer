use std::{collections::BTreeMap, io, os::unix::fs::MetadataExt, path::PathBuf};

use rusty_runtime::{
    fingerprint,
    handler::{HandlerError, HandlerFuture, OperationContext},
    model::{
        FilesystemSpec, FilesystemState, ObservedResource, ResourceKind, ResourceSpecType,
        TypedDesiredResource,
    },
    ExecutionPlan, ResourceHandlerCapabilities, TargetIdentity, TargetScope, TypedResourceHandler,
};
use serde_json::{json, Value};

use crate::scoped_fs::ScopedRoot;

const FILESYSTEM_CAPABILITY: &str = "host.linux.filesystem.scoped_root";
const MAX_FILE_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug)]
pub struct ScopedFilesystemHandler {
    root: PathBuf,
}

impl Default for ScopedFilesystemHandler {
    fn default() -> Self {
        Self::new(
            std::env::var_os("EYVAL_RUSTY_FILESYSTEM_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/var/lib/eyval/managed")),
        )
    }
}

impl ScopedFilesystemHandler {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn open_root(&self) -> Result<ScopedRoot, HandlerError> {
        let root = ScopedRoot::open(&self.root)
            .map_err(|error| HandlerError::new(format!("open scoped filesystem root: {error}")))?;
        let metadata = root.root_metadata().map_err(|error| {
            HandlerError::new(format!("inspect scoped filesystem root: {error}"))
        })?;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err(HandlerError::new(
                "scoped filesystem root must be owned by the runtime user and have no group/other permissions",
            ));
        }
        Ok(root)
    }

    fn target(
        &self,
        desired: &TypedDesiredResource<FilesystemSpec>,
        root: &ScopedRoot,
    ) -> Result<TargetIdentity, HandlerError> {
        let metadata = root.root_metadata().map_err(|error| {
            HandlerError::new(format!("inspect scoped filesystem root: {error}"))
        })?;
        let path = root.path().to_string_lossy().into_owned();
        Ok(TargetIdentity::new(
            ResourceKind::Filesystem,
            desired.id.clone(),
            format!("filesystem-root:{path}"),
            TargetScope::FilesystemRoot {
                path,
                device: metadata.dev(),
                inode: metadata.ino(),
            },
        ))
    }

    fn ensure_target(
        &self,
        desired: &TypedDesiredResource<FilesystemSpec>,
        context: &OperationContext,
        root: &ScopedRoot,
    ) -> Result<(), HandlerError> {
        let expected = self.target(desired, root)?;
        let actual = context.target.as_ref().ok_or_else(|| {
            HandlerError::new("filesystem operation requires a scoped-root target identity")
        })?;
        if actual != &expected {
            return Err(HandlerError::new(
                "filesystem target no longer matches the configured scoped root identity",
            ));
        }
        Ok(())
    }

    fn observed(
        desired: &TypedDesiredResource<FilesystemSpec>,
        root: &ScopedRoot,
    ) -> Result<Option<ObservedResource>, HandlerError> {
        let (bytes, metadata) = match root.read_file(&desired.spec.path, MAX_FILE_BYTES) {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(HandlerError::new(format!(
                    "read scoped filesystem resource: {error}"
                )))
            }
        };
        let content = String::from_utf8(bytes)
            .map_err(|_| HandlerError::new("managed filesystem resource is not valid UTF-8"))?;
        let attribute_value = json!({
            "path": desired.spec.path,
            "content": content,
            "mode": metadata.mode() & 0o777,
            "device": metadata.dev(),
            "inode": metadata.ino()
        });
        let attributes = attribute_value
            .as_object()
            .expect("filesystem observation attributes are an object")
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<BTreeMap<_, _>>();
        Ok(Some(ObservedResource {
            id: desired.id.clone(),
            kind: ResourceKind::Filesystem,
            fingerprint: fingerprint(&attribute_value),
            healthy: true,
            attributes,
        }))
    }

    fn ensure_parent_directories(root: &ScopedRoot, path: &str) -> Result<(), HandlerError> {
        let mut current = String::new();
        let segments = path.split('/').collect::<Vec<_>>();
        for segment in segments.iter().take(segments.len().saturating_sub(1)) {
            if !current.is_empty() {
                current.push('/');
            }
            current.push_str(segment);
            match root.metadata(&current) {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => {
                    return Err(HandlerError::new(
                        "filesystem parent component is not a directory",
                    ))
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    root.create_dir(&current, 0o700).map_err(|error| {
                        HandlerError::new(format!("create scoped filesystem parent: {error}"))
                    })?;
                }
                Err(error) => {
                    return Err(HandlerError::new(format!(
                        "inspect scoped filesystem parent: {error}"
                    )))
                }
            }
        }
        Ok(())
    }

    fn desired_matches(
        current: Option<&ObservedResource>,
        desired: &TypedDesiredResource<FilesystemSpec>,
    ) -> bool {
        match desired.spec.state {
            FilesystemState::Absent => current.is_none(),
            FilesystemState::Present => current.is_some_and(|value| {
                value.attributes.get("content").and_then(Value::as_str)
                    == desired.spec.content.as_deref()
                    && value.attributes.get("mode").and_then(Value::as_u64)
                        == Some(desired.spec.mode.unwrap_or(0o600) as u64)
            }),
        }
    }

    fn restore_before(
        root: &ScopedRoot,
        desired: &TypedDesiredResource<FilesystemSpec>,
        before: &ObservedResource,
    ) -> Result<(), HandlerError> {
        let content = before
            .attributes
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| HandlerError::new("captured filesystem state has no content"))?;
        let mode = before
            .attributes
            .get("mode")
            .and_then(Value::as_u64)
            .ok_or_else(|| HandlerError::new("captured filesystem state has no mode"))?
            as u32;
        Self::ensure_parent_directories(root, &desired.spec.path)?;
        root.write_atomic(&desired.spec.path, content.as_bytes(), mode)
            .map_err(|error| {
                HandlerError::new(format!("restore scoped filesystem resource: {error}"))
            })
    }
}

impl TypedResourceHandler for ScopedFilesystemHandler {
    type Spec = FilesystemSpec;

    fn capabilities(&self) -> ResourceHandlerCapabilities {
        ResourceHandlerCapabilities {
            kind: ResourceKind::Filesystem,
            schema_version: FilesystemSpec::SCHEMA_VERSION,
            can_observe: true,
            can_apply: true,
            can_rollback: true,
            supported_platforms: vec!["linux".into()],
            required_host_capabilities: vec![FILESYSTEM_CAPABILITY.into()],
        }
    }

    fn is_converged(
        &self,
        desired: &TypedDesiredResource<Self::Spec>,
        observed: Option<&ObservedResource>,
    ) -> bool {
        match desired.spec.state {
            FilesystemState::Absent => observed.is_none(),
            FilesystemState::Present => observed.is_some_and(|observed| {
                observed.healthy
                    && observed.attributes.get("path").and_then(Value::as_str)
                        == Some(desired.spec.path.as_str())
                    && Self::desired_matches(Some(observed), desired)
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
            if before.id != desired.id || before.kind != ResourceKind::Filesystem || !before.healthy
            {
                return Err(HandlerError::new(
                    "observed filesystem resource identity or health is invalid",
                ));
            }
            if before.attributes.get("path").and_then(Value::as_str)
                != Some(desired.spec.path.as_str())
            {
                return Err(HandlerError::new(
                    "observed filesystem path does not match desired path",
                ));
            }
        }
        let root = self.open_root()?;
        let target = self.target(desired, &root)?;
        Ok(ExecutionPlan {
            summary: match desired.spec.state {
                FilesystemState::Present => format!("reconcile scoped file {}", desired.spec.path),
                FilesystemState::Absent => format!("remove scoped file {}", desired.spec.path),
            },
            reversible: true,
            required_host_capabilities: vec![FILESYSTEM_CAPABILITY.into()],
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
                    "scoped filesystem resource changed after planning; refusing to overwrite concurrent state",
                ));
            }
            match desired.spec.state {
                FilesystemState::Present => {
                    Self::ensure_parent_directories(&root, &desired.spec.path)?;
                    root.write_atomic(
                        &desired.spec.path,
                        desired
                            .spec
                            .content
                            .as_deref()
                            .unwrap_or_default()
                            .as_bytes(),
                        desired.spec.mode.unwrap_or(0o600),
                    )
                    .map_err(|error| {
                        HandlerError::new(format!("apply scoped filesystem resource: {error}"))
                    })?;
                }
                FilesystemState::Absent => {
                    if before.is_some() {
                        root.remove_file(&desired.spec.path).map_err(|error| {
                            HandlerError::new(format!("remove scoped filesystem resource: {error}"))
                        })?;
                    }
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
                if !Self::desired_matches(current.as_ref(), desired) {
                    return Err(HandlerError::new(
                        "scoped filesystem resource changed outside this operation; refusing rollback",
                    ));
                }
                Self::restore_before(&root, desired, before)?;
            } else if let Some(current) = current {
                if !Self::desired_matches(Some(&current), desired) {
                    return Err(HandlerError::new(
                        "new scoped filesystem resource changed outside this operation; refusing rollback",
                    ));
                }
                root.remove_file(&desired.spec.path).map_err(|error| {
                    HandlerError::new(format!("rollback scoped filesystem resource: {error}"))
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
            "eyval-filesystem-provider-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn desired(content: &str) -> TypedDesiredResource<FilesystemSpec> {
        TypedDesiredResource {
            id: ResourceId("managed-service-config".into()),
            revision: 1,
            spec: FilesystemSpec {
                path: "services/api.conf".into(),
                state: FilesystemState::Present,
                content: Some(content.into()),
                mode: Some(0o600),
            },
        }
    }

    fn context(
        desired: &TypedDesiredResource<FilesystemSpec>,
        target: TargetIdentity,
    ) -> OperationContext {
        OperationContext {
            operation_id: "filesystem-op".into(),
            idempotency_key: "filesystem-idem".into(),
            action: OperationAction::Apply,
            principal: ExecutionPrincipal::system(),
            resource_id: desired.id.clone(),
            revision: desired.revision,
            host_context: None,
            target: Some(target),
        }
    }

    #[tokio::test]
    async fn rollback_removes_a_file_created_by_the_failed_operation() {
        let root_path = root();
        let handler = ScopedFilesystemHandler::new(&root_path);
        let desired = desired("version=1\n");
        let empty_context = OperationContext {
            operation_id: "filesystem-op".into(),
            idempotency_key: "filesystem-idem".into(),
            action: OperationAction::Apply,
            principal: ExecutionPrincipal::system(),
            resource_id: desired.id.clone(),
            revision: desired.revision,
            host_context: None,
            target: None,
        };
        let before = handler.observe(&desired, &empty_context).await.unwrap();
        assert!(before.is_none());
        let plan = handler.plan(&desired, before.as_ref()).unwrap();
        let context = context(&desired, plan.target.clone());

        handler
            .apply(&desired, &plan, before.as_ref(), &context)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(root_path.join("services/api.conf")).unwrap(),
            "version=1\n"
        );
        handler
            .rollback(&desired, before.as_ref(), &context)
            .await
            .unwrap();
        assert!(!root_path.join("services/api.conf").exists());
        std::fs::remove_dir_all(root_path).unwrap();
    }

    #[tokio::test]
    async fn rollback_restores_previous_content_and_mode_after_update() {
        let root_path = root();
        std::fs::create_dir(root_path.join("services")).unwrap();
        std::fs::write(root_path.join("services/api.conf"), "version=old\n").unwrap();
        std::fs::set_permissions(
            root_path.join("services/api.conf"),
            std::fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        let handler = ScopedFilesystemHandler::new(&root_path);
        let desired = desired("version=new\n");
        let empty_context = OperationContext {
            operation_id: "filesystem-op".into(),
            idempotency_key: "filesystem-idem".into(),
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
        handler
            .rollback(&desired, before.as_ref(), &context)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(root_path.join("services/api.conf")).unwrap(),
            "version=old\n"
        );
        assert_eq!(
            std::fs::metadata(root_path.join("services/api.conf"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        std::fs::remove_dir_all(root_path).unwrap();
    }
}
