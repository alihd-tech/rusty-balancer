use crate::{
    engine::fingerprint,
    host::{CapabilityState, HostCapabilityGate, HostExecutionContext, TargetIdentity},
    model::{
        DesiredResource, ObservedResource, ResourceKind, ResourceSpecType, TypedDesiredResource,
    },
    transaction::OperationAction,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt,
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

pub type HandlerFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, HandlerError>> + Send + 'a>>;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceHandlerCapabilities {
    pub kind: ResourceKind,
    pub schema_version: u32,
    pub can_observe: bool,
    pub can_apply: bool,
    pub can_rollback: bool,
    #[serde(default)]
    pub supported_platforms: Vec<String>,
    #[serde(default)]
    pub required_host_capabilities: Vec<String>,
}

impl ResourceHandlerCapabilities {
    pub fn read_only(kind: ResourceKind, schema_version: u32) -> Self {
        Self {
            kind,
            schema_version,
            can_observe: true,
            can_apply: false,
            can_rollback: false,
            supported_platforms: Vec::new(),
            required_host_capabilities: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionPlan {
    pub summary: String,
    pub reversible: bool,
    #[serde(default)]
    pub required_host_capabilities: Vec<String>,
    pub target: TargetIdentity,
}

impl ExecutionPlan {
    pub fn validate(&self) -> Result<(), HandlerError> {
        if self.summary.trim().is_empty() || self.summary.len() > 512 {
            return Err(HandlerError::new(
                "execution plan summary must be 1..=512 bytes",
            ));
        }
        self.target
            .validate()
            .map_err(|error| HandlerError::new(format!("invalid target identity: {error}")))?;
        if self.required_host_capabilities.iter().any(|value| {
            value.is_empty()
                || value.len() > 128
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
        }) {
            return Err(HandlerError::new(
                "execution plan contains an invalid host capability identifier",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationContext {
    pub operation_id: String,
    pub idempotency_key: String,
    pub action: OperationAction,
    pub principal: ExecutionPrincipal,
    pub resource_id: crate::model::ResourceId,
    pub revision: u64,
    pub host_context: Option<HostExecutionContext>,
    pub target: Option<TargetIdentity>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionPrincipal {
    pub id: String,
}

impl ExecutionPrincipal {
    pub fn new(id: impl Into<String>) -> Result<Self, AuthorizationError> {
        let id = id.into();
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._:@-".contains(&byte))
        {
            return Err(AuthorizationError::new(
                "principal ID must be 1..=128 safe ASCII characters",
            ));
        }
        Ok(Self { id })
    }

    pub fn system() -> Self {
        Self {
            id: "system:runtime".into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationRequest {
    /// Control-plane operation identity; absent for standalone local use.
    pub operation_id: Option<String>,
    pub attempt_id: Option<String>,
    pub idempotency_key: Option<String>,
    pub principal: ExecutionPrincipal,
    pub action: OperationAction,
    pub resource_id: crate::model::ResourceId,
    pub kind: ResourceKind,
    pub revision: u64,
    pub required_host_capabilities: Vec<String>,
    pub supported_platforms: Vec<String>,
    pub host_context: Option<HostExecutionContext>,
    pub target: Option<TargetIdentity>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationGrant {
    pub principal_id: String,
    pub policy_id: String,
    pub granted_unix_ms: u128,
}

pub trait ExecutionAuthorizer: Send + Sync {
    fn authorize(
        &self,
        request: &AuthorizationRequest,
    ) -> Result<AuthorizationGrant, AuthorizationError>;
}

/// Default process policy: observation is allowed, but every mutation is denied.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReadOnlyAuthorizer;

impl ExecutionAuthorizer for ReadOnlyAuthorizer {
    fn authorize(
        &self,
        request: &AuthorizationRequest,
    ) -> Result<AuthorizationGrant, AuthorizationError> {
        if request.action != OperationAction::Observe {
            return Err(AuthorizationError::new(format!(
                "read-only policy denies {:?} for {}",
                request.action, request.resource_id.0
            )));
        }
        Ok(AuthorizationGrant::new(
            request.principal.id.clone(),
            "runtime.read_only",
        ))
    }
}

/// Enforces detected host capabilities before delegating to the configured
/// principal/action authorization policy. Only positively verified evidence
/// is admissible; unavailable, degraded and unknown states all fail closed.
pub struct CapabilityGatedAuthorizer<A> {
    inner: A,
    gate: HostCapabilityGate,
}

impl<A> CapabilityGatedAuthorizer<A> {
    pub fn new(inner: A, gate: HostCapabilityGate) -> Self {
        Self { inner, gate }
    }
}

impl<A: ExecutionAuthorizer> ExecutionAuthorizer for CapabilityGatedAuthorizer<A> {
    fn authorize(
        &self,
        request: &AuthorizationRequest,
    ) -> Result<AuthorizationGrant, AuthorizationError> {
        let snapshot = self.gate.snapshot();
        if matches!(
            request.action,
            OperationAction::Apply | OperationAction::Rollback
        ) {
            let Some(target) = request.target.as_ref() else {
                return Err(AuthorizationError::new(
                    "mutating authorization requires a target-scoped identity",
                ));
            };
            let Some(host_context) = request.host_context.as_ref() else {
                return Err(AuthorizationError::new(
                    "mutating authorization requires a captured host execution context",
                ));
            };
            if !host_context.is_complete() || host_context.validate().is_err() {
                return Err(AuthorizationError::new(
                    "mutating authorization requires a complete, valid host execution context",
                ));
            }
            if host_context.platform != snapshot.platform
                || host_context.kernel_release != snapshot.kernel_release
            {
                return Err(AuthorizationError::new(
                    "host capability evidence and execution context identify different hosts",
                ));
            }
            if snapshot.execution_context_fingerprint.as_deref()
                != Some(host_context.fingerprint().as_str())
            {
                return Err(AuthorizationError::new(
                    "host capability evidence and captured execution context fingerprints differ",
                ));
            }
            if target.resource_kind != request.kind || target.resource_id != request.resource_id {
                return Err(AuthorizationError::new(
                    "target identity does not match the authorized resource",
                ));
            }
            target.validate().map_err(|error| {
                AuthorizationError::new(format!("invalid target identity: {error}"))
            })?;
        }
        if !request.supported_platforms.is_empty()
            && !request
                .supported_platforms
                .iter()
                .any(|platform| platform == &snapshot.platform)
        {
            return Err(AuthorizationError::new(format!(
                "handler does not support host platform {}",
                snapshot.platform
            )));
        }
        for check in snapshot.assess(&request.required_host_capabilities) {
            if check.state != CapabilityState::Available {
                return Err(AuthorizationError::new(format!(
                    "host capability {} is {:?}: {}",
                    check.id,
                    check.state,
                    check
                        .detail
                        .unwrap_or_else(|| "no supporting evidence".into())
                )));
            }
        }
        self.inner.authorize(request)
    }
}

impl AuthorizationGrant {
    pub fn new(principal_id: String, policy_id: impl Into<String>) -> Self {
        Self {
            principal_id,
            policy_id: policy_id.into(),
            granted_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationError {
    pub message: String,
}

impl AuthorizationError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AuthorizationError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandlerError {
    pub message: String,
}

impl HandlerError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for HandlerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HandlerError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RegistryError {
    DuplicateKind(ResourceKind),
    CapabilityMismatch(ResourceKind, String),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateKind(kind) => write!(f, "a handler for {kind} is already registered"),
            Self::CapabilityMismatch(kind, message) => {
                write!(f, "invalid {kind} handler capabilities: {message}")
            }
        }
    }
}

impl std::error::Error for RegistryError {}

/// Implement this trait with a concrete, strongly typed resource specification.
/// The registry erases the type only at the dispatch boundary.
pub trait TypedResourceHandler: Send + Sync + 'static {
    type Spec: ResourceSpecType;

    fn capabilities(&self) -> ResourceHandlerCapabilities;

    /// Compare observed host state with the typed desired state. Providers with
    /// partial or resource-specific semantics override this method.
    fn is_converged(
        &self,
        desired: &TypedDesiredResource<Self::Spec>,
        observed: Option<&ObservedResource>,
    ) -> bool {
        observed.is_some_and(|observed| {
            observed.healthy
                && observed.fingerprint
                    == fingerprint(&serde_json::to_value(&desired.spec).unwrap_or(serde_json::Value::Null))
        })
    }

    fn observe<'a>(
        &'a self,
        desired: &'a TypedDesiredResource<Self::Spec>,
        context: &'a OperationContext,
    ) -> HandlerFuture<'a, Option<ObservedResource>>;

    fn plan(
        &self,
        desired: &TypedDesiredResource<Self::Spec>,
        before: Option<&ObservedResource>,
    ) -> Result<ExecutionPlan, HandlerError>;

    /// Apply must be idempotent for the supplied operation ID and idempotency key.
    fn apply<'a>(
        &'a self,
        desired: &'a TypedDesiredResource<Self::Spec>,
        plan: &'a ExecutionPlan,
        before: Option<&'a ObservedResource>,
        context: &'a OperationContext,
    ) -> HandlerFuture<'a, ()>;

    /// Restore the captured pre-change state. None means the resource was absent.
    fn rollback<'a>(
        &'a self,
        desired: &'a TypedDesiredResource<Self::Spec>,
        before: Option<&'a ObservedResource>,
        context: &'a OperationContext,
    ) -> HandlerFuture<'a, ()>;
}

pub(crate) trait ErasedResourceHandler: Send + Sync {
    fn capabilities(&self) -> ResourceHandlerCapabilities;
    fn is_converged(
        &self,
        desired: &DesiredResource,
        observed: Option<&ObservedResource>,
    ) -> bool;
    fn observe<'a>(
        &'a self,
        desired: &'a DesiredResource,
        context: &'a OperationContext,
    ) -> HandlerFuture<'a, Option<ObservedResource>>;
    fn plan(
        &self,
        desired: &DesiredResource,
        before: Option<&ObservedResource>,
    ) -> Result<ExecutionPlan, HandlerError>;
    fn apply<'a>(
        &'a self,
        desired: &'a DesiredResource,
        plan: &'a ExecutionPlan,
        before: Option<&'a ObservedResource>,
        context: &'a OperationContext,
    ) -> HandlerFuture<'a, ()>;
    fn rollback<'a>(
        &'a self,
        desired: &'a DesiredResource,
        before: Option<&'a ObservedResource>,
        context: &'a OperationContext,
    ) -> HandlerFuture<'a, ()>;
}

struct TypedHandlerAdapter<H: TypedResourceHandler> {
    inner: Arc<H>,
}

impl<H: TypedResourceHandler> TypedHandlerAdapter<H> {
    fn decode(
        &self,
        desired: &DesiredResource,
    ) -> Result<TypedDesiredResource<H::Spec>, HandlerError> {
        desired
            .typed::<H::Spec>()
            .map_err(|error| HandlerError::new(error.to_string()))
    }
}

impl<H: TypedResourceHandler> ErasedResourceHandler for TypedHandlerAdapter<H> {
    fn capabilities(&self) -> ResourceHandlerCapabilities {
        self.inner.capabilities()
    }

    fn is_converged(
        &self,
        desired: &DesiredResource,
        observed: Option<&ObservedResource>,
    ) -> bool {
        let Ok(typed) = self.decode(desired) else {
            return false;
        };
        if let Some(observed) = observed {
            if observed.id != desired.id || observed.kind != desired.kind || !observed.healthy {
                return false;
            }
        }
        self.inner.is_converged(&typed, observed)
    }

    fn observe<'a>(
        &'a self,
        desired: &'a DesiredResource,
        context: &'a OperationContext,
    ) -> HandlerFuture<'a, Option<ObservedResource>> {
        Box::pin(async move {
            let typed = self.decode(desired)?;
            self.inner.observe(&typed, context).await
        })
    }

    fn plan(
        &self,
        desired: &DesiredResource,
        before: Option<&ObservedResource>,
    ) -> Result<ExecutionPlan, HandlerError> {
        let typed = self.decode(desired)?;
        self.inner.plan(&typed, before)
    }

    fn apply<'a>(
        &'a self,
        desired: &'a DesiredResource,
        plan: &'a ExecutionPlan,
        before: Option<&'a ObservedResource>,
        context: &'a OperationContext,
    ) -> HandlerFuture<'a, ()> {
        Box::pin(async move {
            let typed = self.decode(desired)?;
            self.inner.apply(&typed, plan, before, context).await
        })
    }

    fn rollback<'a>(
        &'a self,
        desired: &'a DesiredResource,
        before: Option<&'a ObservedResource>,
        context: &'a OperationContext,
    ) -> HandlerFuture<'a, ()> {
        Box::pin(async move {
            let typed = self.decode(desired)?;
            self.inner.rollback(&typed, before, context).await
        })
    }
}

#[derive(Clone, Default)]
pub struct ResourceHandlerRegistry {
    handlers: BTreeMap<ResourceKind, Arc<dyn ErasedResourceHandler>>,
}

impl ResourceHandlerRegistry {
    pub fn register<H: TypedResourceHandler>(&mut self, handler: H) -> Result<(), RegistryError> {
        let capabilities = handler.capabilities();
        let kind = H::Spec::KIND;

        if capabilities.kind != kind {
            return Err(RegistryError::CapabilityMismatch(
                kind,
                format!("handler declares kind {}", capabilities.kind),
            ));
        }
        if capabilities.schema_version != H::Spec::SCHEMA_VERSION {
            return Err(RegistryError::CapabilityMismatch(
                kind,
                format!(
                    "handler schema version {} does not match resource schema version {}",
                    capabilities.schema_version,
                    H::Spec::SCHEMA_VERSION
                ),
            ));
        }
        if !capabilities.can_observe {
            return Err(RegistryError::CapabilityMismatch(
                kind,
                "every handler must support observation for verification and recovery".into(),
            ));
        }
        if capabilities.can_rollback && !capabilities.can_apply {
            return Err(RegistryError::CapabilityMismatch(
                kind,
                "rollback requires apply support".into(),
            ));
        }
        let mut platforms = capabilities.supported_platforms.clone();
        platforms.sort();
        platforms.dedup();
        if platforms.len() != capabilities.supported_platforms.len()
            || platforms.iter().any(|value| {
                value.is_empty()
                    || value.len() > 32
                    || !value.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            })
        {
            return Err(RegistryError::CapabilityMismatch(
                kind,
                "supported platforms must be unique lowercase platform identifiers".into(),
            ));
        }
        let mut required = capabilities.required_host_capabilities.clone();
        required.sort();
        required.dedup();
        if required.len() != capabilities.required_host_capabilities.len()
            || required.iter().any(|value| {
                value.is_empty()
                    || value.len() > 128
                    || !value
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
            })
        {
            return Err(RegistryError::CapabilityMismatch(
                kind,
                "required host capabilities must be unique safe identifiers".into(),
            ));
        }
        if self.handlers.contains_key(&kind) {
            return Err(RegistryError::DuplicateKind(kind));
        }

        self.handlers.insert(
            kind,
            Arc::new(TypedHandlerAdapter {
                inner: Arc::new(handler),
            }),
        );
        Ok(())
    }

    pub fn capabilities(&self) -> Vec<ResourceHandlerCapabilities> {
        self.handlers
            .values()
            .map(|handler| handler.capabilities())
            .collect()
    }

    pub fn contains(&self, kind: ResourceKind) -> bool {
        self.handlers.contains_key(&kind)
    }

    pub fn is_empty(&self) -> bool {
        self.handlers.is_empty()
    }

    pub fn len(&self) -> usize {
        self.handlers.len()
    }

    pub(crate) fn resolve(&self, kind: ResourceKind) -> Option<&dyn ErasedResourceHandler> {
        self.handlers.get(&kind).map(Arc::as_ref)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NetworkSpec, ResourceSpecType};

    struct NetworkObserver;

    impl TypedResourceHandler for NetworkObserver {
        type Spec = NetworkSpec;

        fn capabilities(&self) -> ResourceHandlerCapabilities {
            ResourceHandlerCapabilities::read_only(
                ResourceKind::Network,
                NetworkSpec::SCHEMA_VERSION,
            )
        }

        fn observe<'a>(
            &'a self,
            _desired: &'a TypedDesiredResource<Self::Spec>,
            _context: &'a OperationContext,
        ) -> HandlerFuture<'a, Option<ObservedResource>> {
            Box::pin(async { Ok(None) })
        }

        fn plan(
            &self,
            _desired: &TypedDesiredResource<Self::Spec>,
            _before: Option<&ObservedResource>,
        ) -> Result<ExecutionPlan, HandlerError> {
            Err(HandlerError::new("read-only handler cannot plan mutations"))
        }

        fn apply<'a>(
            &'a self,
            _desired: &'a TypedDesiredResource<Self::Spec>,
            _plan: &'a ExecutionPlan,
            _before: Option<&'a ObservedResource>,
            _context: &'a OperationContext,
        ) -> HandlerFuture<'a, ()> {
            Box::pin(async { Err(HandlerError::new("read-only handler")) })
        }

        fn rollback<'a>(
            &'a self,
            _desired: &'a TypedDesiredResource<Self::Spec>,
            _before: Option<&'a ObservedResource>,
            _context: &'a OperationContext,
        ) -> HandlerFuture<'a, ()> {
            Box::pin(async { Err(HandlerError::new("read-only handler")) })
        }
    }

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

    fn authorization_request() -> AuthorizationRequest {
        AuthorizationRequest {
            operation_id: None,
            attempt_id: None,
            idempotency_key: None,
            principal: ExecutionPrincipal::system(),
            action: OperationAction::Apply,
            resource_id: crate::model::ResourceId("network:wan0".into()),
            kind: ResourceKind::Network,
            revision: 1,
            required_host_capabilities: vec!["host.linux.capability.net_admin.effective".into()],
            supported_platforms: vec!["linux".into()],
            host_context: Some(HostExecutionContext {
                platform: "linux".into(),
                kernel_release: "test".into(),
                boot_id: Some("01234567-89ab-cdef-0123-456789abcdef".into()),
                namespaces: vec![
                    crate::host::NamespaceIdentity {
                        kind: "mnt".into(),
                        inode: 10,
                    },
                    crate::host::NamespaceIdentity {
                        kind: "net".into(),
                        inode: 11,
                    },
                    crate::host::NamespaceIdentity {
                        kind: "pid".into(),
                        inode: 12,
                    },
                ],
                cgroup_membership: Some("0::/".into()),
                observed_at_unix_ms: 1,
            }),
            target: Some(TargetIdentity::new(
                ResourceKind::Network,
                crate::model::ResourceId("network:wan0".into()),
                "netdev:eth0",
                crate::host::TargetScope::NetworkInterface {
                    name: "eth0".into(),
                    ifindex: 2,
                    namespace_inode: 11,
                },
            )),
        }
    }

    fn capability_snapshot_for_request(
        request: &AuthorizationRequest,
    ) -> crate::host::HostCapabilitySnapshot {
        let context = request
            .host_context
            .as_ref()
            .expect("test request has host context");
        let identity = crate::host::HostIdentity {
            platform: context.platform.clone(),
            kernel_release: context.kernel_release.clone(),
        };
        let mut snapshot = crate::host::HostCapabilitySnapshot::unknown(&identity);
        snapshot.execution_context_fingerprint = Some(context.fingerprint());
        snapshot
    }

    #[test]
    fn capability_gate_rejects_mutations_without_target_scope() {
        let mut request = authorization_request();
        let gate = HostCapabilityGate::new(capability_snapshot_for_request(&request));
        let authorizer = CapabilityGatedAuthorizer::new(AllowAll, gate);
        request.target = None;
        let error = authorizer.authorize(&request).unwrap_err();
        assert!(error.message.contains("target-scoped"));
    }

    #[test]
    fn capability_gate_rejects_host_context_from_a_different_host() {
        let mut request = authorization_request();
        let gate = HostCapabilityGate::new(capability_snapshot_for_request(&request));
        let authorizer = CapabilityGatedAuthorizer::new(AllowAll, gate);
        request.host_context.as_mut().unwrap().kernel_release = "different-kernel".into();

        let error = authorizer.authorize(&request).unwrap_err();
        assert!(error.message.contains("different hosts"));
    }

    #[test]
    fn capability_gate_rejects_target_resource_mismatch() {
        let mut request = authorization_request();
        let gate = HostCapabilityGate::new(capability_snapshot_for_request(&request));
        let authorizer = CapabilityGatedAuthorizer::new(AllowAll, gate);
        request.target.as_mut().unwrap().resource_id =
            crate::model::ResourceId("network:other".into());
        let error = authorizer.authorize(&request).unwrap_err();
        assert!(error.message.contains("does not match"));
    }

    #[test]
    fn capability_gate_rejects_evidence_from_a_different_namespace_context() {
        let request = authorization_request();
        let mut snapshot = capability_snapshot_for_request(&request);
        snapshot.capabilities.insert(
            "host.linux.capability.net_admin.effective".into(),
            crate::host::HostCapabilityEvidence {
                state: CapabilityState::Available,
                source: "/proc/self/status".into(),
                detail: Some("effective capability present".into()),
            },
        );
        let gate = HostCapabilityGate::new(snapshot);
        let authorizer = CapabilityGatedAuthorizer::new(AllowAll, gate);
        let mut changed_request = request;
        changed_request.host_context.as_mut().unwrap().namespaces[1].inode += 1;

        let error = authorizer.authorize(&changed_request).unwrap_err();
        assert!(error.message.contains("fingerprints differ"));
    }

    #[test]
    fn capability_gate_fails_closed_for_unknown_and_unavailable_evidence() {
        let request = authorization_request();
        let gate = HostCapabilityGate::new(capability_snapshot_for_request(&request));
        let authorizer = CapabilityGatedAuthorizer::new(AllowAll, gate);

        let error = authorizer.authorize(&request).unwrap_err();
        assert!(error.message.contains("Unknown"));
        assert!(error.message.contains("net_admin"));
    }

    #[test]
    fn capability_gate_delegates_only_after_every_requirement_is_available() {
        let request = authorization_request();
        let mut snapshot = capability_snapshot_for_request(&request);
        snapshot.capabilities.insert(
            "host.linux.capability.net_admin.effective".into(),
            crate::host::HostCapabilityEvidence {
                state: CapabilityState::Available,
                source: "/proc/self/status".into(),
                detail: Some("effective capability present".into()),
            },
        );
        let gate = HostCapabilityGate::new(snapshot);
        let authorizer = CapabilityGatedAuthorizer::new(AllowAll, gate);
        let grant = authorizer.authorize(&request).unwrap();
        assert_eq!(grant.policy_id, "test.allow_all");
    }

    #[test]
    fn registry_discovers_typed_capabilities_and_rejects_duplicate_kinds() {
        let mut registry = ResourceHandlerRegistry::default();
        registry.register(NetworkObserver).unwrap();

        let capabilities = registry.capabilities();
        assert_eq!(capabilities.len(), 1);
        assert_eq!(capabilities[0].kind, ResourceKind::Network);
        assert!(capabilities[0].can_observe);
        assert!(!capabilities[0].can_apply);
        assert!(registry.contains(ResourceKind::Network));
        assert!(matches!(
            registry.register(NetworkObserver),
            Err(RegistryError::DuplicateKind(ResourceKind::Network))
        ));
    }
}
