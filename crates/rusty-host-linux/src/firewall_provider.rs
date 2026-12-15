use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rusty_runtime::{
    fingerprint,
    handler::{HandlerError, HandlerFuture, OperationContext},
    model::{
        FirewallAction, FirewallPolicySpec, ObservedResource, ResourceKind, ResourceSpecType,
        TransportProtocol, TypedDesiredResource,
    },
    ExecutionPlan, ResourceHandlerCapabilities, TargetIdentity, TargetScope, TypedResourceHandler,
};
use serde_json::{json, Value};

use crate::command;

const FIREWALL_CAPABILITIES: &[&str] = &[
    "host.linux.firewall.nftables",
    "host.linux.capability.net_admin.effective",
];
const COMMAND_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_OUTPUT: usize = 256 * 1024;

pub trait NftablesBackend: Send + Sync {
    fn list_table(&self, table: &str) -> Result<Option<String>, HandlerError>;
    fn apply_script(&self, script: &str) -> Result<(), HandlerError>;
}

#[derive(Clone, Debug)]
pub struct NftablesExecutor {
    binary: PathBuf,
}

impl Default for NftablesExecutor {
    fn default() -> Self {
        let binary = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]
            .into_iter()
            .map(PathBuf::from)
            .find(|path| path.is_file())
            .unwrap_or_else(|| PathBuf::from("/usr/sbin/nft"));
        Self { binary }
    }
}

impl NftablesExecutor {
    fn run(&self, args: &[&str]) -> Result<(bool, String, String), HandlerError> {
        let output = command::run(&self.binary, args, COMMAND_TIMEOUT, MAX_OUTPUT)
            .map_err(|error| HandlerError::new(format!("nftables command failed: {error}")))?;
        Ok((
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ))
    }

    fn apply_script(&self, script: &str) -> Result<(), HandlerError> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("eyval-nft-{}-{nonce}.nft", std::process::id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|error| {
                HandlerError::new(format!("create private nftables transaction: {error}"))
            })?;
        let result = file
            .write_all(script.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|error| HandlerError::new(format!("write nftables transaction: {error}")));
        drop(file);
        if let Err(error) = result {
            let _ = std::fs::remove_file(&path);
            return Err(error);
        }
        let path_string = path.to_string_lossy().into_owned();
        let result = self
            .run(&["-f", &path_string])
            .and_then(|(success, _, stderr)| {
                if success {
                    Ok(())
                } else {
                    Err(HandlerError::new(format!(
                        "nftables transaction failed: {}",
                        stderr[..stderr.len().min(512)].replace(['\r', '\n'], " ")
                    )))
                }
            });
        let _ = std::fs::remove_file(&path);
        result
    }
}

impl NftablesBackend for NftablesExecutor {
    fn list_table(&self, table: &str) -> Result<Option<String>, HandlerError> {
        let (success, stdout, stderr) = self.run(&["list", "table", "inet", table])?;
        if success {
            return Ok(Some(stdout));
        }
        if stderr.contains("No such file") || stderr.contains("does not exist") {
            return Ok(None);
        }
        Err(HandlerError::new(format!(
            "inspect nftables table: {}",
            stderr[..stderr.len().min(512)].replace(['\r', '\n'], " ")
        )))
    }

    fn apply_script(&self, script: &str) -> Result<(), HandlerError> {
        NftablesExecutor::apply_script(self, script)
    }
}

#[derive(Clone)]
pub struct FirewallPolicyHandler {
    executor: Arc<dyn NftablesBackend>,
}

impl Default for FirewallPolicyHandler {
    fn default() -> Self {
        Self::new(Arc::new(NftablesExecutor::default()))
    }
}

impl FirewallPolicyHandler {
    pub fn new(executor: Arc<dyn NftablesBackend>) -> Self {
        Self { executor }
    }

    fn resource_marker(desired: &TypedDesiredResource<FirewallPolicySpec>) -> String {
        fingerprint(&Value::String(desired.id.0.clone()))
    }

    fn spec_marker(desired: &TypedDesiredResource<FirewallPolicySpec>) -> String {
        fingerprint(&serde_json::to_value(&desired.spec).unwrap_or(Value::Null))
    }

    fn action(action: FirewallAction) -> &'static str {
        match action {
            FirewallAction::Accept => "accept",
            FirewallAction::Drop => "drop",
            FirewallAction::Reject => "reject",
        }
    }

    fn script(desired: &TypedDesiredResource<FirewallPolicySpec>, replace: bool) -> String {
        let mut lines = Vec::new();
        if replace {
            lines.push(format!("delete table inet {}", desired.spec.table));
        }
        lines.push(format!(
            "add table inet {} {{ comment \"eyval-resource:{} eyval-spec:{}\"; }}",
            desired.spec.table,
            Self::resource_marker(desired),
            Self::spec_marker(desired),
        ));
        lines.push(format!(
            "add chain inet {} {} {{ type filter hook input priority 0; policy {}; }}",
            desired.spec.table,
            desired.spec.chain,
            Self::action(desired.spec.default_action),
        ));
        for rule in &desired.spec.rules {
            let mut parts = Vec::new();
            if let Some(source) = rule.source {
                parts.push(format!(
                    "{} saddr {}",
                    if source.addr().is_ipv4() { "ip" } else { "ip6" },
                    source
                ));
            }
            if let Some(destination) = rule.destination {
                parts.push(format!(
                    "{} daddr {}",
                    if destination.addr().is_ipv4() {
                        "ip"
                    } else {
                        "ip6"
                    },
                    destination
                ));
            }
            if let Some(protocol) = rule.protocol {
                let name = match protocol {
                    TransportProtocol::Tcp => "tcp",
                    TransportProtocol::Udp => "udp",
                    TransportProtocol::Icmp => "icmp",
                    TransportProtocol::Icmpv6 => "icmpv6",
                };
                parts.push(name.into());
                if let Some(port) = rule.destination_port {
                    parts.push(format!("dport {port}"));
                }
            }
            parts.push(Self::action(rule.action).into());
            lines.push(format!(
                "add rule inet {} {} {}",
                desired.spec.table,
                desired.spec.chain,
                parts.join(" ")
            ));
        }
        lines.join("\n") + "\n"
    }

    fn observed(
        &self,
        desired: &TypedDesiredResource<FirewallPolicySpec>,
    ) -> Result<Option<ObservedResource>, HandlerError> {
        let Some(stdout) = self.executor.list_table(&desired.spec.table)? else {
            return Ok(None);
        };
        let resource_marker = Self::resource_marker(desired);
        let spec_marker = Self::spec_marker(desired);
        let marker = format!("eyval-resource:{resource_marker}");
        if !stdout.contains(&marker) {
            return Err(HandlerError::new(
                "nftables table exists but is not owned by this Eyval resource",
            ));
        }
        let managed_spec = stdout
            .split("eyval-spec:")
            .nth(1)
            .and_then(|value| {
                value
                    .split(|character: char| !character.is_ascii_hexdigit())
                    .next()
            })
            .unwrap_or_default()
            .to_owned();
        let attribute_value = json!({
            "table": desired.spec.table,
            "chain": desired.spec.chain,
            "raw_script": stdout,
            "resource_marker": resource_marker,
            "managed_spec": managed_spec,
            "expected_spec": spec_marker
        });
        let attributes = attribute_value
            .as_object()
            .expect("firewall observation attributes are an object")
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<BTreeMap<_, _>>();
        Ok(Some(ObservedResource {
            id: desired.id.clone(),
            kind: ResourceKind::FirewallPolicy,
            fingerprint: fingerprint(&attribute_value),
            healthy: true,
            attributes,
        }))
    }

    fn target(desired: &TypedDesiredResource<FirewallPolicySpec>) -> TargetIdentity {
        TargetIdentity::new(
            ResourceKind::FirewallPolicy,
            desired.id.clone(),
            "host",
            TargetScope::Host,
        )
    }

    fn ensure_target(
        desired: &TypedDesiredResource<FirewallPolicySpec>,
        context: &OperationContext,
    ) -> Result<(), HandlerError> {
        if context.target.as_ref() != Some(&Self::target(desired)) {
            return Err(HandlerError::new(
                "firewall policy host target changed after planning",
            ));
        }
        Ok(())
    }

    fn delete_table(&self, table: &str) -> Result<(), HandlerError> {
        let script = format!("delete table inet {table}\n");
        self.executor.apply_script(&script)
    }
}

impl TypedResourceHandler for FirewallPolicyHandler {
    type Spec = FirewallPolicySpec;

    fn capabilities(&self) -> ResourceHandlerCapabilities {
        ResourceHandlerCapabilities {
            kind: ResourceKind::FirewallPolicy,
            schema_version: FirewallPolicySpec::SCHEMA_VERSION,
            can_observe: true,
            can_apply: true,
            can_rollback: true,
            supported_platforms: vec!["linux".into()],
            required_host_capabilities: FIREWALL_CAPABILITIES
                .iter()
                .map(|value| (*value).into())
                .collect(),
        }
    }

    fn is_converged(
        &self,
        desired: &TypedDesiredResource<Self::Spec>,
        observed: Option<&ObservedResource>,
    ) -> bool {
        let Some(observed) = observed else {
            return false;
        };
        let expected_resource = Self::resource_marker(desired);
        let expected_spec = Self::spec_marker(desired);
        observed.healthy
            && observed.attributes.get("table").and_then(Value::as_str)
                == Some(desired.spec.table.as_str())
            && observed.attributes.get("chain").and_then(Value::as_str)
                == Some(desired.spec.chain.as_str())
            && observed
                .attributes
                .get("resource_marker")
                .and_then(Value::as_str)
                == Some(expected_resource.as_str())
            && observed
                .attributes
                .get("expected_spec")
                .and_then(Value::as_str)
                == Some(expected_spec.as_str())
            && observed
                .attributes
                .get("managed_spec")
                .and_then(Value::as_str)
                == Some(expected_spec.as_str())
    }

    fn observe<'a>(
        &'a self,
        desired: &'a TypedDesiredResource<Self::Spec>,
        _context: &'a OperationContext,
    ) -> HandlerFuture<'a, Option<ObservedResource>> {
        Box::pin(async move { self.observed(desired) })
    }

    fn plan(
        &self,
        desired: &TypedDesiredResource<Self::Spec>,
        before: Option<&ObservedResource>,
    ) -> Result<ExecutionPlan, HandlerError> {
        if let Some(before) = before {
            if before.id != desired.id
                || before.kind != ResourceKind::FirewallPolicy
                || !before.healthy
            {
                return Err(HandlerError::new(
                    "observed firewall policy identity or health is invalid",
                ));
            }
            if before.attributes.get("table").and_then(Value::as_str)
                != Some(desired.spec.table.as_str())
            {
                return Err(HandlerError::new(
                    "observed firewall table does not match desired table",
                ));
            }
        }
        Ok(ExecutionPlan {
            summary: format!("reconcile owned nftables table {}", desired.spec.table),
            reversible: true,
            required_host_capabilities: FIREWALL_CAPABILITIES
                .iter()
                .map(|value| (*value).into())
                .collect(),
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
            Self::ensure_target(desired, context)?;
            let current = self.observed(desired)?;
            if current.as_ref().map(|value| &value.fingerprint)
                != before.map(|value| &value.fingerprint)
            {
                return Err(HandlerError::new(
                    "nftables table changed after planning; refusing concurrent mutation",
                ));
            }
            self.executor
                .apply_script(&Self::script(desired, before.is_some()))?;
            let verified = self
                .observed(desired)?
                .ok_or_else(|| HandlerError::new("nftables table is missing after apply"))?;
            if verified
                .attributes
                .get("managed_spec")
                .and_then(Value::as_str)
                != Some(Self::spec_marker(desired).as_str())
            {
                return Err(HandlerError::new(
                    "nftables table does not contain the expected managed spec marker",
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
            Self::ensure_target(desired, context)?;
            let current = self.observed(desired)?;
            match before {
                Some(before) => {
                    let Some(current) = current else {
                        return Err(HandlerError::new(
                            "owned nftables table disappeared before rollback",
                        ));
                    };
                    if current.fingerprint == before.fingerprint {
                        return Ok(());
                    }
                    if current
                        .attributes
                        .get("managed_spec")
                        .and_then(Value::as_str)
                        != Some(Self::spec_marker(desired).as_str())
                    {
                        return Err(HandlerError::new(
                            "nftables table changed outside this operation; refusing rollback",
                        ));
                    }
                    let raw = before
                        .attributes
                        .get("raw_script")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            HandlerError::new("captured nftables state has no restore script")
                        })?;
                    self.executor.apply_script(&format!(
                        "delete table inet {}\n{raw}",
                        desired.spec.table
                    ))?;
                }
                None => {
                    if let Some(current) = current {
                        if current
                            .attributes
                            .get("managed_spec")
                            .and_then(Value::as_str)
                            != Some(Self::spec_marker(desired).as_str())
                        {
                            return Err(HandlerError::new(
                                "new nftables table changed outside this operation; refusing rollback",
                            ));
                        }
                        self.delete_table(&desired.spec.table)?;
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
        model::{AddressFamily, FirewallRule, ResourceId},
        transaction::OperationAction,
    };
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    };

    #[derive(Default)]
    struct FakeNftBackend {
        current: Mutex<Option<String>>,
        fail_after_apply: AtomicBool,
    }

    impl NftablesBackend for FakeNftBackend {
        fn list_table(&self, _table: &str) -> Result<Option<String>, HandlerError> {
            Ok(self.current.lock().unwrap().clone())
        }

        fn apply_script(&self, script: &str) -> Result<(), HandlerError> {
            if let Some(index) = script.find("add table inet ") {
                *self.current.lock().unwrap() = Some(script[index..].to_owned());
                if self.fail_after_apply.swap(false, Ordering::SeqCst) {
                    return Err(HandlerError::new("injected post-commit nftables failure"));
                }
                return Ok(());
            }
            *self.current.lock().unwrap() = None;
            Ok(())
        }
    }

    fn desired() -> TypedDesiredResource<FirewallPolicySpec> {
        TypedDesiredResource {
            id: ResourceId("firewall-api".into()),
            revision: 1,
            spec: FirewallPolicySpec {
                family: AddressFamily::Ipv4,
                table: "eyval_api".into(),
                chain: "eyval_input".into(),
                default_action: FirewallAction::Drop,
                rules: vec![FirewallRule {
                    source: Some("192.0.2.0/24".parse().unwrap()),
                    destination: None,
                    protocol: Some(TransportProtocol::Tcp),
                    destination_port: Some(443),
                    action: FirewallAction::Accept,
                }],
            },
        }
    }

    fn context(
        desired: &TypedDesiredResource<FirewallPolicySpec>,
        target: TargetIdentity,
    ) -> OperationContext {
        OperationContext {
            operation_id: "firewall-op".into(),
            idempotency_key: "firewall-idem".into(),
            action: OperationAction::Apply,
            principal: ExecutionPrincipal::system(),
            resource_id: desired.id.clone(),
            revision: desired.revision,
            host_context: None,
            target: Some(target),
        }
    }

    #[tokio::test]
    async fn rolls_back_an_applied_table_when_transaction_reports_failure() {
        let backend = Arc::new(FakeNftBackend::default());
        backend.fail_after_apply.store(true, Ordering::SeqCst);
        let handler = FirewallPolicyHandler::new(backend.clone());
        let desired = desired();
        let initial_context = OperationContext {
            operation_id: "firewall-op".into(),
            idempotency_key: "firewall-idem".into(),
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
        assert!(backend.current.lock().unwrap().is_some());

        handler
            .rollback(&desired, before.as_ref(), &context)
            .await
            .unwrap();
        assert!(backend.current.lock().unwrap().is_none());
    }
}
