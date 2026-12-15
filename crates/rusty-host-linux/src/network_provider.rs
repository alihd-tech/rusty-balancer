use std::{
    collections::BTreeMap, ffi::OsString, net::IpAddr, path::PathBuf, sync::Arc, time::Duration,
};

use ipnet::IpNet;
use rusty_runtime::{
    fingerprint,
    handler::{HandlerError, HandlerFuture, OperationContext},
    host::{TargetIdentity, TargetScope},
    model::{
        NetworkRouteSpec, NetworkSpec, ObservedResource, ResourceKind, ResourceSpecType,
        TypedDesiredResource,
    },
    ExecutionPlan, ResourceHandlerCapabilities, TypedResourceHandler,
};
use serde_json::{json, Value};

use crate::command;

const NETWORK_CAPABILITIES: &[&str] = &[
    "host.linux.network.netlink",
    "host.linux.capability.net_admin.effective",
];
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_OUTPUT: usize = 256 * 1024;

#[derive(Clone, Debug)]
pub struct NetworkCommandOutput {
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub trait NetworkExecutor: Send + Sync {
    fn run(&self, args: &[String]) -> Result<NetworkCommandOutput, HandlerError>;
}

#[derive(Clone, Debug)]
pub struct CommandNetworkExecutor {
    binary: PathBuf,
}

impl Default for CommandNetworkExecutor {
    fn default() -> Self {
        let binary = ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"]
            .into_iter()
            .map(PathBuf::from)
            .find(|path| path.is_file())
            .unwrap_or_else(|| PathBuf::from("/usr/sbin/ip"));
        Self { binary }
    }
}

impl NetworkExecutor for CommandNetworkExecutor {
    fn run(&self, args: &[String]) -> Result<NetworkCommandOutput, HandlerError> {
        let args = args.iter().map(OsString::from).collect::<Vec<_>>();
        let output = command::run_os(&self.binary, &args, COMMAND_TIMEOUT, MAX_OUTPUT)
            .map_err(|error| HandlerError::new(format!("iproute2 command failed: {error}")))?;
        Ok(NetworkCommandOutput {
            success: output.status.success(),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }
}

#[derive(Clone)]
pub struct NetworkInterfaceHandler {
    executor: Arc<dyn NetworkExecutor>,
}

impl Default for NetworkInterfaceHandler {
    fn default() -> Self {
        Self::new(Arc::new(CommandNetworkExecutor::default()))
    }
}

impl NetworkInterfaceHandler {
    pub fn new(executor: Arc<dyn NetworkExecutor>) -> Self {
        Self { executor }
    }

    fn run(&self, args: Vec<String>) -> Result<String, HandlerError> {
        let output = self.executor.run(&args)?;
        if !output.success {
            return Err(HandlerError::new(format!(
                "iproute2 operation failed: {}",
                String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(512)])
                    .replace(['\r', '\n'], " ")
            )));
        }
        String::from_utf8(output.stdout)
            .map_err(|_| HandlerError::new("iproute2 returned non-UTF-8 output"))
    }

    fn run_allow_missing(&self, args: Vec<String>) -> Result<(), HandlerError> {
        let output = self.executor.run(&args)?;
        if output.success {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("No such process") || stderr.contains("Cannot find") {
            return Ok(());
        }
        Err(HandlerError::new(format!(
            "iproute2 rollback failed: {}",
            stderr[..stderr.len().min(512)].replace(['\r', '\n'], " ")
        )))
    }

    fn namespace_inode(context: &OperationContext) -> Result<u64, HandlerError> {
        context
            .host_context
            .as_ref()
            .and_then(|host| {
                host.namespaces
                    .iter()
                    .find(|namespace| namespace.kind == "net")
            })
            .map(|namespace| namespace.inode)
            .filter(|inode| *inode > 0)
            .ok_or_else(|| {
                HandlerError::new("network operation requires captured network namespace identity")
            })
    }

    fn observed(
        &self,
        desired: &TypedDesiredResource<NetworkSpec>,
        context: &OperationContext,
    ) -> Result<Option<ObservedResource>, HandlerError> {
        let interface = desired.spec.interface.clone();
        let address_output = self.executor.run(&[
            "-j".into(),
            "address".into(),
            "show".into(),
            "dev".into(),
            interface.clone(),
        ])?;
        if !address_output.success {
            let stderr = String::from_utf8_lossy(&address_output.stderr);
            if (stderr.contains("Device") && stderr.contains("not found"))
                || stderr.contains("does not exist")
            {
                return Ok(None);
            }
            return Err(HandlerError::new(format!(
                "inspect network interface: {}",
                stderr[..stderr.len().min(512)].replace(['\r', '\n'], " ")
            )));
        }
        let address_json: Value = serde_json::from_slice(&address_output.stdout)
            .map_err(|_| HandlerError::new("iproute2 returned invalid address JSON"))?;
        let Some(link) = address_json.as_array().and_then(|items| items.first()) else {
            return Ok(None);
        };
        let ifindex = link
            .get("ifindex")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .filter(|value| *value > 0)
            .ok_or_else(|| HandlerError::new("iproute2 omitted a valid interface index"))?;
        let mtu = link
            .get("mtu")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok());
        let addresses = parse_addresses(link)?;
        let route_output = self.executor.run(&[
            "-j".into(),
            "route".into(),
            "show".into(),
            "dev".into(),
            interface,
        ])?;
        if !route_output.success {
            return Err(HandlerError::new(format!(
                "inspect interface routes: {}",
                String::from_utf8_lossy(&route_output.stderr[..route_output.stderr.len().min(512)])
            )));
        }
        let routes_json: Value = serde_json::from_slice(&route_output.stdout)
            .map_err(|_| HandlerError::new("iproute2 returned invalid route JSON"))?;
        let routes = parse_routes(&routes_json, &addresses)?;
        let namespace_inode = Self::namespace_inode(context)?;
        let attribute_value = json!({
            "interface": desired.spec.interface,
            "ifindex": ifindex,
            "namespace_inode": namespace_inode,
            "mtu": mtu,
            "addresses": addresses,
            "routes": routes
        });
        let attributes = attribute_value
            .as_object()
            .expect("network observation attributes are an object")
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<BTreeMap<_, _>>();
        Ok(Some(ObservedResource {
            id: desired.id.clone(),
            kind: ResourceKind::Network,
            fingerprint: fingerprint(&attribute_value),
            healthy: true,
            attributes,
        }))
    }

    fn target(
        desired: &TypedDesiredResource<NetworkSpec>,
        before: &ObservedResource,
    ) -> Result<TargetIdentity, HandlerError> {
        let ifindex = before
            .attributes
            .get("ifindex")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .ok_or_else(|| HandlerError::new("network observation has no interface index"))?;
        let namespace_inode = before
            .attributes
            .get("namespace_inode")
            .and_then(Value::as_u64)
            .ok_or_else(|| HandlerError::new("network observation has no namespace identity"))?;
        Ok(TargetIdentity::new(
            ResourceKind::Network,
            desired.id.clone(),
            format!("netdev:{}", desired.spec.interface),
            TargetScope::NetworkInterface {
                name: desired.spec.interface.clone(),
                ifindex,
                namespace_inode,
            },
        ))
    }

    fn ensure_target(
        desired: &TypedDesiredResource<NetworkSpec>,
        before: &ObservedResource,
        context: &OperationContext,
    ) -> Result<(), HandlerError> {
        let expected = Self::target(desired, before)?;
        if context.target.as_ref() != Some(&expected) {
            return Err(HandlerError::new(
                "network interface target identity changed after planning",
            ));
        }
        Ok(())
    }

    fn address_args(action: &str, address: &IpNet, interface: &str) -> Vec<String> {
        vec![
            "address".into(),
            action.into(),
            address.to_string(),
            "dev".into(),
            interface.into(),
        ]
    }

    fn route_args(action: &str, route: &NetworkRouteSpec, interface: &str) -> Vec<String> {
        let mut args = vec!["route".into(), action.into(), route.destination.to_string()];
        if let Some(gateway) = route.gateway {
            args.extend(["via".into(), gateway.to_string()]);
        }
        args.extend(["dev".into(), interface.into()]);
        if let Some(metric) = route.metric {
            args.extend(["metric".into(), metric.to_string()]);
        }
        if let Some(table) = route.table {
            args.extend(["table".into(), table.to_string()]);
        }
        args
    }

    fn desired_is_satisfied(
        observed: &ObservedResource,
        desired: &TypedDesiredResource<NetworkSpec>,
    ) -> bool {
        let current_addresses = observed
            .attributes
            .get("addresses")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let current_routes = observed
            .attributes
            .get("routes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let desired_addresses = desired
            .spec
            .addresses
            .iter()
            .map(|value| json!(value.to_string()))
            .collect::<Vec<_>>();
        let desired_routes = desired
            .spec
            .routes
            .iter()
            .filter_map(|value| serde_json::to_value(value).ok())
            .collect::<Vec<_>>();
        desired_addresses
            .iter()
            .all(|value| current_addresses.contains(value))
            && desired_routes
                .iter()
                .all(|value| current_routes.contains(value))
            && desired.spec.mtu.is_none_or(|mtu| {
                observed.attributes.get("mtu").and_then(Value::as_u64) == Some(mtu as u64)
            })
    }

    fn restore_routes(
        &self,
        interface: &str,
        current: &[NetworkRouteSpec],
        before: &[NetworkRouteSpec],
    ) -> Result<(), HandlerError> {
        for route in current {
            if !before.contains(route) {
                self.run_allow_missing(Self::route_args("del", route, interface))?;
            }
        }
        for route in before {
            self.run(Self::route_args("replace", route, interface))?;
        }
        Ok(())
    }
}

fn parse_addresses(link: &Value) -> Result<Vec<IpNet>, HandlerError> {
    let mut addresses = Vec::new();
    if let Some(items) = link.get("addr_info").and_then(Value::as_array) {
        for item in items {
            let local = item
                .get("local")
                .and_then(Value::as_str)
                .ok_or_else(|| HandlerError::new("iproute2 address entry omitted local address"))?
                .parse::<IpAddr>()
                .map_err(|_| HandlerError::new("iproute2 returned an invalid local address"))?;
            let prefix = item
                .get("prefixlen")
                .and_then(Value::as_u64)
                .and_then(|value| u8::try_from(value).ok())
                .ok_or_else(|| HandlerError::new("iproute2 address entry omitted prefix length"))?;
            addresses.push(
                IpNet::new(local, prefix).map_err(|_| {
                    HandlerError::new("iproute2 returned an invalid address prefix")
                })?,
            );
        }
    }
    addresses.sort();
    addresses.dedup();
    Ok(addresses)
}

fn parse_routes(value: &Value, addresses: &[IpNet]) -> Result<Vec<NetworkRouteSpec>, HandlerError> {
    let mut routes = Vec::new();
    for item in value.as_array().into_iter().flatten() {
        let gateway = item
            .get("gateway")
            .and_then(Value::as_str)
            .map(|value| value.parse::<IpAddr>())
            .transpose()
            .map_err(|_| HandlerError::new("iproute2 returned an invalid route gateway"))?;
        let destination_text = item.get("dst").and_then(Value::as_str).unwrap_or("default");
        let destination = if destination_text == "default" {
            let ipv6 = gateway
                .map(|value| value.is_ipv6())
                .or_else(|| addresses.first().map(|value| value.addr().is_ipv6()))
                .unwrap_or(false);
            if ipv6 {
                "::/0"
            } else {
                "0.0.0.0/0"
            }
        } else {
            destination_text
        };
        let destination = destination
            .parse::<IpNet>()
            .map_err(|_| HandlerError::new("iproute2 returned an invalid route destination"))?;
        let metric = item
            .get("metric")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok());
        let table = item.get("table").and_then(|value| {
            value
                .as_u64()
                .and_then(|value| u32::try_from(value).ok())
                .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
        });
        routes.push(NetworkRouteSpec {
            destination,
            gateway,
            metric,
            table,
        });
    }
    routes.sort_by(|a, b| {
        a.destination
            .cmp(&b.destination)
            .then_with(|| a.gateway.cmp(&b.gateway))
    });
    routes.dedup();
    Ok(routes)
}

impl TypedResourceHandler for NetworkInterfaceHandler {
    type Spec = NetworkSpec;

    fn capabilities(&self) -> ResourceHandlerCapabilities {
        ResourceHandlerCapabilities {
            kind: ResourceKind::Network,
            schema_version: NetworkSpec::SCHEMA_VERSION,
            can_observe: true,
            can_apply: true,
            can_rollback: true,
            supported_platforms: vec!["linux".into()],
            required_host_capabilities: NETWORK_CAPABILITIES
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
        if !observed.healthy
            || observed.attributes.get("interface").and_then(Value::as_str)
                != Some(desired.spec.interface.as_str())
        {
            return false;
        }
        let Some(addresses_value) = observed.attributes.get("addresses") else {
            return false;
        };
        let Ok(addresses) = serde_json::from_value::<Vec<String>>(addresses_value.clone()) else {
            return false;
        };
        let Some(routes_value) = observed.attributes.get("routes") else {
            return false;
        };
        let Ok(routes) =
            serde_json::from_value::<Vec<NetworkRouteSpec>>(routes_value.clone())
        else {
            return false;
        };
        let mtu = observed
            .attributes
            .get("mtu")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok());
        desired
            .spec
            .addresses
            .iter()
            .all(|address| addresses.contains(address))
            && desired
                .spec
                .routes
                .iter()
                .all(|route| routes.contains(route))
            && desired
                .spec
                .mtu
                .map_or(true, |expected| mtu == Some(expected))
    }

    fn observe<'a>(
        &'a self,
        desired: &'a TypedDesiredResource<Self::Spec>,
        context: &'a OperationContext,
    ) -> HandlerFuture<'a, Option<ObservedResource>> {
        Box::pin(async move { self.observed(desired, context) })
    }

    fn plan(
        &self,
        desired: &TypedDesiredResource<Self::Spec>,
        before: Option<&ObservedResource>,
    ) -> Result<ExecutionPlan, HandlerError> {
        let before = before.ok_or_else(|| {
            HandlerError::new(
                "network interface must already exist; Rusty does not create host interfaces",
            )
        })?;
        if before.id != desired.id || before.kind != ResourceKind::Network || !before.healthy {
            return Err(HandlerError::new(
                "observed network interface identity or health is invalid",
            ));
        }
        let target = Self::target(desired, before)?;
        Ok(ExecutionPlan {
            summary: format!(
                "reconcile addresses, routes and MTU on {}",
                desired.spec.interface
            ),
            reversible: true,
            required_host_capabilities: NETWORK_CAPABILITIES
                .iter()
                .map(|value| (*value).into())
                .collect(),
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
            let before = before.ok_or_else(|| {
                HandlerError::new("network apply requires captured interface state")
            })?;
            Self::ensure_target(desired, before, context)?;
            let current = self
                .observed(desired, context)?
                .ok_or_else(|| HandlerError::new("network interface disappeared before apply"))?;
            if current.fingerprint != before.fingerprint {
                return Err(HandlerError::new(
                    "network interface changed after planning; refusing concurrent mutation",
                ));
            }
            if let Some(mtu) = desired.spec.mtu {
                if before.attributes.get("mtu").and_then(Value::as_u64) != Some(mtu as u64) {
                    self.run(vec![
                        "link".into(),
                        "set".into(),
                        "dev".into(),
                        desired.spec.interface.clone(),
                        "mtu".into(),
                        mtu.to_string(),
                    ])?;
                }
            }
            let previous_addresses = before
                .attributes
                .get("addresses")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    HandlerError::new("captured network state has no address inventory")
                })?;
            for address in &desired.spec.addresses {
                let value = json!(address.to_string());
                if !previous_addresses.contains(&value) {
                    self.run(Self::address_args(
                        "replace",
                        address,
                        &desired.spec.interface,
                    ))?;
                }
            }
            let previous_routes = before
                .attributes
                .get("routes")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for route in &desired.spec.routes {
                let value = serde_json::to_value(route)
                    .map_err(|_| HandlerError::new("could not encode desired network route"))?;
                if !previous_routes.contains(&value) {
                    self.run(Self::route_args("replace", route, &desired.spec.interface))?;
                }
            }
            let verified = self.observed(desired, context)?.ok_or_else(|| {
                HandlerError::new("network interface disappeared during verification")
            })?;
            if !Self::desired_is_satisfied(&verified, desired) {
                return Err(HandlerError::new(
                    "network interface did not converge to the requested addresses, routes and MTU",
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
            let before = before.ok_or_else(|| {
                HandlerError::new("network rollback requires captured interface state")
            })?;
            Self::ensure_target(desired, before, context)?;
            let current = self.observed(desired, context)?.ok_or_else(|| {
                HandlerError::new("network interface disappeared before rollback")
            })?;
            if current.fingerprint == before.fingerprint {
                return Ok(());
            }
            let current_addresses = current
                .attributes
                .get("addresses")
                .and_then(Value::as_array)
                .ok_or_else(|| HandlerError::new("current network state has no address inventory"))?
                .iter()
                .filter_map(Value::as_str)
                .map(str::parse::<IpNet>)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| {
                    HandlerError::new("current network state contains an invalid address")
                })?;
            let before_addresses = before
                .attributes
                .get("addresses")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    HandlerError::new("captured network state has no address inventory")
                })?
                .iter()
                .filter_map(Value::as_str)
                .map(str::parse::<IpNet>)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| {
                    HandlerError::new("captured network state contains an invalid address")
                })?;
            let mut allowed_addresses = before_addresses.clone();
            allowed_addresses.extend(desired.spec.addresses.iter().copied());
            if current_addresses
                .iter()
                .any(|value| !allowed_addresses.contains(value))
            {
                return Err(HandlerError::new(
                    "network addresses changed outside this operation; refusing rollback",
                ));
            }
            for address in &current_addresses {
                if !before_addresses.contains(address) {
                    self.run_allow_missing(Self::address_args(
                        "del",
                        address,
                        &desired.spec.interface,
                    ))?;
                }
            }
            for address in &before_addresses {
                self.run(Self::address_args(
                    "replace",
                    address,
                    &desired.spec.interface,
                ))?;
            }

            let current_routes: Vec<NetworkRouteSpec> = current
                .attributes
                .get("routes")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|_| HandlerError::new("current network routes are invalid"))?
                .unwrap_or_default();
            let before_routes: Vec<NetworkRouteSpec> = before
                .attributes
                .get("routes")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|_| HandlerError::new("captured network routes are invalid"))?
                .unwrap_or_default();
            let mut allowed_routes = before_routes.clone();
            allowed_routes.extend(desired.spec.routes.iter().cloned());
            if current_routes
                .iter()
                .any(|value| !allowed_routes.contains(value))
            {
                return Err(HandlerError::new(
                    "network routes changed outside this operation; refusing rollback",
                ));
            }
            self.restore_routes(&desired.spec.interface, &current_routes, &before_routes)?;

            let before_mtu = before.attributes.get("mtu").and_then(Value::as_u64);
            let current_mtu = current.attributes.get("mtu").and_then(Value::as_u64);
            let desired_mtu = desired.spec.mtu.map(u64::from);
            let matches_desired_mtu = desired_mtu.is_some() && current_mtu == desired_mtu;
            if current_mtu != before_mtu && !matches_desired_mtu {
                return Err(HandlerError::new(
                    "network MTU changed outside this operation; refusing rollback",
                ));
            }
            if let Some(mtu) = before_mtu {
                if current_mtu != Some(mtu) {
                    self.run(vec![
                        "link".into(),
                        "set".into(),
                        "dev".into(),
                        desired.spec.interface.clone(),
                        "mtu".into(),
                        mtu.to_string(),
                    ])?;
                }
            }
            let restored = self
                .observed(desired, context)?
                .ok_or_else(|| HandlerError::new("network interface disappeared after rollback"))?;
            if restored.fingerprint != before.fingerprint {
                return Err(HandlerError::new(
                    "network rollback did not restore the captured interface state",
                ));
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
        host::{HostExecutionContext, NamespaceIdentity},
        model::ResourceId,
        transaction::OperationAction,
    };
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    };

    #[derive(Clone)]
    struct FakeNetworkState {
        ifindex: u32,
        mtu: u32,
        addresses: Vec<IpNet>,
        routes: Vec<NetworkRouteSpec>,
    }

    struct FakeNetworkExecutor {
        state: Mutex<FakeNetworkState>,
        fail_route_once: AtomicBool,
    }

    impl FakeNetworkExecutor {
        fn new() -> Self {
            Self {
                state: Mutex::new(FakeNetworkState {
                    ifindex: 7,
                    mtu: 1500,
                    addresses: vec!["192.0.2.10/24".parse().unwrap()],
                    routes: Vec::new(),
                }),
                fail_route_once: AtomicBool::new(false),
            }
        }

        fn success(stdout: Value) -> NetworkCommandOutput {
            NetworkCommandOutput {
                success: true,
                stdout: serde_json::to_vec(&stdout).unwrap(),
                stderr: Vec::new(),
            }
        }

        fn failure(message: &str) -> NetworkCommandOutput {
            NetworkCommandOutput {
                success: false,
                stdout: Vec::new(),
                stderr: message.as_bytes().to_vec(),
            }
        }
    }

    impl NetworkExecutor for FakeNetworkExecutor {
        fn run(&self, args: &[String]) -> Result<NetworkCommandOutput, HandlerError> {
            let mut state = self.state.lock().unwrap();
            match args.first().map(String::as_str) {
                Some("-j") if args.get(1).map(String::as_str) == Some("address") => {
                    let addr_info = state
                        .addresses
                        .iter()
                        .map(|address| {
                            json!({
                                "local": address.addr().to_string(),
                                "prefixlen": address.prefix_len()
                            })
                        })
                        .collect::<Vec<_>>();
                    Ok(Self::success(json!([{
                        "ifindex": state.ifindex,
                        "ifname": "eth0",
                        "mtu": state.mtu,
                        "addr_info": addr_info
                    }])))
                }
                Some("-j") if args.get(1).map(String::as_str) == Some("route") => {
                    let routes = state
                        .routes
                        .iter()
                        .map(|route| {
                            json!({
                                "dst": route.destination.to_string(),
                                "gateway": route.gateway.map(|value| value.to_string()),
                                "metric": route.metric,
                                "table": route.table
                            })
                        })
                        .collect::<Vec<_>>();
                    Ok(Self::success(json!(routes)))
                }
                Some("link") if args.get(1).map(String::as_str) == Some("set") => {
                    let mtu = args
                        .iter()
                        .position(|value| value == "mtu")
                        .and_then(|index| args.get(index + 1))
                        .and_then(|value| value.parse::<u32>().ok())
                        .ok_or_else(|| HandlerError::new("fake ip command omitted MTU"))?;
                    state.mtu = mtu;
                    Ok(Self::success(json!({})))
                }
                Some("address") if args.get(1).map(String::as_str) == Some("replace") => {
                    let address = args[2]
                        .parse::<IpNet>()
                        .map_err(|_| HandlerError::new("fake ip command address invalid"))?;
                    if !state.addresses.contains(&address) {
                        state.addresses.push(address);
                    }
                    Ok(Self::success(json!({})))
                }
                Some("address") if args.get(1).map(String::as_str) == Some("del") => {
                    let address = args[2]
                        .parse::<IpNet>()
                        .map_err(|_| HandlerError::new("fake ip command address invalid"))?;
                    state.addresses.retain(|value| value != &address);
                    Ok(Self::success(json!({})))
                }
                Some("route") if args.get(1).map(String::as_str) == Some("replace") => {
                    if self.fail_route_once.swap(false, Ordering::SeqCst) {
                        return Ok(Self::failure("injected route apply failure"));
                    }
                    let destination = args[2]
                        .parse::<IpNet>()
                        .map_err(|_| HandlerError::new("fake route destination invalid"))?;
                    let gateway = args
                        .iter()
                        .position(|value| value == "via")
                        .and_then(|index| args.get(index + 1))
                        .map(|value| value.parse::<IpAddr>())
                        .transpose()
                        .map_err(|_| HandlerError::new("fake route gateway invalid"))?;
                    let metric = args
                        .iter()
                        .position(|value| value == "metric")
                        .and_then(|index| args.get(index + 1))
                        .and_then(|value| value.parse::<u32>().ok());
                    let table = args
                        .iter()
                        .position(|value| value == "table")
                        .and_then(|index| args.get(index + 1))
                        .and_then(|value| value.parse::<u32>().ok());
                    let route = NetworkRouteSpec {
                        destination,
                        gateway,
                        metric,
                        table,
                    };
                    state
                        .routes
                        .retain(|value| value.destination != route.destination);
                    state.routes.push(route);
                    Ok(Self::success(json!({})))
                }
                Some("route") if args.get(1).map(String::as_str) == Some("del") => {
                    let destination = args[2]
                        .parse::<IpNet>()
                        .map_err(|_| HandlerError::new("fake route destination invalid"))?;
                    state
                        .routes
                        .retain(|value| value.destination != destination);
                    Ok(Self::success(json!({})))
                }
                _ => Err(HandlerError::new(format!(
                    "unexpected fake ip command: {args:?}"
                ))),
            }
        }
    }

    fn desired() -> TypedDesiredResource<NetworkSpec> {
        TypedDesiredResource {
            id: ResourceId("network-api".into()),
            revision: 1,
            spec: NetworkSpec {
                interface: "eth0".into(),
                addresses: vec!["198.51.100.20/24".parse().unwrap()],
                routes: vec![NetworkRouteSpec {
                    destination: "198.51.100.0/24".parse().unwrap(),
                    gateway: Some("198.51.100.1".parse().unwrap()),
                    metric: Some(20),
                    table: Some(100),
                }],
                mtu: Some(1400),
            },
        }
    }

    fn context(
        desired: &TypedDesiredResource<NetworkSpec>,
        target: Option<TargetIdentity>,
    ) -> OperationContext {
        OperationContext {
            operation_id: "network-op".into(),
            idempotency_key: "network-idem".into(),
            action: OperationAction::Apply,
            principal: ExecutionPrincipal::system(),
            resource_id: desired.id.clone(),
            revision: desired.revision,
            host_context: Some(HostExecutionContext {
                platform: "linux".into(),
                kernel_release: "6.8.0".into(),
                boot_id: None,
                namespaces: vec![NamespaceIdentity {
                    kind: "net".into(),
                    inode: 4026531840,
                }],
                cgroup_membership: None,
                observed_at_unix_ms: 0,
            }),
            target,
        }
    }

    #[tokio::test]
    async fn rollback_restores_network_state_after_partial_route_failure() {
        let executor = Arc::new(FakeNetworkExecutor::new());
        executor.fail_route_once.store(true, Ordering::SeqCst);
        let handler = NetworkInterfaceHandler::new(executor.clone());
        let desired = desired();
        let initial_context = context(&desired, None);
        let before = handler
            .observe(&desired, &initial_context)
            .await
            .unwrap()
            .unwrap();
        let plan = handler.plan(&desired, Some(&before)).unwrap();
        let context = context(&desired, Some(plan.target.clone()));

        assert!(handler
            .apply(&desired, &plan, Some(&before), &context)
            .await
            .is_err());
        {
            let state = executor.state.lock().unwrap();
            assert_eq!(state.mtu, 1400);
            assert!(state
                .addresses
                .contains(&"198.51.100.20/24".parse().unwrap()));
        }

        handler
            .rollback(&desired, Some(&before), &context)
            .await
            .unwrap();
        let state = executor.state.lock().unwrap();
        assert_eq!(state.mtu, 1500);
        assert_eq!(
            state.addresses,
            vec!["192.0.2.10/24".parse::<IpNet>().unwrap()]
        );
        assert!(state.routes.is_empty());
    }
}
