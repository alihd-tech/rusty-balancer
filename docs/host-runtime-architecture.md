# Host runtime architecture

Rusty Balancer combines an independently usable networking data plane with a host-independent desired-state runtime and typed Linux host providers. The Linux provider set now includes existing systemd service lifecycle and transient systemd-managed native processes. The standalone CLI remains read-only by policy. P0.4 connected the runtime to the process lifecycle. P0.5 establishes typed resource schemas, handler registration, authorization, idempotent operation identity, verification, and rollback contracts. P0.6 adds evidence-backed host capability discovery and fail-closed admission. P0.7 binds execution plans to exact host and target identities and revalidates them immediately before side effects. No privileged host mutation is enabled by the standalone CLI.

## Responsibility boundaries

- **rusty-runtime:** host-independent typed resource schemas, desired and observed models, handler registry, authorization/execution contracts, reconciliation, versioned persistence, lifecycle phases, and recovery outcomes.
- **rusty-host-linux:** Linux identity and capability inspection, target revalidation, bounded command execution, an existing-unit systemd service provider, and a transient process provider backed by systemd-run. Process launch requires an explicit non-root UID; configuration is immutable for a resource identity.
- **balancer-* crates:** networking data plane and its local management API.
- **rusty-balancer CLI:** process composition, bootstrap ordering, listener lifecycle, cancellation, and shutdown reporting.

No crate may depend on Server OS, its database, or internal APIs.

## Dependency direction

The host adapter implements the runtime contract. The runtime does not depend on Linux-specific code.

- rusty-runtime owns host-independent models, reconciliation, persistence, and lifecycle coordination.
- rusty-host-linux depends on rusty-runtime to implement HostInspector; it owns Linux procfs and sysfs inspection.
- balancer-cli composes rusty-runtime and rusty-host-linux with the networking application.
- balancer-api reads the runtime status contract to expose lifecycle and readiness separately from data-plane readiness.

The HostInspector trait, HostIdentity, HostExecutionContext, TargetIdentity and TargetScope models are defined by rusty-runtime. LinuxHost implements host-context capture and target revalidation without exposing Linux syscalls to the runtime. Linux-only procfs/sysfs inspection remains owned by rusty-host-linux. There is no dependency from the runtime back to the Linux adapter.

## Capability evidence and execution admission

P0.6 separates three concepts:

1. **Declared requirements:** a handler and its execution plan name the host capabilities they need.
2. **Detected evidence:** the platform adapter reports each capability as `available`, `unavailable`, `unknown`, or `degraded`, with a source and observation time.
3. **Admission:** the runtime permits an action only when every required capability is positively `available` and the handler supports the detected platform. Unknown, unavailable, and degraded evidence fail closed.

The Linux adapter performs read-only inspection of procfs, sysfs, and the systemd runtime marker. It reports cgroup v2 mount state, current network namespace visibility, interface enumeration, nftables module evidence, systemd runtime availability, and the process effective `CAP_NET_ADMIN` and `CAP_SYS_ADMIN` bits. It does not create namespaces, change links, load modules, or issue privileged probes. The namespace-creation capability is deliberately `unknown` until a safe and authoritative non-mutating evidence source exists.

An effective Linux capability bit is scoped to the current process and its user namespace. It is not proof that an operation against a particular host or network namespace will succeed. Concrete handlers must still validate target ownership, namespace context, and operation-specific permissions immediately before acting.

The runtime refreshes host evidence before each reconciliation. A failed refresh yields unknown evidence, so the capability gate denies operations that depend on it. Handler availability is separately reported as `available`, `unsupported`, `unavailable`, or `degraded`; this inventory does not grant authorization. The default CLI registers typed systemd service and process providers but uses ReadOnlyAuthorizer. The provider's can_apply/can_rollback declarations describe implementation support, not permission; the standalone CLI denies every Apply and Rollback request.

## Target-scoped execution context and revalidation

P0.7 adds a second admission boundary beyond host capability checks:

1. **Host execution context:** capture the boot ID, kernel identity, current namespace inodes, cgroup membership and observation time. Its stable fingerprint excludes observation time but binds the host boot and namespace identities.
2. **Target identity:** every execution plan names the logical resource, a bounded locator, a typed target scope and a descriptor fingerprint. Supported scope contracts are host, network interface (name + ifindex + network-namespace inode), process (PID + start-time ticks + namespace set), cgroup (path + device + inode), and systemd unit (unit + optional invocation ID).
3. **Authorization binding:** the authorization request and handler OperationContext carry the same target and captured host context. Apply and rollback are denied if either is missing, malformed, or does not match the desired resource.
4. **Persisted recovery binding:** the operation journal persists the target identity and host context with the plan. Legacy in-flight operations without those fields are not resumed with a guessed target; they fail closed and require explicit reconciliation.
5. **Immediate revalidation:** the engine validates the target after planning, then repeats the check after persisting the Applying phase and immediately before calling the handler. Rollback follows the same pattern. Target fingerprints are incorporated into action idempotency keys.

The Linux adapter revalidates host boot and namespace identity, network-interface ifindex within the expected network namespace, process start time and namespace set (preventing PID-reuse confusion), cgroup path/device/inode, and systemd unit load state through the system manager. A systemd target with an invocation ID also requires that exact invocation to match. Service plans bind to the stable unit identity with invocation ID omitted because a legitimate start/stop changes the invocation.

The Linux provider registry now includes two concrete systemd-backed integrations:

- `SystemdServiceHandler` observes and reconciles the enabled/running state of existing service units.
- `SystemdProcessHandler` creates transient process units with an explicit non-root UID, optional GID, argv-only launch, restart policy, ownership fingerprinting, and rollback. Process configuration is immutable for a resource identity; replacing it requires a new resource identity.

Both providers remain subject to the runtime capability gate and caller-supplied authorization. The standalone CLI continues to use `ReadOnlyAuthorizer`.

Target validation reduces stale-target and PID/interface-reuse risks but cannot eliminate the final time-of-check/time-of-use window between a userspace check and a kernel side effect. A future mutating handler must use the narrowest available kernel handle, hold appropriate resource locks, revalidate again at its syscall boundary, and treat any changed identity as a hard failure. A target descriptor is not itself a privilege grant.

The Linux provider registry registers `SystemdServiceHandler` and `SystemdProcessHandler`. The service handler manages existing units; the process handler creates transient units with explicit non-root identity, optional group, working directory, environment, restart policy, and rollback. The standalone CLI still uses `ReadOnlyAuthorizer`, so Apply and Rollback remain denied. Unsupported or unknown target evidence never authorizes an operation.

## Bootstrap and startup ordering

The CLI completes host-runtime bootstrap before binding network listeners:

1. Parse and validate the full TOML configuration, including runtime.state_file.
2. Construct LinuxHost and inspect host identity, capability evidence, and the host execution context on a blocking worker so procfs/sysfs access does not block the async executor.
3. Construct FileStateStore using the configured state path. Existing snapshots are decoded through the versioned schema and legacy migration path.
4. Construct one ReconcileEngine inside RuntimeLifecycle and call recover() against the persisted desired resources.
5. Publish the resulting host-runtime phase and recovery summary.
6. Only after bootstrap succeeds, bind HTTP, HTTPS, management, TCP, UDP, and HTTP/3 listeners.

A host-inspection error, unreadable state file, unsupported future schema, or state-store failure aborts startup before listeners are activated. A resource-level recovery failure does not silently become success: the host runtime is marked degraded, the failed outcome is persisted, and the independent networking data plane may still start. This distinction prevents a host-control limitation from being confused with HTTP upstream readiness.

The default state path is state/runtime.json, relative to the process working directory. It can be changed through [runtime].state_file, but changing it is restart-only. On Unix, state files are created with mode 0600; deployments should keep the parent state directory private as well.

## Lifecycle phases and reporting

RuntimeLifecycle owns the single reconciliation engine and exposes a shared, read-only status handle. Its phases are:

| Phase | Meaning |
| --- | --- |
| starting | Lifecycle object created; bootstrap has not completed |
| inspecting_host | Host identity is being inspected |
| recovering | Persisted desired state is being re-observed and reconciled |
| ready | Host inspection and all recovery operations completed without resource failures |
| degraded | Bootstrap completed, but one or more persisted resources could not be recovered |
| reconciling | A later desired-state batch is being processed |
| stopping | Shutdown signal received; listener draining has begun |
| stopped | Network services drained and process lifecycle completed |
| failed | Host inspection, persistence, or a fatal runtime operation failed |
| disabled | API instance was constructed without a host-runtime coordinator |

The authenticated management API exposes:

- GET /v1/status: existing data-plane status plus a host_runtime object.
- GET /v1/host-runtime: host identity, captured host execution context, lifecycle phase, recovery counts, registered handler capabilities, and fatal error if present.
- GET /v1/host-runtime/capabilities: host capability evidence, the captured host execution context, registered resource handlers, schema versions, observe/apply/rollback support, and declared host capabilities.
- GET /health/host-runtime: HTTP 200 only while the host runtime is ready; otherwise HTTP 503.
- GET /health/ready: remains the data-plane readiness check. It is not coupled to host-runtime readiness.

The two readiness domains are intentionally independent. A reverse proxy can be healthy while host-resource recovery is degraded, and a healthy host inspection result does not imply that upstream routes are ready. The operator CLI status and doctor commands display both.

## Resource-handler and privilege boundary

The standalone CLI constructs the Linux provider registry and uses ReadOnlyAuthorizer. The service and process providers can observe and implement their typed transitions, but the default authorizer denies Apply and Rollback. Provider capability is not execution authority. Legacy snapshots remain readable, but older untyped resource payloads are not silently reinterpreted. If a stored desired specification fails the typed schema, recovery reports the resource as failed and retains the original snapshot; an explicit schema migration is required before that resource can be reconciled.

Each resource kind has a strict schema-v1 specification with unknown-field rejection:

| Resource kind | Typed specification | Validation boundary |
| --- | --- | --- |
| network | interface, IP prefixes, optional MTU | Linux interface-name bounds, valid prefixes, duplicate-address rejection, MTU range |
| firewall_policy | address family, table, chain, default action, typed rules | safe identifiers, address-family consistency, protocol/port consistency |
| service | unit name, enabled state, running/stopped state | unit identifier without paths or whitespace |
| process | absolute executable, argument vector, environment map, working directory, state, restart policy | no shell-command field, absolute paths, bounded argument/environment counts, safe environment keys |
| proxy_route | host, path prefix, HTTP(S) upstreams, balancing algorithm | no credentials, no query/fragment in path prefix, no parent path segments |
| runtime_config | key and explicitly tagged scalar/list value | bounded dotted lowercase key and bounded lists |

These schemas describe the contract; they do not enable the corresponding Linux operation. A handler is registered against one typed specification through TypedResourceHandler. The registry rejects duplicate resource kinds, schema-version mismatches, handlers without observation support, and inconsistent rollback capabilities. Its capability inventory is exposed through the authenticated management API and RuntimeStatus.

A handler must declare its observe/apply/rollback support and required host capabilities. Each execution plan must also provide a validated TargetIdentity bound to the desired resource. The execution authorizer receives the principal, action, resource identity, revision, required host capabilities, target identity, and captured host execution context for every mutation request. The default process authorizer is read-only. No generic shell or command-execution handler exists. The systemd provider accepts only validated unit names and typed lifecycle actions; no netlink, nftables, namespace, cgroup, native-process or OCI workload mutation is enabled yet.

If a snapshot contains valid desired resources for which no handler is registered, recovery records a visible failure and the host runtime becomes degraded. Invalid typed specifications are rejected before they enter desired state. The independent networking data plane can remain available while host-runtime recovery is degraded.

## Runtime state lifecycle

The ReconcileEngine uses the StateStore and the typed handler registry:

1. Validate resource identity, nonzero revision, resource-kind schema, and all kind-specific constraints. Unknown fields and mismatched spec shapes are rejected before desired state is persisted.
2. Resolve exactly one handler for the resource kind. Missing handlers are reported as failures; they are never treated as successful no-ops.
3. Authorize observation, then capture the current observed state.
4. Ask the handler for an execution plan. The plan declares reversibility, additional host capabilities, and a typed target identity.
5. Bind the plan to a complete host execution context and revalidate the exact target. Authorize Apply with the principal, resource identity, revision, target, host context, and the union of handler/plan host capabilities.
6. Persist a stable operation ID, target-bound action idempotency key, target identity, captured host context, authorization record, and pre-change observation before invoking the handler.
7. Revalidate the target again after persistence and immediately before invoking apply. Then independently observe the host again. The handler's return value is not accepted as proof of success.
8. If apply or verification fails, request rollback authorization when the plan is reversible and the handler declares rollback support. Persist the RollingBack phase, invoke rollback against the captured pre-change state, and independently observe the restored state.
9. Persist the terminal Committed, RolledBack, or Failed outcome.

Operation IDs are deterministic for a resource kind, resource ID, desired revision, and desired-spec fingerprint. Apply and rollback receive distinct idempotency keys derived from that operation ID and the target fingerprint. The target identity and host execution context are persisted with the execution plan so recovery cannot silently retarget an interrupted operation. A handler must make each action idempotent for the supplied key. The operation record captures whether the approved plan permits rollback, the pre-change observation, and each authorization grant with principal, policy, action, and grant time. Rollback is attempted only when both the persisted plan and handler capability declare it supported.

The snapshot generation increments for every persisted transition. FileStateStore writes a schema-v1 envelope; additive operation fields have serde defaults so earlier snapshots remain readable. Pre-envelope JSON snapshots are upgraded on first load. Unsupported future schemas are rejected without overwriting the state file.

Call ReconcileEngine::recover() once during process bootstrap. If an operation was interrupted after its pre-apply state was persisted, recovery first re-observes the resource. If the desired state is already present, the pending operation is finalized without reapplying. Otherwise, an interrupted apply is resumed only if its persisted target identity and host execution context still revalidate; otherwise it is failed closed for explicit reconciliation. An interrupted rollback is resumed against its captured pre-change observation and the same target identity. Legacy in-flight plans without target/context fields are never resumed with inferred values. Terminal Failed or RolledBack outcomes are surfaced for explicit reconciliation instead of being retried on every process boot. This remains at-least-once execution with handler-enforced idempotency, not exactly-once execution.

A submitted batch is **upsert-only**. Resources omitted from a batch are retained; omission does not request deletion. The operation journal upserts by stable operation ID, retains in-flight operations, and prunes the oldest terminal outcomes beyond 1,024 entries.

FileStateStore is a local single-writer store. Calls through one ReconcileEngine instance are serialized; use one engine instance for a given store. Atomic replacement protects a snapshot from partial file writes, and the pre-apply operation transition is persisted before side effects. This is not a general-purpose write-ahead log: cross-process coordination, dependency ordering, automatic scheduling, and privileged mutation handlers remain unimplemented.

## Linux host inspection

The Linux adapter currently provides read-only host inspection plus two typed systemd-backed providers:

- Kernel release and process architecture information.
- Network interface inventory and byte counters from procfs.
- cgroup v2 mount and process membership inspection.
- Per-process namespace inode and PID start-time inspection.
- Host boot ID and current namespace-set identity.
- Network-interface ifindex and cgroup filesystem identity revalidation.
- nftables kernel-module availability detection.
- Systemd unit targets are revalidated through the system manager. The stable target is the unit identity; an optional invocation ID is checked when the caller binds to a specific service invocation.

The runtime-owned HostInspector contract exposes platform identity, a host-independent execution-context snapshot, and target revalidation outcomes. Linux-specific procfs/sysfs details remain in the adapter rather than leaking into the host-independent runtime. These operations do not mutate host networking, firewall, namespaces, or cgroups.

## Shutdown and cancellation

SIGINT or SIGTERM transitions the host runtime to stopping, cancels the shared transport/QUIC cancellation token, and requests a 30-second graceful drain from HTTP, HTTPS, and management listeners. TCP sessions observe cancellation and drain according to the transport contract; UDP and QUIC sessions close with their listeners. After the joined server futures complete, the runtime is marked stopped. A server failure marks it failed and is returned to the process supervisor so systemd can apply its restart policy.

The lifecycle coordinator currently owns no background reconciliation scheduler. It reports bootstrap, explicit reconcile, and process shutdown phases only. Periodic drift correction and task supervision remain separate future work.

## Validation

CI validates formatting, locked compilation, strict Clippy, tests, and existing networking smoke tests. Lifecycle tests cover successful bootstrap, degraded recovery, and shutdown phase transitions. Linux host inspection tests use injected temporary procfs/sysfs fixtures. Privileged integration tests must run only in isolated disposable Linux environments.
