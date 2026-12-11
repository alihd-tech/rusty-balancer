# Host runtime architecture

Rusty Balancer combines an independently usable networking data plane with a host-independent desired-state runtime and a read-only Linux inspection adapter. P0.4 connects these foundations to the actual process lifecycle without enabling privileged host mutation.

## Responsibility boundaries

- **rusty-runtime:** host-independent identity contract, desired and observed resource models, reconciliation, versioned state persistence, lifecycle phases, and recovery outcomes.
- **rusty-host-linux:** Linux implementation of the runtime-owned host inspection contract, plus Linux-specific read-only inspection details.
- **balancer-* crates:** networking data plane and its local management API.
- **rusty-balancer CLI:** process composition, bootstrap ordering, listener lifecycle, cancellation, and shutdown reporting.

No crate may depend on Server OS, its database, or internal APIs.

## Dependency direction

The host adapter implements the runtime contract. The runtime does not depend on Linux-specific code.

- rusty-runtime owns host-independent models, reconciliation, persistence, and lifecycle coordination.
- rusty-host-linux depends on rusty-runtime to implement HostInspector; it owns Linux procfs and sysfs inspection.
- balancer-cli composes rusty-runtime and rusty-host-linux with the networking application.
- balancer-api reads the runtime status contract to expose lifecycle and readiness separately from data-plane readiness.

The HostInspector trait and HostIdentity model are defined by rusty-runtime. LinuxHost implements that interface. Linux-only capability and inventory details remain owned by rusty-host-linux. There is no dependency from the runtime back to the Linux adapter.

## Bootstrap and startup ordering

The CLI completes host-runtime bootstrap before binding network listeners:

1. Parse and validate the full TOML configuration, including runtime.state_file.
2. Construct LinuxHost and inspect host identity on a blocking worker so procfs access does not block the async executor.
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
- GET /v1/host-runtime: host identity, lifecycle phase, recovery counts, and fatal error if present.
- GET /health/host-runtime: HTTP 200 only while the host runtime is ready; otherwise HTTP 503.
- GET /health/ready: remains the data-plane readiness check. It is not coupled to host-runtime readiness.

The two readiness domains are intentionally independent. A reverse proxy can be healthy while host-resource recovery is degraded, and a healthy host inspection result does not imply that upstream routes are ready. The operator CLI status and doctor commands display both.

## Resource-handler and privilege boundary

The current CLI registers an explicit ReadOnlyResourceHandler. It refuses resource observation and application because no resource-kind-specific handler has yet been reviewed and registered. This is intentional:

- No generic shell or command-execution handler exists.
- No netlink, nftables, namespace, cgroup, service, or process mutation is enabled.
- No root privilege is requested by the data plane.
- No unsupported persisted desired resource is reported as successfully applied.

If a snapshot contains desired resources for which no handler exists, recovery records a failure and the host runtime becomes degraded. The data plane can remain available, but the missing host operation is visible through status and health reporting. Future handlers must define typed input schemas, explicit authorization, idempotency, observation, pre-change capture, verification, rollback, and isolated integration tests before they are enabled.

## Runtime state lifecycle

The current ReconcileEngine uses the StateStore:

1. Load the last persisted snapshot.
2. Validate each resource revision, then upsert it into desired state. Revisions must increase monotonically per resource ID; an older revision or changed content under an existing revision is rejected.
3. Observe the resource through its registered handler.
4. Skip application when the observed state is healthy and matches the desired fingerprint.
5. Apply missing or drifted resources only through the registered handler.
6. Persist desired state, observed state, and the bounded operation journal in one snapshot.

The snapshot generation increments only when the persisted snapshot changes. FileStateStore writes a schema-v1 envelope. Pre-envelope JSON snapshots are upgraded on first load, preserving desired state, observations, and operation history. Unsupported future schemas are rejected without overwriting the state file.

Call ReconcileEngine::recover() once during process bootstrap. Recovery re-observes persisted desired resources and reapplies only missing or drifted resources. ResourceHandler implementations must make apply idempotent for the same resource ID and revision. If a process stops after an external side effect but before snapshot persistence, recovery may repeat that apply. This is at-least-once recovery, not exactly-once execution.

A submitted batch is **upsert-only**. Resources omitted from a batch are retained; omission does not request deletion. The operation journal retains the most recent 1,024 terminal outcomes. It is not a write-ahead log and does not preserve intermediate phases or guarantee exactly-once recovery.

FileStateStore is a local single-writer store. Calls through one ReconcileEngine instance are serialized; use one engine instance for a given store. Atomic replacement protects a snapshot from partial file writes, but cross-process coordination, retry/backoff, dependency ordering, automatic scheduling, privileged mutation, and crash-safe write-ahead logging are not implemented.

## Linux host inspection

The Linux adapter currently provides read-only inspection:

- Kernel release and process architecture information.
- Network interface inventory and byte counters from procfs.
- cgroup v2 mount and process membership inspection.
- Per-process namespace inode inspection.
- nftables kernel-module availability detection.

The runtime-owned HostInspector contract currently exposes platform identity and kernel release. Linux-specific capability and inventory details remain in the adapter rather than leaking into the host-independent runtime. These operations do not mutate host networking, firewall, namespaces, or cgroups.

## Shutdown and cancellation

SIGINT or SIGTERM transitions the host runtime to stopping, cancels the shared transport/QUIC cancellation token, and requests a 30-second graceful drain from HTTP, HTTPS, and management listeners. TCP sessions observe cancellation and drain according to the transport contract; UDP and QUIC sessions close with their listeners. After the joined server futures complete, the runtime is marked stopped. A server failure marks it failed and is returned to the process supervisor so systemd can apply its restart policy.

The lifecycle coordinator currently owns no background reconciliation scheduler. It reports bootstrap, explicit reconcile, and process shutdown phases only. Periodic drift correction and task supervision remain separate future work.

## Validation

CI validates formatting, locked compilation, strict Clippy, tests, and existing networking smoke tests. Lifecycle tests cover successful bootstrap, degraded recovery, and shutdown phase transitions. Linux host inspection tests use injected temporary procfs/sysfs fixtures. Privileged integration tests must run only in isolated disposable Linux environments.
