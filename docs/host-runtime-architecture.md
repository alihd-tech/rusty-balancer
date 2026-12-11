# Host runtime architecture

Rusty Balancer contains an independently usable networking data plane and an emerging host-independent runtime with a read-only Linux inspection adapter. The host runtime is still foundational; this document distinguishes implemented relationships from work that remains unconnected.

## Responsibility boundaries

- **rusty-runtime:** host-independent identity contract, desired and observed resource models, reconciliation, snapshot persistence, and operation outcomes.
- **rusty-host-linux:** Linux implementation of the runtime-owned host inspection contract, plus Linux-specific read-only inspection details.
- **balancer-* crates:** networking data plane and its local management API.
- **rusty-balancer CLI:** networking process entry point and operator interface. It does not yet compose the host inspection adapter with the runtime.

No crate may depend on Server OS, its database, or internal APIs.

## Dependency direction

The host adapter depends on the runtime contract. The runtime does not depend on Linux-specific code.

- rusty-host-linux depends on rusty-runtime to implement the host inspection contract.
- rusty-runtime owns host-independent models, reconciliation, and state persistence.
- rusty-host-linux owns Linux procfs and sysfs inspection.
- rusty-balancer CLI composes the balancer-* networking application.

The HostInspector trait and HostIdentity model are defined by rusty-runtime. LinuxHost implements that interface. Linux-only capability details remain owned by rusty-host-linux. There is no dependency from the runtime back to the Linux adapter.

## Runtime state lifecycle

The current ReconcileEngine uses the existing StateStore:

1. Load the last persisted snapshot.
2. Validate each resource revision, then upsert it into desired state. Revisions must increase monotonically per resource ID; an older revision or changed content under an existing revision is rejected.
3. Observe the resource through its handler.
4. Skip application when the observed state is healthy and matches the desired fingerprint.
5. Apply missing or drifted resources and record the outcome.
6. Persist desired state, observed state, and the bounded operation journal in one snapshot.

The snapshot generation increments only when the persisted snapshot changes. Older snapshots without an operation journal remain readable.

### Persistence format and migration

FileStateStore writes a versioned envelope around the runtime snapshot. The current envelope schema is version 1. Pre-envelope JSON snapshots are recognized as version 0 and upgraded on first load; the migration preserves the existing desired state, observations, and operation journal, and rewrites the file using the existing atomic-replacement procedure. A snapshot from a newer, unsupported schema is rejected without being overwritten. The public RuntimeSnapshot data model remains independent of the on-disk envelope.

### Restart recovery

Call `ReconcileEngine::recover()` once after constructing the engine during process startup. It loads the persisted desired resources, observes each resource again, and applies only resources that are missing or drifted. Already converged resources remain untouched. Recovery uses the same serialized engine path and persists the resulting observations and operation outcomes.

ResourceHandler implementations must make `apply` idempotent for the same resource ID and revision. If a process stops after an external host change but before the corresponding snapshot is committed, recovery may repeat that apply. This is at-least-once recovery, not exactly-once execution. Non-idempotent host operations must not be exposed through this handler contract.

A submitted batch is **upsert-only**. Resources omitted from a batch are retained; omission does not request deletion. The handler contract currently supports observation and application only. Deletion is intentionally deferred until resource-removal semantics are defined.

The operation journal stores terminal outcomes for application attempts and observation failures. A resource already in the desired state is treated as a no-op and does not create an operation entry. The journal is persisted with the snapshot, but it is not a write-ahead log and does not preserve intermediate phases or guarantee exactly-once recovery. The journal retains the most recent 1,024 operations.

FileStateStore is a local single-writer store. Calls through one ReconcileEngine instance are serialized; use one engine instance for a given store. Atomic replacement protects a snapshot from partial file writes, but cross-process coordination, retry/backoff, dependency ordering, automatic scheduling, privileged mutation, and crash-safe write-ahead logging are not implemented.

## Linux host inspection

The Linux adapter currently provides read-only inspection:

- Kernel release and process architecture information.
- Network interface inventory and byte counters from procfs.
- cgroup v2 mount and process membership inspection.
- Per-process namespace inode inspection.
- nftables kernel-module availability detection.

The runtime-owned HostInspector contract currently exposes only platform identity and kernel release. Linux-specific capability and inventory details remain in the adapter rather than leaking into the host-independent runtime.

These operations do not mutate host networking, firewall, namespaces, or cgroups.

## Privilege and mutation policy

Future mutation adapters must use explicit typed operations, validate inputs, capture pre-change state, apply atomically where possible, verify observed state, and roll back on failure. Do not expose a generic command-execution API. Do not grant the networking data plane unrestricted root privileges.

The transport, authorization, capability model, and recovery behaviour for privileged mutations must be designed before enabling them.

## Validation

CI validates formatting, locked compilation, strict Clippy, tests, and existing networking smoke tests. Linux host inspection tests use injected temporary procfs/sysfs fixtures. Privileged integration tests must run only in isolated disposable Linux environments.
