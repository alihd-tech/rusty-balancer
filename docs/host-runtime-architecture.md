# Host runtime architecture

Rusty Balancer is evolving into a standalone Rust host runtime. Its networking data plane remains independently usable and does not depend on host management.

## Responsibility boundaries

- **rusty-runtime:** host-independent resource identity, desired/observed models, durable state snapshots, reconciliation contracts, and operation journal.
- **rusty-host-linux:** Linux-specific host inspection and future narrowly scoped kernel mutations.
- **balancer-* crates:** networking data plane and local management API.
- **rusty-balancer CLI:** process entry point and operator interface.

No crate may depend on Server OS, its database, or internal APIs.

## Dependency direction

```mermaid
flowchart TB
  CLI["rusty-balancer CLI"] --> Runtime["rusty-runtime"]
  CLI --> Host["rusty-host-linux"]
  CLI --> HTTP["balancer-http"]
  Host --> Runtime
  Runtime --> Model["Desired / observed resource model"]
  Runtime --> Store["Durable state store"]
  Runtime --> Reconcile["Reconciliation contracts"]
  Host --> Kernel["Linux procfs / sysfs / cgroup interfaces"]
```

The runtime crate must not depend on Linux-specific crates. The Linux adapter implements runtime-defined interfaces.

## Phase 1: runtime core

Implemented foundation:

- Stable resource identifiers and typed resource kinds.
- Desired and observed resource snapshots with monotonically increasing generations.
- Atomic JSON snapshot persistence using write, fsync, rename, and parent-directory fsync.
- Reconciliation handler contract with observe/apply/delete operations.
- No-op detection using serialized-spec fingerprints.
- Bounded operation journal and explicit lifecycle phases.

The state store is a local single-writer store. Multi-process locking, schema migrations, encryption at rest, crash-recovery orchestration, and durable operation-journal persistence are not yet complete.

## Phase 2: Linux host interface

Initial inspection capabilities:

- Kernel release and architecture.
- Network interface inventory and byte counters from procfs.
- cgroup v2 mount and process membership inspection.
- Per-process namespace inode inspection.
- nftables kernel-module availability detection.

These operations are read-only. They do not mutate host networking, firewall, namespaces, or cgroups.

### Privilege and mutation policy

Future mutation adapters must use explicit typed plans, validate inputs, capture pre-change state, apply atomically where possible, verify observed state, and roll back on failure. Do not expose a generic command-execution API. Do not grant the networking data plane unrestricted root privileges.

The intended split is an unprivileged Rusty runtime plus a narrowly scoped privileged host helper. Its transport, authorization, capability model, and crash recovery must be designed before enabling mutations.

## Reconciliation semantics

A desired resource is considered converged only when the observed resource is healthy and its fingerprint matches the desired specification. Missing, unhealthy, or drifted resources are passed to the resource handler for application. Failures are reported per resource and do not silently mark the overall run successful.

Deletion, dependency ordering, parallel execution, retry/backoff, leases, cross-process leader election, and automatic periodic scheduling are future increments. The initial engine intentionally does not delete resources merely because they are absent from one submitted desired-state batch.

## Validation

CI validates formatting, locked compilation, strict Clippy, tests, and existing networking smoke tests. Linux host inspection tests should use injected temporary procfs/sysfs fixtures; privileged integration tests must run only in isolated disposable Linux environments.
