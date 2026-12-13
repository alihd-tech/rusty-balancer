# Host integration coverage

This document distinguishes provider code that exists in Rusty Balancer from integration work that remains planned. A resource schema or capability identifier is not proof that a host operation is implemented.

## Implemented

| Integration | Provider coverage | Boundary |
| --- | --- | --- |
| Linux host identity | Kernel release, boot identity, namespace identity, cgroup membership | Observation only |
| Linux capability evidence | procfs/sysfs evidence with available, unavailable, unknown and degraded states | No privileged probes |
| Target revalidation | Host, network interface, process, cgroup and systemd unit identities | Unknown evidence fails closed |
| systemd services | Observe existing .service units; enable/disable; start/stop; definition fingerprinting; manager-job settlement; verified rollback | Linux/systemd only; does not create or edit unit files |
| systemd-managed processes | Target-scoped transient units; explicit non-root UID/GID; argv/environment/working directory; standard or hardened sandbox; optional memory, CPU and task limits; stop/start; ownership fingerprint and rollback | Requires executable systemd-run and system manager; process configuration is immutable for one resource identity; inline environment values are not a secret store |
| Command execution | Fixed executable plus argument vector, timeout, streaming per-stream output bounds, no shell | Internal adapter primitive, not a public command capability |
| Runtime admission | Typed handlers, host capability gate, target binding, principal/action authorization, operation journal | Standalone CLI uses ReadOnlyAuthorizer |

## systemd-managed process provider

The process provider creates a transient systemd service unit using a deterministic unit name derived from the resource identity. The unit description carries a configuration fingerprint so Rusty can distinguish its own process from an unrelated unit.

- Launch requires an explicit non-root `run_as_uid`; `run_as_gid` is optional and root IDs are rejected.
- Executable and arguments are passed as an argv vector, never as a shell command.
- Working directory, environment and restart policy are mapped to a fixed set of systemd properties.
- Every process receives a standard hardening baseline: NoNewPrivileges, private temporary storage, kernel tunable/module/cgroup protections, SUID/SGID restriction, locked personality and realtime restriction.
- The optional hardened sandbox additionally enables read-only system and home trees, private devices, and clock/hostname protection. This profile may require application-specific write/device access planning.
- Optional memory_max_bytes, cpu_quota_percent and tasks_max fields map to systemd cgroup resource controls. Values are validated before the command is constructed.
- systemd-run --collect allows stopped transient units to be garbage-collected; a later start recreates them.
- Existing unit configuration is immutable for that resource identity. Reconfiguration requires a new resource identity rather than silently replacing a process.
- Failed or transitional units are reported unhealthy and require explicit recovery.

Environment values are still passed through the systemd-run argument vector during launch and are visible to privileged host inspection. Do not treat inline process environment values as a secret-management mechanism.

## systemd service provider

The provider accepts the existing `ServiceSpec` only. It resolves a validated unit name through the system manager and observes `LoadState`, `ActiveState`, `SubState`, `UnitFileState` and `InvocationID`.

Mutation is limited to these typed transitions:

- `enable` or `disable`
- `start` or `stop`

Only instantiated .service units are accepted. No caller-supplied systemctl subcommand, arbitrary option, unit-file path, shell string or executable is accepted. Commands run with a fixed executable path, a bounded deadline, streaming bounded output, cleared environment and no shell. If a command client times out, the provider waits for the systemd manager job to settle and re-observes the requested state. If job completion cannot be proven, subsequent mutation and rollback fail closed.

The operation plan binds to the stable systemd unit identity and a fingerprint of manager-reported definition metadata (fragment path, drop-ins, description, load state, transient status and daemon-reload state). Invocation IDs are observed separately because a legitimate start/stop changes the invocation. A pending NeedDaemonReload state blocks planning. The Linux target revalidator confirms both the unit and its captured definition identity before execution, verification and rollback. This metadata fingerprint is not a cryptographic digest of unit-file contents; direct unit-file integrity attestation remains outside this provider's boundary.

The provider refuses to create unit files. Unit installation, editing, daemon-reload and removal require a separate scoped filesystem and service-definition lifecycle design.

## Authorization and default behavior

Provider capability is separate from permission.

The standalone `rusty-balancer` binary registers the systemd provider so observation and capability discovery are real. It still composes the runtime with `ReadOnlyAuthorizer`, which denies Apply and Rollback. A deployment cannot mutate a service merely because the handler reports `can_apply = true`.

A future Core OS integration must supply an authority adapter that validates the authenticated peer, Eyval principal, installation, durable operation/attempt, target, capability and delegated grant. Same-UID Unix-socket authentication alone is not sufficient.

## Not yet implemented

| Integration | Required implementation |
| --- | --- |
| Direct process supervisor | pidfd-bound direct process signalling, native process-tree control, bounded stdio capture, and crash recovery independent of systemd |
| OCI/Docker | Typed workload spec, image identity/digest, container lifecycle, health, volumes, networks, limits and rollback |
| containerd | Runtime adapter with explicit namespace, snapshot, task and container ownership |
| Network interfaces | Netlink-backed address, link, route and MTU operations with pre-change capture and rollback |
| Firewall | nftables transaction adapter, owned table/chain model, atomic apply and verified rollback |
| cgroups v2 | Scoped controller/resource limits, delegation checks and readback verification |
| Filesystem | Root-scoped descriptor-relative access, symlink/traversal protection, atomic replacement and durability semantics |
| Host Runtime IPC | Separate supervised process, versioned authenticated Unix-socket protocol, cancellation and authority propagation |
| Cross-process state | Single-writer fencing, crash-safe journal coordination and recovery tests |

## Migration rule

Core OS remains the owner of domain policy and desired state. Rusty providers own only host execution mechanics, local verification and execution recovery. Core OS Agent integrations must remain active until each provider has passed parity, failure-injection, rollback, security and VPS acceptance tests. Provider registration is not permission to switch production traffic or remove the existing Agent path.
