# Host integration coverage

This document distinguishes provider code that exists in Rusty Balancer from integration work that remains planned. A resource schema or capability identifier is not proof that a host operation is implemented.

## Implemented

| Integration | Provider coverage | Boundary |
| --- | --- | --- |
| Linux host identity | Kernel release, boot identity, namespace identity, cgroup membership | Observation only |
| Linux capability evidence | procfs/sysfs evidence with available, unavailable, unknown and degraded states | No privileged probes |
| Target revalidation | Host, network interface, process, cgroup and systemd unit identities | Unknown evidence fails closed |
| systemd services | Observe existing unit state; enable/disable; start/stop; post-operation observation and rollback contract | Linux/systemd only; does not create or edit unit files |
| Command execution | Fixed executable plus argument vector, timeout, bounded output, no shell | Internal adapter primitive, not a public command capability |
| Runtime admission | Typed handlers, host capability gate, target binding, principal/action authorization, operation journal | Standalone CLI uses ReadOnlyAuthorizer |

## systemd service provider

The provider accepts the existing `ServiceSpec` only. It resolves a validated unit name through the system manager and observes `LoadState`, `ActiveState`, `SubState`, `UnitFileState` and `InvocationID`.

Mutation is limited to these typed transitions:

- `enable` or `disable`
- `start` or `stop`

No caller-supplied systemctl subcommand, arbitrary option, unit-file path, shell string or executable is accepted. Commands run with a fixed executable path, a bounded deadline, bounded output, cleared environment and no shell.

The operation plan binds to the stable systemd unit identity. Invocation IDs are observed as evidence but are not used as the stable target because a legitimate start/stop changes the invocation. The Linux target revalidator confirms the unit remains loaded immediately before execution and verification.

The provider refuses to create unit files. Unit installation, editing, daemon-reload and removal require a separate scoped filesystem and service-definition lifecycle design.

## Authorization and default behavior

Provider capability is separate from permission.

The standalone `rusty-balancer` binary registers the systemd provider so observation and capability discovery are real. It still composes the runtime with `ReadOnlyAuthorizer`, which denies Apply and Rollback. A deployment cannot mutate a service merely because the handler reports `can_apply = true`.

A future Core OS integration must supply an authority adapter that validates the authenticated peer, Eyval principal, installation, durable operation/attempt, target, capability and delegated grant. Same-UID Unix-socket authentication alone is not sufficient.

## Not yet implemented

| Integration | Required implementation |
| --- | --- |
| Native process lifecycle | Stable process-instance identity, pidfd-bound signalling, safe launch policy, bounded stdio, supervisor and crash recovery |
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
