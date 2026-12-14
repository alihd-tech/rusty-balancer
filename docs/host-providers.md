# Linux host providers

Rusty Balancer's Linux integration is a typed desired-state surface. It does not expose a generic shell or arbitrary command resource. Every mutation is routed through ReconcileEngine, a concrete target identity, the host capability gate, the operation journal and a provider rollback implementation.

## Providers

| Resource kind | Backend | Scope and safety boundary |
|---|---|---|
| service | systemd | Existing unit identity, invocation ID and definition fingerprint are revalidated before mutation. |
| process | systemd transient units | Uses a dedicated transient unit and explicit sandbox/resource limits. |
| network | iproute2 | Operates on an existing interface only. The target binds interface name, ifindex and network-namespace inode. Adds/replaces declared addresses, routes and MTU; it does not create interfaces, move interfaces between namespaces or remove unrelated configuration. |
| firewall_policy | nftables | Owns only inet tables and chains in the eyval_ namespace. A table must carry the matching resource marker before it can be changed or removed. Updates are submitted as one nftables transaction. |
| cgroup | cgroup v2 | Operates only beneath an administrator-delegated, runtime-user-owned cgroup root. It writes memory.max, cpu.max and pids.max; it does not enable controllers in ancestors or move processes. Removing a cgroup succeeds only when the kernel considers it empty. |
| filesystem | Linux openat2 | Operates only beneath a private administrator-configured root. Paths are descriptor-relative and use RESOLVE_BENEATH, RESOLVE_NO_SYMLINKS and RESOLVE_NO_MAGICLINKS. Files are UTF-8, at most 1 MiB, and written atomically. |
| workload | Docker or containerd via nerdctl | Uses a local image pinned by SHA-256 digest. Containers are created with a read-only root filesystem, all capabilities dropped, no-new-privileges and explicit resource limits. No host mounts, host networking, arbitrary command override or environment injection are exposed by this initial contract. |

## Configuration

- EYVAL_RUSTY_CGROUP_ROOT selects the delegated cgroup-v2 root. Default: /sys/fs/cgroup/eyval.slice. The directory must exist, be owned by the runtime user and be writable by that user. The cgroup-v2 filesystem and cgroup.controllers file must be present.
- EYVAL_RUSTY_FILESYSTEM_ROOT selects the scoped filesystem root. Default: /var/lib/eyval/managed. Create it before enabling the provider, make it owned by the runtime user and set permissions to 0700 or stricter.
- Docker workloads require an executable Docker CLI and an accessible local Docker socket.
- Containerd workloads use nerdctl with /run/containerd/containerd.sock. The selected runtime has its own capability evidence; a Docker-only host cannot authorize a containerd workload and vice versa.

Providers remain registered when a capability is unavailable, but the capability gate denies mutations that require missing or unknown evidence. This allows one runtime build to operate safely across hosts with different installed facilities.

## Authorization and rollback

- Network targets are bound to interface name, ifindex and namespace inode.
- Cgroup targets are bound to the delegated root path, device and inode.
- Filesystem targets are bound to the configured root path, device and inode.
- Firewall and workload mutations are host-scoped and additionally verify their resource ownership markers.
- Providers compare their current observation with the captured pre-apply observation before mutation. A concurrent change is not silently overwritten.
- Rollback restores only state captured before the operation or created by that operation. If state no longer matches either the captured state or the expected partial result, rollback refuses and reports the conflict rather than overwriting an external change.

Filesystem rollback snapshots include previous UTF-8 file content in the local operation journal. Keep the runtime state directory private and protected; do not use this provider for secret-bearing files unless local rollback snapshots are acceptable.

## Verification

Run the following checks before merging:

    cargo fmt --all -- --check
    cargo test --locked --workspace
    cargo clippy --locked --workspace --all-targets -- -D warnings
    cargo audit --deny warnings

The host-provider tests use isolated temporary roots or fake backends. They exercise rollback after injected network, nftables and container-runtime failures, and restore cgroup/filesystem state without mutating the CI host.
