# Changelog

Notable project changes are recorded here. Runtime capabilities and operational boundaries are documented in the [README](README.md), [configuration reference](docs/configuration.md), and [roadmap](docs/roadmap.md).

## Unreleased

### Host execution integrations

- Added bounded, no-shell system command execution for Linux host adapters.
- Added a typed systemd service provider for observing existing units and reconciling enabled/running state with post-operation verification and rollback contracts.\n- Added a systemd-managed native process provider with explicit non-root UID/GID, argv-only launch, restart policy, ownership fingerprinting, and rollback.
- Added authoritative systemd unit target revalidation and registered the provider in the standalone runtime while retaining the read-only default authorization policy.

## 1.2.0

### Native operator CLI

- Added commands for status, readiness, route and upstream inspection, metrics, configuration apply/reload/rollback, certificate inspection/reload, and cache purge.
- Reused the authenticated loopback management API with private token files, bounded requests and responses, and revision-checked config changes.

### Runtime foundation

- Added versioned runtime state and restart recovery, with Linux inspection for kernel, namespaces, cgroups, and network interfaces.
- Added typed resource contracts and evidence-backed capability checks for operation admission.
- Exposed runtime status and readiness independently of the traffic data plane. Standalone builds do not register privileged host-mutating handlers.

### Distribution

- The GitHub release publishes a Linux x86_64 GNU archive and SHA-256 checksum. HTTP/3 remains experimental.

## 1.1.0 - 2026-12-10

### Documentation and release engineering

- Reworked the README into an operator-oriented project guide with runtime and crate architecture diagrams.
- Added a complete TOML configuration reference covering routes, pools, policies, TLS, management, TCP/UDP, and HTTP/3.
- Replaced historical milestone notes with a capability-based roadmap that distinguishes implemented behavior from planned work.
- Updated architecture, security, contribution, and deployment documentation to match the current code and CI workflow.
- Updated workspace package metadata and lockfile entries to version 1.1.0.
- Included both MIT and Apache-2.0 license texts in local distribution archives.

### Runtime behavior

- No runtime behavior changes are included in this version update.
