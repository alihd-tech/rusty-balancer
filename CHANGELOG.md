# Changelog

## Unreleased

### Native operator CLI

- Added standalone status, readiness diagnostics, route and upstream inspection, Prometheus metrics, configuration apply/reload/rollback, certificate inspection/reload, and cache purge commands.
- Reused the versioned loopback management API; no public listener, Server OS dependency, or second control plane was added.
- Enforced literal loopback endpoints, private token files, bounded HTTP requests/responses, and optimistic configuration revision checks.
- Added operator CLI documentation and authenticated management end-to-end smoke coverage.


Notable project changes are recorded here. Runtime capabilities and operational boundaries are documented in the [README](README.md), [configuration reference](docs/configuration.md), and [roadmap](docs/roadmap.md).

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
