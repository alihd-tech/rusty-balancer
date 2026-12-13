# Roadmap

This roadmap describes the direction of Rusty Balancer after the 1.1.0 workspace release. It separates capabilities already present in the repository from work that remains planned. A planned item is not an implemented or release-committed feature.

## Current capability set

The current codebase includes the following functional areas:

| Area | Implemented capability | Current boundary |
| --- | --- | --- |
| HTTP data plane | HTTP/1.1 and cleartext HTTP/2 prior-knowledge ingress; host/path routing; static serving; streamed HTTP reverse proxy | Upstream client currently uses HTTP/1.1 |
| Load balancing | Round robin, weighted round robin, weighted least-connections, consistent hashing | HTTP endpoint health and passive ejection; no active Layer 4 probes |
| Health and readiness | Active HTTP health checks, passive failure observation, endpoint eligibility, readiness tracking | Readiness reflects verified HTTP upstream reachability, not every external dependency |
| TLS | Rustls TLS 1.2/1.3, SNI selection, ALPN, verified HTTPS upstreams, ACME TLS-ALPN-01 | No custom CA or mTLS upstream support; ACME requires public TCP 443 |
| Traffic policy | CIDR allow/deny, trusted proxy resolution, request limits, rate limits, compression, security headers, conservative cache, HTTP/1.1 WebSockets | Cache is local; policy state is process-local |
| Management | Loopback bearer-token API, revisioned configuration generations, apply/reload/rollback, cache purge, certificate reload, and standalone operator CLI | Configuration changes are not persisted by the API; listener-level changes require restart |
| Layer 4 | Bounded TCP forwarding, exact SNI TLS passthrough, outbound PROXY protocol v1, bounded UDP sessions | Literal socket targets; no active L4 health probes or UDP failover |
| HTTP/3 | QUIC ingress through the shared HTTPS application router | Experimental; manual certificates; no ACME, Alt-Svc automation, or QUIC certificate hot reload |
| Operations | Graceful shutdown, Prometheus-format HTTP metrics, native CLI diagnostics and management commands, Docker Compose and systemd examples, release-check and local packaging scripts | Local archives are not signed or published automatically |
| Host runtime | Versioned state recovery, typed resource schemas, handler registry, evidence-backed Linux capability discovery, platform-aware handler availability, fail-closed execution gating, host execution context, typed target identities, persisted target binding, immediate target revalidation, authorization, idempotency, verification, rollback contracts, and independent readiness | Standalone CLI registers no mutating host handlers; authoritative systemd invocation inspection, concrete host-mutating handlers, syscall-boundary locking, cross-process coordination, dependency ordering, and background reconciliation remain planned |

The GitHub Actions workflow currently checks formatting, locked compilation, strict Clippy, workspace tests, TLS/management/transport smoke tests, HTTP/3 end-to-end behavior, RustSec advisories, and generates an LCOV workspace coverage artifact. CI coverage does not replace deployment-specific load, fault-injection, and security testing.

## Engineering priorities

```mermaid
flowchart TD
    A["1. Release integrity"] --> B["2. Runtime resilience"]
    B --> C["3. Protocol and Layer 4 depth"]
    C --> D["4. Observability"]
    D --> E["5. Reproducible performance research"]
    E --> F["6. Platform integration"]
```

### 1. Release integrity and deployment

**Goal:** make releases reproducible, verifiable, and straightforward to operate.

Planned work:

- Publish tagged source and binary releases with release notes and migration guidance.
- Add signed artifacts and provenance attestations.
- Define supported target architectures and build reproducibility checks.
- Improve installation, upgrade, rollback, and service-health procedures.
- Review dependency exceptions and keep the RustSec policy current.
- Establish a reviewed coverage baseline before introducing a percentage gate.

### 2. Runtime resilience and hardening

**Goal:** close operational gaps that matter under slow, overloaded, or partially failing networks.

Delivered foundation: the host-independent runtime is bootstrapped before listener activation; persisted state is recovered on startup; and host-runtime readiness is reported separately from data-plane readiness. P0.5 adds strict resource schemas, a typed capability-discoverable handler registry, explicit authorization, stable idempotency, pre-change capture, post-apply verification, and verified rollback contracts. P0.6 adds evidence-backed host capability discovery and fail-closed gating. P0.7 adds host execution context, typed target identity, persisted target binding, and immediate pre-side-effect revalidation. The standalone CLI still registers no mutating handler, so these contracts do not enable host mutation by themselves.

Planned work:

- Add explicit socket-write and downstream backpressure deadlines.
- Expand fault-injection tests for slow clients, stalled origins, resets, partial responses, and shutdown under load.
- Revisit cancellation and timeout behavior across request, response, and upgraded-connection lifetimes.
- Add stress tests for configuration-generation replacement and draining.
- Continue static-file path, cache, request-smuggling, and resource-exhaustion review.
- Expand typed Linux providers beyond the initial systemd service handler only after each resource kind has an isolated integration suite, target-bound authorization, and verified rollback behavior.
- P0.6 delivers read-only Linux host-capability evidence, per-handler availability, platform matching, fail-closed authorization, and a fresh evidence check before each reconciliation.
- P0.7 delivers host execution context, target-scoped operation contracts, persisted target binding, Linux host/interface/process/cgroup revalidation, and fail-closed handling for legacy in-flight plans without target identity.
- Add authoritative systemd invocation inspection, syscall-boundary resource locking, cross-process state-store coordination, resource dependency ordering, and supervised drift reconciliation as separate, reviewable increments.

### 3. Protocol and Layer 4 depth

**Goal:** extend protocol coverage without weakening the existing trust and resource boundaries.

Planned work:

- Evaluate HTTP/2 upstream connections and connection-pool policy.
- Add custom upstream trust roots and mutual TLS where the configuration and certificate lifecycle can be made explicit.
- Add active health probes and clearer recovery policy for TCP services.
- Define safe UDP failure handling and optional target-health mechanisms.
- Evaluate ACME integration, certificate lifecycle management, and Alt-Svc behavior for HTTP/3.
- Improve WebSocket lifecycle controls and protocol-level test coverage.

### 4. Observability and operations

**Goal:** make runtime behavior diagnosable without exposing sensitive request data.

Planned work:

- Add TCP/UDP connection and session metrics.
- Add bytes-in/bytes-out and terminal streaming-failure accounting.
- Add certificate expiry and renewal-state visibility.
- Improve structured event fields for upstream selection, health transitions, and configuration changes.
- Document metric cardinality and retention guidance for Prometheus deployments.

### 5. Reproducible performance research

**Goal:** turn performance claims into repeatable engineering evidence.

Planned work:

- Expand the current loopback HTTP/1.1 harness into a workload suite for static serving, reverse proxying, connection reuse, concurrency, and payload sizes.
- Add HTTP/2 and HTTP/3 workloads after their benchmark clients and test environments are stable.
- Record machine, kernel, compiler, build flags, configuration, workload, warm-up, raw output, and commit identity.
- Compare throughput, latency distributions, error rates, CPU, and memory under controlled conditions.
- Publish baselines and regression methodology without presenting a single-machine result as a universal performance claim.

### 6. Platform integration

**Goal:** allow infrastructure platforms to manage Rusty Balancer without coupling the data plane to one orchestrator.

Delivered foundation:

- Versioned `/v1` loopback management API for status, readiness, configuration generations, routes, upstreams, metrics, certificates, and cache operations.
- Native standalone operator CLI that consumes that API without importing runtime internals or depending on Server OS.
- File-based configuration and direct runtime operation remain first-class modes.

Planned work:

- Add an optional Server OS host-agent integration adapter.
- Define cross-product authorization mapping and version-compatibility policy before adding orchestrator-specific lifecycle operations.
- Add contract tests for supported CLI/API compatibility across future runtime releases.

## Scope and design principles

The roadmap follows several constraints:

- The standalone data plane must remain usable without Server OS or a central controller.
- Configuration must be explicit, validated, and bounded before runtime activation.
- New protocol features must reuse established routing and policy paths where practical.
- Failure handling must not silently replay non-idempotent requests.
- Resource limits and trust boundaries must be observable and testable.
- Performance improvements must be supported by reproducible measurements.
- Planned work should not be described as available until it is implemented, documented, and covered by appropriate tests.

## How to track progress

Roadmap items should be tracked as GitHub issues or milestones with a clear acceptance contract:

1. User or operator problem.
2. Scope and compatibility impact.
3. Architecture decision and security implications.
4. Unit, integration, and failure-mode tests.
5. Documentation and example configuration.
6. CI evidence and release notes.

The roadmap is intentionally capability-based rather than date-based. Priorities may change as operational feedback, test evidence, and contributor capacity evolve.
