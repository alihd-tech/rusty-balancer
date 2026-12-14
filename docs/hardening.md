# Security hardening and verification

This document records the security controls implemented in the current codebase, the automated checks that exercise them, and the remaining work required for higher-assurance deployments.

## Dependency and build integrity

The repository commits `Cargo.lock` and CI uses locked Cargo operations. Formatting, workspace compilation, strict Clippy, tests, protocol smoke checks, and RustSec advisory scanning are part of the CI workflow.

The RustSec policy in `.cargo/audit.toml` narrowly exempts two unmaintained-dependency notices for which no fixed version is currently available: the transitive `chrono` dependency through `rustls-acme`, and the direct `rustls-pemfile` dependency. These are tracked dependency-maintenance items. Vulnerability advisories remain blocking.

CI installs a certificate-verifying `aioquic` client for HTTP/3 smoke coverage, including repeated request-admission overload and persistent-connection recovery. HTTP/3-enabled curl remains a basic local fallback when `aioquic` is unavailable. The smoke test is a required verification step for changes to HTTP/3 behavior.

## Implemented controls

- HTTP and HTTPS share a configured accepted-socket budget. The permit is acquired before TLS handshake work.
- The HTTP application has a separate in-flight request and upgraded-tunnel budget.
- The management listener is loopback-only, bearer-token protected, and has independent connection and request admission limits.
- HTTP/1 headers, TLS handshakes, request bodies, response-body polling, QUIC connections, HTTP/3 requests, TCP sessions, and UDP sessions have bounded resource or time policies.
- Trusted forwarding headers are accepted only from explicitly configured proxy CIDRs.
- Static-file traversal and symlink components are checked; static roots should be read-only to untrusted processes.
- Rate-limit client tables, cache storage, transport sessions, and QUIC request bodies have configured capacity limits.
- TCP TLS passthrough inspects a bounded ClientHello and forwards the original bytes without terminating TLS.
- Management configuration mutations use revision checks and immutable runtime generations.

These controls reduce application-level resource and trust risks. They do not provide network-level DDoS protection or eliminate deployment-specific threats.

## Phase 0 correctness regressions

The following failure paths have dedicated regression coverage:

- WebSocket upstream responses that are valid non-101 HTTP responses (including 401 and 403) are forwarded with their status, authentication headers, and body. A completed application response is treated as backend reachability; malformed 101 handshakes, transport errors, and timeouts remain passive failures.
- HTTP/3 request-admission rejection resolves the pending request resolver, sends an explicit 503 response, stops request-body reception, and finishes the response stream. The HTTP/3 smoke test repeats overload on one persistent QUIC connection and verifies that a later request still succeeds.
- Cache population applies response_idle_ms between non-empty body data frames, not to the total transfer duration. Empty frames and trailers do not reset the idle deadline. The body remains bounded by the configured cache size, and a stalled frame still produces a 504.
- Passive endpoint ejection clears verification and routing health. After cooldown, a single half-open trial is admitted; successful observation or a successful active probe restores readiness, while failure restarts cooldown. Dropping a cancelled trial releases only its own generation-scoped slot.

Run cargo test --locked --workspace for unit regressions and bash scripts/http3-smoke.sh with aioquic installed for persistent-connection overload/recovery coverage.

## Dependency exceptions

Review `.cargo/audit.toml` whenever dependencies change. The two unmaintained-only exceptions should be removed when compatible maintained dependency paths become available. Do not broaden the exception policy to suppress security vulnerability advisories.

## Deployment checklist

Before placing listeners on an untrusted network:

1. Run `bash scripts/release-check.sh` from a clean checkout.
2. Review RustSec output and the documented unmaintained dependency exceptions.
3. Run load, slow-client, malformed-request, connection-reset, and shutdown-under-load tests on the target environment.
4. Verify TLS certificates, hostname coverage, renewal, and redirect behavior with the actual DNS and network path.
5. Keep the management listener on loopback and protect the token file with restrictive permissions.
6. Keep static roots read-only to the service's untrusted peers and separate from configuration, credentials, and ACME state.
7. Use explicit upstream destinations and narrowly scoped trusted-proxy and UDP allowlists.
8. Apply host firewalling, resource limits, monitoring, and an external DDoS strategy appropriate to the deployment.
9. Review the systemd or container security profile and confirm all mounted paths have the intended ownership.
10. Conduct an independent security review for deployments with high availability or sensitive traffic requirements.

## Known gaps

The following capabilities are not currently implemented or are incomplete:

- Socket-write and downstream backpressure deadlines.
- Comprehensive TCP/UDP metrics and byte accounting.
- Active Layer 4 health probes and UDP failover.
- HTTP/2 upstream connections, custom upstream CA roots, and upstream mutual TLS.
- HTTP/3 ACME integration, automatic Alt-Svc advertisement, and QUIC certificate hot reload.
- Certificate expiry visibility and a complete lifecycle API.
- Distributed cache invalidation and request collapsing.
- Signed release artifacts and provenance attestations.
- Independent third-party security audit or certification.

See [Security and operational hardening](security.md) for runtime assumptions and [Roadmap](roadmap.md) for planned work.
