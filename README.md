# Rusty Balancer

**A Rust-based traffic data plane for reverse proxying, load balancing, static content, and Layer 4 forwarding.**

[![CI](https://github.com/alihd-tech/rusty-balancer/actions/workflows/ci.yml/badge.svg)](https://github.com/alihd-tech/rusty-balancer/actions/workflows/ci.yml)
![Rust 1.85+](https://img.shields.io/badge/Rust-1.85%2B-000000?logo=rust&logoColor=white)
![Version 1.2.0](https://img.shields.io/badge/version-1.2.0-blue)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

Rusty Balancer is a standalone networking service that receives application traffic, selects a route, and forwards or serves it through a bounded asynchronous runtime. It combines an HTTP reverse proxy, configurable upstream load balancer, static file server, optional TLS termination, a local management API, and independent TCP/UDP forwarding services.

The project is organized as a 13-crate Rust workspace. Its networking data plane remains independently usable, while `rusty-runtime` and `rusty-host-linux` provide host-independent desired-state primitives, Linux inspection and typed host integration providers. Its data plane can run independently; a control plane is optional and enabled only when explicitly configured.

## Capabilities

| Area | Functionality |
| --- | --- |
| HTTP ingress | HTTP/1.1 and cleartext HTTP/2 prior-knowledge ingress |
| HTTPS ingress | TLS 1.2/1.3, SNI-based certificate selection, and ALPN negotiation for HTTP/1.1 or HTTP/2 |
| HTTP routing | Exact host matching, longest segment-boundary path-prefix matching, static mounts, and reverse-proxy routes |
| Load balancing | Round robin, weighted round robin, weighted least-connections, and consistent hashing |
| Upstream health | Configurable active HTTP health checks, passive failure observation, temporary endpoint ejection, and healthy-endpoint selection |
| Upstream transport | HTTP/1.1 over HTTP or certificate-verified HTTPS, with pooled upstream connections and streamed request/response bodies |
| Traffic policy | CIDR allow/deny rules, trusted-proxy handling, request-body limits, rate limiting, response compression, security headers, and bounded caching |
| Persistent connections | HTTP/1.1 WebSocket proxying; separate TCP forwarding and TLS SNI passthrough |
| UDP forwarding | Bounded per-client sessions, datagram limits, idle expiry, and source-IP-based selection |
| HTTP/3 | Optional QUIC ingress using the shared HTTPS application router (experimental; manual certificates) |
| Management | Optional loopback-only bearer-token API for status, health, metrics, configuration generations, rollback, and cache operations |
| Operations | Graceful shutdown, structured logs, Prometheus-format metrics, Docker Compose and systemd examples |
| Host runtime | Versioned recovery, Linux host inspection, target revalidation, and typed systemd, network, nftables, cgroup-v2, scoped-filesystem and container workload providers behind an authorization boundary |

Linux provider scopes, required host capabilities, configuration and rollback guarantees are documented in [docs/host-providers.md](docs/host-providers.md). The protocol-v3 Eyval dispatch contract, fresh-attempt rules, startup recovery behavior and mutation acceptance gate are documented in [docs/eyval-runtime-integration.md](docs/eyval-runtime-integration.md).

## Architecture

### Runtime traffic flow

The HTTP, HTTPS, and HTTP/3 listeners converge on the same application router. TCP and UDP are independent Layer 4 services. The management API is isolated on a separate loopback listener.

```mermaid
flowchart LR
    C[Clients] --> H[HTTP listener]
    C --> S[HTTPS listener]
    C --> Q[HTTP/3 over QUIC]
    C --> L4[TCP / UDP listeners]

    H --> R[Shared application router]
    S --> R
    Q --> R

    R --> M[Host and path matcher]
    M --> F[Static file handler]
    M --> P[Upstream pool]
    P --> LB[Load-balancer selection]
    LB --> RP[HTTP reverse proxy]
    RP --> O[HTTP / HTTPS origins]

    L4 --> T[Layer 4 transport runtime]
    T --> X[TCP / UDP targets]

    A[Local operator] --> API[Loopback management API]
    API --> CTL[Revisioned control plane]
    CTL --> R
    CTL --> OBS[Health and Prometheus metrics]
```

### Request processing

1. The listener accepts a connection under its configured connection budget.
2. The HTTP router validates the request authority and derives the client address from the socket peer. Forwarded client-address headers are considered only when the immediate peer belongs to an explicitly configured trusted-proxy CIDR.
3. The router selects a matching host and path. A host-specific route takes precedence over a host-agnostic route; within that class, the longest matching path prefix wins. Prefix matching respects path-segment boundaries.
4. A static route serves files from its configured directory. A proxy route selects an eligible upstream using the pool's algorithm and applies the route's policies.
5. The proxy streams the request and response through a pooled HTTP/1.1 upstream connection. It does not automatically replay a request after forwarding has started.
6. Response policy and observability are applied before the response is returned.

### Workspace structure

```mermaid
flowchart TB
    CLI["balancer-cli<br/>process entry point"]
    CFG["balancer-config<br/>TOML schema and validation"]
    HTTP["balancer-http<br/>routing and runtime control"]
    LB["balancer-lb<br/>selection and health state"]
    PROXY["balancer-proxy<br/>HTTP upstream client"]
    MW["balancer-middleware<br/>traffic policies"]
    TLS["balancer-tls<br/>TLS and ACME"]
    API["balancer-api<br/>management API"]
    OBS["balancer-observability<br/>metrics"]
    L4["balancer-transport<br/>TCP and UDP"]
    H3["balancer-http3<br/>QUIC ingress"]
    RUNTIME["rusty-runtime<br/>desired state and lifecycle"]
    HOST["rusty-host-linux<br/>Linux inspection + typed host providers"]
    HANDLERS["typed handler registry<br/>authorization · apply · verify · rollback"]

    CLI --> CFG
    CLI --> HTTP
    CLI --> TLS
    CLI --> L4
    CLI --> H3
    CLI --> RUNTIME
    CLI --> HOST
    CLI --> HANDLERS
    HOST --> RUNTIME
    HANDLERS --> RUNTIME
    HTTP --> CFG
    HTTP --> LB
    HTTP --> PROXY
    HTTP --> MW
    HTTP --> OBS
    PROXY --> LB
    API --> HTTP
    L4 --> LB
    TLS --> CFG
```

| Crate | Responsibility |
| --- | --- |
| `balancer-cli` (`rusty-balancer`) | CLI, process startup, listener binding, signal handling, and graceful shutdown |
| `balancer-config` | Strict TOML deserialization, defaults, and cross-field validation |
| `balancer-http` | HTTP routing, request dispatch, immutable runtime generations, and configuration control |
| `balancer-proxy` | HTTP/1.1 upstream connections, request forwarding, WebSocket relay, and health probes |
| `balancer-lb` | Endpoint eligibility, leases, active-request accounting, and pool selection |
| `balancer-middleware` | Client identity, CIDR policies, request limits, rate limiting, cache, and response headers |
| `balancer-tls` | Rustls listeners, certificate selection, ACME TLS-ALPN-01, and TLS hardening |
| `balancer-api` | Authenticated local management endpoints |
| `balancer-observability` | Request and process metrics |
| `balancer-transport` | TCP forwarding, TLS SNI passthrough, PROXY protocol v1 output, and UDP sessions |
| `balancer-http3` | QUIC/HTTP/3 ingress adapter that dispatches through the shared HTTPS router |
| `rusty-runtime` | Typed desired-state schemas, handler registry, authorization/execution contracts, versioned persistence, reconciliation, recovery, and lifecycle reporting |
| `rusty-host-linux` | Linux identity, capability discovery, target revalidation, bounded command execution, systemd service lifecycle, and systemd-managed native process providers |

## Quick start

### Requirements

- Rust and Cargo **1.85 or newer**
- Git
- Python 3 for the optional demo upstreams and selected smoke tests
- OpenSSL for TLS smoke tests
- Docker Engine and the Compose plugin for the container example

### Build and run

Clone the repository and validate the included configuration:

```bash
git clone https://github.com/alihd-tech/rusty-balancer.git
cd rusty-balancer

cargo run --locked -p rusty-balancer -- validate
```

Start the service:

```bash
cargo run --locked -p rusty-balancer -- serve
```

The default configuration listens on `127.0.0.1:8080`, serves the example site at `/`, and routes `/api` to two local upstreams. Startup also inspects Linux host identity and recovers the versioned runtime state at `state/runtime.json` before binding listeners. The standalone CLI registers typed systemd service and process providers but uses a read-only execution authorizer. The provider advertises its implementation capabilities, while the CLI still denies Apply and Rollback. Resource schemas and provider registration never grant host execution authority.

In separate terminals, start the example upstreams:

```bash
python3 scripts/demo-backend.py --port 9001
python3 scripts/demo-backend.py --port 9002
```

Send requests through the proxy:

```bash
for i in 1 2 3 4 5 6; do
  curl -i http://127.0.0.1:8080/api
done
```

Build an optimized binary:

```bash
cargo build --locked --release -p rusty-balancer
./target/release/rusty-balancer --version
```

### CLI

The `rusty-balancer` executable is both the standalone runtime and its local operator client. With no command, it starts the runtime as before.

```text
rusty-balancer [OPTIONS] <COMMAND>

Options:
  -c, --config <PATH>       TOML configuration file
      --endpoint <URL>      Loopback management API URL override
      --token-file <PATH>   Management token file override
      --json                JSON output for structured management commands

Commands:
  serve
  validate
  status
  doctor
  routes list
  upstreams list
  upstreams health
  metrics
  config validate
  config apply <FILE>
  config reload
  config rollback
  certificates list
  certificates reload
  cache purge
```

Examples:

```bash
# Runtime
rusty-balancer --config configs/balancer.toml validate
rusty-balancer --config configs/balancer.toml serve

# Operator inspection
rusty-balancer status
rusty-balancer doctor
rusty-balancer routes list
rusty-balancer upstreams health
rusty-balancer --json status
rusty-balancer metrics

# Configuration and operations
rusty-balancer config validate
rusty-balancer config apply ./balancer.toml
rusty-balancer config reload
rusty-balancer config rollback
rusty-balancer certificates list
rusty-balancer certificates reload
rusty-balancer cache purge
```

Operator commands use the optional, authenticated loopback management API. The endpoint and private token file default to the selected configuration's `[admin]` section. `--endpoint` and `--token-file` override those values. The CLI accepts only a literal loopback IP over HTTP; use SSH local port forwarding for remote administration. It never accepts bearer tokens as command-line arguments.

See [Operator CLI](docs/operator-cli.md) for the complete command contract, security requirements, JSON output, optimistic configuration revisions, and remote SSH-tunnel workflow. See [Management API](docs/management.md) for the underlying HTTP API.

## Configure routing and upstreams

A configuration has three central concepts:

- **Pools** define upstream origins, selection strategy, endpoint weights, and optional active health checks.
- **Routes** map an optional hostname and path prefix to exactly one pool or static directory.
- **Policies** attach limits and behavior to an individual route.

The following example proxies `/api` to a weighted pool and serves static files for the remaining paths on the same host:

```toml
listen = "127.0.0.1:8080"
upstream_timeout_ms = 5000

[pools.api]
algorithm = "weighted_round_robin"

[[pools.api.endpoints]]
url = "http://127.0.0.1:9001"
weight = 2

[[pools.api.endpoints]]
url = "http://127.0.0.1:9002"
weight = 1

[pools.api.health]
path = "/health"
interval_ms = 5000
timeout_ms = 1000
healthy_threshold = 2
unhealthy_threshold = 3

[[routes]]
host = "app.example.test"
path_prefix = "/api"
pool = "api"

[[routes]]
host = "app.example.test"
path_prefix = "/"
static_dir = "examples/public"
```

Validate before starting:

```bash
rusty-balancer --config ./balancer.toml validate
rusty-balancer --config ./balancer.toml serve
```

### Routing behavior

- Hostnames are normalized to lowercase. Wildcard host routes are not supported.
- Host-specific routes take precedence over host-agnostic routes.
- The longest matching path prefix wins, using segment-boundary matching. For example, `/api` matches `/api/users` but not `/apix`.
- A route must define exactly one of `pool` or `static_dir`.
- Proxy routes preserve the original request path and query string.
- Static mounts remove the matched mount prefix before resolving the file path.
- Each upstream URL must be an HTTP or HTTPS origin. Put path-based routing in the route table, not in the upstream URL.

See [Configuration reference](docs/configuration.md) for all fields, defaults, validation rules, and complete examples.

## Load balancing and health

The supported HTTP pool algorithms are:

| Strategy | Behavior |
| --- | --- |
| `round_robin` | Distribute new selections across eligible endpoints in rotation |
| `weighted_round_robin` | Select endpoints in proportion to configured weights |
| `least_connections` | Prefer the endpoint with the lowest active-request-to-weight ratio |
| `consistent_hash` | Use a weighted consistent-hash ring keyed by the effective client IP |

Active HTTP health checks are enabled per pool with a `[pools.<name>.health]` table. Endpoints become eligible after the configured success threshold and are marked unhealthy after the configured failure threshold. Without active checks, endpoints are initially selectable but readiness is not verified until an upstream response has been observed.

Passive failure observation ejects an endpoint after three consecutive failures for a 15-second cooldown. This affects subsequent selections; requests are not automatically replayed to another endpoint after forwarding has begun.

## Traffic policies

Global controls are configured under `[traffic]`:

| Setting | Default | Purpose |
| --- | ---: | --- |
| `max_in_flight` | `1024` | Concurrent admitted HTTP requests and upgraded tunnels |
| `max_connections` | `4096` | Shared accepted-socket budget for HTTP and HTTPS, including TLS handshakes |
| `response_idle_ms` | `30000` | Maximum idle interval while polling an upstream response body |
| `compression` | `false` | Enable gzip, Brotli, and Zstandard response compression |
| `security_headers` | `false` | Add baseline security response headers |
| `trusted_proxies` | `[]` | CIDRs allowed to supply a trusted forwarding chain |

Route policies can add:

- `allow` and `deny` CIDR lists. Deny rules take precedence.
- `max_body_bytes` and `body_timeout_ms` for bounded request buffering.
- A per-route token-bucket `rate_limit`.
- A conservative in-memory `cache` for explicitly public proxy responses.
- HTTP/1.1 `websocket` forwarding with a bounded maximum lifetime.

The defaults are intentionally explicit: compression and security headers are off until configured. Do not enable public caching for personalized or credential-dependent responses. Configure trusted proxy CIDRs narrowly; never trust all sources.

See [Traffic policies](docs/traffic.md) and [Configuration reference](docs/configuration.md).

## TLS, management, and Layer 4 services

### TLS and HTTPS

TLS is optional and uses a separate listener from HTTP. Manual certificates support exact configured DNS names, SNI selection, TLS 1.2/1.3, and ALPN negotiation for HTTP/1.1 or HTTP/2. Native ACME uses TLS-ALPN-01 validation and requires the public service to be reachable on TCP port 443.

HTTPS upstream connections use normal certificate and hostname verification with Mozilla WebPKI roots. Custom CA configuration, mutual TLS, and HTTP/2 upstream connections are not currently implemented.

See [TLS and certificate management](docs/tls.md).

### Management API

The management API is disabled unless an `[admin]` section is configured. It must bind to a distinct loopback address and requires a private bearer-token file.

```bash
install -d -m 700 state
umask 077
openssl rand -hex 32 > state/admin.token
chmod 600 state/admin.token
```

Example configuration:

```toml
[admin]
listen = "127.0.0.1:9090"
token_file = "state/admin.token"
```

Start the service with that configuration, then query its status:

```bash
TOKEN="$(cat state/admin.token)"
curl -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:9090/v1/status
```

The API exposes data-plane health and readiness, separate host-runtime health and status, Prometheus metrics, route and upstream inventory, revision-checked configuration apply/reload/rollback, cache purge, and manual certificate reload. Configuration changes are process-local and are not written back to disk. Listener, TLS identity, transport, HTTP/3, admin, runtime state-file path, and global admission-limit changes require a restart.

See [Management API](docs/management.md).

### TCP, UDP, and HTTP/3

TCP and UDP listeners are independent of HTTP routes. They use literal socket-address targets and support round robin, weighted round robin, least-connections, and consistent hashing. TCP supports bounded relaying, exact SNI-based TLS passthrough, and optional outbound PROXY protocol v1. UDP uses bounded per-client sessions and should be restricted with explicit ACLs when listening beyond loopback.

HTTP/3 is an optional QUIC ingress adapter. It requires manual TLS certificates and UDP reachability, then dispatches requests through the shared HTTPS router. It remains experimental and does not currently support ACME, automatic Alt-Svc advertisement, or QUIC certificate hot reload.

See [Network transports](docs/transport.md).

## Deployment

### Docker Compose

From the repository root:

```bash
docker compose -f deploy/compose.yaml up --build
curl http://127.0.0.1:8080/
```

The sample image serves the included static site. The Compose file binds only to host loopback, runs as UID 10001, drops Linux capabilities, uses a read-only root filesystem, and applies container resource limits. Adapt the image configuration and network exposure deliberately before routing application traffic. The named `runtime-state` volume keeps `/app/state` writable for UID 10001 and preserves the journal across container recreation. Keep this volume when stopping or upgrading the stack.

### Linux service

The repository includes a systemd unit and a loopback-safe configuration example under `deploy/systemd/`. Follow the installation and ownership guidance in [Release and deployment](docs/release.md). Keep configuration, token, certificate, and ACME state files outside static content directories.

## Verification and benchmarks

Run the core workspace checks:

```bash
cargo fmt --all -- --check
cargo check --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

Run the complete release gate (including TLS, management, transport, HTTP/3 smoke tests, and RustSec audit):

```bash
cargo install cargo-audit --locked
bash scripts/release-check.sh
```

The current benchmark harness is a loopback HTTP/1.1 test tool:

```bash
python3 scripts/benchmark.py --requests 10000 --concurrency 32
```

Record the commit, machine, operating system, Rust toolchain, configuration, workload, warm-up, concurrency, and raw output when comparing results. This harness does not measure HTTP/2, HTTP/3, or multi-host production workloads.

## Documentation

| Guide | Description |
| --- | --- |
| [Architecture](docs/architecture.md) | Runtime boundaries, request flow, crate relationships, and control plane |
| [Host integrations](docs/host-integrations.md) | Linux provider coverage, execution boundaries, and migration status |
| [Configuration reference](docs/configuration.md) | TOML sections, fields, defaults, constraints, and reload behavior |
| [Traffic policies](docs/traffic.md) | Access control, request limits, rate limiting, cache, and WebSockets |
| [TLS and certificates](docs/tls.md) | Manual certificates, ACME, SNI, redirects, and HTTPS upstreams |
| [Management API](docs/management.md) | Authentication, endpoints, revisions, configuration changes, and metrics |
| [Operator CLI](docs/operator-cli.md) | Native commands, credentials, SSH tunneling, JSON output, and revision-safe operations |
| [Network transports](docs/transport.md) | TCP/UDP forwarding, SNI passthrough, PROXY protocol, and HTTP/3 |
| [Security and hardening](docs/security.md) | Security boundaries, operational assumptions, and known gaps |
| [Build and deployment](docs/release.md) | CI checks, packaging, Docker, systemd, and benchmark procedure |
| [Roadmap](docs/roadmap.md) | Delivered capabilities and planned engineering work |
| [Contributing](CONTRIBUTING.md) | Development setup, tests, pull requests, and licensing |
| [Changelog](CHANGELOG.md) | Version history and release notes |
| [Security policy](SECURITY.md) | Private vulnerability reporting |

## Operational scope

Rusty Balancer provides application-level resource limits and traffic controls; these do not replace host firewalling, network-level DDoS protection, deployment-specific load testing, or independent security review.

Important implementation boundaries:

- HTTP/2 is supported for inbound cleartext prior knowledge and TLS ingress. Upstream connections currently use HTTP/1.1.
- HTTPS upstreams use the system's bundled Mozilla WebPKI roots. Custom CA bundles and mTLS are not implemented.
- HTTP/3 is experimental, uses manual certificates, and does not yet support ACME integration, Alt-Svc automation, or certificate hot reload.
- TCP and UDP targets are literal socket addresses. Active Layer 4 health probes are not implemented; UDP failover is not implemented.
- The management API is loopback-only, bearer-token protected, and has no RBAC or remote management transport.
- Runtime configuration changes are in-memory. Save the desired TOML separately; restart-only settings cannot be changed through the API.
- The cache is process-local and intentionally conservative. It does not provide distributed invalidation or request collapsing.
- The repository does not publish an independent third-party security audit or performance certification.

Review [Security and hardening](docs/security.md) before exposing listeners beyond a trusted network.

## License

Rusty Balancer is dual-licensed under **MIT OR Apache-2.0**, at your option. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
