# Configuration reference

Rusty Balancer reads one TOML file at startup. The CLI validates the complete file before binding listeners. The schema rejects unknown fields, duplicate routes, invalid endpoint origins, conflicting listener ports, and resource budgets outside the supported bounds.

The configuration file is limited to 1 MiB. Paths are interpreted relative to the process working directory unless an absolute path is supplied.

## Configuration model

The top-level sections are:

| Key | Required | Purpose |
| --- | --- | --- |
| `listen` | Yes | HTTP listener socket address |
| `routes` | Yes | Ordered route definitions; at least one is required |
| `pools` | When referenced by routes | Named HTTP upstream pools |
| `upstream_timeout_ms` | No | Upstream response-header timeout; default `5000` |
| `traffic` | No | Global HTTP admission and response policy |
| `tls` | No | Separate HTTPS listener and certificate configuration |
| `admin` | No | Optional authenticated management listener |
| `transport` | No | Independent TCP and UDP forwarding listeners |
| `http3` | No | Optional QUIC/HTTP/3 listener |
| `runtime` | No | Host-runtime state persistence and bootstrap |

A minimal static-site configuration:

```toml
listen = "127.0.0.1:8080"

[[routes]]
static_dir = "examples/public"
```

Validate a file without starting listeners:

```bash
rusty-balancer --config ./balancer.toml validate
```

Start it:

```bash
rusty-balancer --config ./balancer.toml serve
```

## Runtime state and bootstrap

The host runtime starts before network listeners are activated. It inspects Linux host identity, loads the versioned state snapshot, and runs restart recovery. The default state file is relative to the process working directory:

```toml
[runtime]
state_file = "state/runtime.json"
```

The parent directory is created when the state is first saved. On Unix, the state file is created with mode 0600. The systemd example runs with a private state directory and a restrictive umask. Keep this file on persistent local storage; do not place it in a static-content directory or a shared temporary directory.

Changing runtime.state_file requires a process restart. The runtime state path is deliberately excluded from in-memory configuration reloads. A missing file starts with an empty snapshot; unsupported future schema versions or unreadable state fail startup rather than silently discarding persisted state.

The current CLI registers only read-only host inspection. No host-resource mutation handler is active. If persisted desired resources require an unregistered handler, host-runtime recovery is reported as degraded while the independent networking data plane can continue serving. See the Host runtime architecture guide for the lifecycle and safety boundary.

## HTTP upstream pools

A pool is a named group of HTTP or HTTPS origin servers. Each endpoint URL must be an origin only, such as `http://127.0.0.1:9001` or `https://origin.example.test`. Do not include a path, query, fragment, or user information in the URL. Path routing belongs in the route table.

```toml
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
```

### Pool fields

| Field | Default | Description |
| --- | --- | --- |
| `algorithm` | `round_robin` | Endpoint selection strategy |
| `endpoints` | Required | One to 128 distinct HTTP(S) origins |
| `endpoints[].weight` | `1` | Relative capacity, from 1 to 100 |
| `health` | None | Optional active HTTP health-check policy |
| `health.path` | Required when health is configured | Absolute request path |
| `health.interval_ms` | `10000` | Time between health checks |
| `health.timeout_ms` | `5000` | Maximum health-check duration; must not exceed the interval |
| `health.healthy_threshold` | `1` | Consecutive successes required to mark an endpoint healthy |
| `health.unhealthy_threshold` | `1` | Consecutive failures required to mark an endpoint unhealthy |

Supported algorithms:

- `round_robin`: rotate across eligible endpoints.
- `weighted_round_robin`: distribute selections in proportion to endpoint weights.
- `least_connections`: prefer the lowest active-request-to-weight ratio.
- `consistent_hash`: select through a weighted virtual-node ring using the effective client IP as the key.

Health checks are active only when a pool defines `health`. Without active checks, endpoints are initially eligible for selection, but readiness remains unverified until a successful upstream response is observed. Passive failure observation ejects an endpoint after three consecutive failures for a 15-second cooldown. The proxy does not replay a request after forwarding has started.

## Routes

Each route maps a host/path combination to exactly one destination: an upstream `pool` or a `static_dir`.

```toml
[[routes]]
host = "app.example.test"
path_prefix = "/api"
pool = "api"

[[routes]]
host = "app.example.test"
path_prefix = "/"
static_dir = "examples/public"
```

| Field | Default | Description |
| --- | --- | --- |
| `host` | Any host | Exact DNS hostname; wildcard names are not supported |
| `path_prefix` | `/` | Absolute path prefix, matched on segment boundaries |
| `pool` | None | Name of an existing HTTP upstream pool |
| `static_dir` | None | Directory served by the static-file handler |
| `policy` | Empty policy | Optional route-specific traffic controls |

Route selection rules:

1. A route with an exact configured hostname takes precedence over a host-agnostic route.
2. Within the matching host class, the longest matching path prefix wins.
3. Prefixes match path-segment boundaries. `/api` matches `/api/users`, not `/apix`.
4. A route must define exactly one of `pool` or `static_dir`.
5. Proxy requests retain their original path and query string. Static mounts remove the matched mount prefix before resolving the file.

Hostnames are normalized to lowercase. Duplicate host/path pairs are rejected.

## Global traffic settings

```toml
[traffic]
compression = true
security_headers = true
max_in_flight = 1024
max_connections = 4096
response_idle_ms = 30000
trusted_proxies = ["10.20.0.0/16"]
```

| Field | Default | Description |
| --- | ---: | --- |
| `compression` | `false` | Enable gzip, Brotli, and Zstandard response compression |
| `security_headers` | `false` | Add baseline security headers; HSTS is emitted only on HTTPS |
| `max_in_flight` | `1024` | Shared HTTP request and upgraded-tunnel admission budget |
| `max_connections` | `4096` | Shared accepted HTTP/HTTPS socket budget, including TLS handshakes |
| `response_idle_ms` | `30000` | Maximum idle interval while polling an upstream response body |
| `trusted_proxies` | `[]` | Explicit CIDRs whose forwarding chain may be used to derive the client IP |

Only configure `trusted_proxies` for known ingress proxies. A direct, untrusted peer cannot override its address with `X-Forwarded-For`. A universal CIDR is rejected.

`upstream_timeout_ms` is a separate top-level setting. It defaults to 5000 ms and bounds the time to obtain upstream response headers; it is not a total response-body transfer deadline.

## Route policies

Policies are nested under a route's `[routes.policy]` table.

### Access control

```toml
[[routes]]
path_prefix = "/internal"
pool = "api"

[routes.policy]
allow = ["10.0.0.0/8"]
deny = ["10.20.30.0/24"]
```

The immediate peer address is used unless the peer is a configured trusted proxy. Deny rules take precedence over allow rules. An empty allow list permits all peers not denied.

### Request body limits

```toml
[routes.policy]
max_body_bytes = 1048576
body_timeout_ms = 10000
```

A body-limited route buffers the complete request before forwarding. The maximum accepted body is 16 MiB. A timeout is optional and is meaningful only when a body limit is configured. Routes without a body limit preserve streaming request bodies.

### Rate limiting

```toml
[routes.policy.rate_limit]
requests_per_second = 20
burst = 40
max_clients = 10000
```

Rate limiting uses per-process token buckets keyed by the effective client IP and route. The client table is bounded by `max_clients`; saturation fails closed. Limits are not shared across multiple Rusty Balancer instances.

### Public response cache

```toml
[routes.policy.cache]
ttl_seconds = 30
max_entries = 128
max_body_bytes = 65536
```

Caching is available only on proxy routes. It is intentionally conservative and stores eligible public responses only. It does not provide distributed invalidation, request collapsing, revalidation, or stale serving. Do not enable it for personalized, authenticated, cookie-dependent, or sensitive responses. Cache state is process-local and resets when a configuration generation is replaced or the process restarts.

### WebSockets

```toml
[routes.policy]
websocket = true
websocket_max_seconds = 3600
```

WebSocket forwarding supports the HTTP/1.1 upgrade handshake. The default maximum tunnel lifetime is one hour; the configured maximum is one day. The upstream application remains responsible for Origin validation, authentication, subprotocol negotiation, and message-level policy.

## TLS and HTTPS

TLS uses a listener separate from the HTTP listener. Configure exactly one certificate mode: manual certificates or ACME.

### Manual certificates

```toml
[tls]
listen = "127.0.0.1:8443"
redirect_http = true

[[tls.certificates]]
domains = ["app.example.test"]
cert = "certs/app.crt"
key = "certs/app.key"
```

Certificate names are exact DNS names. Wildcard matching and a default certificate for unknown SNI are not supported. The certificate file must contain the leaf certificate followed by intermediates.

### ACME TLS-ALPN-01

```toml
[tls]
listen = "0.0.0.0:8443"
public_port = 443
redirect_http = true

[tls.acme]
domains = ["app.example.test"]
email = "ops@example.test"
cache_dir = "state/acme"
production = false
```

ACME uses TLS-ALPN-01 validation and requires the externally reachable service port to be 443. Point the configured DNS names to the host and route public TCP 443 to the TLS listener. Use staging first. ACME and manual certificate modes are mutually exclusive. HTTP/3 currently requires manual certificates and cannot use ACME mode.

See [TLS and certificate management](tls.md) for certificate generation, redirects, renewal, and HTTPS upstream behavior.

## Management listener

The management API is disabled unless `[admin]` is configured. Its address must be loopback and use a port distinct from the HTTP and TLS listeners.

```toml
[admin]
listen = "127.0.0.1:9090"
token_file = "state/admin.token"
```

Create a private token file:

```bash
install -d -m 700 state
umask 077
openssl rand -hex 32 > state/admin.token
chmod 600 state/admin.token
```

The token must contain 32 to 256 URL-safe characters. On Unix, the token file must not be accessible to group or other users. Every management endpoint, including health and metrics, requires bearer authentication.

See [Management API](management.md) for endpoints, request bodies, revisions, and operational behavior.

## TCP and UDP forwarding

Layer 4 listeners are configured independently of HTTP routes. Targets are literal socket addresses; DNS names are not resolved.

### TCP

```toml
[[transport.tcp]]
name = "database-proxy"
listen = "127.0.0.1:15432"
strategy = "least_connections"
max_connections = 256
connect_timeout_ms = 5000
idle_timeout_ms = 30000
max_lifetime_seconds = 3600

[[transport.tcp.targets]]
address = "127.0.0.1:5432"
weight = 1
```

TCP supports bounded concurrent sessions, connect and ClientHello deadlines, bidirectional relay, idle/lifetime limits, and optional TLS SNI passthrough. SNI routes use exact hostnames. Optional `proxy_protocol = true` emits PROXY protocol v1 to the selected upstream; enable it only when the target expects that header.

TCP defaults: 256 connections, 5000 ms connect timeout, 30000 ms idle timeout, and 3600 seconds maximum lifetime. TCP can retry up to three distinct targets before forwarding application bytes. Active Layer 4 health probes are not implemented.

### UDP

```toml
[[transport.udp]]
name = "dns-forwarder"
listen = "127.0.0.1:15353"
strategy = "consistent_hash"
max_sessions = 128
idle_timeout_ms = 30000
max_lifetime_seconds = 3600
max_datagram_bytes = 4096
allow = ["127.0.0.0/8"]

[[transport.udp.targets]]
address = "127.0.0.1:5353"
weight = 1
```

UDP creates a connected upstream socket per client address/port and keeps a bounded session for that peer. The queue is limited to eight datagrams. Over-limit or saturated datagrams are dropped. Non-loopback UDP listeners require an explicit allowlist that is not universal. UDP failover and active health probes are not implemented.

See [Network transports](transport.md) for TCP SNI passthrough, PROXY protocol, UDP session lifecycle, and transport limitations.

## HTTP/3

HTTP/3 requires a manual TLS certificate configuration and a reachable UDP listener:

```toml
[tls]
listen = "0.0.0.0:8443"

[[tls.certificates]]
domains = ["app.example.test"]
cert = "certs/app.crt"
key = "certs/app.key"

[http3]
listen = "0.0.0.0:8443"
max_connections = 128
max_requests = 64
max_body_bytes = 1048576
request_timeout_ms = 30000
```

HTTP/3 uses the same application router as HTTPS. Request bodies are buffered up to `max_body_bytes` before dispatch. The feature is experimental: ACME, automatic Alt-Svc advertisement, QUIC certificate hot reload, upstream HTTP/3, CONNECT, and WebTransport are not implemented.

## Hot reload and restart boundaries

When the management API is enabled, configuration operations require the current `expected_revision`. Successful changes increment the revision.

| Setting or resource | Apply behavior |
| --- | --- |
| Routes, pools, endpoint weights, health checks | Hot reload |
| Route policies, cache, rate limits | Hot reload |
| Upstream timeout and reloadable traffic settings | Hot reload |
| HTTP/TLS listener addresses and TLS domain/mode configuration | Restart |
| Admin listener and token identity | Restart |
| TCP/UDP listeners and HTTP/3 listener/configuration | Restart |
| Global `max_in_flight` and `max_connections` limits | Restart |
| Manual certificate contents at existing configured paths | Dedicated certificate reload endpoint |

`PUT /v1/config` applies a complete TOML configuration in memory. `POST /v1/config/reload` rereads the configured file. `POST /v1/config/rollback` restores the previous in-memory configuration. These operations do not write configuration to disk. Persist desired changes yourself, then reload. A previous generation must finish draining before another generation can replace it.

## Related examples

- [Default static and proxy configuration](../configs/balancer.toml)
- [Traffic policy configuration](../configs/traffic.example.toml)
- [Manual TLS configuration](../configs/tls.example.toml)
- [ACME configuration](../configs/acme.example.toml)
- [Management configuration](../configs/admin.example.toml)
- [TCP/UDP configuration](../configs/transport.example.toml)
- [HTTP/3 configuration](../configs/http3.example.toml)
- [Container configuration](../configs/container.toml)
