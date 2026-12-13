# Architecture

Rusty Balancer is a single-process networking service with a shared HTTP application router and independent Layer 4 forwarding services. The CLI owns process startup and listener lifecycle. Configuration is parsed and validated before any listener is bound.

The architecture separates configuration, protocol ingress, request routing, upstream selection, transport, policy, management, and observability into focused crates.

## System view

```mermaid
flowchart TB
    subgraph Ingress["Protocol ingress"]
        HTTP["HTTP listener<br/>HTTP/1.1 · cleartext h2"]
        HTTPS["TLS listener<br/>HTTP/1.1 · h2"]
        H3["QUIC listener<br/>HTTP/3"]
        TCP["TCP listener"]
        UDP["UDP listener"]
    end

    subgraph L7["Layer 7 application data plane"]
        ROUTER["balancer-http<br/>request dispatch"]
        MATCH["host + path route selection"]
        POLICY["balancer-middleware<br/>access · limits · rate · cache"]
        SELECT["balancer-lb<br/>pool selection and health"]
        PROXY["balancer-proxy<br/>HTTP/1.1 upstream client"]
        STATIC["static file service"]
    end

    subgraph L4["Layer 4 data plane"]
        TRANSPORT["balancer-transport<br/>TCP relay · SNI passthrough · UDP sessions"]
    end

    subgraph Control["Optional local control plane"]
        ADMIN["balancer-api<br/>bearer-authenticated API"]
        STATE["balancer-http/control<br/>revisioned config generations"]
        METRICS["balancer-observability<br/>Prometheus metrics"]
    end

    HTTP --> ROUTER
    HTTPS --> ROUTER
    H3 --> ROUTER
    ROUTER --> MATCH
    MATCH --> POLICY
    POLICY --> STATIC
    POLICY --> SELECT
    SELECT --> PROXY
    PROXY --> ORIGIN["HTTP / HTTPS origins"]

    TCP --> TRANSPORT
    UDP --> TRANSPORT
    TRANSPORT --> SOCKETS["Configured TCP / UDP targets"]

    ADMIN --> STATE
    STATE --> ROUTER
    STATE --> METRICS
```

HTTP, HTTPS, and HTTP/3 share the application routing and policy path. HTTP/3 is an ingress adapter: it converts QUIC requests into requests for the existing HTTPS router. TCP and UDP do not pass through HTTP route or middleware handling.

## Startup and configuration lifecycle

1. balancer-cli parses the command-line arguments and selects the TOML file.
2. balancer-config deserializes the file with unknown-field rejection and validates route, pool, listener, certificate, resource constraints, and runtime.state_file.
3. TLS material and the management token are validated when those features are configured.
4. Before binding listeners, the CLI composes RuntimeLifecycle, LinuxHost, FileStateStore, an empty ResourceHandlerRegistry, and ReadOnlyAuthorizer. It inspects host identity and runs persisted-state recovery.
5. A fatal host-inspection or state-store error aborts startup. Resource-level recovery failures produce a visible degraded host-runtime phase without conflating it with data-plane readiness.
6. The process binds the HTTP listener and any configured TLS, management, TCP, UDP, and HTTP/3 listeners. The HTTP runtime builds route state, upstream pools, health-check workers, rate limiters, caches, and the shared request-admission semaphore.
7. SIGINT or SIGTERM transitions host-runtime status to stopping, cancels transport and QUIC work, and requests a 30-second drain from HTTP, HTTPS, and management listeners. Successful completion marks the lifecycle stopped; fatal server errors mark it failed.

The host-runtime state file defaults to state/runtime.json, relative to the process working directory. It is a restart-only setting. Data-plane readiness and host-runtime readiness are reported independently through the authenticated management API.

## HTTP request path

```mermaid
sequenceDiagram
    participant Client
    participant Listener as HTTP / HTTPS / HTTP3 ingress
    participant Router as balancer-http
    participant Policy as Middleware
    participant Pool as balancer-lb
    participant Proxy as balancer-proxy
    participant Origin as Upstream origin

    Client->>Listener: Request
    Listener->>Router: Request + socket peer
    Router->>Router: Validate authority and derive client IP
    Router->>Router: Match exact host and longest path prefix
    Router->>Policy: Apply route and global policy
    alt Static route
        Policy-->>Client: Static response
    else Proxy route
        Policy->>Pool: Acquire eligible endpoint
        Pool-->>Policy: Endpoint lease
        Policy->>Proxy: Forward request
        Proxy->>Origin: HTTP/1.1 request
        Origin-->>Proxy: Response headers and body
        Proxy-->>Client: Streamed response
    end
```

### Route selection

A route consists of an optional exact hostname, a path prefix, and exactly one destination: a pool or a static directory.

- Host-specific routes take precedence over host-agnostic routes.
- Within the selected host class, the longest matching path prefix wins.
- Path prefixes use segment-boundary matching: `/api` matches `/api/items`, not `/apix`.
- Hostnames are normalized to lowercase. Wildcard hostnames are not supported.
- Proxy routes preserve the original path and query string.
- Static mounts strip the matched prefix before resolving the file beneath the configured root.

### Client identity and forwarding headers

The socket peer is the default client identity. Forwarding headers are ignored when the peer is not in `traffic.trusted_proxies`. For a trusted peer, the runtime validates a single `X-Forwarded-For` chain and walks it from right to left until the first untrusted hop. The proxy constructs outbound forwarding identity from this resolved client address; arbitrary incoming identity headers are not passed through as trusted facts.

### Upstream selection and health

The load-balancing crate maintains endpoint eligibility, health observations, and active request leases.

| Algorithm | Selection behavior |
| --- | --- |
| Round robin | Rotates across eligible endpoints |
| Weighted round robin | Distributes selections in proportion to endpoint weights |
| Least connections | Compares active requests relative to endpoint weight |
| Consistent hash | Uses a weighted virtual-node ring keyed by the effective client IP |

An active health worker is created for each endpoint when its pool defines a health policy. A pool without active checks starts with endpoints eligible for selection but not verified for readiness. Readiness becomes true after successful upstream reachability is observed.

Passive failure observation records unsuccessful requests and upstream 502/503/504 responses. Three consecutive failures eject an endpoint for 15 seconds. The cooldown makes it eligible for later selection again. This is selection failover, not request replay: once a request has been sent upstream, Rusty Balancer does not automatically retry it on another endpoint.

The endpoint lease is held while the HTTP response body is active and released when the body completes or is dropped. Least-connections selection therefore reflects active request lifetimes rather than only time to response headers.

## Protocol boundaries

### HTTP and HTTPS

The HTTP listener accepts HTTP/1.1 and cleartext HTTP/2 prior knowledge. HTTPS uses Rustls with TLS 1.2/1.3, SNI-based manual certificate selection or ACME TLS-ALPN-01, and ALPN for HTTP/1.1 or HTTP/2.

The upstream client uses HTTP/1.1 over HTTP or verified HTTPS with Mozilla WebPKI roots. HTTP/2 upstream connections, custom CA configuration, and mutual TLS are not implemented.

Request and response bodies are streamed through Hyper. The upstream timeout bounds acquisition of response headers; the response-body idle deadline applies while polling the body. These do not impose a socket-write deadline. HTTP/1.1 WebSocket upgrades are opt-in per route and hold the upstream lease and global in-flight permit for the tunnel lifetime.

### HTTP/3

The HTTP/3 crate uses Quinn and h3 with TLS 1.3 and ALPN `h3`. It validates the QUIC connection address, bounds connections, requests, body size, and request duration, then dispatches through the shared HTTPS router.

HTTP/3 currently requires manual certificates. ACME integration, automatic Alt-Svc advertisement, QUIC certificate hot reload, upstream HTTP/3, CONNECT, and WebTransport are not implemented. HTTP/3 request bodies are buffered to the configured cap before application dispatch; response bodies are streamed.

### TCP and UDP

The Layer 4 transport crate owns independent listeners and target pools.

TCP supports bounded concurrent sessions, connect and ClientHello deadlines, bidirectional relay, idle and lifetime limits, exact SNI-based TLS passthrough, and optional outbound PROXY protocol v1. SNI inspection reads a bounded ClientHello and forwards the original bytes without terminating TLS. TCP may try up to three distinct targets before application bytes are forwarded.

UDP creates a connected upstream socket per client address/port and maintains a bounded session with an eight-datagram queue, datagram-size limit, idle timeout, and maximum lifetime. Non-loopback UDP listeners require an explicit non-universal allowlist.

TCP and UDP targets are literal socket addresses, not DNS names. Active Layer 4 health checks and UDP failover are not implemented. TCP/UDP services are configured at startup and require restart to change.

## Control plane and configuration generations

The management API is optional, separate from the data listener, loopback-only, and bearer-token authenticated. Every management endpoint, including health and metrics, requires the token.

The control plane stores the active configuration as an immutable generation. Each incoming request snapshots one generation; requests already in progress finish against that generation while new requests use the replacement.

```mermaid
flowchart LR
    Operator["Local operator"] --> Auth["Loopback API<br/>bearer token"]
    Auth --> Revision["Check expected_revision"]
    Revision --> Validate["Parse and validate full TOML"]
    Validate --> Swap["Build new runtime generation"]
    Swap --> Active["Atomic generation swap"]
    Active --> Drain["Previous generation drains"]
    Active --> Requests["New requests use new generation"]
```

The API supports:

- Read-only status, readiness, route and upstream inventory.
- Prometheus-format metrics.
- Full in-memory configuration apply and reload from the configured file.
- One-generation rollback.
- Cache purge by route or across all routes.
- Manual certificate reload at the already configured certificate paths.

A successful mutation increments the revision. Mutations with stale revisions are rejected. A new generation cannot replace the current generation while the previous generation is still draining.

The API does not persist configuration. `PUT /v1/config` and rollback change process memory only; `POST /v1/config/reload` rereads the configured file. Save desired TOML separately before reloading.

Routes, pools, endpoints, health checks, and reloadable policies can be changed without restart. Listener addresses, TLS identity/mode, admin identity, TCP/UDP and HTTP/3 configuration, and global connection/request admission ceilings require restart. Manual certificate contents at existing paths have a dedicated reload operation.

## Resource controls and observability

Resource budgets are enforced at multiple boundaries:

- A shared accepted-socket budget for HTTP and HTTPS, including TLS handshakes.
- A separate global in-flight HTTP request and upgraded-tunnel budget.
- Per-route request-body, rate-limit client-table, and cache budgets.
- Independent management request and socket limits.
- TCP connection, UDP session, datagram, QUIC connection/request/body, and request-time budgets.

These controls bound application resource use but do not replace host firewalling or network-level denial-of-service protection.

The management metrics include request/response counters, cancellations, response-header latency, uptime, in-flight requests, readiness, configuration revision, upstream eligibility and active leases, and cache state. They do not yet provide comprehensive TCP/UDP counters, byte accounting, final streaming-failure metrics, or socket-write deadline telemetry.

## Crate responsibilities

| Crate | Architectural responsibility |
| --- | --- |
| `balancer-cli` | Process entry point, runtime bootstrap composition, listener startup, cancellation, and shutdown coordination |
| `rusty-runtime` | Host-independent desired state, versioned persistence, reconciliation, recovery, and lifecycle reporting |
| `rusty-host-linux` | Linux identity, capability discovery, target revalidation, bounded command execution, systemd service lifecycle, and systemd-managed process provider |
| `balancer-config` | TOML model, defaults, and validation |
| `balancer-http` | HTTP dispatch, route selection, middleware composition, and immutable runtime generations |
| `balancer-proxy` | HTTP/1.1 upstream client, health probes, and WebSocket relay |
| `balancer-lb` | Endpoint pools, selection algorithms, health state, and request leases |
| `balancer-middleware` | Client identity, access policy, request limits, rate limiting, cache, and security headers |
| `balancer-tls` | Rustls, certificate handling, ACME, and inbound TLS hardening |
| `balancer-api` | Authenticated loopback management endpoints |
| `balancer-observability` | Process and request metrics |
| `balancer-transport` | TCP and UDP forwarding |
| `balancer-http3` | QUIC/HTTP/3 ingress adapter |

For field-level configuration and complete TOML examples, see the [configuration reference](configuration.md). Operational behavior is documented in [management](management.md), [traffic policies](traffic.md), [TLS](tls.md), [network transports](transport.md), and [security](security.md).
