# Security and operational hardening

This guide describes the trust boundaries and operational controls that should be reviewed before exposing Rusty Balancer beyond a trusted network.

## Trust boundaries

Rusty Balancer assumes that:

- The local configuration file and the process owner are trusted.
- Configured upstream origins are intentional and reachable services.
- Static directories contain only files intended to be public.
- The management API is accessed only by trusted local administrators.
- UDP forwarding is restricted to known clients and destinations.
- A TCP TLS-passthrough target performs its own application authentication and authorization.

The management API can replace routes, pools, endpoints, and static roots in the active process. Access to its token is therefore equivalent to privileged control over traffic routing.

## Connection and request limits

HTTP and HTTPS share the `traffic.max_connections` accepted-socket budget (default 4096), including TLS handshake slots. The management listener has a separate 32-socket limit. HTTP requests and upgraded tunnels use a separate `traffic.max_in_flight` budget (default 1024).

The runtime also applies:

- HTTP/1 header deadline, header buffer, and header-count limits.
- HTTP/2 concurrent-stream and header-list limits.
- Manual TLS handshake deadline.
- Route-specific request-body limits and buffering deadlines.
- Response-body idle timeout while polling the upstream body.
- Bounded rate-limit client tables and cache capacity.
- TCP connection, ClientHello, idle, and lifetime limits.
- UDP session, datagram, queue, idle, and lifetime limits.
- QUIC connection, stream, request, body, and timeout budgets.

These are application-level guardrails. They do not replace host firewalling, kernel protections, upstream rate controls, or network-level DDoS mitigation. Socket-write deadlines and complete downstream backpressure accounting remain future work.

## Static file roots

Static route paths are checked for decoded traversal and symlink components. Keep static roots owned and writable only by trusted deployment administrators. Filesystem checks cannot eliminate races if an untrusted process can mutate the directory tree while requests are being served.

Do not place configuration files, private keys, token files, ACME state, backups, or application secrets beneath a public static root.

## Trusted proxies and client identity

By default, the direct TCP peer is the client identity. Forwarding headers are ignored unless that peer belongs to a configured `traffic.trusted_proxies` CIDR. Configure only the exact ingress proxy networks that you operate. Never use a universal CIDR.

The runtime validates a single `X-Forwarded-For` header and walks the chain from the immediate peer toward the client, stopping at the first untrusted hop. Route ACLs and rate limiting use the resolved client address.

## Management API

The management listener is disabled unless configured and must bind to a distinct loopback address. Every endpoint, including health and metrics, requires a bearer token. On Unix, the token file must be a regular file with group/other permissions disabled. Use a high-entropy token and keep it outside static roots and source control.

Do not expose the management port directly to the internet or to untrusted local tenants. Use a controlled SSH tunnel or a separate local controller. The API has no RBAC, remote TLS management transport, or persistent configuration database.

## TLS, cache, and compression

Manual TLS certificates and ACME state must be stored in private directories with restrictive permissions. ACME TLS-ALPN-01 requires public TCP 443 to reach the TLS listener. HTTP/3 currently requires manual certificates and must be restarted when its QUIC certificate changes.

Enable public caching only for responses that are identical for all clients and explicitly cacheable by the origin. Do not cache personalized, authenticated, cookie-dependent, or sensitive responses. Cache state is local to the process.

Compression and baseline security response headers are opt-in. Avoid compressing secret-bearing responses where response-size side channels are a concern. HSTS is emitted only on HTTPS responses when security headers are enabled.

## Operational review

Before public exposure, run the complete release gate, review dependency audit output, test real TLS and upstream failure behavior, execute malformed-traffic and slow-client tests, verify filesystem ownership, and apply a restrictive host firewall. The sample Docker Compose and systemd configurations provide useful isolation defaults but must be reviewed against the actual deployment.

The repository does not publish an independent third-party security audit or formal security certification. See [Hardening and verification](hardening.md) for the implemented controls, automated checks, and known gaps.
