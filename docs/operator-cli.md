# Rusty Balancer operator CLI

The `rusty-balancer` executable has two independent roles:

- **Runtime:** `serve` bootstraps the host runtime and starts the data plane. `validate` validates the local startup configuration and runtime-state path.
- **Operator client:** status, diagnostics, route and upstream inspection, configuration lifecycle, certificate reload, cache invalidation, and metrics commands call the optional local management API.

The operator client is part of Rusty Balancer itself. It has no dependency on Server OS, a Server OS agent, a hosted control plane, or a separate account.

## Command contract

```text
rusty-balancer [GLOBAL OPTIONS] <COMMAND>

Global options:
  -c, --config <PATH>       Local configuration file
      --endpoint <URL>      Loopback management API URL override
      --token-file <PATH>   Management token file override
      --json                JSON output for structured management commands
  -h, --help
  -V, --version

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
  config apply <FILE> [--expected-revision <N>]
  config reload [--expected-revision <N>]
  config rollback [--expected-revision <N>]
  certificates list
  certificates reload [--expected-revision <N>]
  cache purge [--route <INDEX>] [--expected-revision <N>]
```

With no command, the executable continues to start the runtime, preserving the original behavior. The original `serve` and `validate` commands remain available.

## Management API contract

The operator CLI is a client of the existing versioned `/v1` management API. It does not import or mutate runtime internals.

| CLI command | HTTP method | Management API path |
| --- | --- | --- |
| `status` | GET | `/v1/status` (includes host-runtime phase) |
| `doctor` | GET | `/health/live`, `/health/ready`, `/health/host-runtime`, `/v1/status` |
| `doctor` | GET | `/health/live`, `/health/ready`, `/v1/status` |
| `routes list` | GET | `/v1/routes` |
| `upstreams list` | GET | `/v1/upstreams` |
| `upstreams health` | GET | `/v1/upstreams` |
| `metrics` | GET | `/metrics` |
| `config apply` | PUT | `/v1/config` |
| `config reload` | POST | `/v1/config/reload` |
| `config rollback` | POST | `/v1/config/rollback` |
| `certificates list` | GET | `/v1/certificates` |
| `certificates reload` | POST | `/v1/certificates/reload` |
| `cache purge` | POST | `/v1/cache/purge` |

Every request uses the existing bearer-token contract. The management API remains disabled unless `[admin]` is configured, is bound to a distinct loopback address, and does not mount on the public data listener. No new public listener or unauthenticated endpoint is introduced.

## Connection and credentials

The CLI reads the default endpoint and token file from the selected local `--config` file:

```toml
[admin]
listen = "127.0.0.1:9090"
token_file = "state/admin.token"
```

The token file must be a regular, non-symlink file containing 32 to 256 URL-safe characters. On Unix, group and other permission bits must be clear:

```bash
install -d -m 700 state
umask 077
openssl rand -hex 32 > state/admin.token
chmod 600 state/admin.token
```

Override either value without changing the configuration file:

```bash
rusty-balancer --endpoint http://127.0.0.1:9090 --token-file state/admin.token status
```

For remote administration, do not expose the management listener or send its bearer token to a remote HTTP endpoint. Create an SSH local forward and connect to the local end:

```bash
ssh -N -L 19090:127.0.0.1:9090 operator@balancer-host
rusty-balancer --endpoint http://127.0.0.1:19090 --token-file ./admin.token status
```

The CLI deliberately accepts only HTTP URLs with an explicit port and a literal loopback IP address (`127.0.0.1` or `::1`). DNS names, non-loopback IPs, credentials in URLs, URL paths, query strings, and HTTPS endpoints are rejected. This matches the current loopback-only HTTP management server and prevents accidental bearer-token disclosure to arbitrary hosts. A future remote management transport must be a separately designed and authenticated API, not a relaxation of this check.

## Common workflows

### Inspect runtime state

```bash
rusty-balancer status
rusty-balancer doctor
rusty-balancer routes list
rusty-balancer upstreams list
rusty-balancer upstreams health
rusty-balancer metrics
```

`doctor` checks API liveness, data-plane readiness, and host-runtime readiness separately. It returns a nonzero exit status if any of these checks fail. `status` displays the host-runtime phase and recovery summary alongside data-plane readiness. Upstream health output distinguishes eligible, verified, observed, and unverified endpoints; readiness is not inferred from a single successful TCP connection.

Use `--json` on structured commands for machine-readable output:

```bash
rusty-balancer --json status
rusty-balancer --json upstreams health
rusty-balancer --json routes list
```

The `metrics` command always prints the Prometheus text exposition unchanged.

### Apply and reload configuration

Validate the local startup configuration:

```bash
rusty-balancer --config ./balancer.toml config validate
```

Apply a complete configuration document to the running process:

```bash
rusty-balancer config apply ./balancer.toml
```

Apply and rollback are in-memory operations. They do not write to the runtime's startup file. The configuration is parsed and validated locally before the request is sent, and the runtime validates it again before activation. Listener addresses, TLS configuration, admin identity, transport listeners, HTTP/3 settings, and global concurrency ceilings remain restart-only.

When using an SSH tunnel, file paths inside the TOML (static directories, certificate files, keys, and ACME state) are interpreted by the **runtime host**, not the machine running the CLI. Ensure those paths already exist on the runtime host before applying a configuration. For normal on-host operations, paths are naturally shared.

Reload the original configuration file on the runtime host:

```bash
rusty-balancer config reload
```

Restore the previous in-memory configuration generation:

```bash
rusty-balancer config rollback
```

The CLI reads the current revision immediately before a mutation when `--expected-revision` is omitted. For automation or carefully staged operations, pin the revision explicitly:

```bash
rusty-balancer config reload --expected-revision 7
```

The server rejects stale revisions, restart-only changes, or overlapping generation transitions. A successful configuration mutation increments the revision. The API's optimistic revision check remains authoritative if another operator changes configuration between the CLI's read and write.

### Certificates and cache

```bash
rusty-balancer certificates list
rusty-balancer certificates reload
rusty-balancer cache purge
rusty-balancer cache purge --route 2
```

Certificate reload applies only to manually configured PEM certificates on the TCP HTTPS listener. ACME renewals are automatic; changing QUIC/HTTP/3 certificate settings still requires a restart. Cache route indices are zero-based and refer to the current configuration revision.

## Output and failure behavior

- Structured responses are human-readable by default and can be emitted as JSON with `--json`.
- Metrics remain Prometheus text.
- The CLI exits successfully only when the requested operation succeeds.
- API authentication failures, revision conflicts, invalid configuration, unavailable listeners, timeouts, and readiness failures return a nonzero exit status with a concise error.
- Bearer tokens are read from a private file and are never accepted as command-line arguments or printed in output.
- Management requests have a bounded 20-second client deadline and response bodies are capped at 8 MiB.

## Product boundary

Rusty Balancer remains independently installable and operable without Server OS. This CLI is the native local operator interface for the Rusty Balancer runtime. Server OS may integrate it through the documented management API or its own host-agent adapter, but neither product imports the other's internal crates or shares a release cycle.
