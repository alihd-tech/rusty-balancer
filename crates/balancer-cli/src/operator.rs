//! Standalone operator client for the loopback-only Rusty Balancer management API.
use anyhow::{bail, ensure, Context, Result};
use bytes::Bytes;
use clap::Subcommand;
use http::{header, Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::{
    client::legacy::{connect::HttpConnector, Client},
    rt::TokioExecutor,
};
use serde_json::{json, Value};
use std::{
    fs::File,
    io::Read,
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

type RequestBody = Full<Bytes>;
type HttpClient = Client<HttpConnector, RequestBody>;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the Rusty Balancer data plane (the default command).
    Serve,
    /// Validate the local configuration without starting listeners.
    Validate,
    /// Show runtime readiness, revision, routes, and upstream pools.
    Status,
    /// Check management API liveness and runtime readiness.
    Doctor,
    /// Inspect configured HTTP routes.
    Routes {
        #[command(subcommand)]
        command: RouteCommand,
    },
    /// Inspect upstream pools and endpoint health.
    Upstreams {
        #[command(subcommand)]
        command: UpstreamCommand,
    },
    /// Print Prometheus-format runtime metrics.
    Metrics,
    /// Validate, apply, reload, or roll back runtime configuration.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Inspect or reload TLS certificates.
    Certificates {
        #[command(subcommand)]
        command: CertificateCommand,
    },
    /// Operate the process-local response cache.
    Cache {
        #[command(subcommand)]
        command: CacheCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum RouteCommand {
    /// List configured routes.
    List,
}

#[derive(Debug, Subcommand)]
pub enum UpstreamCommand {
    /// List pools and their endpoints.
    List,
    /// Show endpoint eligibility and verification state.
    Health,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Validate the local --config file without contacting the runtime.
    Validate,
    /// Apply a complete TOML configuration to the running process (in-memory only).
    Apply {
        /// Configuration file to validate and apply.
        file: PathBuf,
        /// Refuse to apply unless the runtime is at this revision.
        #[arg(long)]
        expected_revision: Option<u64>,
    },
    /// Reload the configuration file used by the running process.
    Reload {
        /// Refuse to reload unless the runtime is at this revision.
        #[arg(long)]
        expected_revision: Option<u64>,
    },
    /// Restore the previous in-memory configuration generation.
    Rollback {
        /// Refuse to roll back unless the runtime is at this revision.
        #[arg(long)]
        expected_revision: Option<u64>,
    },
}

#[derive(Debug, Subcommand)]
pub enum CertificateCommand {
    /// Show configured TLS mode and names.
    List,
    /// Reload manually configured PEM files without restarting the process.
    Reload {
        /// Refuse to reload unless the runtime is at this revision.
        #[arg(long)]
        expected_revision: Option<u64>,
    },
}

#[derive(Debug, Subcommand)]
pub enum CacheCommand {
    /// Purge every cache, or one zero-based route cache.
    Purge {
        /// Zero-based route index from the current configuration revision.
        #[arg(long)]
        route: Option<usize>,
        /// Refuse to purge unless the runtime is at this revision.
        #[arg(long)]
        expected_revision: Option<u64>,
    },
}

struct ManagementClient {
    client: HttpClient,
    base: String,
    token: String,
}

impl ManagementClient {
    fn new(
        config: &balancer_config::Config,
        endpoint_override: Option<&str>,
        token_file_override: Option<&Path>,
    ) -> Result<Self> {
        let admin = config.admin.as_ref();
        let endpoint = match endpoint_override {
            Some(value) => value.to_owned(),
            None => {
                let admin = admin.context(
                    "management is not configured; add [admin] to the config or pass --endpoint and --token-file",
                )?;
                format!("http://{}", admin.listen)
            }
        };
        let base = validate_endpoint(&endpoint)?;
        let token_path = token_file_override
            .map(Path::to_path_buf)
            .or_else(|| admin.map(|value| value.token_file.clone()))
            .context(
                "no management token file; configure [admin].token_file or pass --token-file",
            )?;
        let token = read_token(&token_path)?;

        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(Duration::from_secs(3)));
        let client = Client::builder(TokioExecutor::new()).build(connector);

        Ok(Self {
            client,
            base,
            token,
        })
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        payload: Option<Value>,
    ) -> Result<(StatusCode, Vec<u8>)> {
        let uri: Uri = format!("{}{}", self.base, path)
            .parse()
            .context("build management API request URI")?;
        let body = match payload {
            Some(value) => Bytes::from(serde_json::to_vec(&value)?),
            None => Bytes::new(),
        };
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token));
        if !body.is_empty() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        let request = builder.body(Full::new(body))?;

        tokio::time::timeout(REQUEST_TIMEOUT, async {
            let response = self
                .client
                .request(request)
                .await
                .context("connect to Rusty Balancer management API")?;
            let status = response.status();
            let mut incoming: hyper::body::Incoming = response.into_body();
            let mut bytes = Vec::new();
            while let Some(frame) = incoming.frame().await {
                let frame = frame.context("read management API response")?;
                if let Ok(chunk) = frame.into_data() {
                    ensure!(
                        bytes.len().saturating_add(chunk.len()) <= MAX_RESPONSE_BYTES,
                        "management API response exceeded 8 MiB"
                    );
                    bytes.extend_from_slice(&chunk);
                }
            }
            Ok::<_, anyhow::Error>((status, bytes))
        })
        .await
        .context("management API request exceeded the 20-second client deadline")?
    }

    async fn json_with_status(
        &self,
        method: Method,
        path: &str,
        payload: Option<Value>,
    ) -> Result<(StatusCode, Value)> {
        let (status, body) = self.send(method, path, payload).await?;
        let value = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).context("management API returned invalid JSON")?
        };
        Ok((status, value))
    }

    async fn json(&self, method: Method, path: &str, payload: Option<Value>) -> Result<Value> {
        let (status, value) = self.json_with_status(method, path, payload).await?;
        if !status.is_success() {
            let message = value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("request rejected");
            bail!("management API returned HTTP {status}: {message}");
        }
        Ok(value)
    }

    async fn text(&self, path: &str) -> Result<String> {
        let (status, body) = self.send(Method::GET, path, None).await?;
        if !status.is_success() {
            let message = String::from_utf8_lossy(&body);
            bail!("management API returned HTTP {status}: {message}");
        }
        String::from_utf8(body).context("management API metrics response was not UTF-8")
    }

    async fn revision(&self, requested: Option<u64>) -> Result<u64> {
        if let Some(revision) = requested {
            return Ok(revision);
        }
        self.json(Method::GET, "/v1/status", None)
            .await?
            .get("revision")
            .and_then(Value::as_u64)
            .context("management API status response did not contain a revision")
    }
}

fn validate_endpoint(value: &str) -> Result<String> {
    let uri: Uri = value
        .parse()
        .context("invalid --endpoint; expected http://127.0.0.1:PORT")?;
    ensure!(
        uri.scheme_str() == Some("http"),
        "management endpoint must use HTTP on loopback; use an SSH tunnel for remote access"
    );
    let authority = uri
        .authority()
        .context("management endpoint must include a host and port")?;
    ensure!(
        !authority.as_str().contains('@'),
        "management endpoint must not contain user information"
    );
    ensure!(
        uri.port_u16().is_some_and(|port| port != 0),
        "management endpoint must include a nonzero explicit port"
    );
    let host = uri
        .host()
        .context("management endpoint must use a literal loopback IP address")?;
    let host = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    let ip: IpAddr = host
        .parse()
        .context("management endpoint must use a literal loopback IP address, not a DNS name")?;
    ensure!(
        ip.is_loopback(),
        "management endpoint must be loopback-only; use an SSH tunnel for remote access"
    );
    if let Some(path) = uri.path_and_query() {
        ensure!(
            path.path().is_empty() || path.path() == "/",
            "management endpoint must not include an API path"
        );
        ensure!(
            path.query().is_none(),
            "management endpoint must not include a query string"
        );
    }
    Ok(format!("http://{}", authority))
}

fn read_config(path: &Path) -> Result<String> {
    let file =
        File::open(path).with_context(|| format!("open configuration {}", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "configuration must be a regular file"
    );
    let mut content = String::new();
    file.take(balancer_config::MAX_CONFIG_BYTES as u64 + 1)
        .read_to_string(&mut content)
        .context("read configuration file")?;
    ensure!(
        content.len() <= balancer_config::MAX_CONFIG_BYTES,
        "configuration exceeds 1 MiB"
    );
    Ok(content)
}

fn read_token(path: &Path) -> Result<String> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect management token file {}", path.display()))?;
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "management token must be a regular, non-symlink file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "management token file must be private (chmod 600)"
        );
    }
    let file = File::open(path)
        .with_context(|| format!("open management token file {}", path.display()))?;
    let mut raw = String::new();
    file.take(259)
        .read_to_string(&mut raw)
        .context("read management token file")?;
    ensure!(raw.len() <= 258, "management token file is too large");
    let token = raw.trim_end_matches(['\r', '\n']);
    ensure!(
        (32..=256).contains(&token.len())
            && token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
        "management token must contain 32..=256 URL-safe characters"
    );
    Ok(token.to_owned())
}

pub async fn execute(
    command: Command,
    config: &balancer_config::Config,
    config_path: &Path,
    endpoint: Option<&str>,
    token_file: Option<&Path>,
    json_output: bool,
) -> Result<()> {
    match command {
        Command::Validate => {
            println!("configuration is valid: {}", config_path.display());
            Ok(())
        }
        Command::Serve => bail!("serve command must be dispatched by the runtime entry point"),
        command => {
            let client = ManagementClient::new(config, endpoint, token_file)?;
            match command {
                Command::Status => {
                    let value = client.json(Method::GET, "/v1/status", None).await?;
                    print_status(&value, json_output)
                }
                Command::Doctor => doctor(&client, json_output).await,
                Command::Routes {
                    command: RouteCommand::List,
                } => {
                    let value = client.json(Method::GET, "/v1/routes", None).await?;
                    print_routes(&value, json_output)
                }
                Command::Upstreams {
                    command: UpstreamCommand::List,
                } => {
                    let value = client.json(Method::GET, "/v1/upstreams", None).await?;
                    print_upstreams(&value, json_output, false)
                }
                Command::Upstreams {
                    command: UpstreamCommand::Health,
                } => {
                    let value = client.json(Method::GET, "/v1/upstreams", None).await?;
                    print_upstreams(&value, json_output, true)
                }
                Command::Metrics => {
                    print!("{}", client.text("/metrics").await?);
                    Ok(())
                }
                Command::Config {
                    command: ConfigCommand::Validate,
                } => {
                    println!("configuration is valid: {}", config_path.display());
                    Ok(())
                }
                Command::Config {
                    command:
                        ConfigCommand::Apply {
                            file,
                            expected_revision,
                        },
                } => {
                    let toml = read_config(&file)?;
                    balancer_config::Config::parse(&toml)
                        .with_context(|| format!("validate configuration {}", file.display()))?;
                    let revision = client.revision(expected_revision).await?;
                    let value = client
                        .json(
                            Method::PUT,
                            "/v1/config",
                            Some(json!({
                                "expected_revision": revision,
                                "toml": toml
                            })),
                        )
                        .await?;
                    print_mutation("configuration applied in memory", &value, json_output)
                }
                Command::Config {
                    command: ConfigCommand::Reload { expected_revision },
                } => {
                    let revision = client.revision(expected_revision).await?;
                    let value = client
                        .json(
                            Method::POST,
                            "/v1/config/reload",
                            Some(json!({ "expected_revision": revision })),
                        )
                        .await?;
                    print_mutation("configuration reloaded", &value, json_output)
                }
                Command::Config {
                    command: ConfigCommand::Rollback { expected_revision },
                } => {
                    let revision = client.revision(expected_revision).await?;
                    let value = client
                        .json(
                            Method::POST,
                            "/v1/config/rollback",
                            Some(json!({ "expected_revision": revision })),
                        )
                        .await?;
                    print_mutation("previous configuration restored", &value, json_output)
                }
                Command::Certificates {
                    command: CertificateCommand::List,
                } => {
                    let value = client.json(Method::GET, "/v1/certificates", None).await?;
                    print_certificates(&value, json_output)
                }
                Command::Certificates {
                    command: CertificateCommand::Reload { expected_revision },
                } => {
                    let revision = client.revision(expected_revision).await?;
                    let value = client
                        .json(
                            Method::POST,
                            "/v1/certificates/reload",
                            Some(json!({ "expected_revision": revision })),
                        )
                        .await?;
                    print_mutation("manual certificates reloaded", &value, json_output)
                }
                Command::Cache {
                    command:
                        CacheCommand::Purge {
                            route,
                            expected_revision,
                        },
                } => {
                    let revision = client.revision(expected_revision).await?;
                    let value = client
                        .json(
                            Method::POST,
                            "/v1/cache/purge",
                            Some(json!({
                                "expected_revision": revision,
                                "route": route
                            })),
                        )
                        .await?;
                    print_mutation("cache purged", &value, json_output)
                }
                Command::Serve | Command::Validate => {
                    bail!("runtime command was not dispatched correctly")
                }
            }
        }
    }
}

async fn doctor(client: &ManagementClient, json_output: bool) -> Result<()> {
    let (live_status, live) = client
        .json_with_status(Method::GET, "/health/live", None)
        .await?;
    let (ready_status, ready) = client
        .json_with_status(Method::GET, "/health/ready", None)
        .await?;
    let (host_status, host_runtime) = client
        .json_with_status(Method::GET, "/health/host-runtime", None)
        .await?;
    let snapshot = client.json(Method::GET, "/v1/status", None).await?;
    let live_ok = live_status.is_success() && live.get("live") == Some(&Value::Bool(true));
    let ready_ok = ready_status.is_success() && ready.get("ready") == Some(&Value::Bool(true));
    let host_runtime_phase = host_runtime.get("phase").and_then(Value::as_str);
    let host_runtime_ok = host_status.is_success() && host_runtime_phase == Some("ready");
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "live": live_ok,
                "data_plane_ready": ready_ok,
                "host_runtime_ready": host_runtime_ok,
                "host_runtime_phase": host_runtime_phase,
                "revision": snapshot.get("revision"),
                "in_flight": snapshot.get("in_flight")
            }))?
        );
    } else {
        println!(
            "Management API: {}",
            if live_ok { "live" } else { "unavailable" }
        );
        println!(
            "Data-plane readiness: {}",
            if ready_ok { "ready" } else { "not ready" }
        );
        println!(
            "Host-runtime readiness: {}",
            host_runtime_phase.unwrap_or("unknown")
        );
        if let Some(revision) = snapshot.get("revision") {
            println!("Configuration revision: {revision}");
        }
        if let Some(in_flight) = snapshot.get("in_flight") {
            println!("In-flight requests: {in_flight}");
        }
    }
    ensure!(live_ok, "management API liveness check failed");
    ensure!(
        ready_ok,
        "data plane is live but not ready; inspect upstream health and routes"
    );
    ensure!(
        host_runtime_ok,
        "host runtime is not ready; inspect /v1/host-runtime and runtime recovery outcomes"
    );
    Ok(())
}

fn print_status(value: &Value, json_output: bool) -> Result<()> {
    if json_output {
        print_json(value)
    } else {
        println!(
            "Data plane: {}",
            if value.get("ready") == Some(&Value::Bool(true)) {
                "ready"
            } else {
                "not ready"
            }
        );
        println!("Configuration revision: {}", value["revision"]);
        println!("In-flight requests: {}", value["in_flight"]);
        println!("Pools: {}", value["pools"].as_array().map_or(0, Vec::len));
        println!("Routes: {}", value["routes"].as_array().map_or(0, Vec::len));

        let host_runtime = &value["host_runtime"];
        println!(
            "Host runtime: {}",
            host_runtime["phase"].as_str().unwrap_or("disabled")
        );
        if let Some(platform) = host_runtime["host"]["platform"].as_str() {
            println!(
                "Host: {} ({})",
                platform,
                host_runtime["host"]["kernel_release"]
                    .as_str()
                    .unwrap_or("unknown")
            );
        }
        if let Some(recovery) = host_runtime["recovery"].as_object() {
            println!(
                "Recovery: applied={} unchanged={} failed={}",
                recovery.get("applied").and_then(Value::as_u64).unwrap_or(0),
                recovery
                    .get("unchanged")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                recovery.get("failed").and_then(Value::as_u64).unwrap_or(0)
            );
        }
        if let Some(error) = host_runtime["error"].as_str() {
            println!("Host runtime error: {error}");
        }
        Ok(())
    }
}

fn print_routes(value: &Value, json_output: bool) -> Result<()> {
    if json_output {
        return print_json(value);
    }
    println!("Routes (revision {})", value["revision"]);
    for route in value["routes"].as_array().into_iter().flatten() {
        let destination = route["pool"]
            .as_str()
            .map(|pool| format!("pool:{pool}"))
            .unwrap_or_else(|| "static".to_owned());
        println!(
            "[{}] host={} path={} destination={} cache={}",
            route["index"],
            route["host"].as_str().unwrap_or("*"),
            route["path_prefix"].as_str().unwrap_or("/"),
            destination,
            if route["cache"].is_null() {
                "off"
            } else {
                "on"
            }
        );
    }
    Ok(())
}

fn print_upstreams(value: &Value, json_output: bool, health_only: bool) -> Result<()> {
    if json_output {
        return print_json(value);
    }
    println!(
        "{} (revision {})",
        if health_only {
            "Upstream health"
        } else {
            "Upstream pools"
        },
        value["revision"]
    );
    for pool in value["pools"].as_array().into_iter().flatten() {
        println!("Pool: {}", pool["name"].as_str().unwrap_or("<unnamed>"));
        for endpoint in pool["endpoints"].as_array().into_iter().flatten() {
            let state = if endpoint["eligible"] == Value::Bool(false) {
                "unhealthy"
            } else if endpoint["verified"] == Value::Bool(true) {
                "healthy"
            } else if endpoint["observed"] == Value::Bool(true) {
                "observed"
            } else {
                "unverified"
            };
            println!(
                "  {} state={} eligible={} verified={} weight={} active={}",
                endpoint["origin"].as_str().unwrap_or("<unknown>"),
                state,
                endpoint["eligible"],
                endpoint["verified"],
                endpoint["weight"],
                endpoint["active"]
            );
        }
    }
    Ok(())
}

fn print_certificates(value: &Value, json_output: bool) -> Result<()> {
    if json_output {
        return print_json(value);
    }
    println!("TLS configuration (revision {})", value["revision"]);
    if value["tls"].is_null() {
        println!("TLS: disabled");
        return Ok(());
    }
    println!(
        "Mode: {}",
        value["tls"]["mode"].as_str().unwrap_or("unknown")
    );
    println!(
        "Manual reload available: {}",
        value["tls"]["manual_reload_available"]
    );
    for domain in value["tls"]["configured_domains"]
        .as_array()
        .into_iter()
        .flatten()
    {
        println!("  {}", domain.as_str().unwrap_or("<unknown>"));
    }
    Ok(())
}

fn print_mutation(message: &str, value: &Value, json_output: bool) -> Result<()> {
    if json_output {
        print_json(value)
    } else {
        println!("{message}");
        if let Some(revision) = value.get("revision") {
            println!("Configuration revision: {revision}");
        }
        if let Some(removed) = value.get("removed") {
            println!("Entries removed: {removed}");
        }
        Ok(())
    }
}

fn print_json(value: &Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_accepts_ipv4_and_ipv6_loopback() {
        assert_eq!(
            validate_endpoint("http://127.0.0.1:9090").unwrap(),
            "http://127.0.0.1:9090"
        );
        assert_eq!(
            validate_endpoint("http://[::1]:9090/").unwrap(),
            "http://[::1]:9090"
        );
    }

    #[test]
    fn endpoint_rejects_non_loopback_and_non_literal_hosts() {
        for endpoint in [
            "http://0.0.0.0:9090",
            "http://192.0.2.10:9090",
            "http://localhost:9090",
            "https://127.0.0.1:9090",
            "http://user@127.0.0.1:9090",
            "http://127.0.0.1:9090/v1/status",
            "http://127.0.0.1:9090?token=secret",
            "http://127.0.0.1",
        ] {
            assert!(validate_endpoint(endpoint).is_err(), "accepted {endpoint}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn token_reader_requires_private_regular_file() {
        use std::{
            fs,
            os::unix::fs::PermissionsExt,
            sync::atomic::{AtomicU64, Ordering},
        };
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "rusty-balancer-token-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&path, "0123456789abcdef0123456789abcdef\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_token(&path).unwrap(),
            "0123456789abcdef0123456789abcdef"
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_token(&path).is_err());
        fs::remove_file(path).unwrap();
    }
}
