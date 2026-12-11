mod operator;
mod runtime;

use anyhow::{Context, Result};
use balancer_config::Config;
use clap::Parser;
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::Semaphore;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "rusty-balancer", version, about)]
struct Cli {
    #[arg(short, long, default_value = "configs/balancer.toml", global = true)]
    config: PathBuf,
    /// Loopback management API URL. Use SSH port forwarding for remote hosts.
    #[arg(long, global = true, value_name = "URL")]
    endpoint: Option<String>,
    /// Override the token file configured in [admin].
    #[arg(long, global = true, value_name = "PATH")]
    token_file: Option<PathBuf>,
    /// Emit structured JSON for management commands.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Option<operator::Command>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;

    match cli.command.unwrap_or(operator::Command::Serve) {
        operator::Command::Serve => {
            if let Some(tls) = &config.tls {
                balancer_tls::validate(tls)?;
            }
            let token = config
                .admin
                .as_ref()
                .map(|admin| balancer_api::Token::load(&admin.token_file))
                .transpose()?;
            serve(config, cli.config, token).await
        }
        operator::Command::Validate => {
            if let Some(tls) = &config.tls {
                balancer_tls::validate(tls)?;
            }
            config
                .admin
                .as_ref()
                .map(|admin| balancer_api::Token::load(&admin.token_file))
                .transpose()?;
            rusty_runtime::FileStateStore::new(config.runtime.state_file.clone())?;
            println!("configuration is valid");
            Ok(())
        }
        command => {
            operator::execute(
                command,
                &config,
                &cli.config,
                cli.endpoint.as_deref(),
                cli.token_file.as_deref(),
                cli.json,
            )
            .await
        }
    }
}

async fn serve(
    config: Config,
    config_path: PathBuf,
    token: Option<balancer_api::Token>,
) -> Result<()> {
    let state_file = config.runtime.state_file.clone();
    let runtime = rusty_runtime::RuntimeLifecycle::bootstrap(
        rusty_host_linux::LinuxHost::default(),
        runtime::registry(),
        rusty_runtime::ReadOnlyAuthorizer,
        rusty_runtime::FileStateStore::new(state_file.clone())?,
    )
    .await
    .context("bootstrap host runtime before listener activation")?;
    let runtime_status = runtime.status();
    let runtime_snapshot = runtime_status.snapshot();
    tracing::info!(
        phase = ?runtime_snapshot.phase,
        host_platform = runtime_snapshot.host.as_ref().map(|host| host.platform.as_str()).unwrap_or("unknown"),
        kernel_release = runtime_snapshot.host.as_ref().map(|host| host.kernel_release.as_str()).unwrap_or("unknown"),
        state_file = %state_file.display(),
        "host runtime bootstrap completed"
    );
    if runtime_snapshot.phase == rusty_runtime::RuntimePhase::Degraded {
        tracing::warn!(
            failed_resources = runtime_snapshot.recovery.as_ref().map_or(0, |summary| summary.failed),
            "host runtime recovery is degraded; the networking data plane remains independently available"
        );
    }

    let address = config.listen;
    let public_connections = Arc::new(Semaphore::new(config.traffic.max_connections));
    let tls = config.tls.clone();
    let listener = std::net::TcpListener::bind(address).context("bind HTTP listener")?;
    listener.set_nonblocking(true)?;
    let manual = tls
        .as_ref()
        .map(balancer_tls::manual_handle)
        .transpose()?
        .flatten();
    let admin = config.admin.clone();
    let transport = balancer_transport::Bound::bind(config.transport.clone()).await?;
    let h3 = config
        .http3
        .as_ref()
        .map(|h| balancer_http3::Bound::bind(h.clone(), tls.as_ref().expect("validated TLS")))
        .transpose()?;
    let stop = tokio_util::sync::CancellationToken::new();
    let transport_stop = stop.clone();
    let h3_stop = stop.clone();
    let control = balancer_http::control::Control::new(config);
    let data_router = control.router();
    let admin_listener = admin
        .as_ref()
        .map(|a| -> Result<std::net::TcpListener> {
            let listener =
                std::net::TcpListener::bind(a.listen).context("bind management listener")?;
            listener.set_nonblocking(true)?;
            Ok(listener)
        })
        .transpose()?;
    let management_app = token.map(|token| {
        balancer_api::router_with_runtime(
            control,
            token,
            config_path,
            manual.clone(),
            Some(runtime_status.clone()),
        )
    });
    let http_handle = axum_server::Handle::new();
    let https_handle = axum_server::Handle::new();
    let admin_handle = axum_server::Handle::new();
    let admin_shutdown = admin_handle.clone();
    let http_shutdown = http_handle.clone();
    let https_shutdown = https_handle.clone();
    let shutdown_status = runtime_status.clone();
    let signal = tokio::spawn(async move {
        shutdown().await;
        shutdown_status.mark_stopping();
        tracing::info!(
            phase = ?shutdown_status.snapshot().phase,
            "host runtime entering graceful shutdown"
        );
        stop.cancel();
        http_shutdown.graceful_shutdown(Some(Duration::from_secs(30)));
        https_shutdown.graceful_shutdown(Some(Duration::from_secs(30)));
        admin_shutdown.graceful_shutdown(Some(Duration::from_secs(30)));
    });
    let app = if let Some(cfg) = &tls {
        if cfg.redirect_http {
            balancer_http::redirect_router(cfg)
        } else {
            data_router.clone()
        }
    } else {
        data_router.clone()
    };
    tracing::info!(address = %listener.local_addr()?, "HTTP listener bound");
    let http_slots = Arc::clone(&public_connections);
    let http = async {
        let mut server = axum_server::from_tcp(listener)?
            .acceptor(balancer_tls::LimitedAcceptor::new(
                axum_server::accept::DefaultAcceptor,
                http_slots,
            ))
            .handle(http_handle);
        balancer_tls::harden_http(&mut server);
        server
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .context("HTTP server")
    };
    let h3_tls = tls.clone();
    let https_slots = public_connections;
    let h3_router = data_router.clone();
    let https = async {
        if let Some(cfg) = tls {
            let router = balancer_http::https_router(data_router.clone(), &cfg);
            balancer_tls::serve(cfg, router, https_handle, manual, https_slots).await?;
        }
        Ok::<(), anyhow::Error>(())
    };
    let management = async {
        if let (Some(listener), Some(app)) = (admin_listener, management_app) {
            tracing::info!(address = %listener.local_addr()?, "management listener bound");
            let mut server = axum_server::from_tcp(listener)?
                .acceptor(balancer_tls::LimitedAcceptor::new(
                    axum_server::accept::DefaultAcceptor,
                    Arc::new(Semaphore::new(32)),
                ))
                .handle(admin_handle)
                .http1_only();
            balancer_tls::harden_http(&mut server);
            server
                .serve(app.into_make_service())
                .await
                .context("management server")?;
        }
        Ok::<(), anyhow::Error>(())
    };
    let http3 = async {
        if let (Some(h3), Some(cfg)) = (h3, h3_tls) {
            h3.serve(balancer_http::https_router(h3_router, &cfg), h3_stop)
                .await?;
        }
        Ok::<(), anyhow::Error>(())
    };
    let result = tokio::try_join!(
        http,
        https,
        management,
        transport.serve(transport_stop),
        http3
    );
    signal.abort();
    if let Err(error) = result {
        runtime_status.mark_failed(error.to_string());
        return Err(error);
    }
    runtime_status.mark_stopped();
    tracing::info!(
        phase = ?runtime_status.snapshot().phase,
        "host runtime shutdown completed"
    );
    Ok(())
}

async fn shutdown() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {},
                    _ = sigterm.recv() => {},
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    tracing::info!("shutdown signal received; draining connections");
}
