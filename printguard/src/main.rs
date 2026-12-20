#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Parser;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use printguard::api::{build_admin_router, build_public_router};
use printguard::config::AppConfig;
use printguard::ingress::mdns::start_mdns_if_enabled;
use printguard::ingress::raw_tcp::spawn_raw_tcp_listener;
use printguard::state::AppState;

#[derive(Debug, Parser)]
#[command(
    name = "printguard",
    version,
    about = "Institutional pure-Rust network print-management gateway (IPP + RAW 9100 + PDF Vector QR Stamping)"
)]
struct Cli {
    /// Path to TOML configuration file
    #[arg(short, long, env = "PRINTGUARD_CONFIG", default_value = "printguard.toml")]
    config: PathBuf,

    /// Validate configuration file and exit without starting servers
    #[arg(long)]
    validate_only: bool,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("printguard=info")),
        )
        .init();

    let cli = Cli::parse();
    if let Err(err) = run(cli).await {
        error!(error = %err, "printguard terminated with error");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), printguard::error::PrintGuardError> {
    let config = AppConfig::load_from_path(&cli.config)?;
    if cli.validate_only {
        info!(path = %cli.config.display(), "configuration validated successfully");
        return Ok(());
    }

    let state = AppState::initialize(config).await?;
    let _mdns = start_mdns_if_enabled(&state.config);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Spawn RAW TCP 9100+ listeners for every queue with raw_tcp_bind configured
    let mut raw_handles = Vec::new();
    for (queue_name, qcfg) in &state.config.queues {
        if let Some(bind_addr) = qcfg.raw_tcp_bind {
            let (_bound, handle) = spawn_raw_tcp_listener(
                state.clone(),
                queue_name.clone(),
                bind_addr,
                shutdown_rx.clone(),
            )
            .await?;
            raw_handles.push(handle);
        }
    }

    // Bind primary HTTP/IPP listener (and optional isolated admin listener)
    let include_admin_on_main = state.config.server.admin_bind.is_none();
    let main_router = build_public_router(state.clone(), include_admin_on_main);
    let main_bind = state.config.server.http_bind;
    let main_listener = TcpListener::bind(main_bind).await.map_err(|e| {
        printguard::error::PrintGuardError::Config(format!(
            "failed to bind http_bind {main_bind}: {e}"
        ))
    })?;
    info!(
        addr = %main_listener.local_addr()?,
        admin_mounted = include_admin_on_main,
        "PrintGuard HTTP/IPP server listening"
    );

    let admin_handle = if let Some(admin_bind) = state.config.server.admin_bind {
        let admin_listener = TcpListener::bind(admin_bind).await.map_err(|e| {
            printguard::error::PrintGuardError::Config(format!(
                "failed to bind admin_bind {admin_bind}: {e}"
            ))
        })?;
        info!(
            addr = %admin_listener.local_addr()?,
            "PrintGuard isolated Admin API/Dashboard listening"
        );
        let admin_router = build_admin_router(state.clone());
        let mut admin_rx = shutdown_rx.clone();
        Some(tokio::spawn(async move {
            let server = axum::serve(
                admin_listener,
                admin_router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = admin_rx.changed().await;
            });
            if let Err(err) = server.await {
                error!(error = %err, "admin HTTP server error");
            }
        }))
    } else {
        None
    };

    let mut main_rx = shutdown_rx.clone();
    let main_task = tokio::spawn(async move {
        let server = axum::serve(
            main_listener,
            main_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = main_rx.changed().await;
        });
        if let Err(err) = server.await {
            error!(error = %err, "main HTTP/IPP server error");
        }
    });

    wait_for_shutdown_signal().await;
    info!("shutdown signal received; draining listeners");
    let _ = shutdown_tx.send(true);

    let _ = main_task.await;
    if let Some(h) = admin_handle {
        let _ = h.await;
    }
    for h in raw_handles {
        let _ = h.await;
    }

    info!("PrintGuard stopped cleanly");
    Ok(())
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
