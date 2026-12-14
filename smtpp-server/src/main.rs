mod config;
mod crypto;
mod mail_worker;
mod protocol;
mod router;
mod storage;
mod ws_server;

use crate::config::ServerConfig;
use crate::crypto::CryptoEngine;
use crate::mail_worker::MailSyncWorker;
use crate::router::RouterCore;
use crate::storage::build_storage;
use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::watch;
use tracing::info;

#[derive(Debug, Parser)]
#[command(
    name = "smtpp-server",
    about = "Slow Mail Transport Proxy Protocol (SMTPP) Rust Server"
)]
struct Cli {
    /// Path to the TOML server configuration file
    #[arg(short, long, default_value = "config/server_a.toml")]
    config: PathBuf,

    /// Perform an immediate initial Drafts sync on startup before entering the 60s timer loop
    #[arg(long, default_value_t = false)]
    sync_on_start: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,smtpp_server=debug".into()),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let cfg = ServerConfig::load_from_file(&cli.config)?;
    let master_psk = cfg.decode_psk()?;

    info!(
        node_id = %cfg.node.node_id,
        peers = ?cfg.node.peer_nodes,
        routes = cfg.routes.len(),
        poll_interval_secs = cfg.mail.poll_interval_secs,
        "Loaded SMTPP server configuration"
    );

    let crypto = CryptoEngine::new(&master_psk);
    let storage = build_storage(&cfg.mail)?;
    let router = Arc::new(RouterCore::new(cfg));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let mail_worker = MailSyncWorker::new(Arc::clone(&router), storage, crypto);
    let mail_handle = tokio::spawn(mail_worker.run(shutdown_rx.clone(), cli.sync_on_start));

    let ws_router = Arc::clone(&router);
    let ws_shutdown = shutdown_rx.clone();
    let ws_handle = tokio::spawn(async move {
        if let Err(e) = ws_server::run_ws_server(ws_router, ws_shutdown).await {
            tracing::error!(error = %e, "WebSocket server exited with error");
        }
    });

    tokio::signal::ctrl_c().await?;
    info!("Received Ctrl-C; initiating graceful shutdown...");
    let _ = shutdown_tx.send(true);

    let _ = tokio::join!(mail_handle, ws_handle);
    info!("SMTPP server stopped cleanly");
    Ok(())
}
