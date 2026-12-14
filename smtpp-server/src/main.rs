mod config;
mod crypto;
mod mail_worker;
mod protocol;
mod router;
mod storage;
mod ws_server;

use crate::config::{ServerConfig, EMBEDDED_CONFIG_TEMPLATE};
use crate::crypto::CryptoEngine;
use crate::mail_worker::MailSyncWorker;
use crate::router::RouterCore;
use crate::storage::build_storage;
use anyhow::{Context, Result};
use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::watch;
use tracing::{info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "smtpp-server",
    about = "Slow Mail Transport Proxy Protocol (SMTPP) Standalone Rust Server"
)]
struct Cli {
    /// Path to TOML config file (searches ./server.toml then ./config/server_a.toml if omitted)
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Write an annotated template configuration file to the given path and exit
    #[arg(long)]
    init_config: Option<PathBuf>,

    /// Perform an immediate initial Drafts sync on startup before entering the 60s timer loop
    #[arg(long, default_value_t = false)]
    sync_on_start: bool,
}

fn resolve_or_bootstrap_config(explicit: Option<PathBuf>) -> Result<Option<PathBuf>> {
    if let Some(p) = explicit {
        return Ok(Some(p));
    }
    let local_cfg = PathBuf::from("server.toml");
    if local_cfg.exists() {
        return Ok(Some(local_cfg));
    }
    let repo_cfg = PathBuf::from("config/server_a.toml");
    if repo_cfg.exists() {
        return Ok(Some(repo_cfg));
    }

    std::fs::write(&local_cfg, EMBEDDED_CONFIG_TEMPLATE)
        .context("failed to write bootstrap server.toml")?;
    warn!(
        path = %local_cfg.display(),
        "No configuration file found; generated template 'server.toml' in current directory. \
         Please edit IMAP credentials, psk_hex, and [[routes]] in 'server.toml', then start smtpp-server again."
    );
    Ok(None)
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

    if let Some(target_path) = cli.init_config {
        std::fs::write(&target_path, EMBEDDED_CONFIG_TEMPLATE)
            .with_context(|| format!("failed to write config template to {}", target_path.display()))?;
        info!(path = %target_path.display(), "Generated SMTPP configuration template");
        return Ok(());
    }

    let Some(cfg_path) = resolve_or_bootstrap_config(cli.config)? else {
        return Ok(());
    };

    let cfg = ServerConfig::load_from_file(&cfg_path)?;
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
