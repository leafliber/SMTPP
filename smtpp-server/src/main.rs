mod config;
mod crypto;
mod db;
mod mail_worker;
mod protocol;
mod router;
mod runtime;
mod storage;
mod web_admin;
mod ws_server;

use crate::config::{BootstrapConfig, RuntimeConfig, EMBEDDED_CONFIG_TEMPLATE};
use crate::db::DbStore;
use crate::runtime::EngineController;
use anyhow::{Context, Result};
use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::watch;
use tracing::{error, info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "smtpp-server",
    about = "Slow Mail Transport Proxy Protocol (SMTPP) Rust Server with Web Admin & SQLite"
)]
struct Cli {
    /// Path to bootstrap TOML config file (searches ./server.toml then ./config/server.toml if omitted)
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Write an annotated v3.0 bootstrap server.toml template to the given path and exit
    #[arg(long)]
    init_config: Option<PathBuf>,

    /// Optional: pre-import a TOML or JSON runtime configuration file into SQLite on startup
    #[arg(long)]
    import_config: Option<PathBuf>,

    /// Perform an immediate initial Drafts sync whenever the mail engine starts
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
    let repo_cfg = PathBuf::from("config/server.toml");
    if repo_cfg.exists() {
        return Ok(Some(repo_cfg));
    }

    std::fs::write(&local_cfg, EMBEDDED_CONFIG_TEMPLATE)
        .context("failed to write bootstrap server.toml")?;
    warn!(
        path = %local_cfg.display(),
        "No bootstrap configuration found; generated v3.0 template 'server.toml' in current directory. \
         Please set your static Web Admin password in 'server.toml', then start smtpp-server again."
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
        std::fs::write(&target_path, EMBEDDED_CONFIG_TEMPLATE).with_context(|| {
            format!(
                "failed to write bootstrap config template to {}",
                target_path.display()
            )
        })?;
        info!(
            path = %target_path.display(),
            "Generated SMTPP v3.0 bootstrap configuration template"
        );
        return Ok(());
    }

    let Some(cfg_path) = resolve_or_bootstrap_config(cli.config)? else {
        return Ok(());
    };

    let bootstrap = BootstrapConfig::load_from_file(&cfg_path)?;
    let db = Arc::new(DbStore::open(
        &bootstrap.database.sqlite_path,
        bootstrap.database.retention_max_streams,
        bootstrap.database.retention_max_events,
    )?);

    if let Some(import_path) = cli.import_config {
        let raw = std::fs::read_to_string(&import_path).with_context(|| {
            format!(
                "failed to read --import-config file '{}'",
                import_path.display()
            )
        })?;
        let (imported_cfg, fmt) = RuntimeConfig::parse_imported(&raw, None)?;
        imported_cfg.validate(imported_cfg.enabled)?;
        let saved = db.save_runtime_config(
            &imported_cfg,
            true,
            &format!("CLI_IMPORT_{}", fmt.to_ascii_uppercase()),
            "cli",
        )?;
        info!(
            path = %import_path.display(),
            format = fmt,
            revision = saved.revision,
            node_id = %saved.config.node.node_id,
            "Imported runtime configuration into SQLite database"
        );
    }

    let controller = EngineController::initialize(bootstrap, db, cli.sync_on_start).await?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let web_ctrl = Arc::clone(&controller);
    let web_shutdown = shutdown_rx.clone();
    let web_handle = tokio::spawn(async move {
        if let Err(e) = web_admin::run_web_admin_server(web_ctrl, web_shutdown).await {
            error!(error = %e, "Web Management Console exited with error");
        }
    });

    tokio::signal::ctrl_c().await?;
    info!("Received Ctrl-C; initiating graceful shutdown...");
    let _ = shutdown_tx.send(true);

    controller.shutdown().await;
    let _ = web_handle.await;
    info!("SMTPP server stopped cleanly");
    Ok(())
}
