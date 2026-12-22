//! xBGPMon - BGP monitoring daemon with live dashboard.
//!
//! Usage:
//!   xbgpmon [--config xbgpmon.toml] [--bind 127.0.0.1:8080]

use anyhow::{Context, Result};
use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{info, warn};
use xbgpmon_api::AppState;
use xbgpmon_core::Config;
use xbgpmon_engine::Engine;
use xbgpmon_enrich::IrrdClient;
use xbgpmon_store::Store;

#[derive(Parser, Debug)]
#[command(name = "xbgpmon", version, about = "BGP monitoring daemon")]
struct Args {
    /// Path to TOML config file
    #[arg(short, long, default_value = "xbgpmon.toml")]
    config: PathBuf,

    /// Override listen address
    #[arg(long)]
    bind: Option<String>,

    /// Override SQLite database path
    #[arg(long)]
    database: Option<String>,

    /// IRRd3 base URL
    #[arg(long)]
    irrd3_url: Option<String>,
}

fn load_config(path: &PathBuf) -> Result<Config> {
    let mut cfg = if path.exists() {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read {}", path.display()))?;
        toml::from_str::<Config>(&text).with_context(|| format!("parse {}", path.display()))?
    } else {
        info!("no config at {}, using defaults", path.display());
        Config::default()
    };

    // env overrides (highest precedence)
    if let Ok(v) = std::env::var("XBGPMON_BIND") {
        cfg.bind = v;
    }
    if let Ok(v) = std::env::var("XBGPMON_DATABASE") {
        cfg.database = v;
    }
    if let Ok(v) = std::env::var("XBGPMON_IRRD3_URL") {
        cfg.irrd3_url = v;
    }
    if let Ok(v) = std::env::var("XBGPMON_RTR_ADDR") {
        cfg.rtr_addr = if v.is_empty() { None } else { Some(v) };
    }
    if let Ok(v) = std::env::var("XBGPMON_RTR_ADDRS") {
        cfg.rtr_addrs = v
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    Ok(cfg)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,xbgpmon=debug".into()),
        )
        .init();

    let args = Args::parse();
    let mut cfg = load_config(&args.config)?;
    if let Some(b) = args.bind {
        cfg.bind = b;
    }
    if let Some(d) = args.database {
        cfg.database = d;
    }
    if let Some(u) = args.irrd3_url {
        cfg.irrd3_url = u;
    }

    info!("xbgpmon {} starting", env!("CARGO_PKG_VERSION"));
    info!("config: bind={} db={} irrd3={}", cfg.bind, cfg.database, cfg.irrd3_url);

    let store = Arc::new(Store::open(&cfg.database)?);
    info!("store open: {}", cfg.database);

    if store.user_count()? == 0 {
        if cfg.bootstrap_admin_token.is_some() {
            info!("no users yet; bootstrap via POST /api/auth/bootstrap");
        } else {
            warn!("no users configured and no bootstrap_admin_token set; \
                   first-run: POST /api/auth/bootstrap with username+password to create admin");
        }
    }

    let engine = Engine::new(Arc::clone(&store), cfg.clone())?.start();
    let irrd = IrrdClient::new(&cfg.irrd3_url)?;

    let state = AppState {
        engine,
        store,
        irrd,
        cfg: cfg.clone(),
        login_guard: Default::default(),
    };
    xbgpmon_api::serve(state, cfg.bind.parse()?).await
}
