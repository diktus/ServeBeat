mod agents;
mod api;
mod auth;
mod checkers;
mod config;
mod db;
mod models;
mod notifications;
mod reports;
mod scheduler;

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Result;
use tokio::sync::broadcast;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use crate::api::AppState;
use crate::auth::AuthService;
use crate::config::Config;
use crate::db::Database;
use crate::models::LiveEvent;
use crate::scheduler::Scheduler;

#[tokio::main]
async fn main() -> Result<()> {
    if std::env::args().any(|a| a == "--version" || a == "-V") {
        println!("servebeat {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("servebeat=info,tower_http=info")),
        )
        .init();

    let cfg = Config::from_env();
    info!(
        host = %cfg.host,
        port = cfg.port,
        database_url = %cfg.database_url,
        rp_id = %cfg.rp_id,
        rp_origin = %cfg.rp_origin,
        "Starting ServeBeat"
    );

    let db = Database::connect(&cfg.database_url).await?;
    let rp_id = db
        .get_setting("webauthn_rp_id")
        .await?
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| cfg.rp_id.clone());
    let rp_origin = db
        .get_setting("webauthn_rp_origin")
        .await?
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| cfg.rp_origin.clone());
    let auth = AuthService::new(&rp_id, &rp_origin)?;
    let (events_tx, _) = broadcast::channel::<LiveEvent>(512);
    let scheduler = Scheduler::new(db.clone(), events_tx.clone());
    scheduler.start_all().await;

    // Background retention cleanup job (runs every 6 hours)
    {
        let cleanup_db = db.clone();
        let retention_days = cfg.retention_days;
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(6 * 3600));
            interval.tick().await;
            loop {
                interval.tick().await;
                match cleanup_db.cleanup_old_heartbeats(retention_days).await {
                    Ok(deleted) if deleted > 0 => {
                        info!(deleted, retention_days, "Cleaned up old heartbeats");
                    }
                    Ok(_) => {}
                    Err(err) => warn!(error = %err, "Failed to clean up old heartbeats"),
                }
            }
        });
    }

    let state = AppState {
        db,
        scheduler,
        events_tx,
        auth,
    };
    let app = api::router(state);

    let addr: SocketAddr = format!("{}:{}", cfg.host, cfg.port).parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!("ServeBeat listening on http://{addr}");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    info!("Shutting down gracefully...");
}
