//! xBGPMon HTTP API: REST + WebSocket live events + static UI.

pub mod auth;
pub mod handlers;
pub mod ws;

use axum::routing::{delete, get, post};
use axum::Router;
use std::sync::Arc;
use tower_http::cors::CorsLayer;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;
use xbgpmon_core::Config;
use xbgpmon_engine::Engine;
use xbgpmon_enrich::IrrdClient;
use xbgpmon_store::Store;

/// Shared handler state.
#[derive(Clone)]
pub struct AppState {
    pub engine: Arc<Engine>,
    pub store: Arc<Store>,
    pub irrd: IrrdClient,
    pub cfg: Config,
}

/// Build the full axum router.
pub fn router(state: AppState) -> Router {
    let api = Router::new()
        // health / stats
        .route("/health", get(handlers::health))
        .route("/version", get(handlers::version_info))
        .route("/stats", get(handlers::stats))
        .route("/sources", get(handlers::sources))
        .route("/metrics", get(handlers::metrics))
        // watches CRUD
        .route("/watches", get(handlers::list_watches).post(handlers::create_watch))
        .route("/watches/bulk", post(handlers::bulk_import_watches))
        .route(
            "/watches/{id}",
            get(handlers::get_watch)
                .put(handlers::update_watch)
                .delete(handlers::delete_watch),
        )
        // monitors CRUD
        .route(
            "/monitors",
            get(handlers::list_monitors).post(handlers::create_monitor),
        )
        .route(
            "/monitors/{id}",
            get(handlers::get_monitor)
                .put(handlers::update_monitor)
                .delete(handlers::delete_monitor),
        )
        // notifiers CRUD
        .route(
            "/notifiers",
            get(handlers::list_notifiers).post(handlers::create_notifier),
        )
        .route(
            "/notifiers/{id}",
            get(handlers::get_notifier)
                .put(handlers::update_notifier)
                .delete(handlers::delete_notifier),
        )
        // alerts
        .route("/alerts", get(handlers::list_alerts))
        .route("/alerts/counts", get(handlers::alert_counts))
        .route("/alerts/purge", post(handlers::purge_alerts))
        .route(
            "/alerts/{id}/state",
            post(handlers::set_alert_state),
        )
        .route("/alerts/{id}", get(handlers::get_alert).delete(handlers::delete_alert))
        // prefix state
        .route("/prefix/{prefix}/state", get(handlers::prefix_state))
        .route("/rib/prefixes", get(handlers::rib_prefixes))
        // irrd3 enrichment proxy
        .route("/irrd/rov", get(handlers::irrd_rov))
        .route("/irrd/route", get(handlers::irrd_route))
        .route("/irrd/whois", get(handlers::irrd_whois))
        .route("/irrd/bgp/prefix", get(handlers::irrd_bgp_prefix))
        .route("/irrd/bgp/asn", get(handlers::irrd_bgp_asn))
        .route("/irrd/bgp/origins", get(handlers::irrd_bgp_origins))
        .route("/irrd/roas", get(handlers::irrd_roas))
        .route("/irrd/trust", get(handlers::irrd_trust))
        .route("/irrd/member-of/{target}", get(handlers::irrd_member_of))
        .route("/irrd/set-expansion", get(handlers::irrd_set_expansion))
        // auth
        .route("/auth/login", post(handlers::login))
        .route("/auth/logout", post(handlers::logout))
        .route("/auth/me", get(handlers::me))
        .route("/auth/status", get(handlers::auth_status))
        .route("/auth/bootstrap", post(handlers::bootstrap))
        .route("/keys", get(handlers::list_keys).post(handlers::create_key))
        .route("/keys/{id}", delete(handlers::delete_key))
        // widget layouts
        .route(
            "/layouts/{name}",
            get(handlers::get_layout).put(handlers::put_layout).delete(handlers::delete_layout),
        )
        .route("/layouts", get(handlers::list_layouts))
        // websocket
        .route("/ws/events", get(ws::ws_events))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth::auth_middleware,
        ));

    let ui_dir = state.cfg.ui_dir.clone();
    let index = format!("{ui_dir}/index.html");

    Router::new()
        .nest("/api", api)
        .fallback_service(
            ServeDir::new(&ui_dir)
                .not_found_service(ServeFile::new(index)),
        )
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Bind and serve until SIGINT/SIGTERM, then drain gracefully.
pub async fn serve(state: AppState, addr: std::net::SocketAddr) -> anyhow::Result<()> {
    let app = router(state);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!("listening on http://{addr}");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("shutdown signal received");
        })
        .await?;
    Ok(())
}
