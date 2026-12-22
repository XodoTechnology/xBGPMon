//! xBGPMon HTTP API: REST + WebSocket live events + static UI.

pub mod auth;
pub mod handlers;
pub mod ws;

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::{delete, get, post, put};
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
    /// Failed-login throttle state (in-memory, per IP+username).
    pub login_guard: auth::LoginGuard,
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
        // UI-managed BGP sources (shadow/extend config sources[])
        .route(
            "/source-configs",
            get(handlers::list_source_configs).post(handlers::create_source_config),
        )
        .route(
            "/source-configs/{name}",
            put(handlers::update_source_config).delete(handlers::delete_source_config),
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
        .route("/auth/password", post(handlers::change_password))
        .route(
            "/users",
            get(handlers::list_users).post(handlers::create_user),
        )
        .route(
            "/users/{id}",
            put(handlers::update_user).delete(handlers::delete_user),
        )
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

    // Validate custom header names once at startup so a typo doesn't
    // silently drop a header on every request.
    for name in state.cfg.custom_headers.keys() {
        if axum::http::HeaderName::from_bytes(name.as_bytes()).is_err() {
            tracing::warn!("custom_headers: invalid header name {name:?} ignored");
        }
    }

    let mut app = Router::new()
        .nest("/api", api)
        .fallback_service(
            ServeDir::new(&ui_dir)
                .not_found_service(ServeFile::new(index)),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            response_headers,
        ))
        .layer(TraceLayer::new_for_http());
    if let Some(cors) = cors_layer(&state.cfg) {
        app = app.layer(cors);
    }
    app.with_state(state)
}

/// Build the CORS layer from `cors_origins`: empty = no CORS headers
/// (same-origin only), "*" = permissive, otherwise an explicit
/// origin allowlist with credentials enabled.
fn cors_layer(cfg: &Config) -> Option<CorsLayer> {
    use axum::http::{header, HeaderValue, Method};
    if cfg.cors_origins.iter().any(|o| o.trim() == "*") {
        return Some(CorsLayer::permissive());
    }
    let origins: Vec<HeaderValue> = cfg
        .cors_origins
        .iter()
        .filter_map(|o| o.trim().parse().ok())
        .collect();
    if origins.is_empty() {
        return None;
    }
    Some(
        CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS])
            .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
            .allow_credentials(true),
    )
}

/// Baseline security headers emitted when `security_headers` is on.
/// `custom_headers` are applied afterwards and may override these.
const SECURITY_HEADERS: &[(&str, &str)] = &[
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "SAMEORIGIN"),
    ("referrer-policy", "no-referrer"),
    ("permissions-policy", "camera=(), microphone=(), geolocation=()"),
    (
        "content-security-policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
         img-src 'self' data:; font-src 'self' data:; connect-src 'self' ws: wss:; \
         frame-ancestors 'self'; base-uri 'self'; form-action 'self'; object-src 'none'",
    ),
];

/// Response headers: UI assets get `no-cache` (a stale cached app.js
/// would keep serving pre-auth-change code), plus the configured
/// security/custom header sets on every response.
async fn response_headers(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let is_ui = !req.uri().path().starts_with("/api");
    let mut res = next.run(req).await;
    let cache_ui = is_ui && res.status().is_success();
    let headers = res.headers_mut();
    if cache_ui {
        headers.insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-cache"),
        );
    }
    if state.cfg.security_headers {
        for (name, value) in SECURITY_HEADERS {
            if let (Ok(n), Ok(v)) = (
                axum::http::HeaderName::from_bytes(name.as_bytes()),
                axum::http::HeaderValue::from_str(value),
            ) {
                if !headers.contains_key(&n) {
                    headers.insert(n, v);
                }
            }
        }
    }
    for (name, value) in &state.cfg.custom_headers {
        if let (Ok(n), Ok(v)) = (
            axum::http::HeaderName::from_bytes(name.as_bytes()),
            axum::http::HeaderValue::from_str(value),
        ) {
            headers.insert(n, v);
        }
    }
    res
}

/// Bind and serve until SIGINT/SIGTERM, then drain gracefully.
pub async fn serve(state: AppState, addr: std::net::SocketAddr) -> anyhow::Result<()> {
    let app = router(state);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!("listening on http://{addr}");
    // ConnectInfo lets handlers see the peer address (login rate
    // limiting keys on it).
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
        .with_graceful_shutdown(async {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{signal, SignalKind};
                let mut term = signal(SignalKind::terminate())
                    .expect("failed to install SIGTERM handler");
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
            tracing::info!("shutdown signal received");
        })
        .await?;
    Ok(())
}
