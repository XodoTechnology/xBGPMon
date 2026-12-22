//! Auth: session cookies + bearer tokens (session or API key).
//! Reads (GET) are open; mutations require a resolved user.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use xbgpmon_store::{Store, User};

use crate::AppState;

pub const SESSION_COOKIE: &str = "xbm_session";
pub const SESSION_TTL_SECS: i64 = 7 * 24 * 3600;

/// In-memory failed-login tracker: sliding-window failure counts per
/// key (IP + username) with a lockout once the threshold trips.
/// Survives only for the process lifetime -- a restart resets it,
/// which is acceptable for brute-force damping.
#[derive(Clone, Default)]
pub struct LoginGuard {
    inner: Arc<Mutex<HashMap<String, LoginState>>>,
}

#[derive(Default)]
struct LoginState {
    /// Failure timestamps inside the current window.
    fails: Vec<i64>,
    /// Locked-until epoch seconds (0 = not locked).
    locked_until: i64,
}

impl LoginGuard {
    /// Hard cap on tracked keys so username/IP spraying can't grow
    /// the map without bound; oldest-idle entries get evicted.
    const MAX_KEYS: usize = 10_000;

    fn lock_map(&self) -> std::sync::MutexGuard<'_, HashMap<String, LoginState>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Seconds remaining on an active lockout, if any.
    pub fn locked_for(&self, key: &str, now: i64) -> Option<i64> {
        let m = self.lock_map();
        let st = m.get(key)?;
        (st.locked_until > now).then(|| st.locked_until - now)
    }

    /// Record one failed attempt; trips the lockout at `max_attempts`
    /// failures inside `window_secs`, holding it for `lockout_secs`.
    pub fn record_failure(
        &self,
        key: &str,
        now: i64,
        max_attempts: u32,
        window_secs: i64,
        lockout_secs: i64,
    ) {
        if max_attempts == 0 {
            return;
        }
        let mut m = self.lock_map();
        if m.len() >= Self::MAX_KEYS {
            m.retain(|_, st| {
                st.locked_until > now
                    || st.fails.last().is_some_and(|t| now - *t < window_secs)
            });
        }
        let st = m.entry(key.to_string()).or_default();
        st.fails.retain(|t| now - *t < window_secs);
        st.fails.push(now);
        if st.fails.len() >= max_attempts as usize {
            st.locked_until = now + lockout_secs;
            st.fails.clear();
        }
    }

    /// Clear state after a successful login.
    pub fn clear(&self, key: &str) {
        self.lock_map().remove(key);
    }
}

/// Resolve a credential (session token or API key) to a user.
pub fn user_for_token(store: &Store, token: &str) -> Option<User> {
    if token.is_empty() {
        return None;
    }
    if let Ok(Some(u)) = store.session_user(token) {
        return Some(u);
    }
    store.api_key_user(token).ok().flatten()
}

/// Extract credential from Authorization header or session cookie.
pub fn credential(headers: &HeaderMap) -> Option<String> {
    if let Some(v) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(t) = v.strip_prefix("Bearer ") {
            return Some(t.trim().to_string());
        }
    }
    headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|cookies| {
            cookies.split(';').find_map(|c| {
                let c = c.trim();
                c.strip_prefix(&format!("{SESSION_COOKIE}="))
                    .map(|v| v.to_string())
            })
        })
}

/// Resolve the current user from request headers (None = anonymous).
pub fn current_user(state: &AppState, headers: &HeaderMap) -> Option<User> {
    credential(headers).and_then(|t| user_for_token(&state.store, &t))
}

fn is_public(
    method: &axum::http::Method,
    path: &str,
    require_auth: bool,
    irrd_guard: bool,
) -> bool {
    // The /irrd/* routes proxy to an upstream HTTP service; anonymous
    // callers could amplify requests to it and pollute the client
    // cache, so they stay authenticated even in open-read mode when
    // irrd_proxy_require_auth is set. Paths arrive with the /api
    // nest prefix stripped; match both forms defensively.
    if irrd_guard
        && (path == "/irrd"
            || path.starts_with("/irrd/")
            || path == "/api/irrd"
            || path.starts_with("/api/irrd/"))
    {
        return false;
    }
    // Auth/session endpoints and ops probes stay reachable either
    // way: the UI needs them to log in, and /health + /metrics are
    // conventional unauthenticated surfaces.
    if matches!(
        path,
        "/auth/login"
            | "/auth/logout"
            | "/auth/bootstrap"
            | "/auth/status"
            | "/auth/me"
            | "/health"
            | "/metrics"
            | "/version"
            | "/api/auth/login"
            | "/api/auth/logout"
            | "/api/auth/bootstrap"
            | "/api/auth/status"
            | "/api/auth/me"
            | "/api/health"
            | "/api/metrics"
            | "/api/version"
    ) {
        return true;
    }
    // NOTE: axum strips the /api nest prefix before middleware runs,
    // so paths arrive as "/auth/login" etc.
    if !require_auth
        && matches!(*method, axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS)
    {
        return true;
    }
    false
}

/// Mutation/read guard. With require_auth=false (default) reads are
/// open and only mutations need a user; with require_auth=true every
/// non-public route -- GETs and the events WebSocket included --
/// needs a session cookie or Bearer credential. Non-admin users are
/// read-only: mutations 403 except self-service endpoints (own
/// password, own API keys).
pub async fn auth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    if is_public(
        &method,
        &path,
        state.cfg.require_auth,
        state.cfg.irrd_proxy_require_auth,
    ) {
        return next.run(req).await;
    }
    let headers = req.headers().clone();
    match current_user(&state, &headers) {
        Some(u) => {
            let mutation = !matches!(
                method,
                axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
            );
            // paths arrive with the /api nest prefix stripped; match
            // both forms defensively like is_public does
            let self_service = path == "/auth/password"
                || path == "/api/auth/password"
                || path == "/auth/logout"
                || path == "/api/auth/logout"
                || path == "/keys"
                || path == "/api/keys"
                || path.starts_with("/keys/")
                || path.starts_with("/api/keys/");
            if mutation && u.role != "admin" && !self_service {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({"error": "admin role required for changes"})),
                )
                    .into_response();
            }
            next.run(req).await
        }
        None => (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "authentication required"})),
        )
            .into_response(),
    }
}
