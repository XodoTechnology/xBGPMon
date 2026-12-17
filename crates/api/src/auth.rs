//! Auth: session cookies + bearer tokens (session or API key).
//! Reads (GET) are open; mutations require a resolved user.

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

fn is_public(method: &axum::http::Method, path: &str) -> bool {
    if matches!(*method, axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS) {
        return true;
    }
    // NOTE: axum strips the /api nest prefix before middleware runs,
    // so paths arrive as "/auth/login" etc.
    matches!(path, "/auth/login" | "/auth/bootstrap" | "/api/auth/login" | "/api/auth/bootstrap")
}

/// Mutation guard: 401 when no user resolves for write endpoints.
pub async fn auth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    if is_public(&method, &path) {
        return next.run(req).await;
    }
    let headers = req.headers().clone();
    if current_user(&state, &headers).is_some() {
        next.run(req).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "authentication required"})),
        )
            .into_response()
    }
}
