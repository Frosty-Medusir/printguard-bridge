use axum::Json;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::config::AdminAuthConfig;
use crate::crypto::ct_eq_bytes;
use crate::state::AppState;

#[derive(Debug, Clone)]
pub struct AdminActor(pub String);

/// Constant-time Bearer or Basic authentication header check.
/// Evaluates both username and password comparisons without short-circuiting.
pub fn authenticate_headers(headers: &HeaderMap, cfg: &AdminAuthConfig) -> Option<AdminActor> {
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    if let Some(token) = auth.strip_prefix("Bearer ") {
        if ct_eq_bytes(token.trim().as_bytes(), cfg.api_token.as_bytes()) {
            return Some(AdminActor("admin:bearer".to_string()));
        }
        return None;
    }
    if let Some(b64) = auth.strip_prefix("Basic ") {
        use base64::Engine;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .ok()?;
        let creds = std::str::from_utf8(&decoded).ok()?;
        let (user, pass) = creds.split_once(':')?;
        let expected_pass = cfg.basic_password.as_deref().unwrap_or(&cfg.api_token);
        let user_ok = ct_eq_bytes(user.as_bytes(), cfg.basic_user.as_bytes());
        let pass_ok = ct_eq_bytes(pass.as_bytes(), expected_pass.as_bytes());
        if user_ok & pass_ok {
            return Some(AdminActor(format!("admin:basic:{user}")));
        }
    }
    None
}

pub async fn require_admin_auth(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    match authenticate_headers(req.headers(), &state.config.admin) {
        Some(actor) => {
            req.extensions_mut().insert(actor);
            next.run(req).await
        }
        None => {
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "unauthorized" })),
            )
                .into_response();
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"PrintGuard Admin\""),
            );
            resp
        }
    }
}
