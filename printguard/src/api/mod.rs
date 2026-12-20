pub mod admin;
pub mod auth;
pub mod verify;

use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router, middleware};
use serde_json::json;

use crate::ingress::ipp_handler::handle_ipp_post;
use crate::state::AppState;

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}

/// Builds the authenticated admin/API router (`/admin` and `/api/*`).
pub fn build_admin_router(state: AppState) -> Router {
    Router::new()
        .route("/admin", get(admin::dashboard_html))
        .route("/api/health", get(admin::api_health))
        .route("/api/jobs", get(admin::list_jobs))
        .route("/api/jobs/{id}", get(admin::get_job_detail))
        .route("/api/jobs/{id}/original", get(admin::download_original))
        .route("/api/jobs/{id}/stamped", get(admin::download_stamped))
        .route("/api/jobs/{id}/release", post(admin::release_job))
        .route("/api/jobs/{id}/redirect", post(admin::redirect_job))
        .route("/api/jobs/{id}/cancel", post(admin::cancel_job))
        .route("/api/rules", get(admin::list_rules).post(admin::upsert_rule))
        .route("/api/rules/{id}", delete(admin::delete_rule))
        .route("/api/printers", get(admin::list_printers))
        .route("/api/printers/{queue}/route", put(admin::set_queue_route))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_admin_auth,
        ))
        .with_state(state)
}

/// Builds the main HTTP router serving IPP, `/healthz`, `/verify/{id}`,
/// and optionally merges the authenticated admin/API routes when `include_admin` is true.
pub fn build_public_router(state: AppState, include_admin: bool) -> Router {
    let ipp_router = Router::new()
        .route("/ipp/print/{queue}", post(handle_ipp_post))
        .route("/printers/{queue}", post(handle_ipp_post))
        .layer(DefaultBodyLimit::max(state.config.limits.max_job_bytes))
        .with_state(state.clone());

    let base = Router::new()
        .route("/healthz", get(healthz))
        .route("/verify/{id}", get(verify::verify_job))
        .with_state(state.clone())
        .merge(ipp_router);

    if include_admin {
        base.merge(build_admin_router(state))
    } else {
        base
    }
}
