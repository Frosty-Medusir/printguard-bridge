use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use crate::api::auth::authenticate_headers;
use crate::crypto::verify_job_signature;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct VerifyQuery {
    pub sig: Option<String>,
}

pub async fn verify_job(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<VerifyQuery>,
    headers: HeaderMap,
) -> Response {
    let Some(sig) = query.sig.as_deref().filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "verified": false,
                "error": "missing verification signature"
            })),
        )
            .into_response();
    };

    let job = match state.audit.get_job_by_id(&id).await {
        Ok(Some(j)) => j,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({
                    "verified": false,
                    "error": "print job record not found"
                })),
            )
                .into_response();
        }
        Err(err) => return err.into_response(),
    };

    let valid = verify_job_signature(
        state.config.crypto.hmac_secret.as_bytes(),
        &job.id,
        &job.original_sha256,
        sig,
    );

    if !valid {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "verified": false,
                "error": "invalid verification signature"
            })),
        )
            .into_response();
    }

    let orig_prefix: String = job.original_sha256.chars().take(12).collect();
    let stamped_prefix: Option<String> = job
        .stamped_sha256
        .as_ref()
        .map(|s| s.chars().take(12).collect());

    if authenticate_headers(&headers, &state.config.admin).is_some() {
        return (
            StatusCode::OK,
            Json(json!({
                "verified": true,
                "job_id": job.id,
                "received_at": job.received_at,
                "source_queue": job.source_queue,
                "page_count": job.page_count,
                "stamp_status": job.stamp_status,
                "delivery_status": job.delivery_status,
                "original_sha256_prefix": orig_prefix,
                "stamped_sha256_prefix": stamped_prefix,
                "node_ip": job.node_ip,
                "user_name": job.user_name,
                "doc_title": job.doc_title,
                "original_sha256": job.original_sha256,
                "stamped_sha256": job.stamped_sha256,
                "policy_applied": job.policy_applied,
                "routed_target_printer": job.routed_target_printer,
            })),
        )
            .into_response();
    }

    // Public non-leaky response: intentionally omits node_ip, user_name, and doc_title
    (
        StatusCode::OK,
        Json(json!({
            "verified": true,
            "job_id": job.id,
            "received_at": job.received_at,
            "source_queue": job.source_queue,
            "page_count": job.page_count,
            "stamp_status": job.stamp_status,
            "original_sha256_prefix": orig_prefix,
            "stamped_sha256_prefix": stamped_prefix,
        })),
    )
        .into_response()
}
