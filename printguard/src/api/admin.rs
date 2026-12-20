use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;

use crate::api::auth::AdminActor;
use crate::config::is_valid_rule_id;
use crate::error::PrintGuardError;
use crate::policy::cidr::validate_cidr;
use crate::state::AppState;
use crate::storage::models::{JobFilter, JobRecord, NewJobEvent, RoutingRule};
use crate::upstream::{DeliveryRequest, deliver_to_printer};

const DASHBOARD_HTML: &str = include_str!("dashboard.html");

pub async fn dashboard_html() -> Response {
    let mut resp = (StatusCode::OK, DASHBOARD_HTML).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp.headers_mut().insert(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    resp
}

pub async fn api_health(State(state): State<AppState>) -> Result<Response, PrintGuardError> {
    let stats = state.audit.stats_summary().await?;
    Ok(Json(json!({
        "status": "ok",
        "uptime_secs": state.uptime_secs(),
        "queues": state.config.queues.len(),
        "printers": state.config.printers.len(),
        "stats": stats,
    }))
    .into_response())
}

pub async fn list_jobs(
    State(state): State<AppState>,
    Query(filter): Query<JobFilter>,
) -> Result<Response, PrintGuardError> {
    let jobs = state.audit.list_jobs(filter).await?;
    Ok(Json(json!({ "jobs": jobs })).into_response())
}

pub async fn get_job_detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Response, PrintGuardError> {
    let job = state
        .audit
        .get_job_by_id(&id)
        .await?
        .ok_or_else(|| PrintGuardError::NotFound(format!("job '{id}' not found")))?;
    let events = state.audit.list_job_events(&id).await?;
    Ok(Json(json!({ "job": job, "events": events })).into_response())
}

pub async fn download_original(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Response, PrintGuardError> {
    let job = state
        .audit
        .get_job_by_id(&id)
        .await?
        .ok_or_else(|| PrintGuardError::NotFound(format!("job '{id}' not found")))?;
    let bytes = state.archive.read_artifact(&job.original_archive_path).await?;
    let ext = ext_for_format(&job.doc_format);
    let content_type = if ext == "pdf" {
        "application/pdf"
    } else {
        "application/octet-stream"
    };
    let mut resp = (StatusCode::OK, bytes).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type),
    );
    if let Ok(disp) = HeaderValue::from_str(&format!(
        "attachment; filename=\"{}-original.{ext}\"",
        job.id
    )) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, disp);
    }
    Ok(resp)
}

pub async fn download_stamped(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Response, PrintGuardError> {
    let job = state
        .audit
        .get_job_by_id(&id)
        .await?
        .ok_or_else(|| PrintGuardError::NotFound(format!("job '{id}' not found")))?;
    let stamped_path = job.stamped_archive_path.as_deref().ok_or_else(|| {
        PrintGuardError::NotFound(format!("job '{id}' has no stamped artifact"))
    })?;
    let bytes = state.archive.read_artifact(stamped_path).await?;
    let content_type = if bytes.starts_with(b"%PDF-") {
        "application/pdf"
    } else {
        "application/octet-stream"
    };
    let mut resp = (StatusCode::OK, bytes).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type),
    );
    if let Ok(disp) = HeaderValue::from_str(&format!(
        "inline; filename=\"{}-stamped.{}\"",
        job.id,
        ext_for_format(&job.doc_format)
    )) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, disp);
    }
    Ok(resp)
}

#[derive(Debug, Default, Deserialize)]
pub struct ReleaseRequest {
    pub target_printer: Option<String>,
}

pub async fn release_job(
    State(state): State<AppState>,
    Extension(actor): Extension<AdminActor>,
    Path(id): Path<String>,
    body: Option<Json<ReleaseRequest>>,
) -> Result<Response, PrintGuardError> {
    let job = state
        .audit
        .get_job_by_id(&id)
        .await?
        .ok_or_else(|| PrintGuardError::NotFound(format!("job '{id}' not found")))?;

    if !matches!(job.delivery_status.as_str(), "held" | "failed") {
        return Err(PrintGuardError::Conflict(format!(
            "job '{id}' cannot be released from status '{}'",
            job.delivery_status
        )));
    }

    let req = body.map(|Json(v)| v).unwrap_or_default();
    let target_printer = match req.target_printer.filter(|s| !s.trim().is_empty()) {
        Some(t) => t,
        None => {
            if let Some(ov) = state.policy.get_queue_override(&job.source_queue) {
                ov
            } else {
                state
                    .config
                    .queues
                    .get(&job.source_queue)
                    .map(|q| q.default_target_printer.clone())
                    .ok_or_else(|| {
                        PrintGuardError::BadRequest(format!(
                            "queue '{}' no longer exists; specify target_printer explicitly",
                            job.source_queue
                        ))
                    })?
            }
        }
    };

    // Per Builder Note #6: validate target_printer exists in config.printers (400 Bad Request otherwise)
    let printer_cfg = state
        .config
        .printers
        .get(&target_printer)
        .ok_or_else(|| {
            PrintGuardError::BadRequest(format!(
                "unknown target_printer '{target_printer}'"
            ))
        })?;

    // Atomically transition 'held'/'failed' -> 'releasing' in SQLite to prevent concurrent double-dispatch
    if !state.audit.claim_job_for_release(&id).await? {
        return Err(PrintGuardError::Conflict(format!(
            "job '{id}' is already being released or is no longer in a releasable state"
        )));
    }

    state
        .audit
        .append_job_event(NewJobEvent {
            job_id: job.id.clone(),
            event_time: Utc::now().to_rfc3339(),
            event_type: "released".to_string(),
            actor: actor.0.clone(),
            details_json: Some(json!({ "target_printer": target_printer }).to_string()),
        })
        .await?;

    dispatch_archived_job(&state, &job, &target_printer, printer_cfg, &actor.0).await
}

#[derive(Debug, Deserialize)]
pub struct RedirectRequest {
    pub target_printer: String,
    pub reason: Option<String>,
}

pub async fn redirect_job(
    State(state): State<AppState>,
    Extension(actor): Extension<AdminActor>,
    Path(id): Path<String>,
    Json(req): Json<RedirectRequest>,
) -> Result<Response, PrintGuardError> {
    let job = state
        .audit
        .get_job_by_id(&id)
        .await?
        .ok_or_else(|| PrintGuardError::NotFound(format!("job '{id}' not found")))?;

    if req.target_printer.trim().is_empty() {
        return Err(PrintGuardError::BadRequest(
            "target_printer must be non-empty".to_string(),
        ));
    }

    // Per Builder Note #6: validate target_printer exists in config.printers (400 Bad Request otherwise)
    let printer_cfg = state
        .config
        .printers
        .get(&req.target_printer)
        .ok_or_else(|| {
            PrintGuardError::BadRequest(format!(
                "unknown target_printer '{}'",
                req.target_printer
            ))
        })?;

    state
        .audit
        .append_job_event(NewJobEvent {
            job_id: job.id.clone(),
            event_time: Utc::now().to_rfc3339(),
            event_type: "redirected".to_string(),
            actor: actor.0.clone(),
            details_json: Some(
                json!({
                    "target_printer": req.target_printer,
                    "reason": req.reason,
                })
                .to_string(),
            ),
        })
        .await?;

    dispatch_archived_job(&state, &job, &req.target_printer, printer_cfg, &actor.0).await
}

async fn dispatch_archived_job(
    state: &AppState,
    job: &JobRecord,
    target_printer: &str,
    printer_cfg: &crate::config::UpstreamPrinterConfig,
    actor: &str,
) -> Result<Response, PrintGuardError> {
    // Per Builder Note #6: deliver stamped_archive_path when present, fallback to original_archive_path
    let archive_path = job
        .stamped_archive_path
        .as_deref()
        .unwrap_or(&job.original_archive_path);
    let payload = match state.archive.read_artifact(archive_path).await {
        Ok(bytes) => bytes,
        Err(err) => {
            let err_str = err.to_string();
            let ev = NewJobEvent {
                job_id: job.id.clone(),
                event_time: Utc::now().to_rfc3339(),
                event_type: "failed".to_string(),
                actor: actor.to_string(),
                details_json: Some(
                    json!({ "target_printer": target_printer, "error": err_str }).to_string(),
                ),
            };
            let _ = state
                .audit
                .update_delivery(
                    &job.id,
                    Some(target_printer.to_string()),
                    "failed",
                    Some(err_str),
                    ev,
                )
                .await;
            return Err(err);
        }
    };
    let file_ext = ext_for_format(&job.doc_format);

    let delivery_req = DeliveryRequest {
        job_id: &job.id,
        doc_title: &job.doc_title,
        user_name: &job.user_name,
        file_ext,
        payload: &payload,
    };

    match deliver_to_printer(target_printer, printer_cfg, &delivery_req).await {
        Ok(()) => {
            let ev = NewJobEvent {
                job_id: job.id.clone(),
                event_time: Utc::now().to_rfc3339(),
                event_type: "delivered".to_string(),
                actor: actor.to_string(),
                details_json: Some(json!({ "target_printer": target_printer }).to_string()),
            };
            state
                .audit
                .update_delivery(
                    &job.id,
                    Some(target_printer.to_string()),
                    "delivered",
                    None,
                    ev,
                )
                .await?;
            let updated = state.audit.get_job_by_id(&job.id).await?;
            Ok(Json(json!({ "status": "delivered", "job": updated })).into_response())
        }
        Err(err) => {
            let err_str = err.to_string();
            let ev = NewJobEvent {
                job_id: job.id.clone(),
                event_time: Utc::now().to_rfc3339(),
                event_type: "failed".to_string(),
                actor: actor.to_string(),
                details_json: Some(
                    json!({ "target_printer": target_printer, "error": err_str }).to_string(),
                ),
            };
            state
                .audit
                .update_delivery(
                    &job.id,
                    Some(target_printer.to_string()),
                    "failed",
                    Some(err_str),
                    ev,
                )
                .await?;
            Err(err)
        }
    }
}

pub async fn cancel_job(
    State(state): State<AppState>,
    Extension(actor): Extension<AdminActor>,
    Path(id): Path<String>,
) -> Result<Response, PrintGuardError> {
    let job = state
        .audit
        .get_job_by_id(&id)
        .await?
        .ok_or_else(|| PrintGuardError::NotFound(format!("job '{id}' not found")))?;

    if !matches!(job.delivery_status.as_str(), "held" | "pending") {
        return Err(PrintGuardError::Conflict(format!(
            "job '{id}' cannot be cancelled from status '{}'",
            job.delivery_status
        )));
    }

    let ev = NewJobEvent {
        job_id: job.id.clone(),
        event_time: Utc::now().to_rfc3339(),
        event_type: "cancelled".to_string(),
        actor: actor.0.clone(),
        details_json: Some(json!({ "via": "admin_api" }).to_string()),
    };
    state
        .audit
        .update_delivery(
            &job.id,
            None,
            "cancelled",
            Some(format!("Cancelled by {}", actor.0)),
            ev,
        )
        .await?;

    let updated = state.audit.get_job_by_id(&job.id).await?;
    Ok(Json(json!({ "status": "cancelled", "job": updated })).into_response())
}

pub async fn list_rules(State(state): State<AppState>) -> Result<Response, PrintGuardError> {
    let rules = state.audit.list_rules().await?;
    Ok(Json(json!({ "rules": rules })).into_response())
}

#[derive(Debug, Deserialize)]
pub struct UpsertRuleRequest {
    pub id: String,
    pub priority: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub match_queue: Option<String>,
    pub match_node_cidr: Option<String>,
    pub match_user: Option<String>,
    pub match_format: Option<String>,
    pub action_type: String,
    pub action_target: Option<String>,
    pub action_reason: Option<String>,
}

fn default_true() -> bool {
    true
}

pub async fn upsert_rule(
    State(state): State<AppState>,
    Extension(actor): Extension<AdminActor>,
    Json(req): Json<UpsertRuleRequest>,
) -> Result<Response, PrintGuardError> {
    let rule_id = req.id.trim();
    if !is_valid_rule_id(rule_id) {
        return Err(PrintGuardError::BadRequest(
            "rule id must be 1..=64 ASCII characters matching [A-Za-z0-9._-]".to_string(),
        ));
    }
    if let Some(cidr) = req.match_node_cidr.as_deref().filter(|s| !s.trim().is_empty()) {
        validate_cidr(cidr).map_err(|e| PrintGuardError::BadRequest(format!("invalid CIDR: {e}")))?;
    }
    match req.action_type.as_str() {
        "forward" | "hold" | "block" => {}
        "redirect" => {
            let target = req
                .action_target
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    PrintGuardError::BadRequest(
                        "redirect rule requires non-empty action_target".to_string(),
                    )
                })?;
            if !state.config.printers.contains_key(target) {
                return Err(PrintGuardError::BadRequest(format!(
                    "redirect rule references unknown target printer '{target}'"
                )));
            }
        }
        other => {
            return Err(PrintGuardError::BadRequest(format!(
                "invalid action_type '{other}' (expected forward|redirect|hold|block)"
            )));
        }
    }

    let rule = RoutingRule {
        id: rule_id.to_string(),
        priority: req.priority,
        enabled: req.enabled,
        match_queue: clean_opt(req.match_queue),
        match_node_cidr: clean_opt(req.match_node_cidr),
        match_user: clean_opt(req.match_user),
        match_format: clean_opt(req.match_format),
        action_type: req.action_type,
        action_target: clean_opt(req.action_target),
        action_reason: clean_opt(req.action_reason),
        updated_at: Utc::now().to_rfc3339(),
    };

    state.audit.upsert_rule(rule.clone(), &actor.0).await?;
    state.reload_policy().await?;
    Ok((StatusCode::OK, Json(json!({ "rule": rule }))).into_response())
}

pub async fn delete_rule(
    State(state): State<AppState>,
    Extension(actor): Extension<AdminActor>,
    Path(id): Path<String>,
) -> Result<Response, PrintGuardError> {
    let deleted = state.audit.delete_rule(&id, &actor.0).await?;
    if !deleted {
        return Err(PrintGuardError::NotFound(format!("rule '{id}' not found")));
    }
    state.reload_policy().await?;
    Ok(Json(json!({ "deleted": true, "id": id })).into_response())
}

pub async fn list_printers(State(state): State<AppState>) -> Result<Response, PrintGuardError> {
    let overrides = state.audit.list_queue_overrides().await?;
    Ok(Json(json!({
        "printers": state.config.printers,
        "queues": state.config.queues,
        "overrides": overrides,
    }))
    .into_response())
}

#[derive(Debug, Deserialize)]
pub struct QueueRouteRequest {
    pub override_target_printer: Option<String>,
}

pub async fn set_queue_route(
    State(state): State<AppState>,
    Extension(actor): Extension<AdminActor>,
    Path(queue): Path<String>,
    Json(req): Json<QueueRouteRequest>,
) -> Result<Response, PrintGuardError> {
    if !state.config.queues.contains_key(&queue) {
        return Err(PrintGuardError::NotFound(format!(
            "queue '{queue}' not found"
        )));
    }
    let cleaned_target = clean_opt(req.override_target_printer);
    if let Some(ref target) = cleaned_target
        && !state.config.printers.contains_key(target)
    {
        return Err(PrintGuardError::BadRequest(format!(
            "unknown override_target_printer '{target}'"
        )));
    }

    state
        .audit
        .set_queue_override(&queue, cleaned_target.clone(), &actor.0)
        .await?;
    state.reload_policy().await?;

    Ok(Json(json!({
        "queue": queue,
        "override_target_printer": cleaned_target,
    }))
    .into_response())
}

fn clean_opt(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        let trimmed = s.trim().to_string();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    })
}

fn ext_for_format(doc_format: &str) -> &'static str {
    match doc_format {
        "pdf" => "pdf",
        "pjl+pdf" => "prn",
        "postscript" => "ps",
        "pcl" => "pcl",
        "plaintext" => "txt",
        _ => "bin",
    }
}
