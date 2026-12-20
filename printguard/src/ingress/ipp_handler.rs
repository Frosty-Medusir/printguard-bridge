use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde_json::json;
use tracing::{debug, warn};

use crate::crypto::deterministic_queue_uuid;
use crate::pipeline::{IncomingJob, PrintPipeline};
use crate::protocol::ipp::{
    IppAttribute, IppAttributeGroup, IppMessage, IppValue, decode_ipp_header, encode_ipp_message,
    ops, status, tags,
};
use crate::state::{AppState, PendingIppSession};
use crate::storage::models::{JobFilter, JobRecord, NewJobEvent};

/// Hard cap on concurrent uncommitted IPP `Create-Job` sessions to prevent LAN memory exhaustion.
pub const MAX_PENDING_IPP_SESSIONS: usize = 64;

fn max_aggregate_pending_bytes(max_job_bytes: usize) -> usize {
    max_job_bytes.saturating_mul(2)
}

pub async fn handle_ipp_post(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(queue): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let max_bytes = state.config.limits.max_job_bytes;
    let raw_bytes = match to_bytes(body, max_bytes).await {
        Ok(b) => b,
        Err(err) => {
            warn!(queue = %queue, error = %err, "IPP body exceeded limit or failed read");
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("IPP payload exceeds limit ({max_bytes} bytes)"),
            )
                .into_response();
        }
    };

    let msg = match decode_ipp_header(&raw_bytes) {
        Ok(m) => m,
        Err(err) => {
            warn!(queue = %queue, error = %err, "malformed IPP frame");
            let resp = IppMessage::response(1, 1, status::CLIENT_ERROR_BAD_REQUEST, 0)
                .with_status_message(format!("malformed IPP request: {err}"));
            return ipp_http_response(&resp);
        }
    };

    let (resp_maj, resp_min) = negotiate_version(msg.version_major, msg.version_minor);

    if !state.config.queues.contains_key(&queue) {
        let resp = IppMessage::response(
            resp_maj,
            resp_min,
            status::CLIENT_ERROR_NOT_FOUND,
            msg.request_id,
        )
        .with_status_message(format!("queue '{queue}' not found"));
        return ipp_http_response(&resp);
    }

    let peer_ip = extract_client_ip(peer, &headers, state.config.server.trust_proxy_headers);
    let printer_uri = build_printer_uri(&state, &headers, &queue);
    let payload = &raw_bytes[msg.payload_offset..];

    debug!(
        queue = %queue,
        op = format!("0x{:04x}", msg.code),
        req_id = msg.request_id,
        peer = %peer_ip,
        payload_len = payload.len(),
        "handling IPP request"
    );

    let resp = match msg.code {
        ops::GET_PRINTER_ATTRIBUTES => {
            handle_get_printer_attributes(&state, &queue, &printer_uri, &msg, resp_maj, resp_min)
                .await
        }
        ops::VALIDATE_JOB => handle_validate_job(&state, &queue, &msg, resp_maj, resp_min),
        ops::PRINT_JOB => {
            handle_print_job(
                &state,
                &queue,
                &printer_uri,
                peer_ip,
                &msg,
                payload,
                resp_maj,
                resp_min,
            )
            .await
        }
        ops::CREATE_JOB => {
            handle_create_job(
                &state,
                &queue,
                &printer_uri,
                peer_ip,
                &msg,
                resp_maj,
                resp_min,
            )
            .await
        }
        ops::SEND_DOCUMENT => {
            handle_send_document(
                &state,
                &queue,
                &printer_uri,
                &msg,
                payload,
                resp_maj,
                resp_min,
            )
            .await
        }
        ops::GET_JOB_ATTRIBUTES => {
            handle_get_job_attributes(&state, &queue, &printer_uri, &msg, resp_maj, resp_min).await
        }
        ops::GET_JOBS => {
            handle_get_jobs(&state, &queue, &printer_uri, &msg, resp_maj, resp_min).await
        }
        ops::CANCEL_JOB => handle_cancel_job(&state, &msg, resp_maj, resp_min).await,
        other => IppMessage::response(
            resp_maj,
            resp_min,
            status::SERVER_ERROR_OPERATION_NOT_SUPPORTED,
            msg.request_id,
        )
        .with_status_message(format!("operation 0x{other:04x} is not supported")),
    };

    ipp_http_response(&resp)
}

fn negotiate_version(maj: u8, min: u8) -> (u8, u8) {
    match (maj, min) {
        (1, 0) | (1, 1) | (2, 0) => (maj, min),
        _ => (1, 1),
    }
}

fn extract_client_ip(peer: SocketAddr, headers: &HeaderMap, trust_proxy: bool) -> IpAddr {
    if trust_proxy
        && let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = xff.split(',').next()
        && let Ok(parsed) = first.trim().parse::<IpAddr>()
    {
        return parsed;
    }
    peer.ip()
}

fn build_printer_uri(state: &AppState, headers: &HeaderMap, queue: &str) -> String {
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok())
        && !host.trim().is_empty()
    {
        return format!("ipp://{host}/ipp/print/{queue}");
    }
    let base = state.config.server.public_base_url.trim_end_matches('/');
    let host_part = base
        .strip_prefix("https://")
        .or_else(|| base.strip_prefix("http://"))
        .unwrap_or(base);
    format!("ipp://{host_part}/ipp/print/{queue}")
}

fn ipp_http_response(msg: &IppMessage) -> Response {
    let body = encode_ipp_message(msg, &[]);
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/ipp"),
    );
    resp
}

async fn handle_get_printer_attributes(
    state: &AppState,
    queue: &str,
    printer_uri: &str,
    msg: &IppMessage,
    maj: u8,
    min: u8,
) -> IppMessage {
    let Some(qcfg) = state.config.queues.get(queue) else {
        return IppMessage::response(maj, min, status::CLIENT_ERROR_NOT_FOUND, msg.request_id);
    };

    let queued_count = state.audit.count_queued_jobs(queue).await.unwrap_or(0);
    let requested = msg.requested_attributes();
    let include_all = requested.is_empty() || requested.contains(&"all");
    let want = |name: &str| include_all || requested.contains(&name);

    let mut group = IppAttributeGroup::new(tags::PRINTER_ATTRIBUTES);

    let all_attrs = vec![
        IppAttribute::single("printer-uri-supported", IppValue::string(tags::URI, printer_uri)),
        IppAttribute::single("uri-security-supported", IppValue::string(tags::KEYWORD, "none")),
        IppAttribute::single(
            "uri-authentication-supported",
            IppValue::string(tags::KEYWORD, "requesting-user-name"),
        ),
        IppAttribute::single(
            "printer-name",
            IppValue::string(tags::NAME_WITHOUT_LANGUAGE, &qcfg.display_name),
        ),
        IppAttribute::single(
            "printer-info",
            IppValue::string(tags::TEXT_WITHOUT_LANGUAGE, &qcfg.info),
        ),
        IppAttribute::single(
            "printer-location",
            IppValue::string(tags::TEXT_WITHOUT_LANGUAGE, &qcfg.location),
        ),
        IppAttribute::single(
            "printer-make-and-model",
            IppValue::string(
                tags::TEXT_WITHOUT_LANGUAGE,
                "PrintGuard Institutional IPP Everywhere Gateway",
            ),
        ),
        IppAttribute::single("printer-state", IppValue::Enum(3)), // 3 = idle
        IppAttribute::single("printer-state-reasons", IppValue::string(tags::KEYWORD, "none")),
        IppAttribute::single("printer-is-accepting-jobs", IppValue::Boolean(true)),
        IppAttribute::single("queued-job-count", IppValue::Integer(queued_count)),
        IppAttribute::multi(
            "ipp-versions-supported",
            vec![
                IppValue::string(tags::KEYWORD, "1.1"),
                IppValue::string(tags::KEYWORD, "2.0"),
            ],
        ),
        IppAttribute::multi(
            "operations-supported",
            vec![
                IppValue::Enum(i32::from(ops::PRINT_JOB)),
                IppValue::Enum(i32::from(ops::VALIDATE_JOB)),
                IppValue::Enum(i32::from(ops::CREATE_JOB)),
                IppValue::Enum(i32::from(ops::SEND_DOCUMENT)),
                IppValue::Enum(i32::from(ops::CANCEL_JOB)),
                IppValue::Enum(i32::from(ops::GET_JOB_ATTRIBUTES)),
                IppValue::Enum(i32::from(ops::GET_JOBS)),
                IppValue::Enum(i32::from(ops::GET_PRINTER_ATTRIBUTES)),
            ],
        ),
        IppAttribute::single("charset-configured", IppValue::string(tags::CHARSET, "utf-8")),
        IppAttribute::multi(
            "charset-supported",
            vec![IppValue::string(tags::CHARSET, "utf-8")],
        ),
        IppAttribute::single(
            "natural-language-configured",
            IppValue::string(tags::NATURAL_LANGUAGE, "en"),
        ),
        IppAttribute::multi(
            "generated-natural-language-supported",
            vec![IppValue::string(tags::NATURAL_LANGUAGE, "en")],
        ),
        IppAttribute::single(
            "document-format-default",
            IppValue::string(tags::MIME_MEDIA_TYPE, "application/pdf"),
        ),
        IppAttribute::multi(
            "document-format-supported",
            vec![
                IppValue::string(tags::MIME_MEDIA_TYPE, "application/pdf"),
                IppValue::string(tags::MIME_MEDIA_TYPE, "application/octet-stream"),
            ],
        ),
        IppAttribute::multi(
            "compression-supported",
            vec![IppValue::string(tags::KEYWORD, "none")],
        ),
        IppAttribute::single(
            "pdl-override-supported",
            IppValue::string(tags::KEYWORD, "attempted"),
        ),
        IppAttribute::single("color-supported", IppValue::Boolean(true)),
        IppAttribute::single("sides-default", IppValue::string(tags::KEYWORD, "one-sided")),
        IppAttribute::multi(
            "sides-supported",
            vec![
                IppValue::string(tags::KEYWORD, "one-sided"),
                IppValue::string(tags::KEYWORD, "two-sided-long-edge"),
                IppValue::string(tags::KEYWORD, "two-sided-short-edge"),
            ],
        ),
        IppAttribute::single(
            "media-default",
            IppValue::string(tags::KEYWORD, &qcfg.default_media),
        ),
        IppAttribute::multi(
            "media-supported",
            vec![
                IppValue::string(tags::KEYWORD, "iso_a4_210x297mm"),
                IppValue::string(tags::KEYWORD, "na_letter_8.5x11in"),
                IppValue::string(tags::KEYWORD, "na_legal_8.5x14in"),
            ],
        ),
        IppAttribute::single("copies-default", IppValue::Integer(1)),
        IppAttribute::single("copies-supported", IppValue::RangeOfInteger(1, 99)),
        IppAttribute::single("printer-up-time", IppValue::Integer(state.uptime_secs())),
        IppAttribute::single(
            "printer-uuid",
            IppValue::string(tags::URI, format!("urn:uuid:{}", deterministic_queue_uuid(queue))),
        ),
    ];

    for attr in all_attrs {
        if want(&attr.name) {
            group.push(attr);
        }
    }

    let mut resp = IppMessage::response(maj, min, status::SUCCESSFUL_OK, msg.request_id);
    resp.add_group(group);
    resp
}

fn handle_validate_job(
    state: &AppState,
    queue: &str,
    msg: &IppMessage,
    maj: u8,
    min: u8,
) -> IppMessage {
    let Some(qcfg) = state.config.queues.get(queue) else {
        return IppMessage::response(maj, min, status::CLIENT_ERROR_NOT_FOUND, msg.request_id);
    };
    if let Some(fmt) = msg.operation_attr_str("document-format") {
        let supported = matches!(
            fmt.to_ascii_lowercase().as_str(),
            "application/pdf"
                | "application/octet-stream"
                | "application/postscript"
                | "application/vnd.hp-pcl"
                | "text/plain"
        );
        if !supported || (qcfg.strict_pdf_only && !fmt.eq_ignore_ascii_case("application/pdf") && !fmt.eq_ignore_ascii_case("application/octet-stream")) {
            return IppMessage::response(
                maj,
                min,
                status::CLIENT_ERROR_DOCUMENT_FORMAT_NOT_SUPPORTED,
                msg.request_id,
            )
            .with_status_message(format!("unsupported document-format '{fmt}'"));
        }
    }
    IppMessage::response(maj, min, status::SUCCESSFUL_OK, msg.request_id)
}

#[allow(clippy::too_many_arguments)]
async fn handle_print_job(
    state: &AppState,
    queue: &str,
    printer_uri: &str,
    peer_ip: IpAddr,
    msg: &IppMessage,
    payload: &[u8],
    maj: u8,
    min: u8,
) -> IppMessage {
    if payload.is_empty() {
        return IppMessage::response(maj, min, status::CLIENT_ERROR_BAD_REQUEST, msg.request_id)
            .with_status_message("Print-Job request contained empty document payload");
    }

    let user_name = msg
        .operation_attr_str("requesting-user-name")
        .map(str::to_string)
        .or_else(|| Some("anonymous".to_string()));
    let doc_title = msg
        .operation_attr_str("job-name")
        .map(str::to_string)
        .or_else(|| Some("Untitled IPP Job".to_string()));
    let copies = msg.job_attr_i32("copies").unwrap_or(1).clamp(1, 99);

    let incoming = IncomingJob {
        source_protocol: "ipp",
        source_queue: queue.to_string(),
        node_ip: peer_ip,
        user_name,
        doc_title,
        copies,
        raw_bytes: payload.to_vec(),
        preallocated_ipp_job_id: None,
    };

    match PrintPipeline::process_job(state, incoming).await {
        Ok(outcome) => {
            if outcome.was_blocked {
                let mut resp = IppMessage::response(
                    maj,
                    min,
                    status::CLIENT_ERROR_NOT_AUTHORIZED,
                    msg.request_id,
                )
                .with_status_message(
                    outcome
                        .job
                        .delivery_error
                        .clone()
                        .unwrap_or_else(|| "print job blocked by policy".to_string()),
                );
                resp.add_group(job_attributes_group(&outcome.job, printer_uri));
                resp
            } else {
                let mut resp =
                    IppMessage::response(maj, min, status::SUCCESSFUL_OK, msg.request_id);
                resp.add_group(job_attributes_group(&outcome.job, printer_uri));
                resp
            }
        }
        Err(err) => IppMessage::response(
            maj,
            min,
            status::SERVER_ERROR_INTERNAL,
            msg.request_id,
        )
        .with_status_message(err.to_string()),
    }
}

async fn handle_create_job(
    state: &AppState,
    queue: &str,
    printer_uri: &str,
    peer_ip: IpAddr,
    msg: &IppMessage,
    maj: u8,
    min: u8,
) -> IppMessage {
    prune_expired_sessions(state);

    // Enforce hard concurrent session cap before allocating an IPP job ID
    if let Ok(map) = state.pending_ipp_sessions.lock()
        && map.len() >= MAX_PENDING_IPP_SESSIONS
    {
        return IppMessage::response(maj, min, status::SERVER_ERROR_BUSY, msg.request_id)
            .with_status_message(format!(
                "maximum concurrent pending IPP sessions ({MAX_PENDING_IPP_SESSIONS}) reached"
            ));
    }

    let ipp_job_id = match state.audit.next_ipp_job_id().await {
        Ok(id) => id,
        Err(err) => {
            return IppMessage::response(maj, min, status::SERVER_ERROR_INTERNAL, msg.request_id)
                .with_status_message(err.to_string());
        }
    };

    let user_name = msg
        .operation_attr_str("requesting-user-name")
        .unwrap_or("anonymous")
        .to_string();
    let doc_title = msg
        .operation_attr_str("job-name")
        .unwrap_or("Untitled IPP Job")
        .to_string();
    let copies = msg.job_attr_i32("copies").unwrap_or(1).clamp(1, 99);
    let doc_format = msg
        .operation_attr_str("document-format")
        .map(str::to_string);

    let session = PendingIppSession {
        ipp_job_id,
        queue: queue.to_string(),
        peer_ip,
        user_name: user_name.clone(),
        doc_title: doc_title.clone(),
        copies,
        doc_format,
        accumulated_bytes: Vec::new(),
        created_at: Instant::now(),
    };

    if let Ok(mut map) = state.pending_ipp_sessions.lock() {
        if map.len() >= MAX_PENDING_IPP_SESSIONS {
            return IppMessage::response(maj, min, status::SERVER_ERROR_BUSY, msg.request_id)
                .with_status_message(format!(
                    "maximum concurrent pending IPP sessions ({MAX_PENDING_IPP_SESSIONS}) reached"
                ));
        }
        map.insert(ipp_job_id, session);
    } else {
        return IppMessage::response(maj, min, status::SERVER_ERROR_INTERNAL, msg.request_id);
    }

    let mut group = IppAttributeGroup::new(tags::JOB_ATTRIBUTES);
    group.push(IppAttribute::single("job-id", IppValue::Integer(ipp_job_id)));
    group.push(IppAttribute::single(
        "job-uri",
        IppValue::string(tags::URI, format!("{printer_uri}/{ipp_job_id}")),
    ));
    group.push(IppAttribute::single("job-state", IppValue::Enum(4))); // 4 = pending-held
    group.push(IppAttribute::single(
        "job-state-reasons",
        IppValue::string(tags::KEYWORD, "job-data-insufficient"),
    ));
    group.push(IppAttribute::single(
        "job-name",
        IppValue::string(tags::NAME_WITHOUT_LANGUAGE, doc_title),
    ));
    group.push(IppAttribute::single(
        "job-originating-user-name",
        IppValue::string(tags::NAME_WITHOUT_LANGUAGE, user_name),
    ));

    let mut resp = IppMessage::response(maj, min, status::SUCCESSFUL_OK, msg.request_id);
    resp.add_group(group);
    resp
}

async fn handle_send_document(
    state: &AppState,
    queue: &str,
    printer_uri: &str,
    msg: &IppMessage,
    payload: &[u8],
    maj: u8,
    min: u8,
) -> IppMessage {
    prune_expired_sessions(state);

    let Some(ipp_job_id) = extract_ipp_job_id(msg) else {
        return IppMessage::response(maj, min, status::CLIENT_ERROR_BAD_REQUEST, msg.request_id)
            .with_status_message("Send-Document requires job-id or job-uri");
    };

    // Per RFC 8011 compatibility, default last-document to true if omitted
    let last_document = msg.operation_attr_bool("last-document").unwrap_or(true);
    let max_bytes = state.config.limits.max_job_bytes;
    let max_total_bytes = max_aggregate_pending_bytes(max_bytes);

    let completed_session = {
        let Ok(mut map) = state.pending_ipp_sessions.lock() else {
            return IppMessage::response(maj, min, status::SERVER_ERROR_INTERNAL, msg.request_id);
        };
        let total_buffered: usize = map
            .values()
            .map(|s| s.accumulated_bytes.len())
            .fold(0usize, |acc, n| acc.saturating_add(n));
        let Some(sess) = map.get_mut(&ipp_job_id) else {
            return IppMessage::response(maj, min, status::CLIENT_ERROR_NOT_FOUND, msg.request_id)
                .with_status_message(format!("pending IPP job {ipp_job_id} not found"));
        };
        if sess.queue != queue {
            return IppMessage::response(maj, min, status::CLIENT_ERROR_NOT_FOUND, msg.request_id)
                .with_status_message(format!("job {ipp_job_id} does not belong to queue '{queue}'"));
        }
        if sess.accumulated_bytes.len().saturating_add(payload.len()) > max_bytes {
            map.remove(&ipp_job_id);
            return IppMessage::response(maj, min, status::CLIENT_ERROR_BAD_REQUEST, msg.request_id)
                .with_status_message("accumulated Send-Document payload exceeds max_job_bytes");
        }
        if total_buffered.saturating_add(payload.len()) > max_total_bytes {
            return IppMessage::response(maj, min, status::SERVER_ERROR_BUSY, msg.request_id)
                .with_status_message("aggregate pending IPP session buffer limit exceeded");
        }
        sess.accumulated_bytes.extend_from_slice(payload);

        if last_document {
            map.remove(&ipp_job_id)
        } else {
            None
        }
    };

    if let Some(sess) = completed_session {
        let incoming = IncomingJob {
            source_protocol: "ipp",
            source_queue: sess.queue,
            node_ip: sess.peer_ip,
            user_name: Some(sess.user_name),
            doc_title: Some(sess.doc_title),
            copies: sess.copies,
            raw_bytes: sess.accumulated_bytes,
            preallocated_ipp_job_id: Some(sess.ipp_job_id),
        };
        match PrintPipeline::process_job(state, incoming).await {
            Ok(outcome) => {
                if outcome.was_blocked {
                    let mut resp = IppMessage::response(
                        maj,
                        min,
                        status::CLIENT_ERROR_NOT_AUTHORIZED,
                        msg.request_id,
                    )
                    .with_status_message(
                        outcome
                            .job
                            .delivery_error
                            .clone()
                            .unwrap_or_else(|| "print job blocked by policy".to_string()),
                    );
                    resp.add_group(job_attributes_group(&outcome.job, printer_uri));
                    resp
                } else {
                    let mut resp =
                        IppMessage::response(maj, min, status::SUCCESSFUL_OK, msg.request_id);
                    resp.add_group(job_attributes_group(&outcome.job, printer_uri));
                    resp
                }
            }
            Err(err) => {
                IppMessage::response(maj, min, status::SERVER_ERROR_INTERNAL, msg.request_id)
                    .with_status_message(err.to_string())
            }
        }
    } else {
        // Intermediate Send-Document chunk accepted
        let mut group = IppAttributeGroup::new(tags::JOB_ATTRIBUTES);
        group.push(IppAttribute::single("job-id", IppValue::Integer(ipp_job_id)));
        group.push(IppAttribute::single(
            "job-uri",
            IppValue::string(tags::URI, format!("{printer_uri}/{ipp_job_id}")),
        ));
        group.push(IppAttribute::single("job-state", IppValue::Enum(4)));
        group.push(IppAttribute::single(
            "job-state-reasons",
            IppValue::string(tags::KEYWORD, "job-incoming"),
        ));
        let mut resp = IppMessage::response(maj, min, status::SUCCESSFUL_OK, msg.request_id);
        resp.add_group(group);
        resp
    }
}

async fn handle_get_job_attributes(
    state: &AppState,
    _queue: &str,
    printer_uri: &str,
    msg: &IppMessage,
    maj: u8,
    min: u8,
) -> IppMessage {
    prune_expired_sessions(state);

    let Some(ipp_job_id) = extract_ipp_job_id(msg) else {
        return IppMessage::response(maj, min, status::CLIENT_ERROR_BAD_REQUEST, msg.request_id)
            .with_status_message("Get-Job-Attributes requires job-id or job-uri");
    };

    if let Ok(map) = state.pending_ipp_sessions.lock()
        && let Some(sess) = map.get(&ipp_job_id)
    {
        let mut resp = IppMessage::response(maj, min, status::SUCCESSFUL_OK, msg.request_id);
        resp.add_group(pending_session_attributes_group(sess, printer_uri));
        return resp;
    }

    match state.audit.get_job_by_ipp_id(ipp_job_id).await {
        Ok(Some(job)) => {
            let mut resp = IppMessage::response(maj, min, status::SUCCESSFUL_OK, msg.request_id);
            resp.add_group(job_attributes_group(&job, printer_uri));
            resp
        }
        Ok(None) => IppMessage::response(maj, min, status::CLIENT_ERROR_NOT_FOUND, msg.request_id)
            .with_status_message(format!("job {ipp_job_id} not found")),
        Err(err) => IppMessage::response(maj, min, status::SERVER_ERROR_INTERNAL, msg.request_id)
            .with_status_message(err.to_string()),
    }
}

async fn handle_get_jobs(
    state: &AppState,
    queue: &str,
    printer_uri: &str,
    msg: &IppMessage,
    maj: u8,
    min: u8,
) -> IppMessage {
    prune_expired_sessions(state);

    let which = msg
        .operation_attr_str("which-jobs")
        .unwrap_or("not-completed");
    let limit = msg.operation_attr_i32("limit").map(i64::from).unwrap_or(50);

    let jobs = match state
        .audit
        .list_jobs(JobFilter {
            queue: Some(queue.to_string()),
            limit: Some(limit.clamp(1, 200)),
            ..JobFilter::default()
        })
        .await
    {
        Ok(j) => j,
        Err(err) => {
            return IppMessage::response(maj, min, status::SERVER_ERROR_INTERNAL, msg.request_id)
                .with_status_message(err.to_string());
        }
    };

    let mut resp = IppMessage::response(maj, min, status::SUCCESSFUL_OK, msg.request_id);

    if which == "not-completed" || which == "all" {
        let pending_list: Vec<PendingIppSession> = state
            .pending_ipp_sessions
            .lock()
            .map(|m| {
                m.values()
                    .filter(|s| s.queue == queue)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        for sess in pending_list {
            resp.add_group(pending_session_attributes_group(&sess, printer_uri));
        }
    }

    for job in jobs {
        let is_completed = matches!(
            job.delivery_status.as_str(),
            "delivered" | "cancelled" | "blocked" | "failed"
        );
        let include = match which {
            "completed" => is_completed,
            "all" => true,
            _ => !is_completed,
        };
        if include {
            resp.add_group(job_attributes_group(&job, printer_uri));
        }
    }

    resp
}

async fn handle_cancel_job(
    state: &AppState,
    msg: &IppMessage,
    maj: u8,
    min: u8,
) -> IppMessage {
    prune_expired_sessions(state);

    let Some(ipp_job_id) = extract_ipp_job_id(msg) else {
        return IppMessage::response(maj, min, status::CLIENT_ERROR_BAD_REQUEST, msg.request_id)
            .with_status_message("Cancel-Job requires job-id or job-uri");
    };

    // First check pending uncommitted Create-Job sessions
    if let Ok(mut map) = state.pending_ipp_sessions.lock()
        && map.remove(&ipp_job_id).is_some()
    {
        return IppMessage::response(maj, min, status::SUCCESSFUL_OK, msg.request_id)
            .with_status_message(format!("pending job {ipp_job_id} cancelled"));
    }

    let actor = format!(
        "ipp:{}",
        msg.operation_attr_str("requesting-user-name")
            .unwrap_or("anonymous")
    );

    match state.audit.get_job_by_ipp_id(ipp_job_id).await {
        Ok(Some(job)) => {
            if !matches!(job.delivery_status.as_str(), "held" | "pending") {
                return IppMessage::response(
                    maj,
                    min,
                    status::CLIENT_ERROR_NOT_POSSIBLE,
                    msg.request_id,
                )
                .with_status_message(format!(
                    "job {ipp_job_id} is already in terminal state '{}'",
                    job.delivery_status
                ));
            }
            let ev = NewJobEvent {
                job_id: job.id.clone(),
                event_time: Utc::now().to_rfc3339(),
                event_type: "cancelled".to_string(),
                actor,
                details_json: Some(json!({ "via": "ipp_cancel_job" }).to_string()),
            };
            match state
                .audit
                .update_delivery(&job.id, None, "cancelled", Some("Cancelled via IPP".to_string()), ev)
                .await
            {
                Ok(()) => IppMessage::response(maj, min, status::SUCCESSFUL_OK, msg.request_id),
                Err(err) => {
                    IppMessage::response(maj, min, status::SERVER_ERROR_INTERNAL, msg.request_id)
                        .with_status_message(err.to_string())
                }
            }
        }
        Ok(None) => IppMessage::response(maj, min, status::CLIENT_ERROR_NOT_FOUND, msg.request_id)
            .with_status_message(format!("job {ipp_job_id} not found")),
        Err(err) => IppMessage::response(maj, min, status::SERVER_ERROR_INTERNAL, msg.request_id)
            .with_status_message(err.to_string()),
    }
}

fn extract_ipp_job_id(msg: &IppMessage) -> Option<i32> {
    if let Some(id) = msg.operation_attr_i32("job-id") {
        return Some(id);
    }
    if let Some(uri) = msg.operation_attr_str("job-uri")
        && let Some(last) = uri.trim_end_matches('/').rsplit('/').next()
        && let Ok(parsed) = last.parse::<i32>()
    {
        return Some(parsed);
    }
    None
}

fn prune_expired_sessions(state: &AppState) {
    let ttl = Duration::from_secs(state.config.limits.ipp_session_ttl_secs.max(10));
    if let Ok(mut map) = state.pending_ipp_sessions.lock() {
        map.retain(|_, sess| sess.created_at.elapsed() < ttl);
    }
}

fn map_delivery_status_to_ipp(status_str: &str) -> (i32, &'static str) {
    match status_str {
        "delivered" => (9, "job-completed-successfully"),
        "held" => (4, "job-hold-until-specified"),
        "pending" => (3, "none"),
        "cancelled" => (7, "job-canceled-by-user"),
        "blocked" => (8, "aborted-by-system"),
        "failed" => (8, "job-completed-with-errors"),
        _ => (3, "none"),
    }
}

fn job_attributes_group(job: &JobRecord, printer_uri: &str) -> IppAttributeGroup {
    let (state_enum, state_reason) = map_delivery_status_to_ipp(&job.delivery_status);
    let mut group = IppAttributeGroup::new(tags::JOB_ATTRIBUTES);
    group.push(IppAttribute::single("job-id", IppValue::Integer(job.ipp_job_id)));
    group.push(IppAttribute::single(
        "job-uri",
        IppValue::string(tags::URI, format!("{printer_uri}/{}", job.ipp_job_id)),
    ));
    group.push(IppAttribute::single(
        "job-printer-uri",
        IppValue::string(tags::URI, printer_uri),
    ));
    group.push(IppAttribute::single(
        "job-name",
        IppValue::string(tags::NAME_WITHOUT_LANGUAGE, &job.doc_title),
    ));
    group.push(IppAttribute::single(
        "job-originating-user-name",
        IppValue::string(tags::NAME_WITHOUT_LANGUAGE, &job.user_name),
    ));
    group.push(IppAttribute::single("job-state", IppValue::Enum(state_enum)));
    group.push(IppAttribute::single(
        "job-state-reasons",
        IppValue::string(tags::KEYWORD, state_reason),
    ));
    group
}

fn pending_session_attributes_group(
    sess: &PendingIppSession,
    printer_uri: &str,
) -> IppAttributeGroup {
    let mut group = IppAttributeGroup::new(tags::JOB_ATTRIBUTES);
    group.push(IppAttribute::single(
        "job-id",
        IppValue::Integer(sess.ipp_job_id),
    ));
    group.push(IppAttribute::single(
        "job-uri",
        IppValue::string(tags::URI, format!("{printer_uri}/{}", sess.ipp_job_id)),
    ));
    group.push(IppAttribute::single(
        "job-printer-uri",
        IppValue::string(tags::URI, printer_uri),
    ));
    group.push(IppAttribute::single(
        "job-name",
        IppValue::string(tags::NAME_WITHOUT_LANGUAGE, &sess.doc_title),
    ));
    group.push(IppAttribute::single(
        "job-originating-user-name",
        IppValue::string(tags::NAME_WITHOUT_LANGUAGE, &sess.user_name),
    ));
    group.push(IppAttribute::single("job-state", IppValue::Enum(4)));
    group.push(IppAttribute::single(
        "job-state-reasons",
        IppValue::string(tags::KEYWORD, "job-data-insufficient"),
    ));
    group
}
