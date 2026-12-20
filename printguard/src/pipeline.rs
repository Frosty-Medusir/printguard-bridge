use std::net::IpAddr;

use chrono::Utc;
use serde_json::json;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::crypto::{build_verify_url, sha256_hex, sign_job_verification};
use crate::error::PrintGuardError;
use crate::pdf::stamper::{StampRequest, stamp_pdf};
use crate::policy::engine::{PolicyDecision, PolicyEvalInput};
use crate::protocol::pjl::rewrap_pjl;
use crate::protocol::sniff::{DocFormat, sniff_document};
use crate::state::AppState;
use crate::storage::models::{JobRecord, NewJobEvent};
use crate::upstream::{DeliveryRequest, deliver_to_printer};

#[derive(Debug, Clone)]
pub struct IncomingJob {
    pub source_protocol: &'static str, // "ipp" | "raw_tcp"
    pub source_queue: String,
    pub node_ip: IpAddr,
    pub user_name: Option<String>,
    pub doc_title: Option<String>,
    pub copies: i32,
    pub raw_bytes: Vec<u8>,
    pub preallocated_ipp_job_id: Option<i32>,
}

#[derive(Debug, Clone)]
pub struct ProcessedJobOutcome {
    pub job: JobRecord,
    pub was_blocked: bool,
}

pub struct PrintPipeline;

impl PrintPipeline {
    pub async fn process_job(
        state: &AppState,
        incoming: IncomingJob,
    ) -> Result<ProcessedJobOutcome, PrintGuardError> {
        // 1. Validate queue & payload bounds
        let queue_cfg = state
            .config
            .queues
            .get(&incoming.source_queue)
            .ok_or_else(|| {
                PrintGuardError::NotFound(format!("unknown queue '{}'", incoming.source_queue))
            })?;

        if incoming.raw_bytes.is_empty() {
            return Err(PrintGuardError::BadRequest(
                "empty print job payload".to_string(),
            ));
        }
        if incoming.raw_bytes.len() > state.config.limits.max_job_bytes {
            return Err(PrintGuardError::PayloadTooLarge(format!(
                "job payload {} bytes exceeds max_job_bytes ({})",
                incoming.raw_bytes.len(),
                state.config.limits.max_job_bytes
            )));
        }

        // 2. Sniff document format & extract PJL metadata
        let sniff = sniff_document(&incoming.raw_bytes);
        let doc_format = sniff.format.clone();
        let file_ext = doc_format.file_extension();

        let pjl_user = sniff.pjl.as_ref().and_then(|p| p.metadata.username.clone());
        let pjl_title = sniff.pjl.as_ref().and_then(|p| p.metadata.job_name.clone());

        let user_name = incoming
            .user_name
            .filter(|s| !s.trim().is_empty())
            .or(pjl_user)
            .unwrap_or_else(|| "unknown".to_string());
        let doc_title = incoming
            .doc_title
            .filter(|s| !s.trim().is_empty())
            .or(pjl_title)
            .unwrap_or_else(|| "Untitled Print Job".to_string());
        let copies = incoming.copies.clamp(1, 999);

        // 3. IDs, hashing & verification URL
        let now = Utc::now();
        let now_rfc3339 = now.to_rfc3339();
        let job_id = Uuid::new_v4().to_string();
        let ipp_job_id = match incoming.preallocated_ipp_job_id {
            Some(id) => id,
            None => state.audit.next_ipp_job_id().await?,
        };
        let original_sha256 = sha256_hex(&incoming.raw_bytes);
        let sig = sign_job_verification(
            state.config.crypto.hmac_secret.as_bytes(),
            &job_id,
            &original_sha256,
        );
        let qr_payload = build_verify_url(&state.config.server.public_base_url, &job_id, &sig);
        let caption_text = format!("PG:{} {}", &job_id[..8], now.format("%Y-%m-%d %H:%M"));

        // 4. Archive original bytes atomically
        let original_archive_path = state
            .archive
            .write_artifact(&job_id, "original", file_ext, &incoming.raw_bytes)
            .await?;

        // 5. Semaphore-bounded pure-Rust PDF vector QR stamping
        let mut stamped_bytes_opt: Option<i64> = None;
        let mut stamped_sha256_opt: Option<String> = None;
        let mut stamped_archive_path: Option<String> = None;
        let mut page_count_opt: Option<i32> = None;
        let mut stamp_error: Option<String> = None;
        let mut stamp_succeeded = false;
        let mut delivery_payload: Vec<u8> = incoming.raw_bytes.clone();

        if state.config.qr.enabled
            && doc_format.is_pdf()
            && let Some(pdf_slice) = sniff.pdf_slice
        {
            let permit = state
                .stamp_semaphore
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| {
                    PrintGuardError::Internal("stamping semaphore closed unexpectedly".to_string())
                })?;

            let pdf_owned = pdf_slice.to_vec();
            let stamp_req = StampRequest {
                qr_payload: qr_payload.clone(),
                caption_text,
                config: state.config.qr.clone(),
            };

            let stamp_result =
                tokio::task::spawn_blocking(move || stamp_pdf(&pdf_owned, &stamp_req)).await;
            drop(permit);

            match stamp_result {
                Ok(Ok(out)) => {
                    let final_stamped = match (&doc_format, &sniff.pjl) {
                        (DocFormat::PjlPdf, Some(pjl)) => {
                            rewrap_pjl(pjl.header_bytes, &out.stamped_pdf, pjl.trailer_bytes)
                        }
                        _ => out.stamped_pdf,
                    };
                    let stamped_sha = sha256_hex(&final_stamped);
                    let stamped_path = state
                        .archive
                        .write_artifact(&job_id, "stamped", file_ext, &final_stamped)
                        .await?;

                    stamped_bytes_opt = Some(final_stamped.len() as i64);
                    stamped_sha256_opt = Some(stamped_sha);
                    stamped_archive_path = Some(stamped_path);
                    page_count_opt = Some(out.page_count as i32);
                    stamp_succeeded = true;
                    delivery_payload = final_stamped;
                }
                Ok(Err(err)) => {
                    warn!(job_id = %job_id, error = %err, "PDF QR stamping failed; applying policy fallback");
                    stamp_error = Some(err.to_string());
                }
                Err(join_err) => {
                    error!(job_id = %job_id, error = %join_err, "PDF stamping task join failure");
                    stamp_error = Some(format!("stamping worker error: {join_err}"));
                }
            }
        }

        // 6. Evaluate policy engine
        let decision = state.policy.evaluate(&PolicyEvalInput {
            queue_name: &incoming.source_queue,
            queue_cfg,
            node_ip: incoming.node_ip,
            user_name: &user_name,
            doc_format: &doc_format,
            qr_enabled: state.config.qr.enabled,
            stamp_succeeded,
        });

        let stamp_status = if stamp_succeeded {
            "stamped".to_string()
        } else if !state.config.qr.enabled {
            "disabled".to_string()
        } else if !doc_format.is_pdf() {
            "skipped_non_pdf".to_string()
        } else {
            match &decision {
                PolicyDecision::Hold { .. } => "failed_held".to_string(),
                PolicyDecision::Block { .. } => "failed_blocked".to_string(),
                PolicyDecision::Forward { .. } | PolicyDecision::Redirect { .. } => {
                    "failed_passthrough".to_string()
                }
            }
        };

        let (policy_applied, routed_target_printer, initial_delivery_status, delivery_error_init) =
            match &decision {
                PolicyDecision::Forward {
                    target_printer,
                    policy_applied,
                } => (
                    policy_applied.clone(),
                    Some(target_printer.clone()),
                    "pending".to_string(),
                    None,
                ),
                PolicyDecision::Redirect {
                    target_printer,
                    policy_applied,
                } => (
                    policy_applied.clone(),
                    Some(target_printer.clone()),
                    "pending".to_string(),
                    None,
                ),
                PolicyDecision::Hold {
                    reason,
                    policy_applied,
                } => (
                    policy_applied.clone(),
                    None,
                    "held".to_string(),
                    Some(reason.clone()),
                ),
                PolicyDecision::Block {
                    reason,
                    policy_applied,
                } => (
                    policy_applied.clone(),
                    None,
                    "blocked".to_string(),
                    Some(reason.clone()),
                ),
            };

        let mut initial_events = vec![NewJobEvent {
            job_id: job_id.clone(),
            event_time: now_rfc3339.clone(),
            event_type: "received".to_string(),
            actor: format!("{}:{}", incoming.source_protocol, user_name),
            details_json: Some(
                json!({
                    "node_ip": incoming.node_ip.to_string(),
                    "queue": incoming.source_queue,
                    "format": doc_format.as_str(),
                    "bytes": incoming.raw_bytes.len(),
                })
                .to_string(),
            ),
        }];

        if stamp_succeeded {
            initial_events.push(NewJobEvent {
                job_id: job_id.clone(),
                event_time: Utc::now().to_rfc3339(),
                event_type: "stamped".to_string(),
                actor: "system".to_string(),
                details_json: Some(
                    json!({
                        "page_count": page_count_opt,
                        "stamped_bytes": stamped_bytes_opt,
                    })
                    .to_string(),
                ),
            });
        } else if let Some(ref err_msg) = stamp_error {
            initial_events.push(NewJobEvent {
                job_id: job_id.clone(),
                event_time: Utc::now().to_rfc3339(),
                event_type: "stamp_failed".to_string(),
                actor: "system".to_string(),
                details_json: Some(json!({ "error": err_msg }).to_string()),
            });
        }

        match &decision {
            PolicyDecision::Hold {
                reason,
                policy_applied,
            } => {
                initial_events.push(NewJobEvent {
                    job_id: job_id.clone(),
                    event_time: Utc::now().to_rfc3339(),
                    event_type: "held".to_string(),
                    actor: "system".to_string(),
                    details_json: Some(
                        json!({ "policy": policy_applied, "reason": reason }).to_string(),
                    ),
                });
            }
            PolicyDecision::Block {
                reason,
                policy_applied,
            } => {
                initial_events.push(NewJobEvent {
                    job_id: job_id.clone(),
                    event_time: Utc::now().to_rfc3339(),
                    event_type: "blocked".to_string(),
                    actor: "system".to_string(),
                    details_json: Some(
                        json!({ "policy": policy_applied, "reason": reason }).to_string(),
                    ),
                });
            }
            PolicyDecision::Redirect {
                target_printer,
                policy_applied,
            } => {
                initial_events.push(NewJobEvent {
                    job_id: job_id.clone(),
                    event_time: Utc::now().to_rfc3339(),
                    event_type: "redirected".to_string(),
                    actor: "system".to_string(),
                    details_json: Some(
                        json!({ "policy": policy_applied, "target_printer": target_printer })
                            .to_string(),
                    ),
                });
            }
            PolicyDecision::Forward { .. } => {}
        }

        let mut job = JobRecord {
            id: job_id.clone(),
            ipp_job_id,
            received_at: now_rfc3339.clone(),
            node_ip: incoming.node_ip.to_string(),
            node_hostname: None,
            user_name: user_name.clone(),
            doc_title: doc_title.clone(),
            source_protocol: incoming.source_protocol.to_string(),
            source_queue: incoming.source_queue.clone(),
            doc_format: doc_format.as_str(),
            copies,
            original_bytes: incoming.raw_bytes.len() as i64,
            stamped_bytes: stamped_bytes_opt,
            page_count: page_count_opt,
            original_sha256,
            stamped_sha256: stamped_sha256_opt,
            qr_payload: Some(qr_payload),
            stamp_status,
            stamp_error,
            policy_applied,
            routed_target_printer: routed_target_printer.clone(),
            delivery_status: initial_delivery_status,
            delivery_error: delivery_error_init,
            original_archive_path,
            stamped_archive_path,
            updated_at: now_rfc3339,
        };

        // 7. Persist job + initial events
        state.audit.insert_job(job.clone(), initial_events).await?;

        // 8. Deliver if Forward or Redirect
        let was_blocked = matches!(decision, PolicyDecision::Block { .. });
        if let Some(target_printer) = routed_target_printer {
            let delivery_res = match state.config.printers.get(&target_printer) {
                Some(printer_cfg) => {
                    let req = DeliveryRequest {
                        job_id: &job.id,
                        doc_title: &job.doc_title,
                        user_name: &job.user_name,
                        file_ext,
                        payload: &delivery_payload,
                    };
                    deliver_to_printer(&target_printer, printer_cfg, &req).await
                }
                None => Err(PrintGuardError::UpstreamDelivery {
                    printer: target_printer.clone(),
                    reason: format!("configured target printer '{target_printer}' does not exist"),
                }),
            };

            let ev_time = Utc::now().to_rfc3339();
            match delivery_res {
                Ok(()) => {
                    info!(
                        job_id = %job.id,
                        target = %target_printer,
                        queue = %job.source_queue,
                        "print job delivered"
                    );
                    let ev = NewJobEvent {
                        job_id: job.id.clone(),
                        event_time: ev_time.clone(),
                        event_type: "delivered".to_string(),
                        actor: "system".to_string(),
                        details_json: Some(
                            json!({ "target_printer": target_printer }).to_string(),
                        ),
                    };
                    state
                        .audit
                        .update_delivery(&job.id, Some(target_printer), "delivered", None, ev)
                        .await?;
                    job.delivery_status = "delivered".to_string();
                    job.delivery_error = None;
                    job.updated_at = ev_time;
                }
                Err(err) => {
                    error!(
                        job_id = %job.id,
                        target = %target_printer,
                        error = %err,
                        "upstream delivery failed"
                    );
                    let err_str = err.to_string();
                    let ev = NewJobEvent {
                        job_id: job.id.clone(),
                        event_time: ev_time.clone(),
                        event_type: "failed".to_string(),
                        actor: "system".to_string(),
                        details_json: Some(
                            json!({ "target_printer": target_printer, "error": err_str })
                                .to_string(),
                        ),
                    };
                    state
                        .audit
                        .update_delivery(
                            &job.id,
                            Some(target_printer),
                            "failed",
                            Some(err_str.clone()),
                            ev,
                        )
                        .await?;
                    job.delivery_status = "failed".to_string();
                    job.delivery_error = Some(err_str);
                    job.updated_at = ev_time;
                }
            }
        }

        Ok(ProcessedJobOutcome { job, was_blocked })
    }
}
