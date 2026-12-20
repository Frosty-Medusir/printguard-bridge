use serde::{Deserialize, Serialize};

use crate::config::StaticRuleConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRecord {
    pub id: String,
    pub ipp_job_id: i32,
    pub received_at: String,
    pub node_ip: String,
    pub node_hostname: Option<String>,
    pub user_name: String,
    pub doc_title: String,
    pub source_protocol: String,
    pub source_queue: String,
    pub doc_format: String,
    pub copies: i32,
    pub original_bytes: i64,
    pub stamped_bytes: Option<i64>,
    pub page_count: Option<i32>,
    pub original_sha256: String,
    pub stamped_sha256: Option<String>,
    pub qr_payload: Option<String>,
    pub stamp_status: String,
    pub stamp_error: Option<String>,
    pub policy_applied: String,
    pub routed_target_printer: Option<String>,
    pub delivery_status: String,
    pub delivery_error: Option<String>,
    pub original_archive_path: String,
    pub stamped_archive_path: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobEvent {
    pub id: i64,
    pub job_id: String,
    pub event_time: String,
    pub event_type: String,
    pub actor: String,
    pub details_json: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewJobEvent {
    pub job_id: String,
    pub event_time: String,
    pub event_type: String,
    pub actor: String,
    pub details_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingRule {
    pub id: String,
    pub priority: i32,
    pub enabled: bool,
    pub match_queue: Option<String>,
    pub match_node_cidr: Option<String>,
    pub match_user: Option<String>,
    pub match_format: Option<String>,
    pub action_type: String,
    pub action_target: Option<String>,
    pub action_reason: Option<String>,
    pub updated_at: String,
}

impl RoutingRule {
    pub fn from_static(rule: &StaticRuleConfig, now: &str) -> Self {
        Self {
            id: rule.id.clone(),
            priority: rule.priority,
            enabled: rule.enabled,
            match_queue: rule.match_queue.clone(),
            match_node_cidr: rule.match_node_cidr.clone(),
            match_user: rule.match_user.clone(),
            match_format: rule.match_format.clone(),
            action_type: rule.action.clone(),
            action_target: rule.target_printer.clone(),
            action_reason: rule.reason.clone(),
            updated_at: now.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueOverride {
    pub queue_name: String,
    pub override_target_printer: Option<String>,
    pub updated_by: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminEvent {
    pub id: i64,
    pub event_time: String,
    pub actor: String,
    pub action: String,
    pub details_json: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct JobFilter {
    pub node_ip: Option<String>,
    pub user: Option<String>,
    pub queue: Option<String>,
    pub status: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatsSummary {
    pub total_jobs: i64,
    pub stamped_jobs: i64,
    pub delivered_jobs: i64,
    pub held_jobs: i64,
    pub blocked_jobs: i64,
    pub failed_jobs: i64,
    pub cancelled_jobs: i64,
}
