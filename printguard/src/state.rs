use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::sync::Semaphore;

use crate::config::AppConfig;
use crate::error::PrintGuardError;
use crate::policy::engine::PolicyEngine;
use crate::storage::archive::ArchiveStore;
use crate::storage::models::RoutingRule;
use crate::storage::sqlite::AuditStore;

#[derive(Debug, Clone)]
pub struct PendingIppSession {
    pub ipp_job_id: i32,
    pub queue: String,
    pub peer_ip: IpAddr,
    pub user_name: String,
    pub doc_title: String,
    pub copies: i32,
    pub doc_format: Option<String>,
    pub accumulated_bytes: Vec<u8>,
    pub created_at: Instant,
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub audit: AuditStore,
    pub archive: ArchiveStore,
    pub policy: PolicyEngine,
    pub stamp_semaphore: Arc<Semaphore>,
    pub pending_ipp_sessions: Arc<Mutex<HashMap<i32, PendingIppSession>>>,
    pub started_at: Instant,
}

impl AppState {
    pub async fn initialize(config: AppConfig) -> Result<Self, PrintGuardError> {
        config.validate()?;
        let audit = AuditStore::open(&config.storage.sqlite_path)?;
        let archive = ArchiveStore::new(config.storage.archive_dir.clone())?;

        let now = chrono::Utc::now().to_rfc3339();
        let seed_rules: Vec<RoutingRule> = config
            .rules
            .iter()
            .map(|r| RoutingRule::from_static(r, &now))
            .collect();
        audit.seed_rules_if_empty(&seed_rules).await?;

        let rules = audit.list_rules().await?;
        let overrides = audit.list_queue_overrides().await?;
        let policy = PolicyEngine::new(rules, overrides);
        let stamp_semaphore = Arc::new(Semaphore::new(config.limits.max_concurrent_stamps));

        Ok(Self {
            config: Arc::new(config),
            audit,
            archive,
            policy,
            stamp_semaphore,
            pending_ipp_sessions: Arc::new(Mutex::new(HashMap::new())),
            started_at: Instant::now(),
        })
    }

    pub async fn reload_policy(&self) -> Result<(), PrintGuardError> {
        let rules = self.audit.list_rules().await?;
        let overrides = self.audit.list_queue_overrides().await?;
        self.policy.replace_snapshot(rules, overrides);
        Ok(())
    }

    pub fn uptime_secs(&self) -> i32 {
        let secs = self.started_at.elapsed().as_secs();
        secs.min(i32::MAX as u64) as i32
    }
}
