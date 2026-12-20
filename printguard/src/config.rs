use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::PrintGuardError;
use crate::policy::cidr::validate_cidr;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub admin: AdminAuthConfig,
    pub crypto: CryptoConfig,
    pub storage: StorageConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub qr: QrStampConfig,
    #[serde(default)]
    pub printers: HashMap<String, UpstreamPrinterConfig>,
    #[serde(default)]
    pub queues: HashMap<String, QueueConfig>,
    #[serde(default)]
    pub rules: Vec<StaticRuleConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServerConfig {
    /// Primary HTTP bind address for IPP (/ipp/print/{queue}), /verify, and /admin (if admin_bind is None).
    /// Default: "0.0.0.0:8631" (use "0.0.0.0:631" in production with CAP_NET_BIND_SERVICE).
    #[serde(default = "default_http_bind")]
    pub http_bind: SocketAddr,
    /// Optional separate bind address strictly for /admin and /api/* (e.g., "127.0.0.1:8080").
    /// When Some, /admin and /api/* are served ONLY on admin_bind, isolating management traffic.
    pub admin_bind: Option<SocketAddr>,
    /// Public base URL embedded into QR codes (e.g., "https://printguard.campus.local" or "http://10.0.0.5:8631").
    pub public_base_url: String,
    /// Trust X-Forwarded-For header for client IP (default: false — always use authoritative TCP peer IP).
    #[serde(default)]
    pub trust_proxy_headers: bool,
    /// Enable mDNS advertisement when compiled with `--features mdns`.
    #[serde(default)]
    pub enable_mdns: bool,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct AdminAuthConfig {
    /// Bearer token for `Authorization: Bearer <token>` (overridable via PRINTGUARD_ADMIN_TOKEN).
    #[serde(default)]
    pub api_token: String,
    /// Optional Basic Auth username (default: "admin").
    #[serde(default = "default_basic_user")]
    pub basic_user: String,
    /// Optional Basic Auth password; if None, defaults to `api_token`.
    pub basic_password: Option<String>,
}

impl std::fmt::Debug for AdminAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminAuthConfig")
            .field("api_token", &"[REDACTED]")
            .field("basic_user", &self.basic_user)
            .field(
                "basic_password",
                &self.basic_password.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub struct CryptoConfig {
    /// Secret key for RFC 2104 HMAC-SHA256 verification signatures (overridable via PRINTGUARD_HMAC_SECRET).
    #[serde(default)]
    pub hmac_secret: String,
}

impl std::fmt::Debug for CryptoConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CryptoConfig")
            .field("hmac_secret", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StorageConfig {
    pub sqlite_path: PathBuf,
    pub archive_dir: PathBuf,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LimitsConfig {
    /// Maximum accepted print job payload in bytes (default: 100 MiB).
    #[serde(default = "default_max_job_bytes")]
    pub max_job_bytes: usize,
    /// Max concurrent CPU-bound PDF QR stamping tasks (default: 2 for 2-core laptops).
    #[serde(default = "default_max_concurrent_stamps")]
    pub max_concurrent_stamps: usize,
    /// Idle read timeout in seconds on RAW TCP 9100 sockets after first byte (default: 5s).
    #[serde(default = "default_raw_idle_timeout_secs")]
    pub raw_idle_timeout_secs: u64,
    /// Total read timeout in seconds on RAW TCP 9100 sockets (default: 120s).
    #[serde(default = "default_raw_total_timeout_secs")]
    pub raw_total_timeout_secs: u64,
    /// TTL in seconds for incomplete IPP Create-Job sessions (default: 300s).
    #[serde(default = "default_ipp_session_ttl_secs")]
    pub ipp_session_ttl_secs: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_job_bytes: default_max_job_bytes(),
            max_concurrent_stamps: default_max_concurrent_stamps(),
            raw_idle_timeout_secs: default_raw_idle_timeout_secs(),
            raw_total_timeout_secs: default_raw_total_timeout_secs(),
            ipp_session_ttl_secs: default_ipp_session_ttl_secs(),
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QrCorner {
    BottomRight,
    BottomLeft,
    TopRight,
    TopLeft,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum QrEcLevel {
    L,
    M,
    Q,
    H,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct QrStampConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_qr_corner")]
    pub corner: QrCorner,
    /// Visual QR badge size in PDF points (including the 4-module quiet zone on all sides); default 72.0 pt (1 inch).
    #[serde(default = "default_qr_size_pt")]
    pub size_pt: f32,
    /// Margin from the visual page edge in PDF points; default 14.0 pt (~5mm).
    #[serde(default = "default_qr_margin_pt")]
    pub margin_pt: f32,
    #[serde(default = "default_qr_ec_level")]
    pub ec_level: QrEcLevel,
    #[serde(default = "default_true")]
    pub include_caption: bool,
}

impl Default for QrStampConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            corner: default_qr_corner(),
            size_pt: default_qr_size_pt(),
            margin_pt: default_qr_margin_pt(),
            ec_level: default_qr_ec_level(),
            include_caption: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "backend", rename_all = "snake_case")]
pub enum UpstreamPrinterConfig {
    RawTcp {
        host: String,
        port: u16,
        #[serde(default = "default_upstream_timeout_secs")]
        timeout_secs: u64,
    },
    Ipp {
        /// e.g. "ipp://10.20.50.10:631/ipp/print" or "http://10.20.50.10:631/ipp/print"
        url: String,
        #[serde(default = "default_upstream_timeout_secs")]
        timeout_secs: u64,
    },
    FileSink {
        dir: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NonPdfPolicy {
    PassThrough,
    Hold,
    Block,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct QueueConfig {
    pub display_name: String,
    #[serde(default)]
    pub location: String,
    #[serde(default)]
    pub info: String,
    /// Key into `AppConfig::printers`.
    pub default_target_printer: String,
    /// Optional RAW TCP bind address dedicated to this queue (e.g., "0.0.0.0:9100").
    pub raw_tcp_bind: Option<SocketAddr>,
    /// If true, non-PDF or unstampable PDFs follow `non_pdf_policy` (defaults to Hold if strict_pdf_only=true).
    #[serde(default)]
    pub strict_pdf_only: bool,
    #[serde(default = "default_non_pdf_policy")]
    pub non_pdf_policy: NonPdfPolicy,
    /// Default action if no routing rule matches: "forward" | "hold" | "block".
    #[serde(default = "default_queue_action")]
    pub default_action: String,
    /// Default IPP media keyword (default: "iso_a4_210x297mm").
    #[serde(default = "default_media")]
    pub default_media: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StaticRuleConfig {
    pub id: String,
    pub priority: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub match_queue: Option<String>,
    pub match_node_cidr: Option<String>,
    pub match_user: Option<String>,
    pub match_format: Option<String>,
    /// "forward" | "redirect" | "hold" | "block"
    pub action: String,
    pub target_printer: Option<String>,
    pub reason: Option<String>,
}

fn default_http_bind() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8631)
}

fn default_basic_user() -> String {
    "admin".to_string()
}

fn default_max_job_bytes() -> usize {
    100 * 1024 * 1024
}

fn default_max_concurrent_stamps() -> usize {
    2
}

fn default_raw_idle_timeout_secs() -> u64 {
    5
}

fn default_raw_total_timeout_secs() -> u64 {
    120
}

fn default_ipp_session_ttl_secs() -> u64 {
    300
}

fn default_true() -> bool {
    true
}

fn default_qr_corner() -> QrCorner {
    QrCorner::BottomRight
}

fn default_qr_size_pt() -> f32 {
    72.0
}

fn default_qr_margin_pt() -> f32 {
    14.0
}

fn default_qr_ec_level() -> QrEcLevel {
    QrEcLevel::M
}

fn default_upstream_timeout_secs() -> u64 {
    30
}

fn default_non_pdf_policy() -> NonPdfPolicy {
    NonPdfPolicy::PassThrough
}

fn default_queue_action() -> String {
    "forward".to_string()
}

fn default_media() -> String {
    "iso_a4_210x297mm".to_string()
}

impl AppConfig {
    pub fn load_from_path(path: &Path) -> Result<Self, PrintGuardError> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            PrintGuardError::Config(format!("failed to read config '{}': {e}", path.display()))
        })?;
        let mut cfg: AppConfig = toml::from_str(&raw).map_err(|e| {
            PrintGuardError::Config(format!("failed to parse TOML '{}': {e}", path.display()))
        })?;
        cfg.apply_env_overrides();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn apply_env_overrides(&mut self) {
        if let Ok(token) = std::env::var("PRINTGUARD_ADMIN_TOKEN")
            && !token.is_empty()
        {
            self.admin.api_token = token;
        }
        if let Ok(secret) = std::env::var("PRINTGUARD_HMAC_SECRET")
            && !secret.is_empty()
        {
            self.crypto.hmac_secret = secret;
        }
        if let Ok(base_url) = std::env::var("PRINTGUARD_PUBLIC_BASE_URL")
            && !base_url.is_empty()
        {
            self.server.public_base_url = base_url;
        }
    }

    pub fn validate(&self) -> Result<(), PrintGuardError> {
        if self.admin.api_token.trim().is_empty() {
            return Err(PrintGuardError::Config(
                "admin.api_token must be non-empty (set in TOML or PRINTGUARD_ADMIN_TOKEN)"
                    .to_string(),
            ));
        }
        if self.admin.basic_user.trim().is_empty() {
            return Err(PrintGuardError::Config(
                "admin.basic_user must be non-empty".to_string(),
            ));
        }
        if self.crypto.hmac_secret.trim().is_empty() {
            return Err(PrintGuardError::Config(
                "crypto.hmac_secret must be non-empty (set in TOML or PRINTGUARD_HMAC_SECRET)"
                    .to_string(),
            ));
        }
        let base_url = self.server.public_base_url.trim();
        if base_url.is_empty()
            || (!base_url.starts_with("http://") && !base_url.starts_with("https://"))
        {
            return Err(PrintGuardError::Config(
                "server.public_base_url must start with http:// or https://".to_string(),
            ));
        }
        if self.limits.max_job_bytes == 0 {
            return Err(PrintGuardError::Config(
                "limits.max_job_bytes must be > 0".to_string(),
            ));
        }
        if self.limits.max_concurrent_stamps == 0 {
            return Err(PrintGuardError::Config(
                "limits.max_concurrent_stamps must be > 0".to_string(),
            ));
        }
        if !self.qr.size_pt.is_finite() || self.qr.size_pt < 20.0 {
            return Err(PrintGuardError::Config(
                "qr.size_pt must be a finite number >= 20.0".to_string(),
            ));
        }
        if !self.qr.margin_pt.is_finite() || self.qr.margin_pt < 0.0 {
            return Err(PrintGuardError::Config(
                "qr.margin_pt must be a finite number >= 0.0".to_string(),
            ));
        }
        if self.queues.is_empty() {
            return Err(PrintGuardError::Config(
                "at least one virtual queue must be configured under [queues.<name>]".to_string(),
            ));
        }
        for (qname, qcfg) in &self.queues {
            if !self.printers.contains_key(&qcfg.default_target_printer) {
                return Err(PrintGuardError::Config(format!(
                    "queue '{qname}' references unknown default_target_printer '{}'",
                    qcfg.default_target_printer
                )));
            }
            if !matches!(
                qcfg.default_action.as_str(),
                "forward" | "hold" | "block"
            ) {
                return Err(PrintGuardError::Config(format!(
                    "queue '{qname}' has invalid default_action '{}' (expected forward|hold|block)",
                    qcfg.default_action
                )));
            }
        }
        for rule in &self.rules {
            if !is_valid_rule_id(&rule.id) {
                return Err(PrintGuardError::Config(format!(
                    "rule id '{}' must be 1..=64 ASCII characters matching [A-Za-z0-9._-]",
                    rule.id
                )));
            }
            if let Some(cidr) = &rule.match_node_cidr {
                validate_cidr(cidr).map_err(|e| {
                    PrintGuardError::Config(format!("rule '{}' invalid CIDR '{cidr}': {e}", rule.id))
                })?;
            }
            match rule.action.as_str() {
                "forward" | "hold" | "block" => {}
                "redirect" => {
                    let target = rule.target_printer.as_deref().ok_or_else(|| {
                        PrintGuardError::Config(format!(
                            "redirect rule '{}' must specify target_printer",
                            rule.id
                        ))
                    })?;
                    if !self.printers.contains_key(target) {
                        return Err(PrintGuardError::Config(format!(
                            "redirect rule '{}' references unknown target_printer '{target}'",
                            rule.id
                        )));
                    }
                }
                other => {
                    return Err(PrintGuardError::Config(format!(
                        "rule '{}' has invalid action '{other}' (expected forward|redirect|hold|block)",
                        rule.id
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Validates that a policy rule ID is 1..=64 ASCII characters matching `[A-Za-z0-9._-]`.
pub fn is_valid_rule_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
