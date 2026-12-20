use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use crate::config::{NonPdfPolicy, QueueConfig};
use crate::policy::cidr::cidr_matches;
use crate::protocol::sniff::DocFormat;
use crate::storage::models::{QueueOverride, RoutingRule};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Forward {
        target_printer: String,
        policy_applied: String,
    },
    Redirect {
        target_printer: String,
        policy_applied: String,
    },
    Hold {
        reason: String,
        policy_applied: String,
    },
    Block {
        reason: String,
        policy_applied: String,
    },
}

pub struct PolicyEvalInput<'a> {
    pub queue_name: &'a str,
    pub queue_cfg: &'a QueueConfig,
    pub node_ip: IpAddr,
    pub user_name: &'a str,
    pub doc_format: &'a DocFormat,
    pub qr_enabled: bool,
    pub stamp_succeeded: bool,
}

#[derive(Debug, Clone, Default)]
struct PolicySnapshot {
    rules: Vec<RoutingRule>,
    overrides: HashMap<String, String>,
}

#[derive(Clone, Default)]
pub struct PolicyEngine {
    snapshot: Arc<RwLock<PolicySnapshot>>,
}

impl PolicyEngine {
    pub fn new(rules: Vec<RoutingRule>, overrides: Vec<QueueOverride>) -> Self {
        let engine = Self::default();
        engine.replace_snapshot(rules, overrides);
        engine
    }

    pub fn replace_snapshot(&self, mut rules: Vec<RoutingRule>, overrides: Vec<QueueOverride>) {
        rules.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
        let mut ov_map = HashMap::new();
        for ov in overrides {
            if let Some(target) = ov.override_target_printer
                && !target.trim().is_empty()
            {
                ov_map.insert(ov.queue_name, target);
            }
        }
        if let Ok(mut guard) = self.snapshot.write() {
            guard.rules = rules;
            guard.overrides = ov_map;
        }
    }

    pub fn get_queue_override(&self, queue_name: &str) -> Option<String> {
        self.snapshot
            .read()
            .ok()
            .and_then(|g| g.overrides.get(queue_name).cloned())
    }

    pub fn evaluate(&self, input: &PolicyEvalInput<'_>) -> PolicyDecision {
        // 1. strict_pdf_only / non-PDF / stamp-failure guard
        // Per Builder Note #6: when qr.enabled == false, valid PDFs do NOT trigger strict_pdf_only failure handling.
        let is_non_pdf = !input.doc_format.is_pdf();
        let pdf_stamp_failed = input.qr_enabled && input.doc_format.is_pdf() && !input.stamp_succeeded;

        if is_non_pdf || pdf_stamp_failed {
            let reason = if is_non_pdf {
                format!(
                    "non-PDF format '{}' restricted by queue policy",
                    input.doc_format.as_str()
                )
            } else {
                "PDF QR stamping failed under strict queue policy".to_string()
            };

            if input.queue_cfg.strict_pdf_only {
                return match input.queue_cfg.non_pdf_policy {
                    NonPdfPolicy::Block => PolicyDecision::Block {
                        reason,
                        policy_applied: "strict_pdf_only:block".to_string(),
                    },
                    NonPdfPolicy::Hold | NonPdfPolicy::PassThrough => PolicyDecision::Hold {
                        reason,
                        policy_applied: "strict_pdf_only:hold".to_string(),
                    },
                };
            }

            match input.queue_cfg.non_pdf_policy {
                NonPdfPolicy::Hold => {
                    return PolicyDecision::Hold {
                        reason,
                        policy_applied: "non_pdf_policy:hold".to_string(),
                    };
                }
                NonPdfPolicy::Block => {
                    return PolicyDecision::Block {
                        reason,
                        policy_applied: "non_pdf_policy:block".to_string(),
                    };
                }
                NonPdfPolicy::PassThrough => {}
            }
        }

        let snap = self
            .snapshot
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();

        let effective_queue_target = snap
            .overrides
            .get(input.queue_name)
            .cloned()
            .unwrap_or_else(|| input.queue_cfg.default_target_printer.clone());

        // 2. Ordered routing_rules (priority ASC, id ASC)
        for rule in &snap.rules {
            if !rule.enabled {
                continue;
            }
            if !rule_matches(rule, input) {
                continue;
            }
            let policy_label = format!("rule:{}:{}", rule.id, rule.action_type);
            match rule.action_type.as_str() {
                "forward" => {
                    return PolicyDecision::Forward {
                        target_printer: effective_queue_target,
                        policy_applied: policy_label,
                    };
                }
                "redirect" => {
                    if let Some(target) = rule.action_target.as_ref().filter(|s| !s.is_empty()) {
                        return PolicyDecision::Redirect {
                            target_printer: target.clone(),
                            policy_applied: policy_label,
                        };
                    }
                }
                "hold" => {
                    return PolicyDecision::Hold {
                        reason: rule
                            .action_reason
                            .clone()
                            .unwrap_or_else(|| format!("Held by rule '{}'", rule.id)),
                        policy_applied: policy_label,
                    };
                }
                "block" => {
                    return PolicyDecision::Block {
                        reason: rule
                            .action_reason
                            .clone()
                            .unwrap_or_else(|| format!("Blocked by rule '{}'", rule.id)),
                        policy_applied: policy_label,
                    };
                }
                _ => {}
            }
        }

        // 3. Live queue override
        if let Some(override_target) = snap.overrides.get(input.queue_name) {
            return PolicyDecision::Redirect {
                target_printer: override_target.clone(),
                policy_applied: "queue_override:redirect".to_string(),
            };
        }

        // 4. Queue default action
        match input.queue_cfg.default_action.as_str() {
            "hold" => PolicyDecision::Hold {
                reason: format!("Queue '{}' defaults to hold", input.queue_name),
                policy_applied: "default:hold".to_string(),
            },
            "block" => PolicyDecision::Block {
                reason: format!("Queue '{}' defaults to block", input.queue_name),
                policy_applied: "default:block".to_string(),
            },
            _ => PolicyDecision::Forward {
                target_printer: input.queue_cfg.default_target_printer.clone(),
                policy_applied: "default:forward".to_string(),
            },
        }
    }
}

fn rule_matches(rule: &RoutingRule, input: &PolicyEvalInput<'_>) -> bool {
    if let Some(q) = rule.match_queue.as_deref().filter(|s| !s.is_empty())
        && q != input.queue_name
    {
        return false;
    }
    if let Some(cidr) = rule.match_node_cidr.as_deref().filter(|s| !s.is_empty())
        && !cidr_matches(input.node_ip, cidr)
    {
        return false;
    }
    if let Some(user) = rule.match_user.as_deref().filter(|s| !s.is_empty())
        && !user.eq_ignore_ascii_case(input.user_name)
    {
        return false;
    }
    if let Some(fmt) = rule.match_format.as_deref().filter(|s| !s.is_empty()) {
        let matched = if fmt.eq_ignore_ascii_case("pdf") {
            input.doc_format.is_pdf()
        } else if fmt.eq_ignore_ascii_case("non-pdf") {
            !input.doc_format.is_pdf()
        } else {
            fmt.eq_ignore_ascii_case(&input.doc_format.as_str())
        };
        if !matched {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_queue(strict: bool) -> QueueConfig {
        QueueConfig {
            display_name: "Main".into(),
            location: "Lab".into(),
            info: "Info".into(),
            default_target_printer: "printer-a".into(),
            raw_tcp_bind: None,
            strict_pdf_only: strict,
            non_pdf_policy: NonPdfPolicy::PassThrough,
            default_action: "forward".into(),
            default_media: "iso_a4_210x297mm".into(),
        }
    }

    #[test]
    fn qr_disabled_does_not_trigger_strict_pdf_only_on_valid_pdf() {
        let engine = PolicyEngine::default();
        let q = sample_queue(true);
        let decision = engine.evaluate(&PolicyEvalInput {
            queue_name: "main",
            queue_cfg: &q,
            node_ip: "10.0.0.5".parse().expect("ip"),
            user_name: "alice",
            doc_format: &DocFormat::Pdf,
            qr_enabled: false,
            stamp_succeeded: false,
        });
        assert_eq!(
            decision,
            PolicyDecision::Forward {
                target_printer: "printer-a".into(),
                policy_applied: "default:forward".into(),
            }
        );

        // Non-PDF still triggers strict_pdf_only -> hold
        let decision_ps = engine.evaluate(&PolicyEvalInput {
            queue_name: "main",
            queue_cfg: &q,
            node_ip: "10.0.0.5".parse().expect("ip"),
            user_name: "alice",
            doc_format: &DocFormat::PostScript,
            qr_enabled: false,
            stamp_succeeded: false,
        });
        assert!(matches!(decision_ps, PolicyDecision::Hold { .. }));
    }

    #[test]
    fn rule_priority_and_live_queue_override() {
        let rule_high = RoutingRule {
            id: "r-low-prio".into(),
            priority: 20,
            enabled: true,
            match_queue: Some("main".into()),
            match_node_cidr: None,
            match_user: None,
            match_format: None,
            action_type: "block".into(),
            action_target: None,
            action_reason: Some("blocked".into()),
            updated_at: String::new(),
        };
        let rule_first = RoutingRule {
            id: "r-first".into(),
            priority: 5,
            enabled: true,
            match_queue: Some("main".into()),
            match_node_cidr: Some("10.1.0.0/16".into()),
            match_user: Some("Alice".into()),
            match_format: Some("pdf".into()),
            action_type: "redirect".into(),
            action_target: Some("printer-b".into()),
            action_reason: None,
            updated_at: String::new(),
        };
        let ov = QueueOverride {
            queue_name: "main".into(),
            override_target_printer: Some("printer-c".into()),
            updated_by: "admin".into(),
            updated_at: String::new(),
        };

        let engine = PolicyEngine::new(vec![rule_high, rule_first], vec![ov]);
        let q = sample_queue(false);

        let dec = engine.evaluate(&PolicyEvalInput {
            queue_name: "main",
            queue_cfg: &q,
            node_ip: "10.1.2.3".parse().expect("ip"),
            user_name: "alice",
            doc_format: &DocFormat::Pdf,
            qr_enabled: true,
            stamp_succeeded: true,
        });
        assert_eq!(
            dec,
            PolicyDecision::Redirect {
                target_printer: "printer-b".into(),
                policy_applied: "rule:r-first:redirect".into(),
            }
        );

        // When no rule matches, queue override applies
        let engine_ov_only = PolicyEngine::new(
            vec![],
            vec![QueueOverride {
                queue_name: "main".into(),
                override_target_printer: Some("printer-c".into()),
                updated_by: "admin".into(),
                updated_at: String::new(),
            }],
        );
        let dec_ov = engine_ov_only.evaluate(&PolicyEvalInput {
            queue_name: "main",
            queue_cfg: &q,
            node_ip: "10.9.9.9".parse().expect("ip"),
            user_name: "bob",
            doc_format: &DocFormat::Pdf,
            qr_enabled: true,
            stamp_succeeded: true,
        });
        assert_eq!(
            dec_ov,
            PolicyDecision::Redirect {
                target_printer: "printer-c".into(),
                policy_applied: "queue_override:redirect".into(),
            }
        );
    }
}
