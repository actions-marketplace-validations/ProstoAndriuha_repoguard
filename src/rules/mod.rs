pub mod ai_slop;
pub mod broken_links;
pub mod env_file;
pub mod large_binary;
pub mod license_check;
pub mod pull_request_target;
pub mod script_injection;
pub mod secret_leak;
pub mod security_policy;
pub mod unpinned_actions;
pub mod workflow_permissions;

use crate::config::Config;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Severity level of a repoguard finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
            Severity::Critical => "critical",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Info => "note",
            Severity::Warning => "warning",
            Severity::Error | Severity::Critical => "error",
        }
    }

    pub fn gha_command(&self) -> &'static str {
        match self {
            Severity::Info => "notice",
            Severity::Warning => "warning",
            Severity::Error | Severity::Critical => "error",
        }
    }
}

/// A single finding reported by a rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub file: String,
    pub line: Option<usize>,
    pub message: String,
    pub remediation: String,
}

/// Metadata describing a rule (shown in `repoguard rules` and SARIF output).
#[derive(Debug, Clone, Copy)]
pub struct RuleMeta {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub default_severity: Severity,
    pub description: &'static str,
}

/// File passed into per-file rules.
pub struct ScannedFile<'a> {
    pub rel_path: &'a str,
    pub abs_path: &'a Path,
    pub size_bytes: u64,
    /// UTF-8 contents when the file is readable text and within text-scan limits.
    pub content: Option<&'a str>,
}

/// Extensible rule trait.
///
/// **Every rule lives in its own file under `src/rules/`** so contributors can add
/// a new check with minimal friction.
pub trait Rule: Send + Sync {
    fn meta(&self) -> RuleMeta;

    /// Check repository-wide invariants (e.g. LICENSE or SECURITY.md presence).
    fn check_repo(&self, _root: &Path, _config: &Config) -> Vec<Finding> {
        Vec::new()
    }

    /// Check a single file in the repository.
    fn check_file(&self, _file: &ScannedFile<'_>, _config: &Config) -> Vec<Finding> {
        Vec::new()
    }
}

/// Returns all built-in rules in deterministic order.
pub fn builtin_rules() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(unpinned_actions::UnpinnedActionsRule),
        Box::new(workflow_permissions::WorkflowPermissionsRule),
        Box::new(script_injection::ScriptInjectionRule),
        Box::new(pull_request_target::PullRequestTargetRule),
        Box::new(secret_leak::SecretLeakRule),
        Box::new(env_file::EnvFileRule),
        Box::new(ai_slop::AiSlopRule),
        Box::new(license_check::LicenseCheckRule),
        Box::new(security_policy::SecurityPolicyRule),
        Box::new(large_binary::LargeBinaryRule),
        Box::new(broken_links::BrokenLinksRule),
    ]
}
