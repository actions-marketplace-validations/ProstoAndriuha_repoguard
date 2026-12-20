use crate::rules::{RuleMeta, Severity};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Configuration loaded from `repoguard.toml` (optional).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    /// Rule IDs to disable (e.g. `["HYG003"]`).
    #[serde(default)]
    pub disable: Vec<String>,

    /// Path prefixes or substrings to ignore (e.g. `["tests/fixtures", "vendor/"]`).
    #[serde(default)]
    pub ignore_paths: Vec<String>,

    /// Maximum allowed file size in bytes for `HYG004` (defaults to 2 MiB).
    #[serde(default)]
    pub max_file_bytes: Option<u64>,

    /// Per-rule severity overrides (e.g. `{ HYG005 = "error" }`).
    #[serde(default)]
    pub severity: HashMap<String, Severity>,
}

impl Config {
    pub fn load_from_path(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        let cfg: Config = toml::from_str(&raw)?;
        Ok(cfg)
    }

    pub fn is_rule_disabled(&self, id: &str) -> bool {
        self.disable.iter().any(|d| d.eq_ignore_ascii_case(id))
    }

    pub fn disabled_set(&self) -> HashSet<String> {
        self.disable
            .iter()
            .map(|s| s.to_ascii_uppercase())
            .collect()
    }

    /// Effective severity for a rule: the config override when present, else the rule default.
    pub fn severity_for(&self, meta: RuleMeta) -> Severity {
        self.severity
            .iter()
            .find(|(id, _)| id.eq_ignore_ascii_case(meta.id))
            .map(|(_, sev)| *sev)
            .unwrap_or(meta.default_severity)
    }

    pub fn is_path_ignored(&self, rel_path: &str) -> bool {
        self.ignore_paths.iter().any(|p| rel_path.contains(p))
    }
}
