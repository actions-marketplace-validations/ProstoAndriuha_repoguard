use crate::config::Config;
use crate::rules::{Finding, Rule, RuleMeta, Severity};
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

/// HYG005: Detects broken relative Markdown links in `README.md`.
pub struct BrokenLinksRule;

static LINK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"!?\[[^\]\n]*(?:\][^\[\n]*)?\]\((<[^>\n]+>|[^)\s]+)").unwrap());

fn is_skippable(target: &str) -> bool {
    let lower = target.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("mailto:")
        || target.starts_with('#')
}

fn target_exists(root: &Path, target: &str) -> bool {
    let decoded = target.replace("%20", " ");
    let path_part = decoded
        .split('#')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("");
    if path_part.is_empty() {
        return true;
    }
    root.join(path_part).exists()
}

impl Rule for BrokenLinksRule {
    fn meta(&self) -> RuleMeta {
        RuleMeta {
            id: "HYG005",
            name: "broken-relative-links",
            category: "hygiene",
            default_severity: Severity::Warning,
            description: "Detect broken relative Markdown links in README.md pointing at missing files or directories.",
        }
    }

    fn check_repo(&self, root: &Path, config: &Config) -> Vec<Finding> {
        let readme = root.join("README.md");
        let Ok(content) = std::fs::read_to_string(&readme) else {
            return Vec::new();
        };

        let severity = config.severity_for(self.meta());
        let mut findings = Vec::new();

        for (idx, line) in content.lines().enumerate() {
            for cap in LINK_RE.captures_iter(line) {
                let mut target = cap[1].trim();
                if target.starts_with('<') && target.ends_with('>') {
                    target = &target[1..target.len() - 1];
                }
                if is_skippable(target) || target_exists(root, target) {
                    continue;
                }
                findings.push(Finding {
                    rule_id: self.meta().id.to_string(),
                    severity,
                    file: "README.md".to_string(),
                    line: Some(idx + 1),
                    message: format!(
                        "README.md links to `{target}` which does not exist in the repository."
                    ),
                    remediation: "Fix the relative link target, or remove the link if the file was deleted or renamed.".to_string(),
                });
            }
        }

        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn run(dir: &tempfile::TempDir, readme: &str) -> Vec<Finding> {
        std::fs::write(dir.path().join("README.md"), readme).unwrap();
        BrokenLinksRule.check_repo(dir.path(), &Config::default())
    }

    #[test]
    fn passes_with_valid_relative_links() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("docs")).unwrap();
        std::fs::write(dir.path().join("docs/guide.md"), "# Guide").unwrap();
        let findings = run(
            &dir,
            "[Guide](docs/guide.md)\n![Logo](docs/guide.md)\n[Web](https://example.com)\n[Mail](mailto:a@b.c)\n[Anchor](#top)\n[Section](docs/guide.md#setup)\n",
        );
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn flags_broken_links_and_images() {
        let dir = tempdir().unwrap();
        let findings = run(
            &dir,
            "[Missing](docs/nope.md)\n![Missing image](assets/logo.png)\n",
        );
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|f| f.rule_id == "HYG005"));
        assert_eq!(findings[0].line, Some(1));
        assert_eq!(findings[1].line, Some(2));
    }

    #[test]
    fn flags_broken_link_even_with_anchor_fragment() {
        let dir = tempdir().unwrap();
        let findings = run(&dir, "[Setup](docs/missing.md#setup)\n");
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn ignores_external_and_anchor_only_links() {
        let dir = tempdir().unwrap();
        let findings = run(
            &dir,
            "[a](http://example.com/x) [b](https://example.com) [c](mailto:x@y.z) [d](#section)\n",
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn missing_readme_produces_no_findings() {
        let dir = tempdir().unwrap();
        let findings = BrokenLinksRule.check_repo(dir.path(), &Config::default());
        assert!(findings.is_empty());
    }

    #[test]
    fn severity_is_configurable() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("README.md"), "[x](nope.md)\n").unwrap();
        let mut config = Config::default();
        config
            .severity
            .insert("HYG005".to_string(), Severity::Error);
        let findings = BrokenLinksRule.check_repo(dir.path(), &config);
        assert_eq!(findings[0].severity, Severity::Error);
    }
}
