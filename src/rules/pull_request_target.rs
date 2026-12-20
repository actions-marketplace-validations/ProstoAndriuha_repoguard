use crate::config::Config;
use crate::rules::{Finding, Rule, RuleMeta, ScannedFile, Severity};
use regex::Regex;
use std::sync::OnceLock;

/// GHA004: Detects `pull_request_target` workflows that check out the
/// untrusted pull request head with `actions/checkout`.
pub struct PullRequestTargetRule;

fn is_workflow_yaml(rel_path: &str) -> bool {
    rel_path.starts_with(".github/workflows/")
        && (rel_path.ends_with(".yml") || rel_path.ends_with(".yaml"))
}

fn pr_head_expr_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)\b[^}]*\}\}",
        )
        .unwrap()
    })
}

/// Value after an `on:` (or YAML 1.1 `true:`) key, if `body` is such a key.
fn on_value(body: &str) -> Option<&str> {
    let (key, rest) = body.split_once(':')?;
    let key = key.trim().trim_matches(|c| c == '"' || c == '\'');
    if key == "on" || key == "true" {
        Some(rest)
    } else {
        None
    }
}

fn contains_pull_request_target(value: &str) -> bool {
    // Ignore a trailing YAML comment so `on: push # pull_request_target` is not a trigger.
    let value = value.split(" #").next().unwrap_or(value);
    value
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .any(|token| token == "pull_request_target")
}

fn has_pull_request_target_trigger(content: &str) -> bool {
    let mut in_on_block = false;
    let mut on_indent: usize = 0;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();

        if in_on_block {
            if indent <= on_indent {
                in_on_block = false;
                // Fall through: this line may be a new top-level key.
            } else {
                let body = trimmed.strip_prefix("- ").unwrap_or(trimmed).trim();
                let key = body
                    .split(':')
                    .next()
                    .unwrap_or(body)
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'');
                if key == "pull_request_target" {
                    return true;
                }
                continue;
            }
        }

        let body = trimmed.strip_prefix("- ").unwrap_or(trimmed).trim();
        if let Some(rest) = on_value(body) {
            if contains_pull_request_target(rest) {
                return true;
            }
            let rest = rest.trim();
            if rest.is_empty() || rest.starts_with('#') {
                in_on_block = true;
                on_indent = indent;
            }
        }
    }

    false
}

fn ref_value(body: &str) -> Option<&str> {
    let rest = body.strip_prefix("ref")?.trim_start();
    rest.strip_prefix(':')
}

impl Rule for PullRequestTargetRule {
    fn meta(&self) -> RuleMeta {
        RuleMeta {
            id: "GHA004",
            name: "pull-request-target-checkout",
            category: "supply-chain",
            default_severity: Severity::Critical,
            description: "Detect `pull_request_target` workflows that check out the untrusted pull request head SHA or ref with `actions/checkout`.",
        }
    }

    fn check_file(&self, file: &ScannedFile<'_>, _config: &Config) -> Vec<Finding> {
        if !is_workflow_yaml(file.rel_path) {
            return Vec::new();
        }
        let Some(content) = file.content else {
            return Vec::new();
        };
        if !has_pull_request_target_trigger(content) {
            return Vec::new();
        }

        let mut findings = Vec::new();
        let mut in_checkout_step = false;
        let mut step_indent: Option<usize> = None;

        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indent = line.len() - line.trim_start().len();

            if trimmed.starts_with("- ") || trimmed == "-" {
                // A new list item at the same (or shallower) depth starts a new step.
                if step_indent.is_none_or(|step| indent <= step) {
                    in_checkout_step = false;
                    step_indent = Some(indent);
                }
            } else if let Some(step) = step_indent {
                if indent <= step {
                    in_checkout_step = false;
                    step_indent = None;
                }
            }

            let body = trimmed.strip_prefix("- ").unwrap_or(trimmed).trim_start();

            if let Some(rest) = body.strip_prefix("uses:") {
                in_checkout_step = rest.to_ascii_lowercase().contains("actions/checkout");
                if step_indent.is_none() {
                    step_indent = Some(indent);
                }
                continue;
            }

            if in_checkout_step {
                let is_ref = ref_value(body).is_some()
                    || (body.starts_with("with:") && body.contains("ref:"));
                if is_ref {
                    if let Some(m) = pr_head_expr_regex().find(line) {
                        findings.push(Finding {
                            rule_id: self.meta().id.to_string(),
                            severity: Severity::Critical,
                            file: file.rel_path.to_string(),
                            line: Some(idx + 1),
                            message: format!(
                                "`pull_request_target` workflow checks out untrusted PR head code via `{}` in `actions/checkout` `ref:`; `pull_request_target` runs with base-repository privileges and secrets, so PR-controlled code can steal the `GITHUB_TOKEN` or exfiltrate secrets.",
                                m.as_str()
                            ),
                            remediation: "Do not check out `github.event.pull_request.head.*` or `github.head_ref` under `pull_request_target`: use the `pull_request` event for untrusted PR code, check out the base repository (omit `ref:` or use the base SHA), or split the workflow so a privileged job only reacts via the API/`workflow_run` and never executes PR-controlled code.".to_string(),
                        });
                    }
                }
            }
        }

        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn scan(yaml: &str) -> Vec<Finding> {
        let file = ScannedFile {
            rel_path: ".github/workflows/pr-target.yml",
            abs_path: Path::new(".github/workflows/pr-target.yml"),
            size_bytes: yaml.len() as u64,
            content: Some(yaml),
        };
        PullRequestTargetRule.check_file(&file, &Config::default())
    }

    #[test]
    fn flags_head_sha_checkout_under_block_pull_request_target() {
        let yaml = r"name: PR target
on:
  pull_request_target:
    types: [opened]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          ref: ${{ github.event.pull_request.head.sha }}
";
        let findings = scan(yaml);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "GHA004");
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[0].line, Some(13));
        assert!(findings[0].message.contains("pull_request_target"));
        assert!(findings[0].remediation.contains("pull_request"));
    }

    #[test]
    fn flags_head_ref_and_head_ref_context_in_inline_triggers() {
        let head_ref = r"name: PR target
on: [pull_request_target]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout PR
        uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.ref }}
";
        let findings = scan(head_ref);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, Some(10));

        let short_head_ref = r"name: PR target
on: pull_request_target
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{github.head_ref}}
";
        let findings = scan(short_head_ref);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, Some(9));
    }

    #[test]
    fn allows_safe_patterns() {
        // Plain `pull_request` is unprivileged: checking out the head is expected.
        let pull_request = r"name: PR
on: pull_request
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
";
        assert!(scan(pull_request).is_empty());

        // `pull_request_target` without a checkout `ref:` checks out the base repo.
        let no_ref = r"name: PR target
on: pull_request_target
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
";
        assert!(scan(no_ref).is_empty());

        // `pull_request_target` checking out the base SHA instead of the head.
        let base_ref = r"name: PR target
on:
  pull_request_target:
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.base.sha }}
";
        assert!(scan(base_ref).is_empty());

        // No trigger at all.
        let push = r"name: CI
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
";
        assert!(scan(push).is_empty());
    }

    #[test]
    fn ignores_comments_and_non_workflow_files() {
        let commented = r"name: PR target
on: pull_request_target
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          # ref: ${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
";
        assert!(scan(commented).is_empty());

        let yaml = "on: pull_request_target\nsteps:\n  - uses: actions/checkout@v4\n    with:\n      ref: ${{ github.event.pull_request.head.sha }}\n";
        let file = ScannedFile {
            rel_path: "not-a-workflow.yml",
            abs_path: Path::new("not-a-workflow.yml"),
            size_bytes: yaml.len() as u64,
            content: Some(yaml),
        };
        assert!(PullRequestTargetRule
            .check_file(&file, &Config::default())
            .is_empty());
    }
}
