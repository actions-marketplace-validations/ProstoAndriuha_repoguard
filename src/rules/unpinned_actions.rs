use crate::config::Config;
use crate::rules::{Finding, Rule, RuleMeta, ScannedFile, Severity};
use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// GHA001: Flags third-party GitHub Actions not pinned to a full 40-char commit SHA.
pub struct UnpinnedActionsRule;

fn uses_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"^\s*(?:-\s*)?uses:\s*["']?([^"'\s#]+)["']?"#).unwrap())
}

fn uses_line_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^(\s*(?:-\s*)?uses:\s*["']?)([^"'\s#]+)(["']?)([^\n]*)$"#).unwrap()
    })
}

fn sha_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{40}$").unwrap())
}

fn is_workflow_file(rel_path: &str) -> bool {
    (rel_path.starts_with(".github/workflows/")
        && (rel_path.ends_with(".yml") || rel_path.ends_with(".yaml")))
        || rel_path == "action.yml"
        || rel_path == "action.yaml"
}

impl Rule for UnpinnedActionsRule {
    fn meta(&self) -> RuleMeta {
        RuleMeta {
            id: "GHA001",
            name: "unpinned-github-action",
            category: "supply-chain",
            default_severity: Severity::Error,
            description:
                "Require third-party GitHub Actions to be pinned to a full 40-character commit SHA.",
        }
    }

    fn check_file(&self, file: &ScannedFile<'_>, _config: &Config) -> Vec<Finding> {
        if !is_workflow_file(file.rel_path) {
            return Vec::new();
        }
        let Some(content) = file.content else {
            return Vec::new();
        };

        let mut findings = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') {
                continue;
            }
            let Some(caps) = uses_regex().captures(line) else {
                continue;
            };
            let target = &caps[1];

            // Local composite actions (`./...`) are pinned by the repository commit itself.
            if target.starts_with("./") {
                continue;
            }
            // Docker digest pinning (`docker://image@sha256:...`)
            if target.starts_with("docker://") {
                if !target.contains("@sha256:") {
                    findings.push(Finding {
                        rule_id: self.meta().id.to_string(),
                        severity: Severity::Error,
                        file: file.rel_path.to_string(),
                        line: Some(idx + 1),
                        message: format!(
                            "Docker action `{target}` is not pinned to a `@sha256:` digest."
                        ),
                        remediation:
                            "Pin Docker actions to an immutable `@sha256:<digest>` reference."
                                .to_string(),
                    });
                }
                continue;
            }

            let is_pinned = target
                .split_once('@')
                .map(|(_, git_ref)| sha_regex().is_match(git_ref))
                .unwrap_or(false);

            if !is_pinned {
                findings.push(Finding {
                    rule_id: self.meta().id.to_string(),
                    severity: Severity::Error,
                    file: file.rel_path.to_string(),
                    line: Some(idx + 1),
                    message: format!(
                        "GitHub Action `{target}` is not pinned to a full 40-character commit SHA."
                    ),
                    remediation: "Pin third-party actions to a full commit SHA (e.g. `uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2`) to prevent tag-hijacking supply-chain attacks.".to_string(),
                });
            }
        }
        findings
    }
}

/// Rewrite a single `uses:` line so the action ref becomes `sha`.
///
/// Preserves indentation, the `uses:` prefix, quoting, and any trailing
/// content. If the line has no `#` comment and the original ref looks like a
/// version tag, the original tag is appended as a `# <tag>` comment. Returns
/// `None` when the line is not a rewriteable `uses:` entry.
pub fn pin_action_line(line: &str, sha: &str) -> Option<String> {
    if line.trim_start().starts_with('#') {
        return None;
    }
    let caps = uses_line_regex().captures(line)?;
    let prefix = &caps[1];
    let target = &caps[2];
    let quote = &caps[3];
    let tail = &caps[4];

    let (repo_path, original_ref) = target.split_once('@')?;

    let mut rewritten = format!("{prefix}{repo_path}@{sha}{quote}");
    if tail.trim_start().starts_with('#') || !tail.trim().is_empty() {
        rewritten.push_str(tail);
    } else if original_ref.starts_with('v') || original_ref.chars().next()?.is_ascii_digit() {
        rewritten.push_str(&format!(" # {original_ref}"));
        rewritten.push_str(tail);
    } else {
        rewritten.push_str(tail);
    }
    Some(rewritten)
}

/// Outcome of rewriting workflow YAML content.
#[derive(Debug, Default)]
pub struct RewriteResult {
    pub content: String,
    /// Lines that were rewritten to a commit SHA.
    pub pinned: usize,
    /// `uses:` targets that could not be resolved (left unchanged).
    pub unresolved: Vec<String>,
}

/// Rewrite every unpinned `uses:` line in workflow YAML content, resolving
/// refs with the provided `resolver` of `(owner_repo, git_ref) -> commit SHA`.
///
/// Already SHA-pinned, local (`./`), and `docker://` targets are left alone.
pub fn rewrite_uses_lines(
    content: &str,
    resolver: &mut dyn FnMut(&str, &str) -> Option<String>,
) -> RewriteResult {
    let mut result = RewriteResult::default();
    let trailing_newline = content.ends_with('\n');
    let mut out_lines = Vec::new();

    for line in content.lines() {
        if line.trim_start().starts_with('#') {
            out_lines.push(line.to_string());
            continue;
        }
        let Some(caps) = uses_regex().captures(line) else {
            out_lines.push(line.to_string());
            continue;
        };
        let target = &caps[1];

        let skip = target.starts_with("./")
            || target.starts_with("docker://")
            || target
                .split_once('@')
                .map(|(_, git_ref)| sha_regex().is_match(git_ref))
                .unwrap_or(true);

        if skip {
            out_lines.push(line.to_string());
            continue;
        }

        let Some((repo_path, git_ref)) = target.split_once('@') else {
            out_lines.push(line.to_string());
            continue;
        };
        let owner_repo = repo_path.split('/').take(2).collect::<Vec<_>>().join("/");

        match resolver(&owner_repo, git_ref).and_then(|sha| pin_action_line(line, &sha)) {
            Some(rewritten) => {
                result.pinned += 1;
                out_lines.push(rewritten);
            }
            None => {
                result.unresolved.push(target.to_string());
                out_lines.push(line.to_string());
            }
        }
    }

    result.content = out_lines.join("\n");
    if trailing_newline && !result.content.is_empty() {
        result.content.push('\n');
    }
    result
}

/// Resolve `owner/repo@ref` to a commit SHA using `git ls-remote` against
/// github.com. Annotated tags are peeled to their underlying commit.
pub fn resolve_action_ref(owner_repo: &str, git_ref: &str) -> Option<String> {
    let url = format!("https://github.com/{owner_repo}");
    let output = std::process::Command::new("git")
        .args(["ls-remote", &url, &format!("refs/tags/{git_ref}")])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut peeled = None;
    let mut tag_object = None;
    for line in stdout.lines() {
        let Some((sha, reference)) = line.split_once('\t') else {
            continue;
        };
        if reference == format!("refs/tags/{git_ref}^{{}}") {
            peeled = Some(sha.to_string());
        } else if reference == format!("refs/tags/{git_ref}") {
            tag_object = Some(sha.to_string());
        }
    }
    let sha = peeled.or(tag_object)?;
    if sha_regex().is_match(&sha) {
        Some(sha)
    } else {
        None
    }
}

/// Collect workflow files (`action.yml`/`action.yaml` at the root and YAML
/// files under `.github/workflows/`) relative to `root`.
pub fn collect_workflow_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for name in ["action.yml", "action.yaml"] {
        let candidate = root.join(name);
        if candidate.is_file() {
            files.push(candidate);
        }
    }
    let workflows_dir = root.join(".github").join("workflows");
    if let Ok(entries) = std::fs::read_dir(&workflows_dir) {
        let mut nested: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|ext| ext.to_str())
                        .map(|ext| ext == "yml" || ext == "yaml")
                        .unwrap_or(false)
            })
            .collect();
        nested.sort();
        files.extend(nested);
    }
    files
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const SHA: &str = "11bd71901bbe5b1630ceea73d27597364c9af683";

    fn fixed_resolver(_repo: &str, _git_ref: &str) -> Option<String> {
        Some(SHA.to_string())
    }

    #[test]
    fn flags_tag_pinned_and_allows_sha_pinned() {
        let yaml = r#"
steps:
  - uses: actions/checkout@v4
  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
  - uses: ./local-action
"#;
        let file = ScannedFile {
            rel_path: ".github/workflows/ci.yml",
            abs_path: Path::new(".github/workflows/ci.yml"),
            size_bytes: yaml.len() as u64,
            content: Some(yaml),
        };
        let findings = UnpinnedActionsRule.check_file(&file, &Config::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, Some(3));
        assert_eq!(findings[0].rule_id, "GHA001");
    }

    #[test]
    fn pin_action_line_preserves_prefix_and_appends_version_comment() {
        let line = "      - uses: actions/checkout@v4";
        let rewritten = pin_action_line(line, SHA).unwrap();
        assert_eq!(
            rewritten,
            format!("      - uses: actions/checkout@{SHA} # v4")
        );
    }

    #[test]
    fn pin_action_line_keeps_existing_comment() {
        let line = "    uses: actions/checkout@v4 # keep me";
        let rewritten = pin_action_line(line, SHA).unwrap();
        assert_eq!(
            rewritten,
            format!("    uses: actions/checkout@{SHA} # keep me")
        );
        assert!(!rewritten.contains("@v4@"));
    }

    #[test]
    fn pin_action_line_preserves_subpath_and_quotes() {
        let line = "      - uses: \"github/codeql-action/init@v3\"";
        let rewritten = pin_action_line(line, SHA).unwrap();
        assert_eq!(
            rewritten,
            format!("      - uses: \"github/codeql-action/init@{SHA}\" # v3")
        );
    }

    #[test]
    fn rewrite_uses_lines_pins_unpinned_and_skips_immutable_refs() {
        let yaml = "\
steps:
  - uses: actions/checkout@v4
  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
  - uses: ./local-action
  - uses: docker://alpine@sha256:abc
  # - uses: actions/checkout@v4
";
        let mut resolver = fixed_resolver;
        let result = rewrite_uses_lines(yaml, &mut resolver);
        assert_eq!(result.pinned, 1);
        assert!(result.unresolved.is_empty());
        assert!(result
            .content
            .contains(&format!("  - uses: actions/checkout@{SHA} # v4\n")));
        assert!(result.content.contains(
            "  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2"
        ));
        assert!(result.content.contains("  - uses: ./local-action"));
        assert!(result
            .content
            .contains("  - uses: docker://alpine@sha256:abc"));
        assert!(result.content.contains("  # - uses: actions/checkout@v4"));
        assert!(result.content.ends_with('\n'));
    }

    #[test]
    fn rewrite_uses_lines_reports_unresolvable_refs() {
        let yaml = "steps:\n  - uses: actions/checkout@v4\n";
        let mut resolver = |_repo: &str, _git_ref: &str| None;
        let result = rewrite_uses_lines(yaml, &mut resolver);
        assert_eq!(result.pinned, 0);
        assert_eq!(result.unresolved, vec!["actions/checkout@v4".to_string()]);
        assert_eq!(result.content, yaml);
    }

    #[test]
    fn rewrite_uses_lines_resolves_only_owner_repo_for_subpaths() {
        let yaml = "steps:\n  - uses: github/codeql-action/init@v3\n";
        let mut seen = Vec::new();
        let mut resolver = |repo: &str, git_ref: &str| {
            seen.push((repo.to_string(), git_ref.to_string()));
            Some(SHA.to_string())
        };
        let result = rewrite_uses_lines(yaml, &mut resolver);
        assert_eq!(result.pinned, 1);
        assert_eq!(
            seen,
            vec![("github/codeql-action".to_string(), "v3".to_string())]
        );
    }
}
