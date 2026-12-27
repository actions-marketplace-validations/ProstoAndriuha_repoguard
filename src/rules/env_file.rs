use crate::config::Config;
use crate::rules::{Finding, Rule, RuleMeta, ScannedFile, Severity};

/// SEC002: Flags committed `.env` / `.env.*` files, which almost always
/// contain plaintext credentials and should never be in version control.
pub struct EnvFileRule;

/// Filename suffixes that are safe templates/documentation, not real env files.
const ALLOWED_ENV_SUFFIXES: &[&str] = &[".env.example", ".env.sample", ".env.template"];

fn is_allowed_template(file_name: &str) -> bool {
    ALLOWED_ENV_SUFFIXES.contains(&file_name)
}

fn is_env_file(file_name: &str) -> bool {
    file_name == ".env" || file_name.starts_with(".env.")
}

impl Rule for EnvFileRule {
    fn meta(&self) -> RuleMeta {
        RuleMeta {
            id: "SEC002",
            name: "env-file-committed",
            category: "security",
            default_severity: Severity::Critical,
            description: "Detect committed .env files that may contain plaintext secrets.",
        }
    }

    fn check_file(&self, file: &ScannedFile<'_>, _config: &Config) -> Vec<Finding> {
        let file_name = file.rel_path.rsplit('/').next().unwrap_or(file.rel_path);

        if !is_env_file(file_name) || is_allowed_template(file_name) {
            return Vec::new();
        }

        vec![Finding {
            rule_id: self.meta().id.to_string(),
            severity: Severity::Critical,
            file: file.rel_path.to_string(),
            line: None,
            message: format!(
                "Environment file `{}` is committed to the repository and may expose plaintext secrets.",
                file.rel_path
            ),
            remediation: "Remove the file from version control (`git rm --cached`), add `.env` and `.env.*` (except `.env.example`) to `.gitignore`, and rotate every credential the file contained."
                .to_string(),
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn file_at(rel_path: &str) -> ScannedFile<'_> {
        ScannedFile {
            rel_path,
            abs_path: Path::new(rel_path),
            size_bytes: 16,
            content: Some("KEY=value\n"),
        }
    }

    #[test]
    fn flags_env_and_env_variants() {
        let config = Config::default();
        for path in [
            ".env",
            ".env.local",
            ".env.production",
            "config/.env",
            "deploy/.env.staging",
        ] {
            let findings = EnvFileRule.check_file(&file_at(path), &config);
            assert_eq!(findings.len(), 1, "expected finding for {path}");
            assert_eq!(findings[0].rule_id, "SEC002");
            assert!(findings[0].remediation.contains(".gitignore"));
            assert!(findings[0].remediation.contains("rotate"));
        }
    }

    #[test]
    fn allows_safe_templates_and_normal_files() {
        let config = Config::default();
        for path in [
            ".env.example",
            ".env.sample",
            ".env.template",
            "env.example",
            ".environment",
            "src/main.rs",
        ] {
            let findings = EnvFileRule.check_file(&file_at(path), &config);
            assert!(findings.is_empty(), "unexpected finding for {path}");
        }
    }
}
