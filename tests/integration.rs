use repoguard::config::Config;
use repoguard::output::{format_report, OutputFormat};
use repoguard::scanner::scan_repository;
use tempfile::tempdir;

#[test]
fn detects_multiple_security_and_hygiene_issues_and_emits_valid_sarif() {
    let dir = tempdir().unwrap();
    let wf_dir = dir.path().join(".github/workflows");
    std::fs::create_dir_all(&wf_dir).unwrap();

    // Workflow with unpinned action, missing permissions, and script injection
    std::fs::write(
        wf_dir.join("bad.yml"),
        r#"name: Bad CI
on: [pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ github.event.pull_request.title }}"
"#,
    )
    .unwrap();

    // Source file with AI slop and a leaked key
    let src_dir = dir.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let bad_src = format!(
        "fn demo() {{\n    // ... existing {}\n    let k = \"ghp_{}\";\n}}\n",
        "code ...",
        "X".repeat(36)
    );
    std::fs::write(src_dir.join("lib.rs"), bad_src).unwrap();

    let report = scan_repository(dir.path(), &Config::default(), None).unwrap();
    let rule_ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();

    assert!(
        rule_ids.contains(&"GHA001"),
        "expected GHA001 in {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"GHA002"),
        "expected GHA002 in {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"GHA003"),
        "expected GHA003 in {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"SEC001"),
        "expected SEC001 in {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"HYG001"),
        "expected HYG001 in {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"HYG002"),
        "expected HYG002 in {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"HYG003"),
        "expected HYG003 in {rule_ids:?}"
    );

    // Verify SARIF 2.1.0 JSON structure
    let sarif_str = format_report(&report, OutputFormat::Sarif);
    let sarif: serde_json::Value = serde_json::from_str(&sarif_str).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());

    // Verify GitHub Actions annotation format
    let gha = format_report(&report, OutputFormat::Github);
    assert!(gha.contains("::error file=.github/workflows/bad.yml"));
}

#[test]
fn detects_broken_relative_links_in_readme() {
    let dir = tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("docs")).unwrap();
    std::fs::write(dir.path().join("docs/guide.md"), "# Guide\n").unwrap();
    std::fs::write(
        dir.path().join("README.md"),
        "# Repo\n[Guide](docs/guide.md#setup)\n![Logo](docs/guide.md)\n[Broken](docs/missing.md)\n![Broken image](assets/logo.png)\n[Web](https://example.com)\n[Anchor](#top)\n",
    )
    .unwrap();

    let report = scan_repository(dir.path(), &Config::default(), None).unwrap();
    let hyg005: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "HYG005")
        .collect();
    assert_eq!(
        hyg005.len(),
        2,
        "expected exactly 2 broken-link findings, got: {hyg005:?}"
    );
    assert!(hyg005.iter().all(|f| f.file == "README.md"));
    assert!(hyg005.iter().any(|f| f.message.contains("docs/missing.md")));
    assert!(hyg005.iter().any(|f| f.message.contains("assets/logo.png")));
    assert!(
        !hyg005.iter().any(|f| f.message.contains("docs/guide.md")),
        "valid links (incl. anchor fragments) must not be flagged"
    );
}

#[test]
fn clean_repository_passes_with_zero_findings() {
    let dir = tempdir().unwrap();
    let wf_dir = dir.path().join(".github/workflows");
    std::fs::create_dir_all(&wf_dir).unwrap();

    std::fs::write(
        dir.path().join("LICENSE"),
        "MIT License\n\nCopyright (c) 2026 Example Org\n\nPermission is hereby granted, free of charge, to any person obtaining a copy.",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("SECURITY.md"),
        "# Security Policy\nReport privately via GitHub Security Advisories.\n",
    )
    .unwrap();
    std::fs::write(
        wf_dir.join("ci.yml"),
        r#"name: CI
on: [push]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: echo "clean"
"#,
    )
    .unwrap();

    let report = scan_repository(dir.path(), &Config::default(), None).unwrap();
    assert!(
        report.findings.is_empty(),
        "expected 0 findings, got: {:?}",
        report.findings
    );
}

#[test]
fn sec002_flags_committed_env_files_but_allows_templates() {
    let dir = tempdir().unwrap();

    // Clean baseline files so only SEC002 findings appear.
    std::fs::write(
        dir.path().join("LICENSE"),
        "MIT License\n\nCopyright (c) 2026 Example Org\n\nPermission is hereby granted, free of charge, to any person obtaining a copy.",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("SECURITY.md"),
        "# Security Policy\nReport privately via GitHub Security Advisories.\n",
    )
    .unwrap();

    // Committed env files that must be flagged.
    std::fs::write(dir.path().join(".env"), "DB_PASSWORD=hunter2\n").unwrap();
    std::fs::write(dir.path().join(".env.production"), "API_KEY=abc\n").unwrap();
    let sub = dir.path().join("config");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join(".env.local"), "TOKEN=xyz\n").unwrap();

    // Safe templates that must NOT be flagged.
    std::fs::write(dir.path().join(".env.example"), "DB_PASSWORD=\n").unwrap();
    std::fs::write(dir.path().join(".env.sample"), "API_KEY=\n").unwrap();
    std::fs::write(dir.path().join(".env.template"), "TOKEN=\n").unwrap();

    let report = scan_repository(dir.path(), &Config::default(), None).unwrap();
    let sec002: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "SEC002")
        .collect();

    let flagged: Vec<&str> = sec002.iter().map(|f| f.file.as_str()).collect();
    assert_eq!(
        sec002.len(),
        3,
        "expected 3 SEC002 findings, got: {flagged:?}"
    );
    assert!(flagged.contains(&".env"));
    assert!(flagged.contains(&".env.production"));
    assert!(flagged.contains(&"config/.env.local"));

    for f in &sec002 {
        assert!(f.remediation.contains(".gitignore"));
        assert!(f.remediation.contains("rotate"));
    }

    // SARIF output must carry the SEC002 remediation guidance.
    let sarif_str = format_report(&report, OutputFormat::Sarif);
    let sarif: serde_json::Value = serde_json::from_str(&sarif_str).unwrap();
    let sarif_text = sarif_str.clone();
    assert!(sarif_text.contains("SEC002"));
    assert!(sarif["version"] == "2.1.0");

    // Terminal/GitHub annotations should reference the env file.
    let gha = format_report(&report, OutputFormat::Github);
    assert!(gha.contains("file=.env"));
}

#[test]
fn gha004_fixture_workflows_flag_head_checkout_only_under_pull_request_target() {
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/gha004");

    for (fixture, expect_gha004) in [
        ("vulnerable-head-sha.yml", true),
        ("vulnerable-head-ref.yml", true),
        ("safe-pull-request.yml", false),
        ("safe-base-checkout.yml", false),
    ] {
        let dir = tempdir().unwrap();
        let wf_dir = dir.path().join(".github/workflows");
        std::fs::create_dir_all(&wf_dir).unwrap();
        let content = std::fs::read_to_string(format!("{fixtures}/{fixture}")).unwrap();
        std::fs::write(wf_dir.join(fixture), content).unwrap();

        let report = scan_repository(dir.path(), &Config::default(), None).unwrap();
        let gha004: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "GHA004")
            .collect();

        if expect_gha004 {
            assert_eq!(gha004.len(), 1, "{fixture}: expected one GHA004 finding");
            assert_eq!(
                gha004[0].severity,
                repoguard::rules::Severity::Critical,
                "{fixture}: GHA004 must be high severity"
            );

            let sarif = format_report(&report, OutputFormat::Sarif);
            assert!(
                sarif.contains("\"id\": \"GHA004\""),
                "{fixture}: SARIF rule metadata"
            );
            assert!(
                sarif.contains("\"ruleId\": \"GHA004\""),
                "{fixture}: SARIF result"
            );
            assert!(
                sarif.contains("\"level\": \"error\""),
                "{fixture}: SARIF level"
            );

            let gha = format_report(&report, OutputFormat::Github);
            assert!(
                gha.contains(&format!("::error file=.github/workflows/{fixture}")),
                "{fixture}: GitHub annotation, got: {gha}"
            );
            assert!(gha.contains("title=repoguard GHA004"), "{fixture}: {gha}");
        } else {
            assert!(gha004.is_empty(), "{fixture}: unexpected GHA004 findings");
        }
    }
}
