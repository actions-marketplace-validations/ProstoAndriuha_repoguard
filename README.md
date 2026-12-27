# repoguard

[![CI](https://github.com/ProstoAndriuha/repoguard/actions/workflows/ci.yml/badge.svg)](https://github.com/ProstoAndriuha/repoguard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B-orange.svg)](https://www.rust-lang.org)

**Fast Rust CLI & GitHub Action for PR and repository security, GitHub Actions supply-chain hardening, secret scanning, and anti-AI-slop hygiene.**

Maintainers are flooded with unpinned GitHub Actions, missing workflow permissions, script-injection bugs, leaked credentials, broken licenses, and unreviewed AI-generated placeholder code. `repoguard` catches all of them in milliseconds — locally or inline on every Pull Request, with native GitHub Annotations and **SARIF 2.1.0** output for GitHub Code Scanning.

---

## 30-Second Quickstart (GitHub Action)

Add `.github/workflows/repoguard.yml` to any repository:

```yaml
name: RepoGuard

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  repoguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

      - uses: ProstoAndriuha/repoguard@v0.1.0
        with:
          format: github
          fail-on: error
```

> **Fast & secure by design:** `action.yml` downloads a prebuilt binary verified against `SHA256SUMS.txt` instead of compiling from source on every PR.

### Upload SARIF to GitHub Security Tab

```yaml
- uses: ProstoAndriuha/repoguard@v0.1.0
  with:
    format: sarif
    out: repoguard.sarif
    fail-on: never

- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: repoguard.sarif
```

---

## Local CLI Usage

```bash
# Install from source (Rust 1.82+)
cargo install --git https://github.com/ProstoAndriuha/repoguard

# Scan current repository
repoguard check

# Scan only files changed in your branch / PR
repoguard check --diff origin/main...HEAD

# List all built-in rules
repoguard rules

# Generate starter repoguard.toml
repoguard init

# Pin unpinned GitHub Actions to commit SHAs (requires git network access)
repoguard fix --dry-run
repoguard fix
```

### pre-commit

```yaml
- repo: https://github.com/ProstoAndriuha/repoguard
  rev: v0.1.0
  hooks:
    - id: repoguard
```

---

## Built-in Rules

Every rule lives in its own standalone file under [`src/rules/`](src/rules/) — making it effortless to audit, customize, or contribute new checks.

| Rule ID | Name | Category | Severity | What it checks |
| --- | --- | --- | --- | --- |
| `GHA001` | `unpinned-github-action` | `supply-chain` | `error` | Third-party GitHub Actions pinned by mutable tag instead of full 40-char commit SHA |
| `GHA002` | `workflow-permissions` | `supply-chain` | `error` / `critical` | Missing top-level `permissions:` block or overly broad `permissions: write-all` |
| `GHA003` | `gha-script-injection` | `supply-chain` | `critical` | Untrusted `${{ github.event.* }}` / `${{ inputs.* }}` interpolated inside `run:` shell commands |
| `GHA004` | `pull-request-target-checkout` | `supply-chain` | `critical` | `pull_request_target` workflow that checks out the untrusted PR head (`github.event.pull_request.head.sha` / `.head.ref` / `github.head_ref`) via `actions/checkout` `ref:` |
| `SEC001` | `secret-leak` | `security` | `critical` | Hardcoded API keys (OpenAI, Anthropic, xAI, GitHub, Google, AWS, Stripe, Slack) & private keys |
| `SEC002` | `env-file-committed` | `security` | `critical` | Committed `.env` / `.env.*` files (safe templates like `.env.example`, `.env.sample`, `.env.template` are allowed) |
| `HYG001` | `ai-slop-markers` | `hygiene` | `error` | Unremoved LLM ellipsis placeholders, conversational AI preambles, and placeholder API keys |
| `HYG002` | `valid-license` | `hygiene` | `error` / `warning` | Missing, empty, or unreplaced-template `LICENSE` file |
| `HYG003` | `security-policy` | `hygiene` | `warning` | Missing `SECURITY.md` vulnerability disclosure policy |
| `HYG004` | `large-file-or-binary` | `hygiene` | `warning` | Oversized files or accidental binary blobs (> 2 MiB by default) |
| `HYG005` | `broken-relative-links` | `hygiene` | `warning` | Relative Markdown links in `README.md` pointing at missing files or directories |

### Configuration (`repoguard.toml`)

```toml
# Disable specific rules
disable = ["HYG003"]

# Ignore paths containing these substrings
ignore_paths = ["tests/fixtures", "vendor/"]

# Custom max file size for HYG004 (bytes)
max_file_bytes = 2097152

# Override the severity of individual rules (info, warning, error, critical)
[severity]
HYG005 = "error"
```

Suppress an intentional test fixture line inline with `repoguard:ignore`.

---

## Contributing a New Rule (Great `good first issue`!)

Adding a new rule takes ~40 lines of Rust in a single file under `src/rules/`. See [CONTRIBUTING.md](CONTRIBUTING.md) for the step-by-step template!

## License

MIT — see [LICENSE](LICENSE).
