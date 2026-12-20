# Roadmap

## v0.2 — Deeper Supply-Chain & PR Hygiene Rules
- [x] `GHA004`: Detect `pull_request_target` with unsafe PR head checkout
- [ ] `SEC002`: Detect `.env` files committed to Git
- [ ] `HYG005`: Detect broken relative markdown links in `README.md`
- [ ] `DEP001`: Flag unpinned `pip install` / `curl | sh` in CI scripts

## v0.3 — Auto-Fix & Ecosystem
- [ ] `repoguard fix` to automatically pin GitHub Actions to their latest commit SHA via GitHub API
- [ ] Pre-commit hook integration (`.pre-commit-hooks.yaml`)
- [ ] Homebrew & crates.io distribution

Want to build one of these rules? Check [`good first issue`](https://github.com/ProstoAndriuha/repoguard/labels/good%20first%20issue)!
