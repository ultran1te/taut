# GitHub Actions & Depot CI Integration

`taut` ships a composite GitHub Action (`action.yml`) designed for **GitHub-hosted runners** (`ubuntu-latest`, `macos-latest`, `windows-latest`) and **Depot runners**, with zero script-injection exposure, mandatory `SHA256SUMS.txt` verification for downloaded binaries, zero ANSI escape noise in CI logs (`--json` / `--agent` / `--no-input`), and silent passes on clean or `InfoOnly` commits.

---

## Quick Start (GitHub Actions)

```yaml
name: taut X-Ray Receipt

on:
  pull_request:

permissions:
  contents: read
  pull-requests: write # needed only if comment-on-pr is 'true'

jobs:
  taut:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: ultran1te/taut@v3
        with:
          comment-on-pr: 'true'
          fail-on-flagged: 'false'
```

> **Note:** Pass `fetch-depth: 0` to `actions/checkout@v4` so the PR merge-base is present locally. If a shallow clone is detected, `action.yml` attempts a single-commit fetch of `base` and `head` and logs a warning if merge-base is unavailable.

---

## Depot CI with Warm-Cache Base Replay

On **Depot** runners (`depot-ubuntu-*`), persistent NVMe caches accelerate incremental Rust, Go, and Node builds. Point `cache-dir` at a persistent path (or let `taut replay --cached` reuse its default worktree) so unchanged files keep their exact path and mtime across replays:

```yaml
name: taut X-Ray + Base Replay

on:
  pull_request:

permissions:
  contents: read
  pull-requests: write

jobs:
  verify:
    runs-on: depot-ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: ultran1te/taut@v3
        with:
          forbid: |
            src/auth/**
            infra/production/**
          replay-cmd: 'cargo test --test integration'
          cache-dir: '/tmp/taut-replay-cache'
          fail-on-flagged: 'true'
```

When `replay-cmd` is set:
- If no existing dedicated test or fixture files changed, `taut replay` returns `skipped_no_test_changes` in milliseconds without running the test command.
- If existing test/fixture files changed, `taut replay --cached` restores the untouched `base` versions onto `head` in the persistent replay worktree (using an isolated `CARGO_TARGET_DIR` inside the cache directory so it never locks your main build directory) and runs `replay-cmd`.
- A `behavior_broken` verdict always exits non-zero (code `2`).

---

## Action Inputs & Outputs

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `base` | PR base SHA / push `before` | Explicit base commit or ref |
| `head` | PR head SHA / `HEAD` | Explicit head commit or ref |
| `allow` | `""` | Newline- or comma-separated allow globs (unbypassable inline lane) |
| `forbid` | `""` | Newline- or comma-separated forbid globs (always overrides `allow`) |
| `replay-cmd` | `""` | Optional explicit test command for Base Replay |
| `strict` | `'false'` | Escalate routine `Severity::Info` assertion updates from `info_only` to `flagged` |
| `fail-on-flagged` | `'false'` | Exit `2` when receipt is `flagged` (or replay is `interface_changed`/`timed_out`) |
| `comment-on-pr` | `'true'` | Post/update a single `◈──◈ taut` PR comment when `flagged`; silent on `clean` and `info_only` |
| `version` | `'latest'` | Release tag to download (`latest`, `v3.1.0`), or `'source'` to build from the action via Cargo |
| `cache-dir` | `""` | Optional persistent cache directory for `taut replay --cached` |
| `working-directory` | `'.'` | Path to the target git repository |
| `github-token` | `${{ github.token }}` | Token used for PR comment updates |

### Outputs

| Output | Description |
| --- | --- |
| `verdict` | `clean`, `clean_unverified`, `info_only`, or `flagged` |
| `high-count` | Number of `Severity::High` findings |
| `info-count` | Number of `Severity::Info` findings |
| `receipt-json` | File path to the JSON receipt emitted by `taut check --json` |
| `replay-verdict` | Base Replay verdict (`refactor_safe`, `behavior_broken`, `interface_changed`, `skipped_no_test_changes`, `timed_out`, or empty) |

---

## PR Comment Hygiene

- **Accurate three-dot PR diffs:** On `pull_request` / `pull_request_target` events, `action.yml` uses `base...head` (merge-base diff) so new commits merged into `main` after a PR branches are never misreported as removed tests or snapped wires.
- **Silent on `clean`, `clean_unverified`, and `info_only`:** By default (`strict: 'false'`), `action.yml` posts **zero comments** unless a `Severity::High` issue (or broken replay) occurs.
- **Zero ANSI noise:** Workflow logs run with `--agent --no-input`, and PR comments strip any untrusted terminal escape sequences before posting under the `### ◈──◈ taut` header with the matching Tension State badge (`◈✕─◈ SNAPPED`, `◈··◈ FRAYED`, or `◈~~◈ SLACK`).
- **Single updating comment (author-scoped):** When flagged, `action.yml` posts one comment tagged with `<!-- taut-xray-receipt -->` and only patches existing comments authored by the action's own bot/token user (preventing third-party comment hijacking).
- **Auto-resolution:** If a previously flagged PR clears its High-Risk findings on a later push, the existing comment is updated to `◈──◈ taut — TAUT (resolved, 0 high-risk findings).`

---

## Security Model

- **No GitHub Actions script injection:** Every input and GitHub event field is passed exclusively through step-level `env:` variables — never interpolated via `${{ ... }}` inside `run:` blocks.
- **Mandatory SHA-256 verification:** Prebuilt binaries downloaded from GitHub Releases (`ultran1te/taut`) are always verified against `SHA256SUMS.txt` over HTTPS/TLS 1.2 before extraction. Any checksum mismatch fails the job immediately.
- **Safe glob & argument passing:** `allow`/`forbid` patterns are parsed under `set -f` (`noglob`) and passed as `--allow=<pattern>` / `--forbid=<pattern>`, preventing wildcard expansion and flag confusion.
- **Unbypassable CI lanes:** `action.yml` passes `--no-lane` plus explicit inline `--allow`/`--forbid` flags so committed or local worktree state cannot weaken CI policy.
- **Read-only checks by default:** Unless `replay-cmd` is explicitly configured by the workflow author, `action.yml` never executes any repository code.
