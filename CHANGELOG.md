# Changelog

All notable changes to **taut** are documented in this file.

## [3.2.1] - 2026-12-04

### Fixed
- **Local Scars Shared Across Linked Worktrees**:
  - Local untracked scars are now stored in `<git-common-dir>/taut/scars.toml` (instead of per-worktree `<git-dir>`), so linked subagent worktrees inherit repo-wide local scars immediately while still reading any legacy per-worktree file.
- **Renamed & Strengthened Tests No Longer Flagged as `TEST REMOVED`**:
  - When an existing test is renamed inside the same file while preserving or strengthening its assertions, `taut` now pairs `old_test → new_test` and diffs assertions normally—staying silent on rename + strengthen while still catching rename + weaken or rename + skip.
- **Expanded Mid-Merge & Merge-Gate Detection in Hooks**:
  - `is_merge_or_rebase_in_progress()` now checks `MERGE_MSG`, `SQUASH_MSG`, `MERGE_MODE`, `AUTO_MERGE`, and `index.lock` in addition to `MERGE_HEAD`/`REBASE_HEAD`/`CHERRY_PICK_HEAD`, keeping hooks silent during squash merges and pre-merge-commit gates held open by another process.

## [3.2.0] - 2026-12-02

### Added
- **Lightweight Path-Scoped Scars & Tamper Protection (`taut scar`)**:
  - Record past learnings and optional deterministic `forbid_regex` / `require_regex` guardrails scoped to file globs (`taut scar add --glob "..." --title "..." --note "..." [--shared]`) — zero AST hashes, zero link-file rot.
  - Merges local untracked `<git-dir>/taut/scars.toml` with optional team-shared `.taut/scars.toml`; surfaces automatically in `taut impact`, `taut check`, and MCP tools.
  - **Self-protected vs `base`:** deleting or weakening any existing `[[scar]]` (removed entry, narrowed globs, or altered/dropped regex) in `.taut/scars.toml` is flagged as `[HIGH] GUARDRAIL WEAKENED` so agents cannot edit away their own checks.
- **Universal Config & Script Safety Guardrails (`GUARDRAIL WEAKENED`)**:
  - Stack-agnostic differential checks across shell scripts (`.sh`/`.bash`: removing `set -e`/`-u`/`-o pipefail`, adding `chmod 777`, `curl | sh`, or unquoted `rm -rf $VAR`) and config/manifest files (`.yaml`/`.yml`/`.toml`/`.json`/`.conf`/`.env*` + `.in`/`.tmpl` templates: adding TLS verification bypasses like `insecureSkipVerify: true` / `rejectUnauthorized: false` / `verify_ssl: false`, weakening `tls`/`ssl`/`sslmode`, or weakening privilege isolation flags like `privileged: true`, `runAsNonRoot: true → false`, `readOnlyRootFilesystem: true → false`, `allowPrivilegeEscalation: false → true`). Domain-specific rules (K8s, Postgres, custom ADRs) live cleanly in `.taut/scars.toml` instead of core.
- **Prometheus Metric Family & Shell/YAML Env Wires**:
  - Added `WireKind::Metric` mapping Prometheus metric families across Rust/Go/Python definitions (including multiline builder calls and `# HELP`/`# TYPE`) ↔ Grafana JSON dashboards, Prometheus rules, `docs/metrics.md`, and shell probe scripts.
  - Expanded `EnvVar` wires to cover K8s `- name: KEY`, shell `$KEY`/`${KEY}`/`${KEY:=...}`, `.yaml.in`/`.tmpl` templates, and Rust `*env*("KEY")` helper wrappers.
- **Per-Target Cargo Replay (`taut replay --keep-going`)**:
  - Runs each restored Rust `tests/*.rs` integration target individually so one interface-changed test file never prevents the remaining base test targets from being verified.
- **Transparent `taut worktrees` Reporting & `taut lane status`**:
  - `taut worktrees` now reports `total_worktrees`, exact `checked_branches`, and `skipped_merged` / `skipped_duplicate` / `skipped_internal` counts.
  - Added `taut lane status` alias for `taut lane show`, complete `--help` flag descriptions, and `lane=none` visibility in `taut check`.

### Fixed
- **Blocking Hooks Print to `stderr`, Skip Active Merges, & Never Infinite-Loop**:
  - `taut hook run` now prints blocking (`exit 2`) reports to `stderr` so Claude Code / Cursor Stop & PostToolUse hooks display the actual findings instead of `"No stderr output"`.
  - Hooks automatically stay silent during active merges, rebases, cherry-picks, or reverts (`MERGE_HEAD`, `REBASE_HEAD`, `CHERRY_PICK_HEAD`, `rebase-merge/`, `rebase-apply/`).
  - Blocking Stop hooks (`--pre-handoff`) alert **once per exact finding-set hash** so an agent pauses to verify or explain owner-ordered changes without getting trapped in an infinite Stop loop—while `taut check`, `pre-commit`, and CI always report every finding honestly (zero self-waiving escape hatches).
- **Scoped CSS Class Matching (Zero Bare-Word False Positives)**:
  - CSS class consumers now match strictly inside `class="..."`, `className="..."`, `className={...}` string literals, `classList.*`, `getElementsByClassName`, and quoted `.cls` selectors — eliminating false positives on JSX text (e.g. `"service account"`) and sibling prop names (`code={...}`).
- **Move-Aware Assertion Diffing**:
  - Extracting assertions into a called helper or moving them across changed files in the same diff no longer triggers false `ASSERTION DELETED` alerts, while still catching uncalled dead helpers and skipped tests.
- **Non-Ancestor Base Range Warning**:
  - `taut check base..head` now warns with `base_not_ancestor: true` and suggests `base...head` when `base` is not an ancestor of `head`.
- **Broken Pipe (`EPIPE`) Safety**:
  - Piping `taut scan -n 100 | head` exits cleanly with code `0` instead of panicking with exit `101`.
- **File Counts, Git-Ignored Lane Paths, & `InfoOnly` Clarity**:
  - Fixed header file counts (`prod` + `test` + `other` now add up cleanly without double-counting Rust files with inline `#[cfg(test)]` modules).
  - Git-ignored untracked paths (e.g. `.superpowers/`) no longer count as lane violations.
  - `--agent` mode now renders `InfoOnly` receipts as `CHECK TAUT(info-only)` so agents do not misread exit `0` as a warning.

## [3.1.1] - 2026-11-27

### Added
- **Local-First `taut init` Command**:
  - One-command local setup with zero tracked files committed and zero CI/CD required: installs a fast local git `pre-commit` hook (`--advisory` by default so WIP commits are never blocked, or `--block` to exit `2` on `HIGH`), auto-detects `.claude/` (in repo or `$HOME/.claude`) to install silent Claude Code hooks into `.claude/settings.local.json` (excluded via `.git/info/exclude` so `git status` stays clean; skips if tracked), notes `.cursor/` if detected, and runs a quick read-only 20-commit scan (skip with `--no-scan`).
  - Added `"Initialize local hooks (taut init)"` directly inside the bare `taut` interactive dashboard.
- **Advisory Hook Mode (`taut hook run --advisory`)**:
  - Stays 100% silent (0 bytes, exit `0`) on `Clean` and `InfoOnly`, and prints a compact Issue-First Brand Kit advisory card while still exiting `0` on `Severity::High` (respecting `NO_COLOR`/`CLICOLOR=0`/`TERM=dumb`/non-TTY; 0 ANSI in `--agent`).
- **Issue-First Two-Line Diagnostic Cards**:
  - Redesigned finding lines across `check`, `scan`, `impact`, `worktrees`, `lane check`, and interactive TUI preview rails so the actual issue (`404 → 200`, snapped wire, security header diff, removed test) always appears immediately on Line 1, with the file path and symbol cleanly muted on Line 2 (with UTF-8-safe smart path truncation in TUI rails).
- **Local-First & Demo-First README**:
  - Added hero demo GIF (`assets/demo.gif`) and reorganized `README.md` around the 2-step local workflow (`install` -> `taut init`), tucking optional CI, Depot, Lanes, Worktrees, and MCP guides into a dedicated power-tools section.

## [3.1.0] - 2026-11-27

### Added
- **High-Tensile Brand Kit & Diagnostic Rails (`◈──◈ taut`)**:
  - Four color + shape Tension States mapped cleanly to v3 semantics: `TAUT ◈──◈` (clean / in lane / refactor safe), `SLACK ◈~~◈` (info-only / unverified / interface changed), `SNAPPED ◈✕─◈` (high-risk flagged / snapped wire / lane spillover / security header / broken replay / worktree collision), and `FRAYED ◈··◈` (removed test / skipped test / deleted assertion).
  - Rounded diagnostic rails (`╭`, `│`, `├`, `╰`, `─`), 2-space left gutter, micro-timings (`· 4.1ms`), and `fix` resolution hints across every command.
  - Strict terminal escape sanitization stripping untrusted CSI/OSC sequences and control bytes from repo text before rendering.
- **Cross-Platform Interactive TUI (`crossterm`)**:
  - Bare `taut` in an interactive TTY launches the live repository dashboard (current branch, active lane, latest commit status, and single-select command launcher).
  - `taut scan -i` (scrollable commit history with `h` High-Risk/All toggle, live diagnostic preview rail, `Enter` full expand, `r` Base Replay dry-run preview).
  - `taut check -i` (interactive finding step-through with Base Replay and wire impact actions).
  - `taut lane set` (multi-select `[ ]` / `[◈]` / `[✕]` worktree directory configurator with live file-count preview when invoked without flags in a TTY).
  - `taut hook install` (multi-select hook target installer with live config preview when invoked without a target flag in a TTY).
  - RAII terminal guard with panic cleanup and automatic non-TTY fallback so pipes and CI never hang.
- **Strict Color & Agent Ergonomics**:
  - Added global `--agent` (compact, zero-ANSI, zero-TUI output for LLMs and scripts), `--no-color`, and `--no-input` flags.
  - Auto-respects `NO_COLOR`, `CLICOLOR=0`, `TERM=dumb`, and non-TTY stdout (zero ANSI escape bytes); supports `CLICOLOR_FORCE=1`.
- **Integrations & CI Polish**:
  - Generated Claude Code, Cursor, and Git hook configs now pass `--agent` explicitly; `taut hook run` sanitizes all output lines and guarantees zero ANSI escape bytes.
  - `action.yml` passes `--json` / `--agent` / `--no-input` for zero-ANSI CI logs and formats flagged PR comments with the `◈──◈ taut` signature header and Tension State badge.

## [3.0.0] - 2026-11-27

### Added
- **Severity Tiering (`High` vs. `Info` + `--strict`)**: Separates real regressions (lane violations, snapped wires, security header changes, removed/skipped tests, deleted assertions, polarity flips, HTTP `4xx/5xx → 2xx` downgrades, security/auth assertion shifts, and assertion weakenings) from routine expected-value updates (`InfoOnly`). Default `taut scan`, agent hooks, and PR comments stay silent on `Clean` and `InfoOnly`; pass `--strict` to flag `Info` too.
- **Polyglot Tree-sitter X-Ray Engine (`taut check`, `taut scan`)**: Structural expectation-shift detection across Rust, TypeScript/TSX, JavaScript/JSX, Python, and Go, plus a generic fallback for other languages. Detects removed tests, skipped tests, changed/deleted assertions (including table-driven loops and dead-branch/uninvoked-closure bypasses), and directive-level security header changes (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `Access-Control-Allow-Origin`).
- **Cross-Boundary Wires, Impact & Parallel Worktrees (`taut impact`, `taut worktrees`)**: Differential snapped-wire detection for CSS classes, CSS custom properties (`--*`), HTML `id`, `data-testid`, environment/config keys, and API routes; instant per-file wire impact maps; and $O(N)$ invisible cross-worktree collision checks.
- **Per-Worktree Untracked & Inline Lanes (`taut lane`)**: Stores worktree-local `allow`/`forbid` boundaries under `<git-dir>/taut/lane.conf` (never committed, isolated across git worktrees), with unbypassable inline `--allow`/`--forbid` overrides for CI and orchestrators.
- **Cached & Isolated Base Replay (`taut replay`)**: Restores untouched `base` dedicated test and fixture files onto `head` production code to classify changes as `REFACTOR SAFE`, `BEHAVIOR BROKEN`, `INTERFACE CHANGED`, `SKIPPED`, or `TIMED OUT`. Supports persistent fixed-path incremental worktrees (`--cached`, default) and zero-write isolated exports (`--isolated`) across Unix and Windows.
- **Zero-Noise Agent & Git Hooks (`taut hook`)**: `print`, `install`, and `run` commands for Claude Code (`PostToolUse`/`Stop`), Cursor (`afterFileEdit`/`stop`), and Git (`pre-commit`). Emits 0 bytes on `Clean` and `InfoOnly`, and a tight 2–4 line alert on `Severity::High` (or `--strict`).
- **Thin Pull-Only MCP Server (`taut mcp`)**: Pure Rust stdio JSON-RPC 2.0 server exposing three bounded, pull-only tools (`taut_receipt`, `taut_impact`, `taut_replay_plan`) with `high_count`/`info_count`/`severity` reporting and strict path/size bounds.
- **Cross-Platform Prebuilt Releases & 1-Line Installers**: GitHub Release builds + `SHA256SUMS.txt` for Linux/WSL (`x86_64`, `aarch64`), macOS (`arm64`, `x86_64`), and Windows (`x86_64`), with checksum-verifying `install.sh` and `install.ps1`.
- **1-Line GitHub Action & Depot CI (`action.yml`)**: Security-hardened composite action (`ultran1te/taut@v3`) working across Linux, macOS, Windows, and Depot runners, with `SHA256SUMS.txt` verification, three-dot PR diffs, silent clean/`InfoOnly` passes, single author-scoped PR comment updates, inline lane enforcement, and cached Base Replay.
- **Universal `--json` Output**: Stable structured JSON output across all subcommands, plus Day-0 (0-commit) and root-commit repository support.
