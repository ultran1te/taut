# Changelog

All notable changes to **taut** are documented in this file.

## [3.0.0] - 2026-11-26

### Added
- **Polyglot Tree-sitter X-Ray Engine (`taut check`, `taut scan`)**: Structural expectation-shift detection across Rust, TypeScript/TSX, JavaScript/JSX, Python, and Go, plus a generic fallback for other languages. Detects removed tests, skipped tests, changed/deleted assertions (including table-driven loops and dead-branch bypasses), and directive-level security header changes (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `Access-Control-Allow-Origin`).
- **Cross-Boundary Wires, Impact & Parallel Worktrees (`taut impact`, `taut worktrees`)**: Differential snapped-wire detection for CSS classes, CSS custom properties (`--*`), HTML `id`, `data-testid`, environment/config keys, and API routes; instant per-file wire impact maps; and $O(N)$ invisible cross-worktree collision checks.
- **Per-Worktree Untracked & Inline Lanes (`taut lane`)**: Stores worktree-local `allow`/`forbid` boundaries under `<git-dir>/taut/lane.conf` (never committed, isolated across git worktrees), with unbypassable inline `--allow`/`--forbid` overrides for CI and orchestrators.
- **Cached & Isolated Base Replay (`taut replay`)**: Restores untouched `base` dedicated test and fixture files onto `head` production code to classify changes as `REFACTOR SAFE`, `BEHAVIOR BROKEN`, `INTERFACE CHANGED`, `SKIPPED`, or `TIMED OUT`. Supports persistent fixed-path incremental worktrees (`--cached`, default) and zero-write `git archive` execution (`--isolated`).
- **Zero-Noise Agent & Git Hooks (`taut hook`)**: `print`, `install`, and `run` commands for Claude Code (`PostToolUse`/`Stop`), Cursor (`afterFileEdit`/`stop`), and Git (`pre-commit`). Emits 0 bytes when clean and a tight 2–4 line alert when flagged.
- **Thin Pull-Only MCP Server (`taut mcp`)**: Pure Rust stdio JSON-RPC 2.0 server exposing three bounded, pull-only tools (`taut_receipt`, `taut_impact`, `taut_replay_plan`).
- **1-Line GitHub Action & Depot CI (`action.yml`)**: Security-hardened composite action with silent clean passes, single-comment PR updates when flagged, inline lane enforcement, and cached Base Replay.
- **Universal `--json` Output**: Stable structured JSON output across all subcommands, plus Day-0 (0-commit) and root-commit repository support.
