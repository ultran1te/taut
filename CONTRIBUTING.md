# Contributing to taut

Thank you for helping keep **taut** fast, deterministic, and easy to understand!

## Design Principles

1. **Zero setup, zero committed config, zero LLM calls.** `taut` runs directly on any git repository from Day 0 to multi-year monorepos.
2. **Silence is the primary feature.** Every false positive wastes reviewer attention and agent context tokens. Adding new tests, reformatting, renaming local variables, or strengthening assertions must stay quiet.
3. **Read-only by default, security-first always.** Analysis commands (`scan`, `check`, `impact`, `worktrees`, `hook run`, `mcp` dry-run) must never mutate the target repository, never execute repository code, and never place repository paths (like `.venv/bin` or `node_modules/.bin`) on `PATH`.
4. **Understandable architecture.** Keep modules small, explicit, and free of hidden magic.

## Architecture Map

| Module | Responsibility |
| --- | --- |
| `src/types.rs` | Shared serializable data types for CLI, JSON output, hooks, and MCP |
| `src/git.rs` | Strictly read-only, injection-safe Git engine (`cat-file --batch`, NUL-delimited diffs, Day-0 support) |
| `src/xray/` | Tree-sitter polyglot test/assertion/security-header diffing (`rust`, `js`, `python`, `go`, `generic`, `security`) |
| `src/wires.rs` | Differential cross-boundary wire snaps, `impact` maps, and $O(N)$ parallel worktree collisions |
| `src/lanes.rs` | Untracked per-worktree and inline `--allow`/`--forbid` glob boundaries |
| `src/replay.rs` | Cached fixed-path and isolated read-only Base Replay runner |
| `src/integrations/` | Zero-noise agent/git hooks (`hooks.rs`) and thin pull-only stdio MCP server (`mcp.rs`) |
| `src/lib.rs`, `src/main.rs` | Unified receipt compaction (`build_receipt_lines`, `run_check_receipt`) and `clap` CLI |

## Development Workflow

Requirements: Rust stable toolchain (`rustfmt`, `clippy`) and `git`.

```bash
# Format check
cargo fmt --all -- --check

# Lint (warnings are errors in CI)
cargo clippy --all-targets -- -D warnings

# Run unit + integration test suites
cargo test --all-targets

# Build release binary
cargo build --release
```

## Security Invariants for Contributors

- **Git argument safety:** Always validate external revisions (`git::validate_rev`) and pass `--` / `--end-of-options` before untrusted revisions or paths. Never enable repo-controlled diff drivers (`--no-ext-diff --no-textconv`).
- **Path confinement:** Never restore files or write hooks through symlinks or `..` paths escaping the repository or scratch root.
- **GitHub Actions safety:** Never interpolate `${{ ... }}` directly inside `run:` strings in `action.yml` or workflows; pass every input through step-level `env:`.
- **Signal hygiene:** Every new detector must ship with both positive tests (catches the real regression) and negative tests (stays silent on clean refactors/new tests).
