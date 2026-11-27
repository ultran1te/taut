# ◈──◈ taut

**Stop AI agents from moving the goalposts in your tests and PRs.**

Coding agents and busy refactors fail in quiet, expensive ways: they edit an existing test's assertion to make a broken change pass (`403 → 200`), delete a CSS variable or API route still referenced across the repo, wander outside their task directory, or ship parallel git worktrees that `git merge` cleanly while breaking each other at runtime.

`taut` is a single, fast Rust binary with **zero config files to commit, zero daemon, and zero LLM calls**. It runs on **macOS, Linux, WSL, and Windows** — from Day-0 repositories to multi-year monorepos and parallel git worktrees.

---

## Install (1 line)

### macOS, Linux, and WSL

```sh
curl -fsSL https://raw.githubusercontent.com/ultran1te/taut/main/install.sh | sh
```

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/ultran1te/taut/main/install.ps1 | iex
```

Both installers verify downloads against `SHA256SUMS.txt` from [GitHub Releases](https://github.com/ultran1te/taut/releases).

<details>
<summary>Or build from source with Cargo</summary>

```bash
cargo install --git https://github.com/ultran1te/taut
```

</details>

---

## Try it in 60 seconds

Run `taut` interactively in any git repository, or point `taut scan` at commit history (100% read-only):

```bash
taut                                        # Interactive repo dashboard (TTY)
taut scan --repo /path/to/repo --last 100   # Scan last 100 commits for High-Risk shifts
```

### What a Receipt looks like

```text
  ◈──◈  taut   v3.1.0

  ╭─ ◈✕─◈ SNAPPED  a1b2c3d (Refactor billing retries and cleanup styles)  · 12.4ms
  │  files  4 changed (3 prod, 1 test, +1 new tests)
  │  count  3 high · 0 info (0 lane · 1 wire · 2 xray)
  ├────────────────────────────────────────────────────────────────
  │  ◈✕─◈ [HIGH] SNAPPED WIRE (CSS var)  `--fs-sm` removed in web/tokens.css — still used in web/dashboard.css
  │  ◈✕─◈ [HIGH] SECURITY HEADER (Content-Security-Policy in server.rs)  + script-src 'unsafe-inline'
  │  ◈✕─◈ [HIGH] ASSERTION CHANGED (tests/billing.rs::test_retry_limit)  resp.status(): 429  →  200
  ├────────────────────────────────────────────────────────────────
  │  fix    restore removed wire providers or update consumers; inspect with `taut impact web/tokens.css`
  │  fix    confirm the security header policy change is intentional
  │  fix    run `taut replay` to verify untouched base tests against head code
  ╰─
```

When nothing shifted, `taut` reports `◈──◈ TAUT` — and agent hooks emit **0 bytes (0 tokens)**.

---

## The 4 Tension States & Severity Tiering

Every command uses both color and shape redundancy so status is unmistakable on any terminal:

| State | Glyph | Meaning in `taut` | Default behavior |
| --- | --- | --- | --- |
| **`TAUT`** | `◈──◈` | Clean receipt, in-lane working tree, or `REFACTOR SAFE` Base Replay | Pass (exit `0`), silent in hooks & PR comments |
| **`SLACK`** | `◈~~◈` | Routine `[INFO]` assertion updates (`InfoOnly`), unverified prod-only diff (`CleanUnverified`), or `INTERFACE CHANGED` replay | Visible in `taut check`, **100% silent** in hooks & PR comments, hidden in default `taut scan` |
| **`SNAPPED`** | `◈✕─◈` | Lane violation, snapped cross-boundary wire, security header diff, High-Risk assertion shift (polarity flip, `4xx/5xx → 2xx` downgrade, security/auth expectation, assertion weakening), `BEHAVIOR BROKEN` replay, or worktree collision | **Flagged** — shown in `taut scan`, alerts in hooks (exit `2`), posts PR comment, gates CI with `--fail-on-flagged` |
| **`FRAYED`** | `◈··◈` | Removed test, skipped/ignored test, or deleted assertion (severed guardrail) | **Flagged** — shown in `taut scan`, alerts in hooks (exit `2`), posts PR comment, gates CI with `--fail-on-flagged` |

Pass `--strict` (`taut scan --strict`, `taut check --strict`, `taut hook run --strict`, or `strict: 'true'` in GitHub Actions) to escalate `[INFO]` updates to `FLAGGED`.

---

## Interactive TUI & Agent Ergonomics

In an interactive terminal (macOS, Linux, WSL, Windows), `taut` provides flicker-free keyboard navigation (`↑`/`↓` or `j`/`k`, `Space` to toggle, `Enter` to confirm, `Esc`/`q` to exit):

```bash
taut                   # Live repo dashboard (branch, lane, latest commit, action launcher)
taut scan -i           # Scrollable commit list (`h` High-Risk/All, `Enter` expand, `r` replay plan)
taut check -i          # Step through findings with inline Base Replay & wire impact actions
taut lane set          # Multi-select directories ([ ] / [◈] allow / [✕] forbid) with live preview
taut hook install      # Multi-select Claude Code / Cursor / Git hook installer with config preview
```

### Zero-ANSI & Agent Mode (`--agent`, `NO_COLOR`)

When running inside scripts, CI pipelines, or AI agent tool calls, `taut` never hangs waiting for input and never leaks ANSI escape bytes:

- **`--agent`**: Ultra-compact plain text, zero ANSI escape bytes, zero box chrome, zero TUI.
- **`--no-color`** / **`--no-input`** / **`--json`**: Explicit opt-outs for color, TUI, or structured JSON output on every subcommand.
- **Automatic color policy**: Color automatically turns off (0 ANSI bytes) when stdout is not a TTY, or when `NO_COLOR` (non-empty), `CLICOLOR=0`, or `TERM=dumb` is set. Set `CLICOLOR_FORCE=1` to force ANSI styling when piping to a color-aware pager.
- **Terminal escape sanitization**: Untrusted commit subjects, paths, wire names, and assertions have CSI/OSC control sequences stripped before rendering.

---

## The 4-Step Napkin Model

```text
1. lane   ──▶  Keep an edit inside its task neighborhood (untracked per worktree)
2. wires  ──▶  See cross-boundary contracts before/after editing (`impact` & `worktrees`)
3. check  ──▶  Deterministic X-Ray Receipt for a commit, branch diff, or working tree
4. replay ──▶  Run untouched `base` tests & fixtures against `head` production code
```

### 1. Lanes — Keep changes inside the task neighborhood

Lanes are stored untracked inside `<git-dir>/taut/lane.conf`, so `git status` stays clean and each parallel git worktree keeps its own lane. `forbid` always beats `allow`, and inline `--allow`/`--forbid` flags on `taut check` override saved lanes so CI and orchestrators cannot be bypassed.

```bash
# Set an untracked lane for this worktree (or run `taut lane set` in a TTY)
taut lane set --allow "src/billing/**" --allow "tests/billing*" --forbid "src/auth/**"

# Check working tree, staged changes, or a commit range
taut lane check --working
taut lane check --staged
taut check --forbid "src/auth/**" main..HEAD
```

### 2. Wires & Impact — Cross-boundary vision

`taut` tracks six cross-boundary wire kinds without project configuration: **CSS classes** (`.foo`), **CSS custom properties** (`--foo`), **HTML `id`**, **`data-testid`**, **environment/config keys** (`FOO_BAR`), and **API routes** (`/api/...`).

A snapped wire only fires differentially — when both provider and consumer existed in `base`, the provider vanished in `head`, and at least one consumer still references it.

```bash
# Map everything connected to the files you are about to edit
taut impact web/tokens.css src/routes/billing.rs

# Catch invisible cross-worktree collisions that `git merge` accepts cleanly
taut worktrees
taut worktrees --compare main feature/new-nav
```

### 3. X-Ray Receipts — Structural shift detection across languages

Powered by Tree-sitter for **Rust, TypeScript/TSX, JavaScript/JSX, Python, and Go** (plus a lightweight generic fallback for other languages):

- Catches removed tests, newly skipped/ignored tests, deleted or shifted assertions (including table-driven loops, dead-branch/uninvoked-closure bypasses), and directive-level security header changes (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `Access-Control-Allow-Origin`).
- Stays silent on brand-new tests, new assertions, comments/formatting, panic-message edits, receiver refactors, and pure assertion strengthenings.

```bash
taut check                         # Inspect HEAD (or working tree on Day-0 repos)
taut check main..HEAD              # Inspect a branch range
taut check --working               # Inspect uncommitted changes
taut check --strict main..HEAD     # Escalate [INFO] findings to FLAGGED too
taut check --json main..HEAD       # Structured JSON (supported on every subcommand)
```

### 4. Base Replay — Prove a refactor didn't move the goalposts

When an existing dedicated test file or test fixture/mock/snapshot changes, `taut replay` checks out `head` in a clean scratch copy, restores **only** the modified/deleted `base` test & fixture files, runs the test command, and reports a crisp verdict:

- `REFACTOR SAFE` (`TAUT`) — untouched `base` tests still pass against `head` production code.
- `BEHAVIOR BROKEN` (`SNAPPED`) — untouched `base` tests fail at runtime/assertion against `head` (exit `2`).
- `INTERFACE CHANGED` (`SLACK`) — untouched `base` tests no longer compile/bind against `head` (exit `3`).
- `SKIPPED` (`TAUT`) — no existing dedicated test or fixture files were altered.

```bash
# Preview restored files and inferred command without executing anything
taut replay --dry-run main..HEAD

# Cached mode (default): reuses one fixed-path worktree + warm build cache
taut replay main..HEAD --cmd "cargo test --test billing"

# Isolated mode: exports `head` into a fresh temp dir (0 bytes written to source repo)
taut replay --isolated main..HEAD --cmd "pytest tests/test_billing.py"
```

---

## 1-Line GitHub Action & Depot CI

Drop `taut` into any pull request workflow (works on **Linux, macOS, Windows, and Depot** runners). It passes `--json` / `--agent` (zero ANSI noise in logs), stays **100% silent on clean and `InfoOnly` PRs**, updates a single `◈──◈ taut` PR Receipt comment when High-Risk issues occur, and can optionally run cached Base Replay riding **Depot's** warm runner cache:

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0

- uses: ultran1te/taut@v3
  with:
    forbid: 'src/auth/**, infra/prod/**'
    replay-cmd: 'cargo test --test integration' # optional
    fail-on-flagged: 'false'                    # set 'true' to gate merges
```

See [docs/ci-and-depot.md](docs/ci-and-depot.md) for Depot runner caching, `--strict` mode, inline lanes, and security details.

---

## Zero-Noise Agent Hooks & Pull-Only MCP

### Agent & Git Hooks

`taut hook run` emits **0 bytes (0 tokens)** on both `Clean` and `InfoOnly` changes, **0 ANSI bytes always**, and a tight **2–4 line plain alert** (exit `2`) only when a **High-Risk** issue occurs (pass `--strict` to alert on `Info` too). Generated hook configs pass `--agent` explicitly.

```bash
# Inspect ready-to-drop config snippets
taut hook print --claude
taut hook print --cursor
taut hook print --git

# Safely merge into existing configs (idempotent, never clobbers user hooks)
taut hook install            # Interactive picker in a TTY
taut hook install --claude   # merges into .claude/settings.local.json
taut hook install --cursor   # merges into .cursor/hooks.json
taut hook install --git      # merges into .git/hooks/pre-commit
```

### Thin Pull-Only MCP Server

`taut mcp` speaks newline-delimited JSON-RPC 2.0 over stdio and exposes **only 3 bounded, pull-only tools** so it never floods an agent's context window:

1. `taut_receipt` — X-Ray Receipt (with `high_count`, `info_count`, per-finding `severity`, and optional `strict: true`) + Wires + inline Lane check.
2. `taut_impact` — instant cross-boundary wire map for repo-relative file(s).
3. `taut_replay_plan` — dry-run Base Replay plan (executes in `--isolated` mode only when both `execute: true` and an explicit `cmd` are provided).

```json
{
  "mcpServers": {
    "taut": {
      "command": "taut",
      "args": ["mcp"]
    }
  }
}
```

See [docs/agent-hooks-and-mcp.md](docs/agent-hooks-and-mcp.md) for full schemas, examples, and safety guarantees.

---

## Honest Limits

We would rather state up front where `taut` stops than pretend static analysis is magic:

- **Inline `#[cfg(test)]` modules in Base Replay:** `taut replay` intentionally does *not* overwrite production files containing inline tests (such as `src/*_test.rs` or `#[cfg(test)] mod tests`) because doing so would revert `head` production code too. Those shifts are covered by X-Ray Receipts and listed in the replay plan note.
- **Dynamic runtime wiring:** CSS classes built by string concatenation, reflection-registered routes, or dynamically assembled env var names are not statically linked by `wires`.
- **Syntactic, not formal verification:** X-Ray compares parsed AST assertions and security directives structurally; it does not prove semantic equivalence of arbitrary helper abstractions.
- **Test execution trust boundary:** Analysis commands (`scan`, `check`, `impact`, `lane`, `worktrees`, `hook run`, `mcp` dry-run) are strictly read-only and never execute repository code. `taut replay` *does* execute the test command you specify (or allow to be inferred), so only run `taut replay` on repositories whose code and test commands you trust.

---

## License

[MIT](LICENSE)
