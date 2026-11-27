# taut

**Stop AI agents from moving the goalposts in your tests and PRs.**

Coding agents and busy refactors fail in quiet, expensive ways: they edit an existing test's assertion to make a broken change pass (`403 → 200`), delete a CSS variable or API route still referenced across the repo, wander outside their task directory, or ship parallel git worktrees that `git merge` cleanly while breaking each other at runtime.

**taut** is a single, fast Rust binary with **zero config files to commit, zero daemon, and zero LLM calls**. It runs on **macOS, Linux, WSL, and Windows** — from Day-0 repositories to multi-year monorepos and parallel git worktrees.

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

Both installers automatically verify the download against `SHA256SUMS.txt` from [GitHub Releases](https://github.com/ultran1te/taut/releases).

<details>
<summary>Or build from source with Cargo</summary>

```bash
cargo install --git https://github.com/ultran1te/taut
```

</details>

---

## Try it in 60 seconds

Point `taut scan` at any existing git repository (100% read-only):

```bash
taut scan --repo /path/to/your/repo --last 100
```

In a second or two, `taut` scans your last 100 first-parent commits and highlights only **High-Risk** shifts by default — staying quiet on new tests, formatting, variable renames, strengthened assertions, and routine expected-value updates (pass `--strict` to view `Info` updates too).

### What a Receipt looks like

```text
X-RAY RECEIPT: a1b2c3d (Refactor billing retries and cleanup styles)
  Files changed: 4 (3 prod, 1 test) | +1 new tests | 12.4ms
  VERDICT: FLAGGED (3 high-risk, 0 info — 0 lane violation(s), 1 snapped wire(s), 2 xray finding(s))
  [1] [HIGH] SNAPPED WIRE (CSS var): `--fs-sm` removed in web/tokens.css — still used in web/dashboard.css
  [2] [HIGH] SECURITY HEADER (Content-Security-Policy in server.rs): + script-src 'unsafe-inline'
  [3] [HIGH] ASSERTION CHANGED (tests/billing.rs::test_retry_limit): resp.status(): 429  →  200
```

---

## High-Risk vs. Info Tiering

Not every changed test expectation is a bug. `taut` separates real regressions from routine edits so PR comments, `taut scan`, and agent hooks stay high-signal:

| Tier | What triggers it | Default behavior |
| --- | --- | --- |
| **`[HIGH]`** | Lane violations, snapped wires, security header diffs (`CSP`, `HSTS`, `X-Frame-Options`, `CORS`), removed/skipped tests, deleted assertions, polarity flips (`!` / `true ↔ false` / `is_ok ↔ is_err`), HTTP error→success downgrades (`4xx/5xx → 2xx`), security/auth assertion shifts, and assertion weakenings (`&& → ||`, `assert_eq! → contains`, loosened `<`/`<=` bounds) | **Flagged** — shown in `taut scan`, alerts in agent hooks (exit `2`), posts PR comment, gates CI when `fail-on-flagged: 'true'` |
| **`[INFO]`** | Routine non-security expected-value updates (e.g. UI copy tweaks, bumped item counts `2 → 3`) | **`INFO ONLY`** — visible in `taut check`, **100% silent** in agent hooks & PR comments, hidden in default `taut scan` |

Pass `--strict` (`taut scan --strict`, `taut check --strict`, `taut hook run --strict`, or `strict: 'true'` in GitHub Actions) whenever you want `[INFO]` findings escalated to `FLAGGED`.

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
# Set an untracked lane for this worktree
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

- `REFACTOR SAFE` — untouched `base` tests still pass against `head` production code.
- `BEHAVIOR BROKEN` — untouched `base` tests fail at runtime/assertion against `head` (exit `2`).
- `INTERFACE CHANGED` — untouched `base` tests no longer compile/bind against `head` (exit `3`).
- `SKIPPED` — no existing dedicated test or fixture files were altered.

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

Drop `taut` into any pull request workflow (works on **Linux, macOS, Windows, and Depot** runners). It stays **100% silent on clean and `InfoOnly` PRs**, updates a single PR Receipt comment when High-Risk issues occur, and can optionally run cached Base Replay riding **Depot's** warm runner cache:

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

`taut hook run` emits **0 bytes (0 tokens)** on both `Clean` and `InfoOnly` changes, and a tight **2–4 line alert** (exit `2`) only when a **High-Risk** issue occurs (pass `--strict` to alert on `Info` too).

```bash
# Inspect ready-to-drop config snippets
taut hook print --claude
taut hook print --cursor
taut hook print --git

# Safely merge into existing configs (idempotent, never clobbers user hooks)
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

We would rather tell you up front where `taut` stops than pretend static analysis is magic:

- **Inline `#[cfg(test)]` modules in Base Replay:** `taut replay` intentionally does *not* overwrite production files containing inline tests (such as `src/*_test.rs` or `#[cfg(test)] mod tests`) because doing so would revert `head` production code too. Those shifts are covered by X-Ray Receipts and listed in the replay plan note.
- **Dynamic runtime wiring:** CSS classes built by string concatenation, reflection-registered routes, or dynamically assembled env var names are not statically linked by `wires`.
- **Syntactic, not formal verification:** X-Ray compares parsed AST assertions and security directives structurally; it does not prove semantic equivalence of arbitrary helper abstractions.
- **Test execution trust boundary:** Analysis commands (`scan`, `check`, `impact`, `lane`, `worktrees`, `hook run`, `mcp` dry-run) are strictly read-only and never execute repository code. `taut replay` *does* execute the test command you specify (or allow to be inferred), so only run `taut replay` on repositories whose code and test commands you trust.

---

## License

[MIT](LICENSE)
