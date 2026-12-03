# ◈──◈ taut

**Stop AI agents from moving the goalposts in your tests and PRs.**

![taut demo](assets/demo.gif)

Coding agents and fast refactors fail in quiet ways: they change an existing test assertion (`403 → 200`) to make a broken edit pass, delete a CSS variable or API route still used elsewhere, or relax a security header mid-refactor.

`taut` is a single, local-first Rust binary with **zero config files to commit, zero daemon, zero CI/CD required, and zero LLM calls**. It runs offline on **macOS, Linux, WSL, and Windows** across Rust, TypeScript/JavaScript, Python, Go, and more.

---

## Nothing to learn — 2 steps for local dev

### 1. Install (1 line)

**macOS, Linux, and WSL:**

```sh
curl -fsSL https://raw.githubusercontent.com/ultran1te/taut/main/install.sh | sh
```

**Windows (PowerShell):**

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

### 2. Initialize silent local hooks in your repo

```bash
cd your-repo
taut init
```

`taut init` sets up everything locally with **zero tracked files modified** (`git status` stays clean):

- Installs a fast local git `pre-commit` hook (~50ms, zero builds) in **advisory** mode — **0 bytes when clean**, prints a crisp warning card on High-Risk shifts without blocking your WIP commits (pass `taut init --block` if you want commits blocked on High-Risk shifts).
- Auto-detects Claude Code (`.claude/` or `~/.claude`) and installs silent `PostToolUse` + `Stop` hooks into `.claude/settings.local.json` (**0 bytes / 0 tokens** when clean or info-only).
- Runs a quick read-only scan of your last 20 commits so you see immediate value (skip with `--no-scan`).

---

## Direct Local Commands

Use `taut` anytime directly in your terminal — interactively or as fast one-shot commands:

```bash
taut                   # Interactive repo dashboard (branch, lane, latest commit, init & launchers)
taut scan              # Audit the last 100 commits for High-Risk shifts (read-only)
taut scan -i           # Interactive scrollable commit explorer (`h` filter, `Enter` expand, `r` replay plan)
taut check             # X-Ray Receipt for HEAD (or `taut check --working`, `taut check main...HEAD`)
taut check -i          # Interactive step-through of findings with Base Replay & wire impact
taut impact <files>    # Map cross-boundary wires (CSS, env, Prometheus metrics, routes) & matching scars
taut replay            # Run untouched `base` tests & fixtures against `head` production code (`--keep-going` per-target)
taut scar add --glob <g> --title "..." --note "..."  # Path-scoped past decisions & optional regex guardrails
```

### What an Issue-First Receipt looks like

Every finding puts the **actual issue first on Line 1** and the file path/symbol cleanly muted on Line 2 — even on deeply nested monorepo paths:

```text
  ◈──◈  taut   v3.2.0

  ╭─ ◈✕─◈ SNAPPED  a1b2c3d (Refactor billing retries and cleanup styles)  · 12.4ms
  │  files  4 changed (3 prod, 1 test, +1 new tests)
  │  count  3 high · 0 info (0 lane · 1 wire · 2 xray)
  ├────────────────────────────────────────────────────────────────
  │  ◈✕─◈ SNAPPED WIRE        `--fs-sm` (CSS var) · still used in web/dashboard.css
  │       removed in web/tokens.css
  │  ◈✕─◈ SECURITY HEADER     Content-Security-Policy: + script-src 'unsafe-inline'
  │       in server.rs
  │  ◈✕─◈ ASSERTION CHANGED   resp.status(): 429 → 200
  │       in tests/billing.rs :: test_retry_limit
  ├────────────────────────────────────────────────────────────────
  │  fix    restore removed wire providers or update consumers; inspect with `taut impact web/tokens.css`
  │  fix    confirm the security header policy change is intentional
  │  fix    run `taut replay` to verify untouched base tests against head code
  ╰─
```

### The 4 Tension States

| State | Glyph | Meaning | Default behavior |
| --- | --- | --- | --- |
| **`TAUT`** | `◈──◈` | Clean receipt, in-lane working tree, or `REFACTOR SAFE` Base Replay | Pass (exit `0`), 0 bytes in hooks & PR comments |
| **`SLACK`** | `◈~~◈` | Routine `[INFO]` value updates (`InfoOnly`), unverified prod-only diff, or `INTERFACE CHANGED` replay | Visible in `taut check`, **0 bytes** in hooks & PR comments, hidden in default `taut scan` |
| **`SNAPPED`** | `◈✕─◈` | Lane violation, snapped wire (CSS/env/Prometheus metric/API route), security header shift, weakened script/config safety guardrail, scar violation, High-Risk assertion shift (polarity flip, `4xx/5xx → 2xx`, auth/security check, assertion weakening), `BEHAVIOR BROKEN`/`TIMED OUT` replay, or worktree collision | **Flagged** — shown in `taut scan`, alerts in hooks (stderr on blocking exit `2`), posts PR comment |
| **`FRAYED`** | `◈··◈` | Removed test, skipped/ignored test, or deleted assertion | **Flagged** — shown in `taut scan`, alerts in hooks, posts PR comment |

Pass `--strict` (`taut scan --strict`, `taut check --strict`, `taut hook run --strict`) whenever you want `[INFO]` updates flagged too.

### Base Replay — Prove a refactor didn't move the goalposts

When an existing dedicated test file or test fixture/mock/snapshot changes, `taut replay` restores **only** the untouched `base` test & fixture files onto `head` production code in a clean scratch copy and classifies the result:

- `REFACTOR SAFE` (`TAUT`) — untouched `base` tests still pass on `head` code.
- `BEHAVIOR BROKEN` (`SNAPPED`) — untouched `base` tests fail at runtime/assertion (exit `2`).
- `INTERFACE CHANGED` (`SLACK`) — untouched `base` tests no longer compile/bind against `head` (exit `3`).
- `SKIPPED` (`TAUT`) — no existing dedicated test or fixture files changed.

```bash
taut replay --dry-run main..HEAD                          # Preview restored files & command (read-only)
taut replay main..HEAD --cmd "cargo test --test billing"  # Cached mode (reuses warm build cache)
taut replay --keep-going main..HEAD                       # Run each Cargo integration test target individually
taut replay --isolated main..HEAD --cmd "pytest"          # Isolated mode (0 bytes written to source repo)
```

---

## Optional: CI & Power Tools

Everything above works 100% locally and offline. When you want deeper automation, team guardrails, or CI checks, `taut` scales up cleanly:

<details>
<summary><strong>1-Line GitHub Action &amp; Depot CI</strong></summary>

Works on **Linux, macOS, Windows, and Depot** runners. Passes `--json` / `--agent` (zero ANSI noise), stays **100% silent on clean & `InfoOnly` PRs**, updates one `◈──◈ taut` PR comment on High-Risk findings, and supports warm-cache Base Replay on Depot:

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

Full reference: [docs/ci-and-depot.md](docs/ci-and-depot.md)

</details>

<details>
<summary><strong>Lanes — Per-Worktree Task Boundaries</strong></summary>

Keep an agent or refactor inside its assigned directories. Stored untracked at `<git-dir>/taut/lane.conf` (`git status` stays clean, isolated per parallel git worktree). `forbid` always beats `allow`, and inline `--allow`/`--forbid` flags on `taut check` override saved lanes so CI cannot be bypassed:

```bash
taut lane set                                                          # Interactive directory picker (TTY)
taut lane set --allow "src/billing/**" --forbid "src/auth/**"          # Explicit glob lane
taut lane check --working                                              # Check working tree (or --staged)
taut check --forbid "src/auth/**" main..HEAD                           # Inline unbypassable override
```

</details>

<details>
<summary><strong>Cross-Boundary Wires, Impact &amp; Parallel Worktrees</strong></summary>

Without project config, `taut` tracks **CSS classes** (`.foo`), **CSS custom properties** (`--foo`), **HTML `id`**, **`data-testid`**, **env/config keys** (`FOO_BAR`), and **API routes** (`/api/...`):

```bash
taut impact web/tokens.css src/routes/billing.rs   # Instant map of cross-boundary dependents
taut worktrees                                     # Catch invisible cross-worktree collisions git merges cleanly
taut worktrees --compare main feature/new-nav      # Compare two branches directly
```

</details>

<details>
<summary><strong>Pull-Only MCP Server &amp; Custom Hooks</strong></summary>

`taut mcp` speaks newline-delimited JSON-RPC 2.0 over stdio and exposes **only 3 bounded, pull-only tools** (`taut_receipt`, `taut_impact`, `taut_replay_plan`):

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

You can also print or install individual hook configs directly (`taut hook print --claude|--cursor|--git`, `taut hook install --claude|--cursor|--git`). Full guide: [docs/agent-hooks-and-mcp.md](docs/agent-hooks-and-mcp.md)

</details>

<details>
<summary><strong>Agent Mode (<code>--agent</code>), <code>--json</code>, and <code>NO_COLOR</code></strong></summary>

- `--agent`: Ultra-compact single-line issue-first plain text, zero ANSI escape bytes, zero box chrome, zero TUI.
- `--json`: Structured JSON output supported on every subcommand.
- `--no-color` / `--no-input`: Explicit opt-outs for color or interactive TUI.
- Color automatically turns off (0 ANSI bytes) when stdout is piped (non-TTY), or when `NO_COLOR` (non-empty), `CLICOLOR=0`, or `TERM=dumb` is set. Set `CLICOLOR_FORCE=1` to force color when piping to a color-aware pager.
- Untrusted commit messages, file paths, wire names, and assertions have terminal CSI/OSC/Bidi escape sequences stripped before rendering.

</details>

---

## Honest Limits

We would rather state up front where `taut` stops than pretend static analysis is magic:

- **Inline `#[cfg(test)]` modules in Base Replay:** `taut replay` intentionally does *not* overwrite production files containing inline tests (such as `src/*_test.rs` or `#[cfg(test)] mod tests`) because doing so would revert `head` production code too. Those shifts are covered by X-Ray Receipts and listed in the replay plan note.
- **Dynamic runtime wiring:** CSS classes built by string concatenation, reflection-registered routes, or dynamically assembled env var names are not statically linked by `wires`.
- **Syntactic, not formal verification:** X-Ray compares parsed AST assertions and security directives structurally; it does not prove semantic equivalence of arbitrary helper abstractions.
- **Test execution trust boundary:** Analysis commands (`init`, `scan`, `check`, `impact`, `lane`, `worktrees`, `hook run`, `mcp` dry-run) are strictly read-only on your code and never execute repository code or builds. `taut replay` *does* execute the test command you specify (or allow to be inferred), so only run `taut replay` on repositories whose code and test commands you trust.

---

## License

[MIT](LICENSE)
