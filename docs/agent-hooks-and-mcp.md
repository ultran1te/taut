# Agent Hooks & Pull-Only MCP Server

**taut 3.0** integrates with coding agents (Claude Code, Cursor, MCP clients) and local git workflows while keeping token overhead at **zero** whenever your work has no High-Risk shifts.

---

## 1. Zero-Noise Agent & Git Hooks

### Why zero-noise matters

Verbose hooks that print `"All checks passed!"` after every edit quietly burn thousands of context tokens over a long coding session. `taut hook run` enforces a hard rule:

- **`Clean`, `CleanUnverified`, and `InfoOnly`:** literally **0 bytes** on stdout, exit code `0`. Routine non-security assertion updates (`[INFO]`) and prod-before-test edits never nag the agent.
- **`Severity::High` issue** (lane spillover, snapped wire, security header shift, removed/skipped test, deleted assertion, polarity flip, `4xx/5xx → 2xx` downgrade, security/auth assertion shift, or assertion weakening): a tight **2–4 line block** on stdout, exit code `2`.
- Pass `--strict` (`taut hook run --pre-handoff --strict`) if you also want `[INFO]` updates to alert.

Example alert:

```text
taut [post-edit]: 2 issue(s) detected:
  - [HIGH] FORBIDDEN ZONE: `src/auth/token.rs` matched forbid rule `src/auth/**`
  - [HIGH] SNAPPED WIRE (CSS var): `--fs-sm` removed in web/tokens.css — still used in web/dashboard.css
```

### Installing Hooks

`taut hook install` merges safely into existing configuration files without overwriting user hooks or settings, refuses symlink escapes, works on macOS/Linux/WSL/Windows, and is idempotent:

```bash
# Claude Code (.claude/settings.local.json: PostToolUse + Stop)
taut hook install --claude

# Cursor (.cursor/hooks.json: afterFileEdit + stop)
taut hook install --cursor

# Git (<git-common-dir>/hooks/pre-commit)
taut hook install --git
```

To inspect the generated configuration before installing, use `print`:

```bash
taut hook print --claude
taut hook print --cursor
taut hook print --git
```

### What each hook event runs

| Command | Trigger | Behavior |
| --- | --- | --- |
| `taut hook run --post-edit` | After an agent file edit (`PostToolUse` / `afterFileEdit`) | Checks working-tree lane spillover, snapped wires, and High-Risk X-Ray shifts. 0 bytes when `Clean`/`InfoOnly`; 2–4 lines + exit `2` on High-Risk (or `--strict`). |
| `taut hook run --pre-handoff` | Before agent stop or `git commit` (`Stop` / `stop` / `pre-commit`) | Full working-tree check (lanes + wires + X-Ray). 0 bytes when `Clean`/`InfoOnly`; 2–4 lines + exit `2` on High-Risk (or `--strict`). |

Append `--json` to inspect structured `HookRunResult` output for custom orchestrators:

```bash
taut --json hook run --pre-handoff
```

---

## 2. Thin, Pull-Only MCP Server (`taut mcp`)

`taut mcp` implements a minimal, pure-Rust stdio JSON-RPC 2.0 MCP server (`initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`) anchored to `--repo <path>` (default: current directory).

### Client Configuration

**Claude Code / Claude Desktop / Cursor MCP config:**

```json
{
  "mcpServers": {
    "taut": {
      "command": "taut",
      "args": ["mcp", "--repo", "/path/to/your/repo"]
    }
  }
}
```

### Exposed Tools (Only 3 — Strictly Pull-Only)

#### 1. `taut_receipt`

Returns the structured X-Ray Receipt — including `verdict` (`clean` / `clean_unverified` / `info_only` / `flagged`), `high_count`, `info_count`, and per-finding `severity` (`high` / `info`) — plus snapped wires and optional lane violations for a commit, range, or working tree.

Parameters (all optional):
- `target` (`string`): `base..head`, `base...head`, or single commit rev.
- `base` / `head` (`string`): explicit alternative to `target`.
- `working` (`boolean`, default `false`): inspect uncommitted working tree against `HEAD`.
- `allow` / `forbid` (`string[]`): inline unbypassable lane globs.
- `no_lane` (`boolean`, default `false`): ignore saved worktree lane.
- `all` (`boolean`, default `false`): expand all assertion shifts without compacting.
- `strict` (`boolean`, default `false`): escalate `info_only` to `flagged`.

#### 2. `taut_impact`

Maps cross-boundary wires defined in or consumed by the given repo-relative file(s).

Parameters:
- `paths` (`string[]`, required, 1–100 items): repo-relative file paths (both `/` and Windows `\` separators normalized cleanly).
- `rev` (`string`, default `"HEAD"`): commit revision to inspect.
- `working` (`boolean`, default `false`): inspect working tree state instead of a commit.

#### 3. `taut_replay_plan`

Builds a strictly read-only Base Replay plan showing which untouched `base` test and fixture files would be restored onto `head`. Because it optionally supports `execute: true` with an explicit command, it advertises `readOnlyHint: false` and `openWorldHint: true` so MCP clients require explicit confirmation rather than auto-approving execution.

Parameters (all optional):
- `target` (`string`) or `base` / `head` (`string`): commit or range to inspect.
- `cmd` (`string`): explicit test command (**required** if `execute: true`).
- `execute` (`boolean`, default `false`): when `true` **and** `cmd` is explicitly provided, executes Base Replay in `ReplayMode::Isolated` (writes zero bytes to the source repo; runs inside an auto-cleaned temporary directory).
- `timeout_secs` (`integer`, 1–300, default `60`): command timeout when executing.

---

## Security & Resource Bounds

- **Repo confinement:** `taut_impact` rejects absolute paths, Windows drive prefixes (`C:...`), `..` traversal, leading `-` arguments, and symlinks pointing outside the configured repository root.
- **Revision validation:** All git revisions are checked against flag injection (`-...`), control characters, and internal sentinel syntax (`:...`).
- **No implicit code execution:** `taut_replay_plan` refuses `execute: true` unless the caller provides an explicit non-empty `cmd`, and always forces `ReplayMode::Isolated`.
- **Bounded I/O:** Incoming JSON-RPC lines are capped at **1 MiB** (oversized lines return JSON-RPC `-32600` without allocating unbounded memory), and tool responses are strictly capped at **64 KiB** (cleanly wrapped in a valid JSON truncation envelope if exceeded).
- **Resilience:** Malformed JSON, non-UTF-8 input, or unknown methods return standard JSON-RPC 2.0 error responses without panicking or terminating the server.
