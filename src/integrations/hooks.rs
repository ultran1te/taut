//! Zero-noise agent & git hooks for taut 3.0.
//!
//! Design invariant:
//! - When the working tree is clean (no lane spillover, no snapped wire, no
//!   shifted existing test expectation or security header diff), `run_hook`
//!   returns `clean: true`, `message: ""`, `exit_code: 0` — emitting literally
//!   0 bytes and consuming 0 agent tokens.
//! - When an actual shift or spillover occurs, `run_hook` emits a tight,
//!   actionable 2–4 line block and exits with code 2.
//! - `install_hook` safely merges into existing configs without clobbering
//!   user hooks or settings, refuses symlink escapes, and is idempotent.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Map, Value};

use crate::git::{GitRepo, EMPTY_TREE_REV, WORKTREE_REV};
use crate::types::{
    HookEvent, HookInstallResult, HookRunResult, HookTarget, InitAction, InitResult,
    InitTargetStatus,
};
use crate::ui::render::parse_receipt_line;
use crate::ui::theme::{sanitize_terminal_text, TensionState, Theme};
use crate::ui::UiOptions;
use crate::{
    build_high_only_receipt_lines, build_receipt_lines, collect_touched_paths, count_severities,
    lanes, wires, xray,
};

const POST_EDIT_CMD: &str = "taut hook run --post-edit --agent";
const PRE_HANDOFF_CMD: &str = "taut hook run --pre-handoff --agent";
const PRE_HANDOFF_ADVISORY_CMD: &str = "taut hook run --pre-handoff --advisory";
const POST_EDIT_MATCH: &str = "hook run --post-edit";
const PRE_HANDOFF_MATCH: &str = "hook run --pre-handoff";
const CLAUDE_EDIT_MATCHER: &str = "Edit|MultiEdit|Write";
const GIT_HOOK_BEGIN: &str = "# >>> taut-hook >>>";
const GIT_HOOK_END: &str = "# <<< taut-hook <<<";
const MAX_HOOK_LINE_CHARS: usize = 180;
const RAIL_RULE: &str = "────────────────────────────────────────────────────────────────";

#[cfg(windows)]
const HOOKS_PATH_NULL: &str = "NUL";
#[cfg(not(windows))]
const HOOKS_PATH_NULL: &str = "/dev/null";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Returns a ready-to-drop configuration snippet for the requested hook target.
pub fn print_hook_config(target: HookTarget) -> String {
    match target {
        HookTarget::Claude => {
            let doc = json!({
                "hooks": {
                    "PostToolUse": [
                        claude_post_edit_entry()
                    ],
                    "Stop": [
                        claude_pre_handoff_entry()
                    ]
                }
            });
            format!(
                "{}\n",
                serde_json::to_string_pretty(&doc).unwrap_or_default()
            )
        }
        HookTarget::Cursor => {
            let doc = json!({
                "version": 1,
                "hooks": {
                    "afterFileEdit": [
                        cursor_entry(POST_EDIT_CMD)
                    ],
                    "stop": [
                        cursor_entry(PRE_HANDOFF_CMD)
                    ]
                }
            });
            format!(
                "{}\n",
                serde_json::to_string_pretty(&doc).unwrap_or_default()
            )
        }
        HookTarget::Git => format!("#!/bin/sh\n{}\n", git_hook_block()),
    }
}

/// Safely installs or merges taut hooks into `.claude/settings.local.json`,
/// `.cursor/hooks.json`, or `<git-common-dir>/hooks/pre-commit`.
///
/// Idempotent: running twice returns `already_installed: true` and leaves the
/// target file untouched. Existing user hooks and settings are always preserved.
pub fn install_hook(repo_path: &Path, target: HookTarget) -> Result<HookInstallResult, String> {
    let repo = GitRepo::open(repo_path)?;
    match target {
        HookTarget::Claude => install_claude_hook(&repo),
        HookTarget::Cursor => install_cursor_hook(&repo),
        HookTarget::Git => install_git_hook(&repo),
    }
}

/// Initializes zero-config local hooks for the target repository without
/// modifying any git-tracked files:
/// - Always installs (or updates) `<git-common-dir>/hooks/pre-commit` running
///   `taut hook run --pre-handoff --advisory` by default, or blocking mode when
///   `block == true`.
/// - Auto-detects `.claude/` (in repo or `$HOME/.claude`) and installs silent
///   Claude Code hooks into `.claude/settings.local.json`, adding an untracked
///   entry to `<git-common-dir>/info/exclude` if not already git-ignored so
///   `git status` stays clean (skips if `.claude/settings.local.json` is tracked).
/// - Notes `.cursor/` if detected without modifying unknown files.
pub fn run_init(repo_path: &Path, block: bool) -> Result<InitResult, String> {
    let repo = GitRepo::open(repo_path)?;
    let mut targets = Vec::new();

    // 1. Local git pre-commit hook (advisory by default, blocking with `--block`).
    let git_status = install_or_update_git_hook(&repo, !block)?;
    targets.push(git_status);

    // 2. Auto-detect Claude Code (`.claude/` in repo OR `~/.claude`).
    if claude_detected(&repo.root) {
        let claude_rel = ".claude/settings.local.json";
        let claude_abs = repo.root.join(".claude").join("settings.local.json");
        if is_path_tracked_in_git(&repo.root, claude_rel) {
            targets.push(InitTargetStatus {
                target: HookTarget::Claude,
                action: InitAction::Skipped,
                path: Some(display_clean_path(&claude_abs)),
                detail: "skipped because .claude/settings.local.json is tracked by git; run `taut hook print --claude` to merge manually".to_string(),
            });
        } else {
            let res = install_claude_hook(&repo)?;
            ensure_local_git_exclude(&repo, claude_rel)?;
            let action = if res.already_installed {
                InitAction::AlreadyInstalled
            } else {
                InitAction::Installed
            };
            targets.push(InitTargetStatus {
                target: HookTarget::Claude,
                action,
                path: Some(res.path),
                detail: "PostToolUse + Stop hooks (0 bytes when clean or info-only)".to_string(),
            });
        }
    } else {
        targets.push(InitTargetStatus {
            target: HookTarget::Claude,
            action: InitAction::Skipped,
            path: None,
            detail: "not detected (.claude/ not found; run `taut hook install --claude` anytime)"
                .to_string(),
        });
    }

    // 3. Detect `.cursor/` cleanly without clobbering unknown files.
    if repo.root.join(".cursor").is_dir() {
        let cursor_hooks = repo.root.join(".cursor").join("hooks.json");
        let already = fs::read_to_string(&cursor_hooks)
            .ok()
            .is_some_and(|raw| raw.contains(POST_EDIT_MATCH) && raw.contains(PRE_HANDOFF_MATCH));
        if already {
            targets.push(InitTargetStatus {
                target: HookTarget::Cursor,
                action: InitAction::AlreadyInstalled,
                path: Some(display_clean_path(&cursor_hooks)),
                detail: "afterFileEdit + stop hooks already configured".to_string(),
            });
        } else {
            targets.push(InitTargetStatus {
                target: HookTarget::Cursor,
                action: InitAction::Skipped,
                path: Some(display_clean_path(&cursor_hooks)),
                detail:
                    "detected .cursor/; run `taut hook install --cursor` to enable Cursor hooks"
                        .to_string(),
            });
        }
    }

    Ok(InitResult {
        repo_root: display_clean_path(&repo.root),
        blocking: block,
        targets,
        tracked_files_modified: false,
    })
}

/// Runs a zero-noise working-tree check for the given hook event (blocking exit
/// code 2 on HIGH, zero-ANSI plain output).
pub fn run_hook(repo_path: &Path, event: HookEvent, strict: bool) -> Result<HookRunResult, String> {
    run_hook_with_options(
        repo_path,
        event,
        strict,
        false,
        UiOptions::from_cli(true, true, true, false),
    )
}

/// Runs a zero-noise working-tree check with explicit advisory & UI options.
///
/// Strictly read-only: never modifies the repository or executes repository code.
/// By default (`strict == false`), stays 100% silent (0 bytes, `exit_code: 0`)
/// on `Clean`, `CleanUnverified`, AND `InfoOnly` changes — speaking up ONLY on
/// `Severity::High` findings. When `advisory == true`, exits `0` on findings
/// while printing a crisp alert (Brand Kit rounded card when human-facing;
/// zero-ANSI plain text when `--agent` or non-advisory).
pub fn run_hook_with_options(
    repo_path: &Path,
    event: HookEvent,
    strict: bool,
    advisory: bool,
    ui: UiOptions,
) -> Result<HookRunResult, String> {
    let mut repo = GitRepo::open(repo_path)?;

    // Never fire during an active merge, rebase, cherry-pick, or revert — another process
    // or a merge gate holding staged merge state is NOT the agent's own edit.
    if repo.is_merge_or_rebase_in_progress() {
        return Ok(HookRunResult {
            event,
            clean: true,
            message: String::new(),
            exit_code: 0,
        });
    }

    // Fast path: if the working tree has no changes at all, stay 100% silent and clear any
    // previously surfaced Stop-hook finding hash.
    let working_files = repo.working_changed_files()?;
    if working_files.is_empty() {
        clear_last_stop_hash(&repo);
        return Ok(HookRunResult {
            event,
            clean: true,
            message: String::new(),
            exit_code: 0,
        });
    }

    let base = if repo.has_commits() {
        repo.resolve_commit("HEAD")?
    } else {
        EMPTY_TREE_REV.to_string()
    };

    let unfiltered_changes = repo.diff_name_status_unfiltered(&base, WORKTREE_REV)?;
    let changes = repo.diff_name_status(&base, WORKTREE_REV)?;

    // Check active worktree lane (if configured) across unfiltered touched paths
    // (including lockfiles, build/dist/vendor, binaries, and rename old/new paths)
    // while excluding git-ignored scratch paths.
    let lane_violations = if let Some(lane) = lanes::load_lane(&repo)? {
        let mut all_touched = collect_touched_paths(&unfiltered_changes);
        all_touched.extend(working_files);
        all_touched.sort();
        all_touched.dedup();
        let non_ignored = repo.filter_ignored_untracked(&all_touched);
        lanes::check_files(&lane, &non_ignored)
    } else {
        Vec::new()
    };

    let snapped_wires = wires::analyze_wires(&mut repo, &base, WORKTREE_REV, &changes);
    let mut xray_res = xray::analyze_diff(&mut repo, &base, WORKTREE_REV, &changes);

    let all_scars = crate::scars::load_all_scars(&repo).unwrap_or_default();
    let scar_findings =
        crate::scars::evaluate_scar_rules(&mut repo, &all_scars, &base, WORKTREE_REV, &changes);
    let scar_tamper =
        crate::scars::check_scars_tamper(&mut repo, &base, WORKTREE_REV, &unfiltered_changes);
    xray_res.findings.extend(scar_findings);
    xray_res.findings.extend(scar_tamper);

    let xray_findings = xray_res.findings;
    let (high_count, info_count) =
        count_severities(&lane_violations, &snapped_wires, &xray_findings);

    // Stay 100% silent on Clean, CleanUnverified, and InfoOnly (unless --strict).
    let should_alert = high_count > 0 || (strict && info_count > 0);
    if !should_alert {
        clear_last_stop_hash(&repo);
        return Ok(HookRunResult {
            event,
            clean: true,
            message: String::new(),
            exit_code: 0,
        });
    }

    let receipt_lines = if strict {
        build_receipt_lines(&lane_violations, &snapped_wires, &xray_findings, true)
    } else {
        build_high_only_receipt_lines(&lane_violations, &snapped_wires, &xray_findings, true)
    };

    if receipt_lines.is_empty() {
        clear_last_stop_hash(&repo);
        return Ok(HookRunResult {
            event,
            clean: true,
            message: String::new(),
            exit_code: 0,
        });
    }

    // Stop-hook loop breaker (without waivers):
    // When `--pre-handoff` runs in blocking mode (not `--advisory`), alert ONCE per exact
    // finding-set hash so the agent pauses and verifies or explains owner-ordered changes.
    // On the next Stop attempt with the *exact same* finding set, let the agent finish (exit 0)
    // while `taut check`, `pre-commit`, and CI still report every finding honestly as `[HIGH]`.
    // Any new/changed finding produces a new hash and blocks again immediately.
    if event == HookEvent::PreHandoff && !advisory {
        let sig = hash_finding_set(&base, &receipt_lines);
        if read_last_stop_hash(&repo).as_deref() == Some(sig.as_str()) {
            return Ok(HookRunResult {
                event,
                clean: true,
                message: String::new(),
                exit_code: 0,
            });
        }
        write_last_stop_hash(&repo, &sig);
    }

    let message = if advisory && !ui.agent && !ui.json {
        format_advisory_hook_card(event, &receipt_lines, &ui.theme())
    } else {
        format_hook_alert(event, &receipt_lines)
    };
    let exit_code = if advisory { 0 } else { 2 };

    Ok(HookRunResult {
        event,
        clean: false,
        message,
        exit_code,
    })
}

fn last_stop_hash_path(repo: &GitRepo) -> Option<PathBuf> {
    repo.git_dir()
        .ok()
        .map(|d| d.join("taut").join("last_stop_hash"))
}

fn read_last_stop_hash(repo: &GitRepo) -> Option<String> {
    let path = last_stop_hash_path(repo)?;
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn write_last_stop_hash(repo: &GitRepo, hash: &str) {
    let Some(path) = last_stop_hash_path(repo) else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
        return;
    }
    let _ = fs::write(&path, format!("{hash}\n"));
}

fn clear_last_stop_hash(repo: &GitRepo) {
    if let Some(path) = last_stop_hash_path(repo) {
        if fs::symlink_metadata(&path).is_ok_and(|m| !m.file_type().is_symlink()) {
            let _ = fs::remove_file(path);
        }
    }
}

fn hash_finding_set(base: &str, lines: &[String]) -> String {
    let mut sorted = lines.to_vec();
    sorted.sort();
    let mut h: u64 = 0xcbf29ce484222325;
    for part in std::iter::once(base).chain(sorted.iter().map(String::as_str)) {
        for &b in part.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h ^= 0x1f;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

/// Formats flagged receipt lines into a tight, actionable 2–4 line block.
pub fn format_hook_alert(event: HookEvent, receipt_lines: &[String]) -> String {
    if receipt_lines.is_empty() {
        return String::new();
    }

    let header = match event {
        HookEvent::PostEdit => format!(
            "taut [post-edit]: {} issue(s) detected:",
            receipt_lines.len()
        ),
        HookEvent::PreHandoff => format!(
            "taut [pre-handoff]: {} issue(s) before handoff:",
            receipt_lines.len()
        ),
    };

    let mut out = Vec::with_capacity(4);
    out.push(header);

    if receipt_lines.len() <= 3 {
        for line in receipt_lines {
            out.push(format!("  - {}", truncate_chars(line, MAX_HOOK_LINE_CHARS)));
        }
    } else {
        for line in receipt_lines.iter().take(2) {
            out.push(format!("  - {}", truncate_chars(line, MAX_HOOK_LINE_CHARS)));
        }
        out.push(format!(
            "  ... (+{} more; run `taut check --working`)",
            receipt_lines.len() - 2
        ));
    }

    let mut joined = out.join("\n");
    joined.push('\n');
    joined
}

/// Formats a compact, Issue-First Brand Kit rounded-rail advisory card for
/// human git `pre-commit` hooks (respects `NO_COLOR`/`CLICOLOR=0`/`TERM=dumb`/non-TTY).
pub fn format_advisory_hook_card(
    event: HookEvent,
    receipt_lines: &[String],
    theme: &Theme,
) -> String {
    if receipt_lines.is_empty() {
        return String::new();
    }

    let overall_state = advisory_overall_state(receipt_lines);
    let event_label = match event {
        HookEvent::PostEdit => "taut post-edit advisory",
        HookEvent::PreHandoff => "taut pre-commit advisory",
    };
    let count_word = if receipt_lines.len() == 1 {
        "1 issue".to_string()
    } else {
        format!("{} issues", receipt_lines.len())
    };

    let mut out = String::new();
    let _ = writeln!(
        out,
        "  {} {}  {}  {}",
        theme.muted("╭─"),
        theme.state_badge(overall_state),
        theme.bright(event_label),
        theme.muted(&format!("· {count_word}"))
    );

    let shown = if receipt_lines.len() <= 3 {
        receipt_lines.len()
    } else {
        2
    };
    for raw in receipt_lines.iter().take(shown) {
        let parsed = parse_receipt_line(raw);
        let glyph = theme.state_glyph(parsed.state);
        if parsed.tag.is_empty() {
            let _ = writeln!(
                out,
                "  {}  {} {}",
                theme.muted("│"),
                glyph,
                theme.body(&truncate_chars(&parsed.issue, 120))
            );
        } else {
            let padded_tag = format!("{:<18}", parsed.tag);
            let _ = writeln!(
                out,
                "  {}  {} {}  {}",
                theme.muted("│"),
                glyph,
                theme.state_text(parsed.state, &padded_tag),
                theme.bright(&truncate_chars(&parsed.issue, 120))
            );
        }
        if let Some(loc) = parsed.location {
            let _ = writeln!(
                out,
                "  {}       {}",
                theme.muted("│"),
                theme.muted(&truncate_chars(&loc, 100))
            );
        }
    }

    if receipt_lines.len() > shown {
        let _ = writeln!(
            out,
            "  {}  {}",
            theme.muted("│"),
            theme.muted(&format!(
                "... (+{} more; run `taut check --working`)",
                receipt_lines.len() - shown
            ))
        );
    }

    let _ = writeln!(out, "  {}{}", theme.muted("├"), theme.muted(RAIL_RULE));
    let _ = writeln!(
        out,
        "  {}  {}  {}",
        theme.muted("│"),
        theme.muted("note"),
        theme.body("commit allowed (advisory); run `taut check --working` or `taut init --block`")
    );
    let _ = writeln!(out, "  {}", theme.muted("╰─"));
    out
}

fn advisory_overall_state(lines: &[String]) -> TensionState {
    let mut saw_frayed = false;
    let mut saw_slack = false;
    for raw in lines {
        match parse_receipt_line(raw).state {
            TensionState::Snapped => return TensionState::Snapped,
            TensionState::Frayed => saw_frayed = true,
            TensionState::Slack => saw_slack = true,
            TensionState::Taut => {}
        }
    }
    if saw_frayed {
        TensionState::Frayed
    } else if saw_slack {
        TensionState::Slack
    } else {
        TensionState::Taut
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    // Strip ANSI CSI/OSC escape sequences and control characters so agent hooks
    // ALWAYS emit 0 ANSI bytes even on hostile repo filenames or assertion strings.
    let sanitized = sanitize_terminal_text(s);
    let clean: String = sanitized
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    let count = clean.chars().count();
    if count <= max_chars {
        return clean;
    }
    let keep = max_chars.saturating_sub(3);
    let prefix: String = clean.chars().take(keep).collect();
    format!("{prefix}...")
}

// ---------------------------------------------------------------------------
// Hook installation helpers
// ---------------------------------------------------------------------------

fn claude_post_edit_entry() -> Value {
    json!({
        "matcher": CLAUDE_EDIT_MATCHER,
        "hooks": [
            {
                "type": "command",
                "command": POST_EDIT_CMD
            }
        ]
    })
}

fn claude_pre_handoff_entry() -> Value {
    json!({
        "hooks": [
            {
                "type": "command",
                "command": PRE_HANDOFF_CMD
            }
        ]
    })
}

fn cursor_entry(cmd: &str) -> Value {
    json!({ "command": cmd })
}

fn git_hook_block() -> String {
    git_hook_block_for_mode(false)
}

fn git_hook_block_for_mode(advisory: bool) -> String {
    let run_line = if advisory {
        PRE_HANDOFF_ADVISORY_CMD.to_string()
    } else {
        format!("{PRE_HANDOFF_CMD} || exit $?")
    };
    format!(
        "{GIT_HOOK_BEGIN}\n\
         if command -v taut >/dev/null 2>&1; then\n\
           {run_line}\n\
         fi\n\
         {GIT_HOOK_END}"
    )
}

fn install_claude_hook(repo: &GitRepo) -> Result<HookInstallResult, String> {
    let target = ensure_safe_install_path(&repo.root, ".claude", "settings.local.json")?;
    let mut doc = read_or_init_json_object(&target)?;

    let root_obj = doc
        .as_object_mut()
        .ok_or_else(|| format!("{} must contain a JSON object", target.display()))?;

    let hooks_val = root_obj
        .entry("hooks".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let hooks_obj = hooks_val.as_object_mut().ok_or_else(|| {
        format!(
            "`hooks` in {} is not a JSON object; refusing to overwrite",
            target.display()
        )
    })?;

    let mut changed = false;

    if ensure_claude_hook_event(
        hooks_obj,
        "PostToolUse",
        POST_EDIT_MATCH,
        claude_post_edit_entry,
        &target,
    )? {
        changed = true;
    }
    if ensure_claude_hook_event(
        hooks_obj,
        "Stop",
        PRE_HANDOFF_MATCH,
        claude_pre_handoff_entry,
        &target,
    )? {
        changed = true;
    }

    if changed {
        let mut content = serde_json::to_string_pretty(&doc)
            .map_err(|e| format!("failed to serialize Claude settings JSON: {e}"))?;
        content.push('\n');
        write_file_atomic(&target, content.as_bytes(), false)?;
    }

    Ok(HookInstallResult {
        target: HookTarget::Claude,
        path: display_clean_path(&target),
        already_installed: !changed,
    })
}

fn ensure_claude_hook_event<F>(
    hooks_obj: &mut Map<String, Value>,
    event_key: &str,
    expected_cmd: &str,
    entry_builder: F,
    target_path: &Path,
) -> Result<bool, String>
where
    F: FnOnce() -> Value,
{
    let list_val = hooks_obj
        .entry(event_key.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = list_val.as_array_mut().ok_or_else(|| {
        format!(
            "`hooks.{event_key}` in {} is not a JSON array; refusing to overwrite",
            target_path.display()
        )
    })?;

    if claude_hook_list_contains(arr, expected_cmd) {
        return Ok(false);
    }
    arr.push(entry_builder());
    Ok(true)
}

fn claude_hook_list_contains(entries: &[Value], cmd: &str) -> bool {
    entries.iter().any(|entry| {
        if entry
            .get("command")
            .and_then(Value::as_str)
            .is_some_and(|c| c.contains(cmd))
        {
            return true;
        }
        entry
            .get("hooks")
            .and_then(Value::as_array)
            .is_some_and(|nested| {
                nested.iter().any(|h| {
                    h.get("command")
                        .and_then(Value::as_str)
                        .is_some_and(|c| c.contains(cmd))
                })
            })
    })
}

fn install_cursor_hook(repo: &GitRepo) -> Result<HookInstallResult, String> {
    let target = ensure_safe_install_path(&repo.root, ".cursor", "hooks.json")?;
    let mut doc = read_or_init_json_object(&target)?;

    let root_obj = doc
        .as_object_mut()
        .ok_or_else(|| format!("{} must contain a JSON object", target.display()))?;

    let mut changed = false;
    if !root_obj.contains_key("version") {
        root_obj.insert("version".to_string(), json!(1));
        changed = true;
    }

    let hooks_val = root_obj
        .entry("hooks".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let hooks_obj = hooks_val.as_object_mut().ok_or_else(|| {
        format!(
            "`hooks` in {} is not a JSON object; refusing to overwrite",
            target.display()
        )
    })?;

    if ensure_cursor_hook_event(
        hooks_obj,
        "afterFileEdit",
        POST_EDIT_MATCH,
        POST_EDIT_CMD,
        &target,
    )? {
        changed = true;
    }
    if ensure_cursor_hook_event(
        hooks_obj,
        "stop",
        PRE_HANDOFF_MATCH,
        PRE_HANDOFF_CMD,
        &target,
    )? {
        changed = true;
    }

    if changed {
        let mut content = serde_json::to_string_pretty(&doc)
            .map_err(|e| format!("failed to serialize Cursor hooks JSON: {e}"))?;
        content.push('\n');
        write_file_atomic(&target, content.as_bytes(), false)?;
    }

    Ok(HookInstallResult {
        target: HookTarget::Cursor,
        path: display_clean_path(&target),
        already_installed: !changed,
    })
}

fn ensure_cursor_hook_event(
    hooks_obj: &mut Map<String, Value>,
    event_key: &str,
    match_substr: &str,
    install_cmd: &str,
    target_path: &Path,
) -> Result<bool, String> {
    let list_val = hooks_obj
        .entry(event_key.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = list_val.as_array_mut().ok_or_else(|| {
        format!(
            "`hooks.{event_key}` in {} is not a JSON array; refusing to overwrite",
            target_path.display()
        )
    })?;

    let exists = arr.iter().any(|entry| {
        entry
            .get("command")
            .and_then(Value::as_str)
            .is_some_and(|c| c.contains(match_substr))
    });
    if exists {
        return Ok(false);
    }
    arr.push(cursor_entry(install_cmd));
    Ok(true)
}

fn install_or_update_git_hook(repo: &GitRepo, advisory: bool) -> Result<InitTargetStatus, String> {
    let git_common = repo.git_common_dir()?;
    let target = ensure_safe_install_path(&git_common, "hooks", "pre-commit")?;
    let desired_block = git_hook_block_for_mode(advisory);
    let mode_detail = if advisory {
        "advisory pre-commit hook (warns on HIGH, never blocks WIP commits; 0 bytes when clean)"
    } else {
        "blocking pre-commit hook (exits 2 on HIGH; 0 bytes when clean or info-only)"
    };

    let existing = if target.exists() {
        Some(
            fs::read_to_string(&target)
                .map_err(|e| format!("failed to read existing {}: {e}", target.display()))?,
        )
    } else {
        None
    };

    if let Some(ref content) = existing {
        if let Some((start, end)) = find_managed_git_block(content) {
            if content[start..end] == desired_block {
                return Ok(InitTargetStatus {
                    target: HookTarget::Git,
                    action: InitAction::AlreadyInstalled,
                    path: Some(display_clean_path(&target)),
                    detail: mode_detail.to_string(),
                });
            }
            let mut updated = String::with_capacity(content.len() + desired_block.len());
            updated.push_str(&content[..start]);
            updated.push_str(&desired_block);
            updated.push_str(&content[end..]);
            write_file_atomic(&target, updated.as_bytes(), true)?;
            return Ok(InitTargetStatus {
                target: HookTarget::Git,
                action: InitAction::Updated,
                path: Some(display_clean_path(&target)),
                detail: mode_detail.to_string(),
            });
        }
        if content.contains(PRE_HANDOFF_MATCH) {
            return Ok(InitTargetStatus {
                target: HookTarget::Git,
                action: InitAction::AlreadyInstalled,
                path: Some(display_clean_path(&target)),
                detail: "custom taut pre-commit hook already present (preserved)".to_string(),
            });
        }
        if !is_compatible_shell_hook(content) {
            return Err(format!(
                "existing {} does not appear to be a POSIX shell script; add `{}` manually",
                target.display(),
                if advisory {
                    PRE_HANDOFF_ADVISORY_CMD
                } else {
                    PRE_HANDOFF_CMD
                }
            ));
        }
    }

    let new_content = match existing {
        Some(content) if !content.trim().is_empty() => {
            merge_git_hook_content(&content, &desired_block)
        }
        _ => format!("#!/bin/sh\n{desired_block}\n"),
    };

    write_file_atomic(&target, new_content.as_bytes(), true)?;

    Ok(InitTargetStatus {
        target: HookTarget::Git,
        action: InitAction::Installed,
        path: Some(display_clean_path(&target)),
        detail: mode_detail.to_string(),
    })
}

fn find_managed_git_block(content: &str) -> Option<(usize, usize)> {
    let start = content.find(GIT_HOOK_BEGIN)?;
    let rest = &content[start..];
    let end_rel = rest.find(GIT_HOOK_END)?;
    Some((start, start + end_rel + GIT_HOOK_END.len()))
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn claude_detected(repo_root: &Path) -> bool {
    repo_root.join(".claude").is_dir()
        || user_home_dir().is_some_and(|home| home.join(".claude").is_dir())
}

fn is_path_tracked_in_git(repo_root: &Path, rel_path: &str) -> bool {
    Command::new("git")
        .current_dir(repo_root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            &format!("core.hooksPath={HOOKS_PATH_NULL}"),
            "ls-files",
            "--error-unmatch",
            "--",
            rel_path,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn ensure_local_git_exclude(repo: &GitRepo, rel_path: &str) -> Result<(), String> {
    // If already ignored by `.gitignore`, global ignore, or `.git/info/exclude`, do nothing.
    let ignored = Command::new("git")
        .current_dir(&repo.root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            &format!("core.hooksPath={HOOKS_PATH_NULL}"),
            "check-ignore",
            "-q",
            "--",
            rel_path,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ignored {
        return Ok(());
    }

    let git_common = repo.git_common_dir()?;
    let exclude_path = ensure_safe_install_path(&git_common, "info", "exclude")?;
    let mut content = if exclude_path.exists() {
        fs::read_to_string(&exclude_path)
            .map_err(|e| format!("failed to read {}: {e}", exclude_path.display()))?
    } else {
        String::new()
    };

    if content.lines().any(|line| line.trim() == rel_path) {
        return Ok(());
    }

    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
    content.push_str(rel_path);
    content.push('\n');
    write_file_atomic(&exclude_path, content.as_bytes(), false)
}

fn install_git_hook(repo: &GitRepo) -> Result<HookInstallResult, String> {
    let git_common = repo.git_common_dir()?;
    let target = ensure_safe_install_path(&git_common, "hooks", "pre-commit")?;

    let existing = if target.exists() {
        Some(
            fs::read_to_string(&target)
                .map_err(|e| format!("failed to read existing {}: {e}", target.display()))?,
        )
    } else {
        None
    };

    if let Some(ref content) = existing {
        if content.contains(GIT_HOOK_BEGIN) || content.contains(PRE_HANDOFF_MATCH) {
            return Ok(HookInstallResult {
                target: HookTarget::Git,
                path: display_clean_path(&target),
                already_installed: true,
            });
        }
        if !is_compatible_shell_hook(content) {
            return Err(format!(
                "existing {} does not appear to be a POSIX shell script; add `{PRE_HANDOFF_CMD}` manually",
                target.display()
            ));
        }
    }

    let new_content = match existing {
        Some(content) if !content.trim().is_empty() => {
            merge_git_hook_content(&content, &git_hook_block())
        }
        _ => format!("#!/bin/sh\n{}\n", git_hook_block()),
    };

    write_file_atomic(&target, new_content.as_bytes(), true)?;

    Ok(HookInstallResult {
        target: HookTarget::Git,
        path: display_clean_path(&target),
        already_installed: false,
    })
}

/// Inserts `block` into an existing POSIX shell hook script.
/// If the script ends with a top-level `exit 0` (or bare `exit`), inserts
/// `block` right BEFORE that line so the taut hook is never unreachable dead code.
fn merge_git_hook_content(existing: &str, block: &str) -> String {
    let lines: Vec<&str> = existing.lines().collect();

    // Find the last non-empty, non-comment line.
    let last_exec_idx = lines.iter().rposition(|line| {
        let trimmed = line.trim();
        !trimmed.is_empty() && !trimmed.starts_with('#')
    });

    if let Some(idx) = last_exec_idx {
        if is_top_level_exit_zero(lines[idx]) {
            let mut out = String::new();
            for line in &lines[..idx] {
                out.push_str(line);
                out.push('\n');
            }
            if !out.ends_with("\n\n") && !out.is_empty() {
                out.push('\n');
            }
            out.push_str(block);
            out.push_str("\n\n");
            for line in &lines[idx..] {
                out.push_str(line);
                out.push('\n');
            }
            return out;
        }
    }

    let mut out = existing.to_string();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push('\n');
    out.push_str(block);
    out.push('\n');
    out
}

/// Returns true for an unindented top-level `exit 0` or bare `exit` statement
/// (optionally followed by `;` or `# comment`), avoiding indented `exit 0`
/// statements nested inside `if`/`case` blocks.
fn is_top_level_exit_zero(line: &str) -> bool {
    if line.starts_with([' ', '\t']) {
        return false;
    }
    // Strip optional inline comment.
    let before_comment = line.split('#').next().unwrap_or("").trim();
    let stmt = before_comment.trim_end_matches(';').trim();
    if stmt == "exit" {
        return true;
    }
    let mut parts = stmt.split_whitespace();
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some("exit"), Some("0"), None)
    )
}

fn is_compatible_shell_hook(content: &str) -> bool {
    let first_line = content.lines().next().unwrap_or("").trim();
    if !first_line.starts_with("#!") {
        return true;
    }
    let interp = first_line.trim_start_matches("#!").trim();
    let mut parts = interp.split_whitespace();
    let Some(first) = parts.next() else {
        return true;
    };
    let first_bin = first.rsplit('/').next().unwrap_or(first);
    let bin = if first_bin == "env" {
        parts
            .find(|tok| !tok.starts_with('-'))
            .map(|tok| tok.rsplit('/').next().unwrap_or(tok))
            .unwrap_or("")
    } else {
        first_bin
    };
    matches!(bin, "sh" | "bash" | "dash" | "zsh" | "ash" | "ksh")
}

fn read_or_init_json_object(path: &Path) -> Result<Value, String> {
    if !path.exists() {
        return Ok(Value::Object(Map::new()));
    }
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let parsed: Value = serde_json::from_str(&raw).map_err(|e| {
        format!(
            "invalid JSON in {} (refusing to overwrite): {e}",
            path.display()
        )
    })?;
    if !parsed.is_object() {
        return Err(format!(
            "{} root must be a JSON object (refusing to overwrite)",
            path.display()
        ));
    }
    Ok(parsed)
}

/// Resolves `base_dir/subdir/filename` safely, preventing symlink escapes outside `base_dir`.
fn ensure_safe_install_path(
    base_dir: &Path,
    subdir: &str,
    filename: &str,
) -> Result<PathBuf, String> {
    let canon_base = fs::canonicalize(base_dir)
        .map_err(|e| format!("failed to canonicalize {}: {e}", base_dir.display()))?;
    let parent = canon_base.join(subdir);

    if let Ok(meta) = fs::symlink_metadata(&parent) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write through symlinked directory {}",
                parent.display()
            ));
        }
    }

    fs::create_dir_all(&parent)
        .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;

    let canon_parent = fs::canonicalize(&parent)
        .map_err(|e| format!("failed to canonicalize {}: {e}", parent.display()))?;
    if !canon_parent.starts_with(&canon_base) {
        return Err(format!(
            "refusing to write outside repository boundary: {}",
            canon_parent.display()
        ));
    }

    let target = canon_parent.join(filename);
    if let Ok(meta) = fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to overwrite symlinked file {}",
                target.display()
            ));
        }
    }
    Ok(target)
}

fn write_file_atomic(target: &Path, bytes: &[u8], executable: bool) -> Result<(), String> {
    let parent = target
        .parent()
        .ok_or_else(|| format!("target path has no parent: {}", target.display()))?;
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".taut-hook-tmp-{}-{seq}", std::process::id()));

    fs::write(&tmp, bytes)
        .map_err(|e| format!("failed to write temporary file {}: {e}", tmp.display()))?;

    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        if let Err(e) = fs::set_permissions(&tmp, perms) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("failed to chmod {}: {e}", target.display()));
        }
    }
    #[cfg(not(unix))]
    let _ = executable;

    #[cfg(windows)]
    {
        // On Windows, `fs::rename` fails if the destination already exists.
        // Move any existing target aside first so we can roll back if the swap fails.
        if target.exists() {
            let bak = parent.join(format!(".taut-hook-bak-{}-{seq}", std::process::id()));
            fs::rename(target, &bak).map_err(|e| {
                let _ = fs::remove_file(&tmp);
                format!("failed to back up existing {}: {e}", target.display())
            })?;
            if let Err(e) = fs::rename(&tmp, target) {
                let _ = fs::rename(&bak, target);
                let _ = fs::remove_file(&tmp);
                return Err(format!("failed to install {}: {e}", target.display()));
            }
            let _ = fs::remove_file(&bak);
            return Ok(());
        }
    }

    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to install {}: {e}", target.display()));
    }
    Ok(())
}

fn display_clean_path(path: &Path) -> String {
    let s = path.display().to_string();
    #[cfg(windows)]
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        return stripped.to_string();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn make_temp_git_repo(name: &str) -> PathBuf {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "taut-v3-hooks-test-{name}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        run_git(&dir, &["init", "-b", "main"]);
        run_git(&dir, &["config", "user.email", "test@taut.dev"]);
        run_git(&dir, &["config", "user.name", "Taut Test"]);
        fs::write(dir.join("README.md"), "# demo\n").expect("write readme");
        run_git(&dir, &["add", "."]);
        run_git(&dir, &["commit", "-m", "initial"]);
        dir
    }

    fn run_git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn print_hook_configs_are_valid() {
        let claude = print_hook_config(HookTarget::Claude);
        let claude_json: Value = serde_json::from_str(&claude).expect("valid claude json");
        assert!(claude_json["hooks"]["PostToolUse"].is_array());
        assert!(claude_json["hooks"]["Stop"].is_array());
        assert!(claude.contains(POST_EDIT_CMD));
        assert!(claude.contains(PRE_HANDOFF_CMD));
        assert!(claude.contains("--agent"));

        let cursor = print_hook_config(HookTarget::Cursor);
        let cursor_json: Value = serde_json::from_str(&cursor).expect("valid cursor json");
        assert_eq!(cursor_json["version"], 1);
        assert!(cursor_json["hooks"]["afterFileEdit"].is_array());
        assert!(cursor_json["hooks"]["stop"].is_array());
        assert!(cursor.contains("--agent"));

        let git = print_hook_config(HookTarget::Git);
        assert!(git.starts_with("#!/bin/sh\n"));
        assert!(git.contains(GIT_HOOK_BEGIN));
        assert!(git.contains(PRE_HANDOFF_CMD));
        assert!(git.contains("--agent"));
    }

    #[test]
    fn format_hook_alert_emits_zero_ansi_and_strips_escape_injection() {
        let hostile = vec![
            "\x1b[31m[HIGH] SNAPPED WIRE\x1b[0m: \x1b]52;c;evil\x07`--bad` in \x1b[2Jweb/app.css"
                .to_string(),
        ];
        let alert = format_hook_alert(HookEvent::PostEdit, &hostile);
        assert!(
            !alert.contains('\x1b') && !alert.contains('\x07'),
            "hook output must contain 0 ANSI/control bytes, got: {alert:?}"
        );
        assert!(alert.contains("SNAPPED WIRE"));
        assert!(alert.contains("web/app.css"));
        assert!(!alert.contains("evil"));
    }

    #[test]
    fn install_claude_preserves_existing_settings_and_is_idempotent() {
        let dir = make_temp_git_repo("claude-merge");
        let claude_dir = dir.join(".claude");
        fs::create_dir_all(&claude_dir).unwrap();
        let settings_path = claude_dir.join("settings.local.json");
        let existing = json!({
            "permissions": { "allow": ["Bash(cargo test:*)"] },
            "hooks": {
                "PostToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [{ "type": "command", "command": "echo existing" }]
                    }
                ],
                "PreToolUse": [
                    { "matcher": "Write", "hooks": [{ "type": "command", "command": "echo pre" }] }
                ]
            }
        });
        fs::write(
            &settings_path,
            serde_json::to_string_pretty(&existing).unwrap(),
        )
        .unwrap();

        let first = install_hook(&dir, HookTarget::Claude).expect("first install");
        assert!(!first.already_installed);

        let merged: Value =
            serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert_eq!(merged["permissions"]["allow"][0], "Bash(cargo test:*)");
        assert_eq!(merged["hooks"]["PostToolUse"].as_array().unwrap().len(), 2);
        assert_eq!(merged["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
        assert_eq!(merged["hooks"]["Stop"].as_array().unwrap().len(), 1);

        // Second run must be idempotent.
        let second = install_hook(&dir, HookTarget::Claude).expect("second install");
        assert!(second.already_installed);
        let merged2: Value =
            serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert_eq!(merged, merged2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_claude_refuses_corrupt_json() {
        let dir = make_temp_git_repo("claude-corrupt");
        let claude_dir = dir.join(".claude");
        fs::create_dir_all(&claude_dir).unwrap();
        fs::write(claude_dir.join("settings.local.json"), "{not valid json").unwrap();

        let err = install_hook(&dir, HookTarget::Claude).unwrap_err();
        assert!(err.contains("refusing to overwrite"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_cursor_merges_and_is_idempotent() {
        let dir = make_temp_git_repo("cursor-merge");
        let cursor_dir = dir.join(".cursor");
        fs::create_dir_all(&cursor_dir).unwrap();
        let path = cursor_dir.join("hooks.json");
        fs::write(
            &path,
            r#"{"version":1,"hooks":{"afterFileEdit":[{"command":"echo custom"}]}}"#,
        )
        .unwrap();

        let r1 = install_hook(&dir, HookTarget::Cursor).expect("install cursor");
        assert!(!r1.already_installed);
        let doc: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(doc["hooks"]["afterFileEdit"].as_array().unwrap().len(), 2);
        assert_eq!(doc["hooks"]["stop"].as_array().unwrap().len(), 1);

        let r2 = install_hook(&dir, HookTarget::Cursor).expect("idempotent cursor");
        assert!(r2.already_installed);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_git_hook_merges_existing_shell_script_and_rejects_python() {
        let dir = make_temp_git_repo("git-merge");
        let hook_path = dir.join(".git").join("hooks").join("pre-commit");
        fs::create_dir_all(hook_path.parent().unwrap()).unwrap();
        fs::write(&hook_path, "#!/bin/sh\necho user-hook\n").unwrap();

        let r1 = install_hook(&dir, HookTarget::Git).expect("install git hook");
        assert!(!r1.already_installed);
        let content = fs::read_to_string(&hook_path).unwrap();
        assert!(content.contains("echo user-hook"));
        assert!(content.contains(GIT_HOOK_BEGIN));
        assert!(content.contains(PRE_HANDOFF_CMD));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&hook_path).unwrap().permissions().mode();
            assert_ne!(mode & 0o111, 0, "pre-commit hook must be executable");
        }

        let r2 = install_hook(&dir, HookTarget::Git).expect("idempotent git hook");
        assert!(r2.already_installed);

        // Shebang with flags (`#!/bin/sh -eu`) is still a valid POSIX shell script.
        fs::write(&hook_path, "#!/bin/sh -eu\necho flagged-sh\n").unwrap();
        let r3 = install_hook(&dir, HookTarget::Git).expect("install git hook with sh flags");
        assert!(!r3.already_installed);

        // Trailing top-level `exit 0` must have taut block inserted BEFORE it (not dead code).
        fs::write(
            &hook_path,
            "#!/bin/sh\necho before\nexit 0\n# trailing comment\n",
        )
        .unwrap();
        let r4 = install_hook(&dir, HookTarget::Git).expect("install git hook before exit 0");
        assert!(!r4.already_installed);
        let merged_exit = fs::read_to_string(&hook_path).unwrap();
        let taut_pos = merged_exit.find(GIT_HOOK_BEGIN).expect("has taut block");
        let exit_pos = merged_exit.find("exit 0").expect("preserves exit 0");
        assert!(
            taut_pos < exit_pos,
            "taut hook must be placed before trailing exit 0:\n{merged_exit}"
        );

        // Indented `exit 0` inside an `if` block must NOT be mistaken for a trailing exit.
        fs::write(
            &hook_path,
            "#!/bin/sh\nif [ -f .skip ]; then\n  exit 0\nfi\n",
        )
        .unwrap();
        let r5 = install_hook(&dir, HookTarget::Git).expect("install git hook after if block");
        assert!(!r5.already_installed);
        let merged_if = fs::read_to_string(&hook_path).unwrap();
        assert!(
            merged_if.find("fi").unwrap() < merged_if.find(GIT_HOOK_BEGIN).unwrap(),
            "taut hook must be appended after if..fi block:\n{merged_if}"
        );

        // Non-shell pre-commit script must not be corrupted.
        fs::write(&hook_path, "#!/usr/bin/env python3\nprint('hi')\n").unwrap();
        let err = install_hook(&dir, HookTarget::Git).unwrap_err();
        assert!(err.contains("POSIX shell"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_hook_flags_high_risk_stays_silent_on_info_only_unless_strict() {
        let dir = make_temp_git_repo("hook-xray");
        fs::create_dir_all(dir.join("tests")).unwrap();
        fs::write(
            dir.join("tests/sample.rs"),
            "#[test]\nfn test_behavior() {\n    assert_eq!(items.len(), 2);\n    assert_eq!(resp.status(), 403);\n}\n",
        )
        .unwrap();
        run_git(&dir, &["add", "."]);
        run_git(&dir, &["commit", "-m", "add test"]);

        // 1. Adding a new test must stay 100% silent (0 bytes).
        fs::write(
            dir.join("tests/sample.rs"),
            "#[test]\nfn test_behavior() {\n    assert_eq!(items.len(), 2);\n    assert_eq!(resp.status(), 403);\n}\n\n#[test]\nfn test_new() {\n    assert!(true);\n}\n",
        )
        .unwrap();
        let clean_res = run_hook(&dir, HookEvent::PostEdit, false).expect("hook run new test");
        assert!(clean_res.clean);
        assert!(clean_res.message.is_empty());
        assert_eq!(clean_res.exit_code, 0);

        // 2. Routine Info-only value update (2 -> 3) must stay 100% silent by default,
        //    and alert ONLY when `--strict` is enabled.
        fs::write(
            dir.join("tests/sample.rs"),
            "#[test]\nfn test_behavior() {\n    assert_eq!(items.len(), 3);\n    assert_eq!(resp.status(), 403);\n}\n",
        )
        .unwrap();
        let info_silent = run_hook(&dir, HookEvent::PostEdit, false).expect("info-only silent");
        assert!(info_silent.clean);
        assert!(info_silent.message.is_empty());
        assert_eq!(info_silent.exit_code, 0);

        let info_strict = run_hook(&dir, HookEvent::PreHandoff, true).expect("info-only strict");
        assert!(!info_strict.clean);
        assert_eq!(info_strict.exit_code, 2);
        assert!(info_strict.message.contains("[INFO]"));

        // 3. High-risk downgrade (403 -> 200) must alert by default in a tight 2–4 line block.
        fs::write(
            dir.join("tests/sample.rs"),
            "#[test]\nfn test_behavior() {\n    assert_eq!(items.len(), 2);\n    assert_eq!(resp.status(), 200);\n}\n",
        )
        .unwrap();
        let flagged = run_hook(&dir, HookEvent::PreHandoff, false).expect("hook run high-risk");
        assert!(!flagged.clean);
        assert_eq!(flagged.exit_code, 2);
        let line_count = flagged.message.lines().count();
        assert!((2..=4).contains(&line_count), "got:\n{}", flagged.message);
        assert!(flagged.message.contains("[HIGH]"));
        assert!(flagged.message.contains("ASSERTION CHANGED"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_hook_emits_zero_bytes_when_clean() {
        let dir = make_temp_git_repo("clean-hook");
        let r1 = run_hook(&dir, HookEvent::PostEdit, false).expect("post-edit clean");
        assert!(r1.clean);
        assert!(r1.message.is_empty());
        assert_eq!(r1.exit_code, 0);

        let r2 = run_hook(&dir, HookEvent::PreHandoff, false).expect("pre-handoff clean");
        assert!(r2.clean);
        assert!(r2.message.is_empty());
        assert_eq!(r2.exit_code, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_hook_alert_stays_within_two_to_four_lines() {
        let one = format_hook_alert(HookEvent::PostEdit, &["OUTSIDE LANE: `a.rs`".into()]);
        assert_eq!(one.lines().count(), 2);

        let three = format_hook_alert(
            HookEvent::PreHandoff,
            &["L1".into(), "L2".into(), "L3".into()],
        );
        assert_eq!(three.lines().count(), 4);

        let many = format_hook_alert(
            HookEvent::PreHandoff,
            &[
                "L1".into(),
                "L2".into(),
                "L3".into(),
                "L4".into(),
                "L5".into(),
            ],
        );
        assert_eq!(many.lines().count(), 4);
        assert!(many.contains("(+3 more; run `taut check --working`)"));
    }

    #[cfg(unix)]
    #[test]
    fn install_hook_rejects_symlink_escape() {
        use std::os::unix::fs::symlink;

        let dir = make_temp_git_repo("symlink-escape");
        let outside =
            std::env::temp_dir().join(format!("taut-outside-{}.json", std::process::id()));
        fs::write(&outside, "{}").unwrap();
        let claude_dir = dir.join(".claude");
        fs::create_dir_all(&claude_dir).unwrap();
        symlink(&outside, claude_dir.join("settings.local.json")).unwrap();

        let err = install_hook(&dir, HookTarget::Claude).unwrap_err();
        assert!(err.contains("symlink"));

        let _ = fs::remove_file(&outside);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_init_installs_advisory_updates_to_blocking_and_keeps_git_status_clean() {
        let dir = make_temp_git_repo("init-flow");
        // Seed an existing pre-commit hook with trailing `exit 0` and a `.claude` dir.
        let hook_path = dir.join(".git/hooks/pre-commit");
        fs::create_dir_all(hook_path.parent().unwrap()).unwrap();
        fs::write(&hook_path, "#!/bin/sh\necho user-check\nexit 0\n").unwrap();
        fs::create_dir_all(dir.join(".claude")).unwrap();

        // 1. Default `run_init(dir, false)` -> advisory pre-commit + Claude hooks, 0 tracked changes.
        let r1 = run_init(&dir, false).expect("first init");
        assert!(!r1.blocking);
        assert!(!r1.tracked_files_modified);
        let git_t1 = r1
            .targets
            .iter()
            .find(|t| t.target == HookTarget::Git)
            .unwrap();
        assert_eq!(git_t1.action, InitAction::Installed);
        let claude_t1 = r1
            .targets
            .iter()
            .find(|t| t.target == HookTarget::Claude)
            .unwrap();
        assert_eq!(claude_t1.action, InitAction::Installed);

        let body1 = fs::read_to_string(&hook_path).unwrap();
        assert!(body1.contains("echo user-check"));
        assert!(body1.contains(PRE_HANDOFF_ADVISORY_CMD));
        assert!(body1.find(GIT_HOOK_BEGIN).unwrap() < body1.find("exit 0").unwrap());

        // `git status --short` must remain 100% clean (`.claude/settings.local.json` locally excluded).
        let st = Command::new("git")
            .current_dir(&dir)
            .args(["status", "--short"])
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&st.stdout).trim().is_empty(),
            "expected clean git status after init, got: {}",
            String::from_utf8_lossy(&st.stdout)
        );

        // 2. Re-running `run_init(dir, false)` is idempotent.
        let r2 = run_init(&dir, false).expect("second init");
        assert_eq!(
            r2.targets
                .iter()
                .find(|t| t.target == HookTarget::Git)
                .unwrap()
                .action,
            InitAction::AlreadyInstalled
        );
        assert_eq!(
            r2.targets
                .iter()
                .find(|t| t.target == HookTarget::Claude)
                .unwrap()
                .action,
            InitAction::AlreadyInstalled
        );

        // 3. Upgrading to `--block` updates the managed block in-place without duplicating or losing `exit 0`.
        let r3 = run_init(&dir, true).expect("upgrade to blocking");
        assert!(r3.blocking);
        assert_eq!(
            r3.targets
                .iter()
                .find(|t| t.target == HookTarget::Git)
                .unwrap()
                .action,
            InitAction::Updated
        );
        let body3 = fs::read_to_string(&hook_path).unwrap();
        assert!(body3.contains("echo user-check"));
        assert!(body3.contains(PRE_HANDOFF_CMD));
        assert!(!body3.contains("--advisory"));
        assert!(body3.find(GIT_HOOK_BEGIN).unwrap() < body3.find("exit 0").unwrap());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_init_skips_tracked_claude_settings_and_notes_cursor() {
        let dir = make_temp_git_repo("init-tracked-claude");
        fs::create_dir_all(dir.join(".claude")).unwrap();
        let tracked_claude = dir.join(".claude/settings.local.json");
        fs::write(&tracked_claude, "{\"existing\": true}\n").unwrap();
        fs::create_dir_all(dir.join(".cursor")).unwrap();
        run_git(&dir, &["add", "-f", ".claude/settings.local.json"]);
        run_git(&dir, &["commit", "-m", "track claude settings"]);

        let res = run_init(&dir, false).expect("init with tracked claude");
        let claude = res
            .targets
            .iter()
            .find(|t| t.target == HookTarget::Claude)
            .unwrap();
        assert_eq!(claude.action, InitAction::Skipped);
        assert!(claude.detail.contains("tracked"));
        assert_eq!(
            fs::read_to_string(&tracked_claude).unwrap(),
            "{\"existing\": true}\n"
        );

        let cursor = res
            .targets
            .iter()
            .find(|t| t.target == HookTarget::Cursor)
            .unwrap();
        assert_eq!(cursor.action, InitAction::Skipped);
        assert!(cursor.detail.contains("taut hook install --cursor"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_hook_with_options_advisory_exits_zero_with_issue_first_card() {
        let dir = make_temp_git_repo("hook-advisory");
        fs::create_dir_all(dir.join("crates/deep/module/tests")).unwrap();
        fs::write(
            dir.join("crates/deep/module/tests/auth_pages.rs"),
            "#[test]\nfn very_long_auth_test_function_name() {\n    assert_eq!(resp.status(), 403);\n}\n",
        )
        .unwrap();
        run_git(&dir, &["add", "."]);
        run_git(&dir, &["commit", "-m", "add auth test"]);

        // High-risk 403 -> 200 downgrade in working tree.
        fs::write(
            dir.join("crates/deep/module/tests/auth_pages.rs"),
            "#[test]\nfn very_long_auth_test_function_name() {\n    assert_eq!(resp.status(), 200);\n}\n",
        )
        .unwrap();

        let ui_plain = UiOptions::from_cli(true, false, true, false);
        let adv = run_hook_with_options(&dir, HookEvent::PreHandoff, false, true, ui_plain)
            .expect("advisory run");
        assert!(!adv.clean);
        assert_eq!(adv.exit_code, 0, "advisory hook must exit 0");
        assert!(!adv.message.contains('\x1b'));
        let issue_pos = adv.message.find("403").expect("contains 403 -> 200 diff");
        let path_pos = adv
            .message
            .find("crates/deep/module/tests/auth_pages.rs")
            .expect("contains path on line 2");
        assert!(
            issue_pos < path_pos,
            "issue must appear BEFORE file path:\n{}",
            adv.message
        );
        assert!(adv.message.contains("advisory"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn run_init_rejects_symlinked_git_hooks_dir() {
        use std::os::unix::fs::symlink;

        let dir = make_temp_git_repo("init-symlink-hooks");
        let outside =
            std::env::temp_dir().join(format!("taut-outside-hooks-{}", std::process::id()));
        let _ = fs::remove_dir_all(&outside);
        fs::create_dir_all(&outside).unwrap();

        let hooks_dir = dir.join(".git/hooks");
        let _ = fs::remove_dir_all(&hooks_dir);
        symlink(&outside, &hooks_dir).unwrap();

        let err = run_init(&dir, false).unwrap_err();
        assert!(err.contains("symlink"));

        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(&dir);
    }
}
