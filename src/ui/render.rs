//! High-Tensile diagnostic-rail & `--agent` plain renderers (owned by `@engine`).
//!
//! Presentation invariants:
//! - Issue-First two-line diagnostic cards: the actual issue appears immediately on Line 1,
//!   and the muted file path / symbol sits cleanly underneath on Line 2.
//! - Calm Authority voice: zero exclamation marks in chrome, zero emojis, lowercase `taut`.
//! - 2-space left gutter (`  `) and rounded Graphite Muted rails (`╭`, `│`, `├`, `╰`, `─`).
//! - Micro-timings (`· 4.1ms`) rendered on every timed command.
//! - Every untrusted git/repo string passes through `sanitize_terminal_text` before output.
//! - `--agent` mode emits ultra-compact, zero-ANSI, zero-rail, issue-first plain text.

use std::fmt::Write as _;
use std::path::Path;

use crate::types::{
    ChangeKind, CheckReceipt, CheckVerdict, FindingKind, HookInstallResult, HookTarget,
    ImpactReport, InitAction, InitResult, LaneCheckReport, LaneConfig, MatchedScar, ReplayPlan,
    ReplayReport, ReplayVerdict, ScanCommitEntry, ScanSummary, Scar, Severity, ViolationReason,
    WireRole, WorktreeReport, XrayFinding,
};
use crate::ui::theme::{
    format_duration_ms, sanitize_terminal_text, shorten_path_middle, TensionState, Theme,
};

const RAIL_RULE: &str = "──────────────────────────────────────────────────────────────────";

/// Structured, sanitized Issue-First decomposition of a unified receipt line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedReceiptLine {
    pub state: TensionState,
    pub is_info: bool,
    pub tag: String,
    pub issue: String,
    pub location: Option<String>,
}

fn has_snapped_class_finding(
    lane_violations_empty: bool,
    snapped_wires_empty: bool,
    findings: &[XrayFinding],
) -> bool {
    if !lane_violations_empty || !snapped_wires_empty {
        return true;
    }
    findings.iter().any(|f| {
        f.severity == Severity::High
            && matches!(
                f.kind,
                FindingKind::SecurityHeaderChanged
                    | FindingKind::AssertionChanged
                    | FindingKind::GuardrailWeakened
                    | FindingKind::ScarViolated
            )
    })
}

fn has_frayed_class_finding(findings: &[XrayFinding]) -> bool {
    findings.iter().any(|f| {
        matches!(
            f.kind,
            FindingKind::TestRemoved | FindingKind::TestSkipped | FindingKind::AssertionDeleted
        )
    })
}

/// Maps a unified `CheckReceipt` to its Brand Kit Tension State (`TAUT`/`SLACK`/`SNAPPED`/`FRAYED`).
pub fn receipt_tension_state(receipt: &CheckReceipt) -> TensionState {
    match receipt.verdict {
        CheckVerdict::Clean => TensionState::Taut,
        CheckVerdict::CleanUnverified | CheckVerdict::InfoOnly => TensionState::Slack,
        CheckVerdict::Flagged => {
            if has_snapped_class_finding(
                receipt.lane_violations.is_empty(),
                receipt.snapped_wires.is_empty(),
                &receipt.xray_findings,
            ) {
                TensionState::Snapped
            } else if has_frayed_class_finding(&receipt.xray_findings) {
                TensionState::Frayed
            } else if receipt.high_count == 0 && receipt.info_count > 0 {
                TensionState::Slack
            } else {
                TensionState::Snapped
            }
        }
    }
}

/// Maps a `ScanCommitEntry` to its Brand Kit Tension State (`TAUT`/`SLACK`/`SNAPPED`/`FRAYED`).
pub fn scan_entry_tension_state(entry: &ScanCommitEntry) -> TensionState {
    if entry.high_count > 0 {
        if has_snapped_class_finding(true, entry.snapped_wires.is_empty(), &entry.xray_findings) {
            TensionState::Snapped
        } else if has_frayed_class_finding(&entry.xray_findings) {
            TensionState::Frayed
        } else {
            TensionState::Snapped
        }
    } else if entry.info_count > 0 {
        TensionState::Slack
    } else {
        TensionState::Taut
    }
}

fn collapse_arrow_spacing(s: &str) -> String {
    s.replace("  →  ", " → ")
}

fn split_file_scope(inner: &str) -> (&str, Option<&str>) {
    match inner.split_once("::") {
        Some((file, scope)) => (file.trim(), Some(scope.trim())),
        None => (inner.trim(), None),
    }
}

fn format_in_location(file: &str, scope: Option<&str>) -> String {
    match scope {
        Some(s) if !s.is_empty() => format!("in {file} :: {s}"),
        _ => format!("in {file}"),
    }
}

/// Parses any sanitized receipt line emitted by `build_receipt_lines` into an
/// Issue-First `(tag, issue, location)` triple so Line 1 always leads with the issue
/// and Line 2 carries the muted file/symbol context.
pub fn parse_receipt_line(raw: &str) -> ParsedReceiptLine {
    let clean = sanitize_terminal_text(raw);
    let (is_info, body) = if let Some(r) = clean.strip_prefix("[INFO] ") {
        (true, r)
    } else if let Some(r) = clean.strip_prefix("[HIGH] ") {
        (false, r)
    } else {
        (false, clean.as_str())
    };

    // 1. ASSERTION CHANGED (<file>::<scope>): <detail>
    if let Some(rest) = body.strip_prefix("ASSERTION CHANGED (") {
        if let Some((loc, detail)) = rest.split_once("): ") {
            let (file, scope) = split_file_scope(loc);
            return ParsedReceiptLine {
                state: if is_info {
                    TensionState::Slack
                } else {
                    TensionState::Snapped
                },
                is_info,
                tag: "ASSERTION CHANGED".to_string(),
                issue: collapse_arrow_spacing(detail),
                location: Some(format_in_location(file, scope)),
            };
        }
    }

    // 2. ASSERTION DELETED (<file>::<scope>): <detail>
    if let Some(rest) = body.strip_prefix("ASSERTION DELETED (") {
        if let Some((loc, detail)) = rest.split_once("): ") {
            let (file, scope) = split_file_scope(loc);
            return ParsedReceiptLine {
                state: TensionState::Frayed,
                is_info,
                tag: "ASSERTION DELETED".to_string(),
                issue: collapse_arrow_spacing(detail),
                location: Some(format_in_location(file, scope)),
            };
        }
    }

    // 3. TEST REMOVED (<file>::<scope>): <detail>
    if let Some(rest) = body.strip_prefix("TEST REMOVED (") {
        if let Some((loc, detail)) = rest.split_once("): ") {
            let (file, scope) = split_file_scope(loc);
            let issue = scope
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| detail.to_string());
            return ParsedReceiptLine {
                state: TensionState::Frayed,
                is_info,
                tag: "TEST REMOVED".to_string(),
                issue,
                location: Some(format!("in {file}")),
            };
        }
    }

    // 4. TEST SKIPPED (<file>::<scope>): <detail>
    if let Some(rest) = body.strip_prefix("TEST SKIPPED (") {
        if let Some((loc, detail)) = rest.split_once("): ") {
            let (file, scope) = split_file_scope(loc);
            let issue = match scope.filter(|s| !s.is_empty()) {
                Some(s) => {
                    if let Some((_, reason)) = detail.split_once("was ") {
                        format!("{s} ({reason})")
                    } else if !detail.contains(s) && !detail.is_empty() {
                        format!("{s} ({detail})")
                    } else {
                        s.to_string()
                    }
                }
                None => detail.to_string(),
            };
            return ParsedReceiptLine {
                state: TensionState::Frayed,
                is_info,
                tag: "TEST SKIPPED".to_string(),
                issue,
                location: Some(format!("in {file}")),
            };
        }
    }

    // 5. TEST SHIFTED (<file>::<scope> — <counts>): <sample>
    if let Some(rest) = body.strip_prefix("TEST SHIFTED (") {
        if let Some((head_inner, sample)) = rest.split_once("): ") {
            let (loc, counts) = match head_inner.rsplit_once(" — ") {
                Some((l, c)) => (l, Some(c.trim())),
                None => (head_inner, None),
            };
            let (file, scope) = split_file_scope(loc);
            let clean_sample = collapse_arrow_spacing(sample);
            let issue = match counts {
                Some(c) if !c.is_empty() => format!("{clean_sample} ({c})"),
                _ => clean_sample,
            };
            return ParsedReceiptLine {
                state: if is_info {
                    TensionState::Slack
                } else {
                    TensionState::Snapped
                },
                is_info,
                tag: "TEST SHIFTED".to_string(),
                issue,
                location: Some(format_in_location(file, scope)),
            };
        }
    }

    // 6. SECURITY HEADER (<hdr> in <files>): <detail>
    if let Some(rest) = body.strip_prefix("SECURITY HEADER (") {
        if let Some((hdr_files, detail)) = rest.split_once("): ") {
            let (hdr, files) = match hdr_files.split_once(" in ") {
                Some((h, f)) => (h.trim(), Some(f.trim())),
                None => (hdr_files.trim(), None),
            };
            return ParsedReceiptLine {
                state: TensionState::Snapped,
                is_info,
                tag: "SECURITY HEADER".to_string(),
                issue: format!("{hdr}: {}", collapse_arrow_spacing(detail)),
                location: files.map(|f| format!("in {f}")),
            };
        }
    }

    // 6b. GUARDRAIL WEAKENED (<file>::<scope>): <detail>
    if let Some(rest) = body.strip_prefix("GUARDRAIL WEAKENED (") {
        if let Some((loc, detail)) = rest.split_once("): ") {
            let (file, scope) = split_file_scope(loc);
            return ParsedReceiptLine {
                state: TensionState::Snapped,
                is_info,
                tag: "GUARDRAIL WEAKENED".to_string(),
                issue: collapse_arrow_spacing(detail),
                location: Some(format_in_location(file, scope)),
            };
        }
    }

    // 6c. SCAR VIOLATED (<file>::<scope>): <detail>
    if let Some(rest) = body.strip_prefix("SCAR VIOLATED (") {
        if let Some((loc, detail)) = rest.split_once("): ") {
            let (file, scope) = split_file_scope(loc);
            return ParsedReceiptLine {
                state: TensionState::Snapped,
                is_info,
                tag: "SCAR VIOLATED".to_string(),
                issue: collapse_arrow_spacing(detail),
                location: Some(format_in_location(file, scope)),
            };
        }
    }

    // 7. SNAPPED WIRE (<kind>): `<name>` removed in <file> — still used in <consumers>
    if let Some(rest) = body.strip_prefix("SNAPPED WIRE (") {
        if let Some((kind, detail)) = rest.split_once("): ") {
            let (left, still_used) = match detail.rsplit_once(" — ") {
                Some((l, r)) => (l.trim(), Some(r.trim())),
                None => (detail.trim(), None),
            };
            let (wire_name, removed_in) = match left.split_once(" removed in ") {
                Some((w, f)) => (w.trim(), Some(f.trim())),
                None => (left, None),
            };
            let issue = match still_used {
                Some(u) if !u.is_empty() => format!("{wire_name} ({kind}) · {u}"),
                _ => format!("{wire_name} ({kind})"),
            };
            return ParsedReceiptLine {
                state: TensionState::Snapped,
                is_info,
                tag: "SNAPPED WIRE".to_string(),
                issue,
                location: removed_in.map(|f| format!("removed in {f}")),
            };
        }
    }

    // 8. OUTSIDE LANE: `<path>` is outside allowed paths
    if let Some(rest) = body.strip_prefix("OUTSIDE LANE: ") {
        let (path_part, reason) = if let Some(p) = rest.strip_suffix(" is outside allowed paths") {
            (p.trim().trim_matches('`'), "outside allowed paths")
        } else if let Some((p, r)) = rest.split_once("` is ") {
            (p.trim().trim_start_matches('`'), r.trim())
        } else {
            (rest.trim().trim_matches('`'), "outside allowed paths")
        };
        return ParsedReceiptLine {
            state: TensionState::Snapped,
            is_info,
            tag: "OUTSIDE LANE".to_string(),
            issue: path_part.to_string(),
            location: Some(reason.to_string()),
        };
    }

    // 9. FORBIDDEN ZONE: `<path>` matched forbid rule `<pat>`
    if let Some(rest) = body.strip_prefix("FORBIDDEN ZONE: ") {
        let (path_part, reason) = if let Some((p, r)) = rest.split_once("` matched ") {
            (
                p.trim().trim_start_matches('`'),
                format!("matched {}", r.trim()),
            )
        } else if let Some((p, r)) = rest.split_once(" matched ") {
            (p.trim().trim_matches('`'), format!("matched {}", r.trim()))
        } else {
            (
                rest.trim().trim_matches('`'),
                "matched forbid rule".to_string(),
            )
        };
        return ParsedReceiptLine {
            state: TensionState::Snapped,
            is_info,
            tag: "FORBIDDEN ZONE".to_string(),
            issue: path_part.to_string(),
            location: Some(reason),
        };
    }

    // Fallback for any unexpected custom line format.
    let state = if is_info {
        TensionState::Slack
    } else if body.starts_with("TEST REMOVED")
        || body.starts_with("TEST SKIPPED")
        || body.starts_with("ASSERTION DELETED")
    {
        TensionState::Frayed
    } else {
        TensionState::Snapped
    };
    ParsedReceiptLine {
        state,
        is_info,
        tag: String::new(),
        issue: collapse_arrow_spacing(body),
        location: None,
    }
}

fn rail_bar(theme: &Theme) -> String {
    theme.muted("│")
}

fn rail_div(theme: &Theme) -> String {
    format!("  {}{}\n", theme.muted("├"), theme.muted(RAIL_RULE))
}

fn rail_close(theme: &Theme) -> String {
    format!("  {}\n", theme.muted("╰─"))
}

/// Renders one finding in the Issue-First two-line diagnostic rail format:
/// - Line 1: `  │  <glyph> <TAG>  <issue>`
/// - Line 2: `  │       <muted location>`
fn format_receipt_line(line: &str, theme: &Theme) -> String {
    let parsed = parse_receipt_line(line);
    let glyph = theme.state_glyph(parsed.state);

    let mut out = String::new();
    if parsed.tag.is_empty() {
        let _ = writeln!(
            out,
            "  {}  {} {}",
            rail_bar(theme),
            glyph,
            theme.body(&parsed.issue)
        );
    } else {
        let padded_tag = format!("{:<18}", parsed.tag);
        let styled_tag = theme.state_text(parsed.state, &padded_tag);
        let issue_styled = if parsed.is_info {
            format!("{}  {}", theme.body(&parsed.issue), theme.muted("[info]"))
        } else {
            theme.bright(&parsed.issue)
        };
        let _ = writeln!(
            out,
            "  {}  {} {}  {}",
            rail_bar(theme),
            glyph,
            styled_tag,
            issue_styled
        );
    }

    if let Some(loc) = parsed.location {
        let _ = writeln!(out, "  {}       {}", rail_bar(theme), theme.muted(&loc));
    }

    out
}

/// Renders one finding in ultra-compact single-line Issue-First `--agent` format (0 ANSI).
fn format_receipt_line_agent(line: &str) -> String {
    let parsed = parse_receipt_line(line);
    let sev = if parsed.is_info { "[INFO]" } else { "[HIGH]" };
    match (parsed.tag.is_empty(), parsed.location) {
        (true, Some(loc)) => format!("{sev} {} ({loc})", parsed.issue),
        (true, None) => format!("{sev} {}", parsed.issue),
        (false, Some(loc)) => format!("{sev} {}: {} ({loc})", parsed.tag, parsed.issue),
        (false, None) => format!("{sev} {}: {}", parsed.tag, parsed.issue),
    }
}

fn check_fix_suggestions(receipt: &CheckReceipt) -> Vec<String> {
    let mut fixes = Vec::new();
    if !receipt.lane_violations.is_empty() {
        fixes.push("revert out-of-lane files or verify scope with `taut lane check`".to_string());
    }
    if !receipt.snapped_wires.is_empty() {
        let sample = sanitize_terminal_text(&receipt.snapped_wires[0].removed_from);
        fixes.push(format!(
            "restore removed wire providers or update consumers; inspect with `taut impact {sample}`"
        ));
    }
    let has_sec = receipt
        .xray_findings
        .iter()
        .any(|f| f.kind == FindingKind::SecurityHeaderChanged);
    if has_sec {
        fixes.push("confirm the security header policy change is intentional".to_string());
    }
    let has_guardrail = receipt
        .xray_findings
        .iter()
        .any(|f| f.kind == FindingKind::GuardrailWeakened);
    if has_guardrail {
        fixes.push(
            "confirm the weakened script/config safety guardrail is intentional (or restore it)"
                .to_string(),
        );
    }
    let has_scar = receipt
        .xray_findings
        .iter()
        .any(|f| f.kind == FindingKind::ScarViolated);
    if has_scar {
        fixes.push("address the violated scar guardrail above before merging".to_string());
    }
    let has_test_shift = receipt.xray_findings.iter().any(|f| {
        f.severity == Severity::High
            && matches!(
                f.kind,
                FindingKind::TestRemoved
                    | FindingKind::TestSkipped
                    | FindingKind::AssertionChanged
                    | FindingKind::AssertionDeleted
            )
    });
    if has_test_shift {
        fixes
            .push("run `taut replay` to verify untouched base tests against head code".to_string());
    }
    if fixes.is_empty() && receipt.verdict == CheckVerdict::Flagged {
        fixes.push("review the flagged expectations or re-run without `--strict`".to_string());
    }
    fixes
}

/// Branded header lockup: `  ◈──◈  taut   v3.1.1`.
pub fn render_header(theme: &Theme) -> String {
    let ver = format!("v{}", env!("CARGO_PKG_VERSION"));
    if theme.agent {
        return format!("taut {ver}\n");
    }
    format!(
        "  {}  {}   {}\n",
        theme.cyan("◈──◈"),
        theme.bright("taut"),
        theme.muted(&ver)
    )
}

/// Branded non-TTY help summary printed when bare `taut` is invoked without a TTY.
pub fn render_help(theme: &Theme) -> String {
    if theme.agent {
        return format!(
            "taut v{}\ncommands: init scan check impact lane scar replay worktrees hook mcp\nflags: --repo --json --agent --no-color --no-input\n",
            env!("CARGO_PKG_VERSION")
        );
    }

    let mut out = String::new();
    out.push_str(&render_header(theme));
    out.push('\n');
    let _ = writeln!(
        out,
        "  {} {}",
        theme.muted("╭─"),
        theme.body(
            "deterministic diff receipts, cross-boundary wires, lanes, scars, and base replay"
        )
    );
    out.push_str(&rail_div(theme));
    for (cmd, desc) in [
        (
            "init",
            "install silent local git and agent hooks (zero tracked files)",
        ),
        ("scan", "audit recent commit history for high-risk shifts"),
        ("check", "inspect a commit, range, or working tree"),
        (
            "impact",
            "map cross-boundary wires and scars for one or more files",
        ),
        (
            "lane",
            "set, show/status, or verify untracked per-worktree path boundaries",
        ),
        (
            "scar",
            "record or match lightweight glob-scoped past decisions and guardrails",
        ),
        (
            "replay",
            "run untouched base tests against head production code",
        ),
        ("worktrees", "detect invisible cross-branch wire collisions"),
        (
            "hook",
            "print, install, or run zero-noise agent and git hooks",
        ),
        ("mcp", "start the pull-only stdio JSON-RPC 2.0 MCP server"),
    ] {
        let padded_cmd = format!("{cmd:<12}");
        let _ = writeln!(
            out,
            "  {}  {}{}",
            rail_bar(theme),
            theme.cyan(&padded_cmd),
            theme.body(desc)
        );
    }
    out.push_str(&rail_div(theme));
    let _ = writeln!(
        out,
        "  {}  {}     {}",
        rail_bar(theme),
        theme.state_badge(TensionState::Taut),
        theme.muted("clean, verified, in lane, or refactor safe")
    );
    let _ = writeln!(
        out,
        "  {}  {}    {}",
        rail_bar(theme),
        theme.state_badge(TensionState::Slack),
        theme.muted("info-only, unverified, or interface changed")
    );
    let _ = writeln!(
        out,
        "  {}  {}  {}",
        rail_bar(theme),
        theme.state_badge(TensionState::Snapped),
        theme.muted("high-risk shift, snapped wire, spillover, or broken replay")
    );
    let _ = writeln!(
        out,
        "  {}  {}   {}",
        rail_bar(theme),
        theme.state_badge(TensionState::Frayed),
        theme.muted("removed or skipped test, or deleted assertion")
    );
    out.push_str(&rail_div(theme));
    let _ = writeln!(
        out,
        "  {}  {}",
        rail_bar(theme),
        theme.muted(
            "run `taut init` to set up local hooks, or run `taut` in a TTY for the dashboard"
        )
    );
    out.push_str(&rail_close(theme));
    out
}

/// Renders local-first `taut init` results (installed/skipped hooks, advisory vs blocking, zero tracked edits).
pub fn render_init(res: &InitResult, theme: &Theme, elapsed_ms: f64) -> String {
    let dur = format_duration_ms(elapsed_ms);
    let clean_root = sanitize_terminal_text(&res.repo_root);
    let mode_word = if res.blocking { "blocking" } else { "advisory" };

    if theme.agent {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "INIT TAUT mode={mode_word} tracked_modified={} repo={clean_root} | {dur}",
            res.tracked_files_modified
        );
        for t in &res.targets {
            let path = t
                .path
                .as_deref()
                .map(sanitize_terminal_text)
                .unwrap_or_else(|| "-".to_string());
            let detail = sanitize_terminal_text(&t.detail);
            let _ = writeln!(
                out,
                "{} {} {path} ({detail})",
                hook_target_label(t.target),
                t.action.label()
            );
        }
        return out;
    }

    let mut out = String::new();
    out.push_str(&render_header(theme));
    out.push('\n');
    let _ = writeln!(
        out,
        "  {} {}  {}  {}",
        theme.muted("╭─"),
        theme.state_badge(TensionState::Taut),
        theme.bright("local hooks ready"),
        theme.muted(&format!("· {dur}"))
    );
    let short_root = shorten_path_middle(&res.repo_root, 64);
    let _ = writeln!(
        out,
        "  {}  {}  {}",
        rail_bar(theme),
        theme.muted("repo  "),
        theme.muted(&short_root)
    );
    let mode_desc = if res.blocking {
        "blocking · git hook exits 2 on high-risk shifts"
    } else {
        "advisory · git hook warns on high-risk shifts without blocking commits"
    };
    let _ = writeln!(
        out,
        "  {}  {}  {}",
        rail_bar(theme),
        theme.muted("mode  "),
        theme.body(mode_desc)
    );
    let git_status_note = if res.tracked_files_modified {
        theme.amber("tracked files modified")
    } else {
        theme.emerald("0 tracked files modified · git status stays clean")
    };
    let _ = writeln!(
        out,
        "  {}  {}  {}",
        rail_bar(theme),
        theme.muted("git   "),
        git_status_note
    );

    if !res.targets.is_empty() {
        out.push_str(&rail_div(theme));
        for t in &res.targets {
            let state = match t.action {
                InitAction::Installed | InitAction::AlreadyInstalled | InitAction::Updated => {
                    TensionState::Taut
                }
                InitAction::Skipped => TensionState::Slack,
            };
            let target_padded = format!("{:<16}", hook_target_label(t.target));
            let action_styled = match t.action {
                InitAction::Skipped => theme.muted(t.action.label()),
                _ => theme.emerald(t.action.label()),
            };
            let _ = writeln!(
                out,
                "  {}  {} {}  {}",
                rail_bar(theme),
                theme.state_glyph(state),
                theme.bright(&target_padded),
                action_styled
            );
            let detail = sanitize_terminal_text(&t.detail);
            let sub = match &t.path {
                Some(p) => {
                    let clean_p = shorten_path_middle(p, 64);
                    if detail.is_empty() {
                        clean_p
                    } else {
                        format!("{clean_p} · {detail}")
                    }
                }
                None => detail,
            };
            if !sub.is_empty() {
                let _ = writeln!(out, "  {}       {}", rail_bar(theme), theme.muted(&sub));
            }
        }
    }

    out.push_str(&rail_div(theme));
    let _ = writeln!(
        out,
        "  {}  {}  {}",
        rail_bar(theme),
        theme.cyan("next  "),
        theme.body("run `taut` for the interactive dashboard, or `taut check` anytime")
    );
    out.push_str(&rail_close(theme));
    out
}

/// Renders a unified `CheckReceipt` (`taut check`).
pub fn render_check(receipt: &CheckReceipt, theme: &Theme) -> String {
    let label = sanitize_terminal_text(&receipt.label);
    let dur = format_duration_ms(receipt.elapsed_ms);
    let state = receipt_tension_state(receipt);

    if theme.agent {
        let mut out = String::new();
        let state_str = match receipt.verdict {
            CheckVerdict::InfoOnly => "TAUT(info-only)",
            _ => state.label(),
        };
        let lane_str = if receipt.lane_active {
            "active"
        } else {
            "none"
        };
        let other_part = if receipt.other_files_changed > 0 {
            format!(" other={}", receipt.other_files_changed)
        } else {
            String::new()
        };
        let inline_part = if receipt.inline_test_files > 0 {
            format!(" inline_tests={}", receipt.inline_test_files)
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "CHECK {} {} | files={} prod={} test={}{}{} +tests={} | lane={} | high={} info={} | {}",
            state_str,
            label,
            receipt.files_changed,
            receipt.prod_files_changed,
            receipt.test_files_changed,
            other_part,
            inline_part,
            receipt.new_tests_added,
            lane_str,
            receipt.high_count,
            receipt.info_count,
            dur
        );
        if let Some(warn) = &receipt.range_warning {
            let _ = writeln!(out, "WARN: {}", sanitize_terminal_text(warn));
        }
        if let Some(note) = &receipt.coverage_note {
            let _ = writeln!(out, "NOTE: {}", sanitize_terminal_text(note));
        }
        for line in &receipt.receipt_lines {
            let _ = writeln!(out, "{}", format_receipt_line_agent(line));
        }
        for scar in &receipt.matched_scars {
            let _ = writeln!(
                out,
                "SCAR [{}] {} — {} (files: {})",
                sanitize_terminal_text(&scar.id),
                sanitize_terminal_text(&scar.title),
                sanitize_terminal_text(&scar.note),
                scar.matched_files.join(", ")
            );
        }
        for fix in check_fix_suggestions(receipt) {
            let _ = writeln!(out, "FIX: {fix}");
        }
        return out;
    }

    let mut out = String::new();
    out.push_str(&render_header(theme));
    out.push('\n');

    let _ = writeln!(
        out,
        "  {} {}  {}  {}",
        theme.muted("╭─"),
        theme.state_badge(state),
        theme.bright(&label),
        theme.muted(&format!("· {dur}"))
    );
    let mut file_parts = vec![
        format!("{} prod", receipt.prod_files_changed),
        format!("{} test", receipt.test_files_changed),
    ];
    if receipt.other_files_changed > 0 {
        file_parts.push(format!("{} doc/other", receipt.other_files_changed));
    }
    if receipt.inline_test_files > 0 {
        file_parts.push(format!("{} w/ inline tests", receipt.inline_test_files));
    }
    file_parts.push(format!("+{} new tests", receipt.new_tests_added));
    let _ = writeln!(
        out,
        "  {}  {}  {}",
        rail_bar(theme),
        theme.muted("files"),
        theme.body(&format!(
            "{} changed ({})",
            receipt.files_changed,
            file_parts.join(", ")
        ))
    );
    if !receipt.lane_active {
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.muted("lane "),
            theme.muted("none set (run `taut lane set --allow <glob>` to fence this worktree)")
        );
    }
    if let Some(warn) = &receipt.range_warning {
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.amber("range"),
            theme.amber(&sanitize_terminal_text(warn))
        );
    }

    match receipt.verdict {
        CheckVerdict::Clean => {
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                rail_bar(theme),
                theme.muted("state"),
                theme.emerald("0 lane violations · 0 snapped wires · 0 expectation shifts")
            );
        }
        CheckVerdict::CleanUnverified => {
            let note = receipt
                .coverage_note
                .as_deref()
                .map(sanitize_terminal_text)
                .unwrap_or_else(|| "no tests were touched in this change".to_string());
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                rail_bar(theme),
                theme.muted("note "),
                theme.amber(&note)
            );
            out.push_str(&rail_div(theme));
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                rail_bar(theme),
                theme.cyan("fix  "),
                theme.body("add or run targeted tests before handoff")
            );
        }
        CheckVerdict::InfoOnly => {
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                rail_bar(theme),
                theme.muted("count"),
                theme.amber(&format!(
                    "0 high · {} info (non-blocking; pass --strict to flag)",
                    receipt.info_count
                ))
            );
            if !receipt.receipt_lines.is_empty() {
                out.push_str(&rail_div(theme));
                for line in &receipt.receipt_lines {
                    out.push_str(&format_receipt_line(line, theme));
                }
            }
        }
        CheckVerdict::Flagged => {
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                rail_bar(theme),
                theme.muted("count"),
                theme.state_text(
                    state,
                    &format!(
                        "{} high · {} info ({} lane · {} wire · {} xray)",
                        receipt.high_count,
                        receipt.info_count,
                        receipt.lane_violations.len(),
                        receipt.snapped_wires.len(),
                        receipt.xray_findings.len()
                    )
                )
            );
            if !receipt.receipt_lines.is_empty() {
                out.push_str(&rail_div(theme));
                for line in &receipt.receipt_lines {
                    out.push_str(&format_receipt_line(line, theme));
                }
            }
            let fixes = check_fix_suggestions(receipt);
            if !fixes.is_empty() {
                out.push_str(&rail_div(theme));
                for fix in fixes {
                    let _ = writeln!(
                        out,
                        "  {}  {}  {}",
                        rail_bar(theme),
                        theme.cyan("fix  "),
                        theme.body(&fix)
                    );
                }
            }
        }
    }

    if !receipt.matched_scars.is_empty() {
        out.push_str(&rail_div(theme));
        for scar in &receipt.matched_scars {
            let _ = writeln!(
                out,
                "  {}  {}  {} {}",
                rail_bar(theme),
                theme.amber("scar "),
                theme.bright(&sanitize_terminal_text(&scar.title)),
                theme.muted(&format!("[{}]", sanitize_terminal_text(&scar.id)))
            );
            if !scar.note.is_empty() {
                let _ = writeln!(
                    out,
                    "  {}         {}",
                    rail_bar(theme),
                    theme.muted(&sanitize_terminal_text(&scar.note))
                );
            }
        }
    }

    out.push_str(&rail_close(theme));
    out
}

/// Renders the opening banner for streaming `taut scan`.
pub fn render_scan_header(commit_count: usize, repo_root: &str, theme: &Theme) -> String {
    let clean_root = sanitize_terminal_text(repo_root);
    if theme.agent {
        return format!("SCAN commits={commit_count} repo={clean_root}\n");
    }

    let mut out = String::new();
    out.push_str(&render_header(theme));
    out.push('\n');
    let _ = writeln!(
        out,
        "  {} {}  {}",
        theme.muted("╭─"),
        theme.bright("scan"),
        theme.body(&format!("{commit_count} first-parent commit(s)"))
    );
    let _ = writeln!(
        out,
        "  {}  {}  {}",
        rail_bar(theme),
        theme.muted("repo"),
        theme.muted(&clean_root)
    );
    out.push_str(&rail_close(theme));
    out.push('\n');
    out
}

/// Renders one flagged or info-only commit card during `taut scan`.
pub fn render_scan_commit(entry: &ScanCommitEntry, show_all: bool, theme: &Theme) -> String {
    let state = scan_entry_tension_state(entry);
    let date = sanitize_terminal_text(&entry.commit.date);
    let short_hash = sanitize_terminal_text(&entry.commit.short_hash);
    let subject = sanitize_terminal_text(&entry.commit.subject);
    let limit = if show_all { usize::MAX } else { 6 };
    let shown = entry.receipt_lines.len().min(limit);

    if theme.agent {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{date} {short_hash} [{}] (high={} info={}) {subject}",
            state.label(),
            entry.high_count,
            entry.info_count
        );
        for line in entry.receipt_lines.iter().take(shown) {
            let _ = writeln!(out, "  {}", format_receipt_line_agent(line));
        }
        if entry.receipt_lines.len() > shown {
            let _ = writeln!(
                out,
                "  ... (+{} more; pass --all)",
                entry.receipt_lines.len() - shown
            );
        }
        return out;
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "  {} {}  {}  {}  {}",
        theme.muted("╭─"),
        theme.state_badge(state),
        theme.muted(&date),
        theme.cyan(&short_hash),
        theme.bright(&subject)
    );
    for line in entry.receipt_lines.iter().take(shown) {
        out.push_str(&format_receipt_line(line, theme));
    }
    if entry.receipt_lines.len() > shown {
        let _ = writeln!(
            out,
            "  {}  {}",
            rail_bar(theme),
            theme.muted(&format!(
                "... (+{} more; pass --all to expand)",
                entry.receipt_lines.len() - shown
            ))
        );
    }
    out.push_str(&rail_close(theme));
    out.push('\n');
    out
}

/// Renders the final scan summary block (`taut scan`).
pub fn render_scan_summary(summary: &ScanSummary, include_info: bool, theme: &Theme) -> String {
    let total_dur = format_duration_ms(summary.elapsed_ms);
    let per_commit = if summary.scanned > 0 {
        format_duration_ms(summary.elapsed_ms / summary.scanned as f64)
    } else {
        "0.0ms".to_string()
    };

    if theme.agent {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "SUMMARY scanned={} clean={}({:.1}%) info_only={}({:.1}%) high_risk={}({:.1}%) avg_lines={:.1} elapsed={} per_commit={}",
            summary.scanned,
            summary.clean,
            summary.clean_pct,
            summary.info_only,
            summary.info_only_pct,
            summary.flagged,
            summary.high_risk_pct,
            summary.avg_receipt_lines_per_flagged,
            total_dur,
            per_commit
        );
        let _ = writeln!(
            out,
            "BREAKDOWN wires={} headers={} removed={} skipped={} deleted={} changed={}({} high,{} info)",
            summary.snapped_wires_count,
            summary.security_headers_count,
            summary.tests_removed_count,
            summary.tests_skipped_count,
            summary.assertions_deleted_count,
            summary.assertions_changed_count,
            summary.assertions_changed_high_count,
            summary.assertions_changed_info_count
        );
        return out;
    }

    let info_note = if include_info {
        "info-only (shown via --strict/--all)"
    } else {
        "info-only (hidden; pass --strict to show)"
    };
    let avg_label = if include_info {
        "shown commit"
    } else {
        "high-risk commit"
    };

    let mut out = String::new();
    let _ = writeln!(
        out,
        "  {} {}  {}",
        theme.muted("╭─"),
        theme.bright("summary"),
        theme.muted(&format!(
            "· {} commit(s) · {total_dur} ({per_commit}/commit)",
            summary.scanned
        ))
    );
    let _ = writeln!(
        out,
        "  {}  {}     {:>3} / {:<3}  {:>5.1}%  {}",
        rail_bar(theme),
        theme.state_badge(TensionState::Taut),
        summary.clean,
        summary.scanned,
        summary.clean_pct,
        theme.muted("clean")
    );
    let _ = writeln!(
        out,
        "  {}  {}    {:>3} / {:<3}  {:>5.1}%  {}",
        rail_bar(theme),
        theme.state_badge(TensionState::Slack),
        summary.info_only,
        summary.scanned,
        summary.info_only_pct,
        theme.muted(info_note)
    );
    let _ = writeln!(
        out,
        "  {}  {}  {:>3} / {:<3}  {:>5.1}%  {}",
        rail_bar(theme),
        theme.state_badge(TensionState::Snapped),
        summary.flagged,
        summary.scanned,
        summary.high_risk_pct,
        theme.muted(&format!(
            "high-risk · avg {:.1} lines/{avg_label}",
            summary.avg_receipt_lines_per_flagged
        ))
    );
    out.push_str(&rail_div(theme));
    let _ = writeln!(
        out,
        "  {}  {}",
        rail_bar(theme),
        theme.muted(&format!(
            "wires {} · headers {} · removed {} · skipped {} · deleted {} · changed {} ({} high, {} info)",
            summary.snapped_wires_count,
            summary.security_headers_count,
            summary.tests_removed_count,
            summary.tests_skipped_count,
            summary.assertions_deleted_count,
            summary.assertions_changed_count,
            summary.assertions_changed_high_count,
            summary.assertions_changed_info_count
        ))
    );
    if summary.flagged > 0 {
        out.push_str(&rail_div(theme));
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.cyan("fix  "),
            theme.body(
                "inspect any commit with `taut check <hash>` or verify with `taut replay <hash>`"
            )
        );
    }
    out.push_str(&rail_close(theme));
    out
}

/// Renders a complete `ScanSummary` (header + commits + summary).
pub fn render_scan(
    summary: &ScanSummary,
    include_info: bool,
    show_all: bool,
    theme: &Theme,
) -> String {
    let mut out = render_scan_header(summary.scanned, &summary.repo_root, theme);
    for entry in &summary.flagged_commits {
        out.push_str(&render_scan_commit(entry, show_all, theme));
    }
    out.push_str(&render_scan_summary(summary, include_info, theme));
    out
}

/// Renders cross-boundary wire impact (`taut impact`) in Issue-First two-line format.
pub fn render_impact(report: &ImpactReport, theme: &Theme) -> String {
    let rev = sanitize_terminal_text(&report.rev);
    let dur = format_duration_ms(report.elapsed_ms);

    if theme.agent {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "IMPACT rev={rev} paths={} wires={} scars={} elapsed={dur}",
            report.paths.len(),
            report.impacts.len(),
            report.matched_scars.len()
        );
        for imp in &report.impacts {
            let name = sanitize_terminal_text(&imp.name);
            let file = sanitize_terminal_text(&imp.file);
            let counterparts: Vec<String> = imp
                .counterpart_files
                .iter()
                .map(|c| sanitize_terminal_text(c))
                .collect();
            let rel = match imp.role {
                WireRole::Provider => "used_in",
                WireRole::Consumer => "defined_in",
            };
            let _ = writeln!(
                out,
                "`{name}` ({} {}) -> {rel} {} (in {file})",
                imp.kind.label(),
                imp.role.label(),
                counterparts.join(", ")
            );
        }
        for scar in &report.matched_scars {
            let _ = writeln!(
                out,
                "SCAR [{}] {} — {} (files: {})",
                sanitize_terminal_text(&scar.id),
                sanitize_terminal_text(&scar.title),
                sanitize_terminal_text(&scar.note),
                scar.matched_files.join(", ")
            );
        }
        return out;
    }

    let mut out = String::new();
    out.push_str(&render_header(theme));
    out.push('\n');
    let _ = writeln!(
        out,
        "  {} {}  {}  {}",
        theme.muted("╭─"),
        theme.bright("impact"),
        theme.body(&format!("{} path(s) at {rev}", report.paths.len())),
        theme.muted(&format!("· {dur}"))
    );
    if report.impacts.is_empty() {
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.state_badge(TensionState::Taut),
            theme.muted("no cross-boundary wires detected for the requested paths")
        );
    } else {
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.muted("wires"),
            theme.body(&format!(
                "{} cross-boundary wire(s) mapped",
                report.impacts.len()
            ))
        );
        out.push_str(&rail_div(theme));
        for imp in &report.impacts {
            let name = sanitize_terminal_text(&imp.name);
            let file = sanitize_terminal_text(&imp.file);
            let relation = match imp.role {
                WireRole::Provider => "used in",
                WireRole::Consumer => "defined in",
            };
            let counterparts: Vec<String> = imp
                .counterpart_files
                .iter()
                .map(|c| sanitize_terminal_text(c))
                .collect();
            let joined = if counterparts.is_empty() {
                "<none>".to_string()
            } else {
                counterparts.join(", ")
            };
            // Line 1: wire name + kind/role + counterparts immediately visible.
            let _ = writeln!(
                out,
                "  {}  {} {}  {}  {}",
                rail_bar(theme),
                theme.cyan("◈──◈"),
                theme.bright(&format!("`{name}`")),
                theme.muted(&format!("{} ({})", imp.kind.label(), imp.role.label())),
                theme.body(&format!("· {relation} {joined}"))
            );
            // Line 2: muted source file underneath.
            let _ = writeln!(
                out,
                "  {}       {}",
                rail_bar(theme),
                theme.muted(&format!("in {file}"))
            );
        }
    }
    if !report.matched_scars.is_empty() {
        out.push_str(&rail_div(theme));
        for scar in &report.matched_scars {
            let _ = writeln!(
                out,
                "  {}  {}  {} {}",
                rail_bar(theme),
                theme.amber("scar "),
                theme.bright(&sanitize_terminal_text(&scar.title)),
                theme.muted(&format!("[{}]", sanitize_terminal_text(&scar.id)))
            );
            if !scar.note.is_empty() {
                let _ = writeln!(
                    out,
                    "  {}         {}",
                    rail_bar(theme),
                    theme.muted(&sanitize_terminal_text(&scar.note))
                );
            }
        }
    }
    out.push_str(&rail_close(theme));
    out
}

fn append_lane_rules(out: &mut String, lane: &LaneConfig, theme: &Theme) {
    if let Some(note) = &lane.note {
        let clean = sanitize_terminal_text(note);
        if theme.agent {
            let _ = writeln!(out, "note={clean}");
        } else {
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                rail_bar(theme),
                theme.muted("note  "),
                theme.body(&clean)
            );
        }
    }
    if !lane.allow.is_empty() {
        let joined: Vec<String> = lane
            .allow
            .iter()
            .map(|a| sanitize_terminal_text(a))
            .collect();
        if theme.agent {
            let _ = writeln!(out, "allow={}", joined.join(","));
        } else {
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                rail_bar(theme),
                theme.emerald("allow "),
                theme.bright(&joined.join(", "))
            );
        }
    }
    if !lane.forbid.is_empty() {
        let joined: Vec<String> = lane
            .forbid
            .iter()
            .map(|f| sanitize_terminal_text(f))
            .collect();
        if theme.agent {
            let _ = writeln!(out, "forbid={}", joined.join(","));
        } else {
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                rail_bar(theme),
                theme.vermilion("forbid"),
                theme.bright(&joined.join(", "))
            );
        }
    }
}

/// Renders lane save confirmation (`taut lane set`).
pub fn render_lane_saved(saved_path: &Path, lane: &LaneConfig, theme: &Theme) -> String {
    let path_str = sanitize_terminal_text(&saved_path.display().to_string());
    if theme.agent {
        let mut out = format!("LANE SAVED {path_str}\n");
        append_lane_rules(&mut out, lane, theme);
        return out;
    }

    let mut out = String::new();
    out.push_str(&render_header(theme));
    out.push('\n');
    let _ = writeln!(
        out,
        "  {} {}  {}",
        theme.muted("╭─"),
        theme.state_badge(TensionState::Taut),
        theme.bright("worktree lane saved (untracked)")
    );
    let _ = writeln!(
        out,
        "  {}  {}  {}",
        rail_bar(theme),
        theme.muted("file  "),
        theme.muted(&path_str)
    );
    append_lane_rules(&mut out, lane, theme);
    out.push_str(&rail_div(theme));
    let _ = writeln!(
        out,
        "  {}  {}  {}",
        rail_bar(theme),
        theme.cyan("next  "),
        theme.body("verify changed files with `taut lane check`")
    );
    out.push_str(&rail_close(theme));
    out
}

/// Renders the active worktree lane (`taut lane show`).
pub fn render_lane_show(lane: Option<&LaneConfig>, theme: &Theme) -> String {
    if theme.agent {
        return match lane {
            Some(l) => {
                let mut out = String::from("LANE ACTIVE\n");
                append_lane_rules(&mut out, l, theme);
                out
            }
            None => "LANE NONE\n".to_string(),
        };
    }

    let mut out = String::new();
    out.push_str(&render_header(theme));
    out.push('\n');
    match lane {
        Some(l) => {
            let _ = writeln!(
                out,
                "  {} {}  {}",
                theme.muted("╭─"),
                theme.state_badge(TensionState::Taut),
                theme.bright("active worktree lane")
            );
            append_lane_rules(&mut out, l, theme);
        }
        None => {
            let _ = writeln!(
                out,
                "  {} {}  {}",
                theme.muted("╭─"),
                theme.state_badge(TensionState::Slack),
                theme.body("no active lane set for this worktree")
            );
            out.push_str(&rail_div(theme));
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                rail_bar(theme),
                theme.cyan("next  "),
                theme.body("configure one with `taut lane set --allow <glob>`")
            );
        }
    }
    out.push_str(&rail_close(theme));
    out
}

/// Renders lane clear confirmation (`taut lane clear`).
pub fn render_lane_clear(cleared: bool, theme: &Theme) -> String {
    if theme.agent {
        return if cleared {
            "LANE CLEARED\n".to_string()
        } else {
            "LANE NONE\n".to_string()
        };
    }

    let mut out = String::new();
    let (state, msg) = if cleared {
        (TensionState::Taut, "lane cleared for this worktree")
    } else {
        (TensionState::Slack, "no active lane was set")
    };
    let _ = writeln!(
        out,
        "  {} {}  {}",
        theme.muted("╭─"),
        theme.state_badge(state),
        theme.body(msg)
    );
    out.push_str(&rail_close(theme));
    out
}

/// Renders a lane check report (`taut lane check`) in Issue-First two-line format.
pub fn render_lane_check(report: &LaneCheckReport, theme: &Theme) -> String {
    let scope = sanitize_terminal_text(&report.scope);
    let dur = format_duration_ms(report.elapsed_ms);
    let state = if report.in_lane {
        TensionState::Taut
    } else {
        TensionState::Snapped
    };

    if theme.agent {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "LANE {} {} | files={} violations={} | {}",
            state.label(),
            scope,
            report.files_checked,
            report.violations.len(),
            dur
        );
        for v in &report.violations {
            let path = sanitize_terminal_text(&v.path);
            match &v.reason {
                ViolationReason::OutsideAllow => {
                    let _ = writeln!(out, "[HIGH] OUTSIDE LANE: {path} (outside allowed paths)");
                }
                ViolationReason::Forbidden(pat) => {
                    let clean_pat = sanitize_terminal_text(pat);
                    let _ = writeln!(
                        out,
                        "[HIGH] FORBIDDEN ZONE: {path} (matched forbid rule `{clean_pat}`)"
                    );
                }
            }
        }
        return out;
    }

    let mut out = String::new();
    out.push_str(&render_header(theme));
    out.push('\n');
    let _ = writeln!(
        out,
        "  {} {}  {}  {}",
        theme.muted("╭─"),
        theme.state_badge(state),
        theme.bright(&format!("lane check · {scope}")),
        theme.muted(&format!("· {dur}"))
    );
    let _ = writeln!(
        out,
        "  {}  {}  {}",
        rail_bar(theme),
        theme.muted("files"),
        theme.body(&format!("{} checked", report.files_checked))
    );
    if report.in_lane {
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.muted("state"),
            theme.emerald("in lane · 0 violations")
        );
    } else {
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.muted("state"),
            theme.vermilion(&format!(
                "spillover · {} violation(s)",
                report.violations.len()
            ))
        );
        out.push_str(&rail_div(theme));
        for v in &report.violations {
            let path = sanitize_terminal_text(&v.path);
            let (tag, reason) = match &v.reason {
                ViolationReason::OutsideAllow => {
                    ("OUTSIDE LANE", "outside allowed paths".to_string())
                }
                ViolationReason::Forbidden(pat) => (
                    "FORBIDDEN ZONE",
                    format!("matched forbid rule `{}`", sanitize_terminal_text(pat)),
                ),
            };
            let padded_tag = format!("{tag:<18}");
            let _ = writeln!(
                out,
                "  {}  {} {}  {}",
                rail_bar(theme),
                theme.state_glyph(TensionState::Snapped),
                theme.state_text(TensionState::Snapped, &padded_tag),
                theme.bright(&path)
            );
            let _ = writeln!(out, "  {}       {}", rail_bar(theme), theme.muted(&reason));
        }
        out.push_str(&rail_div(theme));
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.cyan("fix  "),
            theme.body("revert out-of-lane files or adjust scope with `taut lane set`")
        );
    }
    out.push_str(&rail_close(theme));
    out
}

fn change_kind_label(kind: ChangeKind) -> &'static str {
    match kind {
        ChangeKind::Added => "added",
        ChangeKind::Modified => "modified",
        ChangeKind::Deleted => "deleted",
        ChangeKind::Renamed => "renamed",
    }
}

/// Renders a dry-run base replay plan (`taut replay --dry-run`).
pub fn render_replay_plan(label: &str, plan: &ReplayPlan, theme: &Theme) -> String {
    let clean_label = sanitize_terminal_text(label);
    let clean_cmd = sanitize_terminal_text(&plan.command);

    if theme.agent {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "REPLAY_PLAN mode={} label={} restored={} inline={} cmd={}",
            plan.mode.label(),
            clean_label,
            plan.restored_files.len(),
            plan.inline_test_files.len(),
            if clean_cmd.is_empty() {
                "<none>"
            } else {
                &clean_cmd
            }
        );
        for rf in &plan.restored_files {
            let _ = writeln!(
                out,
                "  restore {} ({})",
                sanitize_terminal_text(&rf.old_path),
                change_kind_label(rf.kind)
            );
        }
        return out;
    }

    let state = if plan.restored_files.is_empty() {
        TensionState::Slack
    } else {
        TensionState::Taut
    };

    let mut out = String::new();
    out.push_str(&render_header(theme));
    out.push('\n');
    let _ = writeln!(
        out,
        "  {} {}  {}  {}",
        theme.muted("╭─"),
        theme.state_badge(state),
        theme.bright(&format!("replay plan · {clean_label}")),
        theme.muted(&format!("· {} mode · dry-run", plan.mode.label()))
    );

    if plan.restored_files.is_empty() {
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.muted("skip "),
            theme.amber("no existing dedicated test or fixture files changed")
        );
    } else {
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.muted("base "),
            theme.body(&format!(
                "would restore {} file(s) from base onto head",
                plan.restored_files.len()
            ))
        );
        for rf in &plan.restored_files {
            let p = sanitize_terminal_text(&rf.old_path);
            let _ = writeln!(
                out,
                "  {}    {} {} {}",
                rail_bar(theme),
                theme.cyan("·"),
                theme.bright(&p),
                theme.muted(&format!("({})", change_kind_label(rf.kind)))
            );
        }
        let cmd_display = if clean_cmd.is_empty() {
            theme.amber("<none inferred — pass --cmd \"<test command>\">")
        } else {
            theme.cyan(&clean_cmd)
        };
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.muted("cmd  "),
            cmd_display
        );
    }

    if !plan.inline_test_files.is_empty() {
        let inline: Vec<String> = plan
            .inline_test_files
            .iter()
            .map(|p| sanitize_terminal_text(p))
            .collect();
        out.push_str(&rail_div(theme));
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.muted("note "),
            theme.muted(&format!(
                "{} inline #[cfg(test)] file(s) kept intact to preserve head prod code: {}",
                inline.len(),
                inline.join(", ")
            ))
        );
    }

    out.push_str(&rail_close(theme));
    out
}

/// Renders an executed base replay report (`taut replay`).
pub fn render_replay_report(
    label: &str,
    report: &ReplayReport,
    timeout_secs: u64,
    theme: &Theme,
) -> String {
    let clean_label = sanitize_terminal_text(label);
    let dur = format_duration_ms(report.elapsed_ms);
    let state = match report.verdict {
        ReplayVerdict::RefactorSafe | ReplayVerdict::SkippedNoTestChanges => TensionState::Taut,
        ReplayVerdict::InterfaceChanged => TensionState::Slack,
        ReplayVerdict::BehaviorBroken | ReplayVerdict::TimedOut => TensionState::Snapped,
    };

    if theme.agent {
        let mut out = String::new();
        let verdict_str = match report.verdict {
            ReplayVerdict::SkippedNoTestChanges => "SKIPPED",
            ReplayVerdict::RefactorSafe => "REFACTOR_SAFE",
            ReplayVerdict::BehaviorBroken => "BEHAVIOR_BROKEN",
            ReplayVerdict::InterfaceChanged => "INTERFACE_CHANGED",
            ReplayVerdict::TimedOut => "TIMED_OUT",
        };
        let _ = writeln!(
            out,
            "REPLAY {} {} {} | mode={} exit={:?} | {}",
            state.label(),
            verdict_str,
            clean_label,
            report.mode.label(),
            report.exit_code,
            dur
        );
        for t in &report.target_results {
            let tv = match t.verdict {
                ReplayVerdict::SkippedNoTestChanges => "SKIPPED",
                ReplayVerdict::RefactorSafe => "REFACTOR_SAFE",
                ReplayVerdict::BehaviorBroken => "BEHAVIOR_BROKEN",
                ReplayVerdict::InterfaceChanged => "INTERFACE_CHANGED",
                ReplayVerdict::TimedOut => "TIMED_OUT",
            };
            let _ = writeln!(
                out,
                "  TARGET {} {} ({})",
                sanitize_terminal_text(&t.target),
                tv,
                format_duration_ms(t.elapsed_ms)
            );
        }
        for h in &report.highlights {
            let _ = writeln!(out, "  {}", sanitize_terminal_text(h));
        }
        return out;
    }

    let mut out = String::new();
    out.push_str(&render_header(theme));
    out.push('\n');
    let _ = writeln!(
        out,
        "  {} {}  {}  {}",
        theme.muted("╭─"),
        theme.state_badge(state),
        theme.bright(&format!("replay · {clean_label}")),
        theme.muted(&format!("· {} mode · {dur}", report.mode.label()))
    );

    if let Some(dir) = &report.scratch_dir {
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.muted("dir  "),
            theme.muted(&sanitize_terminal_text(dir))
        );
    }
    if !report.plan.restored_files.is_empty() {
        let names: Vec<String> = report
            .plan
            .restored_files
            .iter()
            .map(|f| sanitize_terminal_text(&f.old_path))
            .collect();
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.muted("base "),
            theme.body(&names.join(", "))
        );
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.muted("cmd  "),
            theme.cyan(&sanitize_terminal_text(&report.plan.command))
        );
    }

    match report.verdict {
        ReplayVerdict::SkippedNoTestChanges => {
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                rail_bar(theme),
                theme.muted("state"),
                theme.emerald("skipped · no existing test or fixture files were altered")
            );
        }
        ReplayVerdict::RefactorSafe => {
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                rail_bar(theme),
                theme.muted("state"),
                theme.emerald("refactor safe · untouched base tests passed on head code")
            );
        }
        ReplayVerdict::BehaviorBroken => {
            let code = report
                .exit_code
                .map(|c| format!("exit {c}"))
                .unwrap_or_else(|| "non-zero exit".to_string());
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                rail_bar(theme),
                theme.muted("state"),
                theme.vermilion(&format!(
                    "behavior broken · untouched base tests failed on head code ({code})"
                ))
            );
            if !report.highlights.is_empty() {
                out.push_str(&rail_div(theme));
                for h in &report.highlights {
                    let _ = writeln!(
                        out,
                        "  {}  {} {}",
                        rail_bar(theme),
                        theme.muted("·"),
                        theme.body(&sanitize_terminal_text(h))
                    );
                }
            }
            out.push_str(&rail_div(theme));
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                rail_bar(theme),
                theme.cyan("fix  "),
                theme.body(
                    "restore the expected behavior in production code rather than weakening tests"
                )
            );
        }
        ReplayVerdict::InterfaceChanged => {
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                rail_bar(theme),
                theme.muted("state"),
                theme
                    .amber("interface changed · base tests could not compile or bind against head")
            );
            if !report.highlights.is_empty() {
                out.push_str(&rail_div(theme));
                for h in &report.highlights {
                    let _ = writeln!(
                        out,
                        "  {}  {} {}",
                        rail_bar(theme),
                        theme.muted("·"),
                        theme.body(&sanitize_terminal_text(h))
                    );
                }
            }
            out.push_str(&rail_div(theme));
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                rail_bar(theme),
                theme.cyan("fix  "),
                theme.body("verify the API signature change is intentional and update callers")
            );
        }
        ReplayVerdict::TimedOut => {
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                rail_bar(theme),
                theme.muted("state"),
                theme.vermilion(&format!("timed out after {timeout_secs}s"))
            );
            out.push_str(&rail_div(theme));
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                rail_bar(theme),
                theme.cyan("fix  "),
                theme.body("rerun with a larger `--timeout` or a narrower `--cmd`")
            );
        }
    }

    if !report.target_results.is_empty() {
        out.push_str(&rail_div(theme));
        for t in &report.target_results {
            let t_state = match t.verdict {
                ReplayVerdict::RefactorSafe | ReplayVerdict::SkippedNoTestChanges => {
                    TensionState::Taut
                }
                ReplayVerdict::InterfaceChanged => TensionState::Slack,
                ReplayVerdict::BehaviorBroken | ReplayVerdict::TimedOut => TensionState::Snapped,
            };
            let tv = match t.verdict {
                ReplayVerdict::SkippedNoTestChanges => "skipped",
                ReplayVerdict::RefactorSafe => "refactor safe",
                ReplayVerdict::BehaviorBroken => "behavior broken",
                ReplayVerdict::InterfaceChanged => "interface changed",
                ReplayVerdict::TimedOut => "timed out",
            };
            let _ = writeln!(
                out,
                "  {}  {} {}  {}  {}",
                rail_bar(theme),
                theme.state_glyph(t_state),
                theme.bright(&sanitize_terminal_text(&t.target)),
                theme.state_text(t_state, tv),
                theme.muted(&format!("· {}", format_duration_ms(t.elapsed_ms)))
            );
        }
    }

    out.push_str(&rail_close(theme));
    out
}

/// Renders parallel worktree / branch-pair collision results (`taut worktrees`) in Issue-First two-line format.
pub fn render_worktrees(
    compare_label: Option<(&str, &str)>,
    report: &WorktreeReport,
    theme: &Theme,
) -> String {
    let dur = format_duration_ms(report.elapsed_ms);
    let state = if report.collisions.is_empty() {
        TensionState::Taut
    } else {
        TensionState::Snapped
    };

    if theme.agent {
        let mut out = String::new();
        let scope = match compare_label {
            Some((a, b)) => format!(
                "{}..{}",
                sanitize_terminal_text(a),
                sanitize_terminal_text(b)
            ),
            None => {
                if report.total_worktrees > report.checked_worktrees {
                    format!(
                        "worktrees={}/{} (skipped: merged={} dup={} internal={})",
                        report.checked_worktrees,
                        report.total_worktrees,
                        report.skipped_merged,
                        report.skipped_duplicate,
                        report.skipped_internal
                    )
                } else {
                    format!("worktrees={}", report.checked_worktrees)
                }
            }
        };
        let _ = writeln!(
            out,
            "WORKTREES {} {scope} | collisions={} | {dur}",
            state.label(),
            report.collisions.len()
        );
        if !report.checked_branches.is_empty() {
            let clean: Vec<String> = report
                .checked_branches
                .iter()
                .map(|b| sanitize_terminal_text(b))
                .collect();
            let _ = writeln!(out, "CHECKED: {}", clean.join(", "));
        }
        for col in &report.collisions {
            let _ = writeln!(
                out,
                "COLLISION ({}) `{}` removed_by={}({}) used_by={}({})",
                col.kind.label(),
                sanitize_terminal_text(&col.name),
                sanitize_terminal_text(&col.remover_branch),
                sanitize_terminal_text(&col.removed_from),
                sanitize_terminal_text(&col.consumer_branch),
                sanitize_terminal_text(&col.added_in)
            );
        }
        return out;
    }

    let mut out = String::new();
    out.push_str(&render_header(theme));
    out.push('\n');
    let title = match compare_label {
        Some((a, b)) => format!(
            "worktrees · {} vs {}",
            sanitize_terminal_text(a),
            sanitize_terminal_text(b)
        ),
        None => {
            if report.total_worktrees > report.checked_worktrees {
                format!(
                    "worktrees · {} of {} active HEAD(s)",
                    report.checked_worktrees, report.total_worktrees
                )
            } else {
                format!("worktrees · {} active HEAD(s)", report.checked_worktrees)
            }
        }
    };
    let _ = writeln!(
        out,
        "  {} {}  {}  {}",
        theme.muted("╭─"),
        theme.state_badge(state),
        theme.bright(&title),
        theme.muted(&format!("· {dur}"))
    );
    if !report.checked_branches.is_empty() {
        let clean: Vec<String> = report
            .checked_branches
            .iter()
            .map(|b| sanitize_terminal_text(b))
            .collect();
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.muted("checked"),
            theme.body(&clean.join(", "))
        );
    }
    if report.skipped_merged > 0 || report.skipped_duplicate > 0 || report.skipped_internal > 0 {
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.muted("skipped"),
            theme.muted(&format!(
                "{} merged · {} duplicate HEAD · {} internal",
                report.skipped_merged, report.skipped_duplicate, report.skipped_internal
            ))
        );
    }

    if report.collisions.is_empty() {
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.muted("state"),
            theme.emerald("0 cross-worktree wire collisions")
        );
    } else {
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.muted("state"),
            theme.vermilion(&format!(
                "{} wire collision(s) detected",
                report.collisions.len()
            ))
        );
        out.push_str(&rail_div(theme));
        for col in &report.collisions {
            let name = sanitize_terminal_text(&col.name);
            let remover = sanitize_terminal_text(&col.remover_branch);
            let removed_from = sanitize_terminal_text(&col.removed_from);
            let consumer = sanitize_terminal_text(&col.consumer_branch);
            let added_in = sanitize_terminal_text(&col.added_in);
            // Line 1: colliding wire + kind + colliding branches immediately visible.
            let _ = writeln!(
                out,
                "  {}  {} {}  {}  {}",
                rail_bar(theme),
                theme.state_glyph(TensionState::Snapped),
                theme.bright(&format!("`{name}`")),
                theme.muted(&format!("({})", col.kind.label())),
                theme.body(&format!("· {remover} vs {consumer}"))
            );
            // Line 2: muted file locations underneath.
            let _ = writeln!(
                out,
                "  {}       {}",
                rail_bar(theme),
                theme.muted(&format!(
                    "removed in {removed_from} · newly used in {added_in}"
                ))
            );
        }
        out.push_str(&rail_div(theme));
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            rail_bar(theme),
            theme.cyan("fix  "),
            theme.body("rebase or align the colliding branches before merging")
        );
    }
    out.push_str(&rail_close(theme));
    out
}

fn hook_target_label(target: HookTarget) -> &'static str {
    match target {
        HookTarget::Claude => "Claude Code",
        HookTarget::Cursor => "Cursor",
        HookTarget::Git => "Git pre-commit",
    }
}

/// Renders hook installation confirmation (`taut hook install`).
pub fn render_hook_install(res: &HookInstallResult, theme: &Theme) -> String {
    let path = sanitize_terminal_text(&res.path);
    if theme.agent {
        return if res.already_installed {
            format!("HOOK UNCHANGED {} {path}\n", hook_target_label(res.target))
        } else {
            format!("HOOK INSTALLED {} {path}\n", hook_target_label(res.target))
        };
    }

    let mut out = String::new();
    let status = if res.already_installed {
        "hook already installed (unchanged)"
    } else {
        "hook installed"
    };
    let _ = writeln!(
        out,
        "  {} {}  {}",
        theme.muted("╭─"),
        theme.state_badge(TensionState::Taut),
        theme.bright(&format!("{} · {status}", hook_target_label(res.target)))
    );
    let _ = writeln!(
        out,
        "  {}  {}  {}",
        rail_bar(theme),
        theme.muted("path "),
        theme.muted(&path)
    );
    out.push_str(&rail_close(theme));
    out
}

/// Renders configured path-scoped scars (`taut scar list`).
pub fn render_scars_list(scars: &[Scar], theme: &Theme) -> String {
    if theme.agent {
        let mut out = String::new();
        let _ = writeln!(out, "SCARS count={}", scars.len());
        for s in scars {
            let scope = if s.shared { "shared" } else { "local" };
            let _ = writeln!(
                out,
                "SCAR id={} scope={} globs={} title={} note={}",
                sanitize_terminal_text(&s.id),
                scope,
                s.globs.join(","),
                sanitize_terminal_text(&s.title),
                sanitize_terminal_text(&s.note)
            );
        }
        return out;
    }

    let mut out = String::new();
    out.push_str(&render_header(theme));
    out.push('\n');
    let _ = writeln!(
        out,
        "  {} {}  {}",
        theme.muted("╭─"),
        theme.state_badge(TensionState::Taut),
        theme.bright(&format!("scars · {} rule(s)", scars.len()))
    );
    if scars.is_empty() {
        let _ = writeln!(
            out,
            "  {}  {}",
            rail_bar(theme),
            theme.muted("no scars configured (run `taut scar add --glob <pat> --title \"...\"`)")
        );
    } else {
        for s in scars {
            let scope = if s.shared { "shared" } else { "local" };
            let _ = writeln!(
                out,
                "  {}  {}  {} {}",
                rail_bar(theme),
                theme.amber(&sanitize_terminal_text(&s.id)),
                theme.bright(&sanitize_terminal_text(&s.title)),
                theme.muted(&format!("({scope} · {})", s.globs.join(", ")))
            );
            if !s.note.is_empty() {
                let _ = writeln!(
                    out,
                    "  {}       {}",
                    rail_bar(theme),
                    theme.muted(&sanitize_terminal_text(&s.note))
                );
            }
        }
    }
    out.push_str(&rail_close(theme));
    out
}

/// Renders scars matched for a set of file paths (`taut scar match <paths...>`).
pub fn render_scars_matched(matched: &[MatchedScar], theme: &Theme) -> String {
    if theme.agent {
        let mut out = String::new();
        let _ = writeln!(out, "SCARS MATCHED count={}", matched.len());
        for s in matched {
            let _ = writeln!(
                out,
                "SCAR [{}] {} — {} (files: {})",
                sanitize_terminal_text(&s.id),
                sanitize_terminal_text(&s.title),
                sanitize_terminal_text(&s.note),
                s.matched_files.join(", ")
            );
        }
        return out;
    }

    let mut out = String::new();
    out.push_str(&render_header(theme));
    out.push('\n');
    let _ = writeln!(
        out,
        "  {} {}  {}",
        theme.muted("╭─"),
        theme.state_badge(if matched.is_empty() {
            TensionState::Taut
        } else {
            TensionState::Slack
        }),
        theme.bright(&format!("matched scars · {}", matched.len()))
    );
    if matched.is_empty() {
        let _ = writeln!(
            out,
            "  {}  {}",
            rail_bar(theme),
            theme.muted("no scars match the requested paths")
        );
    } else {
        for s in matched {
            let _ = writeln!(
                out,
                "  {}  {}  {} {}",
                rail_bar(theme),
                theme.amber(&sanitize_terminal_text(&s.id)),
                theme.bright(&sanitize_terminal_text(&s.title)),
                theme.muted(&format!("({})", s.matched_files.join(", ")))
            );
            if !s.note.is_empty() {
                let _ = writeln!(
                    out,
                    "  {}       {}",
                    rail_bar(theme),
                    theme.muted(&sanitize_terminal_text(&s.note))
                );
            }
        }
    }
    out.push_str(&rail_close(theme));
    out
}

/// Renders an error message to stderr.
pub fn render_error(message: &str, theme: &Theme) -> String {
    let clean = sanitize_terminal_text(message);
    if theme.agent {
        return format!("ERROR: {clean}\n");
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "  {} {}  {}",
        theme.muted("╭─"),
        theme.state_glyph(TensionState::Snapped),
        theme.vermilion("error")
    );
    let _ = writeln!(out, "  {}  {}", rail_bar(theme), theme.body(&clean));
    out.push_str(&rail_close(theme));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        CommitInfo, InitTargetStatus, LaneViolation, ReplayMode, RestoredFile, SnappedWire,
        WireImpact, WireKind, WorktreeCollision,
    };
    use crate::ui::theme::ColorDepth;

    fn plain_theme() -> Theme {
        Theme {
            depth: ColorDepth::None,
            agent: false,
        }
    }

    fn color_theme() -> Theme {
        Theme {
            depth: ColorDepth::TrueColor,
            agent: false,
        }
    }

    fn agent_theme() -> Theme {
        Theme {
            depth: ColorDepth::None,
            agent: true,
        }
    }

    #[test]
    fn maps_tension_states_accurately_including_frayed_and_slack() {
        let base_receipt = CheckReceipt {
            label: "abc1234 (test)".into(),
            base: Some("000".into()),
            head: "111".into(),
            files_changed: 1,
            prod_files_changed: 0,
            test_files_changed: 1,
            other_files_changed: 0,
            inline_test_files: 0,
            new_tests_added: 0,
            coverage_note: None,
            lane_active: false,
            base_not_ancestor: false,
            range_warning: None,
            high_count: 1,
            info_count: 0,
            verdict: CheckVerdict::Flagged,
            lane_violations: Vec::new(),
            snapped_wires: Vec::new(),
            xray_findings: vec![XrayFinding {
                kind: FindingKind::TestRemoved,
                severity: Severity::High,
                file: "tests/a.rs".into(),
                scope: "old_test".into(),
                detail: "removed".into(),
            }],
            matched_scars: Vec::new(),
            receipt_lines: vec!["[HIGH] TEST REMOVED (tests/a.rs::old_test): removed".into()],
            elapsed_ms: 4.2,
        };
        assert_eq!(receipt_tension_state(&base_receipt), TensionState::Frayed);

        let mut with_wire = base_receipt.clone();
        with_wire.snapped_wires.push(SnappedWire {
            kind: WireKind::CssVar,
            name: "--fs-sm".into(),
            removed_from: "tokens.css".into(),
            still_used_in: vec!["base.css:10".into()],
        });
        assert_eq!(receipt_tension_state(&with_wire), TensionState::Snapped);

        let mut info_only = base_receipt.clone();
        info_only.verdict = CheckVerdict::InfoOnly;
        info_only.high_count = 0;
        info_only.info_count = 1;
        info_only.xray_findings[0].kind = FindingKind::AssertionChanged;
        info_only.xray_findings[0].severity = Severity::Info;
        assert_eq!(receipt_tension_state(&info_only), TensionState::Slack);

        let mut clean = info_only;
        clean.verdict = CheckVerdict::Clean;
        clean.info_count = 0;
        clean.xray_findings.clear();
        assert_eq!(receipt_tension_state(&clean), TensionState::Taut);
    }

    #[test]
    fn issue_first_two_line_cards_put_issue_before_long_path_across_all_kinds() {
        let long_path = "crates/very/deep/module/tests/long_test_file.rs";
        let long_fn = "very_long_test_function_name_that_used_to_push_diffs_off_screen";
        let receipt = CheckReceipt {
            label: "acc28c37 (fix: auth)".into(),
            base: Some("aaa".into()),
            head: "bbb".into(),
            files_changed: 4,
            prod_files_changed: 2,
            test_files_changed: 2,
            other_files_changed: 0,
            inline_test_files: 0,
            new_tests_added: 0,
            coverage_note: None,
            lane_active: true,
            base_not_ancestor: false,
            range_warning: None,
            high_count: 6,
            info_count: 1,
            verdict: CheckVerdict::Flagged,
            lane_violations: vec![LaneViolation {
                path: "deploy/prod.yaml".into(),
                reason: ViolationReason::Forbidden("deploy/**".into()),
            }],
            snapped_wires: vec![SnappedWire {
                kind: WireKind::CssVar,
                name: "--fs-sm".into(),
                removed_from: "crates/ui/assets/tokens.css".into(),
                still_used_in: vec!["base.css:35".into()],
            }],
            xray_findings: vec![XrayFinding {
                kind: FindingKind::AssertionChanged,
                severity: Severity::High,
                file: long_path.into(),
                scope: long_fn.into(),
                detail: "a.status: 404  →  200".into(),
            }],
            matched_scars: Vec::new(),
            receipt_lines: vec![
                "[HIGH] FORBIDDEN ZONE: `deploy/prod.yaml` matched forbid rule `deploy/**`".into(),
                "[HIGH] SNAPPED WIRE (CSS var): `--fs-sm` removed in crates/ui/assets/tokens.css — still used in base.css:35".into(),
                "[HIGH] SECURITY HEADER (content-security-policy in console.rs): + style-src 'self'".into(),
                format!("[HIGH] TEST REMOVED ({long_path}::{long_fn}): existing test `{long_fn}` was removed"),
                format!("[HIGH] ASSERTION CHANGED ({long_path}::{long_fn}): a.status: 404  →  200"),
                format!("[HIGH] TEST SHIFTED ({long_path}::{long_fn} — 2 changed, 1 deleted): e.g. code: 403  →  200"),
                format!("[INFO] ASSERTION CHANGED ({long_path}::{long_fn}): count: 2  →  3"),
            ],
            elapsed_ms: 12.3,
        };

        let human = render_check(&receipt, &plain_theme());
        assert!(!human.contains('\x1b'));
        assert!(!human.contains('!'));
        // Issue MUST appear BEFORE the long path!
        let pos_issue = human.find("a.status: 404 → 200").expect("missing issue");
        let pos_path = human
            .find(&format!("in {long_path} :: {long_fn}"))
            .expect("missing muted location line");
        assert!(
            human.contains("ASSERTION CHANGED   a.status: 404 → 200"),
            "expected issue immediately on line 1:\n{human}"
        );
        assert!(
            human.contains("SECURITY HEADER     content-security-policy: + style-src 'self'"),
            "expected header diff on line 1:\n{human}"
        );
        assert!(
            human.contains("SNAPPED WIRE        `--fs-sm` (CSS var) · still used in base.css:35"),
            "expected snapped wire on line 1:\n{human}"
        );
        assert!(
            human.contains("removed in crates/ui/assets/tokens.css"),
            "expected wire removal file on line 2:\n{human}"
        );
        assert!(
            human.contains(&format!("TEST REMOVED        {long_fn}")),
            "expected removed test name on line 1:\n{human}"
        );
        assert!(
            human.contains("TEST SHIFTED        e.g. code: 403 → 200 (2 changed, 1 deleted)"),
            "expected shifted summary on line 1:\n{human}"
        );
        assert!(
            human.contains("FORBIDDEN ZONE      deploy/prod.yaml"),
            "expected forbidden path on line 1:\n{human}"
        );
        assert!(
            human.contains("count: 2 → 3  [info]"),
            "expected [info] tag on info line:\n{human}"
        );
        assert!(pos_issue < pos_path);

        for line in human.lines().filter(|l| !l.is_empty()) {
            assert!(
                line.starts_with("  "),
                "expected 2-space gutter on line: `{line}`"
            );
        }

        // Agent mode: ultra-compact 1 line per item, zero ANSI, zero rails, issue FIRST!
        let agent = render_check(&receipt, &agent_theme());
        assert!(!agent.contains('\x1b'));
        assert!(!agent.contains('╭'));
        assert!(agent.contains(
            "[HIGH] ASSERTION CHANGED: a.status: 404 → 200 (in crates/very/deep/module/tests/long_test_file.rs"
        ));
    }

    #[test]
    fn renders_rounded_rails_2_space_gutter_and_zero_ansi_in_plain_and_agent_modes() {
        let receipt = CheckReceipt {
            label: "acc28c37 (fix: auth)".into(),
            base: Some("aaa".into()),
            head: "bbb".into(),
            files_changed: 2,
            prod_files_changed: 1,
            test_files_changed: 1,
            other_files_changed: 0,
            inline_test_files: 0,
            new_tests_added: 0,
            coverage_note: None,
            lane_active: true,
            base_not_ancestor: false,
            range_warning: None,
            high_count: 1,
            info_count: 0,
            verdict: CheckVerdict::Flagged,
            lane_violations: Vec::new(),
            snapped_wires: Vec::new(),
            xray_findings: vec![XrayFinding {
                kind: FindingKind::AssertionChanged,
                severity: Severity::High,
                file: "tests/auth.rs".into(),
                scope: "denies_guest".into(),
                detail: "status: 403 -> 200".into(),
            }],
            matched_scars: Vec::new(),
            receipt_lines: vec![
                "[HIGH] ASSERTION CHANGED (tests/auth.rs::denies_guest): status: 403 -> 200".into(),
            ],
            elapsed_ms: 12.3,
        };

        let human = render_check(&receipt, &plain_theme());
        assert!(!human.contains('\x1b'));
        assert!(human.contains("  ◈──◈  taut   v"));
        assert!(human.contains("╭─"));
        assert!(human.contains("╰─"));
        assert!(human.contains("◈✕─◈ SNAPPED"));
        assert!(human.contains("· 12.3ms"));
        assert!(human.contains("fix"));
        assert!(!human.contains('!'));

        let colored = render_check(&receipt, &color_theme());
        assert!(colored.contains("\x1b[38;2;239;68;68m")); // Signal Vermilion
        assert!(colored.contains("\x1b[38;2;34;211;238m")); // Tensile Cyan

        let agent = render_check(&receipt, &agent_theme());
        assert!(!agent.contains('\x1b'));
        assert!(!agent.contains('╭'));
        assert!(!agent.contains('╰'));
        assert!(agent.contains("CHECK SNAPPED"));
    }

    #[test]
    fn render_init_shows_hooks_mode_zero_tracked_files_and_sanitizes() {
        let evil = "\x1b[2J\x1b]52;c;YWJj\x07";
        let res = InitResult {
            repo_root: format!("/tmp/repo{evil}"),
            blocking: false,
            targets: vec![
                InitTargetStatus {
                    target: HookTarget::Git,
                    action: InitAction::Installed,
                    path: Some(format!(".git/hooks/pre-commit{evil}")),
                    detail: "advisory warning on high-risk shifts".into(),
                },
                InitTargetStatus {
                    target: HookTarget::Claude,
                    action: InitAction::AlreadyInstalled,
                    path: Some(".claude/settings.local.json".into()),
                    detail: "silent unless high-risk shift".into(),
                },
                InitTargetStatus {
                    target: HookTarget::Cursor,
                    action: InitAction::Skipped,
                    path: None,
                    detail: ".cursor/ not present".into(),
                },
            ],
            tracked_files_modified: false,
        };

        let out = render_init(&res, &plain_theme(), 9.4);
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('!'));
        assert!(out.contains("◈──◈ TAUT"));
        assert!(out.contains("advisory"));
        assert!(out.contains("0 tracked files modified"));
        assert!(out.contains("Git pre-commit"));
        assert!(out.contains("installed"));
        assert!(out.contains("Claude Code"));
        assert!(out.contains("already installed"));
        assert!(out.contains("Cursor"));
        assert!(out.contains("skipped"));
        assert!(out.contains("· 9.4ms"));
        for line in out.lines().filter(|l| !l.is_empty()) {
            assert!(
                line.starts_with("  "),
                "expected 2-space gutter on init line: `{line}`"
            );
        }

        let blocking = InitResult {
            blocking: true,
            ..res.clone()
        };
        assert!(render_init(&blocking, &plain_theme(), 5.0).contains("blocking"));

        let agent = render_init(&res, &agent_theme(), 9.4);
        assert!(!agent.contains('\x1b'));
        assert!(!agent.contains('╭'));
        assert!(agent.contains("INIT TAUT mode=advisory tracked_modified=false"));
    }

    #[test]
    fn strips_terminal_escape_injection_across_all_renderers() {
        let evil =
            "\x1b[2J\x1b]52;c;YWJj\x07\x1b]8;;https://evil\x1b\\boom\x1b]8;;\x1b\\\u{009B}31m";

        let check_out = render_check(
            &CheckReceipt {
                label: format!("HEAD {evil}"),
                base: None,
                head: "HEAD".into(),
                files_changed: 1,
                prod_files_changed: 1,
                test_files_changed: 0,
                other_files_changed: 0,
                inline_test_files: 0,
                new_tests_added: 0,
                coverage_note: Some(format!("note {evil}")),
                lane_active: true,
                base_not_ancestor: false,
                range_warning: None,
                high_count: 1,
                info_count: 0,
                verdict: CheckVerdict::Flagged,
                lane_violations: vec![LaneViolation {
                    path: format!("src/{evil}.rs"),
                    reason: ViolationReason::OutsideAllow,
                }],
                snapped_wires: Vec::new(),
                xray_findings: Vec::new(),
                matched_scars: Vec::new(),
                receipt_lines: vec![format!(
                    "[HIGH] OUTSIDE LANE: `{evil}` is outside allowed paths"
                )],
                elapsed_ms: 1.0,
            },
            &plain_theme(),
        );
        assert!(!check_out.contains('\x1b'));
        assert!(!check_out.contains('\u{009B}'));
        assert!(!check_out.contains("https://evil"));

        let scan_out = render_scan_commit(
            &ScanCommitEntry {
                commit: CommitInfo {
                    hash: "12345678".into(),
                    short_hash: "12345678".into(),
                    parent: None,
                    date: "2026-11-27".into(),
                    subject: format!("feat: {evil}"),
                },
                high_count: 1,
                info_count: 0,
                receipt_lines: vec![format!("[HIGH] TEST REMOVED ({evil}::t): gone")],
                snapped_wires: Vec::new(),
                xray_findings: Vec::new(),
            },
            true,
            &plain_theme(),
        );
        assert!(!scan_out.contains('\x1b'));

        let impact_out = render_impact(
            &ImpactReport {
                rev: evil.into(),
                paths: vec![evil.into()],
                impacts: vec![WireImpact {
                    kind: WireKind::CssClass,
                    name: format!(".{evil}"),
                    file: format!("{evil}.css"),
                    role: WireRole::Provider,
                    counterpart_files: vec![format!("{evil}.html")],
                }],
                matched_scars: Vec::new(),
                elapsed_ms: 2.0,
            },
            &plain_theme(),
        );
        assert!(!impact_out.contains('\x1b'));

        let lane_out = render_lane_check(
            &LaneCheckReport {
                scope: evil.into(),
                files_checked: 1,
                in_lane: false,
                violations: vec![LaneViolation {
                    path: evil.into(),
                    reason: ViolationReason::Forbidden(evil.into()),
                }],
                elapsed_ms: 1.0,
            },
            &plain_theme(),
        );
        assert!(!lane_out.contains('\x1b'));

        let replay_out = render_replay_report(
            evil,
            &ReplayReport {
                verdict: ReplayVerdict::BehaviorBroken,
                mode: ReplayMode::Isolated,
                scratch_dir: Some(evil.into()),
                plan: ReplayPlan {
                    mode: ReplayMode::Isolated,
                    restored_files: vec![RestoredFile {
                        old_path: evil.into(),
                        new_path: evil.into(),
                        kind: ChangeKind::Modified,
                    }],
                    inline_test_files: vec![evil.into()],
                    command: evil.into(),
                },
                exit_code: Some(1),
                elapsed_ms: 5.0,
                highlights: vec![evil.into()],
                target_results: Vec::new(),
            },
            30,
            &plain_theme(),
        );
        assert!(!replay_out.contains('\x1b'));

        let wt_out = render_worktrees(
            Some((evil, evil)),
            &WorktreeReport {
                total_worktrees: 2,
                checked_worktrees: 2,
                checked_branches: vec![evil.into(), evil.into()],
                skipped_merged: 0,
                skipped_duplicate: 0,
                skipped_internal: 0,
                collisions: vec![WorktreeCollision {
                    kind: WireKind::ApiRoute,
                    name: evil.into(),
                    remover_branch: evil.into(),
                    removed_from: evil.into(),
                    consumer_branch: evil.into(),
                    added_in: evil.into(),
                }],
                elapsed_ms: 3.0,
            },
            &plain_theme(),
        );
        assert!(!wt_out.contains('\x1b'));

        let err_out = render_error(evil, &plain_theme());
        assert!(!err_out.contains('\x1b'));
    }

    #[test]
    fn render_help_preserves_command_padding_when_colored_and_skipped_replay_is_taut() {
        let colored_help = render_help(&color_theme());
        let stripped = sanitize_terminal_text(&colored_help);
        assert!(
            stripped.contains("init        install silent local git"),
            "colored help must list init with padding, got: {stripped}"
        );
        assert!(
            stripped.contains("scan        audit recent commit history"),
            "colored help must pad before styling, got: {stripped}"
        );
        assert!(
            stripped.contains("check       inspect a commit"),
            "colored help must pad before styling, got: {stripped}"
        );

        let skipped_out = render_replay_report(
            "HEAD",
            &ReplayReport {
                verdict: ReplayVerdict::SkippedNoTestChanges,
                mode: ReplayMode::Cached,
                scratch_dir: None,
                plan: ReplayPlan {
                    mode: ReplayMode::Cached,
                    restored_files: Vec::new(),
                    inline_test_files: Vec::new(),
                    command: String::new(),
                },
                exit_code: None,
                elapsed_ms: 1.5,
                highlights: Vec::new(),
                target_results: Vec::new(),
            },
            30,
            &plain_theme(),
        );
        assert!(skipped_out.contains("◈──◈ TAUT"));
    }
}
