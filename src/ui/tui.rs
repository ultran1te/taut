//! Cross-platform flicker-free interactive TUI views via `crossterm` (owned by `@xray`).
//!
//! Architecture & safety invariants:
//! - Every public entrypoint checks `opts.can_interact()` before enabling raw mode; pipes,
//!   CI runners, `--no-input`, `--agent`, and `--json` never hang or emit raw-mode escapes.
//! - RAII [`TerminalGuard`] + global panic hook always restore cursor visibility, alternate
//!   screen, and raw mode on `Esc`, `q`, `Ctrl+C`, errors, or panics.
//! - Zero `std::os::unix` calls; filters `KeyEventKind::Press | KeyEventKind::Repeat` so
//!   Windows consoles never double-fire keypresses.
//! - Every untrusted git/repo string passes through `theme::sanitize_terminal_text` before
//!   rendering to prevent CSI/OSC terminal escape injection.

use std::collections::{BTreeMap, HashSet};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Once;
use std::time::Instant;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal::{self, ClearType, EnterAlternateScreen, LeaveAlternateScreen};
use crossterm::{cursor, execute, queue};

use crate::git::{GitRepo, EMPTY_TREE_REV, WORKTREE_REV};
use crate::types::{
    CheckReceipt, CommitInfo, FileChange, FindingKind, HookTarget, InitAction, InitResult,
    LaneConfig, LaneViolation, ReplayMode, ReplayOptions, ReplayPlan, ReplayReport, ReplayVerdict,
    ScanCommitEntry, Severity, SnappedWire, ViolationReason, WorktreeReport, XrayFinding,
};
use crate::ui::render;
use crate::ui::theme::{format_duration_ms, sanitize_terminal_text, TensionState, Theme};
use crate::ui::UiOptions;
use crate::{build_receipt_lines, integrations, lanes, replay, run_check_receipt, wires, xray};

static RAW_MODE_ACTIVE: AtomicBool = AtomicBool::new(false);
static PANIC_HOOK_INIT: Once = Once::new();

fn install_panic_restore_hook() {
    PANIC_HOOK_INIT.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if RAW_MODE_ACTIVE.swap(false, Ordering::SeqCst) {
                let mut stdout = io::stdout();
                let _ = execute!(stdout, cursor::Show, LeaveAlternateScreen);
                let _ = terminal::disable_raw_mode();
                let _ = stdout.flush();
            }
            prev(info);
        }));
    });
}

/// RAII guard that enables crossterm raw mode + alternate screen and unconditionally restores
/// normal terminal state on drop or panic.
struct TerminalGuard {
    active: bool,
}

impl TerminalGuard {
    fn enter() -> Result<Self, String> {
        install_panic_restore_hook();
        terminal::enable_raw_mode().map_err(|e| format!("failed to enable raw mode: {e}"))?;
        RAW_MODE_ACTIVE.store(true, Ordering::SeqCst);
        let mut stdout = io::stdout();
        if let Err(e) = execute!(stdout, EnterAlternateScreen, cursor::Hide) {
            let _ = terminal::disable_raw_mode();
            RAW_MODE_ACTIVE.store(false, Ordering::SeqCst);
            return Err(format!("failed to enter alternate screen: {e}"));
        }
        Ok(Self { active: true })
    }

    fn restore(&mut self) {
        if self.active {
            self.active = false;
            RAW_MODE_ACTIVE.store(false, Ordering::SeqCst);
            let mut stdout = io::stdout();
            let _ = execute!(stdout, cursor::Show, LeaveAlternateScreen);
            let _ = terminal::disable_raw_mode();
            let _ = stdout.flush();
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

/// Writes a full pre-rendered frame flicker-free by overwriting from `(0, 0)` with per-line
/// `Clear(UntilNewLine)` and trailing `Clear(FromCursorDown)` in a single flushed buffer.
fn draw_frame(frame: &str, max_rows: usize) -> Result<(), String> {
    let mut stdout = io::stdout();
    queue!(stdout, cursor::MoveTo(0, 0)).map_err(|e| format!("terminal move failed: {e}"))?;
    let lines: Vec<&str> = frame.split('\n').take(max_rows.max(1)).collect();
    for (idx, line) in lines.iter().enumerate() {
        queue!(
            stdout,
            crossterm::style::Print(line),
            terminal::Clear(ClearType::UntilNewLine)
        )
        .map_err(|e| format!("terminal write failed: {e}"))?;
        if idx + 1 < lines.len() {
            queue!(stdout, crossterm::style::Print("\r\n"))
                .map_err(|e| format!("terminal newline failed: {e}"))?;
        }
    }
    queue!(stdout, terminal::Clear(ClearType::FromCursorDown))
        .map_err(|e| format!("terminal clear failed: {e}"))?;
    stdout
        .flush()
        .map_err(|e| format!("terminal flush failed: {e}"))
}

fn read_key_press() -> Result<KeyEvent, String> {
    loop {
        match event::read().map_err(|e| format!("terminal input error: {e}"))? {
            Event::Key(key) if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) => {
                return Ok(key);
            }
            Event::Resize(_, _) => {
                // Return a harmless no-op key so the caller re-renders at the new size.
                return Ok(KeyEvent::new(KeyCode::Null, KeyModifiers::NONE));
            }
            _ => {}
        }
    }
}

fn is_ctrl_c(key: &KeyEvent) -> bool {
    matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
        && key.modifiers.contains(KeyModifiers::CONTROL)
}

fn term_size() -> (usize, usize) {
    let (w, h) = terminal::size().unwrap_or((100, 30));
    ((w as usize).max(48), (h as usize).max(16))
}

// ===========================================================================
// Brand-kit rendering primitives (2-space gutter, rounded rails, sanitization)
// ===========================================================================

fn clean_inline(s: &str) -> String {
    sanitize_terminal_text(s)
        .replace(['\r', '\n', '\t'], " ")
        .trim()
        .to_string()
}

/// Sanitizes untrusted text while preserving leading spaces (for JSON/code previews).
fn clean_preserve_indent(s: &str) -> String {
    sanitize_terminal_text(s)
        .replace('\t', "  ")
        .trim_end()
        .to_string()
}

/// Counts visible Unicode characters ignoring ANSI CSI SGR escape sequences (`\x1b[...m`).
fn visible_len(s: &str) -> usize {
    let mut count = 0usize;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for ch in chars.by_ref() {
                if ('@'..='~').contains(&ch) {
                    break;
                }
            }
            continue;
        }
        count += 1;
    }
    count
}

/// Truncates a potentially ANSI-styled line to `max_cols` visible columns, preserving SGR colors
/// and appending a reset (`\x1b[0m`) if clipped while styled so borders never bleed color.
fn clip_ansi_line(s: &str, max_cols: usize) -> String {
    if visible_len(s) <= max_cols {
        return s.to_string();
    }
    if max_cols == 0 {
        return String::new();
    }
    if max_cols == 1 {
        return "…".to_string();
    }
    let budget = max_cols - 1;
    let mut out = String::with_capacity(s.len().min(max_cols * 2 + 16));
    let mut shown = 0usize;
    let mut saw_ansi = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            saw_ansi = true;
            out.push(c);
            if let Some(br) = chars.next() {
                out.push(br);
            }
            for ch in chars.by_ref() {
                out.push(ch);
                if ('@'..='~').contains(&ch) {
                    break;
                }
            }
            continue;
        }
        if shown >= budget {
            break;
        }
        out.push(c);
        shown += 1;
    }
    out.push('…');
    if saw_ansi {
        out.push_str("\x1b[0m");
    }
    out
}

/// Clips every line horizontally to `width` so terminal soft-wrapping never shifts rows.
fn finish_frame(lines: Vec<String>, width: usize, height: usize) -> String {
    let max_cols = width.max(1);
    let max_rows = height.max(1);
    lines
        .into_iter()
        .take(max_rows)
        .map(|l| clip_ansi_line(&l, max_cols))
        .collect::<Vec<_>>()
        .join("\n")
}

fn truncate_plain(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else if max_chars == 1 {
        "…".to_string()
    } else {
        let kept: String = s.chars().take(max_chars - 1).collect();
        format!("{kept}…")
    }
}

fn viewport_window(total: usize, selected: usize, max_rows: usize) -> (usize, usize) {
    if total == 0 || max_rows == 0 {
        return (0, 0);
    }
    let shown = total.min(max_rows);
    let start = if selected + 1 > shown {
        (selected + 1 - shown).min(total - shown)
    } else {
        0
    };
    (start, (start + shown).min(total))
}

fn render_lockup(subtitle: &str, theme: &Theme) -> String {
    let sigil = theme.cyan("◈──◈");
    let brand = theme.bright("taut");
    let ver = theme.muted(&format!("v{}", env!("CARGO_PKG_VERSION")));
    if subtitle.is_empty() {
        format!("  {sigil}  {brand}   {ver}")
    } else {
        let sub = theme.muted(&format!("· {}", clean_inline(subtitle)));
        format!("  {sigil}  {brand}   {ver}   {sub}")
    }
}

/// Caps preview body lines to `max_body`, adding a muted overflow indicator if truncated.
fn cap_preview_lines(lines: &[String], max_body: usize, theme: &Theme) -> Vec<String> {
    if max_body == 0 || lines.is_empty() {
        return Vec::new();
    }
    if lines.len() <= max_body {
        return lines.to_vec();
    }
    if max_body == 1 {
        return vec![lines[0].clone()];
    }
    let keep = max_body - 1;
    let mut out = lines[..keep].to_vec();
    out.push(theme.muted(&format!("+{} more", lines.len() - keep)));
    out
}

/// Renders a rounded diagnostic preview rail (`╭─ title ──╮`, `│  line  │`, `╰────╯`) with
/// a 2-space left gutter, safely clipped to `width` columns.
fn render_preview_rail(
    title: &str,
    body_lines: &[String],
    width: usize,
    theme: &Theme,
) -> Vec<String> {
    let box_width = width.saturating_sub(4).clamp(40, 108);
    let inner_w = box_width.saturating_sub(2);
    let clean_title = clean_inline(title);
    let title_budget = inner_w.saturating_sub(4);
    let shown_title = truncate_plain(&clean_title, title_budget);
    let top_fill = inner_w.saturating_sub(shown_title.chars().count() + 3);

    let mut out = Vec::with_capacity(body_lines.len() + 2);
    out.push(format!(
        "  {}{}{}{}{}",
        theme.muted("╭─ "),
        theme.bright(&shown_title),
        theme.muted(" "),
        theme.muted(&"─".repeat(top_fill)),
        theme.muted("╮")
    ));

    let content_budget = inner_w.saturating_sub(4);
    if body_lines.is_empty() {
        out.push(format!(
            "  {}  {}{}  {}",
            theme.muted("│"),
            theme.muted("none"),
            " ".repeat(content_budget.saturating_sub(4)),
            theme.muted("│")
        ));
    } else {
        for raw_line in body_lines {
            let line = clip_ansi_line(raw_line, content_budget);
            let pad = content_budget.saturating_sub(visible_len(&line));
            out.push(format!(
                "  {}  {}{}  {}",
                theme.muted("│"),
                line,
                " ".repeat(pad),
                theme.muted("│")
            ));
        }
    }

    out.push(format!(
        "  {}{}{}",
        theme.muted("╰"),
        theme.muted(&"─".repeat(inner_w)),
        theme.muted("╯")
    ));
    out
}

fn render_footer(hints: &str, theme: &Theme) -> String {
    format!("  {}", theme.muted(hints))
}

fn render_cursor(selected: bool, theme: &Theme) -> String {
    if selected {
        theme.cyan("▸")
    } else {
        " ".to_string()
    }
}

/// Smart UTF-8-safe middle truncation for long file paths (default ~55 chars) so the actual
/// issue/diff on Line 1 is never obscured and the trailing filename stays legible.
fn shorten_path_middle(raw_path: &str, max_chars: usize) -> String {
    let clean = clean_inline(raw_path).replace('\\', "/");
    if max_chars == 0 {
        return String::new();
    }
    let total_chars = clean.chars().count();
    if total_chars <= max_chars {
        return clean;
    }
    if max_chars <= 3 {
        return truncate_plain(&clean, max_chars);
    }

    let segments: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() >= 3 {
        let first = segments[0];
        let first_len = first.chars().count();
        let last = segments[segments.len() - 1];
        let last_len = last.chars().count();
        // Prefer `<first>/…/<parent>/<file>` when it fits.
        if first_len + 3 + last_len <= max_chars {
            let mut tail_parts: Vec<&str> = vec![last];
            let mut tail_len = last_len;
            for seg in segments[1..segments.len() - 1].iter().rev() {
                let seg_len = seg.chars().count();
                if first_len + 3 + seg_len + 1 + tail_len <= max_chars {
                    tail_parts.push(seg);
                    tail_len += seg_len + 1;
                } else {
                    break;
                }
            }
            tail_parts.reverse();
            return format!("{first}/…/{}", tail_parts.join("/"));
        }
        // Otherwise prefer `…/<parent>/<file>` when the filename fits.
        if 2 + last_len <= max_chars {
            let mut tail_parts: Vec<&str> = vec![last];
            let mut tail_len = last_len;
            for seg in segments[..segments.len() - 1].iter().rev() {
                let seg_len = seg.chars().count();
                if 2 + seg_len + 1 + tail_len <= max_chars {
                    tail_parts.push(seg);
                    tail_len += seg_len + 1;
                } else {
                    break;
                }
            }
            tail_parts.reverse();
            return format!("…/{}", tail_parts.join("/"));
        }
    }

    // Pure char-indexed middle truncation (never panics on multi-byte UTF-8).
    let chars: Vec<char> = clean.chars().collect();
    let keep = max_chars - 1;
    let head_len = keep / 3;
    let tail_len = keep - head_len;
    let head: String = chars[..head_len].iter().collect();
    let tail: String = chars[chars.len() - tail_len..].iter().collect();
    format!("{head}…{tail}")
}

/// Structured Issue-First diagnostic card shared across `ScanTuiState` and `CheckTuiState`:
/// - Line 1 shows `<glyph> <KIND>   <issue>` immediately (never buried behind long paths).
/// - Line 2 shows indented muted `in <shortened_path> :: <symbol>`.
#[derive(Debug, Clone)]
struct IssueCard {
    state: TensionState,
    severity_tag: &'static str,
    kind_label: String,
    issue: String,
    path: String,
    symbol: Option<String>,
    location_prefix: &'static str,
    fix_hint: String,
}

fn build_issue_cards(
    lane_violations: &[LaneViolation],
    snapped_wires: &[SnappedWire],
    xray_findings: &[XrayFinding],
    compact: bool,
) -> Vec<IssueCard> {
    let mut cards = Vec::new();

    for v in lane_violations {
        let (kind_label, issue) = match &v.reason {
            ViolationReason::Forbidden(pat) => (
                "FORBIDDEN ZONE".to_string(),
                format!("matched forbid rule {pat}"),
            ),
            ViolationReason::OutsideAllow => (
                "OUTSIDE LANE".to_string(),
                "outside allowed lane".to_string(),
            ),
        };
        cards.push(IssueCard {
            state: TensionState::Snapped,
            severity_tag: "HIGH",
            kind_label,
            issue,
            path: v.path.clone(),
            symbol: None,
            location_prefix: "in",
            fix_hint: "revert out-of-lane edits or update via `taut lane set`".to_string(),
        });
    }

    for w in snapped_wires {
        let consumers = if w.still_used_in.is_empty() {
            "unknown consumer".to_string()
        } else {
            w.still_used_in
                .iter()
                .map(|p| shorten_path_middle(p, 36))
                .collect::<Vec<_>>()
                .join(", ")
        };
        cards.push(IssueCard {
            state: TensionState::Snapped,
            severity_tag: "HIGH",
            kind_label: format!("SNAPPED WIRE ({})", w.kind.label()),
            issue: format!("`{}` -> {consumers}", w.name),
            path: w.removed_from.clone(),
            symbol: None,
            location_prefix: "removed in",
            fix_hint: format!("taut impact {}", w.removed_from),
        });
    }

    let mut grouped_xray: BTreeMap<(String, String, Severity), Vec<&XrayFinding>> = BTreeMap::new();
    for f in xray_findings {
        if compact
            && matches!(
                f.kind,
                FindingKind::AssertionChanged | FindingKind::AssertionDeleted
            )
        {
            grouped_xray
                .entry((f.file.clone(), f.scope.clone(), f.severity))
                .or_default()
                .push(f);
            continue;
        }
        cards.push(xray_finding_to_card(f));
    }

    for ((file, scope, sev), items) in grouped_xray {
        if items.len() <= 2 {
            for f in items {
                cards.push(xray_finding_to_card(f));
            }
        } else {
            let changed = items
                .iter()
                .filter(|f| f.kind == FindingKind::AssertionChanged)
                .count();
            let deleted = items
                .iter()
                .filter(|f| f.kind == FindingKind::AssertionDeleted)
                .count();
            let state = if deleted > 0 {
                TensionState::Frayed
            } else if sev == Severity::High {
                TensionState::Snapped
            } else {
                TensionState::Slack
            };
            let counts = match (changed, deleted) {
                (c, 0) => format!("{c} changed"),
                (0, d) => format!("{d} deleted"),
                (c, d) => format!("{c} changed, {d} deleted"),
            };
            let sample = clean_inline(&items[0].detail);
            cards.push(IssueCard {
                state,
                severity_tag: sev.label(),
                kind_label: "TEST SHIFTED".to_string(),
                issue: format!("e.g. {sample} ({counts})"),
                path: file,
                symbol: Some(scope),
                location_prefix: "in",
                fix_hint: "taut replay --isolated".to_string(),
            });
        }
    }

    cards.sort_by_key(|c| if c.severity_tag == "HIGH" { 0u8 } else { 1u8 });
    cards
}

fn xray_finding_to_card(f: &XrayFinding) -> IssueCard {
    let state = match f.kind {
        FindingKind::TestRemoved | FindingKind::TestSkipped | FindingKind::AssertionDeleted => {
            TensionState::Frayed
        }
        FindingKind::SecurityHeaderChanged
        | FindingKind::GuardrailWeakened
        | FindingKind::ScarViolated => TensionState::Snapped,
        FindingKind::AssertionChanged => {
            if f.severity == Severity::High {
                TensionState::Snapped
            } else {
                TensionState::Slack
            }
        }
    };
    let (issue, symbol, fix_hint) = match f.kind {
        FindingKind::TestRemoved | FindingKind::TestSkipped => {
            let name = if f.scope.is_empty() {
                f.detail.clone()
            } else {
                f.scope.clone()
            };
            (name, None, "taut replay --isolated".to_string())
        }
        FindingKind::SecurityHeaderChanged => {
            let issue = if f.scope.is_empty() {
                f.detail.clone()
            } else {
                format!("{}: {}", f.scope, f.detail)
            };
            (
                issue,
                None,
                "review policy directive change before merging".to_string(),
            )
        }
        FindingKind::GuardrailWeakened | FindingKind::ScarViolated => (
            f.detail.clone(),
            (!f.scope.is_empty()).then(|| f.scope.clone()),
            "review weakened guardrail or scar before merging".to_string(),
        ),
        FindingKind::AssertionDeleted | FindingKind::AssertionChanged => (
            f.detail.clone(),
            (!f.scope.is_empty()).then(|| f.scope.clone()),
            "taut replay --isolated".to_string(),
        ),
    };
    IssueCard {
        state,
        severity_tag: f.severity.label(),
        kind_label: f.kind.label().to_string(),
        issue,
        path: f.file.clone(),
        symbol,
        location_prefix: "in",
        fix_hint,
    }
}

/// Renders an [`IssueCard`] as its Issue-First two-line pair for TUI preview rails:
/// - Line 1: `<glyph> <KIND>   <issue>`
/// - Line 2: `     in <shortened_path> :: <symbol>` (muted)
fn render_issue_card_lines(card: &IssueCard, width: usize, theme: &Theme) -> (String, String) {
    let box_width = width.saturating_sub(4).clamp(40, 108);
    let content_budget = box_width.saturating_sub(6);
    let path_budget = if card.symbol.is_some() {
        content_budget.saturating_sub(24).clamp(18, 55)
    } else {
        content_budget.saturating_sub(10).clamp(20, 55)
    };

    let line1 = format!(
        "{} {}   {}",
        theme.state_glyph(card.state),
        theme.state_text(card.state, &clean_inline(&card.kind_label)),
        theme.bright(&clean_inline(&card.issue))
    );
    let short_path = shorten_path_middle(&card.path, path_budget);
    let loc = match card.symbol.as_deref().map(clean_inline) {
        Some(ref sym) if !sym.is_empty() => {
            format!("     {} {} :: {}", card.location_prefix, short_path, sym)
        }
        _ => format!("     {} {}", card.location_prefix, short_path),
    };
    (line1, theme.muted(&loc))
}

fn hook_target_label(target: HookTarget) -> &'static str {
    match target {
        HookTarget::Claude => "Claude Code",
        HookTarget::Cursor => "Cursor",
        HookTarget::Git => "Git pre-commit",
    }
}

fn format_init_preview_lines(
    res: &InitResult,
    elapsed_ms: f64,
    theme: &Theme,
) -> (String, Vec<String>) {
    let mode = if res.blocking { "blocking" } else { "advisory" };
    let title = format!("taut init · {mode} · {}", format_duration_ms(elapsed_ms));
    let mut lines = Vec::new();
    let status_note = if res.tracked_files_modified {
        "local hooks configured"
    } else {
        "local hooks ready · 0 tracked files modified"
    };
    lines.push(format!(
        "{}  {}",
        theme.state_badge(TensionState::Taut),
        theme.bright(status_note)
    ));
    for t in &res.targets {
        let lbl = hook_target_label(t.target);
        let action_styled = match t.action {
            InitAction::Installed | InitAction::Updated => theme.emerald(t.action.label()),
            InitAction::AlreadyInstalled => theme.cyan(t.action.label()),
            InitAction::Skipped => theme.muted(t.action.label()),
        };
        let detail = if let Some(p) = &t.path {
            let short = shorten_path_middle(p, 40);
            let d = clean_inline(&t.detail);
            if d.is_empty() {
                short
            } else {
                format!("{d} ({short})")
            }
        } else {
            clean_inline(&t.detail)
        };
        lines.push(format!(
            "{}  {}  {}",
            theme.bright(lbl),
            action_styled,
            theme.muted(&detail)
        ));
    }
    (title, lines)
}

// ===========================================================================
// 1. Dashboard (`taut` bare in TTY)
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DashboardAction {
    Init,
    Scan,
    Check,
    Lane,
    Worktrees,
    Hook,
    Quit,
}

#[derive(Debug, Clone)]
struct DashboardItem {
    action: DashboardAction,
    label: &'static str,
    summary: &'static str,
}

#[derive(Debug, Clone)]
struct DashboardState {
    branch: String,
    lane_summary: String,
    head_state: TensionState,
    head_summary: String,
    elapsed_ms: f64,
    items: Vec<DashboardItem>,
    selected: usize,
    extra_preview_title: Option<String>,
    extra_preview_lines: Vec<String>,
}

impl DashboardState {
    fn new(
        branch: String,
        lane_summary: String,
        head_state: TensionState,
        head_summary: String,
        elapsed_ms: f64,
    ) -> Self {
        Self {
            branch,
            lane_summary,
            head_state,
            head_summary,
            elapsed_ms,
            items: vec![
                DashboardItem {
                    action: DashboardAction::Init,
                    label: "Initialize local hooks (taut init)",
                    summary: "Install silent local git and agent hooks with zero tracked files modified",
                },
                DashboardItem {
                    action: DashboardAction::Scan,
                    label: "Scan recent history",
                    summary: "Browse recent commits with High-Risk filtering and inline Base Replay plans",
                },
                DashboardItem {
                    action: DashboardAction::Check,
                    label: "Check latest diff",
                    summary: "Inspect lane rules, snapped wires, and shifted test expectations on HEAD",
                },
                DashboardItem {
                    action: DashboardAction::Lane,
                    label: "Configure worktree lane",
                    summary: "Set untracked per-worktree allow and forbid paths interactively",
                },
                DashboardItem {
                    action: DashboardAction::Worktrees,
                    label: "Check parallel worktrees",
                    summary: "Detect invisible cross-worktree CSS, HTML, env, and API wire collisions",
                },
                DashboardItem {
                    action: DashboardAction::Hook,
                    label: "Install agent hooks",
                    summary: "Configure zero-noise Claude Code, Cursor, or Git pre-commit hooks",
                },
                DashboardItem {
                    action: DashboardAction::Quit,
                    label: "Quit",
                    summary: "Exit taut dashboard",
                },
            ],
            selected: 0,
            extra_preview_title: None,
            extra_preview_lines: Vec::new(),
        }
    }

    fn move_up(&mut self) {
        if self.selected == 0 {
            self.selected = self.items.len().saturating_sub(1);
        } else {
            self.selected -= 1;
        }
        self.extra_preview_title = None;
        self.extra_preview_lines.clear();
    }

    fn move_down(&mut self) {
        if self.items.is_empty() {
            return;
        }
        self.selected = (self.selected + 1) % self.items.len();
        self.extra_preview_title = None;
        self.extra_preview_lines.clear();
    }

    fn selected_action(&self) -> DashboardAction {
        self.items
            .get(self.selected)
            .map(|i| i.action)
            .unwrap_or(DashboardAction::Quit)
    }

    fn render_frame(&self, width: usize, height: usize, theme: &Theme) -> String {
        let mut lines = Vec::new();
        lines.push(render_lockup("dashboard", theme));
        lines.push(String::new());

        // Live repo status summary line
        let badge = theme.state_badge(self.head_state);
        let branch = clean_inline(&self.branch);
        let lane = clean_inline(&self.lane_summary);
        let timing = theme.muted(&format!("· {}", format_duration_ms(self.elapsed_ms)));
        lines.push(format!(
            "  {}  {}  {}  {}  {}",
            badge,
            theme.bright(&branch),
            theme.muted(&format!("lane: {lane}")),
            theme.body(&clean_inline(&self.head_summary)),
            timing
        ));
        lines.push(String::new());

        // Reserve 4 header + 1 blank + min 3 rail + 1 blank + 1 footer = 10 rows around menu.
        let menu_budget = height.saturating_sub(10).clamp(4, self.items.len().max(4));
        let (win_start, win_end) = viewport_window(self.items.len(), self.selected, menu_budget);
        for (offset, item) in self.items[win_start..win_end].iter().enumerate() {
            let idx = win_start + offset;
            let sel = idx == self.selected;
            let cur = render_cursor(sel, theme);
            let lbl = if sel {
                theme.bright(item.label)
            } else {
                theme.body(item.label)
            };
            lines.push(format!("  {cur} {lbl}"));
        }

        lines.push(String::new());
        // Reserve 2 lines for rail borders + 2 lines for blank separator & footer.
        let max_preview = height.saturating_sub(lines.len() + 4).clamp(1, 8);
        if let Some(title) = &self.extra_preview_title {
            let capped = cap_preview_lines(&self.extra_preview_lines, max_preview, theme);
            lines.extend(render_preview_rail(title, &capped, width, theme));
        } else if let Some(item) = self.items.get(self.selected) {
            let preview = vec![theme.body(item.summary)];
            lines.extend(render_preview_rail(item.label, &preview, width, theme));
        }

        lines.push(String::new());
        lines.push(render_footer("↑↓ move · enter select · esc quit", theme));
        finish_frame(lines, width, height)
    }
}

fn load_dashboard_state(repo_path: &Path) -> DashboardState {
    let t0 = Instant::now();
    let Ok(mut repo) = GitRepo::open(repo_path) else {
        return DashboardState::new(
            "no git repository".to_string(),
            "none".to_string(),
            TensionState::Slack,
            "open taut inside a git repository".to_string(),
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    };

    let branch = repo
        .current_branch()
        .unwrap_or_else(|| "detached HEAD".to_string());
    let lane_summary = match lanes::load_lane(&repo) {
        Ok(Some(l)) => format!("{} allow, {} forbid", l.allow.len(), l.forbid.len()),
        _ => "none".to_string(),
    };

    if !repo.has_commits() {
        return DashboardState::new(
            branch,
            lane_summary,
            TensionState::Slack,
            "Day-0 (no commits yet)".to_string(),
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }

    let (head_state, head_summary) = match repo.resolve_range(None) {
        Ok((base, head, label)) => {
            let active_lane = lanes::load_lane(&repo).ok().flatten();
            match run_check_receipt(
                &mut repo,
                &base,
                &head,
                label,
                active_lane.as_ref(),
                true,
                false,
            ) {
                Ok(receipt) => {
                    let st = render::receipt_tension_state(&receipt);
                    let sum = format!(
                        "{} ({} high, {} info)",
                        clean_inline(&receipt.label),
                        receipt.high_count,
                        receipt.info_count
                    );
                    (st, sum)
                }
                Err(e) => (TensionState::Slack, clean_inline(&e)),
            }
        }
        Err(e) => (TensionState::Slack, clean_inline(&e)),
    };

    DashboardState::new(
        branch,
        lane_summary,
        head_state,
        head_summary,
        t0.elapsed().as_secs_f64() * 1000.0,
    )
}

fn is_replay_worktree_path(path: &str) -> bool {
    let norm_path = path.replace('\\', "/");
    norm_path.ends_with("/taut/replay-wt") || norm_path.ends_with("/replay-wt")
}

fn run_worktrees_preview(repo_path: &Path, theme: &Theme) -> (String, Vec<String>) {
    let t0 = Instant::now();
    let Ok(mut repo) = GitRepo::open(repo_path) else {
        return (
            "worktrees".to_string(),
            vec![theme.amber("not inside a git repository")],
        );
    };
    let Ok(wts) = repo.list_worktrees() else {
        return (
            "worktrees".to_string(),
            vec![theme.amber("unable to list git worktrees")],
        );
    };
    let main_head = wts.first().map(|w| w.head.clone()).unwrap_or_default();
    let mut unique = Vec::new();
    let mut seen_heads = HashSet::new();
    for wt in wts {
        if is_replay_worktree_path(&wt.path) {
            continue;
        }
        if wt.head.is_empty() || !seen_heads.insert(wt.head.clone()) {
            continue;
        }
        if wt.head != main_head && !main_head.is_empty() {
            if let Ok(mb) = repo.merge_base(&main_head, &wt.head) {
                if mb == wt.head {
                    continue;
                }
            }
        }
        unique.push(wt);
    }
    let pairs: Vec<(String, String)> = unique
        .iter()
        .map(|w| {
            (
                w.branch.clone().unwrap_or_else(|| w.path.clone()),
                w.head.clone(),
            )
        })
        .collect();
    let cols = if main_head.is_empty() || pairs.len() < 2 {
        Vec::new()
    } else {
        wires::check_many_worktrees_collisions(&mut repo, &main_head, &pairs).unwrap_or_default()
    };
    let checked_branches: Vec<String> = unique
        .iter()
        .map(|w| w.branch.clone().unwrap_or_else(|| w.path.clone()))
        .collect();
    let report = WorktreeReport {
        total_worktrees: unique.len(),
        checked_worktrees: unique.len(),
        checked_branches,
        skipped_merged: 0,
        skipped_duplicate: 0,
        skipped_internal: 0,
        collisions: cols,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    };

    let timing = format_duration_ms(report.elapsed_ms);
    let title = format!("worktrees · {} active · {timing}", report.checked_worktrees);
    if report.collisions.is_empty() {
        let lines = vec![format!(
            "{}  0 cross-worktree wire collisions",
            theme.state_badge(TensionState::Taut)
        )];
        (title, lines)
    } else {
        let mut lines = vec![format!(
            "{}  {} cross-worktree collision(s)",
            theme.state_badge(TensionState::Snapped),
            report.collisions.len()
        )];
        for col in report.collisions.iter().take(6) {
            lines.push(theme.body(&format!(
                "{}: `{}` removed by {} ({}) · used by {} ({})",
                col.kind.label(),
                clean_inline(&col.name),
                clean_inline(&col.remover_branch),
                clean_inline(&col.removed_from),
                clean_inline(&col.consumer_branch),
                clean_inline(&col.added_in),
            )));
        }
        (title, lines)
    }
}

/// Launches the interactive home dashboard when bare `taut` runs in a TTY.
pub fn run_dashboard(repo_path: &Path, opts: UiOptions) -> Result<i32, String> {
    let theme = opts.theme();
    if !opts.can_interact() {
        print!("{}", render::render_help(&theme));
        return Ok(0);
    }

    let mut state = load_dashboard_state(repo_path);
    let mut guard = TerminalGuard::enter()?;

    loop {
        let (w, h) = term_size();
        draw_frame(&state.render_frame(w, h, &theme), h)?;
        let key = read_key_press()?;
        if is_ctrl_c(&key) {
            return Ok(0);
        }
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => return Ok(0),
            KeyCode::Up | KeyCode::Char('k') => state.move_up(),
            KeyCode::Down | KeyCode::Char('j') => state.move_down(),
            KeyCode::Enter => match state.selected_action() {
                DashboardAction::Quit => return Ok(0),
                DashboardAction::Init => {
                    let t0 = Instant::now();
                    match integrations::run_init(repo_path, false) {
                        Ok(res) => {
                            let (title, lines) = format_init_preview_lines(
                                &res,
                                t0.elapsed().as_secs_f64() * 1000.0,
                                &theme,
                            );
                            state.extra_preview_title = Some(title);
                            state.extra_preview_lines = lines;
                        }
                        Err(e) => {
                            state.extra_preview_title = Some("taut init".to_string());
                            state.extra_preview_lines = vec![theme.vermilion(&clean_inline(&e))];
                        }
                    }
                }
                DashboardAction::Worktrees => {
                    let (title, lines) = run_worktrees_preview(repo_path, &theme);
                    state.extra_preview_title = Some(title);
                    state.extra_preview_lines = lines;
                }
                DashboardAction::Scan => {
                    guard.restore();
                    let _ = run_scan_tui(repo_path, "HEAD", 50, false, opts);
                    state = load_dashboard_state(repo_path);
                    guard = TerminalGuard::enter()?;
                }
                DashboardAction::Check => {
                    guard.restore();
                    let _ = run_check_tui(repo_path, None, &[], &[], false, false, false, opts);
                    state = load_dashboard_state(repo_path);
                    guard = TerminalGuard::enter()?;
                }
                DashboardAction::Lane => {
                    guard.restore();
                    let _ = run_lane_tui(repo_path, opts);
                    state = load_dashboard_state(repo_path);
                    guard = TerminalGuard::enter()?;
                }
                DashboardAction::Hook => {
                    guard.restore();
                    let _ = run_hook_tui(repo_path, opts);
                    state = load_dashboard_state(repo_path);
                    guard = TerminalGuard::enter()?;
                }
            },
            _ => {}
        }
    }
}

// ===========================================================================
// 2. Interactive Scan Explorer (`taut scan -i`)
// ===========================================================================

#[derive(Debug, Clone)]
struct ScanRow {
    commit: CommitInfo,
    parent: String,
    state: TensionState,
    high_count: usize,
    info_count: usize,
    compact_cards: Vec<IssueCard>,
    full_cards: Vec<IssueCard>,
    changes: Vec<FileChange>,
}

#[derive(Debug, Clone)]
struct ScanTuiState {
    rows: Vec<ScanRow>,
    high_only: bool,
    selected: usize,
    expanded: bool,
    replay_preview: Option<(String, Vec<String>)>,
    elapsed_ms: f64,
}

impl ScanTuiState {
    fn new(rows: Vec<ScanRow>, strict: bool, elapsed_ms: f64) -> Self {
        let has_high = rows.iter().any(|r| r.high_count > 0);
        let high_only = !strict && has_high;
        Self {
            rows,
            high_only,
            selected: 0,
            expanded: false,
            replay_preview: None,
            elapsed_ms,
        }
    }

    fn visible_indices(&self) -> Vec<usize> {
        self.rows
            .iter()
            .enumerate()
            .filter(|(_, r)| !self.high_only || r.high_count > 0)
            .map(|(i, _)| i)
            .collect()
    }

    fn clamp_selected(&mut self) {
        let len = self.visible_indices().len();
        if len == 0 {
            self.selected = 0;
        } else if self.selected >= len {
            self.selected = len - 1;
        }
    }

    fn move_up(&mut self) {
        let len = self.visible_indices().len();
        if len == 0 {
            return;
        }
        self.selected = if self.selected == 0 {
            len - 1
        } else {
            self.selected - 1
        };
        self.replay_preview = None;
    }

    fn move_down(&mut self) {
        let len = self.visible_indices().len();
        if len == 0 {
            return;
        }
        self.selected = (self.selected + 1) % len;
        self.replay_preview = None;
    }

    fn toggle_filter(&mut self) {
        self.high_only = !self.high_only;
        self.selected = 0;
        self.expanded = false;
        self.replay_preview = None;
    }

    fn toggle_expand(&mut self) {
        self.expanded = !self.expanded;
        self.replay_preview = None;
    }

    fn current_row(&self) -> Option<&ScanRow> {
        let indices = self.visible_indices();
        indices
            .get(self.selected)
            .and_then(|&idx| self.rows.get(idx))
    }

    fn render_frame(&self, width: usize, height: usize, theme: &Theme) -> String {
        let mut lines = Vec::new();
        let mode_label = if self.high_only {
            "scan · high-risk"
        } else {
            "scan · all commits"
        };
        lines.push(render_lockup(mode_label, theme));

        let total = self.rows.len();
        let high_commits = self.rows.iter().filter(|r| r.high_count > 0).count();
        let info_commits = self
            .rows
            .iter()
            .filter(|r| r.high_count == 0 && r.info_count > 0)
            .count();
        let clean_commits = total.saturating_sub(high_commits + info_commits);
        lines.push(format!(
            "  {}  {}  {}  {}",
            theme.emerald(&format!("{clean_commits} taut")),
            theme.amber(&format!("{info_commits} slack")),
            theme.vermilion(&format!("{high_commits} high-risk")),
            theme.muted(&format!("· {}", format_duration_ms(self.elapsed_ms)))
        ));
        lines.push(String::new());

        let visible = self.visible_indices();
        let list_budget = height.saturating_sub(13).clamp(3, 12);
        let (win_start, win_end) = viewport_window(visible.len(), self.selected, list_budget);

        if visible.is_empty() {
            lines.push(format!(
                "  {}  no commits match current filter (press h for all commits)",
                theme.state_badge(TensionState::Taut)
            ));
        } else {
            let subj_budget = width.saturating_sub(36).clamp(16, 68);
            for (pos, &row_idx) in visible[win_start..win_end].iter().enumerate() {
                let row = &self.rows[row_idx];
                let is_sel = win_start + pos == self.selected;
                let cur = render_cursor(is_sel, theme);
                let glyph = theme.state_glyph(row.state);
                let hash = theme.muted(&clean_inline(&row.commit.short_hash));
                let date = theme.muted(&clean_inline(&row.commit.date));
                let subj = truncate_plain(&clean_inline(&row.commit.subject), subj_budget);
                let subj_styled = if is_sel {
                    theme.bright(&subj)
                } else {
                    theme.body(&subj)
                };
                let badge = if row.high_count > 0 {
                    theme.vermilion(&format!("{}h", row.high_count))
                } else if row.info_count > 0 {
                    theme.amber(&format!("{}i", row.info_count))
                } else {
                    theme.muted("0")
                };
                lines.push(format!(
                    "  {cur} {glyph} {hash}  {date}  {subj_styled}  {badge}"
                ));
            }
            if visible.len() > list_budget {
                lines.push(format!(
                    "  {}",
                    theme.muted(&format!(
                        "showing {}–{} of {}",
                        win_start + 1,
                        win_end,
                        visible.len()
                    ))
                ));
            }
        }

        lines.push(String::new());
        // Reserve 2 lines for rail borders + 2 lines for blank separator & footer.
        let max_preview = height.saturating_sub(lines.len() + 4).clamp(1, 12);
        if let Some((ref title, ref plines)) = self.replay_preview {
            let capped = cap_preview_lines(plines, max_preview, theme);
            lines.extend(render_preview_rail(title, &capped, width, theme));
        } else if let Some(row) = self.current_row() {
            let preview_title = format!(
                "{} {} · {}",
                clean_inline(&row.commit.short_hash),
                row.state.label(),
                if self.expanded { "full" } else { "preview" }
            );
            let source_cards = if self.expanded {
                &row.full_cards
            } else {
                &row.compact_cards
            };
            let mut body: Vec<String> = Vec::new();
            if source_cards.is_empty() {
                body.push(format!(
                    "{}  0 lane violations, 0 snapped wires, 0 shifted expectations",
                    theme.state_badge(TensionState::Taut)
                ));
            } else if max_preview == 1 {
                let (line1, _) = render_issue_card_lines(&source_cards[0], width, theme);
                body.push(line1);
            } else {
                let total_pairs_needed = source_cards.len() * 2;
                let max_pairs = if total_pairs_needed > max_preview {
                    // Leave 1 row for the `+N more` hint while keeping each card intact (2 lines).
                    max_preview.saturating_sub(1) / 2
                } else {
                    source_cards.len()
                };
                let shown_cards = max_pairs.max(1).min(source_cards.len());
                for card in source_cards.iter().take(shown_cards) {
                    let (line1, line2) = render_issue_card_lines(card, width, theme);
                    body.push(line1);
                    if body.len() < max_preview {
                        body.push(line2);
                    }
                }
                if source_cards.len() > shown_cards && body.len() < max_preview {
                    body.push(theme.muted(&format!(
                        "+{} more item(s) · press enter to toggle full",
                        source_cards.len() - shown_cards
                    )));
                }
            }
            lines.extend(render_preview_rail(&preview_title, &body, width, theme));
        }

        lines.push(String::new());
        lines.push(render_footer(
            "↑↓ move · h high/all · enter expand · r replay plan · esc quit",
            theme,
        ));
        finish_frame(lines, width, height)
    }
}

fn format_replay_plan_lines(plan: &ReplayPlan, theme: &Theme) -> Vec<String> {
    let mut out = Vec::new();
    out.push(format!(
        "{}  {}",
        theme.muted("mode:"),
        theme.bright(plan.mode.label())
    ));
    if plan.restored_files.is_empty() {
        out.push(theme.amber("no dedicated base test/fixture files to restore"));
    } else {
        out.push(format!(
            "{}  {} file(s)",
            theme.muted("restore:"),
            theme.bright(&plan.restored_files.len().to_string())
        ));
        for rf in plan.restored_files.iter().take(4) {
            out.push(theme.body(&format!("  {}", clean_inline(&rf.old_path))));
        }
        if plan.restored_files.len() > 4 {
            out.push(theme.muted(&format!(
                "  +{} more file(s)",
                plan.restored_files.len() - 4
            )));
        }
    }
    if !plan.inline_test_files.is_empty() {
        out.push(format!(
            "{}  {}",
            theme.muted("inline:"),
            theme.body(&clean_inline(&plan.inline_test_files.join(", ")))
        ));
    }
    if !plan.command.is_empty() {
        out.push(format!(
            "{}  {}",
            theme.muted("cmd:"),
            theme.cyan(&clean_inline(&plan.command))
        ));
    }
    out
}

fn load_scan_rows(repo: &mut GitRepo, rev: &str, last: usize) -> Result<Vec<ScanRow>, String> {
    let commits = if repo.has_commits() {
        repo.recent_first_parent_commits(rev, last)?
    } else {
        Vec::new()
    };

    let mut rows = Vec::with_capacity(commits.len());
    for c in commits {
        let parent = c
            .parent
            .clone()
            .unwrap_or_else(|| EMPTY_TREE_REV.to_string());
        let changes = repo.diff_name_status(&parent, &c.hash)?;
        let xray_res = xray::analyze_diff(repo, &parent, &c.hash, &changes);
        let snapped = wires::analyze_wires(repo, &parent, &c.hash, &changes);
        let (high_count, info_count) = crate::count_severities(&[], &snapped, &xray_res.findings);
        let compact_lines = build_receipt_lines(&[], &snapped, &xray_res.findings, true);
        let compact_cards = build_issue_cards(&[], &snapped, &xray_res.findings, true);
        let full_cards = build_issue_cards(&[], &snapped, &xray_res.findings, false);
        let entry = ScanCommitEntry {
            commit: c.clone(),
            high_count,
            info_count,
            receipt_lines: compact_lines,
            snapped_wires: snapped,
            xray_findings: xray_res.findings,
        };
        let state = render::scan_entry_tension_state(&entry);
        rows.push(ScanRow {
            commit: c,
            parent,
            state,
            high_count,
            info_count,
            compact_cards,
            full_cards,
            changes,
        });
    }
    Ok(rows)
}

fn build_scan_replay_preview(
    repo: &mut GitRepo,
    row: &ScanRow,
    theme: &Theme,
) -> (String, Vec<String>) {
    let title = format!("replay plan · {}", clean_inline(&row.commit.short_hash));
    if row.parent == EMPTY_TREE_REV {
        return (
            title,
            vec![theme
                .amber("base replay requires a commit with a parent (root commit has no base)")],
        );
    }
    let plan_opts = ReplayOptions {
        mode: ReplayMode::Isolated,
        ..ReplayOptions::default()
    };
    let unfiltered = repo
        .diff_name_status_unfiltered(&row.parent, &row.commit.hash)
        .unwrap_or_else(|_| row.changes.clone());
    let plan = replay::build_plan(repo, &row.parent, &unfiltered, &plan_opts);
    let lines = format_replay_plan_lines(&plan, theme);
    (title, lines)
}

/// Launches the interactive commit history explorer (`taut scan -i`).
pub fn run_scan_tui(
    repo_path: &Path,
    rev: &str,
    last: usize,
    strict: bool,
    opts: UiOptions,
) -> Result<i32, String> {
    if !opts.can_interact() {
        return Err("interactive scan requires a TTY (omit -i for non-interactive output)".into());
    }

    let t0 = Instant::now();
    let mut repo = GitRepo::open(repo_path)?;
    let rows = load_scan_rows(&mut repo, rev, last)?;

    let mut state = ScanTuiState::new(rows, strict, t0.elapsed().as_secs_f64() * 1000.0);
    let theme = opts.theme();
    let _guard = TerminalGuard::enter()?;

    loop {
        state.clamp_selected();
        let (w, h) = term_size();
        draw_frame(&state.render_frame(w, h, &theme), h)?;
        let key = read_key_press()?;
        if is_ctrl_c(&key) {
            return Ok(0);
        }
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => return Ok(0),
            KeyCode::Up | KeyCode::Char('k') => state.move_up(),
            KeyCode::Down | KeyCode::Char('j') => state.move_down(),
            KeyCode::Char('h') => state.toggle_filter(),
            KeyCode::Enter => state.toggle_expand(),
            KeyCode::Char('r') => {
                if let Some(row) = state.current_row().cloned() {
                    state.replay_preview = Some(build_scan_replay_preview(&mut repo, &row, &theme));
                }
            }
            _ => {}
        }
    }
}

// ===========================================================================
// 3. Interactive Diff Finding Inspector (`taut check -i`)
// ===========================================================================

#[derive(Debug, Clone)]
struct CheckTuiState {
    label: String,
    receipt_state: TensionState,
    high_count: usize,
    info_count: usize,
    files_changed: usize,
    elapsed_ms: f64,
    compact_rows: Vec<IssueCard>,
    full_rows: Vec<IssueCard>,
    compact: bool,
    selected: usize,
    action_preview: Option<(String, Vec<String>)>,
}

impl CheckTuiState {
    fn from_receipt(receipt: &CheckReceipt) -> Self {
        let full_rows = build_issue_cards(
            &receipt.lane_violations,
            &receipt.snapped_wires,
            &receipt.xray_findings,
            false,
        );
        let compact_rows = build_issue_cards(
            &receipt.lane_violations,
            &receipt.snapped_wires,
            &receipt.xray_findings,
            true,
        );
        Self {
            label: receipt.label.clone(),
            receipt_state: render::receipt_tension_state(receipt),
            high_count: receipt.high_count,
            info_count: receipt.info_count,
            files_changed: receipt.files_changed,
            elapsed_ms: receipt.elapsed_ms,
            compact_rows,
            full_rows,
            compact: true,
            selected: 0,
            action_preview: None,
        }
    }

    fn active_rows(&self) -> &[IssueCard] {
        if self.compact {
            &self.compact_rows
        } else {
            &self.full_rows
        }
    }

    fn clamp_selected(&mut self) {
        let len = self.active_rows().len();
        if len == 0 {
            self.selected = 0;
        } else if self.selected >= len {
            self.selected = len - 1;
        }
    }

    fn move_up(&mut self) {
        let len = self.active_rows().len();
        if len == 0 {
            return;
        }
        self.selected = if self.selected == 0 {
            len - 1
        } else {
            self.selected - 1
        };
        self.action_preview = None;
    }

    fn move_down(&mut self) {
        let len = self.active_rows().len();
        if len == 0 {
            return;
        }
        self.selected = (self.selected + 1) % len;
        self.action_preview = None;
    }

    fn toggle_compact(&mut self) {
        self.compact = !self.compact;
        self.clamp_selected();
        self.action_preview = None;
    }

    fn current_row(&self) -> Option<&IssueCard> {
        self.active_rows().get(self.selected)
    }

    fn render_frame(&self, width: usize, height: usize, theme: &Theme) -> String {
        let mut lines = Vec::new();
        let mode = if self.compact {
            "check · compact"
        } else {
            "check · full"
        };
        lines.push(render_lockup(mode, theme));
        lines.push(format!(
            "  {}  {}  {}  {}",
            theme.state_badge(self.receipt_state),
            theme.bright(&clean_inline(&self.label)),
            theme.muted(&format!(
                "{} file(s) · {} high · {} info",
                self.files_changed, self.high_count, self.info_count
            )),
            theme.muted(&format!("· {}", format_duration_ms(self.elapsed_ms)))
        ));
        lines.push(String::new());

        let rows = self.active_rows();
        let list_budget = height.saturating_sub(13).clamp(3, 12);
        let (win_start, win_end) = viewport_window(rows.len(), self.selected, list_budget);

        if rows.is_empty() {
            lines.push(format!(
                "  {}  0 lane violations, 0 snapped wires, 0 shifted expectations",
                theme.state_badge(self.receipt_state)
            ));
        } else {
            let sum_budget = width.saturating_sub(24).clamp(20, 76);
            for (pos, row) in rows[win_start..win_end].iter().enumerate() {
                let is_sel = win_start + pos == self.selected;
                let cur = render_cursor(is_sel, theme);
                let glyph = theme.state_glyph(row.state);
                let sev = if row.severity_tag == "HIGH" {
                    theme.state_text(row.state, "[HIGH]")
                } else {
                    theme.amber("[INFO]")
                };
                // Issue-first list row: show kind + issue immediately, never buried behind path.
                let issue_first = format!(
                    "{} · {}",
                    clean_inline(&row.kind_label),
                    clean_inline(&row.issue)
                );
                let summary = truncate_plain(&issue_first, sum_budget);
                let summary_styled = if is_sel {
                    theme.bright(&summary)
                } else {
                    theme.body(&summary)
                };
                lines.push(format!("  {cur} {glyph} {sev} {summary_styled}"));
            }
            if rows.len() > list_budget {
                lines.push(format!(
                    "  {}",
                    theme.muted(&format!(
                        "showing {}–{} of {}",
                        win_start + 1,
                        win_end,
                        rows.len()
                    ))
                ));
            }
        }

        lines.push(String::new());
        // Reserve 2 lines for rail borders + 2 lines for blank separator & footer.
        let max_preview = height.saturating_sub(lines.len() + 4).clamp(1, 10);
        if let Some((ref title, ref plines)) = self.action_preview {
            let capped = cap_preview_lines(plines, max_preview, theme);
            lines.extend(render_preview_rail(title, &capped, width, theme));
        } else if let Some(row) = self.current_row() {
            let title = format!("finding · {} of {}", self.selected + 1, rows.len());
            let (line1, line2) = render_issue_card_lines(row, width, theme);
            let fix_line = format!(
                "     {}  {}",
                theme.muted("fix:"),
                theme.cyan(&clean_inline(&row.fix_hint))
            );
            let detail_lines = vec![line1, line2, fix_line];
            let capped = if max_preview == 1 {
                vec![detail_lines[0].clone()]
            } else if max_preview == 2 {
                vec![detail_lines[0].clone(), detail_lines[1].clone()]
            } else {
                cap_preview_lines(&detail_lines, max_preview, theme)
            };
            lines.extend(render_preview_rail(&title, &capped, width, theme));
        }

        lines.push(String::new());
        lines.push(render_footer(
            "↑↓ move · r base replay · i wire impact · c compact/full · esc quit",
            theme,
        ));
        finish_frame(lines, width, height)
    }
}

fn format_replay_report_lines(report: &ReplayReport, theme: &Theme) -> Vec<String> {
    let (state, label) = match report.verdict {
        ReplayVerdict::RefactorSafe => (TensionState::Taut, "REFACTOR SAFE"),
        ReplayVerdict::SkippedNoTestChanges => (TensionState::Taut, "SKIPPED (no test edits)"),
        ReplayVerdict::InterfaceChanged => (TensionState::Slack, "INTERFACE CHANGED"),
        ReplayVerdict::BehaviorBroken => (TensionState::Snapped, "BEHAVIOR BROKEN"),
        ReplayVerdict::TimedOut => (TensionState::Snapped, "TIMED OUT"),
    };
    let mut lines = vec![format!(
        "{}  {}  {}",
        theme.state_badge(state),
        theme.bright(label),
        theme.muted(&format!("· {}", format_duration_ms(report.elapsed_ms)))
    )];
    if !report.plan.command.is_empty() {
        lines.push(format!(
            "{}  {}",
            theme.muted("cmd:"),
            theme.body(&clean_inline(&report.plan.command))
        ));
    }
    for h in report.highlights.iter().take(5) {
        lines.push(theme.body(&clean_inline(h)));
    }
    lines
}

/// Launches the interactive diff finding inspector (`taut check -i`).
#[allow(clippy::too_many_arguments)]
pub fn run_check_tui(
    repo_path: &Path,
    target: Option<&str>,
    allow: &[String],
    forbid: &[String],
    no_lane: bool,
    working: bool,
    strict: bool,
    opts: UiOptions,
) -> Result<i32, String> {
    if !opts.can_interact() {
        return Err("interactive check requires a TTY (omit -i for non-interactive output)".into());
    }

    let mut repo = GitRepo::open(repo_path)?;
    let (base, head, label) = if working {
        if repo.has_commits() {
            let head_sha = repo.resolve_commit("HEAD")?;
            (
                head_sha,
                WORKTREE_REV.to_string(),
                "HEAD..WORKTREE".to_string(),
            )
        } else {
            (
                EMPTY_TREE_REV.to_string(),
                WORKTREE_REV.to_string(),
                "EMPTY..WORKTREE".to_string(),
            )
        }
    } else if target.is_none() && !repo.has_commits() {
        (
            EMPTY_TREE_REV.to_string(),
            WORKTREE_REV.to_string(),
            "EMPTY..WORKTREE (Day-0)".to_string(),
        )
    } else {
        repo.resolve_range(target)?
    };

    let cli_lane = LaneConfig {
        allow: allow.to_vec(),
        forbid: forbid.to_vec(),
        note: None,
    };
    let active_lane = if !cli_lane.is_empty() {
        Some(cli_lane)
    } else if !no_lane {
        lanes::load_lane(&repo)?
    } else {
        None
    };

    let receipt = run_check_receipt(
        &mut repo,
        &base,
        &head,
        label,
        active_lane.as_ref(),
        false,
        strict,
    )?;
    let unfiltered_changes = repo.diff_name_status_unfiltered(&base, &head)?;

    let mut state = CheckTuiState::from_receipt(&receipt);
    let theme = opts.theme();
    let _guard = TerminalGuard::enter()?;

    loop {
        state.clamp_selected();
        let (w, h) = term_size();
        draw_frame(&state.render_frame(w, h, &theme), h)?;
        let key = read_key_press()?;
        if is_ctrl_c(&key) {
            return Ok(0);
        }
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => return Ok(0),
            KeyCode::Up | KeyCode::Char('k') => state.move_up(),
            KeyCode::Down | KeyCode::Char('j') => state.move_down(),
            KeyCode::Char('c') => state.toggle_compact(),
            KeyCode::Char('i') => {
                let target_paths: Vec<String> = state
                    .current_row()
                    .map(|r| vec![r.path.clone()])
                    .unwrap_or_else(|| {
                        unfiltered_changes
                            .iter()
                            .take(5)
                            .map(|c| c.new_path.clone())
                            .collect()
                    });
                let impacts = wires::analyze_impact(&mut repo, &head, &target_paths);
                let title = format!(
                    "wire impact · {}",
                    shorten_path_middle(
                        target_paths.first().map(|s| s.as_str()).unwrap_or("diff"),
                        40
                    )
                );
                let lines = if impacts.is_empty() {
                    vec![theme.muted("0 cross-boundary wires found for this file")]
                } else {
                    let mut out = Vec::new();
                    for imp in impacts.iter().take(6) {
                        out.push(theme.body(&format!(
                            "{} `{}` ({}) -> {}",
                            imp.kind.label(),
                            clean_inline(&imp.name),
                            imp.role.label(),
                            clean_inline(&imp.counterpart_files.join(", "))
                        )));
                    }
                    if impacts.len() > 6 {
                        out.push(theme.muted(&format!("+{} more wire(s)", impacts.len() - 6)));
                    }
                    out
                };
                state.action_preview = Some((title, lines));
            }
            KeyCode::Char('r') => {
                if head == WORKTREE_REV || base == EMPTY_TREE_REV {
                    state.action_preview = Some((
                        "base replay".to_string(),
                        vec![theme.amber("base replay requires a committed base..head range")],
                    ));
                    continue;
                }
                state.action_preview = Some((
                    "base replay".to_string(),
                    vec![theme.muted("running isolated base replay...")],
                ));
                let (w2, h2) = term_size();
                draw_frame(&state.render_frame(w2, h2, &theme), h2)?;

                let r_opts = ReplayOptions {
                    mode: ReplayMode::Isolated,
                    ..ReplayOptions::default()
                };
                match replay::run_replay(&mut repo, &base, &head, &unfiltered_changes, &r_opts) {
                    Ok(report) => {
                        let lines = format_replay_report_lines(&report, &theme);
                        state.action_preview = Some(("base replay · isolated".to_string(), lines));
                    }
                    Err(e) => {
                        state.action_preview = Some((
                            "base replay".to_string(),
                            vec![theme.vermilion(&clean_inline(&e))],
                        ));
                    }
                }
            }
            _ => {}
        }
    }
}

// ===========================================================================
// 4. Interactive Worktree Lane Configurator (`taut lane set` / `taut lane -i`)
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LaneMark {
    Unset,
    Allow,
    Forbid,
}

impl LaneMark {
    fn next(self) -> Self {
        match self {
            LaneMark::Unset => LaneMark::Allow,
            LaneMark::Allow => LaneMark::Forbid,
            LaneMark::Forbid => LaneMark::Unset,
        }
    }
}

#[derive(Debug, Clone)]
struct LaneEntry {
    label: String,
    pattern: String,
    file_count: usize,
    mark: LaneMark,
}

#[derive(Debug, Clone)]
struct LaneTuiState {
    entries: Vec<LaneEntry>,
    all_files: Vec<String>,
    existing_note: Option<String>,
    selected: usize,
}

impl LaneTuiState {
    fn from_files(all_files: &[String], existing: Option<&LaneConfig>) -> Self {
        let mut normalized_files: Vec<String> = Vec::new();
        let mut counts: BTreeMap<(String, String), usize> = BTreeMap::new();
        for f in all_files {
            let norm = f.replace('\\', "/");
            if norm.is_empty() || norm.starts_with(".git/") {
                continue;
            }
            let key = if let Some((top, _)) = norm.split_once('/') {
                (format!("{top}/"), format!("{top}/**"))
            } else {
                (norm.clone(), norm.clone())
            };
            *counts.entry(key).or_insert(0) += 1;
            normalized_files.push(norm);
        }

        let mut covered_patterns: HashSet<String> = HashSet::new();
        let mut entries: Vec<LaneEntry> = counts
            .into_iter()
            .map(|((label, pattern), file_count)| {
                let mark = if let Some(lane) = existing {
                    if lane.forbid.iter().any(|p| p == &pattern || p == &label) {
                        LaneMark::Forbid
                    } else if lane.allow.iter().any(|p| p == &pattern || p == &label) {
                        LaneMark::Allow
                    } else {
                        LaneMark::Unset
                    }
                } else {
                    LaneMark::Unset
                };
                covered_patterns.insert(pattern.clone());
                covered_patterns.insert(label.clone());
                LaneEntry {
                    label,
                    pattern,
                    file_count,
                    mark,
                }
            })
            .collect();

        // Preserve any custom/nested allow or forbid patterns from an existing saved lane so
        // opening the interactive configurator never silently drops fine-grained globs.
        if let Some(lane) = existing {
            let mut extra_patterns: BTreeMap<String, LaneMark> = BTreeMap::new();
            for pat in &lane.allow {
                if !covered_patterns.contains(pat) {
                    extra_patterns.entry(pat.clone()).or_insert(LaneMark::Allow);
                }
            }
            for pat in &lane.forbid {
                if !covered_patterns.contains(pat) {
                    // Forbid beats allow if the same pattern appeared in both.
                    extra_patterns.insert(pat.clone(), LaneMark::Forbid);
                }
            }
            for (pat, mark) in extra_patterns {
                let matched = normalized_files
                    .iter()
                    .filter(|f| lanes::matches_glob(f, &pat))
                    .count();
                entries.push(LaneEntry {
                    label: pat.clone(),
                    pattern: pat,
                    file_count: matched,
                    mark,
                });
            }
        }

        Self {
            entries,
            all_files: normalized_files,
            existing_note: existing.and_then(|l| l.note.clone()),
            selected: 0,
        }
    }

    fn move_up(&mut self) {
        if self.entries.is_empty() {
            return;
        }
        self.selected = if self.selected == 0 {
            self.entries.len() - 1
        } else {
            self.selected - 1
        };
    }

    fn move_down(&mut self) {
        if self.entries.is_empty() {
            return;
        }
        self.selected = (self.selected + 1) % self.entries.len();
    }

    fn cycle_selected(&mut self) {
        if let Some(entry) = self.entries.get_mut(self.selected) {
            entry.mark = entry.mark.next();
        }
    }

    fn toggle_all(&mut self) {
        let all_allowed =
            !self.entries.is_empty() && self.entries.iter().all(|e| e.mark == LaneMark::Allow);
        let next = if all_allowed {
            LaneMark::Unset
        } else {
            LaneMark::Allow
        };
        for entry in &mut self.entries {
            entry.mark = next;
        }
    }

    fn to_lane_config(&self) -> LaneConfig {
        let mut allow = Vec::new();
        let mut forbid = Vec::new();
        for e in &self.entries {
            match e.mark {
                LaneMark::Allow => allow.push(e.pattern.clone()),
                LaneMark::Forbid => forbid.push(e.pattern.clone()),
                LaneMark::Unset => {}
            }
        }
        let note = if allow.is_empty() && forbid.is_empty() {
            None
        } else {
            self.existing_note.clone()
        };
        LaneConfig {
            allow,
            forbid,
            note,
        }
    }

    /// Counts files explicitly matched by `allow` vs `forbid`, respecting `forbid` precedence
    /// and avoiding double-counting when custom nested globs overlap top-level directories.
    fn live_counts(&self) -> (usize, usize) {
        let cfg = self.to_lane_config();
        let mut allowed_files = 0usize;
        let mut forbidden_files = 0usize;
        for f in &self.all_files {
            if cfg.forbid.iter().any(|p| lanes::matches_glob(f, p)) {
                forbidden_files += 1;
            } else if cfg.allow.iter().any(|p| lanes::matches_glob(f, p)) {
                allowed_files += 1;
            }
        }
        (allowed_files, forbidden_files)
    }

    fn render_frame(&self, width: usize, height: usize, theme: &Theme) -> String {
        let mut lines = Vec::new();
        lines.push(render_lockup("lane configurator", theme));
        lines.push(format!(
            "  {}",
            theme.muted("cycle each path: [ ] unset -> [◈] allow -> [✕] forbid")
        ));
        lines.push(String::new());

        // Header (3) + optional showing (1) + blank (1) + rail (5) + blank (1) + footer (1) = 12
        let list_budget = height.saturating_sub(12).clamp(3, 14);
        let (win_start, win_end) = viewport_window(self.entries.len(), self.selected, list_budget);

        if self.entries.is_empty() {
            lines.push(format!("  {}", theme.muted("no files found in repository")));
        } else {
            let lbl_budget = width.saturating_sub(30).clamp(16, 64);
            for (pos, entry) in self.entries[win_start..win_end].iter().enumerate() {
                let is_sel = win_start + pos == self.selected;
                let cur = render_cursor(is_sel, theme);
                let (box_tok, tag) = match entry.mark {
                    LaneMark::Unset => (theme.muted("[ ]"), theme.muted("")),
                    LaneMark::Allow => (theme.emerald("[◈]"), theme.emerald("allow")),
                    LaneMark::Forbid => (theme.vermilion("[✕]"), theme.vermilion("forbid")),
                };
                let lbl_clean = truncate_plain(&clean_inline(&entry.label), lbl_budget);
                let lbl = if is_sel {
                    theme.bright(&lbl_clean)
                } else {
                    theme.body(&lbl_clean)
                };
                let cnt = theme.muted(&format!("({} file(s))", entry.file_count));
                if tag.is_empty() {
                    lines.push(format!("  {cur} {box_tok} {lbl}  {cnt}"));
                } else {
                    lines.push(format!("  {cur} {box_tok} {lbl}  {cnt}  {tag}"));
                }
            }
            if self.entries.len() > list_budget {
                lines.push(format!(
                    "  {}",
                    theme.muted(&format!(
                        "showing {}–{} of {}",
                        win_start + 1,
                        win_end,
                        self.entries.len()
                    ))
                ));
            }
        }

        let (allow_files, forbid_files) = self.live_counts();
        let cfg = self.to_lane_config();
        let allow_line = if cfg.allow.is_empty() {
            format!("{}  (all non-forbidden paths)", theme.muted("allow: "))
        } else {
            format!(
                "{}  {}",
                theme.emerald("allow: "),
                theme.body(&clean_inline(&cfg.allow.join(", ")))
            )
        };
        let forbid_line = if cfg.forbid.is_empty() {
            format!("{}  (none)", theme.muted("forbid:"))
        } else {
            format!(
                "{}  {}",
                theme.vermilion("forbid:"),
                theme.body(&clean_inline(&cfg.forbid.join(", ")))
            )
        };
        let summary_line = theme.muted(&format!(
            "{allow_files} file(s) explicitly allowed · {forbid_files} file(s) forbidden"
        ));

        lines.push(String::new());
        let max_preview = height.saturating_sub(lines.len() + 4).clamp(1, 4);
        let preview_lines =
            cap_preview_lines(&[allow_line, forbid_line, summary_line], max_preview, theme);
        lines.extend(render_preview_rail(
            "lane preview",
            &preview_lines,
            width,
            theme,
        ));
        lines.push(String::new());
        lines.push(render_footer(
            "↑↓ move · space toggle · a toggle all · enter confirm · esc cancel",
            theme,
        ));
        finish_frame(lines, width, height)
    }
}

fn discover_repo_files(repo: &GitRepo) -> Vec<String> {
    if repo.has_commits() {
        if let Ok(files) = repo.list_files_at("HEAD") {
            if !files.is_empty() {
                return files;
            }
        }
    }
    // Fallback for Day-0 repos with no commits yet: inspect top-level disk entries.
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&repo.root) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == ".git" {
                continue;
            }
            if entry.path().is_dir() {
                out.push(format!("{name}/_"));
            } else {
                out.push(name);
            }
        }
    }
    out
}

/// Launches the interactive worktree lane configurator (`taut lane -i` / `taut lane set` in TTY).
pub fn run_lane_tui(repo_path: &Path, opts: UiOptions) -> Result<i32, String> {
    if !opts.can_interact() {
        return Err("interactive lane setup requires a TTY (pass --allow / --forbid)".into());
    }

    let repo = GitRepo::open(repo_path)?;
    let existing = lanes::load_lane(&repo)?;
    let files = discover_repo_files(&repo);
    let mut state = LaneTuiState::from_files(&files, existing.as_ref());
    let theme = opts.theme();

    let mut guard = TerminalGuard::enter()?;
    loop {
        let (w, h) = term_size();
        draw_frame(&state.render_frame(w, h, &theme), h)?;
        let key = read_key_press()?;
        if is_ctrl_c(&key) {
            return Ok(0);
        }
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => return Ok(0),
            KeyCode::Up | KeyCode::Char('k') => state.move_up(),
            KeyCode::Down | KeyCode::Char('j') => state.move_down(),
            KeyCode::Char(' ') => state.cycle_selected(),
            KeyCode::Char('a') => state.toggle_all(),
            KeyCode::Enter => {
                let lane = state.to_lane_config();
                guard.restore();
                if lane.is_empty() {
                    let cleared = lanes::clear_lane(&repo)?;
                    print!("{}", render::render_lane_clear(cleared, &theme));
                } else {
                    let saved = lanes::save_lane(&repo, &lane)?;
                    print!("{}", render::render_lane_saved(&saved, &lane, &theme));
                }
                return Ok(0);
            }
            _ => {}
        }
    }
}

// ===========================================================================
// 5. Interactive Hook Installer (`taut hook install` / `taut hook -i`)
// ===========================================================================

#[derive(Debug, Clone)]
struct HookItem {
    target: HookTarget,
    label: &'static str,
    dest_hint: &'static str,
    checked: bool,
}

#[derive(Debug, Clone)]
struct HookTuiState {
    items: Vec<HookItem>,
    selected: usize,
}

impl HookTuiState {
    fn new() -> Self {
        Self {
            items: vec![
                HookItem {
                    target: HookTarget::Claude,
                    label: "Claude Code",
                    dest_hint: ".claude/settings.local.json",
                    checked: true,
                },
                HookItem {
                    target: HookTarget::Cursor,
                    label: "Cursor",
                    dest_hint: ".cursor/hooks.json",
                    checked: false,
                },
                HookItem {
                    target: HookTarget::Git,
                    label: "Git pre-commit",
                    dest_hint: ".git/hooks/pre-commit",
                    checked: false,
                },
            ],
            selected: 0,
        }
    }

    fn move_up(&mut self) {
        self.selected = if self.selected == 0 {
            self.items.len() - 1
        } else {
            self.selected - 1
        };
    }

    fn move_down(&mut self) {
        self.selected = (self.selected + 1) % self.items.len();
    }

    fn toggle_selected(&mut self) {
        if let Some(item) = self.items.get_mut(self.selected) {
            item.checked = !item.checked;
        }
    }

    fn toggle_all(&mut self) {
        let all_on = self.items.iter().all(|i| i.checked);
        for item in &mut self.items {
            item.checked = !all_on;
        }
    }

    fn selected_targets(&self) -> Vec<HookTarget> {
        self.items
            .iter()
            .filter(|i| i.checked)
            .map(|i| i.target)
            .collect()
    }

    fn render_frame(&self, width: usize, height: usize, theme: &Theme) -> String {
        let mut lines = Vec::new();
        lines.push(render_lockup("hook installer", theme));
        lines.push(format!(
            "  {}",
            theme.muted("select zero-noise agent or git hooks to install (0 bytes when clean)")
        ));
        lines.push(String::new());

        for (idx, item) in self.items.iter().enumerate() {
            let is_sel = idx == self.selected;
            let cur = render_cursor(is_sel, theme);
            let box_tok = if item.checked {
                theme.cyan("[◈]")
            } else {
                theme.muted("[ ]")
            };
            let lbl = if is_sel {
                theme.bright(item.label)
            } else {
                theme.body(item.label)
            };
            let dest = theme.muted(item.dest_hint);
            lines.push(format!("  {cur} {box_tok} {lbl}  {dest}"));
        }

        lines.push(String::new());
        // Reserve 2 lines for rail borders + 2 lines for blank separator & footer.
        let max_preview = height.saturating_sub(lines.len() + 4).clamp(1, 12);
        if let Some(item) = self.items.get(self.selected) {
            let cfg_text = integrations::print_hook_config(item.target);
            let all_preview: Vec<String> = cfg_text
                .lines()
                .map(|l| theme.body(&clean_preserve_indent(l)))
                .collect();
            let preview_lines = cap_preview_lines(&all_preview, max_preview, theme);
            lines.extend(render_preview_rail(
                &format!("{} · {}", item.label, item.dest_hint),
                &preview_lines,
                width,
                theme,
            ));
        }

        lines.push(String::new());
        lines.push(render_footer(
            "↑↓ move · space toggle · a toggle all · enter confirm · esc cancel",
            theme,
        ));
        finish_frame(lines, width, height)
    }
}

/// Launches the interactive hook installer (`taut hook -i` / `taut hook install` in TTY).
pub fn run_hook_tui(repo_path: &Path, opts: UiOptions) -> Result<i32, String> {
    if !opts.can_interact() {
        return Err(
            "interactive hook install requires a TTY (pass --claude, --cursor, or --git)".into(),
        );
    }

    let mut state = HookTuiState::new();
    let theme = opts.theme();
    let mut guard = TerminalGuard::enter()?;

    loop {
        let (w, h) = term_size();
        draw_frame(&state.render_frame(w, h, &theme), h)?;
        let key = read_key_press()?;
        if is_ctrl_c(&key) {
            return Ok(0);
        }
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => return Ok(0),
            KeyCode::Up | KeyCode::Char('k') => state.move_up(),
            KeyCode::Down | KeyCode::Char('j') => state.move_down(),
            KeyCode::Char(' ') => state.toggle_selected(),
            KeyCode::Char('a') => state.toggle_all(),
            KeyCode::Enter => {
                let targets = state.selected_targets();
                guard.restore();
                if targets.is_empty() {
                    println!("  No hooks selected.");
                    return Ok(0);
                }
                for target in targets {
                    let res = integrations::install_hook(repo_path, target)?;
                    print!("{}", render::render_hook_install(&res, &theme));
                }
                return Ok(0);
            }
            _ => {}
        }
    }
}

// ===========================================================================
// Unit tests (pure state machines, non-TTY safety, sanitization, zero-ANSI)
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ChangeKind, CheckVerdict, InitTargetStatus, WireKind, XrayFinding};
    use crate::ui::theme::ColorDepth;
    use crate::ui::ColorMode;

    fn sample_card(kind: &str, issue: &str, path: &str, symbol: Option<&str>) -> IssueCard {
        IssueCard {
            state: TensionState::Frayed,
            severity_tag: "HIGH",
            kind_label: kind.to_string(),
            issue: issue.to_string(),
            path: path.to_string(),
            symbol: symbol.map(String::from),
            location_prefix: "in",
            fix_hint: "taut replay --isolated".to_string(),
        }
    }

    fn plain_theme() -> Theme {
        Theme {
            depth: ColorDepth::None,
            agent: false,
        }
    }

    #[test]
    fn non_tty_and_no_input_never_enter_raw_mode() {
        let opts = UiOptions {
            color: ColorMode::Never,
            agent: false,
            no_input: true,
            json: false,
        };
        assert!(!opts.can_interact());
        // Dashboard prints help cleanly and exits 0; subcommand TUIs return an immediate error.
        assert_eq!(run_dashboard(Path::new("."), opts).unwrap(), 0);
        assert!(run_scan_tui(Path::new("."), "HEAD", 10, false, opts).is_err());
        assert!(run_check_tui(Path::new("."), None, &[], &[], false, false, false, opts).is_err());
        assert!(run_lane_tui(Path::new("."), opts).is_err());
        assert!(run_hook_tui(Path::new("."), opts).is_err());
    }

    #[test]
    fn lane_tui_state_cycles_allow_forbid_toggle_all_and_counts_files() {
        let files = vec![
            "src/a.rs".to_string(),
            "src/b.rs".to_string(),
            "tests/t.rs".to_string(),
            "Cargo.toml".to_string(),
        ];
        let existing = LaneConfig {
            allow: vec!["src/**".to_string()],
            forbid: vec!["Cargo.toml".to_string()],
            note: None,
        };
        let mut st = LaneTuiState::from_files(&files, Some(&existing));
        assert_eq!(st.entries.len(), 3);
        assert_eq!(st.live_counts(), (2, 1));

        // Selected item 0 is `Cargo.toml` (Forbid) -> cycles to Unset -> Allow -> Forbid.
        assert_eq!(st.entries[0].label, "Cargo.toml");
        assert_eq!(st.entries[0].mark, LaneMark::Forbid);
        st.cycle_selected();
        assert_eq!(st.entries[0].mark, LaneMark::Unset);
        st.cycle_selected();
        assert_eq!(st.entries[0].mark, LaneMark::Allow);

        // Toggle all -> sets every entry to Allow, second toggle clears all to Unset.
        st.toggle_all();
        assert!(st.entries.iter().all(|e| e.mark == LaneMark::Allow));
        assert_eq!(st.live_counts(), (4, 0));
        st.toggle_all();
        assert!(st.entries.iter().all(|e| e.mark == LaneMark::Unset));
        assert!(st.to_lane_config().is_empty());

        let frame = st.render_frame(90, 28, &plain_theme());
        assert!(frame.contains("◈──◈"));
        assert!(frame.contains("╭─ lane preview"));
        assert!(frame.contains("↑↓ move · space toggle"));
        assert!(!frame.contains('\x1b'));
    }

    #[test]
    fn scan_tui_state_toggles_high_filter_and_expand_and_sanitizes_ansi() {
        let rows = vec![
            ScanRow {
                commit: CommitInfo {
                    hash: "1111111111111111".into(),
                    short_hash: "11111111".into(),
                    parent: Some("00000000".into()),
                    date: "2026-11-27".into(),
                    subject: "normal commit".into(),
                },
                parent: "00000000".into(),
                state: TensionState::Taut,
                high_count: 0,
                info_count: 0,
                compact_cards: vec![],
                full_cards: vec![],
                changes: vec![],
            },
            ScanRow {
                commit: CommitInfo {
                    hash: "2222222222222222".into(),
                    short_hash: "22222222".into(),
                    parent: Some("11111111".into()),
                    date: "2026-11-27".into(),
                    subject: "evil \x1b[2J\x1b]52;c;abc\x07subject".into(),
                },
                parent: "11111111".into(),
                state: TensionState::Frayed,
                high_count: 1,
                info_count: 0,
                compact_cards: vec![sample_card("TEST REMOVED", "t1", "tests/a.rs", None)],
                full_cards: vec![
                    sample_card("TEST REMOVED", "t1", "tests/a.rs", None),
                    sample_card("ASSERTION CHANGED", "1 -> 2", "tests/a.rs", Some("t2")),
                ],
                changes: vec![FileChange {
                    kind: ChangeKind::Modified,
                    old_path: "tests/a.rs".into(),
                    new_path: "tests/a.rs".into(),
                }],
            },
        ];

        let mut st = ScanTuiState::new(rows, false, 12.3);
        // Starts in High-Risk only mode because at least 1 high-risk commit exists.
        assert!(st.high_only);
        assert_eq!(st.visible_indices(), vec![1]);

        let frame = st.render_frame(100, 30, &plain_theme());
        assert!(
            !frame.contains('\x1b'),
            "ANSI escape leaked into TUI frame!"
        );
        assert!(frame.contains("◈··◈"));
        assert!(frame.contains("╭─ 22222222 FRAYED · preview"));

        st.toggle_expand();
        let expanded_frame = st.render_frame(100, 30, &plain_theme());
        assert!(expanded_frame.contains("22222222 FRAYED · full"));

        st.toggle_filter();
        assert!(!st.high_only);
        assert_eq!(st.visible_indices(), vec![0, 1]);
        st.move_down();
        assert_eq!(st.selected, 1);
        st.move_up();
        assert_eq!(st.selected, 0);
    }

    #[test]
    fn check_hook_and_dashboard_states_navigate_and_render_cleanly() {
        // Dashboard navigation
        let mut dash = DashboardState::new(
            "main".into(),
            "none".into(),
            TensionState::Taut,
            "HEAD (0 high, 0 info)".into(),
            4.2,
        );
        assert_eq!(dash.selected_action(), DashboardAction::Init);
        dash.move_down();
        assert_eq!(dash.selected_action(), DashboardAction::Scan);
        dash.move_down();
        assert_eq!(dash.selected_action(), DashboardAction::Check);
        dash.move_up();
        assert_eq!(dash.selected_action(), DashboardAction::Scan);
        dash.move_up();
        assert_eq!(dash.selected_action(), DashboardAction::Init);
        dash.move_up();
        assert_eq!(dash.selected_action(), DashboardAction::Quit);
        let dash_frame = dash.render_frame(96, 28, &plain_theme());
        assert!(dash_frame.contains("◈──◈"));
        assert!(dash_frame.contains("Initialize local hooks (taut init)"));
        assert!(!dash_frame.contains('\x1b'));
        assert!(!dash_frame.contains('!'));

        // Hook multi-select
        let mut hook = HookTuiState::new();
        assert_eq!(hook.selected_targets(), vec![HookTarget::Claude]);
        hook.move_down();
        hook.toggle_selected();
        assert_eq!(
            hook.selected_targets(),
            vec![HookTarget::Claude, HookTarget::Cursor]
        );
        hook.toggle_all();
        assert_eq!(hook.selected_targets().len(), 3);
        hook.toggle_all();
        assert!(hook.selected_targets().is_empty());
        let hook_frame = hook.render_frame(96, 28, &plain_theme());
        assert!(hook_frame.contains("Claude Code"));
        assert!(!hook_frame.contains('\x1b'));

        // Check TUI state with compact/full toggle
        let receipt = CheckReceipt {
            label: "HEAD~1..HEAD".into(),
            base: Some("aaa".into()),
            head: "bbb".into(),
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
            verdict: CheckVerdict::Flagged,
            high_count: 3,
            info_count: 0,
            lane_violations: vec![],
            snapped_wires: vec![],
            xray_findings: vec![
                XrayFinding {
                    kind: FindingKind::AssertionDeleted,
                    severity: Severity::High,
                    file: "tests/a.rs".into(),
                    scope: "t1".into(),
                    detail: "assert_eq!(a, 1)".into(),
                },
                XrayFinding {
                    kind: FindingKind::AssertionDeleted,
                    severity: Severity::High,
                    file: "tests/a.rs".into(),
                    scope: "t1".into(),
                    detail: "assert_eq!(b, 2)".into(),
                },
                XrayFinding {
                    kind: FindingKind::AssertionDeleted,
                    severity: Severity::High,
                    file: "tests/a.rs".into(),
                    scope: "t1".into(),
                    detail: "assert_eq!(c, 3)".into(),
                },
            ],
            matched_scars: vec![],
            receipt_lines: vec![],
            elapsed_ms: 8.5,
        };
        let mut check_st = CheckTuiState::from_receipt(&receipt);
        assert_eq!(check_st.active_rows().len(), 1); // Compact rolled up 3 findings into 1
        check_st.toggle_compact();
        assert_eq!(check_st.active_rows().len(), 3); // Full shows all 3
        let check_frame = check_st.render_frame(96, 28, &plain_theme());
        assert!(check_frame.contains("◈··◈"));
        assert!(check_frame.contains("fix:"));
        assert!(!check_frame.contains('\x1b'));
    }

    #[test]
    fn truecolor_render_preserves_theme_ansi_while_stripping_hostile_escapes() {
        let tc_theme = Theme {
            depth: ColorDepth::TrueColor,
            agent: false,
        };
        let row = ScanRow {
            commit: CommitInfo {
                hash: "deadbeef12345678".into(),
                short_hash: "deadbeef".into(),
                parent: Some("00000000".into()),
                date: "2026-11-27".into(),
                subject: "fix \x1b[2J\x1b]52;c;ZXZpbA==\x07\u{202E}spoof\r\nFAKE".into(),
            },
            parent: "00000000".into(),
            state: TensionState::Snapped,
            high_count: 1,
            info_count: 0,
            compact_cards: vec![IssueCard {
                state: TensionState::Snapped,
                severity_tag: "HIGH",
                kind_label: "SNAPPED WIRE (css var)".into(),
                issue: "`\x1b[31mred\x1b[0m` -> web/a.css".into(),
                path: "src/\x1b[2Ja.rs".into(),
                symbol: None,
                location_prefix: "removed in",
                fix_hint: "taut impact src/a.rs".into(),
            }],
            full_cards: vec![IssueCard {
                state: TensionState::Snapped,
                severity_tag: "HIGH",
                kind_label: "SNAPPED WIRE (css var)".into(),
                issue: "`\x1b[31mred\x1b[0m` -> web/a.css".into(),
                path: "src/\x1b[2Ja.rs".into(),
                symbol: None,
                location_prefix: "removed in",
                fix_hint: "taut impact src/a.rs".into(),
            }],
            changes: vec![],
        };
        let st = ScanTuiState::new(vec![row], false, 3.1);
        let frame = st.render_frame(64, 24, &tc_theme);
        // Theme emits ANSI truecolor sequences for chrome & glyphs...
        assert!(frame.contains("\x1b[38;2;"));
        // ...while hostile terminal controls from untrusted git fields are completely neutralized.
        assert!(!frame.contains("\x1b[2J"));
        assert!(!frame.contains("\x1b]52;"));
        assert!(!frame.contains('\x07'));
        assert!(!frame.contains('\u{202E}'));
        assert!(!frame.contains('\r'));
        for line in frame.lines() {
            assert!(
                visible_len(line) <= 64,
                "line exceeded width 64: visible={} line={line:?}",
                visible_len(line)
            );
        }

        // Clipped ANSI lines always close SGR cleanly with a reset.
        let long_colored = tc_theme.cyan(&"x".repeat(80));
        let clipped = clip_ansi_line(&long_colored, 20);
        assert_eq!(visible_len(&clipped), 20);
        assert!(clipped.ends_with("…\x1b[0m"));
    }

    #[test]
    fn lane_tui_preserves_custom_nested_globs_and_note() {
        let files = vec![
            "src/auth/login.rs".to_string(),
            "src/auth/token.rs".to_string(),
            "src/db/pool.rs".to_string(),
            "README.md".to_string(),
        ];
        let existing = LaneConfig {
            allow: vec!["src/**".to_string()],
            forbid: vec!["src/db/**".to_string()],
            note: Some("auth task only".to_string()),
        };
        let st = LaneTuiState::from_files(&files, Some(&existing));
        let saved = st.to_lane_config();
        assert_eq!(saved.allow, vec!["src/**".to_string()]);
        assert_eq!(saved.forbid, vec!["src/db/**".to_string()]);
        assert_eq!(saved.note.as_deref(), Some("auth task only"));
        // forbid overrides allow: 2 auth files allowed, 1 db file forbidden (not double-counted).
        assert_eq!(st.live_counts(), (2, 1));
    }

    #[test]
    fn tiny_terminal_frames_never_exceed_width_or_height() {
        let theme = plain_theme();
        let (w, h) = (48, 16);

        let mut dash = DashboardState::new(
            "feature/very-long-branch-name-that-would-otherwise-wrap-narrow-terminals".into(),
            "2 allow, 1 forbid".into(),
            TensionState::Snapped,
            "HEAD (4 high, 2 info)".into(),
            9.1,
        );
        dash.extra_preview_title = Some("worktrees · 4 active".into());
        dash.extra_preview_lines = (0..10).map(|i| format!("collision item {i}")).collect();

        let scan_rows: Vec<ScanRow> = (0..10)
            .map(|i| ScanRow {
                commit: CommitInfo {
                    hash: format!("{i:016}"),
                    short_hash: format!("{i:08}"),
                    parent: Some("00000000".into()),
                    date: "2026-11-27".into(),
                    subject: format!("very long commit subject number {i} that exceeds 48 columns"),
                },
                parent: "00000000".into(),
                state: TensionState::Frayed,
                high_count: 1,
                info_count: 0,
                compact_cards: (0..8)
                    .map(|j| {
                        sample_card(
                            "ASSERTION DELETED",
                            &format!("assert!(cond_{j})"),
                            &format!("crates/deep/module/tests/long_file_{j}.rs"),
                            Some(&format!("test_case_{j}")),
                        )
                    })
                    .collect(),
                full_cards: (0..8)
                    .map(|j| {
                        sample_card(
                            "ASSERTION DELETED",
                            &format!("assert!(cond_{j})"),
                            &format!("crates/deep/module/tests/long_file_{j}.rs"),
                            Some(&format!("test_case_{j}")),
                        )
                    })
                    .collect(),
                changes: vec![],
            })
            .collect();
        let scan = ScanTuiState::new(scan_rows, false, 15.0);

        let check_receipt = CheckReceipt {
            label: "a-very-long-branch-name..another-very-long-branch-name".into(),
            base: Some("aaa".into()),
            head: "bbb".into(),
            files_changed: 8,
            prod_files_changed: 4,
            test_files_changed: 4,
            other_files_changed: 0,
            inline_test_files: 0,
            new_tests_added: 0,
            coverage_note: None,
            lane_active: false,
            base_not_ancestor: false,
            range_warning: None,
            verdict: CheckVerdict::Flagged,
            high_count: 6,
            info_count: 0,
            lane_violations: vec![],
            snapped_wires: vec![],
            xray_findings: (0..6)
                .map(|i| XrayFinding {
                    kind: FindingKind::TestRemoved,
                    severity: Severity::High,
                    file: format!("tests/long_module_name_{i}.rs"),
                    scope: format!("test_case_{i}"),
                    detail: "removed test".into(),
                })
                .collect(),
            matched_scars: vec![],
            receipt_lines: vec![],
            elapsed_ms: 4.0,
        };
        let check = CheckTuiState::from_receipt(&check_receipt);

        let lane_files: Vec<String> = (0..12)
            .map(|i| format!("very_long_directory_name_{i}/file.rs"))
            .collect();
        let lane = LaneTuiState::from_files(&lane_files, None);
        let hook = HookTuiState::new();

        for (name, frame) in [
            ("dashboard", dash.render_frame(w, h, &theme)),
            ("scan", scan.render_frame(w, h, &theme)),
            ("check", check.render_frame(w, h, &theme)),
            ("lane", lane.render_frame(w, h, &theme)),
            ("hook", hook.render_frame(w, h, &theme)),
        ] {
            let lines: Vec<&str> = frame.lines().collect();
            assert!(
                lines.len() <= h,
                "{name} exceeded height {h}: got {}",
                lines.len()
            );
            assert!(
                lines.last().is_some_and(|l| l.contains("↑↓ move")),
                "{name} lost footer on tiny {w}x{h} screen: last={:?}",
                lines.last()
            );
            for (idx, line) in lines.iter().enumerate() {
                assert!(
                    visible_len(line) <= w,
                    "{name} line {idx} exceeded width {w}: got {} ({line:?})",
                    visible_len(line)
                );
            }
        }
    }

    #[test]
    fn scan_tui_includes_root_commit_and_guards_root_replay_and_worktree_paths() {
        assert!(is_replay_worktree_path("/repo/.git/taut/replay-wt"));
        assert!(is_replay_worktree_path("C:\\repo\\.git\\taut\\replay-wt"));
        assert!(is_replay_worktree_path("/tmp/custom-cache/replay-wt"));
        assert!(!is_replay_worktree_path("/repo/worktrees/feature-a"));

        let unique_dir = std::env::temp_dir().join(format!(
            "taut-tui-ul2-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&unique_dir).unwrap();
        struct TempDirGuard(std::path::PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = TempDirGuard(unique_dir.clone());

        let run_git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(&unique_dir)
                .output()
                .unwrap();
            assert!(
                status.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&status.stderr)
            );
        };
        run_git(&["init", "-b", "main"]);
        run_git(&["config", "user.email", "test@example.com"]);
        run_git(&["config", "user.name", "Tester"]);
        std::fs::write(unique_dir.join("lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "initial root commit"]);

        let mut repo = GitRepo::open(&unique_dir).unwrap();
        let rows = load_scan_rows(&mut repo, "HEAD", 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].parent, EMPTY_TREE_REV);
        assert_eq!(rows[0].commit.subject, "initial root commit");

        let (title, preview) = build_scan_replay_preview(&mut repo, &rows[0], &plain_theme());
        assert!(title.starts_with("replay plan · "));
        assert!(preview
            .iter()
            .any(|l| l.contains("root commit has no base")));
    }

    #[test]
    fn shorten_path_middle_handles_deep_paths_utf8_and_ansi_safely() {
        let deep = "crates/very/deep/nested/module/tests/long_test_file_name.rs";
        let short = shorten_path_middle(deep, 42);
        assert!(short.chars().count() <= 42);
        assert!(short.starts_with("crates/…/"));
        assert!(short.ends_with("long_test_file_name.rs"));

        // Short paths are returned unchanged.
        assert_eq!(shorten_path_middle("src/main.rs", 55), "src/main.rs");

        // Multi-byte UTF-8 paths (CJK, accented chars) + hostile escapes never panic at any budget.
        let utf8_hostile =
            "プロジェクト/\x1b[31m模块\x1b[0m/café_résumé/тест_\u{202E}長いファイル名.rs";
        for budget in [0usize, 1, 2, 3, 5, 10, 18, 25, 40, 60] {
            let out = shorten_path_middle(utf8_hostile, budget);
            assert!(
                out.chars().count() <= budget,
                "budget {budget} exceeded: {out:?}"
            );
            assert!(!out.contains('\x1b'));
            assert!(!out.contains('\u{202E}'));
        }
    }

    #[test]
    fn issue_first_two_line_cards_put_diff_before_long_path_in_scan_and_check() {
        let long_path = "crates/cg-gateway/very/deep/module/tests/long_console_pages_test.rs";
        let long_fn = "usage_shows_only_the_accounts_own_rows_across_tenants";
        let finding = XrayFinding {
            kind: FindingKind::AssertionChanged,
            severity: Severity::High,
            file: long_path.into(),
            scope: long_fn.into(),
            detail: "a.status: 404 → 200".into(),
        };
        let sec = XrayFinding {
            kind: FindingKind::SecurityHeaderChanged,
            severity: Severity::High,
            file: "crates/cg-gateway/src/http/console.rs".into(),
            scope: "content-security-policy".into(),
            detail: "+ style-src 'self'".into(),
        };
        let snapped = SnappedWire {
            kind: WireKind::CssVar,
            name: "--brand-accent".into(),
            removed_from: "crates/cg-console/assets/tokens.css".into(),
            still_used_in: vec!["crates/cg-console/assets/app.css".into()],
        };
        let lane_v = LaneViolation {
            path: "crates/cg-db/src/pool.rs".into(),
            reason: ViolationReason::Forbidden("crates/cg-db/**".into()),
        };

        // Check TUI renders issue BEFORE path on Line 1, with muted middle-truncated path on Line 2.
        let receipt = CheckReceipt {
            label: "HEAD~1..HEAD".into(),
            base: Some("aaa".into()),
            head: "bbb".into(),
            files_changed: 4,
            prod_files_changed: 3,
            test_files_changed: 1,
            other_files_changed: 0,
            inline_test_files: 0,
            new_tests_added: 0,
            coverage_note: None,
            lane_active: true,
            base_not_ancestor: false,
            range_warning: None,
            verdict: CheckVerdict::Flagged,
            high_count: 4,
            info_count: 0,
            lane_violations: vec![lane_v],
            snapped_wires: vec![snapped.clone()],
            xray_findings: vec![finding.clone(), sec.clone()],
            matched_scars: vec![],
            receipt_lines: vec![],
            elapsed_ms: 5.2,
        };
        let mut check_st = CheckTuiState::from_receipt(&receipt);
        // Order: 0=FORBIDDEN ZONE, 1=SNAPPED WIRE, 2=SECURITY HEADER, 3=ASSERTION CHANGED.
        check_st.move_down();
        check_st.move_down();
        let sec_frame = check_st.render_frame(96, 28, &plain_theme());
        assert!(sec_frame.contains("SECURITY HEADER   content-security-policy: + style-src 'self'"));

        check_st.move_down();
        let check_frame = check_st.render_frame(96, 28, &plain_theme());
        let issue_pos = check_frame
            .find("ASSERTION CHANGED   a.status: 404 → 200")
            .expect("issue must appear prominently on Line 1");
        let loc_pos = check_frame
            .find("in crates/…/")
            .expect("shortened path must appear on muted Line 2");
        assert!(
            issue_pos < loc_pos,
            "issue must come before path in check preview rail"
        );
        assert!(!check_frame.contains('\x1b'));

        // Scan TUI uses the exact same Issue-First two-line preview rail.
        let cards = build_issue_cards(&[], &[snapped], &[finding, sec], true);
        let scan_row = ScanRow {
            commit: CommitInfo {
                hash: "abcdef1234567890".into(),
                short_hash: "abcdef12".into(),
                parent: Some("00000000".into()),
                date: "2026-11-27".into(),
                subject: "relax status assertion".into(),
            },
            parent: "00000000".into(),
            state: TensionState::Snapped,
            high_count: 3,
            info_count: 0,
            compact_cards: cards.clone(),
            full_cards: cards,
            changes: vec![],
        };
        let scan_st = ScanTuiState::new(vec![scan_row], false, 6.4);
        let scan_frame = scan_st.render_frame(100, 32, &plain_theme());
        assert!(scan_frame.contains("SNAPPED WIRE (CSS var)   `--brand-accent` ->"));
        assert!(scan_frame.contains("removed in crates/cg-console/assets/tokens.css"));
        assert!(scan_frame.contains("ASSERTION CHANGED   a.status: 404 → 200"));
        assert!(
            scan_frame.contains("SECURITY HEADER   content-security-policy: + style-src 'self'")
        );
        assert!(!scan_frame.contains('\x1b'));
    }

    #[test]
    fn dashboard_init_preview_formats_installed_advisory_and_sanitizes() {
        let res = InitResult {
            repo_root: "/tmp/demo".into(),
            blocking: false,
            tracked_files_modified: false,
            targets: vec![
                InitTargetStatus {
                    target: HookTarget::Git,
                    action: InitAction::Installed,
                    path: Some(".git/hooks/pre-commit".into()),
                    detail: "advisory pre-commit hook".into(),
                },
                InitTargetStatus {
                    target: HookTarget::Claude,
                    action: InitAction::AlreadyInstalled,
                    path: Some(".claude/settings.local.json".into()),
                    detail: "silent hook \x1b[2Jactive".into(),
                },
            ],
        };
        let (title, lines) = format_init_preview_lines(&res, 3.8, &plain_theme());
        assert!(title.contains("taut init · advisory"));
        let joined = lines.join("\n");
        assert!(joined.contains("◈──◈ TAUT"));
        assert!(joined.contains("0 tracked files modified"));
        assert!(joined.contains("Git pre-commit"));
        assert!(joined.contains("Claude Code"));
        assert!(!joined.contains('\x1b'));
        assert!(!joined.contains('!'));
    }
}
