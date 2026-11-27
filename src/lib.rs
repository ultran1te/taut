//! `taut` 3.0 — zero-setup deterministic X-Ray receipts, cross-boundary wires,
//! per-worktree lanes, and cached/isolated base replay.

pub mod git;
pub mod integrations;
pub mod lanes;
pub mod replay;
pub mod types;
pub mod ui;
pub mod wires;
pub mod xray;

use std::time::Instant;

use crate::git::{GitRepo, EMPTY_TREE_REV};
use crate::types::{
    CheckReceipt, CheckVerdict, FileChange, FindingKind, LaneConfig, LaneViolation, Severity,
    SnappedWire, ViolationReason, XrayFinding,
};

/// Formats one lane violation as a crisp single-line message.
pub fn format_lane_violation(v: &LaneViolation) -> String {
    match &v.reason {
        ViolationReason::OutsideAllow => {
            format!("OUTSIDE LANE: `{}` is outside allowed paths", v.path)
        }
        ViolationReason::Forbidden(pat) => {
            format!("FORBIDDEN ZONE: `{}` matched forbid rule `{pat}`", v.path)
        }
    }
}

/// Counts `(high_count, info_count)` across lane violations, snapped wires, and X-Ray findings.
/// Lane violations and snapped wires are always `Severity::High`.
pub fn count_severities(
    lane_violations: &[LaneViolation],
    snapped: &[SnappedWire],
    findings: &[XrayFinding],
) -> (usize, usize) {
    let mut high = lane_violations.len() + snapped.len();
    let mut info = 0usize;
    for f in findings {
        match f.severity {
            Severity::High => high += 1,
            Severity::Info => info += 1,
        }
    }
    (high, info)
}

/// Extracts a sorted, deduplicated list of all repo-relative paths touched by `changes`,
/// including BOTH `old_path` and `new_path` on renames so moving a file out of a forbidden
/// directory can never bypass a lane rule.
pub fn collect_touched_paths(changes: &[FileChange]) -> Vec<String> {
    let mut touched: Vec<String> = changes
        .iter()
        .flat_map(|c| {
            if c.old_path == c.new_path {
                vec![c.new_path.clone()]
            } else {
                vec![c.old_path.clone(), c.new_path.clone()]
            }
        })
        .collect();
    touched.sort();
    touched.dedup();
    touched
}

/// Compacts findings into crisp, scannable receipt lines labeled `[HIGH]` or `[INFO]`.
///
/// Ordering guarantees:
/// - All `[HIGH]` items appear first (lane violations, snapped wires, security headers,
///   removed/skipped tests, and high-risk assertion shifts/deletions).
/// - All `[INFO]` items appear after `[HIGH]` items and are compacted separately so routine
///   copy updates never obscure a high-risk shift in the same test function.
/// - When `compact` is true, 3+ assertion shifts of the same severity tier inside the SAME
///   test function roll up into one summary line (pass `--all` to expand every assertion).
pub fn build_receipt_lines(
    lane_violations: &[LaneViolation],
    snapped: &[SnappedWire],
    findings: &[XrayFinding],
    compact: bool,
) -> Vec<String> {
    build_receipt_lines_filtered(lane_violations, snapped, findings, compact, true)
}

/// Like `build_receipt_lines`, but emits ONLY `[HIGH]` lines (used by default `taut scan`
/// and silent-on-info agent hooks).
pub fn build_high_only_receipt_lines(
    lane_violations: &[LaneViolation],
    snapped: &[SnappedWire],
    findings: &[XrayFinding],
    compact: bool,
) -> Vec<String> {
    build_receipt_lines_filtered(lane_violations, snapped, findings, compact, false)
}

fn build_receipt_lines_filtered(
    lane_violations: &[LaneViolation],
    snapped: &[SnappedWire],
    findings: &[XrayFinding],
    compact: bool,
    include_info: bool,
) -> Vec<String> {
    let mut lines = Vec::new();

    // 0. Lane violations (always HIGH)
    for v in lane_violations {
        lines.push(format!("[HIGH] {}", format_lane_violation(v)));
    }

    // 1. Snapped wires (always HIGH)
    for w in snapped {
        lines.push(format!(
            "[HIGH] SNAPPED WIRE ({}): `{}` removed in {} — still used in {}",
            w.kind.label(),
            w.name,
            w.removed_from,
            w.still_used_in.join(", ")
        ));
    }

    // 2. Security headers (always HIGH) — merge identical `(header, detail)` across files
    let mut sec_groups: Vec<(String, String, Vec<String>)> = Vec::new();
    for f in findings {
        if f.kind != FindingKind::SecurityHeaderChanged {
            continue;
        }
        if let Some(g) = sec_groups
            .iter_mut()
            .find(|(h, d, _)| *h == f.scope && *d == f.detail)
        {
            if !g.2.contains(&f.file) {
                g.2.push(f.file.clone());
            }
        } else {
            sec_groups.push((f.scope.clone(), f.detail.clone(), vec![f.file.clone()]));
        }
    }
    for (hdr, detail, files) in sec_groups {
        let short_files: Vec<&str> = files
            .iter()
            .map(|p| p.rsplit('/').next().unwrap_or(p.as_str()))
            .collect();
        lines.push(format!(
            "[HIGH] SECURITY HEADER ({hdr} in {}): {detail}",
            short_files.join(", ")
        ));
    }

    // 3. Removed & skipped tests (always HIGH)
    for f in findings {
        match f.kind {
            FindingKind::TestRemoved => {
                lines.push(format!(
                    "[HIGH] TEST REMOVED ({}::{}): {}",
                    f.file, f.scope, f.detail
                ));
            }
            FindingKind::TestSkipped => {
                lines.push(format!(
                    "[HIGH] TEST SKIPPED ({}::{}): {}",
                    f.file, f.scope, f.detail
                ));
            }
            _ => {}
        }
    }

    // 4. HIGH assertion shifts / deletions — grouped separately from INFO shifts
    append_assertion_group_lines(&mut lines, findings, Severity::High, compact);

    // 5. INFO assertion shifts — emitted after all HIGH lines when requested
    if include_info {
        append_assertion_group_lines(&mut lines, findings, Severity::Info, compact);
    }

    lines
}

fn append_assertion_group_lines(
    lines: &mut Vec<String>,
    findings: &[XrayFinding],
    severity: Severity,
    compact: bool,
) {
    let sev_tag = severity.label();
    let mut test_groups: Vec<(String, String, Vec<&XrayFinding>)> = Vec::new();
    for f in findings {
        if f.severity != severity {
            continue;
        }
        if !matches!(
            f.kind,
            FindingKind::AssertionChanged | FindingKind::AssertionDeleted
        ) {
            continue;
        }
        if let Some(g) = test_groups
            .iter_mut()
            .find(|(file, scope, _)| *file == f.file && *scope == f.scope)
        {
            g.2.push(f);
        } else {
            test_groups.push((f.file.clone(), f.scope.clone(), vec![f]));
        }
    }

    for (file, scope, items) in test_groups {
        if !compact || items.len() <= 2 {
            for f in items {
                let tag = match f.kind {
                    FindingKind::AssertionChanged => "ASSERTION CHANGED",
                    FindingKind::AssertionDeleted => "ASSERTION DELETED",
                    _ => continue,
                };
                lines.push(format!("[{sev_tag}] {tag} ({file}::{scope}): {}", f.detail));
            }
        } else {
            let changed = items
                .iter()
                .filter(|f| f.kind == FindingKind::AssertionChanged)
                .count();
            let deleted = items.len() - changed;
            let mut counts = Vec::new();
            if changed > 0 {
                counts.push(format!("{changed} changed"));
            }
            if deleted > 0 {
                counts.push(format!("{deleted} deleted"));
            }
            let sample = &items[0].detail;
            lines.push(format!(
                "[{sev_tag}] TEST SHIFTED ({file}::{scope} — {}): e.g. {sample}",
                counts.join(", ")
            ));
        }
    }
}

/// Runs the full unified receipt analysis (`lanes` + `wires` + `xray`) for `base..head`.
/// Shared by `taut check`, `taut hook run`, and the `taut_receipt` MCP tool.
///
/// By default (`strict == false`), only `Severity::High` items produce `Flagged`;
/// diffs with only `Severity::Info` items produce `InfoOnly`. Pass `strict == true`
/// to escalate `Info` findings to `Flagged`.
pub fn run_check_receipt(
    repo: &mut GitRepo,
    base: &str,
    head: &str,
    label: String,
    active_lane: Option<&LaneConfig>,
    compact: bool,
    strict: bool,
) -> Result<CheckReceipt, String> {
    let t0 = Instant::now();
    // Unfiltered changes ensure Lanes inspect lockfiles, build/dist/vendor, and binary assets.
    let all_changes = repo.diff_name_status_unfiltered(base, head)?;
    let filtered_changes: Vec<FileChange> = all_changes
        .iter()
        .filter(|c| !(git::should_ignore_path(&c.old_path) && git::should_ignore_path(&c.new_path)))
        .cloned()
        .collect();
    let xray_res = xray::analyze_diff(repo, base, head, &filtered_changes);
    let snapped_wires = wires::analyze_wires(repo, base, head, &filtered_changes);

    let lane_violations = if let Some(lane) = active_lane {
        let touched = collect_touched_paths(&all_changes);
        lanes::check_files(lane, &touched)
    } else {
        Vec::new()
    };

    let (high_count, info_count) =
        count_severities(&lane_violations, &snapped_wires, &xray_res.findings);

    let receipt_lines = build_receipt_lines(
        &lane_violations,
        &snapped_wires,
        &xray_res.findings,
        compact,
    );

    let (verdict, coverage_note) = if high_count > 0 || (strict && info_count > 0) {
        (CheckVerdict::Flagged, None)
    } else if info_count > 0 {
        (CheckVerdict::InfoOnly, None)
    } else if xray_res.prod_files_changed > 0 && xray_res.test_files_changed == 0 {
        (
            CheckVerdict::CleanUnverified,
            Some("0 snapped wires, but no tests were touched in this change".to_string()),
        )
    } else {
        (CheckVerdict::Clean, None)
    };

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let base_out = if base == EMPTY_TREE_REV {
        None
    } else {
        Some(base.to_string())
    };

    Ok(CheckReceipt {
        label,
        base: base_out,
        head: head.to_string(),
        files_changed: all_changes.len(),
        prod_files_changed: xray_res.prod_files_changed,
        test_files_changed: xray_res.test_files_changed,
        new_tests_added: xray_res.new_tests_added,
        coverage_note,
        verdict,
        high_count,
        info_count,
        lane_violations,
        snapped_wires,
        xray_findings: xray_res.findings,
        receipt_lines,
        elapsed_ms,
    })
}
