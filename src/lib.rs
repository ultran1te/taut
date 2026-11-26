//! `taut` 3.0 — zero-setup deterministic X-Ray receipts, cross-boundary wires,
//! per-worktree lanes, and cached/isolated base replay.

pub mod git;
pub mod integrations;
pub mod lanes;
pub mod replay;
pub mod types;
pub mod wires;
pub mod xray;

use std::time::Instant;

use crate::git::{GitRepo, EMPTY_TREE_REV};
use crate::types::{
    CheckReceipt, CheckVerdict, FileChange, FindingKind, LaneConfig, LaneViolation, SnappedWire,
    ViolationReason, XrayFinding,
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

/// Compacts findings into crisp, scannable receipt lines:
/// - Lane violations, snapped wires, and removed/skipped tests always get their own line.
/// - Identical security header directive changes across files collapse into one line.
/// - When `compact` is true, 3+ assertion shifts inside the SAME test function roll up
///   into one summary line for that test (pass `--all` to expand every assertion).
pub fn build_receipt_lines(
    lane_violations: &[LaneViolation],
    snapped: &[SnappedWire],
    findings: &[XrayFinding],
    compact: bool,
) -> Vec<String> {
    let mut lines = Vec::new();

    // 0. Lane violations (spillover / forbidden zone)
    for v in lane_violations {
        lines.push(format_lane_violation(v));
    }

    // 1. Snapped wires (highest cross-boundary severity)
    for w in snapped {
        lines.push(format!(
            "SNAPPED WIRE ({}): `{}` removed in {} — still used in {}",
            w.kind.label(),
            w.name,
            w.removed_from,
            w.still_used_in.join(", ")
        ));
    }

    // 2. Security headers — merge identical `(header, detail)` across files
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
            "SECURITY HEADER ({hdr} in {}): {detail}",
            short_files.join(", ")
        ));
    }

    // 3. Removed & skipped tests
    for f in findings {
        match f.kind {
            FindingKind::TestRemoved => {
                lines.push(format!(
                    "TEST REMOVED ({}::{}): {}",
                    f.file, f.scope, f.detail
                ));
            }
            FindingKind::TestSkipped => {
                lines.push(format!(
                    "TEST SKIPPED ({}::{}): {}",
                    f.file, f.scope, f.detail
                ));
            }
            _ => {}
        }
    }

    // 4. Assertion shifts — group by `(file, test_fn)` when compact
    let mut test_groups: Vec<(String, String, Vec<&XrayFinding>)> = Vec::new();
    for f in findings {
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
                lines.push(format!("{tag} ({file}::{scope}): {}", f.detail));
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
                "TEST SHIFTED ({file}::{scope} — {}): e.g. {sample}",
                counts.join(", ")
            ));
        }
    }

    lines
}

/// Runs the full unified receipt analysis (`lanes` + `wires` + `xray`) for `base..head`.
/// Shared by `taut check`, `taut hook run`, and the `taut_receipt` MCP tool.
pub fn run_check_receipt(
    repo: &mut GitRepo,
    base: &str,
    head: &str,
    label: String,
    active_lane: Option<&LaneConfig>,
    compact: bool,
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

    let receipt_lines = build_receipt_lines(
        &lane_violations,
        &snapped_wires,
        &xray_res.findings,
        compact,
    );

    let (verdict, coverage_note) = if !receipt_lines.is_empty() {
        (CheckVerdict::Flagged, None)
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
        lane_violations,
        snapped_wires,
        xray_findings: xray_res.findings,
        receipt_lines,
        elapsed_ms,
    })
}
