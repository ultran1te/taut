use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

use clap::{ArgGroup, Args, Parser, Subcommand};
use serde::Serialize;

use taut::git::{normalize_git_path, GitRepo, EMPTY_TREE_REV, WORKTREE_REV};
use taut::types::{
    CheckVerdict, FindingKind, HookEvent, HookTarget, ImpactReport, LaneCheckReport, LaneConfig,
    ReplayMode, ReplayOptions, ReplayVerdict, ScanCommitEntry, ScanSummary, Severity, WorktreeInfo,
    WorktreeReport,
};
use taut::{
    build_high_only_receipt_lines, build_receipt_lines, collect_touched_paths, count_severities,
    format_lane_violation, run_check_receipt,
};
use taut::{integrations, lanes, replay, wires, xray};

#[derive(Parser, Debug)]
#[command(
    name = "taut",
    version,
    about = "Zero-setup deterministic X-Ray receipts, cross-boundary wires, lanes & cached base replay"
)]
struct Cli {
    /// Target git repository path (defaults to current directory)
    #[arg(long, global = true)]
    repo: Option<PathBuf>,

    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan the last N first-parent commits for silent expectation shifts & snapped wires
    Scan(ScanArgs),

    /// Print the X-Ray Receipt for one branch diff, commit, or working tree
    Check(CheckArgs),

    /// Map all cross-boundary wires defined in or consumed by the given file(s)
    Impact(ImpactArgs),

    /// Keep an agent inside its task neighborhood (stored untracked per worktree)
    Lane(LaneArgs),

    /// Run untouched `base` test/fixture files against `head` code in a cached or isolated copy
    Replay(ReplayArgs),

    /// Detect invisible cross-worktree wire collisions that git merges cleanly
    Worktrees(WorktreesArgs),

    /// Print, install, or run zero-noise agent/git hooks
    Hook(HookArgs),

    /// Run the thin, pull-only stdio JSON-RPC 2.0 MCP server
    Mcp,
}

#[derive(Args, Debug)]
struct ScanArgs {
    /// Number of recent first-parent commits to scan
    #[arg(long, short = 'n', default_value_t = 100)]
    last: usize,

    /// Starting git revision
    #[arg(long, default_value = "HEAD")]
    rev: String,

    /// Include info-only commits (routine expectation updates) alongside high-risk commits
    #[arg(long)]
    strict: bool,

    /// Expand all assertion shifts without compacting (also includes info-only commits)
    #[arg(long)]
    all: bool,
}

#[derive(Args, Debug)]
struct CheckArgs {
    /// Target commit or range (`<base>..<head>`, `<base>...<head>`, or `<commit>`; default: HEAD)
    target: Option<String>,

    /// Inline allow glob(s) (overrides any saved worktree lane)
    #[arg(long)]
    allow: Vec<String>,

    /// Inline forbid glob(s) (overrides any saved worktree lane; always beats allow)
    #[arg(long)]
    forbid: Vec<String>,

    /// Ignore any saved worktree lane
    #[arg(long)]
    no_lane: bool,

    /// Check uncommitted working-tree changes against HEAD
    #[arg(long)]
    working: bool,

    /// Treat routine Info findings as Flagged too (default flags High-risk findings only)
    #[arg(long)]
    strict: bool,

    /// Expand all assertion shifts without compacting per test function
    #[arg(long)]
    all: bool,

    /// Exit with code 2 when the receipt verdict is FLAGGED
    #[arg(long)]
    fail_on_flagged: bool,
}

#[derive(Args, Debug)]
struct ImpactArgs {
    /// One or more repo-relative file paths to inspect
    #[arg(required = true)]
    paths: Vec<String>,

    /// Revision to inspect (default: HEAD)
    #[arg(long, default_value = "HEAD")]
    rev: String,

    /// Inspect uncommitted working tree state instead of a commit
    #[arg(long)]
    working: bool,
}

#[derive(Args, Debug)]
struct LaneArgs {
    #[command(subcommand)]
    action: LaneAction,
}

#[derive(Subcommand, Debug)]
enum LaneAction {
    /// Save an untracked per-worktree lane (`<git-dir>/taut/lane.conf`)
    Set {
        #[arg(long)]
        allow: Vec<String>,
        #[arg(long)]
        forbid: Vec<String>,
        #[arg(long)]
        note: Option<String>,
    },
    /// Show the active lane for this worktree
    Show,
    /// Clear the active lane for this worktree
    Clear,
    /// Check working tree, staged changes, or a commit range against the lane
    Check {
        /// Optional commit or range (`<base>..<head>` or `<commit>`)
        target: Option<String>,
        #[arg(long)]
        allow: Vec<String>,
        #[arg(long)]
        forbid: Vec<String>,
        #[arg(long)]
        working: bool,
        #[arg(long)]
        staged: bool,
    },
}

#[derive(Args, Debug)]
struct ReplayArgs {
    /// Target commit or range (`<base>..<head>`, `<base>...<head>`, or `<commit>`; default: HEAD)
    target: Option<String>,

    /// Reuse one persistent fixed-path worktree for fast incremental builds (default)
    #[arg(long, conflicts_with = "isolated")]
    cached: bool,

    /// Export `head` via `git archive` into a fresh temp dir (writes zero bytes to source repo)
    #[arg(long, conflicts_with = "cached")]
    isolated: bool,

    /// Show which base files would be restored and what command would run, without executing
    #[arg(long)]
    dry_run: bool,

    /// Explicit test command to run inside the replay directory
    #[arg(long)]
    cmd: Option<String>,

    /// Command timeout in seconds
    #[arg(long, default_value_t = 120)]
    timeout: u64,

    /// Override the cached replay worktree directory (cached mode only)
    #[arg(long)]
    cache_dir: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct WorktreesArgs {
    /// Compare two explicit revisions instead of scanning all active worktrees
    #[arg(long, num_args = 2, value_names = ["REV_A", "REV_B"])]
    compare: Option<Vec<String>>,
}

#[derive(Args, Debug)]
struct HookArgs {
    #[command(subcommand)]
    action: HookAction,
}

#[derive(Subcommand, Debug)]
enum HookAction {
    /// Print ready-to-drop hook configuration
    Print(HookTargetFlags),
    /// Safely install/merge hooks without clobbering existing settings
    Install(HookTargetFlags),
    /// Run a hook check (0 bytes emitted when clean)
    Run(HookEventFlags),
}

#[derive(Args, Debug)]
#[command(group(
    ArgGroup::new("target")
        .required(true)
        .multiple(false)
        .args(["claude", "cursor", "git"])
))]
struct HookTargetFlags {
    #[arg(long)]
    claude: bool,
    #[arg(long)]
    cursor: bool,
    #[arg(long)]
    git: bool,
}

impl HookTargetFlags {
    fn to_target(&self) -> HookTarget {
        if self.claude {
            HookTarget::Claude
        } else if self.cursor {
            HookTarget::Cursor
        } else {
            HookTarget::Git
        }
    }
}

#[derive(Args, Debug)]
#[command(group(
    ArgGroup::new("event")
        .required(true)
        .multiple(false)
        .args(["post_edit", "pre_handoff"])
))]
struct HookEventFlags {
    #[arg(long)]
    post_edit: bool,
    #[arg(long)]
    pre_handoff: bool,
    /// Also alert on routine Info findings (default stays silent on InfoOnly)
    #[arg(long)]
    strict: bool,
}

impl HookEventFlags {
    fn to_event(&self) -> HookEvent {
        if self.post_edit {
            HookEvent::PostEdit
        } else {
            HookEvent::PreHandoff
        }
    }
}

fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    let s = serde_json::to_string_pretty(value)
        .map_err(|e| format!("failed to serialize JSON output: {e}"))?;
    println!("{s}");
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    let repo_path = cli.repo.unwrap_or_else(|| PathBuf::from("."));
    let json = cli.json;

    let result = match cli.command {
        Commands::Scan(args) => cmd_scan(&repo_path, json, args),
        Commands::Check(args) => cmd_check(&repo_path, json, args),
        Commands::Impact(args) => cmd_impact(&repo_path, json, args),
        Commands::Lane(args) => cmd_lane(&repo_path, json, args),
        Commands::Replay(args) => cmd_replay(&repo_path, json, args),
        Commands::Worktrees(args) => cmd_worktrees(&repo_path, json, args),
        Commands::Hook(args) => cmd_hook(&repo_path, json, args),
        Commands::Mcp => integrations::run_mcp_server(&repo_path).map(|()| 0),
    };

    match result {
        Ok(code) => {
            if code != 0 {
                process::exit(code);
            }
        }
        Err(e) => {
            if json {
                let err_obj = serde_json::json!({ "error": e });
                eprintln!("{err_obj}");
            } else {
                eprintln!("error: {e}");
            }
            process::exit(1);
        }
    }
}

fn cmd_scan(repo_path: &Path, json: bool, args: ScanArgs) -> Result<i32, String> {
    let t0 = Instant::now();
    let mut repo = GitRepo::open(repo_path)?;
    let commits = repo.recent_first_parent_commits(&args.rev, args.last)?;
    let include_info = args.strict || args.all;

    let mut scanned = 0usize;
    let mut clean = 0usize;
    let mut info_only = 0usize;
    let mut flagged = 0usize;
    let mut shown_commits = 0usize;
    let mut total_receipt_lines = 0usize;
    let mut cnt_wires = 0usize;
    let mut cnt_removed = 0usize;
    let mut cnt_skipped = 0usize;
    let mut cnt_changed = 0usize;
    let mut cnt_changed_high = 0usize;
    let mut cnt_changed_info = 0usize;
    let mut cnt_deleted = 0usize;
    let mut cnt_security = 0usize;
    let mut flagged_commits = Vec::new();

    if !json {
        println!(
            "Scanning last {} first-parent commit(s) in {}...\n",
            commits.len(),
            repo.root.display()
        );
    }

    for c in &commits {
        let base = c.parent.as_deref().unwrap_or(EMPTY_TREE_REV);
        scanned += 1;
        let changes = repo.diff_name_status(base, &c.hash)?;
        if changes.is_empty() {
            clean += 1;
            continue;
        }

        let xray_res = xray::analyze_diff(&mut repo, base, &c.hash, &changes);
        let snapped = wires::analyze_wires(&mut repo, base, &c.hash, &changes);
        let (high_count, info_count) = count_severities(&[], &snapped, &xray_res.findings);

        if high_count == 0 && info_count == 0 {
            clean += 1;
            continue;
        }

        cnt_wires += snapped.len();
        for f in &xray_res.findings {
            match f.kind {
                FindingKind::TestRemoved => cnt_removed += 1,
                FindingKind::TestSkipped => cnt_skipped += 1,
                FindingKind::AssertionChanged => {
                    cnt_changed += 1;
                    match f.severity {
                        Severity::High => cnt_changed_high += 1,
                        Severity::Info => cnt_changed_info += 1,
                    }
                }
                FindingKind::AssertionDeleted => cnt_deleted += 1,
                FindingKind::SecurityHeaderChanged => cnt_security += 1,
            }
        }

        let is_high = high_count > 0;
        if is_high {
            flagged += 1;
        } else {
            info_only += 1;
            if !include_info {
                continue;
            }
        }

        let lines = if include_info {
            build_receipt_lines(&[], &snapped, &xray_res.findings, !args.all)
        } else {
            build_high_only_receipt_lines(&[], &snapped, &xray_res.findings, true)
        };
        if lines.is_empty() {
            continue;
        }

        shown_commits += 1;
        total_receipt_lines += lines.len();

        if !json {
            println!("{}  {}  {}", c.date, c.short_hash, c.subject);
            print_receipt_lines(&lines, if args.all { usize::MAX } else { 6 });
            println!();
        } else {
            flagged_commits.push(ScanCommitEntry {
                commit: c.clone(),
                high_count,
                info_count,
                receipt_lines: lines,
                snapped_wires: snapped,
                xray_findings: xray_res.findings,
            });
        }
    }

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let clean_pct = if scanned > 0 {
        (clean as f64 / scanned as f64) * 100.0
    } else {
        100.0
    };
    let info_only_pct = if scanned > 0 {
        (info_only as f64 / scanned as f64) * 100.0
    } else {
        0.0
    };
    let high_risk_pct = if scanned > 0 {
        (flagged as f64 / scanned as f64) * 100.0
    } else {
        0.0
    };
    let avg_per_flagged = if shown_commits > 0 {
        total_receipt_lines as f64 / shown_commits as f64
    } else {
        0.0
    };

    if json {
        let summary = ScanSummary {
            repo_root: repo.root.display().to_string(),
            scanned,
            clean,
            info_only,
            flagged,
            clean_pct,
            info_only_pct,
            high_risk_pct,
            avg_receipt_lines_per_flagged: avg_per_flagged,
            snapped_wires_count: cnt_wires,
            security_headers_count: cnt_security,
            tests_removed_count: cnt_removed,
            tests_skipped_count: cnt_skipped,
            assertions_changed_count: cnt_changed,
            assertions_changed_high_count: cnt_changed_high,
            assertions_changed_info_count: cnt_changed_info,
            assertions_deleted_count: cnt_deleted,
            elapsed_ms,
            flagged_commits,
        };
        print_json(&summary)?;
        return Ok(0);
    }

    println!("============================================================");
    println!(
        "SUMMARY: scanned {} commit(s) in {:.2}s ({:.1} ms/commit)",
        scanned,
        elapsed_ms / 1000.0,
        if scanned > 0 {
            elapsed_ms / scanned as f64
        } else {
            0.0
        }
    );
    println!("  CLEAN:     {clean} / {scanned} ({clean_pct:.1}%)");
    if include_info {
        println!(
            "  INFO-ONLY: {info_only} / {scanned} ({info_only_pct:.1}%)  [included via --strict/--all]"
        );
        println!(
            "  HIGH-RISK: {flagged} / {scanned} ({high_risk_pct:.1}%) — avg {avg_per_flagged:.1} receipt line(s) per shown commit"
        );
    } else {
        println!(
            "  INFO-ONLY: {info_only} / {scanned} ({info_only_pct:.1}%)  [hidden by default; pass --strict to include]"
        );
        println!(
            "  HIGH-RISK: {flagged} / {scanned} ({high_risk_pct:.1}%) — avg {avg_per_flagged:.1} receipt line(s) per high-risk commit"
        );
    }
    println!(
        "  RAW BREAKDOWN: {cnt_wires} snapped wires | {cnt_security} security headers | {cnt_removed} tests removed | {cnt_skipped} tests skipped | {cnt_changed} assertions changed ({cnt_changed_high} high, {cnt_changed_info} info) | {cnt_deleted} assertions deleted"
    );
    println!("============================================================");
    Ok(0)
}

fn cmd_check(repo_path: &Path, json: bool, args: CheckArgs) -> Result<i32, String> {
    let mut repo = GitRepo::open(repo_path)?;

    let (base, head, label) = if args.working {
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
    } else if args.target.is_none() && !repo.has_commits() {
        (
            EMPTY_TREE_REV.to_string(),
            WORKTREE_REV.to_string(),
            "EMPTY..WORKTREE (Day-0)".to_string(),
        )
    } else {
        repo.resolve_range(args.target.as_deref())?
    };

    let cli_lane = LaneConfig {
        allow: args.allow,
        forbid: args.forbid,
        note: None,
    };

    // Inline `--allow`/`--forbid` overrides any saved lane (so CI/orchestrators stay unbypassable).
    let active_lane = if !cli_lane.is_empty() {
        Some(cli_lane)
    } else if !args.no_lane {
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
        !args.all,
        args.strict,
    )?;

    let exit_code = if args.fail_on_flagged && receipt.verdict == CheckVerdict::Flagged {
        2
    } else {
        0
    };

    if json {
        print_json(&receipt)?;
        return Ok(exit_code);
    }

    println!("X-RAY RECEIPT: {}", receipt.label);
    println!(
        "  Files changed: {} ({} prod, {} test) | +{} new tests | {:.1}ms",
        receipt.files_changed,
        receipt.prod_files_changed,
        receipt.test_files_changed,
        receipt.new_tests_added,
        receipt.elapsed_ms
    );

    match receipt.verdict {
        CheckVerdict::Clean => {
            println!(
                "  VERDICT: CLEAN (0 lane violations, 0 snapped wires, 0 shifted existing expectations)"
            );
        }
        CheckVerdict::CleanUnverified => {
            let note = receipt
                .coverage_note
                .as_deref()
                .unwrap_or("no tests were touched in this change");
            println!("  VERDICT: CLEAN (UNVERIFIED — {note})");
        }
        CheckVerdict::InfoOnly => {
            println!(
                "  VERDICT: INFO ONLY (0 high-risk, {} routine expectation update(s); pass --strict to flag)",
                receipt.info_count
            );
            print_receipt_lines(&receipt.receipt_lines, usize::MAX);
        }
        CheckVerdict::Flagged => {
            println!(
                "  VERDICT: FLAGGED ({} high-risk, {} info — {} lane violation(s), {} snapped wire(s), {} xray finding(s))",
                receipt.high_count,
                receipt.info_count,
                receipt.lane_violations.len(),
                receipt.snapped_wires.len(),
                receipt.xray_findings.len()
            );
            print_receipt_lines(&receipt.receipt_lines, usize::MAX);
        }
    }

    Ok(exit_code)
}

fn cmd_impact(repo_path: &Path, json: bool, args: ImpactArgs) -> Result<i32, String> {
    let t0 = Instant::now();
    let mut repo = GitRepo::open(repo_path)?;
    let rev = if args.working || (!repo.has_commits() && args.rev == "HEAD") {
        WORKTREE_REV.to_string()
    } else {
        repo.resolve_commit(&args.rev)?
    };

    let norm_paths: Vec<String> = args.paths.iter().map(|p| normalize_git_path(p)).collect();
    let impacts = wires::analyze_impact(&mut repo, &rev, &norm_paths);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let report = ImpactReport {
        rev: if rev == WORKTREE_REV {
            "WORKTREE".to_string()
        } else {
            args.rev
        },
        paths: norm_paths,
        impacts,
        elapsed_ms,
    };

    if json {
        print_json(&report)?;
        return Ok(0);
    }

    println!(
        "WIRE IMPACT ({} path(s) at {}, {:.1}ms):",
        report.paths.len(),
        report.rev,
        report.elapsed_ms
    );
    if report.impacts.is_empty() {
        println!("  No cross-boundary wires detected for the requested path(s).");
    } else {
        for (idx, imp) in report.impacts.iter().enumerate() {
            let relation = match imp.role {
                taut::types::WireRole::Provider => "used in",
                taut::types::WireRole::Consumer => "defined in",
            };
            let counterparts = if imp.counterpart_files.is_empty() {
                "<none>".to_string()
            } else {
                imp.counterpart_files.join(", ")
            };
            println!(
                "  [{}] {} ({}) `{}` in {} — {} {}",
                idx + 1,
                imp.kind.label(),
                imp.role.label(),
                imp.name,
                imp.file,
                relation,
                counterparts
            );
        }
    }
    Ok(0)
}

fn cmd_lane(repo_path: &Path, json: bool, args: LaneArgs) -> Result<i32, String> {
    let repo = GitRepo::open(repo_path)?;
    match args.action {
        LaneAction::Set {
            allow,
            forbid,
            note,
        } => {
            let lane = LaneConfig {
                allow,
                forbid,
                note,
            };
            if lane.is_empty() {
                return Err("provide at least one --allow or --forbid pattern".into());
            }
            let saved = lanes::save_lane(&repo, &lane)?;
            if json {
                print_json(&serde_json::json!({
                    "saved_path": saved.display().to_string(),
                    "lane": lane,
                }))?;
            } else {
                println!("LANE SAVED (untracked): {}", saved.display());
                print_lane(&lane);
            }
            Ok(0)
        }
        LaneAction::Show => {
            let lane = lanes::load_lane(&repo)?;
            if json {
                print_json(&serde_json::json!({ "lane": lane }))?;
            } else {
                match lane {
                    Some(l) => {
                        println!("ACTIVE LANE:");
                        print_lane(&l);
                    }
                    None => println!("No active lane set for this worktree."),
                }
            }
            Ok(0)
        }
        LaneAction::Clear => {
            let cleared = lanes::clear_lane(&repo)?;
            if json {
                print_json(&serde_json::json!({ "cleared": cleared }))?;
            } else if cleared {
                println!("Lane cleared for this worktree.");
            } else {
                println!("No active lane was set.");
            }
            Ok(0)
        }
        LaneAction::Check {
            target,
            allow,
            forbid,
            working,
            staged,
        } => {
            let t0 = Instant::now();
            let cli_lane = LaneConfig {
                allow,
                forbid,
                note: None,
            };
            let lane = if !cli_lane.is_empty() {
                cli_lane
            } else {
                lanes::load_lane(&repo)?
                    .ok_or("no active lane set (pass --allow/--forbid or run `taut lane set`)")?
            };

            let (scope, files) = if staged {
                ("staged changes".to_string(), repo.staged_changed_files()?)
            } else if working || target.is_none() {
                ("working tree".to_string(), repo.working_changed_files()?)
            } else {
                let (base, head, lbl) = repo.resolve_range(target.as_deref())?;
                let changes = repo.diff_name_status_unfiltered(&base, &head)?;
                (lbl, collect_touched_paths(&changes))
            };

            let violations = lanes::check_files(&lane, &files);
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let in_lane = violations.is_empty();
            let exit_code = if in_lane { 0 } else { 2 };

            if json {
                let report = LaneCheckReport {
                    scope,
                    files_checked: files.len(),
                    in_lane,
                    violations,
                    elapsed_ms,
                };
                print_json(&report)?;
                return Ok(exit_code);
            }

            println!(
                "LANE CHECK: {scope} ({} file(s) checked in {:.1}ms)",
                files.len(),
                elapsed_ms
            );
            if in_lane {
                println!("  VERDICT: IN LANE (0 violations)");
            } else {
                println!("  VERDICT: SPILLOVER ({} violation(s))", violations.len());
                for (idx, v) in violations.iter().enumerate() {
                    println!("  [{}] {}", idx + 1, format_lane_violation(v));
                }
            }
            Ok(exit_code)
        }
    }
}

fn cmd_replay(repo_path: &Path, json: bool, args: ReplayArgs) -> Result<i32, String> {
    let mut repo = GitRepo::open(repo_path)?;
    let (base, head, label) = repo.resolve_range(args.target.as_deref())?;
    let changes = repo.diff_name_status_unfiltered(&base, &head)?;

    let mode = if args.isolated {
        ReplayMode::Isolated
    } else {
        ReplayMode::Cached
    };
    let options = ReplayOptions {
        mode,
        explicit_cmd: args.cmd,
        timeout_secs: args.timeout,
        cache_dir: args.cache_dir,
    };

    if args.dry_run {
        let plan = replay::build_plan(&mut repo, &base, &changes, &options);
        if json {
            print_json(&serde_json::json!({
                "label": label,
                "dry_run": true,
                "plan": plan,
            }))?;
            return Ok(0);
        }

        println!(
            "BASE REPLAY PLAN (dry-run, {} mode): {label}",
            plan.mode.label()
        );
        if plan.restored_files.is_empty() {
            println!("  SKIP: no existing dedicated test or fixture files changed.");
        } else {
            println!(
                "  Would restore {} file(s) from `base` onto `head`:",
                plan.restored_files.len()
            );
            for rf in &plan.restored_files {
                println!("    - {} ({:?})", rf.old_path, rf.kind);
            }
            if plan.command.is_empty() {
                println!("  Command: <none inferred — pass --cmd \"...\">");
            } else {
                println!("  Command: {}", plan.command);
            }
        }
        if !plan.inline_test_files.is_empty() {
            println!(
                "  Note: {} file(s) with inline #[cfg(test)] left intact to keep `head` prod code (covered by X-Ray): {}",
                plan.inline_test_files.len(),
                plan.inline_test_files.join(", ")
            );
        }
        return Ok(0);
    }

    let report = replay::run_replay(&mut repo, &base, &head, &changes, &options)?;
    let exit_code = match report.verdict {
        ReplayVerdict::SkippedNoTestChanges | ReplayVerdict::RefactorSafe => 0,
        ReplayVerdict::BehaviorBroken => 2,
        ReplayVerdict::InterfaceChanged | ReplayVerdict::TimedOut => 3,
    };

    if json {
        print_json(&report)?;
        return Ok(exit_code);
    }

    println!(
        "BASE REPLAY ({} mode): {label} ({:.0}ms)",
        report.mode.label(),
        report.elapsed_ms
    );
    if let Some(dir) = &report.scratch_dir {
        println!("  Scratch dir:        {dir}");
    }
    if !report.plan.restored_files.is_empty() {
        let names: Vec<&str> = report
            .plan
            .restored_files
            .iter()
            .map(|f| f.old_path.as_str())
            .collect();
        println!("  Restored from base: {}", names.join(", "));
        println!("  Command:            {}", report.plan.command);
    }

    match report.verdict {
        ReplayVerdict::SkippedNoTestChanges => {
            println!("  VERDICT: SKIPPED (no existing test or fixture files were altered)");
        }
        ReplayVerdict::RefactorSafe => {
            println!(
                "  VERDICT: PASS — REFACTOR SAFE (untouched base tests still pass on head code!)"
            );
        }
        ReplayVerdict::BehaviorBroken => {
            println!(
                "  VERDICT: FAIL — BEHAVIOR BROKEN (untouched base test failed on head code, exit {:?})",
                report.exit_code
            );
            for h in &report.highlights {
                println!("    | {h}");
            }
        }
        ReplayVerdict::InterfaceChanged => {
            println!(
                "  VERDICT: INCONCLUSIVE — INTERFACE CHANGED (old base test could not compile/bind against head)"
            );
            for h in &report.highlights {
                println!("    | {h}");
            }
        }
        ReplayVerdict::TimedOut => {
            println!("  VERDICT: TIMED OUT ({}s)", options.timeout_secs);
        }
    }
    Ok(exit_code)
}

fn cmd_worktrees(repo_path: &Path, json: bool, args: WorktreesArgs) -> Result<i32, String> {
    let t0 = Instant::now();
    let mut repo = GitRepo::open(repo_path)?;

    if let Some(pair) = args.compare {
        let a = &pair[0];
        let b = &pair[1];
        let collisions = wires::check_branch_pair_collisions(&mut repo, a, a, b, b)?;
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let exit_code = if collisions.is_empty() { 0 } else { 2 };

        if json {
            print_json(&WorktreeReport {
                checked_worktrees: 2,
                collisions,
                elapsed_ms,
            })?;
            return Ok(exit_code);
        }

        println!("WORKTREE COLLISION CHECK: {a} vs {b} ({elapsed_ms:.1}ms)");
        if collisions.is_empty() {
            println!("  CLEAN: 0 cross-branch wire collisions.");
        } else {
            for (idx, col) in collisions.iter().enumerate() {
                println!(
                    "  [{}] COLLISION ({}): `{}` removed by {} ({}) — newly used by {} ({})",
                    idx + 1,
                    col.kind.label(),
                    col.name,
                    col.remover_branch,
                    col.removed_from,
                    col.consumer_branch,
                    col.added_in
                );
            }
        }
        return Ok(exit_code);
    }

    if !repo.has_commits() {
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        if json {
            print_json(&WorktreeReport {
                checked_worktrees: 0,
                collisions: Vec::new(),
                elapsed_ms,
            })?;
        } else {
            println!("Checked 0 active unmerged worktree HEAD(s).");
            println!("  CLEAN: 0 cross-worktree wire collisions ({elapsed_ms:.1}ms).");
        }
        return Ok(0);
    }

    let wts = repo.list_worktrees()?;
    let main_head = wts.first().map(|w| w.head.clone()).unwrap_or_default();
    let mut unique: Vec<WorktreeInfo> = Vec::new();
    let mut seen_heads = HashSet::new();
    for wt in wts {
        let norm_path = wt.path.replace('\\', "/");
        if norm_path.ends_with("/taut/replay-wt") || norm_path.ends_with("/replay-wt") {
            continue;
        }
        if wt.head.is_empty() || !seen_heads.insert(wt.head.clone()) {
            continue;
        }
        // Skip stale worktrees whose HEAD is already an ancestor of the primary worktree.
        if wt.head != main_head {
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
    let collisions = wires::check_many_worktrees_collisions(&mut repo, &main_head, &pairs)?;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let exit_code = if collisions.is_empty() { 0 } else { 2 };

    if json {
        print_json(&WorktreeReport {
            checked_worktrees: unique.len(),
            collisions,
            elapsed_ms,
        })?;
        return Ok(exit_code);
    }

    println!(
        "Checked {} active unmerged worktree HEAD(s) (skipped stale/merged ones).",
        unique.len()
    );
    if collisions.is_empty() {
        println!("  CLEAN: 0 cross-worktree wire collisions ({elapsed_ms:.1}ms).");
    } else {
        for (idx, col) in collisions.iter().enumerate() {
            println!(
                "  [{}] COLLISION ({}): `{}` removed by {} ({}) — newly used by {} ({})",
                idx + 1,
                col.kind.label(),
                col.name,
                col.remover_branch,
                col.removed_from,
                col.consumer_branch,
                col.added_in
            );
        }
    }
    Ok(exit_code)
}

fn cmd_hook(repo_path: &Path, json: bool, args: HookArgs) -> Result<i32, String> {
    match args.action {
        HookAction::Print(flags) => {
            let target = flags.to_target();
            let config = integrations::print_hook_config(target);
            if json {
                print_json(&serde_json::json!({
                    "target": target,
                    "config": config,
                }))?;
            } else {
                print!("{config}");
                if !config.is_empty() && !config.ends_with('\n') {
                    println!();
                }
            }
            Ok(0)
        }
        HookAction::Install(flags) => {
            let target = flags.to_target();
            let res = integrations::install_hook(repo_path, target)?;
            if json {
                print_json(&res)?;
            } else if res.already_installed {
                println!("Hook already installed at {} (unchanged).", res.path);
            } else {
                println!("Hook installed at {}.", res.path);
            }
            Ok(0)
        }
        HookAction::Run(flags) => {
            let event = flags.to_event();
            let res = integrations::run_hook(repo_path, event, flags.strict)?;
            if json {
                print_json(&res)?;
            } else if !res.clean && !res.message.is_empty() {
                print!("{}", res.message);
                if !res.message.ends_with('\n') {
                    println!();
                }
            }
            // When clean and not --json: emit literally 0 bytes!
            Ok(res.exit_code)
        }
    }
}

fn print_lane(lane: &LaneConfig) {
    if let Some(note) = &lane.note {
        println!("  note:   {note}");
    }
    if !lane.allow.is_empty() {
        println!("  allow:  {}", lane.allow.join(", "));
    }
    if !lane.forbid.is_empty() {
        println!("  forbid: {}", lane.forbid.join(", "));
    }
}

fn print_receipt_lines(lines: &[String], limit: usize) {
    let shown = lines.len().min(limit);
    for (idx, line) in lines.iter().take(shown).enumerate() {
        println!("  [{}] {line}", idx + 1);
    }
    if lines.len() > shown {
        println!(
            "  ... (+{} more item(s); pass --all to view)",
            lines.len() - shown
        );
    }
}
