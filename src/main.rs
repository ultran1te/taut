use std::collections::HashSet;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

use clap::{ArgGroup, Args, Parser, Subcommand};
use serde::Serialize;

use taut::git::{normalize_git_path, GitRepo, EMPTY_TREE_REV, WORKTREE_REV};
use taut::types::{
    CheckVerdict, FindingKind, HookEvent, HookTarget, ImpactReport, LaneCheckReport, LaneConfig,
    ReplayMode, ReplayOptions, ReplayVerdict, ScanCommitEntry, ScanSummary, Scar, Severity,
    WorktreeInfo, WorktreeReport,
};
use taut::ui::{render, tui, ColorMode, UiOptions};
use taut::{
    build_high_only_receipt_lines, build_receipt_lines, collect_touched_paths, count_severities,
    run_check_receipt, scars,
};
use taut::{integrations, lanes, replay, wires, xray};

/// Writes text to stdout without panicking on `EPIPE` / `BrokenPipe` (e.g. `taut scan | head`).
/// Returns `false` if stdout closed cleanly via broken pipe.
fn write_stdout_safe(text: &str) -> bool {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    match handle
        .write_all(text.as_bytes())
        .and_then(|()| handle.flush())
    {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => false,
        Err(_) => false,
    }
}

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

    /// Compact token-frugal plain output (zero ANSI, zero TUI) for AI agents and scripts
    #[arg(long, global = true)]
    agent: bool,

    /// Disable ANSI color styling
    #[arg(long, global = true)]
    no_color: bool,

    /// Never launch interactive TUI screens
    #[arg(long, global = true)]
    no_input: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Install silent local hooks (Git + detected AI tools) and run a quick 20-commit scan
    Init(InitArgs),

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

    /// Manage lightweight path-scoped past decisions & learnings (zero AST hashes)
    Scar(ScarArgs),

    /// Run the thin, pull-only stdio JSON-RPC 2.0 MCP server
    Mcp,
}

#[derive(Args, Debug)]
struct InitArgs {
    /// Make the local git pre-commit hook block commits on HIGH-risk shifts (default: fast advisory warning)
    #[arg(long)]
    block: bool,

    /// Skip the initial 20-commit read-only scan after installing local hooks
    #[arg(long)]
    no_scan: bool,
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

    /// Explore commit history in the interactive TUI (requires a TTY)
    #[arg(short = 'i', long)]
    interactive: bool,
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

    /// Step through findings interactively in the TUI (requires a TTY)
    #[arg(short = 'i', long)]
    interactive: bool,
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
    /// Launch interactive worktree lane configurator (requires a TTY)
    #[arg(short = 'i', long)]
    interactive: bool,

    #[command(subcommand)]
    action: Option<LaneAction>,
}

#[derive(Subcommand, Debug)]
enum LaneAction {
    /// Save an untracked per-worktree lane (`<git-dir>/taut/lane.conf`)
    Set {
        /// Allowed path glob(s) (repeatable, e.g. `--allow "deploy/**"`)
        #[arg(long)]
        allow: Vec<String>,
        /// Forbidden path glob(s) (repeatable; always beats `--allow`)
        #[arg(long)]
        forbid: Vec<String>,
        /// Optional human/agent task note saved alongside the lane
        #[arg(long)]
        note: Option<String>,
        /// Launch interactive multi-select lane configurator (requires a TTY)
        #[arg(short = 'i', long)]
        interactive: bool,
    },
    /// Show the active lane for this worktree (alias: `status`)
    #[command(alias = "status")]
    Show,
    /// Clear the active lane for this worktree
    Clear,
    /// Check working tree, staged changes, or a commit range against the lane
    Check {
        /// Optional commit or range (`<base>..<head>` or `<commit>`)
        target: Option<String>,
        /// Inline allow glob(s) (overrides any saved worktree lane)
        #[arg(long)]
        allow: Vec<String>,
        /// Inline forbid glob(s) (overrides any saved worktree lane; always beats `--allow`)
        #[arg(long)]
        forbid: Vec<String>,
        /// Check uncommitted working-tree files against the lane (default when no target is given)
        #[arg(long)]
        working: bool,
        /// Check only staged git index files against the lane
        #[arg(long)]
        staged: bool,
    },
}

#[derive(Args, Debug)]
struct ScarArgs {
    #[command(subcommand)]
    action: ScarAction,
}

#[derive(Subcommand, Debug)]
enum ScarAction {
    /// Record a path-scoped past decision or guardrail (local untracked by default; `--shared` writes `.taut/scars.toml`)
    Add {
        /// Path glob(s) where this scar applies (repeatable, e.g. `--glob "deploy/k8s/**"`)
        #[arg(long = "glob", required = true)]
        globs: Vec<String>,
        /// Short title for the decision or scar
        #[arg(long)]
        title: String,
        /// Plain-English explanation surfaced when matching files are touched
        #[arg(long, default_value = "")]
        note: String,
        /// Optional custom slug ID (defaults to slugified title)
        #[arg(long)]
        id: Option<String>,
        /// Optional regex that triggers `SCAR VIOLATED` if newly added in matching files
        #[arg(long)]
        forbid_regex: Option<String>,
        /// Optional regex required to exist in matching changed files
        #[arg(long)]
        require_regex: Option<String>,
        /// Save to repo-shared `.taut/scars.toml` instead of local untracked `<git-dir>/taut/scars.toml`
        #[arg(long)]
        shared: bool,
    },
    /// List all configured scars (both shared `.taut/scars.toml` and local)
    List,
    /// Remove a scar by ID
    Remove {
        /// Scar ID to remove
        id: String,
        /// Remove from repo-shared `.taut/scars.toml` instead of local store
        #[arg(long)]
        shared: bool,
    },
    /// Show scars matching one or more file paths
    Match {
        /// Repo-relative file path(s) to check against configured scars
        #[arg(required = true)]
        paths: Vec<String>,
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

    /// Run each restored Rust integration test target individually so one compile error does not hide other targets
    #[arg(long)]
    keep_going: bool,
}

#[derive(Args, Debug)]
struct WorktreesArgs {
    /// Compare two explicit revisions instead of scanning all active worktrees
    #[arg(long, num_args = 2, value_names = ["REV_A", "REV_B"])]
    compare: Option<Vec<String>>,
}

#[derive(Args, Debug)]
struct HookArgs {
    /// Launch interactive hook installer (requires a TTY)
    #[arg(short = 'i', long)]
    interactive: bool,

    #[command(subcommand)]
    action: Option<HookAction>,
}

#[derive(Subcommand, Debug)]
enum HookAction {
    /// Print ready-to-drop hook configuration
    Print(HookTargetFlags),
    /// Safely install/merge hooks without clobbering existing settings
    Install(HookInstallFlags),
    /// Run a hook check (0 bytes emitted when clean or info-only)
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
    ArgGroup::new("install_target")
        .required(false)
        .multiple(false)
        .args(["claude", "cursor", "git"])
))]
struct HookInstallFlags {
    #[arg(long)]
    claude: bool,
    #[arg(long)]
    cursor: bool,
    #[arg(long)]
    git: bool,
    /// Launch interactive multi-select hook installer (requires a TTY)
    #[arg(short = 'i', long)]
    interactive: bool,
}

impl HookInstallFlags {
    fn to_target(&self) -> Option<HookTarget> {
        if self.claude {
            Some(HookTarget::Claude)
        } else if self.cursor {
            Some(HookTarget::Cursor)
        } else if self.git {
            Some(HookTarget::Git)
        } else {
            None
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
    /// Print crisp alert on HIGH-risk findings but exit 0 so local WIP commits are never blocked
    #[arg(long)]
    advisory: bool,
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
    let mut s = serde_json::to_string_pretty(value)
        .map_err(|e| format!("failed to serialize JSON output: {e}"))?;
    s.push('\n');
    let _ = write_stdout_safe(&s);
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    let repo_path = cli.repo.unwrap_or_else(|| PathBuf::from("."));
    let ui = UiOptions::from_cli(cli.no_color, cli.agent, cli.no_input, cli.json);

    let result = match cli.command {
        None => cmd_root(&repo_path, ui),
        Some(Commands::Init(args)) => cmd_init(&repo_path, ui, args),
        Some(Commands::Scan(args)) => cmd_scan(&repo_path, ui, args),
        Some(Commands::Check(args)) => cmd_check(&repo_path, ui, args),
        Some(Commands::Impact(args)) => cmd_impact(&repo_path, ui, args),
        Some(Commands::Lane(args)) => cmd_lane(&repo_path, ui, args),
        Some(Commands::Replay(args)) => cmd_replay(&repo_path, ui, args),
        Some(Commands::Worktrees(args)) => cmd_worktrees(&repo_path, ui, args),
        Some(Commands::Hook(args)) => cmd_hook(&repo_path, ui, args),
        Some(Commands::Scar(args)) => cmd_scar(&repo_path, ui, args),
        Some(Commands::Mcp) => integrations::run_mcp_server(&repo_path).map(|()| 0),
    };

    match result {
        Ok(code) => {
            if code != 0 {
                process::exit(code);
            }
        }
        Err(e) => {
            if ui.json {
                let err_obj = serde_json::json!({ "error": e });
                eprintln!("{err_obj}");
            } else {
                let err_opts = UiOptions {
                    color: if ui.color == ColorMode::Auto && !std::io::stderr().is_terminal() {
                        ColorMode::Never
                    } else {
                        ui.color
                    },
                    ..ui
                };
                let err_theme = err_opts.theme();
                eprint!("{}", render::render_error(&e, &err_theme));
            }
            process::exit(1);
        }
    }
}

fn cmd_root(repo_path: &Path, ui: UiOptions) -> Result<i32, String> {
    if ui.json {
        print_json(&serde_json::json!({
            "name": "taut",
            "version": env!("CARGO_PKG_VERSION"),
            "commands": ["init", "scan", "check", "impact", "lane", "replay", "worktrees", "hook", "mcp"],
        }))?;
        return Ok(0);
    }
    if ui.can_interact() {
        return tui::run_dashboard(repo_path, ui);
    }
    let theme = ui.theme();
    print!("{}", render::render_help(&theme));
    Ok(0)
}

fn cmd_init(repo_path: &Path, ui: UiOptions, args: InitArgs) -> Result<i32, String> {
    let t0 = Instant::now();
    let init_res = integrations::run_init(repo_path, args.block)?;
    let init_elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    if ui.json {
        let scan = if args.no_scan {
            None
        } else {
            Some(execute_scan(
                repo_path, "HEAD", 20, false, false, ui, false,
            )?)
        };
        print_json(&serde_json::json!({
            "init": init_res,
            "elapsed_ms": init_elapsed_ms,
            "scan": scan,
        }))?;
        return Ok(0);
    }

    let theme = ui.theme();
    print!(
        "{}",
        render::render_init(&init_res, &theme, init_elapsed_ms)
    );

    if !args.no_scan {
        let has_commits = GitRepo::open(repo_path)
            .map(|r| r.has_commits())
            .unwrap_or(false);
        if has_commits {
            if !ui.agent {
                println!();
            }
            let _ = execute_scan(repo_path, "HEAD", 20, false, false, ui, true)?;
        }
    }
    Ok(0)
}

fn execute_scan(
    repo_path: &Path,
    rev: &str,
    last: usize,
    strict: bool,
    show_all: bool,
    ui: UiOptions,
    stream_output: bool,
) -> Result<ScanSummary, String> {
    let t0 = Instant::now();
    let mut repo = GitRepo::open(repo_path)?;
    let commits = repo.recent_first_parent_commits(rev, last)?;
    let include_info = strict || show_all;
    let theme = ui.theme();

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
    let mut cnt_infra = 0usize;
    let mut flagged_commits = Vec::new();
    let mut pipe_open = true;

    if stream_output {
        pipe_open = write_stdout_safe(&render::render_scan_header(
            commits.len(),
            &repo.root.display().to_string(),
            &theme,
        ));
    }

    for c in &commits {
        if stream_output && !pipe_open {
            break;
        }
        let base = c.parent.as_deref().unwrap_or(EMPTY_TREE_REV);
        scanned += 1;
        let all_changes = repo.diff_name_status_unfiltered(base, &c.hash)?;
        let changes = repo.diff_name_status(base, &c.hash)?;
        if all_changes.is_empty() {
            clean += 1;
            continue;
        }

        let mut xray_res = xray::analyze_diff(&mut repo, base, &c.hash, &changes);
        xray_res.findings.extend(scars::check_scars_tamper(
            &mut repo,
            base,
            &c.hash,
            &all_changes,
        ));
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
                FindingKind::GuardrailWeakened | FindingKind::ScarViolated => cnt_infra += 1,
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
            build_receipt_lines(&[], &snapped, &xray_res.findings, !show_all)
        } else {
            build_high_only_receipt_lines(&[], &snapped, &xray_res.findings, true)
        };
        if lines.is_empty() {
            continue;
        }

        shown_commits += 1;
        total_receipt_lines += lines.len();

        let entry = ScanCommitEntry {
            commit: c.clone(),
            high_count,
            info_count,
            receipt_lines: lines,
            snapped_wires: snapped,
            xray_findings: xray_res.findings,
        };

        if stream_output {
            pipe_open = write_stdout_safe(&render::render_scan_commit(&entry, show_all, &theme));
        } else {
            flagged_commits.push(entry);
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
        infra_risks_count: cnt_infra,
        tests_removed_count: cnt_removed,
        tests_skipped_count: cnt_skipped,
        assertions_changed_count: cnt_changed,
        assertions_changed_high_count: cnt_changed_high,
        assertions_changed_info_count: cnt_changed_info,
        assertions_deleted_count: cnt_deleted,
        elapsed_ms,
        flagged_commits,
    };

    if stream_output && pipe_open {
        let _ = write_stdout_safe(&render::render_scan_summary(&summary, include_info, &theme));
    }

    Ok(summary)
}

fn cmd_scan(repo_path: &Path, ui: UiOptions, args: ScanArgs) -> Result<i32, String> {
    if args.interactive && ui.can_interact() {
        return tui::run_scan_tui(repo_path, &args.rev, args.last, args.strict || args.all, ui);
    }

    let summary = execute_scan(
        repo_path,
        &args.rev,
        args.last,
        args.strict,
        args.all,
        ui,
        !ui.json,
    )?;

    if ui.json {
        print_json(&summary)?;
    }

    Ok(0)
}

fn cmd_check(repo_path: &Path, ui: UiOptions, args: CheckArgs) -> Result<i32, String> {
    if args.interactive && ui.can_interact() {
        return tui::run_check_tui(
            repo_path,
            args.target.as_deref(),
            &args.allow,
            &args.forbid,
            args.no_lane,
            args.working,
            args.strict,
            ui,
        );
    }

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

    if ui.json {
        print_json(&receipt)?;
        return Ok(exit_code);
    }

    let theme = ui.theme();
    let _ = write_stdout_safe(&render::render_check(&receipt, &theme));
    Ok(exit_code)
}

fn cmd_impact(repo_path: &Path, ui: UiOptions, args: ImpactArgs) -> Result<i32, String> {
    let t0 = Instant::now();
    let mut repo = GitRepo::open(repo_path)?;
    let rev = if args.working || (!repo.has_commits() && args.rev == "HEAD") {
        WORKTREE_REV.to_string()
    } else {
        repo.resolve_commit(&args.rev)?
    };

    let norm_paths: Vec<String> = args.paths.iter().map(|p| normalize_git_path(p)).collect();
    let impacts = wires::analyze_impact(&mut repo, &rev, &norm_paths);
    let all_scars = scars::load_all_scars(&repo).unwrap_or_default();
    let matched_scars = scars::match_scars(&all_scars, &norm_paths);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let report = ImpactReport {
        rev: if rev == WORKTREE_REV {
            "WORKTREE".to_string()
        } else {
            args.rev
        },
        paths: norm_paths,
        impacts,
        matched_scars,
        elapsed_ms,
    };

    if ui.json {
        print_json(&report)?;
        return Ok(0);
    }

    let theme = ui.theme();
    let _ = write_stdout_safe(&render::render_impact(&report, &theme));
    Ok(0)
}

fn cmd_lane(repo_path: &Path, ui: UiOptions, args: LaneArgs) -> Result<i32, String> {
    let Some(action) = args.action else {
        if ui.can_interact() {
            return tui::run_lane_tui(repo_path, ui);
        }
        return Err("lane requires a subcommand (set, show, clear, check)".into());
    };

    let repo = GitRepo::open(repo_path)?;
    let theme = ui.theme();

    match action {
        LaneAction::Set {
            allow,
            forbid,
            note,
            interactive,
        } => {
            if (interactive || args.interactive || (allow.is_empty() && forbid.is_empty()))
                && ui.can_interact()
            {
                return tui::run_lane_tui(repo_path, ui);
            }
            let lane = LaneConfig {
                allow,
                forbid,
                note,
            };
            if lane.is_empty() {
                return Err("provide at least one --allow or --forbid pattern".into());
            }
            let saved = lanes::save_lane(&repo, &lane)?;
            if ui.json {
                print_json(&serde_json::json!({
                    "saved_path": saved.display().to_string(),
                    "lane": lane,
                }))?;
            } else {
                print!("{}", render::render_lane_saved(&saved, &lane, &theme));
            }
            Ok(0)
        }
        LaneAction::Show => {
            let lane = lanes::load_lane(&repo)?;
            if ui.json {
                print_json(&serde_json::json!({ "lane": lane }))?;
            } else {
                print!("{}", render::render_lane_show(lane.as_ref(), &theme));
            }
            Ok(0)
        }
        LaneAction::Clear => {
            let cleared = lanes::clear_lane(&repo)?;
            if ui.json {
                print_json(&serde_json::json!({ "cleared": cleared }))?;
            } else {
                print!("{}", render::render_lane_clear(cleared, &theme));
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

            let report = LaneCheckReport {
                scope,
                files_checked: files.len(),
                in_lane,
                violations,
                elapsed_ms,
            };

            if ui.json {
                print_json(&report)?;
                return Ok(exit_code);
            }

            print!("{}", render::render_lane_check(&report, &theme));
            Ok(exit_code)
        }
    }
}

fn cmd_replay(repo_path: &Path, ui: UiOptions, args: ReplayArgs) -> Result<i32, String> {
    let mut repo = GitRepo::open(repo_path)?;
    let (base, head, label) = repo.resolve_range(args.target.as_deref())?;
    let changes = repo.diff_name_status_unfiltered(&base, &head)?;
    let theme = ui.theme();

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
        keep_going: args.keep_going,
    };

    if args.dry_run {
        let plan = replay::build_plan(&mut repo, &base, &changes, &options);
        if ui.json {
            print_json(&serde_json::json!({
                "label": label,
                "dry_run": true,
                "plan": plan,
            }))?;
            return Ok(0);
        }

        let _ = write_stdout_safe(&render::render_replay_plan(&label, &plan, &theme));
        return Ok(0);
    }

    let report = replay::run_replay(&mut repo, &base, &head, &changes, &options)?;
    let exit_code = match report.verdict {
        ReplayVerdict::SkippedNoTestChanges | ReplayVerdict::RefactorSafe => 0,
        ReplayVerdict::BehaviorBroken => 2,
        ReplayVerdict::InterfaceChanged | ReplayVerdict::TimedOut => 3,
    };

    if ui.json {
        print_json(&report)?;
        return Ok(exit_code);
    }

    let _ = write_stdout_safe(&render::render_replay_report(
        &label,
        &report,
        options.timeout_secs,
        &theme,
    ));
    Ok(exit_code)
}

fn cmd_worktrees(repo_path: &Path, ui: UiOptions, args: WorktreesArgs) -> Result<i32, String> {
    let t0 = Instant::now();
    let mut repo = GitRepo::open(repo_path)?;
    let theme = ui.theme();

    if let Some(pair) = args.compare {
        let a = &pair[0];
        let b = &pair[1];
        let collisions = wires::check_branch_pair_collisions(&mut repo, a, a, b, b)?;
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let exit_code = if collisions.is_empty() { 0 } else { 2 };
        let report = WorktreeReport {
            total_worktrees: 2,
            checked_worktrees: 2,
            checked_branches: vec![a.clone(), b.clone()],
            skipped_merged: 0,
            skipped_duplicate: 0,
            skipped_internal: 0,
            collisions,
            elapsed_ms,
        };

        if ui.json {
            print_json(&report)?;
            return Ok(exit_code);
        }

        let _ = write_stdout_safe(&render::render_worktrees(Some((a, b)), &report, &theme));
        return Ok(exit_code);
    }

    if !repo.has_commits() {
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let report = WorktreeReport {
            total_worktrees: 0,
            checked_worktrees: 0,
            checked_branches: Vec::new(),
            skipped_merged: 0,
            skipped_duplicate: 0,
            skipped_internal: 0,
            collisions: Vec::new(),
            elapsed_ms,
        };
        if ui.json {
            print_json(&report)?;
        } else {
            let _ = write_stdout_safe(&render::render_worktrees(None, &report, &theme));
        }
        return Ok(0);
    }

    let wts = repo.list_worktrees()?;
    let total_worktrees = wts.len();
    let main_head = wts.first().map(|w| w.head.clone()).unwrap_or_default();
    let mut unique: Vec<WorktreeInfo> = Vec::new();
    let mut seen_heads = HashSet::new();
    let mut skipped_internal = 0usize;
    let mut skipped_duplicate = 0usize;
    let mut skipped_merged = 0usize;

    for wt in wts {
        let norm_path = wt.path.replace('\\', "/");
        if norm_path.ends_with("/taut/replay-wt") || norm_path.ends_with("/replay-wt") {
            skipped_internal += 1;
            continue;
        }
        if wt.head.is_empty() || !seen_heads.insert(wt.head.clone()) {
            skipped_duplicate += 1;
            continue;
        }
        // Skip stale worktrees whose HEAD is already an ancestor of the primary worktree.
        if wt.head != main_head {
            if let Ok(mb) = repo.merge_base(&main_head, &wt.head) {
                if mb == wt.head {
                    skipped_merged += 1;
                    continue;
                }
            }
        }
        unique.push(wt);
    }

    let checked_branches: Vec<String> = unique
        .iter()
        .map(|w| w.branch.clone().unwrap_or_else(|| w.path.clone()))
        .collect();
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
    let report = WorktreeReport {
        total_worktrees,
        checked_worktrees: unique.len(),
        checked_branches,
        skipped_merged,
        skipped_duplicate,
        skipped_internal,
        collisions,
        elapsed_ms,
    };

    if ui.json {
        print_json(&report)?;
        return Ok(exit_code);
    }

    let _ = write_stdout_safe(&render::render_worktrees(None, &report, &theme));
    Ok(exit_code)
}

fn cmd_hook(repo_path: &Path, ui: UiOptions, args: HookArgs) -> Result<i32, String> {
    let Some(action) = args.action else {
        if ui.can_interact() {
            return tui::run_hook_tui(repo_path, ui);
        }
        return Err("hook requires a subcommand (print, install, run)".into());
    };

    let theme = ui.theme();
    match action {
        HookAction::Print(flags) => {
            let target = flags.to_target();
            let config = integrations::print_hook_config(target);
            if ui.json {
                print_json(&serde_json::json!({
                    "target": target,
                    "config": config,
                }))?;
            } else {
                let mut msg = config;
                if !msg.is_empty() && !msg.ends_with('\n') {
                    msg.push('\n');
                }
                let _ = write_stdout_safe(&msg);
            }
            Ok(0)
        }
        HookAction::Install(flags) => {
            let chosen = flags.to_target();
            if (flags.interactive || args.interactive || chosen.is_none()) && ui.can_interact() {
                return tui::run_hook_tui(repo_path, ui);
            }
            let target = chosen.ok_or(
                "specify --claude, --cursor, or --git (or run in a TTY for interactive selection)",
            )?;
            let res = integrations::install_hook(repo_path, target)?;
            if ui.json {
                print_json(&res)?;
            } else {
                let _ = write_stdout_safe(&render::render_hook_install(&res, &theme));
            }
            Ok(0)
        }
        HookAction::Run(flags) => {
            let event = flags.to_event();
            let res = integrations::run_hook_with_options(
                repo_path,
                event,
                flags.strict,
                flags.advisory,
                ui,
            )?;
            if ui.json {
                print_json(&res)?;
            } else if !res.clean && !res.message.is_empty() {
                // Blocking hooks (exit 2) MUST write to stderr so Claude Code / Cursor Stop
                // and PostToolUse hooks surface the actual report instead of "No stderr output".
                // Advisory hooks (exit 0) write to stdout.
                if res.exit_code != 0 {
                    eprint!("{}", res.message);
                    if !res.message.ends_with('\n') {
                        eprintln!();
                    }
                } else {
                    let mut msg = res.message.clone();
                    if !msg.ends_with('\n') {
                        msg.push('\n');
                    }
                    let _ = write_stdout_safe(&msg);
                }
            }
            // When clean/info-only (without --strict) and not --json: emit literally 0 bytes!
            Ok(res.exit_code)
        }
    }
}

fn cmd_scar(repo_path: &Path, ui: UiOptions, args: ScarArgs) -> Result<i32, String> {
    let repo = GitRepo::open(repo_path)?;
    let theme = ui.theme();
    match args.action {
        ScarAction::Add {
            globs,
            title,
            note,
            id,
            forbid_regex,
            require_regex,
            shared,
        } => {
            let scar_id = id.unwrap_or_else(|| scars::slugify_id(&title));
            let scar = Scar {
                id: scar_id,
                globs,
                title,
                note,
                forbid_regex,
                require_regex,
                shared,
            };
            let (saved, _) = scars::add_scar(&repo, scar.clone())?;
            if ui.json {
                print_json(&serde_json::json!({
                    "saved_path": saved.display().to_string(),
                    "scar": scar,
                }))?;
            } else if ui.agent {
                let _ = write_stdout_safe(&format!(
                    "SCAR SAVED id={} shared={} path={}\n",
                    scar.id,
                    scar.shared,
                    saved.display()
                ));
            } else {
                let all = scars::load_all_scars(&repo)?;
                let _ = write_stdout_safe(&render::render_scars_list(&all, &theme));
            }
            Ok(0)
        }
        ScarAction::List => {
            let all = scars::load_all_scars(&repo)?;
            if ui.json {
                print_json(&serde_json::json!({ "scars": all }))?;
            } else {
                let _ = write_stdout_safe(&render::render_scars_list(&all, &theme));
            }
            Ok(0)
        }
        ScarAction::Remove { id, shared } => {
            let removed = scars::remove_scar(&repo, &id, shared)?;
            if ui.json {
                print_json(&serde_json::json!({ "removed": removed, "id": id, "shared": shared }))?;
            } else if ui.agent {
                let _ = write_stdout_safe(&format!("SCAR REMOVED id={id} removed={removed}\n"));
            } else {
                let _ = write_stdout_safe(&format!(
                    "  {}\n",
                    if removed {
                        format!("removed scar `{id}`")
                    } else {
                        format!("no scar matched `{id}`")
                    }
                ));
            }
            Ok(0)
        }
        ScarAction::Match { paths } => {
            let all = scars::load_all_scars(&repo)?;
            let norm: Vec<String> = paths.iter().map(|p| normalize_git_path(p)).collect();
            let matched = scars::match_scars(&all, &norm);
            if ui.json {
                print_json(&serde_json::json!({ "paths": norm, "matched_scars": matched }))?;
            } else {
                let _ = write_stdout_safe(&render::render_scars_matched(&matched, &theme));
            }
            Ok(0)
        }
    }
}
