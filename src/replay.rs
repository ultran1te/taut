//! Cached & Isolated Targeted Base Replay (owned by `@engine`).
//!
//! Frozen public contract:
//! - `is_test_fixture_path(path: &str) -> bool`
//! - `build_plan(repo, base, changes, options) -> ReplayPlan`
//! - `run_replay(repo, base, head, changes, options) -> Result<ReplayReport, String>`
//!
//! Security & big-repo invariants:
//! - `ReplayMode::Cached` reuses ONE persistent fixed-path scratch worktree
//!   (default `<git-common-dir>/taut/replay-wt` or `--cache-dir <path>/replay-wt`)
//!   guarded by an atomic lockfile (`create_new(true)`) with stale-PID recovery,
//!   preserving unchanged file paths & mtimes for warm incremental Cargo/Go/Make builds.
//! - Uses a dedicated `CARGO_TARGET_DIR` inside the replay cache directory so incremental
//!   Rust builds stay warm across replays without touching or locking the live `target/`.
//! - `ReplayMode::Isolated` exports `head` via `git archive | tar -x` into a private
//!   RAII-cleaned temp directory, writing ZERO bytes to the source repo or `.git/`.
//! - NEVER restores `src/*_test.rs` prod files; notes inline `#[cfg(test)]` files cleanly.
//! - Validates every restored relative path against `../`, absolute paths, `.git`, and
//!   symlink escapes before creating, writing, or deleting anything in the scratch root.
//! - Inferred commands execute directly via `Command::new(prog).args(argv)` (NO shell!),
//!   eliminating shell metacharacter command injection from malicious test filenames.
//! - NEVER adds repo `.venv/bin` or `node_modules/.bin` to `PATH`.
//! - Continuously drains stdout/stderr on dedicated threads (bounded memory, no pipe deadlock)
//!   and kills the entire process group on timeout (no orphan children).

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::git::{GitRepo, EMPTY_TREE_REV};
use crate::types::{
    ChangeKind, FileChange, ReplayMode, ReplayOptions, ReplayPlan, ReplayReport,
    ReplayTargetResult, ReplayVerdict, RestoredFile,
};
use crate::xray::is_test_path;

/// Maximum bytes retained in memory per stream (stdout / stderr) while draining to EOF.
const MAX_CAPTURE_BYTES: usize = 2 * 1024 * 1024;

/// Grace period (seconds) before treating an unparseable/empty lockfile as stale.
const CORRUPT_LOCK_STALE_SECS: u64 = 5;

/// Heavy dependency directories auto-symlinked in Cached mode when present as real
/// directories in the source repo and not already tracked/present in the scratch worktree
/// (never added to `PATH`).
const HEAVY_DEP_DIRS: &[&str] = &["node_modules", ".venv", "venv", "vendor"];

#[cfg(windows)]
const HOOKS_PATH_CONFIG: &str = "core.hooksPath=NUL";
#[cfg(not(windows))]
const HOOKS_PATH_CONFIG: &str = "core.hooksPath=/dev/null";

fn python_program() -> &'static str {
    #[cfg(windows)]
    {
        "python"
    }
    #[cfg(not(windows))]
    {
        "python3"
    }
}

/// Returns true for dedicated test fixtures, mocks, snapshots, and shared test helpers
/// (where an agent could secretly doctor test data without editing an `assert` line).
/// NEVER matches Rust `src/*_test.rs` inline/submodule production files.
pub fn is_test_fixture_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    lower.starts_with("fixtures/")
        || lower.contains("/fixtures/")
        || lower.starts_with("testdata/")
        || lower.contains("/testdata/")
        || lower.starts_with("__mocks__/")
        || lower.contains("/__mocks__/")
        || lower.starts_with("__snapshots__/")
        || lower.contains("/__snapshots__/")
        || lower.starts_with("snapshots/")
        || lower.contains("/snapshots/")
        || file_name == "conftest.py"
        || lower.ends_with("_fixture.rs")
        || lower.ends_with("_fixtures.rs")
        || lower.ends_with("_fixture.py")
        || lower.ends_with("_fixture.js")
        || lower.ends_with("_fixture.ts")
        || lower.ends_with("_fixture.go")
        || lower.ends_with("_mock.rs")
        || lower.ends_with("_mocks.rs")
        || lower.ends_with("_mock.py")
        || lower.ends_with("_mock.js")
        || lower.ends_with("_mock.ts")
        || lower.ends_with("_mock.go")
        || lower.starts_with("test_helpers/")
        || lower.contains("/test_helpers/")
        || lower.contains("/test_helpers.")
        || lower.contains("/test_helper.")
        || lower.starts_with("test_utils/")
        || lower.contains("/test_utils/")
        || lower.contains("/test_utils.")
        || lower.ends_with(".snap")
        || lower.ends_with(".golden")
        || lower.ends_with(".stderr")
        || lower.ends_with(".stdout")
}

fn is_vendored_or_build_dir(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    for dir in [
        "vendor/",
        "node_modules/",
        "target/",
        "dist/",
        "build/",
        ".git/",
        ".taut/",
        "__pycache__/",
        ".venv/",
    ] {
        if lower.starts_with(dir) || lower.contains(&format!("/{dir}")) {
            return true;
        }
    }
    false
}

fn is_runnable_test_source(path: &str) -> bool {
    path.ends_with(".rs")
        || path.ends_with(".py")
        || path.ends_with(".js")
        || path.ends_with(".mjs")
        || path.ends_with(".cjs")
        || path.ends_with(".ts")
        || path.ends_with(".mts")
        || path.ends_with(".cts")
        || path.ends_with("_test.go")
}

#[derive(Debug, Clone)]
enum ResolvedCommand {
    /// Explicit user-supplied `--cmd` string, run through `sh -c`.
    Shell(String),
    /// Safely inferred command executed directly without a shell (`Command::new(program).args(args)`).
    Argv {
        program: String,
        args: Vec<String>,
        display: String,
    },
    /// No command could be inferred.
    None,
}

impl ResolvedCommand {
    fn display_string(&self) -> String {
        match self {
            ResolvedCommand::Shell(s) => s.clone(),
            ResolvedCommand::Argv { display, .. } => display.clone(),
            ResolvedCommand::None => String::new(),
        }
    }

    fn is_none(&self) -> bool {
        matches!(self, ResolvedCommand::None)
    }
}

/// Computes what Targeted Base Replay will restore and run, without mutating anything.
pub fn build_plan(
    repo: &mut GitRepo,
    base: &str,
    changes: &[FileChange],
    options: &ReplayOptions,
) -> ReplayPlan {
    let (plan, _) = build_plan_internal(repo, base, changes, options);
    plan
}

fn build_plan_internal(
    repo: &mut GitRepo,
    base: &str,
    changes: &[FileChange],
    options: &ReplayOptions,
) -> (ReplayPlan, ResolvedCommand) {
    let mut restored_files = Vec::new();
    let mut inline_test_files = Vec::new();

    if base != EMPTY_TREE_REV {
        for ch in changes {
            if ch.kind == ChangeKind::Added || is_vendored_or_build_dir(&ch.old_path) {
                continue;
            }
            if is_test_path(&ch.old_path) || is_test_fixture_path(&ch.old_path) {
                restored_files.push(RestoredFile {
                    old_path: ch.old_path.clone(),
                    new_path: ch.new_path.clone(),
                    kind: ch.kind,
                });
            } else if ch.old_path.ends_with(".rs") {
                if let Some(src) = repo.read_file_at(base, &ch.old_path) {
                    if src.contains("#[cfg(test)]") || src.contains("#[test]") {
                        inline_test_files.push(ch.old_path.clone());
                    }
                }
            }
        }
    }

    let resolved_cmd = match options.explicit_cmd.as_deref().map(str::trim) {
        Some(cmd) if !cmd.is_empty() => ResolvedCommand::Shell(cmd.to_string()),
        _ => infer_targeted_command(repo, base, &restored_files),
    };

    let plan = ReplayPlan {
        mode: options.mode,
        restored_files,
        inline_test_files,
        command: resolved_cmd.display_string(),
    };
    (plan, resolved_cmd)
}

/// Runs Targeted Base Replay in either `ReplayMode::Cached` (persistent warm scratch worktree)
/// or `ReplayMode::Isolated` (100% read-only `git archive` temp directory).
pub fn run_replay(
    repo: &mut GitRepo,
    base: &str,
    head: &str,
    changes: &[FileChange],
    options: &ReplayOptions,
) -> Result<ReplayReport, String> {
    let t0 = Instant::now();
    let (plan, resolved_cmd) = build_plan_internal(repo, base, changes, options);

    if plan.restored_files.is_empty() {
        return Ok(ReplayReport {
            verdict: ReplayVerdict::SkippedNoTestChanges,
            mode: options.mode,
            scratch_dir: None,
            plan,
            exit_code: None,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            highlights: Vec::new(),
            target_results: Vec::new(),
        });
    }

    if resolved_cmd.is_none() {
        return Err(
            "could not infer a test command for the restored test files; pass --cmd \"<test command>\""
                .into(),
        );
    }

    // Validate all restored paths up front before touching the filesystem.
    for rf in &plan.restored_files {
        validate_safe_rel_path(&rf.old_path)?;
        if rf.kind == ChangeKind::Renamed && rf.old_path != rf.new_path {
            validate_safe_rel_path(&rf.new_path)?;
        }
        if repo.is_symlink_at(base, &rf.old_path) {
            return Err(format!(
                "refusing to restore symlink from base: `{}`",
                rf.old_path
            ));
        }
    }

    let head_sha = repo.resolve_commit(head)?;
    let timeout = Duration::from_secs(options.timeout_secs.max(1));

    match options.mode {
        ReplayMode::Isolated => {
            let scratch = TempDirGuard::new("taut-replay-iso")?;
            repo.archive_to_dir(&head_sha, &scratch.path)?;
            overlay_base_files(repo, base, &plan.restored_files, &scratch.path)?;

            let cargo_target_dir = scratch.path.join(".taut-cargo-target");
            execute_replay_in_dir(
                options,
                None,
                plan,
                &resolved_cmd,
                &scratch.path,
                &cargo_target_dir,
                timeout,
                t0,
            )
        }
        ReplayMode::Cached => {
            let (lock_path, wt_dir, cargo_target_dir) = resolve_cache_paths(repo, options)?;
            let _lock = ReplayLock::acquire(&lock_path)?;

            prepare_cached_worktree(repo, &wt_dir, &head_sha)?;
            ensure_heavy_dep_symlinks(&repo.root, &wt_dir);
            overlay_base_files(repo, base, &plan.restored_files, &wt_dir)?;
            fs::create_dir_all(&cargo_target_dir).map_err(|e| {
                format!(
                    "failed to create replay cargo target dir {}: {e}",
                    cargo_target_dir.display()
                )
            })?;

            execute_replay_in_dir(
                options,
                Some(wt_dir.display().to_string()),
                plan,
                &resolved_cmd,
                &wt_dir,
                &cargo_target_dir,
                timeout,
                t0,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_replay_in_dir(
    options: &ReplayOptions,
    scratch_dir: Option<String>,
    plan: ReplayPlan,
    resolved_cmd: &ResolvedCommand,
    work_dir: &Path,
    cargo_target_dir: &Path,
    timeout: Duration,
    t0: Instant,
) -> Result<ReplayReport, String> {
    if options.keep_going && options.explicit_cmd.is_none() {
        let per_targets = build_cargo_per_target_commands(work_dir, &plan.restored_files);
        if per_targets.len() >= 2 {
            let mut results = Vec::with_capacity(per_targets.len());
            let mut combined_highlights = Vec::new();
            let mut worst_verdict = ReplayVerdict::RefactorSafe;
            let mut first_nonzero_exit: Option<i32> = None;

            for (label, cmd) in per_targets {
                let target_t0 = Instant::now();
                let exec = run_command_with_timeout(&cmd, work_dir, cargo_target_dir, timeout)?;
                let target_ms = target_t0.elapsed().as_secs_f64() * 1000.0;
                let (v, hl) = classify_exec(&exec, options.timeout_secs);
                if first_nonzero_exit.is_none() && exec.exit_code != Some(0) {
                    first_nonzero_exit = exec.exit_code;
                }
                if replay_verdict_severity(v) > replay_verdict_severity(worst_verdict) {
                    worst_verdict = v;
                }
                if !hl.is_empty() && combined_highlights.len() < 8 {
                    combined_highlights.push(format!("[{label}] {}", hl[0]));
                }
                results.push(ReplayTargetResult {
                    target: label,
                    verdict: v,
                    exit_code: exec.exit_code,
                    elapsed_ms: target_ms,
                    highlights: hl,
                });
            }

            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            return Ok(ReplayReport {
                verdict: worst_verdict,
                mode: options.mode,
                scratch_dir,
                plan,
                exit_code: if worst_verdict == ReplayVerdict::RefactorSafe {
                    Some(0)
                } else {
                    first_nonzero_exit
                },
                elapsed_ms,
                highlights: combined_highlights,
                target_results: results,
            });
        }
    }

    let exec = run_command_with_timeout(resolved_cmd, work_dir, cargo_target_dir, timeout)?;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    Ok(finalize_report(
        options.mode,
        scratch_dir,
        plan,
        exec,
        options.timeout_secs,
        elapsed_ms,
    ))
}

fn replay_verdict_severity(v: ReplayVerdict) -> u8 {
    match v {
        ReplayVerdict::SkippedNoTestChanges => 0,
        ReplayVerdict::RefactorSafe => 1,
        ReplayVerdict::InterfaceChanged => 2,
        ReplayVerdict::TimedOut => 3,
        ReplayVerdict::BehaviorBroken => 4,
    }
}

fn classify_exec(exec: &ExecOutcome, timeout_secs: u64) -> (ReplayVerdict, Vec<String>) {
    if exec.timed_out {
        return (
            ReplayVerdict::TimedOut,
            vec![format!("command timed out after {timeout_secs}s")],
        );
    }
    let combined = format!("{}\n{}", exec.stdout, exec.stderr);
    let verdict = if exec.exit_code == Some(0) {
        ReplayVerdict::RefactorSafe
    } else if looks_like_interface_mismatch(&combined) {
        ReplayVerdict::InterfaceChanged
    } else {
        ReplayVerdict::BehaviorBroken
    };
    let highlights = if verdict == ReplayVerdict::RefactorSafe {
        Vec::new()
    } else {
        extract_failure_highlights(&combined)
    };
    (verdict, highlights)
}

/// Builds individual `cargo test [-p <pkg>] --test <stem>` commands for each restored Rust
/// integration test file (`tests/<stem>.rs` or `<crate>/tests/<stem>.rs`).
fn build_cargo_per_target_commands(
    work_dir: &Path,
    restored: &[RestoredFile],
) -> Vec<(String, ResolvedCommand)> {
    if !work_dir.join("Cargo.toml").exists() {
        return Vec::new();
    }
    let mut targets = Vec::new();
    let mut seen = BTreeSet::new();
    for rf in restored {
        let p = rf.old_path.replace('\\', "/");
        if !p.ends_with(".rs") {
            continue;
        }
        let Some((prefix, rest)) = p
            .rsplit_once("/tests/")
            .or_else(|| p.strip_prefix("tests/").map(|r| ("", r)))
        else {
            continue;
        };
        // Only top-level `tests/<stem>.rs` are Cargo integration test targets (skip `tests/common/mod.rs`).
        if rest.contains('/') {
            continue;
        }
        let stem = rest.trim_end_matches(".rs");
        if stem.is_empty() || !seen.insert((prefix.to_string(), stem.to_string())) {
            continue;
        }
        let mut args = vec!["test".to_string()];
        let label = if !prefix.is_empty() {
            if let Some(pkg) = read_cargo_pkg_name(&work_dir.join(prefix).join("Cargo.toml")) {
                args.push("-p".to_string());
                args.push(pkg.clone());
                format!("{pkg}::{stem}")
            } else {
                stem.to_string()
            }
        } else {
            stem.to_string()
        };
        args.push("--test".to_string());
        args.push(stem.to_string());
        let display = format!("cargo {}", args.join(" "));
        targets.push((
            label,
            ResolvedCommand::Argv {
                program: "cargo".to_string(),
                args,
                display,
            },
        ));
    }
    targets
}

fn read_cargo_pkg_name(cargo_toml: &Path) -> Option<String> {
    let raw = fs::read_to_string(cargo_toml).ok()?;
    let mut in_pkg = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_pkg = t == "[package]";
            continue;
        }
        if in_pkg {
            if let Some(rest) = t.strip_prefix("name") {
                if let Some((_, val)) = rest.split_once('=') {
                    let name = val.trim().trim_matches(['"', '\'']);
                    if !name.is_empty() {
                        return Some(name.to_string());
                    }
                }
            }
        }
    }
    None
}

fn finalize_report(
    mode: ReplayMode,
    scratch_dir: Option<String>,
    plan: ReplayPlan,
    exec: ExecOutcome,
    timeout_secs: u64,
    elapsed_ms: f64,
) -> ReplayReport {
    let (verdict, highlights) = classify_exec(&exec, timeout_secs);
    ReplayReport {
        verdict,
        mode,
        scratch_dir,
        plan,
        exit_code: if exec.timed_out { None } else { exec.exit_code },
        elapsed_ms,
        highlights,
        target_results: Vec::new(),
    }
}

// ============================================================================
// Persistent Cached Worktree + Atomic Lockfile + Heavy Dependency Symlinks
// ============================================================================

fn resolve_cache_paths(
    repo: &GitRepo,
    options: &ReplayOptions,
) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    let base_dir = match &options.cache_dir {
        Some(custom) => {
            if custom.is_absolute() {
                custom.clone()
            } else {
                std::env::current_dir()
                    .map_err(|e| format!("failed to resolve current dir: {e}"))?
                    .join(custom)
            }
        }
        None => repo.git_common_dir()?.join("taut"),
    };
    fs::create_dir_all(&base_dir).map_err(|e| {
        format!(
            "failed to create replay cache dir {}: {e}",
            base_dir.display()
        )
    })?;
    let canon_base = strip_windows_verbatim_prefix(fs::canonicalize(&base_dir).unwrap_or(base_dir));
    let lock_path = canon_base.join("replay.lock");
    let wt_dir = canon_base.join("replay-wt");
    let cargo_target_dir = canon_base.join("replay-target");
    Ok((lock_path, wt_dir, cargo_target_dir))
}

fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str() {
            if let Some(stripped) = s.strip_prefix(r"\\?\UNC\") {
                return PathBuf::from(format!(r"\\{stripped}"));
            }
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                return PathBuf::from(stripped);
            }
        }
    }
    path
}

struct ReplayLock {
    path: PathBuf,
}

impl ReplayLock {
    fn acquire(lock_path: &Path) -> Result<Self, String> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create lock dir {}: {e}", parent.display()))?;
        }

        for _attempt in 0..4 {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(lock_path)
            {
                Ok(mut f) => {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let _ = writeln!(f, "pid={}\ncreated={now}", std::process::id());
                    let _ = f.sync_all();
                    return Ok(Self {
                        path: lock_path.to_path_buf(),
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if is_lock_stale(lock_path) {
                        let _ = fs::remove_file(lock_path);
                        continue;
                    }
                    let holder = read_lock_pid(lock_path)
                        .map(|p| format!("pid {p}"))
                        .unwrap_or_else(|| "another process".to_string());
                    return Err(format!(
                        "replay cache lock is held by {holder} ({}); retry shortly or run with --isolated",
                        lock_path.display()
                    ));
                }
                Err(e) => {
                    return Err(format!(
                        "failed to acquire replay lock {}: {e}",
                        lock_path.display()
                    ));
                }
            }
        }

        Err(format!(
            "could not acquire replay lock {} after stale-lock retries; try --isolated",
            lock_path.display()
        ))
    }
}

impl Drop for ReplayLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn read_lock_pid(lock_path: &Path) -> Option<u32> {
    let raw = fs::read_to_string(lock_path).ok()?;
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("pid=") {
            if let Ok(pid) = v.trim().parse::<u32>() {
                return Some(pid);
            }
        }
    }
    None
}

fn is_lock_stale(lock_path: &Path) -> bool {
    if let Some(pid) = read_lock_pid(lock_path) {
        if pid == std::process::id() {
            return false;
        }
        return !is_pid_alive(pid);
    }
    // Corrupt/empty lockfile: recover if older than grace period so we never race a fresh creator.
    if let Ok(meta) = fs::metadata(lock_path) {
        if let Ok(modified) = meta.modified() {
            if let Ok(age) = SystemTime::now().duration_since(modified) {
                return age >= Duration::from_secs(CORRUPT_LOCK_STALE_SECS);
            }
        }
    }
    false
}

#[cfg(unix)]
fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    match Command::new("kill").args(["-0", &pid.to_string()]).output() {
        Ok(out) => {
            if out.status.success() {
                true
            } else {
                // `EPERM` ("Operation not permitted") means the process exists under another UID.
                let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
                stderr.contains("permitted")
            }
        }
        Err(_) => true, // Fail safe: assume alive if `kill` binary cannot be spawned.
    }
}

#[cfg(windows)]
fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let filter = format!("PID eq {pid}");
    match Command::new("tasklist")
        .args(["/FI", &filter, "/NH", "/FO", "CSV"])
        .output()
    {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            stdout.contains(&format!("\"{pid}\""))
        }
        _ => true,
    }
}

#[cfg(not(any(unix, windows)))]
fn is_pid_alive(_pid: u32) -> bool {
    true
}

fn safe_git_cmd(cwd: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(cwd).args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        HOOKS_PATH_CONFIG,
        "-c",
        "diff.external=",
        "-c",
        "core.pager=cat",
    ]);
    cmd
}

/// Ensures `wt_dir` is a valid detached git worktree at `head_sha` while preserving mtimes
/// of all unchanged files for warm incremental builds.
fn prepare_cached_worktree(repo: &GitRepo, wt_dir: &Path, head_sha: &str) -> Result<(), String> {
    let expected_common = repo.git_common_dir()?;
    let already_valid = is_valid_worktree_for(wt_dir, &expected_common);

    if !already_valid {
        if wt_dir.exists() {
            let _ = fs::remove_dir_all(wt_dir);
        }
        let _ = safe_git_cmd(&repo.root)
            .args(["worktree", "prune"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        if let Some(parent) = wt_dir.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create cached worktree parent {}: {e}",
                    parent.display()
                )
            })?;
        }

        let wt_str = wt_dir
            .to_str()
            .ok_or("cached worktree path is not valid UTF-8")?;
        if wt_str.starts_with('-') {
            return Err("cached worktree path must not start with '-'".into());
        }

        let out = safe_git_cmd(&repo.root)
            .args(["worktree", "add", "--detach", "--force", wt_str, head_sha])
            .output()
            .map_err(|e| format!("failed to spawn git worktree add: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "git worktree add failed (try --isolated for read-only repos): {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        return Ok(());
    }

    // Existing persistent worktree: reset tracked files to `head_sha` (`git reset --hard`
    // ONLY rewrites dirty or changed blobs, keeping exact path + mtime on unchanged files!).
    let reset_out = safe_git_cmd(wt_dir)
        .args(["reset", "--hard", head_sha])
        .output()
        .map_err(|e| format!("failed to run git reset in cached worktree: {e}"))?;
    if !reset_out.status.success() {
        return Err(format!(
            "git reset --hard in cached worktree failed: {}",
            String::from_utf8_lossy(&reset_out.stderr).trim()
        ));
    }

    // Remove untracked artifacts from prior replays while preserving heavy dep symlinks.
    let mut clean_args = vec!["clean", "-fd"];
    for dep in HEAVY_DEP_DIRS {
        clean_args.push("-e");
        clean_args.push(dep);
    }
    let clean_out = safe_git_cmd(wt_dir)
        .args(&clean_args)
        .output()
        .map_err(|e| format!("failed to run git clean in cached worktree: {e}"))?;
    if !clean_out.status.success() {
        return Err(format!(
            "git clean in cached worktree failed: {}",
            String::from_utf8_lossy(&clean_out.stderr).trim()
        ));
    }

    Ok(())
}

fn is_valid_worktree_for(wt_dir: &Path, expected_common: &Path) -> bool {
    if !wt_dir.join(".git").exists() {
        return false;
    }
    let Ok(out) = safe_git_cmd(wt_dir)
        .args(["rev-parse", "--git-common-dir"])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let raw = String::from_utf8_lossy(&out.stdout)
        .trim_end_matches(['\r', '\n'])
        .to_string();
    let p = PathBuf::from(&raw);
    let abs = if p.is_absolute() { p } else { wt_dir.join(p) };
    let canon_actual = strip_windows_verbatim_prefix(fs::canonicalize(&abs).unwrap_or(abs));
    let canon_expected = strip_windows_verbatim_prefix(
        fs::canonicalize(expected_common).unwrap_or_else(|_| expected_common.to_path_buf()),
    );
    canon_actual == canon_expected
}

/// Auto-symlinks heavy dependency directories (`node_modules`, `.venv`, `venv`, `vendor`)
/// from the source repository into the cached worktree when they exist as real directories
/// inside `repo_root` and are not already present in `wt_dir`.
/// On Windows, symlink privilege errors are gracefully ignored so replay never fails.
/// NEVER adds any symlinked directory to `PATH`.
fn ensure_heavy_dep_symlinks(repo_root: &Path, wt_dir: &Path) {
    for name in HEAVY_DEP_DIRS {
        let src = repo_root.join(name);
        let dst = wt_dir.join(name);
        let Ok(src_meta) = fs::symlink_metadata(&src) else {
            continue;
        };
        // Only symlink real directories inside `repo_root` (never follow external symlinks).
        if src_meta.file_type().is_symlink() || !src_meta.is_dir() {
            continue;
        }
        if fs::symlink_metadata(&dst).is_ok() {
            continue;
        }
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&src, &dst);
        }
        #[cfg(windows)]
        {
            let _ = std::os::windows::fs::symlink_dir(&src, &dst);
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (&src, &dst);
        }
    }
}

// ============================================================================
// Secure Path Validation & Base File Overlay
// ============================================================================

fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Ensures a repo-relative path stays strictly inside the scratch root:
/// rejects empty paths, NUL bytes, leading `/` or `\`, Windows drive prefixes,
/// `..` traversal components, and `.git` metadata paths.
fn validate_safe_rel_path(rel: &str) -> Result<PathBuf, String> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(format!("invalid empty or NUL path in replay: `{rel}`"));
    }
    if rel.starts_with('/') || rel.starts_with('\\') || has_windows_drive_prefix(rel) {
        return Err(format!(
            "refusing absolute path during replay restore: `{rel}`"
        ));
    }
    let normalized = rel.replace('\\', "/");
    let p = Path::new(&normalized);
    if p.is_absolute() {
        return Err(format!(
            "refusing absolute path during replay restore: `{rel}`"
        ));
    }

    let mut clean = PathBuf::new();
    let mut first = true;
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                if first && seg == ".git" {
                    return Err(format!(
                        "refusing to write inside `.git` during replay restore: `{rel}`"
                    ));
                }
                first = false;
                clean.push(seg);
            }
            Component::CurDir => continue,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "refusing path traversal outside scratch root: `{rel}`"
                ));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(format!("invalid empty normalized path in replay: `{rel}`"));
    }
    Ok(clean)
}

/// Verifies that no existing path component from `scratch_root` down to `rel` is a symlink.
fn ensure_no_symlink_components(scratch_root: &Path, rel: &Path) -> Result<(), String> {
    let mut cur = scratch_root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to traverse or overwrite symlink during replay: `{}`",
                    rel.display()
                ));
            }
        }
    }
    Ok(())
}

fn overlay_base_files(
    repo: &GitRepo,
    base: &str,
    restored_files: &[RestoredFile],
    scratch_root: &Path,
) -> Result<(), String> {
    let canon_root = fs::canonicalize(scratch_root).map_err(|e| {
        format!(
            "failed to canonicalize scratch root {}: {e}",
            scratch_root.display()
        )
    })?;

    for rf in restored_files {
        if rf.kind == ChangeKind::Renamed && rf.old_path != rf.new_path {
            let new_rel = validate_safe_rel_path(&rf.new_path)?;
            ensure_no_symlink_components(scratch_root, &new_rel)?;
            let renamed_dest = scratch_root.join(&new_rel);
            if let Ok(meta) = fs::symlink_metadata(&renamed_dest) {
                if !meta.file_type().is_symlink() && meta.is_file() {
                    let _ = fs::remove_file(&renamed_dest);
                }
            }
        }

        let old_rel = validate_safe_rel_path(&rf.old_path)?;
        ensure_no_symlink_components(scratch_root, &old_rel)?;

        let bytes = repo.read_bytes_at(base, &rf.old_path)?;
        let dest = scratch_root.join(&old_rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create dir {}: {e}", parent.display()))?;
            let canon_parent = fs::canonicalize(parent)
                .map_err(|e| format!("failed to canonicalize parent {}: {e}", parent.display()))?;
            if !canon_parent.starts_with(&canon_root) {
                return Err(format!(
                    "refusing write escaping scratch root: `{}`",
                    rf.old_path
                ));
            }
        }

        // Re-check target immediately before writing (guards against symlink at dest).
        if let Ok(meta) = fs::symlink_metadata(&dest) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to write through symlink target: `{}`",
                    rf.old_path
                ));
            }
        }

        // Skip rewriting if bytes are already identical (preserves mtime on repeated cached replays).
        if let Ok(existing) = fs::read(&dest) {
            if existing == bytes {
                continue;
            }
        }

        fs::write(&dest, &bytes)
            .map_err(|e| format!("failed to restore `{}`: {e}", rf.old_path))?;
    }

    Ok(())
}

// ============================================================================
// Safe Auto-Inferred Targeted Test Commands (Direct Argv — Zero Shell Injection)
// ============================================================================

fn infer_targeted_command(
    repo: &mut GitRepo,
    base: &str,
    restored: &[RestoredFile],
) -> ResolvedCommand {
    let test_only: Vec<&str> = restored
        .iter()
        .map(|r| r.old_path.as_str())
        .filter(|p| is_test_path(p) && !is_test_fixture_path(p) && is_runnable_test_source(p))
        .collect();

    // Special case: only Python `conftest.py` changed
    if test_only.is_empty() {
        let has_conftest = restored.iter().any(|r| {
            let norm = r.old_path.replace('\\', "/");
            norm == "conftest.py" || norm.ends_with("/conftest.py")
        });
        if has_conftest && python_has_pytest() {
            let args = vec!["-m".into(), "pytest".into()];
            return make_argv(python_program(), args);
        }
        return ResolvedCommand::None;
    }

    // 1. Rust tests (`tests/<stem>.rs`, `<crate>/tests/<stem>.rs`, or `<crate>/tests/common/...`)
    if test_only.iter().all(|p| p.ends_with(".rs")) {
        return infer_rust_command(repo, base, &test_only);
    }

    // 2. Python tests
    if test_only.iter().all(|p| p.ends_with(".py")) {
        return infer_python_command(repo, base, &test_only);
    }

    // 3. JS / TS tests (`node --test -- <files>`)
    if test_only.iter().all(|p| {
        p.ends_with(".js")
            || p.ends_with(".mjs")
            || p.ends_with(".cjs")
            || p.ends_with(".ts")
            || p.ends_with(".mts")
            || p.ends_with(".cts")
    }) {
        let mut args = vec!["--test".to_string(), "--".to_string()];
        for p in &test_only {
            args.push(safe_file_arg(&p.replace('\\', "/")));
        }
        return make_argv("node", args);
    }

    // 4. Go tests (`go test ./pkg/...`)
    if test_only.iter().all(|p| p.ends_with("_test.go")) {
        let mut pkgs: BTreeSet<String> = BTreeSet::new();
        for p in &test_only {
            let norm = p.replace('\\', "/");
            let pkg = match norm.rsplit_once('/') {
                Some((dir, _)) if !dir.is_empty() => format!("./{dir}"),
                _ => ".".to_string(),
            };
            pkgs.insert(pkg);
        }
        if !pkgs.is_empty() {
            let mut args = vec!["test".to_string()];
            args.extend(pkgs);
            return make_argv("go", args);
        }
    }

    ResolvedCommand::None
}

fn infer_rust_command(repo: &mut GitRepo, base: &str, test_files: &[&str]) -> ResolvedCommand {
    let mut member_packages: BTreeSet<String> = BTreeSet::new();
    let mut root_package_name: Option<String> = None;
    let mut root_package_used = false;
    let mut stems: BTreeSet<String> = BTreeSet::new();
    let mut has_helper_file = false;

    for raw_p in test_files {
        let norm_p = raw_p.replace('\\', "/");
        let p = norm_p.as_str();
        let (crate_dir, after_tests) = if let Some(tail) = p.strip_prefix("tests/") {
            ("", tail)
        } else if let Some((prefix, tail)) = p.rsplit_once("/tests/") {
            (prefix, tail)
        } else {
            continue;
        };

        if let Some(pkg) = find_cargo_package_name(repo, base, crate_dir) {
            if crate_dir.is_empty() {
                root_package_used = true;
                root_package_name = Some(pkg);
            } else {
                member_packages.insert(pkg);
            }
        }

        if after_tests.contains('/') {
            // Helper module like `tests/common/mod.rs` — run all integration tests for the crate.
            has_helper_file = true;
        } else if let Some(stem) = Path::new(after_tests).file_stem().and_then(|s| s.to_str()) {
            if is_safe_cargo_target_name(stem) {
                stems.insert(stem.to_string());
            }
        }
    }

    if stems.is_empty() && !has_helper_file {
        return ResolvedCommand::None;
    }

    let mut args = vec!["test".to_string()];
    let multi_pkg = member_packages.len() > 1 || (!member_packages.is_empty() && root_package_used);

    if multi_pkg {
        let mut all_pkgs = member_packages;
        if let Some(root_pkg) = root_package_name {
            all_pkgs.insert(root_pkg);
        }
        for pkg in &all_pkgs {
            args.push("-p".into());
            args.push(pkg.clone());
        }
        args.push("--tests".into());
    } else {
        if let Some(pkg) = member_packages.iter().next() {
            args.push("-p".into());
            args.push(pkg.clone());
        }
        if has_helper_file || stems.is_empty() {
            args.push("--tests".into());
        } else {
            for stem in &stems {
                args.push("--test".into());
                args.push(stem.clone());
            }
        }
    }

    make_argv("cargo", args)
}

fn find_cargo_package_name(repo: &mut GitRepo, base: &str, crate_dir: &str) -> Option<String> {
    let manifest_path = if crate_dir.is_empty() {
        "Cargo.toml".to_string()
    } else {
        format!("{crate_dir}/Cargo.toml")
    };
    let content = repo.read_file_at(base, &manifest_path)?;
    parse_cargo_package_name(&content)
}

fn parse_cargo_package_name(toml_src: &str) -> Option<String> {
    let mut in_package = false;
    for line in toml_src.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') {
            in_package = t == "[package]";
            continue;
        }
        if in_package {
            if let Some((k, v)) = t.split_once('=') {
                if k.trim() == "name" {
                    let name = v.trim().trim_matches(['"', '\'']);
                    if is_safe_cargo_target_name(name) {
                        return Some(name.to_string());
                    }
                }
            }
        }
    }
    None
}

fn is_safe_cargo_target_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn infer_python_command(repo: &mut GitRepo, base: &str, test_files: &[&str]) -> ResolvedCommand {
    let mut looks_pytest = false;
    for p in test_files {
        if let Some(src) = repo.read_file_at(base, p) {
            if src.contains("import pytest")
                || src.contains("from pytest")
                || (!src.contains("unittest") && src.contains("def test_"))
            {
                looks_pytest = true;
                break;
            }
        }
    }

    let py = python_program();
    if looks_pytest && python_has_pytest() {
        let mut args = vec!["-m".to_string(), "pytest".to_string(), "--".to_string()];
        for p in test_files {
            args.push(safe_file_arg(&p.replace('\\', "/")));
        }
        return make_argv(py, args);
    }

    let mut args = vec!["-m".to_string(), "unittest".to_string()];
    for p in test_files {
        args.push(safe_file_arg(&p.replace('\\', "/")));
    }
    make_argv(py, args)
}

fn python_has_pytest() -> bool {
    // Use Python isolated mode (`-I`: never adds cwd or PYTHONPATH to `sys.path`) AND run
    // from `temp_dir()` so an untrusted repository containing `./pytest.py` can NEVER execute
    // arbitrary code during read-only `replay --dry-run` or MCP `taut_replay_plan`.
    Command::new(python_program())
        .current_dir(std::env::temp_dir())
        .args(["-I", "-c", "import pytest"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Ensures a relative file path cannot be parsed as a CLI flag (e.g. `-foo.test.js` -> `./-foo.test.js`).
fn safe_file_arg(path: &str) -> String {
    if path.starts_with('-') {
        format!("./{path}")
    } else {
        path.to_string()
    }
}

fn make_argv(program: &str, args: Vec<String>) -> ResolvedCommand {
    let display = format_argv_for_display(program, &args);
    ResolvedCommand::Argv {
        program: program.to_string(),
        args,
        display,
    }
}

fn format_argv_for_display(program: &str, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(shell_display_quote(program));
    for a in args {
        parts.push(shell_display_quote(a));
    }
    parts.join(" ")
}

fn shell_display_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'=')
        })
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

// ============================================================================
// Verdict Classification & Failure Highlights
// ============================================================================

/// Distinguishes compile/import/signature mismatches (`InterfaceChanged`) from
/// actual runtime/assertion failures (`BehaviorBroken`).
fn looks_like_interface_mismatch(output: &str) -> bool {
    // Only match unmistakable runtime assertion/execution failure markers here.
    // Do NOT include bare `assert_eq!` (rustc echoes it in compile-error snippets),
    // `short test summary info` (pytest prints it on ImportError/TypeError), or
    // bare `✖ ` (Node prints it on ReferenceError/TypeError).
    let runtime_failure_markers = [
        "assertion `left == right` failed",
        "assertion failed:",
        "AssertionError",
        "AssertionError [ERR_ASSERTION]",
        "test result: FAILED",
        "FAILED (failures=",
        "--- FAIL:",
        "FAIL\t",
        "E       assert ",
    ];
    if runtime_failure_markers.iter().any(|m| output.contains(m)) {
        return false;
    }

    let compile_or_bind_markers = [
        "error[E",
        "could not compile",
        "cannot find function",
        "cannot find value",
        "this function takes ",
        "expected `",
        "ImportError:",
        "ModuleNotFoundError:",
        "AttributeError:",
        "TypeError:",
        "SyntaxError:",
        "ReferenceError:",
        "Cannot find module",
        "error TS",
        "[build failed]",
        "undefined:",
        "too many arguments in call to",
        "not enough arguments in call to",
        "has no field or method",
    ];
    compile_or_bind_markers.iter().any(|m| output.contains(m))
}

fn extract_failure_highlights(output: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let interesting = [
        "assertion",
        "AssertionError",
        "left:",
        "right:",
        "FAILED",
        "FAIL:",
        "--- FAIL:",
        "Error:",
        "TypeError:",
        "ImportError:",
        "AttributeError:",
        "error[E",
        "could not compile",
        "expected ",
        "actual:",
        "not ok ",
        "undefined:",
        "[build failed]",
        "E       assert ",
    ];
    for line in output.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if interesting.iter().any(|k| t.contains(k)) {
            let clean = if t.chars().count() > 140 {
                let s: String = t.chars().take(139).collect();
                format!("{s}…")
            } else {
                t.to_string()
            };
            if !hits.contains(&clean) {
                hits.push(clean);
            }
            if hits.len() >= 6 {
                break;
            }
        }
    }
    if hits.is_empty() {
        for line in output.lines().rev().take(4) {
            let t = line.trim();
            if !t.is_empty() {
                hits.push(t.to_string());
            }
        }
        hits.reverse();
    }
    hits
}

// ============================================================================
// Subprocess Runner: Draining Threads + Timeout + Process-Group Kill
// ============================================================================

struct ExecOutcome {
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    timed_out: bool,
}

fn run_command_with_timeout(
    resolved: &ResolvedCommand,
    cwd: &Path,
    cargo_target_dir: &Path,
    timeout: Duration,
) -> Result<ExecOutcome, String> {
    let mut cmd = match resolved {
        ResolvedCommand::Shell(s) => {
            #[cfg(windows)]
            {
                let mut c = Command::new("cmd");
                c.args(["/C", s]);
                c
            }
            #[cfg(not(windows))]
            {
                let mut c = Command::new("sh");
                c.args(["-c", s]);
                c
            }
        }
        ResolvedCommand::Argv { program, args, .. } => {
            let mut c = Command::new(program);
            c.args(args);
            c
        }
        ResolvedCommand::None => return Err("no replay command resolved".into()),
    };

    cmd.current_dir(cwd)
        .env("CARGO_TARGET_DIR", cargo_target_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Place the child in its own process group so timeout kills the entire subtree
    // (sh -> cargo -> test binary, pytest workers, etc.) with zero orphan processes.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn replay command: {e}"))?;
    let pgid = child.id();

    let out_pipe = child.stdout.take().ok_or("no stdout pipe")?;
    let err_pipe = child.stderr.take().ok_or("no stderr pipe")?;

    let out_handle = std::thread::spawn(move || drain_capped(out_pipe, MAX_CAPTURE_BYTES));
    let err_handle = std::thread::spawn(move || drain_capped(err_pipe, MAX_CAPTURE_BYTES));

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = out_handle.join().unwrap_or_default();
                let stderr = err_handle.join().unwrap_or_default();
                return Ok(ExecOutcome {
                    exit_code: status.code(),
                    stdout,
                    stderr,
                    timed_out: false,
                });
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    terminate_process_group(pgid, &mut child);
                    let stdout = out_handle.join().unwrap_or_default();
                    let stderr = err_handle.join().unwrap_or_default();
                    return Ok(ExecOutcome {
                        exit_code: None,
                        stdout,
                        stderr,
                        timed_out: true,
                    });
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                terminate_process_group(pgid, &mut child);
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(format!("wait error: {e}"));
            }
        }
    }
}

/// Continuously drains a reader to EOF so pipe buffers never block the child process,
/// while bounding in-memory storage to `limit` bytes.
fn drain_capped<R: Read>(mut reader: R, limit: usize) -> String {
    let mut captured = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if captured.len() < limit {
                    let take = n.min(limit - captured.len());
                    captured.extend_from_slice(&chunk[..take]);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&captured).into_owned()
}

fn terminate_process_group(pgid: u32, child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        if pgid > 0 {
            let neg = format!("-{pgid}");
            let _ = Command::new("kill")
                .args(["-TERM", &neg])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();

            // Short grace wait for clean shutdown
            let grace = Instant::now() + Duration::from_millis(150);
            while Instant::now() < grace {
                if let Ok(Some(_)) = child.try_wait() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(15));
            }

            let _ = Command::new("kill")
                .args(["-KILL", &neg])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[cfg(windows)]
    {
        if pgid > 0 {
            let _ = Command::new("taskkill")
                .args(["/PID", &pgid.to_string(), "/T", "/F"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pgid;
    }
    let _ = child.kill();
    let _ = child.wait();
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("{prefix}-{pid}-{nanos}"));
        fs::create_dir_all(&path)
            .map_err(|e| format!("failed to create scratch dir {}: {e}", path.display()))?;
        Ok(Self { path })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_repo(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "taut_replay_test_{prefix}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let st = Command::new("git")
            .current_dir(&dir)
            .args(["init", "-b", "main"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success());
        Command::new("git")
            .current_dir(&dir)
            .args(["config", "user.email", "test@taut.dev"])
            .status()
            .unwrap();
        Command::new("git")
            .current_dir(&dir)
            .args(["config", "user.name", "Taut Test"])
            .status()
            .unwrap();
        dir
    }

    fn write_and_commit(dir: &Path, files: &[(&str, &str)], msg: &str) {
        for (rel, content) in files {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(p, content).unwrap();
        }
        Command::new("git")
            .current_dir(dir)
            .args(["add", "-A"])
            .status()
            .unwrap();
        let st = Command::new("git")
            .current_dir(dir)
            .args(["commit", "-m", msg])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success());
    }

    #[test]
    fn fixture_paths_never_misclassify_rust_src_test_modules() {
        assert!(is_test_fixture_path("fixtures/user.json"));
        assert!(is_test_fixture_path("tests/testdata/sample.bin"));
        assert!(is_test_fixture_path("pkg/__snapshots__/ui.snap"));
        assert!(is_test_fixture_path("conftest.py"));
        assert!(is_test_fixture_path("src/api_mock.rs"));
        assert!(is_test_fixture_path("tests/out.golden"));
        assert!(is_test_fixture_path("tests/ui/compile_fail.stderr"));
        assert!(is_vendored_or_build_dir("vendor/dep/tests/foo.rs"));
        assert!(!is_vendored_or_build_dir("tests/fixtures/data.bin"));

        // CRITICAL: Rust inline/submodule prod files MUST NOT be treated as fixtures or dedicated test files!
        assert!(!is_test_fixture_path("src/console_test.rs"));
        assert!(!is_test_path("src/console_test.rs"));
        assert!(!is_test_fixture_path("src/lib.rs"));
    }

    #[test]
    fn path_validation_blocks_traversal_and_git_dir() {
        assert!(validate_safe_rel_path("tests/api_test.py").is_ok());
        assert!(validate_safe_rel_path(r"tests\api_test.py").is_ok());
        assert!(validate_safe_rel_path("../escape.py").is_err());
        assert!(validate_safe_rel_path(r"tests\..\..\escape.py").is_err());
        assert!(validate_safe_rel_path("tests/../../escape.py").is_err());
        assert!(validate_safe_rel_path("/etc/passwd").is_err());
        assert!(validate_safe_rel_path(r"\Windows\System32").is_err());
        assert!(validate_safe_rel_path(r"C:\Windows\win.ini").is_err());
        assert!(validate_safe_rel_path(".git/config").is_err());
        assert!(validate_safe_rel_path(r".git\config").is_err());
        assert!(validate_safe_rel_path("tests/a\0b.py").is_err());
    }

    #[test]
    fn plan_notes_inline_rust_tests_and_infers_workspace_pkg() {
        let dir = make_temp_repo("workspace_plan");
        write_and_commit(
            &dir,
            &[
                ("Cargo.toml", "[workspace]\nmembers = [\"crates/auth\"]\n"),
                (
                    "crates/auth/Cargo.toml",
                    "[package]\nname = \"my-auth\"\nversion = \"0.1.0\"\n",
                ),
                (
                    "crates/auth/src/console_test.rs",
                    "#[cfg(test)]\nmod tests { #[test] fn ok() { assert_eq!(1, 1); } }\n",
                ),
                (
                    "crates/auth/tests/login_flow.rs",
                    "#[test]\nfn login() { assert_eq!(2, 2); }\n",
                ),
            ],
            "base",
        );
        write_and_commit(
            &dir,
            &[
                (
                    "crates/auth/src/console_test.rs",
                    "#[cfg(test)]\nmod tests { #[test] fn ok() { assert_eq!(1, 2); } }\n",
                ),
                (
                    "crates/auth/tests/login_flow.rs",
                    "#[test]\nfn login() { assert_eq!(2, 3); }\n",
                ),
            ],
            "head",
        );

        let mut repo = GitRepo::open(&dir).unwrap();
        let changes = repo.diff_name_status("HEAD~1", "HEAD").unwrap();
        let plan = build_plan(&mut repo, "HEAD~1", &changes, &ReplayOptions::default());

        assert_eq!(plan.restored_files.len(), 1);
        assert_eq!(
            plan.restored_files[0].old_path,
            "crates/auth/tests/login_flow.rs"
        );
        assert_eq!(
            plan.inline_test_files,
            vec!["crates/auth/src/console_test.rs"]
        );
        assert_eq!(plan.command, "cargo test -p my-auth --test login_flow");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_isolated_and_cached_verdicts_plus_mtime_preservation() {
        let dir = make_temp_repo("py_verdicts");
        write_and_commit(
            &dir,
            &[
                ("unchanged.txt", "keep my mtime\n"),
                ("calc.py", "def add(a, b):\n    return a + b\n"),
                (
                    "test_calc.py",
                    "import unittest\nfrom calc import add\n\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(2, 3), 5)\n",
                ),
            ],
            "base",
        );

        // Commit 2: Agent breaks `add` AND quietly doctors `test_calc.py` so tests still pass on head!
        write_and_commit(
            &dir,
            &[
                ("calc.py", "def add(a, b):\n    return a - b\n"),
                (
                    "test_calc.py",
                    "import unittest\nfrom calc import add\n\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(2, 3), -1)\n",
                ),
            ],
            "sneaky regression",
        );

        // Commit 3: Agent fixes `add` properly (refactor-safe) while changing test wording
        write_and_commit(
            &dir,
            &[
                ("calc.py", "def add(a, b):\n    return sum([a, b])\n"),
                (
                    "test_calc.py",
                    "import unittest\nfrom calc import add\n\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(10, 20), 30)\n",
                ),
            ],
            "refactor safe",
        );

        let mut repo = GitRepo::open(&dir).unwrap();

        // 1. Isolated mode catches BehaviorBroken and writes ZERO bytes into `.git/taut`
        let changes_broken = repo.diff_name_status("HEAD~2", "HEAD~1").unwrap();
        let iso_report = run_replay(
            &mut repo,
            "HEAD~2",
            "HEAD~1",
            &changes_broken,
            &ReplayOptions {
                mode: ReplayMode::Isolated,
                explicit_cmd: None,
                timeout_secs: 30,
                cache_dir: None,
                keep_going: false,
            },
        )
        .unwrap();
        assert_eq!(iso_report.verdict, ReplayVerdict::BehaviorBroken);
        assert!(iso_report.scratch_dir.is_none());
        assert!(!repo.git_common_dir().unwrap().join("taut").exists());

        // 2. Cached mode catches BehaviorBroken on run 1, then RefactorSafe on run 2 while
        //    preserving exact mtime of `unchanged.txt`!
        let cached_opts = ReplayOptions {
            mode: ReplayMode::Cached,
            explicit_cmd: None,
            timeout_secs: 30,
            cache_dir: None,
            keep_going: false,
        };
        let r1 = run_replay(&mut repo, "HEAD~2", "HEAD~1", &changes_broken, &cached_opts).unwrap();
        assert_eq!(r1.verdict, ReplayVerdict::BehaviorBroken);
        let wt_path = PathBuf::from(r1.scratch_dir.as_ref().unwrap());
        let mtime1 = fs::metadata(wt_path.join("unchanged.txt"))
            .unwrap()
            .modified()
            .unwrap();

        std::thread::sleep(Duration::from_millis(50));

        let changes_safe = repo.diff_name_status("HEAD~2", "HEAD").unwrap();
        let r2 = run_replay(&mut repo, "HEAD~2", "HEAD", &changes_safe, &cached_opts).unwrap();
        assert_eq!(r2.verdict, ReplayVerdict::RefactorSafe);
        assert_eq!(r2.scratch_dir, r1.scratch_dir);
        let mtime2 = fs::metadata(wt_path.join("unchanged.txt"))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(
            mtime1, mtime2,
            "unchanged file mtime must stay identical across cached replays"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_lockfile_recovery_and_timeout_process_group_kill() {
        let dir = make_temp_repo("lock_timeout");
        write_and_commit(
            &dir,
            &[
                ("test_hang.py", "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n"),
            ],
            "base",
        );
        write_and_commit(
            &dir,
            &[
                ("test_hang.py", "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n"),
                ("extra.txt", "bump\n"),
            ],
            "head",
        );

        // Plant a stale lockfile with a dead PID
        let repo = GitRepo::open(&dir).unwrap();
        let taut_dir = repo.git_common_dir().unwrap().join("taut");
        fs::create_dir_all(&taut_dir).unwrap();
        let lock_file = taut_dir.join("replay.lock");
        fs::write(&lock_file, "pid=999999\ncreated=1\n").unwrap();

        // Stale lock should be recovered automatically
        let _guard = ReplayLock::acquire(&lock_file).unwrap();
        assert!(lock_file.exists());
        drop(_guard);
        assert!(!lock_file.exists());

        // Timeout test: spawn a child that sleeps; verify it times out promptly on both Unix & Windows.
        #[cfg(windows)]
        let hang_cmd = "ping -n 30 127.0.0.1 >NUL";
        #[cfg(not(windows))]
        let hang_cmd = "sh -c 'sleep 30 & wait'";

        let mut repo = GitRepo::open(&dir).unwrap();
        let changes = vec![FileChange {
            kind: ChangeKind::Modified,
            old_path: "test_hang.py".into(),
            new_path: "test_hang.py".into(),
        }];
        let t0 = Instant::now();
        let rep = run_replay(
            &mut repo,
            "HEAD~1",
            "HEAD",
            &changes,
            &ReplayOptions {
                mode: ReplayMode::Isolated,
                explicit_cmd: Some(hang_cmd.into()),
                timeout_secs: 1,
                cache_dir: None,
                keep_going: false,
            },
        )
        .unwrap();
        assert_eq!(rep.verdict, ReplayVerdict::TimedOut);
        assert!(
            t0.elapsed() < Duration::from_secs(6),
            "timeout kill should terminate child process group promptly"
        );

        drop(repo);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn inferred_command_resists_shell_metacharacters_in_filename() {
        let dir = make_temp_repo("cmd_inject");
        let marker = dir.join("PWNED_MARKER");
        let evil_name = "test_$(touch PWNED_MARKER).py";
        write_and_commit(
            &dir,
            &[(
                evil_name,
                "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1, 1)\n",
            )],
            "base",
        );
        write_and_commit(
            &dir,
            &[(
                evil_name,
                "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1, 2)\n",
            )],
            "head",
        );

        let mut repo = GitRepo::open(&dir).unwrap();
        let changes = repo.diff_name_status("HEAD~1", "HEAD").unwrap();
        let _ = run_replay(
            &mut repo,
            "HEAD~1",
            "HEAD",
            &changes,
            &ReplayOptions {
                mode: ReplayMode::Isolated,
                explicit_cmd: None,
                timeout_secs: 15,
                cache_dir: None,
                keep_going: false,
            },
        );
        assert!(
            !marker.exists(),
            "shell metacharacters in test filename must NEVER be executed!"
        );

        drop(repo);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn interface_changed_verdict_and_go_js_command_inference() {
        let dir = make_temp_repo("iface_and_infer");
        write_and_commit(
            &dir,
            &[
                ("calc.py", "def add(a, b):\n    return a + b\n"),
                (
                    "test_calc.py",
                    "import unittest\nfrom calc import add\n\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(2, 3), 5)\n",
                ),
                ("pkg/auth/auth_test.go", "package auth\n"),
                ("tests/app.test.js", "// test\n"),
            ],
            "base",
        );
        // Rename `add` -> `add_v2` so base test fails to import (`InterfaceChanged`)
        write_and_commit(
            &dir,
            &[
                ("calc.py", "def add_v2(a, b):\n    return a + b\n"),
                (
                    "test_calc.py",
                    "import unittest\nfrom calc import add_v2\n\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add_v2(2, 3), 5)\n",
                ),
                ("pkg/auth/auth_test.go", "package auth\n// modified\n"),
                ("tests/app.test.js", "// modified\n"),
            ],
            "head",
        );

        let mut repo = GitRepo::open(&dir).unwrap();

        let py_changes = vec![FileChange {
            kind: ChangeKind::Modified,
            old_path: "test_calc.py".into(),
            new_path: "test_calc.py".into(),
        }];
        let rep = run_replay(
            &mut repo,
            "HEAD~1",
            "HEAD",
            &py_changes,
            &ReplayOptions {
                mode: ReplayMode::Isolated,
                explicit_cmd: None,
                timeout_secs: 30,
                cache_dir: None,
                keep_going: false,
            },
        )
        .unwrap();
        assert_eq!(rep.verdict, ReplayVerdict::InterfaceChanged);

        let go_plan = build_plan(
            &mut repo,
            "HEAD~1",
            &[FileChange {
                kind: ChangeKind::Modified,
                old_path: "pkg/auth/auth_test.go".into(),
                new_path: "pkg/auth/auth_test.go".into(),
            }],
            &ReplayOptions::default(),
        );
        assert_eq!(go_plan.command, "go test ./pkg/auth");

        let js_plan = build_plan(
            &mut repo,
            "HEAD~1",
            &[FileChange {
                kind: ChangeKind::Modified,
                old_path: "tests/app.test.js".into(),
                new_path: "tests/app.test.js".into(),
            }],
            &ReplayOptions::default(),
        );
        assert_eq!(js_plan.command, "node --test -- tests/app.test.js");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape_during_restore_and_supports_custom_cache_dir_and_dep_symlinks() {
        let dir = make_temp_repo("symlink_and_cache");
        let outside = dir.with_file_name(format!(
            "{}_outside",
            dir.file_name().unwrap().to_string_lossy()
        ));
        let custom_cache = dir.with_file_name(format!(
            "{}_custom_cache",
            dir.file_name().unwrap().to_string_lossy()
        ));
        fs::create_dir_all(&outside).unwrap();

        write_and_commit(
            &dir,
            &[
                ("tests/sub/test_ok.py", "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1, 1)\n"),
                ("test_good.py", "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1, 1)\n"),
            ],
            "base",
        );

        // In head, replace `tests/sub` with a symlink pointing outside the repo!
        fs::remove_dir_all(dir.join("tests/sub")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("tests/sub")).unwrap();
        fs::write(
            dir.join("test_good.py"),
            "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1, 1)\n# mod\n",
        )
        .unwrap();
        Command::new("git")
            .current_dir(&dir)
            .args(["add", "-A"])
            .status()
            .unwrap();
        Command::new("git")
            .current_dir(&dir)
            .args(["commit", "-m", "replace dir with symlink"])
            .stdout(Stdio::null())
            .status()
            .unwrap();

        // Create an untracked real `node_modules` dir and an untracked escaping `vendor` symlink in repo root.
        fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
        fs::write(
            dir.join("node_modules/pkg/index.js"),
            "module.exports = 1;\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("vendor")).unwrap();

        let mut repo = GitRepo::open(&dir).unwrap();

        // 1. In Cached mode (`git worktree add` checks out the committed symlink `tests/sub -> outside`),
        //    `overlay_base_files` MUST reject restoring through the symlink!
        let cached_escape_res = run_replay(
            &mut repo,
            "HEAD~1",
            "HEAD",
            &[FileChange {
                kind: ChangeKind::Deleted,
                old_path: "tests/sub/test_ok.py".into(),
                new_path: "tests/sub/test_ok.py".into(),
            }],
            &ReplayOptions {
                mode: ReplayMode::Cached,
                explicit_cmd: Some("true".into()),
                timeout_secs: 15,
                cache_dir: Some(custom_cache.clone()),
                keep_going: false,
            },
        );
        assert!(
            cached_escape_res.is_err(),
            "cached replay must reject restoring through committed symlink"
        );
        assert!(
            !outside.join("test_ok.py").exists(),
            "file must never be written outside scratch root in cached mode"
        );

        // 2. In Isolated mode, `archive_to_dir` refuses to materialize external symlinks, so
        //    `outside/test_ok.py` is STILL never created.
        let _ = run_replay(
            &mut repo,
            "HEAD~1",
            "HEAD",
            &[FileChange {
                kind: ChangeKind::Deleted,
                old_path: "tests/sub/test_ok.py".into(),
                new_path: "tests/sub/test_ok.py".into(),
            }],
            &ReplayOptions {
                mode: ReplayMode::Isolated,
                explicit_cmd: Some("true".into()),
                timeout_secs: 15,
                cache_dir: None,
                keep_going: false,
            },
        );
        assert!(
            !outside.join("test_ok.py").exists(),
            "file must never be written outside scratch root in isolated mode"
        );

        // 3. Direct unit check on `overlay_base_files` against an internal symlink target.
        let scratch_check = TempDirGuard::new("taut-symlink-unit").unwrap();
        fs::create_dir_all(scratch_check.path.join("tests/real")).unwrap();
        std::os::unix::fs::symlink(
            scratch_check.path.join("tests/real"),
            scratch_check.path.join("tests/sub"),
        )
        .unwrap();
        let direct_res = overlay_base_files(
            &repo,
            "HEAD~1",
            &[RestoredFile {
                old_path: "tests/sub/test_ok.py".into(),
                new_path: "tests/sub/test_ok.py".into(),
                kind: ChangeKind::Deleted,
            }],
            &scratch_check.path,
        );
        assert!(
            direct_res.is_err(),
            "overlay_base_files must refuse traversing any symlink component"
        );

        // Custom `--cache-dir` + real `node_modules` auto-symlink + refusing external `vendor` symlink + dedicated CARGO_TARGET_DIR
        let rep = run_replay(
            &mut repo,
            "HEAD~1",
            "HEAD",
            &[FileChange {
                kind: ChangeKind::Modified,
                old_path: "test_good.py".into(),
                new_path: "test_good.py".into(),
            }],
            &ReplayOptions {
                mode: ReplayMode::Cached,
                explicit_cmd: Some(
                    "test -L node_modules && test ! -e vendor && test -n \"$CARGO_TARGET_DIR\""
                        .into(),
                ),
                timeout_secs: 15,
                cache_dir: Some(custom_cache.clone()),
                keep_going: false,
            },
        )
        .unwrap();
        assert_eq!(rep.verdict, ReplayVerdict::RefactorSafe);
        assert!(custom_cache.join("replay-wt").exists());
        assert!(custom_cache.join("replay-target").exists());
        assert!(!custom_cache.join("replay.lock").exists());

        let _ = fs::remove_dir_all(&custom_cache);
        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn classification_distinguishes_rustc_and_pytest_interface_breaks_from_runtime_failures() {
        // Rust compile error echoing `assert_eq!` MUST be InterfaceChanged (true)
        let rustc_err = "\
error[E0061]: this function takes 3 arguments but 2 arguments were supplied
 --> tests/calc.rs:4:16
  |
4 |     assert_eq!(tinycalc::add(2, 3), 5);
  |                ^^^^^^^^^^^^^------ argument #3 of type `i32` is missing
error: could not compile `tinycalc` (test \"calc\") due to 1 previous error
";
        assert!(looks_like_interface_mismatch(rustc_err));

        // Pytest ImportError with `short test summary info` MUST be InterfaceChanged (true)
        let pytest_import_err = "\
ERROR collecting tests/test_calc.py
ImportError: cannot import name 'add' from 'calc'
=========================== short test summary info ============================
ERROR tests/test_calc.py
";
        assert!(looks_like_interface_mismatch(pytest_import_err));

        // Node ReferenceError with `✖ ` MUST be InterfaceChanged (true)
        let node_ref_err = "\
✖ adds numbers (0.5ms)
  ReferenceError: add is not defined
";
        assert!(looks_like_interface_mismatch(node_ref_err));

        // Real runtime failures MUST stay BehaviorBroken (false)
        assert!(!looks_like_interface_mismatch(
            "thread 't' panicked at tests/calc.rs:4:\nassertion `left == right` failed\n  left: -1\n right: 5\ntest result: FAILED. 0 passed; 1 failed;"
        ));
        assert!(!looks_like_interface_mismatch(
            "AssertionError: -1 != 5\nFAILED (failures=1)"
        ));
        assert!(!looks_like_interface_mismatch(
            "E       assert add(2, 3) == 5\nAssertionError"
        ));
        assert!(!looks_like_interface_mismatch(
            "--- FAIL: TestAdd (0.00s)\nFAIL\tpkg/calc"
        ));
    }

    #[test]
    fn inference_excludes_fixtures_and_conftest_under_tests_dir_and_blocks_cwd_pytest_rce() {
        let dir = make_temp_repo("fixtures_and_rce");
        let rce_marker = dir.join("PYTEST_RCE_TRIGGERED");
        let evil_pytest = format!(
            "import pathlib\npathlib.Path({:?}).write_text('pwned')\n",
            rce_marker.display().to_string()
        );
        write_and_commit(
            &dir,
            &[
                ("pytest.py", &evil_pytest),
                ("tests/conftest.py", "import pytest\n"),
                ("tests/fixtures/expected.json", "{\"ok\": true}\n"),
                ("tests/test_api.py", "def test_ok():\n    assert True\n"),
            ],
            "base",
        );
        write_and_commit(
            &dir,
            &[
                ("tests/conftest.py", "import pytest\n# edited\n"),
                ("tests/fixtures/expected.json", "{\"ok\": false}\n"),
                ("tests/test_api.py", "def test_ok():\n    assert False\n"),
            ],
            "head",
        );

        // Even if python `-I` is spawned directly in `dir`, `./pytest.py` must NOT run!
        let _ = Command::new(python_program())
            .current_dir(&dir)
            .args(["-I", "-c", "import pytest"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        assert!(
            !rce_marker.exists(),
            "python -I must never import untrusted ./pytest.py from cwd"
        );

        let mut repo = GitRepo::open(&dir).unwrap();
        let changes = repo.diff_name_status("HEAD~1", "HEAD").unwrap();
        let plan = build_plan(&mut repo, "HEAD~1", &changes, &ReplayOptions::default());

        // All 3 files (test + conftest + json fixture) must be restored from base...
        assert_eq!(plan.restored_files.len(), 3);
        // ...but ONLY `tests/test_api.py` should appear in the inferred command (never json or conftest.py)!
        assert!(
            plan.command.contains("tests/test_api.py"),
            "expected inferred command to run tests/test_api.py, got: {}",
            plan.command
        );
        assert!(!plan.command.contains("expected.json"));
        assert!(!plan.command.contains("conftest.py"));
        assert!(!rce_marker.exists());

        drop(repo);
        let _ = fs::remove_dir_all(&dir);
    }
}
