//! Per-worktree untracked & inline unbypassable Lanes (owned by `@engine`).
//!
//! Frozen public contract:
//! - `lane_file_path(repo) -> Result<PathBuf, String>`
//! - `save_lane(repo, lane) -> Result<PathBuf, String>`
//! - `load_lane(repo) -> Result<Option<LaneConfig>, String>`
//! - `clear_lane(repo) -> Result<bool, String>`
//! - `check_files(lane, paths) -> Vec<LaneViolation>`
//! - `matches_glob(path, pattern) -> bool`

use std::fs;
use std::path::PathBuf;

use crate::git::GitRepo;
use crate::types::{LaneConfig, LaneViolation, ViolationReason};

/// Reason tag recorded when a path attempts to escape the repository root (`../`, `/abs`, NUL).
const TRAVERSAL_FORBID_PATTERN: &str = "<path-traversal>";

/// Path to this worktree's private untracked lane file (`<git-dir>/taut/lane.conf`).
/// Each git worktree gets its own separate `<git-dir>`, so parallel agents never conflict
/// and the file is never committed to the repository.
pub fn lane_file_path(repo: &GitRepo) -> Result<PathBuf, String> {
    Ok(repo.git_dir()?.join("taut").join("lane.conf"))
}

/// Persists `lane` to `<git-dir>/taut/lane.conf` for the current worktree.
pub fn save_lane(repo: &GitRepo, lane: &LaneConfig) -> Result<PathBuf, String> {
    let path = lane_file_path(repo)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write lane config through symlink: {}",
                path.display()
            ));
        }
    }
    let content = serialize_lane_config(lane)?;
    fs::write(&path, content).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    Ok(path)
}

/// Loads the saved lane for this worktree, or `Ok(None)` if no non-empty lane is configured.
pub fn load_lane(repo: &GitRepo) -> Result<Option<LaneConfig>, String> {
    let path = lane_file_path(repo)?;
    if !path.exists() {
        return Ok(None);
    }
    let raw =
        fs::read_to_string(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let cfg = parse_lane_config(&raw);
    if cfg.is_empty() {
        Ok(None)
    } else {
        Ok(Some(cfg))
    }
}

/// Removes the saved lane file for this worktree. Returns `true` if a file existed and was removed.
pub fn clear_lane(repo: &GitRepo) -> Result<bool, String> {
    let path = lane_file_path(repo)?;
    if fs::symlink_metadata(&path).is_ok() {
        fs::remove_file(&path).map_err(|e| format!("failed to remove {}: {e}", path.display()))?;
        Ok(true)
    } else {
        Ok(false)
    }
}

fn serialize_lane_config(lane: &LaneConfig) -> Result<String, String> {
    let mut out = String::new();
    if let Some(note) = &lane.note {
        let clean = note.replace(['\r', '\n'], " ");
        out.push_str(&format!("note={clean}\n"));
    }
    for a in &lane.allow {
        if a.contains('\n') || a.contains('\r') || a.contains('\0') {
            return Err(format!("invalid allow pattern (control characters): `{a}`"));
        }
        let trimmed = a.trim();
        if !trimmed.is_empty() {
            out.push_str(&format!("allow={trimmed}\n"));
        }
    }
    for f in &lane.forbid {
        if f.contains('\n') || f.contains('\r') || f.contains('\0') {
            return Err(format!(
                "invalid forbid pattern (control characters): `{f}`"
            ));
        }
        let trimmed = f.trim();
        if !trimmed.is_empty() {
            out.push_str(&format!("forbid={trimmed}\n"));
        }
    }
    Ok(out)
}

fn parse_lane_config(raw: &str) -> LaneConfig {
    let mut cfg = LaneConfig::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(v) = t.strip_prefix("note=") {
            let n = v.trim();
            if !n.is_empty() {
                cfg.note = Some(n.to_string());
            }
        } else if let Some(v) = t.strip_prefix("allow=") {
            let p = v.trim();
            if !p.is_empty() {
                cfg.allow.push(p.to_string());
            }
        } else if let Some(v) = t.strip_prefix("forbid=") {
            let p = v.trim();
            if !p.is_empty() {
                cfg.forbid.push(p.to_string());
            }
        }
    }
    cfg
}

/// Result of normalizing a repo-relative file path.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NormalizedPath {
    /// Clean POSIX repo-relative path strictly inside the repository root.
    InRepo(String),
    /// Path attempted to escape the repository root (`../`, leading `/`, Windows drive, or NUL).
    EscapesRepo,
}

/// Normalizes slashes (`\` -> `/`), strips `./`, collapses `//`, and resolves internal `..` segments.
/// Any path that escapes above the repository root or uses an absolute/drive prefix is rejected
/// as `NormalizedPath::EscapesRepo`.
fn normalize_repo_path(raw: &str) -> NormalizedPath {
    if raw.is_empty() || raw.contains('\0') {
        return NormalizedPath::EscapesRepo;
    }
    let slash = raw.replace('\\', "/");
    if slash.starts_with('/') || has_windows_drive_prefix(&slash) {
        return NormalizedPath::EscapesRepo;
    }

    let mut stack: Vec<&str> = Vec::new();
    for seg in slash.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                if stack.pop().is_none() {
                    return NormalizedPath::EscapesRepo;
                }
            }
            other => stack.push(other),
        }
    }

    if stack.is_empty() {
        NormalizedPath::EscapesRepo
    } else {
        NormalizedPath::InRepo(stack.join("/"))
    }
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Normalizes a glob pattern into segments, returning `None` for empty or root-escaping patterns.
/// A leading `/` is treated as a repository-root anchor (just like `.gitignore`), while
/// Windows drive prefixes, NUL bytes, and `..` escaping above root are rejected.
/// A trailing `/` is represented as an appended `"**"` segment so `src/auth/` matches
/// `src/auth` and everything under `src/auth/...` uniformly.
fn normalize_glob_pattern(raw: &str) -> Option<Vec<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let slash_owned = trimmed.replace('\\', "/");
    if has_windows_drive_prefix(&slash_owned) {
        return None;
    }
    let is_dir_prefix = slash_owned.ends_with('/');
    let slash = slash_owned.trim_start_matches('/');
    if slash.is_empty() {
        return None;
    }

    let mut segs: Vec<String> = Vec::new();
    for seg in slash.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                segs.pop()?;
            }
            "**" => {
                // Collapse consecutive `**` segments into one to keep matching minimal.
                if segs.last().map(String::as_str) != Some("**") {
                    segs.push("**".to_string());
                }
            }
            other => segs.push(other.to_string()),
        }
    }

    if segs.is_empty() {
        return None;
    }
    if is_dir_prefix && segs.last().map(String::as_str) != Some("**") {
        segs.push("**".to_string());
    }
    Some(segs)
}

/// Evaluates a list of changed repo-relative paths against a `LaneConfig`.
///
/// Security invariants:
/// - `forbid` ALWAYS overrides `allow`, even if an `allow` pattern also matches.
/// - Every path is normalized (`\` -> `/`, `./` stripped, `a/b/../c` -> `a/c`) before matching.
/// - Any path attempting to escape the repo root (`../`, `/abs/path`, `C:\...`, NUL) is
///   ALWAYS flagged as a `Forbidden` violation and can never match an `allow` rule.
pub fn check_files(lane: &LaneConfig, paths: &[String]) -> Vec<LaneViolation> {
    let mut violations = Vec::new();
    for raw_path in paths {
        let norm = match normalize_repo_path(raw_path) {
            NormalizedPath::InRepo(p) => p,
            NormalizedPath::EscapesRepo => {
                violations.push(LaneViolation {
                    path: raw_path.clone(),
                    reason: ViolationReason::Forbidden(TRAVERSAL_FORBID_PATTERN.to_string()),
                });
                continue;
            }
        };

        if let Some(fpat) = lane.forbid.iter().find(|p| matches_glob(&norm, p)) {
            violations.push(LaneViolation {
                path: norm,
                reason: ViolationReason::Forbidden(fpat.clone()),
            });
            continue;
        }
        if !lane.allow.is_empty() && !lane.allow.iter().any(|p| matches_glob(&norm, p)) {
            violations.push(LaneViolation {
                path: norm,
                reason: ViolationReason::OutsideAllow,
            });
        }
    }
    violations
}

/// Deterministic, polynomial-time path glob matcher:
/// - Normalizes Windows `\` and POSIX `/`, `./`, and internal `..` segments
/// - Rejects paths or patterns escaping the repository root (`../`, `/abs`, NUL)
/// - Trailing `/` acts as a directory prefix (`src/auth/` matches `src/auth/a.rs` and nested files)
/// - `**` matches zero or more path segments (`crates/tts/**`, `**/assets/**`, `**/*.css`)
/// - `*` matches any chars within one segment (never `/`)
/// - `?` matches any single non-`/` char
pub fn matches_glob(path: &str, pattern: &str) -> bool {
    let NormalizedPath::InRepo(norm_path) = normalize_repo_path(path) else {
        return false;
    };
    let Some(pat_segs) = normalize_glob_pattern(pattern) else {
        return false;
    };
    let path_segs: Vec<&str> = norm_path.split('/').collect();
    match_segments_dp(&path_segs, &pat_segs)
}

/// Iterative $O(|path| \cdot |pat|)$ dynamic-programming segment matcher.
/// Immune to exponential backtracking even on adversarial patterns like `**/**/**/**`.
fn match_segments_dp(path: &[&str], pat: &[String]) -> bool {
    let n = path.len();
    let mut prev = vec![false; n + 1];
    let mut curr = vec![false; n + 1];
    prev[0] = true;

    for p_seg in pat {
        curr.fill(false);
        if p_seg == "**" {
            curr[0] = prev[0];
            for si in 1..=n {
                curr[si] = prev[si] || curr[si - 1];
            }
        } else {
            for si in 1..=n {
                if prev[si - 1] && match_wildcard_segment(path[si - 1], p_seg) {
                    curr[si] = true;
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    prev[n]
}

fn match_wildcard_segment(text: &str, pat: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pat.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_repo(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "taut_lanes_test_{prefix}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let status = Command::new("git")
            .current_dir(&dir)
            .args(["init", "-b", "main"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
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
        fs::write(dir.join("README.md"), "init\n").unwrap();
        Command::new("git")
            .current_dir(&dir)
            .args(["add", "."])
            .status()
            .unwrap();
        Command::new("git")
            .current_dir(&dir)
            .args(["commit", "-m", "init"])
            .stdout(Stdio::null())
            .status()
            .unwrap();
        dir
    }

    #[test]
    fn glob_matching_basics_and_wildcards() {
        assert!(matches_glob("src/auth/login.rs", "src/auth/"));
        assert!(matches_glob("src/auth/sub/token.rs", "src/auth/"));
        assert!(!matches_glob("src/auth_v2/login.rs", "src/auth/"));

        assert!(matches_glob("src/a/b/c.rs", "src/**/*.rs"));
        assert!(matches_glob("src/c.rs", "src/**/*.rs"));
        assert!(matches_glob("app.css", "**/*.css"));
        assert!(matches_glob("web/static/app.css", "**/*.css"));

        assert!(matches_glob("src/v1.rs", "src/v?.rs"));
        assert!(!matches_glob("src/v10.rs", "src/v?.rs"));
        assert!(!matches_glob("src/a/b.rs", "src/*.rs"));
        assert!(matches_glob("src/a.rs", "src/*.rs"));

        // Wildcard directory prefix
        assert!(matches_glob("crates/foo/src/lib.rs", "crates/*/src/"));
        assert!(!matches_glob("crates/foo/tests/lib.rs", "crates/*/src/"));

        // Leading `/` acts as repo-root anchor (like `.gitignore`), while bare `/` never matches.
        assert!(matches_glob("src/auth/x.rs", "/src/auth/**"));
        assert!(matches_glob("src/auth/x.rs", "/src/auth/"));
        assert!(!matches_glob("src/auth/x.rs", "/"));
        assert!(!matches_glob("src/auth/x.rs", "/../src/auth/**"));

        let rooted_forbid = LaneConfig {
            allow: Vec::new(),
            forbid: vec!["/src/auth/**".into()],
            note: None,
        };
        let v = check_files(
            &rooted_forbid,
            &["src/auth/x.rs".into(), "/etc/passwd".into()],
        );
        assert_eq!(v.len(), 2);
        assert_eq!(
            v[0].reason,
            ViolationReason::Forbidden("/src/auth/**".into())
        );
        assert_eq!(
            v[1].reason,
            ViolationReason::Forbidden(TRAVERSAL_FORBID_PATTERN.into())
        );
    }

    #[test]
    fn path_normalization_and_traversal_defense() {
        // Leading `./`, duplicate slashes, Windows separators, and internal `..`
        assert!(matches_glob("./src/auth/login.rs", "src/auth/"));
        assert!(matches_glob("src//auth/./login.rs", "src/auth/"));
        assert!(matches_glob(r"src\auth\login.rs", "src/auth/"));
        assert!(matches_glob("src/other/../auth/login.rs", "src/auth/"));

        // Internal `..` escaping allowed dir MUST NOT match allow!
        assert!(!matches_glob("src/auth/../secrets/key.pem", "src/auth/"));
        assert!(!matches_glob("src/auth/../../etc/passwd", "src/auth/"));

        // Root-escaping paths NEVER match any glob (even `**`)
        assert!(!matches_glob("../outside.rs", "**"));
        assert!(!matches_glob("/etc/passwd", "**"));
        assert!(!matches_glob(r"C:\Windows\win.ini", "**"));
        assert!(!matches_glob("src/a\0b.rs", "**"));

        let lane = LaneConfig {
            allow: vec!["src/auth/".into()],
            forbid: vec!["src/auth/crypto.rs".into()],
            note: None,
        };
        let violations = check_files(
            &lane,
            &[
                "./src/auth/ok.rs".into(),
                "src/auth/sub/../crypto.rs".into(),
                "src/auth/../billing/charge.rs".into(),
                "../escape.rs".into(),
                "/etc/passwd".into(),
            ],
        );
        assert_eq!(violations.len(), 4);
        assert_eq!(violations[0].path, "src/auth/crypto.rs");
        assert_eq!(
            violations[0].reason,
            ViolationReason::Forbidden("src/auth/crypto.rs".into())
        );
        assert_eq!(violations[1].path, "src/billing/charge.rs");
        assert_eq!(violations[1].reason, ViolationReason::OutsideAllow);
        assert_eq!(violations[2].path, "../escape.rs");
        assert_eq!(
            violations[2].reason,
            ViolationReason::Forbidden(TRAVERSAL_FORBID_PATTERN.into())
        );
        assert_eq!(violations[3].path, "/etc/passwd");
        assert_eq!(
            violations[3].reason,
            ViolationReason::Forbidden(TRAVERSAL_FORBID_PATTERN.into())
        );

        // Windows backslash patterns and paths behave identically to POSIX.
        let win_lane = LaneConfig {
            allow: vec![r"src\auth\**".into()],
            forbid: vec![r"\src\auth\crypto.rs".into()],
            note: None,
        };
        let win_v = check_files(
            &win_lane,
            &[
                r".\src\auth\ok.rs".into(),
                r"src\auth\sub\..\crypto.rs".into(),
                r"C:\Windows\win.ini".into(),
            ],
        );
        assert_eq!(win_v.len(), 2);
        assert_eq!(win_v[0].path, "src/auth/crypto.rs");
        assert_eq!(
            win_v[0].reason,
            ViolationReason::Forbidden(r"\src\auth\crypto.rs".into())
        );
        assert_eq!(
            win_v[1].reason,
            ViolationReason::Forbidden(TRAVERSAL_FORBID_PATTERN.into())
        );
    }

    #[test]
    fn forbid_always_beats_allow_and_traversal_caught_without_allow() {
        let lane = LaneConfig {
            allow: vec!["src/**".into()],
            forbid: vec!["**/secret*".into()],
            note: None,
        };
        let v = check_files(&lane, &["src/deep/secret_key.rs".into()]);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].reason, ViolationReason::Forbidden("**/secret*".into()));

        // Even with allow empty, root traversal is still forbidden
        let forbid_only = LaneConfig {
            allow: Vec::new(),
            forbid: vec!["deploy/".into()],
            note: None,
        };
        let v2 = check_files(&forbid_only, &["src/ok.rs".into(), "../outside.txt".into()]);
        assert_eq!(v2.len(), 1);
        assert_eq!(v2[0].path, "../outside.txt");
    }

    #[test]
    fn adversarial_repeated_double_star_is_fast() {
        let pat = "**/**/**/**/**/**/**/**/**/**/*.rs";
        let path = "a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t.txt";
        assert!(!matches_glob(path, pat));
        assert!(matches_glob("a/b/c/d/e/f/g/h/i/j/k/l.rs", pat));
    }

    #[test]
    fn save_load_clear_and_worktree_isolation() {
        let main_dir = make_temp_repo("wt_iso");
        let wt_dir = main_dir.with_file_name(format!(
            "{}_wt2",
            main_dir.file_name().unwrap().to_string_lossy()
        ));

        let status = Command::new("git")
            .current_dir(&main_dir)
            .args(["worktree", "add", "-b", "agent-b", wt_dir.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());

        let main_repo = GitRepo::open(&main_dir).unwrap();
        let wt_repo = GitRepo::open(&wt_dir).unwrap();

        let main_lane = LaneConfig {
            allow: vec!["src/a/".into()],
            forbid: vec!["deploy/".into()],
            note: Some("agent A task".into()),
        };
        let saved_main = save_lane(&main_repo, &main_lane).unwrap();
        assert!(saved_main.ends_with("taut/lane.conf"));
        assert_eq!(load_lane(&main_repo).unwrap(), Some(main_lane.clone()));
        // Secondary worktree must NOT see primary worktree's lane!
        assert_eq!(load_lane(&wt_repo).unwrap(), None);

        let wt_lane = LaneConfig {
            allow: vec!["src/b/".into()],
            forbid: Vec::new(),
            note: Some("agent B task".into()),
        };
        save_lane(&wt_repo, &wt_lane).unwrap();
        assert_eq!(load_lane(&main_repo).unwrap(), Some(main_lane));
        assert_eq!(load_lane(&wt_repo).unwrap(), Some(wt_lane));

        // Lane file must remain untracked (`git status` clean)
        assert!(main_repo.working_changed_files().unwrap().is_empty());
        assert!(wt_repo.working_changed_files().unwrap().is_empty());

        assert!(clear_lane(&main_repo).unwrap());
        assert!(!clear_lane(&main_repo).unwrap());
        assert_eq!(load_lane(&main_repo).unwrap(), None);
        assert!(load_lane(&wt_repo).unwrap().is_some());

        drop(wt_repo);
        drop(main_repo);
        let _ = fs::remove_dir_all(&wt_dir);
        let _ = fs::remove_dir_all(&main_dir);
    }
}
