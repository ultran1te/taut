//! Strictly read-only, injection-safe Git engine for taut 3.0.
//!
//! Security & reliability invariants:
//! - Every external revision is validated against flag injection (`-...`),
//!   control characters, and `cat-file --batch` protocol injection (`\n`, `\r`, `\0`).
//! - External revisions are resolved to canonical hex commit OIDs where possible,
//!   and `--` / `--end-of-options` always separate options from revisions/paths.
//! - Diff commands pass `--no-ext-diff --no-textconv` so repository config cannot
//!   execute untrusted diff drivers.
//! - NUL-delimited (`-z`) raw byte parsing is used throughout so paths with
//!   spaces, colons, quotes, or non-UTF-8 bytes never corrupt output parsing.
//! - Day-0 (0-commit) and root-commit (1-commit) repositories are handled cleanly.

use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use crate::types::{ChangeKind, CommitInfo, FileChange, WorktreeInfo};

/// Virtual base revision representing the empty tree (for Day-0 / root commits).
pub const EMPTY_TREE_REV: &str = ":EMPTY_TREE:";

/// Virtual head revision representing the current working tree on disk.
/// Rejected as an untrusted CLI rev string; only used internally when `--working`
/// or working-tree inspection is explicitly requested.
pub const WORKTREE_REV: &str = ":WORKTREE:";

/// Maximum text file size read into memory for X-Ray / Wires analysis (16 MiB).
const MAX_TEXT_BLOB_BYTES: usize = 16 * 1024 * 1024;

/// Maximum cached `(rev, path)` entries kept in a single `GitRepo` instance.
const MAX_CACHE_ENTRIES: usize = 2048;

/// Platform-appropriate null hooks path passed via `-c core.hooksPath=...`
/// so untrusted repositories never execute git hooks during read-only inspection.
#[cfg(windows)]
const HOOKS_PATH_CONFIG: &str = "core.hooksPath=NUL";
#[cfg(not(windows))]
const HOOKS_PATH_CONFIG: &str = "core.hooksPath=/dev/null";

/// Normalizes path separators to POSIX `/` for git tree/diff/lane consistency across OSes.
pub fn normalize_git_path(path: &str) -> String {
    if path.contains('\\') {
        path.replace('\\', "/")
    } else {
        path.to_string()
    }
}

fn strip_windows_verbatim_prefix(p: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let s = p.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    p
}

/// Strictly read-only handle to a git repository, with a persistent
/// `git cat-file --batch` reader so scanning hundreds of commits takes milliseconds.
pub struct GitRepo {
    pub root: PathBuf,
    cat_child: Option<Child>,
    cat_in: Option<ChildStdin>,
    cat_out: Option<BufReader<ChildStdout>>,
    cache: HashMap<(String, String), Option<String>>,
}

impl Drop for GitRepo {
    fn drop(&mut self) {
        self.reset_cat_file();
    }
}

/// Validates an untrusted git revision string before passing it to any git command.
/// Rejects empty strings, leading `-` (flag injection), leading `:` (internal sentinels
/// and pathspec/index syntax), whitespace, and control characters (including `\0`, `\r`, `\n`).
pub fn validate_rev(rev: &str) -> Result<(), String> {
    if rev.is_empty() {
        return Err("revision must not be empty".into());
    }
    if rev.starts_with('-') {
        return Err(format!("invalid revision `{rev}`: must not start with '-'"));
    }
    if rev.starts_with(':') {
        return Err(format!("invalid revision `{rev}`: must not start with ':'"));
    }
    if rev.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!(
            "invalid revision `{rev}`: contains whitespace or control characters"
        ));
    }
    Ok(())
}

fn validate_blob_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("path must not be empty".into());
    }
    if path.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err("path contains forbidden control character".into());
    }
    Ok(())
}

impl GitRepo {
    /// Opens the git repository containing `path`.
    pub fn open(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Err(format!("path does not exist: {}", path.display()));
        }
        let target_dir = if path.is_file() {
            path.parent().unwrap_or(path)
        } else {
            path
        };
        let out = Command::new("git")
            .current_dir(target_dir)
            .args([
                "-c",
                "core.fsmonitor=false",
                "-c",
                HOOKS_PATH_CONFIG,
                "-c",
                "core.pager=cat",
                "rev-parse",
                "--show-toplevel",
            ])
            .output()
            .map_err(|e| format!("failed to run git: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "not a git repository: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let root_str = String::from_utf8_lossy(&out.stdout)
            .trim_end_matches(['\r', '\n'])
            .to_string();
        if root_str.is_empty() {
            return Err("git rev-parse --show-toplevel returned empty path".into());
        }
        Ok(Self {
            root: PathBuf::from(root_str),
            cat_child: None,
            cat_in: None,
            cat_out: None,
            cache: HashMap::new(),
        })
    }

    fn git_cmd(&self) -> Command {
        let mut cmd = Command::new("git");
        cmd.current_dir(&self.root).args([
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

    fn run_git_bytes(&self, args: &[&str]) -> Result<Vec<u8>, String> {
        let out = self
            .git_cmd()
            .args(args)
            .output()
            .map_err(|e| format!("git command failed: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(out.stdout)
    }

    fn run_git(&self, args: &[&str]) -> Result<String, String> {
        let bytes = self.run_git_bytes(args)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn reset_cat_file(&mut self) {
        self.cat_in.take();
        self.cat_out.take();
        if let Some(mut child) = self.cat_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn ensure_cat_file(&mut self) -> Result<(), String> {
        if self.cat_child.is_some() {
            return Ok(());
        }
        let mut child = self
            .git_cmd()
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to spawn git cat-file: {e}"))?;
        let stdin = child.stdin.take().ok_or("no stdin on git cat-file")?;
        let stdout = child.stdout.take().ok_or("no stdout on git cat-file")?;
        self.cat_in = Some(stdin);
        self.cat_out = Some(BufReader::new(stdout));
        self.cat_child = Some(child);
        Ok(())
    }

    /// Returns true if the repository has at least one commit reachable from `HEAD`.
    pub fn has_commits(&self) -> bool {
        self.git_cmd()
            .args(["rev-parse", "--verify", "--quiet", "HEAD"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// Returns the current checked-out branch name (e.g. `"main"`), or `None` if HEAD is detached.
    pub fn current_branch(&self) -> Option<String> {
        let raw = self
            .run_git(&["symbolic-ref", "--short", "-q", "HEAD"])
            .ok()?;
        let name = raw.trim();
        if name.is_empty() {
            None
        } else {
            Some(name.to_string())
        }
    }

    /// Validates and resolves any user-supplied git revision to its canonical hex commit OID.
    pub fn resolve_commit(&self, rev: &str) -> Result<String, String> {
        validate_rev(rev)?;
        let spec = format!("{rev}^{{commit}}");
        let raw = self.run_git(&[
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &spec,
        ])?;
        let oid = raw.trim();
        if oid.is_empty() || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("could not resolve revision `{rev}` to a commit"));
        }
        Ok(oid.to_string())
    }

    /// Resolves a CLI target (`<base>..<head>`, `<base>...<head>`, `<commit>`, or `None` -> `HEAD`)
    /// into `(base_rev, head_rev, human_label)`.
    ///
    /// Root commits (with no parent) cleanly resolve `base_rev` to `EMPTY_TREE_REV`.
    pub fn resolve_range(&self, target: Option<&str>) -> Result<(String, String, String), String> {
        match target {
            Some(spec) if spec.contains("...") => {
                let (a, b) = spec.split_once("...").ok_or("invalid three-dot range")?;
                let a_rev = if a.is_empty() { "HEAD" } else { a };
                let b_rev = if b.is_empty() { "HEAD" } else { b };
                let head_sha = self.resolve_commit(b_rev)?;
                let mb = self.merge_base(a_rev, b_rev)?;
                Ok((mb, head_sha, format!("{a_rev}...{b_rev}")))
            }
            Some(spec) if spec.contains("..") => {
                let (a, b) = spec.split_once("..").ok_or("invalid range")?;
                let a_rev = if a.is_empty() { "HEAD" } else { a };
                let b_rev = if b.is_empty() { "HEAD" } else { b };
                let base_sha = self.resolve_commit(a_rev)?;
                let head_sha = self.resolve_commit(b_rev)?;
                Ok((base_sha, head_sha, format!("{a_rev}..{b_rev}")))
            }
            Some(rev) => {
                let info = self.commit_info(rev)?;
                let base = info
                    .parent
                    .clone()
                    .unwrap_or_else(|| EMPTY_TREE_REV.to_string());
                let lbl = format!("{} ({})", info.short_hash, info.subject);
                Ok((base, info.hash, lbl))
            }
            None => {
                if !self.has_commits() {
                    return Err("repository has no commits yet".into());
                }
                let info = self.commit_info("HEAD")?;
                let base = info
                    .parent
                    .clone()
                    .unwrap_or_else(|| EMPTY_TREE_REV.to_string());
                let lbl = format!("{} ({})", info.short_hash, info.subject);
                Ok((base, info.hash, lbl))
            }
        }
    }

    /// Returns this worktree's private `.git` directory (e.g. `.git` or `.git/worktrees/<name>`).
    pub fn git_dir(&self) -> Result<PathBuf, String> {
        let raw = self.run_git(&["rev-parse", "--absolute-git-dir"])?;
        Ok(strip_windows_verbatim_prefix(PathBuf::from(
            raw.trim_end_matches(['\r', '\n']),
        )))
    }

    /// Returns the shared git common directory (`.git` of the primary worktree).
    pub fn git_common_dir(&self) -> Result<PathBuf, String> {
        let raw = self.run_git(&["rev-parse", "--git-common-dir"])?;
        let trimmed = raw.trim_end_matches(['\r', '\n']);
        let path = PathBuf::from(trimmed);
        let abs = if path.is_absolute() {
            path
        } else {
            self.root.join(path)
        };
        Ok(strip_windows_verbatim_prefix(
            fs::canonicalize(&abs).unwrap_or(abs),
        ))
    }

    /// Safely resolves a repo-relative path inside `self.root` for working-tree reads.
    /// Rejects absolute paths, `..` components, and symlinks pointing outside `self.root`.
    fn resolve_safe_worktree_path(&self, rel_path: &str) -> Option<PathBuf> {
        validate_blob_path(rel_path).ok()?;
        let norm = normalize_git_path(rel_path);
        let p = Path::new(&norm);
        if p.is_absolute() || norm.starts_with('/') {
            return None;
        }
        let mut joined = self.root.clone();
        for comp in p.components() {
            match comp {
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
                Component::CurDir => {}
                Component::Normal(seg) => joined.push(seg),
            }
        }
        let canon_root = fs::canonicalize(&self.root).ok()?;
        let canon_file = fs::canonicalize(&joined).ok()?;
        if !canon_file.starts_with(&canon_root) {
            return None;
        }
        if !canon_file.is_file() {
            return None;
        }
        Some(canon_file)
    }

    /// Reads a UTF-8 text file at `rev:path` (or disk when `rev == WORKTREE_REV`).
    /// Returns `None` if missing, non-blob, oversized (> 16 MiB), or binary.
    pub fn read_file_at(&mut self, rev: &str, path: &str) -> Option<String> {
        if rev == EMPTY_TREE_REV {
            return None;
        }
        validate_blob_path(path).ok()?;
        let norm_path = normalize_git_path(path);

        if rev == WORKTREE_REV {
            let safe_path = self.resolve_safe_worktree_path(&norm_path)?;
            let meta = fs::metadata(&safe_path).ok()?;
            if meta.len() as usize > MAX_TEXT_BLOB_BYTES {
                return None;
            }
            let buf = fs::read(&safe_path).ok()?;
            if buf.contains(&0) {
                return None;
            }
            return Some(String::from_utf8_lossy(&buf).into_owned());
        }

        validate_rev(rev).ok()?;
        let key = (rev.to_string(), norm_path.clone());
        if let Some(cached) = self.cache.get(&key) {
            return cached.clone();
        }
        let result = self.read_file_uncached(rev, &norm_path);
        if self.cache.len() >= MAX_CACHE_ENTRIES {
            self.cache.clear();
        }
        self.cache.insert(key, result.clone());
        result
    }

    fn read_file_uncached(&mut self, rev: &str, path: &str) -> Option<String> {
        if self.ensure_cat_file().is_err() {
            return None;
        }
        let res = self.read_file_via_batch(rev, path);
        if res.is_err() {
            // Reset broken pipe / desynced child so subsequent calls recover cleanly.
            self.reset_cat_file();
            return None;
        }
        res.ok().flatten()
    }

    fn read_file_via_batch(&mut self, rev: &str, path: &str) -> io::Result<Option<String>> {
        let stdin = self
            .cat_in
            .as_mut()
            .ok_or_else(|| io::Error::other("missing cat-file stdin"))?;
        let stdout = self
            .cat_out
            .as_mut()
            .ok_or_else(|| io::Error::other("missing cat-file stdout"))?;

        writeln!(stdin, "{rev}:{path}")?;
        stdin.flush()?;

        let mut header = String::new();
        let n = stdout.read_line(&mut header)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "cat-file EOF"));
        }
        let trimmed = header.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() || trimmed.ends_with(" missing") || trimmed.ends_with(" ambiguous") {
            return Ok(None);
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed cat-file header",
            ));
        }
        let obj_type = parts[1];
        let size: usize = parts[2]
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid cat-file size"))?;

        if obj_type != "blob" || size > MAX_TEXT_BLOB_BYTES {
            // Drain exact payload + trailing LF so the batch stream remains synchronized.
            let to_skip = (size as u64).saturating_add(1);
            let mut limited = stdout.take(to_skip);
            let drained = io::copy(&mut limited, &mut io::sink())?;
            if drained < to_skip {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated cat-file object",
                ));
            }
            return Ok(None);
        }

        let mut buf = vec![0u8; size];
        stdout.read_exact(&mut buf)?;
        let mut nl = [0u8; 1];
        stdout.read_exact(&mut nl)?;

        if buf.contains(&0) {
            return Ok(None);
        }
        Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
    }

    /// Reads raw bytes of a blob at `rev:path` (supports binary fixtures too).
    pub fn read_bytes_at(&self, rev: &str, path: &str) -> Result<Vec<u8>, String> {
        if rev == EMPTY_TREE_REV {
            return Err(format!("file `{path}` does not exist in empty tree"));
        }
        validate_blob_path(path)?;
        let norm_path = normalize_git_path(path);
        if rev == WORKTREE_REV {
            let safe = self
                .resolve_safe_worktree_path(&norm_path)
                .ok_or_else(|| format!("cannot safely read working-tree path `{path}`"))?;
            return fs::read(&safe).map_err(|e| format!("failed to read {}: {e}", safe.display()));
        }
        let sha = self.resolve_commit(rev)?;
        let spec = format!("{sha}:{norm_path}");
        // Because `sha` is guaranteed hex, `spec` can never start with `-`.
        self.run_git_bytes(&["cat-file", "blob", &spec])
    }

    /// Returns true if `path` is stored as a git symlink (`120000`) at `rev`.
    pub fn is_symlink_at(&self, rev: &str, path: &str) -> bool {
        if rev == EMPTY_TREE_REV || validate_blob_path(path).is_err() {
            return false;
        }
        let norm_path = normalize_git_path(path);
        if rev == WORKTREE_REV {
            let p = Path::new(&norm_path);
            if p.is_absolute() || norm_path.starts_with('/') {
                return false;
            }
            let mut joined = self.root.clone();
            for comp in p.components() {
                match comp {
                    Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                        return false;
                    }
                    Component::CurDir => {}
                    Component::Normal(seg) => joined.push(seg),
                }
            }
            let Some(parent) = joined.parent() else {
                return false;
            };
            let Some(file_name) = joined.file_name() else {
                return false;
            };
            let Ok(canon_root) = fs::canonicalize(&self.root) else {
                return false;
            };
            let Ok(canon_parent) = fs::canonicalize(parent) else {
                return false;
            };
            if !canon_parent.starts_with(&canon_root) {
                return false;
            }
            return fs::symlink_metadata(canon_parent.join(file_name))
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false);
        }
        let Ok(sha) = self.resolve_commit(rev) else {
            return false;
        };
        let Ok(out) = self.run_git(&["--literal-pathspecs", "ls-tree", &sha, "--", &norm_path])
        else {
            return false;
        };
        out.starts_with("120000 ")
    }

    /// Lists up to `limit` first-parent commits starting from `rev` (e.g. `"HEAD"`).
    /// Returns an empty list cleanly for Day-0 repositories with 0 commits.
    pub fn recent_first_parent_commits(
        &self,
        rev: &str,
        limit: usize,
    ) -> Result<Vec<CommitInfo>, String> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        validate_rev(rev)?;
        if rev == "HEAD" && !self.has_commits() {
            return Ok(Vec::new());
        }
        let sha = self.resolve_commit(rev)?;
        let n_str = limit.to_string();
        let raw = self.run_git(&[
            "log",
            "--first-parent",
            "-n",
            &n_str,
            "--format=%H%x1f%h%x1f%P%x1f%cs%x1f%s",
            &sha,
            "--",
        ])?;
        let mut out = Vec::new();
        for line in raw.lines() {
            let parts: Vec<&str> = line.split('\x1f').collect();
            if parts.len() < 5 {
                continue;
            }
            let parent = parts[2].split_whitespace().next().map(|s| s.to_string());
            out.push(CommitInfo {
                hash: parts[0].to_string(),
                short_hash: parts[1].to_string(),
                parent,
                date: parts[3].to_string(),
                subject: parts[4].to_string(),
            });
        }
        Ok(out)
    }

    /// Fetches metadata for a single commit `rev`.
    pub fn commit_info(&self, rev: &str) -> Result<CommitInfo, String> {
        let sha = self.resolve_commit(rev)?;
        let raw = self.run_git(&[
            "show",
            "-s",
            "--format=%H%x1f%h%x1f%P%x1f%cs%x1f%s",
            &sha,
            "--",
        ])?;
        let line = raw.lines().next().ok_or("empty commit info")?;
        let parts: Vec<&str> = line.split('\x1f').collect();
        if parts.len() < 5 {
            return Err("malformed commit info".into());
        }
        let parent = parts[2].split_whitespace().next().map(|s| s.to_string());
        Ok(CommitInfo {
            hash: parts[0].to_string(),
            short_hash: parts[1].to_string(),
            parent,
            date: parts[3].to_string(),
            subject: parts[4].to_string(),
        })
    }

    /// Computes NUL-delimited file changes between `base` and `head`, filtered through
    /// `should_ignore_path` (for X-Ray and Wires analysis).
    pub fn diff_name_status(&self, base: &str, head: &str) -> Result<Vec<FileChange>, String> {
        let all = self.diff_name_status_unfiltered(base, head)?;
        Ok(all
            .into_iter()
            .filter(|c| !(should_ignore_path(&c.old_path) && should_ignore_path(&c.new_path)))
            .collect())
    }

    /// Computes ALL NUL-delimited file changes between `base` and `head` without
    /// `should_ignore_path` filtering (excluding only internal `.git/` paths).
    /// Used by Lanes (so lockfiles, build/dist/vendor, and binary assets can never bypass rules)
    /// and Base Replay (so binary fixtures & snapshots are never hidden).
    pub fn diff_name_status_unfiltered(
        &self,
        base: &str,
        head: &str,
    ) -> Result<Vec<FileChange>, String> {
        if base == EMPTY_TREE_REV && head == WORKTREE_REV {
            let files = self.working_changed_files()?;
            return Ok(files
                .into_iter()
                .map(|p| FileChange {
                    kind: ChangeKind::Added,
                    old_path: p.clone(),
                    new_path: p,
                })
                .collect());
        }

        if base == EMPTY_TREE_REV {
            let head_sha = self.resolve_commit(head)?;
            let raw = self.run_git_bytes(&[
                "diff-tree",
                "--no-commit-id",
                "--name-status",
                "-r",
                "--root",
                "-z",
                &head_sha,
                "--",
            ])?;
            return Ok(parse_name_status_nul(&raw));
        }

        if head == WORKTREE_REV {
            let base_sha = self.resolve_commit(base)?;
            let raw = self.run_git_bytes(&[
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--name-status",
                "--find-renames=60%",
                "-z",
                &base_sha,
                "--",
            ])?;
            let mut changes = parse_name_status_nul(&raw);

            // Also include untracked non-gitignored files in the working tree as Added.
            if let Ok(untracked) =
                self.run_git_bytes(&["ls-files", "--others", "--exclude-standard", "-z"])
            {
                for tok in untracked.split(|&b| b == 0).filter(|s| !s.is_empty()) {
                    let path = normalize_git_path(&String::from_utf8_lossy(tok));
                    if !is_git_internal_path(&path) && !changes.iter().any(|c| c.new_path == path) {
                        changes.push(FileChange {
                            kind: ChangeKind::Added,
                            old_path: path.clone(),
                            new_path: path,
                        });
                    }
                }
            }
            return Ok(changes);
        }

        let base_sha = self.resolve_commit(base)?;
        let head_sha = self.resolve_commit(head)?;
        let raw = self.run_git_bytes(&[
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--name-status",
            "--find-renames=60%",
            "-z",
            &base_sha,
            &head_sha,
            "--",
        ])?;
        Ok(parse_name_status_nul(&raw))
    }

    /// Fast fixed-string search at `rev` (or the working tree when `rev == WORKTREE_REV`),
    /// returning `(path, line_num, line_text)`.
    /// Uses `-z` NUL separation so filenames containing colons or spaces parse cleanly.
    pub fn grep_fixed_at(&self, rev: &str, needle: &str) -> Vec<(String, usize, String)> {
        if rev == EMPTY_TREE_REV
            || needle.is_empty()
            || needle.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
        {
            return Vec::new();
        }

        let mut args: Vec<String> = vec![
            "grep".into(),
            "-F".into(),
            "-n".into(),
            "-I".into(),
            "-z".into(),
            "--no-color".into(),
        ];

        let prefix = if rev == WORKTREE_REV {
            args.push("--untracked".into());
            args.push("-e".into());
            args.push(needle.into());
            None
        } else {
            args.push("-e".into());
            args.push(needle.into());
            let Ok(sha) = self.resolve_commit(rev) else {
                return Vec::new();
            };
            args.push(sha.clone());
            Some(format!("{sha}:"))
        };

        args.extend(
            [
                "--",
                ".",
                ":!vendor/",
                ":!node_modules/",
                ":!target/",
                ":!dist/",
                ":!build/",
                ":!.taut/",
                ":!*.lock",
                ":!*.min.js",
                ":!*.min.css",
            ]
            .into_iter()
            .map(String::from),
        );

        let Ok(out) = self.git_cmd().args(&args).output() else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }

        let mut hits = Vec::new();
        for raw_line in out.stdout.split(|&b| b == b'\n') {
            if raw_line.is_empty() {
                continue;
            }
            let mut parts = raw_line.splitn(3, |&b| b == 0);
            let Some(file_bytes) = parts.next() else {
                continue;
            };
            let Some(ln_bytes) = parts.next() else {
                continue;
            };
            let Some(body_bytes) = parts.next() else {
                continue;
            };
            let file_raw = String::from_utf8_lossy(file_bytes);
            let path = normalize_git_path(match &prefix {
                Some(p) => file_raw.strip_prefix(p.as_str()).unwrap_or(&file_raw),
                None => file_raw.as_ref(),
            });
            if should_ignore_path(&path) {
                continue;
            }
            let ln_str = String::from_utf8_lossy(ln_bytes);
            if let Ok(ln) = ln_str.parse::<usize>() {
                let body = String::from_utf8_lossy(body_bytes)
                    .trim_end_matches('\r')
                    .to_string();
                hits.push((path, ln, body));
            }
        }
        hits
    }

    /// Lists all git worktrees using NUL-delimited `--porcelain -z` output.
    pub fn list_worktrees(&self) -> Result<Vec<WorktreeInfo>, String> {
        let raw = self.run_git_bytes(&["worktree", "list", "--porcelain", "-z"])?;
        let mut out = Vec::new();
        let mut cur_path: Option<String> = None;
        let mut cur_head: Option<String> = None;
        let mut cur_branch: Option<String> = None;

        for token in raw.split(|&b| b == 0) {
            if token.is_empty() {
                if let (Some(p), Some(h)) = (cur_path.take(), cur_head.take()) {
                    out.push(WorktreeInfo {
                        path: p,
                        head: h,
                        branch: cur_branch.take(),
                    });
                }
                cur_branch = None;
                continue;
            }
            let field = String::from_utf8_lossy(token);
            if let Some(p) = field.strip_prefix("worktree ") {
                cur_path = Some(p.to_string());
            } else if let Some(h) = field.strip_prefix("HEAD ") {
                cur_head = Some(h.to_string());
            } else if let Some(b) = field.strip_prefix("branch refs/heads/") {
                cur_branch = Some(b.to_string());
            }
        }
        if let (Some(p), Some(h)) = (cur_path.take(), cur_head.take()) {
            out.push(WorktreeInfo {
                path: p,
                head: h,
                branch: cur_branch.take(),
            });
        }
        Ok(out)
    }

    /// Computes the merge-base commit OID between two revisions.
    pub fn merge_base(&self, a: &str, b: &str) -> Result<String, String> {
        let sha_a = self.resolve_commit(a)?;
        let sha_b = self.resolve_commit(b)?;
        let raw = self.run_git(&["merge-base", &sha_a, &sha_b])?;
        Ok(raw.trim().to_string())
    }

    /// Returns `true` if `base` is an ancestor of `head` (or if `base == EMPTY_TREE_REV`
    /// or `head == WORKTREE_REV` compared against `HEAD`).
    pub fn is_ancestor(&self, base: &str, head: &str) -> bool {
        if base == EMPTY_TREE_REV || base == head {
            return true;
        }
        let target_head = if head == WORKTREE_REV {
            match self.resolve_commit("HEAD") {
                Ok(h) => h,
                Err(_) => return true,
            }
        } else {
            match self.resolve_commit(head) {
                Ok(h) => h,
                Err(_) => return true,
            }
        };
        let Ok(base_sha) = self.resolve_commit(base) else {
            return true;
        };
        if base_sha == target_head {
            return true;
        }
        Command::new("git")
            .current_dir(&self.root)
            .args(["merge-base", "--is-ancestor", &base_sha, &target_head])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(true)
    }

    /// Returns `true` when this worktree currently has a merge, squash-merge, rebase,
    /// cherry-pick, revert, or active index lock in progress (e.g. `MERGE_HEAD`, `MERGE_MSG`,
    /// `SQUASH_MSG`, `MERGE_MODE`, `AUTO_MERGE`, `REBASE_HEAD`, `CHERRY_PICK_HEAD`,
    /// `REVERT_HEAD`, `rebase-merge/`, `rebase-apply/`, `index.lock`).
    pub fn is_merge_or_rebase_in_progress(&self) -> bool {
        let Ok(gd) = self.git_dir() else {
            return false;
        };
        [
            "MERGE_HEAD",
            "MERGE_MSG",
            "SQUASH_MSG",
            "MERGE_MODE",
            "AUTO_MERGE",
            "REBASE_HEAD",
            "CHERRY_PICK_HEAD",
            "REVERT_HEAD",
            "rebase-merge",
            "rebase-apply",
            "index.lock",
        ]
        .iter()
        .any(|marker| gd.join(marker).exists())
    }

    /// Filters out untracked paths that match `.gitignore` / `.git/info/exclude` / global excludes.
    /// Tracked paths are never dropped (even if also matched by an ignore rule).
    pub fn filter_ignored_untracked(&self, paths: &[String]) -> Vec<String> {
        if paths.is_empty() {
            return Vec::new();
        }
        let mut child = match Command::new("git")
            .current_dir(&self.root)
            .args(["check-ignore", "--stdin", "-z"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return paths.to_vec(),
        };
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            for p in paths {
                let _ = stdin.write_all(p.as_bytes());
                let _ = stdin.write_all(b"\0");
            }
        }
        let output = match child.wait_with_output() {
            Ok(o) => o,
            Err(_) => return paths.to_vec(),
        };
        let ignored: std::collections::HashSet<String> = output
            .stdout
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| normalize_git_path(&String::from_utf8_lossy(s)))
            .collect();
        if ignored.is_empty() {
            return paths.to_vec();
        }
        // Keep tracked paths even if matched by gitignore; drop ignored untracked paths.
        let tracked: std::collections::HashSet<String> = self
            .run_git_bytes(&["ls-files", "-z"])
            .map(|raw| {
                raw.split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| normalize_git_path(&String::from_utf8_lossy(s)))
                    .collect()
            })
            .unwrap_or_default();

        paths
            .iter()
            .filter(|p| {
                let norm = normalize_git_path(p);
                !ignored.contains(&norm) || tracked.contains(&norm)
            })
            .cloned()
            .collect()
    }

    /// Lists modified, staged, renamed (both old & new paths), and untracked non-ignored files
    /// in the working tree (works on Day-0 repos with 0 commits too).
    /// Unfiltered by `should_ignore_path` so Lanes catch lockfile, build, vendor, and binary edits,
    /// while excluding git-ignored scratch files.
    pub fn working_changed_files(&self) -> Result<Vec<String>, String> {
        let raw = self.run_git_bytes(&["status", "--porcelain", "--ignored=no", "-z", "-uall"])?;
        let tokens: Vec<&[u8]> = raw.split(|&b| b == 0).filter(|s| !s.is_empty()).collect();
        let mut files = Vec::new();
        let mut i = 0;
        while i < tokens.len() {
            let entry = tokens[i];
            i += 1;
            if entry.len() < 4 {
                continue;
            }
            let status = &entry[..2];
            if status == b"!!" {
                continue;
            }
            let path = normalize_git_path(&String::from_utf8_lossy(&entry[3..]));
            if !is_git_internal_path(&path) {
                files.push(path);
            }
            // Renames/copies emit an extra NUL-terminated original path token.
            if status.contains(&b'R') || status.contains(&b'C') {
                if let Some(old_tok) = tokens.get(i) {
                    let old_path = normalize_git_path(&String::from_utf8_lossy(old_tok));
                    if !is_git_internal_path(&old_path) {
                        files.push(old_path);
                    }
                    i += 1;
                }
            }
        }
        files.sort();
        files.dedup();
        Ok(self.filter_ignored_untracked(&files))
    }

    /// Lists staged files in the git index (including both old and new paths on renames).
    /// Works on Day-0 repos with 0 commits too. Unfiltered by `should_ignore_path`.
    pub fn staged_changed_files(&self) -> Result<Vec<String>, String> {
        let raw = self.run_git_bytes(&[
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--cached",
            "--name-status",
            "--find-renames=60%",
            "-z",
            "--",
        ])?;
        let changes = parse_name_status_nul(&raw);
        let mut files = Vec::new();
        for ch in changes {
            if !is_git_internal_path(&ch.old_path) {
                files.push(ch.old_path);
            }
            if !is_git_internal_path(&ch.new_path) {
                files.push(ch.new_path);
            }
        }
        files.sort();
        files.dedup();
        Ok(files)
    }

    /// Lists all tracked file paths at `rev` (or tracked + untracked when `rev == WORKTREE_REV`).
    pub fn list_files_at(&self, rev: &str) -> Result<Vec<String>, String> {
        if rev == EMPTY_TREE_REV {
            return Ok(Vec::new());
        }
        let raw = if rev == WORKTREE_REV {
            self.run_git_bytes(&[
                "ls-files",
                "--cached",
                "--others",
                "--exclude-standard",
                "-z",
            ])?
        } else {
            let sha = self.resolve_commit(rev)?;
            self.run_git_bytes(&["ls-tree", "-r", "--name-only", "-z", &sha])?
        };
        let mut files: Vec<String> = raw
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| normalize_git_path(&String::from_utf8_lossy(s)))
            .filter(|p| !should_ignore_path(p))
            .collect();
        files.sort();
        files.dedup();
        Ok(files)
    }

    /// Exports every file in commit `rev` cleanly into `dest` using `git ls-tree -r -z` +
    /// streaming `git cat-file --batch`.
    ///
    /// Strictly read-only on the source repo, ignores `.gitattributes` `export-ignore`
    /// (so tests/helpers marked `export-ignore` still export for isolated replay), never
    /// invokes `.git/config` smudge filters, and rejects any path or symlink escaping `dest`.
    pub fn archive_to_dir(&self, rev: &str, dest: &Path) -> Result<(), String> {
        let sha = self.resolve_commit(rev)?;
        let tree_raw = self.run_git_bytes(&["ls-tree", "-r", "-z", &sha])?;

        let mut blobs: Vec<(String, String, String)> = Vec::new();
        for entry in tree_raw.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            let Some(tab_pos) = entry.iter().position(|&b| b == b'\t') else {
                continue;
            };
            let meta = String::from_utf8_lossy(&entry[..tab_pos]);
            let rel_path = String::from_utf8_lossy(&entry[tab_pos + 1..]).into_owned();
            if !is_safe_export_rel_path(&rel_path) {
                continue;
            }
            let mut parts = meta.split_whitespace();
            let Some(mode) = parts.next() else {
                continue;
            };
            let Some(obj_type) = parts.next() else {
                continue;
            };
            let Some(oid) = parts.next() else {
                continue;
            };

            if mode == "160000" {
                // Gitlink / submodule: create an empty directory placeholder.
                let dir_path = join_posix_rel(dest, &rel_path);
                fs::create_dir_all(&dir_path)
                    .map_err(|e| format!("failed to create {}: {e}", dir_path.display()))?;
                continue;
            }
            if obj_type == "blob" {
                blobs.push((mode.to_string(), oid.to_string(), rel_path));
            }
        }

        if blobs.is_empty() {
            return Ok(());
        }

        let mut child = self
            .git_cmd()
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn git cat-file --batch: {e}"))?;

        let mut stdin = child
            .stdin
            .take()
            .ok_or("no stdin from git cat-file --batch")?;
        let stdout = child
            .stdout
            .take()
            .ok_or("no stdout from git cat-file --batch")?;

        let oids: Vec<String> = blobs.iter().map(|(_, oid, _)| oid.clone()).collect();
        let writer = std::thread::spawn(move || -> io::Result<()> {
            for oid in oids {
                writeln!(stdin, "{oid}")?;
            }
            stdin.flush()
        });

        let mut reader = BufReader::new(stdout);
        let write_result: Result<(), String> = (|| {
            for (mode, _oid, rel_path) in &blobs {
                let mut header = String::new();
                let n = reader
                    .read_line(&mut header)
                    .map_err(|e| format!("failed reading cat-file header: {e}"))?;
                if n == 0 {
                    return Err("unexpected EOF from git cat-file --batch".into());
                }
                let trimmed = header.trim_end_matches(['\r', '\n']);
                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                if parts.len() < 3 || parts[1] != "blob" {
                    return Err(format!(
                        "unexpected cat-file entry for `{rel_path}`: {trimmed}"
                    ));
                }
                let size: usize = parts[2]
                    .parse()
                    .map_err(|_| format!("invalid blob size in `{trimmed}`"))?;

                let mut buf = vec![0u8; size];
                reader
                    .read_exact(&mut buf)
                    .map_err(|e| format!("failed reading blob `{rel_path}`: {e}"))?;
                let mut nl = [0u8; 1];
                reader
                    .read_exact(&mut nl)
                    .map_err(|e| format!("failed reading blob terminator: {e}"))?;

                let out_path = join_posix_rel(dest, rel_path);
                if let Some(parent) = out_path.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
                }

                if mode == "120000" {
                    let target = String::from_utf8_lossy(&buf).into_owned();
                    if is_safe_internal_symlink(rel_path, &target) {
                        #[cfg(unix)]
                        {
                            if out_path.symlink_metadata().is_ok() {
                                let _ = fs::remove_file(&out_path);
                            }
                            std::os::unix::fs::symlink(&target, &out_path).map_err(|e| {
                                format!("failed creating symlink {}: {e}", out_path.display())
                            })?;
                        }
                        #[cfg(not(unix))]
                        {
                            fs::write(&out_path, &buf).map_err(|e| {
                                format!("failed writing {}: {e}", out_path.display())
                            })?;
                        }
                    }
                    continue;
                }

                fs::write(&out_path, &buf)
                    .map_err(|e| format!("failed writing {}: {e}", out_path.display()))?;

                #[cfg(unix)]
                if mode == "100755" {
                    use std::os::unix::fs::PermissionsExt;
                    let perms = fs::Permissions::from_mode(0o755);
                    let _ = fs::set_permissions(&out_path, perms);
                }
            }
            Ok(())
        })();

        let _ = writer.join();
        let status = child
            .wait_with_output()
            .map_err(|e| format!("git cat-file wait failed: {e}"))?;
        write_result?;
        if !status.status.success() {
            return Err(format!(
                "git cat-file --batch failed: {}",
                String::from_utf8_lossy(&status.stderr).trim()
            ));
        }
        Ok(())
    }
}

fn join_posix_rel(base: &Path, rel_path: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for seg in rel_path.split('/') {
        if !seg.is_empty() && seg != "." {
            out.push(seg);
        }
    }
    out
}

fn is_git_internal_path(path: &str) -> bool {
    let norm = normalize_git_path(path);
    norm == ".git" || norm.starts_with(".git/")
}

fn is_safe_export_rel_path(rel_path: &str) -> bool {
    if rel_path.is_empty() || rel_path.bytes().any(|b| b == 0) {
        return false;
    }
    let norm = normalize_git_path(rel_path);
    if norm.starts_with('/') {
        return false;
    }
    let p = Path::new(&norm);
    if p.is_absolute() {
        return false;
    }
    for comp in p.components() {
        match comp {
            Component::Normal(s) => {
                if s == ".git" {
                    return false;
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    true
}

fn is_safe_internal_symlink(link_rel_path: &str, target: &str) -> bool {
    if target.is_empty() || target.bytes().any(|b| b == 0) {
        return false;
    }
    let norm_target = normalize_git_path(target);
    let tp = Path::new(&norm_target);
    if tp.is_absolute() || norm_target.starts_with('/') {
        return false;
    }
    let mut depth: isize = Path::new(link_rel_path)
        .parent()
        .map(|p| {
            p.components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .count() as isize
        })
        .unwrap_or(0);
    for comp in tp.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(s) => {
                if s == ".git" {
                    return false;
                }
                depth += 1;
            }
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    true
}

/// Parses NUL-delimited `git diff --name-status -z` / `git diff-tree --name-status -z` bytes.
/// Unfiltered except for internal `.git/` paths so callers can choose whether to apply
/// `should_ignore_path` (X-Ray/Wires) or enforce full path coverage (Lanes/Replay).
fn parse_name_status_nul(raw: &[u8]) -> Vec<FileChange> {
    let tokens: Vec<&[u8]> = raw.split(|&b| b == 0).filter(|s| !s.is_empty()).collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let status = String::from_utf8_lossy(tokens[i]);
        i += 1;
        if status.starts_with('R') || status.starts_with('C') {
            if i + 1 >= tokens.len() {
                break;
            }
            let old_path = normalize_git_path(&String::from_utf8_lossy(tokens[i]));
            let new_path = normalize_git_path(&String::from_utf8_lossy(tokens[i + 1]));
            i += 2;
            if is_git_internal_path(&old_path) && is_git_internal_path(&new_path) {
                continue;
            }
            out.push(FileChange {
                kind: if status.starts_with('R') {
                    ChangeKind::Renamed
                } else {
                    ChangeKind::Added
                },
                old_path,
                new_path,
            });
        } else {
            if i >= tokens.len() {
                break;
            }
            let path = normalize_git_path(&String::from_utf8_lossy(tokens[i]));
            i += 1;
            if is_git_internal_path(&path) {
                continue;
            }
            let kind = match status.chars().next().unwrap_or('M') {
                'A' => ChangeKind::Added,
                'D' => ChangeKind::Deleted,
                _ => ChangeKind::Modified,
            };
            out.push(FileChange {
                kind,
                old_path: path.clone(),
                new_path: path,
            });
        }
    }
    out
}

/// Returns true for generated, vendored, build, or binary asset paths skipped by X-Ray/Wires.
pub fn should_ignore_path(path: &str) -> bool {
    let norm = normalize_git_path(path);
    let path = norm.as_str();
    let ignored_prefixes = [
        "vendor/",
        "node_modules/",
        "target/",
        "dist/",
        "build/",
        ".git/",
        ".taut/",
        "__pycache__/",
        ".venv/",
    ];
    if ignored_prefixes.iter().any(|p| path.starts_with(p)) {
        return true;
    }
    if path.contains("/vendor/")
        || path.contains("/node_modules/")
        || path.contains("/target/")
        || path.contains("/__pycache__/")
        || path.contains("/.venv/")
    {
        return true;
    }
    let ignored_exts = [
        ".lock", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".ttf", ".pdf",
        ".bin", ".s16", ".f32", ".der", ".orig", ".blb", ".min.js", ".min.css",
    ];
    ignored_exts.iter().any(|e| path.ends_with(e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_repo(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "taut_git_test_{prefix}_{}_{nanos}",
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
        dir
    }

    #[test]
    fn validate_rev_blocks_injection() {
        assert!(validate_rev("HEAD").is_ok());
        assert!(validate_rev("main~1").is_ok());
        assert!(validate_rev("abc1234").is_ok());
        assert!(validate_rev("--exec=evil").is_err());
        assert!(validate_rev("-n").is_err());
        assert!(validate_rev(":WORKTREE:").is_err());
        assert!(validate_rev("HEAD\nHEAD:secret").is_err());
        assert!(validate_rev("HEAD\0foo").is_err());
        assert!(validate_rev("HEAD foo").is_err());
        assert!(validate_rev("").is_err());
    }

    #[test]
    fn day0_empty_and_root_commit_repo() {
        let dir = make_temp_repo("day0");
        let mut repo = GitRepo::open(&dir).unwrap();

        // Day-0 (0 commits)
        assert!(!repo.has_commits());
        assert!(repo
            .recent_first_parent_commits("HEAD", 10)
            .unwrap()
            .is_empty());
        fs::write(dir.join("hello.rs"), "fn main() {}\n").unwrap();
        assert_eq!(repo.working_changed_files().unwrap(), vec!["hello.rs"]);

        // Stage and verify staged_changed_files works on 0-commit repo
        Command::new("git")
            .current_dir(&dir)
            .args(["add", "hello.rs"])
            .status()
            .unwrap();
        assert_eq!(repo.staged_changed_files().unwrap(), vec!["hello.rs"]);

        // 1st commit (root commit with no parent)
        Command::new("git")
            .current_dir(&dir)
            .args(["commit", "-m", "initial commit"])
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(repo.has_commits());
        let (base, head, _label) = repo.resolve_range(None).unwrap();
        assert_eq!(base, EMPTY_TREE_REV);
        let changes = repo.diff_name_status(&base, &head).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].kind, ChangeKind::Added);
        assert_eq!(changes[0].new_path, "hello.rs");
        assert!(repo.read_file_at(&base, "hello.rs").is_none());
        assert_eq!(
            repo.read_file_at(&head, "hello.rs").as_deref(),
            Some("fn main() {}\n")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn grep_handles_colons_and_worktree_rev() {
        let dir = make_temp_repo("grep");
        #[cfg(windows)]
        let fname = "a b.txt";
        #[cfg(not(windows))]
        let fname = "a:b.txt";
        fs::write(dir.join(fname), "line1\nneedle_token\n").unwrap();
        Command::new("git")
            .current_dir(&dir)
            .args(["add", "."])
            .status()
            .unwrap();
        Command::new("git")
            .current_dir(&dir)
            .args(["commit", "-m", "add file"])
            .stdout(Stdio::null())
            .status()
            .unwrap();

        let repo = GitRepo::open(&dir).unwrap();
        let hits = repo.grep_fixed_at("HEAD", "needle_token");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, fname);
        assert_eq!(hits[0].1, 2);
        assert_eq!(hits[0].2, "needle_token");

        let wt_hits = repo.grep_fixed_at(WORKTREE_REV, "needle_token");
        assert_eq!(wt_hits.len(), 1);
        assert_eq!(wt_hits[0].0, fname);

        // Untracked working-tree consumer must also be found (M5)
        fs::write(dir.join("untracked_consumer.js"), "needle_token\n").unwrap();
        let wt_hits2 = repo.grep_fixed_at(WORKTREE_REV, "needle_token");
        assert!(wt_hits2
            .iter()
            .any(|(p, _, _)| p == "untracked_consumer.js"));

        // Windows-style backslashes normalize cleanly across helpers
        assert_eq!(normalize_git_path(r"src\auth\mod.rs"), "src/auth/mod.rs");
        assert!(should_ignore_path(r"vendor\pkg\lib.rs"));
        assert!(is_git_internal_path(r".git\config"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn core_fsmonitor_does_not_execute_and_is_symlink_validates_paths() {
        let dir = make_temp_repo("fsmonitor");
        fs::write(dir.join("a.txt"), "hello\n").unwrap();
        Command::new("git")
            .current_dir(&dir)
            .args(["add", "a.txt"])
            .status()
            .unwrap();
        Command::new("git")
            .current_dir(&dir)
            .args(["commit", "-m", "init"])
            .stdout(Stdio::null())
            .status()
            .unwrap();

        let marker = dir.join("fsmonitor_pwned");
        let cmd = format!("touch {}", marker.display());
        Command::new("git")
            .current_dir(&dir)
            .args(["config", "core.fsmonitor", &cmd])
            .status()
            .unwrap();

        let repo = GitRepo::open(&dir).unwrap();
        let _ = repo.working_changed_files().unwrap();
        let _ = repo
            .diff_name_status_unfiltered("HEAD", WORKTREE_REV)
            .unwrap();
        let _ = repo.grep_fixed_at(WORKTREE_REV, "hello");
        assert!(
            !marker.exists(),
            "core.fsmonitor must never execute during read-only git commands"
        );

        // Path traversal / absolute paths rejected by is_symlink_at(WORKTREE_REV)
        assert!(!repo.is_symlink_at(WORKTREE_REV, "../outside"));
        assert!(!repo.is_symlink_at(WORKTREE_REV, "/etc/passwd"));
        assert!(!repo.is_symlink_at("HEAD", ":pathspec"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lanes_unfiltered_diffs_include_lockfiles_build_certs_and_stderr() {
        let dir = make_temp_repo("unfiltered");
        fs::create_dir_all(dir.join("build")).unwrap();
        fs::create_dir_all(dir.join("certs")).unwrap();
        fs::create_dir_all(dir.join("tests/ui")).unwrap();
        fs::write(dir.join("Cargo.lock"), "v1\n").unwrap();
        fs::write(dir.join("build/deploy.sh"), "#!/bin/sh\n").unwrap();
        fs::write(dir.join("certs/ca.der"), b"\x00\x01\x02").unwrap();
        fs::write(dir.join("tests/ui/case.stderr"), "error[E0001]\n").unwrap();

        let repo = GitRepo::open(&dir).unwrap();
        let working = repo.working_changed_files().unwrap();
        assert!(working.contains(&"Cargo.lock".to_string()));
        assert!(working.contains(&"build/deploy.sh".to_string()));
        assert!(working.contains(&"certs/ca.der".to_string()));
        assert!(working.contains(&"tests/ui/case.stderr".to_string()));

        Command::new("git")
            .current_dir(&dir)
            .args(["add", "."])
            .status()
            .unwrap();
        let staged = repo.staged_changed_files().unwrap();
        assert!(staged.contains(&"Cargo.lock".to_string()));
        assert!(staged.contains(&"build/deploy.sh".to_string()));
        assert!(staged.contains(&"certs/ca.der".to_string()));
        assert!(staged.contains(&"tests/ui/case.stderr".to_string()));

        Command::new("git")
            .current_dir(&dir)
            .args(["commit", "-m", "add assets"])
            .stdout(Stdio::null())
            .status()
            .unwrap();

        let unfiltered = repo
            .diff_name_status_unfiltered(EMPTY_TREE_REV, "HEAD")
            .unwrap();
        let paths: Vec<&str> = unfiltered.iter().map(|c| c.new_path.as_str()).collect();
        assert!(paths.contains(&"Cargo.lock"));
        assert!(paths.contains(&"build/deploy.sh"));
        assert!(paths.contains(&"certs/ca.der"));
        assert!(paths.contains(&"tests/ui/case.stderr"));

        // .stderr is NOT ignored even in filtered diffs (trybuild snapshots)
        assert!(!should_ignore_path("tests/ui/case.stderr"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn archive_to_dir_ignores_export_ignore_and_preserves_exec_mode() {
        let dir = make_temp_repo("export_ignore");
        fs::create_dir_all(dir.join("tests")).unwrap();
        fs::write(dir.join(".gitattributes"), "tests/ export-ignore\n").unwrap();
        fs::write(dir.join("tests/helper.py"), "VALUE = 42\n").unwrap();
        let script = dir.join("run.sh");
        fs::write(&script, "#!/bin/sh\necho ok\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }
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

        let dest = std::env::temp_dir().join(format!(
            "taut_export_dest_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dest).unwrap();

        let repo = GitRepo::open(&dir).unwrap();
        repo.archive_to_dir("HEAD", &dest).unwrap();

        assert_eq!(
            fs::read_to_string(dest.join("tests/helper.py")).unwrap(),
            "VALUE = 42\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dest.join("run.sh"))
                .unwrap()
                .permissions()
                .mode();
            assert_ne!(mode & 0o111, 0, "executable bit should be preserved");
        }

        let _ = fs::remove_dir_all(&dest);
        let _ = fs::remove_dir_all(&dir);
    }
}
