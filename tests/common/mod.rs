#![allow(dead_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Absolute path to the compiled `taut` binary under test.
pub fn taut_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut"))
}

/// Builds a PATH string that preserves the current PATH while appending common
/// Homebrew/rustup bin directories if they exist (so `cargo`, `node`, `python3`
/// are discoverable inside child processes spawned by tests).
pub fn test_path_env() -> std::ffi::OsString {
    let mut paths: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    #[cfg(not(windows))]
    for extra in [
        "/opt/homebrew/opt/rustup/bin",
        "/opt/homebrew/bin",
        "/usr/local/bin",
    ] {
        let p = PathBuf::from(extra);
        if p.is_dir() && !paths.iter().any(|existing| existing == &p) {
            paths.push(p);
        }
    }
    std::env::join_paths(paths).unwrap_or_else(|_| std::env::var_os("PATH").unwrap_or_default())
}

/// Platform-appropriate Python interpreter executable name.
pub fn python_bin() -> &'static str {
    #[cfg(windows)]
    {
        "python"
    }
    #[cfg(not(windows))]
    {
        "python3"
    }
}

/// Returns true if the given executable is runnable in `test_path_env()`.
pub fn has_tool(program: &str) -> bool {
    Command::new(program)
        .arg("--version")
        .env("PATH", test_path_env())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOutput {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|e| {
            panic!(
                "expected valid JSON on stdout (exit {}), error: {e}\n--- STDOUT ---\n{}\n--- STDERR ---\n{}",
                self.code, self.stdout, self.stderr
            )
        })
    }
}

/// Runs `taut --repo <dir> <args...>` and captures exit code, stdout, stderr.
pub fn run_taut(repo_dir: &Path, args: &[&str]) -> CmdOutput {
    run_taut_env(repo_dir, args, &[])
}

/// Runs `taut --repo <dir> <args...>` with explicit environment variable overrides
/// (clearing ambient color env vars first so UI tests are deterministic).
pub fn run_taut_env(repo_dir: &Path, args: &[&str], envs: &[(&str, &str)]) -> CmdOutput {
    let mut cmd = Command::new(taut_bin());
    cmd.arg("--repo")
        .arg(repo_dir)
        .args(args)
        .env("PATH", test_path_env())
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR")
        .env_remove("CLICOLOR_FORCE")
        .env_remove("COLORTERM")
        .env_remove("TERM");
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("failed to execute taut binary");
    CmdOutput {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    }
}

/// Runs `taut --repo <dir> <args...>` with raw bytes written to stdin.
pub fn run_taut_stdin(repo_dir: &Path, args: &[&str], stdin_bytes: &[u8]) -> CmdOutput {
    let mut child = Command::new(taut_bin())
        .arg("--repo")
        .arg(repo_dir)
        .args(args)
        .env("PATH", test_path_env())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn taut binary");

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_bytes)
            .expect("failed to write stdin to taut");
    }

    let out = child
        .wait_with_output()
        .expect("failed to wait for taut child");
    CmdOutput {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    }
}

/// RAII temporary git repository for isolated end-to-end tests.
pub struct TempRepo {
    pub path: PathBuf,
    extra_dirs: Vec<PathBuf>,
}

impl TempRepo {
    /// Creates an empty initialized git repo with 0 commits (`main` branch).
    pub fn new_empty(label: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("taut-v3-e2e-{label}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp repo dir");
        let repo = Self {
            path: dir,
            extra_dirs: Vec::new(),
        };
        repo.git(&["init", "-b", "main"]);
        repo.git(&["config", "user.email", "tester@taut.dev"]);
        repo.git(&["config", "user.name", "Taut Tester"]);
        repo.git(&["config", "commit.gpgsign", "false"]);
        repo.git(&["config", "core.autocrlf", "false"]);
        repo
    }

    /// Creates a git repo with an initial commit so subsequent commits have parents.
    pub fn new(label: &str) -> Self {
        let repo = Self::new_empty(label);
        repo.write("README.md", "# temp test repo\n");
        repo.commit("init");
        repo
    }

    /// Allocates an additional sibling temp directory cleaned up when this `TempRepo` drops.
    pub fn alloc_sibling_dir(&mut self, suffix: &str) -> PathBuf {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "taut-v3-e2e-extra-{suffix}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        self.extra_dirs.push(dir.clone());
        dir
    }

    pub fn write(&self, rel: &str, content: &str) {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, content).unwrap_or_else(|e| panic!("write {}: {e}", full.display()));
    }

    pub fn remove(&self, rel: &str) {
        let full = self.path.join(rel);
        fs::remove_file(&full).unwrap_or_else(|e| panic!("remove {}: {e}", full.display()));
    }

    pub fn git(&self, args: &[&str]) -> String {
        run_git_in(&self.path, args)
    }

    pub fn commit(&self, msg: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-m", msg]);
        self.git(&["rev-parse", "HEAD"]).trim().to_string()
    }

    pub fn taut(&self, args: &[&str]) -> CmdOutput {
        run_taut(&self.path, args)
    }

    pub fn taut_env(&self, args: &[&str], envs: &[(&str, &str)]) -> CmdOutput {
        run_taut_env(&self.path, args, envs)
    }

    pub fn taut_stdin(&self, args: &[&str], stdin_bytes: &[u8]) -> CmdOutput {
        run_taut_stdin(&self.path, args, stdin_bytes)
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        for extra in &self.extra_dirs {
            let _ = fs::remove_dir_all(extra);
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub fn run_git_in(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed in {}:\nstdout: {}\nstderr: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}
