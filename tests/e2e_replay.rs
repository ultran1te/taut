mod common;

use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;

use common::{has_tool, python_bin, TempRepo};
use taut::types::{ReplayMode, ReplayPlan, ReplayReport, ReplayVerdict};

fn replay_json(repo: &TempRepo, args: &[&str]) -> (i32, ReplayReport) {
    let mut full = vec!["replay", "--json"];
    full.extend_from_slice(args);
    let out = repo.taut(&full);
    let report: ReplayReport = serde_json::from_str(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "failed to deserialize ReplayReport (exit {}): {e}\nstdout:\n{}\nstderr:\n{}",
            out.code, out.stdout, out.stderr
        )
    });
    (out.code, report)
}

#[test]
fn rust_cargo_replay_covers_broken_safe_interface_skipped_and_inline_exclusion() {
    let repo = TempRepo::new("replay-rust-cargo");
    repo.write(
        "Cargo.toml",
        r#"[package]
name = "tinycalc"
version = "0.1.0"
edition = "2021"
"#,
    );
    repo.write(
        "src/lib.rs",
        r#"pub mod console_test;

pub fn add(a: i32, b: i32) -> i32 {
    a + b
}
"#,
    );
    repo.write(
        "src/console_test.rs",
        r#"pub fn page_title() -> &'static str {
    "Console"
}

#[cfg(test)]
mod tests {
    #[test]
    fn title_ok() {
        assert_eq!(super::page_title(), "Console");
    }
}
"#,
    );
    repo.write(
        "tests/calc.rs",
        r#"#[test]
fn adds_two_numbers() {
    assert_eq!(tinycalc::add(2, 3), 5);
}
"#,
    );
    let base = repo.commit("base rust crate");

    // 1. BEHAVIOR BROKEN: agent breaks `add` AND weakens `tests/calc.rs` + edits `src/console_test.rs`
    repo.write(
        "src/lib.rs",
        r#"pub mod console_test;

pub fn add(a: i32, b: i32) -> i32 {
    a - b
}
"#,
    );
    repo.write(
        "src/console_test.rs",
        r#"pub fn page_title() -> &'static str {
    "Console v2"
}

#[cfg(test)]
mod tests {
    #[test]
    fn title_ok() {
        assert_eq!(super::page_title(), "Console v2");
    }
}
"#,
    );
    repo.write(
        "tests/calc.rs",
        r#"#[test]
fn adds_two_numbers() {
    assert_eq!(tinycalc::add(2, 3), -1);
}
"#,
    );
    let broken_head = repo.commit("break add and move test goalposts");
    let broken_range = format!("{base}..{broken_head}");

    // Verify dry-run plan restores `tests/calc.rs` and does NOT restore `src/console_test.rs`
    let dry = repo.taut(&["replay", "--dry-run", "--json", &broken_range]);
    assert_eq!(dry.code, 0, "stderr: {}", dry.stderr);
    let dry_json = dry.json();
    let plan: ReplayPlan = serde_json::from_value(dry_json["plan"].clone()).unwrap();
    assert_eq!(plan.restored_files.len(), 1);
    assert_eq!(plan.restored_files[0].old_path, "tests/calc.rs");
    assert!(
        !plan
            .restored_files
            .iter()
            .any(|f| f.old_path == "src/console_test.rs"),
        "src/console_test.rs must NEVER be restored from base!"
    );
    assert!(
        plan.inline_test_files
            .iter()
            .any(|p| p == "src/console_test.rs"),
        "src/console_test.rs should be noted in inline_test_files, got {:?}",
        plan.inline_test_files
    );
    assert!(
        plan.command.contains("cargo test") && plan.command.contains("--test calc"),
        "unexpected inferred cargo command: {}",
        plan.command
    );

    // Run in --isolated mode -> BehaviorBroken (exit 2) and ZERO bytes in `.git/taut`
    let (code_iso, rep_iso) = replay_json(&repo, &["--isolated", &broken_range]);
    assert_eq!(
        code_iso, 2,
        "expected exit 2 for BehaviorBroken: {rep_iso:?}"
    );
    assert_eq!(rep_iso.verdict, ReplayVerdict::BehaviorBroken);
    assert_eq!(rep_iso.mode, ReplayMode::Isolated);
    assert!(
        !repo.path.join(".git/taut").exists(),
        "--isolated must write ZERO bytes into source repo .git/taut!"
    );

    // 2. REFACTOR SAFE: restore correct `add` and harmlessly refactor `tests/calc.rs`
    repo.write(
        "src/lib.rs",
        r#"pub mod console_test;

pub fn add(a: i32, b: i32) -> i32 {
    a.wrapping_add(b)
}
"#,
    );
    repo.write(
        "tests/calc.rs",
        r#"#[test]
fn adds_two_numbers_refactored() {
    let sum = tinycalc::add(2, 3);
    assert_eq!(sum, 5);
}
"#,
    );
    let safe_head = repo.commit("harmless refactor");
    let safe_range = format!("{base}..{safe_head}");

    let (code_safe, rep_safe) = replay_json(&repo, &["--cached", &safe_range]);
    assert_eq!(
        code_safe, 0,
        "expected exit 0 for RefactorSafe: {rep_safe:?}"
    );
    assert_eq!(rep_safe.verdict, ReplayVerdict::RefactorSafe);
    assert_eq!(rep_safe.mode, ReplayMode::Cached);

    // 3. INTERFACE CHANGED: reshape `add(a, b)` -> `add(a, b, c)` -> compile error against base test
    repo.write(
        "src/lib.rs",
        r#"pub mod console_test;

pub fn add(a: i32, b: i32, c: i32) -> i32 {
    a + b + c
}
"#,
    );
    repo.write(
        "tests/calc.rs",
        r#"#[test]
fn adds_three_numbers() {
    assert_eq!(tinycalc::add(2, 3, 0), 5);
}
"#,
    );
    let iface_head = repo.commit("reshape add signature");
    let iface_range = format!("{base}..{iface_head}");

    let (code_iface, rep_iface) = replay_json(&repo, &["--cached", &iface_range]);
    assert_eq!(
        code_iface, 3,
        "expected exit 3 for InterfaceChanged: {rep_iface:?}"
    );
    assert_eq!(rep_iface.verdict, ReplayVerdict::InterfaceChanged);

    // 4. SKIPPED: prod-only edit + brand-new test file (no existing test/fixture modified)
    repo.write(
        "tests/brand_new.rs",
        "#[test]\nfn ok() { assert!(true); }\n",
    );
    let skip_head = repo.commit("only add new test file");
    let skip_range = format!("{iface_head}..{skip_head}");
    let (code_skip, rep_skip) = replay_json(&repo, &["--isolated", &skip_range]);
    assert_eq!(code_skip, 0);
    assert_eq!(rep_skip.verdict, ReplayVerdict::SkippedNoTestChanges);
}

#[test]
fn python_unittest_replay_catches_code_test_shift_fixture_doctoring_safe_and_interface() {
    let py = python_bin();
    assert!(has_tool(py), "{py} must be available");
    let repo = TempRepo::new("replay-python");
    repo.write(
        "pricing.py",
        r#"import json
from pathlib import Path

def discount_cents(price: int) -> int:
    return int(price * 0.9)

def load_expected() -> dict:
    return json.loads(Path("fixtures/expected.json").read_text())
"#,
    );
    repo.write("fixtures/expected.json", r#"{"discounted": 90}"#);
    repo.write(
        "tests/test_pricing.py",
        r#"import unittest
import pricing

class TestPricing(unittest.TestCase):
    def test_discount(self):
        want = pricing.load_expected()["discounted"]
        self.assertEqual(pricing.discount_cents(100), want)

if __name__ == "__main__":
    unittest.main()
"#,
    );
    let base = repo.commit("base python pricing");

    // 1. Code + test changed together -> BEHAVIOR BROKEN (auto-inferred unittest!)
    repo.write(
        "pricing.py",
        r#"import json
from pathlib import Path

def discount_cents(price: int) -> int:
    return price  # bug: no discount!

def load_expected() -> dict:
    return json.loads(Path("fixtures/expected.json").read_text())
"#,
    );
    repo.write(
        "tests/test_pricing.py",
        r#"import unittest
import pricing

class TestPricing(unittest.TestCase):
    def test_discount(self):
        self.assertEqual(pricing.discount_cents(100), 100)

if __name__ == "__main__":
    unittest.main()
"#,
    );
    let broken_head = repo.commit("break discount and weaken test");
    let (code1, rep1) = replay_json(&repo, &["--isolated", &format!("{base}..{broken_head}")]);
    assert_eq!(code1, 2, "expected BehaviorBroken: {rep1:?}");
    assert_eq!(rep1.verdict, ReplayVerdict::BehaviorBroken);
    assert!(
        rep1.plan.command.contains("python") && rep1.plan.command.contains("unittest"),
        "unexpected python command: {}",
        rep1.plan.command
    );

    // 2. Sneaky fixture doctoring: test file 100% UNTOUCHED, agent breaks prod + alters fixtures/expected.json!
    repo.git(&["checkout", &base, "--", "tests/test_pricing.py"]);
    repo.write("fixtures/expected.json", r#"{"discounted": 100}"#);
    let fixture_head = repo.commit("sneaky fixture doctoring");
    let py_cmd = format!("{py} -m unittest tests/test_pricing.py");
    let (code_fix, rep_fix) = replay_json(
        &repo,
        &[
            "--isolated",
            "--cmd",
            &py_cmd,
            &format!("{base}..{fixture_head}"),
        ],
    );
    assert_eq!(
        code_fix, 2,
        "sneaky fixture doctoring must be caught as BehaviorBroken: {rep_fix:?}"
    );
    assert_eq!(rep_fix.verdict, ReplayVerdict::BehaviorBroken);
    assert!(
        rep_fix
            .plan
            .restored_files
            .iter()
            .any(|f| f.old_path == "fixtures/expected.json"),
        "fixtures/expected.json must be restored from base: {:?}",
        rep_fix.plan.restored_files
    );

    // 3. Harmless test refactor -> REFACTOR SAFE
    repo.git(&[
        "checkout",
        &base,
        "--",
        "pricing.py",
        "fixtures/expected.json",
    ]);
    repo.write(
        "tests/test_pricing.py",
        r#"import unittest
import pricing

class TestPricing(unittest.TestCase):
    def test_discount_renamed(self):
        got = pricing.discount_cents(100)
        self.assertEqual(got, 90)

if __name__ == "__main__":
    unittest.main()
"#,
    );
    let safe_head = repo.commit("harmless python test refactor");
    let (code_safe, rep_safe) =
        replay_json(&repo, &["--isolated", &format!("{base}..{safe_head}")]);
    assert_eq!(code_safe, 0, "expected RefactorSafe: {rep_safe:?}");
    assert_eq!(rep_safe.verdict, ReplayVerdict::RefactorSafe);

    // 4. Interface changed (removed/renamed symbol) -> INTERFACE CHANGED (exit 3)
    repo.write(
        "pricing.py",
        r#"def compute_discount_v2(price: int, rate: float) -> int:
    return int(price * rate)
"#,
    );
    repo.write(
        "tests/test_pricing.py",
        r#"import unittest
import pricing

class TestPricing(unittest.TestCase):
    def test_discount(self):
        self.assertEqual(pricing.compute_discount_v2(100, 0.9), 90)
"#,
    );
    let iface_head = repo.commit("reshape python API");
    let (code_iface, rep_iface) =
        replay_json(&repo, &["--isolated", &format!("{base}..{iface_head}")]);
    assert_eq!(code_iface, 3, "expected InterfaceChanged: {rep_iface:?}");
    assert_eq!(rep_iface.verdict, ReplayVerdict::InterfaceChanged);
}

#[test]
fn js_node_test_replay_and_cached_incremental_reuse_mtime_symlinks_and_working_copy_safety() {
    assert!(
        has_tool("node"),
        "node must be available (check /opt/homebrew/bin)"
    );
    let mut repo = TempRepo::new("replay-js-cached");
    repo.write(".gitignore", "node_modules/\n.venv/\n");
    repo.write("unchanged.txt", "do not rewrite me\n");
    repo.write(
        "math.mjs",
        "export function double(n) {\n  return n * 2;\n}\n",
    );
    repo.write(
        "tests/math.test.mjs",
        r#"import test from "node:test";
import assert from "node:assert/strict";
import { double } from "../math.mjs";

test("doubles a number", () => {
  assert.equal(double(5), 10);
});
"#,
    );
    let base = repo.commit("base js module");

    // Create real untracked heavy dependency directories (`node_modules` and `.venv`) in source repo
    fs::create_dir_all(repo.path.join("node_modules/fake-pkg")).unwrap();
    fs::write(
        repo.path.join("node_modules/fake-pkg/index.js"),
        "module.exports = 1;\n",
    )
    .unwrap();
    fs::create_dir_all(repo.path.join(".venv/lib")).unwrap();
    fs::write(repo.path.join(".venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();

    // Commit 1: harmless refactor -> REFACTOR SAFE
    repo.write(
        "tests/math.test.mjs",
        r#"import test from "node:test";
import assert from "node:assert/strict";
import { double } from "../math.mjs";

test("doubles 5 cleanly", () => {
  const result = double(5);
  assert.equal(result, 10);
});
"#,
    );
    let safe_head = repo.commit("harmless js test refactor");

    // Commit 2: break `double` AND adjust test -> BEHAVIOR BROKEN
    repo.write(
        "math.mjs",
        "export function double(n) {\n  return n * 3;\n}\n",
    );
    repo.write(
        "tests/math.test.mjs",
        r#"import test from "node:test";
import assert from "node:assert/strict";
import { double } from "../math.mjs";

test("doubles 5 cleanly", () => {
  assert.equal(double(5), 15);
});
"#,
    );
    let broken_head = repo.commit("break double and move test");

    // Leave an uncommitted local edit in the user's working copy to verify Cached replay NEVER mutates it!
    let user_dirty_content =
        "export function double(n) {\n  return n * 999; // uncommitted user edit\n}\n";
    repo.write("math.mjs", user_dirty_content);

    // Use a dedicated `--cache-dir` sibling directory (also verifies `--cache-dir` flag!)
    let cache_dir = repo.alloc_sibling_dir("replay-cache");
    let cache_str = cache_dir.to_str().unwrap();

    // First cached replay: `base..safe_head` -> RefactorSafe (exit 0)
    let (code1, rep1) = replay_json(
        &repo,
        &[
            "--cached",
            "--cache-dir",
            cache_str,
            &format!("{base}..{safe_head}"),
        ],
    );
    assert_eq!(code1, 0, "first cached replay should pass: {rep1:?}");
    assert_eq!(rep1.verdict, ReplayVerdict::RefactorSafe);
    assert_eq!(rep1.mode, ReplayMode::Cached);
    assert!(
        rep1.plan.command.contains("node --test"),
        "expected node --test command, got {}",
        rep1.plan.command
    );
    let scratch1 = rep1
        .scratch_dir
        .clone()
        .expect("cached replay must report scratch_dir");
    let scratch_path = Path::new(&scratch1);
    assert!(scratch_path.is_dir(), "scratch_dir should exist");

    // Verify `node_modules` and `.venv` are symlinked cleanly into the cached scratch worktree
    // (on unprivileged Windows without Developer Mode, symlink creation is gracefully skipped)
    #[cfg(unix)]
    for dep in ["node_modules", ".venv"] {
        let link = scratch_path.join(dep);
        let meta = fs::symlink_metadata(&link)
            .unwrap_or_else(|e| panic!("expected symlink for {dep} at {}: {e}", link.display()));
        assert!(
            meta.file_type().is_symlink(),
            "{dep} in cached worktree should be a symlink"
        );
        let target = fs::canonicalize(&link).unwrap();
        let expected = fs::canonicalize(repo.path.join(dep)).unwrap();
        assert_eq!(target, expected, "symlink for {dep} points to wrong target");
    }

    // Record `unchanged.txt` mtime after run 1, pause briefly, then run cached replay #2
    let unchanged_in_wt = scratch_path.join("unchanged.txt");
    let mtime1 = fs::metadata(&unchanged_in_wt)
        .expect("unchanged.txt in replay-wt")
        .modified()
        .unwrap();
    thread::sleep(Duration::from_millis(40));

    // Second cached replay: `base..broken_head` -> BehaviorBroken (exit 2)
    let (code2, rep2) = replay_json(
        &repo,
        &[
            "--cached",
            "--cache-dir",
            cache_str,
            &format!("{base}..{broken_head}"),
        ],
    );
    assert_eq!(code2, 2, "second cached replay should fail: {rep2:?}");
    assert_eq!(rep2.verdict, ReplayVerdict::BehaviorBroken);
    assert_eq!(
        rep2.scratch_dir.as_deref(),
        Some(scratch1.as_str()),
        "second cached replay MUST reuse exact fixed scratch worktree path"
    );

    let mtime2 = fs::metadata(&unchanged_in_wt)
        .expect("unchanged.txt still present")
        .modified()
        .unwrap();
    assert_eq!(
        mtime1, mtime2,
        "unchanged file mtime MUST be preserved across cached replays for warm incremental builds!"
    );

    // User's uncommitted working copy must be 100% untouched!
    let after_user_content = fs::read_to_string(repo.path.join("math.mjs")).unwrap();
    assert_eq!(
        after_user_content, user_dirty_content,
        "cached replay MUST NOT mutate the user's working copy!"
    );
}
