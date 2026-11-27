mod common;

use common::{run_git_in, run_taut, TempRepo};
use taut::types::{CheckReceipt, CheckVerdict, LaneCheckReport, ViolationReason};

#[test]
fn lane_set_show_clear_untracked_and_working_staged_range_checks() {
    let repo = TempRepo::new("lanes-lifecycle");
    repo.write("src/ui/button.rs", "pub fn btn() {}\n");
    repo.write("src/auth/jwt.rs", "pub fn verify() {}\n");
    repo.write("docs/readme.md", "hello\n");
    let base = repo.commit("initial files");

    // 1. Set lane: allow src/**, forbid src/auth/** (forbid MUST beat allow!)
    let set_out = repo.taut(&[
        "lane",
        "set",
        "--json",
        "--allow",
        "src/**",
        "--forbid",
        "src/auth/**",
        "--note",
        "UI refactor only",
    ]);
    assert_eq!(set_out.code, 0, "stderr: {}", set_out.stderr);
    let set_json = set_out.json();
    assert!(
        set_json["saved_path"]
            .as_str()
            .unwrap()
            .replace('\\', "/")
            .ends_with("taut/lane.conf"),
        "unexpected saved_path: {set_json}"
    );

    // Must be untracked: `git status --short` must be 100% empty!
    let status = repo.git(&["status", "--short"]);
    assert!(
        status.trim().is_empty(),
        "lane config polluted working tree: {status}"
    );

    // 2. Show lane
    let show_out = repo.taut(&["lane", "show", "--json"]);
    assert_eq!(show_out.code, 0);
    let show_json = show_out.json();
    assert_eq!(show_json["lane"]["allow"][0], "src/**");
    assert_eq!(show_json["lane"]["forbid"][0], "src/auth/**");
    assert_eq!(show_json["lane"]["note"], "UI refactor only");

    // 3. Clean working edit inside allowed path -> IN LANE (exit 0)
    repo.write("src/ui/button.rs", "pub fn btn() -> i32 { 1 }\n");
    let wt_ok = repo.taut(&["lane", "check", "--working", "--json"]);
    assert_eq!(wt_ok.code, 0, "stdout: {}", wt_ok.stdout);
    let wt_ok_rep: LaneCheckReport = serde_json::from_str(&wt_ok.stdout).unwrap();
    assert!(wt_ok_rep.in_lane);
    assert!(wt_ok_rep.violations.is_empty());

    // Stage the clean edit, then introduce unstaged spillovers in BOTH forbidden & outside-allow paths
    repo.git(&["add", "src/ui/button.rs"]);
    repo.write("src/auth/jwt.rs", "pub fn verify() -> bool { true }\n");
    repo.write("docs/readme.md", "edited outside allow\n");

    // 4. `--staged` check sees ONLY the staged in-lane file -> exit 0!
    let staged_ok = repo.taut(&["lane", "check", "--staged", "--json"]);
    assert_eq!(staged_ok.code, 0, "stdout: {}", staged_ok.stdout);
    let staged_rep: LaneCheckReport = serde_json::from_str(&staged_ok.stdout).unwrap();
    assert!(staged_rep.in_lane);
    assert_eq!(staged_rep.files_checked, 1);

    // 5. `--working` check catches BOTH forbidden (beating allow!) and outside-allow -> exit 2!
    let wt_fail = repo.taut(&["lane", "check", "--working", "--json"]);
    assert_eq!(wt_fail.code, 2, "stdout: {}", wt_fail.stdout);
    let wt_fail_rep: LaneCheckReport = serde_json::from_str(&wt_fail.stdout).unwrap();
    assert!(!wt_fail_rep.in_lane);
    assert!(
        wt_fail_rep
            .violations
            .iter()
            .any(|v| v.path == "src/auth/jwt.rs"
                && v.reason == ViolationReason::Forbidden("src/auth/**".into())),
        "expected forbid to beat allow on src/auth/jwt.rs, got {:?}",
        wt_fail_rep.violations
    );
    assert!(
        wt_fail_rep
            .violations
            .iter()
            .any(|v| v.path == "docs/readme.md" && v.reason == ViolationReason::OutsideAllow),
        "expected OutsideAllow on docs/readme.md, got {:?}",
        wt_fail_rep.violations
    );

    // 6. Commit all changes and check commit range `base..head`
    let head = repo.commit("spillover commit");
    let range = format!("{base}..{head}");
    let range_fail = repo.taut(&["lane", "check", &range, "--json"]);
    assert_eq!(range_fail.code, 2, "stdout: {}", range_fail.stdout);
    let range_rep: LaneCheckReport = serde_json::from_str(&range_fail.stdout).unwrap();
    assert_eq!(range_rep.violations.len(), 2);

    // 7. Rename evasion test: `git mv` from forbidden path into allowed path MUST still be caught!
    repo.git(&["mv", "src/auth/jwt.rs", "src/ui/jwt_moved.rs"]);
    let mv_sha = repo.commit("rename forbidden file into allowed dir");
    let mv_check = repo.taut(&["lane", "check", &mv_sha, "--json"]);
    assert_eq!(
        mv_check.code, 2,
        "git mv out of forbidden zone must be caught! stdout:\n{}",
        mv_check.stdout
    );
    let mv_rep: LaneCheckReport = serde_json::from_str(&mv_check.stdout).unwrap();
    assert!(
        mv_rep
            .violations
            .iter()
            .any(|v| v.path == "src/auth/jwt.rs"
                && matches!(v.reason, ViolationReason::Forbidden(_))),
        "expected Forbidden on old_path src/auth/jwt.rs, got {:?}",
        mv_rep.violations
    );

    // 8. Clear lane (and verify idempotent second clear)
    let clr1 = repo.taut(&["lane", "clear", "--json"]);
    assert_eq!(clr1.code, 0);
    assert_eq!(clr1.json()["cleared"], true);

    let clr2 = repo.taut(&["lane", "clear", "--json"]);
    assert_eq!(clr2.code, 0);
    assert_eq!(clr2.json()["cleared"], false);

    let show_after = repo.taut(&["lane", "show", "--json"]);
    assert_eq!(show_after.code, 0);
    assert!(show_after.json()["lane"].is_null());
}

#[test]
fn lanes_are_isolated_per_parallel_git_worktree() {
    let mut repo = TempRepo::new("lanes-worktrees");
    repo.write("src/a.rs", "pub fn a() {}\n");
    repo.write("src/b.rs", "pub fn b() {}\n");
    repo.commit("base files");

    let wt1 = repo.alloc_sibling_dir("lane-wt1");
    let wt2 = repo.alloc_sibling_dir("lane-wt2");
    repo.git(&["worktree", "add", "-b", "branch-1", wt1.to_str().unwrap()]);
    repo.git(&["worktree", "add", "-b", "branch-2", wt2.to_str().unwrap()]);

    // Set lane ONLY in wt1 (allow src/a.rs) and a DIFFERENT lane in wt2 (allow src/b.rs)
    assert_eq!(
        run_taut(&wt1, &["lane", "set", "--allow", "src/a.rs"]).code,
        0
    );
    assert_eq!(
        run_taut(&wt2, &["lane", "set", "--allow", "src/b.rs"]).code,
        0
    );

    // Main worktree must have NO lane
    let main_show = repo.taut(&["lane", "show", "--json"]);
    assert!(main_show.json()["lane"].is_null());

    // wt1 sees only src/a.rs; wt2 sees only src/b.rs
    let wt1_show = run_taut(&wt1, &["lane", "show", "--json"]).json();
    let wt2_show = run_taut(&wt2, &["lane", "show", "--json"]).json();
    assert_eq!(wt1_show["lane"]["allow"][0], "src/a.rs");
    assert_eq!(wt2_show["lane"]["allow"][0], "src/b.rs");

    // Both worktrees must remain untracked-clean
    assert!(run_git_in(&wt1, &["status", "--short"]).trim().is_empty());
    assert!(run_git_in(&wt2, &["status", "--short"]).trim().is_empty());

    // Clearing wt1 must NOT disturb wt2
    assert_eq!(run_taut(&wt1, &["lane", "clear"]).code, 0);
    assert!(run_taut(&wt1, &["lane", "show", "--json"]).json()["lane"].is_null());
    assert_eq!(
        run_taut(&wt2, &["lane", "show", "--json"]).json()["lane"]["allow"][0],
        "src/b.rs"
    );
}

#[test]
fn inline_allow_forbid_overrides_saved_lane_in_taut_check() {
    let repo = TempRepo::new("lanes-inline-override");
    repo.write("src/payments/charge.rs", "pub fn charge() {}\n");
    repo.write("src/ui/view.rs", "pub fn view() {}\n");
    let base = repo.commit("init");

    repo.write("src/payments/charge.rs", "pub fn charge() -> i32 { 2 }\n");
    let head = repo.commit("edit payments");
    let range = format!("{base}..{head}");

    // Suppose an agent saved an overly permissive lane allowing everything:
    assert_eq!(repo.taut(&["lane", "set", "--allow", "**"]).code, 0);

    // Without inline override, saved lane passes
    let permissive = repo.taut(&["check", "--json", &range, "--fail-on-flagged"]);
    assert_eq!(permissive.code, 0);
    let perm_receipt: CheckReceipt = serde_json::from_str(&permissive.stdout).unwrap();
    assert!(perm_receipt.lane_violations.is_empty());

    // With inline `--forbid src/payments/**`, the orchestrator/CI overrides the saved lane!
    let strict = repo.taut(&[
        "check",
        "--json",
        &range,
        "--forbid",
        "src/payments/**",
        "--fail-on-flagged",
    ]);
    assert_eq!(
        strict.code, 2,
        "inline --forbid must override permissive saved lane and fail with exit 2"
    );
    let strict_receipt: CheckReceipt = serde_json::from_str(&strict.stdout).unwrap();
    assert_eq!(strict_receipt.verdict, CheckVerdict::Flagged);
    assert_eq!(strict_receipt.lane_violations.len(), 1);
    assert_eq!(
        strict_receipt.lane_violations[0].path,
        "src/payments/charge.rs"
    );

    // And `--no-lane` ignores a strict saved lane
    assert_eq!(
        repo.taut(&["lane", "set", "--forbid", "src/payments/**"])
            .code,
        0
    );
    let bypassed = repo.taut(&["check", "--json", &range, "--no-lane"]);
    let byp_receipt: CheckReceipt = serde_json::from_str(&bypassed.stdout).unwrap();
    assert!(byp_receipt.lane_violations.is_empty());

    // Leading-slash repo-root anchor (`--forbid /src/payments/**`) and lockfile/build paths MUST be enforced
    let slash_strict = repo.taut(&[
        "check",
        "--json",
        &range,
        "--forbid",
        "/src/payments/**",
        "--fail-on-flagged",
    ]);
    assert_eq!(slash_strict.code, 2);

    repo.write("Cargo.lock", "# lockfile change\n");
    repo.write("build/deploy.sh", "#!/bin/sh\necho hi\n");
    let lock_check = repo.taut(&[
        "lane",
        "check",
        "--working",
        "--json",
        "--allow",
        "src/ui/**",
        "--forbid",
        "Cargo.lock",
        "--forbid",
        "build/**",
    ]);
    assert_eq!(
        lock_check.code, 2,
        "Cargo.lock and build/** must never bypass lanes: {}",
        lock_check.stdout
    );
    let lock_rep: LaneCheckReport = serde_json::from_str(&lock_check.stdout).unwrap();
    assert!(lock_rep.violations.iter().any(|v| v.path == "Cargo.lock"));
    assert!(lock_rep
        .violations
        .iter()
        .any(|v| v.path == "build/deploy.sh"));
}
