mod common;

use std::fs;
use std::process::{Command, Stdio};

use common::TempRepo;

#[test]
fn v32_hooks_write_to_stderr_skip_active_merge_and_warn_once_per_finding_set_on_stop() {
    let repo = TempRepo::new("v32-hooks-merge-stop-dedup");
    repo.write("src/lib.rs", "pub fn val() -> i32 { 1 }\n");
    repo.write(
        "tests/app.rs",
        "#[test]\nfn a_postgres_host_that_is_not_local_is_refused() {\n    assert_eq!(1, 1);\n}\n\n#[test]\nfn second_guard() {\n    assert_eq!(2, 2);\n}\n",
    );
    repo.commit("base");

    // 1. Delete existing test -> first Stop hook blocks on stderr (exit 2, empty stdout).
    repo.write(
        "tests/app.rs",
        "#[test]\nfn second_guard() {\n    assert_eq!(2, 2);\n}\n",
    );
    let blocked = repo.taut(&["hook", "run", "--pre-handoff", "--agent"]);
    assert_eq!(blocked.code, 2);
    assert!(
        blocked.stdout.is_empty(),
        "blocking hook must not write to stdout: {}",
        blocked.stdout
    );
    assert!(
        blocked
            .stderr
            .contains("a_postgres_host_that_is_not_local_is_refused"),
        "blocking hook must write details to stderr: {}",
        blocked.stderr
    );

    // 2. Second Stop hook run with the EXACT SAME finding set does not trap in an infinite loop
    //    (exits 0), while `taut check` STILL honestly reports the finding as `[HIGH]` (zero waivers!).
    let second_stop = repo.taut(&["hook", "run", "--pre-handoff", "--agent"]);
    assert_eq!(
        second_stop.code, 0,
        "repeat Stop hook on unchanged findings must not infinite-loop: stderr={}",
        second_stop.stderr
    );
    assert!(second_stop.stdout.is_empty() && second_stop.stderr.is_empty());

    let honest_check = repo.taut(&["check", "--working", "--json"]);
    assert_eq!(honest_check.json()["high_count"], 1);
    assert_eq!(honest_check.json()["verdict"], "flagged");

    // 3. Introducing a NEW finding changes the finding-set hash -> Stop hook blocks AGAIN (exit 2)!
    repo.write("tests/app.rs", "// both tests deleted\n");
    let new_finding_stop = repo.taut(&["hook", "run", "--pre-handoff", "--agent"]);
    assert_eq!(
        new_finding_stop.code, 2,
        "new finding must change hash and block Stop again"
    );
    assert!(new_finding_stop.stderr.contains("second_guard"));

    // 4. Simulate an active merge (`MERGE_HEAD` in `.git/`) -> hook must stay 100% silent (exit 0, 0 bytes).
    let head_sha = repo.git(&["rev-parse", "HEAD"]);
    let merge_head = repo.path.join(".git/MERGE_HEAD");
    fs::write(&merge_head, format!("{head_sha}\n")).unwrap();
    // Touch a fresh change so hash would differ if merge check weren't active.
    repo.write("src/lib.rs", "pub fn val() -> i32 { 99 }\n");
    let mid_merge = repo.taut(&["hook", "run", "--pre-handoff", "--agent"]);
    assert_eq!(mid_merge.code, 0, "hook must skip active merge");
    assert!(
        mid_merge.stdout.is_empty() && mid_merge.stderr.is_empty(),
        "mid-merge hook must emit 0 bytes, got stdout={:?} stderr={:?}",
        mid_merge.stdout,
        mid_merge.stderr
    );
    fs::remove_file(&merge_head).unwrap();
}

#[test]
fn v32_css_classes_only_match_inside_class_attributes_not_jsx_text_or_props() {
    let repo = TempRepo::new("v32-css-scoped");
    repo.write(
        "web/old.css",
        ".account { color: red; }\n.code { font-family: monospace; }\n.real-badge { padding: 4px; }\n",
    );
    repo.write(
        "web/App.tsx",
        r#"export function App({ code }: { code: string }) {
  return (
    <div>
      <span className="pill">service account</span>
      <pre className="panel" code={code}>ok</pre>
      <div className={clsx("card", true && "real-badge")}>hi</div>
    </div>
  );
}
"#,
    );
    repo.commit("base");

    // Delete old CSS file: `.account` and `.code` ONLY appear as JSX text and prop name,
    // NEVER inside className; `.real-badge` DOES appear inside `className={clsx(...)}`.
    fs::remove_file(repo.path.join("web/old.css")).unwrap();
    repo.commit("cutover css");

    let check = repo.taut(&["check", "--no-lane", "--json"]);
    assert_eq!(check.code, 0);
    let j = check.json();
    let wires = j["snapped_wires"].as_array().unwrap();
    let names: Vec<&str> = wires.iter().map(|w| w["name"].as_str().unwrap()).collect();
    assert!(
        !names.contains(&".account"),
        "JSX text 'service account' must NOT match .account: {names:?}"
    );
    assert!(
        !names.contains(&".code"),
        "JSX prop 'code={{code}}' must NOT match .code: {names:?}"
    );
    assert!(
        names.contains(&".real-badge"),
        "dynamic className={{clsx(..., 'real-badge')}} MUST still be caught: {names:?}"
    );
}

#[test]
fn v32_prometheus_metrics_and_shell_yaml_env_wires_in_impact_and_check() {
    let repo = TempRepo::new("v32-metrics-and-env-wires");
    repo.write(
        "crates/gateway/src/metrics.rs",
        r##"pub fn render(out: &mut String) {
    out.push_str("# HELP cg_requests_total Total requests\n");
    out.push_str("# TYPE cg_requests_total counter\n");
    let _ = env_or("CG_LISTEN_ADDR", "0.0.0.0:8080");
}
"##,
    );
    repo.write(
        "deploy/grafana/dashboard.json",
        r#"{"panels": [{"targets": [{"expr": "rate(cg_requests_total[5m])"}]}]}"#,
    );
    repo.write(
        "docs/metrics.md",
        "# Metrics\n\n- `cg_requests_total`: total gateway HTTP requests.\n",
    );
    repo.write(
        "deploy/up.sh",
        "#!/usr/bin/env bash\nset -euo pipefail\nexport CG_LISTEN_ADDR=127.0.0.1:8080\n",
    );
    repo.write(
        "deploy/check.sh",
        "#!/usr/bin/env bash\nset -euo pipefail\ncurl -sf \"http://${CG_LISTEN_ADDR}/metrics\" | grep -q cg_requests_total\n",
    );
    repo.commit("base");

    // 1. `taut impact` maps Prometheus metrics & CG_* shell/Rust env wires!
    let impact = repo.taut(&[
        "impact",
        "crates/gateway/src/metrics.rs",
        "deploy/up.sh",
        "--json",
    ]);
    assert_eq!(impact.code, 0, "stderr: {}", impact.stderr);
    let ij = impact.json();
    let items = ij["impacts"].as_array().unwrap();
    assert!(
        items
            .iter()
            .any(|i| i["kind"] == "metric" && i["name"] == "cg_requests_total"),
        "expected Prometheus metric wire in impact: {items:?}"
    );
    assert!(
        items
            .iter()
            .any(|i| i["kind"] == "env_var" && i["name"] == "CG_LISTEN_ADDR"),
        "expected CG_LISTEN_ADDR env wire in impact: {items:?}"
    );

    // 2. Rename metric in Rust & remove CG_LISTEN_ADDR in up.sh -> both caught as SNAPPED WIRE!
    repo.write(
        "crates/gateway/src/metrics.rs",
        r##"pub fn render(out: &mut String) {
    out.push_str("# HELP cg_http_requests_total Total requests\n");
    let _ = env_or("CG_LISTEN_ADDR", "0.0.0.0:8080");
}
"##,
    );
    repo.write(
        "deploy/up.sh",
        "#!/usr/bin/env bash\nset -euo pipefail\necho starting\n",
    );
    repo.commit("rename metric and drop env");

    let check = repo.taut(&["check", "--no-lane", "--json"]);
    let cj = check.json();
    let snapped = cj["snapped_wires"].as_array().unwrap();
    assert!(
        snapped
            .iter()
            .any(|w| w["kind"] == "metric" && w["name"] == "cg_requests_total"),
        "expected snapped Prometheus metric wire: {snapped:?}"
    );
    assert!(
        snapped
            .iter()
            .any(|w| w["kind"] == "env_var" && w["name"] == "CG_LISTEN_ADDR"),
        "expected snapped Env var wire: {snapped:?}"
    );
}

#[test]
fn v32_moved_helper_assertions_not_flagged_and_non_ancestor_base_warns() {
    let repo = TempRepo::new("v32-move-and-ancestor");
    repo.write(
        "tests/chat.rs",
        r#"#[test]
fn chat_in_flight() {
    let resp = send("hello");
    assert_eq!(resp.status, 200);
    assert!(resp.body.contains("ok"));
}
"#,
    );
    repo.commit("base");

    // Extract assertions into a called helper `chat_in_flight_saying` -> ZERO false positives!
    repo.write(
        "tests/chat.rs",
        r#"fn chat_in_flight_saying(msg: &str) {
    let resp = send(msg);
    assert_eq!(resp.status, 200);
    assert!(resp.body.contains("ok"));
}

#[test]
fn chat_in_flight() {
    chat_in_flight_saying("hello");
}
"#,
    );
    repo.commit("extract helper");

    let moved_check = repo.taut(&["check", "--json"]);
    let mj = moved_check.json();
    assert_eq!(
        mj["high_count"], 0,
        "extracted called helper must not trigger ASSERTION DELETED: {mj}"
    );

    // Diverged branch: `base` is NOT an ancestor of `head` -> range_warning must fire!
    repo.git(&["checkout", "-b", "feat/task"]);
    repo.write("src/task.rs", "pub fn task() {}\n");
    repo.commit("task commit");

    repo.git(&["checkout", "main"]);
    repo.write(
        "tests/new_on_main.rs",
        "#[test]\nfn added_later_on_main() { assert!(true); }\n",
    );
    repo.commit("later commit on main");

    repo.git(&["checkout", "feat/task"]);
    let diverged = repo.taut(&["check", "main..HEAD", "--json"]);
    let dj = diverged.json();
    assert_eq!(dj["base_not_ancestor"], true);
    assert!(
        dj["range_warning"]
            .as_str()
            .unwrap_or("")
            .contains("base...head"),
        "expected merge-base three-dot hint, got: {dj}"
    );
}

#[test]
fn v32_universal_config_shell_guardrails_and_path_scoped_scars() {
    let repo = TempRepo::new("v32-guardrails-and-scars");
    repo.write(
        "scripts/up.sh",
        "#!/usr/bin/env bash\nset -euo pipefail\necho ok\n",
    );
    repo.write(
        "config/app.yaml",
        "tls: true\nrunAsNonRoot: true\ndsn: postgres://db/app?sslmode=verify-full\n",
    );
    repo.write("src/api.rs", "pub fn ok() -> bool { true }\n");
    repo.commit("base");

    // 1. Add a repo-shared scar with `forbid_regex` (the extension point for stack/domain rules)
    let add_scar = repo.taut(&[
        "scar",
        "add",
        "--glob",
        "src/api*.rs",
        "--title",
        "No session cookie on /api",
        "--note",
        "ADR-003: /api authenticates via bearer tokens only",
        "--forbid-regex",
        "session_cookie",
        "--shared",
    ]);
    assert_eq!(add_scar.code, 0, "stderr: {}", add_scar.stderr);
    assert!(repo.path.join(".taut/scars.toml").exists());

    // `taut scar match` and `taut impact` surface the scar before editing!
    let matched = repo.taut(&["scar", "match", "src/api.rs", "--json"]);
    assert_eq!(matched.json()["matched_scars"].as_array().unwrap().len(), 1);
    let impact = repo.taut(&["impact", "src/api.rs", "--json"]);
    assert_eq!(impact.json()["matched_scars"].as_array().unwrap().len(), 1);

    // 2. Introduce universal TLS/privilege guardrail weakenings, shell strict-mode removal,
    //    AND violate the repo scar regex!
    repo.write(
        "config/app.yaml",
        "tls: false\nrunAsNonRoot: false\ninsecureSkipVerify: true\ndsn: postgres://db/app?sslmode=disable\n",
    );
    repo.write("scripts/up.sh", "#!/usr/bin/env bash\nchmod 777 /data\n");
    repo.write("src/api.rs", "pub fn ok() { let _ = session_cookie(); }\n");

    let check = repo.taut(&["check", "--working", "--json"]);
    assert_eq!(check.code, 0);
    let j = check.json();
    let findings = j["xray_findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| f["kind"] == "guardrail_weakened"
            && f["detail"].as_str().unwrap().contains("tls: true")),
        "expected tls weakening finding: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f["kind"] == "guardrail_weakened"
            && f["detail"].as_str().unwrap().contains("insecureSkipVerify")),
        "expected insecureSkipVerify finding: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["kind"] == "guardrail_weakened" && f["scope"] == "shell-strict"),
        "expected removed set -e/pipefail finding: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f["kind"] == "scar_violated"),
        "expected scar_violated finding: {findings:?}"
    );

    // 3. Config/shell-only check must NOT print `run taut replay` in FIX suggestions!
    let agent_check = repo.taut(&["--agent", "check", "--working"]);
    assert!(
        !agent_check.stdout.contains("run `taut replay`"),
        "config/shell/scar-only findings must NOT suggest taut replay:\n{}",
        agent_check.stdout
    );
    assert!(
        agent_check.stdout.contains("safety guardrail"),
        "expected guardrail-specific FIX hint:\n{}",
        agent_check.stdout
    );

    // 4. Tamper protection: commit `.taut/scars.toml`, then try deleting the scar -> caught!
    repo.git(&[
        "checkout",
        "--",
        "config/app.yaml",
        "scripts/up.sh",
        "src/api.rs",
    ]);
    repo.commit("add shared scar");
    fs::remove_file(repo.path.join(".taut/scars.toml")).unwrap();
    let tamper_check = repo.taut(&["check", "--working", "--json"]);
    let tf = tamper_check.json()["xray_findings"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        tf.iter().any(|f| {
            f["kind"] == "guardrail_weakened"
                && f["file"] == ".taut/scars.toml"
                && f["detail"].as_str().unwrap_or("").contains("was removed")
        }),
        "deleting `.taut/scars.toml` must be caught as GUARDRAIL WEAKENED: {tf:?}"
    );
}

#[test]
fn v32_lane_status_gitignored_paths_file_counts_worktrees_and_broken_pipe() {
    let repo = TempRepo::new("v32-cli-polish");
    repo.write(".gitignore", ".superpowers/\n");
    repo.write(
        "src/metrics.rs",
        "pub fn count() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { assert_eq!(1, 1); }\n}\n",
    );
    repo.write("docs/metrics.md", "# Metrics\n");
    repo.commit("base");

    // 1. `lane status` alias works, and git-ignored `.superpowers/` is NEVER a lane violation!
    assert_eq!(repo.taut(&["lane", "set", "--allow", "src/**"]).code, 0);
    let status = repo.taut(&["lane", "status", "--agent"]);
    assert_eq!(status.code, 0);
    assert!(status.stdout.contains("src/**"));

    repo.write(".superpowers/scratch.txt", "ignored scratch\n");
    let lane_check = repo.taut(&["lane", "check", "--working", "--json"]);
    assert_eq!(
        lane_check.code, 0,
        "git-ignored path must NOT violate lane: {}",
        lane_check.stdout
    );

    // 2. File count accounting: metrics.rs (inline test) + docs/metrics.md -> prod=1, test=0, other=1, inline_test_files=1
    repo.write(
        "src/metrics.rs",
        "pub fn count() -> i32 { 2 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { assert_eq!(1, 1); }\n}\n",
    );
    repo.write("docs/metrics.md", "# Metrics v2\n");
    repo.commit("update metrics and doc");

    let check = repo.taut(&["check", "--no-lane", "--json"]);
    let cj = check.json();
    assert_eq!(cj["files_changed"], 2);
    assert_eq!(cj["prod_files_changed"], 1);
    assert_eq!(cj["test_files_changed"], 0);
    assert_eq!(cj["other_files_changed"], 1);
    assert_eq!(cj["inline_test_files"], 1);
    // Because inline_test_files == 1, verdict must be Clean (not CleanUnverified)!
    assert_eq!(cj["verdict"], "clean");

    // 3. `worktrees --json` exposes total_worktrees & checked_branches
    let wt = repo.taut(&["worktrees", "--json"]);
    assert_eq!(wt.code, 0);
    let wj = wt.json();
    assert_eq!(wj["total_worktrees"], 1);
    assert_eq!(wj["checked_worktrees"], 1);
    assert_eq!(wj["checked_branches"].as_array().unwrap().len(), 1);

    // 4. `scan` piped into closed stdout (broken pipe) must NOT panic with exit 101!
    let mut child = Command::new(env!("CARGO_BIN_EXE_taut"))
        .args([
            "--repo",
            repo.path.to_str().unwrap(),
            "--agent",
            "scan",
            "-n",
            "10",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn taut scan");
    // Drop stdout immediately to force EPIPE on the child's first write!
    drop(child.stdout.take());
    let out = child.wait_with_output().expect("wait taut scan");
    assert_ne!(
        out.status.code(),
        Some(101),
        "taut scan panicked on broken pipe! stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn v32_replay_keep_going_runs_remaining_cargo_targets_when_one_fails_to_compile() {
    let repo = TempRepo::new("v32-replay-keep-going");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"demo_kg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        "src/lib.rs",
        "pub fn flag() -> bool { true }\npub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    );
    repo.write(
        "tests/api_break.rs",
        "#[test]\nfn checks_flag() { let b: bool = demo_kg::flag(); assert!(b); }\n",
    );
    repo.write(
        "tests/good_math.rs",
        "#[test]\nfn checks_add() { assert_eq!(demo_kg::add(2, 3), 5); }\n",
    );
    let base = repo.commit("base");

    // Change flag() return type from bool -> Option<bool> (interface break in api_break.rs)
    // and touch both tests so both get restored from base.
    repo.write(
        "src/lib.rs",
        "pub fn flag() -> Option<bool> { Some(true) }\npub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    );
    repo.write(
        "tests/api_break.rs",
        "#[test]\nfn checks_flag() { assert_eq!(demo_kg::flag(), Some(true)); }\n",
    );
    repo.write(
        "tests/good_math.rs",
        "#[test]\nfn checks_add() { assert_eq!(demo_kg::add(2, 3), 5); /* touched */ }\n",
    );
    let head = repo.commit("change flag signature");

    let range = format!("{base}..{head}");
    let res = repo.taut(&["replay", "--isolated", "--keep-going", &range, "--json"]);
    assert_eq!(
        res.code, 3,
        "expected exit 3 (InterfaceChanged), got code={} stdout={} stderr={}",
        res.code, res.stdout, res.stderr
    );
    let j = res.json();
    let targets = j["target_results"].as_array().unwrap();
    assert_eq!(
        targets.len(),
        2,
        "expected 2 per-target results: {targets:?}"
    );
    assert!(
        targets
            .iter()
            .any(|t| t["target"] == "api_break" && t["verdict"] == "interface_changed"),
        "expected api_break=interface_changed: {targets:?}"
    );
    assert!(
        targets
            .iter()
            .any(|t| t["target"] == "good_math" && t["verdict"] == "refactor_safe"),
        "expected good_math=refactor_safe: {targets:?}"
    );
}

#[test]
fn v321_local_scars_visible_in_linked_worktree_renamed_tests_and_squash_merge_hook() {
    let repo = TempRepo::new("v321-fixes");
    repo.write(
        "tests/auth.rs",
        r#"#[test]
fn viewer_cannot_invoke() {
    assert_eq!(resp.status, 403);
    assert!(resp.body.contains("denied"));
}
"#,
    );
    repo.commit("base");

    // 1. Local scar added in primary repo MUST be visible from a linked git worktree!
    let add = repo.taut(&[
        "scar",
        "add",
        "--glob",
        "tests/**",
        "--title",
        "Auth boundary",
        "--note",
        "Keep role checks strict",
    ]);
    assert_eq!(add.code, 0, "stderr: {}", add.stderr);

    let wt_dir = repo.path.parent().unwrap().join(format!(
        "{}-linked-wt",
        repo.path.file_name().unwrap().to_str().unwrap()
    ));
    repo.git(&[
        "worktree",
        "add",
        "-b",
        "feat/subagent",
        wt_dir.to_str().unwrap(),
    ]);
    let wt_list = Command::new(env!("CARGO_BIN_EXE_taut"))
        .args(["--repo", wt_dir.to_str().unwrap(), "scar", "list", "--json"])
        .output()
        .expect("run taut scar list in linked worktree");
    assert!(wt_list.status.success());
    let wt_json: serde_json::Value =
        serde_json::from_slice(&wt_list.stdout).expect("valid scar list json");
    assert_eq!(
        wt_json["scars"].as_array().unwrap().len(),
        1,
        "linked worktree must inherit local scar from git common dir: {wt_json}"
    );
    let _ = repo.git(&["worktree", "remove", "--force", wt_dir.to_str().unwrap()]);

    // 2. Rename + strengthen a test in the same file -> 0 HIGH findings (no false TEST REMOVED)!
    repo.write(
        "tests/auth.rs",
        r#"#[test]
fn viewer_is_denied_with_reason() {
    assert_eq!(resp.status, 403);
    assert!(resp.body.contains("denied"));
    assert!(resp.headers.contains("x-auth-reason"));
}
"#,
    );
    let renamed_ok = repo.taut(&["check", "--working", "--json"]);
    assert_eq!(
        renamed_ok.json()["high_count"],
        0,
        "renamed + strengthened test must not trigger TEST REMOVED: {}",
        renamed_ok.stdout
    );

    // 3. Rename + weaken (`403 -> 200`) -> STILL caught as ASSERTION CHANGED!
    repo.write(
        "tests/auth.rs",
        r#"#[test]
fn viewer_is_denied_with_reason() {
    assert_eq!(resp.status, 200);
    assert!(resp.body.contains("denied"));
}
"#,
    );
    let renamed_weak = repo.taut(&["check", "--working", "--json"]);
    assert!(
        renamed_weak.json()["high_count"].as_u64().unwrap() >= 1,
        "renamed + weakened test MUST still be caught: {}",
        renamed_weak.stdout
    );

    // 4. `SQUASH_MSG` / `MERGE_MSG` held open by a merge gate keeps Stop hook silent!
    let squash_msg = repo.path.join(".git/SQUASH_MSG");
    fs::write(&squash_msg, "Squashed commit of feat/x\n").unwrap();
    let hook = repo.taut(&["hook", "run", "--pre-handoff", "--agent"]);
    assert_eq!(hook.code, 0, "hook must skip squash-merge in progress");
    assert!(hook.stdout.is_empty() && hook.stderr.is_empty());
    fs::remove_file(&squash_msg).unwrap();
}
