mod common;

use std::fs;

use common::{python_bin, TempRepo};
use serde_json::{json, Value};

#[test]
fn hook_print_and_install_claude_cursor_git_idempotent_and_preserves_existing() {
    let repo = TempRepo::new("integrations-hooks-install");

    // 1. `hook print` for all 3 targets
    let claude_print = repo.taut(&["hook", "print", "--claude"]);
    assert_eq!(claude_print.code, 0);
    let claude_cfg: Value = serde_json::from_str(&claude_print.stdout).expect("valid claude JSON");
    assert!(claude_cfg["hooks"]["PostToolUse"].is_array());
    assert!(claude_cfg["hooks"]["Stop"].is_array());

    let cursor_print = repo.taut(&["hook", "print", "--cursor"]);
    assert_eq!(cursor_print.code, 0);
    let cursor_cfg: Value = serde_json::from_str(&cursor_print.stdout).expect("valid cursor JSON");
    assert_eq!(cursor_cfg["version"], 1);

    let git_print = repo.taut(&["hook", "print", "--git"]);
    assert_eq!(git_print.code, 0);
    assert!(git_print.stdout.starts_with("#!/bin/sh\n"));
    assert!(git_print.stdout.contains("taut hook run --pre-handoff"));

    // 2. `hook install --claude` preserves existing settings and is idempotent
    let settings_path = repo.path.join(".claude/settings.local.json");
    fs::create_dir_all(settings_path.parent().unwrap()).unwrap();
    let preexisting = json!({
        "permissions": { "allow": ["Bash(cargo test:*)"] },
        "customSetting": true,
        "hooks": {
            "PostToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [{ "type": "command", "command": "echo existing-user-hook" }]
                }
            ],
            "PreToolUse": [
                { "matcher": "Write", "hooks": [{ "type": "command", "command": "echo pre-hook" }] }
            ]
        }
    });
    fs::write(
        &settings_path,
        serde_json::to_string_pretty(&preexisting).unwrap(),
    )
    .unwrap();

    let inst1 = repo.taut(&["hook", "install", "--claude", "--json"]);
    assert_eq!(inst1.code, 0, "stderr: {}", inst1.stderr);
    assert_eq!(inst1.json()["already_installed"], false);

    let after1 = fs::read_to_string(&settings_path).unwrap();
    let parsed1: Value = serde_json::from_str(&after1).unwrap();
    assert_eq!(parsed1["permissions"]["allow"][0], "Bash(cargo test:*)");
    assert_eq!(parsed1["customSetting"], true);
    assert_eq!(parsed1["hooks"]["PostToolUse"].as_array().unwrap().len(), 2);
    assert_eq!(parsed1["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
    assert_eq!(parsed1["hooks"]["Stop"].as_array().unwrap().len(), 1);

    // Second install must be idempotent and leave exact bytes untouched
    let inst2 = repo.taut(&["hook", "install", "--claude", "--json"]);
    assert_eq!(inst2.code, 0);
    assert_eq!(inst2.json()["already_installed"], true);
    let after2 = fs::read_to_string(&settings_path).unwrap();
    assert_eq!(after1, after2);

    // 3. `hook install --git` merges with existing POSIX shell script & is idempotent
    let pre_commit = repo.path.join(".git/hooks/pre-commit");
    fs::create_dir_all(pre_commit.parent().unwrap()).unwrap();
    fs::write(&pre_commit, "#!/bin/sh\necho user-pre-commit\n").unwrap();

    let git1 = repo.taut(&["hook", "install", "--git", "--json"]);
    assert_eq!(git1.code, 0, "stderr: {}", git1.stderr);
    assert_eq!(git1.json()["already_installed"], false);
    let hook_body = fs::read_to_string(&pre_commit).unwrap();
    assert!(hook_body.contains("echo user-pre-commit"));
    assert!(hook_body.contains("taut hook run --pre-handoff"));

    let git2 = repo.taut(&["hook", "install", "--git", "--json"]);
    assert_eq!(git2.code, 0);
    assert_eq!(git2.json()["already_installed"], true);
}

#[test]
fn hook_run_emits_zero_bytes_when_clean_and_crisp_alert_on_spillover_shift_and_wire() {
    let repo = TempRepo::new("integrations-hook-run");
    repo.write("src/app.rs", "pub fn ok() -> i32 { 1 }\n");
    repo.write("src/forbidden.rs", "pub fn secret() {}\n");
    repo.write("web/app.css", ".nav-badge { color: red; }\n");
    repo.write("web/index.html", "<span class=\"nav-badge\">1</span>\n");
    repo.write(
        "tests/app.rs",
        "#[test]\nfn check_ok() {\n    assert_eq!(count, 1);\n}\n",
    );
    repo.commit("base hook fixture");

    // 1. Completely clean tree -> literally 0 bytes on stdout AND stderr, exit 0!
    let clean = repo.taut(&["hook", "run", "--post-edit"]);
    assert_eq!(clean.code, 0);
    assert!(
        clean.stdout.is_empty() && clean.stderr.is_empty(),
        "expected 0 bytes when clean, got stdout={:?} stderr={:?}",
        clean.stdout,
        clean.stderr
    );

    // 2. Adding a brand-new test -> still 0 bytes, exit 0!
    repo.write(
        "tests/app.rs",
        "#[test]\nfn check_ok() {\n    assert_eq!(count, 1);\n}\n\n#[test]\nfn check_new() {\n    assert_eq!(other, 2);\n}\n",
    );
    let clean_new = repo.taut(&["hook", "run", "--pre-handoff"]);
    assert_eq!(clean_new.code, 0);
    assert!(
        clean_new.stdout.is_empty() && clean_new.stderr.is_empty(),
        "expected 0 bytes on new test, got stdout={:?}",
        clean_new.stdout
    );

    // 3. Routine Info-only shift -> stays 100% SILENT (0 bytes, exit 0) by default,
    //    and alerts with exit 2 when `--strict` is passed!
    repo.write(
        "tests/app.rs",
        "#[test]\nfn check_ok() {\n    assert_eq!(count, 2);\n}\n",
    );
    let info_silent = repo.taut(&["hook", "run", "--post-edit"]);
    assert_eq!(
        info_silent.code, 0,
        "InfoOnly shift must stay silent by default, got: {}",
        info_silent.stdout
    );
    assert!(
        info_silent.stdout.is_empty() && info_silent.stderr.is_empty(),
        "expected literally 0 bytes on InfoOnly hook run, got stdout={:?} stderr={:?}",
        info_silent.stdout,
        info_silent.stderr
    );

    let info_strict = repo.taut(&["hook", "run", "--post-edit", "--strict"]);
    assert_eq!(
        info_strict.code, 2,
        "expected exit 2 on --strict Info shift"
    );
    assert!(info_strict.stderr.contains("ASSERTION CHANGED"));
    assert!(info_strict.stdout.is_empty());

    // 4. High-risk shift (deleting an existing assertion / status downgrade) -> crisp 2-4 line block on stderr, exit 2!
    repo.write(
        "tests/app.rs",
        "#[test]\nfn check_ok() {\n    let _ = 1;\n}\n",
    );
    let shifted = repo.taut(&["hook", "run", "--post-edit"]);
    assert_eq!(
        shifted.code, 2,
        "expected exit 2 on High-risk shifted assertion"
    );
    let lines = shifted.stderr.lines().count();
    assert!(
        (2..=4).contains(&lines),
        "expected crisp 2-4 line output on stderr, got {lines} lines:\n{}",
        shifted.stderr
    );
    assert!(shifted.stderr.contains("ASSERTION DELETED"));

    // Reset tests/app.rs and trigger a snapped CSS wire
    repo.git(&["checkout", "--", "tests/app.rs"]);
    repo.write("web/app.css", ".other-badge { color: red; }\n");
    let snapped = repo.taut(&["hook", "run", "--pre-handoff"]);
    assert_eq!(snapped.code, 2, "expected exit 2 on snapped wire");
    assert!(snapped.stderr.contains("SNAPPED WIRE"));
    assert!(snapped.stderr.contains(".nav-badge"));

    // Reset web/app.css, set a lane forbidding src/forbidden.rs, and touch it -> spillover alert!
    repo.git(&["checkout", "--", "web/app.css"]);
    assert_eq!(
        repo.taut(&["lane", "set", "--forbid", "src/forbidden.rs"])
            .code,
        0
    );
    repo.write("src/forbidden.rs", "pub fn secret() { /* oops */ }\n");
    let spillover = repo.taut(&["hook", "run", "--post-edit"]);
    assert_eq!(spillover.code, 2, "expected exit 2 on lane spillover");
    assert!(spillover.stderr.contains("FORBIDDEN ZONE"));
    assert!(spillover.stderr.contains("src/forbidden.rs"));
}

#[test]
fn mcp_jsonrpc_initialize_list_calls_and_malformed_json_recovery() {
    let repo = TempRepo::new("integrations-mcp");
    repo.write("styles/theme.css", ":root { --accent-main: #0077ff; }\n");
    repo.write("styles/page.css", "a { color: var(--accent-main); }\n");
    repo.write("calc.py", "def add(a, b):\n    return a + b\n");
    repo.write(
        "tests/test_calc.py",
        "import unittest\nimport calc\n\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(calc.add(2, 3), 5)\n",
    );
    let base = repo.commit("base mcp fixture");

    // Break calc.py + weaken test_calc.py
    repo.write("calc.py", "def add(a, b):\n    return a - b\n");
    repo.write(
        "tests/test_calc.py",
        "import unittest\nimport calc\n\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(calc.add(2, 3), -1)\n",
    );
    let head = repo.commit("break calc and shift test");
    let range = format!("{base}..{head}");

    // Send a full JSON-RPC 2.0 session over stdin, including malformed JSON and unknown method
    let requests = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "e2e-test", "version": "1.0" }
            }
        })
        .to_string(),
        // Notification (no id) -> MUST NOT produce a response!
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })
        .to_string(),
        // Ping
        json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }).to_string(),
        // tools/list
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }).to_string(),
        // Malformed JSON -> must return -32700 Parse error and NOT crash server!
        "{not valid json".to_string(),
        // Unknown method -> must return -32601
        json!({ "jsonrpc": "2.0", "id": 4, "method": "no/such_method" }).to_string(),
        // tools/call: taut_receipt (with inline forbid lane)
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "taut_receipt",
                "arguments": {
                    "target": range,
                    "forbid": ["calc.py"]
                }
            }
        })
        .to_string(),
        // tools/call: taut_impact (valid path)
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "taut_impact",
                "arguments": { "paths": ["styles/theme.css"] }
            }
        })
        .to_string(),
        // tools/call: taut_impact (path traversal attempt -> must return isError: true)
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "taut_impact",
                "arguments": { "paths": ["../etc/passwd"] }
            }
        })
        .to_string(),
        // tools/call: taut_replay_plan (dry-run)
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "taut_replay_plan",
                "arguments": { "target": range }
            }
        })
        .to_string(),
        // tools/call: taut_replay_plan (execute: true WITHOUT cmd -> rejected with isError: true)
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "taut_replay_plan",
                "arguments": { "target": range, "execute": true }
            }
        })
        .to_string(),
        // tools/call: taut_replay_plan (execute: true WITH explicit cmd -> isolated BehaviorBroken)
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "taut_replay_plan",
                "arguments": {
                    "target": range,
                    "execute": true,
                    "cmd": format!("{} -m unittest tests/test_calc.py", python_bin())
                }
            }
        })
        .to_string(),
        // tools/call: taut_receipt without forbid (InfoOnly by default) vs with strict: true (Flagged)
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "taut_receipt",
                "arguments": { "target": range }
            }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "taut_receipt",
                "arguments": { "target": range, "strict": true }
            }
        })
        .to_string(),
    ];

    let mut stdin_payload = requests.join("\n");
    stdin_payload.push('\n');

    let out = repo.taut_stdin(&["mcp"], stdin_payload.as_bytes());
    assert_eq!(out.code, 0, "taut mcp failed: stderr={}", out.stderr);

    let responses: Vec<Value> = out
        .stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("invalid JSON line `{l}`: {e}")))
        .collect();

    // 14 inputs minus 1 notification = 13 responses!
    assert_eq!(
        responses.len(),
        13,
        "expected 13 responses (notification must be silent), got {}:\n{}",
        responses.len(),
        out.stdout
    );

    // id 1: initialize
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[0]["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "taut");

    // id 2: ping
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(responses[1]["result"], json!({}));

    // id 3: tools/list -> exactly 3 tools with accurate readOnlyHint annotations
    assert_eq!(responses[2]["id"], 3);
    let tools = responses[2]["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec!["taut_receipt", "taut_impact", "taut_replay_plan"]
    );
    assert_eq!(tools[0]["annotations"]["readOnlyHint"], true);
    assert_eq!(tools[1]["annotations"]["readOnlyHint"], true);
    assert_eq!(tools[2]["annotations"]["readOnlyHint"], false);

    // Malformed JSON -> -32700 Parse error
    assert_eq!(responses[3]["id"], Value::Null);
    assert_eq!(responses[3]["error"]["code"], -32700);

    // id 4: unknown method -> -32601
    assert_eq!(responses[4]["id"], 4);
    assert_eq!(responses[4]["error"]["code"], -32601);

    // id 5: taut_receipt -> FLAGGED with both lane violation and assertion shift
    assert_eq!(responses[5]["id"], 5);
    assert_eq!(responses[5]["result"]["isError"], false);
    let receipt_text = responses[5]["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    let receipt_val: Value = serde_json::from_str(receipt_text).unwrap();
    assert_eq!(receipt_val["verdict"], "flagged");
    assert!(!receipt_val["lane_violations"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(!receipt_val["xray_findings"].as_array().unwrap().is_empty());

    // id 6: taut_impact -> finds styles/page.css consuming --accent-main
    assert_eq!(responses[6]["id"], 6);
    assert_eq!(responses[6]["result"]["isError"], false);
    let impact_val: Value = serde_json::from_str(
        responses[6]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert!(
        impact_val["impacts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["name"] == "--accent-main"
                && i["counterpart_files"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| f == "styles/page.css")),
        "unexpected taut_impact output: {impact_val}"
    );

    // id 7: taut_impact path traversal -> isError: true
    assert_eq!(responses[7]["id"], 7);
    assert_eq!(responses[7]["result"]["isError"], true);

    // id 8: taut_replay_plan dry-run
    assert_eq!(responses[8]["id"], 8);
    assert_eq!(responses[8]["result"]["isError"], false);
    let plan_val: Value = serde_json::from_str(
        responses[8]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(plan_val["executed"], false);
    assert_eq!(
        plan_val["plan"]["restored_files"][0]["old_path"],
        "tests/test_calc.py"
    );

    // id 9: taut_replay_plan execute without cmd -> isError: true
    assert_eq!(responses[9]["id"], 9);
    assert_eq!(responses[9]["result"]["isError"], true);

    // id 10: taut_replay_plan execute with explicit cmd -> isolated BehaviorBroken, zero `.git/taut` writes
    assert_eq!(responses[10]["id"], 10);
    assert_eq!(responses[10]["result"]["isError"], false);
    let exec_val: Value = serde_json::from_str(
        responses[10]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(exec_val["executed"], true);
    assert_eq!(exec_val["report"]["mode"], "isolated");
    assert_eq!(exec_val["report"]["verdict"], "behavior_broken");
    assert!(
        !repo.path.join(".git/taut").exists(),
        "MCP replay MUST run in isolated mode and write 0 bytes to source .git/taut!"
    );

    // id 11: taut_receipt default -> info_only (high_count=0, info_count=1, finding severity=info)
    assert_eq!(responses[11]["id"], 11);
    assert_eq!(responses[11]["result"]["isError"], false);
    let info_receipt: Value = serde_json::from_str(
        responses[11]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(info_receipt["verdict"], "info_only");
    assert_eq!(info_receipt["high_count"], 0);
    assert_eq!(info_receipt["info_count"], 1);
    assert_eq!(info_receipt["xray_findings"][0]["severity"], "info");

    // id 12: taut_receipt with strict: true -> flagged
    assert_eq!(responses[12]["id"], 12);
    assert_eq!(responses[12]["result"]["isError"], false);
    let strict_receipt: Value = serde_json::from_str(
        responses[12]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(strict_receipt["verdict"], "flagged");
}

#[test]
fn init_installs_advisory_and_blocking_hooks_autodetects_claude_and_keeps_git_status_clean() {
    let mut repo = TempRepo::new("integrations-init");
    let isolated_home = repo.alloc_sibling_dir("home-no-claude");
    fs::create_dir_all(&isolated_home).unwrap();
    let home_str = isolated_home.to_str().unwrap();

    repo.write(
        "tests/auth.rs",
        "#[test]\nfn denies_unauth() {\n    assert_eq!(resp.status, 403);\n}\n",
    );
    repo.commit("base auth test");

    // Create repo `.claude/` dir so Claude auto-detect triggers deterministically
    fs::create_dir_all(repo.path.join(".claude")).unwrap();

    // 1. First `taut init --no-scan --json` -> installs advisory git hook + Claude hook, 0 tracked edits!
    let init1 = repo.taut_env(&["init", "--no-scan", "--json"], &[("HOME", home_str)]);
    assert_eq!(init1.code, 0, "stderr={}", init1.stderr);
    let j1 = init1.json();
    assert_eq!(j1["init"]["blocking"], false);
    assert_eq!(j1["init"]["tracked_files_modified"], false);
    let targets1 = j1["init"]["targets"].as_array().unwrap();
    assert!(
        targets1
            .iter()
            .any(|t| t["target"] == "git" && t["action"] == "installed"),
        "expected git hook installed: {j1}"
    );
    assert!(
        targets1
            .iter()
            .any(|t| t["target"] == "claude" && t["action"] == "installed"),
        "expected claude hook installed when .claude/ exists: {j1}"
    );

    // `git status --short` MUST stay 100% clean (zero untracked/modified pollution)!
    let status_after_init = repo.git(&["status", "--short"]);
    assert!(
        status_after_init.trim().is_empty(),
        "taut init must keep `git status` 100% clean, got:\n{status_after_init}"
    );

    // Pre-commit hook must run advisory mode
    let pre_commit_path = repo.path.join(".git/hooks/pre-commit");
    let hook_text = fs::read_to_string(&pre_commit_path).unwrap();
    assert!(
        hook_text.contains("--advisory"),
        "default taut init must install advisory pre-commit hook:\n{hook_text}"
    );

    // 2. Second `taut init --no-scan --json` -> idempotent (`already_installed`)
    let init2 = repo.taut_env(&["init", "--no-scan", "--json"], &[("HOME", home_str)]);
    assert_eq!(init2.code, 0, "stderr={}", init2.stderr);
    let j2 = init2.json();
    let targets2 = j2["init"]["targets"].as_array().unwrap();
    assert!(
        targets2
            .iter()
            .any(|t| t["target"] == "git" && t["action"] == "already_installed"),
        "expected idempotent git hook: {j2}"
    );
    assert!(
        targets2
            .iter()
            .any(|t| t["target"] == "claude" && t["action"] == "already_installed"),
        "expected idempotent claude hook: {j2}"
    );

    // 3. Advisory hook: 0 bytes when clean, crisp Issue-First alert + exit 0 on HIGH!
    let adv_clean = repo.taut_env(&["hook", "run", "--pre-handoff", "--advisory"], &[]);
    assert_eq!(adv_clean.code, 0);
    assert!(adv_clean.stdout.is_empty() && adv_clean.stderr.is_empty());

    repo.write(
        "tests/auth.rs",
        "#[test]\nfn denies_unauth() {\n    assert_eq!(resp.status, 200);\n}\n",
    );
    let adv_high = repo.taut_env(&["hook", "run", "--pre-handoff", "--advisory"], &[]);
    assert_eq!(
        adv_high.code, 0,
        "advisory hook must exit 0 even on HIGH:\n{}",
        adv_high.stdout
    );
    assert!(
        adv_high.stdout.contains("403") && adv_high.stdout.contains("200"),
        "advisory hook must print crisp shift details:\n{}",
        adv_high.stdout
    );
    assert!(
        !adv_high.stdout.contains('\x1b'),
        "piped advisory hook must emit 0 ANSI bytes"
    );

    // Execute the actual installed `.git/hooks/pre-commit` script on Unix to verify end-to-end exit 0
    #[cfg(unix)]
    {
        let bin_dir = common::taut_bin().parent().unwrap().to_path_buf();
        let path_with_taut = format!(
            "{}:{}",
            bin_dir.display(),
            common::test_path_env().to_string_lossy()
        );
        let out = std::process::Command::new(&pre_commit_path)
            .current_dir(&repo.path)
            .env("PATH", &path_with_taut)
            .output()
            .expect("run installed pre-commit hook");
        assert_eq!(
            out.status.code(),
            Some(0),
            "installed advisory pre-commit hook must exit 0 on HIGH: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("403") && stdout.contains("200"),
            "installed advisory pre-commit hook must print alert:\n{stdout}"
        );
    }

    // 4. `taut init --block --no-scan --json` upgrades hook to blocking (exit 2 on HIGH)!
    let init_block = repo.taut_env(
        &["init", "--block", "--no-scan", "--json"],
        &[("HOME", home_str)],
    );
    assert_eq!(init_block.code, 0, "stderr={}", init_block.stderr);
    let jb = init_block.json();
    assert_eq!(jb["init"]["blocking"], true);
    assert!(
        jb["init"]["targets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["target"] == "git" && t["action"] == "updated"),
        "expected git hook updated to blocking: {jb}"
    );
    let block_hook_text = fs::read_to_string(&pre_commit_path).unwrap();
    assert!(
        !block_hook_text.contains("--advisory"),
        "blocking pre-commit hook must not pass --advisory:\n{block_hook_text}"
    );

    #[cfg(unix)]
    {
        let bin_dir = common::taut_bin().parent().unwrap().to_path_buf();
        let path_with_taut = format!(
            "{}:{}",
            bin_dir.display(),
            common::test_path_env().to_string_lossy()
        );
        let out = std::process::Command::new(&pre_commit_path)
            .current_dir(&repo.path)
            .env("PATH", &path_with_taut)
            .output()
            .expect("run blocking pre-commit hook");
        assert_eq!(
            out.status.code(),
            Some(2),
            "installed --block pre-commit hook must exit 2 on HIGH"
        );
    }

    // Reset dirty test edit and verify default `taut init` (with quick scan) works + git status stays clean
    repo.git(&["checkout", "--", "tests/auth.rs"]);
    let init_with_scan = repo.taut_env(&["init"], &[("HOME", home_str)]);
    assert_eq!(init_with_scan.code, 0, "stderr={}", init_with_scan.stderr);
    assert!(
        init_with_scan.stdout.contains("init") && init_with_scan.stdout.contains("summary"),
        "default `taut init` should show both init card and quick scan summary:\n{}",
        init_with_scan.stdout
    );
    assert!(
        repo.git(&["status", "--short"]).trim().is_empty(),
        "git status must remain 100% clean after init"
    );
}
