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
    assert!(info_strict.stdout.contains("ASSERTION CHANGED"));

    // 4. High-risk shift (deleting an existing assertion / status downgrade) -> crisp 2-4 line block, exit 2!
    repo.write(
        "tests/app.rs",
        "#[test]\nfn check_ok() {\n    let _ = 1;\n}\n",
    );
    let shifted = repo.taut(&["hook", "run", "--post-edit"]);
    assert_eq!(
        shifted.code, 2,
        "expected exit 2 on High-risk shifted assertion"
    );
    let lines = shifted.stdout.lines().count();
    assert!(
        (2..=4).contains(&lines),
        "expected crisp 2-4 line output, got {lines} lines:\n{}",
        shifted.stdout
    );
    assert!(shifted.stdout.contains("ASSERTION DELETED"));

    // Reset tests/app.rs and trigger a snapped CSS wire
    repo.git(&["checkout", "--", "tests/app.rs"]);
    repo.write("web/app.css", ".other-badge { color: red; }\n");
    let snapped = repo.taut(&["hook", "run", "--pre-handoff"]);
    assert_eq!(snapped.code, 2, "expected exit 2 on snapped wire");
    assert!(snapped.stdout.contains("SNAPPED WIRE"));
    assert!(snapped.stdout.contains(".nav-badge"));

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
    assert!(spillover.stdout.contains("FORBIDDEN ZONE"));
    assert!(spillover.stdout.contains("src/forbidden.rs"));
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
