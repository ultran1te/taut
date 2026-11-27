mod common;

use common::TempRepo;

fn assert_zero_ansi(label: &str, text: &str) {
    assert!(
        !text.contains('\x1b'),
        "{label}: expected ZERO ANSI escape bytes, got:\n{text:?}"
    );
}

#[test]
fn zero_ansi_when_piped_no_color_clicolor0_term_dumb_flags_json_and_hooks() {
    let repo = TempRepo::new("ui-zero-ansi");
    repo.write("styles/app.css", ".banner { color: red; }\n");
    repo.write("web/index.html", "<div class=\"banner\">hi</div>\n");
    repo.write(
        "tests/status.rs",
        "#[test]\nfn checks_auth() {\n    assert_eq!(resp.status, 403);\n}\n",
    );
    let base = repo.commit("base ui fixture");

    repo.write(
        "tests/status.rs",
        "#[test]\nfn checks_auth() {\n    assert_eq!(resp.status, 200);\n}\n",
    );
    let head = repo.commit("downgrade 403 to 200");
    let range = format!("{base}..{head}");

    // 1. Default piped (non-TTY) across commands -> 0 ANSI bytes
    for args in [
        vec!["check", &range],
        vec!["scan", "-n", "5"],
        vec!["impact", "styles/app.css"],
        vec!["lane", "show"],
        vec!["replay", "--dry-run", &range],
        vec!["worktrees"],
    ] {
        let out = repo.taut_env(&args, &[]);
        assert_eq!(out.code, 0, "args={args:?} stderr={}", out.stderr);
        assert_zero_ansi(&format!("piped {args:?}"), &out.stdout);
        assert_zero_ansi(&format!("piped stderr {args:?}"), &out.stderr);
    }

    // 2. NO_COLOR=1, CLICOLOR=0, TERM=dumb override CLICOLOR_FORCE=1 -> 0 ANSI bytes
    for (env_name, env_val) in [("NO_COLOR", "1"), ("CLICOLOR", "0"), ("TERM", "dumb")] {
        let out = repo.taut_env(
            &["check", &range],
            &[("CLICOLOR_FORCE", "1"), (env_name, env_val)],
        );
        assert_eq!(out.code, 0, "stderr={}", out.stderr);
        assert_zero_ansi(&format!("{env_name}={env_val}"), &out.stdout);
    }

    // 3. --no-color, --agent, --json override CLICOLOR_FORCE=1 -> 0 ANSI bytes
    let no_color = repo.taut_env(&["--no-color", "check", &range], &[("CLICOLOR_FORCE", "1")]);
    assert_eq!(no_color.code, 0);
    assert_zero_ansi("--no-color", &no_color.stdout);

    let agent = repo.taut_env(&["--agent", "check", &range], &[("CLICOLOR_FORCE", "1")]);
    assert_eq!(agent.code, 0);
    assert_zero_ansi("--agent", &agent.stdout);
    assert!(
        !agent.stdout.contains('╭') && !agent.stdout.contains('╰'),
        "--agent output must omit decorative rails:\n{}",
        agent.stdout
    );

    let json_out = repo.taut_env(&["--json", "check", &range], &[("CLICOLOR_FORCE", "1")]);
    assert_eq!(json_out.code, 0);
    assert_zero_ansi("--json", &json_out.stdout);
    let _ = json_out.json();

    // 4. `taut hook run` emits 0 bytes when clean and 0 ANSI bytes when alerting (even with CLICOLOR_FORCE=1)
    let hook_clean = repo.taut_env(&["hook", "run", "--post-edit"], &[("CLICOLOR_FORCE", "1")]);
    assert_eq!(hook_clean.code, 0);
    assert!(hook_clean.stdout.is_empty() && hook_clean.stderr.is_empty());

    repo.write("tests/status.rs", "#[test]\nfn checks_auth() {}\n");
    let hook_alert = repo.taut_env(&["hook", "run", "--post-edit"], &[("CLICOLOR_FORCE", "1")]);
    assert_eq!(
        hook_alert.code, 2,
        "expected hook alert on deleted assertion"
    );
    assert_zero_ansi("hook run alert", &hook_alert.stdout);
    assert_zero_ansi("hook run alert stderr", &hook_alert.stderr);
}

#[test]
fn truecolor_brand_kit_glyphs_rounded_rails_gutter_and_micro_timings() {
    let repo = TempRepo::new("ui-truecolor-brand");
    repo.write(
        "tests/suite.rs",
        r#"#[test]
fn test_keep_copy() {
    assert_eq!(title, "Hello");
}

#[test]
fn test_status_gate() {
    assert_eq!(resp.status, 403);
}

#[test]
fn test_to_delete() {
    assert_eq!(guard, 1);
}
"#,
    );
    let c_base = repo.commit("base suite");

    // 1. TAUT commit: brand-new test added
    repo.write(
        "tests/extra.rs",
        "#[test]\nfn brand_new() {\n    assert_eq!(a, b);\n}\n",
    );
    let c_taut = repo.commit("add new test");

    // 2. SLACK commit: info-only routine copy update
    repo.write(
        "tests/suite.rs",
        r#"#[test]
fn test_keep_copy() {
    assert_eq!(title, "Welcome");
}

#[test]
fn test_status_gate() {
    assert_eq!(resp.status, 403);
}

#[test]
fn test_to_delete() {
    assert_eq!(guard, 1);
}
"#,
    );
    let c_slack = repo.commit("update greeting copy");

    // 3. FRAYED commit: remove existing test (no snapped-class findings)
    repo.write(
        "tests/suite.rs",
        r#"#[test]
fn test_keep_copy() {
    assert_eq!(title, "Welcome");
}

#[test]
fn test_status_gate() {
    assert_eq!(resp.status, 403);
}
"#,
    );
    let c_frayed = repo.commit("remove test_to_delete");

    // 4. SNAPPED commit: downgrade 403 -> 200
    repo.write(
        "tests/suite.rs",
        r#"#[test]
fn test_keep_copy() {
    assert_eq!(title, "Welcome");
}

#[test]
fn test_status_gate() {
    assert_eq!(resp.status, 200);
}
"#,
    );
    let c_snapped = repo.commit("downgrade status 403 to 200");

    let tc_env = [("CLICOLOR_FORCE", "1"), ("COLORTERM", "truecolor")];

    // TAUT (Emerald Wire #10B981 = 16;185;129 + Tensile Cyan #22D3EE = 34;211;238)
    let out_taut = repo.taut_env(&["check", &format!("{c_base}..{c_taut}")], &tc_env);
    assert_eq!(out_taut.code, 0);
    assert!(
        out_taut.stdout.contains("◈──◈"),
        "missing TAUT glyph:\n{}",
        out_taut.stdout
    );
    assert!(
        out_taut.stdout.contains("TAUT"),
        "missing TAUT label:\n{}",
        out_taut.stdout
    );
    assert!(
        out_taut.stdout.contains("\x1b[38;2;34;211;238m"),
        "expected Tensile Cyan truecolor ANSI:\n{:?}",
        out_taut.stdout
    );
    assert!(
        out_taut.stdout.contains("\x1b[38;2;16;185;129m"),
        "expected Emerald Wire truecolor ANSI:\n{:?}",
        out_taut.stdout
    );
    assert!(
        out_taut.stdout.contains("taut")
            && out_taut
                .stdout
                .contains(concat!("v", env!("CARGO_PKG_VERSION"))),
        "missing versioned lockup:\n{}",
        out_taut.stdout
    );
    assert!(
        out_taut.stdout.contains("╭─")
            && out_taut.stdout.contains('│')
            && out_taut.stdout.contains("╰─"),
        "missing rounded rails:\n{}",
        out_taut.stdout
    );
    assert!(
        out_taut.stdout.contains("ms"),
        "missing micro-timing:\n{}",
        out_taut.stdout
    );

    // Verify 2-space left gutter on every non-empty line in plain mode
    let plain_taut = repo.taut_env(&["check", &format!("{c_base}..{c_taut}")], &[]);
    for line in plain_taut.stdout.lines().filter(|l| !l.is_empty()) {
        assert!(
            line.starts_with("  "),
            "every non-empty rendered line must have a 2-space left gutter, got: {line:?}"
        );
    }

    // SLACK (Amber Tension #F59E0B = 245;158;11)
    let out_slack = repo.taut_env(&["check", &format!("{c_taut}..{c_slack}")], &tc_env);
    assert_eq!(out_slack.code, 0);
    assert!(
        out_slack.stdout.contains("◈~~◈"),
        "missing SLACK glyph:\n{}",
        out_slack.stdout
    );
    assert!(
        out_slack.stdout.contains("SLACK"),
        "missing SLACK label:\n{}",
        out_slack.stdout
    );
    assert!(
        out_slack.stdout.contains("\x1b[38;2;245;158;11m"),
        "expected Amber Tension truecolor ANSI:\n{:?}",
        out_slack.stdout
    );

    // FRAYED (Violet Oxide #A78BFA = 167;139;250)
    let out_frayed = repo.taut_env(&["check", &format!("{c_slack}..{c_frayed}")], &tc_env);
    assert_eq!(out_frayed.code, 0);
    assert!(
        out_frayed.stdout.contains("◈··◈"),
        "missing FRAYED glyph:\n{}",
        out_frayed.stdout
    );
    assert!(
        out_frayed.stdout.contains("FRAYED"),
        "missing FRAYED label:\n{}",
        out_frayed.stdout
    );
    assert!(
        out_frayed.stdout.contains("\x1b[38;2;167;139;250m"),
        "expected Violet Oxide truecolor ANSI:\n{:?}",
        out_frayed.stdout
    );

    // SNAPPED (Signal Vermilion #EF4444 = 239;68;68) + `fix` rail
    let out_snapped = repo.taut_env(&["check", &format!("{c_frayed}..{c_snapped}")], &tc_env);
    assert_eq!(out_snapped.code, 0);
    assert!(
        out_snapped.stdout.contains("◈✕─◈"),
        "missing SNAPPED glyph:\n{}",
        out_snapped.stdout
    );
    assert!(
        out_snapped.stdout.contains("SNAPPED"),
        "missing SNAPPED label:\n{}",
        out_snapped.stdout
    );
    assert!(
        out_snapped.stdout.contains("\x1b[38;2;239;68;68m"),
        "expected Signal Vermilion truecolor ANSI:\n{:?}",
        out_snapped.stdout
    );
    assert!(
        out_snapped.stdout.contains("fix"),
        "missing fix rail on SNAPPED card:\n{}",
        out_snapped.stdout
    );
}

#[test]
fn non_tty_interactive_flags_and_bare_taut_never_hang_or_emit_raw_mode() {
    let repo = TempRepo::new("ui-non-tty-interactive");
    repo.write(
        "tests/ok.rs",
        "#[test]\nfn ok() {\n    assert_eq!(val, 1);\n}\n",
    );
    repo.commit("init test");

    // Bare `taut` in non-TTY falls back cleanly to branded help with exit 0 and 0 ANSI bytes
    let bare = repo.taut_env(&[], &[]);
    assert_eq!(bare.code, 0, "stderr={}", bare.stderr);
    assert!(bare.stdout.contains("◈──◈") && bare.stdout.contains("taut"));
    assert_zero_ansi("bare taut", &bare.stdout);
    assert_zero_ansi("bare taut stderr", &bare.stderr);

    // Bare `taut --no-input` and `taut --agent` exit 0 with 0 ANSI bytes
    let bare_no_input = repo.taut_env(&["--no-input"], &[]);
    assert_eq!(bare_no_input.code, 0);
    assert_zero_ansi("bare --no-input", &bare_no_input.stdout);

    let bare_agent = repo.taut_env(&["--agent"], &[("CLICOLOR_FORCE", "1")]);
    assert_eq!(bare_agent.code, 0);
    assert_zero_ansi("bare --agent", &bare_agent.stdout);

    // Non-TTY `-i` / interactive subcommands must NEVER hang or emit alternate-screen / raw-mode escapes
    for args in [
        vec!["scan", "-i"],
        vec!["check", "-i"],
        vec!["--no-input", "scan", "-i"],
        vec!["--no-input", "check", "-i"],
        vec!["lane", "set"],
        vec!["hook", "install"],
    ] {
        let out = repo.taut_env(&args, &[]);
        assert_zero_ansi(&format!("non-tty {args:?} stdout"), &out.stdout);
        assert_zero_ansi(&format!("non-tty {args:?} stderr"), &out.stderr);
        assert!(
            !out.stdout.contains("?1049h") && !out.stderr.contains("?1049h"),
            "non-TTY {args:?} must never emit alternate-screen sequence"
        );
    }
}

#[test]
fn ansi_escape_injection_is_sanitized_in_commit_messages_and_test_strings() {
    let repo = TempRepo::new("ui-escape-sanitization");
    repo.write(
        "tests/sec.rs",
        "#[test]\nfn check_msg() {\n    assert_eq!(resp.status, 403);\n    assert_eq!(msg, \"safe\");\n}\n",
    );
    let base = repo.commit("clean base");

    // Inject raw CSI clear-screen, OSC 52 clipboard write, OSC 8 hyperlink, and Bidi override
    // into BOTH the test assertion string AND the git commit subject!
    let evil_payload = "\x1b[2J\x1b[31mPWN\x1b]52;c;ZWFzdGVy\x07\x1b]8;;https://evil.test\x1b\\click\x1b]8;;\x1b\\\u{202E}rtl";
    repo.write(
        "tests/sec.rs",
        &format!(
            "#[test]\nfn check_msg() {{\n    assert_eq!(resp.status, 200);\n    assert_eq!(msg, \"{evil_payload}\");\n}}\n"
        ),
    );
    let head = repo.commit(&format!("fix: {evil_payload}"));
    let range = format!("{base}..{head}");

    // Plain / piped / --agent outputs must have ZERO ESC, BEL, or Bidi chars
    for args in [
        vec!["check", &range],
        vec!["check", "--all", &range],
        vec!["--agent", "check", "--all", &range],
        vec!["scan", "-n", "2", "--all"],
        vec!["--agent", "scan", "-n", "2", "--all"],
    ] {
        let out = repo.taut_env(&args, &[]);
        assert_eq!(out.code, 0, "args={args:?} stderr={}", out.stderr);
        assert_zero_ansi(&format!("sanitized {args:?}"), &out.stdout);
        assert!(
            !out.stdout.contains('\x07') && !out.stdout.contains('\u{202E}'),
            "BEL or Bidi override leaked in {args:?}:\n{:?}",
            out.stdout
        );
        assert!(
            !out.stdout.contains("52;c;ZWFzdGVy") && !out.stdout.contains("https://evil.test"),
            "OSC payload body leaked in {args:?}:\n{:?}",
            out.stdout
        );
    }

    // Even with CLICOLOR_FORCE=1 (theme ANSI enabled), hostile CSI/OSC/BEL/Bidi MUST be stripped!
    let forced = repo.taut_env(
        &["check", "--all", &range],
        &[("CLICOLOR_FORCE", "1"), ("COLORTERM", "truecolor")],
    );
    assert_eq!(forced.code, 0);
    assert!(
        !forced.stdout.contains("\x1b[2J")
            && !forced.stdout.contains("\x1b]52;")
            && !forced.stdout.contains("\x1b]8;")
            && !forced.stdout.contains("52;c;ZWFzdGVy")
            && !forced.stdout.contains("https://evil.test")
            && !forced.stdout.contains('\x07')
            && !forced.stdout.contains('\u{202E}'),
        "hostile escape leaked under CLICOLOR_FORCE=1:\n{:?}",
        forced.stdout
    );
}

#[test]
fn issue_first_two_line_layout_puts_actual_diff_before_deep_file_path() {
    let repo = TempRepo::new("ui-issue-first");
    let deep_file = "crates/very/deep/module/tests/long_test_file.rs";
    let deep_fn = "very_long_test_function_name";

    repo.write(
        deep_file,
        &format!(
            "#[test]\nfn {deep_fn}() {{\n    assert_eq!(a.status, 404);\n}}\n\n#[test]\nfn removed_guard_test() {{\n    assert!(ok);\n}}\n"
        ),
    );
    let base = repo.commit("base deep test");

    repo.write(
        deep_file,
        &format!("#[test]\nfn {deep_fn}() {{\n    assert_eq!(a.status, 200);\n}}\n"),
    );
    let head = repo.commit("downgrade deep status 404 to 200 and remove guard");
    let range = format!("{base}..{head}");

    // 1. Human rounded-rail `taut check`: Line 1 has actual diff (`404` -> `200`), Line 2 has muted `in <path> :: <fn>`
    let out = repo.taut_env(&["check", &range], &[]);
    assert_eq!(out.code, 0, "stderr={}", out.stderr);
    let lines: Vec<&str> = out.stdout.lines().collect();

    let assert_idx = lines
        .iter()
        .position(|l| l.contains("ASSERTION CHANGED"))
        .unwrap_or_else(|| panic!("expected ASSERTION CHANGED line:\n{}", out.stdout));
    let line1 = lines[assert_idx];
    let line2 = lines
        .get(assert_idx + 1)
        .copied()
        .unwrap_or_else(|| panic!("expected Line 2 context after Line 1:\n{}", out.stdout));

    assert!(
        line1.contains("404") && line1.contains("200"),
        "Line 1 must lead with the actual issue (404 → 200), got:\n  L1: {line1}\n  L2: {line2}"
    );
    assert!(
        !line1.contains(deep_file),
        "Line 1 must NOT bury the issue behind the deep file path, got:\n  L1: {line1}"
    );
    assert!(
        line2.contains("in ") && line2.contains(deep_file) && line2.contains(deep_fn),
        "Line 2 must carry the indented file + symbol location, got:\n  L1: {line1}\n  L2: {line2}"
    );

    // Also verify TEST REMOVED puts test name on Line 1 and `in <path>` on Line 2
    let rem_idx = lines
        .iter()
        .position(|l| l.contains("TEST REMOVED"))
        .unwrap_or_else(|| panic!("expected TEST REMOVED line:\n{}", out.stdout));
    assert!(
        lines[rem_idx].contains("removed_guard_test") && !lines[rem_idx].contains(deep_file),
        "TEST REMOVED Line 1 must show test name before path, got: {}",
        lines[rem_idx]
    );
    assert!(
        lines[rem_idx + 1].contains("in ") && lines[rem_idx + 1].contains(deep_file),
        "TEST REMOVED Line 2 must show path, got: {}",
        lines[rem_idx + 1]
    );

    // 2. `taut scan -n 2` uses the exact same Issue-First two-line layout
    let scan = repo.taut_env(&["scan", "-n", "2"], &[]);
    assert_eq!(scan.code, 0, "stderr={}", scan.stderr);
    let scan_lines: Vec<&str> = scan.stdout.lines().collect();
    let s_idx = scan_lines
        .iter()
        .position(|l| l.contains("ASSERTION CHANGED"))
        .unwrap_or_else(|| panic!("expected ASSERTION CHANGED in scan:\n{}", scan.stdout));
    assert!(
        scan_lines[s_idx].contains("404")
            && scan_lines[s_idx].contains("200")
            && !scan_lines[s_idx].contains(deep_file),
        "scan Line 1 must lead with issue, got: {}",
        scan_lines[s_idx]
    );
    assert!(
        scan_lines[s_idx + 1].contains(deep_file),
        "scan Line 2 must show path, got: {}",
        scan_lines[s_idx + 1]
    );

    // 3. `--agent` mode keeps compact 1-line issue-first (issue appears BEFORE path)
    let agent = repo.taut_env(&["--agent", "check", &range], &[]);
    assert_eq!(agent.code, 0);
    let agent_line = agent
        .stdout
        .lines()
        .find(|l| l.contains("ASSERTION CHANGED"))
        .unwrap_or_else(|| panic!("expected ASSERTION CHANGED in --agent:\n{}", agent.stdout));
    let pos_issue = agent_line.find("404").expect("404 in --agent line");
    let pos_path = agent_line.find(deep_file).expect("path in --agent line");
    assert!(
        pos_issue < pos_path,
        "--agent line must put issue before path: {agent_line}"
    );
}
