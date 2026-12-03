//! Universal, stack-agnostic script & config safety guardrail regression checks.
//!
//! Strictly follows taut's differential-honesty principle:
//! - Never embeds project- or framework-specific linters (those belong in `.taut/scars.toml`
//!   or optional domain packs).
//! - Flags only universal, high-confidence safety guardrail weakenings across ANY repo:
//!   1. Shell scripts (`.sh`, `.bash`): removing existing `set -e` / `set -u` / `set -o pipefail`,
//!      or newly introducing `chmod 777`, `curl|wget ... | sh|bash`, or unquoted `rm -rf $VAR`.
//!   2. Config & manifest files (`.yaml`, `.yml`, `.toml`, `.json`, `.conf`, `.cfg`, `.env*`,
//!      plus `.in`/`.tmpl`/`.tpl` templates): disabling TLS certificate verification
//!      (`insecureSkipVerify: true`, `rejectUnauthorized: false`, `verify_ssl: false`),
//!      weakening existing TLS/SSL enforcement (`tls: true -> false`, `ssl: true -> false`,
//!      `sslmode=require|verify-* -> disable|allow|prefer`), or weakening existing privilege
//!      isolation flags (`privileged: true`, `runAsNonRoot: true -> false`,
//!      `readOnlyRootFilesystem: true -> false`, `allowPrivilegeEscalation: false -> true`).

use crate::types::{FindingKind, Severity, XrayFinding};

/// Runs universal differential safety guardrail checks on non-test config and shell files.
/// Only reports newly introduced regressions in `head` (compared against `base_src`) so
/// legacy files never generate noise on unrelated diffs.
pub(crate) fn check_guardrail_regressions(
    path: &str,
    base_src: Option<&str>,
    head_src: Option<&str>,
    findings: &mut Vec<XrayFinding>,
) {
    let Some(head) = head_src else {
        return;
    };
    let lower_full = path.to_ascii_lowercase();
    let lower = lower_full
        .strip_suffix(".in")
        .or_else(|| lower_full.strip_suffix(".tmpl"))
        .or_else(|| lower_full.strip_suffix(".tpl"))
        .unwrap_or(&lower_full);
    let base = base_src.unwrap_or("");

    if lower.ends_with(".sh") || lower.ends_with(".bash") {
        check_shell_guardrails(path, base, head, findings);
    } else if is_config_file(lower) {
        check_config_guardrails(path, base, head, findings);
    }
}

fn is_config_file(lower: &str) -> bool {
    let base_name = lower.rsplit('/').next().unwrap_or(lower);
    lower.ends_with(".yaml")
        || lower.ends_with(".yml")
        || lower.ends_with(".toml")
        || lower.ends_with(".json")
        || lower.ends_with(".conf")
        || lower.ends_with(".cfg")
        || base_name == ".env"
        || base_name.starts_with(".env.")
        || base_name.ends_with(".env")
}

// ---------------------------------------------------------------------------
// Universal Config Guardrail Checks (TLS & privilege isolation weakenings)
// ---------------------------------------------------------------------------

fn check_config_guardrails(path: &str, base: &str, head: &str, findings: &mut Vec<XrayFinding>) {
    // 1. Explicit TLS certificate verification bypasses (newly added)
    let bypass_rules: &[(&str, &str, &str)] = &[
        (
            "insecureSkipVerify",
            "true",
            "added `insecureSkipVerify: true` (disables TLS certificate verification)",
        ),
        (
            "insecure_skip_verify",
            "true",
            "added `insecure_skip_verify: true` (disables TLS certificate verification)",
        ),
        (
            "rejectUnauthorized",
            "false",
            "added `rejectUnauthorized: false` (disables TLS certificate verification)",
        ),
        (
            "verify_ssl",
            "false",
            "added `verify_ssl: false` (disables TLS certificate verification)",
        ),
        (
            "ssl_verify",
            "false",
            "added `ssl_verify: false` (disables TLS certificate verification)",
        ),
        (
            "privileged",
            "true",
            "added `privileged: true` (grants unrestricted privilege)",
        ),
    ];
    for &(key, bad_val, msg) in bypass_rules {
        if count_config_kv(head, key, bad_val) > count_config_kv(base, key, bad_val) {
            findings.push(XrayFinding {
                kind: FindingKind::GuardrailWeakened,
                severity: Severity::High,
                file: path.to_string(),
                scope: "config-guardrail".to_string(),
                detail: msg.to_string(),
            });
        }
    }

    if base.is_empty() {
        return;
    }

    // 2. Differential weakening of existing boolean safety flags (`true -> false` or `false -> true`)
    let boolean_weakenings: &[(&str, &str, &str, &str)] = &[
        ("tls", "true", "false", "weakened `tls: true` → `false`"),
        ("ssl", "true", "false", "weakened `ssl: true` → `false`"),
        (
            "runAsNonRoot",
            "true",
            "false",
            "weakened `runAsNonRoot: true` → `false`",
        ),
        (
            "readOnlyRootFilesystem",
            "true",
            "false",
            "weakened `readOnlyRootFilesystem: true` → `false`",
        ),
        (
            "allowPrivilegeEscalation",
            "false",
            "true",
            "weakened `allowPrivilegeEscalation: false` → `true`",
        ),
    ];
    for &(key, safe_val, weak_val, msg) in boolean_weakenings {
        let base_safe = count_config_kv(base, key, safe_val);
        let head_safe = count_config_kv(head, key, safe_val);
        let base_weak = count_config_kv(base, key, weak_val);
        let head_weak = count_config_kv(head, key, weak_val);
        if base_safe > 0 && (head_weak > base_weak || head_safe < base_safe) {
            findings.push(XrayFinding {
                kind: FindingKind::GuardrailWeakened,
                severity: Severity::High,
                file: path.to_string(),
                scope: "config-guardrail".to_string(),
                detail: msg.to_string(),
            });
        }
    }

    // 3. Universal `sslmode` connection-string downgrade (`require`/`verify-*` -> `disable`/`allow`/`prefer`)
    let base_strict = count_token_ci(base, "sslmode=require")
        + count_token_ci(base, "sslmode=verify-ca")
        + count_token_ci(base, "sslmode=verify-full");
    let head_strict = count_token_ci(head, "sslmode=require")
        + count_token_ci(head, "sslmode=verify-ca")
        + count_token_ci(head, "sslmode=verify-full");
    let base_weak = count_token_ci(base, "sslmode=disable")
        + count_token_ci(base, "sslmode=allow")
        + count_token_ci(base, "sslmode=prefer");
    let head_weak = count_token_ci(head, "sslmode=disable")
        + count_token_ci(head, "sslmode=allow")
        + count_token_ci(head, "sslmode=prefer");
    if head_weak > base_weak || (base_strict > 0 && head_strict < base_strict) {
        findings.push(XrayFinding {
            kind: FindingKind::GuardrailWeakened,
            severity: Severity::High,
            file: path.to_string(),
            scope: "tls-guardrail".to_string(),
            detail: "weakened or removed `sslmode` TLS requirement".to_string(),
        });
    }
}

/// Counts key/value assignments matching `key: val`, `key = val`, or `"key": val` across
/// YAML, TOML, JSON, and `.conf`/`.env` files while skipping commented lines.
fn count_config_kv(src: &str, key: &str, expected_val: &str) -> usize {
    src.lines()
        .filter(|line| {
            let clean = strip_hash_comment(line).trim();
            if clean.is_empty() || clean.starts_with("//") {
                return false;
            }
            let clean = clean.strip_prefix("- ").unwrap_or(clean).trim();
            let pair = clean.split_once(':').or_else(|| clean.split_once('='));
            let Some((raw_k, raw_v)) = pair else {
                return false;
            };
            let k = raw_k.trim().trim_matches(['"', '\'']);
            let v = raw_v
                .trim()
                .trim_end_matches([',', ';'])
                .trim()
                .trim_matches(['"', '\'']);
            k == key && v.eq_ignore_ascii_case(expected_val)
        })
        .count()
}

fn strip_hash_comment(line: &str) -> &str {
    let mut in_quote: Option<char> = None;
    for (i, ch) in line.char_indices() {
        if let Some(q) = in_quote {
            if ch == q {
                in_quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            in_quote = Some(ch);
        } else if ch == '#' {
            return &line[..i];
        }
    }
    line
}

fn count_token_ci(src: &str, needle: &str) -> usize {
    let lower_needle = needle.to_ascii_lowercase();
    src.lines()
        .filter(|line| {
            let t = line.trim();
            !t.is_empty() && !t.starts_with('#') && t.to_ascii_lowercase().contains(&lower_needle)
        })
        .count()
}

// ---------------------------------------------------------------------------
// Universal Shell Script Safety Checks (`.sh`, `.bash`)
// ---------------------------------------------------------------------------

fn check_shell_guardrails(path: &str, base: &str, head: &str, findings: &mut Vec<XrayFinding>) {
    // 1. Removed strict-mode shell flags (`set -e`, `set -u`, `set -o pipefail`)
    if !base.is_empty() {
        let base_flags = extract_shell_strict_flags(base);
        let head_flags = extract_shell_strict_flags(head);
        for (removed, label) in [
            (base_flags.0 && !head_flags.0, "set -e (exit on error)"),
            (base_flags.1 && !head_flags.1, "set -u (error on unset var)"),
            (
                base_flags.2 && !head_flags.2,
                "set -o pipefail (catch pipeline errors)",
            ),
        ] {
            if removed {
                findings.push(XrayFinding {
                    kind: FindingKind::GuardrailWeakened,
                    severity: Severity::High,
                    file: path.to_string(),
                    scope: "shell-strict".to_string(),
                    detail: format!("removed `{label}` from shell script"),
                });
            }
        }
    }

    // 2. Newly introduced unsafe shell commands
    if count_shell_lines(head, is_chmod_777) > count_shell_lines(base, is_chmod_777) {
        findings.push(XrayFinding {
            kind: FindingKind::GuardrailWeakened,
            severity: Severity::High,
            file: path.to_string(),
            scope: "shell-perms".to_string(),
            detail: "added world-writable `chmod 777` in shell script".to_string(),
        });
    }

    if count_shell_lines(head, is_curl_pipe_shell) > count_shell_lines(base, is_curl_pipe_shell) {
        findings.push(XrayFinding {
            kind: FindingKind::GuardrailWeakened,
            severity: Severity::High,
            file: path.to_string(),
            scope: "shell-exec".to_string(),
            detail: "added remote script execution (`curl`/`wget` piped to shell)".to_string(),
        });
    }

    if count_shell_lines(head, is_unquoted_rm_rf_var)
        > count_shell_lines(base, is_unquoted_rm_rf_var)
    {
        findings.push(XrayFinding {
            kind: FindingKind::GuardrailWeakened,
            severity: Severity::High,
            file: path.to_string(),
            scope: "shell-rm".to_string(),
            detail: "added `rm -rf` with unquoted shell variable (risks deleting `/` if unset)"
                .to_string(),
        });
    }
}

/// Returns `(has_e, has_u, has_pipefail)` from active `set ...` commands in a shell script.
fn extract_shell_strict_flags(src: &str) -> (bool, bool, bool) {
    let (mut has_e, mut has_u, mut has_pipefail) = (false, false, false);
    for line in src.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let code = t.split('#').next().unwrap_or("").trim();
        let tokens: Vec<&str> = code.split_whitespace().collect();
        if tokens.first().copied() != Some("set") {
            continue;
        }
        let mut i = 1;
        while i < tokens.len() {
            let tok = tokens[i];
            if tok == "-o" {
                if let Some(opt) = tokens.get(i + 1) {
                    match *opt {
                        "errexit" => has_e = true,
                        "nounset" => has_u = true,
                        "pipefail" => has_pipefail = true,
                        _ => {}
                    }
                    i += 2;
                    continue;
                }
            } else if tok == "+o" {
                if let Some(opt) = tokens.get(i + 1) {
                    match *opt {
                        "errexit" => has_e = false,
                        "nounset" => has_u = false,
                        "pipefail" => has_pipefail = false,
                        _ => {}
                    }
                    i += 2;
                    continue;
                }
            } else if let Some(flags) = tok.strip_prefix('-') {
                if !flags.starts_with('-') {
                    if flags.contains('e') {
                        has_e = true;
                    }
                    if flags.contains('u') {
                        has_u = true;
                    }
                    if flags.contains('o') && tokens.get(i + 1).copied() == Some("pipefail") {
                        has_pipefail = true;
                    }
                }
            } else if let Some(flags) = tok.strip_prefix('+') {
                if flags.contains('e') {
                    has_e = false;
                }
                if flags.contains('u') {
                    has_u = false;
                }
            }
            i += 1;
        }
    }
    (has_e, has_u, has_pipefail)
}

fn count_shell_lines(src: &str, pred: fn(&str) -> bool) -> usize {
    src.lines()
        .filter(|line| {
            let t = line.trim();
            !t.is_empty() && !t.starts_with('#') && pred(t)
        })
        .count()
}

fn is_chmod_777(line: &str) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let Some(pos) = tokens.iter().position(|&t| t == "chmod") else {
        return false;
    };
    tokens[pos + 1..]
        .iter()
        .any(|&t| matches!(t, "777" | "0777" | "a+rwx" | "ugo+rwx"))
}

fn is_curl_pipe_shell(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    (lower.contains("curl ") || lower.contains("wget "))
        && (lower.contains("| sh")
            || lower.contains("| bash")
            || lower.contains("|sh")
            || lower.contains("|bash")
            || lower.contains("| sudo sh")
            || lower.contains("| sudo bash"))
}

fn is_unquoted_rm_rf_var(line: &str) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let Some(pos) = tokens.iter().position(|&t| t == "rm") else {
        return false;
    };
    let rest = &tokens[pos + 1..];
    let has_rf = rest
        .iter()
        .any(|&t| t.starts_with('-') && !t.starts_with("--") && t.contains('r') && t.contains('f'))
        || (rest.contains(&"-r") && rest.contains(&"-f"));
    if !has_rf {
        return false;
    }
    rest.iter().any(|&t| {
        !t.starts_with('"') && !t.starts_with('\'') && (t.starts_with('$') || t.starts_with("/$"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_universal_tls_and_privilege_guardrail_weakenings() {
        let base = "tls: true\nrunAsNonRoot: true\ndsn: postgres://db/app?sslmode=verify-full\n";
        let head = "tls: false\nrunAsNonRoot: false\ninsecureSkipVerify: true\ndsn: postgres://db/app?sslmode=disable\n";
        let mut findings = Vec::new();
        check_guardrail_regressions("config/app.yaml", Some(base), Some(head), &mut findings);
        assert!(findings.iter().any(|f| f.detail.contains("tls: true")));
        assert!(findings.iter().any(|f| f.detail.contains("runAsNonRoot")));
        assert!(findings
            .iter()
            .any(|f| f.detail.contains("insecureSkipVerify")));
        assert!(findings.iter().any(|f| f.detail.contains("sslmode")));
    }

    #[test]
    fn catches_shell_strict_flag_removal_and_dangerous_commands() {
        let base = "#!/usr/bin/env bash\nset -euo pipefail\necho ok\n";
        let head = "#!/usr/bin/env bash\nchmod 777 /data\nrm -rf $BUILD_DIR/out\n";
        let mut findings = Vec::new();
        check_guardrail_regressions("scripts/build.sh", Some(base), Some(head), &mut findings);
        assert!(findings.iter().any(|f| f.detail.contains("set -e")));
        assert!(findings.iter().any(|f| f.detail.contains("pipefail")));
        assert!(findings.iter().any(|f| f.detail.contains("chmod 777")));
        assert!(findings.iter().any(|f| f.detail.contains("rm -rf")));
    }

    #[test]
    fn silent_when_legacy_flag_was_already_present_in_base() {
        let base = "insecureSkipVerify: true\nport: 8080\n";
        let head = "insecureSkipVerify: true\nport: 8081\n";
        let mut findings = Vec::new();
        check_guardrail_regressions("config/dev.yaml", Some(base), Some(head), &mut findings);
        assert!(findings.is_empty());
    }
}
