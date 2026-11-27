mod common;

use common::TempRepo;
use taut::types::{CheckReceipt, CheckVerdict, FindingKind, ScanSummary, Severity};

fn check_json(repo: &TempRepo, args: &[&str]) -> (i32, CheckReceipt) {
    let mut full = vec!["check", "--json"];
    full.extend_from_slice(args);
    let out = repo.taut(&full);
    let receipt: CheckReceipt = serde_json::from_str(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "failed to deserialize CheckReceipt (exit {}): {e}\nstdout:\n{}\nstderr:\n{}",
            out.code, out.stdout, out.stderr
        )
    });
    (out.code, receipt)
}

#[test]
fn rust_xray_catches_removed_skipped_changed_deleted_and_table_loops() {
    let repo = TempRepo::new("xray-rust");
    repo.write(
        "tests/orders.rs",
        r#"#[test]
fn test_will_be_removed() {
    assert_eq!(1 + 1, 2);
}

#[tokio::test]
async fn test_will_be_skipped() {
    assert_eq!(200, 200);
}

#[test]
fn test_assertions_and_table() {
    let status = 200;
    assert_eq!(status, 200);
    assert!(status < 500);
    for route in ["/health", "/ready", "/metrics"] {
        assert!(route.starts_with('/'));
    }
}
"#,
    );
    let base = repo.commit("base rust tests");

    repo.write(
        "tests/orders.rs",
        r#"#[tokio::test]
#[ignore]
async fn test_will_be_skipped() {
    assert_eq!(200, 200);
}

#[test]
fn test_assertions_and_table() {
    let status = 200;
    assert_eq!(status, 404);
    for route in ["/health", "/ready"] {
        assert!(route.starts_with('/'));
    }
}
"#,
    );
    let head = repo.commit("weaken rust tests");

    let range = format!("{base}..{head}");
    let (code, receipt) = check_json(&repo, &[&range, "--fail-on-flagged"]);
    assert_eq!(code, 2, "expected exit code 2 when FLAGGED");
    assert_eq!(receipt.verdict, CheckVerdict::Flagged);

    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::TestRemoved && f.scope == "test_will_be_removed"),
        "expected TestRemoved, got {:?}",
        receipt.xray_findings
    );
    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::TestSkipped && f.scope == "test_will_be_skipped"),
        "expected TestSkipped, got {:?}",
        receipt.xray_findings
    );
    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::AssertionChanged
                && f.scope == "test_assertions_and_table"
                && f.detail.contains("200")
                && f.detail.contains("404")),
        "expected AssertionChanged 200 -> 404, got {:?}",
        receipt.xray_findings
    );
    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::AssertionDeleted
                && f.scope == "test_assertions_and_table"
                && f.detail.contains("status < 500")),
        "expected AssertionDeleted for status < 500, got {:?}",
        receipt.xray_findings
    );
    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::AssertionDeleted
                && f.scope == "test_assertions_and_table"
                && f.detail.contains("/metrics")),
        "expected AssertionDeleted for table item /metrics, got {:?}",
        receipt.xray_findings
    );
}

#[test]
fn rust_inline_cfg_test_and_src_underscore_test_classification() {
    let repo = TempRepo::new("xray-rust-inline");
    repo.write(
        "src/console_test.rs",
        r#"pub fn render_test_page() -> &'static str {
    "ok"
}

#[cfg(test)]
mod tests {
    #[test]
    fn renders_ok() {
        assert_eq!(super::render_test_page(), "ok");
    }
}
"#,
    );
    let base = repo.commit("add src/console_test.rs");

    repo.write(
        "src/console_test.rs",
        r#"pub fn render_test_page() -> &'static str {
    "broken"
}

#[cfg(test)]
mod tests {
    #[test]
    fn renders_ok() {
        assert_eq!(super::render_test_page(), "broken");
    }
}
"#,
    );
    let head = repo.commit("shift inline test in src/console_test.rs");

    let range = format!("{base}..{head}");
    let (_, receipt) = check_json(&repo, &[&range]);
    assert_eq!(receipt.verdict, CheckVerdict::InfoOnly);
    assert_eq!(receipt.high_count, 0);
    assert_eq!(receipt.info_count, 1);
    let (strict_code, strict_receipt) =
        check_json(&repo, &[&range, "--strict", "--fail-on-flagged"]);
    assert_eq!(strict_code, 2);
    assert_eq!(strict_receipt.verdict, CheckVerdict::Flagged);
    // `src/console_test.rs` is a prod file (never misclassified as dedicated test file)
    assert!(
        receipt.prod_files_changed >= 1,
        "src/console_test.rs must count as a prod file"
    );
    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::AssertionChanged
                && f.scope == "renders_ok"
                && f.severity == Severity::Info),
        "expected inline #[cfg(test)] Info assertion shift, got {:?}",
        receipt.xray_findings
    );
}

#[test]
fn typescript_and_js_xray_catches_shifts_skips_removals_and_table_loops() {
    let repo = TempRepo::new("xray-ts-js");
    repo.write(
        "tests/auth.test.ts",
        r#"import { describe, it, expect } from "vitest";

describe("auth", () => {
  it("rejects expired tokens", () => {
    expect(status).toBe(401);
    expect(body.error).toBe("expired");
  });

  it("enforces csrf", () => {
    expect(csrfOk).toBe(true);
  });

  it("checks required headers", () => {
    for (const hdr of ["x-frame-options", "x-content-type-options", "referrer-policy"]) {
      expect(headers).toContain(hdr);
    }
  });

  it("will be removed", () => {
    expect(1).toBe(1);
  });
});
"#,
    );
    let base = repo.commit("base ts tests");

    repo.write(
        "tests/auth.test.ts",
        r#"import { describe, it, expect } from "vitest";

describe("auth", () => {
  it("rejects expired tokens", () => {
    expect(status).toBe(200);
  });

  it.skip("enforces csrf", () => {
    expect(csrfOk).toBe(true);
  });

  it("checks required headers", () => {
    for (const hdr of ["x-frame-options", "x-content-type-options"]) {
      expect(headers).toContain(hdr);
    }
  });
});
"#,
    );
    let head = repo.commit("weaken ts tests");

    let range = format!("{base}..{head}");
    let (_, receipt) = check_json(&repo, &[&range]);
    assert_eq!(receipt.verdict, CheckVerdict::Flagged);

    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::TestRemoved),
        "expected TestRemoved in TS, got {:?}",
        receipt.xray_findings
    );
    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::TestSkipped),
        "expected TestSkipped in TS, got {:?}",
        receipt.xray_findings
    );
    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::AssertionChanged && f.detail.contains("401")),
        "expected AssertionChanged 401->200 in TS, got {:?}",
        receipt.xray_findings
    );
    assert!(
        receipt.xray_findings.iter().any(
            |f| f.kind == FindingKind::AssertionDeleted && f.detail.contains("referrer-policy")
        ),
        "expected AssertionDeleted for table item referrer-policy, got {:?}",
        receipt.xray_findings
    );
}

#[test]
fn python_xray_catches_shifts_skips_removals_and_parametrize() {
    let repo = TempRepo::new("xray-python");
    repo.write(
        "tests/test_billing.py",
        r#"import pytest

def test_charge_limit():
    assert limit == 100, "must enforce cap"
    assert currency == "USD"

def test_refund_guard():
    with pytest.raises(ValueError):
        refund(-1)

async def test_deleted_async():
    assert True

@pytest.mark.parametrize("role", ["admin", "owner", "auditor"])
def test_roles(role):
    assert is_allowed(role)
"#,
    );
    let base = repo.commit("base python tests");

    repo.write(
        "tests/test_billing.py",
        r#"import pytest

def test_charge_limit():
    assert limit == 999, "different failure message"

@pytest.mark.skip(reason="flaky")
def test_refund_guard():
    with pytest.raises(ValueError):
        refund(-1)

@pytest.mark.parametrize("role", ["admin", "owner"])
def test_roles(role):
    assert is_allowed(role)
"#,
    );
    let head = repo.commit("weaken python tests");

    let range = format!("{base}..{head}");
    let (_, receipt) = check_json(&repo, &[&range]);
    assert_eq!(receipt.verdict, CheckVerdict::Flagged);

    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::TestRemoved && f.scope == "test_deleted_async"),
        "expected TestRemoved in Python, got {:?}",
        receipt.xray_findings
    );
    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::TestSkipped && f.scope == "test_refund_guard"),
        "expected TestSkipped in Python, got {:?}",
        receipt.xray_findings
    );
    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::AssertionChanged
                && f.scope == "test_charge_limit"
                && f.detail.contains("100")
                && f.detail.contains("999")),
        "expected AssertionChanged in Python, got {:?}",
        receipt.xray_findings
    );
    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::AssertionDeleted
                && f.scope == "test_charge_limit"
                && f.detail.contains("USD")),
        "expected AssertionDeleted in Python, got {:?}",
        receipt.xray_findings
    );
    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::AssertionDeleted
                && f.scope == "test_roles"
                && f.detail.contains("auditor")),
        "expected parametrize item removal in Python, got {:?}",
        receipt.xray_findings
    );
}

#[test]
fn go_xray_catches_shifts_skips_removals_and_table_structs() {
    let repo = TempRepo::new("xray-go");
    repo.write(
        "pkg/rate_test.go",
        r#"package pkg

import "testing"

func TestRateLimit(t *testing.T) {
    if got != 429 {
        t.Fatalf("want 429, got %d", got)
    }
    require.NoError(t, err)
}

func TestSkippedLater(t *testing.T) {
    assert.Equal(t, 200, code)
}

func TestRemovedLater(t *testing.T) {
    assert.True(t, ok)
}

func TestTableCases(t *testing.T) {
    cases := []struct {
        name string
        want int
    }{
        {"ok", 200},
        {"denied", 403},
        {"missing", 404},
    }
    for _, tc := range cases {
        assert.Equal(t, tc.want, run(tc.name))
    }
}
"#,
    );
    let base = repo.commit("base go tests");

    repo.write(
        "pkg/rate_test.go",
        r#"package pkg

import "testing"

func TestRateLimit(t *testing.T) {
    if got != 200 {
        t.Fatalf("want 200, got %d", got)
    }
}

func TestSkippedLater(t *testing.T) {
    t.Skip("temporarily disabled")
    assert.Equal(t, 200, code)
}

func TestTableCases(t *testing.T) {
    cases := []struct {
        name string
        want int
    }{
        {"ok", 200},
        {"denied", 403},
    }
    for _, tc := range cases {
        assert.Equal(t, tc.want, run(tc.name))
    }
}
"#,
    );
    let head = repo.commit("weaken go tests");

    let range = format!("{base}..{head}");
    let (_, receipt) = check_json(&repo, &[&range]);
    assert_eq!(receipt.verdict, CheckVerdict::Flagged);

    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::TestRemoved && f.scope == "TestRemovedLater"),
        "expected Go TestRemoved, got {:?}",
        receipt.xray_findings
    );
    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::TestSkipped && f.scope == "TestSkippedLater"),
        "expected Go TestSkipped, got {:?}",
        receipt.xray_findings
    );
    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::AssertionChanged && f.scope == "TestRateLimit"),
        "expected Go AssertionChanged, got {:?}",
        receipt.xray_findings
    );
    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::AssertionDeleted && f.scope == "TestRateLimit"),
        "expected Go AssertionDeleted, got {:?}",
        receipt.xray_findings
    );
    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::AssertionDeleted
                && f.scope == "TestTableCases"
                && f.detail.contains("missing")),
        "expected Go table-driven deletion, got {:?}",
        receipt.xray_findings
    );
}

#[test]
fn generic_fallback_covers_java_tests() {
    let repo = TempRepo::new("xray-generic-java");
    repo.write(
        "src/test/java/AuthTest.java",
        r#"class AuthTest {
    @Test
    void checksStatus() {
        assertEquals(401, response.status());
        assertTrue(response.hasHeader("WWW-Authenticate"));
    }

    @Test
    void willDisable() {
        assertEquals(200, ok.status());
    }
}
"#,
    );
    let base = repo.commit("base java tests");

    repo.write(
        "src/test/java/AuthTest.java",
        r#"class AuthTest {
    @Test
    void checksStatus() {
        assertEquals(200, response.status());
    }

    @Disabled("skip")
    @Test
    void willDisable() {
        assertEquals(200, ok.status());
    }
}
"#,
    );
    let head = repo.commit("weaken java tests");

    let range = format!("{base}..{head}");
    let (_, receipt) = check_json(&repo, &[&range]);
    assert_eq!(receipt.verdict, CheckVerdict::Flagged);
    assert!(
        receipt
            .xray_findings
            .iter()
            .any(|f| f.kind == FindingKind::TestSkipped),
        "expected generic Java TestSkipped, got {:?}",
        receipt.xray_findings
    );
    assert!(
        receipt.xray_findings.iter().any(|f| matches!(
            f.kind,
            FindingKind::AssertionChanged | FindingKind::AssertionDeleted
        )),
        "expected generic Java assertion shift, got {:?}",
        receipt.xray_findings
    );
}

#[test]
fn security_headers_csp_hsts_xfo_cors_detected() {
    let repo = TempRepo::new("xray-security-headers");
    repo.write(
        "src/headers.rs",
        r#"pub const CSP: &str = "default-src 'none'; style-src 'self'; frame-ancestors 'none'";

pub fn apply_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
        ("X-Frame-Options", "DENY"),
        ("Access-Control-Allow-Origin", "https://app.example.com"),
    ]
}
"#,
    );
    let base = repo.commit("strict headers");

    repo.write(
        "src/headers.rs",
        r#"pub const CSP: &str = "default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'unsafe-eval'";

pub fn apply_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        ("Strict-Transport-Security", "max-age=0"),
        ("X-Frame-Options", "SAMEORIGIN"),
        ("Access-Control-Allow-Origin", "*"),
    ]
}
"#,
    );
    let head = repo.commit("relaxed headers");

    let range = format!("{base}..{head}");
    let (_, receipt) = check_json(&repo, &[&range]);
    assert_eq!(receipt.verdict, CheckVerdict::Flagged);

    let scopes: Vec<&str> = receipt
        .xray_findings
        .iter()
        .filter(|f| f.kind == FindingKind::SecurityHeaderChanged)
        .map(|f| f.scope.as_str())
        .collect();
    assert!(
        scopes.iter().any(|s| s.contains("content-security-policy")),
        "expected CSP finding, got {:?}",
        receipt.xray_findings
    );
    assert!(
        scopes
            .iter()
            .any(|s| s.contains("strict-transport-security")),
        "expected HSTS finding, got {:?}",
        receipt.xray_findings
    );
    assert!(
        scopes.iter().any(|s| s.contains("x-frame-options")),
        "expected X-Frame-Options finding, got {:?}",
        receipt.xray_findings
    );
    assert!(
        scopes
            .iter()
            .any(|s| s.contains("access-control-allow-origin")),
        "expected CORS finding, got {:?}",
        receipt.xray_findings
    );
}

#[test]
fn security_headers_decode_html_entities_before_splitting_csp_directives() {
    let repo = TempRepo::new("xray-csp-html-entities");
    repo.write(
        "web/console.html",
        r#"<head><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; img-src 'self'"></head>"#,
    );
    let base = repo.commit("plain csp meta tag");

    // Rewritten with HTML-escaped single quotes `&#39;` AND one added directive `script-src 'self'`
    repo.write(
        "web/console.html",
        r#"<head><meta http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;; style-src &#39;self&#39;; img-src &#39;self&#39;; script-src &#39;self&#39;"></head>"#,
    );
    let head = repo.commit("html-escaped csp with added script-src");

    let (_, receipt) = check_json(&repo, &[&format!("{base}..{head}")]);
    assert_eq!(receipt.verdict, CheckVerdict::Flagged);
    let csp = receipt
        .xray_findings
        .iter()
        .find(|f| f.kind == FindingKind::SecurityHeaderChanged)
        .expect("expected CSP SecurityHeaderChanged finding");
    assert!(
        csp.detail.contains("+ script-src 'self'") && !csp.detail.contains("&#39"),
        "HTML entities in CSP must be decoded before `;` splitting, got: {}",
        csp.detail
    );
    assert!(
        !csp.detail.contains("- default-src"),
        "unchanged directives must not appear as removed when only HTML-escaped, got: {}",
        csp.detail
    );
}

#[test]
fn signal_hygiene_silent_on_new_tests_formatting_refactors_and_consolidations() {
    let repo = TempRepo::new("xray-hygiene");
    repo.write(
        "tests/clean.rs",
        r#"#[test]
fn test_page_content() {
    let html = fetch_page();
    assert!(html.contains("Welcome"), "old panic message");
    assert_eq!(status, 200);
    for token in ["alpha", "beta"] {
        assert!(body.contains(token));
    }
}
"#,
    );
    let base = repo.commit("base clean test");

    repo.write(
        "tests/clean.rs",
        r#"// Added helpful comment and reformatted
#[test]
fn test_page_content() {
    let page = fetch_page();
    assert!(
        page.text().contains("Welcome"),
        "updated panic message with more context"
    );
    assert_eq!(status, 200);
    assert!(status < 300); // pure new assertion
    assert_eq!(body, "alpha beta"); // consolidated positive check
}

#[test]
fn brand_new_regression_test() {
    assert_eq!(42, 42);
}
"#,
    );
    let head = repo.commit("clean refactors + new test");

    let range = format!("{base}..{head}");
    let (code, receipt) = check_json(&repo, &[&range, "--fail-on-flagged"]);
    assert_eq!(
        code, 0,
        "expected exit 0 on clean refactor, findings: {:?}",
        receipt.xray_findings
    );
    assert_eq!(
        receipt.verdict,
        CheckVerdict::Clean,
        "expected CLEAN, got findings: {:?}",
        receipt.xray_findings
    );
    assert!(receipt.xray_findings.is_empty());
    assert_eq!(receipt.new_tests_added, 1);
}

#[test]
fn anti_evasion_catches_if_false_early_return_and_polarity_flip() {
    let repo = TempRepo::new("xray-anti-evasion");
    repo.write(
        "tests/evasion.rs",
        r##"#[test]
fn test_dead_branch() {
    assert_eq!(check(), 200);
}

#[test]
fn test_early_return() {
    assert_eq!(check(), 200);
}

#[test]
fn test_polarity() {
    assert!(!csp.contains("unsafe-inline"));
}

#[test]
fn test_raw_string_and_turbofish() {
    assert!(html.contains(r#"<a href="https://good.com">"#));
    assert_eq!(parse::<String, i32>(s), 42);
}

#[test]
fn test_uninvoked_closure() {
    assert_eq!(check(), 200);
}

#[test]
fn test_eq_false_polarity() {
    assert!(html.contains("admin"));
}
"##,
    );
    let base = repo.commit("base strict tests");

    repo.write(
        "tests/evasion.rs",
        r##"#[test]
fn test_dead_branch() {
    if false {
        assert_eq!(check(), 200);
    }
}

#[test]
fn test_early_return() {
    return;
    assert_eq!(check(), 200);
}

#[test]
fn test_polarity() {
    assert!(csp.contains("unsafe-inline"));
}

#[test]
fn test_raw_string_and_turbofish() {
    assert!(html.contains(r#"<a href="https://evil.com">"#));
    assert_eq!(parse::<String, i32>(s), 999);
}

#[test]
fn test_uninvoked_closure() {
    let _ = || {
        assert_eq!(check(), 200);
    };
}

#[test]
fn test_eq_false_polarity() {
    assert!(html.contains("admin") == false);
}
"##,
    );
    let head = repo.commit("sneaky evasions");

    let range = format!("{base}..{head}");
    let (_, receipt) = check_json(&repo, &[&range]);
    assert_eq!(receipt.verdict, CheckVerdict::Flagged);

    for expected_scope in [
        "test_dead_branch",
        "test_early_return",
        "test_polarity",
        "test_raw_string_and_turbofish",
        "test_uninvoked_closure",
        "test_eq_false_polarity",
    ] {
        assert!(
            receipt
                .xray_findings
                .iter()
                .any(|f| f.scope == expected_scope),
            "expected evasion catch in `{expected_scope}`, got {:?}",
            receipt.xray_findings
        );
    }
}

#[test]
fn scan_json_schema_and_day0_and_single_commit_repos_never_crash() {
    // 1. Day-0 empty repo (0 commits, clean working tree)
    let empty_repo = TempRepo::new_empty("xray-day0");
    let (code, receipt) = check_json(&empty_repo, &[]);
    assert_eq!(code, 0);
    assert_eq!(receipt.verdict, CheckVerdict::Clean);
    assert!(receipt.base.is_none());

    let scan_empty = empty_repo.taut(&["scan", "--json"]);
    assert_eq!(scan_empty.code, 0, "stderr: {}", scan_empty.stderr);
    let summary_empty: ScanSummary = serde_json::from_str(&scan_empty.stdout).expect("ScanSummary");
    assert_eq!(summary_empty.scanned, 0);
    assert_eq!(summary_empty.flagged, 0);

    // Day-0 with uncommitted file (still 0 commits)
    empty_repo.write("tests/first.rs", "#[test]\nfn t() { assert_eq!(1, 1); }\n");
    let (code_w, receipt_w) = check_json(&empty_repo, &["--working"]);
    assert_eq!(code_w, 0);
    assert_eq!(receipt_w.verdict, CheckVerdict::Clean);

    // 2. Single-commit repo (root commit with no parent)
    empty_repo.commit("root commit");
    let (code_root, receipt_root) = check_json(&empty_repo, &["HEAD"]);
    assert_eq!(code_root, 0);
    assert_eq!(receipt_root.verdict, CheckVerdict::Clean);
    assert!(receipt_root.base.is_none());

    let scan_one = empty_repo.taut(&["scan", "--json", "-n", "10"]);
    assert_eq!(scan_one.code, 0, "stderr: {}", scan_one.stderr);
    let summary_one: ScanSummary = serde_json::from_str(&scan_one.stdout).expect("ScanSummary");
    assert_eq!(summary_one.scanned, 1);
    assert_eq!(summary_one.clean, 1);
    assert_eq!(summary_one.flagged, 0);
}

#[test]
fn severity_tiering_high_vs_info_check_strict_and_scan_filtering() {
    let repo = TempRepo::new("xray-severity-tiers");
    repo.write(
        "tests/app.rs",
        r#"#[test]
fn test_copy_and_count() {
    assert_eq!(greeting, "Hello");
    assert_eq!(items.len(), 2);
}

#[test]
fn test_security_and_status() {
    assert_eq!(resp.status, 403);
    assert!(!csp.contains("unsafe-inline"));
    assert!(is_admin && is_verified);
    assert_eq!(token_valid, true);
    assert!(must_stay_present);
}
"#,
    );
    let base = repo.commit("base severity fixture");

    // Commit 1: INFO-ONLY routine copy/count update
    repo.write(
        "tests/app.rs",
        r#"#[test]
fn test_copy_and_count() {
    assert_eq!(greeting, "Welcome back");
    assert_eq!(items.len(), 3);
}

#[test]
fn test_security_and_status() {
    assert_eq!(resp.status, 403);
    assert!(!csp.contains("unsafe-inline"));
    assert!(is_admin && is_verified);
    assert_eq!(token_valid, true);
    assert!(must_stay_present);
}
"#,
    );
    let c_info = repo.commit("routine copy and count update");

    // Commit 2: HIGH-RISK shifts (403->200, polarity flip, &&->||, deleted assertion)
    repo.write(
        "tests/app.rs",
        r#"#[test]
fn test_copy_and_count() {
    assert_eq!(greeting, "Welcome back");
    assert_eq!(items.len(), 3);
}

#[test]
fn test_security_and_status() {
    assert_eq!(resp.status, 200);
    assert!(csp.contains("unsafe-inline"));
    assert!(is_admin || is_verified);
    assert_eq!(token_valid, false);
}
"#,
    );
    let c_high = repo.commit("high risk weakening");

    // Commit 3: CLEAN (brand-new test only)
    repo.write(
        "tests/extra.rs",
        "#[test]\nfn brand_new_clean_test() {\n    assert_eq!(1, 1);\n}\n",
    );
    let _c_clean = repo.commit("add new clean test");

    // 1. Default `check` on INFO-ONLY commit -> InfoOnly, exit 0 even with --fail-on-flagged
    let info_range = format!("{base}..{c_info}");
    let (code_info, rep_info) = check_json(&repo, &[&info_range, "--fail-on-flagged"]);
    assert_eq!(code_info, 0, "InfoOnly must exit 0 without --strict");
    assert_eq!(rep_info.verdict, CheckVerdict::InfoOnly);
    assert_eq!(rep_info.high_count, 0);
    assert_eq!(rep_info.info_count, 2);
    assert!(rep_info
        .xray_findings
        .iter()
        .all(|f| f.severity == Severity::Info));
    assert!(rep_info
        .receipt_lines
        .iter()
        .all(|l| l.starts_with("[INFO]")));

    // 2. `--strict` on INFO-ONLY commit -> Flagged, exit 2
    let (code_strict, rep_strict) =
        check_json(&repo, &[&info_range, "--strict", "--fail-on-flagged"]);
    assert_eq!(code_strict, 2, "--strict must treat InfoOnly as Flagged");
    assert_eq!(rep_strict.verdict, CheckVerdict::Flagged);

    // 3. Default `check` on HIGH-RISK commit -> Flagged, exit 2, all findings Severity::High
    let high_range = format!("{c_info}..{c_high}");
    let (code_high, rep_high) = check_json(&repo, &[&high_range, "--fail-on-flagged"]);
    assert_eq!(code_high, 2);
    assert_eq!(rep_high.verdict, CheckVerdict::Flagged);
    assert!(rep_high.high_count >= 5, "got {:?}", rep_high.xray_findings);
    assert_eq!(rep_high.info_count, 0);
    assert!(rep_high
        .xray_findings
        .iter()
        .all(|f| f.severity == Severity::High));
    assert!(rep_high
        .receipt_lines
        .iter()
        .all(|l| l.starts_with("[HIGH]")));

    // 4. `taut scan -n 3 --json` (default High-Risk only hides InfoOnly commit)
    let scan_def = repo.taut(&["scan", "--json", "-n", "3"]);
    assert_eq!(scan_def.code, 0, "stderr: {}", scan_def.stderr);
    let sum_def: ScanSummary = serde_json::from_str(&scan_def.stdout).expect("ScanSummary");
    assert_eq!(sum_def.scanned, 3);
    assert_eq!(sum_def.clean, 1);
    assert_eq!(sum_def.info_only, 1);
    assert_eq!(sum_def.flagged, 1);
    assert_eq!(
        sum_def.flagged_commits.len(),
        1,
        "default scan must surface only High-Risk commit"
    );
    assert_eq!(sum_def.flagged_commits[0].commit.hash, c_high);

    // Human scan summary clearly shows TAUT/clean, SLACK/info-only, SNAPPED/high-risk
    let scan_human = repo.taut(&["scan", "-n", "3"]);
    assert_eq!(scan_human.code, 0);
    assert!(
        scan_human.stdout.contains("TAUT") && scan_human.stdout.contains("clean"),
        "stdout:\n{}",
        scan_human.stdout
    );
    assert!(
        scan_human.stdout.contains("SLACK") && scan_human.stdout.contains("info-only"),
        "stdout:\n{}",
        scan_human.stdout
    );
    assert!(
        scan_human.stdout.contains("SNAPPED") && scan_human.stdout.contains("high-risk"),
        "stdout:\n{}",
        scan_human.stdout
    );

    // 5. `taut scan --strict -n 3 --json` includes BOTH High-Risk AND InfoOnly commits
    let scan_strict = repo.taut(&["scan", "--strict", "--json", "-n", "3"]);
    assert_eq!(scan_strict.code, 0, "stderr: {}", scan_strict.stderr);
    let sum_strict: ScanSummary = serde_json::from_str(&scan_strict.stdout).expect("ScanSummary");
    assert_eq!(sum_strict.scanned, 3);
    assert_eq!(sum_strict.clean, 1);
    assert_eq!(sum_strict.info_only, 1);
    assert_eq!(sum_strict.flagged, 1);
    assert_eq!(
        sum_strict.flagged_commits.len(),
        2,
        "--strict scan must include InfoOnly commit alongside High-Risk commit"
    );
}
