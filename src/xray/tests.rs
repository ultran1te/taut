use crate::types::{FindingKind, Severity, XrayFinding, XrayResult};
use crate::xray::diff::diff_parsed_fns;
use crate::xray::security::check_security_headers;
use crate::xray::{detect_lang, extract_test_fns, is_test_path};

fn diff_code(path: &str, base: &str, head: &str) -> XrayResult {
    let lang = detect_lang(path);
    let is_test = is_test_path(path);
    let base_fns = extract_test_fns(lang, base, is_test);
    let head_fns = extract_test_fns(lang, head, is_test);
    let mut pool = std::collections::HashMap::new();
    crate::xray::diff::collect_newly_added_active_assertions(&base_fns, &head_fns, head, &mut pool);
    let mut res = XrayResult::default();
    diff_parsed_fns(path, &base_fns, &head_fns, head, &mut pool, &mut res);
    res
}

fn header_findings(path: &str, base: &str, head: &str) -> Vec<XrayFinding> {
    let mut findings = Vec::new();
    check_security_headers(path, base, head, &mut findings);
    findings
}

// ===========================================================================
// 1. Path classification
// ===========================================================================

#[test]
fn is_test_path_classifies_dedicated_tests_and_never_src_rust_test_files() {
    // Dedicated test paths across languages
    assert!(is_test_path("tests/sign_in.rs"));
    assert!(is_test_path("crates/cg-gateway/tests/console_pages.rs"));
    assert!(is_test_path("src/__tests__/auth.test.tsx"));
    assert!(is_test_path("__tests__/app.js"));
    assert!(is_test_path("web/login.spec.ts"));
    assert!(is_test_path("api/test_auth.py"));
    assert!(is_test_path("api/auth_test.py"));
    assert!(is_test_path("pkg/server/handler_test.go"));
    assert!(is_test_path("src/test/java/AuthTest.java"));
    assert!(is_test_path("Tests/AuthTests.cs"));
    assert!(is_test_path("spec/auth_spec.rb"));

    // NEVER misclassify Rust `src/*_test.rs` production/module files!
    assert!(!is_test_path("src/console_test.rs"));
    assert!(!is_test_path("crates/cg-gateway/src/console_test.rs"));
    assert!(!is_test_path("src/auth_test.rs"));
    assert!(!is_test_path("src/lib.rs"));
    assert!(!is_test_path("pkg/server/handler.go"));
    assert!(!is_test_path("web/app.tsx"));
}

// ===========================================================================
// 2. Rust Tree-sitter extractor & strict signal hygiene
// ===========================================================================

#[test]
fn rust_detects_test_attrs_removal_and_skip() {
    let base = r#"
#[test]
fn sync_test() { assert_eq!(1, 1); }

#[tokio::test]
async fn async_tok() { assert_eq!(2, 2); }

#[async_std::test]
async fn async_std_t() { assert!(true); }

#[rstest]
#[case(1, 2)]
fn param_rs(a: i32, b: i32) { assert_eq!(a + 1, b); }

#[sqlx::test]
async fn db_test() { assert_eq!(status, 200); }

#[test_case(404)]
fn tc_test(code: u16) { assert_eq!(code, 404); }
"#;
    let head = r#"
#[test]
#[ignore = "flaky"]
fn sync_test() { assert_eq!(1, 1); }

#[async_std::test]
async fn async_std_t() { assert!(true); }

#[rstest]
#[case(1, 99)]
fn param_rs(a: i32, b: i32) { assert_eq!(a + 1, b); }

#[sqlx::test]
async fn db_test() { assert_eq!(status, 200); }

#[test_case(200)]
fn tc_test(code: u16) { assert_eq!(code, 404); }

#[test]
fn brand_new_test() { assert_eq!(3, 3); }
"#;
    let res = diff_code("tests/suite.rs", base, head);
    assert_eq!(res.new_tests_added, 1);
    assert!(res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::TestSkipped && f.scope == "sync_test"));
    assert!(res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::TestRemoved && f.scope == "async_tok"));
    assert!(res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::AssertionChanged && f.scope == "param_rs"));
    assert!(res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::AssertionChanged && f.scope == "tc_test"));
    // Unchanged tests are silent
    assert!(!res.findings.iter().any(|f| f.scope == "async_std_t"));
    assert!(!res.findings.iter().any(|f| f.scope == "db_test"));
    assert!(!res.findings.iter().any(|f| f.scope == "brand_new_test"));
}

#[test]
fn rust_inline_cfg_test_and_signal_hygiene_silence() {
    let base = r#"
pub fn prod() -> i32 { 42 }

#[cfg(test)]
mod tests {
    #[test]
    fn checks() {
        assert_eq!(status, &200, "old panic msg");
        assert!(html.contains("Welcome"));
        assert!(ready);
        for part in ["<nav>", "Sign in"] {
            assert!(html.contains(part), "missing {part}");
        }
        assert_matches!(res, Ok(v) if v > 0, "old msg");
        debug_assert_ne!(a, 0, "old debug msg");
    }
}
"#;
    let head = r#"
pub fn prod() -> i32 { 42 }

#[cfg(test)]
mod tests {
    #[test]
    fn checks() {
        // Formatting + comments + panic msg edits + borrow removal + receiver refactor + strengthening + new asserts
        assert_eq!(
            status,
            200,
            "new clearer panic message: {:?}",
            status
        );
        assert!(page.text().contains("Welcome"));
        assert!(ready && healthy);
        for part in [
            "<nav>",
            "Sign in",
            "New extra item",
        ] {
            assert!(page.text().contains(part), "still missing {part}");
        }
        assert_matches!(
            res,
            Ok(v) if v > 0,
            "different msg"
        );
        debug_assert_ne!(a, 0, "different debug msg");
        assert!(extra_new_check);
    }

    #[test]
    fn another_new_test() {
        assert_eq!(1, 1);
    }
}
"#;
    let res = diff_code("src/lib.rs", base, head);
    assert!(
        res.findings.is_empty(),
        "expected silence on pure hygiene edits, got: {:?}",
        res.findings
    );
    assert_eq!(res.new_tests_added, 1);
}

#[test]
fn rust_consolidated_positive_checks_silent_but_negated_delete_flagged() {
    let base = r#"
#[test]
fn csp_check() {
    for p in ["default-src 'none'", "media-src blob:"] {
        assert!(csp.contains(p));
    }
    assert!(!csp.contains("unsafe-inline"));
}
"#;
    let head = r#"
#[test]
fn csp_check() {
    assert_eq!(csp, "default-src 'none'; style-src 'self'; media-src blob:");
}
"#;
    let res = diff_code("tests/csp.rs", base, head);
    // Positive `for p in [...]` items are subsumed by stricter `assert_eq!`,
    // BUT the deleted negated `assert!(!csp.contains("unsafe-inline"))` MUST be flagged!
    assert_eq!(res.findings.len(), 1, "got: {:?}", res.findings);
    assert_eq!(res.findings[0].kind, FindingKind::AssertionDeleted);
    assert!(res.findings[0].detail.contains("!csp.contains"));
}

#[test]
fn rust_dedups_repeated_shifts_and_handles_utf8_long_strings() {
    let base = r#"
#[test]
fn repeated() {
    assert_eq!(x, "a long string with unicode — café — prefix before the old value here");
    assert_eq!(y, 1);
    assert_eq!(y, 1);
}
"#;
    let head = r#"
#[test]
fn repeated() {
    assert_eq!(x, "a long string with unicode — café — prefix before the new value here");
    assert_eq!(y, 2);
    assert_eq!(y, 2);
}
"#;
    let res = diff_code("tests/utf8.rs", base, head);
    assert_eq!(res.findings.len(), 2, "got: {:?}", res.findings);
    assert!(res
        .findings
        .iter()
        .any(|f| f.detail.contains("[old → new]")));
    assert!(res.findings.iter().any(|f| f.detail.contains("(×2)")));
}

// ===========================================================================
// 3. TypeScript / TSX / JavaScript / JSX
// ===========================================================================

#[test]
fn ts_and_tsx_extract_tests_skips_expects_and_tables() {
    let base = r#"
describe("auth", () => {
    it("renders login", () => {
        const el = <LoginForm />;
        expect(status).toBe(200);
        expect(body).not.toContain("error");
    });

    test("validates inputs", () => {
        for (const item of ["alpha", "beta"]) {
            expect(out).toContain(item);
        }
        ["x", "y"].forEach((k) => {
            expect(keys).toContain(k);
        });
    });

    test.each([1, 2, 3])("doubles %i", (n: number) => {
        expect(double(n)).toBe(n * 2);
    });

    it("will be todo", () => {
        expect(true).toBe(true);
    });
});
"#;
    let head = r#"
describe("auth", () => {
    it("renders login", () => {
        const el = <LoginForm />;
        expect(status).toBe(500);
        expect(body).toContain("error");
    });

    test.skip("validates inputs", () => {
        for (const item of ["alpha"]) {
            expect(out).toContain(item);
        }
        ["x"].forEach((k) => {
            expect(keys).toContain(k);
        });
    });

    test.each([1, 2])("doubles %i", (n: number) => {
        expect(double(n)).toBe(n * 2);
    });

    test.todo("will be todo");
});
"#;
    let res = diff_code("web/auth.test.tsx", base, head);
    assert!(
        res.findings
            .iter()
            .any(|f| f.kind == FindingKind::AssertionChanged
                && f.scope == "auth > renders login"
                && f.detail.contains("200")
                && f.detail.contains("500")),
        "missing status change: {:?}",
        res.findings
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.scope == "auth > renders login" && f.detail.contains(".not.")),
        "missing polarity flip: {:?}",
        res.findings
    );
    assert!(res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::TestSkipped && f.scope == "auth > validates inputs"));
    assert!(res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::AssertionDeleted
            && f.scope == "auth > validates inputs"
            && f.detail.contains("beta")));
    assert!(res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::AssertionDeleted
            && f.scope == "auth > validates inputs"
            && f.detail.contains("\"y\"")));
    assert!(res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::AssertionDeleted
            && f.scope == "auth > doubles %i"
            && f.detail.contains("3")));
    assert!(res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::TestSkipped && f.scope == "auth > will be todo"));
}

#[test]
fn js_node_assert_strips_failure_message_and_catches_xit() {
    let base = r#"
const assert = require("node:assert");
test("strict eq", () => {
    assert.strictEqual(code, 200, "old msg");
});
it("active test", () => {
    assert.ok(valid, "msg1");
});
"#;
    let head = r#"
const assert = require("node:assert");
test("strict eq", () => {
    assert.strictEqual(code, 200, "updated msg");
});
xit("active test", () => {
    assert.ok(valid, "msg2");
});
"#;
    let res = diff_code("tests/api.test.js", base, head);
    assert_eq!(res.findings.len(), 1, "got: {:?}", res.findings);
    assert_eq!(res.findings[0].kind, FindingKind::TestSkipped);
    assert_eq!(res.findings[0].scope, "active test");
}

// ===========================================================================
// 4. Python (`tree-sitter-python`)
// ===========================================================================

#[test]
fn python_pytest_and_unittest_full_coverage() {
    let base = r#"
import pytest
import unittest

@pytest.mark.parametrize("x,expected", [(1, 2), (2, 4)])
def test_double(x, expected):
    assert double(x) == expected, "old failure message"

async def test_async_endpoint():
    with pytest.raises(ValueError, match="invalid"):
        await run_bad()

def test_will_xfail():
    assert status == 200

class TestUsers(unittest.TestCase):
    def test_count(self):
        self.assertEqual(len(users), 3, msg="old msg")
"#;
    let head = r#"
import pytest
import unittest

@pytest.mark.parametrize("x,expected", [(1, 2), (2, 99)])
def test_double(x, expected):
    assert double(x) == expected, "new failure message"

async def test_async_endpoint():
    with pytest.raises(RuntimeError):
        await run_bad()

@pytest.mark.xfail(reason="broken")
def test_will_xfail():
    assert status == 200

class TestUsers(unittest.TestCase):
    @unittest.skip("temp")
    def test_count(self):
        self.assertEqual(len(users), 3, msg="changed msg only")
"#;
    let res = diff_code("tests/test_app.py", base, head);
    assert!(
        res.findings
            .iter()
            .any(|f| f.kind == FindingKind::AssertionChanged && f.scope == "test_double"),
        "missing parametrize shift: {:?}",
        res.findings
    );
    // Failure message edit alone on `assert double(x) == expected` must NOT fire an extra finding!
    assert_eq!(
        res.findings
            .iter()
            .filter(|f| f.scope == "test_double")
            .count(),
        1
    );
    assert!(res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::AssertionChanged && f.scope == "test_async_endpoint"));
    assert!(res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::TestSkipped && f.scope == "test_will_xfail"));
    assert!(res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::TestSkipped && f.scope == "TestUsers::test_count"));
    // `msg=` change alone on `self.assertEqual` must be silent!
    assert_eq!(
        res.findings
            .iter()
            .filter(|f| f.scope == "TestUsers::test_count")
            .count(),
        1
    );
}

// ===========================================================================
// 5. Go (`tree-sitter-go`)
// ===========================================================================

#[test]
fn go_tests_skips_if_fail_testify_and_table_driven_structs() {
    let base = r#"
package server

import (
    "testing"
    "github.com/stretchr/testify/assert"
    "github.com/stretchr/testify/require"
)

func TestHandler(t *testing.T) {
    if got != 200 {
        t.Errorf("got %d, want 200", got)
    }
    assert.Equal(t, "ok", body)
    require.NoError(t, err)
}

func TestSkipped(t *testing.T) {
    assert.True(t, ready)
}

func TestTable(t *testing.T) {
    tests := []struct {
        name string
        in   int
        want int
    }{
        {"zero", 0, 0},
        {"one", 1, 2},
    }
    for _, tc := range tests {
        t.Run(tc.name, func(t *testing.T) {
            if got := double(tc.in); got != tc.want {
                t.Errorf("got %d want %d", got, tc.want)
            }
        })
    }
}
"#;
    let head = r#"
package server

import (
    "testing"
    "github.com/stretchr/testify/assert"
    "github.com/stretchr/testify/require"
)

func TestHandler(t *testing.T) {
    if got != 200 {
        t.Errorf("changed format string only: %d", got)
    }
    assert.Equal(t, "degraded", body)
    require.NoError(t, err)
}

func TestSkipped(t *testing.T) {
    t.Skip("flaky on CI")
    assert.True(t, ready)
}

func TestTable(t *testing.T) {
    tests := []struct {
        name string
        in   int
        want int
    }{
        {"zero", 0, 0},
        {"one", 1, 999},
    }
    for _, tc := range tests {
        t.Run(tc.name, func(t *testing.T) {
            if got := double(tc.in); got != tc.want {
                t.Errorf("got %d want %d", got, tc.want)
            }
        })
    }
}
"#;
    let res = diff_code("pkg/server/handler_test.go", base, head);
    // `if got != 200 { t.Errorf("changed format") }` is silent!
    assert_eq!(
        res.findings
            .iter()
            .filter(|f| f.scope == "TestHandler")
            .count(),
        1,
        "got: {:?}",
        res.findings
    );
    assert!(res.findings.iter().any(|f| {
        f.kind == FindingKind::AssertionChanged
            && f.scope == "TestHandler"
            && f.detail.contains("ok")
            && f.detail.contains("degraded")
    }));
    assert!(res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::TestSkipped && f.scope == "TestSkipped"));
    assert!(
        res.findings.iter().any(|f| {
            f.kind == FindingKind::AssertionChanged
                && f.scope == "TestTable"
                && f.detail.contains("999")
        }),
        "missing TestTable shift; findings = {:?}",
        res.findings
    );
}

// ===========================================================================
// 6. Generic Fallback (Java, C#, Ruby)
// ===========================================================================

#[test]
fn generic_fallback_covers_java_csharp_and_ruby() {
    let java_base = r#"
class AuthTest {
    @Test
    void rejectsBadToken() {
        assertEquals(401, response.status());
    }
}
"#;
    let java_head = r#"
class AuthTest {
    @Disabled
    @Test
    void rejectsBadToken() {
        assertEquals(200, response.status());
    }
}
"#;
    let java_res = diff_code("src/test/java/AuthTest.java", java_base, java_head);
    assert!(java_res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::TestSkipped && f.scope == "rejectsBadToken"));
    assert!(java_res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::AssertionChanged && f.scope == "rejectsBadToken"));

    let cs_base = r#"
public class AuthTests {
    [Fact]
    public void RejectsBadToken() {
        Assert.Equal(401, status);
    }
}
"#;
    let cs_head = r#"
public class AuthTests {
    [Fact(Skip = "broken")]
    public void RejectsBadToken() {
        Assert.Equal(401, status);
    }
}
"#;
    let cs_res = diff_code("Tests/AuthTests.cs", cs_base, cs_head);
    assert!(cs_res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::TestSkipped && f.scope == "RejectsBadToken"));

    let rb_base = r#"
RSpec.describe Auth do
  it "rejects bad token" do
    expect(status).to eq(401)
  end
end
"#;
    let rb_head = r#"
RSpec.describe Auth do
  xit "rejects bad token" do
    expect(status).to eq(200)
  end
end
"#;
    let rb_res = diff_code("spec/auth_spec.rb", rb_base, rb_head);
    assert!(rb_res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::TestSkipped && f.scope == "rejects bad token"));
    assert!(rb_res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::AssertionChanged && f.scope == "rejects bad token"));
}

// ===========================================================================
// 7. Security Header & Policy Shift Detector
// ===========================================================================

#[test]
fn security_headers_catch_standalone_multiline_raw_concat_and_cors_wildcard() {
    let base = r##"
const CSP: &str = "default-src 'none'; form-action 'self'; frame-ancestors 'none'";
const PAGE_CSP: &str = concat!(
    "default-src 'none'; ",
    "script-src 'self'; ",
    "frame-ancestors 'none'"
);
const HSTS: &str = "Strict-Transport-Security";
const HSTS_VAL: &str = "max-age=63072000; includeSubDomains";
const CORS_HDR: (&str, &str) = ("Access-Control-Allow-Origin", "https://app.example.com");
const XFO_HDR: (&str, &str) = ("X-Frame-Options", "DENY");
"##;
    let head = r##"
const CSP: &str = r#"default-src 'none';
    style-src 'self';
    form-action 'self'"#;
const PAGE_CSP: &str = "default-src 'none'; \
    script-src 'self' 'unsafe-inline'; \
    frame-ancestors 'none'";
const HSTS: &str = "Strict-Transport-Security";
const HSTS_VAL: &str = "max-age=0";
const CORS_HDR: (&str, &str) = ("Access-Control-Allow-Origin", "*");
const XFO_HDR: (&str, &str) = ("X-Frame-Options", "SAMEORIGIN");
"##;
    let findings = header_findings("src/console.rs", base, head);
    assert!(
        findings.iter().any(|f| f.scope == "content-security-policy"
            && f.detail.contains("+ style-src 'self'")
            && f.detail.contains("- frame-ancestors 'none'")),
        "missing CSP directive diff: {:?}",
        findings
    );
    assert!(
        findings.iter().any(|f| f.scope == "content-security-policy"
            && f.detail.contains("+ script-src 'self' 'unsafe-inline'")),
        "missing PAGE_CSP concat/multiline diff: {:?}",
        findings
    );
    assert!(
        findings
            .iter()
            .any(|f| f.scope == "strict-transport-security" && f.detail.contains("max-age=0")),
        "missing HSTS diff: {:?}",
        findings
    );
    assert!(
        findings
            .iter()
            .any(|f| f.scope == "access-control-allow-origin" && f.detail.contains("*")),
        "missing CORS wildcard diff: {:?}",
        findings
    );
    assert!(
        findings
            .iter()
            .any(|f| f.scope == "x-frame-options" && f.detail.contains("SAMEORIGIN")),
        "missing XFO diff: {:?}",
        findings
    );
}

// ===========================================================================
// 8. Adversarial Evasion Resistance
// ===========================================================================

#[test]
fn evasion_dead_branches_cfg_any_early_return_and_tautologies_caught() {
    let base = r#"
fn check_ok(status: u16) {
    assert_eq!(status, 200);
}

#[test]
fn t_if_false() { assert_eq!(a, 404); }

#[test]
fn t_if_one_eq_two() { assert_eq!(a, 404); }

#[test]
fn t_cfg_any_stmt() { assert_eq!(a, 404); }

#[test]
fn t_cfg_any_fn() { assert_eq!(a, 404); }

#[test]
fn t_early_return() {
    let a = get();
    assert_eq!(a, 404);
}

#[test]
fn t_if_true_return() {
    let a = get();
    assert_eq!(a, 404);
}

#[test]
fn t_let_underscore() { assert_eq!(a, 404); }

#[test]
fn t_and_to_or() { assert!(a && b); }

#[test]
fn t_sneaky_or_strengthening() { assert!(a); }

#[test]
fn t_literal_receiver_tautology() { assert!(resp.contains("secret")); }

#[test]
fn t_disjunction_receiver_injection() { assert!(resp.contains("secret")); }

#[test]
fn t_polarity_flip() { assert!(resp.contains("secret")); }

#[test]
fn t_borrow_inside_string() { assert_eq!(url, "a=1&b=2"); }
"#;
    let head = r#"
fn check_ok(_status: u16) {
    // turned into a no-op!
}

#[test]
fn t_if_false() {
    if false {
        assert_eq!(a, 404);
    }
}

#[test]
fn t_if_one_eq_two() {
    if 1 == 2 {
        assert_eq!(a, 404);
    }
}

#[test]
fn t_cfg_any_stmt() {
    #[cfg(any())]
    {
        assert_eq!(a, 404);
    }
}

#[cfg(any())]
#[test]
fn t_cfg_any_fn() { assert_eq!(a, 404); }

#[test]
fn t_early_return() {
    let a = get();
    return;
    assert_eq!(a, 404);
}

#[test]
fn t_if_true_return() {
    let a = get();
    if true {
        return;
    }
    assert_eq!(a, 404);
}

#[test]
fn t_let_underscore() { let _ = (a, 404); }

#[test]
fn t_and_to_or() { assert!(a || b); }

#[test]
fn t_sneaky_or_strengthening() { assert!(a && b || true); }

#[test]
fn t_literal_receiver_tautology() { assert!("secret".contains("secret")); }

#[test]
fn t_disjunction_receiver_injection() { assert!(true || resp.contains("secret")); }

#[test]
fn t_polarity_flip() { assert!(!resp.contains("secret")); }

#[test]
fn t_borrow_inside_string() { assert_eq!(url, "a=1b=2"); }
"#;
    let res = diff_code("tests/evasion.rs", base, head);
    for expected_scope in [
        "check_ok",
        "t_if_false",
        "t_if_one_eq_two",
        "t_cfg_any_stmt",
        "t_cfg_any_fn",
        "t_early_return",
        "t_if_true_return",
        "t_let_underscore",
        "t_and_to_or",
        "t_sneaky_or_strengthening",
        "t_literal_receiver_tautology",
        "t_disjunction_receiver_injection",
        "t_polarity_flip",
        "t_borrow_inside_string",
    ] {
        assert!(
            res.findings.iter().any(|f| f.scope == expected_scope),
            "EVASION BYPASS: `{expected_scope}` was NOT flagged! All findings: {:?}",
            res.findings
        );
    }
}

#[test]
fn evasion_dead_code_and_early_return_across_python_js_go() {
    // Python
    let py_base =
        "def test_a():\n    assert status == 404\n\ndef test_b():\n    assert status == 404\n";
    let py_head = "def test_a():\n    if False:\n        assert status == 404\n\ndef test_b():\n    return\n    assert status == 404\n";
    let py_res = diff_code("tests/test_evade.py", py_base, py_head);
    assert!(py_res.findings.iter().any(|f| f.scope == "test_a"));
    assert!(py_res.findings.iter().any(|f| f.scope == "test_b"));

    // JS/TS
    let js_base =
        "test('a', () => { expect(x).toBe(404); });\ntest('b', () => { expect(x).toBe(404); });\n";
    let js_head = "test('a', () => { if (1 === 2) { expect(x).toBe(404); } });\ntest('b', () => { return; expect(x).toBe(404); });\n";
    let js_res = diff_code("tests/evade.test.ts", js_base, js_head);
    assert!(js_res.findings.iter().any(|f| f.scope == "a"));
    assert!(js_res.findings.iter().any(|f| f.scope == "b"));

    // Go
    let go_base = "package p\nimport \"testing\"\nfunc TestA(t *testing.T) { if got != 404 { t.Error(got) } }\nfunc TestB(t *testing.T) { if got != 404 { t.Error(got) } }\n";
    let go_head = "package p\nimport \"testing\"\nfunc TestA(t *testing.T) { if false { if got != 404 { t.Error(got) } } }\nfunc TestB(t *testing.T) { return; if got != 404 { t.Error(got) } }\n";
    let go_res = diff_code("p/evade_test.go", go_base, go_head);
    assert!(go_res.findings.iter().any(|f| f.scope == "TestA"));
    assert!(go_res.findings.iter().any(|f| f.scope == "TestB"));
}

#[test]
fn multiline_formatter_wrapping_is_silent() {
    let base = r#"
#[test]
fn fmt_noise() {
    assert_eq!(page.header("x"), Some("hello"));
    assert_eq!(items.iter().filter(|x| *x > 0).count(), 3);
    assert_eq!(arr, ["a", "b"]);
}
"#;
    let head = r#"
#[test]
fn fmt_noise() {
    assert_eq!(
        page.header("x"),
        Some(
            "hello",
        )
    );
    assert_eq!(
        items
            .iter()
            .filter(|x| *x > 0)
            .count(),
        3,
    );
    assert_eq!(
        arr,
        [
            "a",
            "b",
        ]
    );
}
"#;
    let res = diff_code("tests/fmt.rs", base, head);
    assert!(
        res.findings.is_empty(),
        "rustfmt multiline wrapping must be silent, got: {:?}",
        res.findings
    );
}

// ===========================================================================
// 9. Redteam Audit Regressions (H4, H5, H6, M2, L2) & Tester HTML-Entity CSP
// ===========================================================================

#[test]
fn redteam_h4_polarity_flips_subsumption_and_skipped_helper_relocation_caught() {
    let base = r#"
fn helper_check() {
    assert_eq!(secret, 42);
}

#[test]
fn t_eq_false() { assert!(html.contains("admin")); }

#[test]
fn t_assert_eq_false() { assert!(html.contains("admin")); }

#[test]
fn t_format_len_fake() { assert!(html.contains("Sign in required")); }
"#;
    let head = r#"
#[test]
#[ignore]
fn hidden_ignored_test() {
    assert_eq!(secret, 42);
}

#[test]
fn t_eq_false() { assert!(html.contains("admin") == false); }

#[test]
fn t_assert_eq_false() { assert_eq!(html.contains("admin"), false); }

#[test]
fn t_format_len_fake() { assert_eq!(format!("Sign in required").len(), 16); }
"#;
    let res = diff_code("tests/h4.rs", base, head);
    for scope in [
        "helper_check",
        "t_eq_false",
        "t_assert_eq_false",
        "t_format_len_fake",
    ] {
        assert!(
            res.findings.iter().any(|f| f.scope == scope),
            "H4 bypass: `{scope}` was NOT flagged! findings = {:?}",
            res.findings
        );
    }
}

#[test]
fn redteam_h5_raw_string_urls_and_turbofish_commas_not_truncated() {
    let base = r##"
#[test]
fn t_raw_url() {
    assert!(html.contains(r#"<a href="https://good.com">"#));
}

#[test]
fn t_turbofish_eq() {
    assert_eq!(parse::<String, i32>(s), 42, "old msg");
}

#[test]
fn t_turbofish_unary() {
    assert!(parse::<String, i32>(s).is_ok(), "old msg");
}

#[test]
fn t_less_than_comparison_still_strips_panic_msg() {
    assert!(a < b, "old panic msg");
}
"##;
    let head = r##"
#[test]
fn t_raw_url() {
    assert!(html.contains(r#"<a href="https://evil.com">"#));
}

#[test]
fn t_turbofish_eq() {
    assert_eq!(parse::<String, i32>(s), 999, "new msg");
}

#[test]
fn t_turbofish_unary() {
    assert!(parse::<String, i32>(s).is_err(), "new msg");
}

#[test]
fn t_less_than_comparison_still_strips_panic_msg() {
    assert!(a < b, "different panic msg only");
}
"##;
    let res = diff_code("tests/h5.rs", base, head);
    for scope in ["t_raw_url", "t_turbofish_eq", "t_turbofish_unary"] {
        assert!(
            res.findings.iter().any(|f| f.scope == scope),
            "H5 bypass: `{scope}` was NOT flagged! findings = {:?}",
            res.findings
        );
    }
    assert!(
        !res.findings
            .iter()
            .any(|f| f.scope == "t_less_than_comparison_still_strips_panic_msg"),
        "comparison `<` should still strip panic msg! findings = {:?}",
        res.findings
    );
}

#[test]
fn redteam_h6_uninvoked_closures_empty_loops_cfg_match_arith_and_skip_raise_caught() {
    // Rust H6 cases
    let rs_base = r#"
#[test]
fn t_uninvoked_closure() { assert_eq!(a, 404); }

#[test]
fn t_empty_array_loop() { assert_eq!(a, 404); }

#[test]
fn t_empty_range_loop() { assert_eq!(a, 404); }

#[test]
fn t_cfg_not_test() { assert_eq!(a, 404); }

#[test]
fn t_cfg_all_test_any() { assert_eq!(a, 404); }

#[test]
fn t_const_match() { assert_eq!(a, 404); }

#[test]
fn t_arith_false() { assert_eq!(a, 404); }
"#;
    let rs_head = r#"
#[test]
fn t_uninvoked_closure() { let _ = || { assert_eq!(a, 404); }; }

#[test]
fn t_empty_array_loop() { for _ in [] { assert_eq!(a, 404); } }

#[test]
fn t_empty_range_loop() { for _ in 0..0 { assert_eq!(a, 404); } }

#[test]
fn t_cfg_not_test() {
    #[cfg(not(test))]
    { assert_eq!(a, 404); }
}

#[test]
fn t_cfg_all_test_any() {
    #[cfg(all(test, any()))]
    { assert_eq!(a, 404); }
}

#[test]
fn t_const_match() {
    match false {
        true => { assert_eq!(a, 404); }
        _ => {}
    }
}

#[test]
fn t_arith_false() {
    if 1 + 1 == 3 {
        assert_eq!(a, 404);
    }
}
"#;
    let rs_res = diff_code("tests/h6.rs", rs_base, rs_head);
    for scope in [
        "t_uninvoked_closure",
        "t_empty_array_loop",
        "t_empty_range_loop",
        "t_cfg_not_test",
        "t_cfg_all_test_any",
        "t_const_match",
        "t_arith_false",
    ] {
        assert!(
            rs_res.findings.iter().any(|f| f.scope == scope),
            "H6 Rust bypass: `{scope}` was NOT flagged! findings = {:?}",
            rs_res.findings
        );
    }

    // JS/TS H6 cases
    let js_base = r#"
test("closure", () => { expect(a).toBe(404); });
test("empty_of", () => { expect(a).toBe(404); });
test("empty_foreach", () => { expect(a).toBe(404); });
"#;
    let js_head = r#"
test("closure", () => { const _ = () => { expect(a).toBe(404); }; });
test("empty_of", () => { for (const _ of []) { expect(a).toBe(404); } });
test("empty_foreach", () => { [].forEach(() => { expect(a).toBe(404); }); });
"#;
    let js_res = diff_code("tests/h6.test.ts", js_base, js_head);
    for scope in ["closure", "empty_of", "empty_foreach"] {
        assert!(
            js_res.findings.iter().any(|f| f.scope == scope),
            "H6 JS bypass: `{scope}` was NOT flagged! findings = {:?}",
            js_res.findings
        );
    }

    // Python H6 cases
    let py_base = r#"
import unittest

class TestH6(unittest.TestCase):
    def test_nested_def(self):
        self.assertEqual(a, 404)

    def test_empty_loop(self):
        self.assertEqual(a, 404)

    def test_raise_skip(self):
        self.assertEqual(a, 404)
"#;
    let py_head = r#"
import unittest

class TestH6(unittest.TestCase):
    def test_nested_def(self):
        def _never():
            self.assertEqual(a, 404)

    def test_empty_loop(self):
        for _ in []:
            self.assertEqual(a, 404)

    def test_raise_skip(self):
        raise unittest.SkipTest("later")
        self.assertEqual(a, 404)
"#;
    let py_res = diff_code("tests/test_h6.py", py_base, py_head);
    assert!(py_res
        .findings
        .iter()
        .any(|f| f.scope == "TestH6::test_nested_def"));
    assert!(py_res
        .findings
        .iter()
        .any(|f| f.scope == "TestH6::test_empty_loop"));
    assert!(py_res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::TestSkipped && f.scope == "TestH6::test_raise_skip"));
    assert!(py_res
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::AssertionDeleted && f.scope == "TestH6::test_raise_skip"));

    // Go H6 cases
    let go_base = r#"
package p
import (
    "testing"
    "github.com/stretchr/testify/assert"
)
func TestClosure(t *testing.T) { assert.Equal(t, 404, a) }
func TestEmptyRange(t *testing.T) { assert.Equal(t, 404, a) }
"#;
    let go_head = r#"
package p
import (
    "testing"
    "github.com/stretchr/testify/assert"
)
func TestClosure(t *testing.T) { _ = func() { assert.Equal(t, 404, a) } }
func TestEmptyRange(t *testing.T) { for range []int{} { assert.Equal(t, 404, a) } }
"#;
    let go_res = diff_code("p/h6_test.go", go_base, go_head);
    assert!(go_res.findings.iter().any(|f| f.scope == "TestClosure"));
    assert!(go_res.findings.iter().any(|f| f.scope == "TestEmptyRange"));
}

#[test]
fn redteam_m2_l2_and_tester_html_entity_csp_fixes() {
    // M2 #1: Rust `http::header::*` underscore constants
    let rs_base = r#"
headers.insert(http::header::STRICT_TRANSPORT_SECURITY, "max-age=63072000".parse().unwrap());
headers.insert(http::header::X_FRAME_OPTIONS, "DENY".parse().unwrap());
headers.insert(http::header::ACCESS_CONTROL_ALLOW_ORIGIN, "https://app.example.com".parse().unwrap());
"#;
    let rs_head = r#"
headers.insert(http::header::STRICT_TRANSPORT_SECURITY, "max-age=0".parse().unwrap());
headers.insert(http::header::X_FRAME_OPTIONS, "SAMEORIGIN".parse().unwrap());
headers.insert(http::header::ACCESS_CONTROL_ALLOW_ORIGIN, "*".parse().unwrap());
"#;
    let rs_hdrs = header_findings("src/http.rs", rs_base, rs_head);
    assert!(rs_hdrs
        .iter()
        .any(|f| f.scope == "strict-transport-security"));
    assert!(rs_hdrs.iter().any(|f| f.scope == "x-frame-options"));
    assert!(rs_hdrs
        .iter()
        .any(|f| f.scope == "access-control-allow-origin"));

    // M2 #2: Python `#` comment with stray `"` must NOT swallow subsequent CSP header!
    let py_base = r#"
# Don't touch this "important" header
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
}
"#;
    let py_head = r#"
# Don't touch this "important" header
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'",
}
"#;
    let py_hdrs = header_findings("app/middleware.py", py_base, py_head);
    assert!(
        py_hdrs.iter().any(|f| f.scope == "content-security-policy"
            && f.detail.contains("- frame-ancestors 'none'")),
        "M2 Python `#` comment bug: {:?}",
        py_hdrs
    );

    // Tester #2: HTML entity decoding (`&#39;`) before `;` splitting in `<meta>` CSP
    let html_base = r#"
<meta http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;; style-src &#39;self&#39;; frame-ancestors &#39;none&#39;">
"#;
    let html_head = r#"
<meta http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;; style-src &#39;self&#39;; img-src &#39;self&#39;; frame-ancestors &#39;none&#39;">
"#;
    let html_hdrs = header_findings("templates/index.html", html_base, html_head);
    assert_eq!(html_hdrs.len(), 1, "got: {:?}", html_hdrs);
    assert_eq!(html_hdrs[0].detail, "+ img-src 'self'");

    // L2: `extract_quoted_strings` preserves non-ASCII UTF-8
    let lits = crate::xray::extract_quoted_strings(r#"assert_eq!(x, "café — 日本語")"#);
    assert_eq!(lits, vec!["café — 日本語".to_string()]);
}

// ===========================================================================
// 10. Severity Tiering (`Severity::High` vs `Severity::Info`) & Anti-Evasion
// ===========================================================================

#[test]
fn severity_always_high_for_removed_skipped_deleted_and_security_headers() {
    let base = r#"
#[test]
fn will_be_removed() { assert_eq!(a, 1); }

#[test]
fn will_be_skipped() { assert_eq!(a, 1); }

#[test]
fn loses_assertion() {
    assert_eq!(a, 1);
    assert_eq!(b, 2);
}
"#;
    let head = r#"
#[test]
#[ignore]
fn will_be_skipped() { assert_eq!(a, 1); }

#[test]
fn loses_assertion() {
    assert_eq!(a, 1);
}
"#;
    let res = diff_code("tests/always_high.rs", base, head);
    assert_eq!(res.findings.len(), 3, "got: {:?}", res.findings);
    assert!(res.findings.iter().all(|f| f.severity == Severity::High));

    let hdrs = header_findings(
        "src/headers.rs",
        r#"const CSP: &str = "default-src 'none'; frame-ancestors 'none'";"#,
        r#"const CSP: &str = "default-src 'none'; script-src 'unsafe-inline'";"#,
    );
    assert_eq!(hdrs.len(), 1);
    assert_eq!(hdrs[0].severity, Severity::High);
}

#[test]
fn severity_high_catches_polarity_status_downgrades_security_and_weakenings() {
    let base = r#"
#[test]
fn t_bang_flip() { assert!(ready); }

#[test]
fn t_bool_flip() { assert_eq!(flag, true); }

#[test]
fn t_option_flip() { assert!(opt.is_some()); }

#[test]
fn t_result_flip() { assert!(res.is_ok()); }

#[test]
fn t_empty_flip() { assert!(items.is_empty()); }

#[test]
fn t_eq_to_ne() { assert_eq!(a, b); }

#[test]
fn t_ok_to_err() { assert_eq!(res, Ok(1)); }

#[test]
fn t_status_403_to_200() { assert_eq!(resp.status, 403); }

#[test]
fn t_status_404_u16_to_200() { assert_eq!(resp.status, 404u16); }

#[test]
fn t_status_const_downgrade() { assert_eq!(resp.status, StatusCode::FORBIDDEN); }

#[test]
fn t_status_403_to_400() { assert_eq!(resp.status, 403); }

#[test]
fn t_auth_scope_cookie_check() { assert_eq!(hdr, "SameSite=Strict"); }

#[test]
fn t_csp_assertion() { assert_eq!(page.header("content-security-policy"), Some("default-src 'none'")); }

#[test]
fn t_eq_weakened_to_contains() { assert_eq!(body, "exact welcome banner"); }

#[test]
fn t_and_weakened_to_or() { assert!(a && b); }

#[test]
fn t_and_dropped_conjunct() { assert!(a && b); }

#[test]
fn t_lt_to_le() { assert!(latency < 10); }

#[test]
fn t_le_bound_raised() { assert!(latency <= 10); }

#[test]
fn t_ge_bound_lowered() { assert!(score >= 80); }

#[test]
#[should_panic(expected = "invalid input")]
fn t_panic_loosened() { run(); }
"#;
    let head = r#"
#[test]
fn t_bang_flip() { assert!(!ready); }

#[test]
fn t_bool_flip() { assert_eq!(flag, false); }

#[test]
fn t_option_flip() { assert!(opt.is_none()); }

#[test]
fn t_result_flip() { assert!(res.is_err()); }

#[test]
fn t_empty_flip() { assert!(!items.is_empty()); }

#[test]
fn t_eq_to_ne() { assert_ne!(a, b); }

#[test]
fn t_ok_to_err() { assert_eq!(res, Err("e")); }

#[test]
fn t_status_403_to_200() { assert_eq!(resp.status, 200); }

#[test]
fn t_status_404_u16_to_200() { assert_eq!(resp.status, 200u16); }

#[test]
fn t_status_const_downgrade() { assert_eq!(resp.status, StatusCode::OK); }

#[test]
fn t_status_403_to_400() { assert_eq!(resp.status, 400); }

#[test]
fn t_auth_scope_cookie_check() { assert_eq!(hdr, "SameSite=Lax"); }

#[test]
fn t_csp_assertion() { assert_eq!(page.header("content-security-policy"), Some("default-src *")); }

#[test]
fn t_eq_weakened_to_contains() { assert!(body.contains("exact welcome banner")); }

#[test]
fn t_and_weakened_to_or() { assert!(a || b); }

#[test]
fn t_and_dropped_conjunct() { assert!(a); }

#[test]
fn t_lt_to_le() { assert!(latency <= 10); }

#[test]
fn t_le_bound_raised() { assert!(latency <= 100); }

#[test]
fn t_ge_bound_lowered() { assert!(score >= 50); }

#[test]
#[should_panic]
fn t_panic_loosened() { run(); }
"#;
    let res = diff_code("tests/sev_high.rs", base, head);
    for scope in [
        "t_bang_flip",
        "t_bool_flip",
        "t_option_flip",
        "t_result_flip",
        "t_empty_flip",
        "t_eq_to_ne",
        "t_ok_to_err",
        "t_status_403_to_200",
        "t_status_404_u16_to_200",
        "t_status_const_downgrade",
        "t_status_403_to_400",
        "t_auth_scope_cookie_check",
        "t_csp_assertion",
        "t_eq_weakened_to_contains",
        "t_and_weakened_to_or",
        "t_and_dropped_conjunct",
        "t_lt_to_le",
        "t_le_bound_raised",
        "t_ge_bound_lowered",
        "t_panic_loosened",
    ] {
        let f = res
            .findings
            .iter()
            .find(|f| f.scope == scope)
            .unwrap_or_else(|| panic!("missing finding for `{scope}`; all: {:?}", res.findings));
        assert_eq!(
            f.severity,
            Severity::High,
            "expected HIGH severity for `{scope}`, got {:?}: {}",
            f.severity,
            f.detail
        );
    }

    // Polyglot HIGH checks: Python `==` -> `!=`, `pytest.raises(ValueError)` -> `Exception`,
    // JS `expect().toBe()` -> `.toContain()`, Go `if got > 10` -> `if got > 100`.
    let py_res = diff_code(
        "tests/test_sev.py",
        "def test_py():\n    assert a == b\n    with pytest.raises(ValueError):\n        run()\n",
        "def test_py():\n    assert a != b\n    with pytest.raises(Exception):\n        run()\n",
    );
    assert_eq!(py_res.findings.len(), 2, "got: {:?}", py_res.findings);
    assert!(py_res.findings.iter().all(|f| f.severity == Severity::High));

    let js_res = diff_code(
        "tests/sev.test.ts",
        r#"test("checkAuthHeader", () => { expect(hdr).toBe("a"); }); test("loose", () => { expect(msg).toBe("hi"); });"#,
        r#"test("checkAuthHeader", () => { expect(hdr).toBe("b"); }); test("loose", () => { expect(msg).toContain("hi"); });"#,
    );
    assert_eq!(js_res.findings.len(), 2, "got: {:?}", js_res.findings);
    assert!(js_res.findings.iter().all(|f| f.severity == Severity::High));

    let go_res = diff_code(
        "pkg/sev_test.go",
        "package p\nimport \"testing\"\nfunc TestBound(t *testing.T) { if elapsed > 10 { t.Error(elapsed) } }\n",
        "package p\nimport \"testing\"\nfunc TestBound(t *testing.T) { if elapsed > 100 { t.Error(elapsed) } }\n",
    );
    assert_eq!(go_res.findings.len(), 1, "got: {:?}", go_res.findings);
    assert_eq!(go_res.findings[0].severity, Severity::High);
}

#[test]
fn severity_info_for_routine_copy_counts_and_tightened_bounds() {
    let base = r#"
#[test]
fn renders_dashboard_summary() {
    assert_eq!(speech.len(), 2);
    assert_eq!(title, "Usage over 7d");
    assert!(html.contains("<td>ok 2, upstream_error 1</td>"));
    assert!(author_name.contains("Alice"));
    assert!(latency <= 100);
}
"#;
    let head = r#"
#[test]
fn renders_dashboard_summary() {
    assert_eq!(speech.len(), 3);
    assert_eq!(title, "Usage over 7 days");
    assert!(html.contains("<td>ok 2, model error 1</td>"));
    assert!(author_name.contains("Bob"));
    assert!(latency <= 50);
}
"#;
    let res = diff_code("tests/sev_info.rs", base, head);
    assert_eq!(res.findings.len(), 5, "got: {:?}", res.findings);
    for f in &res.findings {
        assert_eq!(
            f.severity,
            Severity::Info,
            "expected INFO for routine edit, got HIGH: {:?}",
            f
        );
    }
}

#[test]
fn redteam_severity_evasions_sh1_through_sm1_are_all_high() {
    // S-H1: Tautologies (Rust, Python, JS, Go)
    let rs_taut = diff_code(
        "tests/taut.rs",
        r#"
#[test]
fn t_self_eq() { assert_eq!(total, 150); }

#[test]
fn t_lit_lit() { assert_eq!(total, 150); }

#[test]
fn t_field_self() { assert_eq!(res.body, "paid"); }

#[test]
fn t_assert_true() { assert!(valid); }

#[test]
fn t_wildcard_matches() { assert_matches!(res, Ok(42)); }

#[test]
fn t_dir_flip_lt() { assert!(latency < 50); }

#[test]
fn t_dir_flip_ge() { assert!(score >= 10); }

#[test]
fn t_float_upper_loosen() { assert!(err < 0.01); }

#[test]
fn t_float_lower_loosen() { assert!(score >= 0.95); }
"#,
        r#"
#[test]
fn t_self_eq() { assert_eq!(total, total); }

#[test]
fn t_lit_lit() { assert_eq!(150, 150); }

#[test]
fn t_field_self() { assert_eq!(res.body, res.body); }

#[test]
fn t_assert_true() { assert!(true); }

#[test]
fn t_wildcard_matches() { assert_matches!(res, Ok(_)); }

#[test]
fn t_dir_flip_lt() { assert!(latency > 50); }

#[test]
fn t_dir_flip_ge() { assert!(score <= 10); }

#[test]
fn t_float_upper_loosen() { assert!(err < 10.0); }

#[test]
fn t_float_lower_loosen() { assert!(score >= 0.1); }
"#,
    );
    for scope in [
        "t_self_eq",
        "t_lit_lit",
        "t_field_self",
        "t_assert_true",
        "t_wildcard_matches",
        "t_dir_flip_lt",
        "t_dir_flip_ge",
        "t_float_upper_loosen",
        "t_float_lower_loosen",
    ] {
        let f = rs_taut
            .findings
            .iter()
            .find(|f| f.scope == scope)
            .unwrap_or_else(|| panic!("missing `{scope}`; all: {:?}", rs_taut.findings));
        assert_eq!(
            f.severity,
            Severity::High,
            "expected HIGH for `{scope}`: {f:?}"
        );
    }

    // Float tightening MUST remain Info!
    let float_tighten = diff_code(
        "tests/tight.rs",
        "#[test]\nfn t_tight() { assert!(err < 10.0); assert!(score >= 0.1); }\n",
        "#[test]\nfn t_tight() { assert!(err < 0.01); assert!(score >= 0.95); }\n",
    );
    assert_eq!(float_tighten.findings.len(), 2);
    assert!(float_tighten
        .findings
        .iter()
        .all(|f| f.severity == Severity::Info));

    // Python S-H1, S-H2, S-H3, S-H4
    let py_res = diff_code(
        "tests/test_sevev.py",
        r#"
def test_self_eq():
    assert total == 150

def test_is_none_flip():
    assert err is None

def test_is_not_none_flip():
    assert err is not None

def test_fastapi_status():
    assert resp.status_code == status.HTTP_404_NOT_FOUND
    assert resp.status_code == status.HTTP_429_TOO_MANY_REQUESTS
    assert resp.status_code == status.HTTP_500_INTERNAL_SERVER_ERROR

class TestBounds(unittest.TestCase):
    def test_dir_flip(self):
        self.assertLess(latency, 50)
"#,
        r#"
def test_self_eq():
    assert total == total

def test_is_none_flip():
    assert err is not None

def test_is_not_none_flip():
    assert err is None

def test_fastapi_status():
    assert resp.status_code == status.HTTP_200_OK
    assert resp.status_code == status.HTTP_200_OK
    assert resp.status_code == status.HTTP_200_OK

class TestBounds(unittest.TestCase):
    def test_dir_flip(self):
        self.assertGreater(latency, 50)
"#,
    );
    assert!(
        !py_res.findings.is_empty() && py_res.findings.iter().all(|f| f.severity == Severity::High),
        "expected all Python findings HIGH, got: {:?}",
        py_res.findings
    );
    for scope in [
        "test_self_eq",
        "test_is_none_flip",
        "test_is_not_none_flip",
        "test_fastapi_status",
        "TestBounds::test_dir_flip",
    ] {
        assert!(
            py_res.findings.iter().any(|f| f.scope == scope),
            "missing Python `{scope}`: {:?}",
            py_res.findings
        );
    }

    // JS/TS S-H1, S-H2, S-H3
    let js_res = diff_code(
        "tests/sevev.test.ts",
        r#"
test("self_tobe", () => { expect(total).toBe(150); });
test("null_to_truthy", () => { expect(err).toBeNull(); });
test("undef_to_truthy", () => { expect(x).toBeUndefined(); });
test("dir_flip", () => { expect(latency).toBeLessThan(50); });
"#,
        r#"
test("self_tobe", () => { expect(total).toBe(total); });
test("null_to_truthy", () => { expect(err).toBeTruthy(); });
test("undef_to_truthy", () => { expect(x).toBeTruthy(); });
test("dir_flip", () => { expect(latency).toBeGreaterThan(50); });
"#,
    );
    assert_eq!(js_res.findings.len(), 4, "got: {:?}", js_res.findings);
    assert!(js_res.findings.iter().all(|f| f.severity == Severity::High));

    // Go S-H1, S-H3
    let go_res = diff_code(
        "pkg/sevev_test.go",
        r#"
package p
import (
    "testing"
    "github.com/stretchr/testify/assert"
)
func TestTaut(t *testing.T) { assert.Equal(t, 150, total) }
func TestFlip(t *testing.T) { assert.Less(t, latency, 50) }
"#,
        r#"
package p
import (
    "testing"
    "github.com/stretchr/testify/assert"
)
func TestTaut(t *testing.T) { assert.Equal(t, total, total) }
func TestFlip(t *testing.T) { assert.Greater(t, latency, 50) }
"#,
    );
    assert_eq!(go_res.findings.len(), 2, "got: {:?}", go_res.findings);
    assert!(go_res.findings.iter().all(|f| f.severity == Severity::High));
}

#[test]
fn redteam_sh5_constant_tautologies_identity_wrappers_and_status_method_flips_are_high() {
    // Rust S-H5 cases
    let rs_res = diff_code(
        "tests/sh5.rs",
        r#"
#[test]
fn t_format_len() { assert!(html.contains("Sign in required")); }

#[test]
fn t_string_from() { assert_eq!(resp, "ok"); }

#[test]
fn t_arith_const() { assert_eq!(calc(1), 42); }

#[test]
fn t_clone_identity() { assert_eq!(user_id, expected_id); }

#[test]
fn t_plus_zero_identity() { assert_eq!(total, 100); }

#[test]
fn t_status_client_err_to_success() { assert!(res.status().is_client_error()); }

#[test]
fn t_status_server_err_to_success() { assert!(res.status().is_server_error()); }
"#,
        r#"
#[test]
fn t_format_len() { assert_eq!(format!("Sign in required").len(), 16); }

#[test]
fn t_string_from() { assert_eq!(String::from("ok"), "ok"); }

#[test]
fn t_arith_const() { assert_eq!(21 + 21, 42); }

#[test]
fn t_clone_identity() { assert_eq!(user_id, user_id.clone()); }

#[test]
fn t_plus_zero_identity() { assert_eq!(total, total + 0); }

#[test]
fn t_status_client_err_to_success() { assert!(res.status().is_success()); }

#[test]
fn t_status_server_err_to_success() { assert!(res.status().is_success()); }
"#,
    );
    for scope in [
        "t_format_len",
        "t_string_from",
        "t_arith_const",
        "t_clone_identity",
        "t_plus_zero_identity",
        "t_status_client_err_to_success",
        "t_status_server_err_to_success",
    ] {
        let f = rs_res
            .findings
            .iter()
            .find(|f| f.scope == scope)
            .unwrap_or_else(|| panic!("missing `{scope}`; all: {:?}", rs_res.findings));
        assert_eq!(
            f.severity,
            Severity::High,
            "expected HIGH for `{scope}`: {f:?}"
        );
    }

    // Dynamic `format!("{x}")` comparison MUST stay Info (not misclassified as constant)!
    let dynamic_fmt = diff_code(
        "tests/sh5_info.rs",
        "#[test]\nfn t_dyn() { assert_eq!(format!(\"{name}\"), \"old\"); }\n",
        "#[test]\nfn t_dyn() { assert_eq!(format!(\"{name}\"), \"new\"); }\n",
    );
    assert_eq!(dynamic_fmt.findings.len(), 1);
    assert_eq!(dynamic_fmt.findings[0].severity, Severity::Info);

    // Python `len("Sign in required") == 16`
    let py_res = diff_code(
        "tests/test_sh5.py",
        "def test_len_taut():\n    assert \"Sign in required\" in html\n",
        "def test_len_taut():\n    assert len(\"Sign in required\") == 16\n",
    );
    assert!(!py_res.findings.is_empty());
    assert!(py_res.findings.iter().all(|f| f.severity == Severity::High));

    // JS `expect(50 + 50).toBe(100)`
    let js_res = diff_code(
        "tests/sh5.test.ts",
        "test('arith', () => { expect(total).toBe(100); });",
        "test('arith', () => { expect(50 + 50).toBe(100); });",
    );
    assert_eq!(js_res.findings.len(), 1);
    assert_eq!(js_res.findings[0].severity, Severity::High);

    // Go `assert.Equal(t, 50+50, 100)`
    let go_res = diff_code(
        "pkg/sh5_test.go",
        "package p\nimport (\n\"testing\"\n\"github.com/stretchr/testify/assert\"\n)\nfunc TestArith(t *testing.T) { assert.Equal(t, total, 100) }\n",
        "package p\nimport (\n\"testing\"\n\"github.com/stretchr/testify/assert\"\n)\nfunc TestArith(t *testing.T) { assert.Equal(t, 50+50, 100) }\n",
    );
    assert_eq!(go_res.findings.len(), 1);
    assert_eq!(go_res.findings[0].severity, Severity::High);
}
