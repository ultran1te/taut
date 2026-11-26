//! Clean, lightweight generic fallback extractor for Java, C#, Ruby, Kotlin, Swift, PHP, C/C++,
//! Scala, Dart, and other languages not covered by a dedicated Tree-sitter grammar.

use crate::xray::{disambiguate_fn_names, eval_static_bool, normalize_expr, Assertion, ParsedFn};

const GENERIC_CODE_EXTS: &[&str] = &[
    ".java", ".kt", ".kts", ".cs", ".rb", ".swift", ".php", ".c", ".cc", ".cpp", ".cxx", ".h",
    ".hpp", ".scala", ".dart", ".ex", ".exs", ".zig", ".lua",
];

pub(crate) fn is_generic_code_path(lower_path: &str) -> bool {
    GENERIC_CODE_EXTS
        .iter()
        .any(|ext| lower_path.ends_with(ext))
}

pub(crate) fn extract(src: &str, is_dedicated_test_file: bool) -> Vec<ParsedFn> {
    if !is_dedicated_test_file && !has_test_markers(src) {
        return Vec::new();
    }

    let mut out = if looks_like_ruby(src) {
        extract_ruby(src, is_dedicated_test_file)
    } else {
        extract_brace_lang(src, is_dedicated_test_file)
    };

    // Fallback for plain dedicated test files without recognized test headers.
    if out.is_empty() && is_dedicated_test_file {
        let assertions = extract_generic_assertions_from_lines(src);
        if !assertions.is_empty() {
            out.push(ParsedFn {
                name: "<file>".to_string(),
                is_test: true,
                is_skipped: false,
                assertions,
            });
        }
    }

    disambiguate_fn_names(&mut out);
    out
}

fn has_test_markers(src: &str) -> bool {
    src.contains("@Test")
        || src.contains("[Fact")
        || src.contains("[Theory")
        || src.contains("[Test]")
        || src.contains("[TestMethod]")
        || src.contains("def test_")
        || src.contains("TEST(")
        || src.contains("TEST_F(")
        || src.contains("TEST_CASE(")
        || src.contains("XCTAssert")
}

fn looks_like_ruby(src: &str) -> bool {
    (src.contains("def test_")
        || src.contains("it \"")
        || src.contains("it '")
        || src.contains("xit \"")
        || src.contains("xit '"))
        && src.contains("end")
        && !src.contains('{')
        || (src.contains("RSpec.describe") || src.contains("Minitest::Test"))
}

/// Extracts tests from brace-delimited languages (Java, Kotlin, C#, Swift, PHP, C/C++).
fn extract_brace_lang(src: &str, is_dedicated_test_file: bool) -> Vec<ParsedFn> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    let mut pending_test = false;
    let mut pending_skip = false;
    let mut i = 0;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
        {
            i += 1;
            continue;
        }

        // Java / Kotlin / PHP annotations and C# attributes.
        if trimmed.starts_with('@') || trimmed.starts_with('[') {
            let lower = trimmed.to_ascii_lowercase();
            if lower.starts_with("@test")
                || lower.starts_with("@parameterizedtest")
                || lower.starts_with("[fact")
                || lower.starts_with("[theory")
                || lower.starts_with("[test]")
                || lower.starts_with("[testmethod")
            {
                pending_test = true;
            }
            if lower.starts_with("@disabled")
                || lower.starts_with("@ignore")
                || lower.contains("skip =")
                || lower.contains("skip=")
                || lower.starts_with("[ignore")
                || lower.starts_with("[skip")
            {
                pending_skip = true;
            }
            i += 1;
            continue;
        }

        // C++ GTest / Catch2 macros: `TEST(Suite, Name)`, `TEST_F(Suite, Name)`, `TEST_CASE("Name")`
        if let Some((name, skipped)) = parse_cpp_test_header(trimmed) {
            if let Some((body_text, next_i)) = capture_brace_block(&lines, i) {
                let mut is_skipped = pending_skip || skipped;
                if body_text.contains("GTEST_SKIP") {
                    is_skipped = true;
                }
                let assertions = extract_generic_assertions_from_lines(&body_text);
                out.push(ParsedFn {
                    name,
                    is_test: true,
                    is_skipped,
                    assertions,
                });
                pending_test = false;
                pending_skip = false;
                i = next_i;
                continue;
            }
        }

        // Method header (`void foo(...)`, `public async Task Foo()`, `fun testBar()`, `func testBaz()`, `function testQux()`).
        if let Some(name) = parse_brace_method_name(trimmed) {
            let is_test = pending_test
                || (is_dedicated_test_file
                    && (name.starts_with("test") || name.starts_with("Test")));
            let is_skipped_attr = pending_skip;
            pending_test = false;
            pending_skip = false;

            if is_test || is_dedicated_test_file {
                if let Some((body_text, next_i)) = capture_brace_block(&lines, i) {
                    let is_skipped = is_skipped_attr
                        || body_text.contains("XCTSkip")
                        || body_text.contains("markTestSkipped")
                        || body_text.contains("Assume.assumeFalse(true)")
                        || body_text.contains("Assert.Ignore(");
                    let assertions = extract_generic_assertions_from_lines(&body_text);
                    if is_test || !assertions.is_empty() || is_dedicated_test_file {
                        out.push(ParsedFn {
                            name,
                            is_test,
                            is_skipped,
                            assertions,
                        });
                    }
                    i = next_i;
                    continue;
                }
            }
        } else if trimmed.ends_with(';')
            || trimmed.starts_with("class ")
            || trimmed.starts_with("public class ")
        {
            pending_test = false;
            pending_skip = false;
        }

        i += 1;
    }

    out
}

fn parse_cpp_test_header(line: &str) -> Option<(String, bool)> {
    for prefix in ["TEST_F(", "TEST_P(", "TEST("] {
        if let Some(rest) = line.strip_prefix(prefix) {
            let inner = rest.split(')').next()?;
            let parts: Vec<&str> = inner.split(',').map(|s| s.trim()).collect();
            if parts.len() == 2 && !parts[0].is_empty() && !parts[1].is_empty() {
                let skipped =
                    parts[1].starts_with("DISABLED_") || parts[0].starts_with("DISABLED_");
                return Some((format!("{}::{}", parts[0], parts[1]), skipped));
            }
        }
    }
    if let Some(rest) = line.strip_prefix("TEST_CASE(") {
        let inner = rest.split(')').next()?;
        let name = inner.split(',').next()?.trim().trim_matches('"');
        if !name.is_empty() {
            return Some((name.to_string(), false));
        }
    }
    None
}

fn parse_brace_method_name(line: &str) -> Option<String> {
    // Reject control-flow statements and class/interface/namespace headers.
    let first_word = line
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .next()?;
    if matches!(
        first_word,
        "if" | "else"
            | "for"
            | "while"
            | "switch"
            | "catch"
            | "try"
            | "return"
            | "class"
            | "struct"
            | "interface"
            | "enum"
            | "namespace"
            | "package"
            | "import"
            | "using"
            | "new"
    ) {
        return None;
    }
    if line.ends_with(';') {
        return None;
    }
    let paren = line.find('(')?;
    // Ensure there's a closing `)` on the line or it's a multiline signature.
    let before = line[..paren].trim();
    if before.contains('=') || before.contains('.') || before.contains("->") {
        return None;
    }
    let name = before
        .split_whitespace()
        .last()?
        .trim_start_matches(['*', '&']);
    if name.is_empty()
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        || matches!(
            name,
            "if" | "for" | "while" | "switch" | "catch" | "synchronized" | "using"
        )
    {
        return None;
    }
    // Must have either a return type / keyword before the name, or `fun`/`func`/`function`.
    if before.split_whitespace().count() < 2 {
        return None;
    }
    Some(name.to_string())
}

fn capture_brace_block(lines: &[&str], start_line: usize) -> Option<(String, usize)> {
    let mut depth = 0i32;
    let mut started = false;
    let mut body = String::new();
    let mut i = start_line;

    while i < lines.len() {
        let line = lines[i];
        // Don't scan too far without seeing `{` (e.g. abstract method or field).
        if !started && i > start_line + 4 {
            return None;
        }
        let mut line_has_open = false;
        let bytes = line.as_bytes();
        let mut j = 0;
        while j < bytes.len() {
            if bytes[j] == b'/' && j + 1 < bytes.len() && bytes[j + 1] == b'/' {
                break;
            }
            if let Some(next) = crate::xray::skip_string_or_char(bytes, j) {
                j = next;
                continue;
            }
            match bytes[j] {
                b'{' => {
                    depth += 1;
                    started = true;
                    line_has_open = true;
                }
                b'}' => {
                    depth -= 1;
                    if started && depth == 0 {
                        if !line_has_open {
                            // Exclude the closing brace line itself.
                        }
                        return Some((body, i + 1));
                    }
                }
                _ => {}
            }
            j += 1;
        }
        if started && i > start_line {
            body.push_str(line);
            body.push('\n');
        }
        i += 1;
    }
    None
}

/// Extracts Ruby Minitest (`def test_...`) and RSpec (`it "..." do ... end`, `xit "..." do`).
fn extract_ruby(src: &str, is_dedicated_test_file: bool) -> Vec<ParsedFn> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start().len();

        let header = if let Some(rest) = trimmed.strip_prefix("def ") {
            let name = rest.split(['(', ' ']).next().unwrap_or("").trim();
            let is_test = name.starts_with("test_");
            if !name.is_empty() && (is_test || is_dedicated_test_file) {
                Some((name.to_string(), is_test, false))
            } else {
                None
            }
        } else if let Some((name, skipped)) = parse_rspec_it(trimmed) {
            Some((name, true, skipped))
        } else {
            None
        };

        if let Some((name, is_test, mut is_skipped)) = header {
            i += 1;
            let mut body = String::new();
            while i < lines.len() {
                let l = lines[i];
                let lt = l.trim();
                let l_indent = l.len() - l.trim_start().len();
                if lt == "end" && l_indent <= indent {
                    i += 1;
                    break;
                }
                if lt == "skip"
                    || lt.starts_with("skip ")
                    || lt.starts_with("skip(")
                    || lt == "pending"
                    || lt.starts_with("pending ")
                {
                    is_skipped = true;
                }
                body.push_str(l);
                body.push('\n');
                i += 1;
            }
            let assertions = extract_generic_assertions_from_lines(&body);
            out.push(ParsedFn {
                name,
                is_test,
                is_skipped,
                assertions,
            });
            continue;
        }
        i += 1;
    }
    out
}

fn parse_rspec_it(trimmed: &str) -> Option<(String, bool)> {
    let (rest, skipped) = if let Some(r) = trimmed.strip_prefix("xit ") {
        (r, true)
    } else if let Some(r) = trimmed.strip_prefix("xspecify ") {
        (r, true)
    } else if let Some(r) = trimmed.strip_prefix("it ") {
        (r, false)
    } else {
        let r = trimmed.strip_prefix("specify ")?;
        (r, false)
    };
    let rest = rest.trim();
    let q = rest.as_bytes().first().copied()?;
    if q != b'"' && q != b'\'' {
        return None;
    }
    let end_q = rest[1..].find(q as char)?;
    let name = rest[1..1 + end_q].trim();
    if name.is_empty() {
        None
    } else {
        Some((name.to_string(), skipped))
    }
}

/// Extracts generic assertion lines while honoring `if (false)` / `if false` dead blocks
/// and unconditional `return;` statements.
fn extract_generic_assertions_from_lines(body: &str) -> Vec<Assertion> {
    let mut out = Vec::new();
    let mut dead_brace_depth: Option<i32> = None;
    let mut brace_depth = 0i32;

    for raw_line in body.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || trimmed.starts_with('#')
                && !trimmed.starts_with("#expect")
                && !trimmed.starts_with("#require")
        {
            continue;
        }

        // Track dead `if (false) { ... }` blocks.
        if let Some(target_depth) = dead_brace_depth {
            for b in trimmed.bytes() {
                if b == b'{' {
                    brace_depth += 1;
                } else if b == b'}' {
                    brace_depth -= 1;
                }
            }
            if brace_depth <= target_depth {
                dead_brace_depth = None;
            }
            continue;
        }

        // Detect `if (false)` / `if false` / `if (1 == 2)`.
        if let Some(cond) = extract_if_cond_line(trimmed) {
            if eval_static_bool(cond) == Some(false) {
                let start_depth = brace_depth;
                for b in trimmed.bytes() {
                    if b == b'{' {
                        brace_depth += 1;
                    } else if b == b'}' {
                        brace_depth -= 1;
                    }
                }
                if brace_depth > start_depth {
                    dead_brace_depth = Some(start_depth);
                }
                continue;
            }
        }

        // Stop on unconditional top-level `return;` / `return`.
        if brace_depth == 0
            && (trimmed == "return;" || trimmed == "return" || trimmed.starts_with("return "))
        {
            break;
        }

        for b in trimmed.bytes() {
            if b == b'{' {
                brace_depth += 1;
            } else if b == b'}' {
                brace_depth -= 1;
            }
        }

        if let Some(a) = parse_generic_assertion_line(trimmed) {
            out.push(a);
        }
    }
    out
}

fn extract_if_cond_line(trimmed: &str) -> Option<&str> {
    let rest = trimmed
        .strip_prefix("if ")
        .or_else(|| trimmed.strip_prefix("if("))?;
    let cond = rest.split('{').next().unwrap_or(rest).trim();
    if cond.is_empty() {
        None
    } else {
        Some(cond)
    }
}

fn parse_generic_assertion_line(trimmed: &str) -> Option<Assertion> {
    let clean = trimmed.trim_end_matches(';').trim();
    let lower = clean.to_ascii_lowercase();

    // Java/JUnit/AssertJ, C#/xUnit/NUnit, Ruby, C++/GTest/Catch2, Swift, PHP
    let is_assert = clean.starts_with("assert")
        || clean.starts_with("Assert.")
        || clean.starts_with("Assertions.")
        || clean.starts_with("EXPECT_")
        || clean.starts_with("ASSERT_")
        || clean.starts_with("REQUIRE(")
        || clean.starts_with("CHECK(")
        || clean.starts_with("XCTAssert")
        || clean.starts_with("#expect(")
        || clean.starts_with("#require(")
        || clean.starts_with("expect(")
        || clean.starts_with("refute")
        || clean.starts_with("$this->assert")
        || clean.contains(".Should().")
        || lower.starts_with("assert_");

    if !is_assert {
        return None;
    }

    let head = clean
        .split(['(', ' '])
        .next()
        .unwrap_or("assert")
        .to_string();
    Some(Assertion {
        macro_or_fn: head,
        core: normalize_expr(clean),
        lhs: None,
        rhs: None,
    })
}
