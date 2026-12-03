//! Language-agnostic Tree-sitter X-Ray engine for taut 3.0.
//!
//! Public contract:
//! - [`is_test_path`]: classifies dedicated test files without misclassifying Rust `src/*_test.rs`.
//! - [`analyze_diff`]: compares `base..head` across changed files for removed/skipped tests,
//!   shifted/deleted assertions, and security header policy diffs.

mod diff;
mod generic;
mod go;
mod infra;
mod js;
mod python;
mod rust;
mod security;

use std::collections::HashMap;

use crate::git::GitRepo;
use crate::types::{ChangeKind, FileChange, FindingKind, XrayResult};

/// A single extracted test function or test-area helper function.
#[derive(Debug, Clone)]
pub(crate) struct ParsedFn {
    pub(crate) name: String,
    pub(crate) is_test: bool,
    pub(crate) is_skipped: bool,
    pub(crate) assertions: Vec<Assertion>,
}

/// A single normalized assertion or table-driven test case item.
#[derive(Debug, Clone)]
pub(crate) struct Assertion {
    pub(crate) macro_or_fn: String,
    /// Normalized core expression (failure message stripped, comments removed, whitespace collapsed).
    pub(crate) core: String,
    /// Optional LHS for binary assertions (enables sharper diffs).
    pub(crate) lhs: Option<String>,
    /// Optional RHS for binary assertions.
    pub(crate) rhs: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lang {
    Rust,
    TypeScript,
    Tsx,
    JavaScript,
    Python,
    Go,
    GenericCode,
    Other,
}

pub(crate) fn detect_lang(path: &str) -> Lang {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".rs") {
        Lang::Rust
    } else if lower.ends_with(".tsx") {
        Lang::Tsx
    } else if lower.ends_with(".ts") || lower.ends_with(".mts") || lower.ends_with(".cts") {
        Lang::TypeScript
    } else if lower.ends_with(".js")
        || lower.ends_with(".jsx")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
    {
        Lang::JavaScript
    } else if lower.ends_with(".py") {
        Lang::Python
    } else if lower.ends_with(".go") {
        Lang::Go
    } else if generic::is_generic_code_path(&lower) {
        Lang::GenericCode
    } else {
        Lang::Other
    }
}

/// Returns true for dedicated test files across supported languages.
///
/// NEVER misclassifies Rust `src/*_test.rs` inline/submodule files (such as a production
/// handler named `src/console_test.rs`) as dedicated test files.
pub fn is_test_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    let filename = lower.rsplit('/').next().unwrap_or(&lower);

    lower.starts_with("tests/")
        || lower.starts_with("test/")
        || lower.starts_with("__tests__/")
        || lower.starts_with("spec/")
        || lower.contains("/tests/")
        || lower.contains("/test/")
        || lower.contains("/__tests__/")
        || lower.contains("/spec/")
        || lower.ends_with("_test.py")
        || lower.ends_with("_test.go")
        || lower.ends_with("_test.rb")
        || lower.ends_with("_spec.rb")
        || lower.ends_with(".test.js")
        || lower.ends_with(".test.ts")
        || lower.ends_with(".test.jsx")
        || lower.ends_with(".test.tsx")
        || lower.ends_with(".test.mjs")
        || lower.ends_with(".test.cjs")
        || lower.ends_with(".spec.js")
        || lower.ends_with(".spec.ts")
        || lower.ends_with(".spec.jsx")
        || lower.ends_with(".spec.tsx")
        || lower.ends_with(".spec.mjs")
        || lower.ends_with(".spec.cjs")
        || (filename.starts_with("test_") && filename.ends_with(".py"))
        || (filename.ends_with("test.java") || filename.ends_with("tests.java"))
        || (filename.ends_with("test.kt") || filename.ends_with("tests.kt"))
        || (filename.ends_with("test.cs") || filename.ends_with("tests.cs"))
}

fn is_prod_asset_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".css")
        || lower.ends_with(".scss")
        || lower.ends_with(".html")
        || lower.ends_with(".htm")
        || lower.ends_with(".vue")
        || lower.ends_with(".svelte")
        || lower.ends_with(".sql")
        || lower.ends_with(".sh")
        || lower.ends_with(".bash")
        || lower.ends_with(".yaml")
        || lower.ends_with(".yml")
        || lower.ends_with(".toml")
}

/// Compares `base..head` across `changes` and returns shifted existing test expectations,
/// removed/skipped tests, security header policy diffs, and YAML/K8s/shell infra risks.
pub fn analyze_diff(
    repo: &mut GitRepo,
    base: &str,
    head: &str,
    changes: &[FileChange],
) -> XrayResult {
    let mut res = XrayResult::default();
    let mut cross_file_added_asserts: HashMap<(String, String), usize> = HashMap::new();
    let mut parsed_files: Vec<(String, String, Vec<ParsedFn>, Vec<ParsedFn>)> = Vec::new();

    for ch in changes {
        let path = &ch.new_path;
        let lang = detect_lang(path);
        let old_is_test = is_test_path(&ch.old_path);
        let new_is_test = is_test_path(&ch.new_path);
        let test_file = old_is_test || new_is_test;

        if test_file {
            res.test_files_changed += 1;
        } else if lang != Lang::Other || is_prod_asset_path(path) {
            res.prod_files_changed += 1;
        } else {
            res.other_files_changed += 1;
        }

        let base_src = match ch.kind {
            ChangeKind::Added => None,
            _ => repo.read_file_at(base, &ch.old_path),
        };
        let head_src = match ch.kind {
            ChangeKind::Deleted => None,
            _ => repo.read_file_at(head, &ch.new_path),
        };

        // 1. Check HTTP security headers & universal config/script guardrails in non-test files.
        if !test_file {
            if let (Some(b), Some(h)) = (&base_src, &head_src) {
                security::check_security_headers(path, b, h, &mut res.findings);
            }
            infra::check_guardrail_regressions(
                path,
                base_src.as_deref(),
                head_src.as_deref(),
                &mut res.findings,
            );
        }

        // 2. Analyze test & assertion shifts for supported languages.
        if lang == Lang::Other {
            continue;
        }
        let base_fns = base_src
            .as_deref()
            .map(|s| extract_test_fns(lang, s, old_is_test))
            .unwrap_or_default();
        let head_fns = head_src
            .as_deref()
            .map(|s| extract_test_fns(lang, s, new_is_test))
            .unwrap_or_default();

        let has_inline_tests =
            base_fns.iter().any(|f| f.is_test) || head_fns.iter().any(|f| f.is_test);
        if has_inline_tests && !test_file {
            res.inline_test_files += 1;
        }

        let head_text = head_src.unwrap_or_default();
        parsed_files.push((path.clone(), head_text, base_fns, head_fns));
    }

    // Build a diff-wide multiset of newly added assertions in active (non-skipped, called or test)
    // functions so extracting a helper (`chat_in_flight` -> `chat_in_flight_saying`) or moving
    // assertions across changed files never falsely fires `ASSERTION DELETED`, while dumping
    // assertions into an uncalled dead helper or skipped test is still caught.
    let all_head_src_concat: String = parsed_files
        .iter()
        .map(|(_, src, _, _)| src.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    for (_, _, base_fns, head_fns) in &parsed_files {
        diff::collect_newly_added_active_assertions(
            base_fns,
            head_fns,
            &all_head_src_concat,
            &mut cross_file_added_asserts,
        );
    }

    for (path, head_text, base_fns, head_fns) in &parsed_files {
        diff::diff_parsed_fns(
            path,
            base_fns,
            head_fns,
            head_text,
            &mut cross_file_added_asserts,
            &mut res,
        );
    }

    // Deduplicate identical findings across the diff just in case.
    res.findings
        .retain(|f| !(f.kind == FindingKind::AssertionDeleted && f.detail.is_empty()));

    res
}

pub(crate) fn truncate_public(s: &str, max: usize) -> String {
    truncate(s, max)
}

pub(crate) fn extract_test_fns(
    lang: Lang,
    src: &str,
    is_dedicated_test_file: bool,
) -> Vec<ParsedFn> {
    match lang {
        Lang::Rust => rust::extract(src, is_dedicated_test_file),
        Lang::TypeScript => js::extract(src, is_dedicated_test_file, js::JsDialect::TypeScript),
        Lang::Tsx => js::extract(src, is_dedicated_test_file, js::JsDialect::Tsx),
        Lang::JavaScript => js::extract(src, is_dedicated_test_file, js::JsDialect::JavaScript),
        Lang::Python => python::extract(src, is_dedicated_test_file),
        Lang::Go => go::extract(src, is_dedicated_test_file),
        Lang::GenericCode => generic::extract(src, is_dedicated_test_file),
        Lang::Other => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Shared AST, normalization, static-condition, and string helpers
// ---------------------------------------------------------------------------

pub(crate) fn node_text<'a>(node: tree_sitter::Node<'_>, src: &'a str) -> &'a str {
    src.get(node.byte_range()).unwrap_or("")
}

pub(crate) fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Normalizes whitespace, comments, and trailing commas outside string literals so formatting
/// edits (`rustfmt`, `prettier`, `black`, `gofmt`, line-wrapping) never cause false diffs.
pub(crate) fn normalize_expr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    let mut in_str: Option<char> = None;
    let mut last_was_space = true;
    // Track whether each open `(` is a function/tuple-struct call (preceded by an ident)
    // so trailing commas inside `Some("x",)` normalize cleanly without touching Python 1-tuples `(x,)`.
    let mut paren_is_call: Vec<bool> = Vec::new();

    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = in_str {
            out.push(c);
            if c == '\\' && i + 1 < chars.len() {
                i += 1;
                out.push(chars[i]);
            } else if c == q {
                in_str = None;
            }
            last_was_space = false;
            i += 1;
            continue;
        }

        // Preserve Rust raw strings `r"..."`, `r#"..."#`, `br#"..."#` verbatim so inner `"` or `//`
        // inside URLs/HTML never terminate string mode or trigger comment stripping.
        if let Some(raw_end) = match_rust_raw_string_chars(&chars, i) {
            for &rc in &chars[i..raw_end] {
                out.push(rc);
            }
            last_was_space = false;
            i = raw_end;
            continue;
        }

        // Skip `//` line comments inside multiline expressions.
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        // Skip `/* ... */` block comments.
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < chars.len() && depth > 0 {
                if chars[i] == '/' && chars[i + 1] == '*' {
                    depth += 1;
                    i += 2;
                } else if chars[i] == '*' && chars[i + 1] == '/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
            continue;
        }
        // Skip `#` comments (Python/Ruby), but NOT Rust raw string `r#"` or `#expect` / `#[...]`.
        if c == '#'
            && (i == 0 || chars[i - 1].is_whitespace())
            && chars
                .get(i + 1)
                .map(|&n| n != '[' && n != '"' && !n.is_ascii_alphabetic())
                .unwrap_or(true)
        {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }

        if c == '"' || c == '`' {
            in_str = Some(c);
            out.push(c);
            last_was_space = false;
            i += 1;
            continue;
        }
        // Single-quoted string or char literal (avoid Rust lifetimes like `'static` or `'a`).
        if c == '\'' && looks_like_single_quoted_literal(&chars, i) {
            in_str = Some('\'');
            out.push(c);
            last_was_space = false;
            i += 1;
            continue;
        }

        if c.is_whitespace() {
            // Suppress spaces directly after `(`, `[`, or `.` so multiline wrapping matches single-line.
            let prev = out.chars().last();
            if !last_was_space && !matches!(prev, Some('(' | '[' | '.')) {
                out.push(' ');
                last_was_space = true;
            }
            i += 1;
            continue;
        }

        // Suppress spaces directly before `)`, `]`, `,`, or `.` (e.g. `finals\n  .iter()` -> `finals.iter()`).
        if matches!(c, ')' | ']' | ',' | '.') && out.ends_with(' ') {
            out.pop();
        }
        // Strip trailing comma before `]` (always safe) or before `)` of a call (`Some("x",)` -> `Some("x")`).
        if c == ']' && out.ends_with(',') {
            out.pop();
        } else if c == ')' {
            let is_call = paren_is_call.pop().unwrap_or(false);
            if is_call && out.ends_with(',') {
                out.pop();
            }
        } else if c == '(' {
            let prev = out.chars().last();
            let is_call =
                matches!(prev, Some(ch) if ch.is_ascii_alphanumeric() || ch == '_' || ch == '!');
            paren_is_call.push(is_call);
        }

        out.push(c);
        last_was_space = matches!(c, '(' | '[');
        i += 1;
    }

    out.trim().trim_end_matches(',').trim().to_string()
}

fn match_rust_raw_string_chars(chars: &[char], i: usize) -> Option<usize> {
    let len = chars.len();
    if i >= len {
        return None;
    }
    let is_r = chars[i] == 'r';
    let is_br = chars[i] == 'b' && i + 1 < len && chars[i + 1] == 'r';
    if !is_r && !is_br {
        return None;
    }
    if i > 0 && (chars[i - 1].is_ascii_alphanumeric() || chars[i - 1] == '_') {
        return None;
    }
    let mut j = if is_br { i + 2 } else { i + 1 };
    let mut hashes = 0usize;
    while j < len && chars[j] == '#' {
        hashes += 1;
        j += 1;
    }
    if j >= len || chars[j] != '"' {
        return None;
    }
    j += 1;
    while j < len {
        if chars[j] == '"' {
            let mut h = 0usize;
            while j + 1 + h < len && h < hashes && chars[j + 1 + h] == '#' {
                h += 1;
            }
            if h == hashes {
                return Some(j + 1 + hashes);
            }
        }
        j += 1;
    }
    Some(len)
}

fn looks_like_single_quoted_literal(chars: &[char], start: usize) -> bool {
    // Reject Rust lifetimes like `'a` or `'static` when not closed by a matching `'`.
    let mut j = start + 1;
    while j < chars.len() {
        if chars[j] == '\\' {
            j += 2;
            continue;
        }
        if chars[j] == '\n' {
            return false;
        }
        if chars[j] == '\'' {
            return true;
        }
        j += 1;
    }
    false
}

/// Splits a comma-separated argument list at depth 0, respecting strings, comments, and brackets.
pub(crate) fn split_top_level_commas(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let bytes = s.as_bytes();
    let mut depth_paren = 0i32;
    let mut depth_brack = 0i32;
    let mut depth_brace = 0i32;
    let mut start = 0;
    let mut i = 0;

    while i < bytes.len() {
        if let Some(next) = skip_string_or_char(bytes, i) {
            i = next;
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if bytes[i] == b'<' && depth_paren == 0 && depth_brack == 0 && depth_brace == 0 {
            if let Some(close_idx) = find_matching_generic_close(bytes, i) {
                i = close_idx + 1;
                continue;
            }
        }
        match bytes[i] {
            b'(' => depth_paren += 1,
            b')' => depth_paren -= 1,
            b'[' => depth_brack += 1,
            b']' => depth_brack -= 1,
            b'{' => depth_brace += 1,
            b'}' => depth_brace -= 1,
            b',' if depth_paren == 0 && depth_brack == 0 && depth_brace == 0 => {
                let piece = s[start..i].trim();
                if !piece.is_empty() {
                    parts.push(piece.to_string());
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail.to_string());
    }
    parts
}

/// If `<` at `open_idx` starts a Rust generic argument list (turbofish `::<...>` or
/// `TypeName<...>`), returns the byte index of the matching closing `>`.
/// Returns `None` for comparison operators like `assert!(a < b, "msg")`.
fn find_matching_generic_close(bytes: &[u8], open_idx: usize) -> Option<usize> {
    if open_idx >= bytes.len() || bytes[open_idx] != b'<' {
        return None;
    }
    // Reject `<=` and `<<`.
    if bytes
        .get(open_idx + 1)
        .copied()
        .is_some_and(|b| b == b'=' || b == b'<')
    {
        return None;
    }

    // Must be preceded by `::` (allowing spaces) OR directly attached to an identifier (`Type<...>`).
    let mut back = open_idx;
    while back > 0 && bytes[back - 1].is_ascii_whitespace() {
        back -= 1;
    }
    let is_turbofish = back >= 2 && bytes[back - 1] == b':' && bytes[back - 2] == b':';
    let is_attached_type = !is_turbofish
        && open_idx > 0
        && (bytes[open_idx - 1].is_ascii_alphanumeric() || bytes[open_idx - 1] == b'_');
    if !is_turbofish && !is_attached_type {
        return None;
    }

    let mut depth_angle = 1i32;
    let mut depth_paren = 0i32;
    let mut depth_brack = 0i32;
    let mut depth_brace = 0i32;
    let mut j = open_idx + 1;
    while j < bytes.len() {
        if let Some(next) = skip_string_or_char(bytes, j) {
            j = next;
            continue;
        }
        if bytes[j] == b'/' && j + 1 < bytes.len() && bytes[j + 1] == b'/' {
            while j < bytes.len() && bytes[j] != b'\n' {
                j += 1;
            }
            continue;
        }
        // Skip `->` and `=>` inside generic type params (e.g. `Fn(i32) -> bool`).
        if (bytes[j] == b'-' || bytes[j] == b'=') && bytes.get(j + 1) == Some(&b'>') {
            j += 2;
            continue;
        }
        if depth_paren == 0
            && depth_brack == 0
            && depth_brace == 0
            && (bytes[j] == b';'
                || (bytes[j] == b'&' && bytes.get(j + 1) == Some(&b'&'))
                || (bytes[j] == b'|' && bytes.get(j + 1) == Some(&b'|')))
        {
            return None;
        }
        match bytes[j] {
            b'(' => depth_paren += 1,
            b')' => {
                depth_paren -= 1;
                if depth_paren < 0 {
                    return None;
                }
            }
            b'[' => depth_brack += 1,
            b']' => {
                depth_brack -= 1;
                if depth_brack < 0 {
                    return None;
                }
            }
            b'{' => depth_brace += 1,
            b'}' => {
                depth_brace -= 1;
                if depth_brace < 0 {
                    return None;
                }
            }
            b'<' if depth_paren == 0 && depth_brack == 0 && depth_brace == 0 => {
                depth_angle += 1;
            }
            b'>' if depth_paren == 0 && depth_brack == 0 && depth_brace == 0 => {
                depth_angle -= 1;
                if depth_angle == 0 {
                    return Some(j);
                }
            }
            _ => {}
        }
        j += 1;
    }
    None
}

/// Skips Rust raw strings, normal double-quoted strings, backtick strings, or char/single-quoted literals.
pub(crate) fn skip_string_or_char(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    if i >= len {
        return None;
    }
    // Rust raw string: `r"..."`, `r#"..."#`, `br#"..."#`
    if bytes[i] == b'r' || (bytes[i] == b'b' && i + 1 < len && bytes[i + 1] == b'r') {
        let prev_is_ident = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if !prev_is_ident {
            let mut j = if bytes[i] == b'b' { i + 2 } else { i + 1 };
            let mut hashes = 0usize;
            while j < len && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                j += 1;
                while j < len {
                    if bytes[j] == b'"' {
                        let mut h = 0;
                        while j + 1 + h < len && h < hashes && bytes[j + 1 + h] == b'#' {
                            h += 1;
                        }
                        if h == hashes {
                            return Some(j + 1 + hashes);
                        }
                    }
                    j += 1;
                }
                return Some(len);
            }
        }
    }
    // Double-quoted or backtick string
    if bytes[i] == b'"' || bytes[i] == b'`' {
        let quote = bytes[i];
        let mut j = i + 1;
        while j < len {
            if quote == b'"' && bytes[j] == b'\\' {
                j += 2;
                continue;
            }
            if bytes[j] == quote {
                return Some(j + 1);
            }
            j += 1;
        }
        return Some(len);
    }
    // Single-quoted literal (avoid matching Rust lifetimes like `'static` or `'a`)
    if bytes[i] == b'\'' {
        // Char literal `'a'` or `'\n'`
        if i + 2 < len && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
            return Some(i + 3);
        }
        if i + 3 < len && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
            return Some(i + 4);
        }
        // JS/Python single-quoted string closed on the same line
        let mut j = i + 1;
        while j < len && bytes[j] != b'\n' {
            if bytes[j] == b'\\' {
                j += 2;
                continue;
            }
            if bytes[j] == b'\'' {
                return Some(j + 1);
            }
            j += 1;
        }
    }
    None
}

/// Extracts quoted string literal contents (double-, single-quoted, and Rust raw strings)
/// from an expression while preserving non-ASCII UTF-8 characters.
pub(crate) fn extract_quoted_strings(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Rust raw string: `r"..."`, `r#"..."#`, `br#"..."#`
        if (bytes[i] == b'r' || (bytes[i] == b'b' && i + 1 < bytes.len() && bytes[i + 1] == b'r'))
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let mut j = if bytes[i] == b'b' { i + 2 } else { i + 1 };
            let mut hashes = 0usize;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                let content_start = j + 1;
                j += 1;
                let mut closed = None;
                while j < bytes.len() {
                    if bytes[j] == b'"' {
                        let mut h = 0;
                        while j + 1 + h < bytes.len() && h < hashes && bytes[j + 1 + h] == b'#' {
                            h += 1;
                        }
                        if h == hashes {
                            closed = Some((j, j + 1 + hashes));
                            break;
                        }
                    }
                    j += 1;
                }
                if let Some((content_end, after_end)) = closed {
                    if let Some(slice) = s.get(content_start..content_end) {
                        out.push(slice.to_string());
                    }
                    i = after_end;
                    continue;
                }
            }
        }

        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            if quote == b'\'' {
                // Skip Rust lifetimes like `'a` or `'static` that have no closing quote on line.
                let mut probe = i + 1;
                let mut closed = false;
                while probe < bytes.len() && bytes[probe] != b'\n' {
                    if bytes[probe] == b'\\' {
                        probe += 2;
                        continue;
                    }
                    if bytes[probe] == b'\'' {
                        closed = true;
                        break;
                    }
                    probe += 1;
                }
                if !closed {
                    i += 1;
                    continue;
                }
            }
            i += 1;
            let mut cur = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    if let Some(ch) = s[i + 1..].chars().next() {
                        cur.push(ch);
                        i += 1 + ch.len_utf8();
                    } else {
                        i += 1;
                    }
                    continue;
                }
                if bytes[i] == quote {
                    out.push(cur);
                    i += 1;
                    break;
                }
                if let Some(ch) = s[i..].chars().next() {
                    cur.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
        } else if let Some(ch) = s[i..].chars().next() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

pub(crate) fn truncate(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let kept: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{kept}…")
    }
}

/// Evaluates simple compile-time constant boolean conditions to defeat dead-code wrapping
/// evasions such as `if false { assert!(...); }`, `if 1 == 2`, `if 1 + 1 == 3`, `if !true`,
/// `if False:`, `if false && cond`, or `if true { return; }`.
pub(crate) fn eval_static_bool(raw: &str) -> Option<bool> {
    let norm = normalize_expr(raw);
    let s = strip_outer_parens(&norm);
    if s.is_empty() {
        return None;
    }

    match s {
        "false" | "False" | "FALSE" | "null" | "None" | "nil" | "undefined" | "\"\"" | "''" => {
            return Some(false);
        }
        "true" | "True" | "TRUE" => return Some(true),
        _ => {}
    }

    // Logical OR at top level (`||` or Python `or`).
    if let Some((lhs, rhs)) = split_top_level_op(s, "||").or_else(|| split_top_level_word(s, "or"))
    {
        let lv = eval_static_bool(lhs);
        let rv = eval_static_bool(rhs);
        return match (lv, rv) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        };
    }

    // Logical AND at top level (`&&` or Python `and`).
    if let Some((lhs, rhs)) = split_top_level_op(s, "&&").or_else(|| split_top_level_word(s, "and"))
    {
        let lv = eval_static_bool(lhs);
        let rv = eval_static_bool(rhs);
        return match (lv, rv) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        };
    }

    // Logical NOT (`!` or Python `not `).
    if let Some(rest) = s.strip_prefix('!') {
        if !rest.starts_with('=') {
            return eval_static_bool(rest).map(|b| !b);
        }
    }
    if let Some(rest) = s.strip_prefix("not ") {
        return eval_static_bool(rest).map(|b| !b);
    }

    // Constant comparisons on scalar/arithmetic expressions (`1 + 1 == 3`, `true == false`, `"a" == "b"`).
    for op in ["===", "!==", "==", "!=", "<=", ">=", "<", ">"] {
        if let Some((lhs, rhs)) = split_top_level_op(s, op) {
            if let (Some(lv), Some(rv)) = (eval_static_scalar(lhs), eval_static_scalar(rhs)) {
                return eval_literal_cmp(&lv, op, &rv);
            }
        }
    }

    // Constant integer truthiness (`0`, `1`, `1 - 1`, `2 * 0`).
    if let Some(n) = eval_static_int(s) {
        return Some(n != 0);
    }

    None
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ScalarLit {
    Int(i128),
    Bool(bool),
    Str(String),
}

pub(crate) fn eval_static_scalar(raw: &str) -> Option<ScalarLit> {
    let norm = normalize_expr(raw);
    let s = strip_outer_parens(&norm);
    match s {
        "true" | "True" | "TRUE" => return Some(ScalarLit::Bool(true)),
        "false" | "False" | "FALSE" => return Some(ScalarLit::Bool(false)),
        _ => {}
    }
    if let Some(n) = eval_static_int(s) {
        return Some(ScalarLit::Int(n));
    }
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        let inner = &s[1..s.len() - 1];
        if !inner.contains(s.as_bytes()[0] as char) {
            return Some(ScalarLit::Str(inner.to_string()));
        }
    }
    None
}

/// Evaluates simple compile-time integer arithmetic (`+`, `-`, `*`, unary `-`/`+`, parens).
pub(crate) fn eval_static_int(raw: &str) -> Option<i128> {
    let s = strip_outer_parens(raw.trim());
    if s.is_empty() {
        return None;
    }

    // Right-to-left scan for lowest-precedence binary `+` or `-` (left-associative).
    if let Some((lhs, op, rhs)) = split_last_top_level_add_sub(s) {
        let l = eval_static_int(lhs)?;
        let r = eval_static_int(rhs)?;
        return if op == b'+' {
            l.checked_add(r)
        } else {
            l.checked_sub(r)
        };
    }

    // Right-to-left scan for binary `*`.
    if let Some((lhs, rhs)) = split_last_top_level_mul(s) {
        let l = eval_static_int(lhs)?;
        let r = eval_static_int(rhs)?;
        return l.checked_mul(r);
    }

    // Unary `+` / `-`.
    if let Some(rest) = s.strip_prefix('-') {
        return eval_static_int(rest)?.checked_neg();
    }
    if let Some(rest) = s.strip_prefix('+') {
        return eval_static_int(rest);
    }

    // Plain decimal integer (allowing `_` separators and optional Rust integer suffix like `1usize`).
    let clean = strip_int_suffix(s);
    if !clean.is_empty() && clean.bytes().all(|b| b.is_ascii_digit() || b == b'_') {
        return clean.replace('_', "").parse::<i128>().ok();
    }
    None
}

fn strip_int_suffix(s: &str) -> &str {
    for suf in [
        "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64", "u128", "usize",
    ] {
        if let Some(prefix) = s.strip_suffix(suf) {
            if !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit() || b == b'_') {
                return prefix;
            }
        }
    }
    s
}

fn split_last_top_level_add_sub(s: &str) -> Option<(&str, u8, &str)> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut last_hit: Option<(usize, u8)> = None;
    let mut i = 0;
    while i < bytes.len() {
        if let Some(next) = skip_string_or_char(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'+' | b'-' if depth == 0 => {
                // Only treat as binary when preceded by a value token (not start or another operator).
                let prev = s[..i].trim_end().as_bytes().last().copied();
                if matches!(
                    prev,
                    Some(b'0'..=b'9' | b')' | b'a'..=b'z' | b'A'..=b'Z' | b'_')
                ) {
                    last_hit = Some((i, bytes[i]));
                }
            }
            _ => {}
        }
        i += 1;
    }
    let (idx, op) = last_hit?;
    let lhs = s[..idx].trim();
    let rhs = s[idx + 1..].trim();
    if lhs.is_empty() || rhs.is_empty() {
        None
    } else {
        Some((lhs, op, rhs))
    }
}

fn split_last_top_level_mul(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut last_idx: Option<usize> = None;
    let mut i = 0;
    while i < bytes.len() {
        if let Some(next) = skip_string_or_char(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'*' if depth == 0 => {
                // Avoid `**` (Python exponent).
                if bytes.get(i + 1) != Some(&b'*') && (i == 0 || bytes[i - 1] != b'*') {
                    last_idx = Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    let idx = last_idx?;
    let lhs = s[..idx].trim();
    let rhs = s[idx + 1..].trim();
    if lhs.is_empty() || rhs.is_empty() {
        None
    } else {
        Some((lhs, rhs))
    }
}

fn eval_literal_cmp(l: &ScalarLit, op: &str, r: &ScalarLit) -> Option<bool> {
    match (l, r) {
        (ScalarLit::Int(a), ScalarLit::Int(b)) => Some(match op {
            "==" | "===" => a == b,
            "!=" | "!==" => a != b,
            "<" => a < b,
            "<=" => a <= b,
            ">" => a > b,
            ">=" => a >= b,
            _ => return None,
        }),
        (ScalarLit::Bool(a), ScalarLit::Bool(b)) => Some(match op {
            "==" | "===" => a == b,
            "!=" | "!==" => a != b,
            _ => return None,
        }),
        (ScalarLit::Str(a), ScalarLit::Str(b)) => Some(match op {
            "==" | "===" => a == b,
            "!=" | "!==" => a != b,
            _ => return None,
        }),
        _ => None,
    }
}

pub(crate) fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim();
        if trimmed.starts_with('(') && trimmed.ends_with(')') {
            let bytes = trimmed.as_bytes();
            let mut depth = 0i32;
            let mut wraps_whole = true;
            let mut i = 0;
            while i < bytes.len() {
                if let Some(next) = skip_string_or_char(bytes, i) {
                    i = next;
                    continue;
                }
                match bytes[i] {
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 && i + 1 < bytes.len() {
                            wraps_whole = false;
                            break;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            if wraps_whole && depth == 0 {
                s = &trimmed[1..trimmed.len() - 1];
                continue;
            }
        }
        return trimmed;
    }
}

pub(crate) fn split_top_level_op<'a>(s: &'a str, op: &str) -> Option<(&'a str, &'a str)> {
    let bytes = s.as_bytes();
    let opb = op.as_bytes();
    if bytes.len() < opb.len() {
        return None;
    }
    let mut depth_p = 0i32;
    let mut depth_b = 0i32;
    let mut depth_c = 0i32;
    let mut i = 0;
    while i + opb.len() <= bytes.len() {
        if let Some(next) = skip_string_or_char(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => depth_p += 1,
            b')' => depth_p -= 1,
            b'[' => depth_b += 1,
            b']' => depth_b -= 1,
            b'{' => depth_c += 1,
            b'}' => depth_c -= 1,
            _ => {}
        }
        if depth_p == 0 && depth_b == 0 && depth_c == 0 && &bytes[i..i + opb.len()] == opb {
            // Avoid matching `=` inside `==` or `==` inside `===` or `<` inside `<=` / `<<` / `->`.
            let prev = if i > 0 { Some(bytes[i - 1]) } else { None };
            let next = bytes.get(i + opb.len()).copied();
            let valid = match op {
                "==" => prev != Some(b'=') && prev != Some(b'!') && next != Some(b'='),
                "!=" => next != Some(b'='),
                "<" => prev != Some(b'<') && next != Some(b'<') && next != Some(b'='),
                ">" => {
                    prev != Some(b'>')
                        && prev != Some(b'-')
                        && prev != Some(b'=')
                        && next != Some(b'>')
                        && next != Some(b'=')
                }
                _ => true,
            };
            if valid {
                let lhs = s[..i].trim();
                let rhs = s[i + opb.len()..].trim();
                if !lhs.is_empty() && !rhs.is_empty() {
                    return Some((lhs, rhs));
                }
            }
        }
        i += 1;
    }
    None
}

pub(crate) fn split_top_level_word<'a>(s: &'a str, word: &str) -> Option<(&'a str, &'a str)> {
    let bytes = s.as_bytes();
    let wb = word.as_bytes();
    if bytes.len() < wb.len() + 2 {
        return None;
    }
    let mut depth_p = 0i32;
    let mut depth_b = 0i32;
    let mut depth_c = 0i32;
    let mut i = 0;
    while i + wb.len() <= bytes.len() {
        if let Some(next) = skip_string_or_char(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => depth_p += 1,
            b')' => depth_p -= 1,
            b'[' => depth_b += 1,
            b']' => depth_b -= 1,
            b'{' => depth_c += 1,
            b'}' => depth_c -= 1,
            _ => {}
        }
        if depth_p == 0 && depth_b == 0 && depth_c == 0 && &bytes[i..i + wb.len()] == wb {
            let prev_ws = i > 0 && bytes[i - 1].is_ascii_whitespace();
            let next_ws = i + wb.len() < bytes.len() && bytes[i + wb.len()].is_ascii_whitespace();
            if prev_ws && next_ws {
                let lhs = s[..i].trim();
                let rhs = s[i + wb.len()..].trim();
                if !lhs.is_empty() && !rhs.is_empty() {
                    return Some((lhs, rhs));
                }
            }
        }
        i += 1;
    }
    None
}

/// Ensures function names inside a single file are unique so `BTreeMap` lookups never drop
/// duplicate names (e.g., two modules with `fn works` in the same file).
pub(crate) fn disambiguate_fn_names(fns: &mut [ParsedFn]) {
    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for f in fns.iter() {
        *counts.entry(f.name.clone()).or_insert(0) += 1;
    }
    let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for f in fns.iter_mut() {
        if counts.get(&f.name).copied().unwrap_or(0) > 1 {
            let idx = seen.entry(f.name.clone()).or_insert(0);
            *idx += 1;
            if *idx > 1 {
                f.name = format!("{}#{}", f.name, *idx);
            }
        }
    }
}

#[cfg(test)]
mod tests;
