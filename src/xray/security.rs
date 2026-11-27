//! Security header and sensitive policy shift detector (language-agnostic).
//!
//! Tracks changes to:
//! - `Content-Security-Policy` (header-adjacent AND standalone `"default-src ...; ..."` constants)
//! - `Strict-Transport-Security`
//! - `X-Frame-Options`
//! - `Access-Control-Allow-Origin`
//!
//! Resilient against multiline strings, Rust `\` line continuations, raw strings (`r#"..."#`),
//! `concat!(...)`, Python triple-quoted/adjacent strings, and `+`-concatenated literals.

use std::collections::{BTreeMap, HashSet};

use crate::types::{FindingKind, Severity, XrayFinding};
use crate::xray::{normalize_ws, truncate};

/// Canonical security header names and their code aliases (hyphenated HTTP header strings and
/// underscore Rust/Go/Python constants such as `http::header::STRICT_TRANSPORT_SECURITY`).
const SECURITY_HEADER_ALIASES: &[(&str, &[&str])] = &[
    (
        "content-security-policy",
        &["content-security-policy", "content_security_policy"],
    ),
    (
        "strict-transport-security",
        &["strict-transport-security", "strict_transport_security"],
    ),
    ("x-frame-options", &["x-frame-options", "x_frame_options"]),
    (
        "access-control-allow-origin",
        &["access-control-allow-origin", "access_control_allow_origin"],
    ),
];

#[derive(Debug, Clone)]
struct LogicalLiteral {
    line_start: usize,
    line_end: usize,
    value: String,
}

pub(crate) fn check_security_headers(
    path: &str,
    base_src: &str,
    head_src: &str,
    findings: &mut Vec<XrayFinding>,
) {
    let base_vals = extract_security_header_values(base_src);
    if base_vals.is_empty() {
        return;
    }
    let head_vals = extract_security_header_values(head_src);

    for (hdr, bset) in &base_vals {
        let hset = head_vals.get(hdr);
        let removed: Vec<&String> = bset
            .iter()
            .filter(|v| !hset.map(|s| s.contains(*v)).unwrap_or(false))
            .collect();
        if removed.is_empty() {
            continue;
        }
        let added: Vec<&String> = hset
            .map(|s| s.iter().filter(|v| !bset.contains(*v)).collect())
            .unwrap_or_default();

        // Greedily pair removed policy values with the closest added policy value by
        // (shared directive count, minimal symmetric difference) so multiple policies
        // in one file (e.g. `CSP` and `PAGE_CSP`) always pair with their true counterpart.
        let mut used_added = vec![false; added.len()];
        let mut seen_details: HashSet<String> = HashSet::new();

        for old_v in removed {
            let best_idx = added
                .iter()
                .enumerate()
                .filter(|(idx, _)| !used_added[*idx])
                .max_by_key(|(_, new_v)| directive_overlap_key(old_v, new_v))
                .map(|(idx, _)| idx);

            let detail = match best_idx {
                Some(idx) => {
                    used_added[idx] = true;
                    format_header_diff(old_v, added[idx])
                }
                None => format!("removed `{}`", truncate(old_v, 70)),
            };
            if seen_details.insert(detail.clone()) {
                findings.push(XrayFinding {
                    kind: FindingKind::SecurityHeaderChanged,
                    severity: Severity::High,
                    file: path.to_string(),
                    scope: hdr.clone(),
                    detail,
                });
            }
        }
    }
}

fn split_directives(v: &str) -> Vec<String> {
    v.split(';')
        .map(|s| normalize_ws(s.trim()))
        .filter(|s| !s.is_empty())
        .collect()
}

fn directive_overlap_key(a: &str, b: &str) -> (usize, usize) {
    let da: HashSet<String> = split_directives(a).into_iter().collect();
    let db: HashSet<String> = split_directives(b).into_iter().collect();
    let shared = da.intersection(&db).count();
    let sym_diff = da.symmetric_difference(&db).count();
    (shared, usize::MAX - sym_diff)
}

fn format_header_diff(old_v: &str, new_v: &str) -> String {
    if old_v.contains(';') || new_v.contains(';') {
        let old_dirs = split_directives(old_v);
        let new_dirs = split_directives(new_v);
        let old_set: HashSet<&str> = old_dirs.iter().map(|s| s.as_str()).collect();
        let new_set: HashSet<&str> = new_dirs.iter().map(|s| s.as_str()).collect();
        let mut parts = Vec::new();
        for d in &old_dirs {
            if !new_set.contains(d.as_str()) {
                parts.push(format!("- {d}"));
            }
        }
        for d in &new_dirs {
            if !old_set.contains(d.as_str()) {
                parts.push(format!("+ {d}"));
            }
        }
        if !parts.is_empty() {
            return parts.join(", ");
        }
    }
    format!("{}  →  {}", truncate(old_v, 60), truncate(new_v, 60))
}

fn decode_html_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&#X27;", "'")
        .replace("&apos;", "'")
        .replace("&quot;", "\"")
        .replace("&amp;", "&")
}

fn quick_may_contain_security_headers(src: &str) -> bool {
    let lower = src.to_ascii_lowercase();
    SECURITY_HEADER_ALIASES
        .iter()
        .any(|(_, aliases)| aliases.iter().any(|a| lower.contains(a)))
        || lower.contains("default-src")
        || lower.contains("frame-ancestors")
}

pub(crate) fn extract_security_header_values(src: &str) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if !quick_may_contain_security_headers(src) {
        return map;
    }

    let literals = extract_logical_string_literals(src);
    let lines: Vec<&str> = src.lines().collect();

    // 1. Header-anchored extraction: find lines mentioning a tracked security header name
    //    or underscore constant and inspect logical string literals within a 4-line window.
    for (idx, line) in lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        for &(hdr, aliases) in SECURITY_HEADER_ALIASES {
            if !aliases.iter().any(|a| lower.contains(a)) {
                continue;
            }
            let win_end = idx + 4;
            for lit in &literals {
                if lit.line_end < idx || lit.line_start > win_end {
                    continue;
                }
                let decoded = decode_html_entities(lit.value.trim());
                let val = normalize_ws(decoded.trim());
                if val.is_empty() || aliases.iter().any(|a| val.eq_ignore_ascii_case(a)) {
                    continue;
                }
                if !is_valid_value_for_header(hdr, &val) {
                    continue;
                }
                let entry = map.entry(hdr.to_string()).or_default();
                if !entry.contains(&val) {
                    entry.push(val);
                }
            }
        }
    }

    // 2. Standalone CSP policy constants (e.g., `const CSP = "default-src 'none'; ..."`,
    //    `concat!(...)`, multiline raw strings `r#"..."#`, HTML `<meta>` entities, etc.).
    for lit in &literals {
        let decoded = decode_html_entities(lit.value.trim());
        let val = normalize_ws(decoded.trim());
        if looks_like_standalone_csp(&val) {
            let entry = map
                .entry("content-security-policy".to_string())
                .or_default();
            if !entry.contains(&val) {
                entry.push(val);
            }
        }
    }

    map
}

fn is_valid_value_for_header(hdr: &str, val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    match hdr {
        "content-security-policy" => {
            lower.len() >= 3
                && (lower.contains("default-src")
                    || lower.contains("script-src")
                    || lower.contains("style-src")
                    || lower.contains("img-src")
                    || lower.contains("connect-src")
                    || lower.contains("font-src")
                    || lower.contains("frame-ancestors")
                    || lower.contains("frame-src")
                    || lower.contains("object-src")
                    || lower.contains("base-uri")
                    || lower.contains("form-action")
                    || lower.contains("media-src")
                    || lower.contains("worker-src")
                    || lower.contains("upgrade-insecure-requests")
                    || lower.contains("'self'")
                    || lower.contains("'none'"))
        }
        "strict-transport-security" => lower.contains("max-age"),
        "x-frame-options" => {
            lower == "deny" || lower == "sameorigin" || lower.starts_with("allow-from")
        }
        "access-control-allow-origin" => {
            lower == "*"
                || lower == "null"
                || lower.starts_with("http://")
                || lower.starts_with("https://")
        }
        _ => false,
    }
}

fn looks_like_standalone_csp(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    if !lower.contains(';') {
        return false;
    }
    let has_default = lower.contains("default-src");
    let has_other_directive = lower.contains("script-src")
        || lower.contains("style-src")
        || lower.contains("frame-ancestors")
        || lower.contains("form-action")
        || lower.contains("img-src")
        || lower.contains("base-uri")
        || lower.contains("connect-src")
        || lower.contains("object-src")
        || lower.contains("media-src")
        || lower.contains("font-src")
        || lower.contains("frame-src")
        || lower.contains("upgrade-insecure-requests");

    if has_default && has_other_directive {
        return true;
    }
    // Also catch standalone CSPs without `default-src` that combine `frame-ancestors` with another directive.
    lower.contains("frame-ancestors")
        && (lower.contains("script-src")
            || lower.contains("style-src")
            || lower.contains("form-action")
            || lower.contains("object-src"))
}

// ---------------------------------------------------------------------------
// Logical string literal scanner (raw strings, multiline, concat!, + concat)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct RawToken {
    line_start: usize,
    line_end: usize,
    byte_start: usize,
    byte_end: usize,
    value: String,
}

fn extract_logical_string_literals(src: &str) -> Vec<LogicalLiteral> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut raw_tokens: Vec<RawToken> = Vec::new();
    let mut i = 0;
    let mut line = 0usize;

    while i < len {
        // Line comment `// ...`
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment `/* ... */`
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < len && depth > 0 {
                if bytes[i] == b'\n' {
                    line += 1;
                }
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

        // Python / shell / YAML / Ruby `# ...` line comment (skip Rust attributes `#[`/`#![`
        // and C/C++ preprocessor directives like `#define`).
        if bytes[i] == b'#'
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
            && !is_rust_attr_or_cpp_directive(bytes, i)
        {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Rust `concat!(...)` macro
        if starts_word_at(bytes, i, "concat") {
            let mut j = i + "concat".len();
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < len && bytes[j] == b'!' {
                j += 1;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < len && matches!(bytes[j], b'(' | b'[' | b'{') {
                    let open = bytes[j];
                    let close = match open {
                        b'(' => b')',
                        b'[' => b']',
                        _ => b'}',
                    };
                    if let Some(end) = find_matching_delim_simple(bytes, j, open, close) {
                        let start_line = line;
                        let inner = &src[j + 1..end];
                        let inner_lits = extract_logical_string_literals(inner);
                        let joined: String = inner_lits.into_iter().map(|l| l.value).collect();
                        let added_lines = src[i..=end].bytes().filter(|&b| b == b'\n').count();
                        line += added_lines;
                        if !joined.is_empty() {
                            raw_tokens.push(RawToken {
                                line_start: start_line,
                                line_end: line,
                                byte_start: i,
                                byte_end: end + 1,
                                value: joined,
                            });
                        }
                        i = end + 1;
                        continue;
                    }
                }
            }
        }

        // Rust raw string: `r"..."`, `r#"..."#`, `br#"..."#`
        if (bytes[i] == b'r' || (bytes[i] == b'b' && i + 1 < len && bytes[i + 1] == b'r'))
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let mut j = if bytes[i] == b'b' { i + 2 } else { i + 1 };
            let mut hashes = 0usize;
            while j < len && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                let start_line = line;
                let content_start = j + 1;
                j += 1;
                let mut found = None;
                while j < len {
                    if bytes[j] == b'\n' {
                        line += 1;
                    }
                    if bytes[j] == b'"' {
                        let mut h = 0;
                        while j + 1 + h < len && h < hashes && bytes[j + 1 + h] == b'#' {
                            h += 1;
                        }
                        if h == hashes {
                            found = Some((j, j + 1 + hashes));
                            break;
                        }
                    }
                    j += 1;
                }
                if let Some((content_end, after_end)) = found {
                    raw_tokens.push(RawToken {
                        line_start: start_line,
                        line_end: line,
                        byte_start: i,
                        byte_end: after_end,
                        value: src[content_start..content_end].to_string(),
                    });
                    i = after_end;
                    continue;
                }
            }
        }

        // Python triple-quoted string `"""..."""` or `'''...'''`
        if i + 2 < len
            && ((bytes[i] == b'"' && bytes[i + 1] == b'"' && bytes[i + 2] == b'"')
                || (bytes[i] == b'\'' && bytes[i + 1] == b'\'' && bytes[i + 2] == b'\''))
        {
            let q = bytes[i];
            let start_line = line;
            let content_start = i + 3;
            let mut j = content_start;
            let mut found = None;
            while j < len {
                if bytes[j] == b'\\' && j + 1 < len {
                    if bytes[j + 1] == b'\n' {
                        line += 1;
                    }
                    j += 2;
                    continue;
                }
                if bytes[j] == b'\n' {
                    line += 1;
                }
                if j + 2 < len && bytes[j] == q && bytes[j + 1] == q && bytes[j + 2] == q {
                    found = Some((j, j + 3));
                    break;
                }
                j += 1;
            }
            if let Some((content_end, after_end)) = found {
                raw_tokens.push(RawToken {
                    line_start: start_line,
                    line_end: line,
                    byte_start: i,
                    byte_end: after_end,
                    value: unescape_string(&src[content_start..content_end]),
                });
                i = after_end;
                continue;
            }
        }

        // Normal double-quoted string `"..."` (supports Rust `\<newline><ws>` continuation)
        if bytes[i] == b'"' {
            let start_line = line;
            let (val, end_idx, nl) = read_quoted_string(src, i, b'"');
            line += nl;
            raw_tokens.push(RawToken {
                line_start: start_line,
                line_end: line,
                byte_start: i,
                byte_end: end_idx,
                value: val,
            });
            i = end_idx;
            continue;
        }

        // Backtick raw/template string `` `...` `` (JS/TS/Go)
        if bytes[i] == b'`' {
            let start_line = line;
            let content_start = i + 1;
            let mut j = content_start;
            while j < len {
                if bytes[j] == b'\n' {
                    line += 1;
                }
                if bytes[j] == b'`' {
                    break;
                }
                j += 1;
            }
            let after_end = if j < len { j + 1 } else { len };
            raw_tokens.push(RawToken {
                line_start: start_line,
                line_end: line,
                byte_start: i,
                byte_end: after_end,
                value: src[content_start..j].to_string(),
            });
            i = after_end;
            continue;
        }

        // Single-quoted string `'...'` (JS/TS/Python — skip Rust lifetimes without closing quote on line)
        if bytes[i] == b'\'' {
            if let Some(close_pos) = find_single_quote_end_on_line(bytes, i) {
                let start_line = line;
                let (val, end_idx, nl) = read_quoted_string(src, i, b'\'');
                let _ = close_pos;
                line += nl;
                raw_tokens.push(RawToken {
                    line_start: start_line,
                    line_end: line,
                    byte_start: i,
                    byte_end: end_idx,
                    value: val,
                });
                i = end_idx;
                continue;
            }
        }

        if bytes[i] == b'\n' {
            line += 1;
        }
        i += 1;
    }

    // Fold adjacent string literals separated ONLY by whitespace (Python/C implicit concat)
    // or whitespace + `+` + whitespace (JS/TS/Go/Python/Java string concatenation).
    let mut out: Vec<LogicalLiteral> = Vec::new();
    let mut idx = 0;
    while idx < raw_tokens.len() {
        let mut combined_val = raw_tokens[idx].value.clone();
        let line_start = raw_tokens[idx].line_start;
        let mut line_end = raw_tokens[idx].line_end;
        let mut prev_byte_end = raw_tokens[idx].byte_end;

        while idx + 1 < raw_tokens.len() {
            let gap = &src[prev_byte_end..raw_tokens[idx + 1].byte_start];
            if is_concat_gap(gap) {
                idx += 1;
                combined_val.push_str(&raw_tokens[idx].value);
                line_end = raw_tokens[idx].line_end;
                prev_byte_end = raw_tokens[idx].byte_end;
            } else {
                break;
            }
        }
        out.push(LogicalLiteral {
            line_start,
            line_end,
            value: combined_val,
        });
        idx += 1;
    }
    out
}

/// Returns true if the gap between two string literals represents string concatenation:
/// pure whitespace/comments/line-continuation `\` (Python/C implicit concat) OR a single `+`.
fn is_concat_gap(gap: &str) -> bool {
    let stripped = strip_comments_simple(gap);
    let trimmed = stripped.trim();
    trimmed.is_empty() || trimmed == "+" || trimmed == "\\"
}

fn is_rust_attr_or_cpp_directive(bytes: &[u8], i: usize) -> bool {
    let rest = &bytes[i + 1..];
    if rest.starts_with(b"[") || rest.starts_with(b"![") {
        return true;
    }
    for kw in [
        b"define" as &[u8],
        b"include",
        b"ifdef",
        b"ifndef",
        b"if",
        b"elif",
        b"else",
        b"endif",
        b"pragma",
    ] {
        if rest.starts_with(kw)
            && rest
                .get(kw.len())
                .map(|b| !b.is_ascii_alphanumeric() && *b != b'_')
                .unwrap_or(true)
        {
            return true;
        }
    }
    false
}

fn strip_comments_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'#'
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
            && !is_rust_attr_or_cpp_directive(bytes, i)
        {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn read_quoted_string(src: &str, start: usize, quote: u8) -> (String, usize, usize) {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = start + 1;
    let mut out = String::new();
    let mut newlines = 0usize;

    while i < len {
        let b = bytes[i];
        if b == b'\\' && i + 1 < len {
            let next = bytes[i + 1];
            if next == b'\n' || (next == b'\r' && i + 2 < len && bytes[i + 2] == b'\n') {
                // Rust / Python / JS backslash line continuation: skip newline and leading indent.
                newlines += 1;
                i += if next == b'\r' { 3 } else { 2 };
                while i < len && matches!(bytes[i], b' ' | b'\t') {
                    i += 1;
                }
                continue;
            }
            match next {
                b'n' => out.push('\n'),
                b't' => out.push('\t'),
                b'r' => out.push('\r'),
                other => out.push(other as char),
            }
            i += 2;
            continue;
        }
        if b == quote {
            return (out, i + 1, newlines);
        }
        if b == b'\n' {
            newlines += 1;
        }
        // Preserve UTF-8 characters cleanly.
        if let Some(ch) = src[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, len, newlines)
}

fn unescape_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.peek() {
                Some('\n') => {
                    chars.next();
                    while matches!(chars.peek(), Some(' ' | '\t')) {
                        chars.next();
                    }
                }
                Some(&n) => {
                    chars.next();
                    match n {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        'r' => out.push('\r'),
                        other => out.push(other),
                    }
                }
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn find_single_quote_end_on_line(bytes: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 1;
    while j < bytes.len() && bytes[j] != b'\n' {
        if bytes[j] == b'\\' {
            j += 2;
            continue;
        }
        if bytes[j] == b'\'' {
            return Some(j);
        }
        j += 1;
    }
    None
}

fn starts_word_at(bytes: &[u8], i: usize, word: &str) -> bool {
    let wb = word.as_bytes();
    if i + wb.len() > bytes.len() {
        return false;
    }
    if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
        return false;
    }
    if &bytes[i..i + wb.len()] != wb {
        return false;
    }
    i + wb.len() == bytes.len()
        || !(bytes[i + wb.len()].is_ascii_alphanumeric() || bytes[i + wb.len()] == b'_')
}

fn find_matching_delim_simple(bytes: &[u8], open_idx: usize, open: u8, close: u8) -> Option<usize> {
    let mut depth = 0i32;
    let mut i = open_idx;
    while i < bytes.len() {
        if i > open_idx {
            if let Some(after) = crate::xray::skip_string_or_char(bytes, i) {
                i = after;
                continue;
            }
        }
        if bytes[i] == open {
            depth += 1;
        } else if bytes[i] == close {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}
