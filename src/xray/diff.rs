//! Semantic function/assertion diffing, strict signal-hygiene rules, and formatting helpers.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::types::{FindingKind, XrayFinding, XrayResult};
use crate::xray::{
    extract_quoted_strings, split_top_level_op, split_top_level_word, strip_outer_parens, truncate,
    Assertion, ParsedFn,
};

pub(crate) fn diff_parsed_fns(
    path: &str,
    base_fns: &[ParsedFn],
    head_fns: &[ParsedFn],
    res: &mut XrayResult,
) {
    let base_map: BTreeMap<&str, &ParsedFn> =
        base_fns.iter().map(|f| (f.name.as_str(), f)).collect();
    let head_map: HashMap<&str, &ParsedFn> =
        head_fns.iter().map(|f| (f.name.as_str(), f)).collect();

    for h in head_fns {
        if h.is_test && !base_map.contains_key(h.name.as_str()) {
            res.new_tests_added += 1;
        }
    }

    // Collect all assertion keys present in non-skipped `head_fns` of this file so that
    // legitimately inlining a test helper into active callers doesn't look like deleted assertions,
    // while moving an assertion into a `#[ignore]` / skipped test is still caught.
    let head_all_assert_keys: HashSet<(&str, &str)> = head_fns
        .iter()
        .filter(|f| !f.is_skipped)
        .flat_map(|f| f.assertions.iter())
        .map(|a| (a.macro_or_fn.as_str(), a.core.as_str()))
        .collect();

    for (name, bf) in &base_map {
        match head_map.get(name) {
            None => {
                if bf.is_test {
                    res.findings.push(XrayFinding {
                        kind: FindingKind::TestRemoved,
                        file: path.to_string(),
                        scope: (*name).to_string(),
                        detail: format!("existing test `{name}` was removed"),
                    });
                } else if !bf.assertions.is_empty() {
                    // A test helper containing assertions disappeared. Only flag assertions that
                    // were NOT preserved (e.g. inlined) elsewhere in the same file.
                    let unpreserved: Vec<Assertion> = bf
                        .assertions
                        .iter()
                        .filter(|a| {
                            !head_all_assert_keys
                                .contains(&(a.macro_or_fn.as_str(), a.core.as_str()))
                        })
                        .cloned()
                        .collect();
                    if !unpreserved.is_empty() {
                        diff_assertions(path, name, &unpreserved, &[], &mut res.findings);
                    }
                }
            }
            Some(hf) => {
                if bf.is_test && !bf.is_skipped && hf.is_skipped {
                    res.findings.push(XrayFinding {
                        kind: FindingKind::TestSkipped,
                        file: path.to_string(),
                        scope: (*name).to_string(),
                        detail: format!("existing test `{name}` was marked skipped/ignored"),
                    });
                }
                diff_assertions(
                    path,
                    name,
                    &bf.assertions,
                    &hf.assertions,
                    &mut res.findings,
                );
            }
        }
    }
}

pub(crate) fn diff_assertions(
    path: &str,
    fn_name: &str,
    base_asserts: &[Assertion],
    head_asserts: &[Assertion],
    findings: &mut Vec<XrayFinding>,
) {
    // Multiset cancellation: unchanged assertions cancel out 1-to-1 regardless of reordering.
    let mut head_counts: HashMap<(&str, &str), usize> = HashMap::new();
    for a in head_asserts {
        *head_counts
            .entry((a.macro_or_fn.as_str(), a.core.as_str()))
            .or_insert(0) += 1;
    }

    let mut removed: Vec<&Assertion> = Vec::new();
    for a in base_asserts {
        let key = (a.macro_or_fn.as_str(), a.core.as_str());
        if let Some(c) = head_counts.get_mut(&key) {
            if *c > 0 {
                *c -= 1;
                continue;
            }
        }
        removed.push(a);
    }
    if removed.is_empty() {
        return;
    }

    // Collect unmatched added assertions to pair with removed ones.
    let mut base_counts: HashMap<(&str, &str), usize> = HashMap::new();
    for a in base_asserts {
        *base_counts
            .entry((a.macro_or_fn.as_str(), a.core.as_str()))
            .or_insert(0) += 1;
    }
    let mut added: Vec<&Assertion> = Vec::new();
    for a in head_asserts {
        let key = (a.macro_or_fn.as_str(), a.core.as_str());
        if let Some(c) = base_counts.get_mut(&key) {
            if *c > 0 {
                *c -= 1;
                continue;
            }
        }
        added.push(a);
    }

    // Collect positive expected string literals in `head_asserts` so we can detect when
    // a removed positive `.contains("X")` / `for-in` expectation was consolidated into a stricter
    // `assert_eq!` or positive `assert!` in the exact same test function.
    // Strictly excludes negated assertions, `assert_ne!`, `||` disjunctions, and literal tautologies.
    let head_positive_lits = collect_head_positive_literals(head_asserts);

    // Track loop variables from removed `for <var> in` expectations so we don't also
    // spam the generic loop-body `assert!(x.contains(<var>))` line.
    let removed_loop_vars: HashSet<&str> = removed
        .iter()
        .filter_map(|r| {
            r.macro_or_fn
                .strip_prefix("for ")
                .and_then(|s| s.strip_suffix(" in"))
                .map(|s| s.trim())
        })
        .collect();

    // Greedily pair each removed assertion with the closest added assertion.
    let mut used_added = vec![false; added.len()];
    let mut fn_findings: Vec<(FindingKind, String)> = Vec::new();
    for r in &removed {
        let mut best: Option<(usize, f32)> = None;
        for (idx, a) in added.iter().enumerate() {
            if used_added[idx] {
                continue;
            }
            // Don't cross-pair table-driven entries with regular assertions.
            if is_table_assertion(r) != is_table_assertion(a) {
                continue;
            }
            let score = assertion_similarity(r, a);
            if score >= 0.35 && best.map(|(_, bs)| score > bs).unwrap_or(true) {
                best = Some((idx, score));
            }
        }

        if let Some((idx, _)) = best {
            used_added[idx] = true;
            let a = added[idx];
            if is_pure_strengthening(r, a)
                || is_borrow_only_change(r, a)
                || is_receiver_refactor(r, a)
                || is_exact_eq_consolidation(r, a)
            {
                continue;
            }
            fn_findings.push((FindingKind::AssertionChanged, format_assertion_change(r, a)));
        } else {
            if is_subsumed_by_head(r, &head_positive_lits)
                || is_loop_body_wrapper(r, &removed_loop_vars)
            {
                continue;
            }
            fn_findings.push((
                FindingKind::AssertionDeleted,
                truncate(&format_full_assertion(r), 140),
            ));
        }
    }

    // Deduplicate identical findings inside the same function (showing `(×N)` when repeated).
    let mut seen_order: Vec<(FindingKind, String, usize)> = Vec::new();
    for (kind, detail) in fn_findings {
        if let Some(existing) = seen_order
            .iter_mut()
            .find(|(k, d, _)| *k == kind && *d == detail)
        {
            existing.2 += 1;
        } else {
            seen_order.push((kind, detail, 1));
        }
    }
    for (kind, detail, count) in seen_order {
        let final_detail = if count > 1 {
            format!("{detail} (×{count})")
        } else {
            detail
        };
        findings.push(XrayFinding {
            kind,
            file: path.to_string(),
            scope: fn_name.to_string(),
            detail: final_detail,
        });
    }
}

fn is_table_assertion(a: &Assertion) -> bool {
    a.macro_or_fn.starts_with("for ")
        || a.macro_or_fn == "test.each"
        || a.macro_or_fn == "#[test_case]"
        || a.macro_or_fn == "#[case]"
        || a.macro_or_fn == "parametrize"
}

fn is_negated_assertion(a: &Assertion) -> bool {
    let trimmed = a.core.trim();
    if trimmed.starts_with('!') || trimmed.starts_with("not ") {
        return true;
    }
    let m = a.macro_or_fn.to_ascii_lowercase();
    if m.contains("assert_ne")
        || m.contains("not_equal")
        || m.contains("notequal")
        || m.contains("not_in")
        || m.contains("notin")
        || m.contains("notcontains")
        || m.contains("assertfalse")
        || m.contains("assert_false")
        || m.ends_with(".false")
        || m.contains("refute")
        || m.contains("doesnot")
        || m.ends_with(".not")
    {
        return true;
    }
    if a.core.contains(".not.")
        || a.core.contains(".not_to")
        || a.core.contains(" not in ")
        || trimmed.ends_with(".is_none()")
        || trimmed.ends_with(".is_err()")
        || trimmed.ends_with(".is_empty()")
    {
        return true;
    }
    // Check binary assertions expecting a falsy/negative sentinel (`assert_eq!(cond, false)`,
    // `expect(x).toBe(false)`, `self.assertEqual(x, False)`, `assert_eq!(x, None)`).
    if let (Some(lhs), Some(rhs)) = (&a.lhs, &a.rhs) {
        let is_falsy_lit = |s: &str| {
            matches!(
                strip_outer_parens(s.trim()).trim_start_matches('&').trim(),
                "false" | "False" | "FALSE" | "None" | "null" | "nil"
            )
        };
        if is_falsy_lit(rhs) || is_falsy_lit(lhs) {
            return true;
        }
    }
    // Check top-level `!=` / `!==` comparison or `== false` / `=== false` / `== False` in unary asserts.
    if a.lhs.is_none() {
        if split_top_level_op(trimmed, "!=").is_some()
            || split_top_level_op(trimmed, "!==").is_some()
        {
            return true;
        }
        for eq_op in ["===", "=="] {
            if let Some((l, r)) = split_top_level_op(trimmed, eq_op) {
                let ls = strip_outer_parens(l.trim());
                let rs = strip_outer_parens(r.trim());
                if matches!(ls, "false" | "False" | "FALSE" | "None" | "null" | "nil")
                    || matches!(rs, "false" | "False" | "FALSE" | "None" | "null" | "nil")
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Extracts string literals ONLY from a pure string literal expression (or `Some("...")` /
/// `Ok("...")` wrapping one), never from arbitrary calls like `format!("...").len()` or
/// `html.contains("...")`.
fn extract_pure_expected_string_lit(expr: &str) -> Option<String> {
    let mut s = strip_outer_parens(expr.trim())
        .trim_start_matches('&')
        .trim();
    for wrapper in ["Some(", "Ok("] {
        if let Some(rest) = s.strip_prefix(wrapper) {
            if let Some(inner) = rest.strip_suffix(')') {
                s = strip_outer_parens(inner.trim())
                    .trim_start_matches('&')
                    .trim();
            }
        }
    }
    if is_pure_single_quoted_literal(s) || is_pure_raw_string_literal(s) {
        let mut lits = extract_quoted_strings(s);
        if lits.len() == 1 {
            return lits.pop();
        }
    }
    None
}

fn is_pure_raw_string_literal(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes[0] == b'r' || (bytes[0] == b'b' && bytes.get(1) == Some(&b'r')) {
        return crate::xray::skip_string_or_char(bytes, 0) == Some(bytes.len());
    }
    false
}

fn looks_like_literal_only(expr: &str) -> bool {
    let s = strip_outer_parens(expr.trim());
    if s.is_empty() {
        return true;
    }
    if matches!(
        s,
        "true" | "false" | "True" | "False" | "null" | "None" | "nil" | "undefined"
    ) {
        return true;
    }
    if s.starts_with('"') || s.starts_with('\'') || s.starts_with('`') || s.starts_with("r#") {
        return true;
    }
    s.bytes()
        .all(|b| b.is_ascii_digit() || b == b'_' || b == b'-' || b == b'.')
}

fn collect_head_positive_literals(head_asserts: &[Assertion]) -> Vec<String> {
    let mut lits = Vec::new();
    for a in head_asserts {
        // Only non-table positive assertions (e.g. `assert_eq!(x, "full")`) can subsume
        // removed positive substring checks; never let one table row subsume another!
        if is_table_assertion(a) || is_negated_assertion(a) {
            continue;
        }
        // Reject disjunctions like `assert!(true || x.contains("foo"))` from subsuming anything!
        if split_top_level_op(&a.core, "||").is_some()
            || split_top_level_word(&a.core, "or").is_some()
        {
            continue;
        }
        // For binary assertions (`assert_eq!(lhs, rhs)`), ONLY extract a string literal from
        // a purely-literal expected side (e.g. `assert_eq!(csp, "...")` or `Some("...")`),
        // and NEVER from LHS/non-literal expressions like `format!("...").len()` or `html.contains("...")`.
        if let (Some(lhs), Some(rhs)) = (&a.lhs, &a.rhs) {
            let lhs_lit = looks_like_literal_only(lhs);
            let rhs_lit = looks_like_literal_only(rhs);
            if lhs_lit && rhs_lit {
                continue;
            }
            if !lhs_lit {
                if let Some(s) = extract_pure_expected_string_lit(rhs) {
                    if s.len() >= 3 {
                        lits.push(s);
                    }
                }
            }
            if !rhs_lit {
                if let Some(s) = extract_pure_expected_string_lit(lhs) {
                    if s.len() >= 3 {
                        lits.push(s);
                    }
                }
            }
        } else {
            // Unary assertion: only accept positive substring/prefix checks on a genuine non-literal
            // receiver chain (rejecting `format!("...").len() == 16`, `"X".contains("X")`, etc.).
            for method in [
                ".contains(",
                ".starts_with(",
                ".ends_with(",
                ".includes(",
                ".startsWith(",
                ".endsWith(",
            ] {
                if let Some(idx) = a.core.find(method) {
                    let recv = a.core[..idx].trim();
                    if is_safe_receiver_chain(recv) {
                        for s in extract_quoted_strings(&a.core[idx..]) {
                            if s.len() >= 3 {
                                lits.push(s);
                            }
                        }
                    }
                    break;
                }
            }
        }
    }
    lits
}

fn assertion_similarity(a: &Assertion, b: &Assertion) -> f32 {
    // Strong match if both are binary assertions with the exact same left-hand side.
    if let (Some(al), Some(bl)) = (&a.lhs, &b.lhs) {
        if al == bl && a.macro_or_fn == b.macro_or_fn {
            return 0.95;
        }
    }
    let ta = word_tokens(&a.core);
    let tb = word_tokens(&b.core);
    if ta.is_empty() || tb.is_empty() {
        return 0.0;
    }
    let inter = ta.intersection(&tb).count() as f32;
    let union = ta.union(&tb).count() as f32;
    let mut score = inter / union;
    if a.macro_or_fn == b.macro_or_fn {
        score += 0.15;
    }
    score.min(1.0)
}

fn word_tokens(s: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut cur = String::new();
    for ch in s.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            cur.push(ch);
        } else if !cur.is_empty() {
            out.insert(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.insert(cur);
    }
    out
}

fn tail_chars(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        s.to_string()
    } else {
        let kept: String = chars[chars.len() - max_chars..].iter().collect();
        format!("…{kept}")
    }
}

fn format_full_assertion(a: &Assertion) -> String {
    if a.core.starts_with(&format!("{}(", a.macro_or_fn)) {
        a.core.clone()
    } else {
        format!("{}({})", a.macro_or_fn, a.core)
    }
}

pub(crate) fn format_assertion_change(old: &Assertion, new: &Assertion) -> String {
    if let (Some(ol), Some(or), Some(nl), Some(nr)) = (&old.lhs, &old.rhs, &new.lhs, &new.rhs) {
        if ol == nl && old.macro_or_fn == new.macro_or_fn {
            if or.chars().count() > 55 || nr.chars().count() > 55 {
                if let Some((prefix, old_mid, new_mid)) = minimal_inline_diff(or, nr) {
                    if !old_mid.is_empty() || !new_mid.is_empty() {
                        let ctx = tail_chars(&prefix, 24);
                        return format!(
                            "{}: {ctx}[{} → {}]",
                            truncate(ol, 40),
                            truncate(&old_mid, 55),
                            truncate(&new_mid, 55)
                        );
                    }
                }
            }
            return format!(
                "{}: {}  →  {}",
                truncate(ol, 45),
                truncate(or, 55),
                truncate(nr, 55)
            );
        }
    }
    let old_full = format_full_assertion(old);
    let new_full = format_full_assertion(new);
    if let Some((prefix, old_mid, new_mid)) = minimal_inline_diff(&old_full, &new_full) {
        if !old_mid.is_empty()
            && !new_mid.is_empty()
            && old_mid.chars().count() + new_mid.chars().count() < 120
        {
            let ctx = tail_chars(&prefix, 35);
            return format!(
                "{ctx}[{} → {}]",
                truncate(&old_mid, 55),
                truncate(&new_mid, 55)
            );
        }
    }
    format!(
        "{}  →  {}",
        truncate(&old_full, 70),
        truncate(&new_full, 70)
    )
}

/// Returns true ONLY when `new` is strictly stronger than `old` via pure top-level conjunction
/// (`assert!(A)` -> `assert!(A && B)` or `assert!(B && A)`, or Python `assert a` -> `assert a and b`).
///
/// Rejects ANY top-level disjunction (`||` / `or`), so `assert!(A)` -> `assert!(A && B || true)`
/// and `assert!(A && B)` -> `assert!(A || B)` are NEVER suppressed!
fn is_pure_strengthening(old: &Assertion, new: &Assertion) -> bool {
    if old.macro_or_fn != new.macro_or_fn {
        return false;
    }
    let is_bool_assert = matches!(
        old.macro_or_fn.as_str(),
        "assert!" | "debug_assert!" | "assert" | "assert.ok" | "self.assertTrue"
    );
    if !is_bool_assert {
        return false;
    }
    // Reject if either expression contains a top-level OR (`||` or Python `or`).
    if split_top_level_op(&old.core, "||").is_some()
        || split_top_level_op(&new.core, "||").is_some()
        || split_top_level_word(&old.core, "or").is_some()
        || split_top_level_word(&new.core, "or").is_some()
    {
        return false;
    }
    let old_parts = split_top_level_conjuncts(&old.core);
    let new_parts = split_top_level_conjuncts(&new.core);
    if new_parts.len() <= old_parts.len() || old_parts.is_empty() {
        return false;
    }
    // Every conjunct in `old` must still appear verbatim in `new`.
    old_parts
        .iter()
        .all(|op| new_parts.iter().any(|np| np == op))
}

fn split_top_level_conjuncts(expr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = strip_outer_parens(expr);
    loop {
        if let Some((lhs, rhs)) =
            split_top_level_op(cur, "&&").or_else(|| split_top_level_word(cur, "and"))
        {
            out.push(strip_outer_parens(lhs).to_string());
            cur = strip_outer_parens(rhs);
        } else {
            out.push(cur.to_string());
            break;
        }
    }
    out
}

/// Suppresses borrow-only Rust edits like `assert_eq!(x, &y)` ↔ `assert_eq!(x, y)` while
/// strictly preserving `&` inside string literals and logical `&&`.
fn is_borrow_only_change(old: &Assertion, new: &Assertion) -> bool {
    if old.macro_or_fn != new.macro_or_fn {
        return false;
    }
    strip_unary_borrows(&old.core) == strip_unary_borrows(&new.core)
}

fn strip_unary_borrows(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut in_str: Option<char> = None;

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
            i += 1;
            continue;
        }
        if c == '"' || c == '`' {
            in_str = Some(c);
            out.push(c);
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        // Keep `&&` intact! Only strip a standalone unary `&` (optionally followed by `mut `).
        if c == '&' {
            if i + 1 < chars.len() && chars[i + 1] == '&' {
                out.push('&');
                out.push('&');
                i += 2;
                continue;
            }
            // Check if `&` is in unary position (start, or after `(`, `[`, `,`, `=`, `!`, `{`, `:`, `;`, `&`).
            let prev = out.chars().last();
            let is_unary_pos = matches!(
                prev,
                None | Some('(' | '[' | ',' | '=' | '!' | '{' | ':' | ';' | '&')
            );
            if is_unary_pos {
                i += 1;
                // Skip optional `mut ` right after `&`
                while i < chars.len() && chars[i].is_whitespace() {
                    i += 1;
                }
                if i + 3 < chars.len()
                    && chars[i] == 'm'
                    && chars[i + 1] == 'u'
                    && chars[i + 2] == 't'
                    && chars[i + 3].is_whitespace()
                {
                    i += 4;
                }
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Suppresses pure receiver variable refactors like `assert!(html.contains("X"))` →
/// `assert!(page.text().contains("X"))` where polarity (`!`), method, and expected
/// string literal(s) are 100% identical AND both receivers are genuine non-literal variable chains.
///
/// Strictly rejects:
/// - Polarity flips (`html.contains("X")` -> `!html.contains("X")`)
/// - Tautologies (`html.contains("X")` -> `"X".contains("X")`)
/// - Disjunction injections (`html.contains("X")` -> `true || html.contains("X")`)
fn is_receiver_refactor(old: &Assertion, new: &Assertion) -> bool {
    if old.macro_or_fn != new.macro_or_fn {
        return false;
    }
    if !matches!(
        old.macro_or_fn.as_str(),
        "assert!" | "debug_assert!" | "assert"
    ) {
        return false;
    }
    let old_trim = old.core.trim();
    let new_trim = new.core.trim();

    let (old_neg, old_body) = strip_leading_negation(old_trim);
    let (new_neg, new_body) = strip_leading_negation(new_trim);
    if old_neg != new_neg {
        return false;
    }

    for method in [
        ".contains(",
        ".starts_with(",
        ".ends_with(",
        ".includes(",
        ".startsWith(",
        ".endsWith(",
    ] {
        if let (Some(oi), Some(ni)) = (old_body.find(method), new_body.find(method)) {
            if old_body[oi..] == new_body[ni..] {
                let old_recv = old_body[..oi].trim();
                let new_recv = new_body[..ni].trim();
                if is_safe_receiver_chain(old_recv) && is_safe_receiver_chain(new_recv) {
                    return true;
                }
            }
        }
    }
    false
}

fn strip_leading_negation(s: &str) -> (bool, &str) {
    let trimmed = s.trim_start();
    if let Some(rest) = trimmed.strip_prefix('!') {
        if !rest.starts_with('=') {
            return (true, rest.trim_start());
        }
    }
    if let Some(rest) = trimmed.strip_prefix("not ") {
        return (true, rest.trim_start());
    }
    (false, trimmed)
}

/// Validates that a receiver expression before `.contains(...)` is a simple variable/field/call
/// chain (e.g. `html`, `page.text()`, `res.body[0]`) and NEVER a literal (`"X"`) or boolean
/// operator (`true || html`).
fn is_safe_receiver_chain(recv: &str) -> bool {
    let s = strip_outer_parens(recv.trim());
    if s.is_empty() || looks_like_literal_only(s) {
        return false;
    }
    // Reject any top-level logical/comparison/branch operator.
    for op in ["||", "&&", "==", "!=", "<=", ">=", "<", ">"] {
        if split_top_level_op(s, op).is_some() {
            return false;
        }
    }
    for word in ["or", "and", "if", "match"] {
        if split_top_level_word(s, word).is_some() || s.starts_with(&format!("{word} ")) {
            return false;
        }
    }
    // Must start with an identifier, `&`, `*`, or `await ` (not a literal quote or digit).
    let first = s.trim_start_matches(['&', '*']).trim_start().chars().next();
    matches!(first, Some(c) if c.is_ascii_alphabetic() || c == '_')
}

/// Returns true ONLY when a positive substring check `assert!(x.contains("A") && x.contains("B"))`
/// is replaced by a strictly stronger exact-equality check `assert_eq!(x, "...A...B...")` on the
/// exact same non-literal variable `x` against a pure string literal containing every substring.
fn is_exact_eq_consolidation(old: &Assertion, new: &Assertion) -> bool {
    if is_negated_assertion(old) || is_negated_assertion(new) {
        return false;
    }
    if !matches!(
        old.macro_or_fn.as_str(),
        "assert!" | "debug_assert!" | "assert"
    ) {
        return false;
    }
    if !matches!(
        new.macro_or_fn.as_str(),
        "assert_eq!" | "debug_assert_eq!" | "assert.Equal" | "require.Equal" | "self.assertEqual"
    ) {
        return false;
    }
    if split_top_level_op(&old.core, "||").is_some()
        || split_top_level_word(&old.core, "or").is_some()
    {
        return false;
    }
    let (Some(nlhs), Some(nrhs)) = (&new.lhs, &new.rhs) else {
        return false;
    };
    // Identify `(actual_var, expected_full_str)` from `new`.
    let (actual_var, full_str) = if !looks_like_literal_only(nlhs) {
        let Some(s) = extract_pure_expected_string_lit(nrhs) else {
            return false;
        };
        (
            strip_outer_parens(nlhs.trim())
                .trim_start_matches('&')
                .trim(),
            s,
        )
    } else if !looks_like_literal_only(nrhs) {
        let Some(s) = extract_pure_expected_string_lit(nlhs) else {
            return false;
        };
        (
            strip_outer_parens(nrhs.trim())
                .trim_start_matches('&')
                .trim(),
            s,
        )
    } else {
        return false;
    };
    if !is_safe_receiver_chain(actual_var) {
        return false;
    }

    // Every top-level conjunct of `old` must be `<actual_var>.contains("<lit>")` or
    // `<actual_var>.starts_with("<lit>")` with `<lit>` contained in `full_str`.
    let conjuncts = split_top_level_conjuncts(&old.core);
    if conjuncts.is_empty() {
        return false;
    }
    for conj in &conjuncts {
        let c = strip_outer_parens(conj.trim());
        if c.starts_with('!') || c.starts_with("not ") {
            return false;
        }
        let mut matched_conj = false;
        for method in [".contains(", ".starts_with(", ".ends_with(", ".includes("] {
            if let Some(rest) = c
                .strip_prefix(actual_var)
                .and_then(|s| s.strip_prefix(method))
            {
                if let Some(arg) = rest.strip_suffix(')') {
                    if let Some(lit) = extract_pure_expected_string_lit(arg) {
                        if lit.len() >= 3 && full_str.contains(lit.as_str()) {
                            matched_conj = true;
                            break;
                        }
                    }
                }
            }
        }
        if !matched_conj {
            return false;
        }
    }
    true
}

/// Returns true if a deleted positive substring check (NEVER a negated `!` check)
/// has all of its expected literal string(s) still covered inside a positive non-table
/// assertion in the exact same test function (e.g. replacing `for p in [...] { assert!(x.contains(p)) }`
/// with a stricter `assert_eq!(x, "... full string ...")`).
fn is_subsumed_by_head(removed: &Assertion, head_positive_lits: &[String]) -> bool {
    if head_positive_lits.is_empty() || is_negated_assertion(removed) {
        return false;
    }
    let is_pure_table_str =
        removed.macro_or_fn.starts_with("for ") && is_pure_single_quoted_literal(&removed.core);
    let is_positive_substr = is_pure_table_str
        || (matches!(removed.macro_or_fn.as_str(), "assert!" | "assert")
            && (removed.core.contains(".contains(")
                || removed.core.contains(".starts_with(")
                || removed.core.contains(".includes(")
                || removed.core.contains(" in ")));
    if !is_positive_substr {
        return false;
    }
    let lits = extract_quoted_strings(&removed.core);
    if lits.is_empty() || lits.iter().any(|s| s.len() < 3) {
        return false;
    }
    lits.iter().all(|lit| {
        head_positive_lits
            .iter()
            .any(|hl| hl.contains(lit.as_str()))
    })
}

/// Returns true only when `s` is a single standalone string literal (e.g. `"foo"` or `'foo'`),
/// rejecting structs/tuples like `{"one", 1, 2}` or `("admin", 403)`.
fn is_pure_single_quoted_literal(s: &str) -> bool {
    let t = s.trim();
    if t.len() < 2 {
        return false;
    }
    let bytes = t.as_bytes();
    let q = bytes[0];
    if (q != b'"' && q != b'\'') || bytes[bytes.len() - 1] != q {
        return false;
    }
    // Verify the opening quote doesn't close before the final character.
    let mut i = 1;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == q {
            return false;
        }
        i += 1;
    }
    true
}

/// Avoids double-reporting the generic loop body `assert!(x.contains(part))` when `for part in [...]`
/// was already analyzed in the same function.
fn is_loop_body_wrapper(removed: &Assertion, removed_loop_vars: &HashSet<&str>) -> bool {
    if removed_loop_vars.is_empty() || is_negated_assertion(removed) {
        return false;
    }
    if !matches!(
        removed.macro_or_fn.as_str(),
        "assert!" | "assert" | "expect"
    ) {
        return false;
    }
    for var in removed_loop_vars {
        if removed.core.contains(&format!(".contains({var})"))
            || removed.core.contains(&format!(".contains(&{var})"))
            || removed.core.contains(&format!(".includes({var})"))
            || removed.core.contains(&format!(".toContain({var})"))
            || removed.core.contains(&format!("{var} in "))
        {
            return true;
        }
    }
    false
}

fn minimal_inline_diff(a: &str, b: &str) -> Option<(String, String, String)> {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    let mut p = 0;
    while p < ac.len() && p < bc.len() && ac[p] == bc[p] {
        p += 1;
    }
    let mut s = 0;
    while s < (ac.len() - p) && s < (bc.len() - p) && ac[ac.len() - 1 - s] == bc[bc.len() - 1 - s] {
        s += 1;
    }
    let prefix: String = ac[..p].iter().collect();
    let old_mid: String = ac[p..ac.len() - s].iter().collect();
    let new_mid: String = bc[p..bc.len() - s].iter().collect();
    Some((prefix, old_mid, new_mid))
}
