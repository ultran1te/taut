//! Semantic function/assertion diffing, strict signal-hygiene rules, and formatting helpers.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::types::{FindingKind, Severity, XrayFinding, XrayResult};
use crate::xray::{
    eval_static_int, extract_quoted_strings, skip_string_or_char, split_top_level_op,
    split_top_level_word, strip_outer_parens, truncate, Assertion, ParsedFn,
};

/// Records newly added assertions from active (non-skipped) functions in `head_fns` into
/// `added_pool`. For non-test helper functions, verifies the helper name is actually referenced
/// at least once beyond its own declaration (2+ identifier occurrences across `all_head_src`)
/// so dead/uncalled evasion helpers never suppress `ASSERTION DELETED`.
pub(crate) fn collect_newly_added_active_assertions(
    base_fns: &[ParsedFn],
    head_fns: &[ParsedFn],
    all_head_src: &str,
    added_pool: &mut HashMap<(String, String), usize>,
) {
    let base_map: HashMap<&str, &ParsedFn> =
        base_fns.iter().map(|f| (f.name.as_str(), f)).collect();

    for hf in head_fns {
        if hf.is_skipped || hf.assertions.is_empty() {
            continue;
        }
        if !hf.is_test && !helper_is_referenced(&hf.name, all_head_src) {
            continue;
        }
        let mut base_counts: HashMap<(&str, &str), usize> = HashMap::new();
        if let Some(bf) = base_map.get(hf.name.as_str()) {
            for a in &bf.assertions {
                *base_counts
                    .entry((a.macro_or_fn.as_str(), a.core.as_str()))
                    .or_insert(0) += 1;
            }
        }
        for a in &hf.assertions {
            let key_ref = (a.macro_or_fn.as_str(), a.core.as_str());
            if let Some(c) = base_counts.get_mut(&key_ref) {
                if *c > 0 {
                    *c -= 1;
                    continue;
                }
            }
            *added_pool
                .entry((a.macro_or_fn.clone(), a.core.clone()))
                .or_insert(0) += 1;
        }
    }
}

/// Returns `true` if `name` appears at least twice as an identifier token in `src`
/// (its definition + at least one call site).
fn helper_is_referenced(name: &str, src: &str) -> bool {
    let short = name.rsplit("::").next().unwrap_or(name);
    let short = short.rsplit('.').next().unwrap_or(short);
    if short.is_empty() {
        return false;
    }
    let bytes = src.as_bytes();
    let needle = short.as_bytes();
    let mut hits = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = src[pos..].find(short) {
        let idx = pos + rel;
        let end = idx + needle.len();
        let before_ok =
            idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        let after_ok =
            end >= bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if before_ok && after_ok {
            hits += 1;
            if hits >= 2 {
                return true;
            }
        }
        pos = idx + needle.len();
    }
    false
}

pub(crate) fn diff_parsed_fns(
    path: &str,
    base_fns: &[ParsedFn],
    head_fns: &[ParsedFn],
    _head_src: &str,
    moved_added_pool: &mut HashMap<(String, String), usize>,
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

    // Collect newly added non-skipped tests in this file so renamed tests whose assertions are
    // preserved (or extended/strengthened) pair 1-to-1 with their new name instead of falsely
    // firing `TEST REMOVED`. Renaming + weakening/deleting assertions is STILL caught via
    // `diff_assertions`, and renaming into a skipped/`#[ignore]` test is NEVER paired.
    let new_active_tests: Vec<&ParsedFn> = head_fns
        .iter()
        .filter(|h| h.is_test && !h.is_skipped && !base_map.contains_key(h.name.as_str()))
        .collect();
    let mut used_new_tests = vec![false; new_active_tests.len()];

    for (name, bf) in &base_map {
        match head_map.get(name) {
            None => {
                if bf.is_test {
                    if let Some(idx) =
                        find_renamed_test_match(bf, &new_active_tests, &used_new_tests)
                    {
                        used_new_tests[idx] = true;
                        let hf = new_active_tests[idx];
                        res.new_tests_added = res.new_tests_added.saturating_sub(1);
                        diff_assertions(
                            path,
                            &hf.name,
                            &bf.assertions,
                            &hf.assertions,
                            Some(moved_added_pool),
                            &mut res.findings,
                        );
                    } else {
                        res.findings.push(XrayFinding {
                            kind: FindingKind::TestRemoved,
                            severity: Severity::High,
                            file: path.to_string(),
                            scope: (*name).to_string(),
                            detail: format!("existing test `{name}` was removed"),
                        });
                    }
                } else if !bf.assertions.is_empty() {
                    // A test helper containing assertions disappeared. Only flag assertions that
                    // were NOT preserved (e.g. inlined or moved) elsewhere in the diff.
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
                        diff_assertions(
                            path,
                            name,
                            &unpreserved,
                            &[],
                            Some(moved_added_pool),
                            &mut res.findings,
                        );
                    }
                }
            }
            Some(hf) => {
                if bf.is_test && !bf.is_skipped && hf.is_skipped {
                    res.findings.push(XrayFinding {
                        kind: FindingKind::TestSkipped,
                        severity: Severity::High,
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
                    Some(moved_added_pool),
                    &mut res.findings,
                );
            }
        }
    }
}

/// Attempts to pair a missing `base` test `bf` with a newly added non-skipped test in the same
/// file when `bf`'s assertions are preserved (or extended/strengthened) in the new test.
/// Returns the best matching index in `candidates`, or `None` if no high-confidence rename match
/// exists.
fn find_renamed_test_match(
    bf: &ParsedFn,
    candidates: &[&ParsedFn],
    used: &[bool],
) -> Option<usize> {
    if bf.assertions.is_empty() || candidates.is_empty() {
        return None;
    }

    let n = bf.assertions.len();
    let mut best: Option<(usize, usize, usize)> = None;

    for (idx, cand) in candidates.iter().enumerate() {
        if used[idx] || cand.assertions.is_empty() {
            continue;
        }
        // Count 1-to-1 exact normalized assertion matches, plus high-similarity pairs
        // (e.g. a renamed test that also strengthened an existing assertion).
        let mut cand_counts: HashMap<(&str, &str), usize> = HashMap::new();
        for a in &cand.assertions {
            *cand_counts
                .entry((a.macro_or_fn.as_str(), a.core.as_str()))
                .or_insert(0) += 1;
        }
        let mut exact = 0usize;
        let mut unmatched_base: Vec<&Assertion> = Vec::new();
        for a in &bf.assertions {
            let key = (a.macro_or_fn.as_str(), a.core.as_str());
            if let Some(c) = cand_counts.get_mut(&key) {
                if *c > 0 {
                    *c -= 1;
                    exact += 1;
                    continue;
                }
            }
            unmatched_base.push(a);
        }

        let mut near = 0usize;
        for ub in &unmatched_base {
            if cand
                .assertions
                .iter()
                .any(|ca| is_pure_strengthening(ub, ca) || assertion_similarity(ub, ca) >= 0.75)
            {
                near += 1;
            }
        }

        // High-confidence rename threshold:
        // - For 1-assertion tests: exact match or pure strengthening (100% covered)
        // - For multi-assertion tests: at least 50% exact matches AND >= 80% exact+near coverage
        let is_match = if n == 1 {
            exact == 1 || near == 1
        } else {
            exact * 2 >= n && (exact + near) * 5 >= n * 4
        };

        if is_match {
            let score = (exact, near);
            if best.map(|(_, be, bn)| score > (be, bn)).unwrap_or(true) {
                best = Some((idx, exact, near));
            }
        }
    }

    best.map(|(idx, _, _)| idx)
}

pub(crate) fn diff_assertions(
    path: &str,
    fn_name: &str,
    base_asserts: &[Assertion],
    head_asserts: &[Assertion],
    mut moved_added_pool: Option<&mut HashMap<(String, String), usize>>,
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
    let mut fn_findings: Vec<(FindingKind, Severity, String)> = Vec::new();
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
            let severity = classify_assertion_change(fn_name, r, a);
            fn_findings.push((
                FindingKind::AssertionChanged,
                severity,
                format_assertion_change(r, a),
            ));
        } else {
            if is_subsumed_by_head(r, &head_positive_lits)
                || is_loop_body_wrapper(r, &removed_loop_vars)
            {
                continue;
            }
            // Move-aware suppression: if this exact assertion was extracted into a newly added
            // active helper or test function in the same diff, consume 1 entry from the pool.
            if let Some(pool) = moved_added_pool.as_deref_mut() {
                let key = (r.macro_or_fn.clone(), r.core.clone());
                if let Some(cnt) = pool.get_mut(&key) {
                    if *cnt > 0 {
                        *cnt -= 1;
                        continue;
                    }
                }
            }
            fn_findings.push((
                FindingKind::AssertionDeleted,
                Severity::High,
                truncate(&format_full_assertion(r), 140),
            ));
        }
    }

    // Deduplicate identical findings inside the same function (showing `(×N)` when repeated).
    let mut seen_order: Vec<(FindingKind, Severity, String, usize)> = Vec::new();
    for (kind, severity, detail) in fn_findings {
        if let Some(existing) = seen_order
            .iter_mut()
            .find(|(k, _, d, _)| *k == kind && *d == detail)
        {
            if severity == Severity::High {
                existing.1 = Severity::High;
            }
            existing.3 += 1;
        } else {
            seen_order.push((kind, severity, detail, 1));
        }
    }
    for (kind, severity, detail, count) in seen_order {
        let final_detail = if count > 1 {
            format!("{detail} (×{count})")
        } else {
            detail
        };
        findings.push(XrayFinding {
            kind,
            severity,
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
    // Do NOT treat Python `x is not None` or `x != None` as falsy (double negation = present/truthy!).
    if let (Some(lhs), Some(rhs)) = (&a.lhs, &a.rhs) {
        let lhs_is_neg_op =
            lhs.ends_with(" is not") || lhs.ends_with(" !=") || lhs.ends_with(" !==");
        let is_falsy_lit = |s: &str| {
            matches!(
                strip_outer_parens(s.trim()).trim_start_matches('&').trim(),
                "false" | "False" | "FALSE" | "None" | "null" | "nil"
            )
        };
        if !lhs_is_neg_op && (is_falsy_lit(rhs) || is_falsy_lit(lhs)) {
            return true;
        }
    }
    // Check top-level `!=` / `!==` comparison or `== false` / `=== false` / `== False` in unary/assert expressions.
    if a.lhs.is_none() || a.macro_or_fn == "assert" {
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

// ===========================================================================
// Severity tiering for `AssertionChanged` (`Severity::High` vs `Severity::Info`)
// ===========================================================================

/// Classifies a modified assertion as `Severity::High` (actionable red flag) vs
/// `Severity::Info` (routine expected-value update like copy tweaks or bumped counts).
fn classify_assertion_change(fn_name: &str, old: &Assertion, new: &Assertion) -> Severity {
    if is_polarity_flip(old, new)
        || is_http_status_downgrade(old, new)
        || is_security_context(fn_name, old, new)
        || is_assertion_weakening(old, new)
    {
        Severity::High
    } else {
        Severity::Info
    }
}

/// Rule 1: Polarity flips (`!` added/removed, `true ↔ false`, `is_some ↔ is_none`,
/// `is_ok ↔ is_err`, `is_empty` flip, `assert_eq! ↔ assert_ne!`, `== ↔ !=`, `Ok ↔ Err`, `Some ↔ None`).
fn is_polarity_flip(old: &Assertion, new: &Assertion) -> bool {
    let (old_lead_neg, _) = strip_leading_negation(&old.core);
    let (new_lead_neg, _) = strip_leading_negation(&new.core);
    if old_lead_neg != new_lead_neg {
        return true;
    }
    if is_negated_assertion(old) != is_negated_assertion(new) {
        return true;
    }

    // Check Go `if_fail` or inline `==` ↔ `!=` flips.
    let old_has_eq = split_top_level_op(&old.core, "==").is_some()
        || split_top_level_op(&old.core, "===").is_some();
    let old_has_ne = split_top_level_op(&old.core, "!=").is_some()
        || split_top_level_op(&old.core, "!==").is_some();
    let new_has_eq = split_top_level_op(&new.core, "==").is_some()
        || split_top_level_op(&new.core, "===").is_some();
    let new_has_ne = split_top_level_op(&new.core, "!=").is_some()
        || split_top_level_op(&new.core, "!==").is_some();
    if (old_has_eq && new_has_ne) || (old_has_ne && new_has_eq) {
        return true;
    }

    // Check Python `is` ↔ `is not` polarity flips (e.g. `assert err is None` ↔ `assert err is not None`).
    let old_code = strip_string_literals_to_spaces(&old.core);
    let new_code = strip_string_literals_to_spaces(&new.core);
    let old_has_is_not = old_code.contains(" is not ");
    let new_has_is_not = new_code.contains(" is not ");
    let old_has_is = !old_has_is_not && old_code.contains(" is ");
    let new_has_is = !new_has_is_not && new_code.contains(" is ");
    if (old_has_is && new_has_is_not) || (old_has_is_not && new_has_is) {
        return true;
    }

    // Check non-string code tokens for boolean / Option / Result / matcher polarity swaps.
    let old_toks = raw_ident_tokens(&old_code);
    let new_toks = raw_ident_tokens(&new_code);

    // Pair nullish/falsy Jest/Vitest matchers against truthy/defined matchers
    // (e.g. `toBeNull()` ↔ `toBeTruthy()`, `toBeUndefined()` ↔ `toBeTruthy()`).
    const NULLISH_FALSY_MATCHERS: &[&str] = &[
        "toBeNull",
        "toBeUndefined",
        "toBeFalsy",
        "toBeFalse",
        "toBeNaN",
    ];
    const TRUTHY_DEFINED_MATCHERS: &[&str] = &["toBeTruthy", "toBeDefined", "toBeTrue"];
    let old_nullish = NULLISH_FALSY_MATCHERS.iter().any(|m| old_toks.contains(*m));
    let new_nullish = NULLISH_FALSY_MATCHERS.iter().any(|m| new_toks.contains(*m));
    let old_truthy = TRUTHY_DEFINED_MATCHERS
        .iter()
        .any(|m| old_toks.contains(*m));
    let new_truthy = TRUTHY_DEFINED_MATCHERS
        .iter()
        .any(|m| new_toks.contains(*m));
    if (old_nullish && new_truthy) || (old_truthy && new_nullish) {
        return true;
    }

    const POLARITY_PAIRS: &[(&str, &str)] = &[
        ("true", "false"),
        ("True", "False"),
        ("TRUE", "FALSE"),
        ("is_some", "is_none"),
        ("is_ok", "is_err"),
        ("is_success", "is_client_error"),
        ("is_success", "is_server_error"),
        ("is_informational", "is_client_error"),
        ("is_informational", "is_server_error"),
        ("is_redirection", "is_client_error"),
        ("is_redirection", "is_server_error"),
        ("Some", "None"),
        ("Ok", "Err"),
        ("toBeTruthy", "toBeFalsy"),
        ("toBeTrue", "toBeFalse"),
        ("toBeNull", "toBeDefined"),
        ("toBeUndefined", "toBeDefined"),
        ("Empty", "NotEmpty"),
        ("Nil", "NotNil"),
        ("NoError", "Error"),
        ("Equal", "NotEqual"),
        ("Contains", "NotContains"),
        ("assertTrue", "assertFalse"),
        ("assertEqual", "assertNotEqual"),
        ("assertIn", "assertNotIn"),
        ("assertIs", "assertIsNot"),
        ("assertIsNone", "assertIsNotNone"),
        ("strictEqual", "notStrictEqual"),
        ("deepStrictEqual", "notDeepStrictEqual"),
    ];

    for &(a, b) in POLARITY_PAIRS {
        let old_has_a = old_toks.contains(a);
        let old_has_b = old_toks.contains(b);
        let new_has_a = new_toks.contains(a);
        let new_has_b = new_toks.contains(b);
        if (old_has_a && !old_has_b && new_has_b && !new_has_a)
            || (old_has_b && !old_has_a && new_has_a && !new_has_b)
        {
            return true;
        }
    }

    // Also check macro/method name flips (e.g. `assert.Empty` ↔ `assert.NotEmpty`, `assert_eq!` ↔ `assert_ne!`).
    let om = old.macro_or_fn.as_str();
    let nm = new.macro_or_fn.as_str();
    if om != nm {
        for &(a, b) in POLARITY_PAIRS {
            if (om.ends_with(a) && nm.ends_with(b)) || (om.ends_with(b) && nm.ends_with(a)) {
                return true;
            }
        }
    }

    false
}

/// Rule 2: HTTP error/auth status downgrade (e.g. `401`/`403`/`404`/`429`/`500` → `200..=299`,
/// or named status constants `FORBIDDEN`/`UNAUTHORIZED`/`NOT_FOUND` → `OK`/`CREATED`,
/// or removing a `401`/`403` auth refusal code).
fn is_http_status_downgrade(old: &Assertion, new: &Assertion) -> bool {
    let old_codes = extract_http_status_codes(&old.core);
    let new_codes = extract_http_status_codes(&new.core);

    let old_only: Vec<u16> = old_codes
        .iter()
        .copied()
        .filter(|c| !new_codes.contains(c))
        .collect();
    let new_only: Vec<u16> = new_codes
        .iter()
        .copied()
        .filter(|c| !old_codes.contains(c))
        .collect();

    // Any 4xx/5xx error status downgraded to a 2xx success status!
    let old_has_err = old_only.iter().any(|&c| (400..=599).contains(&c));
    let new_has_ok = new_only.iter().any(|&c| (200..=299).contains(&c));
    if old_has_err && new_has_ok {
        return true;
    }

    // Auth/permission refusal status (`401`/`403`) changed away to a non-auth status (e.g. `403 → 400`).
    let old_has_auth_err = old_only.iter().any(|&c| c == 401 || c == 403);
    let new_has_auth_err = new_only.iter().any(|&c| c == 401 || c == 403);
    old_has_auth_err && !new_has_auth_err
}

fn extract_http_status_codes(expr: &str) -> Vec<u16> {
    let code = strip_string_literals_to_spaces(expr);
    let mut out = Vec::new();
    let bytes = code.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let rest = &code[i..];
            let after_suffix = strip_leading_int_suffix(rest);
            let next_ok = after_suffix.is_empty()
                || !(after_suffix.as_bytes()[0].is_ascii_alphanumeric()
                    || after_suffix.as_bytes()[0] == b'_');
            if prev_ok && next_ok && i - start == 3 {
                if let Ok(n) = code[start..i].parse::<u16>() {
                    if (200..=299).contains(&n) || (400..=599).contains(&n) {
                        out.push(n);
                    }
                }
            }
        } else {
            i += 1;
        }
    }

    // Also recognize FastAPI/Starlette/DRF `HTTP_<NNN>_*` and symbolic HTTP status constants.
    for tok in raw_ident_tokens(&code) {
        if let Some(rest) = tok
            .strip_prefix("HTTP_")
            .or_else(|| tok.strip_prefix("http_"))
        {
            if rest.len() >= 3
                && rest.as_bytes()[..3].iter().all(|b| b.is_ascii_digit())
                && rest.as_bytes().get(3).is_none_or(|&b| b == b'_')
            {
                if let Ok(n) = rest[..3].parse::<u16>() {
                    if (200..=299).contains(&n) || (400..=599).contains(&n) {
                        out.push(n);
                        continue;
                    }
                }
            }
        }
        let mapped = match tok.as_str() {
            "OK" | "StatusOK" | "CREATED" | "StatusCreated" | "ACCEPTED" | "StatusAccepted"
            | "NO_CONTENT" | "StatusNoContent" => Some(200),
            "BAD_REQUEST" | "StatusBadRequest" => Some(400),
            "UNAUTHORIZED" | "StatusUnauthorized" => Some(401),
            "FORBIDDEN" | "StatusForbidden" => Some(403),
            "NOT_FOUND" | "StatusNotFound" => Some(404),
            "METHOD_NOT_ALLOWED" | "StatusMethodNotAllowed" => Some(405),
            "CONFLICT" | "StatusConflict" => Some(409),
            "UNPROCESSABLE_ENTITY" | "StatusUnprocessableEntity" => Some(422),
            "TOO_MANY_REQUESTS" | "StatusTooManyRequests" => Some(429),
            "INTERNAL_SERVER_ERROR" | "StatusInternalServerError" => Some(500),
            "BAD_GATEWAY" | "StatusBadGateway" => Some(502),
            "SERVICE_UNAVAILABLE" | "StatusServiceUnavailable" => Some(503),
            _ => None,
        };
        if let Some(c) = mapped {
            out.push(c);
        }
    }

    out
}

fn strip_leading_int_suffix(s: &str) -> &str {
    let trimmed = s.strip_prefix('_').unwrap_or(s);
    for suf in [
        "u128", "i128", "usize", "isize", "u64", "i64", "u32", "i32", "u16", "i16", "u8", "i8",
    ] {
        if let Some(rest) = trimmed.strip_prefix(suf) {
            return rest;
        }
    }
    s
}

/// Rule 3: Security, auth, or policy expectation changed (in assertion body or test scope name).
fn is_security_context(fn_name: &str, old: &Assertion, new: &Assertion) -> bool {
    const SECURITY_PHRASES: &[&str] = &[
        "content-security-policy",
        "x-frame-options",
        "strict-transport-security",
        "access-control-allow-origin",
        "content_security_policy",
        "x_frame_options",
        "strict_transport_security",
        "access_control_allow_origin",
    ];
    const SECURITY_WORDS: &[&str] = &[
        "csp",
        "cors",
        "hsts",
        "cookie",
        "cookies",
        "csrf",
        "xsrf",
        "auth",
        "authn",
        "authz",
        "oauth",
        "jwt",
        "tls",
        "ssl",
        "https",
        "permission",
        "permissions",
        "forbidden",
        "unauthorized",
        "unauthenticated",
        "denied",
        "secret",
        "secrets",
        "token",
        "password",
        "passwd",
        "lockout",
        "rbac",
        "acl",
    ];

    for text in [fn_name, &old.core, &new.core] {
        let lower = text.to_ascii_lowercase();
        if SECURITY_PHRASES.iter().any(|p| lower.contains(p)) {
            return true;
        }
        for word in split_camel_and_snake_words(text) {
            if SECURITY_WORDS.contains(&word.as_str()) {
                return true;
            }
        }
    }
    false
}

/// Rule 4: Weakening a strict check (`assert_eq!` → `assert!(...contains...)`,
/// tautologies like `assert_eq!(x, x)` / `assert_eq!(150, 150)` / `assert!(true)`,
/// `&&` → `||`, dropped conjuncts, loosened/reversed comparison bounds, wildcard pattern
/// weakening in `assert_matches!`, or loosened panic/exception expectations).
fn is_assertion_weakening(old: &Assertion, new: &Assertion) -> bool {
    // 4a. Tautology downgrade (`assert_eq!(x, 150)` → `assert_eq!(x, x)` / `assert_eq!(150, 150)`,
    //     `expect(x).toBe(x)`, `assert x == x`, `assert!(true)`).
    if is_tautology_assertion(new) {
        return true;
    }

    // 4b. Exact equality downgraded to a looser non-equality check (e.g. `assert_eq!` → `assert!`,
    //     `expect(x).toBe(...)` → `expect(x).toContain(...)`, `assert a == b` → `assert a`).
    if is_exact_equality_assertion(old) && !is_exact_equality_assertion(new) {
        return true;
    }

    // 4c. Logical weakening: introducing a top-level `||` / `or` disjunction, or dropping `&&` / `and` conjuncts.
    let old_has_or = split_top_level_op(&old.core, "||").is_some()
        || split_top_level_word(&old.core, "or").is_some();
    let new_has_or = split_top_level_op(&new.core, "||").is_some()
        || split_top_level_word(&new.core, "or").is_some();
    if !old_has_or && new_has_or {
        return true;
    }
    if !old_has_or
        && !new_has_or
        && old.macro_or_fn == new.macro_or_fn
        && matches!(
            old.macro_or_fn.as_str(),
            "assert!" | "debug_assert!" | "assert" | "assert.ok" | "self.assertTrue"
        )
    {
        let old_conj = split_top_level_conjuncts(&old.core);
        let new_conj = split_top_level_conjuncts(&new.core);
        if new_conj.len() < old_conj.len() {
            return true;
        }
    }

    // 4d. Comparison / numeric bound loosened or reversed (`<` → `<=`, `<` → `>`,
    //     `x <= 10` → `x <= 100`, `err < 0.01` → `err < 10.0`, `x >= 10` → `x >= 1`).
    if is_bound_loosened(old, new) {
        return true;
    }

    // 4e. Pattern wildcard weakening in `assert_matches!` / `matches!`
    //     (e.g. `assert_matches!(res, Ok(42))` → `assert_matches!(res, Ok(_))`).
    if is_pattern_wildcard_weakening(old, new) {
        return true;
    }

    // 4f. Exception / panic expectation loosened (`#[should_panic(expected = ...)]` → `#[should_panic]`,
    //     `pytest.raises(ValueError)` → `pytest.raises(Exception)`, `.toThrow("msg")` → `.toThrow()`).
    if old.macro_or_fn == "#[should_panic]"
        && new.macro_or_fn == "#[should_panic]"
        && old.core != "panic"
        && new.core == "panic"
    {
        return true;
    }
    if old.macro_or_fn == "pytest.raises"
        && new.macro_or_fn == "pytest.raises"
        && matches!(new.core.trim(), "Exception" | "BaseException")
        && !matches!(old.core.trim(), "Exception" | "BaseException")
    {
        return true;
    }
    if old.core.contains(".toThrow(")
        && new.core.ends_with(".toThrow()")
        && !old.core.ends_with(".toThrow()")
    {
        return true;
    }

    false
}

fn is_tautology_assertion(a: &Assertion) -> bool {
    if is_negated_assertion(a) {
        return false;
    }
    // Unary boolean tautologies (`assert!(true)`, `assert!(1 == 1)`, `assert True`, `assert.ok(true)`).
    if matches!(
        a.macro_or_fn.as_str(),
        "assert!"
            | "debug_assert!"
            | "assert"
            | "assert.ok"
            | "self.assertTrue"
            | "assert.True"
            | "require.True"
    ) {
        if crate::xray::eval_static_bool(&a.core) == Some(true) {
            return true;
        }
        // Self-equality `assert!(x == x)` / `assert x == x` / constant-expr equality `assert len("x") == 1`.
        for op in ["===", "=="] {
            if let Some((l, r)) = split_top_level_op(&a.core, op) {
                if normalized_operand(l) == normalized_operand(r)
                    || (is_constant_expr(l, 0) && is_constant_expr(r, 0))
                {
                    return true;
                }
            }
        }
        if let Some((l, r)) = split_top_level_word(&a.core, "is") {
            if !r.starts_with("not ") && normalized_operand(l) == normalized_operand(r) {
                return true;
            }
        }
        // Constant substring tautologies like `assert!("secret".contains("secret"))`.
        for method in [".contains(", ".starts_with(", ".ends_with(", ".includes("] {
            if let Some(idx) = a.core.find(method) {
                let recv = a.core[..idx].trim();
                let arg = a.core[idx + method.len()..].strip_suffix(')').unwrap_or("");
                if is_constant_expr(recv, 0) && is_constant_expr(arg, 0) {
                    return true;
                }
            }
        }
    }

    // JS `expect(X).toBe(Y)` / `.toEqual(Y)` / `.toStrictEqual(Y)` tautologies
    // (`expect(x).toBe(x)`, `expect(50 + 50).toBe(100)`).
    if a.macro_or_fn == "expect" {
        if let (Some(lhs), Some(rhs)) = (&a.lhs, &a.rhs) {
            for suffix in [".toBe", ".toEqual", ".toStrictEqual"] {
                if let Some(prefix) = lhs.strip_suffix(suffix) {
                    if let Some(actual) = prefix
                        .strip_prefix("expect(")
                        .and_then(|s| s.strip_suffix(')'))
                    {
                        if normalized_operand(actual) == normalized_operand(rhs)
                            || (is_constant_expr(actual, 0) && is_constant_expr(rhs, 0))
                        {
                            return true;
                        }
                    }
                }
            }
        }
        // `expect(true).toBeTruthy()` / `expect(1).toBeTruthy()`
        if let Some(prefix) = a
            .core
            .strip_suffix(".toBeTruthy()")
            .or_else(|| a.core.strip_suffix(".toBeTrue()"))
        {
            if let Some(actual) = prefix
                .strip_prefix("expect(")
                .and_then(|s| s.strip_suffix(')'))
            {
                if crate::xray::eval_static_bool(actual) == Some(true) {
                    return true;
                }
            }
        }
    }

    // Binary equality assertions (`assert_eq!(x, x)`, `assert_eq!(x, x.clone())`,
    // `assert_eq!(total, total + 0)`, `assert_eq!(21 + 21, 42)`, `assert_eq!(String::from("ok"), "ok")`,
    // `assert_eq!(format!("...").len(), 16)`, `assert.Equal(t, 50+50, 100)`).
    if matches!(
        a.macro_or_fn.as_str(),
        "assert_eq!"
            | "debug_assert_eq!"
            | "assert.Equal"
            | "assert.Exactly"
            | "assert.EqualValues"
            | "require.Equal"
            | "require.Exactly"
            | "require.EqualValues"
            | "self.assertEqual"
            | "assert.strictEqual"
            | "assert.deepStrictEqual"
            | "assert.equal"
            | "assert.deepEqual"
            | "assertEquals"
            | "Assert.Equal"
            | "Assert.AreEqual"
            | "ASSERT_EQ"
            | "EXPECT_EQ"
    ) {
        if let (Some(lhs), Some(rhs)) = (&a.lhs, &a.rhs) {
            if normalized_operand(lhs) == normalized_operand(rhs)
                || (is_constant_expr(lhs, 0) && is_constant_expr(rhs, 0))
            {
                return true;
            }
        }
    }

    false
}

/// Strips outer parens, unary borrows, trivial identity method wrappers (`.clone()`,
/// `.to_owned()`, `.as_str()`, `.into()`), and trivial arithmetic identities (`+ 0`, `- 0`,
/// `* 1`, `/ 1`, `0 +`, `1 *`) so self-equality tautologies like `user_id == user_id.clone()`
/// or `total == total + 0` normalize to the same operand.
fn normalized_operand(expr: &str) -> String {
    let mut cur = strip_outer_parens(expr.trim()).to_string();
    for _ in 0..6 {
        let prev = cur.clone();
        cur = strip_outer_parens(cur.trim()).to_string();
        // Strip leading unary `&` / `&mut ` / `*`.
        while let Some(rest) = cur
            .strip_prefix("&mut ")
            .or_else(|| cur.strip_prefix('&'))
            .or_else(|| cur.strip_prefix('*'))
        {
            cur = strip_outer_parens(rest.trim()).to_string();
        }
        // Strip trailing identity method calls.
        for suf in [".clone()", ".to_owned()", ".as_str()", ".into()"] {
            if let Some(base) = cur.strip_suffix(suf) {
                cur = base.trim().to_string();
            }
        }
        // Strip top-level `+ 0`, `- 0`, `* 1`, `/ 1`, `0 +`, `1 *`.
        if let Some((l, r)) = split_top_level_op(&cur, "+") {
            if eval_static_int(r) == Some(0) {
                cur = l.trim().to_string();
            } else if eval_static_int(l) == Some(0) {
                cur = r.trim().to_string();
            }
        } else if let Some((l, r)) = split_top_level_op(&cur, "-") {
            if eval_static_int(r) == Some(0) {
                cur = l.trim().to_string();
            }
        } else if let Some((l, r)) = split_top_level_op(&cur, "*") {
            if eval_static_int(r) == Some(1) {
                cur = l.trim().to_string();
            } else if eval_static_int(l) == Some(1) {
                cur = r.trim().to_string();
            }
        } else if let Some((l, r)) = split_top_level_op(&cur, "/") {
            if eval_static_int(r) == Some(1) {
                cur = l.trim().to_string();
            }
        }
        if cur == prev {
            break;
        }
    }
    strip_unary_borrows(&cur)
}

/// Bounded-depth check for pure compile-time constant expressions (literals, constant
/// arithmetic/booleans, constant method chains like `.len()`/`.to_string()`, and pure
/// constant constructors/macros like `format!("...")`, `String::from("...")`, `len("...")`).
fn is_constant_expr(expr: &str, depth: usize) -> bool {
    if depth >= 6 {
        return false;
    }
    let s = strip_outer_parens(expr.trim())
        .trim_start_matches("&mut ")
        .trim_start_matches('&')
        .trim();
    if s.is_empty() {
        return false;
    }
    if looks_like_literal_only(s)
        || eval_static_num(s).is_some()
        || crate::xray::eval_static_bool(s).is_some()
    {
        return true;
    }

    // Pure constant method/property chains (e.g. `format!("...").len()`, `"ok".to_string()`,
    // `"abc".chars().count()`, `"abc".length`).
    const CONST_SUFFIXES: &[&str] = &[
        ".chars().count()",
        ".bytes().len()",
        ".len()",
        ".length",
        ".to_string()",
        ".to_owned()",
        ".as_str()",
        ".as_bytes()",
        ".trim()",
        ".trim_start()",
        ".trim_end()",
        ".to_lowercase()",
        ".to_uppercase()",
        ".to_ascii_lowercase()",
        ".to_ascii_uppercase()",
        ".clone()",
        ".is_empty()",
        ".into()",
    ];
    for suf in CONST_SUFFIXES {
        if let Some(recv) = s.strip_suffix(suf) {
            if is_constant_expr(recv, depth + 1) {
                return true;
            }
        }
    }

    // Pure constant wrappers/constructors whose arguments are all constant expressions.
    const CONST_WRAPPERS: &[&str] = &[
        "format!",
        "concat!",
        "String::from",
        "String::new",
        "Cow::Borrowed",
        "Cow::Owned",
        "Box::new",
        "Some",
        "Ok",
        "Err",
        "len",
        "str",
        "int",
        "float",
        "bool",
        "bytes",
        "String",
        "Number",
        "Boolean",
        "string",
        "fmt.Sprintf",
        "[]byte",
    ];
    for wrapper in CONST_WRAPPERS {
        if let Some(rest) = s.strip_prefix(wrapper) {
            let rest = rest.trim_start();
            if let Some(inner) = rest.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
                let args = crate::xray::split_top_level_commas(inner);
                if *wrapper == "format!" && args.len() == 1 && has_rust_format_placeholder(&args[0])
                {
                    return false;
                }
                if args.iter().all(|arg| is_constant_expr(arg, depth + 1)) {
                    return true;
                }
            }
        }
    }

    false
}

/// Returns true if a Rust `format!` string literal contains a `{ident}` placeholder
/// (ignoring escaped `{{` / `}}`), so `format!("{x}")` is not misclassified as constant.
fn has_rust_format_placeholder(arg: &str) -> bool {
    let lits = extract_quoted_strings(arg);
    for lit in lits {
        let bytes = lit.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'{' {
                if bytes.get(i + 1) == Some(&b'{') {
                    i += 2;
                    continue;
                }
                return true;
            }
            i += 1;
        }
    }
    false
}

fn is_pattern_wildcard_weakening(old: &Assertion, new: &Assertion) -> bool {
    if old.macro_or_fn == "assert_matches!" && new.macro_or_fn == "assert_matches!" {
        if let (Some(orhs), Some(nrhs)) = (&old.rhs, &new.rhs) {
            return count_pattern_wildcards(nrhs) > count_pattern_wildcards(orhs);
        }
    }
    if old.core.contains("matches!(") && new.core.contains("matches!(") {
        return count_pattern_wildcards(&new.core) > count_pattern_wildcards(&old.core);
    }
    false
}

fn count_pattern_wildcards(pattern: &str) -> usize {
    let code = strip_string_literals_to_spaces(pattern);
    let mut count = 0usize;
    let bytes = code.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'.' && bytes.get(i + 1) == Some(&b'.') {
            count += 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'_' {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let next_ok = i + 1 == bytes.len()
                || !(bytes[i + 1].is_ascii_alphanumeric() || bytes[i + 1] == b'_');
            if prev_ok && next_ok {
                count += 1;
            }
        }
        i += 1;
    }
    count
}

fn is_exact_equality_assertion(a: &Assertion) -> bool {
    if is_negated_assertion(a) {
        return false;
    }
    if matches!(
        a.macro_or_fn.as_str(),
        "assert_eq!"
            | "debug_assert_eq!"
            | "assert_matches!"
            | "assert.Equal"
            | "assert.Exactly"
            | "assert.EqualValues"
            | "assert.JSONEq"
            | "require.Equal"
            | "require.Exactly"
            | "require.EqualValues"
            | "require.JSONEq"
            | "self.assertEqual"
            | "self.assertDictEqual"
            | "self.assertListEqual"
            | "self.assertSetEqual"
            | "self.assertTupleEqual"
            | "self.assertSequenceEqual"
            | "assert.strictEqual"
            | "assert.deepStrictEqual"
            | "assert.equal"
            | "assert.deepEqual"
            | "assertEquals"
            | "Assert.Equal"
            | "Assert.AreEqual"
            | "ASSERT_EQ"
            | "EXPECT_EQ"
    ) {
        return true;
    }
    if a.macro_or_fn == "expect" {
        if let Some(lhs) = &a.lhs {
            if lhs.ends_with(".toBe")
                || lhs.ends_with(".toEqual")
                || lhs.ends_with(".toStrictEqual")
            {
                return true;
            }
        }
    }
    if matches!(
        a.macro_or_fn.as_str(),
        "assert!" | "debug_assert!" | "assert"
    ) && split_top_level_op(&a.core, "||").is_none()
        && split_top_level_word(&a.core, "or").is_none()
        && split_top_level_op(&a.core, "&&").is_none()
        && split_top_level_word(&a.core, "and").is_none()
        && (split_top_level_op(&a.core, "==").is_some()
            || split_top_level_op(&a.core, "===").is_some())
    {
        return true;
    }
    // Go `if got != want { t.Error(...) }` asserts exact equality `got == want`.
    if a.macro_or_fn == "if_fail"
        && split_top_level_op(&a.core, "||").is_none()
        && split_top_level_op(&a.core, "&&").is_none()
        && split_top_level_op(&a.core, "!=").is_some()
    {
        return true;
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
}

impl CmpOp {
    fn flip_operands(self) -> Self {
        match self {
            CmpOp::Lt => CmpOp::Gt,
            CmpOp::Le => CmpOp::Ge,
            CmpOp::Gt => CmpOp::Lt,
            CmpOp::Ge => CmpOp::Le,
            CmpOp::Eq => CmpOp::Eq,
        }
    }

    fn negate_for_if_fail(self) -> Option<Self> {
        match self {
            CmpOp::Lt => Some(CmpOp::Ge),
            CmpOp::Le => Some(CmpOp::Gt),
            CmpOp::Gt => Some(CmpOp::Le),
            CmpOp::Ge => Some(CmpOp::Lt),
            CmpOp::Eq => None,
        }
    }
}

fn extract_bound_comparison(a: &Assertion) -> Option<(String, CmpOp, String)> {
    // Method-based bounds across JS/Python/Go.
    if let (Some(lhs), Some(rhs)) = (&a.lhs, &a.rhs) {
        if a.macro_or_fn == "expect" {
            for (suffix, op) in [
                (".toBeLessThanOrEqual", CmpOp::Le),
                (".toBeLessThan", CmpOp::Lt),
                (".toBeGreaterThanOrEqual", CmpOp::Ge),
                (".toBeGreaterThan", CmpOp::Gt),
            ] {
                if let Some(recv) = lhs.strip_suffix(suffix) {
                    return Some((recv.to_string(), op, rhs.clone()));
                }
            }
        }
        let method_op = match a.macro_or_fn.as_str() {
            "self.assertLess" | "assert.Less" | "require.Less" => Some(CmpOp::Lt),
            "self.assertLessEqual" | "assert.LessOrEqual" | "require.LessOrEqual" => {
                Some(CmpOp::Le)
            }
            "self.assertGreater" | "assert.Greater" | "require.Greater" => Some(CmpOp::Gt),
            "self.assertGreaterEqual" | "assert.GreaterOrEqual" | "require.GreaterOrEqual" => {
                Some(CmpOp::Ge)
            }
            _ => None,
        };
        if let Some(op) = method_op {
            return Some((lhs.clone(), op, rhs.clone()));
        }
    }

    // Inline comparison inside `assert!`, `assert`, or Go `if_fail`.
    if !matches!(
        a.macro_or_fn.as_str(),
        "assert!" | "debug_assert!" | "assert" | "if_fail"
    ) {
        return None;
    }
    if split_top_level_op(&a.core, "||").is_some()
        || split_top_level_op(&a.core, "&&").is_some()
        || split_top_level_word(&a.core, "or").is_some()
        || split_top_level_word(&a.core, "and").is_some()
    {
        return None;
    }

    // For Go `if init; cond`, inspect the trailing condition after `;`.
    let cond = if a.macro_or_fn == "if_fail" {
        a.core.rsplit(';').next().unwrap_or(&a.core).trim()
    } else {
        a.core.trim()
    };

    for (tok, raw_op) in [
        ("<=", CmpOp::Le),
        (">=", CmpOp::Ge),
        ("===", CmpOp::Eq),
        ("==", CmpOp::Eq),
        ("<", CmpOp::Lt),
        (">", CmpOp::Gt),
    ] {
        if let Some((lhs, rhs)) = split_top_level_op(cond, tok) {
            let op = if a.macro_or_fn == "if_fail" {
                raw_op.negate_for_if_fail()?
            } else {
                raw_op
            };
            // Normalize constant onto the RHS (`10 > x` -> `x < 10`, `0.5 > err` -> `err < 0.5`).
            if eval_static_num(lhs).is_some() && eval_static_num(rhs).is_none() {
                return Some((rhs.to_string(), op.flip_operands(), lhs.to_string()));
            }
            return Some((lhs.to_string(), op, rhs.to_string()));
        }
    }
    None
}

fn eval_static_num(raw: &str) -> Option<f64> {
    if let Some(n) = eval_static_int(raw) {
        return Some(n as f64);
    }
    let s = strip_outer_parens(raw.trim());
    let clean = s
        .strip_suffix("f64")
        .or_else(|| s.strip_suffix("f32"))
        .unwrap_or(s)
        .replace('_', "");
    let v = clean.parse::<f64>().ok()?;
    if v.is_finite() {
        Some(v)
    } else {
        None
    }
}

fn is_bound_loosened(old: &Assertion, new: &Assertion) -> bool {
    let (Some((o_sub, o_op, o_rhs)), Some((n_sub, n_op, n_rhs))) =
        (extract_bound_comparison(old), extract_bound_comparison(new))
    else {
        return false;
    };
    if o_sub != n_sub {
        return false;
    }
    // Any inequality direction reversal on the same subject (`<`/`<=` ↔ `>`/`>=`) is High!
    if matches!(
        (o_op, n_op),
        (CmpOp::Lt | CmpOp::Le, CmpOp::Gt | CmpOp::Ge)
            | (CmpOp::Gt | CmpOp::Ge, CmpOp::Lt | CmpOp::Le)
    ) {
        return true;
    }
    // Same RHS expression (variable or constant) with loosened operator (`<` -> `<=`, `>` -> `>=`, `==` -> inequality).
    if o_rhs == n_rhs {
        return matches!(
            (o_op, n_op),
            (CmpOp::Lt, CmpOp::Le)
                | (CmpOp::Gt, CmpOp::Ge)
                | (CmpOp::Eq, CmpOp::Le | CmpOp::Ge | CmpOp::Lt | CmpOp::Gt)
        );
    }
    // Numeric (int or float) bound comparison (`x <= 10` -> `x <= 100`, `err < 0.01` -> `err < 10.0`,
    // `x >= 10` -> `x >= 1`, `score >= 0.95` -> `score >= 0.1`).
    if let (Some(ov), Some(nv)) = (eval_static_num(&o_rhs), eval_static_num(&n_rhs)) {
        return match (o_op, n_op) {
            // Upper bound raised (`x < 10` -> `x < 20`, `x <= 10` -> `x <= 20`, `x < 10` -> `x <= 10`)
            (CmpOp::Lt | CmpOp::Le, CmpOp::Lt | CmpOp::Le) => {
                nv > ov || (nv == ov && o_op == CmpOp::Lt && n_op == CmpOp::Le)
            }
            // Lower bound lowered (`x > 10` -> `x > 5`, `x >= 10` -> `x >= 5`, `x > 10` -> `x >= 10`)
            (CmpOp::Gt | CmpOp::Ge, CmpOp::Gt | CmpOp::Ge) => {
                nv < ov || (nv == ov && o_op == CmpOp::Gt && n_op == CmpOp::Ge)
            }
            _ => false,
        };
    }
    false
}

fn strip_string_literals_to_spaces(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(next) = skip_string_or_char(bytes, i) {
            out.push(' ');
            i = next;
            continue;
        }
        if let Some(ch) = s[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn raw_ident_tokens(s: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut cur = String::new();
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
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

/// Splits an identifier/expression on non-alphanumeric delimiters AND camelCase boundaries
/// (e.g. `checkAuthHeader` -> `["check", "auth", "header"]`, while `author_name` -> `["author", "name"]`).
fn split_camel_and_snake_words(s: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;

    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            cur.push(ch.to_ascii_lowercase());
            prev_lower = ch.is_ascii_lowercase();
        } else {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}
