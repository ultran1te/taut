//! Tree-sitter Rust extractor (`tree-sitter-rust`).

use std::cell::RefCell;
use std::collections::HashMap;

use tree_sitter::{Node, Parser};

use crate::xray::{
    disambiguate_fn_names, eval_static_bool, eval_static_int, eval_static_scalar, node_text,
    normalize_expr, split_top_level_commas, Assertion, ParsedFn, ScalarLit,
};

thread_local! {
    static RUST_PARSER: RefCell<Option<Parser>> = const { RefCell::new(None) };
}

fn parse_rust(src: &str) -> Option<tree_sitter::Tree> {
    RUST_PARSER.with(|cell| {
        let mut opt = cell.borrow_mut();
        if opt.is_none() {
            let mut p = Parser::new();
            p.set_language(&tree_sitter_rust::LANGUAGE.into()).ok()?;
            *opt = Some(p);
        }
        opt.as_mut()?.parse(src, None)
    })
}

pub(crate) fn extract(src: &str, is_dedicated_test_file: bool) -> Vec<ParsedFn> {
    // Fast path: non-test Rust files without the substring "test" cannot hold `#[test]`,
    // `#[cfg(test)]`, `#[tokio::test]`, `#[rstest]`, `#[sqlx::test]`, or `#[test_case]`.
    if !is_dedicated_test_file && !src.contains("test") {
        return Vec::new();
    }

    let Some(tree) = parse_rust(src) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    walk_items(
        tree.root_node(),
        src,
        is_dedicated_test_file,
        false,
        &mut out,
    );
    disambiguate_fn_names(&mut out);
    out
}

fn walk_items(
    container: Node<'_>,
    src: &str,
    is_dedicated_test_file: bool,
    in_cfg_test: bool,
    out: &mut Vec<ParsedFn>,
) {
    let mut cursor = container.walk();
    let mut pending_attrs: Vec<String> = Vec::new();

    for child in container.children(&mut cursor) {
        match child.kind() {
            "attribute_item" => {
                pending_attrs.push(node_text(child, src).to_string());
            }
            "line_comment" | "block_comment" => {
                // Doc comments and line comments do not clear pending attributes.
            }
            "mod_item" => {
                let attrs = std::mem::take(&mut pending_attrs);
                if has_dead_cfg_attr(&attrs) {
                    continue;
                }
                let mod_in_cfg_test = in_cfg_test || attrs.iter().any(|a| is_cfg_test_attr(a));
                if let Some(body) = child.child_by_field_name("body") {
                    walk_items(body, src, is_dedicated_test_file, mod_in_cfg_test, out);
                }
            }
            "impl_item" => {
                let attrs = std::mem::take(&mut pending_attrs);
                if has_dead_cfg_attr(&attrs) {
                    continue;
                }
                if let Some(body) = child.child_by_field_name("body") {
                    walk_items(body, src, is_dedicated_test_file, in_cfg_test, out);
                }
            }
            "function_item" => {
                let attrs = std::mem::take(&mut pending_attrs);
                let is_test = attrs.iter().any(|a| is_rust_test_attr(a));
                let is_dead_cfg = has_dead_cfg_attr(&attrs);
                let is_skipped = is_dead_cfg || attrs.iter().any(|a| is_rust_ignore_attr(a));
                let has_fn_cfg_test = attrs.iter().any(|a| is_cfg_test_attr(a));
                let in_test_area =
                    is_test || is_dedicated_test_file || in_cfg_test || has_fn_cfg_test;

                if in_test_area {
                    if let Some(name_node) = child.child_by_field_name("name") {
                        let name = node_text(name_node, src).to_string();
                        if !name.is_empty() {
                            let mut assertions = Vec::new();
                            if !is_dead_cfg {
                                // Capture parameterized test attributes (`#[test_case(...)]`, `#[case(...)]`)
                                // and `#[should_panic(...)]` expectations.
                                extract_attr_expectations(&attrs, &mut assertions);
                                if let Some(body) = child.child_by_field_name("body") {
                                    let mut arrays = HashMap::new();
                                    walk_block(body, src, &mut arrays, &mut assertions);
                                }
                            }
                            out.push(ParsedFn {
                                name,
                                is_test,
                                is_skipped,
                                assertions,
                            });
                        }
                    }
                }
            }
            _ => {
                if child.is_named() {
                    pending_attrs.clear();
                }
            }
        }
    }
}

fn compact_attr(attr: &str) -> String {
    attr.chars().filter(|c| !c.is_whitespace()).collect()
}

fn is_rust_test_attr(attr: &str) -> bool {
    let norm = compact_attr(attr);
    if norm.starts_with("#[cfg(") {
        return false;
    }
    let Some(inner) = norm.strip_prefix("#[").and_then(|s| s.strip_suffix(']')) else {
        return false;
    };
    let path = inner.split(['(', '=']).next().unwrap_or("");
    path == "test"
        || path.ends_with("::test")
        || path == "rstest"
        || path.ends_with("::rstest")
        || path == "test_case"
        || path.ends_with("::test_case")
        || path == "wasm_bindgen_test"
        || path.ends_with("::wasm_bindgen_test")
}

fn is_rust_ignore_attr(attr: &str) -> bool {
    let norm = compact_attr(attr);
    norm == "#[ignore]" || norm.starts_with("#[ignore=") || norm.starts_with("#[ignore(")
}

fn is_cfg_test_attr(attr: &str) -> bool {
    let norm = compact_attr(attr);
    norm == "#[cfg(test)]"
        || (norm.starts_with("#[cfg(")
            && (norm.contains("(test,") || norm.contains(",test)") || norm.contains(",test,")))
}

/// Detects dead conditional-compilation attributes like `#[cfg(any())]`, `#[cfg(false)]`,
/// `#[cfg(not(test))]`, `#[cfg(all(test, any()))]`, `#[cfg(not(all()))]`.
fn has_dead_cfg_attr(attrs: &[String]) -> bool {
    attrs.iter().any(|a| is_dead_cfg_attr(a))
}

fn is_dead_cfg_attr(attr: &str) -> bool {
    let norm = compact_attr(attr);
    let Some(inner) = norm
        .strip_prefix("#[cfg(")
        .and_then(|s| s.strip_suffix(")]"))
    else {
        return false;
    };
    eval_cfg_predicate(inner) == Some(false)
}

fn eval_cfg_predicate(pred: &str) -> Option<bool> {
    let p = pred.trim();
    match p {
        "any()" | "false" => return Some(false),
        "all()" | "true" | "test" => return Some(true),
        _ => {}
    }
    if let Some(inner) = p.strip_prefix("not(").and_then(|s| s.strip_suffix(')')) {
        return eval_cfg_predicate(inner).map(|b| !b);
    }
    if let Some(inner) = p.strip_prefix("all(").and_then(|s| s.strip_suffix(')')) {
        let args = split_top_level_commas(inner);
        if args.is_empty() {
            return Some(true);
        }
        let mut all_true = true;
        for a in args {
            match eval_cfg_predicate(&a) {
                Some(false) => return Some(false),
                Some(true) => {}
                None => all_true = false,
            }
        }
        return if all_true { Some(true) } else { None };
    }
    if let Some(inner) = p.strip_prefix("any(").and_then(|s| s.strip_suffix(')')) {
        let args = split_top_level_commas(inner);
        if args.is_empty() {
            return Some(false);
        }
        let mut all_false = true;
        for a in args {
            match eval_cfg_predicate(&a) {
                Some(true) => return Some(true),
                Some(false) => {}
                None => all_false = false,
            }
        }
        return if all_false { Some(false) } else { None };
    }
    None
}

fn extract_attr_expectations(attrs: &[String], out: &mut Vec<Assertion>) {
    for attr in attrs {
        let norm = compact_attr(attr);
        let Some(inner) = norm.strip_prefix("#[").and_then(|s| s.strip_suffix(']')) else {
            continue;
        };
        let path = inner.split(['(', '=']).next().unwrap_or("");
        if path == "test_case" || path.ends_with("::test_case") || path == "case" {
            if let Some(open) = attr.find('(') {
                if let Some(close) = attr.rfind(')') {
                    let args = normalize_expr(&attr[open + 1..close]);
                    if !args.is_empty() {
                        out.push(Assertion {
                            macro_or_fn: "#[test_case]".to_string(),
                            core: args.clone(),
                            lhs: Some("#[test_case]".to_string()),
                            rhs: Some(args),
                        });
                    }
                }
            }
        } else if path == "should_panic" {
            let core = if let Some(open) = attr.find('(') {
                if let Some(close) = attr.rfind(')') {
                    normalize_expr(&attr[open + 1..close])
                } else {
                    "panic".to_string()
                }
            } else {
                "panic".to_string()
            };
            out.push(Assertion {
                macro_or_fn: "#[should_panic]".to_string(),
                core,
                lhs: None,
                rhs: None,
            });
        }
    }
}

/// Walks statements in a Rust `block` sequentially, tracking:
/// - `#[cfg(any())]` / `#[cfg(not(test))]` / `#[cfg(all(test, any()))]` dead attributes
/// - Unconditional early `return;` (everything after it in the same block is unreachable!)
/// - Uninvoked closures / async blocks / nested `fn` helpers (only walked if invoked!)
/// - Local array bindings (`let cases = [...]`) for table-driven `for` loops
///
/// Returns `true` if this block unconditionally terminates via `return`.
fn walk_block(
    block: Node<'_>,
    src: &str,
    arrays: &mut HashMap<String, Vec<String>>,
    out: &mut Vec<Assertion>,
) -> bool {
    let mut cursor = block.walk();
    let mut pending_attrs: Vec<String> = Vec::new();
    let mut local_arrays = arrays.clone();
    let block_text = node_text(block, src);
    let block_start = block.start_byte();

    for child in block.children(&mut cursor) {
        if child.kind() == "attribute_item" {
            pending_attrs.push(node_text(child, src).to_string());
            continue;
        }
        if matches!(child.kind(), "line_comment" | "block_comment") || !child.is_named() {
            continue;
        }

        let stmt_attrs = std::mem::take(&mut pending_attrs);
        if has_dead_cfg_attr(&stmt_attrs) || node_has_dead_cfg_child(child, src) {
            continue;
        }

        // Nested `fn helper() { ... }` inside a test body: ONLY walk if `helper(` is called
        // elsewhere in this block (defeats `fn _never() { assert_eq!(...); }`).
        if child.kind() == "function_item" {
            if let Some(name_node) = child.child_by_field_name("name") {
                let name = node_text(name_node, src).trim();
                if !name.is_empty()
                    && !name.starts_with('_')
                    && is_ident_used_outside_child(block_text, block_start, child, name, true)
                {
                    if let Some(body) = child.child_by_field_name("body") {
                        walk_block(body, src, &mut local_arrays, out);
                    }
                }
            }
            continue;
        }

        // `let f = || { ... };` or `let fut = async { ... };`: ONLY walk if `f` is non-wildcard
        // and actually invoked/used later in the same block!
        if child.kind() == "let_declaration" {
            if let Some((var, items)) = extract_local_array_binding(child, src) {
                local_arrays.insert(var, items);
            }
            if let Some(val) = child.child_by_field_name("value") {
                let unwrapped = unwrap_rust_parens(val);
                if matches!(unwrapped.kind(), "closure_expression" | "async_block") {
                    let var_name = child
                        .child_by_field_name("pattern")
                        .map(|p| node_text(p, src).trim())
                        .unwrap_or("_");
                    let is_named = !var_name.is_empty()
                        && !var_name.starts_with('_')
                        && var_name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_');
                    let require_call = unwrapped.kind() == "closure_expression";
                    if is_named
                        && is_ident_used_after_child(
                            block_text,
                            block_start,
                            child,
                            var_name,
                            require_call,
                        )
                    {
                        walk_invoked_body(unwrapped, src, &mut local_arrays, out);
                    }
                    continue;
                }
            }
        }

        let returns = walk_stmt_or_expr(child, src, &mut local_arrays, out);
        if returns {
            return true;
        }
    }
    false
}

fn unwrap_rust_parens(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        if let Some(inner) = node.named_child(0) {
            node = inner;
        } else {
            break;
        }
    }
    node
}

fn walk_invoked_body(
    node: Node<'_>,
    src: &str,
    arrays: &mut HashMap<String, Vec<String>>,
    out: &mut Vec<Assertion>,
) {
    match node.kind() {
        "closure_expression" => {
            if let Some(body) = node.child_by_field_name("body") {
                walk_stmt_or_expr(body, src, arrays, out);
            }
        }
        "async_block" => {
            if let Some(body) = node.named_child(0) {
                walk_stmt_or_expr(body, src, arrays, out);
            }
        }
        _ => {
            walk_stmt_or_expr(node, src, arrays, out);
        }
    }
}

fn is_ident_used_after_child(
    block_text: &str,
    block_start: usize,
    child: Node<'_>,
    ident: &str,
    require_call_paren: bool,
) -> bool {
    let rel_end = child.end_byte().saturating_sub(block_start);
    let after = block_text.get(rel_end..).unwrap_or("");
    contains_ident_use(after, ident, require_call_paren)
}

fn is_ident_used_outside_child(
    block_text: &str,
    block_start: usize,
    child: Node<'_>,
    ident: &str,
    require_call_paren: bool,
) -> bool {
    let rel_start = child.start_byte().saturating_sub(block_start);
    let rel_end = child.end_byte().saturating_sub(block_start);
    let before = block_text.get(..rel_start).unwrap_or("");
    let after = block_text.get(rel_end..).unwrap_or("");
    contains_ident_use(before, ident, require_call_paren)
        || contains_ident_use(after, ident, require_call_paren)
}

fn contains_ident_use(haystack: &str, ident: &str, require_call_paren: bool) -> bool {
    let bytes = haystack.as_bytes();
    let ib = ident.as_bytes();
    if ib.is_empty() || bytes.len() < ib.len() {
        return false;
    }
    let mut i = 0;
    while i + ib.len() <= bytes.len() {
        if &bytes[i..i + ib.len()] == ib {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let after_idx = i + ib.len();
            let next_ok = after_idx == bytes.len()
                || !(bytes[after_idx].is_ascii_alphanumeric() || bytes[after_idx] == b'_');
            if prev_ok && next_ok {
                if !require_call_paren {
                    return true;
                }
                let mut j = after_idx;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'(' || bytes[j] == b':') {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn node_has_dead_cfg_child(node: Node<'_>, src: &str) -> bool {
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        if ch.kind() == "attribute_item" && is_dead_cfg_attr(node_text(ch, src)) {
            return true;
        }
    }
    false
}

fn walk_stmt_or_expr(
    node: Node<'_>,
    src: &str,
    arrays: &mut HashMap<String, Vec<String>>,
    out: &mut Vec<Assertion>,
) -> bool {
    if node_has_dead_cfg_child(node, src) {
        return false;
    }

    match node.kind() {
        "expression_statement" => {
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if ch.kind() == "attribute_item" {
                    continue;
                }
                if walk_stmt_or_expr(ch, src, arrays, out) {
                    return true;
                }
            }
            false
        }
        "return_expression" => {
            // Walk any expression inside `return <expr>` first, then signal unconditional return.
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                walk_stmt_or_expr(ch, src, arrays, out);
            }
            true
        }
        "block" => walk_block(node, src, arrays, out),
        "if_expression" => {
            let cond = node.child_by_field_name("condition");
            let cond_val = cond.and_then(|c| {
                if c.kind() == "let_condition" {
                    None
                } else {
                    eval_static_bool(node_text(c, src))
                }
            });
            match cond_val {
                Some(false) => {
                    // Dead `if false { ... }`: skip consequence completely; walk else branch if present.
                    if let Some(alt) = node.child_by_field_name("alternative") {
                        return walk_else_clause(alt, src, arrays, out);
                    }
                    false
                }
                Some(true) => {
                    // Always-true `if true { ... }`: walk consequence; skip else branch.
                    if let Some(cons) = node.child_by_field_name("consequence") {
                        return walk_block(cons, src, arrays, out);
                    }
                    false
                }
                None => {
                    // Runtime condition: walk condition (could contain assertions), consequence, and else.
                    if let Some(c) = cond {
                        walk_stmt_or_expr(c, src, arrays, out);
                    }
                    let cons_ret = node
                        .child_by_field_name("consequence")
                        .map(|b| walk_block(b, src, arrays, out))
                        .unwrap_or(false);
                    let alt_ret = node
                        .child_by_field_name("alternative")
                        .map(|a| walk_else_clause(a, src, arrays, out))
                        .unwrap_or(false);
                    cons_ret && alt_ret
                }
            }
        }
        "while_expression" => {
            if let Some(cond) = node.child_by_field_name("condition") {
                if cond.kind() != "let_condition"
                    && eval_static_bool(node_text(cond, src)) == Some(false)
                {
                    return false;
                }
                walk_stmt_or_expr(cond, src, arrays, out);
            }
            if let Some(body) = node.child_by_field_name("body") {
                walk_block(body, src, arrays, out);
            }
            false
        }
        "for_expression" => {
            let pat = node
                .child_by_field_name("pattern")
                .map(|n| normalize_expr(node_text(n, src)))
                .unwrap_or_default();
            let val_node = node.child_by_field_name("value");
            let body_node = node.child_by_field_name("body");

            // Skip statically-empty iterables (`[]`, `&[]`, `vec![]`, `0..0`, `5..3`, `None`, `iter::empty()`).
            if let Some(vn) = val_node {
                if is_statically_empty_rust_iterable(vn, src, arrays) {
                    return false;
                }
            }

            let mut body_asserts = Vec::new();
            if let Some(body) = body_node {
                walk_block(body, src, arrays, &mut body_asserts);
            }

            if !body_asserts.is_empty() && !pat.is_empty() {
                if let Some(vn) = val_node {
                    if let Some(items) = extract_rust_iterable_items(vn, src, arrays) {
                        for item in items {
                            if !item.is_empty() {
                                out.push(Assertion {
                                    macro_or_fn: format!("for {pat} in"),
                                    core: item.clone(),
                                    lhs: Some(format!("for {pat}")),
                                    rhs: Some(item),
                                });
                            }
                        }
                    }
                }
            }
            out.extend(body_asserts);
            false
        }
        "match_expression" => walk_rust_match(node, src, arrays, out),
        "closure_expression" | "function_item" | "async_block" => {
            // Uninvoked closures, nested helper functions, and un-awaited async blocks do not execute!
            // Invoked ones are explicitly walked via `call_expression`, `await_expression`, or `walk_block`.
            false
        }
        "await_expression" => {
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                let unwrapped = unwrap_rust_parens(ch);
                if unwrapped.kind() == "async_block" {
                    walk_invoked_body(unwrapped, src, arrays, out);
                } else {
                    walk_stmt_or_expr(ch, src, arrays, out);
                }
            }
            false
        }
        "call_expression" => {
            let func = node.child_by_field_name("function");
            let is_discard_call = func
                .map(|f| {
                    let name = node_text(f, src).trim();
                    let tail = name.rsplit("::").next().unwrap_or(name);
                    matches!(
                        tail,
                        "drop" | "forget" | "size_of_val" | "align_of_val" | "type_name_of_val"
                    )
                })
                .unwrap_or(false);

            if let Some(f) = func {
                let unwrapped = unwrap_rust_parens(f);
                if unwrapped.kind() == "closure_expression" {
                    // IIFE `(|| { assert!(...); })()` executes immediately!
                    walk_invoked_body(unwrapped, src, arrays, out);
                } else {
                    walk_stmt_or_expr(f, src, arrays, out);
                }
            }
            if let Some(args) = node.child_by_field_name("arguments") {
                let mut cursor = args.walk();
                for arg in args.named_children(&mut cursor) {
                    let unwrapped = unwrap_rust_parens(arg);
                    if matches!(unwrapped.kind(), "closure_expression" | "async_block") {
                        if !is_discard_call {
                            walk_invoked_body(unwrapped, src, arrays, out);
                        }
                    } else {
                        walk_stmt_or_expr(arg, src, arrays, out);
                    }
                }
            }
            false
        }
        "macro_invocation" => {
            if let Some(a) = parse_rust_assert_macro(node, src) {
                out.push(a);
            }
            false
        }
        _ => {
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                walk_stmt_or_expr(ch, src, arrays, out);
            }
            false
        }
    }
}

fn walk_else_clause(
    alt: Node<'_>,
    src: &str,
    arrays: &mut HashMap<String, Vec<String>>,
    out: &mut Vec<Assertion>,
) -> bool {
    let mut cursor = alt.walk();
    for ch in alt.named_children(&mut cursor) {
        match ch.kind() {
            "block" => return walk_block(ch, src, arrays, out),
            "if_expression" => return walk_stmt_or_expr(ch, src, arrays, out),
            _ => {
                if walk_stmt_or_expr(ch, src, arrays, out) {
                    return true;
                }
            }
        }
    }
    false
}

fn extract_local_array_binding(node: Node<'_>, src: &str) -> Option<(String, Vec<String>)> {
    if node.kind() != "let_declaration" {
        return None;
    }
    let pat = node.child_by_field_name("pattern")?;
    let name = node_text(pat, src).trim();
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') || name.is_empty() {
        return None;
    }
    let val = node.child_by_field_name("value")?;
    let items = extract_rust_array_literal(val, src)?;
    Some((name.to_string(), items))
}

fn extract_rust_iterable_items(
    node: Node<'_>,
    src: &str,
    arrays: &HashMap<String, Vec<String>>,
) -> Option<Vec<String>> {
    if let Some(items) = extract_rust_array_literal(node, src) {
        return Some(items);
    }
    // Unwrap `&expr`, `expr.iter()`, `expr.into_iter()`, `(&expr)`.
    match node.kind() {
        "reference_expression" | "parenthesized_expression" => {
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if let Some(items) = extract_rust_iterable_items(ch, src, arrays) {
                    return Some(items);
                }
            }
            None
        }
        "call_expression" => {
            let func = node.child_by_field_name("function")?;
            if func.kind() == "field_expression" {
                let field = func
                    .child_by_field_name("field")
                    .map(|f| node_text(f, src))
                    .unwrap_or("");
                if matches!(field, "iter" | "into_iter" | "iter_mut") {
                    if let Some(obj) = func.child_by_field_name("value") {
                        return extract_rust_iterable_items(obj, src, arrays);
                    }
                }
            }
            None
        }
        "identifier" => arrays.get(node_text(node, src).trim()).cloned(),
        _ => None,
    }
}

fn walk_rust_match(
    node: Node<'_>,
    src: &str,
    arrays: &mut HashMap<String, Vec<String>>,
    out: &mut Vec<Assertion>,
) -> bool {
    let val = node.child_by_field_name("value");
    let body = node.child_by_field_name("body");
    let static_val = val.and_then(|v| eval_static_scalar(node_text(v, src)));

    if let Some(v) = val {
        walk_stmt_or_expr(v, src, arrays, out);
    }
    let Some(match_block) = body else {
        return false;
    };

    let mut cursor = match_block.walk();
    let mut all_arms_return = true;
    let mut saw_live_arm = false;

    for arm in match_block.named_children(&mut cursor) {
        if arm.kind() != "match_arm" || node_has_dead_cfg_child(arm, src) {
            continue;
        }
        let pat_node = arm.child_by_field_name("pattern");
        let guard_val = pat_node
            .and_then(|p| p.child_by_field_name("condition"))
            .and_then(|c| {
                if c.kind() == "let_condition" || c.kind() == "let_chain" {
                    None
                } else {
                    eval_static_bool(node_text(c, src))
                }
            });
        // Guard is statically false (`_ if false => ...`) -> skip arm!
        if guard_val == Some(false) {
            continue;
        }

        if let Some(ref scrutinee) = static_val {
            let pat_match = pat_node
                .and_then(|p| p.named_child(0))
                .map(|p| rust_pattern_matches_scalar(p, scrutinee, src))
                .unwrap_or(None);
            match pat_match {
                Some(false) => continue,
                Some(true) => {
                    // This arm definitely matches (unless an unknown guard fails).
                    let arm_ret = arm
                        .child_by_field_name("value")
                        .map(|v| walk_stmt_or_expr(v, src, arrays, out))
                        .unwrap_or(false);
                    saw_live_arm = true;
                    let has_unknown_guard = pat_node
                        .and_then(|p| p.child_by_field_name("condition"))
                        .is_some()
                        && guard_val != Some(true);
                    if !has_unknown_guard {
                        // Subsequent arms are unreachable!
                        return arm_ret;
                    }
                    all_arms_return &= arm_ret;
                    continue;
                }
                None => {}
            }
        }

        saw_live_arm = true;
        let arm_ret = arm
            .child_by_field_name("value")
            .map(|v| walk_stmt_or_expr(v, src, arrays, out))
            .unwrap_or(false);
        all_arms_return &= arm_ret;
    }
    saw_live_arm && all_arms_return
}

fn rust_pattern_matches_scalar(pat: Node<'_>, scrutinee: &ScalarLit, src: &str) -> Option<bool> {
    let text = node_text(pat, src).trim();
    if text == "_" {
        return Some(true);
    }
    // Or-pattern `a | b`
    if pat.kind() == "or_pattern" {
        let mut cursor = pat.walk();
        let mut any_unknown = false;
        for ch in pat.named_children(&mut cursor) {
            match rust_pattern_matches_scalar(ch, scrutinee, src) {
                Some(true) => return Some(true),
                Some(false) => {}
                None => any_unknown = true,
            }
        }
        return if any_unknown { None } else { Some(false) };
    }
    if let Some(lit) = eval_static_scalar(text) {
        return Some(&lit == scrutinee);
    }
    // Plain lowercase identifier binding (e.g. `x` or `_x`) matches any scalar value!
    if pat.kind() == "identifier"
        && text
            .chars()
            .next()
            .map(|c| c.is_ascii_lowercase() || c == '_')
            .unwrap_or(false)
    {
        return Some(true);
    }
    None
}

fn is_statically_empty_rust_iterable(
    node: Node<'_>,
    src: &str,
    arrays: &HashMap<String, Vec<String>>,
) -> bool {
    let target = unwrap_rust_parens(node);
    if target.kind() == "reference_expression" {
        if let Some(inner) = target.named_child(0) {
            return is_statically_empty_rust_iterable(inner, src, arrays);
        }
    }
    if let Some(items) = extract_rust_iterable_items(target, src, arrays) {
        return items.is_empty();
    }
    if target.kind() == "range_expression" {
        let text = node_text(target, src);
        let is_inclusive = text.contains("..=");
        let mut cursor = target.walk();
        let bounds: Vec<Node<'_>> = target.named_children(&mut cursor).collect();
        if bounds.len() == 2 {
            if let (Some(a), Some(b)) = (
                eval_static_int(node_text(bounds[0], src)),
                eval_static_int(node_text(bounds[1], src)),
            ) {
                return if is_inclusive { a > b } else { a >= b };
            }
        }
    }
    if target.kind() == "call_expression" {
        if let Some(func) = target.child_by_field_name("function") {
            let fname = normalize_expr(node_text(func, src));
            if fname == "empty" || fname.ends_with("::empty") {
                return true;
            }
        }
    }
    let trimmed = node_text(target, src).trim();
    trimmed == "None" || trimmed == "Option::None"
}

fn extract_rust_array_literal(node: Node<'_>, src: &str) -> Option<Vec<String>> {
    match node.kind() {
        "array_expression" => {
            let mut items = Vec::new();
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if matches!(ch.kind(), "line_comment" | "block_comment") {
                    continue;
                }
                let norm = normalize_expr(node_text(ch, src));
                if !norm.is_empty() {
                    items.push(norm);
                }
            }
            Some(items)
        }
        "reference_expression" | "parenthesized_expression" => {
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if let Some(items) = extract_rust_array_literal(ch, src) {
                    return Some(items);
                }
            }
            None
        }
        "macro_invocation" => {
            let m = node.child_by_field_name("macro")?;
            let mname = node_text(m, src).rsplit("::").next().unwrap_or("");
            if mname != "vec" {
                return None;
            }
            let tt = find_token_tree(node)?;
            let inner = strip_outer_delims(node_text(tt, src))?;
            let items: Vec<String> = split_top_level_commas(inner)
                .into_iter()
                .map(|s| normalize_expr(&s))
                .filter(|s| !s.is_empty())
                .collect();
            Some(items)
        }
        _ => None,
    }
}

fn parse_rust_assert_macro(node: Node<'_>, src: &str) -> Option<Assertion> {
    let mac = node.child_by_field_name("macro")?;
    let raw_name = node_text(mac, src).trim();
    let ident = raw_name.rsplit("::").next().unwrap_or(raw_name);
    if !is_rust_assert_macro(ident) {
        return None;
    }
    let tt = find_token_tree(node)?;
    let inner = strip_outer_delims(node_text(tt, src))?;
    let args = split_top_level_commas(inner);
    let is_binary = matches!(
        ident,
        "assert_eq" | "assert_ne" | "debug_assert_eq" | "debug_assert_ne" | "assert_matches"
    );
    if is_binary && args.len() >= 2 {
        let lhs = normalize_expr(&args[0]);
        let rhs = normalize_expr(&args[1]);
        Some(Assertion {
            macro_or_fn: format!("{ident}!"),
            core: format!("{lhs}, {rhs}"),
            lhs: Some(lhs),
            rhs: Some(rhs),
        })
    } else if !args.is_empty() {
        let core = normalize_expr(&args[0]);
        Some(Assertion {
            macro_or_fn: format!("{ident}!"),
            core,
            lhs: None,
            rhs: None,
        })
    } else {
        None
    }
}

fn find_token_tree(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    let found = node
        .children(&mut cursor)
        .find(|ch| ch.kind() == "token_tree");
    found
}

fn strip_outer_delims(s: &str) -> Option<&str> {
    let t = s.trim();
    if t.len() < 2 {
        return None;
    }
    let first = t.as_bytes()[0];
    let last = t.as_bytes()[t.len() - 1];
    if matches!((first, last), (b'(', b')') | (b'[', b']') | (b'{', b'}')) {
        Some(&t[1..t.len() - 1])
    } else {
        None
    }
}

fn is_rust_assert_macro(name: &str) -> bool {
    matches!(
        name,
        "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
            | "assert_matches"
    )
}
