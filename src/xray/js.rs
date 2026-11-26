//! Tree-sitter TypeScript / TSX / JavaScript / JSX extractor
//! (`tree-sitter-typescript`, `tree-sitter-javascript`).

use std::cell::RefCell;
use std::collections::HashMap;

use tree_sitter::{Node, Parser};

use crate::xray::{
    disambiguate_fn_names, eval_static_bool, node_text, normalize_expr, Assertion, ParsedFn,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JsDialect {
    TypeScript,
    Tsx,
    JavaScript,
}

thread_local! {
    static TS_PARSER: RefCell<Option<Parser>> = const { RefCell::new(None) };
    static TSX_PARSER: RefCell<Option<Parser>> = const { RefCell::new(None) };
    static JS_PARSER: RefCell<Option<Parser>> = const { RefCell::new(None) };
}

fn parse_js(src: &str, dialect: JsDialect) -> Option<tree_sitter::Tree> {
    let slot = match dialect {
        JsDialect::TypeScript => &TS_PARSER,
        JsDialect::Tsx => &TSX_PARSER,
        JsDialect::JavaScript => &JS_PARSER,
    };
    slot.with(|cell| {
        let mut opt = cell.borrow_mut();
        if opt.is_none() {
            let mut p = Parser::new();
            let lang = match dialect {
                JsDialect::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
                JsDialect::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
                JsDialect::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            };
            p.set_language(&lang).ok()?;
            *opt = Some(p);
        }
        opt.as_mut()?.parse(src, None)
    })
}

pub(crate) fn extract(
    src: &str,
    is_dedicated_test_file: bool,
    dialect: JsDialect,
) -> Vec<ParsedFn> {
    if !is_dedicated_test_file
        && !src.contains("test(")
        && !src.contains("test.")
        && !src.contains("it(")
        && !src.contains("it.")
        && !src.contains("xit(")
        && !src.contains("xtest(")
        && !src.contains("describe(")
        && !src.contains("expect(")
    {
        return Vec::new();
    }

    let Some(tree) = parse_js(src, dialect) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut suite_stack = Vec::new();
    walk_top_level(
        tree.root_node(),
        src,
        is_dedicated_test_file,
        false,
        &mut suite_stack,
        &mut out,
    );

    // Fallback for plain JS/TS test scripts without `test()`/`it()` wrappers (e.g. `node:assert`).
    if out.iter().all(|f| !f.is_test) && is_dedicated_test_file {
        let mut arrays = HashMap::new();
        let mut assertions = Vec::new();
        walk_block_children(tree.root_node(), src, &mut arrays, &mut assertions);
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

fn walk_top_level(
    node: Node<'_>,
    src: &str,
    is_dedicated_test_file: bool,
    in_skipped_suite: bool,
    suite_stack: &mut Vec<String>,
    out: &mut Vec<ParsedFn>,
) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "expression_statement" => {
                let mut ec = child.walk();
                for inner in child.named_children(&mut ec) {
                    let target = if inner.kind() == "await_expression" {
                        inner.named_child(0).unwrap_or(inner)
                    } else {
                        inner
                    };
                    if target.kind() == "call_expression" {
                        handle_top_call(
                            target,
                            src,
                            is_dedicated_test_file,
                            in_skipped_suite,
                            suite_stack,
                            out,
                        );
                    }
                }
            }
            "export_statement" => {
                walk_top_level(
                    child,
                    src,
                    is_dedicated_test_file,
                    in_skipped_suite,
                    suite_stack,
                    out,
                );
            }
            "function_declaration" if is_dedicated_test_file => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, src).trim().to_string();
                    if !name.is_empty() {
                        let mut arrays = HashMap::new();
                        let mut assertions = Vec::new();
                        if let Some(body) = child.child_by_field_name("body") {
                            walk_block_children(body, src, &mut arrays, &mut assertions);
                        }
                        out.push(ParsedFn {
                            name: qualify_name(suite_stack, &name),
                            is_test: false,
                            is_skipped: false,
                            assertions,
                        });
                    }
                }
            }
            "lexical_declaration" | "variable_declaration" if is_dedicated_test_file => {
                let mut dc = child.walk();
                for decl in child.named_children(&mut dc) {
                    if decl.kind() != "variable_declarator" {
                        continue;
                    }
                    let Some(name_node) = decl.child_by_field_name("name") else {
                        continue;
                    };
                    let Some(val_node) = decl.child_by_field_name("value") else {
                        continue;
                    };
                    if matches!(val_node.kind(), "arrow_function" | "function_expression") {
                        let name = node_text(name_node, src).trim().to_string();
                        if !name.is_empty() {
                            let mut arrays = HashMap::new();
                            let mut assertions = Vec::new();
                            if let Some(body) = val_node.child_by_field_name("body") {
                                walk_fn_body(body, src, &mut arrays, &mut assertions);
                            }
                            out.push(ParsedFn {
                                name: qualify_name(suite_stack, &name),
                                is_test: false,
                                is_skipped: false,
                                assertions,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

enum JsTestCall {
    Suite {
        skipped: bool,
        table_items: Option<Vec<String>>,
    },
    Test {
        skipped: bool,
        table_items: Option<Vec<String>>,
    },
}

fn classify_test_call(call: Node<'_>, src: &str) -> Option<JsTestCall> {
    let func = call.child_by_field_name("function")?;

    // Check `test.each([...])(...)` / `it.each([...])(...)` / `test.skip.each([...])(...)`
    // / `describe.each([...])(...)` where `func` is itself a `call_expression`.
    if func.kind() == "call_expression" {
        let inner_fn = func.child_by_field_name("function")?;
        let parts = member_chain(inner_fn, src);
        if parts.len() >= 2 && parts.last().map(|s| s.as_str()) == Some("each") {
            let root = parts[0].as_str();
            let skipped = parts.iter().any(|p| p == "skip")
                || root == "xdescribe"
                || root == "xit"
                || root == "xtest";
            let table_items = extract_first_array_arg(func, src);
            if matches!(root, "describe" | "xdescribe" | "context" | "suite") {
                return Some(JsTestCall::Suite {
                    skipped,
                    table_items,
                });
            }
            if matches!(root, "test" | "it" | "xit" | "xtest") {
                return Some(JsTestCall::Test {
                    skipped,
                    table_items,
                });
            }
        }
        return None;
    }

    let parts = member_chain(func, src);
    if parts.is_empty() {
        return None;
    }
    let root = parts[0].as_str();
    let mods = &parts[1..];

    if matches!(root, "describe" | "xdescribe" | "context" | "suite") {
        let valid_mods = mods
            .iter()
            .all(|m| matches!(m.as_str(), "only" | "skip" | "concurrent"));
        if valid_mods {
            let skipped = root == "xdescribe" || mods.iter().any(|m| m == "skip");
            return Some(JsTestCall::Suite {
                skipped,
                table_items: None,
            });
        }
        return None;
    }

    if matches!(root, "test" | "it" | "xit" | "xtest") {
        let valid_mods = mods.iter().all(|m| {
            matches!(
                m.as_str(),
                "only" | "skip" | "todo" | "concurrent" | "fails"
            )
        });
        if valid_mods {
            let skipped = matches!(root, "xit" | "xtest")
                || mods.iter().any(|m| matches!(m.as_str(), "skip" | "todo"));
            return Some(JsTestCall::Test {
                skipped,
                table_items: None,
            });
        }
    }

    None
}

fn handle_top_call(
    call: Node<'_>,
    src: &str,
    is_dedicated_test_file: bool,
    in_skipped_suite: bool,
    suite_stack: &mut Vec<String>,
    out: &mut Vec<ParsedFn>,
) {
    let Some(kind) = classify_test_call(call, src) else {
        return;
    };
    let args = call_args(call);
    if args.is_empty() {
        return;
    }
    let title = unquote_js_title(node_text(args[0], src));
    if title.is_empty() {
        return;
    }

    match kind {
        JsTestCall::Suite {
            skipped,
            table_items,
        } => {
            let is_empty_each = matches!(&table_items, Some(items) if items.is_empty());
            if let Some(items) = table_items {
                if !items.is_empty() {
                    let assertions = items
                        .into_iter()
                        .map(|item| Assertion {
                            macro_or_fn: "test.each".to_string(),
                            core: item.clone(),
                            lhs: Some("describe.each".to_string()),
                            rhs: Some(item),
                        })
                        .collect();
                    out.push(ParsedFn {
                        name: qualify_name(suite_stack, &title),
                        is_test: false,
                        is_skipped: in_skipped_suite || skipped,
                        assertions,
                    });
                }
            }
            if !is_empty_each {
                if let Some(cb) = args.get(1) {
                    if let Some(body) = callback_body(*cb) {
                        suite_stack.push(title);
                        walk_top_level(
                            body,
                            src,
                            is_dedicated_test_file,
                            in_skipped_suite || skipped,
                            suite_stack,
                            out,
                        );
                        suite_stack.pop();
                    }
                }
            }
        }
        JsTestCall::Test {
            skipped,
            table_items,
        } => {
            let is_empty_each = matches!(&table_items, Some(items) if items.is_empty());
            let mut assertions = Vec::new();
            if let Some(items) = table_items {
                for item in items {
                    assertions.push(Assertion {
                        macro_or_fn: "test.each".to_string(),
                        core: item.clone(),
                        lhs: Some("test.each".to_string()),
                        rhs: Some(item),
                    });
                }
            }
            if !is_empty_each {
                if let Some(cb) = args.get(1) {
                    if let Some(body) = callback_body(*cb) {
                        let mut arrays = HashMap::new();
                        walk_fn_body(body, src, &mut arrays, &mut assertions);
                    }
                }
            }
            out.push(ParsedFn {
                name: qualify_name(suite_stack, &title),
                is_test: true,
                is_skipped: in_skipped_suite || skipped,
                assertions,
            });
        }
    }
}

fn qualify_name(suite_stack: &[String], name: &str) -> String {
    if suite_stack.is_empty() {
        name.to_string()
    } else {
        format!("{} > {name}", suite_stack.join(" > "))
    }
}

fn callback_body(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "arrow_function" | "function_expression" | "function" => node.child_by_field_name("body"),
        _ => None,
    }
}

fn walk_fn_body(
    body: Node<'_>,
    src: &str,
    arrays: &mut HashMap<String, Vec<String>>,
    out: &mut Vec<Assertion>,
) {
    if body.kind() == "statement_block" {
        walk_block_children(body, src, arrays, out);
    } else {
        walk_node(body, src, arrays, out);
    }
}

/// Walks statements in a JS/TS block sequentially, stopping after an unconditional `return`
/// and ignoring uninvoked local functions/closures.
fn walk_block_children(
    block: Node<'_>,
    src: &str,
    arrays: &mut HashMap<String, Vec<String>>,
    out: &mut Vec<Assertion>,
) -> bool {
    let mut cursor = block.walk();
    let mut local_arrays = arrays.clone();
    let block_text = node_text(block, src);
    let block_start = block.start_byte();

    for ch in block.named_children(&mut cursor) {
        if matches!(ch.kind(), "comment") {
            continue;
        }
        // Nested `function helper() { ... }`: only walk if called elsewhere in this block.
        if ch.kind() == "function_declaration" {
            if let Some(name_node) = ch.child_by_field_name("name") {
                let name = node_text(name_node, src).trim();
                if !name.is_empty()
                    && !name.starts_with('_')
                    && js_ident_called_outside(block_text, block_start, ch, name)
                {
                    if let Some(body) = ch.child_by_field_name("body") {
                        walk_fn_body(body, src, &mut local_arrays, out);
                    }
                }
            }
            continue;
        }
        // `const f = () => { ... };`: only walk if `f` is non-`_` and invoked later in block!
        if matches!(ch.kind(), "lexical_declaration" | "variable_declaration") {
            collect_local_array_bindings(ch, src, &mut local_arrays);
            let mut dc = ch.walk();
            for decl in ch.named_children(&mut dc) {
                if decl.kind() != "variable_declarator" {
                    continue;
                }
                let Some(val) = decl.child_by_field_name("value") else {
                    continue;
                };
                let unwrapped = unwrap_js_parens(val);
                if matches!(
                    unwrapped.kind(),
                    "arrow_function" | "function_expression" | "function"
                ) {
                    let var_name = decl
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or("_");
                    if !var_name.is_empty()
                        && !var_name.starts_with('_')
                        && js_ident_called_after(block_text, block_start, ch, var_name)
                    {
                        if let Some(body) = callback_body(unwrapped) {
                            walk_fn_body(body, src, &mut local_arrays, out);
                        }
                    }
                } else {
                    walk_node(val, src, &mut local_arrays, out);
                }
            }
            continue;
        }
        if walk_node(ch, src, &mut local_arrays, out) {
            return true;
        }
    }
    false
}

fn unwrap_js_parens(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        if let Some(inner) = node.named_child(0) {
            node = inner;
        } else {
            break;
        }
    }
    node
}

fn js_ident_called_after(
    block_text: &str,
    block_start: usize,
    child: Node<'_>,
    ident: &str,
) -> bool {
    let rel_end = child.end_byte().saturating_sub(block_start);
    let after = block_text.get(rel_end..).unwrap_or("");
    js_contains_call(after, ident)
}

fn js_ident_called_outside(
    block_text: &str,
    block_start: usize,
    child: Node<'_>,
    ident: &str,
) -> bool {
    let rel_start = child.start_byte().saturating_sub(block_start);
    let rel_end = child.end_byte().saturating_sub(block_start);
    let before = block_text.get(..rel_start).unwrap_or("");
    let after = block_text.get(rel_end..).unwrap_or("");
    js_contains_call(before, ident) || js_contains_call(after, ident)
}

fn js_contains_call(haystack: &str, ident: &str) -> bool {
    let bytes = haystack.as_bytes();
    let ib = ident.as_bytes();
    if ib.is_empty() || bytes.len() < ib.len() {
        return false;
    }
    let mut i = 0;
    while i + ib.len() <= bytes.len() {
        if &bytes[i..i + ib.len()] == ib {
            let prev_ok = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'$');
            let after_idx = i + ib.len();
            let next_ok = after_idx == bytes.len()
                || !(bytes[after_idx].is_ascii_alphanumeric()
                    || bytes[after_idx] == b'_'
                    || bytes[after_idx] == b'$');
            if prev_ok && next_ok {
                let mut j = after_idx;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'(' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn walk_node(
    node: Node<'_>,
    src: &str,
    arrays: &mut HashMap<String, Vec<String>>,
    out: &mut Vec<Assertion>,
) -> bool {
    match node.kind() {
        "comment" => false,
        "statement_block" => walk_block_children(node, src, arrays, out),
        "return_statement" => {
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                walk_node(ch, src, arrays, out);
            }
            true
        }
        "if_statement" => {
            let cond = node.child_by_field_name("condition");
            let cond_val = cond.and_then(|c| eval_static_bool(node_text(c, src)));
            match cond_val {
                Some(false) => {
                    if let Some(alt) = node.child_by_field_name("alternative") {
                        return walk_else_clause(alt, src, arrays, out);
                    }
                    false
                }
                Some(true) => {
                    if let Some(cons) = node.child_by_field_name("consequence") {
                        return walk_node(cons, src, arrays, out);
                    }
                    false
                }
                None => {
                    if let Some(c) = cond {
                        walk_node(c, src, arrays, out);
                    }
                    let cons_ret = node
                        .child_by_field_name("consequence")
                        .map(|n| walk_node(n, src, arrays, out))
                        .unwrap_or(false);
                    let alt_ret = node
                        .child_by_field_name("alternative")
                        .map(|n| walk_else_clause(n, src, arrays, out))
                        .unwrap_or(false);
                    cons_ret && alt_ret
                }
            }
        }
        "while_statement" => {
            if let Some(cond) = node.child_by_field_name("condition") {
                if eval_static_bool(node_text(cond, src)) == Some(false) {
                    return false;
                }
            }
            if let Some(body) = node.child_by_field_name("body") {
                walk_node(body, src, arrays, out);
            }
            false
        }
        "for_statement" => {
            if let Some(cond) = node.child_by_field_name("condition") {
                if eval_static_bool(node_text(cond, src)) == Some(false) {
                    return false;
                }
            }
            if let Some(body) = node.child_by_field_name("body") {
                walk_node(body, src, arrays, out);
            }
            false
        }
        "for_in_statement" => {
            let pat = node
                .child_by_field_name("left")
                .map(|n| clean_js_loop_var(node_text(n, src)))
                .unwrap_or_else(|| "item".to_string());
            let right = node.child_by_field_name("right");
            let body = node.child_by_field_name("body");

            // Skip statically-empty arrays (`for (const _ of []) { ... }`).
            let static_items = right.and_then(|r| extract_js_array_or_binding(r, src, arrays));
            if matches!(&static_items, Some(items) if items.is_empty()) {
                return false;
            }

            let mut body_asserts = Vec::new();
            if let Some(b) = body {
                walk_node(b, src, arrays, &mut body_asserts);
            }
            if !body_asserts.is_empty() {
                if let Some(items) = static_items {
                    for item in items {
                        out.push(Assertion {
                            macro_or_fn: format!("for {pat} in"),
                            core: item.clone(),
                            lhs: Some(format!("for {pat}")),
                            rhs: Some(item),
                        });
                    }
                }
            }
            out.extend(body_asserts);
            false
        }
        "arrow_function" | "function_expression" | "function" | "function_declaration" => {
            // Uninvoked closures/functions do not execute; invoked ones are walked via `call_expression`
            // or `walk_block_children`.
            false
        }
        "call_expression" => {
            // 1. `[...].forEach((x) => { ... expect/assert ... })` (and `[].forEach/map/every/some`)
            if handle_foreach_table(node, src, arrays, out) {
                return false;
            }
            // 2. `expect(...).*` outermost chain
            if let Some(a) = parse_expect_chain(node, src) {
                out.push(a);
                return false;
            }
            // 3. `assert(...)` / `assert.*(...)`
            if let Some(a) = parse_js_assert_call(node, src) {
                out.push(a);
                return false;
            }
            // 4. IIFE `(() => { ... })()` and callbacks passed into calls (e.g. `act(() => ...)`).
            if let Some(func) = node.child_by_field_name("function") {
                let unwrapped = unwrap_js_parens(func);
                if let Some(body) = callback_body(unwrapped) {
                    walk_fn_body(body, src, arrays, out);
                } else {
                    walk_node(func, src, arrays, out);
                }
            }
            for arg in call_args(node) {
                let unwrapped = unwrap_js_parens(arg);
                if let Some(body) = callback_body(unwrapped) {
                    walk_fn_body(body, src, arrays, out);
                } else {
                    walk_node(arg, src, arrays, out);
                }
            }
            false
        }
        _ => {
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                walk_node(ch, src, arrays, out);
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
        if walk_node(ch, src, arrays, out) {
            return true;
        }
    }
    false
}

fn handle_foreach_table(
    call: Node<'_>,
    src: &str,
    arrays: &mut HashMap<String, Vec<String>>,
    out: &mut Vec<Assertion>,
) -> bool {
    let Some(func) = call.child_by_field_name("function") else {
        return false;
    };
    if func.kind() != "member_expression" {
        return false;
    }
    let prop = func
        .child_by_field_name("property")
        .map(|p| node_text(p, src))
        .unwrap_or("");
    if !matches!(
        prop,
        "forEach" | "map" | "filter" | "every" | "some" | "flatMap"
    ) {
        return false;
    }
    let Some(obj) = func.child_by_field_name("object") else {
        return false;
    };
    let Some(items) = extract_js_array_or_binding(obj, src, arrays) else {
        return false;
    };
    // Statically-empty `[].forEach(...)` / `[].map(...)` never executes its callback!
    if items.is_empty() {
        return true;
    }
    if prop != "forEach" {
        return false;
    }
    let args = call_args(call);
    let Some(cb) = args.first() else {
        return false;
    };
    let Some(body) = callback_body(*cb) else {
        return false;
    };

    let param = extract_first_param_name(*cb, src).unwrap_or_else(|| "item".to_string());
    let mut body_asserts = Vec::new();
    walk_fn_body(body, src, arrays, &mut body_asserts);
    if !body_asserts.is_empty() {
        for item in items {
            out.push(Assertion {
                macro_or_fn: format!("for {param} in"),
                core: item.clone(),
                lhs: Some(format!("for {param}")),
                rhs: Some(item),
            });
        }
    }
    out.extend(body_asserts);
    true
}

fn extract_first_param_name(cb: Node<'_>, src: &str) -> Option<String> {
    if let Some(p) = cb.child_by_field_name("parameter") {
        let s = normalize_expr(node_text(p, src));
        if !s.is_empty() {
            return Some(s);
        }
    }
    if let Some(ps) = cb.child_by_field_name("parameters") {
        let mut cursor = ps.walk();
        let first = ps.named_children(&mut cursor).next();
        if let Some(first) = first {
            let s = normalize_expr(node_text(first, src));
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    None
}

fn parse_expect_chain(call: Node<'_>, src: &str) -> Option<Assertion> {
    let func = call.child_by_field_name("function")?;
    if !chain_roots_at_expect(func, src) {
        return None;
    }
    let full = normalize_expr(node_text(call, src));
    let macro_or_fn = "expect".to_string();

    if func.kind() == "member_expression" {
        let args = call_args(call);
        if !args.is_empty() {
            let lhs = normalize_expr(node_text(func, src));
            let rhs = args
                .iter()
                .map(|a| normalize_expr(node_text(*a, src)))
                .collect::<Vec<_>>()
                .join(", ");
            return Some(Assertion {
                macro_or_fn,
                core: format!("{lhs}({rhs})"),
                lhs: Some(lhs),
                rhs: Some(rhs),
            });
        }
    }

    Some(Assertion {
        macro_or_fn,
        core: full,
        lhs: None,
        rhs: None,
    })
}

fn chain_roots_at_expect(mut node: Node<'_>, src: &str) -> bool {
    loop {
        match node.kind() {
            "member_expression" => {
                let Some(obj) = node.child_by_field_name("object") else {
                    return false;
                };
                node = obj;
            }
            "call_expression" => {
                let Some(f) = node.child_by_field_name("function") else {
                    return false;
                };
                if f.kind() == "identifier" && node_text(f, src) == "expect" {
                    return true;
                }
                node = f;
            }
            "parenthesized_expression" => {
                let Some(inner) = node.named_child(0) else {
                    return false;
                };
                node = inner;
            }
            _ => return false,
        }
    }
}

fn parse_js_assert_call(call: Node<'_>, src: &str) -> Option<Assertion> {
    let func = call.child_by_field_name("function")?;
    let parts = member_chain(func, src);
    if parts.is_empty() || parts[0] != "assert" {
        return None;
    }
    let callee = parts.join(".");
    let args = call_args(call);
    if args.is_empty() {
        return None;
    }

    let method = parts.get(1).map(|s| s.as_str()).unwrap_or("");
    let is_binary = matches!(
        method,
        "equal"
            | "strictEqual"
            | "notEqual"
            | "notStrictEqual"
            | "deepEqual"
            | "deepStrictEqual"
            | "notDeepEqual"
            | "notDeepStrictEqual"
            | "match"
            | "doesNotMatch"
    );
    let is_unary = method.is_empty() || method == "ok";

    if is_binary && args.len() >= 2 {
        let lhs = normalize_expr(node_text(args[0], src));
        let rhs = normalize_expr(node_text(args[1], src));
        Some(Assertion {
            macro_or_fn: callee,
            core: format!("{lhs}, {rhs}"),
            lhs: Some(lhs),
            rhs: Some(rhs),
        })
    } else if is_unary {
        let core = normalize_expr(node_text(args[0], src));
        Some(Assertion {
            macro_or_fn: callee,
            core,
            lhs: None,
            rhs: None,
        })
    } else {
        let core = args
            .iter()
            .take(2)
            .map(|a| normalize_expr(node_text(*a, src)))
            .collect::<Vec<_>>()
            .join(", ");
        Some(Assertion {
            macro_or_fn: callee,
            core,
            lhs: None,
            rhs: None,
        })
    }
}

fn collect_local_array_bindings(
    node: Node<'_>,
    src: &str,
    arrays: &mut HashMap<String, Vec<String>>,
) {
    if !matches!(node.kind(), "lexical_declaration" | "variable_declaration") {
        return;
    }
    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        if ch.kind() != "variable_declarator" {
            continue;
        }
        let Some(name) = ch.child_by_field_name("name") else {
            continue;
        };
        let Some(val) = ch.child_by_field_name("value") else {
            continue;
        };
        if name.kind() == "identifier" {
            if let Some(items) = extract_array_node(val, src) {
                arrays.insert(node_text(name, src).trim().to_string(), items);
            }
        }
    }
}

fn extract_js_array_or_binding(
    node: Node<'_>,
    src: &str,
    arrays: &HashMap<String, Vec<String>>,
) -> Option<Vec<String>> {
    if let Some(items) = extract_array_node(node, src) {
        return Some(items);
    }
    if node.kind() == "identifier" {
        return arrays.get(node_text(node, src).trim()).cloned();
    }
    None
}

fn extract_first_array_arg(call: Node<'_>, src: &str) -> Option<Vec<String>> {
    let args = call_args(call);
    args.first().and_then(|a| extract_array_node(*a, src))
}

fn extract_array_node(node: Node<'_>, src: &str) -> Option<Vec<String>> {
    let target = if node.kind() == "as_expression" || node.kind() == "parenthesized_expression" {
        node.named_child(0)?
    } else {
        node
    };
    if target.kind() != "array" {
        return None;
    }
    let mut items = Vec::new();
    let mut cursor = target.walk();
    for ch in target.named_children(&mut cursor) {
        if ch.kind() == "comment" {
            continue;
        }
        let norm = normalize_expr(node_text(ch, src));
        if !norm.is_empty() {
            items.push(norm);
        }
    }
    Some(items)
}

fn member_chain(node: Node<'_>, src: &str) -> Vec<String> {
    match node.kind() {
        "identifier" => vec![node_text(node, src).to_string()],
        "member_expression" => {
            let mut parts = node
                .child_by_field_name("object")
                .map(|o| member_chain(o, src))
                .unwrap_or_default();
            if let Some(prop) = node.child_by_field_name("property") {
                parts.push(node_text(prop, src).to_string());
            }
            parts
        }
        _ => Vec::new(),
    }
}

fn call_args(call: Node<'_>) -> Vec<Node<'_>> {
    let Some(args_node) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = args_node.walk();
    for ch in args_node.named_children(&mut cursor) {
        if ch.kind() != "comment" {
            out.push(ch);
        }
    }
    out
}

fn unquote_js_title(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"'))
            || (t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('`') && t.ends_with('`')))
    {
        t[1..t.len() - 1].trim().to_string()
    } else {
        String::new()
    }
}

fn clean_js_loop_var(raw: &str) -> String {
    let s = raw.trim();
    let stripped = s
        .strip_prefix("const ")
        .or_else(|| s.strip_prefix("let "))
        .or_else(|| s.strip_prefix("var "))
        .unwrap_or(s);
    normalize_expr(stripped)
}
