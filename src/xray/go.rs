//! Tree-sitter Go extractor (`tree-sitter-go`).

use std::cell::RefCell;
use std::collections::HashMap;

use tree_sitter::{Node, Parser};

use crate::xray::{
    disambiguate_fn_names, eval_static_bool, eval_static_int, node_text, normalize_expr, Assertion,
    ParsedFn,
};

thread_local! {
    static GO_PARSER: RefCell<Option<Parser>> = const { RefCell::new(None) };
}

fn parse_go(src: &str) -> Option<tree_sitter::Tree> {
    GO_PARSER.with(|cell| {
        let mut opt = cell.borrow_mut();
        if opt.is_none() {
            let mut p = Parser::new();
            p.set_language(&tree_sitter_go::LANGUAGE.into()).ok()?;
            *opt = Some(p);
        }
        opt.as_mut()?.parse(src, None)
    })
}

pub(crate) fn extract(src: &str, is_dedicated_test_file: bool) -> Vec<ParsedFn> {
    if !is_dedicated_test_file && !src.contains("func Test") {
        return Vec::new();
    }

    let Some(tree) = parse_go(src) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let root = tree.root_node();
    let mut cursor = root.walk();
    for ch in root.named_children(&mut cursor) {
        if matches!(ch.kind(), "function_declaration" | "method_declaration") {
            extract_go_fn(ch, src, is_dedicated_test_file, &mut out);
        }
    }
    disambiguate_fn_names(&mut out);
    out
}

fn extract_go_fn(node: Node<'_>, src: &str, is_dedicated_test_file: bool, out: &mut Vec<ParsedFn>) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, src).trim().to_string();
    if name.is_empty() {
        return;
    }

    let params_text = node
        .child_by_field_name("parameters")
        .map(|p| node_text(p, src))
        .unwrap_or("");
    let testing_param = extract_testing_param_name(node, src);

    let starts_test = name.starts_with("Test")
        && !name
            .as_bytes()
            .get(4)
            .map(|b| b.is_ascii_lowercase())
            .unwrap_or(false);
    let is_test = starts_test
        && (params_text.contains("testing.T")
            || params_text.contains("testing.F")
            || (node.kind() == "method_declaration" && is_dedicated_test_file));

    if !is_test && !is_dedicated_test_file {
        return;
    }

    let Some(body) = node.child_by_field_name("body") else {
        return;
    };

    let t_var = testing_param.as_deref().unwrap_or("t");
    let mut assertions = Vec::new();
    let mut subtests = Vec::new();
    let mut tables = HashMap::new();
    let mut is_skipped = false;

    walk_go_block(
        body,
        src,
        &name,
        t_var,
        true,
        &mut tables,
        &mut is_skipped,
        &mut assertions,
        &mut subtests,
    );

    out.push(ParsedFn {
        name,
        is_test,
        is_skipped,
        assertions,
    });
    out.extend(subtests);
}

fn extract_testing_param_name(fn_node: Node<'_>, src: &str) -> Option<String> {
    let params = fn_node.child_by_field_name("parameters")?;
    let mut cursor = params.walk();
    for ch in params.named_children(&mut cursor) {
        if ch.kind() == "parameter_declaration" {
            let txt = node_text(ch, src);
            if txt.contains("testing.T") || txt.contains("testing.B") || txt.contains("testing.F") {
                if let Some(name) = ch.child_by_field_name("name") {
                    return Some(node_text(name, src).trim().to_string());
                }
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn walk_go_block(
    block: Node<'_>,
    src: &str,
    fn_name: &str,
    t_var: &str,
    unconditional_ctx: bool,
    tables: &mut HashMap<String, Vec<String>>,
    is_skipped: &mut bool,
    out: &mut Vec<Assertion>,
    subtests: &mut Vec<ParsedFn>,
) -> bool {
    let mut local_tables = tables.clone();
    let stmts = collect_block_statements(block);
    let block_text = node_text(block, src);
    let block_start = block.start_byte();

    for stmt in stmts {
        collect_go_table_binding(stmt, src, &mut local_tables);
        // Handle `f := func() { ... }` / `_ = func() { ... }`: only walk if `f` is non-`_`
        // and actually invoked (`f(`) later in the same block!
        if matches!(
            stmt.kind(),
            "short_var_declaration" | "assignment_statement"
        ) {
            if let (Some(left), Some(right)) = (
                stmt.child_by_field_name("left"),
                stmt.child_by_field_name("right"),
            ) {
                if let Some(rhs_first) = right.named_child(0) {
                    let unwrapped = unwrap_go_parens(rhs_first);
                    if unwrapped.kind() == "func_literal" {
                        let lhs_name = node_text(left, src).trim();
                        let is_named = !lhs_name.is_empty()
                            && lhs_name != "_"
                            && !lhs_name.starts_with('_')
                            && lhs_name
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'_');
                        let rel_end = stmt.end_byte().saturating_sub(block_start);
                        let after = block_text.get(rel_end..).unwrap_or("");
                        if is_named && go_contains_call(after, lhs_name) {
                            if let Some(body) = unwrapped.child_by_field_name("body") {
                                walk_go_block(
                                    body,
                                    src,
                                    fn_name,
                                    t_var,
                                    false,
                                    &mut local_tables,
                                    is_skipped,
                                    out,
                                    subtests,
                                );
                            }
                        }
                        continue;
                    }
                }
            }
        }
        if walk_go_stmt(
            stmt,
            src,
            fn_name,
            t_var,
            unconditional_ctx,
            &mut local_tables,
            is_skipped,
            out,
            subtests,
        ) {
            return true;
        }
    }
    false
}

fn unwrap_go_parens(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        if let Some(inner) = node.named_child(0) {
            node = inner;
        } else {
            break;
        }
    }
    node
}

fn go_contains_call(haystack: &str, ident: &str) -> bool {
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

fn collect_block_statements(block: Node<'_>) -> Vec<Node<'_>> {
    let mut out = Vec::new();
    let mut cursor = block.walk();
    for ch in block.named_children(&mut cursor) {
        if ch.kind() == "statement_list" {
            let mut sc = ch.walk();
            for s in ch.named_children(&mut sc) {
                if s.kind() != "comment" {
                    out.push(s);
                }
            }
        } else if ch.kind() != "comment" {
            out.push(ch);
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn walk_go_stmt(
    node: Node<'_>,
    src: &str,
    fn_name: &str,
    t_var: &str,
    unconditional_ctx: bool,
    tables: &mut HashMap<String, Vec<String>>,
    is_skipped: &mut bool,
    out: &mut Vec<Assertion>,
    subtests: &mut Vec<ParsedFn>,
) -> bool {
    match node.kind() {
        "comment" => false,
        "block" => walk_go_block(
            node,
            src,
            fn_name,
            t_var,
            unconditional_ctx,
            tables,
            is_skipped,
            out,
            subtests,
        ),
        "return_statement" => true,
        "if_statement" => {
            let cond = node.child_by_field_name("condition");
            let cond_val = cond.and_then(|c| eval_static_bool(node_text(c, src)));
            match cond_val {
                Some(false) => {
                    if let Some(alt) = node.child_by_field_name("alternative") {
                        return walk_go_stmt(
                            alt,
                            src,
                            fn_name,
                            t_var,
                            unconditional_ctx,
                            tables,
                            is_skipped,
                            out,
                            subtests,
                        );
                    }
                    false
                }
                Some(true) => {
                    if let Some(cons) = node.child_by_field_name("consequence") {
                        return walk_go_block(
                            cons,
                            src,
                            fn_name,
                            t_var,
                            unconditional_ctx,
                            tables,
                            is_skipped,
                            out,
                            subtests,
                        );
                    }
                    false
                }
                None => {
                    // Idiomatic Go: `if got != want { t.Errorf(...) }` -> record condition as assertion!
                    if let Some(cons) = node.child_by_field_name("consequence") {
                        if block_has_direct_go_fail(cons, src, t_var) {
                            let mut parts = Vec::new();
                            if let Some(init) = node.child_by_field_name("initializer") {
                                parts.push(normalize_expr(node_text(init, src)));
                            }
                            if let Some(c) = cond {
                                parts.push(normalize_expr(node_text(c, src)));
                            }
                            let core = parts.join("; ");
                            if !core.is_empty() {
                                out.push(Assertion {
                                    macro_or_fn: "if_fail".to_string(),
                                    core,
                                    lhs: None,
                                    rhs: None,
                                });
                            }
                            // Still walk any alternative branch if present.
                            if let Some(alt) = node.child_by_field_name("alternative") {
                                walk_go_stmt(
                                    alt, src, fn_name, t_var, false, tables, is_skipped, out,
                                    subtests,
                                );
                            }
                            return false;
                        }
                    }

                    let cons_ret = node
                        .child_by_field_name("consequence")
                        .map(|b| {
                            walk_go_block(
                                b, src, fn_name, t_var, false, tables, is_skipped, out, subtests,
                            )
                        })
                        .unwrap_or(false);
                    let alt_ret = node
                        .child_by_field_name("alternative")
                        .map(|a| {
                            walk_go_stmt(
                                a, src, fn_name, t_var, false, tables, is_skipped, out, subtests,
                            )
                        })
                        .unwrap_or(false);
                    cons_ret && alt_ret
                }
            }
        }
        "for_statement" => {
            // Check for `for false { ... }`, `for i := 0; false; i++`, or `for range []int{}` dead loops.
            let mut cursor = node.walk();
            let mut range_clause = None;
            let mut dead_loop = false;
            for ch in node.named_children(&mut cursor) {
                if ch.kind() == "range_clause" {
                    range_clause = Some(ch);
                } else if ch.kind() == "for_clause" {
                    if let Some(cond) = ch.child_by_field_name("condition") {
                        if eval_static_bool(node_text(cond, src)) == Some(false) {
                            dead_loop = true;
                        }
                    }
                } else if ch.kind() != "block"
                    && eval_static_bool(node_text(ch, src)) == Some(false)
                {
                    dead_loop = true;
                }
            }
            if let Some(rc) = range_clause {
                if let Some(right) = rc.child_by_field_name("right") {
                    if is_statically_empty_go_range(right, src, tables) {
                        dead_loop = true;
                    }
                }
            }
            if dead_loop {
                return false;
            }

            let body = node.child_by_field_name("body");
            let mut body_asserts = Vec::new();
            let mut body_subtests = Vec::new();
            if let Some(b) = body {
                walk_go_block(
                    b,
                    src,
                    fn_name,
                    t_var,
                    false,
                    tables,
                    is_skipped,
                    &mut body_asserts,
                    &mut body_subtests,
                );
            }

            let has_live_checks =
                !body_asserts.is_empty() || body_subtests.iter().any(|s| !s.assertions.is_empty());

            if has_live_checks {
                if let Some(rc) = range_clause {
                    let var = rc
                        .child_by_field_name("left")
                        .map(|l| clean_go_range_var(node_text(l, src)))
                        .unwrap_or_else(|| "tc".to_string());
                    if let Some(right) = rc.child_by_field_name("right") {
                        let items = extract_go_composite_elements(right, src).or_else(|| {
                            if right.kind() == "identifier" {
                                tables.get(node_text(right, src).trim()).cloned()
                            } else {
                                None
                            }
                        });
                        if let Some(items) = items {
                            for item in items {
                                out.push(Assertion {
                                    macro_or_fn: format!("for {var} in"),
                                    core: item.clone(),
                                    lhs: Some(format!("for {var}")),
                                    rhs: Some(item),
                                });
                            }
                        }
                    }
                }
            }

            out.extend(body_asserts);
            subtests.extend(body_subtests);
            false
        }
        "func_literal" => {
            // Uninvoked anonymous function literal does not execute!
            false
        }
        "call_expression" => {
            // IIFE `func() { ... }()` (including `go func() { ... }()` and `defer func() { ... }()`).
            if let Some(func) = node.child_by_field_name("function") {
                let unwrapped = unwrap_go_parens(func);
                if unwrapped.kind() == "func_literal" {
                    if let Some(body) = unwrapped.child_by_field_name("body") {
                        walk_go_block(
                            body, src, fn_name, t_var, false, tables, is_skipped, out, subtests,
                        );
                    }
                    return false;
                }
            }
            if let Some(sel) = call_selector(node, src) {
                let (recv, method) = sel;
                // 1. Unconditional `t.Skip` / `t.Skipf` / `t.SkipNow`
                if recv == t_var && matches!(method.as_str(), "Skip" | "Skipf" | "SkipNow") {
                    if unconditional_ctx {
                        *is_skipped = true;
                    }
                    return false;
                }
                // 2. Subtest `t.Run("name", func(t *testing.T) { ... })`
                if recv == t_var
                    && method == "Run"
                    && handle_go_subtest(node, src, fn_name, t_var, tables, out, subtests)
                {
                    return false;
                }
                // 3. Direct `t.Error*` / `t.Fatal*` / `t.Fail*` outside guarding `if`
                if recv == t_var
                    && matches!(
                        method.as_str(),
                        "Error" | "Errorf" | "Fatal" | "Fatalf" | "Fail" | "FailNow"
                    )
                {
                    let args = go_call_args(node, src);
                    out.push(Assertion {
                        macro_or_fn: format!("t.{method}"),
                        core: args.join(", "),
                        lhs: None,
                        rhs: None,
                    });
                    return false;
                }
                // 4. `assert.*` / `require.*` (testify)
                if matches!(recv.as_str(), "assert" | "require") {
                    if let Some(a) = parse_testify_call(&recv, &method, node, src, t_var) {
                        out.push(a);
                        return false;
                    }
                }
            }
            // Walk any callback `func_literal` passed into a helper call (e.g. `t.Cleanup(func() { ... })`).
            for arg in go_call_arg_nodes(node) {
                let unwrapped = unwrap_go_parens(arg);
                if unwrapped.kind() == "func_literal" {
                    if let Some(body) = unwrapped.child_by_field_name("body") {
                        walk_go_block(
                            body, src, fn_name, t_var, false, tables, is_skipped, out, subtests,
                        );
                    }
                }
            }
            false
        }
        _ => {
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if walk_go_stmt(
                    ch,
                    src,
                    fn_name,
                    t_var,
                    unconditional_ctx,
                    tables,
                    is_skipped,
                    out,
                    subtests,
                ) {
                    return true;
                }
            }
            false
        }
    }
}

fn block_has_direct_go_fail(block: Node<'_>, src: &str, t_var: &str) -> bool {
    for stmt in collect_block_statements(block) {
        let call = if stmt.kind() == "call_expression" {
            Some(stmt)
        } else if stmt.kind() == "expression_statement" {
            stmt.named_child(0)
                .filter(|n| n.kind() == "call_expression")
        } else {
            None
        };
        if let Some(call) = call {
            if let Some((recv, method)) = call_selector(call, src) {
                if recv == t_var
                    && matches!(
                        method.as_str(),
                        "Error" | "Errorf" | "Fatal" | "Fatalf" | "Fail" | "FailNow"
                    )
                {
                    return true;
                }
            }
        }
    }
    false
}

fn handle_go_subtest(
    call: Node<'_>,
    src: &str,
    parent_fn: &str,
    parent_t: &str,
    tables: &mut HashMap<String, Vec<String>>,
    parent_out: &mut Vec<Assertion>,
    subtests: &mut Vec<ParsedFn>,
) -> bool {
    let args = go_call_arg_nodes(call);
    if args.len() < 2 {
        return false;
    }
    let func_lit = args[1];
    if func_lit.kind() != "func_literal" {
        return false;
    }
    let Some(body) = func_lit.child_by_field_name("body") else {
        return false;
    };
    let sub_t = extract_testing_param_name(func_lit, src).unwrap_or_else(|| parent_t.to_string());

    // Only split into a named subtest when the name is a static string literal;
    // dynamic loop names like `t.Run(tc.name, ...)` stay inside the parent test so
    // table-driven loops detect live assertions cleanly.
    if matches!(
        args[0].kind(),
        "interpreted_string_literal" | "raw_string_literal"
    ) {
        let raw = node_text(args[0], src).trim();
        let subname = raw.trim_matches(['"', '`']).trim();
        if !subname.is_empty() {
            let full = format!("{parent_fn}/{subname}");
            let mut sub_asserts = Vec::new();
            let mut nested_subtests = Vec::new();
            let mut sub_skipped = false;
            walk_go_block(
                body,
                src,
                &full,
                &sub_t,
                true,
                tables,
                &mut sub_skipped,
                &mut sub_asserts,
                &mut nested_subtests,
            );
            subtests.push(ParsedFn {
                name: full,
                is_test: true,
                is_skipped: sub_skipped,
                assertions: sub_asserts,
            });
            subtests.extend(nested_subtests);
            return true;
        }
    }

    // Dynamic `t.Run(tc.name, func(t *testing.T) { ... })`: extract assertions into parent.
    let mut dummy_skip = false;
    walk_go_block(
        body,
        src,
        parent_fn,
        &sub_t,
        false,
        tables,
        &mut dummy_skip,
        parent_out,
        subtests,
    );
    true
}

fn parse_testify_call(
    pkg: &str,
    method: &str,
    call: Node<'_>,
    src: &str,
    t_var: &str,
) -> Option<Assertion> {
    if matches!(method, "New" | "Fail" | "FailNow") {
        return None;
    }
    let mut args = go_call_args(call, src);
    if args.is_empty() {
        return None;
    }
    // Strip leading `t` argument (`assert.Equal(t, want, got)` -> `[want, got]`).
    if args[0] == t_var || args[0] == "t" {
        args.remove(0);
    }
    if args.is_empty() {
        return None;
    }

    let macro_or_fn = format!("{pkg}.{method}");
    let is_binary = matches!(
        method,
        "Equal"
            | "NotEqual"
            | "EqualValues"
            | "NotEqualValues"
            | "Exactly"
            | "Same"
            | "NotSame"
            | "Contains"
            | "NotContains"
            | "Greater"
            | "GreaterOrEqual"
            | "Less"
            | "LessOrEqual"
            | "ErrorIs"
            | "NotErrorIs"
            | "ErrorAs"
            | "ErrorContains"
            | "ErrorContainsf"
            | "Len"
            | "Subset"
            | "NotSubset"
            | "ElementsMatch"
            | "JSONEq"
            | "YAMLEq"
            | "Regexp"
            | "NotRegexp"
            | "Equalf"
            | "NotEqualf"
    );
    let is_unary = matches!(
        method,
        "True"
            | "Truef"
            | "False"
            | "Falsef"
            | "Nil"
            | "Nilf"
            | "NotNil"
            | "NotNilf"
            | "NoError"
            | "NoErrorf"
            | "Error"
            | "Errorf"
            | "Empty"
            | "NotEmpty"
            | "Zero"
            | "NotZero"
            | "Panics"
            | "NotPanics"
    );

    if is_binary && args.len() >= 2 {
        let lhs = args[0].clone();
        let rhs = args[1].clone();
        Some(Assertion {
            macro_or_fn,
            core: format!("{lhs}, {rhs}"),
            lhs: Some(lhs),
            rhs: Some(rhs),
        })
    } else if is_unary {
        Some(Assertion {
            macro_or_fn,
            core: args[0].clone(),
            lhs: None,
            rhs: None,
        })
    } else {
        Some(Assertion {
            macro_or_fn,
            core: args.join(", "),
            lhs: None,
            rhs: None,
        })
    }
}

fn collect_go_table_binding(stmt: Node<'_>, src: &str, tables: &mut HashMap<String, Vec<String>>) {
    match stmt.kind() {
        "short_var_declaration" => {
            let Some(left) = stmt.child_by_field_name("left") else {
                return;
            };
            let Some(right) = stmt.child_by_field_name("right") else {
                return;
            };
            let lhs_name = node_text(left, src).trim();
            if lhs_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                if let Some(rhs_first) = right.named_child(0) {
                    if let Some(items) = extract_go_composite_elements(rhs_first, src) {
                        tables.insert(lhs_name.to_string(), items);
                    }
                }
            }
        }
        "var_declaration" => {
            let mut cursor = stmt.walk();
            for ch in stmt.named_children(&mut cursor) {
                if ch.kind() == "var_spec" {
                    let Some(name) = ch.child_by_field_name("name") else {
                        continue;
                    };
                    let Some(val) = ch.child_by_field_name("value") else {
                        continue;
                    };
                    let target = if val.kind() == "expression_list" {
                        val.named_child(0)
                    } else {
                        Some(val)
                    };
                    if let Some(t) = target {
                        if let Some(items) = extract_go_composite_elements(t, src) {
                            tables.insert(node_text(name, src).trim().to_string(), items);
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

fn is_statically_empty_go_range(
    right: Node<'_>,
    src: &str,
    tables: &HashMap<String, Vec<String>>,
) -> bool {
    let target = unwrap_go_parens(right);
    if let Some(items) = extract_go_composite_elements(target, src) {
        return items.is_empty();
    }
    if target.kind() == "identifier" {
        if let Some(items) = tables.get(node_text(target, src).trim()) {
            return items.is_empty();
        }
    }
    let text = node_text(target, src).trim();
    if text == "nil" || text == "\"\"" || text == "``" {
        return true;
    }
    // `for range 0` (Go 1.22+ integer range) or `for range make([]T, 0)`.
    if let Some(n) = eval_static_int(text) {
        return n <= 0;
    }
    if target.kind() == "call_expression" {
        if let Some(func) = target.child_by_field_name("function") {
            if node_text(func, src).trim() == "make" {
                let args = go_call_args(target, src);
                if args.len() >= 2 && eval_static_int(&args[1]).is_some_and(|n| n <= 0) {
                    return true;
                }
            }
        }
    }
    false
}

fn extract_go_composite_elements(node: Node<'_>, src: &str) -> Option<Vec<String>> {
    if node.kind() != "composite_literal" {
        return None;
    }
    let body = node.child_by_field_name("body")?;
    if body.kind() != "literal_value" {
        return None;
    }
    let mut items = Vec::new();
    let mut cursor = body.walk();
    for ch in body.named_children(&mut cursor) {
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

fn call_selector(call: Node<'_>, src: &str) -> Option<(String, String)> {
    let func = call.child_by_field_name("function")?;
    if func.kind() != "selector_expression" {
        return None;
    }
    let recv = func.child_by_field_name("operand")?;
    let field = func.child_by_field_name("field")?;
    Some((
        node_text(recv, src).trim().to_string(),
        node_text(field, src).trim().to_string(),
    ))
}

fn go_call_arg_nodes(call: Node<'_>) -> Vec<Node<'_>> {
    let Some(args) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = args.walk();
    for ch in args.named_children(&mut cursor) {
        if ch.kind() != "comment" {
            out.push(ch);
        }
    }
    out
}

fn go_call_args(call: Node<'_>, src: &str) -> Vec<String> {
    go_call_arg_nodes(call)
        .into_iter()
        .map(|n| normalize_expr(node_text(n, src)))
        .filter(|s| !s.is_empty())
        .collect()
}

fn clean_go_range_var(raw: &str) -> String {
    let trimmed = raw.trim();
    // `_, tc` -> `tc`
    if let Some((_, second)) = trimmed.split_once(',') {
        let s = second.trim();
        if !s.is_empty() && s != "_" {
            return normalize_expr(s);
        }
    }
    normalize_expr(trimmed)
}
