//! Tree-sitter Python extractor (`tree-sitter-python`).

use std::cell::RefCell;
use std::collections::HashMap;

use tree_sitter::{Node, Parser};

use crate::xray::{
    disambiguate_fn_names, eval_static_bool, eval_static_int, node_text, normalize_expr,
    normalize_ws, Assertion, ParsedFn,
};

thread_local! {
    static PY_PARSER: RefCell<Option<Parser>> = const { RefCell::new(None) };
}

fn parse_py(src: &str) -> Option<tree_sitter::Tree> {
    PY_PARSER.with(|cell| {
        let mut opt = cell.borrow_mut();
        if opt.is_none() {
            let mut p = Parser::new();
            p.set_language(&tree_sitter_python::LANGUAGE.into()).ok()?;
            *opt = Some(p);
        }
        opt.as_mut()?.parse(src, None)
    })
}

pub(crate) fn extract(src: &str, is_dedicated_test_file: bool) -> Vec<ParsedFn> {
    if !is_dedicated_test_file && !src.contains("def test") {
        return Vec::new();
    }

    let Some(tree) = parse_py(src) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    walk_container(
        tree.root_node(),
        src,
        is_dedicated_test_file,
        None,
        false,
        &mut out,
    );
    disambiguate_fn_names(&mut out);
    out
}

fn walk_container(
    container: Node<'_>,
    src: &str,
    is_dedicated_test_file: bool,
    class_name: Option<&str>,
    in_skipped_class: bool,
    out: &mut Vec<ParsedFn>,
) {
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        match child.kind() {
            "decorated_definition" => {
                let mut decorators = Vec::new();
                let mut def_node = None;
                let mut dc = child.walk();
                for sub in child.named_children(&mut dc) {
                    if sub.kind() == "decorator" {
                        decorators.push(sub);
                    } else if matches!(sub.kind(), "function_definition" | "class_definition") {
                        def_node = Some(sub);
                    }
                }
                if let Some(def) = def_node {
                    match def.kind() {
                        "class_definition" => handle_class(
                            def,
                            &decorators,
                            src,
                            is_dedicated_test_file,
                            in_skipped_class,
                            out,
                        ),
                        "function_definition" => handle_function(
                            def,
                            &decorators,
                            src,
                            is_dedicated_test_file,
                            class_name,
                            in_skipped_class,
                            out,
                        ),
                        _ => {}
                    }
                }
            }
            "class_definition" => {
                handle_class(
                    child,
                    &[],
                    src,
                    is_dedicated_test_file,
                    in_skipped_class,
                    out,
                );
            }
            "function_definition" => {
                handle_function(
                    child,
                    &[],
                    src,
                    is_dedicated_test_file,
                    class_name,
                    in_skipped_class,
                    out,
                );
            }
            _ => {}
        }
    }
}

fn handle_class(
    class_node: Node<'_>,
    decorators: &[Node<'_>],
    src: &str,
    is_dedicated_test_file: bool,
    in_skipped_class: bool,
    out: &mut Vec<ParsedFn>,
) {
    let cname = class_node
        .child_by_field_name("name")
        .map(|n| node_text(n, src).trim().to_string())
        .unwrap_or_default();
    let skipped = in_skipped_class || decorators.iter().any(|d| is_py_skip_decorator(*d, src));
    if let Some(body) = class_node.child_by_field_name("body") {
        let label = if cname.is_empty() {
            None
        } else {
            Some(cname.as_str())
        };
        walk_container(body, src, is_dedicated_test_file, label, skipped, out);
    }
}

fn handle_function(
    fn_node: Node<'_>,
    decorators: &[Node<'_>],
    src: &str,
    is_dedicated_test_file: bool,
    class_name: Option<&str>,
    in_skipped_class: bool,
    out: &mut Vec<ParsedFn>,
) {
    let Some(name_node) = fn_node.child_by_field_name("name") else {
        return;
    };
    let raw_name = node_text(name_node, src).trim();
    if raw_name.is_empty() {
        return;
    }

    let in_test_class = class_name
        .map(|c| c.starts_with("Test") || c.ends_with("Test") || c.ends_with("Tests"))
        .unwrap_or(false);
    let is_test = raw_name.starts_with("test_")
        || raw_name == "test"
        || (in_test_class && raw_name.starts_with("test"));
    if !is_test && !is_dedicated_test_file {
        return;
    }

    let mut is_skipped =
        in_skipped_class || decorators.iter().any(|d| is_py_skip_decorator(*d, src));
    let mut assertions = Vec::new();
    for dec in decorators {
        extract_parametrize_decorator(*dec, src, &mut assertions);
    }

    if let Some(body) = fn_node.child_by_field_name("body") {
        let mut arrays = HashMap::new();
        let mut body_skipped = false;
        walk_block(
            body,
            src,
            true,
            &mut arrays,
            &mut body_skipped,
            &mut assertions,
        );
        if body_skipped {
            is_skipped = true;
        }
    }

    let full_name = match class_name {
        Some(c) => format!("{c}::{raw_name}"),
        None => raw_name.to_string(),
    };
    out.push(ParsedFn {
        name: full_name,
        is_test,
        is_skipped,
        assertions,
    });
}

fn is_py_skip_decorator(dec: Node<'_>, src: &str) -> bool {
    let text = normalize_ws(node_text(dec, src));
    let body = text.trim_start_matches('@').trim();
    let head = body.split('(').next().unwrap_or("").trim();
    matches!(
        head,
        "pytest.mark.skip"
            | "pytest.mark.skipif"
            | "pytest.mark.xfail"
            | "unittest.skip"
            | "unittest.skipIf"
            | "unittest.skipUnless"
            | "mark.skip"
            | "mark.skipif"
            | "mark.xfail"
            | "skip"
            | "skipIf"
            | "skipUnless"
            | "xfail"
    )
}

fn extract_parametrize_decorator(dec: Node<'_>, src: &str, out: &mut Vec<Assertion>) {
    let mut cursor = dec.walk();
    let Some(call) = dec.named_children(&mut cursor).find(|n| n.kind() == "call") else {
        return;
    };
    let Some(func) = call.child_by_field_name("function") else {
        return;
    };
    let fname = normalize_ws(node_text(func, src));
    if !matches!(
        fname.as_str(),
        "pytest.mark.parametrize" | "mark.parametrize" | "parametrize"
    ) {
        return;
    }
    let Some(arg_list) = call.child_by_field_name("arguments") else {
        return;
    };

    let mut pos_args = Vec::new();
    let mut kw_argvalues = None;
    let mut kw_argnames = None;
    let mut ac = arg_list.walk();
    for arg in arg_list.named_children(&mut ac) {
        if arg.kind() == "keyword_argument" {
            let k = arg
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim())
                .unwrap_or("");
            let v = arg.child_by_field_name("value");
            if k == "argvalues" {
                kw_argvalues = v;
            } else if k == "argnames" {
                kw_argnames = v;
            }
        } else if arg.kind() != "comment" {
            pos_args.push(arg);
        }
    }

    let argnames_node = pos_args.first().copied().or(kw_argnames);
    let argvalues_node = pos_args.get(1).copied().or(kw_argvalues);
    let argnames = argnames_node
        .map(|n| normalize_expr(node_text(n, src)))
        .unwrap_or_else(|| "case".to_string());

    if let Some(vals) = argvalues_node {
        if let Some(items) = extract_py_sequence_literal(vals, src) {
            for item in items {
                out.push(Assertion {
                    macro_or_fn: "parametrize".to_string(),
                    core: item.clone(),
                    lhs: Some(format!("parametrize({argnames})")),
                    rhs: Some(item),
                });
            }
        }
    }
}

/// Walks a Python `block` sequentially, stopping after unconditional `return` or `raise`,
/// skipping uninvoked nested `def` helpers, and detecting `pytest.skip` / `raise SkipTest`.
fn walk_block(
    block: Node<'_>,
    src: &str,
    unconditional_ctx: bool,
    arrays: &mut HashMap<String, Vec<String>>,
    body_skipped: &mut bool,
    out: &mut Vec<Assertion>,
) -> bool {
    let mut cursor = block.walk();
    let mut local_arrays = arrays.clone();
    let block_text = node_text(block, src);
    let block_start = block.start_byte();

    for ch in block.named_children(&mut cursor) {
        if ch.kind() == "comment" {
            continue;
        }
        // Nested `def helper(): ...` inside a test function: ONLY walk if `helper(` is called
        // later in the same block (defeats `def _never(): self.assertEqual(...)`).
        if matches!(ch.kind(), "function_definition" | "decorated_definition") {
            let fn_node = if ch.kind() == "function_definition" {
                Some(ch)
            } else {
                let mut dc = ch.walk();
                let found = ch
                    .named_children(&mut dc)
                    .find(|n| n.kind() == "function_definition");
                found
            };
            if let Some(fn_def) = fn_node {
                if let Some(name_node) = fn_def.child_by_field_name("name") {
                    let name = node_text(name_node, src).trim();
                    let rel_end = ch.end_byte().saturating_sub(block_start);
                    let after = block_text.get(rel_end..).unwrap_or("");
                    if !name.is_empty() && !name.starts_with('_') && py_contains_call(after, name) {
                        if let Some(body) = fn_def.child_by_field_name("body") {
                            walk_block(body, src, false, &mut local_arrays, body_skipped, out);
                        }
                    }
                }
            }
            continue;
        }
        collect_py_local_sequence(ch, src, &mut local_arrays);
        if walk_stmt(
            ch,
            src,
            unconditional_ctx,
            &mut local_arrays,
            body_skipped,
            out,
        ) {
            return true;
        }
    }
    false
}

fn py_contains_call(haystack: &str, ident: &str) -> bool {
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

fn walk_stmt(
    node: Node<'_>,
    src: &str,
    unconditional_ctx: bool,
    arrays: &mut HashMap<String, Vec<String>>,
    body_skipped: &mut bool,
    out: &mut Vec<Assertion>,
) -> bool {
    match node.kind() {
        "comment" | "pass_statement" => false,
        "return_statement" => {
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                walk_expr_calls(ch, src, out);
            }
            true
        }
        "raise_statement" => {
            let text = node_text(node, src);
            if unconditional_ctx
                && (text.contains("SkipTest")
                    || text.contains("pytest.skip")
                    || text.contains("Skipped"))
            {
                *body_skipped = true;
            }
            true
        }
        "assert_statement" => {
            if let Some(a) = parse_py_assert_stmt(node, src) {
                out.push(a);
            }
            false
        }
        "expression_statement" => {
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if unconditional_ctx && is_py_skip_call(ch, src) {
                    *body_skipped = true;
                    continue;
                }
                walk_expr_calls(ch, src, out);
            }
            false
        }
        "with_statement" => {
            // Check for `with pytest.raises(...):` inside `with_clause` -> `with_item`.
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if ch.kind() == "block" {
                    if walk_block(ch, src, unconditional_ctx, arrays, body_skipped, out) {
                        return true;
                    }
                } else {
                    walk_expr_calls(ch, src, out);
                }
            }
            false
        }
        "if_statement" => {
            let cond = node.child_by_field_name("condition");
            let cond_val = cond.and_then(|c| eval_static_bool(node_text(c, src)));
            match cond_val {
                Some(false) => {
                    // Dead `if False:` — skip consequence, evaluate elif/else chain!
                    walk_py_alternatives(node, src, unconditional_ctx, arrays, body_skipped, out)
                }
                Some(true) => {
                    if let Some(cons) = node.child_by_field_name("consequence") {
                        return walk_block(cons, src, unconditional_ctx, arrays, body_skipped, out);
                    }
                    false
                }
                None => {
                    let cons_ret = node
                        .child_by_field_name("consequence")
                        .map(|b| walk_block(b, src, false, arrays, body_skipped, out))
                        .unwrap_or(false);
                    let mut has_else = false;
                    let mut all_alt_ret = true;
                    let mut cursor = node.walk();
                    for ch in node.named_children(&mut cursor) {
                        if ch.kind() == "elif_clause" {
                            let c_val = ch
                                .child_by_field_name("condition")
                                .and_then(|c| eval_static_bool(node_text(c, src)));
                            if c_val != Some(false) {
                                let r = ch
                                    .child_by_field_name("consequence")
                                    .map(|b| walk_block(b, src, false, arrays, body_skipped, out))
                                    .unwrap_or(false);
                                all_alt_ret &= r;
                            }
                        } else if ch.kind() == "else_clause" {
                            has_else = true;
                            let r = ch
                                .child_by_field_name("body")
                                .map(|b| walk_block(b, src, false, arrays, body_skipped, out))
                                .unwrap_or(false);
                            all_alt_ret &= r;
                        }
                    }
                    cons_ret && has_else && all_alt_ret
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
                walk_block(body, src, false, arrays, body_skipped, out);
            }
            false
        }
        "for_statement" => {
            let pat = node
                .child_by_field_name("left")
                .map(|n| normalize_expr(node_text(n, src)))
                .unwrap_or_else(|| "item".to_string());
            let right = node.child_by_field_name("right");
            let body = node.child_by_field_name("body");

            // Skip statically-empty iterables (`[]`, `()`, `""`, `range(0)`, `range(5, 3)`).
            if let Some(r) = right {
                if is_statically_empty_py_iterable(r, src, arrays) {
                    return false;
                }
            }

            let mut body_asserts = Vec::new();
            if let Some(b) = body {
                walk_block(b, src, false, arrays, body_skipped, &mut body_asserts);
            }
            if !body_asserts.is_empty() {
                if let Some(r) = right {
                    let items = extract_py_sequence_literal(r, src).or_else(|| {
                        if r.kind() == "identifier" {
                            arrays.get(node_text(r, src).trim()).cloned()
                        } else {
                            None
                        }
                    });
                    if let Some(items) = items {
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
            }
            out.extend(body_asserts);
            false
        }
        "try_statement" => {
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if ch.kind() == "block" {
                    walk_block(ch, src, false, arrays, body_skipped, out);
                } else if matches!(
                    ch.kind(),
                    "except_clause" | "else_clause" | "finally_clause"
                ) {
                    let mut ec = ch.walk();
                    for sub in ch.named_children(&mut ec) {
                        if sub.kind() == "block" {
                            walk_block(sub, src, false, arrays, body_skipped, out);
                        }
                    }
                }
            }
            false
        }
        _ => {
            walk_expr_calls(node, src, out);
            false
        }
    }
}

fn walk_py_alternatives(
    if_node: Node<'_>,
    src: &str,
    unconditional_ctx: bool,
    arrays: &mut HashMap<String, Vec<String>>,
    body_skipped: &mut bool,
    out: &mut Vec<Assertion>,
) -> bool {
    let mut cursor = if_node.walk();
    for ch in if_node.named_children(&mut cursor) {
        if ch.kind() == "elif_clause" {
            let c_val = ch
                .child_by_field_name("condition")
                .and_then(|c| eval_static_bool(node_text(c, src)));
            match c_val {
                Some(false) => continue,
                Some(true) => {
                    if let Some(b) = ch.child_by_field_name("consequence") {
                        return walk_block(b, src, unconditional_ctx, arrays, body_skipped, out);
                    }
                    return false;
                }
                None => {
                    if let Some(b) = ch.child_by_field_name("consequence") {
                        walk_block(b, src, false, arrays, body_skipped, out);
                    }
                }
            }
        } else if ch.kind() == "else_clause" {
            if let Some(b) = ch.child_by_field_name("body") {
                return walk_block(b, src, unconditional_ctx, arrays, body_skipped, out);
            }
        }
    }
    false
}

fn walk_expr_calls(node: Node<'_>, src: &str, out: &mut Vec<Assertion>) {
    // Do not walk uninvoked nested definitions or lambdas.
    if matches!(
        node.kind(),
        "function_definition" | "class_definition" | "decorated_definition" | "lambda"
    ) {
        return;
    }
    if node.kind() == "call" {
        if let Some(a) = parse_py_call_assertion(node, src) {
            out.push(a);
            return;
        }
        // Directly invoked lambda: `(lambda: ...)()`
        if let Some(func) = node.child_by_field_name("function") {
            let target = if func.kind() == "parenthesized_expression" {
                func.named_child(0).unwrap_or(func)
            } else {
                func
            };
            if target.kind() == "lambda" {
                if let Some(body) = target.child_by_field_name("body") {
                    walk_expr_calls(body, src, out);
                }
            } else {
                walk_expr_calls(func, src, out);
            }
        }
        if let Some(args) = node.child_by_field_name("arguments") {
            let mut ac = args.walk();
            for arg in args.named_children(&mut ac) {
                walk_expr_calls(arg, src, out);
            }
        }
        return;
    }
    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        walk_expr_calls(ch, src, out);
    }
}

fn is_statically_empty_py_iterable(
    node: Node<'_>,
    src: &str,
    arrays: &HashMap<String, Vec<String>>,
) -> bool {
    if let Some(items) = extract_py_sequence_literal(node, src) {
        return items.is_empty();
    }
    if node.kind() == "identifier" {
        if let Some(items) = arrays.get(node_text(node, src).trim()) {
            return items.is_empty();
        }
    }
    if matches!(node.kind(), "dictionary" | "set") {
        let mut cursor = node.walk();
        let has_item = node
            .named_children(&mut cursor)
            .any(|c| c.kind() != "comment");
        return !has_item;
    }
    if node.kind() == "string" {
        let txt = node_text(node, src).trim();
        return txt == "\"\"" || txt == "''" || txt == "\"\"\"\"\"\"" || txt == "''''''";
    }
    if node.kind() == "call" {
        if let Some(func) = node.child_by_field_name("function") {
            if node_text(func, src).trim() == "range" {
                let args = extract_py_call_args(node, src, false);
                match args.as_slice() {
                    [stop] => {
                        if let Some(n) = eval_static_int(stop) {
                            return n <= 0;
                        }
                    }
                    [start, stop] => {
                        if let (Some(a), Some(b)) = (eval_static_int(start), eval_static_int(stop))
                        {
                            return a >= b;
                        }
                    }
                    [start, stop, step] => {
                        if let (Some(a), Some(b), Some(s)) = (
                            eval_static_int(start),
                            eval_static_int(stop),
                            eval_static_int(step),
                        ) {
                            return (s > 0 && a >= b) || (s < 0 && a <= b);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    false
}

fn is_py_skip_call(node: Node<'_>, src: &str) -> bool {
    if node.kind() != "call" {
        return false;
    }
    let Some(func) = node.child_by_field_name("function") else {
        return false;
    };
    let name = normalize_ws(node_text(func, src));
    matches!(
        name.as_str(),
        "pytest.skip" | "self.skipTest" | "unittest.SkipTest"
    )
}

fn parse_py_assert_stmt(node: Node<'_>, src: &str) -> Option<Assertion> {
    let mut cursor = node.walk();
    // First named child is the condition; optional second named child is the failure message!
    let cond = node
        .named_children(&mut cursor)
        .find(|n| n.kind() != "comment")?;
    let core = normalize_expr(node_text(cond, src));
    if core.is_empty() {
        return None;
    }

    if cond.kind() == "comparison_operator" {
        let mut cc = cond.walk();
        let operands: Vec<Node<'_>> = cond
            .named_children(&mut cc)
            .filter(|n| n.kind() != "comment")
            .collect();
        if operands.len() == 2 {
            let lhs_raw = normalize_expr(node_text(operands[0], src));
            let rhs_raw = normalize_expr(node_text(operands[1], src));
            let op = src
                .get(operands[0].end_byte()..operands[1].start_byte())
                .map(normalize_ws)
                .unwrap_or_default();
            if !lhs_raw.is_empty() && !rhs_raw.is_empty() && !op.is_empty() {
                return Some(Assertion {
                    macro_or_fn: "assert".to_string(),
                    core,
                    lhs: Some(format!("{lhs_raw} {op}")),
                    rhs: Some(rhs_raw),
                });
            }
        }
    }

    Some(Assertion {
        macro_or_fn: "assert".to_string(),
        core,
        lhs: None,
        rhs: None,
    })
}

fn parse_py_call_assertion(call: Node<'_>, src: &str) -> Option<Assertion> {
    let func = call.child_by_field_name("function")?;
    let fname = normalize_ws(node_text(func, src));

    // `pytest.raises(...)`
    if fname == "pytest.raises" || fname == "raises" {
        let args = extract_py_call_args(call, src, false);
        let core = args.join(", ");
        return Some(Assertion {
            macro_or_fn: "pytest.raises".to_string(),
            core: core.clone(),
            lhs: Some("pytest.raises".to_string()),
            rhs: Some(core),
        });
    }

    // `self.assert*` (unittest)
    if let Some(method) = fname.strip_prefix("self.") {
        if !method.starts_with("assert") {
            return None;
        }
        let args = extract_py_call_args(call, src, true);
        if args.is_empty() {
            return None;
        }
        let is_binary = matches!(
            method,
            "assertEqual"
                | "assertNotEqual"
                | "assertAlmostEqual"
                | "assertNotAlmostEqual"
                | "assertIn"
                | "assertNotIn"
                | "assertIs"
                | "assertIsNot"
                | "assertGreater"
                | "assertGreaterEqual"
                | "assertLess"
                | "assertLessEqual"
                | "assertRegex"
                | "assertNotRegex"
                | "assertCountEqual"
                | "assertDictEqual"
                | "assertListEqual"
                | "assertSetEqual"
                | "assertTupleEqual"
                | "assertSequenceEqual"
                | "assertMultiLineEqual"
        );
        let is_unary = matches!(
            method,
            "assertTrue" | "assertFalse" | "assertIsNone" | "assertIsNotNone"
        );

        if is_binary && args.len() >= 2 {
            let lhs = args[0].clone();
            let rhs = args[1].clone();
            return Some(Assertion {
                macro_or_fn: fname,
                core: format!("{lhs}, {rhs}"),
                lhs: Some(lhs),
                rhs: Some(rhs),
            });
        }
        if is_unary {
            return Some(Assertion {
                macro_or_fn: fname,
                core: args[0].clone(),
                lhs: None,
                rhs: None,
            });
        }
        return Some(Assertion {
            macro_or_fn: fname,
            core: args.join(", "),
            lhs: None,
            rhs: None,
        });
    }

    None
}

fn extract_py_call_args(call: Node<'_>, src: &str, drop_msg_kw: bool) -> Vec<String> {
    let Some(arg_list) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = arg_list.walk();
    for arg in arg_list.named_children(&mut cursor) {
        if arg.kind() == "comment" {
            continue;
        }
        if drop_msg_kw && arg.kind() == "keyword_argument" {
            let k = arg
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim())
                .unwrap_or("");
            if k == "msg" {
                continue;
            }
        }
        let norm = normalize_expr(node_text(arg, src));
        if !norm.is_empty() {
            out.push(norm);
        }
    }
    out
}

fn collect_py_local_sequence(stmt: Node<'_>, src: &str, arrays: &mut HashMap<String, Vec<String>>) {
    let assign = if stmt.kind() == "expression_statement" {
        stmt.named_child(0)
    } else {
        Some(stmt)
    };
    let Some(assign) = assign else {
        return;
    };
    if assign.kind() != "assignment" {
        return;
    }
    let Some(left) = assign.child_by_field_name("left") else {
        return;
    };
    let Some(right) = assign.child_by_field_name("right") else {
        return;
    };
    if left.kind() == "identifier" {
        if let Some(items) = extract_py_sequence_literal(right, src) {
            arrays.insert(node_text(left, src).trim().to_string(), items);
        }
    }
}

fn extract_py_sequence_literal(node: Node<'_>, src: &str) -> Option<Vec<String>> {
    if !matches!(node.kind(), "list" | "tuple") {
        return None;
    }
    let mut items = Vec::new();
    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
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
