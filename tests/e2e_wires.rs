mod common;

use common::{run_git_in, TempRepo};
use taut::types::{CheckReceipt, CheckVerdict, ImpactReport, WireKind, WireRole, WorktreeReport};

fn check_json(repo: &TempRepo, range: &str) -> CheckReceipt {
    let out = repo.taut(&["check", "--json", range]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    serde_json::from_str(&out.stdout).unwrap_or_else(|e| {
        panic!("invalid CheckReceipt JSON: {e}\nstdout:\n{}", out.stdout);
    })
}

#[test]
fn snapped_css_class_css_var_html_id_testid_env_and_api_route() {
    let repo = TempRepo::new("wires-all-kinds");

    repo.write(
        "web/styles.css",
        ":root {\n  --brand-accent: #0055ff;\n  --fs-sm: 0.8rem;\n}\n.hero-banner { color: var(--brand-accent); }\n",
    );
    repo.write(
        "web/components.css",
        ".card { border-color: var(--brand-accent); font-size: var(--fs-sm); }\n",
    );
    repo.write(
        "web/checkout.html",
        "<section class=\"hero-banner\"><form id=\"checkout-form\"><button data-testid=\"submit-order\">Pay</button></form></section>\n",
    );
    repo.write(
        "web/app.js",
        r#"const form = document.getElementById("checkout-form");
async function loadOrder(id) {
  return fetch(`/api/v1/orders/${id}`);
}
"#,
    );
    repo.write(
        "tests/checkout.spec.ts",
        r#"test("submits order", () => {
  page.getByTestId("submit-order").click();
});
"#,
    );
    repo.write(
        ".env.example",
        "STRIPE_WEBHOOK_SECRET=whsec_test\nPORT=8080\n",
    );
    repo.write(
        "src/server.rs",
        r#"pub fn routes() {
    let _secret = std::env::var("STRIPE_WEBHOOK_SECRET").unwrap();
    register("/api/v1/orders/:id");
}
"#,
    );
    let base = repo.commit("wire all 6 boundaries");

    // Break all 6 providers while leaving consumers untouched!
    repo.write(
        "web/styles.css",
        ":root {\n  --brand-primary: #0055ff;\n  --fs-small: 0.8rem;\n}\n.hero-section { color: var(--brand-primary); }\n",
    );
    repo.write(
        "web/checkout.html",
        "<section class=\"hero-banner\"><form id=\"payment-form\"><button data-testid=\"pay-now\">Pay</button></form></section>\n",
    );
    repo.write(".env.example", "STRIPE_SIGNING_KEY=whsec_test\nPORT=8080\n");
    repo.write(
        "src/server.rs",
        r#"pub fn routes() {
    let _secret = std::env::var("STRIPE_WEBHOOK_SECRET").unwrap();
    register("/api/v2/orders/:id");
}
"#,
    );
    let head = repo.commit("snap all 6 wires");

    let receipt = check_json(&repo, &format!("{base}..{head}"));
    assert_eq!(receipt.verdict, CheckVerdict::Flagged);

    let has = |kind: WireKind, needle: &str| {
        receipt
            .snapped_wires
            .iter()
            .any(|w| w.kind == kind && w.name.contains(needle) && !w.still_used_in.is_empty())
    };

    assert!(
        has(WireKind::CssClass, "hero-banner"),
        "expected snapped CssClass .hero-banner, got {:?}",
        receipt.snapped_wires
    );
    assert!(
        has(WireKind::CssVar, "--brand-accent"),
        "expected snapped CssVar --brand-accent, got {:?}",
        receipt.snapped_wires
    );
    assert!(
        has(WireKind::CssVar, "--fs-sm"),
        "expected snapped CssVar --fs-sm, got {:?}",
        receipt.snapped_wires
    );
    assert!(
        has(WireKind::HtmlId, "checkout-form"),
        "expected snapped HtmlId #checkout-form, got {:?}",
        receipt.snapped_wires
    );
    assert!(
        has(WireKind::DataTestId, "submit-order"),
        "expected snapped DataTestId submit-order, got {:?}",
        receipt.snapped_wires
    );
    assert!(
        has(WireKind::EnvVar, "STRIPE_WEBHOOK_SECRET"),
        "expected snapped EnvVar STRIPE_WEBHOOK_SECRET, got {:?}",
        receipt.snapped_wires
    );
    assert!(
        has(WireKind::ApiRoute, "/api/v1/orders/{}"),
        "expected snapped ApiRoute /api/v1/orders/{{}}, got {:?}",
        receipt.snapped_wires
    );
}

#[test]
fn zero_false_positives_on_prefix_var_tailwind_dynamic_docs_and_rust_fields() {
    let repo = TempRepo::new("wires-zero-fp");

    repo.write(
        "assets/tokens.css",
        ":root {\n  --fs-sm: 0.8125rem;\n  --gap: 8px;\n}\n.email { color: red; }\n.port { color: blue; }\n.tag { font-size: 12px; }\n.moved-badge { font-weight: 700; }\n",
    );
    repo.write("assets/base.css", ".hint { font-size: var(--fs-sm); }\n");
    repo.write(
        "src/config.rs",
        "pub struct Cfg { pub email: String, pub port: u16 }\npub fn inspect(c: &Cfg) -> (&str, u16) { (&c.email, c.port) }\n",
    );
    repo.write(
        "src/view.tsx",
        "export const View = ({ kind }: { kind: string }) => <div className={`flex px-4 text-sm hover:bg-blue-500 moved-badge tag-${kind}`} />;\n",
    );
    repo.write(
        "docs/design.css",
        ".doc-only-banner { background: yellow; }\n",
    );
    repo.write(
        "docs/design.html",
        "<div class=\"doc-only-banner\">preview</div>\n",
    );
    repo.write("examples/demo.css", ".example-widget { color: green; }\n");
    repo.write(
        "examples/demo.html",
        "<div class=\"example-widget\">demo</div>\n",
    );
    let base = repo.commit("base zero-fp fixture");

    // 1. Rename --fs-sm -> --fs-small AND update consumer to var(--fs-small) (must NOT match --fs-sm prefix!)
    // 2. Remove .email, .port (Rust .email / .port field access must NOT trigger CSS wire!)
    // 3. Remove .tag (dynamic template `tag-${kind}` must NOT trigger false positive!)
    // 4. Edit TSX with Tailwind utilities (`flex`, `px-4`, `text-sm`, `hover:bg-blue-500`) -> zero false positives!
    // 5. Move .moved-badge into another CSS file in the same commit
    // 6. Remove .doc-only-banner & .example-widget inside docs/ and examples/
    repo.write(
        "assets/tokens.css",
        ":root {\n  --fs-small: 0.8125rem;\n  --gap: 8px;\n}\n",
    );
    repo.write("assets/base.css", ".hint { font-size: var(--fs-small); }\n");
    repo.write("assets/badges.css", ".moved-badge { font-weight: 700; }\n");
    repo.write(
        "src/view.tsx",
        "export const View = ({ kind }: { kind: string }) => <div className={`flex items-center px-4 py-2 text-sm hover:bg-blue-500 moved-badge tag-${kind}`} />;\n",
    );
    repo.write("docs/design.css", "/* cleared */\n");
    repo.write("examples/demo.css", "/* cleared */\n");
    let head = repo.commit("clean rename, move, and non-wire removals");

    let receipt = check_json(&repo, &format!("{base}..{head}"));
    assert!(
        receipt.snapped_wires.is_empty(),
        "expected ZERO false-positive snapped wires, got: {:?}",
        receipt.snapped_wires
    );
}

#[test]
fn impact_maps_providers_and_consumers_including_working_tree() {
    let repo = TempRepo::new("wires-impact");
    repo.write(
        "styles/tokens.css",
        ":root {\n  --surface-bg: #fff;\n}\n.alert-pill { background: var(--surface-bg); }\n",
    );
    repo.write(
        "web/banner.html",
        "<div class=\"alert-pill\" id=\"top-banner\">hello</div>\n",
    );
    repo.write(
        "web/banner.js",
        "const el = document.getElementById(\"top-banner\");\n",
    );
    repo.write(
        "styles/page.css",
        "body { background: var(--surface-bg); }\n",
    );
    repo.commit("add wired assets");

    // Provider impact: styles/tokens.css -> styles/page.css & web/banner.html
    let out = repo.taut(&["impact", "--json", "styles/tokens.css"]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let report: ImpactReport = serde_json::from_str(&out.stdout).expect("ImpactReport");
    assert!(
        report.impacts.iter().any(|i| i.kind == WireKind::CssVar
            && i.role == WireRole::Provider
            && i.name == "--surface-bg"
            && i.counterpart_files.iter().any(|f| f == "styles/page.css")),
        "expected --surface-bg provider -> styles/page.css, got {:?}",
        report.impacts
    );
    assert!(
        report.impacts.iter().any(|i| i.kind == WireKind::CssClass
            && i.role == WireRole::Provider
            && i.name == ".alert-pill"
            && i.counterpart_files.iter().any(|f| f == "web/banner.html")),
        "expected .alert-pill provider -> web/banner.html, got {:?}",
        report.impacts
    );

    // Consumer impact: web/banner.js -> web/banner.html (#top-banner)
    let out_c = repo.taut(&["impact", "--json", "web/banner.js"]);
    assert_eq!(out_c.code, 0, "stderr: {}", out_c.stderr);
    let report_c: ImpactReport = serde_json::from_str(&out_c.stdout).expect("ImpactReport");
    assert!(
        report_c.impacts.iter().any(|i| i.kind == WireKind::HtmlId
            && i.role == WireRole::Consumer
            && i.name == "#top-banner"
            && i.counterpart_files.iter().any(|f| f == "web/banner.html")),
        "expected #top-banner consumer -> web/banner.html, got {:?}",
        report_c.impacts
    );

    // Working-tree impact (--working) sees uncommitted edits
    repo.write(
        "styles/tokens.css",
        ":root {\n  --surface-bg: #fff;\n  --uncommitted-tok: #123;\n}\n.alert-pill { background: var(--surface-bg); }\n",
    );
    repo.write(
        "styles/page.css",
        "body { background: var(--surface-bg); color: var(--uncommitted-tok); }\n",
    );
    let out_w = repo.taut(&["impact", "--json", "--working", "styles/tokens.css"]);
    assert_eq!(out_w.code, 0, "stderr: {}", out_w.stderr);
    let report_w: ImpactReport = serde_json::from_str(&out_w.stdout).expect("ImpactReport");
    assert_eq!(report_w.rev, "WORKTREE");
    assert!(
        report_w
            .impacts
            .iter()
            .any(|i| i.name == "--uncommitted-tok"
                && i.counterpart_files.iter().any(|f| f == "styles/page.css")),
        "expected uncommitted --uncommitted-tok impact, got {:?}",
        report_w.impacts
    );
}

#[test]
fn parallel_worktrees_catch_invisible_css_and_route_collisions() {
    let mut repo = TempRepo::new("wires-worktrees");
    repo.write(
        "assets/app.css",
        ".legacy-pill { padding: 4px; }\n.keep-pill { padding: 8px; }\n",
    );
    repo.write(
        "templates/old.html",
        "<span class=\"legacy-pill\">old</span>\n",
    );
    repo.write(
        "src/api.rs",
        "pub fn mount() {\n    route(\"/api/v1/legacy-export\");\n    route(\"/api/v1/health\");\n}\n",
    );
    repo.write(
        "web/old_client.js",
        "export const exportData = () => fetch(\"/api/v1/legacy-export\");\n",
    );
    repo.commit("base shared css and route");

    // Create two parallel git worktrees branched from main
    let wt_a = repo.alloc_sibling_dir("wt-a");
    let wt_b = repo.alloc_sibling_dir("wt-b");
    repo.git(&[
        "worktree",
        "add",
        "-b",
        "agent-cleanup",
        wt_a.to_str().unwrap(),
    ]);
    repo.git(&[
        "worktree",
        "add",
        "-b",
        "agent-feature",
        wt_b.to_str().unwrap(),
    ]);

    // Branch A cleans up `.legacy-pill` AND `/api/v1/legacy-export` along with their old consumers.
    // On Branch A alone, everything is 100% CLEAN!
    std::fs::write(
        wt_a.join("assets/app.css"),
        ".keep-pill { padding: 8px; }\n",
    )
    .unwrap();
    std::fs::write(wt_a.join("templates/old.html"), "<span>clean</span>\n").unwrap();
    std::fs::write(
        wt_a.join("src/api.rs"),
        "pub fn mount() {\n    route(\"/api/v1/health\");\n}\n",
    )
    .unwrap();
    std::fs::write(
        wt_a.join("web/old_client.js"),
        "export const noop = () => {};\n",
    )
    .unwrap();
    run_git_in(&wt_a, &["add", "-A"]);
    run_git_in(
        &wt_a,
        &["commit", "-m", "remove legacy pill and export route"],
    );

    // Branch B adds brand-new files consuming `.legacy-pill` and `/api/v1/legacy-export`.
    // Zero overlapping files with Branch A -> git merges them cleanly with ZERO conflict!
    std::fs::write(
        wt_b.join("templates/promo.html"),
        "<span class=\"legacy-pill\">promo</span>\n",
    )
    .unwrap();
    std::fs::write(
        wt_b.join("web/promo.js"),
        "export const runPromo = () => fetch(\"/api/v1/legacy-export\");\n",
    )
    .unwrap();
    run_git_in(&wt_b, &["add", "-A"]);
    run_git_in(
        &wt_b,
        &[
            "commit",
            "-m",
            "new promo using legacy pill and export route",
        ],
    );

    // Verify each branch individually has 0 snapped wires
    let check_a = check_json(&repo, "main..agent-cleanup");
    assert!(
        check_a.snapped_wires.is_empty(),
        "branch A alone should be clean, got {:?}",
        check_a.snapped_wires
    );
    let check_b = check_json(&repo, "main..agent-feature");
    assert!(
        check_b.snapped_wires.is_empty(),
        "branch B alone should be clean, got {:?}",
        check_b.snapped_wires
    );

    // Now run `taut worktrees --json` (automatic scan across all active worktrees)
    let out = repo.taut(&["worktrees", "--json"]);
    assert_eq!(
        out.code, 2,
        "expected exit code 2 on collision\nstdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    let report: WorktreeReport = serde_json::from_str(&out.stdout).expect("WorktreeReport");
    assert!(report.checked_worktrees >= 2);

    assert!(
        report
            .collisions
            .iter()
            .any(|c| c.kind == WireKind::CssClass && c.name.contains("legacy-pill")),
        "expected CSS collision for legacy-pill, got {:?}",
        report.collisions
    );
    assert!(
        report
            .collisions
            .iter()
            .any(|c| c.kind == WireKind::ApiRoute && c.name.contains("/api/v1/legacy-export")),
        "expected API route collision for /api/v1/legacy-export, got {:?}",
        report.collisions
    );

    // Also test explicit `--compare agent-cleanup agent-feature`
    let cmp_out = repo.taut(&[
        "worktrees",
        "--json",
        "--compare",
        "agent-cleanup",
        "agent-feature",
    ]);
    assert_eq!(cmp_out.code, 2, "stderr: {}", cmp_out.stderr);
    let cmp_report: WorktreeReport = serde_json::from_str(&cmp_out.stdout).expect("WorktreeReport");
    assert_eq!(cmp_report.checked_worktrees, 2);
    assert!(cmp_report.collisions.len() >= 2);
}
