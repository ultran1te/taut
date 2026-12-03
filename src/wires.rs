//! Cross-boundary Wires, Impact analysis, and Parallel Worktree Collisions (owned by `@engine`).
//!
//! Frozen public contract:
//! - `analyze_wires(repo, base, head, changes) -> Vec<SnappedWire>`
//! - `analyze_impact(repo, rev, paths) -> Vec<WireImpact>`
//! - `check_branch_pair_collisions(repo, label_a, rev_a, label_b, rev_b) -> Result<Vec<WorktreeCollision>, String>`
//! - `check_many_worktrees_collisions(repo, main_head, branches) -> Result<Vec<WorktreeCollision>, String>`

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};

use crate::git::{GitRepo, EMPTY_TREE_REV};
use crate::types::{
    ChangeKind, FileChange, SnappedWire, WireImpact, WireKind, WireRole, WorktreeCollision,
};
use crate::xray::is_test_path;

/// Known API route prefixes scanned across backend <-> frontend seams.
const ROUTE_PREFIXES: &[&str] = &[
    "/api/",
    "/v1/",
    "/v2/",
    "/v3/",
    "/auth/",
    "/console/",
    "/health",
    "/login",
    "/signin",
    "/logout",
    "/webhook",
    "/graphql",
];

/// Maximum number of candidate needles before `analyze_impact` switches from per-needle `git grep`
/// to an in-memory single-pass scan (for small/medium repos) or prioritized bounded grep.
const IMPACT_DIRECT_GREP_THRESHOLD: usize = 36;
const IMPACT_IN_MEMORY_FILE_LIMIT: usize = 600;
const IMPACT_MAX_NEEDLES_LARGE_REPO: usize = 64;
const IMPACT_MAX_COUNTERPARTS: usize = 10;

/// Differential Wire Check:
/// Only reports a wire as SNAPPED when:
/// 1) Both Provider and Consumer existed in `base` (proven live wire),
/// 2) `head` removed the Provider (and no other Provider defines it in `head`),
/// 3) At least one Consumer still references it in `head`.
pub fn analyze_wires(
    repo: &mut GitRepo,
    base: &str,
    head: &str,
    changes: &[FileChange],
) -> Vec<SnappedWire> {
    if base == EMPTY_TREE_REV {
        return Vec::new();
    }

    let mut snapped = Vec::new();
    let mut checked: HashSet<(WireKind, String)> = HashSet::new();

    // Fast-path: collect providers defined in OTHER changed files at `head` (pure in-memory via
    // `cat-file --batch`) so refactors that split/move CSS, markup, env, or routes across files
    // in the same commit skip redundant `git grep` calls.
    let mut moved_css_classes: HashSet<String> = HashSet::new();
    let mut moved_css_vars: HashSet<String> = HashSet::new();
    let mut moved_html_ids: HashSet<String> = HashSet::new();
    let mut moved_testids: HashSet<String> = HashSet::new();
    let mut moved_envs: HashSet<String> = HashSet::new();
    let mut moved_metrics: HashSet<String> = HashSet::new();
    let mut moved_backend_routes: HashSet<String> = HashSet::new();
    let mut moved_frontend_routes: HashSet<String> = HashSet::new();

    if changes.len() > 1 {
        for ch in changes {
            if ch.kind == ChangeKind::Deleted
                || is_test_path(&ch.new_path)
                || is_doc_path(&ch.new_path)
            {
                continue;
            }
            let Some(head_src) = repo.read_file_at(head, &ch.new_path) else {
                continue;
            };
            if is_css_provider(&ch.new_path) {
                moved_css_classes.extend(extract_css_defined_classes(&head_src));
                moved_css_vars.extend(extract_css_defined_vars(&head_src));
            }
            if is_markup_provider(&ch.new_path) {
                moved_html_ids.extend(extract_html_ids(&head_src));
            }
            if is_testid_provider(&ch.new_path) {
                moved_testids.extend(extract_data_testids(&head_src));
            }
            if is_env_provider(&ch.new_path) {
                moved_envs.extend(extract_env_definitions(&head_src));
            }
            if is_metric_provider(&ch.new_path) {
                moved_metrics.extend(extract_metric_definitions(&head_src));
            }
            if is_route_file(&ch.new_path) {
                if is_frontend_file(&ch.new_path) {
                    moved_frontend_routes.extend(extract_api_routes(&head_src));
                } else {
                    moved_backend_routes.extend(extract_api_routes(&head_src));
                }
            }
        }
    }

    for ch in changes {
        if ch.kind == ChangeKind::Added || is_test_path(&ch.old_path) || is_doc_path(&ch.old_path) {
            continue;
        }
        let Some(base_src) = repo.read_file_at(base, &ch.old_path) else {
            continue;
        };
        let head_src = if ch.kind == ChangeKind::Deleted {
            String::new()
        } else {
            repo.read_file_at(head, &ch.new_path).unwrap_or_default()
        };

        // 1. CSS classes & CSS custom properties defined in `.css` files
        if is_css_provider(&ch.old_path) {
            let base_classes = extract_css_defined_classes(&base_src);
            let head_classes = extract_css_defined_classes(&head_src);
            for cls in sorted_diff(&base_classes, &head_classes) {
                if moved_css_classes.contains(&cls)
                    || !checked.insert((WireKind::CssClass, cls.clone()))
                {
                    continue;
                }
                if let Some(consumers) = verify_snapped_css_class(repo, base, head, &cls) {
                    snapped.push(SnappedWire {
                        kind: WireKind::CssClass,
                        name: format!(".{cls}"),
                        removed_from: ch.old_path.clone(),
                        still_used_in: consumers,
                    });
                }
            }

            let base_vars = extract_css_defined_vars(&base_src);
            let head_vars = extract_css_defined_vars(&head_src);
            for var in sorted_diff(&base_vars, &head_vars) {
                if moved_css_vars.contains(&var) || !checked.insert((WireKind::CssVar, var.clone()))
                {
                    continue;
                }
                if let Some(consumers) = verify_snapped_css_var(repo, base, head, &var) {
                    snapped.push(SnappedWire {
                        kind: WireKind::CssVar,
                        name: var,
                        removed_from: ch.old_path.clone(),
                        still_used_in: consumers,
                    });
                }
            }
        }

        // 2. HTML IDs & data-testid attributes defined in markup/template files
        if is_markup_provider(&ch.old_path) {
            let base_ids = extract_html_ids(&base_src);
            let head_ids = extract_html_ids(&head_src);
            for id in sorted_diff(&base_ids, &head_ids) {
                if moved_html_ids.contains(&id) || !checked.insert((WireKind::HtmlId, id.clone())) {
                    continue;
                }
                if let Some(consumers) = verify_snapped_html_id(repo, base, head, &id) {
                    snapped.push(SnappedWire {
                        kind: WireKind::HtmlId,
                        name: format!("#{id}"),
                        removed_from: ch.old_path.clone(),
                        still_used_in: consumers,
                    });
                }
            }
        }

        if is_testid_provider(&ch.old_path) {
            let base_testids = extract_data_testids(&base_src);
            let head_testids = extract_data_testids(&head_src);
            for tid in sorted_diff(&base_testids, &head_testids) {
                if moved_testids.contains(&tid)
                    || !checked.insert((WireKind::DataTestId, tid.clone()))
                {
                    continue;
                }
                if let Some(consumers) = verify_snapped_data_testid(repo, base, head, &tid) {
                    snapped.push(SnappedWire {
                        kind: WireKind::DataTestId,
                        name: tid,
                        removed_from: ch.old_path.clone(),
                        still_used_in: consumers,
                    });
                }
            }
        }

        // 3. Env vars removed from deploy/config files while still read by code
        if is_env_provider(&ch.old_path) {
            let base_envs = extract_env_definitions(&base_src);
            let head_envs = extract_env_definitions(&head_src);
            for key in sorted_diff(&base_envs, &head_envs) {
                if moved_envs.contains(&key) || !checked.insert((WireKind::EnvVar, key.clone())) {
                    continue;
                }
                if let Some(consumers) = verify_snapped_env_var(repo, base, head, &key) {
                    snapped.push(SnappedWire {
                        kind: WireKind::EnvVar,
                        name: key,
                        removed_from: ch.old_path.clone(),
                        still_used_in: consumers,
                    });
                }
            }
        }

        // 4. Prometheus metric families removed from code while still queried by dashboards/alerts/scripts/docs
        if is_metric_provider(&ch.old_path) {
            let base_metrics = extract_metric_definitions(&base_src);
            let head_metrics = extract_metric_definitions(&head_src);
            for metric in sorted_diff(&base_metrics, &head_metrics) {
                if moved_metrics.contains(&metric)
                    || !checked.insert((WireKind::Metric, metric.clone()))
                {
                    continue;
                }
                if let Some(consumers) = verify_snapped_metric(repo, base, head, &metric) {
                    snapped.push(SnappedWire {
                        kind: WireKind::Metric,
                        name: metric,
                        removed_from: ch.old_path.clone(),
                        still_used_in: consumers,
                    });
                }
            }
        }

        // 5. API routes removed from a backend/frontend file while still called across the seam
        if is_route_file(&ch.old_path) {
            let same_side_moved = if is_frontend_file(&ch.old_path) {
                &moved_frontend_routes
            } else {
                &moved_backend_routes
            };
            let base_routes = extract_api_routes(&base_src);
            let head_routes = extract_api_routes(&head_src);
            for route in sorted_diff(&base_routes, &head_routes) {
                if same_side_moved.contains(&route)
                    || !checked.insert((WireKind::ApiRoute, route.clone()))
                {
                    continue;
                }
                if let Some(consumers) =
                    verify_snapped_api_route(repo, base, head, &ch.old_path, &route)
                {
                    snapped.push(SnappedWire {
                        kind: WireKind::ApiRoute,
                        name: route,
                        removed_from: ch.old_path.clone(),
                        still_used_in: consumers,
                    });
                }
            }
        }
    }

    snapped
}

// ============================================================================
// Instant Cross-Boundary Impact Analysis
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ImpactQuery {
    kind: WireKind,
    role: WireRole,
    raw_token: String,
    display_name: String,
    file: String,
}

/// Instant cross-boundary wire map for a file or list of files at `rev`.
///
/// Maps every cross-boundary wire (CSS classes, CSS vars, HTML IDs, `data-testid`,
/// env/config keys, and normalized API routes) either PROVIDED or CONSUMED by each
/// requested file to its counterpart files across the repository.
pub fn analyze_impact(repo: &mut GitRepo, rev: &str, paths: &[String]) -> Vec<WireImpact> {
    if rev == EMPTY_TREE_REV || paths.is_empty() {
        return Vec::new();
    }

    let mut queries: Vec<ImpactQuery> = Vec::new();
    let mut seen_queries: HashSet<(String, WireKind, WireRole, String)> = HashSet::new();

    for raw_path in paths {
        let Some(norm_path) = normalize_impact_path(raw_path) else {
            continue;
        };
        let Some(src) = repo.read_file_at(rev, &norm_path) else {
            continue;
        };

        let mut push_query = |kind: WireKind, role: WireRole, raw: String, display: String| {
            if seen_queries.insert((norm_path.clone(), kind, role, raw.clone())) {
                queries.push(ImpactQuery {
                    kind,
                    role,
                    raw_token: raw,
                    display_name: display,
                    file: norm_path.clone(),
                });
            }
        };

        // --- Providers in this file ---
        if is_css_provider(&norm_path) && !is_test_path(&norm_path) && !is_doc_path(&norm_path) {
            for var in sorted_vec(extract_css_defined_vars(&src)) {
                push_query(WireKind::CssVar, WireRole::Provider, var.clone(), var);
            }
            for cls in sorted_vec(extract_css_defined_classes(&src)) {
                push_query(
                    WireKind::CssClass,
                    WireRole::Provider,
                    cls.clone(),
                    format!(".{cls}"),
                );
            }
        }
        if is_markup_provider(&norm_path) && !is_test_path(&norm_path) && !is_doc_path(&norm_path) {
            for id in sorted_vec(extract_html_ids(&src)) {
                push_query(
                    WireKind::HtmlId,
                    WireRole::Provider,
                    id.clone(),
                    format!("#{id}"),
                );
            }
        }
        if is_testid_provider(&norm_path) && !is_test_path(&norm_path) && !is_doc_path(&norm_path) {
            for tid in sorted_vec(extract_data_testids(&src)) {
                push_query(WireKind::DataTestId, WireRole::Provider, tid.clone(), tid);
            }
        }
        if is_env_provider(&norm_path) && !is_test_path(&norm_path) && !is_doc_path(&norm_path) {
            for key in sorted_vec(extract_env_definitions(&src)) {
                push_query(WireKind::EnvVar, WireRole::Provider, key.clone(), key);
            }
        }
        if is_metric_provider(&norm_path) && !is_test_path(&norm_path) && !is_doc_path(&norm_path) {
            for metric in sorted_vec(extract_metric_definitions(&src)) {
                push_query(WireKind::Metric, WireRole::Provider, metric.clone(), metric);
            }
        }
        if is_route_file(&norm_path) && !is_test_path(&norm_path) && !is_doc_path(&norm_path) {
            let role = if is_frontend_file(&norm_path) {
                WireRole::Consumer
            } else {
                WireRole::Provider
            };
            for route in sorted_vec(extract_api_routes(&src)) {
                push_query(WireKind::ApiRoute, role, route.clone(), route);
            }
        }

        // --- Consumers in this file ---
        if is_metric_consumer_file(&norm_path) {
            for metric in sorted_vec(extract_consumed_metrics(&norm_path, &src)) {
                push_query(WireKind::Metric, WireRole::Consumer, metric.clone(), metric);
            }
        }
        if !is_doc_path(&norm_path) && !norm_path.ends_with(".md") && !norm_path.ends_with(".txt") {
            for var in sorted_vec(extract_consumed_css_vars(&src)) {
                push_query(WireKind::CssVar, WireRole::Consumer, var.clone(), var);
            }
            if !is_css_provider(&norm_path) && is_css_class_consumer_ext(&norm_path) {
                for cls in sorted_vec(extract_consumed_css_classes(&norm_path, &src)) {
                    push_query(
                        WireKind::CssClass,
                        WireRole::Consumer,
                        cls.clone(),
                        format!(".{cls}"),
                    );
                }
            }
            for id in sorted_vec(extract_consumed_html_ids(&norm_path, &src)) {
                push_query(
                    WireKind::HtmlId,
                    WireRole::Consumer,
                    id.clone(),
                    format!("#{id}"),
                );
            }
            for tid in sorted_vec(extract_consumed_data_testids(&norm_path, &src)) {
                push_query(WireKind::DataTestId, WireRole::Consumer, tid.clone(), tid);
            }
            for key in sorted_vec(extract_consumed_env_vars(&norm_path, &src)) {
                push_query(WireKind::EnvVar, WireRole::Consumer, key.clone(), key);
            }
        }
    }

    if queries.is_empty() {
        return Vec::new();
    }

    // Choose the fastest lookup strategy based on query count and repository size.
    let mut impacts = if queries.len() <= IMPACT_DIRECT_GREP_THRESHOLD {
        resolve_impact_via_grep(repo, rev, &queries)
    } else if let Ok(all_files) = repo.list_files_at(rev) {
        let candidate_files: Vec<String> = all_files
            .into_iter()
            .filter(|p| is_wire_relevant_file(p))
            .collect();
        if candidate_files.len() <= IMPACT_IN_MEMORY_FILE_LIMIT {
            resolve_impact_in_memory(repo, rev, &queries, &candidate_files)
        } else {
            // Very large repo + very large file: prioritize high-signal wires and bound grep calls.
            let prioritized = prioritize_impact_queries(queries, IMPACT_MAX_NEEDLES_LARGE_REPO);
            resolve_impact_via_grep(repo, rev, &prioritized)
        }
    } else {
        let prioritized = prioritize_impact_queries(queries, IMPACT_MAX_NEEDLES_LARGE_REPO);
        resolve_impact_via_grep(repo, rev, &prioritized)
    };

    impacts.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| wire_kind_rank(a.kind).cmp(&wire_kind_rank(b.kind)))
            .then_with(|| role_rank(a.role).cmp(&role_rank(b.role)))
            .then_with(|| a.name.cmp(&b.name))
    });
    impacts
}

fn wire_kind_rank(k: WireKind) -> u8 {
    match k {
        WireKind::ApiRoute => 0,
        WireKind::Metric => 1,
        WireKind::EnvVar => 2,
        WireKind::DataTestId => 3,
        WireKind::HtmlId => 4,
        WireKind::CssVar => 5,
        WireKind::CssClass => 6,
    }
}

fn role_rank(r: WireRole) -> u8 {
    match r {
        WireRole::Provider => 0,
        WireRole::Consumer => 1,
    }
}

fn prioritize_impact_queries(mut queries: Vec<ImpactQuery>, max_len: usize) -> Vec<ImpactQuery> {
    queries.sort_by(|a, b| {
        wire_kind_rank(a.kind)
            .cmp(&wire_kind_rank(b.kind))
            .then_with(|| b.raw_token.len().cmp(&a.raw_token.len()))
            .then_with(|| a.raw_token.cmp(&b.raw_token))
    });
    queries.truncate(max_len);
    queries
}

fn resolve_impact_via_grep(repo: &GitRepo, rev: &str, queries: &[ImpactQuery]) -> Vec<WireImpact> {
    let mut impacts = Vec::new();

    for q in queries {
        let counterparts = find_counterparts_via_grep(repo, rev, q);
        if !counterparts.is_empty() {
            impacts.push(WireImpact {
                kind: q.kind,
                name: q.display_name.clone(),
                file: q.file.clone(),
                role: q.role,
                counterpart_files: counterparts,
            });
        }
    }

    impacts
}

fn find_counterparts_via_grep(repo: &GitRepo, rev: &str, q: &ImpactQuery) -> Vec<String> {
    let mut files: BTreeSet<String> = BTreeSet::new();

    match (q.kind, q.role) {
        (WireKind::CssClass, WireRole::Provider) => {
            for (p, _, line) in repo.grep_fixed_at(rev, &q.raw_token) {
                if p != q.file
                    && !is_test_path(&p)
                    && is_css_class_consumer(&p, &line, &q.raw_token)
                {
                    files.insert(p);
                }
            }
        }
        (WireKind::CssClass, WireRole::Consumer) => {
            let needle = format!(".{}", q.raw_token);
            for (p, _, line) in repo.grep_fixed_at(rev, &needle) {
                if p != q.file
                    && is_css_provider(&p)
                    && !is_test_path(&p)
                    && !is_doc_path(&p)
                    && line_defines_css_class(&line, &q.raw_token)
                {
                    files.insert(p);
                }
            }
        }
        (WireKind::CssVar, WireRole::Provider) => {
            let needle = format!("var({}", q.raw_token);
            for (p, _, line) in repo.grep_fixed_at(rev, &needle) {
                if p != q.file
                    && !is_test_path(&p)
                    && !is_doc_path(&p)
                    && !p.ends_with(".md")
                    && !p.ends_with(".txt")
                    && line_uses_css_var(&line, &q.raw_token)
                {
                    files.insert(p);
                }
            }
        }
        (WireKind::CssVar, WireRole::Consumer) => {
            let needle = format!("{}:", q.raw_token);
            for (p, _, line) in repo.grep_fixed_at(rev, &needle) {
                if p != q.file
                    && is_css_provider(&p)
                    && !is_test_path(&p)
                    && !is_doc_path(&p)
                    && line_defines_css_var(&line, &q.raw_token)
                {
                    files.insert(p);
                }
            }
        }
        (WireKind::HtmlId, WireRole::Provider) => {
            for (p, _, line) in repo.grep_fixed_at(rev, &q.raw_token) {
                if p != q.file && is_html_id_consumer(&p, &line, &q.raw_token) {
                    files.insert(p);
                }
            }
        }
        (WireKind::HtmlId, WireRole::Consumer) => {
            for (p, _, line) in repo.grep_fixed_at(rev, &q.raw_token) {
                if p != q.file
                    && is_markup_provider(&p)
                    && !is_test_path(&p)
                    && !is_doc_path(&p)
                    && line_defines_html_id(&line, &q.raw_token)
                {
                    files.insert(p);
                }
            }
        }
        (WireKind::DataTestId, WireRole::Provider) => {
            for (p, _, line) in repo.grep_fixed_at(rev, &q.raw_token) {
                if p != q.file && is_data_testid_consumer(&p, &line, &q.raw_token) {
                    files.insert(p);
                }
            }
        }
        (WireKind::DataTestId, WireRole::Consumer) => {
            for (p, _, line) in repo.grep_fixed_at(rev, &q.raw_token) {
                if p != q.file
                    && is_testid_provider(&p)
                    && !is_test_path(&p)
                    && !is_doc_path(&p)
                    && line_defines_data_testid(&line, &q.raw_token)
                {
                    files.insert(p);
                }
            }
        }
        (WireKind::EnvVar, WireRole::Provider) => {
            for (p, _, line) in repo.grep_fixed_at(rev, &q.raw_token) {
                if p != q.file && !is_test_path(&p) && is_env_code_consumer(&p, &line, &q.raw_token)
                {
                    files.insert(p);
                }
            }
        }
        (WireKind::EnvVar, WireRole::Consumer) => {
            for (p, _, line) in repo.grep_fixed_at(rev, &q.raw_token) {
                if p != q.file
                    && is_env_provider(&p)
                    && !is_test_path(&p)
                    && !is_doc_path(&p)
                    && line_defines_env(&line, &q.raw_token)
                {
                    files.insert(p);
                }
            }
        }
        (WireKind::Metric, WireRole::Provider) => {
            for (p, _, line) in repo.grep_fixed_at(rev, &q.raw_token) {
                if p != q.file && !is_test_path(&p) && is_metric_consumer(&p, &line, &q.raw_token) {
                    files.insert(p);
                }
            }
        }
        (WireKind::Metric, WireRole::Consumer) => {
            for (p, _, line) in repo.grep_fixed_at(rev, &q.raw_token) {
                if p != q.file
                    && is_metric_provider(&p)
                    && !is_test_path(&p)
                    && !is_doc_path(&p)
                    && line_defines_metric(&line, &q.raw_token)
                {
                    files.insert(p);
                }
            }
        }
        (WireKind::ApiRoute, role) => {
            let want_frontend = role == WireRole::Provider;
            let prefix = route_grep_prefix(&q.raw_token);
            for (p, _, line) in repo.grep_fixed_at(rev, prefix) {
                if p != q.file
                    && !is_test_path(&p)
                    && !is_doc_path(&p)
                    && is_route_file(&p)
                    && is_frontend_file(&p) == want_frontend
                    && extract_api_routes(&line).contains(&q.raw_token)
                {
                    files.insert(p);
                }
            }
        }
    }

    files.into_iter().take(IMPACT_MAX_COUNTERPARTS).collect()
}

/// Fast single-pass in-memory resolver for small/medium repos when a queried file
/// defines/consumes many wires (e.g. a 300-class stylesheet).
fn resolve_impact_in_memory(
    repo: &mut GitRepo,
    rev: &str,
    queries: &[ImpactQuery],
    candidate_files: &[String],
) -> Vec<WireImpact> {
    // Group queries by `(kind, role)` so each file only runs the extractors actually needed.
    let mut need_css_class_consumers = false;
    let mut need_css_class_providers = false;
    let mut need_css_var_consumers = false;
    let mut need_css_var_providers = false;
    let mut need_html_id_consumers = false;
    let mut need_html_id_providers = false;
    let mut need_testid_consumers = false;
    let mut need_testid_providers = false;
    let mut need_env_consumers = false;
    let mut need_env_providers = false;
    let mut need_metric_consumers = false;
    let mut need_metric_providers = false;
    let mut need_route_frontend = false;
    let mut need_route_backend = false;

    for q in queries {
        match (q.kind, q.role) {
            (WireKind::CssClass, WireRole::Provider) => need_css_class_consumers = true,
            (WireKind::CssClass, WireRole::Consumer) => need_css_class_providers = true,
            (WireKind::CssVar, WireRole::Provider) => need_css_var_consumers = true,
            (WireKind::CssVar, WireRole::Consumer) => need_css_var_providers = true,
            (WireKind::HtmlId, WireRole::Provider) => need_html_id_consumers = true,
            (WireKind::HtmlId, WireRole::Consumer) => need_html_id_providers = true,
            (WireKind::DataTestId, WireRole::Provider) => need_testid_consumers = true,
            (WireKind::DataTestId, WireRole::Consumer) => need_testid_providers = true,
            (WireKind::EnvVar, WireRole::Provider) => need_env_consumers = true,
            (WireKind::EnvVar, WireRole::Consumer) => need_env_providers = true,
            (WireKind::Metric, WireRole::Provider) => need_metric_consumers = true,
            (WireKind::Metric, WireRole::Consumer) => need_metric_providers = true,
            (WireKind::ApiRoute, WireRole::Provider) => need_route_frontend = true,
            (WireKind::ApiRoute, WireRole::Consumer) => need_route_backend = true,
        }
    }

    // Build inverted index: `(kind, want_role_in_counterpart, token) -> BTreeSet<path>`
    // Here `counterpart_role` is Provider if the counterpart provides it, Consumer if it consumes it.
    let mut index: HashMap<(WireKind, WireRole, String), BTreeSet<String>> = HashMap::new();

    for path in candidate_files {
        let is_metric_doc = is_metric_consumer_file(path);
        if (is_doc_path(path) || path.ends_with(".md") || path.ends_with(".txt")) && !is_metric_doc
        {
            continue;
        }
        let Some(src) = repo.read_file_at(rev, path) else {
            continue;
        };
        let is_test = is_test_path(path);

        if need_metric_consumers && !is_test && is_metric_doc {
            for metric in extract_consumed_metrics(path, &src) {
                index
                    .entry((WireKind::Metric, WireRole::Consumer, metric))
                    .or_default()
                    .insert(path.clone());
            }
        }
        if is_doc_path(path) || path.ends_with(".md") || path.ends_with(".txt") {
            continue;
        }
        if need_metric_providers && !is_test && is_metric_provider(path) {
            for metric in extract_metric_definitions(&src) {
                index
                    .entry((WireKind::Metric, WireRole::Provider, metric))
                    .or_default()
                    .insert(path.clone());
            }
        }

        if is_css_provider(path) && !is_test {
            if need_css_class_providers {
                for cls in extract_css_defined_classes(&src) {
                    index
                        .entry((WireKind::CssClass, WireRole::Provider, cls))
                        .or_default()
                        .insert(path.clone());
                }
            }
            if need_css_var_providers {
                for var in extract_css_defined_vars(&src) {
                    index
                        .entry((WireKind::CssVar, WireRole::Provider, var))
                        .or_default()
                        .insert(path.clone());
                }
            }
        }
        if need_css_class_consumers
            && !is_test
            && !is_css_provider(path)
            && is_css_class_consumer_ext(path)
        {
            for cls in extract_consumed_css_classes(path, &src) {
                index
                    .entry((WireKind::CssClass, WireRole::Consumer, cls))
                    .or_default()
                    .insert(path.clone());
            }
        }
        if need_css_var_consumers && !is_test {
            for var in extract_consumed_css_vars(&src) {
                index
                    .entry((WireKind::CssVar, WireRole::Consumer, var))
                    .or_default()
                    .insert(path.clone());
            }
        }
        if need_html_id_providers && !is_test && is_markup_provider(path) {
            for id in extract_html_ids(&src) {
                index
                    .entry((WireKind::HtmlId, WireRole::Provider, id))
                    .or_default()
                    .insert(path.clone());
            }
        }
        if need_html_id_consumers {
            for id in extract_consumed_html_ids(path, &src) {
                index
                    .entry((WireKind::HtmlId, WireRole::Consumer, id))
                    .or_default()
                    .insert(path.clone());
            }
        }
        if need_testid_providers && !is_test && is_testid_provider(path) {
            for tid in extract_data_testids(&src) {
                index
                    .entry((WireKind::DataTestId, WireRole::Provider, tid))
                    .or_default()
                    .insert(path.clone());
            }
        }
        if need_testid_consumers {
            for tid in extract_consumed_data_testids(path, &src) {
                index
                    .entry((WireKind::DataTestId, WireRole::Consumer, tid))
                    .or_default()
                    .insert(path.clone());
            }
        }
        if need_env_providers && !is_test && is_env_provider(path) {
            for key in extract_env_definitions(&src) {
                index
                    .entry((WireKind::EnvVar, WireRole::Provider, key))
                    .or_default()
                    .insert(path.clone());
            }
        }
        if need_env_consumers && !is_test {
            for key in extract_consumed_env_vars(path, &src) {
                index
                    .entry((WireKind::EnvVar, WireRole::Consumer, key))
                    .or_default()
                    .insert(path.clone());
            }
        }
        if !is_test && is_route_file(path) {
            let frontend = is_frontend_file(path);
            if (frontend && need_route_frontend) || (!frontend && need_route_backend) {
                let role = if frontend {
                    WireRole::Consumer
                } else {
                    WireRole::Provider
                };
                for route in extract_api_routes(&src) {
                    index
                        .entry((WireKind::ApiRoute, role, route))
                        .or_default()
                        .insert(path.clone());
                }
            }
        }
    }

    let mut impacts = Vec::new();
    for q in queries {
        let opposite_role = match q.role {
            WireRole::Provider => WireRole::Consumer,
            WireRole::Consumer => WireRole::Provider,
        };
        if let Some(files) = index.get(&(q.kind, opposite_role, q.raw_token.clone())) {
            let counterparts: Vec<String> = files
                .iter()
                .filter(|p| p.as_str() != q.file.as_str())
                .take(IMPACT_MAX_COUNTERPARTS)
                .cloned()
                .collect();
            if !counterparts.is_empty() {
                impacts.push(WireImpact {
                    kind: q.kind,
                    name: q.display_name.clone(),
                    file: q.file.clone(),
                    role: q.role,
                    counterpart_files: counterparts,
                });
            }
        }
    }
    impacts
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn norm_slashes(path: &str) -> Cow<'_, str> {
    if path.contains('\\') {
        Cow::Owned(path.replace('\\', "/"))
    } else {
        Cow::Borrowed(path)
    }
}

fn normalize_impact_path(raw: &str) -> Option<String> {
    let slash = raw.replace('\\', "/");
    if slash.starts_with('/') || slash.contains('\0') || has_windows_drive_prefix(&slash) {
        return None;
    }
    let mut stack: Vec<&str> = Vec::new();
    for seg in slash.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                stack.pop()?;
            }
            s => stack.push(s),
        }
    }
    if stack.is_empty() {
        None
    } else {
        Some(stack.join("/"))
    }
}

fn is_wire_relevant_file(path: &str) -> bool {
    is_css_provider(path)
        || is_markup_provider(path)
        || is_testid_provider(path)
        || is_env_provider(path)
        || is_metric_provider(path)
        || is_metric_consumer_file(path)
        || is_route_file(path)
        || is_css_class_consumer_ext(path)
}

// ============================================================================
// Parallel Worktree & Branch-Pair Collision Detection
// ============================================================================

/// Detects invisible cross-worktree semantic collisions between two branches:
/// Branch A removes a Provider while Branch B adds a brand-new Consumer of it (and vice versa).
pub fn check_branch_pair_collisions(
    repo: &mut GitRepo,
    label_a: &str,
    rev_a: &str,
    label_b: &str,
    rev_b: &str,
) -> Result<Vec<WorktreeCollision>, String> {
    let sha_a = repo.resolve_commit(rev_a)?;
    let sha_b = repo.resolve_commit(rev_b)?;
    if sha_a == sha_b {
        return Ok(Vec::new());
    }

    let mb = repo.merge_base(&sha_a, &sha_b)?;
    if mb == sha_a || mb == sha_b {
        return Ok(Vec::new());
    }

    let changes_a = repo.diff_name_status(&mb, &sha_a)?;
    let changes_b = repo.diff_name_status(&mb, &sha_b)?;

    let mut out = Vec::new();
    check_one_direction(
        repo, &mb, label_a, &sha_a, &changes_a, label_b, &sha_b, &changes_b, &mut out,
    );
    check_one_direction(
        repo, &mb, label_b, &sha_b, &changes_b, label_a, &sha_a, &changes_a, &mut out,
    );
    dedup_collisions(&mut out);
    Ok(out)
}

/// Fast $O(N)$ collision check across many parallel worktrees relative to a shared base (`main_head`).
///
/// Deduplicates identical HEAD commits and skips stale/already-merged/ancestor worktrees.
/// Diffs each active worktree ONCE against its merge-base with `main_head`, then joins
/// removed Providers against newly added Consumers across distinct worktrees in memory.
pub fn check_many_worktrees_collisions(
    repo: &mut GitRepo,
    main_head: &str,
    worktrees: &[(String, String)], // (label, head_rev)
) -> Result<Vec<WorktreeCollision>, String> {
    if main_head.is_empty() || worktrees.is_empty() {
        return Ok(Vec::new());
    }
    let main_sha = repo.resolve_commit(main_head)?;

    struct WtSlice {
        label: String,
        head: String,
        mb: String,
        changes: Vec<FileChange>,
    }

    struct RemovedProviderRef {
        label: String,
        head: String,
        removed_from: String,
    }

    // 1. Deduplicate identical HEADs, skip merged/ancestor worktrees, and collect removed providers in O(N)
    //    purely in memory (0 `git grep` calls in Phase 1!).
    let mut slices: Vec<WtSlice> = Vec::with_capacity(worktrees.len());
    let mut seen_heads: HashSet<String> = HashSet::new();
    let mut removed_map: HashMap<(WireKind, String), Vec<RemovedProviderRef>> = HashMap::new();

    for (label, raw_head) in worktrees {
        if label.ends_with("/taut/replay-wt") || label.ends_with("\\taut\\replay-wt") {
            continue;
        }
        let Ok(head_sha) = repo.resolve_commit(raw_head) else {
            continue;
        };
        if head_sha == main_sha || !seen_heads.insert(head_sha.clone()) {
            continue;
        }
        let Ok(mb) = repo.merge_base(&main_sha, &head_sha) else {
            continue;
        };
        // Skip worktrees whose HEAD is already merged into / an ancestor of `main_head`.
        if mb == head_sha {
            continue;
        }
        let Ok(changes) = repo.diff_name_status(&mb, &head_sha) else {
            continue;
        };
        if changes.is_empty() {
            continue;
        }

        let removed = collect_removed_providers_fast(repo, &mb, &head_sha, &changes);
        for (kind, raw_token, removed_from) in removed {
            removed_map
                .entry((kind, raw_token))
                .or_default()
                .push(RemovedProviderRef {
                    label: label.clone(),
                    head: head_sha.clone(),
                    removed_from,
                });
        }

        slices.push(WtSlice {
            label: label.clone(),
            head: head_sha,
            mb,
            changes,
        });
    }

    if removed_map.is_empty() || slices.len() < 2 {
        return Ok(Vec::new());
    }

    // 2. Check each worktree's changed files ONLY against tokens removed by some OTHER worktree,
    //    extracting consumed tokens ONCE per file and joining via O(1) HashMap lookups!
    //    Only verify via `git grep` (`provider_exists_in_tree`) on the rare candidate hits.
    let has_removed_css_class = removed_map.keys().any(|(k, _)| *k == WireKind::CssClass);
    let has_removed_css_var = removed_map.keys().any(|(k, _)| *k == WireKind::CssVar);
    let has_removed_html_id = removed_map.keys().any(|(k, _)| *k == WireKind::HtmlId);
    let has_removed_testid = removed_map.keys().any(|(k, _)| *k == WireKind::DataTestId);
    let has_removed_env = removed_map.keys().any(|(k, _)| *k == WireKind::EnvVar);
    let has_removed_route = removed_map.keys().any(|(k, _)| *k == WireKind::ApiRoute);

    let mut provider_still_exists_cache: HashMap<(String, WireKind, String), bool> = HashMap::new();
    let mut out = Vec::new();

    for slice in &slices {
        for ch in &slice.changes {
            if ch.kind == ChangeKind::Deleted || is_doc_path(&ch.new_path) {
                continue;
            }
            let Some(head_src) = repo.read_file_at(&slice.head, &ch.new_path) else {
                continue;
            };
            let base_src = if ch.kind == ChangeKind::Added {
                String::new()
            } else {
                repo.read_file_at(&slice.mb, &ch.old_path)
                    .unwrap_or_default()
            };

            let path = &ch.new_path;
            let is_test = is_test_path(path);
            let mut candidates: Vec<(WireKind, String)> = Vec::new();

            if has_removed_css_class
                && !is_test
                && !is_css_provider(path)
                && is_css_class_consumer_ext(path)
            {
                let after = extract_consumed_css_classes(path, &head_src);
                if after
                    .iter()
                    .any(|t| removed_map.contains_key(&(WireKind::CssClass, t.clone())))
                {
                    let before = extract_consumed_css_classes(path, &base_src);
                    for tok in after.difference(&before) {
                        if removed_map.contains_key(&(WireKind::CssClass, tok.clone())) {
                            candidates.push((WireKind::CssClass, tok.clone()));
                        }
                    }
                }
            }
            if has_removed_css_var && !is_test && !path.ends_with(".md") && !path.ends_with(".txt")
            {
                let after = extract_consumed_css_vars(&head_src);
                if after
                    .iter()
                    .any(|t| removed_map.contains_key(&(WireKind::CssVar, t.clone())))
                {
                    let before = extract_consumed_css_vars(&base_src);
                    for tok in after.difference(&before) {
                        if removed_map.contains_key(&(WireKind::CssVar, tok.clone())) {
                            candidates.push((WireKind::CssVar, tok.clone()));
                        }
                    }
                }
            }
            if has_removed_html_id {
                let after = extract_consumed_html_ids(path, &head_src);
                if after
                    .iter()
                    .any(|t| removed_map.contains_key(&(WireKind::HtmlId, t.clone())))
                {
                    let before = extract_consumed_html_ids(path, &base_src);
                    for tok in after.difference(&before) {
                        if removed_map.contains_key(&(WireKind::HtmlId, tok.clone())) {
                            candidates.push((WireKind::HtmlId, tok.clone()));
                        }
                    }
                }
            }
            if has_removed_testid {
                let after = extract_consumed_data_testids(path, &head_src);
                if after
                    .iter()
                    .any(|t| removed_map.contains_key(&(WireKind::DataTestId, t.clone())))
                {
                    let before = extract_consumed_data_testids(path, &base_src);
                    for tok in after.difference(&before) {
                        if removed_map.contains_key(&(WireKind::DataTestId, tok.clone())) {
                            candidates.push((WireKind::DataTestId, tok.clone()));
                        }
                    }
                }
            }
            if has_removed_env && !is_test {
                let after = extract_consumed_env_vars(path, &head_src);
                if after
                    .iter()
                    .any(|t| removed_map.contains_key(&(WireKind::EnvVar, t.clone())))
                {
                    let before = extract_consumed_env_vars(path, &base_src);
                    for tok in after.difference(&before) {
                        if removed_map.contains_key(&(WireKind::EnvVar, tok.clone())) {
                            candidates.push((WireKind::EnvVar, tok.clone()));
                        }
                    }
                }
            }
            if has_removed_route && !is_test && is_route_file(path) {
                let after = extract_api_routes(&head_src);
                if after
                    .iter()
                    .any(|t| removed_map.contains_key(&(WireKind::ApiRoute, t.clone())))
                {
                    let before = extract_api_routes(&base_src);
                    for tok in after.difference(&before) {
                        if removed_map.contains_key(&(WireKind::ApiRoute, tok.clone())) {
                            candidates.push((WireKind::ApiRoute, tok.clone()));
                        }
                    }
                }
            }

            for (kind, raw_token) in candidates {
                let Some(removers) = removed_map.get(&(kind, raw_token.clone())) else {
                    continue;
                };
                for rem in removers {
                    if rem.label == slice.label {
                        continue;
                    }
                    if kind == WireKind::ApiRoute
                        && is_frontend_file(path) == is_frontend_file(&rem.removed_from)
                    {
                        continue;
                    }
                    let cache_key = (rem.head.clone(), kind, raw_token.clone());
                    let still_exists = *provider_still_exists_cache
                        .entry(cache_key)
                        .or_insert_with(|| {
                            provider_exists_in_tree(
                                repo,
                                &rem.head,
                                kind,
                                &raw_token,
                                &rem.removed_from,
                            )
                        });
                    if !still_exists {
                        out.push(WorktreeCollision {
                            kind,
                            name: format_wire_name(kind, &raw_token),
                            remover_branch: rem.label.clone(),
                            removed_from: rem.removed_from.clone(),
                            consumer_branch: slice.label.clone(),
                            added_in: ch.new_path.clone(),
                        });
                    }
                }
            }
        }
    }

    dedup_collisions(&mut out);
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn check_one_direction(
    repo: &mut GitRepo,
    mb: &str,
    remover_label: &str,
    remover_rev: &str,
    remover_changes: &[FileChange],
    consumer_label: &str,
    consumer_rev: &str,
    consumer_changes: &[FileChange],
    out: &mut Vec<WorktreeCollision>,
) {
    let removed_providers = collect_removed_providers_fast(repo, mb, remover_rev, remover_changes);
    if removed_providers.is_empty() {
        return;
    }

    let mut exists_cache: HashMap<(WireKind, String), bool> = HashMap::new();
    for ch in consumer_changes {
        if ch.kind == ChangeKind::Deleted || is_doc_path(&ch.new_path) {
            continue;
        }
        let base_src = if ch.kind == ChangeKind::Added {
            String::new()
        } else {
            repo.read_file_at(mb, &ch.old_path).unwrap_or_default()
        };
        let Some(head_src) = repo.read_file_at(consumer_rev, &ch.new_path) else {
            continue;
        };

        for (kind, raw_token, removed_from) in &removed_providers {
            if is_new_consumer_for_wire(
                &ch.new_path,
                &base_src,
                &head_src,
                *kind,
                raw_token,
                removed_from,
            ) {
                let still_exists = *exists_cache
                    .entry((*kind, raw_token.clone()))
                    .or_insert_with(|| {
                        provider_exists_in_tree(repo, remover_rev, *kind, raw_token, removed_from)
                    });
                if !still_exists {
                    out.push(WorktreeCollision {
                        kind: *kind,
                        name: format_wire_name(*kind, raw_token),
                        remover_branch: remover_label.to_string(),
                        removed_from: removed_from.clone(),
                        consumer_branch: consumer_label.to_string(),
                        added_in: ch.new_path.clone(),
                    });
                }
            }
        }
    }
}

/// Collects `(WireKind, raw_token, removed_from_path)` for providers removed in `head`
/// purely in memory (zero `git grep` calls; caller verifies on candidate collision hits).
fn collect_removed_providers_fast(
    repo: &mut GitRepo,
    base: &str,
    head: &str,
    changes: &[FileChange],
) -> Vec<(WireKind, String, String)> {
    let mut removed = Vec::new();
    let mut seen: HashSet<(WireKind, String)> = HashSet::new();

    for ch in changes {
        if ch.kind == ChangeKind::Added || is_test_path(&ch.old_path) || is_doc_path(&ch.old_path) {
            continue;
        }
        let Some(base_src) = repo.read_file_at(base, &ch.old_path) else {
            continue;
        };
        let head_src = if ch.kind == ChangeKind::Deleted {
            String::new()
        } else {
            repo.read_file_at(head, &ch.new_path).unwrap_or_default()
        };

        if is_css_provider(&ch.old_path) {
            for c in sorted_diff(
                &extract_css_defined_classes(&base_src),
                &extract_css_defined_classes(&head_src),
            ) {
                if seen.insert((WireKind::CssClass, c.clone())) {
                    removed.push((WireKind::CssClass, c, ch.old_path.clone()));
                }
            }
            for v in sorted_diff(
                &extract_css_defined_vars(&base_src),
                &extract_css_defined_vars(&head_src),
            ) {
                if seen.insert((WireKind::CssVar, v.clone())) {
                    removed.push((WireKind::CssVar, v, ch.old_path.clone()));
                }
            }
        }
        if is_markup_provider(&ch.old_path) {
            for id in sorted_diff(&extract_html_ids(&base_src), &extract_html_ids(&head_src)) {
                if seen.insert((WireKind::HtmlId, id.clone())) {
                    removed.push((WireKind::HtmlId, id, ch.old_path.clone()));
                }
            }
        }
        if is_testid_provider(&ch.old_path) {
            for tid in sorted_diff(
                &extract_data_testids(&base_src),
                &extract_data_testids(&head_src),
            ) {
                if seen.insert((WireKind::DataTestId, tid.clone())) {
                    removed.push((WireKind::DataTestId, tid, ch.old_path.clone()));
                }
            }
        }
        if is_env_provider(&ch.old_path) {
            for e in sorted_diff(
                &extract_env_definitions(&base_src),
                &extract_env_definitions(&head_src),
            ) {
                if seen.insert((WireKind::EnvVar, e.clone())) {
                    removed.push((WireKind::EnvVar, e, ch.old_path.clone()));
                }
            }
        }
        if is_route_file(&ch.old_path) {
            for r in sorted_diff(
                &extract_api_routes(&base_src),
                &extract_api_routes(&head_src),
            ) {
                if seen.insert((WireKind::ApiRoute, r.clone())) {
                    removed.push((WireKind::ApiRoute, r, ch.old_path.clone()));
                }
            }
        }
    }

    removed
}

fn provider_exists_in_tree(
    repo: &GitRepo,
    rev: &str,
    kind: WireKind,
    raw_token: &str,
    removed_from: &str,
) -> bool {
    match kind {
        WireKind::CssClass => {
            let needle = format!(".{raw_token}");
            repo.grep_fixed_at(rev, &needle).iter().any(|(p, _, line)| {
                is_css_provider(p)
                    && !is_test_path(p)
                    && !is_doc_path(p)
                    && line_defines_css_class(line, raw_token)
            })
        }
        WireKind::CssVar => {
            let needle = format!("{raw_token}:");
            repo.grep_fixed_at(rev, &needle).iter().any(|(p, _, line)| {
                is_css_provider(p)
                    && !is_test_path(p)
                    && !is_doc_path(p)
                    && line_defines_css_var(line, raw_token)
            })
        }
        WireKind::HtmlId => repo
            .grep_fixed_at(rev, raw_token)
            .iter()
            .any(|(p, _, line)| {
                is_markup_provider(p)
                    && !is_test_path(p)
                    && !is_doc_path(p)
                    && line_defines_html_id(line, raw_token)
            }),
        WireKind::DataTestId => repo
            .grep_fixed_at(rev, raw_token)
            .iter()
            .any(|(p, _, line)| {
                is_testid_provider(p)
                    && !is_test_path(p)
                    && !is_doc_path(p)
                    && line_defines_data_testid(line, raw_token)
            }),
        WireKind::EnvVar => repo
            .grep_fixed_at(rev, raw_token)
            .iter()
            .any(|(p, _, line)| {
                is_env_provider(p)
                    && !is_test_path(p)
                    && !is_doc_path(p)
                    && line_defines_env(line, raw_token)
            }),
        WireKind::Metric => repo
            .grep_fixed_at(rev, raw_token)
            .iter()
            .any(|(p, _, line)| {
                is_metric_provider(p)
                    && !is_test_path(p)
                    && !is_doc_path(p)
                    && line_defines_metric(line, raw_token)
            }),
        WireKind::ApiRoute => {
            let removed_is_frontend = is_frontend_file(removed_from);
            let prefix = route_grep_prefix(raw_token);
            repo.grep_fixed_at(rev, prefix).iter().any(|(p, _, line)| {
                !is_test_path(p)
                    && !is_doc_path(p)
                    && is_route_file(p)
                    && is_frontend_file(p) == removed_is_frontend
                    && extract_api_routes(line).contains(raw_token)
            })
        }
    }
}

fn is_new_consumer_for_wire(
    path: &str,
    base_src: &str,
    head_src: &str,
    kind: WireKind,
    raw_token: &str,
    removed_from: &str,
) -> bool {
    let used_after = file_consumes_wire(path, head_src, kind, raw_token, removed_from);
    if !used_after {
        return false;
    }
    !file_consumes_wire(path, base_src, kind, raw_token, removed_from)
}

fn file_consumes_wire(
    path: &str,
    src: &str,
    kind: WireKind,
    raw_token: &str,
    removed_from: &str,
) -> bool {
    if src.is_empty() {
        return false;
    }
    match kind {
        WireKind::CssClass => {
            if is_test_path(path) || !src.contains(raw_token) {
                return false;
            }
            src.lines()
                .any(|line| is_css_class_consumer(path, line, raw_token))
        }
        WireKind::CssVar => {
            if is_test_path(path)
                || is_doc_path(path)
                || path.ends_with(".md")
                || path.ends_with(".txt")
            {
                return false;
            }
            let needle = format!("var({raw_token}");
            if !src.contains(&needle) {
                return false;
            }
            src.lines().any(|line| line_uses_css_var(line, raw_token))
        }
        WireKind::HtmlId => {
            if !src.contains(raw_token) {
                return false;
            }
            src.lines()
                .any(|line| is_html_id_consumer(path, line, raw_token))
        }
        WireKind::DataTestId => {
            if !src.contains(raw_token) {
                return false;
            }
            src.lines()
                .any(|line| is_data_testid_consumer(path, line, raw_token))
        }
        WireKind::EnvVar => {
            if is_test_path(path) || !src.contains(raw_token) {
                return false;
            }
            src.lines()
                .any(|line| is_env_code_consumer(path, line, raw_token))
        }
        WireKind::Metric => {
            if is_test_path(path) || !src.contains(raw_token) {
                return false;
            }
            src.lines()
                .any(|line| is_metric_consumer(path, line, raw_token))
        }
        WireKind::ApiRoute => {
            if is_test_path(path) || !is_route_file(path) {
                return false;
            }
            if is_frontend_file(path) == is_frontend_file(removed_from) {
                return false;
            }
            let prefix = route_grep_prefix(raw_token);
            if !src.contains(prefix) {
                return false;
            }
            extract_api_routes(src).contains(raw_token)
        }
    }
}

fn format_wire_name(kind: WireKind, raw_token: &str) -> String {
    match kind {
        WireKind::CssClass => format!(".{raw_token}"),
        WireKind::HtmlId => format!("#{raw_token}"),
        WireKind::CssVar
        | WireKind::DataTestId
        | WireKind::EnvVar
        | WireKind::Metric
        | WireKind::ApiRoute => raw_token.to_string(),
    }
}

fn dedup_collisions(out: &mut Vec<WorktreeCollision>) {
    let mut seen: HashSet<(WireKind, String, String, String, String)> = HashSet::new();
    out.retain(|c| {
        seen.insert((
            c.kind,
            c.name.clone(),
            c.remover_branch.clone(),
            c.consumer_branch.clone(),
            c.added_in.clone(),
        ))
    });
}

// ============================================================================
// Verification against git tree at `base` and `head`
// ============================================================================

fn verify_snapped_css_class(
    repo: &GitRepo,
    base: &str,
    head: &str,
    cls: &str,
) -> Option<Vec<String>> {
    // 1. Check `head`: if another CSS file still defines `.cls`, it wasn't removed—just moved.
    let head_hits = repo.grep_fixed_at(head, cls);
    let mut head_consumers = Vec::new();
    for (path, ln, line) in &head_hits {
        if is_css_provider(path)
            && !is_test_path(path)
            && !is_doc_path(path)
            && line_defines_css_class(line, cls)
        {
            return None;
        }
        if !is_test_path(path) && is_css_class_consumer(path, line, cls) {
            head_consumers.push(format!("{path}:{ln}"));
        }
    }
    if head_consumers.is_empty() {
        return None;
    }

    // 2. Prove it was a live wire in `base` (at least one consumer used it in `base`).
    let base_hits = repo.grep_fixed_at(base, cls);
    let existed_in_base = base_hits
        .iter()
        .any(|(path, _, line)| !is_test_path(path) && is_css_class_consumer(path, line, cls));
    if !existed_in_base {
        return None;
    }

    head_consumers.truncate(3);
    Some(head_consumers)
}

fn verify_snapped_css_var(
    repo: &GitRepo,
    base: &str,
    head: &str,
    var: &str,
) -> Option<Vec<String>> {
    let def_needle = format!("{var}:");
    let head_defs = repo.grep_fixed_at(head, &def_needle);
    if head_defs.iter().any(|(p, _, line)| {
        is_css_provider(p) && !is_test_path(p) && !is_doc_path(p) && line_defines_css_var(line, var)
    }) {
        return None;
    }

    let use_needle = format!("var({var}");
    let head_uses = repo.grep_fixed_at(head, &use_needle);
    let head_consumers: Vec<String> = head_uses
        .iter()
        .filter(|(p, _, line)| {
            !is_test_path(p)
                && !is_doc_path(p)
                && !p.ends_with(".md")
                && !p.ends_with(".txt")
                && line_uses_css_var(line, var)
        })
        .map(|(p, ln, _)| format!("{p}:{ln}"))
        .take(3)
        .collect();
    if head_consumers.is_empty() {
        return None;
    }

    let base_uses = repo.grep_fixed_at(base, &use_needle);
    if !base_uses.iter().any(|(p, _, line)| {
        !is_test_path(p)
            && !is_doc_path(p)
            && !p.ends_with(".md")
            && !p.ends_with(".txt")
            && line_uses_css_var(line, var)
    }) {
        return None;
    }
    Some(head_consumers)
}

fn verify_snapped_html_id(repo: &GitRepo, base: &str, head: &str, id: &str) -> Option<Vec<String>> {
    let head_hits = repo.grep_fixed_at(head, id);
    let mut head_consumers = Vec::new();
    for (p, ln, line) in &head_hits {
        if is_markup_provider(p)
            && !is_test_path(p)
            && !is_doc_path(p)
            && line_defines_html_id(line, id)
        {
            return None;
        }
        if is_html_id_consumer(p, line, id) {
            head_consumers.push(format!("{p}:{ln}"));
        }
    }
    if head_consumers.is_empty() {
        return None;
    }

    let base_hits = repo.grep_fixed_at(base, id);
    let existed_in_base = base_hits
        .iter()
        .any(|(p, _, line)| is_html_id_consumer(p, line, id));
    if !existed_in_base {
        return None;
    }
    head_consumers.truncate(3);
    Some(head_consumers)
}

fn verify_snapped_data_testid(
    repo: &GitRepo,
    base: &str,
    head: &str,
    tid: &str,
) -> Option<Vec<String>> {
    let head_hits = repo.grep_fixed_at(head, tid);
    let mut head_consumers = Vec::new();
    for (p, ln, line) in &head_hits {
        if is_testid_provider(p)
            && !is_test_path(p)
            && !is_doc_path(p)
            && line_defines_data_testid(line, tid)
        {
            return None;
        }
        if is_data_testid_consumer(p, line, tid) {
            head_consumers.push(format!("{p}:{ln}"));
        }
    }
    if head_consumers.is_empty() {
        return None;
    }

    let base_hits = repo.grep_fixed_at(base, tid);
    let existed_in_base = base_hits
        .iter()
        .any(|(p, _, line)| is_data_testid_consumer(p, line, tid));
    if !existed_in_base {
        return None;
    }
    head_consumers.truncate(3);
    Some(head_consumers)
}

fn verify_snapped_env_var(
    repo: &GitRepo,
    base: &str,
    head: &str,
    key: &str,
) -> Option<Vec<String>> {
    let head_hits = repo.grep_fixed_at(head, key);
    let mut head_consumers = Vec::new();
    for (p, ln, line) in &head_hits {
        if is_env_provider(p) && !is_test_path(p) && !is_doc_path(p) && line_defines_env(line, key)
        {
            return None; // Still defined in another config/deploy file.
        }
        if !is_test_path(p) && is_env_code_consumer(p, line, key) {
            head_consumers.push(format!("{p}:{ln}"));
        }
    }
    if head_consumers.is_empty() {
        return None;
    }

    let base_hits = repo.grep_fixed_at(base, key);
    let existed_in_base = base_hits
        .iter()
        .any(|(p, _, line)| !is_test_path(p) && is_env_code_consumer(p, line, key));
    if !existed_in_base {
        return None;
    }
    head_consumers.truncate(3);
    Some(head_consumers)
}

fn verify_snapped_metric(
    repo: &GitRepo,
    base: &str,
    head: &str,
    metric: &str,
) -> Option<Vec<String>> {
    let head_hits = repo.grep_fixed_at(head, metric);
    let mut head_consumers = Vec::new();
    for (p, ln, line) in &head_hits {
        if is_metric_provider(p)
            && !is_test_path(p)
            && !is_doc_path(p)
            && line_defines_metric(line, metric)
        {
            return None; // Still defined in another code file.
        }
        if !is_test_path(p) && is_metric_consumer(p, line, metric) {
            head_consumers.push(format!("{p}:{ln}"));
        }
    }
    if head_consumers.is_empty() {
        return None;
    }

    let base_hits = repo.grep_fixed_at(base, metric);
    let existed_in_base = base_hits
        .iter()
        .any(|(p, _, line)| !is_test_path(p) && is_metric_consumer(p, line, metric));
    if !existed_in_base {
        return None;
    }
    head_consumers.truncate(3);
    Some(head_consumers)
}

fn verify_snapped_api_route(
    repo: &GitRepo,
    base: &str,
    head: &str,
    removed_from: &str,
    route: &str,
) -> Option<Vec<String>> {
    let removed_is_frontend = is_frontend_file(removed_from);
    let prefix = route_grep_prefix(route);
    let head_hits = repo.grep_fixed_at(head, prefix);

    // If another file on the *same* side (backend vs frontend) still defines this route, it moved cleanly.
    let same_side_in_head = head_hits.iter().any(|(p, _, line)| {
        !is_test_path(p)
            && !is_doc_path(p)
            && is_route_file(p)
            && is_frontend_file(p) == removed_is_frontend
            && extract_api_routes(line).contains(route)
    });
    if same_side_in_head {
        return None;
    }

    // Must be referenced on the *opposite* side (backend <-> frontend) in BOTH base and head!
    let head_other_side: Vec<String> = head_hits
        .iter()
        .filter(|(p, _, line)| {
            !is_test_path(p)
                && !is_doc_path(p)
                && is_route_file(p)
                && is_frontend_file(p) != removed_is_frontend
                && extract_api_routes(line).contains(route)
        })
        .map(|(p, ln, _)| format!("{p}:{ln}"))
        .take(3)
        .collect();
    if head_other_side.is_empty() {
        return None;
    }

    let base_hits = repo.grep_fixed_at(base, prefix);
    let base_other_side = base_hits.iter().any(|(p, _, line)| {
        !is_test_path(p)
            && !is_doc_path(p)
            && is_route_file(p)
            && is_frontend_file(p) != removed_is_frontend
            && extract_api_routes(line).contains(route)
    });
    if !base_other_side {
        return None;
    }
    Some(head_other_side)
}

// ============================================================================
// Lightweight extractors & file-role classifiers
// ============================================================================

fn is_css_provider(path: &str) -> bool {
    path.ends_with(".css")
}

fn is_markup_provider(path: &str) -> bool {
    path.ends_with(".html")
        || path.ends_with(".htm")
        || path.ends_with(".jsx")
        || path.ends_with(".tsx")
        || path.ends_with(".vue")
        || path.ends_with(".svelte")
        || path.ends_with(".rs")
        || path.ends_with(".tmpl")
        || path.ends_with(".hbs")
        || path.ends_with(".jinja")
        || path.ends_with(".j2")
}

fn is_testid_provider(path: &str) -> bool {
    is_markup_provider(path)
        || path.ends_with(".js")
        || path.ends_with(".ts")
        || path.ends_with(".mjs")
        || path.ends_with(".cjs")
}

fn strip_template_ext(lower: &str) -> &str {
    lower
        .strip_suffix(".in")
        .or_else(|| lower.strip_suffix(".tmpl"))
        .or_else(|| lower.strip_suffix(".tpl"))
        .unwrap_or(lower)
}

fn is_env_provider(path: &str) -> bool {
    let norm = norm_slashes(path);
    let lower_full = norm.to_ascii_lowercase();
    let lower = strip_template_ext(&lower_full);
    let base = lower.rsplit('/').next().unwrap_or(lower);
    base == ".env"
        || base.starts_with(".env.")
        || base.ends_with(".env")
        || base == ".envrc"
        || lower.ends_with(".yml")
        || lower.ends_with(".yaml")
        || lower.starts_with("deploy/")
        || lower.contains("/deploy/")
        || base == "makefile"
        || lower.ends_with(".mk")
        || lower.ends_with(".sh")
        || lower.ends_with(".bash")
        || lower.ends_with(".service")
        || lower.ends_with(".conf")
        || base == "dockerfile"
        || base.starts_with("dockerfile.")
        || lower.ends_with(".dockerfile")
}

fn is_metric_provider(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".rs")
        || lower.ends_with(".go")
        || lower.ends_with(".py")
        || lower.ends_with(".ts")
        || lower.ends_with(".js")
}

fn is_metric_consumer_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    lower.ends_with(".json")
        || lower.ends_with(".yml")
        || lower.ends_with(".yaml")
        || lower.ends_with(".sh")
        || lower.ends_with(".bash")
        || lower.ends_with(".promql")
        || (lower.ends_with(".md")
            && (base.contains("metric")
                || base.contains("prom")
                || base.contains("observ")
                || base.contains("monitor")
                || base.contains("alert")))
}

fn is_route_file(path: &str) -> bool {
    path.ends_with(".rs")
        || path.ends_with(".py")
        || path.ends_with(".go")
        || path.ends_with(".js")
        || path.ends_with(".ts")
        || path.ends_with(".jsx")
        || path.ends_with(".tsx")
        || path.ends_with(".mjs")
        || path.ends_with(".cjs")
        || path.ends_with(".html")
        || path.ends_with(".htm")
        || path.ends_with(".vue")
        || path.ends_with(".svelte")
}

fn is_frontend_file(path: &str) -> bool {
    if path.ends_with(".jsx")
        || path.ends_with(".tsx")
        || path.ends_with(".html")
        || path.ends_with(".htm")
        || path.ends_with(".vue")
        || path.ends_with(".svelte")
    {
        return true;
    }
    if path.ends_with(".js")
        || path.ends_with(".ts")
        || path.ends_with(".mjs")
        || path.ends_with(".cjs")
    {
        let norm = norm_slashes(path);
        let lower = norm.to_ascii_lowercase();
        let is_explicit_backend = lower.starts_with("server/")
            || lower.contains("/server/")
            || lower.starts_with("backend/")
            || lower.contains("/backend/");
        return !is_explicit_backend;
    }
    false
}

fn is_doc_path(path: &str) -> bool {
    let norm = norm_slashes(path);
    let lower = norm.to_ascii_lowercase();
    lower.starts_with("docs/")
        || lower.contains("/docs/")
        || lower.starts_with("examples/")
        || lower.contains("/examples/")
        || lower.starts_with("example/")
        || lower.contains("/example/")
}

fn is_css_class_consumer_ext(path: &str) -> bool {
    path.ends_with(".html")
        || path.ends_with(".htm")
        || path.ends_with(".js")
        || path.ends_with(".ts")
        || path.ends_with(".jsx")
        || path.ends_with(".tsx")
        || path.ends_with(".mjs")
        || path.ends_with(".cjs")
        || path.ends_with(".vue")
        || path.ends_with(".svelte")
        || path.ends_with(".rs")
        || path.ends_with(".py")
        || path.ends_with(".go")
        || path.ends_with(".tmpl")
}

/// Extracts `.class-name` selectors from CSS (skipping comments, quoted strings, and `{ ... }` declaration bodies).
fn extract_css_defined_classes(css: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let bytes = css.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut in_decl_block = false;
    let mut brace_depth = 0i32;
    let mut at_rule_depths: Vec<i32> = Vec::new();

    while i < len {
        // Skip CSS comments `/* ... */`
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        // Skip quoted strings `"..."` / `'...'` (e.g. attribute selectors `[href="a.foo"]`)
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            while i < len && bytes[i] != q {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                i += 1;
            }
            i = (i + 1).min(len);
            continue;
        }
        // Track `@media` / `@supports` / `@layer` / `@container` / `@scope` blocks whose `{` opens nested selectors.
        if bytes[i] == b'@' && !in_decl_block {
            let start = i + 1;
            let mut j = start;
            while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-') {
                j += 1;
            }
            let kw = &css[start..j];
            if matches!(kw, "media" | "supports" | "layer" | "container" | "scope") {
                while j < len && bytes[j] != b'{' && bytes[j] != b';' {
                    j += 1;
                }
                if j < len && bytes[j] == b'{' {
                    brace_depth += 1;
                    at_rule_depths.push(brace_depth);
                    i = j + 1;
                    continue;
                }
            }
        }
        if bytes[i] == b'{' {
            brace_depth += 1;
            in_decl_block = true;
            i += 1;
            continue;
        }
        if bytes[i] == b'}' {
            if at_rule_depths.last() == Some(&brace_depth) {
                at_rule_depths.pop();
            }
            brace_depth = (brace_depth - 1).max(0);
            in_decl_block = brace_depth > at_rule_depths.last().copied().unwrap_or(0);
            i += 1;
            continue;
        }
        if !in_decl_block && bytes[i] == b'.' {
            let start = i + 1;
            if start < len && (bytes[start].is_ascii_alphabetic() || bytes[start] == b'_') {
                let mut j = start;
                while j < len
                    && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-' || bytes[j] == b'_')
                {
                    j += 1;
                }
                let name = &css[start..j];
                if name.len() >= 3 && !is_common_file_ext(name) {
                    out.insert(name.to_string());
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn line_defines_css_class(line: &str, cls: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.starts_with("/*") || trimmed.starts_with('*') || trimmed.starts_with("//") {
        return false;
    }
    let needle = format!(".{cls}");
    let mut pos = 0;
    while let Some(rel) = line[pos..].find(&needle) {
        let idx = pos + rel;
        let after = idx + needle.len();
        let next_ok = line
            .as_bytes()
            .get(after)
            .map(|&b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
            .unwrap_or(true);
        let before = &line[..idx];
        // Reject CSS declaration values (`background: url(a.foo)`), while allowing pseudo-selectors
        // like `:not(.foo)` or `.btn:hover .foo`.
        let looks_like_prop_value = before.contains(": ") || before.contains("url(");
        if next_ok && !looks_like_prop_value {
            return true;
        }
        pos = idx + 1;
    }
    false
}

fn is_css_class_consumer(path: &str, line: &str, cls: &str) -> bool {
    if is_css_provider(path) || path.ends_with(".md") || path.ends_with(".txt") || is_doc_path(path)
    {
        return false;
    }
    if !is_css_class_consumer_ext(path) {
        return false;
    }
    if !contains_css_token(line, cls) {
        return false;
    }
    // Strictly match ONLY inside class attributes (`class="..."`, `className="..."`,
    // `className={...}` string literals), `classList.*("...")`, `getElementsByClassName("...")`,
    // or quoted `.cls` CSS selector strings — never bare words in JSX text or sibling props!
    let mut found = HashSet::new();
    extract_consumed_css_classes_from_line(path, line, &mut found);
    found.contains(cls)
}

/// Calls `f` for every string/template literal (`"..."`, `'...'`, `` `...` ``) in `line`.
fn for_each_quoted_literal<'a>(line: &'a str, mut f: impl FnMut(&'a str)) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let q = bytes[i];
        if q == b'"' || q == b'\'' || q == b'`' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() && bytes[i] != q {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                i += 1;
            }
            f(&line[start..i.min(bytes.len())]);
        }
        i += 1;
    }
}

/// Calls `f` for every CSS selector token starting with `sigil` (`.` or `#`) inside `lit`
/// in valid selector boundary position.
fn for_each_prefixed_selector<'a>(
    lit: &'a str,
    sigil: u8,
    allow_close_bracket: bool,
    mut f: impl FnMut(&'a str),
) {
    let lb = lit.as_bytes();
    let mut j = 0;
    while j + 1 < lb.len() {
        if lb[j] == sigil
            && (j == 0
                || matches!(lb[j - 1], b' ' | b'\t' | b',' | b'>' | b'+' | b'~' | b'(')
                || (allow_close_bracket && lb[j - 1] == b']'))
            && (lb[j + 1].is_ascii_alphabetic() || lb[j + 1] == b'_')
        {
            let start = j + 1;
            let mut end = start;
            while end < lb.len()
                && (lb[end].is_ascii_alphanumeric() || lb[end] == b'-' || lb[end] == b'_')
            {
                end += 1;
            }
            f(&lit[start..end]);
            j = end;
            continue;
        }
        j += 1;
    }
}

fn has_explicit_dom_selector_call(line: &str) -> bool {
    line.contains("querySelector")
        || line.contains("locator(")
        || line.contains("closest(")
        || line.contains("matches(")
        || line.contains("cy.get(")
        || line.contains("$(")
}

fn extract_css_defined_vars(css: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let bytes = css.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i + 2 < len {
        // Skip CSS comments `/* ... */`
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        if bytes[i] == b'-' && bytes[i + 1] == b'-' && bytes[i + 2].is_ascii_alphabetic() {
            let before_ok = i == 0
                || !matches!(
                    bytes[i - 1],
                    b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_'
                );
            let start = i;
            let mut j = i + 2;
            while j < len
                && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-' || bytes[j] == b'_')
            {
                j += 1;
            }
            if before_ok {
                let mut k = j;
                while k < len && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < len && bytes[k] == b':' {
                    let name = &css[start..j];
                    if name.len() >= 4 {
                        out.insert(name.to_string());
                    }
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }
    out
}

fn line_defines_css_var(line: &str, var: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.starts_with("/*") || trimmed.starts_with('*') || trimmed.starts_with("//") {
        return false;
    }
    let needle = format!("{var}:");
    let mut pos = 0;
    while let Some(rel) = line[pos..].find(&needle) {
        let idx = pos + rel;
        let before_ok = idx == 0
            || !matches!(
                line.as_bytes()[idx - 1],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_'
            );
        if before_ok {
            return true;
        }
        pos = idx + 1;
    }
    false
}

fn line_uses_css_var(line: &str, var: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.starts_with("/*") || trimmed.starts_with('*') || trimmed.starts_with("//") {
        return false;
    }
    let needle = format!("var({var}");
    let mut pos = 0;
    while let Some(rel) = line[pos..].find(&needle) {
        let idx = pos + rel;
        let after = idx + needle.len();
        let after_ok = line
            .as_bytes()
            .get(after)
            .map(|&b| b == b')' || b == b',' || b.is_ascii_whitespace())
            .unwrap_or(false);
        if after_ok {
            return true;
        }
        pos = idx + 1;
    }
    false
}

fn extract_html_ids(src: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for (pat, end_pat) in [("id=\"", "\""), ("id='", "'"), ("id=\\\"", "\\\"")] {
        let mut offset = 0;
        while let Some(rel) = src[offset..].find(pat) {
            let idx = offset + rel;
            let ok_prefix =
                idx == 0 || matches!(src.as_bytes()[idx - 1], b' ' | b'\t' | b'\n' | b'\r' | b'<');
            // Reject `let id="foo"`, `const id="foo"`, `var id="foo"`
            let before_slice = &src[..idx];
            let looks_like_binding = before_slice.ends_with("let ")
                || before_slice.ends_with("const ")
                || before_slice.ends_with("var ")
                || before_slice.ends_with("mut ");
            let val_start = idx + pat.len();
            if let Some(end_rel) = src[val_start..].find(end_pat) {
                let val = &src[val_start..val_start + end_rel];
                if ok_prefix
                    && !looks_like_binding
                    && val.len() >= 3
                    && val
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    out.insert(val.to_string());
                }
                offset = val_start + end_rel + end_pat.len();
            } else {
                break;
            }
        }
    }
    out
}

fn line_defines_html_id(line: &str, id: &str) -> bool {
    extract_html_ids(line).contains(id)
}

fn is_html_id_consumer(path: &str, line: &str, id: &str) -> bool {
    if is_doc_path(path) || path.ends_with(".md") || path.ends_with(".txt") {
        return false;
    }
    let trimmed = line.trim();
    if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('#') {
        return false;
    }
    if path.ends_with(".js")
        || path.ends_with(".ts")
        || path.ends_with(".jsx")
        || path.ends_with(".tsx")
        || path.ends_with(".mjs")
        || path.ends_with(".cjs")
    {
        if line.contains(&format!("getElementById(\"{id}\")"))
            || line.contains(&format!("getElementById('{id}')"))
            || line.contains(&format!("getElementById(`{id}`"))
        {
            return true;
        }
        return contains_quoted_hash_selector(line, id);
    }
    if is_css_provider(path) {
        return line_uses_css_id_selector(line, id);
    }
    if path.ends_with(".py") {
        return line.contains(&format!("locator(\"#{id}\")"))
            || line.contains(&format!("locator('#{id}')"))
            || line.contains(&format!("By.ID, \"{id}\""))
            || line.contains(&format!("By.ID, '{id}'"))
            || line.contains(&format!("css_selector(\"#{id}\")"))
            || line.contains(&format!("css_selector('#{id}')"));
    }
    false
}

fn contains_quoted_hash_selector(line: &str, id: &str) -> bool {
    let needle = format!("#{id}");
    if !line.contains(&needle) {
        return false;
    }
    // Guard against 3- or 6-char hex color literals (e.g. `"#fff"`, `"#abcdef"`) unless
    // explicitly inside a DOM selector call.
    if !has_explicit_dom_selector_call(line) && is_hex_color_token(id) {
        return false;
    }

    let mut found = false;
    for_each_quoted_literal(line, |lit| {
        if !found {
            for_each_prefixed_selector(lit, b'#', false, |tok| {
                if tok == id {
                    found = true;
                }
            });
        }
    });
    found
}

fn line_uses_css_id_selector(line: &str, id: &str) -> bool {
    let needle = format!("#{id}");
    let mut pos = 0;
    while let Some(rel) = line[pos..].find(&needle) {
        let idx = pos + rel;
        let before = &line[..idx];
        let after = idx + needle.len();
        let after_ok = line
            .as_bytes()
            .get(after)
            .map(|&b| !matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_'))
            .unwrap_or(true);
        // Must not be a CSS color value after `:`
        if after_ok && !before.contains(": ") && !(before.contains(':') && is_hex_color_token(id)) {
            return true;
        }
        pos = idx + 1;
    }
    false
}

fn is_hex_color_token(s: &str) -> bool {
    matches!(s.len(), 3 | 4 | 6 | 8) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn extract_data_testids(src: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for (pat, end_pat) in [
        ("data-testid=\"", "\""),
        ("data-testid='", "'"),
        ("data-testid=\\\"", "\\\""),
    ] {
        let mut offset = 0;
        while let Some(rel) = src[offset..].find(pat) {
            let idx = offset + rel;
            let before_ok =
                idx == 0 || matches!(src.as_bytes()[idx - 1], b' ' | b'\t' | b'\n' | b'\r' | b'<');
            let val_start = idx + pat.len();
            if let Some(end_rel) = src[val_start..].find(end_pat) {
                let val = &src[val_start..val_start + end_rel];
                if before_ok
                    && val.len() >= 2
                    && val.bytes().all(|b| {
                        b.is_ascii_alphanumeric()
                            || b == b'-'
                            || b == b'_'
                            || b == b'.'
                            || b == b':'
                    })
                {
                    out.insert(val.to_string());
                }
                offset = val_start + end_rel + end_pat.len();
            } else {
                break;
            }
        }
    }
    out
}

fn line_defines_data_testid(line: &str, tid: &str) -> bool {
    extract_data_testids(line).contains(tid)
}

fn is_data_testid_consumer(path: &str, line: &str, tid: &str) -> bool {
    if is_doc_path(path) || path.ends_with(".md") || path.ends_with(".txt") {
        return false;
    }
    let trimmed = line.trim();
    if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('#') {
        return false;
    }
    if !line.contains(tid) {
        return false;
    }
    // Testing Library / Playwright / Cypress / CSS attribute selectors
    let attr_selector = line.contains(&format!("[data-testid=\"{tid}\"]"))
        || line.contains(&format!("[data-testid='{tid}']"))
        || line.contains(&format!("[data-testid={tid}]"))
        || line.contains(&format!("data-testid=\\\"{tid}\\\""));
    if attr_selector {
        return true;
    }

    let testid_call = (line.contains("ByTestId(") || line.contains("by_test_id("))
        && (line.contains(&format!("\"{tid}\""))
            || line.contains(&format!("'{tid}'"))
            || line.contains(&format!("`{tid}`")));
    if testid_call {
        return true;
    }

    // Inside dedicated test files, asserting on `data-testid="<tid>"` directly is also a consumer.
    if is_test_path(path)
        && (line.contains(&format!("data-testid=\"{tid}\""))
            || line.contains(&format!("data-testid='{tid}'")))
    {
        return true;
    }

    false
}

fn extract_env_definitions(src: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for line in src.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        // Structured YAML env entry: `- name: APP_PORT` or `name: APP_PORT`
        let stripped_dash = t.strip_prefix("- ").unwrap_or(t).trim_start();
        if let Some(rest) = stripped_dash.strip_prefix("name:") {
            let val = rest.trim().trim_matches(['"', '\'']);
            if val.contains('_') && is_valid_env_key(val) {
                out.insert(val.to_string());
                continue;
            }
        }
        // Shell default assignment `${APP_PORT:=8080}`
        extract_shell_default_assign_envs(t, &mut out);

        let t = t
            .strip_prefix("export ")
            .or_else(|| t.strip_prefix("ENV "))
            .or_else(|| t.strip_prefix("ARG "))
            .unwrap_or(t)
            .trim_start();
        if let Some((lhs, _)) = t.split_once('=').or_else(|| t.split_once(':')) {
            let key = lhs
                .trim()
                .trim_start_matches("- ")
                .trim_matches(['"', '\'']);
            if is_valid_env_key(key) {
                out.insert(key.to_string());
            }
        } else if let Some((lhs, _)) = t.split_once(char::is_whitespace) {
            // Dockerfile `ENV FOO_BAR value`
            let key = lhs.trim().trim_matches(['"', '\'']);
            if is_valid_env_key(key) {
                out.insert(key.to_string());
            }
        }
    }
    out
}

fn extract_shell_default_assign_envs(line: &str, out: &mut HashSet<String>) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'$' && bytes[i + 1] == b'{' {
            let start = i + 2;
            let mut end = start;
            while end < bytes.len()
                && (bytes[end].is_ascii_uppercase()
                    || bytes[end].is_ascii_digit()
                    || bytes[end] == b'_')
            {
                end += 1;
            }
            if end + 1 < bytes.len()
                && ((bytes[end] == b':' && bytes[end + 1] == b'=') || bytes[end] == b'=')
            {
                let key = &line[start..end];
                if key.contains('_') && is_valid_env_key(key) {
                    out.insert(key.to_string());
                }
            }
            i = end.max(start);
        } else {
            i += 1;
        }
    }
}

fn line_defines_env(line: &str, key: &str) -> bool {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return false;
    }
    let stripped_dash = t.strip_prefix("- ").unwrap_or(t).trim_start();
    if let Some(rest) = stripped_dash.strip_prefix("name:") {
        if rest.trim().trim_matches(['"', '\'']) == key {
            return true;
        }
    }
    if t.contains(&format!("${{{key}:=")) || t.contains(&format!("${{{key}=")) {
        return true;
    }
    let t = t
        .strip_prefix("export ")
        .or_else(|| t.strip_prefix("ENV "))
        .or_else(|| t.strip_prefix("ARG "))
        .unwrap_or(t)
        .trim_start();
    t.starts_with(&format!("{key}="))
        || t.starts_with(&format!("{key}:"))
        || t.starts_with(&format!("{key} "))
        || t.starts_with(&format!("- {key}="))
        || t.starts_with(&format!("- {key}:"))
        || t.starts_with(&format!("\"{key}\":"))
        || t.starts_with(&format!("'{key}':"))
}

fn is_env_code_consumer(path: &str, line: &str, key: &str) -> bool {
    if is_doc_path(path) || path.ends_with(".md") || path.ends_with(".txt") {
        return false;
    }
    let trimmed = line.trim();
    if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("/*") {
        return false;
    }
    if path.ends_with(".rs") {
        let lower = line.to_ascii_lowercase();
        return (line.contains("var(")
            || line.contains("var_os(")
            || line.contains("env!(")
            || line.contains("option_env!(")
            || lower.contains("env"))
            && line.contains(&format!("\"{key}\""));
    }
    if path.ends_with(".py") {
        return (line.contains("environ") || line.contains("getenv"))
            && (line.contains(&format!("\"{key}\"")) || line.contains(&format!("'{key}'")));
    }
    if path.ends_with(".js")
        || path.ends_with(".ts")
        || path.ends_with(".jsx")
        || path.ends_with(".tsx")
        || path.ends_with(".mjs")
        || path.ends_with(".cjs")
    {
        return contains_env_member(line, "process.env.", key)
            || contains_env_member(line, "import.meta.env.", key)
            || line.contains(&format!("process.env[\"{key}\"]"))
            || line.contains(&format!("process.env['{key}']"))
            || line.contains(&format!("Deno.env.get(\"{key}\")"))
            || line.contains(&format!("Deno.env.get('{key}')"));
    }
    if path.ends_with(".go") {
        return (line.contains("Getenv(")
            || line.contains("LookupEnv(")
            || line.contains("ExpandEnv("))
            && (line.contains(&format!("\"{key}\"")) || line.contains(&format!("`{key}`")));
    }
    if is_shell_or_template_env_consumer_ext(path) {
        return line_consumes_shell_env(line, key);
    }
    false
}

fn is_shell_or_template_env_consumer_ext(path: &str) -> bool {
    let lower_full = path.to_ascii_lowercase();
    let lower = strip_template_ext(&lower_full);
    let base = lower.rsplit('/').next().unwrap_or(lower);
    lower.ends_with(".sh")
        || lower.ends_with(".bash")
        || lower.ends_with(".yml")
        || lower.ends_with(".yaml")
        || lower.ends_with(".service")
        || lower.ends_with(".conf")
        || lower.ends_with(".mk")
        || base == "makefile"
}

fn line_consumes_shell_env(line: &str, key: &str) -> bool {
    // Match `$KEY`, `${KEY}`, `${KEY:-...}`, `${KEY:?...}`, `${KEY:+...}`, `$(KEY)`
    // but NOT pure default assignment `${KEY:=...}` alone.
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'$' {
            let (brace, start) = match bytes[i + 1] {
                b'{' => (Some(b'}'), i + 2),
                b'(' => (Some(b')'), i + 2),
                _ => (None, i + 1),
            };
            if line[start..].starts_with(key) {
                let end = start + key.len();
                let next = bytes.get(end).copied();
                let boundary_ok = match brace {
                    Some(b'}') => {
                        matches!(
                            next,
                            Some(b'}' | b':' | b'-' | b'+' | b'?' | b'#' | b'%' | b'/')
                        ) && !(next == Some(b':') && bytes.get(end + 1) == Some(&b'='))
                    }
                    Some(b')') => next == Some(b')'),
                    _ => !next
                        .map(|b| b.is_ascii_alphanumeric() || b == b'_')
                        .unwrap_or(false),
                };
                if boundary_ok {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn contains_env_member(line: &str, prefix: &str, key: &str) -> bool {
    let needle = format!("{prefix}{key}");
    let mut pos = 0;
    while let Some(rel) = line[pos..].find(&needle) {
        let idx = pos + rel;
        let after = idx + needle.len();
        let after_ok = line
            .as_bytes()
            .get(after)
            .map(|&b| !matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_'))
            .unwrap_or(true);
        if after_ok {
            return true;
        }
        pos = idx + 1;
    }
    false
}

fn is_valid_env_key(key: &str) -> bool {
    if key.len() < 5 || !key.contains('_') {
        return false;
    }
    let bytes = key.as_bytes();
    if !bytes[0].is_ascii_uppercase() {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
    {
        return false;
    }
    !matches!(
        key,
        "LD_LIBRARY_PATH"
            | "DYLD_LIBRARY_PATH"
            | "RUST_LOG"
            | "RUST_BACKTRACE"
            | "NODE_ENV"
            | "CI_COMMIT_SHA"
    ) && !key.starts_with("CARGO_")
        && !key.starts_with("GITHUB_")
}

/// Extracts normalized API routes from string & template literals (`"..."`, `'...'`, `` `...` ``).
///
/// Normalizes route path parameters (`:id`, `{id}`, `{id:type}`, `<id>`, `${expr}`) -> `{}`
/// when safe (requiring at least 2 static segments on parameterized routes to prevent false positives).
fn extract_api_routes(src: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let q = bytes[i];
        if q == b'"' || q == b'\'' || q == b'`' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() && bytes[i] != q && bytes[i] != b'\n' {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                i += 1;
            }
            if i < bytes.len() && bytes[i] == q {
                let lit = &src[start..i];
                if let Some(norm) = normalize_api_route(lit) {
                    out.insert(norm);
                }
            }
        }
        i += 1;
    }
    out
}

fn normalize_api_route(lit: &str) -> Option<String> {
    if !ROUTE_PREFIXES.iter().any(|p| lit.starts_with(p)) {
        return None;
    }
    let clean = lit
        .split(['?', '#'])
        .next()
        .unwrap_or(lit)
        .trim_end_matches('/');
    if clean.len() < 5
        || clean.contains(' ')
        || clean.contains('\t')
        || clean.contains('*')
        || clean.contains('\\')
    {
        return None;
    }

    let mut out_segs: Vec<&str> = Vec::new();
    let mut static_count = 0usize;
    let mut has_param = false;

    for seg in clean.split('/').skip(1) {
        if seg.is_empty() {
            return None;
        }
        if is_route_param_segment(seg) {
            out_segs.push("{}");
            has_param = true;
        } else {
            if seg.contains('{')
                || seg.contains('}')
                || seg.contains(':')
                || seg.contains('$')
                || seg.contains('<')
                || seg.contains('>')
            {
                return None;
            }
            out_segs.push(seg);
            static_count += 1;
        }
    }

    if out_segs.is_empty() {
        return None;
    }
    // Parameterized routes must have at least 2 static segments (e.g. `/api/users/{}`),
    // preventing overly generic patterns like `/api/{}` from causing false positives.
    if has_param && static_count < 2 {
        return None;
    }

    let normalized = format!("/{}", out_segs.join("/"));
    if normalized.len() >= 5 {
        Some(normalized)
    } else {
        None
    }
}

fn is_route_param_segment(seg: &str) -> bool {
    // Express / Axum 0.7 / Gin / Chi: `:id`, `:user_id`
    if let Some(rest) = seg.strip_prefix(':') {
        return !rest.is_empty()
            && (rest.as_bytes()[0].is_ascii_alphabetic() || rest.as_bytes()[0] == b'_')
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    }
    // JS/TS template interpolation: `${id}`, `${user.id}`
    if let Some(inner) = seg.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        return !inner.is_empty() && !inner.contains('{') && !inner.contains('}');
    }
    // Axum 0.8 / FastAPI / Go 1.22 / OpenAPI: `{id}`, `{id:\d+}`
    if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        return !inner.is_empty() && !inner.contains('{') && !inner.contains('}');
    }
    // Flask / Django: `<id>`, `<int:id>`
    if let Some(inner) = seg.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
        return !inner.is_empty() && !inner.contains('<') && !inner.contains('>');
    }
    false
}

/// Static prefix used with `git grep -F` to locate candidate lines for a (possibly parameterized) route.
fn route_grep_prefix(route: &str) -> &str {
    if let Some(idx) = route.find("/{}") {
        &route[..idx + 1]
    } else {
        route
    }
}

// ============================================================================
// Consumer-side extractors (used by `analyze_impact`)
// ============================================================================

fn extract_consumed_css_vars(src: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut pos = 0;
    while let Some(rel) = src[pos..].find("var(--") {
        let start = pos + rel + 4; // points at `--`
        let mut j = start + 2;
        while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-' || bytes[j] == b'_')
        {
            j += 1;
        }
        let name = &src[start..j];
        let end_ok = bytes
            .get(j)
            .map(|&b| b == b')' || b == b',' || b.is_ascii_whitespace())
            .unwrap_or(false);
        if name.len() >= 4 && end_ok {
            out.insert(name.to_string());
        }
        pos = j.max(pos + rel + 4);
    }
    out
}

fn extract_consumed_css_classes(path: &str, src: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for line in src.lines() {
        extract_consumed_css_classes_from_line(path, line, &mut out);
    }
    out
}

fn extract_consumed_css_classes_from_line(path: &str, line: &str, out: &mut HashSet<String>) {
    let trimmed = line.trim();
    if trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with("<!--")
    {
        return;
    }
    // 1. Static attribute strings: class="..." / className="..." / class=\"...\"
    for marker in [
        "class=\"",
        "class='",
        "class=\\\"",
        "className=\"",
        "className='",
    ] {
        let quote = if marker.ends_with('\'') { '\'' } else { '"' };
        let mut offset = 0;
        while let Some(rel) = line[offset..].find(marker) {
            let start = offset + rel + marker.len();
            if let Some(end_rel) = line[start..].find(quote) {
                let val = &line[start..start + end_rel];
                for tok in val.split_whitespace() {
                    let clean = tok.trim_end_matches('\\');
                    if is_valid_css_ident(clean) {
                        out.insert(clean.to_string());
                    }
                }
                offset = start + end_rel + 1;
            } else {
                break;
            }
        }
    }
    // 2. JSX dynamic class expression: `className={...}` / `class={...}` — ONLY inspect
    //    quoted string/template chunks inside the balanced `{...}` expression, NEVER JSX text
    //    or sibling props outside the braces!
    for marker in ["className={", "class={"] {
        let mut offset = 0;
        while let Some(rel) = line[offset..].find(marker) {
            let expr_start = offset + rel + marker.len();
            let bytes = line.as_bytes();
            let mut depth = 1i32;
            let mut i = expr_start;
            let mut in_quote: Option<u8> = None;
            while i < bytes.len() && depth > 0 {
                let b = bytes[i];
                if let Some(q) = in_quote {
                    if b == b'\\' {
                        i += 2;
                        continue;
                    }
                    if b == q {
                        in_quote = None;
                    }
                } else {
                    match b {
                        b'"' | b'\'' | b'`' => in_quote = Some(b),
                        b'{' => depth += 1,
                        b'}' => depth -= 1,
                        _ => {}
                    }
                }
                i += 1;
            }
            let expr_end = if depth == 0 { i - 1 } else { bytes.len() };
            let expr = &line[expr_start..expr_end];
            extract_class_tokens_from_jsx_expr(expr, out);
            offset = i;
        }
    }
    // 3. classList.add/remove/toggle/contains/replace("foo") & getElementsByClassName("foo")
    if line.contains("classList.") {
        extract_quoted_ident_args(line, "classList.", out);
    }
    if line.contains("getElementsByClassName") {
        extract_quoted_ident_args(line, "getElementsByClassName", out);
    }
    // 4. querySelector(".foo") / closest(".foo") / matches(".foo") / quoted `.foo` in JS/TS
    if line.contains("querySelector")
        || line.contains("closest(")
        || line.contains("matches(")
        || path.ends_with(".js")
        || path.ends_with(".ts")
        || path.ends_with(".jsx")
        || path.ends_with(".tsx")
        || path.ends_with(".mjs")
        || path.ends_with(".cjs")
    {
        extract_quoted_dot_classes(line, out);
    }
}

/// Extracts whitespace-separated CSS class tokens from quoted string/template literals inside
/// a `className={...}` / `class={...}` expression, skipping `${...}` interpolations in templates.
fn extract_class_tokens_from_jsx_expr(expr: &str, out: &mut HashSet<String>) {
    let bytes = expr.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let q = bytes[i];
        if q == b'"' || q == b'\'' || q == b'`' {
            i += 1;
            let mut chunk = String::new();
            while i < bytes.len() && bytes[i] != q {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                // Inside backtick template literal, skip `${...}` expression bodies (recursively
                // extracting any nested string literals inside `${cond ? "active" : ""}`).
                if q == b'`' && bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    flush_css_token_chunk(&chunk, out);
                    chunk.clear();
                    i += 2;
                    let interp_start = i;
                    let mut depth = 1i32;
                    while i < bytes.len() && depth > 0 {
                        if bytes[i] == b'{' {
                            depth += 1;
                        } else if bytes[i] == b'}' {
                            depth -= 1;
                        }
                        i += 1;
                    }
                    let interp_end = if depth == 0 { i - 1 } else { bytes.len() };
                    extract_class_tokens_from_jsx_expr(&expr[interp_start..interp_end], out);
                    continue;
                }
                chunk.push(bytes[i] as char);
                i += 1;
            }
            flush_css_token_chunk(&chunk, out);
            if i < bytes.len() {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
}

fn flush_css_token_chunk(chunk: &str, out: &mut HashSet<String>) {
    for tok in chunk.split_whitespace() {
        let clean = tok.trim_end_matches('\\');
        if is_valid_css_ident(clean) {
            out.insert(clean.to_string());
        }
    }
}

fn extract_quoted_ident_args(line: &str, after_marker: &str, out: &mut HashSet<String>) {
    let Some(pos) = line.find(after_marker) else {
        return;
    };
    let tail = &line[pos + after_marker.len()..];
    let Some(open) = tail.find('(') else {
        return;
    };
    let Some(close) = tail[open + 1..].find(')') else {
        return;
    };
    let inner = &tail[open + 1..open + 1 + close];
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let q = bytes[i];
        if q == b'"' || q == b'\'' || q == b'`' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() && bytes[i] != q {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                i += 1;
            }
            let val = &inner[start..i.min(bytes.len())];
            if is_valid_css_ident(val) {
                out.insert(val.to_string());
            }
        }
        i += 1;
    }
}

fn extract_quoted_dot_classes(line: &str, out: &mut HashSet<String>) {
    for_each_quoted_literal(line, |lit| {
        for_each_prefixed_selector(lit, b'.', true, |cls| {
            if is_valid_css_ident(cls) {
                out.insert(cls.to_string());
            }
        });
    });
}

fn extract_consumed_html_ids(path: &str, src: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let is_js = path.ends_with(".js")
        || path.ends_with(".ts")
        || path.ends_with(".jsx")
        || path.ends_with(".tsx")
        || path.ends_with(".mjs")
        || path.ends_with(".cjs");
    let is_css = is_css_provider(path);
    let is_py = path.ends_with(".py");
    if !is_js && !is_css && !is_py {
        return out;
    }

    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('#') {
            continue;
        }
        if is_js {
            for pat in ["getElementById(\"", "getElementById('", "getElementById(`"] {
                let q = pat.chars().last().unwrap();
                let mut offset = 0;
                while let Some(rel) = line[offset..].find(pat) {
                    let start = offset + rel + pat.len();
                    if let Some(end_rel) = line[start..].find(q) {
                        let id = &line[start..start + end_rel];
                        if is_valid_id_token(id) {
                            out.insert(id.to_string());
                        }
                        offset = start + end_rel + 1;
                    } else {
                        break;
                    }
                }
            }
            extract_quoted_hash_ids(line, &mut out);
        } else if is_css {
            if line.contains(": ") {
                continue;
            }
            let lb = line.as_bytes();
            let mut j = 0;
            while j + 1 < lb.len() {
                if lb[j] == b'#' && (lb[j + 1].is_ascii_alphabetic() || lb[j + 1] == b'_') {
                    let s = j + 1;
                    let mut e = s;
                    while e < lb.len()
                        && (lb[e].is_ascii_alphanumeric() || lb[e] == b'-' || lb[e] == b'_')
                    {
                        e += 1;
                    }
                    let id = &line[s..e];
                    if is_valid_id_token(id) && !is_hex_color_token(id) {
                        out.insert(id.to_string());
                    }
                    j = e;
                    continue;
                }
                j += 1;
            }
        } else if is_py {
            for pat in [
                "locator(\"#",
                "locator('#",
                "css_selector(\"#",
                "css_selector('#",
                "By.ID, \"",
                "By.ID, '",
            ] {
                let q = if pat.contains('\'') { '\'' } else { '"' };
                let mut offset = 0;
                while let Some(rel) = line[offset..].find(pat) {
                    let start = offset + rel + pat.len();
                    if let Some(end_rel) = line[start..].find(q) {
                        let id = &line[start..start + end_rel];
                        if is_valid_id_token(id) {
                            out.insert(id.to_string());
                        }
                        offset = start + end_rel + 1;
                    } else {
                        break;
                    }
                }
            }
        }
    }
    out
}

fn extract_quoted_hash_ids(line: &str, out: &mut HashSet<String>) {
    let explicit_selector = has_explicit_dom_selector_call(line);
    for_each_quoted_literal(line, |lit| {
        for_each_prefixed_selector(lit, b'#', false, |id| {
            if is_valid_id_token(id) && (explicit_selector || !is_hex_color_token(id)) {
                out.insert(id.to_string());
            }
        });
    });
}

fn extract_consumed_data_testids(path: &str, src: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let test_file = is_test_path(path);
    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('#') {
            continue;
        }
        // [data-testid="foo"] / [data-testid='foo']
        for (pat, end_ch) in [
            ("[data-testid=\"", '"'),
            ("[data-testid='", '\''),
            ("[data-testid=", ']'),
        ] {
            let mut offset = 0;
            while let Some(rel) = line[offset..].find(pat) {
                let start = offset + rel + pat.len();
                if let Some(end_rel) = line[start..].find(end_ch) {
                    let val = &line[start..start + end_rel];
                    if is_valid_testid(val) {
                        out.insert(val.to_string());
                    }
                    offset = start + end_rel + 1;
                } else {
                    break;
                }
            }
        }
        // *ByTestId("foo") / get_by_test_id("foo")
        for pat in [
            "ByTestId(\"",
            "ByTestId('",
            "ByTestId(`",
            "by_test_id(\"",
            "by_test_id('",
        ] {
            let q = pat.chars().last().unwrap();
            let mut offset = 0;
            while let Some(rel) = line[offset..].find(pat) {
                let start = offset + rel + pat.len();
                if let Some(end_rel) = line[start..].find(q) {
                    let val = &line[start..start + end_rel];
                    if is_valid_testid(val) {
                        out.insert(val.to_string());
                    }
                    offset = start + end_rel + 1;
                } else {
                    break;
                }
            }
        }
        if test_file {
            for tid in extract_data_testids(line) {
                out.insert(tid);
            }
        }
    }
    out
}

fn extract_consumed_env_vars(path: &str, src: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("/*") {
            continue;
        }
        if path.ends_with(".rs") {
            for pat in ["var(\"", "var_os(\"", "env!(\"", "option_env!(\""] {
                extract_delimited_env_keys(line, pat, '"', &mut out);
            }
            if line.to_ascii_lowercase().contains("env") {
                for_each_quoted_literal(line, |lit| {
                    if lit.contains('_') && is_valid_env_key(lit) {
                        out.insert(lit.to_string());
                    }
                });
            }
        } else if path.ends_with(".py") {
            if line.contains("environ") || line.contains("getenv") {
                for pat in [
                    "getenv(\"",
                    "getenv('",
                    "get(\"",
                    "get('",
                    "environ[\"",
                    "environ['",
                ] {
                    let q = if pat.ends_with('\'') { '\'' } else { '"' };
                    extract_delimited_env_keys(line, pat, q, &mut out);
                }
            }
        } else if path.ends_with(".js")
            || path.ends_with(".ts")
            || path.ends_with(".jsx")
            || path.ends_with(".tsx")
            || path.ends_with(".mjs")
            || path.ends_with(".cjs")
        {
            for prefix in ["process.env.", "import.meta.env."] {
                let mut offset = 0;
                while let Some(rel) = line[offset..].find(prefix) {
                    let start = offset + rel + prefix.len();
                    let bytes = line.as_bytes();
                    let mut end = start;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_uppercase()
                            || bytes[end].is_ascii_digit()
                            || bytes[end] == b'_')
                    {
                        end += 1;
                    }
                    let key = &line[start..end];
                    if is_valid_env_key(key) {
                        out.insert(key.to_string());
                    }
                    offset = end.max(start);
                }
            }
            for pat in [
                "process.env[\"",
                "process.env['",
                "Deno.env.get(\"",
                "Deno.env.get('",
            ] {
                let q = if pat.ends_with('\'') { '\'' } else { '"' };
                extract_delimited_env_keys(line, pat, q, &mut out);
            }
        } else if path.ends_with(".go") {
            for pat in [
                "Getenv(\"",
                "Getenv(`",
                "LookupEnv(\"",
                "LookupEnv(`",
                "ExpandEnv(\"",
            ] {
                let q = pat.chars().last().unwrap();
                extract_delimited_env_keys(line, pat, q, &mut out);
            }
        } else if is_shell_or_template_env_consumer_ext(path) {
            extract_shell_consumed_env_keys(line, &mut out);
        }
    }
    out
}

fn extract_shell_consumed_env_keys(line: &str, out: &mut HashSet<String>) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'$' {
            let (brace, start) = match bytes[i + 1] {
                b'{' => (Some(b'}'), i + 2),
                b'(' => (Some(b')'), i + 2),
                _ => (None, i + 1),
            };
            let mut end = start;
            while end < bytes.len()
                && (bytes[end].is_ascii_uppercase()
                    || bytes[end].is_ascii_digit()
                    || bytes[end] == b'_')
            {
                end += 1;
            }
            if end > start {
                let key = &line[start..end];
                let next = bytes.get(end).copied();
                let is_default_assign =
                    brace == Some(b'}') && next == Some(b':') && bytes.get(end + 1) == Some(&b'=');
                let boundary_ok = match brace {
                    Some(b'}') => {
                        !is_default_assign
                            && matches!(
                                next,
                                Some(b'}' | b':' | b'-' | b'+' | b'?' | b'#' | b'%' | b'/')
                            )
                    }
                    Some(b')') => next == Some(b')'),
                    _ => !next
                        .map(|b| b.is_ascii_alphanumeric() || b == b'_')
                        .unwrap_or(false),
                };
                if boundary_ok && key.contains('_') && is_valid_env_key(key) {
                    out.insert(key.to_string());
                }
            }
            i = end.max(start);
        } else {
            i += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// Prometheus Metric Family Extractors (code <-> Grafana / Prometheus / docs / scripts)
// ---------------------------------------------------------------------------

fn is_valid_metric_name(name: &str) -> bool {
    if name.len() < 6 || !name.contains('_') {
        return false;
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return false;
    }
    if name.starts_with('_') || name.ends_with('_') || name.contains("__") {
        return false;
    }
    true
}

fn extract_metric_definitions(src: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let lines: Vec<&str> = src.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        extract_metric_definitions_from_line(line, &mut out);
        // Handle multiline metric builder calls like:
        //   registry.counter(\n    "http_requests_total", ...
        //   registry.gauge(\n    "worker_open_streams", ...
        let trimmed = line.trim();
        if !trimmed.starts_with("//")
            && !trimmed.starts_with("/*")
            && has_metric_builder_open(trimmed)
        {
            if let Some(next_line) = lines.get(idx + 1) {
                extract_first_quoted_metric(next_line, &mut out);
            }
        }
    }
    out
}

fn has_metric_builder_open(line: &str) -> bool {
    for pat in [
        ".counter(",
        ".gauge(",
        ".histogram(",
        ".summary(",
        ".family(",
        ".counter_vec(",
        ".gauge_vec(",
        ".histogram_vec(",
        ".int_counter(",
        ".int_gauge(",
        "Counter::new(",
        "IntCounter::new(",
        "Gauge::new(",
        "IntGauge::new(",
        "Histogram::new(",
        "counter!(",
        "gauge!(",
        "histogram!(",
    ] {
        if line.contains(pat) {
            return true;
        }
    }
    false
}

fn extract_first_quoted_metric(line: &str, out: &mut HashSet<String>) {
    let trimmed = line.trim();
    if trimmed.starts_with("//") || trimmed.starts_with("/*") {
        return;
    }
    for_each_quoted_literal(trimmed, |lit| {
        if is_valid_metric_name(lit)
            && (lit.matches('_').count() >= 2 || looks_like_prometheus_family(lit, trimmed))
        {
            out.insert(lit.to_string());
        }
    });
}

fn extract_metric_definitions_from_line(line: &str, out: &mut HashSet<String>) {
    // 1. Prometheus exposition format (`# HELP <metric>` / `# TYPE <metric>`) — inside string
    //    literals (e.g. Rust `writeln!(out, "# HELP http_requests_total ...")`) or raw text.
    for marker in ["# HELP ", "# TYPE "] {
        let mut offset = 0;
        while let Some(rel) = line[offset..].find(marker) {
            let start = offset + rel + marker.len();
            let rest = &line[start..];
            let end = rest
                .find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'))
                .unwrap_or(rest.len());
            let name = &rest[..end];
            if is_valid_metric_name(name) {
                out.insert(name.to_string());
            }
            offset = start + end;
        }
    }

    // 2. Rust / Go / Python / TS metric registration macros & constructors
    let trimmed = line.trim();
    if trimmed.starts_with("//") || trimmed.starts_with("/*") {
        return;
    }
    for pat in [
        "counter!(\"",
        "gauge!(\"",
        "histogram!(\"",
        "describe_counter!(\"",
        "describe_gauge!(\"",
        "describe_histogram!(\"",
        "register_counter!(\"",
        "register_int_counter!(\"",
        "register_gauge!(\"",
        "register_int_gauge!(\"",
        "register_histogram!(\"",
        "opts!(\"",
        "histogram_opts!(\"",
        ".counter(\"",
        ".gauge(\"",
        ".histogram(\"",
        ".summary(\"",
        ".family(\"",
        "Counter::new(\"",
        "IntCounter::new(\"",
        "Gauge::new(\"",
        "IntGauge::new(\"",
        "Histogram::new(\"",
        "Counter(\"",
        "Counter('",
        "Gauge(\"",
        "Gauge('",
        "Histogram(\"",
        "Histogram('",
        "Name: \"",
        "name: \"",
    ] {
        let q = pat.chars().last().unwrap();
        let mut offset = 0;
        while let Some(rel) = line[offset..].find(pat) {
            let start = offset + rel + pat.len();
            if let Some(end_rel) = line[start..].find(q) {
                let cand = &line[start..start + end_rel];
                if is_valid_metric_name(cand) {
                    // For generic `Name: "` / `name: "`, require metric-like suffix or context
                    let is_generic = pat == "Name: \"" || pat == "name: \"";
                    if !is_generic || looks_like_prometheus_family(cand, line) {
                        out.insert(cand.to_string());
                    }
                }
                offset = start + end_rel + 1;
            } else {
                break;
            }
        }
    }
}

fn has_prometheus_metric_suffix(name: &str) -> bool {
    [
        "_total",
        "_seconds",
        "_bytes",
        "_count",
        "_bucket",
        "_info",
        "_ratio",
        "_ms",
        "_us",
        "_ns",
        "_duration",
        "_latency",
        "_errors",
        "_requests",
        "_inflight",
        "_active",
        "_scrapes",
        "_sum",
        "_size",
        "_queue",
        "_depth",
    ]
    .iter()
    .any(|suf| name.ends_with(suf))
}

fn looks_like_prometheus_family(name: &str, line: &str) -> bool {
    if has_prometheus_metric_suffix(name) {
        return true;
    }
    let lower = line.to_ascii_lowercase();
    name.matches('_').count() >= 2
        && (lower.contains("prom")
            || lower.contains("metric")
            || lower.contains("counter")
            || lower.contains("histogram")
            || lower.contains("gauge")
            || lower.contains("summary"))
}

fn line_defines_metric(line: &str, metric: &str) -> bool {
    let mut found = HashSet::new();
    extract_metric_definitions_from_line(line, &mut found);
    if found.contains(metric) {
        return true;
    }
    let trimmed = line.trim();
    if trimmed.starts_with("//") || trimmed.starts_with("/*") {
        return false;
    }
    if !(has_prometheus_metric_suffix(metric) || metric.matches('_').count() >= 2) {
        return false;
    }
    line.contains(&format!("\"{metric}\"")) || line.contains(&format!("'{metric}'"))
}

fn is_metric_consumer(path: &str, line: &str, metric: &str) -> bool {
    if !is_metric_consumer_file(path) {
        return false;
    }
    let trimmed = line.trim();
    if !path.ends_with(".md") && trimmed.starts_with('#') {
        return false;
    }
    contains_metric_token(line, metric)
}

/// Checks if `metric` appears as a Prometheus metric token (or family root followed by
/// `_bucket`, `_sum`, `_count`, `_total`, `_created`).
fn contains_metric_token(line: &str, metric: &str) -> bool {
    let bytes = line.as_bytes();
    let mut pos = 0;
    while let Some(rel) = line[pos..].find(metric) {
        let idx = pos + rel;
        let end = idx + metric.len();
        let before_ok =
            idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        let tail = &line[end..];
        let after_ok = tail.is_empty()
            || !(tail.as_bytes()[0].is_ascii_alphanumeric() || tail.as_bytes()[0] == b'_')
            || ["_bucket", "_sum", "_count", "_total", "_created"]
                .iter()
                .any(|suf| {
                    tail.starts_with(suf)
                        && !tail
                            .as_bytes()
                            .get(suf.len())
                            .map(|b| b.is_ascii_alphanumeric() || *b == b'_')
                            .unwrap_or(false)
                });
        if before_ok && after_ok {
            return true;
        }
        pos = idx + 1;
    }
    false
}

fn extract_consumed_metrics(path: &str, src: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    if !is_metric_consumer_file(path) {
        return out;
    }
    let is_md = path.ends_with(".md");
    for line in src.lines() {
        let trimmed = line.trim();
        if !is_md && trimmed.starts_with('#') {
            continue;
        }
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_lowercase()
                && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
            {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_lowercase()
                        || bytes[i].is_ascii_digit()
                        || bytes[i] == b'_')
                {
                    i += 1;
                }
                let tok = &line[start..i];
                // Strip histogram/summary derived suffixes to find the family root too.
                let root = tok
                    .strip_suffix("_bucket")
                    .or_else(|| tok.strip_suffix("_sum"))
                    .or_else(|| tok.strip_suffix("_count"))
                    .unwrap_or(tok);
                if is_valid_metric_name(tok) && looks_like_prometheus_family(tok, line) {
                    out.insert(tok.to_string());
                }
                if root != tok && is_valid_metric_name(root) {
                    out.insert(root.to_string());
                }
            } else {
                i += 1;
            }
        }
    }
    out
}

fn extract_delimited_env_keys(line: &str, pat: &str, quote: char, out: &mut HashSet<String>) {
    let mut offset = 0;
    while let Some(rel) = line[offset..].find(pat) {
        let start = offset + rel + pat.len();
        if let Some(end_rel) = line[start..].find(quote) {
            let key = &line[start..start + end_rel];
            if is_valid_env_key(key) {
                out.insert(key.to_string());
            }
            offset = start + end_rel + 1;
        } else {
            break;
        }
    }
}

fn is_valid_css_ident(s: &str) -> bool {
    s.len() >= 3
        && !is_common_file_ext(s)
        && (s.as_bytes()[0].is_ascii_alphabetic() || s.as_bytes()[0] == b'_')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_id_token(s: &str) -> bool {
    s.len() >= 3
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_testid(s: &str) -> bool {
    s.len() >= 2
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b':')
}

fn contains_css_token(haystack: &str, token: &str) -> bool {
    let hb = haystack.as_bytes();
    let tb = token.as_bytes();
    let mut pos = 0;
    while let Some(rel) = haystack[pos..].find(token) {
        let idx = pos + rel;
        let before_ok = idx == 0
            || !matches!(
                hb[idx - 1],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_'
            );
        let after = idx + tb.len();
        let after_ok = after >= hb.len()
            || !matches!(
                hb[after],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_'
            );
        if before_ok && after_ok {
            return true;
        }
        pos = idx + 1;
    }
    false
}

fn is_common_file_ext(name: &str) -> bool {
    matches!(
        name,
        "css"
            | "js"
            | "ts"
            | "jsx"
            | "tsx"
            | "html"
            | "htm"
            | "rs"
            | "py"
            | "go"
            | "json"
            | "toml"
            | "yaml"
            | "yml"
            | "svg"
            | "png"
            | "jpg"
            | "gif"
            | "ico"
            | "woff"
            | "woff2"
            | "ttf"
            | "md"
            | "txt"
            | "sh"
            | "sql"
            | "com"
            | "org"
            | "net"
    )
}

fn sorted_diff(base: &HashSet<String>, head: &HashSet<String>) -> Vec<String> {
    let mut out: Vec<String> = base.difference(head).cloned().collect();
    out.sort();
    out
}

fn sorted_vec(set: HashSet<String>) -> Vec<String> {
    let mut out: Vec<String> = set.into_iter().collect();
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_repo(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "taut_wires_test_{prefix}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let st = Command::new("git")
            .current_dir(&dir)
            .args(["init", "-b", "main"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success());
        Command::new("git")
            .current_dir(&dir)
            .args(["config", "user.email", "test@taut.dev"])
            .status()
            .unwrap();
        Command::new("git")
            .current_dir(&dir)
            .args(["config", "user.name", "Taut Test"])
            .status()
            .unwrap();
        dir
    }

    fn write_and_commit(dir: &Path, files: &[(&str, &str)], msg: &str) {
        for (rel, content) in files {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(p, content).unwrap();
        }
        Command::new("git")
            .current_dir(dir)
            .args(["add", "-A"])
            .status()
            .unwrap();
        let st = Command::new("git")
            .current_dir(dir)
            .args(["commit", "-m", msg])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success());
    }

    #[test]
    fn route_param_normalization_safety() {
        assert_eq!(
            normalize_api_route("/api/users/:id"),
            Some("/api/users/{}".into())
        );
        assert_eq!(
            normalize_api_route("/api/users/{user_id}/profile"),
            Some("/api/users/{}/profile".into())
        );
        assert_eq!(
            normalize_api_route("/api/users/<int:id>/profile"),
            Some("/api/users/{}/profile".into())
        );
        assert_eq!(
            normalize_api_route("/api/users/${u.id}/profile?tab=1"),
            Some("/api/users/{}/profile".into())
        );
        // Too generic (only 1 static segment): rejected to prevent false positives
        assert_eq!(normalize_api_route("/api/:anything"), None);
        assert_eq!(normalize_api_route("/api/${path}"), None);
        // Exact static route preserved
        assert_eq!(
            normalize_api_route("/v1/billing/invoices/"),
            Some("/v1/billing/invoices".into())
        );
    }

    #[test]
    fn ignores_rust_python_and_js_field_access_for_css_classes() {
        assert!(!is_css_class_consumer(
            "src/main.rs",
            "let x = req.status;",
            "status"
        ));
        assert!(!is_css_class_consumer(
            "app.py",
            "return self.status",
            "status"
        ));
        assert!(!is_css_class_consumer(
            "web/app.js",
            "console.log(resp.status);",
            "status"
        ));
        assert!(!is_css_class_consumer(
            "docs/guide.html",
            "<div class=\"status\"></div>",
            "status"
        ));
        assert!(!is_css_class_consumer(
            "examples/demo.html",
            "<div class=\"status\"></div>",
            "status"
        ));

        // True consumers DO match:
        assert!(is_css_class_consumer(
            "web/index.html",
            "<div class=\"status active\"></div>",
            "status"
        ));
        assert!(is_css_class_consumer(
            "web/app.js",
            "el.classList.add('status');",
            "status"
        ));
        assert!(is_css_class_consumer(
            "web/app.js",
            "document.querySelector('.status');",
            "status"
        ));
        assert!(is_css_class_consumer(
            "web/app.js",
            "const SEL = '.status';",
            "status"
        ));
    }

    #[test]
    fn detects_snapped_wires_across_all_six_boundaries() {
        let dir = make_temp_repo("all_six");
        write_and_commit(
            &dir,
            &[
                (
                    "web/styles.css",
                    ":root { --fs-sm: 12px; --unused-var: 1px; }\n.hero-banner { color: var(--fs-sm); }\n.status { color: red; }\n",
                ),
                (
                    "web/index.html",
                    "<div id=\"checkout-form\" class=\"hero-banner\" data-testid=\"pay-now\"></div>\n",
                ),
                (
                    "web/app.js",
                    "const f = document.getElementById('checkout-form');\nfetch(`/api/orders/${id}/status`);\n",
                ),
                (
                    "tests/e2e.spec.ts",
                    "await page.getByTestId('pay-now').click();\n",
                ),
                (".env.example", "STRIPE_SECRET_KEY=sk_test\n"),
                (
                    "server/main.go",
                    "package main\nimport \"os\"\nfunc f() { _ = os.Getenv(\"STRIPE_SECRET_KEY\"); _ = \"/api/orders/{order_id}/status\" }\n",
                ),
                (
                    "src/lib.rs",
                    "pub struct R { pub status: i32 }\npub fn g(r: R) -> i32 { r.status }\n",
                ),
            ],
            "base",
        );

        // Remove all 6 providers while leaving consumers referencing them (plus remove `.status` whose only reference is Rust `r.status`).
        write_and_commit(
            &dir,
            &[
                (
                    "web/styles.css",
                    ":root { --fs-md: 14px; }\n.hero-new { color: var(--fs-sm); }\n",
                ),
                ("web/index.html", "<div id=\"new-form\" class=\"hero-banner\"></div>\n"),
                (".env.example", "OTHER_KEY=1\n"),
                (
                    "server/main.go",
                    "package main\nimport \"os\"\nfunc f() { _ = os.Getenv(\"STRIPE_SECRET_KEY\"); _ = \"/api/v2/orders/{order_id}/status\" }\n",
                ),
            ],
            "snap",
        );

        let mut repo = GitRepo::open(&dir).unwrap();
        let changes = repo.diff_name_status("HEAD~1", "HEAD").unwrap();
        let snapped = analyze_wires(&mut repo, "HEAD~1", "HEAD", &changes);

        let kinds: HashSet<(WireKind, String)> =
            snapped.iter().map(|w| (w.kind, w.name.clone())).collect();

        assert!(kinds.contains(&(WireKind::CssClass, ".hero-banner".into())));
        assert!(kinds.contains(&(WireKind::CssVar, "--fs-sm".into())));
        assert!(kinds.contains(&(WireKind::HtmlId, "#checkout-form".into())));
        assert!(kinds.contains(&(WireKind::DataTestId, "pay-now".into())));
        assert!(kinds.contains(&(WireKind::EnvVar, "STRIPE_SECRET_KEY".into())));
        assert!(kinds.contains(&(WireKind::ApiRoute, "/api/orders/{}/status".into())));

        // Must NOT fire on unused CSS var or Rust `r.status` field access!
        assert!(!kinds.contains(&(WireKind::CssVar, "--unused-var".into())));
        assert!(!kinds.contains(&(WireKind::CssClass, ".status".into())));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn analyze_impact_maps_providers_and_consumers() {
        let dir = make_temp_repo("impact");
        write_and_commit(
            &dir,
            &[
                (
                    "web/styles.css",
                    ":root { --brand-accent: #f00; }\n.nav-pill { color: var(--brand-accent); }\n",
                ),
                (
                    "web/index.html",
                    "<button id=\"save-btn\" class=\"nav-pill\" data-testid=\"save-action\">Save</button>\n",
                ),
                (
                    "web/app.js",
                    "document.getElementById('save-btn').onclick = () => fetch(`/api/items/${id}`);\n",
                ),
                ("tests/ui.spec.ts", "page.getByTestId('save-action');\n"),
                ("deploy/env.yaml", "API_SIGNING_KEY: dev\n"),
                (
                    "src/api.rs",
                    "fn r() { let _ = std::env::var(\"API_SIGNING_KEY\"); let _ = \"/api/items/:id\"; }\n",
                ),
            ],
            "init",
        );

        let mut repo = GitRepo::open(&dir).unwrap();

        let css_impacts = analyze_impact(&mut repo, "HEAD", &["web/styles.css".into()]);
        assert!(css_impacts.iter().any(|i| {
            i.kind == WireKind::CssClass
                && i.role == WireRole::Provider
                && i.name == ".nav-pill"
                && i.counterpart_files.contains(&"web/index.html".to_string())
        }));

        let api_impacts = analyze_impact(&mut repo, "HEAD", &["src/api.rs".into()]);
        assert!(api_impacts.iter().any(|i| {
            i.kind == WireKind::ApiRoute
                && i.role == WireRole::Provider
                && i.name == "/api/items/{}"
                && i.counterpart_files.contains(&"web/app.js".to_string())
        }));
        assert!(api_impacts.iter().any(|i| {
            i.kind == WireKind::EnvVar
                && i.role == WireRole::Consumer
                && i.name == "API_SIGNING_KEY"
                && i.counterpart_files.contains(&"deploy/env.yaml".to_string())
        }));

        let html_impacts = analyze_impact(&mut repo, "HEAD", &["web/index.html".into()]);
        assert!(html_impacts.iter().any(|i| {
            i.kind == WireKind::DataTestId
                && i.role == WireRole::Provider
                && i.name == "save-action"
                && i.counterpart_files
                    .contains(&"tests/ui.spec.ts".to_string())
        }));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parallel_worktree_collisions_dedup_and_skip_ancestors() {
        let dir = make_temp_repo("wt_collisions");
        write_and_commit(
            &dir,
            &[
                ("web/styles.css", ".legacy-card { padding: 8px; }\n"),
                ("web/index.html", "<div data-testid=\"old-chip\"></div>\n"),
                ("src/api.rs", "const R: &str = \"/api/legacy/ping\";\n"),
            ],
            "base",
        );

        // Remember older commit (ancestor of main)
        let old_sha = String::from_utf8(
            Command::new("git")
                .current_dir(&dir)
                .args(["rev-parse", "HEAD"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();

        // Advance main by 1 unrelated commit so old_sha is strictly an ancestor of main
        write_and_commit(&dir, &[("README.md", "docs\n")], "advance main");
        let main_sha = String::from_utf8(
            Command::new("git")
                .current_dir(&dir)
                .args(["rev-parse", "HEAD"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();

        // Branch A removes `.legacy-card` and `data-testid="old-chip"`
        Command::new("git")
            .current_dir(&dir)
            .args(["checkout", "-b", "branch-a"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        write_and_commit(
            &dir,
            &[
                ("web/styles.css", ".modern-card { padding: 8px; }\n"),
                ("web/index.html", "<div data-testid=\"new-chip\"></div>\n"),
            ],
            "remove legacy card & chip",
        );

        // Branch B (from main) adds brand-new consumers of `.legacy-card` and `old-chip`
        Command::new("git")
            .current_dir(&dir)
            .args(["checkout", "-b", "branch-b", "main"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        write_and_commit(
            &dir,
            &[
                (
                    "web/modal.html",
                    "<section class=\"legacy-card\"></section>\n",
                ),
                ("tests/chip.spec.ts", "page.getByTestId('old-chip');\n"),
            ],
            "use legacy card & chip",
        );

        let mut repo = GitRepo::open(&dir).unwrap();

        // Pairwise check
        let pair =
            check_branch_pair_collisions(&mut repo, "branch-a", "branch-a", "branch-b", "branch-b")
                .unwrap();
        assert_eq!(pair.len(), 2);
        assert!(pair
            .iter()
            .any(|c| c.kind == WireKind::CssClass && c.name == ".legacy-card"));
        assert!(pair
            .iter()
            .any(|c| c.kind == WireKind::DataTestId && c.name == "old-chip"));

        // O(N) multi-worktree check with duplicate HEADs & stale ancestor worktree
        let many = check_many_worktrees_collisions(
            &mut repo,
            &main_sha,
            &[
                ("main".into(), main_sha.clone()),
                ("stale-ancestor".into(), old_sha),
                ("branch-a".into(), "branch-a".into()),
                ("branch-a-dup".into(), "branch-a".into()),
                ("branch-b".into(), "branch-b".into()),
            ],
        )
        .unwrap();
        assert_eq!(many.len(), 2);

        drop(repo);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_backslash_paths_behave_identically_to_posix() {
        assert!(is_doc_path(r"docs\guide.html"));
        assert!(is_doc_path(r"pkg\examples\demo.html"));
        assert!(!is_css_class_consumer(
            r"docs\guide.html",
            "<div class=\"status\"></div>",
            "status"
        ));
        assert!(is_env_provider(r"deploy\prod.env"));
        assert!(is_env_provider(r"ops\Makefile"));
        assert!(!is_frontend_file(r"server\routes.ts"));
        assert!(!is_frontend_file(r"apps\backend\api.js"));
        assert!(is_frontend_file(r"web\app.ts"));
        assert_eq!(
            normalize_impact_path(r".\web\styles.css"),
            Some("web/styles.css".into())
        );
        assert_eq!(normalize_impact_path(r"C:\Windows\win.ini"), None);
        assert_eq!(normalize_impact_path(r"..\outside.css"), None);
    }
}
