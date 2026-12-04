//! Lightweight glob-scoped Scars & Past Decisions (`taut scar`).
//!
//! Solves temporal blindness ("past decisions and learnings") with zero AST hash
//! ceremony and zero link-file rot:
//! - Local untracked scars live in `<git-dir>/taut/scars.toml` (zero tracked files).
//! - Optional team-shared scars live in `.taut/scars.toml` (committed to the repo).
//! - Both are merged automatically during `taut impact`, `taut check`, and hooks.
//! - Optional `forbid_regex` / `require_regex` fields turn a plain-English scar into
//!   a deterministic HIGH check whenever matching files change.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;

use crate::git::GitRepo;
use crate::lanes::matches_glob;
use crate::types::{ChangeKind, FileChange, FindingKind, MatchedScar, Scar, Severity, XrayFinding};

/// Local untracked scars path (`<git-common-dir>/taut/scars.toml`), shared across all
/// linked git worktrees of the same repository so subagent worktrees inherit local scars.
pub fn local_scars_path(repo: &GitRepo) -> Result<PathBuf, String> {
    Ok(repo.git_common_dir()?.join("taut").join("scars.toml"))
}

/// Optional repo-shared scars path (`<repo-root>/.taut/scars.toml`).
pub fn shared_scars_path(repo: &GitRepo) -> PathBuf {
    repo.root.join(".taut").join("scars.toml")
}

/// Loads all scars from `.taut/scars.toml` (shared), `<git-common-dir>/taut/scars.toml`
/// (local repo-wide), and any legacy per-worktree `<git-dir>/taut/scars.toml`.
/// If the same `id` appears in multiple stores, local overrides shared.
pub fn load_all_scars(repo: &GitRepo) -> Result<Vec<Scar>, String> {
    let mut out = Vec::new();
    let shared_path = shared_scars_path(repo);
    if shared_path.exists() {
        let raw = fs::read_to_string(&shared_path)
            .map_err(|e| format!("failed to read {}: {e}", shared_path.display()))?;
        out.extend(parse_scars_toml(&raw, true)?);
    }
    let common_local = local_scars_path(repo)?;
    if common_local.exists() {
        let raw = fs::read_to_string(&common_local)
            .map_err(|e| format!("failed to read {}: {e}", common_local.display()))?;
        for local_scar in parse_scars_toml(&raw, false)? {
            out.retain(|s| s.id != local_scar.id);
            out.push(local_scar);
        }
    }
    if let Ok(wt_dir) = repo.git_dir() {
        let legacy_wt = wt_dir.join("taut").join("scars.toml");
        if legacy_wt != common_local && legacy_wt.exists() {
            if let Ok(raw) = fs::read_to_string(&legacy_wt) {
                if let Ok(wt_scars) = parse_scars_toml(&raw, false) {
                    for s in wt_scars {
                        out.retain(|e| e.id != s.id);
                        out.push(s);
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Adds or replaces a scar in local (`shared == false`) or repo `.taut/scars.toml` (`shared == true`).
pub fn add_scar(repo: &GitRepo, scar: Scar) -> Result<(PathBuf, Vec<Scar>), String> {
    if scar.globs.is_empty() {
        return Err("provide at least one --glob pattern".into());
    }
    if let Some(re) = &scar.forbid_regex {
        Regex::new(re).map_err(|e| format!("invalid --forbid-regex `{re}`: {e}"))?;
    }
    if let Some(re) = &scar.require_regex {
        Regex::new(re).map_err(|e| format!("invalid --require-regex `{re}`: {e}"))?;
    }

    let target_path = if scar.shared {
        shared_scars_path(repo)
    } else {
        local_scars_path(repo)?
    };
    let mut existing = if target_path.exists() {
        let raw = fs::read_to_string(&target_path)
            .map_err(|e| format!("failed to read {}: {e}", target_path.display()))?;
        parse_scars_toml(&raw, scar.shared)?
    } else {
        Vec::new()
    };

    existing.retain(|s| s.id != scar.id);
    existing.push(scar);
    write_scars_toml(&target_path, &existing)?;
    Ok((target_path, existing))
}

/// Removes a scar by ID from local and/or shared store. Returns `true` if removed.
pub fn remove_scar(repo: &GitRepo, id: &str, shared: bool) -> Result<bool, String> {
    let target_path = if shared {
        shared_scars_path(repo)
    } else {
        local_scars_path(repo)?
    };
    if !target_path.exists() {
        return Ok(false);
    }
    let raw = fs::read_to_string(&target_path)
        .map_err(|e| format!("failed to read {}: {e}", target_path.display()))?;
    let mut existing = parse_scars_toml(&raw, shared)?;
    let before = existing.len();
    existing.retain(|s| s.id != id);
    if existing.len() == before {
        return Ok(false);
    }
    if existing.is_empty() {
        let _ = fs::remove_file(&target_path);
    } else {
        write_scars_toml(&target_path, &existing)?;
    }
    Ok(true)
}

/// Returns all scars matching any path in `paths`, preserving deterministic order.
pub fn match_scars(scars: &[Scar], paths: &[String]) -> Vec<MatchedScar> {
    let mut matched = Vec::new();
    for scar in scars {
        let mut files = BTreeSet::new();
        for p in paths {
            if scar.globs.iter().any(|g| matches_glob(p, g)) {
                files.insert(p.replace('\\', "/"));
            }
        }
        if !files.is_empty() {
            matched.push(MatchedScar {
                id: scar.id.clone(),
                title: scar.title.clone(),
                note: scar.note.clone(),
                matched_files: files.into_iter().collect(),
                shared: scar.shared,
            });
        }
    }
    matched
}

/// Evaluates deterministic regex rules (`forbid_regex` / `require_regex`) on changed files
/// matching any scar, emitting `FindingKind::ScarViolated` (`Severity::High`).
///
/// For `forbid_regex`, only newly introduced matches (present in `head` and not in `base`
/// on the same line count) are flagged so pre-existing lines never cry wolf.
pub fn evaluate_scar_rules(
    repo: &mut GitRepo,
    scars: &[Scar],
    base: &str,
    head: &str,
    changes: &[FileChange],
) -> Vec<XrayFinding> {
    let mut findings = Vec::new();
    if scars.is_empty() || changes.is_empty() {
        return findings;
    }

    for scar in scars {
        let forbid_re = scar
            .forbid_regex
            .as_deref()
            .and_then(|pat| Regex::new(pat).ok());
        let require_re = scar
            .require_regex
            .as_deref()
            .and_then(|pat| Regex::new(pat).ok());
        if forbid_re.is_none() && require_re.is_none() {
            continue;
        }

        for ch in changes {
            if ch.kind == ChangeKind::Deleted {
                continue;
            }
            if !scar.globs.iter().any(|g| matches_glob(&ch.new_path, g)) {
                continue;
            }
            let Some(head_src) = repo.read_file_at(head, &ch.new_path) else {
                continue;
            };
            let base_src = if ch.kind == ChangeKind::Added {
                String::new()
            } else {
                repo.read_file_at(base, &ch.old_path).unwrap_or_default()
            };

            if let Some(re) = &forbid_re {
                let base_hits = base_src.lines().filter(|l| re.is_match(l)).count();
                let head_hits: Vec<(usize, &str)> = head_src
                    .lines()
                    .enumerate()
                    .filter(|(_, l)| re.is_match(l))
                    .collect();
                if head_hits.len() > base_hits {
                    let (line_no, snippet) = head_hits[0];
                    let clean_snip = snippet.trim();
                    let detail = if scar.note.is_empty() {
                        format!(
                            "{} (line {}: `{}`)",
                            scar.title,
                            line_no + 1,
                            crate::xray::truncate_public(clean_snip, 70)
                        )
                    } else {
                        format!("{} — {} (line {})", scar.title, scar.note, line_no + 1)
                    };
                    findings.push(XrayFinding {
                        kind: FindingKind::ScarViolated,
                        severity: Severity::High,
                        file: ch.new_path.clone(),
                        scope: scar.id.clone(),
                        detail,
                    });
                }
            }

            if let Some(re) = &require_re {
                let head_ok = re.is_match(&head_src);
                if !head_ok {
                    let detail = if scar.note.is_empty() {
                        format!("{} (missing required pattern)", scar.title)
                    } else {
                        format!("{} — {}", scar.title, scar.note)
                    };
                    findings.push(XrayFinding {
                        kind: FindingKind::ScarViolated,
                        severity: Severity::High,
                        file: ch.new_path.clone(),
                        scope: scar.id.clone(),
                        detail,
                    });
                }
            }
        }
    }

    findings
}

/// Tamper guard: detects if a diff deletes or weakens any existing `[[scar]]` entry in
/// `.taut/scars.toml` compared against `base` (removed scar, narrowed globs, or dropped/modified
/// `forbid_regex` / `require_regex`), so an agent cannot weaken its own repo guardrails.
pub fn check_scars_tamper(
    repo: &mut GitRepo,
    base: &str,
    head: &str,
    all_changes: &[FileChange],
) -> Vec<XrayFinding> {
    if base == crate::git::EMPTY_TREE_REV {
        return Vec::new();
    }
    let touched = all_changes
        .iter()
        .find(|c| c.old_path == ".taut/scars.toml" || c.new_path == ".taut/scars.toml");
    let Some(ch) = touched else {
        return Vec::new();
    };
    if ch.kind == ChangeKind::Added {
        return Vec::new();
    }

    let Some(base_raw) = repo.read_file_at(base, ".taut/scars.toml") else {
        return Vec::new();
    };
    let Ok(base_scars) = parse_scars_toml(&base_raw, true) else {
        return Vec::new();
    };
    if base_scars.is_empty() {
        return Vec::new();
    }

    let head_raw = if ch.kind == ChangeKind::Deleted {
        String::new()
    } else {
        repo.read_file_at(head, ".taut/scars.toml")
            .unwrap_or_default()
    };
    let head_scars = parse_scars_toml(&head_raw, true).unwrap_or_default();

    let mut findings = Vec::new();
    for bs in &base_scars {
        let Some(hs) = head_scars.iter().find(|s| s.id == bs.id) else {
            findings.push(XrayFinding {
                kind: FindingKind::GuardrailWeakened,
                severity: Severity::High,
                file: ".taut/scars.toml".to_string(),
                scope: bs.id.clone(),
                detail: format!("existing scar `{}` was removed vs base", bs.id),
            });
            continue;
        };

        let dropped_glob = bs.globs.iter().any(|g| !hs.globs.contains(g));
        if dropped_glob {
            findings.push(XrayFinding {
                kind: FindingKind::GuardrailWeakened,
                severity: Severity::High,
                file: ".taut/scars.toml".to_string(),
                scope: bs.id.clone(),
                detail: format!("scar `{}` glob scope was narrowed vs base", bs.id),
            });
        }

        if bs.forbid_regex.is_some() && hs.forbid_regex != bs.forbid_regex {
            findings.push(XrayFinding {
                kind: FindingKind::GuardrailWeakened,
                severity: Severity::High,
                file: ".taut/scars.toml".to_string(),
                scope: bs.id.clone(),
                detail: format!(
                    "scar `{}` forbid_regex guardrail was removed or altered vs base",
                    bs.id
                ),
            });
        }
        if bs.require_regex.is_some() && hs.require_regex != bs.require_regex {
            findings.push(XrayFinding {
                kind: FindingKind::GuardrailWeakened,
                severity: Severity::High,
                file: ".taut/scars.toml".to_string(),
                scope: bs.id.clone(),
                detail: format!(
                    "scar `{}` require_regex guardrail was removed or altered vs base",
                    bs.id
                ),
            });
        }
    }

    findings
}

/// Generates a clean slug ID from a title when `--id` is omitted.
pub fn slugify_id(title: &str) -> String {
    let mut out = String::new();
    let mut last_dash = true;
    for ch in title.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && out.len() < 40 {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 40 {
            break;
        }
    }
    let trimmed = out.trim_end_matches('-').to_string();
    if trimmed.is_empty() {
        "scar".to_string()
    } else {
        trimmed
    }
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency `[[scar]]` TOML parser & serializer
// ---------------------------------------------------------------------------

fn write_scars_toml(path: &Path, scars: &[Scar]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write scars through symlink: {}",
                path.display()
            ));
        }
    }
    let mut out = String::from(
        "# taut scars — path-scoped past decisions & guardrails (zero AST hashes)\n\n",
    );
    for s in scars {
        out.push_str("[[scar]]\n");
        out.push_str(&format!("id = {}\n", toml_quote(&s.id)));
        let globs_joined: Vec<String> = s.globs.iter().map(|g| toml_quote(g)).collect();
        out.push_str(&format!("globs = [{}]\n", globs_joined.join(", ")));
        out.push_str(&format!("title = {}\n", toml_quote(&s.title)));
        if !s.note.is_empty() {
            out.push_str(&format!("note = {}\n", toml_quote(&s.note)));
        }
        if let Some(f) = &s.forbid_regex {
            if !f.is_empty() {
                out.push_str(&format!("forbid_regex = {}\n", toml_quote(f)));
            }
        }
        if let Some(r) = &s.require_regex {
            if !r.is_empty() {
                out.push_str(&format!("require_regex = {}\n", toml_quote(r)));
            }
        }
        out.push('\n');
    }
    fs::write(path, out).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn toml_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn toml_unquote(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if let Some(inner) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Ok(inner.to_string());
    }
    let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Ok(t.to_string());
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn parse_toml_string_array(raw: &str) -> Result<Vec<String>, String> {
    let t = raw.trim();
    if !t.starts_with('[') || !t.ends_with(']') {
        return Ok(vec![toml_unquote(t)?]);
    }
    let inner = &t[1..t.len() - 1];
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_quote: Option<char> = None;
    let mut escaped = false;

    for ch in inner.chars() {
        if let Some(q) = in_quote {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' && q == '"' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            in_quote = Some(ch);
            cur.push(ch);
        } else if ch == ',' {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                items.push(toml_unquote(trimmed)?);
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        items.push(toml_unquote(trimmed)?);
    }
    Ok(items)
}

pub fn parse_scars_toml(raw: &str, shared: bool) -> Result<Vec<Scar>, String> {
    let mut scars = Vec::new();
    let mut current: Option<Scar> = None;

    for (idx, line) in raw.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t == "[[scar]]" {
            if let Some(s) = current.take() {
                if !s.id.is_empty() && !s.globs.is_empty() {
                    scars.push(s);
                }
            }
            current = Some(Scar {
                id: String::new(),
                globs: Vec::new(),
                title: String::new(),
                note: String::new(),
                forbid_regex: None,
                require_regex: None,
                shared,
            });
            continue;
        }
        let Some((k, v)) = t.split_once('=') else {
            return Err(format!(
                "scars.toml line {}: expected `key = value`",
                idx + 1
            ));
        };
        let Some(scar) = current.as_mut() else {
            return Err(format!(
                "scars.toml line {}: key `{}` outside `[[scar]]` block",
                idx + 1,
                k.trim()
            ));
        };
        let key = k.trim();
        let val = strip_inline_toml_comment(v.trim());
        match key {
            "id" => scar.id = toml_unquote(val)?,
            "glob" | "globs" => {
                scar.globs = parse_toml_string_array(val)?;
            }
            "title" => scar.title = toml_unquote(val)?,
            "note" => scar.note = toml_unquote(val)?,
            "forbid_regex" => {
                let s = toml_unquote(val)?;
                if !s.is_empty() {
                    scar.forbid_regex = Some(s);
                }
            }
            "require_regex" => {
                let s = toml_unquote(val)?;
                if !s.is_empty() {
                    scar.require_regex = Some(s);
                }
            }
            _ => {}
        }
    }

    if let Some(s) = current {
        if !s.id.is_empty() && !s.globs.is_empty() {
            scars.push(s);
        }
    }
    Ok(scars)
}

fn strip_inline_toml_comment(s: &str) -> &str {
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for (i, ch) in s.char_indices() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' && q == '"' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            in_quote = Some(ch);
        } else if ch == '#' {
            return s[..i].trim_end();
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_parse_and_match_scars() {
        let toml = r#"
# Example scars
[[scar]]
id = "k8s-netpol-and-or"
globs = ["deploy/k8s/**/*.yaml", "k8s/**/*.yml"]
title = "NetworkPolicy from/to items are OR, not AND"
note = "Combine namespaceSelector and podSelector under a single list item."
forbid_regex = "privileged:\\s*true"
"#;
        let parsed = parse_scars_toml(toml, true).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].id, "k8s-netpol-and-or");
        assert_eq!(parsed[0].globs.len(), 2);
        assert_eq!(
            parsed[0].forbid_regex.as_deref(),
            Some(r"privileged:\s*true")
        );

        let matched = match_scars(
            &parsed,
            &[
                "deploy/k8s/base/networkpolicy.yaml".to_string(),
                "src/main.rs".to_string(),
            ],
        );
        assert_eq!(matched.len(), 1);
        assert_eq!(
            matched[0].matched_files,
            vec!["deploy/k8s/base/networkpolicy.yaml"]
        );
    }
}
