//! Thin, pull-only MCP server over stdio JSON-RPC 2.0 for taut 3.0.
//!
//! Design invariants:
//! - Pure Rust `serde_json` over newline-delimited stdio JSON-RPC 2.0 (zero
//!   heavy external MCP crates).
//! - Exposes ONLY 3 pull-only tools: `taut_receipt`, `taut_impact`, and
//!   `taut_replay_plan` (dry-run by default; `execute: true` is permitted ONLY
//!   when `cmd` is explicitly supplied by the caller and ALWAYS runs in
//!   `ReplayMode::Isolated` so zero bytes are ever written to the source repo).
//! - Strict input validation: bounded incoming line size (1 MiB), bounded tool
//!   output size (64 KiB), repo-relative path confinement (no `..`, absolute
//!   paths, leading `-`, or symlink escapes), and panic-free JSON-RPC error
//!   handling for malformed payloads.

use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Component, Path};
use std::time::Instant;

use serde_json::{json, Map, Value};

use crate::git::{validate_rev, GitRepo, EMPTY_TREE_REV, WORKTREE_REV};
use crate::types::{ImpactReport, LaneConfig, ReplayMode, ReplayOptions};
use crate::{lanes, replay, run_check_receipt, wires};

/// Maximum incoming JSON-RPC request line length (1 MiB).
const MAX_REQUEST_LINE_BYTES: usize = 1024 * 1024;

/// Maximum serialized tool output text length (64 KiB).
const MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Maximum number of paths accepted in a single `taut_impact` call.
const MAX_IMPACT_PATHS: usize = 100;

/// Maximum number of allow/forbid globs accepted in a single `taut_receipt` call.
const MAX_LANE_GLOBS: usize = 64;

/// Default & maximum timeout (in seconds) when `taut_replay_plan` executes.
const DEFAULT_REPLAY_TIMEOUT_SECS: u64 = 60;
const MAX_REPLAY_TIMEOUT_SECS: u64 = 300;

const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26", "2025-06-18"];

/// Runs the stdio JSON-RPC 2.0 MCP server anchored to `repo_path`.
pub fn run_mcp_server(repo_path: &Path) -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = BufReader::new(stdin.lock());
    let writer = stdout.lock();
    serve_io(repo_path, reader, writer)
}

/// Core IO loop separated from stdio for deterministic unit testing.
pub fn serve_io<R: BufRead, W: Write>(
    repo_path: &Path,
    mut reader: R,
    mut writer: W,
) -> Result<(), String> {
    loop {
        match read_bounded_line(&mut reader, MAX_REQUEST_LINE_BYTES)
            .map_err(|e| format!("failed to read MCP stdin: {e}"))?
        {
            LineRead::Eof => break,
            LineRead::TooLarge => {
                let resp = jsonrpc_error(
                    Value::Null,
                    -32600,
                    format!(
                        "Invalid Request: message exceeds maximum size of {MAX_REQUEST_LINE_BYTES} bytes"
                    ),
                );
                write_json_line(&mut writer, &resp)?;
            }
            LineRead::InvalidUtf8 => {
                let resp = jsonrpc_error(
                    Value::Null,
                    -32700,
                    "Parse error: request is not valid UTF-8",
                );
                write_json_line(&mut writer, &resp)?;
            }
            LineRead::Line(line) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(resp) = handle_json_line(repo_path, trimmed) {
                    write_json_line(&mut writer, &resp)?;
                }
            }
        }
    }
    Ok(())
}

enum LineRead {
    Eof,
    TooLarge,
    InvalidUtf8,
    Line(String),
}

/// Reads one `\n`-delimited line without ever allocating more than `max_bytes`.
/// If a line exceeds `max_bytes`, drains the remainder up to `\n`/EOF safely.
fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<LineRead> {
    let mut buf = Vec::new();
    let mut overflow = false;
    let mut saw_any = false;

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if !saw_any {
                return Ok(LineRead::Eof);
            }
            break;
        }
        saw_any = true;

        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if !overflow {
                if buf.len() + pos > max_bytes {
                    overflow = true;
                } else {
                    buf.extend_from_slice(&available[..pos]);
                }
            }
            reader.consume(pos + 1);
            break;
        } else {
            let len = available.len();
            if !overflow {
                if buf.len() + len > max_bytes {
                    overflow = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(available);
                }
            }
            reader.consume(len);
        }
    }

    if overflow {
        return Ok(LineRead::TooLarge);
    }
    if buf.ends_with(b"\r") {
        buf.pop();
    }
    match String::from_utf8(buf) {
        Ok(text) => Ok(LineRead::Line(text)),
        Err(_) => Ok(LineRead::InvalidUtf8),
    }
}

fn write_json_line<W: Write>(writer: &mut W, value: &Value) -> Result<(), String> {
    let serialized = serde_json::to_string(value)
        .map_err(|e| format!("failed to serialize JSON-RPC response: {e}"))?;
    writeln!(writer, "{serialized}")
        .and_then(|()| writer.flush())
        .map_err(|e| format!("failed to write MCP stdout: {e}"))
}

/// Processes a single JSON-RPC 2.0 message line and returns an optional response
/// (`None` for notifications per JSON-RPC 2.0).
pub fn handle_json_line(repo_path: &Path, line: &str) -> Option<Value> {
    let parsed: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(jsonrpc_error(
                Value::Null,
                -32700,
                format!("Parse error: {e}"),
            ));
        }
    };

    let Some(obj) = parsed.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            -32600,
            "Invalid Request: JSON-RPC payload must be an object",
        ));
    };

    let id = match obj.get("id") {
        None => None,
        Some(v @ (Value::String(_) | Value::Number(_) | Value::Null)) => Some(v.clone()),
        Some(_) => {
            return Some(jsonrpc_error(
                Value::Null,
                -32600,
                "Invalid Request: `id` must be a string, number, or null",
            ));
        }
    };

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(jsonrpc_error(
            id.unwrap_or(Value::Null),
            -32600,
            "Invalid Request: `jsonrpc` must be \"2.0\"",
        ));
    }

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(jsonrpc_error(
            id.unwrap_or(Value::Null),
            -32600,
            "Invalid Request: `method` must be a string",
        ));
    };

    // Notifications (no `id` field) must not produce any response.
    let req_id = id?;

    let params = obj.get("params");
    match method {
        "initialize" => Some(handle_initialize(req_id, params)),
        "ping" => Some(jsonrpc_result(req_id, json!({}))),
        "tools/list" => Some(jsonrpc_result(
            req_id,
            json!({ "tools": tool_definitions() }),
        )),
        "tools/call" => Some(handle_tools_call(repo_path, req_id, params)),
        other => Some(jsonrpc_error(
            req_id,
            -32601,
            format!("Method not found: {other}"),
        )),
    }
}

fn handle_initialize(id: Value, params: Option<&Value>) -> Value {
    let requested = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str);
    let negotiated = match requested {
        Some(v) if SUPPORTED_PROTOCOL_VERSIONS.contains(&v) => v,
        _ => DEFAULT_PROTOCOL_VERSION,
    };

    jsonrpc_result(
        id,
        json!({
            "protocolVersion": negotiated,
            "capabilities": {
                "tools": {}
            },
            "serverInfo": {
                "name": "taut",
                "version": env!("CARGO_PKG_VERSION")
            },
            "instructions": "Pull-only taut server exposing two read-only tools (taut_receipt, taut_impact) and taut_replay_plan (dry-run by default; executes an explicit cmd in an isolated temp dir only when execute=true)."
        }),
    )
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "taut_receipt",
            "description": "Compute a compact X-Ray Receipt (shifted existing test expectations, security header diffs, snapped cross-boundary wires, and optional lane violations) for a commit, base..head range, or uncommitted working tree.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Git range (`base..head`, `base...head`) or single commit rev. Omit for HEAD unless `working` is true."
                    },
                    "base": {
                        "type": "string",
                        "description": "Optional explicit base rev (alternative to `target`)."
                    },
                    "head": {
                        "type": "string",
                        "description": "Optional explicit head rev (defaults to HEAD when `base` is set)."
                    },
                    "working": {
                        "type": "boolean",
                        "description": "Inspect uncommitted working-tree changes against HEAD.",
                        "default": false
                    },
                    "allow": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Inline allow glob(s); overrides any saved worktree lane."
                    },
                    "forbid": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Inline forbid glob(s); overrides any saved worktree lane and always beats allow."
                    },
                    "no_lane": {
                        "type": "boolean",
                        "description": "Ignore any saved worktree lane.",
                        "default": false
                    },
                    "all": {
                        "type": "boolean",
                        "description": "Expand all assertion shifts without compacting per test function.",
                        "default": false
                    },
                    "strict": {
                        "type": "boolean",
                        "description": "Escalate routine Severity::Info assertion updates from `info_only` to `flagged`.",
                        "default": false
                    }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "taut_impact",
            "description": "Map cross-boundary wires (CSS classes/vars, HTML IDs, data-testid, env vars, API routes) defined in or consumed by the given repo-relative file(s).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["paths"],
                "properties": {
                    "paths": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 100,
                        "items": { "type": "string" },
                        "description": "One or more repo-relative file paths to inspect."
                    },
                    "rev": {
                        "type": "string",
                        "description": "Git revision to inspect (default: HEAD).",
                        "default": "HEAD"
                    },
                    "working": {
                        "type": "boolean",
                        "description": "Inspect uncommitted working-tree state instead of a commit.",
                        "default": false
                    }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "taut_replay_plan",
            "description": "Build a dry-run Base Replay plan showing which untouched `base` test/fixture files would be restored onto `head`. Only executes when BOTH `execute: true` and an explicit `cmd` are provided, always in isolated mode (writes zero bytes to the source repo).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Git range (`base..head`, `base...head`) or single commit rev (default: HEAD)."
                    },
                    "base": {
                        "type": "string",
                        "description": "Optional explicit base rev (alternative to `target`)."
                    },
                    "head": {
                        "type": "string",
                        "description": "Optional explicit head rev (defaults to HEAD when `base` is set)."
                    },
                    "cmd": {
                        "type": "string",
                        "description": "Explicit test command. Required when `execute` is true."
                    },
                    "execute": {
                        "type": "boolean",
                        "description": "If true (and `cmd` is explicitly provided), execute Base Replay in isolated temp mode.",
                        "default": false
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 300,
                        "description": "Execution timeout in seconds (1–300, default: 60).",
                        "default": 60
                    }
                }
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": true
            }
        }
    ])
}

fn handle_tools_call(repo_path: &Path, id: Value, params: Option<&Value>) -> Value {
    let Some(params_obj) = params.and_then(Value::as_object) else {
        return jsonrpc_error(id, -32602, "Invalid params: expected JSON object");
    };

    let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
        return jsonrpc_error(id, -32602, "Invalid params: missing string `name`");
    };

    let empty_args = Map::new();
    let args = match params_obj.get("arguments") {
        None | Some(Value::Null) => &empty_args,
        Some(Value::Object(map)) => map,
        Some(_) => {
            return jsonrpc_error(
                id,
                -32602,
                "Invalid params: `arguments` must be a JSON object",
            );
        }
    };

    let outcome = match tool_name {
        "taut_receipt" => call_taut_receipt(repo_path, args),
        "taut_impact" => call_taut_impact(repo_path, args),
        "taut_replay_plan" => call_taut_replay_plan(repo_path, args),
        other => {
            return jsonrpc_error(id, -32602, format!("Unknown tool: {other}"));
        }
    };

    match outcome {
        Ok(payload) => {
            let text = serialize_bounded(&payload, MAX_OUTPUT_BYTES);
            jsonrpc_result(
                id,
                json!({
                    "content": [{ "type": "text", "text": text }],
                    "isError": false
                }),
            )
        }
        Err(err_msg) => jsonrpc_result(
            id,
            json!({
                "content": [{ "type": "text", "text": truncate_bytes(&err_msg, MAX_OUTPUT_BYTES) }],
                "isError": true
            }),
        ),
    }
}

// ---------------------------------------------------------------------------
// Tool implementations
// ---------------------------------------------------------------------------

fn call_taut_receipt(repo_path: &Path, args: &Map<String, Value>) -> Result<Value, String> {
    reject_unknown_keys(
        args,
        &[
            "target", "base", "head", "working", "allow", "forbid", "no_lane", "all", "strict",
        ],
    )?;

    let target = opt_string(args, "target")?;
    let base_arg = opt_string(args, "base")?;
    let head_arg = opt_string(args, "head")?;
    let working = opt_bool(args, "working")?.unwrap_or(false);
    let no_lane = opt_bool(args, "no_lane")?.unwrap_or(false);
    let show_all = opt_bool(args, "all")?.unwrap_or(false);
    let strict = opt_bool(args, "strict")?.unwrap_or(false);
    let allow = opt_string_vec(args, "allow", MAX_LANE_GLOBS)?;
    let forbid = opt_string_vec(args, "forbid", MAX_LANE_GLOBS)?;

    for g in allow.iter().chain(forbid.iter()) {
        if g.is_empty() || g.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
            return Err("lane glob must be non-empty and contain no control characters".into());
        }
    }

    if working && (target.is_some() || base_arg.is_some() || head_arg.is_some()) {
        return Err("`working: true` cannot be combined with `target`, `base`, or `head`".into());
    }
    if target.is_some() && (base_arg.is_some() || head_arg.is_some()) {
        return Err("provide either `target` or `base`/`head`, not both".into());
    }

    let mut repo = GitRepo::open(repo_path)?;
    let (base, head, label) = if working {
        if repo.has_commits() {
            let head_sha = repo.resolve_commit("HEAD")?;
            (
                head_sha,
                WORKTREE_REV.to_string(),
                "HEAD..WORKTREE".to_string(),
            )
        } else {
            (
                EMPTY_TREE_REV.to_string(),
                WORKTREE_REV.to_string(),
                "EMPTY..WORKTREE".to_string(),
            )
        }
    } else if target.is_none() && base_arg.is_none() && head_arg.is_none() && !repo.has_commits() {
        (
            EMPTY_TREE_REV.to_string(),
            WORKTREE_REV.to_string(),
            "EMPTY..WORKTREE (Day-0)".to_string(),
        )
    } else {
        resolve_tool_range(&repo, target, base_arg, head_arg)?
    };

    let cli_lane = LaneConfig {
        allow,
        forbid,
        note: None,
    };
    let active_lane = if !cli_lane.is_empty() {
        Some(cli_lane)
    } else if !no_lane {
        lanes::load_lane(&repo)?
    } else {
        None
    };

    let receipt = run_check_receipt(
        &mut repo,
        &base,
        &head,
        label,
        active_lane.as_ref(),
        !show_all,
        strict,
    )?;

    serde_json::to_value(&receipt).map_err(|e| format!("failed to serialize receipt: {e}"))
}

fn call_taut_impact(repo_path: &Path, args: &Map<String, Value>) -> Result<Value, String> {
    reject_unknown_keys(args, &["paths", "rev", "working"])?;

    let raw_paths = req_string_vec(args, "paths", MAX_IMPACT_PATHS)?;
    let rev_arg = opt_string(args, "rev")?.unwrap_or("HEAD");
    let working = opt_bool(args, "working")?.unwrap_or(false);

    let t0 = Instant::now();
    let mut repo = GitRepo::open(repo_path)?;

    let mut clean_paths = Vec::with_capacity(raw_paths.len());
    for raw in &raw_paths {
        let normalized = validate_repo_rel_path(&repo.root, raw)?;
        clean_paths.push(normalized);
    }

    let rev = if working || (!repo.has_commits() && rev_arg == "HEAD") {
        WORKTREE_REV.to_string()
    } else {
        validate_rev(rev_arg)?;
        repo.resolve_commit(rev_arg)?
    };

    let impacts = wires::analyze_impact(&mut repo, &rev, &clean_paths);
    let all_scars = crate::scars::load_all_scars(&repo).unwrap_or_default();
    let matched_scars = crate::scars::match_scars(&all_scars, &clean_paths);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let report = ImpactReport {
        rev: if rev == WORKTREE_REV {
            "WORKTREE".to_string()
        } else {
            rev_arg.to_string()
        },
        paths: clean_paths,
        impacts,
        matched_scars,
        elapsed_ms,
    };

    serde_json::to_value(&report).map_err(|e| format!("failed to serialize impact report: {e}"))
}

fn call_taut_replay_plan(repo_path: &Path, args: &Map<String, Value>) -> Result<Value, String> {
    reject_unknown_keys(
        args,
        &["target", "base", "head", "cmd", "execute", "timeout_secs"],
    )?;

    let target = opt_string(args, "target")?;
    let base_arg = opt_string(args, "base")?;
    let head_arg = opt_string(args, "head")?;
    let cmd = opt_string(args, "cmd")?;
    let execute = opt_bool(args, "execute")?.unwrap_or(false);
    let timeout_secs = opt_u64(args, "timeout_secs")?.unwrap_or(DEFAULT_REPLAY_TIMEOUT_SECS);

    if target.is_some() && (base_arg.is_some() || head_arg.is_some()) {
        return Err("provide either `target` or `base`/`head`, not both".into());
    }
    if timeout_secs == 0 || timeout_secs > MAX_REPLAY_TIMEOUT_SECS {
        return Err(format!(
            "`timeout_secs` must be between 1 and {MAX_REPLAY_TIMEOUT_SECS}"
        ));
    }
    if let Some(c) = cmd {
        if c.contains('\0') {
            return Err("`cmd` must not contain NUL bytes".into());
        }
    }

    if execute {
        let has_cmd = cmd.is_some_and(|c| !c.trim().is_empty());
        if !has_cmd {
            return Err(
                "`execute: true` requires an explicit non-empty `cmd` parameter (MCP never auto-executes inferred commands)"
                    .into(),
            );
        }
    }

    let mut repo = GitRepo::open(repo_path)?;
    let (base, head, label) = resolve_tool_range(&repo, target, base_arg, head_arg)?;
    // Use unfiltered changes so binary fixtures & snapshots under tests/ are never hidden from Replay.
    let changes = repo.diff_name_status_unfiltered(&base, &head)?;

    // MCP always uses Isolated mode so zero bytes are ever written inside the source repo.
    let options = ReplayOptions {
        mode: ReplayMode::Isolated,
        explicit_cmd: cmd.map(String::from),
        timeout_secs,
        cache_dir: None,
        keep_going: false,
    };

    if !execute {
        let plan = replay::build_plan(&mut repo, &base, &changes, &options);
        return Ok(json!({
            "label": label,
            "executed": false,
            "plan": plan,
        }));
    }

    let report = replay::run_replay(&mut repo, &base, &head, &changes, &options)?;
    Ok(json!({
        "label": label,
        "executed": true,
        "report": report,
    }))
}

// ---------------------------------------------------------------------------
// Input validation & bounded serialization helpers
// ---------------------------------------------------------------------------

fn resolve_tool_range(
    repo: &GitRepo,
    target: Option<&str>,
    base_arg: Option<&str>,
    head_arg: Option<&str>,
) -> Result<(String, String, String), String> {
    if let Some(t) = target {
        return repo.resolve_range(Some(t));
    }
    match (base_arg, head_arg) {
        (Some(b), Some(h)) => {
            let base_sha = repo.resolve_commit(b)?;
            let head_sha = repo.resolve_commit(h)?;
            Ok((base_sha, head_sha, format!("{b}..{h}")))
        }
        (Some(b), None) => {
            let base_sha = repo.resolve_commit(b)?;
            let head_sha = repo.resolve_commit("HEAD")?;
            Ok((base_sha, head_sha, format!("{b}..HEAD")))
        }
        (None, Some(h)) => repo.resolve_range(Some(h)),
        (None, None) => repo.resolve_range(None),
    }
}

/// Validates and normalizes a repo-relative file path for MCP tool calls.
/// Normalizes Windows `\` separators to `/`, and rejects absolute paths,
/// Windows drive prefixes (`C:...`), `..` traversal, leading `-`, control
/// characters, and symlinks resolving outside `repo_root`.
fn validate_repo_rel_path(repo_root: &Path, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("path must not be empty".into());
    }
    if trimmed.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(format!(
            "invalid path `{trimmed}`: contains control characters"
        ));
    }
    let slash_norm = trimmed.replace('\\', "/");
    if slash_norm.starts_with('/') {
        return Err(format!("invalid path `{trimmed}`: must be repo-relative"));
    }
    let bytes = slash_norm.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(format!(
            "invalid path `{trimmed}`: Windows drive paths are forbidden"
        ));
    }

    let mut clean_parts: Vec<&str> = Vec::new();
    for comp in Path::new(&slash_norm).components() {
        match comp {
            Component::Normal(os) => {
                let seg = os
                    .to_str()
                    .ok_or_else(|| format!("invalid UTF-8 in path `{trimmed}`"))?;
                clean_parts.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "invalid path `{trimmed}`: path traversal outside repository is forbidden"
                ));
            }
        }
    }

    if clean_parts.is_empty() {
        return Err(format!("invalid path `{trimmed}`: resolves to empty path"));
    }

    let normalized = clean_parts.join("/");
    if normalized.starts_with('-') {
        return Err(format!(
            "invalid path `{normalized}`: must not start with '-'"
        ));
    }

    // If the path exists on disk, ensure it does not symlink outside `repo_root`.
    let candidate = clean_parts
        .iter()
        .fold(repo_root.to_path_buf(), |acc, seg| acc.join(seg));
    if fs::symlink_metadata(&candidate).is_ok() {
        let canon_root = fs::canonicalize(repo_root)
            .map_err(|e| format!("failed to canonicalize repo root: {e}"))?;
        let canon_target = fs::canonicalize(&candidate)
            .map_err(|_| format!("invalid path `{normalized}`: dangling or unreadable symlink"))?;
        if !canon_target.starts_with(&canon_root) {
            return Err(format!(
                "invalid path `{normalized}`: symlink resolves outside repository"
            ));
        }
    }

    Ok(normalized)
}

fn reject_unknown_keys(args: &Map<String, Value>, allowed: &[&str]) -> Result<(), String> {
    for key in args.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unexpected parameter `{key}`"));
        }
    }
    Ok(())
}

fn opt_string<'a>(args: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("parameter `{key}` must be a string")),
    }
}

fn opt_bool(args: &Map<String, Value>, key: &str) -> Result<Option<bool>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("parameter `{key}` must be a boolean")),
    }
}

fn opt_u64(args: &Map<String, Value>, key: &str) -> Result<Option<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("parameter `{key}` must be a positive integer")),
        Some(_) => Err(format!("parameter `{key}` must be an integer")),
    }
}

fn opt_string_vec(
    args: &Map<String, Value>,
    key: &str,
    max_items: usize,
) -> Result<Vec<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            if arr.len() > max_items {
                return Err(format!(
                    "parameter `{key}` exceeds maximum of {max_items} item(s)"
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| format!("all entries in `{key}` must be strings"))?;
                out.push(s.to_string());
            }
            Ok(out)
        }
        Some(_) => Err(format!("parameter `{key}` must be an array of strings")),
    }
}

fn req_string_vec(
    args: &Map<String, Value>,
    key: &str,
    max_items: usize,
) -> Result<Vec<String>, String> {
    let vals = opt_string_vec(args, key, max_items)?;
    if vals.is_empty() {
        return Err(format!(
            "parameter `{key}` must be a non-empty array of strings"
        ));
    }
    Ok(vals)
}

fn serialize_bounded(value: &Value, max_bytes: usize) -> String {
    let raw = serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string());
    if raw.len() <= max_bytes {
        return raw;
    }
    let compact = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string());
    if compact.len() <= max_bytes {
        return compact;
    }

    let make_envelope = |preview_raw_limit: usize| -> String {
        let preview = truncate_bytes(&compact, preview_raw_limit);
        serde_json::to_string(&json!({
            "truncated": true,
            "original_bytes": compact.len(),
            "max_bytes": max_bytes,
            "preview": preview,
        }))
        .unwrap_or_else(|_| r#"{"truncated":true}"#.to_string())
    };

    // Binary-search the largest raw preview slice whose JSON-escaped envelope
    // strictly fits within `max_bytes` (handles quote- and escape-heavy JSON).
    let empty_env = make_envelope(0);
    if empty_env.len() > max_bytes {
        let minimal = r#"{"truncated":true}"#;
        return if minimal.len() <= max_bytes {
            minimal.to_string()
        } else {
            "{}".to_string()
        };
    }

    let mut lo = 0usize;
    let mut hi = compact.len().min(max_bytes);
    let mut best = empty_env;

    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        let candidate = make_envelope(mid);
        if candidate.len() <= max_bytes {
            best = candidate;
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }

    best
}

fn truncate_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn make_temp_repo(name: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "taut-v3-mcp-test-{name}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        run_git(&dir, &["init", "-b", "main"]);
        run_git(&dir, &["config", "user.email", "test@taut.dev"]);
        run_git(&dir, &["config", "user.name", "Taut Test"]);
        fs::write(
            dir.join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        )
        .unwrap();
        run_git(&dir, &["add", "."]);
        run_git(&dir, &["commit", "-m", "initial"]);
        dir
    }

    fn run_git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn handshake_ping_and_tools_list() {
        let dir = make_temp_repo("handshake");
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
            "\n"
        );
        let mut out = Vec::new();
        serve_io(&dir, Cursor::new(input.as_bytes()), &mut out).expect("serve_io");

        let lines: Vec<&str> = std::str::from_utf8(&out).unwrap().lines().collect();
        // Notification produces NO response -> 3 responses for 4 messages.
        assert_eq!(lines.len(), 3);

        let r1: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(r1["id"], 1);
        assert_eq!(r1["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(r1["result"]["serverInfo"]["name"], "taut");

        let r2: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(r2["id"], 2);
        assert_eq!(r2["result"], json!({}));

        let r3: Value = serde_json::from_str(lines[2]).unwrap();
        let tools = r3["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 3);
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            vec!["taut_receipt", "taut_impact", "taut_replay_plan"]
        );

        // Security invariant (H1): only truly read-only tools advertise readOnlyHint=true.
        assert_eq!(tools[0]["annotations"]["readOnlyHint"], true);
        assert_eq!(tools[1]["annotations"]["readOnlyHint"], true);
        assert_eq!(tools[2]["annotations"]["readOnlyHint"], false);
        assert_eq!(tools[2]["annotations"]["openWorldHint"], true);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_json_and_oversized_payload_never_panic() {
        let dir = make_temp_repo("errors");
        let huge = "x".repeat(MAX_REQUEST_LINE_BYTES + 1024);
        let input = format!(
            "{{not json\n{}\n{{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"unknown/op\"}}\n{{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"ping\"}}\n",
            huge
        );

        let mut out = Vec::new();
        serve_io(&dir, Cursor::new(input.as_bytes()), &mut out).expect("serve_io");
        let lines: Vec<&str> = std::str::from_utf8(&out).unwrap().lines().collect();
        assert_eq!(lines.len(), 4);

        let e_parse: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(e_parse["error"]["code"], -32700);

        let e_big: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(e_big["error"]["code"], -32600);

        let e_method: Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(e_method["error"]["code"], -32601);

        let ok_ping: Value = serde_json::from_str(lines[3]).unwrap();
        assert_eq!(ok_ping["id"], 10);
        assert_eq!(ok_ping["result"], json!({}));

        // Invalid UTF-8 bytes on stdin must emit -32700 without terminating the server.
        let mut raw_input = Vec::new();
        raw_input.extend_from_slice(&[0xff, 0xfe, b'\n']);
        raw_input.extend_from_slice(br#"{"jsonrpc":"2.0","id":11,"method":"ping"}"#);
        raw_input.push(b'\n');
        let mut out2 = Vec::new();
        serve_io(&dir, Cursor::new(raw_input), &mut out2).expect("serve_io invalid utf8");
        let lines2: Vec<&str> = std::str::from_utf8(&out2).unwrap().lines().collect();
        assert_eq!(lines2.len(), 2);
        let e_utf8: Value = serde_json::from_str(lines2[0]).unwrap();
        assert_eq!(e_utf8["error"]["code"], -32700);
        let ok_after: Value = serde_json::from_str(lines2[1]).unwrap();
        assert_eq!(ok_after["id"], 11);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tool_calls_validate_inputs_and_block_escapes() {
        let dir = make_temp_repo("tools");

        // 1. taut_receipt succeeds on root commit.
        let r_receipt = handle_json_line(
            &dir,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"taut_receipt","arguments":{}}}"#,
        )
        .unwrap();
        assert_eq!(r_receipt["result"]["isError"], false);

        // 2. taut_impact rejects path traversal `../../etc/passwd`.
        let r_escape = handle_json_line(
            &dir,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"taut_impact","arguments":{"paths":["../../etc/passwd"]}}}"#,
        )
        .unwrap();
        assert_eq!(r_escape["result"]["isError"], true);
        assert!(r_escape["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("traversal"));

        // 3. taut_impact rejects leading `-` argument injection.
        let r_dash = handle_json_line(
            &dir,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"taut_impact","arguments":{"paths":["--exec=sh"]}}}"#,
        )
        .unwrap();
        assert_eq!(r_dash["result"]["isError"], true);

        // 4. taut_impact succeeds on valid repo-relative path (both `/` and Windows `\`).
        let r_impact = handle_json_line(
            &dir,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"taut_impact","arguments":{"paths":["./src/lib.rs","src\\lib.rs"]}}}"#,
        )
        .unwrap();
        assert_eq!(r_impact["result"]["isError"], false);

        // 4b. taut_impact rejects Windows drive prefix and backslash traversal.
        let r_win_drive = handle_json_line(
            &dir,
            r#"{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"taut_impact","arguments":{"paths":["C:\\Windows\\win.ini"]}}}"#,
        )
        .unwrap();
        assert_eq!(r_win_drive["result"]["isError"], true);

        let r_win_trav = handle_json_line(
            &dir,
            r#"{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"taut_impact","arguments":{"paths":["..\\..\\etc\\passwd"]}}}"#,
        )
        .unwrap();
        assert_eq!(r_win_trav["result"]["isError"], true);

        // 5. taut_replay_plan dry-run succeeds without cmd.
        let r_plan = handle_json_line(
            &dir,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"taut_replay_plan","arguments":{}}}"#,
        )
        .unwrap();
        assert_eq!(r_plan["result"]["isError"], false);

        // 6. taut_replay_plan with execute=true but missing cmd is rejected!
        let r_no_cmd = handle_json_line(
            &dir,
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"taut_replay_plan","arguments":{"execute":true}}}"#,
        )
        .unwrap();
        assert_eq!(r_no_cmd["result"]["isError"], true);
        assert!(r_no_cmd["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("explicit non-empty `cmd`"));

        // 7. taut_receipt rejects flag-injected revision.
        let r_bad_rev = handle_json_line(
            &dir,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"taut_receipt","arguments":{"target":"--exec=id"}}}"#,
        )
        .unwrap();
        assert_eq!(r_bad_rev["result"]["isError"], true);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounded_serialization_caps_oversized_payloads() {
        let huge = json!({ "blob": "a".repeat(MAX_OUTPUT_BYTES * 2) });
        let out = serialize_bounded(&huge, MAX_OUTPUT_BYTES);
        assert!(out.len() <= MAX_OUTPUT_BYTES);
        let parsed: Value = serde_json::from_str(&out).expect("still valid json");
        assert_eq!(parsed["truncated"], true);

        // Quote-heavy JSON where JSON-escaping doubles byte length must STILL fit <= MAX_OUTPUT_BYTES.
        let quote_heavy = json!({
            "items": (0..3000)
                .map(|i| format!(r#"{{"k":"v\"quote\"{i}","p":"\"\"\"\"\"\"\""}}"#))
                .collect::<Vec<_>>()
        });
        let out2 = serialize_bounded(&quote_heavy, MAX_OUTPUT_BYTES);
        assert!(
            out2.len() <= MAX_OUTPUT_BYTES,
            "quote-heavy output exceeded cap: {} > {}",
            out2.len(),
            MAX_OUTPUT_BYTES
        );
        let parsed2: Value = serde_json::from_str(&out2).expect("quote-heavy still valid json");
        assert_eq!(parsed2["truncated"], true);
    }

    #[test]
    fn taut_receipt_exposes_severity_counts_and_strict_mode() {
        let dir = make_temp_repo("severity");
        fs::create_dir_all(dir.join("tests")).unwrap();
        fs::write(
            dir.join("tests/counts.rs"),
            "#[test]\nfn test_items() {\n    assert_eq!(items.len(), 2);\n}\n",
        )
        .unwrap();
        run_git(&dir, &["add", "."]);
        run_git(&dir, &["commit", "-m", "add test"]);

        // Routine count update (2 -> 3) is InfoOnly by default, Flagged with strict=true.
        fs::write(
            dir.join("tests/counts.rs"),
            "#[test]\nfn test_items() {\n    assert_eq!(items.len(), 3);\n}\n",
        )
        .unwrap();

        let r_default = handle_json_line(
            &dir,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"taut_receipt","arguments":{"working":true}}}"#,
        )
        .unwrap();
        assert_eq!(r_default["result"]["isError"], false);
        let payload: Value =
            serde_json::from_str(r_default["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(payload["verdict"], "info_only");
        assert_eq!(payload["high_count"], 0);
        assert_eq!(payload["info_count"], 1);
        assert_eq!(payload["xray_findings"][0]["severity"], "info");

        let r_strict = handle_json_line(
            &dir,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"taut_receipt","arguments":{"working":true,"strict":true}}}"#,
        )
        .unwrap();
        let strict_payload: Value =
            serde_json::from_str(r_strict["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(strict_payload["verdict"], "flagged");
        assert_eq!(strict_payload["high_count"], 0);
        assert_eq!(strict_payload["info_count"], 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
