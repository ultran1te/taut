//! Shared public data types for taut 3.0.
//!
//! Every public struct and enum derives `Debug`, `Clone`, and `Serialize` so
//! all subcommands, hooks, and MCP tools share one clean, stable schema.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Git primitives
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitInfo {
    pub hash: String,
    pub short_hash: String,
    pub parent: Option<String>,
    pub date: String,
    pub subject: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Added,
    Modified,
    Deleted,
    Renamed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChange {
    pub kind: ChangeKind,
    pub old_path: String,
    pub new_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeInfo {
    pub path: String,
    pub head: String,
    pub branch: Option<String>,
}

// ---------------------------------------------------------------------------
// X-Ray (semantic test & security-header shift detection)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Actionable red flag: lane violation, snapped wire, security header shift,
    /// removed/skipped test, deleted assertion, polarity flip, 4xx/5xx->2xx downgrade,
    /// security/auth expectation change, or weakened assertion check.
    High,
    /// Routine expected-value update (e.g. copy wording tweak or count bump without
    /// polarity, security, or HTTP error-downgrade risk).
    Info,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Severity::High => "HIGH",
            Severity::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    TestRemoved,
    TestSkipped,
    AssertionChanged,
    AssertionDeleted,
    SecurityHeaderChanged,
    GuardrailWeakened,
    ScarViolated,
}

impl FindingKind {
    pub fn label(&self) -> &'static str {
        match self {
            FindingKind::TestRemoved => "TEST REMOVED",
            FindingKind::TestSkipped => "TEST SKIPPED",
            FindingKind::AssertionChanged => "ASSERTION CHANGED",
            FindingKind::AssertionDeleted => "ASSERTION DELETED",
            FindingKind::SecurityHeaderChanged => "SECURITY HEADER",
            FindingKind::GuardrailWeakened => "GUARDRAIL WEAKENED",
            FindingKind::ScarViolated => "SCAR VIOLATED",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XrayFinding {
    pub kind: FindingKind,
    pub severity: Severity,
    pub file: String,
    pub scope: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct XrayResult {
    pub findings: Vec<XrayFinding>,
    pub prod_files_changed: usize,
    pub test_files_changed: usize,
    #[serde(default)]
    pub other_files_changed: usize,
    #[serde(default)]
    pub inline_test_files: usize,
    pub new_tests_added: usize,
}

// ---------------------------------------------------------------------------
// Cross-boundary Wires, Impact & Parallel Worktree Collisions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireKind {
    CssClass,
    CssVar,
    HtmlId,
    DataTestId,
    EnvVar,
    ApiRoute,
    Metric,
}

impl WireKind {
    pub fn label(&self) -> &'static str {
        match self {
            WireKind::CssClass => "CSS class",
            WireKind::CssVar => "CSS var",
            WireKind::HtmlId => "HTML id",
            WireKind::DataTestId => "data-testid",
            WireKind::EnvVar => "Env var",
            WireKind::ApiRoute => "API route",
            WireKind::Metric => "Prometheus metric",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnappedWire {
    pub kind: WireKind,
    pub name: String,
    pub removed_from: String,
    pub still_used_in: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireRole {
    Provider,
    Consumer,
}

impl WireRole {
    pub fn label(&self) -> &'static str {
        match self {
            WireRole::Provider => "provider",
            WireRole::Consumer => "consumer",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireImpact {
    pub kind: WireKind,
    pub name: String,
    /// Repo-relative file from the queried path list where this wire appears.
    pub file: String,
    /// Whether `file` defines/provides or references/consumes this wire.
    pub role: WireRole,
    /// Counterpart files across the repo that consume (if Provider) or provide (if Consumer) this wire.
    pub counterpart_files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeCollision {
    pub kind: WireKind,
    pub name: String,
    pub remover_branch: String,
    pub removed_from: String,
    pub consumer_branch: String,
    pub added_in: String,
}

// ---------------------------------------------------------------------------
// Lanes (per-worktree untracked & inline allow/forbid boundaries)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneConfig {
    pub allow: Vec<String>,
    pub forbid: Vec<String>,
    pub note: Option<String>,
}

impl LaneConfig {
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.forbid.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "pattern")]
pub enum ViolationReason {
    OutsideAllow,
    Forbidden(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneViolation {
    pub path: String,
    pub reason: ViolationReason,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaneCheckReport {
    pub scope: String,
    pub files_checked: usize,
    pub in_lane: bool,
    pub violations: Vec<LaneViolation>,
    pub elapsed_ms: f64,
}

// ---------------------------------------------------------------------------
// Targeted Base Replay (Cached & Isolated)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayMode {
    /// Reuses a single persistent fixed-path scratch worktree protected by an atomic lockfile.
    #[default]
    Cached,
    /// Exports `head` via `git archive` into a fresh temporary directory; writes zero bytes to the source repo.
    Isolated,
}

impl ReplayMode {
    pub fn label(&self) -> &'static str {
        match self {
            ReplayMode::Cached => "cached",
            ReplayMode::Isolated => "isolated",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayVerdict {
    /// No existing dedicated test files or test fixtures were modified/deleted.
    SkippedNoTestChanges,
    /// Untouched `base` tests still PASSED against `head` production code.
    RefactorSafe,
    /// Untouched `base` tests FAILED at runtime/assertion against `head` production code.
    BehaviorBroken,
    /// Untouched `base` tests failed to compile/import against `head` (API/signature reshaped).
    InterfaceChanged,
    /// Replay command exceeded timeout.
    TimedOut,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoredFile {
    pub old_path: String,
    pub new_path: String,
    pub kind: ChangeKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayOptions {
    pub mode: ReplayMode,
    pub explicit_cmd: Option<String>,
    pub timeout_secs: u64,
    pub cache_dir: Option<PathBuf>,
    #[serde(default)]
    pub keep_going: bool,
}

impl Default for ReplayOptions {
    fn default() -> Self {
        Self {
            mode: ReplayMode::Cached,
            explicit_cmd: None,
            timeout_secs: 120,
            cache_dir: None,
            keep_going: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayPlan {
    pub mode: ReplayMode,
    pub restored_files: Vec<RestoredFile>,
    pub inline_test_files: Vec<String>,
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayTargetResult {
    pub target: String,
    pub verdict: ReplayVerdict,
    pub exit_code: Option<i32>,
    pub elapsed_ms: f64,
    pub highlights: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayReport {
    pub verdict: ReplayVerdict,
    pub mode: ReplayMode,
    pub scratch_dir: Option<String>,
    pub plan: ReplayPlan,
    pub exit_code: Option<i32>,
    pub elapsed_ms: f64,
    pub highlights: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_results: Vec<ReplayTargetResult>,
}

// ---------------------------------------------------------------------------
// Path-Scoped Scars (`taut scar`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scar {
    pub id: String,
    pub globs: Vec<String>,
    pub title: String,
    pub note: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forbid_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_regex: Option<String>,
    #[serde(default)]
    pub shared: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedScar {
    pub id: String,
    pub title: String,
    pub note: String,
    pub matched_files: Vec<String>,
    pub shared: bool,
}

// ---------------------------------------------------------------------------
// Unified Receipts & Reports
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckVerdict {
    Clean,
    CleanUnverified,
    InfoOnly,
    Flagged,
}

/// Alias for `CheckVerdict` used across receipt APIs.
pub type ReceiptVerdict = CheckVerdict;

impl CheckVerdict {
    pub fn label(&self) -> &'static str {
        match self {
            CheckVerdict::Clean => "CLEAN",
            CheckVerdict::CleanUnverified => "CLEAN (UNVERIFIED)",
            CheckVerdict::InfoOnly => "INFO ONLY",
            CheckVerdict::Flagged => "FLAGGED",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckReceipt {
    pub label: String,
    pub base: Option<String>,
    pub head: String,
    pub files_changed: usize,
    pub prod_files_changed: usize,
    pub test_files_changed: usize,
    #[serde(default)]
    pub other_files_changed: usize,
    #[serde(default)]
    pub inline_test_files: usize,
    pub new_tests_added: usize,
    pub coverage_note: Option<String>,
    #[serde(default)]
    pub lane_active: bool,
    #[serde(default)]
    pub base_not_ancestor: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range_warning: Option<String>,
    pub verdict: ReceiptVerdict,
    pub high_count: usize,
    pub info_count: usize,
    pub lane_violations: Vec<LaneViolation>,
    pub snapped_wires: Vec<SnappedWire>,
    pub xray_findings: Vec<XrayFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_scars: Vec<MatchedScar>,
    pub receipt_lines: Vec<String>,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanCommitEntry {
    pub commit: CommitInfo,
    pub high_count: usize,
    pub info_count: usize,
    pub receipt_lines: Vec<String>,
    pub snapped_wires: Vec<SnappedWire>,
    pub xray_findings: Vec<XrayFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub repo_root: String,
    pub scanned: usize,
    pub clean: usize,
    pub info_only: usize,
    pub flagged: usize,
    pub clean_pct: f64,
    pub info_only_pct: f64,
    pub high_risk_pct: f64,
    pub avg_receipt_lines_per_flagged: f64,
    pub snapped_wires_count: usize,
    pub security_headers_count: usize,
    #[serde(default)]
    pub infra_risks_count: usize,
    pub tests_removed_count: usize,
    pub tests_skipped_count: usize,
    pub assertions_changed_count: usize,
    pub assertions_changed_high_count: usize,
    pub assertions_changed_info_count: usize,
    pub assertions_deleted_count: usize,
    pub elapsed_ms: f64,
    pub flagged_commits: Vec<ScanCommitEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpactReport {
    pub rev: String,
    pub paths: Vec<String>,
    pub impacts: Vec<WireImpact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_scars: Vec<MatchedScar>,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeReport {
    #[serde(default)]
    pub total_worktrees: usize,
    pub checked_worktrees: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checked_branches: Vec<String>,
    #[serde(default)]
    pub skipped_merged: usize,
    #[serde(default)]
    pub skipped_duplicate: usize,
    #[serde(default)]
    pub skipped_internal: usize,
    pub collisions: Vec<WorktreeCollision>,
    pub elapsed_ms: f64,
}

// ---------------------------------------------------------------------------
// Agent Hooks
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookTarget {
    Claude,
    Cursor,
    Git,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookEvent {
    PostEdit,
    PreHandoff,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookInstallResult {
    pub target: HookTarget,
    pub path: String,
    pub already_installed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookRunResult {
    pub event: HookEvent,
    pub clean: bool,
    pub message: String,
    pub exit_code: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InitAction {
    Installed,
    AlreadyInstalled,
    Updated,
    Skipped,
}

impl InitAction {
    pub fn label(&self) -> &'static str {
        match self {
            InitAction::Installed => "installed",
            InitAction::AlreadyInstalled => "already installed",
            InitAction::Updated => "updated",
            InitAction::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitTargetStatus {
    pub target: HookTarget,
    pub action: InitAction,
    pub path: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitResult {
    pub repo_root: String,
    pub blocking: bool,
    pub targets: Vec<InitTargetStatus>,
    pub tracked_files_modified: bool,
}
