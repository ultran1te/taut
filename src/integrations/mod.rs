//! Agent Hooks, local-first `taut init`, and thin pull-only stdio MCP server
//! (owned by `@integrations`).
//!
//! Frozen public contract:
//! - `print_hook_config(target: HookTarget) -> String`
//! - `install_hook(repo_path: &Path, target: HookTarget) -> Result<HookInstallResult, String>`
//! - `run_init(repo_path: &Path, block: bool) -> Result<InitResult, String>`
//! - `run_hook(repo_path: &Path, event: HookEvent, strict: bool) -> Result<HookRunResult, String>`
//! - `run_hook_with_options(repo_path: &Path, event: HookEvent, strict: bool, advisory: bool, ui: UiOptions) -> Result<HookRunResult, String>`
//! - `run_mcp_server(repo_path: &Path) -> Result<(), String>`

pub mod hooks;
pub mod mcp;

pub use hooks::{install_hook, print_hook_config, run_hook, run_hook_with_options, run_init};
pub use mcp::run_mcp_server;
