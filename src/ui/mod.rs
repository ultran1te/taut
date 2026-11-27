//! High-Tensile Industrial CLI presentation layer and interactive TUI for `taut`.
//!
//! Submodule ownership:
//! - `src/ui/mod.rs` (`@architect`): shared `ColorMode` and `UiOptions` contracts.
//! - `src/ui/theme.rs` (`@engine`): palette, `TensionState`, color detection, terminal sanitization.
//! - `src/ui/render.rs` (`@engine`): issue-first diagnostic rail views (incl. `render_init`) & compact `--agent` formatting.
//! - `src/ui/tui.rs` (`@xray`): cross-platform flicker-free `crossterm` interactive views.

pub mod render;
pub mod theme;
pub mod tui;

use std::io::IsTerminal;

/// Controls whether ANSI escape styling may be emitted on stdout/stderr.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorMode {
    /// Auto-detect from TTY, `NO_COLOR`, `CLICOLOR`, `CLICOLOR_FORCE`, and `TERM`.
    Auto,
    /// Never emit ANSI escape bytes (`--no-color`, `--agent`, or `--json`).
    Never,
    /// Force ANSI escape styling on.
    Always,
}

/// CLI presentation options shared across all subcommands, renderers, and interactive views.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UiOptions {
    pub color: ColorMode,
    pub agent: bool,
    pub no_input: bool,
    pub json: bool,
}

impl Default for UiOptions {
    fn default() -> Self {
        Self {
            color: ColorMode::Auto,
            agent: false,
            no_input: false,
            json: false,
        }
    }
}

impl UiOptions {
    /// Constructs `UiOptions` from parsed global CLI flags.
    pub fn from_cli(no_color: bool, agent: bool, no_input: bool, json: bool) -> Self {
        let color = if no_color || agent || json {
            ColorMode::Never
        } else {
            ColorMode::Auto
        };
        Self {
            color,
            agent,
            no_input,
            json,
        }
    }

    /// Returns true only when both stdin and stdout are interactive TTYs,
    /// `TERM` is not `dumb`, and `--no-input`, `--agent`, and `--json` are all disabled.
    pub fn can_interact(&self) -> bool {
        self.can_interact_with(
            std::io::stdin().is_terminal(),
            std::io::stdout().is_terminal(),
            |k| std::env::var(k).ok(),
        )
    }

    /// Testable core of `can_interact()` without mutating process-wide environment variables.
    pub fn can_interact_with<F>(&self, stdin_tty: bool, stdout_tty: bool, get_env: F) -> bool
    where
        F: Fn(&str) -> Option<String>,
    {
        if self.agent || self.no_input || self.json || !stdin_tty || !stdout_tty {
            return false;
        }
        if get_env("TERM").is_some_and(|t| t.trim().eq_ignore_ascii_case("dumb")) {
            return false;
        }
        true
    }

    /// Resolves the active `Theme` for the current process environment and terminal.
    pub fn theme(&self) -> theme::Theme {
        theme::Theme::detect(*self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn can_interact_rejects_term_dumb_and_non_interactive_flags() {
        let base = UiOptions::from_cli(false, false, false, false);
        assert!(base.can_interact_with(true, true, |_| Some("xterm-256color".into())));
        // Windows consoles commonly leave TERM unset — still interactive when TTYs are true.
        assert!(base.can_interact_with(true, true, |_| None));
        assert!(!base.can_interact_with(true, true, |_| Some("dumb".into())));
        assert!(!base.can_interact_with(true, true, |_| Some("DUMB".into())));
        assert!(!base.can_interact_with(false, true, |_| Some("xterm-256color".into())));
        assert!(!base.can_interact_with(true, false, |_| Some("xterm-256color".into())));

        let agent = UiOptions::from_cli(false, true, false, false);
        assert!(!agent.can_interact_with(true, true, |_| Some("xterm-256color".into())));

        let no_input = UiOptions::from_cli(false, false, true, false);
        assert!(!no_input.can_interact_with(true, true, |_| Some("xterm-256color".into())));

        let json = UiOptions::from_cli(false, false, false, true);
        assert!(!json.can_interact_with(true, true, |_| Some("xterm-256color".into())));
    }
}
