//! High-Tensile Industrial palette, `TensionState`, color-respect policy,
//! and terminal escape sanitization (owned by `@engine`).

use std::io::IsTerminal;

use crossterm::style::{Color, Stylize};

use crate::ui::{ColorMode, UiOptions};

// High-Tensile Industrial RGB truecolor constants.
pub const TENSILE_CYAN_RGB: (u8, u8, u8) = (34, 211, 238); // #22D3EE
pub const EMERALD_WIRE_RGB: (u8, u8, u8) = (16, 185, 129); // #10B981
pub const AMBER_TENSION_RGB: (u8, u8, u8) = (245, 158, 11); // #F59E0B
pub const SIGNAL_VERMILION_RGB: (u8, u8, u8) = (239, 68, 68); // #EF4444
pub const VIOLET_OXIDE_RGB: (u8, u8, u8) = (167, 139, 250); // #A78BFA
pub const STEEL_BRIGHT_RGB: (u8, u8, u8) = (248, 250, 252); // #F8FAFC
pub const SLATE_BODY_RGB: (u8, u8, u8) = (203, 213, 225); // #CBD5E1
pub const GRAPHITE_MUTED_RGB: (u8, u8, u8) = (100, 116, 139); // #64748B

/// The four taut 3.1 Tension States (color + shape redundant).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TensionState {
    /// `◈──◈` — Emerald Wire `#10B981`: Clean / Verified / In Lane / Refactor Safe.
    Taut,
    /// `◈~~◈` — Amber Tension `#F59E0B`: Info-Only / Unverified / Interface Changed.
    Slack,
    /// `◈✕─◈` — Signal Vermilion `#EF4444`: High-Risk / Snapped Wire / Lane Spillover / Broken Replay / Collision.
    Snapped,
    /// `◈··◈` — Violet Oxide `#A78BFA`: Test Removed / Test Skipped / Assertion Deleted.
    Frayed,
}

impl TensionState {
    pub fn label(&self) -> &'static str {
        match self {
            TensionState::Taut => "TAUT",
            TensionState::Slack => "SLACK",
            TensionState::Snapped => "SNAPPED",
            TensionState::Frayed => "FRAYED",
        }
    }

    pub fn glyph(&self) -> &'static str {
        match self {
            TensionState::Taut => "◈──◈",
            TensionState::Slack => "◈~~◈",
            TensionState::Snapped => "◈✕─◈",
            TensionState::Frayed => "◈··◈",
        }
    }
}

/// Detected ANSI color capability for the active output stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorDepth {
    None,
    Ansi16,
    TrueColor,
}

/// Active theme configuration for rendering CLI and TUI views.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    pub depth: ColorDepth,
    pub agent: bool,
}

impl Theme {
    /// Detects the active theme from process environment variables and stdout TTY state.
    pub fn detect(opts: UiOptions) -> Self {
        let is_tty = std::io::stdout().is_terminal();
        Self::detect_with_env(opts, is_tty, |k| std::env::var(k).ok())
    }

    /// Deterministic color-policy detector (pure function for unit testing).
    ///
    /// Strict Color Respect Policy:
    /// - Disabled (`ColorDepth::None`, zero ANSI bytes) if `--no-color`, `--agent`, `--json`,
    ///   `NO_COLOR` (set & non-empty), `CLICOLOR=0`, `TERM=dumb`, or `!is_tty` (unless forced).
    /// - Forced to color if `CLICOLOR_FORCE` is set & non-empty (`!= "0"`) and none of the
    ///   explicit opt-outs (`--no-color`, `--agent`, `--json`, `NO_COLOR`, `CLICOLOR=0`,
    ///   `TERM=dumb`) are active.
    pub fn detect_with_env<F>(opts: UiOptions, is_tty: bool, get_env: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let depth = if opts.agent || opts.json || opts.color == ColorMode::Never {
            ColorDepth::None
        } else if opts.color == ColorMode::Always {
            detect_supported_depth(&get_env, true)
        } else {
            let no_color = get_env("NO_COLOR").is_some_and(|v| !v.is_empty());
            let clicolor_zero = get_env("CLICOLOR").as_deref() == Some("0");
            let term_dumb = get_env("TERM")
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("dumb"));

            if no_color || clicolor_zero || term_dumb {
                ColorDepth::None
            } else {
                let force = get_env("CLICOLOR_FORCE").is_some_and(|v| !v.is_empty() && v != "0");
                if force {
                    detect_supported_depth(&get_env, true)
                } else if !is_tty {
                    ColorDepth::None
                } else {
                    detect_supported_depth(&get_env, false)
                }
            }
        };

        Self {
            depth,
            agent: opts.agent,
        }
    }

    pub fn colors_enabled(&self) -> bool {
        self.depth != ColorDepth::None
    }

    fn resolve_color(&self, rgb: (u8, u8, u8), ansi16: Color) -> Option<Color> {
        match self.depth {
            ColorDepth::None => None,
            ColorDepth::Ansi16 => Some(ansi16),
            ColorDepth::TrueColor => Some(Color::Rgb {
                r: rgb.0,
                g: rgb.1,
                b: rgb.2,
            }),
        }
    }

    fn paint(&self, s: &str, rgb: (u8, u8, u8), ansi16: Color, bold: bool) -> String {
        let Some(color) = self.resolve_color(rgb, ansi16) else {
            return s.to_string();
        };
        if bold {
            format!("{}", s.with(color).bold())
        } else {
            format!("{}", s.with(color))
        }
    }

    pub fn cyan(&self, s: &str) -> String {
        self.paint(s, TENSILE_CYAN_RGB, Color::Cyan, false)
    }

    pub fn emerald(&self, s: &str) -> String {
        self.paint(s, EMERALD_WIRE_RGB, Color::Green, false)
    }

    pub fn amber(&self, s: &str) -> String {
        self.paint(s, AMBER_TENSION_RGB, Color::Yellow, false)
    }

    pub fn vermilion(&self, s: &str) -> String {
        self.paint(s, SIGNAL_VERMILION_RGB, Color::Red, false)
    }

    pub fn violet(&self, s: &str) -> String {
        self.paint(s, VIOLET_OXIDE_RGB, Color::Magenta, false)
    }

    pub fn bright(&self, s: &str) -> String {
        self.paint(s, STEEL_BRIGHT_RGB, Color::White, true)
    }

    pub fn body(&self, s: &str) -> String {
        self.paint(s, SLATE_BODY_RGB, Color::Grey, false)
    }

    pub fn muted(&self, s: &str) -> String {
        self.paint(s, GRAPHITE_MUTED_RGB, Color::DarkGrey, false)
    }

    pub fn state_glyph(&self, state: TensionState) -> String {
        self.state_text(state, state.glyph())
    }

    pub fn state_badge(&self, state: TensionState) -> String {
        let text = format!("{} {}", state.glyph(), state.label());
        let (rgb, ansi16) = state_palette(state);
        self.paint(&text, rgb, ansi16, true)
    }

    pub fn state_text(&self, state: TensionState, s: &str) -> String {
        let (rgb, ansi16) = state_palette(state);
        self.paint(s, rgb, ansi16, false)
    }
}

fn state_palette(state: TensionState) -> ((u8, u8, u8), Color) {
    match state {
        TensionState::Taut => (EMERALD_WIRE_RGB, Color::Green),
        TensionState::Slack => (AMBER_TENSION_RGB, Color::Yellow),
        TensionState::Snapped => (SIGNAL_VERMILION_RGB, Color::Red),
        TensionState::Frayed => (VIOLET_OXIDE_RGB, Color::Magenta),
    }
}

fn detect_supported_depth<F>(get_env: &F, forced: bool) -> ColorDepth
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(ct) = get_env("COLORTERM") {
        let lower = ct.to_ascii_lowercase();
        if lower.contains("truecolor") || lower.contains("24bit") {
            return ColorDepth::TrueColor;
        }
    }
    if get_env("WT_SESSION").is_some_and(|v| !v.is_empty()) {
        return ColorDepth::TrueColor;
    }
    if let Some(tp) = get_env("TERM_PROGRAM") {
        let lower = tp.to_ascii_lowercase();
        if lower == "apple_terminal" {
            return if forced {
                ColorDepth::TrueColor
            } else {
                ColorDepth::Ansi16
            };
        }
        if matches!(
            lower.as_str(),
            "iterm.app"
                | "wezterm"
                | "vscode"
                | "warpterminal"
                | "hyper"
                | "ghostty"
                | "alacritty"
                | "kitty"
                | "tabby"
                | "rio"
        ) {
            return ColorDepth::TrueColor;
        }
    }
    if let Some(term) = get_env("TERM") {
        let lower = term.to_ascii_lowercase();
        if lower.contains("truecolor")
            || lower.contains("24bit")
            || lower.contains("direct")
            || lower.contains("kitty")
            || lower.contains("alacritty")
            || lower.contains("wezterm")
            || lower.contains("ghostty")
        {
            return ColorDepth::TrueColor;
        }
    }
    if forced {
        ColorDepth::TrueColor
    } else {
        ColorDepth::Ansi16
    }
}

/// Strips ANSI CSI/OSC/DCS/SOS/PM/APC escape sequences, C0/C1 control characters,
/// and Unicode bidirectional override characters from untrusted repository strings
/// (commit messages, file paths, wire names, assertion diffs) so a hostile repo can
/// never hijack, clear, spoof, or inject control commands into the user's terminal.
///
/// Newlines and tabs are collapsed to single spaces so untrusted text cannot forge
/// fake multi-line diagnostic rails.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            // 7-bit ESC introducer
            '\x1b' => match chars.peek().copied() {
                // CSI: ESC [ <params 0x30..=0x3F>* <interm 0x20..=0x2F>* <final 0x40..=0x7E>
                Some('[') => {
                    chars.next();
                    skip_csi_sequence(&mut chars);
                }
                // String-terminated sequences: OSC (]), DCS (P), SOS (X), PM (^), APC (_)
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    chars.next();
                    skip_string_sequence(&mut chars);
                }
                // nF sequences: ESC <0x20..=0x2F>+ <0x30..=0x7E>
                Some(n) if (' '..='/').contains(&n) => {
                    while chars
                        .peek()
                        .copied()
                        .is_some_and(|b| (' '..='/').contains(&b))
                    {
                        chars.next();
                    }
                    if chars
                        .peek()
                        .copied()
                        .is_some_and(|b| ('0'..='~').contains(&b))
                    {
                        chars.next();
                    }
                }
                // Two-byte ESC sequence (e.g. ESC c RIS reset, ESC 7, ESC M)
                Some(n) if ('0'..='~').contains(&n) => {
                    chars.next();
                }
                _ => {}
            },
            // 8-bit CSI (0x9B)
            '\u{009B}' => {
                skip_csi_sequence(&mut chars);
            }
            // 8-bit OSC (0x9D), DCS (0x90), SOS (0x98), PM (0x9E), APC (0x9F)
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}' => {
                skip_string_sequence(&mut chars);
            }
            // Collapse newlines/tabs/Unicode line & paragraph separators to spaces to prevent rail spoofing
            '\n' | '\t' | '\u{2028}' | '\u{2029}' => out.push(' '),
            // Drop CR and all remaining C0 (0x00..=0x1F), DEL (0x7F), C1 (0x80..=0x9F)
            '\r' => {}
            c if c.is_control() => {}
            // Drop Unicode bidirectional override/isolate controls (Trojan Source defense)
            c if is_bidi_control(c) => {}
            other => out.push(other),
        }
    }

    out
}

fn skip_csi_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while chars
        .peek()
        .copied()
        .is_some_and(|b| ('0'..='?').contains(&b))
    {
        chars.next();
    }
    while chars
        .peek()
        .copied()
        .is_some_and(|b| (' '..='/').contains(&b))
    {
        chars.next();
    }
    if chars
        .peek()
        .copied()
        .is_some_and(|b| ('@'..='~').contains(&b))
    {
        chars.next();
    }
}

fn skip_string_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(ch) = chars.next() {
        if ch == '\x07' || ch == '\u{009C}' {
            break;
        }
        if ch == '\x1b' && chars.peek().copied() == Some('\\') {
            chars.next();
            break;
        }
    }
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Formats millisecond durations crisply (e.g. `4.1ms` or `1.24s`).
pub fn format_duration_ms(ms: f64) -> String {
    if !ms.is_finite() || ms < 0.0 {
        return "0.0ms".to_string();
    }
    if ms >= 1000.0 {
        format!("{:.2}s", ms / 1000.0)
    } else {
        format!("{ms:.1}ms")
    }
}

/// UTF-8-safe, ANSI-sanitized middle path shortener (e.g. `crates/…/tests/console_pages.rs`).
/// Preserves the leading directory segment and trailing filename segments whenever possible,
/// falling back to character-indexed `head…tail` truncation without ever slicing mid-codepoint.
pub fn shorten_path_middle(path: &str, max_chars: usize) -> String {
    let clean = sanitize_terminal_text(path);
    let total = clean.chars().count();
    if total <= max_chars {
        return clean;
    }
    if max_chars == 0 {
        return String::new();
    }
    if max_chars <= 4 {
        return clean.chars().take(max_chars).collect();
    }

    // Prefer segment-aware shortening when the path contains `/`.
    let segs: Vec<&str> = clean.split('/').collect();
    if segs.len() >= 3 {
        let first = segs[0];
        let first_len = first.chars().count();
        // Keep `first/…/` + as many trailing segments as fit.
        let prefix = if first_len + 3 < max_chars {
            format!("{first}/…")
        } else {
            "…".to_string()
        };
        let prefix_len = prefix.chars().count();

        let mut tail_segs: Vec<&str> = Vec::new();
        let mut tail_len = 0usize;
        for &seg in segs[1..].iter().rev() {
            let add_len = seg.chars().count() + 1; // `/` + seg
            if prefix_len + tail_len + add_len <= max_chars {
                tail_segs.push(seg);
                tail_len += add_len;
            } else {
                break;
            }
        }
        if !tail_segs.is_empty() {
            tail_segs.reverse();
            return format!("{prefix}/{}", tail_segs.join("/"));
        }
    }

    // Fallback: character-indexed head + `…` + tail (100% UTF-8 char-boundary safe).
    let keep = max_chars - 1;
    let head_len = keep / 3;
    let tail_len = keep - head_len;
    let chars: Vec<char> = clean.chars().collect();
    let head: String = chars[..head_len].iter().collect();
    let tail: String = chars[chars.len() - tail_len..].iter().collect();
    format!("{head}…{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env_lookup<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        let map: HashMap<&'a str, &'a str> = pairs.iter().copied().collect();
        move |k: &str| map.get(k).map(|v| (*v).to_string())
    }

    #[test]
    fn tension_states_match_brand_kit_glyphs_and_labels() {
        assert_eq!(TensionState::Taut.glyph(), "◈──◈");
        assert_eq!(TensionState::Taut.label(), "TAUT");
        assert_eq!(TensionState::Slack.glyph(), "◈~~◈");
        assert_eq!(TensionState::Slack.label(), "SLACK");
        assert_eq!(TensionState::Snapped.glyph(), "◈✕─◈");
        assert_eq!(TensionState::Snapped.label(), "SNAPPED");
        assert_eq!(TensionState::Frayed.glyph(), "◈··◈");
        assert_eq!(TensionState::Frayed.label(), "FRAYED");
    }

    #[test]
    fn color_respect_policy_strictly_honors_env_tty_and_flags() {
        let auto = UiOptions::default();

        // Non-TTY defaults to None (zero ANSI bytes)
        let piped = Theme::detect_with_env(auto, false, env_lookup(&[("COLORTERM", "truecolor")]));
        assert_eq!(piped.depth, ColorDepth::None);
        assert!(!piped.cyan("◈──◈").contains('\x1b'));
        assert!(!piped.state_badge(TensionState::Snapped).contains('\x1b'));

        // TTY with COLORTERM=truecolor -> TrueColor RGB
        let tty_tc = Theme::detect_with_env(auto, true, env_lookup(&[("COLORTERM", "truecolor")]));
        assert_eq!(tty_tc.depth, ColorDepth::TrueColor);
        let painted = tty_tc.cyan("◈──◈");
        assert!(painted.contains("\x1b[38;2;34;211;238m"));

        // TTY without truecolor hints -> Ansi16 fallback
        let tty_16 = Theme::detect_with_env(auto, true, env_lookup(&[("TERM", "xterm")]));
        assert_eq!(tty_16.depth, ColorDepth::Ansi16);
        assert!(tty_16.emerald("ok").contains('\x1b'));
        assert!(!tty_16.emerald("ok").contains("38;2;"));

        // NO_COLOR disables even on TTY + CLICOLOR_FORCE
        let no_color = Theme::detect_with_env(
            auto,
            true,
            env_lookup(&[("NO_COLOR", "1"), ("CLICOLOR_FORCE", "1")]),
        );
        assert_eq!(no_color.depth, ColorDepth::None);

        // CLICOLOR=0 and TERM=dumb disable color
        let cli_zero = Theme::detect_with_env(auto, true, env_lookup(&[("CLICOLOR", "0")]));
        assert_eq!(cli_zero.depth, ColorDepth::None);
        let dumb = Theme::detect_with_env(auto, true, env_lookup(&[("TERM", "dumb")]));
        assert_eq!(dumb.depth, ColorDepth::None);

        // CLICOLOR_FORCE=1 enables truecolor even when piped
        let forced = Theme::detect_with_env(auto, false, env_lookup(&[("CLICOLOR_FORCE", "1")]));
        assert_eq!(forced.depth, ColorDepth::TrueColor);
        assert!(forced.vermilion("SNAPPED").contains("\x1b[38;2;239;68;68m"));

        // --no-color, --agent, --json override CLICOLOR_FORCE=1
        for opts in [
            UiOptions::from_cli(true, false, false, false),
            UiOptions::from_cli(false, true, false, false),
            UiOptions::from_cli(false, false, false, true),
        ] {
            let t = Theme::detect_with_env(opts, true, env_lookup(&[("CLICOLOR_FORCE", "1")]));
            assert_eq!(t.depth, ColorDepth::None);
            assert!(!t.bright("header").contains('\x1b'));
        }
    }

    #[test]
    fn sanitize_terminal_text_strips_csi_osc_c0_c1_and_bidi_sequences() {
        // 7-bit CSI (screen clear + color)
        assert_eq!(
            sanitize_terminal_text("\x1b[2J\x1b[31mred\x1b[0m text"),
            "red text"
        );
        // 8-bit CSI (0x9B)
        assert_eq!(
            sanitize_terminal_text("\u{009B}31mspoof\u{009B}0m"),
            "spoof"
        );
        // OSC 52 clipboard hijack terminated by BEL
        assert_eq!(
            sanitize_terminal_text("before\x1b]52;c;YWJj\x07after"),
            "beforeafter"
        );
        // OSC 8 hyperlink terminated by ST (ESC \)
        assert_eq!(
            sanitize_terminal_text("\x1b]8;;https://evil.example\x1b\\click\x1b]8;;\x1b\\"),
            "click"
        );
        // 8-bit OSC terminated by 8-bit ST
        assert_eq!(
            sanitize_terminal_text("\u{009D}0;evil title\u{009C}ok"),
            "ok"
        );
        // DCS sequence
        assert_eq!(sanitize_terminal_text("a\x1bP+q544e\x1b\\b"), "ab");
        // 2-byte RIS reset + backspace + bell + CR + LF + bidi overrides (incl. ALM \u{061C}) + Unicode line/paragraph seps
        assert_eq!(
            sanitize_terminal_text(
                "\x1bcfoo\x07\x08\r\nbar\u{202E}\u{061C}baz\u{2028}line\u{2029}para"
            ),
            "foo barbaz line para"
        );
        // Legitimate UTF-8 glyphs & arrows preserved intact
        assert_eq!(
            sanitize_terminal_text("a.status: 404 → 200 (×2) · 4.1ms"),
            "a.status: 404 → 200 (×2) · 4.1ms"
        );
    }

    #[test]
    fn format_duration_formats_ms_and_seconds_crisply() {
        assert_eq!(format_duration_ms(4.12), "4.1ms");
        assert_eq!(format_duration_ms(999.4), "999.4ms");
        assert_eq!(format_duration_ms(1240.0), "1.24s");
        assert_eq!(format_duration_ms(-1.0), "0.0ms");
    }

    #[test]
    fn shorten_path_middle_is_utf8_and_ansi_safe() {
        assert_eq!(shorten_path_middle("src/lib.rs", 55), "src/lib.rs");
        let deep = "crates/very/deep/nested/workspace/package/module/tests/long_test_file.rs";
        let short = shorten_path_middle(deep, 45);
        assert!(short.chars().count() <= 45);
        assert!(short.starts_with("crates/…/"));
        assert!(short.ends_with("long_test_file.rs"));

        // Multi-byte UTF-8 + ANSI escape sequences never panic or leak escapes
        let utf8_hostile =
            "\x1b[31m日本語ディレクトリ/とても長い名前/モジュール/テストファイル名.rs\x1b[0m";
        let short_utf8 = shorten_path_middle(utf8_hostile, 20);
        assert!(!short_utf8.contains('\x1b'));
        assert!(short_utf8.chars().count() <= 20);
        assert!(short_utf8.contains('…'));

        // Tiny bounds never panic
        assert_eq!(shorten_path_middle("日本語テスト", 3), "日本語");
        assert_eq!(shorten_path_middle("abc", 0), "");
    }
}
