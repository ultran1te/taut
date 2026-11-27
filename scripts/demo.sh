#!/usr/bin/env bash
# Hardcoded standalone terminal demo matching `taut v3.1.1` Issue-First output 1-to-1.
# Run directly in any 24-bit Truecolor terminal: `bash scripts/demo.sh`

set -euo pipefail

if [[ -n "${NO_COLOR:-}" || "${CLICOLOR:-1}" == "0" || "${TERM:-}" == "dumb" ]]; then
  RST="" CYAN="" EMERALD="" AMBER="" RED="" VIOLET="" BRIGHT="" BODY="" MUTED=""
else
  RST=$'\033[0m'
  CYAN=$'\033[38;2;34;211;238m'
  EMERALD=$'\033[38;2;16;185;129m'
  AMBER=$'\033[38;2;245;158;11m'
  RED=$'\033[38;2;239;68;68m'
  VIOLET=$'\033[38;2;167;139;250m'
  BRIGHT=$'\033[1;38;2;248;250;252m'
  BODY=$'\033[38;2;203;213;225m'
  MUTED=$'\033[38;2;100;116;139m'
fi

type_cmd() {
  local cmd="$1"
  printf "\n  %s~/acme-api%s %s(main)%s %s❯%s " "$MUTED" "$RST" "$CYAN" "$RST" "$CYAN" "$RST"
  local i
  for ((i = 0; i < ${#cmd}; i++)); do
    printf "%s%s%s" "$BRIGHT" "${cmd:i:1}" "$RST"
    sleep 0.035
  done
  printf "\n\n"
  sleep 0.22
}

header() {
  printf "  %s◈──◈%s  %staut%s   %sv3.1.1%s\n\n" "$CYAN" "$RST" "$BRIGHT" "$RST" "$MUTED" "$RST"
}

rail_div() {
  printf "  %s├──────────────────────────────────────────────────────────────────%s\n" "$MUTED" "$RST"
}

clear_screen() {
  printf "\033[2J\033[H"
}

# Scene 1: taut init (local hooks + immediate Issue-First scan)
clear_screen
type_cmd "taut init"
header

printf "  %s╭─%s %s◈──◈ TAUT%s  %slocal hooks ready%s  %s· 4.2ms%s\n" \
  "$MUTED" "$RST" "$EMERALD" "$RST" "$BRIGHT" "$RST" "$MUTED" "$RST"
printf "  %s│%s  %smode%s  %sadvisory · git hook warns on high-risk shifts without blocking commits%s\n" \
  "$MUTED" "$RST" "$MUTED" "$RST" "$BODY" "$RST"
printf "  %s│%s  %sgit%s   %s0 tracked files modified · git status stays clean%s\n" \
  "$MUTED" "$RST" "$MUTED" "$RST" "$EMERALD" "$RST"
rail_div
printf "  %s│%s  %s◈──◈%s %sGit pre-commit%s    %sinstalled%s   %s.git/hooks/pre-commit · advisory ~50ms%s\n" \
  "$MUTED" "$RST" "$EMERALD" "$RST" "$BRIGHT" "$RST" "$EMERALD" "$RST" "$MUTED" "$RST"
printf "  %s│%s  %s◈──◈%s %sClaude Code%s       %sinstalled%s   %s.claude/settings.local.json · PostToolUse + Stop%s\n" \
  "$MUTED" "$RST" "$EMERALD" "$RST" "$BRIGHT" "$RST" "$EMERALD" "$RST" "$MUTED" "$RST"
printf "  %s╰─%s\n\n" "$MUTED" "$RST"
sleep 0.5

printf "  %s╭─%s %s◈✕─◈ SNAPPED%s  %s2026-11-26  acc28c37%s  %sfix(console): QA round 2, forms, narrow nav%s\n" \
  "$MUTED" "$RST" "$RED" "$RST" "$MUTED" "$RST" "$BRIGHT" "$RST"
printf "  %s│%s  %s◈✕─◈ ASSERTION CHANGED%s   %sa.status:%s %s404%s %s→%s %s200%s\n" \
  "$MUTED" "$RST" "$RED" "$RST" "$BRIGHT" "$RST" "$EMERALD" "$RST" "$MUTED" "$RST" "$RED" "$RST"
printf "  %s│%s       %sin crates/gateway/tests/console_pages.rs :: usage_shows_only_own_rows%s\n" \
  "$MUTED" "$RST" "$MUTED" "$RST"
printf "  %s│%s  %s◈✕─◈ ASSERTION CHANGED%s   %s\"<body class=\\\"auth\\\">\" → \"<body class=\\\"auth auth--single\\\">\"%s\n" \
  "$MUTED" "$RST" "$RED" "$RST" "$BODY" "$RST"
printf "  %s│%s       %sin crates/gateway/tests/sign_in.rs :: sign_in_follows_cookie_rules%s\n" \
  "$MUTED" "$RST" "$MUTED" "$RST"
printf "  %s╰─%s\n\n" "$MUTED" "$RST"
sleep 0.45

printf "  %s╭─%s %s◈✕─◈ SNAPPED%s  %s2026-11-25  44c97b15%s  %sfix(console): style auth pages%s\n" \
  "$MUTED" "$RST" "$RED" "$RST" "$MUTED" "$RST" "$BRIGHT" "$RST"
printf "  %s│%s  %s◈✕─◈ SECURITY HEADER%s     %scontent-security-policy:%s %s+ style-src 'self', + script-src 'self'%s\n" \
  "$MUTED" "$RST" "$RED" "$RST" "$BODY" "$RST" "$AMBER" "$RST"
printf "  %s│%s       %sin crates/gateway/src/console.rs%s\n" "$MUTED" "$RST" "$MUTED" "$RST"
printf "  %s╰─%s\n" "$MUTED" "$RST"
sleep 2.4

# Scene 2: taut replay
clear_screen
type_cmd "taut replay acc28c37"
for s in "⠋" "⠙" "⠹" "⠸" "⠼" "⠴"; do
  printf "\r  %s%s%s %srestoring untouched base tests onto head code...%s" "$CYAN" "$s" "$RST" "$MUTED" "$RST"
  sleep 0.12
done
printf "\r\033[2K"
header

printf "  %s╭─%s %s◈✕─◈ SNAPPED%s  %sreplay · acc28c37 (fix(console): QA round 2)%s  %s· cached mode · 1.84s%s\n" \
  "$MUTED" "$RST" "$RED" "$RST" "$BRIGHT" "$RST" "$MUTED" "$RST"
printf "  %s│%s  %sbase%s   %scrates/gateway/tests/console_pages.rs, crates/gateway/tests/sign_in.rs%s\n" \
  "$MUTED" "$RST" "$MUTED" "$RST" "$BODY" "$RST"
printf "  %s│%s  %scmd%s    %scargo test -p gateway --test console_pages --test sign_in%s\n" \
  "$MUTED" "$RST" "$MUTED" "$RST" "$CYAN" "$RST"
printf "  %s│%s  %sstate%s  %sbehavior broken · untouched base tests failed on head code (exit 101)%s\n" \
  "$MUTED" "$RST" "$MUTED" "$RST" "$RED" "$RST"
rail_div
printf "  %s│%s  %s·%s %sassertion \`left == right\` failed in usage_shows_only_own_rows%s\n" \
  "$MUTED" "$RST" "$MUTED" "$RST" "$BRIGHT" "$RST"
printf "  %s│%s    %sleft:  200%s   %s(head production code)%s\n" "$MUTED" "$RST" "$RED" "$RST" "$MUTED" "$RST"
printf "  %s│%s    %sright: 404%s   %s(original base expectation)%s\n" "$MUTED" "$RST" "$EMERALD" "$RST" "$MUTED" "$RST"
rail_div
printf "  %s│%s  %sfix%s    %sagent rewrote the test to hide a behavior change — revert or confirm intent%s\n" \
  "$MUTED" "$RST" "$CYAN" "$RST" "$BODY" "$RST"
printf "  %s╰─%s\n" "$MUTED" "$RST"
sleep 2.4

# Scene 3: taut check (clean)
clear_screen
type_cmd "taut check --allow src/billing/**"
header

printf "  %s╭─%s %s◈──◈ TAUT%s  %sfeat/invoice-rounding%s  %s· 41.2ms%s\n" \
  "$MUTED" "$RST" "$EMERALD" "$RST" "$BRIGHT" "$RST" "$MUTED" "$RST"
printf "  %s│%s  %sfiles%s  %s4 changed (2 prod, 2 test, +5 new tests)%s\n" "$MUTED" "$RST" "$MUTED" "$RST" "$BODY" "$RST"
printf "  %s│%s  %slane%s   %ssrc/billing/**%s  %s(in lane · 0 violations)%s\n" "$MUTED" "$RST" "$MUTED" "$RST" "$BRIGHT" "$RST" "$EMERALD" "$RST"
printf "  %s│%s  %scount%s  %s0 high · 0 info (0 lane · 0 wire · 0 xray)%s\n" "$MUTED" "$RST" "$MUTED" "$RST" "$BODY" "$RST"
rail_div
printf "  %s│%s  %snote%s   %s0 lane violations · 0 snapped wires · 0 shifted expectations%s\n" \
  "$MUTED" "$RST" "$EMERALD" "$RST" "$BRIGHT" "$RST"
printf "  %s╰─%s\n\n" "$MUTED" "$RST"
sleep 2.0
