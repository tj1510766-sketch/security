#!/usr/bin/env bash
# Drives the control panel's Vulnerability scan menu with scripted key presses
# (a fake whiptail). Run as root.
set -uo pipefail
export SECBOX_TTY=/dev/null
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  [PASS] $1"; }
bad() { FAIL=$((FAIL+1)); echo "  [FAIL] $1 ${2:+($2)}"; }
# shellcheck source=/dev/null
source /usr/local/sbin/secbox-panel          # defines functions only (main runs when executed directly)

Q=(); LOG=$(mktemp); QF=$(mktemp)
qsave() { printf '%s\n' "${Q[@]}" >"$QF"; }
wt() { # fake whiptail: log the screen, answer from the queue (empty queue = Cancel)
  local a title="" kind=""
  for a in "$@"; do case $a in --menu|--radiolist|--inputbox|--msgbox|--textbox|--yesno|--checklist) kind=$a;; esac; done
  while (( $# )); do [[ $1 == --title ]] && { title=$2; break; }; shift; done
  echo "$kind | $title" >>"$LOG"
  [[ $kind == --textbox ]] && { cat "${@: -3:1}" >>"$LOG" 2>/dev/null; return 0; }
  [[ $kind == --msgbox ]] && return 0
  # (runs inside $(...) subshells, so the queue lives in a file, not a variable)
  [[ -s $QF ]] || return 1
  local r; r=$(head -1 "$QF"); sed -i 1d "$QF"
  [[ $r == CANCEL ]] && return 1
  printf '%s' "$r"
}
size() { H=30; W=100; L=20; }
show_text() { echo "--textbox | $1" >>"$LOG"; cat "$2" >>"$LOG"; }
run_term() { echo "--term | $*" >>"$LOG"; "$@" </dev/null >>"$LOG" 2>&1; }   # no terminal: answers are "no"
trap 'rm -f "$LOG" "$QF"' EXIT

echo "== Panel: Vulnerability scan menu"
: >"$LOG"; Q=(vulns back quit); qsave; main
grep -q -- '--menu | ' "$LOG" && grep -q 'Vulnerability scan' "$(command -v secbox-panel)" && ok "main menu has 'Vulnerability scan'" || bad "main menu entry"
: >"$LOG"; Q=(report back); qsave; menu_vulnscan
grep -q 'SECBOX VULNERABILITY SCAN' "$LOG" && grep -q 'What it is:' "$LOG" && ok "view report shows the last scan with explanations" || bad "view report"
: >"$LOG"; Q=(history back); qsave; menu_vulnscan
grep -q 'CRIT' "$LOG" && ok "history screen shows past scans" || bad "history"
: >"$LOG"; Q=(fixone back); qsave; menu_vulnscan
if "$SB" vulnscan list | awk -F'\t' '$3!="manual"' | grep -q .; then
  grep -q -- '--menu | ' "$LOG" && ok "fix one lists findings that have an automatic fix" || bad "fix one list"
else
  grep -q -- '--msgbox' "$LOG" && ok "fix one explains when nothing can be fixed automatically" || bad "fix one msg"
fi
: >"$LOG"; Q=(fixsafe back); qsave; menu_vulnscan
grep -q -- '--term | /usr/local/sbin/secbox vulnscan fix --all-safe' "$LOG" && ok "fix all safe runs 'fix --all-safe' in the terminal (asks first)" || bad "fix all safe" "$(grep -- --term "$LOG")"
grep -qE 'Nothing to fix automatically|Apply the safe change' "$LOG" && ok "fix all safe never applies without a yes" || bad "fixsafe prompt"
: >"$LOG"; Q=(run back); qsave; menu_vulnscan
grep -q 'Result: ' "$LOG" && ok "run scan works from the panel" || bad "run scan" "$(tail -3 "$LOG")"

was=$("$SB" vulnscan autofix status)
"$SB" vulnscan autofix off >/dev/null
: >"$LOG"; Q=(autofix yes back); qsave; menu_vulnscan
"$SB" vulnscan autofix status | grep -q 'Auto-fix: on' && ok "panel turns auto-fix on (after explaining safe-only)" || bad "panel autofix on"
grep -q -- '--yesno' "$LOG" && ok "panel asks before turning auto-fix on" || bad "autofix ask"
: >"$LOG"; Q=(autofix CANCEL back); qsave; menu_vulnscan
"$SB" vulnscan autofix status | grep -q 'Auto-fix: on' && ok "answering No leaves auto-fix as it was" || bad "autofix no"
: >"$LOG"; Q=(autofix yes back); qsave; menu_vulnscan
"$SB" vulnscan autofix status | grep -q 'Auto-fix: off' && ok "panel turns auto-fix off" || bad "panel autofix off"
case $was in *": on"*|*PAUSED*) "$SB" vulnscan autofix on >/dev/null ;; esac   # put back as found

echo
echo "RESULT: $PASS passed, $FAIL failed"
(( FAIL == 0 ))
