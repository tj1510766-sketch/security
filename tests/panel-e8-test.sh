#!/usr/bin/env bash
# Drives the control panel's Essential Eight screens with scripted key presses
# (a fake whiptail), against a throw-away assessment directory. Run as root.
set -uo pipefail
export SECBOX_E8_DIR; SECBOX_E8_DIR=$(mktemp -d /root/.secbox-e8-paneltest.XXXX)
export SECBOX_TTY=/dev/null
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  [PASS] $1"; }
bad() { FAIL=$((FAIL+1)); echo "  [FAIL] $1 ${2:+($2)}"; }
cleanup() { local f; for f in /home/*/essential-eight-report-*.html; do grep -q 'Panel Test Pty Ltd' "$f" 2>/dev/null && rm -f "$f" "${f%.html}.txt"; done; rm -rf "$SECBOX_E8_DIR"; }
trap cleanup EXIT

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

nb=$("$SB" e8-assess questions business | grep -c .)
nm=$("$SB" e8-assess questions device macos | grep -c .)

echo "== Panel: Essential Eight assessment"
# profile -> business (all; first answer No, rest Yes) -> device (+new 'lab-mac', macOS, all Yes)
#   -> save with note -> report -> back
Q=(profile "Panel Test Pty Ltd" "Robin (IT)" "robin@example.test"
   business all no)
for ((i=1; i<nb; i++)); do Q+=(yes); done
Q+=(device +new lab-mac macos all)
for ((i=0; i<nm; i++)); do Q+=(yes); done
Q+=(save "First panel run" report back)
qsave; menu_e8

prof=$("$SB" e8-assess profile)
[[ $prof == *"name=Panel Test Pty Ltd"* && $prof == *"preparer=Robin (IT)"* ]] && ok "business details saved from the panel" || bad "profile" "$prof"
[[ $("$SB" e8-assess answers business | grep -c '=yes') -eq $((nb-1)) && $("$SB" e8-assess answers business | grep -c '=no') -eq 1 ]] \
  && ok "all $nb business questions answered through the panel" || bad "business answers" "$("$SB" e8-assess answers business | head -3)"
[[ $("$SB" e8-assess device list) == "lab-mac macos" ]] && ok "new device added with its type (macOS)" || bad "device add"
[[ $("$SB" e8-assess answers device:lab-mac | grep -c '=yes') -eq $nm ]] && ok "all $nm macOS device questions answered" || bad "device answers"
grep -q -- '--radiolist | Essential Eight - Multi-factor authentication  (1 of' "$LOG" && ok "questions show strategy name and progress (1 of N)" || bad "question title"
grep -q 'Maturity Level One' "$LOG" && grep -q 'STRATEGY' "$LOG" && ok "score screen shown after answering" || bad "score screen"
[[ $(tail -n +2 "$SECBOX_E8_DIR/history.tsv" | wc -l) -eq 1 ]] && grep -q 'First panel run' "$SECBOX_E8_DIR/history.tsv" && ok "progress saved with the note" || bad "save"
grep -q 'Report saved:' "$LOG" && grep -q 'ESSENTIAL EIGHT SELF-ASSESSMENT' "$LOG" && ok "printable report generated and shown" || bad "report"
rep=$(ls -1t /home/*/essential-eight-report-*.html 2>/dev/null | head -1)
[[ -n $rep ]] && grep -q 'Panel Test Pty Ltd' "$rep" && ok "HTML report exported to the admin's home folder" || bad "export"

echo "== Panel: re-run only open questions, then cancel midway"
: >"$LOG"
Q=(business open yes CANCEL back)              # the one 'no' is not re-asked; nothing is open -> straight to scores
qsave; menu_e8
[[ $(grep -c -- '--radiolist' "$LOG") -eq 0 ]] && ok "'only open questions' skips answered ones" || bad "open-only" "$(grep -c -- --radiolist "$LOG") asked"
"$SB" e8-assess answer business b_bak_test unsure >/dev/null
: >"$LOG"; Q=(business open yes back)
qsave; menu_e8
[[ $(grep -c -- '--radiolist' "$LOG") -eq 1 && $("$SB" e8-assess answers business | grep -c 'b_bak_test=yes') -eq 1 ]] \
  && ok "'not sure' answers are asked again and can be updated" || bad "unsure re-ask"
: >"$LOG"; Q=(device lab-mac macos all yes yes CANCEL back)
qsave; menu_e8
[[ $(grep -c -- '--radiolist' "$LOG") -eq 3 ]] && ok "Cancel stops the walk-through, keeping answers so far" || bad "cancel" "$(grep -c -- --radiolist "$LOG")"

echo "== Panel: remove a device"
: >"$LOG"; ask_no() { return 0; }; Q=(remove lab-mac back)
qsave; menu_e8
[[ -z $("$SB" e8-assess device list) ]] && ok "device removed from the assessment" || bad "remove"

echo
echo "RESULT: $PASS passed, $FAIL failed"
(( FAIL == 0 ))
