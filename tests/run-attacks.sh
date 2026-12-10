#!/usr/bin/env bash
# SecBox attack simulation: creates two simulated VPN devices and an outside attacker,
# runs attack-suite.sh, then removes everything again.
#
#   sudo bash tests/run-attacks.sh
#
# Safe on a live server: test devices testa/testb are revoked at the end, temporary
# firewall rules are removed by regenerating the firewall, the test ban is lifted.
set -uo pipefail
cd "$(dirname "$0")" || exit 1
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
for d in testa testb; do
  [[ -f /etc/secbox/clients/$d.conf ]] && { echo "device '$d' already exists; remove it first"; exit 1; }
done
cleanup() {
  ip netns del sbx-atk 2>/dev/null; ip link del vatkh 2>/dev/null
  fail2ban-client set sshd unbanip 198.18.9.2 >/dev/null 2>&1; fail2ban-client set recidive unbanip 198.18.9.2 >/dev/null 2>&1
  bash ./vpn-harness.sh down >/dev/null 2>&1
  for d in testa testb; do secbox remove "$d" --yes >/dev/null 2>&1; done
  systemctl start secbox-health.timer >/dev/null 2>&1
  secbox tamper-check >/dev/null 2>&1 || secbox tamper-check 2>&1 | sed 's/^/  (tamper-check) /'
  echo "(test devices, attacker and harness removed)"
}
trap cleanup EXIT
systemctl stop secbox-health.timer
secbox add testa --quiet && secbox add testb --quiet
bash ./vpn-harness.sh up && sleep 2
bash ./attack-suite.sh
