#!/usr/bin/env bash
# SecBox end-to-end test: creates two simulated VPN devices (network namespaces
# running real WireGuard clients against the server's public endpoint), runs
# ~60 checks through the tunnels, then removes everything again.
#
#   sudo bash tests/run-e2e.sh
#
# Safe on a live server: test devices are named testa/testb and are revoked at
# the end; the temporary firewall rule is removed by regenerating the firewall.
# Briefly toggles 'ssh-vpn-only' (auto-reverts) and quarantine for testa.
set -uo pipefail
cd "$(dirname "$0")"
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
for d in testa testb; do
  [[ -f /etc/secbox/clients/$d.conf ]] && { echo "device '$d' already exists; remove it first"; exit 1; }
done
cleanup() {
  bash ./vpn-harness.sh down >/dev/null 2>&1
  systemctl start secbox-health.timer >/dev/null 2>&1
  for d in testa testb; do secbox remove "$d" --yes >/dev/null 2>&1; done
  echo "(test devices and harness removed)"
}
trap cleanup EXIT
# The 15-minute health check would (correctly) remove the harness's temporary firewall
# rule mid-test; pause it while testing (the suite runs the check itself).
systemctl stop secbox-health.timer
secbox add testa --quiet && secbox add testb --quiet
bash ./vpn-harness.sh up && sleep 2
rc=0
bash ./secbox-e2e.sh || rc=1
echo
bash ./panel-e8-test.sh || rc=1
exit $rc
