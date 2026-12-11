#!/usr/bin/env bash
# End-to-end tests for SecBox through real WireGuard tunnels (needs vpn-harness.sh up).
set -uo pipefail
. /etc/secbox/secbox.env
PASS=0; FAIL=0; FAILED=()
A="ip netns exec sbx-testa"; B="ip netns exec sbx-testb"
# Test devices get the next free addresses, so look them up (real devices may hold .2/.3).
dev_ip() { grep -m1 '^Address' "/etc/secbox/clients/$1.conf" | grep -oE '[0-9]+(\.[0-9]+){3}'; }
IPA=$(dev_ip testa); IPB=$(dev_ip testb)
ok()   { PASS=$((PASS+1)); printf '  [PASS] %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); FAILED+=("$1"); printf '  [FAIL] %s   (%s)\n' "$1" "${2:-}"; }
t()    { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name" "expected success"; fi; }
tn()   { local name=$1; shift; if "$@" >/dev/null 2>&1; then bad "$name" "expected to be BLOCKED but it worked"; else ok "$name"; fi; }
rcode(){ $1 dig +time=3 +tries=1 "${@:3}" "$2" A 2>/dev/null | grep -o 'status: [A-Z]*' | cut -d' ' -f2; }
harness_rule() { nft list chain inet secbox input | grep -q secbox-test-harness ||
  nft insert rule inet secbox input iifname '{ "vtestah", "vtestbh" }' udp dport "$WG_PORT" accept comment '"secbox-test-harness"'; }
wait_tunnel() { for i in $(seq 10); do $1 ping -c1 -W1 "${WG_NET4_PREFIX}.1" >/dev/null 2>&1 && return 0; done; return 1; }
https_ok() { $1 curl -sS -o /dev/null --max-time 8 "$2"; }
# SSH logins as the admin. Uses the admin key on this server; when SSH MFA is on, a fresh
# authenticator code is computed from the admin's TOTP secret (codes are single-use, so
# each login waits for a new 30-second window).
KEY=${SECBOX_TEST_KEY:-/root/secbox-key/id_ed25519}
have_key() { [[ -r $KEY ]]; }
mfa_is_on() { sshd -T 2>/dev/null | grep -qix 'authenticationmethods publickey,keyboard-interactive'; }
totp_now() { sleep $(( 31 - $(date +%s) % 30 )); oathtool --totp -b "$(head -1 "/home/$ADMIN_USER/.google_authenticator")"; }
ssh_admin() {
  if mfa_is_on; then
    sshpass -P 'Verification code' -p "$(totp_now)" ssh -o StrictHostKeyChecking=no \
      -o PreferredAuthentications=publickey,keyboard-interactive -i "$KEY" "$ADMIN_USER@127.0.0.1" "$@"
  else
    ssh -o BatchMode=yes -o StrictHostKeyChecking=no -i "$KEY" "$ADMIN_USER@127.0.0.1" "$@"
  fi
}

echo "== 1. Tunnel and internet (confidentiality: everything goes through the encrypted VPN)"
t  "testa reaches SecBox through the tunnel"           wait_tunnel "$A"
t  "testb reaches SecBox through the tunnel"           wait_tunnel "$B"
pub=$($A curl -s --max-time 8 https://api.ipify.org || true)
[[ $pub == "$SERVER_ENDPOINT" ]] && ok "internet exit IP is the SecBox server ($pub)" || bad "internet exit IP is the SecBox server" "got '$pub'"
t  "HTTPS browsing works through the VPN (github.com)" https_ok "$A" https://github.com
t  "VPN handshake uses UDP $WG_PORT"                   sh -c "wg show wg0 listen-port | grep -qx $WG_PORT"
t  "peers use a pre-shared key (post-quantum layer)"   sh -c "wg show wg0 preshared-keys | grep -vq '(none)'"
t  "IPv6 inside the tunnel: SecBox reachable at ${WG_NET6_PREFIX}1" $A ping -6 -c2 -W2 "${WG_NET6_PREFIX}1"
[[ $($A dig +time=3 +tries=1 @"${WG_NET6_PREFIX}1" github.com A 2>/dev/null | grep -o 'status: [A-Z]*') == "status: NOERROR" ]] \
  && ok "filtered DNS answers over IPv6" || bad "filtered DNS over IPv6"
t  "IPv6 internet traffic is routed into the tunnel (no leak path)" sh -c "$A ip -6 route get 2001:4860:4860::8888 | grep -q 'dev wg0'"

echo "== 2. Filtered DNS"
[[ $(rcode "$A" github.com) == NOERROR ]]            && ok "normal sites resolve (github.com)"           || bad "normal sites resolve"
[[ $(rcode "$A" doubleclick.net) == NXDOMAIN ]]      && ok "ad/tracker domain blocked (doubleclick.net)" || bad "ad/tracker blocked"
tel=$(awk -F'"' '/local-zone: "vortex.data.microsoft.com./{print $2; exit}' /etc/unbound/secbox-blocklist.conf); tel=${tel%.}
[[ -n $tel && $(rcode "$A" "$tel") == NXDOMAIN ]]    && ok "Windows telemetry blocked ($tel)"             || bad "Windows telemetry blocked" "${tel:-not in list}"
mal=$(curl -s --max-time 20 https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt | grep -v '^#' | sed -n '5000p')
[[ -n $mal && $(rcode "$A" "$mal") == NXDOMAIN ]]    && ok "threat-intel malware domain blocked ($mal)"  || bad "malware domain blocked" "$mal"
[[ $(rcode "$A" dnssec-failed.org) == SERVFAIL ]]     && ok "DNSSEC rejects forged answers"               || bad "DNSSEC"
[[ $(rcode "$A" use-application-dns.net) == NXDOMAIN ]] && ok "Firefox DoH canary disabled"               || bad "Firefox canary"
[[ $(rcode "$A" mask.icloud.com) == NXDOMAIN ]]       && ok "iCloud Private Relay canary disabled"        || bad "iCloud canary"
[[ $(rcode "$A" dns.google) == NXDOMAIN ]]            && ok "DoH provider hostname blocked (dns.google)"  || bad "DoH hostname blocked"
[[ $(rcode "$A" cloudflare-dns.com) == NXDOMAIN ]]    && ok "DoH provider hostname blocked (cloudflare-dns.com)" || bad "DoH hostname blocked (cloudflare-dns.com)"
[[ $(rcode "$A" mozilla.cloudflare-dns.com) == NXDOMAIN ]] && ok "Firefox's DoH hostname blocked (mozilla.cloudflare-dns.com)" || bad "Firefox DoH hostname blocked"

echo "== 3. No DNS leaks / bypass"
tn "plain DNS to 8.8.8.8 blocked"                      $A dig +time=2 +tries=1 @8.8.8.8 github.com
tn "plain DNS to 1.1.1.1 over TCP blocked"             $A dig +tcp +time=2 +tries=1 @1.1.1.1 github.com
tn "DNS-over-TLS (853) to 1.1.1.1 blocked"             $A timeout 4 bash -c 'echo > /dev/tcp/1.1.1.1/853'
tn "DNS-over-HTTPS to https://1.1.1.1 blocked"         https_ok "$A" "https://1.1.1.1/dns-query?name=x.com"
tn "DNS-over-HTTPS to https://8.8.8.8 blocked"         https_ok "$A" "https://8.8.8.8/resolve?name=x.com"
# Browser secure-DNS as Chrome/Firefox/Windows really do it: the provider's real address,
# reached without asking SecBox (--resolve), must be blocked; normal DNS must still work.
cf=$(grep -v : /var/lib/secbox/doh/hosts/cloudflare-dns.com 2>/dev/null | head -1)
dohq() { $1 curl -sS -o /dev/null --max-time 6 -H 'accept: application/dns-json' --resolve "cloudflare-dns.com:443:$2" "https://cloudflare-dns.com/dns-query?name=example.com&type=A"; }
[[ -n $cf ]] && ok "cloudflare-dns.com address known to SecBox ($cf)" || bad "cloudflare-dns.com address learned" "run: secbox doh-refresh"
tn "browser DoH to cloudflare-dns.com ($cf) blocked"   dohq "$A" "$cf"
t  "device falls back to SecBox DNS"                   sh -c "$A dig +time=3 +tries=1 @${WG_NET4_PREFIX}.1 example.com A | grep -q 'status: NOERROR'"
[[ $(rcode "$A" dns.avastdns.com) == NXDOMAIN ]] && ok "antivirus DoH name refused (Avast: dns.avastdns.com)" || bad "Avast DoH name refused"
# Avast builds its DoH addresses into the app, so the IPS must block by server name whatever
# the address. Send that name to an ordinary web server's address (example.com): blocked = no reply.
EXIP=$(dig +short example.com A | grep -m1 -E '^[0-9.]+$')
sni_rc() { $A curl -sk -o /dev/null --max-time 8 --resolve "$1:443:$EXIP" "https://$1/" >/dev/null 2>&1; echo $?; }
if [[ -n $EXIP && $IPS_MODE == ips ]]; then
  [[ $(sni_rc dns.avastdns.com) == 28 ]] && ok "DoH by server name blocked at an unlisted address (IPS drops dns.avastdns.com)" || bad "IPS server-name block" "connection was answered"
  [[ $(sni_rc www.example.com) != 28 ]] && ok "control: ordinary server name to the same address works" || bad "control connection" "timed out"
  # hidden lookups: 35 server names the device never asked SecBox for -> flowguard must say so
  rm -f /var/lib/secbox/traffic/testa.bypass-hidden; since=$(date '+%F %T')
  for i in $(seq 1 35); do $A curl -sk -o /dev/null --max-time 4 --resolve "sbx-hidden-$i.example.com:443:$EXIP" "https://sbx-hidden-$i.example.com/" >/dev/null 2>&1; done
  sleep 3; secbox flowguard >/dev/null 2>&1
  journalctl -t secbox --since "$since" -o cat | grep -q 'dns bypass: testa connected to [0-9]* server names .* looked up only' \
    && ok "alert when a device resolves names privately (hidden lookups, e.g. antivirus secure DNS)" || bad "hidden-lookups alert"
  rm -f /var/lib/secbox/traffic/testa.bypass-hidden
fi

echo "== 3c. Enforced SafeSearch (from a device, through the VPN)"
ss_cname() { $A dig +short +time=3 +tries=1 CNAME "$1" 2>/dev/null | head -1; }
[[ $(ss_cname www.google.com)    == forcesafesearch.google.com. ]] && ok "Google SafeSearch forced (www.google.com -> forcesafesearch)" || bad "Google SafeSearch"
[[ $(ss_cname www.google.com.au) == forcesafesearch.google.com. ]] && ok "Google ccTLD SafeSearch forced (www.google.com.au)" || bad "Google ccTLD SafeSearch"
[[ $(ss_cname www.bing.com)      == strict.bing.com. ]]            && ok "Bing SafeSearch forced (www.bing.com -> strict.bing.com)" || bad "Bing SafeSearch"
[[ $(ss_cname www.youtube.com)   == restrict.youtube.com. ]]      && ok "YouTube Restricted Mode forced (www.youtube.com)" || bad "YouTube restrict"
[[ $(ss_cname duckduckgo.com)    == safe.duckduckgo.com. ]]       && ok "DuckDuckGo SafeSearch forced (duckduckgo.com)" || bad "DuckDuckGo SafeSearch"
[[ -z $(ss_cname mail.google.com) ]]                              && ok "non-search Google services untouched (mail.google.com not rewritten)" || bad "SafeSearch over-reach" "mail.google.com was rewritten"

echo "== 4. Isolation and cloud-internal protection"
tn "testa cannot reach testb (device isolation)"       $A ping -c2 -W1 "$IPB"
tn "testb cannot reach testa (device isolation)"       $B ping -c2 -W1 "$IPA"
tn "Vultr metadata service unreachable from VPN"       $A curl -s --max-time 4 http://169.254.169.254/v1.json
tn "private networks unreachable from VPN (10.0.0.1)"  $A timeout 4 bash -c 'echo > /dev/tcp/10.0.0.1/80'
t  "admin SSH reachable over the VPN (10.66.66.1:22)"  $A timeout 5 bash -c 'exec 3<>/dev/tcp/10.66.66.1/22; head -c4 <&3 | grep -q SSH'
tn "DNS resolver NOT open to the internet"             sh -c "ss -lun | grep -E '(0.0.0.0|\*|$SERVER_ENDPOINT):53 '"

echo "== 5. Quarantine (cut off a compromised device)"
secbox quarantine testa >/dev/null; harness_rule
tn "quarantined testa has no internet"                 https_ok "$A" https://github.com
t  "testb unaffected while testa is quarantined"       https_ok "$B" https://github.com
secbox release testa >/dev/null; harness_rule
t  "released testa has internet again"                 https_ok "$A" https://github.com

echo "== 6. Allow / block websites"
secbox block secbox-test-block.example.com >/dev/null 2>&1
[[ $(rcode "$A" secbox-test-block.example.com) == NXDOMAIN ]] && ok "custom block applies to devices" || bad "custom block"
[[ $(rcode "$A" www.wikipedia.org) == NOERROR ]] || bad "control lookup"
secbox allow ads.example-allowed.test >/dev/null 2>&1 || true
grep -q 'ads.example-allowed.test' /etc/secbox/allowlist.txt && ok "allowlist entry recorded" || bad "allowlist"
sed -i '/secbox-test-block.example.com/d' /etc/secbox/blocklist-custom.txt; sed -i '/ads.example-allowed.test/d' /etc/secbox/allowlist.txt
secbox blocklist-update --quiet >/dev/null 2>&1
t  "blocklist rebuilt after cleanup (test entries gone)" sh -c "! grep -q 'secbox-test-block' /etc/unbound/secbox-blocklist.conf"
harness_rule

echo "== 7. Intrusion prevention (Suricata inline)"
# (testmynids.org has expired; httpbin echoes the classic "uid=0(root)" test payload instead)
before=$(wc -l </var/log/suricata/eve.json 2>/dev/null || echo 0)
$A curl -s --max-time 8 "http://httpbin.org/base64/$(printf 'uid=0(root) gid=0(root)' | base64 -w0)" >/dev/null || true
t  "control: plain HTTP request with a normal User-Agent passes" sh -c "$A curl -sf -o /dev/null --max-time 10 http://httpbin.org/get"
tn "IPS BLOCKS a request with a known trojan User-Agent" $A curl -sf -o /dev/null --max-time 10 -A 'VP-EYE Downloader' http://httpbin.org/get
sleep 5
new=$(tail -n +"$((before+1))" /var/log/suricata/eve.json 2>/dev/null | jq -c 'select(.event_type=="alert") | [.alert.signature_id, .alert.action]')
[[ $new == *"[2100498,"* ]] && ok "IPS detected attack-response signature (sid 2100498)" || bad "IPS detected sid 2100498" "$new"
[[ $new == *'[2014193,"blocked"]'* ]] && ok "IPS logged the trojan request as blocked (sid 2014193)" || bad "IPS block logged" "$new"
t  "IPS alerts name the affected device (inbound alert -> testa)" sh -c "secbox ips alerts 1 | grep 'id check returned root' | tail -1 | grep -q '^testa |'"
t  "IPS sees TLS server names from devices"            sh -c "tail -n 20000 /var/log/suricata/eve.json | grep -a '\"event_type\":\"tls\"' | grep -qF '\"'$IPA'\"'"

echo "== 8. Monitoring per device"
t  "per-device DNS activity recorded (testa)"          sh -c "journalctl -q -u unbound --since -15min -o cat | grep -qF \"$IPA \""
t  "traffic report runs and lists testa"               sh -c "secbox traffic 2>&1 | grep -q testa"
t  "hourly upload/leak guard runs"                     secbox flowguard
t  "device list shows handshake for testa"             sh -c "secbox list | grep testa | grep -vq never"

echo "== 9. SSH hardening (tested on loopback, which fail2ban ignores; the daemon config is identical)"
pw=$(ssh -o BatchMode=yes -o PubkeyAuthentication=no -o PreferredAuthentications=password,keyboard-interactive -o StrictHostKeyChecking=no secadmin@127.0.0.1 true 2>&1 || true)
[[ $pw == *"Permission denied (publickey)"* ]] && ok "password logins refused (publickey only)" || bad "password refused" "$pw"
rt=$(ssh -o BatchMode=yes -o StrictHostKeyChecking=no -i "$KEY" root@127.0.0.1 true 2>&1 || true)
[[ $rt == *"Permission denied"* ]] && ok "root login refused even with a valid key" || bad "root refused" "$rt"
tn "weak cipher (aes128-cbc) refused"                  ssh -o BatchMode=yes -o StrictHostKeyChecking=no -c aes128-cbc -i "$KEY" secadmin@127.0.0.1 true
tn "weak key exchange (diffie-hellman-group14-sha1) refused" ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o KexAlgorithms=diffie-hellman-group14-sha1 -i "$KEY" secadmin@127.0.0.1 true
if have_key; then t "admin key login works$(mfa_is_on && echo ' (with MFA code)')" ssh_admin true
else echo "  [info] admin login test skipped: no admin key at $KEY (set SECBOX_TEST_KEY)"; fi
t  "post-quantum SSH key exchange negotiated"          sh -c "ssh -v -o BatchMode=yes -o StrictHostKeyChecking=no -i "$KEY" secadmin@127.0.0.1 true 2>&1 | grep -E 'kex: algorithm: (sntrup761|mlkem)'"
t  "fail2ban bans brute force: real attackers already banned"  sh -c "fail2ban-client status sshd | grep -E 'Total banned:\s+[1-9]'"
t  "fail2ban sshd + recidive jails active"             sh -c "fail2ban-client status sshd >/dev/null && fail2ban-client status recidive >/dev/null"

echo "== 10. SSH VPN-only lockdown (with auto-revert safety net)"
secbox ssh-vpn-only on >/dev/null; harness_rule
t  "public SSH rule removed from firewall"             sh -c "! nft list chain inet secbox input | grep -q 'iifname \"$WAN_IF\" tcp dport $SSH_PORT accept'"
t  "auto-revert timer armed (10 min)"                  systemctl is-active --quiet secbox-ssh-revert.timer
t  "SSH still reachable through the VPN"               $A timeout 5 bash -c 'exec 3<>/dev/tcp/10.66.66.1/22; head -c4 <&3 | grep -q SSH'
secbox ssh-vpn-only off >/dev/null; harness_rule
t  "public SSH restored"                               sh -c "nft list chain inet secbox input | grep -q 'iifname \"$WAN_IF\" tcp dport $SSH_PORT accept'"
tn "revert timer cleared"                              systemctl is-active --quiet secbox-ssh-revert.timer

echo "== 11. Backups and restore safety"
t  "encrypted backup created"                          secbox backup --quiet
latest=$(ls -1t /var/backups/secbox/*.gpg | head -1)
t  "backup decrypts with the backup key and contains WireGuard config" sh -c "gpg --batch --quiet --pinentry-mode loopback --passphrase-file /etc/secbox/backup.key -d '$latest' | tar -tzf - | grep -q '^etc/wireguard/wg0.conf'"
evil=$(mktemp -d); mkdir -p "$evil/etc" "$evil/tmp"; echo x >"$evil/etc/ok"; echo pwned >"$evil/tmp/secbox-evil-marker"
tar -C "$evil" -czf "$evil/b.tgz" etc tmp
gpg --batch --quiet --yes --pinentry-mode loopback --passphrase-file /etc/secbox/backup.key -c -o "$evil/evil.tar.gz.gpg" "$evil/b.tgz"
out=$(secbox restore "$evil/evil.tar.gz.gpg" --yes 2>&1 || true)
[[ $out == *"unexpected paths"* && ! -e /tmp/secbox-evil-marker ]] && ok "restore REFUSES a backup with files outside /etc" || bad "restore refuses malicious backup" "$out"
rm -rf "$evil" /tmp/secbox-evil-marker

echo "== 12. Integrity, audit, patching"
t  "audit rules loaded (secbox watches)"               sh -c "auditctl -l | grep -q secbox_vpn"
t  "AIDE baseline present"                             test -s /var/lib/aide/aide.db
t  "unattended security upgrades enabled"              sh -c "apt-config dump | grep -q 'Unattended-Upgrade \"1\"'"
t  "classic sudo with audit log in use"                sh -c "sudo --version | head -1 | grep -q '^Sudo version' && visudo -c >/dev/null"
secbox firewall --quiet   # drop the harness's temporary rule, or self-protection (rightly) reports it
systemctl start secbox-health.timer   # run-e2e.sh pauses it; the watchdog would (rightly) report that
hc=$(secbox health 2>&1); [[ $hc == *"all checks passed"* ]] && ok "health check clean" || bad "health check clean" "$(tr '\n' ' ' <<<"$hc" | cut -c1-200)"
t  "QA self-test all pass"                             sh -c "secbox selftest 2>&1 | grep -q 'ALL CHECKS PASSED'"
systemctl stop secbox-health.timer; harness_rule

echo "== 13. Self-protection: simulated intruder actions must be detected"
TC() { secbox tamper-check 2>&1 || true; }
t  "baseline: no tampering reported"                   sh -c "secbox tamper-check >/dev/null"
cp -p /etc/fail2ban/jail.local /tmp/sbx-jail.bak; echo "# intruder edit" >>/etc/fail2ban/jail.local
[[ $(TC) == *"modified: /etc/fail2ban/jail.local"* ]] && ok "edited security config detected" || bad "edited config detected"
cp -p /tmp/sbx-jail.bak /etc/fail2ban/jail.local; rm -f /tmp/sbx-jail.bak
cp -p /root/.ssh/authorized_keys /tmp/sbx-ak.bak; echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIntruderKeyForSecBoxTestOnly0000000000000 intruder" >>/root/.ssh/authorized_keys
[[ $(TC) == *"modified: /root/.ssh/authorized_keys"* ]] && ok "planted SSH key detected" || bad "planted SSH key detected"
cp -p /tmp/sbx-ak.bak /root/.ssh/authorized_keys; rm -f /tmp/sbx-ak.bak
echo '* * * * * root /tmp/x' >/etc/cron.d/sbx-intruder
[[ $(TC) == *"new protected file: /etc/cron.d/sbx-intruder"* ]] && ok "planted cron job detected" || bad "planted cron job detected"
rm -f /etc/cron.d/sbx-intruder
printf '[Service]\nExecStart=/bin/true\n' >/etc/systemd/system/sbx-intruder.service
[[ $(TC) == *"new startup entry: /etc/systemd/system/sbx-intruder.service"* ]] && ok "planted startup service detected" || bad "planted service detected"
rm -f /etc/systemd/system/sbx-intruder.service
install -m 4755 /bin/true /usr/local/bin/sbx-intruder-suid
[[ $(TC) == *"new SUID/SGID program: /usr/local/bin/sbx-intruder-suid"* ]] && ok "planted SUID root program detected" || bad "planted SUID detected"
rm -f /usr/local/bin/sbx-intruder-suid
: >/etc/ld.so.preload
[[ $(TC) == *"CRITICAL: /etc/ld.so.preload"* ]] && ok "LD_PRELOAD rootkit hook detected" || bad "ld.so.preload detected"
rm -f /etc/ld.so.preload
t  "all simulated intrusions cleaned up -> tamper check clean again" sh -c "secbox tamper-check >/dev/null"

echo "== 14. Self-protection: automatic repair"
rogue=$(wg genkey | wg pubkey)
wg set wg0 peer "$rogue" allowed-ips "${WG_NET4_PREFIX}.250/32"
out=$(secbox health 2>&1 || true)
[[ $out == *"unknown VPN peer"* ]] && ok "injected backdoor VPN peer reported" || bad "rogue peer reported" "$out"
t  "injected backdoor VPN peer removed automatically"  sh -c "! wg show wg0 peers | grep -q '$rogue'"
nft insert rule inet secbox input tcp dport 4444 accept comment '"intruder"'
out=$(secbox health 2>&1 || true)
[[ $out == *"firewall rules were changed outside SecBox - restored"* ]] && ok "firewall hole reported" || bad "firewall hole reported" "$out"
t  "firewall hole closed automatically"                sh -c "! nft list chain inet secbox input | grep -q 'dport 4444'"
harness_rule
systemctl disable --now secbox-daily.timer >/dev/null 2>&1
out=$(secbox health 2>&1 || true)
[[ $out == *"secbox-daily had been switched off - re-enabled"* ]] && ok "switched-off monitoring reported" || bad "watchdog reported" "$out"
t  "switched-off monitoring re-enabled automatically"  systemctl is-active --quiet secbox-daily.timer
systemctl stop secbox-health.timer; harness_rule   # (the watchdog restarted the paused timer, as designed)
t  "VPN still works after the repairs"                 https_ok "$A" https://github.com

echo "== 15. Extra hardening"
t  "server's own DNS goes through SecBox (resolv.conf -> 127.0.0.1)" sh -c "awk '/^nameserver/{print \$2; exit}' /etc/resolv.conf | grep -qx 127.0.0.1"
tn "server itself cannot resolve blocked domains (doubleclick.net)" getent hosts doubleclick.net
t  "server itself resolves normal domains"            getent hosts archive.ubuntu.com
tn "unused kernel module blocked (sctp)"               modprobe sctp
tn "USB storage module blocked"                        modprobe usb-storage
cp /bin/true /dev/shm/sbx-x 2>/dev/null; chmod +x /dev/shm/sbx-x 2>/dev/null
tn "programs cannot run from /dev/shm (noexec)"        /dev/shm/sbx-x; rm -f /dev/shm/sbx-x
tn "non-root user cannot create cron jobs"             sudo -u "$ADMIN_USER" crontab -l
tn "non-root user cannot use the compiler"             sudo -u "$ADMIN_USER" gcc --version
tn "unused default login 'linuxuser' disabled"         sh -c "! id linuxuser >/dev/null 2>&1 || { passwd -S linuxuser | grep -qv ' L ' || getent passwd linuxuser | grep -qv nologin || id -nG linuxuser | grep -qw sudo; }"
t  "console logins trigger a phone alert (PAM hook)"   grep -q secbox-login-alert /etc/pam.d/login
t  "system logs are sealed and verify (forward-secure)" sh -c "secbox selftest | grep 'sealed and verified' | grep -q PASS"
t  "SSH forwarding disabled entirely"                  sh -c "sshd -T | grep -qix 'disableforwarding yes'"
tn "devices cannot send mail directly (SMTP 25)"       $A timeout 5 bash -c 'echo > /dev/tcp/smtp.gmail.com/25'
t  "control: mail submission port 587 still works"     $A timeout 6 bash -c 'echo > /dev/tcp/smtp.gmail.com/587'
if [[ ${MODULE_LOCK:-no} == yes && $(sysctl -n kernel.modules_disabled) == 1 ]]; then
  tn "kernel module loading locked (rootkit module cannot load)" modprobe dummy
else
  echo "  [info] kernel module lock applies after reboot (MODULE_LOCK=${MODULE_LOCK:-no}, now: $(sysctl -n kernel.modules_disabled))"
fi

tn "commands reject a mistyped option (selftest --quite)" secbox selftest --quite
tn "commands reject extra arguments (health --quiet x)"   secbox health --quiet x
tn "backup rejects an unknown option"                     secbox backup --everything

echo "== 15b. Data minimisation / retention"
t  "retention is set (1 day) and caps the journal"  sh -c "secbox set DATA_RETENTION_DAYS 1 >/dev/null && grep -q 'MaxRetentionSec=1day' /etc/systemd/journald.conf.d/secbox.conf"
tn "retention rejects a silly value"                secbox set DATA_RETENTION_DAYS 9999
# an old rotated connection log is deleted by the hourly enforcer
install -d -m 700 /var/log/suricata; : >/var/log/suricata/eve.json.testold; touch -d '3 days ago' /var/log/suricata/eve.json.testold
secbox flowguard >/dev/null 2>&1 || true
[[ ! -e /var/log/suricata/eve.json.testold ]] && ok "connection logs past the window are auto-deleted" || { bad "retention prune" "old eve file kept"; rm -f /var/log/suricata/eve.json.testold; }
# forget wipes a device's stored activity
install -d -m 700 /var/lib/secbox/traffic; echo "1,2,3" >/var/lib/secbox/traffic/testa.csv; echo x >/var/lib/secbox/traffic/testa.bypass-blocked
secbox forget testa >/dev/null 2>&1
[[ ! -e /var/lib/secbox/traffic/testa.csv && ! -e /var/lib/secbox/traffic/testa.bypass-blocked ]] && ok "forget deletes a device's stored activity" || bad "forget"
tn "forget needs a target"                          secbox forget
t  "no permanent destination-history (.seen) files" sh -c "! ls /var/lib/secbox/traffic/*.seen >/dev/null 2>&1"
# per-device byte totals (no destinations) are kept for the upload baseline window, independent of the 1-day log window
secbox set UPLOAD_BASELINE_DAYS 14 >/dev/null 2>&1
install -d -m 700 /var/lib/secbox/traffic
awk 'BEGIN{t=systime(); for(i=100;i>0;i--) printf "%d,1000,2000\n", t-i*3600}' >/var/lib/secbox/traffic/testbase.csv
secbox flowguard >/dev/null 2>&1 || true
bn=$(wc -l </var/lib/secbox/traffic/testbase.csv 2>/dev/null || echo 0)
(( bn >= 90 )) && ok "byte totals kept for the baseline window, not trimmed to the 1-day log window" || bad "upload baseline retention" "csv trimmed to $bn rows"
rm -f /var/lib/secbox/traffic/testbase.csv
tn "upload baseline rejects a silly value"          secbox set UPLOAD_BASELINE_DAYS 9999

echo "== 15d. Browser protection (SafeSearch, hijacker guard, lockdown pack)"
t  "SafeSearch is in the self-test and passing"      sh -c "secbox selftest 2>/dev/null | grep -q 'enforced SafeSearch active'"
t  "SafeSearch can be toggled off and back on"       sh -c "secbox set SAFESEARCH off >/dev/null && [ -z \"\$(dig +short CNAME www.google.com @127.0.0.1)\" ] && secbox set SAFESEARCH on >/dev/null && [ \"\$(dig +short CNAME www.google.com @127.0.0.1)\" = forcesafesearch.google.com. ]"
t  "fake-store/scam DNS list is wired into every level" sh -c "grep -q 'hz fake' /usr/local/sbin/secbox && test -s /etc/unbound/secbox-blocklist.conf"
t  "adware/PUP signatures are set to BLOCK (browser hijackers)" sh -c "grep -q '^drop .*ADWARE_PUP' /var/lib/suricata/rules/suricata.rules"
# hijacker guard: inject three adware/PUP detections for testa and confirm the alert
rm -f /var/lib/secbox/traffic/testa.hijack
fe=$(mktemp); now=$(date -u '+%Y-%m-%dT%H:%M:%S.000000+0000')
for i in 1 2 3; do printf '{"timestamp":"%s","event_type":"alert","src_ip":"%s","dest_ip":"8.8.8.8","alert":{"signature":"ET ADWARE_PUP Test Search Hijacker %d","severity":2,"action":"blocked"}}\n' "$now" "$IPA" "$i"; done >"$fe"
SECBOX_EVE="$fe" secbox flowguard >/dev/null 2>&1 || true
grep -q 'possible browser hijacker/adware' /var/lib/secbox/traffic/anomalies.log 2>/dev/null && ok "alert when a device trips repeated adware/PUP signatures (browser hijacker)" || bad "hijacker guard alert"
rm -f "$fe" /var/lib/secbox/traffic/testa.hijack
# lockdown pack generation
secbox lockdown e2e-dev >/dev/null 2>&1
LP=/var/lib/secbox/lockdown/pack
t  "lockdown builds the Windows registry policy"    sh -c "grep -qa 'ForceGoogleSafeSearch' $LP/secbox-browser-lockdown.reg"
t  "lockdown .reg uses CRLF line endings"           sh -c "grep -qP '\\r' $LP/secbox-browser-lockdown.reg"
t  "lockdown flags the managed-only Edge policies"  sh -c "grep -qa 'ONLY on a managed Windows' $LP/secbox-browser-lockdown.reg"
t  "lockdown ships apply/verify/undo scripts"       sh -c "test -f $LP/apply.ps1 -a -f $LP/verify.ps1 -a -f $LP/undo.reg"
t  "lockdown Apple profile is a valid plist"        sh -c "python3 -I -c \"import plistlib; plistlib.load(open('$LP/secbox-browser-lockdown.mobileconfig','rb'))\""
t  "lockdown README has the applicability table"    sh -c "grep -q 'WHICH POLICIES TAKE EFFECT WHERE' $LP/README.txt"
rm -rf /var/lib/secbox/lockdown

echo "== 15c. Threat intelligence (always-updating feeds)"
t  "threatintel reports the feeds and ages"          sh -c "secbox threatintel | grep -q 'THREAT INTELLIGENCE'"
t  "abuse.ch + community rule sources are enabled"   sh -c "suricata-update list-enabled-sources 2>/dev/null | grep -q 'abuse.ch/feodotracker'"
t  "Feodo C2 is set to BLOCK, not just alert"        sh -c "grep -q '^drop .*Feodo Tracker' /var/lib/suricata/rules/suricata.rules"
t  "threat-intel rules are fresh (<10 days)"         sh -c "find /var/lib/suricata/rules/suricata.rules -mtime -10 | grep -q ."
t  "DNS blocklist is fresh (<10 days)"               sh -c "find /etc/unbound/secbox-blocklist.conf -mtime -10 | grep -q ."

echo "== 16. ACSC Essential Eight"
for m in /tmp /var/tmp /home; do
  cp /bin/true "$m/sbx-e8-exec" && chmod 755 "$m/sbx-e8-exec"
  tn "E8 app control: programs cannot run from $m"     "$m/sbx-e8-exec"
  rm -f "$m/sbx-e8-exec"
done
t  "E8 app control: package installs still work (apt lifts noexec only during dpkg)" sh -c "DEBIAN_FRONTEND=noninteractive apt-get -y -q install --reinstall jq >/dev/null 2>&1"
t  "E8 app control: noexec restored after the install" sh -c "findmnt -no OPTIONS /tmp | grep -q noexec && findmnt -no OPTIONS /var/tmp | grep -q noexec"
t  "E8 admin privileges: su limited to admins (pam_wheel)" grep -qE '^auth[[:space:]]+required[[:space:]]+pam_wheel.so' /etc/pam.d/su
if have_key; then
  ssh_admin true >/dev/null 2>&1
  t  "E8 admin privileges: admin logins recorded (inactive-account check)" sh -c "[ \$(( \$(date +%s) - \$(cat /var/lib/secbox/lastlogin/$ADMIN_USER) )) -lt 120 ]"
fi
t  "E8 backups: newest backup really restores (restore test)" secbox backup-test
t  "E8 report runs"                                    sh -c "secbox e8 >/dev/null; test -s /var/lib/secbox/e8-last.txt"
if auditctl -l | grep -q exec_blocked; then
  sudo -u "$ADMIN_USER" /dev/shm/none-such-x >/dev/null 2>&1; cp /bin/true /dev/shm/sbx-blk; chmod +x /dev/shm/sbx-blk; sudo -u "$ADMIN_USER" /dev/shm/sbx-blk >/dev/null 2>&1; rm -f /dev/shm/sbx-blk
  t  "E8 app control: blocked execution attempt was logged" sh -c "ausearch -k exec_blocked -ts recent 2>/dev/null | grep -q sbx-blk"
else
  echo "  [info] execution-blocking audit rules load at next reboot (audit rules are immutable until then)"
fi
if command -v oathtool >/dev/null && command -v sshpass >/dev/null && have_key; then
  gf="/home/$ADMIN_USER/.google_authenticator"; had_secret=no; [[ -s $gf ]] && had_secret=yes
  was_on=no; mfa_is_on && was_on=yes
  secbox mfa enable >/dev/null 2>&1
  t  "E8 MFA: SSH now requires key + code"              sh -c "sshd -T | grep -qix 'authenticationmethods publickey,keyboard-interactive'"
  code=$(totp_now)
  t  "E8 MFA: login with key + correct authenticator code works" sshpass -P 'Verification code' -p "$code" ssh -o StrictHostKeyChecking=no -o PreferredAuthentications=publickey,keyboard-interactive -i "$KEY" "$ADMIN_USER@127.0.0.1" true
  tn "E8 MFA: login with key + WRONG code refused"     sshpass -P 'Verification code' -p 000000 ssh -o StrictHostKeyChecking=no -o PreferredAuthentications=publickey,keyboard-interactive -i "$KEY" "$ADMIN_USER@127.0.0.1" true
  tn "E8 MFA: key alone no longer enough"              ssh -o BatchMode=yes -o StrictHostKeyChecking=no -i "$KEY" "$ADMIN_USER@127.0.0.1" true
  t  "E8 MFA: auto-revert safety timer armed"          systemctl is-active --quiet secbox-mfa-revert.timer
  secbox mfa disable >/dev/null 2>&1
  [[ $had_secret == no ]] && rm -f "$gf"
  t  "E8 MFA: disabling restores key-only login"       ssh -o BatchMode=yes -o StrictHostKeyChecking=no -i "$KEY" "$ADMIN_USER@127.0.0.1" true
  if [[ $was_on == yes ]]; then   # it was on before the test: switch it back on, permanently
    secbox mfa enable >/dev/null 2>&1; secbox mfa confirm >/dev/null 2>&1
    t  "E8 MFA: restored to ON (as before the test)"   mfa_is_on
  fi
  t  "tamper seal clean after MFA on/off (secbox re-seals its own changes)" sh -c "secbox tamper-check >/dev/null"
else
  echo "  [info] MFA login test skipped (needs test tools: apt install oathtool sshpass)"
fi

echo
echo "RESULT: $PASS passed, $FAIL failed"
for f in "${FAILED[@]}"; do echo "  - $f"; done
(( FAIL == 0 ))
