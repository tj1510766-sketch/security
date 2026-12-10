#!/usr/bin/env bash
# End-to-end test of 'secbox vulnscan' (run via run-e2e.sh, or alone as root).
# Plants safe, temporary weaknesses in a test folder (/opt/sbx-vulntest), then checks:
#   scan detects each -> --dry-run changes nothing -> fix repairs each -> re-scan clean
#   -> no lockout; a failed fix rolls back; injected feed text cannot run commands;
#   reports reach a fake local email endpoint.
# Uses fixture vulnerability feeds (no download) and a local package source that exists
# only during the test. Everything is undone on exit, even if a test fails.
set -uo pipefail
. /etc/secbox/secbox.env
PASS=0; FAIL=0; FAILED=()
ok()  { PASS=$((PASS+1)); printf '  [PASS] %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); FAILED+=("$1"); printf '  [FAIL] %s   (%s)\n' "$1" "${2:-}"; }
t()   { local n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n" "expected success"; fi; }
tn()  { local n=$1; shift; if "$@" >/dev/null 2>&1; then bad "$n" "expected failure"; else ok "$n"; fi; }
has() { grep "$@" >/dev/null; }

T=/opt/sbx-vulntest; FEEDS=$T/feeds; REPO=$T/repo
SRC=/etc/apt/sources.list.d/sbx-vulntest.list
VDIR=/var/lib/secbox/vulnscan; HBAK=$(mktemp -d /root/.sbx-vulnhist.XXXX)
SYS_KEY=kernel.dmesg_restrict; SYS_ORIG=$(sysctl -n $SYS_KEY)
LPORT=47123; LPID=""; MPID=""
PWNED=$T/pwned
ENVBAK=$(mktemp /root/.sbx-env.XXXX); cp -p /etc/secbox/secbox.env "$ENVBAK"
EMAILLAST=$(cat /var/lib/secbox/email-last 2>/dev/null || true)
sed -i 's/^NTFY_TOPIC=.*/NTFY_TOPIC=""/' /etc/secbox/secbox.env   # alerts go to the log only (restored on exit)
SSHDIR_MODE=$(stat -c %a /root/.ssh 2>/dev/null || true)

cleanup() {
  [[ -n $LPID ]] && kill "$LPID" 2>/dev/null
  [[ -n $MPID ]] && kill "$MPID" 2>/dev/null
  rm -f "$VDIR/test-break-after-fix" "$VDIR/autofix-paused"
  [[ -n $SSHDIR_MODE ]] && chmod "$SSHDIR_MODE" /root/.ssh
  sysctl -q -w "$SYS_KEY=$SYS_ORIG"
  dpkg -s secbox-vulntest >/dev/null 2>&1 && dpkg --purge secbox-vulntest >/dev/null 2>&1
  rm -f "$SRC" /var/lib/apt/lists/_opt_sbx-vulntest_repo_*
  rm -f /var/cache/apt/archives/secbox-vulntest_*.deb
  cp -p "$ENVBAK" /etc/secbox/secbox.env; rm -f "$ENVBAK"
  if [[ -n $EMAILLAST ]]; then echo "$EMAILLAST" >/var/lib/secbox/email-last; else rm -f /var/lib/secbox/email-last; fi
  rm -rf "$T"
  # restore the real scan history (test scans must not appear in it)
  rm -rf "$VDIR/history"; mv "$HBAK/history" "$VDIR/history" 2>/dev/null || install -d -m 700 "$VDIR/history"
  [[ -f $HBAK/pending-first-seen.json ]] && mv "$HBAK/pending-first-seen.json" "$VDIR/"
  rm -rf "$HBAK"
  systemctl list-units --plain --no-legend 'secbox-vulnscan-revert-*.timer' | awk '{print $1}' | xargs -r systemctl stop
  echo "(vulnscan test conditions removed)"
}
trap cleanup EXIT
[[ -d $VDIR/history ]] && cp -a "$VDIR/history" "$HBAK/history"
[[ -f $VDIR/pending-first-seen.json ]] && cp -p "$VDIR/pending-first-seen.json" "$HBAK/"
rm -rf "$T"; install -d -m 755 "$T" "$FEEDS" "$REPO"
# self-test baseline: other suites' temporary state (e.g. the VPN harness's firewall rule)
# may already fail checks; this test must not ADD failures
secbox selftest --quiet >/dev/null 2>&1; ST_BASE=$(grep -E '^ *\[FAIL\]' /var/lib/secbox/selftest-last.txt || true)

# Fake Resend endpoint from the start: no test step may send a real email.
MP=47124; MLOG=$T/mail.log
python3 -I - "$MP" "$MLOG" <<'PY' &
import http.server, sys, json
port, log = int(sys.argv[1]), sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        auth = self.headers.get("Authorization", "")
        with open(log, "a") as f:
            f.write(json.dumps({"path": self.path, "auth_ok": auth.startswith("Bearer re_"), "body": json.loads(body)}) + "\n")
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(b'{"id":"test-0000"}')
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
PY
MPID=$!; sleep 1
sed -i '/^RESEND_API=/d' /etc/secbox/secbox.env; echo "RESEND_API=\"http://127.0.0.1:$MP/emails\"" >>/etc/secbox/secbox.env
[[ -s /etc/secbox/resend.key ]] || { echo "re_testtesttesttesttesttest" >/etc/secbox/resend.key; chmod 600 /etc/secbox/resend.key; RMKEY=1; }
grep -q '^RESEND_TO=' /etc/secbox/secbox.env || echo 'RESEND_TO="test@example.com"' >>/etc/secbox/secbox.env

echo "== V0. Fixture data: test package secbox-vulntest 1.0 installed, 1.1 = 'security fix'"
mkdeb() { # version
  local d; d=$(mktemp -d); install -d "$d/DEBIAN"
  printf 'Package: secbox-vulntest\nVersion: %s\nArchitecture: all\nMaintainer: SecBox tests <root@localhost>\nDescription: harmless SecBox vulnscan test package\n' "$1" >"$d/DEBIAN/control"
  dpkg-deb --build --root-owner-group "$d" "$REPO/secbox-vulntest_$1_all.deb" >/dev/null; rm -rf "$d"
}
mkdeb 1.0; mkdeb 1.1
dpkg -i "$REPO/secbox-vulntest_1.0_all.deb" >/dev/null && rm -f "$REPO/secbox-vulntest_1.0_all.deb"
( cd "$REPO" && dpkg-scanpackages --multiversion . /dev/null 2>/dev/null >Packages )
# A Release file that looks like Ubuntu's security pocket, so the real update path
# (unattended-upgrade, which only installs from <codename>-security) is exercised.
CODENAME=$(. /etc/os-release; echo "$VERSION_CODENAME")
{ echo "Origin: Ubuntu"; echo "Label: Ubuntu"; echo "Suite: ${CODENAME}-security"; echo "Codename: ${CODENAME}"
  echo "Date: $(date -Ru)"; echo "SHA256:"; printf ' %s %s Packages\n' "$(sha256sum <"$REPO/Packages" | cut -d' ' -f1)" "$(stat -c %s "$REPO/Packages")"; } >"$REPO/Release"
echo "deb [trusted=yes] file:$REPO ./" >"$SRC"
apt-get -q update -o Dir::Etc::sourcelist="$SRC" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 >/dev/null 2>&1
t "test package 1.0 installed, 1.1 offered as a security update" sh -c "apt-get -s upgrade | grep -q '^Inst secbox-vulntest .*-security'"

# Fixture feeds: one real-looking vulnerability, plus injection attempts in every field we read
O='xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"'
cat >"$FEEDS/cve.oval.xml" <<EOF
<?xml version="1.0"?>
<oval_definitions $O>
 <definitions>
  <definition id="oval:t:def:1" class="vulnerability" version="1"><metadata><title>CVE-2099-0001 test</title>
   <reference source="CVE" ref_id="CVE-2099-0001"/><advisory><severity>High</severity><public_date>2099-01-01</public_date></advisory></metadata>
   <criteria><extend_definition definition_ref="oval:t:def:100" applicability_check="true"/>
    <criteria operator="OR"><criterion test_ref="oval:t:tst:1"/></criteria></criteria></definition>
  <definition id="oval:t:def:2" class="vulnerability" version="1"><metadata><title>&lt;script&gt;alert(1)&lt;/script&gt;</title>
   <reference source="CVE" ref_id="CVE-2099-0002\$(touch $PWNED)"/><advisory><severity>High</severity></advisory></metadata>
   <criteria><criterion test_ref="oval:t:tst:2"/></criteria></definition>
  <definition id="oval:t:def:3" class="vulnerability" version="1"><metadata><title>x</title>
   <reference source="CVE" ref_id="CVE-2099-0003"/><advisory><severity>High</severity></advisory></metadata>
   <criteria operator="OR"><criterion test_ref="oval:t:tst:2"/><criterion test_ref="oval:t:tst:3"/></criteria></definition>
 </definitions>
 <tests>
  <linux:dpkginfo_test id="oval:t:tst:1" check="at least one"><linux:object object_ref="oval:t:obj:1"/><linux:state state_ref="oval:t:ste:1"/></linux:dpkginfo_test>
  <linux:dpkginfo_test id="oval:t:tst:2" check="at least one"><linux:object object_ref="oval:t:obj:2"/></linux:dpkginfo_test>
  <linux:dpkginfo_test id="oval:t:tst:3" check="at least one"><linux:object object_ref="oval:t:obj:1"/><linux:state state_ref="oval:t:ste:3"/></linux:dpkginfo_test>
 </tests>
 <objects>
  <linux:dpkginfo_object id="oval:t:obj:1"><linux:name var_ref="oval:t:var:1"/></linux:dpkginfo_object>
  <linux:dpkginfo_object id="oval:t:obj:2"><linux:name var_ref="oval:t:var:2"/></linux:dpkginfo_object>
 </objects>
 <states>
  <linux:dpkginfo_state id="oval:t:ste:1"><linux:evr datatype="debian_evr_string" operation="less than">1.1</linux:evr></linux:dpkginfo_state>
  <linux:dpkginfo_state id="oval:t:ste:3"><linux:evr datatype="debian_evr_string" operation="less than">9\`touch $PWNED\`</linux:evr></linux:dpkginfo_state>
 </states>
 <variables>
  <constant_variable id="oval:t:var:1" datatype="string"><value>secbox-vulntest</value></constant_variable>
  <constant_variable id="oval:t:var:2" datatype="string"><value>pkg;touch $PWNED</value><value>&lt;script&gt;alert(1)&lt;/script&gt;</value><value>a
b</value></constant_variable>
 </variables>
</oval_definitions>
EOF
ISSUED=$(date -u -d '-3 days' +%F)
cat >"$FEEDS/usn.oval.xml" <<EOF
<?xml version="1.0"?>
<oval_definitions $O><definitions>
 <definition id="oval:t:def:9" class="patch" version="1"><metadata><title>USN</title>
  <reference source="USN" ref_id="USN-9999-1"/><reference source="CVE" ref_id="CVE-2099-0001"/>
  <advisory><issued date="$ISSUED"/></advisory></metadata></definition>
 <definition id="oval:t:def:10" class="patch" version="1"><metadata><title>USN</title>
  <reference source="USN" ref_id="USN-1;touch $PWNED"/><reference source="CVE" ref_id="CVE-2099-0001"/></metadata></definition>
</definitions></oval_definitions>
EOF
bzip2 -f "$FEEDS/cve.oval.xml" "$FEEDS/usn.oval.xml"
printf '{"vulnerabilities":[{"cveID":"CVE-2099-0001","dateAdded":"%s"},{"cveID":"$(touch %s)"}]}\n' "$ISSUED" "$PWNED" >"$FEEDS/kev.json"
touch -d '-1 hour' "$FEEDS"/*   # fresh, so no "data out of date" finding
export SECBOX_VULNSCAN_FEED_DIR=$FEEDS

echo "== V1. Plant test weaknesses"
echo "test" >"$T/ww.txt"; chmod 666 "$T/ww.txt"
cp /usr/bin/true "$T/suidtrue"; chmod 4755 "$T/suidtrue"
sysctl -q -w "$SYS_KEY=0"
python3 -I -c "import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0', $LPORT)); s.listen(1); time.sleep(3600)" &
LPID=$!; sleep 1
t "world-writable test file planted"   test "$(stat -c %a "$T/ww.txt")" = 666
t "SUID copy of /usr/bin/true planted" test "$(stat -c %a "$T/suidtrue")" = 4755
t "test listener on 0.0.0.0:$LPORT"     sh -c "ss -Htln | grep -q ':$LPORT '"

echo "== V2. Scan detects each"
secbox vulnscan run --quiet; L=$(secbox vulnscan list)
has -F $'WORLD-WRITABLE-'"$T/ww.txt"$'\t' <<<"$L" && ok "detects world-writable file"        || bad "detects world-writable file"
has -F $'SYSCTL-'"$SYS_KEY"$'\t' <<<"$L"            && ok "detects weakened sysctl ($SYS_KEY)" || bad "detects weakened sysctl"
has -F $'LISTEN-tcp-'"$LPORT"$'\t' <<<"$L"          && ok "detects extra listening service"     || bad "detects listener"
has -F $'SUID-'"$T/suidtrue"$'\t' <<<"$L"           && ok "detects unexpected SUID program"     || bad "detects SUID"
has -E $'^CVE-2099-0001\tCritical\tsafe\t' <<<"$L"  && ok "detects vulnerable package (CVE, KEV -> Critical, auto-fixable)" || bad "detects CVE-2099-0001" "$(grep 2099 <<<"$L")"
has -E $'^PENDING-secbox-vulntest\tCritical\t' <<<"$L" && ok "pending security update overdue (KEV, published 3 days ago > 48h)" || bad "pending update deadline" "$(grep PENDING <<<"$L")"
has -E $'^LISTEN-tcp-'"$LPORT"$'\tHigh\tmanual\t' <<<"$L" && ok "listener is report-only (no automatic fix)" || bad "listener report-only"
R=$(secbox vulnscan report)
has -F "secbox-vulntest: installed 1.0 -> fixed in 1.1" <<<"$R" && ok "report shows installed vs fixed version" || bad "installed vs fixed in report"
has -F "USN-9999-1" <<<"$R" && ok "report shows the USN id" || bad "USN id in report"
nf=$(grep -c '^\[' <<<"$R"); miss=""
for k in "What it is:" "Why it matters:" "Evidence:" "How to fix:" "Automatic fix:" "  id: "; do
  [[ $(grep -cF "$k" <<<"$R") -ge $nf ]] || miss+="$k "; done
[[ -z $miss ]] && ok "every finding ($nf) has all report fields" || bad "report fields" "missing: $miss"
first_sev=$(sed -n 's/^\[\([A-Z]*\)\].*/\1/p' <<<"$R" | head -1)
[[ $first_sev == CRITICAL ]] && ok "report ordered by severity (Critical first)" || bad "ordering" "$first_sev"

echo "== V3. Injected feed text cannot execute or render"
[[ ! -e $PWNED ]] && ok "no command from feed text ran (marker file absent)" || bad "INJECTION EXECUTED" "$PWNED exists"
has -E $'^FEED-REJECTED\t' <<<"$L" && ok "malformed feed entries rejected and reported" || bad "feed rejection finding"
has -F 'CVE-2099-0002' <<<"$L" && bad "injected CVE id accepted" || ok "injected CVE id not used as a finding"
H=$(secbox-vulnscan report --html)
has -F '<script>' <<<"$H" && bad "raw <script> in HTML report" || ok "HTML report escapes injected markup"
has -F '&lt;script&gt;' <<<"$H" && ok "injected markup shown as text" || bad "escaped markup present"
tn "fix refuses an id with shell characters" secbox vulnscan fix 'CVE-2099-0002$(id)' --dry-run

echo "== V4. --dry-run changes nothing"
fp() { { stat -c '%a %U %n' "$T/ww.txt" "$T/suidtrue"; sysctl -n "$SYS_KEY"; dpkg-query -W -f '${Version}' secbox-vulntest; echo
        sha256sum /var/lib/secbox/seal.manifest; ls /var/lib/secbox/vulnscan/fixes 2>/dev/null | wc -l
        systemctl list-units --plain --no-legend 'secbox-vulnscan-revert-*' | wc -l; ls /var/backups/secbox | wc -l; } 2>&1; }
before=$(fp)
out1=$(secbox vulnscan fix --all-safe --dry-run 2>&1); out2=$(secbox vulnscan fix --severity low --dry-run 2>&1)
out3=$(secbox vulnscan fix "SYSCTL-$SYS_KEY" --dry-run 2>&1)
[[ $(fp) == "$before" ]] && ok "dry runs (--all-safe, --severity, <id>) changed nothing" || bad "dry run changed something" "$(diff <(echo "$before") <(fp))"
has -F "DRY RUN" <<<"$out1" && has -F "remove SUID/SGID from $T/suidtrue" <<<"$out1" && ok "dry run shows exactly what would change" || bad "dry run output" "$out1"
has -E "install [0-9]+ security update\(s\): .*secbox-vulntest" <<<"$out1" && ok "dry run lists the package update" || bad "dry run package" "$out1"

echo "== V5. A failed fix rolls back"
install -m 600 /dev/null "$VDIR/test-break-after-fix"
out=$(secbox vulnscan fix "SYSCTL-$SYS_KEY" --yes 2>&1); rc=$?
rm -f "$VDIR/test-break-after-fix"
(( rc != 0 )) && ok "fix reports failure when a check breaks" || bad "failed fix exit code" "rc=$rc"
has -F "rolled back" <<<"$out" && ok "rollback ran" || bad "rollback message" "$(tail -5 <<<"$out")"
[[ $(sysctl -n $SYS_KEY) == 0 ]] && ok "rollback restored the previous value" || bad "rollback value" "$(sysctl -n $SYS_KEY)"
t "failed fix logged to the audit log" sh -c "ausearch -m USER -ts recent 2>/dev/null | grep -q 'secbox-vulnscan: fix FAILED and rolled back'"

echo "== V6. Fix repairs each (--all-safe: one confirmation, QA before/after)"
out=$(secbox vulnscan fix --all-safe --yes 2>&1); rc=$?
(( rc == 0 )) && ok "fix --all-safe passed QA" || bad "fix --all-safe" "$(tail -8 <<<"$out")"
has -F "QA 5/5  PASSED" <<<"$out" && ok "self-test before and after, nothing broke" || bad "QA passed message"
[[ $(( 8#$(stat -c %a "$T/ww.txt") & 8#002 )) == 0 ]] && ok "world-writable file repaired" || bad "ww repaired" "$(stat -c %a "$T/ww.txt")"
[[ $(sysctl -n $SYS_KEY) == "$(awk -F= -v k=$SYS_KEY '{g=$1; gsub(/ /,"",g)} g==k {gsub(/ /,"",$2); print $2}' /etc/sysctl.d/99-secbox.conf)" ]] && ok "sysctl restored to SecBox's value" || bad "sysctl restored"
[[ $(( 8#$(stat -c %a "$T/suidtrue") & 8#6000 )) == 0 ]] && ok "SUID bit removed" || bad "suid removed" "$(stat -c %a "$T/suidtrue")"
[[ $(dpkg-query -W -f '${Version}' secbox-vulntest) == 1.1 ]] && ok "vulnerable package updated to the fixed version" || bad "package updated" "$(dpkg-query -W -f '${Version}' secbox-vulntest)"
t "fix logged to the audit log" sh -c "ausearch -m USER -ts recent 2>/dev/null | grep -q 'secbox-vulnscan: fix applied'"
tn "listener was not touched (report-only)" sh -c "! ss -Htln | grep -q ':$LPORT '"

echo "== V7. Re-scan is clean"
kill "$LPID" 2>/dev/null; LPID=""; sleep 1
secbox vulnscan run --quiet; L=$(secbox vulnscan list)
left=$(grep -E "^(WORLD-WRITABLE-$T|SYSCTL-$SYS_KEY|SUID-$T|LISTEN-tcp-$LPORT|CVE-2099-0001|PENDING-secbox-vulntest)"$'\t' <<<"$L" || true)
[[ -z $left ]] && ok "every planted weakness is gone from the new scan" || bad "re-scan clean" "$left"
has -E '[1-9][0-9]* fixed' <<<"$(secbox-vulnscan report --summary)" && ok "history shows them as fixed" || bad "history fixed count" "$(secbox-vulnscan report --summary)"
t "history command works" sh -c "secbox vulnscan history | grep -q CRIT"

echo "== V8. No lockout"
okssh=0; for i in 1 2 3 4 5 6 7 8; do   # SecBox rate-limits new SSH connections (6/min), so retry
  ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=5 -i /root/secbox-key/id_ed25519 "$ADMIN_USER@127.0.0.1" true 2>/dev/null && { okssh=1; break; }; sleep 10; done
(( okssh )) && ok "admin can still log in over SSH" || bad "SSH login after fixes"
t "VPN interface still up"    sh -c "wg show wg0 listen-port | grep -qx '$WG_PORT'"
secbox selftest --quiet >/dev/null 2>&1
newf=$(comm -13 <(sort <<<"$ST_BASE") <(grep -E '^ *\[FAIL\]' /var/lib/secbox/selftest-last.txt | sort) | sed '/^$/d')
[[ -z $newf ]] && ok "self-test: no check fails that passed before the test" || bad "new self-test failures" "$newf"
tn "no revert timer left running" sh -c "systemctl list-units --plain --no-legend 'secbox-vulnscan-revert-*.timer' | grep -q ."

echo "== V9. Input validation"
tn "rejects unknown fix option"       secbox vulnscan fix --everything
tn "rejects two selectors"            secbox vulnscan fix --all-safe --severity high
tn "rejects bad severity"             secbox vulnscan fix --severity urgent
tn "rejects unknown subcommand"       secbox vulnscan explode
tn "rejects path traversal in id"     secbox vulnscan fix '../../etc/passwd' --dry-run
tn "rejects bad key fingerprint"      secbox vulnscan keys approve 'SHA256:x;rm'
tn "rejects bad email address"        secbox set RESEND_TO 'a@b.com;id'
tn "rejects unknown doh-refresh option" secbox doh-refresh --bogus

echo "== V10. Email reports (fake local Resend endpoint, nothing is sent)"
secbox vulnscan report --export >/dev/null 2>&1; sleep 1
m=$(tail -1 "$MLOG" 2>/dev/null)
[[ -n $m ]] && ok "report export sends an email" || bad "email sent" "nothing received"
jq -e '.auth_ok' <<<"$m" >/dev/null && ok "API key sent as Bearer header" || bad "auth header"
jq -e '.body.subject | test("vulnerability scan report")' <<<"$m" >/dev/null && ok "subject names the report" || bad "subject"
jq -e '.body.html | test("Vulnerability scan")' <<<"$m" >/dev/null && ok "HTML report in the email body" || bad "html body"
jq -e '[.body.attachments[].filename] | (map(test("\\.html$")) | any) and (map(test("\\.txt$")) | any)' <<<"$m" >/dev/null && ok "HTML and text reports attached" || bad "attachments"
k=$(tr -d '\r\n' </etc/secbox/resend.key)
grep -rqF "$k" /var/log/syslog /var/log/auth.log "$MLOG" 2>/dev/null && bad "API key leaked into logs" || ok "API key not written to logs"
journalctl --since -10min -o cat 2>/dev/null | grep -qF "$k" && bad "API key in the journal" || ok "API key not in the journal"
echo "   - offsite backup by email"
secbox backup --email >/dev/null 2>&1; sleep 1; m=$(tail -1 "$MLOG")
jq -e '[.body.attachments[].filename] | any(test("^secbox-.*\\.tar\\.gz\\.gpg$"))' <<<"$m" >/dev/null && ok "encrypted backup attached to an email (offsite copy)" || bad "backup email attachment"
jq -e --arg p "$(cat /etc/secbox/backup.key)" '(.body.text | contains($p)) | not' <<<"$m" >/dev/null && ok "backup passphrase is never in the email" || bad "PASSPHRASE IN EMAIL"
echo "   - email failure is alerted once, recovery too"
rm -f /var/lib/secbox/email-last
sed -i '/^RESEND_API=/d' /etc/secbox/secbox.env; echo 'RESEND_API="http://127.0.0.1:1/emails"' >>/etc/secbox/secbox.env
since=$(date '+%F %T'); secbox email test >/dev/null 2>&1; secbox email test >/dev/null 2>&1
[[ $(journalctl -t secbox --since "$since" -o cat | grep -c 'email reports FAILING') == 1 ]] && ok "phone alert when email starts failing (once, not per report)" || bad "email failing alert" "$(journalctl -t secbox --since "$since" -o cat | grep -c FAILING)"
t "status shows the failure" sh -c "secbox email status | grep -q 'last: failed'"
sed -i '/^RESEND_API=/d' /etc/secbox/secbox.env; echo "RESEND_API=\"http://127.0.0.1:$MP/emails\"" >>/etc/secbox/secbox.env
secbox email test >/dev/null 2>&1
journalctl -t secbox --since "$since" -o cat | grep -q 'email reports working again' && ok "phone alert when email works again" || bad "email recovered alert"
sed -i '/^RESEND_API=/d' /etc/secbox/secbox.env; echo 'RESEND_API="https://evil.example/emails"' >>/etc/secbox/secbox.env
n=$(wc -l <"$MLOG"); secbox email test >/dev/null 2>&1
t "refuses a non-Resend API address" sh -c "journalctl -t secbox --since -1min -o cat | grep -q 'email: refused RESEND_API address'"
[[ ${RMKEY:-0} == 1 ]] && rm -f /etc/secbox/resend.key
for f in /home/"$ADMIN_USER"/secbox-vulnscan-*; do grep -q 'secbox-vulntest\|sbx-vulntest' "$f" 2>/dev/null && rm -f "$f"; done

echo "== V11. Automatic fixing (VULN_AUTOFIX=safe): safe fixes only, unattended"
sed -i '/^RESEND_API=/d' /etc/secbox/secbox.env; echo "RESEND_API=\"http://127.0.0.1:$MP/emails\"" >>/etc/secbox/secbox.env
t  "auto-fix can be turned on"             secbox vulnscan autofix on
t  "status shows auto-fix on"              sh -c "secbox vulnscan autofix status | grep -q 'Auto-fix: on'"
tn "rejects an unsafe auto-fix mode"       secbox set VULN_AUTOFIX all
tn "rejects unknown autofix option"        secbox vulnscan autofix maybe
echo "test" >"$T/ww2.txt"; chmod 666 "$T/ww2.txt"; sysctl -q -w "$SYS_KEY=0"
chmod 750 /root/.ssh                       # weak perms on an SSH path: a RISKY fix, must be left for the admin
python3 -I -c "import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0', $LPORT)); s.listen(1); time.sleep(3600)" &
LPID=$!; sleep 1
since=$(date '+%F %T')
secbox vulnscan run --notify --quiet; sleep 1     # exactly what the weekly job runs
[[ $(( 8#$(stat -c %a "$T/ww2.txt") & 8#002 )) == 0 ]] && ok "auto-fix repaired a world-writable file unattended" || bad "auto ww" "$(stat -c %a "$T/ww2.txt")"
[[ $(sysctl -n $SYS_KEY) != 0 ]] && ok "auto-fix restored the kernel setting" || bad "auto sysctl"
[[ $(stat -c %a /root/.ssh) == 750 ]] && ok "risky fix (SSH folder permissions) NOT applied automatically" || bad "risky fix applied automatically!" "$(stat -c %a /root/.ssh)"
has -E '^PERM-/root/\.ssh'$'\t' <<<"$(secbox vulnscan list)" && ok "risky finding stays open for the admin" || bad "risky finding open"
ss -Htln | grep -q ":$LPORT " && ok "report-only finding (listener) untouched" || bad "listener touched"
lg=$(journalctl -t secbox --since "$since" -o cat)
has -F 'vulnscan fixes applied' <<<"$lg" && ok "auto-fix alert sent (QA passed, list of changes)" || bad "fix alert"
has -F "new vulnerabilities" <<<"$lg" && has -F "Weak permissions on /root/.ssh" <<<"$lg" && ok "new-findings alert names what is still open" || bad "new-findings alert" "$(grep 'new vuln' <<<"$lg")"
has -F "$T/ww2.txt" <<<"$(grep -A12 'new vulnerabilities' <<<"$lg" | grep -v '^email sent')" && bad "alerted about an already auto-fixed finding" || ok "no alert for findings auto-fix already repaired"
has -E 'email sent: .*vulnerability scan — .*new Critical/High, [0-9]+ auto-fixed' <<<"$lg" && ok "email subject says how many were auto-fixed" || bad "email subject" "$(grep 'email sent' <<<"$lg")"
t  "status line shows auto-fix" sh -c "secbox status | grep -q 'Vulnerability auto-fix: *on'"
chmod 700 /root/.ssh

echo "   - a failed automatic fix rolls back and pauses auto-fix"
chmod 666 "$T/ww2.txt"; install -m 600 /dev/null "$VDIR/test-break-after-fix"
since=$(date '+%F %T'); secbox vulnscan run --notify --quiet; rm -f "$VDIR/test-break-after-fix"
[[ $(stat -c %a "$T/ww2.txt") == 666 ]] && ok "failed auto-fix rolled back" || bad "auto rollback" "$(stat -c %a "$T/ww2.txt")"
[[ -f $VDIR/autofix-paused ]] && ok "auto-fix paused itself" || bad "paused marker"
has -F 'vulnerability auto-fix paused' <<<"$(journalctl -t secbox --since "$since" -o cat)" && ok "paused alert sent" || bad "paused alert"
t  "status shows PAUSED" sh -c "secbox vulnscan autofix status | grep -q PAUSED"
tn "self-test flags the paused auto-fix" secbox selftest --quiet
secbox vulnscan run --notify --quiet
[[ $(stat -c %a "$T/ww2.txt") == 666 ]] && ok "while paused, nothing is fixed automatically" || bad "fixed while paused"
t  "admin can resume"                    secbox vulnscan autofix on
[[ ! -f $VDIR/autofix-paused ]] && ok "resume clears the pause" || bad "resume"
t  "auto-fix can be turned off"          secbox vulnscan autofix off
secbox vulnscan run --notify --quiet
[[ $(stat -c %a "$T/ww2.txt") == 666 ]] && ok "when off, scans never change anything" || bad "fixed while off"
kill "$LPID" 2>/dev/null; LPID=""

echo
echo "RESULT: $PASS passed, $FAIL failed"
for f in "${FAILED[@]}"; do echo "  - $f"; done
(( FAIL == 0 ))
