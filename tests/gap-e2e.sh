#!/usr/bin/env bash
# End-to-end tests for the paid gap-assessment feature:
#  - a gap client's profile reaches ONLY the form (no internet, no other devices, no SSH, no DNS)
#  - expired/submitted links stop working; wrong token refused; clients can't see each other
#  - injection (script tags, path traversal, oversized, floods) refused or escaped
#  - the report is signed, tamper-evident, traceable, and renders correctly
# Run by run-e2e.sh (testa/testb namespaces already up). Self-contained setup/teardown.
set -uo pipefail
cd "$(dirname "$0")" || exit 1
. /etc/secbox/secbox.env
GAP_PORT=${GAP_PORT:-8695}
GDIR=/var/lib/secbox-gap
FORM="http://${WG_NET4_PREFIX}.1:${GAP_PORT}"
SRV_PUB=$(cat /etc/wireguard/server.pub)
PASS=0; FAIL=0; FAILED=()
ok()  { PASS=$((PASS+1)); printf '  [PASS] %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); FAILED+=("$1"); printf '  [FAIL] %s   (%s)\n' "$1" "${2:-}"; }
t()   { local n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n" "expected success"; fi; }
tn()  { local n=$1; shift; if "$@" >/dev/null 2>&1; then bad "$n" "expected BLOCKED but it worked"; else ok "$n"; fi; }

GA=gapea; GB=gapeb; GNS=sbx-$GA
cleanup() {
  ip netns del "$GNS" 2>/dev/null || true; ip link del "v${GA}h" 2>/dev/null || true
  rm -rf "/etc/netns/$GNS" "/etc/wireguard/sbx-$GA.key" "/etc/wireguard/sbx-$GA.psk"
  for c in $GA $GB; do secbox gap delete "$c" --yes >/dev/null 2>&1; done
  secbox firewall --quiet >/dev/null 2>&1
}
trap cleanup EXIT
echo "== gap assessment: lifecycle, isolation, injection, signed report"

# ---- create two paid clients
secbox gap add $GA --invoice INV-E2E-A --email a@example.test >/dev/null 2>&1 && ok "create paid client A (records invoice)" || bad "create client A"
secbox gap add $GB --invoice INV-E2E-B --email b@example.test >/dev/null 2>&1 && ok "create paid client B" || bad "create client B"
TOKA=$(cat "$GDIR/$GA/.token" 2>/dev/null); TOKB=$(cat "$GDIR/$GB/.token" 2>/dev/null)
[[ -n $TOKA && -n $TOKB && $TOKA != "$TOKB" ]] && ok "each client gets its own secret token" || bad "per-client token"

# ---- bring up client A as a real WireGuard device (allowed-ips 0.0.0.0/0 to test SERVER-side isolation)
addr4=$(grep -m1 '^Address' "$GDIR/$GA/wg.conf" | grep -oE '[0-9]+(\.[0-9]+){3}' | head -1)
ip netns add "$GNS" 2>/dev/null
ip link add "v${GA}h" type veth peer name "v${GA}c" 2>/dev/null
ip link set "v${GA}c" netns "$GNS"
ip addr add 198.18.9.1/30 dev "v${GA}h"; ip link set "v${GA}h" up
ip -n "$GNS" addr add 198.18.9.2/30 dev "v${GA}c"; ip -n "$GNS" link set "v${GA}c" up; ip -n "$GNS" link set lo up
ip -n "$GNS" link add wg0 type wireguard
grep -m1 '^PrivateKey'   "$GDIR/$GA/wg.conf" | cut -d' ' -f3 >"/etc/wireguard/sbx-$GA.key"
grep -m1 '^PresharedKey' "$GDIR/$GA/wg.conf" | cut -d' ' -f3 >"/etc/wireguard/sbx-$GA.psk"
chmod 600 "/etc/wireguard/sbx-$GA.key" "/etc/wireguard/sbx-$GA.psk"
ip netns exec "$GNS" wg set wg0 private-key "/etc/wireguard/sbx-$GA.key" \
  peer "$SRV_PUB" preshared-key "/etc/wireguard/sbx-$GA.psk" endpoint "$SERVER_ENDPOINT:$WG_PORT" \
  allowed-ips 0.0.0.0/0 persistent-keepalive 25
ip -n "$GNS" addr add "${addr4}/32" dev wg0; ip -n "$GNS" link set mtu 1420 up dev wg0
ip -n "$GNS" route add "$SERVER_ENDPOINT/32" via 198.18.9.1 dev "v${GA}c"
ip -n "$GNS" route add default dev wg0
# allow the test veth's handshake to the VPN port (mirrors vpn-harness); removed by firewall rebuild
nft insert rule inet secbox input iifname "v${GA}h" udp dport "$WG_PORT" accept comment '"secbox-gap-test"' 2>/dev/null
G="ip netns exec $GNS"
up=0; for i in $(seq 12); do $G curl -s -o /dev/null --max-time 3 "$FORM/" && { up=1; break; }; sleep 1; done

if [[ $up == 1 ]]; then
  ok "client profile REACHES the assessment form"
  tn "client CANNOT reach the internet"            $G curl -sS -o /dev/null --max-time 6 https://api.ipify.org
  tn "client CANNOT resolve DNS via the gateway"   $G dig +time=3 +tries=1 @"${WG_NET4_PREFIX}.1" example.com A
  tn "client CANNOT SSH to the gateway"            timeout 5 $G bash -c "echo > /dev/tcp/${WG_NET4_PREFIX}.1/${SSH_PORT}"
  IPA=$(grep -m1 '^Address' /etc/secbox/clients/testa.conf 2>/dev/null | grep -oE '[0-9]+(\.[0-9]+){3}' | head -1)
  [[ -n $IPA ]] && tn "client CANNOT reach another VPN device (testa)" timeout 5 $G ping -c1 -W2 "$IPA"
else
  bad "client profile reaches the form" "tunnel did not establish"
fi

# ---- token / session security (served locally over the VPN address)
jar=$(mktemp)
curl -s "$FORM/?t=WRONGTOKEN12345" | grep -q 'invalid or has expired' && ok "a wrong token is refused" || bad "wrong token refused"
curl -s -c "$jar" "$FORM/?t=$TOKA" | grep -q "Essential Eight gap assessment" && ok "a valid token opens the form" || bad "valid token opens form"
# set distinct business names via the real form, then check one token never exposes the other's data
CS=$(grep '^csrf=' "$GDIR/$GA/spool/session" | cut -d= -f2)
curl -s -b "$jar" -o /dev/null --data-urlencode "csrf=$CS" --data-urlencode "biz_name=AAAUNIQUEBIZ" --data "act=save" "$FORM/save?t=$TOKA"
curl -s "$FORM/?t=$TOKB" | grep -q 'AAAUNIQUEBIZ' && bad "clients cannot see each other's data" "B saw A's data" || ok "clients cannot see each other's data"
# CSRF: a POST with a wrong token is rejected
curl -s -o /dev/null -w '%{http_code}' --data "csrf=bad&act=save" "$FORM/save?t=$TOKA" | grep -q '403' && ok "POST with a bad CSRF token is refused" || bad "CSRF rejected"

# ---- injection
curl -s -b "$jar" -o /dev/null --data-urlencode "csrf=$CS" --data-urlencode "newdev_name=../../etc" --data "newdev_os=windows&act=adddev" "$FORM/save?t=$TOKA"
[[ -e "$GDIR/$GA/e8/devices/../../etc.os" || -d "$GDIR/$GA/e8/../../etc" ]] && bad "path-traversal device name refused" || ok "path-traversal device name refused"
bigf=$(mktemp); { printf 'csrf=%s&x=' "$CS"; head -c 2500000 </dev/zero | tr '\0' a; } >"$bigf"
curl -s -o /dev/null -w '%{http_code}' --data-binary @"$bigf" "$FORM/save?t=$TOKA" | grep -qE '413|403' && ok "oversized request is refused" || bad "oversized request refused"
rm -f "$bigf"
# flood -> rate limited
flood=0; for i in $(seq 75); do [[ $(curl -s -o /dev/null -w '%{http_code}' "$FORM/?t=$TOKA") == 429 ]] && { flood=1; break; }; done
[[ $flood == 1 ]] && ok "request floods are rate-limited (429)" || bad "flood rate-limited"
# XSS: a script tag in a field is escaped in the report, never rendered
curl -s -o /dev/null --data-urlencode "csrf=$CS" --data-urlencode 'biz_contact=<script>alert(1)</script>' --data "act=save" "$FORM/save?t=$TOKA" >/dev/null 2>&1
sleep 11   # clear the per-token rate window before rendering/reading
rpt=$(secbox gap report $GA 2>/dev/null)
grep -q '&lt;script&gt;' <<<"$rpt" && ! grep -q '<script>alert(1)' <<<"$rpt" && ok "injected script tags are escaped in the report" || bad "XSS escaped in report"

# ---- image evidence
printf 'GIF89a bad' >/tmp/ge_bad.png
CS=$(grep '^csrf=' "$GDIR/$GA/spool/session" | cut -d= -f2)
curl -s -o /dev/null -w '%{http_code}' -F "csrf=$CS" -F "qtarget=device:X|d_os_upd" -F "shot=@/tmp/ge_bad.png;type=image/png" "$FORM/upload?t=$TOKA" | grep -qE '415|400' && ok "a non-image upload is refused" || bad "bad image refused"
rm -f /tmp/ge_bad.png

# ---- signed, traceable report
secbox gap finalise $GA >/dev/null 2>&1 && ok "report finalises (PDF + signature + hash)" || bad "finalise"
B=$(ls "$GDIR/$GA/reports"/*.pdf 2>/dev/null | head -1)
[[ -s $B && -s $B.sig && -s $B.sha256 ]] && ok "PDF, detached signature and SHA-256 are produced" || bad "signed artifacts present"
secbox gap verify "$B" >/dev/null 2>&1 && ok "a genuine signed report verifies" || bad "verify genuine"
cp "$B" /tmp/ge_t.pdf; cp "$B.sig" /tmp/ge_t.pdf.sig; printf 'X' | dd of=/tmp/ge_t.pdf bs=1 seek=400 count=1 conv=notrunc 2>/dev/null
secbox gap verify /tmp/ge_t.pdf >/dev/null 2>&1 && bad "editing one byte breaks verification" "altered file still verified" || ok "editing one byte breaks verification"
rm -f /tmp/ge_t.pdf /tmp/ge_t.pdf.sig
[[ $(stat -c '%a' "$B") == 444 ]] && ok "a finalised report is read-only" || bad "finalised report read-only"
# traceability: every applicable question appears in the appendix (complete trace)
exp=$(secbox-e8 bank | awk -F'|' '$1=="business"' | wc -l)
got=$(secbox gap report $GA 2>/dev/null | grep -c 'Maturity Level One<blockquote>\|supporting practice toward')
[[ $got -ge $exp ]] && ok "traceability appendix covers every question ($got >= $exp)" || bad "appendix complete" "got $got want >= $exp"
# official wording is quoted verbatim from the published model (capture first: grep -q + pipefail would SIGPIPE the producer)
rptq=$(secbox gap report $GA 2>/dev/null)
grep -q 'process, store or communicate their organisation' <<<"$rptq" && ok "appendix quotes the official ASD Maturity Level One wording" || bad "official wording quoted"
# a client-reported (unmarked) item is never shown as Verified
secbox gap report $GA 2>/dev/null | grep -oE '<td><span class="badge ev-[a-z]+">[^<]+' | grep -q 'ev-verified">Verified' && vr=1 || vr=0
[[ $vr == 0 ]] && ok "an unverified item never renders as Verified" || bad "client-reported never Verified"
# marking verified requires proof
secbox gap mark $GA business b_mfa_email verified >/dev/null 2>&1 && bad "Verified needs a note or attachment" "allowed without proof" || ok "Verified needs a note or attachment"

# client data stays on the gateway unless GAP_EMAIL is on: sending is refused while off
gape_was=$(. /etc/secbox/secbox.env; echo "${GAP_EMAIL:-off}")
secbox set GAP_EMAIL off >/dev/null 2>&1
secbox gap send $GA >/dev/null 2>&1 && bad "gap send refused while GAP_EMAIL is off" "sent with email disabled" || ok "gap send refused while GAP_EMAIL is off (data stays on the gateway)"
secbox set GAP_EMAIL "$gape_was" >/dev/null 2>&1
# the report-signing public key can be exported for recipients to verify
pk=$(secbox gap pubkey 2>/dev/null)
grep -q 'BEGIN PUBLIC KEY' <<<"$pk" && ok "gap pubkey exports the report-signing public key" || bad "gap pubkey exports the public key"
secbox gap pubkey 2>&1 >/dev/null | grep -qi 'fingerprint' && ok "gap pubkey prints the key fingerprint" || bad "gap pubkey prints the fingerprint"
# the signing-key fingerprint appears in the report
fpr=$(secbox gap pubkey 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | cut -c1-64)
rptf=$(secbox gap report $GA 2>/dev/null)
grep -q "$fpr" <<<"$rptf" && ok "report prints the signing-key fingerprint" || bad "report shows signing-key fingerprint"

# payment link: configurable, shown by 'gap pay', rejects a non-https value
payurl_was=$(. /etc/secbox/secbox.env; echo "${GAP_PAY_URL:-}")
secbox set GAP_PAY_URL 'https://buy.stripe.com/test_e2e_ABC123' >/dev/null 2>&1
secbox gap pay 2>/dev/null | grep -q 'https://buy.stripe.com/test_e2e_ABC123' && ok "gap pay shows the configured payment link" || bad "gap pay shows the link"
secbox set GAP_PAY_URL 'ftp://nope' >/dev/null 2>&1 && bad "GAP_PAY_URL rejects a non-https value" "accepted ftp://" || ok "GAP_PAY_URL rejects a non-https value"
secbox set GAP_PAY_URL "$payurl_was" >/dev/null 2>&1

# Stripe auto-create: poll is a safe no-op without a key; a malformed key is rejected (never hits Stripe during tests)
keybak=""; [[ -f /etc/secbox/stripe.key ]] && { keybak=$(mktemp); mv /etc/secbox/stripe.key "$keybak"; }
secbox gap poll --quiet >/dev/null 2>&1 && ok "gap poll is a safe no-op without a Stripe key" || bad "gap poll no-op without key"
printf 'definitely-not-a-key' | secbox gap stripe-key >/dev/null 2>&1 && bad "gap stripe-key rejects a malformed key" "accepted junk" || ok "gap stripe-key rejects a malformed key"
[[ ! -f /etc/secbox/stripe.key ]] && ok "a rejected key is not written to disk" || { bad "rejected key written"; rm -f /etc/secbox/stripe.key; }
[[ -n $keybak ]] && mv "$keybak" /etc/secbox/stripe.key

rm -f "$jar"
echo
if (( FAIL == 0 )); then echo "RESULT: $PASS passed, 0 failed"; else
  echo "RESULT: $PASS passed, $FAIL failed"; printf '   - %s\n' "${FAILED[@]}"; exit 1; fi
