#!/usr/bin/env bash
# =============================================================================
#  SecBox — hardened VPN security gateway for Vultr
#  Copyright (c) 2026 tj1510766-sketch. All rights reserved.
#  Source-available: you may install and run SecBox on your own servers and read
#  this source to audit it. You may NOT redistribute or modify it. See LICENSE:
#  https://github.com/tj1510766-sketch/security/blob/main/LICENSE
#  Target: fresh Vultr instance running Ubuntu 24.04 LTS (x64 or ARM)
#
#  USAGE (deploy Ubuntu 24.04 on Vultr with your SSH key selected, then):
#     scp secbox-install.sh root@SERVER_IP:
#     ssh root@SERVER_IP
#     bash secbox-install.sh
#
#  When it finishes, SSH in as the admin user and read ~/SECBOX-FIRST-LOGIN.txt
#  Install log: /var/log/secbox-install.log
# =============================================================================
set -euo pipefail

# ============================ SETTINGS — EDIT HERE ===========================
ADMIN_USER="${ADMIN_USER:-secadmin}"   # your login name on the server
SSH_PUBKEY="${SSH_PUBKEY:-}"           # paste "ssh-ed25519 AAAA..." OR leave empty to reuse
                                       # the SSH key you selected when deploying on Vultr
SSH_PORT="${SSH_PORT:-22}"             # admin SSH port
WG_PORT="${WG_PORT:-443}"              # VPN port (UDP). 443 blends in with web traffic and
                                       # gets through most hotel / school / work Wi-Fi
FIRST_DEVICES="${FIRST_DEVICES:-}"     # e.g. "phone laptop" to pre-create device profiles
NTFY_TOPIC="${NTFY_TOPIC:-}"           # phone alerts topic; empty = generate a secret one
NTFY_SERVER="${NTFY_SERVER:-https://ntfy.sh}"
CLIENT_ISOLATION="${CLIENT_ISOLATION:-yes}"   # yes = VPN devices can't reach each other
REBOOT_TIME="${REBOOT_TIME:-17:30}"    # auto-reboot after kernel patches (server time = UTC)
                                       # 17:30 UTC = 3:30 am Brisbane
SERVER_ENDPOINT="${SERVER_ENDPOINT:-}" # leave empty to auto-detect the public IP
PRIVACY_LEVEL="${PRIVACY_LEVEL:-auto}" # standard | strict | max | auto (strict on 2 GB+ RAM servers)
IPS_MODE="${IPS_MODE:-auto}"           # ips (block) | ids (alert) | off | auto (ips on 2 GB+ RAM)
UPLOAD_ALERT_MB="${UPLOAD_ALERT_MB:-500}"   # alert if a device uploads more than this per hour
AUTO_QUARANTINE="${AUTO_QUARANTINE:-no}"    # yes = cut a device off automatically on suspicious upload
DOH_BLOCK="${DOH_BLOCK:-yes}"          # stop apps bypassing SecBox with their own encrypted DNS
DNS_LOGGING="${DNS_LOGGING:-yes}"      # record which services each device contacts (for reports)
SAFESEARCH="${SAFESEARCH:-on}"         # force SafeSearch/Restricted Mode at the DNS (Google, Bing, YouTube, DuckDuckGo)
YOUTUBE_RESTRICT="${YOUTUBE_RESTRICT:-strict}"  # YouTube Restricted Mode level when SAFESEARCH is on (strict|moderate)
DATA_RETENTION_DAYS="${DATA_RETENTION_DAYS:-1}"  # days of per-device activity logs to keep, then auto-delete
UPLOAD_BASELINE_DAYS="${UPLOAD_BASELINE_DAYS:-14}"  # days of per-device byte totals (no destinations) kept for the upload-anomaly baseline
GAP_PORT="${GAP_PORT:-8695}"           # gap-assessment form port (VPN-only)
GAP_VALID_DAYS="${GAP_VALID_DAYS:-14}" # how long a client gap-assessment link works
GAP_RETENTION_DAYS="${GAP_RETENTION_DAYS:-90}"  # delete a client's answers this long after their report
GAP_EMAIL="${GAP_EMAIL:-off}"          # off = client gap-assessment data (drafts/reports) never leaves the gateway
GAP_VERIFY_URL="${GAP_VERIFY_URL:-}"   # where recipients can get your report-signing public key (shown in reports)
GAP_PAY_URL="${GAP_PAY_URL:-}"         # Stripe (or other) payment link you send clients before creating them
GAP_ASSESSOR_NAME="${GAP_ASSESSOR_NAME:-}"       # your name on the report
GAP_ASSESSOR_QUALS="${GAP_ASSESSOR_QUALS:-}"     # your qualifications on the report
GAP_ASSESSOR_BUSINESS="${GAP_ASSESSOR_BUSINESS:-}"  # your business name on the report
GAP_ASSESSOR_CONTACT="${GAP_ASSESSOR_CONTACT:-}"    # your contact details on the report
BLOCKLIST_EXTRA="${BLOCKLIST_EXTRA:-}" # extra blocklist URLs (space-separated)
MODULE_LOCK="${MODULE_LOCK:-auto}"     # yes = lock kernel module loading after boot (blocks rootkit modules)
SMTP_BLOCK="${SMTP_BLOCK:-auto}"       # yes = VPN devices cannot send mail directly on port 25 (anti-spam)
LOCK_CLOUD_USERS="${LOCK_CLOUD_USERS:-yes}"  # yes = disable unused default cloud logins (linuxuser/ubuntu)
# =============================================================================

SECBOX_VERSION="1.5.0"
WG_NET4_PREFIX="10.66.66"
WG_NET6_PREFIX="fd42:42:42::"
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1
APT_OPTS=(-y -q -o DPkg::Lock::Timeout=900 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)

exec > >(tee -a /var/log/secbox-install.log) 2>&1
step() { echo; echo "=================== [SecBox] $* ==================="; }
die()  { echo "SECBOX INSTALL FAILED: $*" >&2; exit 1; }
trap 'echo "SECBOX INSTALL FAILED at line $LINENO (see /var/log/secbox-install.log)" >&2' ERR

# ----------------------------------------------------------------------------- 0. preflight
step "Preflight checks"
[[ $EUID -eq 0 ]] || die "run as root"
. /etc/os-release
if [[ ${ID:-} != ubuntu || ${VERSION_ID:-} != 24.04 ]]; then
  echo "WARNING: built and tested for Ubuntu 24.04 LTS; detected ${PRETTY_NAME:-unknown}. Continuing."
fi
[[ $ADMIN_USER =~ ^[a-z][a-z0-9_-]{0,30}$ ]] || die "ADMIN_USER must be lowercase letters/numbers"
[[ $ADMIN_USER != root ]] || die "ADMIN_USER cannot be root"
[[ $SSH_PORT =~ ^[0-9]+$ && $SSH_PORT -ge 1 && $SSH_PORT -le 65535 ]] || die "bad SSH_PORT"
[[ $WG_PORT  =~ ^[0-9]+$ && $WG_PORT  -ge 1 && $WG_PORT  -le 65535 ]] || die "bad WG_PORT"

WAN_IF=$(ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[[ -n $WAN_IF ]] || die "could not detect the internet-facing network interface"
if [[ -z $SERVER_ENDPOINT ]]; then
  SERVER_ENDPOINT=$(ip -4 -o addr show dev "$WAN_IF" scope global | awk '{print $4}' | cut -d/ -f1 | head -1)
fi
[[ -n $SERVER_ENDPOINT ]] || die "could not detect the public IP; set SERVER_ENDPOINT"
echo "Interface: $WAN_IF   Public endpoint: $SERVER_ENDPOINT   VPN port: $WG_PORT/udp"

# Keep settings from a previous run (re-running is safe)
if [[ -f /etc/secbox/secbox.env ]]; then
  prev() { { grep -E "^$1=" /etc/secbox/secbox.env || true; } | tail -1 | cut -d= -f2- | tr -d '"'; }
  [[ -z $NTFY_TOPIC ]] && NTFY_TOPIC=$(prev NTFY_TOPIC)
  SSH_PUBLIC=$(prev SSH_PUBLIC)
  SSH_MFA=$(prev SSH_MFA)
  QUARANTINE=$(prev QUARANTINE)
  for k in PRIVACY_LEVEL IPS_MODE MODULE_LOCK SMTP_BLOCK; do
    [[ ${!k} == auto && -n $(prev "$k") ]] && printf -v "$k" '%s' "$(prev "$k")"
  done
fi
QUARANTINE="${QUARANTINE:-}"
[[ $MODULE_LOCK == auto ]] && MODULE_LOCK=yes
[[ $SMTP_BLOCK == auto ]] && SMTP_BLOCK=yes
MEM_MB=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
BIG=no; (( MEM_MB >= 1800 )) && BIG=yes
[[ $PRIVACY_LEVEL == auto ]] && { [[ $BIG == yes ]] && PRIVACY_LEVEL=strict || PRIVACY_LEVEL=standard; }
[[ $IPS_MODE == auto ]] && { [[ $BIG == yes ]] && IPS_MODE=ips || IPS_MODE=off; }
if [[ $BIG == no ]]; then
  echo "NOTE: this server has ${MEM_MB} MB RAM. Intrusion prevention and strict/max privacy need 2 GB+."
  echo "      Installing in light mode (upgrade the Vultr plan and re-run to enable everything)."
  [[ $PRIVACY_LEVEL != standard ]] && PRIVACY_LEVEL=standard
  IPS_MODE=off
fi
echo "Privacy level: $PRIVACY_LEVEL   Intrusion prevention: $IPS_MODE   RAM: ${MEM_MB} MB"
SSH_PUBLIC="${SSH_PUBLIC:-yes}"
SSH_MFA="${SSH_MFA:-no}"

# ----------------------------------------------------------------------------- 1. packages
step "Updating system and installing security packages"
apt-get "${APT_OPTS[@]}" update
apt-get "${APT_OPTS[@]}" full-upgrade
apt-get "${APT_OPTS[@]}" install --no-install-recommends \
  wireguard wireguard-tools qrencode nftables unbound dns-root-data bind9-dnsutils \
  fail2ban python3-systemd aide aide-common auditd apparmor apparmor-utils chrony \
  unattended-upgrades needrestart lynis curl ca-certificates gnupg openssl \
  libpam-tmpdir apt-show-versions whiptail jq conntrack debsums libpam-google-authenticator distro-info \
  ssh-audit python3-apt weasyprint python3-pil
if [[ $IPS_MODE != off ]]; then
  if apt-get "${APT_OPTS[@]}" install --no-install-recommends suricata; then
    command -v suricata-update >/dev/null || apt-get "${APT_OPTS[@]}" install --no-install-recommends suricata-update \
      || { echo "WARNING: suricata-update unavailable; intrusion prevention disabled"; IPS_MODE=off; }
  else
    echo "WARNING: Suricata could not be installed; intrusion prevention disabled"; IPS_MODE=off
  fi
fi

if command -v ufw >/dev/null; then
  ufw --force disable >/dev/null 2>&1 || true
  systemctl disable --now ufw >/dev/null 2>&1 || true
fi

# ----------------------------------------------------------------------------- 2. admin user
step "Creating admin user '$ADMIN_USER' (SSH key only)"
NEW_USER=no
if ! id "$ADMIN_USER" >/dev/null 2>&1; then
  adduser --disabled-password --gecos "" "$ADMIN_USER" >/dev/null
  NEW_USER=yes
fi
usermod -aG sudo "$ADMIN_USER"
install -d -m 700 -o "$ADMIN_USER" -g "$ADMIN_USER" "/home/$ADMIN_USER/.ssh"
AK="/home/$ADMIN_USER/.ssh/authorized_keys"
touch "$AK"
if [[ -n $SSH_PUBKEY ]]; then
  grep -qxF "$SSH_PUBKEY" "$AK" || echo "$SSH_PUBKEY" >>"$AK"
fi
if [[ -s /root/.ssh/authorized_keys ]]; then
  { grep -E '^(ssh-|ecdsa-|sk-)' /root/.ssh/authorized_keys || true; } | while read -r k; do
    grep -qxF "$k" "$AK" || echo "$k" >>"$AK"
  done
fi
chown "$ADMIN_USER:$ADMIN_USER" "$AK"; chmod 600 "$AK"
grep -qE '^(ssh-|ecdsa-|sk-)' "$AK" || die "no SSH public key found. Add an SSH key when deploying on Vultr, or set SSH_PUBKEY. (Stopping now so you are not locked out.)"

SUDO_PASS=""
# Ubuntu 25.10+ defaults to sudo-rs, which does not support "Defaults logfile" (used for the sudo audit log).
# Switch to classic sudo (sudo.ws) when available; undo with: update-alternatives --auto sudo
if sudo --version 2>/dev/null | head -1 | grep -q sudo-rs; then
  [[ -x /usr/bin/sudo.ws ]] || apt-get "${APT_OPTS[@]}" install --no-install-recommends sudo || true
  if [[ -x /usr/bin/sudo.ws ]]; then
    update-alternatives --set sudo /usr/bin/sudo.ws >/dev/null && echo "Switched sudo-rs -> classic sudo (needed for the sudo audit log)"
  else
    echo "WARNING: classic sudo unavailable; continuing with sudo-rs (no separate sudo log file)"
  fi
fi
if [[ $NEW_USER == yes ]]; then
  SUDO_PASS=$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | cut -c1-22)
  echo "$ADMIN_USER:$SUDO_PASS" | chpasswd
fi

cat >/etc/sudoers.d/90-secbox <<'EOF'
Defaults use_pty
Defaults logfile="/var/log/sudo.log"
Defaults timestamp_timeout=10
Defaults passwd_tries=3
EOF
chmod 440 /etc/sudoers.d/90-secbox
touch /var/log/sudo.log; chmod 600 /var/log/sudo.log
if ! visudo -cf /etc/sudoers.d/90-secbox >/dev/null 2>&1; then
  sed -i '/^Defaults logfile=/d' /etc/sudoers.d/90-secbox   # sudo-rs fallback
  visudo -cf /etc/sudoers.d/90-secbox >/dev/null || { rm -f /etc/sudoers.d/90-secbox; die "sudoers validation failed"; }
fi

# ----------------------------------------------------------------------------- 3. secbox CLI + config
step "Installing the secbox management tool"
install -d -m 700 /etc/secbox /etc/secbox/clients /var/lib/secbox /var/backups/secbox
cat >/usr/local/sbin/secbox <<'SECBOX_CLI_EOF'
#!/usr/bin/env bash
# =============================================================================
#  secbox — management tool for the SecBox hardened VPN security gateway
#  Installed to /usr/local/sbin/secbox by secbox-install.sh
#  Run "sudo secbox help" for commands.
# =============================================================================
set -euo pipefail
umask 077

# Paths (overridable only for testing)
ETC_DIR="${SECBOX_ETC:-/etc/secbox}"
ENV_FILE="$ETC_DIR/secbox.env"
CLIENT_DIR="$ETC_DIR/clients"
WG_DIR="${SECBOX_WG_DIR:-/etc/wireguard}"
WG_CONF="$WG_DIR/wg0.conf"
STATE_DIR="${SECBOX_STATE:-/var/lib/secbox}"
BACKUP_DIR="${SECBOX_BACKUPS:-/var/backups/secbox}"
NFT_CONF="${SECBOX_NFT_CONF:-/etc/nftables.conf}"
UNBOUND_BLOCKLIST="${SECBOX_UNBOUND_BLOCKLIST:-/etc/unbound/secbox-blocklist.conf}"
LOCK_FILE="${SECBOX_LOCK:-/run/secbox.lock}"
SELF="/usr/local/sbin/secbox"

CORE_SERVICES=(wg-quick@wg0 nftables unbound fail2ban auditd ssh chrony apparmor)

# ----------------------------------------------------------------------------- helpers
die()  { echo "secbox: error: $*" >&2; exit 1; }
info() { echo "==> $*"; }
warn() { echo "secbox: warning: $*" >&2; }

need_root() { [[ $EUID -eq 0 ]] || die "run as root:  sudo secbox $*"; }

load_env() {
  [[ -r $ENV_FILE ]] || die "config $ENV_FILE not found — is SecBox installed?"
  # shellcheck source=/dev/null
  source "$ENV_FILE"
  : "${WAN_IF:?}" "${SERVER_ENDPOINT:?}" "${WG_PORT:?}" "${SSH_PORT:?}"
  : "${WG_NET4_PREFIX:=10.66.66}" "${WG_NET6_PREFIX:=fd42:42:42::}"
  : "${SSH_PUBLIC:=yes}" "${CLIENT_ISOLATION:=yes}" "${NTFY_SERVER:=https://ntfy.sh}"
  : "${NTFY_TOPIC:=}" "${ADMIN_USER:=secadmin}" "${BLOCKLIST_URLS:=}"
  : "${PRIVACY_LEVEL:=standard}" "${BLOCKLIST_EXTRA:=}" "${IPS_MODE:=off}" "${DOH_BLOCK:=yes}"
  : "${SAFESEARCH:=on}" "${YOUTUBE_RESTRICT:=strict}"
  : "${UPLOAD_ALERT_MB:=500}" "${AUTO_QUARANTINE:=no}" "${DNS_LOGGING:=yes}" "${QUARANTINE:=}"
  : "${CT_LIMIT_PER_DEVICE:=4096}" "${MODULE_LOCK:=no}" "${SMTP_BLOCK:=yes}" "${SSH_MFA:=no}" "${REBOOT_TIME:=17:30}"
  : "${RESEND_TO:=}" "${RESEND_FROM:=onboarding@resend.dev}" "${RESEND_API:=https://api.resend.com/emails}"
  : "${DATA_RETENTION_DAYS:=1}" "${BACKUP_EMAIL:=yes}" "${UPLOAD_BASELINE_DAYS:=14}"
  : "${GAP_PORT:=8695}" "${GAP_VALID_DAYS:=14}" "${GAP_RETENTION_DAYS:=90}" "${GAP_EMAIL:=off}" "${GAP_VERIFY_URL:=}" "${GAP_PAY_URL:=}"
  : "${GAP_ASSESSOR_NAME:=}" "${GAP_ASSESSOR_QUALS:=}" "${GAP_ASSESSOR_BUSINESS:=}" "${GAP_ASSESSOR_CONTACT:=}"
  SERVICES=("${CORE_SERVICES[@]}")
  [[ $IPS_MODE != off ]] && SERVICES+=(secbox-ips)
  return 0
}

set_env() { # key value  (values are simple tokens only)
  local key=$1 val=$2
  [[ $val =~ ^[A-Za-z0-9._:/@+,-]*$ ]] || die "invalid value for $key"
  if grep -q "^${key}=" "$ENV_FILE"; then
    sed -i "s|^${key}=.*|${key}=\"${val}\"|" "$ENV_FILE"
  else
    echo "${key}=\"${val}\"" >>"$ENV_FILE"
  fi
}

with_lock() { exec 9>"$LOCK_FILE"; flock -w 30 9 || die "another secbox command is running"; }

# opts_only "<allowed options>" "$@": at most one option, and only an allowed one (catches typos
# such as --quite that would otherwise be silently ignored)
opts_only() {
  local allowed=$1; shift
  (( $# <= 1 )) || die "too many arguments (allowed: ${allowed:-none})"
  [[ $# -eq 0 || " $allowed " == *" $1 "* ]] || die "unknown option '$1' (allowed: ${allowed:-none})"
}
valid_name() {
  [[ ${1:-} =~ ^[A-Za-z0-9_-]{1,32}$ ]] || die "device name must be 1-32 chars: letters, numbers, - or _"
}

host() { hostname -s 2>/dev/null || echo secbox; }

# Push alert to phone via ntfy (and always to the system log)
notify() { # title priority tags message
  local title=$1 prio=$2 tags=$3 msg=$4
  logger -t secbox "ALERT[$prio] $title: $msg" 2>/dev/null || true
  [[ -n ${NTFY_TOPIC:-} ]] || return 0
  curl -fsS -m 10 --proto '=https' \
    -H "Title: $title" -H "Priority: $prio" -H "Tags: $tags" \
    --data-binary "$msg" "${NTFY_SERVER%/}/${NTFY_TOPIC}" >/dev/null 2>&1 \
    || logger -t secbox "ntfy delivery failed" 2>/dev/null || true
}

wg_reload() {
  if ip link show wg0 >/dev/null 2>&1; then
    wg syncconf wg0 <(wg-quick strip wg0)
  else
    systemctl restart wg-quick@wg0
  fi
}

peer_field() { # name field  -> value from wg0.conf peer block
  awk -v n="$1" -v f="$2" '
    $0 == "# BEGIN_PEER " n {inb=1; next}
    $0 == "# END_PEER " n   {inb=0}
    inb && $1 == f { sub(/^[^=]*=[ \t]*/, ""); print; exit }' "$WG_CONF"
}

next_free_octet() {
  local used o
  used=$(grep -hoE "^Address = ${WG_NET4_PREFIX//./\\.}\.[0-9]+" "$CLIENT_DIR"/*.conf 2>/dev/null \
         | awk -F. '{print $NF}' || true)
  for o in $(seq 2 239); do
    grep -qx "$o" <<<"$used" || { echo "$o"; return 0; }
  done
  die "no free VPN addresses left (238 devices max; .240-.254 reserved for gap assessments)"
}

human_age() { # seconds -> "5m ago"
  local s=$1
  if   (( s < 120 ));   then echo "${s}s ago"
  elif (( s < 7200 ));  then echo "$((s/60))m ago"
  elif (( s < 172800 ));then echo "$((s/3600))h ago"
  else echo "$((s/86400))d ago"; fi
}

# ----------------------------------------------------------------------------- devices
cmd_add() {
  need_root add; load_env
  local name=${1:-}; valid_name "$name"; shift || true
  local quiet=no; [[ ${1:-} == --quiet ]] && quiet=yes
  with_lock
  [[ -e $CLIENT_DIR/$name.conf ]] && die "device '$name' already exists (use: secbox show $name)"

  local oct priv pub psk server_pub
  oct=$(next_free_octet)
  priv=$(wg genkey); pub=$(wg pubkey <<<"$priv"); psk=$(wg genpsk)
  server_pub=$(<"$WG_DIR/server.pub")

  cat >>"$WG_CONF" <<EOF

# BEGIN_PEER $name
[Peer]
PublicKey = $pub
PresharedKey = $psk
AllowedIPs = ${WG_NET4_PREFIX}.${oct}/32, ${WG_NET6_PREFIX}${oct}/128
# END_PEER $name
EOF

  cat >"$CLIENT_DIR/$name.conf" <<EOF
# SecBox device profile: $name   (created $(date -u '+%F %T UTC'))
[Interface]
PrivateKey = $priv
Address = ${WG_NET4_PREFIX}.${oct}/32, ${WG_NET6_PREFIX}${oct}/128
DNS = ${WG_NET4_PREFIX}.1, ${WG_NET6_PREFIX}1

[Peer]
PublicKey = $server_pub
PresharedKey = $psk
Endpoint = ${SERVER_ENDPOINT}:${WG_PORT}
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
EOF
  chmod 600 "$CLIENT_DIR/$name.conf"
  wg_reload
  logger -t secbox "device added: $name (${WG_NET4_PREFIX}.${oct})" || true

  [[ $quiet == yes ]] && { echo "added $name"; return 0; }
  info "Device '$name' added  (VPN address ${WG_NET4_PREFIX}.${oct})"
  echo
  echo "PHONE / TABLET: open the WireGuard app -> + -> Scan from QR code:"
  qrencode -t ansiutf8 <"$CLIENT_DIR/$name.conf"
  echo
  echo "COMPUTER / ROUTER: run  sudo secbox show $name  and save the text as ${name}.conf,"
  echo "then in WireGuard choose 'Import tunnel(s) from file'."
  echo
  echo "After importing, you can delete the device key from this server:  sudo secbox forget-key $name"
}

cmd_show() {
  need_root show; load_env
  local name=${1:-}; valid_name "$name"
  [[ -f $CLIENT_DIR/$name.conf ]] || die "no device named '$name'"
  cat "$CLIENT_DIR/$name.conf"
}

cmd_qr() {
  need_root qr; load_env
  local name=${1:-}; valid_name "$name"
  [[ -f $CLIENT_DIR/$name.conf ]] || die "no device named '$name'"
  grep -q '^PrivateKey = <removed' "$CLIENT_DIR/$name.conf" && die "key for '$name' was removed from the server; remove and re-add the device"
  if [[ ${2:-} == --png ]]; then
    local out="/home/$ADMIN_USER/${name}-qr.png"
    qrencode -o "$out" -s 8 <"$CLIENT_DIR/$name.conf"
    chown "$ADMIN_USER:" "$out"; chmod 600 "$out"
    echo "saved $out  (download it, scan it, then delete it)"
  else
    qrencode -t ansiutf8 <"$CLIENT_DIR/$name.conf"
  fi
}

cmd_export() {
  need_root export; load_env
  local name=${1:-}; valid_name "$name"
  [[ -f $CLIENT_DIR/$name.conf ]] || die "no device named '$name'"
  local out="/home/$ADMIN_USER/${name}.conf"
  install -m 600 -o "$ADMIN_USER" -g "$ADMIN_USER" "$CLIENT_DIR/$name.conf" "$out"
  echo "copied to $out"
  echo "download from your computer with:  scp -P $SSH_PORT $ADMIN_USER@$SERVER_ENDPOINT:${name}.conf ."
  echo "then delete the copy on the server: rm ~/${name}.conf"
}

cmd_forget_key() {
  need_root forget-key; load_env
  local name=${1:-}; valid_name "$name"
  [[ -f $CLIENT_DIR/$name.conf ]] || die "no device named '$name'"
  with_lock
  sed -i 's|^PrivateKey = .*|PrivateKey = <removed — key exists only on the device>|' "$CLIENT_DIR/$name.conf"
  info "Private key for '$name' wiped from the server. The device keeps working."
}

cmd_remove() {
  need_root remove; load_env
  local name=${1:-}; valid_name "$name"
  with_lock
  grep -qx "# BEGIN_PEER $name" "$WG_CONF" || die "no device named '$name'"
  # Lift any quarantine first, so its address isn't left blocked for the next device
  # that gets it, and a later device with the same name doesn't start out quarantined.
  grep -qw "$name" <<<"${QUARANTINE//,/ }" && quarantine_set "$name" off
  sed -i "/^# BEGIN_PEER ${name}\$/,/^# END_PEER ${name}\$/d" "$WG_CONF"
  # tidy runs of blank lines
  cat -s "$WG_CONF" >"$WG_CONF.tmp" && cat "$WG_CONF.tmp" >"$WG_CONF" && rm -f "$WG_CONF.tmp"
  [[ -f $CLIENT_DIR/$name.conf ]] && shred -u "$CLIENT_DIR/$name.conf" 2>/dev/null || rm -f "$CLIENT_DIR/$name.conf"
  wg_reload
  forget_device "$name"
  logger -t secbox "device removed: $name" || true
  info "Device '$name' removed, its access revoked, and its stored activity deleted."
}

cmd_list() {
  need_root list; load_env
  local now hs f name pub addr ts seen rx tx
  now=$(date +%s)
  declare -A HS RX TX
  if ip link show wg0 >/dev/null 2>&1; then
    while read -r pub ts; do HS[$pub]=$ts; done < <(wg show wg0 latest-handshakes)
    while read -r pub rx tx; do RX[$pub]=$rx; TX[$pub]=$tx; done < <(wg show wg0 transfer)
  fi
  printf '%-20s %-16s %-14s %10s %10s\n' DEVICE "VPN IP" "LAST SEEN" "DOWN" "UP"
  shopt -s nullglob
  for f in "$CLIENT_DIR"/*.conf; do
    name=$(basename "$f" .conf)
    pub=$(peer_field "$name" PublicKey)
    addr=$(awk -F'[ =,/]+' '/^Address/{print $2; exit}' "$f")
    pub=${pub:-none}
    hs=${HS[$pub]:-0}
    if (( hs > 0 )); then seen=$(human_age $((now - hs))); else seen="never"; fi
    printf '%-20s %-16s %-14s %10s %10s\n' "$name" "$addr" "$seen" \
      "$(numfmt --to=iec "${TX[$pub]:-0}")" "$(numfmt --to=iec "${RX[$pub]:-0}")"
  done
}

# ----------------------------------------------------------------------------- firewall
dev_ip4() { awk -F'[ =,/]+' '/^Address/{print $2; exit}' "$CLIENT_DIR/$1.conf" 2>/dev/null; }
dev_ip6() { awk -F'[ =,/]+' '/^Address/{print $4; exit}' "$CLIENT_DIR/$1.conf" 2>/dev/null; }
vpn_side() { # src dest -> whichever address belongs to a VPN device
  if [[ $1 == "${WG_NET4_PREFIX}."* || $1 == "${WG_NET6_PREFIX}"* ]]; then echo "$1"; else echo "$2"; fi
}
ip_to_dev() { # VPN IP -> device name
  local f; for f in "$CLIENT_DIR"/*.conf; do
    [[ -e $f ]] || continue
    grep -qE "^Address = .*\b${1//./\\.}/" "$f" && { basename "$f" .conf; return 0; }
  done; echo "unknown($1)"
}

DOH4="1.1.1.1, 1.0.0.1, 1.1.1.2, 1.0.0.2, 1.1.1.3, 1.0.0.3, 8.8.8.8, 8.8.4.4, 9.9.9.9, 149.112.112.112, 9.9.9.10, 149.112.112.10, 9.9.9.11, 149.112.112.11, 208.67.222.222, 208.67.220.220, 208.67.222.123, 208.67.220.123, 94.140.14.14, 94.140.15.15, 94.140.14.140, 94.140.14.141, 76.76.2.0/24, 76.76.10.0/24, 45.90.28.0/24, 45.90.30.0/24, 185.228.168.9, 185.228.169.9, 185.228.168.168, 185.228.169.168, 194.242.2.2, 194.242.2.3, 194.242.2.4, 194.242.2.9, 86.54.11.1, 86.54.11.100"
DOH6="2606:4700:4700::1111, 2606:4700:4700::1001, 2606:4700:4700::1112, 2606:4700:4700::1002, 2606:4700:4700::1113, 2606:4700:4700::1003, 2001:4860:4860::8888, 2001:4860:4860::8844, 2620:fe::fe, 2620:fe::9, 2620:fe::10, 2620:fe::11, 2620:119:35::35, 2620:119:53::53, 2a10:50c0::ad1:ff, 2a10:50c0::ad2:ff, 2a07:a8c0::/32, 2a07:a8c1::/32, 2a0d:2a00:1::, 2a0d:2a00:2::, 2a07:e340::2, 2a07:e340::3, 2a07:e340::4"

# Encrypted-DNS providers by NAME. The fixed addresses above miss the ones browsers really
# use: Chrome/Firefox/Windows look up e.g. cloudflare-dns.com and connect to whatever it
# returns (104.16.248.249, not 1.1.1.1). So:
#  - DOH_ZONES are always refused by SecBox DNS, with every sub-domain. A browser that cannot
#    find its DoH server falls back to the system resolver, which is SecBox.
#  - DOH_IP_HOSTS have their current addresses looked up daily ('secbox doh-refresh') and
#    added to the firewall's doh4/doh6 sets. Only names that serve nothing but DNS belong
#    here — never a name on a shared CDN front end (e.g. dns.google.com), or blocking its
#    addresses would break ordinary websites.
# Add your own names (one per line) in /etc/secbox/doh-hosts.txt; never-block addresses in
# /etc/secbox/doh-ip-allow.txt.
DOH_ZONES="cloudflare-dns.com one.one.one.one dns.google dns.google.com
  dns.quad9.net dns9.quad9.net dns10.quad9.net dns11.quad9.net dns12.quad9.net
  doh.opendns.com dns.opendns.com doh.familyshield.opendns.com doh.sandbox.opendns.com dns.umbrella.com
  dns.adguard-dns.com family.adguard-dns.com unfiltered.adguard-dns.com
  dns.adguard.com dns-family.adguard.com dns-unfiltered.adguard.com
  dns.nextdns.io doh.cleanbrowsing.org dns.mullvad.net doh.mullvad.net
  dns.controld.com freedns.controld.com doh.dns.sb dns.alidns.com doh.pub dns.pub
  dns0.eu doh.libredns.gr dns.switch.ch dns.digitale-gesellschaft.ch doh.ffmuc.net
  doh.applied-privacy.net odvr.nic.cz dns.twnic.tw doh.360.cn doh.xfinity.com
  dns.avastdns.com"
DOH_IP_HOSTS="cloudflare-dns.com mozilla.cloudflare-dns.com chrome.cloudflare-dns.com
  security.cloudflare-dns.com family.cloudflare-dns.com one.one.one.one dns.google
  dns.quad9.net dns10.quad9.net dns11.quad9.net doh.opendns.com doh.familyshield.opendns.com
  dns.adguard-dns.com family.adguard-dns.com unfiltered.adguard-dns.com dns.nextdns.io
  doh.cleanbrowsing.org dns.mullvad.net base.dns.mullvad.net adblock.dns.mullvad.net all.dns.mullvad.net
  dns.controld.com freedns.controld.com doh.dns.sb dns.alidns.com doh.pub dns0.eu dns.avastdns.com"
# Ordinary websites on the big shared networks: an address these return is never blocked,
# even if a DoH name starts pointing at it.
DOH_SHARED_CHECK="www.cloudflare.com cloudflare.com www.google.com google.com www.gstatic.com"
DOH_MAX_ADDRS=8      # a DoH name with more addresses than this looks like a shared pool: skipped
DOH_DIR="$STATE_DIR/doh"
# Some providers (e.g. Avast "Real Site", dns.avastdns.com) publish no DNS record and build their
# addresses into the app, so address blocking can't keep up. The inline IPS also drops TLS/QUIC
# connections by server name (SNI), whatever address they go to.
IPS_DOH_RULES=/etc/suricata/secbox-doh.rules
IPS_DOH_SID=9200000
UNBOUND_DOH="${SECBOX_UNBOUND_DOH:-/etc/unbound/secbox-doh.conf}"
UNBOUND_SAFESEARCH="${SECBOX_UNBOUND_SAFESEARCH:-/etc/unbound/secbox-safesearch.conf}"

# Enforced SafeSearch: rewrite each search engine's hostname to its official SafeSearch endpoint
# with an unbound CNAME (unbound resolves the target itself, keeping IPv4 and IPv6 current — more
# reliable than a hosts file). Only the search hostnames are redirected, never a bare provider
# domain (so Gmail, Drive, etc. are untouched). Verified against each provider's own documentation.
SS_GOOGLE_TLDS="com com.au co.nz co.uk ie ca com.sg co.in de fr es it nl se no fi dk pl pt ch at be com.br com.mx co.za co.jp com.hk com.tw"
write_safesearch() { # -> 0 = applied/unchanged, 1 = rejected (kept previous)
  local tmp yt t h redir; tmp=$(mktemp)
  yt=restrict.youtube.com; [[ ${YOUTUBE_RESTRICT:-strict} == moderate ]] && yt=restrictmoderate.youtube.com
  {
    echo "# SecBox enforced SafeSearch — generated by 'secbox'; do not edit. (SAFESEARCH=${SAFESEARCH:-on})"
    echo "server:"
    if [[ ${SAFESEARCH:-on} == on ]]; then
      local redir=""
      # Google Search (www.google.<tld>), never the bare domain
      for t in $SS_GOOGLE_TLDS; do redir+=" www.google.$t"; done
      # Bing
      redir+=" www.bing.com edgeservices.bing.com"
      # DuckDuckGo (its search domain)
      redir+=" duckduckgo.com www.duckduckgo.com start.duckduckgo.com"
      for h in $redir; do
        printf '  local-zone: "%s." redirect\n' "$h"
        case $h in
          www.google.*)        printf '  local-data: "%s. CNAME forcesafesearch.google.com."\n' "$h" ;;
          *.bing.com)          printf '  local-data: "%s. CNAME strict.bing.com."\n' "$h" ;;
          *duckduckgo.com)     printf '  local-data: "%s. CNAME safe.duckduckgo.com."\n' "$h" ;;
        esac
      done
      # YouTube (search + app hosts), never youtube.com / youtu.be (breaks playback)
      for h in www.youtube.com m.youtube.com youtubei.googleapis.com youtube.googleapis.com www.youtube-nocookie.com; do
        printf '  local-zone: "%s." redirect\n' "$h"
        printf '  local-data: "%s. CNAME %s."\n' "$h" "$yt"
      done
    else
      echo "  # SafeSearch disabled (secbox set SAFESEARCH on)"
    fi
  } >"$tmp"
  if [[ -f $UNBOUND_SAFESEARCH ]] && cmp -s "$tmp" "$UNBOUND_SAFESEARCH"; then rm -f "$tmp"; return 0; fi
  local old=""; [[ -f $UNBOUND_SAFESEARCH ]] && { old=$(mktemp); cp -p "$UNBOUND_SAFESEARCH" "$old"; }
  install -m 644 "$tmp" "$UNBOUND_SAFESEARCH"; rm -f "$tmp"
  if ! unbound-checkconf >/dev/null 2>&1; then
    warn "SafeSearch config rejected by unbound-checkconf; restoring previous"
    if [[ -n $old ]]; then mv "$old" "$UNBOUND_SAFESEARCH"; else rm -f "$UNBOUND_SAFESEARCH"; fi
    return 1
  fi
  rm -f "$old"
  systemctl is-active --quiet unbound && systemctl restart unbound
  return 0
}

doh_extra_hosts() { [[ -s $ETC_DIR/doh-hosts.txt ]] || return 0
  sed 's/#.*//' "$ETC_DIR/doh-hosts.txt" | tr 'A-Z' 'a-z' | tr -d ' \t\r' | grep -E '^[a-z0-9-]+(\.[a-z0-9-]+)+$' || true; }
doh_zones()    { { printf '%s\n' $DOH_ZONES; doh_extra_hosts; } | sort -u; }
doh_ip_hosts() { { printf '%s\n' $DOH_IP_HOSTS; doh_extra_hosts; } | sort -u; }
# Addresses learned by doh-refresh, as an nft element list (", "-separated); empty if none.
doh_learned() { [[ -s $DOH_DIR/learned$1 ]] && paste -sd, "$DOH_DIR/learned$1" | sed 's/,/, /g' || true; }
doh_set_elems() { # 4|6 -> fixed + learned addresses
  local fixed; [[ $1 == 4 ]] && fixed=$DOH4 || fixed=$DOH6
  local l; l=$(doh_learned "$1"); echo "${fixed}${l:+, $l}"
}

# Ask Quad9 directly over DNS-over-TLS (SecBox's own resolver refuses these names on purpose).
# Prints the addresses; fails only if no server answered.
doh_lookup() { # name A|AAAA
  local s out re
  [[ $2 == A ]] && re='^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || re='^[0-9a-f]*:[0-9a-f:]+$'
  for s in 9.9.9.9 149.112.112.112; do
    out=$(dig +tls +time=4 +tries=1 @"$s" "$1" "$2" 2>/dev/null) || continue
    grep -qE 'status: (NOERROR|NXDOMAIN)' <<<"$out" || continue
    awk -v t="$2" '$4 == t {print tolower($5)}' <<<"$out" | grep -E "$re" || true
    return 0
  done
  return 1
}

write_doh_ips_rules() { # -> 0 = file changed, 1 = unchanged
  local tmp act="" i=0 z
  [[ ${DOH_BLOCK:-yes} == yes && ${IPS_MODE:-off} == ips ]] && act=drop
  [[ ${DOH_BLOCK:-yes} == yes && ${IPS_MODE:-off} == ids ]] && act=alert
  tmp=$(mktemp)
  { echo "# SecBox: encrypted-DNS provider names, matched on the TLS/QUIC server name."
    echo "# Generated by 'secbox doh-refresh' from the DoH name list; do not edit."
    if [[ -n $act ]]; then
      for z in $(doh_zones); do
        [[ $z =~ ^[a-z0-9.-]+$ ]] || continue
        i=$((i+1))
        printf '%s tls any any -> any any (msg:"SecBox DoH bypass: %s"; flow:to_server; tls.sni; dotprefix; content:".%s"; nocase; endswith; classtype:policy-violation; priority:3; sid:%d; rev:1;)\n' "$act" "$z" "$z" $((IPS_DOH_SID + i))
        printf '%s quic any any -> any any (msg:"SecBox DoH bypass (QUIC): %s"; quic.sni; dotprefix; content:".%s"; nocase; endswith; classtype:policy-violation; priority:3; sid:%d; rev:1;)\n' "$act" "$z" "$z" $((IPS_DOH_SID + 500 + i))
      done
    fi
  } >"$tmp"
  if [[ -f $IPS_DOH_RULES ]] && cmp -s "$tmp" "$IPS_DOH_RULES"; then rm -f "$tmp"; return 1; fi
  install -m 644 "$tmp" "$IPS_DOH_RULES"; rm -f "$tmp"; return 0
}
write_doh_zones() { # refuse every DoH provider name at DNS; restart unbound only if it changed
  local tmp; tmp=$(mktemp)
  { echo "# SecBox: encrypted-DNS (DoH/DoT) provider names, always refused so browsers and"
    echo "# apps fall back to SecBox DNS. Generated by 'secbox doh-refresh' — add names in"
    echo "# /etc/secbox/doh-hosts.txt, not here."
    echo "server:"
    doh_zones | awk '{printf "  local-zone: \"%s.\" always_nxdomain\n", $1}'
  } >"$tmp"
  if [[ -f $UNBOUND_DOH ]] && cmp -s "$tmp" "$UNBOUND_DOH"; then rm -f "$tmp"; return 0; fi
  local old=""; [[ -f $UNBOUND_DOH ]] && { old=$(mktemp); cp -p "$UNBOUND_DOH" "$old"; }
  install -m 644 "$tmp" "$UNBOUND_DOH"; rm -f "$tmp"
  if ! unbound-checkconf >/dev/null 2>&1; then
    warn "DoH name list rejected by unbound-checkconf; restoring previous"
    if [[ -n $old ]]; then mv "$old" "$UNBOUND_DOH"; else rm -f "$UNBOUND_DOH"; fi
    return 1
  fi
  rm -f "$old"
  systemctl is-active --quiet unbound && systemctl restart unbound
  return 0
}

# Cut connections devices already have open to blocked DoH addresses: the firewall accepts
# established connections before it checks the DoH sets, and a browser keeps one DoH
# connection open for hours.
doh_cut_open() {
  command -v conntrack >/dev/null || return 0
  local src dst
  conntrack -L -f ipv4 2>/dev/null | grep -oE "^.*src=${WG_NET4_PREFIX//./\\.}\.[0-9]+ dst=[0-9.]+" |
    grep -oE 'src=[0-9.]+ dst=[0-9.]+' | sort -u | while read -r src dst; do
      nft get element inet secbox doh4 "{ ${dst#dst=} }" >/dev/null 2>&1 &&
        conntrack -D -s "${src#src=}" -d "${dst#dst=}" >/dev/null 2>&1 || true
    done
  return 0
}

cmd_threatintel() {
  need_root threatintel; load_env; opts_only "" "$@"
  local age; age() { local f=$1; [[ -e $f ]] && echo "$(( ( $(date +%s) - $(stat -c %Y "$f") ) / 3600 ))h ago" || echo "never"; }
  echo "THREAT INTELLIGENCE  -  what SecBox learns from, and when it last updated"
  echo "(SecBox is not an AI; it continuously pulls curated, reputable feeds. Nothing from a feed is ever run as a command.)"
  echo
  if [[ $IPS_MODE != off ]]; then
    echo "Intrusion-prevention rules (Suricata):"
    echo "  $(grep -c '^alert\|^drop' /var/lib/suricata/rules/suricata.rules 2>/dev/null || echo 0) rules ($(grep -c '^drop' /var/lib/suricata/rules/suricata.rules 2>/dev/null || echo 0) set to BLOCK), updated $(age /var/lib/suricata/rules/suricata.rules)"
    suricata-update list-enabled-sources 2>/dev/null | grep -E '^[[:space:]]+-[[:space:]]' | sed 's/^ */    source: /'
  else
    echo "Intrusion-prevention rules: OFF (sudo secbox ips ips)"
  fi
  echo
  echo "DNS blocklist (malware / phishing / ads / trackers / telemetry):"
  echo "  $(cat "$STATE_DIR/blocklist-count" 2>/dev/null || echo '?') domains, level $PRIVACY_LEVEL, updated $(age "$UNBOUND_BLOCKLIST")"
  echo
  echo "Vulnerability data (this server):"
  echo "  Ubuntu CVE/USN + CISA Known-Exploited, updated $(age "$VULN_DIR/feeds/cve.oval.xml.bz2")"
  echo
  echo "Encrypted-DNS bypass addresses: $(cat "$DOH_DIR/learned4" "$DOH_DIR/learned6" 2>/dev/null | wc -l) learned, refreshed $(age "$DOH_DIR/last-refresh")"
  echo "OS security patches: automatic (apt), daily"
  echo
  echo "Schedule: rules + blocklist weekly, vulnerability + DoH + patches daily. You are alerted if any feed goes stale."
}

cmd_doh_refresh() {
  need_root doh-refresh; load_env
  [[ $# -eq 0 || ( $# -eq 1 && $1 == --quiet ) ]] || die "usage: secbox doh-refresh [--quiet]"
  local quiet=${1:-} h t f out shared ok n first=no
  install -d -m 700 "$DOH_DIR" "$DOH_DIR/hosts"
  [[ -f $DOH_DIR/learned4 ]] || first=yes
  write_doh_zones || true
  if [[ $IPS_MODE != off ]] && write_doh_ips_rules; then   # name list changed: reload IPS rules (no download)
    ips_rules_update --offline >/dev/null 2>&1 || warn "could not load the DoH server-name rules into the IPS"
  fi

  # addresses shared with ordinary websites (never block), plus the admin's exceptions
  shared=$(for h in $DOH_SHARED_CHECK; do doh_lookup "$h" A || true; doh_lookup "$h" AAAA || true; done
           if [[ -s $ETC_DIR/doh-ip-allow.txt ]]; then sed 's/#.*//; s/[[:space:]]//g; /^$/d' "$ETC_DIR/doh-ip-allow.txt"; fi)

  local hosts failed="" skipped=""; hosts=$(doh_ip_hosts)
  for h in $hosts; do
    out=""; ok=0
    for t in A AAAA; do
      f=$(doh_lookup "$h" "$t") && { ok=1; out+="$f"$'\n'; }
    done
    if (( ! ok )); then failed+="$h "; continue; fi     # keep its last known addresses
    out=$(sed '/^$/d' <<<"$out" | sort -u)
    n=$(grep -c . <<<"$out" || true)
    if (( n > DOH_MAX_ADDRS )); then skipped+="$h($n) "; out=""; fi
    [[ -n $shared && -n $out ]] && out=$(grep -vxFf <(printf '%s\n' "$shared") <<<"$out" || true)
    printf '%s\n' "$out" | sed '/^$/d' >"$DOH_DIR/hosts/$h"
  done
  # forget names no longer on the list
  for f in "$DOH_DIR"/hosts/*; do [[ -e $f ]] || continue; grep -qx "$(basename "$f")" <<<"$hosts" || rm -f "$f"; done

  local new4 new6 old4 old6 added removed
  new4=$(cat "$DOH_DIR"/hosts/* 2>/dev/null | grep -v : | sort -u || true)
  new6=$(cat "$DOH_DIR"/hosts/* 2>/dev/null | grep : | sort -u || true)
  old4=$(cat "$DOH_DIR/learned4" 2>/dev/null || true); old6=$(cat "$DOH_DIR/learned6" 2>/dev/null || true)
  added=$(comm -13 <(printf '%s\n' "$old4" "$old6" | sed '/^$/d' | sort) <(printf '%s\n' "$new4" "$new6" | sed '/^$/d' | sort) | paste -sd' ')
  removed=$(comm -23 <(printf '%s\n' "$old4" "$old6" | sed '/^$/d' | sort) <(printf '%s\n' "$new4" "$new6" | sed '/^$/d' | sort) | paste -sd' ')
  printf '%s\n' "$new4" | sed '/^$/d' >"$DOH_DIR/learned4"
  printf '%s\n' "$new6" | sed '/^$/d' >"$DOH_DIR/learned6"
  date -u '+%F %T UTC' >"$DOH_DIR/last-refresh"

  # apply to the live firewall without reloading it (the firewall seal covers rules, not sets)
  if [[ $DOH_BLOCK == yes ]] && nft list set inet secbox doh4 >/dev/null 2>&1; then
    local tx; tx=$(mktemp)
    { echo "flush set inet secbox doh4"; echo "add element inet secbox doh4 { $(doh_set_elems 4) }"
      echo "flush set inet secbox doh6"; echo "add element inet secbox doh6 { $(doh_set_elems 6) }"; } >"$tx"
    if ! nft -f "$tx" 2>/dev/null; then
      warn "could not update the DoH sets in place; rebuilding the firewall"; cmd_firewall --quiet
    fi
    rm -f "$tx"
    doh_cut_open
  fi

  local by_host; by_host=$(for f in "$DOH_DIR"/hosts/*; do [[ -s $f ]] && echo "  $(basename "$f"): $(paste -sd' ' "$f")"; done)
  logger -t secbox "doh-refresh: $(wc -l <"$DOH_DIR/learned4") v4 + $(wc -l <"$DOH_DIR/learned6") v6 learned; added: ${added:-none}; removed: ${removed:-none}; failed: ${failed:-none}; skipped: ${skipped:-none}" || true
  if [[ $first == no && -n "$added$removed" ]]; then
    notify "SecBox $(host): encrypted-DNS block list changed" low "shield" \
      "DoH provider addresses changed and are blocked/unblocked automatically.${added:+ Added: $added.}${removed:+ Removed: $removed.}"
  fi
  if [[ $quiet != --quiet ]]; then
    echo "$by_host"
    info "Encrypted-DNS block: $(wc -l <"$DOH_DIR/learned4") IPv4 + $(wc -l <"$DOH_DIR/learned6") IPv6 provider addresses learned (plus the fixed list); $(doh_zones | wc -l) provider names refused at DNS"
    [[ -n $added ]] && echo "  added:   $added"
    [[ -n $removed ]] && echo "  removed: $removed"
    [[ -n $failed ]] && echo "  lookup failed (kept last known): $failed"
    [[ -n $skipped ]] && echo "  skipped, too many addresses (shared pool?): $skipped"
  fi
  return 0
}

render_firewall() {
  local ssh_rules="" iso_rule="" q4="" q6="" d ip doh_rules="" ips_chain=""
  local GAP4 GAP6; GAP4=$(gap_set_elems 4 2>/dev/null); GAP6=$(gap_set_elems 6 2>/dev/null)
  for d in ${QUARANTINE//,/ }; do
    ip=$(dev_ip4 "$d"); [[ -n $ip ]] && q4+="${q4:+, }$ip"
    ip=$(dev_ip6 "$d"); [[ -n $ip ]] && q6+="${q6:+, }$ip"
  done
  if [[ $DOH_BLOCK == yes ]]; then
    doh_rules="
    # Block DNS-filter bypass via public resolvers: DoH/DoT/DoQ and plain DNS on alternate
    # ports (e.g. OpenDNS 5353, Quad9 9953) — devices may not talk to these addresses at all.
    # Attempts are logged (rate-limited) so the hourly monitor can name the device.
    iifname \"wg0\" ip daddr @doh4 limit rate 30/minute log prefix \"secbox-doh: \" level info
    iifname \"wg0\" ip daddr @doh4 counter drop
    iifname \"wg0\" ip6 daddr @doh6 limit rate 30/minute log prefix \"secbox-doh: \" level info
    iifname \"wg0\" ip6 daddr @doh6 counter drop"
  fi
  if [[ $IPS_MODE != off && ${1:-} != --no-ips ]]; then
    ips_chain="
  # Inline intrusion prevention: every packet to/from VPN devices is inspected by Suricata.
  # 'bypass' = fail-open: if the IPS is down, traffic keeps flowing (no outage).
  chain ips_inline {
    type filter hook forward priority 10; policy accept;
    iifname \"wg0\" queue flags bypass to 0
    oifname \"wg0\" queue flags bypass to 0
  }
"
  fi
  if [[ $SSH_PUBLIC == yes ]]; then
    ssh_rules="
    # SSH from the internet: rate-limited above, then allowed (fail2ban bans repeat offenders)
    iifname \"${WAN_IF}\" tcp dport ${SSH_PORT} accept"
  else
    ssh_rules="
    # SSH from the internet is CLOSED (VPN-only mode). Reopen: sudo secbox ssh-vpn-only off"
  fi
  local smtp_rule="    # outbound mail (SMTP 25) allowed for devices"
  [[ ${SMTP_BLOCK:-yes} == yes ]] && smtp_rule='    # No direct SMTP (port 25): an infected device cannot send spam from this server'"'"'s IP
    iifname "wg0" tcp dport 25 drop'
  if [[ $CLIENT_ISOLATION != yes ]]; then
    iso_rule="iifname \"wg0\" oifname \"wg0\" accept comment \"device-to-device allowed\""
  else
    iso_rule="# device isolation ON: VPN devices cannot reach each other"
  fi

  cat <<EOF
#!/usr/sbin/nft -f
# =====================================================================
#  SecBox firewall — generated by 'secbox firewall'. Do not edit by hand;
#  change /etc/secbox/secbox.env and re-run: sudo secbox firewall
#  Only the 'inet secbox' table is replaced, so fail2ban's table survives.
# =====================================================================
table inet secbox
delete table inet secbox

table inet secbox {
  set ssh_rate4 { type ipv4_addr; flags dynamic,timeout; timeout 1m; }
  set ssh_rate6 { type ipv6_addr; flags dynamic,timeout; timeout 1m; }
  set ct_dev4 { type ipv4_addr; size 65535; flags dynamic; }
  set ct_dev6 { type ipv6_addr; size 65535; flags dynamic; }

  set quarantine4 {
    type ipv4_addr;${q4:+
    elements = { $q4 \}}
  }
  set quarantine6 {
    type ipv6_addr;${q6:+
    elements = { $q6 \}}
  }
  set doh4 {
    type ipv4_addr; flags interval; auto-merge;
    elements = { $(doh_set_elems 4) }
  }
  set doh6 {
    type ipv6_addr; flags interval; auto-merge;
    elements = { $(doh_set_elems 6) }
  }

  set gap4 {
    type ipv4_addr;${GAP4:+
    elements = { $GAP4 \}}
  }
  set gap6 {
    type ipv6_addr;${GAP6:+
    elements = { $GAP6 \}}
  }

  set private4 {
    type ipv4_addr; flags interval;
    elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24,
                 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }
  }

  chain input {
    type filter hook input priority filter; policy drop;

    ct state invalid drop
    ct state established,related accept
    iif "lo" accept

    # Gap-assessment clients: may reach ONLY the assessment form on the gateway's VPN address.
    # No DNS, no SSH, no other service. Everything else from them is dropped here.
    iifname "wg0" ip saddr @gap4 ip daddr ${WG_NET4_PREFIX}.1 tcp dport ${GAP_PORT:-8695} accept
    iifname "wg0" ip6 saddr @gap6 ip6 daddr ${WG_NET6_PREFIX}1 tcp dport ${GAP_PORT:-8695} accept
    iifname "wg0" ip saddr @gap4 drop
    iifname "wg0" ip6 saddr @gap6 drop

    # essential ICMP only, ping rate-limited
    meta l4proto icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
    meta l4proto icmp icmp type echo-request limit rate 5/second accept
    meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
    meta l4proto ipv6-icmp icmpv6 type echo-request limit rate 5/second accept

    # DHCP / DHCPv6 replies from Vultr
    udp sport 67 udp dport 68 accept
    udp sport 547 udp dport 546 accept

    # The encrypted VPN tunnel — the only public service
    iifname "${WAN_IF}" udp dport ${WG_PORT} accept

    # Services for VPN devices only: filtered DNS + admin SSH
    iifname "wg0" meta l4proto { tcp, udp } th dport 53 accept
    # SSH: per-address rate limit for everyone - internet AND VPN devices (a compromised
    # device must not be able to flood or brute-force the admin port; VPN IPs skip fail2ban)
    meta nfproto ipv4 tcp dport ${SSH_PORT} ct state new add @ssh_rate4 { ip saddr limit rate over 6/minute burst 6 packets } drop
    meta nfproto ipv6 tcp dport ${SSH_PORT} ct state new add @ssh_rate6 { ip6 saddr limit rate over 6/minute burst 6 packets } drop
    iifname "wg0" tcp dport ${SSH_PORT} accept
${ssh_rules}

    limit rate 10/minute log prefix "secbox-drop-in: " level info
  }

  chain forward {
    type filter hook forward priority filter; policy drop;

    tcp flags syn tcp option maxseg size set rt mtu

    # Quarantined devices: all internet traffic cut, including existing connections
    iifname "wg0" ip saddr @quarantine4 drop
    iifname "wg0" ip6 saddr @quarantine6 drop
    oifname "wg0" ip daddr @quarantine4 drop
    oifname "wg0" ip6 daddr @quarantine6 drop

    ct state invalid drop
    ct state established,related accept

    # Gap-assessment clients are form-only: never routed to the internet or to other devices.
    iifname "wg0" ip saddr @gap4 drop
    iifname "wg0" ip6 saddr @gap6 drop
    oifname "wg0" ip daddr @gap4 drop
    oifname "wg0" ip6 daddr @gap6 drop

    # Force every device to use SecBox's filtered DNS (stops leaks and bypass)
    iifname "wg0" meta l4proto { tcp, udp } th dport { 53, 853 } drop
${doh_rules}

    ${iso_rule}

    # Devices may not reach private/cloud-internal networks (e.g. Vultr metadata)
    iifname "wg0" ip daddr @private4 drop
    iifname "wg0" ip6 daddr { fc00::/7, fe80::/10, ff00::/8 } drop

${smtp_rule}
    # Devices -> internet
    iifname "wg0" oifname "${WAN_IF}" accept

    limit rate 10/minute log prefix "secbox-drop-fwd: " level info
  }

  chain output {
    type filter hook output priority filter; policy accept;
  }

  # One device may hold at most ${CT_LIMIT_PER_DEVICE} open connections, so a hacked device cannot
  # fill the server's connection table and knock every other device offline. (Counted at
  # postrouting, i.e. after the inline IPS verdict: connections still waiting in the IPS
  # queue are not yet confirmed and would otherwise be missed by the counter.)
  chain ctlimit {
    type filter hook postrouting priority filter; policy accept;
    iifname "wg0" ct state new add @ct_dev4 { ip saddr ct count over ${CT_LIMIT_PER_DEVICE} } drop
    iifname "wg0" ct state new add @ct_dev6 { ip6 saddr ct count over ${CT_LIMIT_PER_DEVICE} } drop
  }
${ips_chain}
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "${WAN_IF}" ip saddr ${WG_NET4_PREFIX}.0/24 masquerade
    oifname "${WAN_IF}" ip6 saddr ${WG_NET6_PREFIX}/64 masquerade
  }
}
EOF
}

# ============================================================================= gap assessment
# Paid Essential Eight "gap assessment": a client scans a time-limited, network-isolated
# WireGuard profile, fills in the form on their phone (secbox-gapform), and the admin reviews,
# marks evidence levels, and issues a signed, versioned report. Reuses secbox-e8 per client
# (SECBOX_E8_DIR) for the question bank, scoring and the ML1 traceability map.
GAP_DIR="${SECBOX_GAP_DIR:-/var/lib/secbox-gap}"
GAP_ETC="$ETC_DIR/gap"
GAP_SIGN_KEY="$GAP_ETC/report-sign.key"
GAP_SIGN_PUB="$GAP_ETC/report-sign.pub"
GAP_SHARE="${SECBOX_GAP_SHARE:-/usr/local/share/secbox}"
E8BIN="${SECBOX_E8_BIN:-/usr/local/sbin/secbox-e8}"
GAP_USER="secbox-gap"
GAP_STRIPE_BIN="${SECBOX_GAP_STRIPE_BIN:-/usr/local/sbin/secbox-gap-stripe}"
GAP_STRIPE_KEY="$ETC_DIR/stripe.key"
GAP_STRIPE_DIR="$GAP_DIR/stripe"

gap_valid_name() { [[ ${1:-} =~ ^[A-Za-z0-9_-]{1,32}$ ]] || die "client name: 1-32 letters, numbers, - or _"; }
gap_cdir()  { echo "$GAP_DIR/$1"; }
gap_e8()    { local c=$1; shift; SECBOX_E8_DIR="$GAP_DIR/$c/e8" "$E8BIN" "$@"; }

gap_meta_get() { awk -F= -v k="$2" '$1==k{sub(/^[^=]*=/,"");v=$0} END{print v}' "$GAP_DIR/$1/meta" 2>/dev/null || true; }
gap_meta_set() { # client key value
  local d="$GAP_DIR/$1" tmp; tmp=$(mktemp)
  grep -v "^$2=" "$d/meta" >"$tmp" 2>/dev/null || true
  printf '%s=%s\n' "$2" "$3" >>"$tmp"; mv "$tmp" "$d/meta"; chmod 640 "$d/meta"; chown root:"$GAP_USER" "$d/meta" 2>/dev/null || true
}

gap_sign_setup() {   # dedicated report-signing key, separate from every other key, root-only
  install -d -m 700 "$GAP_ETC"
  if [[ ! -s $GAP_SIGN_KEY ]]; then
    openssl genpkey -algorithm ed25519 -out "$GAP_SIGN_KEY" >/dev/null 2>&1 || die "could not create signing key"
    chmod 600 "$GAP_SIGN_KEY"
    openssl pkey -in "$GAP_SIGN_KEY" -pubout -out "$GAP_SIGN_PUB" 2>/dev/null
    chmod 644 "$GAP_SIGN_PUB"
    logger -t secbox "gap: report-signing key created" || true
  fi
}
gap_key_fpr() { openssl pkey -in "$GAP_SIGN_PUB" -pubin -outform DER 2>/dev/null | sha256sum | cut -c1-64; }
gap_pubkey() {  # export the report-signing public key so recipients can verify reports; PEM on stdout, details on stderr
  gap_sign_setup
  [[ -s $GAP_SIGN_PUB ]] || die "no report-signing public key on this gateway"
  { echo "Report-signing public key (ed25519). Publish it where recipients can find it${GAP_VERIFY_URL:+, e.g. $GAP_VERIFY_URL}."
    echo "Fingerprint (SHA-256): $(gap_key_fpr)"
    echo "Save it as report-sign.pub, then verify a report with:"
    echo "  sha256sum -c <report>.pdf.sha256"
    echo "  openssl pkeyutl -verify -pubin -inkey report-sign.pub -rawin -in <report>.pdf -sigfile <report>.pdf.sig"
    echo "----- copy the key below into report-sign.pub -----"; } >&2
  cat "$GAP_SIGN_PUB"
}

gap_tokens_rebuild() {   # index: token_hash <TAB> client <TAB> expiry_epoch  (root-owned, group-readable)
  local tmp c; tmp=$(mktemp)
  for c in "$GAP_DIR"/*/; do
    [[ -f $c/meta ]] || continue
    c=$(basename "$c")
    local th exp st; th=$(gap_meta_get "$c" token_hash); exp=$(gap_meta_get "$c" expiry); st=$(gap_meta_get "$c" status)
    [[ -n $th && -n $exp && ( $st == issued || $st == active ) ]] && printf '%s\t%s\t%s\n' "$th" "$c" "$exp" >>"$tmp"
  done
  install -m 640 -o root -g "$GAP_USER" "$tmp" "$GAP_DIR/tokens.map" 2>/dev/null || install -m 640 "$tmp" "$GAP_DIR/tokens.map"
  rm -f "$tmp"
}

# gap WireGuard peers live in octets 240-254, kept OUT of CLIENT_DIR so the rest of SecBox
# (traffic, quarantine, reports) never treats a client being assessed as a managed device.
gap_free_octet() {
  local used o
  used=$(grep -oE '^# BEGIN_PEER gap-[^ ]+' "$WG_CONF" 2>/dev/null | sed 's/.*gap-//' | while read -r n; do
           peer_field "gap-$n" AllowedIPs | grep -oE "${WG_NET4_PREFIX//./\\.}\.[0-9]+" | awk -F. '{print $NF}'; done)
  for o in $(seq 240 254); do grep -qx "$o" <<<"$used" || { echo "$o"; return 0; }; done
  die "no free gap-assessment addresses (15 concurrent max; finalise or delete an old one)"
}
gap_peer_add() { # client -> adds wg peer gap-<client>, returns octet via stdout
  local c=$1 oct priv pub psk server_pub
  oct=$(gap_free_octet)
  priv=$(wg genkey); pub=$(wg pubkey <<<"$priv"); psk=$(wg genpsk); server_pub=$(<"$WG_DIR/server.pub")
  cat >>"$WG_CONF" <<EOF

# BEGIN_PEER gap-$c
[Peer]
PublicKey = $pub
PresharedKey = $psk
AllowedIPs = ${WG_NET4_PREFIX}.${oct}/32, ${WG_NET6_PREFIX}${oct}/128
# END_PEER gap-$c
EOF
  cat >"$GAP_DIR/$c/wg.conf" <<EOF
# SecBox gap-assessment profile for client '$c' (time-limited, form-only access)
[Interface]
PrivateKey = $priv
Address = ${WG_NET4_PREFIX}.${oct}/32, ${WG_NET6_PREFIX}${oct}/128

[Peer]
PublicKey = $server_pub
PresharedKey = $psk
Endpoint = ${SERVER_ENDPOINT}:${WG_PORT}
AllowedIPs = ${WG_NET4_PREFIX}.1/32, ${WG_NET6_PREFIX}1/128
PersistentKeepalive = 25
EOF
  chmod 600 "$GAP_DIR/$c/wg.conf"
  wg_reload
  echo "$oct"
}
gap_peer_remove() { # client
  local c=$1
  grep -qx "# BEGIN_PEER gap-$c" "$WG_CONF" 2>/dev/null || return 0
  sed -i "/^# BEGIN_PEER gap-${c}\$/,/^# END_PEER gap-${c}\$/d" "$WG_CONF"
  cat -s "$WG_CONF" >"$WG_CONF.tmp" && cat "$WG_CONF.tmp" >"$WG_CONF" && rm -f "$WG_CONF.tmp"
  wg_reload
}
gap_set_elems() { # 4|6 -> AllowedIPs of all live gap peers (for the nft isolation set)
  local v=$1 n out="" ip
  while read -r n; do
    [[ -n $n ]] || continue
    if [[ $v == 4 ]]; then ip=$(peer_field "gap-$n" AllowedIPs | grep -oE "${WG_NET4_PREFIX//./\\.}\.[0-9]+" | head -1)
    else ip=$(peer_field "gap-$n" AllowedIPs | grep -oE "${WG_NET6_PREFIX}[0-9a-f]+" | head -1); fi
    [[ -n $ip ]] && out+="${out:+, }$ip"
  done < <(grep -oE '^# BEGIN_PEER gap-[^ ]+' "$WG_CONF" 2>/dev/null | sed 's/.*gap-//')
  echo "$out"
}

gap_mark_paid() { # client source ref   (single chokepoint; a future Stripe reconciler calls this)
  gap_meta_set "$1" paid yes; gap_meta_set "$1" pay_source "$2"; gap_meta_set "$1" pay_ref "$3"
  gap_meta_set "$1" paid_at "$(date -u '+%F %T UTC')"
}

gap_link() { # client -> the form URL with its per-client token
  local c=$1 tok; tok=$(cat "$GAP_DIR/$c/.token" 2>/dev/null || true)
  [[ -n $tok ]] || return 1
  echo "http://${WG_NET4_PREFIX}.1:${GAP_PORT:-8695}/?t=${tok}"
}

cmd_gap() {
  need_root gap; load_env
  : "${GAP_PORT:=8695}" "${GAP_VALID_DAYS:=14}" "${GAP_RETENTION_DAYS:=90}"
  install -d -m 750 -o root -g "$GAP_USER" "$GAP_DIR" 2>/dev/null || install -d -m 750 "$GAP_DIR"
  local sub=${1:-list}; shift || true
  case $sub in
    add)        gap_add "$@" ;;
    mark-paid)  gap_cmd_markpaid "$@" ;;
    pay)        gap_pay ;;
    stripe-key) gap_stripe_key ;;
    poll)       gap_poll "${1:-}" ;;
    qr)         gap_qr "$@" ;;
    list)       gap_list ;;
    review)     gap_review "$@" ;;
    mark)       gap_mark "$@" ;;
    adjust)     gap_adjust "$@" ;;
    notes)      gap_notes "$@" ;;
    ingest)     gap_ingest "${1:-}" ;;
    reap)       gap_reap ;;
    report)     gap_report_cmd "$@" ;;
    finalise|finalize) gap_finalise "$@" ;;
    send)       gap_send "$@" ;;
    verify)     gap_verify "$@" ;;
    pubkey)     gap_pubkey ;;
    delete)     gap_delete "$@" ;;
    keep)       gap_valid_name "${1:-}"; [[ -d $GAP_DIR/${1:-} ]] || die "no client '${1:-}'"; gap_meta_set "$1" keep "${2:-yes}"; info "keep=${2:-yes} for '$1'" ;;
    help|"")    gap_help ;;
    *)          die "unknown: secbox gap $sub  (see: secbox gap help)" ;;
  esac
}

gap_add() {
  local client="" invoice="" email="" valid="${GAP_VALID_DAYS}" paysrc="manual" payref=""
  client=${1:-}; shift || true
  while (( $# )); do case $1 in
    --invoice) invoice=${2:-}; shift;;
    --email)   email=${2:-}; shift;;
    --valid-days) valid=${2:-}; shift;;
    --paid-source) paysrc=${2:-manual}; shift;;
    --paid-ref)    payref=${2:-}; shift;;
    *) die "usage: secbox gap add <client> --invoice <n> --email <addr> [--valid-days N]";;
  esac; shift; done
  gap_valid_name "$client"
  [[ -d $GAP_DIR/$client ]] && die "client '$client' already exists"
  [[ $invoice =~ ^[A-Za-z0-9/_-]{1,40}$ ]] || die "invoice: 1-40 letters, numbers, / _ -"
  [[ $email =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || die "a valid client email is required"
  [[ $valid =~ ^[0-9]{1,3}$ ]] && (( valid>=1 && valid<=90 )) || die "--valid-days must be 1-90"
  with_lock
  gap_sign_setup
  local d="$GAP_DIR/$client"
  install -d -m 700 "$d" "$d/e8" "$d/e8/devices" "$d/evidence" "$d/incoming" "$d/spool" "$d/reports"
  local tok th now exp
  tok=$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | cut -c1-40)
  th=$(printf '%s' "$tok" | sha256sum | cut -c1-64)
  now=$(date -u +%s); exp=$(( now + valid*86400 ))
  : >"$d/meta"
  gap_meta_set "$client" status issued
  gap_meta_set "$client" created "$(date -u '+%F %T UTC')"
  gap_meta_set "$client" invoice "$invoice"
  gap_meta_set "$client" email "$email"
  gap_meta_set "$client" valid_days "$valid"
  gap_meta_set "$client" expiry "$exp"
  gap_meta_set "$client" token_hash "$th"
  gap_mark_paid "$client" "$paysrc" "${payref:-invoice:$invoice}"
  printf '%s' "$tok" >"$d/.token"; chmod 600 "$d/.token"
  printf 'name=%s\ncontact=\n' "$client" >"$d/e8/profile"
  local oct; oct=$(gap_peer_add "$client")
  gap_meta_set "$client" vpn_ip "${WG_NET4_PREFIX}.${oct}"
  chown root:"$GAP_USER" "$d" 2>/dev/null || true; chmod 750 "$d"
  chown -R "$GAP_USER":"$GAP_USER" "$d/e8" "$d/evidence" "$d/incoming" "$d/spool" 2>/dev/null || true
  chown root:"$GAP_USER" "$d/meta" 2>/dev/null || true
  gap_tokens_rebuild
  cmd_firewall --quiet
  logger -t secbox "gap: client '$client' created (invoice $invoice, ${valid}d)" || true
  info "Gap-assessment client '$client' created (paid: invoice $invoice)."
  echo
  gap_qr "$client"
}

gap_cmd_markpaid() { # client --source X --ref Y   (manual reconciliation / future Stripe hook)
  local c=${1:-}; shift || true; local src="manual" ref=""
  while (( $# )); do case $1 in --source) src=${2:-}; shift;; --ref) ref=${2:-}; shift;; *) die "usage: gap mark-paid <client> [--source X] [--ref Y]";; esac; shift; done
  gap_valid_name "$c"; [[ -d $GAP_DIR/$c ]] || die "no client '$c'"
  [[ $src =~ ^[A-Za-z0-9_-]{1,20}$ ]] || die "bad --source"; [[ $ref =~ ^[A-Za-z0-9/_:-]{0,60}$ ]] || die "bad --ref"
  gap_mark_paid "$c" "$src" "$ref"; info "recorded payment for '$c' (source: $src)"
}

gap_qr() {
  local c=${1:-}; gap_valid_name "$c"; [[ -d $GAP_DIR/$c ]] || die "no client '$c'"
  local link admin out; link=$(gap_link "$c") || die "no token for '$c'"
  admin=$ADMIN_USER
  out="/home/$admin/gap-${c}-instructions.html"
  qrencode -o "/home/$admin/gap-${c}-qr.png" -s 8 "$link" 2>/dev/null && chown "$admin:$admin" "/home/$admin/gap-${c}-qr.png"
  gap_instructions "$c" "$link" >"$out"; chown "$admin:$admin" "$out"; chmod 600 "$out"
  echo "Client '$c' — valid until $(date -u -d "@$(gap_meta_get "$c" expiry)" '+%F' 2>/dev/null || true), VPN $(gap_meta_get "$c" vpn_ip)"
  echo
  echo "1) WIREGUARD PROFILE (scan in the WireGuard app):"
  qrencode -t ansiutf8 <"$GAP_DIR/$c/wg.conf"
  echo
  echo "2) FORM LINK (open in a browser once connected to the VPN):"
  echo "   $link"
  echo
  echo "Printable instruction sheet + QR PNG saved for the client:"
  echo "   $out"
  echo "   /home/$admin/gap-${c}-qr.png"
}

gap_instructions() { # client link -> printable sheet
  local c=$1 link=$2
  cat <<EOF
<!doctype html><html lang=en-AU><head><meta charset=utf-8><title>Your Essential Eight gap assessment</title>
<style>@page{size:A4;margin:18mm}body{font:11pt/1.5 system-ui,Arial,sans-serif;color:#1b2430;max-width:170mm;margin:0 auto}
h1{font-size:18pt}ol{padding-left:6mm}li{margin:0 0 3mm}.box{border:1px solid #ccc;border-radius:3mm;padding:4mm;margin:4mm 0}
code{background:#f3f5f7;padding:1mm 2mm;border-radius:2mm;word-break:break-all}</style></head><body>
<h1>Your Essential Eight gap assessment</h1>
<p>Thank you. This secure assessment runs on your assessor's own gateway — your answers are not sent to any third party.</p>
<ol>
<li>On your phone, install the free <b>WireGuard</b> app (App Store or Google Play).</li>
<li>Open WireGuard, tap <b>+ &rarr; Scan from QR code</b>, and scan the <b>profile QR code</b> your assessor gave you. Turn the tunnel <b>on</b>.</li>
<li>Open your phone's web browser and go to:<div class=box><code>$(printf '%s' "$link" | sed 's/&/\&amp;/g;s/</\&lt;/g')</code></div></li>
<li>Answer the questions honestly. You can stop and reopen the same link any time; your progress is saved.</li>
<li>Add each computer or phone used for work and answer its questions. You may attach a screenshot as proof for any item.</li>
<li>When finished, press <b>Submit</b>. Your assessor is notified and prepares your report.</li>
</ol>
<div class=box><b>Privacy.</b> This link works only over the assessor's VPN and only reaches the assessment form — nothing else.
It stops working as soon as you submit, or when it expires. Your answers stay on the assessor's gateway.</div>
</body></html>
EOF
}

gap_list() {
  printf '%-16s %-10s %-10s %-12s %s\n' CLIENT STATUS INVOICE EXPIRES ANSWERED
  local c st inv exp n
  for c in "$GAP_DIR"/*/; do
    [[ -f $c/meta ]] || continue; c=$(basename "$c")
    st=$(gap_meta_get "$c" status); inv=$(gap_meta_get "$c" invoice); exp=$(gap_meta_get "$c" expiry)
    n=$(cat "$GAP_DIR/$c/e8/business.ans" "$GAP_DIR/$c"/e8/devices/*.ans 2>/dev/null | grep -c '=' || true)
    printf '%-16s %-10s %-10s %-12s %s\n' "$c" "${st:-?}" "${inv:-–}" \
      "$(date -u -d "@${exp:-0}" '+%F' 2>/dev/null || echo '–')" "${n} answers"
  done
  [[ -n ${GAP_PAY_URL:-} ]] && { echo; echo "Payment link (send to a client, then 'gap add' once paid): $GAP_PAY_URL"; }
}

gap_pay() {  # show the Stripe payment link to send a prospective client before creating them
  [[ -n ${GAP_PAY_URL:-} ]] || die "no payment link set. Add it with: sudo secbox set GAP_PAY_URL <https://buy.stripe.com/...>"
  echo "Payment link for a gap assessment:"
  echo "  $GAP_PAY_URL"
  echo
  echo "Send it to the client. Once Stripe shows the payment, create them with:"
  echo "  sudo secbox gap add <client> --invoice <Stripe payment/invoice ref> --email <client email>"
  echo
  echo "(The gateway exposes no public endpoint: payment is confirmed by you in Stripe, then recorded here.)"
}

gap_slug_from() { # name email -> a unique, valid gap client slug on stdout
  local base
  base=$(tr 'A-Z' 'a-z' <<<"${1:-}" | tr -c 'a-z0-9' '-' | sed 's/-\{2,\}/-/g; s/^-//; s/-$//')
  [[ -z $base ]] && base=$(sed 's/@.*//' <<<"${2:-}" | tr 'A-Z' 'a-z' | tr -c 'a-z0-9' '-' | sed 's/-\{2,\}/-/g; s/^-//; s/-$//')
  [[ -z $base ]] && base=client
  base=${base:0:24}
  local s=$base i=2
  while [[ -d $GAP_DIR/$s ]]; do s="${base}-$i"; i=$((i+1)); done
  echo "$s"
}

gap_email_client() { # client -> email the client their onboarding/progress (payment received, how to start)
  [[ ${GAP_EMAIL:-off} == on ]] || return 0
  email_ready || return 0
  local c=$1 to link tmp wgqr sheet conf exp
  to=$(gap_meta_get "$c" email); [[ -n $to ]] || return 0
  link=$(gap_link "$c" 2>/dev/null) || return 0
  exp=$(date -u -d "@$(gap_meta_get "$c" expiry)" '+%F' 2>/dev/null || echo "its expiry")
  tmp=$(mktemp -d); wgqr="$tmp/wireguard-qr.png"; sheet="$tmp/how-to-start.html"; conf="$tmp/secbox-gap-$c.conf"
  cp "$GAP_DIR/$c/wg.conf" "$conf" 2>/dev/null || : >"$conf"
  qrencode -o "$wgqr" -s 8 <"$GAP_DIR/$c/wg.conf" 2>/dev/null || : >"$wgqr"
  gap_instructions "$c" "$link" >"$sheet" 2>/dev/null || : >"$sheet"
  local save_to=$RESEND_TO; RESEND_TO=$to
  email_report "Payment received — your Essential Eight gap assessment is ready" \
"Thank you — your payment has been received and your Essential Eight gap assessment is set up.

Where things stand:
  [x] 1. Payment received
  [ ] 2. Complete the assessment   <-- you are here
  [ ] 3. Assessor review
  [ ] 4. Signed report issued to you

To start (about 15 minutes, on your phone):
  1. Install the free WireGuard app (from the App Store or Google Play).
  2. Open the attached profile ($(basename "$conf")) in WireGuard, or scan the attached QR (wireguard-qr.png), and switch the tunnel on.
  3. While connected, open this link in your phone browser:
       $link
  4. Answer the questions (Yes / No / Not sure / N/A). You can save and come back; then Submit.

Your answers stay on your assessor's own gateway. The link works until $exp and stops working once you submit.
The one-page instructions are attached. Reply to this email if you need a hand." \
    "" "$conf" "$wgqr" "$sheet" \
    && { RESEND_TO=$save_to; logger -t secbox "gap: onboarding email sent to client '$c'" || true; rm -rf "$tmp"; return 0; } \
    || { RESEND_TO=$save_to; rm -rf "$tmp"; return 1; }
}

gap_stripe_key() {  # store the Stripe secret key (read from stdin so it never lands in argv/history)
  need_root "gap stripe-key"; load_env
  printf 'Paste your Stripe RESTRICTED (read-only) secret key, then press Enter and Ctrl-D:\n' >&2
  local k; k=$(cat); k=$(tr -cd 'A-Za-z0-9_' <<<"$k")
  [[ $k =~ ^(r|s)k_(live|test)_[A-Za-z0-9]+$ ]] || die "that does not look like a Stripe secret key (expected rk_live_… / sk_live_… or a _test_ key)"
  install -d -m 700 "$ETC_DIR"; ( umask 077; printf '%s' "$k" >"$GAP_STRIPE_KEY" ); chmod 600 "$GAP_STRIPE_KEY"
  logger -t secbox "gap: Stripe API key stored" || true
  echo "Stored (root-only). The gateway polls Stripe every minute; new payments create the client automatically."
  echo "Test now: sudo secbox gap poll"
}

gap_poll() {  # poll Stripe for new paid gap-assessment payments and create each client (runs every minute via timer)
  need_root "gap poll"; load_env
  local quiet=${1:-}
  [[ -s $GAP_STRIPE_KEY ]] || { [[ $quiet == --quiet ]] || echo "Stripe polling is off (no key). Add one: sudo secbox gap stripe-key"; return 0; }
  [[ -n ${GAP_PAY_URL:-} ]] || { [[ $quiet == --quiet ]] || warn "GAP_PAY_URL is not set; set it to your payment link so payments can be matched"; return 0; }
  [[ -x $GAP_STRIPE_BIN ]] || { warn "secbox-gap-stripe is not installed"; return 0; }
  install -d -m 700 "$GAP_STRIPE_DIR"; local seen="$GAP_STRIPE_DIR/processed"; touch "$seen"
  local out
  out=$(STRIPE_KEY="$(tr -d '\r\n' <"$GAP_STRIPE_KEY")" GAP_PAY_URL="$GAP_PAY_URL" "$GAP_STRIPE_BIN" 2>"$GAP_STRIPE_DIR/err") \
    || { warn "Stripe poll failed: $(tr -d '\n' <"$GAP_STRIPE_DIR/err" | head -c 200)"; return 1; }
  local sid pi email name amount cur created n=0 slug ref
  while IFS=$'\t' read -r sid pi email name amount cur created; do
    [[ -n $sid ]] || continue
    grep -qxF "$sid" "$seen" && continue
    if [[ -z $email ]]; then
      echo "$sid" >>"$seen"
      notify "SecBox $(host): gap payment with no email" high "warning" \
        "A paid gap assessment ($sid) had no customer email, so no client was created. Create it by hand: sudo secbox gap add <name> --invoice $sid --email <addr>"
      continue
    fi
    slug=$(gap_slug_from "$name" "$email")
    ref=$(sed 's#[^A-Za-z0-9/_-]#_#g' <<<"${pi:-$sid}"); ref=${ref:0:40}
    if ( gap_add "$slug" --invoice "$ref" --email "$email" --paid-source stripe --paid-ref "$sid" >/dev/null 2>&1 ); then
      echo "$sid" >>"$seen"; n=$((n+1))
      gap_email_client "$slug" || warn "client '$slug' created but the onboarding email failed (check: secbox email status)"
      local told; [[ ${GAP_EMAIL:-off} == on ]] && told="emailed their start link" || told="send them the QR: sudo secbox gap qr $slug"
      notify "SecBox $(host): gap assessment PAID — $slug" high "moneybag,memo" \
        "$email paid${amount:+ ($amount $cur)} via Stripe ($sid). Client '$slug' created and $told."
      logger -t secbox "gap: stripe payment $sid -> client '$slug'" || true
    else
      warn "could not create a client for Stripe payment $sid (tried slug '$slug')"
    fi
  done <<<"$out"
  [[ $quiet == --quiet ]] || echo "Stripe poll complete: $n new client(s)."
}

gap_review() {
  local c=${1:-}; gap_valid_name "$c"; [[ -d $GAP_DIR/$c ]] || die "no client '$c'"
  echo "=== Gap assessment review: $c ==="
  echo "Status: $(gap_meta_get "$c" status)   Submitted: $(gap_meta_get "$c" submitted_at || echo '-')"
  echo "Business: $(gap_e8 "$c" profile | sed -n 's/^name=//p')   Contact: $(gap_e8 "$c" profile | sed -n 's/^contact=//p')"
  echo
  echo "--- Business answers ---"; gap_show_target "$c" business
  local d; for d in $(gap_e8 "$c" device list 2>/dev/null | awk '{print $1}'); do
    echo "--- Device: $d ---"; gap_show_target "$c" "device:$d"
  done
  echo
  echo "Assessor note: $(gap_meta_get "$c" assessor_note || echo '-')"
  echo
  echo "Mark evidence:   secbox gap mark $c <business|device:NAME> <qid> <verified|client-reported|not-assessed> [\"note\"]"
  echo "Adjust an answer: secbox gap adjust $c <business|device:NAME> <qid> <yes|no|unsure|na>"
}
gap_show_target() { # client target
  local c=$1 t=$2 ans id val lvl note att
  while IFS='|' read -r scope strat w os id ftitle q fix; do
    [[ -n $id ]] || continue
    val=$(gap_e8 "$c" answers "$t" 2>/dev/null | awk -F= -v k="$id" '$1==k{print $2}')
    [[ -n $val ]] || val="(unanswered)"
    { read -r lvl note < <(gap_evidence_get "$c" "$t" "$id") || true; }
    att=""; [[ -f $GAP_DIR/$c/evidence/${t/:/_}__${id}.png ]] && att=" [screenshot]"
    printf '  %-14s %-11s %-14s %s%s\n' "$id" "$val" "${lvl:-client-reported}" "$q" "$att"
    [[ -n $note ]] && printf '  %-14s   note: %s\n' "" "$note"
  done < <(gap_questions_for "$c" "$t")
}
gap_questions_for() { # client target -> bank rows applicable
  local c=$1 t=$2
  if [[ $t == business ]]; then "$E8BIN" bank | awk -F'|' '$1=="business"'
  else local dn=${t#device:} os; os=$(cat "$GAP_DIR/$c/e8/devices/$dn.os" 2>/dev/null)
       "$E8BIN" bank | awk -F'|' -v os="$os" '$1=="device" && ("," $4 ",") ~ ("," os ",")'; fi
}

gap_evidence_get() { # client target qid -> "level<TAB>note"
  awk -F'\t' -v t="$2" -v q="$3" '$1==t && $2==q {print $3"\t"$4; f=1} END{if(!f) print "\t"}' \
    "$GAP_DIR/$1/evidence.tsv" 2>/dev/null || printf '\t\n'
}
gap_mark() {
  local c=${1:-} t=${2:-} q=${3:-} lvl=${4:-} note=${5:-}
  gap_valid_name "$c"; [[ -d $GAP_DIR/$c ]] || die "no client '$c'"
  [[ $t == business || $t =~ ^device:[A-Za-z0-9_-]{1,32}$ ]] || die "target: business | device:NAME"
  [[ $q =~ ^[a-z0-9_]{1,40}$ ]] || die "bad question id"
  case $lvl in verified|client-reported|not-assessed) ;; *) die "level: verified | client-reported | not-assessed";; esac
  note=$(printf '%s' "$note" | tr -d '\000-\010\013-\037\177\t' | cut -c1-300)
  if [[ $lvl == verified ]]; then
    local att="$GAP_DIR/$c/evidence/${t/:/_}__${q}.png"
    [[ -n $note || -f $att ]] || die "cannot mark 'verified' without a note describing what you checked, or an attached screenshot"
  fi
  local tmp; tmp=$(mktemp)
  awk -F'\t' -v t="$t" -v q="$q" '!($1==t && $2==q)' "$GAP_DIR/$c/evidence.tsv" 2>/dev/null >"$tmp" || true
  printf '%s\t%s\t%s\t%s\n' "$t" "$q" "$lvl" "$note" >>"$tmp"
  mv "$tmp" "$GAP_DIR/$c/evidence.tsv"; chmod 600 "$GAP_DIR/$c/evidence.tsv"
  info "marked $t/$q as $lvl"
}
gap_adjust() {
  local c=${1:-} t=${2:-} q=${3:-} v=${4:-}
  gap_valid_name "$c"; [[ -d $GAP_DIR/$c ]] || die "no client '$c'"
  [[ $v =~ ^(yes|no|unsure|na|clear)$ ]] || die "value: yes|no|unsure|na|clear"
  local orig; orig=$(gap_e8 "$c" answers "$t" 2>/dev/null | awk -F= -v k="$q" '$1==k{print $2}')
  gap_e8 "$c" answer "$t" "$q" "$v" || die "could not set answer (is the device added?)"
  printf '%s\t%s\t%s\t%s\t%s\n' "$(date -u '+%F %T')" "$t" "$q" "${orig:-none}" "$v" >>"$GAP_DIR/$c/adjust.tsv"
  chmod 600 "$GAP_DIR/$c/adjust.tsv"
  info "adjusted $t/$q: ${orig:-none} -> $v (recorded)"
}
gap_notes() {
  local c=${1:-}; gap_valid_name "$c"; [[ -d $GAP_DIR/$c ]] || die "no client '$c'"
  shift || true
  [[ $# -gt 0 ]] || { echo "$(gap_meta_get "$c" assessor_note)"; return 0; }
  gap_meta_set "$c" assessor_note "$(printf '%s' "$*" | tr -d '\000-\010\013-\037\177' | cut -c1-600)"
  info "note saved for '$c'"
}

gap_ingest() { # [client] -> re-encode queued screenshots (strip metadata/hidden content), root-side
  local clients=() c
  if [[ -n ${1:-} ]]; then gap_valid_name "$1"; clients=("$1"); else
    for c in "$GAP_DIR"/*/; do [[ -d $c/incoming ]] && clients+=("$(basename "$c")"); done; fi
  for c in "${clients[@]}"; do
    local inc="$GAP_DIR/$c/incoming" ev="$GAP_DIR/$c/evidence" raw out base
    [[ -d $inc ]] || continue
    install -d -m 700 "$ev"
    for raw in "$inc"/*; do
      [[ -f $raw ]] || continue
      base=$(basename "$raw"); base=${base%.*}
      [[ $base =~ ^device_[A-Za-z0-9_-]{1,32}__[a-z0-9_]{1,40}$ ]] || { shred -u "$raw" 2>/dev/null || rm -f "$raw"; continue; }
      out="$ev/$base.png"
      if gap_reencode_image "$raw" "$out"; then
        logger -t secbox "gap: screenshot ingested for $c ($base)" || true
      else
        logger -t secbox "gap: rejected bad screenshot for $c ($base)" || true; rm -f "$out"
      fi
      shred -u "$raw" 2>/dev/null || rm -f "$raw"
    done
  done
}
gap_reencode_image() { # raw out  -> clean PNG with pixels only (no metadata/exif/trailing payload)
  python3 -I - "$1" "$2" <<'PY' 2>/dev/null
import sys
from PIL import Image
Image.MAX_IMAGE_PIXELS = 40_000_000     # decompression-bomb guard
raw, out = sys.argv[1], sys.argv[2]
try:
    im = Image.open(raw); im.load()
except Exception:
    sys.exit(1)
if im.width * im.height > 40_000_000:
    sys.exit(1)
im = im.convert("RGB")
m = max(im.size)
if m > 2000:
    r = 2000 / m
    im = im.resize((max(1, int(im.width*r)), max(1, int(im.height*r))))
clean = Image.new("RGB", im.size)       # new surface: copies pixels only, drops all metadata
clean.putdata(list(im.getdata()))
clean.save(out, "PNG", optimize=True)
PY
}

gap_reap() {  # process spool markers for every client: first-use alert, submit, expiry; ingest images
  local c now; now=$(date -u +%s)
  for c in "$GAP_DIR"/*/; do
    [[ -f $c/meta ]] || continue; c=$(basename "$c")
    local sp="$GAP_DIR/$c/spool" st exp; st=$(gap_meta_get "$c" status); exp=$(gap_meta_get "$c" expiry)
    [[ -d $sp ]] || continue
    # screenshots waiting
    ls "$sp"/upload-* >/dev/null 2>&1 && { gap_ingest "$c"; rm -f "$sp"/upload-*; }
    # first contact
    if [[ -f $sp/first-seen && -z $(gap_meta_get "$c" first_seen) ]]; then
      gap_meta_set "$c" first_seen "$(date -u '+%F %T UTC')"
      [[ $st == issued ]] && gap_meta_set "$c" status active
      notify "SecBox $(host): gap client '$c' opened the assessment" default "memo" \
        "Client '$c' (invoice $(gap_meta_get "$c" invoice)) just opened their assessment form."
    fi
    rm -f "$sp/first-seen"
    # submission
    if [[ -f $sp/submitted && $st != submitted && $st != finalised ]]; then
      gap_meta_set "$c" status submitted; gap_meta_set "$c" submitted_at "$(date -u '+%F %T UTC')"
      gap_ingest "$c"; gap_peer_remove "$c"; gap_tokens_rebuild; cmd_firewall --quiet
      gap_email_draft "$c"
      notify "SecBox $(host): gap assessment submitted by '$c'" high "inbox,satellite" \
        "Client '$c' submitted. Review: sudo secbox gap review $c  then finalise and send."
      rm -f "$sp/submitted"
    fi
    # expiry (not yet submitted)
    if [[ -n $exp ]] && (( now > exp )) && [[ $st == issued || $st == active ]]; then
      gap_meta_set "$c" status expired; gap_peer_remove "$c"; gap_tokens_rebuild; cmd_firewall --quiet
      notify "SecBox $(host): gap link for '$c' expired" default "hourglass" \
        "The assessment link for '$c' expired before submission. Issue a new one with: sudo secbox gap qr $c (after extending)."
    fi
  done
}

gap_verify() {
  local f=${1:-}; [[ -f $f ]] || die "usage: secbox gap verify <report.pdf>  (its .sig must be beside it)"
  [[ -s $GAP_SIGN_PUB ]] || die "no report-signing public key on this gateway"
  local sig="$f.sig"; [[ -f $sig ]] || sig="${f%.pdf}.pdf.sig"
  [[ -f $sig ]] || die "signature file not found ($f.sig)"
  if openssl pkeyutl -verify -pubin -inkey "$GAP_SIGN_PUB" -rawin -in "$f" -sigfile "$sig" >/dev/null 2>&1; then
    echo "VALID — signature matches this gateway's report-signing key."
    echo "SHA-256: $(sha256sum "$f" | cut -d' ' -f1)"
    echo "Key fingerprint: $(gap_key_fpr)"
  else
    echo "INVALID — this file does not match its signature (altered, or signed by a different key)."; return 1
  fi
}

gap_delete() {
  local c=${1:-} all=no; [[ $c == --all ]] && { all=yes; c=""; }
  if [[ $all == yes ]]; then
    local x; for x in "$GAP_DIR"/*/; do [[ -d $x ]] && gap_delete "$(basename "$x")" --yes; done; return 0
  fi
  gap_valid_name "$c"; [[ -d $GAP_DIR/$c ]] || die "no client '$c'"
  [[ ${2:-} == --yes ]] || { read -r -p "Delete ALL data for gap client '$c' (answers, evidence, reports)? [y/N] " a; [[ $a =~ ^[Yy]$ ]] || { echo "cancelled"; return 0; }; }
  with_lock
  gap_peer_remove "$c"
  find "$GAP_DIR/$c" -type f -exec shred -u {} + 2>/dev/null || true
  rm -rf "$GAP_DIR/$c"
  gap_tokens_rebuild; cmd_firewall --quiet
  logger -t secbox "gap: client '$c' deleted" || true
  info "gap client '$c' deleted."
}

gap_help() { cat <<'EOF'
secbox gap — paid Essential Eight gap assessment (client fills a form; you issue a signed report)

  add <client> --invoice <n> --email <addr> [--valid-days N]   Create a PAID client + QR (default 14 days)
  pay                             Show the Stripe payment link to send a client (set GAP_PAY_URL)
  stripe-key                      Store your Stripe (restricted, read-only) key to auto-create paid clients
  poll                            Check Stripe now for new payments and create their clients (runs every minute)
  mark-paid <client> [--source X] [--ref Y]                    Record a payment (manual / future Stripe)
  qr <client>                     Re-show the WireGuard QR, form link and printable instruction sheet
  list                            All gap clients and their status
  review <client>                 Show answers + evidence levels
  mark <client> <business|device:NAME> <qid> <verified|client-reported|not-assessed> ["note"]
  adjust <client> <business|device:NAME> <qid> <yes|no|unsure|na>   Change an answer (recorded)
  notes <client> ["text"]         Set/show your overall assessor note
  report <client> [--draft]       Build the report (HTML+text) for review
  finalise <client>               Lock + sign a numbered PDF (signature + SHA-256)
  send <client>                   Email the finalised report to the client (Resend)
  verify <report.pdf>             Check a signed PDF against this gateway's key
  pubkey                          Export the report-signing public key (publish it for recipients to verify)
  delete <client> | --all         Erase a client's data now
EOF
}


# ----------------------------------------------------------------------------- gap report
weight_word() { case $1 in 3) echo "Critical";; 2) echo "Important";; *) echo "Needed";; esac; }
ghx() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g' <<<"${1:-}"; }
gap_ans_word() { case $1 in yes) echo "Yes";; no) echo "No";; unsure) echo "Not sure";; na) echo "N/A";; *) echo "—";; esac; }
gap_result() { # answer -> result word + css
  case $1 in yes) echo "Met met";; na) echo "N/A na";; no|unsure) echo "Not met no";; *) echo "Not assessed un";; esac
}
gap_tf() { case $1 in 3) echo "as soon as possible (critical items within 48 hours)";; 2) echo "within 2 weeks";; *) echo "within 1 month";; esac; }

gap_report_html() { # client mode(draft|final) id version
  local c=$1 mode=$2 rid=$3 ver=$4
  local biz contact today sl fl n1 ntot vcnt ccnt ncnt uncnt
  biz=$(gap_e8 "$c" profile | sed -n 's/^name=//p'); contact=$(gap_e8 "$c" profile | sed -n 's/^contact=//p')
  today=$(date '+%-d %B %Y')
  sl=$(gap_e8 "$c" score-raw); fl=$(gap_e8 "$c" fixes-raw)
  n1=$(awk -F'|' '$4=="Maturity Level One"' <<<"$sl" | grep -c . || true)
  # evidence tally across every answered requirement
  local tmpc; tmpc=$(mktemp -d)
  gap_e8 "$c" answers business >"$tmpc/business" 2>/dev/null || true
  local d; for d in $(gap_e8 "$c" device list 2>/dev/null | awk '{print $1}'); do
    gap_e8 "$c" answers "device:$d" >"$tmpc/device:$d" 2>/dev/null || true; done
  ntot=0; vcnt=0; ccnt=0; ncnt=0; uncnt=0
  _ev_count() { # target
    local t=$1 id val lvl
    while IFS='|' read -r scope strat w os id ftitle q fix; do
      [[ -n $id ]] || continue
      val=$(awk -F= -v k="$id" '$1==k{print $2}' "$tmpc/$t" 2>/dev/null)
      [[ -n $val && $val != _updated ]] || { uncnt=$((uncnt+1)); continue; }
      ntot=$((ntot+1))
      read -r lvl _ < <(gap_evidence_get "$c" "$t" "$id") || true
      case ${lvl:-client-reported} in verified) vcnt=$((vcnt+1));; not-assessed) ncnt=$((ncnt+1));; *) ccnt=$((ccnt+1));; esac
    done < <(gap_questions_for "$c" "$t")
  }
  _ev_count business
  for d in $(gap_e8 "$c" device list 2>/dev/null | awk '{print $1}'); do _ev_count "device:$d"; done

  local an="" asname aquals abiz acontact
  asname=${GAP_ASSESSOR_NAME:-}; aquals=${GAP_ASSESSOR_QUALS:-}; abiz=${GAP_ASSESSOR_BUSINESS:-}; acontact=${GAP_ASSESSOR_CONTACT:-}
  an=$(gap_meta_get "$c" assessor_note)
  local created submitted finalised
  created=$(gap_meta_get "$c" created); submitted=$(gap_meta_get "$c" submitted_at); finalised=$(date -u '+%F')
  local draftbadge=""; [[ $mode == draft ]] && draftbadge='<div class="draft">DRAFT — for assessor review, not yet signed or issued</div>'

  cat <<EOF
<!doctype html><html lang="en-AU"><head><meta charset="utf-8">
<title>Essential Eight gap assessment — $(ghx "${biz:-$c}") — $(ghx "$rid")</title>
<style>
  @page { size:A4; margin:18mm 16mm 20mm;
    @bottom-left { content:"$(ghx "${abiz:-SecBox assessment}")"; font-size:8pt; color:#5b6675; }
    @bottom-center { content:"$(ghx "$rid") v$(ghx "$ver")"; font-size:8pt; color:#5b6675; }
    @bottom-right { content:"Page " counter(page) " of " counter(pages); font-size:8pt; color:#5b6675; } }
  * { box-sizing:border-box; }
  body { font:10.5pt/1.5 "Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif; color:#1b2430; margin:0; }
  h1 { font-size:21pt; margin:0 0 2mm; } h2 { font-size:13pt; margin:8mm 0 3mm; padding-bottom:1.5mm; border-bottom:2px solid #12324f; break-after:avoid; }
  h3 { font-size:11pt; margin:5mm 0 1mm; } p { margin:0 0 2.5mm; } .muted { color:#5b6675; }
  .cover { page-break-after:always; padding-top:10mm; }
  .cover .brand { font-size:12pt; font-weight:700; color:#12324f; } .cover .big { font-size:40pt; font-weight:800; line-height:1; margin:6mm 0; }
  dl.meta { display:grid; grid-template-columns:40mm 1fr; gap:1mm 4mm; margin:4mm 0; } dl.meta dt { color:#5b6675; } dl.meta dd { margin:0; font-weight:600; }
  table { width:100%; border-collapse:collapse; margin:2mm 0; font-size:9.5pt; } th,td { text-align:left; vertical-align:top; padding:1.8mm 2mm; border-bottom:1px solid #d9dee5; }
  th { font-size:8.5pt; text-transform:uppercase; letter-spacing:.03em; color:#5b6675; } tr { break-inside:avoid; }
  .badge { display:inline-block; padding:.4mm 2mm; border-radius:8mm; font-weight:700; font-size:8.5pt; white-space:nowrap; }
  .ml1,.met { background:#e3f4ea; color:#17663a; } .ny,.no { background:#fdf0dc; color:#8a4b00; } .na { background:#eef1f4; color:#5b6675; } .un { background:#f3e8e8; color:#9b1c1c; }
  .ev-verified { background:#e3f4ea; color:#17663a; } .ev-client { background:#eef2f7; color:#2a4a6b; } .ev-na { background:#eef1f4; color:#5b6675; }
  .headline { display:flex; gap:6mm; align-items:center; padding:5mm; border:1px solid #d9dee5; border-radius:3mm; margin:3mm 0; }
  .big2 { font-size:30pt; font-weight:800; line-height:1; }
  ol.fixes { padding-left:6mm; } ol.fixes li { margin:0 0 3mm; break-inside:avoid; } .w3 { color:#9b1c1c; font-weight:700; } .w2 { color:#8a4b00; font-weight:700; } .w1 { color:#5b6675; font-weight:700; }
  blockquote { margin:1mm 0 2mm; padding:1mm 0 1mm 4mm; border-left:3px solid #c9d2db; color:#34435a; font-style:italic; }
  .box { border:1px solid #d9dee5; border-radius:3mm; padding:4mm; margin:3mm 0; } .small { font-size:9pt; }
  .draft { background:#fdf0dc; color:#8a4b00; border:1px solid #e3b778; border-radius:2mm; padding:2mm 3mm; font-weight:700; margin:3mm 0; }
  code { background:#f3f5f7; padding:.5mm 1.5mm; border-radius:1.5mm; font-size:9pt; word-break:break-all; }
</style></head><body>

<section class="cover">
  <div class="brand">$(ghx "${abiz:-Essential Eight assessment}")</div>
  $draftbadge
  <h1>Essential Eight gap assessment</h1>
  <p class="muted">Self-assessment reviewed by a consultant against the ASD Essential Eight Maturity Model (November 2023), Maturity Level One.</p>
  <div class="big">$(ghx "${biz:-$c}")</div>
  <dl class="meta">
    <dt>Report</dt><dd>$(ghx "$rid")  &nbsp;(version $(ghx "$ver"))</dd>
    <dt>Prepared for</dt><dd>$(ghx "${biz:-$c}")${contact:+ — $(ghx "$contact")}</dd>
    <dt>Prepared by</dt><dd>$(ghx "${asname:-(assessor name not set)}")${aquals:+, $(ghx "$aquals")}</dd>
    <dt>Assessor</dt><dd>$(ghx "${abiz:-–}")${acontact:+ — $(ghx "$acontact")}</dd>
    <dt>Answers collected</dt><dd>$(ghx "${created%% *}")${submitted:+ to $(ghx "${submitted%% *}")}</dd>
    <dt>Valid as at</dt><dd>$(ghx "$finalised")</dd>
    <dt>Framework</dt><dd>ACSC Essential Eight Maturity Model (November 2023), Maturity Level One</dd>
  </dl>
  <div class="box small"><strong>What this is.</strong> A point-in-time self-assessment, completed by the business and reviewed by the assessor named above.
  It is <strong>not</strong> an audit or a certification; formal certification of Essential Eight maturity requires an independent assessor.
  Every finding below is traceable to the client's own answer (the evidence), the specific Maturity Level One requirement it relates to, and — where the assessor verified it — a note or attached screenshot.</div>
</section>

<h2>Executive summary</h2>
<div class="headline"><div class="big2">$n1<span class="small"> / 8</span></div>
<div><strong>mitigation strategies at Maturity Level One</strong><br>
<span class="small muted">$ntot requirements assessed: <strong>$vcnt verified</strong>, <strong>$ccnt client-reported</strong>$( ((ncnt>0)) && echo ", $ncnt not assessed"). Open actions: $(grep -c . <<<"$fl" || true), prioritised below.</span></div></div>
<p class="small muted">Evidence levels — <span class="badge ev-verified">Verified</span> the assessor saw proof; <span class="badge ev-client">Client-reported</span> the business's own answer; <span class="badge ev-na">Not assessed</span> not answered or out of scope. Client-reported items are never counted as verified.</p>

<h2>Maturity by strategy</h2>
<table><thead><tr><th>Strategy</th><th>Maturity</th><th>Requirements met</th><th>Notes</th></tr></thead><tbody>
EOF
  local key imp name level met total gaps todo note cls
  while IFS='|' read -r key imp name level met total gaps todo note; do
    [[ -n $key ]] || continue
    cls=ny; [[ $level == "Maturity Level One" ]] && cls=ml1
    printf '<tr><td><strong>%s</strong></td><td><span class="badge %s">%s</span></td><td>%s of %s</td><td class="small">%s</td></tr>\n' \
      "$(ghx "$name")" "$cls" "$(ghx "$level")" "$met" "$total" "$(ghx "$note")"
  done <<<"$sl"
  echo '</tbody></table>'

  echo '<h2>Prioritised remediation plan</h2>'
  if [[ -z $fl ]]; then echo '<p>No gaps were found among the requirements assessed.</p>'
  else
    echo '<ol class="fixes">'
    local rank w sname title where fix st
    while IFS='|' read -r rank w sname title where fix st; do
      [[ -n $rank ]] || continue
      printf '<li><div><span class="w%s">%s</span> — <strong>%s</strong> <span class="small muted">(%s · recommended: %s)</span></div><div class="small muted">Where: %s%s</div><div class="small">%s</div></li>\n' \
        "$w" "$(weight_word "$w")" "$(ghx "$title")" "$(ghx "$sname")" "$(gap_tf "$w")" "$(ghx "$where")" \
        "$([[ $st == unsure ]] && echo ' · client answered “not sure” — confirm before relying on this')" "$(ghx "$fix")"
    done <<<"$fl"
    echo '</ol>'
  fi

  # Assessor statement
  cat <<EOF
<h2>Assessor statement</h2>
<div class="box">
<p><strong>Prepared by:</strong> $(ghx "${asname:-(not set)}")${aquals:+ — $(ghx "$aquals")}${abiz:+, $(ghx "$abiz")}${acontact:+ ($(ghx "$acontact"))}.</p>
<p><strong>Assessment dates:</strong> answers collected $(ghx "${created%% *}")${submitted:+ to $(ghx "${submitted%% *}")}; reviewed and issued $(ghx "$finalised"). <strong>Valid as at $(ghx "$finalised").</strong></p>
<p>This is a self-assessment completed by the business and reviewed by the assessor against the ASD Essential Eight Maturity Model (November 2023) at Maturity Level One. <strong>It is not an audit or certification;</strong> formal certification requires an independent assessor. A strategy is shown at Maturity Level One only where every applicable Level One requirement assessed here is met.</p>
EOF
  [[ -n $an ]] && echo "<p><strong>Assessor note.</strong> $(ghx "$an")</p>"
  cat <<EOF
<p><strong>Reassessment.</strong> We recommend reassessing within 12 months, or sooner after any major change (new systems, a security incident, significant staff or supplier changes).</p>
<p class="small muted"><strong>Disclosure of interest.</strong> The assessor also offers paid remediation services to help close the gaps identified above. The business is free to engage any provider.</p>
</div>

<h2>How to verify this report</h2>
<div class="box small">
<p>This report is issued as a signed PDF. To confirm it is genuine and has not been altered since issue:</p>
<ol>
<li>Keep the three files issued together: <code>$(ghx "$rid")-v$(ghx "$ver").pdf</code>, its signature <code>.pdf.sig</code>, and <code>.pdf.sha256</code>.</li>
<li>Check the hash matches: <code>sha256sum -c $(ghx "$rid")-v$(ghx "$ver").pdf.sha256</code>.</li>
<li>Check the signature against the assessor's published key with OpenSSL:<br>
<code>openssl pkeyutl -verify -pubin -inkey report-sign.pub -rawin -in $(ghx "$rid")-v$(ghx "$ver").pdf -sigfile $(ghx "$rid")-v$(ghx "$ver").pdf.sig</code></li>
</ol>
<p>The assessor's report-signing key (ed25519) has fingerprint <code>$(ghx "$(gap_key_fpr 2>/dev/null)")</code>${GAP_VERIFY_URL:+ and is published at <code>$(ghx "$GAP_VERIFY_URL")</code>}. Check the fingerprint matches before you trust the key.</p>
<p>Any change to a single byte of the PDF makes verification fail. The assessor can confirm authenticity directly with <code>sudo secbox gap verify &lt;file.pdf&gt;</code>.</p>
</div>

<h2>Document control</h2>
<dl class="meta">
  <dt>Report ID</dt><dd>$(ghx "$rid")</dd>
  <dt>Version</dt><dd>$(ghx "$ver")</dd>
  <dt>Issued</dt><dd>$(ghx "$finalised")</dd>
  <dt>Signing key</dt><dd class="small">ed25519 · fingerprint $(ghx "$(gap_key_fpr 2>/dev/null)")</dd>
  <dt>Integrity</dt><dd class="small">The SHA-256 hash and detached signature of this PDF are issued alongside it and recorded in the assessor's append-only ledger. Superseded versions are retained.</dd>
</dl>

<h2>Appendix: traceability</h2>
<p class="small muted">Every question maps to the specific Maturity Level One requirement it assesses, quoted verbatim from the published model. The model assigns no per-requirement identifier, so the strategy is cited and the requirement quoted. Requirement &rarr; question &rarr; the client's answer (evidence) &rarr; evidence level &rarr; result.</p>
<table><thead><tr><th>Essential Eight requirement (Maturity Level One)</th><th>Question</th><th>Answer</th><th>Evidence</th><th>Result</th></tr></thead><tbody>
EOF
  _appendix_rows() { # target scopelabel
    local t=$1 lab=$2 id val lvl note mtype quote rword rcls evcls evlab
    while IFS='|' read -r scope strat w os id ftitle q fix; do
      [[ -n $id ]] || continue
      val=$(awk -F= -v k="$id" '$1==k{print $2}' "$tmpc/$t" 2>/dev/null)
      read -r mtype quote < <("$E8BIN" ml1_for "$id") || true
      { read -r lvl note < <(gap_evidence_get "$c" "$t" "$id") || true; }; lvl=${lvl:-client-reported}
      [[ -z $val ]] && lvl="not-assessed"
      case $lvl in verified) evcls=ev-verified; evlab=Verified;; not-assessed) evcls=ev-na; evlab="Not assessed";; *) evcls=ev-client; evlab="Client-reported";; esac
      read -r rword rcls < <(gap_result "$val") || true
      local reqcell
      if [[ $mtype == ML1 ]]; then reqcell="<strong>$(ghx "$(gap_sname "$strat")")</strong> — Maturity Level One<blockquote>$(ghx "$quote")</blockquote>"
      else reqcell="<strong>$(ghx "$(gap_sname "$strat")")</strong> — supporting practice toward Maturity Level One (no single Level One requirement to quote)"; fi
      printf '<tr><td class="small">%s</td><td class="small">%s <span class="muted">[%s]</span></td><td>%s</td><td><span class="badge %s">%s</span></td><td><span class="badge %s">%s</span></td></tr>\n' \
        "$reqcell" "$(ghx "$q")" "$lab" "$(gap_ans_word "$val")" "$evcls" "$evlab" "$rcls" "$rword"
    done < <(gap_questions_for "$c" "$t")
  }
  _appendix_rows business "business"
  for d in $(gap_e8 "$c" device list 2>/dev/null | awk '{print $1}'); do _appendix_rows "device:$d" "$d"; done
  rm -rf "$tmpc"
  cat <<EOF
</tbody></table>
<p class="small muted">Framework source: Australian Signals Directorate, Essential Eight Maturity Model, last updated November 2023 (cyber.gov.au/essential-eight). Requirement wording is quoted from Appendix A of that document.</p>
</body></html>
EOF
}
gap_sname() { "$E8BIN" strategies | awk -F'|' -v k="$1" '$1==k{print $3; exit}'; }

gap_report_text() { # client id version  -> plain-text companion
  local c=$1 rid=$2 ver=$3
  echo "ESSENTIAL EIGHT GAP ASSESSMENT — $(gap_e8 "$c" profile | sed -n 's/^name=//p')"
  echo "Report $rid v$ver   Issued $(date -u '+%F')"
  echo "Framework: ACSC Essential Eight Maturity Model (November 2023), Maturity Level One"
  echo "Self-assessment reviewed by a consultant — not an audit or certification."
  echo
  gap_e8 "$c" score
  echo
  gap_e8 "$c" fixes
  echo
  echo "Verify: sha256sum -c $rid-v$ver.pdf.sha256 ; openssl signature check (see report)."
}

gap_report_cmd() {
  local c=${1:-} draft=no; [[ ${2:-} == --draft ]] && draft=yes
  gap_valid_name "$c"; [[ -d $GAP_DIR/$c ]] || die "no client '$c'"
  local rid ver; rid=$(gap_meta_get "$c" report_id); ver=$(gap_meta_get "$c" report_version)
  rid=${rid:-DRAFT}; ver=${ver:-0}; [[ $draft == yes ]] && { rid="DRAFT"; }
  gap_report_html "$c" "$([[ $draft == yes ]] && echo draft || echo final)" "$rid" "${ver:-0}"
}

gap_finalise() {
  local c=${1:-} reason=""; shift || true
  while (( $# )); do case $1 in --reason) reason=${2:-}; shift;; *) die "usage: secbox gap finalise <client> [--reason \"...\"]";; esac; shift; done
  gap_valid_name "$c"; [[ -d $GAP_DIR/$c ]] || die "no client '$c'"
  command -v weasyprint >/dev/null || die "weasyprint not installed (re-run the installer on a 2 GB+ server)"
  gap_sign_setup
  local rid ver reports="$GAP_DIR/$c/reports"
  rid=$(gap_meta_get "$c" report_id)
  if [[ -z $rid ]]; then
    local seq; seq=$(( $(cat "$GAP_DIR/seq" 2>/dev/null || echo 0) + 1 )); echo "$seq" >"$GAP_DIR/seq"; chmod 600 "$GAP_DIR/seq"
    rid="SBX-$(date +%Y)-$(printf '%04d' "$seq")"; gap_meta_set "$c" report_id "$rid"
  fi
  ver=$(( $(gap_meta_get "$c" report_version 2>/dev/null || echo 0) + 1 ))
  [[ $ver -gt 1 && -z $reason ]] && reason="correction"
  local base="$reports/$rid-v$ver"
  install -d -m 700 "$reports"
  gap_report_html "$c" final "$rid" "$ver" >"$base.html"
  gap_report_text "$c" "$rid" "$ver" >"$base.txt"
  weasyprint "$base.html" "$base.pdf" >/dev/null 2>&1 || die "PDF generation failed"
  [[ -s $base.pdf ]] || die "PDF is empty"
  local sha; sha=$(sha256sum "$base.pdf" | cut -d' ' -f1)
  printf '%s  %s\n' "$sha" "$(basename "$base.pdf")" >"$base.pdf.sha256"
  openssl pkeyutl -sign -inkey "$GAP_SIGN_KEY" -rawin -in "$base.pdf" -out "$base.pdf.sig" 2>/dev/null \
    || die "signing failed"
  # append-only, hash-chained ledger entry
  local prev chain; prev=$( { tail -n1 "$GAP_DIR/ledger.tsv" 2>/dev/null || true; } | cut -f7 || true); prev=${prev:-0000000000000000000000000000000000000000000000000000000000000000}
  chain=$(printf '%s%s%s%s%s' "$prev" "$sha" "$rid" "$ver" "$c" | sha256sum | cut -c1-64)
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$(date -u '+%F %T UTC')" "$rid" "$ver" "$c" "$sha" "$prev" "$chain" >>"$GAP_DIR/ledger.tsv"
  chmod 600 "$GAP_DIR/ledger.tsv"
  printf '%s\tv%s\t%s\t%s\n' "$(date -u '+%F %T UTC')" "$ver" "$sha" "${reason:-initial issue}" >>"$reports/changelog.tsv"
  gap_meta_set "$c" report_version "$ver"; gap_meta_set "$c" status finalised; gap_meta_set "$c" finalised_at "$(date -u +%s)"
  chmod 0444 "$base.pdf" "$base.pdf.sig" "$base.pdf.sha256" "$base.html" "$base.txt"
  info "Finalised $rid v$ver for '$c'."
  echo "  PDF:        $base.pdf"
  echo "  Signature:  $base.pdf.sig"
  echo "  SHA-256:    $sha"
  echo "  Verify:     sudo secbox gap verify $base.pdf"
  echo "  Send to client: sudo secbox gap send $c"
}

gap_send() {
  local c=${1:-}; gap_valid_name "$c"; [[ -d $GAP_DIR/$c ]] || die "no client '$c'"
  [[ ${GAP_EMAIL:-off} == on ]] || die "sending client gap-assessment data off the gateway is OFF. By default it stays here. Enable: sudo secbox set GAP_EMAIL on"
  email_ready || die "email is not set up (see: secbox email)"
  local rid ver base to; rid=$(gap_meta_get "$c" report_id); ver=$(gap_meta_get "$c" report_version)
  [[ -n $rid && -n $ver ]] || die "finalise the report first: secbox gap finalise $c"
  base="$GAP_DIR/$c/reports/$rid-v$ver"; [[ -s $base.pdf ]] || die "finalised PDF not found; re-run finalise"
  to=$(gap_meta_get "$c" email)
  local save_to=$RESEND_TO; RESEND_TO=$to
  email_report "Your Essential Eight gap assessment — $rid" \
"Please find attached your Essential Eight gap assessment report ($rid, version $ver).

This is a self-assessment reviewed by a consultant against the ASD Essential Eight Maturity Model
(November 2023). It is not an audit or certification.

The report is signed. To confirm it is genuine and unaltered, keep the three attached files together and:
  sha256sum -c $rid-v$ver.pdf.sha256
  openssl pkeyutl -verify -pubin -inkey report-sign.pub -rawin -in $rid-v$ver.pdf -sigfile $rid-v$ver.pdf.sig
SHA-256: $(cut -d' ' -f1 "$base.pdf.sha256")
Signing-key fingerprint: $(gap_key_fpr)${GAP_VERIFY_URL:+
The signing key is also published at: $GAP_VERIFY_URL}

Please reply to this email with any questions." \
    "" "$base.pdf" "$base.pdf.sig" "$base.pdf.sha256" "$GAP_SIGN_PUB" \
    && { RESEND_TO=$save_to; info "Report $rid v$ver emailed to the client ($to)."; } \
    || { RESEND_TO=$save_to; die "email failed (see: journalctl -t secbox | grep email)"; }
}

gap_email_draft() { # on submit: high-priority draft to the admin for human-in-the-loop review
  [[ ${GAP_EMAIL:-off} == on ]] || return 0   # client data never leaves the gateway unless the admin opts in
  email_ready || return 0
  local c=$1 tmp; tmp=$(mktemp)
  gap_report_html "$c" draft DRAFT 0 >"$tmp" 2>/dev/null || { rm -f "$tmp"; return 0; }
  email_report "[ACTION] Gap assessment submitted by '$c' — review before issuing" \
"Client '$c' (invoice $(gap_meta_get "$c" invoice)) has submitted their Essential Eight gap assessment.

A DRAFT report is attached for your review. Next steps on the gateway:
  sudo secbox gap review $c
  sudo secbox gap mark $c <target> <qid> verified \"what you checked\"   (needs a note or screenshot)
  sudo secbox gap adjust $c <target> <qid> <yes|no|unsure|na>           (after talking to the client)
  sudo secbox gap finalise $c                                          (sign the numbered PDF)
  sudo secbox gap send $c                                              (email it to the client)

Nothing is sent to the client until you run 'gap send'." \
    "$tmp" && logger -t secbox "gap: draft emailed to admin for $c" || true
  rm -f "$tmp"
}

cmd_firewall() {
  opts_only "--quiet" "$@"
  need_root firewall; load_env
  local tmp; tmp=$(mktemp)
  render_firewall >"$tmp"
  if ! nft -c -f "$tmp" 2>/dev/null; then
    if [[ $IPS_MODE != off ]]; then
      warn "inline IPS hook unavailable (kernel queue module?); applying firewall WITHOUT the IPS chain"
      modprobe nft_queue 2>/dev/null || true
      render_firewall >"$tmp"
      nft -c -f "$tmp" 2>/dev/null || render_firewall --no-ips >"$tmp"
    fi
    nft -c -f "$tmp" || { rm -f "$tmp"; die "generated firewall failed validation; nothing changed"; }
  fi
  install -m 600 "$tmp" "$NFT_CONF"; rm -f "$tmp"
  nft -f "$NFT_CONF"
  fw_seal
  systemctl enable nftables >/dev/null 2>&1 || true
  [[ ${1:-} == --quiet ]] || info "Firewall applied (SSH from internet: $SSH_PUBLIC, device isolation: $CLIENT_ISOLATION)"
}

cmd_ssh_vpn_only() {
  need_root ssh-vpn-only; load_env
  case ${1:-} in
    on)
      set_env SSH_PUBLIC no; load_env; cmd_firewall --quiet
      systemctl stop secbox-ssh-revert.timer >/dev/null 2>&1 || true
      systemd-run --quiet --unit=secbox-ssh-revert --on-active=10min "$SELF" ssh-vpn-only off
      cat <<EOF
==> SSH is now reachable ONLY through the VPN.
    SAFETY NET: it will automatically re-open in 10 minutes unless you confirm.
    1. Connect a device to the VPN.
    2. Open a NEW terminal and run:  ssh -p $SSH_PORT $ADMIN_USER@${WG_NET4_PREFIX}.1
    3. If that works, run:           sudo secbox ssh-vpn-only confirm
EOF
      ;;
    confirm)
      systemctl stop secbox-ssh-revert.timer >/dev/null 2>&1 || true
      info "Confirmed. SSH stays VPN-only. Emergency access: Vultr web console."
      ;;
    off)
      systemctl stop secbox-ssh-revert.timer >/dev/null 2>&1 || true
      set_env SSH_PUBLIC yes; load_env; cmd_firewall --quiet
      info "SSH re-opened to the internet (key-only, rate-limited, fail2ban protected)."
      ;;
    *) die "usage: secbox ssh-vpn-only on|confirm|off" ;;
  esac
}

cmd_isolation() {
  need_root isolation; load_env
  case ${1:-} in
    on)  set_env CLIENT_ISOLATION yes ;;
    off) set_env CLIENT_ISOLATION no ;;
    *)   die "usage: secbox isolation on|off" ;;
  esac
  load_env; cmd_firewall
}

# ----------------------------------------------------------------------------- DNS filtering
# hagezi lists live under wildcard/<name>-onlydomains.txt (the old domains/<name>.txt paths now 404)
HZ="https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard"
hz() { echo "$HZ/$1-onlydomains.txt"; }
# URLhaus retired its hostfile (HTTP 410); hagezi TIF mini (threat-intel feeds incl. URLhaus) replaces it on 2 GB+ levels
SB_BASE="https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
NATIVE="native.winoffice native.apple native.samsung native.xiaomi native.amazon native.tiktok native.lgwebos native.roku native.huawei native.oppo-realme native.vivo"
blocklist_urls() {
  local n urls
  case $PRIVACY_LEVEL in
    standard) urls="$SB_BASE $(hz fake)" ;;
    strict)   urls="$SB_BASE $(hz fake) $(hz tif.mini) $(hz pro) $(hz doh)"; for n in $NATIVE; do urls+=" $(hz "$n")"; done ;;
    max)      urls="$SB_BASE $(hz fake) $(hz tif.mini) $(hz pro.plus) $(hz doh-vpn-proxy-bypass) $(hz doh)"; for n in $NATIVE; do urls+=" $(hz "$n")"; done ;;
    custom)   urls="$BLOCKLIST_URLS" ;;
    *)        urls="$SB_BASE" ;;
  esac
  echo "$urls $BLOCKLIST_EXTRA"
}

protected_domains() { # names SecBox itself depends on; never blocked
  printf '%s\n' archive.ubuntu.com security.ubuntu.com ports.ubuntu.com esm.ubuntu.com \
    changelogs.ubuntu.com ntp.ubuntu.com motd.ubuntu.com api.snapcraft.io \
    dns.quad9.net security.cloudflare-dns.com rules.emergingthreats.net openinfosecfoundation.org \
    sslbl.abuse.ch feodotracker.abuse.ch urlhaus.abuse.ch raw.githubusercontent.com \
    security-metadata.canonical.com www.cisa.gov
  sed -E 's#^[a-z]+://##; s#[/:].*##' <<<"${NTFY_SERVER:-https://ntfy.sh}"
  local u; for u in $(blocklist_urls); do sed -E 's#^[a-z]+://##; s#[/:].*##' <<<"$u"; done
}

cmd_blocklist_update() {
  opts_only "--quiet" "$@"
  need_root blocklist-update; load_env
  local tmpd raw domains new count u failed=0
  tmpd=$(mktemp -d); raw="$tmpd/raw"; domains="$tmpd/domains"; new="$tmpd/blocklist.conf"
  : >"$raw"
  local before n
  for u in $(blocklist_urls); do
    before=$(wc -l <"$raw")
    if ! curl -fsSL --max-time 180 --proto '=https' "$u" >>"$raw"; then
      warn "download failed: $u"; failed=$((failed+1))
    else
      n=$(( $(wc -l <"$raw") - before )); [[ ${1:-} == --quiet ]] || echo "  ok  $n lines  $u"
    fi
    echo >>"$raw"
  done
  [[ -f $ETC_DIR/blocklist-custom.txt ]] && cat "$ETC_DIR/blocklist-custom.txt" >>"$raw"

  awk '{
      sub(/#.*/, ""); sub(/\r$/, "")
      if (NF == 0) next
      d = ""
      if (NF >= 2 && ($1 == "0.0.0.0" || $1 == "127.0.0.1" || $1 == "::" || $1 == "::1")) d = $2
      else if (NF == 1) d = $1
      d = tolower(d); sub(/\.$/, "", d)
      if (d ~ /^[0-9.]+$/) next
      if (d == "localhost" || d == "localhost.localdomain" || d == "local" || d == "broadcasthost") next
      if (d ~ /^[a-z0-9-]+(\.[a-z0-9-]+)+$/ && length(d) <= 253) print d
    }' "$raw" | sort -u >"$domains"

  if [[ -s $ETC_DIR/allowlist.txt ]]; then
    grep -vxFf <(sed 's/#.*//; s/[[:space:]]//g; /^$/d' "$ETC_DIR/allowlist.txt" | tr 'A-Z' 'a-z') \
      "$domains" >"$domains.allowed" || true
    mv "$domains.allowed" "$domains"
  fi

  local prot; prot=$(protected_domains | tr '\n' ' ')
  awk -v prot="$prot" 'BEGIN { n=split(prot, P, " ") }
       { for (i=1;i<=n;i++) if (P[i]==$1 || substr(P[i], length(P[i])-length($1)) == "." $1) { dropped[$1]=1; next } print }
       END { for (d in dropped) print "protected domain not blocked: " d > "/dev/stderr" }' \
    "$domains" >"$domains.prot" 2>"$tmpd/prot.log" || true
  mv "$domains.prot" "$domains"
  [[ -s $tmpd/prot.log && ${1:-} != --quiet ]] && sed 's/^/  /' "$tmpd/prot.log"
  [[ -s $tmpd/prot.log ]] && logger -t secbox "blocklist: $(tr '\n' ';' <"$tmpd/prot.log")" || true

  count=$(wc -l <"$domains")
  if (( count < 1000 )) && [[ -n $(blocklist_urls) ]]; then
    rm -rf "$tmpd"
    notify "SecBox $(host): blocklist update failed" default "warning" "Only $count domains fetched; keeping the previous list."
    die "blocklist too small ($count); keeping previous list"
  fi

  { echo "# SecBox DNS blocklist — generated $(date -u '+%F %T UTC') — $count domains"
    echo "server:"
    awk '{printf "  local-zone: \"%s.\" always_nxdomain\n", $1}' "$domains"
  } >"$new"

  [[ -f $UNBOUND_BLOCKLIST ]] && cp -p "$UNBOUND_BLOCKLIST" "$UNBOUND_BLOCKLIST.bak"
  install -m 644 "$new" "$UNBOUND_BLOCKLIST"
  if ! unbound-checkconf >/dev/null 2>&1; then
    warn "new blocklist rejected by unbound-checkconf; restoring previous"
    [[ -f $UNBOUND_BLOCKLIST.bak ]] && mv "$UNBOUND_BLOCKLIST.bak" "$UNBOUND_BLOCKLIST"
    rm -rf "$tmpd"; return 1
  fi
  systemctl restart unbound
  sleep 2
  if ! systemctl is-active --quiet unbound; then
    warn "unbound failed with new list; restoring previous"
    [[ -f $UNBOUND_BLOCKLIST.bak ]] && mv "$UNBOUND_BLOCKLIST.bak" "$UNBOUND_BLOCKLIST"
    systemctl restart unbound
    rm -rf "$tmpd"; return 1
  fi
  rm -rf "$tmpd"
  echo "$count" >"$STATE_DIR/blocklist-count"
  (( failed > 0 )) && notify "SecBox $(host): $failed blocklist source(s) failed" low "warning" "Run: sudo secbox blocklist-update  to see which. Other lists are still active ($count domains)."
  [[ ${1:-} == --quiet ]] || info "DNS blocklist active (level: $PRIVACY_LEVEL): $count malicious/ad/tracker/telemetry domains blocked ($failed source(s) failed)"
}

cmd_allow() {
  need_root allow; load_env
  local d=${1:-}; [[ $d =~ ^[A-Za-z0-9.-]+$ ]] || die "usage: secbox allow example.com"
  echo "${d,,}" >>"$ETC_DIR/allowlist.txt"
  cmd_blocklist_update
}

cmd_block() {
  need_root block; load_env
  local d=${1:-}; [[ $d =~ ^[A-Za-z0-9.-]+$ ]] || die "usage: secbox block example.com"
  echo "${d,,}" >>"$ETC_DIR/blocklist-custom.txt"
  cmd_blocklist_update
}

# ----------------------------------------------------------------------------- integrity (AIDE)
aide_check() { # prints summary, returns 0 clean / 1 changes / 2 error / 3 no baseline
  [[ -f /var/lib/aide/aide.db ]] || return 3
  local rc=0
  nice -n 15 aide --config /etc/aide/aide.conf --check >"$STATE_DIR/aide-last.txt" 2>&1 || rc=$?
  if (( rc == 0 )); then return 0; fi
  if (( rc >= 1 && rc <= 7 )); then
    grep -E '^ *(Total number of entries|Added entries|Removed entries|Changed entries)' "$STATE_DIR/aide-last.txt" \
      | sed 's/^ *//' | head -4
    return 1
  fi
  return 2
}

cmd_aide_report() { need_root aide-report; less -R "$STATE_DIR/aide-last.txt" 2>/dev/null || cat "$STATE_DIR/aide-last.txt"; }

cmd_aide_accept() {
  need_root aide-accept
  info "Re-baselining file integrity database (takes a few minutes)..."
  nice -n 10 aide --config /etc/aide/aide.conf --update >/dev/null 2>&1 || true
  [[ -f /var/lib/aide/aide.db.new ]] || die "aide --update did not produce a new database"
  mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
  info "Current system state accepted as the new trusted baseline."
}

# ----------------------------------------------------------------------------- backups
BACKUP_PATHS=(etc/wireguard etc/secbox etc/unbound/unbound.conf.d etc/nftables.conf etc/ssh/sshd_config.d
              etc/fail2ban/jail.local etc/audit/rules.d etc/sysctl.d/99-secbox.conf)

# A backup may only contain plain files/directories under the paths SecBox backs up:
# no symlinks/hardlinks/devices, no '..', nothing else in /etc (e.g. sudoers.d, cron.d)
backup_paths_ok() { # tarball
  local listing; listing=$(tar -tvzf "$1" 2>/dev/null) || return 1
  awk '{ print substr($1,1,1) }' <<<"$listing" | has -v '^[-d]$' && return 1
  local p ok b
  while IFS= read -r p; do
    [[ $p == *..* ]] && return 1
    ok=no
    for b in "${BACKUP_PATHS[@]}"; do [[ ${p%/} == "$b" || $p == "$b"/* || "$b" == "${p%/}"/* ]] && { ok=yes; break; }; done
    [[ $ok == yes ]] || return 1
  done < <(tar -tzf "$1")
  return 0
}

backup_email() { # file -> offsite copy by email (ciphertext only; the passphrase never leaves the server)
  email_report "SecBox $(host): encrypted backup (offsite copy) $(date -u +%F)" \
"Attached: SecBox's encrypted settings backup (WireGuard, SecBox, DNS, firewall, SSH settings and keys).

It is encrypted with AES-256 using your BACKUP PASSPHRASE, which is NOT in this email. Without the
passphrase the file is useless to anyone; without the file and the passphrase you cannot restore.

Keep this email. To restore onto a new server (see README, section 13):
  gpg -d $(basename "$1") | sudo tar -C / -xzf -
  sudo bash secbox-install.sh" "" "$1"
}
cmd_backup() {
  need_root backup; load_env
  [[ $# -le 1 && ${1:-} =~ ^(|--export|--quiet|--email)$ ]] || die "usage: secbox backup [--export|--email|--quiet]"
  install -d -m 700 "$BACKUP_DIR"
  [[ -s $ETC_DIR/backup.key ]] || { warn "backup key $ETC_DIR/backup.key missing"; return 1; }
  local f p paths=()
  f="$BACKUP_DIR/secbox-$(host)-$(date -u +%Y%m%dT%H%M%SZ).tar.gz.gpg"
  for p in "${BACKUP_PATHS[@]}"; do
    [[ -e /$p ]] && paths+=("$p")
  done
  if ! tar -C / --exclude=etc/secbox/backup.key -czf - "${paths[@]}" 2>/dev/null \
    | gpg --batch --yes --quiet --pinentry-mode loopback --passphrase-file "$ETC_DIR/backup.key" \
          --symmetric --cipher-algo AES256 -o "$f"; then
    rm -f "$f"; warn "backup failed"; return 1
  fi
  [[ -s $f ]] || { warn "backup is empty"; return 1; }
  chmod 600 "$f"
  # keep newest 14
  ls -1t "$BACKUP_DIR"/secbox-*.gpg 2>/dev/null | tail -n +15 | xargs -r rm -f
  if [[ ${1:-} == --export ]]; then
    install -m 600 -o "$ADMIN_USER" -g "$ADMIN_USER" "$f" "/home/$ADMIN_USER/"
    echo "exported to /home/$ADMIN_USER/$(basename "$f")"
    echo "download: scp -P $SSH_PORT $ADMIN_USER@$SERVER_ENDPOINT:$(basename "$f") ."
  elif [[ ${1:-} == --email ]]; then
    email_ready || die "email is not set up (see: sudo secbox email status)"
    backup_email "$f" && info "Encrypted backup emailed to $RESEND_TO" || die "email failed (see: journalctl -t secbox | grep email)"
  else
    [[ ${1:-} == --quiet ]] || info "Encrypted backup written: $f"
  fi
}

# ----------------------------------------------------------------------------- self-protection
# SecBox watches itself: an intruder who gets in typically adds an SSH key, a cron job or
# startup unit, a SUID shell, an LD_PRELOAD rootkit, a rogue VPN peer, opens the firewall,
# or silences monitoring. Each of these is detected (and where safe, reverted) every
# 15 minutes by the health check, with a phone alert.
SEAL_FILE="$STATE_DIR/seal.manifest"
FW_SEAL="$STATE_DIR/firewall.sha256"
JOURNAL_KEY="$ETC_DIR/journal-verify.key"
MODLOCK_PRELOAD="wireguard veth nf_conntrack_netlink nfnetlink_queue nft_queue nft_ct nft_limit nft_log nft_masq
  nft_chain_nat nft_reject_inet nft_compat nft_fib_inet nft_set_hash nft_set_rbtree nft_set_bitmap nft_numgen
  nft_quota nft_connlimit xt_LOG xt_limit xt_conntrack xt_addrtype xt_multiport nf_log_syslog tcp_bbr sch_fq"

seal_paths() { # files whose unexpected change means tampering
  local p
  for p in /usr/local/sbin/secbox /usr/local/sbin/secbox-panel /usr/local/sbin/secbox-e8 /usr/local/sbin/secbox-vulnscan /usr/local/sbin/secbox-gapform /usr/local/sbin/secbox-gap-stripe /usr/local/sbin/secbox-login-alert \
           /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* /etc/sudoers /etc/sudoers.d/* \
           /etc/pam.d/sshd /etc/pam.d/login /etc/pam.d/sudo /etc/pam.d/su /etc/pam.d/common-* \
           /etc/passwd /etc/group /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys \
           /etc/crontab /etc/cron.d/* /etc/cron.allow /etc/at.allow /var/spool/cron/crontabs/* \
           /etc/unbound/unbound.conf.d/*.conf /etc/unbound/secbox-policy.conf /etc/fail2ban/jail.local \
           /etc/audit/rules.d/*.rules /etc/audit/auditd.conf /etc/sysctl.d/*.conf /etc/modprobe.d/secbox*.conf \
           /etc/apparmor.d/wg-quick /etc/resolv.conf /etc/wireguard/server.key \
           /etc/ld.so.preload /etc/environment /etc/profile.d/*.sh /etc/bash.bashrc /root/.bashrc /root/.profile; do
    [[ -f $p ]] && echo "$p"
  done
  return 0
}

seal_state() { # F=file hash  U=startup entry  S=SUID/SGID program  Z=UID-0 account
  local p
  while read -r p; do echo "F $(sha256sum "$p" | cut -c1-64) $p"; done < <(seal_paths | sort -u)
  find /etc/systemd/system /etc/init.d -xdev \( -type f -o -type l \) 2>/dev/null | grep -v '/secbox-postboot-check' | sort | sed 's/^/U - /'
  nice -n 15 find / -xdev \( -path /proc -o -path /sys -o -path /run -o -path /tmp -o -path /var/tmp -o -path /dev \) -prune \
    -o -type f -perm /6000 -printf 'S %m:%u %p\n' 2>/dev/null | sort
  awk -F: '$3==0{print "Z - "$1}' /etc/passwd
  return 0
}

seal_create() {
  install -d -m 700 "$STATE_DIR"
  seal_state >"$SEAL_FILE.tmp" && mv "$SEAL_FILE.tmp" "$SEAL_FILE" && chmod 600 "$SEAL_FILE"
}

pkg_verified() { # path -> 0 if byte-identical to what its Ubuntu package ships (a normal update)
  local p=$1 pkg sum want
  pkg=$(dpkg -S "$p" 2>/dev/null | grep -v '^diversion' | head -1 | cut -d: -f1 | cut -d, -f1)
  [[ -n $pkg ]] || return 1
  sum=$(md5sum "$p" 2>/dev/null | cut -d' ' -f1)
  want=$(cat /var/lib/dpkg/info/"$pkg".md5sums /var/lib/dpkg/info/"$pkg":*.md5sums 2>/dev/null \
         | awk -v f="${p#/}" '$2==f{print $1; exit}')
  [[ -z $want ]] && want=$(dpkg-query -W -f='${Conffiles}\n' "$pkg" 2>/dev/null | awk -v f="$p" '$1==f{print $2; exit}')
  [[ -n $want && $sum == "$want" ]]
}

tamper_check() { # prints one line per unexpected change; silently accepts verified package updates
  [[ -s $SEAL_FILE ]] || { echo "tamper seal missing - run: sudo secbox seal"; return 0; }
  local -A old=() new=()
  local k v line kind path report="" pending=0
  while read -r kind v path; do old["$kind $path"]=$v; done <"$SEAL_FILE"
  while read -r kind v path; do new["$kind $path"]=$v; done < <(seal_state)
  for k in "${!new[@]}"; do
    kind=${k%% *}; path=${k#* }
    if [[ -z ${old[$k]+x} ]]; then
      case $kind in
        F) if [[ $path == /etc/ld.so.preload ]]; then report+="CRITICAL: $path created (library-injection rootkit technique)"$'\n'
           elif pkg_verified "$path"; then pending=1
           else report+="new protected file: $path"$'\n'; fi ;;
        U) report+="new startup entry: $path"$'\n' ;;
        S) if pkg_verified "$path"; then pending=1; else report+="new SUID/SGID program: $path (${new[$k]})"$'\n'; fi ;;
        Z) report+="CRITICAL: extra root (UID 0) account: $path"$'\n' ;;
      esac
    elif [[ ${old[$k]} != "${new[$k]}" ]]; then
      if pkg_verified "$path"; then pending=1
      else
        case $kind in
          F) report+="modified: $path"$'\n' ;;
          S) report+="SUID/SGID permissions changed: $path (${old[$k]} -> ${new[$k]})"$'\n' ;;
        esac
      fi
    fi
  done
  for k in "${!old[@]}"; do
    [[ -n ${new[$k]+x} ]] && continue
    kind=${k%% *}; path=${k#* }
    case $kind in
      F) report+="protected file deleted: $path"$'\n' ;;
      U) report+="startup entry removed: $path"$'\n' ;;
      S) pending=1 ;;   # SUID programs disappearing (package removal) is not a threat
      Z) pending=1 ;;
    esac
  done
  if [[ -z $report ]]; then
    # (read-only callers such as vulnscan only report; they never refresh the seal)
    (( pending )) && [[ ${TAMPER_READONLY:-} != 1 ]] && { seal_create; logger -t secbox "tamper seal refreshed after verified package update" || true; }
    return 0
  fi
  printf 'TAMPER ALERT - %s' "$(sort <<<"${report%$'\n'}" | head -12)"
  echo
  echo "(If you made these changes yourself, accept them with: sudo secbox seal)"
}

fw_fingerprint() {
  local c
  # -s (stateless): leave out packet counters and rate-limit state, which change with traffic
  for c in input forward output postrouting ips_inline; do nft -s list chain inet secbox "$c" 2>/dev/null; done | sha256sum | cut -c1-64
}
fw_seal() { install -d -m 700 "$STATE_DIR"; fw_fingerprint >"$FW_SEAL"; chmod 600 "$FW_SEAL"; }
fw_check() { # firewall changed by anything other than 'secbox firewall' -> restore it
  [[ -s $FW_SEAL ]] || { fw_seal; return 0; }
  [[ $(fw_fingerprint) == "$(cat "$FW_SEAL")" ]] && return 0
  cmd_firewall --quiet >/dev/null 2>&1 || true
  if [[ $(fw_fingerprint) == "$(cat "$FW_SEAL")" ]]; then echo "firewall rules were changed outside SecBox - restored"
  else echo "FIREWALL CHANGED and could not be restored"; fi
}

peer_check() { # rogue VPN peers = hidden backdoor access to the network
  [[ -f $WG_CONF ]] || return 0
  local blocks markers n conf_keys live_keys rogue
  blocks=$(grep -c '^\[Peer\]' "$WG_CONF" || true); markers=$(grep -c '^# BEGIN_PEER ' "$WG_CONF" || true)
  (( blocks > markers )) && echo "VPN config contains $((blocks - markers)) peer(s) not created by secbox ($WG_CONF)"
  while read -r n; do
    [[ $n == gap-* ]] && continue
    [[ -n $n && ! -f $CLIENT_DIR/$n.conf ]] && echo "VPN peer '$n' has no device profile (added outside secbox?)"
  done < <(sed -n 's/^# BEGIN_PEER //p' "$WG_CONF")
  ip link show wg0 >/dev/null 2>&1 || return 0
  conf_keys=$(awk '/^\[Peer\]/{p=1} p && $1=="PublicKey"{print $3; p=0}' "$WG_CONF" | sort)
  live_keys=$(wg show wg0 peers 2>/dev/null | sort)
  rogue=$(comm -13 <(echo "$conf_keys") <(echo "$live_keys") | grep -v '^$' || true)
  if [[ -n $rogue ]]; then
    wg_reload
    echo "unknown VPN peer(s) injected into the running tunnel - removed: $(echo $rogue | cut -c1-90)"
  fi
  return 0
}

watchdog_timers() { # monitoring that is switched off must not go unnoticed
  local t
  for t in secbox-health secbox-daily secbox-weekly secbox-flowguard secbox-gap-poll; do
    [[ -f /etc/systemd/system/$t.timer ]] || continue
    systemctl is-enabled --quiet "$t.timer" 2>/dev/null && systemctl is-active --quiet "$t.timer" && continue
    if systemctl enable --now "$t.timer" >/dev/null 2>&1; then echo "monitoring timer $t had been switched off - re-enabled"
    else echo "monitoring timer $t is off and could not be re-enabled"; fi
  done
  return 0
}

runtime_check() { # live security settings that must never drift
  local v
  v=$(sshd -T 2>/dev/null | awk 'tolower($1)=="permitrootlogin"{print $2}')
  [[ $v == no ]] || echo "SSH now permits root login ($v)"
  v=$(sshd -T 2>/dev/null | awk 'tolower($1)=="passwordauthentication"{print $2}')
  [[ $v == no ]] || echo "SSH now permits password logins"
  [[ $(sysctl -n kernel.randomize_va_space 2>/dev/null) == 2 ]] || echo "kernel ASLR weakened"
  [[ -e /etc/ld.so.preload ]] && echo "CRITICAL: /etc/ld.so.preload exists"
  { aa-enabled -q 2>/dev/null || [[ $(cat /sys/module/apparmor/parameters/enabled 2>/dev/null) == Y ]]; } || echo "AppArmor disabled"
  return 0
}

journal_verify() { # Forward-Secure-Sealed journal: proves logs were not edited after the fact
  [[ -s $JOURNAL_KEY ]] || return 3
  local f out key bad="" dir
  key=$(cat "$JOURNAL_KEY"); dir="/var/log/journal/$(cat /etc/machine-id 2>/dev/null)"
  for f in "$dir"/system*.journal; do
    [[ -f $f ]] || continue
    out=$(journalctl --verify --verify-key="$key" --file "$f" 2>&1) && continue
    # the active file can be caught mid-seal (journald writes a tag every sealing interval):
    # check it once more before calling it tampering; real edits fail every time
    sleep 3; out=$(journalctl --verify --verify-key="$key" --file "$f" 2>&1) && continue
    # systemd 25x-26x bug: a file rotated within one sealing interval fails only the epoch
    # *continuity* check although every entry tag verifies. Anything else is real tampering.
    if has 'Epoch sequence not continuous' <<<"$out" && ! has -iE 'tag failed|hash|invalid object' <<<"$out"; then continue; fi
    bad+="$(basename "$f"): $(grep -m1 -vE '^(PASS|FAIL)' <<<"$out" | cut -c1-120)"$'\n'
  done
  [[ -z $bad ]] && return 0
  printf '%s' "$bad" | head -3; return 1
}

cmd_seal() {
  need_root seal; load_env
  case ${1:-} in
    --check|check)
      case ${2:-} in "") ;; --read-only) TAMPER_READONLY=1 ;; *) die "usage: secbox tamper-check [--read-only]" ;; esac
      local out; out=$(tamper_check; peer_check)
      if [[ -n $out ]]; then echo "$out"; return 1; fi
      info "No tampering detected (protected files, startup entries, SUID programs, root accounts, VPN peers)."
      ;;
    "")
      with_lock
      seal_create; fw_seal
      logger -t secbox "tamper seal re-created by $(logname 2>/dev/null || echo root)" || true
      info "Tamper seal created: $(grep -c '^F ' "$SEAL_FILE") files, $(grep -c '^U ' "$SEAL_FILE") startup entries, $(grep -c '^S ' "$SEAL_FILE") SUID/SGID programs."
      ;;
    *) die "usage: secbox seal   |   secbox tamper-check [--read-only]" ;;
  esac
}

cmd_modlock() { # called at boot by secbox-modlock.service
  need_root modlock; load_env
  [[ ${MODULE_LOCK:-no} == yes ]] || { info "kernel module lock is off (enable: sudo secbox set MODULE_LOCK yes, then reboot)"; return 0; }
  local m
  for m in $MODLOCK_PRELOAD; do modprobe -q "$m" 2>/dev/null || true; done
  sysctl -q -w kernel.modules_disabled=1 && logger -t secbox "kernel module loading locked until reboot" || true
}

# ----------------------------------------------------------------------------- Essential Eight (ACSC)
# The Australian Cyber Security Centre's Essential Eight, mapped to a Linux VPN gateway.
# Strategies written for Windows desktops (Office macros, browser hardening) apply to the
# DEVICES SecBox protects; those are covered in the panel's device security review.
LASTLOGIN_DIR="$STATE_DIR/lastlogin"
PATCH_STATE="$STATE_DIR/security-pending.since"
E8_INACTIVE_DAYS=45          # ML2: disable privileged accounts unused for 45 days
E8_PATCH_HOURS=48            # strictest ML1 window (exploit exists): 48 hours

pending_security_updates() { # -> one package name per line
  apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | awk '/^Inst / && /-security/ {print $2}' | sort -u
}
patch_age_hours() { # hours the oldest still-pending security update has been waiting (0 = none pending)
  local pend; pend=$(pending_security_updates)
  if [[ -z $pend ]]; then rm -f "$PATCH_STATE"; echo 0; return; fi
  [[ -s $PATCH_STATE ]] || date +%s >"$PATCH_STATE"
  echo $(( ( $(date +%s) - $(cat "$PATCH_STATE") ) / 3600 ))
}
os_eol_days() { # days until this Ubuntu release stops getting security fixes ("" if unknown)
  . /etc/os-release 2>/dev/null
  ubuntu-distro-info --series="${VERSION_CODENAME:-}" --days=eol 2>/dev/null || true
}
noexec_mounts_ok() { local m; for m in /tmp /var/tmp /dev/shm /home; do findmnt -no OPTIONS "$m" 2>/dev/null | has noexec || return 1; done; }
admin_users() { getent group sudo | cut -d: -f4 | tr ',' '\n' | grep -v '^$' || true; }
inactive_admins() { # privileged accounts not used for E8_INACTIVE_DAYS
  local u last now; now=$(date +%s)
  for u in $(admin_users); do
    passwd -S "$u" 2>/dev/null | awk '{print $2}' | has -x L && [[ $(getent passwd "$u" | cut -d: -f7) == */nologin ]] && continue
    last=$(cat "$LASTLOGIN_DIR/$u" 2>/dev/null || stat -c %Z "/home/$u" 2>/dev/null || echo "$now")
    (( (now - last) / 86400 >= E8_INACTIVE_DAYS )) && echo "$u ($(( (now - last) / 86400 )) days)"
  done
  return 0
}
mfa_on() { sshd -T 2>/dev/null | has -ix 'authenticationmethods publickey,keyboard-interactive'; }
desktop_apps() { dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' 2>/dev/null | awk '$1=="ii"{print $2}' \
  | grep -E '^(firefox|chromium|google-chrome|libreoffice|openjdk-[0-9]+-jre|default-jre|thunderbird|adobe)' || true; }
backup_verify() { # decrypt the newest backup and confirm it really restores the current config
  local f tmpd
  f=$(ls -1t "$BACKUP_DIR"/*.gpg 2>/dev/null | head -1); [[ -n $f ]] || { echo "no backup"; return 1; }
  tmpd=$(mktemp -d)
  if ! gpg --batch --quiet --pinentry-mode loopback --passphrase-file "$ETC_DIR/backup.key" -d "$f" 2>/dev/null | tar -C "$tmpd" -xzf - 2>/dev/null; then
    rm -rf "$tmpd"; echo "newest backup does not decrypt/extract: $(basename "$f")"; return 1
  fi
  local p bad=""
  for p in etc/wireguard/wg0.conf etc/wireguard/server.key etc/secbox/secbox.env etc/nftables.conf; do
    [[ -f $tmpd/$p ]] || { bad+=" missing:$p"; continue; }
    [[ $p == etc/wireguard/server.key ]] && { cmp -s "$tmpd/$p" "/$p" || bad+=" differs:$p"; }
  done
  rm -rf "$tmpd"
  [[ -z $bad ]] && { date +%s >"$STATE_DIR/backup-verified"; return 0; }
  echo "restore test problem:$bad"; return 1
}

e8_report() { # prints the report; sets E8_GAPS
  E8_GAPS=0
  local r eol age ia
  row() { printf '  %-6s %-34s %s\n' "$1" "$2" "$3"; [[ $1 == GAP ]] && E8_GAPS=$((E8_GAPS+1)); return 0; }
  echo "ACSC Essential Eight — $(host)  ($(date -u '+%F %H:%M UTC'))"
  echo "Maturity Level One controls, applied to this Linux VPN gateway."
  echo
  echo "1. Application control"
  noexec_mounts_ok && row OK "no programs run from temp/user dirs" "/tmp /var/tmp /dev/shm /home mounted noexec" \
                   || row GAP "user-writable dirs allow execution" "fix: re-run the installer, then reboot"
  { aa-enabled -q 2>/dev/null || [[ $(cat /sys/module/apparmor/parameters/enabled 2>/dev/null) == Y ]]; } \
    && row OK "AppArmor enforcing" "$(aa-status 2>/dev/null | awk '/profiles are in enforce mode/{print $1" profiles enforced"}')" \
    || row GAP "AppArmor not enforcing" ""
  auditctl -l 2>/dev/null | has exec_blocked && row OK "blocked executions are logged" "auditd key exec_blocked" \
    || row GAP "blocked executions not logged yet" "audit rules load at next reboot"
  echo "2. Patch applications   6. Patch operating systems"
  apt-config dump 2>/dev/null | has 'Unattended-Upgrade "1"' && row OK "automatic security patching" "daily; reboot ${REBOOT_TIME:-17:30} UTC if needed" \
    || row GAP "automatic patching off" ""
  age=$(patch_age_hours)
  if (( age == 0 )); then row OK "no security updates pending" ""
  elif (( age < E8_PATCH_HOURS )); then row OK "security updates pending ${age}h" "within the ${E8_PATCH_HOURS}h window"
  else row GAP "security updates pending ${age}h" "run: sudo secbox update"; fi
  eol=$(os_eol_days)
  if [[ -z $eol ]]; then row INFO "OS support end unknown" ""
  elif (( eol < 0 )); then row GAP "OS release UNSUPPORTED" "$(( -eol )) days past end of life — upgrade now"
  elif (( eol < 90 )); then row GAP "OS support ends in $eol days" "plan: sudo do-release-upgrade"
  else row OK "OS release supported" "$eol days of security fixes left"; fi
  . /etc/os-release 2>/dev/null; [[ ${VERSION:-} == *LTS* ]] || row INFO "interim (non-LTS) release" "only 9 months support; an LTS release is preferable for a gateway"
  [[ $IPS_MODE != off ]] && row OK "threat signatures updated weekly" "Suricata / Emerging Threats"
  echo "3. Microsoft Office macros"
  row N/A "no Office on the gateway" "devices: panel > Device security review"
  echo "4. User application hardening"
  [[ -z $(desktop_apps) ]] && row OK "no browser/Office/Java on gateway" "" || row GAP "desktop apps installed" "$(desktop_apps | tr '\n' ' ')"
  [[ $(cat "$STATE_DIR/blocklist-count" 2>/dev/null || echo 0) -gt 0 ]] && row OK "ads/malvertising blocked for devices" "$(cat "$STATE_DIR/blocklist-count") domains"
  [[ ${SAFESEARCH:-on} == on ]] && row OK "SafeSearch enforced for devices" "Google/Bing/YouTube/DuckDuckGo, at the DNS"
  [[ $DOH_BLOCK == yes ]] && row OK "browsers can't bypass the filter with their own DoH" "device browser DoH blocked at the gateway"
  row INFO "browser lockdown packs available" "search-engine & extension lock, no browser DoH: sudo secbox lockdown <device>"
  echo "5. Restrict administrative privileges"
  row OK "admins: $(admin_users | tr '\n' ' ')" "root SSH login disabled; sudo needs a password"
  grep -qE '^auth[[:space:]]+required[[:space:]]+pam_wheel.so' /etc/pam.d/su && row OK "su restricted to admins" "" || row GAP "any user may try su" ""
  ia=$(inactive_admins)
  [[ -z $ia ]] && row OK "no inactive admin accounts" "(${E8_INACTIVE_DAYS}-day rule)" || row GAP "inactive admin: $ia" "disable: sudo usermod -L -e 1 <user>"
  [[ -f /var/log/sudo.log ]] && auditctl -s 2>/dev/null | has -x 'enabled 2' && row OK "privileged actions logged, tamper-proof" "sudo log + immutable audit + sealed journal" \
    || row GAP "privileged-action logging incomplete" ""
  echo "7. Multi-factor authentication"
  mfa_on && row OK "SSH needs key + authenticator code" "" || row GAP "SSH is single-factor (key only)" "enable: sudo secbox mfa enable"
  row INFO "VPN devices: key per device" "WireGuard has no MFA; protect devices with screen lock + 2FA (device review)"
  echo "8. Regular backups"
  [[ -n $(find "$BACKUP_DIR" -name '*.gpg' -mtime -2 2>/dev/null | head -1) ]] && row OK "daily encrypted backup" "AES-256, 14 kept, root-only" || row GAP "no recent backup" ""
  [[ -n $(find "$STATE_DIR/backup-verified" -mtime -8 2>/dev/null) ]] && row OK "restore tested this week" "newest backup decrypted and checked" \
    || row GAP "restore not tested this week" "run: sudo secbox backup-test"
  row INFO "offsite copy" "enable Vultr Automatic Backups + keep: sudo secbox backup --export"
  echo
  if (( E8_GAPS == 0 )); then echo "RESULT: all applicable Maturity Level One controls in place"
  else echo "RESULT: $E8_GAPS gap(s) — see GAP lines"; fi
}
e8_facts() { # machine-readable gateway results for the business assessment (secbox-e8)
  local age eol v
  age=$(patch_age_hours); eol=$(os_eol_days)
  v=gap; (( age < E8_PATCH_HOURS )) && [[ -n $eol ]] && (( eol >= 0 )) && v=ok; echo "patch_os=$v"
  v=gap; apt-config dump 2>/dev/null | has 'Unattended-Upgrade "1"' && (( age < E8_PATCH_HOURS )) && v=ok; echo "patch_apps=$v"
  v=gap; mfa_on && v=ok; echo "mfa=$v"
  v=gap; [[ -n $(find "$BACKUP_DIR" -name '*.gpg' -mtime -2 2>/dev/null | head -1) && -n $(find "$STATE_DIR/backup-verified" -mtime -8 2>/dev/null) ]] && v=ok; echo "backups=$v"
  v=gap; noexec_mounts_ok && v=ok; echo "appctl=$v"
  v=gap; grep -qE '^auth[[:space:]]+required[[:space:]]+pam_wheel.so' /etc/pam.d/su && [[ -z $(inactive_admins) ]] \
         && sshd -T 2>/dev/null | has -ix 'permitrootlogin no' && v=ok; echo "admin=$v"
  v=gap; [[ -z $(desktop_apps) ]] && v=ok; echo "hardening=$v"
}
cmd_e8() {
  opts_only "--facts --quiet --notify" "$@"
  need_root e8; load_env
  [[ ${1:-} == --facts ]] && { e8_facts; return 0; }
  local out; out=$(e8_report); echo "$out" >"$STATE_DIR/e8-last.txt"
  [[ ${1:-} == --quiet ]] || echo "$out"
  [[ ${1:-} == --notify ]] && notify "SecBox $(host): Essential Eight" default "flag-au" "$(grep -E 'GAP|RESULT' <<<"$out")"
  grep -q 'all applicable' <<<"$out"
}
cmd_backup_test() {
  need_root backup-test; load_env
  local out
  if out=$(backup_verify); then info "Restore test passed: newest backup decrypts and contains the current VPN keys and settings."
  else warn "$out"; notify "SecBox $(host): backup restore test FAILED" high "warning" "$out"; return 1; fi
}

# MFA for SSH: key AND a 6-digit authenticator code (TOTP). Safety net like ssh-vpn-only.
MFA_SSHD="/etc/ssh/sshd_config.d/00-secbox.conf"
mfa_apply() { # on|off
  if [[ $1 == on ]]; then
    sed -i 's/^AuthenticationMethods .*/AuthenticationMethods publickey,keyboard-interactive/; s/^KbdInteractiveAuthentication .*/KbdInteractiveAuthentication yes/' "$MFA_SSHD"
    if ! grep -q 'pam_google_authenticator' /etc/pam.d/sshd; then
      sed -i 's/^@include common-auth/# secbox-mfa: password auth replaced by TOTP\n# @include common-auth\nauth required pam_google_authenticator.so/' /etc/pam.d/sshd
    fi
  else
    sed -i 's/^AuthenticationMethods .*/AuthenticationMethods publickey/; s/^KbdInteractiveAuthentication .*/KbdInteractiveAuthentication no/' "$MFA_SSHD"
    sed -i '/^# secbox-mfa: password auth replaced by TOTP$/d; /^auth required pam_google_authenticator.so$/d; s/^# @include common-auth$/@include common-auth/' /etc/pam.d/sshd
  fi
  sshd -t || return 1
  systemctl restart ssh
  set_env SSH_MFA "$([[ $1 == on ]] && echo yes || echo no)"
  seal_create
}
cmd_mfa() {
  need_root mfa; load_env
  local u=$ADMIN_USER gf="/home/$ADMIN_USER/.google_authenticator"
  case ${1:-status} in
    enable)
      command -v google-authenticator >/dev/null || die "install first: apt install libpam-google-authenticator"
      if [[ ! -s $gf || ${2:-} == --new ]]; then
        local noconf=(); [[ -t 0 ]] || noconf=(-C)   # interactive: confirm a code from the app first
        sudo -u "$u" google-authenticator -t -d -f -r 3 -R 30 -w 3 -Q UTF8 -l "$u@$(host)" -i SecBox -s "$gf" "${noconf[@]}" \
          || die "could not create the authenticator secret"
        chmod 400 "$gf"
      else
        info "Using the existing authenticator secret in $gf (new one: sudo secbox mfa enable --new)"
      fi
      mfa_apply on || { mfa_apply off; die "SSH config test failed; MFA not enabled"; }
      systemctl stop secbox-mfa-revert.timer >/dev/null 2>&1 || true
      systemd-run --quiet --unit=secbox-mfa-revert --on-active=10min "$SELF" mfa disable
      cat <<EOF
==> SSH now requires your key AND a 6-digit code from your authenticator app.
    Scan the QR code above (or type the secret) into Google Authenticator, Microsoft
    Authenticator, 1Password, Bitwarden, etc. KEEP the emergency scratch codes.
    SAFETY NET: MFA switches itself off in 10 minutes unless you confirm.
    1. Open a NEW terminal:  ssh $u@$SERVER_ENDPOINT   (you will be asked for the code)
    2. If that works, run:   sudo secbox mfa confirm
EOF
      ;;
    confirm) systemctl stop secbox-mfa-revert.timer >/dev/null 2>&1 || true; info "MFA confirmed and permanent." ;;
    disable) systemctl stop secbox-mfa-revert.timer >/dev/null 2>&1 || true; mfa_apply off; info "SSH MFA disabled (key only)." ;;
    status)  mfa_on && echo "SSH MFA: ON (key + authenticator code)" || echo "SSH MFA: off (key only) — enable: sudo secbox mfa enable" ;;
    *) die "usage: secbox mfa enable|confirm|disable|status" ;;
  esac
}

# ----------------------------------------------------------------------------- monitoring
collect_issues() {
  local s pct
  for s in "${SERVICES[@]}"; do
    systemctl is-active --quiet "$s" && continue
    if [[ $s == auditd || $s == apparmor ]]; then
      echo "$s is not running"
      continue
    fi
    systemctl restart "$s" >/dev/null 2>&1 || true
    sleep 2
    if systemctl is-active --quiet "$s"; then echo "$s was down - auto-restarted"
    else echo "$s is DOWN (restart failed)"; fi
  done
  if ! nft list table inet secbox >/dev/null 2>&1; then
    nft -f "$NFT_CONF" >/dev/null 2>&1 && echo "firewall rules were missing - restored" \
      || echo "FIREWALL NOT LOADED"
  fi
  if [[ -z $(dig +short +time=3 +tries=1 @127.0.0.1 archive.ubuntu.com A 2>/dev/null) ]]; then
    echo "DNS resolver not answering"
  fi
  watchdog_timers
  fw_check
  peer_check
  runtime_check
  tamper_check
  pct=$(df --output=pcent / | tail -1 | tr -dc '0-9')
  (( pct >= 85 )) && echo "disk ${pct}% full"
  local mem; mem=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
  (( mem < 80 )) && echo "low memory: ${mem}MB available"
  return 0
}

cmd_health() {
  opts_only "--quiet" "$@"
  need_root health; load_env
  install -d -m 700 "$STATE_DIR"
  local now last
  now=$(collect_issues)
  last=$(cat "$STATE_DIR/health.last" 2>/dev/null || true)
  if [[ $now != "$last" ]]; then
    if [[ -n $now ]]; then
      notify "SecBox $(host): problem detected" high "rotating_light" "$now"
    elif [[ -n $last ]]; then
      notify "SecBox $(host): all systems normal" default "white_check_mark" "Recovered from: $last"
    fi
    printf '%s' "$now" >"$STATE_DIR/health.last"
  fi
  [[ ${1:-} == --quiet ]] || { [[ -n $now ]] && echo "$now" || echo "all checks passed"; }
}

cmd_daily() {
  opts_only "--quiet" "$@"
  need_root daily; load_env
  install -d -m 700 "$STATE_DIR"
  local report="" rc=0 summary prio=default now active=0 ts banned reboot

  # 1. file integrity
  summary=$(aide_check) || rc=$?
  case $rc in
    0) report+="Integrity: no unexpected file changes"$'\n' ;;
    1) if [[ /var/log/dpkg.log -nt /var/lib/aide/aide.db ]]; then
         report+="Integrity: files changed (security updates were installed — likely the cause)"$'\n'
       else
         report+="Integrity: FILES CHANGED WITHOUT ANY UPDATE — investigate!"$'\n'; prio=high
       fi
       report+="$summary"$'\n'"Review: sudo secbox aide-report | Accept: sudo secbox aide-accept"$'\n' ;;
    3) report+="Integrity: baseline still being built"$'\n' ;;
    *) report+="Integrity: AIDE check error"$'\n'; prio=high ;;
  esac

  # 1b. logs not tampered with (forward-secure sealing) + monitoring still switched on
  local jout jrc=0; jout=$(journal_verify) || jrc=$?
  case $jrc in
    0) report+="Logs: sealed journal verified (not edited)"$'\n' ;;
    3) ;;
    *) report+="Logs: SEALED JOURNAL VERIFICATION FAILED - logs may have been edited: $jout"$'\n'; prio=high ;;
  esac
  local pa; pa=$(patch_age_hours)
  (( pa >= E8_PATCH_HOURS )) && { report+="Patching: security updates pending ${pa}h (Essential Eight: ${E8_PATCH_HOURS}h) - run: sudo secbox update"$'\n'; prio=high; }
  local eol; eol=$(os_eol_days); [[ -n $eol ]] && (( eol < 90 )) && { report+="OS SUPPORT: ends in $eol days - plan: sudo do-release-upgrade"$'\n'; prio=high; }
  local ia; ia=$(inactive_admins); [[ -n $ia ]] && report+="Inactive admin account (45+ days): $ia"$'\n'
  local wd; wd=$(watchdog_timers)
  [[ -n $wd ]] && { report+="Watchdog: $wd"$'\n'; prio=high; }

  # 2. encrypted backup
  if cmd_backup --quiet; then report+="Backup: OK ($(ls -1 "$BACKUP_DIR"/*.gpg 2>/dev/null | wc -l) kept)"$'\n'
  else report+="Backup: FAILED"$'\n'; prio=high; fi

  # 3. activity
  now=$(date +%s)
  if ip link show wg0 >/dev/null 2>&1; then
    while read -r _ ts; do (( ts > 0 && now - ts < 86400 )) && active=$((active+1)); done < <(wg show wg0 latest-handshakes)
  fi
  report+="Devices active (24h): $active of $(ls -1 "$CLIENT_DIR"/*.conf 2>/dev/null | wc -l)"$'\n'
  banned=$(fail2ban-client status sshd 2>/dev/null | awk -F: '/Total banned/{gsub(/[ \t]/,"",$2); print $2}')
  report+="SSH attackers banned (total): ${banned:-0}"$'\n'
  report+="Blocklist: $(cat "$STATE_DIR/blocklist-count" 2>/dev/null || echo '?') domains"$'\n'
  local stale=""
  [[ $IPS_MODE != off ]] && ! t_ipsfresh && stale+="threat-intel rules "
  t_blfresh || stale+="DNS blocklist "
  [[ -x $VULN ]] && ! t_vfeeds && stale+="vulnerability data "
  if [[ -n $stale ]]; then
    report+="THREAT-INTEL STALE (auto-update may have failed): $stale"$'\n'
    notify "SecBox $(host): threat intelligence is out of date" high "warning,satellite" \
      "These feeds have not refreshed: $stale"$'\n' "Fix: sudo secbox ips update ; sudo secbox blocklist-update ; sudo secbox vulnscan run --refresh"
  fi
  if [[ $DOH_BLOCK == yes ]]; then
    cmd_doh_refresh --quiet >/dev/null 2>&1 || true
    report+="Encrypted-DNS providers blocked: $(cat "$DOH_DIR/learned4" "$DOH_DIR/learned6" 2>/dev/null | wc -l) learned addresses + fixed list"$'\n'
  fi
  if [[ ${SAFESEARCH:-on} == on ]]; then   # re-assert in case the include drifted, and confirm it's answering
    write_safesearch || report+="SafeSearch: config could not be applied — investigate"$'\n'
    if t_safesearch; then report+="SafeSearch: enforced (Google/Bing/DuckDuckGo; YouTube ${YOUTUBE_RESTRICT})"$'\n'
    else report+="SafeSearch: ENABLED BUT NOT ANSWERING — check unbound"$'\n'; prio=high; fi
  fi
  if [[ -x $VULN ]]; then   # security updates near/over their Essential Eight deadline (48h if exploited)
    "$VULN" feeds >/dev/null 2>&1 || true
    local due; due=$("$VULN" scan --pending-only 2>/dev/null | cut -f2 | head -8 || true)
    [[ -n $due ]] && { report+="SECURITY UPDATES OVERDUE / DUE SOON:"$'\n'"$due"$'\n'; prio=high; }
    if [[ -n $due && ${VULN_AUTOFIX:-off} == safe ]]; then   # don't wait for the weekly run
      cmd_vulnscan run --notify --quiet >/dev/null 2>&1 || true
      due=$("$VULN" scan --pending-only 2>/dev/null | cut -f2 | head -8 || true)
      report+="Auto-fix ran: $([[ -n $due ]] && echo "still due:"$'\n'"$due" || echo "all due updates installed")"$'\n'
    fi
    report+="Vulnerabilities (last weekly scan): $("$VULN" report --summary 2>/dev/null || echo 'no scan yet')"
    report+=$'\n'
  fi
  local byp; byp=$(dns_bypass_recent 24)
  [[ -n $byp ]] && { report+="DNS BYPASS (24h): $byp"$'\n'; prio=high; }
  local hj; hj=$(anomaly_recent 24 'possible browser hijacker')
  [[ -n $hj ]] && { report+="POSSIBLE BROWSER HIJACKER (24h): $hj  — check for rogue extensions / changed search engine; apply: sudo secbox lockdown <device>"$'\n'; prio=high; }
  reboot=no; [[ -f /var/run/reboot-required ]] && reboot=yes
  report+="Reboot pending: $reboot | Disk: $(df --output=pcent / | tail -1 | tr -d ' ') | Up: $(uptime -p | sed 's/^up //')"$'\n'
  [[ -f $STATE_DIR/lynis-score ]] && report+="Hardening score (Lynis): $(cat "$STATE_DIR/lynis-score")/100"$'\n'
  local issues; issues=$(cat "$STATE_DIR/health.last" 2>/dev/null || true)
  [[ -n $issues ]] && { report+="OPEN ISSUES: $issues"$'\n'; prio=high; }

  # 4. data flow summary
  report+="$(traffic_summary_line)"$'\n'
  retention_enforce || true

  echo "$report" >"$STATE_DIR/daily-last.txt"
  notify "SecBox $(host): daily security report" "$prio" "shield" "$report"
  email_report "SecBox $(host): daily security report" "$report" || true
  [[ ${1:-} == --quiet ]] || echo "$report"
}

cmd_audit() {
  opts_only "--notify" "$@"
  need_root audit; load_env
  command -v lynis >/dev/null || die "lynis not installed"
  info "Running Lynis security audit (1-3 minutes)..."
  nice -n 10 lynis audit system --quick --quiet --no-colors >/dev/null 2>&1 || true
  local score
  score=$(awk -F= '/^hardening_index=/{print $2}' /var/log/lynis-report.dat 2>/dev/null)
  [[ -n $score ]] || die "could not read Lynis report"
  echo "$score" >"$STATE_DIR/lynis-score"
  echo "Hardening index: $score/100"
  echo "Warnings:";    grep '^warning\[\]=' /var/log/lynis-report.dat | cut -d= -f2- | cut -d'|' -f1,2 | sed 's/^/  - /' || echo "  none"
  echo "Top suggestions (full list: /var/log/lynis-report.dat):"
  grep '^suggestion\[\]=' /var/log/lynis-report.dat | cut -d= -f2- | cut -d'|' -f2 | head -10 | sed 's/^/  - /' || true
  [[ ${1:-} == --notify ]] && notify "SecBox $(host): security audit" default "mag" "Lynis hardening index: $score/100"
  return 0
}

cmd_weekly() {
  need_root weekly; load_env
  cmd_blocklist_update --quiet || true
  [[ $IPS_MODE != off ]] && { ips_rules_update >/dev/null 2>&1 || notify "SecBox $(host): IPS rule update failed" default "warning" "Run: sudo secbox ips update"; }
  cmd_audit --notify >/dev/null 2>&1 || true
  cmd_backup_test >/dev/null 2>&1 || true
  if [[ ${BACKUP_EMAIL:-yes} == yes ]] && email_ready; then   # offsite copy (Essential Eight: backups stored separately)
    local nb; nb=$(ls -1t "$BACKUP_DIR"/secbox-*.gpg 2>/dev/null | head -1)
    [[ -n $nb ]] && { backup_email "$nb" || true; }
  fi
  cmd_e8 --notify >/dev/null 2>&1 || true
  email_report "SecBox $(host): weekly Essential Eight gateway check" "$(cmd_e8 2>&1 | sed 's/\x1b\[[0-9;]*m//g')" || true
  cmd_vulnscan run --notify --quiet || notify "SecBox $(host): vulnerability scan failed" default "warning" "Run: sudo secbox vulnscan run"
  if command -v debsums >/dev/null; then   # binaries that differ from what Ubuntu shipped
    local bad; bad=$(nice -n 15 debsums -c 2>/dev/null | head -20 || true)
    echo "$bad" >"$STATE_DIR/debsums-last.txt"
    [[ -n $bad ]] && notify "SecBox $(host): system programs modified" high "rotating_light" \
      "These installed program files no longer match Ubuntu's originals:"$'\n'"$bad"
  fi
  return 0
}

cmd_status() {
  need_root status; load_env
  local s st
  echo "SecBox ${SECBOX_VERSION:-} on $(host)  —  endpoint ${SERVER_ENDPOINT}:${WG_PORT}/udp"
  echo "(c) 2026 tj1510766-sketch. Source-available, install-and-run only; see LICENSE."
  echo
  echo "Services:"
  for s in "${SERVICES[@]}"; do
    st=$(systemctl is-active "$s" 2>/dev/null || true)
    printf '  %-16s %s\n' "$s" "$st"
  done
  echo
  echo "Protection:"
  printf '  %-28s %s\n' "SSH open to internet:" "$SSH_PUBLIC"
  printf '  %-28s %s\n' "Device isolation:" "$CLIENT_ISOLATION"
  printf '  %-28s %s\n' "Privacy level:" "$PRIVACY_LEVEL"
  printf '  %-28s %s\n' "Intrusion prevention:" "$IPS_MODE"
  printf '  %-28s %s\n' "Encrypted-DNS bypass block:" "$DOH_BLOCK$([[ $DOH_BLOCK == yes ]] && echo " ($(cat "$DOH_DIR/learned4" "$DOH_DIR/learned6" 2>/dev/null | wc -l) provider addresses learned, refreshed $(cat "$DOH_DIR/last-refresh" 2>/dev/null || echo never))")"
  printf '  %-28s %s\n' "Enforced SafeSearch:" "${SAFESEARCH:-on}$([[ ${SAFESEARCH:-on} == on ]] && echo " (Google, Bing, DuckDuckGo; YouTube: $YOUTUBE_RESTRICT) — search engines only, at the DNS")"
  printf '  %-28s %s\n' "Vulnerabilities:" "$([[ -x $VULN ]] && "$VULN" report --summary 2>/dev/null || echo 'no scan yet: sudo secbox vulnscan run')"
  printf '  %-28s %s\n' "Data kept (device activity):" "activity logs ${DATA_RETENTION_DAYS:-1} day(s), then auto-deleted; upload baseline ${UPLOAD_BASELINE_DAYS:-14} day(s) of byte totals only  (DNS logging: $DNS_LOGGING; no new-destination tracking)"
  printf '  %-28s %s\n' "Vulnerability auto-fix:" "$(vuln_autofix_state)"
  printf '  %-28s %s\n' "Gap assessments:" "$(ls "$GAP_DIR"/*/meta >/dev/null 2>&1 && echo "$(ls -1d "$GAP_DIR"/*/ 2>/dev/null | wc -l) client(s)  (secbox gap list)" || echo none)"
  printf '  %-28s %s\n' "Email reports:" "$(email_ready && echo "on -> $RESEND_TO (last: $(cat "$STATE_DIR/email-last" 2>/dev/null || echo 'none yet'); offsite backup weekly: ${BACKUP_EMAIL:-yes})" || echo off)"
  printf '  %-28s %s\n' "DNS bypass alerts (7 days):" "$(b=$(dns_bypass_recent 168 || true); echo "${b:-none}")"
  printf '  %-28s %s\n' "Upload alert threshold:" "${UPLOAD_ALERT_MB} MB/hour (auto-quarantine: $AUTO_QUARANTINE)"
  printf '  %-28s %s\n' "Quarantined devices:" "${QUARANTINE:-none}"
  printf '  %-28s %s\n' "Blocked domains:" "$(cat "$STATE_DIR/blocklist-count" 2>/dev/null || echo '?')"
  printf '  %-28s %s\n' "SSH bans (current):" "$(fail2ban-client status sshd 2>/dev/null | awk -F: '/Currently banned/{gsub(/[ \t]/,"",$2);print $2}')"
  printf '  %-28s %s\n' "Phone alerts:" "$([[ -n $NTFY_TOPIC ]] && echo "on (topic: $NTFY_TOPIC)" || echo off)"
  printf '  %-28s %s\n' "Lynis hardening index:" "$(cat "$STATE_DIR/lynis-score" 2>/dev/null || echo 'not run yet: sudo secbox audit')"
  printf '  %-28s %s\n' "Last backup:" "$(ls -1t "$BACKUP_DIR"/*.gpg 2>/dev/null | head -1 | xargs -r basename || echo none)"
  printf '  %-28s %s\n' "Health:" "$(cat "$STATE_DIR/health.last" 2>/dev/null | tr '\n' ';' || true)"
  echo
  cmd_list
}

cmd_test_alert() {
  need_root test-alert; load_env
  [[ -n $NTFY_TOPIC ]] || die "alerts are not configured (NTFY_TOPIC empty in $ENV_FILE)"
  notify "SecBox $(host): test alert" default "bell" "If you can read this on your phone, alerts work."
  info "Test alert sent to ${NTFY_SERVER%/}/$NTFY_TOPIC"
}

cmd_help() {
  cat <<'EOF'
secbox — manage your SecBox security gateway (run with sudo)

DEVICES
  add <name>              Add a device and show its QR code (phones scan it)
  show <name>             Print a device's config (paste/import on computers & routers)
  qr <name> [--png]       Show the QR code again (or save a PNG to your home folder)
  export <name>           Copy a device's .conf to your home folder for download
  forget-key <name>       Wipe the device's private key from the server after import
  remove <name>           Revoke a device instantly (lost/stolen device)
  list                    Devices, VPN IPs, last seen, traffic

PROTECTION
  status                  Overview of every protection layer
  firewall                Re-apply the firewall from settings
  ssh-vpn-only on|confirm|off   Close SSH to the internet (10-minute auto-undo safety net)
  isolation on|off        Block/allow VPN devices talking to each other
  blocklist-update        Refresh malware/ad/tracker DNS blocklists now
  doh-refresh             Re-learn encrypted-DNS (DoH) provider addresses and block them (runs daily)
  lockdown [device]       Build a browser-hardening pack (SafeSearch, no browser DoH, extension &
                          search-engine lock) for Windows/Mac; lockdown verify|windows|mac for one part
  allow <domain>          Never block this domain
  block <domain>          Always block this domain

MONITORING & RECOVERY
  health                  Run health checks (auto every 15 min)
  daily                   Integrity check + backup + phone report (auto daily)
  audit                   Lynis security audit with hardening score
  aide-report             Show the last file-integrity report
  aide-accept             Accept current files as the trusted baseline
  backup [--export]       Encrypted backup now (--export copies it to your home folder)
  test-alert              Send a test notification to your phone
  events                  Security events: logins, bans, sudo use, file changes

DATA FLOW & LEAK PREVENTION
  traffic [device] [hours]   What each device sends out, to where, and what was blocked
  forget <device>|--all   Delete stored activity for a device (or all devices) now
  purge-logs [--all]      Wipe connection/DNS logs now (--all also wipes the system journal)
  quarantine <device>     Cut a device's internet instantly (suspected leak/infection)
  release <device>        Restore a quarantined device
  privacy [standard|strict|max]   Tracker/telemetry blocking level
  ips [status|alerts|sources|update|ips|ids|off]   Intrusion prevention (Suricata)
  threatintel             Show every threat-intel feed and when it last updated
  set <KEY> <value>       UPLOAD_ALERT_MB, AUTO_QUARANTINE, DOH_BLOCK, DNS_LOGGING, DATA_RETENTION_DAYS,
                          SMTP_BLOCK, MODULE_LOCK, VULN_AUTOFIX, BACKUP_EMAIL, RESEND_TO, RESEND_FROM

SELF-PROTECTION
  tamper-check            Check for tampering (keys, cron, startup, SUID, root accounts, VPN peers)
  seal                    Accept the current state as trusted (after YOUR OWN changes)
  set MODULE_LOCK yes     Lock kernel module loading after boot (rootkit protection)

ESSENTIAL EIGHT (ACSC)
  e8                      Essential Eight compliance report for this gateway
  vulnscan [run|report [--export]|fix <id>|--severity S|--all-safe [--dry-run]|confirm|history|keys|autofix on|off|status]
                          Vulnerability finder for THIS server (CVEs, updates, kernel, SSH, accounts, files)
  email status|key|test   Email reports through Resend (set RESEND_TO first)
  e8-assess ...           Business Essential Eight assessment (easiest: sudo secbox panel)
  gap ...                 Paid Essential Eight gap assessment for clients (form + signed report)
  mfa enable|status       SSH multi-factor: key + authenticator code (auto-reverts unless confirmed)
  backup-test             Prove the newest backup restores (also runs weekly)

QA, UPDATES & RECOVERY
  panel                   Open the menu-driven control panel
  selftest                Run the full QA self-test (PASS/FAIL per protection)
  update [--yes]          Install updates with QA: test -> backup -> update -> re-test
  backups                 List encrypted backups
  restore [file]          Restore settings from a backup (latest if none given)
EOF
}

# ----------------------------------------------------------------------------- data flow: per-device accounting
TRAFFIC_DIR="$STATE_DIR/traffic"
MB=1048576

# Hourly: sample WireGuard per-device counters, detect unusual uploads, process IPS alerts
# Data minimisation: SecBox keeps per-device activity (connection/DNS logs) only long enough
# for its own alerts and reports (DATA_RETENTION_DAYS, default 1), then deletes it. This runs
# hourly (cheap) and from the daily job. Essential Eight audit (auditd) and tamper evidence are
# separate and keep their own retention.
apply_journald_retention() { # cap the system journal (holds the DNS query log) to the retention window
  local days=${DATA_RETENTION_DAYS:-1} d=/etc/systemd/journald.conf.d/secbox.conf
  [[ $days =~ ^[0-9]+$ ]] || days=1
  [[ -d ${d%/*} ]] || install -d "${d%/*}"
  printf '[Journal]\nStorage=persistent\nSystemMaxUse=200M\nMaxRetentionSec=%sday\nCompress=yes\nForwardToSyslog=yes\nSplitMode=none\n' "$days" >"$d"
  systemctl restart systemd-journald 2>/dev/null || true
}

forget_device() { # name -> delete this device's stored activity (counts, stamps)
  local name=$1 f
  for f in "$TRAFFIC_DIR/$name.csv" "$TRAFFIC_DIR/$name.seen"; do
    [[ -e $f ]] && { shred -u "$f" 2>/dev/null || rm -f "$f"; }
  done
  rm -f "$TRAFFIC_DIR/$name".bypass-* 2>/dev/null || true
  [[ -f $TRAFFIC_DIR/anomalies.log ]] && { grep -v " $name: " "$TRAFFIC_DIR/anomalies.log" >"$TRAFFIC_DIR/anomalies.log.t" 2>/dev/null && mv "$TRAFFIC_DIR/anomalies.log.t" "$TRAFFIC_DIR/anomalies.log" || true; }
}

cmd_forget() {
  need_root forget; load_env; install -d -m 700 "$TRAFFIC_DIR"
  local who=${1:-}
  [[ -n $who ]] || die "usage: secbox forget <device> | --all   (deletes stored activity for a device, or all)"
  with_lock
  if [[ $who == --all ]]; then
    local f name
    for f in "$CLIENT_DIR"/*.conf; do [[ -e $f ]] || continue; forget_device "$(basename "$f" .conf)"; done
    rm -f "$TRAFFIC_DIR"/*.seen "$TRAFFIC_DIR"/*.bypass-* 2>/dev/null || true
    : >"$TRAFFIC_DIR/anomalies.log" 2>/dev/null || true
    vuln_log "activity data wiped for all devices"; info "Deleted stored activity for all devices."
  else
    valid_name "$who"; forget_device "$who"
    vuln_log "activity data wiped: $who"; info "Deleted stored activity for '$who'."
  fi
}

cmd_purgelogs() {
  need_root purge-logs; load_env
  local all=${1:-}
  [[ -z $all || $all == --all ]] || die "usage: secbox purge-logs [--all]"
  with_lock
  # connection/TLS logs
  : >/var/log/suricata/eve.json 2>/dev/null || true
  : >/var/log/suricata/fast.log 2>/dev/null || true
  find /var/log/suricata -maxdepth 1 -type f \( -name 'eve.json.*' -o -name 'fast.log.*' -o -name 'stats.log*' \) -delete 2>/dev/null || true
  systemctl kill -s HUP secbox-ips.service 2>/dev/null || true
  # the DNS query log lives in the journal
  if [[ $all == --all ]]; then
    journalctl --rotate >/dev/null 2>&1 || true; journalctl --vacuum-time=1s >/dev/null 2>&1 || true
    echo "Wiped connection logs AND the whole system journal (this also clears SSH-login and event history; the audit log is kept)."
  else
    journalctl --vacuum-time="${DATA_RETENTION_DAYS:-1}d" >/dev/null 2>&1 || true
    echo "Wiped connection logs; DNS query log trimmed to the retention window. (--all also wipes the system journal.)"
  fi
  vuln_log "activity logs purged${all:+ (all)}"
}

retention_enforce() {
  local days=${DATA_RETENTION_DAYS:-1} rows
  [[ $days =~ ^[0-9]+$ ]] || days=1
  # Suricata connection/TLS log: delete rotated copies past the window (current file is size+daily capped)
  find /var/log/suricata -maxdepth 1 -type f \( -name 'eve.json.*' -o -name 'fast.log.*' -o -name 'stats.log*' \)     -mtime +"$days" -delete 2>/dev/null || true
  # The system journal holds the DNS query log (every domain each device visits): expire it to the window
  journalctl --vacuum-time="${days}d" >/dev/null 2>&1 || true
  # Per-device hourly byte counts hold upload/download totals only (no destinations), so they are
  # kept for the upload-anomaly baseline window (UPLOAD_BASELINE_DAYS), independent of the activity-log
  # retention above. Trim to that window.
  local bdays=${UPLOAD_BASELINE_DAYS:-14}; [[ $bdays =~ ^[0-9]+$ ]] || bdays=14
  rows=$(( bdays * 24 )); (( rows < 24 )) && rows=24
  local f
  for f in "$TRAFFIC_DIR"/*.csv; do
    [[ -e $f ]] || continue
    (( $(wc -l <"$f") > rows )) && { tail -n "$rows" "$f" >"$f.t" && mv "$f.t" "$f"; }
  done
  # bypass alert stamps and any leftover destination-history files
  find "$TRAFFIC_DIR" -maxdepth 1 -type f \( -name '*.bypass-*' -mtime +1 -o -name '*.seen' \) -delete 2>/dev/null || true
  gap_retention || true
}

gap_retention() {  # delete a client's answers/evidence GAP_RETENTION_DAYS after the report (signed PDFs + ledger kept)
  local days=${GAP_RETENTION_DAYS:-90} c fin now; now=$(date -u +%s)
  [[ $days =~ ^[0-9]+$ ]] || days=90
  for c in "$GAP_DIR"/*/; do
    [[ -f $c/meta ]] || continue; c=$(basename "$c")
    [[ $(gap_meta_get "$c" status) == finalised ]] || continue
    [[ $(gap_meta_get "$c" keep) == yes ]] && continue
    [[ $(gap_meta_get "$c" purged) == yes ]] && continue
    fin=$(gap_meta_get "$c" finalised_at); [[ $fin =~ ^[0-9]+$ ]] || continue
    (( now - fin > days*86400 )) || continue
    find "$GAP_DIR/$c/e8" "$GAP_DIR/$c/evidence" "$GAP_DIR/$c/incoming" "$GAP_DIR/$c/spool" -type f -exec shred -u {} + 2>/dev/null || true
    rm -rf "$GAP_DIR/$c/e8" "$GAP_DIR/$c/evidence" "$GAP_DIR/$c/incoming" "$GAP_DIR/$c/spool" "$GAP_DIR/$c/session" "$GAP_DIR/$c/.token" "$GAP_DIR/$c/adjust.tsv" "$GAP_DIR/$c/evidence.tsv" 2>/dev/null || true
    gap_meta_set "$c" purged yes
    logger -t secbox "gap: answers for '$c' auto-deleted after ${days}d (signed report kept)" || true
  done
}

cmd_flowguard() {
  need_root flowguard; load_env
  install -d -m 700 "$TRAFFIC_DIR"
  local now pub rx tx name lrx ltx up down thr avg n f
  now=$(date +%s); thr=$(( UPLOAD_ALERT_MB * MB ))
  declare -A NAME
  for f in "$CLIENT_DIR"/*.conf; do
    [[ -e $f ]] || continue
    name=$(basename "$f" .conf); pub=$(peer_field "$name" PublicKey)
    [[ -n $pub ]] && NAME[$pub]=$name
  done
  ip link show wg0 >/dev/null 2>&1 || return 0
  while read -r pub rx tx; do
    name=${NAME[$pub]:-}; [[ -n $name ]] || continue
    if [[ ! -f $TRAFFIC_DIR/$name.last ]]; then echo "$rx $tx" >"$TRAFFIC_DIR/$name.last"; continue; fi
    read -r lrx ltx <"$TRAFFIC_DIR/$name.last"
    (( rx < lrx )) && lrx=0; (( tx < ltx )) && ltx=0          # counters reset (reboot/restart)
    up=$(( rx - lrx )); down=$(( tx - ltx ))
    echo "$rx $tx" >"$TRAFFIC_DIR/$name.last"
    # rolling hourly average upload over the baseline window BEFORE adding this sample
    local base_rows=$(( ${UPLOAD_BASELINE_DAYS:-14} * 24 )); (( base_rows < 24 )) && base_rows=24
    avg=$( { tail -n "$base_rows" "$TRAFFIC_DIR/$name.csv" 2>/dev/null || true; } | awk -F, '{s+=$2; n++} END{print (n? int(s/n) : 0)}')
    echo "$now,$up,$down" >>"$TRAFFIC_DIR/$name.csv"
    n=$(wc -l <"$TRAFFIC_DIR/$name.csv")
    local keep=$base_rows
    (( n > keep )) && { tail -n "$keep" "$TRAFFIC_DIR/$name.csv" >"$TRAFFIC_DIR/$name.csv.t"; mv "$TRAFFIC_DIR/$name.csv.t" "$TRAFFIC_DIR/$name.csv"; }

    local reason=""
    (( up > thr )) && reason="uploaded $(( up / MB )) MB in the last hour (limit ${UPLOAD_ALERT_MB} MB)"
    if [[ -z $reason ]] && (( up > 50 * MB && avg > 0 && up > 8 * avg )); then
      reason="uploaded $(( up / MB )) MB — $(( up / avg ))x its normal hourly amount"
    fi
    if [[ -n $reason ]]; then
      logger -t secbox "upload anomaly: $name $reason" || true
      echo "$(date '+%F %H:%M') $name: $reason" >>"$TRAFFIC_DIR/anomalies.log"
      if [[ $AUTO_QUARANTINE == yes ]] && ! grep -qw "$name" <<<"${QUARANTINE//,/ }"; then
        quarantine_set "$name" on
        notify "SecBox $(host): $name QUARANTINED" urgent "rotating_light,lock" \
          "Possible data leak: $name $reason. Its internet access is cut. Check it, then release: sudo secbox release $name"
      else
        notify "SecBox $(host): unusual upload from $name" high "warning,outbox_tray" \
          "$name $reason. Check: sudo secbox traffic $name   Cut it off: sudo secbox quarantine $name"
      fi
    fi
  done < <(wg show wg0 transfer)
  dns_tunnel_scan || true
  dns_bypass_scan || true
  ips_alert_scan || true
  hijacker_scan || true
  retention_enforce || true
  gap_reap || true
}

# DNS bypass: a device that resolves names somewhere other than SecBox escapes the filter
# (e.g. a browser set to "secure DNS: Cloudflare"). Three signs, checked every hour:
#  1. it tried to reach a known encrypted-DNS address (the firewall blocked and logged it)
#  2. the IPS saw it open TLS to an encrypted-DNS name, i.e. the block MISSED an address
#  3. it moved real traffic but hardly any of its lookups reached SecBox
# Each sign alerts once per device, then waits DNS_BYPASS_REPEAT_H hours.
DNS_BYPASS_MB=${DNS_BYPASS_MB:-5}                    # traffic in the hour that should come with lookups
DNS_BYPASS_MIN_LOOKUPS=${DNS_BYPASS_MIN_LOOKUPS:-5}  # fewer lookups than this = suspicious
DNS_BYPASS_REPEAT_H=${DNS_BYPASS_REPEAT_H:-6}
DNS_HIDDEN_MIN_NAMES=${DNS_HIDDEN_MIN_NAMES:-30}     # server names needed before judging
DNS_HIDDEN_PCT=${DNS_HIDDEN_PCT:-30}                 # under this % looked up via SecBox = hidden lookups
bypass_alert() { # device sign priority message
  local stamp="$TRAFFIC_DIR/$1.bypass-$2" now; now=$(date +%s)
  if [[ -f $stamp ]] && (( now - $(cat "$stamp") < DNS_BYPASS_REPEAT_H * 3600 )); then return 0; fi
  echo "$now" >"$stamp"
  logger -t secbox "dns bypass: $1 $4" || true
  echo "$(date '+%F %H:%M') $1: dns bypass: $4" >>"$TRAFFIC_DIR/anomalies.log"
  notify "SecBox $(host): $1 is bypassing SecBox DNS" "$3" "warning,mag" \
    "$1 $4"$'\n'"On that device, set the browser's 'secure DNS' / 'DNS over HTTPS' to off or automatic. Details: sudo secbox traffic $1"
}
dns_bypass_recent() { # hours -> "pc(2) phone(1)" from the anomaly log, or nothing
  local cut; cut=$(date -d "-$1 hours" '+%F %H:%M')
  awk -v c="$cut" '$0 >= c && / dns bypass: / {sub(/:$/, "", $3); n[$3]++} END {for (d in n) printf "%s(%d) ", d, n[d]}' \
    "$TRAFFIC_DIR/anomalies.log" 2>/dev/null | sed 's/ $//'
}
anomaly_recent() { # hours pattern -> "device(n) device(n)" from the anomaly log in that window
  local cut; cut=$(date -d "-$1 hours" '+%F %H:%M')
  awk -v c="$cut" -v p="$2" 'index($0,p) && $0 >= c {sub(/:$/, "", $3); n[$3]++} END {for (d in n) printf "%s(%d) ", d, n[d]}' \
    "$TRAFFIC_DIR/anomalies.log" 2>/dev/null | sed 's/ $//'
}
is_doh_name() { # sni -> true if it is (under) a DoH provider name
  local z; for z in $(doh_zones); do [[ $1 == "$z" || $1 == *".$z" ]] && return 0; done; return 1; }
dns_bypass_scan() {
  install -d -m 700 "$TRAFFIC_DIR"
  local f name ip cnt sni now since last ts up down mb
  declare -A DEV BLK LOOK SEEN
  for f in "$CLIENT_DIR"/*.conf; do
    [[ -e $f ]] || continue
    name=$(basename "$f" .conf); ip=$(dev_ip4 "$name"); [[ -n $ip ]] && DEV[$ip]=$name
    ip=$(dev_ip6 "$name"); [[ -n $ip ]] && DEV[$ip]=$name
  done
  (( ${#DEV[@]} )) || return 0
  # 1. blocked attempts: by address (firewall log) and by server name (IPS rules sid 9200xxx)
  while read -r cnt ip; do [[ -n ${DEV[$ip]:-} ]] && BLK[$ip]=$cnt; done < <(
    { journalctl -q -k --since -1h -o cat 2>/dev/null | grep -F 'secbox-doh: ' | grep -oE ' SRC=[0-9a-f.:]+' | cut -d= -f2 || true
      if [[ $IPS_MODE != off && -f $EVE ]]; then
        { tail -n 200000 "$EVE" || true; } | jq -Rr --arg s "$(date -u -d '-1 hour' '+%Y-%m-%dT%H:%M:%S')" 'fromjson?
          | select(.event_type=="alert" and .timestamp >= $s and .alert.signature_id >= '"$IPS_DOH_SID"' and .alert.signature_id < '"$((IPS_DOH_SID+1000))"') | .src_ip' 2>/dev/null || true
      fi; } | sort | uniq -c || true)
  for ip in "${!BLK[@]}"; do
    bypass_alert "${DEV[$ip]}" blocked default \
      "tried to use encrypted DNS ${BLK[$ip]} time(s) in the last hour. SecBox blocked it, so the device falls back to SecBox DNS — but an app or browser on it is set to bypass the filter."
  done
  # 2. encrypted DNS that got through (TLS to a provider name, seen by the IPS)
  if [[ $IPS_MODE != off && -f $EVE ]]; then
    since=$(date -u -d '-1 hour' '+%Y-%m-%dT%H:%M:%S')
    while read -r ip sni; do
      [[ -n ${DEV[$ip]:-} && -z ${SEEN[$ip]:-} ]] || continue
      is_doh_name "$sni" || continue
      SEEN[$ip]=1
      bypass_alert "${DEV[$ip]}" leaked high \
        "connected to encrypted DNS ($sni) and it was NOT blocked: its lookups are skipping SecBox's filter. Run: sudo secbox doh-refresh  (then check: sudo secbox selftest)"
    done < <({ tail -n 200000 "$EVE" || true; } | jq -Rrs --arg s "$since" '
               [split("\n")[] | fromjson? | select(.timestamp >= $s)] as $ev
               | ([$ev[] | select(.event_type=="alert" and .alert.action=="blocked") | .flow_id] | map({key: tostring, value: 1}) | from_entries) as $dropped
               | $ev[] | select(.event_type=="tls" and (.tls.sni // "") != "" and ($dropped[.flow_id|tostring] | not))
               | "\(.src_ip) \(.tls.sni | ascii_downcase)"' 2>/dev/null | sort -u || true)
  fi
  [[ $DNS_LOGGING == yes ]] || return 0
  # 3. hidden lookups: the device opens encrypted connections to many server names it never
  #    asked SecBox for (e.g. an antivirus "secure DNS" or a resolver SecBox doesn't know yet).
  #    Names from the last 6h vs SecBox lookups from the last 24h (covers DNS caching).
  if [[ $IPS_MODE != off && -f $EVE ]]; then
    local looked sn nm hit pct tot
    since=$(date -u -d '-6 hours' '+%Y-%m-%dT%H:%M:%S')
    looked=$(journalctl -q -u unbound --since -24h -o cat 2>/dev/null | awk '$2=="info:" && NF>=5 {print $3, tolower($4)}' | sed 's/\.$//' | sort -u || true)
    declare -A SNIS
    while read -r ip sn; do [[ -n ${DEV[$ip]:-} ]] && SNIS[${DEV[$ip]}]+="$sn "; done < <({ tail -n 300000 "$EVE" || true; } |
      jq -Rr --arg s "$since" 'fromjson? | select(.event_type=="tls" and .timestamp >= $s and (.tls.sni // "") != "") | "\(.src_ip) \(.tls.sni | ascii_downcase)"' 2>/dev/null | sort -u || true)
    local mine
    for name in "${!SNIS[@]}"; do
      mine=$(awk -v a="$(dev_ip4 "$name")" -v b="$(dev_ip6 "$name")" '$1==a || ($1==b && b!="") {print $2}' <<<"$looked" | sort -u)
      tot=0; hit=0
      for nm in $(printf '%s\n' ${SNIS[$name]} | sort -u); do
        tot=$((tot+1)); has -xF "$nm" <<<"$mine" && hit=$((hit+1))
      done
      (( tot >= DNS_HIDDEN_MIN_NAMES )) || continue
      pct=$(( hit * 100 / tot ))
      (( pct < DNS_HIDDEN_PCT )) && bypass_alert "$name" hidden high \
        "connected to $tot server names in the last 6 hours but looked up only $hit of them ($pct%) through SecBox. Something on it (antivirus 'secure DNS', a browser setting or another VPN) is resolving names privately. Check: sudo secbox traffic $name 6"
    done
  fi
  # 4. traffic without lookups
  while read -r cnt ip; do LOOK[$ip]=$cnt; done < <(
    journalctl -q -u unbound --since -1h -o cat 2>/dev/null |
      grep -oE 'info: ([0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9a-f]*:[0-9a-f:]+) ' | awk '{print $2}' | sort | uniq -c || true)
  now=$(date +%s)
  for ip in "${!DEV[@]}"; do
    [[ $ip == *:* ]] && continue                       # one check per device (IPv4 key)
    name=${DEV[$ip]}; last=$(tail -n 1 "$TRAFFIC_DIR/$name.csv" 2>/dev/null) || continue
    IFS=, read -r ts up down <<<"$last"
    [[ -n $ts ]] && (( now - ts < 7200 )) || continue  # needs a fresh hourly sample
    mb=$(( (up + down) / MB ))
    cnt=$(( ${LOOK[$ip]:-0} + ${LOOK[$(dev_ip6 "$name")]:-0} ))
    if (( mb >= DNS_BYPASS_MB && cnt < DNS_BYPASS_MIN_LOOKUPS )); then
      bypass_alert "$name" nolookups high \
        "moved ${mb} MB in the last hour but only $cnt DNS lookup(s) reached SecBox. It is probably resolving names somewhere else, outside SecBox's filter."
    fi
  done
  return 0
}

# DNS tunnelling: malware/exfiltration tools hide data in long random sub-domain lookups
# (e.g. 4f1c9a...e2.17.evil.com). Flag a device that, within the last hour, looked up many
# distinct names under one domain whose first label is long and random-looking.
DNS_TUNNEL_NAMES=${DNS_TUNNEL_NAMES:-100}   # distinct long names per domain per hour
dns_tunnel_scan() {
  [[ $DNS_LOGGING == yes ]] || return 0
  local f name ip line dom cnt
  declare -A DEV
  for f in "$CLIENT_DIR"/*.conf; do
    [[ -e $f ]] || continue
    name=$(basename "$f" .conf); ip=$(dev_ip4 "$name"); [[ -n $ip ]] && DEV[$ip]=$name
    ip=$(dev_ip6 "$name"); [[ -n $ip ]] && DEV[$ip]=$name
  done
  install -d -m 700 "$TRAFFIC_DIR"
  while read -r ip dom cnt; do
    name=${DEV[$ip]:-$ip}
    grep -qF "$(date '+%F %H') $name: dns tunnel $dom" "$TRAFFIC_DIR/anomalies.log" 2>/dev/null && continue   # once per hour
    line="dns tunnel $dom: $cnt random-looking look-ups in the last hour (possible data exfiltration or malware command channel)"
    logger -t secbox "dns anomaly: $name $line" || true
    echo "$(date '+%F %H:%M') $name: $line" >>"$TRAFFIC_DIR/anomalies.log"
    echo "$name: $line"
    if [[ $AUTO_QUARANTINE == yes ]] && ! grep -qw "$name" <<<"${QUARANTINE//,/ }" && [[ -f $CLIENT_DIR/$name.conf ]]; then
      quarantine_set "$name" on
      notify "SecBox $(host): $name QUARANTINED" urgent "rotating_light,lock" \
        "Possible DNS tunnelling: $name made $cnt random-looking look-ups under $dom. Its internet access is cut. Check it, then: sudo secbox release $name"
    else
      notify "SecBox $(host): possible DNS tunnelling from $name" high "warning,detective" \
        "$name made $cnt random-looking look-ups under $dom in the last hour. Block the domain: sudo secbox block $dom   Cut the device off: sudo secbox quarantine $name"
    fi
  done < <(dns_queries 1 | awk -v min="$DNS_TUNNEL_NAMES" '
      { ip=$1; q=$2; n=split(q, p, ".")
        if (n < 3 || length(p[1]) < 20 || p[1] !~ /[0-9]/) next
        dom = (n>=3 && p[n-1] ~ /^(com|net|org|gov|edu|co|ac)$/ && length(p[n])==2 && n>=4) ? p[n-2]"."p[n-1]"."p[n] : p[n-1]"."p[n]
        k = ip SUBSEP dom; if (!((k, q) in seen)) { seen[k, q]=1; c[k]++ } }
      END { for (k in c) if (c[k] >= min) { split(k, a, SUBSEP); print a[1], a[2], c[k] } }')
}

sum_traffic() { # device hours -> "upbytes downbytes peakup"
  awk -F, -v since=$(( $(date +%s) - $2 * 3600 )) \
    '$1>=since {u+=$2; d+=$3; if ($2>p) p=$2} END{printf "%d %d %d\n", u, d, p}' \
    "$TRAFFIC_DIR/$1.csv" 2>/dev/null || echo "0 0 0"
}
hb() { numfmt --to=iec --suffix=B "${1:-0}" 2>/dev/null || echo "${1:-0}B"; }

# DNS activity from the resolver log: "<ip> <qname>" lines and blocked "<ip> <qname>"
dns_queries() { # hours [ip]
  [[ $DNS_LOGGING == yes ]] || return 0
  journalctl -q -u unbound --since "-$1h" -o cat --no-pager 2>/dev/null \
    | awk -v want="${2:-}" '
        /info: / {
          for (i=1;i<=NF;i++) if ($i=="info:") break
          ip=$(i+1); q=$(i+2)
          if (ip ~ /^(10\.|fd)/ && q ~ /\.$/ && (want=="" || ip==want)) { sub(/\.$/,"",q); print ip, tolower(q) }
        }' || true
}
dns_blocked() { # hours [ip]
  journalctl -q -u unbound --since "-$1h" -o cat --no-pager 2>/dev/null \
    | awk -v want="${2:-}" '
        /always_nxdomain|always_refuse|always_null/ {
          for (i=1;i<=NF;i++) if ($i ~ /@[0-9]+$/) { split($i,a,"@"); ip=a[1]; q=$(i+1); break }
          if (ip ~ /^(10\.|fd)/ && (want=="" || ip==want)) { sub(/\.$/,"",q); print ip, tolower(q) }
        }' || true
}
base_domain() { awk '{n=split($0,p,"."); if (n>=3 && (p[n-1] ~ /^(com|net|org|gov|edu|co|ac)$/) && length(p[n])==2) print p[n-2]"."p[n-1]"."p[n]; else if (n>=2) print p[n-1]"."p[n]; else print $0}'; }

traffic_summary_line() {
  local f name up down peak total_up=0 top="" topv=0
  for f in "$CLIENT_DIR"/*.conf; do
    [[ -e $f ]] || continue
    name=$(basename "$f" .conf)
    read -r up down peak < <(sum_traffic "$name" 24)
    total_up=$(( total_up + up ))
    (( up > topv )) && { topv=$up; top=$name; }
  done
  local anomalies; anomalies=$(grep -c "^$(date '+%F')" "$TRAFFIC_DIR/anomalies.log" 2>/dev/null || true)
  echo "Uploads (24h): $(hb $total_up) total${top:+, most from $top ($(hb $topv))} | upload alerts today: ${anomalies:-0} | quarantined: ${QUARANTINE:-none}"
}


cmd_traffic() {
  need_root traffic; load_env
  local dev=${1:-} hours=${2:-24} f name up down peak ip q b a
  [[ $hours =~ ^[0-9]+$ ]] || die "hours must be a number"
  if [[ -z $dev ]]; then
    echo "DATA LEAVING YOUR DEVICES — last ${hours}h   (upload = data sent out by the device)"
    echo
    printf '%-18s %10s %10s %12s %9s %9s %8s %s\n' DEVICE UPLOAD DOWNLOAD "PEAK UP/HR" LOOKUPS BLOCKED IPS STATE
    local tq tb ta; tq=$(mktemp); tb=$(mktemp); ta=$(mktemp)
    dns_queries "$hours" >"$tq"; dns_blocked "$hours" >"$tb"; ips_alerts "$hours" >"$ta"
    for f in "$CLIENT_DIR"/*.conf; do
      [[ -e $f ]] || continue
      name=$(basename "$f" .conf); ip=$(dev_ip4 "$name")
      read -r up down peak < <(sum_traffic "$name" "$hours")
      q=$(awk -v i="$ip" '$1==i' "$tq" | wc -l); b=$(awk -v i="$ip" '$1==i' "$tb" | wc -l)
      a=$(awk -v i="$ip" '$4==i || $6 ~ "^"i":"' "$ta" | wc -l)
      local st=ok; grep -qw "$name" <<<"${QUARANTINE//,/ }" && st=QUARANTINED
      printf '%-18s %10s %10s %12s %9s %9s %8s %s\n' "$name" "$(hb "$up")" "$(hb "$down")" "$(hb "$peak")" "$q" "$b" "$a" "$st"
    done
    rm -f "$tq" "$tb" "$ta"
    echo
    echo "Upload alerts (last 10):"; tail -n 10 "$TRAFFIC_DIR/anomalies.log" 2>/dev/null | sed 's/^/  /' || true
    [[ -s $TRAFFIC_DIR/anomalies.log ]] || echo "  none"
    echo
    echo "Details for one device:  sudo secbox traffic <device> [hours]"
    return 0
  fi
  valid_name "$dev"; [[ -f $CLIENT_DIR/$dev.conf ]] || die "no device named '$dev'"
  ip=$(dev_ip4 "$dev")
  read -r up down peak < <(sum_traffic "$dev" "$hours")
  echo "DATA FLOW REPORT: $dev ($ip) — last ${hours}h"
  grep -qw "$dev" <<<"${QUARANTINE//,/ }" && echo "*** THIS DEVICE IS QUARANTINED (no internet) — release: sudo secbox release $dev ***"
  echo
  echo "Sent out (upload): $(hb "$up")    Received: $(hb "$down")    Busiest hour upload: $(hb "$peak")"
  echo
  if [[ $DNS_LOGGING == yes ]]; then
    local tmp; tmp=$(mktemp)
    dns_queries "$hours" "$ip" | awk '{print $2}' >"$tmp"
    echo "Services contacted (by lookups) — top 20:"
    base_domain <"$tmp" | sort | uniq -c | sort -rn | head -20 | awk '{printf "  %7d  %s\n", $1, $2}'
    echo
    echo "Blocked (trackers / telemetry / malware / bypass attempts) — top 15:"
    dns_blocked "$hours" "$ip" | awk '{print $2}' | sort | uniq -c | sort -rn | head -15 | awk '{printf "  %7d  %s\n", $1, $2}'
    rm -f "$tmp"
  else
    echo "(DNS activity logging is off — turn on: sudo secbox set DNS_LOGGING yes)"
  fi
  if [[ $IPS_MODE != off ]]; then
    echo
    echo "Encrypted connections by server name (TLS SNI) — top 15:"
    ips_tls "$hours" "$ip" | sort | uniq -c | sort -rn | head -15 | awk '{printf "  %7d  %s\n", $1, $2}'
    echo
    echo "Intrusion-prevention events:"
    ips_alerts "$hours" "$ip" | tail -15 | sed 's/^/  /'
  fi
  echo
  echo "Hourly upload (last 24 samples):"
  tail -n 24 "$TRAFFIC_DIR/$dev.csv" 2>/dev/null | while IFS=, read -r t u d; do
    printf '  %s  up %8s  down %8s\n' "$(date -d "@$t" '+%a %H:%M')" "$(hb "$u")" "$(hb "$d")"
  done || true
}

# ----------------------------------------------------------------------------- quarantine
quarantine_set() { # name on|off
  local list=" ${QUARANTINE//,/ } " name=$1
  list=${list// $name / }
  [[ $2 == on ]] && list+=" $name"
  list=$(echo $list | tr ' ' ',')
  set_env QUARANTINE "$list"; load_env; cmd_firewall --quiet
  conntrack -D -s "$(dev_ip4 "$name")" >/dev/null 2>&1 || true
  logger -t secbox "quarantine $2: $name" || true
}
cmd_quarantine() {
  need_root quarantine; load_env
  local n=${1:-}; valid_name "$n"; [[ -f $CLIENT_DIR/$n.conf ]] || die "no device named '$n'"
  with_lock; quarantine_set "$n" on
  info "'$n' is QUARANTINED: all its internet traffic is blocked (it stays connected so you can investigate)."
  echo "Release when safe:  sudo secbox release $n"
}
cmd_release() {
  need_root release; load_env
  local n=${1:-}; valid_name "$n"
  with_lock; quarantine_set "$n" off
  info "'$n' released — internet access restored."
}

# ----------------------------------------------------------------------------- intrusion prevention (Suricata)
EVE="${SECBOX_EVE:-/var/log/suricata/eve.json}"
eve_recent() { # hours -> recent eve lines (bounded)
  [[ -f $EVE ]] || return 0
  local since; since=$(date -u -d "-$1 hours" '+%Y-%m-%dT%H:%M:%S')
  { zcat -f "$EVE".1 2>/dev/null || true; cat "$EVE" 2>/dev/null || true; } | tail -n 400000 \
    | jq -Rc --arg s "$since" 'fromjson? | select(.timestamp >= $s)' 2>/dev/null || true
}
ips_alerts() { # hours [ip]
  [[ -f $EVE ]] || return 0
  eve_recent "$1" | jq -r --arg ip "${2:-}" 'select(.event_type=="alert") | select($ip=="" or .src_ip==$ip or .dest_ip==$ip)
    | "\(.timestamp[0:16]) \(if .alert.action=="blocked" then "BLOCKED" else "alert" end) sev\(.alert.severity) \(.src_ip) -> \(.dest_ip):\(.dest_port // "") \(.alert.signature)"' 2>/dev/null || true
}
ips_tls() { { eve_recent "$1" | jq -r --arg ip "$2" 'select(.event_type=="tls" and .src_ip==$ip) | .tls.sni // empty' 2>/dev/null || true; } | base_domain; }

# Browser hijacker / fake-search redirector guard: a device that repeatedly trips adware/PUP
# signatures in an hour is likely running a hijacker extension or search redirector. Needs the
# IPS on (it reads Suricata's ET ADWARE_PUP detections); the DNS 'fake' blocklist blocks many of
# these by name regardless.
HIJACK_MIN=${HIJACK_MIN:-3}           # adware/PUP detections in an hour before we alert
HIJACK_REPEAT_H=${HIJACK_REPEAT_H:-6} # don't re-alert the same device more often than this
hijacker_scan() {
  [[ $IPS_MODE != off && -f $EVE ]] || return 0
  install -d -m 700 "$TRAFFIC_DIR"
  local since cnt ip name stamp now top
  since=$(date -u -d '-1 hour' '+%Y-%m-%dT%H:%M:%S')
  while read -r cnt ip; do
    [[ -n $ip ]] && (( cnt >= HIJACK_MIN )) || continue
    name=$(ip_to_dev "$ip"); [[ $name == unknown* ]] && continue
    stamp="$TRAFFIC_DIR/$name.hijack"; now=$(date +%s)
    [[ -f $stamp ]] && (( now - $(cat "$stamp" 2>/dev/null || echo 0) < HIJACK_REPEAT_H * 3600 )) && continue
    echo "$now" >"$stamp"
    top=$({ tail -n 200000 "$EVE" || true; } | jq -Rr --arg s "$since" --arg ip "$ip" \
      'fromjson? | select(.event_type=="alert" and .timestamp>=$s and .src_ip==$ip and (.alert.signature|test("ADWARE_PUP";"i"))) | .alert.signature' 2>/dev/null \
      | sort | uniq -c | sort -rn | head -3 | sed 's/^ */    /' || true)
    logger -t secbox "hijacker: $name $cnt adware/PUP detections in 1h" || true
    echo "$(date '+%F %H:%M') $name: possible browser hijacker/adware ($cnt PUP detections in the last hour)" >>"$TRAFFIC_DIR/anomalies.log"
    notify "SecBox $(host): possible browser hijacker on $name" high "warning,bug" \
      "$name triggered $cnt adware/PUP (potentially-unwanted-program) detections in the last hour — a sign of a browser hijacker or fake-search redirector. SecBox blocked them. Check that device for unknown browser extensions or a changed default search engine, and apply the hardening pack: sudo secbox lockdown $name"$'\n'"$top"
  done < <({ tail -n 200000 "$EVE" || true; } | jq -Rr --arg s "$since" \
    'fromjson? | select(.event_type=="alert" and .timestamp>=$s and (.alert.signature|test("ADWARE_PUP";"i"))) | .src_ip' 2>/dev/null | sort | uniq -c || true)
}

ips_alert_scan() { # notify about new serious IPS events since last scan
  [[ $IPS_MODE != off && -f $EVE ]] || return 0
  local last now new
  last=$(cat "$STATE_DIR/ips-last-scan" 2>/dev/null || date -u -d '-1 hour' '+%Y-%m-%dT%H:%M:%S')
  now=$(date -u '+%Y-%m-%dT%H:%M:%S')
  new=$( { tail -n 200000 "$EVE" || true; } | jq -Rr --arg s "$last" 'fromjson? | select(.event_type=="alert" and .timestamp >= $s and .alert.severity <= 2)
        | "\(.alert.action) \(.src_ip) \(.dest_ip) \(.alert.signature)"' 2>/dev/null | sort | uniq -c | sort -rn | head -8 || true)
  echo "$now" >"$STATE_DIR/ips-last-scan"
  [[ -n $new ]] || return 0
  local msg="" c act src dst sig
  while read -r c act src dst sig; do
    msg+="$c× ${act^^} on $(ip_to_dev "$(vpn_side "$src" "$dst")"): $sig"$'\n'
  done <<<"$new"
  notify "SecBox $(host): intrusion prevention events" high "shield,no_entry" "$msg"
}

# Reputable, free threat-intel rule sources kept enabled (maximum coverage). abuse.ch Feodo
# C2 is BLOCKED (ips-drop.conf); the broader/noisier feeds only ALERT, so they widen detection
# without blocking legitimate traffic. abuse.ch/urlhaus (suricata) is retired (HTTP 410) and its
# coverage stays via the DNS blocklist, so it is explicitly disabled.
IPS_SOURCES="et/open abuse.ch/feodotracker abuse.ch/sslbl-blacklist abuse.ch/sslbl-ja3 etnetera/aggressive aleksibovellan/nmap oisf/trafficid"
ips_enable_sources() { # idempotent; safe to re-run
  command -v suricata-update >/dev/null || return 0
  suricata-update update-sources >/dev/null 2>&1 || true
  local src
  for src in $IPS_SOURCES; do suricata-update enable-source "$src" >/dev/null 2>&1 || warn "could not enable rule source $src"; done
  suricata-update disable-source abuse.ch/urlhaus >/dev/null 2>&1 || true
}
ips_rules_update() { # [--offline]  (--offline: rebuild from the cached rule sources, no download)
  command -v suricata-update >/dev/null || { warn "suricata-update not installed"; return 1; }
  [[ -z ${1:-} || $1 == --offline ]] || die "usage: ips_rules_update [--offline]"
  if [[ $IPS_MODE == ips ]]; then cp /etc/secbox/ips-drop.conf /etc/suricata/drop.conf
  else : >/etc/suricata/drop.conf; fi
  write_doh_ips_rules || true
  local rules=/var/lib/suricata/rules/suricata.rules bak=""
  [[ -f $rules ]] && { bak=$(mktemp); cp "$rules" "$bak"; }
  # One source being unreachable must not wipe the ruleset: suricata-update keeps the last
  # good copy of each source, so a partial failure still produces a full merged file.
  suricata-update --quiet ${1:-} --local "$IPS_DOH_RULES" --drop-conf /etc/suricata/drop.conf || warn "some rule sources failed; using last good copy"
  # Validate the merged ruleset loads before handing it to the live engine; roll back if not.
  if ! timeout 120 suricata -T -c /etc/suricata/suricata.yaml -S "$rules" >/dev/null 2>&1; then
    warn "new ruleset failed validation"
    [[ -n $bak ]] && { cp "$bak" "$rules"; rm -f "$bak"; warn "kept the previous ruleset"; return 1; }
    rm -f "$bak"; return 1
  fi
  rm -f "$bak"
  date -u '+%F %T UTC' >"$STATE_DIR/ips-rules-updated"
  systemctl reload secbox-ips 2>/dev/null || systemctl restart secbox-ips
}

cmd_ips() {
  need_root ips; load_env
  case ${1:-status} in
    status)
      echo "Intrusion prevention mode: $IPS_MODE   (ips = block threats, ids = alert only, off)"
      systemctl is-active secbox-ips 2>/dev/null | sed 's/^/Engine: /' || true
      [[ -f /var/lib/suricata/rules/suricata.rules ]] && \
        echo "Rules loaded: $(grep -c '^alert\|^drop' /var/lib/suricata/rules/suricata.rules) (blocking: $(grep -c '^drop' /var/lib/suricata/rules/suricata.rules))"
      echo "Last 24h events: $(ips_alerts 24 | wc -l)"
      echo "Rule sources: $(suricata-update list-enabled-sources 2>/dev/null | grep -cE '^\s+-\s') enabled (ET Open + abuse.ch + community)"
      echo "Rules updated: $(cat "$STATE_DIR/ips-rules-updated" 2>/dev/null || echo 'see weekly job')" ;;
    sources) echo "Enabled threat-intel rule sources:"; suricata-update list-enabled-sources 2>/dev/null | grep -E '^\s+-\s' | sed 's/^/ /'
             echo; echo "Re-apply the SecBox set and refresh: sudo secbox ips update" ;;
    alerts) local h=${2:-24}; ips_alerts "$h" | tail -50 | while read -r l; do
              ip=$(vpn_side "$(awk '{print $4}' <<<"$l")" "$(awk '{print $6}' <<<"$l" | sed 's/:[0-9]*$//')"); echo "$(ip_to_dev "$ip") | $l"; done ;;
    update) info "Updating threat signatures (ET Open + abuse.ch + community feeds)..."; ips_enable_sources; ips_rules_update && info "Rules updated and reloaded." ;;
    ips|ids|off)
      if [[ $1 != off ]]; then
        command -v suricata >/dev/null || die "Suricata is not installed (needs a server with 2 GB+ RAM). Re-run the installer after upgrading the plan."
      fi
      set_env IPS_MODE "$1"; load_env
      if [[ $1 == off ]]; then systemctl disable --now secbox-ips >/dev/null 2>&1 || true
      else systemctl enable secbox-ips >/dev/null 2>&1; ips_enable_sources; ips_rules_update || warn "rule update failed"; systemctl restart secbox-ips; fi
      cmd_firewall --quiet
      info "Intrusion prevention set to: $1" ;;
    *) die "usage: secbox ips status|alerts [hours]|sources|update|ips|ids|off" ;;
  esac
}

# ----------------------------------------------------------------------------- privacy level & settings
cmd_privacy() {
  need_root privacy; load_env
  local lvl=${1:-}
  case $lvl in
    "") echo "Privacy level: $PRIVACY_LEVEL"
        cat <<'EOF'
  standard  ads + malware + phishing (smallest, safest)                     ~100k domains
  strict    + trackers, analytics, device/OS telemetry (Windows, Apple,
              Samsung, Xiaomi, Amazon, TikTok, smart TVs...) + DoH bypass   ~300k   needs 2 GB RAM
  max       aggressive: + more trackers, VPN/proxy bypass services
              (may break some apps; use 'secbox allow' to fix)              ~450k   needs 2 GB RAM
Change: sudo secbox privacy strict
EOF
        return 0 ;;
    standard|strict|max) ;;
    *) die "usage: secbox privacy standard|strict|max" ;;
  esac
  local mem; mem=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
  [[ $lvl != standard ]] && (( mem < 1800 )) && die "'$lvl' needs a 2 GB RAM server (this one has ${mem} MB). Upgrade the Vultr plan first."
  local old=$PRIVACY_LEVEL
  set_env PRIVACY_LEVEL "$lvl"; load_env
  if ! ( cmd_blocklist_update ); then set_env PRIVACY_LEVEL "$old"; die "update failed; kept level '$old'"; fi
}

cmd_set() {
  need_root set; load_env
  local k=${1:-} v=${2:-}
  case $k in
    UPLOAD_ALERT_MB) [[ $v =~ ^[0-9]+$ && $v -ge 10 ]] || die "UPLOAD_ALERT_MB must be a number >= 10" ;;
    CT_LIMIT_PER_DEVICE) [[ $v =~ ^[0-9]+$ && $v -ge 256 && $v -le 65536 ]] || die "CT_LIMIT_PER_DEVICE must be a number from 256 to 65536" ;;
    AUTO_QUARANTINE|DOH_BLOCK|DNS_LOGGING|MODULE_LOCK|SMTP_BLOCK|BACKUP_EMAIL) [[ $v == yes || $v == no ]] || die "$k must be yes or no" ;;
    RESEND_TO) [[ $v =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(,[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}){0,4}$ ]] || die "RESEND_TO must be 1-5 email addresses, comma-separated" ;;
    VULN_AUTOFIX) [[ $v == safe || $v == off ]] || die "VULN_AUTOFIX must be safe or off (risky fixes are never automatic)" ;;
    RESEND_FROM) [[ $v =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || die "RESEND_FROM must be one email address on a domain verified in Resend" ;;
    DATA_RETENTION_DAYS) [[ $v =~ ^[0-9]+$ && $v -ge 1 && $v -le 90 ]] || die "DATA_RETENTION_DAYS must be a number from 1 to 90 (days of device-activity logs to keep)" ;;
    UPLOAD_BASELINE_DAYS) [[ $v =~ ^[0-9]+$ && $v -ge 1 && $v -le 90 ]] || die "UPLOAD_BASELINE_DAYS must be a number from 1 to 90 (days of per-device byte totals kept for the upload-anomaly baseline; no destinations)" ;;
    GAP_EMAIL) [[ $v == on || $v == off ]] || die "GAP_EMAIL must be on or off (off = client gap-assessment data never leaves the gateway)" ;;
    GAP_VERIFY_URL) [[ -z $v || $v =~ ^https?://[A-Za-z0-9./_%+-]+$ ]] || die "GAP_VERIFY_URL must be an http(s) URL (where recipients get your report-signing key), or empty" ;;
    GAP_PAY_URL) local payre='^https://[A-Za-z0-9.-]+/[][A-Za-z0-9./_%?=&+-]*$'; [[ -z $v || $v =~ $payre ]] || die "GAP_PAY_URL must be an https payment URL (e.g. https://buy.stripe.com/...), or empty" ;;
    SAFESEARCH) [[ $v == on || $v == off ]] || die "SAFESEARCH must be on or off (on = force SafeSearch/Restricted Mode at the DNS for Google, Bing, YouTube and DuckDuckGo)" ;;
    YOUTUBE_RESTRICT) [[ $v == strict || $v == moderate ]] || die "YOUTUBE_RESTRICT must be strict or moderate (YouTube Restricted Mode level when SAFESEARCH is on)" ;;
    *) die "settable: UPLOAD_ALERT_MB <n> | UPLOAD_BASELINE_DAYS <1-90> | CT_LIMIT_PER_DEVICE <n> | AUTO_QUARANTINE | DOH_BLOCK | DNS_LOGGING | MODULE_LOCK | SMTP_BLOCK  (yes|no) | RESEND_TO <emails> | RESEND_FROM <email> | VULN_AUTOFIX safe|off | BACKUP_EMAIL yes|no | DATA_RETENTION_DAYS <1-90> | SAFESEARCH on|off | YOUTUBE_RESTRICT strict|moderate | GAP_EMAIL on|off | GAP_VERIFY_URL <url> | GAP_PAY_URL <url>" ;;
  esac
  set_env "$k" "$v"; load_env
  case $k in
    SAFESEARCH|YOUTUBE_RESTRICT) write_safesearch && info "Enforced SafeSearch: ${SAFESEARCH}${SAFESEARCH:+ (YouTube: $YOUTUBE_RESTRICT)}" || die "SafeSearch config was rejected; no change made" ;;
    DOH_BLOCK|SMTP_BLOCK|CT_LIMIT_PER_DEVICE) cmd_firewall --quiet
      [[ $k == DOH_BLOCK && $IPS_MODE != off ]] && { write_doh_ips_rules && ips_rules_update --offline >/dev/null 2>&1 || true; } ;;
    DNS_LOGGING) apply_dns_logging ;;
    VULN_AUTOFIX) rm -f "$VULN_AUTOFIX_PAUSED"; vuln_log "automatic fixing set to $v" ;;
    DATA_RETENTION_DAYS) apply_journald_retention; retention_enforce; info "Device-activity logs now kept for $v day(s); older data deleted." ;;
    MODULE_LOCK) [[ $v == yes ]] && echo "Takes effect at the next reboot (kernel module loading is then locked until the following reboot)."
                 [[ $v == no && $(sysctl -n kernel.modules_disabled) == 1 ]] && echo "Module loading stays locked until the next reboot." ;;
  esac
  info "$k = $v"
}

apply_dns_logging() {
  local f=/etc/unbound/unbound.conf.d/secbox-logging.conf
  if [[ $DNS_LOGGING == yes ]]; then
    printf 'server:\n  log-queries: yes\n  log-local-actions: yes\n  log-servfail: yes\n' >"$f"
  else
    printf 'server:\n  log-queries: no\n  log-local-actions: no\n' >"$f"
  fi
  chmod 644 "$f"
  unbound-checkconf >/dev/null && systemctl restart unbound
}

LOCKDOWN_DIR="${SECBOX_LOCKDOWN_DIR:-/var/lib/secbox/lockdown}"
# Browser lockdown pack: endpoint hardening that complements the gateway. The gateway's DNS
# SafeSearch already covers every device on the VPN; this pack additionally locks the browser
# itself (search engine, DoH off, extensions, Safe Browsing/SmartScreen) so a hijacker can't
# quietly undo it. Policy names/values verified against Microsoft's and Google's documentation;
# the README states exactly which Edge policies need a managed (domain/Entra/MDM) Windows PC.
cmd_lockdown() {
  need_root lockdown; load_env
  local sub=build dev=""
  case ${1:-} in
    ""|build)            : ;;
    windows|mac|verify)  sub=$1 ;;
    *)                   dev=$1 ;;
  esac
  [[ -n ${2:-} ]] && dev=$2
  local yt=2; [[ ${YOUTUBE_RESTRICT:-strict} == moderate ]] && yt=1
  local d="$LOCKDOWN_DIR/pack"
  install -d -m 700 "$LOCKDOWN_DIR"; rm -rf "$d"; install -d -m 755 "$d"

  cat >"$d/secbox-browser-lockdown.reg" <<'REOF'
Windows Registry Editor Version 5.00

; ============================================================================
; SecBox browser lockdown  —  machine-wide policies (HKLM)
; Apply as administrator:  reg import secbox-browser-lockdown.reg
; (or just run apply.ps1).  Undo with undo.reg.  Verify with verify.ps1.
; ============================================================================

; ---- Google Chrome ---- (machine policies apply on standalone Windows too)
[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome]
"ForceGoogleSafeSearch"=dword:00000001
"ForceYouTubeRestrict"=dword:0000000@YT@
"DnsOverHttpsMode"="off"
"SafeBrowsingProtectionLevel"=dword:00000002
"DefaultSearchProviderEnabled"=dword:00000001
"DefaultSearchProviderName"="Google"
"DefaultSearchProviderSearchURL"="https://www.google.com/search?q={searchTerms}"
"RestoreOnStartup"=dword:00000004
"HomepageIsNewTabPage"=dword:00000000
"HomepageLocation"="https://www.google.com/"
"NewTabPageLocation"="https://www.google.com/"

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome\ExtensionInstallBlocklist]
"1"="*"

; Allow trusted extensions by ID here (one numbered value each), e.g.
;   "1"="cjpalhdlnbpafiamejdnhcphjbkeiagm"
[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome\ExtensionInstallAllowlist]

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome\RestoreOnStartupURLs]
"1"="https://www.google.com/"

; ---- Microsoft Edge ----
[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge]
"ForceGoogleSafeSearch"=dword:00000001
"ForceBingSafeSearch"=dword:00000002
"ForceYouTubeRestrict"=dword:0000000@YT@
"DnsOverHttpsMode"="off"
"RestoreOnStartup"=dword:00000004
"HomepageIsNewTabPage"=dword:00000000
"HomepageLocation"="https://www.google.com/"
"NewTabPageLocation"="https://www.google.com/"
; The next three Edge policies take effect ONLY on a managed Windows PC
; (joined to a domain, to Microsoft Entra ID, or enrolled in MDM). On a
; standalone/Home PC Edge ignores them — see README. apply.ps1 turns on
; Microsoft Defender PUA protection separately, which works on any Windows.
"SmartScreenEnabled"=dword:00000001
"SmartScreenPuaEnabled"=dword:00000001
"DefaultSearchProviderEnabled"=dword:00000001
"DefaultSearchProviderName"="Google"
"DefaultSearchProviderSearchURL"="https://www.google.com/search?q={searchTerms}"

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallBlocklist]
"1"="*"

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallAllowlist]

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge\RestoreOnStartupURLs]
"1"="https://www.google.com/"
REOF
  sed -i "s/@YT@/$yt/g" "$d/secbox-browser-lockdown.reg"

  cat >"$d/undo.reg" <<'UEOF'
Windows Registry Editor Version 5.00

; Reverses the SecBox browser lockdown. Removes only the values/subkeys it set.
[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome]
"ForceGoogleSafeSearch"=-
"ForceYouTubeRestrict"=-
"DnsOverHttpsMode"=-
"SafeBrowsingProtectionLevel"=-
"DefaultSearchProviderEnabled"=-
"DefaultSearchProviderName"=-
"DefaultSearchProviderSearchURL"=-
"RestoreOnStartup"=-
"HomepageIsNewTabPage"=-
"HomepageLocation"=-
"NewTabPageLocation"=-
[-HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome\ExtensionInstallBlocklist]
[-HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome\RestoreOnStartupURLs]

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge]
"ForceGoogleSafeSearch"=-
"ForceBingSafeSearch"=-
"ForceYouTubeRestrict"=-
"DnsOverHttpsMode"=-
"RestoreOnStartup"=-
"HomepageIsNewTabPage"=-
"HomepageLocation"=-
"NewTabPageLocation"=-
"SmartScreenEnabled"=-
"SmartScreenPuaEnabled"=-
"DefaultSearchProviderEnabled"=-
"DefaultSearchProviderName"=-
"DefaultSearchProviderSearchURL"=-
[-HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallBlocklist]
[-HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge\RestoreOnStartupURLs]
UEOF
  sed -i 's/$/\r/' "$d"/*.reg   # .reg files want CRLF line endings

  cat >"$d/apply.ps1" <<'PEOF'
#Requires -RunAsAdministrator
# SecBox browser lockdown — run in an elevated PowerShell:
#   powershell -ExecutionPolicy Bypass -File apply.ps1
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Write-Host "SecBox browser lockdown: importing Chrome and Edge machine policies..."
reg.exe import (Join-Path $here 'secbox-browser-lockdown.reg') | Out-Null
try { Set-MpPreference -PUAProtection Enabled; Write-Host "Microsoft Defender PUA (potentially-unwanted-app) protection: Enabled" }
catch { Write-Warning "Could not enable Defender PUA protection ($_). Enable it in Windows Security > App & browser control." }
Write-Host ""
Write-Host "Applied. Fully close Chrome and Edge (every window) and reopen them."
Write-Host "Check what is actually enforced at  chrome://policy  and  edge://policy ,"
Write-Host "or run:  powershell -ExecutionPolicy Bypass -File verify.ps1"
PEOF

  cat >"$d/verify.ps1" <<'VEOF'
# SecBox browser lockdown — report which policies are present on this PC.
# Run:  powershell -ExecutionPolicy Bypass -File verify.ps1
$ErrorActionPreference = 'SilentlyContinue'
function Show($base, $name) {
  $v = (Get-ItemProperty -Path $base -Name $name -ErrorAction SilentlyContinue).$name
  if ($null -ne $v) { "  {0,-30} = {1}" -f $name, $v } else { "  {0,-30} = (not set)" -f $name }
}
$names = 'ForceGoogleSafeSearch','ForceBingSafeSearch','ForceYouTubeRestrict','DnsOverHttpsMode',
         'SafeBrowsingProtectionLevel','SmartScreenEnabled','SmartScreenPuaEnabled',
         'DefaultSearchProviderEnabled','RestoreOnStartup'
foreach ($b in 'HKLM:\SOFTWARE\Policies\Google\Chrome','HKLM:\SOFTWARE\Policies\Microsoft\Edge') {
  Write-Host "`n== $b =="
  foreach ($n in $names) { Write-Host (Show $b $n) }
}
Write-Host "`n== Microsoft Defender =="
try { Write-Host ("  PUAProtection                  = " + (Get-MpPreference).PUAProtection) } catch {}
Write-Host ""
Write-Host "A value shown here is the policy on disk, not proof the browser enforced it."
Write-Host "The authoritative view is chrome://policy and edge://policy (status should read 'OK')."
Write-Host "On standalone (non-managed) Windows, Edge ignores SmartScreenEnabled,"
Write-Host "SmartScreenPuaEnabled and DefaultSearchProviderEnabled; Chrome applies all of the above."
VEOF

  local u1 u2 u3
  u1=$(cat /proc/sys/kernel/random/uuid); u2=$(cat /proc/sys/kernel/random/uuid); u3=$(cat /proc/sys/kernel/random/uuid)
  cat >"$d/secbox-browser-lockdown.mobileconfig" <<MOEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadDisplayName</key><string>SecBox Browser Lockdown</string>
  <key>PayloadIdentifier</key><string>com.secbox.lockdown</string>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>$u1</string>
  <key>PayloadVersion</key><integer>1</integer>
  <key>PayloadOrganization</key><string>SecBox</string>
  <key>PayloadDescription</key><string>Limits adult content, which forces SafeSearch on Google and Bing and Restricted Mode on YouTube at the OS level. Fully enforced only on supervised/MDM-managed Apple devices.</string>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key><string>com.apple.webcontent-filter</string>
      <key>PayloadIdentifier</key><string>com.secbox.lockdown.webfilter</string>
      <key>PayloadUUID</key><string>$u2</string>
      <key>PayloadVersion</key><integer>1</integer>
      <key>PayloadDisplayName</key><string>Limit Adult Content (forces SafeSearch)</string>
      <key>FilterType</key><string>BuiltIn</string>
      <key>AutoFilterEnabled</key><true/>
    </dict>
    <dict>
      <key>PayloadType</key><string>com.apple.applicationaccess</string>
      <key>PayloadIdentifier</key><string>com.secbox.lockdown.restrictions</string>
      <key>PayloadUUID</key><string>$u3</string>
      <key>PayloadVersion</key><integer>1</integer>
      <key>PayloadDisplayName</key><string>Content Restrictions</string>
      <key>allowExplicitContent</key><false/>
    </dict>
  </array>
</dict>
</plist>
MOEOF

  cat >"$d/README.txt" <<ROEOF
SecBox browser lockdown pack${dev:+  (prepared for: $dev)}
Generated: $(date '+%F %H:%M %Z')  |  YouTube Restricted Mode: ${YOUTUBE_RESTRICT:-strict}

WHAT THIS IS
  Endpoint hardening that complements the SecBox gateway. SecBox ALREADY forces
  SafeSearch for every device on the VPN at the DNS layer (Google, Bing, YouTube,
  DuckDuckGo) with no per-device setup. This pack additionally locks the BROWSER
  itself so a hijacker or a curious user cannot quietly change the search engine,
  turn on the browser's own encrypted DNS to slip past the filter, or install a
  rogue extension.

WINDOWS  (Chrome + Edge)
  1. Copy this folder to the PC.
  2. Right-click Start > Terminal (Admin), cd into the folder, then run:
         powershell -ExecutionPolicy Bypass -File apply.ps1
     (or, without PowerShell:  reg import secbox-browser-lockdown.reg  as admin)
  3. Close and reopen the browsers. Confirm:  verify.ps1  (or chrome://policy, edge://policy).
  To remove:  reg import undo.reg   as administrator.

  WHICH POLICIES TAKE EFFECT WHERE (checked against vendor documentation):
    Policy                         Chrome (any Win)   Edge standalone/Home   Edge managed*
    Force Google SafeSearch        yes                yes                    yes
    Force Bing SafeSearch          n/a                yes                    yes
    Force YouTube Restricted       yes                yes                    yes
    Turn off browser DoH           yes                yes                    yes
    Block/allow extensions         yes                yes                    yes
    Safe Browsing (enhanced)       yes                n/a                    n/a
    SmartScreen + block PUA        n/a                NO (ignored)           yes
    Lock default search engine     yes                NO (ignored)           yes
    Home page / new tab / startup  yes                yes                    yes
    * managed = domain-joined, Microsoft Entra-joined, or MDM-enrolled.

  On a standalone/Home PC, Edge ignores the three "NO" rows above (Microsoft's
  design). SecBox still covers you there: the gateway forces Bing/Google/YouTube
  SafeSearch at the DNS regardless, apply.ps1 turns on Microsoft Defender PUA
  protection (works on any Windows), and Edge SmartScreen is on by default.
  Chrome applies every policy on any Windows PC.

macOS / iOS / iPadOS
  secbox-browser-lockdown.mobileconfig turns on Apple's built-in adult-content
  filter, which forces SafeSearch and YouTube Restricted Mode system-wide.
  - Supervised / MDM-managed Apple devices: push the profile; it is enforced and
    cannot be removed by the user.
  - Personal Mac: install via System Settings > Privacy & Security > Profiles. It
    applies but a local admin can remove it.
  - Personal iPhone/iPad: Apple no longer allows installing a web-content-filter
    profile by hand. Use Screen Time > Content & Privacy > "Limit Adult Websites"
    instead (same effect). Either way, the SecBox gateway already forces SafeSearch
    for the device while it is on the VPN.

ANDROID / CHROMEBOOK / anything else
  No per-device step needed: the SecBox gateway forces SafeSearch at the DNS for
  every device on the VPN.
ROEOF

  local zip=""
  if command -v zip >/dev/null; then
    zip=secbox-browser-lockdown.zip
    ( cd "$d" && zip -q -j "$LOCKDOWN_DIR/$zip" ./* ) && mv "$LOCKDOWN_DIR/$zip" "$d/$zip"
  fi

  case $sub in
    verify) echo "Run this on the Windows PC to see which policies are in force:"; echo "  $d/verify.ps1"; echo; cat "$d/verify.ps1"; return 0 ;;
    mac)    echo "Apple configuration profile:"; echo "  $d/secbox-browser-lockdown.mobileconfig"; echo "Install: System Settings > Privacy & Security > Profiles (personal Mac), or push via MDM."; return 0 ;;
    windows) echo "Windows files (copy to the PC, run as admin):"; printf '  %s\n' "$d/apply.ps1" "$d/secbox-browser-lockdown.reg" "$d/verify.ps1" "$d/undo.reg"; return 0 ;;
  esac
  echo "Browser lockdown pack built${dev:+ for $dev}:"
  echo "  $d/"
  [[ -n $zip ]] && echo "  $d/$zip   (copy this to the device and unzip)"
  echo
  echo "Contents: apply.ps1, secbox-browser-lockdown.reg, verify.ps1, undo.reg (Windows),"
  echo "          secbox-browser-lockdown.mobileconfig (Apple), README.txt."
  echo "Read README.txt first — it lists exactly which policies apply on standalone vs managed Windows."
  echo "The gateway already forces SafeSearch for every device on the VPN; this pack hardens the browser too."
}

# ----------------------------------------------------------------------------- QA: self-test
ST_FAIL=0
st_check() { # label function [args]
  local label=$1; shift
  if "$@" >/dev/null 2>&1; then printf '  [PASS] %s\n' "$label"
  else printf '  [FAIL] %s\n' "$label"; ST_FAIL=$((ST_FAIL+1)); fi
}
# has: like "grep -q" but reads all input, so "set -o pipefail" never sees SIGPIPE from the writer
has() { grep "$@" >/dev/null; }
t_svc()     { systemctl is-active --quiet "$1"; }
t_wg()      { [[ $(wg show wg0 listen-port) == "$WG_PORT" ]]; }
t_fw()      { nft list chain inet secbox input | has 'policy drop'; }
t_fw_ssh()  {
  if [[ $SSH_PUBLIC == no ]]; then ! nft list chain inet secbox input | has "iifname \"${WAN_IF}\" tcp dport ${SSH_PORT} accept"
  else nft list chain inet secbox input | has "iifname \"${WAN_IF}\" tcp dport ${SSH_PORT} accept"; fi
}
t_nat()     { nft list chain inet secbox postrouting | has masquerade; }
t_dns()     { [[ -n $(dig +short +time=3 +tries=1 @127.0.0.1 archive.ubuntu.com A) ]]; }
t_block()   {
  local d; d=$(awk -F'"' '/local-zone/{print $2; exit}' "$UNBOUND_BLOCKLIST")
  [[ -n $d ]] && dig +time=3 +tries=1 @127.0.0.1 "$d" A | has 'status: NXDOMAIN'
}
t_dnssec()  { dig +time=5 +tries=1 @127.0.0.1 dnssec-failed.org A | has 'status: SERVFAIL'; }
t_ssh()     { sshd -t && sshd -T | has -ix 'passwordauthentication no' && sshd -T | has -ix 'permitrootlogin no'; }
t_f2b()     { fail2ban-client status sshd; }
t_audit()   { auditctl -l | has secbox_vpn; }
t_aa()      { aa-enabled -q || [[ $(cat /sys/module/apparmor/parameters/enabled) == Y ]]; }
t_uu()      { apt-config dump | has 'APT::Periodic::Unattended-Upgrade "1"'; }
t_fwd()     { [[ $(sysctl -n net.ipv4.ip_forward) == 1 ]]; }
t_time()    { chronyc tracking | has 'Leap status *: Normal'; }
t_disk()    { (( $(df --output=pcent / | tail -1 | tr -dc '0-9') < 90 )); }
t_backup()  { [[ -n $(find "$BACKUP_DIR" -name '*.gpg' -mtime -2 | head -1) ]]; }
t_perms()   { [[ $(stat -c %a "$WG_DIR/server.key") == 600 && $(stat -c %a "$ENV_FILE") == 600 ]]; }
t_canary()  { dig +time=3 +tries=1 @127.0.0.1 use-application-dns.net A | has 'status: NXDOMAIN'; }
t_ips()     { systemctl is-active --quiet secbox-ips && nft list chain inet secbox ips_inline | has queue; }
t_doh()     { # the rule exists AND a real browser DoH address is in the set AND its name is refused
  nft list chain inet secbox forward | has '@doh4' || return 1
  # cloudflare-dns.com's own address (what Chrome/Firefox use; NOT on the fixed list)
  local ip; ip=$(grep -vm1 : "$DOH_DIR/hosts/cloudflare-dns.com" 2>/dev/null); [[ -n $ip ]] || return 1
  nft get element inet secbox doh4 "{ $ip }" >/dev/null 2>&1 || return 1
  dig +time=3 +tries=1 @127.0.0.1 cloudflare-dns.com A | has 'status: NXDOMAIN'
}
t_vuln()    { [[ -x $VULN && -n $(find "$VULN_DIR/history" -name '*.json' -mtime -8 2>/dev/null | head -1) ]]; }
t_vfeeds()  { [[ -n $(find "$VULN_DIR/feeds/cve.oval.xml.bz2" -mtime -3 2>/dev/null) && -n $(find "$VULN_DIR/feeds/kev.json" -mtime -3 2>/dev/null) ]]; }
t_ipsfresh(){ [[ -n $(find /var/lib/suricata/rules/suricata.rules -mtime -10 2>/dev/null) ]]; }  # weekly update + grace
t_blfresh() { [[ -n $(find "$UNBOUND_BLOCKLIST" -mtime -10 2>/dev/null) ]]; }
t_sshaudit(){ command -v ssh-audit >/dev/null; }
t_autofix() { [[ ${VULN_AUTOFIX:-off} != safe || ! -f $VULN_AUTOFIX_PAUSED ]]; }   # paused = a fix failed QA
t_dohips()  { # every DoH name is also blocked by server name in the live IPS rules (catches unlisted addresses)
  local want got; want=$(( $(doh_zones | grep -c .) * 2 ))
  got=$(grep -c '^drop .*msg:"SecBox DoH bypass' /var/lib/suricata/rules/suricata.rules 2>/dev/null || true)
  (( got == want )) && grep -q 'dns.avastdns.com' /var/lib/suricata/rules/suricata.rules
}
t_email()   { [[ $(cut -d' ' -f1 "$STATE_DIR/email-last" 2>/dev/null) != failed ]]; }
t_retention() { # no connection/DNS logs kept past the retention window (+1 day grace)
  local d=$(( ${DATA_RETENTION_DAYS:-1} + 1 ))
  [[ -z $(find /var/log/suricata -maxdepth 1 -name 'eve.json.*' -mtime +"$d" 2>/dev/null) ]] \
    && grep -q "MaxRetentionSec" /etc/systemd/journald.conf.d/secbox.conf 2>/dev/null
}
t_gap() {   # if gap assessments are in use, the form must be running VPN-only and sandboxed
  ls "$GAP_DIR"/*/meta >/dev/null 2>&1 || return 0          # not in use -> pass
  systemctl is-active --quiet secbox-gapform || return 1
  local line; line=$(ss -ltn 2>/dev/null | grep ":${GAP_PORT:-8695} " || true)
  [[ -n $line ]] || return 1
  grep -q "${WG_NET4_PREFIX}\.1:${GAP_PORT:-8695}" <<<"$line" \
    && ! grep -qE "(0\.0\.0\.0|\*):${GAP_PORT:-8695}" <<<"$line"
}
t_dohfresh() { [[ -n $(find "$DOH_DIR/last-refresh" -mtime -3 2>/dev/null) ]]; }
t_safesearch() { local c; c=$(dig +short CNAME www.google.com @127.0.0.1 2>/dev/null); [[ $c == forcesafesearch.google.com. ]]; }
t_quar()    { nft list set inet secbox quarantine4 >/dev/null; }
t_dnslog()  { journalctl -q -u unbound --since -2h -o cat | has 'info: 1'; }
t_flowg()   { systemctl is-active --quiet secbox-flowguard.timer; }
t_listsz()  { local n; n=$(cat "$STATE_DIR/blocklist-count"); case $PRIVACY_LEVEL in standard) (( n > 20000 ));; *) (( n > 100000 ));; esac; }
t_seal()    { [[ -s $SEAL_FILE && -z $(tamper_check) && -z $(peer_check) ]]; }
t_fwseal()  { [[ -s $FW_SEAL && $(fw_fingerprint) == "$(cat "$FW_SEAL")" ]]; }
t_journal() { journal_verify; }
t_auditlk() { auditctl -s | has -x 'enabled 2'; }
t_aide()    { [[ -s /var/lib/aide/aide.db ]]; }
t_hostdns() { [[ $(awk '/^nameserver/{print $2; exit}' /etc/resolv.conf) == 127.0.0.1 ]]; }
t_modlock() { systemctl is-active --quiet secbox-modlock.service || return 0; [[ $(sysctl -n kernel.modules_disabled) == 1 ]]; }
t_modbl()   { modprobe -n -v sctp 2>&1 | has 'install /bin/false'; }
t_loginal() { has secbox-login-alert /etc/pam.d/sshd && has secbox-login-alert /etc/pam.d/login; }
t_shm()     { findmnt -no OPTIONS /dev/shm | has noexec; }
t_wdog()    { [[ -z $(watchdog_timers) ]]; }
t_timers()  { systemctl is-active --quiet secbox-health.timer && systemctl is-active --quiet secbox-daily.timer \
              && systemctl is-active --quiet secbox-weekly.timer; }

st_fails() { grep -E '^ *\[FAIL\]' "$STATE_DIR/selftest-last.txt" 2>/dev/null || true; }   # check lines only
st_new_fails() { # pre-failures -> runs the self-test; prints checks that newly FAIL. A check that
  # newly fails is re-tested once, so a one-off blip (e.g. a log file sealed mid-check)
  # is not mistaken for damage and does not roll back a good change.
  local pre=$1 new
  cmd_selftest --quiet || true
  new=$(comm -13 <(sort <<<"$pre") <(st_fails | sort) | sed '/^$/d')
  if [[ -n $new ]]; then
    sleep 5; cmd_selftest --quiet || true
    new=$(comm -12 <(sort <<<"$new") <(st_fails | sort) | sed '/^$/d')
  fi
  printf '%s' "$new"
}
cmd_selftest() {
  opts_only "--quiet" "$@"
  need_root selftest; load_env
  install -d -m 700 "$STATE_DIR"
  ST_FAIL=0
  local out s
  out=$(
    echo "SecBox self-test  —  $(date -u '+%F %T UTC')"
    echo
    echo "Services"
    for s in "${SERVICES[@]}"; do st_check "$s running" t_svc "$s"; done
    st_check "scheduled checks (health/daily/weekly) active" t_timers
    echo "VPN & firewall"
    st_check "WireGuard listening on UDP $WG_PORT" t_wg
    st_check "firewall loaded with default-deny" t_fw
    st_check "firewall matches SSH setting (public: $SSH_PUBLIC)" t_fw_ssh
    st_check "VPN traffic routed to internet (NAT + forwarding)" t_nat
    st_check "IP forwarding enabled" t_fwd
    echo "DNS protection"
    st_check "private DNS resolver answers" t_dns
    st_check "blocklist actively blocking" t_block
    st_check "DNSSEC rejects forged answers" t_dnssec
    st_check "privacy blocklist size matches level ($PRIVACY_LEVEL)" t_listsz
    st_check "browser/iCloud DNS bypass disabled (canary domains)" t_canary
    echo "Data-leak protection"
    [[ ${SAFESEARCH:-on} == on ]] && st_check "enforced SafeSearch active (Google/Bing/YouTube/DuckDuckGo rewritten at DNS)" t_safesearch
    [[ $DOH_BLOCK == yes ]] && st_check "encrypted-DNS (DoH/DoT) bypass blocked (names refused, provider addresses in firewall)" t_doh
    [[ $DOH_BLOCK == yes ]] && st_check "encrypted-DNS provider addresses refreshed in last 3 days" t_dohfresh
    [[ $DOH_BLOCK == yes && $IPS_MODE == ips ]] && st_check "encrypted-DNS blocked by server name too (IPS rules, incl. antivirus DoH)" t_dohips
    st_check "device quarantine ready" t_quar
    st_check "hourly upload monitor scheduled" t_flowg
    [[ $DNS_LOGGING == yes ]] && st_check "per-device DNS activity being recorded" t_dnslog
    [[ $IPS_MODE != off ]] && st_check "intrusion prevention inspecting traffic ($IPS_MODE)" t_ips
    [[ $IPS_MODE != off ]] && st_check "threat-intel rules refreshed in the last 10 days" t_ipsfresh
    st_check "DNS blocklist refreshed in the last 10 days" t_blfresh
    echo "Vulnerability scanning"
    st_check "vulnerability scan ran in the last 8 days (weekly)" t_vuln
    st_check "vulnerability data (Ubuntu OVAL, CISA KEV) under 3 days old" t_vfeeds
    st_check "ssh-audit installed (SSH encryption check)" t_sshaudit
    st_check "vulnerability auto-fix not paused by a failed fix" t_autofix
    email_ready && st_check "email reports delivering (last send accepted by Resend)" t_email
    st_check "device-activity logs pruned to the retention window (data minimisation)" t_retention
    st_check "gap-assessment form (if used) runs VPN-only and sandboxed" t_gap
    echo "Access & integrity"
    st_check "SSH: keys only, no root login, config valid" t_ssh
    st_check "fail2ban guarding SSH" t_f2b
    st_check "audit rules loaded" t_audit
    st_check "AppArmor enabled" t_aa
    st_check "secret files locked down (600)" t_perms
    st_check "AIDE file-integrity baseline present" t_aide
    st_check "audit rules locked (immutable until reboot)" t_auditlk
    echo "Self-protection"
    st_check "tamper seal intact (files, keys, cron, startup, SUID, root accounts, VPN peers)" t_seal
    st_check "firewall unchanged since SecBox applied it" t_fwseal
    st_check "monitoring watchdog: all SecBox timers enabled" t_wdog
    [[ -s $JOURNAL_KEY ]] && st_check "system logs sealed and verified (forward-secure)" t_journal
    st_check "login alerts for SSH and console logins" t_loginal
    st_check "server itself uses SecBox's filtered DNS" t_hostdns
    st_check "unused risky kernel modules blocked (e.g. sctp)" t_modbl
    st_check "/dev/shm mounted noexec" t_shm
    [[ $MODULE_LOCK == yes ]] && st_check "kernel module loading locked (rootkit protection)" t_modlock
    st_check "no programs run from /tmp, /var/tmp, /home (Essential Eight app control)" noexec_mounts_ok
    echo "Availability"
    st_check "automatic security updates on" t_uu
    st_check "clock synchronised" t_time
    st_check "disk below 90%" t_disk
    st_check "encrypted backup in last 2 days" t_backup
    echo
    if (( ST_FAIL == 0 )); then echo "RESULT: ALL CHECKS PASSED"
    else echo "RESULT: $ST_FAIL CHECK(S) FAILED — see [FAIL] lines above"; fi
  )
  echo "$out" >"$STATE_DIR/selftest-last.txt"
  [[ ${1:-} == --quiet ]] || echo "$out"
  grep -q 'ALL CHECKS PASSED' <<<"$out"
}

# ----------------------------------------------------------------------------- vulnerability scan
# secbox-vulnscan (Python, read-only) scans THIS server and renders reports. Fixes are done
# here, only from the fixed allowlist below (fx_*): the scanner's findings only SELECT a
# fix; every target is re-derived by 'secbox-vulnscan plan' from a fresh check and then
# re-validated here. Nothing from feeds or scan data is ever run as a command.
VULN="${SECBOX_VULNSCAN:-/usr/local/sbin/secbox-vulnscan}"
VULN_DIR="$STATE_DIR/vulnscan"
VULN_FIX_DIR="$VULN_DIR/fixes"
VULN_AUTOFIX_PAUSED="$VULN_DIR/autofix-paused"     # set when an automatic fix failed QA
VULN_TEST_BREAK="$VULN_DIR/test-break-after-fix"    # created only by tests/: forces "QA failed"
RESEND_KEY="$ETC_DIR/resend.key"
APPROVED_KEYS="$ETC_DIR/approved-keys.txt"
VULN_SAFE_SUID=" /usr/bin/chfn /usr/bin/chsh /usr/bin/newgrp /usr/bin/gpasswd /usr/bin/expiry "
VULN_NEVER_RESTART=" dbus.service dbus-broker.service systemd-logind.service systemd-journald.service user@0.service "
RE_FID='^[A-Za-z0-9@._:/+-]{1,200}$'

# ---- email (Resend). The key is read from a root-only file and passed to curl through a
# file descriptor, so it never appears in the process list, logs or backups' plain text.
email_ready() { [[ -s $RESEND_KEY && -n ${RESEND_TO:-} ]]; }
email_report() { # subject text [html-file] [attachment...]
  email_ready || return 0
  local subj=$1 text=$2 html=${3:-} f tmp code
  shift $(( $# < 3 ? $# : 3 ))
  case ${RESEND_API:=https://api.resend.com/emails} in
    https://api.resend.com/emails|http://127.0.0.1:[0-9]*/*) ;;
    *) logger -t secbox "email: refused RESEND_API address" || true; return 1 ;;
  esac
  tmp=$(mktemp -d); printf '%s' "$text" >"$tmp/text"
  [[ -n $html && -s $html ]] && cp "$html" "$tmp/html" || : >"$tmp/html"
  local i=0
  echo '[]' >"$tmp/atts"
  for f in "$@"; do   # attachments go through files: they can exceed the command-line size limit
    [[ -s $f ]] || continue
    base64 -w0 "$f" >"$tmp/a$i"
    jq --arg n "$(basename "$f")" --rawfile c "$tmp/a$i" '. + [{filename: $n, content: $c}]' "$tmp/atts" >"$tmp/atts.n" && mv "$tmp/atts.n" "$tmp/atts"
    i=$((i+1))
  done
  jq -n --arg from "${RESEND_FROM:-onboarding@resend.dev}" --arg to "$RESEND_TO" --arg s "$subj" \
     --rawfile t "$tmp/text" --rawfile h "$tmp/html" --slurpfile a "$tmp/atts" \
     '{from: ("SecBox <" + $from + ">"), to: ($to | split(",")), subject: $s, text: $t}
      + (if $h != "" then {html: $h} else {} end) + (if ($a[0]|length) > 0 then {attachments: $a[0]} else {} end)' >"$tmp/body"
  code=$(curl -sS --max-time 60 -o "$tmp/resp" -w '%{http_code}' \
           -H @<(printf 'Authorization: Bearer %s\nContent-Type: application/json\n' "$(tr -d '\r\n' <"$RESEND_KEY")") \
           --data-binary @"$tmp/body" "$RESEND_API" 2>"$tmp/err") || code=000
  local was; was=$(cut -d' ' -f1 "$STATE_DIR/email-last" 2>/dev/null || true)
  if [[ $code == 2?? ]]; then
    logger -t secbox "email sent: $subj (id $(jq -r '.id // "?"' "$tmp/resp" 2>/dev/null | tr -cd 'A-Za-z0-9-'))" || true
    echo "ok $(date -u '+%F %H:%M UTC')" >"$STATE_DIR/email-last"
    [[ $was == failed ]] && notify "SecBox $(host): email reports working again" default "email" "Resend accepted: $subj"
    rm -rf "$tmp"; return 0
  fi
  local why; why=$(jq -r '.message // empty' "$tmp/resp" 2>/dev/null | tr -cd '[:print:]' | head -c 200)
  logger -t secbox "email FAILED ($code): $subj: $why" || true
  echo "failed $(date -u '+%F %H:%M UTC') (HTTP $code) $why" >"$STATE_DIR/email-last"
  # tell the admin once (by phone) when email starts failing, not on every report
  [[ $was == failed ]] || notify "SecBox $(host): email reports FAILING" high "warning,email" \
    "Resend refused or could not be reached (HTTP $code${why:+: $why}). Reports are still in the phone alerts and on the server. Check: sudo secbox email status; sudo secbox email test"
  rm -rf "$tmp"; return 1
}
cmd_email() {
  need_root email; load_env
  case ${1:-status} in
    status) echo "Email reports: $(email_ready && echo "on -> $RESEND_TO (from ${RESEND_FROM:-onboarding@resend.dev}); last: $(cat "$STATE_DIR/email-last" 2>/dev/null || echo 'none yet')" || echo "off (needs: sudo secbox email key, and: sudo secbox set RESEND_TO you@example.com)")" ;;
    key)   # read the API key from stdin, never from the command line (it would land in shell history)
      local k; read -rsp "Paste the Resend API key (input hidden): " k; echo
      [[ $k =~ ^re_[A-Za-z0-9_]{20,100}$ ]] || die "that does not look like a Resend API key (re_...)"
      ( umask 077; printf '%s\n' "$k" >"$RESEND_KEY.tmp" ); chmod 600 "$RESEND_KEY.tmp"; mv "$RESEND_KEY.tmp" "$RESEND_KEY"
      info "Resend key saved to $RESEND_KEY (root only). Test it: sudo secbox email test" ;;
    test) email_ready || die "email is not set up"; email_report "SecBox $(host): test email" "This is a test from SecBox on $(host). Email reports are working." \
            && info "Test email sent to $RESEND_TO" || die "sending failed — see: journalctl -t secbox -n 5" ;;
    *) die "usage: secbox email status|key|test" ;;
  esac
}

# ---- fix actions (the allowlist). Each: describe | apply <fixdir> | undo <record...>
fx_mode() { stat -c '%a' -- "$1"; }
fx_valid_path() { # absolute, no '..', exists, not a symlink, resolves to itself
  [[ $1 == /* && $1 != *..* && $1 =~ ^/[A-Za-z0-9._/@+:-]+$ && -e $1 && ! -L $1 ]] || return 1
  [[ $(realpath -e -- "$1") == "$1" ]]
}
# chmod fixes may only REMOVE permission bits (the one exception: putting the sticky bit
# back on the shared temp folders) and may only chown to root or a home folder's owner.
fx_check_chmod() { # path newmode owner
  local p=$1 new=$2 own=$3 cur
  fx_valid_path "$p" || { echo "refused: bad path"; return 1; }
  [[ $new =~ ^[0-7]{3,4}$ ]] || { echo "refused: bad mode"; return 1; }
  cur=$(fx_mode "$p")
  if (( (8#$new & ~8#$cur) != 0 )); then
    [[ " /tmp /var/tmp /dev/shm " == *" $p "* && $(( 8#$new & ~8#$cur )) == $((8#1000)) ]] || { echo "refused: would ADD permissions"; return 1; }
  fi
  if [[ -n $own ]]; then
    [[ $own == root || ( $p =~ ^/home/([a-z_][a-z0-9_-]*)/ && $own == "${BASH_REMATCH[1]}" ) ]] || { echo "refused: bad owner"; return 1; }
  fi
}
fx_describe() { # action target arg -> one line, or "refused: ..." (rc 1)
  local a=$1 t=$2 arg=$3 cur want
  case $a in
    sysctl)
      [[ $t =~ ^[a-z0-9_]+(\.[A-Za-z0-9_-]+)+$ ]] || { echo "refused: bad key"; return 1; }
      want=$(awk -F= -v k="$t" '{g=$1; gsub(/[ \t]/,"",g)} g==k {v=$2; sub(/^[ \t]+/,"",v); sub(/[ \t]+$/,"",v); print v}' /etc/sysctl.d/99-secbox.conf | tail -1)
      [[ -n $want ]] || { echo "refused: not a SecBox setting"; return 1; }
      cur=$(sysctl -n "$t" 2>/dev/null) || { echo "refused: unknown setting"; return 1; }
      echo "kernel setting $t: $cur -> $want" ;;
    chmod)
      local new=${arg%%:*} own=${arg#*:}; [[ $arg == *:* ]] || own=""
      fx_check_chmod "$t" "$new" "$own" || return 1
      echo "permissions of $t: $(fx_mode "$t") $(stat -c %U -- "$t") -> $new${own:+ $own}" ;;
    suid)
      fx_valid_path "$t" && [[ -f $t ]] || { echo "refused: bad path"; return 1; }
      (( 8#$(fx_mode "$t") & 8#6000 )) || { echo "refused: not SUID/SGID"; return 1; }
      if dpkg-query -S "$t" >/dev/null 2>&1 && [[ $VULN_SAFE_SUID != *" $t "* ]]; then echo "refused: package program not on the known-safe list"; return 1; fi
      echo "remove SUID/SGID from $t: $(fx_mode "$t") -> $(printf '%o' $(( 8#$(fx_mode "$t") & ~8#6000 )))" ;;
    restart)
      [[ $t =~ ^[A-Za-z0-9@._-]{1,120}\.service$ && $VULN_NEVER_RESTART != *" $t "* ]] || { echo "refused: service not allowed"; return 1; }
      needrestart -b -r l 2>/dev/null | has -x "NEEDRESTART-SVC: $t" || { echo "refused: no longer needs a restart"; return 1; }
      echo "restart service $t (it is running outdated code)" ;;
    security-updates)
      local n; n=$(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep -c '^Inst .*-security' || true)
      (( n > 0 )) || { echo "refused: no security updates waiting (already installed?)"; return 1; }
      echo "install $n security update(s): $(apt-get -s upgrade 2>/dev/null | awk '/^Inst .*-security/{print $2}' | head -15 | paste -sd' ')" ;;
    *) echo "refused: unknown action"; return 1 ;;
  esac
}
fx_apply() { # action target arg fixdir   (records how to undo it in fixdir/undo)
  local a=$1 t=$2 arg=$3 d=$4 want
  case $a in
    sysctl)
      want=$(fx_describe sysctl "$t" "" | sed 's/.* -> //')
      printf 'sysctl\t%s\t%s\n' "$t" "$(sysctl -n "$t")" >>"$d/undo"
      sysctl -q -w "$t=$want" ;;
    chmod)
      local new=${arg%%:*} own=${arg#*:}; [[ $arg == *:* ]] || own=""
      printf 'chmod\t%s\t%s:%s\n' "$t" "$(fx_mode "$t")" "$(stat -c %U -- "$t")" >>"$d/undo"
      chmod "$new" -- "$t"; [[ -n $own ]] && chown "$own" -- "$t"; return 0 ;;
    suid)
      printf 'chmod\t%s\t%s:\n' "$t" "$(fx_mode "$t")" >>"$d/undo"
      chmod "$(printf '%o' $(( 8#$(fx_mode "$t") & ~8#6000 )))" -- "$t" ;;
    restart)
      printf 'restart\t%s\t-\n' "$t" >>"$d/undo"
      systemctl restart "$t" ;;
    security-updates)
      # remember the versions we replace; apt keeps the old .deb files in its cache
      apt-get -s upgrade 2>/dev/null | awk '/^Inst .*-security/{gsub(/[\[\]]/,"",$3); print "pkg\t" $2 "\t" $3}' >>"$d/undo"
      DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l unattended-upgrade -v >"$d/unattended.log" 2>&1 ;;
  esac
}
fx_undo() { # fixdir : replays the undo records in reverse; validated again, nothing executed from them
  local d=$1 a t old own new failed=0
  [[ -f $d/undo ]] || return 0
  while IFS=$'\t' read -r a t old; do
    case $a in
      sysctl) [[ $t =~ ^[a-z0-9_]+(\.[A-Za-z0-9_-]+)+$ && $old =~ ^[A-Za-z0-9\ \	_.:-]{0,200}$ ]] && sysctl -q -w "$t=$old" || failed=1 ;;
      chmod)  new=${old%%:*}; own=${old#*:}
              if fx_valid_path "$t" && [[ $new =~ ^[0-7]{3,4}$ && ( -z $own || $own =~ ^[a-z_][a-z0-9_-]*$ ) ]]; then
                chmod "$new" -- "$t" || failed=1
                [[ -z $own ]] || chown "$own" -- "$t" || failed=1
              else failed=1; fi ;;
      restart) : ;;   # a restart cannot be undone; nothing to restore
      pkg)    if [[ $t =~ ^[a-z0-9][a-z0-9+.-]+$ && $old =~ ^[A-Za-z0-9.+~:-]+$ ]]; then
                local deb; deb=$(ls /var/cache/apt/archives/"${t}_${old//:/%3a}"_*.deb 2>/dev/null | head -1)
                if [[ -n $deb ]]; then dpkg -i "$deb" >/dev/null 2>&1 || failed=1
                else echo "  cannot roll back $t to $old (old package no longer cached) — use your Vultr snapshot"; failed=1; fi
              fi ;;
    esac
  done < <(tac "$d/undo")
  return $failed
}
vuln_log() { # message  -> audit log + sealed journal
  local m; m=$(LC_ALL=C tr -cd '[:print:]' <<<"$1" | cut -c1-800)   # auditctl -m silently drops non-ASCII
  auditctl -m "secbox-vulnscan: $m" >/dev/null 2>&1 || true
  logger -t secbox "vulnscan: $m" || true
}

# ---- QA flow for one batch of fixes (same steps as 'secbox update')
# items: lines "id<TAB>action<TAB>target<TAB>arg<TAB>description"
vuln_qa() { # risky(yes|no) items
  local risky=$1 items=$2 d id a t arg desc pre post new tamper_before applied="" rc=0
  d="$VULN_FIX_DIR/$(date -u +%Y%m%dT%H%M%SZ)-$$-$RANDOM"; install -d -m 700 "$d"
  printf '%s\n' "$items" >"$d/items"
  tamper_before=$(TAMPER_READONLY=1 tamper_check; peer_check)
  info "QA 1/5  Safety backup"
  cmd_backup --quiet || { rm -rf "$d"; echo "  backup failed — nothing changed"; return 1; }
  info "QA 2/5  Self-test BEFORE"
  cmd_selftest --quiet || true
  pre=$(st_fails)
  info "QA 3/5  Applying"
  while IFS=$'\t' read -r id a t arg desc; do
    [[ -n $id ]] || continue
    [[ $t == - ]] && t=""; [[ $arg == - ]] && arg=""
    if fx_apply "$a" "$t" "$arg" "$d"; then echo "  done: $desc"; applied+="$id "
    else echo "  FAILED: $desc"; rc=1; fi
  done <<<"$items"
  info "QA 4/5  Self-test AFTER"
  new=$(st_new_fails "$pre")
  if [[ -f $VULN_TEST_BREAK && ! -L $VULN_TEST_BREAK && $(stat -c '%u %a' "$VULN_TEST_BREAK") == "0 600" ]]; then
    new+=$'\n'"  [FAIL] (test) forced failure after fix"
  fi
  local summary; summary=$(cut -f5 <<<"$items" | sed 's/^/  - /')
  if [[ -n ${new//[$'\n ']/} || $rc != 0 ]]; then
    info "QA 5/5  FAILED — rolling back"
    fx_undo "$d" && echo "  rolled back" || echo "  ROLLBACK INCOMPLETE — see above; restore: sudo secbox restore (backup from step 1)"
    vuln_log "fix FAILED and rolled back ($(basename "$d")): ${applied:-nothing applied}; broke: $(tr '\n' ';' <<<"$new")"
    notify "SecBox $(host): vulnscan fix FAILED (rolled back)" high "x" "Rolled back:"$'\n'"$summary"$'\n'"Broken checks:"$'\n'"$new"
    email_report "SecBox $(host): vulnscan fix FAILED (rolled back)" "Fixes rolled back:"$'\n'"$summary"$'\n\n'"Checks that broke:"$'\n'"$new" || true
    echo "$new"
    return 1
  fi
  info "QA 5/5  PASSED — every check that passed before still passes"
  vuln_log "fix applied ($(basename "$d")): $applied"
  if [[ -z $tamper_before ]]; then seal_create; echo "  tamper seal updated"
  else echo "  NOT re-sealing: the tamper check already reported changes before this fix. Review: sudo secbox tamper-check, then: sudo secbox seal"; fi
  if [[ $risky == yes && -f $d/undo ]] && grep -qE '^(sysctl|chmod)'$'\t' "$d/undo"; then
    systemd-run --quiet --unit="secbox-vulnscan-revert-$(basename "$d" | tr -c 'A-Za-z0-9\n' '-')" --on-active=10min "$SELF" vulnscan revert "$(basename "$d")"
    cat <<EOF
    SAFETY NET: this change undoes itself in 10 minutes unless you confirm.
    1. Open a NEW terminal and log in:  ssh $ADMIN_USER@$SERVER_ENDPOINT
    2. If that works, run:              sudo secbox vulnscan confirm $(basename "$d")
EOF
  fi
  notify "SecBox $(host): vulnscan fixes applied" default "white_check_mark" "QA passed. Applied:"$'\n'"$summary"
  email_report "SecBox $(host): vulnscan fixes applied" "QA passed (self-test before and after). Applied:"$'\n'"$summary" || true
  return 0
}

vuln_confirm() {
  local id=${1:-}
  [[ -z $id || $id =~ ^[0-9TZ]+-[0-9]+-[0-9]+$ ]] || die "usage: secbox vulnscan confirm [fix-id]"
  local u found=0
  for u in $(systemctl list-units --plain --no-legend 'secbox-vulnscan-revert-*.timer' 2>/dev/null | awk '{print $1}'); do
    [[ -z $id || $u == "secbox-vulnscan-revert-${id}.timer" ]] || continue
    systemctl stop "$u" >/dev/null 2>&1 || true; found=1; echo "  confirmed: ${u%.timer}"
  done
  (( found )) && vuln_log "fix confirmed by admin ${id:-all}" || echo "  nothing waiting for confirmation"
}
vuln_revert() { # called by the safety-net timer
  local id=${1:-}; [[ $id =~ ^[0-9TZ]+-[0-9]+-[0-9]+$ && -d $VULN_FIX_DIR/$id ]] || die "usage: secbox vulnscan revert <fix-id>"
  fx_undo "$VULN_FIX_DIR/$id" || true
  vuln_log "fix $id reverted by the 10-minute safety net (not confirmed)"
  notify "SecBox $(host): vulnscan fix reverted" high "rewind" "Not confirmed within 10 minutes, so it was undone: $(cut -f5 "$VULN_FIX_DIR/$id/items" | paste -sd';')"
}

vuln_fix() {
  local mode="" sel="" dry=0 yes=0 sevmin=""
  while (( $# )); do
    case $1 in
      --dry-run) dry=1 ;;
      --yes)     yes=1 ;;
      --all-safe) [[ -z $mode ]] || die "choose one: <id> | --severity S | --all-safe"; mode=safe ;;
      --severity) [[ -z $mode ]] || die "choose one: <id> | --severity S | --all-safe"; mode=sev; sevmin=${2:-}; shift
                  [[ ${sevmin,,} =~ ^(critical|high|medium|low)$ ]] || die "severity must be critical, high, medium or low" ;;
      -*) die "unknown option $1" ;;
      *) [[ -z $mode ]] || die "choose one: <id> | --severity S | --all-safe"; mode=id; sel=$1
         [[ $sel =~ $RE_FID && $sel != *..* ]] || die "invalid finding id" ;;
    esac
    shift
  done
  [[ -n $mode ]] || die "usage: secbox vulnscan fix <id> | --severity critical|high|medium|low | --all-safe  [--dry-run]"
  local list; list=$("$VULN" list) || die "no scan yet: sudo secbox vulnscan run"
  local rank; declare -A RANK=([Critical]=0 [High]=1 [Medium]=2 [Low]=3); rank=${sevmin^}
  local ids=() id sev kind title
  while IFS=$'\t' read -r id sev kind title; do
    [[ -n $id ]] || continue
    case $mode in
      id)   [[ $id == "$sel" ]] || continue
            [[ $kind != manual ]] || die "'$id' has no automatic fix — follow the steps in: sudo secbox vulnscan report" ;;
      safe) [[ $kind == safe ]] || continue ;;
      sev)  [[ $kind != manual ]] && (( ${RANK[$sev]} <= ${RANK[$rank]} )) || continue ;;
    esac
    ids+=("$id")
  done <<<"$list"
  (( ${#ids[@]} )) || { [[ $mode == id ]] && die "no finding '$sel' in the last scan"; echo "Nothing to fix automatically."; return 0; }

  # fresh plan per finding; dedupe identical actions (many CVEs = one 'install updates')
  local safe_items="" risky_items=() line a t s arg ttl desc seen=" "
  for id in "${ids[@]}"; do
    line=$("$VULN" plan "$id") || { echo "  skip $id: no longer present (fixed already?)"; continue; }
    IFS=$'\t' read -r a t s ttl arg <<<"$line"
    [[ $t == - ]] && t=""; [[ $arg == - ]] && arg=""
    [[ " $seen " == *" $a|$t "* ]] && continue; seen+="$a|$t "
    desc=$(fx_describe "$a" "$t" "$arg") || { echo "  skip $id: $desc"; continue; }
    if [[ $s == yes ]]; then safe_items+="$id"$'\t'"$a"$'\t'"${t:--}"$'\t'"${arg:--}"$'\t'"$desc"$'\n'
    else risky_items+=("$id"$'\t'"$a"$'\t'"${t:--}"$'\t'"${arg:--}"$'\t'"$desc"); fi
  done
  [[ $mode == safe ]] && risky_items=()
  if [[ -z $safe_items && ${#risky_items[@]} -eq 0 ]]; then echo "Nothing to fix automatically."; return 0; fi

  echo "Planned changes:"
  [[ -n $safe_items ]] && cut -f5 <<<"${safe_items%$'\n'}" | sed 's/^/  [safe]  /'
  local r; for r in "${risky_items[@]}"; do echo "  [RISKY] $(cut -f5 <<<"$r")   (confirmed on its own)"; done
  if (( dry )); then echo; echo "DRY RUN: nothing was changed."; return 0; fi

  local ans rc=0
  if [[ -n $safe_items ]]; then
    if [[ $mode == sev ]]; then   # --severity: confirm each one
      local keep=""
      while IFS= read -r line; do
        [[ -n $line ]] || continue
        if (( yes )); then keep+="$line"$'\n'; continue; fi
        read -rp "  Apply: $(cut -f5 <<<"$line")? [y/N] " ans </dev/tty || ans=n
        [[ $ans == [yY]* ]] && keep+="$line"$'\n'
      done <<<"$safe_items"
      safe_items=$keep
    elif (( ! yes )); then
      read -rp "Apply the safe change(s) above? [y/N] " ans </dev/tty || ans=n
      [[ $ans == [yY]* ]] || safe_items=""
    fi
    [[ -n $safe_items ]] && { vuln_qa no "${safe_items%$'\n'}" || rc=1; }
  fi
  for r in "${risky_items[@]}"; do   # never in bulk, never with --yes
    echo
    echo "RISKY change (could affect your access or need a reboot): $(cut -f5 <<<"$r")"
    read -rp "  Type 'yes' to apply this one: " ans </dev/tty || ans=no
    [[ $ans == yes ]] || { echo "  skipped"; continue; }
    vuln_qa yes "$r" || rc=1
  done
  return $rc
}

vuln_keys() {
  case ${1:-list} in
    list) "$VULN" keys ;;
    approve)
      local fp=${2:-} from=""
      [[ $fp =~ ^SHA256:[A-Za-z0-9+/]{43}$ ]] || die "usage: secbox vulnscan keys approve SHA256:<fingerprint> [--from 127.0.0.1,::1]"
      if [[ ${3:-} == --from ]]; then from=${4:-}; [[ $from =~ ^[0-9A-Fa-f.:,/*]{1,200}$ ]] || die "invalid --from address list"; fi
      "$VULN" keys | has -F "$fp" || die "no such key in any authorized_keys file"
      touch "$APPROVED_KEYS"; chmod 644 "$APPROVED_KEYS"
      grep -v "^$fp\b" "$APPROVED_KEYS" >"$APPROVED_KEYS.tmp" || true
      echo "$fp${from:+ from=$from}  # approved $(date -u +%F)" >>"$APPROVED_KEYS.tmp"; mv "$APPROVED_KEYS.tmp" "$APPROVED_KEYS"; chmod 644 "$APPROVED_KEYS"
      vuln_log "SSH key approved: $fp${from:+ (from=$from)}"; info "Approved $fp" ;;
    remove)
      local fp=${2:-}; [[ $fp =~ ^SHA256:[A-Za-z0-9+/]{43}$ ]] || die "usage: secbox vulnscan keys remove SHA256:<fingerprint>"
      grep -v "^$fp\b" "$APPROVED_KEYS" >"$APPROVED_KEYS.tmp" || true; mv "$APPROVED_KEYS.tmp" "$APPROVED_KEYS"; chmod 644 "$APPROVED_KEYS"
      vuln_log "SSH key approval removed: $fp"; info "Removed $fp from the approved list (the key itself was not touched)" ;;
    *) die "usage: secbox vulnscan keys [list|approve SHA256:... [--from LIST]|remove SHA256:...]" ;;
  esac
}

vuln_export() { # -> prints the two file paths
  local base="/home/$ADMIN_USER/secbox-vulnscan-$(date -u +%Y%m%d-%H%M)"
  "$VULN" report --html --out "$base.html" && "$VULN" report --text --out "$base.txt" || return 1
  chown "$ADMIN_USER:$ADMIN_USER" "$base.html" "$base.txt"; chmod 600 "$base.html" "$base.txt"
  echo "$base.html"; echo "$base.txt"
}

vuln_autofix_state() {
  if [[ ${VULN_AUTOFIX:-off} != safe ]]; then echo "off (turn on: sudo secbox vulnscan autofix on)"
  elif [[ -f $VULN_AUTOFIX_PAUSED ]]; then echo "PAUSED: $(head -1 "$VULN_AUTOFIX_PAUSED") — resume: sudo secbox vulnscan autofix on"
  else echo "on: safe fixes after each weekly scan (risky ones still wait for you)"; fi
}

vuln_autofix() { # unattended: SAFE fixes only, full QA; a failure pauses auto-fixing
  [[ ${VULN_AUTOFIX:-off} == safe ]] || return 0
  if [[ -f $VULN_AUTOFIX_PAUSED ]]; then vuln_log "automatic fixing skipped: paused"; return 0; fi
  local out rc=0
  # --all-safe never includes risky fixes (access, firewall, accounts, network, reboot);
  # --yes only answers the one bulk question, which risky fixes never use
  out=$(vuln_fix --all-safe --yes </dev/null 2>&1) || rc=$?
  has -x 'Nothing to fix automatically.' <<<"$out" && return 0
  if (( rc )); then
    echo "$(date -u '+%F %H:%M UTC'): an automatic fix failed its checks and was rolled back" >"$VULN_AUTOFIX_PAUSED"
    chmod 600 "$VULN_AUTOFIX_PAUSED"
    vuln_log "automatic fixing PAUSED after a failed fix"
    notify "SecBox $(host): vulnerability auto-fix paused" high "pause_button" \
      "An automatic fix broke a check and was rolled back, so auto-fix is paused until you look."$'\n'"See: sudo secbox vulnscan report; resume: sudo secbox vulnscan autofix on"
  fi
  "$VULN" scan >/dev/null 2>&1 || true   # report shows the result of the fixes
  return $rc
}

cmd_vulnscan() {
  need_root vulnscan; load_env
  [[ -x $VULN ]] || die "secbox-vulnscan is not installed"
  install -d -m 700 "$VULN_DIR" "$VULN_FIX_DIR"
  local sub=${1:-run}; (( $# )) && shift
  case $sub in
    run)
      local refresh="" notify_new=0 quiet=0
      while (( $# )); do case $1 in --refresh) refresh=--force;; --notify) notify_new=1;; --quiet) quiet=1;; *) die "usage: secbox vulnscan run [--refresh] [--notify] [--quiet]";; esac; shift; done
      (( quiet )) || info "Updating vulnerability data (Ubuntu OVAL, CISA KEV; at most once a day)..."
      "$VULN" feeds $refresh || warn "some vulnerability data could not be downloaded; using the last copy"
      (( quiet )) || info "Scanning this server (read-only)..."
      "$VULN" scan >/dev/null || die "scan failed"
      if (( notify_new )); then
        local new files open nnew sum fixed_line=""
        new=$("$VULN" report --new); nnew=$(grep -c . <<<"$new" || true)
        if [[ ${VULN_AUTOFIX:-off} == safe ]]; then
          ( with_lock; vuln_autofix ) || true
          open=$("$VULN" list | cut -f1)   # don't alert about what auto-fix just repaired
          fixed_line=$("$VULN" report --summary | sed -n 's/.*; [0-9]* new, \([1-9][0-9]*\) fixed).*/, \1 auto-fixed/p')
          new=$(awk -F'\t' 'NR==FNR {o[$1]=1; next} ($2 in o)' <(printf '%s\n' "$open") <(printf '%s\n' "$new"))
        fi
        [[ -n $new ]] && notify "SecBox $(host): new vulnerabilities" high "rotating_light,mag" \
          "$(cut -f1,3 <<<"$new" | head -10 | sed 's/\t/: /')"$'\n'"Details: sudo secbox vulnscan report"
        sum=$("$VULN" report --summary | sed 's/ (scan.*//')
        files=$(vuln_export) && email_report "SecBox $(host): vulnerability scan — $sum ($nnew new Critical/High$fixed_line)" \
          "$(cat "$(sed -n 2p <<<"$files")")" "$(head -1 <<<"$files")" $files || true
      fi
      (( quiet )) && return 0
      echo; echo "Result: $("$VULN" report --summary)"
      "$VULN" list | awk -F'\t' '{printf "  %-8s %-6s %s\n", $2, ($3=="manual"?"":$3), $4}' | head -40
      echo; echo "Full report: sudo secbox vulnscan report    Fix: sudo secbox vulnscan fix <id> | --all-safe  (--dry-run to preview)" ;;
    report)
      case ${1:-} in
        "") "$VULN" report --text ;;
        --export) local files; files=$(vuln_export) || die "export failed"
                  echo "Report saved:"; sed 's/^/  /' <<<"$files"
                  echo "Download (on your computer):  scp $ADMIN_USER@$SERVER_ENDPOINT:$(basename "$(head -1 <<<"$files")") ."
                  email_report "SecBox $(host): vulnerability scan report — $("$VULN" report --summary)" "$(cat "$(sed -n 2p <<<"$files")")" "$(head -1 <<<"$files")" $files \
                    && email_ready && echo "Emailed to $RESEND_TO" || true ;;
        *) die "usage: secbox vulnscan report [--export]" ;;
      esac ;;
    fix)     with_lock; vuln_fix "$@" ;;
    confirm) vuln_confirm "$@" ;;
    revert)  with_lock; vuln_revert "$@" ;;
    history) (( $# == 0 )) || die "usage: secbox vulnscan history"; "$VULN" history ;;
    list)    (( $# == 0 )) || die "usage: secbox vulnscan list"; "$VULN" list ;;
    keys)    vuln_keys "$@" ;;
    autofix)
      case ${1:-status} in
        on)  (( $# == 1 )) || die "usage: secbox vulnscan autofix on|off|status"; cmd_set VULN_AUTOFIX safe >/dev/null
             echo "Vulnerability auto-fix is ON: after each weekly scan (and when a security update is near its deadline),"
             echo "SAFE fixes are applied with the full QA flow (backup, self-test before/after, rollback on failure)."
             echo "Risky fixes (SSH, firewall, accounts, network, reboot) are never automatic: they wait for: sudo secbox vulnscan fix <id>"
             echo "Right now:"; vuln_fix --all-safe --dry-run 2>&1 | sed 's/^/  /' ;;
        off) (( $# == 1 )) || die "usage: secbox vulnscan autofix on|off|status"; cmd_set VULN_AUTOFIX off >/dev/null; echo "Vulnerability auto-fix is OFF." ;;
        status) (( $# <= 1 )) || die "usage: secbox vulnscan autofix on|off|status"; echo "Auto-fix: $(vuln_autofix_state)" ;;
        *) die "usage: secbox vulnscan autofix on|off|status" ;;
      esac ;;
    *) die "usage: secbox vulnscan run|report [--export]|fix ...|confirm|history|list|keys|autofix" ;;
  esac
}

# ----------------------------------------------------------------------------- QA: updates
cmd_update() {
  opts_only "--yes" "$@"
  need_root update; load_env
  local pre post new n ans
  info "QA 1/5  Self-test BEFORE changes"
  cmd_selftest --quiet || true
  pre=$(st_fails)
  [[ -n $pre ]] && { echo "  Already failing before update:"; echo "$pre"; }

  info "QA 2/5  Safety backup of configuration"
  cmd_backup --quiet || die "backup failed — update cancelled, nothing changed"
  echo "  saved: $(ls -1t "$BACKUP_DIR"/*.gpg | head -1)"

  info "QA 3/5  Checking for updates"
  apt-get -q -o DPkg::Lock::Timeout=300 update >/dev/null
  n=$(apt-get -s full-upgrade 2>/dev/null | grep -c '^Inst ' || true)
  if (( n == 0 )); then info "System is already fully up to date."; return 0; fi
  echo "  $n package(s) can be updated:"
  apt list --upgradable 2>/dev/null | tail -n +2 | cut -d/ -f1 | head -40 | sed 's/^/    - /'
  echo "  TIP: for big updates, take a Vultr snapshot first (Vultr dashboard -> server -> Snapshots)."
  if [[ ${1:-} != --yes ]]; then
    read -rp "  Install these updates now? [y/N] " ans
    [[ $ans == [yY]* ]] || { echo "  Cancelled. Nothing changed."; return 0; }
  fi

  info "QA 4/5  Installing updates"
  DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get -y -q -o DPkg::Lock::Timeout=300 \
    -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold full-upgrade

  info "QA 5/5  Self-test AFTER changes"
  new=$(st_new_fails "$pre")
  echo
  if [[ -n $new ]]; then
    echo "QA FAILED — these checks broke during the update:"
    echo "$new"
    echo
    echo "Roll back settings:  sudo secbox restore   (pick the backup from step 2)"
    echo "Roll back packages:  restore your Vultr snapshot"
    notify "SecBox $(host): update QA FAILED" high "x" "Broken after update: $new"
    return 1
  fi
  echo "QA PASSED — updates installed and every check that passed before still passes."
  [[ -f /var/run/reboot-required ]] && echo "A reboot is needed to finish (kernel/system update):  sudo reboot"
  logger -t secbox "update QA passed ($n packages)" || true
}

# ----------------------------------------------------------------------------- backups & restore
cmd_backups() {
  need_root backups
  local f
  shopt -s nullglob
  local files=("$BACKUP_DIR"/*.gpg)
  (( ${#files[@]} )) || { echo "no backups yet (run: sudo secbox backup)"; return 0; }
  while IFS= read -r f; do
    printf '%-60s %8s  %s\n' "$(basename "$f")" "$(du -h "$f" | cut -f1)" "$(date -r "$f" '+%F %H:%M')"
  done < <(ls -1t "${files[@]}")
}

cmd_restore() {
  need_root restore; load_env
  (( $# <= 2 )) && [[ ${2:-} =~ ^(|--yes)$ && ${1:-} != -* ]] || die "usage: secbox restore [backup-file] [--yes]"
  local f=${1:-} tmp
  if [[ -z $f ]]; then
    f=$(ls -1t "$BACKUP_DIR"/*.gpg 2>/dev/null | head -1)
    [[ -n $f ]] || die "no backups found"
  fi
  [[ $f == */* ]] || f="$BACKUP_DIR/$f"
  [[ -f $f ]] || die "backup not found: $f"
  echo "Restore SecBox settings from: $(basename "$f")"
  echo "This replaces VPN keys/devices, firewall, DNS, SSH and fail2ban settings with the backup's versions."
  if [[ ${2:-} != --yes ]]; then
    local ans; read -rp "Type RESTORE to continue: " ans
    [[ $ans == RESTORE ]] || { echo "Cancelled."; return 0; }
  fi
  tmp=$(mktemp)
  gpg --batch --quiet --pinentry-mode loopback --passphrase-file "$ETC_DIR/backup.key" -d "$f" >"$tmp" \
    || { rm -f "$tmp"; die "cannot decrypt (was it made on another server? decrypt manually with your backup passphrase)"; }
  if ! backup_paths_ok "$tmp"; then
    rm -f "$tmp"; die "backup contains unexpected paths — refusing to restore"
  fi
  info "Taking a safety backup of the current settings first"
  cmd_backup --quiet || warn "pre-restore backup failed"
  tar -C / -xzf "$tmp"; rm -f "$tmp"
  load_env
  cmd_firewall --quiet
  systemctl restart wg-quick@wg0 unbound fail2ban || true
  if sshd -t; then systemctl restart ssh; else warn "restored SSH config is invalid; SSH NOT restarted"; fi
  info "Restored. Running QA self-test:"
  cmd_selftest || true
}

# ----------------------------------------------------------------------------- security events
cmd_events() {
  opts_only "" "$@"
  need_root events; load_env
  echo "SECURITY EVENTS  —  $(date -u '+%F %T UTC')"
  echo
  echo "== Successful SSH logins (last 24h)"
  journalctl -q -u ssh --since "-24h" --no-pager 2>/dev/null | grep -E 'Accepted (publickey|password)' \
    | awk '{for(i=1;i<=NF;i++){if($i=="for")u=$(i+1); if($i=="from")ip=$(i+1)}; print "  " $1" "$2" "$3"  user="u"  from="ip}' \
    | tail -20 || true
  echo
  echo "== Failed / rejected SSH attempts (last 24h): $(journalctl -q -u ssh --since '-24h' --no-pager 2>/dev/null \
        | grep -cE 'Invalid user|Failed |authentication failure|Connection closed by authenticating' || true)"
  echo
  echo "== Attackers banned by fail2ban"
  fail2ban-client status sshd 2>/dev/null | grep -E 'Currently banned|Total banned|Banned IP' | sed 's/^[ |`-]*/  /' || true
  grep -h ' Ban ' /var/log/fail2ban.log 2>/dev/null | tail -10 | awk '{print "  " $1" "$2"  " $NF}' || true
  echo
  echo "== Admin (sudo) activity — last 10"
  grep -E 'COMMAND=' /var/log/sudo.log 2>/dev/null | tail -10 | sed 's/^/  /' || echo "  none"
  echo
  echo "== Protected-file changes recorded by audit (today)"
  aureport -k --summary -ts today -i 2>/dev/null | sed -n '5,25p' | sed 's/^/  /' || echo "  none"
  echo
  echo "== VPN device changes (last 30 days)"
  journalctl -q -t secbox --since "-30d" --no-pager 2>/dev/null | grep -E 'device (added|removed)' \
    | awk '{$4=""; print "  " $0}' | tail -15 || true
  echo
  echo "== Alerts raised (last 7 days)"
  journalctl -q -t secbox --since "-7d" --no-pager 2>/dev/null | grep 'ALERT' | tail -15 | sed 's/^/  /' || true
  echo
  echo "== Blocked connection attempts at the firewall (last hour, sampled): $(journalctl -q -k --since '-1h' --no-pager 2>/dev/null | grep -c 'secbox-drop' || true)"
}

# ----------------------------------------------------------------------------- dispatch
main() {
  local cmd=${1:-help}; shift || true
  case $cmd in
    add)              cmd_add "$@" ;;
    show)             cmd_show "$@" ;;
    qr)               cmd_qr "$@" ;;
    export)           cmd_export "$@" ;;
    forget-key)       cmd_forget_key "$@" ;;
    remove|revoke)    cmd_remove "$@" ;;
    list|ls)          cmd_list "$@" ;;
    status)           cmd_status "$@" ;;
    firewall)         cmd_firewall "$@" ;;
    ssh-vpn-only)     cmd_ssh_vpn_only "$@" ;;
    isolation)        cmd_isolation "$@" ;;
    blocklist-update) cmd_blocklist_update "$@" ;;
    threatintel|threat-intel) cmd_threatintel "$@" ;;
    doh-refresh)      cmd_doh_refresh "$@" ;;
    vulnscan)         cmd_vulnscan "$@" ;;
    email)            cmd_email "$@" ;;
    allow)            cmd_allow "$@" ;;
    block)            cmd_block "$@" ;;
    health)           cmd_health "$@" ;;
    daily)            cmd_daily "$@" ;;
    weekly)           cmd_weekly "$@" ;;
    audit)            cmd_audit "$@" ;;
    aide-report)      cmd_aide_report "$@" ;;
    aide-accept)      cmd_aide_accept "$@" ;;
    backup)           cmd_backup "$@" ;;
    test-alert)       cmd_test_alert "$@" ;;
    events)           cmd_events "$@" ;;
    traffic)          cmd_traffic "$@" ;;
    forget)           cmd_forget "$@" ;;
    purge-logs)       cmd_purgelogs "$@" ;;
    flowguard)        cmd_flowguard "$@" ;;
    quarantine)       cmd_quarantine "$@" ;;
    release)          cmd_release "$@" ;;
    privacy)          cmd_privacy "$@" ;;
    ips)              cmd_ips "$@" ;;
    set)              cmd_set "$@" ;;
    selftest|qa)      cmd_selftest "$@" ;;
    seal)             cmd_seal "$@" ;;
    e8|essential-eight) cmd_e8 "$@" ;;
    gap)              cmd_gap "$@" ;;
    lockdown)         cmd_lockdown "$@" ;;
    e8-assess|assess) need_root e8-assess
                      if [[ "$*" == "report --export" ]]; then   # export, then email the files
                        load_env; /usr/local/sbin/secbox-e8 report --export || exit $?
                        f=$(ls -1t /home/"$ADMIN_USER"/essential-eight-report-*.html 2>/dev/null | head -1)
                        [[ -n $f ]] && email_report "SecBox $(host): Essential Eight assessment report" "$(cat "${f%.html}.txt" 2>/dev/null)" "$f" "$f" "${f%.html}.txt" \
                          && email_ready && echo "Emailed to $RESEND_TO"
                        exit 0
                      fi
                      exec /usr/local/sbin/secbox-e8 "$@" ;;
    mfa)              cmd_mfa "$@" ;;
    backup-test)      cmd_backup_test "$@" ;;
    tamper-check)     cmd_seal --check "$@" ;;
    modlock)          cmd_modlock "$@" ;;
    update)           cmd_update "$@" ;;
    backups)          cmd_backups "$@" ;;
    restore)          cmd_restore "$@" ;;
    panel)            need_root panel; exec /usr/local/sbin/secbox-panel ;;
    notify)           need_root notify; load_env; notify "${1:-SecBox}" "${2:-default}" "${3:-bell}" "${4:-}" ;;
    help|-h|--help)   cmd_help ;;
    *)                die "unknown command '$cmd' (see: secbox help)" ;;
  esac
}

main "$@"
SECBOX_CLI_EOF
chmod 750 /usr/local/sbin/secbox
cat >/usr/local/sbin/secbox-panel <<'SECBOX_PANEL_EOF'
#!/usr/bin/env bash
# =============================================================================
#  secbox-panel — terminal control panel for SecBox
#  Open with:  sudo secbox panel
#  Runs over your existing SSH session: no web server, no extra open ports.
#  Every action calls the audited 'secbox' command underneath.
# =============================================================================
set -uo pipefail

SB="${SECBOX_BIN:-/usr/local/sbin/secbox}"
ETC_DIR="${SECBOX_ETC:-/etc/secbox}"
CLIENT_DIR="$ETC_DIR/clients"
STATE_DIR="${SECBOX_STATE:-/var/lib/secbox}"
DEV_DIR="$STATE_DIR/devices"
BACKUP_DIR="${SECBOX_BACKUPS:-/var/backups/secbox}"
TITLE="SecBox Control Panel"

export NEWT_COLORS='
root=white,black
window=white,black
shadow=black,black
border=cyan,black
title=brightcyan,black
textbox=white,black
button=black,cyan
actbutton=black,brightcyan
compactbutton=white,black
listbox=white,black
actlistbox=black,cyan
sellistbox=brightcyan,black
actsellistbox=black,brightcyan
checkbox=white,black
actcheckbox=black,cyan
entry=white,black
label=brightcyan,black
helpline=black,cyan
roottext=brightcyan,black'

# ----------------------------------------------------------------------------- UI helpers
size() {
  local l=24 c=80
  read -r l c < <(stty size </dev/tty 2>/dev/null) || true
  [[ $l =~ ^[0-9]+$ ]] || l=24; [[ $c =~ ^[0-9]+$ ]] || c=80
  H=$(( l - 4 )); W=$(( c - 6 ))
  (( H < 18 )) && H=18; (( H > 40 )) && H=40
  (( W < 70 )) && W=70; (( W > 110 )) && W=110
  L=$(( H - 8 ))
}
# The UI is always drawn on /dev/tty; a chosen value (if any) comes back on stdout.
wt()     { whiptail --backtitle "$(backtitle)" "$@" 2>&1 >/dev/tty; }
menu()   { size; wt --title "$TITLE" --menu "$1" "$H" "$W" "$L" "${@:2}"; }
msg()    { size; wt --title "$TITLE" --msgbox "$1" "$H" "$W" >/dev/null; }
ask()    { size; wt --title "$TITLE" --yesno "$1" 14 "$W" >/dev/null; }
ask_no() { size; wt --title "$TITLE" --defaultno --yesno "$1" 14 "$W" >/dev/null; }
input()  { size; wt --title "$TITLE" --inputbox "$1" 11 "$W" "${2:-}"; }

show_text() { # title file
  size
  sed -i 's/\x1b\[[0-9;]*[A-Za-z]//g' "$2"
  wt --title "$1" --scrolltext --textbox "$2" "$H" "$W" >/dev/null
}
show_cmd() { # title command...   (capture output into a scrollable window)
  local t=$1; shift
  local tmp; tmp=$(mktemp)
  { "$@"; } >"$tmp" 2>&1
  [[ -s $tmp ]] || echo "(no output)" >"$tmp"
  show_text "$t" "$tmp"; rm -f "$tmp"
}
run_term() { # run interactively in the plain terminal (QR codes, prompts, long jobs)
  clear
  "$@"
  echo
  read -rp "Press Enter to return to the control panel... " _
}

backtitle() {
  local health devs sshp
  health=$(cat "$STATE_DIR/health.last" 2>/dev/null | head -1)
  [[ -n $health ]] && health="PROBLEM: $health" || health="health OK"
  devs=$(ls -1 "$CLIENT_DIR"/*.conf 2>/dev/null | wc -l)
  sshp=$(grep -E '^SSH_PUBLIC=' "$ETC_DIR/secbox.env" 2>/dev/null | cut -d'"' -f2)
  echo "SecBox on $(hostname -s)  |  $health  |  $devs VPN device(s)  |  SSH open to internet: ${sshp:-?}"
}

device_names() { local f; for f in "$CLIENT_DIR"/*.conf; do [[ -e $f ]] && basename "$f" .conf; done; }

pick_device() { # prompt [allow_other]
  local items=() n ip
  while read -r n; do
    [[ -n $n ]] || continue
    ip=$(awk -F'[ =,/]+' '/^Address/{print $2; exit}' "$CLIENT_DIR/$n.conf" 2>/dev/null)
    items+=("$n" "VPN $ip")
  done < <(device_names)
  [[ ${2:-} == other ]] && items+=("+other" "A device not on the VPN (e.g. smart TV, work laptop)")
  if (( ${#items[@]} == 0 )); then msg "No VPN devices yet.\n\nAdd one first: Devices -> Add a device."; return 1; fi
  local sel; sel=$(menu "$1" "${items[@]}") || return 1
  if [[ $sel == "+other" ]]; then
    sel=$(input "Name for this device (letters, numbers, - or _):") || return 1
  fi
  [[ $sel =~ ^[A-Za-z0-9_-]{1,32}$ ]] || { msg "Invalid name."; return 1; }
  echo "$sel"
}

show_lists() {
  echo "== ALWAYS ALLOWED";  grep -v '^[[:space:]]*$' "$ETC_DIR/allowlist.txt" 2>/dev/null || echo "(none)"
  echo; echo "== ALWAYS BLOCKED"; grep -v '^[[:space:]]*$' "$ETC_DIR/blocklist-custom.txt" 2>/dev/null || echo "(none)"
  echo; echo "Blocklist size: $(cat "$STATE_DIR/blocklist-count" 2>/dev/null || echo '?') domains"
}

valid_domain() { [[ ${1:-} =~ ^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]]; }

# ----------------------------------------------------------------------------- device security checklists
# Format: id|what should be true (short)|how to fix it
checklist() {
  case $1 in
  windows) cat <<'EOF'
updates|Windows fully updated, auto-updates on|Settings > Windows Update > Check for updates. Install everything, restart, repeat until none left. Turn on "Get the latest updates as soon as they're available".
supported|Windows 11 (Windows 10 support ended Oct 2025)|Windows 10 no longer gets free security fixes. Upgrade to Windows 11 (Settings > Windows Update) or enrol in Extended Security Updates.
defender|Microsoft Defender real-time protection on|Windows Security > Virus & threat protection > Manage settings > Real-time protection ON, Tamper protection ON. Run a Quick scan.
firewall|Windows Firewall on for all networks|Windows Security > Firewall & network protection > turn ON for Domain, Private and Public networks.
bitlocker|Disk encryption (BitLocker/Device encryption) on|Settings > Privacy & security > Device encryption > ON (Pro: Control Panel > BitLocker). Save the recovery key in your password manager.
killswitch|WireGuard: "Block untunneled traffic" ticked|WireGuard app > select tunnel > Edit > tick "Block untunneled traffic (kill-switch)" > Save.
smartscreen|SmartScreen / reputation protection on|Windows Security > App & browser control > Reputation-based protection settings > turn all ON.
stdaccount|Daily account is Standard, not Administrator|Settings > Accounts > Other users > add a Standard account for daily use; keep the admin account only for installs.
browser|Browser up to date|Edge: menu > Help and feedback > About. Chrome: menu > Help > About. Remove extensions you don't use.
lock|Screen locks automatically with PIN/password|Settings > Accounts > Sign-in options: Windows Hello PIN. Settings > System > Power: screen off after 5-10 min.
mfa|Microsoft account protected with 2FA|account.microsoft.com > Security > Advanced security options > Two-step verification ON.
macros|E8: Office macros from the internet blocked|Office > File > Options > Trust Center > Trust Center Settings > Macro Settings: "Disable all macros except digitally signed macros". Never click "Enable Content" on a downloaded file.
appcontrol|E8: Smart App Control (or SmartScreen) blocks unknown apps|Windows Security > App & browser control > Smart App Control: On (needs a clean Windows 11 install; otherwise keep Reputation-based protection fully ON).
apphard|E8: browser & Office hardened|Edge: Settings > Privacy > Enhanced security: Strict. Office: Trust Center > Protected View: tick all three. Control Panel > Programs > Turn Windows features on/off: untick "Windows PowerShell 2.0".
patch2w|E8: patches installed within 2 weeks (48h if exploited)|Check Windows Update and app updates (Store > Library > Get updates) at least weekly; restart when asked.
backup|E8: important files backed up and restore tested|Settings > Accounts > Windows backup (OneDrive) ON, plus a copy on an external drive you unplug afterwards. Restore one file to prove it works.
EOF
  ;;
  macos) cat <<'EOF'
updates|macOS updated, automatic updates on|System Settings > General > Software Update > Update Now; click (i) next to Automatic updates and turn everything ON.
supported|macOS version still supported by Apple|Apple patches roughly the latest 3 macOS versions. If Software Update offers a major upgrade, install it; very old Macs that can't upgrade should be replaced.
filevault|FileVault disk encryption on|System Settings > Privacy & Security > FileVault > Turn On. Store the recovery key safely.
firewall|macOS firewall on|System Settings > Network > Firewall > ON. Options: enable Stealth Mode.
gatekeeper|Apps only from App Store & identified developers|System Settings > Privacy & Security > Security > "App Store and identified developers".
ondemand|WireGuard On-Demand on (always protected)|WireGuard app > select tunnel > Edit > tick On-Demand for Ethernet and Wi-Fi > Save.
lock|Password required right after sleep/screensaver|System Settings > Lock Screen > "Require password after screen saver begins or display is turned off" = Immediately.
stdaccount|Daily account is Standard, not Admin|System Settings > Users & Groups > add a Standard user for daily use.
findmy|Find My Mac on|System Settings > [your name] > iCloud > Find My Mac ON.
mfa|Apple Account has two-factor authentication|System Settings > [your name] > Sign-In & Security > Two-Factor Authentication ON.
macros|E8: Office macros blocked (if Microsoft Office installed)|Word/Excel > Settings > Security: "Disable all macros without notification" (or signed only). Never enable content in downloaded files.
patch2w|E8: patches installed within 2 weeks (48h if exploited)|System Settings > General > Software Update weekly; App Store > Updates; restart when asked.
backup|E8: Time Machine backup on and restore tested|System Settings > General > Time Machine > Add Backup Disk (unplug it afterwards). Restore one file via Time Machine to prove it works.
EOF
  ;;
  ios) cat <<'EOF'
updates|iOS/iPadOS updated, automatic updates on|Settings > General > Software Update > install; Automatic Updates > turn all ON (including Security Responses).
supported|Device still gets iOS updates|If Software Update says your iPhone can't get the current iOS, it will stop receiving fixes - plan to replace it.
passcode|6+ digit passcode with Face ID / Touch ID|Settings > Face ID & Passcode > Change Passcode > Passcode Options: 6-digit or custom alphanumeric.
ondemand|WireGuard On-Demand on (always protected)|WireGuard app > tunnel > Edit > On-Demand: Cellular ON and Wi-Fi ON > Save.
stolen|Stolen Device Protection on|Settings > Face ID & Passcode > Stolen Device Protection > ON.
findmy|Find My iPhone on|Settings > [your name] > Find My > Find My iPhone ON (incl. Send Last Location).
mfa|Apple Account two-factor authentication on|Settings > [your name] > Sign-In & Security > Two-Factor Authentication.
profiles|No unknown profiles or device management|Settings > General > VPN & Device Management: remove anything you didn't install (keep WireGuard).
safety|App permissions reviewed (Safety Check)|Settings > Privacy & Security > Safety Check > Manage Sharing & Access: remove access you don't recognise.
backup|E8: iCloud Backup on|Settings > [your name] > iCloud > iCloud Backup > ON, then Back Up Now.
EOF
  ;;
  android) cat <<'EOF'
updates|Android security patch less than 2 months old|Settings > System > Software update and Settings > Security > Security update / Google Play system update. Install all.
supported|Phone still receives security updates|If the security patch date is over 6 months old and no update is offered, the maker has stopped support - plan to replace it.
playprotect|Google Play Protect on|Play Store > profile icon > Play Protect > Settings > "Scan apps with Play Protect" ON. Tap Scan.
alwayson|Always-on VPN + Block connections without VPN|Settings > Network & internet > VPN > gear next to WireGuard > Always-on VPN ON and Block connections without VPN ON.
privatedns|Private DNS set to Off or Automatic|Settings > Network & internet > Private DNS > Off (or Automatic). Otherwise SecBox's filtering is bypassed.
unknownapps|"Install unknown apps" allowed for no app|Settings > Apps > Special app access > Install unknown apps: set every app to Not allowed.
lock|Strong screen lock (PIN 6+ / password)|Settings > Security > Screen lock. Avoid pattern or 4-digit PIN.
findmy|Find My Device on|Settings > Google > Find My Device > ON.
mfa|Google account 2-Step Verification on|myaccount.google.com > Security > 2-Step Verification. Add a passkey.
backup|E8: Google One / device backup on|Settings > Google > Backup > Backup by Google One ON, then Back up now.
EOF
  ;;
  linux) cat <<'EOF'
updates|Automatic security updates on|Debian/Ubuntu: sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades. Fedora: sudo dnf install dnf-automatic.
supported|Distribution release still supported|Check your release's end-of-life date (e.g. Ubuntu LTS = 5 years). Upgrade before it ends: sudo do-release-upgrade.
firewall|Firewall on (deny incoming)|Ubuntu: sudo ufw default deny incoming && sudo ufw enable. Fedora: firewalld is on by default.
disk|Full-disk encryption (LUKS)|Chosen at install time. If not encrypted, back up and reinstall with encryption, or at least encrypt home/backups.
wgboot|WireGuard starts at boot|sudo systemctl enable --now wg-quick@secbox
ssh|SSH server off, or keys-only|If you don't need it: sudo systemctl disable --now ssh. Otherwise set PasswordAuthentication no.
user|Daily user is not root; sudo asks for a password|Never log in as root. Check: sudo -k; sudo true (should ask for your password).
lock|Screen locks automatically|Settings > Privacy > Screen Lock: automatic lock on, delay 5 min or less.
noexec|E8: programs can't run from /tmp or home downloads|Add "nosuid,nodev,noexec" to /tmp (and /var/tmp, /dev/shm) in /etc/fstab, then reboot. Keep AppArmor enabled (sudo aa-status).
backup|E8: backups automatic, offline copy, restore tested|Ubuntu: Deja Dup (Backups app) to an external drive you unplug afterwards; restore one file to prove it works.
EOF
  ;;
  privacy_windows) cat <<'EOF'
diag|Optional diagnostic data OFF|Settings > Privacy & security > Diagnostics & feedback > "Send optional diagnostic data" OFF, Tailored experiences OFF, Feedback frequency: Never.
adid|Advertising ID and ad tracking OFF|Settings > Privacy & security > General: turn all four options OFF.
location|Location only for apps that truly need it|Settings > Privacy & security > Location: turn off for every app that doesn't need it (or Location services off).
cammic|Camera & microphone limited to apps you use|Settings > Privacy & security > Camera / Microphone: switch off apps that don't need them.
activity|Activity history OFF|Settings > Privacy & security > Activity history: "Store my activity history on this device" OFF, clear history.
bgapps|Background activity blocked for unneeded apps|Settings > Apps > Installed apps > (app) > Advanced options > Background apps permissions: Never.
recall|Recall / AI snapshots OFF (Copilot+ PCs)|Settings > Privacy & security > Recall & snapshots: Save snapshots OFF, delete snapshots.
search|Cloud/Bing search in Start OFF|Settings > Privacy & security > Search permissions: Cloud content search OFF, Search history OFF.
browser|Browser tracking prevention = Strict|Edge: Settings > Privacy, search & services > Tracking prevention: Strict. Chrome: Settings > Privacy > Third-party cookies: Block.
startup|Unneeded startup apps disabled|Settings > Apps > Startup: switch off everything you don't need running.
EOF
  ;;
  privacy_macos) cat <<'EOF'
analytics|Share Mac Analytics & improvements OFF|System Settings > Privacy & Security > Analytics & Improvements: turn every option OFF.
ads|Personalised Apple ads OFF|System Settings > Privacy & Security > Apple Advertising > Personalised Ads OFF.
location|Location Services only for apps that need it|System Settings > Privacy & Security > Location Services: untick apps that don't need it; Details > System Services: turn off location-based suggestions/ads.
sensitive|Disk/Accessibility/Screen access: trusted apps only|System Settings > Privacy & Security: review Full Disk Access, Accessibility, Screen & System Audio Recording, Input Monitoring - remove anything unknown.
cammic|Camera & microphone limited|System Settings > Privacy & Security > Camera / Microphone: remove apps that don't need them.
safari|Safari: cross-site tracking blocked, IP hidden|Safari > Settings > Privacy: tick Prevent cross-site tracking; Hide IP address: From Trackers.
login|Login items & background apps reviewed|System Settings > General > Login Items & Extensions: remove unknown items and "Allow in the Background" apps you don't need.
siri|Siri & dictation history not shared|System Settings > Privacy & Security > Analytics & Improvements > Improve Siri & Dictation OFF; Siri > Delete Siri & Dictation History.
EOF
  ;;
  privacy_ios) cat <<'EOF'
att|"Allow Apps to Request to Track" OFF|Settings > Privacy & Security > Tracking > Allow Apps to Request to Track OFF.
location|Location "While Using" only, Precise off if unneeded|Settings > Privacy & Security > Location Services: set each app to Never / While Using; turn Precise Location off for apps like weather & shopping.
mobiledata|Mobile data OFF for apps that don't need it|Settings > Mobile/Cellular: scroll to the app list and switch off apps that shouldn't use mobile data.
bgrefresh|Background App Refresh only for essential apps|Settings > General > Background App Refresh: turn off for everything except messaging/maps you rely on.
analytics|Share iPhone Analytics OFF|Settings > Privacy & Security > Analytics & Improvements: all OFF.
ads|Personalised Ads OFF|Settings > Privacy & Security > Apple Advertising > Personalised Ads OFF.
photos|Photos & Contacts access limited|Settings > Privacy & Security > Photos: use "Limited Access" / None; Contacts: remove apps that don't need them.
localnet|Local Network / Bluetooth access limited|Settings > Privacy & Security > Local Network and Bluetooth: switch off apps that don't need them.
mail|Mail Privacy Protection ON|Settings > Apps > Mail > Privacy Protection > Protect Mail Activity ON.
safari|Safari: cross-site tracking + fingerprinting blocked|Settings > Apps > Safari: Prevent Cross-Site Tracking ON; Advanced > Advanced Tracking and Fingerprinting Protection: All Browsing.
EOF
  ;;
  privacy_android) cat <<'EOF'
adid|Advertising ID deleted|Settings > Privacy (or Security & privacy > More privacy settings) > Ads > Delete advertising ID.
location|Location "only while using", approximate if possible|Settings > Location > App location permissions: set apps to Allow only while using / Don't allow; turn off "Use precise location" for non-navigation apps.
permmgr|Permissions reviewed: camera, mic, contacts, files|Settings > Security & privacy > Privacy > Permission manager: remove permissions apps don't need.
bgdata|Background data OFF for apps that don't need it|Settings > Apps > (app) > Mobile data & Wi-Fi > Background data OFF. Do this for social, shopping and game apps.
datasaver|Data Saver ON (limits background data, optional)|Settings > Network & internet > Data Saver ON; whitelist only apps that need background data.
unused|"Pause app activity if unused" ON|Settings > Apps > (app) > Pause app activity if unused ON (removes permissions from apps you stopped using).
usage|Usage & diagnostics sharing OFF|Settings > Google > All services > Usage & diagnostics OFF; Settings > Privacy > Android System Intelligence: review.
scanning|Wi-Fi & Bluetooth scanning OFF|Settings > Location > Location services > Wi-Fi scanning OFF, Bluetooth scanning OFF.
activity|Google Web & App / Location history auto-delete|myactivity.google.com > Activity controls: Web & App Activity auto-delete 3 months; Timeline/Location history OFF.
EOF
  ;;
  privacy_linux) cat <<'EOF'
telemetry|Distro telemetry/reporting OFF|Ubuntu: sudo apt purge popularity-contest ubuntu-report apport-noui; Settings > Privacy > Diagnostics: Never.
browser|Browser tracking protection Strict|Firefox: Settings > Privacy & Security > Enhanced Tracking Protection: Strict. Disable Firefox telemetry (Data Collection: untick all).
sandbox|Flatpak/Snap app permissions reviewed|Install Flatseal (flatpak) to remove unneeded filesystem/network/device access; snap: snap connections <app>.
services|No unneeded listening network services|Run: sudo ss -tulpn  - disable anything you don't need (sudo systemctl disable --now <service>).
location|Location services OFF|Settings > Privacy > Location Services OFF (geoclue).
recent|Recent files / file history limited|Settings > Privacy > File History & Trash: shorten or disable history.
EOF
  ;;
  privacy_router) cat <<'EOF'
tvacr|Smart TV viewing-data (ACR) OFF|Samsung: Settings > Support > Terms & Privacy > Viewing Information Services OFF. LG: Live Plus OFF. Sony/Google TV: Usage & diagnostics OFF. Also turn off "Interest-based ads".
voice|Voice assistant recordings not kept|Alexa app > Settings > Alexa Privacy > Manage Your Alexa Data: don't save recordings. Google Home: myactivity.google.com > Voice & audio OFF.
cameras|Cameras: local storage or end-to-end encryption ON|In each camera's app enable end-to-end encryption (if offered) or record to local SD/NVR; turn off cloud sharing you don't use.
analytics|Usage/analytics sharing OFF in each device app|Open every smart-home app (TV, plugs, vacuum, doorbell): Settings > Privacy - turn off analytics, personalised ads, "improve product".
accounts|Each smart-home account: unique password + 2FA|Use your password manager; enable 2FA in each vendor app.
updates|Auto-updates ON for every smart device|Check each device app for firmware auto-update and enable it.
unused|Unused smart devices unplugged / removed|Factory-reset and remove devices you no longer use, and delete them from vendor accounts.
EOF
  ;;
  router) cat <<'EOF'
firmware|Router firmware up to date, auto-update on|Log into the router (often 192.168.1.1 or the maker's app) > Firmware/Update. Turn on automatic updates.
supported|Router still supported by the maker|Search "<model> end of life". Unsupported routers no longer get fixes - replace them (choose one with WireGuard support).
adminpass|Admin password changed from the default|Router settings > Administration: set a long unique password stored in your password manager.
wpa|Wi-Fi: WPA3 (or WPA2-AES) + strong passphrase|Wireless settings > Security: WPA3-Personal or WPA2/WPA3; passphrase 16+ characters. Never WEP/WPA/TKIP.
wps|WPS turned off|Wireless settings > WPS > Disable (WPS PINs can be brute-forced).
upnp|UPnP off (unless a game console needs it)|Advanced/NAT settings > UPnP > Off. Stops malware opening ports automatically.
remote|Remote / cloud admin off|Administration > Remote management (WAN access) > Off.
iot|Smart-home gadgets on guest/separate network|Wireless > Guest network: put cameras, plugs, TVs on it so they can't reach your computers.
vpn|Router's WireGuard client connected to SecBox|VPN client > WireGuard > import this device's .conf (sudo secbox export <name>) > Connect.
EOF
  ;;
  esac
}

os_label() {
  case $1 in
    windows) echo "Windows PC";; macos) echo "Mac";; ios) echo "iPhone / iPad";;
    android) echo "Android";; linux) echo "Linux PC";; router) echo "Router / smart-home";; *) echo "?";;
  esac
}

# Build the fix-it report for a reviewed device -> stdout
kind_list() { [[ $1 == privacy ]] && echo "privacy_$2" || echo "$2"; }
kind_file() { [[ $1 == privacy ]] && echo "$DEV_DIR/$2.pchecks" || echo "$DEV_DIR/$2.checks"; }
kind_word() { [[ $1 == privacy ]] && echo "PRIVACY" || echo "SECURITY"; }

device_report() { # name [security|privacy]
  local name=$1 kind=${2:-security} os total=0 ok=0 id label fix missing=""
  os=$(cat "$DEV_DIR/$name.os" 2>/dev/null) || { echo "Not reviewed yet."; return; }
  [[ -f $(kind_file "$kind" "$name") ]] || { echo "No $(kind_word "$kind" | tr A-Z a-z) review done for '$name' yet."; return; }
  local checks; checks=$(cat "$(kind_file "$kind" "$name")" 2>/dev/null || true)
  while IFS='|' read -r id label fix; do
    [[ -n $id ]] || continue
    total=$((total+1))
    if grep -qx "$id" <<<"$checks"; then ok=$((ok+1))
    else missing+="[ ] ${label}"$'\n'"    FIX: ${fix}"$'\n\n'; fi
  done < <(checklist "$(kind_list "$kind" "$os")")
  local pct=0; (( total > 0 )) && pct=$(( ok * 100 / total ))
  local grade="AT RISK"; (( pct >= 60 )) && grade="NEEDS WORK"; (( pct >= 90 )) && grade="GOOD"; (( pct == 100 )) && grade="EXCELLENT"
  echo "DEVICE $(kind_word "$kind") REVIEW: $name ($(os_label "$os"))"
  echo "Reviewed: $(date -r "$(kind_file "$kind" "$name")" '+%F %H:%M' 2>/dev/null || echo '?')"
  echo "Score: $ok / $total  ($pct%)  —  $grade"
  echo
  if [[ -n $missing ]]; then
    if [[ $kind == privacy ]]; then echo "DATA YOUR APPS / DEVICE CAN STILL TAKE — HOW TO STOP IT:"
    else echo "WEAK SPOTS TO FIX (most important first):"; fi
    echo
    printf '%s' "$missing"
    echo "When you've fixed them, run the review again to update the score."
  else
    echo "Every check passed. Re-review this device monthly, and after any major OS update."
  fi
}

review_device() { # [security|privacy]
  local kind=${1:-security} name os prev args=() id label fix status sel
  name=$(pick_device "Which device are you checking?" other) || return
  install -d -m 700 "$DEV_DIR"
  prev=$(cat "$DEV_DIR/$name.os" 2>/dev/null || true)
  size
  os=$(wt --title "$TITLE" --default-item "${prev:-windows}" --menu \
        "What kind of device is '$name'?" "$H" "$W" "$L" \
        windows "Windows PC" macos "Mac" ios "iPhone / iPad" android "Android phone / tablet" \
        linux "Linux PC" router "Router / smart-home device") || return
  echo "$os" >"$DEV_DIR/$name.os"
  local checks; checks=$(cat "$(kind_file "$kind" "$name")" 2>/dev/null || true)
  while IFS='|' read -r id label fix; do
    [[ -n $id ]] || continue
    status=OFF; grep -qx "$id" <<<"$checks" && status=ON
    args+=("$id" "$label" "$status")
  done < <(checklist "$(kind_list "$kind" "$os")")
  size
  sel=$(wt --title "$(kind_word "$kind") review: $name" --separate-output --checklist \
    "Pick up '$name' and check each item.\nTick (SPACE) everything that is TRUE right now, then press ENTER.\nUnticked items become your fix list." \
    "$H" "$W" "$L" "${args[@]}") || return
  echo "$sel" >"$(kind_file "$kind" "$name")"
  date '+%F %H:%M' >"$DEV_DIR/$name.reviewed"
  logger -t secbox "device $kind review: $name ($os) $(wc -w <<<"$sel")/$(( ${#args[@]} / 3 )) checks passed" 2>/dev/null || true
  local tmp; tmp=$(mktemp); device_report "$name" "$kind" >"$tmp"; show_text "Results: $name" "$tmp"; rm -f "$tmp"
}

score() { # name os kind -> "ok/total" or "-"
  local f total ok=0 id; f=$(kind_file "$3" "$1")
  [[ -f $f ]] || { echo "-"; return; }
  total=$(checklist "$(kind_list "$3" "$2")" | grep -c .)
  while read -r id; do
    [[ -n $id ]] && checklist "$(kind_list "$3" "$2")" | cut -d'|' -f1 | grep -x "$id" >/dev/null && ok=$((ok+1))
  done <"$f"
  echo "$ok/$total"
}

fleet_overview() {
  local f name os total ok tmp
  tmp=$(mktemp)
  {
    printf '%-18s %-20s %-9s %-9s %-18s\n' DEVICE TYPE SECURITY PRIVACY "LAST REVIEWED"
    printf '%-18s %-20s %-9s %-9s %-18s\n' ------ ---- -------- ------- -------------
    shopt -s nullglob
    for f in "$DEV_DIR"/*.os; do
      name=$(basename "$f" .os); os=$(cat "$f")
      printf '%-18s %-20s %-9s %-9s %-18s\n' "$name" "$(os_label "$os")" "$(score "$name" "$os" security)" \
        "$(score "$name" "$os" privacy)" "$(cat "$DEV_DIR/$name.reviewed" 2>/dev/null)"
    done
    echo
    echo "Not yet reviewed:"
    local n any=no
    while read -r n; do [[ -n $n && ! -f $DEV_DIR/$n.os ]] && { echo "  - $n"; any=yes; }; done < <(device_names)
    [[ $any == no ]] && echo "  (none)"
    echo
    echo "Tip: review every device monthly and after major updates."
  } >"$tmp"
  show_text "Device security overview" "$tmp"; rm -f "$tmp"
}

vuln_guide() {
  local tmp; tmp=$(mktemp)
  cat >"$tmp" <<'EOF'
HOW TO CHECK A DEVICE FOR KNOWN VULNERABILITIES (manual)

Most real-world break-ins use known, already-fixed flaws. A device is
vulnerable mainly when it is (1) missing updates or (2) no longer supported.

1. IS IT STILL SUPPORTED?
   Search "<device model or OS version> end of life".
   Unsupported = no more security fixes = replace or upgrade it.

2. IS IT FULLY PATCHED?
   Open the device's update screen and install everything, then check again.
   Phones: compare the "security patch level" date with today's date.

3. ANY URGENT KNOWN FLAWS?
   - CISA Known Exploited Vulnerabilities catalog: cisa.gov/known-exploited-vulnerabilities-catalog
     (flaws attackers are actively using - search your device/app name)
   - Australian Cyber Security Centre alerts: cyber.gov.au  (free alert sign-up)
   - Vendor security pages: Microsoft MSRC, Apple Security Releases,
     Android Security Bulletins, your router maker's support page.

4. APPS AND BROWSERS
   Update every app and browser; uninstall apps you don't use.

5. RUN THE DEVICE REVIEW IN THIS PANEL
   It records what's done and gives fix steps for the rest.

6. THE SERVER ITSELF
   Updates, QA & backups -> "Check & install updates (with QA)"
   Monitoring -> "Security audit (Lynis)" for the server's hardening score.
EOF
  show_text "Finding vulnerabilities" "$tmp"; rm -f "$tmp"
}

# ----------------------------------------------------------------------------- menus
menu_devices() {
  local c n
  while true; do
    c=$(menu "VPN devices — each phone, computer or router gets its own profile." \
      add    "Add a device (shows QR code to scan)" \
      list   "List devices, last seen, data used" \
      qr     "Show a device's QR code again" \
      show   "Show a device's config text (computers / routers)" \
      export "Copy a device's .conf to your home folder for download" \
      forget "Wipe a device's private key from the server (after import)" \
      remove "Revoke a device (lost / stolen / replaced)" \
      back   "<- Back") || return
    case $c in
      add)
        n=$(input "Name for the new device (e.g. phone, laptop, router):") || continue
        [[ $n =~ ^[A-Za-z0-9_-]{1,32}$ ]] || { msg "Use 1-32 letters, numbers, - or _."; continue; }
        run_term "$SB" add "$n" ;;
      list)   show_cmd "VPN devices" "$SB" list ;;
      qr)     n=$(pick_device "Show QR code for:") && run_term "$SB" qr "$n" ;;
      show)   n=$(pick_device "Show config for:") && run_term "$SB" show "$n" ;;
      export) n=$(pick_device "Export config for:") && show_cmd "Export" "$SB" export "$n" ;;
      forget) n=$(pick_device "Wipe stored key for:") && \
                ask_no "Only do this AFTER '$n' is imported and working.\nYou won't be able to show its QR code again.\n\nContinue?" && \
                show_cmd "Key removed" "$SB" forget-key "$n" ;;
      remove) n=$(pick_device "Revoke which device?") && \
                ask_no "Revoke '$n'? It will lose VPN access immediately.\nThis cannot be undone (you'd add it again as new)." && \
                { show_cmd "Device revoked" "$SB" remove "$n"; rm -f "$DEV_DIR/$n".{os,checks,pchecks,reviewed}; } ;;
      back) return ;;
    esac
  done
}

menu_review() {
  local c
  while true; do
    c=$(menu "Find and fix weak spots on your devices (manual check with step-by-step fixes)." \
      review   "Security review of a device (checklist + fix list)" \
      privacy  "Privacy review: stop apps taking more data than they need" \
      lockdown "Browser lockdown pack (SafeSearch, extension & search-engine lock)" \
      overview "Overview: scores for all devices" \
      report   "Show a device's last fix list" \
      guide    "How to check a device for known vulnerabilities" \
      back     "<- Back") || return
    case $c in
      review)   review_device security ;;
      privacy)  review_device privacy ;;
      lockdown) local n; n=$(pick_device "Build a browser lockdown pack for:" other) || continue
                show_cmd "Browser lockdown pack: $n" "$SB" lockdown "$n" ;;
      overview) fleet_overview ;;
      report)   local n; n=$(pick_device "Fix list for:" other) || continue
                local tmp; tmp=$(mktemp); { device_report "$n" security; echo; echo "--------------------------------------------"; echo; device_report "$n" privacy; } >"$tmp"
                show_text "Fix list: $n" "$tmp"; rm -f "$tmp" ;;
      guide)    vuln_guide ;;
      back)     return ;;
    esac
  done
}

env_get() { grep -E "^$1=" "$ETC_DIR/secbox.env" 2>/dev/null | tail -1 | cut -d'"' -f2; }

data_explainer() {
  local tmp; tmp=$(mktemp)
  cat >"$tmp" <<'EOF'
HOW SECBOX WATCHES AND CONTROLS YOUR DATA

Every byte a connected device sends to the internet passes through SecBox.

WHAT IT SEES (for every device)
 - How much data it sends out and receives, hour by hour
 - Which services it contacts (every DNS lookup) and which it was blocked from
 - The server name of every encrypted connection (TLS SNI), when intrusion
   prevention is on
 - Which sites a device resolves privately, bypassing the filter (a sign of
   browser/antivirus "secure DNS")

HOW LITTLE IT KEEPS (data minimisation)
 - All of the above is kept only long enough to raise alerts and reports -
   by default 1 day - then deleted automatically. Set it under "How long
   activity logs are kept", or turn site logging off entirely ("Record
   which sites each device visits").
 - SecBox never records the content of your traffic, only these summaries.
 - "Delete a device's stored activity" and "Wipe all logs" erase it on demand.
 - What is kept is stored only on YOUR server, readable only by root.
 - The security audit log (who logged in, admin actions) is separate and
   kept for the Essential Eight; it holds no browsing data.

WHAT IT DOES ABOUT IT
 - Blocks trackers, analytics and operating-system telemetry for all apps
   (privacy level strict/max), so apps can't send that data at all
 - Blocks malware, phishing and command-and-control servers (DNS + IPS)
 - Stops apps hiding their traffic with their own encrypted DNS (DoH/DoT)
 - Alerts you when a device uploads far more than usual, and can quarantine
   it automatically
 - Quarantine cuts a device off instantly while you investigate

WHAT NO NETWORK GATEWAY CAN DO (honest limits)
 - Read the CONTENT of encrypted (HTTPS) traffic. That would require a fake
   root certificate on every device: phones ignore it for apps, banking apps
   refuse to work, and it creates a serious new weak point. SecBox
   deliberately does not do this.
 - Control what an app reads ON the device (photos, contacts, location).
   That is set in the device's own permission settings - use
   "Privacy review" in this menu to lock those down, device by device.
 - Protect data that leaves a device while it is NOT connected to SecBox -
   keep Always-on VPN / On-Demand / kill-switch enabled (Security review).
EOF
  show_text "How SecBox handles your data" "$tmp"; rm -f "$tmp"
}

menu_data() {
  local c n h v lvl ips doh aq thr
  while true; do
    lvl=$(env_get PRIVACY_LEVEL); ips=$(env_get IPS_MODE); doh=$(env_get DOH_BLOCK)
    aq=$(env_get AUTO_QUARANTINE); thr=$(env_get UPLOAD_ALERT_MB); local ret dlog
    ret=$(env_get DATA_RETENTION_DAYS); dlog=$(env_get DNS_LOGGING)
    c=$(menu "Data & leak protection — what leaves your devices, and stopping what shouldn't." \
      flows    "Data leaving each device (summary, last 24h)" \
      device   "Detailed data-flow report for one device" \
      quar     "Quarantine a device (cut its internet now)" \
      release  "Release a quarantined device" \
      privacy  "Privacy review: stop apps taking more data than needed" \
      level    "Tracker & telemetry blocking level      [now: ${lvl:-?}]" \
      ipsmode  "Intrusion prevention (Suricata)         [now: ${ips:-off}]" \
      ipsalert "Intrusion-prevention events" \
      intel    "Threat intelligence: feeds & when they last updated" \
      thresh   "Upload alert threshold                  [now: ${thr:-500} MB/hour]" \
      autoq    "Auto-quarantine on suspicious upload    [now: ${aq:-no}]" \
      doh      "Block encrypted-DNS bypass (DoH/DoT)    [now: ${doh:-yes}]" \
      retain   "How long activity logs are kept         [now: ${ret:-1} day(s)]" \
      dnslog   "Record which sites each device visits   [now: ${dlog:-yes}]" \
      forget   "Delete a device's stored activity now" \
      purge    "Wipe all connection/DNS logs now" \
      explain  "How SecBox sees your data (and its limits)" \
      back     "<- Back") || return
    case $c in
      flows)   show_cmd "Data leaving your devices" "$SB" traffic ;;
      device)  n=$(pick_device "Report for which device?") || continue
               h=$(menu "Time window" 24 "Last 24 hours" 72 "Last 3 days" 168 "Last 7 days") || continue
               show_cmd "Data flow: $n" "$SB" traffic "$n" "$h" ;;
      quar)    n=$(pick_device "Quarantine which device?") || continue
               ask "Cut ALL internet traffic for '$n' now?\n\nIt stays connected to SecBox so you can investigate. Release it from this menu." \
                 && show_cmd "Quarantine" "$SB" quarantine "$n" ;;
      release) v=$(env_get QUARANTINE)
               [[ -n $v ]] || { msg "No devices are quarantined."; continue; }
               local items=(); for n in ${v//,/ }; do items+=("$n" "quarantined"); done
               n=$(menu "Release which device?" "${items[@]}") || continue
               ask_no "Release '$n'? Only do this once you're sure it's clean (malware scan, updates, unknown apps removed)." \
                 && show_cmd "Release" "$SB" release "$n" ;;
      privacy) review_device privacy ;;
      level)   v=$(menu "How much tracking & telemetry to block (all devices)" \
                  standard "Ads, malware, phishing — least likely to break anything" \
                  strict   "RECOMMENDED: + trackers, analytics, Windows/Apple/Samsung/TV telemetry" \
                  max      "Aggressive: + more trackers, VPN/proxy bypass (may break some apps)") || continue
               run_term "$SB" privacy "$v" ;;
      ipsmode) v=$(menu "Intrusion prevention inspects all device traffic for malware, command-and-control and exfiltration patterns." \
                  ips "Block threats (recommended, needs 2 GB+ RAM)" \
                  ids "Detect & alert only" \
                  off "Off") || continue
               run_term "$SB" ips "$v" ;;
      ipsalert) show_cmd "Intrusion-prevention events (24h)" "$SB" ips alerts 24 ;;
      intel)   show_cmd "Threat intelligence" "$SB" threatintel ;;
      thresh)  v=$(input "Alert when a device uploads more than this many MB in one hour:" "${thr:-500}") || continue
               show_cmd "Setting" "$SB" set UPLOAD_ALERT_MB "$v" ;;
      autoq)   if [[ $aq == yes ]]; then ask "Turn OFF automatic quarantine? (you'll still get alerts)" && show_cmd "Setting" "$SB" set AUTO_QUARANTINE no
               else ask "Automatically cut a device's internet when it uploads suspiciously?\n\nSafer against leaks; may occasionally interrupt a big legitimate upload (e.g. photo backup) until you release it." && show_cmd "Setting" "$SB" set AUTO_QUARANTINE yes; fi ;;
      doh)     if [[ $doh == yes ]]; then ask_no "Allow apps to use their own encrypted DNS? Their lookups would bypass SecBox's filtering and monitoring." && show_cmd "Setting" "$SB" set DOH_BLOCK no
               else show_cmd "Setting" "$SB" set DOH_BLOCK yes; fi ;;
      retain)  v=$(menu "How long to keep per-device activity logs (connections, DNS), then auto-delete. Shorter = more private. Essential Eight audit logs are separate and kept regardless." \
                  1 "1 day (most private, recommended)" \
                  7 "7 days" \
                  30 "30 days") || continue
               show_cmd "Data retention" "$SB" set DATA_RETENTION_DAYS "$v" ;;
      dnslog)  if [[ $dlog == yes ]]; then ask_no "Stop recording which sites each device visits?

More private, but disables the 'services contacted' report, DNS-tunnelling detection and hidden-lookup alerts. Bypass BLOCKING still works." && show_cmd "Setting" "$SB" set DNS_LOGGING no
               else show_cmd "Setting" "$SB" set DNS_LOGGING yes; fi ;;
      forget)  n=$(pick_device "Delete stored activity for which device?") || continue
               ask "Delete SecBox's stored activity (traffic counts, bypass flags) for '$n' now?" \
                 && show_cmd "Forget device data" "$SB" forget "$n" ;;
      purge)   ask "Wipe ALL stored connection and DNS logs right now?

This clears what sites devices have visited. Security audit logs and tamper evidence are kept." \
                 && show_cmd "Purge logs" "$SB" purge-logs ;;
      explain) data_explainer ;;
      back)    return ;;
    esac
  done
}

menu_protection() {
  local c d sshp iso
  while true; do
    sshp=$(grep -E '^SSH_PUBLIC=' "$ETC_DIR/secbox.env" | cut -d'"' -f2)
    iso=$(grep -E '^CLIENT_ISOLATION=' "$ETC_DIR/secbox.env" | cut -d'"' -f2)
    c=$(menu "Protection settings" \
      sshoff   "Close SSH to the internet (VPN-only)      [now open: $sshp]" \
      sshok    "Confirm VPN-only SSH (cancel auto-undo)" \
      sshon    "Re-open SSH to the internet" \
      iso      "Device isolation on/off                  [now: $iso]" \
      blupd    "Update malware/ad/tracker blocklists now" \
      allow    "Unblock a website (allowlist)" \
      block    "Block a website on all devices" \
      lists    "View my allow / block lists" \
      fw       "Re-apply firewall" \
      back     "<- Back") || return
    case $c in
      sshoff) ask "Close SSH to the internet?\n\nYou'll then connect with: ssh <user>@10.66.66.1 (VPN on).\nSafety net: it re-opens by itself in 10 minutes unless you choose 'Confirm'." \
                && run_term "$SB" ssh-vpn-only on ;;
      sshok)  show_cmd "SSH" "$SB" ssh-vpn-only confirm ;;
      sshon)  ask_no "Re-open SSH to the internet? (still key-only + fail2ban)" && show_cmd "SSH" "$SB" ssh-vpn-only off ;;
      iso)    if [[ $iso == yes ]]; then
                ask_no "Allow VPN devices to reach each other? (needed for casting/file sharing between them)" && show_cmd "Isolation" "$SB" isolation off
              else
                ask "Block VPN devices from reaching each other? (recommended)" && show_cmd "Isolation" "$SB" isolation on
              fi ;;
      blupd)  run_term "$SB" blocklist-update ;;
      allow)  d=$(input "Website to always allow (e.g. example.com):") || continue
              valid_domain "$d" || { msg "That doesn't look like a domain."; continue; }
              run_term "$SB" allow "$d" ;;
      block)  d=$(input "Website to block on all devices (e.g. example.com):") || continue
              valid_domain "$d" || { msg "That doesn't look like a domain."; continue; }
              run_term "$SB" block "$d" ;;
      lists)  show_cmd "Allow / block lists" show_lists ;;
      fw)     show_cmd "Firewall" "$SB" firewall ;;
      back)   return ;;
    esac
  done
}

gap_pick() { # prompt -> choose a gap client
  local items=() c st
  for c in "/var/lib/secbox-gap"/*/; do
    [[ -f $c/meta ]] || continue; c=$(basename "$c")
    st=$(grep -m1 '^status=' "/var/lib/secbox-gap/$c/meta" 2>/dev/null | cut -d= -f2)
    items+=("$c" "${st:-?}")
  done
  [[ ${#items[@]} -gt 0 ]] || { msg "No gap-assessment clients yet. Use 'New paid client'."; return 1; }
  menu "$1" "${items[@]}"
}
menu_gap() {
  local c n inv em
  while true; do
    c=$(menu "Gap assessment — paid client Essential Eight assessments (form on their phone, you issue a signed report)." \
      list    "List clients and their status" \
      new     "New paid client (records invoice, issues QR)" \
      qr      "Show a client's QR code, link & instruction sheet" \
      review  "Review a client's answers" \
      final   "Finalise & sign a client's report" \
      send    "Email a finalised report to the client" \
      verify  "Verify a signed report PDF" \
      del     "Delete a client's data" \
      help    "How this works" \
      back    "<- Back") || return
    case $c in
      list)   show_cmd "Gap clients" "$SB" gap list ;;
      new)    n=$(input "Short client name (letters, numbers, - or _):" "") || continue
              [[ -n $n ]] || continue
              inv=$(input "Invoice number (record of payment):" "") || continue
              em=$(input "Client email address:" "") || continue
              ask "Create PAID gap-assessment client '$n' (invoice $inv)?\n\nOnly do this once payment is recorded." \
                && run_term "$SB" gap add "$n" --invoice "$inv" --email "$em" ;;
      qr)     n=$(gap_pick "Show QR / link for which client?") || continue; run_term "$SB" gap qr "$n" ;;
      review) n=$(gap_pick "Review which client?") || continue; show_cmd "Review: $n" "$SB" gap review "$n" ;;
      final)  n=$(gap_pick "Finalise which client's report?") || continue
              ask "Finalise and SIGN the report for '$n'?\n\nThis locks a numbered PDF. Corrections create a new version." \
                && run_term "$SB" gap finalise "$n" ;;
      send)   n=$(gap_pick "Email which client's report?") || continue
              ask "Email the finalised report to '$n' now?" && run_term "$SB" gap send "$n" ;;
      verify) local f; f=$(input "Full path to the report PDF to verify:" "") || continue
              [[ -n $f ]] && show_cmd "Verify report" "$SB" gap verify "$f" ;;
      del)    n=$(gap_pick "Delete which client's data?") || continue
              ask_no "Delete ALL data for gap client '$n' (answers, evidence, reports)? This cannot be undone." \
                && run_term "$SB" gap delete "$n" --yes ;;
      help)   msg "1. Record payment, then 'New paid client' — you get a QR code and a printable sheet.\n2. The client scans it, connects over the VPN, and fills in the form on their phone. They can only reach the form — nothing else.\n3. You're alerted when they open it and when they submit. A draft report is emailed to you.\n4. 'Review' their answers; mark items Verified (needs a note or screenshot) or leave them Client-reported.\n5. 'Finalise & sign' creates a numbered, signed PDF. 'Email' sends it to the client.\n\nThe report quotes the official ASD Essential Eight wording and can be verified by anyone." ;;
      back)   return ;;
    esac
  done
}

menu_monitor() {
  local c
  while true; do
    c=$(menu "Monitoring, alerts & logs" \
      health  "Run health check now" \
      e8      "Essential Eight (ACSC) compliance report" \
      tamper  "Tamper check (keys, cron, startup, SUID, VPN peers)" \
      mfa     "SSH multi-factor authentication status" \
      restore "Test that the newest backup restores" \
      events  "Security events (logins, bans, admin use, file changes)" \
      report  "Last daily security report" \
      audit   "Security audit of this server (Lynis score, 1-3 min)" \
      aide    "File-integrity report (last check)" \
      aidenow "Run file-integrity check now" \
      accept  "Accept current files as trusted baseline" \
      alert   "Send a test alert to my phone" \
      ntfy    "How to receive alerts on my phone" \
      back    "<- Back") || return
    case $c in
      health)  show_cmd "Health check" "$SB" health ;;
      e8)      show_cmd "Essential Eight" "$SB" e8 ;;
      tamper)  show_cmd "Tamper check" "$SB" tamper-check ;;
      mfa)     show_cmd "SSH MFA" "$SB" mfa status ;;
      restore) show_cmd "Backup restore test" "$SB" backup-test ;;
      events)  show_cmd "Security events" "$SB" events ;;
      report)  if [[ -f $STATE_DIR/daily-last.txt ]]; then local t; t=$(mktemp); cp "$STATE_DIR/daily-last.txt" "$t"; show_text "Daily report" "$t"; rm -f "$t"
               else msg "No daily report yet (it runs about 5 am Brisbane time)."; fi ;;
      audit)   run_term "$SB" audit ;;
      aide)    if [[ -f $STATE_DIR/aide-last.txt ]]; then local t; t=$(mktemp); cp "$STATE_DIR/aide-last.txt" "$t"; show_text "File integrity" "$t"; rm -f "$t"
               else msg "No integrity check has run yet."; fi ;;
      aidenow) run_term "$SB" daily ;;
      accept)  ask_no "Accept ALL current files as trusted?\n\nOnly do this after you've reviewed the integrity report and every change is explained (e.g. by updates or your own changes)." \
                 && run_term "$SB" aide-accept ;;
      alert)   show_cmd "Test alert" "$SB" test-alert ;;
      ntfy)    local topic; topic=$(grep -E '^NTFY_TOPIC=' "$ETC_DIR/secbox.env" | cut -d'"' -f2)
               msg "1. Install the free 'ntfy' app (App Store / Google Play).\n2. Tap + and subscribe to this topic:\n\n      $topic\n\n3. Back here: 'Send a test alert to my phone'.\n\nKeep the topic name secret - anyone who knows it can read your alerts." ;;
      back)    return ;;
    esac
  done
}

menu_vulnscan() {
  local c id items=() sid sev kind title st
  while true; do
    c=$(menu "Vulnerability scan — checks THIS server only (never other devices). Scans change nothing; fixes always ask first." \
      run     "Run a scan now (updates Ubuntu/CISA vulnerability data first)" \
      report  "View the last report (most severe first)" \
      fixone  "Fix one finding (shows the change, asks, tests before/after)" \
      fixsafe "Fix all SAFE findings (one confirmation; risky ones are never included)" \
      autofix "Automatic fixing: $("$SB" vulnscan autofix status 2>/dev/null | sed 's/^Auto-fix: //' | cut -c1-60)" \
      history "History: new / fixed / still open per scan" \
      export  "Export printable report (HTML + text) to my home folder (emailed too, if set up)" \
      back    "<- Back") || return
    case $c in
      run)     run_term "$SB" vulnscan run ;;
      report)  show_cmd "Vulnerability report" "$SB" vulnscan report ;;
      history) show_cmd "Vulnerability scan history" "$SB" vulnscan history ;;
      export)  show_cmd "Export vulnerability report" "$SB" vulnscan report --export ;;
      fixsafe) run_term "$SB" vulnscan fix --all-safe ;;
      autofix)
        st=$("$SB" vulnscan autofix status 2>/dev/null)
        case $st in
          *PAUSED*) ask_no "Auto-fix is PAUSED because an automatic fix failed its checks and was rolled back.\n\nOnly resume after reading the report. Resume automatic SAFE fixes now?" \
                      && show_cmd "Vulnerability auto-fix" "$SB" vulnscan autofix on ;;
          *": on"*) ask "Turn OFF automatic fixing?\n\nScans and alerts continue; you fix findings yourself." \
                      && show_cmd "Vulnerability auto-fix" "$SB" vulnscan autofix off ;;
          *) ask "Turn ON automatic fixing?\n\nAfter each weekly scan (and when a security update is near its deadline) SecBox applies SAFE fixes only, with a backup, self-test before and after, and automatic rollback.\n\nRisky fixes (SSH, firewall, accounts, network, reboot) always wait for you." \
               && show_cmd "Vulnerability auto-fix" "$SB" vulnscan autofix on ;;
        esac ;;
      fixone)
        items=()
        while IFS=$'\t' read -r sid sev kind title; do
          [[ -n $sid && $kind != manual ]] && items+=("$sid" "[$sev/$kind] ${title:0:60}")
        done < <("$SB" vulnscan list 2>/dev/null)
        (( ${#items[@]} )) || { msg "No finding in the last scan has an automatic fix.\n\nOpen the report for the manual steps."; continue; }
        id=$(menu "Fix which finding? (safe = reversible, risky = asks again and uses the 10-minute safety net)" "${items[@]}") || continue
        run_term "$SB" vulnscan fix "$id" ;;
      back) return ;;
    esac
  done
}

menu_qa() {
  local c f items=()
  while true; do
    c=$(menu "Updates, QA & backups — every change is tested before and after." \
      selftest "Run QA self-test (PASS/FAIL for every protection)" \
      update   "Check & install updates (with QA + safety backup)" \
      backup   "Make an encrypted backup now" \
      backups  "List backups" \
      export   "Copy latest backup to my home folder (for download)" \
      emailbk  "Email an encrypted backup now (offsite copy; also weekly)" \
      restore  "Restore settings from a backup" \
      back     "<- Back") || return
    case $c in
      emailbk) show_cmd "Email encrypted backup" "$SB" backup --email ;;
      selftest) show_cmd "QA self-test" "$SB" selftest ;;
      update)   run_term "$SB" update ;;
      backup)   show_cmd "Backup" "$SB" backup ;;
      backups)  show_cmd "Backups" "$SB" backups ;;
      export)   show_cmd "Export backup" "$SB" backup --export ;;
      restore)
        items=()
        while read -r f; do [[ -n $f ]] && items+=("$(basename "$f")" "$(date -r "$f" '+%F %H:%M')"); done \
          < <(ls -1t "$BACKUP_DIR"/*.gpg 2>/dev/null)
        (( ${#items[@]} )) || { msg "No backups yet."; continue; }
        f=$(menu "Restore which backup? (newest first)" "${items[@]}") || continue
        ask_no "Restore settings from\n  $f ?\n\nCurrent settings are backed up first, then a QA self-test runs." \
          && run_term "$SB" restore "$f" --yes ;;
      back) return ;;
    esac
  done
}

help_screen() {
  local tmp; tmp=$(mktemp)
  cat >"$tmp" <<'EOF'
SECBOX CONTROL PANEL — QUICK GUIDE

Keys: arrows to move, ENTER to select, SPACE to tick, TAB to reach buttons,
ESC to go back.

FIRST-TIME CHECKLIST
 1. Monitoring -> "How to receive alerts" and send a test alert.
 2. Devices -> add every phone, computer and your router.
 3. Device review -> security AND privacy review for each device.
 4. Data & leak protection -> privacy level "strict", check the summary.
 5. Updates, QA & backups -> run the QA self-test (all PASS).
 6. Protection -> close SSH to the internet (VPN-only).

ROUTINE (about 10 minutes a month)
 - Read the daily report notifications on your phone.
 - Updates, QA & backups -> check & install updates.
 - Device security review -> re-review each device.
 - Monitoring -> Security events: any login you don't recognise?
 - Data & leak protection -> summary: any device sending unusually much,
   or new destinations you don't recognise?
 - Copy a backup to your computer.

IF SOMETHING LOOKS WRONG
 - Unknown login alert: Protection -> close SSH, then check Security events.
 - Device lost/stolen: Devices -> Revoke.
 - Upload alert / suspected leak: Data & leak protection -> Quarantine.
 - Update broke something: Updates, QA & backups -> Restore.
 - Locked out of SSH: use the Vultr web console.

Everything here can also be done on the command line: secbox help
EOF
  show_text "Help" "$tmp"; rm -f "$tmp"
}

# ----------------------------------------------------------------------------- Essential Eight assessment
E8A() { "$SB" e8-assess "$@"; }
e8_about() {
  local t; t=$(mktemp)
  { echo "THE ESSENTIAL EIGHT"
    echo
    echo "The Australian Cyber Security Centre's eight most effective ways to stop cyber attacks."
    echo "Each is scored 'Not yet' or 'Maturity Level One'. Level One is the realistic target for"
    echo "most small businesses: it blocks the common, opportunistic attacks that hit them most."
    echo
    E8A strategies | while IFS='|' read -r k imp name what; do echo "$imp. $name"; echo "   $what"; echo; done
    echo "HOW THIS ASSESSMENT WORKS"
    echo "  1. Business-wide questions: MFA, backups, admin rights, policies (answer once)."
    echo "  2. Device questions: patching, macros, app control - one round per computer/phone."
    echo "  3. SecBox checks its own gateway automatically (it is an internet-facing server)."
    echo "  4. You get a score per strategy and a fix list ordered by importance."
    echo "  5. Save the result each month with a note, to show improvement over time."
    echo "  6. Print the report for your insurer, adviser or clients."
    echo
    echo "Answer honestly: 'Not sure' counts as not met until you check. 'N/A' is only for"
    echo "things that genuinely don't exist (e.g. no Microsoft Office on that device)."
  } >"$t"; show_text "About the Essential Eight" "$t"; rm -f "$t"
}
e8_profile() {
  local v
  v=$(input "Business name (shown on the report):" "$(E8A profile | sed -n 's/^name=//p')") || return; E8A profile name "$v"
  v=$(input "Prepared by (your name and role):" "$(E8A profile | sed -n 's/^preparer=//p')") || return; E8A profile preparer "$v"
  v=$(input "Contact (email or phone, optional):" "$(E8A profile | sed -n 's/^contact=//p')") || return; E8A profile contact "$v"
  msg "Saved. These details appear at the top of the printable report."
}
e8_walk() { # target scope [os] [only_open]   -> asks each question; Cancel stops (answers so far are kept)
  local target=$1 scope=$2 os=${3:-} only=${4:-all} qs n=0 i=0 cur sel sname lbl answers
  qs=$(E8A questions "$scope" "$os")
  n=$(grep -c . <<<"$qs" || true)
  while IFS='|' read -r _ strat w _ id title q fix; do
    i=$((i+1))
    answers=$(E8A answers "$target")
    cur=$(awk -F= -v k="$id" '$1==k{print $2}' <<<"$answers")
    [[ $only == open && $cur =~ ^(yes|na|no)$ ]] && continue
    sname=$(E8A strategies | awk -F'|' -v k="$strat" '$1==k{print $3}')
    lbl="(not answered yet)"; [[ -n $cur ]] && lbl="(current answer: $cur)"
    local args=(yes "Yes - this is true now" OFF no "No" OFF unsure "Not sure" OFF na "Not applicable" OFF)
    local j; for j in 0 3 6 9; do [[ ${args[$j]} == "$cur" ]] && args[$((j+2))]=ON; done
    [[ -z $cur ]] && args[2]=ON
    size
    sel=$(wt --title "Essential Eight - $sname  ($i of $n)" --radiolist \
      "$q\n\n$lbl\n\nSPACE selects, ENTER saves and moves on, ESC/Cancel stops (answers so far are kept)." \
      "$H" "$W" 4 "${args[@]}" <"${SECBOX_TTY:-/dev/tty}") || return 0
    [[ -n $sel ]] && E8A answer "$target" "$id" "$sel" >/dev/null
  done <<<"$qs"
  return 0
}
e8_business() {
  local only; only=$(menu "Business-wide questions (MFA, backups, admin rights, policies)" \
    all  "Go through every business question" \
    open "Only questions not yet answered or answered 'Not sure'") || return
  e8_walk business business "" "$only"
  show_cmd "Maturity scores" "$SB" e8-assess score
}
e8_pick_device() { # -> name
  local items=() n os known=" "
  while read -r n os; do [[ -n $n ]] && { items+=("$n" "assessed: $(os_label "$os")"); known+="$n "; }; done < <(E8A device list)
  while read -r n; do
    [[ -n $n && $known != *" $n "* ]] && items+=("$n" "SecBox VPN device - not assessed yet")
  done < <(device_names)
  items+=("+new" "A device not on the VPN (office PC, work laptop, staff phone...)")
  local sel; sel=$(menu "Which device are you assessing?" "${items[@]}") || return 1
  if [[ $sel == +new ]]; then
    sel=$(input "Short name for this device (letters, numbers, - or _), e.g. reception-pc:") || return 1
    [[ $sel =~ ^[A-Za-z0-9_-]{1,32}$ ]] || { msg "Use 1-32 letters, numbers, - or _"; return 1; }
  fi
  echo "$sel"
}
e8_device() {
  local name os prev only
  name=$(e8_pick_device) || return
  prev=$(E8A device list | awk -v n="$name" '$1==n{print $2}')
  [[ -z $prev ]] && prev=$(cat "$DEV_DIR/$name.os" 2>/dev/null || true)
  [[ $prev == router ]] && prev=""
  size
  os=$(wt --title "$TITLE" --default-item "${prev:-windows}" --menu "What kind of device is '$name'?" "$H" "$W" "$L" \
        windows "Windows PC / laptop" macos "Mac" linux "Linux PC" ios "iPhone / iPad" android "Android phone / tablet") || return
  E8A device add "$name" "$os" >/dev/null
  only=$(menu "Device questions for '$name' (patching, macros, app control, admin, backups)" \
    all  "Go through every question for this device" \
    open "Only questions not yet answered or answered 'Not sure'") || return
  e8_walk "device:$name" device "$os" "$only"
  show_cmd "Maturity scores" "$SB" e8-assess score
}
e8_device_remove() {
  local items=() n os
  while read -r n os; do [[ -n $n ]] && items+=("$n" "$(os_label "$os")"); done < <(E8A device list)
  (( ${#items[@]} )) || { msg "No devices in the assessment yet."; return; }
  n=$(menu "Remove which device from the assessment? (e.g. sold or retired)" "${items[@]}") || return
  ask_no "Remove '$n' and its answers from the Essential Eight assessment?" || return
  E8A device remove "$n" >/dev/null; msg "'$n' removed from the assessment."
}
e8_save() {
  local note
  note=$(input "Save today's result to the progress history.\n\nNote (what changed since last time? e.g. 'MFA on for all email; Windows 11 upgrade done'):") || return
  local t; t=$(mktemp); { E8A save "$note"; echo; E8A history; } >"$t" 2>&1; show_text "Progress saved" "$t"; rm -f "$t"
}
e8_report() {
  local t; t=$(mktemp)
  { E8A report --export; echo; echo "--------------------------------------------------------------------"; echo; E8A report --text; } >"$t" 2>&1
  show_text "Printable Essential Eight report" "$t"; rm -f "$t"
}
menu_e8() {
  local c
  while true; do
    c=$(menu "Essential Eight assessment (ACSC) - is the business at Maturity Level One?" \
      about    "What is the Essential Eight? (read this first)" \
      profile  "Business details for the report" \
      business "1. Business-wide questions (MFA, backups, admin rights)" \
      device   "2. Device questions (patching, macros, app control) - one per device" \
      scores   "3. Maturity score per strategy (Not yet / Level One)" \
      fixes    "4. Fix list - plain-English steps, most important first" \
      save     "5. Save this month's result with a note (progress tracking)" \
      history  "   Progress history - improvement month to month" \
      report   "6. Printable report (insurer, adviser, clients)" \
      gateway  "   Technical check of this SecBox gateway" \
      remove   "   Remove a device from the assessment" \
      back     "<- Back") || return
    case $c in
      about)    e8_about ;;
      profile)  e8_profile ;;
      business) e8_business ;;
      device)   e8_device ;;
      scores)   show_cmd "Maturity scores" "$SB" e8-assess score ;;
      fixes)    show_cmd "Fix list" "$SB" e8-assess fixes ;;
      save)     e8_save ;;
      history)  show_cmd "Progress history" "$SB" e8-assess history ;;
      report)   e8_report ;;
      gateway)  show_cmd "Essential Eight - gateway check" "$SB" e8 ;;
      remove)   e8_device_remove ;;
      back)     return ;;
    esac
  done
}

main() {
  [[ $EUID -eq 0 ]] || exec sudo "$0" "$@"
  command -v whiptail >/dev/null || { echo "whiptail is missing: sudo apt install whiptail"; exit 1; }
  [[ -x $SB ]] || { echo "secbox is not installed"; exit 1; }
  install -d -m 700 "$DEV_DIR"
  local c
  while true; do
    c=$(menu "Choose an area. Everything is logged; risky actions ask before running." \
      status  "Status dashboard" \
      devices "VPN devices — add, QR code, revoke" \
      review  "Device security & privacy review — find & fix weak spots" \
      e8      "Essential Eight assessment — maturity score, fix list, printable report" \
      gap     "Gap assessment clients — paid client assessments & signed reports" \
      vulns   "Vulnerability scan — find & fix weaknesses on this server" \
      data    "Data & leak protection — monitor & stop data leaving devices" \
      protect "Protection settings — SSH, isolation, website blocking" \
      monitor "Monitoring, alerts & logs" \
      qa      "Updates, QA & backups" \
      help    "Help & routine checklist" \
      quit    "Exit") || break
    case $c in
      status)  show_cmd "Status dashboard" "$SB" status ;;
      devices) menu_devices ;;
      review)  menu_review ;;
      e8)      menu_e8 ;;
      gap)     menu_gap ;;
      vulns)   menu_vulnscan ;;
      data)    menu_data ;;
      protect) menu_protection ;;
      monitor) menu_monitor ;;
      qa)      menu_qa ;;
      help)    help_screen ;;
      quit)    break ;;
    esac
  done
  clear
  echo "SecBox control panel closed. Reopen with: sudo secbox panel"
}

[[ ${BASH_SOURCE[0]} == "$0" ]] && main "$@"
SECBOX_PANEL_EOF
chmod 750 /usr/local/sbin/secbox-panel
cat >/usr/local/sbin/secbox-e8 <<'SECBOX_E8_EOF'
#!/usr/bin/env bash
# =============================================================================
#  secbox-e8 — Essential Eight self-assessment for a small business
#  (ACSC Essential Eight Maturity Model, Maturity Level One)
#
#  Business-wide questions + per-device questions + live checks of the SecBox
#  gateway itself -> a maturity score per strategy (Not yet / Level One), a fix
#  list ordered by importance, dated progress history, and a printable report.
#
#  Used by the control panel (sudo secbox panel -> Essential Eight assessment);
#  also scriptable:  sudo secbox e8-assess help
# =============================================================================
set -euo pipefail
umask 077

STATE_DIR="${SECBOX_STATE:-/var/lib/secbox}"
E8_DIR="${SECBOX_E8_DIR:-$STATE_DIR/e8}"
ENV_FILE="${SECBOX_ETC:-/etc/secbox}/secbox.env"
SB="${SECBOX_BIN:-/usr/local/sbin/secbox}"
MODEL="ACSC Essential Eight Maturity Model (November 2023), Maturity Level One"

die() { echo "secbox-e8: error: $*" >&2; exit 1; }
need_root() { [[ $EUID -eq 0 ]] || die "run as root: sudo secbox e8-assess $*"; }

# ----------------------------------------------------------------------------- strategies
# key | importance (1 = do first) | name | what it means in plain English
strategies() { cat <<'EOF'
mfa|1|Multi-factor authentication|Logins need a second proof (an app code, passkey or key) as well as a password, so stolen passwords alone don't work.
backups|2|Regular backups|Important data can be restored after ransomware, theft, failure or mistakes, from a copy attackers can't delete.
patch_os|3|Patch operating systems|Windows, macOS, phones, routers and servers get security fixes quickly and are still supported.
patch_apps|4|Patch applications|Browsers, Office, PDF readers, email apps and online systems get security fixes quickly; unsupported software is removed.
admin|5|Restrict administrative privileges|Few people have admin rights, and they use a separate admin account only for admin work.
hardening|6|User application hardening|Browsers block web ads and Java, and users can't weaken browser security settings.
macros|7|Restrict Microsoft Office macros|Macros (small programs inside Office files, a favourite malware trick) are off unless needed and always blocked in files from the internet.
appctl|8|Application control|Computers only run approved programs; nothing runs from downloads, user folders or temp folders.
EOF
}
strat_field() { strategies | awk -F'|' -v k="$1" -v f="$2" '$1==k{print $f}'; }
strat_name() { strat_field "$1" 3; }

# ----------------------------------------------------------------------------- question bank
# scope | strategy | weight (3 critical, 2 important, 1 needed) | OS (device scope) | id | fix-list title | question | plain-English fix
questions_all() { cat <<'EOF'
business|mfa|3|-|b_mfa_email|Turn on MFA for every staff email account|Do ALL staff email accounts (Microsoft 365, Google Workspace, etc.) require MFA - an authenticator app code, passkey or security key - at sign-in?|Microsoft 365: admin centre > Users > Multi-factor authentication (or turn on Security defaults). Google Workspace: Admin console > Security > 2-Step Verification > Enforce. Use an authenticator app or passkey rather than SMS where you can.
business|mfa|3|-|b_mfa_finance|Turn on MFA for banking, accounting and payroll|Do online banking, accounting and payroll services (e.g. your bank, Xero, MYOB, QuickBooks) require MFA for every user?|In each service's security settings switch on two-step / multi-factor login for every user. Give each person their own login - no shared accounts.
business|mfa|2|-|b_mfa_cloud|Turn on MFA for cloud services holding business data|Do other online services that hold business or customer data (cloud storage, CRM, website/e-commerce admin, domain registrar) require MFA?|List your online services, then switch on MFA in each one's security settings. If a service holding sensitive data cannot do MFA, plan to replace it.
business|mfa|2|-|b_mfa_remote|Require MFA for remote access|Does every way of reaching the business remotely (VPN, remote desktop tools, admin portals) require MFA?|Turn on 2FA in remote-access tools (TeamViewer, AnyDesk, etc.). Never expose Windows Remote Desktop (RDP) directly to the internet. This SecBox server: sudo secbox mfa enable.
business|backups|3|-|b_bak_auto|Set up automatic backups of all important data|Are important data, software settings and configurations (files, email, accounting, website) backed up AUTOMATICALLY, as often as the business can afford to lose (e.g. daily)?|Turn on automatic backups. Microsoft 365 and Google Workspace need a separate backup service (the recycle bin is not a backup). PCs: OneDrive/Time Machine plus an external drive. Accounting and website: use the provider's backup or a scheduled export.
business|backups|3|-|b_bak_offline|Keep one backup copy where ransomware can't reach it|Is at least one backup copy kept offline, off-site or in an immutable (cannot-be-deleted) cloud backup that staff accounts and ransomware cannot change?|Keep a copy that is disconnected after each backup (external drive, rotated off-site) or use a cloud backup with version locking/immutability. Ransomware deletes every backup it can reach.
business|backups|3|-|b_bak_test|Test-restore from backup and record the date|Have you RESTORED something from backup in the last 6 months to prove the backups work?|Restore a few files and one mailbox item to a different location and check they open. Write down the date. Repeat at least every 6 months (put it in the calendar).
business|backups|2|-|b_bak_access|Stop ordinary staff accounts deleting backups|Can only designated people, using a separate account, delete or change backups (ordinary staff accounts cannot)?|Make backup storage manageable only from a dedicated admin account. Ordinary staff accounts may restore their own files but must not be able to delete or change backups.
business|backups|1|-|b_bak_retain|Keep backups long enough (30+ days)|Are backups kept long enough to recover from a problem discovered weeks later (at least 30 days)?|Set backup retention to at least 30 days (90 is better) in your backup service.
business|backups|1|-|b_bak_sync|Back up related systems to the same point in time|Do backups of related systems (e.g. files, email and accounting) run at the same time, so everything can be restored to the same day?|Schedule all backups for the same time (e.g. every night at 11 pm).
business|patch_os|3|-|b_pat_network|Update (or replace) the router, Wi-Fi and firewall|Are the internet router/modem, Wi-Fi access points and any firewall running current firmware and still supported by the maker?|Log in to each device's admin page and install firmware updates (turn on automatic updates if offered). Replace equipment the maker no longer updates. Change any default admin passwords.
business|patch_apps|2|-|b_pat_assets|Keep a list of all devices and software|Do you keep an up-to-date list of every device and the main software the business uses (reviewed at least every 2 weeks)?|Make a simple spreadsheet: device, owner, operating system, key apps, who looks after it. SecBox's device list is a starting point. Review it every 2 weeks.
business|patch_apps|3|-|b_pat_online|Patch your website and online systems within 2 weeks|Are online systems the business runs (website, WordPress and plugins, booking or shop systems) patched within 2 weeks - or within 48 hours when a fix is urgent?|Turn on automatic updates for your website platform and plugins, or get your web provider to confirm in writing that they patch within 2 weeks (48 hours for urgent fixes). Remove unused plugins.
business|patch_apps|1|-|b_pat_check|Check updates on all devices every week|Does someone check at least weekly that updates are installing on every device (or get a report that does)?|Set a weekly 10-minute reminder: check each computer's and phone's update screen, and read SecBox's daily report.
business|admin|3|-|b_adm_separate|Give admins a separate admin-only account|Do people with admin rights use a SEPARATE admin account only for admin tasks - never for email, web browsing or daily work?|Give each admin two accounts: a normal one for email, web and daily work, and an admin one used only to install software or change settings. Microsoft 365: create separate admin accounts (e.g. admin-sam@...).
business|admin|2|-|b_adm_list|List and approve everyone with admin access|Do you know exactly who has admin access to computers, Microsoft 365/Google admin, the website and other key systems - and has each been approved?|Write down admin accounts per system. Remove admin rights from anyone who doesn't need them. New admin access only after the business owner approves it.
business|admin|1|-|b_adm_review|Review admin access yearly and when staff leave|Is admin access reviewed at least once a year and removed straight away when someone leaves or changes role?|Add a yearly calendar reminder to review admin lists, and add 'remove access' to your staff-leaving checklist.
business|macros|2|-|b_mac_policy|Decide who needs macros (usually nobody) and set it by policy|Is it business policy that Office macros are OFF for everyone who doesn't need them, and that macros in files from the internet or email are never enabled?|Decide who genuinely needs macros (usually nobody in a small business). Microsoft 365: use Intune or Group Policy to block macros from the internet and disable macros for everyone else. Tell staff: never click 'Enable Content'.
business|hardening|1|-|b_hard_policy|Manage browser security settings centrally|Are browser security settings set centrally (Microsoft 365/Intune, Google admin) or are staff on standard accounts so they can't weaken them?|Use Edge or Chrome management policies to lock security settings, or at least make sure staff use standard (non-admin) accounts.
business|appctl|1|-|b_ac_approve|Only allow approved software|Is new software only installed when approved (staff can't install programs themselves)?|Agree a short list of approved software. Staff use standard accounts so they cannot install programs without an admin.
device|patch_os|3|windows,macos,linux,ios,android|d_os_upd|Install operating system updates (within a month, 2 weeks if urgent)|Are operating system updates installed - none waiting longer than a month (2 weeks for urgent fixes) - with automatic updates on?|Windows: Settings > Windows Update. Mac: System Settings > General > Software Update. iPhone/iPad: Settings > General > Software Update. Android: Settings > System > Software update. Install everything, restart, and turn on automatic updates.
device|patch_os|3|windows,macos,linux,ios,android|d_os_sup|Replace or upgrade an unsupported operating system|Is the operating system version still supported by its maker (e.g. Windows 11, a current macOS, a phone still receiving updates)?|Windows 10 support ended in October 2025: upgrade to Windows 11 or buy Extended Security Updates. Replace computers and phones the maker no longer updates.
device|patch_apps|3|windows,macos,linux|d_pat_apps|Update the browser, Office, PDF reader and security software|Are the web browser, Office/email app, PDF reader and security software updated within the last 2 weeks, with automatic updates on?|Open each app's About or Update page and update it; turn on automatic updates. Windows: Microsoft Store > Library > Get updates. Mac: App Store > Updates.
device|patch_apps|2|windows,macos,linux|d_pat_unsup|Remove unsupported software|Has unsupported software been removed (e.g. Office 2016/2019, Internet Explorer, Adobe Flash, old Java, old PDF readers)?|Uninstall anything the maker no longer supports and replace it with a current version.
device|patch_apps|2|ios,android|d_pat_mobile|Turn on automatic app updates|Are apps set to update automatically, with nothing waiting longer than 2 weeks?|iPhone/iPad: Settings > App Store > App Updates ON. Android: Play Store > profile > Settings > Network preferences > Auto-update apps.
device|admin|3|windows,macos,linux|d_adm_std|Make the everyday account a standard (non-admin) account|Is the account used every day on this device a STANDARD account (not an administrator)?|Create a separate admin account first. Then Windows: Settings > Accounts > Other users > Change account type > Standard User. Mac: System Settings > Users & Groups.
device|admin|2|windows,macos,linux|d_adm_web|Never browse or read email as admin|Is this device's admin account never used for email or web browsing (only to install software or change settings)?|Use the admin account only to approve installs and settings changes; do everything else in the standard account.
device|appctl|3|windows|d_ac_win|Turn on application control (Smart App Control / WDAC / AppLocker)|Is application control on, so only approved or trusted programs can run (at minimum nothing from Downloads, user folders or Temp)?|Windows 11: Windows Security > App & browser control > Smart App Control > On (needs a clean install). Businesses with Microsoft 365 Business Premium: use Intune App Control for Business or AppLocker to allow only approved apps.
device|appctl|3|macos|d_ac_mac|Restrict apps to the App Store and identified developers|Is Gatekeeper set to 'App Store and identified developers' and the daily user unable to override it (standard account)?|System Settings > Privacy & Security > Security > 'App Store and identified developers'. Use a standard account so warnings can't be bypassed without an admin password.
device|appctl|2|linux|d_ac_linux|Stop programs running from temp and home folders|Are /tmp, /var/tmp and home folders mounted 'noexec' (or another allow-listing tool in use)?|Add nosuid,nodev,noexec to /tmp, /var/tmp and /dev/shm (and /home if practical) in /etc/fstab and reboot. Keep AppArmor enabled.
device|appctl|2|ios,android|d_ac_mobile|Only install apps from the official store|Are apps only installed from the official app store (no 'unknown sources', sideloading or unrecognised profiles)?|Android: Settings > Apps > Special app access > Install unknown apps: Not allowed for every app. iPhone/iPad: Settings > General > VPN & Device Management - remove anything you didn't install.
device|macros|3|windows,macos|d_mac_inet|Block macros in files from the internet|If Microsoft Office is installed: are macros in files from the internet or email blocked? (Answer N/A if no Office.)|Microsoft 365 blocks these by default - keep it that way. Check: Trust Center > Macro Settings is 'Disable all macros except digitally signed macros' (or set by policy). Never click 'Enable Content' on a downloaded file.
device|macros|2|windows,macos|d_mac_off|Disable macros for users who don't need them|If Office is installed: are macros disabled for this user unless they genuinely need them? (N/A if no Office.)|Word/Excel: File > Options > Trust Center > Trust Center Settings > Macro Settings > 'Disable all macros without notification' (set by policy where possible).
device|macros|1|windows|d_mac_av|Make sure antivirus scans Office macros|If Office is installed: is Microsoft Defender (or other antivirus) real-time protection on, so macros are scanned? (N/A if no Office.)|Windows Security > Virus & threat protection > Manage settings: Real-time protection ON. Defender scans Office macros automatically.
device|macros|1|windows,macos|d_mac_lock|Stop users changing macro settings|If Office is installed: are users unable to change macro security settings (locked by policy)? (N/A if no Office.)|Set macro settings through Microsoft 365 / Intune / Group Policy so the Trust Center options are locked (greyed out).
device|hardening|2|windows,macos,linux,ios,android|d_hard_ads|Connect the device to SecBox so web ads are blocked|Is this device connected to SecBox (or another ad blocker), so web ads - a common way malware spreads - are blocked?|Add the device to SecBox (panel > VPN devices > Add) and keep the VPN always on (Always-on VPN / On-Demand / kill switch).
device|hardening|2|windows,macos,linux|d_hard_java|Remove Java from browsers and disable Internet Explorer|Is Java not available to web browsers, and Internet Explorer 11 disabled or removed?|Uninstall Java unless a business app needs it (it is never needed in the browser). Windows 10: Turn Windows features on or off > untick Internet Explorer 11.
device|hardening|1|windows,macos,linux|d_hard_lock|Lock browser security settings|Are users unable to change the browser's security settings (managed by policy, or using a standard account)?|Use Edge/Chrome management (Microsoft 365/Intune or Google admin) to lock security settings.
device|backups|2|windows,macos,linux,ios,android|d_bak|Back up this device's important files automatically|Are this device's important files backed up automatically (OneDrive/Google Drive sync, Time Machine, iCloud or Google backup)?|Windows: Settings > Accounts > Windows backup. Mac: Time Machine. iPhone: Settings > [your name] > iCloud > iCloud Backup. Android: Settings > Google > Backup.
EOF
}
# Live checks of the SecBox gateway (an internet-facing server the business runs)
gateway_items() { cat <<'EOF'
gateway|mfa|3|-|g_mfa|Turn on MFA for the SecBox server's SSH login|SecBox gateway: SSH login requires key + authenticator code|Run: sudo secbox mfa enable  - scan the QR code into an authenticator app, test a new login, then: sudo secbox mfa confirm
gateway|patch_os|3|-|g_patch_os|Patch the SecBox server within 48 hours|SecBox gateway: no security update waiting more than 48 hours, OS still supported|Run: sudo secbox update. If the OS is near end of life: sudo do-release-upgrade (take a Vultr snapshot first).
gateway|patch_apps|2|-|g_patch_apps|Keep automatic patching on for the SecBox server|SecBox gateway: automatic security patching on and working|Run: sudo secbox selftest and sudo secbox update.
gateway|backups|2|-|g_backups|Back up the SecBox server and test the restore|SecBox gateway: daily encrypted backup and restore tested this week|Run: sudo secbox backup-test. Also enable Vultr Automatic Backups and download a copy: sudo secbox backup --export
gateway|admin|2|-|g_admin|Fix admin-access settings on the SecBox server|SecBox gateway: no root SSH, su limited to admins, no inactive admin accounts|Run: sudo secbox e8 to see which part failed.
gateway|hardening|1|-|g_hardening|Remove desktop apps from the SecBox server|SecBox gateway: no browser, Office or Java installed|Uninstall them: the gateway should run nothing but SecBox.
gateway|appctl|1|-|g_appctl|Re-apply app control on the SecBox server|SecBox gateway: nothing can run from /tmp, /var/tmp, /dev/shm or /home|Re-run the SecBox installer, then reboot.
EOF
}

OSES="windows macos linux ios android"
os_label() { case $1 in windows) echo "Windows PC";; macos) echo "Mac";; linux) echo "Linux PC";; ios) echo "iPhone/iPad";; android) echo "Android";; *) echo "$1";; esac; }
valid_dev() { [[ ${1:-} =~ ^[A-Za-z0-9_-]{1,32}$ ]] || die "device name: 1-32 letters, numbers, - or _"; }
valid_os() { [[ " $OSES " == *" ${1:-} "* ]] || die "device type must be one of: $OSES"; }

questions() { # scope [os]
  case $1 in
    business) questions_all | awk -F'|' '$1=="business"' ;;
    device)   questions_all | awk -F'|' -v os="${2:-}" '$1=="device" && ("," $4 ",") ~ ("," os ",")' ;;
    gateway)  gateway_items ;;
  esac
}

# ----------------------------------------------------------------------------- storage
ans_file() { # target -> file   (business | device:<name>)
  case $1 in
    business) echo "$E8_DIR/business.ans" ;;
    device:*) valid_dev "${1#device:}"; echo "$E8_DIR/devices/${1#device:}.ans" ;;
    *) die "target must be 'business' or 'device:<name>'" ;;
  esac
}
get_ans() { local f; f=$(ans_file "$1"); awk -F= -v k="$2" '$1==k{v=$2} END{print v}' "$f" 2>/dev/null || true; }
set_ans() { # target id value
  local f tmp; f=$(ans_file "$1")
  [[ $3 =~ ^(yes|no|unsure|na|clear)$ ]] || die "answer must be yes, no, unsure, na or clear"
  install -d -m 700 "$(dirname "$f")"; touch "$f"
  tmp=$(mktemp); grep -v "^$2=" "$f" >"$tmp" || true
  [[ $3 == clear ]] || echo "$2=$3" >>"$tmp"
  echo "_updated=$(date '+%F %H:%M')" >>"$tmp"
  grep -v '^_updated=' "$tmp" | sort >"$f.new"; tail -1 "$tmp" >>"$f.new"; mv "$f.new" "$f"; rm -f "$tmp"
}
dev_os() { cat "$E8_DIR/devices/$1.os" 2>/dev/null || true; }
devices() { local f; for f in "$E8_DIR"/devices/*.os; do [[ -e $f ]] && basename "$f" .os; done; return 0; }
profile_get() { awk -F= -v k="$1" '$1==k{sub(/^[^=]*=/,""); v=$0} END{print v}' "$E8_DIR/profile" 2>/dev/null || true; }
clean_text() { printf '%s' "$1" | tr -d '\000-\010\013-\037\177' | tr '\t\n' '  ' | cut -c1-300; }

# ----------------------------------------------------------------------------- scoring
gateway_facts() { # live gateway checks, cached for 2 minutes (a report evaluates several times)
  local c="$E8_DIR/.gateway-facts"
  if [[ -s $c && $(( $(date +%s) - $(stat -c %Y "$c") )) -lt 120 ]]; then cat "$c"; return; fi
  "$SB" e8 --facts 2>/dev/null >"$c.tmp" || true; mv "$c.tmp" "$c"; cat "$c"
}
# Emits one line per applicable item:
#   strategy|weight|id|where|status|title|fix      status: met | gap | unsure | todo
evaluate() {
  local scope strat w os id title q fix a d dos
  local facts; facts=$(gateway_facts)
  while IFS='|' read -r scope strat w os id title q fix; do
    a=$(get_ans business "$id")
    case $a in yes|na) a=met;; no) a=gap;; unsure) a=unsure;; *) a=todo;; esac
    echo "$strat|$w|$id|Business|$a|$title|$fix"
  done < <(questions business)
  for d in $(devices); do
    dos=$(dev_os "$d")
    while IFS='|' read -r scope strat w os id title q fix; do
      a=$(get_ans "device:$d" "$id")
      case $a in yes|na) a=met;; no) a=gap;; unsure) a=unsure;; *) a=todo;; esac
      echo "$strat|$w|$id|$d ($(os_label "$dos"))|$a|$title|$fix"
    done < <(questions device "$dos")
  done
  while IFS='|' read -r scope strat w os id title q fix; do
    a=$(awk -F= -v k="$strat" '$1==k{print $2}' <<<"$facts")
    case $a in ok) a=met;; gap) a=gap;; *) a=todo;; esac
    echo "$strat|$w|$id|SecBox gateway|$a|$title|$fix"
  done < <(questions gateway)
}

# strategy|importance|name|level|met|total|gaps|todo|note
score_lines() {
  local ev; ev=$(evaluate)
  local ndev; ndev=$(devices | grep -c . || true)
  local key imp name rest met total gaps todo level note
  while IFS='|' read -r key imp name rest; do
    met=$(awk -F'|' -v k="$key" '$1==k && $5=="met"' <<<"$ev" | grep -c . || true)
    total=$(awk -F'|' -v k="$key" '$1==k' <<<"$ev" | grep -c . || true)
    gaps=$(awk -F'|' -v k="$key" '$1==k && ($5=="gap" || $5=="unsure")' <<<"$ev" | grep -c . || true)
    todo=$(awk -F'|' -v k="$key" '$1==k && $5=="todo"' <<<"$ev" | grep -c . || true)
    level="Not yet"; note=""
    if (( ndev == 0 )) && [[ $key != mfa && $key != backups ]]; then note="no devices assessed yet"
    elif (( todo > 0 )); then note="$todo question(s) not answered"
    elif (( gaps > 0 )); then note="$gaps gap(s) to fix"
    else level="Maturity Level One"; note="all Level One requirements met"; fi
    (( ndev == 0 )) && [[ $level == "Maturity Level One" ]] && [[ $key == mfa || $key == backups ]] && note+=" (business-wide; add devices for a full picture)"
    echo "$key|$imp|$name|$level|$met|$total|$gaps|$todo|$note"
  done < <(strategies)
}

# Fix list: gaps (and 'not sure') grouped by item, most important first.
#   rank|weight|strategy name|title|where (comma list)|fix|status
fix_lines() {
  evaluate | awk -F'|' '$5=="gap" || $5=="unsure"' | while IFS='|' read -r strat w id where st title fix; do
    echo "$((4 - w))|$(strat_field "$strat" 2)|$id|$(strat_name "$strat")|$where|$st|$title|$fix"
  done | sort -t'|' -k1,1n -k2,2n -k3,3 | awk -F'|' '
    { key=$3; if (!(key in seen)) { seen[key]=1; order[++n]=key; w[key]=$1; s[key]=$4; t[key]=$7; f[key]=$8; st[key]=$6; where[key]=$5 }
      else { where[key]=where[key] ", " $5; if ($6=="gap") st[key]="gap" } }
    END { for (i=1;i<=n;i++) { k=order[i]; print i "|" (4-w[k]) "|" s[k] "|" t[k] "|" where[k] "|" f[k] "|" st[k] } }'
}
weight_word() { case $1 in 3) echo "Critical";; 2) echo "Important";; *) echo "Needed";; esac; }

# ----------------------------------------------------------------------------- outputs
cmd_score() {
  local key imp name level met total gaps todo note n1=0
  printf '%-36s %-20s %s\n' "STRATEGY" "MATURITY" "PROGRESS"
  while IFS='|' read -r key imp name level met total gaps todo note; do
    [[ $level == "Maturity Level One" ]] && n1=$((n1+1))
    printf '%-36s %-20s %s\n' "$name" "$level" "$met/$total met - $note"
  done < <(score_lines)
  echo
  echo "$n1 of 8 strategies at Maturity Level One. (Level One is the realistic target for most small businesses.)"
}
cmd_fixes() {
  local rank w sname title where fix st n=0
  echo "FIX LIST - most important first"
  echo
  while IFS='|' read -r rank w sname title where fix st; do
    n=$((n+1))
    echo "$rank. [$(weight_word "$w")] $title"
    echo "   Strategy: $sname"
    echo "   Where:    $where"
    [[ $st == unsure ]] && echo "   First:    find out - you answered 'not sure'."
    echo "   How:      $fix"
    echo
  done < <(fix_lines)
  (( n == 0 )) && echo "Nothing to fix among the questions answered so far."
  local todo; todo=$(evaluate | awk -F'|' '$5=="todo"' | grep -c . || true)
  (( todo > 0 )) && echo "Still to answer: $todo question(s) - answer them in the panel for a complete picture."
  return 0
}

cmd_save() { # [note]
  install -d -m 700 "$E8_DIR"
  local note; note=$(clean_text "${*:-}")
  local sl levels="" mets="" n1=0 key imp name level met total gaps todo nn
  sl=$(score_lines)
  while IFS='|' read -r key imp name level met total gaps todo nn; do
    [[ $level == "Maturity Level One" ]] && { n1=$((n1+1)); levels+="ML1,"; } || levels+="NY,"
    mets+="$met/$total,"
  done <<<"$sl"
  local fixes; fixes=$(fix_lines | grep -c . || true)
  [[ -f $E8_DIR/history.tsv ]] || printf 'date\tml1_count\tlevels(%s)\tmet_per_strategy\topen_fixes\tdevices\tnote\n' \
      "$(strategies | cut -d'|' -f1 | paste -sd,)" >"$E8_DIR/history.tsv"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$(date '+%F %H:%M')" "$n1" "${levels%,}" "${mets%,}" "$fixes" "$(devices | grep -c . || true)" "$note" >>"$E8_DIR/history.tsv"
  logger -t secbox "Essential Eight assessment saved: $n1/8 at Maturity Level One, $fixes open fixes" 2>/dev/null || true
  echo "Saved: $n1 of 8 strategies at Maturity Level One, $fixes open fix(es)."
}
cmd_history() {
  [[ -s $E8_DIR/history.tsv ]] || { echo "No saved results yet. Save one after answering the questions."; return 0; }
  local prev="" d n lv mt fx dv note change
  printf '%-17s %-9s %-7s %-8s %-8s %s\n' "DATE" "LEVEL ONE" "CHANGE" "FIXES" "DEVICES" "NOTE"
  while IFS=$'\t' read -r d n lv mt fx dv note; do
    if [[ -z $prev ]]; then change="-"; else change=$(( n - prev )); (( change > 0 )) && change="+$change"; fi
    printf '%-17s %-9s %-7s %-8s %-8s %s\n' "$d" "$n/8" "$change" "$fx" "$dv" "$note"
    prev=$n
  done < <(tail -n +2 "$E8_DIR/history.tsv")
}

# ----------------------------------------------------------------------------- traceability map
# Each question -> the official ACSC Essential Eight Maturity Model (November 2023) Maturity Level
# One requirement it assesses, quoted verbatim. The published model assigns NO per-requirement
# identifier, so (per policy) we cite the strategy and quote the requirement; we never invent IDs.
# SUPPORT = a supporting practice toward the strategy with no single Level One line to quote.
# Columns: question-id <TAB> ML1|SUPPORT <TAB> official requirement wording
ml1map() { cat <<'E8MAP'
b_mfa_email	ML1	Multi-factor authentication is used to authenticate users to their organisation’s online services that process, store or communicate their organisation’s sensitive data.
b_mfa_finance	ML1	Multi-factor authentication is used to authenticate users to third-party online services that process, store or communicate their organisation’s sensitive data.
b_mfa_cloud	ML1	Multi-factor authentication is used to authenticate users to third-party online services that process, store or communicate their organisation’s sensitive data.
b_mfa_remote	ML1	Multi-factor authentication is used to authenticate users to their organisation’s online services that process, store or communicate their organisation’s sensitive data.
b_bak_auto	ML1	Backups of data, applications and settings are performed and retained in accordance with business criticality and business continuity requirements.
b_bak_offline	ML1	Backups of data, applications and settings are retained in a secure and resilient manner.
b_bak_test	ML1	Restoration of data, applications and settings from backups to a common point in time is tested as part of disaster recovery exercises.
b_bak_access	ML1	Unprivileged user accounts cannot access backups belonging to other user accounts.  Unprivileged user accounts are prevented from modifying and deleting backups.
b_bak_retain	ML1	Backups of data, applications and settings are performed and retained in accordance with business criticality and business continuity requirements.
b_bak_sync	ML1	Backups of data, applications and settings are synchronised to enable restoration to a common point in time.
b_pat_network	ML1	Patches, updates or other vendor mitigations for vulnerabilities in operating systems of internet-facing servers and internet-facing network devices are applied within 48 hours of release when vulnerabilities are assessed as critical by vendors or when working exploits exist.  Operating systems that are no longer supported by vendors are replaced.
b_pat_assets	ML1	An automated method of asset discovery is used at least fortnightly to support the detection of assets for subsequent vulnerability scanning activities.
b_pat_online	ML1	Patches, updates or other vendor mitigations for vulnerabilities in online services are applied within 48 hours of release when vulnerabilities are assessed as critical by vendors or when working exploits exist.  Patches, updates or other vendor mitigations for vulnerabilities in online services are applied within two weeks of release when vulnerabilities are assessed as non-critical by vendors and no working exploits exist.
b_pat_check	ML1	A vulnerability scanner is used at least weekly to identify missing patches or updates for vulnerabilities in office productivity suites, web browsers and their extensions, email clients, PDF software, and security products.  A vulnerability scanner is used at least fortnightly to identify missing patches or updates for vulnerabilities in operating systems of workstations, non-internet-facing servers and non-internet-facing network devices.
b_adm_separate	ML1	Privileged users are assigned a dedicated privileged user account to be used solely for duties requiring privileged access.  Privileged user accounts (excluding those explicitly authorised to access online services) are prevented from accessing the internet, email and web services.
b_adm_list	ML1	Requests for privileged access to systems, applications and data repositories are validated when first requested.
b_adm_review	SUPPORT	
b_mac_policy	ML1	Microsoft Office macros are disabled for users that do not have a demonstrated business requirement.  Microsoft Office macros in files originating from the internet are blocked.
b_hard_policy	ML1	Web browser security settings cannot be changed by users.
b_ac_approve	SUPPORT	
d_os_upd	ML1	Patches, updates or other vendor mitigations for vulnerabilities in operating systems of workstations, non-internet-facing servers and non-internet-facing network devices are applied within one month of release.  Patches, updates or other vendor mitigations for vulnerabilities in operating systems of internet-facing servers and internet-facing network devices are applied within 48 hours of release when vulnerabilities are assessed as critical by vendors or when working exploits exist.
d_os_sup	ML1	Operating systems that are no longer supported by vendors are replaced.
d_pat_apps	ML1	Patches, updates or other vendor mitigations for vulnerabilities in office productivity suites, web browsers and their extensions, email clients, PDF software, and security products are applied within two weeks of release.
d_pat_unsup	ML1	Office productivity suites, web browsers and their extensions, email clients, PDF software, Adobe Flash Player, and security products that are no longer supported by vendors are removed.
d_pat_mobile	ML1	Patches, updates or other vendor mitigations for vulnerabilities in office productivity suites, web browsers and their extensions, email clients, PDF software, and security products are applied within two weeks of release.
d_adm_std	ML1	Privileged users are assigned a dedicated privileged user account to be used solely for duties requiring privileged access.
d_adm_web	ML1	Privileged user accounts (excluding those explicitly authorised to access online services) are prevented from accessing the internet, email and web services.
d_ac_win	ML1	Application control is implemented on workstations.  Application control is applied to user profiles and temporary folders used by operating systems, web browsers and email clients.  Application control restricts the execution of executables, software libraries, scripts, installers, compiled HTML, HTML applications and control panel applets to an organisation-approved set.
d_ac_mac	SUPPORT	
d_ac_linux	SUPPORT	
d_ac_mobile	SUPPORT	
d_mac_inet	ML1	Microsoft Office macros in files originating from the internet are blocked.
d_mac_off	ML1	Microsoft Office macros are disabled for users that do not have a demonstrated business requirement.
d_mac_av	ML1	Microsoft Office macro antivirus scanning is enabled.
d_mac_lock	ML1	Microsoft Office macro security settings cannot be changed by users.
d_hard_ads	ML1	Web browsers do not process web advertisements from the internet.
d_hard_java	ML1	Internet Explorer 11 is disabled or removed.  Web browsers do not process Java from the internet.
d_hard_lock	ML1	Web browser security settings cannot be changed by users.
d_bak	ML1	Backups of data, applications and settings are performed and retained in accordance with business criticality and business continuity requirements.
g_mfa	ML1	Multi-factor authentication is used to authenticate users to their organisation’s online services that process, store or communicate their organisation’s sensitive data.  Multi-factor authentication uses either: something users have and something users know, or something users have that is unlocked by something users know or are.
g_patch_os	ML1	Patches, updates or other vendor mitigations for vulnerabilities in operating systems of internet-facing servers and internet-facing network devices are applied within 48 hours of release when vulnerabilities are assessed as critical by vendors or when working exploits exist.
g_patch_apps	ML1	Patches, updates or other vendor mitigations for vulnerabilities in office productivity suites, web browsers and their extensions, email clients, PDF software, and security products are applied within two weeks of release.
g_backups	ML1	Restoration of data, applications and settings from backups to a common point in time is tested as part of disaster recovery exercises.
g_admin	ML1	Privileged user accounts (excluding those explicitly authorised to access online services) are prevented from accessing the internet, email and web services.  Unprivileged user accounts cannot logon to privileged operating environments.
g_hardening	SUPPORT	
g_appctl	ML1	Application control is applied to user profiles and temporary folders used by operating systems, web browsers and email clients.
E8MAP
}
ml1_for() { ml1map | awk -F'\t' -v q="$1" '$1==q{print $2"\t"$3; exit}'; }
bank() { questions_all; }   # raw question bank (for the gap assessment form)

# ----------------------------------------------------------------------------- printable report
h() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g' <<<"$1"; }

report_text() {
  local biz prep contact
  biz=$(profile_get name); prep=$(profile_get preparer); contact=$(profile_get contact)
  echo "ESSENTIAL EIGHT SELF-ASSESSMENT"
  echo "Business:    ${biz:-(business name not set)}"
  echo "Prepared by: ${prep:--}   Contact: ${contact:--}"
  echo "Date:        $(date '+%-d %B %Y')"
  echo "Standard:    $MODEL"
  echo "Scope:       business-wide practices, $(devices | grep -c . || true) device(s), and the SecBox security gateway"
  echo
  cmd_score
  echo
  echo "DEVICES ASSESSED"
  local d; for d in $(devices); do echo "  - $d ($(os_label "$(dev_os "$d")"))"; done
  [[ -n $(devices) ]] || echo "  (none yet)"
  echo
  cmd_fixes
  echo
  echo "PROGRESS HISTORY"
  cmd_history
  echo
  echo "About this report: a self-assessment against the ACSC Essential Eight Maturity Model at Maturity Level One,"
  echo "based on answers given by the business plus automated checks of its SecBox gateway. It is not an audit or"
  echo "certification. Guidance: https://www.cyber.gov.au/essential-eight"
}

report_html() {
  local biz prep contact today ndev n1=0 sl fl hist
  biz=$(profile_get name); prep=$(profile_get preparer); contact=$(profile_get contact)
  today=$(date '+%-d %B %Y'); ndev=$(devices | grep -c . || true)
  sl=$(score_lines); fl=$(fix_lines)
  n1=$(awk -F'|' '$4=="Maturity Level One"' <<<"$sl" | grep -c . || true)
  cat <<EOF
<!doctype html>
<html lang="en-AU"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Essential Eight self-assessment — $(h "${biz:-Business}") — $(h "$today")</title>
<style>
  @page { size: A4; margin: 16mm 14mm; }
  :root { --ink:#1b2430; --muted:#5b6675; --line:#d9dee5; --ok:#17663a; --okbg:#e3f4ea; --ny:#8a4b00; --nybg:#fdf0dc; --crit:#9b1c1c; }
  * { box-sizing: border-box; }
  body { font: 10.5pt/1.45 "Segoe UI", system-ui, -apple-system, Roboto, Arial, sans-serif; color: var(--ink); margin: 0 auto; max-width: 190mm; padding: 10mm 6mm; background:#fff; }
  h1 { font-size: 20pt; margin: 0 0 2mm; letter-spacing: -0.01em; }
  h2 { font-size: 13pt; margin: 9mm 0 3mm; padding-bottom: 1.5mm; border-bottom: 2px solid var(--ink); break-after: avoid; }
  .sub { color: var(--muted); margin: 0 0 6mm; }
  .meta { display: grid; grid-template-columns: 34mm 1fr; gap: 1mm 4mm; margin: 0 0 6mm; }
  .meta dt { color: var(--muted); } .meta dd { margin: 0; font-weight: 600; }
  .headline { display: flex; gap: 6mm; align-items: center; padding: 5mm 6mm; border: 1px solid var(--line); border-radius: 3mm; margin-bottom: 4mm; }
  .big { font-size: 30pt; font-weight: 700; line-height: 1; }
  table { width: 100%; border-collapse: collapse; margin: 2mm 0; }
  th, td { text-align: left; vertical-align: top; padding: 2mm 2.5mm; border-bottom: 1px solid var(--line); }
  th { font-size: 9pt; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); }
  tr { break-inside: avoid; }
  .badge { display: inline-block; padding: .6mm 2.4mm; border-radius: 10mm; font-weight: 700; font-size: 9pt; white-space: nowrap; }
  .ml1 { background: var(--okbg); color: var(--ok); } .ny { background: var(--nybg); color: var(--ny); }
  .w3 { color: var(--crit); font-weight: 700; } .w2 { color: var(--ny); font-weight: 700; } .w1 { color: var(--muted); font-weight: 700; }
  .small { font-size: 9pt; color: var(--muted); }
  ol.fixes { padding-left: 6mm; } ol.fixes li { margin: 0 0 3mm; break-inside: avoid; }
  .fixhead { font-weight: 700; } .how { margin-top: .8mm; }
  footer { margin-top: 10mm; padding-top: 3mm; border-top: 1px solid var(--line); font-size: 8.5pt; color: var(--muted); }
  @media print { body { padding: 0; } a { color: inherit; text-decoration: none; } }
</style></head><body>
<h1>Essential Eight self-assessment</h1>
<p class="sub">$(h "$MODEL")</p>
<dl class="meta">
  <dt>Business</dt><dd>$(h "${biz:-(business name not set)}")</dd>
  <dt>Date</dt><dd>$(h "$today")</dd>
  <dt>Prepared by</dt><dd>$(h "${prep:--}")</dd>
  <dt>Contact</dt><dd>$(h "${contact:--}")</dd>
  <dt>Scope</dt><dd>Business-wide practices, $ndev device(s), and the SecBox security gateway</dd>
</dl>
<div class="headline"><div class="big">$n1<span class="small"> / 8</span></div>
<div><strong>strategies at Maturity Level One</strong><br><span class="small">Maturity Level One is the realistic target for most small businesses. Open items: $(grep -c . <<<"$fl" || true) fix(es), listed below in order of importance.</span></div></div>

<h2>Maturity by strategy</h2>
<table><thead><tr><th>Strategy</th><th>Maturity</th><th>Requirements met</th><th>Status</th></tr></thead><tbody>
EOF
  local key imp name level met total gaps todo note cls
  while IFS='|' read -r key imp name level met total gaps todo note; do
    cls=ny; [[ $level == "Maturity Level One" ]] && cls=ml1
    printf '<tr><td><strong>%s</strong><br><span class="small">%s</span></td><td><span class="badge %s">%s</span></td><td>%s of %s</td><td>%s</td></tr>\n' \
      "$(h "$name")" "$(h "$(strat_field "$key" 4)")" "$cls" "$(h "$level")" "$met" "$total" "$(h "$note")"
  done <<<"$sl"
  echo '</tbody></table>'

  echo '<h2>Fix list — most important first</h2>'
  if [[ -z $fl ]]; then echo '<p>No gaps among the questions answered.</p>'
  else
    echo '<ol class="fixes">'
    local rank w sname title where fix st
    while IFS='|' read -r rank w sname title where fix st; do
      printf '<li><div class="fixhead"><span class="w%s">%s</span> — %s</div><div class="small">%s · Where: %s%s</div><div class="how">%s</div></li>\n' \
        "$w" "$(weight_word "$w")" "$(h "$title")" "$(h "$sname")" "$(h "$where")" \
        "$([[ $st == unsure ]] && echo ' · <em>answered “not sure” — confirm first</em>')" "$(h "$fix")"
    done <<<"$fl"
    echo '</ol>'
  fi
  local todo; todo=$(evaluate | awk -F'|' '$5=="todo"' | grep -c . || true)
  (( todo > 0 )) && echo "<p class=\"small\">$todo question(s) have not been answered yet; strategies with unanswered questions are shown as “Not yet”.</p>"

  echo '<h2>Devices assessed</h2>'
  if [[ -z $(devices) ]]; then echo '<p>None yet.</p>'
  else
    echo '<table><thead><tr><th>Device</th><th>Type</th><th>Requirements met</th><th>Last updated</th></tr></thead><tbody>'
    local d dos qn qm upd
    for d in $(devices); do
      dos=$(dev_os "$d"); qn=0; qm=0
      while IFS='|' read -r _ _ _ _ id _; do
        qn=$((qn+1)); [[ $(get_ans "device:$d" "$id") =~ ^(yes|na)$ ]] && qm=$((qm+1))
      done < <(questions device "$dos")
      upd=$(get_ans "device:$d" _updated)
      printf '<tr><td>%s</td><td>%s</td><td>%s of %s</td><td>%s</td></tr>\n' "$(h "$d")" "$(h "$(os_label "$dos")")" "$qm" "$qn" "$(h "${upd:--}")"
    done
    echo '</tbody></table>'
  fi

  echo '<h2>Progress over time</h2>'
  if [[ ! -s $E8_DIR/history.tsv ]]; then echo '<p>No saved results yet.</p>'
  else
    echo '<table><thead><tr><th>Date</th><th>At Level One</th><th>Change</th><th>Open fixes</th><th>Devices</th><th>Note</th></tr></thead><tbody>'
    local prev="" dd n lv mt fx dv nt ch
    while IFS=$'\t' read -r dd n lv mt fx dv nt; do
      if [[ -z $prev ]]; then ch="—"; else ch=$(( n - prev )); (( ch > 0 )) && ch="+$ch"; fi
      printf '<tr><td>%s</td><td>%s / 8</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n' "$(h "$dd")" "$n" "$ch" "$fx" "$dv" "$(h "$nt")"
      prev=$n
    done < <(tail -n +2 "$E8_DIR/history.tsv")
    echo '</tbody></table>'
  fi
  cat <<EOF
<footer>
<p><strong>About this report.</strong> This is a self-assessment against the Australian Cyber Security Centre's Essential Eight Maturity Model at Maturity Level One. It combines answers provided by the business with automated checks of the business's SecBox security gateway on $(h "$today"). It is not an independent audit or certification. A strategy is shown at Maturity Level One only when every applicable Level One requirement assessed here is met; “Not yet” means at least one requirement is unmet or unanswered.</p>
<p>ACSC guidance: cyber.gov.au/essential-eight · Generated by SecBox $(h "$(grep -m1 '^SECBOX_VERSION=' "$ENV_FILE" 2>/dev/null | cut -d'"' -f2)") on $(h "$(hostname -s)").</p>
</footer>
</body></html>
EOF
}

cmd_report() { # [--html|--text] [--out FILE] | --export
  local fmt=text out="" admin
  while (( $# )); do
    case $1 in --html) fmt=html;; --text) fmt=text;; --out) out=${2:-}; shift;; --export) fmt=export;; esac; shift
  done
  if [[ $fmt == export ]]; then
    admin=$(grep -m1 '^ADMIN_USER=' "$ENV_FILE" 2>/dev/null | cut -d'"' -f2); admin=${admin:-secadmin}
    local base; base="/home/$admin/essential-eight-report-$(date +%F)"
    report_html >"$base.html"; report_text >"$base.txt"
    chown "$admin:$admin" "$base.html" "$base.txt"; chmod 600 "$base.html" "$base.txt"
    local ep; ep=$(grep -m1 '^SERVER_ENDPOINT=' "$ENV_FILE" 2>/dev/null | cut -d'"' -f2)
    echo "Report saved:"
    echo "  $base.html   (open in any web browser, then Print > Save as PDF)"
    echo "  $base.txt    (plain text)"
    echo
    echo "Download to your computer:"
    echo "  scp $admin@${ep:-SERVER_IP}:$(basename "$base").html ."
    return 0
  fi
  if [[ -n $out ]]; then
    if [[ $fmt == html ]]; then report_html >"$out"; else report_text >"$out"; fi
    echo "written: $out"
  else
    if [[ $fmt == html ]]; then report_html; else report_text; fi
  fi
}

cmd_help() { cat <<'EOF'
secbox e8-assess — Essential Eight self-assessment (easiest via: sudo secbox panel)

  score                         Maturity per strategy (Not yet / Maturity Level One)
  fixes                         Fix list, most important first
  save "note"                   Save today's result to the progress history
  history                       Progress over time
  report [--html|--text] [--out FILE]   Printable report;  report --export  -> admin's home folder
  profile [name|preparer|contact] [value]   Business details shown on the report
  device add <name> <windows|macos|linux|ios|android> | remove <name> | list
  questions business | device <os>        The question bank
  answer business <id> <yes|no|unsure|na|clear>
  answer device:<name> <id> <yes|no|unsure|na|clear>
  answers business | device:<name>
EOF
}

main() {
  need_root "$@"
  install -d -m 700 "$E8_DIR" "$E8_DIR/devices"
  local c=${1:-help}; shift || true
  case $c in
    score)     cmd_score ;;
    score-raw) score_lines ;;
    fixes)     cmd_fixes ;;
    fixes-raw) fix_lines ;;
    evaluate)  evaluate ;;
    save)      cmd_save "$@" ;;
    history)   cmd_history ;;
    report)    cmd_report "$@" ;;
    strategies) strategies ;;
    ml1map)    ml1map ;;
    ml1_for)   ml1_for "${1:-}" ;;
    bank)      bank ;;
    questions) questions "${1:-business}" "${2:-}" ;;
    answer)    [[ $# -eq 3 ]] || die "usage: answer <business|device:NAME> <id> <yes|no|unsure|na|clear>"
               questions_all | cut -d'|' -f5 | grep -qx "$2" || die "unknown question id: $2"
               [[ $1 == device:* ]] && { [[ -f $E8_DIR/devices/${1#device:}.os ]] || die "add the device first: device add ${1#device:} <os>"; }
               set_ans "$1" "$2" "$3" ;;
    answers)   cat "$(ans_file "${1:-business}")" 2>/dev/null || true ;;
    device)
      case ${1:-list} in
        add)    valid_dev "${2:-}"; valid_os "${3:-}"; echo "$3" >"$E8_DIR/devices/$2.os"; echo "device $2 ($(os_label "$3")) added to the assessment" ;;
        remove) valid_dev "${2:-}"; rm -f "$E8_DIR/devices/$2.os" "$E8_DIR/devices/$2.ans"; echo "device $2 removed from the assessment" ;;
        list)   local d; for d in $(devices); do echo "$d $(dev_os "$d")"; done ;;
        *)      die "usage: device add <name> <os> | remove <name> | list" ;;
      esac ;;
    profile)
      if [[ -z ${1:-} ]]; then printf 'name=%s\npreparer=%s\ncontact=%s\n' "$(profile_get name)" "$(profile_get preparer)" "$(profile_get contact)"
      else
        [[ $1 =~ ^(name|preparer|contact)$ ]] || die "profile keys: name, preparer, contact"
        local tmp; tmp=$(mktemp); grep -v "^$1=" "$E8_DIR/profile" >"$tmp" 2>/dev/null || true
        echo "$1=$(clean_text "${*:2}")" >>"$tmp"; mv "$tmp" "$E8_DIR/profile"; chmod 600 "$E8_DIR/profile"
      fi ;;
    help|-h|--help) cmd_help ;;
    *) die "unknown command '$c' (see: secbox e8-assess help)" ;;
  esac
}
main "$@"
SECBOX_E8_EOF
chmod 750 /usr/local/sbin/secbox-e8
cat >/usr/local/sbin/secbox-vulnscan <<'SECBOX_VULNSCAN_EOF'
#!/usr/bin/python3 -I
# =============================================================================
#  secbox-vulnscan — SecBox's vulnerability finder (scanner + report renderer)
#  Installed to /usr/local/sbin/secbox-vulnscan. Run through:  sudo secbox vulnscan ...
#
#  Rules this program keeps (see README "Vulnerability scan"):
#   - It audits THIS server only. It never scans, probes or connects to another host or
#     device. The only network use is downloading Ubuntu's and CISA's vulnerability data
#     from the fixed https addresses in FEEDS (and SSH self-audit to 127.0.0.1).
#   - A scan is read-only: it changes nothing on the system (it writes only its own
#     results under /var/lib/secbox/vulnscan).
#   - Text from feeds is data, never code: every field used is checked against a strict
#     pattern and rejected otherwise; nothing from a feed is ever passed to a shell.
#     Every subprocess runs with an argument list (no shell).
#   - It never fixes anything. Fixes are done by 'secbox vulnscan fix', which asks this
#     program for a fresh plan ('plan <id>') and re-checks every value itself.
# =============================================================================
import bz2, csv, datetime as dt, glob, html, json, os, pwd, grp, re, socket, stat, subprocess, sys, time
import urllib.request
import xml.etree.ElementTree as ET

ETC = os.environ.get("SECBOX_ETC", "/etc/secbox")
STATE = os.environ.get("SECBOX_STATE", "/var/lib/secbox")
VDIR = os.path.join(STATE, "vulnscan")
FEED_DIR = os.path.join(VDIR, "feeds")
SCAN_DIR = os.path.join(VDIR, "history")
KEEP_SCANS = 90
# Tests point this at local fixture files; then nothing is downloaded at all.
TEST_FEED_DIR = os.environ.get("SECBOX_VULNSCAN_FEED_DIR", "")

SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
RE_PKG = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,99}$")
RE_VER = re.compile(r"^[A-Za-z0-9.+~:-]{1,100}$")
RE_CVE = re.compile(r"^CVE-\d{4}-\d{4,8}$")
RE_USN = re.compile(r"^USN-\d{1,5}-\d{1,3}$")
RE_UNIT = re.compile(r"^[A-Za-z0-9@._-]{1,120}\.service$")
RE_SYSCTL = re.compile(r"^[a-z0-9_]+(\.[a-zA-Z0-9_-]+)+$")

# Services vulnscan may never restart (would cut the admin off or break the system), and
# ones that may be restarted only one at a time with confirmation.
NEVER_RESTART = {"dbus.service", "dbus-broker.service", "systemd-logind.service", "systemd-journald.service",
                 "user@0.service", "getty@tty1.service", "serial-getty@ttyS0.service"}
RISKY_RESTART = {"ssh.service", "sshd.service", "wg-quick@wg0.service", "nftables.service", "unbound.service",
                 "fail2ban.service", "secbox-ips.service", "systemd-networkd.service", "systemd-resolved.service",
                 "networkd-dispatcher.service", "auditd.service"}
# Packages whose update means a reboot or touches remote access: never updated in bulk.
RISKY_PKG = re.compile(r"^(linux-|libc6|libc-bin|systemd|udev|libsystemd|openssh-|wireguard|nftables|libnftables|"
                       r"sudo|libpam|dbus|shim|grub|initramfs|unbound|fail2ban)")
# Package SUID programs whose SUID bit can be removed on a gateway without breaking it
# (nobody changes their finger info/shell or uses group passwords here).
KNOWN_SAFE_SUID = {"/usr/bin/chfn", "/usr/bin/chsh", "/usr/bin/newgrp", "/usr/bin/gpasswd", "/usr/bin/expiry"}
TMP_DIRS = ["/tmp", "/var/tmp", "/dev/shm"]


def now():
    return int(time.time())


def run(argv, timeout=120, ok=(0,)):
    """Run a program with an argument list (never a shell). Returns stdout or None."""
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                           env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return p.stdout if p.returncode in ok else None


def read(path, default=""):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return default


def env():
    """Read /etc/secbox/secbox.env as data (KEY="value" lines); never sourced or executed."""
    e = {}
    for line in read(os.path.join(ETC, "secbox.env")).splitlines():
        m = re.match(r'^([A-Z_][A-Z0-9_]*)="?([^"]*)"?\s*$', line)
        if m:
            e[m.group(1)] = m.group(2)
    return e


def age_days(path):
    try:
        return (time.time() - os.stat(path).st_mtime) / 86400
    except OSError:
        return None


def finding(fid, sev, title, what, why, evidence, fix, auto=None, cat=""):
    return {"id": fid, "severity": sev, "title": title, "what": what, "why": why,
            "evidence": [str(e) for e in evidence][:60], "fix": fix, "auto": auto, "category": cat}


# ----------------------------------------------------------------------------- feeds
CODENAME = ""
for _l in read("/etc/os-release").splitlines():
    if _l.startswith("VERSION_CODENAME="):
        CODENAME = _l.split("=", 1)[1].strip().strip('"')
if not re.match(r"^[a-z]{2,20}$", CODENAME):
    CODENAME = "unknown"

FEEDS = {  # name -> (url, local file). Fixed list: nothing else is ever downloaded.
    "cve": (f"https://security-metadata.canonical.com/oval/com.ubuntu.{CODENAME}.cve.oval.xml.bz2", "cve.oval.xml.bz2"),
    "usn": (f"https://security-metadata.canonical.com/oval/com.ubuntu.{CODENAME}.usn.oval.xml.bz2", "usn.oval.xml.bz2"),
    "kev": ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "kev.json"),
}
ALLOWED_HOSTS = {"security-metadata.canonical.com", "www.cisa.gov"}


def feed_path(name):
    if TEST_FEED_DIR:
        return os.path.join(TEST_FEED_DIR, FEEDS[name][1])
    return os.path.join(FEED_DIR, FEEDS[name][1])


def update_feeds(force=False):
    """Download the three data files at most once a day. Returns list of problems."""
    if TEST_FEED_DIR:
        return []
    os.makedirs(FEED_DIR, mode=0o700, exist_ok=True)
    problems = []
    for name, (url, fname) in FEEDS.items():
        host = url.split("/")[2]
        if not url.startswith("https://") or host not in ALLOWED_HOSTS:
            problems.append(f"{name}: refusing non-allowlisted address")
            continue
        dest = os.path.join(FEED_DIR, fname)
        a = age_days(dest)
        if not force and a is not None and a < 1:
            continue
        tmp = dest + ".tmp"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "secbox-vulnscan"})
            with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
                if r.geturl().split("/")[2] not in ALLOWED_HOSTS:
                    raise OSError("redirected to another host")
                total = 0
                while True:
                    chunk = r.read(1 << 16)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > 200 << 20:
                        raise OSError("file too large")
                    f.write(chunk)
            if name == "kev":
                json.load(open(tmp))
            else:
                with bz2.open(tmp) as b:
                    b.read(64)
            os.chmod(tmp, 0o600)
            os.replace(tmp, dest)
        except Exception as e:  # keep the previous copy
            problems.append(f"{name}: download failed ({type(e).__name__})")
            try:
                os.unlink(tmp)
            except OSError:
                pass
    return problems


# ----------------------------------------------------------------------------- packages
def installed_packages():
    out = run(["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${db:Status-Abbrev}\n"]) or ""
    pk = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[2].startswith("ii") and RE_PKG.match(parts[0]) and RE_VER.match(parts[1]):
            pk[parts[0]] = parts[1]
    return pk


def vcmp(a, b):
    """Debian version comparison (apt's own library). <0, 0, >0 like cmp."""
    import apt_pkg
    apt_pkg.init_system()
    return apt_pkg.version_compare(a, b)


_cands = None


def candidates():
    """installed pkg -> (candidate version, from_security) using apt's already-downloaded lists."""
    global _cands
    if _cands is not None:
        return _cands
    _cands = {}
    try:
        import apt_pkg
        apt_pkg.init()
        cache = apt_pkg.Cache(None)
        dep = apt_pkg.DepCache(cache)
        for p in cache.packages:
            if not p.current_ver or p.architecture not in (apt_pkg.config.find("APT::Architecture"), "all"):
                continue
            c = dep.get_candidate_ver(p)
            if not c:
                continue
            sec = any((pf.archive or "").endswith("-security") for pf, _ in c.file_list)
            if apt_pkg.version_compare(c.ver_str, p.current_ver.ver_str) > 0:
                _cands[p.name] = (c.ver_str, sec)
    except Exception:
        pass
    return _cands


def load_kev():
    try:
        data = json.load(open(feed_path("kev")))
        return {v["cveID"]: v.get("dateAdded", "") for v in data.get("vulnerabilities", [])
                if isinstance(v, dict) and RE_CVE.match(str(v.get("cveID", "")))}
    except Exception:
        return {}


def load_usn_map(rejected):
    """CVE -> (USN id, issued date) from Ubuntu's USN OVAL."""
    m = {}
    try:
        with bz2.open(feed_path("usn")) as f:
            for _, el in ET.iterparse(f):
                if el.tag.endswith("}definition"):
                    usn, issued, cves = None, "", []
                    for x in el.iter():
                        t = x.tag.split("}")[-1]
                        if t == "reference" and x.get("source") == "USN":
                            usn = x.get("ref_id", "")
                        elif t == "reference" and x.get("source") == "CVE":
                            cves.append(x.get("ref_id", ""))
                        elif t == "issued":
                            issued = x.get("date", "")
                        elif t == "cve" and x.text:
                            cves.append(x.text.strip())
                    if usn and not RE_USN.match(usn):
                        rejected.append(f"USN id: {usn[:80]!r}")
                        usn = None
                    if usn:
                        for c in cves:
                            if RE_CVE.match(c):
                                m.setdefault(c, (usn, issued[:10] if re.match(r"^\d{4}-\d{2}-\d{2}", issued) else ""))
                    el.clear()
    except Exception:
        pass
    return m


def oval_scan(pkgs, rejected):
    """Evaluate Ubuntu's CVE OVAL against this server. Returns list of dicts:
       {cve, priority, packages:[(pkg, installed, fixed|None)], public}"""
    O = "{http://oval.mitre.org/XMLSchema/oval-definitions-5}"
    tests, objects, states, variables, defs = {}, {}, {}, {}, []
    try:
        fh = bz2.open(feed_path("cve"))
        for _, el in ET.iterparse(fh):
            t = el.tag.split("}")[-1]
            if t == "definition":
                defs.append(el)
                continue
            if t in ("dpkginfo_test", "uname_test", "variable_test"):
                tests[el.get("id")] = (t, [c.get("object_ref") for c in el if c.get("object_ref")],
                                       [c.get("state_ref") for c in el if c.get("state_ref")])
            elif t == "dpkginfo_object":
                n = el.find(".//{*}name")
                objects[el.get("id")] = ("var", n.get("var_ref")) if n is not None and n.get("var_ref") else \
                                        ("name", (n.text or "").strip() if n is not None else "")
            elif t == "dpkginfo_state":
                e = el.find(".//{*}evr")
                if e is not None:
                    states[el.get("id")] = ("evr", e.get("operation", ""), (e.text or "").strip())
            elif t == "uname_state":
                o = el.find(".//{*}os_release")
                mc = el.find(".//{*}machine_class")
                states[el.get("id")] = ("uname", (o.text or "") if o is not None else "", (mc.text or "") if mc is not None else "")
            elif t == "variable_state":
                v = el.find(".//{*}value")
                if v is not None:
                    states[el.get("id")] = ("evr", v.get("operation", ""), (v.text or "").strip())
            elif t == "constant_variable":
                variables[el.get("id")] = [(v.text or "").strip() for v in el.findall("{*}value")]
            elif t == "local_variable":
                rc = el.find(".//{*}regex_capture")
                variables[el.get("id")] = ("kernel", rc.get("pattern", "") if rc is not None else "")
    except Exception as e:
        return None, f"could not read Ubuntu CVE data ({type(e).__name__})"

    uname_r = os.uname().release
    machine = os.uname().machine

    def kernel_evr(pattern):
        try:
            m = re.match(pattern, uname_r)
            return "0:" + m.group(1) if m else None
        except re.error:
            return None

    def eval_test(tid, hits):
        if tid not in tests:
            return False
        kind, objs, sts = tests[tid]
        st = states.get(sts[0]) if sts else None
        if kind == "dpkginfo_test":
            ob = objects.get(objs[0]) if objs else None
            if not ob:
                return False
            names = variables.get(ob[1], []) if ob[0] == "var" else [ob[1]]
            if not isinstance(names, list):
                return False
            res = False
            for n in names:
                if not RE_PKG.match(n):
                    rejected.append(f"package name: {n[:80]!r}")
                    continue
                if n not in pkgs:
                    continue
                if st is None:  # no fixed version: affected as long as it's installed
                    hits.append((n, pkgs[n], None)); res = True
                elif st[0] == "evr" and st[1] == "less than":
                    if not RE_VER.match(st[2]):
                        rejected.append(f"version for {n}: {st[2][:80]!r}")
                        continue
                    if vcmp(pkgs[n], st[2]) < 0:
                        hits.append((n, pkgs[n], st[2])); res = True
            return res
        if kind == "uname_test":
            if not st or st[0] != "uname":
                return False
            if st[2] and st[2] != machine:
                return False
            try:
                return re.fullmatch(st[1], uname_r) is not None
            except re.error:
                return False
        if kind == "variable_test":
            if not st or st[0] != "evr" or st[1] != "less than" or not RE_VER.match(st[2]):
                return False
            var = None
            for v in variables.values():
                if isinstance(v, tuple) and v[0] == "kernel":
                    var = v
            k = kernel_evr(var[1]) if var else None
            if k and vcmp(k, st[2]) < 0:
                kpkg = "linux-image-" + uname_r
                hits.append((kpkg if RE_PKG.match(kpkg) else "linux-image", uname_r, st[2].split(":", 1)[-1]))
                return True
            return False
        return False

    def eval_criteria(node, hits):
        op = node.get("operator", "AND")
        results = []
        for c in node:
            t = c.tag.split("}")[-1]
            if t == "criteria":
                results.append(eval_criteria(c, hits))
            elif t == "criterion":
                results.append(eval_test(c.get("test_ref"), hits))
            elif t == "extend_definition":
                results.append(True)  # "Ubuntu <release> is installed": the feed is per release
        r = all(results) if op == "AND" else any(results)
        return (not r) if node.get("negate") == "true" else r

    out = []
    for d in defs:
        if d.get("class") != "vulnerability":
            continue
        md = d.find(O + "metadata")
        crit = d.find(O + "criteria")
        if md is None or crit is None:
            continue
        cve = ""
        ref = md.find(O + "reference")
        if ref is not None:
            cve = ref.get("ref_id", "")
        if not RE_CVE.match(cve):
            rejected.append(f"CVE id: {cve[:80]!r}")
            continue
        hits = []
        if not eval_criteria(crit, hits) or not hits:
            continue
        sev = md.find(f"{O}advisory/{O}severity")
        prio = (sev.text or "").strip().lower() if sev is not None else ""
        pub = md.find(f"{O}advisory/{O}public_date")
        uniq = sorted(set(hits))
        out.append({"cve": cve, "priority": prio if prio in ("critical", "high", "medium", "low", "negligible") else "untriaged",
                    "packages": uniq, "public": (pub.text or "")[:10] if pub is not None else ""})
    return out, None


def ubuntu_sev(prio, kev):
    if kev:
        return "Critical"
    return {"critical": "Critical", "high": "High", "medium": "Medium"}.get(prio, "Low")


def deadline_hours(prio, kev):
    if kev:
        return 48
    return 14 * 24 if prio in ("critical", "high") else 30 * 24


def check_packages(F, ctx):
    rejected = ctx["rejected"]
    pkgs = installed_packages()
    vulns, err = oval_scan(pkgs, rejected)
    if err:
        F.append(finding("FEED-CVE-UNAVAILABLE", "High", "Ubuntu vulnerability data could not be read",
                         "SecBox could not read Ubuntu's list of known vulnerabilities (CVEs), so it cannot tell which installed software is vulnerable.",
                         "Without it, vulnerable packages go unnoticed until they are updated anyway.",
                         [err], ["Check the internet connection, then run: sudo secbox vulnscan run --refresh"], None, "packages"))
        ctx["vulns"] = []
        return
    kev = ctx["kev"]
    usn = ctx["usn"]
    cands = candidates()
    ctx["vulns"] = vulns
    unfixed = {"Critical": [], "High": [], "Medium": [], "Low": []}
    for v in vulns:
        fixed_pk = [p for p in v["packages"] if p[2]]
        is_kev = v["cve"] in kev
        sev = ubuntu_sev(v["priority"], is_kev)
        u = usn.get(v["cve"])
        ids = v["cve"] + (f" / {u[0]}" if u else "")
        if not fixed_pk:
            unfixed[sev].append(v)
            continue
        ev = [f"{ids} — Ubuntu priority: {v['priority']}" + (" — ON CISA'S KNOWN-EXPLOITED LIST" if is_kev else "")]
        avail = True
        for n, inst, fx in fixed_pk:
            c = cands.get(n)
            ok = c is not None and vcmp(c[0], fx) >= 0
            avail = avail and ok
            ev.append(f"{n}: installed {inst} -> fixed in {fx}" + ("" if ok else "  (fix not downloadable yet)"))
        if u and u[1]:
            ev.append(f"Ubuntu published the fix: {u[1]} ({u[0]})")
        risky = any(RISKY_PKG.match(n) for n, _, _ in fixed_pk)
        pk_names = ", ".join(sorted({n for n, _, _ in fixed_pk}))
        F.append(finding(
            v["cve"], sev, f"{v['cve']}: vulnerable {pk_names}",
            f"An installed program ({pk_names}) has a known security flaw ({v['cve']}). Ubuntu has released a fixed version.",
            ("Attackers are actively exploiting this flaw (CISA Known Exploited Vulnerabilities list). Essential Eight: patch within 48 hours."
             if is_kev else f"Ubuntu rates it {v['priority']}. Known flaws are what automated attacks look for first."),
            ev,
            (["Install the security updates: sudo secbox vulnscan fix " + v["cve"]] if avail else
             ["Ubuntu's fix is published but not yet in this server's package lists. Wait for the next automatic update (05:00/17:00 UTC), or run: sudo apt update && sudo secbox vulnscan fix " + v["cve"]])
            + (["This update needs a reboot or touches remote access, so it is confirmed on its own: sudo secbox vulnscan fix " + v["cve"]] if risky else []),
            {"action": "security-updates", "target": "", "safe": not risky} if avail else None, "packages"))
    # CVEs without a fix yet: individually if High/Critical, grouped otherwise
    for sev in ("Critical", "High"):
        for v in unfixed[sev]:
            pk = ", ".join(sorted({p[0] for p in v["packages"]}))
            F.append(finding(
                v["cve"] + "-NOFIX", sev, f"{v['cve']}: {pk} affected, no fix yet",
                f"{pk} has a known security flaw that Ubuntu has not fixed yet.",
                ("It is on CISA's known-exploited list: attackers use it now. " if v["cve"] in kev else "") +
                "Until Ubuntu ships a fix, reduce exposure: make sure the program is not reachable from the internet.",
                [f"{v['cve']} — Ubuntu priority: {v['priority']}"] + [f"{n}: installed {i} -> no fixed version yet" for n, i, _ in v["packages"]],
                ["Check whether the server needs this package; if not: sudo apt remove <package>",
                 "Otherwise SecBox will raise a new finding as soon as Ubuntu publishes the fix."], None, "packages"))
    for sev in ("Medium", "Low"):
        vs = unfixed[sev]
        if not vs:
            continue
        F.append(finding(
            f"NOFIX-{sev.upper()}", sev, f"{len(vs)} {sev.lower()}-priority flaws without a fix yet",
            f"Ubuntu lists {len(vs)} {sev.lower()}-priority flaws in installed packages that are not fixed yet.",
            "Low and medium flaws usually need local access or unusual settings to exploit. They are fixed automatically when Ubuntu releases updates.",
            [f"{v['cve']} ({v['priority']}): " + ", ".join(f"{n} {i}" for n, i, _ in v["packages"][:3]) for v in vs[:40]]
            + ([f"... and {len(vs) - 40} more"] if len(vs) > 40 else []),
            ["No action needed now; they are tracked and fixed by the twice-daily automatic updates."]
            + (["Many are in linux-firmware, which a cloud virtual machine does not use. Removing it shrinks this list: sudo apt remove linux-firmware (check first: sudo apt -s remove linux-firmware)"]
               if sum(1 for v in vs if any(p[0] == "linux-firmware" for p in v["packages"])) > 10 else []), None, "packages"))


def check_pending(F, ctx):
    """1b: pending security updates and how long they have waited (deadline per E8)."""
    cands = candidates()
    seen_f = os.path.join(VDIR, "pending-first-seen.json")
    try:
        seen = json.load(open(seen_f))
    except Exception:
        seen = {}
    pk_cves = {}
    for v in ctx.get("vulns", []):
        for n, _, fx in v["packages"]:
            if fx:
                pk_cves.setdefault(n, []).append(v)
    t = now()
    new_seen = {}
    for n, (cv, sec) in sorted(cands.items()):
        if not sec:
            continue
        key = f"{n}={cv}"
        first = seen.get(key, t)
        new_seen[key] = first
        vs = pk_cves.get(n, [])
        is_kev = any(v["cve"] in ctx["kev"] for v in vs)
        prio = "high" if any(v["priority"] in ("critical", "high") for v in vs) else "medium"
        # waiting since: when Ubuntu published the fix (USN date), else when SecBox first saw it
        pubs = []
        for v in vs:
            u = ctx["usn"].get(v["cve"])
            if u and u[1]:
                try:
                    pubs.append(int(dt.datetime.strptime(u[1], "%Y-%m-%d").replace(tzinfo=dt.timezone.utc).timestamp()))
                except ValueError:
                    pass
        since = min(pubs + [first])
        waited_h = (t - since) // 3600
        limit = deadline_hours(prio, is_kev)
        if waited_h >= limit:
            sev = "Critical" if is_kev else "High"
        elif waited_h >= limit // 2:
            sev = "High" if is_kev else "Medium"
        else:
            sev = "High" if is_kev else "Low"
        state = "OVERDUE" if waited_h >= limit else f"due in {max(0, limit - waited_h)}h"
        F.append(finding(
            f"PENDING-{n}", sev, f"Security update waiting: {n} ({waited_h}h, {state})",
            f"A security update for {n} is available but not installed yet.",
            f"Essential Eight sets a deadline: {f'{limit} hours' if limit <= 48 else f'{limit // 24} days'} for this one"
            + (" (actively exploited: 48 hours)." if is_kev else ".") + " Automatic updates normally install it within 12 hours; if it waits longer, something is stopping them.",
            [f"installed: {installed_packages().get(n, '?')} -> available: {cv} (security)",
             f"waiting {waited_h} hours (limit {limit}h): {state}"] + [f"fixes {v['cve']} ({v['priority']})" for v in vs[:10]],
            ["Install it: sudo secbox vulnscan fix PENDING-" + n,
             "If automatic updates are stuck, check: sudo systemctl status unattended-upgrades apt-daily-upgrade.timer"],
            {"action": "security-updates", "target": "", "safe": not RISKY_PKG.match(n)}, "updates"))
    try:
        os.makedirs(VDIR, mode=0o700, exist_ok=True)
        with open(seen_f + ".tmp", "w") as f:
            json.dump(new_seen, f)
        os.replace(seen_f + ".tmp", seen_f)
    except OSError:
        pass


# ----------------------------------------------------------------------------- kernel
def check_kernel(F, ctx):
    ctx["virt"] = (run(["systemd-detect-virt", "--vm"], ok=(0, 1)) or "none").strip() not in ("", "none")
    running = os.uname().release
    nr = run(["needrestart", "-b", "-r", "l"], timeout=180) or ""
    ksta = re.search(r"^NEEDRESTART-KSTA: (\d)", nr, re.M)
    kexp = re.search(r"^NEEDRESTART-KEXP: (\S+)", nr, re.M)
    reboot_flag = os.path.exists("/var/run/reboot-required")
    pk = read("/var/run/reboot-required.pkgs").split()
    if (ksta and ksta.group(1) in ("2", "3")) or reboot_flag:
        newk = kexp.group(1) if kexp else "?"
        kern_cves = [v for v in ctx.get("vulns", []) if any(p[0].startswith("linux-image") for p in v["packages"])]
        F.append(finding(
            "KERNEL-REBOOT", "High" if kern_cves else "Medium", "Reboot needed to finish security updates",
            "Updates were installed that only take effect after a restart (usually a new Linux kernel).",
            "Until the server restarts it keeps running the old, vulnerable code even though the fix is installed.",
            [f"running kernel: {running}", f"newest installed kernel: {newk}"]
            + ([f"packages asking for a reboot: {', '.join(p for p in pk if RE_PKG.match(p))[:300]}"] if pk else [])
            + [f"{v['cve']} affects the running kernel" for v in kern_cves[:10]],
            ["Reboot at a quiet time: sudo reboot   (SecBox also reboots automatically at REBOOT_TIME when needed)",
             "After it is back: sudo secbox selftest"], None, "kernel"))
    for f in sorted(glob.glob("/sys/devices/system/cpu/vulnerabilities/*")):
        name = os.path.basename(f)
        s = read(f).strip()
        if s.startswith("Vulnerable"):
            F.append(finding(
                "CPU-" + re.sub(r"[^A-Za-z0-9_]", "_", name)[:40], "Medium", f"CPU flaw not mitigated: {name}",
                f"The processor has a known hardware flaw ({name}) and the protection against it is not active.",
                "On shared cloud servers, such flaws can let other customers' programs read this server's memory.",
                [f"{f}: {s[:200]}"],
                (["This server is a virtual machine: only the host (Vultr) can load the CPU microcode that fixes this.",
                  "Open a Vultr support ticket quoting the line above, or move the server to a newer Vultr plan/location."] if ctx.get("virt")
                 else ["Install CPU microcode updates: sudo apt install intel-microcode amd64-microcode, then reboot"]), None, "kernel"))
    # hardening sysctls that drifted from SecBox's file
    networkd = (run(["systemctl", "is-active", "systemd-networkd"], ok=(0, 3)) or "").strip() == "active"
    for key, want in secbox_sysctls().items():
        have = read("/proc/sys/" + key.replace(".", "/"), None)
        if have is None:
            continue
        if networkd and key.endswith(".accept_ra"):
            continue  # systemd-networkd handles router adverts itself and sets the kernel value to 0 on purpose
        if " ".join(have.split()) != " ".join(want.split()):
            F.append(finding(
                "SYSCTL-" + key, "High" if key in ("kernel.randomize_va_space", "net.ipv4.tcp_syncookies", "kernel.kptr_restrict") else "Medium",
                f"Kernel setting changed: {key}",
                f"SecBox sets the kernel option {key} to {want}, but it is currently {have.strip()}.",
                "SecBox's kernel settings close common attack routes. A changed value means a program or a person weakened them.",
                [f"/etc/sysctl.d/99-secbox.conf: {key} = {want}", f"live value: {have.strip()}"],
                ["Restore it: sudo secbox vulnscan fix SYSCTL-" + key, "Then find out what changed it: sudo grep -r " + key + " /etc/sysctl.d /etc/sysctl.conf /usr/lib/sysctl.d"],
                {"action": "sysctl", "target": key, "safe": not key.startswith(("net.ipv4.ip_forward", "net.ipv6.conf.")) or key.endswith(("redirects", "source_route"))}, "kernel"))


def secbox_sysctls():
    out = {}
    for line in read("/etc/sysctl.d/99-secbox.conf").splitlines():
        m = re.match(r"^\s*([a-z0-9_.-]+)\s*=\s*(\S.*?)\s*$", line)
        if m and RE_SYSCTL.match(m.group(1)):
            out[m.group(1)] = m.group(2)
    return out


# ----------------------------------------------------------------------------- services
def check_services(F, ctx):
    e = ctx["env"]
    wg_port, ssh_port = e.get("WG_PORT", "443"), e.get("SSH_PORT", "22")
    pref4, pref6 = e.get("WG_NET4_PREFIX", "10.66.66"), e.get("WG_NET6_PREFIX", "fd42:42:42::")
    out = run(["ss", "-H", "-tulpn"]) or ""
    for line in out.splitlines():
        c = line.split()
        if len(c) < 5:
            continue
        proto, local = c[0], c[4]
        m = re.match(r"^(.*):(\d+|\*)$", local)
        if not m:
            continue
        addr, port = m.group(1).strip("[]"), m.group(2)
        addr = addr.split("%")[0]
        if addr.startswith("127.") or addr == "::1" or addr.startswith(pref4 + ".") or addr.startswith(pref6):
            continue
        if (proto == "udp" and port == wg_port) or (proto == "tcp" and port == ssh_port):
            continue
        if proto == "udp" and port in ("68", "546", "323"):  # DHCP client, chrony's local port
            continue
        prog = re.search(r'users:\(\("([^"]{1,40})",pid=(\d+)', line)
        who = f"{prog.group(1)} (pid {prog.group(2)})" if prog else "unknown program (kernel socket?)"
        F.append(finding(
            f"LISTEN-{proto}-{port}", "High", f"Unexpected service open to the internet: {proto}/{port}",
            f"A program ({who}) is waiting for connections on port {port} on a public address. SecBox's design is that only SSH and the VPN listen publicly.",
            "Every extra open service is a door attackers can try. SecBox's firewall blocks it today, but one firewall mistake would expose it.",
            [line.strip()[:300]],
            [f"Find out what it is: sudo ss -tulpn | grep ':{port} '",
             "If it isn't needed, stop and disable it: sudo systemctl disable --now <service>",
             "If it is needed, make it listen on 127.0.0.1 only (in its own settings file)."], None, "services"))
    for unit in re.findall(r"^NEEDRESTART-SVC: (\S+)", run(["needrestart", "-b", "-r", "l"], timeout=180) or "", re.M):
        if not RE_UNIT.match(unit):
            continue
        never = unit in NEVER_RESTART or unit.startswith("systemd-") and unit not in RISKY_RESTART
        F.append(finding(
            "OUTDATED-LIB-" + unit, "Medium", f"Service still running old code: {unit}",
            f"{unit} was started before a security update and still uses the old, deleted version of a library.",
            "The update is installed on disk, but this running program keeps the old flaw until it restarts.",
            [f"needrestart: {unit} uses outdated libraries"],
            ([f"Restart it: sudo secbox vulnscan fix OUTDATED-LIB-{unit}"] if not never else ["Reboot to restart it safely: sudo reboot"]),
            None if never else {"action": "restart", "target": unit, "safe": unit not in RISKY_RESTART}, "services"))


# ----------------------------------------------------------------------------- SSH
def check_ssh(F, ctx):
    e = ctx["env"]
    cfg = run(["sshd", "-T"]) or ""
    conf = {}
    for line in cfg.splitlines():
        k, _, v = line.partition(" ")
        conf.setdefault(k.lower(), v.strip())
    mfa = e.get("SSH_MFA", "no") == "yes"
    want = {
        "permitrootlogin": ("no", "Critical"), "passwordauthentication": ("no", "Critical"),
        "permitemptypasswords": ("no", "Critical"), "pubkeyauthentication": ("yes", "High"),
        "kbdinteractiveauthentication": ("yes" if mfa else "no", "High"),
        "authenticationmethods": ("publickey,keyboard-interactive" if mfa else "publickey", "High"),
        "allowusers": (e.get("ADMIN_USER", "secadmin"), "High"),
        "x11forwarding": ("no", "Medium"), "allowagentforwarding": ("no", "Medium"),
        "allowtcpforwarding": ("no", "Medium"), "permittunnel": ("no", "Medium"),
        "permituserenvironment": ("no", "Medium"), "gatewayports": ("no", "Medium"),
        "maxauthtries": ("3", "Low"),
    }
    if not cfg:
        F.append(finding("SSH-CONFIG-UNREADABLE", "High", "SSH settings could not be checked",
                         "'sshd -T' failed, so the SSH configuration is broken or unreadable.",
                         "A broken SSH configuration can stop you logging in after the next restart.",
                         ["sshd -T returned an error"], ["Show the error: sudo sshd -t"], None, "ssh"))
    else:
        for k, (v, sev) in want.items():
            have = conf.get(k, "")
            if have.lower() != v.lower():
                F.append(finding(
                    "SSH-" + k.upper(), sev, f"SSH setting differs from SecBox's baseline: {k}",
                    f"SSH's '{k}' is '{have}', but SecBox's hardened setting is '{v}'.",
                    "SSH is the way into the server. Each of these settings closes a known way to break in or move around once inside.",
                    [f"sshd -T: {k} {have}", f"SecBox baseline (/etc/ssh/sshd_config.d/00-secbox.conf): {k} {v}"],
                    ["Find where it is overridden: sudo grep -ri '^ *" + k + "' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/",
                     "Put back SecBox's value in /etc/ssh/sshd_config.d/00-secbox.conf, then: sudo sshd -t && sudo systemctl reload ssh",
                     "Keep your current session open and test a NEW login before closing it.",
                     "SSH changes are never made automatically (they could lock you out)."], None, "ssh"))
    if not os.path.exists("/usr/bin/ssh-audit"):
        F.append(finding("SSH-AUDIT-MISSING", "Low", "ssh-audit is not installed",
                         "SecBox uses Ubuntu's ssh-audit to check SSH's encryption settings, but it is missing.",
                         "Without it, weak SSH encryption settings would not be noticed.",
                         ["/usr/bin/ssh-audit not found"], ["Install it: sudo apt install ssh-audit"], None, "ssh"))
        return
    port = e.get("SSH_PORT", "22")
    if not port.isdigit():
        return
    # Self-audit of THIS server's SSH on the loopback address only (fail2ban ignores 127.0.0.1).
    # SecBox's firewall allows 6 new SSH connections a minute per address (loopback too), and
    # ssh-audit opens several: if it was cut off, wait for the window to pass and try once more.
    data = None
    for attempt in (1, 2):
        out = run(["ssh-audit", "-j", "-p", port, "127.0.0.1"], timeout=60, ok=(0, 1, 2, 3)) or ""
        try:
            data = json.loads(out.splitlines()[0] if out else "")
        except ValueError:
            data = None
        if isinstance(data, dict) and (data.get("banner") or {}).get("raw"):
            break
        data = None
        if attempt == 1:
            time.sleep(65)
    if data is None:
        F.append(finding("SSH-AUDIT-FAILED", "Low", "ssh-audit could not check SSH",
                         "The SSH encryption check did not produce a result.", "SSH's encryption settings were not checked this time.",
                         [(out or "no output")[:200]], ["Try it by hand: sudo ssh-audit -p " + port + " 127.0.0.1"], None, "ssh"))
        return
    recs = data.get("recommendations", {}) if isinstance(data, dict) else {}
    for level, sev in (("critical", "High"), ("warning", "Medium")):
        lvl = recs.get(level, {}) if isinstance(recs, dict) else {}
        dels = lvl.get("del", {}) if isinstance(lvl, dict) else {}
        for kind, items in (dels.items() if isinstance(dels, dict) else []):
            for it in items if isinstance(items, list) else []:
                name = str(it.get("name", "")) if isinstance(it, dict) else str(it)
                if not re.match(r"^[A-Za-z0-9@._+-]{1,80}$", name) or not re.match(r"^[a-z]{2,10}$", str(kind)):
                    continue
                F.append(finding(
                    f"SSH-ALG-{kind}-{name}", sev, f"SSH offers a weak {kind} algorithm: {name}",
                    f"SSH still allows the {kind} algorithm '{name}', which ssh-audit rates {level}.",
                    "Weak algorithms can let an attacker who can watch the traffic weaken or break the encryption.",
                    [f"ssh-audit (127.0.0.1:{port}): remove {kind} {name}"],
                    [f"Remove it from the matching line ({ {'kex': 'KexAlgorithms', 'key': 'HostKeyAlgorithms', 'enc': 'Ciphers', 'mac': 'MACs'}.get(kind, kind) }) in /etc/ssh/sshd_config.d/00-secbox.conf",
                     "Then: sudo sshd -t && sudo systemctl reload ssh, and test a NEW login before closing your session."], None, "ssh"))


# ----------------------------------------------------------------------------- accounts
def approved_keys():
    """/etc/secbox/approved-keys.txt: '<SHA256:fp> [from=<list>] [# comment]' per line."""
    keys = {}
    for line in read(os.path.join(ETC, "approved-keys.txt")).splitlines():
        line = line.split("#", 1)[0].strip()
        m = re.match(r"^(SHA256:[A-Za-z0-9+/]{43})(?:\s+from=(\S+))?$", line)
        if m:
            keys[m.group(1)] = m.group(2) or ""
    return keys


def key_lines():
    """Every key in every authorized_keys file: (file, owner, fingerprint, options, comment)."""
    files = ["/root/.ssh/authorized_keys", "/root/.ssh/authorized_keys2"]
    for p in pwd.getpwall():
        if p.pw_dir.startswith("/home/") or p.pw_uid >= 1000:
            files += [os.path.join(p.pw_dir, ".ssh/authorized_keys"), os.path.join(p.pw_dir, ".ssh/authorized_keys2")]
    out = []
    for f in sorted(set(files)):
        if not os.path.isfile(f):
            continue
        for line in read(f).splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            p = subprocess.run(["ssh-keygen", "-l", "-E", "sha256", "-f", "-"], input=s, capture_output=True, text=True,
                               env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
            m = re.match(r"^\d+ (SHA256:[A-Za-z0-9+/]{43}) (.*) \((\w+)\)$", p.stdout.strip())
            if not m:
                out.append((f, "?", "UNPARSEABLE", "", s[:60]))
                continue
            opts = s.split(" ")[0] if not re.match(r"^(ssh-|ecdsa-|sk-)", s) else ""
            out.append((f, "", m.group(1), opts, m.group(2)[:60]))
    return out


def check_accounts(F, ctx):
    e = ctx["env"]
    for p in pwd.getpwall():
        if p.pw_uid == 0 and p.pw_name != "root":
            F.append(finding(f"ACCOUNT-UID0-{p.pw_name}", "Critical", f"Extra administrator (UID 0) account: {p.pw_name}",
                             f"The account '{p.pw_name}' has user number 0, which gives it full control like 'root'.",
                             "A hidden second root account is a classic way intruders keep access.",
                             [f"/etc/passwd: {p.pw_name}:x:0:..."],
                             ["If you did not create it, treat the server as compromised: sudo secbox events, then rebuild from backup.",
                              f"Remove it: sudo userdel {p.pw_name}  (never automatic)"], None, "accounts"))
    for line in read("/etc/shadow").splitlines():
        c = line.split(":")
        if len(c) > 2 and c[1] == "":
            F.append(finding(f"ACCOUNT-EMPTYPW-{c[0]}", "Critical", f"Account without a password: {c[0]}",
                             f"The account '{c[0]}' has an empty password.",
                             "Anyone can log in as it wherever password logins are accepted (e.g. the Vultr console).",
                             [f"/etc/shadow: {c[0]} has an empty password field"],
                             [f"Lock it: sudo passwd -l {c[0]}   (never automatic: it could lock out an account you use)"], None, "accounts"))
    admins = set()
    for g in ("sudo", "admin"):
        try:
            admins.update(grp.getgrnam(g).gr_mem)
        except KeyError:
            pass
    admins.add(e.get("ADMIN_USER", "secadmin"))
    for a in sorted(admins):
        if not re.match(r"^[a-z_][a-z0-9_-]{0,31}$", a):
            continue
        f = os.path.join(STATE, "lastlogin", a)
        try:
            last = int(read(f).strip() or 0)
        except ValueError:
            last = 0
        days = (now() - last) // 86400 if last else None
        if days is None or days > 45:
            F.append(finding(f"ACCOUNT-INACTIVE-{a}", "Medium", f"Admin account unused for {'a long time' if days is None else str(days) + ' days'}: {a}",
                             f"The administrator account '{a}' has not logged in for more than 45 days.",
                             "Unused admin accounts are easy to forget and abuse. Essential Eight: remove or disable admin access that isn't needed.",
                             [f"last login: {'never recorded' if not last else dt.datetime.fromtimestamp(last, dt.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"],
                             [f"If it is still needed, log in once. Otherwise disable it: sudo usermod -L -e 1 {a}   (never automatic)"], None, "accounts"))
    approved = approved_keys()
    if not os.path.exists(os.path.join(ETC, "approved-keys.txt")):
        F.append(finding("KEYS-NO-APPROVED-LIST", "Medium", "No list of approved SSH keys yet",
                         "SecBox has no list of the SSH keys you approved, so it cannot tell if an unknown key was added.",
                         "Adding a key to authorized_keys is how intruders keep access.",
                         ["/etc/secbox/approved-keys.txt is missing"],
                         ["List the keys: sudo secbox vulnscan keys", "Approve each one you recognise: sudo secbox vulnscan keys approve SHA256:..."], None, "accounts"))
        return
    for f, _, fp, opts, comment in key_lines():
        short = fp.replace("SHA256:", "")[:12] if fp != "UNPARSEABLE" else "BAD"
        if fp not in approved:
            F.append(finding(f"KEY-UNKNOWN-{short}", "High", f"Unrecognised SSH key in {f}",
                             f"A login key that you have not approved is in {f}. Whoever holds it can log in.",
                             "Planting a key is the most common way intruders keep access to a Linux server.",
                             [f"{f}: {fp} {comment}" + (f" (options: {opts[:80]})" if opts else "")],
                             [f"If you added it on purpose: sudo secbox vulnscan keys approve {fp}",
                              f"If not, remove that line from {f} and treat it as a break-in: sudo secbox events"], None, "accounts"))
            continue
        need = approved[fp]
        if need:
            m = re.search(r'(?:^|,)from="([^"]*)"', opts)
            if not m or m.group(1) != need:
                F.append(finding(f"KEY-RESTRICTION-{short}", "High", f"SSH key lost its address restriction: {comment}",
                                 f"This key was approved only for logins from {need}, but that restriction is gone.",
                                 "Without it, the key works from anywhere on the internet.",
                                 [f"{f}: {fp} options now: {opts or '(none)'}", f"approved with: from=\"{need}\""],
                                 [f"Put back from=\"{need}\" at the start of that line in {f}  (never automatic)"], None, "accounts"))


# ----------------------------------------------------------------------------- files
LOCAL_FS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "jfs", "reiserfs", "vfat", "zfs", "tmpfs"}
SKIP_TREES = ("/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/docker", "/var/lib/lxcfs")


def walk_local():
    mounts = []
    for line in read("/proc/self/mounts").splitlines():
        c = line.split()
        if len(c) >= 3 and c[2] in LOCAL_FS:
            mp = c[1].replace("\\040", " ")
            if not mp.startswith(SKIP_TREES) or mp == "/dev/shm":
                mounts.append(mp)
    seen_dev = set()
    for mp in sorted(set(mounts)):
        try:
            dev = os.stat(mp).st_dev
        except OSError:
            continue
        if dev in seen_dev:
            continue
        seen_dev.add(dev)
        for root, dirs, files in os.walk(mp):
            if root.startswith(SKIP_TREES) and not root.startswith("/dev/shm"):
                dirs[:] = []
                continue
            keep = []
            for d in dirs:
                p = os.path.join(root, d)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if st.st_dev != dev or stat.S_ISLNK(st.st_mode) or p.startswith(SKIP_TREES) and not p.startswith("/dev/shm"):
                    continue
                yield p, st
                keep.append(d)
            dirs[:] = keep
            for fn in files:
                p = os.path.join(root, fn)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    yield p, st


def in_tmp(p):
    return any(p == t or p.startswith(t + "/") for t in TMP_DIRS)


def seal_suid():
    s = {}
    for line in read(os.path.join(STATE, "seal.manifest")).splitlines():
        c = line.split(" ", 2)
        if len(c) == 3 and c[0] == "S":
            s[c[2]] = c[1]
    return s


def pkg_owner(path):
    out = run(["dpkg-query", "-S", path], ok=(0, 1))
    return bool(out and out.strip())


# expected permissions: path pattern -> (max mode, owner) ; mode bits beyond max are "weak"
PERM_TABLE = [
    ("/etc/secbox", 0o755, "root"), ("/etc/secbox/secbox.env", 0o600, "root"), ("/etc/secbox/backup.key", 0o600, "root"),
    ("/etc/secbox/journal-verify.key", 0o600, "root"), ("/etc/secbox/resend.key", 0o600, "root"),
    ("/etc/secbox/approved-keys.txt", 0o644, "root"), ("/etc/secbox/clients", 0o700, "root"),
    ("/etc/secbox/clients/*.conf", 0o600, "root"), ("/etc/secbox/*.txt", 0o644, "root"), ("/etc/secbox/*.conf", 0o644, "root"),
    ("/etc/wireguard", 0o700, "root"), ("/etc/wireguard/*", 0o600, "root"),
    ("/root/secbox-key", 0o700, "root"), ("/root/secbox-key/*.pub", 0o644, "root"), ("/root/secbox-key/*", 0o600, "root"),
    ("/etc/ssh/ssh_host_*_key", 0o600, "root"), ("/root/.ssh", 0o700, "root"), ("/root/.ssh/authorized_keys", 0o600, "root"),
    ("/home/*/.ssh", 0o700, "@home"), ("/home/*/.ssh/authorized_keys", 0o600, "@home"),
    (STATE, 0o700, "root"), (os.path.join(STATE, "vulnscan"), 0o700, "root"),
]
RISKY_PERM = re.compile(r"^(/root/\.ssh|/home/[^/]+/\.ssh|/etc/ssh/)")


def check_files(F, ctx):
    ww, suid_new = [], []
    sealed = seal_suid()
    for p, st in walk_local():
        m = st.st_mode
        if m & stat.S_IWOTH and not in_tmp(p):
            if stat.S_ISDIR(m) and m & stat.S_ISVTX:
                continue  # sticky world-writable dirs (like /tmp) are the normal shared-folder pattern
            ww.append((p, m))
        if stat.S_ISREG(m) and m & (stat.S_ISUID | stat.S_ISGID):
            try:
                owner = pwd.getpwuid(st.st_uid).pw_name
            except KeyError:
                owner = str(st.st_uid)
            cur = f"{stat.S_IMODE(m):o}:{owner}"
            if sealed.get(p) != cur:
                suid_new.append((p, cur, sealed.get(p)))
    for p, m in ww[:200]:
        isdir = stat.S_ISDIR(m)
        F.append(finding(
            "WORLD-WRITABLE-" + p, "High" if (isdir or p.startswith(("/etc", "/usr", "/root", "/boot", "/opt", "/var/lib"))) else "Medium",
            f"Anyone on the server can change {'folder' if isdir else 'file'} {p}",
            f"{p} is writable by every user and program on the server.",
            "Any compromised service could change or replace it, which is a common way to escalate to full control.",
            [f"{p}: mode {stat.S_IMODE(m):o}"],
            [f"Remove the 'anyone can write' permission: sudo secbox vulnscan fix 'WORLD-WRITABLE-{p}'", f"(by hand: sudo chmod o-w '{p}')"],
            {"action": "chmod", "target": p, "safe": True, "arg": f"{stat.S_IMODE(m) & ~0o002:o}:"}, "files"))
    if len(ww) > 200:
        F.append(finding("WORLD-WRITABLE-MORE", "High", f"{len(ww) - 200} more world-writable paths",
                         "More world-writable paths were found than are listed individually.", "See above.",
                         [p for p, _ in ww[200:260]], ["Fix the listed ones first, then scan again."], None, "files"))
    for t in TMP_DIRS:
        try:
            st = os.stat(t)
        except OSError:
            continue
        if not st.st_mode & stat.S_ISVTX:
            F.append(finding("STICKY-" + t, "High", f"Shared folder {t} lost its protection (sticky bit)",
                             f"{t} is a folder every program shares. Its 'sticky bit' stops users deleting or replacing each other's files; it is missing.",
                             "Without it, a compromised service can swap files other programs are using.",
                             [f"{t}: mode {stat.S_IMODE(st.st_mode):o} (expected 1777)"],
                             [f"Restore it: sudo secbox vulnscan fix STICKY-{t}"], {"action": "chmod", "target": t, "safe": True, "arg": f"{stat.S_IMODE(st.st_mode) | 0o1000:o}:"}, "files"))
    for p, cur, old in suid_new:
        owned = pkg_owner(p)
        removable = (not owned) or p in KNOWN_SAFE_SUID
        F.append(finding(
            "SUID-" + p, "Low" if owned and old is None else "High",
            f"{'Unexpected' if old is None else 'Changed'} SUID/SGID program: {p}",
            f"{p} runs with extra privileges (SUID/SGID) and is not in SecBox's sealed list of approved privileged programs.",
            "Privileged programs are what attackers use to turn a small foothold into full control. "
            + ("It belongs to an Ubuntu package, so it probably arrived with an update." if owned else "It does not belong to any installed package: nothing on the system needs it."),
            [f"{p}: now {cur}" + (f", sealed as {old}" if old else ", not in the seal"), "owned by a package: " + ("yes" if owned else "NO")],
            ([f"Remove its SUID/SGID bit: sudo secbox vulnscan fix 'SUID-{p}'"] if removable else [])
            + (["If it came with a package update you trust, accept it: sudo secbox seal"] if owned else ["Find out how it got there: sudo secbox events"]),
            {"action": "suid", "target": p, "safe": True} if removable else None, "files"))
    for pat, maxmode, owner in PERM_TABLE:
        for p in sorted(glob.glob(pat)):
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) or (pat.endswith("/*") and p.endswith(".pub")):
                continue  # public keys are meant to be readable; they have their own *.pub rule
            mode = stat.S_IMODE(st.st_mode)
            try:
                o = pwd.getpwuid(st.st_uid).pw_name
            except KeyError:
                o = str(st.st_uid)
            want_owner = p.split("/")[2] if owner == "@home" else owner
            extra = mode & ~maxmode & 0o777
            if extra or o != want_owner:
                F.append(finding(
                    "PERM-" + p, "High" if mode & 0o077 and maxmode & 0o077 == 0 else "Medium",
                    f"Weak permissions on {p}",
                    f"{p} holds secrets or security settings, but its permissions are looser than SecBox expects.",
                    "Anyone who can read keys or settings can impersonate the server, decrypt backups or log in.",
                    [f"{p}: mode {mode:o} owner {o}; expected at most {maxmode:o}, owner {want_owner}"],
                    [f"Fix it: sudo secbox vulnscan fix 'PERM-{p}'", f"(by hand: sudo chmod {mode & maxmode:o} '{p}' && sudo chown {want_owner} '{p}')"],
                    {"action": "chmod", "target": p, "safe": not RISKY_PERM.match(p), "arg": f"{mode & maxmode:o}:{want_owner if o != want_owner else ''}"}, "files"))
                break


# ----------------------------------------------------------------------------- integrity (reuse)
def check_integrity(F, ctx):
    deb = os.path.join(STATE, "debsums-last.txt")
    txt = read(deb).strip()
    if txt:
        F.append(finding("INTEGRITY-DEBSUMS", "High", "System programs differ from Ubuntu's originals",
                         "The weekly check found installed program files that no longer match what Ubuntu shipped.",
                         "Replaced system programs are a sign of a rootkit or tampering.",
                         txt.splitlines()[:20], ["Reinstall the affected packages: sudo apt install --reinstall <package>",
                                                 "If you did not change them: sudo secbox events, and consider restoring from backup."], None, "integrity"))
    a = age_days(deb)
    if a is None or a > 8:
        F.append(finding("INTEGRITY-DEBSUMS-STALE", "Low", "Program-file check is out of date",
                         "The weekly check of system program files has not run recently.", "Changes to system programs would go unnoticed.",
                         [f"{deb}: {'missing' if a is None else f'{a:.0f} days old'}"], ["Run the weekly job now: sudo secbox weekly"], None, "integrity"))
    aide = os.path.join(STATE, "aide-last.txt")
    at = read(aide)
    if "found differences" in at:
        cnt = {k: re.search(rf"{k} entries:\s*(\d+)", at) for k in ("Added", "Removed", "Changed")}
        n = {k: int(v.group(1)) if v else 0 for k, v in cnt.items()}
        F.append(finding("INTEGRITY-AIDE", "Medium", "File-integrity check (AIDE) found changes",
                         "AIDE compares every system file against a baseline. Its last run found changes not yet accepted.",
                         "Most are updates, but unexplained changes can mean tampering.",
                         [f"added {n['Added']}, removed {n['Removed']}, changed {n['Changed']} (from {aide})"] + at.splitlines()[:8],
                         ["Review: sudo secbox aide-report", "If they are from updates you trust: sudo secbox aide-accept"], None, "integrity"))
    a = age_days(aide)
    if a is None or a > 2:
        F.append(finding("INTEGRITY-AIDE-STALE", "Low", "File-integrity check (AIDE) is out of date",
                         "The daily AIDE check has not run in the last 2 days.", "File changes would go unnoticed.",
                         [f"{aide}: {'missing' if a is None else f'{a:.0f} days old'}"], ["Run it now: sudo secbox daily"], None, "integrity"))
    out = run(["/usr/local/sbin/secbox", "tamper-check", "--read-only"], timeout=300, ok=(0, 1)) or ""
    lines = [l for l in out.splitlines() if l and not l.startswith(("==>", "(If you made"))]
    if lines:
        F.append(finding("INTEGRITY-TAMPER", "Critical" if any("CRITICAL" in l for l in lines) else "High",
                         "Tamper seal reports changes", "SecBox's tamper seal found protected files, startup entries or accounts that changed since it was sealed.",
                         "Intruders change exactly these things to keep access.", lines[:20],
                         ["Check each line. If you made the change: sudo secbox seal", "If not: sudo secbox events, and consider restoring from backup."], None, "integrity"))


# ----------------------------------------------------------------------------- OS support, components
def check_os(F, ctx):
    ver = ""
    for l in read("/etc/os-release").splitlines():
        if l.startswith("VERSION_ID="):
            ver = l.split("=", 1)[1].strip('"')
    eol = None
    try:
        for row in csv.DictReader(open("/usr/share/distro-info/ubuntu.csv")):
            if row.get("series") == CODENAME:
                eol = row.get("eol-server") or row.get("eol")
    except OSError:
        pass
    if not eol or not re.match(r"^\d{4}-\d{2}-\d{2}$", eol):
        F.append(finding("OS-EOL-UNKNOWN", "Low", "End-of-support date unknown",
                         "SecBox could not find when this Ubuntu release stops getting security updates.", "You might miss the deadline to upgrade.",
                         [f"Ubuntu {ver} ({CODENAME}) not in /usr/share/distro-info/ubuntu.csv"], ["Update the data: sudo apt install --only-upgrade distro-info-data"], None, "os"))
        return
    days = (dt.date.fromisoformat(eol) - dt.date.today()).days
    ctx["eol"] = (eol, days)
    if days <= 90:
        sev = "Critical" if days <= 0 else "High" if days <= 30 else "Medium"
        F.append(finding("OS-EOL", sev, f"Ubuntu {ver} support {'ended' if days <= 0 else 'ends in ' + str(days) + ' days'} ({eol})",
                         f"Ubuntu {ver} gets security updates only until {eol}.",
                         "After that date, newly found flaws are never fixed. Essential Eight: unsupported operating systems must be replaced.",
                         [f"Ubuntu {ver} ({CODENAME}) end of support: {eol} ({days} days)"],
                         ["Take a Vultr snapshot, then upgrade: sudo do-release-upgrade",
                          "Or move to an LTS release (5 years of updates) by reinstalling SecBox and restoring a backup."], None, "os"))


def check_components(F, ctx):
    e = ctx["env"]
    items = [("SURICATA-RULES", "/var/lib/suricata/rules/suricata.rules", 7, "Intrusion-prevention rules",
              "sudo secbox ips update", e.get("IPS_MODE", "off") != "off"),
             ("BLOCKLIST", "/etc/unbound/secbox-blocklist.conf", 14, "DNS blocklist", "sudo secbox blocklist-update", True),
             ("RESTORE-TEST", os.path.join(STATE, "backup-verified"), 35, "Backup restore test", "sudo secbox backup-test", True),
             ("DOH-LIST", os.path.join(STATE, "doh/last-refresh"), 3, "Encrypted-DNS provider list", "sudo secbox doh-refresh",
              e.get("DOH_BLOCK", "yes") == "yes")]
    backups = sorted(glob.glob("/var/backups/secbox/*.gpg"), key=lambda p: os.stat(p).st_mtime)
    items.append(("BACKUP", backups[-1] if backups else "/var/backups/secbox/(none)", 2, "Encrypted backup", "sudo secbox backup", True))
    for fid in ("cve", "usn", "kev"):
        items.append((f"FEED-{fid.upper()}", feed_path(fid), 3, f"Vulnerability data ({fid.upper()})", "sudo secbox vulnscan run --refresh", True))
    for fid, path, limit, label, cmd, on in items:
        if not on:
            continue
        a = age_days(path)
        if a is None or a > limit:
            F.append(finding(f"STALE-{fid}", "High" if fid in ("BACKUP", "FEED-CVE") else "Medium",
                             f"{label} is out of date", f"{label} was last updated {'never' if a is None else f'{a:.0f} days ago'} (limit {limit} days).",
                             "SecBox's protections are only as current as their data; stale data misses new threats.",
                             [f"{path}: {'missing' if a is None else f'{a:.1f} days old'}"], [f"Update it now: {cmd}"], None, "secbox"))


# ----------------------------------------------------------------------------- other tools (reuse)
def check_tools(F, ctx):
    """Lynis (run weekly by 'secbox audit'): reuse its warnings. Ubuntu Pro client: cross-check
       that every pending security update it knows about is also in SecBox's own list."""
    rep = "/var/log/lynis-report.dat"
    a = age_days(rep)
    if a is None or a > 8:
        F.append(finding("STALE-LYNIS", "Low", "Lynis hardening audit is out of date",
                         "Lynis, the hardening auditor SecBox runs weekly, has not run recently.", "New weaknesses it would catch go unnoticed.",
                         [f"{rep}: {'missing' if a is None else f'{a:.0f} days old'}"], ["Run it now: sudo secbox audit"], None, "secbox"))
    else:
        for line in read(rep).splitlines():
            m = re.match(r"^warning\[\]=([A-Z]{2,6}-\d{3,5})\|([^|]{1,200})\|", line)
            if not m:
                continue
            wid, text = m.group(1), m.group(2)
            if wid == "PKGS-7392" and not any(f["id"].startswith(("PENDING-", "CVE-")) for f in F):
                continue  # "vulnerable packages": already covered (and resolved) by the package checks above
            F.append(finding("LYNIS-" + wid, "Medium", f"Lynis warning: {text}",
                             f"Lynis, the hardening auditor, raised a warning ({wid}): {text}.",
                             "Lynis warnings point at settings attackers commonly exploit.",
                             [f"{rep} ({a:.0f} days old): warning {wid}"],
                             [f"Read Lynis's advice: https://cisofy.com/lynis/controls/{wid}/ (open on your own computer)",
                              "Full report: sudo secbox audit"], None, "tools"))
    out = run(["pro", "security-status", "--format", "json"], timeout=120)
    try:
        st = json.loads(out or "")
    except ValueError:
        return
    n = int(st.get("summary", {}).get("num_standard_security_updates", 0) or 0)
    mine = sum(1 for f in F if f["id"].startswith("PENDING-"))
    if n > mine:
        F.append(finding("PRO-SECURITY-UPDATES", "High", f"Ubuntu reports {n} security update(s) waiting",
                         f"Ubuntu's own security tool (pro security-status) counts {n} security update(s) not yet installed.",
                         "Installed software with published fixes is what automated attacks target first.",
                         [f"pro security-status: num_standard_security_updates = {n}; SecBox matched {mine}"],
                         ["Install them: sudo secbox vulnscan fix --severity low (security updates are listed first)",
                          "Or: sudo secbox update"], {"action": "security-updates", "target": "", "safe": False}, "updates"))


# ----------------------------------------------------------------------------- scan / history
def scan(pending_only=False):
    os.makedirs(SCAN_DIR, mode=0o700, exist_ok=True)
    rejected = []
    ctx = {"env": env(), "kev": load_kev(), "rejected": rejected}
    ctx["usn"] = load_usn_map(rejected)
    F = []
    checks = [check_packages, check_pending] if pending_only else [
        check_packages, check_pending, check_kernel, check_services, check_ssh, check_accounts,
        check_files, check_integrity, check_os, check_components, check_tools]
    errors = []
    for c in checks:
        try:
            c(F, ctx)
        except Exception as e:  # one broken check must not hide the others
            errors.append(f"{c.__name__}: {type(e).__name__}: {e}"[:200])
    if rejected:
        F.append(finding("FEED-REJECTED", "Medium", f"{len(rejected)} malformed entries in vulnerability data were ignored",
                         "Some entries in the downloaded vulnerability data did not look like valid package names, versions or ids, so SecBox ignored them.",
                         "Malformed data could be corruption or an attempt to smuggle commands. SecBox never runs feed text, but the data source should be checked.",
                         sorted(set(rejected))[:20], ["Download fresh data: sudo secbox vulnscan run --refresh"], None, "secbox"))
    for e in errors:
        F.append(finding("SCAN-ERROR-" + e.split(":")[0], "Low", "Part of the scan failed", "One of vulnscan's checks stopped with an error.",
                         "Problems in that area were not checked this time.", [e], ["Run it again: sudo secbox vulnscan run"], None, "secbox"))
    seen = {}
    for f in F:  # ids are unique: keep the most severe
        if f["id"] not in seen or SEV_ORDER[f["severity"]] < SEV_ORDER[seen[f["id"]]["severity"]]:
            seen[f["id"]] = f
    F = sorted(seen.values(), key=lambda f: (SEV_ORDER[f["severity"]], f["id"]))
    prev = load_scan(-1)
    pmap = {f["id"]: f for f in prev["findings"]} if prev else {}
    t = now()
    for f in F:
        f["first_seen"] = pmap[f["id"]].get("first_seen", t) if f["id"] in pmap else t
    res = {"time": t, "host": socket.gethostname(), "pending_only": pending_only,
           "eol": ctx.get("eol"), "findings": F}
    if pending_only:
        return res
    path = os.path.join(SCAN_DIR, time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(t)) + ".json")
    with open(path + ".tmp", "w") as fh:
        json.dump(res, fh)
    os.chmod(path + ".tmp", 0o600)
    os.replace(path + ".tmp", path)
    for old in sorted(glob.glob(os.path.join(SCAN_DIR, "*.json")))[:-KEEP_SCANS]:
        os.unlink(old)
    return res


def load_scan(idx):
    files = sorted(glob.glob(os.path.join(SCAN_DIR, "*.json")))
    try:
        return json.load(open(files[idx]))
    except (IndexError, OSError, ValueError):
        return None


def diff(cur, prev):
    c = {f["id"] for f in cur["findings"]}
    p = {f["id"] for f in prev["findings"]} if prev else set()
    pm = {f["id"]: f for f in prev["findings"]} if prev else {}
    return sorted(c - p), [pm[i] for i in sorted(p - c)], sorted(c & p)


def counts(findings):
    n = {k: 0 for k in SEV_ORDER}
    for f in findings:
        n[f["severity"]] += 1
    return n


# ----------------------------------------------------------------------------- reports
def ts(t):
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def autofix_label(f):
    a = f.get("auto")
    if not a:
        return "no (manual steps below)"
    return "yes — safe, included in 'fix --all-safe'" if a.get("safe") else "yes — risky: confirmed on its own, 10-minute safety net"


def report_text(cur, prev):
    new, fixed, still = diff(cur, prev)
    n = counts(cur["findings"])
    L = [f"SECBOX VULNERABILITY SCAN — {cur['host']} — {ts(cur['time'])}",
         "Scope: this server only (no other hosts or devices are scanned).", "",
         f"Findings: {n['Critical']} Critical, {n['High']} High, {n['Medium']} Medium, {n['Low']} Low",
         f"Since the previous scan{(' (' + ts(prev['time']) + ')') if prev else ''}: {len(new)} new, {len(fixed)} fixed, {len(still)} still open", ""]
    if fixed:
        L.append("FIXED since last scan:")
        L += [f"  - [{f['severity']}] {f['title']}" for f in fixed]
        L.append("")
    newset = set(new)
    for f in cur["findings"]:
        tag = "NEW" if f["id"] in newset else f"open since {ts(f['first_seen'])[:10]}"
        L += [f"[{f['severity'].upper()}] {f['title']}   ({tag})", f"  id: {f['id']}",
              f"  What it is:     {f['what']}", f"  Why it matters: {f['why']}", "  Evidence:"]
        L += [f"    - {e}" for e in f["evidence"]]
        L.append("  How to fix:")
        L += [f"    {i}. {s}" for i, s in enumerate(f["fix"], 1)]
        L += [f"  Automatic fix:  {autofix_label(f)}", ""]
    if not cur["findings"]:
        L.append("No findings: nothing vulnerable or misconfigured was found.")
    return "\n".join(L) + "\n"


def report_html(cur, prev):
    h = html.escape
    new, fixed, still = diff(cur, prev)
    n = counts(cur["findings"])
    newset = set(new)
    rows = []
    for f in cur["findings"]:
        tag = '<span class="badge new">NEW</span>' if f["id"] in newset else f'<span class="small">open since {h(ts(f["first_seen"])[:10])}</span>'
        ev = "".join(f"<li><code>{h(e)}</code></li>" for e in f["evidence"])
        fx = "".join(f"<li>{h(s)}</li>" for s in f["fix"])
        rows.append(f"""<section class="f">
<div class="fh"><span class="badge {h(f['severity'].lower())}">{h(f['severity'])}</span> <strong>{h(f['title'])}</strong> {tag}</div>
<div class="small">id: <code>{h(f['id'])}</code></div>
<dl><dt>What it is</dt><dd>{h(f['what'])}</dd><dt>Why it matters</dt><dd>{h(f['why'])}</dd>
<dt>Evidence</dt><dd><ul>{ev}</ul></dd><dt>How to fix</dt><dd><ol>{fx}</ol></dd>
<dt>Automatic fix</dt><dd>{h(autofix_label(f))}</dd></dl></section>""")
    fixed_html = "".join(f"<li>[{h(f['severity'])}] {h(f['title'])}</li>" for f in fixed)
    return f"""<!doctype html>
<html lang="en-AU"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SecBox vulnerability scan — {h(cur['host'])} — {h(ts(cur['time']))}</title>
<style>
  @page {{ size: A4; margin: 16mm 14mm; }}
  :root {{ --ink:#1b2430; --muted:#5b6675; --line:#d9dee5; --crit:#9b1c1c; --critbg:#fde8e8; --high:#8a4b00; --highbg:#fdf0dc;
          --med:#5a4a00; --medbg:#fbf6d6; --low:#3d4b5c; --lowbg:#eceff3; --ok:#17663a; --okbg:#e3f4ea; }}
  * {{ box-sizing: border-box; }}
  body {{ font: 10.5pt/1.45 "Segoe UI", system-ui, -apple-system, Roboto, Arial, sans-serif; color: var(--ink); margin: 0 auto; max-width: 190mm; padding: 10mm 6mm; background:#fff; }}
  h1 {{ font-size: 20pt; margin: 0 0 2mm; }} h2 {{ font-size: 13pt; margin: 9mm 0 3mm; padding-bottom: 1.5mm; border-bottom: 2px solid var(--ink); break-after: avoid; }}
  .sub {{ color: var(--muted); margin: 0 0 6mm; }}
  .headline {{ display: flex; gap: 4mm; flex-wrap: wrap; margin-bottom: 4mm; }}
  .tile {{ border: 1px solid var(--line); border-radius: 3mm; padding: 3mm 5mm; min-width: 30mm; }}
  .tile b {{ display:block; font-size: 22pt; line-height: 1.1; }}
  .badge {{ display: inline-block; padding: .6mm 2.4mm; border-radius: 10mm; font-weight: 700; font-size: 9pt; white-space: nowrap; }}
  .critical {{ background: var(--critbg); color: var(--crit); }} .high {{ background: var(--highbg); color: var(--high); }}
  .medium {{ background: var(--medbg); color: var(--med); }} .low {{ background: var(--lowbg); color: var(--low); }}
  .new {{ background: var(--ink); color: #fff; }}
  .small {{ font-size: 9pt; color: var(--muted); }}
  section.f {{ border-top: 1px solid var(--line); padding: 3mm 0; break-inside: avoid; }}
  .fh {{ margin-bottom: 1mm; }} dl {{ display: grid; grid-template-columns: 30mm 1fr; gap: 1mm 4mm; margin: 2mm 0 0; }}
  dt {{ color: var(--muted); }} dd {{ margin: 0; }} ul, ol {{ margin: 0; padding-left: 5mm; }}
  code {{ font: 9pt/1.35 ui-monospace, Consolas, monospace; word-break: break-all; }}
  footer {{ margin-top: 10mm; padding-top: 3mm; border-top: 1px solid var(--line); font-size: 8.5pt; color: var(--muted); }}
  @media print {{ body {{ padding: 0; }} }}
</style></head><body>
<h1>Vulnerability scan</h1>
<p class="sub">SecBox gateway <strong>{h(cur['host'])}</strong> — {h(ts(cur['time']))}. Scope: this server only; no other hosts or devices were scanned.</p>
<div class="headline">
  <div class="tile"><b>{n['Critical']}</b><span class="badge critical">Critical</span></div>
  <div class="tile"><b>{n['High']}</b><span class="badge high">High</span></div>
  <div class="tile"><b>{n['Medium']}</b><span class="badge medium">Medium</span></div>
  <div class="tile"><b>{n['Low']}</b><span class="badge low">Low</span></div>
</div>
<p>Since the previous scan{(' (' + h(ts(prev['time'])) + ')') if prev else ''}: <strong>{len(new)} new</strong>, <strong>{len(fixed)} fixed</strong>, <strong>{len(still)} still open</strong>.</p>
{('<h2>Fixed since the last scan</h2><ul>' + fixed_html + '</ul>') if fixed else ''}
<h2>Findings, most severe first</h2>
{''.join(rows) if rows else '<p>No findings: nothing vulnerable or misconfigured was found.</p>'}
<footer>Data: Ubuntu security OVAL (CVE + USN), CISA Known Exploited Vulnerabilities, and local checks. Generated by secbox vulnscan.
Automatic fixes only run when you ask: sudo secbox vulnscan fix &lt;id&gt; | --all-safe (add --dry-run to preview).</footer>
</body></html>
"""


def summary_line(cur):
    n = counts(cur["findings"])
    return f"{n['Critical']} Critical, {n['High']} High, {n['Medium']} Medium, {n['Low']} Low"


# ----------------------------------------------------------------------------- plan (for fixes)
def plan(fid):
    """Re-check ONE finding against the live system right now and print a fix plan as
       tab-separated fields: action, target, safe(yes|no), detail. Nothing from old scans
       or feeds is trusted: the finding must still exist in a fresh check of its area."""
    area = {"SYSCTL-": check_kernel, "WORLD-WRITABLE-": check_files, "STICKY-": check_files, "SUID-": check_files,
            "PERM-": check_files, "OUTDATED-LIB-": check_services, "PENDING-": None, "CVE-": None}
    fn = next((v for k, v in area.items() if fid.startswith(k)), "none")
    if fn == "none":
        return None
    F = []
    ctx = {"env": env(), "kev": load_kev(), "rejected": []}
    ctx["usn"] = load_usn_map([])
    if fn is None:
        check_packages(F, ctx)
        check_pending(F, ctx)
    else:
        fn(F, ctx)
    for f in F:
        if f["id"] == fid and f.get("auto"):
            a = f["auto"]
            return a["action"], a["target"], "yes" if a["safe"] else "no", f["title"], a.get("arg", "")
    return None


# ----------------------------------------------------------------------------- main
def main(argv):
    if os.geteuid() != 0:
        sys.exit("secbox-vulnscan: run as root (sudo secbox vulnscan ...)")
    os.umask(0o077)
    cmd = argv[1] if len(argv) > 1 else "run"
    args = argv[2:]
    if cmd == "feeds":
        probs = update_feeds(force="--force" in args)
        for p in probs:
            print("warning:", p, file=sys.stderr)
        return 1 if probs else 0
    if cmd == "scan":
        if args not in ([], ["--pending-only"]):
            sys.exit("usage: secbox-vulnscan scan [--pending-only]")
        res = scan(pending_only=bool(args))
        if args:  # daily: print only the pending-update findings, one per line
            for f in res["findings"]:
                if f["id"].startswith("PENDING-") and f["severity"] in ("Critical", "High"):
                    print(f"{f['severity']}\t{f['title']}")
            return 0
        print(summary_line(res))
        return 0
    if cmd == "report":
        fmt, out = "text", None
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("--text", "--html"):
                fmt = a[2:]
            elif a == "--out" and i + 1 < len(args) and re.match(r"^/[A-Za-z0-9._/-]+$", args[i + 1]) and ".." not in args[i + 1]:
                out = args[i + 1]; i += 1
            elif a == "--summary":
                fmt = "summary"
            elif a == "--new":
                fmt = "new"
            else:
                sys.exit("usage: secbox-vulnscan report [--text|--html|--summary|--new] [--out FILE]")
            i += 1
        cur = load_scan(-1)
        if not cur:
            sys.exit("no scan yet: run  sudo secbox vulnscan run")
        prev = load_scan(-2)
        if fmt == "summary":
            new, fixed, _ = diff(cur, prev)
            text = f"{summary_line(cur)} (scan {ts(cur['time'])}; {len(new)} new, {len(fixed)} fixed)\n"
        elif fmt == "new":
            new, _, _ = diff(cur, prev)
            ns = set(new)
            text = "".join(f"{f['severity']}\t{f['id']}\t{f['title']}\n" for f in cur["findings"]
                           if f["id"] in ns and f["severity"] in ("Critical", "High"))
        else:
            text = report_html(cur, prev) if fmt == "html" else report_text(cur, prev)
        if out:
            with open(out, "w") as fh:
                fh.write(text)
        else:
            sys.stdout.write(text)
        return 0
    if cmd == "history":
        files = sorted(glob.glob(os.path.join(SCAN_DIR, "*.json")))
        prev = None
        print(f"{'SCAN (UTC)':<18} {'CRIT':>4} {'HIGH':>4} {'MED':>4} {'LOW':>4}   NEW FIXED")
        for f in files[-30:]:
            try:
                s = json.load(open(f))
            except (OSError, ValueError):
                continue
            n = counts(s["findings"])
            new, fixed, _ = diff(s, prev) if prev else ([], [], [])
            print(f"{ts(s['time'])[:16]:<18} {n['Critical']:>4} {n['High']:>4} {n['Medium']:>4} {n['Low']:>4}   {len(new):>3} {len(fixed):>5}")
            prev = s
        return 0
    if cmd == "list":  # id <TAB> severity <TAB> safe|risky|manual <TAB> title  (latest scan)
        cur = load_scan(-1)
        if not cur:
            sys.exit("no scan yet: run  sudo secbox vulnscan run")
        for f in cur["findings"]:
            a = f.get("auto")
            print(f"{f['id']}\t{f['severity']}\t{'manual' if not a else 'safe' if a['safe'] else 'risky'}\t{f['title']}")
        return 0
    if cmd == "plan":
        if len(args) != 1 or not re.match(r"^[A-Za-z0-9@._:/+-]{1,200}$", args[0]) or ".." in args[0]:
            sys.exit("usage: secbox-vulnscan plan <finding-id>")
        p = plan(args[0])
        if not p:
            return 3
        # '-' marks an empty field (bash's read would otherwise merge empty tab-separated fields)
        print("\t".join((x.replace("\t", " ").replace("\n", " ") or "-") for x in p))
        return 0
    if cmd == "keys":
        for f, _, fp, opts, comment in key_lines():
            ok = "approved" if fp in approved_keys() else "NOT APPROVED"
            print(f"{fp}\t{ok}\t{f}\t{comment}" + (f"\toptions: {opts[:80]}" if opts else ""))
        return 0
    sys.exit("usage: secbox-vulnscan feeds|scan|report|history|list|plan|keys")


if __name__ == "__main__":
    sys.exit(main(sys.argv))
SECBOX_VULNSCAN_EOF
chmod 750 /usr/local/sbin/secbox-vulnscan
install -d -m 700 /var/lib/secbox/devices

# ----------------------------------------------------------------------------- gap assessment (paid)
step "Installing the gap-assessment form and signing service"
cat >/usr/local/sbin/secbox-gapform <<'SECBOX_GAPFORM_EOF'
#!/usr/bin/env python3
# =============================================================================
#  secbox-gapform — VPN-only Essential Eight gap-assessment form (client-facing)
#  Part of SecBox. Runs UNPRIVILEGED (user secbox-gap) under strict systemd
#  sandboxing, bound ONLY to the VPN interface address. Python standard library
#  only: no third-party packages, no external scripts, fonts or analytics.
#
#  It never touches WireGuard, nftables or any privileged state. It writes only
#  inside one client's own folder, and signals the root side (revoke on submit,
#  image re-encode, first-use alert) by dropping marker files in a spool dir
#  that a systemd .path unit watches. Untrusted image bytes are NOT decoded
#  here; they are quarantined for the root ingest step to re-encode.
# =============================================================================
import os, re, sys, json, time, html, hmac, hashlib, secrets, threading, signal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BIND        = os.environ.get("GAP_BIND", "127.0.0.1")
PORT        = int(os.environ.get("GAP_PORT", "8695"))
GAP_DIR     = os.environ.get("GAP_DIR", "/var/lib/secbox-gap")
BANK_FILE   = os.environ.get("GAP_BANK", "/usr/local/share/secbox/gap-bank.tsv")
STRAT_FILE  = os.environ.get("GAP_STRAT", "/usr/local/share/secbox/gap-strategies.tsv")
MAX_BODY    = int(os.environ.get("GAP_MAX_BODY", str(2 * 1024 * 1024)))      # 2 MiB request cap
MAX_IMG     = int(os.environ.get("GAP_MAX_UPLOAD", str(3 * 1024 * 1024)))    # 3 MiB per screenshot
MAX_FIELD   = 4000                                                           # chars per text field
OSES        = ("windows", "macos", "linux", "ios", "android")
ANSWERS     = ("yes", "no", "unsure", "na")
NAME_RE     = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
QID_RE      = re.compile(r"^[a-z0-9_]{1,40}$")

SECURITY_HEADERS = {
    "Content-Security-Policy":
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
        "form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cache-Control": "no-store, max-age=0",
}

# ----------------------------------------------------------------- question bank (read once)
def load_bank():
    strat = {}
    try:
        for ln in open(STRAT_FILE, encoding="utf-8"):
            p = ln.rstrip("\n").split("|")
            if len(p) >= 3:
                strat[p[0]] = p[2]
    except OSError:
        pass
    biz, dev = [], []
    try:
        for ln in open(BANK_FILE, encoding="utf-8"):
            p = ln.rstrip("\n").split("|")
            if len(p) < 8:
                continue
            scope, strategy, weight, oslist, qid, fixtitle, question, fix = p[:8]
            item = {"scope": scope, "strategy": strategy, "sname": strat.get(strategy, strategy),
                    "os": oslist, "id": qid, "q": question, "fix": fix}
            if scope == "business":
                biz.append(item)
            elif scope == "device":
                dev.append(item)
    except OSError:
        pass
    return biz, dev

BIZ_Q, DEV_Q = load_bank()

def dev_q_for(osname):
    return [q for q in DEV_Q if osname in q["os"].split(",")]

# ----------------------------------------------------------------- token / client resolution
def sha(tok):
    return hashlib.sha256(tok.encode("utf-8")).hexdigest()

def resolve_token(tok):
    """Return client name if the token maps to a live, unexpired assessment, else None."""
    if not tok or len(tok) > 128 or not re.match(r"^[A-Za-z0-9_-]+$", tok):
        return None
    want = sha(tok)
    path = os.path.join(GAP_DIR, "tokens.map")
    try:
        rows = open(path, encoding="utf-8").read().splitlines()
    except OSError:
        return None
    now = int(time.time())
    client = None
    for ln in rows:                      # constant-time compare against every row (no early-out leak)
        parts = ln.split("\t")
        if len(parts) != 3:
            continue
        h, c, exp = parts
        if hmac.compare_digest(h, want) and NAME_RE.match(c) and exp.isdigit() and now < int(exp):
            client = c
    return client

def cdir(client):
    return os.path.join(GAP_DIR, client)

def meta_get(client, key):
    try:
        for ln in open(os.path.join(cdir(client), "meta"), encoding="utf-8"):
            if ln.startswith(key + "="):
                return ln.rstrip("\n").split("=", 1)[1]
    except OSError:
        pass
    return ""

def is_open(client):
    return meta_get(client, "status") in ("issued", "active")

# ----------------------------------------------------------------- per-client answer store
def _clean(v):
    v = v.replace("\x00", "").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return v[:MAX_FIELD].strip()

def ans_path(client, target):
    e8 = os.path.join(cdir(client), "e8")
    if target == "business":
        return os.path.join(e8, "business.ans")
    m = re.match(r"^device:([A-Za-z0-9_-]{1,32})$", target)
    if m and os.path.exists(os.path.join(e8, "devices", m.group(1) + ".os")):
        return os.path.join(e8, "devices", m.group(1) + ".ans")
    return None

def get_answers(client, target):
    p = ans_path(client, target)
    out = {}
    if p:
        try:
            for ln in open(p, encoding="utf-8"):
                if "=" in ln:
                    k, v = ln.rstrip("\n").split("=", 1)
                    out[k] = v
        except OSError:
            pass
    return out

def set_answer(client, target, qid, value):
    p = ans_path(client, target)
    if not p or not QID_RE.match(qid) or value not in ANSWERS + ("clear",):
        return False
    cur = get_answers(client, target)
    if value == "clear":
        cur.pop(qid, None)
    else:
        cur[qid] = value
    cur["_updated"] = time.strftime("%Y-%m-%d %H:%M")
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        for k, v in cur.items():
            f.write("%s=%s\n" % (k, v))
    os.replace(tmp, p)
    return True

def set_profile(client, key, value):
    if key not in ("name", "contact"):
        return
    p = os.path.join(cdir(client), "e8", "profile")
    lines = []
    try:
        lines = [l for l in open(p, encoding="utf-8").read().splitlines()
                 if not l.startswith(key + "=")]
    except OSError:
        pass
    lines.append("%s=%s" % (key, _clean(value)))
    tmp = p + ".tmp"
    open(tmp, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    os.replace(tmp, p)

def profile_get(client, key):
    try:
        for ln in open(os.path.join(cdir(client), "e8", "profile"), encoding="utf-8"):
            if ln.startswith(key + "="):
                return ln.rstrip("\n").split("=", 1)[1]
    except OSError:
        pass
    return ""

def list_devices(client):
    d = os.path.join(cdir(client), "e8", "devices")
    out = []
    try:
        for fn in sorted(os.listdir(d)):
            if fn.endswith(".os"):
                nm = fn[:-3]
                out.append((nm, open(os.path.join(d, fn), encoding="utf-8").read().strip()))
    except OSError:
        pass
    return out

def add_device(client, name, osname):
    if not NAME_RE.match(name) or osname not in OSES:
        return False
    d = os.path.join(cdir(client), "e8", "devices")
    os.makedirs(d, exist_ok=True)
    if len(list_devices(client)) >= 30 and not os.path.exists(os.path.join(d, name + ".os")):
        return False
    open(os.path.join(d, name + ".os"), "w", encoding="utf-8").write(osname + "\n")
    return True

def remove_device(client, name):
    if not NAME_RE.match(name):
        return
    d = os.path.join(cdir(client), "e8", "devices")
    for ext in (".os", ".ans"):
        try:
            os.unlink(os.path.join(d, name + ext))
        except OSError:
            pass

def has_evidence(client, target, qid):
    tgt = target.replace(":", "_")
    return os.path.exists(os.path.join(cdir(client), "evidence", "%s__%s.png" % (tgt, qid)))

def spool(client, marker, data=""):
    d = os.path.join(cdir(client), "spool")
    try:
        os.makedirs(d, exist_ok=True)
        tmp = os.path.join(d, marker + ".tmp")
        open(tmp, "w", encoding="utf-8").write(data)
        os.replace(tmp, os.path.join(d, marker))
    except OSError:
        pass
    try:                                   # poke the root-side reaper's watch file (systemd .path)
        with open(os.path.join(GAP_DIR, ".wake"), "w", encoding="utf-8") as w:
            w.write(str(time.time()))
    except OSError:
        pass

# ----------------------------------------------------------------- session / CSRF
def session_csrf(client):
    p = os.path.join(cdir(client), "spool", "session")
    os.makedirs(os.path.dirname(p), exist_ok=True)
    try:
        for ln in open(p, encoding="utf-8"):
            if ln.startswith("csrf="):
                return ln.rstrip("\n").split("=", 1)[1]
    except OSError:
        pass
    tok = secrets.token_urlsafe(32)
    try:
        open(p, "w", encoding="utf-8").write("csrf=%s\ncreated=%d\n" % (tok, int(time.time())))
    except OSError:
        pass
    return tok

# ----------------------------------------------------------------- rate limiting (per token + IP)
_RL_LOCK = threading.Lock()
_RL = {}
def rate_ok(key, limit=60, window=60):
    now = time.time()
    with _RL_LOCK:
        q = _RL.setdefault(key, [])
        while q and q[0] < now - window:
            q.pop(0)
        if len(q) >= limit:
            return False
        q.append(now)
        if len(_RL) > 4096:                      # bound memory
            for k in list(_RL)[:1024]:
                _RL.pop(k, None)
    return True

# ----------------------------------------------------------------- HTML rendering
CSS = """
*{box-sizing:border-box}body{font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif;
color:#1b2430;margin:0;background:#f4f6f8}main{max-width:640px;margin:0 auto;padding:16px}
header{background:#12324f;color:#fff;padding:18px 16px}header h1{margin:0;font-size:19px}
header p{margin:4px 0 0;font-size:13px;opacity:.85}
.card{background:#fff;border:1px solid #d9dee5;border-radius:12px;padding:16px;margin:14px 0}
.q{padding:12px 0;border-bottom:1px solid #eef1f4}.q:last-child{border-bottom:0}
.q p{margin:0 0 8px;font-weight:600}.hint{font-weight:400;color:#5b6675;font-size:14px;margin:6px 0 0}
.opts{display:flex;flex-wrap:wrap;gap:8px}
.opts label{flex:1;min-width:46%;border:1px solid #cdd4dc;border-radius:9px;padding:10px;text-align:center;cursor:pointer;font-size:15px}
.opts input{position:absolute;opacity:0}
.opts input:checked+span{font-weight:700}
.opts label:has(input:checked){border-color:#12324f;background:#e8eef5}
h2{font-size:16px;border-bottom:2px solid #12324f;padding-bottom:6px;margin:22px 0 8px}
input[type=text],select{width:100%;padding:10px;border:1px solid #cdd4dc;border-radius:9px;font-size:15px}
button{background:#12324f;color:#fff;border:0;border-radius:9px;padding:12px 16px;font-size:16px;cursor:pointer}
button.sec{background:#fff;color:#12324f;border:1px solid #12324f}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.note{font-size:13px;color:#5b6675}.ok{color:#17663a}.warn{color:#9b1c1c}
.ev{font-size:13px;color:#5b6675;margin-top:6px}
footer{text-align:center;color:#5b6675;font-size:12px;padding:20px}
"""

def page(title, body):
    return ("<!doctype html><html lang=en-AU><head><meta charset=utf-8>"
            "<meta name=viewport content='width=device-width,initial-scale=1'>"
            "<title>%s</title><style>%s</style></head><body>%s"
            "<footer>SecBox gap assessment &middot; your answers stay on your assessor's "
            "gateway</footer></body></html>" % (html.escape(title), CSS, body))

def esc(s):
    return html.escape(s or "", quote=True)

def opt_block(target, item, chosen):
    labels = [("yes", "Yes"), ("no", "No"), ("unsure", "Not sure"), ("na", "N/A")]
    name = "%s__%s" % (target, item["id"])
    opts = "".join(
        "<label><input type=radio name=%s value=%s%s><span>%s</span></label>"
        % (esc(name), v, " checked" if chosen == v else "", t) for v, t in labels)
    ev = ""
    if target != "business":
        ev = ("<div class=ev>Optional: <a href='#up'>attach a screenshot as proof</a>%s</div>"
              % (" &middot; <span class=ok>screenshot attached</span>"
                 if False else ""))
    return ("<div class=q><p>%s</p><div class=opts>%s</div>"
            "<p class=hint>%s</p></div>" % (esc(item["q"]), opts, esc(item["fix"])))

def closed_page(msg):
    return page("Assessment link", "<header><h1>Essential Eight gap assessment</h1></header>"
                "<main><div class=card><p>%s</p></div></main>" % esc(msg))

# ----------------------------------------------------------------- form page
def render_form(client, flash=""):
    bizname = profile_get(client, "name")
    contact = profile_get(client, "contact")
    csrf = session_csrf(client)
    ba = get_answers(client, "business")
    devs = list_devices(client)

    parts = ["<header><h1>Essential Eight gap assessment</h1>"
             "<p>Answer honestly. You can stop and come back using the same link. "
             "When you are finished, press <b>Submit</b> and your assessor takes it from there.</p></header><main>"]
    if flash:
        parts.append("<div class=card><p class=ok>%s</p></div>" % esc(flash))

    f = ["<form method=post action=/save accept-charset=utf-8>",
         "<input type=hidden name=csrf value=%s>" % esc(csrf)]

    f.append("<div class=card><h2>Your business</h2>"
             "<p class=note>So the report is addressed correctly.</p>"
             "<p><label>Business name<br><input type=text name=biz_name maxlength=120 value='%s'></label></p>"
             "<p><label>Your name &amp; email (optional)<br><input type=text name=biz_contact maxlength=160 value='%s'></label></p>"
             "</div>" % (esc(bizname), esc(contact)))

    f.append("<div class=card><h2>About the business</h2>")
    for it in BIZ_Q:
        f.append(opt_block("business", it, ba.get(it["id"], "")))
    f.append("</div>")

    f.append("<div class=card><h2>Your devices</h2><p class=note>Add each computer or phone used "
             "for work, then answer the questions for it.</p>")
    for nm, osn in devs:
        da = get_answers(client, "device:%s" % nm)
        f.append("<div class=row><b>%s</b> <span class=note>(%s)</span>"
                 "<button class=sec name=act value='rmdev_%s'>Remove</button></div>"
                 % (esc(nm), esc(osn), esc(nm)))
        for it in dev_q_for(osn):
            f.append(opt_block("device:%s" % nm, it, da.get(it["id"], "")))
    if len(devs) < 30:
        f.append("<div class=row style='margin-top:10px'>"
                 "<input type=text name=newdev_name placeholder='Device name (e.g. Reception-PC)' maxlength=32 style='flex:2'>"
                 "<select name=newdev_os style='flex:1'>"
                 "<option value=''>Type…</option>"
                 "<option value=windows>Windows PC</option><option value=macos>Mac</option>"
                 "<option value=linux>Linux PC</option><option value=ios>iPhone/iPad</option>"
                 "<option value=android>Android</option></select>"
                 "<button class=sec name=act value=adddev>Add device</button></div>")
    f.append("</div>")

    f.append("<div class=card><div class=row>"
             "<button name=act value=save>Save progress</button>"
             "<button name=act value=submit>Submit to my assessor</button></div>"
             "<p class=note>Submit locks your answers and tells your assessor. The link then closes.</p></div>")
    f.append("</form>")

    # evidence upload (separate multipart form)
    f.append("<div class=card id=up><h2>Attach a screenshot (optional)</h2>"
             "<p class=note>You can attach a screenshot as proof for one question "
             "(PNG or JPEG, up to 3 MB). Your assessor reviews it. Images are re-saved to strip "
             "hidden data.</p>"
             "<form method=post action=/upload enctype=multipart/form-data>"
             "<input type=hidden name=csrf value=%s>"
             "<p><select name=qtarget>" % esc(csrf))
    for nm, osn in devs:
        for it in dev_q_for(osn):
            tag = "device:%s|%s" % (nm, it["id"])
            attached = " ✓ attached" if has_evidence(client, "device:%s" % nm, it["id"]) else ""
            f.append("<option value='%s'>%s — %s%s</option>"
                     % (esc(tag), esc(nm), esc(it["q"][:60]), attached))
    f.append("</select></p><p class=row><input type=file name=shot accept='image/png,image/jpeg'>"
             "<button class=sec>Upload screenshot</button></p></form></div>")

    parts.append("".join(f))
    parts.append("</main>")
    return page("Gap assessment — %s" % (bizname or "your business"), "".join(parts))

# ----------------------------------------------------------------- multipart (minimal, one file)
def parse_multipart(body, boundary):
    fields, fobj = {}, None
    sep = b"--" + boundary
    for part in body.split(sep):
        if not part or part in (b"--\r\n", b"--", b"\r\n"):
            continue
        if b"\r\n\r\n" not in part:
            continue
        head, data = part.split(b"\r\n\r\n", 1)
        data = data[:-2] if data.endswith(b"\r\n") else data
        htxt = head.decode("latin-1", "replace")
        m = re.search(r'name="([^"]*)"', htxt)
        if not m:
            continue
        nm = m.group(1)
        if 'filename="' in htxt:
            fobj = (nm, data)
        else:
            fields[nm] = data.decode("utf-8", "replace")
    return fields, fobj

# ----------------------------------------------------------------- request handler
class Handler(BaseHTTPRequestHandler):
    server_version = "SecBox"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):          # no request logging (privacy) — systemd sees start/stop only
        pass
    def address_string(self):           # never reverse-resolve clients
        return self.client_address[0]

    def _send(self, code, html_body="", headers=None, ctype="text/html; charset=utf-8"):
        data = html_body.encode("utf-8") if isinstance(html_body, str) else html_body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _cookie_token(self):
        c = self.headers.get("Cookie", "")
        m = re.search(r"(?:^|;\s*)sbtok=([A-Za-z0-9_-]+)", c)
        return m.group(1) if m else None

    def _client(self, qs):
        tok = (qs.get("t", [None])[0]) or self._cookie_token()
        return tok, resolve_token(tok)

    def _bad_origin(self):
        # CSRF defence in depth: POST Origin/Referer host must be our bind:port
        o = self.headers.get("Origin") or self.headers.get("Referer") or ""
        if not o:
            return False                # some mobile browsers omit it on same-origin POST
        try:
            h = urlparse(o).netloc
        except Exception:
            return True
        return h not in ("%s:%d" % (BIND, PORT), BIND)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        tok, client = self._client(qs)
        if u.path != "/":
            return self._send(404, closed_page("Not found."))
        if not client:
            return self._send(200, closed_page("This assessment link is invalid or has expired. "
                                               "Please contact your assessor for a new one."))
        if not rate_ok("g:" + client):
            return self._send(429, closed_page("Too many requests — please wait a moment."))
        if not is_open(client):
            return self._send(200, closed_page("This assessment has been submitted. Thank you — "
                                               "your assessor will be in touch."))
        spool(client, "first-seen", str(int(time.time())))     # root alerts on first contact
        self._send(200, render_form(client), headers={
            "Set-Cookie": "sbtok=%s; HttpOnly; SameSite=Strict; Path=/" % tok})

    def _read_body(self):
        n = int(self.headers.get("Content-Length", "0") or "0")
        if n <= 0 or n > MAX_BODY:
            return None
        data, left = b"", n
        while left > 0:
            chunk = self.rfile.read(min(left, 65536))
            if not chunk:
                break
            data += chunk
            left -= len(chunk)
        return data if len(data) == n else None

    def do_POST(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        tok, client = self._client(qs)
        if not client:
            return self._send(403, closed_page("This link is invalid or has expired."))
        if not is_open(client):
            return self._send(403, closed_page("This assessment is closed."))
        if self._bad_origin():
            return self._send(403, closed_page("Request blocked."))
        body = self._read_body()
        if body is None:
            return self._send(413, closed_page("That request was too large."))
        ctype = self.headers.get("Content-Type", "")

        if u.path == "/upload":
            return self._handle_upload(client, body, ctype)
        if u.path != "/save":
            return self._send(404, closed_page("Not found."))
        if not rate_ok("p:" + client):
            return self._send(429, closed_page("Too many requests — please wait a moment."))

        fields = {}
        for k, v in parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True).items():
            fields[k] = v[-1]
        if not hmac.compare_digest(fields.get("csrf", ""), session_csrf(client)):
            return self._send(403, closed_page("Your session expired. Reopen your link and try again."))

        if "biz_name" in fields:
            set_profile(client, "name", fields["biz_name"])
        if "biz_contact" in fields:
            set_profile(client, "contact", fields["biz_contact"])
        for k, v in fields.items():
            if "__" in k and v in ANSWERS:
                target, qid = k.split("__", 1)
                if target == "business" or target.startswith("device:"):
                    set_answer(client, target, qid, v)

        act = fields.get("act", "save")
        flash = "Saved. You can come back any time with the same link."
        if act == "adddev":
            if add_device(client, fields.get("newdev_name", ""), fields.get("newdev_os", "")):
                flash = "Device added."
            else:
                flash = "Could not add that device — check the name and type."
        elif act.startswith("rmdev_"):
            remove_device(client, act[6:])
            flash = "Device removed."
        elif act == "submit":
            spool(client, "submitted", str(int(time.time())))
            return self._send(200, closed_page("Thank you — your answers have been submitted to your "
                                               "assessor. This link is now closed."))
        self._send(303, "", headers={"Location": "/"})

    def _handle_upload(self, client, body, ctype):
        if not rate_ok("u:" + client, limit=10):
            return self._send(429, closed_page("Too many uploads — please wait a moment."))
        m = re.search(r"boundary=([^;]+)", ctype)
        if "multipart/form-data" not in ctype or not m:
            return self._send(400, closed_page("Bad upload."))
        boundary = m.group(1).strip('"').encode("latin-1")
        fields, fobj = parse_multipart(body, boundary)
        if not hmac.compare_digest(fields.get("csrf", ""), session_csrf(client)):
            return self._send(403, closed_page("Your session expired. Reopen your link and try again."))
        if not fobj:
            return self._send(400, closed_page("No image was selected."))
        _, data = fobj
        if len(data) == 0 or len(data) > MAX_IMG:
            return self._send(413, closed_page("Image must be a PNG or JPEG up to 3 MB."))
        # magic-byte sniff only (bytes are NOT decoded here; root re-encodes them safely)
        is_png = data[:8] == b"\x89PNG\r\n\x1a\n"
        is_jpg = data[:3] == b"\xff\xd8\xff"
        if not (is_png or is_jpg):
            return self._send(415, closed_page("That file is not a PNG or JPEG image."))
        tgt = fields.get("qtarget", "")
        mt = re.match(r"^(device:[A-Za-z0-9_-]{1,32})\|([a-z0-9_]{1,40})$", tgt)
        if not mt or not ans_path(client, mt.group(1)):
            return self._send(400, closed_page("Pick a question for the screenshot."))
        inc = os.path.join(cdir(client), "incoming")
        try:
            os.makedirs(inc, exist_ok=True)
            safe = "%s__%s" % (mt.group(1).replace(":", "_"), mt.group(2))
            ext = "png" if is_png else "jpg"
            raw = os.path.join(inc, "%s.%s" % (safe, ext))
            with open(raw, "wb") as fh:
                fh.write(data)
            spool(client, "upload-%s" % secrets.token_hex(4), "%s %s" % (safe, ext))
        except OSError:
            return self._send(500, closed_page("Could not save the image. Please try again."))
        self._send(303, "", headers={"Location": "/#up"})

# ----------------------------------------------------------------- bootstrap
def main():
    if not os.path.isdir(GAP_DIR):
        sys.stderr.write("gap dir %s missing\n" % GAP_DIR)
        sys.exit(1)
    httpd = ThreadingHTTPServer((BIND, PORT), Handler)
    httpd.daemon_threads = True
    httpd.timeout = 30
    signal.signal(signal.SIGTERM, lambda *a: (httpd.shutdown(), sys.exit(0)))
    sys.stderr.write("secbox-gapform listening on %s:%d\n" % (BIND, PORT))
    httpd.serve_forever()

if __name__ == "__main__":
    main()
SECBOX_GAPFORM_EOF
chmod 755 /usr/local/sbin/secbox-gapform

# read-only Stripe poller (outbound HTTPS only; creates a client when a gap-assessment payment lands)
cat >/usr/local/sbin/secbox-gap-stripe <<'SECBOX_GAP_STRIPE_EOF'
#!/usr/bin/env python3
# SecBox: read-only Stripe poller for the paid Essential Eight gap assessment.
#
# Lists COMPLETED, PAID Checkout Sessions created by the configured Payment Link and
# prints one TSV row per payment:
#     session_id <TAB> payment_intent <TAB> email <TAB> name <TAB> amount <TAB> currency <TAB> created
#
# It only ever issues GET requests to api.stripe.com and never writes anything: the caller
# (`secbox gap poll`, root) does the de-duplication and creates the clients. Outbound HTTPS
# only, so the gateway exposes no public endpoint. Reads STRIPE_KEY and GAP_PAY_URL from the
# environment; with no key it exits quietly (the feature is simply off).
import os, sys, json, urllib.request, urllib.parse, urllib.error

API = "https://api.stripe.com/v1"
KEY = os.environ.get("STRIPE_KEY", "").strip()
PAY_URL = os.environ.get("GAP_PAY_URL", "").strip()


def die(msg, code=1):
    sys.stderr.write("secbox-gap-stripe: " + msg + "\n")
    sys.exit(code)


if not KEY:
    sys.exit(0)                      # no key: feature off, nothing to do
if not PAY_URL:
    die("GAP_PAY_URL is not set")


def get(path, params=None):
    url = API + path
    if params:
        url += "?" + urllib.parse.urlencode(params, doseq=True)
    req = urllib.request.Request(url, headers={
        "Authorization": "Bearer " + KEY,
        "Stripe-Version": "2024-06-20",
        "User-Agent": "SecBox-gap-poller",
    })
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")[:200]
        die("Stripe API HTTP %s: %s" % (e.code, body))
    except Exception as e:                       # noqa: BLE001 (report and stop)
        die("Stripe request failed: %s" % e)


def clean(x):
    return str(x).replace("\t", " ").replace("\n", " ").replace("\r", " ").strip()


# 1. resolve the Payment Link id from its public URL
plink = None
params = {"limit": 100}
for _ in range(20):
    data = get("/payment_links", params)
    rows = data.get("data", [])
    for pl in rows:
        if pl.get("url", "") == PAY_URL:
            plink = pl["id"]
            break
    if plink or not data.get("has_more") or not rows:
        break
    params = {"limit": 100, "starting_after": rows[-1]["id"]}
if not plink:
    die("no Payment Link on this Stripe account matches GAP_PAY_URL")

# 2. list that link's completed, paid Checkout Sessions (newest first)
params = {"payment_link": plink, "limit": 100}
for _ in range(20):
    data = get("/checkout/sessions", params)
    rows = data.get("data", [])
    for s in rows:
        if s.get("status") != "complete" or s.get("payment_status") != "paid":
            continue
        cd = s.get("customer_details") or {}
        email = cd.get("email") or s.get("customer_email") or ""
        name = cd.get("name") or ""
        pi = s.get("payment_intent") or ""
        if isinstance(pi, dict):
            pi = pi.get("id", "")
        sys.stdout.write("\t".join(clean(v) for v in (
            s.get("id", ""), pi, email, name,
            s.get("amount_total", ""), (s.get("currency", "") or "").upper(),
            s.get("created", ""))) + "\n")
    if not data.get("has_more") or not rows:
        break
    params = {"payment_link": plink, "limit": 100, "starting_after": rows[-1]["id"]}
SECBOX_GAP_STRIPE_EOF
chmod 755 /usr/local/sbin/secbox-gap-stripe

# dedicated unprivileged user for the client-facing form (never runs as root)
id -u secbox-gap >/dev/null 2>&1 || useradd --system --home-dir /nonexistent --no-create-home \
  --shell /usr/sbin/nologin --user-group secbox-gap

install -d -m 750 -o root -g secbox-gap /var/lib/secbox-gap
install -d -m 700 /etc/secbox/gap

# question bank + strategy names shared (read-only) with the form
install -d -m 755 /usr/local/share/secbox
/usr/local/sbin/secbox-e8 bank >/usr/local/share/secbox/gap-bank.tsv 2>/dev/null || true
/usr/local/sbin/secbox-e8 strategies >/usr/local/share/secbox/gap-strategies.tsv 2>/dev/null || true
chmod 644 /usr/local/share/secbox/gap-bank.tsv /usr/local/share/secbox/gap-strategies.tsv 2>/dev/null || true

# the client-facing form: unprivileged, VPN-only, strict systemd sandbox, no outbound network
cat >/etc/systemd/system/secbox-gapform.service <<EOF
[Unit]
Description=SecBox Essential Eight gap-assessment form (VPN-only)
After=network-online.target wg-quick@wg0.service nftables.service
Wants=wg-quick@wg0.service
StartLimitIntervalSec=0
[Service]
User=secbox-gap
Group=secbox-gap
Environment=GAP_BIND=${WG_NET4_PREFIX}.1 GAP_PORT=${GAP_PORT} GAP_DIR=/var/lib/secbox-gap GAP_BANK=/usr/local/share/secbox/gap-bank.tsv GAP_STRAT=/usr/local/share/secbox/gap-strategies.tsv
ExecStart=/usr/bin/python3 -I /usr/local/sbin/secbox-gapform
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/secbox-gap
ReadOnlyPaths=/usr/local/share/secbox
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @obsolete @mount @swap @reboot @raw-io
CapabilityBoundingSet=
AmbientCapabilities=
UMask=0077
MemoryMax=256M
TasksMax=64
IPAddressDeny=any
IPAddressAllow=localhost ${WG_NET4_PREFIX}.0/24 ${WG_NET6_PREFIX}/64
[Install]
WantedBy=multi-user.target
EOF

# root-side reaper: revoke on submit/expiry, re-encode screenshots, first-use alert
cat >/etc/systemd/system/secbox-gap-reap.service <<'EOF'
[Unit]
Description=SecBox gap-assessment reaper (revoke/expire/ingest)
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/secbox gap reap
EOF
cat >/etc/systemd/system/secbox-gap-reap.path <<'EOF'
[Unit]
Description=Watch the gap spool and run the reaper promptly
[Path]
PathModified=/var/lib/secbox-gap/.wake
Unit=secbox-gap-reap.service
[Install]
WantedBy=multi-user.target
EOF
: >/var/lib/secbox-gap/.wake; chown root:secbox-gap /var/lib/secbox-gap/.wake; chmod 660 /var/lib/secbox-gap/.wake

systemctl daemon-reload
systemctl enable --now secbox-gapform.service >/dev/null 2>&1 || echo "WARNING: gap form did not start (starts once the VPN is up)"
systemctl enable --now secbox-gap-reap.path >/dev/null 2>&1 || true


[[ -n $NTFY_TOPIC ]] || NTFY_TOPIC="secbox-$(openssl rand -hex 12)"
cat >/etc/secbox/secbox.env <<EOF
# SecBox settings. After editing, run: sudo secbox firewall
SECBOX_VERSION="$SECBOX_VERSION"
ADMIN_USER="$ADMIN_USER"
WAN_IF="$WAN_IF"
SERVER_ENDPOINT="$SERVER_ENDPOINT"
WG_PORT="$WG_PORT"
SSH_PORT="$SSH_PORT"
SSH_PUBLIC="$SSH_PUBLIC"
CLIENT_ISOLATION="$CLIENT_ISOLATION"
WG_NET4_PREFIX="$WG_NET4_PREFIX"
WG_NET6_PREFIX="$WG_NET6_PREFIX"
NTFY_SERVER="$NTFY_SERVER"
NTFY_TOPIC="$NTFY_TOPIC"
PRIVACY_LEVEL="$PRIVACY_LEVEL"
BLOCKLIST_EXTRA="$BLOCKLIST_EXTRA"
IPS_MODE="$IPS_MODE"
DOH_BLOCK="$DOH_BLOCK"
UPLOAD_ALERT_MB="$UPLOAD_ALERT_MB"
AUTO_QUARANTINE="$AUTO_QUARANTINE"
DNS_LOGGING="$DNS_LOGGING"
SAFESEARCH="$SAFESEARCH"
YOUTUBE_RESTRICT="$YOUTUBE_RESTRICT"
DATA_RETENTION_DAYS="$DATA_RETENTION_DAYS"
UPLOAD_BASELINE_DAYS="$UPLOAD_BASELINE_DAYS"
GAP_PORT="$GAP_PORT"
GAP_VALID_DAYS="$GAP_VALID_DAYS"
GAP_RETENTION_DAYS="$GAP_RETENTION_DAYS"
GAP_EMAIL="$GAP_EMAIL"
GAP_VERIFY_URL="$GAP_VERIFY_URL"
GAP_PAY_URL="$GAP_PAY_URL"
GAP_ASSESSOR_NAME="$GAP_ASSESSOR_NAME"
GAP_ASSESSOR_QUALS="$GAP_ASSESSOR_QUALS"
GAP_ASSESSOR_BUSINESS="$GAP_ASSESSOR_BUSINESS"
GAP_ASSESSOR_CONTACT="$GAP_ASSESSOR_CONTACT"
MODULE_LOCK="$MODULE_LOCK"
SMTP_BLOCK="$SMTP_BLOCK"
SSH_MFA="$SSH_MFA"
QUARANTINE="$QUARANTINE"
EOF
chmod 600 /etc/secbox/secbox.env
touch /etc/secbox/allowlist.txt /etc/secbox/blocklist-custom.txt
[[ -s /etc/secbox/backup.key ]] || { openssl rand -base64 33 | tr -d '\n' >/etc/secbox/backup.key; chmod 400 /etc/secbox/backup.key; }
BACKUP_PASS=$(cat /etc/secbox/backup.key)

# ----------------------------------------------------------------------------- 4. kernel hardening
step "Hardening the kernel and network stack"
cat >/etc/sysctl.d/99-secbox.conf <<EOF
# --- SecBox: routing for VPN devices
net.ipv6.conf.${WAN_IF}.accept_ra = 2
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
# --- network attack surface
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_rfc1337 = 1
# --- kernel self-protection
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
kernel.yama.ptrace_scope = 2
kernel.kexec_load_disabled = 1
kernel.sysrq = 0
kernel.perf_event_paranoid = 3
kernel.randomize_va_space = 2
dev.tty.ldisc_autoload = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
fs.suid_dumpable = 0
# room for many devices; each device is capped at CT_LIMIT_PER_DEVICE by the firewall
net.netfilter.nf_conntrack_max = 262144
# --- performance / availability
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
modprobe tcp_bbr 2>/dev/null || true
echo nf_conntrack >/etc/modules-load.d/secbox-conntrack.conf   # loaded before sysctl runs at boot
modprobe nf_conntrack 2>/dev/null || true
sysctl --system >/dev/null 2>&1 || echo "(some kernel settings are not supported on this kernel; the rest were applied)"

echo '* hard core 0' >/etc/security/limits.d/99-secbox.conf
# apport (crash reporter) re-enables SUID core dumps (fs.suid_dumpable=2) and writes process
# memory to /var/crash - not wanted on a security gateway
if [[ -f /etc/default/apport ]]; then
  sed -i 's/^enabled=.*/enabled=0/' /etc/default/apport
  systemctl disable --now apport.service >/dev/null 2>&1 || true
  sysctl -qw fs.suid_dumpable=0
fi
install -d /etc/systemd/coredump.conf.d
printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' >/etc/systemd/coredump.conf.d/secbox.conf

# ----------------------------------------------------------------------------- 5. WireGuard
step "Setting up the encrypted WireGuard tunnel"
modprobe wireguard
install -d -m 700 /etc/wireguard
if [[ ! -s /etc/wireguard/server.key ]]; then
  (umask 077; wg genkey >/etc/wireguard/server.key)
  wg pubkey </etc/wireguard/server.key >/etc/wireguard/server.pub
fi
if [[ ! -f /etc/wireguard/wg0.conf ]]; then
  (umask 077; cat >/etc/wireguard/wg0.conf <<EOF
# SecBox VPN server. Devices are managed with: sudo secbox add|remove <name>
[Interface]
Address = ${WG_NET4_PREFIX}.1/24, ${WG_NET6_PREFIX}1/64
ListenPort = ${WG_PORT}
PrivateKey = $(cat /etc/wireguard/server.key)
SaveConfig = false
EOF
)
else
  sed -i "s/^ListenPort = .*/ListenPort = ${WG_PORT}/" /etc/wireguard/wg0.conf
fi
chmod 600 /etc/wireguard/*
systemctl enable wg-quick@wg0 >/dev/null 2>&1
# Ubuntu 26.x ships an AppArmor profile for wg-quick whose "ip" sub-profile lacks net_bind_service,
# so a ListenPort below 1024 (e.g. 443) fails with "RTNETLINK answers: Permission denied".
AA_WGQ=/etc/apparmor.d/wg-quick
if (( WG_PORT < 1024 )) && [[ -f $AA_WGQ ]] && ! grep -q net_bind_service "$AA_WGQ"; then
  [[ -f $AA_WGQ.secbox-orig ]] || cp -p "$AA_WGQ" "$AA_WGQ.secbox-orig"
  sed -i '/^  profile ip \/usr\/bin\/ip {/,/^  }/ s/^\(    capability net_admin,\)$/\1\n    # secbox: WireGuard ListenPort < 1024 needs net_bind_service\n    capability net_bind_service,/' "$AA_WGQ"
  if grep -q net_bind_service "$AA_WGQ" && apparmor_parser -r "$AA_WGQ" 2>/dev/null; then
    echo "AppArmor: allowed wg-quick to bind UDP port $WG_PORT"
  else
    cp -p "$AA_WGQ.secbox-orig" "$AA_WGQ"; apparmor_parser -r "$AA_WGQ" 2>/dev/null || true
    echo "WARNING: could not adjust the wg-quick AppArmor profile; use a WG_PORT above 1023 if WireGuard fails"
  fi
fi
systemctl restart wg-quick@wg0

# ----------------------------------------------------------------------------- 6. firewall
step "Locking down the firewall (default deny)"
nft flush ruleset          # one-time: clear any provider/ufw rules
/usr/local/sbin/secbox firewall
systemctl enable nftables >/dev/null 2>&1

# ----------------------------------------------------------------------------- 7. filtered, encrypted DNS
step "Setting up private DNS with malware/ad/tracker blocking"
install -d /etc/unbound/unbound.conf.d
[[ -f /etc/unbound/secbox-blocklist.conf ]] || echo "server:" >/etc/unbound/secbox-blocklist.conf
# Encrypted-DNS provider names (cloudflare-dns.com, dns.google, ...): filled in by
# 'secbox doh-refresh' below; refused so browsers fall back to SecBox DNS.
[[ -f /etc/unbound/secbox-doh.conf ]] || echo "server:" >/etc/unbound/secbox-doh.conf
chmod 644 /etc/unbound/secbox-doh.conf
[[ -f /etc/unbound/secbox-safesearch.conf ]] || echo "server:" >/etc/unbound/secbox-safesearch.conf
chmod 644 /etc/unbound/secbox-safesearch.conf
cat >/etc/unbound/secbox-policy.conf <<'EOF'
# SecBox policy: tell browsers/OSes not to bypass this resolver
server:
  # Firefox: disables its automatic DNS-over-HTTPS on this network
  local-zone: "use-application-dns.net." always_nxdomain
  # Apple iCloud Private Relay: devices fall back to SecBox DNS (with a notice on the device)
  local-zone: "mask.icloud.com." always_nxdomain
  local-zone: "mask-h2.icloud.com." always_nxdomain
EOF
chmod 644 /etc/unbound/secbox-policy.conf
cat >/etc/unbound/unbound.conf.d/secbox.conf <<EOF
# SecBox resolver: DNSSEC-validating, encrypted upstream (DNS-over-TLS), filtering
server:
  interface: 127.0.0.1
  interface: ${WG_NET4_PREFIX}.1
  interface: ${WG_NET6_PREFIX}1
  ip-freebind: yes
  port: 53
  do-ip4: yes
  do-ip6: yes
  do-udp: yes
  do-tcp: yes
  access-control: 0.0.0.0/0 refuse
  access-control: ::/0 refuse
  access-control: 127.0.0.0/8 allow
  access-control: ${WG_NET4_PREFIX}.0/24 allow
  access-control: ${WG_NET6_PREFIX}/64 allow
  hide-identity: yes
  hide-version: yes
  hide-trustanchor: yes
  harden-glue: yes
  harden-dnssec-stripped: yes
  harden-below-nxdomain: yes
  harden-algo-downgrade: yes
  harden-large-queries: yes
  harden-short-bufsize: yes
  qname-minimisation: yes
  aggressive-nsec: yes
  minimal-responses: yes
  val-clean-additional: yes
  use-caps-for-id: no
  prefetch: yes
  prefetch-key: yes
  serve-expired: yes
  serve-expired-ttl: 86400
  rrset-roundrobin: yes
  unwanted-reply-threshold: 10000000
  ratelimit: 1000
  num-threads: 1
  so-reuseport: yes
  msg-cache-size: 32m
  rrset-cache-size: 64m
  # DNS-rebinding protection
  private-address: 10.0.0.0/8
  private-address: 172.16.0.0/12
  private-address: 192.168.0.0/16
  private-address: 169.254.0.0/16
  private-address: 100.64.0.0/10
  private-address: fd00::/8
  private-address: fe80::/10
  private-address: ::ffff:0:0/96
  # ...and toward the device itself / "0.0.0.0-day" (websites attacking local services)
  private-address: 127.0.0.0/8
  private-address: 0.0.0.0/8
  private-address: ::1/128
  private-address: ::/128
  tls-cert-bundle: /etc/ssl/certs/ca-certificates.crt
  verbosity: 1

# Encrypted upstream resolvers that also block known malware domains
forward-zone:
  name: "."
  forward-tls-upstream: yes
  forward-addr: 9.9.9.9@853#dns.quad9.net
  forward-addr: 149.112.112.112@853#dns.quad9.net
  forward-addr: 1.1.1.2@853#security.cloudflare-dns.com
  forward-addr: 1.0.0.2@853#security.cloudflare-dns.com

include: "/etc/unbound/secbox-blocklist.conf"
include: "/etc/unbound/secbox-policy.conf"
include: "/etc/unbound/secbox-doh.conf"
include: "/etc/unbound/secbox-safesearch.conf"
EOF
install -d /etc/systemd/system/unbound.service.d
printf '[Unit]\nAfter=wg-quick@wg0.service\nWants=wg-quick@wg0.service\n[Service]\nRestart=on-failure\nRestartSec=5\n' \
  >/etc/systemd/system/unbound.service.d/secbox.conf
# Let unbound's AppArmor profile read the CA bundle used for DNS-over-TLS
if [[ -f /etc/apparmor.d/usr.sbin.unbound ]]; then
  install -d /etc/apparmor.d/local
  grep -q secbox /etc/apparmor.d/local/usr.sbin.unbound 2>/dev/null || cat >>/etc/apparmor.d/local/usr.sbin.unbound <<'EOF'
# secbox: CA certificates for DNS-over-TLS upstreams
/etc/ssl/certs/ r,
/etc/ssl/certs/** r,
/usr/share/ca-certificates/** r,
EOF
  apparmor_parser -r /etc/apparmor.d/usr.sbin.unbound 2>/dev/null || true
fi
systemctl daemon-reload
unbound-checkconf
systemctl enable unbound >/dev/null 2>&1
systemctl restart unbound
sleep 2
if [[ -z $(dig +short +time=5 +tries=2 @127.0.0.1 archive.ubuntu.com A || true) ]]; then
  echo "WARNING: the private DNS resolver is not answering yet. Check: journalctl -u unbound"
fi
/usr/local/sbin/secbox set DNS_LOGGING "$DNS_LOGGING" >/dev/null || echo "WARNING: could not apply DNS logging setting"
/usr/local/sbin/secbox set SAFESEARCH "$SAFESEARCH" >/dev/null || echo "WARNING: could not apply enforced SafeSearch"
/usr/local/sbin/secbox blocklist-update || echo "Blocklist download failed for now; it retries weekly (run: sudo secbox blocklist-update)"
/usr/local/sbin/secbox doh-refresh --quiet || echo "Encrypted-DNS provider lookup failed for now; it retries daily (run: sudo secbox doh-refresh)"

# ----------------------------------------------------------------------------- 8. SSH hardening
step "Hardening SSH (keys only, modern crypto, no root)"
cat >/etc/ssh/sshd_config.d/00-secbox.conf <<EOF
# SecBox SSH hardening (first match wins, so this file overrides later ones)
Port ${SSH_PORT}
PermitRootLogin no
AllowUsers ${ADMIN_USER}
PubkeyAuthentication yes
AuthenticationMethods $([[ $SSH_MFA == yes ]] && echo publickey,keyboard-interactive || echo publickey)
PasswordAuthentication no
KbdInteractiveAuthentication $([[ $SSH_MFA == yes ]] && echo yes || echo no)
PermitEmptyPasswords no
UsePAM yes
MaxAuthTries 3
MaxSessions 4
MaxStartups 10:30:60
PerSourceMaxStartups 3
LoginGraceTime 20
ClientAliveInterval 300
ClientAliveCountMax 2
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
AllowStreamLocalForwarding no
PermitTunnel no
PermitUserEnvironment no
GatewayPorts no
Compression no
TCPKeepAlive no
DisableForwarding yes
RequiredRSASize 3072
PermitUserRC no
LogLevel VERBOSE
Banner /etc/issue.net
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_rsa_key
KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256
EOF
cat >/etc/issue.net <<'EOF'
Authorized access only. All activity on this system is logged and monitored.
EOF
cp /etc/issue.net /etc/issue
# drop weak Diffie-Hellman groups
if [[ -f /etc/ssh/moduli ]]; then
  awk '$5 >= 3071' /etc/ssh/moduli >/etc/ssh/moduli.secbox && mv /etc/ssh/moduli.secbox /etc/ssh/moduli
fi
[[ -f /etc/ssh/ssh_host_ed25519_key ]] || ssh-keygen -q -t ed25519 -N "" -f /etc/ssh/ssh_host_ed25519_key
[[ -f /etc/ssh/ssh_host_rsa_key ]]     || ssh-keygen -q -t rsa -b 4096 -N "" -f /etc/ssh/ssh_host_rsa_key

# Phone alert on every SSH login (integrity: you know instantly if someone gets in)
cat >/usr/local/sbin/secbox-login-alert <<'EOF'
#!/bin/sh
[ "${PAM_TYPE:-}" = "open_session" ] || exit 0
case "${PAM_USER:-}" in *[!a-z0-9_-]*|"") ;; *) mkdir -p /var/lib/secbox/lastlogin && date +%s >"/var/lib/secbox/lastlogin/$PAM_USER" ;; esac
/usr/local/sbin/secbox notify "SSH login on $(hostname -s)" high "warning,key" \
  "User ${PAM_USER:-?} logged in from ${PAM_RHOST:-local} at $(date -u '+%F %T UTC'). Not you? Run: sudo secbox ssh-vpn-only on, and check the Vultr console." \
  >/dev/null 2>&1 &
exit 0
EOF
chmod 750 /usr/local/sbin/secbox-login-alert
grep -q secbox-login-alert /etc/pam.d/sshd || \
  echo "session optional pam_exec.so quiet /usr/local/sbin/secbox-login-alert" >>/etc/pam.d/sshd
# ...and console logins (e.g. someone using the Vultr web console)
[[ -f /etc/pam.d/login ]] && { grep -q secbox-login-alert /etc/pam.d/login || \
  echo "session optional pam_exec.so quiet /usr/local/sbin/secbox-login-alert" >>/etc/pam.d/login; }

install -d -m 755 /run/sshd
sshd -t || die "SSH config test failed — not restarting SSH"
# Ubuntu 24.04 uses socket activation, which ignores Port changes; use the classic service
if systemctl is-enabled ssh.socket >/dev/null 2>&1; then
  systemctl disable --now ssh.socket >/dev/null 2>&1 || true
fi
systemctl enable ssh.service >/dev/null 2>&1
systemctl restart ssh.service

# ----------------------------------------------------------------------------- 9. intrusion prevention
step "Configuring fail2ban intrusion prevention"
cat >/etc/fail2ban/jail.local <<EOF
[DEFAULT]
banaction = nftables-multiport
banaction_allports = nftables-allports
backend = systemd
bantime = 1h
bantime.increment = true
bantime.factor = 2
bantime.maxtime = 4w
findtime = 15m
maxretry = 3
ignoreip = 127.0.0.1/8 ::1 ${WG_NET4_PREFIX}.0/24 ${WG_NET6_PREFIX}/64

[sshd]
enabled = true
mode = aggressive
port = ${SSH_PORT}
journalmatch = _SYSTEMD_UNIT=ssh.service + _SYSTEMD_UNIT=sshd.service + _COMM=sshd + _COMM=sshd-session

[recidive]
enabled = true
backend = auto
logpath = /var/log/fail2ban.log
banaction = nftables-allports
bantime = 4w
findtime = 1d
maxretry = 3
EOF
systemctl enable fail2ban >/dev/null 2>&1
systemctl restart fail2ban

# ----------------------------------------------------------------------------- 10. audit logging
step "Enabling tamper-evident audit logging"
cat >/etc/audit/rules.d/zz-secbox.rules <<'EOF'
## SecBox audit rules — who changed what, and when
-w /etc/wireguard/ -p wa -k secbox_vpn
-w /etc/secbox/ -p wa -k secbox_config
-w /usr/local/sbin/ -p wa -k secbox_tools
-w /etc/nftables.conf -p wa -k firewall
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/ssh/sshd_config.d/ -p wa -k sshd
-w /root/.ssh/ -p wa -k ssh_keys
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k privilege
-w /etc/sudoers.d/ -p wa -k privilege
-w /etc/pam.d/ -p wa -k pam
-w /etc/cron.d/ -p wa -k cron
-w /etc/crontab -p wa -k cron
-w /etc/systemd/system/ -p wa -k systemd_units
-w /var/log/sudo.log -p wa -k sudo_log
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k kernel_modules
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k root_commands
-a always,exit -F arch=b64 -S sethostname,setdomainname -k system_identity
## Essential Eight (application control): record blocked and user-run executions
-a always,exit -F arch=b64 -S execve,execveat -F exit=-EACCES -k exec_blocked
-a always,exit -F arch=b64 -S execve,execveat -F exit=-EPERM -k exec_blocked
-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=unset -k user_exec
## make the rules immutable until reboot (an intruder cannot switch auditing off)
-e 2
EOF
sed -i 's/^max_log_file_action.*/max_log_file_action = rotate/; s/^num_logs.*/num_logs = 10/' /etc/audit/auditd.conf
systemctl enable auditd >/dev/null 2>&1
augenrules --load >/dev/null 2>&1 || echo "(audit rules already locked; they apply after the next reboot)"

install -d /etc/systemd/journald.conf.d
printf '[Journal]\nStorage=persistent\nSystemMaxUse=200M\nMaxRetentionSec=%sday\nCompress=yes\nForwardToSyslog=yes\n# one sealed system journal (per-user files hit a systemd FSS verification bug; logs readable by root/adm only)\nSplitMode=none\n' "$DATA_RETENTION_DAYS" >/etc/systemd/journald.conf.d/secbox.conf
systemctl restart systemd-journald

systemctl enable --now apparmor >/dev/null 2>&1 || true
systemctl enable --now chrony >/dev/null 2>&1 || true

# ----------------------------------------------------------------------------- 11. automatic patching
step "Enabling automatic security updates"
cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
cat >/etc/apt/apt.conf.d/52secbox-unattended <<EOF
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-WithUsers "true";
Unattended-Upgrade::Automatic-Reboot-Time "${REBOOT_TIME}";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
EOF
# Patch twice a day. Ubuntu's defaults refresh the package lists at a random time up to
# 12h late and install once a day, so a fix published just after the install run could
# wait ~36h (Essential Eight: 48h for exploited vulnerabilities). Refresh lists an hour
# before each of two install runs: worst case ~13h.
install -d /etc/systemd/system/apt-daily.timer.d /etc/systemd/system/apt-daily-upgrade.timer.d
cat >/etc/systemd/system/apt-daily.timer.d/secbox.conf <<'EOF'
[Timer]
OnCalendar=
OnCalendar=*-*-* 5,17:00
RandomizedDelaySec=30m
EOF
cat >/etc/systemd/system/apt-daily-upgrade.timer.d/secbox.conf <<'EOF'
[Timer]
OnCalendar=
OnCalendar=*-*-* 6,18:00
RandomizedDelaySec=30m
EOF
systemctl daemon-reload
systemctl restart apt-daily.timer apt-daily-upgrade.timer

# ----------------------------------------------------------------------------- 11b. intrusion prevention
step "Intrusion prevention (Suricata inline IPS): $IPS_MODE"
printf 'nfnetlink_queue\nnft_queue\n' >/etc/modules-load.d/secbox.conf
modprobe nfnetlink_queue 2>/dev/null || true; modprobe nft_queue 2>/dev/null || true
if [[ $IPS_MODE != off ]] && command -v suricata >/dev/null; then
  cat >/etc/secbox/ips-drop.conf <<'EOF'
# SecBox: these high-confidence categories are BLOCKED (everything else only alerts).
# Broader/noisier feeds (abuse.ch SSL/JA3, etnetera, nmap, trafficid) deliberately alert
# only, so wider detection never blocks legitimate traffic.
group:emerging-malware.rules
group:emerging-mobile_malware.rules
group:emerging-coinminer.rules
group:emerging-phishing.rules
group:emerging-exploit_kit.rules
group:emerging-adware_pup.rules
group:botcc.rules
group:botcc.portgrouped.rules
group:compromised.rules
group:drop.rules
re:Feodo Tracker
EOF
  systemctl disable --now suricata >/dev/null 2>&1 || true
  cat >/etc/systemd/system/secbox-ips.service <<EOF
[Unit]
Description=SecBox inline intrusion prevention (Suricata, NFQUEUE)
After=network-online.target wg-quick@wg0.service nftables.service
Wants=wg-quick@wg0.service

[Service]
Type=simple
ExecStartPre=-/bin/rm -f /run/secbox-ips.pid
ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml -q 0 --pidfile /run/secbox-ips.pid \\
  --set default-rule-path=/var/lib/suricata/rules \\
  --set stats.interval=3600 \\
  --set nfq.mode=accept --set nfq.fail-open=yes \\
  --set vars.address-groups.HOME_NET=[${WG_NET4_PREFIX}.0/24,${WG_NET6_PREFIX}/64] \\
  --set detect.profile=medium
ExecReload=/bin/kill -USR2 \$MAINPID
Restart=on-failure
RestartSec=15
MemoryMax=60%
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
EOF
  cat >/etc/logrotate.d/secbox-ips <<'EOF'
/var/log/suricata/*.log /var/log/suricata/*.json {
    daily
    rotate 1
    maxsize 100M
    missingok
    notifempty
    compress
    delaycompress
    sharedscripts
    postrotate
        systemctl kill -s HUP secbox-ips.service >/dev/null 2>&1 || true
    endscript
}
EOF
  rm -f /etc/logrotate.d/suricata
  systemctl daemon-reload
  echo "Downloading threat signatures and starting the engine (1-3 minutes)..."
  /usr/local/sbin/secbox ips "$IPS_MODE" || { echo "WARNING: IPS failed to start; continuing without it (sudo secbox ips $IPS_MODE to retry)"; /usr/local/sbin/secbox ips off || true; }
else
  /usr/local/sbin/secbox ips off >/dev/null 2>&1 || true
fi

# ----------------------------------------------------------------------------- 12. monitoring timers
step "Scheduling health checks, integrity checks, backups and audits"
mk_job() { # name description schedule-lines command
  cat >/etc/systemd/system/secbox-$1.service <<EOF
[Unit]
Description=SecBox $2
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/secbox $4
Nice=10
IOSchedulingClass=idle
EOF
  cat >/etc/systemd/system/secbox-$1.timer <<EOF
[Unit]
Description=SecBox $2 (schedule)

[Timer]
$3

[Install]
WantedBy=timers.target
EOF
}
mk_job health "health check"                    $'OnBootSec=3min\nOnUnitActiveSec=15min'                            "health --quiet"
mk_job daily  "daily integrity, backup, report" $'OnCalendar=*-*-* 19:00:00\nRandomizedDelaySec=20m\nPersistent=true' "daily --quiet"
mk_job flowguard "hourly upload & leak monitor"   $'OnCalendar=hourly\nRandomizedDelaySec=2m\nPersistent=true'        "flowguard"
mk_job weekly "weekly blocklist + audit"        $'OnCalendar=Sun *-*-* 16:00:00\nRandomizedDelaySec=30m\nPersistent=true' "weekly"
mk_job gap-poll "gap-assessment Stripe payment poll" $'OnBootSec=2min\nOnUnitActiveSec=60s'                           "gap poll --quiet"
systemctl daemon-reload
systemctl enable --now secbox-health.timer secbox-daily.timer secbox-weekly.timer secbox-flowguard.timer secbox-gap-poll.timer >/dev/null 2>&1

cat >/etc/update-motd.d/99-secbox <<'EOF'
#!/bin/sh
echo
echo "  SecBox security gateway  —  control panel: sudo secbox panel   |   commands: secbox help"
[ -f "$HOME/SECBOX-FIRST-LOGIN.txt" ] && echo "  >>> First login: read ~/SECBOX-FIRST-LOGIN.txt, save the secrets, then delete it."
echo
EOF
chmod 755 /etc/update-motd.d/99-secbox

# ----------------------------------------------------------------------------- 12b. self-protection & extra hardening
step "Self-protection and extra hardening"

# The server's own lookups go through SecBox's encrypted, DNSSEC-validating, filtering resolver
# (Vultr's resolvers stay only as an outage fallback; blocked domains stay blocked).
if [[ -n $(dig +short +time=3 +tries=1 @127.0.0.1 archive.ubuntu.com A || true) ]] && [[ ! -L /etc/resolv.conf ]]; then
  [[ -f /etc/resolv.conf.secbox-orig ]] || cp -p /etc/resolv.conf /etc/resolv.conf.secbox-orig
  FALLBACK_DNS=$(awk '/^nameserver [0-9.]+$/ && $2 != "127.0.0.1" {print $2; exit}' /etc/resolv.conf.secbox-orig)
  { echo "# SecBox: this server resolves through its own filtered resolver (unbound, DNS-over-TLS + DNSSEC)."
    echo "# Original: /etc/resolv.conf.secbox-orig"
    echo "nameserver 127.0.0.1"
    [[ -n $FALLBACK_DNS ]] && echo "nameserver $FALLBACK_DNS"
    echo "options timeout:2 attempts:2 edns0 trust-ad"; } >/etc/resolv.conf.secbox
  mv /etc/resolv.conf.secbox /etc/resolv.conf; chmod 644 /etc/resolv.conf
  echo "Server DNS now uses SecBox's filtered resolver (fallback: ${FALLBACK_DNS:-none})"
fi

# Kernel modules this gateway never needs: rare network protocols with a history of
# exploitable bugs, removable storage, and uncommon filesystems.
cat >/etc/modprobe.d/secbox-hardening.conf <<'EOF'
# SecBox: block unused, historically vulnerable kernel modules
install dccp /bin/false
install sctp /bin/false
install rds /bin/false
install tipc /bin/false
install n-hdlc /bin/false
install ax25 /bin/false
install netrom /bin/false
install x25 /bin/false
install rose /bin/false
install decnet /bin/false
install econet /bin/false
install af_802154 /bin/false
install ipx /bin/false
install appletalk /bin/false
install psnap /bin/false
install p8023 /bin/false
install p8022 /bin/false
install can /bin/false
install atm /bin/false
install usb-storage /bin/false
install firewire-core /bin/false
install thunderbolt /bin/false
install cramfs /bin/false
install freevxfs /bin/false
install jffs2 /bin/false
install hfs /bin/false
install hfsplus /bin/false
install udf /bin/false
EOF
chmod 644 /etc/modprobe.d/secbox-hardening.conf

# /dev/shm: no executables, setuid or device files (common malware staging area)
if ! grep -qE '^[^#]+[[:space:]]/dev/shm[[:space:]]' /etc/fstab; then
  echo "tmpfs /dev/shm tmpfs defaults,nosuid,nodev,noexec 0 0" >>/etc/fstab
fi
mount -o remount,nosuid,nodev,noexec /dev/shm 2>/dev/null || true

# Essential Eight - application control: nothing may execute from the places users and
# malware can write to. Package installs briefly lift it (some maintainer scripts need it).
for m in /tmp /var/tmp /home; do
  grep -qE "^[^#]*[[:space:]]$m[[:space:]]+none[[:space:]]+bind" /etc/fstab || echo "$m $m none bind,nosuid,nodev,noexec 0 0" >>/etc/fstab
  if ! findmnt -no OPTIONS "$m" | grep -q noexec; then
    findmnt -n "$m" >/dev/null 2>&1 || mount --bind "$m" "$m"
    mount -o remount,bind,nosuid,nodev,noexec "$m" 2>/dev/null || echo "NOTE: $m becomes noexec after the next reboot"
  fi
done
cat >/etc/apt/apt.conf.d/50secbox-noexec <<'EOF'
// SecBox (Essential Eight application control): /tmp and /var/tmp are noexec; allow exec only while dpkg runs
DPkg::Pre-Invoke  { "for m in /tmp /var/tmp; do mount -o remount,bind,exec $m 2>/dev/null || true; done"; };
DPkg::Post-Invoke { "for m in /tmp /var/tmp; do mount -o remount,bind,nosuid,nodev,noexec $m 2>/dev/null || true; done"; };
EOF

# Essential Eight - restrict administrative privileges: only admins may use su
if [[ -f /etc/pam.d/su ]] && ! grep -qE '^auth[[:space:]]+required[[:space:]]+pam_wheel.so' /etc/pam.d/su; then
  sed -i '0,/^auth[[:space:]]\+sufficient[[:space:]]\+pam_rootok.so/s//&\nauth       required   pam_wheel.so use_uid group=sudo/' /etc/pam.d/su
fi
install -d -m 700 /var/lib/secbox/lastlogin

# Only root may schedule jobs (cron/at are classic persistence mechanisms)
echo root >/etc/cron.allow; chmod 600 /etc/cron.allow
echo root >/etc/at.allow;   chmod 600 /etc/at.allow

# Stricter default permissions for new files of human users
sed -i 's/^UMASK[[:space:]].*/UMASK\t\t027/' /etc/login.defs

# Compilers usable by root only (attackers like to build exploits on the target)
for b in gcc cc c++ g++ as; do
  rb=$(readlink -f "/usr/bin/$b" 2>/dev/null) || continue
  [[ -f $rb ]] || continue
  dpkg-statoverride --list "$rb" >/dev/null 2>&1 || dpkg-statoverride --update --add root root 0750 "$rb" 2>/dev/null || true
done

# Unused default cloud logins (Vultr "linuxuser", Ubuntu "ubuntu"): no sudo, no login
if [[ $LOCK_CLOUD_USERS == yes ]]; then
  for u in linuxuser ubuntu; do
    [[ $u == "$ADMIN_USER" ]] && continue
    id "$u" >/dev/null 2>&1 || continue
    [[ -s /home/$u/.ssh/authorized_keys ]] && { echo "NOTE: '$u' has SSH keys; leaving it enabled"; continue; }
    for g in sudo adm lxd; do gpasswd -d "$u" "$g" >/dev/null 2>&1 || true; done
    usermod -L -e 1 -s /usr/sbin/nologin "$u" && echo "Disabled unused default login '$u' (undo: usermod -U -e '' -s /bin/bash $u)"
  done
fi

# Tamper-evident logs: Forward Secure Sealing. Past log entries cannot be altered without
# detection, even by someone who later gains root. The daily report verifies the seal.
JOURNAL_VERIFY_KEY=""
if [[ -s /etc/secbox/journal-verify.key ]]; then
  JOURNAL_VERIFY_KEY=$(cat /etc/secbox/journal-verify.key)
elif JOURNAL_VERIFY_KEY=$(journalctl --setup-keys --interval=15min 2>/dev/null) && [[ -n $JOURNAL_VERIFY_KEY ]]; then
  printf '%s' "$JOURNAL_VERIFY_KEY" >/etc/secbox/journal-verify.key; chmod 400 /etc/secbox/journal-verify.key
  systemctl restart systemd-journald
  journalctl --rotate >/dev/null 2>&1 || true
else
  echo "WARNING: could not set up journal sealing"; JOURNAL_VERIFY_KEY=""
fi

# Lock kernel module loading once boot has finished (a root attacker cannot load a rootkit module).
cat >/etc/systemd/system/secbox-modlock.service <<'EOF'
[Unit]
Description=SecBox: lock kernel module loading after boot (rootkit protection)
After=network-online.target wg-quick@wg0.service nftables.service unbound.service fail2ban.service secbox-ips.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/secbox modlock
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable secbox-modlock.service >/dev/null 2>&1
[[ $MODULE_LOCK == yes ]] && echo "Kernel module loading will be locked after each boot (undo: sudo secbox set MODULE_LOCK no)"

# ----------------------------------------------------------------------------- 13. devices
if [[ -n $FIRST_DEVICES ]]; then
  step "Creating device profiles: $FIRST_DEVICES"
  for d in $FIRST_DEVICES; do
    [[ -f /etc/secbox/clients/$d.conf ]] || /usr/local/sbin/secbox add "$d" --quiet
  done
fi

# ----------------------------------------------------------------------------- 14. integrity baseline
step "Building file-integrity baseline + first security audit (runs in background)"
install -d /etc/aide/aide.conf.d
cat >/etc/aide/aide.conf.d/99_aide_secbox <<'EOF'
# SecBox: exclude files that change by design
!/var/lib/secbox
!/var/backups/secbox
!/var/log/suricata
!/var/lib/suricata
!/etc/unbound/secbox-blocklist\.conf
!/etc/unbound/secbox-blocklist\.conf\.bak
!/home/[^/]+/SECBOX-FIRST-LOGIN\.txt
EOF
systemctl disable --now dailyaidecheck.timer >/dev/null 2>&1 || true
systemd-run --quiet --unit=secbox-firstrun --description="SecBox AIDE baseline + Lynis audit" \
  /bin/sh -c '/usr/sbin/aideinit -y -f >/var/log/secbox-aideinit.log 2>&1; /usr/local/sbin/secbox audit --notify >/dev/null 2>&1; /usr/local/sbin/secbox backup --quiet' \
  || echo "(could not start background baseline; run later: sudo aideinit -y -f)"

# ----------------------------------------------------------------------------- 15. first-login notes
CRED="/home/$ADMIN_USER/SECBOX-FIRST-LOGIN.txt"
# On a re-run the user already exists: keep the sudo password line from the earlier first-login file
OLD_PASS_LINE=""
[[ -z $SUDO_PASS && -f $CRED ]] && OLD_PASS_LINE=$(grep -m1 "sudo password for $ADMIN_USER :" "$CRED" || true)
{
  echo "=============================================================="
  echo " SecBox $SECBOX_VERSION installed $(date -u '+%F %T UTC')"
  echo "=============================================================="
  echo
  echo "SAVE THESE IN YOUR PASSWORD MANAGER, THEN DELETE THIS FILE:"
  echo "    shred -u ~/SECBOX-FIRST-LOGIN.txt"
  echo
  if [[ -n $SUDO_PASS ]]; then
    echo "  sudo password for $ADMIN_USER : $SUDO_PASS"
    echo "      (change any time with: passwd)"
  else
    if [[ -n $OLD_PASS_LINE ]]; then echo "$OLD_PASS_LINE"; else echo "  sudo password : unchanged (existing user)"; fi
  fi
  echo "  backup passphrase            : $BACKUP_PASS"
  [[ -n $JOURNAL_VERIFY_KEY ]] && echo "  log-seal verification key    : $JOURNAL_VERIFY_KEY" && \
    echo "      (proves logs were not edited: journalctl --verify --verify-key=<key>)"
  echo "      (needed to restore encrypted backups if this server is lost)"
  echo
  echo "PHONE ALERTS"
  echo "  1. Install the free 'ntfy' app (iPhone / Android)"
  echo "  2. Tap + and subscribe to topic:  $NTFY_TOPIC"
  echo "     (server: $NTFY_SERVER)  — keep this topic name secret"
  echo "  3. Test:  sudo secbox test-alert"
  echo
  echo "CONTROL PANEL (menus for everything below)"
  echo "  sudo secbox panel"
  echo
  echo "ADD YOUR DEVICES"
  echo "  sudo secbox add phone        # shows a QR code to scan"
  echo "  sudo secbox add laptop"
  echo "  sudo secbox list"
  echo
  echo "DATA & LEAK PROTECTION"
  echo "  Privacy level: $PRIVACY_LEVEL   Intrusion prevention: $IPS_MODE   Upload alert: ${UPLOAD_ALERT_MB} MB/hour"
  echo "  See what each device sends out:  sudo secbox traffic"
  echo
  echo "VPN endpoint: ${SERVER_ENDPOINT}:${WG_PORT}/udp"
  echo "Admin SSH:    ssh -p ${SSH_PORT} ${ADMIN_USER}@${SERVER_ENDPOINT}"
  echo "Once a device is connected, close SSH to the internet:"
  echo "  sudo secbox ssh-vpn-only on"
} >"$CRED"
chown "$ADMIN_USER:$ADMIN_USER" "$CRED"; chmod 600 "$CRED"

step "Sealing the trusted state (tamper detection baseline)"
# Vulnerability scan: the keys present at install time are the approved ones; any key
# added later is flagged until approved (sudo secbox vulnscan keys approve ...).
if [[ ! -s /etc/secbox/approved-keys.txt ]]; then
  for f in "$AK" /root/.ssh/authorized_keys; do
    [[ -s $f ]] || continue
    while read -r k; do ssh-keygen -l -E sha256 -f - <<<"$k" 2>/dev/null | awk -v d="$(date -u +%F)" '{print $2 "  # approved at install " d}'; done \
      < <(grep -E '^(ssh-|ecdsa-|sk-)' "$f" || true)
  done | sort -u >/etc/secbox/approved-keys.txt
  chmod 644 /etc/secbox/approved-keys.txt
fi
/usr/local/sbin/secbox vulnscan run --quiet || echo "First vulnerability scan failed for now; it runs weekly (sudo secbox vulnscan run)"
/usr/local/sbin/secbox seal || echo "WARNING: could not create the tamper seal (run: sudo secbox seal)"

trap - ERR
step "DONE"
cat <<EOF

  SecBox is installed and protecting this server.

  NEXT: open a NEW terminal (keep this one open until it works) and run:
      ssh -p ${SSH_PORT} ${ADMIN_USER}@${SERVER_ENDPOINT}
      cat ~/SECBOX-FIRST-LOGIN.txt

  Root login over SSH is now disabled. Emergency access: Vultr web console.
  A reboot is recommended to load kernel updates and lock audit rules:  sudo reboot

EOF
