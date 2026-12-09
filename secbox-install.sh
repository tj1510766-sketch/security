#!/usr/bin/env bash
# =============================================================================
#  SecBox — hardened VPN security gateway for Vultr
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
BLOCKLIST_EXTRA="${BLOCKLIST_EXTRA:-}" # extra blocklist URLs (space-separated)
MODULE_LOCK="${MODULE_LOCK:-auto}"     # yes = lock kernel module loading after boot (blocks rootkit modules)
SMTP_BLOCK="${SMTP_BLOCK:-auto}"       # yes = VPN devices cannot send mail directly on port 25 (anti-spam)
LOCK_CLOUD_USERS="${LOCK_CLOUD_USERS:-yes}"  # yes = disable unused default cloud logins (linuxuser/ubuntu)
# =============================================================================

SECBOX_VERSION="1.0.0"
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
  libpam-tmpdir apt-show-versions whiptail jq conntrack debsums libpam-google-authenticator distro-info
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
  : "${UPLOAD_ALERT_MB:=500}" "${AUTO_QUARANTINE:=no}" "${DNS_LOGGING:=yes}" "${QUARANTINE:=}"
  : "${CT_LIMIT_PER_DEVICE:=4096}" "${MODULE_LOCK:=no}" "${SMTP_BLOCK:=yes}" "${SSH_MFA:=no}" "${REBOOT_TIME:=17:30}"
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
  for o in $(seq 2 254); do
    grep -qx "$o" <<<"$used" || { echo "$o"; return 0; }
  done
  die "no free VPN addresses left (253 devices max)"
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
  logger -t secbox "device removed: $name" || true
  info "Device '$name' removed and its access revoked immediately."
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
  doh.applied-privacy.net odvr.nic.cz dns.twnic.tw doh.360.cn doh.xfinity.com"
DOH_IP_HOSTS="cloudflare-dns.com mozilla.cloudflare-dns.com chrome.cloudflare-dns.com
  security.cloudflare-dns.com family.cloudflare-dns.com one.one.one.one dns.google
  dns.quad9.net dns10.quad9.net dns11.quad9.net doh.opendns.com doh.familyshield.opendns.com
  dns.adguard-dns.com family.adguard-dns.com unfiltered.adguard-dns.com dns.nextdns.io
  doh.cleanbrowsing.org dns.mullvad.net base.dns.mullvad.net adblock.dns.mullvad.net all.dns.mullvad.net
  dns.controld.com freedns.controld.com doh.dns.sb dns.alidns.com doh.pub dns0.eu"
# Ordinary websites on the big shared networks: an address these return is never blocked,
# even if a DoH name starts pointing at it.
DOH_SHARED_CHECK="www.cloudflare.com cloudflare.com www.google.com google.com www.gstatic.com"
DOH_MAX_ADDRS=8      # a DoH name with more addresses than this looks like a shared pool: skipped
DOH_DIR="$STATE_DIR/doh"
UNBOUND_DOH="${SECBOX_UNBOUND_DOH:-/etc/unbound/secbox-doh.conf}"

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

cmd_doh_refresh() {
  need_root doh-refresh; load_env
  local quiet=${1:-} h t f out shared ok n first=no
  install -d -m 700 "$DOH_DIR" "$DOH_DIR/hosts"
  [[ -f $DOH_DIR/learned4 ]] || first=yes
  write_doh_zones || true

  # addresses shared with ordinary websites (never block), plus the admin's exceptions
  shared=$(for h in $DOH_SHARED_CHECK; do doh_lookup "$h" A || true; doh_lookup "$h" AAAA || true; done
           [[ -s $ETC_DIR/doh-ip-allow.txt ]] && sed 's/#.*//; s/[[:space:]]//g; /^$/d' "$ETC_DIR/doh-ip-allow.txt")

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

cmd_firewall() {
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
    standard) urls="$SB_BASE" ;;
    strict)   urls="$SB_BASE $(hz tif.mini) $(hz pro) $(hz doh)"; for n in $NATIVE; do urls+=" $(hz "$n")"; done ;;
    max)      urls="$SB_BASE $(hz tif.mini) $(hz pro.plus) $(hz doh-vpn-proxy-bypass) $(hz doh)"; for n in $NATIVE; do urls+=" $(hz "$n")"; done ;;
    custom)   urls="$BLOCKLIST_URLS" ;;
    *)        urls="$SB_BASE" ;;
  esac
  echo "$urls $BLOCKLIST_EXTRA"
}

protected_domains() { # names SecBox itself depends on; never blocked
  printf '%s\n' archive.ubuntu.com security.ubuntu.com ports.ubuntu.com esm.ubuntu.com \
    changelogs.ubuntu.com ntp.ubuntu.com motd.ubuntu.com api.snapcraft.io \
    dns.quad9.net security.cloudflare-dns.com rules.emergingthreats.net openinfosecfoundation.org
  sed -E 's#^[a-z]+://##; s#[/:].*##' <<<"${NTFY_SERVER:-https://ntfy.sh}"
  local u; for u in $(blocklist_urls); do sed -E 's#^[a-z]+://##; s#[/:].*##' <<<"$u"; done
}

cmd_blocklist_update() {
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

cmd_backup() {
  need_root backup; load_env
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
  for p in /usr/local/sbin/secbox /usr/local/sbin/secbox-panel /usr/local/sbin/secbox-e8 /usr/local/sbin/secbox-login-alert \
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
    (( pending )) && { seal_create; logger -t secbox "tamper seal refreshed after verified package update" || true; }
    return 0
  fi
  printf 'TAMPER ALERT - %s' "$(sort <<<"${report%$'\n'}" | head -12)"
  echo
  echo "(If you made these changes yourself, accept them with: sudo secbox seal)"
}

fw_fingerprint() {
  local c
  for c in input forward output postrouting ips_inline; do nft list chain inet secbox "$c" 2>/dev/null; done | sha256sum | cut -c1-64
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
  for t in secbox-health secbox-daily secbox-weekly secbox-flowguard; do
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
      local out; out=$(tamper_check; peer_check)
      if [[ -n $out ]]; then echo "$out"; return 1; fi
      info "No tampering detected (protected files, startup entries, SUID programs, root accounts, VPN peers)."
      ;;
    *)
      with_lock
      seal_create; fw_seal
      logger -t secbox "tamper seal re-created by $(logname 2>/dev/null || echo root)" || true
      info "Tamper seal created: $(grep -c '^F ' "$SEAL_FILE") files, $(grep -c '^U ' "$SEAL_FILE") startup entries, $(grep -c '^S ' "$SEAL_FILE") SUID/SGID programs."
      ;;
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
  if [[ $DOH_BLOCK == yes ]]; then
    cmd_doh_refresh --quiet >/dev/null 2>&1 || true
    report+="Encrypted-DNS providers blocked: $(cat "$DOH_DIR/learned4" "$DOH_DIR/learned6" 2>/dev/null | wc -l) learned addresses + fixed list"$'\n'
  fi
  local byp; byp=$(dns_bypass_recent 24)
  [[ -n $byp ]] && { report+="DNS BYPASS (24h): $byp"$'\n'; prio=high; }
  reboot=no; [[ -f /var/run/reboot-required ]] && reboot=yes
  report+="Reboot pending: $reboot | Disk: $(df --output=pcent / | tail -1 | tr -d ' ') | Up: $(uptime -p | sed 's/^up //')"$'\n'
  [[ -f $STATE_DIR/lynis-score ]] && report+="Hardening score (Lynis): $(cat "$STATE_DIR/lynis-score")/100"$'\n'
  local issues; issues=$(cat "$STATE_DIR/health.last" 2>/dev/null || true)
  [[ -n $issues ]] && { report+="OPEN ISSUES: $issues"$'\n'; prio=high; }

  # 4. data flow summary
  report+="$(traffic_summary_line)"$'\n'
  update_seen_domains || true

  echo "$report" >"$STATE_DIR/daily-last.txt"
  notify "SecBox $(host): daily security report" "$prio" "shield" "$report"
  [[ ${1:-} == --quiet ]] || echo "$report"
}

cmd_audit() {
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
  cmd_e8 --notify >/dev/null 2>&1 || true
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
  echo "SecBox on $(host)  —  endpoint ${SERVER_ENDPOINT}:${WG_PORT}/udp"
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
  traffic [device] [hours]   What each device sends out, to where; new destinations; blocks
  quarantine <device>     Cut a device's internet instantly (suspected leak/infection)
  release <device>        Restore a quarantined device
  privacy [standard|strict|max]   Tracker/telemetry blocking level
  ips [status|alerts|update|ips|ids|off]   Intrusion prevention (Suricata)
  set <KEY> <value>       UPLOAD_ALERT_MB, AUTO_QUARANTINE, DOH_BLOCK, DNS_LOGGING, SMTP_BLOCK, MODULE_LOCK

SELF-PROTECTION
  tamper-check            Check for tampering (keys, cron, startup, SUID, root accounts, VPN peers)
  seal                    Accept the current state as trusted (after YOUR OWN changes)
  set MODULE_LOCK yes     Lock kernel module loading after boot (rootkit protection)

ESSENTIAL EIGHT (ACSC)
  e8                      Essential Eight compliance report for this gateway
  e8-assess ...           Business Essential Eight assessment (easiest: sudo secbox panel)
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
    # rolling 7-day hourly average upload BEFORE adding this sample
    avg=$( { tail -n 168 "$TRAFFIC_DIR/$name.csv" 2>/dev/null || true; } | awk -F, '{s+=$2; n++} END{print (n? int(s/n) : 0)}')
    echo "$now,$up,$down" >>"$TRAFFIC_DIR/$name.csv"
    n=$(wc -l <"$TRAFFIC_DIR/$name.csv")
    (( n > 2000 )) && { tail -n 1500 "$TRAFFIC_DIR/$name.csv" >"$TRAFFIC_DIR/$name.csv.t"; mv "$TRAFFIC_DIR/$name.csv.t" "$TRAFFIC_DIR/$name.csv"; }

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
  # 1. blocked attempts
  while read -r cnt ip; do [[ -n ${DEV[$ip]:-} ]] && BLK[$ip]=$cnt; done < <(
    journalctl -q -k --since -1h -o cat 2>/dev/null | grep -F 'secbox-doh: ' | grep -oE ' SRC=[0-9a-f.:]+' |
      cut -d= -f2 | sort | uniq -c || true)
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
    done < <({ tail -n 200000 "$EVE" || true; } | jq -Rr --arg s "$since" 'fromjson? | select(.event_type=="tls" and .timestamp >= $s and (.tls.sni // "") != "")
               | "\(.src_ip) \(.tls.sni | ascii_downcase)"' 2>/dev/null | sort -u || true)
  fi
  # 3. traffic without lookups
  [[ $DNS_LOGGING == yes ]] || return 0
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

update_seen_domains() {
  local f name ip
  install -d -m 700 "$TRAFFIC_DIR"
  for f in "$CLIENT_DIR"/*.conf; do
    [[ -e $f ]] || continue
    name=$(basename "$f" .conf); ip=$(dev_ip4 "$name")
    { cat "$TRAFFIC_DIR/$name.seen" 2>/dev/null || true; dns_queries 25 "$ip" | awk '{print $2}' | base_domain; } \
      | sort -u >"$TRAFFIC_DIR/$name.seen.t" && mv "$TRAFFIC_DIR/$name.seen.t" "$TRAFFIC_DIR/$name.seen"
  done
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
    echo "NEW destinations never seen from this device before:"
    if [[ -s $TRAFFIC_DIR/$dev.seen ]]; then
      base_domain <"$tmp" | sort -u | comm -23 - "$TRAFFIC_DIR/$dev.seen" | head -25 | sed 's/^/  + /'
    else
      echo "  (baseline builds after the first daily report)"
    fi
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

ips_rules_update() {
  command -v suricata-update >/dev/null || { warn "suricata-update not installed"; return 1; }
  if [[ $IPS_MODE == ips ]]; then cp /etc/secbox/ips-drop.conf /etc/suricata/drop.conf
  else : >/etc/suricata/drop.conf; fi
  suricata-update --quiet --drop-conf /etc/suricata/drop.conf || return 1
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
      echo "Last 24h events: $(ips_alerts 24 | wc -l)" ;;
    alerts) local h=${2:-24}; ips_alerts "$h" | tail -50 | while read -r l; do
              ip=$(vpn_side "$(awk '{print $4}' <<<"$l")" "$(awk '{print $6}' <<<"$l" | sed 's/:[0-9]*$//')"); echo "$(ip_to_dev "$ip") | $l"; done ;;
    update) info "Updating threat signatures (Emerging Threats Open)..."; ips_rules_update && info "Rules updated and reloaded." ;;
    ips|ids|off)
      if [[ $1 != off ]]; then
        command -v suricata >/dev/null || die "Suricata is not installed (needs a server with 2 GB+ RAM). Re-run the installer after upgrading the plan."
      fi
      set_env IPS_MODE "$1"; load_env
      if [[ $1 == off ]]; then systemctl disable --now secbox-ips >/dev/null 2>&1 || true
      else systemctl enable secbox-ips >/dev/null 2>&1; ips_rules_update || warn "rule update failed"; systemctl restart secbox-ips; fi
      cmd_firewall --quiet
      info "Intrusion prevention set to: $1" ;;
    *) die "usage: secbox ips status|alerts [hours]|update|ips|ids|off" ;;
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
    AUTO_QUARANTINE|DOH_BLOCK|DNS_LOGGING|MODULE_LOCK|SMTP_BLOCK) [[ $v == yes || $v == no ]] || die "$k must be yes or no" ;;
    *) die "settable: UPLOAD_ALERT_MB <n> | CT_LIMIT_PER_DEVICE <n> | AUTO_QUARANTINE | DOH_BLOCK | DNS_LOGGING | MODULE_LOCK | SMTP_BLOCK  (yes|no)" ;;
  esac
  set_env "$k" "$v"; load_env
  case $k in
    DOH_BLOCK|SMTP_BLOCK|CT_LIMIT_PER_DEVICE) cmd_firewall --quiet ;;
    DNS_LOGGING) apply_dns_logging ;;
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
  local ip; ip=$(head -n 1 "$DOH_DIR/learned4" 2>/dev/null); [[ -n $ip ]] || return 1
  nft get element inet secbox doh4 "{ $ip }" >/dev/null 2>&1 || return 1
  dig +time=3 +tries=1 @127.0.0.1 cloudflare-dns.com A | has 'status: NXDOMAIN'
}
t_dohfresh() { [[ -n $(find "$DOH_DIR/last-refresh" -mtime -3 2>/dev/null) ]]; }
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

cmd_selftest() {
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
    [[ $DOH_BLOCK == yes ]] && st_check "encrypted-DNS (DoH/DoT) bypass blocked (names refused, provider addresses in firewall)" t_doh
    [[ $DOH_BLOCK == yes ]] && st_check "encrypted-DNS provider addresses refreshed in last 3 days" t_dohfresh
    st_check "device quarantine ready" t_quar
    st_check "hourly upload monitor scheduled" t_flowg
    [[ $DNS_LOGGING == yes ]] && st_check "per-device DNS activity being recorded" t_dnslog
    [[ $IPS_MODE != off ]] && st_check "intrusion prevention inspecting traffic ($IPS_MODE)" t_ips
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

# ----------------------------------------------------------------------------- QA: updates
cmd_update() {
  need_root update; load_env
  local pre post new n ans
  info "QA 1/5  Self-test BEFORE changes"
  cmd_selftest --quiet || true
  pre=$(grep '\[FAIL\]' "$STATE_DIR/selftest-last.txt" || true)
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
  cmd_selftest --quiet || true
  post=$(grep '\[FAIL\]' "$STATE_DIR/selftest-last.txt" || true)
  new=$(comm -13 <(sort <<<"$pre") <(sort <<<"$post") | sed '/^$/d')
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
  for f in $(ls -1t "${files[@]}"); do
    printf '%-60s %8s  %s\n' "$(basename "$f")" "$(du -h "$f" | cut -f1)" "$(date -r "$f" '+%F %H:%M')"
  done
}

cmd_restore() {
  need_root restore; load_env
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
    doh-refresh)      cmd_doh_refresh "$@" ;;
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
    flowguard)        cmd_flowguard "$@" ;;
    quarantine)       cmd_quarantine "$@" ;;
    release)          cmd_release "$@" ;;
    privacy)          cmd_privacy "$@" ;;
    ips)              cmd_ips "$@" ;;
    set)              cmd_set "$@" ;;
    selftest|qa)      cmd_selftest "$@" ;;
    seal)             cmd_seal "$@" ;;
    e8|essential-eight) cmd_e8 "$@" ;;
    e8-assess|assess) need_root e8-assess; exec /usr/local/sbin/secbox-e8 "$@" ;;
    mfa)              cmd_mfa "$@" ;;
    backup-test)      cmd_backup_test "$@" ;;
    tamper-check)     cmd_seal --check ;;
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
      overview "Overview: scores for all devices" \
      report   "Show a device's last fix list" \
      guide    "How to check a device for known vulnerabilities" \
      back     "<- Back") || return
    case $c in
      review)   review_device security ;;
      privacy)  review_device privacy ;;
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
 - Destinations the device has never contacted before (common sign of a leak)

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
    aq=$(env_get AUTO_QUARANTINE); thr=$(env_get UPLOAD_ALERT_MB)
    c=$(menu "Data & leak protection — what leaves your devices, and stopping what shouldn't." \
      flows    "Data leaving each device (summary, last 24h)" \
      device   "Detailed data-flow report for one device" \
      quar     "Quarantine a device (cut its internet now)" \
      release  "Release a quarantined device" \
      privacy  "Privacy review: stop apps taking more data than needed" \
      level    "Tracker & telemetry blocking level      [now: ${lvl:-?}]" \
      ipsmode  "Intrusion prevention (Suricata)         [now: ${ips:-off}]" \
      ipsalert "Intrusion-prevention events" \
      thresh   "Upload alert threshold                  [now: ${thr:-500} MB/hour]" \
      autoq    "Auto-quarantine on suspicious upload    [now: ${aq:-no}]" \
      doh      "Block encrypted-DNS bypass (DoH/DoT)    [now: ${doh:-yes}]" \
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
      thresh)  v=$(input "Alert when a device uploads more than this many MB in one hour:" "${thr:-500}") || continue
               show_cmd "Setting" "$SB" set UPLOAD_ALERT_MB "$v" ;;
      autoq)   if [[ $aq == yes ]]; then ask "Turn OFF automatic quarantine? (you'll still get alerts)" && show_cmd "Setting" "$SB" set AUTO_QUARANTINE no
               else ask "Automatically cut a device's internet when it uploads suspiciously?\n\nSafer against leaks; may occasionally interrupt a big legitimate upload (e.g. photo backup) until you release it." && show_cmd "Setting" "$SB" set AUTO_QUARANTINE yes; fi ;;
      doh)     if [[ $doh == yes ]]; then ask_no "Allow apps to use their own encrypted DNS? Their lookups would bypass SecBox's filtering and monitoring." && show_cmd "Setting" "$SB" set DOH_BLOCK no
               else show_cmd "Setting" "$SB" set DOH_BLOCK yes; fi ;;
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

menu_qa() {
  local c f items=()
  while true; do
    c=$(menu "Updates, QA & backups — every change is tested before and after." \
      selftest "Run QA self-test (PASS/FAIL for every protection)" \
      update   "Check & install updates (with QA + safety backup)" \
      backup   "Make an encrypted backup now" \
      backups  "List backups" \
      export   "Copy latest backup to my home folder (for download)" \
      restore  "Restore settings from a backup" \
      back     "<- Back") || return
    case $c in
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
install -d -m 700 /var/lib/secbox/devices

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
printf '[Journal]\nStorage=persistent\nSystemMaxUse=1G\nCompress=yes\nForwardToSyslog=yes\n# one sealed system journal (per-user files hit a systemd FSS verification bug; logs readable by root/adm only)\nSplitMode=none\n' >/etc/systemd/journald.conf.d/secbox.conf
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
# SecBox: these Emerging Threats categories are BLOCKED (everything else only alerts)
group:emerging-malware.rules
group:emerging-mobile_malware.rules
group:emerging-coinminer.rules
group:emerging-phishing.rules
group:emerging-exploit_kit.rules
group:botcc.rules
group:botcc.portgrouped.rules
group:compromised.rules
group:drop.rules
EOF
  systemctl disable --now suricata >/dev/null 2>&1 || true
  cat >/etc/systemd/system/secbox-ips.service <<EOF
[Unit]
Description=SecBox inline intrusion prevention (Suricata, NFQUEUE)
After=network-online.target wg-quick@wg0.service nftables.service
Wants=wg-quick@wg0.service

[Service]
Type=simple
ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml -q 0 --pidfile /run/secbox-ips.pid \\
  --set default-rule-path=/var/lib/suricata/rules \\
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
    rotate 7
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
systemctl daemon-reload
systemctl enable --now secbox-health.timer secbox-daily.timer secbox-weekly.timer secbox-flowguard.timer >/dev/null 2>&1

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
