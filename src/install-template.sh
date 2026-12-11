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
__SECBOX_CLI__
SECBOX_CLI_EOF
chmod 750 /usr/local/sbin/secbox
cat >/usr/local/sbin/secbox-panel <<'SECBOX_PANEL_EOF'
__SECBOX_PANEL__
SECBOX_PANEL_EOF
chmod 750 /usr/local/sbin/secbox-panel
cat >/usr/local/sbin/secbox-e8 <<'SECBOX_E8_EOF'
__SECBOX_E8__
SECBOX_E8_EOF
chmod 750 /usr/local/sbin/secbox-e8
cat >/usr/local/sbin/secbox-vulnscan <<'SECBOX_VULNSCAN_EOF'
__SECBOX_VULNSCAN__
SECBOX_VULNSCAN_EOF
chmod 750 /usr/local/sbin/secbox-vulnscan
install -d -m 700 /var/lib/secbox/devices

# ----------------------------------------------------------------------------- gap assessment (paid)
step "Installing the gap-assessment form and signing service"
cat >/usr/local/sbin/secbox-gapform <<'SECBOX_GAPFORM_EOF'
__SECBOX_GAPFORM__
SECBOX_GAPFORM_EOF
chmod 755 /usr/local/sbin/secbox-gapform

# read-only Stripe poller (outbound HTTPS only; creates a client when a gap-assessment payment lands)
cat >/usr/local/sbin/secbox-gap-stripe <<'SECBOX_GAP_STRIPE_EOF'
__SECBOX_GAP_STRIPE__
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
