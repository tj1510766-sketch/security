# SecBox: a hardened VPN security gateway on Vultr

SecBox turns one Vultr server into a private security gateway for all your devices. It monitors and controls the data leaving them. Each device runs the free official **WireGuard** app. All its traffic is encrypted ("scrambled") and sent to your server, where it is filtered and then released to the internet.

```
 Phone / Laptop / Tablet / Router ──[ encrypted WireGuard tunnel, UDP 443 ]──► Your Vultr SecBox ──► Internet
                                                                          │
                                               firewall · malware DNS blocking · intrusion detection
                                               integrity monitoring · audit logs · alerts · backups
```

**Files**

| File | What it is |
|---|---|
| `secbox-install.sh` | The installer. This is the only file you need. |
| `src/secbox` | Source of the `secbox` management command (already embedded in the installer) |
| `src/secbox-panel` | Source of the terminal control panel (already embedded in the installer) |
| `src/install-template.sh`, `src/build.sh` | Installer source. Run `build.sh` after editing to regenerate the installer |

---

## 1. How it covers the CIA triad

| | Threat | What SecBox does |
|---|---|---|
| **Confidentiality** | Snooping on public Wi-Fi, ISP tracking, stolen credentials | WireGuard (ChaCha20-Poly1305, Curve25519). Each device also gets a **pre-shared key**, a second symmetric layer that protects against "record now, decrypt later" attacks by future quantum computers. DNS lookups are encrypted end to end (DNS-over-TLS to Quad9 and Cloudflare). SSH is key-only with post-quantum key exchange. Backups are AES-256 encrypted. Devices can't see each other. |
| **Integrity** | Tampering, spoofed DNS, a silent intruder | DNSSEC validation, plus DNS-rebinding protection. **AIDE** file-integrity monitoring compares every system file against a trusted baseline daily. **auditd** records who changed what, and its rules are locked until reboot so an intruder can't switch auditing off. You get a phone alert on every SSH login. Lynis scores the system's hardening weekly. |
| **Availability** | Outages, brute force, DDoS, lost server | A health check runs every 15 minutes and auto-restarts failed services. fail2ban, with escalating bans and a repeat-offender jail, plus per-IP SSH rate limits. Automatic security patching, with a reboot at 3:30 am Brisbane time. The DNS cache keeps working during upstream outages. Encrypted backups are kept for 14 days. BBR congestion control keeps connections fast. |

**Hardening applied:** a default-deny firewall where the only public port is the VPN. SSH is key-only, with no root login and modern ciphers only, and can be closed to the internet completely. The kernel and network stack are hardened via sysctl. AppArmor is enforced, core dumps are disabled, sudo is logged, and VPN devices are blocked from reaching cloud-internal networks such as the Vultr metadata service.

### About the "scrambler"
A VPN *is* the scrambler. Every packet leaving your device is encrypted before it touches the Wi-Fi or mobile network. Anyone in between sees only random-looking data going to your server. SecBox runs the tunnel on **UDP port 443**, the same port modern web traffic (HTTP/3) uses, so it gets through most hotel, airport, school and work networks. If you later need to beat aggressive VPN blocking (some countries do this), an obfuscation layer such as AmneziaWG can be added on top. That's a possible next step.

---

## 2. Deploy on Vultr (about 10 minutes)

### 2.1 Secure your Vultr account first
Whoever controls your Vultr account controls your server, so do this before anything else:
- Turn on **two-factor authentication** (Account → Authentication).
- Use a unique, strong password.

### 2.2 Create an SSH key (if you don't have one)
On your computer (Windows PowerShell, macOS or Linux terminal):
```bash
ssh-keygen -t ed25519
```
Add the **public** key (`~/.ssh/id_ed25519.pub`) in Vultr under **Account → SSH Keys**.

### 2.3 Deploy the server
Vultr → **Deploy** → choose:
- **Type:** Cloud Compute.
  - **Recommended:** 2 vCPU / 4 GB RAM. This gets you everything, including intrusion prevention and strict tracker blocking, with headroom.
  - **Minimum for full protection:** 1 vCPU / 2 GB RAM.
  - **1 GB** works in *light mode* only: VPN, firewall and standard blocking, with no intrusion prevention. The installer detects RAM and picks the mode automatically. Upgrade the plan and re-run the installer to unlock everything.
- **Location:** Sydney or Melbourne, closest to you for speed.
- **OS:** **Ubuntu 24.04 LTS x64**.
- **SSH Key:** select your key. *(Required. The installer refuses to continue without one, so you can't be locked out.)*
- **Additional features:** enable **Auto Backups** (snapshots the whole server) and **DDoS Protection** if offered in your region.

### 2.4 Run the installer
From the folder on your computer that holds `secbox-install.sh`:
```bash
scp secbox-install.sh root@YOUR_SERVER_IP:
ssh root@YOUR_SERVER_IP
bash secbox-install.sh
```
*(Optional)* Before uploading, edit the SETTINGS block at the top of the file. For example, set `FIRST_DEVICES="phone laptop tablet"` or change the admin username.

It takes 3–6 minutes. **Keep that terminal open** until you've confirmed the new login works (step 2.6). Re-running the installer is safe.

### 2.5 Add a Vultr Firewall Group (defense in depth)
Vultr → **Network → Firewall** → create a group:
- Accept **UDP 443** (VPN) from anywhere (IPv4 and IPv6).
- Accept **TCP 22** (SSH) from anywhere for now. Remove this rule after step 5.

Link the group to your instance. Traffic is now filtered by Vultr *before* it reaches the server.

### 2.6 First login
```bash
ssh secadmin@YOUR_SERVER_IP
cat ~/SECBOX-FIRST-LOGIN.txt      # sudo password, backup passphrase, alert topic
```
Save the secrets in a password manager, then run `shred -u ~/SECBOX-FIRST-LOGIN.txt`.
If something went wrong, the log is at `/var/log/secbox-install.log`.

---

## 3. Connect every device

Add one profile per device. Never share a profile between devices, so you can revoke one without affecting the others.
```bash
sudo secbox add phone
```

| Device | Steps |
|---|---|
| **iPhone / iPad** | Install **WireGuard** from the App Store → **+** → **Create from QR code** → scan. Then edit the tunnel → turn on **On-Demand** for Wi-Fi and Cellular so it is always on. |
| **Android** | Install **WireGuard** from Google Play → **+** → **Scan from QR code**. Then **Settings → Network → VPN → ⚙ WireGuard → Always-on VPN** *and* **Block connections without VPN** (kill switch). Set **Private DNS** to *Off* or *Automatic*, or DNS filtering is bypassed. |
| **Windows** | Install from wireguard.com/install. On the server: `sudo secbox export laptop`. On your PC: `scp secadmin@IP:laptop.conf .` → WireGuard → **Import tunnel(s) from file** → **Activate**. The kill switch ("Block untunneled traffic") turns on automatically. |
| **macOS** | Install **WireGuard** from the Mac App Store → import the `.conf` as with Windows → **Edit** → tick **On-Demand**. |
| **Linux** | `sudo apt install wireguard` → copy the conf to `/etc/wireguard/secbox.conf` → `sudo systemctl enable --now wg-quick@secbox`. |
| **Home router** (protects smart TVs, consoles, IoT) | Routers with a WireGuard client (GL.iNet, ASUS on newer firmware, OpenWrt, pfSense/OPNsense, UniFi): **VPN client → WireGuard → upload the `.conf`**. Every device on your home network is then protected without installing anything. |

After importing on a computer, delete the server's copy of the device's private key:
```bash
sudo secbox forget-key laptop
```

**Check it works:** with the VPN on, visit any "what is my IP" site. It should show your Vultr server's IP. A DNS-leak test should show only Quad9 or Cloudflare.

**Can't reach your printer, TV or NAS at home while the VPN is on?** By design, all traffic goes through the tunnel. In the Windows or Android WireGuard app, edit the tunnel and tick **Exclude private IPs**.

**Lost or stolen device?** `sudo secbox remove phone` cuts it off instantly.

---

## 4. Turn on phone alerts
1. Install the free **ntfy** app (iOS or Android).
2. Tap **+** and subscribe to the topic from `SECBOX-FIRST-LOGIN.txt`.
3. `sudo secbox test-alert`

You'll get alerts for: every SSH login, any service going down (and recovering), the firewall going missing, unexpected file changes, a failed backup, a daily security report and a weekly hardening score.

> Alerts pass through the public ntfy.sh service using a long random topic name. They contain the server name and login IPs, but no passwords or keys. For full privacy you can self-host ntfy and change `NTFY_SERVER` in `/etc/secbox/secbox.env`.

---

## 5. Lock it down completely (recommended)
Once a device is connected through the VPN, close SSH to the internet so the **only** public port is the encrypted tunnel:
```bash
sudo secbox ssh-vpn-only on
# with the VPN connected, open a NEW terminal:
ssh secadmin@10.66.66.1
sudo secbox ssh-vpn-only confirm
```
If you don't confirm within 10 minutes, SSH reopens automatically, so a mistake can't lock you out. You can always get in through the **Vultr web console**. After this, also remove the TCP 22 rule from the Vultr Firewall Group.

---

## 6. Data & leak protection

SecBox sits in front of every connected device. Every byte a device sends to the internet passes through it.

### What it monitors, per device
- **How much data goes out and comes in**, sampled hourly from the encrypted tunnel's counters.
- **Every service contacted.** Each DNS lookup is recorded against the device, along with what was blocked.
- **Encrypted connections by server name** (TLS SNI), via Suricata.
- **New destinations** the device has never contacted before. A new destination is a common early sign of malware or a leak.

```bash
sudo secbox traffic             # all devices: upload, download, peak hour, lookups, blocks, IPS events
sudo secbox traffic laptop 168  # one device, last 7 days: top services, new destinations, blocks, hourly uploads
```

### What it stops
| Layer | What it does |
|---|---|
| **Tracker & telemetry blocking** (`secbox privacy strict`) | Apps and operating systems can't send tracking, analytics or telemetry data, because those servers simply don't resolve. Covers ads, trackers and the built-in telemetry of Windows, Apple, Samsung, Xiaomi, Amazon, TikTok, LG/Roku TVs and more. `max` is more aggressive. |
| **Intrusion prevention** (Suricata, inline) | Inspects every packet to and from your devices against tens of thousands of Emerging Threats signatures. It **blocks** malware command-and-control, botnets, known-compromised hosts, phishing, crypto-miners and exploit kits, and alerts on the rest. It's fail-open, so if the engine restarts your internet keeps working. |
| **Upload anomaly guard** | Every hour, each device's upload is compared with your limit (default 500 MB/hour) and with its own normal pattern (8× its 7-day average). You get a phone alert. With `AUTO_QUARANTINE yes`, the device is also cut off automatically. |
| **Quarantine** | `sudo secbox quarantine <device>` cuts all its internet traffic instantly, including open connections. The device stays connected to SecBox so you can investigate. Release it with `secbox release <device>`. |
| **No hidden lookups** | Apps can't bypass SecBox with their own DNS: plain DNS, DNS-over-TLS, and DNS-over-HTTPS to the major public resolvers are all blocked. Firefox's automatic DoH and iCloud Private Relay are told to stand down. |
| **Malware & phishing domains** | Blocked at DNS by several threat feeds, plus Quad9's and Cloudflare's malware filtering upstream. |

Settings (also in the panel under **Data & leak protection**):
```bash
sudo secbox set UPLOAD_ALERT_MB 300     # tighter upload alert
sudo secbox set AUTO_QUARANTINE yes     # cut off a device automatically on suspicious upload
sudo secbox ips ids                     # alert-only instead of blocking
sudo secbox privacy max                 # most aggressive tracker blocking
```

### Stopping apps taking more data than they need
This needs two halves working together:
1. **On the network (automatic):** tracker, analytics and telemetry destinations are blocked for every app on every device.
2. **On each device (manual, guided):** what an app can *read* on the device (location, contacts, photos, microphone, background and mobile data) is controlled by the device's own permission settings. The panel's **Privacy review** walks you through it for Windows, Mac, iPhone/iPad, Android, Linux and smart TVs/smart-home devices. For example: Advertising ID off, "Ask App Not to Track", location set to "while using", background and mobile data off for apps that don't need it, smart-TV viewing-data (ACR) off, and voice-recording retention off. You get a score and exact steps for everything left.

### How it works with every system
SecBox needs nothing unusual installed, so every operating system accepts it as a normal VPN:
- Devices use the **official WireGuard app** from the App Store, Google Play, the Microsoft Store/wireguard.com or Linux repositories. Routers use their built-in WireGuard client, which covers smart TVs, consoles and IoT devices that can't run apps.
- **No root certificate, no device-management profile, no kernel driver.** Nothing that antivirus, app stores or banking apps flag.
- Always-on modes are built into each OS (Android Always-on VPN with "Block connections without VPN", iOS/macOS On-Demand, Windows kill switch), so traffic can't slip out unprotected.

### Honest limits
- **SecBox does not read the content of encrypted (HTTPS) traffic.** Doing so would mean installing a fake root certificate on every device. Phones ignore those for apps, banking and many other apps refuse to run, and the certificate itself becomes a major weak point. SecBox instead monitors volumes, destinations, server names and threat signatures. Professional networks do the same for devices they don't manage.
- It protects data only while the device is connected through SecBox, so keep the always-on settings enabled (they're in the Security review).
- Some streaming services and banks block data-centre IP addresses. On Android, the WireGuard app's **Excluded applications** setting can send just that app outside the tunnel. On other systems, pause the VPN briefly.
- Per-device DNS activity is stored on *your* server for about 2–4 weeks, then rotated away. Turn it off with `sudo secbox set DNS_LOGGING no`.

## 7. The control panel

Everything SecBox does is available from a menu-driven panel in your SSH terminal:
```bash
sudo secbox panel
```
It runs inside your SSH session. There is no web page and no extra open port, so it adds nothing for attackers to target. Risky actions ask before they run (revoke, restore and accepting file changes default to **No**), and everything is logged.

| Menu | What you can do |
|---|---|
| **Status dashboard** | Every protection layer at a glance, plus devices and last-seen times |
| **VPN devices** | Add a device (QR code), show or export configs, wipe stored keys, revoke lost devices |
| **Data & leak protection** | Per-device data leaving summary and detailed reports, quarantine and release, privacy level, intrusion-prevention mode and events, upload alert threshold, auto-quarantine, DoH blocking, plus an explainer of what SecBox can and can't see |
| **Device security & privacy review** | Pick a device and its type (Windows, Mac, iPhone/iPad, Android, Linux, router/smart-home). Tick what's true on a checklist of 8–11 items, such as updates, support status, disk encryption, firewall, kill switch, screen lock and 2FA. You get a **score** and a **fix list** with exact steps for every unticked item. Scores are saved, so you can track all devices in the overview. A separate **Privacy review** covers what apps can take: permissions, tracking, background and mobile data, telemetry, smart-TV ACR. It also includes a guide to checking for known vulnerabilities (support status, patch level, CISA's actively-exploited list, ACSC alerts). |
| **Protection settings** | Close or reopen SSH to the internet, device isolation, refresh blocklists, allow or block a website |
| **Monitoring, alerts & logs** | Health check, **security events** (logins, failed attempts, bans, sudo use, protected-file changes, device changes, alerts), daily report, Lynis audit, file-integrity report and accept, test alert |
| **Updates, QA & backups** | **QA self-test**, **updates with QA**, backup, list, export, **restore** |

### The QA process
Every change to the server goes through the same checks:

1. **Self-test before.** About 30 PASS/FAIL checks. They cover:
   - all services running, the VPN listening, firewall in default-deny and matching your SSH setting, NAT routing
   - DNS answering, the blocklist really blocking at the size its level should have, DNSSEC rejecting forged answers, DNS bypass blocked
   - quarantine ready, the upload monitor scheduled, per-device activity being recorded, intrusion prevention actually inspecting traffic
   - SSH key-only with no root, fail2ban, audit rules, AppArmor, file permissions
   - auto-updates, clock sync, disk space and a recent backup
2. **Safety backup** of all settings and keys.
3. **Show the change** (for example, the list of package updates) and ask before applying it.
4. **Apply.**
5. **Self-test after.** Anything that passed before but fails now is reported as **QA FAILED**, with rollback steps and a phone alert. To roll back, choose *Restore* (settings) or restore a Vultr snapshot (packages).

Restore is protected too:
- It checks that the backup only contains SecBox settings.
- It backs up the current state first.
- It validates the SSH config before restarting SSH, then runs the self-test.

**Monthly routine (about 10 minutes):**
- *Updates, QA & backups → Check & install updates*
- *Device security review* for each device
- *Security events*: any login you don't recognise?
- *Export* a backup to your computer

## 8. Everyday commands

| Command | Does |
|---|---|
| `sudo secbox status` | Overview of every protection layer and device |
| `sudo secbox add <name>` / `remove <name>` | Add or revoke a device |
| `sudo secbox list` | Devices, last seen, data used |
| `sudo secbox qr <name>` / `show <name>` / `export <name>` | Get a device's config again |
| `sudo secbox allow example.com` | Unblock a site wrongly blocked |
| `sudo secbox block example.com` | Block a site on all devices |
| `sudo secbox panel` | Open the control panel |
| `sudo secbox selftest` | QA self-test: PASS/FAIL for every protection |
| `sudo secbox update` | Install updates with QA (test → backup → update → re-test) |
| `sudo secbox events` | Security events: logins, bans, sudo use, file changes |
| `sudo secbox restore [file]` | Restore settings from a backup |
| `sudo secbox traffic [device] [hours]` | What each device sends out, and where |
| `sudo secbox quarantine <device>` / `release <device>` | Cut off or restore a device |
| `sudo secbox privacy strict` | Tracker and telemetry blocking level |
| `sudo secbox ips status` / `alerts` | Intrusion prevention status and events |
| `sudo secbox audit` | Lynis hardening score and suggestions |
| `sudo secbox aide-report` / `aide-accept` | Review or accept file changes |
| `sudo secbox backup --export` | Make an encrypted backup to download |
| `sudo secbox isolation off` | Let your devices see each other (e.g. casting, file sharing) |
| `secbox help` | Everything else |

**Automatic schedule:**
- Health check: every 15 minutes.
- Upload and leak monitor, plus intrusion-prevention alert scan: hourly.
- Integrity check, backup and daily report: about 5 am Brisbane time.
- Blocklist refresh, threat-signature update and security audit: weekly, Monday about 2 am.
- Security patches: daily, with a reboot at 3:30 am Brisbane only if needed.

---

## 9. Backup and recovery
- **Whole-server:** Vultr Auto Backups / Snapshots. Restore from the Vultr dashboard.
- **SecBox config and keys:** an encrypted file in `/var/backups/secbox/` every day. Restore on the same server from the panel, or with `sudo secbox restore`. Download a copy with `sudo secbox backup --export` and `scp`.
- **Restore onto a new server:**
  ```bash
  gpg -d secbox-*.tar.gz.gpg | sudo tar -C / -xzf -    # asks for your backup passphrase
  sudo bash secbox-install.sh                           # re-applies everything, keeps your keys
  ```
  If the new server has a different IP, update `SERVER_ENDPOINT` in `/etc/secbox/secbox.env` and re-add the devices. Or better, use a **Vultr Reserved IP** so the address never changes.

---

## 10. Honest limits — what else your devices need
A VPN gateway protects your **connection**: Wi-Fi snooping, tracking, malicious domains, DNS tampering. It does **not** protect against everything, so keep doing these on each device:

- **Keep every device updated** and turn on automatic updates.
- **Disk encryption:** BitLocker on Windows, FileVault on Mac. Phones are encrypted when they have a passcode.
- **Antivirus/EDR:** Microsoft Defender is good on Windows.
- **A password manager and 2FA** on every important account, especially email, banking and Vultr.
- **Phishing:** blocklists catch known-bad sites, but not brand-new ones. Think before you click.
- The VPN server knows which sites your devices visit (it has to, in order to route traffic). That's why it's *your* server, with query logging turned off.

No system is unbreakable. SecBox applies recognised hardening standards (CIS-style controls and Lynis auditing) and layers defenses, so one failure doesn't expose you. Run `sudo secbox audit` to see the score, and review its suggestions.
