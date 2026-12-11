# SecBox

**A hardened VPN security gateway for your phones, computers and home or office network, on one Vultr server. It includes a built-in ACSC Essential Eight assessment for small businesses.**

Every device runs the free, official **WireGuard** app. All of its traffic is encrypted and sent to your SecBox server. There, SecBox filters it (malware, phishing, ads, trackers and telemetry), inspects it for attacks, watches for data leaks, and only then releases it to the internet. The server protects itself too: it detects intruders, repairs tampering, and tells your phone about anything that matters.

```
 Phone / Laptop / Tablet / Router ──[ encrypted WireGuard tunnel, UDP 443 ]──► Your SecBox ──► Internet
                                                                          │
              firewall · malware/ad/tracker DNS blocking · intrusion prevention (Suricata) · leak monitoring
              self-protection (tamper detection & repair) · audit logs · alerts · encrypted backups
              Essential Eight check of the gateway + Essential Eight assessment for the whole business
```

## Quick install

On a **new Ubuntu server** (24.04 LTS or 26.10, e.g. Vultr Cloud Compute 2 vCPU / 4 GB) where you can log in as root with your SSH key:

```bash
curl -fsSLO https://github.com/tj1510766-sketch/security/releases/latest/download/secbox-install.sh
curl -fsSLO https://github.com/tj1510766-sketch/security/releases/latest/download/SHA256SUMS
sha256sum -c SHA256SUMS && sudo bash secbox-install.sh
```

That's all: 3–6 minutes later the gateway is running, and `~/SECBOX-FIRST-LOGIN.txt` on the admin account tells you what to do next. **Read [section 3](#3-install) first** for the two minutes of preparation (Vultr account security, SSH key, firewall group). It's what keeps you from locking yourself out. Updating later is the same three lines; your keys, devices and settings are kept.

Only download SecBox from this repository's [Releases](https://github.com/tj1510766-sketch/security/releases). SecBox is **source-available**: you may install, run and audit it, but not redistribute or modify it — see [LICENSE](LICENSE). Report a problem privately via [SECURITY.md](SECURITY.md); [CONTRIBUTING.md](CONTRIBUTING.md) explains how changes are made.

---

## Contents

1. [What SecBox does](#1-what-secbox-does)
2. [What you need](#2-what-you-need)
3. [Install](#3-install)
4. [Connect your devices](#4-connect-your-devices)
5. [Turn on phone alerts](#5-turn-on-phone-alerts)
6. [Lock down admin access (VPN-only SSH, MFA)](#6-lock-down-admin-access)
7. [The control panel](#7-the-control-panel)
8. [Data & leak protection](#8-data--leak-protection)
    - [How little SecBox keeps (data minimisation)](#how-little-secbox-keeps-data-minimisation) · [SafeSearch, hijacker protection and browser lockdown](#81-safesearch-hijacker-protection-and-browser-lockdown)
9. [Self-protection](#9-self-protection)
10. [Essential Eight (ACSC)](#10-essential-eight-acsc)
    - [Paid "gap assessment" for clients](#103-paid-gap-assessment-for-clients-sudo-secbox-gap)
11. [Alerts: what they mean and what to do](#11-alerts-what-they-mean-and-what-to-do)
12. [Updates, QA, vulnerability scan and email reports](#12-updates-qa-vulnerability-scan-and-email-reports)
    - [Threat intelligence](#threat-intelligence--always-up-to-date-not-ai) · [Vulnerability scan](#vulnerability-scan-secbox-vulnscan) · [Automatic fixing](#automatic-fixing) · [Email reports](#email-reports-resend)
13. [Backup and recovery](#13-backup-and-recovery)
14. [Routine checklists](#14-routine-checklists)
15. [Troubleshooting & getting back in](#15-troubleshooting--getting-back-in)
16. [Changing or undoing hardening](#16-changing-or-undoing-hardening)
17. [Command reference](#17-command-reference)
18. [Settings reference](#18-settings-reference)
19. [Files and locations](#19-files-and-locations)
20. [Testing](#20-testing)
21. [Development](#21-development)
22. [Security model and honest limits](#22-security-model-and-honest-limits)

---

## 1. What SecBox does

### Confidentiality, integrity, availability

| | Threat | What SecBox does |
|---|---|---|
| **Confidentiality** | Snooping on public Wi-Fi, ISP tracking, stolen credentials | WireGuard (ChaCha20-Poly1305, Curve25519). Each device also gets a **pre-shared key**, a second layer against future "record now, decrypt later" quantum attacks. DNS is encrypted end to end (DNS-over-TLS to Quad9 and Cloudflare). SSH is key-only with post-quantum key exchange, and optional MFA. Backups are AES-256 encrypted. Devices can't see each other. |
| **Integrity** | Tampering, spoofed DNS, a silent intruder | DNSSEC validation and DNS-rebinding protection. **Self-protection** detects planted SSH keys, cron jobs, startup services, SUID shells, rootkit hooks and rogue VPN peers, and repairs firewall or monitoring tampering. **AIDE** checks files daily, and **debsums** checks programs weekly. **auditd** rules are locked until reboot, and the system journal is **sealed** against editing. You get a phone alert on every login. |
| **Availability** | Outages, brute force, DDoS, lost server | A health check runs every 15 minutes and repairs what it can. fail2ban uses escalating bans plus a repeat-offender jail. SSH is rate-limited for every address (VPN devices included), and each VPN device is capped at 4096 open connections, so one hacked device can't knock the others offline. Security patches install automatically. The DNS cache keeps working through upstream outages. Encrypted backups are kept for 14 days, with a weekly **restore test**. |

### Hardening applied
- **Network:** a default-deny firewall where the only public port is the VPN. SSH is key-only, with no root login and modern ciphers only, and can be closed to the internet completely. Each address may open at most 6 SSH connections a minute and hold at most 3 unfinished logins.
- **System:** the kernel and network stack are hardened, AppArmor is enforced, core dumps are off (including SUID core dumps; Ubuntu's crash reporter, apport, is disabled because it turns them back on) and sudo is logged.
- **Execution:** nothing can run from `/tmp`, `/var/tmp`, `/dev/shm` or `/home`. Risky kernel modules are blocked, and module loading is locked after boot.
- **Access:** `su` is limited to admins. Cron, `at` and the compilers are root-only. Unused default cloud logins are disabled.
- **Devices:** VPN devices can't reach cloud-internal networks (such as the Vultr metadata service), multicast or reserved address ranges, and can't send spam on port 25.

### About the "scrambler"
A VPN *is* the scrambler. Every packet is encrypted before it leaves the device, so the Wi-Fi or mobile network sees only random-looking data going to your server. SecBox uses **UDP port 443**, the port modern web traffic (HTTP/3) uses, so it gets through most hotel, airport, school and work networks.

---

## 2. What you need

| | |
|---|---|
| **Server** | A Vultr Cloud Compute instance. **Recommended: 2 vCPU / 4 GB RAM.** At least 2 GB is needed for full protection: intrusion prevention and strict blocking. 1 GB runs in *light mode* (VPN, firewall and standard blocking). |
| **Operating system** | **Ubuntu 24.04 LTS** (recommended: 5 years of security fixes). **Ubuntu 26.10** is also tested and fully supported, but interim releases only get 9 months of fixes, and the Essential Eight report flags that. |
| **An SSH key** | Needed to log in. The installer refuses to run without one, so you can't be locked out. |
| **A phone** | For the free **ntfy** alert app, and optionally an authenticator app for MFA. |
| **Devices** | Anything that runs WireGuard: Windows, macOS, Linux, iPhone/iPad, Android, and many routers. |

---

## 3. Install

### 3.1 Secure your Vultr account first
Whoever controls your Vultr account controls your server:
- Turn on **two-factor authentication** (Account → Authentication).
- Use a unique, strong password stored in a password manager.

### 3.2 Create an SSH key (if you don't have one)
On your computer (Windows PowerShell, or a macOS/Linux terminal):
```bash
ssh-keygen -t ed25519
```
Press Enter to accept the location and choose a passphrase. Your **public** key is `~/.ssh/id_ed25519.pub`. Add it in Vultr under **Account → SSH Keys**. Never share the private key (`id_ed25519`, without `.pub`).

> **Phishing-resistant option:** if you have a FIDO2 security key (YubiKey etc.), use `ssh-keygen -t ed25519-sk -O verify-required` instead. Every login then needs the physical key *and* its PIN.

### 3.3 Deploy the server
Vultr → **Deploy**:
- **Type:** Cloud Compute, 2 vCPU / 4 GB recommended.
- **Location:** the one closest to you (e.g. Sydney or Melbourne).
- **OS:** Ubuntu 24.04 LTS x64 (or 26.10).
- **SSH Keys:** select your key. **This is required.**
- **Additional features:** turn on **Auto Backups** (whole-server snapshots, your offsite copy for the Essential Eight) and **DDoS Protection** if offered.

### 3.4 Run the installer
Log in to the new server and download the latest release straight from GitHub, checking it before it runs:
```bash
ssh root@YOUR_SERVER_IP
curl -fsSLO https://github.com/tj1510766-sketch/security/releases/latest/download/secbox-install.sh
curl -fsSLO https://github.com/tj1510766-sketch/security/releases/latest/download/SHA256SUMS
sha256sum -c SHA256SUMS && bash secbox-install.sh
```
`sha256sum -c` must print `secbox-install.sh: OK`. If it doesn't, the download is damaged or not the real release, so don't run it.

**Pin a version** instead of "latest" by replacing `latest/download` with `download/v1.1.0` (see [Releases](https://github.com/tj1510766-sketch/security/releases)).

**No internet on the server, or you prefer copying it yourself?** Download `secbox-install.sh` on your computer, then `scp secbox-install.sh root@YOUR_SERVER_IP:` and run `bash secbox-install.sh` on the server.
- It takes 3–6 minutes, and the log is at `/var/log/secbox-install.log`.
- Optionally, edit the **SETTINGS** block at the top of the file first, or pass settings as environment variables. For example: `FIRST_DEVICES="phone laptop" bash secbox-install.sh`. See [Settings reference](#18-settings-reference).
- **Re-running is safe.** Keys, devices, settings and your sudo password are kept, so re-run after editing settings or after upgrading the server plan.
- **Keep this terminal open** until you've confirmed the new login works (step 3.6).

If your key is not in root's `authorized_keys` (for example, you didn't select one at deploy), pass it directly:
```bash
SSH_PUBKEY="ssh-ed25519 AAAA... you@laptop" bash secbox-install.sh
```

### 3.5 Add a Vultr Firewall Group (defense in depth)
Vultr → **Network → Firewall** → create a group:
- Accept **UDP 443** (VPN) from anywhere, IPv4 and IPv6.
- Accept **TCP 22** (SSH) from anywhere for now. Remove this rule after [step 6](#6-lock-down-admin-access).

Link the group to your instance.

### 3.6 First login
Open a **new** terminal:
```bash
ssh secadmin@YOUR_SERVER_IP
cat ~/SECBOX-FIRST-LOGIN.txt
```
The file contains:

| Secret | Used for |
|---|---|
| **sudo password** | Admin commands (`sudo …`). Change it with `passwd`. |
| **backup passphrase** | Decrypting backups if the server is ever lost |
| **log-seal verification key** | Proving the logs weren't edited (`journalctl --verify --verify-key=…`) |
| **phone-alert topic** | Subscribing in the ntfy app |

Save all of them in your password manager, then delete the file:
```bash
shred -u ~/SECBOX-FIRST-LOGIN.txt
```
Root login over SSH is now disabled. You can always get emergency access through the **Vultr web console**.

### 3.7 Check everything works
```bash
sudo secbox selftest      # about 50 PASS/FAIL checks, all should PASS
sudo secbox status        # overview of every protection layer
sudo reboot               # recommended once: loads the new kernel, locks audit rules, engages the module lock
```
After the reboot, run `sudo secbox selftest` again.

---

## 4. Connect your devices

Add **one profile per device**. Never share a profile between devices, so you can revoke one without affecting the others.
```bash
sudo secbox add phone
```

| Device | Steps |
|---|---|
| **iPhone / iPad** | Install **WireGuard** from the App Store → **+** → **Create from QR code** → scan. Edit the tunnel → turn on **On-Demand** for Wi-Fi and Cellular, so it is always on. |
| **Android** | Install **WireGuard** from Google Play → **+** → **Scan from QR code**. Then **Settings → Network → VPN → ⚙ WireGuard → Always-on VPN** *and* **Block connections without VPN** (kill switch). Set **Private DNS** to *Off* or *Automatic*, or DNS filtering is bypassed. |
| **Windows** | Install from wireguard.com/install. On the server: `sudo secbox export laptop`. On your PC: `scp secadmin@IP:laptop.conf .` → WireGuard → **Import tunnel(s) from file** → **Activate**. The kill switch ("Block untunneled traffic") turns on automatically. |
| **macOS** | Install **WireGuard** from the Mac App Store → import the `.conf` as for Windows → **Edit** → tick **On-Demand**. |
| **Linux** | `sudo apt install wireguard` → copy the `.conf` to `/etc/wireguard/secbox.conf` → `sudo systemctl enable --now wg-quick@secbox` |
| **Home/office router** (protects smart TVs, consoles, IoT, printers) | Routers with a WireGuard client (GL.iNet, newer ASUS firmware, OpenWrt, pfSense/OPNsense, UniFi): **VPN client → WireGuard → upload the `.conf`**. Every device behind the router is then protected without installing anything. |

After importing on a computer, delete the server's copy of that device's private key:
```bash
sudo secbox forget-key laptop
```

**Check it works:** with the VPN on, visit any "what is my IP" site. It should show your server's IP. A DNS-leak test should show only Quad9 or Cloudflare.

**Can't reach a home printer, TV or NAS while the VPN is on?** By design, all traffic goes through the tunnel. In the Windows or Android WireGuard app, edit the tunnel and tick **Exclude private IPs**.

**Lost or stolen device?** `sudo secbox remove phone` cuts it off instantly.

---

## 5. Turn on phone alerts
1. Install the free **ntfy** app (iOS or Android).
2. Tap **+** and subscribe to the topic from `SECBOX-FIRST-LOGIN.txt` (server: `ntfy.sh`).
3. Run `sudo secbox test-alert`.

You'll be alerted about:
- every SSH **and** console login
- tampering, and every automatic repair
- services going down and recovering
- unexpected file changes
- intrusion-prevention events
- suspicious uploads
- security updates waiting too long
- OS end of life approaching
- failed backups or restore tests
- a **daily security report**, a weekly hardening score and a weekly Essential Eight result

> Alerts pass through the public ntfy.sh service under a long, random topic name. They contain the server name and login IPs, but no passwords or keys. For full privacy, self-host ntfy and change `NTFY_SERVER` in `/etc/secbox/secbox.env`.

> **The daily report is also a heartbeat.** If it stops arriving, the server is down, or someone has cut its alerts. Check the server.

---

## 6. Lock down admin access

### 6.1 Make SSH reachable only through the VPN (recommended)
Once a device is connected, close SSH to the internet, so the **only** public port is the encrypted tunnel:
```bash
sudo secbox ssh-vpn-only on
# with the VPN connected, open a NEW terminal:
ssh secadmin@10.66.66.1
sudo secbox ssh-vpn-only confirm
```
If you don't confirm within 10 minutes, SSH reopens automatically, so a mistake can't lock you out. Afterwards, remove the TCP 22 rule from the Vultr Firewall Group.

### 6.2 Multi-factor authentication for SSH (Essential Eight)
Require your key **and** a 6-digit code from an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden…):
```bash
sudo secbox mfa enable       # shows a QR code + secret + emergency scratch codes
# scan the QR code, and SAVE the scratch codes in your password manager
# open a NEW terminal and log in - you'll be asked for "Verification code"
sudo secbox mfa confirm      # only after the new login worked
```
- **Safety net:** MFA switches itself off after 10 minutes unless you confirm.
- **Lost phone?** Use one of the emergency scratch codes, or log in through the Vultr web console and run `sudo secbox mfa disable`.
- **New phone?** Run `sudo secbox mfa enable --new` to issue a new secret.
- `sudo secbox mfa status` shows whether MFA is on.

---

## 7. The control panel

Everything is available from a menu in your SSH session. There is no web page and no extra open port.
```bash
sudo secbox panel
```

| Menu | What you can do |
|---|---|
| **Status dashboard** | Every protection layer at a glance, plus devices and last-seen times |
| **VPN devices** | Add a device (QR code), show or export its config, wipe stored keys, revoke a lost device |
| **Device security & privacy review** | Pick a device and its type, tick a checklist (updates, support, encryption, firewall, kill switch, screen lock, 2FA, plus Essential Eight items: macros, app control, backups, two-week patching), and get a **score** and a **fix list** with exact steps |
| **Essential Eight assessment** | Business-wide and per-device questions, a **maturity score** for each strategy, an **ordered fix list**, **monthly progress** with notes, and a **printable report**. See [section 10](#10-essential-eight-acsc). |
| **Data & leak protection** | Per-device data reports, quarantine and release, privacy level, intrusion-prevention mode and events, upload alert threshold, auto-quarantine, DoH blocking |
| **Protection settings** | Close or reopen SSH to the internet, device isolation, refresh blocklists, allow or block a website |
| **Monitoring, alerts & logs** | Health check, Essential Eight gateway check, **tamper check**, MFA status, **backup restore test**, security events, daily report, Lynis audit, file integrity, test alert |
| **Vulnerability scan** | Run a scan, view the report, fix one finding, fix all safe findings (always asks first), turn **automatic fixing** on or off (or resume it after a pause), scan history, export the printable report. See [section 12](#vulnerability-scan-secbox-vulnscan). |
| **Updates, QA & backups** | QA self-test, updates with QA, backup, list, export, restore |

Risky actions ask before they run (revoke, restore and accepting file changes default to **No**), and everything is logged.

---

## 8. Data & leak protection

SecBox sits in front of every connected device, so every byte a device sends to the internet passes through it.

### What it monitors, per device
- **How much data goes out and comes in**, sampled hourly from the tunnel's counters. Byte totals per hour (no destinations) are kept for the upload-anomaly baseline (default **14 days**, `UPLOAD_BASELINE_DAYS`); everything else below is kept only for the activity-log window (`DATA_RETENTION_DAYS`, default 1 day).
- **Every service contacted:** while `DNS_LOGGING` is on, each DNS lookup is recorded against the device, along with what was blocked — then auto-deleted at the retention window.
- **Encrypted connections by server name** (TLS SNI), via Suricata
- **DNS tunnelling:** 100+ random-looking look-ups under one domain in an hour (malware hiding stolen data or commands inside DNS) raises an alert

SecBox does **not** keep a per-device list of "new destinations never seen before" — that would mean storing a permanent browsing history, which data minimisation (below) deliberately avoids.

```bash
sudo secbox traffic             # all devices: upload, download, peak hour, lookups, blocks, IPS events
sudo secbox traffic laptop 336  # one device: byte totals go back up to the baseline window (14 days);
                                # lookups/SNI/IPS detail only for the activity-log window (default 1 day)
```

### What it stops
| Layer | What it does |
|---|---|
| **Malware, phishing, ads, trackers, telemetry** | Blocked at DNS by StevenBlack, hagezi Pro and hagezi Threat-Intelligence feeds, plus the built-in telemetry lists of Windows, Apple, Samsung, Xiaomi, Amazon, TikTok, LG/Roku TVs and more. Strict mode blocks about 425,000 domains. `secbox privacy max` is more aggressive. |
| **Intrusion prevention** (Suricata, inline) | Every packet to and from your devices is checked against tens of thousands of Emerging Threats signatures. Malware command-and-control, botnets, compromised hosts, phishing, crypto-miners and exploit kits are **blocked**; everything else raises an alert. It's fail-open, so if the engine restarts your internet keeps working. Signatures come from **Emerging Threats Open plus abuse.ch** (Feodo Tracker C2 — blocked — SSL/JA3 blacklists) **and community feeds** for the widest free coverage; see "Threat intelligence" below. |
| **Upload anomaly guard** | Each device's hourly upload is compared with your limit (default 500 MB/hour) and with 8× its own hourly average over the baseline window (default 14 days, `UPLOAD_BASELINE_DAYS`), and you get a phone alert. With `AUTO_QUARANTINE yes` the device is also cut off. |
| **Quarantine** | `sudo secbox quarantine <device>` cuts all its internet traffic instantly, including open connections. Release it with `secbox release <device>`. |
| **No hidden lookups** | Plain DNS, DNS-over-TLS and DNS-over-HTTPS (DoH) to public resolvers are all blocked, on any port (which also stops DNS on alternate ports such as 5353). DoH provider names (`cloudflare-dns.com`, `dns.google`, `dns.quad9.net`, NextDNS, AdGuard, Avast's `dns.avastdns.com` and others) are refused at DNS. Their real addresses are looked up daily over encrypted DNS and blocked too, and the intrusion prevention drops any encrypted connection that **names** one of them (TLS or QUIC server name), whatever address it goes to. So nothing can sneak around the filter by name, by address, or with addresses built into the app. Firefox's automatic DoH and iCloud Private Relay are told to stand down. A device that tries is named in a "bypassing SecBox DNS" alert. |
| **DNS-rebinding protection** | Answers that point at private, loopback or `0.0.0.0` addresses are stripped, so a malicious website can't use DNS to reach services on your devices or the gateway. |
| **DNS-tunnelling alerts** | The hourly guard flags a device that makes many random-looking look-ups under one domain (a common way for malware to smuggle data out). With `AUTO_QUARANTINE yes` the device is cut off. |
| **Connection cap per device** | One device can hold at most `CT_LIMIT_PER_DEVICE` (default 4096) open connections, so a hacked device can't fill the connection table and knock everyone else offline. |
| **No spam from your IP** | VPN devices cannot send mail directly on port 25. Normal mail apps use ports 465/587, which still work. |
| **Cloud-internal networks** | Devices can't reach the Vultr metadata service or other private networks. |

Settings (also in the panel):
```bash
sudo secbox set UPLOAD_ALERT_MB 300     # tighter upload alert
sudo secbox set AUTO_QUARANTINE yes     # cut off a device automatically on suspicious upload
sudo secbox ips ids                     # alert-only instead of blocking
sudo secbox privacy max                 # most aggressive tracker blocking
sudo secbox allow example.com           # unblock a site wrongly blocked
sudo secbox block example.com           # block a site on all devices
sudo secbox set DATA_RETENTION_DAYS 1   # keep activity logs 1 day, then auto-delete (1-90)
sudo secbox set UPLOAD_BASELINE_DAYS 14 # days of per-device byte totals (no destinations) for the upload baseline
sudo secbox set DNS_LOGGING no          # stop recording which sites devices visit at all
sudo secbox forget <device>             # delete one device's stored activity now
sudo secbox purge-logs                  # wipe all connection/DNS logs now
```

### How little SecBox keeps (data minimisation)

SecBox is built to **keep as little about your activity as possible**. It never records the *content* of your traffic (it can't — it's encrypted), only short-lived summaries it needs for its own alerts and reports:

| Data | Kept for | Holds |
|---|---|---|
| Connection / TLS server-name log (`eve.json`) | **1 day**, then deleted | which servers each device connected to |
| DNS query log (in the system journal) | **1 day** (journal capped) | which domains each device looked up |
| Per-device byte counts (`traffic/*.csv`) | **14 days** (`UPLOAD_BASELINE_DAYS`) | upload/download totals per hour — **no destinations**; used only for the upload-anomaly baseline |
| Essential Eight **audit log** (who logged in, admin actions) | its own retention | security events — **no browsing data** |

- The main window is one setting: `sudo secbox set DATA_RETENTION_DAYS <1-90>` (default **1**). Shorter is more private; longer helps investigate an incident. It governs the connection, DNS and TLS-server-name logs above.
- The per-device byte counts are kept separately for `UPLOAD_BASELINE_DAYS` (default **14**) because the upload-anomaly guard needs a few days of history to spot an abnormal hour. They hold only hourly upload/download totals — **no destinations, no domains** — so keeping them longer reveals nothing about browsing. Set it with `sudo secbox set UPLOAD_BASELINE_DAYS <1-90>`.
- Everything is stored **only on your own server**, readable only by root, and **deleted automatically** once past its window (enforced hourly, not just by log rotation).
- SecBox keeps **no** permanent list of sites a device has visited, and does **not** track "new destinations" per device.
- Wipe on demand: `sudo secbox forget <device>` (or `--all`), and `sudo secbox purge-logs` (`--all` also clears the system journal). Removing a device deletes its stored activity automatically.
- Most private of all: `sudo secbox set DNS_LOGGING no` — SecBox then never records which sites a device visits (bypass *blocking* still works; the "services contacted" report and DNS-tunnelling/hidden-lookup detection switch off).

### When a browser tries "secure DNS" (DoH)
Chrome, Edge, Brave and Firefox can send look-ups straight to Cloudflare or Google over HTTPS ("Use secure DNS"). That skips SecBox's filtering, and it can also give odd results, such as Google search showing pages from one unrelated site. SecBox blocks it, and the browser falls back to normal DNS through SecBox. For the cleanest result, switch the setting off on each device:

| Browser | Setting |
|---|---|
| Chrome / Edge / Brave | Settings → Privacy and security → Security → **Use secure DNS: Off** |
| Firefox | Settings → Privacy & Security → DNS over HTTPS → **Off** (SecBox also signals this) |
| **Avast / AVG antivirus** | Open Avast → Menu → Settings, find **Real Site** (under Protection or Privacy, depending on version) and turn it **off**. It resolves browser look-ups through `dns.avastdns.com`. SecBox blocks it either way; turning it off stops the retries. |
| Avast / AVG Secure Browser | Settings → Privacy and security → Security → **Use secure DNS: Off** |
| Windows 11 | Settings → Network → your connection → DNS server assignment → **Automatic**, encryption off |
| Android "Private DNS" | Settings → Network → Private DNS → **Off** or Automatic (DoT is blocked either way) |

What SecBox does about it:
```bash
sudo secbox doh-refresh       # re-learn provider addresses now (runs daily); shows changes
sudo secbox status            # "Encrypted-DNS bypass block: yes (N provider addresses learned, refreshed …)"
sudo secbox traffic <device> 24   # a device's look-ups; few or none while it is busy = bypass
```
- Attempts are logged and counted (`nft list ruleset | grep doh`).
- The hourly guard alerts per device:
  - **blocked**: it tried and failed, by address or by server name. Usually a browser or antivirus setting.
  - **leaked**: the IPS saw a connection to a known provider get through, e.g. a brand-new address. Run `doh-refresh`.
  - **hidden look-ups**: the device connected to 30+ server names in 6 hours but looked up fewer than 30% of them through SecBox. Something on it is resolving names privately with a service SecBox doesn't know yet. This is how Avast's secure DNS was found: 13 of 140 names.
  - **no look-ups**: a lot of traffic but almost no DNS through SecBox, e.g. a hard-coded resolver or a second VPN on the device.

  Tune the hidden look-ups check with `DNS_HIDDEN_MIN_NAMES` and `DNS_HIDDEN_PCT` in `/etc/secbox/secbox.env`.
- **A provider SecBox doesn't know yet?** Add its name to `/etc/secbox/doh-hosts.txt` (one per line), then `sudo secbox doh-refresh`. It is then refused at DNS, its addresses are learned, and the IPS blocks it by name. The same alerts are repeated at most every 6 hours, and summarised in the daily report as "DNS BYPASS (24h)".
- To allow it again (not recommended): `sudo secbox set DOH_BLOCK no`.

### Honest limits of leak protection
- **SecBox does not read the content of HTTPS traffic.** Doing so would need a fake root certificate on every device: apps ignore it, banking apps refuse to run, and the certificate becomes a weak point of its own. SecBox monitors volumes, destinations, server names and threat signatures instead.
- It protects a device only while that device is connected, so keep always-on modes enabled.
- Some streaming services and banks block data-centre IPs. Use the WireGuard app's **Excluded applications** (Android), or pause the VPN briefly.
- Per-device activity is stored on *your* server, readable only by root, and kept just **1 day** by default (`DATA_RETENTION_DAYS`), then auto-deleted. Turn site logging off entirely with `sudo secbox set DNS_LOGGING no`, or wipe now with `sudo secbox purge-logs`. See "How little SecBox keeps" above.

### 8.1 SafeSearch, hijacker protection and browser lockdown

SecBox enforces safe browsing for **every device on the VPN**, and gives you an extra pack to lock the browser itself.

**Enforced SafeSearch (on by default, at the gateway).** SecBox rewrites each search engine's address to its official SafeSearch endpoint in the private DNS, so adult and unsafe results are filtered for Google, Bing, YouTube and DuckDuckGo — on *any* device (Windows, Mac, phone, tablet, smart TV) with **no per-device setup**. It touches only the search hostnames; Gmail, Drive and the rest are untouched.

```bash
sudo secbox set SAFESEARCH on            # default; off to disable
sudo secbox set YOUTUBE_RESTRICT strict  # or moderate
```

Verified against each provider's own documentation (`www.google.<tld>` → `forcesafesearch.google.com`, `www.bing.com` → `strict.bing.com`, YouTube → `restrict[moderate].youtube.com`, DuckDuckGo → `safe.duckduckgo.com`). The daily report confirms it is active, and `sudo secbox selftest` checks it is answering.

**Hijacker and fake-search protection.** The DNS blocklist includes a fake-store/scam/rip-off list (browser-hijacker and counterfeit-shop domains) at every privacy level. When intrusion prevention is on, SecBox also **blocks** adware/PUP (potentially-unwanted-program) signatures, and the hourly guard raises a **"possible browser hijacker on *device*"** alert if one device trips several of them in an hour — a sign of a rogue extension or search redirector. The alert tells you to check that device and apply the lockdown pack.

**Browser lockdown pack (`sudo secbox lockdown [device]`).** Builds a small pack you copy to a Windows or Apple device to lock the browser down so a hijacker (or a user) can't quietly undo the protection:

- **Windows (Chrome + Edge):** `apply.ps1` (run as admin) sets machine policies — force SafeSearch, turn **off** the browser's own DoH, lock the default search engine, block all extensions except an allowlist, enable Safe Browsing / SmartScreen + block PUAs — then turns on Microsoft Defender PUA protection. `verify.ps1` reports what's in force; `undo.reg` reverses it.
- **Apple (macOS / iOS):** a `.mobileconfig` that turns on Apple's built-in adult-content filter (which forces SafeSearch system-wide).
- `sudo secbox lockdown verify` (or `windows` / `mac`) prints just that part.

The pack's `README.txt` includes an **honest applicability table**. Checked against Microsoft's and Google's documentation: **Chrome applies every policy on any Windows PC**; **Edge** applies SafeSearch, DoH-off and extension control on a standalone/Home PC, but **ignores** three policies unless the PC is *managed* (domain-joined, Microsoft Entra-joined, or MDM-enrolled): SmartScreen on/PUA-block and the default-search-engine lock. SecBox covers the gap on standalone PCs — the gateway still forces SafeSearch, `apply.ps1` enables Defender PUA protection (works on any Windows), and Edge SmartScreen is on by default. The pack never claims a policy is in force when it isn't; `verify.ps1` and `edge://policy` / `chrome://policy` are the ground truth.

---

## 9. Self-protection

An intruder who gets onto a server usually tries to *stay in* and *stay hidden*. SecBox watches for exactly that, every 15 minutes, and sends a phone alert for each finding.

| An intruder tries to… | SecBox |
|---|---|
| Plant an SSH key, cron job, startup service or login script | **Detects** it. More than 50 security files, every startup entry and every SUID program are compared with a sealed baseline. |
| Plant a SUID root shell, an extra UID-0 account, or an `/etc/ld.so.preload` rootkit hook | **Detects** it and flags it CRITICAL |
| Add a hidden VPN peer (a backdoor into your network) | **Removes** it from the running tunnel and alerts |
| Open a hole in the firewall | **Restores** the firewall and alerts |
| Switch off SecBox's monitoring | **Re-enables** it. The health check and the daily report each check the other. |
| Edit the logs to cover their tracks | The system journal is **sealed** (Forward Secure Sealing), and the daily report verifies the seal. Audit rules are immutable until reboot. |
| Load a kernel rootkit module | Module loading is **locked** once boot completes (`MODULE_LOCK=yes`) |
| Run a dropped program from `/tmp`, `/var/tmp`, `/dev/shm` or `/home` | **Blocked** (`noexec`). Blocked attempts are logged by auditd. |
| Re-enable SSH root or password login, or weaken ASLR | **Detected** |
| Replace system programs | The weekly **debsums** check compares every program with Ubuntu's checksums. AIDE also checks files daily. |
| Wear down SSH with password guessing | **fail2ban** bans with escalating ban times, and a repeat-offender jail bans for up to 4 weeks |

**Normal updates don't cause alerts.** If a protected file changes but exactly matches what its Ubuntu package ships, SecBox accepts it automatically.

**Your own changes:** after deliberately changing something (for example adding a cron job or a user), accept the new state:
```bash
sudo secbox tamper-check   # see what changed
sudo secbox seal           # accept the current state as trusted
```

**Extra hardening:**
- The server's own DNS uses SecBox's encrypted, filtering resolver.
- Unused risky kernel modules are blocked (rare network protocols, USB storage, FireWire, Thunderbolt, uncommon filesystems).
- `/dev/shm` is mounted noexec.
- Cron and `at` are root-only, and so are the compilers.
- `su` is limited to admins.
- New users' files default to `umask 027`.
- Unused default cloud logins (`linuxuser`, `ubuntu`) are disabled.
- SSH forwarding is disabled entirely, and RSA keys must be at least 3072 bits.

---

## 10. Essential Eight (ACSC)

The Australian Cyber Security Centre's **Essential Eight** are the eight strategies that stop most cyber attacks on Australian businesses. Each is measured in maturity levels. **Maturity Level One is the realistic target for most small businesses**: it stops the common, opportunistic attacks that hit them most.

| # (by importance) | Strategy | In plain English |
|---|---|---|
| 1 | Multi-factor authentication | Logins need a second proof (an app code, passkey or key) as well as a password |
| 2 | Regular backups | Important data can be restored, from a copy attackers can't delete, and restores are tested |
| 3 | Patch operating systems | Windows, macOS, phones, routers and servers get fixes quickly and are still supported |
| 4 | Patch applications | Browsers, Office, PDF readers, email apps and websites get fixes quickly; unsupported software is removed |
| 5 | Restrict administrative privileges | Few admins, each using a separate admin-only account |
| 6 | User application hardening | Browsers block ads and Java; users can't weaken security settings |
| 7 | Restrict Microsoft Office macros | Macros off unless needed, and always blocked in files from the internet |
| 8 | Application control | Only approved programs run; nothing runs from downloads or temp folders |

SecBox covers the Essential Eight at two levels.

### 10.1 The gateway itself: `sudo secbox e8`
A live technical check of the SecBox server, which is an internet-facing server the business runs, against Maturity Level One. It covers:
- app control (noexec mounts, AppArmor, logging of blocked executions)
- security updates waiting no more than 48 hours, and how long the OS release has left
- admin restrictions (no root SSH, `su` limited, inactive admin accounts after 45 days)
- tamper-proof privileged-action logging
- SSH MFA
- daily backups and a restore test this week

It also runs weekly and sends you the result.

### 10.2 The whole business: the Essential Eight assessment

`sudo secbox panel` → **Essential Eight assessment**. It's built for business owners, not IT specialists.

#### Your first assessment (about 30 minutes)
1. **What is the Essential Eight?** Read this screen first.
2. **Business details for the report:** business name, who prepared it, and a contact.
3. **1. Business-wide questions** (20 questions):
   - MFA on email, banking/accounting, cloud services and remote access
   - backups: automatic, offline/immutable copy, a restore in the last 6 months, protected from staff accounts, 30+ days retention, same point in time
   - admin rights: separate admin accounts, approved admin list, yearly review
   - patching of the router/Wi-Fi, website and online systems, plus a device inventory and weekly checks
   - macro and software policy

   For each question, choose **Yes**, **No**, **Not sure** or **Not applicable**.
4. **2. Device questions:** repeat for **each** computer and phone, whether it's on the VPN or not (choose "A device not on the VPN" for office PCs and staff phones). The questions adapt to the device type (Windows, Mac, Linux, iPhone/iPad, Android):
   - OS updates within a month, and a supported OS version
   - app updates within 2 weeks, and unsupported software removed
   - a standard (non-admin) daily account
   - application control (Smart App Control/WDAC/AppLocker, Gatekeeper, official store only)
   - Office macros (blocked from the internet, off when not needed, scanned, locked)
   - ads blocked, Java removed from browsers, browser settings locked
   - device backups
5. **3. Maturity score:** each strategy shows **Not yet** or **Maturity Level One**. A strategy is Level One only when **every** applicable requirement is met, across the business, every device assessed, and the SecBox gateway's own live checks. "Not sure" counts as not met until you check. Strategies need at least one device assessed.
6. **4. Fix list:** every gap, in plain English, ordered by importance: **Critical** first, then **Important**, then **Needed**, with MFA and backups ahead of the rest at each level. Each fix says **where** it applies ("Business", "office-pc (Windows PC)", "SecBox gateway") and **how** to fix it, step by step. If the same problem is on several devices, it's listed once with all the devices.
7. **5. Save this month's result** with a note (e.g. *"Baseline"*, *"MFA on for Xero and bank; office PC upgraded to Windows 11"*).
8. **6. Printable report:** see below.

Tip: the walk-through can be stopped at any time with **Cancel**; answers so far are kept. Next time, choose **"Only questions not yet answered or answered 'Not sure'"**.

#### Every month (10 minutes)
1. Work through the top of the **fix list**.
2. Re-answer what changed (use **only open questions**, or re-run a device).
3. **Save this month's result** with a note about what you fixed.
4. **Progress history** shows each saved result with its date, the number of strategies at Level One, the **change** since last time (e.g. `+2`), open fixes, devices assessed and your note.

#### Giving the report to an insurer, adviser or client
Panel → **6. Printable report**, or `sudo secbox e8-assess report --export`. This writes two files to the admin's home folder:
- `essential-eight-report-YYYY-MM-DD.html`: a print-ready A4 report
- `essential-eight-report-YYYY-MM-DD.txt`: plain text

Download it and turn it into a PDF:
```bash
scp secadmin@YOUR_SERVER_IP:essential-eight-report-*.html .
# open it in Chrome, Edge, Safari or Firefox -> Print -> Save as PDF
```
The report contains:
- business details, date, preparer and scope
- a headline score (*n of 8 strategies at Maturity Level One*)
- a maturity table with requirements met for each strategy
- the full fix list in order of importance
- the devices assessed
- the progress history
- a statement of method: a self-assessment against the ACSC Essential Eight Maturity Model (November 2023) at Maturity Level One, not an audit or certification

#### Command line
Everything in the panel is also scriptable:
```bash
sudo secbox e8-assess profile name "Acme Pty Ltd"
sudo secbox e8-assess questions business                   # id|strategy|weight|...|question|fix
sudo secbox e8-assess answer business b_mfa_email yes
sudo secbox e8-assess device add reception-pc windows
sudo secbox e8-assess answer device:reception-pc d_os_sup no
sudo secbox e8-assess score
sudo secbox e8-assess fixes
sudo secbox e8-assess save "Monthly review"
sudo secbox e8-assess history
sudo secbox e8-assess report --export
```
Assessment data is kept in `/var/lib/secbox/e8/` (root-only) and included in nothing sent off the server.

### 10.3 Paid "gap assessment" for clients (`sudo secbox gap`)

A separate, paid path for **assessing someone else's business**. A client you've invoiced scans a QR code, answers the Essential Eight questions on their phone, and you review the answers and issue a **signed, professional report** — all on your own gateway. By default **nothing about a client leaves the gateway**: answers, evidence and reports stay on the server, and no email is sent. Emailing drafts or finished reports (via Resend) happens only if you deliberately turn it on with `GAP_EMAIL on` and run `gap send`; do that and those emails do pass through Resend, a third party. It's deliberately kept apart from the gateway's own assessment and from the VPN devices you run.

**How it works**
1. **Take payment, then create the client.** Set your payment link once with `sudo secbox set GAP_PAY_URL https://buy.stripe.com/…`, and `sudo secbox gap pay` prints it to send a prospective client. Once Stripe (or your provider) shows the payment, record it on the gateway: `sudo secbox gap add acme --invoice INV-1007 --email owner@acme.example`. Only the client name, invoice/payment reference, date and email are stored — never card or bank details. The gateway exposes **no public endpoint**: you confirm the payment in Stripe, then run `gap add` (a future reconciler can call the same internal step).
2. **Give them the QR code.** `add` issues a **time-limited** WireGuard profile (default 14 days, `GAP_VALID_DAYS`) shown as a QR code and PNG, plus a printable instruction sheet in your home folder. Re-show any time with `sudo secbox gap qr acme`.
3. **They fill in the form.** That profile can reach **only the assessment form** on the gateway's VPN address — no internet, no other devices, no other clients, no SSH, no DNS. The form is mobile-friendly, plain-English, saves and resumes, and lets them attach a screenshot as evidence (images only, re-encoded on the server to strip hidden data). A per-client secret token in the link is a second layer. You're alerted when they first open it, and when they submit; the profile is **revoked automatically** on submit or expiry.
4. **You review.** `sudo secbox gap review acme`. Mark each item's **evidence level** — `verified` (you saw proof — requires a note or an attached screenshot), `client-reported`, or `not-assessed` — with `sudo secbox gap mark acme <business|device:NAME> <qid> verified "what you checked"`. Adjust any answer after talking to them with `sudo secbox gap adjust ...` (the change is recorded). Client-reported items are **never** presented as verified.
5. **Issue the report.** `sudo secbox gap finalise acme` renders a numbered, signed **PDF** (with a detached signature and SHA-256), locks it read-only, and records it in an append-only ledger. Email is **opt-in**: with `GAP_EMAIL on`, a high-priority **draft** is emailed to your admin address on submit for human-in-the-loop review, and `sudo secbox gap send acme` emails the finished report to the client — both via Resend, and only when you've enabled it. With `GAP_EMAIL off` (the default) nothing is emailed; you hand the report over yourself (e.g. print, or the PDF files).

**The report is built to be defensible.** Every finding traces to the client's own answer (the evidence), its evidence level, and the specific **ACSC Essential Eight Maturity Model (November 2023), Maturity Level One** requirement — quoted **verbatim** from the published model (the model assigns no per-requirement IDs, so the strategy is cited and the requirement quoted; nothing is invented). It carries a method-and-scope note, a prioritised fix plan, an assessor statement (your name, qualifications, dates, "valid as at", recommended reassessment within 12 months, and disclosure that you also offer remediation), a full traceability appendix (requirement → question → answer → evidence level → result), and a document-control block with a unique ID (e.g. `SBX-2026-0001`) and version in **every page footer**. It states plainly that it is a self-assessment reviewed by a consultant — **not an audit or certification**; formal certification needs an independent assessor.

**Automatic client creation on payment (Stripe).** Instead of running `gap add` by hand, let the gateway create the client the moment a payment lands:
1. Set your payment link: `sudo secbox set GAP_PAY_URL https://buy.stripe.com/…`.
2. Store a Stripe **restricted, read-only** secret key: `sudo secbox gap stripe-key` (it's read from the prompt, stored root-only in `/etc/secbox/stripe.key`, never in your shell history). A restricted key that can only *read* Checkout Sessions and Payment Links is enough — don't use your full secret key.
3. That's it. A timer polls Stripe every **60 seconds** (`secbox gap poll` runs it by hand). The gateway makes only **outbound** calls to Stripe — it opens **no public endpoint**. When a payment on your link completes, SecBox creates the client automatically (name from the Stripe customer, payment reference as the invoice), sends you a phone alert, and — if `GAP_EMAIL on` — **emails the client** straight away: payment received, where they are in the process, and how to start (their WireGuard profile, a QR, the one-page instructions and the form link).
   - To email clients at their own addresses you must verify a domain in Resend and set `sudo secbox set RESEND_FROM you@yourdomain`. The default sandbox sender only reaches your own account address, so client emails will bounce until you do. With `GAP_EMAIL off`, no client email is sent and the alert simply reminds you to hand over the QR.
   - A Stripe **Payment Link** has no callback, so "as soon as paid" means within about a minute (the poll interval), with no inbound exposure — the secure trade-off for a hardened gateway.

**Verify any report** (anyone, offline): keep the three files issued together and run `sha256sum -c <file>.pdf.sha256` and the OpenSSL signature check printed in the report, or `sudo secbox gap verify <file>.pdf` on the gateway. Changing a single byte makes verification fail. Every report prints the signing key's **fingerprint** (in "How to verify" and document control); export the public key with `sudo secbox gap pubkey > report-sign.pub` and publish it so recipients can check it — set `GAP_VERIFY_URL` to that page and the report tells readers where to find the key. Finalised reports are read-only; corrections create a **new version** with a change log, and old versions are kept.

| Command | Does |
|---|---|
| `gap pay` | Show the payment link to send a client (set with `GAP_PAY_URL`) |
| `gap stripe-key` / `gap poll` | Store the Stripe read-only key / check Stripe now (auto every 60s) |
| `gap add <client> --invoice <n> --email <addr> [--valid-days N]` | Create a paid client, issue the QR |
| `gap list` / `gap qr <client>` | List clients / re-show a client's QR, link and sheet |
| `gap review <client>` | Show answers and evidence levels |
| `gap mark <client> <target> <qid> <verified\|client-reported\|not-assessed> ["note"]` | Set an evidence level |
| `gap adjust <client> <target> <qid> <yes\|no\|unsure\|na>` | Change an answer (recorded) |
| `gap finalise <client>` / `gap send <client>` | Sign & lock the PDF / email it to the client |
| `gap verify <file.pdf>` | Check a report's signature |
| `gap pubkey` | Export the report-signing public key (publish it so recipients can verify) |
| `gap keep <client> yes` / `gap delete <client>` | Keep answers past retention / erase a client now |

**Security & privacy.** The form runs **unprivileged** (`secbox-gap`) under strict systemd sandboxing, bound only to the VPN interface, with CSRF protection, strict security headers, output escaping, and request-size and rate limits; it never touches WireGuard or the firewall. Each client's data lives in its own root-and-service-only folder; one client can never see another. A client's answers are deleted **90 days** after their report (`GAP_RETENTION_DAYS`, configurable; `gap keep` opts out) — the signed report and ledger are retained. **Everything stays on your gateway unless you set `GAP_EMAIL on`** (default `off`), which is the only thing that sends client drafts or reports off the server (via Resend). The signed PDF needs WeasyPrint and Pillow, installed by the installer and used only on your side, off the client-facing path.

Assessment data is kept in `/var/lib/secbox-gap/<client>/` (root and the sandboxed form user only).

---

## 11. Alerts: what they mean and what to do

| Alert | Meaning | What to do |
|---|---|---|
| **SSH login on …** / console login | Someone logged in | If it wasn't you: `sudo secbox ssh-vpn-only on`, check `sudo secbox events`, and check the Vultr account |
| **TAMPER ALERT – modified/new …** | A protected file, startup entry, SUID program or account changed unexpectedly | If you made the change: `sudo secbox seal`. If not, treat it as an intrusion: see below. |
| **CRITICAL: /etc/ld.so.preload** or **extra root (UID 0) account** | Classic rootkit or backdoor techniques | Treat as compromised: see below |
| **possible DNS tunnelling from …** | A device made many random-looking look-ups under one domain, a common way for malware to sneak data out | Check the device for malware. Block the domain with `sudo secbox block <domain>`, or cut the device off with `sudo secbox quarantine <device>` |
| **unknown VPN peer(s) … removed** | Someone injected a backdoor peer into the tunnel; it was removed | Investigate: `sudo secbox events`, `sudo secbox tamper-check` |
| **firewall rules were changed outside SecBox – restored** | The firewall was modified and has been restored | Investigate the cause, as above |
| **monitoring timer … re-enabled** | Someone switched off SecBox monitoring | Investigate |
| **SEALED JOURNAL VERIFICATION FAILED** | Log files were edited | Treat as compromised |
| **… was down – auto-restarted** / **DOWN (restart failed)** | A service failed | `sudo secbox selftest`, then `journalctl -u <service>` |
| **security updates pending Nh** | Updates are waiting longer than the Essential Eight 48-hour window | `sudo secbox update` |
| **OS SUPPORT: ends in N days** | The Ubuntu release is close to end of life | Take a Vultr snapshot, then `sudo do-release-upgrade` (or redeploy on the next LTS and restore) |
| **intrusion prevention events** | Suricata blocked or flagged traffic for a named device | `sudo secbox ips alerts`, `sudo secbox traffic <device>`; quarantine the device if unsure |
| **Upload anomaly** | A device sent much more data than usual | `sudo secbox traffic <device> 24`; `sudo secbox quarantine <device>` |
| **backup restore test FAILED** / **Backup: FAILED** | Backups aren't restorable | `sudo secbox backup`, then `sudo secbox backup-test` |
| **system programs modified** | Installed programs differ from Ubuntu's originals (debsums) | Check whether you installed anything manually; otherwise treat as compromised |
| **protected domain not blocked: …** (in the log / blocklist-update output) | A blocklist tried to block a name SecBox needs (Ubuntu updates, its DNS upstreams, rule and list sources, the phone-alert server). It was skipped on purpose, so a bad or poisoned list can't cut the server off. | Nothing. If a list keeps doing this, remove that source from `BLOCKLIST_EXTRA` |
| **… is bypassing SecBox DNS** | A device tried encrypted DNS (DoH) to a public resolver (*blocked*), its encrypted DNS got through (*leaked*), it resolves most names privately (*hidden look-ups*), or it sent lots of traffic with no look-ups through SecBox. Usually a browser's "secure DNS" setting or an antivirus feature such as Avast *Real Site*. | Turn off "Use secure DNS" / "DNS over HTTPS" in that device's browser (Chrome/Edge: Settings → Privacy → Security; Firefox: Settings → Privacy → DNS over HTTPS = Off). `sudo secbox doh-refresh` blocks newly seen provider addresses. |
| **possible browser hijacker on *device*** | That device tripped several adware/PUP (potentially-unwanted-program) signatures in an hour — a sign of a browser hijacker or fake-search redirector. SecBox blocked them. | On that device, remove unknown browser extensions and reset the default search engine, then apply the hardening pack: `sudo secbox lockdown <device>`. |
| **email reports FAILING** / **working again** | Resend refused or couldn't be reached / recovered | `sudo secbox email status`, `sudo secbox email test`. A refused key: create a new one and `sudo secbox email key` |
| **encrypted-DNS block list changed** | The daily refresh learned new addresses for DoH providers and blocked them | Nothing |
| **new vulnerabilities** | The weekly scan found new Critical or High findings on this server | `sudo secbox vulnscan report`, then fix: `sudo secbox vulnscan fix <id>` (add `--dry-run` first to see the change) |
| **SECURITY UPDATES OVERDUE / DUE SOON** (daily report) | A pending security update is close to its deadline (48 h if exploited) | `sudo secbox vulnscan fix --all-safe` or `sudo secbox update` |
| **vulnscan fixes applied** / **vulnscan fix FAILED (rolled back)** | A fix you started passed QA / broke a check and was undone automatically | If failed: read the alert's "Broken checks", then `sudo secbox selftest` |
| **vulnscan fix reverted** | A risky fix wasn't confirmed within 10 minutes, so it was undone | If you can still log in, re-run it and confirm with `sudo secbox vulnscan confirm` |
| **vulnerability scan failed** | The weekly scan didn't run | `sudo secbox vulnscan run`; if the data download fails, `sudo secbox vulnscan run --refresh` later |
| **blocklist update failed** | A list source didn't download; the previous list stays active | Usually temporary. `sudo secbox blocklist-update` shows which source failed. |

**If you believe the server is compromised:**
1. Quarantine nothing, delete nothing. First `sudo secbox ssh-vpn-only on`, and revoke devices you don't recognise (`sudo secbox remove …`).
2. Download evidence: `sudo secbox events`, `/var/log/audit/`, `/var/log/sudo.log`, and `journalctl --verify --verify-key=<your key>`.
3. Rotate secrets: device keys (re-add the devices), your SSH key, and the Vultr password.
4. The safest recovery is a **fresh server**: deploy, run the installer, and restore only the SecBox settings backup (section 13).

---

## 12. Updates, QA, vulnerability scan and email reports

Security patches install automatically every day. If one needs a reboot, it happens at `REBOOT_TIME` (default 17:30 UTC, which is 3:30 am in Brisbane).

For everything else, and monthly, use updates with QA:
```bash
sudo secbox update
```
1. **Self-test before**: about 50 PASS/FAIL checks across the services, VPN, firewall, DNS, leak protection, intrusion prevention, SSH, audit, AppArmor, self-protection, Essential Eight app control, vulnerability scanning and availability.
2. **Safety backup** of all settings and keys.
3. **Show the change** (the list of updates) and ask before applying it.
4. **Apply.**
5. **Self-test after.** Anything that passed before but fails now is reported as **QA FAILED**, with rollback steps and a phone alert. To roll back, choose *Restore* (settings) or restore a Vultr snapshot (packages).

Threat signatures (Suricata) and blocklists update weekly. The automatic schedule:

| When | What |
|---|---|
| Every 15 minutes | Health check: services, firewall, DNS, tamper detection, rogue VPN peers, watchdog, live SSH/kernel settings |
| Hourly | Upload & leak monitor, intrusion-prevention alert scan, browser-hijacker guard |
| Daily, about 5 am Brisbane | File integrity (AIDE), sealed-journal verification, encrypted backup, patch window and OS-support checks, inactive admins, **daily report** |
| Weekly, Monday about 2 am Brisbane | Blocklist refresh, threat-signature update, Lynis audit, **backup restore test**, **Essential Eight gateway report**, debsums program check |
| Weekly, with the weekly job | **Vulnerability scan** (phone alert for new Critical/High; full report emailed; safe fixes applied if auto-fix is on) |
| Daily | Automatic security patches; reboot at 3:30 am Brisbane only if needed |
| Daily, with the daily report | Encrypted-DNS provider addresses refreshed; enforced SafeSearch re-asserted and confirmed; security updates near their deadline flagged |

### Threat intelligence — always up to date (not AI)

SecBox has no machine-learning "self-learning"; what it does is **continuously pull curated, reputable cyber-security feeds** and apply them, so protection tracks the latest threats on its own. Nothing from a feed is ever executed as a command — feeds only add detection/blocking rules and blocked-domain lists.

```bash
sudo secbox threatintel          # every feed, its size, and when it last updated
sudo secbox ips sources          # the enabled intrusion-prevention rule sources
```

| Feed | Covers | Refreshes |
|---|---|---|
| Emerging Threats Open + abuse.ch (Feodo, SSL/JA3) + community rulesets | malware, C2, botnets, exploit kits, scanning (~65k rules) | weekly |
| StevenBlack + hagezi (Pro, Threat-Intel, DoH, native telemetry) | malicious/ad/tracker/telemetry domains (~395k) | weekly |
| Ubuntu OVAL (CVE/USN) + CISA Known-Exploited | vulnerabilities on *this* server | daily |
| Learned encrypted-DNS (DoH/DoT) provider addresses | apps bypassing the filter | daily |
| Ubuntu Security (apt) | OS patches | daily |

- **High-confidence feeds block; broader feeds only alert.** abuse.ch Feodo C2 is dropped; the noisier aggregated feeds (SSL/JA3, community lists, scan/traffic ID) raise alerts only, so wider coverage never silently blocks legitimate traffic.
- **A bad download can't break protection.** Each rule update is validated (`suricata -T`) before it goes live; if it fails, the previous ruleset is kept. If any source is unreachable, the last good copy of it is used.
- **You're told if learning stops.** If the rules, blocklist or vulnerability data ever go stale (no refresh in 10 days — i.e. an update silently failed), the daily report flags it and sends a phone alert with the one-line fix.
- Add your own rule sources with `BLOCKLIST_EXTRA`/`BLOCKLIST_URLS` (DNS) or `sudo suricata-update enable-source <name>` then `sudo secbox ips update`.

### Vulnerability scan (`secbox vulnscan`)

The vulnerability scan finds weaknesses on **this server only**: out-of-date or vulnerable software, risky settings, accounts, keys and file permissions. It **never scans, probes or connects to your devices or any other host.** Its only network use is:
- downloading Ubuntu's vulnerability data from `security-metadata.canonical.com` and CISA's list of actively exploited flaws from `www.cisa.gov`, at most once a day
- checking SSH on `127.0.0.1` (the server talking to itself)
- emailing reports, if you set that up

**A scan changes nothing.** Changes happen only when you run a fix or turn on auto-fix.

Panel → **Vulnerability scan** has everything below as menu items: run, view report, fix one, fix all safe, auto-fix on/off, history and export.

#### Quick start
```bash
sudo secbox vulnscan run                      # 1. scan (about 10 seconds)
sudo secbox vulnscan report                   # 2. read the findings, most severe first
sudo secbox vulnscan fix --all-safe --dry-run # 3. preview what can be fixed automatically
sudo secbox vulnscan fix --all-safe           # 4. fix it (asks once, tests before and after)
sudo secbox vulnscan autofix on               # 5. optional: do step 4 automatically every week
```

#### What it checks
| Area | Checks | Finding ids |
|---|---|---|
| **Vulnerable software** | Every installed package against Ubuntu's official CVE and USN data: CVE/USN id, Ubuntu priority, installed vs fixed version. On CISA's *Known Exploited* list = **Critical**. Flaws Ubuntu hasn't fixed yet are grouped, and High/Critical ones are listed one by one. | `CVE-…`, `NOFIX-…` |
| **Pending security updates** | How long each has waited, against the Essential Eight deadlines: **48 hours** if exploited, 14 days (high), 30 days (others). Also checked daily. | `PENDING-<package>` |
| **Kernel** | Reboot needed for an installed kernel; CPU flaws (Spectre-type) not mitigated; SecBox kernel settings that drifted from `/etc/sysctl.d/99-secbox.conf` | `KERNEL-REBOOT`, `CPU-…`, `SYSCTL-…` |
| **Services** | Anything listening on the internet besides SSH and the VPN; services still running old (deleted) library code after an update (`needrestart`) | `LISTEN-…`, `OUTDATED-LIB-…` |
| **SSH** | The effective SSH settings against SecBox's hardened baseline; weak algorithms found by `ssh-audit` | `SSH-…`, `SSH-ALG-…`, `SSH-AUDIT-…` |
| **Accounts and keys** | Extra UID 0 (root) accounts; empty passwords; admins inactive over 45 days; SSH keys not on SecBox's approved list; approved keys that lost their `from=` address restriction | `ACCOUNT-UID0-…`, `ACCOUNT-EMPTYPW-…`, `ACCOUNT-INACTIVE-…`, `KEY-UNKNOWN-…`, `KEY-RESTRICTION-…`, `KEYS-NO-APPROVED-LIST` |
| **Files** | World-writable files and folders outside `/tmp`-style folders; temp folders missing the sticky bit; SUID/SGID programs not in the tamper seal; weak permissions on keys, `/etc/secbox`, WireGuard and SSH files | `WORLD-WRITABLE-…`, `STICKY-…`, `SUID-…`, `PERM-…` |
| **Integrity** | Reuses the existing results instead of re-running them: debsums (changed system programs), AIDE (file changes), the tamper seal, Lynis warnings | `INTEGRITY-…`, `LYNIS-…`, `PRO-SECURITY-UPDATES` |
| **OS support** | Days until this Ubuntu release reaches end of life | `OS-EOL` |
| **SecBox itself** | Age of the IPS rules, blocklist, encrypted-DNS list, last backup, last restore test and the vulnerability data | `STALE-…` |
| **Bad data** | Vulnerability-data entries with unexpected characters are rejected and reported, never used | `FEED-REJECTED` |

#### Reading the report
```bash
sudo secbox vulnscan report            # full report in the terminal
sudo secbox vulnscan list              # one line per finding: id, severity, safe/risky/manual, title
sudo secbox status                     # one-line summary ("Vulnerabilities: 0 Critical, 1 High, ...")
```
Each finding looks like this:
```
[HIGH] Weak permissions on /root/.ssh   (NEW)
  id: PERM-/root/.ssh
  What it is:     /root/.ssh holds secrets or security settings, but its permissions are looser than SecBox expects.
  Why it matters: Anyone who can read keys or settings can impersonate the server, decrypt backups or log in.
  Evidence:
    - /root/.ssh: mode 750 owner root; expected at most 700, owner root
  How to fix:
    1. Fix it: sudo secbox vulnscan fix 'PERM-/root/.ssh'
    2. (by hand: sudo chmod 700 '/root/.ssh' && sudo chown root '/root/.ssh')
  Automatic fix:  yes — risky: confirmed on its own, 10-minute safety net
```
| Severity | Meaning | Act |
|---|---|---|
| **Critical** | Being exploited in the wild, or an exploited flaw's update is overdue | Today |
| **High** | Serious and fixable | Within days (the Essential Eight allows 2 weeks for high-priority patches) |
| **Medium** | Worth fixing, or needs someone else (e.g. Vultr for CPU microcode) | At the monthly check |
| **Low** | Minor or informational | When convenient |

Labels show the change since the previous scan: **(NEW)** and still open; the report also lists what was **fixed**. `sudo secbox vulnscan history` shows every scan (the last 90 are kept), with counts by severity and new/fixed numbers.

**Printable copy:**
```bash
sudo secbox vulnscan report --export
# Report saved: /home/secadmin/secbox-vulnscan-20261209-0400.html (+ .txt)
# On your computer:  scp secadmin@<server>:secbox-vulnscan-20261209-0400.html .
```
The HTML is A4 print-ready, like the Essential Eight report (open it in a browser and print or save as PDF). If email is set up, the export is emailed too.

#### Fixing findings
Fixes come **only from a fixed list built into SecBox**. Nothing from the downloaded data or the scan is ever run as a command, and every target is re-checked live just before fixing.

| Fix action | Used for | Safe or risky |
|---|---|---|
| Install security updates (`unattended-upgrade`, `-security` only) | `CVE-…`, `PENDING-…` | Safe, except kernel, libc, systemd, OpenSSH, WireGuard, nftables, sudo, PAM, DNS and similar core packages (risky) |
| Restore a SecBox kernel setting | `SYSCTL-…` | Safe; network settings are risky |
| Remove permissions (never adds any, except the sticky bit on `/tmp`, `/var/tmp`, `/dev/shm`) | `WORLD-WRITABLE-…`, `STICKY-…`, `PERM-…` | Safe; SSH folders and files are risky |
| Remove SUID/SGID | `SUID-…` (programs no package owns, or on the known-safe list: chfn, chsh, newgrp, gpasswd, expiry) | Safe |
| Restart a service running old code | `OUTDATED-LIB-…` | Safe; SSH, WireGuard, networking, firewall and DNS restarts are risky; some are never restarted |

Everything else (listeners, accounts, keys, CPU flaws, reboots, AIDE and tamper results) is **manual**: the report gives the exact steps.

```bash
sudo secbox vulnscan fix --all-safe --dry-run   # see exactly what would change; changes nothing
sudo secbox vulnscan fix --all-safe             # all SAFE fixes, one confirmation
sudo secbox vulnscan fix 'SYSCTL-kernel.dmesg_restrict'   # one finding (quote ids that contain / or *)
sudo secbox vulnscan fix --severity high        # High and Critical, asking for each one
```
Every fix runs the same QA flow as `secbox update`:
1. Show the planned change and ask.
2. Safety backup of all settings.
3. Self-test **before**.
4. Apply, recording how to undo each change.
5. Self-test **after**. If any check that passed before now fails, **everything is rolled back automatically** and you get a phone alert and email ("vulnscan fix FAILED (rolled back)").
6. On success: written to the audit log and sealed journal, the tamper seal is updated, and you get a phone alert and email listing what changed.

**Risky fixes** (anything that could lock you out: SSH, firewall, accounts, network settings, or needs a reboot) are never done in bulk and never automatically. Each one asks you to type `yes`. Setting and permission changes then start a **10-minute safety net**:
```
SAFETY NET: this change undoes itself in 10 minutes unless you confirm.
1. Open a NEW terminal and log in:  ssh secadmin@<server>
2. If that works, run:              sudo secbox vulnscan confirm <fix-id>
```
If you can't log in, do nothing: the change is undone automatically and you get a "vulnscan fix reverted" alert. `sudo secbox vulnscan confirm` with no id confirms everything waiting.

**Limit:** a package update can only be rolled back while apt still has the old package. For big updates, take a Vultr snapshot first.

#### Automatic fixing
```bash
sudo secbox vulnscan autofix on       # turn on (shows what it would fix right now)
sudo secbox vulnscan autofix status
sudo secbox vulnscan autofix off
```
When on, SecBox applies **safe fixes only**, with the full QA flow above:
- after the **weekly scan** (Monday about 2 am Brisbane)
- on any day the daily check finds a security update **near or past its deadline**

Risky and manual findings are never touched; they stay in the report and alerts for you. You get a phone alert and email for every automatic fix. The weekly email subject says how many were auto-fixed, and the "new vulnerabilities" alert leaves out what was already repaired.

**If an automatic fix breaks a check**, it is rolled back and auto-fix **pauses itself**. You get a "vulnerability auto-fix paused" alert, and the self-test shows a FAIL until you deal with it. Read the report and the alert's "Broken checks", fix the cause, then resume with `sudo secbox vulnscan autofix on`.

#### SSH keys SecBox recognises
Any SSH key not on the approved list is reported, because an unknown key is the classic way intruders keep access. The keys present at install time are approved automatically.
```bash
sudo secbox vulnscan keys                                         # every key, with its fingerprint and status
sudo secbox vulnscan keys approve SHA256:AbC...                   # approve a key you added
sudo secbox vulnscan keys approve SHA256:AbC... --from 127.0.0.1,::1   # approve, AND require its from= restriction
sudo secbox vulnscan keys remove SHA256:AbC...                    # un-approve (the key itself is not deleted)
```
With `--from`, the scan raises a finding if that key's `from="…"` restriction is ever removed from `authorized_keys`. The list is `/etc/secbox/approved-keys.txt`.

#### Schedule and alerts
| When | What |
|---|---|
| Weekly (with the weekly job) | Full scan; phone alert only for **new** Critical/High findings; full report emailed; auto-fix if on |
| Daily (with the daily report) | Vulnerability data refreshed; security updates near or past their deadline listed under **SECURITY UPDATES OVERDUE / DUE SOON**; a "Vulnerabilities:" summary line |
| Any time | `sudo secbox vulnscan run` (`--refresh` forces a new data download) |

Self-test checks: a scan in the last 8 days, vulnerability data under 3 days old, `ssh-audit` installed, auto-fix not paused.

#### Good to know
- **CPU flaws on a VPS** (`CPU-…`) can't be fixed inside the server: the fix is CPU microcode on Vultr's host. They are reported as Medium for your records.
- **"Flaws without a fix yet"** (`NOFIX-…`) are waiting on Ubuntu. Most are usually in `linux-firmware`, which a cloud server doesn't use; the report explains how to remove it safely if you want a shorter list.
- **After your own changes** (new package, edited config), the tamper and AIDE findings will show them. Review them, then run `sudo secbox seal` and `sudo secbox aide-accept`.

### Email reports (Resend)

SecBox can email its reports through [Resend](https://resend.com), in addition to phone alerts.

**Set up (once):**
1. Create a free Resend account. In *API Keys*, create a key with **Sending access** only.
2. On the server:
   ```bash
   sudo secbox set RESEND_TO you@example.com   # up to 5 addresses, comma-separated
   sudo secbox email key                       # paste the key; it isn't shown or logged
   sudo secbox email test                      # sends a test email
   sudo secbox email status                    # shows whether email is on and where it goes
   ```
3. Without your own domain, mail comes from `onboarding@resend.dev`, and Resend only delivers it to **your Resend account's own email address**. To send to anyone else, verify a domain in Resend, then run `sudo secbox set RESEND_FROM secbox@yourdomain.com`.

**What is emailed:**
- the daily report
- the weekly vulnerability scan (HTML in the body, HTML and text attached)
- the weekly Essential Eight gateway check
- any report you export (`vulnscan report --export`, `e8-assess report --export`)
- every vulnerability fix result, rollback and auto-fix pause
- an **encrypted backup** every week (offsite copy; see section 13)

**If email stops working**, you get one phone alert ("email reports FAILING"), one when it recovers, `sudo secbox email status` shows the last result, and the self-test shows a FAIL meanwhile. Reports still arrive as phone alerts.

**The key** is stored only in `/etc/secbox/resend.key` (root-only). It is passed to `curl` without appearing on the command line or in logs. To rotate it, create a new key in Resend, run `sudo secbox email key` again, then delete the old key in Resend. Sends are logged as `email sent: …` or `email FAILED: …` (`journalctl -t secbox | grep email`).

**Turn off:** `sudo rm /etc/secbox/resend.key` (and `sudo secbox seal`).

---

## 13. Backup and recovery

| Level | How |
|---|---|
| **Whole server** | Vultr Auto Backups / Snapshots. Restore from the Vultr dashboard. *(This is your offsite copy for the Essential Eight.)* |
| **SecBox config and keys** | An encrypted file in `/var/backups/secbox/` every day (AES-256, 14 kept, root-only), **restore-tested weekly** |
| **Offsite copy by email** | Every week (with email set up) the newest encrypted backup is emailed to you. `sudo secbox backup --email` sends one now. The passphrase is **never** in the email: keep it somewhere else (password manager). Turn off: `sudo secbox set BACKUP_EMAIL no` |
| **Download a copy** | `sudo secbox backup --export`, then `scp secadmin@IP:secbox-*.tar.gz.gpg .` |

**Restore settings on the same server:** panel → Updates, QA & backups → Restore, or:
```bash
sudo secbox backups                # list
sudo secbox restore                # newest (asks you to type RESTORE)
sudo secbox restore <file>
```
Restore is protected:
- It accepts only plain files and folders under the paths SecBox itself backs up (WireGuard, SecBox, DNS, firewall, SSH, fail2ban, audit and kernel settings). A backup containing anything else, such as files for `sudoers.d` or `cron.d`, symlinks or `..` paths, is refused.
- It backs up the current state first.
- It validates the SSH config before restarting SSH.
- It runs the self-test afterwards.

**Restore onto a new server** (from the emailed attachment or a downloaded copy):
```bash
gpg -d secbox-*.tar.gz.gpg | sudo tar -C / -xzf -    # asks for your backup passphrase
sudo bash secbox-install.sh                           # re-applies everything, keeps your keys
```
If the new server has a different IP, update `SERVER_ENDPOINT` in `/etc/secbox/secbox.env` and re-add the devices. Better still, use a **Vultr Reserved IP** so the address never changes.

---

## 14. Routine checklists

**Every day (automatic):** read the daily report on your phone (and email). If it doesn't arrive, check the server. Act on any **SECURITY UPDATES OVERDUE** or **DNS BYPASS** line.

**Every week (automatic, 2 minutes to read):** the vulnerability-scan email. Any Critical or High finding that auto-fix didn't handle: `sudo secbox vulnscan report`, then fix it.

**Monthly (about 20 minutes):**
- [ ] Panel → *Updates, QA & backups → Check & install updates*
- [ ] Panel → *Monitoring → Security events*: any login or change you don't recognise?
- [ ] Panel → *Device security review* for each device
- [ ] Panel → *Essential Eight assessment*: work the fix list, answer open questions, then **save this month's result** with a note
- [ ] `sudo secbox backup --export` and download it
- [ ] `sudo secbox vulnscan report`: work through the Medium findings; review AIDE/tamper findings and accept your own changes
- [ ] `sudo secbox vulnscan autofix status`: still on, not paused
- [ ] Added or changed an SSH key? `sudo secbox vulnscan keys approve SHA256:…`

**Every 6 months:**
- [ ] Test-restore business data from your backups (Essential Eight requirement), and record the date
- [ ] Review who has admin access everywhere, and remove anyone who has left
- [ ] Print the Essential Eight report for your records, insurer or adviser

**Yearly:**
- [ ] Check the Ubuntu release's support end (`sudo secbox e8` shows the days left), and plan any upgrade
- [ ] Rotate your SSH key and sudo password (then approve the new key: `sudo secbox vulnscan keys approve …`)
- [ ] Rotate the Resend API key (`sudo secbox email key`), and delete the old one in Resend

---

## 15. Troubleshooting & getting back in

| Problem | Fix |
|---|---|
| **Can't SSH in at all** | Use the **Vultr web console** (Vultr → your server → *View Console*) and log in as root with the password from the Vultr dashboard. Console logins are allowed, and send a phone alert. |
| **Locked out after `ssh-vpn-only on`** | Wait 10 minutes for the auto-revert, or use the console: `sudo secbox ssh-vpn-only off` |
| **Locked out after `mfa enable`** | Wait 10 minutes for the auto-revert, use an emergency scratch code, or use the console: `sudo secbox mfa disable` |
| **"Connection refused" on SSH from your own IP** | fail2ban banned you after failed logins. From the console: `sudo fail2ban-client set sshd unbanip YOUR_IP` (and `set recidive unbanip YOUR_IP`) |
| **VPN connects but there's no internet** | `sudo secbox selftest`. Check the device isn't quarantined (`sudo secbox status`), and that the Vultr Firewall Group allows UDP 443. |
| **A website or app is broken** | It may be blocked: `sudo secbox traffic <device> 1` shows blocks. Then `sudo secbox allow <domain>`. |
| **A program won't run from /tmp or my home folder** | That's application control (Essential Eight). Install software properly (apt), or run scripts with their interpreter (`bash script.sh`, `python3 x.py`). Package installs lift the restriction automatically while dpkg runs. |
| **`modprobe` fails: Operation not permitted** | The kernel module lock is active. Load the module at boot instead (add it to `MODLOCK_PRELOAD` or `/etc/modules-load.d/`), or `sudo secbox set MODULE_LOCK no` and reboot. |
| **TAMPER ALERT after my own change** | Review it with `sudo secbox tamper-check`, then `sudo secbox seal` |
| **The server can't resolve names** | SecBox's resolver (unbound) is down: `sudo systemctl restart unbound`. The health check also does this automatically. The original resolver config is in `/etc/resolv.conf.secbox-orig`. |
| **WireGuard won't start on port 443** (Ubuntu 26.x) | The installer adds `net_bind_service` to the `wg-quick` AppArmor profile. Re-run the installer, or check `/etc/apparmor.d/wg-quick` (original: `wg-quick.secbox-orig`). |
| **Install failed** | Read `/var/log/secbox-install.log`, fix the cause, and re-run (it is safe to re-run) |
| **Vulnerability auto-fix paused** | An automatic fix broke a check and was rolled back. Read `sudo secbox vulnscan report` and the alert's "Broken checks", fix the cause, then `sudo secbox vulnscan autofix on` |
| **A vulnscan fix "FAILED (rolled back)"** | Nothing changed. `sudo secbox selftest` shows which check broke; fix that first, then retry the fix |
| **"ROLLBACK INCOMPLETE"** after a fix | A package could not go back to its old version (no longer cached). Restore settings with `sudo secbox restore`, or the packages from a Vultr snapshot |
| **Locked out after a risky vulnscan fix** | Wait 10 minutes: unconfirmed setting and permission fixes undo themselves. Or use the Vultr console: `sudo secbox vulnscan revert <fix-id>` (ids in `/var/lib/secbox/vulnscan/fixes/`) |
| **Vulnerability data out of date** (`STALE-…feeds` / `FEED-CVE-UNAVAILABLE`) | `sudo secbox vulnscan run --refresh`. If it fails, check the server can reach `security-metadata.canonical.com` |
| **`SSH-AUDIT-FAILED`** | Usually SecBox's own SSH rate limit (6 new connections a minute). Run the scan again a minute later |
| **`KEY-UNKNOWN-…` for my own key** | `sudo secbox vulnscan keys`, then `sudo secbox vulnscan keys approve SHA256:…` |
| **No email arrives** | `sudo secbox email status`, `sudo secbox email test`, then `journalctl -t secbox \| grep email`. With `onboarding@resend.dev` Resend only delivers to your Resend account's address. Check spam |
| **A site breaks or Google results look strange** | Usually a browser's "secure DNS" setting fighting the block: turn it off (section 8) |
| **Self-test shows FAIL** | Each line names the protection. `sudo secbox health` auto-repairs most problems, and `journalctl -u <service>` shows details. |

---

## 16. Changing or undoing hardening

Every hardening step can be adjusted. Run the installer again after editing settings to re-apply them.

| Hardening | Change or undo |
|---|---|
| Kernel module lock | `sudo secbox set MODULE_LOCK no`, then reboot |
| SMTP block for devices | `sudo secbox set SMTP_BLOCK no` |
| DoH/DoT bypass blocking (all traffic to public resolvers) | `sudo secbox set DOH_BLOCK no` |
| Connection cap per device | `sudo secbox set CT_LIMIT_PER_DEVICE 8192` (256–65536) |
| DNS-rebinding protection | Remove the `private-address:` lines from `/etc/unbound/unbound.conf.d/secbox.conf`, then `sudo systemctl restart unbound` |
| SSH unfinished-login limit | Change `PerSourceMaxStartups` in `/etc/ssh/sshd_config.d/00-secbox.conf`, then `sudo systemctl reload ssh` |
| Apport crash reporter | `sudo sed -i 's/^enabled=0/enabled=1/' /etc/default/apport && sudo systemctl enable --now apport` (re-enables SUID core dumps) |
| Per-device DNS logging | `sudo secbox set DNS_LOGGING no` |
| Device isolation | `sudo secbox isolation off` (e.g. for casting or file sharing) |
| SSH open to the internet | `sudo secbox ssh-vpn-only off` |
| SSH MFA | `sudo secbox mfa disable` |
| noexec on /tmp, /var/tmp, /home | Remove the `bind,…,noexec` lines from `/etc/fstab` and `/etc/apt/apt.conf.d/50secbox-noexec`, then reboot |
| Server DNS through SecBox | `sudo cp /etc/resolv.conf.secbox-orig /etc/resolv.conf`, then `sudo secbox seal` |
| Disabled cloud login (`linuxuser`) | `sudo usermod -U -e '' -s /bin/bash linuxuser`, or set `LOCK_CLOUD_USERS=no` before installing |
| Classic sudo instead of sudo-rs (Ubuntu 25.10+) | `sudo update-alternatives --auto sudo` (loses the separate sudo log) |
| Compiler restriction | `sudo dpkg-statoverride --remove <path>` (see `dpkg-statoverride --list`) |
| Blocked kernel modules | Edit `/etc/modprobe.d/secbox-hardening.conf` |
| Privacy level | `sudo secbox privacy standard`, `strict` or `max` |
| Intrusion prevention | `sudo secbox ips ips`, `ids` or `off` |
| Automatic vulnerability fixing | `sudo secbox vulnscan autofix off` |
| A vulnerability fix | Setting and permission fixes: `sudo secbox vulnscan revert <fix-id>` (ids in `/var/lib/secbox/vulnscan/fixes/`). Packages: `sudo secbox restore` or a Vultr snapshot |
| Email reports | `sudo rm /etc/secbox/resend.key` |
| Learned DoH addresses | `sudo rm -r /var/lib/secbox/doh/learned* && sudo secbox firewall` (the fixed list stays); or `sudo secbox set DOH_BLOCK no` |

After any manual change, run `sudo secbox seal` so tamper detection accepts it.

---

## 17. Command reference

All commands run as `sudo secbox <command>`.

**Devices**
| Command | Does |
|---|---|
| `add <name>` | Add a device and show its QR code |
| `show <name>` / `qr <name> [--png]` / `export <name>` | Get a device's config again |
| `forget-key <name>` | Wipe the device's private key from the server after import |
| `remove <name>` | Revoke a device instantly |
| `list` | Devices, VPN IPs, last seen, traffic |

**Protection**
| Command | Does |
|---|---|
| `status` | Overview of every protection layer |
| `firewall` | Re-apply the firewall from settings |
| `ssh-vpn-only on\|confirm\|off` | Close SSH to the internet (10-minute safety net) |
| `isolation on\|off` | Block or allow devices talking to each other |
| `blocklist-update` | Refresh DNS blocklists now |
| `allow <domain>` / `block <domain>` | Never block / always block a domain |
| `privacy standard\|strict\|max` | Tracker and telemetry blocking level |
| `ips status\|alerts [hours]\|update\|ips\|ids\|off` | Intrusion prevention |
| `set <KEY> <value>` | `UPLOAD_ALERT_MB`, `UPLOAD_BASELINE_DAYS`, `CT_LIMIT_PER_DEVICE`, `AUTO_QUARANTINE`, `DOH_BLOCK`, `DNS_LOGGING`, `SAFESEARCH`, `YOUTUBE_RESTRICT`, `SMTP_BLOCK`, `MODULE_LOCK`, `VULN_AUTOFIX`, `BACKUP_EMAIL`, `DATA_RETENTION_DAYS`, `GAP_EMAIL`, `GAP_VERIFY_URL`, `GAP_PAY_URL`, `RESEND_TO`, `RESEND_FROM` |
| `forget <device>\|--all` | Delete stored activity for a device (or all devices) now |
| `purge-logs [--all]` | Wipe all connection/DNS logs now (`--all` also wipes the system journal) |
| `vulnscan run [--refresh]` | Scan this server (read-only); `--refresh` forces a new vulnerability-data download |
| `vulnscan report [--export]` / `vulnscan list` / `vulnscan history` | Read the findings; export A4 HTML + text to your home folder (and email); one line per finding; past scans |
| `vulnscan fix <id>` / `--all-safe` / `--severity S` `[--dry-run]` | Fix with QA and automatic rollback (see section 12) |
| `vulnscan confirm [fix-id]` | Keep a risky fix (otherwise it undoes itself after 10 minutes) |
| `vulnscan autofix on\|off\|status` | Automatic safe fixes after each weekly scan |
| `vulnscan keys [approve SHA256:… [--from LIST]\|remove SHA256:…]` | SSH keys the scan recognises |
| `email status\|key\|test` | Email reports through Resend: show state and last result, store the API key (hidden), send a test |
| `backup --email` | Email the newest encrypted backup now (offsite copy) |
| `doh-refresh` | Re-learn encrypted-DNS provider addresses and block them (runs daily) |
| `lockdown [device]` | Build a browser-hardening pack (SafeSearch, no browser DoH, extension & search-engine lock) for Windows/Mac; add `verify`, `windows` or `mac` for one part |

**Data flow**
| Command | Does |
|---|---|
| `traffic [device] [hours]` | What each device sends out, and to where |
| `quarantine <device>` / `release <device>` | Cut off or restore a device |
| `flowguard` | Run the upload/leak and DNS-tunnelling monitor now (hourly automatically) |

**Monitoring**
| Command | Does |
|---|---|
| `health` | Health check + self-protection (every 15 minutes automatically) |
| `daily` / `weekly` | Run the daily or weekly jobs now |
| `events` | Security events: logins, bans, sudo use, file changes |
| `audit` | Lynis hardening score |
| `aide-report` / `aide-accept` | File-integrity report / accept the current files |
| `test-alert` | Send a test phone alert |

**Self-protection**
| Command | Does |
|---|---|
| `tamper-check` | Check for tampering now |
| `seal` | Accept the current state as trusted |

**Essential Eight**
| Command | Does |
|---|---|
| `e8` | Essential Eight technical check of the gateway |
| `e8-assess score\|fixes\|save\|history\|report\|profile\|device\|questions\|answer\|answers` | Business assessment (see [10.2](#102-the-whole-business-the-essential-eight-assessment)) |
| `mfa enable [--new]\|confirm\|disable\|status` | SSH multi-factor authentication |
| `backup-test` | Prove the newest backup restores |

**QA, updates and recovery**
| Command | Does |
|---|---|
| `panel` | The control panel |
| `selftest` | Full QA self-test |
| `update [--yes]` | Updates with QA |
| `backup [--export]` / `backups` / `restore [file]` | Backups |
| `help` | Everything |

---

## 18. Settings reference

### Installer settings
Set these in the SETTINGS block at the top of `secbox-install.sh`, or as environment variables.

| Setting | Default | Meaning |
|---|---|---|
| `ADMIN_USER` | `secadmin` | Your login name |
| `SSH_PUBKEY` | *(empty)* | Your public key. If empty, the key selected at Vultr deploy is used. |
| `SSH_PORT` | `22` | Admin SSH port |
| `WG_PORT` | `443` | VPN port (UDP) |
| `FIRST_DEVICES` | *(empty)* | e.g. `"phone laptop"`, to pre-create profiles |
| `NTFY_TOPIC` / `NTFY_SERVER` | random / `https://ntfy.sh` | Phone alerts |
| `CLIENT_ISOLATION` | `yes` | Devices can't reach each other |
| `REBOOT_TIME` | `17:30` (UTC) | Auto-reboot time after kernel patches |
| `SERVER_ENDPOINT` | auto | Public IP or hostname devices connect to |
| `PRIVACY_LEVEL` | `auto` | `standard` / `strict` / `max` (auto = strict on 2 GB+) |
| `IPS_MODE` | `auto` | `ips` / `ids` / `off` (auto = ips on 2 GB+) |
| `UPLOAD_ALERT_MB` | `500` | Hourly upload alert threshold per device |
| `AUTO_QUARANTINE` | `no` | Cut off a device automatically on suspicious upload or DNS tunnelling |
| `CT_LIMIT_PER_DEVICE` | `4096` | Max open connections per device |
| `DOH_BLOCK` | `yes` | Block DNS-filter bypass: DoH/DoT/DoQ provider names are refused at DNS and their addresses (fixed list + learned daily by `doh-refresh`) blocked; attempts are alerted per device |
| `BACKUP_EMAIL` | `yes` | Email the encrypted backup weekly as an offsite copy (needs email set up) |
| `DATA_RETENTION_DAYS` | `1` | Days of per-device activity logs (connection, DNS and TLS-server-name logs) to keep before automatic deletion (1–90). Audit logs are separate. |
| `UPLOAD_BASELINE_DAYS` | `14` | Days of per-device hourly byte totals (upload/download only, **no destinations**) kept for the upload-anomaly baseline (1–90) |
| `VULN_AUTOFIX` | `off` | `safe` = apply safe vulnerability fixes automatically (same as `vulnscan autofix on`). There is no mode for risky fixes. |
| `RESEND_TO` / `RESEND_FROM` | *(empty)* / `onboarding@resend.dev` | Email reports: recipients (up to 5, comma-separated) and sender |
| `DNS_LOGGING` | `yes` | Record which services each device contacts |
| `SAFESEARCH` | `on` | Force SafeSearch/Restricted Mode at the DNS for every device (Google, Bing, YouTube, DuckDuckGo) |
| `YOUTUBE_RESTRICT` | `strict` | YouTube Restricted Mode level when `SAFESEARCH` is on (`strict` or `moderate`) |
| `BLOCKLIST_EXTRA` | *(empty)* | Extra blocklist URLs |
| `MODULE_LOCK` | `yes` | Lock kernel module loading after boot |
| `SMTP_BLOCK` | `yes` | Devices can't send mail directly on port 25 |
| `LOCK_CLOUD_USERS` | `yes` | Disable unused default cloud logins |
| `GAP_EMAIL` | `off` | `on` lets gap-assessment drafts/reports be emailed via Resend; `off` keeps all client data on the gateway |
| `GAP_VERIFY_URL` | *(empty)* | Public URL where you publish the report-signing key; printed in reports so recipients can verify |
| `GAP_PAY_URL` | *(empty)* | Payment link (e.g. Stripe) shown by `gap pay` to send a client before you create them |
| `GAP_RETENTION_DAYS` | `90` | Days after a report before a client's answers/evidence are auto-deleted (the signed report and ledger are kept) |

Live settings are kept in `/etc/secbox/secbox.env`. Change them with `sudo secbox set …` or the panel; re-running the installer keeps them.

---

## 19. Files and locations

| Path | What |
|---|---|
| `/usr/local/sbin/secbox`, `secbox-panel`, `secbox-e8`, `secbox-vulnscan` | The tools |
| `/etc/secbox/approved-keys.txt` | SSH keys the vulnerability scan recognises (with any required `from=`) |
| `/etc/secbox/resend.key` | Resend API key for email reports (root only) |
| `/etc/unbound/secbox-doh.conf`, `/var/lib/secbox/doh/` | Encrypted-DNS provider names refused; learned provider addresses |
| `/var/lib/secbox/vulnscan/` | Vulnerability data (`feeds/`), scan history (`history/`, last 90), fix and undo records (`fixes/`), `autofix-paused` (present while auto-fix is paused) |
| `/etc/secbox/secbox.env` | Settings |
| `/etc/secbox/clients/` | Device profiles |
| `/etc/secbox/backup.key`, `journal-verify.key` | Backup passphrase, log-seal verification key (root-only) |
| `/etc/wireguard/wg0.conf` | The VPN server |
| `/etc/nftables.conf` | Generated firewall (don't edit; use `secbox firewall`) |
| `/etc/unbound/` | Filtering DNS resolver and blocklist |
| `/var/lib/secbox/` | State: tamper seal, health, reports, per-device data, last logins |
| `/var/lib/secbox/e8/` | Essential Eight assessment answers, profile and history |
| `/var/backups/secbox/` | Encrypted backups |
| `/var/log/secbox-install.log` | Install log |
| `/var/log/sudo.log`, `/var/log/audit/` | Privileged-action logs |
| `/var/log/suricata/eve.json` | Intrusion-prevention events |

---

## 20. Testing

SecBox ships with an end-to-end test suite that runs against a live server:
```bash
sudo bash tests/run-e2e.sh
```
It creates two **simulated devices**: network namespaces running real WireGuard clients that connect to the public endpoint on UDP 443, exactly like phones. It then runs **155 checks** through the tunnels and removes everything afterwards:

- **VPN:** tunnel, exit IP, IPv6 inside the tunnel, pre-shared keys
- **DNS:** filtering (ads, Windows telemetry, threat intel), DNSSEC, Firefox/iCloud canaries, DoH hostnames
- **No bypass:** plain DNS, DoT and DoH bypass blocked, including browser DoH by name (`cloudflare-dns.com`) and straight to the provider's real address
- **Isolation:** device isolation, metadata and private-network blocking
- **Device controls:** quarantine and release, allow and block, SMTP blocked while 587 works
- **Suricata:** detection *and* blocking (a real trojan-signature request is dropped); alerts name the right device
- **Monitoring:** per-device monitoring, upload guard
- **Browser protection:** enforced SafeSearch through the tunnel (Google/Bing/YouTube/DuckDuckGo rewritten, Gmail untouched), the fake-store/scam list and adware-PUP blocking active, a simulated hijacker raises the per-device alert, and the browser lockdown pack builds with a valid Apple profile, CRLF registry policy and the managed-vs-standalone caveats
- **SSH:** password and root refused, weak ciphers and key exchange refused, post-quantum key exchange, fail2ban, `ssh-vpn-only` with auto-revert
- **Backups:** encrypted backups, restore test, **refusal of a malicious backup**
- **Simulated intruders:** planted SSH key, cron job, startup service, SUID shell, `ld.so.preload` hook. All are detected.
- **Automatic repair:** injected VPN peer removed, firewall hole closed, switched-off monitoring re-enabled
- **Hardening:** server DNS filtered, blocked modules, noexec everywhere, cron and compiler restrictions, disabled cloud login, console login alerts, sealed logs, module lock
- **Essential Eight:** app control, apt still working, `su` restriction, last-login tracking, backup restore test, a **real MFA login** with a live authenticator code (wrong code refused, key alone refused), auto-revert
- **Control panel:** the Essential Eight screens driven with scripted key presses (`tests/panel-e8-test.sh`)
- **Gap assessment** (`tests/gap-e2e.sh`, 35 checks): gives a paid client a real tunnel and proves the profile reaches **only** the form (internet, DNS, SSH and other devices all blocked), a wrong token and bad CSRF are refused, two clients can't read each other, script tags / path traversal / oversized bodies / request floods are escaped or rejected, a non-image upload is refused, and the report finalises to a **signed, read-only PDF** that verifies — until one byte is changed — with a complete traceability appendix quoting the official ASD wording, a client-reported item never renders as verified, the signing-key fingerprint is exported (`gap pubkey`) and printed in the report, and `gap send` is refused while `GAP_EMAIL` is off (client data stays on the gateway)
- **Vulnerability scan** (`tests/vulnscan-e2e.sh`, 88 checks): plants a world-writable file, a weakened kernel setting, a listening service, a SUID copy of `true` and a vulnerable test package (with a local "security" update), then checks each is detected, `--dry-run` changes nothing, a failed fix rolls back, `--all-safe` repairs everything that can be repaired, the re-scan is clean, SSH and the VPN still work, injected text in the vulnerability data can't run commands or markup, and reports reach a fake local email endpoint. It also runs **auto-fix** the way the weekly job does: safe fixes applied unattended, a risky SSH-permission fix left for the admin, alerts and email subject correct, a failing fix rolled back and auto-fix paused until resumed, and nothing changed while off. Phone alerts are kept in the log during the test, so none reach your phone. Uses fixture data only: nothing is downloaded or emailed. Its panel menu, including the auto-fix switch, is tested by `tests/panel-vulnscan-test.sh` (11 checks).

### Attack simulation

```bash
sudo bash tests/run-attacks.sh
```
Plays three attackers against the live gateway (**73 attacks**) and checks each one is stopped:

- **A compromised VPN device:** address spoofing inside the tunnel, port scan of the gateway, DNS-filter bypass (alternate ports, DoQ, HTTP/3, IPv6 DoH, browser DoH by name and by learned address), reaching metadata, multicast and reserved ranges, IPv6 spam, DNS flood, connection-table exhaustion, SSH flooding and pre-login slot hogging, DNS tunnelling, and a revoked device trying to stay connected
- **A malicious website:** DNS rebinding toward loopback, private ranges, `0.0.0.0` and the gateway
- **An outside attacker:** SSH brute force from an untrusted address (it must get banned), plus a check that only the VPN port and SSH listen on the internet
- **An intruder with the admin's login:** reading keys without sudo, password-less sudo, user namespaces, SUID core dumps, world-writable files, command injection via device names, domains and settings, and stopping unbound, fail2ban or Suricata (the health check must restart them)
- **A poisoned supply chain:** a blocklist that tries to block security updates or phone alerts, and tampered backups that drop files into `sudoers.d` or plant symlinks

Floods are small and go to TEST-NET addresses or the gateway itself; test bans are lifted and all temporary rules are removed afterwards. The DNS-tunnelling test sends one real phone alert.

Test devices are named `testa`/`testb` and removed at the end. The test briefly toggles quarantine, VPN-only SSH and MFA, and restores them. The MFA test needs `apt install oathtool sshpass`. SSH login tests use the admin key at `/root/secbox-key/id_ed25519` (override with `SECBOX_TEST_KEY=/path`). When SSH MFA is on, they answer the code prompt automatically from the admin's authenticator secret. If no key is present, they are skipped with a note.

---

## 21. Development

| File | Purpose |
|---|---|
| `src/install-template.sh` | Installer (with placeholders for the tools) |
| `src/secbox` | The `secbox` command |
| `src/secbox-panel` | The control panel (whiptail) |
| `src/secbox-e8` | The Essential Eight assessment engine |
| `src/secbox-vulnscan` | The vulnerability scanner (Python, read-only) |
| `src/build.sh` | Embeds the tools into the single-file `secbox-install.sh` |
| `tests/` | End-to-end, panel and attack-simulation tests |

After editing anything in `src/`:
```bash
cd src && bash build.sh          # regenerates ../secbox-install.sh and syntax-checks it
```

**Releasing** (maintainer only):
1. Bump `SECBOX_VERSION` in `src/install-template.sh`, run `bash src/build.sh`.
2. Run all tests on a live gateway: `sudo bash tests/run-e2e.sh` and `sudo bash tests/run-attacks.sh`. Everything must pass.
3. Merge to `main`, then create a GitHub release tagged `vX.Y.Z` from `main` with two assets: `secbox-install.sh` and `SHA256SUMS` (`sha256sum secbox-install.sh > SHA256SUMS`). The README's install command always fetches the latest release.
Then deploy to a test server, run the installer, and run `sudo bash tests/run-e2e.sh`.

Conventions:
- Every `secbox` command validates input.
- Commands that change protected files re-seal them.
- Use `has` instead of `grep -q` in pipelines (`set -o pipefail` + SIGPIPE).
- Every new protection gets a self-test line and an end-to-end test.
- Self-test comparisons use only the `[FAIL]` check lines (`st_fails`/`st_new_fails`), never the summary line, and re-test a newly failing check once before calling it broken.
- Firewall fingerprints use `nft -s` (no counters), so traffic never looks like tampering.
- Commands that take only flags call `opts_only "<allowed>" "$@"` first, so a typo (`--quite`) is an error, not silently ignored.
- New DoH providers go in `DOH_ZONES` (and `DOH_IP_HOSTS` if they publish addresses): DNS refusal, learned addresses and IPS server-name rules (`/etc/suricata/secbox-doh.rules`, sid 9200001+, priority 3) all come from that list.

### Ubuntu version notes
Ubuntu 25.10+ differs from 24.04 in ways the installer handles automatically:
- **sudo-rs** is the default sudo. SecBox switches to classic sudo for its audit log.
- A **wg-quick AppArmor profile** blocks ports below 1024. SecBox grants `net_bind_service` so the VPN can use 443.
- **aide-common** is no longer pulled in by `aide`.
- **OpenSSH 10** prints `sshd -T` keys in CamelCase.
- **apport** sets `fs.suid_dumpable=2` when it starts, overriding sysctl. SecBox disables it.
- **systemd 261** misreports forward-secure seals on rotated and per-user journal files. SecBox uses a single sealed system journal (`SplitMode=none`) and ignores only that known false positive.

---

## 22. Security model and honest limits

SecBox protects your **connection** and your **server**, and gives you a clear picture of your business's Essential Eight position. It does not replace security on each device. Keep doing these:

- **Keep every device updated** with automatic updates on (the device review and the Essential Eight assessment track this).
- **Disk encryption:** BitLocker on Windows, FileVault on Mac. Phones are encrypted when they have a passcode.
- **Antivirus/EDR:** Microsoft Defender is good on Windows.
- **A password manager and MFA** on every important account, especially email, banking and Vultr.
- **Phishing:** blocklists catch known-bad sites, not brand-new ones. Think before you click.
- **DNS-tunnelling detection is a heuristic.** Slow or low-volume tunnels can stay under the threshold, and DNS-filter bypass blocking covers *known* public resolvers, not every private DoH server on the internet. Suricata and the upload guard are the backstops.
- **The VPN server knows which sites your devices visit** (it has to, to route traffic). That's why it's *your* server.
- **Someone with full control of your Vultr account** can bypass everything on the server. Protect that account with 2FA.
- **Self-protection is tamper-*evident*, not tamper-*proof*.** A root attacker can eventually defeat any on-box check. SecBox makes that noisy (phone alerts, sealed logs, immutable audit rules) and removes the easy persistence routes. If the daily report stops, look.
- **The Essential Eight assessment is a self-assessment** based on your answers and SecBox's checks. It is not an independent audit or certification. Higher maturity levels (two and three) need additional controls (centrally managed application control, phishing-resistant MFA everywhere, privileged access management) that are beyond this tool.

No system is unbreakable. SecBox applies recognised hardening standards (CIS-style controls, Lynis auditing, the ACSC Essential Eight) and layers its defences so that one failure doesn't expose you.

Licence: see `LICENSE`.
