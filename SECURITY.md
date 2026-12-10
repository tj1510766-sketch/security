# Security policy

SecBox is a security gateway, so flaws in it matter. Thank you for reporting them responsibly.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Use GitHub's private reporting instead: go to the **Security** tab of this repository and click
**Report a vulnerability** (https://github.com/tj1510766-sketch/security/security/advisories/new). Only the maintainer can see the report.

Include what you found, how to reproduce it, and the SecBox version (`sudo secbox status` or the
first lines of `/var/log/secbox-install.log`). You will get a reply as soon as possible; fixes are
released as a new version with a note in the release.

## Supported versions

Only the **latest release** gets security fixes. Update an installed server by downloading the
latest release and re-running the installer (keys, devices and settings are kept), or with
`sudo secbox update` for operating-system packages.

## Verifying a download

Every release has a `SHA256SUMS` file. Check the installer before running it:

```bash
sha256sum -c SHA256SUMS
```

Releases are published only from the maintainer's account (tj1510766-sketch). Don't run copies of
`secbox-install.sh` from anywhere else.
