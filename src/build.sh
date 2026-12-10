#!/usr/bin/env bash
# Builds the single-file installer by embedding the secbox CLI.
set -euo pipefail
cd "$(dirname "$0")"
out=../secbox-install.sh
python3 - <<'PY'
tpl = open('install-template.sh').read()
cli = open('secbox').read().rstrip('\n')
panel = open('secbox-panel').read().rstrip('\n')
e8 = open('secbox-e8').read().rstrip('\n')
vs = open('secbox-vulnscan').read().rstrip('\n')
gapform = open('secbox-gapform').read().rstrip('\n')
stripe = open('secbox-gap-stripe').read().rstrip('\n')
assert tpl.count('__SECBOX_CLI__') == 1 and 'SECBOX_CLI_EOF' not in cli
assert tpl.count('__SECBOX_PANEL__') == 1 and 'SECBOX_PANEL_EOF' not in panel
assert tpl.count('__SECBOX_E8__') == 1 and 'SECBOX_E8_EOF' not in e8
assert tpl.count('__SECBOX_VULNSCAN__') == 1 and 'SECBOX_VULNSCAN_EOF' not in vs
assert tpl.count('__SECBOX_GAPFORM__') == 1 and 'SECBOX_GAPFORM_EOF' not in gapform
assert tpl.count('__SECBOX_GAP_STRIPE__') == 1 and 'SECBOX_GAP_STRIPE_EOF' not in stripe
open('../secbox-install.sh', 'w').write(tpl.replace('__SECBOX_CLI__', cli).replace('__SECBOX_PANEL__', panel).replace('__SECBOX_E8__', e8).replace('__SECBOX_VULNSCAN__', vs).replace('__SECBOX_GAPFORM__', gapform).replace('__SECBOX_GAP_STRIPE__', stripe))
PY
chmod +x "$out"
bash -n "$out" && echo "built $out"
