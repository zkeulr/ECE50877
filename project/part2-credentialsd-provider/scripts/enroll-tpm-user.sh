#!/usr/bin/env bash
# Enroll an account manually through credentialsd, without a PAM hook.
set -euo pipefail

client=/usr/local/lib/credsd-pam/credsd_pam.py
usage="Usage: sudo $0 USERNAME"
(( EUID == 0 )) || { printf 'Run as root: sudo %s\n' "$0" >&2; exit 1; }
[[ $# == 1 ]] || { printf '%s\n' "$usage" >&2; exit 2; }
id "$1" >/dev/null 2>&1 || { printf 'Unknown local account: %s\n' "$1" >&2; exit 1; }
[[ -f "$client" ]] || { printf 'Manual client is missing; activate the TPM stack first.\n' >&2; exit 1; }
for unit in credentialsd-tpm.service credsd-tty-ui.service credentialsd-system.service; do
  systemctl is-active --quiet "$unit" || { printf '%s is not active.\n' "$unit" >&2; exit 1; }
done

printf 'Starting enrollment for %s. When the request is pending, press Ctrl+Alt+Delete to show the secure prompt.\n' "$1"
exec /usr/bin/python3 -I "$client" enroll "$1"
