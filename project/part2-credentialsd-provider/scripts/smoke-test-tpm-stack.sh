#!/usr/bin/env bash
# Check daemon health and the root-only TPM management interface.
set -euo pipefail

usage="Usage: sudo $0 USERNAME"
(( EUID == 0 )) || { printf 'Run as root: sudo %s\n' "$0" >&2; exit 1; }
[[ $# == 1 ]] || { printf '%s\n' "$usage" >&2; exit 2; }
id "$1" >/dev/null 2>&1 || { printf 'Unknown local account: %s\n' "$1" >&2; exit 1; }

for unit in credentialsd-tpm.service credsd-tty-ui.service credentialsd-system.service; do
  systemctl is-active --quiet "$unit" || { printf '%s is not active.\n' "$unit" >&2; exit 1; }
done

uid="$(id -u "$1")"
busctl --system call xyz.iinuwa.credentialsd.Credentials \
  /xyz/iinuwa/credentialsd/TpmManagement \
  xyz.iinuwa.credentialsd.TpmManagement1 SelfTest
busctl --system call xyz.iinuwa.credentialsd.Credentials \
  /xyz/iinuwa/credentialsd/TpmManagement \
  xyz.iinuwa.credentialsd.TpmManagement1 Status u "$uid"
