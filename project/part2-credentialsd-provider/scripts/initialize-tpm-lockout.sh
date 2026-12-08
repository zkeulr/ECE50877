#!/usr/bin/env bash
# Initialize DA/lockout authorization only on a fresh TPM with no saved auth.
set -euo pipefail

part2_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
project_dir="$(dirname "$part2_dir")"
provisioner="$project_dir/part4-tpm-provisioning/tpm_provisioning.py"
state_dir=/var/lib/credentialsd-tpm
auth_file="$state_dir/lockout.auth"
usage="Usage: sudo $0 --initialize-fresh-device\nSet TPM2PYTSS_TCTI to the chosen TPM if it is not device:/dev/tpmrm0."

die() { printf '[tpm-lockout] ERROR: %s\n' "$*" >&2; exit 1; }
(( EUID == 0 )) || die "run as root: sudo $0 --initialize-fresh-device"
[[ $# == 1 && "$1" == --initialize-fresh-device ]] || die "$usage"
[[ -f "$provisioner" ]] || die "Part 4 TPM provisioner is missing"
[[ ! -e "$auth_file" && ! -L "$auth_file" ]] || die "$auth_file already exists; refusing to replace TPM lockout authorization"
/usr/bin/python3 -I -c 'import cryptography, tpm2_pytss' || die "system Python is missing cryptography or tpm2-pytss"

systemd-sysusers "$part2_dir/system/sysusers/credentialsd-tpm.conf"
getent group tss >/dev/null || die "the tss group is missing"
if [[ ! -e "$state_dir" ]]; then
  install -d -o credentialsd-tpm -g credentialsd-tpm -m 0700 "$state_dir"
fi
[[ -d "$state_dir" && ! -L "$state_dir" ]] || die "$state_dir is not a real directory"
state_owner="$(stat -c %U "$state_dir")"
[[ "$state_owner" == root || "$state_owner" == credentialsd-tpm ]] || die "$state_dir has unexpected ownership: $state_owner"
if [[ -n "$(find "$state_dir" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
  die "$state_dir is nonempty but has no lockout.auth; recover prior TPM state instead of initializing it"
fi
chown credentialsd-tpm:credentialsd-tpm "$state_dir"
chmod 0700 "$state_dir"

tcti="${TPM2PYTSS_TCTI:-device:/dev/tpmrm0}"
printf 'This initializes TPM-wide dictionary-attack policy using TCTI: %s\n' "$tcti"
printf 'If this TPM was configured by an older stack, locate and restore its existing lockout.auth instead.\n'
read -r -p 'Type INITIALIZE FRESH TPM to continue: ' answer
[[ "$answer" == 'INITIALIZE FRESH TPM' ]] || die "initialization cancelled"

runuser -u credentialsd-tpm -- env \
  STATE="$state_dir" TPM2PYTSS_TCTI="$tcti" \
  /usr/bin/python3 -I "$provisioner" configure-lockout

[[ -f "$auth_file" && ! -L "$auth_file" ]] || die "TPM setup returned without creating $auth_file"
[[ "$(stat -c %U "$auth_file")" == credentialsd-tpm ]] || die "$auth_file has unexpected ownership"
mode="$(stat -c %a "$auth_file")"
(( (8#$mode & 077) == 0 )) || die "$auth_file is not private"
printf '[tpm-lockout] TPM setup completed; now run activate-tpm-stack-no-pam.sh.\n'
