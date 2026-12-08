#!/usr/bin/env bash
# Directly switch the installed Part 3 stack to the Part 2 TPM stack.
# This intentionally does not edit /etc/pam.d or enable a PAM hook.
set -euo pipefail

part2_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
project_dir="$(dirname "$part2_dir")"
part1_setup="$project_dir/part1-secure-credential-entry/scripts/setup.sh"
install_tpm="$part2_dir/scripts/install-tpm-services.sh"
binary="$part2_dir/build/credentialsd-system"
login_client_dir=/usr/local/lib/credsd-pam
login_records_dir=/etc/credsd-pam
state_dir=/var/lib/credentialsd-tpm
auth_file="$state_dir/lockout.auth"
units=(credentialsd-tpm.service credsd-tty-ui.service credentialsd-system.service)

die() { printf '[tpm-stack] ERROR: %s\n' "$*" >&2; exit 1; }
say() { printf '[tpm-stack] %s\n' "$*"; }

(( EUID == 0 )) || die "run as root: sudo $0"
[[ -x "$binary" ]] || die "new broker binary missing; first run scripts/build-credentialsd.sh as your normal user"
[[ -x "$install_tpm" && -x "$part1_setup" ]] || die "Part 1/2 setup scripts are missing"
command -v systemctl >/dev/null || die "systemd is required"
command -v systemd-sysusers >/dev/null || die "systemd-sysusers is required"

getent group tss >/dev/null || die "the tss group is missing; install the TPM runtime packages first"
[[ -d /etc/dbus-1/system.d ]] || die "the system D-Bus policy directory is missing"
[[ -c /dev/tty8 ]] || die "/dev/tty8 is unavailable; make the dedicated console available first"
for tty_unit in getty@tty8.service autovt@tty8.service; do
  if systemctl is-active --quiet "$tty_unit"; then
    die "$tty_unit is active; release tty8 before switching the prompt service"
  fi
done
if systemctl is-active --quiet ctrl-alt-del-trigger.service; then
  die "a secure-attention request is in progress; wait for it to finish before switching"
fi
[[ -d "$state_dir" && ! -L "$state_dir" ]] || die "TPM state directory is missing or unsafe: $state_dir"
[[ -f "$auth_file" && ! -L "$auth_file" ]] || die "TPM lockout state is not initialized; see scripts/initialize-tpm-lockout.sh"
mode="$(stat -c %a "$auth_file")"
(( (8#$mode & 077) == 0 )) || die "$auth_file must not be accessible to group or other users"

/usr/bin/python3 -I -c 'import cryptography, dbus_next, tpm2_pytss' || \
  die "system Python is missing cryptography, dbus-next, or tpm2-pytss"

say "This replaces the running credentialsd/UI services and disables passless-system."
say "PAM files are not edited; PAM login integration remains off."
read -r -p 'Type SWITCH to continue: ' answer
[[ "$answer" == SWITCH ]] || die "cutover cancelled"

systemd-sysusers "$part2_dir/system/sysusers/credentialsd-tpm.conf"
state_owner="$(stat -c %U "$state_dir")"
auth_owner="$(stat -c %U "$auth_file")"
[[ "$state_owner" == root || "$state_owner" == credentialsd-tpm ]] || die "$state_dir has unexpected ownership: $state_owner"
[[ "$auth_owner" == root || "$auth_owner" == credentialsd-tpm ]] || die "$auth_file has unexpected ownership: $auth_owner"

say "stopping the previous services"
systemctl stop "${units[@]}" 2>/dev/null || true
systemctl disable passless-system.service 2>/dev/null || true
systemctl stop passless-system.service 2>/dev/null || true

say "installing the new TPM broker and private TPM service"
"$install_tpm"
chown credentialsd-tpm:credentialsd-tpm "$auth_file"
chmod 0600 "$auth_file"

# Install the root-only enrollment/check client, but do not add a PAM rule.
install -d -o root -g root -m 0755 "$login_client_dir" "$login_records_dir"
install -o root -g root -m 0644 \
  "$project_dir/part3-pam-login/pam-helper/credsd_pam.py" \
  "$part2_dir/src/credentialsd/demo_client/util.py" \
  "$part2_dir/src/credentialsd/demo_client/webauthn.py" \
  "$part2_dir/src/credentialsd/demo_client/cbor.py" \
  "$login_client_dir/"
/usr/bin/python3 -I -c \
  "import sys; sys.path.insert(0, '$login_client_dir'); import credsd_pam" || \
  die "the manual enrollment client could not load its Python dependencies"

say "installing the dedicated secure TTY prompt (no PAM changes)"
"$part1_setup"

say "enabling and starting the new stack"
systemctl enable "${units[@]}"
systemctl restart credentialsd-tpm.service credsd-tty-ui.service credentialsd-system.service

for unit in "${units[@]}"; do
  systemctl is-active --quiet "$unit" || die "$unit failed; inspect journalctl -u $unit -b"
done

self_test="$(busctl --system call xyz.iinuwa.credentialsd.Credentials \
  /xyz/iinuwa/credentialsd/TpmManagement \
  xyz.iinuwa.credentialsd.TpmManagement1 SelfTest)"
[[ "$self_test" == 'b true' ]] || die "the broker-to-TPM provider self-test failed: $self_test"

say "new TPM stack is active; PAM remains unchanged"
say "broker-to-TPM self-test: $self_test"
say "check status with: systemctl --no-pager --full status ${units[*]}"
say "check logs with: journalctl -b -u credentialsd-tpm -u credsd-tty-ui -u credentialsd-system"
