#!/bin/bash
# Install the Part 2 TPM login services on Arch without enabling PAM.
set -euo pipefail

part2_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
project_dir="$(dirname "$part2_dir")"
lib_dir=/usr/local/lib/credsd-tpm

if (( EUID != 0 )); then
  echo "Run this installer as root to install the system services." >&2
  exit 1
fi
if [[ ! -x "$part2_dir/build/credentialsd-system" ]]; then
  echo "Build credentialsd with scripts/build-credentialsd.sh first." >&2
  exit 1
fi
if ! /usr/bin/python3 -I -c 'import cryptography, dbus_next, tpm2_pytss' ||
   ! getent group tss >/dev/null ||
   [[ ! -r /usr/share/publicsuffix/public_suffix_list.dafsa && ! -r /usr/share/publicsuffix/public_suffix_list.dat ]]; then
  echo "Install Arch packages python-cryptography python-dbus-next python-tpm2-pytss publicsuffix-list first." >&2
  exit 1
fi

install -D -m 0755 "$part2_dir/build/credentialsd-system" /usr/local/libexec/credentialsd-system
install -D -m 0644 \
  "$part2_dir/src/credentialsd/doc/xyz.iinuwa.credentialsd.Credentials.xml" \
  /usr/local/share/credentialsd/xyz.iinuwa.credentialsd.Credentials.xml
install -d -m 0755 "$lib_dir" /etc/credentialsd
install -m 0644 "$part2_dir/src/credentialsd-tpm-backend/service.py" \
  "$project_dir/part4-tpm-provisioning/tpm_provisioning.py" \
  "$project_dir/part3-pam-login/ui-standin/credsd_tty_ui.py" "$lib_dir/"

install -D -m 0644 "$part2_dir/system/sysusers/credentialsd-tpm.conf" /etc/sysusers.d/credentialsd-tpm.conf
systemd-sysusers /etc/sysusers.d/credentialsd-tpm.conf
install -d -o credentialsd-tpm -g credentialsd-tpm -m 0700 /var/lib/credentialsd-tpm

for policy in xyz.iinuwa.credentialsd.conf xyz.iinuwa.credentialsd.Tpm.conf; do
  install -D -m 0644 "$part2_dir/system/dbus/$policy" "/etc/dbus-1/system.d/$policy"
done
for unit in credentialsd-system.service credentialsd-tpm.service credsd-tty-ui.service; do
  install -D -m 0644 "$part2_dir/system/systemd/$unit" "/etc/systemd/system/$unit"
done
systemctl daemon-reload
systemctl reload dbus.service
printf '%s\n' 'Services installed. Provision /var/lib/credentialsd-tpm before starting credentialsd-system.service.'
