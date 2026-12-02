#!/bin/bash
# Removes the Part 3 setup: PAM lines, services, bus policy, installed files.
# Keeps the passkey records and passless's keys unless --purge is given.
# shellcheck source=common.sh
source "$(dirname "$0")/common.sh"
need_root
"$(dirname "$0")/pam-disable.sh"
systemctl disable --now "${SERVICES[@]}" 2>/dev/null || true
for s in "${SERVICES[@]}"; do rm -f "/etc/systemd/system/$s.service"; done
rm -f /etc/dbus-1/system.d/xyz.iinuwa.credentialsd.conf "$CREDSD_BIN"
rm -rf "$LIB_DIR"
systemctl daemon-reload
systemctl reload dbus
if [ "${1:-}" = "--purge" ]; then
  rm -rf "$REC_DIR" /root/.local/share/passless
  say "removed records and passless keys"
fi
say "uninstalled (the credentialsd source in $CREDSD_SRC is kept)"
