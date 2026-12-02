#!/bin/bash
# Copies the Part 3 files to their places (root-owned), then enables and starts
# the three services. They also start at every boot. Does not change PAM.
# shellcheck source=common.sh
source "$(dirname "$0")/common.sh"
need_root
[ -x "$CREDSD_BIN" ] || die "$CREDSD_BIN not found; run build-credentialsd.sh first"
[ -x /usr/local/bin/passless ] || die "passless not found; run install-deps.sh first"
[ -f "$CREDSD_SRC/demo_client/webauthn.py" ] || die "$CREDSD_SRC/demo_client not found; run build-credentialsd.sh first"

say "installing files"
install -d -o root -g root -m 0755 "$LIB_DIR" "$REC_DIR"
install -o root -g root -m 0644 "$PART3_DIR/pam-helper/credsd_pam.py" "$PART3_DIR/ui-standin/credsd_tty_ui.py" "$LIB_DIR/"
install -o root -g root -m 0644 "$CREDSD_SRC"/demo_client/{util.py,webauthn.py,cbor.py} "$LIB_DIR/"
install -o root -g root -m 0644 "$PART3_DIR/system/dbus/xyz.iinuwa.credentialsd.conf" /etc/dbus-1/system.d/
for s in "${SERVICES[@]}"; do
  install -o root -g root -m 0644 "$PART3_DIR/system/systemd/$s.service" /etc/systemd/system/
done

python3 -I -c "import sys; sys.path.insert(0, '$LIB_DIR'); import webauthn, util, cbor" || die "Python modules do not load"

say "starting services"
systemctl reload dbus
systemctl daemon-reload
systemctl enable "${SERVICES[@]}"
systemctl restart "${SERVICES[@]}"
sleep 2
for s in "${SERVICES[@]}"; do
  systemctl is-active --quiet "$s" || die "$s is not running; see: journalctl -u $s -b"
done
say "all services running. Next: enroll.sh <user>"
