#!/bin/bash
# Registers a passkey for one user and writes /etc/credsd-pam/<user>.json.
# Switches to tty8 for the approval; the prompt switches back by itself.
# shellcheck source=common.sh
source "$(dirname "$0")/common.sh"
need_root
user="${1:-}"
[ -n "$user" ] || die "usage: $0 <user>"
id "$user" >/dev/null 2>&1 || die "no such user: $user"
for s in "${SERVICES[@]}"; do systemctl is-active --quiet "$s" || die "$s is not running; run install.sh"; done

out=$(mktemp)
python3 -I "$LIB_DIR/credsd_pam.py" enroll "$user" >"$out" 2>&1 &
pid=$!
sleep 1
say "switching to tty8: press Enter there to approve"
chvt 8 || say "could not switch; press Ctrl+Alt+F8 yourself"
status=0; wait "$pid" || status=$?
cat "$out"; rm -f "$out"
[ "$status" -eq 0 ] || die "enrollment failed (see the output above)"
