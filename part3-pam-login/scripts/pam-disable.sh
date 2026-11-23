#!/bin/bash
# Removes the passkey line from sudo, login and gdm-password. Safe to run twice.
# shellcheck source=common.sh
source "$(dirname "$0")/common.sh"
need_root
for f in "${PAM_FILES[@]}"; do
  p="$PAM_DIR/$f"
  [ -f "$p" ] || continue
  if grep -qF "$LIB_DIR/credsd_pam.py" "$p"; then
    sed -i "\#$LIB_DIR/credsd_pam.py#d" "$p"
    say "$f: disabled"
  else
    say "$f: not enabled"
  fi
done
