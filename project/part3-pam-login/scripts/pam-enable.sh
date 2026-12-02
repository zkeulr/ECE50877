#!/bin/bash
# Adds the passkey line to sudo, login and gdm-password, above "@include common-auth".
# The line is "sufficient": if the passkey fails, the normal password prompt follows.
# Makes a backup of each file the first time. Safe to run twice.
# shellcheck source=common.sh
source "$(dirname "$0")/common.sh"
need_root
for f in "${PAM_FILES[@]}"; do
  p="$PAM_DIR/$f"
  if [ ! -f "$p" ]; then say "skip $f (not present)"; continue; fi
  if grep -qF "$LIB_DIR/credsd_pam.py" "$p"; then say "$f: already enabled"; continue; fi
  grep -q '^@include common-auth' "$p" || die "$f has no '@include common-auth' line; add the line by hand"
  mkdir -p "$PAM_BACKUP_DIR"
  [ -f "$PAM_BACKUP_DIR/$f" ] || cp -p "$p" "$PAM_BACKUP_DIR/$f"
  sed -i "/^@include common-auth/i $PAM_LINE" "$p"
  grep -B1 '^@include common-auth' "$p" | head -1 | grep -qF "credsd_pam.py" || die "$f: check failed"
  say "$f: enabled (backup: $PAM_BACKUP_DIR/$f)"
done
