#!/bin/bash
# Replace Part 2's root TTY UI with the Step 1 prompt and secure-attention trigger.
set -euo pipefail

part1_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lib_dir=/usr/local/libexec/credsd-step1
unit_dir=/etc/systemd/system
ui_unit=credsd-tty-ui.service
broker_unit=credentialsd-system.service

die() {
  printf 'step1 setup: %s\n' "$*" >&2
  exit 1
}

(( EUID == 0 )) || die "run this installer as root"
[[ -f "$unit_dir/$ui_unit" && -f "$unit_dir/$broker_unit" ]] ||
  die "install the Part 2 services first"
getent passwd credentialsd-broker >/dev/null || die "install the Part 2 broker account first"
/usr/bin/python3 -I -c 'import dbus_next' || die "install the system python-dbus-next package"

tty_units=(getty@tty8.service autovt@tty8.service)
if systemctl is-active --quiet "${tty_units[@]}"; then
  die "tty8 already has an active getty; release it before installing the secure prompt"
fi
if systemctl is-active --quiet ctrl-alt-del-trigger.service; then
  die "wait for the current secure-attention request to finish"
fi

ui_was_active=0
broker_was_active=0
if systemctl is-active --quiet "$ui_unit"; then ui_was_active=1; fi
if systemctl is-active --quiet "$broker_unit"; then broker_was_active=1; fi

sources=(
  prompt.py
  tty-switcher.py
  sysusers/credentialsd-prompt.conf
  dbus/xyz.iinuwa.credentialsd.conf
  systemd/credsd-tty-ui.service.d/50-secure-prompt.conf
  systemd/ctrl-alt-del-trigger.service
  systemd/system.conf.d/90-credsd-secure-attention.conf
)
destinations=(
  "$lib_dir/prompt.py"
  "$lib_dir/tty-switcher.py"
  /etc/sysusers.d/credentialsd-prompt.conf
  /etc/dbus-1/system.d/xyz.iinuwa.credentialsd.conf
  "$unit_dir/credsd-tty-ui.service.d/50-secure-prompt.conf"
  "$unit_dir/ctrl-alt-del-trigger.service"
  /etc/systemd/system.conf.d/90-credsd-secure-attention.conf
)

backup="$(mktemp -d /var/lib/credsd-step1-backup.XXXXXX)"
target="$unit_dir/ctrl-alt-del.target"
saved_paths=("${destinations[@]}" "$target" "$unit_dir/${tty_units[0]}" "$unit_dir/${tty_units[1]}")
for path in "${saved_paths[@]}"; do
  if [[ -e "$path" || -L "$path" ]]; then
    cp -a --parents -- "$path" "$backup"
  fi
done
printf 'Previous files backed up in %s\n' "$backup"

rollback() {
  local status=$1 path
  trap - EXIT
  set +e
  printf 'step1 setup: restoring the prior configuration from %s\n' "$backup" >&2
  for path in "${saved_paths[@]}"; do
    if [[ -e "$backup$path" || -L "$backup$path" ]]; then
      cp -a --remove-destination -- "$backup$path" "$path"
    else
      rm -f -- "$path"
    fi
  done
  systemctl daemon-reload
  systemctl reload dbus.service
  if (( broker_was_active )); then
    systemctl restart "$ui_unit" "$broker_unit"
  elif (( ui_was_active )); then
    systemctl restart "$ui_unit"
  else
    systemctl stop "$ui_unit"
  fi
  exit "$status"
}
trap 'status=$?; if (( status != 0 )); then rollback "$status"; fi' EXIT

# Replace destinations by rename so an existing symlink is replaced rather than followed.
install_file() {
  local source=$1 destination=$2 temporary
  install -d -m 0755 -- "$(dirname "$destination")"
  temporary="$(mktemp "${destination}.XXXXXX")"
  install -o root -g root -m 0644 -- "$part1_dir/$source" "$temporary"
  mv -fT -- "$temporary" "$destination"
}

# Verify the UI owns its name before replacing the system's hotkey target.
for index in "${!sources[@]}"; do
  install_file "${sources[index]}" "${destinations[index]}"
done
systemd-sysusers /etc/sysusers.d/credentialsd-prompt.conf
systemctl --no-reload mask "${tty_units[@]}"
systemctl daemon-reload
systemctl reload dbus.service

if (( broker_was_active )); then
  systemctl restart "$ui_unit" "$broker_unit"
else
  systemctl restart "$ui_unit"
fi
systemctl is-active --quiet "$ui_unit"
owner_uid="$(busctl --system call org.freedesktop.DBus /org/freedesktop/DBus \
  org.freedesktop.DBus GetConnectionUnixUser s xyz.iinuwa.credentialsd.UiControl)"
[[ "$owner_uid" == "u $(id -u credentialsd-prompt)" ]] || {
  printf 'step1 setup: the new prompt account does not own the UI name\n' >&2
  rollback 1
}

install_file systemd/ctrl-alt-del.target "$target"
systemctl daemon-reload
trap - EXIT
printf 'Step 1 active. Ctrl+Alt+Del now reveals a pending credentialsd request on tty8.\n'
