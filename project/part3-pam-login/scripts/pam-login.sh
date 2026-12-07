#!/bin/bash
# Manage the TPM passkey hook in Arch's TTY or GDM password PAM service.
set -euo pipefail

usage() {
  echo "Usage: $0 enable|disable|preview [login|gdm-password]"
}

die() {
  printf 'pam-login: %s\n' "$*" >&2
  exit 1
}

action=${1:-}
case "$action" in
  enable|disable|preview) ;;
  *) usage >&2; exit 2 ;;
esac

service=${2:-login}
case "$service" in
  login|gdm-password) ;;
  *) usage >&2; exit 2 ;;
esac
(( $# <= 2 )) || { usage >&2; exit 2; }

pam_dir=${PAM_DIR:-/etc/pam.d}
pam_vendor_dir=${PAM_VENDOR_DIR:-/usr/lib/pam.d}
login_file="$pam_dir/$service"
vendor_file="$pam_vendor_dir/$service"
source_file="$login_file"
backup_dir=${PAM_BACKUP_DIR:-/root/credsd-pam-backup}
helper=/usr/local/lib/credsd-pam/credsd_pam.py
start_marker='# BEGIN credentialsd TPM login'
end_marker='# END credentialsd TPM login'

if [[ ! -e "$login_file" && ! -L "$login_file" && "$service" == gdm-password ]]; then
  if [[ "$action" == disable ]]; then
    printf '%s already disabled\n' "$login_file"
    exit 0
  fi
  source_file="$vendor_file"
fi
[[ -f "$source_file" && ! -L "$source_file" ]] || die "expected a regular file at $source_file"

render() {
  awk -v action="$1" -v service="$service" -v start="$start_marker" -v end="$end_marker" -v helper="$helper" '
    function fail(message) {
      print "pam-login: " message > "/dev/stderr"
      failed = 1
      exit 1
    }
    $0 == start {
      if (inside || blocks++) fail("duplicate managed block")
      inside = 1
      next
    }
    $0 == end {
      if (!inside) fail("unexpected end of managed block")
      inside = 0
      next
    }
    inside { next }
    index($0, helper) && $0 !~ /^[[:space:]]*#/ {
      fail("found an existing unmanaged credentialsd hook")
    }
    $1 == "auth" && $2 == "requisite" && $3 == "pam_nologin.so" { nologin = 1 }
    $1 == "auth" && $2 == "include" && $3 == "system-local-login" && action == "enable" {
      if (inserted++ || (service == "login" && !nologin)) fail("could not locate a safe Arch auth insertion point")
      print start
      if (!nologin) print "auth       requisite    pam_nologin.so"
      print "auth       requisite    pam_shells.so"
      print "auth       requisite    pam_faillock.so preauth"
      print "auth       sufficient   pam_exec.so quiet seteuid type=auth log=/var/log/credsd-pam.log /usr/bin/python3 -I " helper
      print end
    }
    { print }
    END {
      if (failed) exit 1
      if (inside) fail("unterminated managed block")
      if (action == "enable" && !inserted) fail("could not locate Arch system-local-login auth include")
    }
  ' "$source_file"
}

if [[ "$action" == preview ]]; then
  render enable
  exit
fi

(( EUID == 0 )) || die "run $action as root"
if [[ "$action" == enable ]]; then
  [[ -f "$helper" ]] || die "install the credentialsd PAM helper first"
fi

staged=$(mktemp "$pam_dir/.credsd-$service.XXXXXX")
trap 'rm -f -- "$staged"' EXIT
cp --preserve=all -- "$source_file" "$staged"
render "$action" > "$staged"
if cmp -s -- "$login_file" "$staged"; then
  printf '%s already %sd\n' "$login_file" "$action"
  exit
fi

if [[ "$action" == enable ]]; then
  install -d -m 0700 "$backup_dir"
  if [[ ! -e "$backup_dir/$service.original" && ! -e "$backup_dir/$service.vendor" ]]; then
    if [[ "$source_file" == "$vendor_file" ]]; then
      cp --preserve=all -- "$source_file" "$backup_dir/$service.vendor"
    else
      cp --preserve=all -- "$source_file" "$backup_dir/$service.original"
    fi
  fi
elif [[ "$service" == gdm-password && -f "$backup_dir/$service.vendor" ]] &&
     { cmp -s -- "$staged" "$backup_dir/$service.vendor" || cmp -s -- "$staged" "$vendor_file"; }; then
  rm -- "$login_file"
  printf 'Removed %s. GDM uses the packaged PAM stack again.\n' "$login_file"
  exit
fi

mv -fT -- "$staged" "$login_file"
printf 'Updated %s (%s).\n' "$login_file" "$action"
