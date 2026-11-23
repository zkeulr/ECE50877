# Shared settings for the Part 3 scripts. Source this file; do not run it.
# shellcheck disable=SC2034  # the settings below are used by the scripts that source this file
set -euo pipefail

PART3_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CREDSD_SRC="${CREDSD_SRC:-/opt/part3/credentialsd}"   # where credentialsd is cloned and built
CREDSD_TAG="v0.4.0"
RUST_VERSION="1.97.1"
PASSLESS_VERSION="0.27.3"
LIB_DIR="/usr/local/lib/credsd-pam"
REC_DIR="/etc/credsd-pam"
CREDSD_BIN="/usr/local/libexec/credentialsd-system"
PAM_DIR="${PAM_DIR:-/etc/pam.d}"                      # override only for tests
PAM_BACKUP_DIR="${PAM_BACKUP_DIR:-/root/part3-pam-backup}"  # not in /etc/pam.d: PAM reads every file there
PAM_FILES=(sudo login gdm-password)
PAM_LINE="auth  sufficient  pam_exec.so quiet type=auth log=/var/log/credsd-pam.log /usr/bin/python3 -I $LIB_DIR/credsd_pam.py"
SERVICES=(passless-system credsd-tty-ui credentialsd-system)

say()  { echo "[part3] $*"; }
die()  { echo "[part3] ERROR: $*" >&2; exit 1; }
need_root() { [ "$(id -u)" -eq 0 ] || die "run as root (sudo $0 ...)"; }
