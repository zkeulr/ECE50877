#!/bin/bash
# Build the system-bus credentialsd daemon from Part 2's existing checkout.
set -euo pipefail

PART2_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CREDSD_SRC="$PART2_DIR/src/credentialsd"
BUILD_DIR="$PART2_DIR/build"
VENV_DIR="$PART2_DIR/.venv"
PATCH="$PART2_DIR/patches/credentialsd-v0.4.0-system-bus.patch"
CREDSD_BIN="$BUILD_DIR/credentialsd-system"

say() { printf '[part2] %s\n' "$*"; }
die() { printf '[part2] ERROR: %s\n' "$*" >&2; exit 1; }

[ -f "$CREDSD_SRC/meson.build" ] || die "credentialsd source is missing at $CREDSD_SRC"
command -v cargo >/dev/null && command -v rustc >/dev/null ||
  die "Cargo and rustc must be available on PATH"

# Meson runs Rust commands from build/, outside the source toolchain file's scope.
if command -v rustup >/dev/null; then
  export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-1.97.1}"
fi

if [ ! -x "$VENV_DIR/bin/python" ]; then
  command -v python3 >/dev/null || die "Python 3 with venv support is required"
  python3 -m venv "$VENV_DIR"
fi
if [ ! -x "$VENV_DIR/bin/meson" ] || [ ! -x "$VENV_DIR/bin/ninja" ]; then
  "$VENV_DIR/bin/python" -m pip install 'meson>=1.5.0' ninja
fi
export PATH="$VENV_DIR/bin:$PATH"

if git -C "$CREDSD_SRC" apply --reverse --check "$PATCH" 2>/dev/null; then
  say "system-bus patch already applied"
else
  say "applying the system-bus patch"
  git -C "$CREDSD_SRC" apply "$PATCH"
fi

setup_args=()
if [ -f "$BUILD_DIR/meson-private/coredata.dat" ]; then
  setup_args+=(--reconfigure)
fi
meson setup "${setup_args[@]}" -Dprofile=development -Dfeature_daemon=enabled \
  -Dfeature_gui=disabled -Dfeature_demo_client=disabled -Dfeature_web_extension=disabled \
  "$BUILD_DIR" "$CREDSD_SRC"

say "building credentialsd"
ninja -C "$BUILD_DIR"
install -m 0755 "$BUILD_DIR/credentialsd/src/credentialsd" "$CREDSD_BIN"
say "built $CREDSD_BIN"
