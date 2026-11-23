#!/bin/bash
# Installs the system packages, Rust and passless (the software key).
# shellcheck source=common.sh
source "$(dirname "$0")/common.sh"
need_root

say "installing system packages"
apt-get update
apt-get install -y \
  git curl ca-certificates build-essential pkg-config clang libclang-dev cmake meson ninja-build \
  libdbus-1-dev libnfc-dev libpcsclite-dev libssl-dev libudev-dev systemd-dev zlib1g-dev \
  python3 python3-dbus-next python3-cryptography python3-typing-extensions

meson_v=$(meson --version)
[ "$(printf '%s\n' 1.5.0 "$meson_v" | sort -V | head -1)" = 1.5.0 ] || die "meson $meson_v is older than 1.5.0"

if ! command -v rustup >/dev/null && [ ! -x /root/.cargo/bin/rustup ]; then
  say "installing rustup"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi
# shellcheck disable=SC1091
. /root/.cargo/env
say "installing Rust $RUST_VERSION"
rustup toolchain install "$RUST_VERSION" --profile minimal

if /usr/local/bin/passless --version 2>/dev/null | grep -q "$PASSLESS_VERSION"; then
  say "passless $PASSLESS_VERSION already installed"
else
  say "installing passless $PASSLESS_VERSION (takes a few minutes)"
  cargo install passless-rs --version "$PASSLESS_VERSION" --locked --root /usr/local
fi
say "done"
