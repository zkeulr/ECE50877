#!/bin/bash
# Clones credentialsd v0.4.0, applies the system-bus patch, builds the debug
# build without the GUI, and installs the binary as /usr/local/libexec/credentialsd-system.
# shellcheck source=common.sh
source "$(dirname "$0")/common.sh"
need_root
# shellcheck disable=SC1091
[ -f /root/.cargo/env ] && . /root/.cargo/env
PATCH="$PART3_DIR/patches/credentialsd-v0.4.0-system-bus.patch"

if [ ! -d "$CREDSD_SRC/.git" ]; then
  say "cloning credentialsd $CREDSD_TAG into $CREDSD_SRC"
  mkdir -p "$(dirname "$CREDSD_SRC")"
  git clone --branch "$CREDSD_TAG" --depth 1 https://github.com/linux-credentials/credentialsd.git "$CREDSD_SRC"
fi
cd "$CREDSD_SRC"

if git apply --reverse --check "$PATCH" 2>/dev/null; then
  say "system-bus patch already applied"
else
  say "applying the system-bus patch"
  git apply "$PATCH"
fi
grep -q 'Builder::system()' credentialsd/src/gateway/dbus.rs || die "patch check failed"

if [ ! -d build ]; then
  meson setup -Dprofile=development -Dfeature_gui=disabled -Dfeature_demo_client=disabled \
    -Dfeature_web_extension=disabled build
fi
say "building (the first build takes several minutes)"
ninja -C build
install -D -o root -g root -m 0755 build/credentialsd/src/credentialsd "$CREDSD_BIN"
say "installed $CREDSD_BIN"
