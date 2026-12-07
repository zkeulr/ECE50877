PART2_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

mkdir -p /etc/dbus-1/system.d
cp "$PART2_DIR/system/dbus/xyz.iinuwa.credentialsd.conf" /etc/dbus-1/system.d/xyz.iinuwa.credentialsd.conf 