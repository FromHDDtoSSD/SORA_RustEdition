#!/bin/sh
# Run from the verified standalone Linux release on Ubuntu with systemd.
set -eu
cd "$(dirname "$0")"
if [ "$(id -u)" != 0 ] || [ ! -d /run/systemd/system ]; then
    echo "Run as root on a Linux host with systemd." >&2
    exit 1
fi
[ "$(uname -m)" = x86_64 ] || { echo "Linux x86_64 required." >&2; exit 1; }
sha256sum --strict --check SHA256SUMS
if ! getent group sora-l2 >/dev/null; then groupadd --system sora-l2; fi
if ! getent passwd sora-l2 >/dev/null; then
    useradd --system --gid sora-l2 --no-create-home --home-dir /var/lib/sorachan-l2 --shell /usr/sbin/nologin sora-l2
fi
if [ "$(id -u sora-l2)" = 0 ] || [ "$(id -gn sora-l2)" != sora-l2 ] || [ "$(getent passwd sora-l2 | cut -d: -f7)" != /usr/sbin/nologin ]; then
    echo "Refusing to reuse an unrelated sora-l2 account." >&2
    exit 1
fi
base=/usr/local/lib/sorachan-l2
unit=sorachan-l2-seed
install -d -m 0755 "$base"
install -m 0755 soracoind "$base/soracoind.new"
mv -f "$base/soracoind.new" "$base/soracoind"
install -m 0644 "$unit.service" "/etc/systemd/system/$unit.service"
if [ ! -e "/etc/default/$unit" ]; then install -m 0644 "$unit.default" "/etc/default/$unit"; fi
systemctl daemon-reload
systemctl enable "$unit.service"
systemctl restart "$unit.service"
systemctl --no-pager status "$unit.service"
