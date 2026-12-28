#!/bin/sh
# Package the two native executables together for Finder. No shell launcher.
set -eu
bin=${1:?directory with the release executables required}
app="$bin/SorachanCoin.app/Contents"
mkdir -p "$app/MacOS" "$app/Resources"
cp "$(dirname "$0")/resources/SorachanCoin.icns" "$app/Resources/"
cp "$(dirname "$0")/macos/Info.plist" "$app/"
cp "$bin/soracoind" "$bin/sora-gui" "$app/MacOS/"
chmod 755 "$app/MacOS/soracoind" "$app/MacOS/sora-gui"
