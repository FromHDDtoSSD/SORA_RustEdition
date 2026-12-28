#!/bin/sh
# Native, 64-bit only. Uses Xcode Command Line Tools and macOS frameworks.
set -eu
cd "$(dirname "$0")"
case "$(uname -sm)" in
  "Darwin arm64"|"Darwin x86_64") ;;
  *) echo "Build on Apple Silicon or Intel macOS with Xcode Command Line Tools." >&2; exit 1 ;;
esac
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-12.0}"
cargo build --locked --release --no-default-features --features daemon,storage --bin soracoind --bin sora "$@"
cargo build --locked --release --no-default-features --features gui --bin sora-gui "$@"
bin="${CARGO_TARGET_DIR:-target}/release"
"$bin/sora" genesis
"$bin/sora" --testnet genesis
"$bin/soracoind" --help
otool -L "$bin/sora" "$bin/soracoind" "$bin/sora-gui"
sh bundle-macos.sh "$bin"
