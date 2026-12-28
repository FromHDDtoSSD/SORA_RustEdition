#!/bin/sh
# Reproduce the December 2026 snapshot check from raw SORA blocks.
set -eu
umask 077
if [ "$#" -gt 2 ]; then
    echo "usage: $0 [DATADIR [ARCHIVE.zip | bootstrap.dat]]" >&2
    exit 2
fi
cdroot=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
bin="$cdroot/bin/linux-x86_64/soracoind"
if [ ! -x "$bin" ]; then
    bin="$cdroot/target/x86_64-unknown-linux-gnu/release/soracoind"
fi
if [ ! -x "$bin" ]; then
    bin="$cdroot/target/release/soracoind"
fi
if [ ! -x "$bin" ]; then
    echo "Build soracoind first (sh build-static-linux.sh)." >&2
    exit 1
fi
root=${1:-./sora-20261226}
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' INT TERM HUP
archive=${2:-"$tmp/bootstrap.zip"}
if [ "$#" -lt 2 ]; then
    curl --fail --location --proto '=https' --retry 2 \
        https://www.junkhdd.com/download/bootstrap.zip --output "$archive"
fi
check() {
    value=$(sha256sum <"$1")
    if [ "${value%% *}" != "$2" ]; then
        echo "SHA-256 mismatch for $1. Check the release date in MAINNET-VALIDATION.md." >&2
        exit 1
    fi
}
case "$archive" in
    *.zip)
        check "$archive" 84333aa70b07a5526f3f6de2cb454f9fa9c7367dbb27da595fc2018057a7fc77
        block="$tmp/bootstrap.dat"
        unzip -p "$archive" bootstrap.dat >"$block" ;;
    *) block="$archive" ;;
esac
check "$block" 1922387524daa11566da6d160c78c2bc249658470bf2d73872361d096e0fc8ba
tip=$("$bin" --offline --once --datadir "$root" --import "$block")
echo "$tip"
expected="Mainnet height=1414743 hash=e9ff342ea8a70bebf708722804b296d4904a62f706072b137f5a7fc8a4a12056"
if [ "$tip" != "$expected" ]; then
    echo "Expected $expected. Use a separate directory for this snapshot." >&2
    exit 1
fi
