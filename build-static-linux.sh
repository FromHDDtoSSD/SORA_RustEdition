#!/bin/sh
# A daemon with bundled SQLite + libsecp256k1 and a separate DB inspection CLI.
set -eu
cd "$(dirname "$0")"
command -v readelf >/dev/null
target=x86_64-unknown-linux-gnu
export RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+crt-static"
cargo build --locked --release --target "$target" --bin soracoind --no-default-features --features daemon,storage "$@"
cargo build --locked --release --target "$target" --bin sora --no-default-features --features rpc,storage "$@"
bin="${CARGO_TARGET_DIR:-target}/$target/release"
for exe in "$bin/sora" "$bin/soracoind"; do
    if readelf -d "$exe" | grep -q '(NEEDED)'; then
        echo "Unexpected dynamic dependency in $exe" >&2
        exit 1
    fi
done
"$bin/sora" genesis
"$bin/sora" --testnet genesis
"$bin/soracoind" --help
