# SorachanCoin Rust 4.4.17

```sh
cargo test --locked --all-features
cargo build --locked --release
cargo run --locked --release --bin sora-gui -- --testnet
```

```sh
sora genesis
sora --testnet genesis
sora check SMJ2EsMn4iEfrGr1c7hW9KnykTxwffDZkM
sora uri SMJ2EsMn4iEfrGr1c7hW9KnykTxwffDZkM 1.25 demo
sora qr request.svg SMJ2EsMn4iEfrGr1c7hW9KnykTxwffDZkM 1.25 demo
sora --testnet info
sora --testnet history
echo '[0]' | sora --testnet rpc getblockhash
```
