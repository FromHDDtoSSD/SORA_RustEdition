# 使用済み Lamport 鍵と署名済み自己送金の復元

**新しい取引に使える署名権限は復元されません。** ある出力を支払った署名では、別の出力を追加で支払えません。新しい署名を作らず全額を移せるのは、全対象をすでに承認した有効な自己送金が残り、入力が今も未使用の場合に限られます。全額とは既知の対象出力の合計から署名時の手数料を引いた額です。

| 状況 | 0.9.0 の動作 |
| --- | --- |
| 未使用の共有鍵 | [一括移行の見積もり](QAI-BATCH.md)。新規 SQM1 の署名は有効な分岐のみ |
| 全出力を含む署名済み SQM1 と、移行先 v4 の鍵を持つ | 対象、全署名、手数料、鍵、分岐を再検証し、確認後に同じバイト列を送信待ちへ |
| 従来形式の署名済み自己送金 | [従来の条件](QAI-MIGRATION.md) を満たす場合のみ元の取引を再送。残りを追加できない |
| 別の取引で使用、署名後の追加入金、履歴の競合、鍵の欠損 | 新しい移行取引を作れない。既知の使用記録は保持し、対象外の残高は保留 |

**SQM1 は公開メインネット・公開テストネットとも未有効です。** 同梱の隔離テスト分岐でのみ実行できます。C++ と Rust の既存の検証規則は共通で、今回の復元は Rust ウォレット側の変更です。分岐が将来有効になっても、過去に別の取引に使った鍵で新規署名できるようにはなりません。

## バックアップを検査する

1. 全ノードを止め、各コピーを保存します。通常は一番新しい健全な Rust 版の `backupwallet` を復元し、送信待ちと着金を確認するのが先です。既存の送信待ちはオンライン時に送信される可能性があります。署名する前の状態に巻き戻して再署名してはいけません。
2. 署名履歴が欠けた移行済みウォレットを補う場合、履歴のあるバックアップを別ファイルに置きます。Rust 版は同一ウォレットの `backupwallet` 出力を使ってください。C++ 版は停止中に取得した同じ HD ルートの `wallet.dat` または `walletsql.dat` を使用します。作業対象を含め、信頼できる手元のコピーに限定します。
3. 以下は隔離試験用の例です。`./restore` は移行済み Rust ウォレットを置いたデータディレクトリ、`./history.sqlite` は別のバックアップです。使用済みの鍵を共有する旧アドレスがすべて取り込まれていることを確認してください。チェーン未同期、未発見のアドレス、他のコピーでの署名までは検出できません。

```sh
B=./bin/linux-x86_64
C=./restore/testnet/SorachanCoin.conf
python3 import-wallet.py --testnet --history --datadir ./restore ./history.sqlite
"$B/soracoind" --testnet --offline --datadir ./restore --reindex
```

`--history` はデーモンの `--offline --once --load-qai-history FILE` を使用します。Rust 版はジェネシス、HD 公開鍵、ウォレットの salt と照合データが一致するファイルを受け付けます。同じ C++ バックアップを別々に取り込んだウォレットは一致しません。履歴から鍵や残高を上書きせず、署名の使用記録を追加し、該当する候補だけを暗号化して格納します。壊れた入力で処理が失敗した場合、使用履歴が完全とは判断せず、新規署名を中止してください。

`signed_v4_staged` は新規に保存した候補数です。候補の存在だけで送金は行いません。読み取る Rust 版の使用記録と取引はそれぞれ 100,000 件まで、移行候補の合計は 128 MiB までです。処理が完了したら別の端末で次を実行します。

```sh
B=./bin/linux-x86_64
C=./restore/testnet/SorachanCoin.conf
"$B/sora" --testnet qai-migration "$C"
printf '[]' | "$B/sora" --testnet rpc listpending "$C"
python3 wallet.py --testnet --datadir ./restore unlock
```

`signed_candidates` の取引 ID を使います。資金を受け取った元の ID とは異なります。`next_offset` がある場合は `listqaimigration` RPC で次のページを確認してください。`key_used` は新規署名が禁止されている状態です。

```sh
SIGNED_ID=ここに署名済み取引の64桁のIDを入れる
"$B/sora" --testnet migrate-qai "$SIGNED_ID" signed "$C"
```

`mode=relay_exact`、`lamport_signatures=0`、署名済み一括取引なら `signed_batch=true`、`full_coverage=true`、`remaining_outputs=0` を確認してください。`full_coverage` が表すのは、現在のチェーンと取り込み済みアドレスから確認できる範囲です。移行先、手数料、着金額、全入力も照合します。v3 の暗号文が公開される場合もあります。

空欄で中止します。確定するときだけ、端末が示す `RELAY-EXACT` または `RELAY-EXACT-PUBLISH-V3` を手入力します。内容が変わった場合は再検証が必要です。非対話モードは見積もりのみです。

```sh
python3 wallet.py --testnet --datadir ./restore lock
printf '[]' | "$B/sora" --testnet rpc listpending "$C"
python3 wallet.py --testnet --datadir ./restore backup
```

`pending` は送信待ちです。承認は `gettransaction` で確認します。接続を再開する前に送信待ちの全件を調べてください。入力がすでに使用済みなら、復元取引は送信待ちに追加されません。

## 復元の試験

ソース一式の `rust/` から実行します。テスト専用鍵だけを使い、公開ピアに接続しません。

```sh
cargo test --frozen --release --no-default-features --features daemon --lib batch_tests
cargo test --frozen --release --no-default-features --features daemon --lib hybrid_payments_confirm_and_return_ml_dsa_change
```

`recover_signed_batch_from_rust_backup_without_source_secrets` は、署名前後のバックアップを作成し、署名済み取引だけを復元します。旧 v1〜v3 の署名用レコードを使用できなくしたテスト環境で、3 入力、合計 2.99 SORA、手数料 0.02 SORA、v4 着金 2.97 SORA を照合します。再送バイト列の一致、承認後の再検証、v4 からの 0.30 SORA の支出を確認します。競合、分岐違い、追加入金、金額変更、破損した履歴、別ウォレットも拒否する試験があります。
