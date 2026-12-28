# QAI v1〜v3 の共有鍵から v4 へ一括移行する

**0.9.0 は実資金を使わない検証版です。公開メインネットと公開テストネットでは一括移行を有効にしていません。** 新しい取引形式 `SQM1` はハードフォークが必要です。同梱のテスト用分岐だけで署名・承認を試せます。公開ネット用のノードでも、条件を満たす取り込み済み出力について見積もりを確認できます。個別の設定で有効化する機能はありません。

## 移せる残高

- [C++ 版のバックアップ](WALLET-MIGRATION.md) から復元した未使用の Lamport 鍵が対象です。同じアドレスへの複数入金と、同じ鍵を共有する異なる v1・v2・v3 アドレスをまとめて扱えます。Rust 版で署名し、C++ 版と Rust 版で同じルールを検証します。
- 指定する取引 ID と出力番号は共有鍵を特定するために使います。ウォレットが把握している、その鍵の未使用出力をすべて集めます。合計から手数料を引いた全額が、自分の v4 の 1 出力になります。ウォレットが取り込み時に独立生成した v4 鍵を使い、任意の送金先は指定できません。
- 未使用の確認、成熟度、時刻、予約、鍵の認証、件数やサイズなどに問題があれば中止します。**一部だけを署名したり、複数の取引に分けたりしません。** 2〜500 入力、500,000 バイト未満、手数料控除後 0.01 SORA 以上が条件です。1 入力のときは[従来の移行手順](QAI-MIGRATION.md)を参照してください。
- すでに一度でも署名した鍵は新規作成の対象外です。全出力に署名済みの SQM1 がある場合は [復元の手順](QAI-RECOVERY.md) を使用します。0.7.0 で 1 件を署名済みなら、残りを新規署名することはできません。適格な署名済み自己送金の再送については従来の手順を参照してください。
- v3 を含むと、暗号文が取引に記録されます。同一鍵の入金履歴が一つにまとまること、移行先の v4 の redeem script が公開されることにも注意してください。

### 署名前の確認

チェーン上では未支出の P2SH 出力に隠れた共有鍵を網羅的に検索できません。**「全額」は最新のウォレットと同期済みのチェーンで特定できた全出力です。** 取り込み漏れ、未同期分、未承認の入金、署名後の追加入金は対象外です。別の端末での署名や、削除された未承認の支出を自動検出できない場合があります。

1. 旧版と複製を停止し、追加の受取を止めます。未承認の入出金がなくなるまで待ち、すべてのアドレス、残高、署名履歴を照合してください。不明な場合は署名しないでください。
2. 0.6.0・0.7.0 の保存先は停止中にバックアップします。[履歴の追加](QAI-MIGRATION.md)は古いウォレットの不足したアドレスまでは補いません。移行先の v4 秘密鍵は Rust 版のバックアップに保存されます。**C++ 版の wallet.dat だけでは新しい移行先を復元できません。**
3. 意図したグループに対して `migrate-qai-all` を使います。従来の `migrate-qai`、`sendfromaddress`、メッセージの単独公開を先に実行すると、共有鍵の署名機会を使い切ります。

## 同梱のテスト鍵で試す

Linux の例です。配布 ZIP の `rust/` に移動して実行します。Windows では `bin\windows-x86_64\` の実行ファイルと `py -3` を使ってください。公開済みの練習用秘密鍵です。他のネットワークや実資金には使用しないでください。

### 1. 署名と送信待ちの確認

未使用のデータディレクトリで、テスト用分岐の高さ 20 までを読み込みます。

```sh
D=bin/linux-x86_64/soracoind
"$D" --testnet --offline --once --datadir ./batch-demo --import tests/data/qai-migration.dat
python3 import-wallet.py --apply --testnet --datadir ./batch-demo tests/data/legacy-test.sqlite
"$D" --testnet --offline --datadir ./batch-demo
```

同梱したテストデータの旧パスフレーズは `public test only` です。Rust 版には別のテスト用パスフレーズを設定します。もう一つの端末で同じ `rust/` に移動します。

```sh
S=bin/linux-x86_64/sora
C=./batch-demo/testnet/SorachanCoin.conf
TX=116ff160d257092e7229cbc906517ec45057f17075eacd7718ea4e938440a3e6
"$S" --testnet qai-migration "$C"
printf '[]' | "$S" --testnet rpc backupwallet "$C"
python3 -c 'import getpass,json
print(json.dumps([getpass.getpass("Rust passphrase: "),120]))' | "$S" --testnet rpc walletpassphrase "$C"
"$S" --testnet migrate-qai-all "$TX" 0 "$C"
```

| 見積もり | テストでの値 |
| --- | ---: |
| v1、v2、v3 | 0.75、1.25、0.99 SORA |
| 合計 `total` | 2.99 SORA |
| 移行前の保留額 `held_before` | 1.74 SORA |
| 手数料 `fee` | 0.02 SORA |
| v4 着金額 `receive` | 2.97 SORA |
| 保留残額 `remaining_held` | 0.00 SORA |
| Lamport 署名回数 | 1 |

出力番号を 1 や 2 にしても同じグループが選ばれます。空欄で中止できます。`batch_active` と `can_submit` が true で、全入力と宛先を確認できた場合に限り、対話端末から `MIGRATE-ALL-PUBLISH-V3` を入力します。v3 がない場合は `MIGRATE-ALL` です。非対話端末は見積もりまでです。

```sh
printf '[]' | "$S" --testnet rpc walletlock "$C"
printf '[]' | "$S" --testnet rpc listpending "$C"
printf '[]' | "$S" --testnet rpc backupwallet "$C"
printf '[]' | "$S" --testnet rpc stop "$C"
```

`pending` は送信待ちを示します。オフラインのためここで止まります。署名済み取引、入力の予約、共有鍵の使用記録を同じ SQLite トランザクションで保存します。応答が途切れたら再署名せず `listpending` と `gettransaction` を確認してください。署名前のバックアップに巻き戻して署名をやり直さないでください。

### 2. 承認済みブロックを両版で再検証する

次のデータは上の対話試験とは独立した固定例です。高さ 21 の承認済み取引を含みます。移行先はウォレットの取り込みごとに新しく作るため、上の保存先に混ぜないでください。

```sh
bin/linux-x86_64/soracoind --testnet --offline --once --datadir ./batch-replay --import tests/data/sqm1.dat
bin/linux-x86_64/soracoind --testnet --offline --once --datadir ./batch-replay --reindex
D=$(mktemp -d)
HOME="$D" bin/linux-x86_64/testsqm1 tests/data/sqm1.dat "$D"
```

C++ 試験は旧版のブロック型、取引型と `ConnectInputs` を使います。ブロック、採掘候補、メモリプールの検証経路で同じ取引を受理し、署名・金額・時刻の変更や別の分岐を拒否することを検査します。固定例の取引 ID は `5b7b3d57916bc76cb8c9b2d935ac248bb168cde8fc251e63727b27f76fd35ea6` です。固定例の移行先秘密鍵は配布しません。Rust の自動テストでは別途、移行後の v4 からの支出も検証します。

## RPC

| メソッド | JSON 引数 | 処理 |
| --- | --- | --- |
| `listqaimigration` | `[]` または `[offset]` | 出力と次ブロックでの `batch_active` を表示。個別出力の見積もりは旧形式の値 |
| `previewqaiall` | `["取引ID",出力番号]` | ロック解除後、全入力を再取得して見積もり。署名なし |
| `migrateqaiall` | `["取引ID",出力番号,"planid","確認語"]` | 有効化と見積もりを再検査し、署名して送信待ちに登録 |

`planid` は先端ブロック、対象出力、金額、宛先、v3 公開の有無、有効化状態などを含む見積もりのハッシュです。更新があれば再確認します。時刻は実行時に決まり署名に含まれます。確認語の自動入力は避けてください。

## コンセンサスとビルド

- `rust/src/node/batch.rs` が検証規則の共通実装です。ブロック高とネットワークで有効化を決めます。公開用の `MAIN_HEIGHT` と `TEST_HEIGHT` は `None` です。テスト専用の例外は高さ 20 のハッシュが `8cbcdae6ca45e29fbae350624811863ee900a24e212a516895f59ba0f74e10dd` のテスト分岐の高さ 21 以降だけです。
- 新取引のバージョンはリトルエンディアンで `SQM1` です。入力を取引 ID の内部バイト列、次に出力番号の昇順に並べます。重複、非最終シーケンス、ロック時刻、Witness 等の拡張、コインベース、コインステークは認めません。移行先は v4 の redeem script に一致する 1 個の P2SH 出力です。手数料は `0.01 × (1 + floor(取引バイト数 / 1000))` SORA です。
- 先頭入力にだけ共有の Lamport 署名、公開鍵、移行先の redeem script を入れます。各入力はその世代に応じた AI データ、Schnorr 署名と公開鍵、固定長 ECDSA 署名、元の redeem script を持ちます。全入力について実際の UTXO のスクリプトと同じ Lamport 公開鍵へのコミットメントを照合します。
- 署名欄を固定長のゼロで埋めた全取引、ネットワーク、全入力額から共通のハッシュを計算します。各 ECDSA 署名は入力位置にも、v2・v3 の Schnorr 署名は対応する ECDSA 署名にも結び付きます。Lamport 署名は共通ハッシュと全入力の各署名をまとめて認証します。用途別に異なる固定文字列を使います。v3 のメッセージと公開鍵の照合も必須です。
- ウォレットが全出力の選択、v4 の秘密鍵の所持、未使用の履歴を確認します。コンセンサスが検証できるのは提出された入力の正当性とその全額の移行です。他の非公開の鍵や未提示の P2SH の内容を判定することはできません。
- C++ は `src/consensus/qai_batch.h` から `rust/examples/sora_consensus.rs` の静的ライブラリを呼びます。既存の成熟度・二重支払い・手数料や入出力の検査も通ります。C++ ウォレットには一括署名機能を追加していません。新しい取引を作るのは移行済みの Rust ウォレットです。

リポジトリのルートで Rust 版と検証用アーカイブをビルドします。配布 ZIP では `vendor/` が使えます。

```sh
cd rust
sh build-static-linux.sh
cargo build --locked --release --no-default-features --features daemon --example sora_consensus
cargo test --locked --release --no-default-features --features daemon --lib batch_tests
cd ..
```

C++ の Linux SQLite 版は、既存の Boost、LibreSSL、SQLite ヘッダーと zlib を用意して `make -C src -f Makefile.sqm1 -j2 LDFLAGS="-static -s" all check` でビルドできます。`BOOST_INC`、`BOOST_LIB`、`SSL_INC`、`SSL_LIBS`、`SQLITE_INC` で配置を指定できます。`SQLITE_INC` 直下は `sqlite/sqlite3.h` を想定しています。SQLite 本体は Rust アーカイブに含まれます。C++ の旧 Qt プロジェクトでは対象環境用の静的ライブラリを事前生成し `SQM1_LIB` で指定します。

**公開前の条件**　この拡張は外部監査を受けていません。公開用の有効化には、仕様と署名方式のレビュー、公開テストネットでの相互運用試験、ノード・採掘・ステーキング参加者との合意、有効化高度を共通化した両版の配布が必要です。旧版は新しい取引を含むブロックに追従できないため、公開ネット向けに単独で有効化しないでください。
