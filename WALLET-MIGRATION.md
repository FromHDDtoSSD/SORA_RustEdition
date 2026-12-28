# C++ 版 SORA ウォレットを Rust 版で復元する

> v4.4.17 の Windows GUI では [復元手順](WINDOWS-CORE-ja.md) と [C++ 版の実ファイルを使った確認結果](INTEROP.md) を参照してください。以下はコマンドライン向けの手順です。

**開発・検証版です。実資金を扱わず、まず同梱の公開テスト鍵で試してください。** 入力は停止した C++ 版から取得した単独のバックアップです。移行先は独立した Rust 版のデータディレクトリです。元のファイルは読み取り専用で開きます。既存の Rust ウォレットへの上書き・統合はできません。

## 保存形式と互換性

| 利用する版 | 通常の保存ファイル | 選ぶときの目安 |
| --- | --- | --- |
| C++ Berkeley DB 版 | `wallet.dat` | 従来のランダムウォレットをそのまま使い続ける場合。`USE_BERKELEYDB=1`、`USE_WALLET_SQLITE=0` |
| C++ SQLite 版 | `walletsql.dat` | HD・PQC 対応版。このツリーの `SorachanCoinQ-qt.pro` は `USE_BERKELEYDB=0`、`USE_WALLET_SQLITE=1` |
| Rust 版 | `node.sqlite` | 独自の SQLite スキーマ。暗号化した鍵、QAI v4、検証したブロック、取引履歴をまとめて保存 |

C++ の `-wallet` の既定文字列は `wallet.dat` です。`WALLET_SQL_MODE` を有効にしたビルドでは `src/walletdb.h` が SQLite を選び、`src/db.h` の `getname_wallet()` は `walletsql.dat` を返します。両方の機能を有効にする設定は旧版から SQLite への自動変換用です。配布時にはどの設定でビルドしたかを明示してください。全コード ZIP の Linux 用 C++ 検証バイナリは SQLite 構成です。

Rust 版はコピーの内容を判別し、対応するレコードを読み取り専用で取り込みます。`wallet.dat` に PQC 機能を追加する処理や C++ 版への書き戻しはありません。Rust 側で増えた鍵や署名の使用履歴は元ファイルに反映されません。`node.sqlite` や Rust のバックアップを改名しても C++ 版では開けません。移行後はすぐに Rust のバックアップを取り、同じ鍵で両版を並行運用しないでください。

## 1. バックアップを選ぶ

1. C++ 版の送金待ちや未承認取引、使用済みの QAI アドレス、残高、ブロック高を記録します。C++ 版を正常終了し、データディレクトリ全体を別媒体にも保管します。コピーしたファイルのみを使ってください。秘密鍵、ウォレットファイル、パスフレーズは他人に渡さないでください。
2. C++ 版で現在使っているファイルを確認します。旧 Berkeley DB 版は `wallet.dat`、SQLite に変換済みの版は通常 `walletsql.dat` です。両方残っている場合、旧ファイルには変換後の新しい鍵が含まれないことがあります。ファイル形式は中身から判定します。
3. Rust 版を停止します。新しい保存先か、チェーンのみ同期済みで `createwallet` を一度も実行していない保存先を指定します。入力は `mainnet` / `testnet` の外に置いてください。ネットワークは元のウォレットに合わせます。暗号化されていない通常鍵だけの場合、ネットワークの誤指定を自動検出できません。

## 2. 残高の照合に使うチェーンを用意する

同梱のテスト用ウォレット `tests/data/legacy-test.sqlite` で試す場合は、配布 ZIP の展開先から次を実行します。Linux の例です。Windows では `bin\windows-x86_64\soracoind.exe` と `py -3` を使います。

```sh
bin/linux-x86_64/soracoind --offline --once --testnet --datadir ./trial --import tests/data/testnet.dat
```

テスト用分岐は高さ 19 です。公開ネットワークに接続しないでください。メインネットの検証には別の保存先を選び、`--testnet` を外し、[配布ブロックの検証手順](MAINNET-VALIDATION.md) に従ってください。`--import` はブロック用です。ウォレットの入力には次の手順を使います。

## 3. 事前確認と移行

```sh
python3 import-wallet.py --testnet --datadir ./trial tests/data/legacy-test.sqlite
```

入力補助ツールは Python 3 の標準ライブラリだけを使います。ソースからビルドした場合は `--daemon /絶対パス/soracoind` を加えてください。暗号化された C++ 版には元のパスフレーズが必要です。未暗号化なら最初の入力は空欄です。新しいパスフレーズは UTF-8 で 12〜1024 バイトです。十分に長く推測困難なものを使い、厳重に保管してください。

**同梱の公開テストデータだけ**の旧パスフレーズは `public test only` です。事前確認では `imported=false`、`height=19`、`children=4`、`ecdsa=7`、`qai` の各世代が 1 件、`balance=12.00`、`immature=42.00`、`held=0.00` になります。ウォレットへの書き込みはロールバックします。保存先ディレクトリ、ノード DB、チェーンは残ります。

結果を確認し、同じファイルに `--apply` を付けて移行します。新パスフレーズはこの実行で設定されます。

```sh
python3 import-wallet.py --apply --testnet --datadir ./trial tests/data/legacy-test.sqlite
```

`imported=true` で移行完了です。復号・公開鍵照合・再暗号化・鍵の登録は 1 回のトランザクションで確定します。エラー時は確定しません。完了後のウォレットはロック状態です。元ファイルや元アプリは復元した鍵での署名には不要です。

Berkeley DB の同梱テストデータはメインネット形式です。次は別の空の保存先で形式と鍵だけを確認する例です。高さ 0 の残高は実チェーンの残高を示しません。

```sh
python3 import-wallet.py --datadir ./trial-main tests/data/legacy-main.bdb
```

### soracoind だけを使う場合

`--offline --once --datadir DIR` に `--check-wallet FILE` または `--import-wallet FILE` の片方を指定します。必要に応じて `--testnet` を付けます。プロセスの標準入力に、旧・新パスフレーズの順で文字列 2 個の JSON 配列を非公開のパイプで渡して閉じます。上限は 32 KiB です。パスフレーズを引数、環境変数、履歴、ファイルに残さないでください。端末からの直接入力を拒否します。ウォレット読み込み用の RPC はありません。Python は任意です。

## 4. 確認とバックアップ

```sh
bin/linux-x86_64/soracoind --testnet --offline --datadir ./trial
```

別端末から確認します。

```sh
SORA=bin/linux-x86_64/sora
CONF=./trial/testnet/SorachanCoin.conf
for method in getwalletinfo gethdwalletinfo listaddresses listcipheraddresses listunspent backupwallet
do
  printf '[]' | "$SORA" --testnet rpc "$method" "$CONF"
done
```

- `backupwallet` が返す SQLite ファイルを別媒体に保管します。移行時に新規生成するお釣り用 v4 鍵や、移行後の発行・署名記録は C++ 版バックアップには含まれません。発行・署名後も Rust 版のバックアップを更新します。
- `gethdwalletinfo` の `children` と `used` は旧版の子鍵数と消費位置です。`next_child` は Rust 版で次に使う子番号です。旧プール、既知の Schnorr 集約範囲、メッセージ用の 501〜5500 を避けます。解除後の `getnewhdaddress` で復元した HD ルートから新しい P2PKH を発行します。`getnewaddress` と新規 QAI アドレスは独立した鍵です。
- `listaddresses` にはプールの通常鍵も含まれます。v3 は `listcipheraddresses` で確認します。旧 P2SH または QAI 表記で `validateaddress` を呼び、`ismine`、`qaiversion`、`retired` を照合します。v3 の署名時は暗号文も公開チェーン上に記録されます。
- `balance` は現在の検証済みチェーンにある使用可能な残高です。`messagefunds` は明示的な支出を要する v3 の分、`immature` は未成熟の報酬、`held` は署名を保留する分です。同期を進めると自動的に再集計します。旧版の残高キャッシュや未承認取引を入金として加算したり再送したりしません。署名前に同じ高さで残高と未承認取引を照合してください。
- 解除・送受金は [デーモンの操作手順](DAEMON.md#ウォレットと-rpc) に従います。移行済みなら `createwallet` は不要です。`sendfromaddress` で送金元を指定できます。v3 のメッセージ送出には `sendciphermessage` も使えます。

### 重要な制限

**C++ 版の QAI v1〜v3 には、異なるアドレスで同じ Lamport 鍵を共有するものがあります。** `shared_lamport_addresses` は移行した v1〜v3 の件数です。Rust 版は同じ鍵を共有する全アドレスを通じて、未使用なら最大額の 1 出力だけを `balance` に含めます。選択肢が複数ある場合、通常の自動送金から除外します。旧取引に署名記録がある場合、同期済みの支出がある場合、または Rust 版で署名した後は、同じ鍵で再署名しません。古いバックアップから消えた署名や別の複製での署名は検出できないことがあります。旧版と新版を並行して使わず、署名履歴が不明な鍵は使わないでください。繰り返しの受取には新しい v4 を推奨します。

[共有鍵の一括移行](QAI-BATCH.md) では、同じ鍵を使う全出力を 1 回の署名で v4 へ移せます。公開ネット未有効のため、同梱データで試してください。署名済みの鍵では実行できません。

[従来の 1 出力だけの移行手順](QAI-MIGRATION.md) では、未使用の鍵で保留分を含む任意の 1 出力を選べます。残りの出力は保留が続くため、移行後の保留額を確認してください。0.6.0 で移行済みなら `import-wallet.py --history` で旧取引の履歴を追加できます。自分の v4 宛の有効な署名済み取引は、条件を満たす場合に限り変更せずに再送できます。

| 項目 | 対応範囲 |
| --- | --- |
| データベース | 通常のリトルエンディアン Berkeley DB Btree v9 の `main` または単独ツリーと、SQLite `key_value`。ログ再生や破損修復、DB 自体の暗号化、LevelDB 形式のウォレットは対象外 |
| 通常鍵 | `key` / `wkey` の SEC1、`mkey` / `ckey` の方式 0・2。圧縮・非圧縮 P2PKH / P2PK、圧縮鍵の 1-of-1 P2SH。`0x` 表記を直接使う送金は対象外 |
| HD | SORA の `hdkeyseed`、`hdpubkeys`、`hdusedkey`。保存された子鍵範囲を再導出。手入力のニーモニックやファイルにない将来の鍵の探索は対象外 |
| QAI | `cscript` / `cscriptethsora` から復元。v1〜v3 の短縮 Lamport、v2・v3 の `schnorrwalletinfo`、v3 の `aitx03` とメッセージ用集約鍵、v4 の ML-DSA-44。C++ が記録した他人のスクリプトは `skipped_foreign_qai` に集計。自分の ECDSA と PQC の一方だけが一致する場合や必要なデータの欠落時は移行を中止 |
| その他 | アドレス帳・ラベル・アカウント、監視専用、一般の複数鍵スクリプトは移行対象外。`skipped_watch_only` と `skipped_other_scripts` で対象外の件数を確認。malleable key や複数のマスター鍵はエラー |
| 読取上限 | ファイル 4 GiB、1 レコードのキー・値各 16 MiB、鍵関連データ 128 MiB、HD 子鍵 100 万本、支払い用の集約処理は計 2,000 万本まで |

SQLite の WAL やジャーナルが残る場合はファイルを手動削除せず、元の環境で正常終了した一貫性のあるバックアップを作り直してください。検証には `tests/reference/wallet.py` が生成した公開データと、C++ 版が隔離 Testnet で生成した暗号化・未暗号化の `walletsql.dat` を使いました。実利用者のウォレットとの照合や外部監査は未実施です。
