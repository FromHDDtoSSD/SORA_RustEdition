# C++ 版由来の QAI v1〜v3 を自分の v4 へ移す

[一括移行の手順](QAI-BATCH.md) を先に確認してください。このページは 1 出力だけを選ぶ従来形式の手順です。**ここで署名すると、同じ鍵での一括移行はできなくなります。**

[0.9.0 の署名済み一括取引の復元](QAI-RECOVERY.md) も参照してください。

## 最初に確認すること

従来形式の移行単位は **同じ Lamport 鍵を共有する出力のうち 1 つ**です。QAI v1〜v3 は入力ごとに署名が必要です。複数の出力を 1 取引にまとめても、それぞれに別の署名が必要になります。公開中の従来の検証規則で、共有鍵を再使用せずにすべての出力を新規署名で移すことはできません。

| 共有鍵の状態 | できる操作 |
| --- | --- |
| 署名履歴がなく、ほかの複製でも未使用と確認できる | 保留分を含めて 1 出力を指定し、手数料を引いた全額を移行。宛先は取り込み時に独立生成した自分の v4 に固定 |
| 旧ウォレットに有効な署名済みの自己送金が残っている | 入力が未使用で、既知の署名履歴と競合しない場合に限り、保存済みの自分の v4 宛取引を変更せず再送 |
| すでに別の取引で署名済み、または署名履歴が不明 | 新規署名は禁止。適格な署名済み取引がなければ保留を継続 |

**小さい保留出力を移すと、大きい出力のほうが保留になる場合があります。** 候補ごとに `receive` と `remaining_held` を比較してから決めてください。v3 では AI メッセージの暗号文も公開されます。

## 1. バックアップと履歴を確認する

- 初回は [C++ 版ウォレットの取り込み手順](WALLET-MIGRATION.md) に従います。0.7.0 以降では該当する署名済み取引を暗号化して保存します。自動送信はしません。
- 0.6.0 で取り込み済みなら、旧ノードを停止して現行の Rust データをバックアップし、同じ `--datadir` を使います。初回起動時に検証済みブロックの過去の署名を調べます。後で切り離されたブロックで確認した署名の記録も残します。更新したデータは旧バージョンで開かないでください。
- 0.6.0 は旧取引の署名済みバイト列を保存していません。停止中に、同じ HD ルートの最新の C++ 版バックアップから履歴を追加できます。入力は Rust 版のパスフレーズです。既存の秘密鍵や使用済み記録は置き換えません。履歴の追加で新たな使用済み記録が見つかると、保留額が増えることがあります。

```sh
python3 import-wallet.py --history --datadir ./sora-rust /path/to/walletsql.dat
```

Berkeley DB 形式なら `wallet.dat` を指定します。テストネットの場合は `--testnet` も指定します。Python を使わない場合は `soracoind --offline --once --datadir DIR --load-qai-history FILE` の標準入力に、現行 Rust パスフレーズ 1 個の JSON 配列を非公開のパイプで渡してください。

通常の自動送金は複数の出力を持つ共有鍵を使いません。送金元を明示する `sendfromaddress` は最大額の出力を使える場合があります。これも 1 回の署名を消費するため、移行が終わるまで対象アドレスを指定しないでください。

旧版や別の複製での署名、削除された未承認取引、未同期のブロックは自動判定できない場合があります。最新の履歴と照合し、ほかの複製を停止してから操作します。**旧バックアップを復元して同じ鍵で署名をやり直さないでください。** 新旧のバックアップ、パスフレーズや秘密鍵は他人に渡さないでください。

## 2. 同梱データで再現する

Linux では展開先で次を実行します。Windows では `bin\windows-x86_64\` の `.exe` と `py -3` を使います。独立したテスト用分岐なので、常に `--testnet --offline` を指定して公開ネットワークには接続しません。既存ウォレットと異なる保存先を使ってください。

```sh
D=bin/linux-x86_64/soracoind
"$D" --testnet --offline --once --datadir ./qai-demo --import tests/data/qai-migration.dat
python3 import-wallet.py --testnet --apply --datadir ./qai-demo tests/data/legacy-test.sqlite
"$D" --testnet --offline --datadir ./qai-demo
```

この公開テストデータの旧パスフレーズは `public test only` です。Rust 側にはテスト専用の別のパスフレーズを設定します。別端末から次を実行します。

```sh
S=bin/linux-x86_64/sora
C=./qai-demo/testnet/SorachanCoin.conf
"$S" --testnet qai-migration "$C"
printf '[]' | "$S" --testnet rpc getwalletinfo "$C"
printf '[]' | "$S" --testnet rpc backupwallet "$C"
```

高さ 20 では 3 件が同じ鍵を共有し、初期の `held` は 1.74 SORA です。`choicefunds` は 1.25 SORA です。これは通常送金の自動選択から外した、選択肢が複数ある v1・v2 の金額です。v3 の利用可能分は `messagefunds` に含まれます。

| 出力番号 | 世代 | 受取額 | 初期状態 | この出力を選んだ場合の保留残額 |
| --- | --- | ---: | --- | ---: |
| 0 | v1 | 0.75 | 保留 | 2.24 |
| 1 | v2 | 1.25 | 最大額 | 1.74 |
| 2 | v3 | 0.99 | 保留・暗号文あり | 2.00 |

## 3. 見積もりと実行

下の例は同梱データの保留中の v1 を選びます。手数料は 0.01 SORA、v4 着金額は 0.74 SORA です。この例では最大額の v2 を選ぶほうが多く移せます。

```sh
python3 -c 'import getpass,json
print(json.dumps([getpass.getpass("Rust passphrase: "),120]))' | "$S" --testnet rpc walletpassphrase "$C"
TX=116ff160d257092e7229cbc906517ec45057f17075eacd7718ea4e938440a3e6
"$S" --testnet migrate-qai "$TX" 0 "$C"
```

初回は空欄で中止して見積もりを比較してください。`destination` は自分の v4、`fee` は手数料、`receive` は着金額、`held_before` と `remaining_held` は対象グループの保留額です。`increases_held=true` は保留額の増加を示します。

対話端末で、同じ鍵が未使用だと確認できた場合に限り `SIGN-ONCE` を入力します。v3 を選ぶ場合は `SIGN-ONCE-PUBLISH-V3` です。非対話端末ではプレビューで終了します。確定時には先端ブロック、対象出力、宛先、金額と確認内容を再検証します。条件が変わった場合は中止します。

`signed_candidates` に署名済みの取引 ID があるときは、`migrate-qai 署名済み取引ID signed 設定ファイル` で検査します。元の全入力が取り込み済みの v1〜v3、出力が自分の v4 だけの 1 件であることを確認します。署名、鍵、残高、手数料、使用履歴が一致した候補だけを `RELAY-EXACT` または `RELAY-EXACT-PUBLISH-V3` で再送できます。元の取引の宛先・金額・手数料・時刻は一切変えません。署名の作り直しや任意の生取引の転送はできません。

```sh
printf '[]' | "$S" --testnet rpc walletlock "$C"
printf '[]' | "$S" --testnet rpc listpending "$C"
printf '[]' | "$S" --testnet rpc backupwallet "$C"
```

**`pending` は送信待ちです。** オフライン試験ではここで止まります。接続したノードでは既存の送信待ち処理を通じて送信されます。応答が途切れても再署名せず、`listpending` と `gettransaction` で確認してください。署名後は新しいバックアップを別媒体にも保管してください。

## RPC と適用条件

| RPC | JSON 引数 | 動作 |
| --- | --- | --- |
| `listqaimigration` | `[]` または `[offset]` | ロック中も候補を各 100 件まで表示。続きは `next_offset` |
| `previewqaimigration` | `["入力元の取引ID",出力番号]` または `["署名済み取引ID",null]` | 解除後に見積もりを表示。署名・予約は行わない |
| `migrateqaitov4` | 同じ 2 引数に `planid` と確認語を追加 | 再検証後に送信待ちへ登録。自動確認は避ける |

`new_signature` の `review` は検査可能、`key_used` は使用済み、`reserved` は予約あり、`immature` は報酬未成熟、`future` は時刻未到来、`too_small` は手数料控除後 0.01 SORA 未満です。いずれも同期済みの範囲の判定です。

このページの署名済み候補は通常形式のバージョン 1、拡張なし、全入力が最終シーケンス、ロック時刻 0、SIGHASH_ALL、最大 500 入力、500,000 バイト未満に限定します。標準手数料からその額に 0.01 SORA を加えた範囲を受け付けます。共有鍵の異なる署名の記録が複数ある場合は、新たな公開を避けるため再送も拒否します。C++ ファイル内で移行候補として読み込む取引は合計 128 MB までです。
