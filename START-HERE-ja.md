# SorachanCoin Rust 0.14.0 で QAI v4 を試す（コマンドライン）

> **Windows 単体版 4.4.17** には [Core 版の手順](WINDOWS-CORE-ja.md) をお使いください。以下は 0.14.0 用です。

通常の操作は **[GUI ウォレットの使い方](GUI-ja.md)** を参照してください。以下はソース一式に含まれる従来の CLI と任意の補助スクリプトを使う場合の手順です。

**実資金を入れない検証版です。** まず公開ピアに接続せず、空のテスト用ディレクトリで試してください。以下の例では送金せず、QAI v4（ECDSA ＋ ML-DSA-44）のアドレスを発行し、バックアップを作成します。ブロック例の鍵とパスフレーズはすべて公開されています。

旧 C++ ウォレットを移行する場合は、空の保存先で [ウォレットの移行](WALLET-MIGRATION.md) を先に実行してください。**同じ保存先で `init` を実行しないでください。** 使用済み Lamport 鍵については [署名済み取引の復元](QAI-RECOVERY.md) を参照してください。

## 1. 配布物の確認

ソース一式を展開した場合は `rust/`、OS 別パッケージの場合は展開したフォルダを作業ディレクトリにします。実行前に配布元の SHA-256 一覧と照合してください。展開したルートの `SHA256SUMS` でも個別ファイルを検査できます。チェックサムは発行者の証明にはなりません。

| 対象 | 実行ファイルの場所 | 検証範囲 |
| --- | --- | --- |
| Ubuntu x86-64 | `bin/linux-x86_64` | CLI とデーモンを Ubuntu 24.04.3 LTS で実行。GTK 3 の起動は Debian 13 で確認 |
| Windows x64 | `bin/windows-x86_64` | Win32。PE 形式と DLL 依存を検査。実機未試験 |
| macOS 12 以降、Apple Silicon | `bin/macos-arm64` | AppKit。Mach-O とシステム依存、アドホック署名のページハッシュを検査。実機未試験 |
| macOS 12 以降、Intel | `bin/macos-x86_64` | AppKit。Mach-O とシステム依存を検査。実機未試験 |

Windows は配布元のコード署名なし、Mac は Developer ID 署名と Apple 公証なしです。OS が実行を止める場合は保護を維持し、確認したソースからビルドしてください。Linux の GUI には GTK 3 と日本語フォントが必要です。CLI とデーモンは別々に起動できます。Mac の CLI は旧 DB の調査用 `level-info` と `sqlite-info` を省いています。ノードのデータベースは全 OS で組み込み SQLite です。

## 2. オフラインで起動

Linux / macOS は下記から 1 行だけ選び、両方のターミナルで同じ `B` を設定します。

```sh
B=./bin/linux-x86_64
B=./bin/macos-arm64
B=./bin/macos-x86_64
```

1 つ目のターミナルで次を実行し、そのまま起動しておきます。

```sh
"$B/soracoind" --testnet --offline --datadir ./sora-demo --import tests/data/sqm1.dat
```

Windows の PowerShell では次のとおりです。

```powershell
$B = ".\bin\windows-x86_64"
& "$B\soracoind.exe" --testnet --offline --datadir .\sora-demo --import .\tests\data\sqm1.dat
```

初回の読み込みで高さ 21 に到達します。このテスト用分岐は公開ネットから隔離してください。次回は `--import tests/data/sqm1.dat` を外します。停止済みの古い試験ディレクトリを流用せず、初回は空の場所を使います。`SorachanCoin.conf` にはローカル RPC の認証情報があるため、他人に共有しないでください。

## 3. 受取アドレスの発行

別のターミナルで同じ作業ディレクトリに移動し、次のコマンドを実行します。Windows は `python3` を `py -3` に置き換えます。`wallet.py` は標準ライブラリだけを使う任意の入力補助です。パスフレーズを引数に指定しません。Python を使わない場合は [DAEMON.md](DAEMON.md) にある `sora rpc` と `new-fips204-address` を利用できます。

```sh
python3 wallet.py --testnet --datadir ./sora-demo init
python3 wallet.py --testnet --datadir ./sora-demo status
```

`init` は初回のみです。新しいパスフレーズを 2 回入力してください。アドレスの所有と v4 を確認後に再ロックし、バックアップのパスとアドレスを表示します。新規鍵は個別に生成するため、**表示されたバックアップを別媒体にも保管してください**。パスフレーズの再発行はできません。新規テストウォレットの残高はゼロです。

| 操作 | `wallet.py` の末尾に指定する語 |
| --- | --- |
| v4 受取アドレスを追加してバックアップ | `receive` |
| 120 秒間だけ解除 | `unlock` |
| 即時ロック | `lock` |
| DB 全体のスナップショットを保存 | `backup` |
| 接続、残高、保留、送信待ちを確認 | `status` |

バックアップの大きさはチェーンに比例します。保存失敗時は何度もアドレスを発行せず、`status` と `sora rpc listaddresses` で結果を確認し、空き容量を確保して `backup` を実行してください。

## 4. 外部 RPC モードの GUI と送受金

```sh
C=./sora-demo/testnet/SorachanCoin.conf
"$B/sora" --testnet info "$C"
"$B/sora-gui" --testnet --conf "$C"
```

```powershell
$B = ".\bin\windows-x86_64"
$C = ".\sora-demo\testnet\SorachanCoin.conf"
& "$B\sora.exe" --testnet info $C
& "$B\sora-gui.exe" --testnet --conf $C
```

「接続・更新」でローカルデーモンを確認します。発行済みアドレスを貼り付けて「QRを作成」を押します。「ML-DSA」はロック解除中に新しいアドレスを発行します。その場合は手動でロックとバックアップを実行してください。

GUI の送金は入力を自動選択します。v4 の署名を指定する場合は [送金手順](DAEMON.md) の `sendfromaddress` で入金済みの v4 アドレスを送金元にします。オフラインでは送信待ちで止まります。テスト用の `sqm1.dat` にある資金は新規ウォレットの資金ではありません。ML-DSA-44 受取から支出までの自動試験は [復元の試験](QAI-RECOVERY.md) を参照してください。

終了時は GUI を閉じ、`wallet.py` で `lock` と `backup` を実行後、デーモンを停止します。

```sh
printf '[]' | "$B/sora" --testnet rpc stop "$C"
```

```powershell
'[]' | & "$B\sora.exe" --testnet rpc stop $C
```
