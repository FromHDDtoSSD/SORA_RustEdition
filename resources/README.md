# SorachanCoin の画像リソース

プロジェクト所有者指定の [SorachanCoin.png](https://www.junkhdd.com/images/SorachanCoin.png)（256 × 256）を原寸で収録しています。SHA-256 は `7f121b3ef482429bef231151e6aa72e5497f4de105c5ff7f68afaba032d02bb8` です。

Windows 用の ICO は 16〜256 ピクセルの 11 サイズを収録し、コイン外周の透明度を BGRA と AND マスクの両方に設定します。ICNS には元の PNG が入ります。通常のビルドや起動には変換ソフトもネット接続も不要です。

リソースを再生成する場合だけ、このディレクトリで Rust と ImageMagick を使います。

```sh
rustc --edition 2024 icons.rs -o icons
convert SorachanCoin.png -depth 8 rgba:- | ./icons
```

- Windows では `build.rs` が RC をコンパイルして GUI の PE リソースにリンクします。アプリ本体・大小のウィンドウアイコン・見出しで共用します。
- Linux では埋め込んだ PNG を GTK 3 で読み、ウィンドウアイコンと見出しに設定します。タイトルバーの描画はデスクトップ環境に依存します。
- macOS では PNG を AppKit に渡し、見出しとタイトルバー、アプリに設定します。Finder 用に `SorachanCoin.app` に ICNS も収録します。
