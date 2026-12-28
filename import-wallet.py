#!/usr/bin/env python3
"""Optional local password prompt for soracoind. Uses only Python's standard library."""
import argparse
import getpass
import json
import platform
from pathlib import Path
import subprocess
import sys
import warnings


def main():
    parser = argparse.ArgumentParser(description="SORA オフライン移行。既定は検査のみです。")
    parser.add_argument("source", type=Path, help="停止中に複製した wallet.dat 、walletsql.dat（--history は同じ Rust ウォレットの node.sqlite にも対応）")
    parser.add_argument("--datadir", required=True, type=Path, help="Rust 版の保存先")
    parser.add_argument("--testnet", action="store_true")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--history", action="store_true", help="移行済みの同じ HD ウォレットに署名履歴を追加します。送信はしません。")
    mode.add_argument("--apply", action="store_true", help="検査に成功したら移行を確定します")
    parser.add_argument("--daemon", type=Path, help="信頼できるローカル soracoind のパス")
    opt = parser.parse_args()
    if sys.platform == "darwin":
        arch = "arm64" if platform.machine() == "arm64" else "x86_64"
        path = f"macos-{arch}/soracoind"
    elif sys.platform == "win32":
        path = "windows-x86_64/soracoind.exe"
    else:
        path = "linux-x86_64/soracoind"
    daemon = opt.daemon or Path(__file__).resolve().parent / "bin" / path
    if not daemon.is_file() or not opt.source.is_file():
        parser.error("実行ファイルと入力ファイルのパスを確認してください。")
    cmd = [daemon.resolve(), "--offline", "--once", "--datadir", opt.datadir.resolve()]
    if opt.testnet:
        cmd.append("--testnet")
    warnings.simplefilter("error", getpass.GetPassWarning)
    if opt.history:
        cmd.extend(["--load-qai-history", opt.source.resolve()])
        password = getpass.getpass("Rust 版のパスフレーズ: ")
        return subprocess.run(cmd, input=json.dumps([password]).encode(), check=False).returncode
    cmd.extend(["--import-wallet" if opt.apply else "--check-wallet", opt.source.resolve()])
    old = getpass.getpass("C++ 版のパスフレーズ（未暗号化なら空欄）: ")
    new = getpass.getpass("Rust 版の新しいパスフレーズ（UTF-8 で 12〜1024 バイト）: ")
    if not 12 <= len(new.encode()) <= 1024 or new != getpass.getpass("新しいパスフレーズを再入力: "):
        parser.error("新しいパスフレーズの長さ、または再入力が一致しません。")
    return subprocess.run(cmd, input=json.dumps([old, new]).encode(), check=False).returncode


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (EOFError, KeyboardInterrupt, getpass.GetPassWarning, OSError):
        sys.exit("安全なパスフレーズ入力、または soracoind の起動ができませんでした。")
