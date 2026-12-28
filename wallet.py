#!/usr/bin/env python3
"""Optional terminal prompt. All key generation, storage and signing stay in soracoind."""
import argparse
import getpass
import json
from pathlib import Path
import platform
import subprocess
import sys
import warnings


def main():
    parser = argparse.ArgumentParser(description="ローカルの Rust 版 soracoind 用。送金は行いません。")
    parser.add_argument("action", choices=["init", "receive", "unlock", "lock", "backup", "status"])
    parser.add_argument("--testnet", action="store_true")
    parser.add_argument("--datadir", required=True, type=Path)
    parser.add_argument("--cli", type=Path, help="信頼できるローカルの sora 実行ファイル")
    args = parser.parse_args()
    if sys.platform == "darwin":
        arch = "arm64" if platform.machine() == "arm64" else "x86_64"
        path = f"macos-{arch}/sora"
    elif sys.platform == "win32":
        path = "windows-x86_64/sora.exe"
    else:
        path = "linux-x86_64/sora"
    cli = args.cli or Path(__file__).resolve().parent / "bin" / path
    network = "testnet" if args.testnet else "mainnet"
    conf = args.datadir.resolve() / network / "SorachanCoin.conf"
    if not cli.is_file() or not conf.is_file():
        parser.error("sora とデータディレクトリを確認し、先に soracoind を起動してください。")
    warnings.simplefilter("error", getpass.GetPassWarning)
    cmd = [cli.resolve()] + (["--testnet"] if args.testnet else [])

    def rpc(method, *params):
        reply = subprocess.run(
            [*cmd, "rpc", method, conf], input=json.dumps(params).encode(),
            stdout=subprocess.PIPE, check=True)
        return json.loads(reply.stdout)

    info = rpc("getwalletinfo")
    if info.get("testnet") is not args.testnet or not isinstance(info.get("wallet"), bool):
        sys.exit("ネットワークまたはデーモンが一致しません。")
    print(f"{network}  高さ {info['blocks']}  接続 {info['connections']}")
    if args.action == "status":
        print(json.dumps(info, indent=2, ensure_ascii=False))
        return
    if args.action == "lock":
        rpc("walletlock")
        print("ロックしました。")
        return
    create = args.action == "init"
    if create == info["wallet"]:
        sys.exit("作成済みです。receive を使用してください。" if create else "ウォレットがありません。")
    if args.action == "backup":
        print("バックアップ", rpc("backupwallet"))
        return
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        sys.exit("対話端末で実行してください。")
    password = getpass.getpass("新しいパスフレーズ: " if create else "パスフレーズ: ")
    if create and (not 12 <= len(password.encode()) <= 1024 or
                   password != getpass.getpass("再入力: ")):
        sys.exit("パスフレーズの長さ（UTF-8 で 12〜1024 バイト）または再入力を確認してください。")
    if args.action == "unlock":
        rpc("walletpassphrase", password, 120)
        print("120 秒間ロックを解除しました。作業後は lock を実行してください。")
        return
    try:
        if create:
            rpc("createwallet", password)
        else:
            rpc("walletpassphrase", password, 60)
        address = rpc("getnewfips204address")
        check = rpc("validateaddress", address)
        if not (check.get("ismine") and check.get("qaiversion") == 4 and
                check.get("address") == address and not check.get("onetime", True)):
            sys.exit("受取アドレスの検査に失敗しました。")
    finally:
        rpc("walletlock")
    # Never advertise the address until the new key has been backed up.
    backup = rpc("backupwallet")
    print("バックアップ", backup)
    print("QAI v4 (ML-DSA-44)", address)


if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt, getpass.GetPassWarning, OSError,
            subprocess.CalledProcessError, ValueError, KeyError):
        sys.exit("操作を完了できません。再実行前に status、ロック状態、アドレス一覧とバックアップを確認してください。")
