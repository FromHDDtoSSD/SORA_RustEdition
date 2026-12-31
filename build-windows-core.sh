#!/bin/sh
# Requires a configured x86_64 Windows GNU toolchain (C/C++, CMake, windres
# or zig rc) and the corresponding Rust target. Build only the native GUI.
set -eu
cd "$(dirname "$0")"
: "${SORA_BDB_DIR:?Set SORA_BDB_DIR to the Windows x64 Berkeley DB build folder with db.h and libdb.a}"
export SORA_BDB_DIR
export CC_x86_64_pc_windows_gnu=${CC_x86_64_pc_windows_gnu:-x86_64-w64-mingw32-gcc}
export CXX_x86_64_pc_windows_gnu=${CXX_x86_64_pc_windows_gnu:-x86_64-w64-mingw32-g++}
export AR_x86_64_pc_windows_gnu=${AR_x86_64_pc_windows_gnu:-x86_64-w64-mingw32-ar}
target=x86_64-pc-windows-gnu
cargo build --locked --release --target "$target" --all-features --bin sora-gui "$@"
dir="${CARGO_TARGET_DIR:-target}/$target/release"
exe="$dir/sora-gui.exe"
dump=${OBJDUMP:-objdump}
headers="$("$dump" -p "$exe")"
"$dump" -f "$exe" | grep 'pei-x86-64' >/dev/null
printf '%s\n' "$headers" | grep 'Windows GUI' >/dev/null
printf '%s\n' "$headers" | awk '
/DLL Name:/ {
    dll=tolower($3)
    n++
    if (dll !~ /^(api-ms-win-[a-z0-9-]+|kernel32|ntdll|user32|gdi32|opengl32|comdlg32|shell32|bcryptprimitives|bcrypt|ws2_32|advapi32|msvcrt|ucrtbase|userenv|ole32|oleaut32|comctl32|secur32|crypt32|shlwapi|rpcrt4|winmm)\.dll$/) {
        print "Unexpected DLL: " dll > "/dev/stderr"
        unexpected=1
    }
}
END { exit (n == 0 || unexpected) }
'
cp "$exe" "$dir/SorachanCoin-Core.exe"
printf '%s\n' "$dir/SorachanCoin-Core.exe"
