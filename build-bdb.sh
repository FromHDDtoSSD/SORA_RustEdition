#!/bin/sh
# Build the B-tree C library from the unmodified Berkeley DB 4.8.30.NC archive.
# Run from rust/. Windows uses an x64 MinGW GNU toolchain, optionally overridden
# with CC_x86_64_pc_windows_gnu, CXX_x86_64_pc_windows_gnu and AR_... .
set -eu
cd "$(dirname "$0")"
archive=${1:-db-4.8.30.NC.tar.gz}
platform=${2:-win64}
case "$platform" in win64|native) ;; *) exit 2;; esac
hash=12edc0df75bf9abd7f82f821795bcee50f42cb2e5f76a6a281b85732798364ef
printf '%s  %s\n' "$hash" "$archive" | sha256sum -c -
mkdir -p target
base=$(mktemp -d "$PWD/target/bdb-$platform-XXXXXX")
tar -xzf "$archive" -C "$base"
cd "$base/db-4.8.30.NC"
mkdir "$platform"
cd "$platform"
set -- --disable-shared --enable-static --disable-replication --disable-cryptography \
    --disable-queue --disable-hash --disable-verify --disable-partition \
    --disable-statistics --disable-tcl --disable-java
if [ "$platform" = win64 ]; then
    export CC=${CC_x86_64_pc_windows_gnu:-x86_64-w64-mingw32-gcc}
    export CXX=${CXX_x86_64_pc_windows_gnu:-x86_64-w64-mingw32-g++}
    export AR=${AR_x86_64_pc_windows_gnu:-x86_64-w64-mingw32-ar}
    export RANLIB=${RANLIB_x86_64_pc_windows_gnu:-x86_64-w64-mingw32-ranlib}
    export CFLAGS="-O2 -g0 -std=gnu11 -DUNICODE -D_UNICODE -Wno-implicit-function-declaration -Wno-incompatible-pointer-types -Wno-int-conversion"
    ../dist/configure --enable-mingw --host=x86_64-w64-mingw32 "$@"
    # Libtool emits .obj for some cross compilers while the old Makefile
    # assumes .o in its archiving rule. Use the exact C object prerequisites.
    printf '%s\n' 'sora-objects: $(C_OBJS)' >sora.mk
    make -f Makefile -f sora.mk -j"${JOBS:-4}" sora-objects
    if [ -f mut_win32.obj ]; then set -- ./*.obj; else set -- ./*.o; fi
    "$AR" rcs libdb.a "$@"
else
    CFLAGS="-O2 -g0 -fPIC -std=gnu11" ../dist/configure --with-mutex=POSIX/pthreads "$@"
    make -j"${JOBS:-4}" libdb.a db_dump
fi
test -s db.h && test -s libdb.a
printf 'SORA_BDB_DIR=%s\n' "$PWD"
