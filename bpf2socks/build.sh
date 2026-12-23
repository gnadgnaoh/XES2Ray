#!/bin/sh
# Builds bpf2socks for one ABI into bpf2socks/out/<abi>/bpf2socks:
#   bpf2socks/build.sh arm64-v8a|armeabi-v7a|x86_64|x86|host
set -eu
cd "$(dirname "$0")"
. ../native.sh
use_abi "$1"

./source.sh
out=$PWD/out/$abi/bpf2socks
mkdir -p "out/$abi"
if [ "$abi" = host ]; then
    # It is written for the C library of Android, which is less strict than the one of GNU.
    make --silent -C src linux CFLAGS="-include stddef.h -Wno-error=unused-result"
    strip -o "$out" src/build/linux/bpf2socks
else
    make --silent -C src android ABI="$abi" ANDROID_API=26 ANDROID_NDK_HOME="$ndk"
    "$tools/llvm-strip" -o "$out" "src/build/android/$abi/libbpf2socks.so"
fi
licence bpf2socks src > "out/$abi/licences.txt"
finish "$out"
