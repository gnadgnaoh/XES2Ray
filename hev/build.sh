#!/bin/sh
# Builds hev-socks5-tunnel for one ABI into hev/out/<abi>/hev:
#   hev/build.sh arm64-v8a|armeabi-v7a|x86_64|x86|host
set -eu
cd "$(dirname "$0")"
. ../native.sh
use_abi "$1"

./source.sh
out=$PWD/out/$abi/hev
parts=src/third-part
mkdir -p "out/$abi"
if [ "$abi" = host ]; then
    make --silent -C src static > /dev/null
    cc -O3 -s -Isrc/src -o "$out" main.c src/bin/libhev-socks5-tunnel.a "$parts/yaml/bin/libyaml.a" \
        "$parts/lwip/bin/liblwip.a" "$parts/hev-task-system/bin/libhev-task-system.a" -lpthread
else
    "$ndk/ndk-build" --silent NDK_PROJECT_PATH="$PWD" NDK_OUT="$PWD/build" NDK_LIBS_OUT="$PWD/build/libs" \
        APP_BUILD_SCRIPT=Android.mk APP_ABI="$abi" APP_PLATFORM=android-26 APP_MODULES=hev APP_OPTIM=release
    cp "build/libs/$abi/hev" "$out"
fi
{
    licence hev-socks5-tunnel src
    licence hev-socks5-core src/src/core
    for part in hev-task-system lwip yaml; do licence "$part" "$parts/$part"; done
} > "out/$abi/licences.txt"
finish "$out"
