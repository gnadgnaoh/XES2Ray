#!/bin/sh
# Builds Xray for one ABI into xray/out/<abi>/xray:
#   xray/build.sh arm64-v8a|armeabi-v7a|x86_64|x86|host
set -eu
cd "$(dirname "$0")"
. ../versions.env
abi=$1
case $abi in
    arm64-v8a)   export GOARCH=arm64;         triple=aarch64-linux-android ;;
    armeabi-v7a) export GOARCH=arm GOARM=7;   triple=armv7a-linux-androideabi ;;
    x86_64)      export GOARCH=amd64;         triple=x86_64-linux-android ;;
    x86)         export GOARCH=386;           triple=i686-linux-android ;;
    host)        ;;
    *)           echo "unknown ABI: $abi" >&2; exit 2 ;;
esac

ldflags="-X github.com/xtls/xray-core/core.build=XES2Ray -s -w -buildid= -checklinkname=0"
if [ "$abi" = host ]; then
    export CGO_ENABLED=0
else
    tools=${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/$NDK_VERSION}/toolchains/llvm/prebuilt/linux-x86_64/bin
    export GOOS=android CGO_ENABLED=1 CC="$tools/${triple}26-clang"
    # Android 15 and newer can run with 16 KB pages. Packed relocations save about 1 MB.
    ldflags="$ldflags -extldflags=-Wl,--pack-dyn-relocs=android,-z,max-page-size=16384"
fi

./source.sh
out=$PWD/out/$abi/xray
mkdir -p "out/$abi"
(cd src && go build -o "$out" -trimpath -buildvcs=false -gcflags="all=-l=4" -ldflags="$ldflags" ./main)

if [ "$abi" != host ] && "$tools/llvm-readelf" -lW "$out" | awk '$1 == "LOAD" && $NF != "0x4000" { bad = 1 } END { exit !bad }'; then
    echo "$out is not aligned to 16 KB pages" >&2
    exit 1
fi
ls -l "$out"
