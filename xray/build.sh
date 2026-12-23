#!/bin/sh
# Builds Xray for one ABI into xray/out/<abi>/xray:
#   xray/build.sh arm64-v8a|armeabi-v7a|x86_64|x86|host
set -eu
cd "$(dirname "$0")"
. ../native.sh
use_abi "$1"

ldflags="-X github.com/xtls/xray-core/core.build=XES2Ray -s -w -buildid= -checklinkname=0"
if [ "$abi" = host ]; then
    export CGO_ENABLED=0
else
    export GOOS=android CGO_ENABLED=1 CC="$clang"
    case $abi in
        arm64-v8a)   export GOARCH=arm64 ;;
        armeabi-v7a) export GOARCH=arm GOARM=7 ;;
        x86_64)      export GOARCH=amd64 ;;
        x86)         export GOARCH=386 ;;
    esac
    # Packed relocations save about 1 MB.
    ldflags="$ldflags -extldflags=-Wl,--pack-dyn-relocs=android,-z,max-page-size=16384"
fi

./source.sh
out=$PWD/out/$abi/xray
mkdir -p "out/$abi"
(cd src && go build -o "$out" -trimpath -buildvcs=false -gcflags="all=-l=4" -ldflags="$ldflags" ./main)
(
    cd src
    licence Go "$(go env GOROOT)"
    go list -deps -f '{{with .Module}}{{.Path}} {{.Dir}}{{end}}' ./main | sort -u | while read -r name directory; do
        licence "$name" "$directory"
    done
) > "out/$abi/licences.txt"
finish "$out"
