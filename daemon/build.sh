#!/bin/sh
# Builds the daemon for one ABI into daemon/out/<abi>/xes2rayd:
#   daemon/build.sh arm64-v8a|armeabi-v7a|x86_64|x86
set -eu
cd "$(dirname "$0")"
. ../native.sh
use_abi "$1"

# Rust has another name for one of them.
target=$(echo "$triple" | sed s/armv7a/armv7/)
# The app and the daemon have the same version.
XES_VERSION=$(sed -n 's/.*versionName = "\(.*\)".*/\1/p' ../app/build.gradle.kts)
export XES_VERSION
linker=CARGO_TARGET_$(echo "$target" | tr a-z- A-Z_)_LINKER
env "$linker=$clang" cargo build --release --locked --target "$target"

out=$PWD/out/$abi/xes2rayd
mkdir -p "out/$abi"
cp "target/$target/release/xes2rayd" "$out"
{
    printf '@@ Rust\n'
    cat "$(rustc --print sysroot)/share/doc/rust/licenses/Apache-2.0.txt"
    cargo tree --target "$target" --edges normal,no-proc-macro --prefix none --format '{p}' | sort -u |
        while read -r name version _; do
            for source in "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/"$name-${version#v}"; do
                [ ! -d "$source" ] || licence "$name" "$source"
            done
        done
} > "out/$abi/licences.txt"
finish "$out"
