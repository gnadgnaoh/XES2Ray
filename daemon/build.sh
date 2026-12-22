#!/bin/sh
# Builds the daemon for one ABI into daemon/out/<abi>/xes2rayd:
#   daemon/build.sh arm64-v8a|armeabi-v7a|x86_64|x86
set -eu
cd "$(dirname "$0")"
. ../native.sh
use_abi "$1"

# Rust has another name for one of them.
target=$(echo "$triple" | sed s/armv7a/armv7/)
linker=CARGO_TARGET_$(echo "$target" | tr a-z- A-Z_)_LINKER
env "$linker=$clang" cargo build --release --locked --target "$target"

out=$PWD/out/$abi/xes2rayd
mkdir -p "out/$abi"
cp "target/$target/release/xes2rayd" "$out"
finish "$out"
