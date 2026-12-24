#!/bin/sh
# Builds our own core for one ABI into xes2ray-core/out/<abi>/xes2ray-core:
#   xes2ray-core/build.sh arm64-v8a|armeabi-v7a|x86_64|x86|host
set -eu
cd "$(dirname "$0")"
. ../native.sh
use_abi "$1"
rust xes2ray-core
# After a mistake the log only has addresses. With this file, where.sh tells what is there.
cp "$made" "out/$abi/symbols"
