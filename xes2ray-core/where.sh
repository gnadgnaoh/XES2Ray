#!/bin/sh
# Tells what is at the addresses that the core has written into its log after a mistake:
#   xes2ray-core/where.sh <symbols of the same build> < log
set -eu
cd "$(dirname "$0")"
. ../native.sh
tools=$ANDROID_HOME/ndk/$NDK_VERSION/toolchains/llvm/prebuilt/linux-x86_64/bin
grep -E 'mistake: |the way there: ' | while read -r line; do
    echo "$line"
    case $line in *'the way there: '*)
        # shellcheck disable=SC2086
        "$tools/llvm-symbolizer" --obj="$1" --pretty-print ${line#*the way there: } | grep -v '^$'
    esac
done
