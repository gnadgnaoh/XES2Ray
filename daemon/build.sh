#!/bin/sh
# Builds the daemon for one ABI into daemon/out/<abi>/xes2rayd:
#   daemon/build.sh arm64-v8a|armeabi-v7a|x86_64|x86
set -eu
cd "$(dirname "$0")"
. ../native.sh
use_abi "$1"

# The app and the daemon have the same version.
XES_VERSION=$(sed -n 's/.*versionName = "\(.*\)".*/\1/p' ../app/build.gradle.kts)
export XES_VERSION
rust xes2rayd
