#!/bin/sh
# Fetches the pinned Xray-core release into xray/src.
set -eu
cd "$(dirname "$0")"
. ../native.sh
fetch https://github.com/XTLS/Xray-core "$XRAY_TAG" "$XRAY_COMMIT"
