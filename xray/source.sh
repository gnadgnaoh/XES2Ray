#!/bin/sh
# Fetches the pinned Xray-core release into xray/src. Nothing in it is ever changed.
set -eu
cd "$(dirname "$0")"
. ../versions.env
if [ "$(git -C src rev-parse HEAD 2>/dev/null || true)" != "$XRAY_COMMIT" ]; then
    rm -rf src
    git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$XRAY_TAG" https://github.com/XTLS/Xray-core src
fi
if [ "$(git -C src rev-parse HEAD)" != "$XRAY_COMMIT" ]; then
    echo "$XRAY_TAG is no longer $XRAY_COMMIT" >&2
    exit 1
fi
