#!/bin/sh
# Fetches the pinned hev-socks5-tunnel release into hev/src.
set -eu
cd "$(dirname "$0")"
. ../native.sh
fetch https://github.com/heiher/hev-socks5-tunnel "$HEV_TAG" "$HEV_COMMIT"
git -C src submodule --quiet update --init --depth 1
