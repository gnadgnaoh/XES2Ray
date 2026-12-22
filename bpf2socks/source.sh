#!/bin/sh
# Fetches the pinned bpf2socks release into bpf2socks/src.
set -eu
cd "$(dirname "$0")"
. ../native.sh
fetch https://github.com/Asterisk4Magisk/bpf2socks "$BPF2SOCKS_TAG" "$BPF2SOCKS_COMMIT"
