#!/bin/sh
# Pins the latest release of a project in versions.env, and prints its name if that is a new one:
#   ./upstream.sh xray|bpf2socks
set -eu
cd "$(dirname "$0")"
. ./versions.env

case $1 in
    xray)      name=XRAY; repository=XTLS/Xray-core; pinned=$XRAY_TAG ;;
    bpf2socks) name=BPF2SOCKS; repository=Asterisk4Magisk/bpf2socks; pinned=$BPF2SOCKS_TAG ;;
esac
latest=$(gh api "repos/$repository/releases/latest" --jq .tag_name)
if ! echo "$latest" | grep -Eqx 'v[0-9]+(\.[0-9]+)+'; then
    echo "$repository has a strange release: $latest" >&2
    exit 1
fi
if [ "$latest" = "$pinned" ] || [ "$(printf '%s\n' "$pinned" "$latest" | sort -V | tail -n 1)" = "$pinned" ]; then
    exit
fi
commit=$(gh api "repos/$repository/commits/$latest" --jq .sha)
sed -i "s|^${name}_TAG=.*|${name}_TAG=$latest|; s|^${name}_COMMIT=.*|${name}_COMMIT=$commit|" versions.env
echo "${repository#*/} $latest"
