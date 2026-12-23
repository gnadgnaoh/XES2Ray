#!/bin/sh
# Pins the latest version of a project in versions.env, and prints its name if that is a new one:
#   ./upstream.sh xray|bpf2socks|hev
set -eu
cd "$(dirname "$0")"
. ./versions.env

versions() {
    grep -Ex 'v?[0-9]+(\.[0-9]+)+' | sort -V
}

case $1 in
    xray)
        name=XRAY repository=XTLS/Xray-core pinned=$XRAY_TAG
        # Not all of its tags are meant for everyone.
        latest=$(gh api "repos/$repository/releases/latest" --jq .tag_name | versions)
        ;;
    hev)
        name=HEV repository=heiher/hev-socks5-tunnel pinned=$HEV_TAG
        latest=$(gh api "repos/$repository/releases/latest" --jq .tag_name | versions)
        ;;
    bpf2socks)
        name=BPF2SOCKS repository=Asterisk4Magisk/bpf2socks pinned=$BPF2SOCKS_TAG
        # It only has tags.
        latest=$(git ls-remote --refs "https://github.com/$repository" 'refs/tags/*' | sed 's|.*refs/tags/||' | versions | tail -n 1)
        ;;
esac
if [ -z "$latest" ]; then
    echo "$repository has no version" >&2
    exit 1
fi
if [ "$(printf '%s\n' "$pinned" "$latest" | versions | tail -n 1)" != "$pinned" ]; then
    commit=$(git ls-remote "https://github.com/$repository" "refs/tags/$latest" "refs/tags/$latest^{}" | tail -n 1 | cut -f 1)
    sed -i "s|^${name}_TAG=.*|${name}_TAG=$latest|; s|^${name}_COMMIT=.*|${name}_COMMIT=$commit|" versions.env
    echo "${repository#*/} $latest"
fi
