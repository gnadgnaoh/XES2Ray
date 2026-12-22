#!/bin/sh
# Writes down every JSON option of a VLESS outbound that the pinned Xray has. The core tests compare the
# list with the server editor, so that a new option cannot go unnoticed.
set -eu
cd "$(dirname "$0")"
./source.sh
overlay=$(mktemp)
trap 'rm -f "$overlay"' EXIT
printf '{"Replace": {"%s": "%s"}}\n' "$PWD/src/infra/conf/zz_fields_test.go" "$PWD/fields/fields_test.go" > "$overlay"
export FIELDS_OUT="$PWD/../core/src/test/resources/xray-fields.json"
cd src
go test -overlay "$overlay" -run '^TestFields$' -count=1 ./infra/conf
