#!/bin/sh
# Builds Xray for this computer into xray/out/host/xray. It is not in the app, but tests need a server.
set -eu
cd "$(dirname "$0")"
./source.sh
mkdir -p out/host
cd src
CGO_ENABLED=0 go build -o ../out/host/xray -trimpath -buildvcs=false -ldflags="-s -w -buildid= -checklinkname=0" ./main
