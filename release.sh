#!/bin/sh
# Gathers what belongs to a release in release/, when everything has been built and signed. What has changed is told
# in release.md.
set -eu
cd "$(dirname "$0")"
# What everyone can see of our signing key. Android only lets a package with the same one replace the app.
certificate=b223837a8734ea32181400e473313dd73b3fb74e543beb4650dc832a0e0bac9c
version=$(sed -n 's/^ *versionName = "\(.*\)"$/\1/p' app/build.gradle.kts)
code=$(sed -n 's/^ *versionCode = //p' app/build.gradle.kts)
tools=$ANDROID_HOME/build-tools/$(ls "$ANDROID_HOME/build-tools" | sort -V | tail -n 1)
page=https://github.com/${GITHUB_REPOSITORY:-gnadgnaoh/XES2Ray}/releases/download/v$version

# There has to be something to tell.
sed -n "/^## $version\$/,/^## /p" CHANGELOG.md | sed '/^## /d' > release.md
grep -q . release.md

rm -rf release
mkdir release
for abi in arm64-v8a armeabi-v7a x86_64 x86 universal; do
    apk=app/build/outputs/apk/release/app-$abi-release.apk
    "$tools/aapt2" dump badging "$apk" | grep -q "^package:.* versionCode='$code' versionName='$version'"
    "$tools/apksigner" verify --print-certs "$apk" | grep -q "SHA-256 digest: $certificate"
    "$tools/zipalign" -c -P 16 4 "$apk"
    cp "$apk" "release/XES2Ray-$version-$abi.apk"
done
unzip -p module/out/XES2Ray-module.zip module.prop | grep -q "^versionCode=$code\$"
cp module/out/XES2Ray-module.zip "release/XES2Ray-module-$version.zip"
# Tells what is at the addresses that the core writes into its log after a mistake.
(cd xes2ray-core/out && zip -q -X - */symbols -x 'host/*') > "release/XES2Ray-core-symbols-$version.zip"

cd release
# With this Magisk and KernelSU find out about a new module.
jq -n --arg version "$version" --argjson code "$code" --arg zip "$page/XES2Ray-module-$version.zip" \
    --arg log "https://raw.githubusercontent.com/${GITHUB_REPOSITORY:-gnadgnaoh/XES2Ray}/v$version/CHANGELOG.md" \
    '{ version: $version, versionCode: $code, zipUrl: $zip, changelog: $log }' > module.json
sha256sum XES2Ray-* > SHA256SUMS
echo "v$version"
