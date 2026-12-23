#!/bin/sh
# Packs the module for Magisk, KernelSU and APatch into module/out/XES2Ray-module.zip.
set -eu
cd "$(dirname "$0")"

value() { sed -n "s/^ *$1 = \"\{0,1\}\([^\"]*\)\"\{0,1\}$/\1/p" ../app/build.gradle.kts; }
version=$(value versionName)
code=$(value versionCode)
[ -n "$version" ] && [ -n "$code" ]

rm -rf out
mkdir out
cp -r files out/files
sed -i "s/@VERSION@/$version/; s/@CODE@/$code/" out/files/module.prop
chmod 755 out/files/*.sh out/files/META-INF/com/google/android/update-binary
(cd out/files && zip -q -X -r ../XES2Ray-module.zip .)
rm -r out/files
