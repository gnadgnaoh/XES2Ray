#!/bin/sh
# Starts an Android emulator with root by Magisk: start.sh <API level> <kind of image>
# It needs KVM, and goes on running when this is done.
set -eu

package="system-images;android-$1;$2;x86_64"
magisk=v31.1
work=$(mktemp -d)
tools="$ANDROID_HOME/cmdline-tools/latest/bin"
PATH="$ANDROID_HOME/emulator:$ANDROID_HOME/platform-tools:$PATH"

yes 2> /dev/null | "$tools/sdkmanager" --licenses > /dev/null || true
"$tools/sdkmanager" emulator platform-tools "$package" > /dev/null
echo no | "$tools/avdmanager" --silent create avd --force --name phone --package "$package"
nohup emulator -avd phone -no-window -no-audio -no-boot-anim -no-snapshot -no-metrics \
    -gpu swiftshader_indirect -memory 4096 -cores 4 > emulator.log 2>&1 &

booted() {
    timeout 240 adb wait-for-device shell 'until [ "$(getprop sys.boot_completed)" = 1 ]; do sleep 1; done'
}
booted

cd "$work"
curl -fsSL --retry 3 -O "https://raw.githubusercontent.com/topjohnwu/Magisk/$magisk/scripts/avd_setup.sh"
curl -fsSL --retry 3 -o magisk.apk "https://github.com/topjohnwu/Magisk/releases/download/$magisk/Magisk-$magisk.apk"
sha256sum magisk.apk
sha256sum --check <<'SUMS'
b5735be0111720912f5d92f0f73661e72f88e7558eceb0b800eeb7a354078167  avd_setup.sh
SUMS
# Programs have to be called what they are, without lib and .so.
unzip -q magisk.apk 'assets/*.sh' 'lib/x86_64/*' lib/x86/libmagisk.so
mkdir phone
mv avd_setup.sh magisk.apk assets/*.sh phone
mv lib/x86/libmagisk.so phone/magisk32
for program in lib/x86_64/lib*.so; do
    name=${program##*/lib}
    mv "$program" "phone/${name%.so}"
done
adb push phone/* /data/local/tmp > /dev/null
adb shell sh /data/local/tmp/avd_setup.sh
booted
adb shell '/system/xbin/su 0 magisk -v'
