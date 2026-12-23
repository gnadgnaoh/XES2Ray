#!/bin/sh
# Starts an Android emulator with root by Magisk: start.sh <API level> <kind of image> [options]
# It needs KVM, and goes on running when this is done. The options are for the emulator.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
package="system-images;android-$1;$2;x86_64"
shift 2
magisk=v31.1
work=$(mktemp -d)
tools="$ANDROID_HOME/cmdline-tools/latest/bin"
PATH="$ANDROID_HOME/emulator:$ANDROID_HOME/platform-tools:$PATH"
# The tools do not agree on where this is.
export ANDROID_AVD_HOME="$work/avd"
mkdir "$ANDROID_AVD_HOME"

yes 2> /dev/null | "$tools/sdkmanager" --licenses > /dev/null || true
"$tools/sdkmanager" emulator platform-tools "$package" > /dev/null
# The phone reaches the server for the test by this address, and finds it by its name.
server=198.51.100.7
sudo ip address add $server/32 dev lo
sudo nohup "$here/names.py" $server > names.log 2>&1 &
echo no | "$tools/avdmanager" --silent create avd --force --name phone --package "$package"
nohup emulator -avd phone -no-window -no-audio -no-boot-anim -no-snapshot -no-metrics \
    -gpu swiftshader -memory 4096 -cores 4 -dns-server $server "$@" > emulator.log 2>&1 &
emulator=$!

booted() {
    for _ in $(seq 120); do
        if [ "$(timeout 5 adb shell getprop sys.boot_completed 2> /dev/null)" = 1 ]; then
            return
        fi
        kill -0 $emulator
        sleep 2
    done
    echo "Android does not start" >&2
    exit 1
}
booted

cd "$work"
curl -fsSL --retry 3 -O "https://raw.githubusercontent.com/topjohnwu/Magisk/$magisk/scripts/avd_setup.sh"
curl -fsSL --retry 3 -o magisk.apk "https://github.com/topjohnwu/Magisk/releases/download/$magisk/Magisk-$magisk.apk"
sha256sum --check <<'SUMS'
b5735be0111720912f5d92f0f73661e72f88e7558eceb0b800eeb7a354078167  avd_setup.sh
89cefac0a318afa39fb3880c45c87b036c05bc1ebf02a7a715b7f8d7c26ac6e7  magisk.apk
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
