#!/system/bin/sh
# Has the proxy go on if it was on when the phone was switched off, and if the user wants that. Some phones do
# not let apps start by themselves.
. "${0%/*}/find.sh"

daemon=$(find_daemon)
[ -n "$daemon" ] || exit 0
# Some of Android's settings matter to the proxy, and they come late.
until cmd settings get global private_dns_mode > /dev/null 2>&1; do sleep 1; done
"$daemon" boot
