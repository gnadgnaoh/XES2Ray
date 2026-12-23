#!/system/bin/sh
# The button in the manager of modules switches the proxy. Other programs can also say start or stop.
. "${0%/*}/find.sh"

daemon=$(find_daemon)
if [ -z "$daemon" ]; then
    echo "Chưa cài app XES2Ray. The app XES2Ray is not installed."
    exit 1
fi
"$daemon" "${1:-toggle}"
