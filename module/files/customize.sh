# Runs while the module is installed.
. "$MODPATH/find.sh"

if [ -z "$(find_daemon)" ]; then
    ui_print "! Chưa thấy app XES2Ray. Module này chỉ bật app, nên hãy cài app trước khi khởi động lại máy."
    ui_print "! The app XES2Ray is missing. Install it, as this module only starts it."
fi
ui_print "- Bật \"Tự bật khi khởi động\" trong phần cài đặt của app để module có tác dụng."
ui_print "- Switch on \"Start with the phone\" in the settings of the app."
