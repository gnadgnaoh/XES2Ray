# Prints where the daemon is. It comes with the app, so that both always have the same version.
find_daemon() {
    app=io.github.gnadgnaoh.xes2ray
    # After an update the old one may still be there for a moment.
    case "$(uname -m)" in
        aarch64|x86_64)
            ls -t /data/app/*/"$app"-*/lib/*64/libxes2rayd.so /data/app/"$app"-*/lib/*64/libxes2rayd.so 2>/dev/null | head -n 1 | grep . && return
            ;;
    esac
    ls -t /data/app/*/"$app"-*/lib/*/libxes2rayd.so /data/app/"$app"-*/lib/*/libxes2rayd.so 2>/dev/null | head -n 1
}
