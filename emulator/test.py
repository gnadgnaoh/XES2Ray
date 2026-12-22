#!/usr/bin/env python3
"""Uses the release package on an Android emulator with root, the way a person would.

    test.py <package> <Xray for this machine> <directory for pictures and logs>

The proxy server runs on this machine. It knows a web server that nobody else can reach, so whoever
gets an answer from there went through the proxy.
"""

import http.server
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree

APP = "io.github.gnadgnaoh.xes2ray"
USER = "11111111-2222-4333-8444-555555555555"
PORT = 18443
WEB = 18080

HIDDEN = "http://hidden.example/"
LINK = f"vless://{USER}@10.0.2.2:{PORT}?type=ws&path=%2Fway&encryption=none&security=none#Test%20server"

PACKAGE, XRAY, RESULTS = (pathlib.Path(argument).resolve() for argument in sys.argv[1:4])
ADB = pathlib.Path(os.environ["ANDROID_HOME"], "platform-tools", "adb")
RESULTS.mkdir(parents=True, exist_ok=True)
failed = []


# The phone

def adb(*arguments, limit=60):
    done = subprocess.run([ADB, *arguments], capture_output=True, timeout=limit)
    return (done.stdout + done.stderr).decode(errors="replace").replace("\r\n", "\n")


def shell(command, **options):
    return adb("shell", command, **options)


def root(command, **options):
    return shell("/system/xbin/su 0 sh -c " + shlex.quote(command), **options)


API = int(shell("getprop ro.build.version.sdk"))
KERNEL = tuple(map(int, re.match(r"(\d+)\.(\d+)", shell("uname -r")).groups()))


class Node:
    def __init__(self, node):
        self.names = [node.get("text"), node.get("content-desc")]
        left, top, right, bottom = map(int, re.findall(r"\d+", node.get("bounds")))
        self.middle = (left + right) // 2, (top + bottom) // 2


def nodes():
    """What is on the screen. It only works while nothing moves."""
    root("rm -f /data/local/tmp/screen.xml")
    shell("uiautomator dump /data/local/tmp/screen.xml")
    text = root("cat /data/local/tmp/screen.xml")
    if "<hierarchy" not in text:
        return []
    return [Node(node) for node in xml.etree.ElementTree.fromstring(text).iter("node")]


def find(name, limit=20):
    """Waits for something called `name`."""
    end = time.monotonic() + limit
    while True:
        seen = nodes()
        for fits in (lambda text: text == name, lambda text: name in text):
            for node in seen:
                if any(text and fits(text) for text in node.names):
                    return node
        if time.monotonic() > end:
            return None


def tap(name, limit=20):
    node = find(name, limit)
    if node is None:
        texts = sorted({text for node in nodes() for text in node.names if text})
        raise AssertionError(f"there is no '{name}' among {texts}")
    press(node.middle)
    return node.middle


def press(place):
    shell("input tap %d %d" % place)


def picture(name):
    picture.count += 1
    data = subprocess.run([ADB, "exec-out", "screencap", "-p"], capture_output=True, timeout=60).stdout
    (RESULTS / f"{picture.count:02}-{name}.png").write_bytes(data)


picture.count = 0


def fetch(url, limit=5):
    return shell(f"/data/local/tmp/busybox wget -q -T {limit} -O - {url} 2>&1", limit=limit + 60)


def is_proxied():
    return "you came through the proxy" in fetch(HIDDEN)


def until(condition, limit=30):
    end = time.monotonic() + limit
    while not condition():
        if time.monotonic() > end:
            return False
        time.sleep(0.5)
    return True


def traces():
    """What the proxy could leave behind."""
    text = root("iptables-save; ip6tables-save; ip rule; ip -6 rule; ip route show table 100; ip -6 route show table 100")
    return [re.sub(r"\[\d+:\d+\]", "", line) for line in text.splitlines() if not line.startswith("#")]


def programs():
    return re.findall(r"\S*(?:xes2rayd|libxray|libbpf2socks)\S*", root("ps -A -o ARGS 2>/dev/null || ps"))


# This machine

class Web(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"you came through the proxy\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *arguments):
        pass


def serve():
    """Starts the proxy server and the web server behind it."""
    web = http.server.ThreadingHTTPServer(("127.0.0.1", WEB), Web)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    config = {
        "log": {"loglevel": "info"},
        "dns": {"hosts": {"hidden.example": "203.0.113.80"}, "servers": ["localhost"]},
        "inbounds": [{
            "port": PORT, "protocol": "vless",
            "settings": {"clients": [{"id": USER}], "decryption": "none"},
            "streamSettings": {"network": "ws", "wsSettings": {"path": "/way"}},
        }],
        "outbounds": [
            {"tag": "free", "protocol": "freedom"},
            {"tag": "dns", "protocol": "dns"},
            {"tag": "web", "protocol": "freedom", "settings": {"redirect": f"127.0.0.1:{WEB}"}},
        ],
        "routing": {"rules": [
            {"port": 53, "outboundTag": "dns"},
            {"ip": ["203.0.113.80"], "outboundTag": "web"},
            {"domain": ["full:hidden.example"], "outboundTag": "web"},
        ]},
    }
    log = open(RESULTS / "server.log", "w")
    server = subprocess.Popen([XRAY, "run"], stdin=subprocess.PIPE, stdout=log, stderr=log)
    server.stdin.write(json.dumps(config).encode())
    server.stdin.close()
    return server


# The test

def step(name, good, details=""):
    print(f"{'ok    ' if good else 'FAILED'} {name}", flush=True)
    if not good:
        failed.append(name)
        if details:
            print("       " + str(details).replace("\n", "\n       "), flush=True)
        picture("failed")
    return good


def everything():
    before = traces()
    step("without the proxy the hidden host cannot be reached", not is_proxied())

    print(adb("install", "-g" if API < 33 else "-r", str(PACKAGE), limit=180).strip())
    user = int(re.search(r"userId=(\d+)", shell(f"dumpsys package {APP}")).group(1))
    allow(user, False)
    shell(f"am start -W -a android.intent.action.VIEW -d '{LINK}' {APP}/.MainActivity")
    step("the link becomes a server", find("Test server") is not None)
    picture("server")

    tap("Home")
    tap("Proxy")
    step("without root the app says so", find("not allowed to use root") is not None)
    picture("denied")

    allow(user, True)
    button = tap("Proxy")
    if API >= 33:
        tap("Allow")
    step("TPROXY works", until(is_proxied), root("iptables -t mangle -S; ip rule"))
    time.sleep(2)
    picture("on")

    shell(f"am force-stop {APP}")
    time.sleep(2)
    step("it goes on without the app", is_proxied(), programs())

    shell("svc wifi disable")
    step("it follows to the mobile network", until(is_proxied), root("ip rule"))
    shell("svc wifi enable")
    time.sleep(8)
    step("it follows back to Wi-Fi", until(is_proxied), root("ip rule"))

    root("setprop ctl.restart netd")
    time.sleep(3)
    step("it survives a restart of netd", until(is_proxied), root("iptables -t mangle -S; ip rule"))

    print(adb("install", "-r", str(PACKAGE), limit=180).strip())
    time.sleep(3)
    step("it goes on after an update of the app", until(is_proxied), programs())

    shell(f"am start -W {APP}/.MainActivity")
    time.sleep(4)
    picture("after-update")
    press(button)
    step("it can be switched off", until(lambda: not is_proxied()))
    time.sleep(7)
    after = traces()
    step("nothing is left behind", after == before, difference(before, after))
    step("nothing goes on running", not programs(), programs())
    picture("off")

    tap("Settings")
    picture("settings")
    tap("Mode")
    tap("BPF2SOCKS")
    tap("Home")
    press(button)
    works = until(is_proxied)
    picture("bpf2socks")
    step("BPF2SOCKS works", works or KERNEL < (5, 2), texts())
    if works:
        press(button)
        step("it can be switched off, too", until(lambda: not is_proxied()))


def allow(user, good):
    """Answers for the owner of the phone whether the app gets root."""
    root(f"magisk --sqlite 'REPLACE INTO policies (uid,policy,until,logging,notification) VALUES({user},{2 if good else 1},0,1,1)'")


def texts():
    return [text for node in nodes() for text in node.names if text]


def difference(before, after):
    return "\n".join([f"- {line}" for line in before if line not in after] + [f"+ {line}" for line in after if line not in before])


def look_at_logs():
    log = adb("logcat", "-d", limit=120)
    (RESULTS / "logcat.txt").write_text(log)
    (RESULTS / "daemon.txt").write_text(root("cat /data/adb/xes2ray/*.log"))
    crashes = re.findall(rf".*(?:FATAL EXCEPTION|ANR in {APP}|Fatal signal).*(?:\n.*){{0,12}}", log)
    ours = [crash for crash in crashes if "xes2ray" in crash or "libxray" in crash]
    step("nothing crashed", not ours, "\n".join(ours[:3]))
    denied = sorted({re.sub(r".*(avc: +denied)", r"\1", line) for line in log.splitlines() if "avc: " in line and re.search(r"xes2ray|libxray|bpf2socks", line)})
    print(f"{len(denied)} refusals by SELinux about us\n  " + "\n  ".join(denied[:20]))


def main():
    print(f"Android with API {API} on Linux {'.'.join(map(str, KERNEL))}")
    for animation in ("window_animation_scale", "transition_animation_scale", "animator_duration_scale"):
        shell(f"settings put global {animation} 0")
    server = serve()
    try:
        everything()
    except Exception as error:
        step(f"the test stopped: {error}", False)
    finally:
        look_at_logs()
        server.terminate()
    print(f"\n{'FAILED: ' + ', '.join(failed) if failed else 'all good'}")
    sys.exit(bool(failed))


main()
