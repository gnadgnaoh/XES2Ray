#!/usr/bin/env python3
"""Uses the release package on an Android emulator with root, the way a person would.

    test.py <package> <Xray for this machine> <directory for pictures and logs>

The proxy server runs on this machine. It knows a web server that nobody else can reach, so whoever
gets an answer from there went through the proxy. It also is the only one that knows this web server
by name, and by any name below that.
"""

import http.server
import json
import os
import pathlib
import re
import secrets
import shlex
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree

APP = "io.github.gnadgnaoh.xes2ray"
USER = "11111111-2222-4333-8444-555555555555"
# start.sh has given this machine an address like those on the internet. Android 17 lets an app only
# talk to neighbours if it has the permission for that.
SERVER, PORT = "198.51.100.7", 18443
WEB = 18080

HIDDEN, ADDRESS = "hidden.alt", "203.0.113.80"
# Everyone knows this name, but only the server says that it belongs to the web server.
KNOWN = "example.org"
GREETING = "you came through the proxy"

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
    file = RESULTS / f"{picture.count:02}-{name}.png"
    data = subprocess.run([ADB, "exec-out", "screencap", "-p"], capture_output=True, timeout=60).stdout
    if data.startswith(b"\x89PNG"):
        file.write_bytes(data)
    else:
        # On some versions only the emulator itself can take pictures.
        print(adb("emu", "screenrecord", "screenshot", str(file)).strip())


picture.count = 0


def prepare_fetch():
    """Puts a program on the phone that uses the network like an app."""
    tools = max(pathlib.Path(os.environ["ANDROID_HOME"], "build-tools").iterdir())
    with tempfile.TemporaryDirectory() as work:
        source = pathlib.Path(__file__).with_name("Fetch.java")
        subprocess.run(["javac", "--release", "11", "-d", work, source], check=True)
        subprocess.run([tools / "d8", "--min-api", "26", "--output", f"{work}/fetch.jar", f"{work}/Fetch.class"], check=True)
        adb("push", f"{work}/fetch.jar", "/data/local/tmp/fetch.jar")


def fetch(protocol, host, port=80):
    return shell(f"CLASSPATH=/data/local/tmp/fetch.jar app_process / Fetch {protocol} {host} {port}").strip()


def is_proxied():
    # Android would remember for a day that a name does not exist, so nobody may have asked for it before.
    return GREETING in fetch("tcp", f"{secrets.token_hex(4)}.{HIDDEN}")


def situation():
    """What helps to find out why there is no way through the proxy."""
    return "\n".join([
        fetch("tcp", HIDDEN), fetch("tcp", ADDRESS), str(programs()), daemon_log()[-3000:],
        root("iptables-save -c -t mangle; ip rule"),
    ])


def daemon_log():
    # Android may be too busy with itself to tell where the app is.
    daemon = root(f"ls -d /data/app/{APP}-*/lib /data/app/*/{APP}-*/lib 2> /dev/null").split("\n")[0] + "/x86_64/libxes2rayd.so"
    question = json.dumps({"id": 1, "method": "log"}).replace(" ", "")
    ask = f"(printf '\\000\\000\\000\\{len(question):03o}%s' '{question}'; sleep 1) | {daemon} ctl"
    return root(ask).replace("\\n", "\n")


def until(condition, limit=30):
    end = time.monotonic() + limit
    while not condition():
        if time.monotonic() > end:
            return False
        time.sleep(0.5)
    return True


def traces():
    """What there is of the proxy in the kernel."""
    rules = root("iptables-save; ip6tables-save; ls /sys/fs/bpf").splitlines()
    # Android's own rules start at 10000, except for the first one.
    ways = root("ip rule; ip -6 rule").splitlines()
    return [rule for rule in rules if re.search("XES_|xes2ray|bpf2socks", rule)] + [
        way for way in ways if 0 < int(way.split(":")[0]) < 10000
    ] + root("ip route show table 100; ip -6 route show table 100").splitlines()


def programs():
    """Those of the app that run right now, with their numbers."""
    return re.findall(r"/proc/(\d+)/exe -> .*lib(xes2rayd|xray|bpf2socks)\.so", root("ls -l /proc/*/exe 2> /dev/null"))


def running(name):
    return [number for number, program in programs() if program == name]


# This machine

class Web(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = GREETING.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *arguments):
        pass


class Packets(socketserver.BaseRequestHandler):
    def handle(self):
        self.request[1].sendto(GREETING.encode(), self.client_address)


def new_certificate():
    """Returns it as Xray wants it, along with its fingerprint."""
    certificate = json.loads(subprocess.run([XRAY, "tls", "cert", "--domain=proxy.alt", "--json"], stdout=subprocess.PIPE, check=True).stdout)
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as file:
        file.write("\n".join(certificate["certificate"]))
        file.flush()
        shown = subprocess.run([XRAY, "tls", "hash", "--cert", file.name], stdout=subprocess.PIPE, check=True, text=True).stdout
    return certificate, re.search(r"[0-9a-f]{64}", shown).group()


def serve(certificate):
    """Starts the proxy server and what is behind it."""
    for server in (http.server.ThreadingHTTPServer(("127.0.0.1", WEB), Web), socketserver.ThreadingUDPServer(("127.0.0.1", WEB), Packets)):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    config = {
        "log": {"loglevel": "info"},
        "dns": {"hosts": {f"domain:{HIDDEN}": ADDRESS, f"full:{KNOWN}": ADDRESS}, "servers": ["localhost"]},
        "inbounds": [{
            "port": PORT, "protocol": "vless",
            "settings": {"clients": [{"id": USER}], "decryption": "none"},
            "streamSettings": {
                "network": "xhttp", "xhttpSettings": {"path": "/way"},
                "security": "tls", "tlsSettings": {"certificates": [certificate]},
            },
        }],
        "outbounds": [
            {"tag": "free", "protocol": "freedom"},
            {"tag": "dns", "protocol": "dns"},
            # Without the rule Xray would not let others into this machine.
            {"tag": "web", "protocol": "freedom", "settings": {"redirect": f"127.0.0.1:{WEB}", "firewall": [{"action": "allow"}]}},
        ],
        "routing": {"rules": [
            {"port": 53, "outboundTag": "dns"},
            {"ip": [ADDRESS], "outboundTag": "web"},
            {"domain": [f"domain:{HIDDEN}"], "outboundTag": "web"},
        ]},
    }
    log = open(RESULTS / "server.log", "w")
    server = subprocess.Popen([XRAY, "run"], stdin=subprocess.PIPE, stdout=log, stderr=log)
    server.stdin.write(json.dumps(config).encode())
    server.stdin.close()
    return server


# The test

def step(name, good, details=lambda: ""):
    """`details` can tell more if it is not good."""
    print(f"{'ok    ' if good else 'FAILED'} {name}", flush=True)
    if not good:
        failed.append(name)
        picture("failed")
        print("       " + str(details()).replace("\n", "\n       "), flush=True)
    return good


def everything(link):
    # Android first uses the mobile network, as it is faster to be there.
    until(lambda: "wlan" in shell(f"ip route get {ADDRESS}"))
    step("without the proxy the hidden host cannot be reached", GREETING not in fetch("tcp", HIDDEN))
    fetch("udp", KNOWN, 9)

    print(adb("install", "-g" if API < 33 else "-r", str(PACKAGE), limit=180).strip())
    user = int(re.search(r"(?:userId|appId)=(\d+)", shell(f"dumpsys package {APP}")).group(1))
    allow(user, False)
    shell(f"am start -W -a android.intent.action.VIEW -d '{link}' {APP}/.MainActivity")
    step("the link becomes a server", find("Test server") is not None)
    picture("server")

    tap("Home")
    button = tap("Proxy")
    if API >= 33:
        tap("ALLOW")
    step("without root the app says so", find("not allowed to use root") is not None)
    picture("denied")

    allow(user, True)
    press(button)
    if not step("TPROXY works", until(is_proxied), situation):
        return
    step("UDP works, too", GREETING in fetch("udp", ADDRESS, 9), situation)
    if API >= 30:
        step("names are asked for anew", GREETING in fetch("udp", KNOWN, 9), lambda: fetch("udp", KNOWN, 9))
    time.sleep(2)
    picture("on")

    before = running("xray")
    shell(f"am force-stop {APP}")
    time.sleep(2)
    # Android 17 for emulators crashes when an app closes, as it cannot keep a picture of it.
    step("it goes on without the app", until(is_proxied, 60 if API == 37 else 0), situation)
    root("killall system_server")
    step("it goes on when Android starts again", until(is_proxied, 90), situation)
    step("all of that with the same Xray", running("xray") == before, programs)
    until(lambda: shell("getprop sys.boot_completed; service check package").count("not found") == 0)

    shell("svc wifi disable")
    step("it follows to the mobile network", until(is_proxied), situation)
    shell("svc wifi enable")
    time.sleep(8)
    step("it follows back to Wi-Fi", until(is_proxied), situation)

    root("setprop ctl.restart netd")
    time.sleep(3)
    step("it survives a restart of netd", until(is_proxied), situation)

    print(adb("install", "-r", str(PACKAGE), limit=180).strip())
    time.sleep(3)
    step("it goes on after an update of the app", until(is_proxied), situation)

    shell(f"am start -W {APP}/.MainActivity")
    time.sleep(4)
    picture("after-update")
    press(button)
    step("it can be switched off", until(lambda: not is_proxied()))
    step("Xray ends", until(lambda: not running("xray")), programs)
    step("nothing is left behind", not traces(), lambda: "\n".join(traces()))
    picture("off")

    tap("Settings")
    picture("settings")
    tap("Mode")
    tap("BPF2SOCKS")
    tap("Home")
    tap("Proxy")
    works = until(is_proxied)
    picture("bpf2socks")
    step("BPF2SOCKS works", works or KERNEL < (5, 2), situation)
    if works:
        press(button)
        step("it can be switched off, too", until(lambda: not is_proxied()))
    shell(f"am force-stop {APP}")
    step("nothing goes on running", until(lambda: not programs()), programs)


def allow(user, good):
    """Answers for the owner of the phone whether the app gets root."""
    root(f"magisk --sqlite 'REPLACE INTO policies (uid,policy,until,logging,notification) VALUES({user},{2 if good else 1},0,1,1)'")


def look_at_logs():
    log = adb("logcat", "-d", limit=120)
    (RESULTS / "logcat.txt").write_text(log)
    crashes = re.findall(rf".*(?:FATAL EXCEPTION|ANR in {APP}|Fatal signal).*(?:\n.*){{0,12}}", log)
    ours = [crash for crash in crashes if "xes2ray" in crash or "libxray" in crash]
    step("nothing crashed", not ours, lambda: "\n".join(ours[:3]))
    denied = sorted({re.sub(r".*(avc: +denied)", r"\1", line) for line in log.splitlines() if "avc: " in line and re.search(r"xes2ray|libxray|bpf2socks", line)})
    print(f"{len(denied)} refusals by SELinux about us\n  " + "\n  ".join(denied[:20]))


def main():
    print(f"Android with API {API} on Linux {'.'.join(map(str, KERNEL))}")
    for animation in ("window_animation_scale", "transition_animation_scale", "animator_duration_scale"):
        shell(f"settings put global {animation} 0")
    certificate, fingerprint = new_certificate()
    server = serve(certificate)
    prepare_fetch()
    try:
        everything(
            f"vless://{USER}@{SERVER}:{PORT}?encryption=none&type=xhttp&path=%2Fway"
            f"&security=tls&sni=proxy.alt&alpn=h2&pcs={fingerprint}#Test%20server",
        )
    except Exception as error:
        step(f"the test stopped: {error}", False, situation)
    finally:
        look_at_logs()
        server.terminate()
    print(f"\n{'FAILED: ' + ', '.join(failed) if failed else 'all good'}")
    sys.exit(bool(failed))


main()
