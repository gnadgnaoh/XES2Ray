#!/usr/bin/env python3
"""Uses the release package on an Android emulator with root, the way a person would.

    test.py <package> <Xray for this machine> <directory for pictures and logs> <part>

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
# start.sh has given this machine an address like those on the internet, as Android 17 lets an app only
# talk to neighbours if it has the permission for that. The phone's DNS server knows it by this name.
SERVER, PORT = "proxy.alt", 18443
SERVER_ADDRESS = "198.51.100.7"
WEB = 18080

HIDDEN, ADDRESS = "hidden.alt", "203.0.113.80"
# Everyone knows this name, but only the server says that it belongs to the web server.
KNOWN = "example.org"
GREETING = "you came through the proxy"

# This machine also is the server of a VPN. Whoever uses it finds another web server there.
TUNNEL, INSIDE, IN_TUNNEL, IN_VPN = 51820, "10.77.0.1", "10.77.0.2", "you came through the VPN"
# The user of the app that has it open, if there is one.
VPN_APP = 19321

OTHERS = ("REDIRECT + TPROXY", "TUN")

# There is nothing at this address.
NOBODY = "203.0.113.81"

# Providers for private DNS. Nobody answers at the last one.
PROVIDER, OTHER, GOOGLE, SILENT = "dns.nextdns.io", "one.one.one.one", "dns.google", "example.org"

PACKAGE, XRAY, RESULTS = (pathlib.Path(argument).resolve() for argument in sys.argv[1:4])
MODULE = pathlib.Path(__file__).resolve().parents[1] / "module/out/XES2Ray-module.zip"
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


def wifi(change):
    """After a restart of Android 8 only root may do that."""
    root(f"svc wifi {change}")
    if change == "disable":
        # Who switches it on again too early may wait for minutes until Android looks for a network.
        until(lambda: not is_on_wifi(), 20)


def is_on_wifi():
    return "inet " in root("ip -4 addr show wlan0")


def network():
    """Android's number for the one that apps use, if there is any."""
    number = re.search(r"Active default network: (\d+)", shell("dumpsys connectivity"))
    return number and number[1]


def is_on_mobile():
    text = shell("dumpsys connectivity")
    number = re.search(r"Active default network: (\d+)", text)
    return bool(number and re.search(rf"NetworkAgentInfo.*\bnetwork\{{{number[1]}\}}.*Transports: CELLULAR", text))


def version():
    """The API level of Android, which may need a moment before it answers at all."""
    while not (answer := shell("getprop ro.build.version.sdk").strip()).isdigit():
        time.sleep(1)
    return int(answer)


API = version()
KERNEL = tuple(map(int, re.match(r"(\d+)\.(\d+)", shell("uname -r")).groups()))


class Node:
    def __init__(self, node):
        self.names = [node.get("text"), node.get("content-desc")]
        self.package = node.get("package")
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


def named(seen, name):
    for fits in (lambda text: text == name, lambda text: name in text):
        for node in seen:
            if any(text and fits(text) for text in node.names):
                return node


def find(name, limit=20):
    """Waits for something called `name`."""
    end = time.monotonic() + limit
    while True:
        seen = nodes()
        if node := named(seen, name):
            return node
        if named(seen, "isn't responding") and (wait := named(seen, "Wait")):
            # The emulator is slow, and Android itself does not stand that.
            shell("input tap %d %d" % wait.middle)
        elif (window := named(seen, " stopp")) and window.package == "android" \
                and "XES2Ray" not in "".join(window.names):
            # An app that came with Android has crashed. The first time there is no button for closing it.
            button = named(seen, "Close app")
            shell("input tap %d %d" % button.middle if button else "input keyevent BACK")
        elif time.monotonic() > end:
            return None


def scroll(direction):
    width, height = map(int, re.findall(r"(\d+)x(\d+)", shell("wm size"))[-1])
    low, high = height * 3 // 4, height // 4
    begin, end = (low, high) if direction == "down" else (high, low)
    shell(f"input swipe {width // 2} {begin} {width // 2} {end} 300")
    time.sleep(1)


def tap(name, limit=20):
    node = find(name, limit)
    if node is None:
        # Notifications may be in front of it.
        shell("cmd statusbar collapse")
    # The rest of the page may be past the edge of a small screen.
    for direction in ("down", "up", "up"):
        if node is None:
            scroll(direction)
            node = find(name, 3)
    if node is None:
        texts = sorted({text for node in nodes() for text in node.names if text})
        raise AssertionError(f"there is no '{name}' among {texts}")
    places[name] = node.middle
    tap_again(name)


places = {}


def tap_again(name):
    """The clock on the first page moves all the time, but what was there before still is."""
    shell("input tap %d %d" % places[name])


def turn_to(page, *entries):
    """Opens one of the pages that have a button at the bottom, on which there is one of the `entries`. A phone
    that is busy does not notice every touch."""
    if page not in places:
        tap(page)

    def is_open():
        tap_again(page)
        if until(lambda: any(named(nodes(), entry) for entry in entries), 5):
            return True
        # It may have been seen while everything was still moving.
        if button := find(page, 1):
            places[page] = button.middle
        return False
    until(is_open)


def turn_to_networks():
    """The list may still move when it is touched, and then something else opens or nothing at all."""
    def is_open():
        turn_to("Settings", "Mode", "QUIC in apps", "About")
        tap("For each network")
        if find("When the phone moves to one of these networks", 5):
            return True
        back()
        return False
    until(is_open, 60)


def choose(setting, value):
    turn_to("Settings", "Mode", "QUIC in apps", "About")
    tap(setting)
    tap(value)
    if value == "VPN":
        agree()
    # The dialog takes a moment to go.
    time.sleep(1)
    tap_again("Home")


def agree():
    """Android asks whether the app may have a VPN, unless it remembers the answer."""
    if find("Connection request", 5):
        tap("OK")


def open_app():
    """Android itself may just be starting again. Version 17 does that on emulators when an app closes, as
    it cannot keep a picture of it."""
    def is_open():
        shell(f"am start -W {APP}/.MainActivity")
        time.sleep(3)
        front = shell("dumpsys window | grep mCurrentFocus")
        if re.search("Not Responding|Application Error", front):
            # Whoever looks for something also gets rid of that.
            find(APP, 1)
        return APP in front
    until(is_open, 90)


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


def prepare_programs():
    """Puts one on the phone that uses the network like an app, and one that shares it."""
    sdk = pathlib.Path(os.environ["ANDROID_HOME"])
    d8 = max(sdk.glob("build-tools/*/d8"))
    android = max(sdk.glob("platforms/android-*/android.jar"))
    with tempfile.TemporaryDirectory() as work:
        sources = pathlib.Path(__file__).parent.glob("*.java")
        subprocess.run(["javac", "--release", "11", "-nowarn", "-classpath", android, "-d", work, *sources], check=True)
        classes = pathlib.Path(work).glob("*.class")
        subprocess.run([d8, "--min-api", "26", "--lib", android, "--output", f"{work}/programs.jar", *classes], check=True)
        adb("push", f"{work}/programs.jar", "/data/local/tmp/programs.jar")


JAVA = "CLASSPATH=/data/local/tmp/programs.jar app_process /"
FETCH = f"{JAVA} Fetch"


def fetch(protocol, host, port=80):
    return shell(f"{FETCH} {protocol} {host} {port}").strip()


class Laptop:
    """It gets its network from Android itself, which believes that there is a cable. The other end of that is in
    a network namespace of its own."""
    TOOLS = "/data/local/tmp/busybox"

    def __init__(self):
        # Android 16 only takes devices of virtual machines this way, and versions before that only those of others.
        self.device = "avf_tap_fixed" if API >= 36 else "wlan9"
        root(f"ip link add {self.device} type veth peer name laptop")
        # There is a namespace as long as someone is in it.
        note = "/data/local/tmp/laptop"
        waits = f"{self.TOOLS} unshare -n sh -c 'echo $$ > {note}; exec sleep 3000'"
        root(f"rm -f {note}; {waits} < /dev/null > /dev/null 2>&1 &")
        until(lambda: root(f"cat {note}").strip().isdigit())
        self.home = root(f"cat {note}").strip()
        print(root(f"ip link set laptop netns {self.home} && ip link set {self.device} up").strip())

    def do(self, command, **options):
        """A real laptop is not one of the phone's processes, which bpf2socks all looks at. It only leaves out those
        of its own group."""
        return root(f"{self.TOOLS} nsenter -t {self.home} -n /system/xbin/su 0,8642 sh -c {shlex.quote(command)}", **options)

    def connects(self):
        """Android has to share its network again whenever it has started again."""
        shared = lambda: f"iif {self.device} " in root("ip rule")
        if shared():
            return True
        time.sleep(2)
        print(shell("/system/xbin/su 1000 sh -c " + shlex.quote(f"{JAVA} Share {self.device}")).strip())
        address = lambda: re.search(r"inet ((\d+\.\d+\.\d+)\.(\d+))/(\d+)", root(f"ip -4 address show dev {self.device}"))
        if not until(address):
            return False
        self.gateway, net, last, length = address().groups()
        own = 77 if last != "77" else 78
        self.do(f"ip address flush dev laptop; ip address add {net}.{own}/{length} dev laptop; ip link set lo up; ip link set laptop up")
        self.do(f"ip route add default via {self.gateway}")
        # Then Android has also found a network for it.
        return until(shared)

    def fetch(self, protocol, host, port=80):
        return self.do(f"{FETCH} {protocol} {host} {port}").strip()

    def finds(self, name):
        return self.do(f"{self.TOOLS} nslookup {name} {self.gateway}")

    def state(self):
        parts = ["ip address; ip route", "ip neighbour"]
        return "\n".join([situation(), *map(self.do, parts), root("ip rule; ip address"), shell("dumpsys tethering | head -n 60")])


def finds_names():
    """Android itself asks for such names to see whether a provider for private DNS answers."""
    return bool(re.fullmatch("[0-9a-f.:]+", fetch("name", f"{secrets.token_hex(4)}-dnsotls-ds.metric.gstatic.com")))


def has_internet():
    """What Android thinks about the network that apps use."""
    text = shell("dumpsys connectivity")
    networks = re.findall(r"NetworkAgentInfo ?\{.*", text)
    number = re.search(r"Active default network: (\d+)", text)
    vpn = [network for network in networks if re.search(r"Transports: \S*VPN", network)]
    default = [network for network in networks if number and f"network{{{number[1]}}}" in network]
    # Elsewhere there is also whether it once was so.
    abilities = re.search(r" Capabilities: (\S+)", "".join(vpn or default))
    return bool(abilities) and "VALIDATED" in abilities[1].split("&")


def is_proxied():
    # Android would remember for a day that a name does not exist, so nobody may have asked for it before.
    return GREETING in fetch("tcp", f"{secrets.token_hex(4)}.{HIDDEN}")


def situation():
    """What helps to find out why there is no way through the proxy."""
    situation.count += 1
    file = RESULTS / f"report-{situation.count:02}.txt"
    fetched = [fetch("tcp", HIDDEN), fetch("tcp", ADDRESS), str(programs())]
    package = shell(f"pm path {APP}").strip().removeprefix("package:").rpartition("/")[0]
    file.write_text(root(f"{package}/lib/x86_64/libxes2rayd.so report {VPN}", limit=300))
    lines = [line for line in file.read_text().splitlines() if re.search(r"\[(Info|Warning|Error)] daemon/", line)]
    # The time comes first, here and in what the app has noted.
    notes = root(f"tail -n 40 /data/data/{APP}/no_backup/notes.txt").splitlines()
    return "\n".join([*fetched, *sorted(lines + notes)[-45:], f"There is more in {file.name}"])


situation.count = 0


# Where the daemon lives, and where it does so without root.
ROOT, VPN = "/data/adb/xes2ray", f"/data/data/{APP}/files/vpn"


def silent_provider(directory):
    """What the app gets to know about private DNS."""
    try:
        return json.loads(root(f"{FETCH} status {directory}/ctl.sock"))["data"].get("silentProvider", "")
    except ValueError:
        return "no daemon"


def until(condition, limit=30):
    end = time.monotonic() + limit
    while not condition():
        if time.monotonic() > end:
            return False
        time.sleep(0.5)
    return True


def tunnels():
    """The devices of VPNs. Each new one gets another number."""
    return re.findall(r"(\d+): (tun\d+)", shell("ip link"))


def traces():
    """What there is of the proxy in the kernel."""
    rules = root("iptables-save; ip6tables-save; ls /sys/fs/bpf").splitlines()
    # Android's own rules start at 10000, except for the first one.
    ways = root("ip rule; ip -6 rule").splitlines()
    return [rule for rule in rules if re.search("XES_|xes2ray|bpf2socks", rule)] + [
        way for way in ways if 0 < int(way.split(":")[0]) < 10000
    ] + root("ip route show table 100; ip -6 route show table 100; ip link | grep xes0").splitlines()


def programs():
    """Those of the app that run right now, with their numbers."""
    return re.findall(r"/proc/(\d+)/exe -> .*lib(xes2rayd|xes2ray-core|bpf2socks)\.so", root("ls -l /proc/*/exe 2> /dev/null"))


def running(name):
    return [number for number, program in programs() if program == name]


def cores():
    return running("xes2ray-core")


# This machine

class Web(http.server.BaseHTTPRequestHandler):
    greeting = GREETING

    def do_GET(self):
        body = self.greeting.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *arguments):
        pass


class Packets(socketserver.BaseRequestHandler):
    greeting = GREETING

    def handle(self):
        self.request[1].sendto(self.greeting.encode(), self.client_address)


class WebInVpn(Web):
    """The proxy server gets here, too, but not with the address of the phone."""
    @property
    def greeting(self):
        return IN_VPN if self.client_address[0] == IN_TUNNEL else GREETING


class PacketsInVpn(Packets):
    greeting = WebInVpn.greeting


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
            {"tag": "vpn", "protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}},
            {"tag": "silence", "protocol": "freedom", "settings": {"redirect": f"{NOBODY}:853"}},
        ],
        "routing": {"rules": [
            {"port": 53, "outboundTag": "dns"},
            {"ip": [ADDRESS], "port": 853, "outboundTag": "silence"},
            {"network": "udp", "port": TUNNEL, "outboundTag": "vpn"},
            {"ip": [ADDRESS], "outboundTag": "web"},
            {"domain": [f"domain:{HIDDEN}"], "outboundTag": "web"},
        ]},
    }
    log = open(RESULTS / "server.log", "w")
    # The firewall can tell it from the emulator by its user.
    server = subprocess.Popen(["sudo", XRAY, "run"], stdin=subprocess.PIPE, stdout=log, stderr=log)
    server.stdin.write(json.dumps(config).encode())
    server.stdin.close()
    return server


# The test

def step(name, good, details=lambda: ""):
    """`details` can tell more if it is not good. The time is that since the last step."""
    print(f"{'ok    ' if good else 'FAILED'} {name}, {time.monotonic() - step.last:.0f} s", flush=True)
    if not good:
        failed.append(name)
        picture("failed")
        print("       " + str(details()).replace("\n", "\n       "), flush=True)
    step.last = time.monotonic()
    return good


step.last = time.monotonic()


def everything(link):
    step("without the proxy the hidden host cannot be reached", GREETING not in fetch("tcp", HIDDEN))
    fetch("udp", KNOWN, 9)

    install("-g" if API < 33 else "-r")
    allow(False)
    open_link(link)
    step("the link becomes a server", find("Test server") is not None)
    picture("server")

    tap("Settings")
    tap("Home")
    tap("Proxy")
    if API >= 33:
        tap("ALLOW")
    step("without root the app says so", find("not allowed to use root") is not None)
    picture("denied")
    attempt(without_root)

    allow(True)
    attempt(with_tproxy)
    attempt(with_bpf2socks)


def open_link(link):
    shell(f"am start -W -a android.intent.action.VIEW -d '{link}' {APP}/.MainActivity")


def attempt(part, *arguments):
    """Whatever comes after it is worth a try, too."""
    try:
        part(*arguments)
    except Exception as error:
        step(f"{part.__name__} stopped: {error}", False, situation)
    # Something may have kept the test from doing this.
    root(f"{FETCH} stop {ROOT}/ctl.sock")
    shell(f"am force-stop {APP}")
    if not step("nothing goes on running", until(lambda: not programs(), 20), programs):
        root("killall libxes2rayd.so")
        until(lambda: not programs())
    step("nothing is left behind", not traces(), lambda: "\n".join(traces()))


def install(option):
    print(adb("install", option, str(PACKAGE), limit=180).strip())


def works(mode, limit=30):
    if not step(f"{mode} works", until(is_proxied, limit), situation):
        return False
    # After a change there may be two for a moment.
    step("one core does all of it", until(lambda: len(cores()) == 1, 10), programs)
    step("UDP works, too", GREETING in fetch("udp", ADDRESS, 9), situation)
    if API >= 30 or mode == "VPN":
        answer = fetch("udp", KNOWN, 9)
        step("names are asked for anew", GREETING in answer, lambda: answer)
    time.sleep(2)
    picture(mode)
    return True


def reports(mode, *more):
    """The user sends everything to whoever has to find a mistake."""
    tap("Log")
    picture("log")
    tap("Report a problem")
    tap("Share")
    text = lambda: root(f"cat /data/data/{APP}/cache/reports/*.txt", limit=300)
    # xes2rayd ends with its log.
    parts = ["Settings(", "===== ip -s address", "===== logcat", "daemon/engine: ", "XES2Ray Core 0", "accepted tcp:", *more]
    missing = lambda: [part for part in parts if part not in text()]
    step("there is a report with everything", until(lambda: not missing(), 90), missing)
    (RESULTS / f"report-{mode}.txt").write_text(text())
    step("nobody can use the server with it", USER not in text())
    if mode != "VPN":
        looks = re.findall(r"private_dns: recheck: (.*)", text())
        step("Android has looked at the network again", looks and all("status(0)" in look for look in looks), lambda: looks)
    picture("share")

    def is_back():
        shell("input keyevent BACK")
        time.sleep(2)
        return APP in shell("dumpsys window | grep mCurrentFocus")
    until(is_back)
    shell("input keyevent BACK")


def telephony():
    """What Android's telephony has to say about its network."""
    telephony.count += 1
    file = RESULTS / f"telephony-{telephony.count:02}.txt"
    file.write_text(adb("logcat", "-b", "radio", "-d"))
    return "\n".join([*file.read_text().splitlines()[-40:], f"There is more in {file.name}"])


telephony.count = 0


def follows_networks():
    wifi("disable")
    step("there is a mobile network", until(is_on_mobile), telephony)
    step("it follows to the mobile network", until(is_proxied), situation)
    # It comes back with the same address, but Android leads nothing there that belongs to the one before.
    before = network()
    root("svc data disable")
    gone = until(lambda: not network())
    root("svc data enable")
    step("the mobile network goes and comes back", gone and until(lambda: network() not in (None, before), 60), network)
    step("it goes on there", until(is_proxied), situation)
    again = [is_proxied() for _ in range(5)]
    step("nothing waits for the old one", all(again), lambda: f"{again} {situation()}")
    wifi("enable")
    time.sleep(8)
    step("it follows back to Wi-Fi", until(is_proxied), situation)


def restart_android():
    for _ in range(3):
        root("killall system_server")
        if API == 31:
            # Its modem has room for three data connections, and those of an Android that has ended stay.
            root("setprop ctl.restart vendor.ril-daemon")
        until(lambda: "not found" in shell("service check package"), 10)
        until(lambda: "not found" not in shell("service check package"), 120)
        # In the emulator with version 13 processes crash at their start every now and then. If it is the one
        # that looks after networks, there will never be any.
        if until(lambda: re.search(r"Active default network: \d", shell("dumpsys connectivity")), 60):
            return
        print("Android has no network, so it starts again")


def without_root():
    tap("Go without root")
    agree()
    if not works("VPN"):
        return
    reports("VPN")
    notifications = [line for line in shell("dumpsys notification").splitlines() if f"pkg={APP}" in line]
    step("it needs no notification", not notifications, lambda: "\n".join(notifications))
    root(f"kill -9 $(pidof {APP})")
    step("it goes on without the app", until(is_proxied, 5), situation)
    follows_networks()

    answer = shell("dumpsys battery unplug; dumpsys deviceidle enable; dumpsys deviceidle force-idle")
    step("the phone sleeps", "Now forced" in answer, lambda: answer)
    step("it goes on in its sleep", until(is_proxied, 5), situation)
    shell("dumpsys deviceidle unforce; dumpsys battery reset")

    root(f"kill -9 {' '.join(running('xes2rayd'))}")
    step("it goes on after a crash of the daemon", until(is_proxied), situation)
    install("-r")
    step("it goes on after an update of the app", until(is_proxied), situation)

    tile = f"{APP}/.system.ToggleTile"
    shell(f"cmd statusbar add-tile {tile}")
    time.sleep(3)
    shell(f"cmd statusbar click-tile {tile}")
    step("the tile switches it off", until(lambda: not is_proxied()), situation)
    step("then nothing goes on running", until(lambda: not programs()), programs)
    step("the VPN is gone", not tunnels(), tunnels)
    shell(f"cmd statusbar click-tile {tile}")
    step("the tile switches it on", until(is_proxied), situation)

    shell(f"settings put secure always_on_vpn_app {APP}")
    # Android takes its time to write that down.
    time.sleep(5)
    restart_android()
    step("Android brings it back", until(is_proxied, 120), situation)
    shell("settings delete secure always_on_vpn_app")

    open_app()
    # At first it only has the mobile network.
    until(is_on_wifi, 60)
    choose("Networks", "Only Wi-Fi")
    wifi("disable")
    step("it pauses on the mobile network", until(lambda: not is_proxied()), situation)
    picture("paused")
    wifi("enable")
    step("it resumes on Wi-Fi", until(is_proxied), situation)

    choose("Networks", "Only mobile data")
    step("it pauses on Wi-Fi", until(lambda: not is_proxied()), situation)
    wifi("disable")
    step("it resumes on the mobile network", until(is_proxied), situation)
    before = tunnels()
    time.sleep(15)
    step("it does not take its own VPN for another network", before and tunnels() == before, lambda: f"{before} {tunnels()} {situation()}")
    wifi("enable")
    step("it pauses on Wi-Fi again", until(lambda: not is_proxied()), situation)
    choose("Networks", "All networks")
    step("it resumes on every network", until(is_proxied), situation)
    tap_again("Proxy")
    step("it can be switched off", until(lambda: not is_proxied()), situation)
    picture("off")


def with_tproxy():
    open_app()
    choose("Mode", "TPROXY")
    tap("Proxy")
    if not works("TPROXY"):
        return
    reports("TPROXY", "-A XES_OUT", "NetworkAgentInfo")
    before = cores()
    shell(f"am force-stop {APP}")
    time.sleep(2)
    step("it goes on without the app", until(is_proxied, 60 if API == 37 else 0), situation)
    restart_android()
    step("it goes on when Android starts again", until(is_proxied, 90), situation)
    step("all of that with the same core", cores() == before, programs)
    follows_networks()

    root("setprop ctl.restart netd")
    time.sleep(3)
    if API < 28:
        # Android 8 does not tell the new netd about its networks, so there are none. As soon as it gives up one
        # of them it crashes, and only then everything is fine again.
        restart_android()
    # Android has to find its networks again, for which old versions need longer.
    step("it survives a restart of netd", until(is_proxied, 90), situation)
    install("-r")
    time.sleep(3)
    step("it goes on after an update of the app", until(is_proxied), situation)

    open_app()
    picture("after-update")
    choose("Mode", "VPN")
    step("it moves to the VPN", until(lambda: not traces() and is_proxied()), situation)
    choose("Mode", "TPROXY")
    step("it moves back", until(lambda: traces() and is_proxied()), situation)
    tap_again("Proxy")
    step("it can be switched off", until(lambda: not is_proxied()))
    step("the core ends", until(lambda: not cores()), programs)


def with_bpf2socks():
    open_app()
    choose("Mode", "BPF2SOCKS")
    tap("Proxy")
    mode = "BPF2SOCKS"
    if KERNEL < (5, 2):
        mode = "TPROXY"
        step("it takes a mode for old kernels", find(f"{mode} is in use") is not None, situation)
    if works(mode):
        follows_networks()
        tap_again("Proxy")
        step("it can be switched off, too", until(lambda: not is_proxied()))


def other_modes(link):
    """Those for kernels without TPROXY, and everything that does without the screens."""
    install("-g")
    allow(True)
    open_link(link)
    step("the link becomes a server", find("Test server", 60) is not None)
    tap("Settings")
    tap("Home")
    for mode in OTHERS:
        attempt(with_other, mode)
    attempt(without_screens)
    for mode in ("TPROXY", "VPN"):
        attempt(with_sim_card, mode, link)
    attempt(with_direct_wifi)


def with_other(mode):
    open_app()
    choose("Mode", mode)
    tap("Proxy")
    if works(mode):
        follows_networks()
        tap_again("Proxy")
        step("it can be switched off", until(lambda: not is_proxied()), situation)


def without_screens():
    """Android tells the app about its start before anyone can unlock the phone. The module does not even need
    that, and has a button for the proxy."""
    open_app()
    choose("Mode", "TPROXY")
    tap_again("Settings")
    tap("Start with the phone")
    tap_again("Home")
    tap("Proxy")
    step("TPROXY works", until(is_proxied), situation)

    def crash():
        # The app and both processes of the daemon, so that nobody brings it back.
        root(f"am force-stop {APP}")
        root("kill -9 " + " ".join(running("xes2rayd")))
        step("the daemon is gone", until(lambda: not programs()), programs)
    crash()
    root(f"am broadcast -f 32 -a android.intent.action.LOCKED_BOOT_COMPLETED -n {APP}/.system.EarlyReceiver")
    step("it goes on before the phone is unlocked", until(is_proxied), situation)

    adb("push", str(MODULE), "/data/local/tmp/module.zip")
    print(root("magisk --install-module /data/local/tmp/module.zip"))
    # Magisk only moves it when the phone starts again.
    files = root("ls -d /data/adb/modules*/xes2ray/service.sh 2> /dev/null").strip().rpartition("/")[0]
    if not step("the module can be installed", files, lambda: root("ls -R /data/adb/modules*")):
        return
    crash()
    root(f"sh {files}/service.sh")
    step("it goes on with the module", until(is_proxied), situation)
    # The app has to hear about it.
    is_on = lambda: '"on":true' in root(f"cat /data/data/{APP}/files/library.json")
    print(root(f"sh {files}/action.sh"))
    step("its button switches the proxy off", until(lambda: not is_proxied() and not is_on()), situation)
    print(root(f"sh {files}/action.sh"))
    step("and on again", until(lambda: is_proxied() and is_on()), situation)
    root(f"rm -r {files}")


def hotspot(link):
    """Somebody nearby uses the network of the phone, and the server may be nearby, too. Since Android 17 not
    everyone may talk with those."""
    install("-g")
    allow(True)
    open_link(link)
    step("the link becomes a server", find("Test server", 60) is not None)
    tap("Settings")
    tap("Shared connection")
    tap("Home")
    if API < 30:
        print("this Android does not share its network in the emulator")
    elif step("Android shares its network", (laptop := Laptop()).connects(), lambda: laptop.state()):
        step("without the proxy the laptop does not reach the hidden host", GREETING not in laptop.fetch("tcp", ADDRESS))
        # What needs a newer kernel takes the first one here.
        for mode in ("TPROXY", *OTHERS[:2], *["BPF2SOCKS"][: KERNEL >= (5, 2)]):
            attempt(with_laptop, mode, laptop)
    attempt(with_server_nearby, link)


def with_laptop(mode, laptop):
    open_app()
    choose("Mode", mode)
    tap("Proxy")
    if not step(f"{mode} works", until(is_proxied), situation) or not step("the laptop is there", laptop.connects(), laptop.state):
        return
    step("the laptop is behind the proxy, too", until(lambda: GREETING in laptop.fetch("tcp", ADDRESS)), laptop.state)
    step("so is its UDP", GREETING in laptop.fetch("udp", ADDRESS, 9), laptop.state)
    name = f"{secrets.token_hex(4)}.{HIDDEN}"
    step("it finds names", ADDRESS in laptop.finds(name), lambda: laptop.finds(name))
    tap_again("Proxy")
    step("it can be switched off", until(lambda: not is_proxied()))
    step("the laptop notices that", GREETING not in laptop.fetch("tcp", ADDRESS))


def removes_an_app():
    """Since Android 17 that is when it looks at what everyone may do in the network. All of it ends if there is
    something that it does not expect."""
    sdk = pathlib.Path(os.environ["ANDROID_HOME"])
    tools = max(sdk.glob("build-tools/*/aapt2")).parent
    android = max(sdk.glob("platforms/android-*/android.jar"))
    with tempfile.TemporaryDirectory() as work:
        manifest, package, key = (f"{work}/{name}" for name in ("AndroidManifest.xml", "package.apk", "key"))
        pathlib.Path(manifest).write_text(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="alt.guest">'
            '<uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34"/>'
            '<uses-permission android:name="android.permission.INTERNET"/>'
            '<application android:hasCode="false"/></manifest>'
        )
        subprocess.run([tools / "aapt2", "link", "--manifest", manifest, "-I", android, "-o", package], check=True)
        subprocess.run([
            "keytool", "-genkeypair", "-keystore", key, "-storepass", "android", "-keypass", "android",
            "-alias", "guest", "-dname", "CN=guest", "-keyalg", "RSA", "-validity", "100",
        ], check=True)
        subprocess.run([tools / "apksigner", "sign", "--ks", key, "--ks-pass", "pass:android", package], check=True)
        step("another app can be installed", "Success" in adb("install", package, limit=180))
    before = root("pidof system_server").strip()
    print(adb("uninstall", "alt.guest", limit=60).strip())
    time.sleep(5)
    step("Android goes on when it is removed", before and root("pidof system_server").strip() == before, situation)
    step("the proxy goes on, too", until(is_proxied), situation)


def with_server_nearby(link):
    """To the phone 10.0.2.2 is this machine."""
    open_app()
    open_link(link.replace(f"@{SERVER}:", "@10.0.2.2:").replace("Test%20server", "Server%20nearby"))
    # A message has the same words for a moment.
    time.sleep(10)
    open_app()
    tap("Servers")
    tap("Server nearby")
    tap("Home")
    step("it is chosen", find("Server nearby") is not None)
    picture("nearby")
    choose("Mode", "TPROXY")
    tap("Proxy")
    if step("a server nearby can be used", until(is_proxied), situation):
        removes_an_app()
        restart_android()
        step("also when Android has started again", until(is_proxied, 90), situation)
        open_app()
    tap("Proxy")
    step("it can be switched off", until(lambda: not is_proxied()))


def with_direct_wifi():
    open_app()
    choose("Mode", "TPROXY")
    tap("Proxy")
    step("the proxy is on", until(is_proxied), situation)
    tap_again("Settings")
    tap("Wi-Fi without the proxy")
    if find("Add ", 5) is None:
        # Then nobody can choose it either.
        print("the kernel does not know what this Wi-Fi is called")
        return tap("Cancel")
    tap("Add ")
    tap("Save")
    tap_again("Home")
    step("it pauses on this Wi-Fi", until(lambda: not is_proxied()), situation)
    picture("direct-wifi")
    wifi("disable")
    step("it goes on with mobile data", until(is_proxied), situation)
    wifi("enable")
    step("it pauses again", until(lambda: not is_proxied()), situation)


def with_sim_card(mode, link):
    """The chosen server is dead, and the SIM card has one that works. With root the app has to find out which of
    two cards it is, so there seems to be another one."""
    open_app()
    open_link(link.replace(f":{PORT}", ":18444").replace("Test%20server", "Dead%20one"))
    # A message has the same words for a moment.
    time.sleep(10)
    open_app()
    tap("Servers")
    tap("Dead one")
    tap("Home")
    step("the dead server is chosen", find("Dead one", 10) is not None)
    choose("Mode", mode)
    turn_to_networks()
    picture("networks")
    tap("Server")
    tap("Test server")
    picture("networks-chosen")
    back()
    tap("Home")
    carrier = shell("getprop gsm.sim.operator.numeric").strip(" ,\n")
    root(f"setprop gsm.sim.operator.numeric {carrier},45204")
    print(shell("getprop gsm.sim.operator.numeric").strip(), root("content query --uri content://telephony/siminfo --projection _id:sim_id").strip())
    tap("Proxy")
    if mode == "VPN":
        agree()
    step("the chosen server does not work on Wi-Fi", until(cores) and not is_proxied(), situation)
    for _ in range(2):
        wifi("disable")
        step(f"{mode} uses the server of the SIM card", until(is_proxied), situation)
        wifi("enable")
        step("and not on Wi-Fi", until(is_on_wifi) and until(lambda: not is_proxied()), situation)
    picture("sim-card")
    root(f"setprop gsm.sim.operator.numeric {carrier}")
    # The next one starts like this one.
    turn_to_networks()
    tap("Server")
    tap("The chosen one")
    # The dialog takes a moment to go.
    time.sleep(2)
    back()
    tap("Servers")
    tap("Test server")
    tap("Home")
    # Otherwise the app goes on with it as soon as it is open again.
    tap("Proxy")
    step("it is off again", until(lambda: not cores()), programs)


def private_dns(link):
    """The user has a provider for private DNS. As on a SIM card without data, only the proxy gets through
    to it."""
    private_dns_with(link, {"TPROXY": 45, "BPF2SOCKS": 5, "VPN": 15})


def other_private_dns(link):
    private_dns_with(link, dict.fromkeys(OTHERS, 15))


def private_dns_with(link, modes):
    install("-g")
    allow(True)
    only_through_proxy()
    use_provider(PROVIDER)
    step("without the proxy there are no names", until(lambda: not finds_names()))
    open_link(link)
    tap("Test")
    delays = lambda: [text for node in nodes() for text in node.names if text and re.fullmatch(r"\d+ ms", text)]
    step("the app finds its server all the same", until(delays, 60))
    picture("server")
    tap("Settings")
    tap("Home")
    for mode, wait in modes.items():
        if mode != "BPF2SOCKS" or KERNEL >= (5, 2):
            attempt(with_private_dns, mode, VPN if mode == "VPN" else ROOT, wait)


def with_private_dns(mode, directory, wait):
    only_through_proxy()
    use_provider(PROVIDER)
    open_app()
    choose("Mode", mode)
    # Now Android takes longer and longer breaks between its tries.
    time.sleep(wait)
    # Version 9 does not look again at a network that was good.
    step("without the proxy there is no internet", API == 28 or not has_internet(), lambda: shell("dumpsys connectivity")[:3000])
    before = len(server_log())
    tap("Proxy")
    if mode == "VPN":
        agree()
    if not finds_names_soon(f"names are found with {mode}"):
        return
    # As soon as the provider answers, Android may think better of another network and change to that.
    step("connections go through the proxy", until(lambda: GREETING in fetch("tcp", ADDRESS), 10), situation)
    step("Android knows that there is internet", until(has_internet), lambda: shell("dumpsys connectivity")[:3000])
    # In a VPN, Android 9 does without private DNS.
    is_used = mode != "VPN" or API > 28
    step("the provider gets the questions", (":853" in server_log()[before:]) == is_used)
    wifi("disable")
    finds_names_soon("names are found on the mobile network")
    wifi("enable")
    time.sleep(8)
    finds_names_soon("names are found on Wi-Fi")

    if is_used:
        use_provider(SILENT)
        if mode != "VPN":
            # With root it looks when the proxy starts. Later on, Android tells the user in its settings.
            tap_again("Proxy")
            until(lambda: not cores())
            tap_again("Proxy")
        hears = lambda: silent_provider(directory)
        step("the app hears about a provider that does not answer", until(lambda: hears() == SILENT, 60), hears)
        picture("silent-provider")
        step("that disturbs nobody", all(is_strict() for _ in range(40)))
        use_provider(OTHER)
        step("and that there is another one", until(lambda: not hears(), 60), hears)
        finds_names_soon("then names are found again")
    tap_again("Proxy")
    step("it can be switched off", until(lambda: not cores()), programs)

    # This one speaks QUIC, too. Android stays with what has worked before the proxy came.
    only_through_proxy(False)
    use_provider(GOOGLE)
    step("without the proxy there are names", until(finds_names, 90))
    tap_again("Proxy")
    finds_names_soon("names are found with the proxy, too")
    step("connections go through the proxy", until(lambda: GREETING in fetch("tcp", ADDRESS), 10), situation)
    tap_again("Proxy")
    until(lambda: not cores())
    step("private DNS is what the user wants", until(is_strict))


def is_strict():
    return shell("settings get global private_dns_mode").strip() == "hostname"


def finds_names_soon(name):
    began = time.monotonic()
    # For a moment there may be no private DNS.
    good = step(name, until(lambda: is_strict() and finds_names(), 40), situation)
    print(f"       after {time.monotonic() - began:.0f} s")
    return good


def other_vpn(link):
    """WireGuard runs in the kernel, the way its own app has it with root."""
    if "mtu" not in root("ip link add vpn9 type wireguard; ip link show vpn9"):
        # The end of the test looks at what the app has noted.
        install("-g")
        print("::warning title=Skipped::The kernel of this phone has no WireGuard, so nothing was tested here.")
        return
    together_with(start_wireguard, link)


def app_vpn(link):
    """An app has a VPN, as most of them do: it gets the packets of others from a device, and sends them itself."""
    together_with(start_app, link)


def together_with(start, link):
    install("-g")
    allow(True)
    open_link(link)
    step("the link becomes a server", find("Test server", 60) is not None)
    tap("Settings")
    tap("Home")
    start()
    for server in (http.server.ThreadingHTTPServer((INSIDE, WEB), WebInVpn), socketserver.ThreadingUDPServer((INSIDE, WEB), PacketsInVpn)):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    for mode in ("TPROXY", *OTHERS):
        attempt(with_other_vpn, mode)


def here(*commands):
    for command in commands:
        subprocess.run(["sudo", *command.split()], check=True)


def start_wireguard():
    def key(private=None):
        command = ["wg", "pubkey"] if private else ["wg", "genkey"]
        return subprocess.run(command, input=private, stdout=subprocess.PIPE, check=True, text=True).stdout.strip()

    near, far = key(), key()
    with tempfile.NamedTemporaryFile("w", suffix=".key") as file:
        file.write(far)
        file.flush()
        here(
            "ip link add vpn9 type wireguard",
            f"wg set vpn9 listen-port {TUNNEL} private-key {file.name} peer {key(near)} allowed-ips {IN_TUNNEL}/32",
            f"ip address add {INSIDE}/24 dev vpn9", "ip link set vpn9 up",
        )

    # Android does not have this machine's libraries.
    place = "/data/local/tmp"
    for file in ("/usr/bin/wg", "/lib64/ld-linux-x86-64.so.2", "/lib/x86_64-linux-gnu/libc.so.6"):
        adb("push", str(pathlib.Path(file).resolve()), f"{place}/{pathlib.Path(file).name}")
    print(root(
        f"cd {place}; chmod 755 wg ld-linux-x86-64.so.2; echo {near} > wg.key; "
        f"./ld-linux-x86-64.so.2 --library-path . ./wg set vpn9 fwmark 0x20000 private-key wg.key "
        f"peer {key(far)} endpoint {SERVER_ADDRESS}:{TUNNEL} allowed-ips 0.0.0.0/0; rm wg.key; "
        "iptables -I OUTPUT 1 -m mark --mark 0x20000 -j ACCEPT; "
        f"ip address add {IN_TUNNEL}/32 dev vpn9; ip link set mtu 1280 up dev vpn9 2>&1"
    ).strip())


def start_app():
    with tempfile.TemporaryDirectory() as directory:
        program = f"{directory}/tunnel9"
        source = pathlib.Path(__file__).with_name("tunnel.c")
        subprocess.run(["gcc", "-static", "-O1", "-Wall", "-o", program, source], check=True)
        here(f"{program} vpn9 {SERVER_ADDRESS} {TUNNEL}", f"ip address add {INSIDE}/24 dev vpn9", "ip link set mtu 1280 up dev vpn9")
        adb("push", program, "/data/local/tmp/tunnel9")
    uid = str(VPN_APP)
    if API >= 35:
        found = root("awk '$1==\"com.android.providers.downloads\"{print $2}' /data/system/packages.list").strip()
        if found:
            uid = found
    started = root(
        f"cd /data/local/tmp; chmod 755 tunnel9; ./tunnel9 vpn9 {SERVER_ADDRESS} {TUNNEL} {uid} 2>&1; "
        f"ip address add {IN_TUNNEL}/32 dev vpn9 2>&1; ip link set mtu 1280 up dev vpn9 2>&1"
    ).strip()
    step("an app has a VPN", started == "ready", lambda: started)


def use_other_vpn(on):
    network = 9050
    if on:
        create = f"network create {network} vpn 1" + (" 1" if API < 31 else "")
        commands = [create, f"network interface add {network} vpn9", f"network route add {network} vpn9 0.0.0.0/0", f"network users add {network} 0-99999"]
        if API < 29:
            commands.append(f"resolver setnetdns {network} '' {INSIDE}")
    else:
        commands = [f"network destroy {network}"]
    print(" ".join(root(f"ndc {command}").strip() for command in commands))


VPN_RULE = f"OUTPUT -p udp --dport {TUNNEL} -m owner --uid-owner {os.getuid()} -j DROP"


def only_vpn_through_proxy(only):
    """Whether the server of the other VPN only listens to the proxy server."""
    subprocess.run(["sudo", "iptables", "-w", "-I" if only else "-D", *VPN_RULE.split()], check=True)


def with_other_vpn(mode):
    in_vpn = lambda: all(IN_VPN in fetch(protocol, INSIDE, WEB) for protocol in ("tcp", "udp"))
    open_app()
    choose("Mode", mode)
    choose("With another VPN", "VPN through XES2Ray")
    tap("Proxy")
    step(f"{mode} works", until(is_proxied), situation)
    try:
        only_vpn_through_proxy(True)
        use_other_vpn(True)
        step("the other VPN goes through the proxy", until(in_vpn), situation)
        step("the app tells about it", find("Together with another VPN") is not None, situation)
        picture(f"other-vpn-{mode.split()[0]}")
        wifi("disable")
        step("the same on the mobile network", until(is_on_mobile) and until(in_vpn), situation)
        wifi("enable")
        step("and on Wi-Fi again", until(is_on_wifi) and until(in_vpn), situation)
        choose("With another VPN", "VPN on its own")
        step("the other VPN goes past the proxy", until(lambda: not in_vpn()), situation)
        only_vpn_through_proxy(False)
        step("where it works, too", until(in_vpn), situation)
        choose("With another VPN", "XES2Ray first")
        step("apps go to the proxy first", until(is_proxied), situation)
        choose("With another VPN", "VPN through XES2Ray")
        step("and into the other VPN again", until(in_vpn), situation)
    finally:
        # It may have stopped before that.
        if subprocess.run(["sudo", "iptables", "-w", "-D", *VPN_RULE.split()], stderr=subprocess.DEVNULL).returncode == 0:
            print("the server of the other VPN listens to everyone again")
        use_other_vpn(False)
    step("apps are back in the proxy without the other VPN", until(is_proxied), situation)
    tap("Proxy")
    step("it can be switched off", until(lambda: not is_proxied()), situation)


def server_log():
    return (RESULTS / "server.log").read_text(errors="replace")


def only_through_proxy(only=True):
    """Whether private DNS has to go through the proxy, and what Android looks for to see if there is internet."""
    for protocol, port in (("tcp", 853), ("udp", 853), ("udp", 443)):
        rule = f"OUTPUT -p {protocol} --dport {port} -m owner --uid-owner {os.getuid()} -j REJECT"
        change = lambda what: subprocess.run(["sudo", "iptables", "-w", what, *rule.split()], stderr=subprocess.DEVNULL).returncode == 0
        if change("-C") != only:
            assert change("-I" if only else "-D"), "the firewall of this machine does not do that"
    # The phone's DNS server looks whether this is there.
    if only:
        pathlib.Path("no-data").touch()
    else:
        pathlib.Path("no-data").unlink(missing_ok=True)


def use_provider(name):
    """What the user does in the settings of Android."""
    shell(f"settings put global private_dns_specifier {name}")
    # When Android hears of a second change too early, it forgets the addresses of the provider.
    if not is_strict():
        shell("settings put global private_dns_mode hostname")


def allow(good):
    """Answers for the owner of the phone whether the app gets root."""
    user = int(re.search(r"(?:userId|appId)=(\d+)", shell(f"dumpsys package {APP}")).group(1))
    root(f"magisk --sqlite 'REPLACE INTO policies (uid,policy,until,logging,notification) VALUES({user},{2 if good else 1},0,1,1)'")


TRAFFIC = "/data/local/tmp/traffic.pcap"


def record_traffic():
    """Has the phone write down what goes through all of its networks."""
    root(f"setsid tcpdump -i any -s 256 -U -w {TRAFFIC} < /dev/null > /dev/null 2>&1 &")


def is_from_android(crash, log):
    """In the emulator Android's own code for debuggers (version 13) and profilers (14) crashes every now and then
    when a process starts. In version 10 it does so before the process even has its name."""
    process = re.search(r"Fatal signal .* pid (\d+)", crash)
    tools = "libadbconnection|libperfetto_hprof"
    return bool(process and re.search(rf"\bpid: {process[1]}, tid: .*(?:>>> zygote|(?:\n.*){{0,60}}(?:{tools}))", log))


def look_at_logs():
    situation()
    root(f"killall tcpdump; chmod 644 {TRAFFIC}")
    adb("pull", TRAFFIC, str(RESULTS), limit=120)
    log = adb("logcat", "-d", limit=120)
    (RESULTS / "logcat.txt").write_text(log)
    crashes = re.findall(r".*(?:FATAL EXCEPTION.*\n.*Process: |ANR in |Fatal signal).*(?:\n.*){0,12}", log)
    # Up to there it is about the process. If all of Android goes, that is not about us.
    ours = [
        crash for crash in crashes
        if re.search(r"(Process: |ANR in |Fatal signal).*(xes2ray|bpf2socks)", crash)
        and "DeadSystemException" not in crash and not is_from_android(crash, log)
    ]
    step("nothing crashed", not ours, lambda: "\n".join(ours[:3]))
    # The core goes on after a mistake of its own, so only its log shows that.
    report = (RESULTS / f"report-{situation.count:02}.txt").read_text()
    mistakes = [line for line in report.splitlines() if "] mistake: " in line]
    step("the core has made no mistake", not mistakes, lambda: "\n".join(mistakes[:5]))
    compiled = re.findall(rf".*dex2oat *: .*--dex-file=/data/app/{APP}.*", log)
    step("only Android compiles the app", not compiled, lambda: "\n".join(compiled))
    denied = sorted({re.sub(r".*(avc: +denied)", r"\1", line) for line in log.splitlines() if "avc: " in line and re.search(r"xes2ray|bpf2socks", line)})
    print(f"{len(denied)} refusals by SELinux about us\n  " + "\n  ".join(denied[:20]))


def back():
    shell("input keyevent BACK")
    time.sleep(1)


def profiles(action, extras=""):
    """Asks the part of the app that is there for such tests."""
    receiver = f"{APP}/androidx.profileinstaller.ProfileInstallReceiver"
    return shell(f"am broadcast -a androidx.profileinstaller.action.{action} {extras} {receiver}").strip().rpartition("\n")[2]


def profile(link):
    """Writes down which classes and methods the app uses, for Android and for R8. Their names have to be the
    ones in the source, so this needs a package that R8 has not touched."""
    install("-g")
    allow(True)
    # Whoever scrolls would open them instead.
    shell("settings put global heads_up_notifications_enabled 0")
    # The package brings what its libraries think of themselves. Only what the app really uses counts here.
    print(profiles("SKIP_FILE", "-e EXTRA_SKIP_FILE_OPERATION WRITE_SKIP_FILE"))

    def save(name=None):
        # Until then everything that has run counts as part of the start.
        time.sleep(8)
        print(profiles("SAVE_PROFILE"))
        time.sleep(4)
        if name:
            print(shell(f"cmd package dump-profiles --dump-classes-and-methods {APP}").strip())
            text = root(f"cat /data/misc/profman/{APP}-primary.prof.txt", limit=300)
            # D8 makes up such classes anew each time.
            rules = sorted({line for line in text.splitlines() if re.match("[HSPL]", line) and "$$ExternalSynthetic" not in line})
            step(f"{name} has {len(rules)} lines", len(rules) > 1000 and any(APP.replace(".", "/") in rule for rule in rules), lambda: text[:2000])
            (RESULTS / name).write_text("\n".join(rules) + "\n")

    def start(shown):
        shell(f"am force-stop {APP}")
        shell(f"am start -W {APP}/.MainActivity")
        step(f"it starts, and shows '{shown}'", find(shown, 60) is not None)
        save()
    start("There is no server yet")
    start("There is no server yet")
    open_link(link)
    step("the link becomes a server", find("Test server", 60) is not None)
    for _ in range(2):
        start("Test server")
    tap("Proxy")
    step("the proxy is on", until(is_proxied), situation)
    for _ in range(2):
        start("Test server")
    save("startup-prof.txt")

    def look(*names):
        """Opens one page after the other, looks at each of them, and goes back."""
        for name in names:
            tap(name)
            for direction in ("down", "down", "up"):
                scroll(direction)
        for _ in names:
            back()

    def glance(names, page, *entries):
        """Opens things that are only in front of a page."""
        for name in names:
            turn_to(page, *entries)
            tap(name)
            # A phone that is busy may not have opened it yet.
            time.sleep(2)
            back()

    def settings():
        turn_to("Settings", "Mode", "QUIC in apps", "About")
        look("Apps")
        look("Rules", "Add a rule")
        look("About", "All licences")
        look("Log")
        # The names of the choices are on the screen, too.
        glance(("Mode", "Core", "Networks", "QUIC in apps"), "Settings", "Mode", "QUIC in apps", "About")

    def servers():
        turn_to("Servers", "Test all")
        tap("Test all")
        tap("Options for Test server")
        look("Edit")
        tap("Options for Test server")
        tap("Duplicate")
        glance(("Options", "Add"), "Servers", "Test all")

    def home():
        tap("Home")
        look("Log")
        tap("Proxy")
        step("the proxy is off", until(lambda: not is_proxied()), situation)
        tap("Proxy")
        step("the proxy is on again", until(is_proxied), situation)
    for part in (settings, servers, home):
        open_app()
        try:
            part()
        except AssertionError as error:
            step(f"{part.__name__}: {error}", False)
        picture(part.__name__)
    save("baseline-prof.txt")


def starts(link):
    """How long it takes to open the app, and how much work that is, also for a phone that is slower than this."""
    install("-g")
    allow(True)
    open_link(link)
    step("the link becomes a server", find("Test server", 60) is not None)
    time.sleep(5)
    print(profiles("INSTALL_PROFILE"))

    def start():
        shell(f"am force-stop {APP}")
        # As if the phone had done something else for a while.
        root("sync; echo 3 > /proc/sys/vm/drop_caches")
        time.sleep(1)
        began = shell(f"am start -W {APP}/.MainActivity")
        time.sleep(2)
        fields = root(f"cat /proc/$(pidof {APP})/stat").rpartition(")")[2].split()
        took = re.search(r"TotalTime: (\d+)", began)
        # Milliseconds, as the kernel counts in hundredths of a second what the app and Android for it have done.
        return int(took[1]) if took else 0, 10 * (int(fields[11]) + int(fields[12]))

    states = {"verify": "nothing compiled", "speed-profile": "what the profile names", "speed": "everything compiled"}
    found = {state: [] for state in states}
    for _ in range(3):
        for state in states:
            shell(f"cmd package compile -f -m {state} {APP}", limit=300)
            for _ in range(6):
                try:
                    found[state].append(start())
                except (subprocess.TimeoutExpired, IndexError) as error:
                    print(f"one start does not count: {error}")
    for state, name in states.items():
        times, work = zip(*found[state])
        middle = len(times) // 2
        print(f"{name}: {sorted(times)[middle]} ms, {sorted(work)[middle]} ms of work, of {times} and {work}")


PARTS = {
    "modes": everything, "other-modes": other_modes, "private-dns": private_dns, "other-private-dns": other_private_dns,
    "hotspot": hotspot, "other-vpn": other_vpn, "app-vpn": app_vpn, "profile": profile, "starts": starts,
}


def main():
    print(f"Android with API {API} on Linux {'.'.join(map(str, KERNEL))}")
    for animation in ("window_animation_scale", "transition_animation_scale", "animator_duration_scale"):
        shell(f"settings put global {animation} 0")
    certificate, fingerprint = new_certificate()
    server = serve(certificate)
    prepare_programs()
    record_traffic()
    # Android first uses the mobile network, as it is faster to be there.
    uses_wifi = lambda: "wlan" in shell(f"ip route get {ADDRESS}")
    if not until(uses_wifi) and API > 29:
        # It has started again before it had written the other one down.
        print(shell("cmd wifi connect-network AndroidWifi open"))
        until(uses_wifi)
    try:
        PARTS[sys.argv[4]](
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
