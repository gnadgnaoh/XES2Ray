#!/usr/bin/env python3
"""The DNS server of the phone's network: names.py <address>

It says that the proxy server is at this address, where it also listens itself. For everything else it
asks the DNS server of this machine. While there is a file called no-data, the hosts at which Android looks
whether there is internet seem to be where nobody is.
"""

import pathlib
import re
import socket
import sys
import threading
import time


def encoded(name):
    return b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"


PROXY = encoded("proxy.alt")
CHECKS = [encoded(name) for name in ("connectivitycheck.gstatic.com", "www.google.com", "play.googleapis.com")]
NOBODY = "203.0.113.81"
ADDRESS = 1

own = sys.argv[1]
with open("/etc/resolv.conf") as file:
    usual = re.search(r"^nameserver\s+(\S+)", file.read(), re.MULTILINE).group(1)


def known(name):
    if name == PROXY:
        return own
    if name in CHECKS and pathlib.Path("no-data").exists():
        return NOBODY


def answer(question, client):
    # The type and the class come after the name. There may be more, which nobody needs.
    end = question.index(b"\0", 12) + 5
    print(time.strftime("%H:%M:%S"), client[1], question[13:end - 5], question[end - 3], flush=True)
    if address := known(question[12:end - 4].lower()):
        found = question[end - 3] == ADDRESS
        head = question[:2] + bytes([0x81, 0x80, 0, 1, 0, found, 0, 0, 0, 0]) + question[12:end]
        # Nobody remembers it for long.
        place = b"\xc0\x0c\0\x01\0\x01\0\0\0\x05\0\x04" + socket.inet_aton(address)
        return door.sendto(head + place * found, client)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as line:
        line.settimeout(5)
        try:
            line.sendto(question, (usual, 53))
            door.sendto(line.recv(4096), client)
        except OSError:
            # Whoever has asked tries again.
            pass


door = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
door.bind((own, 53))
while True:
    threading.Thread(target=answer, args=door.recvfrom(4096), daemon=True).start()
