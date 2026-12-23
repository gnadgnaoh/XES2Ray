#!/usr/bin/env python3
"""The DNS server of the phone's network: names.py <address>

It says that the proxy server is at this address, where it also listens itself. For everything else it
asks the DNS server of this machine.
"""

import re
import socket
import sys
import threading

PROXY = b"\x05proxy\x03alt\0"
ADDRESS = 1

own = sys.argv[1]
with open("/etc/resolv.conf") as file:
    usual = re.search(r"^nameserver\s+(\S+)", file.read(), re.MULTILINE).group(1)


def answer(question, client):
    if question[12:].lower().startswith(PROXY):
        # The type and the class come after the name. There may be more, which nobody needs.
        end = 12 + len(PROXY) + 4
        found = question[end - 3] == ADDRESS
        head = question[:2] + bytes([0x81, 0x80, 0, 1, 0, found, 0, 0, 0, 0]) + question[12:end]
        place = b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04" + socket.inet_aton(own)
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
