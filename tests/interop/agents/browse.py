"""An mDNS client that is not ours: python-zeroconf browsing for a service type.

    browse.py --address ADDR --interface IFACE [--v6] [--type TYPE]

It prints a line of JSON for each thing it sees: `ready` once it listens, `added`, `updated` and
`removed` of a service, with what it resolved of it (its port, server, every address, and TXT
properties). `resolve NAME` on its standard input prints `resolved`, of what it has of a service
now, asking for it if need be.
"""
import argparse
import json
import signal
import sys
import threading
import time

from zeroconf import IPVersion, ServiceBrowser, ServiceListener, Zeroconf
import socket

parser = argparse.ArgumentParser()
parser.add_argument("--address", required=True)
parser.add_argument("--interface", required=True)
parser.add_argument("--v6", action="store_true", help="over IPv6 as well")
parser.add_argument("--type", default="_http._tcp.local.")
args = parser.parse_args()


def say(**what):
    print(json.dumps(what), flush=True)


def describe(zc, type_, name, event):
    info = zc.get_service_info(type_, name, 5000)
    if not info:
        return say(event=event, name=name, found=False)
    say(
        event=event, name=name, found=True, port=info.port, server=info.server,
        addresses=sorted(info.parsed_addresses(IPVersion.All)),
        properties={k.decode(): (v or b"").decode() for k, v in info.properties.items()},
    )


class Listener(ServiceListener):
    def add_service(self, zc, type_, name):
        describe(zc, type_, name, "added")

    def update_service(self, zc, type_, name):
        describe(zc, type_, name, "updated")

    def remove_service(self, zc, type_, name):
        say(event="removed", name=name)


interfaces = [args.address] + ([socket.if_nametoindex(args.interface)] if args.v6 else [])
zc = Zeroconf(interfaces=interfaces, ip_version=IPVersion.All if args.v6 else IPVersion.V4Only)
ServiceBrowser(zc, args.type, Listener())
say(event="ready")
stop = []
signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
commands = []


def read():
    for line in sys.stdin:
        commands.append(line.strip())


threading.Thread(target=read, daemon=True).start()
while not stop:
    while commands:
        command, _, rest = commands.pop(0).partition(" ")
        if command == "resolve":
            describe(zc, args.type, rest, "resolved")
    time.sleep(0.05)
zc.close()
