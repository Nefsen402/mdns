"""An mDNS device that is not ours: python-zeroconf publishing services, until told to stop.

    publish.py --address ADDR [--address6 ADDR ...] --interface IFACE [--host NAME] [--ttl SECONDS]
               [--service TYPE:INSTANCE:PORT ...] [--txt K=V ...] [--subtype NAME]

It prints a line of JSON for what it does: `registered` once the services are announced, `updated`
after a change, `unregistered` once it has said goodbye. It reads commands, a line each, on its
standard input: `txt K=V ...` and `port N` change what it announces, `address ADDR` is a move to
another address, and `stop` (or SIGTERM) is goodbye.
"""
import argparse
import json
import signal
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from zeroconf import IPVersion, ServiceInfo, Zeroconf

parser = argparse.ArgumentParser()
parser.add_argument("--address", help="its IPv4 address, from which it also sends")
parser.add_argument("--address6", action="append", default=[], help="an IPv6 address it announces (repeatable)")
parser.add_argument("--interface", required=True, help="the interface it is on, which IPv6 is told by")
parser.add_argument("--host", default="interop-host")
parser.add_argument("--ttl", type=int, default=120, help="the TTL of every record it announces")
parser.add_argument("--service", action="append", default=[], help="TYPE:INSTANCE:PORT, as `_http._tcp.local.:Interop Test:8080`")
parser.add_argument("--txt", action="append", default=[], help="K=V, a property of every service")
parser.add_argument("--subtype", help="a subtype of the first service")
args = parser.parse_args()


def say(event, **what):
    print(json.dumps({"event": event, **what}), flush=True)


def properties(pairs):
    return dict(p.split("=", 1) for p in pairs)


services = [s.split(":", 2) for s in (args.service or ["_http._tcp.local.:Interop Test:8080"])]
state = {"v4": args.address, "txt": properties(args.txt or ["path=/index.html", "ver=1"]), "port": None}


def infos():
    """What it announces now, one ServiceInfo for each service (and subtype)."""
    out = []
    addresses = [socket.inet_pton(socket.AF_INET, state["v4"])] if state["v4"] else []
    addresses += [socket.inet_pton(socket.AF_INET6, a) for a in args.address6]
    for n, (type_, instance, port) in enumerate(services):
        # A subtype is the same service under another name, not another: the library announces both.
        kind = f"{args.subtype}._sub.{type_}" if args.subtype and n == 0 else type_
        out.append(
            ServiceInfo(
                kind, f"{instance}.{type_}", addresses=addresses, port=state["port"] or int(port),
                properties=state["txt"], server=f"{args.host}.local.", host_ttl=args.ttl, other_ttl=args.ttl,
            )
        )
    return out


interfaces = [args.address] if args.address else []
version = IPVersion.V4Only
if args.address6:
    interfaces.append(socket.if_nametoindex(args.interface))
    version = IPVersion.All if args.address else IPVersion.V6Only
zc = Zeroconf(interfaces=interfaces, ip_version=version)
current = infos()
# Each takes a second or so to probe for and announce, so many are not done one by one.
with ThreadPoolExecutor(max_workers=16) as pool:
    list(pool.map(zc.register_service, current))
say("registered")

commands, stop = [], []
signal.signal(signal.SIGTERM, lambda *_: stop.append(1))


def read():
    for line in sys.stdin:
        commands.append(line.strip())


threading.Thread(target=read, daemon=True).start()
while not stop:
    while commands:
        command, _, rest = commands.pop(0).partition(" ")
        if command == "stop":
            stop.append(1)
            continue
        if command == "cycle":
            # Goodbye and back again, as a device that is switched off and on.
            for _ in range(int(rest)):
                for info in current:
                    zc.unregister_service(info)
                current = infos()
                with ThreadPoolExecutor(max_workers=16) as pool:
                    list(pool.map(zc.register_service, current))
            say("cycled")
            continue
        if command == "storm":
            # Its text changed again and again, as fast as it can.
            for i in range(int(rest)):
                state["txt"] = {"n": str(i)}
                for new in infos():
                    zc.update_service(new)
                time.sleep(0.1)
            current = infos()
            say("stormed")
            continue
        if command == "txt":
            state["txt"] = properties(rest.split())
        elif command == "port":
            state["port"] = int(rest)
        elif command == "address":
            state["v4"] = rest
        for old, new in zip(current, infos()):
            zc.update_service(new)
        current = infos()
        say("updated")
    time.sleep(0.05)
for info in current:
    zc.unregister_service(info)
say("unregistered")
zc.close()
