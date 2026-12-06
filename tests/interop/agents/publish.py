"""An mDNS device that is not ours: python-zeroconf publishing one service, until told to stop.

    publish.py --address ADDR [--ttl SECONDS]

It prints a line of JSON for what it does: `registered` once the service is announced, and
`unregistered` once it has said goodbye, which it does on SIGTERM.
"""
import argparse
import json
import signal
import socket
import time

from zeroconf import IPVersion, ServiceInfo, Zeroconf

parser = argparse.ArgumentParser()
parser.add_argument("--address", required=True)
parser.add_argument("--ttl", type=int, default=120, help="the TTL of every record it announces")
args = parser.parse_args()


def say(event):
    print(json.dumps({"event": event}), flush=True)


info = ServiceInfo(
    "_http._tcp.local.",
    "Interop Test._http._tcp.local.",
    addresses=[socket.inet_aton(args.address)],
    port=8080,
    properties={"path": "/index.html", "ver": "1"},
    server="interop-host.local.",
    host_ttl=args.ttl,
    other_ttl=args.ttl,
)
zc = Zeroconf(interfaces=[args.address], ip_version=IPVersion.V4Only)
zc.register_service(info)
say("registered")
stop = []
signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
while not stop:
    time.sleep(0.1)
zc.unregister_service(info)
say("unregistered")
zc.close()
