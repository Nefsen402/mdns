"""An mDNS client that is not ours: python-zeroconf browsing for _http._tcp.

    browse.py --address ADDR

It prints a line of JSON for each thing it sees: `ready` once it listens, `added` with what it
resolved of a service (its port, server, addresses and TXT properties), and `removed`.
"""
import argparse
import json
import signal
import socket
import time

from zeroconf import IPVersion, ServiceBrowser, ServiceListener, Zeroconf

parser = argparse.ArgumentParser()
parser.add_argument("--address", required=True)
args = parser.parse_args()


def say(**what):
    print(json.dumps(what), flush=True)


class Listener(ServiceListener):
    def add_service(self, zc, type_, name):
        info = zc.get_service_info(type_, name, 5000)
        say(
            event="added",
            name=name,
            port=info.port if info else None,
            server=info.server if info else None,
            addresses=[socket.inet_ntoa(a) for a in info.addresses] if info else [],
            properties={k.decode(): (v or b"").decode() for k, v in info.properties.items()} if info else {},
        )

    def remove_service(self, zc, type_, name):
        say(event="removed", name=name)

    def update_service(self, zc, type_, name):
        pass


zc = Zeroconf(interfaces=[args.address], ip_version=IPVersion.V4Only)
ServiceBrowser(zc, "_http._tcp.local.", Listener())
say(event="ready")
stop = []
signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
while not stop:
    time.sleep(0.1)
zc.close()
