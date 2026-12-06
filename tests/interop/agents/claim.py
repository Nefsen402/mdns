"""An mDNS device that is not ours, claiming the name of a service: it probes for the name, as a
device that comes up does.

    claim.py --address ADDR --interface IFACE --instance NAME --type TYPE

It prints `registered` if the name was free, or `conflict` if something said it was not.
"""
import argparse
import json
import socket
import time

from zeroconf import IPVersion, NonUniqueNameException, ServiceInfo, Zeroconf

parser = argparse.ArgumentParser()
parser.add_argument("--address", required=True)
parser.add_argument("--interface", required=True)
parser.add_argument("--instance", required=True)
parser.add_argument("--type", required=True)
args = parser.parse_args()

zc = Zeroconf(interfaces=[args.address], ip_version=IPVersion.V4Only)
info = ServiceInfo(
    args.type, f"{args.instance}.{args.type}", addresses=[socket.inet_aton(args.address)], port=80,
    server="claimant.local.",
)
try:
    zc.register_service(info, allow_name_change=False)
    print(json.dumps({"event": "registered"}), flush=True)
except NonUniqueNameException:
    print(json.dumps({"event": "conflict"}), flush=True)
time.sleep(1)
zc.close()
