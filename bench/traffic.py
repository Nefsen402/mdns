#!/usr/bin/env python3
"""Count the mDNS traffic on four networks that a router joins, with mdnsd and
with Avahi's reflector, as seen from the networks.

    traffic.py [--duration SECONDS] [--no-avahi] [--repeater BINARY] DAEMON

The four networks are:

    net1  one device that advertises itself ten times a second
    net2  twenty well behaved devices: announced three times, then silent
          until asked
    net3  twenty such devices, and a client that browses every two seconds
    net4  a client that browses every two seconds, and no device

The router is configured so that net4 sees the devices of net1, net2 and net3,
net2 and net3 see each other, and net1 sees nothing:

    [Segment]
    Interfaces=net1,net2,net3,net4
    Untrusted=net1,net2,net3

    [Segment]
    Interfaces=net2,net3

Avahi can only reflect everything between all four, so it is run that way: it
shows more to every network than mdnsd does, and that is part of the cost of
a packet reflector. For a comparison of like with like, mdnsd is also run
reflecting everything between all four (`mdnsd-all`, one segment of the four,
with no one untrusted).

With `--repeater BINARY`, [mdns-repeater](https://github.com/geekman/mdns-repeater) is run
as well, repeating between all four: it is a plain forwarder, which reads no packet and
sends each as it came to every network that is not the one it came from.

Every network is counted from outside, on its link: each datagram sent to the
mDNS group, or to a device, by the router and by what is on the network. A
device answers a question once a second at most, a little after it is asked, as
RFC 6762 has it. The router and Avahi are started before anything on the
networks, so what they send as they start is counted too.

With TRAFFIC_DUMP=FILE every packet the router sends is written to FILE, a line
of JSON each, with when, where to, how big, what it asks and has, and its bytes
in hex. `--only mdnsd` or `--only avahi` runs just that one.

It prints a line of JSON for each, and then a table. It needs no privileges: it
runs itself in a user and network namespace, like bench.py, and the router in a
second one of its own.
"""
import heapq
import json
import os
import random
import re
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ME = os.path.abspath(__file__)
STAGE = os.environ.get("TRAFFIC_STAGE", "")
GROUP = "224.0.0.251"
PORT = 5353
NETS = (1, 2, 3, 4)
CHATTY_INTERVAL = 0.1  # seconds between what the chatty device says
BROWSE_INTERVAL = 2.0  # seconds between what a client asks
DUMP = open(os.environ["TRAFFIC_DUMP"], "w") if os.environ.get("TRAFFIC_DUMP") else None
START = [time.perf_counter()]
WARMUP = 3.0  # seconds the router has before anything else is started


def devices_of(n):
    """The numbers of the devices on net `n`."""
    return {1: [0], 2: list(range(100, 120)), 3: list(range(200, 220)), 4: []}[n]


def home(i):
    return 1 if i < 100 else 2 if i < 200 else 3


def address(n, i):
    """The address of device `i` on net `n`."""
    return f"10.0.{n}.{10 + i % 100}"


def say(*args):
    if os.environ.get("BENCH_VERBOSE"):
        print(f"[{time.strftime('%H:%M:%S')}]", *args, file=sys.stderr, flush=True)


def sh(*args, check=True):
    return subprocess.run(args, check=check, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def write(path, value):
    try:
        with open(path, "w") as f:
            f.write(value)
    except OSError:
        pass


# ---------------------------------------------------------------- the router's end

def router(go, mode, conf, daemon):
    # Asked of the kernel: /sys shows the network namespace it was mounted in.
    for _ in range(400):
        if all(sh("ip", "link", "show", f"net{n}", check=False).returncode == 0 for n in NETS):
            break
        time.sleep(0.025)
    sh("ip", "link", "set", "lo", "up")
    for n in NETS:
        iface = f"net{n}"
        write(f"/proc/sys/net/ipv6/conf/{iface}/accept_dad", "0")
        sh("ip", "addr", "add", f"10.0.{n}.1/24", "dev", iface)
        sh("ip", "link", "set", iface, "up")
        write(f"/proc/sys/net/ipv4/conf/{iface}/rp_filter", "0")
    if mode == "avahi":
        # It makes its runtime directory, and gives it to the user it would run
        # as, which this namespace has not: so that user is root, here.
        sh("mount", "-t", "tmpfs", "tmpfs", "/run")
        here = os.path.dirname(conf)
        for file, line in (("passwd", "avahi:x:0:0::/:/usr/bin/nologin\n"), ("group", "avahi:x:0:\n")):
            with open(os.path.join(here, file), "w") as f:
                f.write(line)
            sh("mount", "--bind", os.path.join(here, file), f"/etc/{file}")
    # Nothing is started until the other end is listening.
    while not os.path.exists(go):
        time.sleep(0.01)
    if mode == "repeater":
        os.execv(daemon, [daemon, "-f", "-p", conf + ".pid", *(f"net{n}" for n in NETS)])
    if mode == "avahi":
        os.execvp("avahi-daemon", ["avahi-daemon", "-f", conf, "--no-drop-root", "--no-chroot", "--no-rlimits"])
    os.execv(daemon, [daemon, conf])


# ---------------------------------------------------------------- DNS, as much as is needed

def name(n):
    out = b""
    for label in n.split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\0"


def rr(owner, rtype, ttl, data, flush=False):
    return name(owner) + struct.pack(">HHIH", rtype, 0x8001 if flush else 1, ttl, len(data)) + data


def announcement(i, addr):
    host, inst = f"h{i}.local", f"Dev{i}._http._tcp.local"
    records = [
        rr("_http._tcp.local", 12, 4500, name(inst)),
        rr(inst, 33, 120, struct.pack(">HHH", 0, 0, 80) + name(host), True),
        rr(inst, 16, 4500, b"\x04ty=x", True),
        rr(host, 1, 120, socket.inet_aton(addr), True),
    ]
    return struct.pack(">HHHHHH", 0, 0x8400, 0, len(records), 0, 0) + b"".join(records)


def browse():
    return struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + name("_http._tcp.local") + struct.pack(">HH", 12, 1)


def read_name(data, at):
    labels, jumped, end = [], False, at
    for _ in range(64):
        n = data[at]
        if n == 0:
            at += 1
            break
        if n & 0xC0 == 0xC0:
            if not jumped:
                end = at + 2
            at, jumped = ((n & 0x3F) << 8) | data[at + 1], True
            continue
        labels.append(data[at + 1:at + 1 + n].decode("latin1"))
        at += 1 + n
    return ".".join(labels).lower(), (end if jumped else at)


def questions(data):
    """The names a message asks about."""
    try:
        qd = struct.unpack(">H", data[4:6])[0]
        at, out = 12, []
        for _ in range(qd):
            n, at = read_name(data, at)
            out.append(n)
            at += 4
        return out
    except (IndexError, struct.error):
        return []


def types(data):
    """How many records of each type a message has, by section."""
    try:
        _, _, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
        at, out = 12, {}
        for _ in range(qd):
            _, at = read_name(data, at)
            at += 4
        for k in range(an + ns + ar):
            _, at = read_name(data, at)
            t = struct.unpack(">H", data[at:at + 2])[0]
            rdlen = struct.unpack(">H", data[at + 8:at + 10])[0]
            at += 10 + rdlen
            key = f"{'an' if k < an else 'ns' if k < an + ns else 'ar'}:{t}"
            out[key] = out.get(key, 0) + 1
        return out
    except (IndexError, struct.error):
        return {}


def owners(data):
    """The owner names of the records of a message."""
    try:
        _, _, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
        at, out = 12, set()
        for _ in range(qd):
            _, at = read_name(data, at)
            at += 4
        for _ in range(an + ns + ar):
            n, at = read_name(data, at)
            out.add(n)
            rdlen = struct.unpack(">H", data[at + 8:at + 10])[0]
            at += 10 + rdlen
        return out
    except (IndexError, struct.error):
        return set()


# ---------------------------------------------------------------- a network

def udp(bind, iface=None, group=False):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    if iface:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
    s.bind(bind)
    s.setblocking(False)
    return s


class Network(threading.Thread):
    """What is on one network, and a count of everything on its link.

    The devices and the client send from the sockets of their own, and what the
    router sends is heard on the socket that has the group, and on the
    devices' own. A datagram counts for who sent it: the router, or what is on
    the network."""

    def __init__(self, n):
        super().__init__(daemon=True)
        self.n, self.iface, self.router = n, f"peer{n}", f"10.0.{n}.1"
        self.stopped = False
        self.counts = {"router": [0, 0], "network": [0, 0]}
        self.router_queries = 0
        self.heard_of = set()
        self.timers, self.seq, self.lock = [], 0, threading.Lock()
        self.last = {}
        self.group = udp((GROUP, PORT), self.iface)
        self.group.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(GROUP) + socket.inet_aton(f"10.0.{n}.2"))
        self.devices = {}  # the socket of each device, by number
        for i in devices_of(n):
            self.devices[i] = self.sender(address(n, i))
        self.client = self.sender(f"10.0.{n}.100") if n in (3, 4) else None
        self.by_sock = {s: i for i, s in self.devices.items()}

    def sender(self, addr):
        s = udp((addr, PORT), self.iface)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(addr))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
        return s

    def later(self, at, fn):
        with self.lock:
            self.seq += 1
            heapq.heappush(self.timers, (at, self.seq, fn))

    def say(self, i):
        self.last[i] = time.perf_counter()
        self.devices[i].sendto(announcement(i, address(self.n, i)), (GROUP, PORT))

    def answer(self, i):
        if time.perf_counter() - self.last.get(i, -9.0) >= 1.0:
            self.say(i)

    def begin(self):
        """Let the devices and the client begin."""
        now = time.perf_counter()
        if self.n == 1:
            def chat(at):
                self.say(0)
                self.later(at + CHATTY_INTERVAL, lambda: chat(at + CHATTY_INTERVAL))
            chat(now)
        for i in self.devices if self.n != 1 else []:
            # Announced three times, a second apart, as a device that has just come up.
            first = random.uniform(0, 1)
            for k in range(3):
                self.later(now + first + k, lambda i=i: self.say(i))
        if self.client:
            def ask(at):
                self.client.sendto(browse(), (GROUP, PORT))
                self.later(at + BROWSE_INTERVAL, lambda: ask(at + BROWSE_INTERVAL))
            self.later(now + 1.0, lambda: ask(now + 1.0))

    def hear(self, data, src, only=None, group=True):
        origin = "router" if src == self.router else "network"
        self.counts[origin][0] += 1
        self.counts[origin][1] += len(data)
        if len(data) < 12:
            return
        if origin == "router" and DUMP:
            counts = struct.unpack(">HHHH", data[4:12])
            DUMP.write(json.dumps({"t": round(time.perf_counter() - START[0], 3), "net": self.n, "to": "group" if group else "unicast", "len": len(data),
                                   "response": bool(data[2] & 0x80), "counts": counts, "asks": questions(data),
                                   "hosts": sorted(o for o in owners(data) if re.fullmatch(r"h\d+\.local", o)), "types": types(data), "hex": data.hex()}) + "\n")
        if data[2] & 0x80:
            if origin == "router":
                for o in owners(data):
                    m = re.fullmatch(r"h(\d+)\.local", o)
                    if m and home(int(m[1])) != self.n:
                        self.heard_of.add(int(m[1]))
            return
        if origin == "router":
            self.router_queries += 1
        asked = questions(data)
        for i in ([only] if only is not None else self.devices):
            if any(q == "_http._tcp.local" or q == f"h{i}.local" or q == f"dev{i}._http._tcp.local" for q in asked):
                self.later(time.perf_counter() + random.uniform(0.02, 0.12), lambda i=i: self.answer(i))

    def run(self):
        socks = [self.group, *self.devices.values()]
        while not self.stopped:
            now = time.perf_counter()
            while True:
                with self.lock:
                    if not (self.timers and self.timers[0][0] <= now):
                        break
                    _, _, fn = heapq.heappop(self.timers)
                fn()
            with self.lock:
                wait = max(0.0, min(0.05, self.timers[0][0] - now)) if self.timers else 0.05
            ready, _, _ = select.select(socks, [], [], wait)
            for s in ready:
                while True:
                    try:
                        data, src = s.recvfrom(9000)
                    except (BlockingIOError, OSError):
                        break
                    self.hear(data, src[0], self.by_sock.get(s), s is self.group)

    def close(self):
        self.stopped = True
        self.join(2)


# ---------------------------------------------------------------- one run

def conf_of(mode, rundir):
    path = os.path.join(rundir, f"{mode}.conf")
    with open(path, "w") as f:
        if mode == "mdnsd-all":
            f.write(
                "[Interface]\nIPv6=off\n"
                f"[Ipc]\nSocket={rundir}/mdnsd.sock\n"
                "[Segment]\nName=all\nInterfaces=net1,net2,net3,net4\n"
            )
        elif mode == "mdnsd":
            f.write(
                "[Interface]\nIPv6=off\n"
                f"[Ipc]\nSocket={rundir}/mdnsd.sock\n"
                "[Segment]\nName=all\nInterfaces=net1,net2,net3,net4\nUntrusted=net1,net2,net3\n"
                "[Segment]\nName=pair\nInterfaces=net2,net3\n"
            )
        elif mode == "repeater":
            pass
        else:
            f.write(
                "[server]\nuse-ipv4=yes\nuse-ipv6=no\nenable-dbus=no\nallow-interfaces=net1,net2,net3,net4\n"
                "[publish]\ndisable-publishing=yes\n"
                "[reflector]\nenable-reflector=yes\n"
                "[wide-area]\nenable-wide-area=no\n"
            )
    return path


def run_once(mode, daemon, duration, rundir):
    conf = conf_of(mode, rundir)
    go = os.path.join(rundir, f"go-{mode}")
    for n in NETS:
        sh("ip", "link", "del", f"net{n}", check=False)
        sh("ip", "link", "del", f"peer{n}", check=False)
        sh("ip", "link", "add", f"net{n}", "type", "veth", "peer", "name", f"peer{n}")
    env = dict(os.environ, TRAFFIC_STAGE="router")
    say(f"{mode}: starting")
    log = open(os.path.join(rundir, f"{mode}.log"), "w")
    proc = subprocess.Popen(["unshare", "-n", "-m", "--", sys.executable, ME, go, mode, conf, daemon], env=env, stdout=log, stderr=log)
    ours = os.readlink("/proc/self/ns/net")
    for _ in range(400):
        if os.readlink(f"/proc/{proc.pid}/ns/net") != ours:
            break
        time.sleep(0.025)
    for n in NETS:
        sh("ip", "link", "set", f"net{n}", "netns", str(proc.pid))
        write(f"/proc/sys/net/ipv6/conf/peer{n}/accept_dad", "0")
        sh("ip", "addr", "add", f"10.0.{n}.2/24", "dev", f"peer{n}")
        sh("ip", "link", "set", f"peer{n}", "up")
    wanted = [f"10.0.{n}.{10 + i % 100}" for n in NETS for i in devices_of(n)] + [f"10.0.{n}.100" for n in (3, 4)]
    batch = "".join(f"addr add {a}/24 dev peer{a.split('.')[2]}\n" for a in wanted)
    subprocess.run(["ip", "-batch", "-"], input=batch.encode(), check=True)
    # What listens is started first, and then the router.
    networks = [Network(n) for n in NETS]
    for net in networks:
        net.start()
    open(go, "w").close()
    time.sleep(WARMUP)
    if proc.poll() is not None:
        raise SystemExit(f"{mode} exited: {proc.returncode}")
    if os.environ.get("BENCH_VERBOSE"):
        for cmd in (["nsenter", "-t", str(proc.pid), "-n", "ip", "-br", "addr"], ["ip", "-br", "link"]):
            say(subprocess.run(cmd, capture_output=True, text=True).stdout)
    say(f"{mode}: running for {duration}s")
    began = time.perf_counter()
    START[0] = began
    for net in networks:
        net.begin()
    time.sleep(duration)
    elapsed = time.perf_counter() - began
    time.sleep(0.5)
    for net in networks:
        net.close()
    proc.terminate()
    try:
        proc.wait(5)
    except subprocess.TimeoutExpired:
        proc.kill()
    return {
        "mode": mode,
        "seconds": round(elapsed, 1),
        "networks": {
            f"net{net.n}": {
                "router_packets": net.counts["router"][0],
                "router_bytes": net.counts["router"][1],
                "network_packets": net.counts["network"][0],
                "network_bytes": net.counts["network"][1],
                "router_questions": net.router_queries,
                "foreign_devices_heard": len(net.heard_of),
            }
            for net in networks
        },
    }


def table(results):
    out = []
    names = {"mdnsd": "mdnsd", "mdnsd-all": "mdnsd, all", "avahi": "Avahi reflector", "repeater": "mdns-repeater"}
    for what, key in (("sent by the router", "router"), ("on the link in all", None)):
        out.append(f"\nPackets a minute, {what}:\n")
        out.append("| Network | " + " | ".join(names[r["mode"]] for r in results) + " |")
        out.append("|---|" + "---|" * len(results))
        for n in NETS:
            row = []
            for r in results:
                c = r["networks"][f"net{n}"]
                packets = c["router_packets"] if key else c["router_packets"] + c["network_packets"]
                row.append(f"{packets * 60 / r['seconds']:.0f}")
            out.append(f"| net{n} | " + " | ".join(row) + " |")
        out.append(f"| all | " + " | ".join(
            f"{sum((c['router_packets'] if key else c['router_packets'] + c['network_packets']) for c in r['networks'].values()) * 60 / r['seconds']:.0f}"
            for r in results
        ) + " |")
    return "\n".join(out)


def main():
    args = sys.argv[1:]
    duration, avahi = 120.0, True
    if "--duration" in args:
        at = args.index("--duration")
        duration = float(args[at + 1])
        del args[at:at + 2]
    only = None
    if "--only" in args:
        at = args.index("--only")
        only = args[at + 1]
        del args[at:at + 2]
    repeater = None
    if "--repeater" in args:
        at = args.index("--repeater")
        repeater = os.path.abspath(args[at + 1])
        del args[at:at + 2]
    if "--no-avahi" in args:
        args.remove("--no-avahi")
        avahi = False
    daemon = os.path.abspath(args[0])
    rundir = tempfile.mkdtemp(prefix="mdnsd-traffic-", dir=os.environ.get("TMPDIR", "/tmp"))
    results = []
    modes = (only,) if only else ("mdnsd", "mdnsd-all", "avahi") if avahi else ("mdnsd", "mdnsd-all")
    if repeater and not only:
        modes += ("repeater",)
    for mode in modes:
        results.append(run_once(mode, repeater if mode == "repeater" else daemon, duration, rundir))
        print(json.dumps(results[-1]), flush=True)
    print(table(results))


if STAGE == "router":
    router(*sys.argv[1:5])
elif STAGE == "":
    os.environ["TRAFFIC_STAGE"] = "fuzzer"
    os.execvp("unshare", ["unshare", "-r", "-n", "--", sys.executable, ME, *sys.argv[1:]])
else:
    main()
