# mdnsd

An mDNS (Bonjour/Avahi-style) daemon for Linux/BSD routers and hosts. It implements
reflection, service advertisement, unicast forwarding, and an Avahi-style socket
for lookups. It is MTU aware and full support for IPv4 and IPv6.

This daemon works by learning what devices sit on your network, and forwarding
a model of them. It does not blindly forward mDNS traffic between networks. This
allows for better security, and reduced traffic. Many devices will advertise
link-local IPv6 for lazy IPv6 support (even though many of these devices
don't respond to anything to its IPv6 address), however link-local addresses
don't make sense across networks. This daemon will learn all advertised services
from a device, drop link-local addresses, and optionally advertise learned IPs
from NDP/ARP tables.

![The speaker on the media VLAN announces itself to the router, which keeps a model of it (Speakers.local, 10.0.2.73, _airplay on port 7000) and asks it questions as itself; the router announces that model on the LAN and answers the phone's questions from it.](docs/how-it-works.svg)

Better security is a natural consequence of this design: because the daemon
advertises a model, many questions can be answered directly from its cache. They
are in many cases not forwarded to the network that has the device, which
prevents possible fingerprinting from that network. It also allows advertising
one way: the daemon learns devices from one network, and forwards those to
another, but not the other way. And since it responds from a model, much of what
a misbehaving or malicious device on another network sends is absorbed by the
daemon and never reaches your network. This isn't possible with standard
packet-based forwarding, as mDNS is a two-way protocol.

In order to keep a persistent list of devices for each network, the daemon on
startup will probe every device on the network. Many devices don't respond to
probes however, so the daemon also asks each network the questions that clients
on its other networks ask, once each by default (see `ForwardQuestions=` in
`mdnsd.conf(5)`). When a device is about to expire, the daemon asks the device
to advertise again, so the daemon can refresh its cache, and goes on asking at
the addresses that have run out for a while (`RefreshAfterExpiry=`), in case of
network instability such as the microwave turning on for a 2.4Ghz IoT device.

Since the daemon learns every device on a network, scripts can ask the daemon
directly for what it learned using the `mdnsctl` utility. Look at the man pages
to learn more.

The model doesn't support everything, and so things it doesn't understand are dropped:

- Records other than A, AAAA, PTR, SRV, TXT and NSEC are not passed on, nor
  are the priority and weight of SRV records.
- By default a device is reflected once it has a hostname, a routable address
  and a service whose host and port are known, and until it has all that nothing
  of it is shown elsewhere. Only those of its services whose host and port are
  known, and whose types `ReflectedServices=` lets through, go with it. `ReflectedWhen=` can
  leave out the address or the service, so that a device is found by its name
  alone, or by its services alone; the hostname is always needed, as it is what
  a device is announced by (see `mdnsd.conf(5)`).

## Configuration examples

`mdnsd` can be configured to run in many different ways depending on your needs.
All the different configurations shown here can be run simultaneously, within
reason. Every setting is in `mdnsd.conf(5)`.

### Reflecting between networks

A reflector where eno0 and eno1 can ask for devices from each other:
```ini
[Segment]
Name=my_segment_name
Interfaces=eno0,eno1
```

A reflector where eno0 can ask for devices from eno1 but not the other way:
```ini
[Segment]
Name=my_segment_name
Interfaces=eno0,eno1
Untrusted=eno1
```

A network that is not trusted can also be given a smaller share. Each interface
remembers at most `MaxDevices=` devices (1024 by default), and only what it
remembers is reflected onto the others, so a host that invents devices fills
its own network's list, and shows the others no more than that:
```ini
[Segment]
Name=iot
Interfaces=br0,iot
Untrusted=iot

[Interface]
Name=iot
MaxDevices=64
```

A segment reflects between every pair of its interfaces, so these four all see
each other:
```ini
[Segment]
Name=everyone
Interfaces=br0,media,guest,lab
```

An interface can be in several segments: br0 sees both media and wifi, which
never see each other (a device reflected onto br0 is not reflected again):
```ini
[Segment]
Name=media
Interfaces=br0,media

[Segment]
Name=iot
Interfaces=br0,wifi
Untrusted=wifi
```

Interface names can be patterns, and interfaces can come and go: a VLAN named `vlan*` that
is created later is picked up without a restart:
```ini
[Segment]
Name=vlans
Interfaces=br0,vlan*
Untrusted=vlan*
```

mDNS only makes devices discoverable: the firewall must still allow the
connections between the networks. Don't run another reflector (Avahi's
`enable-reflector`) over the same interfaces.

### Reflecting over a tunnel

WireGuard and other tunnels do not carry multicast. Run a daemon at each end and tell
each where the other is with `Peer=`, and mDNS crosses as unicast. At home
(`wg0` is 10.8.0.1), the remote site's devices are found on br0, and nothing of
br0 is told to the remote site:
```ini
[Interface]
Name=wg0
Peer=10.8.0.2

[Segment]
Name=remote
Interfaces=br0,wg0
Untrusted=wg0
```

At the remote site (`wg0` is 10.8.0.2), the same with the other address. Here
`wg0` is not untrusted, as the devices of `lan` are what is announced down the
tunnel:
```ini
[Interface]
Name=wg0
Peer=10.8.0.1

[Segment]
Name=home
Interfaces=lan,wg0
```

`Peer=10.8.0.2, 10.8.0.3` lists several peers, and `PeerPort=` changes the port
(5353 by default), which must be the same on both ends. The firewall must let UDP
through between the two addresses.

### Filtering

Only AirPlay and printers cross (everything else, ssh included, stays behind):
```ini
[Segment]
Name=media
Interfaces=br0,media
ReflectedServices=_airplay._tcp, _raop._tcp, _ipp._tcp
```

Everything but ssh crosses (a type with a `!` is never reflected, even if it is also named):
```ini
[Segment]
Name=media
Interfaces=br0,media
ReflectedServices=!_ssh._tcp
```

By default a device is reflected only once it has a hostname, a routable address
and a service, so phones and laptops that offer no service are not. Leaving out
`service` reflects them too, to be found by name from another network:
```ini
[Segment]
Name=media
Interfaces=br0,media
ReflectedWhen=address,hostname
```

Addresses the kernel's ARP and NDP tables have for a device are reflected with
it too, not only those it announced. The default, `link-local`, does so only for
an address family the device announced a link-local address of, and `never`
reflects only what the device announced:
```ini
[Segment]
Name=media
Interfaces=br0,media
NeighbourAddresses=always
```

### Tracking devices for scripts

A segment of one interface reflects nothing, and only tracks. Scripts ask the
daemon what is there with `mdnsctl devices lan`, `mdnsctl devices --query
_shelly._tcp lan` for the devices of one service type, and `mdnsctl watch` or
`mdnsctl subscribe` for changes (see `mdnsctl(1)`). `Mode=0660` keeps the control
socket to the `mdnsd` group:
```ini
[Segment]
Name=lan
Interfaces=eth0

[Ipc]
Mode=0660
```

#### Finding quiet devices

A device that answers only when asked for its own type is found only when it
announces itself. If a script depends on the devices the daemon knows, name the
types to ask for in every probe, at startup and every 5 minutes:
```ini
[Segment]
Name=iot
Interfaces=br0,iot

[Interface]
Name=iot
ProbeServices=_http._tcp, _shelly._tcp
ProbeInterval=5min
```

A question a client asks on one network is by default asked on the others once.
Here, on iot, it is asked again after an hour (`always` asks every time, and
`never` not at all):
```ini
[Segment]
Name=iot
Interfaces=br0,iot

[Interface]
Name=iot
ForwardQuestions=1h
```

### Advertising this host

The host's name and its services are announced on the interfaces of a segment, as
Avahi does it, with all its addresses:
```ini
[Segment]
Name=lan
Interfaces=br0

[Advertise]
Hostname=router.local
Services=_ssh._tcp:22 _http._tcp:8080
```

There may be several, each with its own name, interfaces and services:
```ini
[Segment]
Name=networks
Interfaces=br0,media

[Advertise]
Hostname=router.local
Interface=br0
Services=_ssh._tcp:22

[Advertise]
Hostname=files.local
Interface=media
Services=_smb._tcp:445
TTL=10min
```

### A client for nss-mdns

The daemon answers the questions `nss-mdns` asks Avahi's socket, so `ping printer.local`
works with Avahi gone, and `Active=no` has it ask only when asked, as an ordinary
mDNS client does: no probes, and nothing announced of its own accord. Avahi must
not be running, and the socket's directory must exist (see `mdnsd.conf(5)`):
```ini
[Segment]
Name=client
Interfaces=eth1
Active=no

[Ipc]
AvahiSocket=/run/avahi-daemon/socket
```

## Reduces traffic

Since a packet reflector can't choose what information crosses a network,
this daemon can significantly decrease traffic between networks for many realistic
use cases. Many people split networks for security, and letting the daemon
know about your security boundary can reduce traffic going in a certain direction.

[`bench/traffic.py`](bench/traffic.py) measures traffic, against Avahi's reflector
over four networks, for two minutes each:

| | Description |
|---|---|
| net1 | one device that advertises itself ten times a second |
| net2 | twenty well behaved devices: announced three times, then silent until asked |
| net3 | twenty such devices, and a client that browses every two seconds |
| net4 | a client that browses every two seconds, and no device |

The configuration used:
```ini
[Segment]
Name=all
Interfaces=net1,net2,net3,net4
Untrusted=net1,net2,net3

[Segment]
Name=pair
Interfaces=net2,net3
```

Avahi can only reflect everything between all four networks, so `mdnsd, all` is
included for a comparison like with like: the same daemon with one segment of the
four interfaces and nothing untrusted. [`mdns-repeater`](https://github.com/geekman/mdns-repeater)
is a plain forwarder. It shows that Avahi does some some packet filtering.
What each network is sent by the router, per minute, with the percentage of what
Avahi sends it in parentheses:

| Packets | net1 | net2 | net3 | net4 | all |
|---|--:|--:|--:|--:|--:|
| mdnsd | 3 (<1%) | 34 (5%) | 83 (12%) | 133 (10%) | **253** (6%) |
| mdnsd, all | 43 (3%) | 35 (5%) | 84 (12%) | 134 (10%) | **295** (7%) |
| Avahi | 1253 | 743 | 720 | 1362 | **4077** |
| mdns-repeater | 1284 (102%) | 1274 (171%) | 1246 (173%) | 1856 (136%) | **5660** (139%) |

| KiB | net1 | net2 | net3 | net4 | all |
|---|--:|--:|--:|--:|--:|
| mdnsd | 0.2 (<1%) | 4 (5%) | 51 (64%) | 108 (73%) | **164** (37%) |
| mdnsd, all | 6 (5%) | 4 (5%) | 53 (66%) | 108 (73%) | **172** (39%) |
| Avahi | 129 | 87 | 80 | 147 | **444** |
| mdns-repeater | 222 (172%) | 214 (246%) | 214 (268%) | 323 (220%) | **973** (219%) |

This daemon crafts bigger packets because it will respond to a query using a single
packet containing all devices. Typically, each device will answer on its own.
| Bytes a packet | net1 | net2 | net3 | net4 | all |
|---|--:|--:|--:|--:|--:|
| mdnsd | 64 | 120 | 631 | 837 | **663** |
| mdnsd, all | 138 | 120 | 656 | 831 | **596** |
| Avahi | 106 | 120 | 112 | 109 | **111** |
| mdns-repeater | 177 | 172 | 176 | 178 | **176** |

The number of devices each network sees:
| Devices | net1 | net2 | net3 | net4 |
|---|--:|--:|--:|--:|
| mdnsd | 0 | 20 | 20 | 41 |
| mdnsd, all | 40 | 21 | 21 | 41 |
| Avahi | 40 | 21 | 21 | 41 |
| mdns-repeater | 40 | 21 | 21 | 41 |

## Performance

Since this daemon carries a cache of every device, its memory usage grows per
device. A simple packet reflector generally will be flat since it doesn't store
anything. [`bench/bench.py`](bench/bench.py) measures it, with devices that each
have a hostname, an address and one service, announced to one interface of a segment of
two. One daemon is grown to 16384 devices, 256 at a time, and measured at each step.
Note, that at 16k devices, the daemon's work mostly turns into upkeeping the devices
to make sure they're still active (asking the device to refresh itself over the
network). For the purpose of the benchmark, upkeep is disabled.

![Five charts against the number of devices held, up to 16384. Memory held grows steadily to 25.3 MiB. Memory per device is 1872 bytes at 256 devices, and between 1382 and 1592 bytes from 1024 devices on, 1494 at 16384. The CPU spent taking the devices in grows to 453 ms in all, between 21 and 32 microseconds for each device added. The median time to reflect one more device stays between 116 and 225 microseconds.](docs/benchmark.svg)

Memory and total CPU grow in step with the number of devices, but time per device is
kept flat. The daemon is designed to not exhibit quadratic time complexity.

These results are based on the release build on one machine, which by default has
opt-level=z. To repeat them:

```
cargo build --release
python3 bench/bench.py --singleton --no-refresh target/release/mdnsd $(seq 256 256 16384)
```

That run draws `docs/benchmark.svg` again when it finishes (`--no-chart` leaves it
alone), with [`bench/plot.py`](bench/plot.py). The numbers in the image's alt text
above are written by hand.

## Building and running

```sh
cargo build --release
# produces target/release/mdnsd (the daemon) and target/release/mdnsctl (the client)

mdnsd                     # reads /etc/mdnsd.conf
mdnsd /path/to/other.conf # or a config file you name
```

To run it as a service, install a package for your system (below).

The configuration is read once at startup; restart the daemon to apply changes.
Startup fails, naming the problem, if the config is invalid or an interface
that is there cannot be opened. One that is not there yet is waited for. The
daemon stops cleanly on `SIGTERM` or `SIGINT`, withdrawing what it reflected
with goodbyes (see `mdnsd(8)`).

## Installing

Each has its own README:

| System | Package | |
|---|---|---|
| [Arch Linux](packaging/arch/README.md) | `PKGBUILD` | built from the working tree |
| [Debian, Ubuntu](packaging/debian/README.md) | `.deb` | built from the working tree |
| [OpenWrt](packaging/openwrt/README.md) | `.ipk` | cross-built, for each architecture |
| [OPNsense, pfSense](packaging/opnsense/README.md) | FreeBSD `.pkg` | cross-built |

[`packaging/release.sh`](packaging/README.md) builds all of them. Linux is what
the daemon is made for and tested on, and FreeBSD is tested too; for the other
BSDs, and what differs from Linux, see [other systems](docs/other-systems.md).

## Documentation

The man pages are the reference, and are installed with the package:

- **`mdnsd(8)`**: what the daemon does: how devices are tracked, probed and
  refreshed, exactly what is reflected and what is not, the advertised name,
  interfaces coming and going, signals and shutdown.
- **`mdnsd.conf(5)`**: every setting, with its default and limits.
- **`mdnsctl(1)`**: every command and option, what each prints (with
  `--json` and without), its exit status, and talking to the control socket
  directly.

From a source checkout, read them with `man -l man/mdnsctl.1` and so on. The
control protocol is also described at the top of `src/ipc.rs`.

## Fuzzing

Every packet the daemon hears is untrusted, and what it reflects is what one
network tells another. [`fuzz/`](fuzz/README.md) holds a fuzzer that tests that
boundary from the outside, as a network would, with malformed packets, bad names
and addresses, and floods.

## License

GPL-3.0-only. See [`LICENSE`](LICENSE).
