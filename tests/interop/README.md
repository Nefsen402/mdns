# Interoperability tests

`mdnsd` against mDNS software that is not ours, over the network. The
[end-to-end tests](../e2e) play devices of their own, written from the same reading of the
RFCs as the daemon, and cannot tell a mistake that both make. Here the other end is someone
else's: [python-zeroconf](https://github.com/python-zeroconf/python-zeroconf), each instance
in a network namespace of its own, with the daemon between them in a router of its own.

What it checks, with each of its software on the other end:

- **Discovery.** A service published on one network is found by a browser on another, with
  its port, address and text; goes when it says goodbye; and is not shown to a network that
  is told of nothing (`Untrusted=`).
- **Lifetime.** A device that only answers is still there three lifetimes on, because the
  daemon asked it again, and what the browser asks of the daemon is answered.
- **The advertiser.** The host the daemon runs on (`[Advertise]`) is found with its services
  and addresses, only where it is told to be, says goodbye when the daemon stops, and a device
  that probes for the name of one of its services is told it is taken.
- **Changes.** A text or a port that changes, or a device that moves to another address,
  replaces what it was before, on a browser that was watching, on one that is new, and in the
  daemon's model.
- **Services.** A subtype is found by what browses for it, and `ReflectedServices=` lets
  through the types it names and no others.
- **IPv6.** A link-local address stays on its own network, and a device that speaks only IPv6
  is found by a client that asks over IPv4.
- **A resolver that is not mDNS** (`dig`), answered with a short TTL: addresses, instances,
  ports and texts.
- **Small MTUs.** On a network of 576 or 1280 bytes, forty services, a text that fills a
  packet, and what a new browser asks for are all found, and the daemon fragments nothing.
- **Oddities.** Names of every kind (UTF-8, 63 bytes, a backslash, quotes), a text that nearly
  fills a packet, forty services of one host, a device that goes and comes back again and again,
  a text that changes forty times, and one that dies without a goodbye.

What the library cannot do is not tested here: python-zeroconf cannot put a dot inside a
label (it splits a name at every dot), nor announce a reverse mapping, so those are the
end-to-end tests', which make packets by hand.

The end-to-end tests have no dependencies, and these are kept apart so that they stay so:
the tests need only the standard library. What needs `zeroconf` is the agents (`agents/`),
which run as processes in the hosts.

## Running them

Make an interpreter that has `zeroconf` (the version is pinned), and name it:

```sh
python3 -m venv .venv && .venv/bin/pip install -r tests/interop/requirements.txt
cargo build --release
python3 tests/interop/interop.py --python .venv/bin/python --ctl target/release/mdnsctl target/release/mdnsd
```

- **The daemon is a build without `test-clock`**, whose clock only moves when told to: what
  these talk to runs in real time. A release build is what is shipped, and the best to run;
  the runner refuses one with `test-clock`.
- It is for **Linux**, and needs `ip`, `unshare` and `nsenter`. It makes its own user and
  network namespaces, so needs no privileges (see `../e2e/e2e.py` for where the system
  forbids that). The test of a resolver that is not mDNS needs `dig`.
- It takes about three minutes, as it runs in real time: the software it talks to probes for
  most of a second before it announces, and the test of a device that runs out waits fifty
  seconds. `-k PATTERN` runs some (a class, such as `-k Changes`, or a test), and `-v` names
  each.

## How it is made

A `Host` (`host.py`) is a namespace with one link of the lab's (`../e2e/lab.py`), where an
agent runs. The lab keeps every device's end of every link in one namespace, in which a
socket that has joined the mDNS group on one link hears the others too, and python-zeroconf
does not bind to a link, so each of it gets a link and a namespace to itself. An agent prints
a line of JSON for what it does or sees, and the tests wait for those.

Another stack is another agent, with its own tests that skip when its tool is not there.
