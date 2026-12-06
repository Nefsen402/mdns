# Interoperability tests

`mdnsd` against mDNS software that is not ours, over the network. The
[end-to-end tests](../e2e) play devices of their own, written from the same reading of the
RFCs as the daemon, and cannot tell a mistake that both make. Here the other end is someone
else's: [python-zeroconf](https://github.com/python-zeroconf/python-zeroconf), each instance
in a network namespace of its own, with the daemon between them in a router of its own.

A service published on one network is found by a browser on another, with its port, address
and text; goes when it says goodbye; is not shown to a network that is told of nothing; is
answered to a resolver that is not mDNS (`dig`) with a short TTL; and stays when it only
answers, and its records run out, because the daemon asked it again.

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
- It takes about a minute, as it runs in real time: the software it talks to probes for most
  of a second before it announces, and the test of a device that runs out waits half a
  minute. `-k PATTERN` runs some, and `-v` names each.

## How it is made

A `Host` (`host.py`) is a namespace with one link of the lab's (`../e2e/lab.py`), where an
agent runs. The lab keeps every device's end of every link in one namespace, in which a
socket that has joined the mDNS group on one link hears the others too, and python-zeroconf
does not bind to a link, so each of it gets a link and a namespace to itself. An agent prints
a line of JSON for what it does or sees, and the tests wait for those.

Another stack is another agent, with its own tests that skip when its tool is not there.
