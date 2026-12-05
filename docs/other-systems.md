# Other systems

Linux is what it is made for and tested on: the unit tests and the end-to-end
tests (see `tests/e2e/`) run there in CI.

FreeBSD builds it and passes the unit tests and the end-to-end tests, which CI
runs in a virtual machine on 14.5 (the router is a VNET jail: see `tests/e2e/`). The other BSDs, NetBSD, OpenBSD and DragonFly, have not been tried. The
part that differs between the BSDs and Linux is run end to end on Linux as well,
in CI (`cargo build --features portable-sockets`).

What differs is the sockets. Linux pins a socket to each interface
(`SO_BINDTODEVICE`), so each hears nothing from another. The BSDs cannot, so
there is one socket for each family, bound to the wildcard address and joined to
the group on every interface as it is opened. It asks the system which
interface each datagram came in on (`IPV6_PKTINFO`, and `IP_RECVIF` for IPv4),
and the daemon hands the datagram to that interface, in userspace; one that
came in on an interface it does not serve is dropped. Sending says which
interface it goes out of, each time. A datagram is read once, whichever
interface it came in on. What is sent to port 5353 itself, not to the group, is
heard unless `[Interface]` says `multicast` for the family (the group alone), as on
Linux, and then only from a host on the interface's networks or link-local.

Where it does less than on Linux:

- Interfaces that come and go, and the addresses the neighbour table has for
  devices, are learned from netlink, which Linux has and FreeBSD (14 and 15)
  has of the same messages. On the other BSDs an interface has to be there when
  the daemon starts, and a device's other addresses are not learned. Their
  routing sockets would say the same things; they are not read yet.
- An IPv4 group is joined by the interface's address, which is the first it
  has when the socket is opened.
- `mdnsctl watchers` cannot say which process holds a watch, only its user, and
  `mdnsctl subscribe` looks at whether its script has finished, where Linux
  tells it.
