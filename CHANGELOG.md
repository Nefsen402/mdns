# Changelog

## Unreleased

#### Added

- `mdnsctl interfaces` lists each interface with its MTU and what it has sent and
  heard: packets, the size of one on average and packets a second. What is heard
  is what the daemon acted on, not what was nonsense. The control socket has it
  as `interfaces`.

## 1.1.0

#### Changed

- Log levels: `error`, `notice`, `warn`, `info` and `debug`, set with `LogLevel=`
  in a new `[Daemon]` section, or for one run with `-v` (a level more) and `-q`
  (a level less). The default is `notice`: what has gone wrong with the daemon,
  and how it started (a few lines: version, configuration file, segments,
  interfaces it waits for, what is set that is not the usual), so that what is
  pasted says what it was running as. What the network will not carry needs
  `warn`, and what it does (devices that come and go) `info`, as before there
  were levels. Under systemd each line carries its priority for the journal.
- What the network will not carry (no route, a tunnel peer with no address to
  send to, an interface going away: `ENETDOWN`, `ENETUNREACH`, `EHOSTUNREACH`,
  `ENOKEY`, `EDESTADDRREQ` and the like) is said at `warn`, as it is outside
  the daemon's control. `error` is for what is wrong with the daemon: a send,
  `recv` or `accept` that fails for any other reason, a name not advertised,
  netlink failing.

#### Fixed

- A question the daemon asks for others, or in a probe, is asked again a second
  later, as RFC 6762 section 5.2 has a querier do (at least twice, a second
  apart), so that one lost on the way (as on wifi) is made up for. With
  `ForwardQuestions=once` a client's asking again was not asked on the link, so
  a lost question or answer was not tried again until something else made the
  daemon ask. The question carries the answers known by then, so that the
  devices that answered in between need not answer again. Asking devices to
  answer again before they expire already retried, and is as it was.

#### Feature

- `QuestionRetransmitCount=` and `QuestionRetransmitTime=` in `[Interface]` set
  how many times a question is asked, the first time included, and how long
  after it is asked again, each wait twice the one before. The defaults, 2 and
  1s, are what RFC 6762 section 5.2 has: at least two queries, a second apart.
  A count of 0 is an error, as the question would never be asked.

#### Performance

- Encoding a message takes about half the instructions, as a name is no longer
  built in a buffer made afresh for each.
- A service's fields are found without reading the others before them, which
  was an eighth of the work with 900 devices. It costs 8 bytes more for each
  service.
- Fewer allocations for each event and device. Together with the above, 900
  devices take about a quarter fewer instructions to take in.
- Tightly pack some device level structures to reduce per-device memory usage.
- Elimitate small quadtratic growth noticeable at device count > ~8000.

## 1.0.1

#### Changed

- `RefreshAfterExpiry=` now works per address. Each announced address that runs
  out is asked for the span after its own expiry, on the same doubling waits as
  before, even while the device's other records live on. Addresses learned from
  the neighbour table are not, and none is asked for once the device is heard
  again, from any address, as it may have moved.

#### Fixes

- The reverse mappings (`in-addr.arpa`, `ip6.arpa`) of the host's own
  `[Advertise]` addresses are announced, as those of other devices are.
- A goodbye is said a second time, a second after the first, as a change is, so
  that one lost on the way does not leave an address or a device listed until
  its TTL ends.
- A name made through more compression pointers than it has labels is refused.
- A sign of life from a device no longer shortens an address's lifetime.

#### Performance

- Devices due to be asked again are read from a time-ordered table, so an upkeep
  with none due costs the same however many devices there are (0.4 us at 10000
  devices, from 25 us).

## 1.0.0

First release.
