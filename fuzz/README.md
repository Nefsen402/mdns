# Fuzzing

Every packet the daemon hears is untrusted, and what it reflects is what one
network tells another. `fuzz/` holds a fuzzer that tests that boundary from the
outside, as a network would:

```sh
cd fuzz
cargo run --release -- --duration 60
```

It builds the daemon on its own (a debug build, so that overflow checks and
debug assertions are on), and runs it in a network namespace of its own with
one segment of three interfaces. On the first it sends nothing but bogus devices,
each an otherwise valid announcement with one thing wrong with it:

- **unparseable**: cut short, reserved label bytes, looping or forward
  compression pointers, wrong counts, junk;
- **names**: not under `.local`, a dot or a control character in a host label,
  invalid UTF-8, a bad service type, a class other than IN;
- **addresses**: unspecified, broadcast, multicast, loopback, reserved,
  link-local or IPv4-mapped addresses, and SRV port 0;
- **floods**: thousands of well-formed devices from one sender, of which no
  more than an interface remembers may get through (the fuzzer sets
  `MaxDevices=256`, which is also all that an interface can show the others);
- **pointers**: names made of compression pointers that go nowhere, in every
  place a name is (a record's, a PTR's or an SRV's): to themselves, forward, in
  a loop through a label, into the header or the middle of a label, cut in half
  at the end, to a reserved label at the end of a chain, or through a chain of
  more than 127 of them, which a decoder with no limit would take for a device
  (or, for a packet that is refused in the end whichever decoder it meets, only
  after following the chain for every name in it).

None of them may come out on the second interface, and the daemon may not use more
than 20% of a core while it is sent them: a packet that is refused slowly comes out
nowhere, and that is what tells it. Among them go canaries, on the third interface: well-formed devices that must come
out on the second within six seconds, to show that the daemon has neither stalled
nor died, and that what the bogus devices fill, the list of the first interface,
stays the first's: the others go on learning of devices, and reflecting them. Every
other canary announces only an IPv6 address, over IPv6, as a device that never
speaks IPv4 does; every canary has to come out over both families, since the daemon
announces a device over every family whichever it spoke.

It needs no privileges: it runs itself under `unshare -rn`, which needs
unprivileged user namespaces. Options: `--seed N` (a run is the same from the
same seed), `--duration SECS`, `--rate INPUTS_PER_SEC` (200),
`--only unparseable,names,addresses,floods,pointers`, `--stop-on-first`, and
`--daemon PATH` to test a daemon built elsewhere. Each run is logged to
`target/fuzz-runs/<seed>/`: `sent.log` (every input, in hex), `daemon.log`,
and `failures.txt` (each failure, with the input that caused it). It exits
non-zero if anything failed.
