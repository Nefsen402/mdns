# OPNsense, pfSense

`build.sh` builds a FreeBSD `.pkg` (`mdnsd-*-FreeBSD14-amd64.pkg`) that installs
on OPNsense and on pfSense, where the ABI is the same. It is cross-built from
Linux, with rustup's target, `clang`, `lld` and `zstd`, against the FreeBSD
release's own C library, which is fetched as the end-to-end tests' FreeBSD
build does (`tests/e2e/cross_freebsd.py`). `FREEBSD` is the release to link for
(14.5 by default: OPNsense is built on 14; the package's ABI is its major).

```sh
rustup target add x86_64-unknown-freebsd
./packaging/opnsense/build.sh    # into packaging/opnsense/out/
```

On the firewall:

```sh
pkg add mdnsd-*-FreeBSD14-amd64.pkg
cp /usr/local/etc/mdnsd.conf.sample /usr/local/etc/mdnsd.conf
vi /usr/local/etc/mdnsd.conf     # add the segments: see the README's configuration examples
sysrc mdnsd_enable=YES && service mdnsd start
```

FreeBSD has no `/run`: the sample puts the control socket in
`/var/run/mdnsd/`, which `mdnsctl` is told with
`-s /var/run/mdnsd/mdnsd.sock`.

For what differs on the BSDs, see [other systems](../../docs/other-systems.md).
