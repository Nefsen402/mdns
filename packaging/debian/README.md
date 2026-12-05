# Debian, Ubuntu

This directory builds a `.deb` from the working tree. It needs
`build-essential`, `debhelper`, and `cargo` and `rustc` 1.88 or newer:

```sh
./packaging/debian/build.sh     # builds, runs the test suite, creates packaging/debian/out/mdnsd_*.deb
sudo apt install ./packaging/debian/out/mdnsd_*.deb
```

Set `DEB_BUILD_OPTIONS=nocheck` to skip the tests. The package installs the
same files as the [Arch one](../arch/README.md): `/usr/bin/mdnsd`,
`/usr/bin/mdnsctl`, the `mdnsd.service` unit and the man pages. Its post-install
script creates the `mdnsd` user and group.

Write `/etc/mdnsd.conf` (see the
[configuration examples](../../README.md#configuration-examples)), then:

```sh
sudo systemctl enable --now mdnsd
```

The package enables the unit, but it does not run until the config exists.
The [service notes](../arch/README.md#the-service) apply here too.
