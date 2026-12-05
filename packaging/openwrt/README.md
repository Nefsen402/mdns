# OpenWrt

`build.sh` builds an `.ipk` for each architecture (`mdnsd_*_ARCH.ipk`), for
`x86_64`, `aarch64_generic` and `arm_cortex-a7_neon-vfpv4`; `ARCHES` names
others, as `rust-target=openwrt-arch ...`. What OpenWrt calls an architecture
is more than what Rust does: `opkg print-architecture` says which a router is
set up for.

It is cross-built from Linux, with nothing of OpenWrt's: the binaries are
static (musl), built with rustup's targets, an official toolchain and not a
distribution's, and `clang`, `lld` and `zstd`:

```sh
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl \
    armv7-unknown-linux-musleabihf
./packaging/openwrt/build.sh     # into packaging/openwrt/out/
```

On the router:

```sh
opkg install mdnsd_*_ARCH.ipk
vi /etc/mdnsd.conf               # see the configuration examples in the README
service mdnsd start
```

The package creates the `mdnsd` user, and its procd script restarts a crashed
daemon (not past five crashes in an hour). `/etc/mdnsd.conf` is kept by
`sysupgrade`.
