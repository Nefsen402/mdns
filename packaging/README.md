# Packages

One directory for each target, each with its own README:

- [Arch Linux](arch/README.md): a `PKGBUILD`
- [Debian, Ubuntu](debian/README.md): a `.deb`
- [OpenWrt](openwrt/README.md): an `.ipk` for each architecture
- [OPNsense, pfSense](opnsense/README.md): a FreeBSD `.pkg`

`release.sh` builds every one of them into `dist/` (`ONLY="openwrt opnsense"
./packaging/release.sh` builds some). The OpenWrt and OPNsense ones are
cross-built, and need the rustup targets their READMEs name.
