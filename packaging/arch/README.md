# Arch Linux

The `PKGBUILD` here builds a package from the working tree:

```sh
cd packaging/arch
makepkg -f          # builds, runs the test suite, and creates mdnsd-*.pkg.tar.zst
sudo pacman -U mdnsd-*.pkg.tar.zst
```

`makepkg --nocheck` skips the tests (`check()` runs `cargo test --frozen --release`).

It installs `/usr/bin/mdnsd`, `/usr/bin/mdnsctl`, the `mdnsd.service` unit, a
sysusers entry that creates the unprivileged `mdnsd` user, and the man pages
(`mdnsd(8)`, `mdnsd.conf(5)`, `mdnsctl(1)`). No `/etc/mdnsd.conf` is installed,
since only you know your interfaces. Write one (see the
[configuration examples](../../README.md#configuration-examples)), then start
the service:

```sh
sudoedit /etc/mdnsd.conf
sudo systemctl enable --now mdnsd.service
journalctl -u mdnsd.service -f
```

## The service

- It runs as `mdnsd`, not root, with a locked-down sandbox (no capabilities,
  read-only filesystem, a syscall allow-list). Binding a socket to one
  interface needs no privilege on **Linux 5.7 or newer**.
- It does not start until `/etc/mdnsd.conf` exists. It is **not** restarted
  if it fails, so a crash shows in `systemctl status mdnsd` and the journal
  instead of being retried past. Interfaces that appear after boot (VLANs,
  Wi-Fi) need no restart: the daemon follows interfaces as they come and go
  (see `mdnsd(8)`). Configuration is read at start, so apply changes with
  `systemctl restart mdnsd`.
- `systemctl stop` sends `SIGTERM`, so reflected devices are withdrawn cleanly.
- The control socket lives in `/run/mdnsd/`, and any user may use `mdnsctl`.
  `[Ipc] Mode=0660` limits it to the `mdnsd` group, which you then join with
  `sudo usermod -aG mdnsd $USER` (and log in again).

To run it by hand instead, point `Socket=` at a directory you can write to:
`mdnsd /path/to/mdnsd.conf` as root, or as a normal user with a config whose
`[Ipc] Socket=` is somewhere under your home or `/tmp`.
