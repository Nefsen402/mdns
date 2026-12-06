#!/usr/bin/env python3
"""Run a built mdnsd against mDNS software that is not ours, from outside, over the network.

    interop.py --python PYTHON [-v] [-k PATTERN] [--ctl MDNSCTL] MDNSD

The end-to-end tests (../e2e) play devices of their own, written from the same reading of
the RFCs as the daemon is, and so cannot tell a mistake that both make. Here the other end
is someone else's: python-zeroconf, each in a network namespace of its own, with the daemon
between them in a router of its own. A service published on one network is found by a
browser on another, goes when it says goodbye, and so on.

Nothing here is needed by the end-to-end tests, which have no dependencies. PYTHON is an
interpreter that has zeroconf, which is for you to make (the version is pinned):

    python3 -m venv .venv && .venv/bin/pip install -r tests/interop/requirements.txt

MDNSD is a build that has no `test-clock`: what runs against it runs in real time, and its
clock has to as well. A release build is what is shipped, and the best to run.

It is for Linux, and needs `ip`, `unshare` and `nsenter` (iproute2 and util-linux), and
makes its own user and network namespaces, so needs no privileges (see ../e2e/e2e.py for
where the system forbids that). The test of a resolver that is not mDNS needs `dig`.
"""
import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    p = argparse.ArgumentParser(description="mdnsd against mDNS software that is not ours")
    p.add_argument("daemon", help="the mdnsd binary, built without test-clock")
    p.add_argument("--python", required=True, help="an interpreter that has zeroconf (tests/interop/requirements.txt)")
    p.add_argument("--ctl", help="the mdnsctl binary")
    p.add_argument("-k", dest="pattern", action="append", default=[], help="only tests whose name has this (may be repeated)")
    p.add_argument("-v", "--verbose", action="store_true", help="name each test as it runs")
    p.add_argument("--list", action="store_true", help="list the tests and stop")
    args = p.parse_args()

    if not sys.platform.startswith("linux"):
        sys.exit("it runs on Linux only: the hosts are network namespaces")

    if os.environ.get("INTEROP_INSIDE") != "1":
        daemon = os.path.abspath(args.daemon)
        if not os.access(daemon, os.X_OK):
            sys.exit(f"{args.daemon} is not an executable")
        python = os.path.abspath(args.python)
        if subprocess.run([python, "-c", "import zeroconf"], capture_output=True).returncode:
            sys.exit(
                f"{args.python} cannot import zeroconf: make an interpreter that can, with\n"
                f"    python3 -m venv .venv && .venv/bin/pip install -r {os.path.join(HERE, 'requirements.txt')}"
            )
        env = dict(os.environ, INTEROP_INSIDE="1", INTEROP_DAEMON=daemon, INTEROP_PYTHON=python)
        if args.ctl:
            env["INTEROP_CTL"] = os.path.abspath(args.ctl)
        # Root makes only the network namespace; anyone else a user namespace to be root in.
        unshare = ["unshare", "-n"] if os.geteuid() == 0 else ["unshare", "-r", "-n"]
        if subprocess.run(unshare + ["true"], stderr=subprocess.DEVNULL).returncode:
            sys.exit(
                "cannot make a network namespace: run as root, or allow user namespaces "
                "(sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0)"
            )
        os.execvpe("unshare", unshare + ["--", sys.executable, os.path.abspath(__file__), *sys.argv[1:]], env)

    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    sys.path.insert(0, HERE)
    import unittest

    import tests

    loader = unittest.TestLoader()
    if args.pattern:
        loader.testNamePatterns = [f"*{k}*" for k in args.pattern]
    suite = loader.loadTestsFromModule(tests)
    if args.list:

        def walk(s):
            for t in s:
                if isinstance(t, unittest.TestSuite):
                    yield from walk(t)
                else:
                    yield t.id().split(".", 1)[1]

        print("\n".join(walk(suite)))
        return
    result = unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
