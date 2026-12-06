"""A host that is not ours: a network namespace of its own, with one link of the lab's, and
the software that runs in it.

The lab keeps every device's end of every link in one namespace, where a socket that has
joined the mDNS group on one link hears the others' as well. Software that does not bind to
a link, as python-zeroconf does not, would hear them all, so each of it is given a link and
a namespace to itself.
"""
import json
import queue
import subprocess
import threading
import time

from lab import sh


class Agent:
    """A process in a host that prints a line of JSON for what it does or sees."""

    def __init__(self, process):
        self.process = process
        self.lines = queue.Queue()
        self.seen = []
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.process.stdout:
            line = line.strip()
            try:
                self.lines.put(json.loads(line))
            except ValueError:
                # Not what it was written to say: a traceback, say, which a test should show.
                self.lines.put({"event": "output", "text": line})

    def wait(self, event, timeout=10.0):
        """The next thing of this `event` that it did, within `timeout` seconds; None if it did not."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                what = self.lines.get(timeout=0.1)
            except queue.Empty:
                continue
            self.seen.append(what)
            if what.get("event") == event:
                return what
        return None

    def wait_any(self, *events, timeout=10.0):
        """The next thing that it did that is one of `events`, within `timeout` seconds; None if it did not."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                what = self.lines.get(timeout=0.1)
            except queue.Empty:
                continue
            self.seen.append(what)
            if what.get("event") in events:
                return what
        return None

    def stop(self):
        """Ask it to finish, as a process is asked to by a service manager."""
        self.process.terminate()

    def send(self, line):
        """Give it a command, a line on its standard input."""
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()

    def output(self):
        """What it printed that was not what it should: for a test to say why it failed."""
        return [what["text"] for what in self.seen if what.get("event") == "output"]


class Host:
    def __init__(self, python):
        self.python = python
        self.holder = subprocess.Popen(
            ["unshare", "-n", "--", "sh", "-c", "echo ready; exec sleep infinity"], stdout=subprocess.PIPE, text=True
        )
        if self.holder.stdout.readline().strip() != "ready":
            raise RuntimeError("no namespace for the host")
        self.agents = []
        self.run("ip", "link", "set", "lo", "up")

    def argv(self):
        return ["nsenter", "-t", str(self.holder.pid), "-n", "--"]

    def run(self, *cmd):
        return sh(*self.argv(), *cmd)

    def output(self, *cmd, timeout=30):
        """What `cmd` prints, run in the host, and whether it succeeded."""
        done = subprocess.run([*self.argv(), *cmd], capture_output=True, text=True, timeout=timeout)
        return done.returncode, done.stdout

    def plug(self, link, cidr):
        """Take the test's end of `link`, with the address `cidr` on it."""
        sh("ip", "link", "set", link.peer, "netns", str(self.holder.pid))
        self.interface, self.address = link.peer, cidr.split("/")[0]
        self.run("ip", "addr", "add", cidr, "dev", link.peer)
        self.run("ip", "link", "set", link.peer, "up")

    def add_address(self, cidr):
        """Another address on the link, which does not wait to be checked for being the only one."""
        self.run("ip", "addr", "add", cidr, "dev", self.interface, *(["nodad"] if ":" in cidr else []))

    def agent(self, script, *args):
        """Run an agent, a script of agents/ that needs what the tests do not, in the host."""
        import os

        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agents", script)
        process = subprocess.Popen(
            [*self.argv(), self.python, path, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True,
        )
        agent = Agent(process)
        self.agents.append(agent)
        return agent

    def close(self):
        for agent in self.agents:
            if agent.process.poll() is None:
                agent.process.kill()
        self.holder.kill()
        self.holder.wait()
