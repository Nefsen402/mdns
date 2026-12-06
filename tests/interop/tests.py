"""The scenarios. See interop.py for how to run them."""
import os
import shutil
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "e2e"))

from host import Host  # noqa: E402
from lab import Lab, until  # noqa: E402

DAEMON = os.environ["INTEROP_DAEMON"]
CTL = os.environ.get("INTEROP_CTL")
PYTHON = os.environ["INTEROP_PYTHON"]

HOST = "interop-host.local"
INSTANCE = "Interop Test._http._tcp.local"


def config(body, interface=""):
    """A config of IPv4 alone, which the agents speak, with `interface` set for every interface."""
    return f"[Interface]\nIPv6=off\n{interface}{body}"


class Case(unittest.TestCase):
    def setUp(self):
        self.lab = Lab(DAEMON, CTL)
        self.hosts = []

    def tearDown(self):
        for host in self.hosts:
            host.close()
        self.lab.close()

    def host_on(self, name, router_cidr, host_cidr):
        """A host of its own, on a link of the router's."""
        link = self.lab.link(name, router_cidr, None)
        host = Host(PYTHON)
        self.hosts.append(host)
        host.plug(link, host_cidr)
        return host

    def two_networks(self):
        """A host on each of two networks, which the router is on: one to publish, one to browse."""
        return self.host_on("ra", "10.9.1.1/24", "10.9.1.50/24"), self.host_on("rb", "10.9.2.1/24", "10.9.2.60/24")

    def daemon(self, body, interface=""):
        d = self.lab.daemon(config(body, interface))
        if d.request("advance 0").get("ok"):
            self.fail("the daemon is built with test-clock, whose clock only moves when told to: these run in real time")
        return d

    def known(self, d):
        """The device the publisher is, as the daemon has it, once it has it."""
        device = until(lambda: next(iter(d.host("s", HOST)), None), 10)
        self.assertTrue(device, "the daemon did not learn the device")
        return device

    def publish(self, host, *args):
        publisher = host.agent("publish.py", "--address", "10.9.1.50", *args)
        self.assertTrue(publisher.wait("registered"), "it did not register: " + " ".join(publisher.output()))
        return publisher

    def browse(self, host):
        browser = host.agent("browse.py", "--address", "10.9.2.60")
        self.assertTrue(browser.wait("ready"), "it did not start: " + " ".join(browser.output()))
        return browser


SEGMENT = "[Segment]\nName=s\nInterfaces=ra,rb\n"


class Discovery(Case):
    def test_a_service_published_on_one_network_is_found_on_another(self):
        publisher_host, browser_host = self.two_networks()
        d = self.daemon(SEGMENT)
        browser = self.browse(browser_host)
        self.publish(publisher_host)

        device = self.known(d)
        self.assertEqual(device["addresses"], ["10.9.1.50"])
        self.assertEqual(len(device["services"]), 1)
        service = device["services"][0]
        self.assertEqual((service["instance"], service["type"], service["port"]), (INSTANCE, "_http._tcp.local", 8080))
        self.assertEqual(sorted(service["txt"]), ["path=/index.html", "ver=1"])

        found = browser.wait("added", 15)
        self.assertTrue(found, "the browser found nothing: " + " ".join(browser.output()))
        self.assertEqual(found["name"], INSTANCE + ".")
        self.assertEqual((found["port"], found["server"], found["addresses"]), (8080, HOST + ".", ["10.9.1.50"]))
        self.assertEqual(found["properties"], {"path": "/index.html", "ver": "1"})

    def test_a_service_that_says_goodbye_is_gone_from_the_daemon_and_the_browser(self):
        publisher_host, browser_host = self.two_networks()
        d = self.daemon(SEGMENT)
        browser = self.browse(browser_host)
        publisher = self.publish(publisher_host)
        self.known(d)
        self.assertTrue(browser.wait("added", 15), "the browser found nothing")

        publisher.stop()
        self.assertTrue(publisher.wait("unregistered"), "it did not say goodbye")
        self.assertTrue(browser.wait("removed", 15), "the browser was not told it was gone")
        self.assertTrue(until(lambda: not d.host("s", HOST), 10), "the daemon kept it")

    def test_a_network_that_is_told_of_nothing_finds_nothing(self):
        publisher_host, browser_host = self.two_networks()
        d = self.daemon(SEGMENT + "Untrusted=rb\n")
        browser = self.browse(browser_host)
        self.publish(publisher_host)

        # The daemon has it, and the network that is not told of it does not hear of it.
        self.known(d)
        self.assertIsNone(browser.wait("added", 8), "an untrusted network found a device")

    @unittest.skipUnless(shutil.which("dig"), "dig is the legacy resolver")
    def test_a_resolver_that_is_not_mdns_is_answered_with_a_short_ttl(self):
        publisher_host, browser_host = self.two_networks()
        d = self.daemon(SEGMENT)
        self.publish(publisher_host)
        self.known(d)

        # Not from port 5353: it wants one answer, to its own port, and a short TTL (RFC 6762 section 6.7).
        def ask():
            code, out = browser_host.output("dig", "-p", "5353", "@10.9.2.1", HOST, "A", "+noall", "+answer", "+time=3", "+tries=1")
            fields = out.split()
            return (code, fields) if code == 0 and len(fields) >= 5 else None

        got = until(ask, 15)
        self.assertTrue(got, "no answer")
        _, fields = got
        self.assertEqual((fields[0], fields[3], fields[4]), (HOST + ".", "A", "10.9.1.50"))
        self.assertLessEqual(int(fields[1]), 10, "the TTL of an answer to a legacy resolver is at most ten seconds")


class Lifetime(Case):
    def test_a_device_that_only_answers_is_asked_before_it_runs_out(self):
        """It says nothing of its own after it comes up, as most devices do not, and its records
        run out in twenty seconds: it is still there after thirty because the daemon asked."""
        publisher_host, browser_host = self.two_networks()
        d = self.daemon(SEGMENT, interface="MinimumLifetime=0\n")
        browser = self.browse(browser_host)
        publisher = self.publish(publisher_host, "--ttl", "20")
        self.known(d)
        self.assertTrue(browser.wait("added", 15), "the browser found nothing")

        time.sleep(30)
        self.assertIsNone(publisher.process.poll(), "the publisher stopped: " + " ".join(publisher.output()))
        self.assertTrue(d.host("s", HOST), "the daemon let it run out")
        self.assertIsNone(browser.wait("removed", 0.5), "the browser was told it was gone")


if __name__ == "__main__":
    unittest.main()
