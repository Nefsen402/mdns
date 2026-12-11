"""The scenarios. See interop.py for how to run them."""
import os
import re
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


def config(body, interface="", ipv6=False):
    """A config of IPv4 alone, unless `ipv6`, with `interface` set for every interface."""
    return f"[Interface]\n{'' if ipv6 else 'IPv6=off' + chr(10)}{interface}{body}"


SEGMENT = "[Segment]\nName=s\nInterfaces=ra,rb\n"


class Case(unittest.TestCase):
    def setUp(self):
        self.lab = Lab(DAEMON, CTL)
        self.hosts = []

    def tearDown(self):
        for host in self.hosts:
            host.close()
        self.lab.close()

    def host_on(self, name, router_cidr, host_cidr, router6=None, host6=None):
        """A host of its own, on a link of the router's."""
        link = self.lab.link(name, router_cidr, None)
        host = Host(PYTHON)
        self.hosts.append(host)
        host.plug(link, host_cidr)
        if router6:
            self.lab.net.add_addr("router", name, router6)
        if host6:
            host.add_address(host6)
        return host

    def two_networks(self, ipv6=False):
        """A host on each of two networks, which the router is on: one to publish, one to browse."""
        return (
            self.host_on("ra", "10.9.1.1/24", "10.9.1.50/24", "fd00:9:1::1/64" if ipv6 else None, "fd00:9:1::50/64" if ipv6 else None),
            self.host_on("rb", "10.9.2.1/24", "10.9.2.60/24", "fd00:9:2::1/64" if ipv6 else None, "fd00:9:2::60/64" if ipv6 else None),
        )

    def daemon(self, body, interface="", ipv6=False):
        d = self.lab.daemon(config(body, interface, ipv6))
        if d.request("advance 0").get("ok"):
            self.fail("the daemon is built with test-clock, whose clock only moves when told to: these run in real time")
        return d

    def known(self, d, host=HOST):
        """The device, as the daemon has it, once it has it."""
        device = until(lambda: next(iter(d.host("s", host)), None), 10)
        self.assertTrue(device, f"the daemon did not learn {host}")
        return device

    def publish(self, host, *args, v4=True):
        """Publish from `host`; its own address and interface, and `args` of publish.py."""
        publisher = host.agent("publish.py", *(["--address", host.address] if v4 else []), "--interface", host.interface, *args)
        self.assertTrue(publisher.wait("registered"), "it did not register: " + " ".join(publisher.output()))
        return publisher

    def browse(self, host, *args):
        browser = host.agent("browse.py", "--address", host.address, "--interface", host.interface, *args)
        self.assertTrue(browser.wait("ready"), "it did not start: " + " ".join(browser.output()))
        return browser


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


class Lifetime(Case):
    def test_a_device_that_only_answers_is_asked_before_it_runs_out_again_and_again(self):
        """It says nothing of its own after it comes up, as most devices do not, and its records run
        out in fifteen seconds: it is still there after fifty, three lifetimes on, because the daemon
        asked, and what the browser asks of the daemon before its records run out is answered."""
        publisher_host, browser_host = self.two_networks()
        d = self.daemon(SEGMENT, interface="MinimumLifetime=0\n")
        browser = self.browse(browser_host)
        publisher = self.publish(publisher_host, "--ttl", "15")
        self.known(d)
        self.assertTrue(browser.wait("added", 15), "the browser found nothing")

        time.sleep(50)
        self.assertIsNone(publisher.process.poll(), "the publisher stopped: " + " ".join(publisher.output()))
        self.assertTrue(d.host("s", HOST), "the daemon let it run out")
        self.assertIsNone(browser.wait("removed", 0.5), "the browser was told it was gone")
        browser.send(f"resolve {INSTANCE}.")
        resolved = browser.wait("resolved", 10)
        self.assertTrue(resolved and resolved["found"], "the browser could no longer resolve it")
        self.assertEqual((resolved["port"], resolved["addresses"]), (8080, ["10.9.1.50"]))


class Advertiser(Case):
    """The host the daemon runs on, announced under its own name: `[Advertise]`."""

    ADVERTISE = "[Advertise]\nHostname=router.local\nInterface=ra\nServices=_ssh._tcp:22 _http._tcp:8080\n"

    def test_the_host_it_runs_on_is_found_with_its_services_and_addresses(self):
        client, other = self.two_networks()
        d = self.daemon(SEGMENT + self.ADVERTISE)
        ssh = self.browse(client, "--type", "_ssh._tcp.local.")
        found = ssh.wait("added", 15)
        self.assertTrue(found, "the client found nothing: " + " ".join(ssh.output()))
        self.assertEqual(found["name"], "router._ssh._tcp.local.")
        self.assertEqual((found["port"], found["server"], found["addresses"]), (22, "router.local.", ["10.9.1.1"]))

        web = self.browse(client, "--type", "_http._tcp.local.")
        found = web.wait("added", 15)
        self.assertTrue(found, "the client found no web service")
        self.assertEqual((found["name"], found["port"]), ("router._http._tcp.local.", 8080))

        # Only where it is told to: the network of Interface= and not the other.
        elsewhere = self.browse(other, "--type", "_ssh._tcp.local.")
        self.assertIsNone(elsewhere.wait("added", 6), "it was announced on a network it was not asked to be")

    def test_the_advertised_host_says_goodbye_when_the_daemon_stops(self):
        client, _ = self.two_networks()
        d = self.daemon(SEGMENT + self.ADVERTISE)
        ssh = self.browse(client, "--type", "_ssh._tcp.local.")
        self.assertTrue(ssh.wait("added", 15), "the client found nothing")
        d.stop()
        self.assertTrue(ssh.wait("removed", 10), "the client was not told it was gone: " + " ".join(ssh.output()))

    def test_a_device_that_probes_for_the_name_of_a_service_the_daemon_announces_is_told_it_is_taken(self):
        client, _ = self.two_networks()
        self.daemon(SEGMENT + self.ADVERTISE)
        time.sleep(3)  # it is announced, as it is a moment after it starts
        claimer = client.agent(
            "claim.py", "--address", client.address, "--interface", client.interface, "--instance", "router", "--type", "_ssh._tcp.local."
        )
        outcome = claimer.wait_any("registered", "conflict", timeout=15)
        self.assertTrue(outcome, "no outcome: " + " ".join(claimer.output()))
        self.assertEqual(outcome["event"], "conflict", "a device took the name of a service that the daemon announces")


class Changes(Case):
    """What a device says again, with what it says now, for the cache-flush bit to replace what it said."""

    def setup(self, **kwargs):
        publisher_host, browser_host = self.two_networks()
        d = self.daemon(SEGMENT)
        browser = self.browse(browser_host)
        publisher = self.publish(publisher_host)
        self.known(d)
        self.assertTrue(browser.wait("added", 15), "the browser found nothing")
        return d, publisher_host, browser_host, publisher, browser

    def newcomer_finds(self, browser_host):
        """What a browser that is new finds: the daemon answers it, from what it has."""
        newcomer = self.browse(browser_host)
        found = newcomer.wait("added", 15)
        self.assertTrue(found, "a new browser found nothing: " + " ".join(newcomer.output()))
        return found

    def resolve(self, browser):
        browser.send(f"resolve {INSTANCE}.")
        resolved = browser.wait("resolved", 10)
        self.assertTrue(resolved and resolved["found"], "the browser could not resolve it")
        return resolved

    def test_a_changed_text_replaces_the_one_before_on_the_browser_and_the_daemon(self):
        d, _, browser_host, publisher, browser = self.setup()
        publisher.send("txt path=/new ver=2 extra=yes")
        self.assertTrue(publisher.wait("updated"), "it did not update")
        want = {"path": "/new", "ver": "2", "extra": "yes"}
        self.assertTrue(until(lambda: self.resolve(browser)["properties"] == want, 15), f"the browser has {self.resolve(browser)['properties']}")
        self.assertEqual(self.newcomer_finds(browser_host)["properties"], want)
        service = self.known(d)["services"][0]
        self.assertEqual(sorted(service["txt"]), ["extra=yes", "path=/new", "ver=2"])

    def test_a_changed_port_replaces_the_one_before(self):
        d, _, browser_host, publisher, browser = self.setup()
        publisher.send("port 9090")
        self.assertTrue(publisher.wait("updated"), "it did not update")
        self.assertTrue(until(lambda: self.resolve(browser)["port"] == 9090, 15), f"the browser has {self.resolve(browser)['port']}")
        self.assertEqual(self.newcomer_finds(browser_host)["port"], 9090)
        self.assertEqual(self.known(d)["services"][0]["port"], 9090)

    def test_a_device_that_moves_to_another_address_is_found_at_the_new_one_only(self):
        d, publisher_host, browser_host, publisher, browser = self.setup()
        publisher_host.add_address("10.9.1.51/24")
        publisher.send("address 10.9.1.51")
        self.assertTrue(publisher.wait("updated"), "it did not update")
        self.assertTrue(until(lambda: self.resolve(browser)["addresses"] == ["10.9.1.51"], 15), f"the browser has {self.resolve(browser)['addresses']}")
        self.assertEqual(self.newcomer_finds(browser_host)["addresses"], ["10.9.1.51"])
        self.assertTrue(until(lambda: self.known(d)["addresses"] == ["10.9.1.51"], 10), f"the daemon has {self.known(d)['addresses']}")


class Services(Case):
    def test_a_subtype_is_found_by_what_browses_for_it(self):
        publisher_host, browser_host = self.two_networks()
        d = self.daemon(SEGMENT)
        browser = self.browse(browser_host, "--type", "_printer._sub._http._tcp.local.")
        self.publish(publisher_host, "--subtype", "_printer")
        found = browser.wait("added", 15)
        self.assertTrue(found, "a browser for the subtype found nothing: " + " ".join(browser.output()))
        self.assertEqual((found["name"], found["port"]), (INSTANCE + ".", 8080))

    def test_only_the_types_that_are_let_through_are_found(self):
        publisher_host, browser_host = self.two_networks()
        d = self.daemon(SEGMENT.replace("Interfaces=ra,rb\n", "Interfaces=ra,rb\nReflectedServices=_ipp._tcp\n"))
        web = self.browse(browser_host, "--type", "_http._tcp.local.")
        printers = self.browse(browser_host, "--type", "_ipp._tcp.local.")
        self.publish(publisher_host, "--service", "_http._tcp.local.:Web:8080", "--service", "_ipp._tcp.local.:Printer:631")
        found = printers.wait("added", 15)
        self.assertTrue(found, "the type that is let through was not found: " + " ".join(printers.output()))
        self.assertEqual((found["name"], found["port"]), ("Printer._ipp._tcp.local.", 631))
        self.assertIsNone(web.wait("added", 6), "a type that is not let through was found")


class IPv6(Case):
    def link_local(self, host):
        code, out = host.output("ip", "-6", "-o", "addr", "show", "dev", host.interface, "scope", "link")
        match = re.search(r"(fe80::[0-9a-f:]+)/", out)
        self.assertTrue(match, f"no link-local address: {out}")
        return match.group(1)

    def test_a_link_local_address_stays_on_its_own_network(self):
        publisher_host, browser_host = self.two_networks(ipv6=True)
        d = self.daemon(SEGMENT, ipv6=True)
        browser = self.browse(browser_host, "--v6")
        local = self.link_local(publisher_host)
        self.publish(publisher_host, "--address6", "fd00:9:1::50", "--address6", local)
        found = browser.wait("added", 15)
        self.assertTrue(found, "the browser found nothing: " + " ".join(browser.output()))
        self.assertEqual(found["addresses"], ["10.9.1.50", "fd00:9:1::50"], "link-local addresses mean nothing on another network")

    def test_a_device_that_speaks_only_ipv6_is_found_by_a_client_that_asks_over_ipv4(self):
        publisher_host, browser_host = self.two_networks(ipv6=True)
        d = self.daemon(SEGMENT, ipv6=True)
        browser = self.browse(browser_host)  # IPv4 only, as most clients are
        self.publish(publisher_host, "--address6", "fd00:9:1::50", v4=False)
        found = browser.wait("added", 15)
        self.assertTrue(found, "the browser found nothing: " + " ".join(browser.output()))
        self.assertEqual((found["port"], found["addresses"]), (8080, ["fd00:9:1::50"]))


class Legacy(Case):
    """A resolver that is not mDNS, `dig`, asking the daemon on the network it is on."""

    def setup(self):
        publisher_host, browser_host = self.two_networks()
        d = self.daemon(SEGMENT)
        self.publish(publisher_host)
        self.known(d)
        return browser_host

    @staticmethod
    def answers(host, *args, server="10.9.2.1"):
        code, out = host.output("dig", "-p", "5353", f"@{server}", *args, "+noall", "+answer", "+time=3", "+tries=1")
        return [line.split(None, 4) for line in out.splitlines() if line.strip()]

    def ask(self, host, name, rtype):
        got = until(lambda: self.answers(host, name, rtype) or None, 15)
        self.assertTrue(got, f"no answer to {rtype} {name}")
        for owner, ttl, cls, kind, data in got:
            self.assertLessEqual(int(ttl), 10, f"{owner} {kind}: the TTL of an answer to a legacy resolver is at most ten seconds")
        return got

    def test_a_resolver_that_is_not_mdns_is_answered_with_a_short_ttl(self):
        host = self.setup()
        (owner, ttl, cls, kind, data), = self.ask(host, HOST, "A")
        self.assertEqual((owner, kind, data), (HOST + ".", "A", "10.9.1.50"))

    def test_it_is_told_the_instances_of_a_type_and_their_ports_and_texts(self):
        host = self.setup()
        instance = r"Interop\032Test._http._tcp.local"
        ptr = self.ask(host, "_http._tcp.local", "PTR")
        self.assertEqual([(r[3], r[4].rstrip(".")) for r in ptr], [("PTR", instance)])
        srv = self.ask(host, instance, "SRV")
        self.assertEqual([r[4] for r in srv], ["0 0 8080 interop-host.local."])
        txt = self.ask(host, instance, "TXT")
        self.assertIn('"path=/index.html"', txt[0][4])
        self.assertIn('"ver=1"', txt[0][4])


    def test_it_says_what_the_host_it_runs_on_is_called_by_its_address(self):
        # Of a device that was reflected, only if it announced a reverse mapping, which python-zeroconf does
        # not: this is the daemon's own host, which does.
        publisher_host, _ = self.two_networks()
        self.daemon(SEGMENT + Advertiser.ADVERTISE)
        time.sleep(2)
        got = until(lambda: self.answers(publisher_host, "-x", "10.9.1.1", server="10.9.1.1") or None, 15)
        self.assertTrue(got, "no answer to a reverse lookup of the daemon's own address")
        self.assertEqual([(r[3], r[4]) for r in got], [("PTR", "router.local.")])
        for owner, ttl, cls, kind, data in got:
            self.assertLessEqual(int(ttl), 10, "the TTL of an answer to a legacy resolver is at most ten seconds")


class Oddities(Case):
    """What a device may call itself and say, which an encoder or a decoder is apt to get wrong."""

    def found(self, instance, *args):
        publisher_host, browser_host = self.two_networks()
        d = self.daemon(SEGMENT)
        browser = self.browse(browser_host)
        self.publish(publisher_host, "--service", f"_http._tcp.local.:{instance}:8080", *args)
        found = browser.wait("added", 15)
        self.assertTrue(found, "the browser found nothing: " + " ".join(browser.output()))
        return found

    def test_names_of_every_kind_are_found_as_they_were_written(self):
        # Not a dot inside a label, as in `Living Room. TV`: python-zeroconf splits a name at every dot, and the
        # daemon is right not to take what it then says for an instance. The end-to-end tests make those by hand.
        for instance in ["Living Room TV", "Café ☃", "x" * 63, "Back\\slash", 'a "quoted" name', "日本語"]:
            with self.subTest(instance=instance):
                self.tearDown()
                self.setUp()
                found = self.found(instance)
                self.assertEqual(found["name"], f"{instance}._http._tcp.local.")

    def test_a_text_that_nearly_fills_a_packet_is_found_whole(self):
        pairs = [f"k{i:02}={'v' * 90}" for i in range(12)]
        found = self.found("Big Text", *[a for p in pairs for a in ("--txt", p)])
        self.assertEqual(found["properties"], dict(p.split("=") for p in pairs))

    def test_many_services_of_one_host_are_all_found(self):
        publisher_host, browser_host = self.two_networks()
        d = self.daemon(SEGMENT)
        browser = self.browse(browser_host)
        names = [f"Service {i:02}" for i in range(40)]
        self.publish(publisher_host, *[a for n in names for a in ("--service", f"_http._tcp.local.:{n}:{8000 + int(n.split()[1])}")])
        seen = set()
        end = time.monotonic() + 30
        while len(seen) < len(names) and time.monotonic() < end:
            event = browser.wait("added", 1)
            if event:
                seen.add(event["name"])
        self.assertEqual(seen, {f"{n}._http._tcp.local." for n in names})


class Mtu(Case):
    """A network whose MTU is less than an Ethernet's: what the daemon says to it is kept to what fits,
    in more packets if need be, and is not left to be fragmented, which many devices drop."""

    def fragments(self):
        """How many IPv4 packets the router has had to cut up, so far."""
        text = self.lab.net.run("router", "cat", "/proc/net/snmp").stdout
        ip = [line.split() for line in text.splitlines() if line.startswith("Ip:")]
        return int(dict(zip(*ip))["FragCreates"])

    def narrow(self, mtu):
        """The network of the browser, `rb`, with an MTU of `mtu`, at both ends: before the daemon starts."""
        publisher_host, browser_host = self.two_networks()
        self.lab.net.set_mtu("rb", mtu)
        browser_host.run("ip", "link", "set", browser_host.interface, "mtu", str(mtu))
        d = self.daemon(SEGMENT)
        self.assertTrue(d.wait_log(rf"rb: MTU is {mtu}", 5), "the daemon did not take the MTU: " + "\n".join(d.log()))
        return d, publisher_host, browser_host

    def found_all(self, mtu, names, *args):
        d, publisher_host, browser_host = self.narrow(mtu)
        browser = self.browse(browser_host)
        self.publish(publisher_host, *args)
        seen = {}
        end = time.monotonic() + 40
        while len(seen) < len(names) and time.monotonic() < end:
            event = browser.wait("added", 1)
            if event:
                seen[event["name"]] = event
        self.assertEqual(set(seen), {f"{n}._http._tcp.local." for n in names}, "the browser did not find all: " + " ".join(browser.output()))
        self.assertEqual(self.fragments(), 0, "the daemon sent what had to be cut up")
        return seen

    def test_many_services_are_all_found_over_a_network_of_the_smallest_mtus(self):
        # At 576, a packet holds 528 bytes, so forty services are in a good many packets.
        names = [f"Service {i:02}" for i in range(40)]
        args = [a for n in names for a in ("--service", f"_http._tcp.local.:{n}:{8000 + int(n.split()[1])}")]
        for mtu in [576, 1280]:
            with self.subTest(mtu=mtu):
                self.tearDown()
                self.setUp()
                seen = self.found_all(mtu, names, *args)
                for i, n in enumerate(names):
                    self.assertEqual(seen[f"{n}._http._tcp.local."]["port"], 8000 + i)

    def test_a_text_that_fills_a_packet_of_a_small_mtu_is_found_whole(self):
        # About a thousand bytes, which fit in the 1232 that an MTU of 1280 leaves, and not in a packet of 1452.
        pairs = [f"k{i:02}={'v' * 80}" for i in range(11)]
        seen = self.found_all(1280, ["Big Text"], "--service", "_http._tcp.local.:Big Text:8080", *[a for p in pairs for a in ("--txt", p)])
        self.assertEqual(seen["Big Text._http._tcp.local."]["properties"], dict(p.split("=") for p in pairs))

    def test_the_daemon_asked_over_a_small_mtu_answers_in_packets_that_fit(self):
        d, publisher_host, browser_host = self.narrow(576)
        names = [f"Service {i:02}" for i in range(30)]
        self.publish(publisher_host, *[a for n in names for a in ("--service", f"_http._tcp.local.:{n}:8080")])
        self.known(d)
        # A browser that is new asks, and is answered from what the daemon has.
        newcomer = self.browse(browser_host)
        seen = set()
        end = time.monotonic() + 30
        while len(seen) < len(names) and time.monotonic() < end:
            event = newcomer.wait("added", 1)
            if event:
                seen.add(event["name"])
        self.assertEqual(seen, {f"{n}._http._tcp.local." for n in names})
        self.assertEqual(self.fragments(), 0, "the daemon sent what had to be cut up")


class Churn(Case):
    """A device that comes and goes, changes again and again, or goes without a word."""

    def start(self, interface="", *publish_args):
        publisher_host, browser_host = self.two_networks()
        d = self.daemon(SEGMENT, interface=interface)
        browser = self.browse(browser_host)
        publisher = self.publish(publisher_host, *publish_args)
        self.known(d)
        self.assertTrue(browser.wait("added", 15), "the browser found nothing")
        return d, publisher_host, browser_host, publisher, browser

    def test_a_device_that_goes_and_comes_back_again_and_again_is_there_at_the_end(self):
        d, _, browser_host, publisher, browser = self.start()
        publisher.send("cycle 8")
        self.assertTrue(publisher.wait("cycled", 60), "it did not finish: " + " ".join(publisher.output()))
        # What it did last is what is so: it is there, as it was, to a browser that is new and to the daemon.
        newcomer = self.browse(browser_host)
        found = newcomer.wait("added", 15)
        self.assertTrue(found, "a new browser found nothing: " + " ".join(newcomer.output()))
        self.assertEqual((found["port"], found["addresses"]), (8080, ["10.9.1.50"]))
        self.assertEqual(self.known(d)["addresses"], ["10.9.1.50"])
        publisher.stop()
        self.assertTrue(publisher.wait("unregistered"), "it did not say goodbye")
        self.assertTrue(until(lambda: not d.host("s", HOST), 10), "the daemon kept it")

    def test_a_text_that_changes_again_and_again_is_the_last_one_said(self):
        d, _, browser_host, publisher, browser = self.start()
        publisher.send("storm 40")
        self.assertTrue(publisher.wait("stormed", 60), "it did not finish: " + " ".join(publisher.output()))
        want = {"n": "39"}

        def seen():
            browser.send(f"resolve {INSTANCE}.")
            resolved = browser.wait("resolved", 10)
            return resolved and resolved.get("properties") == want

        self.assertTrue(until(seen, 15), "the browser did not end with the last text")
        newcomer = self.browse(browser_host)
        found = newcomer.wait("added", 15)
        self.assertEqual(found and found["properties"], want)
        self.assertEqual(sorted(self.known(d)["services"][0]["txt"]), ["n=39"])

    def test_a_device_that_dies_without_a_word_is_withdrawn_when_its_records_run_out(self):
        d, _, _, publisher, browser = self.start("MinimumLifetime=0\n", "--ttl", "15")
        publisher.process.kill()  # no goodbye
        self.assertTrue(browser.wait("removed", 60), "the browser was never told it was gone")
        self.assertTrue(until(lambda: not d.host("s", HOST), 20), "the daemon kept it")


if __name__ == "__main__":
    unittest.main()
