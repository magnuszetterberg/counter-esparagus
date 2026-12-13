import io
import ipaddress
import random
import socket
import struct
import time
import unittest
from types import SimpleNamespace

from counter_worker import parse
from counter_worker.feed import consume
from counter_worker.observe import Observer

PHONE, ME = "0e:00:00:00:00:01", "02:00:00:00:00:09"


def raw(mac):
    return bytes.fromhex(mac.replace(":", ""))


def udp(src_mac, src, dst, sport, dport, payload):
    body = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst)
    )
    return b"\xff" * 6 + raw(src_mac) + b"\x08\x00" + ip + body


def name(text):
    return b"".join(bytes([len(x)]) + x.encode() for x in text.split(".")) + b"\0"


def record(owner, rtype, data):
    return name(owner) + struct.pack("!HHIH", rtype, 1, 120, len(data)) + data


class Recorder:
    def __init__(self):
        self.facts, self.devices, self.names, self.flows = set(), set(), {}, {}
        self.stop = self.failed = False

    def fact(self, *f):
        self.facts.add(f)

    def seen(self, mac, ip, network):
        self.devices.add((mac, ip))

    def name(self, ip, name):
        self.names[ip] = name

    def flow(self, mac, peer, proto, port, side, sent, size, tls):
        entry = self.flows.setdefault((mac, peer, proto, port, side), [0, 0, False])
        entry[0 if sent else 1] += size
        entry[2] |= tls

    def packet(self, *_):
        pass

    def stats(self, **_):
        pass


def observer(**options):
    network = ipaddress.ip_network("192.168.1.0/24")
    iface = SimpleNamespace(
        ip="192.168.1.2",
        mac=ME,
        gateway="192.168.1.1",
        cidr="192.168.1.0/24",
        contains=lambda ip: "." in ip and ipaddress.ip_address(ip) in network,
    )
    out = Recorder()
    return Observer(iface, out, **options), out


ROUTER = "84:78:48:00:00:01"


def tcp(src_mac, dst_mac, src, dst, sport, dport, flags, payload=b""):
    body = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 0x50, flags, 0, 0, 0) + payload
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0, 64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst)
    )
    return raw(dst_mac) + raw(src_mac) + b"\x08\x00" + ip + body


def pcap(*frames, when=None):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for frame in frames:
        out += struct.pack("<IIII", int(when or time.time()), 0, len(frame), len(frame)) + frame
    return io.BytesIO(out)


class FeedTest(unittest.TestCase):
    def feed(self, stream):
        o, out = observer()
        consume(stream, o.iface, out)
        return out

    def test_direction_names_and_encryption(self):
        cloud, vacuum = "47.1.2.3", "192.168.1.20"
        answer = (
            struct.pack("!6H", 0, 0x8180, 1, 1, 0, 0)
            + name("mq.ecouser.net")
            + b"\0\1\0\1"
            + record("mq.ecouser.net", 1, socket.inet_aton(cloud))
        )
        dns = raw(PHONE) + raw(ROUTER) + udp(ROUTER, "192.168.1.1", vacuum, 53, 40000, answer)[12:]
        out = self.feed(
            pcap(
                dns,
                # The service is on the higher port here, so only the handshake gives it away.
                tcp(PHONE, ROUTER, vacuum, cloud, 1025, 8883, 0x02),
                tcp(ROUTER, PHONE, cloud, vacuum, 8883, 1025, 0x12),
                tcp(PHONE, ROUTER, vacuum, cloud, 1025, 8883, 0x18, b"\x17\x03\x03\x00\x10" + b"x" * 500),
                tcp(ME, PHONE, "192.168.1.2", vacuum, 50000, 8888, 0x02),
                tcp(PHONE, ME, vacuum, "192.168.1.2", 8888, 50000, 0x12),
            )
        )
        sent, received, tls = out.flows[(PHONE, cloud, "TCP", 8883, "peer")]
        self.assertGreater(sent, received)
        self.assertTrue(tls)
        self.assertEqual(out.names, {cloud: "mq.ecouser.net"})
        self.assertIn((PHONE, "192.168.1.2", "TCP", 8888, "self"), out.flows)
        # The router only passes the traffic on.
        self.assertFalse([k for k in out.flows if k[0] == ROUTER and k[1] != vacuum])

    def test_refused_connections_are_not_listening_ports(self):
        out = self.feed(
            pcap(
                tcp(ME, PHONE, "192.168.1.2", "192.168.1.20", 50000, 23, 0x02),
                tcp(PHONE, ME, "192.168.1.20", "192.168.1.2", 23, 50000, 0x14),
            )
        )
        self.assertFalse([k for k in out.flows if k[0] == PHONE])

    def test_a_broadcast_to_a_higher_port_is_not_listening(self):
        out = self.feed(pcap(udp(PHONE, "192.168.1.67", "192.168.1.255", 5000, 9999, b"hello")))
        self.assertEqual(list(out.flows), [(PHONE, "192.168.1.255", "UDP", 9999, "peer")])

    def test_old_recordings_do_not_make_devices_look_online(self):
        frame = tcp(PHONE, ROUTER, "192.168.1.20", "47.1.2.3", 40000, 443, 0x18)
        self.assertTrue(self.feed(pcap(frame)).devices)
        old = self.feed(pcap(frame, when=1_600_000_000))
        self.assertFalse(old.devices)
        self.assertTrue(old.flows)

    def test_wrong_input_is_explained(self):
        for data in (b"", b"tcpdump: permission denied, sorry", b"\x0a\x0d\x0d\x0a" + b"\0" * 40):
            with self.assertRaises(RuntimeError):
                self.feed(io.BytesIO(data))


class ParseTest(unittest.TestCase):
    def test_arp(self):
        frame = (
            b"\xff" * 6
            + raw(PHONE)
            + b"\x08\x06"
            + struct.pack("!HHBBH", 1, 0x800, 6, 4, 2)
            + raw(PHONE)
            + socket.inet_aton("192.168.1.67")
            + raw(ME)
            + socket.inet_aton("192.168.1.2")
        )
        o, out = observer()
        o.frame(parse.parse_frame(frame))
        self.assertIn((PHONE, "192.168.1.67"), out.devices)

    def test_dhcp_gives_hostname(self):
        options = (
            b"\x35\x01\x03" + b"\x0c\x0aGalaxy-S25" + b"\x3c\x0fandroid-dhcp-16" + b"\x37\x03\x01\x03\x06" + b"\xff"
        )
        message = b"\x01\x01\x06\x00" + b"\0" * 24 + raw(PHONE) + b"\0" * 202 + b"\x63\x82\x53\x63" + options
        o, out = observer()
        o.frame(parse.parse_frame(udp(PHONE, "0.0.0.0", "255.255.255.255", 68, 67, message)))
        self.assertIn((PHONE, "hostname", "Galaxy-S25"), out.facts)
        self.assertIn((PHONE, "dhcp_vendor", "android-dhcp-16"), out.facts)
        self.assertIn((PHONE, "dhcp_fingerprint", "1,3,6"), out.facts)

    def test_dns_names_are_only_recorded_when_asked(self):
        query = parse.build_dns_query([("portal-eu.ecouser.net", "A")])
        frame = udp(PHONE, "192.168.1.67", "192.168.1.1", 40000, 53, query)
        for names in (False, True):
            o, out = observer(names=names)
            info = o.frame(parse.parse_frame(frame))
            self.assertEqual(any(k == "dns_query" for _, k, _ in out.facts), names)
            self.assertEqual("ecouser" in info, names)

    def mdns(self, address_record):
        records = [
            record("x._matter._tcp.local", 33, struct.pack("!HHH", 0, 0, 5540) + name("sensor.local")),
            address_record,
        ]
        o, out = observer()
        o.frame(
            parse.parse_frame(
                udp(
                    PHONE,
                    "192.168.1.63",
                    "224.0.0.251",
                    5353,
                    5353,
                    struct.pack("!6H", 0, 0x8400, 0, 2, 0, 0) + b"".join(records),
                )
            )
        )
        return {k for _, k, _ in out.facts}

    def test_mdns_tells_own_services_from_relayed_ones(self):
        self.assertIn("mdns_service", self.mdns(record("sensor.local", 1, socket.inet_aton("192.168.1.63"))))
        relayed = self.mdns(record("sensor.local", 28, socket.inet_pton(socket.AF_INET6, "fd00:0:0:1::5")))
        self.assertIn("mdns_relayed", relayed)
        self.assertNotIn("mdns_service", relayed)

    def test_sni(self):
        host = b"mq-eu.ecouser.net"
        extension = struct.pack("!HHHBH", 0, len(host) + 5, len(host) + 3, 0, len(host)) + host
        hello = (
            b"\x03\x03"
            + b"\0" * 32
            + b"\0"
            + b"\0\x02\x13\x01"
            + b"\x01\0"
            + struct.pack("!H", len(extension))
            + extension
        )
        data = b"\x16\x03\x01" + struct.pack("!H", len(hello) + 4) + b"\x01" + struct.pack("!I", len(hello))[1:] + hello
        self.assertEqual(parse.parse_sni(data), host.decode())

    def test_compression_loops_are_rejected(self):
        with self.assertRaises(ValueError):
            parse.parse_dns(struct.pack("!6H", 0, 0x8400, 1, 0, 0, 0) + b"\xc0\x0c\0\x01\0\x01")

    def test_garbage_never_raises_anything_unexpected(self):
        rng = random.Random(1)
        o, _ = observer(names=True)
        good = udp(PHONE, "192.168.1.67", "224.0.0.251", 5353, 5353, parse.build_dns_query([("a.local", "PTR")]))
        for _ in range(20000):
            data = bytearray(good)
            for _ in range(rng.randint(1, 12)):
                data[rng.randrange(12, len(data))] = rng.randrange(256)
            try:
                o.frame(parse.parse_frame(bytes(data[: rng.randint(14, len(data))])))
            except parse.PARSE_ERRORS:
                pass


if __name__ == "__main__":
    unittest.main()
