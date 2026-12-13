import socket
import struct
import unittest

from counter_worker.feed import consume

from .test_parse import ME, ROUTER, observer, pcap, raw, tcp, udp
from .test_parse import PHONE as VACUUM

CLOUD, IP, OTHER = "47.1.2.3", "192.168.1.20", "aa:bb:cc:00:00:02"


def arp(mac, ip, target, op=1):
    return (
        b"\xff" * 6
        + raw(mac)
        + b"\x08\x06"
        + struct.pack("!HHBBH", 1, 0x800, 6, 4, op)
        + raw(mac)
        + socket.inet_aton(ip)
        + b"\0" * 6
        + socket.inet_aton(target)
    )


def send(payload, port=80, peer=CLOUD):
    return tcp(VACUUM, ROUTER, IP, peer, 40000, port, 0x18, payload)


class DetectTest(unittest.TestCase):
    def run_on(self, *frames, payloads=True):
        o, out = observer(names=True)
        out.findings, out.samples = {}, []
        out.finding = lambda mac, kind, severity, key, summary, detail, **extra: out.findings.setdefault(
            (mac, kind), (detail, extra)
        )
        out.payload = lambda *sample: out.samples.append(sample)
        consume(pcap(*frames), o.iface, out, payloads=payloads)
        return out

    def kinds(self, *frames, **options):
        return {kind for _, kind in self.run_on(*frames, **options).findings}

    def test_network_sweep(self):
        frames = [arp(VACUUM, IP, f"192.168.1.{n}") for n in range(10, 50)]
        self.assertEqual(self.kinds(*frames), {"lan_sweep"})
        self.assertEqual(self.kinds(*frames[:10]), set())
        self.assertEqual(self.kinds(*[arp(ME, "192.168.1.2", f"192.168.1.{n}") for n in range(10, 50)]), set())
        self.assertEqual(self.kinds(*[arp(ROUTER, "192.168.1.1", f"192.168.1.{n}") for n in range(10, 50)]), set())

    def test_posing_as_the_router(self):
        out = self.run_on(arp(ROUTER, "192.168.1.1", IP, 2), arp(VACUUM, "192.168.1.1", "192.168.1.2", 2))
        self.assertEqual(set(out.findings), {(VACUUM, "router_claim")})

    def test_port_scan_and_admin_ports(self):
        scan = [tcp(VACUUM, OTHER, IP, "192.168.1.21", 50000 + p, p, 0x02) for p in range(100, 120)]
        self.assertEqual(self.kinds(*scan), {"port_scan"})
        self.assertEqual(self.kinds(tcp(VACUUM, OTHER, IP, "192.168.1.21", 50000, 23, 0x02)), {"admin_port"})

    def test_readable_data_about_other_devices(self):
        body = b'POST /up HTTP/1.1\r\nHost: x\r\n\r\n{"ssid": "Home", "seen": ["AA:BB:CC:00:00:02"]}'
        out = self.run_on(arp(OTHER, "192.168.1.21", "192.168.1.1"), send(body))
        self.assertEqual({k for _, k in out.findings}, {"cleartext", "leaks_devices", "leaks_secrets"})
        detail, extra = out.findings[VACUUM, "leaks_devices"]
        self.assertIn(OTHER, detail)
        self.assertEqual(extra["payload"], body)
        self.assertEqual(out.samples[0][5], body)

    def test_contents_are_not_kept_unless_asked(self):
        out = self.run_on(send(b"GET /?password=hunter2 HTTP/1.1\r\n\r\n"), payloads=False)
        self.assertFalse(out.samples)
        self.assertTrue(all(extra.get("payload") is None for _, extra in out.findings.values()))
        self.assertNotIn("hunter2", str(out.findings))

    def test_its_own_address_is_fine_and_encrypted_data_is_skipped(self):
        self.assertEqual(self.kinds(send(f"GET /?mac={VACUUM} HTTP/1.1\r\n\r\n".encode())), {"cleartext"})
        out = self.run_on(
            send(b"\x17\x03\x03\x05\x00" + b"password=abc " * 20, port=9000), send(b"password=abc " * 20, port=9000)
        )
        self.assertFalse(out.findings or out.samples)

    def test_outside_dns(self):
        query = b"\0\1\1\0\0\1\0\0\0\0\0\0\1a\4test\0\0\1\0\1"
        self.assertEqual(self.kinds(udp(VACUUM, IP, "8.8.8.8", 40000, 53, query)), {"dns_bypass"})
        self.assertEqual(self.kinds(udp(VACUUM, IP, "192.168.1.1", 40000, 53, query)), set())


if __name__ == "__main__":
    unittest.main()
