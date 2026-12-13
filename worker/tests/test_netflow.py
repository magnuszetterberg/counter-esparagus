import os
import random
import socket
import struct
import unittest

from counter_worker.netflow import Decoder, Flows

PHONE, CLOUD, WAN = "192.168.1.67", "47.91.1.1", "81.2.3.4"
FIELDS = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (1, 8), (2, 4), (152, 8)]


def record(src, dst, sport, dport, size=1000, packets=5, proto=6, start=1):
    return (
        socket.inet_aton(src)
        + socket.inet_aton(dst)
        + struct.pack("!HHBQIQ", sport, dport, proto, size, packets, start)
    )


def block(number, body):
    return struct.pack("!HH", number, len(body) + 4) + body


def template(fields, number=256):
    return struct.pack("!HH", number, len(fields)) + b"".join(
        struct.pack("!HH", *f) if len(f) == 2 else struct.pack("!HHI", f[0] | 0x8000, f[1], f[2]) for f in fields
    )


def ipfix(*blocks):
    body = b"".join(blocks)
    return struct.pack("!HHIII", 10, 16 + len(body), 0, 0, 0) + body


def v9(*blocks):
    return struct.pack("!HHIIII", 9, 1, 0, 0, 0, 0) + b"".join(blocks)


class Out:
    def __init__(self):
        self.flows = []

    def flow(self, device, peer, proto, port, side, sent, size, tls, packets=1):
        self.flows.append((device, peer, proto, port, side, sent, size, packets))


def run(*datagrams):
    decoder, out = Decoder(), Out()
    flows = Flows(out)
    for data in datagrams:
        for r in decoder.decode(data):
            flows.add(r)
    return out.flows


class NetflowTest(unittest.TestCase):
    def test_both_versions_and_directions(self):
        data = block(256, record(PHONE, CLOUD, 50000, 443) + record(CLOUD, PHONE, 443, 50000, 9000, 9))
        expected = [
            (PHONE, CLOUD, "TCP", 443, "peer", True, 1000, 5),
            (PHONE, CLOUD, "TCP", 443, "peer", False, 9000, 9),
        ]
        self.assertEqual(run(ipfix(block(2, template(FIELDS)), data)), expected)
        self.assertEqual(run(v9(block(0, template(FIELDS)), data)), expected)

    def test_data_before_its_template_is_skipped(self):
        data = ipfix(block(256, record(PHONE, CLOUD, 50000, 443)))
        self.assertEqual(run(data), [])
        self.assertEqual(len(run(data, ipfix(block(2, template(FIELDS))), data)), 1)

    def test_one_connection_seen_on_several_interfaces_counts_once(self):
        r = record(PHONE, CLOUD, 50000, 443)
        self.assertEqual(
            len(run(ipfix(block(2, template(FIELDS)), block(256, r + r + record(WAN, CLOUD, 50000, 443))))), 1
        )

    def test_replies_addressed_to_the_router_are_given_to_the_device(self):
        fields = FIELDS + [(226, 4), (228, 2)]
        r = record(CLOUD, WAN, 443, 61000) + socket.inet_aton(PHONE) + struct.pack("!H", 50000)
        self.assertEqual(
            run(ipfix(block(2, template(fields)), block(256, r))), [(PHONE, CLOUD, "TCP", 443, "peer", False, 1000, 5)]
        )

    def test_two_way_records_and_variable_length_fields(self):
        fields = FIELDS + [(1, 8, 29305), (2, 4, 29305), (94, 0xFFFF)]
        r = record(PHONE, CLOUD, 50000, 443) + struct.pack("!QI", 7000, 8) + b"\x03abc"
        self.assertEqual(
            [
                f[5:]
                for f in run(
                    ipfix(
                        block(2, template(fields)),
                        block(256, r + record(PHONE, CLOUD, 50001, 443) + struct.pack("!QI", 0, 0) + b"\x00"),
                    )
                )
            ],
            [(True, 1000, 5), (False, 7000, 8), (True, 1000, 5)],
        )

    def test_damaged_data_never_does_worse_than_a_known_error(self):
        good = ipfix(
            block(2, template(FIELDS + [(94, 0xFFFF)])), block(256, record(PHONE, CLOUD, 50000, 443) + b"\x03abc")
        )
        random.seed(1)
        for _ in range(5000):
            data = bytearray(good[: random.randrange(len(good) + 1)] + os.urandom(random.randrange(8)))
            for _ in range(random.randrange(4)):
                if data:
                    data[random.randrange(len(data))] = random.randrange(256)
            try:
                run(bytes(data))
            except (ValueError, IndexError, struct.error):
                pass


if __name__ == "__main__":
    unittest.main()
