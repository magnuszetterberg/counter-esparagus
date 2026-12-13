"""Reads the connection records a router exports (NetFlow v9 and IPFIX).

They say who talked to whom and how much, not what was said.
"""

import ipaddress
import struct

PROTOCOLS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
BYTES, PACKETS, PROTOCOL, SPORT, SRC, DPORT, DST = 1, 2, 4, 7, 8, 11, 12
TOTAL_BYTES, TOTAL_PACKETS, STARTS = 85, 86, (152, 150, 22)
NAT_SRC, NAT_DST, NAT_SPORT, NAT_DPORT = 225, 226, 227, 228
REVERSE = 29305  # RFC 5103: the same field, for the answering direction
MAX_TEMPLATES, REMEMBERED = 500, 20_000


class Decoder:
    """Turns datagrams into records, {field number: bytes}. Templates describing the records arrive now and then."""

    def __init__(self):
        self.templates = {}

    def decode(self, data):
        version = struct.unpack_from("!H", data)[0]
        if version == 10:
            length, _, _, domain = struct.unpack_from("!HIII", data, 2)
            data, at, template_set = data[:length], 16, 2
        elif version == 9:
            domain, at, template_set = struct.unpack_from("!I", data, 16)[0], 20, 0
        else:
            raise ValueError(f"NetFlow version {version} is not supported, set it to 10 (IPFIX)")
        records = []
        while at + 4 <= len(data):
            kind, length = struct.unpack_from("!HH", data, at)
            if length < 4:
                break
            body = data[at + 4 : at + length]
            at += length
            if kind == template_set:
                self._templates(body, (version, domain))
            elif (version, domain, kind) in self.templates:
                records += self._records(body, self.templates[version, domain, kind])
        return records

    def _templates(self, body, source):
        at = 0
        while at + 4 <= len(body):
            number, count = struct.unpack_from("!HH", body, at)
            at += 4
            if number < 256:
                return  # padding
            fields = []
            for _ in range(count):
                field, size = struct.unpack_from("!HH", body, at)
                at += 4
                if source[0] == 10 and field & 0x8000:
                    owner = struct.unpack_from("!I", body, at)[0]
                    at += 4
                    field = (owner, field & 0x7FFF)
                fields.append((field, size))
            if len(self.templates) < MAX_TEMPLATES or (*source, number) in self.templates:
                self.templates[(*source, number)] = fields

    @staticmethod
    def _records(body, fields):
        smallest = sum(1 if size == 0xFFFF else size for _, size in fields)
        at = 0
        while smallest and at + smallest <= len(body):
            record = {}
            for field, size in fields:
                if size == 0xFFFF:
                    size = body[at]
                    at += 1
                    if size == 255:
                        size = struct.unpack_from("!H", body, at)[0]
                        at += 2
                record[field] = body[at : at + size]
                at += size
            if at > len(body):
                return
            yield record


def _number(record, *fields):
    return next((int.from_bytes(record[f]) for f in fields if f in record), 0)


def _address(record, field):
    raw = record.get(field)
    return ipaddress.IPv4Address(raw) if raw and len(raw) == 4 and any(raw) else None


def is_home(address):
    """Addresses in use inside the network, as opposed to on the internet."""
    return address.is_private and not (
        address.is_loopback or address.is_unspecified or address.is_reserved or address.is_link_local
    )


class Flows:
    """Finds the device behind each record and adds up what it sent and received."""

    def __init__(self, out):
        self.out, self.recent, self.older = out, set(), set()

    def add(self, record):
        """Returns whether the record was about a device at home."""
        src, dst = _address(record, SRC), _address(record, DST)
        if not src or not dst or dst.is_multicast or int(dst) == 0xFFFFFFFF:
            return False
        sport, dport = _number(record, SPORT), _number(record, DPORT)
        # Replies are addressed to the router until it translates them back to the device they are for.
        inside = _address(record, NAT_DST)
        if not is_home(dst) and inside and is_home(inside):
            dst, dport = inside, _number(record, NAT_DPORT) or dport
        if not is_home(src) and not is_home(dst):
            return False  # the same traffic again, seen on the internet side
        number, size, packets = (
            _number(record, PROTOCOL),
            _number(record, BYTES, TOTAL_BYTES),
            _number(record, PACKETS, TOTAL_PACKETS),
        )
        if self._repeated((src, dst, sport, dport, number, size, packets, _number(record, *STARTS))):
            return False
        back = (
            _number(record, (REVERSE, BYTES), (REVERSE, TOTAL_BYTES)),
            _number(record, (REVERSE, PACKETS), (REVERSE, TOTAL_PACKETS)),
        )
        if number not in (6, 17):
            sport = dport = 0
        server = src if sport < dport else dst  # services usually sit on the lower port
        proto, port = PROTOCOLS.get(number, f"IP/{number}"), min(sport, dport)
        for device, peer, sent in ((src, dst, True), (dst, src, False)):
            if is_home(device):
                side = "self" if server == device and sport != dport else "peer"
                for outward, (total, count) in ((sent, (size, packets)), (not sent, back)):
                    if count or total:
                        self.out.flow(str(device), str(peer), proto, port, side, outward, total, False, count)
        return True

    def _repeated(self, key):
        """A router may report one connection once for every interface it passes."""
        if key in self.recent or key in self.older:
            return True
        if len(self.recent) >= REMEMBERED:
            self.older, self.recent = self.recent, set()
        self.recent.add(key)
        return False
