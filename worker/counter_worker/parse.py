"""Pure packet parsers. They take untrusted bytes and either return data or raise one of PARSE_ERRORS."""

import re
import socket
import struct

# OSError is what inet_ntoa raises for truncated addresses.
PARSE_ERRORS = (ValueError, IndexError, struct.error, OSError)
TYPES = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 47: "NSEC"}


def mac_str(raw):
    return ":".join(f"{b:02x}" for b in raw)


class Frame:
    """A decoded Ethernet frame. Fields that don't apply stay None."""

    __slots__ = (
        "dst_mac",
        "src_mac",
        "ethertype",
        "size",
        "src",
        "dst",
        "proto",
        "sport",
        "dport",
        "payload",
        "flags",
        "arp",
    )

    def __init__(self):
        for name in self.__slots__:
            setattr(self, name, None)


def parse_frame(data):
    f = Frame()
    f.size = len(data)
    f.dst_mac, f.src_mac = mac_str(data[0:6]), mac_str(data[6:12])
    f.ethertype, offset = struct.unpack("!H", data[12:14])[0], 14
    while f.ethertype in (0x8100, 0x88A8):
        f.ethertype, offset = struct.unpack("!H", data[offset + 2 : offset + 4])[0], offset + 4
    body = data[offset:]
    if f.ethertype == 0x0806:
        op, smac, sip, tmac, tip = struct.unpack("!6xH6s4s6s4s", body[:28])
        f.proto = "ARP"
        f.arp = (op, mac_str(smac), socket.inet_ntoa(sip), mac_str(tmac), socket.inet_ntoa(tip))
        f.src, f.dst = f.arp[2], f.arp[4]
    elif f.ethertype == 0x0800:
        header = (body[0] & 15) * 4
        if body[0] >> 4 != 4 or header < 20:
            raise ValueError("bad IPv4 header")
        total, fragment, number = struct.unpack("!H2xHxB", body[2:10])
        f.src, f.dst = socket.inet_ntoa(body[12:16]), socket.inet_ntoa(body[16:20])
        _transport(f, number, body[header:total] if total else body[header:], bool(fragment & 0x1FFF))
    elif f.ethertype == 0x86DD:
        number, rest = body[6], body[40:]
        f.src, f.dst = socket.inet_ntop(socket.AF_INET6, body[8:24]), socket.inet_ntop(socket.AF_INET6, body[24:40])
        for _ in range(8):
            if number not in (0, 43, 60):
                break
            number, rest = rest[0], rest[(rest[1] + 1) * 8 :]
        _transport(f, number, rest, number == 44)
    else:
        f.proto = f"0x{f.ethertype:04x}" if f.ethertype >= 0x600 else "LLC"
    return f


def _transport(f, number, data, later_fragment):
    f.proto = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}.get(number, f"IP/{number}")
    if later_fragment or number not in (6, 17):
        f.payload = data
        return
    f.sport, f.dport = struct.unpack("!HH", data[:4])
    if number == 17:
        f.payload = data[8:]
    else:
        f.flags = data[13]
        f.payload = data[(data[12] >> 4) * 4 :]


# ---- DNS ----------------------------------------------------------------


def _name(data, offset):
    """Returns (labels, offset after the name). Follows compression pointers, but only backwards."""
    labels, end, limit, length = [], None, offset, 0
    while True:
        n = data[offset]
        if n == 0:
            return labels, end if end is not None else offset + 1
        if n & 0xC0 == 0xC0:
            target = struct.unpack("!H", data[offset : offset + 2])[0] & 0x3FFF
            if target >= limit:
                raise ValueError("forward compression pointer")
            if end is None:
                end = offset + 2
            offset = limit = target
            continue
        if n & 0xC0:
            raise ValueError("bad label")
        label = data[offset + 1 : offset + 1 + n]
        length += n + 1
        if len(label) < n or length > 255:
            raise ValueError("bad name")
        labels.append(label.decode("utf-8", "replace"))
        offset += n + 1


def parse_dns(data):
    """Returns (is_response, questions, records). Labels are joined with dots; instance names may contain dots too."""
    _, flags, qd, an, ns, ar = struct.unpack("!6H", data[:12])
    offset, questions, records = 12, [], []
    for _ in range(min(qd, 64)):
        labels, offset = _name(data, offset)
        rtype = struct.unpack("!H", data[offset : offset + 2])[0]
        offset += 4
        questions.append((".".join(labels), TYPES.get(rtype, str(rtype))))
    for _ in range(min(an + ns + ar, 512)):
        if offset >= len(data):
            break
        labels, offset = _name(data, offset)
        rtype, _, _, size = struct.unpack("!HHIH", data[offset : offset + 10])
        offset += 10
        raw, kind, value = data[offset : offset + size], TYPES.get(rtype, str(rtype)), None
        if len(raw) < size:
            raise ValueError("truncated record")
        if kind == "A" and size == 4:
            value = socket.inet_ntoa(raw)
        elif kind == "AAAA" and size == 16:
            value = socket.inet_ntop(socket.AF_INET6, raw)
        elif kind in ("PTR", "CNAME"):
            value = ".".join(_name(data, offset)[0])
        elif kind == "SRV":
            value = (".".join(_name(data, offset + 6)[0]), struct.unpack("!H", raw[4:6])[0])
        elif kind == "TXT":
            value = parse_txt(raw)
        records.append((".".join(labels), kind, value))
        offset += size
    return bool(flags & 0x8000), questions, records


def parse_txt(raw):
    result, i = {}, 0
    while i < len(raw):
        entry = raw[i + 1 : i + 1 + raw[i]]
        i += 1 + raw[i]
        key, sep, value = entry.partition(b"=")
        if sep:
            result[key.decode("utf-8", "replace").lower()] = value.decode("utf-8", "replace")
    return result


def build_dns_query(questions, query_id=0, unicast_reply=False, recursion=False):
    codes = {name: number for number, name in TYPES.items()}
    out = struct.pack("!6H", query_id, 0x0100 if recursion else 0, len(questions), 0, 0, 0)
    for name, rtype in questions:
        for label in name.split("."):
            raw = label.encode()
            out += bytes([len(raw)]) + raw
        out += b"\0" + struct.pack("!HH", codes[rtype], 0x8001 if unicast_reply else 1)
    return out


# ---- DHCP, SSDP, TLS ----------------------------------------------------


def parse_dhcp(data):
    """Returns (client mac, options) for a BOOTP/DHCP message sent by a client."""
    if data[0] != 1 or data[1:3] != b"\x01\x06" or data[236:240] != b"\x63\x82\x53\x63":
        raise ValueError("not a DHCP request")
    options, i = {}, 240
    while i < len(data) and data[i] != 255:
        if data[i] == 0:
            i += 1
            continue
        size = data[i + 1]
        options[data[i]] = data[i + 2 : i + 2 + size]
        i += 2 + size
    return mac_str(data[28:34]), options


def parse_ssdp(data):
    """Returns (first line, headers)."""
    lines = data.decode("utf-8", "replace").split("\r\n")
    if not re.match(r"HTTP/1\.1 200|NOTIFY \*|M-SEARCH \*", lines[0]):
        raise ValueError("not SSDP")
    headers = {}
    for line in lines[1:40]:
        key, sep, value = line.partition(":")
        if sep:
            headers[key.strip().lower()] = value.strip()
    return lines[0], headers


def is_tls(data):
    """True if this TCP data starts with a TLS record."""
    return len(data) > 5 and 20 <= data[0] <= 23 and data[1] == 3 and data[2] <= 4


def parse_sni(data):
    """Returns the server name from a TLS ClientHello, or None."""
    if len(data) < 48 or data[0] != 22 or data[5] != 1:
        return None
    i = 43
    i += 1 + data[i]  # session id
    i += 2 + struct.unpack("!H", data[i : i + 2])[0]  # cipher suites
    i += 1 + data[i]  # compression
    end = i + 2 + struct.unpack("!H", data[i : i + 2])[0]
    i += 2
    while i + 4 <= min(end, len(data)):
        kind, size = struct.unpack("!HH", data[i : i + 4])
        if kind == 0:
            length = struct.unpack("!H", data[i + 7 : i + 9])[0]
            name = data[i + 9 : i + 9 + length].decode("ascii")
            return name if re.fullmatch(r"[\w.\-]{1,253}", name) else None
        i += 4 + size
    return None
