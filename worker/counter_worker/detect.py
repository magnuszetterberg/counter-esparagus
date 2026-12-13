"""Flags behaviour worth a look. Each rule gives a reason; none of them proves bad intent."""

import ipaddress
import math
import re
import time
from collections import Counter

from .observe import is_group
from .parse import PARSE_ERRORS, is_tls, parse_dns

WINDOW = 300  # seconds
SWEEP_HOSTS = 25  # addresses asked for within the window
PROBE_HOSTS, PROBE_PORTS = 12, 15
TUNNEL_NAMES = 20
BIG_UPLOAD = 20_000_000
SAMPLE_BYTES = 2048
SAMPLES_PER_CONNECTION = 6
ADMIN_PORTS = {
    22: "SSH",
    23: "Telnet",
    139: "Windows file sharing",
    445: "Windows file sharing",
    2323: "Telnet",
    3389: "remote desktop",
    5555: "Android debugging",
}
ENCRYPTED_PORTS = {443, 853, 8443, 8883, 993, 995, 465}
SECRET = re.compile(
    rb"""(?i)["'&?\s{,;](pass(?:word|wd|phrase)?|pwd|psk|wifi_?(?:key|pass\w*)|ssid|bssid|secret|private_?key|api_?key|access_?token|auth_?token|latitude|longitude)["']?\s*[:=]"""
)
BASIC_LOGIN = re.compile(rb"(?i)\r\nauthorization:\s*basic ")


def is_internet(ip):
    try:
        return ipaddress.ip_address(ip).is_global and not ipaddress.ip_address(ip).is_multicast
    except ValueError:
        return False


def is_text(data):
    head = data[:512]
    return len(head) >= 16 and sum(32 <= b < 127 or b in (9, 10, 13) for b in head) >= 0.85 * len(head)


def entropy(text):
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


class Recent:
    """Distinct values per key within the time window."""

    def __init__(self):
        self.data = {}

    def add(self, key, value):
        now = time.time()
        if len(self.data) > 2000:
            self.data.clear()
        values = self.data.setdefault(key, {})
        values[value] = now
        if len(values) % 16 == 0 or len(values) > 2000:
            for old in [v for v, t in values.items() if now - t > WINDOW]:
                del values[old]
        return [v for v, t in values.items() if now - t <= WINDOW]


class Detector:
    def __init__(self, iface, observer, reporter, payloads=False):
        self.iface, self.observer, self.out, self.payloads = iface, observer, reporter, payloads
        self.gateway_mac = None
        self.asked, self.hosts, self.ports, self.long_names = Recent(), Recent(), Recent(), Recent()
        self.encrypted, self.samples, self.uploads = set(), Counter(), Counter()

    def check(self, f):
        """Looks at one frame. Call it before the observer, which overwrites who has which address."""
        if f.src_mac == self.iface.mac or is_group(f.src_mac):
            return
        if f.arp:
            self._arp(f)
        elif f.src and f.sport is not None and f.payload is not None:
            self._traffic(f)

    def _arp(self, f):
        op, mac, ip, _, target = f.arp
        if ip == self.iface.gateway:
            if self.gateway_mac is None:
                self.gateway_mac = mac
            elif mac != self.gateway_mac:
                self.out.finding(
                    mac,
                    "router_claim",
                    "high",
                    "gateway",
                    "Claims to be your router",
                    f"It says it has the router's address {ip}, but {self.gateway_mac} had it before. "
                    "That is how a device gets in between others and the internet. "
                    "It is harmless if you just replaced the router.",
                )
        if (
            op == 1
            and mac != self.gateway_mac
            and ip != self.iface.gateway
            and ip != target
            and self.iface.contains(target)
        ):
            targets = self.asked.add(mac, target)
            if len(targets) >= SWEEP_HOSTS:
                self.out.finding(
                    mac,
                    "lan_sweep",
                    "high",
                    "arp",
                    "Searches your network for devices",
                    f"It asked for {len(targets)} different addresses within {WINDOW // 60} minutes, "
                    f"for example {', '.join(sorted(targets, key=ipaddress.ip_address)[:8])}. "
                    "Network scanner apps do this too.",
                )

    def _traffic(self, f):
        mac, data = f.src_mac, f.payload
        from_lan, to_lan, to_internet = self.iface.contains(f.src), self.iface.contains(f.dst), is_internet(f.dst)
        key = frozenset(((f.src, f.sport), (f.dst, f.dport)))
        if f.proto == "UDP" and f.sport == 67 and data[:1] == b"\x02" and self.gateway_mac and mac != self.gateway_mac:
            self.out.finding(
                mac,
                "dhcp_server",
                "medium",
                "dhcp",
                "Hands out network settings",
                "It answers devices that join your network, which is normally the router's job. "
                "This is fine if you run Pi-hole or similar on it.",
            )
        if from_lan and to_lan and f.proto == "TCP" and f.flags & 0x12 == 0x02:
            self._connect(mac, f.dst, f.dport)
        if from_lan and to_internet and f.proto == "UDP" and f.dport == 53:
            self.out.finding(
                mac,
                "dns_bypass",
                "low",
                f.dst,
                "Looks up names outside your network",
                f"It asks {f.dst} directly instead of your router, "
                "so filtering set up on the router does not apply to it.",
                peer=f.dst,
                port=53,
            )
        if f.dport == 53 and f.proto == "UDP":
            self._names(mac, data)
        if not data or f.proto not in ("TCP", "UDP"):
            return
        if f.proto == "TCP" and is_tls(data):
            if len(self.encrypted) > 20_000:
                self.encrypted.clear()
            self.encrypted.add(key)
        if from_lan and to_internet:
            self._upload(f)
        if key in self.encrypted or {f.sport, f.dport} & ENCRYPTED_PORTS or {f.sport, f.dport} & {53, 123, 5353}:
            return
        # The device being watched may be on either end.
        owner, peer, sent = (mac, f.dst, True) if from_lan else (f.dst_mac, f.src, False)
        self._sample(f, owner, peer, sent)
        if from_lan and to_internet and is_text(data):
            self._readable(f)

    def _connect(self, mac, host, port):
        if mac == self.gateway_mac:
            return
        hosts = self.hosts.add(mac, host)
        ports = self.ports.add((mac, host), port)
        if len(hosts) >= PROBE_HOSTS:
            self.out.finding(
                mac,
                "lan_probe",
                "high",
                "hosts",
                "Tries to connect to many of your devices",
                f"It contacted {len(hosts)} devices within {WINDOW // 60} minutes, "
                f"for example {', '.join(sorted(hosts, key=ipaddress.ip_address)[:8])}.",
            )
        if len(ports) >= PROBE_PORTS:
            self.out.finding(
                mac,
                "port_scan",
                "high",
                host,
                f"Scans {host} for open ports",
                f"It tried {len(ports)} ports within {WINDOW // 60} minutes, "
                f"for example {', '.join(map(str, sorted(ports)[:12]))}.",
                peer=host,
            )
        if port in ADMIN_PORTS:
            self.out.finding(
                mac,
                "admin_port",
                "medium",
                f"{host}:{port}",
                f"Connects to {ADMIN_PORTS[port]} on {host}",
                "That gives control over a device or its files. Normal between computers, unusual for an appliance.",
                peer=host,
                port=port,
            )

    def _names(self, mac, data):
        try:
            _, questions, _ = parse_dns(data)
        except PARSE_ERRORS:
            return
        for name, _ in questions:
            labels = name.lower().rstrip(".").split(".")
            longest = max(labels, key=len)
            if len(labels) >= 3 and len(longest) >= 32 and entropy(longest) > 3.5:
                parent = ".".join(labels[-2:])
                found = self.long_names.add((mac, parent), name)
                if len(found) >= TUNNEL_NAMES:
                    detail = f"It looked up {len(found)} long, random-looking names within {WINDOW // 60} minutes."
                    if self.payloads:
                        detail += f" They are under {parent}."
                    self.out.finding(
                        mac,
                        "dns_tunnel",
                        "medium",
                        parent if self.payloads else "dns",
                        "May be hiding data in name lookups",
                        detail,
                    )

    def _upload(self, f):
        if not self.payloads:
            return  # only meaningful for a device being watched; phones upload photos all day
        if len(self.uploads) > 5000:
            self.uploads.clear()
        self.uploads[f.src_mac, f.dst] += f.size
        total = self.uploads[f.src_mac, f.dst]
        if total >= BIG_UPLOAD:
            self.out.finding(
                f.src_mac,
                "big_upload",
                "medium",
                f.dst,
                "Uploads a lot of data",
                f"More than {total // 10_000_000 * 10 or 20} MB to {f.dst} during one capture. "
                "For a device with a camera or microphone, check what it sends.",
                peer=f.dst,
                port=f.dport,
            )

    def _readable(self, f):
        data, mac = f.payload, f.src_mac
        sample = data[:SAMPLE_BYTES] if self.payloads else None
        where = {"peer": f.dst, "port": f.dport, "payload": sample}
        self.out.finding(
            mac,
            "cleartext",
            "medium",
            f"{f.dst}:{f.dport}",
            "Sends readable data over the internet",
            f"Its traffic to {f.dst} port {f.dport} is not encrypted, so anyone along the way can read it.",
            **where,
        )
        others = self._mentions(data, mac, f.src)
        if others:
            self.out.finding(
                mac,
                "leaks_devices",
                "high",
                f"{f.dst}:{f.dport}",
                "Sends details about your other devices",
                f"Unencrypted data to {f.dst} contains the address of {', '.join(others[:8])}.",
                **where,
            )
        words = sorted({m.decode("ascii", "replace").lower() for m in SECRET.findall(data)})
        if BASIC_LOGIN.search(data):
            words.append("a login")
        if words:
            self.out.finding(
                mac,
                "leaks_secrets",
                "high",
                f"{f.dst}:{f.dport}",
                "Sends private details unencrypted",
                f"Data to {f.dst} port {f.dport} seems to contain: {', '.join(words[:8])}.",
                **where,
            )

    def _mentions(self, data, mac, ip):
        """Addresses of other devices on this network that appear in the data."""
        text, found = data.lower(), []
        for other_ip, other in list(self.observer.ip_to_mac.items()):
            if other == mac or other_ip == ip:
                continue
            raw = other.encode()
            if raw in text or raw.replace(b":", b"-") in text or raw.replace(b":", b"") in text:
                found.append(other)
            elif other_ip != self.iface.gateway and re.search(
                rb"(?<![\d.])" + re.escape(other_ip.encode()) + rb"(?![\d.])", text
            ):
                found.append(other_ip)
        return found

    def _sample(self, f, owner, peer, sent):
        if not self.payloads or is_group(owner):
            return
        key = (owner, peer, f.proto, min(f.sport, f.dport), sent)
        if len(self.samples) > 5000:
            self.samples.clear()
        if self.samples[key] < SAMPLES_PER_CONNECTION:
            self.samples[key] += 1
            self.out.payload(
                owner, peer, f.proto, min(f.sport, f.dport), sent, f.payload[:SAMPLE_BYTES], len(f.payload)
            )
