"""Turns frames into facts about devices."""

import re

from .parse import PARSE_ERRORS, is_tls, parse_dhcp, parse_dns, parse_sni, parse_ssdp

MODEL_KEYS = ("md", "model", "am", "ty", "product", "modelid")
NAME_KEYS = ("fn", "n", "name")
MAKE_KEYS = ("manufacturer", "usb_mfg", "mfg")
SERVICE = re.compile(r"^(?:(.*)\.)?(_[\w\-]+\._(?:tcp|udp))\.local$", re.I | re.S)


def is_group(mac):
    return bool(int(mac[:2], 16) & 1)


class Observer:
    """Feeds what it learns to a Reporter. One per job."""

    def __init__(self, iface, reporter, names=False):
        self.iface, self.out, self.names = iface, reporter, names
        self.ip_to_mac = {iface.ip: iface.mac}
        self.hosts = {}  # mDNS host name -> addresses
        self.services = {}  # (instance, type) -> host name
        self.service_types = set()
        self.ssdp_locations = {}  # url -> ip of the device that sent it

    def seen(self, mac, ip=None):
        if is_group(mac) or mac == "00:00:00:00:00:00":
            return False
        if ip and ip != "0.0.0.0" and self.iface.contains(ip):
            self.ip_to_mac[ip] = mac
            self.out.seen(mac, ip, self.iface.cidr)
            if ip == self.iface.gateway:
                self.out.fact(mac, "role", "gateway")
        else:
            self.out.seen(mac, None, self.iface.cidr)
        return True

    def frame(self, f):
        """Handles one frame. Returns a short description for the live view."""
        if f.arp:
            return self._arp(f)
        if f.src and "." in f.src and self.iface.contains(f.src):
            self.seen(f.src_mac, f.src)
        elif f.src and f.src.startswith("fe80:"):
            if self.seen(f.src_mac):
                self.out.fact(f.src_mac, "ipv6", f.src)
        if f.proto == "UDP" and f.sport is not None and f.payload:
            try:
                return self._udp(f)
            except PARSE_ERRORS:
                return ""
        if f.proto == "TCP" and f.sport is not None:
            if f.flags & 0x12 == 0x12 and self.iface.contains(f.src):
                self.out.fact(f.src_mac, "tcp_port", str(f.sport))  # it accepted a connection
            if f.payload and f.dport in (443, 8443, 8883):
                try:
                    name = parse_sni(f.payload)
                except PARSE_ERRORS:
                    name = None
                if name:
                    if self.names:
                        self.out.fact(f.src_mac, "tls_sni", name)
                        self.out.name(f.dst, name)
                        return f"TLS to {name}"
                    return "TLS handshake"
            return f"port {f.sport} to {f.dport}"
        return ""

    def _arp(self, f):
        op, mac, ip, _, target = f.arp
        if mac == f.src_mac:
            self.seen(mac, ip)
        if op == 1:
            return f"Who has {target}?" if ip != target else f"Announces {ip}"
        return f"{ip} is at {mac}"

    def _udp(self, f):
        if f.dport == 67:
            return self._dhcp(f)
        if f.sport == 5353 or f.dport == 5353:
            return self._mdns(f)
        if f.sport == 53 and self.names:
            _, questions, records = parse_dns(f.payload)
            for _, kind, value in records:
                if kind in ("A", "AAAA") and value and questions:
                    self.out.name(value, questions[0][0])
            return "DNS answer"
        if f.dport == 53:
            _, questions, _ = parse_dns(f.payload)
            if not self.names or not questions:
                return "DNS lookup"
            self.out.fact(f.src_mac, "dns_query", questions[0][0].lower())
            return f"Looks up {questions[0][0]}"
        if f.sport == 1900 or f.dport == 1900:
            return self._ssdp(f)
        if f.sport == 54321 and f.payload[:2] == b"\x21\x31":
            self.out.fact(f.src_mac, "probe", "miio")
            return "Xiaomi miIO reply"
        if f.sport == 5678 and b"robotname" in f.payload:
            self.out.fact(f.src_mac, "probe", "irobot")
            return "Roomba reply"
        return f"port {f.sport} to {f.dport}"

    def _dhcp(self, f):
        mac, options = parse_dhcp(f.payload)
        if mac != f.src_mac or not self.seen(mac):
            return "DHCP"
        name = options.get(12, b"").decode("utf-8", "replace").strip("\0 ")
        if name:
            self.out.fact(mac, "hostname", name)
        if 60 in options:
            self.out.fact(mac, "dhcp_vendor", options[60].decode("utf-8", "replace"))
        if 55 in options:
            self.out.fact(mac, "dhcp_fingerprint", ",".join(str(b) for b in options[55]))
        return f"DHCP request from {name or mac}"

    def _ssdp(self, f):
        line, headers = parse_ssdp(f.payload)
        if line.startswith("M-SEARCH"):
            return f"UPnP search for {headers.get('st', '?')}"
        if "server" in headers:
            self.out.fact(f.src_mac, "ssdp_server", headers["server"])
        target = headers.get("st") or headers.get("nt")
        if target and not target.startswith("uuid:"):
            self.out.fact(f.src_mac, "ssdp_type", target)
        if "location" in headers and len(self.ssdp_locations) < 200:
            self.ssdp_locations[headers["location"]] = f.src
        return f"UPnP {target or ''}".strip()

    # ---- mDNS -----------------------------------------------------------

    def _mdns(self, f):
        response, questions, records = parse_dns(f.payload)
        if not response:
            return "mDNS question: " + ", ".join(q for q, _ in questions[:3])
        for name, kind, value in records:
            if kind in ("A", "AAAA") and value and len(self.hosts) < 1000:
                self.hosts.setdefault(name.lower(), set()).add(value)
            elif kind == "SRV" and len(self.services) < 2000:
                self.services[name] = value[0].lower()
            elif kind == "PTR" and name == "_services._dns-sd._udp.local" and value:
                self.service_types.add(value)
        for name, kind, value in records:
            match = SERVICE.match(value if kind == "PTR" and value else name)
            if not match or kind not in ("PTR", "SRV", "TXT") or name == "_services._dns-sd._udp.local":
                continue
            instance, service = match.group(1), match.group(2).lower()
            self.service_types.add(f"{service}.local")
            if not instance:
                continue
            full = value if kind == "PTR" else name
            owner, direct = self._owner(full, f.src_mac)
            if not direct:
                # A hub speaking for something behind it, such as a Thread sensor.
                self.out.fact(owner, "mdns_relayed", f"{service} {instance}")
                continue
            self.out.fact(owner, "mdns_service", service)
            if kind == "TXT":
                self._txt(owner, service, value)
        for name, addresses in list(self.hosts.items()):
            for address in addresses:
                if address == f.src:
                    self._hostname(f.src_mac, name)
        first = next((n for n, k, _ in records if k in ("PTR", "SRV", "TXT")), None)
        return f"mDNS announcement: {first}" if first else "mDNS announcement"

    def _owner(self, full_name, sender):
        """Which device a service belongs to, and whether that device offers it itself."""
        addresses = self.hosts.get(self.services.get(full_name, ""), set())
        on_lan = [a for a in addresses if "." in a and self.iface.contains(a)]
        for address in on_lan:
            if address in self.ip_to_mac:
                return self.ip_to_mac[address], True
        routed = [a for a in addresses if ":" in a and not a.startswith("fe80:")]
        return sender, not (routed and not on_lan)

    def _hostname(self, mac, name):
        host = name.removesuffix(".local")
        # Names that are just an id (UUIDs, hex serials) help nobody.
        if not re.fullmatch(r"[0-9a-f\-]{12,}", host):
            self.out.fact(mac, "hostname", host)

    def _txt(self, mac, service, txt):
        def put(keys, kind):
            value = next((txt[k] for k in keys if txt.get(k)), None)
            if value:
                self.out.fact(mac, kind, value)

        # Cast groups and Matter reuse these keys for other things.
        if service.startswith("_matter") or txt.get("md") == "Google Cast Group":
            return
        put(MODEL_KEYS, "mdns_model")
        put(MAKE_KEYS, "mdns_make")
        if service == "_googlecast._tcp":
            put(NAME_KEYS, "mdns_name")


class Connections:
    """Adds up traffic per device, and works out which end of a connection offers the service."""

    def __init__(self, iface, reporter):
        self.iface, self.out = iface, reporter
        self.gateway_mac = None
        self.servers = {}  # connection -> the end that accepted it, from the TCP handshake

    def add(self, f):
        if f.arp or not f.src or not f.dst:
            return
        source, target = (f.src, f.sport), (f.dst, f.dport)
        server = target
        knock = f.proto == "TCP" and f.sport is not None and f.flags & 0x12 == 0x02
        if f.proto == "TCP" and f.sport is not None and f.flags & 0x04:
            return  # a refusal is not a conversation
        if f.sport is not None:
            key = frozenset((source, target))
            if f.proto == "TCP" and f.flags & 0x02:
                if len(self.servers) > 20_000:
                    self.servers.clear()
                self.servers[key] = source if f.flags & 0x10 else target
            # Without the handshake: services usually sit on the lower port. Broadcasts always go to a service.
            guess = source if f.sport < f.dport and not is_group(f.dst_mac) else target
            server = self.servers.get(key, guess)
        tls = f.proto == "TCP" and is_tls(f.payload or b"")
        for mac, ip, peer, sent in ((f.src_mac, f.src, f.dst, True), (f.dst_mac, f.dst, f.src, False)):
            # Being knocked on says nothing about a device, while knocking does.
            if is_group(mac) or not self._local(ip, mac) or (knock and not sent):
                continue
            # The same port on both ends (mDNS, NTP) counts as contacting the other one.
            own = server[0] == ip and f.sport != f.dport
            self.out.flow(mac, peer, f.proto, server[1] or 0, "self" if own else "peer", sent, f.size, tls)

    def _local(self, ip, mac):
        if "." in ip:
            return self.iface.contains(ip)
        # Any IPv6 address may belong to a device here, except behind the router's own MAC address.
        return ip.startswith("fe80:") or mac != self.gateway_mac
