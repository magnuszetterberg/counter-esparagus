"""The things a worker can do: discover, portscan, sniff, monitor and netflow."""

import asyncio
import http.client
import ipaddress
import re
import socket
import ssl
import struct
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET

from . import net
from .detect import Detector
from .netflow import Decoder, Flows
from .observe import Connections, Observer
from .parse import PARSE_ERRORS, Frame, build_dns_query, parse_dns, parse_frame

MAX_SWEEP_HOSTS = 1022
SWEEP_INTERVAL = 60
COMMON_PORTS = [
    21,
    22,
    23,
    25,
    53,
    80,
    81,
    88,
    110,
    111,
    139,
    143,
    443,
    445,
    465,
    515,
    548,
    554,
    587,
    631,
    993,
    995,
    1080,
    1400,
    1443,
    1723,
    1883,
    1900,
    2049,
    2323,
    3000,
    3306,
    3389,
    3689,
    4000,
    4443,
    5000,
    5001,
    5060,
    5353,
    5432,
    5555,
    5683,
    5900,
    6053,
    6379,
    6466,
    6467,
    6668,
    7000,
    7001,
    7443,
    8000,
    8001,
    8002,
    8008,
    8009,
    8060,
    8080,
    8081,
    8088,
    8096,
    8111,
    8123,
    8181,
    8443,
    8554,
    8883,
    8888,
    9000,
    9090,
    9100,
    9123,
    9197,
    9443,
    9999,
    10001,
    32400,
    49152,
    49153,
    49154,
    54321,
    58867,
    62078,
]
WEB_PORTS = {
    80,
    81,
    88,
    443,
    3000,
    5000,
    5001,
    7000,
    8000,
    8001,
    8008,
    8060,
    8080,
    8081,
    8088,
    8096,
    8123,
    8181,
    8443,
    8888,
    9000,
    9090,
    9443,
    32400,
}
TLS_PORTS = {443, 1443, 4443, 7443, 8443, 9443}
MDNS_TYPES = [
    "_services._dns-sd._udp",
    "_googlecast._tcp",
    "_airplay._tcp",
    "_raop._tcp",
    "_hap._tcp",
    "_matter._tcp",
    "_ipp._tcp",
    "_printer._tcp",
    "_http._tcp",
    "_workstation._tcp",
    "_smb._tcp",
    "_spotify-connect._tcp",
    "_miio._udp",
    "_hue._tcp",
    "_androidtvremote2._tcp",
    "_sonos._tcp",
    "_esphomelib._tcp",
    "_shelly._tcp",
]


class Job:
    def __init__(self, params, reporter, backend, stop):
        self.iface = net.find_interface(params["iface"])
        self.params, self.out, self.backend, self.stop = params, reporter, backend, stop
        self.connections = Connections(self.iface, reporter)

    def observer(self, **options):
        observer = Observer(self.iface, self.out, **options)
        self.detector = Detector(
            self.iface, observer, self.out, payloads=bool(self.params.get("payloads") and self.params.get("target"))
        )
        observer.seen(self.iface.mac, self.iface.ip)
        self.out.fact(self.iface.mac, "role", "worker")
        self.out.fact(self.iface.mac, "hostname", socket.gethostname())
        return observer

    def capture(self, sock, observer, until, live=False):
        """Reads frames until told to stop. `until` is a function returning True when finished."""
        total = drops = 0
        next_stats = time.time() + 2
        while not self.stop.is_set() and not until():
            try:
                data, address = sock.recvfrom(4096)
            except TimeoutError:
                data = None
            if data and (address[2] != net.PACKET_OUTGOING or self.params.get("includeOwn")):
                total += self._handle(data, observer, live)
            if time.time() >= next_stats:
                next_stats = time.time() + 2
                drops += net.dropped_packets(sock)
                if live:
                    self.out.stats(packets=total, dropped=drops)
        return total

    def _handle(self, data, observer, live):
        try:
            f = parse_frame(data)
        except PARSE_ERRORS:
            return 0
        if f.proto == "TCP" and ((f.src, f.sport) == self.backend or (f.dst, f.dport) == self.backend):
            return 0  # reporting our own reports would never end
        self.detector.check(f)
        info = observer.frame(f)
        if live:
            self.out.packet(f, info)
            self.connections.gateway_mac = observer.ip_to_mac.get(self.iface.gateway)
            self.connections.add(f)
        return 1

    # ---- active probing -------------------------------------------------

    def hosts(self):
        if self.iface.network.num_addresses - 2 > MAX_SWEEP_HOSTS or not self.iface.network.is_private:
            raise RuntimeError(f"Refusing to sweep {self.iface.cidr}")
        return [str(h) for h in self.iface.network.hosts() if str(h) != self.iface.ip]

    def arp_sweep(self, sock, rounds=2):
        """Asks every address on the network who has it."""
        me = bytes.fromhex(self.iface.mac.replace(":", ""))
        head = (
            b"\xff" * 6
            + me
            + struct.pack("!HHHBBH", net.ETH_P_ARP, 1, 0x0800, 6, 4, 1)
            + me
            + socket.inet_aton(self.iface.ip)
            + b"\0" * 6
        )
        for _ in range(rounds):
            for host in self.hosts():
                if self.stop.is_set():
                    return
                sock.send((head + socket.inet_aton(host)).ljust(60, b"\0"))
                time.sleep(0.002)
            self.stop.wait(1)

    def arp_nudge(self, observer):
        """The unprivileged version: make the kernel look everyone up, then read its answers."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for host in self.hosts():
                try:
                    s.sendto(b"", (host, 9))
                except OSError:
                    pass
                time.sleep(0.003)
        self.stop.wait(3)
        for ip, mac in net.arp_table(self.iface).items():
            observer.seen(mac, ip)


class Discover(Job):
    def run(self):
        raw = net.can_sniff()
        observer = self.observer()
        self.hosts()
        finished = threading.Event()
        listener = sender = None
        if raw:
            # Replies are read off the wire, so a local firewall can't hide them.
            sender = net.open_capture(self.iface)
            listener = threading.Thread(target=self.capture, args=(sender, observer, finished.is_set), daemon=True)
            listener.start()
        try:
            self.out.progress("Looking for devices")
            self.arp_sweep(sender) if raw else self.arp_nudge(observer)
            for ip, mac in net.arp_table(self.iface).items():
                if ip in observer.ip_to_mac or not raw:
                    observer.seen(mac, ip)
            if not self.stop.is_set():
                self.out.swept(self.iface.cidr)
                self.out.progress("Asking devices to introduce themselves")
                self.introductions(observer, raw)
                self.out.progress("Looking up names")
                self.reverse_dns(observer)
                self.upnp_descriptions(observer)
        finally:
            finished.set()
            if listener:
                listener.join(3)
                sender.close()
        self.out.progress(f"Found {len(set(observer.ip_to_mac.values()))} devices")

    def introductions(self, observer, raw):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(self.iface.ip))
            s.bind((self.iface.ip, 0))
            s.settimeout(0.3)

            def send(data, address, port):
                try:
                    s.sendto(data, (address, port))
                except OSError:
                    pass

            def listen(seconds):
                end = time.time() + seconds
                while time.time() < end and not self.stop.is_set():
                    try:
                        data, (ip, port) = s.recvfrom(9000)
                    except OSError:
                        continue
                    if not raw:
                        self._reply(observer, data, ip, port)

            def mdns(names):
                for i in range(0, len(names), 8):
                    send(
                        build_dns_query([(n, "PTR") for n in names[i : i + 8]], unicast_reply=True), "224.0.0.251", 5353
                    )

            common = [f"{t}.local" for t in MDNS_TYPES]
            mdns(common)
            for target in ("ssdp:all", "upnp:rootdevice"):
                send(
                    b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                    b'MAN: "ssdp:discover"\r\nMX: 2\r\nST: ' + target.encode() + b"\r\n\r\n",
                    "239.255.255.250",
                    1900,
                )
            for ip in [str(self.iface.network.broadcast_address), *observer.ip_to_mac]:
                if ip != self.iface.ip:
                    send(bytes.fromhex("21310020" + "ff" * 28), ip, 54321)  # Xiaomi miIO hello
                    send(b"irobotmcs", ip, 5678)  # Roomba hello
            listen(3.5)
            mdns(sorted({*observer.service_types, *common})[:120])
            listen(2.5)

    def _reply(self, observer, data, ip, port):
        """Wraps a datagram from a normal socket so it takes the same path as a sniffed frame."""
        mac = observer.ip_to_mac.get(ip)
        if not mac:
            return
        f = Frame()
        f.src_mac, f.dst_mac, f.src, f.dst = mac, self.iface.mac, ip, self.iface.ip
        f.proto, f.sport, f.dport, f.payload, f.size = "UDP", port, 0, data, len(data)
        observer.frame(f)

    def reverse_dns(self, observer):
        if not self.iface.gateway:
            return
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.5)
            s.connect((self.iface.gateway, 53))
            for ip, mac in list(observer.ip_to_mac.items()):
                if self.stop.is_set():
                    return
                question = ipaddress.ip_address(ip).reverse_pointer
                try:
                    s.send(build_dns_query([(question, "PTR")], query_id=0x4345, recursion=True))
                    _, _, records = parse_dns(s.recv(2048))
                except PARSE_ERRORS:
                    continue
                name = next((v for n, k, v in records if k == "PTR" and v and n.lower() == question), None)
                if name:
                    self.out.fact(
                        mac, "hostname", re.sub(r"\.(lan|local|home|localdomain|home\.arpa|internal)\.?$", "", name)
                    )

    def upnp_descriptions(self, observer):
        for url, ip in list(observer.ssdp_locations.items())[:60]:
            mac = observer.ip_to_mac.get(ip)
            parts = urllib.parse.urlsplit(url)
            # Only follow a link back to the device that sent it.
            if not mac or parts.scheme != "http" or parts.hostname != ip or self.stop.is_set():
                continue
            try:
                connection = http.client.HTTPConnection(ip, parts.port or 80, timeout=2)
                connection.request("GET", parts.path or "/")
                body = connection.getresponse().read(100_000)
                connection.close()
                if b"<!DOCTYPE" in body or b"<!ENTITY" in body:
                    continue
                root = ET.fromstring(body)
            except (OSError, http.client.HTTPException, ET.ParseError, ValueError):
                continue
            device = root.find(".//{*}device")
            for tag, kind in (
                ("friendlyName", "upnp_name"),
                ("modelName", "upnp_model"),
                ("manufacturer", "upnp_make"),
            ):
                value = device.findtext(f"{{*}}{tag}") if device is not None else None
                if value and value.strip():
                    self.out.fact(mac, kind, value.strip())


class Monitor(Job):
    """Watches who is online: sweeps every minute and listens to announcements in between."""

    def run(self):
        self.hosts()
        raw = net.can_sniff()
        observer = self.observer()
        if not raw:
            self.watch(observer)
            return
        sock, finished = net.open_capture(self.iface, net.filter_announcements()), threading.Event()
        listener = threading.Thread(target=self.capture, args=(sock, observer, finished.is_set), daemon=True)
        listener.start()
        try:
            self.watch(observer, sock, listener)
        finally:
            finished.set()
            listener.join(3)
            sock.close()

    def watch(self, observer, sock=None, listener=None):
        while not self.stop.is_set():
            started = time.time()
            current = net.find_interface(self.iface.name)
            if (current.ip, current.cidr) != (self.iface.ip, self.iface.cidr):
                raise RuntimeError("The interface changed address")  # the backend starts a new monitor
            observer.seen(self.iface.mac, self.iface.ip)
            self.arp_sweep(sock) if sock else self.arp_nudge(observer)
            if listener and not listener.is_alive():
                # Without anyone to hear the answers, every device would seem to have left.
                raise RuntimeError("Listening for answers stopped")
            if not self.stop.is_set():
                self.out.swept(self.iface.cidr)
            self.stop.wait(max(SWEEP_INTERVAL - (time.time() - started), 5))


class Sniff(Job):
    def run(self):
        target, own = self.params.get("target"), self.params.get("includeOwn")
        program = net.filter_only(target) if target else None if own else net.filter_not_mine(self.iface.mac)
        sock = net.open_capture(self.iface, program, promiscuous=True)
        end = time.time() + self.params["minutes"] * 60
        try:
            observer = self.observer(names=self.params.get("names", False))
            self.out.progress("Capturing")
            total = self.capture(sock, observer, lambda: time.time() > end, live=True)
            self.out.progress(f"Captured {total} packets")
        finally:
            sock.close()


class NetFlow(Job):
    """Receives connection records from the router."""

    def run(self):
        port, router = self.params["port"], self.iface.gateway
        if not router:
            raise RuntimeError("This network has no router")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            s.settimeout(1)
            while not self.stop.is_set():
                try:
                    s.bind((self.iface.ip, port))
                    break
                except OSError as e:
                    self.out.progress(f"Can't listen on UDP port {port}: {e.strerror}")
                    self.stop.wait(30)
            self.receive(s, router, port)

    def receive(self, s, router, port):
        decoder, flows, records, note = Decoder(), Flows(self.out), 0, None
        self.out.progress(f"Waiting for {router} to send to UDP port {port}")
        next_look = 0
        while not self.stop.is_set():
            if time.time() > next_look:
                next_look = time.time() + 5
                current = net.find_interface(self.iface.name)
                if (current.ip, current.gateway) != (self.iface.ip, router):
                    raise RuntimeError("The interface changed address")  # the backend starts a new one
                if records:
                    self.out.stats(flows=records)
            try:
                data, (sender, _) = s.recvfrom(65535)
            except TimeoutError:
                continue
            if sender != router:
                message = f"Ignoring data from {sender}, only {router} is trusted"
            else:
                try:
                    records += sum(flows.add(r) for r in decoder.decode(data))
                    message = (
                        f"Receiving from {router}"
                        if records
                        else f"{router} is sending, waiting for its first complete records"
                    )
                except (ValueError, IndexError, struct.error) as e:
                    message = f"Can't read what {router} sends: {e}"
            if message != note and (sender == router or not records):
                note = message
                self.out.progress(message)


class PortScan(Job):
    def run(self):
        self.target = self.params["target"]
        if not ipaddress.ip_address(self.target).is_private:
            raise RuntimeError("Only private addresses can be scanned")
        asyncio.run(self.scan())

    def find_mac(self):
        if self.target == self.iface.ip:
            return self.iface.mac
        for _ in range(3):
            mac = net.arp_table(self.iface).get(self.target)
            if mac:
                return mac
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.sendto(b"", (self.target, 9))
            self.stop.wait(1)
        raise RuntimeError(f"{self.target} does not answer on {self.iface.name}")

    async def scan(self):
        self.mac = self.find_mac()
        self.out.seen(self.mac, self.target, self.iface.cidr)
        ports = COMMON_PORTS if self.params["ports"] == "common" else range(1, 65536)
        found, done, limit = [], 0, asyncio.Semaphore(200)

        async def check(port):
            nonlocal done
            async with limit:
                if self.stop.is_set():
                    return
                try:
                    _, writer = await asyncio.wait_for(asyncio.open_connection(self.target, port), 1.5)
                    writer.close()
                    found.append(port)
                    self.out.fact(self.mac, "tcp_port", str(port))
                except (OSError, TimeoutError):
                    pass
                done += 1
                if done % 500 == 0:
                    self.out.progress(f"Checked {done} of {len(ports)} ports, {len(found)} open")

        for start in range(0, len(ports), 2000):
            await asyncio.gather(*(check(p) for p in ports[start : start + 2000]))
        for port in sorted(found):
            if self.stop.is_set():
                return
            self.out.progress(f"Looking at port {port}")
            await asyncio.to_thread(self.inspect, port)
        self.out.progress(
            f"{len(found)} open port{'' if len(found) == 1 else 's'}"
            + (f": {', '.join(map(str, sorted(found)))}" if found else "")
        )

    def inspect(self, port):
        """Reads what a service says about itself. Sends at most a plain GET /."""
        if port in TLS_PORTS:
            name = self._certificate_name(port)
            if name:
                self.out.fact(self.mac, "tls_name", f"{port}: {name}")
        if port in WEB_PORTS:
            self._web(port)
        elif port not in TLS_PORTS and port != 9100:  # anything sent to 9100 may be printed
            try:
                with socket.create_connection((self.target, port), 2) as s:
                    s.settimeout(2)
                    banner = s.recv(200).decode("utf-8", "replace").strip()
                    if banner and banner.isprintable():
                        self.out.fact(self.mac, "banner", f"{port}: {banner}")
            except OSError:
                pass

    def _context(self):
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # only reading its label
        return context

    def _certificate_name(self, port):
        try:
            with socket.create_connection((self.target, port), 3) as s, self._context().wrap_socket(s) as tls:
                der = tls.getpeercert(True) or b""
        except (OSError, ValueError):
            return None
        # Common names in the certificate, each preceded by its length. The subject's comes after the issuer's.
        names = list(re.finditer(rb"\x06\x03\x55\x04\x03[\x0c\x13\x16](.)", der, re.S))
        if not names:
            return None
        start, length = names[-1].end(), names[-1][1][0]
        return der[start : start + length].decode("utf-8", "replace")

    def _web(self, port):
        secure = port in TLS_PORTS
        try:
            connection = (
                http.client.HTTPSConnection(self.target, port, timeout=3, context=self._context())
                if secure
                else http.client.HTTPConnection(self.target, port, timeout=3)
            )
            connection.request("GET", "/")
            response = connection.getresponse()
            body = response.read(50_000).decode("utf-8", "replace")
            connection.close()
        except (OSError, http.client.HTTPException, ValueError):
            return
        server = response.getheader("Server")
        title = re.search(r"<title[^>]*>([^<]{1,200})", body, re.I)
        self.out.fact(
            self.mac,
            "http",
            f"{port}: status {response.status}, {response.getheader('Content-Type') or 'no content type'}",
        )
        if server:
            self.out.fact(self.mac, "http_server", f"{port}: {server}")
        if title and title.group(1).strip():
            self.out.fact(self.mac, "http_title", f"{port}: {title.group(1).strip()}")


JOBS = {"discover": Discover, "portscan": PortScan, "sniff": Sniff, "monitor": Monitor, "netflow": NetFlow}
