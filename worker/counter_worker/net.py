"""Linux network facts, read without external tools."""

import ctypes
import fcntl
import ipaddress
import socket
import struct

SIOCGIFADDR, SIOCGIFNETMASK = 0x8915, 0x891B
ETH_P_ALL, ETH_P_ARP = 0x0003, 0x0806
SOL_PACKET, PACKET_ADD_MEMBERSHIP, PACKET_STATISTICS, PACKET_MR_PROMISC = 263, 1, 6, 1
SO_ATTACH_FILTER = 26
PACKET_OUTGOING = 4  # marks captured frames that this computer sent
SKIP_PREFIXES = ("docker", "br-", "veth", "virbr")


class Iface:
    def __init__(self, name, mac, ip, netmask, is_default, gateway):
        self.name, self.mac, self.ip, self.is_default, self.gateway = name, mac, ip, is_default, gateway
        self.network = ipaddress.ip_network(f"{ip}/{netmask}", strict=False)
        self.index = socket.if_nametoindex(name)

    @property
    def cidr(self):
        return str(self.network)

    def contains(self, ip):
        """True for addresses of hosts on this network (not its broadcast address)."""
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return address in self.network and address not in (self.network.network_address, self.network.broadcast_address)

    def describe(self):
        return {
            "name": self.name,
            "mac": self.mac,
            "ip": self.ip,
            "cidr": self.cidr,
            "hosts": max(self.network.num_addresses - 2, 0),
            "isDefault": self.is_default,
            "gateway": self.gateway,
        }


def _ioctl_ip(sock, request, name):
    packed = fcntl.ioctl(sock.fileno(), request, struct.pack("256s", name.encode()[:15]))
    return socket.inet_ntoa(packed[20:24])


def _gateways():
    """Interface name -> gateway of its default route, best metric first."""
    routes = []
    with open("/proc/net/route") as f:
        for line in f.readlines()[1:]:
            p = line.split()
            if p[1] == "00000000" and int(p[3], 16) & 2:
                routes.append((int(p[6]), p[0], socket.inet_ntoa(struct.pack("<L", int(p[2], 16)))))
    routes.sort()
    return routes


def interfaces():
    """Ethernet-like interfaces that are up and have an IPv4 address."""
    result, routes = [], _gateways()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _, name in socket.if_nameindex():
            if name == "lo" or name.startswith(SKIP_PREFIXES):
                continue
            try:
                with open(f"/sys/class/net/{name}/address") as f:
                    mac = f.read().strip()
                ip, mask = _ioctl_ip(s, SIOCGIFADDR, name), _ioctl_ip(s, SIOCGIFNETMASK, name)
            except OSError:
                continue
            if len(mac) != 17 or mac == "00:00:00:00:00:00":
                continue
            gateway = next((g for _, n, g in routes if n == name), None)
            result.append(Iface(name, mac, ip, mask, bool(routes) and routes[0][1] == name, gateway))
    return result


def find_interface(name):
    iface = next((i for i in interfaces() if i.name == name), None)
    if not iface:
        raise RuntimeError(f"Interface {name} is down or has no IPv4 address")
    return iface


def can_sniff():
    try:
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP)).close()
        return True
    except PermissionError:
        return False


def arp_table(iface):
    """The kernel's own list of neighbours: ip -> mac."""
    table = {}
    with open("/proc/net/arp") as f:
        for line in f.readlines()[1:]:
            p = line.split()
            if len(p) >= 6 and p[5] == iface.name and int(p[2], 16) & 2 and p[3] != "00:00:00:00:00:00":
                table[p[0]] = p[3].lower()
    return table


# ---- packet sockets -----------------------------------------------------


def _stmt(code, k, jt=0, jf=0):
    return struct.pack("HBBI", code, jt, jf, k)


LD_W, LD_H, LD_B, JEQ, JSET, RET = 0x20, 0x28, 0x30, 0x15, 0x45, 0x06


def filter_announcements():
    """Kernel filter: keep broadcast, multicast and ARP. Drops everything else cheaply."""
    return [
        _stmt(LD_B, 0),
        _stmt(JSET, 1, 2, 0),  # group bit of the destination -> keep
        _stmt(LD_H, 12),
        _stmt(JEQ, ETH_P_ARP, 0, 1),
        _stmt(RET, 65535),
        _stmt(RET, 0),
    ]


def filter_not_mine(mac):
    """Kernel filter: drop frames sent by or addressed to this computer."""
    raw = bytes.fromhex(mac.replace(":", ""))
    head, tail = struct.unpack("!IH", raw)
    return [
        _stmt(LD_W, 6),
        _stmt(JEQ, head, 0, 2),
        _stmt(LD_H, 10),
        _stmt(JEQ, tail, 5, 0),  # source is me -> drop
        _stmt(LD_W, 0),
        _stmt(JEQ, head, 0, 2),
        _stmt(LD_H, 4),
        _stmt(JEQ, tail, 1, 0),  # destination is me -> drop
        _stmt(RET, 65535),
        _stmt(RET, 0),
    ]


def filter_only(mac):
    """Kernel filter: keep only frames sent by or addressed to one device."""
    head, tail = struct.unpack("!IH", bytes.fromhex(mac.replace(":", "")))
    return [
        _stmt(LD_W, 6),
        _stmt(JEQ, head, 0, 2),
        _stmt(LD_H, 10),
        _stmt(JEQ, tail, 4, 0),  # source is the device -> keep
        _stmt(LD_W, 0),
        _stmt(JEQ, head, 0, 3),
        _stmt(LD_H, 4),
        _stmt(JEQ, tail, 0, 1),  # destination is the device -> keep
        _stmt(RET, 65535),
        _stmt(RET, 0),
    ]


def open_capture(iface, program=None, promiscuous=False):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)  # protocol 0: nothing arrives until bind
    if program:
        code = ctypes.create_string_buffer(b"".join(program))
        fprog = struct.pack("HL", len(program), ctypes.addressof(code))
        s.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    if promiscuous:
        s.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, struct.pack("IHH8s", iface.index, PACKET_MR_PROMISC, 0, b""))
    s.bind((iface.name, ETH_P_ALL))
    s.settimeout(0.5)
    return s


def dropped_packets(sock):
    """Packets lost since the last call because we could not keep up."""
    _, drops = struct.unpack("II", sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
    return drops
