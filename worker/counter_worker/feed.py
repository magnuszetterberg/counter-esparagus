"""Reads a tcpdump stream from standard input, so traffic seen elsewhere on the network ends up in the app.

ssh user@access-point "tcpdump -i br0 -U -s 1500 -w - ether host aa:bb:cc:dd:ee:ff" | npm run -s feed
"""

import argparse
import os
import re
import socket
import struct
import sys
import threading
import time

from . import API_VERSION, VERSION, net
from .client import Api, Reporter
from .detect import Detector
from .observe import Connections, Observer
from .parse import PARSE_ERRORS, parse_frame

MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6),
    b"\xa1\xb2\xc3\xd4": (">", 1e6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9),
    b"\xa1\xb2\x3c\x4d": (">", 1e9),
}


def read_pcap(stream):
    """Yields (time, original size, bytes) for each packet."""
    header = stream.read(24)
    if not header:
        raise RuntimeError("No packets arrived. Did tcpdump start?")
    if header[:4] == b"\x0a\x0d\x0d\x0a":
        raise RuntimeError("This is the pcapng format. Save it as plain pcap instead.")
    if len(header) < 24 or header[:4] not in MAGIC:
        raise RuntimeError('The input is not a tcpdump capture. Did you add "-w -"?')
    order, fraction = MAGIC[header[:4]]
    if struct.unpack(order + "I", header[20:24])[0] & 0xFFFF != 1:
        raise RuntimeError('Capture on a bridge or Ethernet interface such as br0, not "any".')
    while len(record := stream.read(16)) == 16:
        seconds, part, size, original = struct.unpack(order + "IIII", record)
        if size > 262_144:
            raise RuntimeError("The capture is damaged.")
        data = stream.read(size)
        if len(data) < size:
            return
        yield seconds + part / fraction, original, data


def consume(stream, iface, out, names=True, payloads=False):
    """Feeds every packet through the same analysis as a local capture. Returns how many there were."""
    observer, connections, total, shown = Observer(iface, out, names=names), Connections(iface, out), 0, 0
    detector = Detector(iface, observer, out, payloads=payloads)
    live_seen = out.seen
    for when, size, data in read_pcap(stream):
        # An old recording says nothing about who is online now.
        out.seen = live_seen if abs(time.time() - when) < 120 else (lambda *_: None)
        total += 1
        try:
            f = parse_frame(data)
        except PARSE_ERRORS:
            continue
        f.size = size
        detector.check(f)
        info = observer.frame(f)
        connections.gateway_mac = observer.ip_to_mac.get(iface.gateway)
        connections.add(f)
        out.packet(f, info)
        if time.time() - shown > 1:
            shown = time.time()
            out.stats(packets=total)
            if out.stop or out.failed:
                break
    out.stats(packets=total)
    return total


def main():
    parser = argparse.ArgumentParser(prog="npm run feed --", description="Send a tcpdump stream to Counter-Esparagus.")
    parser.add_argument("--source", default="feed", help="what to call it in the app")
    parser.add_argument("--no-names", action="store_true", help="don't record the server names that devices look up")
    parser.add_argument(
        "--payloads",
        action="store_true",
        help="keep samples of unencrypted contents; use it with a capture of one device",
    )
    options = parser.parse_args()
    if sys.stdin.isatty():
        sys.exit('Pipe the output of tcpdump into this command. See "Seeing where a device sends data" in README.md.')
    iface = next((i for i in net.interfaces() if i.is_default), None)
    if not iface:
        sys.exit("This computer has no default network interface.")
    api = Api(
        os.environ["BACKEND_URL"],
        os.environ["WORKER_TOKEN"],
        "feed-" + re.sub(r"[^\w.\-]", "-", socket.gethostname())[:50],
    )

    finished, status, error = threading.Event(), "done", None
    try:
        api.call(
            "POST",
            "/worker/hello",
            {"id": api.id, "api": API_VERSION, "version": VERSION, "canSniff": False, "interfaces": []},
        )
        out = Reporter(api, api.call("POST", f"/worker/{api.id}/feed", {"source": options.source})["id"])
    except OSError as e:
        sys.exit(f"Cannot reach the backend at {api.url}: {e}")

    def pump():
        while not finished.wait(1):
            out.flush(keepalive=True)

    threading.Thread(target=pump, daemon=True).start()
    print("Waiting for packets. Press Ctrl+C to stop.", file=sys.stderr)
    try:
        total = consume(sys.stdin.buffer, iface, out, names=not options.no_names, payloads=options.payloads)
        out.progress(f"Received {total} packets")
        status = "stopped" if out.stop else "done"
        print(f"Received {total} packets.", file=sys.stderr)
    except KeyboardInterrupt:
        status = "stopped"
    except RuntimeError as e:
        status, error = "failed", str(e)
        print(e, file=sys.stderr)
    finally:
        finished.set()
        out.flush(status=status, **({"error": error} if error else {}))
    sys.exit(1 if error else 0)


if __name__ == "__main__":
    main()
