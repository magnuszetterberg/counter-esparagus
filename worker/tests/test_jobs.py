import ipaddress
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from counter_worker import jobs

from .test_parse import ME, Recorder


def iface(ip="192.168.1.2"):
    network = ipaddress.ip_network("192.168.1.0/29")
    return SimpleNamespace(
        name="eth0",
        ip=ip,
        mac=ME,
        gateway="192.168.1.1",
        network=network,
        cidr=str(network),
        contains=lambda address: ipaddress.ip_address(address) in network,
    )


class Socket:
    """A capture on which nothing ever arrives."""

    def __init__(self, error=TimeoutError):
        self.error, self.closed = error, False

    def recvfrom(self, _):
        threading.Event().wait(0.01)
        raise self.error

    def send(self, _):
        pass

    def close(self):
        self.closed = True


class MonitorTest(unittest.TestCase):
    def run_monitor(self, sock, interfaces, stop=None):
        out = Recorder()
        out.swept = mock.Mock()
        with (
            mock.patch.object(jobs.net, "find_interface", side_effect=interfaces),
            mock.patch.object(jobs.net, "can_sniff", return_value=True),
            mock.patch.object(jobs.net, "open_capture", return_value=sock),
            mock.patch.object(jobs.net, "dropped_packets", return_value=0),
        ):
            try:
                jobs.Monitor({"iface": "eth0"}, out, ("127.0.0.1", 4000), stop or threading.Event()).run()
            finally:
                self.assertTrue(sock.closed)
                self.assertFalse([t for t in threading.enumerate() if "capture" in t.name])
        return out

    def test_a_changed_address_ends_the_job_and_its_listener(self):
        with self.assertRaisesRegex(RuntimeError, "changed address"):
            self.run_monitor(Socket(), [iface(), iface("192.168.1.3")])

    def test_a_sweep_that_nobody_listened_to_does_not_count(self):
        sock = Socket(OSError("Network is down"))
        threading.excepthook, original = lambda _: None, threading.excepthook
        self.addCleanup(setattr, threading, "excepthook", original)
        with self.assertRaisesRegex(RuntimeError, "Listening for answers stopped"):
            self.run_monitor(sock, [iface(), iface()])

    def test_a_stop_that_comes_before_the_start_is_respected(self):
        stop = threading.Event()
        stop.set()
        self.run_monitor(Socket(), [iface()], stop).swept.assert_not_called()


if __name__ == "__main__":
    unittest.main()
