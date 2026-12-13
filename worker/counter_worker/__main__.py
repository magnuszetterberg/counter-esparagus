import os
import re
import signal
import socket
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse

from . import API_VERSION, VERSION, net
from .client import Api, Reporter
from .jobs import JOBS

NETFLOW_PORT = int(os.environ.get("NETFLOW_PORT") or 2055)


class Worker:
    def __init__(self, api, backend):
        self.api, self.backend = api, backend
        self.running = {}  # job id -> the event that stops it
        self.stopping = set()

    def hello(self):
        self.interfaces = [i.describe() for i in net.interfaces()]
        self.api.call(
            "POST",
            "/worker/hello",
            {
                "id": self.api.id,
                "api": API_VERSION,
                "version": VERSION,
                "canSniff": net.can_sniff(),
                "netflowPort": NETFLOW_PORT,
                "interfaces": self.interfaces,
                "running": list(self.running),
            },
        )

    def run_job(self, spec, stop):
        reporter = Reporter(self.api, spec["id"])
        finished = threading.Event()

        def pump():
            while not finished.wait(1):
                reporter.flush()
                if reporter.failed:
                    stop.set()

        status, error, sender = "done", None, None
        try:
            job = JOBS[spec["type"]](spec["params"], reporter, self.backend, stop)
            sender = threading.Thread(target=pump, daemon=True)
            sender.start()
            print(f"Started {spec['type']} {spec['params']}", flush=True)
            job.run()
            if stop.is_set():
                status = "stopped"
        except Exception as e:
            status, error = "failed", str(e) or type(e).__name__
            if not isinstance(e, (RuntimeError, OSError)):
                traceback.print_exc()
        finally:
            finished.set()
            if sender:
                sender.join(20)
            reporter.flush(status=status, **({"error": error} if error else {}))
            self.running.pop(spec["id"], None)
            self.stopping.discard(spec["id"])
            print(f"{spec['type']} {status}{': ' + error if error else ''}", flush=True)

    def loop(self):
        greeted, complaint = False, None
        while True:
            try:
                if not greeted:
                    self.hello()
                    greeted = True
                    complaint = None
                    print(f"Connected to {self.api.url} as {self.api.id}", flush=True)
                query = urllib.parse.urlencode(
                    {"running": ",".join(list(self.running)), "stopping": ",".join(list(self.stopping))}
                )
                work = self.api.call("GET", f"/worker/{self.api.id}/jobs?{query}", timeout=40)
                for job_id in work["stop"]:
                    if job_id in self.running:
                        self.stopping.add(job_id)
                        self.running[job_id].set()
                for spec in work["jobs"]:
                    stop = self.running[spec["id"]] = threading.Event()
                    threading.Thread(target=self.run_job, args=(spec, stop), daemon=True).start()
                if [i.describe() for i in net.interfaces()] != self.interfaces:
                    greeted = False
            except (OSError, ValueError) as e:
                if isinstance(e, urllib.error.HTTPError) and e.code == 401:
                    sys.exit("The backend rejected WORKER_TOKEN.")
                if isinstance(e, urllib.error.HTTPError) and e.code == 404:
                    greeted = False
                if str(e) != complaint:
                    complaint = str(e)
                    print(f"Backend unavailable ({e}), retrying", flush=True)
                time.sleep(3)


def main():
    url, token = os.environ.get("BACKEND_URL", "http://127.0.0.1:4000"), os.environ.get("WORKER_TOKEN")
    if not token:
        sys.exit("WORKER_TOKEN is not set.")
    worker_id = re.sub(r"[^\w.\-]", "-", os.environ.get("WORKER_ID") or socket.gethostname())[:64]
    parts = urllib.parse.urlsplit(url)
    try:
        backend = (socket.gethostbyname(parts.hostname), parts.port or 80)
    except OSError as e:
        sys.exit(f"Cannot resolve {parts.hostname}: {e}")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        Worker(Api(url, token, worker_id), backend).loop()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
