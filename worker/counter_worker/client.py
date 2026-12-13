"""Talks to the backend over plain HTTP with the standard library."""

import base64
import contextlib
import http.client
import json
import threading
import time
import urllib.error
import urllib.request

FACT_REPEAT = 60  # seconds before the same fact is worth sending again
SEEN_REPEAT = 15
MAX_PACKETS = 60  # per report; the live view is a sample, the totals are not


class Api:
    def __init__(self, url, token, worker_id):
        self.url, self.token, self.id = url.rstrip("/"), token, worker_id

    def call(self, method, path, body=None, timeout=15):
        request = urllib.request.Request(
            self.url + path,
            method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.load(response)
        except urllib.error.HTTPError as e:
            with contextlib.suppress(OSError, ValueError, AttributeError):
                e.msg = json.load(e).get("error", e.msg)  # says more than "Bad Request"
            raise
        except (http.client.HTTPException, ValueError) as e:
            raise OSError(f"unreadable answer from the backend: {e!r}") from e


class Reporter:
    """Collects findings from one job and sends them about once a second."""

    def __init__(self, api, job_id):
        self.api, self.job_id = api, job_id
        self.lock = threading.Lock()
        self.sent_facts, self.sent_seen = {}, {}
        self.failed = self.stop = False
        self._reset()

    def _reset(self):
        self._seen, self._facts, self._flows, self._packets, self._extra, self._names = {}, [], {}, [], {}, {}
        self._findings, self._payloads = {}, []

    def seen(self, mac, ip, network):
        with self.lock:
            key, now = (mac, ip), time.time()
            if now - self.sent_seen.get(key, 0) >= SEEN_REPEAT:
                self.sent_seen[key] = now
                self._seen[key] = {"mac": mac, "ip": ip, "network": network}

    def fact(self, mac, kind, value):
        with self.lock:
            key, now = (mac, kind, value), time.time()
            if now - self.sent_facts.get(key, 0) >= FACT_REPEAT and len(self._facts) < 4000:
                if len(self.sent_facts) > 20_000:
                    self.sent_facts.clear()
                self.sent_facts[key] = now
                self._facts.append({"mac": mac, "kind": kind, "value": value})

    def flow(self, device, peer, proto, port, side, sent, size, tls, packets=1):
        """`device` is a MAC address, or an IP address if that is all there is to go by."""
        with self.lock:
            key = (device, peer, proto, port, side)
            if key in self._flows or len(self._flows) < 2000:
                entry = self._flows.setdefault(key, [0, 0, 0, 0, False])
                entry[0 if sent else 2] += packets
                entry[1 if sent else 3] += size
                entry[4] = entry[4] or tls

    def name(self, ip, name):
        with self.lock:
            if len(self._names) < 1000:
                self._names[ip] = name

    def finding(self, mac, kind, severity, key, summary, detail, peer=None, port=None, payload=None):
        """Something worth a look. Repeats within a report only count once."""
        with self.lock:
            if len(self._findings) < 200:
                self._findings.setdefault(
                    (mac, kind, key),
                    {
                        "mac": mac,
                        "kind": kind,
                        "severity": severity,
                        "key": key,
                        "summary": summary,
                        "detail": detail,
                        "peer": peer,
                        "port": port,
                        "payload": base64.b64encode(payload).decode() if payload else None,
                    },
                )

    def payload(self, mac, peer, proto, port, sent, data, size):
        with self.lock:
            if len(self._payloads) < 100:
                self._payloads.append(
                    {
                        "mac": mac,
                        "peer": peer,
                        "proto": proto,
                        "port": port,
                        "sent": sent,
                        "size": size,
                        "data": base64.b64encode(data).decode(),
                    }
                )

    def packet(self, f, info):
        if len(self._packets) < MAX_PACKETS:
            with self.lock:
                self._packets.append(
                    {
                        "ts": int(time.time() * 1000),
                        "proto": f.proto,
                        "src": f.src or f.src_mac,
                        "dst": f.dst or f.dst_mac,
                        "srcMac": f.src_mac,
                        "dstMac": f.dst_mac,
                        "size": f.size,
                        "info": info or "",
                    }
                )

    def progress(self, text):
        with self.lock:
            self._extra["progress"] = text

    def stats(self, **values):
        with self.lock:
            self._extra["stats"] = values

    def swept(self, cidr):
        with self.lock:
            self._extra["swept"] = cidr

    def flush(self, keepalive=False, **final):
        with self.lock:
            body = {
                "jobId": self.job_id,
                "seen": list(self._seen.values()),
                "facts": self._facts,
                "packets": self._packets,
                "findings": list(self._findings.values()),
                "payloads": self._payloads,
                "names": [{"ip": ip, "name": name} for ip, name in self._names.items()],
                "flows": [
                    {
                        "mac" if ":" in k[0] else "ip": k[0],
                        "peer": k[1],
                        "proto": k[2],
                        "port": k[3],
                        "side": k[4],
                        "sentPackets": v[0],
                        "sentBytes": v[1],
                        "receivedPackets": v[2],
                        "receivedBytes": v[3],
                        "tls": v[4],
                    }
                    for k, v in self._flows.items()
                ],
                **self._extra,
                **final,
            }
            self._reset()
        if not keepalive and not any(value for key, value in body.items() if key != "jobId"):
            return
        # The final report decides how the job ends, so it gets a few more chances.
        for attempt in range(5 if final else 2):
            try:
                self.stop = self.api.call("POST", f"/worker/{self.api.id}/report", body).get("stop", False)
                return
            except urllib.error.HTTPError as error:
                if error.code == 404:
                    self.failed = True  # the backend no longer knows this job
                    return
                print(f"Report refused: {error}", flush=True)
                return
            except OSError:
                time.sleep(1 + attempt)
        # What was lost must be allowed to be sent again.
        with self.lock:
            self.sent_facts.clear()
            self.sent_seen.clear()
