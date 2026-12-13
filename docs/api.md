# The API

The backend speaks JSON over HTTP. Two kinds of programs use it:

- **Workers** send in what they find out, under `/worker`. See [Writing a worker](#writing-a-worker).
- **Everything else**, like the web pages, reads and changes what is stored, under `/api`. See
  [Reading and changing data](#reading-and-changing-data).

To change how the app itself works, see [extending.md](extending.md).

## Basics

**Address.** `http://127.0.0.1:4000`, unless `.env` says otherwise. Only programs on the same computer can reach it. Set
`BACKEND_HOST=0.0.0.0` to open it to your network, but the connection is not encrypted, so only do that on a network you
trust.

**Tokens.** Every request needs the header `Authorization: Bearer TOKEN`. The tokens are in `.env`:

| Token | Opens |
|---|---|
| `WORKER_TOKEN` | everything under `/worker` |
| `READ_TOKEN` | every `GET` under `/api`, except saved contents of traffic |
| `UI_TOKEN` | everything under `/api`, including changing and deleting |

Give your own programs `READ_TOKEN` if they only need to read. If your `.env` has none, add one of at least 32
characters, for example from `openssl rand -hex 32`, and restart the backend. The web page on port 5173 has no login:
whoever can open it can do everything `UI_TOKEN` can.

**Format.** Requests with a body need `Content-Type: application/json` and can be up to 4 MB. Times are milliseconds
since 1970. MAC addresses are in lower case with colons: `aa:bb:cc:00:00:01`.

**Errors** have a matching status code and say what is wrong: `{"error": "No such device"}`.

| Code | Meaning |
|---|---|
| 400 | something in the request is not right |
| 401 | the token is missing or wrong |
| 403 | the token may only read |
| 404 | it doesn't exist. For workers: say hello first |
| 413, 415 | the body is too large, or not JSON |

**Version.** Every answer has the header `API-Version: 1`. The number goes up when a change would break existing
programs. New fields and addresses can appear without that, so ignore what you don't know.

## Writing a worker

A worker can be written in any language. There are two kinds:

- **A feed** sends in what it knows whenever it likes. This is the easy kind, and the right one for most additions.
  [`examples/lease-names.js`](../examples/lease-names.js) is a complete one.
- **A full worker** also carries out jobs, such as the scans that people start on the web page. The one in
  [`worker/`](../worker/counter_worker/) is of this kind.

### Say hello

`POST /worker/hello`, once when the worker starts:

```json
{ "id": "my-worker", "api": 1, "version": "1", "canSniff": false, "interfaces": [] }
```

| Field | |
|---|---|
| `id` | Required. A name that stays the same, up to 64 letters, digits, `.`, `_` and `-` |
| `api` | The API version the worker is made for. If the backend has another one, it answers 400 and says so |
| `version` | The worker's own version, shown to people |
| `interfaces` | The networks it can work on, see [Full workers](#full-workers). Leave it empty for a feed |
| `canSniff` | Whether it may capture packets |
| `netflowPort` | The UDP port where it can receive a router's records, if any |
| `running` | Ids of jobs it is still working on. Any other job it had is marked as failed |

### Open a feed

`POST /worker/:id/feed` with `{"source": "lease names"}`. The source is what the Workers page calls it. The answer is the
id of a job, `{"id": "6f1c…"}`, to put in every report.

A feed that sends nothing for 45 seconds is considered gone. Send a report at least every 30 seconds, even an empty one.

### Report

`POST /worker/:id/report`. Only `jobId` is required:

```json
{
	"jobId": "6f1c…",
	"seen": [{ "mac": "aa:bb:cc:00:00:01", "ip": "192.168.1.9", "network": "192.168.1.0/24" }],
	"facts": [{ "mac": "aa:bb:cc:00:00:01", "kind": "hostname", "value": "printer" }]
}
```

The answer:

```json
{ "ok": true, "stop": false, "ignored": [{ "reason": "facts: value is empty", "count": 2 }] }
```

- **`ignored`** says what was left out and why. Look at it while you write a worker: the rest of the report is still used,
  so mistakes don't show up as errors. It lists at most 20 different reasons.
- **`stop`** is true when the job should end, for example because somebody pressed Stop. Finish with a report that has a
  `status`.

| Field | At most | |
|---|---|---|
| `seen` | 2000 | Devices that are **online right now**. Adds them if they are new. `ip` must be a private IPv4 address |
| `facts` | 5000 | What you know about a device, see below |
| `flows` | 5000 | Connections, see below |
| `findings` | 200 | Alerts, see below |
| `names` | 1000 | Names of internet addresses: `{"ip": "8.8.8.8", "name": "dns.google"}` |
| `payloads` | 100 | Samples of unencrypted contents: `mac`, `peer`, `proto`, `port`, `sent` (true or false), `size`, and `data` in base64, up to 2048 bytes |
| `packets` | 500 | For the Live traffic page, not stored: `ts`, `proto`, `src`, `dst`, `srcMac`, `dstMac`, `size`, `info` |
| `swept` | | A network, such as `192.168.1.0/24`, of which **every** address was just checked |
| `progress` | | A short text for the Workers page |
| `stats` | 10 | Numbers about the job, such as `{"packets": 120}` |
| `status` | | `done`, `failed` or `stopped`, when the job ends. Explain a failure in `error` |

Facts, flows, findings and payloads must be about devices that are already known. Put a new device in `seen`, but only if
you know it is online: being seen is what the online history is made of. `swept` decides whether a silent device is
*offline* or *unknown*, so leave it out unless you really checked every address.

**Facts** are kept as the latest 300 values of each `kind`. A kind is up to 32 of `a-z`, `0-9` and `_`. You can make up your
own, and they appear on the device's page. These ones also help to name and identify the device:

| Kind | Example |
|---|---|
| `hostname`, `mdns_name`, `upnp_name` | `Living room TV`. The last one has precedence |
| `mdns_make`, `upnp_make`, `mdns_model`, `upnp_model` | `Samsung`, `QE55` |
| `mdns_service`, `ssdp_server`, `ssdp_type` | `_ipp._tcp` |
| `tcp_port` | `443`, an open port |
| `dhcp_vendor` | `android-dhcp-16` |
| `dns_query`, `tls_sni` | `example.com`, a server it contacts |
| `role` | `gateway` for the router, `worker` for a computer that runs a worker |

**Flows** say who exchanged data with whom since your last report. Amounts are added to what is already stored.

```json
{
	"mac": "aa:bb:cc:00:00:01", "peer": "8.8.8.8", "proto": "TCP", "port": 443, "side": "peer", "tls": true,
	"sentPackets": 12, "sentBytes": 3400, "receivedPackets": 20, "receivedBytes": 51000
}
```

Use `ip` instead of `mac` if you only know the device's address. `port` is the port of the service. `side` is `peer` when
the device contacts a service elsewhere, and `self` when others contact a service on the device. Flows appear on the Globe
and the device's page, and the [alert rules](extending.md#an-alert-rule) look at them. The Data use page only counts what
the router reports.

**Findings** become alerts:

```json
{
	"mac": "aa:bb:cc:00:00:01", "kind": "low_battery", "severity": "low", "key": "battery",
	"summary": "Battery is almost empty", "detail": "It reported 4%."
}
```

`severity` is `high`, `medium` or `low`. Low ones are listed under "Good to know". A finding with the same `mac`, `kind` and
`key` as an earlier one updates it, and stays dismissed if somebody dismissed it. `kind` is up to 32 of `a-z` and `_`.
Optional: `peer`, `port`, and `payload` with the data it is about, in base64.

### Full workers

A worker that lists `interfaces` in its hello gets jobs:

```json
{
	"name": "eth0", "mac": "aa:bb:cc:00:00:10", "ip": "192.168.1.10", "cidr": "192.168.1.0/24",
	"hosts": 254, "isDefault": true, "gateway": "192.168.1.1"
}
```

`GET /worker/:id/jobs` waits up to 20 seconds for something to do, so allow at least 30 seconds before you give up, and ask
again straight after each answer. Say what you are doing with `?running=ID,ID&stopping=ID,ID`. The answer:

```json
{ "jobs": [{ "id": "6f1c…", "type": "discover", "params": { "iface": "eth0" } }], "stop": ["9a20…"] }
```

- `running` must list the jobs you are working on. A job that is missing is marked as failed after 30 seconds.
- `stopping` lists those from `stop` that you are already ending, so you aren't told again.
- A worker counts as offline when it has asked or reported nothing for 45 seconds.

| Type | Params | Task |
|---|---|---|
| `monitor` | `iface` | Runs until stopped. Check every address about once a minute, and report `seen` and `swept` |
| `netflow` | `iface`, `port` | Runs until stopped. Receive the router's connection records, and report `flows` |
| `discover` | `iface` | Find devices and what they say about themselves |
| `portscan` | `iface`, `target` (IP address), `ports` (`common` or `all`) | Report open ports as `tcp_port` facts |
| `sniff` | `iface`, `minutes`, `names`, `includeOwn`, and optionally `target` (MAC address) with `payloads` | Capture packets. Only report server names if `names` is true, and contents if `payloads` is true |

The backend starts `monitor` for the interface with `isDefault`, and `netflow` if there is a `netflowPort` and a
`gateway`. If you end them as failed, they are started again within 15 seconds. People can turn off `monitor` on the
Workers page. End any other type that you can't do with `"status": "failed"` and an `error`.

## Reading and changing data

For example, the names of all devices that are online:

```sh
curl -s -H "Authorization: Bearer $READ_TOKEN" http://127.0.0.1:4000/api/devices |
  jq -r '.devices[] | select(.status == "online") | .name'
```

The exact fields of every answer are in [`frontend/src/lib/api.ts`](../frontend/src/lib/api.ts). The name in the last
column is the type in that file.

### Devices

| Request | Answer | Type |
|---|---|---|
| `GET /api/devices` | All devices with their last 24 hours online, and when the network was monitored | `DeviceList` |
| `GET /api/devices/:mac` | One device with all its facts, time online, and its 200 largest connections | `DeviceDetail` |
| `PATCH /api/devices/:mac` | Sets `label`, `type`, `make`, `model` or `notes`. `null` goes back to the automatic value | `DeviceDetail` |
| `DELETE /api/devices/:mac` | Forgets the device and its history | |
| `GET /api/devices/:mac/payloads` | Saved contents of its traffic. Not with `READ_TOKEN` | `Payload[]` |
| `DELETE /api/devices/:mac/payloads` | Deletes those contents | |
| `GET /api/history` | The last 300 times a device came or went | `HistoryEvent[]` |

`status` is `online`, `offline` or `unknown`. Unknown means that nobody was watching.

### Alerts

| Request | Answer | Type |
|---|---|---|
| `GET /api/findings` | Alerts, the open and most serious ones first, at most 300. `?mac=` limits it to one device. `payload` is always empty with `READ_TOKEN` | `Finding[]` |
| `GET /api/findings/:id/connections` | The internet connections an alert is about | `FindingContact[]` |
| `PATCH /api/findings/:id` | `{"dismissed": true}` dismisses it, `false` brings it back | |
| `GET /api/watch` | What the alerts are based on, and how old the threat lists are | `Watch` |

### Traffic

| Request | Answer | Type |
|---|---|---|
| `GET /api/destinations` | Internet addresses per device, with place and owner. `?hours=24` leaves out those not used lately. Amounts are totals since the address was first seen | `Destinations` |
| `GET /api/traffic` | Data use per device. `?edges=` takes 2 to 500 increasing times, separated by commas. You get one amount for each stretch between two of them | `Traffic` |
| `GET /api/traffic/:mac` | Data use of one device per address, between `?from=` and `&to=` | `UsagePeer[]` |
| `GET /api/packets` | The last 300 captured packets | `Packet[]` |

Data use is stored in steps of ten minutes, so use times that are whole multiples of that.

### Workers and jobs

| Request | Answer | Type |
|---|---|---|
| `GET /api/workers` | All workers and the latest 50 jobs | `{workers: Worker[], jobs: Job[]}` |
| `POST /api/workers/:id/jobs` | Starts a job: `{"type": "discover", "params": {"iface": "eth0"}}`. The types are listed under [Full workers](#full-workers), except `monitor` and `netflow` | `Job` |
| `POST /api/jobs/:id/stop` | Stops a job. Send `{}` as the body | `Job` |
| `PUT /api/workers/:id/monitors/:iface` | `{"enabled": true}` watches who is online on that network | |
| `DELETE /api/workers/:id` | Removes a worker that is offline | |

### Following changes

`GET /api/events` is a stream of [server-sent events](https://developer.mozilla.org/en-US/docs/Web/API/Server-sent_events),
so you don't have to keep asking:

| Event | Data |
|---|---|
| `hello` | `{}`, once at the start |
| `changed` | `"devices"`, `"jobs"` or `"workers"`: fetch those again. `devices` includes alerts and traffic |
| `packets` | captured packets, as in `GET /api/packets` |
| `ping` | `{}`, every 15 seconds when it is quiet |

`GET /api` answers `{"version": 1, "readOnly": true}`, which is an easy way to check your token.
