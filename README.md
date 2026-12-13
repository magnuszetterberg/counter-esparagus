# Counter-Esparagus

Finds and identifies the devices on your LAN, keeps a record of when they come and go, and shows where they send data.

![The globe, with lines from home to the places that devices exchange data with](docs/screenshots/globe.png)

| Devices | Data use | Alerts |
|---|---|---|
| [![List of devices with type, make, address and when they were online](docs/screenshots/devices.png)](docs/screenshots/devices.png) | [![Chart of data sent over a week, and a table per device](docs/screenshots/data-use.png)](docs/screenshots/data-use.png) | [![Three alerts, each with its reason](docs/screenshots/alerts.png)](docs/screenshots/alerts.png) |

The household in these pictures is made up.

```
browser ── frontend/ (SvelteKit) ── backend/ (Node, SQLite) ── worker/ (Python, one or more)
```

- **frontend** shows the pages. It only talks to the backend's API and keeps the API token on the server.
- **backend** stores everything, works out what each device is, and hands jobs to workers.
- **worker** runs on the LAN. It sweeps, port scans and captures packets, then reports back. Workers fetch their jobs, so they need no open
  port, except UDP 2055 if your router sends them its connection records.

## Start

Needs Node 24+, Docker, and the `hwdata` package for vendor names.

```sh
npm install
npm run setup     # creates .env with random tokens and your time zone
npm run geo       # downloads the location database for the globe (130 MB)
npm run dev       # backend and frontend, http://localhost:5173
npm run worker    # builds and starts the worker in Docker
```

Set `HOME_LATITUDE` and `HOME_LONGITUDE` in `.env` to where you live, so the lines on the globe start in the right place.

For everyday use, run `npm run build` once and then `npm start` instead of `npm run dev`.
`npm run worker:stop` stops the worker.

The worker also runs without Docker: `cd worker && sudo --preserve-env=WORKER_TOKEN,BACKEND_URL python3 -m counter_worker`.
Without root it still finds devices, but can't capture packets.

## Online and offline

The worker checks every address once a minute. A device that stays silent for five minutes (`OFFLINE_AFTER`) is
recorded as offline from the moment it was last seen. If monitoring stops, devices become *unknown*, not offline.
Phones may sleep through checks and appear to leave for a while.

The database is `data/network.db`:

| Table | Contains |
|---|---|
| `devices` | addresses, first and last seen, type, make, model, and your own labels and notes |
| `sessions` | one row per stretch online: `online_at`, `offline_at`, and how certain each end is |
| `facts` | every observation: names, services, open ports, DHCP details |
| `connections` | who each device talks to: sent and received totals per address and port |
| `traffic` | bytes sent and received per device and internet address, in steps of ten minutes, for 90 days |
| `peer_names` | server names for those addresses |
| `findings` | alerts, with the data that caused them |
| `payloads` | samples of unencrypted contents from devices you watched |
| `coverage` | when the network was being monitored |

Times are milliseconds since 1970.

Identification rules are in `backend/src/identify.ts`.

## Seeing where a device sends data

A device's page shows where it sends data and which ports it listens on. Listening ports come from a port scan, which
works right away. Seeing where it *sends* data takes more: a network switch only passes a worker broadcasts and its own
traffic, so the packets have to be picked up somewhere they pass by. There are three ways.

**From a UniFi router, for all devices at once.** The router can report every connection (NetFlow, also called IPFIX),
which fills the Globe and Data use pages and each device's page. In the router's Network app, go to Settings, CyberSecure, Traffic
Logging and turn on NetFlow (IPFIX): version 10, this computer's address as collector, port 2055, sampling off. If this
computer has a firewall, let the router reach UDP port 2055. The Globe page shows these steps with your own addresses.
The worker only accepts records from the network's router, for IPv4. `NETFLOW_PORT` in `.env` changes the port.

The records say who talked to whom and how much, not what was said. They cover everyone who uses the network.
Places come from a database on this computer, so no address is sent to a lookup service. Run `npm run geo` again now and
then for a newer edition, and restart the backend.

Traffic that is also captured in one of the two ways below is counted twice.

**From the access point or router, over SSH.** This works for most equipment that runs Linux and has `tcpdump`, such as
UniFi or OpenWrt. Run it in the project folder with the MAC address of the device:

```sh
ssh USER@ACCESS-POINT "tcpdump -i br0 -U -s 1500 -w - ether host aa:bb:cc:dd:ee:ff" | npm run -s feed -- --payloads
```

`br0` is the usual name of the network bridge; `ip link` on the access point lists the others. Your SSH login stays
between you and the access point. Keep the `ether host` part: without it, everyone's traffic is analysed and the names
of the sites they visit are stored. If you do want everything, use `npm run -s feed -- --no-names` instead.
`--payloads` saves samples of unencrypted contents; leave it out if you only want to know where data goes.

**From a mirror port.** Set a switch port to mirror the one the traffic passes through, connect a worker to it, and
press "Watch for 10 minutes" on the device's page.

Names marked "owner of the address" come from a reverse DNS lookup and often name a cloud provider instead of the
service.

### What is stored

| How traffic is captured | Server names | Contents |
|---|---|---|
| Presence monitor | no | no |
| Router records (NetFlow) | no, only addresses | no |
| "Live traffic" page | only if you tick the box | no |
| "Watch for 10 minutes" on one device | yes | start of unencrypted packets |
| `feed` | yes, unless `--no-names` | only with `--payloads` |

Saved contents can include passwords. They stay in `data/network.db`, at most 300 samples per device, and can be deleted
from the device's page.

## Alerts

Alerts come from two places. Each gives the reason and the connections or data behind it.

- **The router's records**, once a minute, for every device: ports that the internet can reach, contact with known
  malicious addresses, behaviour typical of infected devices, unencrypted connections, unusual uploads and new countries.
  The last two compare with the past, so they start after three days. Rules: `backend/src/watch.ts`.
- **Packets the worker sees.** Network sweeps and devices posing as the router are always looked for. Rules about what is
  said, or about devices contacting each other, need a capture. Rules: `worker/counter_worker/detect.py`.

The backend downloads lists of malicious addresses once a day from Spamhaus, abuse.ch and Emerging Threats, and compares
them here. Set `THREAT_LISTS=off` in `.env` to stop that.

An alert is not proof of bad intent, and no alerts does not prove a device is clean. Encrypted data can't be read: you
can see where it goes and how much, but not what it says.

## Workers on other machines

1. Set `BACKEND_HOST=0.0.0.0` in `.env` and restart the backend.
2. Copy `worker/` and `compose.yaml` to the other Linux machine, with a `.env` containing `WORKER_TOKEN` and
   `BACKEND_URL=http://<this machine>:4000`.
3. Run `docker compose up -d --build worker` there.

This traffic, including the token, is not encrypted, so only do it on a network you trust. The web page has no login
and only answers on localhost.

## Extending it

- [docs/api.md](docs/api.md) describes the API, for programs that read the data and workers that send it in.
- [docs/extending.md](docs/extending.md) shows how to add a worker, an identification or alert rule, or a job type.
- [examples/lease-names.js](examples/lease-names.js) is a small worker to copy.

## Privacy

This app records who uses the network, and when. Only run it on a network that is yours, and tell the people who share
it. Everything it records stays in `data/`, which is kept out of Git together with `.env`.

## Working on the code

```sh
npm run check     # formatting and types
npm test          # backend and worker tests
npm run format    # formats everything except the worker
```

The worker uses only Python's standard library. It is formatted with [Ruff](https://docs.astral.sh/ruff/): run
`ruff format` and `ruff check` in `worker/`.

## License

[MIT](LICENSE). The location data and threat lists are downloaded separately and have their own terms. The location data
is [IP geolocation by DB-IP](https://db-ip.com), CC BY 4.0.
