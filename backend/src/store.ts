import { randomUUID } from 'node:crypto';
import type { DatabaseSync, SQLInputValue } from 'node:sqlite';
import { transaction } from './db.ts';
import { identify } from './identify.ts';
import { Ignored } from './ignored.ts';
import { isPrivateMac, vendorOf } from './oui.ts';
import { isPublic } from './peers.ts';
import type { Finding, Iface, JobType, Report } from './types.ts';

/** The monitor sweeps every 60 s; this much silence means it is no longer watching. */
const COVERAGE_GAP_MS = 150_000;
const MAX_FACTS_PER_KIND = 300;
const MAX_FLOWS_PER_DEVICE = 3000;
const TRAFFIC_STEP_MS = 600_000;
const TRAFFIC_KEPT_MS = 90 * 86_400_000;
const MAX_PAYLOADS_PER_DEVICE = 300;
/** Devices people sit at, where logging in to another machine is nothing special. */
export const OPERATED = ['computer', 'phone', 'tablet', 'storage'];
const WORKER_TIMEOUT_MS = 45_000;
const MAX_STRANGERS = 500;
const ACTIVE = `('queued','running','stopping')`;

type Row = Record<string, any>;

/** A device's dealings with one address on one port. */
export interface Contact {
	mac: string;
	type: string | null;
	peer: string;
	proto: string;
	port: number;
	side: 'peer' | 'self';
	sentBytes: number;
	sentPackets: number;
	receivedBytes: number;
	receivedPackets: number;
	firstSeen: number;
	lastSeen: number;
}
const CONTACT = `SELECT c.mac, COALESCE(d.type, d.auto_type) AS type, c.peer, c.proto, c.port, c.side, c.sent_bytes AS sentBytes, c.sent_packets AS sentPackets,
	c.received_bytes AS receivedBytes, c.received_packets AS receivedPackets, c.first_seen AS firstSeen, c.last_seen AS lastSeen FROM connections c JOIN devices d USING (mac)`;

/** The best known name of an address: one seen in use beats one from reverse DNS. */
const bestName = (ip: string, column = 'name') =>
	`(SELECT ${column} FROM peer_names WHERE ip = ${ip} ORDER BY source = 'seen' DESC LIMIT 1)`;

export class Store {
	db: DatabaseSync;
	offlineAfterMs: number;
	now: () => number;
	/** Addresses the router reported traffic for that belong to no known device, and when it last did. */
	#strangers = new Map<string, number>();

	constructor(db: DatabaseSync, offlineAfterMs: number, now: () => number = Date.now) {
		this.db = db;
		this.offlineAfterMs = offlineAfterMs;
		this.now = now;
	}

	#all = (sql: string, ...args: SQLInputValue[]) => this.db.prepare(sql).all(...args) as Row[];
	#get = (sql: string, ...args: SQLInputValue[]) => this.db.prepare(sql).get(...args) as Row | undefined;
	#run = (sql: string, ...args: SQLInputValue[]) => this.db.prepare(sql).run(...args);

	// ---- presence -------------------------------------------------------

	#coverage(network: string | null) {
		return network
			? this.#get('SELECT * FROM coverage WHERE network = ? ORDER BY last_sweep DESC LIMIT 1', network)
			: undefined;
	}

	#isCovered(network: string | null) {
		const c = this.#coverage(network);
		return !!c && this.now() - c.last_sweep <= COVERAGE_GAP_MS;
	}

	#recordSweep(network: string) {
		const now = this.now();
		if (this.#isCovered(network)) {
			this.#run('UPDATE coverage SET last_sweep = ? WHERE id = ?', now, this.#coverage(network)!.id);
		} else {
			this.#run('INSERT INTO coverage (network, started_at, last_sweep) VALUES (?,?,?)', network, now, now);
		}
	}

	#sighting(mac: string, ip: string | undefined, network: string | undefined) {
		const now = this.now();
		const existing = this.#get('SELECT mac, network FROM devices WHERE mac = ?', mac);
		if (!existing) {
			this.#run(
				'INSERT INTO devices (mac, ip, network, vendor, private_mac, first_seen, last_seen) VALUES (?,?,?,?,?,?,?)',
				mac,
				ip ?? null,
				network ?? null,
				vendorOf(mac),
				isPrivateMac(mac) ? 1 : 0,
				now,
				now
			);
		} else {
			this.#run(
				'UPDATE devices SET last_seen = ?, ip = COALESCE(?, ip), network = COALESCE(?, network) WHERE mac = ?',
				now,
				ip ?? null,
				network ?? null,
				mac
			);
		}
		if (!this.#get('SELECT id FROM sessions WHERE mac = ? AND offline_at IS NULL', mac)) {
			const c = this.#coverage(network ?? existing?.network ?? null);
			// Only call it an arrival if earlier sweeps could have seen the device and did not.
			const watching = !!c && now - c.last_sweep <= COVERAGE_GAP_MS && c.last_sweep > c.started_at;
			this.#run(
				'INSERT INTO sessions (mac, online_at, start_reason) VALUES (?,?,?)',
				mac,
				now,
				watching ? 'arrived' : 'monitoring_started'
			);
		}
	}

	/** Closes sessions of devices that went quiet. Returns how many changed. */
	reapSessions(): number {
		const now = this.now();
		const quiet = this.#all(
			`SELECT s.id, s.online_at, d.last_seen, d.network FROM sessions s JOIN devices d USING (mac)
			 WHERE s.offline_at IS NULL AND d.last_seen < ?`,
			now - this.offlineAfterMs
		);
		for (const s of quiet) {
			const c = this.#coverage(s.network);
			// "Left" needs proof: the network was swept without a gap from when it was last seen until now.
			const left = this.#isCovered(s.network) && c!.started_at <= s.last_seen + COVERAGE_GAP_MS;
			this.#run(
				'UPDATE sessions SET offline_at = ?, end_reason = ? WHERE id = ?',
				Math.max(s.last_seen, s.online_at),
				left ? 'left' : 'monitoring_stopped',
				s.id
			);
		}
		return quiet.length;
	}

	// ---- reports from workers -------------------------------------------

	applyReport(workerId: string, report: Report, ignored = new Ignored()) {
		return transaction(this.db, () => {
			const job = this.#get('SELECT * FROM jobs WHERE id = ? AND worker_id = ?', report.jobId, workerId);
			if (!job) return null;
			const now = this.now();
			const touched = new Set<string>();

			for (const s of report.seen ?? []) {
				this.#sighting(s.mac, s.ip, s.network);
				touched.add(s.mac);
			}
			const known = (mac: string, field: string) => {
				const found = touched.has(mac) || !!this.#get('SELECT 1 FROM devices WHERE mac = ?', mac);
				if (!found) ignored.add(`${field}: ${mac} is not a known device, report it in "seen" first`);
				return found;
			};
			const changed = new Set<string>(touched);
			for (const f of report.facts ?? []) {
				if (!known(f.mac, 'facts')) continue;
				this.#run(
					`INSERT INTO facts (mac, kind, value, first_seen, last_seen) VALUES (?,?,?,?,?)
					 ON CONFLICT DO UPDATE SET last_seen = excluded.last_seen`,
					f.mac,
					f.kind,
					f.value,
					now,
					now
				);
				changed.add(f.mac);
			}
			const talked = new Set<string>();
			for (const f of report.flows ?? []) {
				const mac = f.mac ?? this.#deviceAt(f.ip!);
				if (!mac) ignored.add(`flows: no known device has the address ${f.ip}`);
				if (!mac || !known(mac, 'flows')) continue;
				talked.add(mac);
				this.#run(
					`INSERT INTO connections (mac, peer, proto, port, side, sent_packets, sent_bytes, received_packets, received_bytes, tls, first_seen, last_seen)
					 VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
					 ON CONFLICT DO UPDATE SET sent_packets = sent_packets + excluded.sent_packets, sent_bytes = sent_bytes + excluded.sent_bytes,
					 received_packets = received_packets + excluded.received_packets, received_bytes = received_bytes + excluded.received_bytes,
					 tls = MAX(tls, excluded.tls), last_seen = excluded.last_seen`,
					mac,
					f.peer,
					f.proto,
					f.port,
					f.side,
					f.sentPackets,
					f.sentBytes,
					f.receivedPackets,
					f.receivedBytes,
					f.tls ? 1 : 0,
					now,
					now
				);
				if (job.type === 'netflow' && isPublic(f.peer)) {
					this.#run(
						`INSERT INTO traffic (at, mac, peer, sent_bytes, received_bytes) VALUES (?,?,?,?,?)
						 ON CONFLICT DO UPDATE SET sent_bytes = sent_bytes + excluded.sent_bytes, received_bytes = received_bytes + excluded.received_bytes`,
						now - (now % TRAFFIC_STEP_MS),
						mac,
						f.peer,
						f.sentBytes,
						f.receivedBytes
					);
				}
			}
			for (const mac of talked) {
				this.#run(
					`DELETE FROM connections WHERE mac = ?1 AND (peer, proto, port, side) IN
					 (SELECT peer, proto, port, side FROM connections WHERE mac = ?1 ORDER BY last_seen DESC LIMIT -1 OFFSET ${MAX_FLOWS_PER_DEVICE})`,
					mac
				);
			}
			for (const f of report.findings ?? []) {
				if (!known(f.mac, 'findings')) continue;
				if (this.#isExpected(f.mac, f.kind)) ignored.add(`findings: ${f.kind} is normal for ${f.mac}`);
				else {
					this.raiseFinding(f, now, now);
					talked.add(f.mac);
				}
			}
			for (const p of report.payloads ?? []) {
				if (!known(p.mac, 'payloads')) continue;
				this.#run(
					'INSERT INTO payloads (mac, at, peer, proto, port, sent, size, data) VALUES (?,?,?,?,?,?,?,?)',
					p.mac,
					now,
					p.peer,
					p.proto,
					p.port,
					p.sent ? 1 : 0,
					p.size,
					p.data
				);
			}
			for (const mac of new Set((report.payloads ?? []).map((p) => p.mac))) {
				this.#run(
					`DELETE FROM payloads WHERE mac = ?1 AND id IN (SELECT id FROM payloads WHERE mac = ?1 ORDER BY id DESC LIMIT -1 OFFSET ${MAX_PAYLOADS_PER_DEVICE})`,
					mac
				);
			}
			for (const n of report.names ?? []) this.setPeerName(n.ip, n.name, 'seen');
			for (const mac of changed) this.#refreshIdentity(mac);
			if (report.swept) this.#recordSweep(report.swept);

			const finished = report.status;
			this.#run(
				`UPDATE jobs SET progress = COALESCE(?, progress), error = COALESCE(?, error), stats = COALESCE(?, stats),
				 status = COALESCE(?, status), finished_at = CASE WHEN ? IS NULL THEN finished_at ELSE ? END WHERE id = ?`,
				report.progress ?? null,
				report.error ?? null,
				report.stats ? JSON.stringify(report.stats) : null,
				finished ?? null,
				finished ?? null,
				now,
				report.jobId
			);
			return {
				stop: job.status !== 'running',
				devicesChanged: changed.size + talked.size > 0,
				jobChanged: !!(finished || report.progress || report.stats)
			};
		});
	}

	#deviceAt(ip: string): string | undefined {
		const mac = this.#get('SELECT mac FROM devices WHERE ip = ? ORDER BY last_seen DESC LIMIT 1', ip)?.mac;
		// Taken out and put back, so that the one heard from longest ago comes first.
		this.#strangers.delete(ip);
		if (mac) return mac;
		if (this.#strangers.size >= MAX_STRANGERS) this.#strangers.delete(this.#strangers.keys().next().value!);
		this.#strangers.set(ip, this.now());
	}

	listStrangers = () =>
		[...this.#strangers]
			.filter(([, at]) => this.now() - at < 3_600_000)
			.map(([ip]) => ip)
			.sort();

	listDestinations(since: number) {
		return this.#all(
			`SELECT c.mac, COALESCE(d.label, d.hostname) AS device, COALESCE(d.type, d.auto_type) AS type, d.ip, c.peer,
			 ${bestName('c.peer')} AS name,
			 SUM(c.sent_bytes) AS sentBytes, SUM(c.received_bytes) AS receivedBytes, MAX(c.last_seen) AS lastSeen,
			 GROUP_CONCAT(DISTINCT c.proto || CASE c.port WHEN 0 THEN '' ELSE ' ' || c.port END) AS ports
			 FROM connections c JOIN devices d USING (mac) WHERE c.last_seen >= ? GROUP BY c.mac, c.peer ORDER BY lastSeen DESC`,
			since
		) as (Row & { peer: string })[];
	}

	/** Adds up what each device sent and received between each pair of neighbouring times. */
	trafficByDevice(edges: number[]) {
		const from = edges[0]!,
			to = edges.at(-1)!;
		const devices = new Map(
			this.#all(
				`SELECT t.mac, COALESCE(d.label, d.hostname) AS device, COALESCE(d.type, d.auto_type) AS type, d.ip, COUNT(DISTINCT t.peer) AS destinations,
			 MAX(CASE WHEN t.sent_bytes > 0 THEN t.at END) AS lastSent
			 FROM traffic t JOIN devices d USING (mac) WHERE t.at >= ? AND t.at < ? GROUP BY t.mac`,
				from,
				to
			).map((d) => [
				d.mac as string,
				{ ...d, sent: edges.slice(1).map(() => 0), received: edges.slice(1).map(() => 0) }
			])
		);
		let slot = 0;
		for (const r of this.#all(
			'SELECT at, mac, SUM(sent_bytes) AS sent, SUM(received_bytes) AS received FROM traffic WHERE at >= ? AND at < ? GROUP BY at, mac ORDER BY at',
			from,
			to
		)) {
			while (r.at >= edges[slot + 1]!) slot++;
			const d = devices.get(r.mac)!;
			d.sent[slot]! += r.sent;
			d.received[slot]! += r.received;
		}
		return [...devices.values()];
	}

	trafficByPeer(mac: string, from: number, to: number) {
		return this.#all(
			`SELECT peer, SUM(sent_bytes) AS sentBytes, SUM(received_bytes) AS receivedBytes,
			 ${bestName('peer')} AS name
			 FROM traffic WHERE mac = ? AND at >= ? AND at < ? GROUP BY peer`,
			mac,
			from,
			to
		) as { peer: string; sentBytes: number; receivedBytes: number; name: string | null }[];
	}

	contactsSince = (since: number) => this.#all(`${CONTACT} WHERE c.last_seen >= ?`, since) as unknown as Contact[];
	contactsOf = (mac: string) => this.#all(`${CONTACT} WHERE c.mac = ?`, mac) as unknown as Contact[];
	contactsAt = (mac: string, proto: string, port: number, side: string) =>
		this.#all(
			`${CONTACT} WHERE c.mac = ? AND c.proto = ? AND c.port = ? AND c.side = ?`,
			mac,
			proto,
			port,
			side
		) as unknown as Contact[];
	contactTotals = () =>
		this.#get('SELECT COUNT(DISTINCT mac) AS devices, COUNT(DISTINCT peer) AS addresses FROM traffic') as {
			devices: number;
			addresses: number;
		};

	/** How much a device sent in the last hour (0), the hour before that (1), and so on. */
	sentPerHour(mac: string, now: number) {
		return new Map(
			this.#all(
				'SELECT CAST((?1 - at) / 3600000 AS INTEGER) AS ago, SUM(sent_bytes) AS sent FROM traffic WHERE mac = ?2 GROUP BY ago',
				now,
				mac
			).map((r) => [r.ago as number, r.sent as number])
		);
	}

	/** Returns 1 if it is new or happened again, to make counting easy. */
	raiseFinding(f: Finding, firstSeen: number, lastSeen: number): number {
		return Number(
			this.#run(
				`INSERT INTO findings (mac, kind, key, severity, summary, detail, peer, port, payload, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?)
			 ON CONFLICT DO UPDATE SET severity = excluded.severity, summary = excluded.summary, detail = excluded.detail,
			 payload = COALESCE(excluded.payload, payload), last_seen = excluded.last_seen
			 WHERE excluded.last_seen > last_seen OR excluded.detail <> detail`,
				f.mac,
				f.kind,
				f.key,
				f.severity,
				f.summary,
				f.detail,
				f.peer,
				f.port,
				f.payload,
				firstSeen,
				lastSeen
			).changes
		);
	}

	/** The connections an alert is about. */
	findingContacts(id: number): Contact[] {
		const f = this.#get('SELECT mac, kind, peer, port FROM findings WHERE id = ?', id);
		if (!f || (f.peer === null && f.port === null)) return [];
		const side = f.kind === 'exposed' ? 'self' : 'peer';
		return this.contactsOf(f.mac)
			.filter(
				(c) => c.side === side && (f.peer === null || c.peer === f.peer) && (f.port === null || c.port === f.port)
			)
			.sort((a, b) => b.sentBytes + b.receivedBytes - a.sentBytes - a.receivedBytes);
	}

	trafficSince = (): number | null => this.#get('SELECT MIN(at) AS at FROM traffic')!.at;

	trimTraffic = () => this.#run('DELETE FROM traffic WHERE at < ?', this.now() - TRAFFIC_KEPT_MS);

	/** Leaves out behaviour that is simply the job of this kind of device. */
	#isExpected(mac: string, kind: string) {
		if (!['lan_sweep', 'lan_probe', 'port_scan', 'admin_port', 'dns_bypass'].includes(kind)) return false;
		if (this.#get(`SELECT 1 FROM facts WHERE mac = ? AND kind = 'role'`, mac)) return true; // the router, or one of our workers
		const type = this.#get('SELECT COALESCE(type, auto_type) AS type FROM devices WHERE mac = ?', mac)?.type;
		return kind === 'admin_port' && OPERATED.includes(type);
	}

	#shapeFinding = ({ payload, dismissed, ...f }: Row) => ({
		...f,
		dismissed: !!dismissed,
		payload: payload ? Buffer.from(payload).toString('base64') : null
	});

	listFindings(mac?: string) {
		return this.#all(
			`SELECT f.id, f.mac, f.kind, f.severity, f.summary, f.detail, f.peer, f.port, f.payload, f.dismissed, f.first_seen AS firstSeen, f.last_seen AS lastSeen,
			 COALESCE(d.label, d.hostname) AS name, COALESCE(d.type, d.auto_type) AS type,
			 ${bestName('f.peer')} AS peerName
			 FROM findings f JOIN devices d USING (mac) WHERE ?1 IS NULL OR mac = ?1
			 ORDER BY f.dismissed, CASE f.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, f.last_seen DESC LIMIT 300`,
			mac ?? null
		).map(this.#shapeFinding);
	}

	dismissFinding = (id: number, dismissed: boolean) =>
		this.#run('UPDATE findings SET dismissed = ? WHERE id = ?', dismissed ? 1 : 0, id).changes > 0;

	listPayloads(mac: string) {
		return this.#all(
			`SELECT id, at, peer, proto, port, sent, size, data, ${bestName('peer')} AS name
			 FROM payloads WHERE mac = ? ORDER BY id DESC`,
			mac
		).map((p) => ({ ...p, sent: !!p.sent, data: Buffer.from(p.data).toString('base64') }));
	}

	/** Removes everything that was kept of a device's traffic contents. */
	deletePayloads(mac: string) {
		this.#run('DELETE FROM payloads WHERE mac = ?', mac);
		this.#run('UPDATE findings SET payload = NULL WHERE mac = ?', mac);
	}

	#refreshIdentity(mac: string) {
		for (const { kind } of this.#all(
			'SELECT kind FROM facts WHERE mac = ? GROUP BY kind HAVING COUNT(*) > ?',
			mac,
			MAX_FACTS_PER_KIND
		)) {
			this.#run(
				`DELETE FROM facts WHERE mac = ?1 AND kind = ?2 AND value IN
				 (SELECT value FROM facts WHERE mac = ?1 AND kind = ?2 ORDER BY last_seen DESC LIMIT -1 OFFSET ${MAX_FACTS_PER_KIND})`,
				mac,
				kind
			);
		}
		const facts = this.#all('SELECT kind, value FROM facts WHERE mac = ? ORDER BY last_seen DESC', mac) as {
			kind: string;
			value: string;
		}[];
		const vendor = vendorOf(mac);
		if (vendor) facts.push({ kind: 'vendor', value: vendor });
		const id = identify(facts);
		const pick = (kind: string) => facts.find((f) => f.kind === kind)?.value;
		this.#run(
			`UPDATE devices SET vendor = ?, hostname = COALESCE(?, hostname), auto_type = ?, auto_make = ?, auto_model = ?, confidence = ?, reasons = ? WHERE mac = ?`,
			vendor,
			pick('upnp_name') ?? pick('mdns_name') ?? pick('hostname') ?? null,
			id.type,
			id.make,
			id.model,
			id.confidence,
			JSON.stringify(id.reasons),
			mac
		);
	}

	// ---- devices --------------------------------------------------------

	#shapeDevice(d: Row) {
		const open = this.#get('SELECT online_at, start_reason FROM sessions WHERE mac = ? AND offline_at IS NULL', d.mac);
		const last = open
			? undefined
			: this.#get('SELECT offline_at, end_reason FROM sessions WHERE mac = ? ORDER BY online_at DESC LIMIT 1', d.mac);
		// An open session is only trustworthy while somebody is watching, or right after a sighting.
		const fresh = this.now() - d.last_seen <= this.offlineAfterMs;
		return {
			mac: d.mac,
			ip: d.ip,
			network: d.network,
			vendor: d.vendor,
			hostname: d.hostname,
			privateMac: !!d.private_mac,
			firstSeen: d.first_seen,
			lastSeen: d.last_seen,
			status:
				open && fresh ? 'online' : last?.end_reason === 'left' && this.#isCovered(d.network) ? 'offline' : 'unknown',
			since: open ? open.online_at : (last?.offline_at ?? d.last_seen),
			sinceExact: open ? open.start_reason === 'arrived' : last?.end_reason === 'left',
			name: d.label ?? d.hostname ?? null,
			type: d.type ?? d.auto_type,
			make: d.make ?? d.auto_make,
			model: d.model ?? d.auto_model,
			confidence: d.type ? 'confirmed' : d.confidence,
			reasons: JSON.parse(d.reasons) as string[],
			custom: { label: d.label, type: d.type, make: d.make, model: d.model, notes: d.notes },
			auto: { type: d.auto_type, make: d.auto_make, model: d.auto_model }
		};
	}

	#sessionsSince(mac: string, since: number) {
		return this.#all(
			`SELECT online_at AS onlineAt, offline_at AS offlineAt, start_reason AS startReason, end_reason AS endReason
			 FROM sessions WHERE mac = ? AND (offline_at IS NULL OR offline_at >= ?) ORDER BY online_at DESC LIMIT 500`,
			mac,
			since
		);
	}

	listDevices(since: number) {
		return this.#all('SELECT * FROM devices').map((d) => ({
			...this.#shapeDevice(d),
			sessions: this.#sessionsSince(d.mac, since)
		}));
	}

	coverageSince(since: number) {
		return this.#all(
			'SELECT network, started_at AS startedAt, last_sweep AS lastSweep FROM coverage WHERE last_sweep >= ? ORDER BY started_at',
			since
		);
	}

	getDevice(mac: string) {
		const d = this.#get('SELECT * FROM devices WHERE mac = ?', mac);
		if (!d) return null;
		return {
			...this.#shapeDevice(d),
			sessions: this.#sessionsSince(mac, 0),
			facts: this.#all(
				'SELECT kind, value, first_seen AS firstSeen, last_seen AS lastSeen FROM facts WHERE mac = ? ORDER BY kind, value',
				mac
			),
			connections: this.#all(
				`SELECT peer, proto, port, side, sent_bytes AS sentBytes, received_bytes AS receivedBytes, sent_packets + received_packets AS packets, tls,
				 first_seen AS firstSeen, last_seen AS lastSeen,
				 ${bestName('peer')} AS name,
				 ${bestName('peer', 'source')} AS nameSource,
				 (SELECT mac FROM devices WHERE ip = peer ORDER BY last_seen DESC LIMIT 1) AS peerMac,
				 (SELECT COALESCE(label, hostname) FROM devices WHERE ip = peer ORDER BY last_seen DESC LIMIT 1) AS peerDevice
				 FROM connections WHERE mac = ? ORDER BY sent_bytes DESC LIMIT 200`,
				mac
			).map((c) => ({ ...c, tls: !!c.tls }))
		};
	}

	setPeerName(ip: string, name: string, source: 'seen' | 'reverse') {
		this.#run(
			`INSERT INTO peer_names (ip, name, source, last_seen) VALUES (?,?,?,?)
			 ON CONFLICT DO UPDATE SET name = excluded.name, last_seen = excluded.last_seen`,
			ip,
			name,
			source,
			this.now()
		);
	}

	updateDevice(
		mac: string,
		patch: Partial<Record<'label' | 'type' | 'make' | 'model' | 'notes', string | null>>
	): boolean {
		const found = !!this.#get('SELECT 1 FROM devices WHERE mac = ?', mac);
		for (const key of ['label', 'type', 'make', 'model', 'notes'] as const) {
			if (found && key in patch)
				this.#run(`UPDATE devices SET ${key} = ? WHERE mac = ?`, patch[key]?.trim() || null, mac);
		}
		return found;
	}

	deleteDevice = (mac: string) => this.#run('DELETE FROM devices WHERE mac = ?', mac).changes > 0;

	listEvents(limit: number) {
		return this.#all(
			`SELECT * FROM (
				SELECT mac, online_at AS at, 'online' AS event, start_reason AS reason FROM sessions
				UNION ALL
				SELECT mac, offline_at, 'offline', end_reason FROM sessions WHERE offline_at IS NOT NULL
			) e JOIN (SELECT mac, COALESCE(label, hostname) AS name, ip, COALESCE(type, auto_type) AS type, first_seen AS firstSeen FROM devices) USING (mac)
			ORDER BY at DESC LIMIT ?`,
			limit
		);
	}

	// ---- workers and jobs -----------------------------------------------

	workerHello(
		id: string,
		info: { canSniff: boolean; interfaces: Iface[]; version: string; netflowPort?: number | null; running?: string[] }
	) {
		transaction(this.db, () => {
			this.#run(
				`INSERT INTO workers (id, can_sniff, interfaces, version, netflow_port, last_seen) VALUES (?,?,?,?,?,?)
				 ON CONFLICT DO UPDATE SET can_sniff = excluded.can_sniff, interfaces = excluded.interfaces, version = excluded.version, netflow_port = excluded.netflow_port, last_seen = excluded.last_seen`,
				id,
				info.canSniff ? 1 : 0,
				JSON.stringify(info.interfaces),
				info.version,
				info.netflowPort ?? null,
				this.now()
			);
			// A worker says hello when it starts or when its network changes. Jobs it doesn't mention are gone.
			this.#run(
				`UPDATE jobs SET status = 'failed', error = 'The worker restarted', finished_at = ?
				 WHERE worker_id = ? AND status IN ('running','stopping') AND id NOT IN (SELECT value FROM json_each(?))`,
				this.now(),
				id,
				JSON.stringify(info.running ?? [])
			);
			for (const i of info.interfaces) {
				if (i.isDefault)
					this.#run('INSERT OR IGNORE INTO monitors (worker_id, iface, enabled) VALUES (?,?,1)', id, i.name);
			}
			this.#syncMonitors(id);
		});
	}

	touchWorker = (id: string) => this.#run('UPDATE workers SET last_seen = ? WHERE id = ?', this.now(), id).changes > 0;

	/** Makes sure each enabled monitor has a job, and each disabled one does not. Listening to the router never stops. */
	#syncMonitors(workerId: string) {
		const worker = this.getWorker(workerId);
		const ifaces = new Set(worker?.interfaces.map((i) => i.name));
		const main = worker?.interfaces.find((i) => i.isDefault && i.gateway);
		if (
			worker?.netflowPort &&
			main &&
			!this.#get(`SELECT 1 FROM jobs WHERE worker_id = ? AND type = 'netflow' AND status IN ${ACTIVE}`, workerId)
		) {
			this.createJob(workerId, 'netflow', { iface: main.name, port: worker.netflowPort });
		}
		for (const m of this.#all('SELECT iface, enabled FROM monitors WHERE worker_id = ?', workerId)) {
			const job = this.#get(
				`SELECT id, status FROM jobs WHERE worker_id = ? AND type = 'monitor' AND json_extract(params, '$.iface') = ? AND status IN ('queued','running')`,
				workerId,
				m.iface
			);
			if (m.enabled && !job && ifaces.has(m.iface)) this.createJob(workerId, 'monitor', { iface: m.iface });
			if (!m.enabled && job) this.stopJob(job.id);
		}
	}

	/** Restarts monitors that died while their worker stayed up. */
	superviseMonitors() {
		for (const w of this.listWorkers()) if (w.online) this.#syncMonitors(w.id);
	}

	setMonitor(workerId: string, iface: string, enabled: boolean) {
		this.#run(
			'INSERT INTO monitors (worker_id, iface, enabled) VALUES (?,?,?) ON CONFLICT DO UPDATE SET enabled = excluded.enabled',
			workerId,
			iface,
			enabled ? 1 : 0
		);
		this.#syncMonitors(workerId);
	}

	listWorkers() {
		return this.#all('SELECT * FROM workers ORDER BY id').map((w) => ({
			id: w.id as string,
			canSniff: !!w.can_sniff,
			version: w.version as string,
			netflowPort: w.netflow_port as number | null,
			lastSeen: w.last_seen as number,
			online: this.now() - w.last_seen < WORKER_TIMEOUT_MS,
			interfaces: JSON.parse(w.interfaces) as Iface[],
			monitored: this.#all('SELECT iface FROM monitors WHERE worker_id = ? AND enabled = 1', w.id).map(
				(m) => m.iface as string
			)
		}));
	}

	getWorker = (id: string) => this.listWorkers().find((w) => w.id === id);

	deleteWorker = (id: string) => this.#run('DELETE FROM workers WHERE id = ?', id).changes > 0;

	createJob(workerId: string, type: JobType, params: object) {
		const id = randomUUID();
		this.#run(
			`INSERT INTO jobs (id, worker_id, type, params, status, created_at) VALUES (?,?,?,?,'queued',?)`,
			id,
			workerId,
			type,
			JSON.stringify(params),
			this.now()
		);
		// Keep the history short; the interesting results live with the devices.
		this.#run(
			`DELETE FROM jobs WHERE status NOT IN ${ACTIVE} AND id NOT IN (SELECT id FROM jobs ORDER BY created_at DESC LIMIT 200)`
		);
		return this.getJob(id)!;
	}

	#shapeJob = (j: Row) => ({
		id: j.id as string,
		workerId: j.worker_id as string,
		type: j.type as JobType,
		status: j.status as string,
		params: JSON.parse(j.params),
		progress: j.progress,
		error: j.error,
		stats: JSON.parse(j.stats),
		createdAt: j.created_at,
		startedAt: j.started_at,
		finishedAt: j.finished_at
	});

	getJob(id: string) {
		const j = this.#get('SELECT * FROM jobs WHERE id = ?', id);
		return j ? this.#shapeJob(j) : null;
	}

	listJobs = (limit = 50) =>
		this.#all(`SELECT * FROM jobs ORDER BY status IN ${ACTIVE} DESC, created_at DESC LIMIT ?`, limit).map(
			this.#shapeJob
		);

	/** A job we think is running but the worker doesn't know about was lost on the way. */
	failLostJobs(workerId: string, running: string[]) {
		const now = this.now();
		this.#run(
			`UPDATE jobs SET status = 'failed', error = 'The worker lost track of this job', finished_at = ?
			 WHERE worker_id = ? AND status IN ('running','stopping') AND started_at < ? AND id NOT IN (SELECT value FROM json_each(?))`,
			now,
			workerId,
			now - 30_000,
			JSON.stringify(running)
		);
	}

	/** Hands queued jobs to a worker and tells it which running ones to stop. */
	takeJobs(workerId: string) {
		return transaction(this.db, () => {
			const jobs = this.#all(
				`SELECT * FROM jobs WHERE worker_id = ? AND status = 'queued' ORDER BY created_at`,
				workerId
			).map(this.#shapeJob);
			for (const j of jobs)
				this.#run(`UPDATE jobs SET status = 'running', started_at = ? WHERE id = ?`, this.now(), j.id);
			const stop = this.#all(`SELECT id FROM jobs WHERE worker_id = ? AND status = 'stopping'`, workerId).map(
				(j) => j.id as string
			);
			return { jobs: jobs.map(({ id, type, params }) => ({ id, type, params })), stop };
		});
	}

	/** A feed pushes packets from elsewhere. It starts its own job instead of being given one. */
	startFeed(workerId: string, source: string) {
		const job = this.createJob(workerId, 'sniff', { iface: source, feed: true });
		this.#run(`UPDATE jobs SET status = 'running', started_at = ? WHERE id = ?`, this.now(), job.id);
		return this.getJob(job.id)!;
	}

	/** Feeds don't come back after a crash, so their jobs have to be ended for them. */
	endDeadFeeds(): boolean {
		return (
			this.#run(
				`UPDATE jobs SET status = 'failed', error = 'The feed went away', finished_at = ?1
			 WHERE status IN ('running','stopping') AND json_extract(params, '$.feed') = 1
			 AND worker_id IN (SELECT id FROM workers WHERE last_seen < ?2)`,
				this.now(),
				this.now() - WORKER_TIMEOUT_MS
			).changes > 0
		);
	}

	stopJob(id: string) {
		this.#run(
			`UPDATE jobs SET finished_at = CASE status WHEN 'queued' THEN ? ELSE finished_at END,
			 status = CASE status WHEN 'queued' THEN 'stopped' ELSE 'stopping' END WHERE id = ? AND status IN ('queued','running')`,
			this.now(),
			id
		);
		return this.getJob(id);
	}
}
