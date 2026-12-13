import { isIP } from 'node:net';
import { Ignored } from './ignored.ts';
import type { Fact, Finding, Flow, Iface, JobType, Packet, Payload, Report } from './types.ts';

export class BadRequest extends Error {}

/** Goes up when a change would break workers or programs that others wrote. See docs/api.md. */
export const API_VERSION = 1;

type Obj = Record<string, unknown>;

const MAC = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/;
const CIDR = /^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/;
const IFACE = /^[\w.\-]{1,15}$/;
const MAX_SWEEP_HOSTS = 1022;

export function obj(v: unknown): Obj {
	if (typeof v !== 'object' || v === null || Array.isArray(v)) throw new BadRequest('Expected a JSON object');
	return v as Obj;
}

export const isMac = (v: unknown): v is string => typeof v === 'string' && MAC.test(v);

/** Text from the network is untrusted: strip control characters and cap the length. */
const text = (v: unknown, max = 256) =>
	String(v ?? '')
		.replace(/[\p{Cc}\p{Cf}]/gu, ' ')
		.trim()
		.slice(0, max);
const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.floor(v) : 0);
const blob = (v: unknown) => new Uint8Array(Buffer.from(String(v).slice(0, 4096), 'base64').subarray(0, 2048));
const list = (v: unknown, max: number): Obj[] =>
	Array.isArray(v) ? v.slice(0, max).filter((x) => x && typeof x === 'object') : [];

export function isPrivateIp(ip: unknown): ip is string {
	if (typeof ip !== 'string' || !/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return false;
	const [a, b, c, d] = ip.split('.').map(Number) as [number, number, number, number];
	if ([a, b, c, d].some((n) => n > 255)) return false;
	return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
}

export function parseHello(body: unknown) {
	const b = obj(body);
	if (b.api !== undefined && b.api !== API_VERSION)
		throw new BadRequest(
			`This backend uses version ${API_VERSION} of the API, the worker version ${text(b.api, 10)}. Update the older one.`
		);
	const id = text(b.id, 64);
	if (!/^[\w.\-]{1,64}$/.test(id)) throw new BadRequest('Invalid worker id');
	const interfaces: Iface[] = list(b.interfaces, 64)
		.filter((i) => IFACE.test(String(i.name)) && CIDR.test(String(i.cidr)))
		.map((i) => ({
			name: String(i.name),
			mac: text(i.mac, 17),
			ip: text(i.ip, 15),
			cidr: String(i.cidr),
			hosts: num(i.hosts),
			isDefault: i.isDefault === true,
			...(isPrivateIp(i.gateway) && { gateway: i.gateway })
		}));
	const running = Array.isArray(b.running) ? b.running.slice(0, 100).map((job) => text(job, 36)) : [];
	return {
		id,
		canSniff: b.canSniff === true,
		version: text(b.version, 20),
		netflowPort: num(b.netflowPort) % 65536 || null,
		interfaces,
		running
	};
}

const SEVERITIES = ['high', 'medium', 'low'];
const REPORT_FIELDS = 'jobId status error progress stats swept seen facts flows findings payloads names packets'.split(
	' '
);
const BAD_MAC = 'mac must be a MAC address in lower case, such as aa:bb:cc:00:00:01';

/** Reads what it can. Entries that can't be used are left out, and `ignored` says why. */
export function parseReport(body: unknown, ignored = new Ignored()): Report {
	const b = obj(body);
	for (const field of Object.keys(b))
		if (!REPORT_FIELDS.includes(field)) ignored.add(`unknown field "${text(field, 30)}"`);

	/** Goes through the entries of one field. `parse` returns the entry, or text that says what is wrong with it. */
	const entries = <T extends object>(field: string, max: number, parse: (entry: Obj) => T | string): T[] => {
		const all = b[field] ?? [];
		if (!Array.isArray(all)) {
			ignored.add(`${field}: must be a list`);
			return [];
		}
		if (all.length > max) ignored.add(`${field}: only the first ${max} are read`, all.length - max);
		const good: T[] = [];
		for (const entry of all.slice(0, max)) {
			const parsed = entry && typeof entry === 'object' ? parse(entry) : 'must be an object';
			if (typeof parsed === 'string') ignored.add(`${field}: ${parsed}`);
			else good.push(parsed);
		}
		return good;
	};

	const report: Report = { jobId: text(b.jobId, 36) };
	if (b.status === 'done' || b.status === 'failed' || b.status === 'stopped') report.status = b.status;
	else if (b.status) ignored.add('status: must be done, failed or stopped');
	if (b.error) report.error = text(b.error, 500);
	if (b.progress) report.progress = text(b.progress, 200);
	if (b.stats)
		report.stats = Object.fromEntries(
			Object.entries(obj(b.stats))
				.slice(0, 10)
				.map(([k, v]) => [text(k, 30), num(v)])
		);
	if (typeof b.swept === 'string' && CIDR.test(b.swept)) report.swept = b.swept;
	else if (b.swept) ignored.add('swept: must be a network such as 192.168.1.0/24');

	report.seen = entries('seen', 2000, (s) => {
		if (!isMac(s.mac)) return BAD_MAC;
		const ip = isPrivateIp(s.ip) ? { ip: s.ip } : {};
		const network = typeof s.network === 'string' && CIDR.test(s.network) ? { network: s.network } : {};
		if (s.ip && !ip.ip) ignored.add('seen: ip must be a private IPv4 address, so only the rest was used');
		if (s.network && !network.network)
			ignored.add('seen: network must look like 192.168.1.0/24, so only the rest was used');
		return { mac: s.mac, ...ip, ...network };
	});
	report.facts = entries('facts', 5000, (f): Fact | string => {
		if (!isMac(f.mac)) return BAD_MAC;
		if (!/^[a-z_0-9]{1,32}$/.test(String(f.kind))) return 'kind must be 1 to 32 of a-z, 0-9 and _';
		if (f.kind === 'vendor') return 'the vendor is worked out from the MAC address';
		const value = text(f.value);
		return value ? { mac: f.mac, kind: f.kind as string, value } : 'value is empty';
	});
	report.flows = entries('flows', 5000, (f): Flow | string => {
		if (!isMac(f.mac) && !isPrivateIp(f.ip)) return 'needs the mac or the private IPv4 address (ip) of a device';
		const peer = text(f.peer, 45);
		if (!isIP(peer)) return 'peer must be an IP address';
		return {
			...(isMac(f.mac) ? { mac: f.mac } : { ip: f.ip as string }),
			peer,
			proto: text(f.proto, 12),
			port: num(f.port),
			side: f.side === 'self' ? 'self' : 'peer',
			tls: f.tls === true,
			sentPackets: num(f.sentPackets),
			sentBytes: num(f.sentBytes),
			receivedPackets: num(f.receivedPackets),
			receivedBytes: num(f.receivedBytes)
		};
	});
	report.findings = entries('findings', 200, (f): Finding | string => {
		if (!isMac(f.mac)) return BAD_MAC;
		if (!/^[a-z_]{1,32}$/.test(String(f.kind))) return 'kind must be 1 to 32 of a-z and _';
		if (!SEVERITIES.includes(String(f.severity))) return 'severity must be high, medium or low';
		const summary = text(f.summary, 200);
		if (!summary) return 'summary is empty';
		return {
			mac: f.mac,
			kind: f.kind as string,
			severity: f.severity as Finding['severity'],
			key: text(f.key, 100),
			summary,
			detail: text(f.detail, 600),
			peer: f.peer ? text(f.peer, 45) : null,
			port: f.port ? num(f.port) : null,
			payload: f.payload ? blob(f.payload) : null
		};
	});
	report.payloads = entries('payloads', 100, (p): Payload | string => {
		if (!isMac(p.mac)) return BAD_MAC;
		return {
			mac: p.mac,
			peer: text(p.peer, 45),
			proto: text(p.proto, 12),
			port: num(p.port),
			sent: p.sent === true,
			size: num(p.size),
			data: blob(p.data)
		};
	});
	report.names = entries('names', 1000, (n) => {
		const ip = text(n.ip, 45);
		const name = text(n.name, 253).toLowerCase();
		if (!isIP(ip)) return 'ip must be an IP address';
		return name ? { ip, name } : 'name is empty';
	});
	report.packets = entries('packets', 500, (p): Packet => ({
		ts: num(p.ts),
		proto: text(p.proto, 12),
		src: text(p.src, 45),
		dst: text(p.dst, 45),
		srcMac: text(p.srcMac, 17),
		dstMac: text(p.dstMac, 17),
		size: num(p.size),
		info: text(p.info, 200)
	}));
	return report;
}

type WorkerInfo = { canSniff: boolean; interfaces: Iface[] };

/** Checks a job request against what the chosen worker can actually do. */
export function parseJob(
	body: unknown,
	worker: WorkerInfo
): { type: Exclude<JobType, 'monitor' | 'netflow'>; params: Obj } {
	const b = obj(body);
	const p = obj(b.params ?? {});
	const iface = worker.interfaces.find((i) => i.name === p.iface);
	if (!iface) throw new BadRequest('That worker has no such interface');

	if (b.type === 'discover') {
		checkSweepable(iface);
		return { type: 'discover', params: { iface: iface.name } };
	}
	if (b.type === 'portscan') {
		if (!isPrivateIp(p.target)) throw new BadRequest('Only private LAN addresses can be scanned');
		if (p.ports !== 'common' && p.ports !== 'all') throw new BadRequest('ports must be "common" or "all"');
		return { type: 'portscan', params: { iface: iface.name, target: p.target, ports: p.ports } };
	}
	if (b.type === 'sniff') {
		if (!worker.canSniff) throw new BadRequest('That worker lacks permission to capture packets');
		if (p.target !== undefined && !isMac(p.target)) throw new BadRequest('Invalid device address');
		const minutes = num(p.minutes);
		if (minutes > 1440) throw new BadRequest('A capture can run for at most 24 hours');
		return {
			type: 'sniff',
			params: {
				iface: iface.name,
				minutes: minutes || 10,
				names: p.names === true,
				includeOwn: p.includeOwn === true,
				...(p.target !== undefined && { target: p.target, payloads: p.payloads === true })
			}
		};
	}
	throw new BadRequest('Unknown job type');
}

export function checkSweepable(iface: Iface) {
	if (iface.hosts > MAX_SWEEP_HOSTS) {
		throw new BadRequest(
			`${iface.cidr} is too large to sweep (${iface.hosts} addresses, the limit is ${MAX_SWEEP_HOSTS})`
		);
	}
}

export function parseDevicePatch(body: unknown) {
	const b = obj(body);
	const out: Partial<Record<'label' | 'type' | 'make' | 'model' | 'notes', string | null>> = {};
	for (const key of ['label', 'type', 'make', 'model', 'notes'] as const) {
		if (!(key in b)) continue;
		const v = b[key];
		if (v !== null && typeof v !== 'string') throw new BadRequest(`${key} must be text`);
		out[key] = v === null ? null : v.slice(0, key === 'notes' ? 4000 : 100);
	}
	return out;
}
