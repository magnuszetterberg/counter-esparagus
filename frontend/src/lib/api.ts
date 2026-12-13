export interface Session {
	onlineAt: number;
	offlineAt: number | null;
	startReason: 'arrived' | 'monitoring_started';
	endReason: 'left' | 'monitoring_stopped' | null;
}
export interface Details {
	label: string | null;
	type: string | null;
	make: string | null;
	model: string | null;
	notes: string | null;
}
export interface Device {
	mac: string;
	ip: string | null;
	network: string | null;
	vendor: string | null;
	hostname: string | null;
	privateMac: boolean;
	firstSeen: number;
	lastSeen: number;
	status: 'online' | 'offline' | 'unknown';
	since: number;
	sinceExact: boolean;
	name: string | null;
	type: string | null;
	make: string | null;
	model: string | null;
	confidence: 'confirmed' | 'high' | 'medium' | 'low' | null;
	reasons: string[];
	custom: Details;
	auto: { type: string | null; make: string | null; model: string | null };
	sessions: Session[];
}
export interface DeviceDetail extends Device {
	facts: { kind: string; value: string; firstSeen: number; lastSeen: number }[];
	connections: Connection[];
}
export interface Finding {
	id: number;
	mac: string;
	kind: string;
	severity: 'high' | 'medium' | 'low';
	summary: string;
	detail: string;
	peer: string | null;
	peerName: string | null;
	port: number | null;
	/** base64 */
	payload: string | null;
	dismissed: boolean;
	firstSeen: number;
	lastSeen: number;
	name: string | null;
	type: string | null;
}
export interface Payload {
	id: number;
	at: number;
	peer: string;
	name: string | null;
	proto: string;
	port: number;
	sent: boolean;
	size: number;
	data: string;
}
export interface Connection {
	peer: string;
	proto: string;
	port: number;
	/** 'peer': the device contacts this port elsewhere. 'self': others contact this port on the device. */
	side: 'peer' | 'self';
	sentBytes: number;
	receivedBytes: number;
	packets: number;
	tls: boolean;
	internet: boolean;
	firstSeen: number;
	lastSeen: number;
	name: string | null;
	nameSource: 'seen' | 'reverse' | null;
	peerMac: string | null;
	peerDevice: string | null;
}
export interface Destination {
	mac: string;
	device: string | null;
	type: string | null;
	ip: string | null;
	peer: string;
	name: string | null;
	owner: string | null;
	ports: string;
	lat: number | null;
	lon: number | null;
	city: string | null;
	country: string | null;
	sentBytes: number;
	receivedBytes: number;
	lastSeen: number;
}
export interface Destinations {
	now: number;
	located: boolean;
	strangers: string[];
	rows: Destination[];
}
export interface Usage {
	mac: string;
	device: string | null;
	type: string | null;
	ip: string | null;
	destinations: number;
	lastSent: number | null;
	/** One number per column of the chart. */
	sent: number[];
	received: number[];
}
export interface Traffic {
	since: number | null;
	devices: Usage[];
}
export interface UsagePeer {
	peer: string;
	name: string | null;
	owner: string | null;
	city: string | null;
	country: string | null;
	sentBytes: number;
	receivedBytes: number;
}
export interface FindingContact {
	peer: string;
	owner: string | null;
	country: string | null;
	/** Name of the threat list the address is on. */
	listed: string | null;
	proto: string;
	port: number;
	sentBytes: number;
	receivedBytes: number;
	firstSeen: number;
	lastSeen: number;
}
export interface Watch {
	checkedAt: number | null;
	devices: number;
	addresses: number;
	since: number | null;
	learnedAt: number | null;
	threats: { entries: number; updatedAt: number } | null;
}
export interface Coverage {
	network: string;
	startedAt: number;
	lastSweep: number;
}
export interface DeviceList {
	now: number;
	since: number;
	devices: Device[];
	coverage: Coverage[];
}
export interface Iface {
	name: string;
	mac: string;
	ip: string;
	cidr: string;
	hosts: number;
	isDefault: boolean;
	gateway?: string;
}
export interface Worker {
	id: string;
	canSniff: boolean;
	version: string;
	netflowPort: number | null;
	lastSeen: number;
	online: boolean;
	interfaces: Iface[];
	monitored: string[];
}
export interface Job {
	id: string;
	workerId: string;
	type: 'discover' | 'portscan' | 'sniff' | 'monitor' | 'netflow';
	status: string;
	params: Record<string, any>;
	progress: string | null;
	error: string | null;
	stats: Record<string, number>;
	createdAt: number;
	startedAt: number | null;
	finishedAt: number | null;
}
export interface HistoryEvent {
	mac: string;
	at: number;
	event: 'online' | 'offline';
	reason: string;
	name: string | null;
	ip: string | null;
	type: string | null;
	firstSeen: number;
}
export interface Packet {
	ts: number;
	proto: string;
	src: string;
	dst: string;
	srcMac: string;
	dstMac: string;
	size: number;
	info: string;
}

export async function api<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
	const response = await fetch(`/api/${path}`, {
		method,
		...(body !== undefined && { headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
	});
	const data = await response.json().catch(() => ({ error: `HTTP ${response.status}` }));
	if (!response.ok) throw new Error(data.error ?? `HTTP ${response.status}`);
	return data;
}

/** The largest network a worker will sweep. The backend and the worker enforce the same limit. */
export const MAX_SWEEP_HOSTS = 1022;

export const isActive = (job: Job) => ['queued', 'running', 'stopping'].includes(job.status);
