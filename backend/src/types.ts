export type JobType = 'discover' | 'portscan' | 'sniff' | 'monitor' | 'netflow';
export type JobStatus = 'queued' | 'running' | 'stopping' | 'done' | 'failed' | 'stopped';

/** One observation about one device, reported by a worker. */
export interface Fact {
	mac: string;
	kind: string;
	value: string;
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

export interface Flow {
	/** Routers name devices by IP address, packet captures by MAC address. */
	mac?: string;
	ip?: string;
	peer: string;
	proto: string;
	port: number;
	/** Whose port it is: the peer's when the device contacts a service, its own when it offers one. */
	side: 'peer' | 'self';
	sentPackets: number;
	sentBytes: number;
	receivedPackets: number;
	receivedBytes: number;
	tls: boolean;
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

/** Behaviour a worker thinks is worth a look. */
export interface Finding {
	mac: string;
	kind: string;
	severity: 'high' | 'medium' | 'low';
	/** Tells repeats of the same thing apart from new ones. */
	key: string;
	summary: string;
	detail: string;
	peer: string | null;
	port: number | null;
	payload: Uint8Array | null;
}

/** The start of one unencrypted packet, only collected for a device the user chose to watch. */
export interface Payload {
	mac: string;
	peer: string;
	proto: string;
	port: number;
	sent: boolean;
	size: number;
	data: Uint8Array;
}

export interface Report {
	jobId: string;
	status?: 'done' | 'failed' | 'stopped';
	error?: string;
	progress?: string;
	stats?: Record<string, number>;
	/** CIDR of a network that was just swept completely. */
	swept?: string;
	seen?: { mac: string; ip?: string; network?: string }[];
	facts?: Fact[];
	flows?: Flow[];
	findings?: Finding[];
	payloads?: Payload[];
	/** Server names seen for addresses, from DNS answers and TLS handshakes. */
	names?: { ip: string; name: string }[];
	packets?: Packet[];
}
