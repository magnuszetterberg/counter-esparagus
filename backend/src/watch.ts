import type { Geo } from './geo.ts';
import { isPublic } from './peers.ts';
import { OPERATED, type Contact, type Store } from './store.ts';
import type { Threats } from './threats.ts';
import type { Finding } from './types.ts';

/**
 * Looks for suspicious behaviour in who talks to whom. The router's records show that for every device,
 * but never what was said. Rules that need the contents are in worker/counter_worker/detect.py.
 */

const HOUR = 3_600_000,
	DAY = 24 * HOUR;
/** How long to learn what is normal before calling something unusual. */
const LEARNING_MS = 3 * DAY;
const MANY_HOSTS = 40,
	MANY_WITHIN_MS = 10 * 60_000;
const BIG_UPLOAD = 100_000_000,
	UNUSUAL_UPLOAD = 20_000_000,
	TIMES_NORMAL = 10;

/** Services that give control or data away when strangers can reach them. */
const SENSITIVE: Record<number, string> = {
	21: 'file transfer (FTP)',
	22: 'remote control (SSH)',
	23: 'remote control (Telnet)',
	111: 'file sharing (NFS)',
	139: 'Windows file sharing',
	445: 'Windows file sharing',
	554: 'camera video (RTSP)',
	1433: 'a database',
	1883: 'smart home messages (MQTT)',
	2049: 'file sharing (NFS)',
	2323: 'remote control (Telnet)',
	2375: 'Docker control',
	3306: 'a database',
	3389: 'remote desktop',
	5432: 'a database',
	5555: 'Android debugging',
	5900: 'remote desktop (VNC)',
	6379: 'a database',
	9200: 'a database',
	27017: 'a database'
};
const OTHER_SERVICES: Record<number, string> = {
	80: 'web',
	443: 'web',
	8080: 'web',
	8443: 'web',
	8123: 'Home Assistant',
	8883: 'smart home messages (MQTT)',
	25565: 'Minecraft',
	32400: 'Plex'
};
/** What infected devices are typically used for. */
const ODD: Record<number, string> = {
	22: 'remote control (SSH)',
	23: 'remote control (Telnet)',
	25: 'sending mail',
	139: 'Windows file sharing',
	445: 'Windows file sharing',
	2323: 'remote control (Telnet)',
	3389: 'remote desktop',
	5555: 'Android debugging',
	6667: 'chat servers (IRC), once popular for controlling botnets'
};
/** Normal when a person is at the keyboard. */
const NORMAL_FOR_PEOPLE = [22, 25, 3389];
const PLAIN: Record<number, string> = {
	21: 'FTP',
	23: 'Telnet',
	80: 'HTTP',
	110: 'POP3 mail',
	143: 'IMAP mail',
	1883: 'MQTT'
};

const bytes = (n: number) =>
	n >= 1e9
		? `${(n / 1e9).toFixed(1)} GB`
		: n >= 1e6
			? `${Math.round(n / 1e6)} MB`
			: n >= 1e3
				? `${Math.round(n / 1e3)} kB`
				: `${n} bytes`;
/** Whether the device itself made contact. A ping has no port, so it looks the same whoever sent it, and doesn't count. */
const reachedOut = (c: Contact) => c.side === 'peer' && c.sentPackets > 0 && !c.proto.startsWith('ICMP');
const unique = <T>(list: T[]) => [...new Set(list)];
const groupBy = <T>(list: T[], key: (item: T) => string) => Object.values(Object.groupBy(list, key)) as T[][];

export function createWatch(store: Store, geo?: Geo, threats?: Threats) {
	let lastRun = 0,
		checkedAt: number | null = null;

	const country = (ip: string) => geo?.place(ip)?.country ?? null;
	const who = (ip: string) => {
		const about = [geo?.owner(ip), country(ip)].filter(Boolean).join(', ');
		return about ? `${ip} (${about})` : ip;
	};
	const some = (ips: string[], n = 3) =>
		ips.slice(0, n).map(who).join('; ') + (ips.length > n ? `; and ${ips.length - n} more` : '');
	const raise = (
		c: Contact[],
		f: Omit<Finding, 'mac' | 'payload' | 'peer' | 'port'> & { peer?: string; port?: number }
	) =>
		store.raiseFinding(
			{ peer: null, port: null, payload: null, ...f, mac: c[0]!.mac },
			Math.min(...c.map((x) => x.firstSeen)),
			Math.max(...c.map((x) => x.lastSeen))
		);

	/** Looks at everything that happened since the last time. Returns whether that raised or renewed an alert. */
	async function run(): Promise<boolean> {
		await geo?.ready();
		const now = store.now();
		const recent = store.contactsSince(lastRun).filter((c) => isPublic(c.peer));
		// Reports written during this run carry a later time, or this very moment.
		lastRun = now;
		checkedAt = now;
		let raised = 0;

		for (const c of recent) {
			const threat = reachedOut(c) ? threats?.check(c.peer) : null;
			if (threat) {
				raised += raise([c], {
					kind: 'threat',
					key: c.peer,
					severity: threat.severity,
					peer: c.peer,
					port: c.port,
					summary: 'Talks to a known malicious address',
					detail: `It contacted ${who(c.peer)}, which is ${threat.meaning} according to ${threat.list}. It sent ${bytes(c.sentBytes)} and received ${bytes(c.receivedBytes)}. An address can also end up on such a list through a neighbour on the same server.`
				});
			}
		}

		const devices = recent.filter((c) => c.type !== 'router');
		for (const group of groupBy(
			devices.filter((c) => c.proto === 'TCP'),
			(c) => `${c.mac} ${c.side} ${c.port}`
		)) {
			const { mac, side, port, type } = group[0]!;
			const operated = OPERATED.includes(type ?? '');
			const all = () => store.contactsAt(mac, 'TCP', port, side).filter((c) => isPublic(c.peer));

			if (side === 'self') {
				const service = SENSITIVE[port] ?? OTHER_SERVICES[port] ?? (port > 0 && port < 1024 ? 'a service' : null);
				// A closed port answers with a refusal, which is exactly 40 bytes.
				const answered = service ? all().filter((c) => c.sentPackets && c.sentBytes / c.sentPackets > 40) : [];
				if (!answered.length) continue;
				const listed = answered.filter((c) => threats?.check(c.peer)).length;
				const busiest = answered.reduce((a, b) =>
					b.sentBytes + b.receivedBytes > a.sentBytes + a.receivedBytes ? b : a
				);
				raised += raise(answered, {
					kind: 'exposed',
					key: `TCP ${port}`,
					severity: SENSITIVE[port] ? 'high' : 'medium',
					port,
					summary: `Open to the internet on port ${port}, ${service}`,
					detail:
						`${answered.length === 1 ? 'One internet address' : `${answered.length} internet addresses`} connected to it and got an answer.${!listed ? '' : answered.length === 1 ? ' It is on a public list of attackers.' : ` ${listed} of them ${listed === 1 ? 'is' : 'are'} on a public list of attackers.`} ` +
						`${answered.length === 1 ? 'It was' : 'The busiest was'} ${who(busiest.peer)}. Your router passes these connections on because of a port forward or UPnP. That is fine if you run this service for others on purpose. If not, remove the port forward in the router.`
				});
				continue;
			}

			if (ODD[port] && !(operated && NORMAL_FOR_PEOPLE.includes(port))) {
				const contacts = all();
				raised += raise(contacts, {
					kind: 'odd_port',
					key: `TCP ${port}`,
					severity: operated ? 'medium' : 'high',
					port,
					summary: `Connects to ${ODD[port]} on the internet`,
					detail: `It contacted ${some(contacts.map((c) => c.peer))} on port ${port}. Infected devices do this to spread or to send spam. ${operated ? 'Check which program does it.' : 'There is rarely a good reason for this kind of device to do it.'}`
				});
			}
			const lately =
				port === 80 || port === 443
					? []
					: store
							.contactsAt(mac, 'TCP', port, side)
							.filter((c) => isPublic(c.peer) && c.lastSeen > now - MANY_WITHIN_MS);
			if (lately.length >= MANY_HOSTS) {
				raised += raise(lately, {
					kind: 'many_hosts',
					key: `TCP ${port}`,
					severity: operated ? 'medium' : 'high',
					port,
					summary: 'Contacts many internet addresses at once',
					detail: `It contacted ${lately.length} addresses on port ${port} within ten minutes. File sharing programs do this, and so do infected devices looking for others to attack.`
				});
			}
			if (PLAIN[port] && !ODD[port] && !(operated && port === 80)) {
				const contacts = all();
				raised += raise(contacts, {
					kind: 'plain',
					key: `TCP ${port}`,
					severity: port === 80 ? 'low' : 'medium',
					port,
					summary: `Uses unencrypted connections (${PLAIN[port]})`,
					detail: `It sent ${bytes(contacts.reduce((n, c) => n + c.sentBytes, 0))} to ${some(contacts.map((c) => c.peer))}. Anyone along the way can read it.${port === 80 ? ' Many devices do this only to check whether the internet works.' : ''}`
				});
			}
		}

		const appliances = devices.filter((c) => !OPERATED.includes(c.type ?? '') && c.side === 'peer');
		for (const group of groupBy(
			appliances.filter((c) => c.port === 53),
			(c) => c.mac
		)) {
			raised += raise(group, {
				kind: 'dns_direct',
				key: 'dns',
				severity: 'low',
				port: 53,
				summary: 'Looks up names outside your network',
				detail: `It asks ${some(unique(group.map((c) => c.peer)))} instead of your router, so filtering set up on the router does not apply to it. Many smart speakers and TVs always do this.`
			});
		}

		for (const mac of unique(devices.map((c) => c.mac)))
			raised += uploads(
				mac,
				devices.filter((c) => c.mac === mac),
				now
			);
		for (const mac of unique(appliances.map((c) => c.mac))) raised += newCountries(mac, now);
		return raised > 0;
	}

	function uploads(mac: string, contacts: Contact[], now: number): number {
		const hours = store.sentPerHour(mac, now);
		const latest = hours.get(0) ?? 0;
		if (latest < UNUSUAL_UPLOAD) return 0;
		const start = store.trafficSince() ?? now;
		const before = Math.max(0, ...[...hours].filter(([ago]) => ago > 0).map(([, sent]) => sent));
		const unusual = now - start >= LEARNING_MS && latest >= before * TIMES_NORMAL;
		const big = latest >= BIG_UPLOAD && ![...OPERATED, 'camera'].includes(contacts[0]!.type ?? '');
		if (!unusual && !big) return 0;
		const top = store.trafficByPeer(mac, now - HOUR, now + 1).sort((a, b) => b.sentBytes - a.sentBytes)[0]!;
		return raise([{ ...contacts[0]!, firstSeen: now, lastSeen: now }], {
			kind: 'upload',
			key: new Date(now).toISOString().slice(0, 10),
			severity: 'medium',
			peer: top.peer,
			summary: 'Sends an unusual amount of data',
			detail: `It sent ${bytes(latest)} within an hour${unusual ? `, while its busiest hour before was ${bytes(before)}` : ''}. Most went to ${who(top.peer)}. Backups and updates can cause this too.`
		});
	}

	function newCountries(mac: string, now: number): number {
		const contacts = store.contactsOf(mac).filter((c) => reachedOut(c) && isPublic(c.peer));
		const learned = Math.min(...contacts.map((c) => c.firstSeen)) + LEARNING_MS;
		let raised = 0;
		for (const group of groupBy(
			contacts.filter((c) => country(c.peer)),
			(c) => country(c.peer)!
		)) {
			const first = Math.min(...group.map((c) => c.firstSeen));
			if (first < learned || now - first > DAY) continue;
			raised += raise(group, {
				kind: 'new_country',
				key: country(group[0]!.peer)!,
				severity: 'medium',
				summary: `First contact with ${country(group[0]!.peer)}`,
				peer: group[0]!.peer,
				port: group[0]!.port,
				detail: `It never used addresses there before. It contacted ${some(group.map((c) => c.peer))}. This can be a service that moved, or something new on the device.`
			});
		}
		return raised;
	}

	return {
		run,
		/** Makes the next run look at everything again, for example with newer threat lists. */
		reset: () => {
			lastRun = 0;
		},
		status: () => {
			const since = store.trafficSince();
			return {
				checkedAt,
				...store.contactTotals(),
				threats: threats?.status() ?? null,
				since,
				learnedAt: since === null ? null : since + LEARNING_MS
			};
		}
	};
}
