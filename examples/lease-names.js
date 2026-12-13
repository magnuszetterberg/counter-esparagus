// An example of a worker. It names your devices after the lease list of a dnsmasq or Pi-hole DHCP server:
//
//     node --env-file=.env examples/lease-names.js /etc/pihole/dhcp.leases
//
// Copy it to send in something else you know about your devices. docs/api.md describes what you can report.
import { readFile } from 'node:fs/promises';
import { hostname } from 'node:os';
import { setTimeout as sleep } from 'node:timers/promises';

const file = process.argv[2];
const { BACKEND_URL, WORKER_TOKEN } = process.env;
if (!file || !BACKEND_URL || !WORKER_TOKEN) {
	console.error('Usage: node --env-file=.env examples/lease-names.js LEASE-FILE');
	process.exit(1);
}
const id = `leases-${hostname()}`.slice(0, 64);

async function call(path, body) {
	const response = await fetch(`${BACKEND_URL}/worker/${path}`, {
		method: 'POST',
		headers: { authorization: `Bearer ${WORKER_TOKEN}`, 'content-type': 'application/json' },
		body: JSON.stringify(body)
	});
	const answer = await response.json();
	if (!response.ok) throw new Error(answer.error);
	return answer;
}

/** Each line is: expiry time, MAC address, IP address, name (* if unknown), client id. */
async function readNames() {
	const lines = (await readFile(file, 'utf8')).split('\n').map((line) => line.split(' '));
	return lines
		.filter(([, mac, , name]) => mac && name && name !== '*')
		.map(([, mac, , name]) => ({ mac: mac.toLowerCase(), kind: 'hostname', value: name }));
}

// No interfaces: this worker can't scan or capture, so it gets no jobs. It opens a feed instead, which is its own job.
await call('hello', { id, api: 1, version: '1', canSniff: false, interfaces: [] });
const { id: jobId } = await call(`${id}/feed`, { source: 'lease names' });

let told = '';
for (;;) {
	const facts = await readNames();
	const { stop, ignored } = await call(`${id}/report`, { jobId, facts, progress: `Read ${facts.length} names` });
	const problems = ignored.map(({ reason, count }) => `${reason} (${count}×)`).join('\n');
	if (problems !== told) console.log((told = problems) || 'Everything is used now');
	if (stop) break; // somebody pressed Stop on the Workers page
	await sleep(15_000); // a feed that stays silent for 45 seconds is considered gone
}
await call(`${id}/report`, { jobId, status: 'stopped' });
