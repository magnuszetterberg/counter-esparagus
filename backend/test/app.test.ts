import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createApp } from '../src/app.ts';
import { openDb } from '../src/db.ts';
import { Store } from '../src/store.ts';

const iface = {
	name: 'eth0',
	mac: '02:00:00:00:00:09',
	ip: '192.168.1.2',
	cidr: '192.168.1.0/24',
	hosts: 254,
	isDefault: true
};
const big = {
	name: 'zt0',
	mac: '02:00:00:00:00:08',
	ip: '10.1.0.2',
	cidr: '10.1.0.0/16',
	hosts: 65534,
	isDefault: false
};

function setup() {
	const store = new Store(openDb(':memory:'), 300_000);
	const { app } = createApp(store, { ui: 'ui-token', worker: 'worker-token' });
	const call = (token: string, method: string, path: string, body?: unknown) =>
		app.request(path, {
			method,
			headers: { authorization: `Bearer ${token}`, ...(body ? { 'content-type': 'application/json' } : {}) },
			...(body ? { body: JSON.stringify(body) } : {})
		});
	return { store, app, call };
}

test('each token only opens its own side', async () => {
	const { app, call } = setup();
	assert.equal((await app.request('/api/devices')).status, 401);
	assert.equal((await call('worker-token', 'GET', '/api/devices')).status, 401);
	assert.equal((await call('ui-token', 'GET', '/worker/w/jobs')).status, 401);
	assert.equal((await call('ui-token', 'GET', '/api/devices')).status, 200);
});

test('rejects bodies that are not JSON', async () => {
	const { app } = setup();
	const res = await app.request('/api/jobs/x/stop', {
		method: 'POST',
		headers: { authorization: 'Bearer ui-token' },
		body: '{}'
	});
	assert.equal(res.status, 415);
});

test('a job travels to the worker and its findings come back', async () => {
	const { call } = setup();
	await call('worker-token', 'POST', '/worker/hello', {
		id: 'w',
		canSniff: true,
		version: '1',
		interfaces: [iface, big]
	});
	const job = (await (
		await call('ui-token', 'POST', '/api/workers/w/jobs', { type: 'discover', params: { iface: 'eth0' } })
	).json()) as any;
	const work = (await (await call('worker-token', 'GET', '/worker/w/jobs')).json()) as any;
	assert.deepEqual(work.jobs.map((j: any) => j.type).sort(), ['discover', 'monitor']);

	const mac = 'aa:bb:cc:00:00:01';
	await call('worker-token', 'POST', '/worker/w/report', {
		jobId: job.id,
		status: 'done',
		seen: [{ mac, ip: '192.168.1.9' }],
		facts: [{ mac, kind: 'hostname', value: 'Galaxy-S20\u0000\u001b[31m' }]
	});
	const device = (await (await call('ui-token', 'GET', `/api/devices/${mac}`)).json()) as any;
	assert.equal(device.ip, '192.168.1.9');
	assert.equal(device.type, 'phone');
	assert.ok(!/[\u0000-\u001f]/.test(device.hostname));
});

test('refuses public targets, oversized sweeps and unknown interfaces', async () => {
	const { call } = setup();
	await call('worker-token', 'POST', '/worker/hello', {
		id: 'w',
		canSniff: false,
		version: '1',
		interfaces: [iface, big]
	});
	const status = async (type: string, params: object) =>
		(await call('ui-token', 'POST', '/api/workers/w/jobs', { type, params })).status;
	assert.equal(await status('portscan', { iface: 'eth0', target: '8.8.8.8', ports: 'common' }), 400);
	assert.equal(await status('portscan', { iface: 'eth0', target: '192.168.1.9; id', ports: 'common' }), 400);
	assert.equal(await status('discover', { iface: 'zt0' }), 400);
	assert.equal(await status('discover', { iface: 'nope' }), 400);
	assert.equal(await status('sniff', { iface: 'eth0' }), 400);
	assert.equal(await status('portscan', { iface: 'eth0', target: '192.168.1.9', ports: 'common' }), 201);
});

test('connections add up, keep direction, and get names', async () => {
	const { call } = setup();
	const mac = 'aa:bb:cc:00:00:01';
	await call('worker-token', 'POST', '/worker/hello', { id: 'feed-x', canSniff: false, version: '1', interfaces: [] });
	const { id } = (await (
		await call('worker-token', 'POST', '/worker/feed-x/feed', { source: 'access point' })
	).json()) as any;
	const flow = {
		mac,
		peer: '47.1.2.3',
		proto: 'TCP',
		port: 8883,
		side: 'peer',
		sentPackets: 2,
		sentBytes: 500,
		receivedPackets: 1,
		receivedBytes: 60
	};
	const send = (body: object) => call('worker-token', 'POST', '/worker/feed-x/report', { jobId: id, ...body });
	await send({
		seen: [{ mac, ip: '192.168.1.9' }],
		flows: [flow],
		names: [
			{ ip: '47.1.2.3', name: 'MQ.ecouser.net' },
			{ ip: 'junk', name: 'x' }
		]
	});
	await send({
		flows: [
			{ ...flow, tls: true },
			{ ...flow, peer: '192.168.1.2', port: 8888, side: 'self' }
		]
	});
	const device = (await (await call('ui-token', 'GET', `/api/devices/${mac}`)).json()) as any;
	const out = device.connections.find((c: any) => c.side === 'peer');
	assert.deepEqual(
		[out.sentBytes, out.receivedBytes, out.packets, out.tls, out.name, out.internet],
		[1000, 120, 6, true, 'mq.ecouser.net', true]
	);
	assert.equal(device.connections.find((c: any) => c.side === 'self').internet, false);

	assert.equal(((await (await send({ stats: { packets: 1 } })).json()) as any).stop, false);
	await call('ui-token', 'POST', `/api/jobs/${id}/stop`, {});
	assert.equal(((await (await send({ stats: { packets: 2 } })).json()) as any).stop, true);
});

test('alerts keep their evidence, skip expected behaviour, and stay dismissed', async () => {
	const { call } = setup();
	const [appliance, router, laptop] = ['aa:bb:cc:00:00:01', 'aa:bb:cc:00:00:02', 'aa:bb:cc:00:00:03'] as const;
	await call('worker-token', 'POST', '/worker/hello', { id: 'f', canSniff: false, version: '1', interfaces: [] });
	const { id } = (await (await call('worker-token', 'POST', '/worker/f/feed', { source: 'x' })).json()) as any;
	const finding = (mac: string, kind: string) => ({
		mac,
		kind,
		key: 'k',
		severity: 'high',
		summary: 'S',
		detail: 'D',
		payload: Buffer.from('ssid=home').toString('base64')
	});
	const report = () =>
		call('worker-token', 'POST', '/worker/f/report', {
			jobId: id,
			seen: [appliance, router, laptop].map((mac) => ({ mac })),
			facts: [
				{ mac: router, kind: 'role', value: 'gateway' },
				{ mac: laptop, kind: 'hostname', value: 'laptop' }
			],
			findings: [finding(appliance, 'lan_sweep'), finding(router, 'lan_sweep')],
			payloads: [
				{
					mac: appliance,
					peer: '47.1.2.3',
					proto: 'TCP',
					port: 80,
					sent: true,
					size: 9,
					data: Buffer.from('ssid=home').toString('base64')
				}
			]
		});
	await report();
	await call('worker-token', 'POST', '/worker/f/report', {
		jobId: id,
		findings: [finding(laptop, 'admin_port'), finding(appliance, 'admin_port')]
	});
	const list = async () => (await (await call('ui-token', 'GET', '/api/findings')).json()) as any[];
	assert.deepEqual((await list()).map((f) => [f.mac, f.kind]).sort(), [
		[appliance, 'admin_port'],
		[appliance, 'lan_sweep']
	]);
	const sweep = (await list()).find((f) => f.kind === 'lan_sweep');
	assert.equal(atob(sweep.payload), 'ssid=home');

	await call('ui-token', 'PATCH', `/api/findings/${sweep.id}`, { dismissed: true });
	await report();
	assert.equal((await list()).find((f) => f.id === sweep.id).dismissed, true);

	const payloads = async () =>
		(await (await call('ui-token', 'GET', `/api/devices/${appliance}/payloads`)).json()) as any[];
	assert.equal(atob((await payloads())[0].data), 'ssid=home');
	await call('ui-token', 'DELETE', `/api/devices/${appliance}/payloads`);
	assert.equal((await payloads()).length, 0);
	assert.ok((await list()).every((f) => f.payload === null));
});

test('router records land on the right device, with a place on the map', async () => {
	const store = new Store(openDb(':memory:'), 300_000);
	const geo = {
		ready: async () => true,
		place: (ip: string) => (ip === '8.8.8.8' ? { lat: 1, lon: 2, city: 'X', country: 'Y' } : null),
		owner: () => 'Owner'
	};
	const { app } = createApp(store, { ui: 'ui-token', worker: 'worker-token' }, geo);
	const call = async (token: string, method: string, path: string, body?: unknown) =>
		(
			await app.request(path, {
				method,
				headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
				...(body ? { body: JSON.stringify(body) } : {})
			})
		).json() as any;
	await call('worker-token', 'POST', '/worker/hello', {
		id: 'w',
		canSniff: true,
		version: '1',
		netflowPort: 2055,
		interfaces: [{ ...iface, gateway: '192.168.1.1' }]
	});
	const job = (await call('worker-token', 'GET', '/worker/w/jobs')).jobs.find((j: any) => j.type === 'netflow');
	assert.deepEqual(job.params, { iface: 'eth0', port: 2055 });

	const flow = {
		proto: 'TCP',
		port: 443,
		side: 'peer',
		sentPackets: 2,
		sentBytes: 100,
		receivedPackets: 3,
		receivedBytes: 900
	};
	await call('worker-token', 'POST', '/worker/w/report', {
		jobId: job.id,
		seen: [{ mac: 'aa:bb:cc:00:00:01', ip: '192.168.1.9' }],
		flows: [
			{ ...flow, ip: '192.168.1.9', peer: '8.8.8.8' },
			{ ...flow, ip: '192.168.1.9', peer: '192.168.1.1' },
			{ ...flow, ip: '192.168.1.77', peer: '8.8.8.8' },
			{ ...flow, ip: '9.9.9.9', peer: '8.8.8.8' }
		]
	});
	const { rows, strangers } = await call('ui-token', 'GET', '/api/destinations?hours=1');
	assert.equal(rows.length, 1);
	assert.deepEqual(
		[rows[0].mac, rows[0].peer, rows[0].sentBytes, rows[0].ports, rows[0].city, rows[0].owner],
		['aa:bb:cc:00:00:01', '8.8.8.8', 100, 'TCP 443', 'X', 'Owner']
	);
	assert.deepEqual(strangers, ['192.168.1.77']);
});

test('data use is kept per period, for internet traffic the router reported', async () => {
	const clock = { t: Date.UTC(2026, 11, 13, 10, 5) };
	const store = new Store(openDb(':memory:'), 300_000, () => clock.t);
	const { app, tick } = createApp(store, { ui: 'ui-token', worker: 'worker-token' });
	const get = (path: string) => app.request(path, { headers: { authorization: 'Bearer ui-token' } });
	store.workerHello('w', {
		canSniff: true,
		version: '1',
		netflowPort: 2055,
		interfaces: [{ ...iface, gateway: '192.168.1.1' }]
	});
	const jobs = store.takeJobs('w').jobs,
		router = jobs.find((j) => j.type === 'netflow')!,
		monitor = jobs.find((j) => j.type === 'monitor')!;
	const mac = 'aa:bb:cc:00:00:01';
	const flow = (peer: string, sentBytes: number) => ({
		ip: '192.168.1.9',
		peer,
		proto: 'TCP',
		port: 443,
		side: 'peer' as const,
		sentPackets: 1,
		sentBytes,
		receivedPackets: 1,
		receivedBytes: 10,
		tls: false
	});
	store.applyReport('w', { jobId: monitor.id, seen: [{ mac, ip: '192.168.1.9' }] });
	store.applyReport('w', { jobId: router.id, flows: [flow('8.8.8.8', 100), flow('192.168.1.1', 5000)] });
	store.applyReport('w', { jobId: monitor.id, flows: [flow('8.8.8.8', 7000)] });
	const start = clock.t;
	clock.t += 3_600_000;
	store.applyReport('w', { jobId: router.id, flows: [flow('8.8.8.8', 1), flow('1.1.1.1', 2)] });

	const hour = 3_600_000,
		first = start - (start % hour);
	const { devices, since } = (await (
		await get(`/api/traffic?edges=${first},${first + hour},${first + 2 * hour}`)
	).json()) as any;
	assert.equal(since, Date.UTC(2026, 11, 13, 10, 0));
	assert.deepEqual(
		[devices.length, devices[0].sent, devices[0].received, devices[0].destinations],
		[1, [100, 3], [10, 20], 2]
	);
	const peers = (await (await get(`/api/traffic/${mac}?from=${first}&to=${first + hour}`)).json()) as any;
	assert.deepEqual(
		peers.map((p: any) => [p.peer, p.sentBytes]),
		[['8.8.8.8', 100]]
	);
	assert.equal((await get('/api/traffic?edges=5,1')).status, 400);
	assert.equal((await get('/api/traffic')).status, 400);

	clock.t += 91 * 24 * hour;
	tick();
	assert.equal(store.trafficSince(), null);
});

test('a body that is too large is refused, even without a stated length', async () => {
	const { app } = createApp(new Store(openDb(':memory:'), 300_000), { ui: 'ui-token', worker: 'worker-token' });
	const body = new ReadableStream({
		start(controller) {
			for (let i = 0; i < 5; i++) controller.enqueue(new Uint8Array(1024 * 1024).fill(32));
			controller.close();
		}
	});
	const headers = { authorization: 'Bearer worker-token', 'content-type': 'application/json' };
	const response = await app.request('/worker/hello', { method: 'POST', headers, body, duplex: 'half' } as RequestInit);
	assert.equal(response.status, 413);
});
