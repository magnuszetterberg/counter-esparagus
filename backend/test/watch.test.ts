import assert from 'node:assert/strict';
import { test } from 'node:test';
import { openDb } from '../src/db.ts';
import { Store } from '../src/store.ts';
import { parseList } from '../src/threats.ts';
import type { Flow } from '../src/types.ts';
import { createWatch } from '../src/watch.ts';

const HOUR = 3_600_000;
const VACUUM = 'aa:bb:cc:00:00:01',
	LAPTOP = 'aa:bb:cc:00:00:02';

function setup() {
	const clock = { t: Date.UTC(2026, 11, 1, 12) };
	const store = new Store(openDb(':memory:'), 300_000, () => clock.t);
	store.workerHello('w', {
		canSniff: true,
		version: '1',
		netflowPort: 2055,
		interfaces: [
			{
				name: 'eth0',
				mac: '02:00:00:00:00:09',
				ip: '192.168.1.2',
				cidr: '192.168.1.0/24',
				hosts: 254,
				isDefault: true,
				gateway: '192.168.1.1'
			}
		]
	});
	const job = store.takeJobs('w').jobs.find((j) => j.type === 'netflow')!;
	store.applyReport('w', {
		jobId: job.id,
		seen: [
			{ mac: VACUUM, ip: '192.168.1.9' },
			{ mac: LAPTOP, ip: '192.168.1.10' }
		]
	});
	store.updateDevice(VACUUM, { type: 'robot vacuum' });
	store.updateDevice(LAPTOP, { type: 'computer' });
	const geo = {
		ready: async () => true,
		owner: () => 'Owner',
		place: (ip: string) => ({ lat: 1, lon: 1, city: null, country: ip.startsWith('47.') ? 'Germany' : 'Brazil' })
	};
	const threats = {
		status: () => null,
		check: (ip: string) => (ip === '47.6.6.6' ? { list: 'L', meaning: 'bad', severity: 'high' as const } : null)
	};
	const watch = createWatch(store, geo, threats);
	const flows = async (mac: string, ...list: Partial<Flow>[]) => {
		clock.t += 60_000;
		store.applyReport('w', {
			jobId: job.id,
			flows: list.map((f) => ({
				mac,
				peer: '47.1.1.1',
				proto: 'TCP',
				port: 443,
				side: 'peer',
				sentPackets: 5,
				sentBytes: 1000,
				receivedPackets: 5,
				receivedBytes: 1000,
				tls: false,
				...f
			}))
		});
		await watch.run();
		return store
			.listFindings()
			.map((f: any) => `${f.severity} ${f.kind}`)
			.sort();
	};
	return { store, clock, flows, watch };
}

test('ordinary traffic raises nothing', async () => {
	const { flows } = setup();
	assert.deepEqual(await flows(VACUUM, {}, { port: 8883 }, { proto: 'UDP', port: 123 }), []);
	assert.deepEqual(await flows(LAPTOP, { port: 80 }, { port: 22 }, { proto: 'UDP', port: 53 }), []);
});

test('a port that strangers get an answer from is reported, a closed one is not', async () => {
	const { flows, store } = setup();
	assert.deepEqual(await flows(LAPTOP, { side: 'self', port: 22, sentPackets: 2, sentBytes: 80 }), []);
	assert.deepEqual(await flows(LAPTOP, { side: 'self', port: 49152 }), []);
	assert.deepEqual(await flows(LAPTOP, { side: 'self', port: 443 }, { side: 'self', port: 443, peer: '47.6.6.6' }), [
		'medium exposed'
	]);
	const f = store.listFindings()[0] as any;
	assert.match(f.detail, /2 internet addresses connected.*1 of them is on a public list/);
	assert.equal(store.findingContacts(f.id).length, 2);
	assert.deepEqual(await flows(LAPTOP, { side: 'self', port: 3389 }), ['high exposed', 'medium exposed']);
});

test('known malicious addresses and behaviour of infected devices', async () => {
	const { flows } = setup();
	assert.deepEqual(await flows(VACUUM, { peer: '47.6.6.6' }), ['high threat']);
	assert.deepEqual(await flows(VACUUM, { port: 23 }), ['high odd_port', 'high threat']);
	const { flows: other } = setup();
	assert.deepEqual(
		await other(VACUUM, ...Array.from({ length: 45 }, (_, i) => ({ peer: `47.2.0.${i + 1}`, port: 7547 }))),
		['high many_hosts']
	);
});

test('a malicious address that pings or scans a device is not something the device contacted', async () => {
	const { flows, store } = setup();
	const ping = { peer: '47.6.6.6', proto: 'ICMP', port: 0 };
	const scan = { sentPackets: 1, sentBytes: 44, receivedPackets: 2, receivedBytes: 88 };
	assert.deepEqual(
		await flows(
			LAPTOP,
			{ ...ping, sentPackets: 0, sentBytes: 0, receivedPackets: 1, receivedBytes: 72 },
			{ ...ping, ...scan },
			{ peer: '47.6.6.6', side: 'self', port: 443, ...scan },
			{ peer: '47.6.6.6', proto: 'UDP', port: 5060, sentPackets: 0, sentBytes: 0 }
		),
		['medium exposed'] // the scan did get an answer on port 443
	);
	assert.deepEqual(await flows(LAPTOP, { peer: '47.6.6.6', ...scan }), ['high threat', 'medium exposed']);
	assert.match((store.listFindings()[0] as any).detail, /It sent 44 bytes and received 88 bytes\./);
});

test('a dismissed alert stays dismissed, and is not renewed without new traffic', async () => {
	const { flows, store, clock, watch } = setup();
	await flows(VACUUM, { port: 23 });
	const { id, lastSeen } = store.listFindings()[0] as any;
	store.dismissFinding(id, true);
	clock.t += 1000;
	watch.reset();
	assert.equal(await watch.run(), false);
	await flows(VACUUM, { port: 23 });
	const again = store.listFindings()[0] as any;
	assert.equal(again.dismissed, true);
	assert.ok(again.lastSeen > lastSeen);
});

test('uploads and countries are compared with the past, once there is one', async () => {
	const { flows, clock } = setup();
	assert.deepEqual(await flows(VACUUM, { sentBytes: 30_000_000 }, { peer: '200.1.1.1' }), []);
	const { flows: later, clock: t } = setup();
	await later(VACUUM, { sentBytes: 50_000 });
	t.t += 80 * HOUR;
	assert.deepEqual(await later(VACUUM, { sentBytes: 30_000_000 }), ['medium upload']);
	t.t += 2 * HOUR;
	assert.deepEqual(await later(VACUUM, { peer: '200.1.1.2', proto: 'ICMP', port: 0 }), ['medium upload']);
	assert.deepEqual(await later(VACUUM, { peer: '200.1.1.1' }), ['medium new_country', 'medium upload']);
	clock.t += HOUR * 2;
	assert.deepEqual(await flows(VACUUM, { sentBytes: 150_000_000 }), ['medium upload']);
});

test('threat lists: reads the formats, ignores absurd entries', () => {
	assert.deepEqual(
		parseList('# 1.2.3.4\n{"cidr":"2.26.75.0/24","sblid":"x"}\n9.9.9.9\r\n0.0.0.0/0\n300.1.1.1\n<html>\n1.2.3.4.5'),
		[
			['2.26.75.0', 24],
			['9.9.9.9', 32]
		]
	);
});
