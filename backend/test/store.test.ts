import assert from 'node:assert/strict';
import { test } from 'node:test';
import { openDb } from '../src/db.ts';
import { Store } from '../src/store.ts';

const MIN = 60_000;
const NET = '192.168.1.0/24';
const PHONE = '0e:00:00:00:00:01';
const ROUTER = '84:78:48:00:00:01';

function setup() {
	const clock = { t: 1_000_000_000_000 };
	const store = new Store(openDb(':memory:'), 5 * MIN, () => clock.t);
	const iface = { name: 'eth0', mac: '02:00:00:00:00:09', ip: '192.168.1.2', cidr: NET, hosts: 254, isDefault: true };
	store.workerHello('w', { canSniff: true, interfaces: [iface], version: '1' });
	const job = store.takeJobs('w').jobs[0]!;
	/** One minute passes, then a sweep sees exactly these devices. */
	const sweep = (...macs: string[]) => {
		clock.t += MIN;
		store.applyReport('w', { jobId: job.id, swept: NET, seen: macs.map((mac) => ({ mac, network: NET })) });
		store.reapSessions();
	};
	return { store, clock, job, sweep };
}

test('the default interface is monitored automatically', () => {
	const { job } = setup();
	assert.equal(job.type, 'monitor');
	assert.deepEqual(job.params, { iface: 'eth0' });
});

test('records when a device arrives and leaves', () => {
	const { store, clock, sweep } = setup();
	sweep(ROUTER);
	sweep(ROUTER);
	sweep(ROUTER, PHONE);
	const arrived = clock.t;
	sweep(ROUTER, PHONE);
	const lastSeen = clock.t;
	for (let i = 0; i < 7; i++) sweep(ROUTER);

	const phone = store.getDevice(PHONE)!;
	assert.equal(phone.status, 'offline');
	assert.deepEqual(
		{ ...phone.sessions[0] },
		{ onlineAt: arrived, offlineAt: lastSeen, startReason: 'arrived', endReason: 'left' }
	);

	const router = store.getDevice(ROUTER)!;
	assert.equal(router.status, 'online');
	assert.equal(router.sessions.length, 1);
	assert.equal(router.sessions[0]!.startReason, 'monitoring_started');
});

test('a missed sweep or two does not count as leaving', () => {
	const { store, sweep } = setup();
	sweep(PHONE);
	sweep();
	sweep();
	sweep(PHONE);
	assert.equal(store.getDevice(PHONE)!.sessions.length, 1);
	assert.equal(store.getDevice(PHONE)!.status, 'online');
});

test('when monitoring stops, devices become unknown rather than offline', () => {
	const { store, clock, sweep } = setup();
	sweep(PHONE);
	sweep(PHONE);
	clock.t += 60 * MIN;
	store.reapSessions();
	const phone = store.getDevice(PHONE)!;
	assert.equal(phone.status, 'unknown');
	assert.equal(phone.sessions[0]!.endReason, 'monitoring_stopped');

	sweep(PHONE);
	assert.equal(store.getDevice(PHONE)!.sessions[0]!.startReason, 'monitoring_started');
});

test('a device last seen before a monitoring gap is not claimed to have left', () => {
	const { store, clock, sweep } = setup();
	sweep(PHONE);
	clock.t += 60 * MIN;
	// Monitoring resumes and sweeps before the old session was settled.
	sweep(ROUTER);
	assert.equal(store.getDevice(PHONE)!.sessions[0]!.endReason, 'monitoring_stopped');
});

test('user details override the automatic guess', () => {
	const { store, sweep } = setup();
	sweep(PHONE);
	store.updateDevice(PHONE, { type: 'robot vacuum', make: 'Ecovacs', label: 'Dusty' });
	const d = store.getDevice(PHONE)!;
	assert.deepEqual([d.name, d.type, d.make, d.confidence], ['Dusty', 'robot vacuum', 'Ecovacs', 'confirmed']);
	store.updateDevice(PHONE, { type: '' });
	assert.equal(store.getDevice(PHONE)!.custom.type, null);
});

test('a restarted worker gets its monitor back, and disabling it stops it', () => {
	const { store, job } = setup();
	const w = store.getWorker('w')!;
	store.workerHello('w', { canSniff: true, interfaces: w.interfaces, version: '1' });
	assert.equal(store.getJob(job.id)!.status, 'failed');
	const next = store.takeJobs('w').jobs;
	assert.equal(next.length, 1);
	store.setMonitor('w', 'eth0', false);
	assert.deepEqual(store.takeJobs('w').stop, [next[0]!.id]);
});

test('a worker whose network changed keeps the jobs it is still running', () => {
	const { store, job } = setup();
	const [iface] = store.getWorker('w')!.interfaces;
	const added = { ...iface!, name: 'wlan0', isDefault: false };
	store.workerHello('w', { canSniff: true, interfaces: [iface!, added], version: '1', running: [job.id] });
	assert.equal(store.getJob(job.id)!.status, 'running');
	assert.equal(store.getWorker('w')!.interfaces.length, 2);
	assert.equal(store.takeJobs('w').jobs.length, 0);
});
