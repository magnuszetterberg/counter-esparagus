import { createHash, timingSafeEqual } from 'node:crypto';
import { EventEmitter, once } from 'node:events';
import { Hono, type MiddlewareHandler } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { streamSSE } from 'hono/streaming';
import type { Geo } from './geo.ts';
import { Ignored } from './ignored.ts';
import { createNamer, isPublic } from './peers.ts';
import type { Store } from './store.ts';
import type { Threats } from './threats.ts';
import type { Packet } from './types.ts';
import {
	API_VERSION,
	BadRequest,
	checkSweepable,
	isMac,
	obj,
	parseDevicePatch,
	parseHello,
	parseJob,
	parseReport
} from './validate.ts';
import { createWatch } from './watch.ts';

type Vars = { Variables: { readOnly: boolean } };
type Topic = 'devices' | 'jobs' | 'workers';

const MAX_BODY = 4 * 1024 * 1024;
const PACKET_HISTORY = 300;
const DAY = 86_400_000;

const digest = (s: string) => createHash('sha256').update(s).digest();

/** Lets requests through that carry the token. The optional second one can look, but not change anything. */
function bearer(token: string, readToken?: string): MiddlewareHandler<Vars> {
	const full = digest(token);
	const read = readToken ? digest(readToken) : undefined;
	return async (c, next) => {
		const given = digest(/^Bearer (.+)$/.exec(c.req.header('authorization') ?? '')?.[1] ?? '');
		const readOnly = !!read && timingSafeEqual(given, read);
		if (!readOnly && !timingSafeEqual(given, full)) return c.json({ error: 'Unauthorized' }, 401);
		if (readOnly && c.req.method !== 'GET') return c.json({ error: 'This token can only read' }, 403);
		c.set('readOnly', readOnly);
		await next();
	};
}

export function createApp(
	store: Store,
	tokens: { ui: string; worker: string; read?: string },
	geo?: Geo,
	threats?: Threats
) {
	const app = new Hono<Vars>();
	const bus = new EventEmitter().setMaxListeners(0);
	const recent: Packet[] = [];

	const changed = (topic: Topic) => bus.emit('changed', topic);
	const namePeers = createNamer(store, () => changed('devices'));
	const watch = createWatch(store, geo, threats);
	const wake = (workerId: string) => bus.emit(`wake:${workerId}`);

	app.onError((e, c) => {
		if (e instanceof BadRequest || e instanceof SyntaxError) return c.json({ error: e.message }, 400);
		console.error(e);
		return c.json({ error: 'Internal error' }, 500);
	});
	app.notFound((c) => c.json({ error: 'Not found' }, 404));
	app.use('*', async (c, next) => {
		c.header('API-Version', String(API_VERSION));
		await next();
	});
	app.use('*', bodyLimit({ maxSize: MAX_BODY, onError: (c) => c.json({ error: 'Too large' }, 413) }));
	app.use('*', async (c, next) => {
		const hasBody = c.req.method === 'POST' || c.req.method === 'PATCH' || c.req.method === 'PUT';
		// Browsers can't send this type cross-site without permission, which blocks forged requests.
		if (hasBody && !c.req.header('content-type')?.startsWith('application/json')) {
			return c.json({ error: 'Expected application/json' }, 415);
		}
		await next();
	});

	// ---- for the frontend -----------------------------------------------

	const api = new Hono<Vars>();
	api.use('*', bearer(tokens.ui, tokens.read));

	api.get('/', (c) => c.json({ version: API_VERSION, readOnly: c.get('readOnly') }));

	api.get('/devices', (c) => {
		const since = store.now() - DAY;
		return c.json({ now: store.now(), since, devices: store.listDevices(since), coverage: store.coverageSince(since) });
	});
	api.get('/devices/:mac', (c) => {
		const device = store.getDevice(c.req.param('mac'));
		if (!device) return c.json({ error: 'No such device' }, 404);
		const peers = device.connections as unknown as { peer: string; name: string | null }[];
		void namePeers(peers);
		return c.json({ ...device, connections: peers.map((p) => ({ ...p, internet: isPublic(p.peer) })) });
	});
	api.patch('/devices/:mac', async (c) => {
		const mac = c.req.param('mac');
		if (!isMac(mac) || !store.updateDevice(mac, parseDevicePatch(await c.req.json())))
			return c.json({ error: 'No such device' }, 404);
		changed('devices');
		return c.json(store.getDevice(mac));
	});
	api.get('/findings', (c) => {
		const findings = store.listFindings(c.req.query('mac'));
		// What devices sent can include passwords, which a program that only reads has no need for.
		return c.json(c.get('readOnly') ? findings.map((f) => ({ ...f, payload: null })) : findings);
	});
	api.get('/findings/:id/connections', async (c) => {
		await geo?.ready();
		const contacts = store.findingContacts(Number(c.req.param('id')) || 0).filter((x) => isPublic(x.peer));
		return c.json(
			contacts.slice(0, 200).map((x) => ({
				peer: x.peer,
				owner: geo?.owner(x.peer) ?? null,
				country: geo?.place(x.peer)?.country ?? null,
				listed: threats?.check(x.peer)?.list ?? null,
				proto: x.proto,
				port: x.port,
				sentBytes: x.sentBytes,
				receivedBytes: x.receivedBytes,
				firstSeen: x.firstSeen,
				lastSeen: x.lastSeen
			}))
		);
	});
	/** What the alerts are based on, so an empty list can be told apart from nobody looking. */
	api.get('/watch', (c) => c.json(watch.status()));
	api.patch('/findings/:id', async (c) => {
		const { dismissed } = obj(await c.req.json());
		if (typeof dismissed !== 'boolean') throw new BadRequest('dismissed must be true or false');
		if (!store.dismissFinding(Number(c.req.param('id')) || 0, dismissed))
			return c.json({ error: 'No such alert' }, 404);
		changed('devices');
		return c.json({ ok: true });
	});
	api.get('/devices/:mac/payloads', (c) => {
		if (c.get('readOnly')) return c.json({ error: 'This token cannot read saved contents' }, 403);
		return c.json(store.listPayloads(c.req.param('mac')));
	});
	api.delete('/devices/:mac/payloads', (c) => {
		store.deletePayloads(c.req.param('mac'));
		changed('devices');
		return c.json({ ok: true });
	});
	api.delete('/devices/:mac', (c) => {
		if (!store.deleteDevice(c.req.param('mac'))) return c.json({ error: 'No such device' }, 404);
		changed('devices');
		return c.json({ ok: true });
	});

	/** Every internet address that devices exchanged data with, and where it is. */
	api.get('/destinations', async (c) => {
		const hours = Number(c.req.query('hours')) || 0;
		const located = (await geo?.ready()) ?? false;
		const rows = store
			.listDestinations(hours > 0 ? store.now() - hours * 3_600_000 : 0)
			.filter((r) => isPublic(r.peer));
		return c.json({
			now: store.now(),
			located,
			strangers: store.listStrangers(),
			rows: rows.slice(0, 5000).map((r) => ({
				...r,
				...(geo?.place(r.peer) ?? { lat: null, lon: null, city: null, country: null }),
				owner: geo?.owner(r.peer) ?? null
			}))
		});
	});
	/** Data use per device. "edges" are the times that separate one column of the chart from the next. */
	api.get('/traffic', (c) => {
		const edges = (c.req.query('edges') ?? '').split(',').map(Number);
		if (
			edges.length < 2 ||
			edges.length > 500 ||
			!edges.every((e, i) => Number.isSafeInteger(e) && (!i || e > edges[i - 1]!))
		)
			throw new BadRequest('edges must be increasing times');
		return c.json({ since: store.trafficSince(), devices: store.trafficByDevice(edges) });
	});
	api.get('/traffic/:mac', async (c) => {
		const [from, to] = [Number(c.req.query('from')), Number(c.req.query('to'))];
		if (!Number.isSafeInteger(from) || !Number.isSafeInteger(to)) throw new BadRequest('from and to must be times');
		await geo?.ready();
		return c.json(
			store.trafficByPeer(c.req.param('mac'), from, to).map((p) => ({
				...p,
				owner: geo?.owner(p.peer) ?? null,
				city: geo?.place(p.peer)?.city ?? null,
				country: geo?.place(p.peer)?.country ?? null
			}))
		);
	});
	api.get('/history', (c) => c.json(store.listEvents(300)));
	api.get('/packets', (c) => c.json(recent));

	api.get('/workers', (c) => c.json({ workers: store.listWorkers(), jobs: store.listJobs() }));
	api.delete('/workers/:id', (c) => {
		const worker = store.getWorker(c.req.param('id'));
		if (!worker) return c.json({ error: 'No such worker' }, 404);
		if (worker.online) throw new BadRequest('Stop the worker before removing it');
		store.deleteWorker(worker.id);
		changed('workers');
		return c.json({ ok: true });
	});
	api.put('/workers/:id/monitors/:iface', async (c) => {
		const worker = store.getWorker(c.req.param('id'));
		const iface = worker?.interfaces.find((i) => i.name === c.req.param('iface'));
		if (!worker || !iface) return c.json({ error: 'No such interface' }, 404);
		const { enabled } = obj(await c.req.json());
		if (typeof enabled !== 'boolean') throw new BadRequest('enabled must be true or false');
		if (enabled) checkSweepable(iface);
		store.setMonitor(worker.id, iface.name, enabled);
		wake(worker.id);
		changed('jobs');
		return c.json({ ok: true });
	});

	api.post('/workers/:id/jobs', async (c) => {
		const worker = store.getWorker(c.req.param('id'));
		if (!worker) return c.json({ error: 'No such worker' }, 404);
		if (!worker.online) throw new BadRequest('That worker is offline');
		const { type, params } = parseJob(await c.req.json(), worker);
		const job = store.createJob(worker.id, type, params);
		wake(worker.id);
		changed('jobs');
		return c.json(job, 201);
	});
	api.post('/jobs/:id/stop', (c) => {
		const job = store.stopJob(c.req.param('id'));
		if (!job) return c.json({ error: 'No such job' }, 404);
		wake(job.workerId);
		changed('jobs');
		return c.json(job);
	});

	api.get('/events', (c) =>
		streamSSE(c, async (stream) => {
			const dirty = new Set<Topic>();
			let packets: Packet[] = [];
			const onChanged = (t: Topic) => dirty.add(t);
			const onPackets = (p: Packet[]) => {
				packets = [...packets, ...p].slice(-PACKET_HISTORY);
			};
			bus.on('changed', onChanged).on('packets', onPackets);
			stream.onAbort(() => void bus.off('changed', onChanged).off('packets', onPackets));
			await stream.writeSSE({ event: 'hello', data: '{}' });
			// Batched, so a busy network can't flood the browser.
			for (let tick = 0; !stream.aborted; tick++) {
				for (const topic of dirty) await stream.writeSSE({ event: 'changed', data: JSON.stringify(topic) });
				dirty.clear();
				if (packets.length) {
					const batch = packets;
					packets = [];
					await stream.writeSSE({ event: 'packets', data: JSON.stringify(batch) });
				} else if (tick % 20 === 0) await stream.writeSSE({ event: 'ping', data: '{}' });
				await stream.sleep(750);
			}
		})
	);

	// ---- for workers ----------------------------------------------------

	const worker = new Hono<Vars>();
	worker.use('*', bearer(tokens.worker));

	worker.post('/hello', async (c) => {
		const { id, ...info } = parseHello(await c.req.json());
		store.workerHello(id, info);
		changed('workers');
		changed('jobs');
		return c.json({ ok: true, api: API_VERSION });
	});

	/** Long poll: answers at once when there is work, otherwise after ~20 s. */
	worker.get('/:id/jobs', async (c) => {
		const id = c.req.param('id');
		if (!store.touchWorker(id)) return c.json({ error: 'Say hello first' }, 404);
		store.failLostJobs(id, (c.req.query('running') ?? '').split(','));
		let work = store.takeJobs(id);
		// "stopping" lists the stops the worker already knows about, so it isn't woken for them again.
		const known = new Set((c.req.query('stopping') ?? '').split(','));
		const nothing = () => !work.jobs.length && work.stop.every((j) => known.has(j));
		if (nothing()) {
			const signal = AbortSignal.any([AbortSignal.timeout(20_000), c.req.raw.signal]);
			await once(bus, `wake:${id}`, { signal }).catch(() => {});
			// If the worker hung up, leave the jobs queued for its next request.
			if (!c.req.raw.signal.aborted) work = store.takeJobs(id);
		}
		if (work.jobs.length) changed('jobs');
		return c.json(work);
	});

	worker.post('/:id/feed', async (c) => {
		const id = c.req.param('id');
		if (!store.touchWorker(id)) return c.json({ error: 'Say hello first' }, 404);
		const job = store.startFeed(
			id,
			String(obj(await c.req.json()).source ?? 'feed')
				.replace(/[^\w.\- ]/g, '')
				.slice(0, 40) || 'feed'
		);
		changed('jobs');
		return c.json({ id: job.id }, 201);
	});

	worker.post('/:id/report', async (c) => {
		const id = c.req.param('id');
		const ignored = new Ignored();
		const report = parseReport(await c.req.json(), ignored);
		store.touchWorker(id);
		const result = store.applyReport(id, report, ignored);
		if (!result) return c.json({ error: 'No such job' }, 404);
		if (result.devicesChanged) changed('devices');
		if (result.jobChanged) changed('jobs');
		if (report.packets?.length) {
			recent.push(...report.packets);
			recent.splice(0, recent.length - PACKET_HISTORY);
			bus.emit('packets', report.packets);
		}
		return c.json({ ok: true, stop: result.stop, ignored: ignored.list() });
	});

	app.route('/api', api);
	app.route('/worker', worker);

	/** Goes through the latest connections. Call it about once a minute. */
	const lookout = async () => {
		if (await watch.run()) changed('devices');
	};
	const tick = () => {
		if (store.reapSessions()) changed('devices');
		store.superviseMonitors();
		if (store.endDeadFeeds()) changed('jobs');
		store.trimTraffic();
		for (const w of store.listWorkers()) if (w.online) wake(w.id);
		changed('workers');
	};
	return { app, tick, lookout, recheck: watch.reset };
}
