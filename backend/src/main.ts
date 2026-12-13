import { serve } from '@hono/node-server';
import { createApp } from './app.ts';
import { loadConfig } from './config.ts';
import { openDb } from './db.ts';
import { openGeo } from './geo.ts';
import { Store } from './store.ts';
import { openThreats } from './threats.ts';

const config = loadConfig();
const db = openDb(config.dbPath);
const store = new Store(db, config.offlineAfterMs);
// Settle sessions left open by the last run before any new sightings arrive.
store.reapSessions();

const threats = config.threatsDir ? openThreats(config.threatsDir, () => recheck()) : undefined;
const { app, tick, lookout, recheck } = createApp(
	store,
	{ ui: config.uiToken, worker: config.workerToken, read: config.readToken },
	openGeo(config.geoDir),
	threats
);
const complain = (e: unknown) => console.error(e);
const timers = [
	setInterval(tick, 15_000),
	setInterval(() => lookout().catch(complain), 60_000),
	setInterval(() => threats?.refresh().catch(complain), 3_600_000)
];
(async () => {
	await threats?.load();
	await lookout();
	await threats?.refresh();
	await lookout();
})().catch(complain);

const server = serve({ fetch: app.fetch, hostname: config.host, port: config.port }, (info) =>
	console.log(`Backend on http://${info.address}:${info.port}, database ${config.dbPath}`)
);

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
	process.on(signal, () => {
		timers.forEach(clearInterval);
		server.close();
		db.close();
		process.exit(0);
	});
}
