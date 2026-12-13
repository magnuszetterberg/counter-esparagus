import { dirname, join, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '../..');

function secret(name: string): string {
	const value = process.env[name] ?? '';
	if (value.length < 32) throw new Error(`${name} is missing or too short. Run "npm run setup" first.`);
	return value;
}

export function loadConfig() {
	const dbPath = resolve(root, process.env.DB_PATH || 'data/network.db');
	const config = {
		host: process.env.BACKEND_HOST || '127.0.0.1',
		port: Number(process.env.BACKEND_PORT || 4000),
		dbPath,
		geoDir: resolve(root, process.env.GEO_DIR || join(dirname(dbPath), 'geo')),
		uiToken: secret('UI_TOKEN'),
		workerToken: secret('WORKER_TOKEN'),
		readToken: process.env.READ_TOKEN ? secret('READ_TOKEN') : undefined,
		threatsDir: process.env.THREAT_LISTS === 'off' ? null : join(dirname(dbPath), 'threats'),
		offlineAfterMs: Number(process.env.OFFLINE_AFTER || 300) * 1000
	};
	if (new Set([config.uiToken, config.workerToken, config.readToken]).size < 3)
		throw new Error('UI_TOKEN, WORKER_TOKEN and READ_TOKEN must differ.');
	if (!(config.offlineAfterMs >= 60_000)) throw new Error('OFFLINE_AFTER must be at least 60 seconds.');
	return config;
}
