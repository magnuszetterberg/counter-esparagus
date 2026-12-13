import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS devices (
	mac TEXT PRIMARY KEY,
	ip TEXT, network TEXT, vendor TEXT, hostname TEXT,
	private_mac INTEGER NOT NULL DEFAULT 0,
	first_seen INTEGER NOT NULL,
	last_seen INTEGER NOT NULL,
	-- worked out from facts
	auto_type TEXT, auto_make TEXT, auto_model TEXT, confidence TEXT, reasons TEXT NOT NULL DEFAULT '[]',
	-- entered by the user; these always win
	label TEXT, type TEXT, make TEXT, model TEXT, notes TEXT
);
-- One row per stretch of time a device was online.
CREATE TABLE IF NOT EXISTS sessions (
	id INTEGER PRIMARY KEY,
	mac TEXT NOT NULL REFERENCES devices(mac) ON DELETE CASCADE,
	online_at INTEGER NOT NULL,
	offline_at INTEGER,
	-- arrived: we were watching when it came online. monitoring_started: it may have been online already.
	start_reason TEXT NOT NULL CHECK (start_reason IN ('arrived','monitoring_started')),
	-- left: it stopped answering. monitoring_stopped: we stopped looking, so its state is unknown.
	end_reason TEXT CHECK (end_reason IN ('left','monitoring_stopped'))
);
CREATE INDEX IF NOT EXISTS sessions_mac ON sessions(mac, online_at);
CREATE UNIQUE INDEX IF NOT EXISTS sessions_open ON sessions(mac) WHERE offline_at IS NULL;
-- Stretches of time during which a network was being swept regularly.
CREATE TABLE IF NOT EXISTS coverage (
	id INTEGER PRIMARY KEY,
	network TEXT NOT NULL,
	started_at INTEGER NOT NULL,
	last_sweep INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS coverage_network ON coverage(network, last_sweep);
CREATE TABLE IF NOT EXISTS facts (
	mac TEXT NOT NULL REFERENCES devices(mac) ON DELETE CASCADE,
	kind TEXT NOT NULL, value TEXT NOT NULL,
	first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
	PRIMARY KEY (mac, kind, value)
) WITHOUT ROWID;
-- Totals per connection kind. side says whose port it is: the peer's, or the device's own.
CREATE TABLE IF NOT EXISTS connections (
	mac TEXT NOT NULL REFERENCES devices(mac) ON DELETE CASCADE,
	peer TEXT NOT NULL, proto TEXT NOT NULL, port INTEGER NOT NULL,
	side TEXT NOT NULL CHECK (side IN ('peer','self')),
	sent_packets INTEGER NOT NULL, sent_bytes INTEGER NOT NULL,
	received_packets INTEGER NOT NULL, received_bytes INTEGER NOT NULL,
	tls INTEGER NOT NULL DEFAULT 0,
	first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
	PRIMARY KEY (mac, peer, proto, port, side)
) WITHOUT ROWID;
-- What each device exchanged with each internet address, per ten minutes. Only from the router's records, which see everything once.
CREATE TABLE IF NOT EXISTS traffic (
	at INTEGER NOT NULL,
	mac TEXT NOT NULL REFERENCES devices(mac) ON DELETE CASCADE,
	peer TEXT NOT NULL,
	sent_bytes INTEGER NOT NULL, received_bytes INTEGER NOT NULL,
	PRIMARY KEY (at, mac, peer)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS traffic_mac ON traffic(mac, at);
CREATE TABLE IF NOT EXISTS peer_names (
	ip TEXT NOT NULL, name TEXT NOT NULL,
	source TEXT NOT NULL CHECK (source IN ('seen','reverse')),
	last_seen INTEGER NOT NULL,
	PRIMARY KEY (ip, source)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS findings (
	id INTEGER PRIMARY KEY,
	mac TEXT NOT NULL REFERENCES devices(mac) ON DELETE CASCADE,
	kind TEXT NOT NULL, key TEXT NOT NULL,
	severity TEXT NOT NULL CHECK (severity IN ('high','medium','low')),
	summary TEXT NOT NULL, detail TEXT NOT NULL, peer TEXT, port INTEGER, payload BLOB,
	first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
	dismissed INTEGER NOT NULL DEFAULT 0,
	UNIQUE (mac, kind, key)
);
CREATE TABLE IF NOT EXISTS payloads (
	id INTEGER PRIMARY KEY,
	mac TEXT NOT NULL REFERENCES devices(mac) ON DELETE CASCADE,
	at INTEGER NOT NULL, peer TEXT NOT NULL, proto TEXT NOT NULL, port INTEGER NOT NULL,
	sent INTEGER NOT NULL, size INTEGER NOT NULL, data BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS payloads_mac ON payloads(mac, at);
CREATE TABLE IF NOT EXISTS workers (
	id TEXT PRIMARY KEY,
	can_sniff INTEGER NOT NULL, interfaces TEXT NOT NULL, version TEXT NOT NULL,
	last_seen INTEGER NOT NULL,
	-- where it listens for the router's connection records
	netflow_port INTEGER
);
-- Interfaces the user wants watched for devices coming and going.
CREATE TABLE IF NOT EXISTS monitors (
	worker_id TEXT NOT NULL REFERENCES workers(id) ON DELETE CASCADE,
	iface TEXT NOT NULL, enabled INTEGER NOT NULL,
	PRIMARY KEY (worker_id, iface)
);
CREATE TABLE IF NOT EXISTS jobs (
	id TEXT PRIMARY KEY,
	worker_id TEXT NOT NULL REFERENCES workers(id) ON DELETE CASCADE,
	type TEXT NOT NULL, params TEXT NOT NULL, status TEXT NOT NULL,
	progress TEXT, error TEXT, stats TEXT NOT NULL DEFAULT '{}',
	created_at INTEGER NOT NULL, started_at INTEGER, finished_at INTEGER
);
CREATE INDEX IF NOT EXISTS jobs_worker ON jobs(worker_id, status);
`;

export function openDb(path: string): DatabaseSync {
	if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
	const db = new DatabaseSync(path);
	db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 3000;');
	db.exec(SCHEMA);
	return db;
}

export function transaction<T>(db: DatabaseSync, fn: () => T): T {
	db.exec('BEGIN IMMEDIATE');
	try {
		const result = fn();
		db.exec('COMMIT');
		return result;
	} catch (e) {
		db.exec('ROLLBACK');
		throw e;
	}
}
