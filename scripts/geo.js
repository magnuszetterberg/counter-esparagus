// Downloads the free DB-IP databases, so addresses can be placed on the map without asking anyone about them.
import { createWriteStream } from 'node:fs';
import { mkdir, rename, rm } from 'node:fs/promises';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { createGunzip } from 'node:zlib';

const dir = new URL('../data/geo/', import.meta.url);
await mkdir(dir, { recursive: true });

/** This month's edition, or last month's if it isn't out yet. */
async function open(name) {
	for (const back of [0, 1]) {
		const now = new Date();
		const month = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - back, 1)).toISOString().slice(0, 7);
		const response = await fetch(`https://download.db-ip.com/free/dbip-${name}-lite-${month}.mmdb.gz`);
		if (response.ok) return { month, body: response.body };
		await response.body?.cancel();
	}
	throw new Error(`Could not download the ${name} database from db-ip.com.`);
}

for (const name of ['city', 'asn']) {
	const { month, body } = await open(name);
	console.log(`Downloading ${name} (${month})`);
	const part = new URL(`${name}.mmdb.part`, dir);
	try {
		await pipeline(Readable.fromWeb(body), createGunzip(), createWriteStream(part));
		await rename(part, new URL(`${name}.mmdb`, dir));
	} finally {
		await rm(part, { force: true });
	}
}
console.log('Done. IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0.');
