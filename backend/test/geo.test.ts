import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { openGeo } from '../src/geo.ts';

test('a missing or damaged location database only means there are no locations', async (t) => {
	const dir = await mkdtemp(join(tmpdir(), 'geo-'));
	t.after(() => rm(dir, { recursive: true }));
	const geo = openGeo(dir);
	assert.equal(await geo.ready(), false);

	const complaints = t.mock.method(console, 'error', () => {});
	await writeFile(join(dir, 'city.mmdb'), 'damaged');
	await writeFile(join(dir, 'asn.mmdb'), 'damaged');
	assert.equal(await geo.ready(), false);
	assert.equal(await geo.ready(), false);
	assert.equal(complaints.mock.callCount(), 1);
	assert.equal(geo.place('8.8.8.8'), null);
	assert.equal(geo.owner('8.8.8.8'), null);
});
