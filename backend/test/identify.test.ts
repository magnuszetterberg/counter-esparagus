import assert from 'node:assert/strict';
import { test } from 'node:test';
import { identify } from '../src/identify.ts';

const id = (...facts: [string, string][]) => identify(facts.map(([kind, value]) => ({ kind, value })));

test('identifies devices from typical facts', () => {
	assert.equal(
		id(['vendor', 'Google, Inc.'], ['mdns_model', 'Google Nest Mini'], ['mdns_service', '_googlezone._tcp']).type,
		'speaker'
	);
	assert.equal(id(['hostname', 'Galaxy-S20-5G']).type, 'phone');
	assert.equal(id(['vendor', 'Crow Electronic Engeneering'], ['hostname', 'Alarm000001']).type, 'alarm system');
	assert.equal(id(['vendor', 'IKEA of Sweden AB'], ['mdns_service', '_ihsp._tcp']).type, 'smart home hub');
	assert.equal(id(['vendor', 'CLOUD NETWORK TECHNOLOGY SINGAPORE PTE. LTD.'], ['hostname', 'PS5-000001']).make, 'Sony');
	assert.equal(
		id(['vendor', 'Samsung Electronics Co.,Ltd'], ['mdns_model', 'LS03F_PM'], ['mdns_service', '_airplay._tcp']).type,
		'tv'
	);
});

test('the make leaves out the legal form of the company', () => {
	assert.equal(id(['vendor', 'Synology Incorporated']).make, 'Synology');
	assert.equal(id(['vendor', 'Samsung Electronics Co.,Ltd']).make, 'Samsung');
});

test('a module maker is never presented as the make', () => {
	const d = id(['vendor', 'HUNAN FN-LINK TECHNOLOGY LIMITED']);
	assert.deepEqual([d.type, d.make, d.confidence], ['smart appliance', null, 'low']);
});

test('contacting Ecovacs outweighs a generic chip, but stays short of high confidence', () => {
	const d = id(['vendor', 'HUNAN FN-LINK TECHNOLOGY LIMITED'], ['dns_query', 'portal-eu.ecouser.net']);
	assert.deepEqual([d.type, d.make, d.confidence], ['robot vacuum', 'Ecovacs', 'low']);
});

test('a phone running the vacuum app is still a phone', () => {
	assert.equal(id(['hostname', 'Galaxy-S25'], ['dns_query', 'portal-eu.ecouser.net']).type, 'phone');
});

test('says nothing when it knows nothing', () => {
	assert.deepEqual(id(), { type: null, make: null, model: null, confidence: null, reasons: [] });
});
