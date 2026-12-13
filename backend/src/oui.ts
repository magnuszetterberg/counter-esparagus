import { existsSync, readFileSync } from 'node:fs';

const CANDIDATES = [
	process.env.OUI_PATH,
	'/usr/share/hwdata/oui.txt',
	'/usr/share/ieee-data/oui.txt',
	'/var/lib/ieee-data/oui.txt'
];

let table: Map<string, string> | undefined;

function load(): Map<string, string> {
	const result = new Map<string, string>();
	const file = CANDIDATES.find((f) => f && existsSync(f));
	if (!file) {
		console.warn('No oui.txt found (install the "hwdata" package); vendor names will be missing.');
		return result;
	}
	for (const line of readFileSync(file, 'utf8').split('\n')) {
		const m = /^([0-9A-F]{6})\s+\(base 16\)\s+(.+?)\s*$/.exec(line);
		if (m) result.set(m[1]!.toLowerCase(), m[2]!);
	}
	return result;
}

/** Locally administered address: invented by software, so it says nothing about the maker. */
export const isPrivateMac = (mac: string) => (parseInt(mac.slice(0, 2), 16) & 2) !== 0;

export function vendorOf(mac: string): string | null {
	if (isPrivateMac(mac)) return null;
	table ??= load();
	return table.get(mac.replaceAll(':', '').slice(0, 6)) ?? null;
}
