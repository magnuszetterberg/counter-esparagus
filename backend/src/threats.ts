import { mkdir, readFile, rename, stat, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { BlockList, isIP } from 'node:net';

export interface Threat {
	list: string;
	/** What being on this list means, to finish the sentence "The address is ..." */
	meaning: string;
	severity: 'high' | 'medium';
}
export interface Threats {
	check(ip: string): Threat | null;
	status(): { entries: number; updatedAt: number } | null;
}

const LISTS: (Threat & { file: string; url: string })[] = [
	{
		file: 'botnet.txt',
		url: 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt',
		list: 'Feodo Tracker',
		meaning: 'known for controlling infected devices',
		severity: 'high'
	},
	{
		file: 'drop.txt',
		url: 'https://www.spamhaus.org/drop/drop_v4.json',
		list: 'Spamhaus DROP',
		meaning: 'in a network run by or for criminals',
		severity: 'high'
	},
	{
		file: 'compromised.txt',
		url: 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt',
		list: 'Emerging Threats',
		meaning: 'a hacked computer that attacks others',
		severity: 'medium'
	}
];
const MAX_AGE_MS = 24 * 3_600_000;
const MAX_SIZE = 5_000_000;

/** Every address or network written at the start of a line or in a "cidr" field. */
export function parseList(text: string): [string, number][] {
	const found: [string, number][] = [];
	for (const line of text.split('\n')) {
		const m = /^(?:\{"cidr":")?(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?(?=["\s]|$)/.exec(line);
		const bits = Number(m?.[2] ?? 32);
		// A damaged list must not be able to mark half the internet.
		if (m && isIP(m[1]!) === 4 && bits >= 8 && bits <= 32) found.push([m[1]!, bits]);
	}
	return found;
}

/**
 * Public lists of malicious addresses, downloaded once a day and compared on this computer,
 * so nobody learns which addresses your devices contact.
 */
export function openThreats(dir: string, onChange: () => void = () => {}) {
	let loaded: { threat: Threat; block: BlockList }[] = [];
	let entries = 0,
		updatedAt = 0;

	async function load() {
		const next: typeof loaded = [];
		let count = 0,
			oldest = Infinity;
		for (const { file, url: _, ...threat } of LISTS) {
			const path = join(dir, file);
			const text = await readFile(path, 'utf8').catch(() => null);
			if (text === null) continue;
			const block = new BlockList(),
				networks = parseList(text);
			for (const [ip, bits] of networks) block.addSubnet(ip, bits, 'ipv4');
			count += networks.length;
			oldest = Math.min(oldest, (await stat(path)).mtimeMs);
			next.push({ threat, block });
		}
		[loaded, entries, updatedAt] = [next, count, next.length ? oldest : 0];
		onChange();
	}

	async function refresh() {
		await mkdir(dir, { recursive: true });
		let changed = false;
		for (const { file, url, list } of LISTS) {
			const path = join(dir, file);
			const age =
				Date.now() -
				(await stat(path).then(
					(s) => s.mtimeMs,
					() => 0
				));
			if (age < MAX_AGE_MS) continue;
			try {
				const response = await fetch(url, { signal: AbortSignal.timeout(30_000) });
				const text = response.ok ? await response.text() : '';
				if (!response.ok || text.length > MAX_SIZE || !parseList(text).length)
					throw new Error(`unexpected answer (HTTP ${response.status})`);
				await writeFile(`${path}.part`, text);
				await rename(`${path}.part`, path);
				changed = true;
			} catch (e) {
				console.error(`Could not update the ${list} list: ${(e as Error).message}`);
			}
		}
		if (changed) await load();
	}

	const threats: Threats = {
		check: (ip) => (isIP(ip) === 4 ? (loaded.find((l) => l.block.check(ip, 'ipv4'))?.threat ?? null) : null),
		status: () => (loaded.length ? { entries, updatedAt } : null)
	};
	return { ...threats, load, refresh };
}
