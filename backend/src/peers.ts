import { reverse } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';
import type { Store } from './store.ts';

const local = new BlockList();
for (const [net, bits] of [
	['0.0.0.0', 8],
	['10.0.0.0', 8],
	['100.64.0.0', 10],
	['127.0.0.0', 8],
	['169.254.0.0', 16],
	['172.16.0.0', 12],
	['192.168.0.0', 16],
	['224.0.0.0', 3]
] as const) {
	local.addSubnet(net, bits, 'ipv4');
}
for (const [net, bits] of [
	['::', 127],
	['fc00::', 7],
	['fe80::', 10],
	['ff00::', 8]
] as const)
	local.addSubnet(net, bits, 'ipv6');

export const isPublic = (ip: string) => {
	const family = isIP(ip);
	return family !== 0 && !local.check(ip, family === 4 ? 'ipv4' : 'ipv6');
};

/** Fills in names for internet addresses that were never seen being looked up, using ordinary reverse DNS. */
export function createNamer(store: Store, onNamed: () => void, lookup: (ip: string) => Promise<string[]> = reverse) {
	const tried = new Set<string>();
	return async (peers: { peer: string; name: string | null }[]) => {
		const todo = [
			...new Set(peers.filter((p) => !p.name && isPublic(p.peer) && !tried.has(p.peer)).map((p) => p.peer))
		].slice(0, 30);
		if (tried.size > 10_000) tried.clear();
		for (const ip of todo) tried.add(ip);
		const found = await Promise.all(
			todo.map(async (ip) => {
				const name = (await lookup(ip).catch(() => []))[0];
				if (name) store.setPeerName(ip, name.slice(0, 253).toLowerCase(), 'reverse');
				return !!name;
			})
		);
		if (found.some(Boolean)) onNamed();
	};
}
