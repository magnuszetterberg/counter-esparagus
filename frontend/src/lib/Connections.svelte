<script lang="ts">
	import type { Connection, DeviceDetail, Job } from './api.ts';
	import { bytes, dateTime } from './format.ts';

	let {
		device,
		watching,
		canWatch,
		onwatch,
		onstop
	}: {
		device: DeviceDetail;
		watching: Job | undefined;
		canWatch: boolean;
		onwatch: () => void;
		onstop: (job: Job) => void;
	} = $props();

	const SERVICES: Record<string, string> = {
		'TCP 80': 'web, unencrypted',
		'TCP 443': 'web',
		'UDP 443': 'web (QUIC)',
		'TCP 8883': 'MQTT, encrypted',
		'TCP 1883': 'MQTT, unencrypted',
		'UDP 53': 'name lookups',
		'TCP 53': 'name lookups',
		'TCP 853': 'name lookups, encrypted',
		'UDP 123': 'time sync',
		'UDP 67': 'address request',
		'UDP 5353': 'mDNS announcements',
		'UDP 1900': 'UPnP discovery',
		'TCP 22': 'SSH',
		'TCP 23': 'Telnet, unencrypted',
		'TCP 5228': 'Google push messages',
		'UDP 3478': 'call setup (STUN)'
	};
	const isGroup = (ip: string) => /^(22[4-9]|23\d)\.|\.255$|^ff[0-9a-f]{2}:/.test(ip);
	const place = (c: Connection) => (c.internet ? 'Internet' : isGroup(c.peer) ? 'Everyone nearby' : 'Your network');
	const ORDER = ['Internet', 'Your network', 'Everyone nearby'];
	const port = (c: { proto: string; port: number }) => `${c.proto}${c.port ? ` ${c.port}` : ''}`;

	const outgoing = $derived(
		device.connections
			.filter((c) => c.side === 'peer' && c.sentBytes > 0)
			.sort((a, b) => ORDER.indexOf(place(a)) - ORDER.indexOf(place(b)) || b.sentBytes - a.sentBytes)
	);
	const blind = $derived(!device.connections.some((c) => c.internet));

	/** Ports found by a scan, plus ports that others were seen talking to. */
	const listening = $derived.by(() => {
		const rows = new Map<string, { proto: string; port: number; scanned: boolean; users: Map<string, string> }>();
		const row = (proto: string, number: number) => {
			const key = `${proto} ${number}`;
			if (!rows.has(key)) rows.set(key, { proto, port: number, scanned: false, users: new Map() });
			return rows.get(key)!;
		};
		for (const f of device.facts) if (f.kind === 'tcp_port') row('TCP', Number(f.value)).scanned = true;
		// Only count ports that answered; being sent something doesn't mean listening.
		for (const c of device.connections) {
			if (c.side === 'self' && c.port && c.sentBytes > 0)
				row(c.proto, c.port).users.set(c.peer, c.peerDevice ?? c.name ?? c.peer);
		}
		return [...rows.values()].sort((a, b) => a.port - b.port);
	});
	const about = (number: number) =>
		device.facts
			.filter(
				(f) =>
					['http_title', 'http_server', 'tls_name', 'banner', 'http'].includes(f.kind) &&
					f.value.startsWith(`${number}: `)
			)
			.map((f) => f.value.slice(`${number}: `.length));
</script>

<section>
	<div class="title">
		<h2>Where it sends data</h2>
		{#if watching}
			<div class="row">
				<span class="muted" role="status">Watching, {watching.stats.packets ?? 0} packets so far</span><button
					onclick={() => onstop(watching)}
					disabled={watching.status === 'stopping'}
				>
					Stop
				</button>
			</div>
		{:else}<button onclick={onwatch} disabled={!canWatch}>Watch for 10 minutes</button>{/if}
	</div>
	{#if blind}
		<div class="hint">
			<p>
				<strong>No internet traffic from this device has been seen yet.</strong> Network switches keep it away from the worker,
				so it has to be watched where it passes by.
			</p>
			<p>
				With a UniFi router, the <a href="/globe">Globe page</a> shows how to have it report where every device sends data.
			</p>
			<p>
				To see contents too, log in to your Wi-Fi access point or router with SSH, by running this in the project
				folder:
			</p>
			<pre>ssh USER@ACCESS-POINT "tcpdump -i br0 -U -s 1500 -w - ether host {device.mac}" | npm run -s feed -- --payloads</pre>
			<p>
				Otherwise, set a switch port to mirror the one the traffic passes through, connect a worker to it, and press the
				button above.
			</p>
		</div>
	{/if}
	{#if watching}<p class="muted small">
			Server names and unencrypted contents from this device are being saved, so you can look at them below.
		</p>{/if}
	{#if outgoing.length}
		<div class="scroll">
			<table>
				<thead>
					<tr>
						<th>Destination</th><th>Where</th><th>Port</th><th class="num">Sent</th><th class="num">Received</th><th>
							Encrypted
						</th><th>Last seen</th>
					</tr>
				</thead>
				<tbody>
					{#each outgoing as c (c.peer + c.proto + c.port)}
						<tr>
							<td>
								{#if c.peerMac && c.peerDevice}<a href="/devices/{c.peerMac}">{c.peerDevice}</a><br />
								{:else if c.name}<span class="host">{c.name}</span>{#if c.nameSource === 'reverse'}<span class="muted">
											{' '}(owner of the address)
										</span>{/if}<br />{/if}
								<span class="mono muted">{c.peer}</span>
							</td>
							<td>{place(c)}</td>
							<td>
								{port(c)}{#if SERVICES[port(c)]}<br /><span class="muted">{SERVICES[port(c)]}</span>{/if}
							</td>
							<td class="num">{bytes(c.sentBytes)}</td><td class="num">{bytes(c.receivedBytes)}</td>
							<td>
								{#if c.tls}Yes, TLS{:else}<span class="muted">
										{c.proto === 'TCP' && c.internet ? 'Unknown' : '–'}
									</span>{/if}
							</td>
							<td>{dateTime(c.lastSeen)}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</section>

<section>
	<h2>What it listens on</h2>
	{#if listening.length}
		<div class="scroll">
			<table>
				<thead><tr><th>Port</th><th>What it says</th><th>Found by</th><th>Used by</th></tr></thead>
				<tbody>
					{#each listening as l (l.proto + l.port)}
						<tr>
							<td>
								{port(l)}{#if SERVICES[port(l)]}<br /><span class="muted">{SERVICES[port(l)]}</span>{/if}
							</td>
							<td class="host">{about(l.port).join(', ') || '–'}</td>
							<td>{l.scanned ? 'It accepts connections' : 'It answered traffic'}</td>
							<td>
								{[...l.users.values()].slice(0, 5).join(', ') || '–'}{l.users.size > 5
									? ` and ${l.users.size - 5} more`
									: ''}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
		<p class="muted small">Port scans only check TCP. UDP ports appear when they are seen in use.</p>
	{:else}<p class="muted">No open ports known. Run a port scan to find them.</p>{/if}
</section>

<style>
	section {
		margin-bottom: 36px;
	}
	.title {
		display: flex;
		flex-wrap: wrap;
		gap: 8px 20px;
		justify-content: space-between;
		align-items: center;
		margin-bottom: 10px;
	}
	.title h2 {
		margin: 0;
	}
	.hint {
		display: grid;
		gap: 8px;
		padding: 14px 16px;
		margin-bottom: 12px;
		border-radius: 6px;
		background: var(--tip-soft);
	}
	pre {
		margin: 0;
		padding: 10px 12px;
		border-radius: 4px;
		background: var(--ground);
		font: 0.85rem/1.5 var(--mono);
		white-space: pre-wrap;
		overflow-wrap: anywhere;
	}
	.host {
		overflow-wrap: anywhere;
	}
	.small {
		font-size: 0.87rem;
		margin-top: 8px;
	}
</style>
