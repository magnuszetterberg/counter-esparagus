<script lang="ts">
	import { HOME_LATITUDE, HOME_LONGITUDE } from '$app/env/public';
	import { page } from '$app/state';
	import { api, isActive, type Destination, type Destinations } from '#lib/api.ts';
	import { bytes, dateTime, displayName } from '#lib/format.ts';
	import Globe, { type Spot } from '#lib/Globe.svelte';
	import { live } from '#lib/live.svelte.ts';

	const HOME = { lat: HOME_LATITUDE, lon: HOME_LONGITUDE };
	const RECENT_MS = 10 * 60_000;
	const SHOWN = 40;

	let data = $state.raw<Destinations | null>(null);
	let error = $state('');
	let hours = $state(24);
	let mac = $state(page.url.searchParams.get('device') ?? '');
	let selected = $state<string | null>(null);
	let all = $state(false);

	$effect(() => {
		const query = `destinations?hours=${hours}`;
		let current = true;
		const load = () =>
			api<Destinations>(query).then(
				(d) => {
					if (current) {
						data = d;
						error = '';
					}
				},
				(e) => {
					if (current) error = e.message;
				}
			);
		load();
		const timer = setInterval(load, 10_000);
		return () => {
			current = false;
			clearInterval(timer);
		};
	});

	const label = (r: Destination) => displayName({ name: r.device, type: r.type }) + (r.device ? '' : ` ${r.ip ?? ''}`);
	const devices = $derived(
		[...new Map((data?.rows ?? []).map((r) => [r.mac, label(r)]))].sort((a, b) => a[1].localeCompare(b[1]))
	);
	const rows = $derived((data?.rows ?? []).filter((r) => !mac || r.mac === mac));

	type Group = Spot & { located: boolean; rows: Destination[]; owners: string[]; lastSeen: number };
	const groups = $derived.by(() => {
		const found = new Map<string, Group>();
		for (const r of rows) {
			const title = [r.city, r.country].filter(Boolean).join(', ') || 'Unknown place';
			let g = found.get(title);
			if (!g)
				found.set(
					title,
					(g = {
						key: title,
						title,
						located: r.lat !== null,
						lat: r.lat ?? 0,
						lon: r.lon ?? 0,
						sentBytes: 0,
						receivedBytes: 0,
						devices: [],
						active: false,
						rows: [],
						owners: [],
						lastSeen: 0
					})
				);
			g.sentBytes += r.sentBytes;
			g.receivedBytes += r.receivedBytes;
			g.lastSeen = Math.max(g.lastSeen, r.lastSeen);
			g.rows.push(r);
		}
		for (const g of found.values()) {
			g.active = data!.now - g.lastSeen < RECENT_MS;
			g.rows.sort((a, b) => b.sentBytes + b.receivedBytes - a.sentBytes - a.receivedBytes);
			g.devices = [...new Set(g.rows.map(label))];
			g.owners = [...new Set(g.rows.flatMap((r) => r.owner ?? []))];
		}
		return [...found.values()].sort((a, b) => b.sentBytes + b.receivedBytes - a.sentBytes - a.receivedBytes);
	});
	const spots = $derived(groups.filter((g) => g.located));
	const chosen = $derived(groups.find((g) => g.key === selected));

	const job = $derived(live.jobs.find((j) => j.type === 'netflow' && isActive(j)));
	const iface = $derived(
		live.workers.find((w) => w.id === job?.workerId)?.interfaces.find((i) => i.name === job?.params.iface)
	);
	const receiving = $derived(!!job?.stats.flows);
	const few = (names: string[], n = 2) =>
		names.slice(0, n).join(', ') + (names.length > n ? ` and ${names.length - n} more` : '');
</script>

<svelte:head><title>Globe | Counter-Esparagus</title></svelte:head>

<div class="head">
	<div>
		<h1>Globe</h1>
		<p class="muted">Where on the internet your devices send and fetch data</p>
	</div>
	<div class="row">
		<label>
			Device<select bind:value={mac} onchange={() => (selected = null)}>
				<option value="">All devices</option>{#each devices as [id, name] (id)}<option value={id}>{name}</option>{/each}
			</select>
		</label>
		<label>
			Active in the last<select bind:value={hours}>
				<option value={1}>Hour</option><option value={24}>24 hours</option><option value={168}>7 days</option><option
					value={0}
				>
					Any time
				</option>
			</select>
		</label>
	</div>
</div>

{#if error}<p class="bad" role="alert">{error}</p>{/if}
{#if data && !data.located}
	<div class="hint">
		<p>
			<strong>The location database is missing.</strong> Run <code>npm run geo</code> in the project folder to download it.
			Addresses are then looked up on this computer.
		</p>
	</div>
{/if}
{#if live.loaded && !receiving}
	<details class="hint" open={!!data && !rows.length}>
		<summary>
			<strong>
				{job ? 'Your router isn’t sending its connection records yet' : 'No worker is listening for your router'}
			</strong>
		</summary>
		{#if job && iface}
			<ol>
				<li>
					Open your UniFi router at <a href="https://{iface.gateway}" target="_blank" rel="noreferrer">
						{iface.gateway}
					</a> and go to Network, Settings, CyberSecure, Traffic Logging.
				</li>
				<li>
					Turn on <b>NetFlow (IPFIX)</b> and choose your networks. Set Version to <b>10</b>, Collector Address to
					<b>{iface.ip}</b>, Port to <b>{job.params.port}</b> and Sampling Mode to <b>Off</b>.
				</li>
				<li>
					If this computer has a firewall, let the router through. For ufw:
					<pre>sudo ufw allow proto udp from {iface.gateway} to any port {job.params.port}</pre>
				</li>
			</ol>
			<p>
				The first data can take a few minutes, because the router reports a connection when it ends or after its
				timeout.
			</p>
			<p class="muted" role="status">{job.progress ?? 'Starting'}</p>
		{:else}<p>Update and start the worker with <code>npm run worker</code>.</p>{/if}
	</details>
{/if}

{#if rows.length}
	<div class="layout">
		<Globe {spots} home={HOME} {selected} onselect={(key) => (selected = key)} />
		<section class="list">
			{#if chosen}
				<button onclick={() => (selected = null)}>All places</button>
				<h2>{chosen.title}</h2>
				<p class="muted">{bytes(chosen.sentBytes)} sent, {bytes(chosen.receivedBytes)} received</p>
				<ul>
					{#each chosen.rows.slice(0, 100) as r (r.mac + r.peer)}
						<li>
							<div>
								<strong>{r.owner ?? r.name ?? r.peer}</strong><span class="num">
									{bytes(r.sentBytes + r.receivedBytes)}
								</span>
							</div>
							<div class="muted">
								<span class="host">
									{#if r.name && r.owner}{r.name},
									{/if}<span class="mono">{r.peer}</span>
								</span>
							</div>
							<div>
								<a href="/devices/{r.mac}">{label(r)}</a><span class="muted">
									{r.ports.split(',').slice(0, 3).join(', ')}, {dateTime(r.lastSeen)}
								</span>
							</div>
						</li>
					{/each}
				</ul>
				{#if chosen.rows.length > 100}<p class="muted">And {chosen.rows.length - 100} smaller ones.</p>{/if}
			{:else}
				<h2>{groups.length} {groups.length === 1 ? 'place' : 'places'}</h2>
				<ul>
					{#each all ? groups : groups.slice(0, SHOWN) as g (g.key)}
						<li>
							<button class="place" onclick={() => (selected = g.key)}>
								<span><strong>{g.title}</strong><span class="num">{bytes(g.sentBytes + g.receivedBytes)}</span></span>
								<span class="muted">{few(g.owners) || 'Unknown owner'}</span>
								<span class="muted">{few(g.devices)}</span>
							</button>
						</li>
					{/each}
				</ul>
				{#if !all && groups.length > SHOWN}<button onclick={() => (all = true)}>Show all {groups.length}</button>{/if}
			{/if}
		</section>
	</div>
	<p class="muted small">
		Amounts are totals since each address was first seen. Moving dots mark places used in the last ten minutes. A place
		is where the address is registered: large services often answer from a server nearer to you.
	</p>
{:else if data && receiving}
	<div class="empty">
		<h2>Nothing to show for this choice</h2>
		<p class="muted">Pick a longer period or another device.</p>
	</div>
{/if}
{#if data?.strangers.length}<p class="muted small">
		Left out, because the app doesn’t know which devices they are: {few(data.strangers, 8)}.
	</p>{/if}
{#if data?.located}<p class="muted small">
		<a href="https://db-ip.com" target="_blank" rel="noreferrer">IP geolocation by DB-IP</a>
	</p>{/if}

<style>
	.layout {
		display: grid;
		grid-template-columns: minmax(0, 1fr) 360px;
		gap: 32px;
		align-items: start;
		margin-top: 12px;
	}
	.list {
		max-height: 640px;
		overflow-y: auto;
		display: grid;
		gap: 8px;
		justify-items: start;
		align-content: start;
	}
	.list h2 {
		margin: 0;
	}
	ul {
		list-style: none;
		margin: 0;
		padding: 0;
		width: 100%;
	}
	li {
		border-bottom: 1px solid var(--line);
	}
	.layout li {
		padding: 9px 8px 9px 0;
	}
	.layout li:has(.place) {
		padding: 0;
	}
	li > div,
	.place > span:first-child {
		display: flex;
		gap: 12px;
		justify-content: space-between;
	}
	.place {
		display: grid;
		width: 100%;
		padding: 9px 8px 9px 0;
		border: 0;
		border-radius: 0;
		background: none;
		text-align: left;
		overflow-wrap: anywhere;
	}
	.place:hover strong {
		text-decoration: underline;
	}
	.num {
		white-space: nowrap;
	}
	.host {
		overflow-wrap: anywhere;
	}
	.hint {
		padding: 14px 16px;
		margin-bottom: 16px;
		border-radius: 6px;
		background: var(--tip-soft);
	}
	.hint summary {
		cursor: pointer;
	}
	.hint ol {
		margin: 10px 0;
		padding-left: 22px;
		display: grid;
		gap: 8px;
		max-width: 80ch;
	}
	.hint li {
		border: 0;
	}
	pre {
		margin: 6px 0 0;
		padding: 10px 12px;
		border-radius: 4px;
		background: var(--ground);
		font: 0.85rem/1.5 var(--mono);
		white-space: pre-wrap;
		overflow-wrap: anywhere;
	}
	.small {
		font-size: 0.87rem;
		margin-top: 14px;
		max-width: 90ch;
	}
	@media (max-width: 900px) {
		.layout {
			grid-template-columns: minmax(0, 1fr);
		}
		.list {
			max-height: none;
		}
	}
</style>
