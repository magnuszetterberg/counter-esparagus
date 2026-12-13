<script lang="ts">
	import Presence from '#lib/Presence.svelte';
	import ScanButton from '#lib/ScanButton.svelte';
	import Status from '#lib/Status.svelte';
	import { capital, dateTime, displayName, ipOrder, makeModel } from '#lib/format.ts';
	import { live } from '#lib/live.svelte.ts';

	let search = $state('');
	let show = $state<'all' | 'online' | 'unidentified'>('all');

	const all = $derived(live.list?.devices ?? []);
	const online = $derived(all.filter((d) => d.status === 'online').length);
	const unidentified = $derived(all.filter((d) => !d.type).length);
	const devices = $derived(
		all
			.filter((d) => show === 'all' || (show === 'online' ? d.status === 'online' : !d.type))
			.filter((d) =>
				[d.name, d.ip, d.mac, d.type, d.make, d.model, d.vendor]
					.join(' ')
					.toLowerCase()
					.includes(search.trim().toLowerCase())
			)
			.sort((a, b) => ipOrder(a.ip) - ipOrder(b.ip))
	);
	const flagged = $derived(
		new Set(live.findings.filter((f) => !f.dismissed && f.severity !== 'low').map((f) => f.mac))
	);
	const isNew = (t: number) => {
		// Everything is new on the first day, which tells you nothing.
		const oldest = Math.min(...all.map((d) => d.firstSeen));
		return t - oldest > 3_600_000 && live.now - t < 86_400_000;
	};
</script>

<svelte:head><title>Devices | Counter-Esparagus</title></svelte:head>

<div class="head">
	<div>
		<h1>Devices</h1>
		{#if live.list}<p class="muted">
				{online} of {all.length} online{unidentified ? `, ${unidentified} not identified` : ''}
			</p>{/if}
	</div>
	<ScanButton />
</div>

{#if live.list && !all.length}
	<div class="empty">
		<h2>No devices yet</h2>
		<p class="muted">Once a worker is connected, it finds the devices on your network within a minute or so.</p>
	</div>
{:else if live.list}
	<div class="row filters">
		<input type="search" placeholder="Name, address, make…" aria-label="Search devices" bind:value={search} />
		<select bind:value={show} aria-label="Show">
			<option value="all">All devices</option>
			<option value="online">Online</option>
			<option value="unidentified">Not identified</option>
		</select>
		<span class="legend muted">
			<i class="on"></i>online <i class="off"></i>offline <i class="un"></i>not monitored
		</span>
	</div>
	<div class="scroll">
		<table>
			<thead>
				<tr>
					<th>Device</th><th>Type</th><th class="roomy">Make and model</th><th>Address</th><th>Status</th><th
						class="wide"
					>
						Last 24 hours
					</th>
				</tr>
			</thead>
			<tbody>
				{#each devices as d (d.mac)}
					<tr>
						<td>
							<a class="name" href="/devices/{d.mac}">{displayName(d)}</a>
							{#if isNew(d.firstSeen)}<span class="tag">New</span>{/if}
							{#if flagged.has(d.mac)}<a class="flag" href="/devices/{d.mac}">
									<span aria-hidden="true">▲</span> Alert
								</a>{/if}
						</td>
						<td>
							{#if d.type}{capital(d.type)}{#if d.confidence === 'low' || d.confidence === 'medium'}<span
										class="muted"
										title={d.reasons.join('. ')}
									>
										{d.confidence === 'low' ? ', a guess' : ', likely'}
									</span>{/if}
							{:else}<span class="muted">Not identified</span>{/if}
						</td>
						<td class="roomy">{makeModel(d.make, d.model) || '–'}</td>
						<td class="mono">{d.ip ?? '–'}<br /><span class="muted">{d.mac}</span></td>
						<td>
							<Status status={d.status} />
							<div class="muted small">
								{d.status === 'online' ? (d.sinceExact ? 'since' : 'since at least') : 'last seen'}
								{dateTime(d.status === 'online' ? d.since : d.lastSeen)}
							</div>
						</td>
						<td class="wide">
							<Presence
								sessions={d.sessions}
								coverage={live.list.coverage.filter((c) => c.network === d.network)}
								since={live.list.since}
								now={live.list.now}
								lastSeen={d.lastSeen}
							/>
						</td>
					</tr>
				{:else}
					<tr><td colspan="6" class="muted">No device matches.</td></tr>
				{/each}
			</tbody>
		</table>
	</div>
{/if}

<style>
	.filters {
		margin-bottom: 12px;
	}
	.filters input {
		width: min(280px, 100%);
	}
	.name {
		font-weight: 600;
		color: var(--ink);
	}
	.flag {
		color: var(--bad);
		font-size: 0.83rem;
		font-weight: 600;
		text-decoration: none;
		white-space: nowrap;
	}
	.small {
		font-size: 0.83rem;
		white-space: nowrap;
	}
	.wide {
		width: 24%;
		min-width: 160px;
	}
	.legend {
		display: flex;
		align-items: center;
		gap: 6px;
		font-size: 0.85rem;
		margin-left: auto;
	}
	.legend i {
		width: 14px;
		height: 10px;
		border-radius: 2px;
		margin-left: 8px;
	}
	.on {
		background: var(--online);
	}
	.off {
		background: var(--track);
	}
	.un {
		background: repeating-linear-gradient(135deg, var(--hatch) 0 1.5px, transparent 1.5px 5px);
	}
	@media (max-width: 640px) {
		.roomy {
			display: none;
		}
		.legend {
			margin-left: 0;
		}
	}
</style>
