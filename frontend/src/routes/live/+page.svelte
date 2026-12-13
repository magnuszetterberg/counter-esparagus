<script lang="ts">
	import { api } from '#lib/api.ts';
	import { displayName, timeSeconds } from '#lib/format.ts';
	import { live } from '#lib/live.svelte.ts';

	const targets = $derived(
		live.onlineWorkers
			.filter((w) => w.canSniff)
			.flatMap((w) => w.interfaces.map((i) => ({ key: `${w.id}/${i.name}`, worker: w.id, iface: i })))
	);
	let chosen = $state<string | null>(null);
	const target = $derived(
		targets.find((t) => t.key === chosen) ?? targets.find((t) => t.iface.isDefault) ?? targets[0]
	);
	const capture = $derived(live.activeJobs.find((j) => j.type === 'sniff' && !j.params.target && !j.params.feed));
	let minutes = $state(10);
	let names = $state(false);
	let includeOwn = $state(false);
	let filter = $state('');
	let error = $state('');

	const nameOf = $derived(new Map(live.list?.devices.map((d) => [d.mac, displayName(d)])));
	const shown = $derived(
		live.packets
			.map((p) => ({ ...p, from: nameOf.get(p.srcMac), to: nameOf.get(p.dstMac) }))
			.filter((p) =>
				[p.proto, p.src, p.dst, p.srcMac, p.from, p.to, p.info]
					.join(' ')
					.toLowerCase()
					.includes(filter.trim().toLowerCase())
			)
			.slice(-150)
			.reverse()
	);

	async function attempt(action: () => Promise<unknown>) {
		error = '';
		try {
			await action();
		} catch (e) {
			error = (e as Error).message;
		}
	}
	const start = () =>
		attempt(() =>
			api(`workers/${target!.worker}/jobs`, 'POST', {
				type: 'sniff',
				params: { iface: target!.iface.name, minutes, names, includeOwn }
			})
		);
</script>

<svelte:head><title>Live traffic | Counter-Esparagus</title></svelte:head>

<div class="head">
	<div>
		<h1>Live traffic</h1>
		<p class="muted">
			A network switch only passes on broadcasts and this worker's own traffic. To see what other devices send, connect
			a worker to a mirror port.
		</p>
	</div>
</div>

<div class="controls">
	{#if capture}
		<div class="row">
			<button
				onclick={() => attempt(() => api(`jobs/${capture.id}/stop`, 'POST', {}))}
				disabled={capture.status === 'stopping'}
			>
				Stop capture
			</button>
			<span role="status">
				Capturing on {capture.params.iface}: {capture.stats.packets ?? 0} packets{capture.stats.dropped
					? `, ${capture.stats.dropped} missed`
					: ''}
			</span>
		</div>
	{:else}
		<div class="row">
			<select aria-label="Interface" value={target?.key} onchange={(e) => (chosen = e.currentTarget.value)}>
				{#each targets as t (t.key)}<option value={t.key}>
						{t.iface.name} on {t.worker} ({t.iface.cidr})
					</option>{:else}<option>No worker can capture</option>{/each}
			</select>
			<select aria-label="Duration" bind:value={minutes}>
				<option value={10}>10 minutes</option><option value={60}>1 hour</option><option value={1440}>24 hours</option>
			</select>
			<button class="primary" onclick={start} disabled={!target}>Start capture</button>
		</div>
		<label class="check">
			<input type="checkbox" bind:checked={includeOwn} /><span>Include the worker's own traffic</span>
		</label>
		<label class="check">
			<input type="checkbox" bind:checked={names} /><span>
				Record the server names devices look up. <span class="muted">
					Good for identifying them, but it also stores which sites people visit.
				</span>
			</span>
		</label>
	{/if}
	{#if error}<p class="bad" role="alert">{error}</p>{/if}
</div>

<div class="row bar">
	<input
		type="search"
		placeholder="Filter by device, address, protocol…"
		aria-label="Filter packets"
		bind:value={filter}
	/><span class="muted">A sample of recent packets. Contents are not stored.</span>
</div>
<div class="scroll">
	<table>
		<thead><tr><th>Time</th><th>Protocol</th><th>From</th><th>To</th><th class="num">Size</th><th>What</th></tr></thead>
		<tbody>
			{#each shown as p, i (i)}
				<tr>
					<td class="time">{timeSeconds(p.ts)}</td><td>{p.proto}</td>
					<td>
						{#if p.from}<a href="/devices/{p.srcMac}">{p.from}</a><br />{/if}<span class="mono muted">{p.src}</span>
					</td>
					<td>
						{#if p.to}{p.to}<br />{/if}<span class="mono muted">{p.dst}</span>
					</td>
					<td class="num">{p.size}</td><td class="info">{p.info}</td>
				</tr>
			{:else}<tr>
					<td colspan="6" class="muted">{live.packets.length ? 'No packet matches.' : 'Nothing captured yet.'}</td>
				</tr>{/each}
		</tbody>
	</table>
</div>

<style>
	.controls {
		display: grid;
		gap: 10px;
		margin-bottom: 28px;
		justify-items: start;
	}
	.bar {
		margin-bottom: 8px;
	}
	.bar input {
		width: min(320px, 100%);
	}
	td {
		font-size: 0.9rem;
		padding-block: 6px;
	}
	.time {
		font-variant-numeric: tabular-nums;
	}
	.info {
		overflow-wrap: anywhere;
		min-width: 200px;
	}
</style>
