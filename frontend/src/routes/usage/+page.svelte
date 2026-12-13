<script lang="ts">
	import { api, type Traffic, type Usage, type UsagePeer } from '#lib/api.ts';
	import { bytes, dateTime, displayName, floorTime, isoDay, midnight, shortDay, time } from '#lib/format.ts';
	import UsageChart from '#lib/UsageChart.svelte';

	const MIN = 60_000,
		HOUR = 60 * MIN,
		DAY = 24 * HOUR;
	type Measure = 'sent' | 'received';
	type Column = 'name' | 'sent' | 'received' | 'share' | 'destinations' | 'lastSent';

	let measure = $state<Measure>('sent');
	let period = $state('24h');
	let firstDay = $state(isoDay(Date.now() - 6 * DAY));
	let lastDay = $state(isoDay(Date.now()));
	/** Start of the picked column. Its position changes as time passes. */
	let pickedAt = $state<number | null>(null);
	let open = $state<string | null>(null);
	let sort = $state<{ by: Column; down: boolean }>({ by: 'sent', down: true });
	let clock = $state(Date.now());

	/** The times between which each column of the chart adds up. */
	const edges = $derived.by(() => {
		let from: number,
			to = clock;
		if (period === 'days') {
			if (!firstDay || !lastDay) return [];
			from = midnight(firstDay);
			to = Math.min(clock, floorTime(midnight(lastDay) + 30 * HOUR, DAY));
		} else from = clock - { '1h': HOUR, '24h': DAY, '7d': 7 * DAY, '30d': 30 * DAY }[period]!;
		if (to <= from) return [];
		const length = to - from;
		const step = length <= 3 * HOUR ? 10 * MIN : length <= 2 * DAY ? HOUR : length <= 10 * DAY ? 6 * HOUR : DAY;
		const list = [floorTime(from, step)];
		// A little more than a step, because days last 23 or 25 hours when the clocks change.
		while (list.at(-1)! < to) list.push(floorTime(list.at(-1)! + step * 1.25, step));
		return list;
	});
	const step = $derived(edges.length > 1 ? edges[1]! - edges[0]! : HOUR);

	let traffic = $state.raw<{ edges: number[]; data: Traffic } | null>(null);
	/** The same for only the picked column. */
	let slice = $state.raw<{ range: string; data: Traffic } | null>(null);
	let peers = $state.raw<{ key: string; list: UsagePeer[] } | null>(null);
	let error = $state('');
	const fail = (e: Error) => {
		error = e.message;
	};

	$effect(() => {
		const timer = setInterval(() => (clock = Date.now()), 30_000);
		return () => clearInterval(timer);
	});
	$effect(() => {
		const asked = edges;
		if (asked.length < 2) {
			traffic = null;
			return;
		}
		api<Traffic>(`traffic?edges=${asked}`).then((data) => {
			if (asked === edges) {
				traffic = { edges: asked, data };
				error = '';
			}
		}, fail);
	});
	const shownEdges = $derived(traffic?.edges ?? []);
	const picked = $derived.by(() => {
		const i = pickedAt === null ? -1 : shownEdges.slice(0, -1).indexOf(pickedAt);
		return i < 0 ? null : i;
	});
	const range = $derived(
		picked !== null && shownEdges[picked + 1]
			? [shownEdges[picked]!, shownEdges[picked + 1]!]
			: [shownEdges[0] ?? 0, shownEdges.at(-1) ?? 0]
	);
	$effect(() => {
		if (picked === null || !traffic) return;
		const asked = String(range);
		api<Traffic>(`traffic?edges=${asked}`).then((data) => {
			if (asked === String(range)) slice = { range: asked, data };
		}, fail);
	});
	$effect(() => {
		if (!open || !traffic) return;
		const mac = open,
			asked = String(range);
		api<UsagePeer[]>(`traffic/${mac}?from=${range[0]}&to=${range[1]}`).then((list) => {
			if (mac === open && asked === String(range)) peers = { key: mac, list };
		}, fail);
	});

	const sum = (list: number[]) => list.reduce((a, b) => a + b, 0);
	const label = (d: Usage) => displayName({ name: d.device, type: d.type }) + (d.device ? '' : ` ${d.ip ?? ''}`);
	const devices = $derived(traffic?.data.devices ?? []);
	const rows = $derived.by(() => {
		const within = picked === null ? devices : slice?.range === String(range) ? slice.data.devices : [];
		const list = within.map((d) => {
			const sent = sum(d.sent),
				received = sum(d.received);
			return {
				mac: d.mac,
				name: label(d),
				sent,
				received,
				share: sent + received ? sent / (sent + received) : 0,
				destinations: d.destinations,
				lastSent: d.lastSent ?? 0,
				line: devices.find((x) => x.mac === d.mac)?.[measure] ?? []
			};
		});
		const { by, down } = sort;
		return list.sort(
			(a, b) =>
				(by === 'name' ? a.name.localeCompare(b.name) : (a[by] as number) - (b[by] as number)) * (down ? -1 : 1) ||
				b.sent - a.sent
		);
	});
	const totals = $derived({ sent: sum(rows.map((r) => r.sent)), received: sum(rows.map((r) => r.received)) });

	const since = $derived(traffic?.data.since ?? null);
	const recordedFrom = $derived(since === null ? 0 : shownEdges.slice(1).findIndex((end) => end > since));
	const span = (i: number) => {
		const from = shownEdges[i]!,
			to = shownEdges[i + 1]!;
		return step >= 20 * HOUR ? shortDay(from) : `${shortDay(from)}, ${time(from)}–${time(to)}`;
	};
	const columns = $derived(
		shownEdges.slice(0, -1).map((_, i) => {
			const each = devices
				.map((d) => ({ name: label(d), value: d[measure][i] ?? 0 }))
				.filter((d) => d.value)
				.sort((a, b) => b.value - a.value);
			return {
				title: span(i),
				total: sum(each.map((d) => d.value)),
				part: devices.find((d) => d.mac === open)?.[measure][i] ?? 0,
				top: each.slice(0, 4),
				unknown: i < recordedFrom
			};
		})
	);
	const labels = $derived.by(() => {
		const starts = shownEdges.slice(0, -1);
		return step >= 5 * HOUR
			? starts.map((t, at) => ({ at, t, text: shortDay(t) })).filter((l) => l.t === floorTime(l.t, DAY))
			: starts.map((t, at) => ({ at, t, text: time(t) }));
	});
	const opened = $derived(devices.find((d) => d.mac === open));
	const ranked = $derived(
		peers && peers.key === open
			? [...peers.list].sort((a, b) =>
					measure === 'sent' ? b.sentBytes - a.sentBytes : b.receivedBytes - a.receivedBytes
				)
			: null
	);

	function setMeasure(m: Measure) {
		measure = m;
		if (sort.by === 'sent' || sort.by === 'received') sort = { by: m, down: true };
	}
	const sortBy = (by: Column) => (sort = { by, down: sort.by === by ? !sort.down : by !== 'name' });
	const HEADS: { by: Column; text: string; num?: boolean }[] = [
		{ by: 'name', text: 'Device' },
		{ by: 'sent', text: 'Sent', num: true },
		{ by: 'received', text: 'Received', num: true },
		{ by: 'share', text: 'Share sent', num: true },
		{ by: 'destinations', text: 'Addresses', num: true },
		{ by: 'lastSent', text: 'Last sent' }
	];
	const percent = (n: number) => `${n > 0 && n < 0.01 ? '<1' : Math.round(n * 100)}%`;
	const ago = (t: number) => (t ? dateTime(t) : '–');
</script>

<svelte:head><title>Data use | Counter-Esparagus</title></svelte:head>

<div class="head">
	<div>
		<h1>Data use</h1>
		<p class="muted">How much each device sends to and receives from the internet</p>
	</div>
	<div class="row controls">
		<div class="switch" role="group" aria-label="Show in the chart">
			<button aria-pressed={measure === 'sent'} onclick={() => setMeasure('sent')}>Sent</button><button
				aria-pressed={measure === 'received'}
				onclick={() => setMeasure('received')}
			>
				Received
			</button>
		</div>
		<select aria-label="Period" bind:value={period} onchange={() => (pickedAt = null)}>
			<option value="1h">Last hour</option><option value="24h">Last 24 hours</option><option value="7d">
				Last 7 days
			</option><option value="30d">Last 30 days</option><option value="days">Choose days</option>
		</select>
		{#if period === 'days'}
			<input
				type="date"
				aria-label="First day"
				bind:value={firstDay}
				max={lastDay}
				onchange={() => (pickedAt = null)}
			/>
			<span class="muted">to</span>
			<input
				type="date"
				aria-label="Last day"
				bind:value={lastDay}
				min={firstDay}
				max={isoDay(clock)}
				onchange={() => (pickedAt = null)}
			/>
		{/if}
	</div>
</div>
{#if error}<p class="bad" role="alert">{error}</p>{/if}

{#if traffic && since === null}
	<div class="empty">
		<h2>Nothing recorded yet</h2>
		<p class="muted">
			This fills up from your router’s connection records. The <a href="/globe">Globe page</a> shows whether they are arriving.
		</p>
	</div>
{:else if traffic}
	<div class="key small">
		{#if opened}<span><i class="part"></i>{label(opened)}</span><span>
				<i class="rest"></i>Other devices
			</span>{:else}<span class="muted">{measure === 'sent' ? 'Sent' : 'Received'} by all devices</span>{/if}
		{#if recordedFrom > 0}<span class="muted"><i class="none"></i>Not recorded</span>{/if}
	</div>
	<UsageChart
		{columns}
		{labels}
		highlight={opened ? label(opened) : null}
		recordedFrom={Math.max(0, recordedFrom)}
		{picked}
		onpick={(i) => (pickedAt = i === null ? null : shownEdges[i]!)}
	/>

	<div class="row summary">
		<p>
			<strong>{picked === null ? 'Whole period' : span(picked)}</strong>: {bytes(totals.sent)} sent and {bytes(
				totals.received
			)} received by {rows.length}
			{rows.length === 1 ? 'device' : 'devices'}
		</p>
		{#if picked !== null}<button onclick={() => (pickedAt = null)}>Show whole period</button>{:else}<span
				class="muted small"
			>
				Click a column to see only that time, or a device to see where its data goes.
			</span>{/if}
	</div>

	<div class="scroll">
		<table>
			<thead>
				<tr>
					{#each HEADS as h (h.by)}
						<th class:num={h.num} aria-sort={sort.by === h.by ? (sort.down ? 'descending' : 'ascending') : 'none'}>
							<button class="sort" class:on={sort.by === h.by} onclick={() => sortBy(h.by)}>
								{h.text}<span aria-hidden="true">{sort.by === h.by ? (sort.down ? '▼' : '▲') : '↕'}</span>
							</button>
						</th>
						{#if h.by === 'name'}<th class="over">Over time</th>{/if}
					{/each}
				</tr>
			</thead>
			<tbody>
				{#each rows as r (r.mac)}
					{@const top = Math.max(1, ...r.line)}
					<tr class:open={open === r.mac}>
						<td>
							<button
								class="device"
								aria-expanded={open === r.mac}
								onclick={() => (open = open === r.mac ? null : r.mac)}
							>
								<span aria-hidden="true">{open === r.mac ? '▾' : '▸'}</span>{r.name}
							</button>
						</td>
						<td class="over">
							<svg viewBox="0 0 {r.line.length} 24" preserveAspectRatio="none" aria-hidden="true">
								{#each r.line as v, i (i)}{#if v}<rect
											x={i + 0.1}
											width="0.8"
											y={24 - Math.max(1, (v / top) * 24)}
											height={Math.max(1, (v / top) * 24)}
											opacity={picked !== null && picked !== i ? 0.35 : 1}
										/>{/if}{/each}
							</svg>
						</td>
						<td class="num">{bytes(r.sent)}</td><td class="num">{bytes(r.received)}</td><td class="num">
							{percent(r.share)}
						</td><td class="num">{r.destinations}</td><td>{ago(r.lastSent)}</td>
					</tr>
					{#if open === r.mac}
						<tr class="detail">
							<td colspan="7">
								{#if ranked}
									<table>
										<thead>
											<tr>
												<th>Address</th><th>Owner</th><th>Place</th><th class="num">Sent</th><th class="num">
													Received
												</th>
											</tr>
										</thead>
										<tbody>
											{#each ranked.slice(0, 15) as p (p.peer)}
												<tr>
													<td>
														{#if p.name}<span class="host">{p.name}</span><br />{/if}<span class="mono muted">
															{p.peer}
														</span>
													</td><td>{p.owner ?? 'Unknown'}</td><td>
														{[p.city, p.country].filter(Boolean).join(', ') || 'Unknown'}
													</td><td class="num">{bytes(p.sentBytes)}</td><td class="num">{bytes(p.receivedBytes)}</td>
												</tr>
											{/each}
										</tbody>
									</table>
									<p class="small">
										{#if ranked.length > 15}<span class="muted">
												And {ranked.length - 15} smaller ones.
											</span>{' '}{/if}<a href="/globe?device={r.mac}">Show on the globe</a>
										<a href="/devices/{r.mac}">About this device</a>
									</p>
								{:else}<p class="muted">Loading</p>{/if}
							</td>
						</tr>
					{/if}
				{:else}<tr>
						<td colspan="7" class="muted">
							{picked !== null && slice?.range !== String(range) ? 'Loading' : 'No data use recorded in this time.'}
						</td>
					</tr>{/each}
			</tbody>
		</table>
	</div>
	<p class="muted small foot">
		{#if since}Recorded since {dateTime(since)}, and kept for 90 days.{' '}{/if}The router reports a long connection
		every few minutes, so the newest amounts arrive a little late. Each small chart has its own scale.
	</p>
{/if}

<style>
	.controls {
		gap: 12px;
	}
	.switch {
		display: flex;
	}
	.switch button {
		border-radius: 6px 0 0 6px;
	}
	.switch button + button {
		border-radius: 0 6px 6px 0;
		margin-left: -1px;
	}
	.switch [aria-pressed='true'] {
		background: var(--tip-soft);
		color: var(--tip);
		font-weight: 600;
	}
	.small {
		font-size: 0.87rem;
	}
	.key {
		display: flex;
		flex-wrap: wrap;
		gap: 4px 18px;
		margin-bottom: 6px;
	}
	.key span {
		display: flex;
		gap: 6px;
		align-items: center;
	}
	.key i {
		width: 12px;
		height: 12px;
		border-radius: 2px;
	}
	.part {
		background: var(--tip);
	}
	.rest {
		background: var(--hatch);
	}
	.none {
		background: repeating-linear-gradient(135deg, var(--hatch) 0 1.5px, transparent 1.5px 5px);
	}
	.summary {
		justify-content: space-between;
		min-height: 40px;
		margin: 12px 0 8px;
	}
	.sort {
		display: inline-flex;
		gap: 5px;
		align-items: baseline;
		padding: 0;
		border: 0;
		background: none;
		font-weight: 600;
		white-space: nowrap;
	}
	.sort span {
		font-size: 0.7rem;
		opacity: 0.5;
	}
	.sort.on {
		color: var(--ink);
	}
	.sort.on span {
		opacity: 1;
	}
	.device {
		display: flex;
		gap: 8px;
		padding: 0;
		border: 0;
		background: none;
		color: var(--accent);
		text-align: left;
		overflow-wrap: anywhere;
	}
	.device:hover {
		text-decoration: underline;
	}
	td:first-child {
		min-width: 150px;
	}
	.num {
		white-space: nowrap;
	}
	.over {
		width: 190px;
		padding-right: 24px;
	}
	.over svg {
		display: block;
		width: 100%;
		min-width: 120px;
		height: 24px;
		border-bottom: 1px solid var(--line);
	}
	rect {
		fill: var(--tip);
	}
	.num + td:last-child,
	th:last-child {
		padding-left: 14px;
	}
	tr.open > td {
		border-bottom: 0;
	}
	.detail > td {
		padding: 0 0 16px 22px;
	}
	.detail p {
		display: flex;
		gap: 16px;
		margin-top: 10px;
	}
	.host {
		overflow-wrap: anywhere;
	}
	.foot {
		margin-top: 14px;
		max-width: 90ch;
	}
	@media (max-width: 700px) {
		.over {
			display: none;
		}
	}
</style>
