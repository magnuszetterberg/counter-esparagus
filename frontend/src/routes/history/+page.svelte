<script lang="ts">
	import { api, type HistoryEvent } from '#lib/api.ts';
	import { capital, day, time } from '#lib/format.ts';
	import { live } from '#lib/live.svelte.ts';

	let events = $state.raw<HistoryEvent[] | null>(null);
	let onlyExact = $state(true);
	$effect(() => {
		void live.revision;
		api<HistoryEvent[]>('history').then(
			(e) => (events = e),
			() => {}
		);
	});
	const exact = (e: HistoryEvent) => e.reason === 'arrived' || e.reason === 'left';
	const days = $derived(
		Object.entries(
			Object.groupBy(
				(events ?? []).filter((e) => !onlyExact || exact(e)),
				(e) => day(e.at)
			)
		)
	);
	const TEXT: Record<string, string> = {
		arrived: 'Came online',
		left: 'Went offline',
		monitoring_started: 'Already online when monitoring started',
		monitoring_stopped: 'Lost track, monitoring stopped'
	};
</script>

<svelte:head><title>History | Counter-Esparagus</title></svelte:head>

<div class="head">
	<div>
		<h1>History</h1>
		<p class="muted">When devices came online and went offline</p>
	</div>
	<label class="check"><input type="checkbox" bind:checked={onlyExact} />Hide monitoring starts and stops</label>
</div>
{#if events && !days.length}
	<div class="empty">
		<h2>Nobody has come or gone yet</h2>
		<p class="muted">Devices are checked every minute, and count as offline after five minutes of silence.</p>
	</div>
{/if}
{#each days as [name, list] (name)}
	<section>
		<h2>{name}</h2>
		<div class="scroll">
			<table>
				<tbody>
					{#each list ?? [] as e (e.mac + e.at + e.event)}
						<tr>
							<td class="time">{time(e.at)}</td>
							<td class:muted={e.event === 'offline'}>{TEXT[e.reason]}</td>
							<td>
								<a href="/devices/{e.mac}">{e.name ?? e.mac}</a>
								{#if e.event === 'online' && exact(e) && Math.abs(e.at - e.firstSeen) < 5000}<span class="tag">
										First time here
									</span>{/if}
							</td>
							<td class="muted">{e.type ? capital(e.type) : ''}</td>
							<td class="mono muted">{e.ip ?? ''}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
{/each}

<style>
	section {
		margin-bottom: 32px;
	}
	.time {
		width: 80px;
		font-variant-numeric: tabular-nums;
	}
</style>
