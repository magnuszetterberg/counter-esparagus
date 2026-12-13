<script lang="ts">
	import { api, type Finding } from './api.ts';
	import FindingContacts from './FindingContacts.svelte';
	import PayloadView from './PayloadView.svelte';
	import { dateTime } from './format.ts';

	let { findings, showDevice = false }: { findings: Finding[]; showDevice?: boolean } = $props();
	const LEVEL = { high: ['▲', 'Serious'], medium: ['◆', 'Worth checking'], low: ['●', 'Good to know'] } as const;
	let error = $state('');

	async function dismiss(f: Finding) {
		error = '';
		try {
			await api(`findings/${f.id}`, 'PATCH', { dismissed: !f.dismissed });
		} catch (e) {
			error = (e as Error).message;
		}
	}
</script>

{#if error}<p class="bad" role="alert">{error}</p>{/if}
<ul>
	{#each findings as f (f.id)}
		<li class:dismissed={f.dismissed}>
			<div class="line">
				<span class="level {f.severity}">
					<span aria-hidden="true">{LEVEL[f.severity][0]}</span>
					{LEVEL[f.severity][1]}
				</span>
				<strong>{f.summary}</strong>
				<button onclick={() => dismiss(f)}>{f.dismissed ? 'Restore' : 'Dismiss'}</button>
			</div>
			{#if showDevice}<p>
					<a href="/devices/{f.mac}">{f.name ?? f.mac}</a>{#if f.type}<span class="muted">, {f.type}</span>{/if}
				</p>{/if}
			<p>
				{f.detail}{#if f.peerName}{' '}The address belongs to <span class="mono">{f.peerName}</span>.{/if}
			</p>
			<p class="muted small">
				{f.firstSeen === f.lastSeen
					? `Seen ${dateTime(f.lastSeen)}`
					: `First seen ${dateTime(f.firstSeen)}, last ${dateTime(f.lastSeen)}`}
			</p>
			{#if f.peer || f.port}<FindingContacts finding={f} />{/if}
			{#if f.payload}<details><summary>Look at the data</summary><PayloadView data={f.payload} /></details>{/if}
		</li>
	{/each}
</ul>

<style>
	ul {
		list-style: none;
		margin: 0;
		padding: 0;
	}
	li {
		padding: 14px 0;
		border-bottom: 1px solid var(--line);
		display: grid;
		gap: 4px;
	}
	.line {
		display: flex;
		flex-wrap: wrap;
		gap: 4px 14px;
		align-items: center;
	}
	.line button {
		margin-left: auto;
		padding: 3px 10px;
		font-size: 0.87rem;
	}
	.level {
		font-size: 0.87rem;
		font-weight: 600;
		min-width: 8.5em;
	}
	.high {
		color: var(--bad);
	}
	.medium {
		color: var(--tip);
	}
	.low {
		color: var(--muted);
	}
	.dismissed strong,
	.dismissed p {
		color: var(--muted);
	}
	.small {
		font-size: 0.87rem;
	}
	summary {
		cursor: pointer;
		color: var(--accent);
		width: fit-content;
	}
</style>
