<script lang="ts">
	import { api, type Payload } from './api.ts';
	import PayloadView from './PayloadView.svelte';
	import { bytes, time } from './format.ts';
	import { live } from './live.svelte.ts';

	let { mac }: { mac: string } = $props();
	let payloads = $state.raw<Payload[]>([]);
	let only = $state<'all' | 'sent' | 'received'>('all');
	let limit = $state(25);
	let error = $state('');

	$effect(() => {
		void live.revision;
		const wanted = mac;
		api<Payload[]>(`devices/${wanted}/payloads`).then(
			(p) => {
				if (wanted === mac) payloads = p;
			},
			() => {}
		);
	});
	const shown = $derived(payloads.filter((p) => only === 'all' || p.sent === (only === 'sent')));

	async function clear() {
		if (!confirm('Delete all saved contents from this device, including those in its alerts?')) return;
		try {
			await api(`devices/${mac}/payloads`, 'DELETE');
			payloads = [];
		} catch (e) {
			error = (e as Error).message;
		}
	}
</script>

{#if payloads.length}
	<section>
		<div class="title">
			<h2>Unencrypted contents</h2>
			<div class="row">
				<select bind:value={only} aria-label="Direction">
					<option value="all">Sent and received</option><option value="sent">Sent</option><option value="received">
						Received
					</option>
				</select>
				<button onclick={clear}>Delete contents</button>
			</div>
		</div>
		{#if error}<p class="bad" role="alert">{error}</p>{/if}
		{#each shown.slice(0, limit) as p (p.id)}
			<details>
				<summary>
					<span class="time">{time(p.at)}</span>
					{p.sent ? 'Sent to' : 'Received from'} <strong>{p.name ?? p.peer}</strong>
					<span class="muted">{p.proto} {p.port}, {bytes(p.size)}</span>
				</summary>
				<PayloadView data={p.data} size={p.size} />
			</details>
		{/each}
		{#if shown.length > limit}<button onclick={() => (limit += 50)}>Show more</button>{/if}
		<p class="muted small">
			The start of a few packets per connection. Contents that aren't readable may be a format of its own, or encrypted
			in a way that wasn't recognised.
		</p>
	</section>
{/if}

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
	h2 {
		margin: 0;
	}
	details {
		border-bottom: 1px solid var(--line);
		padding: 8px 0;
	}
	summary {
		cursor: pointer;
		overflow-wrap: anywhere;
	}
	.time {
		font-variant-numeric: tabular-nums;
	}
	.small {
		font-size: 0.87rem;
		margin-top: 8px;
	}
</style>
