<script lang="ts">
	import { api, type Finding } from './api.ts';
	import FindingContacts from './FindingContacts.svelte';
	import { capital, dateTime } from './format.ts';

	/** Minor findings, with the devices that do the same thing listed together. */
	let { findings }: { findings: Finding[] } = $props();
	/** What it means, without the details of one device. */
	const ABOUT: Record<string, string> = {
		dns_direct:
			'These devices ask a name service on the internet instead of your router, so filtering set up on the router does not apply to them. Many smart speakers and TVs always do this.',
		plain: 'Anyone along the way can read this traffic. Many devices do this only to check whether the internet works.'
	};
	const groups = $derived(Object.values(Object.groupBy(findings, (f) => `${f.kind} ${f.summary}`)) as Finding[][]);
	let error = $state('');

	async function dismiss(list: Finding[]) {
		error = '';
		try {
			for (const f of list) await api(`findings/${f.id}`, 'PATCH', { dismissed: true });
		} catch (e) {
			error = (e as Error).message;
		}
	}
</script>

{#if error}<p class="bad" role="alert">{error}</p>{/if}
{#each groups as group (group[0]!.id)}
	<section>
		<div class="line">
			<h3>{group[0]!.summary}</h3>
			<button onclick={() => dismiss(group)}>{group.length > 1 ? `Dismiss all ${group.length}` : 'Dismiss'}</button>
		</div>
		<p>{ABOUT[group[0]!.kind] ?? group[0]!.detail}</p>
		<ul>
			{#each group as f (f.id)}
				<li>
					<div class="line">
						<span>
							<a href="/devices/{f.mac}">{f.name ?? f.mac}</a><span class="muted">
								{f.type ? `, ${capital(f.type)}` : ''}, last seen {dateTime(f.lastSeen)}
							</span>
						</span>
						{#if group.length > 1}<button onclick={() => dismiss([f])} aria-label="Dismiss for {f.name ?? f.mac}">
								Dismiss
							</button>{/if}
					</div>
					{#if f.peer || f.port}<FindingContacts finding={f} />{/if}
				</li>
			{/each}
		</ul>
	</section>
{/each}

<style>
	section {
		padding: 14px 0 20px;
	}
	h3 {
		margin: 0;
		font-size: 1rem;
	}
	ul {
		list-style: none;
		margin: 8px 0 0;
		padding: 0;
	}
	li {
		padding: 9px 0;
		border-top: 1px solid var(--line);
	}
	li:last-child {
		border-bottom: 1px solid var(--line);
	}
	.line {
		display: flex;
		gap: 4px 14px;
		align-items: center;
		justify-content: space-between;
	}
	button {
		flex: none;
		padding: 3px 10px;
		font-size: 0.87rem;
	}
</style>
