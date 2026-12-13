<script lang="ts">
	import { api, type Finding, type FindingContact } from './api.ts';
	import { bytes, dateTime } from './format.ts';

	let { finding }: { finding: Finding } = $props();
	let open = $state(false);
	let contacts = $state.raw<FindingContact[] | null>(null);
	let error = $state('');
	$effect(() => {
		if (!open) return;
		void finding.lastSeen;
		api<FindingContact[]>(`findings/${finding.id}/connections`).then(
			(c) => (contacts = c),
			(e) => (error = e.message)
		);
	});
</script>

<details bind:open>
	<summary>{finding.kind === 'exposed' ? 'See who connected' : 'See the connections'}</summary>
	{#if error}<p class="bad">{error}</p>
	{:else if contacts?.length}
		<div class="scroll">
			<table>
				<thead>
					<tr>
						<th>Address</th><th>Owner</th><th>Country</th><th>Port</th><th class="num">Sent</th><th class="num">
							Received
						</th><th>Last seen</th>
					</tr>
				</thead>
				<tbody>
					{#each contacts as c (c.peer + c.proto + c.port)}
						<tr>
							<td class="mono">{c.peer}</td><td>
								{c.owner ?? 'Unknown'}{#if c.listed}<br /><span class="bad">On the {c.listed} list</span>{/if}
							</td><td>{c.country ?? 'Unknown'}</td><td class="port">{c.proto} {c.port}</td>
							<td class="num">{bytes(c.sentBytes)}</td><td class="num">{bytes(c.receivedBytes)}</td><td class="port">
								{dateTime(c.lastSeen)}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{:else if contacts}<p class="muted">The connections are no longer stored.</p>
	{:else}<p class="muted">Loading</p>{/if}
</details>

<style>
	summary {
		cursor: pointer;
		color: var(--accent);
		width: fit-content;
	}
	.scroll {
		margin: 8px 0 4px;
		max-height: 420px;
		overflow-y: auto;
	}
	.port {
		white-space: nowrap;
	}
</style>
