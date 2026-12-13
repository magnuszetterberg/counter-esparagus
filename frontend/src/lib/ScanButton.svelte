<script lang="ts">
	import { api, MAX_SWEEP_HOSTS } from './api.ts';
	import { live } from './live.svelte.ts';

	const targets = $derived(
		live.onlineWorkers.flatMap((w) =>
			w.interfaces.filter((i) => i.hosts <= MAX_SWEEP_HOSTS).map((i) => ({ worker: w.id, iface: i }))
		)
	);
	let chosen = $state<string | null>(null);
	const key = (t: { worker: string; iface: { name: string } }) => `${t.worker}/${t.iface.name}`;
	const target = $derived(
		targets.find((t) => key(t) === chosen) ?? targets.find((t) => t.iface.isDefault) ?? targets[0]
	);
	const running = $derived(live.activeJobs.find((j) => j.type === 'discover'));
	let error = $state('');

	async function scan() {
		error = '';
		try {
			await api(`workers/${target!.worker}/jobs`, 'POST', { type: 'discover', params: { iface: target!.iface.name } });
		} catch (e) {
			error = (e as Error).message;
		}
	}
</script>

<div class="row">
	{#if error}<span class="bad" role="alert">{error}</span>{/if}
	{#if running}<span class="muted" role="status">{running.progress ?? 'Starting'}…</span>{/if}
	{#if targets.length > 1}
		<select
			aria-label="Network to scan"
			value={target && key(target)}
			onchange={(e) => (chosen = e.currentTarget.value)}
		>
			{#each targets as t (key(t))}<option value={key(t)}>{t.iface.cidr} from {t.worker}</option>{/each}
		</select>
	{/if}
	<button class="primary" onclick={scan} disabled={!target || !!running}>Scan network</button>
</div>
