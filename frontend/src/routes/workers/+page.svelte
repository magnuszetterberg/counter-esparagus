<script lang="ts">
	import { api, isActive, MAX_SWEEP_HOSTS, type Job, type Worker } from '#lib/api.ts';
	import { dateTime, displayName } from '#lib/format.ts';
	import { live } from '#lib/live.svelte.ts';

	let error = $state('');
	async function attempt(action: () => Promise<unknown>) {
		error = '';
		try {
			await action();
		} catch (e) {
			error = (e as Error).message;
		}
		live.refresh('workers');
	}
	const monitor = (w: Worker, iface: string, enabled: boolean) =>
		attempt(() => api(`workers/${w.id}/monitors/${iface}`, 'PUT', { enabled }));
	const TYPE = {
		discover: 'Network scan',
		portscan: 'Port scan',
		sniff: 'Capture',
		monitor: 'Presence monitor',
		netflow: 'Router records'
	};
	const STATUS: Record<string, string> = {
		queued: 'Waiting',
		running: 'Running',
		stopping: 'Stopping',
		done: 'Done',
		failed: 'Failed',
		stopped: 'Stopped'
	};
	/** A port scan names its target by IP address, a capture by MAC address. */
	function aim(j: Job): { text: string; mac?: string } {
		const target = j.params.target;
		if (j.type === 'netflow') return { text: `Listening on UDP port ${j.params.port}` };
		if (!target) return { text: j.params.feed ? j.params.iface : `Whole network (${j.params.iface})` };
		const device = live.list?.devices.find((d) => d.ip === target || d.mac === target);
		return device ? { text: `${displayName(device)}, ${device.ip ?? device.mac}`, mac: device.mac } : { text: target };
	}
	const note = (j: Job) => j.error ?? j.progress ?? '';
</script>

<svelte:head><title>Workers | Counter-Esparagus</title></svelte:head>

<div class="head">
	<div>
		<h1>Workers</h1>
		<p class="muted">Programs on your LAN that scan, capture and keep watch</p>
	</div>
</div>
{#if error}<p class="bad" role="alert">{error}</p>{/if}

{#each live.workers as w (w.id)}
	<section>
		<div class="row">
			<h2>{w.id}</h2>
			<span class="muted">
				{w.online
					? w.canSniff || !w.interfaces.length
						? 'Connected'
						: 'Connected, without permission to capture packets'
					: `Not connected since ${dateTime(w.lastSeen)}`}
			</span>
			{#if !w.online}<button onclick={() => attempt(() => api(`workers/${w.id}`, 'DELETE'))}>Remove</button>{/if}
		</div>
		{#if w.interfaces.length}<div class="scroll">
				<table>
					<thead><tr><th>Watch who is online</th><th>Interface</th><th>Network</th><th>Address</th></tr></thead>
					<tbody>
						{#each w.interfaces as i (i.name)}
							<tr>
								<td>
									{#if i.hosts <= MAX_SWEEP_HOSTS}<label class="check">
											<input
												type="checkbox"
												checked={w.monitored.includes(i.name)}
												onchange={(e) => monitor(w, i.name, e.currentTarget.checked)}
												aria-label="Watch {i.name}"
											/>Every minute
										</label>{:else}<span class="muted">Too large to sweep</span>{/if}
								</td>
								<td class="mono">{i.name}</td><td class="mono">{i.cidr}</td><td class="mono">{i.ip}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>{:else}<p class="muted">Passes on packets captured elsewhere.</p>{/if}
	</section>
{/each}

<section>
	<h2>Jobs</h2>
	<p class="muted">Things your workers did. The devices they are aimed at didn't start them.</p>
	<div class="scroll">
		<table>
			<thead>
				<tr><th>Job</th><th>Run by</th><th>Aimed at</th><th>Started</th><th>Status</th><th>Result</th><th></th></tr>
			</thead>
			<tbody>
				{#each live.jobs as j (j.id)}
					<tr>
						<td>{j.params.feed ? 'Feed' : TYPE[j.type]}</td><td class="mono">{j.workerId}</td><td>
							{#if aim(j).mac}<a href="/devices/{aim(j).mac}">{aim(j).text}</a>{:else}{aim(j).text}{/if}
						</td><td>{dateTime(j.startedAt ?? j.createdAt)}</td>
						<td class:bad={j.status === 'failed'}>{STATUS[j.status]}</td><td class="note">{note(j)}</td>
						<td>
							{#if isActive(j) && j.type !== 'monitor' && j.type !== 'netflow'}<button
									onclick={() => attempt(() => api(`jobs/${j.id}/stop`, 'POST', {}))}
									disabled={j.status === 'stopping'}
								>
									Stop
								</button>{/if}
						</td>
					</tr>
				{:else}<tr><td colspan="7" class="muted">No jobs yet.</td></tr>{/each}
			</tbody>
		</table>
	</div>
</section>

<style>
	section {
		margin-bottom: 36px;
	}
	section .row {
		margin-bottom: 6px;
	}
	h2 {
		margin: 0;
	}
	.note {
		overflow-wrap: anywhere;
		min-width: 200px;
	}
</style>
