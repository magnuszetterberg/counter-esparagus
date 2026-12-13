<script lang="ts">
	import { api, isActive, type Watch } from '#lib/api.ts';
	import FindingGroups from '#lib/FindingGroups.svelte';
	import Findings from '#lib/Findings.svelte';
	import { dateTime, day } from '#lib/format.ts';
	import { live } from '#lib/live.svelte.ts';

	let showDismissed = $state(false);
	let watch = $state.raw<Watch | null>(null);
	$effect(() => {
		const load = () =>
			api<Watch>('watch').then(
				(w) => (watch = w),
				() => {}
			);
		load();
		const timer = setInterval(load, 30_000);
		return () => clearInterval(timer);
	});

	const open = $derived(live.findings.filter((f) => !f.dismissed && f.severity !== 'low'));
	const minor = $derived(live.findings.filter((f) => !f.dismissed && f.severity === 'low'));
	const dismissed = $derived(live.findings.filter((f) => f.dismissed));

	const router = $derived(live.jobs.some((j) => j.type === 'netflow' && isActive(j) && j.stats.flows));
	const monitor = $derived(live.jobs.some((j) => j.type === 'monitor' && j.status === 'running'));
	const ON = 'Watching',
		OFF = 'Off';
	const fromRouter = $derived(router ? ON : OFF);
	const learned = $derived(!!watch?.learnedAt && watch.learnedAt <= live.now);
	const compared = $derived(
		!router ? OFF : learned ? ON : watch?.learnedAt ? `Learning until ${day(watch.learnedAt)}` : 'Learning'
	);
	const checks = $derived([
		{ what: 'Devices that strangers on the internet can reach', state: fromRouter },
		{
			what: `Contact with known malicious addresses${watch?.threats ? `, ${watch.threats.entries.toLocaleString('en-GB')} on the lists` : ''}`,
			state: watch && !watch.threats ? 'No lists downloaded' : fromRouter
		},
		{ what: 'Behaviour of infected devices: remote control, spam, or contacting many addresses', state: fromRouter },
		{ what: 'Unencrypted connections, and name lookups that bypass the router', state: fromRouter },
		{ what: 'Much more data sent than usual', state: compared },
		{ what: 'First contact with a new country, by devices other than computers and phones', state: compared },
		{ what: 'Devices searching your network, or posing as the router', state: monitor ? ON : OFF },
		{
			what: 'Passwords, locations or details of your other devices in readable data',
			state: 'Only while you watch a device'
		},
		{ what: 'Devices connecting to each other, or trying many ports', state: 'Only while you watch a device' }
	]);
</script>

<svelte:head><title>Alerts | Counter-Esparagus</title></svelte:head>

<div class="head">
	<div>
		<h1>Alerts</h1>
		<p class="muted">
			Behaviour that looks suspicious, with the reason. An alert is not proof, and silence is not a clean bill of
			health.
		</p>
	</div>
</div>

{#if watch}
	<p class="status" role="status">
		{#if router && watch.since}Checked {watch.devices} devices and {watch.addresses.toLocaleString('en-GB')} internet addresses
			since {dateTime(watch.since)}{#if watch.checkedAt}, last {dateTime(watch.checkedAt)}{/if}.
		{:else}Your router isn’t sending its connection records, so most checks are off. The <a href="/globe">Globe page</a> shows
			how to turn it on.{/if}
	</p>
{/if}

{#if open.length}
	<Findings findings={open} showDevice />
{:else if live.loaded}
	<div class="empty"><h2>Nothing needs your attention</h2></div>
{/if}
{#if minor.length}
	<details class="minor">
		<summary><h2>Good to know ({minor.length})</h2></summary><FindingGroups findings={minor} />
	</details>
{/if}
{#if dismissed.length}
	<button class="more" onclick={() => (showDismissed = !showDismissed)}>
		{showDismissed ? 'Hide' : 'Show'} dismissed ({dismissed.length})
	</button>
	{#if showDismissed}<Findings findings={dismissed} showDevice />{/if}
{/if}

<section>
	<h2>What is checked</h2>
	<div class="scroll">
		<table>
			<tbody>
				{#each checks as c (c.what)}<tr>
						<td>{c.what}</td><td class:on={c.state === ON} class:muted={c.state !== ON}>{c.state}</td>
					</tr>{/each}
			</tbody>
		</table>
	</div>
	<p class="muted">
		You watch a device from its own page. Encrypted data can’t be read: you can see where it goes and how much, but not
		what it says.
	</p>
	{#if watch?.threats}<p class="muted">
			Lists by Spamhaus, abuse.ch and Emerging Threats, updated {dateTime(watch.threats.updatedAt)}. They are compared
			on this computer.
		</p>{/if}
</section>

<style>
	.status {
		margin-bottom: 16px;
		max-width: none;
	}
	.minor {
		margin-top: 28px;
	}
	.minor summary {
		cursor: pointer;
	}
	.minor h2 {
		display: inline;
	}
	.more {
		margin-top: 20px;
	}
	section {
		margin-top: 48px;
	}
	section p {
		margin-top: 10px;
		font-size: 0.87rem;
	}
	td:last-child {
		white-space: nowrap;
		width: 1%;
	}
	.on {
		color: var(--online);
		font-weight: 600;
	}
	@media (max-width: 600px) {
		td:last-child {
			white-space: normal;
			width: 36%;
		}
	}
</style>
