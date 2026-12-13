<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import Connections from '#lib/Connections.svelte';
	import Findings from '#lib/Findings.svelte';
	import Payloads from '#lib/Payloads.svelte';
	import Status from '#lib/Status.svelte';
	import { api, isActive, type Details, type DeviceDetail } from '#lib/api.ts';
	import { capital, dateTime, displayName, duration, makeModel } from '#lib/format.ts';
	import { live } from '#lib/live.svelte.ts';

	const TYPES = [
		'alarm system',
		'camera',
		'computer',
		'game console',
		'light',
		'network gear',
		'phone',
		'printer',
		'robot vacuum',
		'router',
		'smart appliance',
		'smart home hub',
		'speaker',
		'storage',
		'tablet',
		'tv'
	];
	const KINDS: Record<string, string> = {
		role: 'Role',
		hostname: 'Network name',
		mdns_name: 'Announced name',
		upnp_name: 'UPnP name',
		mdns_model: 'Announced model',
		upnp_model: 'UPnP model',
		mdns_make: 'Announced make',
		upnp_make: 'UPnP make',
		mdns_service: 'Offers service',
		mdns_relayed: 'Relays for',
		ssdp_server: 'UPnP software',
		ssdp_type: 'UPnP type',
		dhcp_vendor: 'DHCP client',
		dhcp_fingerprint: 'DHCP fingerprint',
		tcp_port: 'Open TCP port',
		banner: 'Service greeting',
		http: 'Web service',
		http_server: 'Web server',
		http_title: 'Web page title',
		tls_name: 'Certificate name',
		tls_sni: 'Connects to',
		dns_query: 'Looks up',
		ipv6: 'IPv6 address',
		probe: 'Answered probe'
	};

	const mac = $derived(page.params.mac!);
	let device = $state.raw<DeviceDetail | null>(null);
	let form = $state<Record<keyof Details, string> | null>(null);
	let message = $state('');
	let error = $state('');

	// Following a link to another device keeps this page, so start over. Otherwise its details would be saved to the wrong device.
	$effect(() => {
		void mac;
		device = form = null;
		message = error = '';
	});
	$effect(() => {
		void live.revision;
		const wanted = mac;
		api<DeviceDetail>(`devices/${wanted}`).then(
			(d) => {
				if (wanted !== mac) return;
				device = d;
				// Don't overwrite what is being typed when fresh data arrives.
				form ??= {
					label: d.custom.label ?? '',
					type: d.custom.type ?? '',
					make: d.custom.make ?? '',
					model: d.custom.model ?? '',
					notes: d.custom.notes ?? ''
				};
			},
			(e) => (error = e.message)
		);
	});

	const scanner = $derived(
		live.onlineWorkers
			.flatMap((w) => w.interfaces.map((i) => ({ worker: w.id, iface: i })))
			.find((t) => t.iface.cidr === device?.network)
	);
	const sniffer = $derived(
		live.onlineWorkers
			.filter((w) => w.canSniff)
			.flatMap((w) => w.interfaces.map((i) => ({ worker: w.id, iface: i })))
			.find((t) => t.iface.cidr === device?.network)
	);
	const findings = $derived(live.findings.filter((f) => f.mac === mac && !f.dismissed));
	const watching = $derived(live.activeJobs.find((j) => j.type === 'sniff' && j.params.target === mac));
	const scan = $derived(live.jobs.find((j) => j.type === 'portscan' && j.params.target === device?.ip));
	const scanning = $derived(!!scan && isActive(scan));

	async function attempt(action: () => Promise<unknown>, done = '') {
		error = message = '';
		try {
			await action();
			message = done;
		} catch (e) {
			error = (e as Error).message;
		}
	}
	const save = (e: SubmitEvent) => {
		e.preventDefault();
		attempt(async () => (device = await api<DeviceDetail>(`devices/${mac}`, 'PATCH', form)), 'Saved');
	};
	const portScan = (ports: 'common' | 'all') =>
		attempt(() =>
			api(`workers/${scanner!.worker}/jobs`, 'POST', {
				type: 'portscan',
				params: { iface: scanner!.iface.name, target: device!.ip, ports }
			})
		);
	// Names and unencrypted contents are kept here, because only this one device is captured.
	const watch = () =>
		attempt(() =>
			api(`workers/${sniffer!.worker}/jobs`, 'POST', {
				type: 'sniff',
				params: { iface: sniffer!.iface.name, target: mac, minutes: 10, names: true, payloads: true, includeOwn: true }
			})
		);
	const forget = () => {
		if (confirm('Forget this device and its whole history?'))
			attempt(async () => {
				await api(`devices/${mac}`, 'DELETE');
				await goto('/');
			});
	};
</script>

<svelte:head><title>{device ? displayName(device) : mac} | Counter-Esparagus</title></svelte:head>

{#if device && form}
	<div class="head">
		<div>
			<h1>{displayName(device)}</h1>
			<div class="row">
				<Status status={device.status} /><span class="mono">{device.ip ?? ''}</span><span class="mono muted">
					{device.mac}
				</span>
			</div>
		</div>
		<div class="row">
			{#if scanning}<span class="muted" role="status">{scan?.progress ?? 'Starting scan'}…</span>{/if}
			<button onclick={() => portScan('common')} disabled={!scanner || !device.ip || scanning}>
				Scan common ports
			</button>
			<button onclick={() => portScan('all')} disabled={!scanner || !device.ip || scanning}>Scan all ports</button>
		</div>
	</div>
	{#if error}<p class="bad" role="alert">{error}</p>{/if}
	{#if scan?.status === 'failed'}<p class="bad">The last port scan failed: {scan.error}</p>{/if}

	<div class="columns">
		<section>
			<h2>What it seems to be</h2>
			<p>
				{#if device.auto.type}{capital(device.auto.type)}, {makeModel(device.auto.make, device.auto.model) ||
						'make unknown'}{:else}Not enough to go on yet. A port scan may help.{/if}
			</p>
			{#if device.reasons.length}<ul>
					{#each device.reasons as r (r)}<li>{r}</li>{/each}
				</ul>{/if}
			<dl>
				<dt>Network chip</dt>
				<dd>
					{device.vendor ?? (device.privateMac ? 'Hidden: it uses a private, made-up MAC address' : 'Unknown maker')}
				</dd>
				<dt>First seen</dt>
				<dd>{dateTime(device.firstSeen)}</dd>
				<dt>Last seen</dt>
				<dd>{dateTime(device.lastSeen)}</dd>
			</dl>
		</section>
		<form onsubmit={save}>
			<h2>Your details</h2>
			<label>Name <input bind:value={form.label} maxlength="100" placeholder={device.hostname ?? ''} /></label>
			<label>
				Type <input bind:value={form.type} maxlength="100" list="types" placeholder={device.auto.type ?? ''} />
			</label>
			<datalist id="types">
				{#each TYPES as t (t)}<option value={t}></option>{/each}
			</datalist>
			<div class="pair">
				<label>Make <input bind:value={form.make} maxlength="100" placeholder={device.auto.make ?? ''} /></label>
				<label>Model <input bind:value={form.model} maxlength="100" placeholder={device.auto.model ?? ''} /></label>
			</div>
			<label>Notes <textarea bind:value={form.notes} rows="2" maxlength="4000"></textarea></label>
			<div class="row">
				<button class="primary">Save</button><button type="button" onclick={forget}>Forget device</button><span
					class="muted"
					role="status"
				>
					{message}
				</span>
			</div>
		</form>
	</div>

	{#if findings.length}<section>
			<h2>Suspicious behaviour</h2>
			<Findings {findings} />
		</section>{/if}
	<Connections
		{device}
		{watching}
		canWatch={!!sniffer}
		onwatch={watch}
		onstop={(job) => attempt(() => api(`jobs/${job.id}/stop`, 'POST', {}))}
	/>
	{#key mac}<Payloads {mac} />{/key}

	<section>
		<h2>Online history</h2>
		<div class="scroll">
			<table>
				<thead><tr><th>Came online</th><th>Went offline</th><th>Duration</th></tr></thead>
				<tbody>
					{#each device.sessions.slice(0, 100) as s (s.onlineAt)}
						<tr>
							<td>
								{s.startReason === 'arrived'
									? capital(dateTime(s.onlineAt))
									: `Before ${dateTime(s.onlineAt)}, when monitoring started`}
							</td>
							<td>
								{s.offlineAt === null
									? 'Still online'
									: s.endReason === 'left'
										? capital(dateTime(s.offlineAt))
										: `Unknown, monitoring stopped ${dateTime(s.offlineAt)}`}
							</td>
							<td>
								{s.startReason === 'arrived' && s.endReason !== 'monitoring_stopped' ? '' : 'at least '}{duration(
									(s.offlineAt ?? live.now) - s.onlineAt
								)}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>

	<section>
		<h2>What was observed</h2>
		<div class="scroll">
			<table>
				<tbody>
					{#each Object.entries(Object.groupBy(device.facts, (f) => f.kind)) as [kind, facts] (kind)}
						<tr>
							<th>{KINDS[kind] ?? kind}</th><td>
								<div class="values">
									{#each facts ?? [] as f (f.value)}<span class="mono" title="Last seen {dateTime(f.lastSeen)}">
											{f.value}
										</span>{/each}
								</div>
							</td>
						</tr>
					{:else}<tr><td class="muted">Nothing yet.</td></tr>{/each}
				</tbody>
			</table>
		</div>
	</section>
{:else if error}
	<div class="empty">
		<h1>Device not found</h1>
		<p class="muted">{error}</p>
		<a href="/">All devices</a>
	</div>
{/if}

<style>
	section,
	form {
		margin-bottom: 36px;
	}
	.columns {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr));
		gap: 0 56px;
	}
	form {
		display: grid;
		gap: 12px;
		align-content: start;
	}
	form h2 {
		margin: 0;
	}
	.pair {
		display: grid;
		grid-template-columns: 1fr 1fr;
		gap: 12px;
	}
	ul {
		margin: 8px 0;
		padding-left: 20px;
		color: var(--muted);
	}
	dl {
		display: grid;
		grid-template-columns: max-content 1fr;
		gap: 6px 20px;
		margin: 16px 0 0;
	}
	dt {
		color: var(--muted);
	}
	dd {
		margin: 0;
	}
	tbody th {
		width: 170px;
		vertical-align: top;
	}
	.values {
		display: flex;
		flex-wrap: wrap;
		gap: 4px 18px;
	}
	.values span {
		overflow-wrap: anywhere;
	}
</style>
