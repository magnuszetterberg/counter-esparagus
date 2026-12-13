<script lang="ts">
	import type { Coverage, Session } from './api.ts';
	import { duration, time } from './format.ts';

	let {
		sessions,
		coverage,
		since,
		now,
		lastSeen
	}: {
		sessions: Session[];
		coverage: Coverage[];
		since: number;
		now: number;
		lastSeen: number;
	} = $props();

	const pct = (t: number) => ((Math.min(Math.max(t, since), now) - since) / (now - since)) * 100;
	const parts = $derived([
		...coverage.map((c) => ({ kind: 'watched', from: c.startedAt, to: c.lastSweep })),
		...sessions.map((s) => ({ kind: 'online', from: s.onlineAt, to: s.offlineAt ?? Math.max(lastSeen, s.onlineAt) }))
	]);
	let hover = $state<{ x: number; text: string } | null>(null);

	function point(e: PointerEvent & { currentTarget: HTMLElement }) {
		const box = e.currentTarget.getBoundingClientRect();
		const x = Math.min(Math.max((e.clientX - box.left) / box.width, 0), 1);
		const t = since + x * (now - since);
		const slack = (now - since) / box.width;
		const at = (kind: string) => parts.find((p) => p.kind === kind && t >= p.from - slack && t <= p.to + slack);
		const on = at('online');
		const what = on ? `online for ${duration(on.to - on.from)}` : at('watched') ? 'offline' : 'not monitored';
		hover = { x: x * 100, text: `${time(t)}, ${what}` };
	}
	const total = $derived(
		parts.filter((p) => p.kind === 'online').reduce((n, p) => n + Math.max(0, p.to - Math.max(p.from, since)), 0)
	);
</script>

<div
	class="strip"
	role="img"
	aria-label="Online {duration(total)} in the last 24 hours"
	onpointermove={point}
	onpointerleave={() => (hover = null)}
>
	<div class="track">
		{#each parts as p, i (i)}
			<span class={p.kind} style:left="{pct(p.from)}%" style:width="{pct(p.to) - pct(p.from)}%"></span>
		{/each}
	</div>
	{#if hover}<span class="tip" style:left="{hover.x}%">{hover.text}</span>{/if}
</div>

<style>
	.strip {
		position: relative;
		padding: 8px 0;
		min-width: 140px;
	}
	.track {
		position: relative;
		height: 10px;
		border-radius: 3px;
		overflow: hidden;
		background: repeating-linear-gradient(135deg, var(--hatch) 0 1.5px, transparent 1.5px 5px);
	}
	.track span {
		position: absolute;
		inset-block: 0;
		min-width: 2px;
	}
	.watched {
		background: var(--track);
	}
	.online {
		background: var(--online);
	}
	.tip {
		position: absolute;
		bottom: 100%;
		transform: translateX(-50%);
		z-index: 5;
		pointer-events: none;
		padding: 3px 8px;
		border-radius: 4px;
		background: var(--ink);
		color: var(--ground);
		font-size: 0.8rem;
		white-space: nowrap;
	}
</style>
