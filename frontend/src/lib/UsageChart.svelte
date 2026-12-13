<script lang="ts">
	import { bytes } from './format.ts';

	let {
		columns,
		labels,
		highlight,
		recordedFrom,
		picked,
		onpick
	}: {
		/** `part` is the share of the highlighted device. */
		columns: { title: string; total: number; part: number; top: { name: string; value: number }[]; unknown: boolean }[];
		labels: { at: number; text: string }[];
		highlight: string | null;
		/** Position of the first column that has data, if recording began within the chart. */
		recordedFrom: number;
		picked: number | null;
		onpick: (i: number | null) => void;
	} = $props();

	const HEIGHT = 220,
		LEFT = 64,
		TOP = 10,
		BOTTOM = 26;
	let width = $state(0);
	let hover = $state<number | null>(null);

	const step = $derived(Math.max(0, width - LEFT) / Math.max(1, columns.length));
	const bar = $derived(Math.max(1, Math.min(32, step - 2)));
	const largest = $derived(Math.max(0, ...columns.map((c) => c.total)));
	const ticks = $derived.by(() => {
		if (!largest) return [0];
		const rough = largest / 3,
			power = 10 ** Math.floor(Math.log10(rough));
		const size = [1, 2, 5, 10].map((n) => n * power).find((n) => n >= rough)!;
		return Array.from({ length: Math.ceil(largest / size) + 1 }, (_, i) => i * size);
	});
	/** As many labels as fit without touching. */
	const fitting = $derived.by(() => {
		const every = Math.ceil(labels.length / Math.max(1, Math.floor((width - LEFT) / 90)));
		return labels.filter((_, i) => i % every === 0);
	});
	const plot = HEIGHT - TOP - BOTTOM;
	const y = (v: number) => TOP + plot - (v / (ticks.at(-1) || 1)) * plot;
	const x = (i: number) => LEFT + i * step + (step - bar) / 2;
	/** A column from one value up to another, optionally with a rounded top. */
	function shape(i: number, from: number, to: number, round: boolean) {
		const left = x(i),
			right = left + bar,
			bottom = y(from),
			top = Math.min(y(to), bottom - 1.5);
		const r = round ? Math.min(4, bar / 2, bottom - top) : 0;
		return `M${left},${bottom}V${top + r}Q${left},${top} ${left + r},${top}H${right - r}Q${right},${top} ${right},${top + r}V${bottom}Z`;
	}
</script>

<div class="chart" bind:clientWidth={width} style:height="{HEIGHT}px">
	{#if width}
		<svg {width} height={HEIGHT} aria-hidden="true">
			<defs>
				<pattern id="unrecorded" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
					<line y2="6" stroke="var(--hatch)" stroke-width="2" />
				</pattern>
			</defs>
			{#if recordedFrom > 0}<rect
					x={LEFT}
					y={TOP}
					width={recordedFrom * step}
					height={plot}
					fill="url(#unrecorded)"
					opacity="0.6"
				/>{/if}
			{#each ticks as t (t)}
				<line x1={LEFT} x2={width} y1={y(t)} y2={y(t)} class="grid" />
				<text x={LEFT - 10} y={y(t) + 4} text-anchor="end">{t ? bytes(t) : '0'}</text>
			{/each}
			{#each columns as c, i (i)}
				<g opacity={picked !== null && picked !== i ? 0.35 : 1}>
					{#if highlight}
						{#if c.total > c.part}<path d={shape(i, c.part, c.total, true)} class="rest" />{/if}
						{#if c.part}<path d={shape(i, 0, c.part, c.total <= c.part)} class="part" />{/if}
					{:else if c.total}<path d={shape(i, 0, c.total, true)} class="part" />{/if}
				</g>
			{/each}
			{#each fitting as l (l.at)}<text
					x={Math.min(x(l.at) + bar / 2, width - l.text.length * 3.5)}
					y={HEIGHT - 8}
					text-anchor="middle"
				>
					{l.text}
				</text>{/each}
		</svg>
		{#each columns as c, i (i)}
			<button
				style:left="{LEFT + i * step}px"
				style:width="{step}px"
				aria-pressed={picked === i}
				aria-label="{c.title}: {c.unknown ? 'not recorded' : bytes(c.total)}"
				onpointerenter={() => (hover = i)}
				onpointerleave={() => (hover = null)}
				onfocus={() => (hover = i)}
				onblur={() => (hover = null)}
				onclick={() => onpick(picked === i ? null : i)}
			></button>
		{/each}
		{#if hover !== null && columns[hover]}
			{@const c = columns[hover]!}
			<div class="tip" class:left={x(hover) > width / 2} style:left="{x(hover) + (x(hover) > width / 2 ? 0 : bar)}px">
				<span class="muted">{c.title}</span>
				{#if c.unknown}<strong>Not recorded</strong>{:else}
					<strong>{bytes(c.total)}</strong>
					{#if highlight}<span>{highlight} <b>{bytes(c.part)}</b></span>{:else}{#each c.top as t (t.name)}<span>
								{t.name} <b>{bytes(t.value)}</b>
							</span>{/each}{/if}
				{/if}
			</div>
		{/if}
	{/if}
</div>

<style>
	.chart {
		position: relative;
		width: 100%;
	}
	svg {
		position: absolute;
		inset: 0;
	}
	text {
		font-size: 12px;
		fill: var(--muted);
		font-variant-numeric: tabular-nums;
	}
	.grid {
		stroke: var(--line);
		stroke-width: 1;
	}
	.part {
		fill: var(--tip);
	}
	.rest {
		fill: var(--hatch);
		stroke: var(--ground);
		stroke-width: 1;
	}
	button {
		position: absolute;
		top: 10px;
		bottom: 26px;
		padding: 0;
		border: 0;
		border-radius: 0;
		background: none;
	}
	button:hover {
		background: color-mix(in srgb, var(--ink) 6%, transparent);
	}
	.tip {
		position: absolute;
		top: 14px;
		z-index: 5;
		display: grid;
		max-width: 280px;
		margin-left: 10px;
		padding: 8px 12px;
		border: 1px solid var(--line);
		border-radius: 6px;
		background: var(--panel);
		font-size: 0.87rem;
		pointer-events: none;
	}
	.tip.left {
		margin-left: -10px;
		transform: translateX(-100%);
	}
	.tip span {
		display: flex;
		gap: 16px;
		justify-content: space-between;
	}
	.tip b {
		font-variant-numeric: tabular-nums;
		white-space: nowrap;
	}
</style>
