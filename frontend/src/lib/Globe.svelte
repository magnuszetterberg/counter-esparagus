<script module lang="ts">
	export interface Spot {
		key: string;
		title: string;
		lat: number;
		lon: number;
		sentBytes: number;
		receivedBytes: number;
		devices: string[];
		active: boolean;
	}
</script>

<script lang="ts">
	import { geoDistance, geoGraticule10, geoInterpolate, geoOrthographic, geoPath } from 'd3-geo';
	import { feature, mesh } from 'topojson-client';
	import type { GeometryCollection, Topology } from 'topojson-specification';
	import atlas from 'world-atlas/countries-110m.json';
	import { bytes } from './format.ts';
	import { theme } from './theme.svelte.ts';

	let {
		spots,
		home,
		selected,
		onselect
	}: {
		spots: Spot[];
		home: { lat: number; lon: number };
		selected: string | null;
		onselect: (key: string | null) => void;
	} = $props();

	type World = Topology<{ countries: GeometryCollection; land: GeometryCollection }>;
	const shapes = (world: World) => ({
		land: feature(world, world.objects.land),
		borders: mesh(world, world.objects.countries, (a, b) => a !== b)
	});
	const MAX_ZOOM = 40;
	let map = $state.raw(shapes(atlas as unknown as World));
	let detailed = false;
	const grid = geoGraticule10();
	const RAD = Math.PI / 180;

	let width = $state(0);
	let base = $state<HTMLCanvasElement>();
	let top = $state<HTMLCanvasElement>();
	let swatches = $state<HTMLElement>();
	// svelte-ignore state_referenced_locally -- only where to start
	let center = $state({ lon: home.lon, lat: Math.min(home.lat, 35) });
	let zoom = $state(1);
	let hovered = $state<{ spot: Spot; x: number; y: number } | null>(null);
	let scheme = $state(0);
	let dragging = $state(false);

	const height = $derived(Math.min(width, 640));
	const radius = $derived((height / 2) * 0.84 * zoom);
	const largest = $derived(Math.max(1, ...spots.map((s) => s.sentBytes + s.receivedBytes)));
	/** Close up, the coarse outlines look angular, so fetch finer ones the first time they are needed. */
	$effect(() => {
		if (zoom < 2.5 || detailed) return;
		detailed = true;
		import('world-atlas/countries-50m.json').then(
			(m) => (map = shapes(m.default as unknown as World)),
			() => (detailed = false)
		);
	});
	const size = (s: Spot) => 4 + 7 * Math.sqrt((s.sentBytes + s.receivedBytes) / largest);

	const view = () =>
		geoOrthographic()
			.scale(radius)
			.translate([width / 2, height / 2])
			.rotate([-center.lon, -center.lat]);

	/** Screen position of a point at some height above the surface, or null when the globe is in front of it. */
	function project(lon: number, lat: number, above = 1) {
		const l = (lon - center.lon) * RAD,
			p = lat * RAD,
			p0 = center.lat * RAD;
		const x = Math.cos(p) * Math.sin(l);
		const y = Math.cos(p0) * Math.sin(p) - Math.sin(p0) * Math.cos(p) * Math.cos(l);
		const z = Math.sin(p0) * Math.sin(p) + Math.cos(p0) * Math.cos(p) * Math.cos(l);
		if (z < 0 && above * Math.hypot(x, y) < 1) return null;
		return { x: width / 2 + radius * above * x, y: height / 2 - radius * above * y };
	}

	const arcs = $derived(
		spots.map((spot) => {
			const from: [number, number] = [home.lon, home.lat],
				to: [number, number] = [spot.lon, spot.lat];
			const distance = geoDistance(from, to),
				along = geoInterpolate(from, to);
			const at = (t: number) => {
				const [lon, lat] = along(t);
				return { lon, lat, above: 1 + 0.12 * distance * Math.sin(Math.PI * t) };
			};
			const steps = Math.max(8, Math.ceil(distance * 24 * Math.sqrt(zoom)));
			return { spot, at, distance, points: Array.from({ length: steps + 1 }, (_, i) => at(i / steps)) };
		})
	);

	function colors() {
		void scheme;
		void theme.choice;
		return [...swatches!.children].map((c) => getComputedStyle(c).color) as [
			string,
			string,
			string,
			string,
			string,
			string
		];
	}
	function prepare(canvas: HTMLCanvasElement) {
		const ratio = devicePixelRatio || 1;
		if (canvas.width !== Math.round(width * ratio)) canvas.width = Math.round(width * ratio);
		if (canvas.height !== Math.round(height * ratio)) canvas.height = Math.round(height * ratio);
		const ctx = canvas.getContext('2d')!;
		ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
		ctx.clearRect(0, 0, width, height);
		return ctx;
	}

	$effect(() => {
		const query = matchMedia('(prefers-color-scheme: dark)');
		const onchange = () => scheme++;
		query.addEventListener('change', onchange);
		return () => query.removeEventListener('change', onchange);
	});

	$effect(() => {
		if (!base || !swatches || !width) return;
		const ctx = prepare(base),
			[sea, ground, line] = colors();
		const path = geoPath(
			view()
				.clipAngle(90)
				.clipExtent([
					[-2, -2],
					[width + 2, height + 2]
				]),
			ctx
		);
		const shape = (what: Parameters<typeof path>[0], fill: string | null, stroke: string | null, lineWidth = 1) => {
			ctx.beginPath();
			path(what);
			if (fill) {
				ctx.fillStyle = fill;
				ctx.fill();
			}
			if (stroke) {
				ctx.strokeStyle = stroke;
				ctx.lineWidth = lineWidth;
				ctx.stroke();
			}
		};
		shape({ type: 'Sphere' }, sea, null);
		ctx.globalAlpha = 0.5;
		shape(grid, null, line, 0.5);
		ctx.globalAlpha = 1;
		shape(map.land, ground, null);
		shape(map.borders, null, sea, 0.75);
		shape({ type: 'Sphere' }, null, line);
	});

	$effect(() => {
		if (!top || !swatches || !width) return;
		const [sea, , , traffic, ink, start] = colors();
		const canvas = top,
			moving = !matchMedia('(prefers-reduced-motion: reduce)').matches && arcs.some((a) => a.spot.active);
		const focus = hovered?.spot.key ?? selected;
		let frame = 0;
		const draw = (now: number) => {
			const ctx = prepare(canvas);
			ctx.lineCap = 'round';
			for (const pass of [false, true])
				for (const { spot, points, at, distance } of arcs) {
					if ((spot.key === focus) !== pass) continue;
					ctx.globalAlpha = pass ? 1 : focus ? 0.2 : 0.55;
					ctx.strokeStyle = ctx.fillStyle = traffic;
					ctx.lineWidth = pass ? 2.5 : 1.25;
					ctx.beginPath();
					let drawing = false;
					for (const p of points) {
						const s = project(p.lon, p.lat, p.above);
						if (s) {
							if (drawing) ctx.lineTo(s.x, s.y);
							else ctx.moveTo(s.x, s.y);
						}
						drawing = !!s;
					}
					ctx.stroke();
					if (moving && spot.active) {
						const p = at((now / (900 + 900 * distance)) % 1),
							s = project(p.lon, p.lat, p.above);
						if (s) {
							ctx.beginPath();
							ctx.arc(s.x, s.y, 2.5, 0, 7);
							ctx.fill();
						}
					}
					const end = project(spot.lon, spot.lat);
					if (end) {
						ctx.globalAlpha = pass || !focus ? 1 : 0.4;
						ctx.beginPath();
						ctx.arc(end.x, end.y, size(spot), 0, 7);
						ctx.fill();
						ctx.strokeStyle = pass ? ink : sea;
						ctx.lineWidth = 2;
						ctx.stroke();
					}
				}
			ctx.globalAlpha = 1;
			const h = project(home.lon, home.lat);
			if (h) {
				ctx.beginPath();
				ctx.arc(h.x, h.y, 5, 0, 7);
				ctx.fillStyle = start;
				ctx.fill();
				ctx.strokeStyle = sea;
				ctx.lineWidth = 2;
				ctx.stroke();
				ctx.font = '600 13px system-ui, sans-serif';
				ctx.lineWidth = 3;
				ctx.fillStyle = ink;
				ctx.strokeText('Home', h.x + 10, h.y - 8);
				ctx.fillText('Home', h.x + 10, h.y - 8);
			}
			if (zoom >= 2.5) {
				ctx.font = '13px system-ui, sans-serif';
				ctx.lineWidth = 3;
				ctx.fillStyle = ink;
				ctx.strokeStyle = sea;
				const taken: { x: number; y: number; w: number }[] = h ? [{ x: h.x, y: h.y - 8, w: 50 }] : [];
				// Busiest first; a name that would cover another is left out until you zoom in further.
				for (const spot of spots) {
					const end = project(spot.lon, spot.lat);
					if (!end || end.x < 0 || end.x > width || end.y < 0 || end.y > height) continue;
					const name = spot.title.split(', ')[0],
						x = end.x + size(spot) + 6,
						y = end.y + 4,
						w = ctx.measureText(name).width;
					if (taken.some((t) => Math.abs(t.y - y) < 16 && x < t.x + t.w + 6 && t.x < x + w + 6)) continue;
					taken.push({ x, y, w });
					ctx.strokeText(name, x, y);
					ctx.fillText(name, x, y);
				}
			}
			if (moving) frame = requestAnimationFrame(draw);
		};
		draw(performance.now());
		return () => cancelAnimationFrame(frame);
	});

	// Turn towards whatever was picked in the list.
	$effect(() => {
		const spot = selected ? spots.find((s) => s.key === selected) : undefined;
		if (!spot || turnedTo === selected) {
			if (!selected) turnedTo = null;
			return;
		}
		turnedTo = selected;
		const from = { ...center },
			turn = ((((spot.lon - from.lon) % 360) + 540) % 360) - 180,
			tilt = clamp(zoom > 1.5 ? spot.lat : spot.lat * 0.7) - from.lat;
		const now = project(spot.lon, spot.lat);
		if (now && now.x > 20 && now.x < width - 20 && now.y > 20 && now.y < height - 20) return;
		if (matchMedia('(prefers-reduced-motion: reduce)').matches) {
			center = { lon: from.lon + turn, lat: from.lat + tilt };
			return;
		}
		const began = performance.now();
		const step = (now: number) => {
			if (dragging) return;
			const t = Math.min(1, (now - began) / 600),
				ease = 1 - (1 - t) ** 3;
			center = { lon: from.lon + turn * ease, lat: from.lat + tilt * ease };
			if (t < 1) requestAnimationFrame(step);
		};
		requestAnimationFrame(step);
	});
	let turnedTo: string | null = null;
	const clamp = (lat: number) => Math.max(-80, Math.min(80, lat));

	const fingers = new Map<number, { x: number; y: number }>();
	let pinch = 0;
	const spread = () => {
		const [a, b] = [...fingers.values()];
		return { gap: Math.hypot(a.x - b.x, a.y - b.y), x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
	};
	let grab: { x: number; y: number; lon: number; lat: number; moved: boolean } | null = null;
	function nearest(e: PointerEvent) {
		const box = top!.getBoundingClientRect(),
			x = e.clientX - box.left,
			y = e.clientY - box.top;
		let best: typeof hovered = null,
			close = Infinity;
		for (const spot of spots) {
			const p = project(spot.lon, spot.lat);
			const d = p ? Math.hypot(p.x - x, p.y - y) - size(spot) : Infinity;
			if (d < 10 && d < close) {
				close = d;
				best = { spot, x: p!.x, y: p!.y };
			}
		}
		return best;
	}
	function down(e: PointerEvent) {
		top!.setPointerCapture(e.pointerId);
		fingers.set(e.pointerId, { x: e.clientX, y: e.clientY });
		if (fingers.size === 2) {
			grab = null;
			hovered = null;
			pinch = spread().gap;
		} else if (fingers.size === 1) grab = { x: e.clientX, y: e.clientY, ...center, moved: false };
	}
	function move(e: PointerEvent) {
		if (fingers.has(e.pointerId)) fingers.set(e.pointerId, { x: e.clientX, y: e.clientY });
		if (fingers.size === 2) {
			const { gap, x, y } = spread();
			if (pinch) zoomAt(gap / pinch, x, y);
			pinch = gap;
			return;
		}
		if (!grab) {
			if (!fingers.size) hovered = nearest(e);
			return;
		}
		const dx = e.clientX - grab.x,
			dy = e.clientY - grab.y;
		if (!grab.moved && Math.hypot(dx, dy) < 4) return;
		grab.moved = dragging = true;
		hovered = null;
		center = { lon: grab.lon - dx / radius / RAD, lat: clamp(grab.lat + dy / radius / RAD) };
	}
	function up(e: PointerEvent) {
		fingers.delete(e.pointerId);
		if (grab && !grab.moved) {
			const hit = nearest(e)?.spot.key ?? null;
			turnedTo = hit;
			onselect(hit === selected ? null : hit);
		}
		grab = null;
		dragging = false;
	}
	function cancel(e: PointerEvent) {
		fingers.delete(e.pointerId);
		grab = null;
		dragging = false;
	}
	const zoomBy = (factor: number) => {
		zoom = Math.max(1, Math.min(MAX_ZOOM, zoom * factor));
		hovered = null;
	};

	/** Zooms while keeping the same spot on Earth under the pointer. */
	function zoomAt(factor: number, clientX: number, clientY: number) {
		const box = top!.getBoundingClientRect(),
			at: [number, number] = [clientX - box.left, clientY - box.top];
		const inside = () => Math.hypot(at[0] - width / 2, at[1] - height / 2) < radius * 0.95;
		const before = inside() ? view().invert!(at) : null;
		zoomBy(factor);
		for (let i = 0; before && inside() && i < 3; i++) {
			const after = view().invert!(at)!;
			center = {
				lon: center.lon + ((before[0] - after[0] + 540) % 360) - 180,
				lat: clamp(center.lat + before[1] - after[1])
			};
		}
	}
	function wheel(e: WheelEvent) {
		const box = top!.getBoundingClientRect();
		const outside = Math.hypot(e.clientX - box.left - width / 2, e.clientY - box.top - height / 2) > radius;
		// Beside the globe, or already zoomed out all the way, the page scrolls as usual.
		if (outside || (e.deltaY > 0 && zoom <= 1)) return;
		e.preventDefault();
		const pixels = e.deltaY * (e.deltaMode === 1 ? 33 : e.deltaMode === 2 ? 400 : 1);
		zoomAt(Math.exp(-Math.max(-200, Math.min(200, pixels)) * (e.ctrlKey ? 0.01 : 0.002)), e.clientX, e.clientY);
	}
</script>

<div class="globe" bind:clientWidth={width} style:height="{height}px">
	<canvas bind:this={base} aria-hidden="true"></canvas>
	<canvas
		bind:this={top}
		class:dragging
		class:pointing={hovered}
		class:close={zoom > 1}
		onpointerdown={down}
		onpointermove={move}
		onpointerup={up}
		onpointercancel={cancel}
		onwheel={wheel}
		onpointerleave={() => (hovered = null)}
	>
		Globe with lines from home to {spots.length} places. The list has the same information.
	</canvas>
	<div class="zoom">
		<button onclick={() => zoomBy(1.5)} disabled={zoom >= MAX_ZOOM} aria-label="Zoom in">+</button>
		<button onclick={() => zoomBy(1 / 1.5)} disabled={zoom <= 1} aria-label="Zoom out">−</button>
	</div>
	{#if hovered}
		<div class="tip" class:left={hovered.x > width / 2} style:left="{hovered.x}px" style:top="{hovered.y}px">
			<strong>{hovered.spot.title}</strong>
			<span>{bytes(hovered.spot.sentBytes)} sent, {bytes(hovered.spot.receivedBytes)} received</span>
			<span class="muted">
				{hovered.spot.devices.slice(0, 3).join(', ')}{hovered.spot.devices.length > 3
					? ` and ${hovered.spot.devices.length - 3} more`
					: ''}
			</span>
		</div>
	{/if}
	<div bind:this={swatches} hidden>
		<i class="sea"></i><i class="land"></i><i class="line"></i><i class="traffic"></i><i class="ink"></i><i class="home"
		></i>
	</div>
</div>

<style>
	.globe {
		position: relative;
		width: 100%;
		overflow: hidden;
	}
	canvas {
		position: absolute;
		inset: 0;
		width: 100%;
		height: 100%;
	}
	canvas + canvas {
		cursor: grab;
		touch-action: pan-y;
	}
	canvas.close {
		touch-action: none;
	}
	canvas.pointing {
		cursor: pointer;
	}
	canvas.dragging {
		cursor: grabbing;
	}
	.zoom {
		position: absolute;
		left: 0;
		bottom: 8px;
		display: grid;
		gap: 6px;
	}
	.zoom button {
		width: 36px;
		height: 36px;
		padding: 0;
		font-size: 1.1rem;
	}
	.tip {
		position: absolute;
		z-index: 1;
		display: grid;
		max-width: 260px;
		padding: 8px 12px;
		border: 1px solid var(--line);
		border-radius: 6px;
		background: var(--panel);
		font-size: 0.87rem;
		pointer-events: none;
		transform: translate(16px, -50%);
	}
	.tip.left {
		transform: translate(calc(-100% - 16px), -50%);
	}
	.sea {
		color: var(--panel);
	}
	.land {
		color: var(--hatch);
	}
	.line {
		color: var(--line);
	}
	.traffic {
		color: var(--tip);
	}
	.ink {
		color: var(--ink);
	}
	.home {
		color: var(--accent);
	}
</style>
