<script lang="ts">
	let { data, size }: { data: string; size?: number } = $props();

	const raw = $derived(Uint8Array.from(atob(data), (c) => c.charCodeAt(0)));
	const printable = (b: number) => b >= 32 && b < 127;
	const mostlyText = $derived(
		raw.filter((b) => printable(b) || b === 10 || b === 13 || b === 9).length >= raw.length * 0.85
	);
	let chosen = $state<'text' | 'hex' | null>(null);
	const mode = $derived(chosen ?? (mostlyText ? 'text' : 'hex'));

	// Control and direction-changing characters are made visible, so content can't disguise itself.
	const text = $derived(
		new TextDecoder()
			.decode(raw)
			.replaceAll('\r\n', '\n')
			.replace(/[^\P{C}\n\t]/gu, '·')
	);
	const hex = $derived.by(() => {
		const lines = [];
		for (let i = 0; i < raw.length; i += 16) {
			const row = [...raw.slice(i, i + 16)];
			lines.push(
				`${i.toString(16).padStart(4, '0')}  ${row
					.map((b) => b.toString(16).padStart(2, '0'))
					.join(' ')
					.padEnd(47)}  ${row.map((b) => (printable(b) ? String.fromCharCode(b) : '.')).join('')}`
			);
		}
		return lines.join('\n');
	});
</script>

<div class="view">
	<div class="row">
		<button aria-pressed={mode === 'text'} onclick={() => (chosen = 'text')}>Text</button>
		<button aria-pressed={mode === 'hex'} onclick={() => (chosen = 'hex')}>Hex</button>
		<span class="muted">
			{size && size > raw.length ? `First ${raw.length} of ${size} bytes` : `${raw.length} bytes`}
		</span>
	</div>
	<pre class:hex={mode === 'hex'}>{mode === 'text' ? text : hex}</pre>
</div>

<style>
	.view {
		display: grid;
		gap: 8px;
		margin: 8px 0;
	}
	button {
		padding: 3px 10px;
		font-size: 0.87rem;
	}
	button[aria-pressed='true'] {
		border-color: var(--tip);
		background: var(--tip-soft);
	}
	pre {
		margin: 0;
		padding: 12px;
		max-height: 340px;
		overflow: auto;
		border: 1px solid var(--line);
		border-radius: 6px;
		background: var(--panel);
		font: 0.82rem/1.5 var(--mono);
		white-space: pre-wrap;
		overflow-wrap: anywhere;
	}
	.hex {
		white-space: pre;
		overflow-wrap: normal;
	}
</style>
