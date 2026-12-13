<script lang="ts">
	let { status }: { status: 'online' | 'offline' | 'unknown' } = $props();
	const text = { online: 'Online', offline: 'Offline', unknown: 'Unknown' };
</script>

<span class="status {status}"><i></i>{text[status]}</span>

<style>
	.status {
		display: inline-flex;
		align-items: center;
		gap: 7px;
		white-space: nowrap;
	}
	i {
		width: 9px;
		height: 9px;
		border-radius: 50%;
		border: 2px solid var(--muted);
	}
	.online i {
		background: var(--online);
		border-color: var(--online);
	}
	.unknown i {
		border-style: dotted;
	}
	.offline,
	.unknown {
		color: var(--muted);
	}
</style>
