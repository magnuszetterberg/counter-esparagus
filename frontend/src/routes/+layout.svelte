<script lang="ts">
	import '../app.css';
	import { page } from '$app/state';
	import favicon from '#lib/assets/favicon.svg';
	import { live } from '#lib/live.svelte.ts';
	import { theme, type Choice } from '#lib/theme.svelte.ts';
	import type { LayoutProps } from './$types';

	let { children }: LayoutProps = $props();
	$effect(() => live.connect());
	$effect(() => theme.restore());

	const links = [
		['/', 'Devices'],
		['/globe', 'Globe'],
		['/usage', 'Data use'],
		['/alerts', 'Alerts'],
		['/history', 'History'],
		['/live', 'Live traffic'],
		['/workers', 'Workers']
	] as const;
	const current = (href: string) =>
		href === '/' ? page.url.pathname === '/' || page.url.pathname.startsWith('/devices') : page.url.pathname === href;
</script>

<svelte:head><link rel="icon" href={favicon} /></svelte:head>

<header>
	<a class="brand" href="/"><img src={favicon} alt="" width="22" height="22" />Counter-Esparagus</a>
	<nav>
		{#each links as [href, text] (href)}
			<a {href} aria-current={current(href) ? 'page' : undefined}>
				{text}{#if href === '/alerts' && live.alerts}<span class="tag">{live.alerts}</span>{/if}
			</a>
		{/each}
	</nav>
	<select
		class="theme"
		aria-label="Theme"
		value={theme.choice}
		onchange={(e) => theme.choose(e.currentTarget.value as Choice)}
	>
		<option value="auto">Automatic theme</option>
		<option value="light">Light theme</option>
		<option value="dark">Dark theme</option>
	</select>
</header>
{#if live.error}
	<p class="notice" role="alert">{live.error}. Retrying; what you see may be out of date.</p>
{:else if live.loaded && !live.onlineWorkers.some((w) => w.interfaces.length)}
	<p class="notice" role="status">
		No worker is connected, so nothing is being watched. Start one with <code>npm run worker</code>.
	</p>
{/if}
<main>{@render children()}</main>

<style>
	header {
		display: flex;
		flex-wrap: wrap;
		gap: 4px 32px;
		align-items: center;
		padding: 0 clamp(16px, 4vw, 48px);
		border-bottom: 1px solid var(--line);
	}
	.brand {
		display: flex;
		gap: 8px;
		align-items: center;
		font-weight: 700;
		color: var(--ink);
		text-decoration: none;
		padding: 12px 0;
	}
	nav {
		display: flex;
		gap: 20px;
		overflow-x: auto;
	}
	nav a {
		padding: 12px 0;
		color: var(--muted);
		text-decoration: none;
		white-space: nowrap;
		border-bottom: 2px solid transparent;
	}
	.theme {
		margin-left: auto;
		padding: 4px 8px;
		font-size: 0.87rem;
		color: var(--muted);
	}
	nav .tag {
		margin-left: 6px;
	}
	nav a:hover {
		color: var(--ink);
	}
	nav a[aria-current] {
		color: var(--ink);
		border-color: var(--tip);
	}
	.notice {
		max-width: none;
		padding: 10px clamp(16px, 4vw, 48px);
		background: var(--tip-soft);
	}
	main {
		max-width: 1320px;
		margin: 0 auto;
		padding: 28px clamp(16px, 4vw, 48px) 64px;
	}
	/* Too narrow for one line: the links get their own, below the name and the theme. */
	@media (max-width: 900px) {
		nav {
			order: 1;
			width: 100%;
		}
	}
</style>
