import { api, isActive, type DeviceList, type Finding, type Job, type Packet, type Worker } from './api.ts';

const MAX_PACKETS = 400;

/** Shared state, kept current by the backend's event stream. */
class Live {
	list = $state.raw<DeviceList | null>(null);
	findings = $state.raw<Finding[]>([]);
	workers = $state.raw<Worker[]>([]);
	jobs = $state.raw<Job[]>([]);
	packets = $state.raw<Packet[]>([]);
	/** Goes up whenever device data changed; pages with their own data reload on it. */
	revision = $state(0);
	error = $state<string | null>(null);
	loaded = $state(false);
	now = $state(Date.now());

	alerts = $derived(this.findings.filter((f) => !f.dismissed && f.severity !== 'low').length);
	activeJobs = $derived(this.jobs.filter(isActive));
	onlineWorkers = $derived(this.workers.filter((w) => w.online));

	async refresh(topic: 'devices' | 'jobs' | 'workers' | 'all') {
		try {
			if (topic === 'devices' || topic === 'all') {
				[this.list, this.findings] = await Promise.all([api<DeviceList>('devices'), api<Finding[]>('findings')]);
				this.revision++;
			}
			if (topic !== 'devices') {
				const data = await api<{ workers: Worker[]; jobs: Job[] }>('workers');
				this.workers = data.workers;
				this.jobs = data.jobs;
			}
			this.error = null;
			this.loaded = true;
		} catch (e) {
			this.error = (e as Error).message;
		}
	}

	/**
	 * Follows the event stream while the page is visible. Browsers allow only six connections to one site, so
	 * streams of other tabs, and of earlier pages kept for the back button, would block everything else.
	 */
	connect() {
		let source: EventSource | undefined;
		const open = () => {
			this.refresh('all');
			api<Packet[]>('packets').then(
				(p) => (this.packets = p),
				() => {}
			);
			source = new EventSource('/api/events');
			let first = true;
			source.addEventListener('hello', () => {
				if (!first) this.refresh('all');
				first = false;
			});
			source.addEventListener('changed', (e) => this.refresh(JSON.parse(e.data)));
			source.addEventListener('packets', (e) => {
				this.packets = [...this.packets, ...JSON.parse(e.data)].slice(-MAX_PACKETS);
			});
		};
		const close = () => {
			source?.close();
			source = undefined;
		};
		const follow = () => {
			if (document.hidden) close();
			else if (!source) open();
		};
		const timer = setInterval(() => {
			this.now = Date.now();
			// After a 502 the browser gives up on the stream for good, so start over.
			if (source?.readyState === EventSource.CLOSED) {
				close();
				open();
			} else if (source && this.error) this.refresh('all');
		}, 5000);
		document.addEventListener('visibilitychange', follow);
		follow();
		return () => {
			document.removeEventListener('visibilitychange', follow);
			clearInterval(timer);
			close();
		};
	}
}

export const live = new Live();
