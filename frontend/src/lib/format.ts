import { TIME_ZONE as timeZone } from '$app/env/public';

// The time zone is a setting, because some browsers report UTC for privacy.
const format = (options: Intl.DateTimeFormatOptions) => new Intl.DateTimeFormat(undefined, { ...options, timeZone });
const clock = format({ hour: '2-digit', minute: '2-digit' });
const seconds = format({ hour: '2-digit', minute: '2-digit', second: '2-digit' });
const dated = format({ day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
const weekday = format({ weekday: 'long', day: 'numeric', month: 'long' });
const date = format({ year: 'numeric', month: 'numeric', day: 'numeric' });
const short = format({ weekday: 'short', day: 'numeric', month: 'short' });

export const time = (t: number) => clock.format(t);
export const timeSeconds = (t: number) => seconds.format(t);
export const shortDay = (t: number) => short.format(t);
export const day = (t: number) => weekday.format(t);
export const dateTime = (t: number) =>
	date.format(t) === date.format(Date.now()) ? `today ${clock.format(t)}` : dated.format(t);

const wall = new Intl.DateTimeFormat('en-GB', {
	timeZone,
	hourCycle: 'h23',
	year: 'numeric',
	month: 'numeric',
	day: 'numeric',
	hour: 'numeric',
	minute: 'numeric',
	second: 'numeric'
});
/** How far local clocks are ahead of UTC at that moment. */
function ahead(t: number) {
	const p = Object.fromEntries(wall.formatToParts(t).map((x) => [x.type, Number(x.value)]));
	return Date.UTC(p.year!, p.month! - 1, p.day, p.hour, p.minute, p.second) - Math.floor(t / 1000) * 1000;
}
/** Start of the hour, day or other step that contains t, by the local clock. */
export function floorTime(t: number, step: number) {
	const local = Math.floor((t + ahead(t)) / step) * step;
	return local - ahead(local - ahead(t));
}
/** Local midnight at the start of a date written as 2026-12-31. */
export function midnight(day: string) {
	const t = Date.parse(`${day}T00:00:00Z`);
	return t - ahead(t - ahead(t));
}
/** The local date, written as 2026-12-31. */
export const isoDay = (t: number) => new Date(t + ahead(t)).toISOString().slice(0, 10);

export function duration(ms: number) {
	const min = Math.max(0, Math.round(ms / 60_000));
	if (min < 1) return 'under a minute';
	if (min < 60) return `${min} min`;
	if (min < 1440) return `${Math.floor(min / 60)} h ${min % 60} min`;
	return `${Math.floor(min / 1440)} d ${Math.floor((min % 1440) / 60)} h`;
}

export function bytes(n: number) {
	const units = ['B', 'kB', 'MB', 'GB'];
	let i = 0;
	while (n >= 1000 && i < units.length - 1) {
		n /= 1000;
		i++;
	}
	return `${i && n < 10 ? n.toFixed(1) : Math.round(n)} ${units[i]}`;
}

export const capital = (s: string) => (s === 'tv' ? 'TV' : s.charAt(0).toUpperCase() + s.slice(1));

/** "Google" + "Google Nest Mini" should not say Google twice. */
export function makeModel(make: string | null, model: string | null) {
	if (make && model?.toLowerCase().startsWith(make.toLowerCase())) return model;
	return [make, model].filter(Boolean).join(' ');
}

/** What to call a device that has no name of its own. */
export const displayName = (d: { name: string | null; type: string | null }) =>
	d.name ?? (d.type ? `Unnamed ${d.type === 'tv' ? 'TV' : d.type}` : 'Unnamed device');
export const ipOrder = (ip: string | null) =>
	(ip ?? '999.0.0.0').split('.').reduce((n, part) => n * 256 + Number(part), 0);
