import { defineEnvVars } from '@sveltejs/kit/env';

const required = (value: string | undefined) => {
	if (!value) throw new Error('is not set. Run "npm run setup" in the project root.');
	return value;
};

const timeZone = (value: string | undefined) => {
	if (!value) return undefined;
	try {
		new Intl.DateTimeFormat('en', { timeZone: value });
	} catch {
		throw new Error('must be a time zone such as Europe/Stockholm');
	}
	return value;
};

/** A position in degrees, with a fallback for when it isn't set. */
const degrees = (limit: number, fallback: number) => (value: string | undefined) => {
	if (!value) return fallback;
	const number = Number(value);
	if (!(Math.abs(number) <= limit)) throw new Error(`must be a number from -${limit} to ${limit}`);
	return number;
};

export const variables = defineEnvVars({
	BACKEND_URL: { schema: required, description: 'Where the backend API runs' },
	UI_TOKEN: { schema: required, description: 'Lets this server call the backend. Never sent to the browser.' },
	TIME_ZONE: {
		public: true,
		schema: timeZone,
		description: 'Time zone to show times in. Without it, the one of the browser.'
	},
	// Greenwich, unless you say where you are
	HOME_LATITUDE: { public: true, schema: degrees(90, 51.48), description: 'Where the lines on the globe start' },
	HOME_LONGITUDE: { public: true, schema: degrees(180, 0), description: 'Where the lines on the globe start' }
});
