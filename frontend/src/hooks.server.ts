import type { Handle } from '@sveltejs/kit/hooks';

const LOCAL = new Set(['localhost', '127.0.0.1', '[::1]']);

/**
 * There is no login, so only answer to local names. Otherwise a website could point
 * its own domain at 127.0.0.1 and read the device list through the visitor's browser.
 */
export const handle: Handle = ({ event, resolve }) => {
	const host = (event.request.headers.get('host') ?? '').replace(/:\d+$/, '');
	if (!LOCAL.has(host)) return new Response('Open this page via localhost.', { status: 403 });
	return resolve(event);
};
