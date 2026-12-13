import { BACKEND_URL, UI_TOKEN } from '$app/env/private';
import type { RequestHandler } from './$types';

/** Passes API calls on to the backend, adding the token so the browser never sees it. */
const forward: RequestHandler = async ({ request, params, url }) => {
	const headers = new Headers({ authorization: `Bearer ${UI_TOKEN}` });
	const type = request.headers.get('content-type');
	if (type) headers.set('content-type', type);
	const path = params.path.split('/').map(encodeURIComponent).join('/');
	try {
		const response = await fetch(`${BACKEND_URL}/api/${path}${url.search}`, {
			method: request.method,
			headers,
			body: request.method === 'GET' ? undefined : await request.text(),
			signal: request.signal
		});
		return new Response(response.body, {
			status: response.status,
			headers: {
				'content-type': response.headers.get('content-type') ?? 'application/json',
				'cache-control': 'no-store'
			}
		});
	} catch {
		return Response.json({ error: 'The backend is not running' }, { status: 502 });
	}
};

export const GET = forward;
export const POST = forward;
export const PUT = forward;
export const PATCH = forward;
export const DELETE = forward;
