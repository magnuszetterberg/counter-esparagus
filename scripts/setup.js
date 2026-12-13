// Creates .env with fresh random tokens. Never overwrites an existing one.
import { randomBytes } from 'node:crypto';
import { existsSync, writeFileSync } from 'node:fs';

const file = new URL('../.env', import.meta.url);
if (existsSync(file)) {
	console.log('.env already exists, leaving it alone.');
	process.exit(0);
}
const token = () => randomBytes(32).toString('hex');
writeFileSync(
	file,
	`# Frontend (SvelteKit). It has no login, so keep it on localhost unless you put one in front.
HOST=127.0.0.1
PORT=5173
ORIGIN=http://localhost:5173

# Time zone to show times in, and where the lines on the globe start. City level is precise enough.
TIME_ZONE=${Intl.DateTimeFormat().resolvedOptions().timeZone}
HOME_LATITUDE=
HOME_LONGITUDE=

# Backend API. Use BACKEND_HOST=0.0.0.0 only if you run workers on other machines.
BACKEND_HOST=127.0.0.1
BACKEND_PORT=4000
BACKEND_URL=http://127.0.0.1:4000
DB_PATH=data/network.db

# UI_TOKEN: frontend server -> backend. WORKER_TOKEN: workers -> backend.
# READ_TOKEN: for your own programs, which can only read with it. Leave it empty to turn it off. See docs/api.md.
UI_TOKEN=${token()}
WORKER_TOKEN=${token()}
READ_TOKEN=${token()}

# A device counts as offline after this many seconds without an answer.
OFFLINE_AFTER=300
`,
	{ mode: 0o600 }
);
console.log('Created .env with new tokens.');
