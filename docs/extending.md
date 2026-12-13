# Extending the app

There is no plugin system that loads other people's code, on purpose: such code could reach everything the app knows
about your network. Instead, separate programs can use the API, and the rules inside the app are made to be added to.

| You want to | Do this | Change the app? |
|---|---|---|
| send in devices, names, facts, connections or alerts | [a feed](#a-feed) | no |
| use the data elsewhere | [a program that reads the API](#a-program-that-reads) | no |
| recognise another kind of device | [an identification rule](#an-identification-rule) | one line |
| be warned about something else | [an alert rule](#an-alert-rule) | a few lines |
| have the worker do something new | [a job type](#a-job-type) | in three places |

## A feed

Copy [`examples/lease-names.js`](../examples/lease-names.js), or write the same in another language. The example reads the
lease list of a DHCP server and sends in the names. [api.md](api.md#writing-a-worker) describes everything you can report.

Facts and alerts of a new `kind` need no changes in the app. A fact is shown under its kind, such as `battery_level`. For a
nicer name, add it to `KINDS` in `frontend/src/routes/devices/[mac]/+page.svelte`.

## A program that reads

Use `READ_TOKEN` from `.env` and the [addresses under `/api`](api.md#reading-and-changing-data). To react to changes, follow
`GET /api/events` and fetch what it says has changed.

## An identification rule

`RULES` in [`backend/src/identify.ts`](../backend/src/identify.ts) turns facts into a type of device:

```ts
r(NAME, /thermostat/i, 'thermostat', 70, 'Its name suggests a thermostat'),
```

In order: the kind of fact, what it must look like, the type, the points, the reason people get to see, and optionally the
make. The type with the most points wins. From 15 points the app makes a guess, from 45 it calls the type likely, and from 80 it is
sure. Give few points to weak signs, such as the maker of the network chip. New rules apply to a device the next time
something is reported about it.

Add a case to `backend/test/identify.test.ts`, with made-up names and addresses.

## An alert rule

Where the rule goes depends on what it needs to know:

- **Who talks to whom, and how much:** `run()` in [`backend/src/watch.ts`](../backend/src/watch.ts), which goes through the
  latest connections once a minute.
- **What is said, or how devices on the network behave towards each other:** `Detector` in
  [`worker/counter_worker/detect.py`](../worker/counter_worker/detect.py), which looks at each packet the worker captures.

For example, in `run()`, after the line that starts with `const appliances`:

```ts
for (const group of groupBy(appliances.filter((c) => c.port === 6881), (c) => c.mac)) {
	raised += raise(group, {
		kind: 'file_sharing',
		key: 'bittorrent',
		severity: 'medium',
		port: 6881,
		summary: 'Shares files',
		detail: `It contacted ${some(unique(group.map((c) => c.peer)))}. An appliance has no reason to do that.`
	});
}
```

`key` tells repeats of the same thing apart from new ones: the same device, kind and key is one alert. In `detail`, give the
reason and the innocent explanation. An alert that is often wrong teaches people to ignore the page.

Add a case to `backend/test/watch.test.ts` or `worker/tests/test_detect.py`, including one that should *not* raise it.

## A job type

As an example, a job that turns on a computer that supports Wake-on-LAN.

1. **Name it.** Add `'wake'` to `JobType` in `backend/src/types.ts`, and to `type` of `Job` in `frontend/src/lib/api.ts`.

2. **Check requests for it**, in `parseJob` in `backend/src/validate.ts`. Only pass on what you have checked:

   ```ts
   if (b.type === 'wake') {
   	if (!isMac(p.target)) throw new BadRequest('Invalid device address');
   	return { type: 'wake', params: { iface: iface.name, target: p.target } };
   }
   ```

3. **Do it**, in `worker/counter_worker/jobs.py`, and add `"wake": Wake` to `JOBS` at the end of that file:

   ```python
   class Wake(Job):
       """Turns on a computer that supports Wake-on-LAN."""

       def run(self):
           mac = bytes.fromhex(self.params["target"].replace(":", ""))
           with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
               s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
               s.sendto(b"\xff" * 6 + mac * 16, (str(self.iface.network.broadcast_address), 9))
           self.out.progress("Sent the wake-up signal")
   ```

   A job that takes a while must end when `self.stop` is set. `self.out` sends in what it finds: `seen`, `fact`, `flow`,
   `finding` and so on.

4. **Give it a name on the Workers page**, in `TYPE` in `frontend/src/routes/workers/+page.svelte`.

Restart the worker with `npm run worker`. The job can now be started through the API, and a button does the same:

```ts
await api(`workers/${worker}/jobs`, 'POST', { type: 'wake', params: { iface, target: mac } });
```

## Before you send a change

Run `npm run format`, `npm run check` and `npm test`. The checks point out most places that a new type still misses. Keep
real names, addresses and captures of your own network out of tests and examples.

If you change the API, describe it in [api.md](api.md). Adding fields and addresses is fine. If existing programs would stop
working, raise `API_VERSION` in `backend/src/validate.ts` and `worker/counter_worker/__init__.py`.
