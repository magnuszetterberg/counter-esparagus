import { existsSync } from 'node:fs';
import { join } from 'node:path';
import * as maxmind from 'maxmind';
import type { AsnResponse, CityResponse, Reader } from 'maxmind';

export interface Place {
	lat: number;
	lon: number;
	city: string | null;
	country: string | null;
}
export interface Geo {
	ready(): Promise<boolean>;
	/** Where an address is registered, which for large services needn't be where the server stands. */
	place(ip: string): Place | null;
	/** The company whose network the address belongs to. */
	owner(ip: string): string | null;
}

/** Looks addresses up in the files that "npm run geo" downloads, so nobody else learns which ones are looked up. */
export function openGeo(dir: string): Geo {
	let city: Reader<CityResponse> | undefined;
	let asn: Reader<AsnResponse> | undefined;
	let opening: Promise<void> | undefined;
	const files = { city: join(dir, 'city.mmdb'), asn: join(dir, 'asn.mmdb') };
	/** Everything else keeps working without locations, so a damaged file is only reported. */
	const open = async () => {
		try {
			city = await maxmind.open<CityResponse>(files.city);
			asn = await maxmind.open<AsnResponse>(files.asn);
		} catch (e) {
			console.error(`Could not read the location database, run "npm run geo" again: ${(e as Error).message}`);
		}
	};
	return {
		async ready() {
			if (!opening && existsSync(files.city) && existsSync(files.asn)) opening = open();
			await opening;
			return !!city;
		},
		place(ip) {
			const found = city?.get(ip);
			if (!found?.location || (!found.location.latitude && !found.location.longitude)) return null;
			return {
				lat: found.location.latitude,
				lon: found.location.longitude,
				// Without the district: "Amsterdam (Amsterdam-Centrum)"
				city: found.city?.names.en.replace(/ \(.*\)$/, '') ?? null,
				country: found.country?.names.en ?? null
			};
		},
		owner: (ip) => asn?.get(ip)?.autonomous_system_organization ?? null
	};
}
