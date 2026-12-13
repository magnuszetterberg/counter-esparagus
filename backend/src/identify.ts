/**
 * Works out what a device is from the facts collected about it.
 * Every matching rule adds weight to one device type and keeps a readable reason,
 * so the UI can always show why a guess was made.
 */
export interface Identity {
	type: string | null;
	make: string | null;
	model: string | null;
	confidence: 'high' | 'medium' | 'low' | null;
	reasons: string[];
}

interface Rule {
	kind: RegExp;
	value: RegExp;
	type: string;
	weight: number;
	make?: string;
	why: string;
}

const NAME = /^(hostname|mdns_name|upnp_name)$/;
const MODEL = /^(mdns_model|upnp_model)$/;
const SERVICE = /^mdns_service$/;
const DNS = /^(dns_query|tls_sni)$/;
const PORT = /^tcp_port$/;
const VENDOR = /^vendor$/;

const r = (kind: RegExp, value: RegExp, type: string, weight: number, why: string, make?: string): Rule => ({
	kind,
	value,
	type,
	weight,
	why,
	make
});

const RULES: Rule[] = [
	r(/^role$/, /^gateway$/, 'router', 90, 'It is the default gateway of this network'),
	r(/^role$/, /^worker$/, 'computer', 90, 'A Counter-Esparagus worker runs on it'),

	// Vendor of the network chip, from the MAC address
	r(VENDOR, /ecovacs/i, 'robot vacuum', 85, 'MAC address belongs to Ecovacs', 'Ecovacs'),
	r(VENDOR, /roborock/i, 'robot vacuum', 85, 'MAC address belongs to Roborock', 'Roborock'),
	r(VENDOR, /irobot/i, 'robot vacuum', 85, 'MAC address belongs to iRobot', 'iRobot'),
	r(VENDOR, /dreame/i, 'robot vacuum', 75, 'MAC address belongs to Dreame', 'Dreame'),
	r(VENDOR, /ubiquiti/i, 'network gear', 60, 'MAC address belongs to Ubiquiti', 'Ubiquiti'),
	r(
		VENDOR,
		/tp-link|netgear|mikrotik|zyxel|d-link|ruckus|aruba/i,
		'network gear',
		35,
		'MAC address belongs to a network equipment maker'
	),
	r(VENDOR, /crow electronic/i, 'alarm system', 70, 'MAC address belongs to alarm maker Crow', 'Crow'),
	r(VENDOR, /ikea/i, 'smart home hub', 40, 'MAC address belongs to IKEA', 'IKEA'),
	r(
		VENDOR,
		/signify|philips lighting/i,
		'smart home hub',
		55,
		'MAC address belongs to Philips Hue maker Signify',
		'Philips Hue'
	),
	r(VENDOR, /sonos/i, 'speaker', 85, 'MAC address belongs to Sonos', 'Sonos'),
	r(VENDOR, /nintendo/i, 'game console', 85, 'MAC address belongs to Nintendo', 'Nintendo'),
	r(VENDOR, /sony interactive/i, 'game console', 85, 'MAC address belongs to Sony Interactive', 'Sony'),
	r(VENDOR, /hikvision|dahua|reolink|axis comm|arlo/i, 'camera', 75, 'MAC address belongs to a camera maker'),
	r(VENDOR, /synology|qnap/i, 'storage', 75, 'MAC address belongs to a NAS maker'),
	r(VENDOR, /raspberry/i, 'computer', 50, 'MAC address belongs to Raspberry Pi', 'Raspberry Pi'),
	r(VENDOR, /brother|canon|seiko epson|lexmark|kyocera/i, 'printer', 50, 'MAC address belongs to a printer maker'),
	r(
		VENDOR,
		/espressif|tuya|fn-link|shelly|allterco|ampak|bouffalo/i,
		'smart appliance',
		30,
		'Its Wi-Fi chip is a type used in smart appliances'
	),
	r(VENDOR, /google/i, 'speaker', 10, 'MAC address belongs to Google', 'Google'),
	r(VENDOR, /samsung/i, 'tv', 5, 'MAC address belongs to Samsung', 'Samsung'),
	r(VENDOR, /^apple/i, 'computer', 5, 'MAC address belongs to Apple', 'Apple'),

	// Names the device uses for itself
	r(NAME, /deebot|ecovacs/i, 'robot vacuum', 80, 'Its name mentions Ecovacs or Deebot', 'Ecovacs'),
	r(NAME, /roborock/i, 'robot vacuum', 80, 'Its name mentions Roborock', 'Roborock'),
	r(NAME, /roomba|irobot/i, 'robot vacuum', 80, 'Its name mentions Roomba', 'iRobot'),
	r(NAME, /vacuum|dreame|narwal/i, 'robot vacuum', 70, 'Its name suggests a robot vacuum'),
	r(NAME, /galaxy|\bs2\d\b/i, 'phone', 65, 'Its name looks like a Samsung phone', 'Samsung'),
	r(NAME, /iphone/i, 'phone', 80, 'Its name says iPhone', 'Apple'),
	r(NAME, /pixel-?\s?\d/i, 'phone', 70, 'Its name looks like a Google Pixel', 'Google'),
	r(NAME, /ipad|tablet|\btab\b/i, 'tablet', 75, 'Its name suggests a tablet'),
	r(NAME, /macbook|laptop|desktop|thinkpad|alienware|\bpc\b/i, 'computer', 65, 'Its name suggests a computer'),
	r(NAME, /\bps[45]\b|playstation/i, 'game console', 85, 'Its name says PlayStation', 'Sony'),
	r(NAME, /xbox/i, 'game console', 85, 'Its name says Xbox', 'Microsoft'),
	r(NAME, /nest-?\s?(mini|audio)|google-?\s?home|homepod/i, 'speaker', 75, 'Its name is a smart speaker'),
	r(NAME, /^alarm/i, 'alarm system', 35, 'Its name suggests an alarm system'),
	r(NAME, /tl-sg|switch-?\d/i, 'network gear', 60, 'Its name is a network switch model'),
	r(NAME, /unifi/i, 'network gear', 30, 'Its name says UniFi', 'Ubiquiti'),
	r(NAME, /printer|laserjet|officejet/i, 'printer', 70, 'Its name suggests a printer'),
	r(NAME, /camera|doorbell/i, 'camera', 60, 'Its name suggests a camera'),
	r(NAME, /the frame|\btv\b|bravia/i, 'tv', 60, 'Its name suggests a TV'),

	r(MODEL, /deebot/i, 'robot vacuum', 90, 'It reports a Deebot model', 'Ecovacs'),
	r(MODEL, /nest mini|nest audio|google home|homepod/i, 'speaker', 85, 'It reports a smart speaker model'),
	r(MODEL, /chromecast|\btv\b|LS03|bravia|QE\d\d|UE\d\d/i, 'tv', 70, 'It reports a TV model'),
	r(MODEL, /dirigera|hue bridge/i, 'smart home hub', 80, 'It reports a smart home hub model'),

	// Services it offers
	r(SERVICE, /^_ihs[ph]\./, 'smart home hub', 60, 'It runs the IKEA smart home service', 'IKEA'),
	r(SERVICE, /^_hue\./, 'smart home hub', 80, 'It runs the Hue bridge service', 'Philips Hue'),
	r(SERVICE, /^_meshcop\./, 'smart home hub', 15, 'It is a Thread border router'),
	r(SERVICE, /^_(ipp|ipps|printer|pdl-datastream)\./, 'printer', 80, 'It offers printing'),
	r(SERVICE, /^_androidtvremote2?\./, 'tv', 75, 'It offers Android TV remote control'),
	r(SERVICE, /^_smartthings\./, 'tv', 30, 'It offers Samsung SmartThings', 'Samsung'),
	r(SERVICE, /^_airplay\./, 'tv', 15, 'It offers AirPlay'),
	r(SERVICE, /^_googlezone\./, 'speaker', 20, 'It joins Google speaker groups'),
	r(SERVICE, /^_apple-mobdev2\./, 'phone', 50, 'It offers Apple device sync', 'Apple'),
	r(SERVICE, /^_workstation\./, 'computer', 40, 'It announces itself as a workstation'),
	r(SERVICE, /^_(smb|sftp-ssh|rfb)\./, 'computer', 25, 'It offers file or screen sharing'),
	r(/^ssdp_/, /InternetGatewayDevice/i, 'router', 60, 'It offers UPnP gateway control'),
	r(/^ssdp_/, /SEC_HHP|samsung.*tv|roku|dial-multiscreen/i, 'tv', 40, 'It answers as a TV over UPnP'),

	// Open ports
	r(PORT, /^(9100|631|515)$/, 'printer', 40, 'A printing port is open'),
	r(PORT, /^554$/, 'camera', 45, 'A video streaming port is open'),
	r(PORT, /^62078$/, 'phone', 80, 'An iPhone/iPad sync port is open', 'Apple'),
	r(PORT, /^(3389|445)$/, 'computer', 35, 'A Windows sharing or remote desktop port is open'),
	r(PORT, /^22$/, 'computer', 10, 'SSH is open'),

	// DHCP and vendor-specific replies
	r(/^dhcp_vendor$/, /^android-dhcp/i, 'phone', 45, 'Its DHCP client is Android'),
	r(/^dhcp_vendor$/, /^MSFT/i, 'computer', 70, 'Its DHCP client is Windows'),
	r(/^dhcp_vendor$/, /^PS[45]/i, 'game console', 85, 'Its DHCP client is a PlayStation', 'Sony'),
	r(/^dhcp_vendor$/, /^ubnt/i, 'network gear', 60, 'Its DHCP client is Ubiquiti', 'Ubiquiti'),
	r(/^dhcp_vendor$/, /^(udhcp|dhcpcd)/i, 'smart appliance', 10, 'Its DHCP client is common in embedded Linux'),
	r(/^probe$/, /^irobot/, 'robot vacuum', 90, 'It answered the Roomba discovery query', 'iRobot'),
	r(/^probe$/, /^miio/, 'smart appliance', 50, 'It answered the Xiaomi miIO discovery query'),

	// Servers it contacts. Weaker, since a phone running the app contacts the same ones.
	r(DNS, /(^|\.)(ecovacs|ecouser)\./i, 'robot vacuum', 40, 'It contacts Ecovacs servers', 'Ecovacs'),
	r(DNS, /(^|\.)roborock\./i, 'robot vacuum', 40, 'It contacts Roborock servers', 'Roborock'),
	r(DNS, /(^|\.)irobotapi\./i, 'robot vacuum', 40, 'It contacts iRobot servers', 'iRobot'),
	r(DNS, /(^|\.)(tuya|tuyaeu|tuyaus)\./i, 'smart appliance', 35, 'It contacts Tuya servers'),
	r(DNS, /(^|\.)playstation\.net$/i, 'game console', 30, 'It contacts PlayStation servers', 'Sony')
];

/** Chip and module makers: the name says who made the radio, not who made the product. */
const MODULE_MAKERS =
	/espressif|fn-link|ampak|azurewave|liteon|lite-on|murata|cloud network|hon hai|foxconn|intel corp|realtek|bouffalo|tuya|wistron|usi\b|quectel/i;

export function identify(facts: { kind: string; value: string }[]): Identity {
	const totals = new Map<string, number>();
	const hits: Rule[] = [];
	for (const rule of RULES) {
		if (!facts.some((f) => rule.kind.test(f.kind) && rule.value.test(f.value))) continue;
		hits.push(rule);
		totals.set(rule.type, (totals.get(rule.type) ?? 0) + rule.weight);
	}
	const [best] = [...totals].sort((a, b) => b[1] - a[1]);
	const winning = hits.filter((rule) => rule.type === best?.[0]).sort((a, b) => b.weight - a.weight);

	const first = (kind: string) => facts.find((f) => f.kind === kind)?.value ?? null;
	const vendor = first('vendor');
	const make =
		first('upnp_make') ??
		first('mdns_make') ??
		winning.find((rule) => rule.make)?.make ??
		(vendor && !MODULE_MAKERS.test(vendor) ? tidyVendor(vendor) : null);

	return {
		// Below 15 points there is only a hint, not a reason to name a type.
		type: best && best[1] >= 15 ? best[0] : null,
		make,
		model: first('upnp_model') ?? first('mdns_model'),
		confidence: !best || best[1] < 15 ? null : best[1] >= 80 ? 'high' : best[1] >= 45 ? 'medium' : 'low',
		reasons: best && best[1] >= 15 ? winning.map((rule) => rule.why) : []
	};
}

const tidyVendor = (v: string) =>
	v
		.replace(
			/[,.]?\s*\b(inc|incorporated|ltd|co|corp|corporation|gmbh|ab|llc|limited|technologies|electronics)\b\.?/gi,
			''
		)
		.replace(/[\s,.]+$/, '')
		.trim() || v;
