// What keeps a public checker safe to leave online: per-client rate limits, the client address behind a proxy, a cap
// on checks running at once. No I/O and no database: counts live in one isolate's memory, so a limit is per isolate.

/** A fixed-window counter per key: `limit` hits per `windowMs`. Old windows are dropped as keys come back. */
export class RateLimiter {
	private hits = new Map<string, { start: number; count: number }>();

	constructor(
		private readonly limit: number,
		private readonly windowMs: number,
		private readonly now: () => number = Date.now,
	) {}

	/** Counts one hit; returns the seconds to wait when the key is over its limit, or 0 when the hit is allowed. */
	hit(key: string): number {
		const t = this.now();
		const entry = this.hits.get(key);
		if (!entry || t - entry.start >= this.windowMs) {
			this.hits.set(key, { start: t, count: 1 });
			if (this.hits.size > 50_000) this.sweep(t);
			return 0;
		}
		entry.count++;
		return entry.count > this.limit
			? Math.ceil((entry.start + this.windowMs - t) / 1000)
			: 0;
	}

	private sweep(t: number) {
		for (const [key, entry] of this.hits)
			if (t - entry.start >= this.windowMs) this.hits.delete(key);
	}
}

/** The client address on Cloudflare, which sets this header itself and overwrites what a client sends. */
export function clientIp(headers: Headers): string {
	return headers.get("cf-connecting-ip")?.trim() || "unknown";
}

/** Anthropic's outbound IPv4 ranges, where claude.ai connector calls come from: [first address, prefix bits]. */
// https://platform.claude.com/docs/en/api/ip-addresses ("Outbound", not the inbound ranges).
const ANTHROPIC_OUTBOUND = [
	["160.79.104.0", 21],
	["153.61.208.0", 20],
] as const;

const ipv4Number = (ip: string): number =>
	ip.split(".").reduce((n, octet) => n * 256 + Number(octet), 0);

/** True when an address is one Anthropic sends requests from, so many unrelated accounts share it. */
export function isAnthropicOutbound(ip: string): boolean {
	if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) return false;
	const address = ipv4Number(ip);
	return ANTHROPIC_OUTBOUND.some(([first, bits]) => {
		const offset = address - ipv4Number(first);
		return offset >= 0 && offset < 2 ** (32 - bits);
	});
}

/**
 * The key a client is counted under: its IPv4 address, or the /64 of an IPv6 one. One subscriber gets a whole /64,
 * so counting single IPv6 addresses would let one client make billions of keys.
 */
export function rateKey(ip: string): string {
	const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
	if (mapped) return mapped[1];
	if (!ip.includes(":")) return ip;
	const [left, right] = ip.toLowerCase().replace(/%.*$/, "").split("::");
	const head = left ? left.split(":") : [];
	const tail = right ? right.split(":") : [];
	const fill =
		right === undefined ? 0 : Math.max(0, 8 - head.length - tail.length);
	const groups = [...head, ...Array(fill).fill("0"), ...tail];
	return `${groups
		.slice(0, 4)
		.map((g) => g.replace(/^0+(?=.)/, ""))
		.join(":")}::/64`;
}

/** At most `limit` tasks at once; `run` answers undefined instead of queueing when all slots are taken. */
export class Slots {
	private running = 0;

	constructor(private readonly limit: number) {}

	async run<T>(task: () => Promise<T>): Promise<T | undefined> {
		if (this.running >= this.limit) return undefined;
		this.running++;
		try {
			return await task();
		} finally {
			this.running--;
		}
	}
}

/** A map that forgets entries after `ttlMs` and drops the oldest when it holds more than `max`. */
export class TtlCache<T> {
	private entries = new Map<string, { value: T; at: number }>();

	constructor(
		private readonly ttlMs: number,
		private readonly max: number,
		private readonly now: () => number = Date.now,
	) {}

	get(key: string): T | undefined {
		const entry = this.entries.get(key);
		if (!entry) return undefined;
		if (this.now() - entry.at >= this.ttlMs) {
			this.entries.delete(key);
			return undefined;
		}
		return entry.value;
	}

	set(key: string, value: T) {
		this.entries.delete(key);
		this.entries.set(key, { value, at: this.now() });
		while (this.entries.size > this.max)
			this.entries.delete(this.entries.keys().next().value as string);
	}
}
