// One check, cached and rate limited, shared by the MCP tool and the JSON API. No database: the Cache API keeps
// reports per data centre, a small map keeps them per isolate, and the rate limit lives in the isolate's memory.
import { dayRefusal } from "./daily";
import { isAnthropicOutbound, RateLimiter, rateKey, Slots, TtlCache } from "./guard";

/** The part of the Workers Cache API used here; `caches.default` fits it. */
export interface SharedCache {
	match(request: Request): Promise<Response | undefined>;
	put(request: Request, response: Response): Promise<void>;
}

export interface Refused {
	error: string;
	status: 429 | 503;
	retryAfter: number;
}

export interface CheckerOptions {
	cache?: SharedCache;
	ttlSeconds?: number;
	/** Uncached checks per client per hour. */
	perHour?: number;
	/** The same for Anthropic's outbound addresses, which many unrelated people share. */
	perHourShared?: number;
	concurrent?: number;
	/** Seconds until everybody together may start new checks again, or 0 (core/daily.ts). Asked once for each new check. */
	dayWait?: () => Promise<number>;
	/** False for an answer that must not be kept, such as a failed lookup. */
	keep?: (report: never) => boolean;
}

export function createChecker<T extends object>(
	run: (key: string) => Promise<T>,
	options: CheckerOptions = {},
) {
	const {
		cache,
		ttlSeconds = 600,
		perHour = 60,
		perHourShared = 600,
		concurrent = 8,
		dayWait,
		keep,
	} = options;
	const own = new RateLimiter(perHour, 3600_000);
	const shared = new RateLimiter(perHourShared, 3600_000);
	const slots = new Slots(concurrent);
	const memory = new TtlCache<T>(ttlSeconds * 1000, 200);

	return async function check(
		key: string,
		ip: string,
		fresh = false,
	): Promise<T | Refused> {
		const request = new Request(
			`https://cache.invalid/v1?key=${encodeURIComponent(key)}`,
		);
		if (!fresh) {
			const near = memory.get(key);
			if (near) return near;
			const hit = await cache?.match(request).catch(() => undefined);
			if (hit) return (await hit.json()) as T;
		}
		const wait = (isAnthropicOutbound(ip) ? shared : own).hit(rateKey(ip));
		if (wait)
			return {
				error: `Too many checks from this address. Try again in ${wait} seconds.`,
				status: 429,
				retryAfter: wait,
			};
		let day = 0;
		const report = await slots.run(async () => {
			day = (await dayWait?.()) ?? 0;
			return day ? undefined : run(key);
		});
		if (day) return dayRefusal(day);
		if (!report)
			return {
				error: "Busy with other checks. Try again in a few seconds.",
				status: 503,
				retryAfter: 5,
			};
		if (keep && !keep(report as never)) return report;
		memory.set(key, report);
		await cache
			?.put(
				request,
				new Response(JSON.stringify(report), {
					headers: {
						"content-type": "application/json",
						"cache-control": `public, max-age=${ttlSeconds}`,
					},
				}),
			)
			.catch(() => {});
		return report;
	};
}
