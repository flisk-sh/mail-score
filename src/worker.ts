// Cloudflare Worker entry. Settings are constants in src/product; there are no secrets. The one binding is the
// Durable Object that counts new checks a day.
import type { SharedCache } from "./core/checker";
import { type DailyNamespace, dayWait } from "./core/daily";
import { json, route } from "./core/http";
import { safeFetch } from "./core/net";
import { createApp } from "./product/app";

export { DailyChecks } from "./core/daily";

let app: ReturnType<typeof createApp> | undefined;

export default {
	async fetch(request: Request, env: { DAILY: DailyNamespace }): Promise<Response> {
		app ??= createApp({
			dayWait: () => dayWait(env.DAILY),
			// Every hop is still checked against private addresses; a Worker has no TLS server name to pin with.
			fetcher: (url, options) => safeFetch(url, { ...options, pin: false }),
			cache: (globalThis as { caches?: { default?: SharedCache } }).caches
				?.default,
		});
		try {
			return await route(request, app);
		} catch (error) {
			console.error(error);
			return json({ error: "Internal error" }, 500);
		}
	},
};
