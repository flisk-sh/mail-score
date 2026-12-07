import { describe, expect, it } from "bun:test";
import { createChecker, type SharedCache } from "../../src/core/checker";

function fakeCache(): SharedCache {
	const stored = new Map<string, string>();
	return {
		match: async (r) => {
			const body = stored.get(r.url);
			return body === undefined ? undefined : new Response(body);
		},
		put: async (r, response) => void stored.set(r.url, await response.text()),
	};
}

describe("createChecker", () => {
	it("serves a second isolate from the shared cache and honours fresh", async () => {
		let runs = 0;
		const cache = fakeCache();
		const run = async () => ({ n: ++runs });
		expect(await createChecker(run, { cache })("k", "1.1.1.1")).toEqual({ n: 1 });
		const second = createChecker(run, { cache });
		expect(await second("k", "1.1.1.1")).toEqual({ n: 1 });
		expect(await second("k", "1.1.1.1", true)).toEqual({ n: 2 });
	});

	it("limits uncached checks per client, not cached ones", async () => {
		const check = createChecker(async () => ({}), { perHour: 1 });
		await check("a", "2.2.2.2");
		expect(await check("a", "2.2.2.2")).toEqual({});
		expect(await check("b", "2.2.2.2")).toMatchObject({ status: 429 });
		expect(await check("b", "3.3.3.3")).toEqual({});
	});
});
