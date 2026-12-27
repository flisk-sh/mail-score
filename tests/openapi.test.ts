// public/openapi.json and public/llms.txt are files, so Cloudflare serves them without running the Worker. These tests keep the
// description true: the same addresses as in the code, and answers of the shape it names.
import { afterEach, expect, spyOn, test } from "bun:test";
import { readFileSync } from "node:fs";
import { CHECKS_A_DAY } from "../src/core/daily";
import { route } from "../src/core/http";
import { safeFetch } from "../src/core/net";
import { createApp } from "../src/product/app";
import { SITE } from "../src/product/site";
import { doc, expectDescribed } from "./core/described";

test("the description names every API address, and no other", () => {
	const app = createApp({ fetcher: safeFetch });
	expect(Object.keys(doc.paths).sort()).toEqual(Object.keys(app.api).sort());
	expect(doc.openapi).toBe("3.1.0");
	expect(doc.servers).toEqual([{ url: new URL(SITE.url).origin }]);
	expect(doc.info.description).toContain(`${CHECKS_A_DAY} a day`);
});

test("llms.txt links the description", () => {
	const text = readFileSync(new URL("../public/llms.txt", import.meta.url), "utf8");
	expect(text).toContain(`${new URL(SITE.url).origin}/openapi.json`);
});

/** DNS answers by "TYPE name"; "FAIL" is a server that does not answer. */
function dns(zone: Record<string, string[] | "FAIL">) {
	spyOn(globalThis, "fetch").mockImplementation((async (input: URL | string) => {
		const url = new URL(String(input));
		const type = url.searchParams.get("type") as string;
		const found = zone[`${type} ${url.searchParams.get("name")}`] ?? [];
		if (found === "FAIL") return Response.json({ Status: 2 });
		return Response.json({ Status: 0, Answer: found.map((data) => ({ type: type === "TXT" ? 16 : 15, data: type === "TXT" ? `"${data}"` : data })) });
	}) as never);
}
afterEach(() => (globalThis.fetch as unknown as { mockRestore?: () => void }).mockRestore?.());

test("every answer is described", async () => {
	let wait = 0;
	const app = createApp({ fetcher: (url, options) => safeFetch(url, { ...options, pin: false }), dayWait: async () => wait });
	const get = (query: string) => route(new Request(`https://x.example/api/check?${query}`), app);
	dns({ "MX a.example": ["10 mx.a.example."], "TXT a.example": ["v=spf1 mx -all"], "TXT _dmarc.a.example": ["v=DMARC1; p=none"] });
	const report = await expectDescribed(await get("domain=a.example&dkim_selector=s1"), "/api/check", 200);
	expect(report.checks.some((c: { records?: unknown }) => c.records)).toBe(true);
	await expectDescribed(await get("domain=nope"), "/api/check", 400);
	dns({ "MX b.example": "FAIL" });
	await expectDescribed(await get("domain=b.example"), "/api/check", 422);
	wait = 60;
	await expectDescribed(await get("domain=c.example"), "/api/check", 429);
});
