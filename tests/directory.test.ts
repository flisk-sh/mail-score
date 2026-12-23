import { describe, expect, it } from "bun:test";
import { route } from "../src/core/http";
import { createApp } from "../src/product/app";

const app = createApp({
	fetcher: async () => {
		throw new Error("no network here");
	},
});

async function rpc(method: string, params?: object) {
	const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method, params });
	return (await (await route(new Request("https://x.example/mcp", { method: "POST", body }), app)).json()) as any;
}
describe("directory listing", () => {
	it("gives every tool a title and readOnlyHint", async () => {
		for (const tool of (await rpc("tools/list")).result.tools) {
			expect(tool.title).toBeTruthy();
			expect(tool.annotations.title).toBeTruthy();
			expect(tool.annotations.readOnlyHint).toBe(true);
		}
	});

	it("has a 512x512 icon and a footer link to the shared privacy notice", async () => {
		const png = new DataView(await Bun.file("public/icon-512.png").arrayBuffer());
		expect([png.getUint32(16), png.getUint32(20)]).toEqual([512, 512]);
		expect(await Bun.file("public/index.html").text()).toMatch(/<footer>\s*<a href="https:\/\/flisk\.si\/privacy\/">/);
		expect(await Bun.file("public/_redirects").text()).toContain("/privacy https://flisk.si/privacy/ 301");
	});
});
