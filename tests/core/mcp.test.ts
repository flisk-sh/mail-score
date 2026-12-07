import { describe, expect, it } from "bun:test";
import { type App, route } from "../../src/core/http";
import { clean } from "../../src/core/text";

const app: App = {
	mcp: () => ({
		info: { name: "t", title: "T", version: "1" },
		instructions: "i",
		tools: [
			{
				definition: { name: "echo", title: "E", description: "d", inputSchema: {}, annotations: {} },
				run: async (a) => String(a.value),
			},
		],
	}),
	api: {},
};

const post = (body: unknown, headers: Record<string, string> = {}) =>
	route(
		new Request("https://x.example/mcp", {
			method: "POST",
			body: typeof body === "string" ? body : JSON.stringify(body),
			headers,
		}),
		app,
	);
const call = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "echo", arguments: { value: "hi" } } };

describe("POST /mcp", () => {
	it("answers initialize, tools/list and tools/call", async () => {
		const init = (await (await post({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } })).json()) as any;
		expect(init.result.protocolVersion).toBe("2025-03-26");
		const list = (await (await post({ jsonrpc: "2.0", id: 2, method: "tools/list" })).json()) as any;
		expect(list.result.tools.map((t: any) => t.name)).toEqual(["echo"]);
		const out = (await (await post(call)).json()) as any;
		expect(out.result).toEqual({ content: [{ type: "text", text: "hi" }], isError: false });
	});

	it("speaks 2026-07-28", async () => {
		const out = (await (await post({ jsonrpc: "2.0", id: 1, method: "tools/list" }, { "mcp-protocol-version": "2026-07-28" })).json()) as any;
		expect(out.result.resultType).toBe("complete");
		expect(out.result.ttlMs).toBeGreaterThan(0);
		const bad = await post({ jsonrpc: "2.0", id: 1, method: "ping", params: { _meta: { "io.modelcontextprotocol/protocolVersion": "1999-01-01" } } });
		expect(bad.status).toBe(400);
	});

	it("handles notifications, bad input and oversized bodies and batches", async () => {
		expect((await post({ jsonrpc: "2.0", method: "notifications/initialized" })).status).toBe(202);
		expect((await post("{")).status).toBe(400);
		expect((await post("x".repeat(20_000))).status).toBe(413);
		const batch = (await (await post([call, { ...call, id: 2 }])).json()) as any;
		expect(batch[1].error.message).toContain("one tools/call");
	});

	it("answers GET with 405", async () => {
		const response = await route(new Request("https://x.example/mcp"), app);
		expect([response.status, response.headers.get("allow")]).toEqual([405, "POST"]);
	});

	it("does not treat object prototype keys as routes", async () => {
		expect((await route(new Request("https://x.example/constructor"), app)).status).toBe(404);
	});
});

describe("clean", () => {
	it("keeps third-party text on one line without hidden characters or fences", () => {
		expect(clean("a\n```\u202eb\u200bc")).toBe("a ''' b c");
		expect(clean("x".repeat(20), 5)).toBe("xxxxx...");
	});
});
