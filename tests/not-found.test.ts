import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "bun:test";
import { type App, route } from "../src/core/http";

const app = { api: {}, mcp: () => { throw new Error("not asked"); } } as unknown as App;
const get = (path: string) => route(new Request(`https://mail-score.flisk.si${path}`), app);

test("a wrong address answers 404 with the shared header and a way back", async () => {
  const res = await get("/gel-no-such-page");
  expect(res.status).toBe(404);
  expect(res.headers.get("content-type")).toContain("text/html");
  const html = await res.text();
  expect(html).toContain('src="https://flisk.si/assets/bar.js"');
  expect(html).toContain('<a href="/">');
});

test("a wrong API address still answers JSON", async () => {
  const res = await get("/api/nothing");
  expect(res.status).toBe(404);
  expect(await res.json()).toEqual({ error: "Not found" });
});

test("the front page names Flisk and has a share image of 1200x630", () => {
  const file = (name: string) => readFileSync(join(import.meta.dirname, "../public", name));
  const html = file("index.html").toString();
  expect(html).toMatch(/<title>[^<]*Flisk/);
  expect(html).toContain('<meta property="og:image" content="https://mail-score.flisk.si/og.png">');
  const png = file("og.png");
  expect([png.readUInt32BE(16), png.readUInt32BE(20)]).toEqual([1200, 630]);
});
