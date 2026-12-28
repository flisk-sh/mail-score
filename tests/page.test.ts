// The script and the page belong together: every element the script asks for is there.
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";

const read = (name: string) => readFileSync(new URL(`../public/${name}`, import.meta.url), "utf8");
const html = read("index.html");

test("every id the script asks for is in the page", () => {
	const ids = Array.from(read("app.js").matchAll(/\$\("([\w-]+)"\)/g), (m) => m[1]);
	expect(ids).toContain("shown");
	for (const id of ids) expect(html).toContain(`id="${id}"`);
});

test("the page puts text in as text", () => {
	expect(read("app.js")).not.toMatch(/\.(innerHTML|outerHTML)\s*=|insertAdjacentHTML/);
});

test("every check of the report has its question on the page", () => {
	const ids = readFileSync(new URL("../src/product/score.ts", import.meta.url), "utf8").match(/id: ("mx"[^;]+);/)?.[1].match(/[\w-]+/g) ?? [];
	expect(ids).toHaveLength(6);
	for (const id of ids) expect(read("app.js")).toMatch(new RegExp(`^\\t"?${id}"?: \\["`, "m"));
});
