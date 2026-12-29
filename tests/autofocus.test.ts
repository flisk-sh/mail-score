// A visitor can type as soon as the page opens. One input a page, or the page would jump.
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";

test("the main input has the cursor when the page opens, and no other does", () => {
	const html = readFileSync(new URL("../public/index.html", import.meta.url), "utf8");
	expect(html.match(/<[^>]*\sautofocus[\s>][^>]*/g)).toHaveLength(1);
	expect(html).toMatch(/<input id="domain"[^>]*\sautofocus[\s>]/);
});
