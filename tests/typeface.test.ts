import { describe, expect, it } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";

const PUBLIC = new URL("../public/", import.meta.url);
const read = (name: string) => readFileSync(new URL(name, PUBLIC), "utf8");
const pages = readdirSync(PUBLIC).filter((name) => name.endsWith(".html"));
const SHEET = '<link rel="stylesheet" href="https://flisk.si/assets/fonts/flisk-sans.css?v=1">';

describe("typeface: Flisk Sans", () => {
	it("serves at least the page and the privacy page", () => {
		expect(pages).toContain("index.html");
		expect(pages).toContain("privacy.html");
	});

	it("loads the Flisk Sans stylesheet on every page, before the site stylesheet", () => {
		for (const page of pages) {
			const html = read(page);
			expect(html, page).toContain(SHEET);
			expect(html.indexOf(SHEET), page).toBeLessThan(html.indexOf('href="/shell.css"'));
		}
	});

	it("allows the stylesheet and the font files in the CSP, and nothing for Google Fonts", () => {
		const headers = read("_headers");
		expect(headers).toMatch(/style-src [^;]*https:\/\/flisk\.si/);
		expect(headers).toMatch(/font-src https:\/\/raw\.githubusercontent\.com/);
		expect(headers).not.toContain("fonts.googleapis.com");
		expect(headers).not.toContain("fonts.gstatic.com");
	});

	it("sets Flisk Sans first, with the headline weight and tracking", () => {
		const css = read("shell.css");
		expect(css).toContain('"Flisk Sans", system-ui, sans-serif');
		expect(css).toMatch(/h1, h2, h3 \{ font-weight: 450; letter-spacing: -0\.016em; \}/);
		expect(css).not.toMatch(/font-family|font: [^;]*Inter|Mona Sans/);
	});

	it("ships no font files and loads no font script", () => {
		expect(readdirSync(PUBLIC).filter((name) => /\.(woff2?|ttf|otf)$/.test(name))).toEqual([]);
		for (const page of pages) expect(read(page), page).not.toMatch(/fonts\.googleapis|fonts\.gstatic/);
	});

	it("tells visitors on the privacy page that GitHub receives their IP address", () => {
		const html = read("privacy.html");
		expect(html).toContain("Flisk Sans");
		expect(html).toContain("raw.githubusercontent.com");
		expect(html).toContain("GitHub receives your IP address");
	});
});
