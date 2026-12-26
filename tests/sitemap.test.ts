// Written by GEL (flisk-sh/gel ADR 0066). It reads the files; what the live site answers is watched by GEL's Site watch.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "bun:test";

const read = (file: string) => readFileSync(join(import.meta.dirname, file), "utf8");
const pages = Array.from(read("../public/sitemap.xml").matchAll(/<loc>([^<]+)<\/loc>/g), (m) => m[1]);

test("the sitemap lists the front page and only pages of this site, each once", () => {
  expect(pages.slice(0, 1)).toEqual(["https://mail-score.flisk.si/"]);
  expect(pages.filter((p) => !p.startsWith("https://mail-score.flisk.si/"))).toEqual([]);
  expect(pages.length).toEqual(new Set(pages).size);
});

test("robots.txt names the sitemap", () => {
  expect(read("../public/robots.txt").includes("Sitemap: https://mail-score.flisk.si/sitemap.xml")).toEqual(true);
});
