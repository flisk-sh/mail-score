// SPF (RFC 7208): the record, and how many DNS lookups a receiver needs to evaluate it. The limit is 10 (include, a,
// mx, ptr, exists and redirect, counted through every include); over it, SPF fails with a permanent error.
import type { Resolve } from "./dns";

export const LOOKUP_LIMIT = 10;
/** Recursion and work caps: a hostile record must not use up the Worker. */
const MAX_DEPTH = 10;
const MAX_COUNT = 30;
/** A longer record is not read: one that is included many times would be split again each time. */
export const MAX_RECORD = 4096;

export interface Spf {
	/** Every v=spf1 record at the domain; more than one is an error. */
	records: string[];
	lookups: number;
	/** True when counting stopped early, so `lookups` is a lower bound. */
	partial: boolean;
	/** Qualifier of the `all` that ends evaluation, following redirect. */
	all?: "+" | "-" | "~" | "?";
	/** Errors that make receivers reject the record, in our own words. */
	errors: string[];
	/** Third-party names worth showing; only ever printed as data. */
	details: string[];
	ptr: boolean;
}

export const isSpf = (record: string) => /^v=spf1( |$)/i.test(record);

const TERM = /^([+?~-]?)(all|include|a|mx|ptr|ip4|ip6|exists)(?=$|[:/])(?::?(.*))?$/i;
const MODIFIER = /^([a-z][a-z0-9_.-]*)=(.*)$/i;
const NAME = /^[a-z0-9_.-]{1,253}$/i;

export async function evaluateSpf(records: string[], domain: string, resolve: Resolve): Promise<Spf> {
	const out: Spf = { records, lookups: 0, partial: false, errors: [], details: [], ptr: false };
	const error = (text: string) => {
		if (!out.errors.includes(text)) out.errors.push(text);
	};
	const path = new Set<string>([domain]);

	async function follow(target: string, depth: number): Promise<Spf["all"]> {
		const name = target.toLowerCase().replace(/\.$/, "");
		if (name.includes("%")) {
			out.partial = true;
			out.details.push(`not followed (macro): ${name}`);
			return;
		}
		if (!NAME.test(name)) return void error("An include or redirect does not name a valid domain.");
		if (path.has(name)) return void error("The record includes itself in a loop.");
		if (depth > MAX_DEPTH || out.lookups > MAX_COUNT) {
			out.partial = true;
			return;
		}
		const answer = await resolve(name, "TXT");
		if (answer.status === "failed") {
			out.partial = true;
			out.details.push(`could not be looked up: ${name}`);
			return;
		}
		const found = answer.records.filter(isSpf);
		if (found.length !== 1) {
			out.details.push(`${found.length} SPF records at: ${name}`);
			return void error("An include or redirect points to a name without exactly one SPF record.");
		}
		path.add(name);
		const all = await walk(found[0], depth);
		path.delete(name);
		return all;
	}

	async function walk(record: string, depth: number): Promise<Spf["all"]> {
		if (record.length > MAX_RECORD) {
			out.partial = true;
			out.details.push(`not read (longer than ${MAX_RECORD} characters)`);
			return;
		}
		let redirect: string | undefined;
		for (const term of record.split(/\s+/).slice(1)) {
			if (!term) continue;
			if (out.lookups > MAX_COUNT) {
				out.partial = true;
				return;
			}
			const m = TERM.exec(term);
			if (!m) {
				const modifier = MODIFIER.exec(term);
				if (!modifier) error("The record has a term receivers do not understand.");
				else if (modifier[1].toLowerCase() === "redirect") redirect = modifier[2];
				continue;
			}
			const [, qualifier, mechanism, value = ""] = m;
			const kind = mechanism.toLowerCase();
			// Nothing after `all` is ever evaluated, redirect included.
			if (kind === "all") return (qualifier || "+") as Spf["all"];
			if (kind === "ip4" || kind === "ip6") continue;
			out.lookups++;
			if (kind === "ptr") out.ptr = true;
			if (kind === "include") {
				const before = out.lookups;
				await follow(value, depth + 1);
				if (depth === 0)
					out.details.push(`include:${value} costs ${out.lookups - before + 1} of the lookups`);
			}
		}
		if (redirect === undefined) return;
		out.lookups++;
		return follow(redirect, depth + 1);
	}

	if (records.length === 1) out.all = await walk(records[0], 0);
	return out;
}
