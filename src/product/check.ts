// Reads a domain's mail records. DNS over HTTPS, plus the one policy file MTA-STS defines.
import type { lookup } from "node:dns/promises";
import { type Fetcher, normalizeTarget } from "../core/net";
import { createResolver, type Resolve } from "./dns";
import { type Facts, type Report, score } from "./score";
import { SITE } from "./site";
import { evaluateSpf, isSpf } from "./spf";

/** Selectors that common mail providers and senders use. A key under any other name is not found. */
export const SELECTORS = [
	"google",
	"selector1",
	"selector2",
	"default",
	"k1",
	"k2",
	"s1",
	"s2",
	"dkim",
	"mail",
	"protonmail",
	"fm1",
	"sig1",
	"zoho",
	"mxvault",
	"resend",
];
const POLICY_MAX_BYTES = 64 * 1024;
const MAX_MX = 20;
/** DKIM and DMARC records are cut to this; a 4096-bit key needs under 800 characters. */
const MAX_TAG_RECORD = 4096;

export interface Failed {
	failed: string;
}

const LABEL = /^(?!-)[a-z0-9_-]{1,63}(?<!-)$/;

/** The domain a visitor means: `Example.com`, `https://example.com/x` or `someone@example.com`. */
export function targetDomain(input: unknown): string | undefined {
	if (typeof input !== "string" || input.length > 300) return undefined;
	let text = input.trim();
	// An email address: only the domain is kept.
	if (!text.includes("/")) text = text.slice(text.lastIndexOf("@") + 1);
	const host = normalizeTarget(text)?.hostname;
	if (!host || host.length > 253 || !host.split(".").every((l) => LABEL.test(l))) return undefined;
	// The last label of a domain name has a letter; this refuses IP addresses.
	return /[a-z]/.test(host.split(".").pop() as string) ? host : undefined;
}

/** A DKIM selector, "" when none is given, or undefined when it cannot be one. */
export function targetSelector(input: unknown): string | undefined {
	if (input === undefined || input === null || input === "") return "";
	if (typeof input !== "string") return undefined;
	const text = input.trim().toLowerCase();
	return text.length <= 100 && text.split(".").every((l) => LABEL.test(l)) ? text : undefined;
}

async function readPolicy(domain: string, resolve: Resolve, fetcher: Fetcher) {
	// The address check of safeFetch goes through the same resolver, so it counts against the same budget.
	let lookupFailed = false;
	const addresses = (async (host: string) => {
		const answers = await Promise.all([resolve(host, "A"), resolve(host, "AAAA")]);
		const found = answers.flatMap((a) => a.records);
		if (!found.length) {
			lookupFailed = answers.some((a) => a.status === "failed");
			throw new Error("no address");
		}
		return found.map((address) => ({ address, family: address.includes(":") ? 6 : 4 }));
	}) as unknown as typeof lookup;
	const response = await fetcher(`https://mta-sts.${domain}/.well-known/mta-sts.txt`, {
		userAgent: SITE.userAgent,
		accept: "text/plain",
		maxBytes: POLICY_MAX_BYTES,
		// RFC 8461: a sender does not follow redirects for the policy.
		maxRedirects: 0,
		timeoutMs: 5000,
		resolve: addresses,
	});
	if (lookupFailed) return { unknown: true };
	if (response.error) return { error: response.error.startsWith("more than 0") ? "it redirects" : response.error };
	if (response.status !== 200) return { error: `it answered HTTP ${response.status}` };
	const fields: Record<string, string[]> = Object.create(null);
	for (const line of response.body.split(/\r?\n/)) {
		// Trimmed first, and the value takes any character: `\s*$`, or `.*$` stopping at U+2028, backtracks in quadratic
		// time on a long run of spaces.
		const m = /^([a-z_]+)\s*:\s*([\s\S]*)$/i.exec(line.trim());
		if (m) (fields[m[1].toLowerCase()] ??= []).push(m[2].slice(0, 255).toLowerCase());
	}
	if (fields.version?.[0] !== "stsv1") return { error: "it does not say version: STSv1" };
	return {
		mode: fields.mode?.[0],
		mx: (fields.mx ?? []).slice(0, 20),
		maxAge: Number(fields.max_age?.[0]),
	};
}

export async function checkDomain(
	domain: string,
	selector: string,
	fetcher: Fetcher,
	resolve: Resolve = createResolver(),
): Promise<Report | Failed> {
	const failed = (what: string): Failed => ({
		failed: `The DNS lookup for ${what} of ${domain} failed, so no score is given. Try again in a minute; if it keeps failing, check the domain's name servers and DNSSEC.`,
	});

	const [mx, apex, sts, tlsRpt] = await Promise.all([
		resolve(domain, "MX"),
		resolve(domain, "TXT"),
		resolve(`_mta-sts.${domain}`, "TXT"),
		resolve(`_smtp._tls.${domain}`, "TXT"),
	]);
	if (mx.status === "missing") return { failed: `${domain} does not exist in DNS.` };
	if (mx.status === "failed") return failed("MX");
	// A name with a CNAME can hold no other record, so none of the records this would suggest could be added.
	if (mx.alias)
		return {
			failed: `${domain} is a CNAME (an alias of another name), so it cannot hold its own mail records. Check the domain used after the @ in your From address, often the parent domain.`,
		};
	if (apex.status === "failed") return failed("TXT (SPF)");
	if (sts.status === "failed") return failed("MTA-STS");
	if (tlsRpt.status === "failed") return failed("TLS-RPT");

	// DMARC at the domain, else at the nearest parent that has one. A very deep name skips the middle parents, so the
	// registered domain is always reached.
	const labels = domain.split(".");
	const parents = labels.slice(1, -1).map((_, i) => labels.slice(i + 1).join("."));
	let dmarc: Facts["dmarc"] = { at: domain, records: [] };
	for (const at of [domain, ...parents.slice(-3)]) {
		const answer = await resolve(`_dmarc.${at}`, "TXT");
		if (answer.status === "failed") return failed("DMARC");
		const records = answer.records
			.filter((r) => /^v\s*=\s*DMARC1\s*(;|$)/i.test(r))
			.map((r) => r.slice(0, MAX_TAG_RECORD));
		if (records.length) {
			dmarc = { at, records };
			break;
		}
	}

	const hosts = mx.records.map((r) => {
		const [priority, host = ""] = r.split(/\s+/);
		return { priority: Number(priority), host: host.toLowerCase().replace(/\.$/, "") };
	});
	hosts.sort((a, b) => a.priority - b.priority);
	hosts.splice(MAX_MX);
	const nullMx = hosts.length === 1 && hosts[0].host === "";
	let address = false;
	if (!hosts.length) {
		const answers = await Promise.all([resolve(domain, "A"), resolve(domain, "AAAA")]);
		address = answers.some((a) => a.records.length > 0);
		if (!address && answers.some((a) => a.status === "failed")) return failed("the address");
	}

	const names = [...new Set([...(selector ? [selector] : []), ...SELECTORS])];
	const keys = await Promise.all(
		names.map(async (name) => {
			const answer = await resolve(`${name}._domainkey.${domain}`, "TXT");
			const record = answer.records.find((r) => /(^|;)\s*p\s*=/.test(r))?.slice(0, MAX_TAG_RECORD);
			return { selector: name, record, failed: answer.status === "failed" };
		}),
	);
	if (selector && keys[0].failed) return failed("the DKIM selector");

	const stsRecords = sts.records.filter((r) => /^v=STSv1\s*(;|$)/.test(r));
	// Read before SPF, so a costly SPF record cannot use up the policy host's address lookups.
	const policy = stsRecords.length === 1 && !nullMx ? await readPolicy(domain, resolve, fetcher) : undefined;
	const spf = await evaluateSpf(apex.records.filter(isSpf), domain, resolve);

	return score({
		domain,
		selector,
		mx: nullMx ? [] : hosts.map((h) => h.host).filter((h) => /^[a-z0-9_.-]{1,253}$/.test(h)),
		nullMx,
		address,
		spf,
		dkim: {
			tried: keys.filter((k) => !k.failed).map((k) => k.selector),
			found: keys.flatMap((k) => (k.record ? [{ selector: k.selector, record: k.record }] : [])),
		},
		dmarc,
		mtaSts: {
			records: stsRecords,
			...(policy && { policy }),
		},
		tlsRpt: tlsRpt.records.filter((r) => /^v=TLSRPTv1\s*(;|$)/.test(r)),
	});
}
