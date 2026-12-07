// Records to a report: a 0-100 score and, for every miss, what is wrong and the exact records to add. Deterministic,
// no network. Problem and fix texts are our own words plus the checked domain; anything read from DNS goes into
// `found` or into a suggested record, which the text report prints as data.
import { LOOKUP_LIMIT, type Spf } from "./spf";

export interface Facts {
	domain: string;
	selector: string;
	/** MX host names, best first. */
	mx: string[];
	nullMx: boolean;
	/** With no MX: whether the domain has an address that senders fall back to. */
	address: boolean;
	spf: Spf;
	dkim: { tried: string[]; found: { selector: string; record: string }[] };
	/** Records at `_dmarc.<at>`; `at` is the domain or a parent of it. */
	dmarc: { at: string; records: string[] };
	mtaSts: {
		records: string[];
		/** `unknown`: our own address lookup failed, so the file was never asked for. */
		policy?: { unknown?: boolean; error?: string; mode?: string; mx?: string[]; maxAge?: number };
	};
	tlsRpt: string[];
}

export interface Suggestion {
	/** DNS name, or the URL of the policy file. */
	name: string;
	type: "TXT" | "MX" | "FILE";
	value: string;
}

export interface Check {
	id: "mx" | "spf" | "dkim" | "dmarc" | "mta-sts" | "tls-rpt";
	/** "unknown" does not count: it is left out of the score. */
	status: "pass" | "partial" | "fail" | "unknown" | "not-needed";
	points: number;
	max: number;
	summary: string;
	fix?: string;
	records?: Suggestion[];
}

export interface Report {
	domain: string;
	score: number;
	checks: Check[];
	/** What DNS and the policy file say; third-party text. */
	found: string[];
}

function result(
	id: Check["id"],
	max: number,
	points: number,
	summary: string,
	fix?: string,
	records?: Suggestion[],
): Check {
	const status = points === max ? "pass" : points ? "partial" : "fail";
	return { id, status, points, max, summary, ...(fix && { fix }), ...(records && { records }) };
}

const notNeeded = (id: Check["id"], max: number, summary: string): Check => ({
	id,
	status: "not-needed",
	points: max,
	max,
	summary,
});

/** SPF includes of providers recognised by their MX host names. */
const PROVIDERS: [RegExp, string][] = [
	[/(^|\.)(google|googlemail)\.com$/, "include:_spf.google.com"],
	[/\.mail\.protection\.outlook\.com$/, "include:spf.protection.outlook.com"],
	[/(^|\.)protonmail\.ch$/, "include:_spf.protonmail.ch"],
	[/(^|\.)messagingengine\.com$/, "include:spf.messagingengine.com"],
	[/(^|\.)icloud\.com$/, "include:icloud.com"],
];

function newSpf(facts: Facts): string {
	if (facts.nullMx) return "v=spf1 -all";
	const include = PROVIDERS.find(([host]) => facts.mx.some((h) => host.test(h)))?.[1];
	return `v=spf1 ${include ?? (facts.mx.length ? "mx" : "")} ~all`.replace(/ +/g, " ");
}

/** One record from several: every mechanism once, one `~all` at the end. */
function mergeSpf(records: string[]): string {
	const terms = records
		.flatMap((r) => r.split(/\s+/).slice(1))
		// A merged record ends in `all`, which would silence a redirect, so its senders come in as an include.
		.map((t) => t.replace(/^redirect=/i, "include:"))
		// Only SPF mechanisms and exp= go into a record we tell the owner to publish.
		.filter((t) => /^([+?~-]?(include|a|mx|ptr|ip4|ip6|exists)(?=$|[:/])|exp=)[a-z0-9:/._%{}+-]{0,255}$/i.test(t));
	return ["v=spf1", ...new Set(terms), "~all"].join(" ");
}

function spfCheck(facts: Facts): Check {
	const { spf, domain } = facts;
	const record = (value: string): Suggestion[] => [{ name: domain, type: "TXT", value }];
	const senders = "First add every service that sends mail as this domain (newsletter, helpdesk, invoicing).";
	if (!spf.records.length)
		return result("spf", 30, 0, "No SPF record.", facts.nullMx ? "Publish a record that says no server sends as this domain." : `Publish this TXT record. ${senders}`, record(newSpf(facts)));
	if (spf.records.length > 1)
		return result("spf", 30, 0, "More than one SPF record, which receivers treat as a permanent error.", "Delete them all and publish this single merged record.", record(mergeSpf(spf.records)));
	if (spf.lookups > LOOKUP_LIMIT)
		return result("spf", 30, 5, `SPF needs ${spf.partial ? "at least " : ""}${spf.lookups} DNS lookups; the limit is ${LOOKUP_LIMIT}, so receivers fail it with a permanent error.`, "Remove include:, a, mx, ptr and exists terms for services you no longer use, or replace a service's include: with ip4:/ip6: ranges it documents as fixed. The cost of each include is listed with the records found.");
	if (spf.errors.length)
		return result("spf", 30, 5, spf.errors.join(" "), "Correct or remove the broken term in the TXT record that starts with v=spf1.");
	if (spf.all === "+") {
		const fixed = spf.records[0].replace(/(^| )\+?all(?= |$)/i, "$1~all");
		const own = fixed !== spf.records[0];
		return result("spf", 30, 5, "The record ends in +all, which lets any server send as this domain.", own ? "Replace +all with ~all, after listing your real senders." : "Replace +all with ~all in the record that redirect= points to, after listing your real senders.", own ? record(fixed) : undefined);
	}
	// Part of the record was not followed, so neither the lookup count nor (perhaps) the final rule is known.
	if (spf.partial)
		return {
			id: "spf",
			status: "unknown",
			points: 0,
			max: 30,
			summary: `SPF is published, but not every include: or redirect= could be followed (a failed lookup, a macro or an overlong record), so whether it is within ${LOOKUP_LIMIT} DNS lookups is not known. It does not count in the score.`,
			fix: "Check again; if a name keeps failing, check that every include: and redirect= resolves.",
		};
	if (spf.all !== "-" && spf.all !== "~") {
		const base = spf.records[0].replace(/ [?+]?all(?= |$)/i, "");
		const redirected = /(^| )redirect=/i.test(base);
		return result("spf", 30, 18, "The record does not end in ~all or -all, so unlisted servers are not marked as failing.", redirected ? "End the record that redirect= points to in ~all." : `End the record in ~all. ${senders}`, redirected ? undefined : record(`${base} ~all`));
	}
	if (spf.ptr)
		return result("spf", 30, 26, "The record uses ptr, which RFC 7208 says not to use.", "Replace ptr with a, mx, ip4: or ip6: terms.");
	return result("spf", 30, 30, `SPF is valid and needs ${spf.lookups} of ${LOOKUP_LIMIT} DNS lookups.`);
}

const tags = (record: string) =>
	Object.fromEntries(
		record
			.split(";")
			.map((part) => part.split("="))
			.filter((p) => p.length >= 2)
			.map(([k, ...v]) => [k.trim().toLowerCase(), v.join("=").trim()]),
	) as Record<string, string | undefined>;

function dkimCheck(facts: Facts): Check {
	const { domain, selector, dkim } = facts;
	const sendsNothing = facts.spf.records.length === 1 && /^v=spf1 +-all *$/i.test(facts.spf.records[0]);
	const usable = (record: string) => Boolean(tags(record).p);
	const chosen = selector
		? dkim.found.find((k) => k.selector === selector)
		// An empty key under a guessed name (often a wildcard) says nothing about the selector really in use.
		: dkim.found.find((k) => usable(k.record));
	if (sendsNothing && !selector)
		return notNeeded("dkim", 15, "SPF says this domain sends no mail, so it needs no DKIM key.");
	const publish: Suggestion[] = [
		{ name: `${selector || "<selector>"}._domainkey.${domain}`, type: "TXT", value: "v=DKIM1; k=rsa; p=<public key from your mail provider>" },
	];
	const how = "Turn on DKIM signing in your mail provider and publish the record it gives you (a TXT with the key, or a CNAME).";
	if (!chosen) {
		if (selector)
			return result("dkim", 15, 0, `No DKIM key at the selector you gave, ${selector}._domainkey.${domain}.`, how, publish);
		return {
			id: "dkim",
			status: "unknown",
			points: 0,
			max: 15,
			summary: `DKIM was not found at common selectors (${dkim.tried.length} tried). This is not a fail and does not count in the score.`,
			fix: "To check it, pass dkim_selector: the s= value in the DKIM-Signature header of a message you sent.",
		};
	}
	if (!usable(chosen.record))
		return result("dkim", 15, 0, "The DKIM key found has an empty p=, which means it is revoked.", how, publish);
	const { k = "rsa", p = "" } = tags(chosen.record);
	// A 1024-bit RSA public key is 216 base64 characters.
	if (k.toLowerCase() === "rsa" && p.replace(/\s/g, "").length < 200)
		return result("dkim", 15, 6, "The DKIM RSA key is shorter than 1024 bits; receivers ignore such keys.", "Create a 2048-bit key in your mail provider and publish it.", publish);
	return result("dkim", 15, 15, "A DKIM key is published.");
}

const DMARC_TAGS = new Set(["p", "sp", "np", "pct", "rua", "ruf", "fo", "adkim", "aspf", "rf", "ri", "t", "psd"]);

/** The published record with some tags changed: reporting and subdomain tags the owner set are kept. */
function rewrite(record: string, changes: Record<string, string | undefined>): string {
	const all = { ...tags(record), ...changes };
	delete all.v;
	const kept = Object.entries(all).filter(
		([k, v]) => v !== undefined && DMARC_TAGS.has(k) && /^[a-z0-9@.:!,+_%=?&~\/ -]*$/i.test(v),
	);
	return ["v=DMARC1", ...kept.map(([k, v]) => `${k}=${v}`)].join("; ");
}

function dmarcCheck(facts: Facts): Check {
	const { domain, dmarc } = facts;
	const reports = `rua=mailto:dmarc-reports@${dmarc.records.length ? dmarc.at : domain}`;
	const record = (value: string, at = dmarc.at): Suggestion[] => [{ name: `_dmarc.${at}`, type: "TXT", value }];
	const mailbox = "Create that mailbox first, or use a DMARC report service's address.";
	const monitor = `v=DMARC1; p=none; ${reports}`;
	if (!dmarc.records.length)
		return result("dmarc", 30, 0, "No DMARC record.", `Start in monitoring mode: publish this record, read the reports for 2 to 4 weeks, and only then tighten the policy. ${mailbox}`, record(monitor, domain));
	if (dmarc.records.length > 1)
		return result("dmarc", 30, 0, "More than one DMARC record, so receivers ignore DMARC.", `Delete them and publish one. If you have not been reading reports, start in monitoring mode. ${mailbox}`, record(monitor));
	const current = dmarc.records[0];
	const t = tags(current);
	const inherited = dmarc.at !== domain;
	// For a subdomain, the parent's sp= is the policy that applies and the one to change.
	const tag = inherited && t.sp ? "sp" : "p";
	const policy = (t[tag] ?? "").toLowerCase();
	const where = inherited ? ` (inherited from ${dmarc.at}; the change applies there)` : "";
	if (!["none", "quarantine", "reject"].includes(policy))
		return result("dmarc", 30, 0, `The DMARC record has no valid policy${where}.`, `Publish it in monitoring mode. ${mailbox}`, record(monitor));
	const rua = /mailto:/i.test(t.rua ?? "");
	const address = `mailto:dmarc-reports@${dmarc.at}`;
	if (policy === "none")
		return rua
			? result("dmarc", 30, 18, `DMARC only monitors (p=none)${where}: spoofed mail is still delivered.`, "Read the aggregate reports for 2 to 4 weeks. When every real sender passes SPF or DKIM with your domain, move to quarantine for part of the mail, keep reading reports, then raise it.", record(rewrite(current, { [tag]: "quarantine", pct: "25" })))
			: result("dmarc", 30, 10, `DMARC is p=none with no report address${where}, so it neither protects nor tells you anything.`, `Add a report address and stay at p=none while you read the reports. ${mailbox}`, record(rewrite(current, { rua: address })));
	if (!rua)
		return result("dmarc", 30, 24, `DMARC is p=${policy}${where} with no report address, so you cannot see what it blocks.`, `Add rua= and keep the policy. ${mailbox}`, record(rewrite(current, { rua: address })));
	const pct = Number(t.pct ?? 100);
	if (pct < 100)
		return result("dmarc", 30, 25, `DMARC applies p=${policy} to only part of the mail${where}.`, "When the reports show no real mail failing, remove pct=.", record(rewrite(current, { pct: undefined })));
	if (policy === "quarantine")
		return result("dmarc", 30, 27, `DMARC is p=quarantine${where}.`, "Keep reading the reports. When several weeks show no real mail failing, move to reject.", record(rewrite(current, { [tag]: "reject" })));
	return result("dmarc", 30, 30, `DMARC is p=reject with reports${where}.`);
}

/** RFC 8461: `*.example.com` stands for exactly one label. */
const covers = (pattern: string, host: string) =>
	pattern.startsWith("*.") ? host.slice(host.indexOf(".")) === pattern.slice(1) : host === pattern;

function mtaStsCheck(facts: Facts): Check {
	const { domain, mx, mtaSts } = facts;
	if (facts.nullMx) return notNeeded("mta-sts", 5, "The domain accepts no mail, so it needs no MTA-STS.");
	const url = `https://mta-sts.${domain}/.well-known/mta-sts.txt`;
	const file: Suggestion = {
		name: url,
		type: "FILE",
		value: ["version: STSv1", `mode: ${mtaSts.policy?.mode === "enforce" ? "enforce" : "testing"}`, ...(mx.length ? mx : ["<your MX host>"]).map((h) => `mx: ${h}`), "max_age: 604800"].join("\n"),
	};
	const dns: Suggestion = { name: `_mta-sts.${domain}`, type: "TXT", value: "v=STSv1; id=1" };
	const serve = `Serve the policy file over HTTPS with a valid certificate for mta-sts.${domain}, without a redirect.`;
	if (!mtaSts.records.length)
		return result("mta-sts", 5, 0, "No MTA-STS.", `Optional but useful: sending servers then require TLS. ${serve} Start with mode: testing, then publish the TXT record.`, [file, dns]);
	if (mtaSts.records.length > 1 || !/(^|;)\s*id\s*=\s*[a-z0-9]{1,32}\s*(;|$)/i.test(mtaSts.records[0]))
		return result("mta-sts", 5, 0, "The MTA-STS TXT record is invalid (it must be one record with an id).", "Publish exactly this record.", [dns]);
	const policy = mtaSts.policy;
	if (policy?.unknown)
		return {
			id: "mta-sts",
			status: "unknown",
			points: 0,
			max: 5,
			summary: "The MTA-STS record exists, but the address of the policy host could not be looked up, so the policy was not checked. It does not count in the score.",
			fix: "Check again in a minute.",
		};
	if (!policy || policy.error)
		return result("mta-sts", 5, 1, `The MTA-STS record exists but the policy file could not be used: ${policy?.error ?? "not read"}.`, serve, [file]);
	const missing = mx.filter((host) => !policy.mx?.some((p) => covers(p, host)));
	const valid = ["testing", "enforce", "none"].includes(policy.mode ?? "") && (policy.maxAge ?? -1) >= 0 && Boolean(policy.mode === "none" || policy.mx?.length);
	if (!valid || missing.length)
		return result("mta-sts", 5, 1, valid ? "The MTA-STS policy does not list every MX host." : "The MTA-STS policy file is incomplete.", "Replace the policy file, then change the id in the TXT record.", [file]);
	if (policy.mode !== "enforce")
		return result("mta-sts", 5, 3, `MTA-STS is in mode: ${policy.mode}, so TLS is not enforced.`, "When TLS reports show no failures, set mode: enforce in the policy file and change the id in the TXT record.");
	return result("mta-sts", 5, 5, "MTA-STS is enforced.");
}

export function score(facts: Facts): Report {
	const { domain, mx, nullMx, address, spf, dkim, dmarc, mtaSts, tlsRpt } = facts;
	const checks: Check[] = [
		nullMx
			? notNeeded("mx", 15, "A null MX says the domain accepts no mail.")
			: mx.length
				? result("mx", 15, 15, `${mx.length} MX host${mx.length > 1 ? "s" : ""}.`)
				: result("mx", 15, address ? 5 : 0, address ? "No MX record; senders fall back to the domain's own address." : "No MX record and no address, so mail cannot be delivered.", "If the domain should receive mail, add the MX records your mail provider gives you. If it should not, add this null MX.", [{ name: domain, type: "MX", value: "0 ." }]),
		spfCheck(facts),
		dkimCheck(facts),
		dmarcCheck(facts),
		mtaStsCheck(facts),
		nullMx
			? notNeeded("tls-rpt", 5, "The domain accepts no mail, so it needs no TLS reports.")
			: tlsRpt.length === 1 && /rua\s*=\s*(mailto:|https:)/i.test(tlsRpt[0])
				? result("tls-rpt", 5, 5, "TLS reporting is on.")
				: result("tls-rpt", 5, 0, tlsRpt.length ? "The TLS-RPT record is invalid (one record with rua= is needed)." : "No TLS-RPT, so you are not told when TLS delivery to you fails.", "Publish this record, with a mailbox that exists.", [{ name: `_smtp._tls.${domain}`, type: "TXT", value: `v=TLSRPTv1; rua=mailto:tls-reports@${domain}` }]),
	];
	const counted = checks.filter((c) => c.status !== "unknown");
	const total = (key: "points" | "max") => counted.reduce((sum, c) => sum + c[key], 0);

	const found = [
		...mx.slice(0, 10).map((h) => `MX: ${h}`),
		...spf.records.slice(0, 5).map((r) => `SPF: ${r}`),
		...spf.details.slice(0, 20).map((d) => `SPF ${d}`),
		...dkim.found.slice(0, 5).map((k) => `DKIM ${k.selector}: ${k.record.slice(0, 80)}`),
		...dmarc.records.slice(0, 3).map((r) => `DMARC at _dmarc.${dmarc.at}: ${r}`),
		...mtaSts.records.slice(0, 3).map((r) => `MTA-STS: ${r}`),
		...(mtaSts.policy?.mode ? [`MTA-STS policy: mode ${mtaSts.policy.mode}, mx ${mtaSts.policy.mx?.join(" ")}`] : []),
		...tlsRpt.slice(0, 3).map((r) => `TLS-RPT: ${r}`),
	].map((line) => line.slice(0, 600));

	return { domain, score: Math.round((total("points") / total("max")) * 100), checks, found };
}
