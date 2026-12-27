// Email Domain Score on the reusable parts: one MCP tool and one API route around checkDomain.
import { createChecker, type Refused, type SharedCache } from "../core/checker";
import { type App, json } from "../core/http";
import type { Fetcher } from "../core/net";
import { checkDomain, type Failed, targetDomain, targetSelector } from "./check";
import { reportText } from "./report";
import type { Report } from "./score";
import { SITE } from "./site";

const BAD_DOMAIN = "Give a public domain in domain, for example example.com.";
const BAD_SELECTOR = "dkim_selector is the s= value of a DKIM-Signature header, for example google or selector1.";

const INSTRUCTIONS =
	"Use check_email_domain when someone asks why their mail goes to spam or is rejected, whether a domain can be spoofed, or how to set up or check MX, SPF, DKIM, DMARC, MTA-STS or TLS-RPT. It reads public DNS records and returns a 0-100 score and the exact records to add. It sends no mail and cannot tell where a message actually lands.";

const TOOL = {
	name: "check_email_domain",
	title: "Check a domain's email setup",
	description:
		"Use when mail from a domain goes to spam or is rejected, when asked whether a domain can be spoofed, or to set up or check MX, SPF (including the 10 DNS lookup limit), DKIM, DMARC, MTA-STS and TLS-RPT. Reads public DNS and the MTA-STS policy file. Returns a 0-100 score and the exact records to add. DKIM keys can only be found under selector names that are tried, so pass dkim_selector when known.",
	inputSchema: {
		type: "object",
		properties: {
			domain: { type: "string", description: "The mail domain, for example example.com" },
			dkim_selector: {
				type: "string",
				description: "Optional: the s= value in the DKIM-Signature header of a message from this domain",
			},
			fresh: {
				type: "boolean",
				description:
					"Set to true to check again after records changed. Without it, a result up to 10 minutes old may be returned.",
			},
		},
		required: ["domain"],
	},
	annotations: {
		title: "Check a domain's email setup",
		readOnlyHint: true,
		destructiveHint: false,
		idempotentHint: true,
		openWorldHint: true,
	},
};

export function createApp(deps: { fetcher: Fetcher; cache?: SharedCache; dayWait?: () => Promise<number> }): App {
	const cached = createChecker<Report | Failed>(
		(key) => {
			const [domain, selector] = key.split("|");
			return checkDomain(domain, selector, deps.fetcher);
		},
		{ cache: deps.cache, dayWait: deps.dayWait, keep: (r: Report | Failed) => "score" in r },
	);
	/** The report, or why there is none and the HTTP status that says so. */
	async function check(
		input: { domain: unknown; selector: unknown; fresh: boolean },
		ip: string,
	): Promise<Report | { error: string; status: number; retryAfter?: number }> {
		const domain = targetDomain(input.domain);
		if (!domain) return { error: BAD_DOMAIN, status: 400 };
		const selector = targetSelector(input.selector);
		if (selector === undefined) return { error: BAD_SELECTOR, status: 400 };
		const out: Report | Failed | Refused = await cached(`${domain}|${selector}`, ip, input.fresh);
		if ("failed" in out) return { error: out.failed, status: 422 };
		return out;
	}

	return {
		mcp: (ip) => ({
			info: { name: SITE.id, title: `${SITE.name} MCP`, version: SITE.version },
			instructions: INSTRUCTIONS,
			tools: [
				{
					definition: TOOL,
					async run(args) {
						const out = await check(
							{ domain: args.domain, selector: args.dkim_selector, fresh: args.fresh === true },
							ip,
						);
						return "score" in out ? reportText(out) : { error: out.error };
					},
				},
			],
		}),
		api: {
			"/api/check": async (url, ip) => {
				const q = url.searchParams;
				const out = await check(
					{ domain: q.get("domain"), selector: q.get("dkim_selector"), fresh: q.get("fresh") === "1" },
					ip,
				);
				return "score" in out
					? json(out)
					: json(
							{ error: out.error },
							out.status,
							out.retryAfter ? { "retry-after": String(out.retryAfter) } : {},
						);
			},
		},
	};
}
