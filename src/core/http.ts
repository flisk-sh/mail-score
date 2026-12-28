// The Worker's routes: POST /mcp and GET /api/<name>. Everything else a visitor sees is a static asset in public/,
// which Cloudflare serves without running (or counting) the Worker.
import { clientIp } from "./guard";
import { handleMcp, isModern, type McpServer, versionError } from "./mcp";
import { notFoundPage } from "./not-found";

const MAX_BODY = 16_384;

export const SECURITY_HEADERS: Record<string, string> = {
	"content-security-policy": "default-src 'none'; frame-ancestors 'none'; script-src https://flisk.si https://flisk.sh; style-src https://flisk.si 'unsafe-inline'; img-src https://flisk.si; font-src https://raw.githubusercontent.com; connect-src https://analytics.flisk.si",
	"strict-transport-security": "max-age=31536000; includeSubDomains",
	"x-content-type-options": "nosniff",
	"x-frame-options": "DENY",
	"referrer-policy": "no-referrer",
	"permissions-policy": "camera=(), microphone=(), geolocation=()",
};

export function json(
	body: unknown,
	status = 200,
	headers: Record<string, string> = {},
): Response {
	return new Response(body === undefined ? null : JSON.stringify(body), {
		status,
		headers: {
			...SECURITY_HEADERS,
			...(body !== undefined && { "content-type": "application/json" }),
			"cache-control": "no-store",
			...headers,
		},
	});
}

export type ApiRoute = (url: URL, ip: string) => Promise<Response>;

export interface App {
	/** Built per request, so tools know which client they count against. */
	mcp(ip: string): McpServer;
	api: Record<string, ApiRoute>;
}

/** The body as text, or undefined when it is longer than MAX_BODY; it stops reading there. */
async function readBody(request: Request): Promise<string | undefined> {
	if (!request.body) return "";
	const reader = request.body.getReader();
	const decoder = new TextDecoder();
	let text = "";
	let size = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) return text + decoder.decode();
		size += value.byteLength;
		if (size > MAX_BODY) {
			await reader.cancel();
			return undefined;
		}
		text += decoder.decode(value, { stream: true });
	}
}

export async function route(request: Request, app: App): Promise<Response> {
	const url = new URL(request.url);
	const ip = clientIp(request.headers);
	if (url.pathname === "/mcp") {
		// No event stream and no session, so GET and DELETE have nothing to do. Answered before anything else is built.
		if (request.method !== "POST")
			return json(undefined, 405, { allow: "POST" });
		const text = await readBody(request);
		if (text === undefined)
			return json({ error: "Request body too large" }, 413);
		let body: unknown;
		try {
			body = JSON.parse(text);
		} catch {
			return json(
				{ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } },
				400,
			);
		}
		const headers = {
			version: request.headers.get("mcp-protocol-version") ?? undefined,
			method: request.headers.get("mcp-method") ?? undefined,
		};
		const refused = versionError(body, headers);
		if (refused) return json(refused, 400);
		const answer = await handleMcp(body, app.mcp(ip), isModern(body, headers));
		return answer === undefined ? json(undefined, 202) : json(answer);
	}
	const api = Object.hasOwn(app.api, url.pathname) ? app.api[url.pathname] : null;
	if (api) {
		if (request.method !== "GET")
			return json({ error: "Use GET" }, 405, { allow: "GET" });
		return api(url, ip);
	}
	// An API address gets JSON; a person who followed a wrong link gets a page with a way back.
	if ((request.method === "GET" || request.method === "HEAD") && !url.pathname.startsWith("/api/"))
		return notFoundPage(request.method);
	return json({ error: "Not found" }, 404);
}
