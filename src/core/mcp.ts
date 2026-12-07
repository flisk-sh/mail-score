// A read-only MCP server over Streamable HTTP. Stateless and answered with plain JSON (no event stream), which the
// transport allows, so there is no session to keep. The product passes its name, instructions and tools.

/**
 * The stateless revision: no initialize handshake, every request names its version, and list results say how long
 * they may be cached. A client that sees it in `server/discover` skips `initialize` and `notifications/initialized`.
 */
export const MODERN_VERSION = "2026-07-28";
/** Revisions that open with `initialize`. Still served, because older clients know nothing else. */
const LEGACY_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];
const PROTOCOL_VERSIONS = [MODERN_VERSION, ...LEGACY_VERSIONS];

const META_VERSION = "io.modelcontextprotocol/protocolVersion";
const META_SERVER_INFO = "io.modelcontextprotocol/serverInfo";
/** A deploy can change the tools; an hour keeps the lists off the hot path without hiding changes. */
const CACHE_HINT = { ttlMs: 3600 * 1000, cacheScope: "public" } as const;
/** JSON-RPC codes the 2026-07-28 revision reserves; each is answered with HTTP 400. */
const HEADER_MISMATCH = -32020;
const UNSUPPORTED_VERSION = -32022;
/** A batch is a few handshake messages at most; each tool call costs CPU and fetches out of one Worker request. */
const MAX_BATCH = 20;

export interface Tool {
	definition: {
		name: string;
		title: string;
		description: string;
		inputSchema: object;
		annotations: object;
	};
	/** The text to answer, or { error } for a tool error the model should see. */
	run(args: Record<string, unknown>): Promise<string | { error: string }>;
}

export interface Prompt {
	definition: {
		name: string;
		title: string;
		description: string;
		arguments: { name: string; description: string; required: boolean }[];
	};
	/** The user message, or undefined when an argument is missing or not usable. */
	get(args: Record<string, unknown>): string | undefined;
}

export interface McpServer {
	info: { name: string; title: string; version: string };
	/** Models pick tools from this text, so lead with the question a person asks. */
	instructions: string;
	tools: Tool[];
	prompts?: Prompt[];
}

interface JsonRpcRequest {
	jsonrpc?: string;
	id?: string | number | null;
	method?: string;
	params?: Record<string, unknown>;
}

/** The HTTP headers a 2026-07-28 client repeats from the message, so a proxy can route without reading the body. */
export interface McpHeaders {
	version?: string;
	method?: string;
}

function metaVersion(message: JsonRpcRequest): string | undefined {
	const meta = message.params?._meta as Record<string, unknown> | undefined;
	const version = meta?.[META_VERSION];
	return typeof version === "string" ? version : undefined;
}

/**
 * True when the request speaks 2026-07-28, by its own `_meta` or, failing that, by the MCP-Protocol-Version header.
 * The spec wants the `_meta` field on every request; the header alone is accepted so a client that sends only the
 * header is answered instead of losing the connector.
 */
export function isModern(body: unknown, headers: McpHeaders): boolean {
	if (!body || typeof body !== "object" || Array.isArray(body)) return false;
	return (
		(metaVersion(body as JsonRpcRequest) ?? headers.version) === MODERN_VERSION
	);
}

/**
 * The error to send with HTTP 400 when a request names a version in `_meta` that this server does not speak, or when
 * its headers disagree with its body; undefined when the request may be answered. Requests with no `_meta` version are
 * from before 2026-07-28 and are answered as they always were.
 */
export function versionError(body: unknown, headers: McpHeaders): unknown {
	if (!body || typeof body !== "object" || Array.isArray(body))
		return undefined;
	const message = body as JsonRpcRequest;
	const version = metaVersion(message);
	if (version === undefined) return undefined;
	const error = (code: number, text: string, data?: unknown) => ({
		jsonrpc: "2.0",
		id: message.id ?? null,
		error: { code, message: text, ...(data ? { data } : {}) },
	});
	if (headers.version !== undefined && headers.version !== version)
		return error(
			HEADER_MISMATCH,
			`MCP-Protocol-Version header (${headers.version}) does not match the request (${version})`,
		);
	if (!PROTOCOL_VERSIONS.includes(version))
		return error(
			UNSUPPORTED_VERSION,
			`Unsupported protocol version: ${version}`,
			{ supported: PROTOCOL_VERSIONS, requested: version },
		);
	if (headers.method !== undefined && headers.method !== message.method)
		return error(
			HEADER_MISMATCH,
			`Mcp-Method header (${headers.method}) does not match the request (${String(message.method)})`,
		);
	return undefined;
}

const rpcError = (
	id: JsonRpcRequest["id"],
	code: number,
	message: string,
) => ({ jsonrpc: "2.0", id: id ?? null, error: { code, message } });

/** Answers one JSON-RPC message (or a batch); undefined when nothing is to be sent back (notifications). */
export async function handleMcp(
	body: unknown,
	server: McpServer,
	modern = false,
): Promise<unknown> {
	if (Array.isArray(body)) {
		if (body.length === 0 || body.length > MAX_BATCH)
			return rpcError(null, -32600, "Batch empty or too large");
		let calls = 0;
		const answers = (
			await Promise.all(
				body.map((m) => {
					const message = m as JsonRpcRequest;
					return message?.method === "tools/call" && calls++ > 0
						? rpcError(message.id, -32600, "Send one tools/call per request")
						: handleOne(message, server, false);
				}),
			)
		).filter((a) => a !== undefined);
		return answers.length ? answers : undefined;
	}
	return handleOne(body as JsonRpcRequest, server, modern);
}

async function handleOne(
	message: JsonRpcRequest,
	server: McpServer,
	modern: boolean,
): Promise<unknown> {
	if (
		!message ||
		typeof message !== "object" ||
		typeof message.method !== "string"
	)
		return rpcError(message?.id, -32600, "Invalid request");
	const { id, method, params } = message;
	if (id === undefined) return undefined;
	// 2026-07-28 wants `resultType` on every result and asks for the server's name beside it. Older clients get the
	// result without them.
	const ok = (result: object) => ({
		jsonrpc: "2.0",
		id,
		result: modern
			? {
					resultType: "complete",
					...result,
					_meta: { [META_SERVER_INFO]: server.info },
				}
			: result,
	});
	const capabilities = { tools: {}, ...(server.prompts && { prompts: {} }) };
	switch (method) {
		case "initialize": {
			const asked = String(params?.protocolVersion ?? "");
			// The handshake only exists before 2026-07-28, so it never agrees on that revision.
			return ok({
				protocolVersion: LEGACY_VERSIONS.includes(asked)
					? asked
					: LEGACY_VERSIONS[0],
				capabilities,
				serverInfo: server.info,
				instructions: server.instructions,
			});
		}
		// The first call a 2026-07-28 client may make; catalogues and connector checks use it too.
		case "server/discover":
			return {
				jsonrpc: "2.0",
				id,
				result: {
					resultType: "complete",
					supportedVersions: PROTOCOL_VERSIONS,
					capabilities,
					instructions: server.instructions,
					_meta: { [META_SERVER_INFO]: server.info },
					...CACHE_HINT,
				},
			};
		case "ping":
			return ok({});
		case "tools/list": {
			const tools = server.tools.map((t) => t.definition);
			return ok(modern ? { tools, ...CACHE_HINT } : { tools });
		}
		case "prompts/list": {
			const prompts = (server.prompts ?? []).map((p) => p.definition);
			return ok(modern ? { prompts, ...CACHE_HINT } : { prompts });
		}
		case "prompts/get": {
			const prompt = server.prompts?.find((p) => p.definition.name === params?.name);
			const text = prompt?.get((params?.arguments as Record<string, unknown>) ?? {});
			if (!prompt || text === undefined)
				return rpcError(id, -32602, "Unknown prompt, or an argument is missing or not valid");
			return ok({
				description: prompt.definition.description,
				messages: [{ role: "user", content: { type: "text", text } }],
			});
		}
		case "tools/call": {
			const tool = server.tools.find((t) => t.definition.name === params?.name);
			if (!tool)
				return rpcError(id, -32602, `Unknown tool: ${String(params?.name)}`);
			const out = await tool.run(
				(params?.arguments as Record<string, unknown>) ?? {},
			);
			return typeof out === "string"
				? ok({ content: [{ type: "text", text: out }], isError: false })
				: ok({ content: [{ type: "text", text: out.error }], isError: true });
		}
		default:
			return rpcError(id, -32601, `Method not found: ${method}`);
	}
}
